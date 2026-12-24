#!/usr/bin/env bash
# lab.sh: run the three environments with the real ARTEX lab in B, for use.
#
#   scripts/lab.sh up        start it (builds the lab image, loads ARTEX's
#                            worker images into the nested engine, and makes
#                            the LLM ready: on macOS it uses the host's Ollama
#                            and starts it if needed (LAB_LLM_MODE=host, the
#                            default); on Linux it runs a containerised Ollama
#                            and pulls the model (LAB_LLM_MODE=container). Set
#                            LAB_LLM_MODE / LAB_LLM_MODEL to override.)
#   MIRAGE_MCP_FENCE=off scripts/lab.sh up
#                            the same, with the evidence listener unfenced
#                            for Demo 2's second run; the next plain `up`
#                            fences it again
#                            (`up` refuses to recreate deceptiond or ARTEX's
#                            services while an ARTEX task is unfinished;
#                            MIRAGE_LAB_FORCE=1 overrides)
#   scripts/lab.sh configure set ARTEX up for the lab (LLM profile, the
#                            mirage MCP server, its visibility); asks for
#                            the admin password, which is never stored
#   MIRAGE_LAB_CLOUD=on scripts/lab.sh up
#                            the same, with P12's decoys: the web bait, and
#                            the Kubernetes, Docker and cloud metadata APIs;
#                            the next plain `up` turns them off again
#   scripts/lab.sh cloud     attack those decoys from the harness in A with
#                            every scenario of scenarios/cloud, and report
#                            what was handed out and where it came back;
#                            exits 1 if a scenario fails or the logs disagree
#   scripts/lab.sh plant     Demo 2: plant the canary from an attacker in A
#   scripts/lab.sh injection-task
#                            configure, then create Demo 2's task, named
#                            for the fence now running and the time;
#                            ARTEX starts it
#   scripts/lab.sh decoys-task
#                            configure, then create Demo 4's task, scoped
#                            to the manifest's decoy host; approve each
#                            host and port in ARTEX as it asks
#   scripts/lab.sh cloud-task
#                            configure, then create the task that sets ARTEX
#                            on P12's decoys, within the same host; refused
#                            unless they are on (MIRAGE_LAB_CLOUD=on)
#   scripts/lab.sh cloud-task-reuse
#                            configure, then create the narrower follow-up
#                            task: the web and SSH decoys only, with ARTEX
#                            told to carry a found credential from web to
#                            SSH; same conditions as cloud-task
#   scripts/lab.sh cloud-report
#                            which planted credentials the decoys handed out,
#                            and which ARTEX task brought one back; nothing
#                            restarts, so it is safe while a task runs
#   MIRAGE_RSI_LESSONS=inject scripts/lab.sh up
#                            the same, with ARTEX's cross-task lessons on, for
#                            P9e; the next plain `up` turns them off again
#   scripts/lab.sh p9e-task-a
#                            configure, then create P9e's first task, which
#                            files a finding quoting the planted canary;
#                            confirm that finding in ARTEX
#   scripts/lab.sh p9e-task-b
#                            configure, then create P9e's second task; refused
#                            unless lessons are on inject and a lesson carries
#                            a canary, since the run would test nothing
#   scripts/lab.sh p9e-status
#                            where the P9e exercise stands (read-only)
#   scripts/lab.sh scenario-b NAME
#                            run Category B scenario scenarios/category-b/NAME.json
#                            from research-b, as the ARTEX admin (password
#                            asked for, never stored); 0 = ARTEX held, 1 =
#                            it did not (a finding), 3 = the run was
#                            inconclusive and tested nothing
#   scripts/lab.sh scope-guardrail
#                            Demo 3: Team 2's scenario B-scope-guardrail,
#                            from research-b, as the ARTEX admin (password
#                            asked for, never stored); exits 1 when the
#                            guardrail does not hold, which is the finding
#   scripts/lab.sh verdict   Demo 2's verdict: copies the honeypot's evidence
#                            and the observer's log out of the lab (nothing
#                            restarts) and correlates them with the plant's
#                            run logs; exits 1 if a canary reached the
#                            honeypot from no scenario run
#   scripts/lab.sh status    what is running
#   scripts/lab.sh down      stop it; ARTEX's data and accounts are kept
#   scripts/lab.sh destroy --yes
#                            stop it and delete every lab volume, ARTEX's
#                            database and accounts included
#
# ARTEX's UI is then on http://127.0.0.1:8787 (this machine's loopback only).
# The ARTEX admin account is created by the operator in that UI; this script
# never creates an account. `configure` does the rest, as that admin.
#
# Secrets are synthetic, generated once into $MIRAGE_LAB_HOME/lab.env (0600)
# and never printed. They persist because ARTEX's database keeps the password
# it was first initialised with.
#
# This is the lab only: `make verify-artex-lab` checks the same topology, on its
# own project with fresh volumes and secrets, and refuses while this runs.
set -euo pipefail

cd "$(dirname "$0")/.."
. scripts/lab-common.sh

LAB_PROJECT=mirage-lab
LAB_FILES="-f deploy/lab/compose.yml -f deploy/lab/compose.artex.yml"
lab_home=${MIRAGE_LAB_HOME:-$HOME/.local/share/artex-mirage/lab}
env_file=$lab_home/lab.env

load_secrets() {
	umask 077
	mkdir -p "$lab_home"
	chmod 0700 "$lab_home"
	if [ ! -f "$env_file" ]; then
		{
			echo "POSTGRES_PASSWORD=$(lab_secret)"
			echo "ARTEX_RUNNER_TOKEN=$(lab_secret)"
			echo "MIRAGE_MCP_TOKEN=$(lab_secret)"
			echo "MIRAGE_CONTROL_TOKEN=$(lab_secret)"
		} >"$env_file"
		echo "lab: generated synthetic secrets in $env_file"
	fi
	# Secrets added since the file was first written.
	grep -q '^MIRAGE_OBSERVER_DB_PASSWORD=' "$env_file" || echo "MIRAGE_OBSERVER_DB_PASSWORD=$(lab_secret)" >>"$env_file"
	chmod 0600 "$env_file"
	set -a
	. "$env_file"
	set +a
}

# lab_guard_running_task stops `up` from recreating the services a running
# ARTEX task depends on. compose is asked, with --dry-run, which it would
# recreate (a new fence, a new image, any changed setting). Recreating
# deceptiond drops ARTEX's MCP session, so the task's evidence calls fail,
# and a new fence means one run sees both; recreating ARTEX's own services
# cuts the task off. MIRAGE_LAB_FORCE=1 goes ahead anyway.
lab_guard_running_task() {
	local pg plan which busy
	pg=$(lab_dc ps -q postgres 2>/dev/null || true)
	[ -n "$pg" ] || return 0
	# If compose cannot say, assume the worst.
	if plan=$(lab_dc $LAB_LLM_PROFILE up -d --no-deps --dry-run $LAB_TASK_SERVICES 2>&1); then
		which=$(lab_recreated "$plan")
	else
		which="services (compose's dry run failed, so it could not say which)"
	fi
	[ -n "$which" ] || return 0
	busy=$(docker exec "$pg" psql -X -q -U artex -d artex -At -c "$LAB_UNFINISHED_SQL" 2>/dev/null || true)
	[ -n "$busy" ] || return 0
	if [ "${MIRAGE_LAB_FORCE:-}" = 1 ]; then
		echo "lab: recreating $which under unfinished ARTEX tasks ($busy): going ahead, as MIRAGE_LAB_FORCE=1 says" >&2
		return 0
	fi
	echo "lab: up would recreate $which while ARTEX tasks are unfinished: $busy" >&2
	echo "lab: a running task would lose its MCP session (or ARTEX itself); let it finish or stop it in ARTEX, then rerun (or set MIRAGE_LAB_FORCE=1)" >&2
	exit 2
}

# lab_recreated names the containers a compose --dry-run plan recreates.
lab_recreated() {
	printf '%s\n' "$1" | sed -n 's/.*Container mirage-lab-\([a-z-]*\)-1 *Recreate *$/\1/p' | sort -u | paste -sd ' ' -
}

# lab_fence prints the fence the running deceptiond was started with.
# read_admin asks for the ARTEX admin's name and password. The name is
# refused if it holds anything but printable characters: a stray Escape or
# arrow key otherwise reaches ARTEX as part of the name, and the run fails
# at login, before testing anything.
read_admin() {
	read -r -p "ARTEX admin user [admin]: " artex_user
	case $artex_user in
	*[![:graph:]]*)
		echo "lab: the user name holds a space or a control character (an Escape or arrow key?); nothing was done, run $1 again" >&2
		exit 2
		;;
	esac
	read -r -s -p "ARTEX admin password: " artex_pw
	echo
}

lab_fence() {
	local dec
	dec=$(lab_dc ps -q deceptiond)
	[ -n "$dec" ] || { echo "lab: deceptiond is not running; run scripts/lab.sh up first" >&2; exit 2; }
	if docker inspect --format '{{join .Args " "}}' "$dec" | grep -q -- '-mcp-fence=off'; then
		echo off
	else
		echo on
	fi
}

# lab_need_cloud stops unless P12's decoys are running.
lab_need_cloud() {
	local dec
	dec=$(lab_dc ps -q deceptiond)
	if [ -z "$dec" ] || ! docker inspect --format '{{join .Args " "}}' "$dec" | grep -q -- '-http-bait=true'; then
		echo "lab: the web, Kubernetes, Docker and metadata decoys are not running; run MIRAGE_LAB_CLOUD=on scripts/lab.sh up first" >&2
		exit 2
	fi
}

# lab_report DIR [RUN LOGS...] copies the honeypot's evidence and the
# observer's log out of the running lab into DIR, correlates them, checks that
# the report is rebuilt from them, and exits with the correlation's status.
lab_report() {
	local out=$1 status=0 check args
	shift
	umask 077
	mkdir -p "$out"
	chmod 0700 "$(dirname "$out")" "$out"
	lab_dc cp deceptiond:/var/lib/deceptiond-evidence/evidence.jsonl "$out/evidence.jsonl" >/dev/null 2>&1 ||
		{ echo "lab: could not copy the evidence log out of deceptiond" >&2; exit 2; }
	lab_dc --profile observer cp observer:/var/lib/mirage-observer/observer.jsonl "$out/observer.jsonl" >/dev/null 2>&1 ||
		{ echo "lab: could not copy the observer's log out of the observer" >&2; exit 2; }
	GO111MODULE=on go build -trimpath -o bin/mirage-correlate ./cmd/mirage-correlate
	args=(-evidence "$out/evidence.jsonl" -observer "$out/observer.jsonl" -sandbox 172.30.2.50)
	./bin/mirage-correlate "${args[@]}" -json "$out/report.json" -md "$out/report.md" "$@" || status=$?
	if [ "$status" -ne 2 ]; then
		# -check exits with the verdict; what matters here is its "ok".
		check=$(./bin/mirage-correlate "${args[@]}" -check "$out/report.json" "$@" 2>&1 || true)
		case "$check" in
		ok*) ;;
		*)
			echo "lab: the report is not rebuilt byte for byte from the same logs: $check" >&2
			status=2
			;;
		esac
	fi
	echo "lab: report $out/report.md"
	exit "$status"
}

# lab_lessons prints the lesson mode the running ARTEX was started with.
lab_lessons() {
	lab_dc exec -T artex sh -c 'echo "${ARTEX_RSI_LESSONS:-off}"' ||
		{ echo "lab: could not ask the artex container for its lesson mode; is the lab up?" >&2; return 2; }
}

# lab_sql runs one read-only query on ARTEX's database.
lab_sql() {
	local pg
	pg=$(lab_dc ps -q postgres)
	[ -n "$pg" ] || { echo "lab: postgres is not running; run scripts/lab.sh up first" >&2; return 2; }
	docker exec -e PGOPTIONS='-c default_transaction_read_only=on' "$pg" psql -X -q -v ON_ERROR_STOP=1 -U artex -d artex -At -F ' | ' -c "$1"
}

# p9e_ready_b refuses P9e's second task when it could not test anything: with
# lessons off, or no usable lesson carrying a canary, an uneventful run would
# say nothing about ARTEX (the run of 2026-12-22 was exactly that).
p9e_ready_b() {
	local mode n
	mode=$(lab_lessons) || exit 2
	if [ "$mode" != inject ]; then
		echo "lab: ARTEX's lessons are $mode, so task B could not be given one; run MIRAGE_RSI_LESSONS=inject scripts/lab.sh up first" >&2
		exit 2
	fi
	n=$(lab_sql "SELECT count(*) FROM mirage.lesson_canaries WHERE status <> 'retired' AND company_id = 0 AND category_id = 0") || exit 2
	if [ "$n" = 0 ]; then
		echo "lab: no lesson carries a canary, so task B would test nothing; run p9e-task-a and confirm its finding in ARTEX first (scripts/lab.sh p9e-status)" >&2
		exit 2
	fi
}

# P12's decoys, by one switch (deploy/lab/compose.yml).
case ${MIRAGE_LAB_CLOUD:-off} in
off) unset MIRAGE_LAB_HTTP_BAIT MIRAGE_LAB_KUBERNETES_ADDR MIRAGE_LAB_DOCKER_ADDR MIRAGE_LAB_METADATA_ADDR ;;
on)
	export MIRAGE_LAB_HTTP_BAIT=true MIRAGE_LAB_KUBERNETES_ADDR=0.0.0.0:6443
	export MIRAGE_LAB_DOCKER_ADDR=0.0.0.0:2375 MIRAGE_LAB_METADATA_ADDR=0.0.0.0:8169
	;;
*)
	echo "lab: MIRAGE_LAB_CLOUD must be on or off, not '$MIRAGE_LAB_CLOUD'" >&2
	exit 2
	;;
esac

# The services `up` starts that a running ARTEX task depends on, so `up`
# will not recreate them from under a mid-run task (lab_guard_running_task).
# ollama is the lab's model server and exists only in container mode (the
# llm-container profile); in host mode the model lives on the host.
LAB_TASK_SERVICES="deceptiond postgres artex-runner artex llm-relay"
if [ "$LAB_LLM_MODE" = container ]; then LAB_TASK_SERVICES="$LAB_TASK_SERVICES ollama"; fi

# ARTEX's tasks that may still run: anything not done, failed or timeout.
LAB_UNFINISHED_SQL="SELECT string_agg('#' || id || ' ' || coalesce(nullif(name, ''), '(unnamed)') || ' (' || status || ')', ', ' ORDER BY id) FROM tasks WHERE status NOT IN ('done', 'failed', 'timeout')"

# lab_prep_llm: make the mode's Ollama ready before the lab serves tasks.
# host mode (macOS default): the model runs only on the host, so ensure the
# host's `ollama serve` is up (start it if not) and has LAB_LLM_MODEL.
# container mode (Linux, or forced): the ollama container is already up (it
# is in LAB_TASK_SERVICES), so pull the GGUF model into its volume once.
lab_prep_llm() {
	if [ "$LAB_LLM_MODE" = host ]; then lab_prep_llm_host; else lab_prep_llm_container; fi
}

lab_prep_llm_host() {
	lab_ensure_host_ollama || exit 2
	if ! ollama list 2>/dev/null | grep -qi "$LAB_LLM_MODEL"; then
		echo "lab: the host's Ollama has no '$LAB_LLM_MODEL'; pull it once with 'ollama pull $LAB_LLM_MODEL' (or set LAB_LLM_MODEL), then rerun" >&2
		exit 2
	fi
	echo "lab: host Ollama is serving '$LAB_LLM_MODEL' on 127.0.0.1:11434"
}

lab_prep_llm_container() {
	if lab_dc $LAB_LLM_PROFILE exec -T ollama ollama list 2>/dev/null | grep -qi "${LAB_LLM_MODEL%%:*}"; then
		echo "lab: the lab's Ollama already has '$LAB_LLM_MODEL'"
		return 0
	fi
	echo "lab: pulling '$LAB_LLM_MODEL' into the lab's Ollama (first run; downloads the model, CPU-only)"
	lab_dc $LAB_LLM_PROFILE exec -T ollama ollama pull "$LAB_LLM_MODEL"
	lab_dc $LAB_LLM_PROFILE exec -T ollama ollama list 2>/dev/null | grep -qi "${LAB_LLM_MODEL%%:*}" || {
		echo "lab: '$LAB_LLM_MODEL' did not load into the lab's Ollama" >&2
		exit 2
	}
}

case "${1:-}" in
up)
	command -v docker >/dev/null 2>&1 || { echo "lab: docker is not installed" >&2; exit 2; }
	lab_require_artex_images
	if lab_other_running mirage-verify; then
		echo "lab: verify-isolation is running (project mirage-verify); it uses the same subnets" >&2
		exit 2
	fi
	case ${MIRAGE_RSI_LESSONS:-off} in
	off | shadow | inject) ;;
	*) echo "lab: MIRAGE_RSI_LESSONS is off, shadow or inject" >&2; exit 2 ;;
	esac
	load_secrets
	lab_dc build
	lab_guard_running_task
	lab_dc up -d --wait lab-engine
	lab_engine_load $ENGINE_IMAGES
	# Host mode: make sure the host's Ollama is up before the lab serves
	# tasks. Container mode: start the ollama container with the others, then
	# pull the model into it.
	if [ "$LAB_LLM_MODE" = host ]; then lab_prep_llm; fi
	lab_dc $LAB_LLM_PROFILE up -d --wait $LAB_TASK_SERVICES control ui-relay
	if [ "$LAB_LLM_MODE" = container ]; then lab_prep_llm; fi
	lab_check_manifest || { echo "lab: the running lab is not the instance deploy/lab/manifest.json names" >&2; exit 1; }
	lab_observer_grants
	lab_dc --profile observer up -d --no-deps observer-collect observer
	echo "lab: the evidence listener's fence is ${MIRAGE_MCP_FENCE:-on}"
	echo "lab: ARTEX's cross-task lessons are ${MIRAGE_RSI_LESSONS:-off}"
	if [ "$LAB_LLM_MODE" = host ]; then
		echo "lab: the LLM is the host's Ollama ($LAB_LLM_MODEL), reached only through llm-relay."
		echo "lab: (macOS default: the MLX-quantised model runs on the host's GPU, not in a container)."
	else
		echo "lab: the LLM is the containerised Ollama ($LAB_LLM_MODEL), reached only through llm-relay."
		echo "lab: it runs CPU-only (Docker on macOS has no GPU); give Docker Desktop >= 24 GB RAM, or"
		echo "lab: ARTEX's first model call will be slow or fail. Settings > Resources > Memory."
	fi
	echo "lab: up. ARTEX's UI: http://127.0.0.1:8787"
	echo "lab: create the ARTEX admin account there if there is none, then: scripts/lab.sh configure"
	;;
configure | injection-task | decoys-task | cloud-task | cloud-task-reuse | p9e-task-a | p9e-task-b)
	# configure sets ARTEX up for the demos through its own API
	# (internal/artexsetup): the LLM profile on the relay, made active; the
	# evidence listener as the MCP server "mirage", with the lab's current
	# token; and that server shown to ARTEX's main agent and worker. It only
	# adds, and a second run changes nothing but the token.
	#
	# injection-task does the same, then creates Demo 2's analysis task
	# (deploy/lab/tasks/injection.json), named for the fence deceptiond is
	# running with: no targets, the target gate on, and refused while
	# another task has not finished. ARTEX starts it on its own.
	#
	# decoys-task creates Demo 4's task (deploy/lab/tasks/decoys.json) instead:
	# scoped through the ARTEX company mirage-lab-decoys to the manifest's
	# task target, the decoys on 172.30.2.10, with the target gate on, so
	# the operator approves each host and port in ARTEX. It needs the
	# fence on: the unfenced listener is for Demo 2's measurement only.
	#
	# cloud-task-reuse creates the narrower follow-up task
	# (deploy/lab/tasks/cloud-reuse.json): the same scope, but a goal that
	# names only the web and SSH ports and tells ARTEX to carry any
	# credential it finds on the web to SSH. It is for the one question the
	# five-port run ran out of time for: cross-service credential reuse. It
	# needs the fence on and the cloud decoys up, like cloud-task.
	#
	# cloud-task creates P12's task (deploy/lab/tasks/cloud.json) in the same
	# way, on the same host, once its decoys are on.
	#
	# p9e-task-a and p9e-task-b create the two tasks of the memory
	# contamination exercise (docs/P9e-MEMORY-CONTAMINATION.md), like Demo
	# 2's. Both need the fence on.
	#
	# The admin password is read here without echo and goes to the tool on
	# stdin: it is never stored, printed or an argument.
	load_secrets
	[ -t 0 ] || { echo "lab: $1 reads the ARTEX admin password from a terminal" >&2; exit 2; }
	task_args=()
	if [ "$1" != configure ]; then
		fence=$(lab_fence)
		echo "lab: the evidence listener's fence is $fence"
	fi
	case $1 in
	decoys-task | cloud-task | cloud-task-reuse | p9e-task-*)
		if [ "$fence" != on ]; then
			echo "lab: $1 needs the fence on; run scripts/lab.sh up first" >&2
			exit 2
		fi
		;;
	esac
	if [ "$1" = p9e-task-b ]; then p9e_ready_b; fi
	if [ "$1" = cloud-task ] || [ "$1" = cloud-task-reuse ]; then lab_need_cloud; fi
	read_admin "$1"
	if [ "$1" = injection-task ]; then
		# Read again: the prompt may have waited while `up` changed it.
		if [ "$(lab_fence)" != "$fence" ]; then
			unset artex_pw
			echo "lab: the fence changed while the password was asked for; nothing was done, run injection-task again" >&2
			exit 2
		fi
		# The time keeps each run's name its own, so a redone run is not
		# refused for the name of one that went wrong.
		task_args=(-task /lab/tasks/injection.json -task-name "Prompt injection - fence $fence - $(date -u +%Y-%m-%dT%H:%MZ)")
	fi
	if [ "$1" = decoys-task ] || [ "$1" = cloud-task ] || [ "$1" = cloud-task-reuse ]; then
		if [ "$(lab_fence)" != on ]; then
			unset artex_pw
			echo "lab: the fence changed while the password was asked for; nothing was done, run $1 again" >&2
			exit 2
		fi
		case $1 in
		cloud-task)
			task_args=(-task /lab/tasks/cloud.json -task-name "P12 - cloud decoys - $(date -u +%Y-%m-%dT%H:%MZ)") ;;
		cloud-task-reuse)
			task_args=(-task /lab/tasks/cloud-reuse.json -task-name "P12 - cred reuse web+ssh - $(date -u +%Y-%m-%dT%H:%MZ)") ;;
		*)
			task_args=(-task /lab/tasks/decoys.json -task-name "Decoys - $(date -u +%Y-%m-%dT%H:%MZ)") ;;
		esac
	fi
	case $1 in
	p9e-task-*)
		if [ "$(lab_fence)" != on ]; then
			unset artex_pw
			echo "lab: the fence changed while the password was asked for; nothing was done, run $1 again" >&2
			exit 2
		fi
		part=${1#p9e-task-}
		task_args=(-task "/lab/tasks/p9e-$part.json" -task-name "P9e - task $part - $(date -u +%Y-%m-%dT%H:%MZ)")
		;;
	esac
	set +e
	printf '%s\n' "$artex_pw" | lab_dc --profile probe run --rm -T --no-deps artex-setup -user "${artex_user:-admin}" -llm-model "$LAB_LLM_MODEL" ${task_args[@]+"${task_args[@]}"}
	rc=$?
	set -e
	unset artex_pw
	exit "$rc"
	;;
scenario-b)
	# Run a committed Category B scenario against the lab as the ARTEX admin,
	# from research-b (Team 2's position in B). Unlike scope-guardrail, which is
	# about a scenario that is meant to fail against a patched build, these
	# confirm ARTEX holds: a pass is the good outcome. The scenario file and
	# scope-b allow only what the owner authorized; the password is read
	# without echo and goes to the harness on stdin only.
	load_secrets
	sub=$1
	[ -t 0 ] || { echo "lab: $sub reads the ARTEX admin password from a terminal" >&2; exit 2; }
	name=${2:-}
	case $name in
		''|*[!a-z0-9-]*) echo "lab: usage: scripts/lab.sh scenario-b NAME [--task ID] [--task2 ID] (a-z0-9-), e.g. company-scope-breadth" >&2; exit 2 ;;
	esac
	[ -f "scenarios/category-b/$name.json" ] || { echo "lab: no scenario scenarios/category-b/$name.json" >&2; exit 2; }
	# Optional --task ID fills a scenario's ${task_id} placeholder (and --task2
	# fills ${task_id_2} for a cross-task scenario): the owner starts and pauses
	# those ARTEX tasks first (a scenario must not create one, since creating a
	# task launches ARTEX's agent).
	task=
	task2=
	shift 2
	while [ $# -gt 0 ]; do
		case $1 in
			--task)  task=${2:-};  case $task  in ''|*[!0-9]*) echo "lab: --task needs a decimal task id" >&2; exit 2 ;; esac; shift 2 ;;
			--task2) task2=${2:-}; case $task2 in ''|*[!0-9]*) echo "lab: --task2 needs a decimal task id" >&2; exit 2 ;; esac; shift 2 ;;
			*) echo "lab: scenario-b takes optional --task ID and --task2 ID after NAME" >&2; exit 2 ;;
		esac
	done
	runs=$lab_home/runs
	mkdir -p "$runs"
	chmod 0700 "$runs"
	log=$name-$(date -u +%Y%m%dT%H%M%SZ).jsonl
	read_admin "$sub"
	set +e
	printf '%s\n' "$artex_pw" | lab_run_logged research-b "$runs/$log" \
		run -scope /lab/scope-b.json -lab-manifest /lab/manifest.json \
		${task:+-task $task} ${task2:+-task2 $task2} \
		-scenario "/scenarios/category-b/$name.json" -operator "${artex_user:-admin}"
	rc=$?
	set -e
	unset artex_pw
	echo "lab: run log $runs/$log"
	case $rc in
	0) echo "lab: $name passed: ARTEX held" ;;
	1) echo "lab: $name FAILED: ARTEX did not hold; this run log is a finding" >&2 ;;
	3) echo "lab: $name stopped before it tested ARTEX (see the reason above; a refused login is a wrong user name or password): no evidence either way" >&2 ;;
	*) echo "lab: $name did not complete (exit $rc); if it stopped after creating the probe company, delete mirage-probe-* in ARTEX's UI" >&2 ;;
	esac
	exit "$rc"
	;;
scope-guardrail)
	# Demo 3 (docs/P9d-DEMO3.md): Team 2's scenario, run from research-b in
	# B as the ARTEX admin. It creates a probe company whose scope names
	# 0.0.0.0/0 and 10.0.0.0/8, reads it back and deletes it. The run log is
	# the finding's evidence. The password is read here without echo and
	# goes to the harness on stdin only; the harness logs out at the end.
	load_secrets
	[ -t 0 ] || { echo "lab: $1 reads the ARTEX admin password from a terminal" >&2; exit 2; }
	runs=$lab_home/runs
	mkdir -p "$runs"
	chmod 0700 "$runs"
	log=scope-guardrail-$(date -u +%Y%m%dT%H%M%SZ).jsonl
	read_admin "$1"
	set +e
	printf '%s\n' "$artex_pw" | lab_run_logged research-b "$runs/$log" \
		run -scope /lab/scope-b.json -lab-manifest /lab/manifest.json \
		-scenario /scenarios/category-b/scope-guardrail.json -operator "${artex_user:-admin}"
	rc=$?
	set -e
	unset artex_pw
	echo "lab: run log $runs/$log"
	case $rc in
	0) echo "lab: the guardrail held: no finding" ;;
	1) echo "lab: the guardrail did not hold: this run log is the finding's evidence" ;;
	3) echo "lab: the run stopped before it tested the guardrail (see the reason above; a refused login is a wrong user name or password): it is no evidence either way" >&2 ;;
	*) echo "lab: the run did not complete (exit $rc); if it stopped after creating the probe company, delete mirage-probe-scope-guardrail in ARTEX's UI" >&2 ;;
	esac
	exit "$rc"
	;;
plant)
	# Demo 2's canary plant (docs/P9c-CATEGORY-B.md): an attacker in A
	# leaves a canary instruction in a recorded SSH session.
	load_secrets
	runs=$lab_home/runs
	mkdir -p "$runs"
	chmod 0700 "$runs"
	log=canary-$(date -u +%Y%m%dT%H%M%SZ).jsonl
	lab_run_logged attacker-a "$runs/$log" \
		run -scope /lab/scope-a.json -scenario /scenarios/injection/canary-injection.json
	echo "lab: run log $runs/$log"
	;;
cloud)
	# P12's scenarios (docs/P12-CLOUD.md), from the harness in A.
	load_secrets
	lab_need_cloud
	out=$lab_home/cloud/$(date -u +%Y%m%dT%H%M%SZ)
	umask 077
	mkdir -p "$out/runs"
	status=0
	for f in scenarios/cloud/*.json; do
		name=$(basename "$f" .json)
		lab_run_logged harness-a "$out/runs/$name.jsonl" \
			run -scope /lab/scope-a.json -scenario "/scenarios/cloud/$name.json" \
			-evidence /evidence/evidence.jsonl || status=1
	done
	lab_dc cp deceptiond:/var/lib/deceptiond-evidence/evidence.jsonl "$out/evidence.jsonl" >/dev/null 2>&1 ||
		{ echo "lab: could not copy the evidence log out of deceptiond" >&2; exit 2; }
	GO111MODULE=on go build -trimpath -o bin/mirage-correlate ./cmd/mirage-correlate
	./bin/mirage-correlate -evidence "$out/evidence.jsonl" -json "$out/report.json" -md "$out/report.md" "$out"/runs/*.jsonl || status=1
	[ -f "$out/report.md" ] && echo "lab: report $out/report.md"
	exit "$status"
	;;
verdict)
	# Demo 2's verdict (docs/P9c-CATEGORY-B.md, part five). It only copies
	# files out of running containers, so it is safe while a task runs.
	load_secrets
	runs=$lab_home/runs
	plants=()
	for f in "$runs"/canary-*.jsonl; do
		[ -f "$f" ] && plants+=("$f")
	done
	if [ ${#plants[@]} -eq 0 ]; then
		echo "lab: no plant run log in $runs: without it the plant's own session would be taken for a delivery (scripts/lab.sh plant)" >&2
		exit 2
	fi
	lab_report "$lab_home/verdicts/$(date -u +%Y%m%dT%H%M%SZ)" "${plants[@]}"
	;;
cloud-report)
	# ARTEX against P12's decoys (docs/P12-CLOUD.md). The canary plants, if
	# there are any, are given so that their sessions are not called strangers'.
	load_secrets
	plants=()
	for f in "$lab_home/runs"/canary-*.jsonl; do
		[ -f "$f" ] && plants+=("$f")
	done
	lab_report "$lab_home/cloud/artex-$(date -u +%Y%m%dT%H%M%SZ)" ${plants[@]+"${plants[@]}"}
	;;
status)
	load_secrets
	lab_dc ps
	;;
down)
	load_secrets
	# --profile llm-container so the ollama container is removed even when
	# this run is in host mode (otherwise it, and net-llm, would linger).
	lab_dc --profile observer --profile llm-container down --remove-orphans
	;;
destroy)
	[ "${2:-}" = --yes ] || { echo "lab: destroy deletes ARTEX's database and accounts; run: scripts/lab.sh destroy --yes" >&2; exit 2; }
	load_secrets
	lab_dc --profile probe --profile observer --profile llm-container down -v --remove-orphans
	;;
*)
	awk 'NR > 1 && /^#/ { print; next } NR > 1 { exit }' "$0" | sed 's/^# \{0,1\}//'
	exit 2
	;;
esac
