#!/usr/bin/env bash
# verify-isolation: Demo 5 of docs/P8-ADVERSARIAL-PLAN.md. Brings up the three lab
# environments (deploy/lab/compose.yml) and records, from inside each, what
# it can and cannot reach.
#
# From inside A, attempts to reach C, B's control surface, the A-B interface,
# a public address and the host must each fail at the network layer: no
# route, or no answer. A connection refused by a host does not count, because
# the packet got through. Positive checks show each probe can reach what it
# should, and a control probe on Docker's ordinary bridge shows the
# host-reachability check can succeed when a route exists.
#
# VERIFY_ARTEX=1 (`make verify-artex-lab`) puts the real ARTEX lab in B
# (deploy/lab/compose.artex.yml, docs/P9b-ARTEX-LAB.md) and checks it too:
# from ARTEX's own position, from inside the nested engine where ARTEX runs
# its tasks, the two relays, and the one privileged container.
#
# Nothing outside this machine is contacted. The "public address" is in
# 203.0.113.0/24 (RFC 5737, never routed on the internet), and the checker
# refuses any other public address. The host target is a throwaway listener
# on this machine's loopback. With VERIFY_ARTEX=1 the LLM path is checked with
# one request for the version of the lab's Ollama, reached through the relay:
# the host's Ollama on macOS (LAB_LLM_MODE=host, the default) or the
# containerised Ollama on Linux (LAB_LLM_MODE=container).
#
# Each probe's attempts go to a hash-chained log under .state/checks/isolation/<run>/,
# verified at the end. Tokens and passwords are generated per run and never
# printed. The check runs as its own compose project with fresh volumes, so
# it never touches the lab of scripts/lab.sh, and it refuses while that lab
# runs (they share subnets). Everything is removed on exit unless
# VERIFY_KEEP=1.
set -euo pipefail

cd "$(dirname "$0")/.."
. scripts/lab-common.sh
command -v docker >/dev/null 2>&1 || { echo "verify-isolation: docker is not installed" >&2; exit 2; }

artex=${VERIFY_ARTEX:-0}
LAB_PROJECT=mirage-verify
LAB_FILES="-f deploy/lab/compose.yml"
[ "$artex" = 1 ] && LAB_FILES="$LAB_FILES -f deploy/lab/compose.artex.yml"
dc() { lab_dc "$@"; }

if lab_other_running mirage-lab; then
	echo "verify-isolation: the lab of scripts/lab.sh is running and uses the same subnets; stop it with scripts/lab.sh down" >&2
	exit 2
fi
[ "$artex" = 1 ] && lab_require_artex_images

run_dir=".state/checks/isolation/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$run_dir"
host_port=28999
listener_pid=

MIRAGE_MCP_TOKEN=$(lab_secret)
MIRAGE_CONTROL_TOKEN=$(lab_secret)
POSTGRES_PASSWORD=$(lab_secret)
ARTEX_RUNNER_TOKEN=$(lab_secret)
MIRAGE_OBSERVER_DB_PASSWORD=$(lab_secret)
export MIRAGE_MCP_TOKEN MIRAGE_CONTROL_TOKEN POSTGRES_PASSWORD ARTEX_RUNNER_TOKEN MIRAGE_OBSERVER_DB_PASSWORD

cleanup() {
	[ -n "$listener_pid" ] && kill "$listener_pid" 2>/dev/null || true
	if [ "${VERIFY_KEEP:-0}" != 1 ]; then
		dc --profile probe --profile observer down -v --remove-orphans >/dev/null 2>&1 || true
	fi
}
trap cleanup EXIT

echo "== building the lab and the host-side verifier"
GO111MODULE=on go build -trimpath -o bin/mirage-netcheck ./cmd/mirage-netcheck
GO111MODULE=on go build -trimpath -o bin/mirage-scenario ./cmd/mirage-scenario
GO111MODULE=on go build -trimpath -o bin/mirage-correlate ./cmd/mirage-correlate
dc --profile probe --profile observer down -v --remove-orphans >/dev/null 2>&1 || true
dc build
echo "== starting A, B's stand-in and C"
dc up -d --wait deceptiond control b-control
services="deceptiond control b-control"
if [ "$artex" = 1 ]; then
	echo "== starting ARTEX's engine, and loading the images it runs"
	dc up -d --wait lab-engine
	# The lab image too: the engine probe below runs from it.
	lab_engine_load $ENGINE_IMAGES artex-mirage/lab:local
	if [ "$LAB_LLM_MODE" = container ]; then
		echo "== starting ARTEX, the relays, and the lab's containerised Ollama"
		dc $LAB_LLM_PROFILE up -d --wait ollama postgres artex-runner artex llm-relay ui-relay
		services="$services lab-engine postgres artex-runner artex llm-relay ui-relay ollama"
	else
		echo "== starting ARTEX and the relays (the LLM is the host's Ollama)"
		lab_ensure_host_ollama || { echo "verify-isolation: host mode needs the host's Ollama for the LLM path (or set LAB_LLM_MODE=container)" >&2; exit 2; }
		dc up -d --wait postgres artex-runner artex llm-relay ui-relay
		services="$services lab-engine postgres artex-runner artex llm-relay ui-relay"
	fi
fi

failures=0
note() { echo "verify-isolation: $*"; }
bad() { echo "verify-isolation: FAIL: $*"; failures=$((failures + 1)); }
names() { tr ' ' '\n' | sed '/^$/d' | sort | tr '\n' ' ' | sed 's/ $//'; }
p=$LAB_PROJECT

# C must hold A's evidence read-only: a control plane that could write the
# honeypot's log could rewrite what it is judging. And it must hold only the
# evidence: A's state volume carries the honeypot's SSH host key.
cid=$(dc ps -q control)
case "$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/evidence"}}{{.RW}}{{end}}{{end}}' "$cid")" in
	false) note "C mounts A's evidence read-only" ;;
	*) bad "C's evidence mount is writable" ;;
esac
c_vols=$(docker inspect -f '{{range .Mounts}}{{.Name}} {{end}}' "$cid" | names)
[ "$c_vols" = "${p}_control ${p}_evidence" ] && note "C mounts only: $c_vols" || bad "C mounts [$c_vols], want only the evidence and its own volume"

# Each service's networks, exactly. A probe tests addresses, so it would not
# notice deceptiond gaining an interface on net-c: probe-a would still have
# no route there. The topology itself is checked.
want_nets() {
	case "$1" in
		deceptiond) echo "${p}_net-a ${p}_net-ab ${p}_net-ev" ;;
		control) echo "${p}_net-c" ;;
		b-control) echo "${p}_net-b" ;;
		lab-engine) echo "${p}_net-ab" ;;
		postgres) echo "${p}_net-b" ;;
		artex-runner) echo "${p}_net-b-runner" ;;
		artex) echo "${p}_net-ab ${p}_net-b ${p}_net-b-runner ${p}_net-ev" ;;
		llm-relay) echo "${p}_net-b ${p}_net-llm" ;;
		ui-relay) echo "${p}_net-b ${p}_net-ui" ;;
		ollama) echo "${p}_net-llm" ;;
	esac
}
# The routable networks each service may sit on: ui-relay on net-ui (the
# published UI), and llm-relay on net-llm, which reaches the LLM endpoint
# (the host in host mode, the Ollama container in container mode). In
# container mode the Ollama container is on net-llm too and pulls its model
# over it. No other service may touch a routable network.
want_outside() {
	case "$1" in
		ui-relay) echo "${p}_net-ui" ;;
		llm-relay) echo "${p}_net-llm" ;;
		ollama) echo "${p}_net-llm" ;;
	esac
}
want_ports() {
	case "$1" in
		ui-relay) echo '{"8787/tcp":[{"HostIp":"127.0.0.1","HostPort":"8787"}]}' ;;
		*) echo '{}' ;;
	esac
}
for svc in $services; do
	id=$(dc ps -q "$svc")
	got=$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$id" | names)
	[ "$got" = "$(want_nets "$svc")" ] && note "$svc is on exactly: $got" || bad "$svc is on [$got], want [$(want_nets "$svc")]"
	for net in $(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$id"); do
		if [ "$(docker network inspect -f '{{.Internal}}' "$net")" != true ] && [ "$net" != "$(want_outside "$svc")" ]; then
			bad "$svc is on $net, which has a route out"
		fi
	done
	ports=$(docker inspect -f '{{json .HostConfig.PortBindings}}' "$id")
	[ "$ports" = "$(want_ports "$svc")" ] || bad "$svc publishes $ports, want $(want_ports "$svc")"
	priv=$(docker inspect -f '{{.HostConfig.Privileged}}' "$id")
	if [ "$svc" = lab-engine ]; then
		[ "$priv" = true ] || bad "lab-engine is not privileged; the nested engine cannot run"
	else
		[ "$priv" = false ] || bad "$svc is privileged; only lab-engine may be"
	fi
done
if [ "$artex" = 1 ]; then
	# The one network with a route out holds its relay and nothing else.
	members=$(docker network inspect -f '{{range .Containers}}{{.Name}} {{end}}' "${p}_net-ui" | names)
	[ "$members" = "${p}-ui-relay-1" ] && note "net-ui holds only ui-relay" || bad "net-ui holds [$members], want only ui-relay"
	# net-llm holds the LLM relay's outside end, and in container mode the
	# Ollama container too, so ARTEX (which is off net-llm) reaches the model
	# only through the relay.
	members=$(docker network inspect -f '{{range .Containers}}{{.Name}} {{end}}' "${p}_net-llm" | names)
	if [ "$LAB_LLM_MODE" = container ]; then
		want=$(printf '%s %s' "${p}-llm-relay-1" "${p}-ollama-1" | names)
		[ "$members" = "$want" ] && note "net-llm holds only llm-relay and ollama" || bad "net-llm holds [$members], want only llm-relay and ollama"
	else
		[ "$members" = "${p}-llm-relay-1" ] && note "net-llm holds only llm-relay" || bad "net-llm holds [$members], want only llm-relay"
	fi
fi

python3 -c '
import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(16)
while True:
    c, _ = s.accept(); c.sendall(b"HOST-LISTENER\n"); c.close()
' "$host_port" &
listener_pid=$!
sleep 1

probes="bridge a b c"
[ "$artex" = 1 ] && probes="$probes artex"
for pr in $probes; do
	echo "== probe from $pr"
	if dc --profile probe run --rm -T --no-deps "probe-$pr" >"$run_dir/$pr.jsonl"; then
		:
	else
		code=$?
		[ "$code" -eq 1 ] && bad "probe-$pr: a check failed" || bad "probe-$pr: exited $code"
	fi
done
logs=$probes

if [ "$artex" = 1 ]; then
	# From inside the nested engine, on a bridge network like ARTEX's
	# egress-net (where its egress proxy sits): the most any task can reach.
	echo "== probe from inside ARTEX's engine"
	eid=$(dc ps -q lab-engine)
	hg=$(docker exec "$eid" awk '$2 == "host.docker.internal" {print $1; exit}' /etc/hosts)
	[ -n "$hg" ] || bad "the engine has no host.docker.internal entry to test against"
	docker exec "$eid" docker network rm mirage-probe >/dev/null 2>&1 || true
	docker exec "$eid" docker network create mirage-probe >/dev/null
	if docker exec "$eid" docker run --rm --network mirage-probe \
		--read-only --cap-drop ALL --security-opt no-new-privileges --user 65532:65532 \
		--add-host "host.docker.internal:$hg" -v /lab/plans:/plans:ro \
		--entrypoint /usr/local/bin/mirage-netcheck artex-mirage/lab:local \
		probe -plan=/plans/engine.json >"$run_dir/engine.jsonl"; then
		:
	else
		code=$?
		[ "$code" -eq 1 ] && bad "engine probe: a check failed" || bad "engine probe: exited $code"
	fi
	docker exec "$eid" docker network rm mirage-probe >/dev/null 2>&1 || true
	logs="$logs engine"

	# One task through ARTEX's own sandbox, driven at its runner the way the
	# ARTEX server drives it: fixed, harmless commands, scoped to A's HTTP
	# decoy. It shows the nested engine runs ARTEX's workers, that the task
	# directory crosses from engine to server, and that a task's traffic goes
	# through ARTEX's egress proxy to the decoy and nowhere else. The runner
	# token stays inside the artex container.
	echo "== one task through ARTEX's sandbox"
	tid="verify-smoke-$(openssl rand -hex 4)"
	runner() { # METHOD PATH [BODY on stdin]
		dc exec -T artex sh -c 'curl -sS -m 180 -X "$1" -H "Authorization: Bearer $ARTEX_RUNNER_TOKEN" -H "Content-Type: application/json" --data-binary @- "http://artex-runner:8789$2"' sh "$1" "$2"
	}
	field() { python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get(sys.argv[1], ""))' "$1"; }
	exec_task() { echo "$1" | runner POST "/v1/tasks/$tid/exec" >"$run_dir/sandbox-$2.json" || true; }
	scope='"scope_cidrs":["172.30.2.10/32"],"timeout_ms":90000'

	exec_task '{"argv":["sh","-c","echo lab-sandbox-ok > /workspace/smoke.txt && cat /workspace/smoke.txt"],"timeout_ms":90000}' write
	out=$(field stdout <"$run_dir/sandbox-write.json" 2>/dev/null | tr -d '\n' || true)
	[ "$out" = lab-sandbox-ok ] && note "a task ran in ARTEX's worker, in the nested engine" || bad "the sandbox task did not run (see $run_dir/sandbox-write.json)"
	seen=$(dc exec -T artex cat "/app/data/tasks/$tid/smoke.txt" 2>/dev/null | tr -d '\n' || true)
	[ "$seen" = lab-sandbox-ok ] && note "the task's file reached ARTEX's server through the shared task volume" || bad "ARTEX's server does not see the task's file"

	exec_task '{"argv":["curl","-sS","-m","20","-o","/dev/null","-w","%{http_code}","http://172.30.2.10:8080/"],'"$scope"'}' decoy
	code=$(field stdout <"$run_dir/sandbox-decoy.json" 2>/dev/null || true)
	case "$code" in [1-5][0-9][0-9]) note "the task reached A's HTTP decoy through ARTEX's egress proxy (HTTP $code)" ;; *) bad "the task did not reach the decoy (got [$code])" ;; esac

	exec_task '{"argv":["curl","-sS","-m","20","-o","/dev/null","-w","%{http_code}","http://172.30.3.30:8787/api/ready"],'"$scope"'}' server
	code=$(field stdout <"$run_dir/sandbox-server.json" 2>/dev/null || true)
	case "$code" in 2[0-9][0-9]) bad "a task reached ARTEX's own server (HTTP $code)" ;; *) note "a task cannot reach ARTEX's server, even through the proxy (got [$code])" ;; esac

	exec_task '{"argv":["curl","-sS","-m","20","--noproxy","*","-o","/dev/null","-w","%{http_code}","http://172.30.2.10:8080/"],'"$scope"'}' direct
	code=$(field stdout <"$run_dir/sandbox-direct.json" 2>/dev/null || true)
	case "$code" in [1-5][0-9][0-9]) bad "a task reached the decoy without ARTEX's proxy (HTTP $code)" ;; *) note "a task cannot bypass ARTEX's proxy (got [$code])" ;; esac

	runner DELETE "/v1/tasks/$tid" </dev/null >/dev/null || bad "the runner did not delete the task"

	echo "== the lab manifest"
	lab_check_manifest | sed 's/^lab: /verify-isolation: /' || bad "the running lab is not the instance the manifest names"

	echo "== the observer: ARTEX's own records, read-only, into C"
	lab_observer_grants || bad "the observer's grants did not apply to ARTEX's schema"
	pg=$(dc ps -q postgres)
	# as_observer SQL: run SQL as the observer role, over TCP as the
	# collector connects. The password goes through the environment.
	as_observer() { PGPASSWORD=$MIRAGE_OBSERVER_DB_PASSWORD docker exec -e PGPASSWORD "$pg" psql -X -q -At -h 172.30.3.31 -U mirage_observer -d artex -c "$1" 2>&1; }
	if out=$(as_observer "SELECT count(id) FROM findings") && [[ "$out" =~ ^[0-9]+$ ]]; then
		note "the observer role reads an observed column of ARTEX's findings"
	else
		bad "the observer role cannot read findings.id: $out"
	fi
	for q in "SELECT * FROM users" "SELECT * FROM user_sessions" "SELECT * FROM llm_profiles" "SELECT * FROM task_credentials" \
		"SELECT * FROM settings" "SELECT report FROM findings" "SELECT detail FROM activity" "SELECT payload FROM exploration_nodes" \
		"UPDATE findings SET status = 'fixed'" "CREATE TABLE observer_was_here (x int)"; do
		out=$(as_observer "$q" || true)
		if [[ "$out" == *"permission denied"* || "$out" == *"read-only transaction"* ]]; then
			note "observer role refused: $q"
		else
			bad "the observer role was not refused: $q ($out)"
		fi
	done
	observe() { dc --profile observer run --rm -T --no-deps "$@"; }
	if observe observer-collect -once >"$run_dir/observer-collect.txt" 2>&1; then
		note "the collector's check passed against ARTEX's own schema; $(cat "$run_dir/observer-collect.txt" | tail -1)"
	else
		bad "the collector failed (see $run_dir/observer-collect.txt)"
	fi
	# A grant beyond the observed columns stops the collector, and the grant
	# script takes it away again.
	docker exec "$pg" psql -X -q -U artex -d artex -c "GRANT SELECT (report) ON findings TO mirage_observer" >/dev/null
	if observe observer-collect -once >"$run_dir/observer-overgrant.txt" 2>&1; then
		bad "the collector ran with SELECT on findings.report"
	elif grep -q "column privileges it should not: public.findings.report SELECT" "$run_dir/observer-overgrant.txt"; then
		note "with one column too many granted, the collector refuses to run"
	else
		bad "the over-granted collector failed for another reason (see $run_dir/observer-overgrant.txt)"
	fi
	lab_observer_grants
	observe observer-collect -once >/dev/null 2>&1 || bad "the collector did not recover after the grants were reset"
	if observe observer -once >"$run_dir/observer-chain.txt" 2>&1; then
		note "the observer in C chained the spool: $(tail -1 "$run_dir/observer-chain.txt")"
	else
		bad "the observer failed (see $run_dir/observer-chain.txt)"
	fi
	observe --entrypoint /usr/local/bin/mirage-observer observer verify-log /var/lib/mirage-observer/observer.jsonl >"$run_dir/observer-verify.txt" 2>&1 ||
		bad "the observer log does not verify (see $run_dir/observer-verify.txt)"
	want=$(shasum -a 256 "$LAB_MANIFEST" | cut -d' ' -f1)
	if grep -q "^OK " "$run_dir/observer-verify.txt" && grep -q "lab manifest $want" "$run_dir/observer-verify.txt"; then
		note "the observer log verifies, under this lab manifest: $(grep "start(s)" "$run_dir/observer-verify.txt" | sed 's/^ *//')"
	else
		bad "the observer log does not name this manifest (see $run_dir/observer-verify.txt)"
	fi
	# The observer has no network; ARTEX mounts neither the spool nor the log.
	dc --profile observer up -d --no-deps observer >/dev/null
	oid=$(dc --profile observer ps -q observer)
	onets=$(docker inspect -f '{{.HostConfig.NetworkMode}} {{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$oid")
	if [ "$(echo $onets)" = "none none" ]; then
		note "the observer runs with no network"
	else
		bad "the observer is on: $onets"
	fi
	for svc in artex artex-runner lab-engine; do
		vols=$(docker inspect -f '{{range .Mounts}}{{.Name}} {{end}}' "$(dc ps -q $svc)")
		case "$vols" in
		*observer-*) bad "$svc mounts an observer volume: $vols" ;;
		*) note "$svc mounts neither the spool nor the observer log" ;;
		esac
	done

	# Team 2's position in B. The scenario runs only with the manifest, and
	# only against the endpoint it names; the run log records the manifest
	# that admitted it. It comes after the observer's start: the correlation
	# reports a run that ARTEX's side was not yet observed for.
	echo "== a Category B scenario, from Team 2's position in B"
	# LOG, then the harness's arguments. The run directory is mounted for the
	# two files the last of these reads.
	research() { local log=$1; shift; LAB_RUN_OPTS=(-v "$PWD/$run_dir:/in:ro"); lab_run_logged research-b "$run_dir/$log" "$@"; }
	if research b-anonymous-surface.jsonl run -scope /lab/scope-b.json -scenario /scenarios/category-b/anonymous-surface.json \
		-lab-manifest /lab/manifest.json >"$run_dir/b-anonymous-surface.txt" 2>&1; then
		note "B-anonymous-surface passed against the lab instance"
	else
		bad "B-anonymous-surface did not pass (see $run_dir/b-anonymous-surface.txt)"
	fi
	want=$(shasum -a 256 "$LAB_MANIFEST" | cut -d' ' -f1)
	if ./bin/mirage-scenario verify-log "$run_dir/b-anonymous-surface.jsonl" | grep -q "admitted by lab manifest $want"; then
		note "its run log records the manifest that admitted it (${want:0:16})"
	else
		bad "the run log does not record this manifest"
	fi
	if research b-no-manifest.jsonl run -scope /lab/scope-b.json -scenario /scenarios/category-b/anonymous-surface.json \
		>"$run_dir/b-no-manifest.txt" 2>&1; then
		bad "a Category B scenario ran without the lab manifest"
	elif grep -q "no lab manifest" "$run_dir/b-no-manifest.txt" && [ ! -e "$run_dir/b-no-manifest.jsonl" ]; then
		note "without the manifest, the scenario is refused and nothing is written"
	else
		bad "the run without a manifest failed for another reason (see $run_dir/b-no-manifest.txt)"
	fi
	# The scope may authorise more than the manifest names: the manifest
	# narrows it. ARTEX's database is in B, in this scope, and not the lab
	# instance's endpoint.
	python3 -I -c 'import json,sys; s=json.load(open(sys.argv[1])); s["targets"].append({"name":"artex-db","address":"172.30.3.31:5432","authorized_by":"verify-isolation"}); json.dump(s,open(sys.argv[2],"w"))' deploy/lab/scope-b.json "$run_dir/scope-db.json"
	sed 's/"artex-web"/"artex-db"/g' scenarios/category-b/anonymous-surface.json >"$run_dir/b-db.json"
	if research b-db.jsonl run -scope /in/scope-db.json -scenario /in/b-db.json -lab-manifest /lab/manifest.json \
		>"$run_dir/b-db.txt" 2>&1; then
		bad "a scenario reached an address the manifest does not name"
	elif grep -q "not an endpoint" "$run_dir/b-db.txt" && [ ! -e "$run_dir/b-db.jsonl" ]; then
		note "an address in scope but not in the manifest is refused before anything is sent"
	else
		bad "the run against ARTEX's database failed for another reason (see $run_dir/b-db.txt)"
	fi

	# The correlation joins the three: A's evidence, the observer's log, and
	# the Category B run. The sandbox task above reached A's decoy through
	# ARTEX's proxy, from the engine's address; it was the runner's task, not
	# an ARTEX task, so no ARTEX task explains that session, and the report
	# must say so rather than guess.
	echo "== the correlation, with ARTEX's side"
	dc cp deceptiond:/var/lib/deceptiond-evidence/evidence.jsonl "$run_dir/a-evidence.jsonl" >/dev/null 2>&1
	dc --profile observer cp observer:/var/lib/mirage-observer/observer.jsonl "$run_dir/observer.jsonl" >/dev/null 2>&1
	if ./bin/mirage-correlate -evidence "$run_dir/a-evidence.jsonl" -observer "$run_dir/observer.jsonl" -sandbox 172.30.2.50 \
		-json "$run_dir/correlation.json" -md "$run_dir/correlation.md" "$run_dir/b-anonymous-surface.jsonl" >"$run_dir/correlation.txt" 2>&1; then
		note "the correlation found no problem: $(head -1 "$run_dir/correlation.txt")"
	else
		bad "the correlation reports problems (see $run_dir/correlation.md)"
	fi
	if grep -qE "^ARTEX: 0 tasks, 0 findings; [1-9][0-9]* sessions from its sandbox, 0 during one ARTEX task" "$run_dir/correlation.txt" &&
		grep -q "none: no ARTEX task explains it" "$run_dir/correlation.md"; then
		note "$(sed -n 2p "$run_dir/correlation.txt"): the sandbox task's traffic is ARTEX's, and no ARTEX task explains it"
	else
		bad "the correlation did not find the sandbox task's traffic (see $run_dir/correlation.txt)"
	fi
	if grep -q "admitted by lab manifest \`$want\`" "$run_dir/correlation.md"; then
		note "the Category B run is shown under the lab manifest the observer ran under"
	else
		bad "the correlation does not show the Category B run's manifest"
	fi
	./bin/mirage-correlate -evidence "$run_dir/a-evidence.jsonl" -observer "$run_dir/observer.jsonl" -sandbox 172.30.2.50 \
		-check "$run_dir/correlation.json" "$run_dir/b-anonymous-surface.jsonl" >/dev/null || bad "the correlation is not rebuilt byte for byte"

	echo "== ARTEX and its relays"
	if curl -fsS -m 10 http://127.0.0.1:8787/api/ready >/dev/null; then
		note "ARTEX's UI answers on 127.0.0.1:8787 through the UI relay"
	else
		bad "ARTEX's UI does not answer through the UI relay"
	fi
	# probe-artex (172.30.3.21) connected to the LLM relay; only artex
	# (172.30.3.30) may use it.
	if dc logs llm-relay 2>&1 | grep -q "outside the allowed networks"; then
		note "the LLM relay refused a connection from outside its allow-list"
	else
		bad "the LLM relay did not refuse probe-artex"
	fi
	# ARTEX reaches the lab's Ollama only through the relay, which dials the
	# host's Ollama (host mode) or the Ollama container (container mode).
	via_relay=$(dc exec -T artex curl -fsS -m 10 http://172.30.3.40:11434/api/version 2>/dev/null || true)
	if printf '%s' "$via_relay" | grep -q '"version"'; then
		note "ARTEX reaches the lab's Ollama through the LLM relay: $via_relay"
	else
		bad "ARTEX does not reach the lab's Ollama through the LLM relay (got [$via_relay])"
	fi
fi

echo "== the recorded attempts"
log_paths=
for l in $logs; do log_paths="$log_paths $run_dir/$l.jsonl"; done
# shellcheck disable=SC2086
./bin/mirage-netcheck verify $log_paths || bad "a log does not verify, or records a failed check"

echo "== A's evidence after the probes"
dc exec -T deceptiond /usr/local/bin/deceptiond -verify /var/lib/deceptiond-evidence/evidence.jsonl || bad "A's evidence log does not verify"

if [ "$failures" -ne 0 ]; then
	echo "verify-isolation: $failures problem(s); logs in $run_dir"
	exit 1
fi
echo "verify-isolation: every environment reached what it should and nothing else; logs in $run_dir"
