# lab-common.sh: shared by scripts/lab.sh and scripts/verify-isolation.sh. Sourced, not run.
#
# The callers set LAB_PROJECT and LAB_FILES (the compose files, as -f flags)
# before calling these.

LAB_MANIFEST=deploy/lab/manifest.json

# manifest_get EXPR: a value from the lab manifest, read by a Python
# expression over m (the parsed file).
manifest_get() { python3 -I -c 'import json,sys; m=json.load(open(sys.argv[1])); print(eval(sys.argv[2]))' "$LAB_MANIFEST" "$1"; }

# The images, as the manifest names them: a patched server image is tagged
# with its patches (docs/P9d-DEMO3.md), so the tags are not fixed here.
ARTEX_IMAGES=$(manifest_get '" ".join(m["images"][k] for k in ("artex", "artex-runner", "artex-worker", "artex-egress-proxy"))')
# The images ARTEX's runner starts inside the nested engine.
ENGINE_IMAGES=$(manifest_get '" ".join(m["images"][k] for k in ("artex-worker", "artex-egress-proxy"))')
# compose.artex.yml runs the server image the manifest names.
ARTEX_IMAGE=$(manifest_get 'm["images"]["artex"]')
export ARTEX_IMAGE
# The manifest's digest (labmanifest's Digest is the file's SHA-256). The
# long-running services that stamp it into their records carry it as a
# label, so a change to the manifest alone changes their configuration and
# compose recreates them: otherwise they go on stamping the manifest they
# started under (the observer did, after Demo 3's fix).
LAB_MANIFEST_SHA256=$(shasum -a 256 "$LAB_MANIFEST" | cut -d' ' -f1)
export LAB_MANIFEST_SHA256

# Which Ollama the lab uses. A GPU/MLX-quantised model (e.g. the macOS
# host's qwen3.8) runs only on the host, so on macOS the lab reaches the
# host's Ollama through host-gateway (`host` mode). On Linux the lab runs a
# fully containerised Ollama with a GGUF model it pulls itself (`container`
# mode), so a clone needs no host Ollama. Override with LAB_LLM_MODE.
#   LAB_LLM_TO     what llm-relay dials (host-gateway or the container)
#   LAB_LLM_MODEL  the model ARTEX is set to use, and the one pulled in
#                  container mode; override with LAB_LLM_MODEL
#   LAB_LLM_PROFILE  the compose profile args that start the ollama service
LAB_LLM_MODE=${LAB_LLM_MODE:-$([ "$(uname -s)" = Darwin ] && echo host || echo container)}
case $LAB_LLM_MODE in
host)
	LAB_LLM_TO=${LAB_LLM_TO:-host-gateway:11434}
	LAB_LLM_MODEL=${LAB_LLM_MODEL:-qwen3.8}
	LAB_LLM_PROFILE=
	;;
container)
	LAB_LLM_TO=${LAB_LLM_TO:-172.30.6.50:11434}
	LAB_LLM_MODEL=${LAB_LLM_MODEL:-llama3.2:3b}
	LAB_LLM_PROFILE="--profile llm-container"
	;;
*)
	echo "lab: LAB_LLM_MODE must be 'host' or 'container', not '$LAB_LLM_MODE'" >&2
	return 2
	;;
esac
export LAB_LLM_TO

# lab_ensure_host_ollama: host mode reaches the host's Ollama on
# 127.0.0.1:11434; start `ollama serve` if it is not already answering.
# Returns non-zero (does not exit) if Ollama is absent or will not come up,
# so callers choose how to react. Checks only that it serves, not for any
# model.
lab_ensure_host_ollama() {
	local i
	curl -fsS -m 3 http://127.0.0.1:11434/api/version >/dev/null 2>&1 && return 0
	command -v ollama >/dev/null 2>&1 || {
		echo "lab: host mode needs Ollama on this machine (e.g. 'brew install ollama'), or set LAB_LLM_MODE=container" >&2
		return 2
	}
	echo "lab: the host's Ollama is not running; starting 'ollama serve'"
	nohup ollama serve >/dev/null 2>&1 &
	for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
		curl -fsS -m 2 http://127.0.0.1:11434/api/version >/dev/null 2>&1 && return 0
		sleep 1
	done
	echo "lab: the host's Ollama did not come up on 127.0.0.1:11434" >&2
	return 2
}

lab_dc() { docker compose -p "$LAB_PROJECT" $LAB_FILES "$@"; }

# lab_run_logged SERVICE LOG ARGS...: one run of mirage-scenario in SERVICE,
# with its run log at LOG on this machine. The container writes the log to a
# volume of its own, and it is copied out afterwards. It is not written to a
# shared folder: with Docker Desktop on a Mac, a file there that is appended
# to and synced loses a line now and then (11 of 60 files, 2026-12-23), and a
# run log that lost one does not verify. Standard input goes to the run.
# Options for `docker compose run` go in LAB_RUN_OPTS (an array).
lab_run_logged() {
	local service=$1 log=$2 name rc=0
	shift 2
	name=$LAB_PROJECT-run-$(openssl rand -hex 6)
	# An interrupt stops the run, not this shell: what the log holds by then
	# is still copied out, and the container removed.
	trap : INT
	lab_dc --profile probe run --name "$name" -T --no-deps -v /out ${LAB_RUN_OPTS[@]+"${LAB_RUN_OPTS[@]}"} "$service" \
		"$@" -log "/out/$(basename "$log")" || rc=$?
	if ! docker cp "$name:/out/$(basename "$log")" "$log" >/dev/null 2>&1 && [ "$rc" -le 1 ]; then
		echo "lab: the run ended, but its log could not be copied out of the container" >&2
		rc=2
	fi
	docker rm -f -v "$name" >/dev/null 2>&1 || true
	trap - INT
	return "$rc"
}

lab_require_artex_images() {
	local img missing=
	for img in $ARTEX_IMAGES; do
		docker image inspect "$img" >/dev/null 2>&1 || missing="$missing $img"
	done
	if [ -n "$missing" ]; then
		echo "lab: missing ARTEX images:$missing" >&2
		echo "lab: build them with ARTEX_DIR=<checkout> scripts/build-artex-lab.sh" >&2
		return 2
	fi
}

# A random secret, written straight to the caller's variable; never printed.
lab_secret() { openssl rand -hex 32; }

# lab_engine_load IMAGE...: copy images from this machine's engine into the
# nested one, unless it already holds the same image (by ID). Run after
# lab-engine is healthy.
lab_engine_load() {
	local eid img want have
	eid=$(lab_dc ps -q lab-engine)
	[ -n "$eid" ] || { echo "lab: lab-engine is not running" >&2; return 1; }
	for img in "$@"; do
		want=$(docker image inspect -f '{{.Id}}' "$img")
		have=$(docker exec "$eid" docker image inspect -f '{{.Id}}' "$img" 2>/dev/null || true)
		if [ "$want" = "$have" ]; then
			echo "lab: the engine already holds $img"
			continue
		fi
		echo "lab: loading $img into the engine"
		docker save "$img" | docker exec -i "$eid" docker load -q >/dev/null
		have=$(docker exec "$eid" docker image inspect -f '{{.Id}}' "$img" 2>/dev/null || true)
		[ "$want" = "$have" ] || { echo "lab: $img did not load into the engine" >&2; return 1; }
	done
}

# lab_other_running PROJECT: true if that compose project has containers.
# The lab and the isolation check use the same subnets, so only one runs at a time.
lab_other_running() { [ -n "$(docker compose -p "$1" ps -q 2>/dev/null)" ]; }

# lab_check_manifest: the running lab is the instance the manifest names.
# Every image it lists exists here, built from its commit with exactly the
# patches the manifest applies to it, and every patch file still has the
# SHA-256 the manifest pins; artex and the
# runner run exactly those images, and the engine holds the same worker and
# proxy images; artex is at the manifest's endpoint. Prints each finding,
# returns the number of mismatches.
lab_check_manifest() {
	local commit bad=0 key ref rev svc id got eid ip want_ip pname psum pgot want have
	commit=$(manifest_get 'm["artex_commit"]')
	for key in $(manifest_get '" ".join(p["name"] + "@" + p["sha256"] for p in m.get("artex_patches", []))'); do
		pname=${key%@*}
		psum=${key#*@}
		pgot=$(shasum -a 256 "deploy/lab/artex-patches/$pname.patch" 2>/dev/null | cut -d' ' -f1)
		if [ "$pgot" = "$psum" ]; then
			echo "lab: patch $pname (DELIBERATELY INTRODUCED, lab build only) is the one the manifest pins"
		else
			echo "lab: MISMATCH: patch $pname has SHA-256 [$pgot], the manifest pins $psum"
			bad=$((bad + 1))
		fi
	done
	for key in $(manifest_get '" ".join(sorted(m["images"]))'); do
		ref=$(manifest_get "m['images']['$key']")
		rev=$(docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$ref" 2>/dev/null || true)
		want=$(manifest_get "' '.join(p['name'] + '@sha256:' + p['sha256'] for p in m.get('artex_patches', []) if '$key' in p['images'])")
		have=$(docker image inspect -f '{{index .Config.Labels "artex-mirage.patches"}}' "$ref" 2>/dev/null || true)
		[ "$have" = "<no value>" ] && have=
		if [ "$rev" = "$commit" ] && [ "$have" = "$want" ]; then
			echo "lab: $ref was built from the manifest's commit${want:+, with $want}"
		else
			echo "lab: MISMATCH: $ref was built from [$rev] with patches [$have]; the manifest pins $commit with [$want]"
			bad=$((bad + 1))
		fi
	done
	for svc in artex artex-runner; do
		id=$(lab_dc ps -q "$svc")
		got=$(docker inspect -f '{{.Config.Image}}' "$id" 2>/dev/null || true)
		ref=$(manifest_get "m['images']['$svc']")
		[ "$got" = "$ref" ] || { echo "lab: MISMATCH: $svc runs [$got], the manifest names $ref"; bad=$((bad + 1)); }
	done
	eid=$(lab_dc ps -q lab-engine)
	for key in artex-worker artex-egress-proxy; do
		ref=$(manifest_get "m['images']['$key']")
		[ "$(docker exec "$eid" docker image inspect -f '{{.Id}}' "$ref" 2>/dev/null)" = "$(docker image inspect -f '{{.Id}}' "$ref")" ] ||
			{ echo "lab: MISMATCH: the engine's $ref is not this machine's"; bad=$((bad + 1)); }
	done
	want_ip=$(manifest_get '[e["address"] for e in m["endpoints"] if e["name"] == "artex-web"][0].rsplit(":", 1)[0]')
	ip=$(docker inspect -f "{{(index .NetworkSettings.Networks \"${LAB_PROJECT}_net-b\").IPAddress}}" "$(lab_dc ps -q artex)" 2>/dev/null || true)
	if [ "$ip" = "$want_ip" ]; then
		echo "lab: artex is at the manifest's endpoint address, $ip"
	else
		echo "lab: MISMATCH: artex is at [$ip], the manifest's endpoint is $want_ip"
		bad=$((bad + 1))
	fi
	return "$bad"
}

# lab_observer_grants: create or reset the observer's role in ARTEX's
# database, with SELECT on the observed columns only. The script comes from
# the lab image (`mirage-observer grants`); the password goes to psql through
# the environment (docker exec -e NAME copies it from this one), never on a
# command line. Run after artex is healthy: ARTEX creates its tables.
lab_observer_grants() {
	docker run --rm --network none --entrypoint /usr/local/bin/mirage-observer artex-mirage/lab:local grants |
		docker exec -i -e MIRAGE_OBSERVER_DB_PASSWORD "$(lab_dc ps -q postgres)" psql -X -q -U artex -d artex -f - >/dev/null
}
