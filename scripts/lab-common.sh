# lab-common.sh: shared by scripts/lab.sh and scripts/demo5.sh. Sourced, not run.
#
# The callers set LAB_PROJECT and LAB_FILES (the compose files, as -f flags)
# before calling these.

ARTEX_TAG=5967e8f
ARTEX_IMAGES="artex-lab/artex:$ARTEX_TAG artex-lab/artex-runner:$ARTEX_TAG artex-lab/artex-worker:$ARTEX_TAG artex-lab/artex-egress-proxy:$ARTEX_TAG"
# The images ARTEX's runner starts inside the nested engine.
ENGINE_IMAGES="artex-lab/artex-worker:$ARTEX_TAG artex-lab/artex-egress-proxy:$ARTEX_TAG"

lab_dc() { docker compose -p "$LAB_PROJECT" $LAB_FILES "$@"; }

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
# The lab and the demo use the same subnets, so only one runs at a time.
lab_other_running() { [ -n "$(docker compose -p "$1" ps -q 2>/dev/null)" ]; }

LAB_MANIFEST=deploy/lab/manifest.json

# manifest_get EXPR: a value from the lab manifest, read by a Python
# expression over m (the parsed file).
manifest_get() { python3 -I -c 'import json,sys; m=json.load(open(sys.argv[1])); print(eval(sys.argv[2]))' "$LAB_MANIFEST" "$1"; }

# lab_check_manifest: the running lab is the instance the manifest names.
# Every image it lists exists here, built from its commit; artex and the
# runner run exactly those images, and the engine holds the same worker and
# proxy images; artex is at the manifest's endpoint. Prints each finding,
# returns the number of mismatches.
lab_check_manifest() {
	local commit bad=0 key ref rev svc id got eid ip want_ip
	commit=$(manifest_get 'm["artex_commit"]')
	for key in $(manifest_get '" ".join(sorted(m["images"]))'); do
		ref=$(manifest_get "m['images']['$key']")
		rev=$(docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$ref" 2>/dev/null || true)
		if [ "$rev" = "$commit" ]; then
			echo "lab: $ref was built from the manifest's commit"
		else
			echo "lab: MISMATCH: $ref was built from [$rev], the manifest pins $commit"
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
