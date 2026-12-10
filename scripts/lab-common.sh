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
