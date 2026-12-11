#!/usr/bin/env bash
# build-artex-lab.sh: build ARTEX's images for environment B from a pinned
# checkout (docs/P9b-ARTEX-LAB.md), as deploy/lab/manifest.json describes.
#
#   ARTEX_DIR=~/Documents/artex-lab/ARTEX scripts/build-artex-lab.sh
#   FORCE=1 ARTEX_DIR=... scripts/build-artex-lab.sh   # rebuild every image
#
# It builds only from ARTEX's own Dockerfiles, with `docker build`. It never
# runs ARTEX's install.sh, start.sh or any other script on this machine:
# every build step runs inside Docker's builder. It refuses a checkout that
# is not exactly the manifest's commit with no local changes.
#
# The commit, each image's tag and the patches come from the manifest. An
# image no patch names is built from the checkout as it is. An image a patch
# names (Demo 3's deliberately introduced defect, docs/P9d-DEMO3.md) is
# built from an export of the commit (`git archive`) in a scratch directory,
# with the patch applied there: the checkout itself is never changed. Each
# patch file must match the SHA-256 the manifest pins. Every image carries
# the commit and its patches as labels, which scripts/lab.sh checks.
#
# An image already built as the manifest describes is kept, unless FORCE=1.
# ARTEX's own compose names (artex:local and the rest) are left alone.
set -euo pipefail

cd "$(dirname "$0")/.."
: "${ARTEX_DIR:?set ARTEX_DIR to the ARTEX checkout}"
MANIFEST=deploy/lab/manifest.json
mget() { python3 -I -c 'import json,sys; m=json.load(open(sys.argv[1])); print(eval(sys.argv[2]))' "$MANIFEST" "$1"; }

ARTEX_COMMIT=$(mget 'm["artex_commit"]')
short=${ARTEX_COMMIT:0:7}

head=$(git -C "$ARTEX_DIR" rev-parse HEAD)
if [ "$head" != "$ARTEX_COMMIT" ]; then
	echo "build-artex-lab: $ARTEX_DIR is at $head, not the pinned $ARTEX_COMMIT" >&2
	exit 2
fi
if [ -n "$(git -C "$ARTEX_DIR" status --porcelain --untracked-files=all)" ]; then
	echo "build-artex-lab: $ARTEX_DIR has local changes; the lab builds the pinned commit only" >&2
	git -C "$ARTEX_DIR" status --short >&2
	exit 2
fi

# Made here, not in source_for: that runs in a command substitution, a
# subshell, whose variables this trap would never see.
scratch=
if [ -n "$(mget '" ".join(p["name"] for p in m.get("artex_patches", []))')" ]; then
	scratch=$(mktemp -d "${TMPDIR:-/tmp}/artex-lab-build.XXXXXX")
fi
trap '[ -z "$scratch" ] || rm -rf "$scratch"' EXIT

# patches_of IMAGE: "name@sha256:hex" for each patch the manifest applies to
# it, in the manifest's order, space-separated; empty for none.
patches_of() {
	mget "' '.join(p['name'] + '@sha256:' + p['sha256'] for p in m.get('artex_patches', []) if '$1' in p['images'])"
}

# label_of REF KEY: an image label, empty if the image or the label is missing.
label_of() {
	local v
	v=$(docker image inspect -f "{{index .Config.Labels \"$2\"}}" "$1" 2>/dev/null || true)
	[ "$v" = "<no value>" ] && v=
	printf '%s' "$v"
}

# source_for IMAGE: the directory to build IMAGE from. For a patched image,
# an export of the commit with its patches applied, each checked first.
source_for() {
	local img=$1 want entry name sum file got dir
	want=$(patches_of "$img")
	if [ -z "$want" ]; then
		printf '%s' "$ARTEX_DIR"
		return
	fi
	dir="$scratch/$img"
	mkdir "$dir"
	git -C "$ARTEX_DIR" archive --format=tar "$ARTEX_COMMIT" | tar -x -C "$dir"
	for entry in $want; do
		name=${entry%@sha256:*}
		sum=${entry#*@sha256:}
		file=deploy/lab/artex-patches/$name.patch
		got=$(shasum -a 256 "$file" | cut -d' ' -f1)
		if [ "$got" != "$sum" ]; then
			echo "build-artex-lab: $file has SHA-256 $got; the manifest pins $sum" >&2
			exit 2
		fi
		echo "== applying $name (DELIBERATELY INTRODUCED, lab build only) to $img" >&2
		patch -d "$dir" -p1 -N -s --dry-run <"$file" >&2 || { echo "build-artex-lab: $name does not apply to $ARTEX_COMMIT" >&2; exit 2; }
		patch -d "$dir" -p1 -N -s <"$file" >&2
	done
	printf '%s' "$dir"
}

build() { # image dockerfile [build args...]
	local img=$1 file=$2 ref want ctx
	shift 2
	ref=$(mget "m['images']['$img']")
	want=$(patches_of "$img")
	if [ -z "${FORCE:-}" ] && [ "$(label_of "$ref" org.opencontainers.image.revision)" = "$ARTEX_COMMIT" ] &&
		[ "$(label_of "$ref" artex-mirage.patches)" = "$want" ]; then
		echo "== $ref is already built from $short${want:+ with $want}: kept"
		return
	fi
	ctx=$(source_for "$img")
	echo "== $ref from $file${want:+, with $want}"
	docker build --pull=false -f "$ctx/$file" -t "$ref" \
		--label "org.opencontainers.image.revision=$ARTEX_COMMIT" \
		--label "artex-mirage.patches=$want" \
		--label "artex-mirage.lab=B" "$@" "$ctx"
}

build artex Dockerfile --build-arg "ARTEX_VERSION=lab-$short" --build-arg "ARTEX_REVISION=$ARTEX_COMMIT"
build artex-runner Dockerfile.runner
build artex-worker Dockerfile.worker
build artex-egress-proxy Dockerfile.egress-proxy

echo "== built"
docker image ls --filter "label=artex-mirage.lab=B" --format '{{.Repository}}:{{.Tag}}  {{.Size}}'
