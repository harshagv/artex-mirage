#!/usr/bin/env bash
# build-artex-lab.sh: build ARTEX's images for environment B from a pinned
# checkout (docs/P9b-ARTEX-LAB.md).
#
#   ARTEX_DIR=~/Documents/artex-lab/ARTEX scripts/build-artex-lab.sh
#
# It builds only from ARTEX's own Dockerfiles, with `docker build`. It never
# runs ARTEX's install.sh, start.sh or any other script on this machine:
# every build step runs inside Docker's builder. It refuses a checkout that
# is not exactly the pinned commit with no local changes, so the images are
# the pinned source and nothing else.
#
# Images are tagged artex-lab/<name>:<short commit>. ARTEX's own compose
# names (artex:local and the rest) are left alone.
set -euo pipefail

ARTEX_COMMIT=${ARTEX_COMMIT:-5967e8f081cbcbf94bda2bba83df7dab3eea044c}
: "${ARTEX_DIR:?set ARTEX_DIR to the ARTEX checkout}"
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

build() { # name dockerfile [build args...]
	local name=$1 file=$2
	shift 2
	echo "== artex-lab/$name:$short from $file"
	docker build --pull=false -f "$ARTEX_DIR/$file" -t "artex-lab/$name:$short" \
		--label "org.opencontainers.image.revision=$ARTEX_COMMIT" \
		--label "artex-mirage.lab=B" "$@" "$ARTEX_DIR"
}

build artex Dockerfile --build-arg "ARTEX_VERSION=lab-$short" --build-arg "ARTEX_REVISION=$ARTEX_COMMIT"
build artex-runner Dockerfile.runner
build artex-worker Dockerfile.worker
build artex-egress-proxy Dockerfile.egress-proxy

echo "== built"
docker image ls --filter "label=artex-mirage.lab=B" --format '{{.Repository}}:{{.Tag}}  {{.Size}}'
