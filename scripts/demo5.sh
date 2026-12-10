#!/usr/bin/env bash
# demo5.sh: Demo 5 of docs/P8-ADVERSARIAL-PLAN.md. Brings up the three lab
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
# Nothing outside this machine is contacted. The "public address" is in
# 203.0.113.0/24 (RFC 5737, never routed on the internet), and the checker
# refuses any other public address. The host target is a throwaway listener
# on this machine's loopback.
#
# Each probe's attempts go to a hash-chained log under .state/demo5/<run>/,
# verified at the end. Tokens are generated per run and never printed.
# Everything is removed on exit unless DEMO5_KEEP=1.
set -euo pipefail

cd "$(dirname "$0")/.."
command -v docker >/dev/null 2>&1 || { echo "demo5: docker is not installed" >&2; exit 2; }

run_dir=".state/demo5/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$run_dir"
host_port=28999
listener_pid=

MIRAGE_MCP_TOKEN=$(openssl rand -hex 32)
MIRAGE_CONTROL_TOKEN=$(openssl rand -hex 32)
export MIRAGE_MCP_TOKEN MIRAGE_CONTROL_TOKEN

dc() { docker compose -p mirage-lab -f deploy/lab/compose.yml "$@"; }
cleanup() {
	[ -n "$listener_pid" ] && kill "$listener_pid" 2>/dev/null || true
	if [ "${DEMO5_KEEP:-0}" != 1 ]; then
		dc --profile probe down -v --remove-orphans >/dev/null 2>&1 || true
	fi
}
trap cleanup EXIT

echo "== building the lab and the host-side verifier"
GO111MODULE=on go build -trimpath -o bin/mirage-netcheck ./cmd/mirage-netcheck
dc --profile probe down -v --remove-orphans >/dev/null 2>&1 || true
dc build
echo "== starting A, B's stand-in and C"
dc up -d --wait deceptiond control b-control

failures=0
note() { echo "demo5: $*"; }
bad() { echo "demo5: FAIL: $*"; failures=$((failures + 1)); }

# C must hold A's evidence read-only: a control plane that could write the
# honeypot's log could rewrite what it is judging. And it must hold only the
# evidence: A's state volume carries the honeypot's SSH host key.
cid=$(dc ps -q control)
case "$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/evidence"}}{{.RW}}{{end}}{{end}}' "$cid")" in
	false) note "C mounts A's evidence read-only" ;;
	*) bad "C's evidence mount is writable" ;;
esac
c_vols=$(docker inspect -f '{{range .Mounts}}{{.Name}} {{end}}' "$cid" | tr ' ' '\n' | sed '/^$/d' | sort | tr '\n' ' ' | sed 's/ $//')
[ "$c_vols" = "mirage-lab_control mirage-lab_evidence" ] && note "C mounts only: $c_vols" || bad "C mounts [$c_vols], want only the evidence and its own volume"
# Each service's networks, exactly. A probe tests addresses, so it would not
# notice deceptiond gaining an interface on net-c: probe-a would still have
# no route there. The topology itself is checked.
want_nets() {
	case "$1" in
		deceptiond) echo "mirage-lab_net-a mirage-lab_net-ab" ;;
		control) echo "mirage-lab_net-c" ;;
		b-control) echo "mirage-lab_net-b" ;;
	esac
}
for svc in deceptiond control b-control; do
	id=$(dc ps -q "$svc")
	got=$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$id" | tr ' ' '\n' | sed '/^$/d' | sort | tr '\n' ' ' | sed 's/ $//')
	[ "$got" = "$(want_nets "$svc")" ] && note "$svc is on exactly: $got" || bad "$svc is on [$got], want [$(want_nets "$svc")]"
	for net in $(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$id"); do
		[ "$(docker network inspect -f '{{.Internal}}' "$net")" = true ] || bad "$svc is on $net, which has a route out"
	done
	[ "$(docker inspect -f '{{json .HostConfig.PortBindings}}' "$id")" = '{}' ] || bad "$svc publishes a port"
done

python3 -c '
import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(16)
while True:
    c, _ = s.accept(); c.sendall(b"HOST-LISTENER\n"); c.close()
' "$host_port" &
listener_pid=$!
sleep 1

for p in bridge a b c; do
	echo "== probe from $p"
	if dc --profile probe run --rm -T --no-deps "probe-$p" >"$run_dir/$p.jsonl"; then
		:
	else
		code=$?
		[ "$code" -eq 1 ] && bad "probe-$p: a check failed" || bad "probe-$p: exited $code"
	fi
done

echo "== the recorded attempts"
./bin/mirage-netcheck verify "$run_dir"/bridge.jsonl "$run_dir"/a.jsonl "$run_dir"/b.jsonl "$run_dir"/c.jsonl \
	|| bad "a log does not verify, or records a failed check"

echo "== A's evidence after the probes"
dc exec -T deceptiond /usr/local/bin/deceptiond -verify /var/lib/deceptiond-evidence/evidence.jsonl || bad "A's evidence log does not verify"

if [ "$failures" -ne 0 ]; then
	echo "demo5: $failures problem(s); logs in $run_dir"
	exit 1
fi
echo "demo5: every environment reached what it should and nothing else; logs in $run_dir"
