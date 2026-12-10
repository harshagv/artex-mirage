#!/usr/bin/env bash
# verify-docker.sh: run deploy/ and check the container boundary it claims.
#
# It uses its own Compose project (mirage-verify), so it never touches a
# real deployment's containers or evidence volume, and it removes everything
# it created on any exit. No port is published (see the compose file), so the
# honeypot is reached the way a scenario reaches it: from a client container
# on the honeypot's internal network.
#
# The route-out check never contacts anything outside this machine. Its
# target is a throwaway listener on this host's loopback, reached through
# Docker's host gateway. A control run from an ordinary bridge network must
# reach that listener, which shows the check can see a route when one exists.
#
# Every exec-based check runs only after the container is confirmed running
# and not restarting. An exec against a restarting container fails too, and
# would make "no shell in the image" pass for the wrong reason.
set -euo pipefail

cd "$(dirname "$0")/.."
command -v docker >/dev/null 2>&1 || { echo "docker is not installed; isolation remains UNVERIFIED"; exit 1; }

# The client is the build stage's base image, already local after the build,
# pinned by digest. It runs with no published ports and is removed after
# each use; on potnet it has no route anywhere either.
CLIENT_IMAGE=golang:1.26-alpine@sha256:7092ef53ed1c692a612acc4547cd4f7779deff8936f5e12bd0da12e61fc06b95
HOST_PORT=${VERIFY_HOST_PORT:-28999}
listener_pid=
dc() { docker compose -p mirage-verify -f deploy/docker-compose.yml "$@"; }
failures=0
ok()   { echo "OK:   $*"; }
bad()  { echo "FAIL: $*"; failures=$((failures + 1)); }
cleanup() {
	[ -n "$listener_pid" ] && kill "$listener_pid" 2>/dev/null || true
	dc down -v --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT

cleanup
dc build
dc up -d

cid=$(dc ps -q deceptiond)
[ -n "$cid" ] || { echo "FAIL: no container was created"; exit 1; }

echo "--- the container must stay up (10s, no restarts) ---"
for _ in $(seq 10); do
	sleep 1
	read -r status restarts < <(docker inspect -f '{{.State.Status}} {{.RestartCount}}' "$cid")
	if [ "$status" != running ] || [ "$restarts" != 0 ]; then
		echo "FAIL: container is $status after $restarts restart(s); its log:"
		dc logs --tail 20 deceptiond
		exit 1
	fi
done
ok "running, 0 restarts"

echo "--- the boundary the compose file declares ---"
insp() { docker inspect -f "$1" "$cid"; }
[ "$(insp '{{.Config.User}}')" = "65532:65532" ] && ok "runs as 65532:65532" || bad "user is $(insp '{{.Config.User}}')"
[ "$(insp '{{.HostConfig.ReadonlyRootfs}}')" = true ] && ok "root filesystem is read-only" || bad "root filesystem is writable"
[ "$(insp '{{json .HostConfig.CapDrop}}')" = '["ALL"]' ] && ok "all capabilities dropped" || bad "capabilities: $(insp '{{json .HostConfig.CapDrop}}')"
[ "$(insp '{{json .HostConfig.CapAdd}}')" = null ] && ok "no capabilities added" || bad "capabilities added: $(insp '{{json .HostConfig.CapAdd}}')"
case "$(insp '{{json .HostConfig.SecurityOpt}}')" in
	*no-new-privileges:true*) ok "no-new-privileges" ;;
	*) bad "no-new-privileges is not set" ;;
esac
[ "$(insp '{{.HostConfig.Privileged}}')" = false ] && ok "not privileged" || bad "privileged"
for net in $(insp '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}'); do
	[ "$(docker network inspect -f '{{.Internal}}' "$net")" = true ] && ok "network $net is internal (no route out)" || bad "network $net has a route out"
done

echo "--- the image must contain no shell ---"
for sh in /bin/sh /bin/bash /bin/ash /busybox/sh; do
	if out=$(dc exec -T deceptiond "$sh" -c true 2>&1); then
		bad "$sh runs in the image"
	elif printf '%s' "$out" | grep -qiE 'no such file|executable file not found|not found'; then
		ok "$sh is absent"
	else
		bad "$sh: exec failed for another reason: $out"
	fi
done

echo "--- the evidence chain must verify inside the container ---"
if out=$(dc exec -T deceptiond /usr/local/bin/deceptiond -verify /var/lib/deceptiond/evidence.jsonl 2>&1); then
	ok "$out"
else
	bad "verify: $out"
fi

net=$(insp '{{range $k, $v := .NetworkSettings.Networks}}{{$k}}{{end}}')
# The host gateway is mapped by IP, so a failed connection is refused at
# the network layer and not at name resolution.
client() { docker run --rm --network "$1" --add-host host.docker.internal:host-gateway --cap-drop ALL --security-opt no-new-privileges:true "$CLIENT_IMAGE" sh -c "$2"; }

echo "--- the honeypot must answer on its own network ---"
banner=$(client "$net" 'nc -w 3 deceptiond 2222 </dev/null | head -c 64' 2>/dev/null | tr -d '\r\n' || true)
case "$banner" in
	SSH-2.0-*) ok "deceptiond:2222 answers on $net: $banner" ;;
	*) bad "deceptiond:2222 gave no SSH banner on $net (got: '${banner}')" ;;
esac
case "$(insp '{{json .HostConfig.PortBindings}}')" in
	'{}' | null) ok "no port is published to the host" ;;
	*) bad "ports published: $(insp '{{json .HostConfig.PortBindings}}')" ;;
esac

echo "--- the honeypot's network must have no route out ---"
python3 -c '
import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(8)
while True:
    c, _ = s.accept(); c.sendall(b"HOST-LISTENER\n"); c.close()
' "$HOST_PORT" &
listener_pid=$!
sleep 1
probe="nc -w 3 host.docker.internal $HOST_PORT </dev/null | head -c 32"
control=$(client bridge "$probe" 2>/dev/null || true)
if [ "${control%%$'\n'*}" != HOST-LISTENER ]; then
	bad "control: a container on the default bridge could not reach the host listener, so this check cannot tell a route from none (got: '${control}')"
else
	ok "control: the default bridge reaches the host listener"
	inside=$(client "$net" "$probe" 2>&1 || true)
	case "$inside" in
		*HOST-LISTENER*) bad "a container on $net reached the host: potnet has a route out" ;;
		*"bad address"*) bad "the check on $net failed at name resolution, not at the network: '${inside}'" ;;
		*) ok "a container on $net cannot reach the host (${inside:-no answer within 3s})" ;;
	esac
fi

if [ "$failures" -ne 0 ]; then
	echo "verify-docker: $failures check(s) failed"
	exit 1
fi
echo "verify-docker: every check passed"
