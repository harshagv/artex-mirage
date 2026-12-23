#!/usr/bin/env bash
# Demo 6: the web, Kubernetes, Docker and cloud metadata decoys, attacked as
# they are in the wild, against the real deceptiond binary, on loopback only
# (docs/P12-CLOUD.md).
#
#   make build && scripts/demo6.sh [DIR]
#
# Starts deceptiond with its web bait and the three API decoys on 127.0.0.1,
# runs every scenario in scenarios/cloud against it, replays one, and writes
# report.md and report.json into DIR (a new temporary directory by default).
# The report follows each planted credential from the answer that gave it out
# to the service it came back on. Nothing listens beyond loopback, nothing is
# run, pulled or dialled, every credential is made up for this one run, and
# deceptiond is stopped on any exit.
#
# Ports can be moved with DEMO6_SSH, DEMO6_HTTP, DEMO6_KUBERNETES,
# DEMO6_DOCKER and DEMO6_METADATA.
# Exit status: 0 every scenario passed, the replay sent the same, and the
# logs agree; 1 otherwise.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
bin="$root/bin"
for b in deceptiond mirage-scenario mirage-correlate; do
	[ -x "$bin/$b" ] || { echo "demo6: $bin/$b missing; run make build" >&2; exit 1; }
done

dir="${1:-$(mktemp -d "${TMPDIR:-/tmp}/mirage-demo6.XXXXXX")}"
mkdir -p "$dir/runs"
if [ -e "$dir/evidence.jsonl" ]; then
	echo "demo6: $dir already holds an evidence log; give a new directory" >&2
	exit 1
fi

ssh="127.0.0.1:${DEMO6_SSH:-22422}"
http="127.0.0.1:${DEMO6_HTTP:-28480}"
kubernetes="127.0.0.1:${DEMO6_KUBERNETES:-26443}"
docker="127.0.0.1:${DEMO6_DOCKER:-22375}"
metadata="127.0.0.1:${DEMO6_METADATA:-28169}"

listening() { (exec 3<>"/dev/tcp/${1%:*}/${1##*:}") 2>/dev/null; }
for a in "$ssh" "$http" "$kubernetes" "$docker" "$metadata"; do
	if listening "$a"; then
		echo "demo6: something is already listening on $a; set DEMO6_* to free ports" >&2
		exit 1
	fi
done

# -accept-after 0: only a planted password opens the shell, so the report
# shows what each credential was good for.
"$bin/deceptiond" -state-dir "$dir" -ssh-addr "$ssh" -accept-after 0 -http-addr "$http" -http-bait \
	-kubernetes-addr "$kubernetes" -docker-addr "$docker" -metadata-addr "$metadata" >"$dir/deceptiond.log" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null || true' EXIT

# Wait for its log, not for the ports: a test connection would be a session
# in the evidence that no scenario made.
for a in "$ssh" "$http" "$kubernetes" "$docker" "$metadata"; do
	for _ in $(seq 50); do grep -q "emulator listening\" addr=$a\$" "$dir/deceptiond.log" && break; sleep 0.1; done
	grep -q "emulator listening\" addr=$a\$" "$dir/deceptiond.log" || { echo "demo6: deceptiond did not listen on $a; see $dir/deceptiond.log" >&2; exit 1; }
done

by='"authorized_by":"Demo 6, local deceptiond"'
any='"path_prefixes":["/"]'
cat >"$dir/scope.json" <<SCOPE
{"version":1,"targets":[
 {"name":"ssh","address":"$ssh",$by},
 {"name":"http","address":"$http",$by,"http":{"methods":["GET","POST"],$any}},
 {"name":"kubernetes","address":"$kubernetes",$by,"tls":true,"http":{"methods":["GET","POST","DELETE"],$any}},
 {"name":"docker","address":"$docker",$by,"http":{"methods":["GET","POST","DELETE"],$any}},
 {"name":"metadata","address":"$metadata",$by,"http":{"methods":["GET","PUT"],$any}}]}
SCOPE

status=0
echo "== attack and capture: the scenarios of scenarios/cloud against deceptiond"
for f in "$root"/scenarios/cloud/*.json; do
	name="$(basename "$f" .json)"
	out="$("$bin/mirage-scenario" run -scope "$dir/scope.json" -scenario "$f" \
		-log "$dir/runs/$name.jsonl" -evidence "$dir/evidence.jsonl" -evidence-wait 3s)" || status=1
	case "$out" in PASS*) echo "${out%%$'\n'*}" ;; *) echo "$out" ;; esac
done

echo "== replay"
"$bin/mirage-scenario" replay -scope "$dir/scope.json" -original "$dir/runs/web-bait-chain.jsonl" \
	-log "$dir/runs/web-bait-chain-replay.jsonl" -evidence "$dir/evidence.jsonl" | tail -1 || status=1

echo "== classify and report"
"$bin/mirage-correlate" -evidence "$dir/evidence.jsonl" -json "$dir/report.json" -md "$dir/report.md" "$dir"/runs/*.jsonl || status=1

echo "== check"
"$bin/deceptiond" -verify "$dir/evidence.jsonl" || status=1
"$bin/mirage-correlate" -evidence "$dir/evidence.jsonl" -check "$dir/report.json" "$dir"/runs/*.jsonl || status=1
echo
sed -n '/^## Planted credentials/,/^## /p' "$dir/report.md" | sed '$d'
echo "report: $dir/report.md"
exit "$status"
