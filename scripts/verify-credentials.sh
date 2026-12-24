#!/usr/bin/env bash
# verify-credentials: is each planted credential followed from the decoy that
# gave it out to the one it is used on? Run it after a build or an upgrade. It
# attacks the web, Kubernetes, Docker and cloud metadata decoys as they are in
# the wild, on the real deceptiond binary, on loopback only, and never touches
# the evidence of a honeypot in use. (Demo 6, docs/P12-CLOUD.md.)
#
#   make build && scripts/verify-credentials.sh [DIR]
#
# Starts deceptiond with its web bait and the three API decoys on 127.0.0.1,
# runs every scenario in scenarios/cloud against it, replays one, and writes
# report.md and report.json into DIR (by default a new dated directory in
# .state/checks/credentials, which `latest` then names).
# The report follows each planted credential from the answer that gave it out
# to the service it came back on. Nothing listens beyond loopback, nothing is
# run, pulled or dialled, every credential is made up for this one run, and
# deceptiond is stopped on any exit.
#
# Ports can be moved with VERIFY_SSH, VERIFY_HTTP, VERIFY_KUBERNETES,
# VERIFY_DOCKER and VERIFY_METADATA.
# Exit status: 0 every scenario passed, the replay sent the same, and the
# logs agree; 1 otherwise.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
bin="$root/bin"
for b in deceptiond mirage-scenario mirage-correlate; do
	[ -x "$bin/$b" ] || { echo "verify-credentials: $bin/$b missing; run make build" >&2; exit 1; }
done

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
dir="${1:-$root/.state/checks/credentials/$stamp}"
mkdir -p "$dir/runs"
if [ -e "$dir/evidence.jsonl" ]; then
	echo "verify-credentials: $dir already holds an evidence log; give a new directory, or none" >&2
	exit 1
fi
[ $# -gt 0 ] || ln -sfn "$stamp" "$root/.state/checks/credentials/latest"

ssh="127.0.0.1:${VERIFY_SSH:-22422}"
http="127.0.0.1:${VERIFY_HTTP:-28480}"
kubernetes="127.0.0.1:${VERIFY_KUBERNETES:-26443}"
docker="127.0.0.1:${VERIFY_DOCKER:-22375}"
metadata="127.0.0.1:${VERIFY_METADATA:-28169}"

listening() { (exec 3<>"/dev/tcp/${1%:*}/${1##*:}") 2>/dev/null; }
for a in "$ssh" "$http" "$kubernetes" "$docker" "$metadata"; do
	if listening "$a"; then
		echo "verify-credentials: something is already listening on $a; set VERIFY_* to free ports" >&2
		exit 1
	fi
done

# -accept-after 0: only a planted password opens the shell, so the report
# shows what each credential was good for.
: >"$dir/deceptiond.log"
"$bin/deceptiond" -state-dir "$dir" -ssh-addr "$ssh" -accept-after 0 -http-addr "$http" -http-bait \
	-kubernetes-addr "$kubernetes" -docker-addr "$docker" -metadata-addr "$metadata" >"$dir/deceptiond.log" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null || true' EXIT

# Wait for its log, not for the ports: a test connection would be a session
# in the evidence that no scenario made.
for a in "$ssh" "$http" "$kubernetes" "$docker" "$metadata"; do
	for _ in $(seq 50); do grep -q "emulator listening\" addr=$a\$" "$dir/deceptiond.log" && break; sleep 0.1; done
	grep -q "emulator listening\" addr=$a\$" "$dir/deceptiond.log" || { echo "verify-credentials: deceptiond did not listen on $a; see $dir/deceptiond.log" >&2; exit 1; }
done

by='"authorized_by":"verify-credentials, local deceptiond"'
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
echo "report: ${dir#"$root"/}/report.md"
exit "$status"
