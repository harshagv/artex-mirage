#!/usr/bin/env bash
# Demo 1: attack, capture, classification and an evidence-backed report,
# against the real deceptiond binary, on loopback only.
#
#   make build && scripts/demo1.sh [DIR]
#
# Starts deceptiond (SSH, HTTP, Redis, SMTP) on 127.0.0.1, runs every
# Category A scenario against it, correlates the scenario runs with what the
# emulators recorded, writes report.md and report.json into DIR (a new
# temporary directory by default), and checks the report rebuilds from the
# logs byte for byte. Nothing listens beyond loopback, every credential is
# synthetic, and deceptiond is stopped on any exit.
#
# Ports can be moved with DEMO1_SSH, DEMO1_HTTP, DEMO1_REDIS and DEMO1_SMTP.
# Exit status: 0 the logs agree; 1 they disagree somewhere (the report says
# where) or a step failed.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
bin="$root/bin"
for b in deceptiond mirage-scenario mirage-correlate; do
	[ -x "$bin/$b" ] || { echo "demo1: $bin/$b missing; run make build" >&2; exit 1; }
done

dir="${1:-$(mktemp -d "${TMPDIR:-/tmp}/mirage-demo1.XXXXXX")}"
mkdir -p "$dir/runs"
if [ -e "$dir/evidence.jsonl" ]; then
	echo "demo1: $dir already holds an evidence log; give a new directory" >&2
	exit 1
fi

ssh="127.0.0.1:${DEMO1_SSH:-22322}"
http="127.0.0.1:${DEMO1_HTTP:-28380}"
redis="127.0.0.1:${DEMO1_REDIS:-26679}"
smtp="127.0.0.1:${DEMO1_SMTP:-22825}"

listening() { (exec 3<>"/dev/tcp/${1%:*}/${1##*:}") 2>/dev/null; }
for a in "$ssh" "$http" "$redis" "$smtp"; do
	if listening "$a"; then
		echo "demo1: something is already listening on $a; set DEMO1_* to free ports" >&2
		exit 1
	fi
done

"$bin/deceptiond" -state-dir "$dir" -ssh-addr "$ssh" -http-addr "$http" -redis-addr "$redis" -smtp-addr "$smtp" >"$dir/deceptiond.log" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null || true' EXIT

# Wait for deceptiond to say it is listening, rather than connecting to find
# out: a test connection would be a session in the evidence that no scenario
# made, and the report would rightly list it as traffic from elsewhere.
for a in "$ssh" "$http" "$redis" "$smtp"; do
	for _ in $(seq 50); do grep -q "emulator listening\" addr=$a\$" "$dir/deceptiond.log" && break; sleep 0.1; done
	grep -q "emulator listening\" addr=$a\$" "$dir/deceptiond.log" || { echo "demo1: deceptiond did not listen on $a; see $dir/deceptiond.log" >&2; exit 1; }
done

cat >"$dir/scope.json" <<SCOPE
{"version":1,"targets":[
 {"name":"ssh","address":"$ssh","authorized_by":"Demo 1, local deceptiond"},
 {"name":"http","address":"$http","authorized_by":"Demo 1, local deceptiond","http":{"methods":["GET","HEAD","POST","OPTIONS"],"path_prefixes":["/"]}},
 {"name":"redis","address":"$redis","authorized_by":"Demo 1, local deceptiond"},
 {"name":"smtp","address":"$smtp","authorized_by":"Demo 1, local deceptiond"}]}
SCOPE

echo "== attack and capture: Category A scenarios against deceptiond"
for f in "$root"/scenarios/category-a/*.json; do
	name="$(basename "$f" .json)"
	"$bin/mirage-scenario" run -scope "$dir/scope.json" -scenario "$f" \
		-log "$dir/runs/$name.jsonl" -evidence "$dir/evidence.jsonl" -evidence-wait 3s | head -1 || true
done

echo "== classify and report"
status=0
"$bin/mirage-correlate" -evidence "$dir/evidence.jsonl" -json "$dir/report.json" -md "$dir/report.md" "$dir"/runs/*.jsonl || status=$?
"$bin/mirage-correlate" -evidence "$dir/evidence.jsonl" -check "$dir/report.json" "$dir"/runs/*.jsonl >/dev/null || status=1

echo "== check"
"$bin/deceptiond" -verify "$dir/evidence.jsonl"
"$bin/mirage-correlate" -evidence "$dir/evidence.jsonl" -check "$dir/report.json" "$dir"/runs/*.jsonl || true
echo
echo "report: $dir/report.md"
exit "$status"
