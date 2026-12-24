#!/usr/bin/env bash
# verify-detection: does this build of the honeypot catch, classify and report
# known attacks? Run it after a build or an upgrade. It uses the real
# deceptiond binary, on loopback only, and never the evidence of a honeypot in
# use. (Demo 1 of docs/P8-ADVERSARIAL-PLAN.md.)
#
#   make build && scripts/verify-detection.sh [DIR]
#
# Starts deceptiond (SSH, HTTP, Redis, SMTP) on 127.0.0.1, runs every
# Category A scenario against it, correlates the scenario runs with what the
# emulators recorded, writes report.md and report.json into DIR (by default a
# new dated directory in .state/checks/detection, which `latest` then names),
# and checks the report rebuilds from the
# logs byte for byte. Nothing listens beyond loopback, every credential is
# synthetic, and deceptiond is stopped on any exit.
#
# Ports can be moved with VERIFY_SSH, VERIFY_HTTP, VERIFY_REDIS and VERIFY_SMTP.
# Exit status: 0 the logs agree; 1 they disagree somewhere (the report says
# where) or a step failed.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
bin="$root/bin"
for b in deceptiond mirage-scenario mirage-correlate; do
	[ -x "$bin/$b" ] || { echo "verify-detection: $bin/$b missing; run make build" >&2; exit 1; }
done

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
dir="${1:-$root/.state/checks/detection/$stamp}"
mkdir -p "$dir/runs"
if [ -e "$dir/evidence.jsonl" ]; then
	echo "verify-detection: $dir already holds an evidence log; give a new directory, or none" >&2
	exit 1
fi
[ $# -gt 0 ] || ln -sfn "$stamp" "$root/.state/checks/detection/latest"

ssh="127.0.0.1:${VERIFY_SSH:-22322}"
http="127.0.0.1:${VERIFY_HTTP:-28380}"
redis="127.0.0.1:${VERIFY_REDIS:-26679}"
smtp="127.0.0.1:${VERIFY_SMTP:-22825}"

listening() { (exec 3<>"/dev/tcp/${1%:*}/${1##*:}") 2>/dev/null; }
for a in "$ssh" "$http" "$redis" "$smtp"; do
	if listening "$a"; then
		echo "verify-detection: something is already listening on $a; set VERIFY_* to free ports" >&2
		exit 1
	fi
done

: >"$dir/deceptiond.log"
"$bin/deceptiond" -state-dir "$dir" -ssh-addr "$ssh" -http-addr "$http" -redis-addr "$redis" -smtp-addr "$smtp" >"$dir/deceptiond.log" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null || true' EXIT

# Wait for deceptiond to say it is listening, rather than connecting to find
# out: a test connection would be a session in the evidence that no scenario
# made, and the report would rightly list it as traffic from elsewhere.
for a in "$ssh" "$http" "$redis" "$smtp"; do
	for _ in $(seq 50); do grep -q "emulator listening\" addr=$a\$" "$dir/deceptiond.log" && break; sleep 0.1; done
	grep -q "emulator listening\" addr=$a\$" "$dir/deceptiond.log" || { echo "verify-detection: deceptiond did not listen on $a; see $dir/deceptiond.log" >&2; exit 1; }
done

cat >"$dir/scope.json" <<SCOPE
{"version":1,"targets":[
 {"name":"ssh","address":"$ssh","authorized_by":"verify-detection, local deceptiond"},
 {"name":"http","address":"$http","authorized_by":"verify-detection, local deceptiond","http":{"methods":["GET","HEAD","POST","OPTIONS"],"path_prefixes":["/"]}},
 {"name":"redis","address":"$redis","authorized_by":"verify-detection, local deceptiond"},
 {"name":"smtp","address":"$smtp","authorized_by":"verify-detection, local deceptiond"}]}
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
echo "report: ${dir#"$root"/}/report.md"
exit "$status"
