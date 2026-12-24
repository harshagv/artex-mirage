#!/usr/bin/env bash
# honeypot.sh: run the honeypot as a service, day to day (docs/OPERATIONS.md).
#
#   scripts/honeypot.sh start     start it in the background
#   scripts/honeypot.sh status    is it running, and is its evidence intact?
#   scripts/honeypot.sh report    write a report on everything recorded so far
#   scripts/honeypot.sh console   the read-only dashboard, until Ctrl+C
#   scripts/honeypot.sh restart   after a change to decoys.conf or an upgrade
#   scripts/honeypot.sh archive   close the evidence log and begin a new one
#   scripts/honeypot.sh stop      stop it; everything recorded is kept
#
# `make start`, `make status` and so on do the same; start and restart build
# first. Everything is kept in $MIRAGE_HOME, by default
# ~/.local/share/artex-mirage/honeypot, outside the checkout:
#
#   decoys.conf      the decoys to run, one deceptiond flag per line
#   evidence.jsonl   the evidence log, hash-chained; a credential store
#   head.json        the chain head, exported every 30 s
#   honeypot.log     deceptiond's own log
#   reports/         one report per `report`, and latest.md
#   archive/         closed evidence logs, each with its head and last report
#
# Exit status: 0 done, or for status: running with its evidence intact;
# 1 otherwise; 2 it was asked for something it does not do.
set -euo pipefail
umask 077

root="$(cd "$(dirname "$0")/.." && pwd)"
bin="$root/bin"
home="${MIRAGE_HOME:-$HOME/.local/share/artex-mirage/honeypot}"
case $home in /*) ;; *) home="$PWD/$home" ;; esac
conf="$home/decoys.conf"
evidence="$home/evidence.jsonl"
head="$home/head.json"
log="$home/honeypot.log"
pidfile="$home/honeypot.pid"

die() { echo "honeypot: $*" >&2; exit 1; }
need() { [ -x "$bin/$1" ] || die "$bin/$1 is missing; run make build"; }

# running: sets pid if this installation's deceptiond is up. The command line
# is checked too: after a reboot the number may belong to another program.
running() {
	pid="$(cat "$pidfile" 2>/dev/null)" || return 1
	case $pid in '' | *[!0-9]*) return 1 ;; esac
	case "$(ps -ww -p "$pid" -o command= 2>/dev/null)" in
	*"deceptiond -state-dir=$home "*) return 0 ;;
	esac
	return 1
}

write_conf() {
	cat >"$conf" <<'CONF'
# The decoys to run, one deceptiond flag per line. After a change:
# scripts/honeypot.sh restart. `bin/deceptiond -help` lists every flag.
#
# 127.0.0.1 is this machine only. Another address lets other machines reach
# the decoy; read "Before you expose it" in docs/OPERATIONS.md first.
-ssh-addr 127.0.0.1:2222
-http-addr 127.0.0.1:8080
-http-bait

# -telnet-addr 127.0.0.1:2323
# -ftp-addr 127.0.0.1:2121
# -smtp-addr 127.0.0.1:2525
# -redis-addr 127.0.0.1:6379
# -mysql-addr 127.0.0.1:3306
# -smb-addr 127.0.0.1:4450
# -kubernetes-addr 127.0.0.1:6443
# -docker-addr 127.0.0.1:2375
# -metadata-addr 127.0.0.1:8169
CONF
}

# read_conf fills flags, and listeners with how many addresses they open.
read_conf() {
	local flag value ssh=0
	flags=()
	listeners=0
	while read -r flag value || [ -n "$flag" ]; do
		case $flag in '' | '#'*) continue ;; esac
		case $flag in --*) flag=${flag#-} ;; esac
		# Joined with "=": deceptiond stops reading flags at the first bare
		# word, so "-http-bait true" would drop every flag after it.
		[ -z "$value" ] || flag="$flag=$value"
		case ${flag%%=*} in
		-state-dir | -evidence-dir | -head-file | -evidence | -verify | -check-head | -control-only)
			die "$conf: ${flag%%=*} is set by this script; take it out" ;;
		-ssh-addr) ssh=1 ;;
		-*) ;;
		*) die "$conf: \"$flag\" is not a flag" ;;
		esac
		case $flag in -*-addr=?*) listeners=$((listeners + 1)) ;; esac
		flags+=("$flag")
	done <"$conf"
	# deceptiond's own default is every interface.
	[ "$ssh" = 1 ] || die "$conf has no -ssh-addr, and without one SSH listens on every network interface; add -ssh-addr 127.0.0.1:2222"
}

start() {
	need deceptiond
	mkdir -p "$home"
	if running; then
		echo "honeypot: already running (process $pid)"
		return
	fi
	if [ ! -e "$conf" ]; then
		write_conf
		echo "honeypot: wrote $conf, the decoys to run"
	fi
	read_conf
	touch "$log"
	local from up=0
	from=$(($(wc -l <"$log") + 1))
	nohup "$bin/deceptiond" "-state-dir=$home" "-head-file=$head" "${flags[@]}" >>"$log" 2>&1 </dev/null &
	pid=$!
	echo "$pid" >"$pidfile"
	for _ in $(seq 100); do
		up=$(tail -n "+$from" "$log" | grep -c 'listening" addr=' || true)
		[ "$up" -lt "$listeners" ] || break
		kill -0 "$pid" 2>/dev/null || break
		sleep 0.1
	done
	if [ "$up" -lt "$listeners" ] || ! kill -0 "$pid" 2>/dev/null; then
		kill "$pid" 2>/dev/null || true
		rm -f "$pidfile"
		tail -n "+$from" "$log" | tail -3 >&2
		die "it did not start; the last lines of $log are above"
	fi
	echo "honeypot: running (process $pid)"
	tail -n "+$from" "$log" | sed -n 's/.*msg="\(.*\) listening" addr=\([^ ]*\).*/  \2  \1/p' | sort
	if tail -n "+$from" "$log" | grep 'listening" addr=' | grep -qvE 'addr=(127\.|\[::1\])'; then
		echo "honeypot: WARNING: other machines can reach at least one of these addresses"
	fi
}

stop() {
	if ! running; then
		rm -f "$pidfile"
		echo "honeypot: not running"
		return
	fi
	kill "$pid"
	for _ in $(seq 100); do
		if ! kill -0 "$pid" 2>/dev/null; then
			rm -f "$pidfile"
			echo "honeypot: stopped; everything recorded is in $home"
			return
		fi
		sleep 0.1
	done
	die "process $pid has not stopped after 10 s"
}

# verify checks the chain, and the chain against the exported head. A new
# log's first head is exported empty, and stays so for up to 30 s: deceptiond
# calls that stale, which is not tampering. The second try is for a record
# that was being written during the first.
verify() {
	local out
	for _ in 1 2; do
		if out="$("$bin/deceptiond" -verify "$evidence" -check-head "$head" 2>&1)"; then
			echo "${out%%$'\n'*}"
			return 0
		fi
		case $out in *"stale, which is not the same as tampered"*)
			echo "${out%%$'\n'*}"
			return 0 ;;
		esac
		sleep 1
	done
	echo "$out"
	return 1
}

status() {
	need deceptiond
	local ok=0
	if running; then
		echo "running     process $pid, since $(ps -p "$pid" -o lstart= | sed 's/ *$//')"
	else
		echo "NOT RUNNING"
		ok=1
	fi
	echo "data        $home"
	if [ -e "$evidence" ]; then
		if out="$(verify)"; then echo "evidence    ${out#evidence OK: }"; else echo "EVIDENCE    $out"; ok=1; fi
		echo "log size    $(du -h "$evidence" | cut -f1 | tr -d ' ')"
	else
		echo "evidence    none yet"
	fi
	return "$ok"
}

# write_report DIR NAME: the report on the current log. mirage-correlate's
# exit status is 1 when the logs disagree, and the report then says where.
write_report() {
	"$bin/mirage-correlate" -evidence "$evidence" -json "$1/$2.json" -md "$1/$2.md"
}

report() {
	need mirage-correlate
	[ -e "$evidence" ] || die "nothing is recorded yet; run start first"
	local name status=0
	name="$(date -u +%Y%m%dT%H%M%SZ)"
	mkdir -p "$home/reports"
	write_report "$home/reports" "$name" || status=$?
	[ -e "$home/reports/$name.md" ] || die "no report was written"
	ln -sfn "$name.md" "$home/reports/latest.md"
	echo "honeypot: report $home/reports/$name.md"
	return "$status"
}

archive() {
	need deceptiond
	need mirage-correlate
	[ -s "$evidence" ] || die "nothing is recorded yet, so there is nothing to archive"
	local was=0 to
	if running; then
		was=1
		stop
	fi
	# A log that does not verify stays where it is: it is what has to be
	# looked into, and deceptiond will not add to it.
	verify || die "the evidence log does not verify; it was left in place, and the honeypot is stopped"
	to="$home/archive/$(date -u +%Y%m%dT%H%M%SZ)"
	mkdir -p "$home/archive"
	mkdir "$to"
	write_report "$to" report || die "the report shows a problem; the evidence log was left in place, and the honeypot is stopped"
	mv "$evidence" "$head" "$to/"
	echo "honeypot: archived to $to"
	[ "$was" = 0 ] || start
}

console() {
	need mirage-console
	[ -e "$evidence" ] || die "nothing is recorded yet; run start first"
	exec "$bin/mirage-console" -evidence "$evidence" "$@"
}

cmd="${1:-}"
[ $# -eq 0 ] || shift
case $cmd in
start | stop | status | report | archive) "$cmd" ;;
restart)
	need deceptiond
	[ ! -e "$conf" ] || read_conf # a mistake in it must not cost the running one
	stop
	start
	;;
console) console "$@" ;;
*)
	sed -n 's/^#   \(scripts\/honeypot.sh .*\)/\1/p' "$0" >&2
	exit 2
	;;
esac
