# P7: more services

P7 widens the emulator from one service (SSH) to the set the ARTEX brief
names: Telnet, FTP, HTTP, SMTP, Redis, SQL, SMB. Each lands as its own
sub-phase, with its own gate and commit. This document grows with them.

| Sub-phase | Service | Status |
|---|---|---|
| **P7a** | Shared framework, shared persona, **Telnet** | **done** |
| P7b | FTP | planned |
| P7c | HTTP | planned |
| P7d | SMTP | planned |
| P7e | Redis | planned |
| P7f | SQL | planned |
| P7g | SMB | planned |

Every new service is **off unless given a listen address**. The default
surface stays one service; each additional one is a decision someone made.

## What every service shares

### `internal/emulator/potnet`: the limits, written once

The accept loop and everything that bounds a connection:

- a concurrency cap, where a connection over the cap is recorded and dropped;
- one deadline for the whole connection;
- an input budget counted on every byte read, protocol overhead included,
  and cut off at the limit rather than one buffer past it;
- session ids prefixed with the service, so emulators sharing one log never
  collide;
- the `session.open` and `session.close` records, the close carrying
  `duration_ms`, `bytes_in` and a `reason`.

A handler receives a `Session` that is already bounded, so an emulator
cannot forget a limit, because it never holds an unbounded connection.

`Session.Expire()` lets a protocol's own timer, such as Telnet's login
timeout, end a connection early. There is deliberately no `SetDeadline`: a
handler can shorten its session, never extend it.

A handler panic is contained. The panic is logged as the emulator's own
failure, the session closes with `reason: emulator_error`, and the next
connection is served normally. Cancelling the daemon ends live sessions at
once rather than at their deadlines.

### `internal/emulator/persona`: one host

An attacker who logs in over SSH and then over Telnet must land on the same
machine, or the difference is the fingerprint. The synthetic shell moved out
of `sshpot` into `persona`, unchanged, and `sshpot` keeps a three-line
wrapper. **Team 1's `sshpot` shell tests were not modified and still pass**,
and that is the evidence the move changed nothing. `persona` has its own
tests, including one that every listed command really is answered.

### ATT&CK: a Telnet login is not an SSH login

Before P7, `attack.Map` had no notion of service. Every accepted login and
session open mapped to `T1021.004 SSH`, so a Telnet login would have been
reported to ARTEX as SSH. `Observation` now carries `Service`:

- **SSH** maps to `T1021.004`, as before.
- **Telnet** maps to the parent technique, `T1021 Remote Services`. ATT&CK
  has no Telnet sub-technique, and the parent is in ARTEX's corpus,
  resolved by ID *and* name in the corpus test.
- **An absent service means SSH.** Every pre-P7 observation was SSH, and
  ARTEX's existing `map_attack` calls don't send the field, so the MCP
  contract keeps its meaning.

`map_attack` gains an optional `service` argument.

## P7a: Telnet

```bash
./bin/deceptiond -telnet-addr 0.0.0.0:2323 ...
```

It shares `-hostname`, `-accept-after` and `-accept-creds` with SSH, so one
set of credentials opens the same host by either route.

### What it presents

- **Option negotiation.** It opens as netkit telnetd does, asking for the
  terminal type, speed, X display location and environment (`DO TTYPE`,
  `DO TSPEED`, `DO XDISPLOC`, `DO NEW-ENVIRON`). It then offers to echo and
  suppress go-ahead (`WILL ECHO`, `WILL SGA`).
  - Every other option is refused.
  - A reply to its own request is not answered again (RFC 854's loop rule).
  - `DONT ECHO` after agreeing is acknowledged with `WONT ECHO`.
- **Login.** `/etc/issue.net` is `Ubuntu 22.04.5 LTS`, matching the SSH
  banner's `OpenSSH_8.9p1 Ubuntu-3ubuntu0.10`. It then behaves as `login(1)`
  does:
  - `<host> login:` and `Password:` prompts, echoing the username but never
    the password;
  - a 3 s pause after a wrong password (`FAIL_DELAY`), then
    `Login incorrect`;
  - after 5 failures, `Maximum number of tries exceeded (5)`
    (`LOGIN_RETRIES`);
  - after 60 s without a login, `Login timed out after 60 seconds.`
    (`LOGIN_TIMEOUT`). Answering a wrong password instantly is itself a
    fingerprint.
- **After login.** The Ubuntu MOTD, then the persona's shell, with `\n`
  sent as `\r\n`.
- **Bytes.**
  - `CR LF`, `CR NUL` and a bare `LF` all end a line.
  - `IAC IAC` is a literal `0xFF`, kept byte-for-byte into the record.
  - Backspace edits.
  - `^C` or Telnet `IP` ends the session with `client_interrupt`, and `^D`
    ends it with `client_closed`.

### What it records

| Record | Detail |
|---|---|
| `auth.attempt` | `method`, `user`, `password`, `accepted` (the same keys SSH uses). A connection cut off at the password prompt still records the username, with `incomplete: true` and no password |
| `session.input` | Each `NEW-ENVIRON` variable as `env_name`, `env_value`, `protocol: new-environ` (`env_kind: uservar` for USERVAR), the shape SSH uses for an `env` request; the terminal type as `terminal_type`; and each shell line as `line` |
| `session.shell` | `user`, on a successful login |
| `session.close` | `reason`: `logout`, `client_closed`, `client_interrupt`, `deadline`, `login_timeout`, `login_retries_exceeded`, `session_input_line_too_long`, `session_input_budget_exhausted`, `emulator_error` |

### CVE-2026-24061, recorded and not obeyed

In January 2026, GNU inetutils telnetd was found to pass the client's
`USER` environment variable to `login(1)`. Sending `USER="-f root"` through
`NEW-ENVIRON` logged in as root with no password.

The emulator asks every client for its environment, as real telnetd does,
and records what it gets. In this phase's end-to-end run against the real
daemon, the attacker's `USER=-f root` was captured verbatim, and the next
thing the attacker saw was `Password:`.

`TestTheEnvironmentIsRecordedNotObeyed` pins that: the variable is in the
record, and no `session.shell` follows. The environment is never used for
anything. Nothing reads `env_value` except the evidence log.

Variables are capped at 32 per connection, and a subnegotiation at 1 KiB. An
endless subnegotiation costs the client its input budget, not this side's
memory.

### Verified

- **Unit and protocol tests over real TCP** (`internal/emulator/telnetpot`,
  90% coverage), run under `-race`.
- **`FuzzTelnetLayer`.** Arbitrary bytes into the negotiation and line
  parser never panic, never hang, never exceed the line cap, and never
  exceed the record caps. 5.4M executions in 30 s on the development host.
  Added to `make fuzz`.
- **Mutation-checked.** Each of these was broken in turn and made a test
  fail:
  - accepting any option the client offers;
  - removing the line cap;
  - echoing the password;
  - `-accept-after 0` accepting anyway;
  - ignoring `ESC` in `NEW-ENVIRON`.

  The password-echo mutant **initially survived**. No test checked it, so
  `TestThePasswordIsNotEchoed` was added and now catches it.

  One mutant is equivalent: dropping the `CR NUL` rule changes nothing a
  client can see, because the line reader discards a stray NUL anyway
  (RFC 854 makes NUL a no-op). It is not covered by a test that would only
  pretend to distinguish it.
- **Driven against the real binary.** `deceptiond -telnet-addr` with an
  attacker script:
  - the negotiation opening;
  - the environment and terminal-type requests;
  - the `USER=-f root` attempt;
  - a failed login (with its 3 s delay), then a successful one;
  - `uname -a`, `cat /etc/passwd` and `wget`, each answered by the shared
    persona;
  - logout.

  All 11 records chain-verify against the exported head. SIGTERM shuts
  down cleanly with exit 0.
- **A Telnet port clash stops the daemon before the MCP endpoint ever
  listens.** Exit 1, and the MCP port was never reachable, as with SSH.
  The daemon now waits for *every* emulator at startup and at shutdown,
  so the final head export describes a log nothing is still writing to.
  MCP errors moved to their own channel, so the count of running
  emulators stays exact.

### Not verified

- **Realism against a real telnetd: not measured.** The opening, the
  prompts and the delays are written from netkit telnetd's and
  Ubuntu `login(1)`'s documented behaviour, not diffed against a running
  one. There is no telnetd on the development host. A P4-style differential
  (`internal/probe`) needs a Linux reference, which needs Docker or a VM,
  neither available. Treat the realism claims above as intent until that
  run exists.
- **Container posture.** `deploy/docker-compose.yml` still publishes only
  SSH, and it has still never been run.
