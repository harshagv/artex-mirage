# P7: more services

P7 widens the emulator from one service (SSH) to the set the ARTEX brief
names: Telnet, FTP, HTTP, SMTP, Redis, SQL, SMB. Each lands as its own
sub-phase, with its own gate and commit. This document grows with them.

| Sub-phase | Service | Status |
|---|---|---|
| **P7a** | Shared framework, shared persona, **Telnet** | **done** |
| **P7b** | **FTP** | **done** |
| **P7c** | **HTTP** | **done** |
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

P7b added three more rules:

- **Only SSH and Telnet input is shell input.** An FTP command spelled
  `cat /etc/passwd` maps to nothing.
- **An FTP login is `T1078.003 Valid Accounts` alone.** It is not a remote
  session, so it gets no `T1021` technique.
- **New mappings:**
  - an upload (`file.upload`, a new event kind) maps to
    `T1105 Ingress Tool Transfer`;
  - a `PORT` aimed at a third party (`ftp_bounce`) maps to `T1090 Proxy`.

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

## P7b: FTP

```bash
./bin/deceptiond -ftp-addr 0.0.0.0:2121 [-ftp-pasv-address 203.0.113.5] [-ftp-pasv-ports 30000-30009] ...
```

It presents vsftpd 3.0.5, the version Ubuntu 22.04 ships, which matches the
persona. Its configuration is Ubuntu's defaults except one deliberate change,
explained below.

- `220 (vsFTPd 3.0.5)`.
- Before login, it answers `FEAT`, `OPTS UTF8 ON`, `NOOP`, `USER`, `PASS`
  and `QUIT`, and `530 Please login with USER and PASS.` to everything else.
- **Login.** `anonymous_enable=NO`: an anonymous login is recorded and
  refused like any wrong password. A wrong password gets a 1 s delay
  (`delay_failed_login`); after 3 it closes (`max_login_fails`).
- **After login, the persona's home directory.**
  - `LIST` uses vsftpd's `ls -l` layout with numeric ids; `NLST` gives
    names only. Both come from the same entries the shell's `ls` answers
    from, and a test holds the two together.
  - `RETR` returns the persona's files.
  - `SIZE`, `MDTM`, `CWD`, `CDUP`, `PWD`, `TYPE`, `MODE`, `STRU`, `REST`,
    `ABOR` and `HELP` are answered.
  - Deletes, renames and `SITE` get `550 Permission denied.`

### The three rules that make it safe

**It never connects out.**

- `PORT`/`EPRT` asks the server to dial an address the client chooses,
  which is the FTP bounce. A foreign address or a privileged port gets
  `500 Illegal PORT command.`, as vsftpd's `port_promiscuous=NO` does, and
  is recorded as `ftp_bounce`.
- The client's own address gets `200`, then `425 Failed to establish
  connection.` at transfer time, as it would behind a firewall. It is
  recorded as `active_mode_not_dialed`.
- **Nothing is dialled in either case.** `TestActiveModeNeverDials` puts
  a real listener on the exact address `PORT` names and fails if anything
  connects. Mutation check: make the emulator dial, and that test fails.

**Passive mode is bounded.**

- One listener at a time, for one connection.
- That connection must come from the control connection's own IP, as
  vsftpd's `pasv_promiscuous=NO` requires. A third party is recorded
  (`pasv_foreign_peer`) and turned away, since that is how a passive
  transfer is hijacked.
- The listener lives no longer than `DataTimeout` (30 s) or the session's
  deadline, whichever comes first.
- `-ftp-pasv-ports` confines passive listeners to a range a firewall or
  container can publish. `-ftp-pasv-address` sets the address advertised
  behind NAT.

**An upload is hashed and discarded.**

- `STOR` reads the data into SHA-256 and records `file`, `bytes` and
  `sha256`. **The content is never written anywhere.** The end-to-end run
  confirmed that the payload's text appears nowhere in the evidence log.
- Up to 1 MiB per file. Past that, the upload is refused with `552`, and
  the record says `truncated: true`, so nobody compares a partial hash with
  a full one.
- At most 16 uploads per session. The data channel is outside `potnet`'s
  input budget, so this is what bounds it.

**The deliberate change: it accepts uploads, as `write_enable=YES` would.**
Ubuntu's default refuses them, and accepting them is the only way to learn
what an attacker tries to drop. An accepted upload appears in that
session's later listings, as on a real server.

### Verified

- **Protocol tests over real TCP** (85.7% coverage) under `-race`: login
  behaviour, listing and retrieval, upload hashing and caps, active-mode
  refusal, the passive third-party check, the port range and the
  advertised address, and the line limit.
- **`FuzzParsePort`.** No `PORT`/`EPRT` string parses to port 0 or an
  invalid address. Added to `make fuzz`; about 580k executions a second.
- **Mutation-checked.** Each of these was broken in turn and made a test
  fail:
  - active mode dialling the target;
  - passive mode accepting a third party;
  - a bounce accepted;
  - truncation unlabelled;
  - no upload cap;
  - `PASS` lines recorded as input;
  - anonymous logins accepted.

  The bounce mutant **initially survived**. Every bounce target in the
  test used a privileged port, so the privileged-port rule refused them on
  its own. Cases on ports 8080 and 6379 were added, and the mutant is now
  caught.
- **Driven against the real binary with macOS's `curl`:**
  - an EPSV listing;
  - a PASV download of `deploy.sh`;
  - an upload, whose recorded SHA-256 equals `shasum -a 256` of the file;
  - a wrong password (curl exit 67);
  - active mode: curl sent `EPRT` for its own port, got `200`, then `425`
    on `LIST`, and the record names the target.

  The chain verifies against the exported head.

  The first active-mode attempt **proved nothing**. My trap listener held
  the port that `curl -P` wanted for its own listener, so curl failed
  locally and never sent `EPRT`. It was rerun properly, and the guarantee
  rests on the unit test above, not on that run.

### Not verified

- **Realism against a real vsftpd: not measured.** Replies are written from
  vsftpd 3.0.5's source behaviour and Ubuntu's configuration defaults, not
  diffed against a running server.
- **The passive third-party check is tested in-package,** with the
  session's peer set to a documentation address. macOS does not route
  127.0.0.2, so a second source address cannot be produced on the
  development host.
- **An uploaded file appears in listings but downloads as empty.** Its
  content was never kept. A client that uploads and then fetches its own
  file back can tell.
  SSH, and it has still never been run.

## P7c: HTTP

```bash
./bin/deceptiond -http-addr 0.0.0.0:8080 ...
```

It presents Apache 2.4.52, the version Ubuntu 22.04 ships, which matches the
persona. Its configuration is Ubuntu's defaults: `ServerTokens OS`,
`TraceEnable Off`, strict request parsing (`HttpProtocolOptions`),
`AllowEncodedSlashes Off`, `KeepAlive` at 5 s and 100 requests, and no
`mod_proxy`.

**Why it has its own parser and not Go's `net/http`.** Go's server answers
malformed requests the Go way (its own error bodies and its own leniencies),
which is a fingerprint. It also reads further than an emulator should allow.
Here the request parser is on `potnet`: every byte counts against the
session's budget, and what each malformed request gets back is a decision.

- **The default site.** `/` and `/index.html` serve a default page in the
  shape of Ubuntu's, with Apache's `Last-Modified`, `ETag` (size-mtime) and
  `Accept-Ranges`. Everything else is `404`. `/server-status` and
  `/server-info` are `403`. A method the default site doesn't allow is
  `405` with Apache's `Allow`, and `TRACE` is among them. An unknown method
  is `501`.
- **Apache's error pages.** Same layout, `charset=iso-8859-1`, and the
  `<address>` signature naming the Host and port, as
  `UseCanonicalName Off` does. **Everything taken from the request is
  HTML-escaped,** because the method and the Host header are the
  attacker's.
- **Strict parsing, refused and recorded.** Each of these gets the status
  Apache gives, a close, and a `protocol.error` record naming the rule:
  - a bare LF;
  - a missing or doubled Host;
  - obsolete line folding;
  - a malformed header;
  - an over-long request line (`414`) or header (`400`);
  - more than 100 headers;
  - a version other than 1.x (`505`).
- **Paths.** Paths are percent-decoded and cleaned as Apache does: a bad
  escape is `400`, an encoded `/` or NUL is `404`, and climbing above the
  root is `400`. Nothing a request names reaches a file. The only
  "files" are the default page and the error pages.
- **Keep-alive.** HTTP/1.1 stays open, with `Keep-Alive: timeout=5,
  max=N`. HTTP/1.0 closes unless asked not to. HTTP/0.9 (`GET /`) gets the
  bare body, as Apache still allows.
- **Limits.**
  - 20 s for the first request, as `mod_reqtimeout` gives, so a slowloris
    holds nothing.
  - The idle limit between requests uses `potnet`'s new `ReadWithin`, which
    can only shorten a session, never extend it. A test holds that.
  - 256 KiB of input per connection.

### What it records

- **Every request.** One `session.input` per request: the line, the
  method, the target, the version, the status sent, and up to 32 headers
  (`header.<name>`, each value capped at 1 KiB).
- **Bodies.** Both `Content-Length` and chunked bodies are read, up to
  64 KiB. They are hashed (`body_sha256`, `body_bytes`), and the first
  1 KiB is kept as `body`. A larger body gets `413`, a close, and a record
  that says `body_truncated`.
  - **This differs from FTP on purpose.** An FTP upload is a file, the
    attacker's tool, so it is hashed and discarded. An HTTP body is usually
    the exploit string itself, such as `id=1;cat /etc/shadow`. That is the
    same intelligence as a typed shell command, which the evidence already
    keeps verbatim. It is stored, never executed, and capped.
- **Basic auth.** `Authorization: Basic` is recorded as an `auth.attempt`,
  with the user and password decoded. A credential that is not valid
  base64 is kept raw and marked malformed. It is never accepted: the site
  has nothing behind a login.
- **Proxy attempts.** A request for another host is recorded as
  `request.denied` with reason `http_proxy_request`, which maps to
  `T1090 Proxy`. That means an absolute URI (`GET http://…`), as an open
  proxy would forward it, or a `CONNECT`.
  - An absolute URI is answered from the local site, as Apache without
    `mod_proxy` does.
  - `CONNECT` is `405`.
  - **Nothing is forwarded, and nothing is dialled.**
- **Requests that look like smuggling are refused.** A request with both
  `Transfer-Encoding` and `Content-Length`, with conflicting
  `Content-Length` values, or with a transfer coding other than plain
  `chunked` gets `400`/`501` and a close. The emulator never guesses which
  framing an attacker meant.
- **HTTP input is not mapped as shell input.** A request for
  `/etc/passwd` maps to no ATT&CK technique. Judging which requests are
  exploitation attempts (`T1190`) is left to the research team, not done
  by heuristic here.

### Verified

- **Protocol tests over real TCP** (90.2% coverage, as the gate measures it) under `-race`. Each
  response is read with `net/http`'s client parser, which is independent
  of the emulator's, so the framing is checked by code the emulator did
  not write. Covered: the default site and keep-alive, statuses against
  Apache's, 15 kinds of malformed request, escaping, body hashing and
  caps (both framings), Basic auth, proxy attempts, the keep-alive and
  first-request timeouts, and the limits.
- **`TestNothingIsEverForwarded`** puts a real listener at the exact host
  a request names, as an absolute URI and as `CONNECT`, and fails if
  anything connects.
- **`FuzzReadRequest`.** About 5.2M executions in 20 s.
  - It **found a bug on its first run**. A request line with a trailing
    space (`POST / `) split into an empty version. The parser took that as
    HTTP/0.9 and skipped the GET-only rule.
  - Strict Apache refuses that line, and the emulator now does too. The
    input is a permanent case in the malformed-request test.
  - Added to `make fuzz`.
- **Mutation-checked.** Each of these was broken in turn and made a test
  fail:
  - forwarding an absolute-URI request;
  - Host reflected unescaped;
  - `Transfer-Encoding` with `Content-Length` accepted;
  - the body not bounded;
  - a Basic-auth password not recorded;
  - a proxy attempt not recorded;
  - traversal above the root allowed;
  - `ReadWithin` outliving the session;
  - the trailing-space line taken as 0.9.
- **Driven against the real binary with macOS's `curl` and `nc`.**
  - The default page with Apache's headers.
  - A `404` carrying Basic auth: the user and password were recorded.
  - A `POST`, whose recorded SHA-256 equals `shasum -a 256` of the body.
  - `curl -x`, answered locally (200) and recorded as a proxy attempt.
  - `curl -p` (CONNECT): `405`, so curl's tunnel failed, recorded.
  - The smuggling shape: `400`.
  - `--path-as-is /../../etc/passwd`: `400`.
  - The chain verifies.

### Not verified

- **Realism against a real Apache: not measured.** The replies are written
  from Apache 2.4.52's documented behaviour and Ubuntu's defaults, not
  diffed against a running server.
- **The default page is not Ubuntu's file.** It is written for this
  emulator in the same shape, and its size differs from the real one.
  Anyone comparing `Content-Length` or the `ETag` with a stock install can
  tell.
- **Responses are never compressed.** The `Vary: Accept-Encoding` header
  says they could be, and a real Apache with `mod_deflate` gzips the
  default page for clients that ask.
- **No TLS (443).** HTTPS is not emulated.
