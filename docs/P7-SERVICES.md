# P7: more services

P7 widens the emulator from one service (SSH) to the set the ARTEX brief
names: Telnet, FTP, HTTP, SMTP, Redis, SQL, SMB. Each lands as its own
sub-phase, with its own gate and commit. This document grows with them.

| Sub-phase | Service | Status |
|---|---|---|
| **P7a** | Shared framework, shared persona, **Telnet** | **done** |
| **P7b** | **FTP** | **done** |
| **P7c** | **HTTP** | **done** |
| **P7d** | **SMTP** | **done** |
| **P7e** | **Redis** | **done** |
| **P7f** | **SQL (MySQL)** | **done** |
| **P7g** | **SMB (tripwire)** | **done** |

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

## P7d: SMTP

```bash
./bin/deceptiond -smtp-addr 0.0.0.0:2525 [-smtp-no-starttls] ...
```

It presents Postfix 3.6.4, the version Ubuntu 22.04 ships, with Ubuntu's
defaults:

- `220 <host> ESMTP Postfix (Ubuntu)`.
- Postfix 3.6's EHLO list, `SIZE 10240000` included.
- `smtpd_helo_required=no`; VRFY enabled.
- `smtpd_hard_error_limit` of 20.
- An HTTP request line gets Postfix's `221 2.7.0 Error: I can break rules,
  too. Goodbye.`
- STARTTLS with Ubuntu's self-signed "snakeoil" certificate: RSA 2048,
  subject the host name, valid ten years, TLS 1.2 and up.
  - The certificate is generated once and kept in
    `-state-dir/smtp-snakeoil.pem` (mode 0600). A scanner that records the
    certificate sees the same one after a restart, as it would on a real
    host.

**One deliberate change from Ubuntu's defaults: AUTH PLAIN and LOGIN are
offered,** as on a Postfix with Dovecot SASL. A stock install offers no
AUTH, but credential spraying against SMTP is common, and the credentials
are the intelligence. `-smtp-no-starttls` turns off STARTTLS, and the
`DisableAuth` setting turns off AUTH.

### The three rules that make it safe

**It never relays and never delivers.**

- A recipient outside the persona's own domains (its host name,
  `localhost`, `localhost.localdomain`) is refused at RCPT with
  `554 5.7.1 … Relay access denied`. The attempt is recorded as
  `request.denied` with reason `smtp_relay_denied`.
- A message to a local user is accepted and answered
  `250 2.0.0 Ok: queued as …`, and recorded as `mail.message`. Then it is
  discarded.
  - "Local user" means the persona's `/etc/passwd`, plus `postmaster`.
    `persona.LocalUsers` is held to the shell's `cat /etc/passwd` by a test.
- **There is no code that could send it.** `TestThereIsNoWayToSendMail`
  fails the build if the package imports `net/smtp`, `net/http` or
  `os/exec`, or calls any `Dial`, `Lookup` or `Resolver` function. No DNS
  lookup is ever made.
  - Mutation check: add a dialler to the package, and the test fails.

**It never accepts a login.** Every AUTH is recorded and answered
`535 5.7.8 Error: authentication failed: authentication failure`, after
Dovecot's 2 s `auth_failure_delay`.

- What is recorded: user and password, and `authzid` when it differs. An
  undecodable credential is kept raw and marked malformed.
- **The initial response is a credential, so the AUTH input record holds
  only `AUTH <MECH>`.** A test checks that no input record contains a
  password. Mutation check: record the whole line, and that test fails.

**Everything is bounded:**

- 2048-byte command lines (`line_length_limit`): longer is `500`, and the
  session continues;
- 512 KiB read per message: past that, `552` after the end of data, and
  `truncated: true`;
- 100 recipients (`452 4.5.3`);
- 16 messages per session;
- 20 errors per session;
- 300 s per command (`smtpd_timeout`);
- 2 MiB per session, **TLS handshake included**.

### What a message record holds

- The envelope: `mail_from`, `rcpt_to` and `rcpt_count`.
- `bytes` and the `sha256` of the message after dot-unstuffing, which is the
  message the client meant to send.
- Up to seven headers: `Subject`, `From`, `To`, `Date`, `Message-ID`,
  `X-Mailer`, `Reply-To`.
- `transport` (`DATA` or `BDAT`, CHUNKING being advertised), and
  `queue_id`.

**The body is not kept, unlike an HTTP body.** A mail body is somebody's spam
or phishing aimed at a mailbox. The hash clusters it, the headers say what
it is, and the text itself would mostly be third parties' content.

### STARTTLS, and two attacks it records

- **`potnet.Session.StartTLS`** upgrades the connection mid-session.
  - The TLS layer reads through the session's input budget, so a handshake
    is not free.
  - The session deadline bounds the handshake.
  - Mutation check: let the handshake read the socket directly, and
    `TestStartTLSKeepsTheBudgetAndTheDeadline` fails.
- **STARTTLS command injection.** Bytes pipelined after `STARTTLS` in
  plaintext would be executed as if they had come over TLS by a server
  that kept them.
  - Here they are discarded, as RFC 3207 requires, and recorded as
    `starttls_pipelined_input_discarded` with a 256-byte sample.
  - Mutation check: keep the old reader, and the pipelined `RSET` runs and
    the test fails.
- **SMTP smuggling (CVE-2023-51764).** Postfix 3.6 ends the data at a `.`
  on a line ended by a bare LF, so Ubuntu's Postfix accepts it and so does
  this emulator. The message record says `bare_lf_terminator: true`.

### ATT&CK

- Failed AUTH maps to `T1110.001 Password Guessing`, like any failed
  login.
- SMTP commands are not shell input. A refused relay and a mail message map
  to no technique: an open-relay probe is not `T1090 Proxy` in ATT&CK's
  sense. Tests pin both.

### Verified

- **Protocol tests over real TCP and TLS** (81.8% coverage, as the gate measures it) under `-race`:
  the dialogue, local delivery and relay refusal, the no-sending guard,
  bare-LF, size caps, BDAT, AUTH in each form, STARTTLS with the
  injection, the limits, and certificate persistence.
- **`FuzzParsePath`.** About 6.2M executions in 20 s; added to `make fuzz`.
- **Mutation-checked.** Each of these was broken in turn and made the test
  written for it fail:
  - relaying to a foreign domain;
  - a dialler in the package;
  - pipelined STARTTLS input kept;
  - AUTH accepted;
  - the AUTH credential in the input record;
  - the size cap removed;
  - the error limit removed;
  - dot-unstuffing removed;
  - the TLS handshake bypassing the budget;
  - the bare-LF terminator unrecorded.

  **My first run of these was misleading.** One test sent recipients by
  iterating a Go map, whose order is random. Three mutants "failed" it by
  chance. The order is now fixed, the test passed 30 runs in a row, and
  each mutant is caught by its own test.
- **Driven against the real binary with macOS's `curl` and `openssl`:**
  - delivery over STARTTLS (TLS 1.3): the recorded SHA-256 equals
    `shasum -a 256` of the original file, after curl's dot-stuffing was
    undone;
  - a relay attempt: curl exit 55, `RCPT failed: 554`;
  - AUTH LOGIN over TLS: curl exit 67, credentials recorded;
  - `openssl s_client -starttls smtp`: CN is the host name, ten years'
    validity;
  - the message text appears nowhere in the evidence, and the chain
    verifies.

### Not verified

- **Realism against a real Postfix: not measured.** These replies are
  written from Postfix 3.6's documented behaviour; ETRN's reply and the
  over-long-line reply are the least certain.
- **The persona's `/etc/passwd` has no `postfix` user.** A real host
  running Postfix would have one, and the same is true of vsftpd's `ftp`
  user. An attacker with both a shell and port 25 can see the mismatch.
  Planned as one persona fix at the end of P7, once all the services exist.
- **A real Postfix lets its own network relay** (`mynetworks`). This one
  refuses every client.

## P7e: Redis

```bash
./bin/deceptiond -redis-addr 0.0.0.0:6379 [-redis-requirepass] ...
```

It presents Redis 6.0.16, the version Ubuntu 22.04 ships, **as it is found
exposed**: bound to every interface, protected mode off, no password,
running as root.

- `INFO` gives Ubuntu's build: `/usr/bin/redis-server`,
  `/etc/redis/redis.conf`, kernel 5.15, and weeks of uptime.
- `CONFIG GET` gives Ubuntu's `redis.conf`, with `bind 0.0.0.0` and
  `protected-mode no`.
- Both protocol forms are accepted: RESP from clients, and inline from nc
  and telnet, with `sdssplitargs`' quoting.
- Redis 6's error strings, as written.

**That is a deliberate departure from Ubuntu's defaults** (loopback only,
protected mode on, the `redis` user), and the reason it is worth running.
The attacks against Redis are chains, and the payload is only seen if
the first step succeeds. Against a correctly configured server the first
step fails.

`-redis-requirepass` is the other common case: a server with a password
the attacker doesn't have. Every command waits for an AUTH that never
succeeds, and every guess is recorded.

### Every step appears to succeed. None happens.

| The attacker sends | A real exposed Redis | This one | Recorded as |
|---|---|---|---|
| `CONFIG SET dir /root/.ssh` | chdirs | `+OK` if the persona has the directory, chdir's error if not; this session only | `redis_config_set_not_applied` |
| `SET x "<key, cron line, PHP>"`, `SAVE` | writes the dump, payload inside, to that path | `+OK` | the path, key names and SHA-256 of the values, under `redis_ssh_key_write`, `redis_cron_write`, `redis_webroot_write` or `redis_file_write` by the path chosen |
| `REPLICAOF <host> <port>` | connects to the rogue master, receives its file | `+OK`; `INFO`/`ROLE` then show the link `down`, forever | `redis_replicaof_not_dialed` |
| `MODULE LOAD /tmp/exp.so` | loads native code | `Error loading the extension`, as a missing file gives | `redis_module_load` |
| `EVAL` with `package.loadlib` (CVE-2022-0543) | on Ubuntu's patched build: `package` is nil | the same error | `redis_lua_escape`, with the script |
| `EVAL` otherwise | runs it | `return <literal>` answered; anything else gets a nil-global error | `redis_eval_not_executed`, with the script |
| `POST /` or `Host:` | closes: cross-protocol attack | closes, no reply | `redis_cross_protocol` |

**The impossibility is structural, not a matter of care.**
`TestThereIsNoWayToWriteDialOrRun` fails the build if the package imports:

- `os`, `io/ioutil` or `path/filepath`;
- `os/exec`, `plugin`, `syscall` or `unsafe`;
- `net/http`;

or calls any `Dial`, `Listen`, `Lookup` or `Resolver` function. It cannot
open a file, start a process, load code or reach a host.
`TestReplicaofNeverDials` also holds a real listener on the master it names
and fails if anything connects.

**Each session has its own keyspace and its own CONFIG**, in memory, gone at
close. One attacker's planted keys and changed `dir` are never shown to the
next. That is the one way it is not a single server, and a scanner that
compares two connections can see it. Pooling them would hand one
attacker's payload to another.

### ATT&CK

These map to what the attempt would have done:

| Recorded as | Technique |
|---|---|
| `redis_ssh_key_write` | T1098.004 SSH Authorized Keys |
| `redis_cron_write` | T1053.003 Cron |
| `redis_webroot_write` | T1505.003 Web Shell |
| `redis_module_load` | T1129 Shared Modules |
| a rogue-master `REPLICAOF` | T1105 Ingress Tool Transfer |
| a Lua escape | T1190 Exploit Public-Facing Application |
| failed AUTH | T1110.001 Password Guessing |

A write to anywhere else maps to nothing, and so do `CONFIG SET` and
ordinary commands. All of these are pinned by tests and checked against
ARTEX's ATT&CK corpus.

### Bounds

- 64 KiB per argument;
- 1024 arguments;
- 64 KiB inline lines;
- 1000 keys and 1 MiB stored per session (Redis's OOM error past either);
- 4 MiB of input per session.

A protocol error is answered and closes, as Redis closes.

### Credentials

- `AUTH` and `HELLO … AUTH` are recorded as `auth.attempt` (scheme
  `redis-auth`). Their input records hold `(redacted)` in place of the
  user and password.
- With no password configured, `AUTH default <anything>` succeeds, as it
  does on a real server, whose default user is `nopass`. It is recorded as
  accepted.

### Verified

- **Protocol tests over real TCP** (75.9% coverage, as the gate measures it) under `-race`:
  - the dialogue;
  - the four write chains and their classification;
  - the no-write/no-dial/no-run guard;
  - REPLICAOF against a live listener;
  - modules and scripts;
  - AUTH in both modes;
  - cross-protocol;
  - the limits;
  - per-session isolation;
  - inline splitting.

  Five consecutive passes.
- **`FuzzReadCommand`.** 20 s clean; added to `make fuzz`.
- **Mutation-checked.** Each of these was broken in turn and made the test
  written for it fail:
  - REPLICAOF dialling the master (caught twice: the live listener and the
    source check);
  - the AUTH password and the HELLO password in input records;
  - the keyspace unbounded;
  - a web-root write unclassified;
  - a Lua escape unseen;
  - cross-protocol answered;
  - requirepass ignored;
  - bulk length unbounded;
  - CONFIG shared across sessions.
- **Driven against the real binary.** The client was a raw-socket Python
  script written separately from the Go tests. `redis-cli` is not
  installed, and installing it is a download this run did not make.
  - The SSH-key chain returned `+OK` at every step. The record names
    `/root/.ssh/authorized_keys`, with the payload's SHA-256.
  - `SLAVEOF` to a live listener: no connection in 1 s.
  - The HTTP line got no reply.
  - The chain verifies.

### Not verified

- **Realism against a real Redis: not measured.** Notably:
  - `EVAL` never runs, so a script that calls `redis.call` gets an error a
    real server would not give;
  - `COMMAND` returns a short table;
  - RESP3 (`HELLO 3`) is refused;
  - only strings are implemented: no lists, hashes or sets.
- **The persona's `/etc/passwd` has no `redis` user.** It is planned with
  the other service users at the end of P7.

## P7f: MySQL

```bash
./bin/deceptiond -mysql-addr 0.0.0.0:3306 ...
```

It presents the login of MySQL 8.0.40, Ubuntu 22.04's package
(`8.0.40-0ubuntu0.22.04.1`):

- protocol 10;
- 8.0's capability flags;
- `utf8mb4_0900_ai_ci`;
- a 20-byte nonce made as MySQL makes it;
- `caching_sha2_password`, 8.0's default;
- TLS, with the certificates MySQL generates for itself on first start: a
  CA and a server certificate, serials 1 and 2,
  `MySQL_Server_8.0.40_Auto_Generated_…`, ten years.
  - These, and the RSA key pair `caching_sha2_password` uses, are
    generated once and kept in `-state-dir/mysql-keys.pem` (0600).

**By default there is no SQL.** Nothing logs in, so no query is ever read.
Every login ends in MySQL's own
`1045 (28000) Access denied for user '<user>'@'<ip>' (using password: YES)`.
`-mysql-accept-logins` changes that; see "Accepting logins" below.

### How the password is obtained, without inventing anything

For an account whose password is not in the server's cache, MySQL 8.0
runs a fixed sequence. This emulator runs it for every account:

1. The client sends a scramble. The server answers
   `perform_full_authentication`.
2. The client sends the password itself:
   - **Over TLS** it sends it in clear. TLS is what the `mysql` client
     prefers by default.
   - **Without TLS** it asks for the server's RSA public key, and sends the
     password XORed with the nonce and encrypted with RSA-OAEP. The Go and
     Python drivers do this.

Either way the server reads the password, and so does this emulator. It is
recorded with `password_source` set to `tls_cleartext` or `rsa`.

- A client speaking `mysql_native_password` (older tools, many brute
  forcers) is switched to `caching_sha2_password` with an AuthSwitchRequest,
  as 8.0 switches it.
- A client that gives up partway is still recorded:
  - with its stage;
  - with the scramble it sent (`scramble_caching_sha2` or
    `scramble_native`) and the nonce. These are enough to test a word list
    against offline. A test proves the recorded inputs check the right
    password.
- An empty password is answered at once with `using password: NO`.

**The handshake record holds the client's connection attributes.**
`_client_name`, `_client_version`, `_os` and `program_name` identify the
tool better than anything else a login carries.

### What it assumes about the host

A real Ubuntu MySQL with no remote accounts answers a remote client with
`Host '…' is not allowed to connect` *before* the handshake, and nothing is
learned. **This one behaves as a server with an account at host `%`**, the
usual way such a server is exposed, so every client reaches the password
step.

### Safety

- `TestThereIsNoWayToReachOut` fails the build if the package imports
  `database/sql`, `os/exec`, `net/http`, `plugin`, `syscall` or `unsafe`,
  or calls any `Dial`, `Listen`, `Lookup` or `Resolver` function.
- Bounds:
  - 16 KiB per packet (MySQL's `1153` error past it);
  - 64 KiB per session, TLS handshake included;
  - 10 s per read (`connect_timeout`);
  - the packet sequence is checked (`1156` out of order).
- A non-MySQL client gets `1043 Bad handshake` and is not recorded as a
  login.

### ATT&CK

- A failed login maps to `T1110.001 Password Guessing`.
- The handshake and the connection map to nothing. A database login is not
  an interactive remote service. Tests pin both.

### Verified

- **Protocol tests over real TCP and TLS** (78.2% coverage, as the gate measures it) under `-race`,
  three consecutive passes. They cover:
  - the greeting;
  - the password over TLS;
  - the password over RSA;
  - the native-client switch;
  - abandoned logins;
  - empty passwords;
  - protocol errors (not MySQL, out of order, too large, SSL not offered,
    silent, budget);
  - key persistence and corruption;
  - the no-reach-out guard.

  The test client is written from the protocol documentation.
- **`FuzzParseResponse`.** 20 s clean; added to `make fuzz`.
- **Mutation-checked.** Each of these was broken in turn and made the test
  written for it fail:
  - a login accepted;
  - the TLS password dropped;
  - the RSA nonce XOR skipped;
  - packet size unbounded;
  - sequence unchecked;
  - an abandoned login unrecorded;
  - the key file world-readable;
  - a dialler added;
  - native clients not switched;
  - the connect timeout ignored.
- **Driven against the real binary.** No MySQL client is installed, and
  installing one is a download this run did not make.
  - `openssl s_client -starttls mysql` shows the auto-generated chain over
    TLS 1.3.
  - A Python client written from the protocol documentation did both paths.
    Its RSA-OAEP was done by `openssl pkeyutl`, not Go. The passwords
    `Autumn2026#` (TLS) and `hunter2 with spaces` (RSA) were recorded
    exactly. The chain verifies.

### Accepting logins (`-mysql-accept-logins`)

Added at the owner's request on 2026-12-10. **Every login is let in**, once
its password has been obtained by the steps above. The login is recorded
with `accepted: true`, before any query, and maps to `T1078.003`.

What follows is a **canned, read-only catalogue**, in `query.go`.

**Nothing is executed:**

- No statement reaches a database.
- No file is read or written.
- Nothing one client sends changes what another sees.

`TestThereIsNoWayToReachOut` covers this file too.

| The client sends | The answer |
|---|---|
| `SELECT @@version_comment`, `VERSION()`, `USER()`, `DATABASE()`, `@@hostname`, about 40 `@@` variables, literals, `AS` aliases | the values a stock Ubuntu 8.0.40 gives, `secure_file_priv` set and `local_infile` off |
| `SHOW DATABASES`, `SHOW TABLES`, `SHOW GRANTS`, `SHOW VARIABLES [LIKE]`, `USE`, `SET`, `COM_PING`, `COM_INIT_DB` | a stock install plus `appdb` (`customers`, `invoices`, `orders`, `sessions`, `users`); the account holds `USAGE` and DML on `appdb.*` |
| `SELECT … FROM` any table | `1142 SELECT command denied`: table names are visible, rows never are |
| `INSERT`, `UPDATE`, `CREATE`, `DROP`, `GRANT`, … | `1044 Access denied … to database` |
| anything else | `1064` syntax error, or `1054`/`1305` for an unknown column or function |

**What attackers reach for once in** is refused, as a server with
`secure_file_priv` set and no UDF library refuses it, and recorded as
`request.denied`:

| Statement | Reply | Recorded as | ATT&CK |
|---|---|---|---|
| `SELECT … INTO OUTFILE/DUMPFILE '<path>'` | `1290` (secure-file-priv) | `mysql_webroot_write` (web root) or `mysql_file_write`, with the path | T1505.003 / — |
| `CREATE FUNCTION … SONAME '<lib>'` | `1126 Can't open shared library` | `mysql_udf`, with the library | T1129 |
| `sys_exec(…)` and the other `lib_mysqludf_sys` calls | `1305 FUNCTION … does not exist` | `mysql_udf` | T1129 |
| `LOAD_FILE('<path>')` | `NULL`, as secure_file_priv makes it | `mysql_file_read` | T1005 |
| `LOAD DATA [LOCAL] INFILE` | `3948` / `1290` | `mysql_file_read` | T1005 |

Every query is also recorded as `session.input`: its first 1 KiB, and the
SHA-256 of a longer one.

**Bounds:**

- 500 commands per session; then `1040` and close;
- 1 MiB of input per session in this mode;
- 16 KiB per packet;
- 10 s per read.

**The result sets work with both client kinds:** those that want EOF
packets, and those that set `CLIENT_DEPRECATE_EOF`.

**Verified:**

- **Tests over real TLS** (79.8% package coverage, as the gate measures it), three consecutive `-race`
  passes:
  - the catalogue;
  - both result-set framings;
  - the attacker statements;
  - the command limit;
  - the login recorded before the queries.
- **Mutation-checked.** Each of these was broken in turn and made the test
  written for it fail:
  - `INTO OUTFILE` undetected;
  - a web-root path unclassified;
  - logins accepted without the flag;
  - table rows readable;
  - the login recorded after the queries;
  - the command limit removed;
  - `CLIENT_DEPRECATE_EOF` ignored;
  - a UDF library undetected;
  - `accepted` not marked;
  - `LOAD_FILE` unrecorded.
- **Driven against the real binary** with the independent Python client,
  over RSA:
  - the login was accepted and `P@ssw0rd!` recorded;
  - `@@version_comment`, `version()`, `user()`, `@@hostname` and
    `SHOW DATABASES` were answered;
  - `select * from users` was denied (`1142`);
  - a web-shell `INTO OUTFILE` was refused and recorded as
    `mysql_webroot_write`;
  - `LOAD_FILE('/etc/passwd')` returned `NULL`, recorded as
    `mysql_file_read`;
  - the chain verifies.

**What gives it away:** a catalogue is not a database.

- `information_schema` cannot be queried.
- An unusual `SELECT` gets a plausible error rather than an answer.
- Every table read is denied, which is a strange grant to give a working
  application account.

### Not verified

- **Realism against a real MySQL: not measured.** The capability flags, the
  handling of malformed packets and the catalogue's answers are written
  from the documentation.
- **The persona's `/etc/passwd` has no `mysql` user.** It is planned with
  the other service users at the end of P7.

## P7g: SMB, as a tripwire

```bash
./bin/deceptiond -smb-addr 0.0.0.0:445 ...
```

**This is detection, not credential capture.** It answers SMB negotiation
as Samba 4.15 (Ubuntu 22.04's) does, records what the client is from how
it negotiates, and refuses every session. This is the network-decoy pattern
the industry uses for SMB tripwires.

**SMB credential capture is not built.** The plan called for it, and the
owner asked for industry-standard practice. Writing it was stopped by an
AI safety check during development, so it was dropped rather than
reworked.

### What it answers

- **SMB1 NEGOTIATE.** A client that also offers `SMB 2.???` or `SMB 2.002`
  gets the SMB2 response Samba sends (dialect `0x02FF` or `0x0202`).
  Windows, smbclient and macOS all start this way.
  - **A client offering only SMB1 is refused without a reply** (`server min
    protocol = SMB2_02`). It is recorded as `smb1_only`. Sweeps for MS17-010
    (EternalBlue) and older worms look like this.
- **SMB2 NEGOTIATE.**
  - Dialects 2.0.2 to 3.1.1, the highest common one chosen.
  - Samba's capabilities for each: DFS, plus leasing and large MTU from
    2.1, plus encryption for 3.0/3.0.2.
  - Signing enabled, not required; 8 MiB maximum sizes.
  - A server GUID kept in `-state-dir/smb-server-guid` (0600), as Samba
    keeps its GUID in `secrets.tdb`.
  - An SPNEGO blob offering NTLMSSP, with Samba's `negHints`.
  - For 3.1.1, a preauth-integrity context (SHA-512, a fresh salt) and an
    encryption context (AES-128-GCM preferred). 3.1.1 without the preauth
    context is `STATUS_INVALID_PARAMETER`; no common dialect is
    `STATUS_NOT_SUPPORTED`.
- **SESSION_SETUP is refused at once with `STATUS_ACCESS_DENIED`.**
  - The security token is **never parsed**. The record holds its size and
    its outer form only: `spnego_init`, `spnego_response`, `raw_ntlmssp`
    or `other`.
  - A test sends a token carrying a marker and fails if any record holds
    any of it.
  - After 8 refusals the connection is closed.
- **Everything else** needs a session: `ECHO` is answered, and other
  commands get `STATUS_USER_SESSION_DELETED`.
- These close the connection:
  - a NetBIOS session request (port 445 does not take one);
  - a message over 64 KiB;
  - a command before negotiation;
  - a second negotiate;
  - a compounded request;
  - anything that is not SMB.

### What is recorded

**The negotiation is the fingerprint.** The record holds:

- SMB1 dialect strings;
- SMB2 dialects;
- client GUID, capabilities and security mode;
- the types of negotiate context offered.

macOS's client, for example, offers contexts `1,2,3,8,5`, a combination
that identifies it.

### ATT&CK

None of these maps to a technique by itself: negotiation, a refused session
and an SMB1-only sweep are all worth an alert, but none is a technique.
Pinned by a test.

### Verified

- **Tests over real TCP** (87.1% coverage, as the gate measures it), three consecutive `-race`
  passes:
  - 3.1.1 with its contexts, and the older dialects;
  - the refusals;
  - the SMB1 upgrade;
  - SMB1-only;
  - refused sessions with no token content recorded;
  - other commands;
  - framing;
  - GUID persistence;
  - the no-reach-out guard.

  The test client is written from MS-SMB2.
- **`FuzzMessages`.** Arbitrary frames against a live emulator, 20 s clean;
  added to `make fuzz`.
- **Mutation-checked.** Each of these was broken in turn and made the test
  written for it fail:
  - a session accepted;
  - token bytes recorded;
  - SMB1-only answered;
  - the setup limit removed;
  - preauth not required;
  - message size unbounded;
  - commands allowed before negotiate;
  - a dialler added;
  - the GUID file world-readable;
  - cipher preference reversed.

  One mutant was first "caught" because it didn't compile. It was redone
  so it compiles, and its test caught it.
- **Driven against the real binary with macOS's own `smbutil`** (`smbutil
  view -N //guest@127.0.0.1:4455`):
  1. It sent SMB1 with `SMB 2.???` and was moved up.
  2. It negotiated 3.1.1.
  3. Its session setup was refused, and it reported
     `server rejected the authentication`.

  The token was recorded as `spnego_init`, 74 bytes, nothing more. The
  chain verifies.

### Not verified

- **Realism against a real Samba: not measured.** Notably:
  - a real Samba lets a session through, or maps it to guest, where this
    refuses all of them;
  - whether Samba 4.15 also sends a signing-capabilities context is
    unverified;
  - the reply to an SMB1-only client (here, a close) is unverified.
- **The persona's `/etc/passwd`:** Samba runs as root, so it needs no
  service user.

