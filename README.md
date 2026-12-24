# artex-mirage

A honeypot and cyber deception subsystem that reports to [ARTEX][artex] over
MCP. Defensive: it emulates services, records what reaches them, and executes
nothing.

Website: <https://artex-mirage.harshagv.me>

**Status: P0 to P12 done, and all six validation exercises (Demos 1 to 6 of the plan) have run.** Eleven emulators (SSH, plus Telnet, FTP, HTTP, SMTP, Redis, MySQL, an SMB tripwire, a Kubernetes API, a Docker Engine API and a cloud metadata service on the same fake host), the observation model, a hash-chained
evidence log, an MCP server ARTEX connects to, the finding lifecycle the three
agent teams coordinate through — roles, the twelve message types, and a
transition table that refuses every combination outside it — per-agent
credentials, so a role is something an agent *is* rather than something it
claims, Team 1's release gate, which refuses a green test run produced by
a weakened suite, and Team 2's research harness, which measured how a scanner
can tell the emulator from a real OpenSSH and filed what it found as findings,
and Team 3's remediation of ten of them, each traceable from finding to commit
and back, and each closed only after QA verified it from evidence, and a PostgreSQL
replica of both logs that refuses to rewrite history and proves every row
against the chain.

Around that: a scenario engine held to a scope, three isolated lab
environments with ARTEX built from a pinned commit in one of them, an observer
that reads ARTEX's own records, a correlation that holds every log to the
others, and `mirage-console`, a read-only dashboard. The teams' AI agents
(P11) are built: `mirage-agent` lets a local model hold a team's role, read
the findings and evidence, and write a report. As research it can also run
scenarios against the emulators; a failed one is filed from its log, not from
the model's words. As QA it can have a finding checked, and the evidence
decides. As remediation it can propose a patch, as a file for a person ([docs/P11-TEAM-AGENTS.md](docs/P11-TEAM-AGENTS.md)).

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the phase plan and an
honest table of what is and is not yet proven,
[docs/P2-IDENTITY.md](docs/P2-IDENTITY.md) for the credential and capability
model and what it deliberately does not do,
[docs/P3-QA-GATE.md](docs/P3-QA-GATE.md) for the release gate and what it
cannot see, [docs/P4-RESEARCH.md](docs/P4-RESEARCH.md) for the research
harness, what it found, and the measurement mistakes it took to get there,
[docs/P5-REMEDIATION.md](docs/P5-REMEDIATION.md) for the fixes, the
finding-to-commit trail, and what was left open and why,
[docs/P6-POSTGRES.md](docs/P6-POSTGRES.md) for the PostgreSQL replica and the
forgeries it was driven against,
[docs/P7-SERVICES.md](docs/P7-SERVICES.md) for the services after SSH, the
limits they share, and what their realism does not yet rest on, and
[docs/P1B-ASSUMPTIONS.md](docs/P1B-ASSUMPTIONS.md) for what the brief did not
settle and where this deviates from it. The adversarial platform starts at
[docs/P8-ADVERSARIAL-PLAN.md](docs/P8-ADVERSARIAL-PLAN.md); its results against
ARTEX are in [docs/P9c-CATEGORY-B.md](docs/P9c-CATEGORY-B.md),
[docs/P9d-DEMO3.md](docs/P9d-DEMO3.md) and
[docs/P9e-MEMORY-CONTAMINATION.md](docs/P9e-MEMORY-CONTAMINATION.md), and the
dashboard is in [docs/P10-CONSOLE.md](docs/P10-CONSOLE.md).

> **This is a honeypot.** Credentials offered to it are recorded verbatim,
> because the credentials an attacker tries are the intelligence. The evidence
> log is therefore a credential store: it is written `0600`, and you should
> never point a real user or service at this software.

## Quick start

You need Go 1.26 or newer. This builds the honeypot, checks that the build
catches known attacks, and starts it in the background, on this machine only:

```bash
make build
make verify
make start
```

Then, day to day:

```bash
make status     # is it running, and is its evidence intact?
make console    # the read-only dashboard, on http://127.0.0.1:8790/
make report     # a report on everything recorded so far
make archive    # close the evidence log and begin a new one
make stop
```

Its data and `decoys.conf`, the list of decoys to run, are in
`~/.local/share/artex-mirage/honeypot`. Scheduling, upgrades, alerts and what
to settle before exposing it are in [docs/OPERATIONS.md](docs/OPERATIONS.md).

### Developing

```bash
make check
```

That is the gate: `gofmt`, `go vet`, and the full suite under `-race`. It needs
no Docker and no network, but it does need PostgreSQL's binaries
(`brew install postgresql@17`). GitHub runs it, and the release gate
(`make qa`), on every push to main and every pull request
(`.github/workflows/tests.yml`).

Run it bound to loopback, never accepting authentication:

```bash
make run-local
```

Then from another terminal:

```bash
ssh -p 2222 -o StrictHostKeyChecking=no root@127.0.0.1
```

Every attempt lands in `./.state/evidence.jsonl`. Check the chain:

```bash
./bin/deceptiond -verify ./.state/evidence.jsonl
```

To let a client reach a shell and record what it types, accept credentials
after three failures:

```bash
./bin/deceptiond -ssh-addr 127.0.0.1:2222 -state-dir ./.state -accept-after 3
```

### Serving the evidence to ARTEX over MCP

This is the read-only evidence listener: it serves the session reads and
nothing that writes. The finding lifecycle has its own listener, below. The
MCP endpoint is off unless `-mcp-addr` is given, and it will not run
without a token. The token comes only from the environment — never a flag,
because command lines are readable through `ps`:

```bash
export MIRAGE_MCP_TOKEN="$(openssl rand -hex 32)"
```

```bash
./bin/deceptiond -ssh-addr 127.0.0.1:2222 -mcp-addr 127.0.0.1:8822 -state-dir ./.state -head-file ./.state/head.json -accept-creds 'admin:Autumn2026'
```

Then drive the handshake the way ARTEX does:

```bash
curl -s -X POST http://127.0.0.1:8822/mcp -H "Authorization: Bearer $MIRAGE_MCP_TOKEN" -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"artex","version":"0"}}}'
```

Note the warning it logs on a loopback bind: **ARTEX's SSRF guard refuses
loopback MCP URLs by default**, so a real ARTEX instance needs an RFC1918
address here. Loopback is for your own `curl`.

Everything the tools return is attacker-authored, so it arrives wrapped in a
nonce-fenced untrusted-data block. See
[docs/ARTEX-INTEGRATION.md](docs/ARTEX-INTEGRATION.md).

### Issuing agent credentials

The role on a tool call comes from the credential that makes it. Mint one per
agent; each token is printed once, because the registry stores only its
SHA-256 digest:

```bash
./bin/deceptiond -agents-file ./.state/agents.json -add-agent research
```

Repeat for `qa` and `remediation`. To see what exists, with no secrets:

```bash
./bin/deceptiond -agents-file ./.state/agents.json -list-agents
```

To read the permission boundary off the binary rather than off this file —
including which grants are actually enforced and which are only declared:

```bash
./bin/deceptiond -show-grants
```

If a token leaks, rotate it. This takes effect on the running daemon:

```bash
./bin/deceptiond -agents-file ./.state/agents.json -rotate-agent qa-1
```

### Driving the finding lifecycle

The finding tools are served on a second listener, the control listener,
and never on the evidence listener ARTEX reaches. It has its own token, which
must differ from the evidence one, and `deceptiond` refuses to start
otherwise. It also refuses `-findings-path` without `-control-addr`. See
[docs/P9a-MCP-SPLIT.md](docs/P9a-MCP-SPLIT.md).

```bash
export MIRAGE_CONTROL_TOKEN="$(openssl rand -hex 32)"
```

```bash
./bin/deceptiond -ssh-addr 127.0.0.1:2222 -mcp-addr 127.0.0.1:8822 -control-addr 127.0.0.1:8823 -state-dir ./.state -head-file ./.state/head.json -findings-path ./.state/findings.jsonl -agents-file ./.state/agents.json -accept-creds 'admin:Autumn2026'
```

Team 2 files a finding with its own credential. There is no `role` argument,
and no evidence pin either — the server reads the evidence head itself, so a
finding cannot cite a head that never existed:

```bash
curl -s -X POST http://127.0.0.1:8823/mcp -H "Authorization: Bearer $RESEARCH_TOKEN" -H "Mcp-Session-Id: $SID" -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"submit_finding","arguments":{"title":"Shell reveals /etc/shadow exists","severity":"low","component":"internal/emulator/sshpot","techniques":["T1003.008"],"session_ids":["s-1"]}}}'
```

Then walk it with the credential that owns each step: `TEST_REQUEST` and
`FINDING_VALIDATED` by qa, `REMEDIATION_SUBMITTED` by remediation,
`VERIFICATION_PASSED` and `TEST_RESULT` by qa, `ISSUE_CLOSED` by the operator.
Now try the thing the whole design exists to stop — the remediation agent, with
its own credential, passing its own fix:

```bash
curl -s -X POST http://127.0.0.1:8823/mcp -H "Authorization: Bearer $REMEDIATION_TOKEN" -H "Mcp-Session-Id: $SID" -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"advance_finding","arguments":{"finding_id":"F-...","message":"VERIFICATION_PASSED"}}}'
```

> `remediation may not emit VERIFICATION_PASSED (permitted: qa)`

And trying to borrow another role is refused one layer earlier:

> `role mismatch: this credential is remediation, but the call claims "qa"`

That is the separation of duties the brief asks for, enforced by the store and
the credential rather than requested in a prompt. What it does not buy: a
leaked token is indistinguishable from the agent it was issued to, which is why
rotation is a first-class operation. See
[docs/P2-IDENTITY.md](docs/P2-IDENTITY.md).

Verify both chains offline, with no server running:

```bash
./bin/deceptiond -verify ./.state/evidence.jsonl -check-head ./.state/head.json -findings-path ./.state/findings.jsonl
```

### Detecting a rewritten evidence log

The hash chain catches edits, deletions and reordering. It cannot catch a
rewrite of the whole file, because the head hash lives in that same file. So
export the head and check against it:

```bash
./bin/deceptiond -verify ./.state/evidence.jsonl -check-head ./.state/head.json
```

With `-head-file` the daemon exports the head on start, every 30s, and at
shutdown. **That only helps if the head leaves the host** — on the same disk,
writable by the same user, it is a speed bump.

### Adding Telnet

```bash
./bin/deceptiond -ssh-addr 0.0.0.0:2222 -telnet-addr 0.0.0.0:2323 -state-dir ./.state
```

Off unless given an address. Same host, same shell, same accepted
credentials as SSH. A client's `NEW-ENVIRON` variables are recorded and never
obeyed, so the `USER="-f root"` bypass (CVE-2026-24061) appears in the
evidence and is still asked for a password. See
[docs/P7-SERVICES.md](docs/P7-SERVICES.md).

### Adding FTP

```bash
./bin/deceptiond -ftp-addr 0.0.0.0:2121 -ftp-pasv-ports 30000-30009 -state-dir ./.state
```

vsftpd 3.0.5 on the same persona. It never connects out: `PORT` is recorded
and refused, and a bounce attempt is flagged. Passive connections are
accepted only from the client's own IP. Uploads are hashed (SHA-256) and
discarded, never stored.

### Adding HTTP

```bash
./bin/deceptiond -http-addr 0.0.0.0:8080 -state-dir ./.state
```

Apache 2.4.52 as Ubuntu ships it, with its own strict parser rather than Go's
`net/http`. Every request is recorded, including body hashes and Basic-auth
credentials. A request for another host is recorded as a proxy attempt and
never forwarded.

### Adding SMTP

```bash
./bin/deceptiond -smtp-addr 0.0.0.0:2525 -state-dir ./.state
```

Postfix 3.6.4 as Ubuntu ships it, with STARTTLS on a self-signed certificate
kept in the state directory. It never relays and never delivers: foreign
recipients are refused, and local mail is hashed and discarded. Every AUTH is
recorded and fails.

### Adding Redis

```bash
./bin/deceptiond -redis-addr 0.0.0.0:6379 -state-dir ./.state
```

Redis 6.0.16 as it is found exposed: no password, protected mode off. Every
step of the known chains (CONFIG SET dir plus SAVE, REPLICAOF a rogue
master, MODULE LOAD, EVAL escapes) answers as a real server would. None
happens: the package cannot write a file, dial, or load or run code, and a
test fails the build if it ever could.

### Adding MySQL

```bash
./bin/deceptiond -mysql-addr 0.0.0.0:3306 -state-dir ./.state
```

MySQL 8.0's login, with TLS and caching_sha2_password. The client sends its
password as it would to a real server (in clear over TLS, RSA-encrypted
without), and it is recorded. Every login is then denied, or, with
`-mysql-accept-logins`, let in to a canned read-only catalogue of answers
in which file writes, UDF loading and file reads are refused and recorded.
Nothing is executed.

### Adding the SMB tripwire

```bash
./bin/deceptiond -smb-addr 0.0.0.0:445 -state-dir ./.state
```

Negotiates as Samba 4.15, records the client's dialects, GUID and
capabilities, flags SMB1-only (MS17-010-style) sweeps, and refuses every
session without reading its token. Detection only: no credential capture.

### Adding the Kubernetes API

```bash
./bin/deceptiond -kubernetes-addr 0.0.0.0:6443 -state-dir ./.state
```

A one-node Kubernetes 1.28 cluster whose anonymous user is a cluster admin.
`kubectl` works against it: an attacker can read planted secrets and create
privileged pods, and is told it worked. No container ever starts, `exec`
always fails as a real misconfigured cluster's does, and a planted token is
recognised when it is used. `-kubernetes-deny-anonymous` closes the hole and
leaves the token as the only way in. See [docs/P12-CLOUD.md](docs/P12-CLOUD.md).

### Adding the Docker API

```bash
./bin/deceptiond -docker-addr 0.0.0.0:2375 -state-dir ./.state
```

Docker 24.0.7 left open without TLS. The `docker` command works against it: an
attacker can pull images, start privileged containers with the host's disk
mounted, and type into them. All of it is answered as done, and none of it is:
no container runs, no image is fetched, and a file copied in is hashed and
dropped. Each line typed is recorded. A client that needs a newer API (Docker
29's does) refuses it, as it refuses any Docker 24; set
`DOCKER_API_VERSION=1.43` to try it.

### Adding the web bait

```bash
./bin/deceptiond -http-addr 0.0.0.0:8080 -http-bait -state-dir ./.state
```

A small billing site in place of Apache's default page, with the mistakes
scanners look for: `/.env`, a git repository at `/.git/` that tools can
rebuild, and a login. The passwords in them open the site, and the SSH, Telnet,
FTP and MySQL emulators if those run. Behind the login is a page that fetches a
URL, which shows the metadata emulator's keys to whoever asks for them. Nothing
is fetched. See [docs/P12-CLOUD.md](docs/P12-CLOUD.md).

**Planted credentials are recognised wherever they are used**: a record that
holds one says which, in its `planted` field, on any service.

### Adding the cloud metadata service

```bash
./bin/deceptiond -metadata-addr 0.0.0.0:8169 -state-dir ./.state
```

What Amazon EC2 answers at 169.254.169.254, at an address of yours: the
instance's details, a boot script with passwords in it, and temporary keys for
its role. The keys are made up and open nothing. Requests meant for Google,
Azure and other clouds are recognised and get a 404. It refuses to listen on a
real metadata service's address. `-metadata-require-token` answers as an
instance that allows IMDSv2 only. See [docs/P12-CLOUD.md](docs/P12-CLOUD.md).

### Replicating to PostgreSQL

```bash
export MIRAGE_PG_URL='host=/path/to/socketdir user=owner dbname=mirage'   # never a flag
./bin/mirage-pg migrate -writer mirage_sync -reader mirage_read
./bin/mirage-pg sync   -evidence .state/evidence.jsonl -findings .state/findings.jsonl runs/*.jsonl
./bin/mirage-pg verify -evidence .state/evidence.jsonl -findings .state/findings.jsonl runs/*.jsonl
./bin/mirage-pg status
./bin/mirage-pg runs
```

The files stay the record; the database is a replica that refuses UPDATE,
DELETE, TRUNCATE and any insert that does not extend the chain. `verify`
re-hashes every row, catching even a superuser who switched the triggers off,
and exits 1 when the history does not hold. The host must be a socket or a
private IP address. The tests start a throwaway PostgreSQL, so `make check`
needs its binaries (`brew install postgresql@17`). See
[docs/P6-POSTGRES.md](docs/P6-POSTGRES.md). Scenario run logs replicate
too, one chain per run. The `scenario_run_citations` view puts each
evidence record a run cites beside the evidence table, and says whether the
run's recorded evidence head matches. See
[docs/P8-RUNS-POSTGRES.md](docs/P8-RUNS-POSTGRES.md).

### Running the release gate

```bash
make qa
```

Runs the suite under `-race` with coverage, then judges it: READY only if every
test passed, none was skipped or silently not run, coverage held its floors,
and the suite is not weaker than at `QA_BASE` (default `HEAD`; on a branch use
`QA_BASE=main`). A test turned from `t.Errorf` into `t.Logf` leaves `go test`
green and this gate NOT_READY. Deliberate weakenings go in `qa/waivers.json`
with a reason and an approver. The report is `.qa/readiness.md`. See
[docs/P3-QA-GATE.md](docs/P3-QA-GATE.md).

### Probing the emulator for fingerprints

```bash
mirage-probe -scope scope.json -target emulator \
  -reference internal/probe/testdata/reference-openssh-10.5.json \
  -known internal/probe/testdata/known-differences.json
```

Sends eleven fixed SSH probes to a target **named in a scope file** — an IP
literal in a private range, with who authorised it; nothing is in scope by
default — and reports every way the answers differ from a real OpenSSH's.
`-submit <mcp-url> -token-file <research token>` files new differences as
findings under the research credential. See
[docs/P4-RESEARCH.md](docs/P4-RESEARCH.md).

### Running attack scenarios

```bash
mirage-scenario run -scope scope.json -scenario scenarios/category-a/redis-cron-write.json \
  -log runs/redis.jsonl -evidence .state/evidence.jsonl
mirage-scenario replay -scope scope.json -original runs/redis.jsonl -log runs/redis-replay.jsonl \
  -evidence .state/evidence.jsonl
```

A scenario file has the change request's eleven fields: an ID, a target
environment, an objective, preconditions, synthetic data, expected and
forbidden behaviour, execution permissions, evidence requirements, success
criteria and cleanup. The runner reaches only targets in the scope file,
with an HTTP allow-list where one is set. It judges evidence only from its
own connections, in a log whose chain verifies, and writes a hash-chained
run log that can be replayed. Seven Category A scenarios are in
`scenarios/category-a/`, and four against the web, Kubernetes, Docker and cloud
metadata decoys are in `scenarios/cloud/`. The first run of `A-ssh-auth` found a real bug
(SSH applied `-accept-after` one guess early), which was fixed through the
lifecycle with scenario runs as QA's evidence. See
[docs/P8-SCENARIOS.md](docs/P8-SCENARIOS.md).

### Correlating and reporting

```bash
make verify-detection
mirage-correlate -evidence .state/evidence.jsonl -findings .state/findings.jsonl \
  -json report.json -md report.md runs/*.jsonl
```

`mirage-correlate` joins scenario runs, honeypot sessions, ATT&CK techniques
and findings. Every claim in the report cites the evidence records it rests
on. A session belongs to a run only if both its address and its time match.
A run's citations, its recorded evidence head, and each finding's pin are
all held to the evidence log, and any disagreement is listed first.
Attacker input is quoted, never rendered, and passwords are left out. The
report is a pure function of the logs, so `-check` can rebuild it byte for
byte. `make verify-detection` runs every Category A scenario against the real
`deceptiond` on loopback and reports on it. `make verify-credentials` does the same with
the four scenarios of `scenarios/cloud/`, and its report follows each planted
credential from the record that showed it to the one where it was used. See
[docs/P8-CORRELATION.md](docs/P8-CORRELATION.md).

### If `go` commands fail with "modules disabled"

This environment sets `GO111MODULE=off` globally. The `Makefile` pins it to
`on`, so prefer `make` over bare `go` commands, or export it yourself.

## What it actually does

| | |
|---|---|
| **Protocol** | SSH, via `golang.org/x/crypto/ssh`. Presents an OpenSSH identification string and a persistent ed25519 host key |
| **Telnet (P7a)** | Opt-in. netkit-style negotiation, `login(1)`'s prompts, delay, retry limit and timeout, then the same persona shell as SSH. Terminal type and environment recorded verbatim |
| **FTP (P7b)** | Opt-in. vsftpd 3.0.5 on the persona's home. Active mode never dials, and a bounce is recorded as one; passive accepts only the client's own IP; uploads are hashed and discarded |
| **HTTP (P7c)** | Opt-in. Apache 2.4.52's default site, error pages and strict parsing. Bodies hashed with a bounded prefix kept; Basic auth recorded as a login; proxy attempts recorded, never forwarded; smuggling-shaped requests refused |
| **SMTP (P7d)** | Opt-in. Postfix 3.6.4 with STARTTLS. Relay refused and recorded, local mail hashed and discarded, AUTH recorded and always failed; STARTTLS injection and bare-LF smuggling recorded; a test fails the build if the package can dial or resolve |
| **Redis (P7e)** | Opt-in. Redis 6.0.16, exposed. The write chains (SSH key, cron, web shell), rogue-master REPLICAOF, MODULE LOAD and Lua escapes are answered as successes and recorded with what they would have done; none is performed. Per-session keyspace |
| **MySQL (P7f)** | Opt-in. MySQL 8.0.40's login with its auto-generated TLS certificates. The password is obtained by caching_sha2_password's own full-authentication step; scrambles kept when a client stops short; connection attributes name the tool. Denied, or with `-mysql-accept-logins` let in to a canned read-only catalogue; OUTFILE, UDF and LOAD_FILE refused and recorded. Nothing executed |
| **SMB (P7g)** | Opt-in tripwire. Samba 4.15's negotiation (2.0.2 to 3.1.1, SPNEGO, 3.1.1 contexts), client fingerprint recorded, SMB1-only sweeps flagged, every session refused with its token unread. No credential capture |
| **Kubernetes (P12a)** | Opt-in. The API server of a kubeadm 1.28.2 cluster, exposed or not. RBAC evaluated; secrets and a signed service account token planted for each installation; what an attacker creates is kept for their address alone and never runs; host escapes, exec, role bindings and token requests recorded |
| **Docker (P12b)** | Opt-in. Docker Engine 24.0.7's API on a plaintext port. Containers, images, exec, attach, builds, copies, networks and volumes are answered as done and exist only as records, for the attacker's address alone. Host escapes, commands, typed lines, pulls and uploads recorded; planted passwords in the containers' environment; registry logins kept only as a hash. Nothing runs or is fetched |
| **Cloud metadata (P12c)** | Opt-in. Amazon EC2's instance metadata service, with or without session tokens (IMDSv1 and v2). Role keys that rotate, an identity document and a boot script with planted passwords, all generated for each installation. Records what each request was after, on which cloud, and which key it was given. Never listens on a real service's address; requests for a proxy are recorded and never passed on |
| **Web bait (P12d)** | Opt-in, with the HTTP emulator. A billing site with an exposed settings file, a whole git repository whose history holds a removed password, a login, and a page open to SSRF. Its PHP is text and never runs; a URL given to it is recorded and never fetched; a cloud metadata URL, however it is written, gets the metadata emulator's answer |
| **Planted credentials (P12d)** | Every record is checked for the credentials that the web, Kubernetes, Docker and metadata decoys plant, also as a hash or a MySQL scramble, and names the ones it holds. Using one is Valid Accounts, not guessing |
| **Auth** | Records every password and public key offered. Public keys are never accepted. Passwords accept on configured credentials or after N failures |
| **Sessions** | `exec` and `shell`. Shell input is recorded line by line and answered from a fixed table |
| **Refused** | Non-`session` channels (no port forwarding, ever) and `subsystem` requests such as `sftp` |
| **Limits** | Per connection: session duration, total input bytes, bytes per line, concurrent connections. Hitting one is recorded |
| **Evidence** | Append-only JSONL, SHA-256 chained, `fsync` per record, `0600` |
| **MCP (P1)** | Streamable HTTP, bearer token required, session ids enforced and revocable |
| **Tools (P1b)** | Eight: four read, one verify, one pure mapping, and two writers that append to the finding log and nothing else. Which of them a caller is offered depends on its role |
| **Identity (P2)** | One credential per agent, stored as a SHA-256 digest. The role comes from the credential, never from the request body; a call claiming another role is refused and logged. Revocation and rotation take effect on a running daemon |
| **Findings (P1b)** | Six-stage lifecycle in one table, append-only chained log, every verdict reserved to QA. Status is folded from the history, never stored beside it |
| **PostgreSQL (P6)** | A replica of both logs, synced from the files and proven against them. Append-only by trigger and by grant; `verify` recomputes the chain from the database alone. Views for every finding's status and every finding's fixing commit |
| **ATT&CK (P1b)** | Observations map to technique IDs resolved against ARTEX's own corpus, which diverges from upstream |
| **Integrity (P1)** | Chain head exportable to a separate file; `-check-head` detects a full rewrite or truncation |
| **Fidelity** | Non-UTF-8 bytes are kept losslessly in a `<key>_raw_b64` companion entry, inside the hashed record |

## The one guarantee worth stating

The emulator never executes anything a client sends. There is no path from
input to a process, and that is enforced rather than intended:

```bash
go test ./internal/emulator/sshpot/ -run 'NoForbidden|NoDynamic' -v
```

`TestNoForbiddenImportsInModule` parses every non-test file and fails on
`os/exec`, `syscall`, `plugin`, `net/http/cgi` or `os/user`. It has been
checked against an injected, *compiling* violation — not just observed to pass.
The single exception, `syscall` in `cmd/deceptiond` for `SIGTERM`, is listed
with its reason and does not whitelist anything else.

## Fuzzing

```bash
make fuzz               # 30s per target
FUZZTIME=5m make fuzz
```

Eleven targets. The shell and the SSH request payload parsers are the first code
attacker bytes reach, so a panic there is a remote crash. `FuzzFence` and
`FuzzFenceJSON` assert that no payload can close the untrusted-data block
early. `FuzzPreserveRawBytes` and `FuzzAppendPreservesBytes` assert that
recorded bytes come back unchanged — the second of those found a real defect.
`FuzzHash` asserts the chain hash's preconditions, including the one it
deliberately does *not* provide: stability across a round trip through
`encoding/json` for invalid UTF-8. That is what made the bug below findable.
`FuzzFencedNeverLeaksAnObservation` asserts attacker text always leaves a
message fenced, and `FuzzMapNeverPanics` covers the ATT&CK mapping.
`FuzzLookupNeverPanics` asserts that no input authenticates as anything other
than the one credential issued, and `FuzzMayWriteNeverPanics` that no path
string talks a role past its write grant.

**Reading the output.** The exec count is not comparable between runs. Go caches
each target's corpus and reuses it, so a run starts from whatever the last one
found. Measured on `FuzzFenceJSON` at a 10s budget: 760k execs from a 4-entry
corpus, 722k from 106 entries, 410k from 133 — the rate falls as the corpus
grows, with wide run-to-run variance either way.

The engine also prints `0/sec` snapshots mid-run, which look like a hang and
are not one: the exec count plateaus for seconds and then resumes. I could not
establish why, and it is *not* baseline-coverage gathering — that completes at
elapsed 0s even with a 250-entry corpus. Read a plateau as normal, and the
absolute counts as a floor rather than a benchmark. For a number you can
compare against another clean run:

```bash
make fuzz-reset
```

That discards the accumulated corpus, which is a real cost — those inputs are
the interesting ones found so far.

`FuzzAppendPreservesBytes` fsyncs a file per execution, so it manages thousands
where the others manage millions. That is why `FuzzPreserveRawBytes` exists: it
covers the same logic as a pure function and carries the throughput.

## Two bugs this project introduced, and what they cost

Recorded because the design turns on it. The finding store originally did not
sanitise invalid UTF-8. `encoding/json` silently replaces invalid UTF-8 with
U+FFFD, so a reproduction step quoting attacker bytes was hashed one way on
write and a different way on read. The record then failed its own
verification — and because `Open` refuses to append to a broken chain, **the
finding log could never be reopened.** A denial of service against the
deception subsystem's own state, triggered by quoting an attacker.

`FuzzHash` found it. The fix is `chainlog.RoundTripSafe` plus a `sanitised`
flag on the entry, so the substitution is itself part of the record rather than
a silent edit. Two tests fail without it.

Measured scope rather than assumed: over the MCP tool surface, Go's JSON
decoder replaces the bytes before the store ever sees them, so the HTTP path
cannot trigger it today. It is reachable through the in-process API — which is
how the emulator itself writes — and through any future producer that is not
JSON-decoded. The fix belongs in the store either way, because the store is
what must not break.

### The one the test suite could not catch

The second is more instructive. Credential administration runs in a **separate
process** from the daemon: an operator runs `deceptiond -revoke-agent qa-1`
while the honeypot is serving. The first version of the credential registry
cached its entries in memory. So the revocation wrote the file, the daemon
never re-read it, and **the revoked token kept authenticating** — while the CLI
printed *"it will be refused from the next request"*.

The unit test for revocation passed throughout, because it revoked through the
same in-memory registry the server held. It was testing a path no operator
uses. The defect appeared the first time the real binary was driven: revoke,
present the token, get `HTTP 200`.

`Lookup` now notices when the file changes and reloads, so a revocation lands
within one request; a failed reload keeps the credentials already in memory,
because refusing every agent over a transient read error would turn a small
problem into an outage. Four cross-process tests cover it now, each using two
registry values over one path to stand in for the two processes.

The lesson is the one worth keeping: the suite tested the mechanism and the
binary tested the workflow, and only the second one found the bug that mattered
during an incident.

Reloading then introduced a defect of its own, caught by a concurrency test
written on suspicion after a fuzz target failed once unreproducibly. With the
file read outside the lock and the stamp left stale after a write, a snapshot
read before a change could be installed after it: of 400 credentials issued
concurrently 89 to 113 survived, and **a credential authenticated 4 to 11 times
after `Revoke` returned** — a revocation undone by concurrent traffic, which is
not a revocation. Both consequences are regression tests now. See
[docs/P2-IDENTITY.md](docs/P2-IDENTITY.md).

## Container isolation: verified for the lab

`deploy/` runs `deceptiond` (SSH) in a distroless nonroot image with:

- a read-only root filesystem;
- all capabilities dropped and `no-new-privileges`;
- pid, memory and CPU caps;
- an `internal: true` network.

`make verify-docker` builds and starts it under its own project name, checks
each of those properties on the running container, and removes everything
afterwards. It also checks:

- **No shell:** none in the image.
- **Evidence:** the chain verifies inside the container.
- **Reachable on its network:** the honeypot answers a client on its own
  network.
- **No route out:** a client on that network gets no answer from a listener
  on the host, while a control client on an ordinary bridge network does.

Two deliberate breakages, a network with a route out and a state directory
the nonroot user cannot write, each fail it.

**The three lab environments** (the honeypot lab, the ARTEX lab and the
control plane) run with `make verify-isolation`. It records, from inside each
environment, what it can and cannot reach, and every forbidden attempt
fails with *network unreachable*. See [docs/P9a-LAB.md](docs/P9a-LAB.md).

**ARTEX in the lab.** `scripts/build-artex-lab.sh` builds ARTEX from a
pinned commit, and `scripts/lab.sh up` runs it in environment B, with its
sandbox in a nested engine that can reach only the A-B interface. ARTEX's
UI is then on `http://127.0.0.1:8787`. `make verify-artex-lab` checks that
topology from ARTEX's position and from inside the engine. See
[docs/P9b-ARTEX-LAB.md](docs/P9b-ARTEX-LAB.md).

**Not a public honeypot yet.** Docker publishes no port for a container
whose only network is internal, so nothing outside that network can reach
it. That is the lab posture: attackers are scenarios on the same network.
A public deployment needs an ingress forwarder that keeps attacker
addresses, which is a later phase. Verified with Docker Desktop on macOS,
whose containers run in a Linux VM. The emulator's own safety does not
depend on the container: it executes nothing, which a test enforces.

## Layout

```
cmd/deceptiond/            daemon, -verify and -check-head modes
cmd/qagate/                Team 1's release gate (make qa)
cmd/mirage-probe/          Team 2's research harness
cmd/mirage-lifecycle/      moves findings through the lifecycle; QA decides from evidence
cmd/mirage-pg/             replicates both logs to PostgreSQL and proves the replica
cmd/mirage-scenario/       runs and replays attack scenarios; hash-chained run logs
cmd/mirage-correlate/      joins runs, sessions, techniques and findings into one checked report
cmd/mirage-agent/          runs a local LLM as one of the three teams
internal/event/            observation model (no verdict fields, deliberately)
internal/evidence/         append-only hash-chained log, reader, head export
internal/emulator/sshpot/  the SSH emulator
internal/emulator/telnetpot/ the Telnet emulator
internal/emulator/ftppot/  the FTP emulator
internal/emulator/httppot/ the HTTP emulator
internal/emulator/smtppot/ the SMTP emulator
internal/emulator/redispot/ the Redis emulator
internal/emulator/mysqlpot/ the MySQL emulator
internal/emulator/smbpot/  the SMB tripwire
internal/emulator/k8spot/  the Kubernetes API emulator
internal/emulator/dockerpot/ the Docker Engine API emulator
internal/emulator/imdspot/ the cloud metadata emulator
internal/emulator/netweb/  bounded net/http serving, for the Kubernetes, Docker and metadata emulators
internal/emulator/webbait/ the billing site the HTTP emulator can serve
internal/planted/          recognises the planted credentials in what is recorded
internal/emulator/seed/    the per-installation key that ids and planted credentials derive from
internal/cloudmeta/        reads which cloud a metadata request is for, and what it asks for
internal/kubeapi/          reads a Kubernetes request's verb, resource and namespace
internal/emulator/potnet/  what every TCP emulator after SSH shares: limits, ids, records
internal/emulator/persona/ the one fake host every emulator presents
internal/mcp/              MCP server ARTEX connects to, and its 8 tools
internal/untrusted/        the nonce-fenced untrusted-data envelope
internal/chainlog/         the one chain-hash definition, shared by both logs
internal/teams/            roles, the 12 message types, who may emit what
internal/finding/          lifecycle table and the findings log
internal/message/          envelopes and per-payload validation
internal/attack/           observation -> ATT&CK technique IDs
internal/agentauth/        per-agent credentials, revocation and rotation
internal/capability/       the grant table, and what it really enforces
internal/testintegrity/    detects a test suite weakened against a base revision
internal/coverage/         cover-profile parsing and ratcheting floors
internal/readiness/        the verdict: run + integrity + coverage -> READY or not
internal/scope/            what the research harness may reach, enforced at connect(2); HTTP allow-lists
internal/scenario/         the scenario format, runner, run log and replay
internal/correlate/        the correlation and its report
internal/labtest/          the honeypot lab in one process, for tests
scripts/honeypot.sh        runs the honeypot day to day: start, status, report, archive
scripts/verify-detection.sh    known attacks are caught, on loopback
scripts/verify-credentials.sh  planted credentials are followed, the same way
scripts/verify-isolation.sh    what the three lab environments can and cannot reach
scenarios/category-a/      the Category A scenarios, against the emulators
scenarios/cloud/           the scenarios for the P12 decoys
internal/probe/            the SSH probe battery, the differential, finding candidates
internal/mcpclient/        a narrow MCP client for the platform's own tools
internal/agent/            the team agent: its loop, limits, model client and transcript
internal/trace/            finding <-> commit traceability, and QA's decisions
internal/pgstore/          the PostgreSQL schema, sync and verification
audit/p5/                  the P5 lifecycle's evidence and finding logs, verifiable offline
qa/                        coverage floors and waivers, reviewed like code
deploy/                    Dockerfile + compose isolation posture (make verify-docker)
site/                      the project website, static, deployed to GitHub Pages
docs/OPERATIONS.md         running it day to day
docs/ARCHITECTURE.md       design, safety argument, proven/unproven table
docs/ARTEX-INTEGRATION.md  the MCP contract, and why there is no REST API
docs/P1B-ASSUMPTIONS.md    what the brief did not settle, and where I deviated
docs/P2-IDENTITY.md        credentials, grants, and what they do not cover
docs/P3-QA-GATE.md         the release gate, its waivers, and its blind spots
docs/P4-RESEARCH.md        the research harness, its findings, and its mistakes
docs/P5-REMEDIATION.md     the fixes, the traceability, and what was left open
docs/P6-POSTGRES.md        the PostgreSQL replica, its defences, and its limits
docs/P7-SERVICES.md        the services after SSH, sub-phase by sub-phase
docs/P11-TEAM-AGENTS.md    the LLM team agents, and what bounds them
docs/P12-CLOUD.md          Kubernetes, and the other cloud and container decoys
```

## Licence

Apache-2.0. Nothing here is derived from ARTEX, which is AGPL-3.0; this service
talks to it over MCP and imports none of its code.

[artex]: https://github.com/BaaRai/ARTEX
