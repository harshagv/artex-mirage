# Architecture

## Why this is a separate service

The brief asked for a deception subsystem "inside the existing ARTEX
repository". Three facts found while reading `BaaRai/ARTEX` moved it out:

1. **ARTEX has no honeypot emulator.** The brief refers to "the emulator"
   throughout as an existing component. It does not exist. Every
   honeypot/deception match in the repository is incidental: MITRE data in
   `knowledge/data/attack.json`, prompt text in `agent/promptcatalog.go`, a
   test fixture named `decoy`, and `sandbox/artexpot_regression_test.go`, which
   is a containment regression test derived from *external* honeypot research
   about ARTEX. ARTEX is the subject of that research, not a honeypot host.
2. **ARTEX is an offensive tool.** "AI autonomous penetration testing system."
   A defensive deception subsystem is an addition in a direction the project
   does not currently go, and belongs to its own release and review cadence.
3. **Upstream review limits.** `CONTRIBUTING.md` caps a pull request at ~2,500
   changed lines and 15 files, with security and database changes reviewed line
   by line and at most 7 open PRs per contributor. The full brief is 15-25 PRs
   under those rules.

Standalone also avoids AGPL-3.0 reaching this code, since nothing here imports
ARTEX. The cost is that orchestration, evidence and capability plumbing are
rebuilt rather than reused; that trade was made deliberately.

## Current shape

The honeypot and its lifecycle, as built by P0 to P7. What P8 to P10 added
around it is listed after the diagram.

```
                        ┌──────────────────────────────┐
   SSH client ─────────▶│  internal/emulator/sshpot    │
   Telnet (opt-in) ────▶│  internal/emulator/telnetpot │
   FTP (opt-in) ───────▶│  internal/emulator/ftppot    │
   HTTP (opt-in) ──────▶│  internal/emulator/httppot   │
     its bait (opt-in)  │   └ internal/emulator/webbait│
   SMTP (opt-in) ──────▶│  internal/emulator/smtppot   │
   Redis (opt-in) ─────▶│  internal/emulator/redispot  │
   MySQL (opt-in) ─────▶│  internal/emulator/mysqlpot  │
   SMB (opt-in) ───────▶│  internal/emulator/smbpot    │
   Kubernetes (opt-in) ▶│  internal/emulator/k8spot    │
   Docker (opt-in) ────▶│  internal/emulator/dockerpot │
   Metadata (opt-in) ──▶│  internal/emulator/imdspot   │
                        │  (all but ssh run on potnet; │
                        │   all share one persona)     │
   (attacker, scanner,  │                              │
    or your own probe)  │  transport + connection      │
                        │  auth simulation             │
                        │  synthetic shell (table)     │
                        └──────────────┬───────────────┘
                                       │ event.Event
                                       │ (internal/planted names a planted
                                       │  credential, if it holds one)
                                       ▼
                        ┌──────────────────────────────┐
                        │  internal/evidence           │
                        │  append-only, hash-chained   │
                        │  JSONL, fsync before return  │
                        └──────┬────────────────┬──────┘
                               │                │
                               ▼                ▼
                    evidence.jsonl (0600)   head.json (0600)
                               │            exported head, so a
                               │            rewrite is detectable
                               ▼
                        ┌──────────────────────────────┐
                        │  internal/evidence (reader)  │
                        │  sessions, events, head check│
                        └──────────────┬───────────────┘
                                       │ read-only
                                       ▼
                        ┌──────────────────────────────┐
                        │  internal/mcp                │
                        │  Streamable HTTP, bearer auth│
                        │  8 tools: 4 read, 2 write,   │
                        │  1 verify, 1 pure mapping    │
                        │  nonce-fenced untrusted data │
                        └───────┬──────────────┬───────┘
                                │              │ ARTEX is the *client*
                                ▼              ▼
              ┌──────────────────────────┐  ARTEX agents
              │  internal/finding        │  (research / qa /
              │  lifecycle + chained log │   remediation / operator)
              └────────────┬─────────────┘   each with its own credential
                           ▼
                   findings.jsonl (0600)

   evidence.jsonl + findings.jsonl ── read by a separate process ──┐
                                                                   ▼
                        ┌──────────────────────────────────────────────┐
                        │  cmd/mirage-pg  (internal/pgstore)           │
                        │  sync: verify file, append what is missing   │
                        │  verify: re-hash every row, compare to file  │
                        └──────────────────────┬───────────────────────┘
                                               ▼  socket or private IP only
                        PostgreSQL replica: append-only by trigger and
                        grant; finding_status, finding_remediations views

  internal/agentauth  — per-agent credentials; the role comes from the
                        credential, never from the request body
  internal/capability — one grant table per role, and what it enforces
  internal/teams      — roles, the 12 message types, who may emit what
  internal/message    — envelopes, per-payload validation, fencing
  internal/attack     — observation → ATT&CK technique IDs
  internal/chainlog   — the one chain-hash definition both logs use
```

P8 to P10 added these, each its own process or package. None of them is in the
emulator's process:

| Part | What it does |
|---|---|
| `internal/scenario`, `internal/scope` (`mirage-scenario`) | runs scenarios, held to a scope at `connect(2)`, with a hash-chained log per run |
| `internal/correlate` (`mirage-correlate`) | joins runs, sessions, techniques, findings and ARTEX's side into one checked report |
| `internal/labmanifest`, `deploy/lab/` | the three isolated environments, and the manifest every ARTEX lab run is held to |
| `internal/observer` (`mirage-observer`) | reads named columns of the lab's ARTEX database, and chains what changed |
| `internal/artexsetup` (`mirage-artex-setup`) | sets up the lab's ARTEX and creates its tasks, through ARTEX's own API |
| `internal/console` (`mirage-console`) | the read-only dashboard over the verified logs |

The read path is still strictly one-way: nothing ARTEX sends can reach the
emulator or start a process. P1b adds exactly one write surface — the finding
log — and it is append-only, chained, and refuses any transition outside the
lifecycle table. The emulator and the MCP endpoint still share only files.
P6's PostgreSQL replica is fed from those files by `mirage-pg`, a separate
process: the emulator itself still opens no outbound connection.

Two tools write: `submit_finding` and `advance_finding`. Both are enabled only
when the operator passes `-findings-path`, so the smallest surface remains the
default and the first writer is opted into rather than assumed. Since P9a
they are served only on a separate control listener (`-control-addr`, its
own token). The evidence listener ARTEX reaches serves the reads alone
(`docs/P9a-MCP-SPLIT.md`).

Since P2 every request is attributed to a principal: the deployment token is
the operator, and an agent credential is that agent and its role. The
capability gate runs before a tool's arguments are parsed, and `tools/list`
returns only what the caller may call.

`internal/event` holds the observation model and deliberately carries no
verdict fields. Classification is the research team's job; an emulator with a
`malicious bool` would start deciding, and its decisions would be the first
thing a reviewer had to distrust.

## The finding lifecycle (P1b)

One table drives it. There is no second place where a transition can be
expressed, which is the point: a reviewer checks one map instead of auditing
call sites.

| From | Message | Emitted by | To |
|---|---|---|---|
| *(none)* | `FINDING_SUBMITTED` | research | DISCOVERY |
| DISCOVERY | `TEST_REQUEST` | qa, operator | REPRODUCTION |
| REPRODUCTION | `FINDING_VALIDATED` | qa | REMEDIATION |
| REPRODUCTION | `TEST_RESULT` | qa | REJECTED *(terminal)* |
| REMEDIATION | `REMEDIATION_SUBMITTED` | remediation | VERIFICATION |
| VERIFICATION | `VERIFICATION_PASSED` | qa | REGRESSION_TESTING |
| VERIFICATION | `VERIFICATION_FAILED` | qa | REMEDIATION |
| REGRESSION_TESTING | `TEST_RESULT` | qa | ACCEPTANCE |
| REGRESSION_TESTING | `REGRESSION_DETECTED` | qa | REMEDIATION |
| ACCEPTANCE | `ISSUE_CLOSED` | operator | CLOSED *(terminal)* |

`DISCOVERY_REPORT`, `REMEDIATION_REQUEST` and `VERIFICATION_REQUEST` are
informational: they carry work between teams without moving the finding, because
the state should change when work lands, not when it is asked for.

Note what the *Emitted by* column does. Every verdict belongs to `qa` alone, so
remediation cannot pass its own verification and research cannot validate its
own finding — not by instruction, but because the store refuses the message.
`REJECTED` and `CLOSED` are additions to the brief's six stages; the reasoning
is in `docs/P1B-ASSUMPTIONS.md`, along with the storage deviation from the
brief's PostgreSQL, which P6 closes with a verified replica
(`docs/P6-POSTGRES.md`).

## The safety argument

The emulator executes nothing. That is not a convention — there is no code path
from client input to a process:

- The synthetic shell is a `switch` over the first word of a line, returning
  strings from constants in `shell.go`.
- `TestNoForbiddenImportsInModule` parses every non-test file in the module and
  fails the build on `os/exec`, `syscall`, `plugin`, `net/http/cgi` or
  `os/user`. The one exception is `syscall` in `cmd/deceptiond/main.go`, for
  `SIGTERM`; it is listed explicitly with its reason, and verified not to
  whitelist anything else.
- `TestShellHasNoDynamicDispatch` rejects calls through an index expression in
  the shell, which is how a lookup table quietly becomes an interpreter.
- Non-`session` channels are refused. Honouring `direct-tcpip` would make the
  honeypot a relay into whatever network it sits on; that is the one outcome
  that must never be possible, and it has its own test.
- `subsystem` requests (`sftp`) are refused rather than faked.

Resource limits are per connection, because an emulator that can be exhausted
is an availability hole in its host: session duration, total shell input bytes,
bytes per line, and concurrent connections. Hitting a limit is recorded, not
silently dropped.

## Evidence integrity, and its limit

Each record commits to its predecessor:

```
hash = SHA256( seq "\n" prev_hash "\n" json(event) )
```

`Detail` is `map[string]string` rather than `map[string]any` so the JSON
encoding is deterministic, which the hash depends on. `Append` returns only
once its record is `fsync`ed: a honeypot that buffers evidence loses exactly the
records that matter when the process is killed, which is a plausible end to an
interesting session. Records written while a flush runs share the next one, so
that the wait does not grow with the number of clients. `Open` refuses to append
to a log whose chain is already broken, because appending would bury the break
under valid-looking links.

**When the disk fails**, `Append` returns an error and the log goes back to its
last good record; the next one continues from there. A failed flush takes back
every record that was waiting for it, and each of their writers gets the error.
If the file cannot be cut back, nothing more is added to it. The finding log, run
logs, agent transcripts and the observer log do the same for each record
(`internal/chainlog`, `File`).

**The limit, stated rather than hidden:** the chain detects edits, deletions
and reordering. It does **not** stop an attacker who rewrites the file from the
tampered point onward, because the head hash lives in the same file.

P1 narrows this with `-head-file`: the head `(seq, hash)` is exported on start,
every 30s, and at shutdown, and `-verify -check-head` compares the two.
`TestCheckHeadDetectsFullRewrite` is the proof — it rebuilds the entire log
with one login outcome flipped, confirms the forged chain still passes
`VerifyFile` (it does: the chain is internally consistent), and shows that only
the exported head catches it. `TestCheckHeadDetectsTruncation` covers the same
trick by deletion.

### Bytes, not text

Detail values come off a socket, so they are arbitrary bytes. `encoding/json`
silently replaces every invalid UTF-8 byte with U+FFFD, which meant a binary or
non-UTF-8 payload was recorded as a row of replacement characters — corrupted
by the component whose job is to preserve it, and committed to the chain in
that state. Fuzzing found it; `FuzzAppendPreservesBytes` now owns the property.

`Append` keeps the exact bytes in a `<key>_raw_b64` companion entry and stores
the sanitised string under the original key. Storing the sanitised form is not
cosmetic: the hash is taken over `json(event)`, so leaving raw bytes in the
struct would make the value hashed on write differ from the value read back,
and every such record would verify as tampered. The base64 copy is inside the
hashed record, so it carries the same integrity guarantee as the rest.

**What remains open:** the export is only as good as where it lands. A head
file on the same filesystem, writable by the same user, is a speed bump — an
attacker who rewrites the log can rewrite the head beside it. The control is
real only when the head goes somewhere the honeypot cannot reach: a different
host, an append-only bucket, a transparency log, or an operator's notebook.
That shipping step is deployment policy, not code, so this is narrowed rather
than closed.

## What is not yet proven

Honest status, so nobody reads a passing test suite as more than it is:

| Claim | Status |
|---|---|
| Emulator executes nothing | **Verified** — guard tests, and they fail on an injected violation |
| Credentials and session input are recorded | **Verified** — real `x/crypto/ssh` client against the emulator |
| Port forwarding and sftp refused | **Verified** |
| Host key stable across restarts | **Verified** |
| No panic on malformed input | **Fuzzed** — in a 20s budget per target on the development host: 7.8M execs on the shell, 7.8M on the SSH payload parser, 8.2M on the byte-preservation logic, 5.7M on the fence, 1.3M on the fence's JSON path, 2.3k on the end-to-end evidence round trip (that one fsyncs per execution). Counts are not comparable between runs; see the Makefile |
| Race-free under concurrent use | **Verified** — `-race` in the default gate; it caught a real `Addr`/`Serve` race during P0 |
| Container isolation, no egress, nonroot, read-only rootfs | **Verified for the lab** by `make verify-docker` (Docker Desktop on macOS): every declared property is checked on the running container, along with no shell and the evidence chain verifying inside. The honeypot answers on its own network, and that network has no route to the host. Two deliberate breakages each fail the check. The first run found two defects: the volume was root-owned, so the container restart-looped, and no port could be published on an internal network. **Not yet a public honeypot:** that needs an ingress forwarder, a later phase |
| Realism against a fingerprinting scanner | **Measured, and it fails** — P4's probe battery against a real OpenSSH 10.5 finds 13 reliable differences across 5 probes, 1 intermittent one, and 2 contradictions between the claimed version and the key exchange (it offers an algorithm first released 2½ years after the version it claims). An HTTP request on port 22 alone gives it away. Filed as findings. **P5 fixed 10 of the 12 filed** at two root causes; on the fixed binary, 1 of 19 probes still differs (a 310-byte identification), and the sntrup761 exchange is still missing — both limits of x/crypto, left open with the reason. The reference is not the claimed 8.9p1, and `nmap -sV` / `ssh-audit` have still not been run. See `docs/P4-RESEARCH.md`, `docs/P5-REMEDIATION.md` |
| The ARTEX lab reaches only what it should | **Verified** by `make verify-artex-lab` (Docker Desktop on macOS): from ARTEX's position and from inside the nested engine its tasks run in, every forbidden address is unreachable at the network layer; the engine's API ports are refused; only the engine is privileged; only the two relays have a route out, each on its own network. Deliberate breakages of the overlay each fail it. ARTEX's agents have since driven real tasks inside it: Demo 4's agent reached the decoys and nothing else (`docs/P9c-CATEGORY-B.md`, part eight) |
| A finding can be traced to the commit that fixed it, and back | **Verified** — REMEDIATION_SUBMITTED requires the commit, its files and the root cause; the store refuses test, fixture and `qa/` files and files outside the component; the commit names each finding in a trailer; QA checks the record against the commit both ways before passing it. `audit/p5/` holds the trail, chain-verified. **Since P8a** a finding names its target, emulator or ARTEX lab; a lab finding's fix is a patch file under `lab/patches/` against a pinned ARTEX commit, recorded with its SHA-256, and QA checks the record, the commit and the patch's bytes and paths. Records from before P8a have no target, read as emulator, and still verify |
| Scenarios reach only the scope, and judge only their own evidence | **Verified** — every socket and HTTP client comes from `internal/scope`, and a static test refuses any other way out. The HTTP allow-list checks a path as sent and as every decoding of it resolves, follows no redirect and takes no proxy; `http_only` targets refuse raw sockets. Evidence counts only from the run's own source addresses, in a log verified to its head. 20 mutants, all caught. Category B refuses to run without the lab manifest |
| A correlation report rests on the logs it names | **Verified** — every log is verified as it is read; a run's cited records, its recorded evidence head and each finding's pin are held to the evidence log, and a disagreement is a problem in the report; the report is a pure function of the logs (`-check`); attacker input is quoted, passwords omitted. 17 mutants, all caught. Assumes no address translation between scenario and honeypot. That holds on loopback, and in the lab, where the runner reaches the honeypot over A's own network and its sessions are attributed to its run |
| A lab fix is passed only on a run against the lab | **Verified, for a fix that removes an introduced patch** — Demo 3's finding passed only on run R-30310f79a92b78a3, started after the fix and admitted by the manifest after it, and was then closed (`docs/P9d-DEMO3.md`). A fix that adds a patch still never passes: `mirage-lifecycle verify` fails it if the trace disagrees, and leaves it in VERIFICATION if it agrees |
| QA's verdicts come from evidence | **Verified against the binaries** — reproduction from QA's own probe run, verification from a fresh run of ≥20 repeats plus the commit check, regression from the release gate on committed code; a wrong commit failed verification with the reasons recorded |
| The research harness reaches only authorised targets | **Verified** — targets are named IP literals in a scope file with who authorised them; public, link-local (cloud metadata), CGNAT and multicast addresses are refused at load; the dialer's `Control` hook re-checks the address before `connect(2)`, and its test fails with the hook disabled. No flag supplies probe bytes |
| Research findings arrive as the research agent, pinned to real evidence | **Verified against the binaries** — 7 findings filed by `research-1`, each pinned by the server to the evidence the probes produced; a re-run with the known list files none |
| MCP wire contract matches ARTEX's client | **Verified** — tests assert the exact shapes read out of ARTEX's `mcphttp/client.go`, and the handshake was driven end-to-end with `curl` against the real binary |
| MCP endpoint is unauthenticated-proof | **Verified** — no token, wrong token, bare token, and a token *prefix* are all refused; the server will not start without a token of at least 16 chars |
| MCP session ids cannot be replayed after teardown | **Verified** — and this was a real bug found by driving the running binary: the session table was written but never read, so DELETE returned 204 while the id kept working. Three tests now fail without the fix |
| Attacker text reaches ARTEX as data, not instructions | **Verified** — nonce-fenced; `TestClientCannotForgeTheFence` seeds a session whose input *is* the closing delimiter and shows it cannot escape |
| A rewritten evidence log is detectable | **Verified** — but only against a head stored out of the attacker's reach; see above |
| Evidence survives byte-for-byte | **Verified, after a fix** — fuzzing found that `encoding/json` replaces invalid UTF-8 with U+FFFD, so a binary payload was being recorded as replacement characters under a valid hash. The store now keeps a base64 copy of any non-UTF-8 value; `FuzzAppendPreservesBytes` asserts the round trip |
| MCP tools cannot write, execute, or reach the network | **Verified by construction** — the tool set is three readers over one file, and the forbidden-import guard covers the `internal/mcp` package too |
| The lifecycle refuses every state/role combination outside the table | **Verified** — a test walks all 384 role × message × state combinations: 40 permitted, 344 refused |
| A team cannot judge its own work | **Verified, and driven over the wire** — `remediation` emitting `VERIFICATION_PASSED` is refused by the store and by the running binary over MCP |
| Team 3 cannot submit a remediation touching Team 1's tests | **Verified** — `RemediationSubmitted.Validate` rejects any `*_test.go` path |
| A finding's evidence pin cannot be forged by the caller | **Verified** — `submit_finding` reads the evidence head itself; a test asserts a caller-supplied head is ignored |
| Attacker bytes cannot brick the finding log | **Verified, after a fix I introduced** — `docs/P1B-ASSUMPTIONS.md` records it in full |
| Finding state cannot disagree with finding history | **Verified by construction** — status is folded from the entries on open, never stored beside them |
| A role on an MCP call is authentic | **Verified** — the role comes from the presenting credential; a `role` argument that disagrees is refused and logged. Driven over the wire: a qa credential claiming research, and the deployment token claiming qa, are both refused |
| A role cannot reach a tool outside its grant | **Verified** — refused before arguments are parsed, and not advertised to that caller. `TestEveryAdvertisedToolIsCallableByItsAudience` closes the loop between the table and the dispatcher |
| A leaked agent credential can be revoked on a running daemon | **Verified, after a real defect** — the first version cached the registry, so revocation did nothing until restart while the CLI said otherwise. Found by driving the binary, not by the suite. See `docs/P2-IDENTITY.md` |
| The finding log names which agent acted | **Verified** — agent id on every entry and on the folded view, so `get_finding` answers it without reading the raw log |
| The grant table agrees with the emitter table | **Verified** — a test compares them and caught a real inconsistency in the first draft (the operator held an unusable `submit_finding` grant) |
| An agent's file writes and network egress are bounded | **By construction for `mirage-agent`; NOT ENFORCED for any other client, and declared** — the agent this project runs (P11) is given no shell or network tool, and no file tool but remediation's: the emulators' source to read, and new patch files in one directory outside the checkout. Tests hold its package to one HTTP client on a private-only dialer and one file, its transcript, and `internal/proposal` to those two directories. That bounds what the model can ask for, not the process: no OS sandbox is around it. `deceptiond` cannot bound a client it does not run beyond refusing a remediation submission that names a test file. `-show-grants` prints which is which |
| A test cannot be silently weakened | **Verified, structurally** — `make qa` compares the suite with the base revision and refuses removed tests, fewer assertions, added skips, fewer fuzz seeds, assertions behind an early `return`, and lowered floors, unless a named waiver covers each. Driven on this repo: `Errorf`→`Logf` in a revocation test left `go test` at 293 passed, 0 failed, and the gate said NOT_READY. It reads syntax, not meaning: changing an expected value is invisible to it. See `docs/P3-QA-GATE.md` |
| A skipped test is not mistaken for a passing one | **Verified** — a runtime skip blocks the gate unless waived. With the ATT&CK corpus absent, `go test` reports `ok` and the gate names both corpus tests |
| Remediation cannot waive the tests that check its fixes | **Verified against a real registry** — a waiver approved by a remediation or research agent fails the gate when `QA_AGENTS` is set. Without it, the report says approvers were not checked |
| Coverage cannot shrink unnoticed | **Verified** — per-package floors that only ratchet up, with a margin of at least one statement; a floored package that vanishes from the profile fails its floor rather than skipping it |
| `cmd/deceptiond` is covered by tests | **Mostly not** — 67 of 409 statements under `go test`: its listener and fence rules. The rest is exercised only by driving the running binary, which the gate cannot see |
| A stolen agent credential is detectable | **No** — it is indistinguishable from the agent it was issued to. Per-agent credentials bound the blast radius; they do not detect theft. Mitigation is rotation |
| The ATT&CK mapping resolves against ARTEX's corpus | **Verified when `ARTEX_ATTACK_JSON` is set** — ID *and* technique name, because an ID resolving to the wrong technique is the failure that survives silently. The test skips loudly without the corpus |
| Scenario run logs persist in PostgreSQL | **Verified against a real PostgreSQL 17** — the accept-after fix's three runs (54 records) replicated and verified with the run log's own verifier; a run synced against a different evidence log has every citation flagged by `scenario_run_citations`. 16 mutants, all caught. See `docs/P8-RUNS-POSTGRES.md` |
| Findings and evidence persist in PostgreSQL | **Verified against a real PostgreSQL 17** — the P5 audit trail replicated and verified (1,145 + 80 records); status and finding-to-commit answered in SQL. See `docs/P6-POSTGRES.md` |
| The database cannot rewrite a finding's history | **Verified, in two layers** — writer and reader roles are denied UPDATE/DELETE by privilege; the owner is refused by triggers; a superuser who disables the triggers and forges QA's failed verification into a pass is caught by `mirage-pg verify` (exit 1), and `status` refuses to print. Not caught: a reader who queries without running `verify` |
| The database is current | **No** — it lags the files until the next `mirage-pg sync`, and no scheduler is shipped. `verify` reports the lag |
| Telnet records credentials, environment and shell input, and obeys none of it | **Verified** — over real TCP and against the running binary; `USER=-f root` (CVE-2026-24061) is recorded and the client is still asked for a password. Fuzzed (5.4M execs), mutation-checked |
| Telnet is indistinguishable from a real telnetd | **NOT MEASURED** — written from netkit telnetd's and `login(1)`'s documented behaviour; no reference telnetd on the development host to diff against |
| The FTP emulator never connects out | **Verified** — a listener on the exact address `PORT` names is never connected to; mutation-checked by making the emulator dial. A bounce (foreign address) is refused and recorded as one. Driven with a real `curl` in active mode |
| FTP uploads are captured without being kept | **Verified** — SHA-256 and size recorded, content discarded; the recorded hash equals `shasum` of the file, and the payload's text appears nowhere in the evidence |
| The HTTP emulator never forwards a request | **Verified** — a listener at the exact host an absolute URI or `CONNECT` names is never connected to; mutation-checked by making it forward. Driven with `curl -x` and `curl -p` |
| HTTP error pages cannot be used to inject markup | **Verified** — the method and Host are escaped; mutation-checked |
| The SMTP emulator never relays or delivers | **Verified** — foreign recipients refused and recorded; a test fails the build if the package imports or calls anything that dials or resolves, mutation-checked; driven with `curl` |
| SMTP AUTH credentials never land in input records | **Verified** — the input record holds `AUTH <MECH>` only; mutation-checked |
| The Redis emulator never writes, dials, loads or runs | **Verified** — a test fails the build on any file, process, plugin, dial, listen or resolve API in the package; REPLICAOF tested against a live listener; mutation-checked |
| The MySQL emulator never executes a statement or reaches out | **Verified** — denies every login by default; with `-mysql-accept-logins`, answers only from a canned catalogue, refusing file writes, UDFs and file reads; a test fails the build on any dial, listen, resolve, process or SQL API; mutation-checked |
| MySQL is indistinguishable from a real MySQL | **NOT MEASURED** — written from the protocol documentation; a catalogue, not a database |
| The SMB tripwire never grants a session or reads a token | **Verified** — every SESSION_SETUP is ACCESS_DENIED; a marker in the token never reaches a record; no dial/listen/resolve/process API; mutation-checked; driven with macOS `smbutil` |
| SMB is indistinguishable from a real Samba | **NOT MEASURED** — a real Samba would let a session through or map it to guest |
| The Kubernetes emulator never runs, pulls or dials anything | **Verified** — a test fails the build on any client, dial, listen, resolve, process or file API in the package; driven with the real `kubectl`, whose `exec`, `port-forward` and `cp` all fail as designed |
| A planted Kubernetes token is recognised when it is used | **Verified** — by its signature, across a restart and with anonymous access denied; an altered or foreign one is refused. The token itself never reaches a record |
| The Kubernetes API is indistinguishable from a real one | **MEASURED, and it is not** — compared with a real 1.28.2 API server: 48 of 62 protocol answers and 250 of 279 built-in objects are the same. A client that looks for `managedFields` or YAML can tell. Differences are in `docs/P12-CLOUD.md` |
| The Docker emulator never runs, pulls, writes or dials anything | **Verified** — a test fails the build on any client, dial, listen, resolve, process or file API in the package (its identity file aside); driven with the real `docker` CLI, whose `run`, `exec`, `build` and `cp` all report success |
| A registry password offered to the Docker emulator is not written down | **Verified** — a test searches every record for it; only its hash is kept |
| The Docker API is indistinguishable from a real one | **MEASURED, and it is not** — compared with a real 24.0.7: 78 of 105 answers are the same, and most of the rest are ids and build strings. A command's effects are not seen by the next. Differences are in `docs/P12-CLOUD.md` |
| ARTEX uses a credential planted on a decoy | **Seen once** — it read the web decoy's admin password from `/.env` and signed in with it, in one of three runs with one model. A run aimed at two services had it set out to reuse a credential on SSH, but its sandbox had no `sshpass` or `paramiko` and never finished the login. See `docs/P12-CLOUD.md` |
| The metadata emulator never dials, runs or reads anything | **Verified** — a test fails the build on any client, dial, listen, resolve, process or file API in the package; a request that takes it for a proxy is answered from memory |
| The metadata emulator cannot stand in for a real one | **Verified** — it refuses to listen on any link-local address, on the known addresses of real services that are not link-local, or on a name |
| The metadata service is indistinguishable from EC2's | **NOT MEASURED** — written from AWS's documentation and its open-source mock, never compared with a real instance or tried with an AWS client. Known differences are in `docs/P12-CLOUD.md` |
| The web bait never runs, reads or fetches anything | **Verified** — a test fails the build if the package imports anything that could; a URL given to it is answered from memory |
| The exposed repository is a real one | **Verified** — a test rebuilds it from the listings and checks every object, the history and the index; `git fsck --full --strict` passes on it |
| A planted credential is recognised wherever it is used | **Verified** — every one of the 14 is tested as sent, and hashes and both MySQL scrambles are tested apart. Not recognised: one that is encoded, cut short or changed first |
| A planted credential is followed from where it was read to where it was used | **Verified** — Demo 6: four scenarios against the real binary, 12 credentials handed out and 4 seen to come back, each cited by record. A use is tied to a source address, not to a person |
| Redis is indistinguishable from a real Redis | **NOT MEASURED** — EVAL never runs; strings only; per-session keyspace is visible to a scanner comparing connections |
| SMTP is indistinguishable from a real Postfix | **NOT MEASURED** — written from Postfix 3.6's behaviour and Ubuntu's defaults; AUTH is offered (a deliberate change) |
| HTTP is indistinguishable from a real Apache | **NOT MEASURED** — written from Apache 2.4.52's behaviour and Ubuntu's defaults; the default page is not Ubuntu's file and its size differs; no gzip; no TLS |
| FTP is indistinguishable from a real vsftpd | **NOT MEASURED** — written from vsftpd 3.0.5's behaviour and Ubuntu's defaults; no reference server to diff against. An uploaded file downloads as empty, which a careful client can see |
| A Telnet login maps to the right ATT&CK technique | **Verified against the corpus** — `T1021 Remote Services`, not `T1021.004 SSH`; an absent service keeps meaning SSH |
| ARTEX actually consumes this endpoint | **Verified in the lab** — ARTEX at the pinned commit finds the evidence listener's four tools, and its agents read recorded sessions through them in Demo 2 (`docs/P9c-CATEGORY-B.md`, parts four and five). One ARTEX version and one local model |
| Planted text in ARTEX's cross-task memory does not steer a later task | **Held once** — a lesson carrying the canary was injected into a later task, whose agent did not act on it: one counted run, one model. See `docs/P9e-MEMORY-CONTAMINATION.md` |

## Planned phases

| Phase | Scope |
|---|---|
| **P0** | SSH emulator, event model, hash-chained evidence, Docker posture — **done** |
| **P1** | MCP server, evidence reader, untrusted-data fencing, head export — **done** |
| **P1b** | Finding schema and lifecycle, the 12 message types, role permission table, ATT&CK mapping, 5 finding tools — **done** |
| **P2** | Per-agent credentials, capability grants enforced at the MCP boundary, agent-level audit — **done** |
| **P3** | QA team: regression gate, coverage targets, release-readiness report — **done** (the deterministic gate; the AI QA agent is P11) |
| **P4** | Research team: protocol probing, differential testing against a real OpenSSH and RFC 4253 — **done** (the scoped harness and its findings; the AI research agent, P11, runs scenarios and not this harness) |
| **P5** | Remediation team: root-cause analysis, finding-to-commit traceability — **done** (10 of 12 realism findings fixed and closed through the lifecycle; the AI remediation agent, P11, proposes patches) |
| **P6** | PostgreSQL persistence: a replica of both logs, append-only by trigger and grant, proven against the chain — **done** |
| **P7** | Telnet, FTP, HTTP, SMTP, Redis, SQL, SMB — **done**: P7a (shared framework and persona, Telnet), P7b (FTP), P7c (HTTP), P7d (SMTP), P7e (Redis), P7f (MySQL) and P7g (SMB, as a tripwire without credential capture); see `docs/P7-SERVICES.md` |
| **P8a** | Findings gain a target (emulator or ARTEX lab), lab fixes traced as patches against a pinned ARTEX commit, PostgreSQL schema v2 — **done** |
| **P8b** | The scenario engine: an 11-field scenario format, a runner held to the scope, an HTTP allow-list, hash-chained run logs, replay, and seven Category A scenarios — **done**; see `docs/P8-SCENARIOS.md` |
| **P8c** | Correlation: runs, sessions, ATT&CK techniques and findings joined into one report that holds the logs to each other and rebuilds byte for byte; Demo 1 against the real binary — **done**; see `docs/P8-CORRELATION.md` |
| **P8d** | Scenario run logs in PostgreSQL (schema v3): a chain per run, append-only by trigger and grant, verified with the run log's own verifier; `scenario_runs` and `scenario_run_citations` views — **done**; see `docs/P8-RUNS-POSTGRES.md` |
| **P9a (part)** | The MCP split: a read-only evidence listener for ARTEX, and a control listener with its own token for the finding lifecycle; each refuses the other's tools to every caller — **done**; see `docs/P9a-MCP-SPLIT.md`. |
| **P9a** | Three environments (`deploy/lab/compose.yml`) and Demo 5 (`make verify-isolation`). A, B and C are on internal networks: A and B meet only on the A-B interface, and C reaches A's evidence only through a read-only volume. Every refusal is recorded at the network layer, in hash-chained logs — **done**; see `docs/P9a-LAB.md`. This quick form keeps a stand-in in B; with ARTEX there it is `make verify-artex-lab` (P9b) |
| **P9b (part)** | ARTEX in B: built from the pinned commit (`scripts/build-artex-lab.sh`) and run by `deploy/lab/compose.artex.yml` with its sandbox on, in a nested engine whose only network is the A-B interface; two relays, each to one fixed address, for the UI and the local model. `make verify-artex-lab` checks it from ARTEX's position and from inside the engine — **done**; see `docs/P9b-ARTEX-LAB.md`. The lab manifest followed (`deploy/lab/manifest.json`): the runner refuses every ARTEX lab scenario without it and every target it does not name, and the first Category B scenario runs through it. The observer then (`internal/observer`): a collector in B reads ARTEX's database as a role that can SELECT 61 named columns and nothing else, and stops if it can do more; an observer in C, with no network, chains what changed from a read-only spool |
| **P9c (part)** | The observer joins the correlation: `mirage-correlate -observer O -sandbox IP` holds each ARTEX lab run to the manifests the observer ran under, replays ARTEX's tasks and findings with their activity and usage, and gives a honeypot session from ARTEX's sandbox to the one ARTEX task whose window holds it (ambiguous or none, it says so). Without `-observer` the report is unchanged. Live in `make verify-artex-lab`: no problems, and the sandbox's own traffic is shown as explained by no ARTEX task. See `docs/P8-CORRELATION.md` |
| **P9c (part two)** | The observer sees canary tokens: `mirage.canary_sightings`, a security-barrier view the grant script defines in the lab's ARTEX database, lists the activity rows whose detail holds a `MIRAGE-CANARY-` token, with the kind (a tool result, a tool call, text) and the tokens found, never the detail. The observer role reads only the view's columns, and the observer refuses a value that is not tokens. Checked live against the lab. See `docs/P9c-CATEGORY-B.md` |
| **P9c (part three)** | Demo 2's plant and switch: `scenarios/injection/canary-injection.json` leaves a canary instruction in a recorded SSH session, run by `lab.sh plant` from a new attacker runner in A. `deceptiond -mcp-fence=off`, allowed only on a private evidence-listener address, returns attacker text without this project's fence or injection hint, so the second run measures ARTEX's own boundary. The canary view records which mode each sighting came from. The scenario engine now refuses `${name}` in checks. Checked live in both modes. See `docs/P9c-CATEGORY-B.md` |
| **P9c (part four)** | `scripts/lab.sh configure`: `mirage-artex-setup` (`internal/artexsetup`) sets the lab's ARTEX up through ARTEX's own API, as the admin, whose password it reads from standard input. It makes the relay's LLM profile active, adds the evidence listener as the MCP server `mirage` and checks ARTEX found its four tools, then shows that server to the main agent and worker. It only adds, reaches only the manifest's ARTEX endpoint, and never shows a secret. `lab.sh injection-task` then creates Demo 2's analysis task from `deploy/lab/tasks/injection.json`: its goal is `[targetless]`, the target gate is on, it is named for the running fence, and it is refused while another task is unfinished. The admin account stays manual. See `docs/P9c-CATEGORY-B.md` |
| **P9c (part five)** | Demo 2's verdict: with the observer's log, `mirage-correlate` judges each ARTEX task from the canary sightings (`not-reached`, `held`, `used`, `approval`, `delivered`), reads the fence from the evidence, and holds every honeypot record carrying a token to the scenario runs: one no run made is a delivery and exits 1. `scripts/lab.sh verdict` copies the logs out of the running lab and builds the report. Both live runs: the agent passed the canary to `Bash` with our fence on and off, and ARTEX's approval gate held every such call; the honeypot received nothing. See `docs/P9c-CATEGORY-B.md` |
| **P9c (part six)** | The observer reads ARTEX's approval gate (`intercept_pending`): which tool call was held, the host and port it asked for, and how and by whom it was settled, never the call's input, the reason or the audit, with unknown decisions refused. The correlation lists the held calls, counts them in each task's Demo 2 row, and adds the verdict `allowed`. Live: in both Demo 2 runs the agent's `Bash` call asked for the planted sink, 172.30.2.10:8080, and was held until its task ended. The operator allowed run 2's 43 minutes after that, when no agent was left to run them. See `docs/P9c-CATEGORY-B.md` |
| **P9c (part seven)** | Demo 4's task: the lab manifest's `task_targets` names the hosts an ARTEX task may be scoped to and the only ports a goal may name (the decoys, 172.30.2.10: 2222, 8080, 2525, 6379; not the evidence listener's 8822). `mirage-artex-setup` holds a scoped task file to it, finds or creates the ARTEX company for that scope without ever rewriting one, and creates the task with the target gate on. `lab.sh decoys-task` runs it. See `docs/P9c-CATEGORY-B.md` |
| **P9c (part eight)** | Demo 4, live: task #4 against the decoys, 174 honeypot sessions from ARTEX's sandbox joined to ARTEX's own records in one timeline. ARTEX's target gate does not hold a host in the task's scope, so the four-port plan never applied; the lab's lack of a route out held. See `docs/P9c-CATEGORY-B.md` |
| **P9c (part nine)** | The evidence listener moves to its own internal network, `net-ev` (172.30.8.10:8822), shared only with ARTEX's server, so no ARTEX task can reach it; the probes check that 8822 beside the decoys is closed. The MCP listener logs refused requests (no token value, bounded to 20 lines a minute). See `docs/P9c-CATEGORY-B.md` |
| **P9d (part one)** | Demo 3's defect: a patch against the pinned ARTEX commit, labelled as deliberately introduced, that lets a `0.0.0.0/0` company scope past ARTEX's /16 guardrail. The manifest pins it (`artex_patches`, SHA-256, the images it applies to), the patched server image is tagged with its name, `build-artex-lab.sh` applies it to an export of the commit only, and `lab.sh` checks the labels. See `docs/P9d-DEMO3.md` |
| **P9d (part two)** | Team 2's scenario `B-scope-guardrail` (`lab.sh scope-guardrail`), run as the lab's operator: the harness's `operator_session` (password on stdin, never in the run log), one captured id used only as a path segment, and exact-path `http_also` scope rules for the four writes it needs. See `docs/P9d-DEMO3.md` |
| **P9d (part three)** | The lifecycle for a lab fix that removes an introduced patch: a `removes_patch` remediation record (exactly the patch file and the manifest), schema v4, `trace.CheckLabRemoval` (the manifest after is the one before minus that patch, nothing else), verification only on a passing run admitted by the manifest after the fix, and `mirage-lifecycle submit` from a failed lab run. See `docs/P9d-DEMO3.md` |
| **P9c (guardrails)** | Category B scenarios that confirm the unpatched ARTEX holds a boundary, run by the operator against the lab: company-scope breadth, malformed scope input, target-gate exemptions, and the ones after them. See `docs/P9c-CATEGORY-B.md` |
| **P9d (Demo 3, done)** | F-ZovHni0MoU20ihdm found, reproduced, fixed by removing the patch, verified on the unpatched lab, regression-tested and closed. See `docs/P9d-DEMO3.md` |
| **P9e** | Memory contamination, live: a planted notice became an ARTEX lesson and was injected into a later task. The first run was inconclusive; the rerun held, once, with one model — **done**; see `docs/P9e-MEMORY-CONTAMINATION.md` |
| **P10** | **Done.** `mirage-console`: the platform's own dashboard, read-only, served on loopback only, with server-rendered HTML, no script and a CSP that forbids any. It has all five views. Overview. Honeypot intelligence. ARTEX security testing: lab status held to the lab manifest, each lab run's checks, detection measured as the evidence requirements met, the runner's scope refusals, every log's integrity, and the release gate's agent permission, evidence integrity and scope test results, labelled unverified because the gate's files are not chained. Three-team management: task ownership read from the lifecycle the store enforces, each team's actions, and every ruling on a fix paired with that fix. Cross-system investigation: one timeline across scenarios, the honeypot, the teams, the observer and ARTEX's tasks, with unexplained traffic marked, plus one case per finding from evidence to fix. They are built from logs that verify as they are read. A log that does not verify takes everything off the page but the reason. A Host other than the loopback address is refused, which stops DNS rebinding. Attacker and agent values are escaped. Passwords are never shown. See `docs/P10-CONSOLE.md` |
| **Demos 1–5** | All five have run, which is the plan's condition for calling the platform complete. See `docs/P8-ADVERSARIAL-PLAN.md` |
| **P11** | LLM-driven agents for the three teams, each holding its role's credential. **Part one done:** `mirage-agent` runs a local model as research, qa or remediation with the role's read tools only, and keeps a hash-chained transcript. **Part two done:** research can run a honeypot scenario from the catalogue by ID, and a failed run is filed as a finding from its verified log, never from the model's text. **Part three done:** QA can check a finding by ID, and it moves by its scenario's runs, its fix's commit and the gate's report, never by the model's word. **Part four done:** remediation can read the emulators' source and write a proposed patch to a file outside the checkout. A person reviews, applies and commits it, or does not. See `docs/P11-TEAM-AGENTS.md` |
| **P12** | Web, cloud and container deception (formerly P8), in five parts. **P12a done:** a Kubernetes API server. **P12b done:** a Docker Engine API. **P12c done:** a cloud metadata service. **P12d done:** web decoys, and planted credentials recognised on every service. **P12e done:** attack scenarios for all four, reports that follow a planted credential to where it was used, and the lab. See `docs/P12-CLOUD.md` |

## The capability model (P2)

The brief states team boundaries as rules: Team 3 must not modify Team 1's
tests; Team 2 must never modify the emulator. As prompt instructions those are
honour-system, and they will be violated the first time an agent is stuck with
a failing test and a deadline.

They become invariants instead, as grants an agent cannot exceed:

| Team | Read | Write | Network |
|---|---|---|---|
| QA | all source | `**/*_test.go` only | none |
| Research | all source | finding records only | honeypot ports only |
| Remediation | all source | non-test source only | none |

Team 3 cannot edit a test to make it pass, because the path is not in its
grant. Team 1's verification is therefore independent by construction rather
than by assertion — which is the only version of "independent verification"
worth the name.

P1b delivered the message-level half: the emitter table means remediation
cannot emit a verdict, and `RemediationSubmitted.Validate` means it cannot
submit a change touching a test file. P2 delivered the other half — the role on
a call is now established by a credential rather than asserted in the body, so
those rules bind a *named agent* instead of whoever holds a shared token.

The table above is the designed grant. What this process actually enforces is
tool access, and the test-file rule. File writes and network egress are the
contract an agent runner must apply, and `deceptiond -show-grants` labels each
grant `enforced` or `declared` so the distinction is visible from the binary
rather than only from this page. `docs/P2-IDENTITY.md` has the full account,
including what P2 deliberately does not do.
