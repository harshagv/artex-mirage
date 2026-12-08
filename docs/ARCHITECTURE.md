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

## Current shape (P0 + P1 + P1b)

```
                        ┌──────────────────────────────┐
   SSH client ─────────▶│  internal/emulator/sshpot    │
   (attacker, scanner,  │                              │
    or your own probe)  │  transport + connection      │
                        │  auth simulation             │
                        │  synthetic shell (table)     │
                        └──────────────┬───────────────┘
                                       │ event.Event
                                       ▼
                        ┌──────────────────────────────┐
                        │  internal/evidence           │
                        │  append-only, hash-chained   │
                        │  JSONL, fsync per record     │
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
              └────────────┬─────────────┘
                           ▼
                   findings.jsonl (0600)

  internal/teams    — roles, the 12 message types, who may emit what
  internal/message  — envelopes, per-payload validation, fencing
  internal/attack   — observation → ATT&CK technique IDs
  internal/chainlog — the one chain-hash definition both logs use
```

The read path is still strictly one-way: nothing ARTEX sends can reach the
emulator or start a process. P1b adds exactly one write surface — the finding
log — and it is append-only, chained, and refuses any transition outside the
lifecycle table. The emulator and the MCP endpoint still share only files.

Two tools write: `submit_finding` and `advance_finding`. Both are enabled only
when the operator passes `-findings-path`, so the smallest surface remains the
default and the first writer is opted into rather than assumed.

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
brief's PostgreSQL.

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
encoding is deterministic, which the hash depends on. Records are `fsync`ed
individually: a honeypot that buffers evidence loses exactly the records that
matter when the process is killed, which is a plausible end to an interesting
session. `Open` refuses to append to a log whose chain is already broken,
because appending would bury the break under valid-looking links.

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
| Container isolation, no egress, nonroot, read-only rootfs | **UNVERIFIED** — Docker is not installed on the development host. `deploy/` is designed but never run. Gate: `make verify-docker` |
| Realism against a fingerprinting scanner | **Not tested** — no `nmap -sV`, no `ssh-audit` run yet. P0 presents a plausible banner and a stable host key; that is not the same as passing a scanner |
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
| A role claim on an MCP call is authentic | **NOT VERIFIED, and cannot be today** — one bearer token authenticates the ARTEX *deployment*, not each agent. A compromised ARTEX can claim any role. This is P2's job |
| The ATT&CK mapping resolves against ARTEX's corpus | **Verified when `ARTEX_ATTACK_JSON` is set** — ID *and* technique name, because an ID resolving to the wrong technique is the failure that survives silently. The test skips loudly without the corpus |
| ARTEX actually consumes this endpoint | **Not tested** — no ARTEX instance has been pointed at it. The contract is verified against ARTEX's client *code*, which is not the same as a live client |

## Planned phases

| Phase | Scope |
|---|---|
| **P0** | SSH emulator, event model, hash-chained evidence, Docker posture — **done** |
| **P1** | MCP server, evidence reader, untrusted-data fencing, head export — **done** |
| **P1b** | Finding schema and lifecycle, the 12 message types, role permission table, ATT&CK mapping, 5 finding tools — **done** |
| **P2** | Capability-scoped team roles with separation of duties enforced, not requested |
| **P3** | QA team: regression gate, coverage targets, release-readiness report |
| **P4** | Research team: protocol fuzzing, differential testing against RFC behaviour |
| **P5** | Remediation team: root-cause analysis, finding-to-commit traceability |
| **P6** | Telnet, FTP, HTTP, SMTP, Redis, SQL, SMB |
| **P7** | Web, cloud and container deception |

## The capability model (P2, designed now because it shapes P1)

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

P1b delivers the *first half* of this: the message-level half. The emitter table
in `internal/teams` means remediation cannot emit a verdict, and
`RemediationSubmitted.Validate` means it cannot submit a change touching a test
file. What is still missing is the half that makes the role claim itself
trustworthy — per-agent credentials, so the server knows which agent is calling
rather than taking its word. Until P2 lands, read every guarantee on this page
as holding against an honest ARTEX running misbehaving agents, which is the
realistic failure, and not against a compromised ARTEX.
