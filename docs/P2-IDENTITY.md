# P2: per-agent credentials and capability grants

P1b enforced the separation of duties against the *role* on a tool call, and
the role arrived in the call's arguments. Every guarantee was therefore
conditional on the caller telling the truth about itself. One bearer token
authenticated the ARTEX deployment, not the agent inside it, so a compromised
ARTEX — or one misbehaving agent holding the shared token — could claim
`role: "qa"` and pass its own verification.

P2 removes the claim. There is no way to name a role on a call any more: the
role is whatever the presenting credential carries, and a `role` argument that
disagrees is refused rather than ignored.

## What changed

| | P1b | P2 |
|---|---|---|
| Who the server knows | the ARTEX deployment | the individual agent |
| Where the role comes from | the request body | the credential |
| A caller claiming another role | accepted | refused, logged at WARN |
| Tool access | any authenticated caller, any tool | the role's grant, enforced before arguments are parsed |
| `tools/list` | the same list for everyone | only the tools that caller may call |
| The finding log's record of who acted | the role | the role **and** the agent id |
| Revoking a leaked credential | not possible | `-revoke-agent`, effective on the running daemon |

## Credentials

`internal/agentauth` holds a registry: a JSON file, `0600`, written atomically
by rename. Each entry is an agent id, its role, the SHA-256 digest of its
token, when it was issued, and whether it is revoked.

The token itself is never stored and is not recoverable. It is 32 bytes from
`crypto/rand`, prefixed `mirage-agent-` so a leaked string is recognisable to
a secret scanner, and shown to the operator exactly once.

**SHA-256 rather than a password KDF, deliberately.** A KDF buys resistance to
guessing low-entropy secrets. These are 256 bits of `rand`; there is nothing to
guess. bcrypt here would cost time on every request and buy nothing. What does
matter — that a stolen registry file yields no usable credential — SHA-256
already provides, and a test asserts the file contains no part of any token.

Lookup compares against every credential and accumulates the result rather than
returning on the first match, so the time taken reveals neither where in the
file a credential sits nor, for a token that matches nothing, how many exist.

### Agent ids are never reused

Including across revocations. `research-1` revoked means the next research
credential is `research-2`. An audit trail that reuses identifiers is not one.

### Rotation is a first-class operation

```bash
deceptiond -agents-file /var/lib/deceptiond/agents.json -rotate-agent qa-1
```

Revokes `qa-1`, issues `qa-2` for the same role, prints the new token once.
Rotation is in the model rather than left to the operator to improvise because
the realistic incident is a leaked agent token, and an operator who has to
invent a response during one will instead do nothing.

## The bug this phase introduced and fixed

Worth recording, because it is the one that mattered and the test suite did not
catch it.

Credential administration runs in a **separate process** from the daemon: an
operator runs `deceptiond -revoke-agent qa-1` while the honeypot is serving.
The first version of the registry cached its credentials in memory. So the
revocation wrote the file, the daemon never re-read it, and the revoked token
kept authenticating until a restart — while the CLI printed *"it will be
refused from the next request"*.

The unit test passed, because it revoked through the same in-memory `Registry`
the server held. It was testing a path no operator uses. The defect showed up
only when the real binary was driven: revoke, then present the token, and watch
it return 200.

`Lookup` now stamps the file (mtime and size) and reloads when it changes, so a
revocation lands within one request. A failed reload keeps the credentials
already in memory, because refusing every agent over a transient read error
would turn a small problem into an outage; the atomic rename means a reader
sees either the whole old file or the whole new one. Four cross-process tests
now cover it, each using two `Registry` values over one path to stand in for
the two processes.

One behaviour is surprising enough to be pinned as a test rather than left for
somebody to find during an incident: **deleting the registry file revokes
every agent.** A missing file loads as an empty registry, which is the
fail-closed direction, but it is not what an operator who moved a file expects.

### And the bug the fix introduced

Reloading brought its own defect, which is worth recording because the
consequence was precisely the thing reloading existed to provide.

The first reload read the file *outside* the lock: compare the stamp, release,
read, then install. Combined with a stamp that was not refreshed after a write,
every write made the file look foreign, so reloads ran constantly and a
snapshot read before a change could be installed after it. Measured on that
variant:

- of 400 credentials issued concurrently, **89 to 113 survived** in memory;
- a credential authenticated **4 to 11 times after `Revoke` returned**, because
  a stale snapshot undid the revocation.

The second number is the one that matters. A revocation that concurrent traffic
can undo is not a revocation.

The whole check-and-install now runs under the write lock, and `saveLocked`
refreshes the stamp. Holding the write lock across a stat — and an occasional
read — serialises lookups; at this scale, a handful of agents rather than a web
tier, that is the right trade for a credential check that cannot go backwards.

Found by a concurrency test written on suspicion after a fuzz target failed
once and could not be reproduced. The fuzz failure was never explained; the bug
it led to was. Both consequences are now regression tests, and both fail on the
faulty variant.

## Capability grants

`internal/capability` is one table of what each role may do, with the checks
that read it. Two things about it matter more than its contents.

**It says what is enforced and what is only declared.** Tool access is
enforced: the server refuses, before parsing arguments, and does not advertise
the tool to that caller. Write paths are enforced for the one case that crosses
this process — a remediation submission naming a `_test.go` file is refused by
`internal/message` — and declared for the rest, because an agent writing a file
on its own host is outside this process's reach. Network scope is declared
only. A security model that quietly describes controls it does not implement is
worse than none, so `deceptiond -show-grants` prints the enforcement status
beside each grant, read off the compiled binary rather than off this document.

**An unknown role is refused everything.** There is no default branch. A
default would mean that adding a role to `internal/teams` silently granted it
whatever the default was, which is how permission systems rot.

### The table

| Role | Tools (enforced) | Writes | Network (declared) |
|---|---|---|---|
| research | reads + `submit_finding` | `findings/**` | honeypot ports only |
| qa | reads + `advance_finding` | `**/*_test.go`, `testdata/**` | honeypot ports only |
| remediation | reads + `advance_finding` | `**/*.go`, `docs/**` | none |
| operator | reads + `advance_finding` | `**` | the operator's own |

The reads are `list_sessions`, `get_session`, `verify_evidence`,
`list_findings`, `get_finding` and `map_attack`. Every role gets them: all three
teams reason about the same evidence, and withholding it from one would only
push that team to guess.

Research does **not** get `advance_finding`. It emits `FINDING_SUBMITTED` and
`DISCOVERY_REPORT`, neither of which moves a finding, so the tool that does
would be a permission it could not use. Equally, qa and remediation do not get
`submit_finding`: the creator role is singular, and qa validating a finding it
raised itself is the conflict of interest the lifecycle exists to prevent.

The operator does not get `submit_finding` either, and that correction came
from a test. `TestAWriteToolIsGrantedOnlyToARoleThatCanUseIt` compares this
table against the emitter table in `internal/teams` and failed on the first
draft: the operator held `submit_finding` while `FINDING_SUBMITTED` belongs to
research alone, so the grant would have failed one layer down every time. The
two tables can drift, and that test is what keeps them honest.

## What P2 does not do

Stated plainly, because these are the questions a reviewer should ask next.

- **A leaked token is indistinguishable from the agent it was issued to.** Per-
  agent credentials bound the damage to one role and make the audit trail name
  an agent. They do not make theft detectable. Mitigation is rotation, which is
  why rotation is built in rather than left to the operator.
- **The grants for file writes and network egress are not enforced by this
  process** beyond the test-file case. They are the contract an agent runner
  must apply. Enforcing them means sandboxing the agents themselves. This
  said "P3's problem, since P3 is where the agents first exist"; P3 built the
  QA gate rather than an agent runner, so it belongs to the first phase that
  runs an agent process. See `docs/P3-QA-GATE.md`.
- **Lookups are serialised** by the write lock the reload needs. Correct, and
  fine for a few agents; it would need revisiting before this served a high
  request rate.
- **Two processes writing the registry at once can lose one's change.** The
  read-modify-write is not file-locked. An operator running one CLI command at
  a time is unaffected, and the daemon only ever reads, so this is a real but
  narrow gap.
- **There is no per-agent rate limit or quota.** A compromised research
  credential can fill the finding log. The log is append-only and chained, so
  the damage is noise rather than corruption, but it is still damage.
- **Credentials do not expire.** An agent id stays valid until revoked. A TTL
  would be a real improvement and is not here.
- **The deployment token still carries the operator role.** It has to: the
  operator must be able to drive the lifecycle by hand when an agent is wedged.
  So the deployment token is the most powerful credential in the system, and
  `MIRAGE_MCP_TOKEN` remains the thing to protect most carefully.

## Consequence for P1b's documented flow

A deployment with no `-agents-file` can no longer act as research, qa or
remediation at all. The deployment token is the operator and nothing else, so
the P1b README example that submitted a finding with `"role": "research"` and
the shared token is now refused. That is the point: P1b's hole was that any
caller could claim any role, and the way to not have that hole is for there to
be no way to claim one.

The daemon says so at startup rather than letting an operator discover it from
a refusal:

```
WARN no -agents-file: the deployment token is the only credential and carries
     the operator role, so research, qa and remediation cannot act at all
     fix=deceptiond -agents-file <path> -add-agent research
```

and, when a registry exists but a role has no usable credential:

```
WARN agent registry has no credential for some roles; they cannot act missing=qa
```
