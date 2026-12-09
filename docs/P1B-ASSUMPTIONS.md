# P1b assumptions and deviations

The ARTEX brief this project is built against specifies three coordinated teams,
twelve message types, a six-stage finding lifecycle and PostgreSQL persistence.
The copy I was given ends part-way through section 7, so some details the brief
would have settled are inferred here instead. Everything on this page is a
decision I made in the absence of the spec, written down so it can be overruled
cheaply. Nothing here is a guess hidden inside the code.

## Deviations from the brief as given

### Persistence is an append-only chained file, not PostgreSQL

The brief asks for PostgreSQL. `internal/finding` writes a hash-chained
append-only log instead, the same construction `internal/evidence` uses.

Reasoning: the lifecycle's integrity requirement is that nobody can rewrite a
finding's history after the fact — in particular that Team 3 cannot retroactively
turn a `VERIFICATION_FAILED` into a pass. A chained log gives that property
directly and is verifiable offline with the shipped binary. A SQL table gives it
only if you also build the chain on top, so the chain is the part that carries
the guarantee, and the storage engine under it is an implementation detail.

Cost of the deviation: no concurrent multi-process writers, no query language, no
retention story. All three matter at ARTEX's scale and none matter at one
honeypot's.

Reversal path: the store's surface is `Submit`, `Advance`, `Get`, `List`, `Head`,
`VerifyFile`. A Postgres adapter behind that surface, keeping the chain in a
`hash`/`prev_hash` column pair, is a replacement rather than a rewrite. Deferred
to P6 unless overruled sooner.

**Update (P6): closed, as a replica rather than a replacement.** The files
stay the record, and PostgreSQL holds a copy of both logs that is synced from
them and proven against them. The reason for not replacing the stores: a
database writer inside `deceptiond` would need a route off the emulator's
no-egress network and a credential inside the process attackers talk to. The
`hash`/`prev_hash` pair is there as planned, enforced by trigger on insert. See
`docs/P6-POSTGRES.md`.

### Findings persist state as a fold, not a column

A finding's current status is never stored beside its entries. It is replayed
from them on `Open`. This is what makes "the log is the truth" more than a slogan:
there is no second copy of the status to disagree with the history, so there is
nothing to update inconsistently and nothing to tamper with separately.

## Vocabularies the brief did not enumerate

### Two statuses beyond the six stages

The brief names DISCOVERY, REPRODUCTION, REMEDIATION, VERIFICATION,
REGRESSION TESTING and ACCEPTANCE. Two additions:

- `CLOSED` — the terminal state after `ISSUE_CLOSED`. ACCEPTANCE is where the
  operator decides; CLOSED is the record that they did. Without it there is no
  way to tell a finding awaiting acceptance from one that has been accepted.
- `REJECTED` — where a finding goes when Team 1 cannot reproduce it. The brief
  requires reproduction before remediation but does not say what happens when
  reproduction fails. Dropping the finding silently would lose the fact that
  research filed it, which is exactly the signal you want when a researcher's
  false-positive rate is the thing under review.

Both are terminal.

### Severity is the familiar five

`critical`, `high`, `medium`, `low`, `info`. The brief does not fix a vocabulary.
Five is chosen for the obvious reason: it is what the rest of the industry uses,
so it maps onto CVSS bands and onto whatever ARTEX already reports. If ARTEX
turns out to use a different set, this is a one-line change in
`internal/finding/finding.go` plus its test.

### Message-type categories

The twelve types are partitioned three ways, and a test asserts the partition is
total and disjoint, so a thirteenth type cannot be added without deciding which
category it falls into:

- **Creator** — `FINDING_SUBMITTED` alone. It brings a finding into existence, so
  it is not a transition between states.
- **Transitions** — the nine edges in the lifecycle table.
- **Informational** — `DISCOVERY_REPORT`, `REMEDIATION_REQUEST`,
  `VERIFICATION_REQUEST`. These carry work between teams but do not move the
  finding; the state changes when the work lands, not when it is asked for.

## Separation of duties: who may say what

The brief says Team 3 must not modify Team 1's tests to bypass failures, and that
Team 1 must not weaken tests to make them pass. Those are instructions to an
agent. Instructions to an agent are honour-system, so P1b also enforces the
parts that can be enforced structurally:

- The emitter table in `internal/teams` is the single source of truth for which
  role may emit which message type. Every judgement message —
  `FINDING_VALIDATED`, `TEST_RESULT`, `VERIFICATION_PASSED`,
  `VERIFICATION_FAILED`, `REGRESSION_DETECTED` — belongs to `qa` alone. A test
  asserts this as a property rather than case by case, so a future edit that
  hands remediation its own verdict fails the build.
- `RemediationSubmitted.Validate` rejects any path matching `*_test.go` in
  `files_changed`. Team 3 cannot submit a remediation that touches Team 1's
  tests, whatever its prompt says.
- `finding.Next` refuses every combination outside the table. A test walks all
  384 role × message × state combinations: 40 are permitted, 344 refused.

### What this does *not* enforce, and why it matters

The MCP server authenticates the ARTEX **deployment** with one bearer token. The
`role` on a tool call is supplied by the caller. So the separation above is
enforced against an *honest ARTEX running misbehaving agents* — which is the
realistic failure — and **not** against a compromised ARTEX, which can simply
claim `role: "qa"` and pass its own verification.

This is a real limitation, not a theoretical one, and it is stated here rather
than buried in a comment because it is the first thing a reviewer should ask
about. Per-agent credentials are P2's job, which is why the capability model in
`docs/ARCHITECTURE.md` was designed before it was needed.

## Evidence pinning

`submit_finding` does not accept an evidence pin from the caller. It reads the
head of the evidence chain itself, via `evidence.HeadOf`. A caller-supplied head
would let an agent pin a finding to a head that never existed, which would make
the pin worse than useless: it would look like corroboration while proving
nothing.

The pin records `first_seq`, `last_seq`, `head_seq` and `head`. The head is what
makes the pin falsifiable later — if the evidence log is rewritten below
`head_seq`, the finding's pin no longer matches and the contradiction is visible.

## ATT&CK mapping

`internal/attack` maps emulator observations to technique IDs. Two constraints
shaped it:

- MITRE's Terms of Use mean the corpus is not vendored. Only ID strings ship.
- **ARTEX's bundled corpus is not upstream ATT&CK.** It has 706 entries and
  technique numbers running to T1700. There is no tactics field at all: an
  entry carries `category`, `description`, `id`, `name`, `truncated` and `url`,
  and the category vocabulary runs `stealth` (151 entries),
  `defense-impairment` (57), `resource-development` (51) and so on, where
  upstream ATT&CK has `defense-evasion`. T1562 is absent entirely — T1562.001
  "Disable or Modify Tools" is **T1685** there. The corpus `sha256` field is
  upstream provenance, not a self-hash; its header says
  `MITRE ATT&CK Enterprise`, retrieved 2026-11-24.

  Re-confirmed against a fresh pull of upstream `BaaRai/ARTEX` on 2026-12-09,
  so this is the shipped corpus and not a stale local copy.

So the mapping is validated against ARTEX's corpus when `ARTEX_ATTACK_JSON`
points at it, and the test checks the technique *name* as well as the ID,
because an ID that resolves to a different technique than intended is the failure
mode that silently survives. `TestCorpusIsNotTheAttackWeRemember` pins the
divergence as a test so a future reader cannot mistake it for a typo.

One deliberate non-mapping: a successful publickey authentication maps to
T1021.004, not T1098.004. T1098.004 is persistence established by *writing* an
authorized key, which this emulator cannot observe — it only ever sees the key
offered.

## The bug this phase introduced and fixed

Worth recording, because it shaped the design. The finding store originally did
not sanitise invalid UTF-8. `encoding/json` replaces invalid UTF-8 with U+FFFD,
so a reproduction step containing attacker bytes was hashed one way on write and
a different way on read — the record failed its own verification, and because
`Open` refuses a broken chain, **the finding log could never be reopened**. That
is a remotely triggerable denial of service against the deception subsystem's
own state, reachable through quoted attacker text.

Fixed with `chainlog.RoundTripSafe` and `sanitiseEntry`, plus a `sanitised` flag
on the entry so the substitution is itself part of the record. Two tests fail
without the fix.

Scope of the reachability, measured rather than assumed: over the MCP tool
surface, Go's JSON decoder replaces the bytes before `Submit` ever sees them, so
the HTTP path cannot trigger it today. It is reachable through the in-process Go
API — which is how the SSH emulator itself writes — and through any future
producer that is not JSON-decoded. The fix belongs in the store either way, since
the store is what must not break.
