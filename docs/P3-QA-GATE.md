# P3: Team 1's release gate

The ARTEX brief gives Team 1, QA & Test Engineering, two rules: *"Never modify
production emulator code to make tests pass. Never silently weaken an existing
test."* Written into an agent's prompt, those are honour-system. They fail in
exactly the situation they exist for: an agent with a red build, a deadline,
and write access to the test it is failing.

P3 makes the second rule checkable. `make qa` runs the suite and then judges
it, and the judgement is READY only when the run is green **and** the suite
that produced that green run is at least as strong as it was at the base
revision.

```bash
make qa                    # compare uncommitted work against HEAD
make qa QA_BASE=main       # on a branch: compare against the branch point
make qa QA_AGENTS=/var/lib/deceptiond/agents.json   # also check who approved waivers
```

The report is written to `.qa/readiness.md` (for a person) and
`.qa/readiness.json` (for a machine), and the blockers are printed.

`qagate` exits **0** READY, **1** NOT_READY, **2** when the gate itself could
not run. Through `make`, every failing recipe exits 2 — read the `qagate:`
line to tell a NOT_READY verdict from a gate that never ran.

## The verdict is computed, not judged

There is no model in the gate. The brief asks for AI assistance for all three
teams, and an AI QA agent is the right thing to *drive* this — decide what to
test, write the test, read the report. It is the wrong thing to *issue the
verdict*. A verdict produced by reading test output can be argued with by test
output, and a test in this module can print evidence an attacker wrote. The
gate's verdict is a function of its inputs; nothing it reads can talk it round.

## Four inputs, each meaningless alone

| Input | Satisfied trivially by... | ...which this input stops |
|---|---|---|
| Every test passed | deleting the ones that fail | — |
| The suite was not weakened against base | — | deletion, `Errorf`→`Logf`, added skips |
| Every test in the source actually ran, and did not skip | a skip, which reports `ok` | — |
| Coverage did not fall below its floor | — | tests that stop exercising code |

A skipped test is the subtle one. `go test` prints `ok` for a package whose
every test skipped. The ATT&CK resolution tests do exactly that whenever
`ARTEX_ATTACK_JSON` is unset — and the memory note on this project already
said *the test is worthless when it skips*. The gate now refuses that run.

## What counts as weakening

Found by reading the suite (`internal/testintegrity`, structurally, with
`go/ast` — not by grepping, which cannot tell code from a string that contains
code):

| Kind | Example |
|---|---|
| `test_removed` | a test or fuzz target deleted or renamed out of existence |
| `assertions_reduced` | `t.Errorf` turned into `t.Logf`, or deleted; also in a test helper, which weakens every test that calls it |
| `skip_added` | `if testing.Short() { t.Skip() }` |
| `seeds_reduced` | fuzz seeds removed |
| `assertions_unreachable` | `return` as a test's first line — the assertion *count* is unchanged and nothing runs |
| `coverage_floor_lowered` / `coverage_floor_removed` | editing the floor to pass |

Found by running the suite (`internal/readiness`):

| Kind | Example |
|---|---|
| `skipped_at_runtime` | the test ran and skipped itself |
| `not_run` | the test is in the source and reported nothing — a build tag, a filter, a package nobody tested |

Improvements — new tests, more assertions, removed skips, raised floors — are
never reported.

## Waivers: weakening is allowed, silent weakening is not

Sometimes the right fix weakens a test: the behaviour it asserted *was* the
bug. `qa/waivers.json` records that:

```json
{
  "version": 1,
  "waivers": [
    {
      "kind": "skipped_at_runtime",
      "key": "internal/emulator/sshpot.TestConcurrencyLimitIsRecordedNotIgnored",
      "reason": "cannot provoke the limit on the shared CI runner; tracked in F-1a2b",
      "approved_by": "qa-1",
      "finding": "F-1a2b",
      "expires": "2027-01-31T00:00:00Z"
    }
  ]
}
```

The rules, each of which exists because its absence turns waivers into an off
switch:

- **No wildcards.** A waiver names exactly one weakening. "Any test in package
  X" is the gate turned off for package X, written once and forgotten.
- **A reason of at least 30 characters.** It is the only explanation a
  reviewer gets. Thirty characters does not make a reason good; it stops
  "flaky".
- **An approver.** With `QA_AGENTS` set, `approved_by` must be a **qa** or
  **operator** agent in the credential registry, or `human:<name>`.
  **Remediation and research cannot approve.** Remediation is the team whose
  fixes the tests check; letting it waive a test is letting it mark its own
  work — the brief's *"Do not modify Team 1's tests to bypass failures"*, made
  checkable. A revoked agent's past approvals still count: revoking a
  credential does not retract what it did.
- **Expiry.** An expired waiver stops covering its weakening, which becomes a
  blocker again. A "temporary" skip cannot become permanent by being forgotten.
- **Stale waivers are reported.** A waiver that matches nothing is
  pre-approval for a weakening that has not happened yet.

Every waived weakening is printed in the report under **Deliberate
weakenings**, with its reason and approver.

## Coverage floors

`qa/coverage-floors.json` holds one floor per package. `make qa-ratchet`
raises them to what the suite achieves now, minus a margin, and **never lowers
one** — lowering a floor is a weakening and needs a waiver.

The margin is the larger of 2 percentage points and **one statement**. The
first draft used points alone, and setting the initial floors showed why that
is wrong: `internal/chainlog` has ten statements, so one statement is ten
points, and its floor came out at 98 — a floor only 100% clears. The next
harmless change adding one line to the package would have failed the gate,
and a gate that fails harmless changes gets turned off.
`TestARatchetedFloorSurvivesOneUncoveredStatement` states the property for
packages of 1 to 1000 statements.

Coverage measures what ran, not what was checked: a package can reach 100%
with tests that assert nothing. That is why coverage is one input to the
verdict and not the verdict.

Two packages have no floor because nothing executes them under `go test`:
`cmd/deceptiond` (211 statements, verified end-to-end against the running
binary but never by a unit test) and `internal/event` (1 statement). A floor
of zero is no floor, so the report says that instead of suggesting a ratchet.

## Messages

The gate builds the envelopes Team 1 would send, through `message.New`, so the
same emitter table that governs every other message governs these:

- `TEST_RESULT`, **qa → operator**, every run.
- `REGRESSION_DETECTED`, **qa → remediation**, when a test that existed at
  base now fails. A newly added failing test is not a regression.

**Test output is deliberately left out of both.** A failing test here can print
an evidence record, which an attacker wrote; in a message it would reach an
agent reading like a colleague's report. It stays in the report file, which a
person reads, and there it is rendered inside a code fence longer than any
backtick run in it, so it cannot close the fence and add headings or links.
Both properties are tested, and the fence test fails when the fence is
shortened.

## How it was verified

On the real repository, three mutations, each restored afterwards:

| Mutation | `go test` | Gate |
|---|---|---|
| ATT&CK corpus unavailable | 291 passed, 0 failed, 2 skipped | **NOT_READY** — both corpus tests named as `skipped_at_runtime`, with their own skip reasons. I had known of one; the gate found two |
| `t.Errorf("a revoked credential authenticated…")` → `t.Logf` | **293 passed, 0 failed** | **NOT_READY** — `assertions_reduced` on `TestARevocationIsNeverUndoneByAConcurrentLookup`, 6 → 5 |
| Revocation ignored in `Lookup` | 286 passed, 7 failed | **NOT_READY** — 7 regressions across `agentauth` and `mcp`, and a `REGRESSION_DETECTED` envelope qa → remediation |

The second row is the point of the phase: a green suite, and a gate that
refuses it.

The parser is checked against the toolchain rather than against my belief
about it: `TestAgainstRealGoTestOutput` runs `go test -json` over a fixture
module whose tests pass, fail in a subtest, skip, panic, and fail to compile.
That test is how the first real defect surfaced (below), and it is what will
fail if a future Go release changes the stream.

Three fuzz targets cover what the gate parses: `FuzzSnapshotNeverPanics` (Go
source), `FuzzParseNeverPanics` (cover profiles), `FuzzParseEventsNeverPanics`
(the event stream, which test code — and therefore attacker-printed evidence —
writes into).

## Defects found while building it

1. **A panic silenced the tests after it, and the first draft said nothing.**
   I assumed a test cut short would report as started-but-unfinished. The real
   stream emits **nothing at all** for tests after a panic — not even `run`.
   The draft reported "TestPanics failed" and never mentioned the tests the
   panic took down. The package blocker now names them.
2. **The ratchet margin was meaningless for small packages** — described
   above. The ratchet then could not fix the floors it had written, because it
   never lowers one; the floors file was new and uncommitted, so it was
   regenerated rather than lowered.
3. **`set -e` in the `qa` recipe** would have aborted on a NOT_READY verdict
   before printing why.

## What it cannot see

- **Meaning.** Changing an expected value from 400 to 63, or `==` to `>=`,
  keeps every assertion in place. So does weakening a non-test function a test
  calls. This catches the common, lazy forms of weakening; it is not a proof
  the suite is as strong as it was.
- **A vacuous base.** With the default `QA_BASE=HEAD`, a committed change is
  compared with itself. On a branch, set `QA_BASE` to the branch point. In CI,
  set it to the pull request's base commit.
- **Who wrote a waiver.** The registry check confirms `approved_by` names a qa
  or operator agent; it cannot confirm that agent wrote the line. The file is
  in the repository, and its history is the record of who did.
- **Agents' file writes and network egress.** Still declared, not enforced —
  see `-show-grants`. Earlier docs said this was P3's job "since P3 is where
  the agents exist". That was wrong about P3's shape: the gate is machinery a
  QA agent drives, not an agent, and no agent process runs here yet. Enforcing
  those grants means sandboxing the agent runner, which moves to the first
  phase that runs one.

## Deviations from the brief

- Reports are files, not PostgreSQL rows — the same reversible ruling as the
  finding log, with the adapter deferred to P6.
- The brief names AI assistance for Team 1. P3 builds the deterministic gate
  first, for the reason given at the top: the verdict must not be arguable.
