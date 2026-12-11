# P8d: scenario run logs in PostgreSQL

Design decision 2 in `docs/P8-ADVERSARIAL-PLAN.md` gives run logs the same
treatment as the evidence and finding logs: additive tables, replicated and
re-verified. No earlier phase had claimed that work, and P8c's report named
the gap. P8d closes it, as schema version 3. (P9d's schema version 4 adds
`removes_patch` to `finding_remediations`; see `docs/P9d-DEMO3.md`.)

```bash
mirage-pg migrate
mirage-pg sync   -evidence E -findings F runs/*.jsonl
mirage-pg verify -evidence E -findings F runs/*.jsonl
mirage-pg runs
```

## What is different about run logs

There are many of them, and each one is its own chain from record 1. So
`scenario_run_records` holds a chain **per run**, keyed `(run_id, seq)`.
Every defence the other two tables have is applied per run:

- **Records are kept verbatim** (`json`, not `jsonb`), so each run's chain
  can be recomputed from the database alone.
- **An insert must extend its own run's chain** by exactly one record, and
  a run must begin with `run.start`. A trigger enforces both. A second
  run's first record is accepted beside the first run's records.
- **UPDATE, DELETE and TRUNCATE raise**, even for the table owner. The
  writer role gets SELECT and INSERT, and the reader role gets SELECT only.

**Verification reuses the run log's own verifier.** A run's stored records,
in order, are its log's lines, so `scenario.ReadLog` checks them exactly as
it checks the file:

- every hash and link;
- that the first record is a `run.start` whose scenario file has the digest
  recorded beside it;
- that every record belongs to that one run.

On top of that, every extracted column is compared with its record. A row
moved to another run, or a run renamed, fails the check, even with the
triggers switched off.

**A sync is all or nothing.** Every file is verified before anything is
written. All files go in one transaction. For a run the database already
holds, its newest record must be the file's record at that position, or the
sync is refused as diverged.

## Two views

- **`scenario_runs`:** one row per run, with its scenario, digest, start,
  record count, head, verdict and criteria. A run without both a verdict and
  a `run.end` reads as unfinished.
- **`scenario_run_citations`:** one row per evidence record a run cites,
  beside that record in `evidence_records`. It gives:
  - `cited_session`, the session the cited record belongs to;
  - `head_matches`, whether the evidence head the run recorded is this
    replica's record at that position.

  This is P8c's cross-check, in SQL. A false `head_matches` means the run
  read a different evidence log, or the replica is behind it.

## Verified against the real binaries

The logs of F-tLviWtDxlgLfCXd2 were replicated into a throwaway
PostgreSQL 17, socket-only and removed afterwards:

| Log | Records |
|---|---|
| evidence | 34 |
| findings | 7 |
| three `A-ssh-auth` runs | 54 |

`verify` passed on all three logs. `runs` listed the fix's history: FAIL and
FAIL before the fix, PASS after it. All 14 citations had `head_matches`
true, and each run's citations fell in one session.

The Demo 1 `A-ssh-auth` run was then synced into the same database. Its
evidence log is a different one, and the view flagged all 6 of its
citations. The 14 from the lifecycle runs stayed unflagged.

## Proof the tests can fail

16 mutants:

- against the sync and verify rules;
- against the trigger's per-run filter and its `run.start` rule;
- against append-only, `head_matches` and `finished`;
- against the grants and the CLI's checks.

All 16 were caught, but only after the first run's three survivors each got
a test:

| Survivor | Fix |
|---|---|
| a sync that commits after a failure | sync a new run together with a diverged one, and check the new run is not written |
| a hand-edited `prev_hash` column | that edit, with the triggers off |
| `finished` without `run.end` | a log cut after its verdict reads as unfinished |

The test that edits a record with the triggers off first passed for the
wrong reason. Its edit matched nothing, so the "tampered" database was
untouched. Each edit in that test must now change at least one row, or the
test fails.

**Existing tests changed:**

- `TestMigrateUpgradesAVersion1Database` and `TestReplicateTheAuditTrail`
  now expect version 3. That is the version bump, not a weakening.
- `mirage-pg verify extra` must still fail before connecting. Run logs are
  now positional, so the CLI checks every run-log path before it connects.

## Upgrading

`mirage-pg migrate` on a version-2 database adds the run table and the
views, and changes nothing else. `TestMigrateUpgradesAVersion2Database`
does exactly that, against a copy of the version-2 schema. `verify` now
also checks run chains, so run `migrate` after upgrading the binary.
