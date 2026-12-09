# P6: PostgreSQL persistence

The ARTEX brief asks for PostgreSQL. P1b deliberately shipped hash-chained
append-only files instead (`docs/P1B-ASSUMPTIONS.md`). The property the
lifecycle needs is that nobody can rewrite a finding's history, and that comes
from the chain, not from the storage engine. P6 adds PostgreSQL without giving
that property up.

## The decision: a verified replica, not a replacement

The files stay the record. PostgreSQL holds a replica of both logs, evidence
and findings, synced from the files by a separate command, `mirage-pg`.
Every row can be proven against the chain.

Why a replica rather than moving the stores onto SQL:

- **The emulator makes no outbound connections.** This is a safety property
  (`deploy/docker-compose.yml` puts it on an `internal: true` network). If
  `deceptiond` wrote to a database, it would need a route off its network,
  and a database credential inside the process that attackers talk to. The
  sync runs as another process, with another credential, reading a file.
- **The guarantee stays verifiable offline.** `deceptiond -verify` still
  checks the files with nothing else running. The database adds a second,
  independent copy that an auditor can query.
- **A database that is lost, restored from an old backup, or edited is
  detected against the files**, rather than trusted over them.

What PostgreSQL adds is what the files lack: SQL over the whole history,
any number of concurrent readers, and two views that answer the lifecycle's
standing questions without a program:

- `finding_status`: every finding's current status, folded from its records.
  There is no status column; the database does what the store does.
- `finding_remediations`: finding → commit, files changed, root cause, and
  which agent submitted it. This is P5's traceability, as a query.

## How the database defends the history

`internal/pgstore/schema.sql`, applied by `mirage-pg migrate`:

| Defence | What it stops |
|---|---|
| Each row stores its record **verbatim**, as `json` (not `jsonb`, which rejects the `\u0000` an attacker can put in evidence, and reorders keys) | Nothing by itself, but it is what lets the chain be recomputed from the database alone |
| A `BEFORE INSERT` trigger requires the next `seq` and a `prev_hash` equal to the previous row's `hash` | Gaps, replays, out-of-order inserts and broken links. Every insert must extend the chain by exactly one record |
| `BEFORE UPDATE OR DELETE` and `BEFORE TRUNCATE` triggers raise | Rewriting history, **including by the table owner** |
| `migrate -writer R -reader R` grants `SELECT, INSERT` and `SELECT`, and revokes `UPDATE, DELETE, TRUNCATE` from `PUBLIC` | The sync role and the read role cannot edit, by privilege, before any trigger runs |
| `mirage-pg verify` re-hashes every stored record, checks every link, and compares every extracted column with the record it came from | Everything a **superuser** can do, since a superuser can switch the triggers off. Editing a query column without its record is caught as surely as editing the record |
| `verify -evidence F -findings F` also requires the database to be a prefix of each file | A database restored from another deployment, or a file truncated or replaced since the last sync |
| `sync` verifies the whole file first, refuses if the database's newest record is not the file's record at that position, and inserts in one transaction | A tampered file reaching the database, and a half-applied sync |

The triggers stop accidents and every role that isn't a superuser. The check
catches everyone else. `status` runs the check before it prints, so it will
not show a status folded from a forged history.

### Connecting

The URL comes from `$MIRAGE_PG_URL`, never a flag: a URL can carry a password,
and argv is visible to every user on the host. Its host must be a Unix socket
directory or an IP literal that `scope.Reachable` accepts: private, loopback,
not link-local (cloud metadata), not public. Name lookup is refused outright,
because a hostname is resolved by someone else's server, and the replica holds
every credential the honeypot ever captured. Connection errors are redacted
before printing (`TestConnectErrorsDoNotLeakThePassword`).

## Operating it

```bash
# once, as the database owner
export MIRAGE_PG_URL='host=/path/to/socketdir port=5432 user=owner dbname=mirage'
./bin/mirage-pg migrate -writer mirage_sync -reader mirage_read

# as often as you like, as mirage_sync: incremental, idempotent, all-or-nothing
export MIRAGE_PG_URL='host=10.0.0.5 user=mirage_sync dbname=mirage'
./bin/mirage-pg sync -evidence .state/evidence.jsonl -findings .state/findings.jsonl

# as mirage_read
./bin/mirage-pg verify -evidence .state/evidence.jsonl -findings .state/findings.jsonl
./bin/mirage-pg status
```

Exit status: 0 ok; **1** the history does not verify or has diverged from the
file; 2 any other error. Alert on 1.

The replica lags the files until the next `sync`. `verify` reports the lag
("3 not yet synced"); lag is not an error.

## Driven against a real cluster

A local PostgreSQL 17.12, set up as a deployment would be: an owner, a
`mirage_sync` writer and a `mirage_read` reader, connecting over TCP on
127.0.0.1. It was loaded with this repository's own P5 audit trail
(`audit/p5/`):

- **sync**: 1,145 evidence and 80 finding records.
- **verify**: both chains intact; heads equal to the files'.
- **status**: 10 findings CLOSED and 2 in REMEDIATION. These are the oversize
  identification and the missing sntrup761, left open with their reasons in
  `docs/P5-REMEDIATION.md`.
- **finding_remediations**: the ML-KEM finding resolves to `361e043`, and the
  HTTP-on-SSH-port finding to `74d5b2d`.

Then the attacks:

| Attempt | Result |
|---|---|
| `mirage_sync`: `UPDATE finding_records SET to_status='ACCEPTANCE' WHERE driver='VERIFICATION_FAILED'` | `permission denied` |
| `mirage_read`: `DELETE FROM evidence_records` | `permission denied` |
| owner: the same UPDATE; `TRUNCATE evidence_records` | `finding_records is append-only; UPDATE refused`, and likewise for TRUNCATE |
| superuser: triggers off, QA's `VERIFICATION_FAILED` rewritten to `VERIFICATION_PASSED` in both the columns and the record | `verify`: record 47's hash does not match its contents, **exit 1**. `status` refuses to print, **exit 1** |

That last row is the forgery the lifecycle exists to prevent: Team 3 turning
a failed verification into a pass.

## Tests

The tests run against a real PostgreSQL, not a mock. A mock would test the SQL
this package sends, not what PostgreSQL does with it, and the triggers are the
point. Each test package starts a throwaway cluster owned by the current user:

- a private socket directory, plus a loopback port;
- `fsync=off`;
- deleted afterwards.

Each test gets a fresh database.

The binaries come from `$MIRAGE_PG_BIN`, `pg_config --bindir`, or Homebrew's
`postgresql@17`. **Without them the tests fail rather than skip.** A skip would
let `make check` pass with the replica untested, and the release gate counts a
skip as a weakening anyway.

What the tests pin, each one checked by breaking the code and watching a test
fail:

| Mutation | Caught by |
|---|---|
| Chain trigger not created | `TestTheDatabaseRefusesToRewriteHistory`: an insert with a gap is accepted |
| `Verify` stops comparing extracted columns | `TestVerifyCatchesWhatTheTriggersCannot/a_column` |
| `Sync` skips the divergence check | `TestSyncRefusesADivergedHistory`. The chain trigger also refused the insert on its own, so this is caught twice |

`TestTheP5AuditTrailReplicates` and `cmd/mirage-pg`'s
`TestReplicateTheAuditTrail` load the real audit trail and check the answers
above.

## Two things P6 tripped over

**PostgreSQL would not start under the test harness.** On macOS the
postmaster refuses to start without a valid `LC_ALL` ("postmaster became
multithreaded during startup"). Homebrew's caveat says as much. The first
harness discarded PostgreSQL's output, so the only symptom was a 20-second
connect timeout. The harness now sets `LC_ALL` and, if PostgreSQL still fails,
prints its log.

**The release gate reported a false blocker.** `qagate` counted
`TestMain(m *testing.M)` as a test. `go test` never reports a result for it,
since it is the package's setup function, so the two new packages each looked
as if a test had silently stopped running. The gate's scanner now follows
`go test`'s rule:

- `TestMain` whose only parameter is a `*testing.M` is setup;
- a `TestMain(t *testing.T)` is an ordinary test and still counts.

`TestMainIsSetupNotATest` pins both, including an aliased `testing` import. It
was checked by mutation.

## What P6 does not do

- **The replica is not live.** Something has to run `sync`: cron, a systemd
  timer, or the operator. No scheduler is shipped, because none has been run.
- **`verify` reads every row.** That is fine at one honeypot's scale and linear
  beyond it. An incremental verifier would need a trusted checkpoint, which is
  what the exported head (`deceptiond -head-file`) already is for the files. It
  is not yet wired to the database.
- **Direct SQL readers are not protected by the check.** Anyone querying
  `finding_status` without running `verify` first trusts the database. Run
  `verify` on a schedule and alert on exit 1.
- **TLS is not required.** The default deployment is a socket or a private
  address. For a database on another host, put `sslmode=verify-full` in the URL.
- **`deploy/` has no PostgreSQL service.** The compose file has never been run
  (no Docker on the development host), and adding an equally unverified
  service to it would make that worse.
