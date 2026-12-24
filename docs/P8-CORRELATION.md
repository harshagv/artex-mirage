# P8c: correlation, and Demo 1

P8c joins what the platform records about an attack into one report:

- what was sent (scenario run logs);
- what the emulators saw (the evidence log);
- what that looks like (ATT&CK techniques);
- what was concluded (findings).

Demo 1 runs the whole chain on this machine, without ARTEX: attack, capture,
classification and an evidence-backed report.

```bash
make verify-detection           # or: make build && scripts/verify-detection.sh [DIR]
mirage-correlate -evidence E [-findings F] [-json R.json] [-md R.md] RUNLOG...
mirage-correlate -evidence E [-findings F] -check R.json RUNLOG...
```

`mirage-correlate` only reads. It opens no connection. It refuses to write a
report over one of its own inputs, following symbolic links. Exit 0: the
logs agree. Exit 1: they disagree somewhere, and the report says where.
Exit 2: it could not do what was asked.

## How things are joined

| Join | Rule |
|---|---|
| session → run | The session's remote address is one of the run's own local addresses, **and** it started inside the run's time window, widened by `-slack` (default 2 s). Ports are reused, so neither condition is enough alone. A run whose connections from that address all went to other services is ruled out. |
| ambiguous session | Matches more than one run, so it is attributed to **none**. Guessing would file one run's evidence under another. |
| session from no run | Matches no run. In the lab it is worth a look; on a deployed honeypot, it is the point. |
| finding → run | The finding names the run's scenario ID as a whole word, mentions the run's ID, or cites a session attributed to the run. Each link records which of these it rests on. |
| record → technique | `internal/attack`, record by record, **after** attribution (below). |

**Classification is per actor, not per host.** Password guessing becomes
spraying when one actor tries more than one user. The first version counted
users per source host. In the lab every run connects from 127.0.0.1, so
`A-ssh-auth`'s single user was added to the users of `credential-discovery`
and `command-injection`. The end-to-end test caught it: the SSH run was
classified as spraying (T1110.003) because of what other scenarios did. Now
the actor is the run for an attributed session, and the source host
otherwise. A record's classification depends only on records before it.

## What is checked, not assumed

Every log is verified as it is read. `evidence.ReadVerified` (new) hands
the caller each record only after it has verified. Verifying with `HeadOf`
and then reading with `Scan` would read the file twice, and could not tell
whether it changed in between. Then the logs are held to each other, and
every disagreement is a problem in the report, listed first:

- each evidence record a run cites must be in a session attributed to that
  run;
- each run's recorded evidence head must be this log's record at that
  position, and must not be past its end;
- each finding's evidence pin, likewise;
- a run that did not finish (no verdict and `run.end`) is said to be
  unfinished.

The report is a pure function of its logs. Run order, the directory the
logs are in, and the time of correlation change nothing. Directories are
left out entirely, so a report does not carry the operator's paths.
`-check` rebuilds the report and fails unless the saved one is identical
byte for byte.

**What a client sent stays data.** Users, commands, addresses, finding
titles and even IDs read from logs are quoted in the Markdown as ASCII
string literals inside code spans. Control characters, newlines,
bidirectional overrides, backticks, table pipes, `<`, `>`, `[` and `]` are
all escaped, and anything over 160 characters is cut and marked. **No
password is carried at all**, in either form of the report. A deployed
honeypot records real attackers' guesses, which can be someone's real
password, and a report is for sharing. `FuzzLitIsInert` checks the quoting.

**Not mapped: HTTP requests.** The emulators record them, but which ones are
exploitation attempts (T1190) is left to the research team rather than
guessed by heuristic, as P7 decided (`docs/P7-SERVICES.md`). The report says
so, and counts the sessions whose activity maps to no technique, so a web
attack's empty technique column is not mistaken for nothing happening.

## Demo 1, run against the real binary

`scripts/verify-detection.sh` starts `deceptiond` on loopback only (SSH, HTTP, Redis,
SMTP), with synthetic data. It runs every Category A scenario, correlates,
writes `report.md` and `report.json`, checks that the report rebuilds, and
stops the daemon on any exit. One run:

| | |
|---|---|
| Scenario runs | 7, all passing |
| Evidence | 115 records, chain intact |
| Sessions | 31, all attributed, none ambiguous |
| Problems | 0 |
| `-check` | the saved report is exactly the one the logs give |

The 12 techniques observed:

- T1003.008, T1021.004, T1033, T1053.003
- T1059.004, T1078.003, T1082, T1087.001
- T1105, T1110.001, T1129, T1595

Each technique in the report lists the evidence records that support it.

**The first run of this suite on GitHub (2026-12-22) found an ambiguous
session.** Two scenarios in a row were given the same client port, one for
SMTP and one for another service, and the slack made their windows overlap.
The run log names each connection's target, so a run that used the port only
for other services is now ruled out. On Linux, the ports of 156 runs of the
seven scenarios were compared: 2 reuses between services, none within one.
Reuse within one service would still be reported as ambiguous.

**The first run of Demo 1 reported 8 sessions from no run.** They were the
script's own readiness checks: it connected to each port twice to see
whether the daemon was up. The correlation was right, and the script was
wrong. It now waits for `deceptiond`'s own "listening" log lines, and
touches nothing until the scenarios run.

**Over the accept-after fix's real logs.** The correlation was also run over
the evidence, the finding log and the three scenario runs from
F-tLviWtDxlgLfCXd2 (`docs/P8-SCENARIOS.md`). It showed the finding's whole
history in one table:

- two failing runs before the fix, and one passing run after it;
- the finding linked to each run both by the scenario it names and by the
  run ID in its records;
- the finding's evidence pin agreeing with the evidence log;
- no problems.

## Proof the tests can fail

17 mutants against the rules above and the CLI's guards. All 17 caught. The
first run did not get there cleanly:

- **C10 survived:** no test filed a finding whose evidence pin disagreed
  with the log. `TestAFindingsPinIsHeldToTheEvidence` was added.
- **C15 to C17 did not compile, so they proved nothing.** They were
  rewritten to build, then caught.

| Mutant | Caught by |
|---|---|
| attribution ignores the window / the address / the slack's size | `TestAttributionNeedsTheAddressAndTheWindow`, Demo 1 |
| an ambiguous session goes to the first run | `TestAnAmbiguousSessionBelongsToNoRun` |
| a run is not ruled out by the service, or is ruled out by a target that names none | `TestARunThatUsedThePortForAnotherServiceIsRuledOut` |
| citations, head hashes, heads past the end, or unfinished runs go unchecked | `TestARunsClaimsAreHeldToTheEvidence`, `TestLogsFromDifferentLabsAreProblems` |
| breadth counted by host | `TestGuessingAndSprayingAreJudgedPerActor`, Demo 1 |
| a finding's pin goes unchecked; the scenario link is dropped | `TestAFindingsPinIsHeldToTheEvidence`, Demo 1 |
| runs left in input order | `TestTheReportIsAFunctionOfTheLogs` |
| quoting or markup escaping removed | `TestHostileInputIsQuotedInTheReport` |
| `-check` always matches; the overwrite guard is off, or does not follow links | `cmd/mirage-correlate` tests |

The in-process Demo 1 test uses `internal/labtest`, a copy of the lab in
P8b's scenario tests. Moving those tests onto it would have reduced
`newLab`'s assertion count, from 7 to 1, as the checks moved into
`labtest.Start`. The gate blocked that, correctly: it counts assertions
syntactically and cannot see that they moved. Unblocking it needs a waiver
from QA, and the author of the change approving their own weakening is
exactly what the gate exists to stop. So the P8b lab is left as it was,
and the duplication stays until QA rules on it.

## P9c: the observer joins the correlation

`mirage-correlate -observer O [-sandbox IP,...]` adds ARTEX's side, from the
observer's log (`internal/observer`, `docs/P9b-ARTEX-LAB.md` part five).
The rules are the same as above:
- every log is verified as it is read;
- the logs are held to each other;
- nothing is guessed;
- the report is rebuilt byte for byte.

The join:

- **Lab runs to the observer.** An ARTEX lab run records the lab manifest
  that admitted it, and the observer records the manifest it runs under
  each time it starts. When a lab run starts, the observer's latest start
  must be under that manifest. Anything else is a problem, because ARTEX's
  side of the run was not observed under the manifest that admitted it:
  - a manifest the observer never ran under;
  - one it ran under only later;
  - one it had already left.

  (P10 part six: whether the observer ever ran under the manifest was not
  enough, because after Demo 3's fix it went on stamping the old manifest
  for hours.)
- **ARTEX's own records.** The observer log is replayed into ARTEX's tasks
  and findings, as last observed. Activity joins a task by its
  exploration; tool and model usage join by task id. What names no
  observed task is counted apart.
  - A task's window runs from `created_at` to `completed_at` or
    `deleted_at`. If neither is set, it runs to the batch that saw the row
    deleted. If the row was never deleted, it is still open, and the window
    runs to the observer's last batch.
  - A time that does not parse is a problem, and that task is not used.
- **Honeypot sessions to ARTEX tasks.** A session that no run made, from a
  sandbox source, is ARTEX's sandbox traffic. In the lab the sandbox source
  is 172.30.2.50, the nested engine on the A-B interface; ARTEX's
  sandboxed tasks reach A's decoys only from there.
  - The session is given to the one task whose window, widened by the
    slack, holds its start.
  - Several tasks: ambiguous, and none is chosen.
  - None: reported as sandbox traffic that no ARTEX task explains.
  - Classification counts that task as the actor, as it does a run.
- **Findings to ARTEX tasks,** through the sessions they cite.
- **Gaps and refused batches** in the observer log are problems: ARTEX's
  record is incomplete there.

Without `-observer`, the report has no new key and is byte for byte what
P8c gave, so saved reports still check.

**Live, in `make verify-artex-lab`,** the correlation runs over three logs:
A's evidence log, the observer's log and the Category B run log. It finds
no problem:
- The Category B run is shown under the manifest the observer ran under.
- Three sessions came from ARTEX's sandbox, and none of them is during an
  ARTEX task:
  - the two connections of the probe from inside ARTEX's nested engine;
  - the smoke task's `GET /` through ARTEX's egress proxy. That task was
    the runner's own, not an ARTEX task, and the report says so rather
    than guess.
- The three sessions from the probe containers are not counted as the
  sandbox's.
- `-check` rebuilds the report byte for byte.

A session given to an ARTEX task live needs ARTEX to run a task, which
needs the operator's ARTEX account and LLM provider. That is Demo 4.

**Breakages, each caught.** Thirteen in the code, each failing a test:
- attribution ignoring the window;
- ambiguity resolved by taking the first;
- lab runs not held to the observer;
- gaps that are not problems;
- an open task without a window;
- sandbox sessions counted as from no run;
- tokens not summed;
- deletions not applied;
- an unparsable time used anyway;
- findings not linked to tasks;
- any host counted as the sandbox;
- ARTEX's finding names unquoted in the Markdown;
- sandbox sources accepted without the observer.

The deletion mutant was at first missed, because no fixture deleted a
row. One now does.

## P12e: planted credentials

The report has a section, **Planted credentials**, when the evidence has any. For
each one it cites the records that handed it out and the ones where it came back,
and says whether the same source had been given it before. It rests on two
details that the emulators record, `gave` and `planted`, and on nothing a model
says. A report on evidence without them is what it was. See `docs/P12-CLOUD.md`.

## Not done, or not proven

- **Demo 1 itself runs without ARTEX.** The request's Demo 1 ends with "ARTEX
  receives the event". `make verify-detection` stops at the report; ARTEX's agents read
  recorded sessions live in Demo 2 (`docs/P9c-CATEGORY-B.md`, part five).
- **Attribution assumes no address translation.** It matches a run's local
  address to the honeypot's view of the remote address. That holds on
  loopback, and in the lab, where the runner reaches the honeypot over A's own
  network. A deployment that puts a translating proxy between them breaks it.
- **The report is built from the files, not the database.** Since P8d the
  run logs are in PostgreSQL too, and `scenario_run_citations` makes the
  core cross-check in SQL (`docs/P8-RUNS-POSTGRES.md`). The full correlation
  (attribution, classification, finding links) still runs over the files.
- **Mapping gaps.** Reading a synthetic credentials file maps to Unix Shell
  and nothing more: `internal/attack` has no Unsecured Credentials
  technique. Adding one means checking its ID against ARTEX's corpus first,
  as every other ID was. **Closed in P12:** `internal/attack` now has
  Unsecured Credentials, and HTTP requests that ask for well-known secrets, or
  use a page to reach another host, are mapped (`docs/P12-CLOUD.md`).
- **`verify-detection` runs on fixed loopback ports** (22322, 28380, 26679, 22825,
  movable with `VERIFY_*`). It refuses to start if any of them is in use.
