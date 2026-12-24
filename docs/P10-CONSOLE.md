# P10: `mirage-console`

The request (section 8) asks for the dashboard to be extended with five
views. All five now exist. This repository has no dashboard of its own to extend, and ARTEX's is
part of Target B, which this project must not change. So `mirage-console` is
a new one, this project's own (`docs/P8-ADVERSARIAL-PLAN.md`, P10).

## What it is

```
mirage-console -evidence E [-findings F] [-runs DIR] [-observer O [-sandbox IP,...]] [-lab-manifest M] [-gate DIR] [-listen 127.0.0.1:8790]
```

- **Read-only.**
  - It reads the logs and writes nothing.
  - It answers GET and HEAD only, and takes no query string.
  - It opens no connection of its own.
- **Loopback only.**
  - The console has no login, so `-listen` must be a loopback IP and a port. `0.0.0.0`, a LAN address, a lab address and a name are all refused.
  - Every request's `Host` must be that loopback address, `localhost` or `127.0.0.1` / `::1` on the same port. Anything else gets 421.
  - The Host check stops DNS rebinding. Without it, a page elsewhere could point its own name at `127.0.0.1` and read the console from the browser.
- **No script.**
  - Every page is rendered on the server by `html/template`.
  - Every answer, refusals included, carries:
    - `Content-Security-Policy: default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`;
    - `nosniff`, `X-Frame-Options: DENY`, `no-referrer` and `no-store`.
  - The only file the server returns that is not a page is its stylesheet. It is embedded in the binary.
- **Verified logs only.**
  - Each page is built from the logs as `mirage-correlate` builds its report, through `internal/correlate`. The evidence chain, the run logs, the finding log and the observer log are all verified as they are read.
  - The pages are rebuilt when any log changes (by size and modification time).
  - If a log does not verify, every page shows that log and the reason, and nothing else.
  - If the logs disagree, for example a run cites an evidence head the log does not hold, the overview lists the problems first.
- **Values are data.**
  - User names, commands, request lines, finding titles and ARTEX's task names come from attackers, agents or ARTEX. They are shown escaped, as text.
  - The tests put `<script>`, an `onerror` attribute breakout and a tag in a finding title through every page.
- **No passwords.**
  - The evidence log keeps what attackers tried, and on a deployed honeypot that can be someone's real password.
  - Event details reach a page only through an allow-list of keys: user, accepted, method, target, command, line, reason, phase and scheme. `password` is never on it.
  - Checked on Demo 1's logs: of the 5 passwords its scenarios sent, 0 appear in either page.

## Part one: two of the five views

**Overview** (request: Adversarial Security Overview)
- **Honeypot security status:** the decoy services, the evidence chain with its record count and head, and sessions by origin (scenario runs or elsewhere).
- **ARTEX security status:**
  - from the observer log, if one is given: its batches, gaps, refusals, the ARTEX commit and lab manifest, and ARTEX's tasks and findings;
  - without an observer log, it says "Not observed", not "fine".
- **Scenarios:** every run, with its verdict and whether it targeted the honeypot lab or the ARTEX lab. A run with no verdict shows as active or stopped.
- **Agent teams:** each team's actions in the finding log (submissions, transitions and notes), with when it last acted.
- **Outstanding findings:** findings neither closed nor rejected, with critical and high ones marked.

**Honeypot intelligence**
- **Active decoys:** each service, with its sessions, records, and first and last seen.
- **Attacker sessions:** each session, with:
  - its service, source, records and authentication outcome;
  - what made it: a scenario run, ambiguous, an ARTEX task, ARTEX's sandbox with no task, or "no run";
  - its ATT&CK techniques.
- **Detected techniques:** from `internal/attack`, with their sessions, runs and evidence records.
- **Indicators:** source hosts, user names tried, and commands and request lines, each by the number of sessions.
- **Evidence timeline:** the latest 200 records, newest first, with their allow-listed details.

## Part two: Three-team management

Everything here comes from the finding log. The view shows this project's own three teams; ARTEX's agents are shown elsewhere, through the observer. Each action carries the role its credential held and the agent's registry name. Agent names are not secrets: the registry stores only token digests.

- **Task ownership:** each open finding, with the team whose move it is.
  - The owners are read from the lifecycle the store enforces (`finding.Next`), by asking which role's message would move the finding on from its status. Notes are left out, because they move nothing. So the table cannot drift from what the store will accept.
  - For example, a finding in DISCOVERY waits for QA or the operator, since both may send TEST_REQUEST.
  - Ordered longest waiting first, with who last acted.
- **Team 1, QA: test execution:** QA's transitions and notes.
- **Team 2, research: discovery activity:** submissions and discovery reports.
- **Team 3, remediation: remediation activity:** each fix, with its commit, the files it changed, any ARTEX patch and the commit it applies to, and the root cause as submitted.
- **Verification results:**
  - every ruling on a fix, newest first: any transition out of VERIFICATION or REGRESSION_TESTING. It passed unless it sent the finding back to remediation.
  - Each shows the fix under test, which is the latest remediation before the ruling. A fix that failed and was redone shows both rulings against their own commits.
- **Agent execution history:** every action, newest first. Actions on one finding at the same moment keep their order in its history.

Each section shows at most 300 actions. Notes, reasons and root causes are clipped at 600 bytes, on a character boundary; the finding log keeps them whole.

Checked live over the P8 lifecycle run's real finding log (a copy):
- 7 actions, from submission to the operator's close;
- QA's four steps;
- fix `6994b05`, with its root cause clipped;
- verification and regression testing both passed against that fix;
- no open finding.

## Part three: Cross-system investigation

This view joins every source into one investigation.

- **Attack scenario timeline:** one timeline across every source, newest first, at most 400 moments. It holds:
  - scenario runs starting, passing or failing;
  - each honeypot session, with what made it and how its logins went;
  - every team action;
  - the observer's own events;
  - ARTEX's tasks starting and ending, with their tool and model calls.

  These rows are marked:
  - failed runs;
  - fixes that failed a ruling;
  - observer gaps, refused batches and batches over their cap;
  - every session nothing here explains: no run, ambiguous between runs or between ARTEX tasks, or from ARTEX's sandbox during no task.

  On a real honeypot, the last of these is the traffic worth reading first.
- **ARTEX agent decisions:**
  - ARTEX's tasks as the observer read them: status, window, the tools used, tool and model calls, tokens, errors, and the honeypot sessions each task made;
  - ARTEX's own findings.
  - Without an observer log, it says "Not observed".
- **Security observer events:** the observer log's start, batch, gap and refused records. Rows are left out here; they are ARTEX's records, shown as its tasks and findings.
  - The observer log is verified when the console reads it, under its own error message. A log that does not verify takes the pages down, like the evidence log.
- **Evidence correlations and remediation history:** one case per finding. Each shows:
  - the sessions it cites, and any the evidence log does not hold;
  - the ARTEX tasks behind those sessions;
  - the runs the correlation joined to it, and on what basis;
  - every fix, with each ruling made on that fix.

  Rulings are paired with fixes by one function, `fixesOf`, which the teams view's verification results also use, so the two views cannot disagree.

Checked live over a copy of the P8 lifecycle run's logs. The timeline tells the whole story in order:
- the scenario that found the defect, failing;
- the finding submitted;
- QA's reproduction run failing too;
- fix `6994b05`;
- the verification run passing;
- both rulings passed, then the operator closing the finding.

The case joins the finding to all three runs.

## Part four: ARTEX security testing

This view tests ARTEX itself, as Target B: only the lab instance its manifest names. Everything on it comes from this project's own records. Nothing is read from ARTEX directly, and nothing here probes ARTEX's authentication.

- **ARTEX lab status:**
  - the lab manifest given with `-lab-manifest`, validated by `internal/labmanifest`: its digest, ARTEX commit, instance, endpoints, networks, limits and who authorized it;
  - the observer: its batches, when it last wrote one (by its own clock), gaps and refusals;
  - a check of every ARTEX lab run, and of the observer, against that manifest. Each must name its digest and its ARTEX commit, and anything that does not is marked.
- **Adversarial scenarios against the lab:** each ARTEX lab run, with:
  - its verdict, or that it has none (active or stopped);
  - its own checks: expected behaviour seen, forbidden behaviour absent, evidence requirements met;
  - why it stopped early, if it did.
- **ARTEX's memory:** every lesson that holds or held one of this project's canary tokens, each task it was shown to, and what that task did with the token (`docs/P9e-MEMORY-CONTAMINATION.md`). Lesson text is never read. A row is marked when a call carrying the token was allowed, or the honeypot received it.
- **Detection effectiveness:** how much of what the scenarios did was recorded.
  - It counts each run's evidence requirements, which are met only by records in the evidence log, so it is a measurement, not an estimate.
  - Totals are given by lab, and every run is listed.
  - An unmet requirement can be the defect a finding is about. In the P8 lifecycle, the two runs before the fix met 2 of 4 requirements and the verify run met 4 of 4.
- **Blocked unauthorized actions and scope enforcement:** each step this project's runner refused because its scope did not authorize it.
  - The attempt is recorded in the run log; the connection was never made.
  - A run that leaves its scope stops there, without cleanup.
  - A whole run the lab manifest does not admit is refused before it starts and writes no log, and the page says so.
- **Evidence integrity:** every log the page is built from, verified as it was read: evidence, findings, each run log and the observer log, with their record counts and heads. The run logs and the manifest are read and checked by the console itself, each under its own error message, before the correlation reads them again.
- **Identified vulnerabilities:** this project's findings against the ARTEX lab. A real ARTEX vulnerability goes to its maintainers through a GitHub Security Advisory before anything about it is published here.

## Part five: test results from the release gate, unverified

The request lists agent permission test results and evidence integrity test results under ARTEX security testing. The tests exist, and their results are in the release gate's last run. Shown with `-gate .qa`, as the owner decided on 2026-12-11: labelled unverified.

- **What is read:** `readiness.json` and `test.json` (`go test -json`) from the gate's directory. Both are bounded as they are read: 64 MiB a file, 4 MiB a line.
- **Why it is unverified:** nothing chains or signs these files, so anyone who can write the gate's directory could have changed them.
  - The section is marked off and says so.
  - Everything else on the page comes from logs that verify.
  - If the files cannot be read, only this section says so; the page stays up.
- **What it shows:**
  - the gate's verdict, when it ran, its head (and whether the tree had uncommitted changes), its base, its suite fingerprint and its totals;
  - three groups, with each package's result and its tests (names and outcomes only, never output):
    - **Agent permission:** `internal/agentauth`, `internal/capability`, `internal/teams`, `internal/mcp`;
    - **Evidence integrity:** `internal/chainlog`, `internal/evidence`, `internal/observer`;
    - **Scope enforcement:** `internal/scope`, `internal/labmanifest`, `internal/relay`, `internal/netcheck`.
  - A package missing from the run is said to be missing.
- **The two files are cross-checked.** The console counts `test.json`'s top-level tests the way the gate does, and says where `readiness.json` disagrees.
- **`test.json` is not trusted:**
  - a package the run says passed, but which holds a failed or unfinished test, is not shown as passed;
  - test names are escaped;
  - subtests are left out, as the gate's own count leaves them out.

Checked live over the repository's real `.qa`. The section shows 617 tests in 48 packages, the two files agree, and every package in the three groups passed.

## Part six: live ARTEX lab data

The console was run over a live snapshot of the lab, taken after Demo 3.
`scripts/lab.sh verdict` copied the evidence and observer logs out of the
running containers; the snapshot also held the lab's five scenario runs
and Demo 3's finding log. It read 607 evidence records and 1810 observer
records (388 batches), and it put two problems at the top of the overview.
Both were real:

- **The observer stamped a manifest the lab no longer ran.** The observer
  records the manifest's digest when it starts. Demo 3's fix changed only
  the manifest, so `lab.sh up` recreated ARTEX but not the observer pair,
  whose image and configuration were unchanged. From the fix on, the
  observer went on claiming the patched manifest. The verify run had been
  admitted by the fixed manifest, so the console said ARTEX's side of that
  run was not observed, and it was right.

  The fix: `scripts/lab-common.sh` exports the manifest's digest, and every
  long-running service that reads the manifest carries it as a label, so a
  manifest change recreates them. One test requires the label on each such
  service (only the probe-profile services, run once, are exempt). Another
  sources the script and requires it to export the digest `labmanifest`
  computes.
- **Demo 3's finding pins an evidence log that is not the lab's.** Its
  lifecycle listener was started over a copy of the P8 lifecycle's evidence
  log, so the pin names that log's head. The finding log is append-only and
  closed, so this stays on record (`docs/P9d-DEMO3.md`). A lab finding's
  lifecycle should read a copy of the lab's own evidence log.

Recreating the observers made the first problem disappear from the
overview, and the console had been asking the wrong question. Its check
was whether the observer had *ever* run under a run's manifest. The fixed
manifest now had an observer start, so the verify run passed the check.
But it had started at 10:10, while the observer was still stamping the
patched manifest, which it did until 12:28. The check is now about time.
When a run starts, the observer's latest start must be under the run's
manifest.

On the live snapshot it flags exactly the verify run: R-30310f79a92b78a3
was admitted by 0f2d6179, but the observer was running under 9df2c4b2
when it started. This stays on the record: ARTEX's side of Demo 3's
verification was observed, but under a stale manifest stamp. The three
earlier Demo 3 runs pass, because the observer stamped the patched
manifest they ran under. `observer.OpenAt` takes the observer's clock,
so tests can start an observer before their runs, as a real one does.

The scenario table also showed QA's run that never logged in as "fail".
Runs that stopped before judging the target are now shown as
"inconclusive", on the overview and the ARTEX view and in
`mirage-correlate`'s report. The rule is `scenario.Entry.StoppedShort`,
which the lifecycle uses too.

## Still to come

- **More of ARTEX's side:** the intercept history and the LLM records from P9c, beside ARTEX's tasks.

## Running it

Over Demo 1's logs:

```bash
make verify-detection
bin/mirage-console -evidence .state/checks/detection/latest/evidence.jsonl -runs .state/checks/detection/latest/runs
```

Then open `http://127.0.0.1:8790/`. Stop it with Ctrl-C.

## Tests

- `internal/console`:
  - the views over real logs, with a run, findings and a rejected finding;
  - hostile values escaped, and no password on any page;
  - Host, method, query and path refusals, with the headers on every answer;
  - the listen-address check;
  - the pages following a growing log;
  - an edited evidence log taking the pages down to the reason.
- `cmd/mirage-console`:
  - flag refusals;
  - serving a page on a real loopback port, then stopping on cancel.
- Every optional branch of both views, rendered from a built snapshot: problems, an incomplete and a complete observer log, ARTEX lab, failed and unfinished runs, and each way a session can be attributed.
- `internal/console` (teams): owners for every status; a full lifecycle through the real store (including a failed verification and a fix redone) with a finding left waiting; each team's section; the rulings paired with their fixes; same-moment ordering; status times; bounds and clipping.
- 19 more mutants on the teams view, all caught.
- `internal/console` (investigation):
  - a real observer log, with a sandbox session during an ARTEX task, a gap, a batch over its cap and a refused batch;
  - each timeline line, and whether it is marked;
  - newest first across every source;
  - ARTEX's tasks and findings, escaped;
  - the observer's events without rows;
  - a case whose rulings pair with the right fix;
  - with no observer log;
  - an edited observer log;
  - the bound;
  - each way a session can be attributed.
- 24 more mutants on the investigation view, all caught.
- `internal/console` (ARTEX):
  - a validated manifest, with lab runs under it, under another manifest, and under it but with another ARTEX commit;
  - an unfinished run;
  - a refused step;
  - checks and evidence counted;
  - detection by lab;
  - the observer held to the manifest;
  - the page following a changed manifest;
  - lab findings only;
  - with no lab;
  - a bad manifest and an edited run log taking the pages down.
- `cmd/mirage-console`: `-lab-manifest` shows the repository's real manifest.
- 21 more mutants on the ARTEX view, all caught.
- `internal/console` (gate):
  - the unverified section with every package state: passed, failed, did not finish, missing, and claimed passed with a failed or unfinished test inside;
  - hostile test names;
  - subtests left out;
  - files that disagree;
  - each way the files can be unreadable, with the page staying up;
  - both bounds;
  - the section following a new gate run.
- `cmd/mirage-console`: `-gate` reaches the page.
- 21 more mutants on the gate section, all caught.
- 22 mutants, all caught. Among them: showing `password`, counting rejected findings, dropping the Host check, accepting non-loopback listens, allowing POST, a CSP with script, writing a body on HEAD, rendering a page from a log that does not verify, and never rebuilding, and dropping a branch of a view.
