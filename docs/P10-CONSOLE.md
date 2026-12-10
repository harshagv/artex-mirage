# P10: `mirage-console`

The request (section 8) asks for the dashboard to be extended with five
views. This repository has no dashboard of its own to extend, and ARTEX's is
part of Target B, which this project must not change. So `mirage-console` is
a new one, this project's own (`docs/P8-ADVERSARIAL-PLAN.md`, P10).

## What it is

```
mirage-console -evidence E [-findings F] [-runs DIR] [-observer O [-sandbox IP,...]] [-listen 127.0.0.1:8790]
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

## Still to come

These need records the lab does not produce yet:
- **ARTEX security testing:** Category B scenario results, scope enforcement and agent permission tests. This needs the rest of P9c.
- **Cross-system investigation:** ARTEX's agent decisions beside the honeypot's observations. This needs the intercept history and LLM records from P9c.

The plan also names the PostgreSQL replica as a source. The logs are the record and the replica is a copy of them, so part one reads the logs, which verify. A view that needs a query the logs cannot answer cheaply will read the replica when one does.

## Running it

Over Demo 1's logs:

```bash
make build demo1 DEMO1_DIR=/tmp/mirage-demo1
bin/mirage-console -evidence /tmp/mirage-demo1/evidence.jsonl -runs /tmp/mirage-demo1/runs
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
- 22 mutants, all caught. Among them: showing `password`, counting rejected findings, dropping the Host check, accepting non-loopback listens, allowing POST, a CSP with script, writing a body on HEAD, rendering a page from a log that does not verify, and never rebuilding, and dropping a branch of a view.
