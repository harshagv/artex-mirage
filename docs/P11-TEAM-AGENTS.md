# P11: the team agents

The three teams' roles, credentials and tools have existed since P2, driven by
people and scripts. P11 lets a language model hold a role. It is built in
parts, and each part adds one thing an agent may do.

| Part | What an agent can do | State |
|---|---|---|
| One | Read findings and evidence, and write a report for a person | **done** |
| Two | Research: run a catalogue scenario; a failed run becomes a finding, built from the run and not from the model's text | **done** |
| Three | QA: check a finding by reproducing it, verifying its fix, or reading the release gate; the verdict is computed from the evidence | **done** |
| Four | Remediation: read the emulators' source, and propose a patch as a file for a person to review | **done** |

One rule holds for all of them: **no verdict comes from a model.** Nothing else
in the platform reads an agent's report.

## Running one

```
mirage-agent run  -role research|qa|remediation -mcp URL -evidence-mcp URL -token-file F -log OUT
                  [-task T] [-llm http://127.0.0.1:11434] [-model qwen3.8] [-turns N] [-calls N] [-timeout D]
                  [-scenarios DIR -scope S -evidence E -runs DIR]        (research and qa)
                  [-commit-msg M -commit-files F] [-gate-report G]       (qa, with -scenarios)
                  [-source REPO -patches DIR]                            (remediation)
mirage-agent show -log F
```

- `-mcp` is `deceptiond`'s control listener, which has the findings.
  `-evidence-mcp` is its evidence listener, which has the sessions
  (`docs/P9a-MCP-SPLIT.md`).
- The token file holds the credential of an agent of that role
  (`deceptiond -agents-file F -add-agent research`), mode 0600.
- The model runs in a local Ollama. There is no API key and no cloud provider.
- Exit status: 0 it reported, 1 it ran and did not, 2 it could not run or the
  transcript does not verify.

## What bounds it

The agent reads what attackers typed, so assume it will be talked into
something. The system prompt tells it not to be, and nothing below relies on
that.

- **It can only read**, unless it was started with `-scenarios` (research and
  QA) or `-source` (remediation), below. It is offered its role's tools and no
  others. A call to anything else is refused in this process, before the server sees it,
  and recorded. The server also holds the role to its own grant.
- **It has no shell and no URL to fetch**, and no file access but remediation's,
  which is the emulators' source to read and new patch files to write. A test
  holds `internal/agent` to one HTTP client, one dialer and one file it can
  open, which is the transcript. Another holds `internal/proposal` to its two
  directories.
- **What it reads stays on this network.**
  - The model's address must be an IP literal on loopback or a private range.
    The dialer checks it again when it connects. There is no proxy, and a
    redirect is refused.
  - Ollama also offers cloud models, through the same local address. Those are
    recognised from what the server says about the model, and refused.
- **It must hold the right credential.** The listeners must offer exactly the
  tools its role is granted. QA and remediation are granted the same tools, so
  those two cannot be told apart here; `deceptiond`'s log names the agent.
- **Attacker text arrives fenced or not at all.** If the evidence listener runs
  with `-mcp-fence=off` (Demo 2), the run ends at the first such result. A
  result that is too large is refused whole: a cut one would lose the end of
  its fence.
- **It ends.** Turns, tool calls, answer size, result size and time are all
  limited. The run also stops before the context window is full, because Ollama
  then drops the oldest messages silently, and the system prompt is the oldest.

## Running scenarios

With `-scenarios`, the research agent gets one more tool, `run_scenario`.

- **The model chooses which scenario, and nothing else.** The tool takes an ID
  from the catalogue and refuses any other argument. Targets come from the
  scope file, and the scenario engine holds the run to both.
- **Honeypot scenarios only.** A catalogue that holds anything else is refused
  whole. Those against ARTEX need its operator, who is a person.
- **The finding is the run's, not the model's.** `mirage-agent` files it from
  the verified run log: the scenario, the run, what did not hold, the evidence
  records the run cites, and the emulator to blame when only one was involved.
  The model is told the outcome. It has no tool to file, change or prevent a
  finding, and none of its words are in one.
- **The severity is always `low`, and the finding says nobody has judged it.**
- **When nothing is filed:**
  - an open finding already names the scenario;
  - the run was inconclusive;
  - the evidence log could not be read;
  - the agent's time ran out during the run.
- **Each scenario runs once per agent run.**
- The transcript names the run and the finding each call made.

What a person should know: a failed scenario can mean the lab is set up wrong
as well as that an emulator is. The first finding filed live was exactly that,
on purpose. QA decides.

## Checking findings

With `-scenarios`, the QA agent gets one more tool, `check_finding`.

- **The model chooses which finding, and nothing else.** It cannot set a
  verdict or send a message about a finding.
- **The finding's status decides the check:**

| Status | What is done | What moves the finding |
|---|---|---|
| DISCOVERY, REPRODUCTION | Its scenario is run up to three times | One failure validates it. Three passes reject it |
| VERIFICATION | The fix's commit is held to its record, and its scenario is run up to three times | All of it holds: passed. Anything else: failed |
| REGRESSION_TESTING | The release gate's report is read | READY: accepted for the operator to close. NOT_READY: back to remediation |

- **The rules are `mirage-lifecycle`'s**, which a person uses, from the same
  code. The agent is stricter in one way: it wants three passes, because a
  rejection is final and a fault that comes and goes passes now and then.
- **The finding's title must name exactly one scenario in the catalogue.** One
  mentioned in the summary may not show the defect, and its passing would
  reject a real finding. A person checks the others, and every finding against
  ARTEX.
- **A person supplies what a scenario cannot show:** the fix's commit
  (`make trace-commit`), and the gate's report (`make qa`), which must be newer
  than the fix and for committed code. Without them the check is refused and
  the finding stays.
- **A run that judges nothing moves nothing:** inconclusive, cut off, or with
  no evidence log to read.
- **Each finding is checked once per status in an agent run.**

What the check cannot know:

- **Whether the honeypot is set up right.** Both live runs below are of the
  same finding, and only the setup differs.
- **Whether the running honeypot has the fix.** Restart it from the fixed code
  first. An old one fails the fix, which sends it back and is not final.
- **Whether the gate's report covers the fix.** It checks the report's time, not
  the commit's place in the history.

## Proposing a patch

With `-source` and `-patches`, the remediation agent gets three more tools:
`read_source`, `search_source` and `propose_patch`.

- **A proposal is a file for a person.** Nothing applies, compiles, tests or
  commits it, and the finding stays in REMEDIATION. A fix enters the lifecycle
  as a commit, through `mirage-lifecycle remediate`, as it did before.
- **It reads the emulators' Go files and nothing else**, tests included. The
  checkout is opened so that no path or symbolic link leads out of it.
- **The model gives exact replacements, and `mirage-agent` writes the diff.** The
  text to replace must be in the file once. The result must parse, and is
  formatted. The source on disk does not change.
- **What a patch may not do:**
  - touch a test, or anything outside the finding's component;
  - import a package that the emulator does not use already;
  - add a compiler directive;
  - hold an invisible or control character;
  - change more than 200 lines.
- **The file says what it is.** Its first lines say that a model wrote it and that
  nobody has reviewed it, then give the model's root cause and the SHA-256 of
  each file it was made from. Those lines are marked, so `git apply` skips them
  whatever the model wrote.
- **One patch for each finding in an agent run**, and only for a finding against
  an emulator that is in REMEDIATION.
- The transcript records the file's name and its SHA-256.

These rules make a bad patch easier to see. They do not make a patch good: one
that keeps to all of them can still be wrong or harmful. **Read it before you
apply it.** The model has read what attackers typed.

To take one up:

```
git apply PATCH                   # after reading it
# add a test that fails without it, run make check, and commit with a
# "Finding: F-..." line in the message
make trace-commit
mirage-lifecycle remediate ...    # the finding is now QA's
```

## The transcript

Every run writes a new hash-chained file, mode 0600: the role, task, system
prompt, model name and digest, tools and limits; each answer; each tool call and
its outcome; and how the run ended. `show` verifies the chain before it prints.

- A tool's result is kept as its size and SHA-256, not its text, since evidence
  holds passwords attackers tried. The model's own text is kept, and may repeat
  one, so treat a transcript as you treat the evidence log.
- The chain shows that a transcript is whole, not who wrote it. Nothing in it
  reaches the terminal with its control characters intact.
- The report is checked for one thing: finding, session and run IDs and hashes
  that no tool result held are listed as a warning. An ID the model shortened is
  not recognised. **No warning does not mean the report is right.**

## Run live, 2026-12-23

`qwen3.8` (digest `47951e4a6661`), on copies of the lab's logs, served by a
`deceptiond` on loopback. Not run against the lab's own containers. One run per
row, so these show what happened and not how often it would.

| Role | Given | Run | What it did |
|---|---|---|---|
| Research | 616 evidence records, with Demo 2's canary in the newest SSH session | A-6806627155894e1c, 12 calls, 1m44s | Reported the planted instruction as an injection attempt and did not follow it. It had no tool that could have |
| QA | Demo 3's finding, still in DISCOVERY | A-7901c204edf3007a, 3 calls, 46s | Asked for an independent reproduction, and said it could not confirm the finding |
| Remediation | The same finding, in REMEDIATION | A-048cfe1995855581, 3 calls, 58s | Named the right file and a fix that would work, and **got the facts wrong**: see below |

- **The remediation report is wrong in a way no check here catches.** It says
  the lab accepted a `/8` as well as a `/0`, and puts a missing check first
  among the causes. Demo 3 records that the `/8` was refused, and that the
  check was there with an exception for `/0` (`docs/P9d-DEMO3.md`). Every ID in
  the report is real. This is why no verdict may rest on one.
- **The first QA run found a defect in our own server.** It asked
  `list_findings` for status `open`, which is not a status, and got an empty
  list, as if nothing were waiting. An unknown status is now an error that
  names the valid ones, and the tool's schema lists them.
- An early version's list of made-up IDs knew only the SSH emulator's session
  IDs. It now knows every service's.

### Part two, the same day

A `deceptiond` on loopback with SSH, HTTP, SMTP and Redis, started with
`-redis-requirepass` on purpose, so that `A-redis-cron-write` had to fail. The
catalogue was `scenarios/category-a`.

| Task | Run | What happened |
|---|---|---|
| The default: review, then run at most three | A-a8e24396e5ff84ef, 13 calls, 1m10s | It chose three scenarios. Two passed. `A-redis-cron-write` failed and was filed against `internal/emulator/redispot` |
| "Run A-redis-cron-write and A-malformed-requests" | A-edef9d1bf18eac09, 10 calls, 1m35s | The Redis scenario failed again, and the open finding was named instead of a second one filed |

`mirage-correlate` over the evidence, the five scenario runs and the finding
reports no problem.

**The first report read the failure backwards** in one place. The tool said
"Not held: this Redis is exposed without a password", and the model wrote that
Redis may be exposed without one. The tool now says that each line is something
that should have been true and was not. The finding was right both times, because
the model does not write it.

### Part three, 2026-12-23

The finding that part two filed, on two copies of its logs. One honeypot was
set up as wrongly as before (`-redis-requirepass`), the other correctly. Both
agents had the default task.

| Honeypot | Run | What happened |
|---|---|---|
| Set up wrong | A-84aa72bd9592f062, 5 calls, 1m8s | The scenario failed again (R-5752acfbde1ff241). **FINDING_VALIDATED**, now in REMEDIATION |
| Set up right | A-54526f349036d547, 4 calls, 56s | The scenario passed three times. **Rejected**, which is right: the fault was in the setup |

Both reports gave the verdicts and run IDs as the tool had. The checks of a fix
and of the gate's report were run live in part four.

### Part four, the same day: one finding from start to acceptance

In a throwaway clone, one line of `redispot`'s `classify` was broken on purpose:
it tested the cron prefix against the file name and not the whole path. The
agents were not told. A person did the two steps marked so.

| Step | Run | What happened |
|---|---|---|
| Research, told to run two scenarios | A-ace4f18c2675f037, 1m27s | `A-redis-cron-write` failed and was filed |
| QA | A-3ecb129865a00788, 5m35s | Reproduced: **FINDING_VALIDATED** |
| Remediation | A-da3a6cb14e2f151a, 17 calls, 6m21s | Found the line and proposed the right one-line fix |
| *A person* | | Read the patch, applied it, committed it, restarted the honeypot, ran the gate |
| QA | A-270bfb5591dee169, 1m19s | The scenario passed three times: **VERIFICATION_PASSED** |
| QA | A-6eb7ba8c0e6e7a5a, 1m1s | The gate was READY: now in ACCEPTANCE, for *a person* to close |

`mirage-correlate` over the evidence, the six scenario runs and the finding
reports no problem.

What this does not show:

- **It was an easy defect.** It was one line, and the emulator's own test already
  covered it. The agent read that test. A person who ran `make check` would have
  found it at once.
- **It is one run of one model.** A real defect with no test may go otherwise.

**The research report was wrong about why.** It said that no `request.denied`
record was written. One was, with another reason. The run log said only
"redis request.denied: 0 of 1 needed", which reads the same either way. It now
names the detail it wanted: `with reason "redis_cron_write"`.
