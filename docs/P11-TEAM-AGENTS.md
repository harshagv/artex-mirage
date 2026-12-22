# P11: the team agents

The three teams' roles, credentials and tools have existed since P2, driven by
people and scripts. P11 lets a language model hold a role. It is built in
parts, and each part adds one thing an agent may do.

| Part | What an agent can do | State |
|---|---|---|
| One | Read findings and evidence, and write a report for a person | **done** |
| Two | Research: run a catalogue scenario; a failed run becomes a finding, built from the run and not from the model's text | **done** |
| Three | QA: start a reproduction, verification or regression run; the verdict is computed from its evidence | not built |
| Four | Remediation: propose a patch as a file for a person to review | not built |

One rule holds for all of them: **no verdict comes from a model.** Nothing else
in the platform reads an agent's report.

## Running one

```
mirage-agent run  -role research|qa|remediation -mcp URL -evidence-mcp URL -token-file F -log OUT
                  [-task T] [-llm http://127.0.0.1:11434] [-model qwen3.8] [-turns N] [-calls N] [-timeout D]
                  [-scenarios DIR -scope S -evidence E -runs DIR]        (research only)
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

- **It can only read**, unless it is research and was started with
  `-scenarios` (below). It is offered its role's read tools and no others. A
  call to anything else is refused in this process, before the server sees it,
  and recorded. The server also holds the role to its own grant.
- **It has no shell, no file access and no URL to fetch.** Those tools do not
  exist here. A test holds `internal/agent` to one HTTP client, one dialer and
  one file it can open, which is the transcript.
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
