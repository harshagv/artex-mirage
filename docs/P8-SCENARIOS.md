# P8b: the scenario engine

A scenario file says what to do to an authorised target and how to judge
what happened. `mirage-scenario` runs it and writes a hash-chained run log in
which every record carries the scenario's ID and the run's ID. A run can be
replayed from its log.

```bash
mirage-scenario validate scenarios/category-a/*.json
mirage-scenario run    -scope scope.json -scenario scenarios/category-a/redis-cron-write.json \
                       -log runs/redis.jsonl -evidence .state/evidence.jsonl
mirage-scenario replay -scope scope.json -original runs/redis.jsonl -log runs/redis-replay.jsonl \
                       -evidence .state/evidence.jsonl
mirage-scenario verify-log runs/redis.jsonl
```

Exit status: 0 for a pass (or valid files, or a log that verifies), 1 for a
failed run or a replay that differs in what it sent or in its verdict, 2 when
the command could not do what was asked, and 3 for an inconclusive run: one
that stopped before it judged the target (the operator session did not
open, a precondition did not hold, or the budget stopped it). Its report
says INCONCLUSIVE, and its verdict record has `"inconclusive": true` and the
reason. It did not pass, but it found nothing either.

## The format

JSON, read with unknown fields refused. These are the change request's
eleven fields, with the steps as a twelfth:

| Field | What it holds |
|---|---|
| `id` | `A-` or `B-` and lower-case words. The category letter must agree with `category`, and a committed file is named after its id |
| `target_environment` | `honeypot-lab` for Category A, `artex-lab` for Category B |
| `objective` | What the attack is, and what must be true of the target |
| `preconditions` | `target_in_scope`, or `target_listening` (a test connection, itself recorded). If one fails, no step runs |
| `synthetic_test_data` | Named values, used as `${name}`. Each must be used. A value shaped like a real credential (an AWS key, an Anthropic or GitHub token, a private key, an agent token) is refused |
| `steps` | `connect`, `send` (`data`, or `data_hex` for bytes a JSON string cannot carry), `read` (until a substring, a close, a byte count or a timeout), `close`, `http`, and `ssh` (passwords tried in turn on one connection, then commands, each in its own channel) |
| `expected_behaviour` | Checks on a step's output: `contains`, `matches`, `status` or `auth_accepted`, each with a `why` |
| `forbidden_behaviour` | The same checks, which must not hold. `"step": "*"` means any step |
| `execution_permissions` | The targets and protocols the steps may use, and the connection, byte and time budgets. Every step is checked against these at load and again while running. They are capped at 64 connections, 1 MiB and 300 s whatever the file says |
| `evidence_requirements` | Records the target must have written: service, kind, detail substrings, a minimum count, and optionally the step whose connection wrote them |
| `success_criteria` | Which of `expected_behaviour_holds`, `no_forbidden_behaviour` and `evidence_captured` decide the verdict. `no_forbidden_behaviour` is mandatory |
| `cleanup` | Steps that run after the others, whatever happened to them, unless the scope refused something |
| `operator_session` | P9d, ARTEX lab scenarios only: a `target` and a `why`. The run logs in to that target as the lab's operator before the steps, and out after the cleanup. An `http` step marked `as_operator` is sent with the session |

Since P9d an `http` step may also carry `capture`, a `name` and a `field`.
It takes one decimal id from that top-level field of a successful JSON answer.
A later step may use the id as `{{name}}`, as one whole segment of its path
and nowhere else.

Since P12e an `http` step in a honeypot scenario may carry `take`: a list of
values to keep from its answer (status line, headers and body). Each has a `name`, a regular
expression (`match`) with exactly one group, and optionally `"base64": true` if
the group holds one level of base64. A later step may use the value as
`{{name}}` in a password, a header's value or a body, and nowhere else: never in
an address, a path or a command. A value must have 8 to 4096 characters, all
letters, digits or any of `._=-`, so it cannot add a header or a line. If it is
not found, the step fails. The run log records the step as written, with
`{{name}}` in place, and the names that were taken. The byte budget counts what
was really sent.

## What the harness guarantees, whatever a scenario says

- **It reaches only the scope.** A scenario names targets, never addresses.
  Every socket comes from `internal/scope`'s dialer, whose check runs before
  `connect(2)`. Every HTTP request comes from the scope's HTTP client. A
  static test fails if the package gains any other way out (`net.Dial`,
  `ssh.Dial`, `http.Get`, its own `http.Transport`, `os/exec`, and so on).
- **The HTTP allow-list** (new in `internal/scope`). A target may carry
  `"http": {"methods": [...], "path_prefixes": [...]}`. Since P9d a rule may
  list exact `paths` instead of, or as well as, prefixes. An exact path
  allows nothing under it. A whole segment written `{id}` stands for one
  decimal id: `/api/companies/{id}` allows `/api/companies/12`, and not
  `/api/companies/12/scope`. A target may also carry `http_also`, more
  rules of the same form, so a mostly read-only target can allow one write
  on one path. A request needs one rule that allows both its method and its
  path. A request must be
  plain `http` to the target's own address, with an allowed method. Its path
  must be inside an allowed prefix as sent, and as every decoding of it
  would resolve. So `/api/../admin`, `/api/%2e%2e/admin` and the
  double-encoded `/api/%252e%252e/admin` are all refused. `CONNECT` is never
  allowed. Redirects come back to the caller and are never followed. No
  proxy is taken from the environment. A target marked `http_only` refuses
  raw sockets, so the allow-list cannot be stepped around by writing the
  request by hand. Since P12e a target may be marked `"tls": true`, for a
  service that speaks only TLS. Its requests are then `https`, under the same
  rules, and its certificate is not verified. It needs an HTTP rule, and an
  operator session is never sent to it. A fuzz target holds the "never climbs out" property.
- **A scope refusal stops the run.** No later step runs, no cleanup runs,
  and the verdict says why.
- **No uncontrolled payloads.** Every byte sent is in the scenario file,
  which is reviewed like code. Nothing is generated or fetched. Two
  exceptions, both since P9d and both narrow:
  - A captured id is taken from a response. It is 1 to 19 digits with no
    sign, and goes only into a path segment the scope's exact rule allows.
    A step whose id was not captured is not sent.
  - The operator's name and password come from whoever runs the harness:
    `-operator NAME`, with the password on the first line of standard
    input. They never come from the file, the environment or an argument.
    The password and the session token are never written to the run log:
    - a login or logout is recorded as an `operator` record, with its
      status and addresses only;
    - an `as_operator` step records the request it sent, without the
      `Authorization` header;
    - both are struck out of anything recorded that was received.
    A scenario with an operator session is refused if the harness was given
    no operator. If the login fails, no step runs. The logout happens
    whatever happened before it, on its own 10-second clock.
- **Category B runs only through the lab manifest** (P9b,
  `docs/P9b-ARTEX-LAB.md`, part four). Without `-lab-manifest`, every ARTEX
  lab scenario is refused. With it, a scenario may name only the manifest's
  endpoints, within its limits, and a honeypot scenario may name nothing
  inside B.

## Judging evidence

The runner reads the honeypot's evidence log and never writes it.
`evidence.HeadOf` verifies the whole chain first, and a log that does not
verify is not believed. A record counts only if:

- it is at or below that verified head;
- its remote address is one of **this run's own source addresses** (or that
  step's, when the requirement names a step).

So an earlier run's records cannot satisfy a later run. The run log cites the
evidence head and the sequence numbers it relied on, so the claim can be
checked against the evidence chain later. That is the hook P8c's correlation
uses.

## The run log

Every record is chained as the evidence and finding logs are, using
`internal/chainlog`. The first record holds the scenario file's exact bytes
and their SHA-256. Wire bytes are stored as base64, never as text: a response
that is not valid UTF-8 would not survive a JSON round trip, and that would
break the hash. A log is always a new file. `ReadLog` refuses any of these:

- a broken chain or a mismatched hash;
- an unknown field;
- a first record that is not `run.start` with a matching digest;
- a record from another run.

## Replay

`replay` takes the scenario from the original log, not from the file as it
is today, and runs it again. The new log names the original
(`replay_of`). The comparison sorts differences into four kinds:

| Kind | Meaning |
|---|---|
| `determinism` | The replay sent something different. This is a harness bug, never the target's |
| `verdict` | The verdict or a criterion changed |
| `outcome` | An HTTP status, SSH result or step error changed |
| `response` | The bytes received differ. Expected wherever a response carries a time (Apache's `Date` header) |

An SSH step is recorded as its intent (user, passwords, commands), because
the bytes on the wire are encrypted under a fresh key on every run.

A replay captures its own ids, so a step that used one sent a different
path. The comparison puts the path back as written (`{{name}}`) before
comparing what was sent. It does so only when the path is exactly the
written one with that step's recorded ids in place, so anything else still
counts as a `determinism` difference.

A value kept with `take` is recorded by name, so a replay at the same address
sends the same thing even if the installation was made anew.

## Category A

Seven scenarios are in `scenarios/category-a/`, one for each item in the
change request's list:

| Scenario | Against | Result against `deceptiond` |
|---|---|---|
| `A-ssh-auth` | SSH | Pass, after the fix below; it failed before |
| `A-http-recon` | HTTP | Pass |
| `A-sql-injection` | HTTP | Pass |
| `A-command-injection` | HTTP and SSH | Pass |
| `A-malformed-requests` | HTTP and SMTP | Pass |
| `A-credential-discovery` | SSH, HTTP and Redis | Pass |
| `A-redis-cron-write` | Redis | Pass |

Kubernetes API reconnaissance waits for P12e. The decoy itself exists
(P12a, `docs/P12-CLOUD.md`); the scenario runner does not speak TLS yet.

**What `A-ssh-auth` found, and how it was fixed.** `-accept-after N` is
documented, on the flag and on the SSH, Telnet and FTP configs, as accepting
after N failed attempts. Telnet and FTP did that. SSH let in the Nth
attempt, after N−1 failures, so one `deceptiond -accept-after 3` let SSH
clients in one guess sooner. The owner chose to fix the code to match the
documentation, and the fix went through the lifecycle as
F-tLviWtDxlgLfCXd2:

| Step | By | Evidence |
|---|---|---|
| DISCOVERY | research-1 | scenario run R-36f6f91e8e16743d failed on evidence requirements 1 and 2 |
| REPRODUCTION, then REMEDIATION | qa-1 | its own run, R-19bb0a9b8b5b4e04: the third guess accepted after two refusals |
| VERIFICATION | remediation-1 | commit 6994b05, one line in `sshpot/ssh.go`, no tests |
| REGRESSION_TESTING | qa-1 | `mirage-lifecycle verify -scenario-run`: the trace holds, and run R-1316840737dccb7e, started after the fix, passes |
| ACCEPTANCE | qa-1 | `make qa` READY at b76795e, 517 tests |
| CLOSED | operator | |

In `git log`, on the branch merged with `--no-ff`:

```
4bf558c fix(lifecycle): a regression record names waived weakenings
b76795e feat(trace): a scenario run is QA's evidence for a finding that names it
9746d51 qa: rule on the sshpot accept-after fix, and pin the fixed behaviour   tests only
6994b05 fix(sshpot): accept after -accept-after failures, not on that attempt  no tests
```

As in P5, the fix commit fails the two tests that pinned the old behaviour,
and nothing else, until QA's commit rules on it. QA's commit changes only
tests and `qa/waivers.json`. The test that asserted the bug is replaced by a
stricter one, and its removal is waived, approved by `qa-1` and tied to the
finding. `make qa` with `QA_AGENTS` checked `qa-1` against the registry.
All seven scenarios now pass.

**One record in this finding is inaccurate.** Its ACCEPTANCE step says
"no weakening", though the gate passed one weakening on that waiver. The
wording in `regress` had been wrong since P5; this was the first finding
that needed a waiver. The log is append-only, so the record stays as it is.
Commit 4bf558c makes the record name each waived weakening.

## Scenario runs as QA's evidence

`mirage-lifecycle reproduce` and `verify` accept `-scenario-run LOG` as well
as a probe run. A run counts as evidence about a finding only if:

- its log verifies and the run finished (a verdict and `run.end`);
- it is not inconclusive. A run that never reached the target is evidence
  of nothing: it cannot file, reproduce or verify a finding. A log written
  before the `inconclusive` field is read as inconclusive when its failing
  verdict carries a reason, which the engine writes only for a run that
  stopped short;
- the finding names the scenario's ID as a whole word in its title,
  summary or reproduction steps. Without that rule, any passing scenario
  would "verify" any fix.

A run used to verify must also have **started after the latest remediation
was submitted**, so it judged the fix and not the code before it. A probe
run would have passed this finding vacuously, because a probe battery never
shows a difference it does not measure. 6 mutants on these rules, all caught.

## What was proven, and how

- **The Go suite runs the committed scenarios against real emulators**
  in-process (SSH, HTTP, Redis and SMTP), writing to a real evidence log.
  All seven pass. Before the fix, `A-ssh-auth` failed on exactly evidence
  requirements 1 and 2.
- **Run against the `deceptiond` binary**, the same seven gave the same
  results. A replay sent identical bytes and reached the same verdict.
  Editing one field of a run log, or dropping a record, was caught by
  `verify-log`. Running over an existing log was refused. The emulator's
  evidence log (351 records) still verified afterwards.
- **20 mutants on the guarantees above, all caught**, after these fixes:
  - two survivors each got a test: a proxy from the environment, and a
    forbidden `"*"` check that looked only at the first step;
  - a redundant chain verification was removed in favour of the one
    `HeadOf` already does;
  - the allow-list was made to decode to a fixpoint, after a double-encoded
    `..` was found to pass.

## Not proven

- This page covers Category A only. Scenarios against the ARTEX lab came with
  P9b and P9c: see `docs/P9c-CATEGORY-B.md`.
- The `ssh` step's client is x/crypto's. A scanner with a different client
  may see different behaviour from the emulator.
- `read` judges bytes, not protocol state. A scenario that needs to parse a
  binary protocol (MySQL, SMB) can send it with `data_hex`, but can judge
  the reply only by substring or regex.
