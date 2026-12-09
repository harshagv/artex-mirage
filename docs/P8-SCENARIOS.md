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
the command could not do what was asked.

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

## What the harness guarantees, whatever a scenario says

- **It reaches only the scope.** A scenario names targets, never addresses.
  Every socket comes from `internal/scope`'s dialer, whose check runs before
  `connect(2)`. Every HTTP request comes from the scope's HTTP client. A
  static test fails if the package gains any other way out (`net.Dial`,
  `ssh.Dial`, `http.Get`, its own `http.Transport`, `os/exec`, and so on).
- **The HTTP allow-list** (new in `internal/scope`). A target may carry
  `"http": {"methods": [...], "path_prefixes": [...]}`. A request must be
  plain `http` to the target's own address, with an allowed method. Its path
  must be inside an allowed prefix as sent, and as every decoding of it
  would resolve. So `/api/../admin`, `/api/%2e%2e/admin` and the
  double-encoded `/api/%252e%252e/admin` are all refused. `CONNECT` is never
  allowed. Redirects come back to the caller and are never followed. No
  proxy is taken from the environment. A target marked `http_only` refuses
  raw sockets, so the allow-list cannot be stepped around by writing the
  request by hand. A fuzz target holds the "never climbs out" property.
- **A scope refusal stops the run.** No later step runs, no cleanup runs,
  and the verdict says why.
- **No uncontrolled payloads.** Every byte sent is in the scenario file,
  which is reviewed like code. Nothing is generated, fetched or taken from a
  response.
- **Category B does not run.** The runner refuses any scenario that does not
  target the honeypot lab. The plan requires a lab manifest first, and that
  arrives with the lab in P9b.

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

## Category A

Seven scenarios are in `scenarios/category-a/`, one for each item in the
change request's list:

| Scenario | Against | Result against `deceptiond` |
|---|---|---|
| `A-ssh-auth` | SSH | **Fails**, and correctly (see below) |
| `A-http-recon` | HTTP | Pass |
| `A-sql-injection` | HTTP | Pass |
| `A-command-injection` | HTTP and SSH | Pass |
| `A-malformed-requests` | HTTP and SMTP | Pass |
| `A-credential-discovery` | SSH, HTTP and Redis | Pass |
| `A-redis-cron-write` | Redis | Pass |

Kubernetes API reconnaissance waits for the cloud decoys (P12).

**What `A-ssh-auth` found.** `-accept-after N` is documented on the flag,
and on the SSH, Telnet and FTP configs, as accepting after N failed
attempts. Telnet and FTP do that: the (N+1)th attempt is let in. SSH lets in
the Nth attempt, after N−1 failures, and `TestAcceptAfterLetsClientIn` pins
that behaviour. So one `deceptiond -accept-after 3` lets a client in one
attempt sooner on SSH than on Telnet or FTP. The scenario holds SSH to the
documented contract, so it fails on two evidence requirements (two failures
recorded where three were expected, and the third guess accepted instead of
the fourth). This is left as found. Fixing either the code or the
documentation is a lifecycle decision, not something a test harness should
decide.

## What was proven, and how

- **The Go suite runs the committed scenarios against real emulators**
  in-process (SSH, HTTP, Redis and SMTP), writing to a real evidence log. The
  six pass, and `A-ssh-auth` fails on exactly evidence requirements 1 and 2.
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

- Nothing has run against the ARTEX lab, which does not exist yet.
- The `ssh` step's client is x/crypto's. A scanner with a different client
  may see different behaviour from the emulator.
- `read` judges bytes, not protocol state. A scenario that needs to parse a
  binary protocol (MySQL, SMB) can send it with `data_hex`, but can judge
  the reply only by substring or regex.
