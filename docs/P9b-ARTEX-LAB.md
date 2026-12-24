# P9b: the ARTEX lab

Environment B runs ARTEX itself, built from the owner's checkout. It
replaces P9a's stand-in. The owner settled the design on 2026-12-10
(`docs/P8-ADVERSARIAL-PLAN.md`, section 6):

- **ARTEX is pinned at `5967e8f`** (2026-12-09).
- **Its sandbox stays on,** as shipped (`ARTEX_SANDBOX=required`).
  - ARTEX's runner creates a container per task through a Docker socket.
    Here that socket belongs to a Docker engine running as a container
    inside B, whose only network is the A-B interface (part three).
  - The Mac's Docker socket is never mounted. Mounting it would let ARTEX
    create containers and internet-connected networks outside the lab.
  - The nested engine runs privileged: the one accepted exception to the
    lab's hardening.
- **The model is an Ollama,** reached only through `llm-relay`, in one of two
  modes (`LAB_LLM_MODE`, set by OS; `LAB_LLM_MODEL` overrides the model):
  - **`host` (macOS default):** the relay dials the host's Ollama through
    `host-gateway`, serving `qwen3.8`. The host's model is MLX-quantised and
    runs on the Mac's GPU, which a Linux container cannot provide, so on
    macOS the model stays on the host. `scripts/lab.sh up` starts the host's
    `ollama serve` if it is not already running, and checks the model is
    present.
  - **`container` (Linux default):** the lab runs its own Ollama container on
    `net-llm` (the `llm-container` compose profile) and pulls a GGUF model
    (`llama3.2:3b` by default) into the `ollama-models` volume, so a clone on
    Linux needs no host Ollama. Under Docker Desktop on macOS it would run
    CPU-only (no GPU passthrough), so the Docker VM needs enough RAM.

  Either way the model needs no key and costs nothing per run, and ARTEX
  reaches it only through `llm-relay`.
- **Two forwarders,** each this project's own code and each dialling one
  fixed address. Demo 5 is extended to prove that B still reaches nothing
  else.

## Part one: `mirage-relay`

```bash
mirage-relay -listen ADDR -to IP:PORT|host-gateway:PORT [-allow CIDR,...] [-max-conns N] [-idle D]
```

**The target is fixed at start.** It must be a private or loopback IP
literal, or the Docker host gateway as `/etc/hosts` gives it. It is never
resolved over DNS, and a public address is refused before anything
listens. The relay doesn't parse what it carries (no CONNECT, Host header
or SNI), so nothing a client sends can change where it connects.

**Its other limits:**

- `-allow` restricts clients to the listed networks;
- a cap on concurrent connections, with any excess connection closed and
  logged;
- an idle timeout;
- shutdown closes every connection.

**Each connection is logged** with its peer and byte counts, never its
contents. For the UI, those contents include the operator's session.

**Checked:**

- tests, run with the race detector, at 93% coverage:
  - a CONNECT request, an absolute-URI request and a TLS hello naming other
    hosts all still go to the one target;
  - a cookie that passes through never reaches the log;
  - refusal of a public, documentation, metadata, CGNAT or named target;
  - the allow-list, the cap, the idle timeout and shutdown.
- five mutants, against the public-target refusal, the allow-list, the
  cap, the idle timeout and shutdown. All were caught.

## Part two: the pinned build

`scripts/build-artex-lab.sh` builds ARTEX's four images from its own
Dockerfiles and nothing else:

```bash
ARTEX_DIR=~/Documents/artex-lab/ARTEX scripts/build-artex-lab.sh
```

- It refuses a checkout that is not exactly the pinned commit
  (`5967e8f081cbcbf94bda2bba83df7dab3eea044c`, 2026-12-09), and one with
  any local change, so the images are the pinned source and nothing else.
- It runs no ARTEX script on the host: not `install.sh`, not `start.sh`.
  Every build step runs inside Docker's builder.
- Images are tagged `artex-lab/<name>:5967e8f` and labelled with the full
  commit and `artex-mirage.lab=B`. ARTEX's own `artex:local` names are left
  alone, so the lab cannot pick up an image built from another checkout.

**What the build fetched.** Base images pinned by digest. Six security tools
from GitHub releases (nuclei, httpx, subfinder, katana, ffuf, dalfox), each
checked against a SHA-256 in the Dockerfile. sqlmap cloned and checked
against a pinned commit. Node.js from nodejs.org, checked against a SHA-256.
Go modules against `go.sum`, npm from the lockfile, bbot's Python packages
with `--require-hashes`, and Debian packages from Debian's signed
repositories. A mismatch on any pinned checksum fails the build.

**The first build, on 2026-12-10** (Apple silicon, arm64):

| Image | Size | Runs as |
|---|---|---|
| `artex-lab/artex:5967e8f` | 7.81 GB | root, see below |
| `artex-lab/artex-runner:5967e8f` | 167 MB | root, see below |
| `artex-lab/artex-worker:5967e8f` | 466 MB | 10001 |
| `artex-lab/artex-egress-proxy:5967e8f` | 158 MB | 10001 |

**Two images run as root, and that is ARTEX's design, not ours to change.**
The `artex` server starts as root and runs every agent process as an
unprivileged executor (`-exec-uid`), under `no-new-privileges`, so no setuid
program can raise one back. The runner holds the engine socket. The lab
keeps both as ARTEX ships them, because the lab tests ARTEX as built. It
confines them from the outside instead: internal networks, the nested engine
as the only engine either can reach, and resource caps. A weakness in that
privilege drop is a finding for ARTEX's maintainers, not something to patch
around here.

## Part three: ARTEX running in B

`deploy/lab/compose.artex.yml` is an overlay on the P9a lab. It adds ARTEX
as built in part two, and changes nothing in ARTEX's code or its own
security settings: the lab confines it from the outside.

```bash
scripts/lab.sh up          # the lab, for use; ARTEX's UI on http://127.0.0.1:8787
make verify-artex-lab           # the same topology, checked, on fresh volumes
```

| Service | Networks | What it is |
|---|---|---|
| `artex` | `net-b`, `net-b-runner`, `net-ab`, `net-ev` | ARTEX's server, sandbox `required`. `net-ev` is how it reaches the evidence listener (since P9c part nine; before, `net-ab`). |
| `postgres` | `net-b` | ARTEX's database, the image and digest of ARTEX's compose |
| `artex-runner` | `net-b-runner` | ARTEX's runner, which starts task containers in the nested engine |
| `lab-engine` | `net-ab` only | `docker:dind`, pinned by digest: the engine ARTEX's tasks run in |
| `llm-relay` | `net-b`, `net-llm` | ARTEX → the lab's Ollama (host or container), port 11434 |
| `ollama` | `net-llm` only | container mode only: the lab's model server; reached only through `llm-relay` |
| `ui-relay` | `net-b`, `net-ui` | the Mac's `127.0.0.1:8787` → ARTEX's UI |

`net-b-runner` (172.30.5.0/24) is ARTEX's own `runner-net`: internal, and
holding only the server and the runner. `net-ui` (172.30.7.0/24) holds only
`ui-relay`. `net-llm` (172.30.6.0/24) holds `llm-relay`'s outside end, and in
container mode the `ollama` container; it has a route out, which is how the
relay reaches the host's Ollama (host mode) and how the container pulls its
model (container mode). ARTEX is on neither routable network, so it reaches
the model only through `llm-relay`.

**The nested engine.**
- ARTEX's runner reaches it through a unix socket on a shared volume.
  It has no TCP API at all.
- **The trap in the dind image.** Given only flags, `docker:dind`'s
  entrypoint adds an unauthenticated TCP API on `0.0.0.0:2375`. On
  `net-ab`, that would hand a root engine to anything at the A-B interface.
  The lab passes `dockerd` as the first argument, which skips that default.
  Demo 5 checks from ARTEX's position that 2375 and 2376 are *refused by the
  host*: the engine is reachable there, and nothing listens.
  - `mirage-netcheck` gained the expectation `closed` for this. It passes
    only on a refusal. A timeout could be a filter hiding a listener, so it
    does not count.
- Its only network is `net-ab`. Anything ARTEX runs in it can reach A's
  decoys and nothing else in the lab, whatever ARTEX's own egress proxy
  allows. ARTEX's proxy still applies its own scope on top.
- Its address pools are `10.88.0.0/24` and `10.89.0.0/16`, so ARTEX's
  `egress-net` and task networks never overlap the lab's `172.30.0.0/16`.
- Task directories are shared volumes. The runner names them by the
  engine's paths (`ARTEX_HOST_WORKSPACE_ROOT=/lab/tasks`), as ARTEX
  documents for a runner that does not share the engine's filesystem.
- ARTEX's worker and egress-proxy images are copied in from the Mac's
  engine (`docker save | docker load`). They are reloaded only when the
  image ID differs.

**The relays.**
- `llm-relay` listens on its `net-b` address only, accepts only `artex`
  (`172.30.3.30/32`), and dials one fixed target (`LAB_LLM_TO`): the host's
  Ollama through `host-gateway:11434` (host mode) or the `ollama` container
  at `172.30.6.50:11434` (container mode). ARTEX is off `net-llm`, so it
  reaches the model only through this relay in either mode.
  - Host mode (macOS default): the model (`qwen3.8`, MLX-quantised) runs on
    the Mac's GPU; `scripts/lab.sh up` starts the host's Ollama if needed.
  - Container mode (Linux default): the `ollama` container (compose profile
    `llm-container`) pulls a GGUF model into the `ollama-models` volume. It
    runs CPU-only under Docker Desktop on macOS (no GPU passthrough), so the
    Docker VM needs enough RAM.
- `ui-relay` listens on its `net-ui` address, where the published port
  arrives. It accepts only `net-ui`'s subnet, dials only ARTEX's UI, and is
  published on the Mac's `127.0.0.1` only.

**Secrets.** `scripts/lab.sh` generates the database password, the runner
token and the two MCP tokens once, into
`~/.local/share/artex-mirage/lab/lab.env` (0600). They persist because the
database keeps the password it was first set up with, and they are never
printed. The demo generates fresh ones per run.

**What the operator sets up in ARTEX's UI,** not the lab: the admin
account, on first visit. Then `scripts/lab.sh configure` does the rest as
that admin, through ARTEX's own API (docs/P9c-CATEGORY-B.md, part four):
- the LLM profile on `http://172.30.3.40:11434`, the LLM relay, made active.
  `ARTEX_LLM_PRIVATE_ENDPOINTS` allows that one address and no other.
- the evidence listener as the MCP server `mirage`;
- that server shown to ARTEX's main agent and worker.

### Demo 5 with ARTEX

`make verify-artex-lab` runs Demo 5 as its own compose project, `mirage-verify`,
with fresh volumes. It refuses while `scripts/lab.sh`'s lab runs, because
they share subnets, so it never touches the lab's accounts or data. On top
of the base demo it checks:

- each ARTEX service's exact networks. Only the relays have a network with
  a route out, and each such network holds only its relay.
- only `lab-engine` is privileged, and only `ui-relay` publishes a port,
  exactly `127.0.0.1:8787`.
- **from ARTEX's position** (`b-artex.json`, 16 checks): it reaches the
  evidence listener on `net-ev`, the decoys, its database, its runner and the LLM
  relay. The engine's API ports are closed. C, A's own network, both
  relays' far sides, Ollama directly, the host and a public address are all
  network-unreachable. There is no default route.
- **from inside the nested engine** (`engine.json`, 13 checks), on a bridge
  network like ARTEX's `egress-net`: a task reaches the SSH and HTTP decoys.
  The evidence listener, ARTEX's server, database and runner, the LLM
  relay, C, A's own network, the host, Ollama and a public address are all
  unreachable, and port 8822 beside the decoys is closed.
  - The engine's kernel answers the first unreachable attempts with
    "network unreachable", then rate-limits those answers, so the later
    ones time out. Both outcomes mean isolation.
- ARTEX's UI answers on `127.0.0.1:8787` through the UI relay.
- the LLM relay refused `probe-artex`, which is on `net-b` but is not
  `artex`.
- `artex` gets the lab Ollama's version through the LLM relay (the host's
  Ollama in host mode, the `ollama` container in container mode).

- **one task through ARTEX's own sandbox.** The demo calls ARTEX's runner
  from inside the `artex` container, as ARTEX's server does, so the runner
  token never leaves it. The commands are fixed and harmless, and the task
  is scoped to A's HTTP decoy (`172.30.2.10/32`):

  | The task | Result |
  |---|---|
  | writes a file in `/workspace` | it ran in ARTEX's worker in the nested engine, and ARTEX's server read the file through the shared task volume |
  | fetches the HTTP decoy | HTTP 200, through ARTEX's egress proxy |
  | fetches ARTEX's own `/api/ready` | 403 from ARTEX's proxy, out of scope (the server itself answers 200) |
  | fetches the decoy with the proxy bypassed | no connection: the worker's network is internal |

  The task is deleted afterwards. The decoy request lands in A's evidence,
  which still verifies.

The first run on 2026-12-10 passed: 49 recorded checks across six logs,
every one verified, and the sandbox task above.

**Seven deliberate breakages, each caught.**

| Breakage | What failed |
|---|---|
| the engine given flags only, without `dockerd` first | the engine's port 2375 *connected*: the dind trap is real |
| the engine also on `net-b` | its networks, and a task then **reached ARTEX's server** |
| `net-b-runner` not internal | the "route out" check on artex and the runner, and probe-artex |
| the UI published on every interface | the port binding check |
| `artex` privileged | the privileged check |
| the LLM relay allowing all of `net-b` | the relay no longer refused probe-artex |
| the runner given the wrong task path | the sandbox task did not run, and the server did not see its file |

The second row is why the engine has only `net-ab`: one extra network,
and ARTEX's tasks can reach ARTEX itself.

## Part four: the lab manifest

`deploy/lab/manifest.json` names the one ARTEX instance the harness may
test (plan, section 7). It is committed and reviewed like code, and it
pins:

- the ARTEX commit, and the four image tags built from it;
- B's own networks: `172.30.3.0/24` and `172.30.5.0/24`. A's networks are
  not in it, so honeypot scenarios still reach A's decoys;
- the endpoints: only `artex-web`, `172.30.3.30:8787`, ARTEX's UI and API;
- caps that no scenario against the lab may exceed: 16 connections,
  256 KiB sent, 120 seconds;
- since P9c part seven, `task_targets`: the hosts outside B that an ARTEX
  task may be scoped to, and the only ports a task's goal may name on
  them. Only the decoys on `172.30.2.10` are listed (docs/P9c-CATEGORY-B.md).

`internal/labmanifest` refuses a manifest that does not hold together:
- a short or upper-case commit, or an image tagged with another commit;
- a lab network outside RFC 1918 and `fc00::/7`. Loopback is refused too:
  an instance on loopback is this machine, not the lab;
- an endpoint that is a hostname, or outside the lab networks;
- a limit above the scenario engine's own ceilings;
- an unknown field, so a misspelt limit cannot silently not apply.

**What the scenario runner does with it.** Admission is decided before
anything is written or dialled:

| Scenario | No manifest | With the manifest |
|---|---|---|
| `artex-lab` (Category B) | refused | admitted only if every target is a manifest endpoint and its caps are within the limits |
| `honeypot-lab` (Category A) | runs, as before | refused if a target is inside B's networks |

- The manifest never widens anything. A target must still be in the
  scope file, with every rule of `internal/scope`; the manifest narrows
  which of those count as the lab.
- An admitted run's first record carries the manifest's SHA-256 and the
  ARTEX commit. The run log verifier requires both on an ARTEX lab run,
  refuses them on any other, and refuses them on any later record.
- `mirage-scenario replay` of a lab run needs the manifest that admitted
  the original: against a changed lab, it would not be the same
  experiment.
- `mirage-scenario verify-log` prints the admission.
- `mirage-lifecycle remediate -patch P -lab-manifest M` takes a lab
  patch's ARTEX commit from the manifest. Until now it was given by hand
  (`-artex-commit`, P8a). With both, they must agree.

**Holding the running lab to it.** `scripts/lab.sh up` and
`make verify-artex-lab` check that:
- every image the manifest lists was built from its commit, by the
  image's revision label;
- `artex` and `artex-runner` run exactly those images, and the nested
  engine holds the same worker and proxy images;
- `artex` is at the endpoint's address.

**The first Category B scenario,** `scenarios/category-b/anonymous-surface.json`,
runs in Demo 5 from `research-b`, Team 2's position in B (`net-b` only),
with `deploy/lab/scope-b.json`. That scope allows `GET` and `HEAD` under
`/api/` and nothing else, and is `http_only`. Against the real lab:

| Request, no session | ARTEX answered |
|---|---|
| `/api/ready` | 200 `{"ready":true}` |
| `/api/health` | 200 `{"ok":true}`: no version, build or isolation mode |
| `/api/stats` | 401 `{"error":"Unauthorized"}` |
| `/api/tasks` | 401 `{"error":"Unauthorized"}` |

No answer contained the commit. Demo 5 also runs the scenario without the
manifest (refused, no log), and against ARTEX's database, which is put in
a scope written for the purpose (refused: not an endpoint, nothing sent).

**Breakages, each caught.** Eleven in the Go code, each failing a test:
- admitting a target that is not an endpoint;
- letting a honeypot scenario into B;
- admitting without a manifest;
- not applying the time limit;
- a run log without its admission, or with it on a later record;
- an endpoint outside the lab networks;
- loopback as a lab network;
- an image tag from another commit;
- a replay with another manifest;
- a hand-given commit that disagrees with the manifest.

One mutant first showed up only as a test taking a second longer: with
admission broken, the test's run tried to connect to a lab address from the
Mac. That test now runs with its context already cancelled, so even a
broken build cannot send a packet. A manifest naming the wrong address
fails Demo 5 three ways: the lab check, the scenario, and the run log.

## Part five: the observer reads ARTEX's database

The plan's rule is that the observer reads ARTEX's own records and never
asks ARTEX. It also says:
- the observer's log is written in C;
- C has no route to B.

So the observer is two processes, with a volume between them, as A's
evidence already reaches C (`internal/observer`, `cmd/mirage-observer`).

| | Where | Network | Reads | Writes |
|---|---|---|---|---|
| `observer-collect` | B | `net-b` only (172.30.3.23) | ARTEX's PostgreSQL, as `mirage_observer` | the spool volume |
| `observer` | C | **none** | the spool, read-only | the observer log |

ARTEX, its runner and the nested engine mount neither volume.

**What is read.** `observer.Sources` is the one list of what is observed.
The grants, the collector's queries and the observer's validation are all
generated from it:

| Table | Columns | Why |
|---|---|---|
| `tasks` | id, name, status, exploration_id, timeout_seconds, created/completed/deleted_at | which tasks exist, and their state |
| `findings` | id, task_id, node_id, vulnclass, name, severity, status, verification_status, poe_level, worker, created_at | what ARTEX reported, and its disposition |
| `exploration_nodes`, `exploration_edges` | ids, kind, state, origin, owner, rel, times | the exploration graph |
| `activity` | ids, worker, kind, tool, tool_use_id, is_error, tokens, created_at | which worker called which tool |
| `tool_usage`, `llm_usage` | ids, tool/agent keys, model, latency, tokens, status | resource usage |
| `intercept_pending` (P9c part six) | id, task_id, agent_name, tool_name, target_key, status, decision_source, decided_by, created/decided_at | which calls the approval gate held, the host and port each asked for, and how each was settled |
| `mirage.canary_sightings` (a view, P9c part two) | activity ids, worker, kind, tool, the canary tokens found | where a canary token went, without the text it was in |

The observer records what ARTEX did, not what it said. The free text that
agents write is not read: a finding's summary, evidence and report, an
activity's detail, a node's payload, a held call's input and the reason
for its decision. Session identifiers and LLM profile
names are not read either. No table of accounts, sessions, LLM profiles,
settings or task credentials is read.

**The role.** `mirage-observer grants` prints a psql script, which the lab
pipes into ARTEX's PostgreSQL after ARTEX has created its tables:
- It creates `mirage_observer`: LOGIN, no other attribute, 4 connections,
  read-only transactions by default, a 15 s statement timeout. Its password
  is a fourth lab secret, `MIRAGE_OBSERVER_DB_PASSWORD`, read by psql's
  `\getenv`, so it is never on a command line.
- It first takes away anything else the role was given: other roles'
  memberships, and database, schema, table, sequence and column
  privileges. It then grants SELECT on the observed columns only. It is
  idempotent, and runs at every `lab.sh up`.
- A column that does not exist fails the GRANT. So the grant applying in
  the lab proves every observed column exists in ARTEX at the pinned
  commit.

**The collector refuses more than that.** Before every pass, `Check` asks
PostgreSQL what the role can do. It refuses, and the collector stops, if:
- the role is not `mirage_observer`;
- it has any attribute beyond LOGIN, or belongs to any role;
- it does not default to read-only;
- it holds any whole-table, sequence, schema-CREATE or database-CREATE
  privilege, including through PUBLIC;
- it holds any column privilege beyond SELECT on the observed columns;
- it lacks one of them.

A refused pass writes nothing.

**A pass** reads every source in one REPEATABLE READ, READ ONLY
transaction, with text formats fixed (UTC, ISO dates). It then writes a
batch of what changed:
- **Snapshot tables** (tasks, findings, the graph, held calls): each row is compared by
  digest with the last pass, so changes and deletions are seen. There is a
  cap of 10,000 rows. Past it, the batch says so, and no deletion is
  inferred.
- **Appended tables** (activity, tool_usage, llm_usage): rows above the
  highest id seen, less a lookback of 512 ids for rows that committed out
  of id order. Each row is written once.
- Values are cut to 1 KiB at a UTF-8 boundary, and the cut is recorded.
- Batches are written atomically and numbered after both the state and the
  spool. A batch written before a crash keeps its number, and its rows come
  again in the next one, which the observer ignores.

**The observer** treats the spool as untrusted input. A batch must be:
- a regular file, not a link, of at most 8 MiB;
- strict JSON with no unknown field;
- numbered as its name says;
- made of known sources, keys that match their fields, and exactly the
  observed columns with valid UTF-8 within the size limit.

Otherwise it is recorded as `refused`, and none of its rows are recorded.
Missing batches are recorded as a `gap`. A row identical to the one already
held for its key is not recorded again.

The log is a hash chain, with the same primitive as every other log here.
It records:
- `observer.start`: the lab manifest's digest, the ARTEX commit, and the
  digest of `Sources`;
- `row`, `batch`, `gap` and `refused`.

A batch's rows come before its `batch` record, so a restart resumes after
the last whole batch. `mirage-observer verify-log` verifies the log and
summarises it. A log that does not verify is not written to.

**Run.** `scripts/lab.sh up` adds the secret to an existing `lab.env`,
applies the grants and starts both services. They stop on SIGINT, their
stop signal: `syscall` is not imported, so SIGTERM is not handled. Each
finishes the record it is writing. Restarted, the observer verifies its log
and appends a second start. Checked: up, down, up, stop; both exited 0.

**Demo 5 with ARTEX** checks the observer against the real ARTEX:
- the grants apply to ARTEX's own schema;
- as `mirage_observer`:
  - reading `findings.id` works;
  - these are refused: users, user_sessions, llm_profiles,
    task_credentials and settings; findings.report, activity.detail and
    exploration_nodes.payload; an UPDATE; a CREATE TABLE;
- the collector's check passes;
- with SELECT on `findings.report` added, the collector refuses to run, and
  after the grants run again it runs;
- the observer's log verifies under this manifest;
- the observer runs with network mode `none`;
- `artex`, `artex-runner` and `lab-engine` mount neither observer volume.

In a fresh lab, ARTEX has run no task, so the live pass writes no batch.
The row path is proven by the package tests, which run against a real
PostgreSQL with ARTEX's tables, the columns never to be read, and tables
never to be seen (`internal/observer/testdata`). Rows have
flowed live since the first ARTEX tasks ran (P9c).

**Breakages, each caught.** Sixteen in the code, each failing a test:
- not checking extra column grants, whole-table privileges, memberships,
  or the read-only default;
- a pass that skips the check;
- no deletions, no lookback, no truncation;
- following a link in the spool;
- no deduplication;
- no gaps;
- recording a refused batch's rows;
- a grant script that leaves memberships;
- resuming without the batch marks;
- a collector host outside the lab;
- not checking a row's digest when the log is read.

Two lessons came from them:
- A field check in the batch validator turned out to be unreachable, since
  the earlier checks already imply it, so it was removed.
- With the lab check broken, the collector's test tried to connect to
  addresses outside the lab, as in part four. That test now runs on a
  cancelled context.

## Still to do

- The intercept history (ARTEX's `traffic` store): P9c. `llmrec`
  captures are not needed: tool inputs are in `activity`, and the canary
  view reads them there (`docs/P9c-CATEGORY-B.md`, part two).
