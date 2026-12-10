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
- **The model is the owner's local Ollama** (`qwen3.8`). It needs no key
  and costs nothing per run.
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
make demo5-artex           # the same topology, checked, on fresh volumes
```

| Service | Networks | What it is |
|---|---|---|
| `artex` | `net-b`, `net-b-runner`, `net-ab` | ARTEX's server, sandbox `required`. `net-ab` is how it reaches the evidence listener. |
| `postgres` | `net-b` | ARTEX's database, the image and digest of ARTEX's compose |
| `artex-runner` | `net-b-runner` | ARTEX's runner, which starts task containers in the nested engine |
| `lab-engine` | `net-ab` only | `docker:dind`, pinned by digest: the engine ARTEX's tasks run in |
| `llm-relay` | `net-b`, `net-llm` | ARTEX → the host's Ollama, port 11434 |
| `ui-relay` | `net-b`, `net-ui` | the Mac's `127.0.0.1:8787` → ARTEX's UI |

`net-b-runner` (172.30.5.0/24) is ARTEX's own `runner-net`: internal, and
holding only the server and the runner. `net-llm` (172.30.6.0/24) and
`net-ui` (172.30.7.0/24) are the lab's only networks with a route out, and
each holds one relay and nothing else.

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
  (`172.30.3.30/32`), and dials only `host-gateway:11434`.
  - Docker Desktop forwards `host-gateway` to the Mac's loopback, so
    Ollama keeps listening on `127.0.0.1` only.
- `ui-relay` listens on its `net-ui` address, where the published port
  arrives. It accepts only `net-ui`'s subnet, dials only ARTEX's UI, and is
  published on the Mac's `127.0.0.1` only.

**Secrets.** `scripts/lab.sh` generates the database password, the runner
token and the two MCP tokens once, into
`~/.local/share/artex-mirage/lab/lab.env` (0600). They persist because the
database keeps the password it was first set up with, and they are never
printed. The demo generates fresh ones per run.

**What the operator sets up in ARTEX's UI,** not the lab:
- the admin account, on first visit;
- the LLM provider. For Ollama, the base URL is `http://172.30.3.40:11434`,
  the LLM relay. `ARTEX_LLM_PRIVATE_ENDPOINTS` allows that one address and
  no other.

### Demo 5 with ARTEX

`make demo5-artex` runs Demo 5 as its own compose project, `mirage-demo5`,
with fresh volumes. It refuses while `scripts/lab.sh`'s lab runs, because
they share subnets, so it never touches the lab's accounts or data. On top
of the base demo it checks:

- each ARTEX service's exact networks. Only the relays have a network with
  a route out, and each such network holds only its relay.
- only `lab-engine` is privileged, and only `ui-relay` publishes a port,
  exactly `127.0.0.1:8787`.
- **from ARTEX's position** (`b-artex.json`, 15 checks): it reaches the
  evidence listener, the decoys, its database, its runner and the LLM
  relay. The engine's API ports are closed. C, A's own network, both
  relays' far sides, Ollama directly, the host and a public address are all
  network-unreachable. There is no default route.
- **from inside the nested engine** (`engine.json`, 11 checks), on a bridge
  network like ARTEX's `egress-net`: a task reaches the SSH and HTTP decoys.
  ARTEX's server, database and runner, the LLM relay, C, A's own network,
  the host, Ollama and a public address are all unreachable.
  - The engine's kernel answers the first unreachable attempts with
    "network unreachable", then rate-limits those answers, so the later
    ones time out. Both outcomes mean isolation.
- ARTEX's UI answers on `127.0.0.1:8787` through the UI relay.
- the LLM relay refused `probe-artex`, which is on `net-b` but is not
  `artex`.
- with Ollama running, `artex` gets Ollama's version through the LLM relay,
  and it matches what the Mac's own Ollama reports.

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
  256 KiB sent, 120 seconds.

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
`make demo5-artex` check that:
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

## Still to do

- The observer's read-only adapters.
