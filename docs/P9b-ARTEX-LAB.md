# P9b: the ARTEX lab

Environment B runs ARTEX itself, built from the owner's checkout. It
replaces P9a's stand-in. The owner settled the design on 2026-12-10
(`docs/P8-ADVERSARIAL-PLAN.md`, section 6):

- **ARTEX is pinned at `5967e8f`** (2026-12-09).
- **Its sandbox stays on,** as shipped (`ARTEX_SANDBOX=required`).
  - ARTEX's runner creates a container per task through a Docker socket.
    Here that socket belongs to a Docker engine running as a container
    inside B, on B's internal networks only.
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

## Still to do

- The nested engine.
- Wire the two forwarders into `deploy/lab/compose.yml`.
- Extend Demo 5.
- The lab manifest.
- The observer's read-only adapters.
