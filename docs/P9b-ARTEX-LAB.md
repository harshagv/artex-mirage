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

## Still to do

- Build ARTEX and its images.
- The nested engine.
- Wire the two forwarders into `deploy/lab/compose.yml`.
- Extend Demo 5.
- The lab manifest.
- The observer's read-only adapters.
