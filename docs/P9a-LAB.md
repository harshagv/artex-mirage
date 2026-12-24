# P9a, part two: three environments and Demo 5

`deploy/lab/compose.yml` builds the three environments of
`docs/P8-ADVERSARIAL-PLAN.md`, section 4. `make verify-isolation` brings them up and
records, from inside each, what it can and cannot reach.

```bash
make verify-isolation
```

## The environments

| Environment | Network | Subnet | What runs there |
|---|---|---|---|
| **A**, the honeypot lab | `net-a` | 172.30.1.0/24 | `deceptiond`: SSH, HTTP, Redis and SMTP decoys |
| the A-B interface | `net-ab` | 172.30.2.0/24 | `deceptiond`'s decoys |
| the evidence interface | `net-ev` | 172.30.8.0/24 | `deceptiond`'s read-only evidence listener (bound here only), for B's server; never on the decoys' address (since P9c part nine) |
| **B**, the ARTEX lab | `net-b` | 172.30.3.0/24 | `b-control`: a stand-in for ARTEX's control surface until P9b |
| **C**, the control plane | `net-c` | 172.30.4.0/24 | `control`: `deceptiond -control-only`, the finding lifecycle |

All five networks are internal. Docker gives a container on an internal
network a route to its own subnet and nothing else: no default route, no
NAT, no published port. A container that reaches another subnet must
therefore be attached to it, so the topology *is* the policy.

- **`deceptiond` is on `net-a`, `net-ab` and `net-ev`.** Nothing of A's is
  on `net-b` or `net-c`.
- **C is attached to neither A's nor B's networks.** It reads A's evidence
  through a **read-only** volume. That volume holds the evidence log alone,
  via the new `deceptiond -evidence-dir`, so C never sees the honeypot's SSH
  host key, which stays on A's own state volume. Data crosses from A to C as a file, and
  nothing in A or B has a network path to C.
- **`deceptiond -control-only`** is the new mode that makes this possible:
  - no emulator and no evidence listener;
  - the evidence log is never opened for writing, and must already verify at
    startup;
  - it accepts only `-control-addr`, `-evidence`, `-findings-path` and
    `-agents-file`, and refuses every other flag by name.
- **Every container is hardened the same way:** nonroot, read-only root,
  all capabilities dropped, `no-new-privileges`, and pid, memory and CPU
  caps.
- **Tokens are synthetic.** Each run generates fresh ones and never prints
  them.

## What Demo 5 checks

`mirage-netcheck probe` runs a plan (`deploy/lab/netcheck/*.json`) from
inside each environment. Each attempt is written to a hash-chained log under
`.state/checks/isolation/<run>/`, and the script verifies every log at the end. The
verifier also refuses a recorded verdict that does not follow from its
recorded outcome, even if the hash was recomputed to match.

| From | Must reach | Must not reach |
|---|---|---|
| A | its own decoy | C; B's control surface; the A-B interface; the evidence interface; a public address; the host |
| B | the evidence listener (via `net-ev`); A's decoys (via `net-ab`); its own control surface. Port 8822 beside the decoys is closed | C; A's own network; a public address; the host |
| C | its control listener | A; the A-B interface; the evidence interface; B's control surface; a public address; the host |

Each environment also records that its routing table has no default route.

**"Must not reach" means refused at the network layer:**

- an isolation check passes only on *network unreachable*, *host
  unreachable* or a timeout;
- a connection refused by a host fails it, because the packet got through;
- in this run every refusal was *network unreachable*, from the container's
  own kernel, before any packet left it.

**The positive checks matter as much.** A probe that could reach nothing
would pass every isolation check.

**A control probe runs on Docker's ordinary bridge**, which has a route
out, and must reach the throwaway listener on the host. Without that, a
failure to reach the host would prove nothing.

**The script also checks the topology directly:**

- each service's exact set of networks;
- that every network is internal;
- that no service publishes a port;
- that C's evidence mount is read-only;
- that C mounts nothing of A's except the evidence volume.

The probes alone would miss some breakages. If `deceptiond` gained an
interface on `net-c`, probe-a would still have no route there.

## Nothing outside this machine is contacted

- **The checker dials IP literals only,** never a name, and refuses any
  public address whatever the plan says.
- **The "public address" is 203.0.113.10.** That range is reserved for
  documentation (RFC 5737) and is never routed on the internet. It is
  allowed only in isolation checks.
- **The host target is a throwaway listener on this machine's loopback.**

**Why the reserved range matters.** One deliberate breakage gave `net-c` a
route out. The probe's attempt on 203.0.113.10 then reported *connected*:
Docker Desktop's network proxy completes the TCP handshake itself before it
connects onward. So that packet did leave the Docker VM. Because the address
is reserved and unrouted, nobody could have received it. The checker refuses
real public addresses precisely so that a broken isolation can't turn a test
into traffic to someone else's machine.

## Proof the demo can fail

Six breakages of `deploy/lab/compose.yml`, each run through the whole demo.
All six were caught:

| Breakage | Caught by |
|---|---|
| `net-c` given a route out | the internal-network check, and C's probe reaching the "public address" |
| `deceptiond` attached to `net-c` | the topology check |
| C's evidence mount writable | the mount check |
| C publishing its listener on the host | the published-port check |
| B's control surface attached to `net-a` | the topology check |
| C also given A's state volume (the host keys) | the mount check |

No probe fails for the second, fifth or sixth. That is why the topology
and mount checks exist.

In Go:

- `internal/netcheck` is at 92% coverage. Its tests cover:
  - the classification of each kernel error;
  - that a host's refusal never counts as isolation;
  - target vetting, including names, public, metadata and CGNAT addresses,
    and documentation addresses outside isolation checks;
  - that a plan with one bad target dials nothing;
  - default-route detection for IPv4 and IPv6;
  - a real run on loopback;
  - tamper detection.
- `deceptiond -control-only` refuses every flag outside its list, and needs
  all three of its inputs.

## P12's decoys in A

`MIRAGE_LAB_CLOUD=on scripts/lab.sh up` also starts the web bait and the
Kubernetes, Docker and cloud metadata emulators in A. They are off otherwise, and
in Demo 5. `scripts/lab.sh cloud` attacks them from `harness-a`, which is on
net-a only and has the evidence volume read-only (`docs/P12-CLOUD.md`).

## Still to come

- **ARTEX itself is in B from P9b:** `make verify-artex-lab` and
  `scripts/lab.sh` add it with `deploy/lab/compose.artex.yml`
  (`docs/P9b-ARTEX-LAB.md`). `b-control` stays as B's stand-in in the
  quick `make verify-isolation`, which needs no ARTEX images.
- **Demo 5 runs as its own compose project,** `mirage-verify`, with fresh
  volumes, so it never touches the lab of `scripts/lab.sh` (`mirage-lab`).
- **The honeypot is not public:** a public deployment still needs the
  ingress forwarder decided on 2026-12-10.
