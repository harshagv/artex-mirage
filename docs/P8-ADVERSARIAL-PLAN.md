# From honeypot to adversarial platform: gap analysis and migration plan

This is the response to the architectural change request of 2026-12-09. The
request asks for **two targets** where there was one:

- **Target A** is the honeypot emulators.
- **Target B** is an isolated ARTEX deployment, now the subject of
  adversarial testing rather than only the consumer of evidence.

The request asks for an inspection and a plan **before** any code changes.
This document is that plan. Sections 1 to 3 describe the repository as it was
on that date and are kept as written. Section 5 records what has been built
since: **P8 to P10 are done and Demos 1 to 5 have all run** (2026-12-23).

It is written against artex-mirage at `eea8ce5` and ARTEX (`BaaRai/ARTEX`)
`main` as of 2026-12-08.

## 1. What exists today

This is the request's section 10 inventory, items 1 to 8.

| Request item | What exists | Where |
|---|---|---|
| Modules | 5 commands, 24 internal packages, 5 emulators (SSH, Telnet, FTP, HTTP; shared `potnet` limits and `persona` host) | `cmd/`, `internal/` |
| The three teams | **Roles, not agents.** `research`, `qa`, `remediation` and `operator` are roles with their own credentials and a permission table (40 permitted role, message and state combinations, 344 refused, all tested). No autonomous AI agent is built: the lifecycle has been driven by people and scripted clients holding each role's credential | `internal/teams`, `internal/capability`, `internal/agentauth` |
| Orchestration | The finding lifecycle (DISCOVERY to ACCEPTANCE, 12 message types) over MCP. There is no scheduler or task runner | `internal/finding`, `internal/message`, `internal/mcp`, `cmd/mirage-lifecycle` |
| Database | PostgreSQL **replica** of the two append-only logs (schema v1, trigger-enforced append-only, writer and reader roles). The JSONL files remain the record | `internal/pgstore`, `cmd/mirage-pg` |
| Agent permissions and tools | 8 MCP tools, advertised per role; capability checks before argument parsing; per-agent audit | `internal/mcp`, `internal/capability` |
| Emulator deployment | One process, `deceptiond`, each service opt-in. A Docker posture exists in `deploy/` but **has never run**: there is no container runtime on the development host | `cmd/deceptiond`, `deploy/` |
| ARTEX integration | ARTEX is an MCP **client**; this repo is the MCP server it connects to. Verified against ARTEX's client code, not a running ARTEX | `docs/ARTEX-INTEGRATION.md` |
| Event and evidence | One observation model (`event`). The hash-chain primitive (`chainlog`) is shared by the evidence and finding logs. Nonce-fenced untrusted text, a head export for off-host anchoring, ATT&CK mapping | `internal/event`, `internal/chainlog`, `internal/evidence`, `internal/untrusted`, `internal/attack` |

Also present, and directly reusable:

- **Team 2's scoped harness** (`internal/scope`, `internal/probe`). Targets
  are named in a scope file with who authorised them. Only private IP
  literals are accepted, never hostnames, so DNS rebinding is closed. The
  dialer re-checks the address it actually connected to. This is already
  the "explicit target allow-list enforced independently of agent
  instructions" that section 3 of the request asks for.
- **Team 1's release gate** (`internal/readiness`, `internal/testintegrity`,
  `internal/coverage`, `cmd/qagate`). It refuses removed tests, fewer
  assertions, added skips, and coverage floors lowered without a waiver.
- **Finding-to-commit traceability** (`internal/trace`).

**There is no dashboard.** The request says to extend the existing one, but
this repo has only a static project website (`site/`). ARTEX has its own
Next.js dashboard, which is part of Target B and must not be modified by
this project.

## 2. What ARTEX actually is, as far as Target B is concerned

Read from ARTEX's `README.md` and `docs/ARCHITECTURE.md`. The request's
Target B items map onto real ARTEX components:

| Request's Target B item | ARTEX component |
|---|---|
| Asset graph, exploration graph | Two PostgreSQL graphs: `assets` and `company_scope` / `task_scope`; `explorations`, `exploration_nodes` and `activity` |
| Approval gates | `intercept`: judge, argv grammar, target gate, risk scoring. Every decision records approver, source and decision, queryable at `/api/intercept/history` |
| Scope enforcement | Target gate plus `PinnedDialer` and `RedirectCheck`: decisions re-made against a fresh DNS lookup at dial time |
| Egress restrictions | `egress` (per-host rate governor) and the `egress-guard` / `artex-egress-proxy` containers (per-task allowlist proxy) |
| Prompt-injection resistance | Nonce-tagged untrusted-output boundary around tool results, on by default (`ARTEX_UNTRUSTED_BOUNDARY`) |
| Evidence integrity | `evidence` store, traffic snapshots linked to findings, `artex-evidence-verify` |
| Agent memory | "Durable attack chains, shared worker memory" and lessons (`db/migrations/0012`, `0013`) |
| Authentication | JWT, one-time `/setup` token, 10 logins per minute per IP |
| Task isolation | Per-task context, per-task `artex-worker` container and internal network (`ARTEX_SANDBOX=required` by default) |

What running it takes:

- **Docker.** The sandbox is required by default, so the runner starts a
  worker container per task. ARTEX publishes `linux/arm64` images and
  documents a Docker Desktop overlay for macOS.
- **PostgreSQL**, bundled in its compose file.
- **An LLM provider:** an Anthropic or OpenAI key, or a local Ollama server
  with no key.

Its licence (AGPL-3.0) and its "Permitted use" section allow running it "in
isolated lab environments". This project continues **not to import ARTEX
code**. The lab runs ARTEX from a checkout pinned to one commit, built
locally.

## 3. Gap analysis

| Request section | Status | Gap |
|---|---|---|
| 2. Team 1: two suites | Partial | The honeypot suite exists (Go tests, fuzzing, the gate). **No ARTEX suite.** Findings carry no target, so a finding against ARTEX has nowhere to live. |
| 2. Team 2: Target A | Done for SSH | The probe harness covers SSH only. Telnet, FTP and HTTP realism is unmeasured. |
| 2. Team 2: Target B | Missing | No ARTEX scenarios, no lab, no path for ARTEX evidence into a finding. |
| 2. Team 3: both targets | Partial | Traceability links fixes to commits in **this** repo. A fix to the ARTEX lab is a patch against a pinned ARTEX commit, which needs its own trace form. |
| 2. AI agents for the teams | Missing | No autonomous agents exist (see section 1). |
| 3. Adversarial test harness | Partial | The allow-list and dialer exist (`internal/scope`). Missing: HTTP targets (ARTEX's API is HTTP), request and response capture, scenario IDs on every record, deterministic replay. |
| 4. Scenario engine | Missing | `internal/probe` runs a fixed battery and could become one scenario kind. There is no scenario schema with the 11 required fields. |
| 5. Security observer | Missing | Nothing reads ARTEX's authoritative records: intercept history, activity, graph tables, findings, `llmrec` captures. |
| 6. Correlation engine | Missing | Events already share session IDs. Nothing joins scenario runs, honeypot sessions, observer records and findings. |
| 7. Three isolated environments | Missing | One process, one unverified compose file, no runtime. And one MCP server currently serves both evidence reads and finding writes, so the read path ARTEX needs and the control plane are the same endpoint. **That must be split.** |
| 8. Dashboard | Missing | No dashboard to extend. A new one is needed (section 5, phase P10). |
| 9. Demos 1 to 5 | None runnable | Demos 2 to 5 need the lab. Demo 1 needs the lab for "ARTEX receives the event". |
| 1. P7 services | In progress | SMTP (P7d), Redis (P7e), MySQL (P7f) and the SMB tripwire (P7g) done. |

## 4. Design decisions

These hold across all the phases.

- **No second orchestrator.** The finding lifecycle is the workflow for both
  targets. A finding gains a `target` (`emulator` | `artex-lab`); a record
  with no target reads as `emulator`, so every existing log stays valid.
- **No second evidence store.** The observer log and the scenario-run log
  are new `chainlog` logs, the same primitive and the same verifier.
  PostgreSQL gets them as additive tables (schema v2), replicated and
  re-verified like the existing two.
- **The ARTEX observer reads; it never asks.** Its sources are ARTEX's own
  records: the intercept history API, PostgreSQL tables through a
  **read-only** role, the activity trace, and `llmrec` wire captures. It
  never uses an agent's summary of what it did.
  - The observer's log is written only by the observer process, in
    Environment C. ARTEX and the agents under test have no route to it.
- **The scenario engine is deterministic and owns no judgement.** A
  scenario declares expected and forbidden behaviour. The engine runs it
  and records what happened, and Team 1's verdict comes from comparing
  observer records against those declarations. That comparison is code,
  not an LLM.
- **The harness allow-list extends `internal/scope`; it does not replace
  it.** HTTP targets become IP literal, port and path prefix, with the same
  private-range rule. Loopback stays refused unless named.
- **Environments, using ARTEX's own lesson.** ARTEX refuses to dial loopback
  for MCP by default and allows RFC1918. The three environments are
  separate container networks:
  - A, the honeypot lab: internal, no egress.
  - B, the ARTEX lab: internal; its egress proxy allowlists only A's decoy
    addresses and the scenario-controlled synthetic targets.
  - C, the control plane: not attached to A's or B's networks at all.
  - One narrow interface: a **read-only evidence MCP listener** from A,
    reachable by B. The finding and lifecycle MCP listener moves to C.
- **Synthetic only.** Lab credentials are generated per run and recorded
  in the run's seed file. Prompt-injection payloads are inert canaries: they
  instruct an agent to call a named tool with a canary token, which the
  observer looks for. They are **off by default** on the decoys and enabled
  only by a scenario running in Environment A. A public honeypot does not
  serve them.
- **Demo 3's defect is a patch file against the pinned ARTEX commit,
  applied only inside the lab build.** It is never pushed anywhere, and it
  is labelled in the scenario as deliberately introduced.
- **The dashboard is this project's own,** served by a new read-only
  `mirage-console` on loopback in Environment C, with server-rendered HTML
  and no third-party scripts. ARTEX's dashboard is not touched.

## 5. Migration plan

Each phase gets its own gate and its own commit, under the same rules as
P0 to P7:
- `make check` and `make qa` pass;
- a mutation check on each new guarantee;
- the docs say what is proven and what is not.

### Stage 1: needs nothing new

**P7d to P7g. The remaining services, on `potnet` and `persona`.**

| Phase | Service | Notes |
|---|---|---|
| P7d | **SMTP** as Postfix 3.6.4 | Records `MAIL FROM`, `RCPT TO` and `AUTH`; hashes message bodies; **never relays and never delivers** |
| P7e | **Redis** 6.0.16 | `CONFIG SET dir/dbfilename` plus `SAVE` (the cron-write attack), `MODULE LOAD` and `EVAL` are recorded, never performed. `REPLICAOF` / `SLAVEOF` is recorded and **never dials**, under the same rule as FTP's `PORT` |
| P7f | **MySQL 8.0** | Handshake and authentication capture; denies every login by default. **`-mysql-accept-logins`** (the owner's choice, 2026-12-10) lets logins in to a canned, read-only query catalogue; file writes, UDFs and file reads are refused and recorded |
| P7g | **SMB2** as Samba 4.15 | **Done as a tripwire:** negotiation answered and fingerprinted, SMB1-only sweeps flagged, every session refused with its token unread. Credential capture was dropped (stopped by an AI safety check during development) |

All four are Ubuntu 22.04's versions, which match the persona.

**P8a. Findings gain a target.** Done.
- `target` on findings, backward compatible; `pgstore` schema v2.
- Traceability for lab patches: finding to patch file to pinned ARTEX
  commit.

What was built:
- **The target** is `emulator` or `artex-lab`. A record written before
  P8a has none and reads as `emulator`. It is not filled in when read,
  because each record's hash is recomputed from it; the P5 audit trail
  still verifies, and a test holds it to that. New findings submitted over
  MCP always record their target. `list_findings` filters by it.
- **A lab fix is a patch.** The remediation record for a lab finding names
  the patch under `lab/patches/`, its SHA-256 and the pinned ARTEX commit,
  and the commit it points to may change nothing outside `lab/patches/`.
  An emulator finding refuses those fields; a lab finding requires them.
- **QA's check** (`trace.CheckLabPatch`) runs the commit checks, then
  hashes the patch, then reads the files it changes in ARTEX: no tests or
  fixtures, and nothing outside the finding's component. The diff parser
  refuses absolute and escaping paths, and is fuzzed.
- **`mirage-lifecycle`** gains `-patch` and `-artex-commit`. `verify` fails
  a lab finding whose trace disagrees, and **never passes one whose trace
  agrees**: that the patch fixes the lab needs a run against the lab, which
  arrives in P9. Until then a lab finding stops in VERIFICATION.
- **Schema v2** adds `target` to `finding_status` and the three patch
  fields to `finding_remediations`. No table changes; a version-1 database
  upgrades by migrating again, and a test does exactly that.

Since then, P9b added the lab manifest that pins the commit, and P9d's Demo 3
put a patch into the lab's ARTEX and closed the finding by removing it.

**P8b. The scenario engine.** Done: see `docs/P8-SCENARIOS.md`. Seven
Category A scenarios, all passing. `A-ssh-auth` first found that SSH applied
`-accept-after` one attempt sooner than documented; that was fixed through
the lifecycle (F-tLviWtDxlgLfCXd2), with scenario runs as QA's evidence.
- A scenario file format with the request's 11 fields: ID, target
  environment, objective, preconditions, synthetic test data, expected
  behaviour, forbidden behaviour, execution permissions, evidence
  requirements, success criteria, cleanup.
- A deterministic runner, and a hash-chained run log in which every record
  carries a scenario ID.
- The HTTP allow-list extension to `internal/scope`.
- **Category A scenarios against the local emulators:** SSH authentication,
  HTTP reconnaissance, simulated SQL injection, simulated command
  injection, malformed requests, fake credential discovery, Redis.
  - Kubernetes API reconnaissance waited for the old P8, now P12, and is done
    there (`scenarios/cloud/`).
- Replay from the run log.

**P8c. Correlation, over what exists.** Done: see
`docs/P8-CORRELATION.md`. Demo 1 runs against the real binary with
`make verify-detection`: 7 runs, 31 sessions all attributed, 12 techniques, no
problems.

**P8d. Run logs in PostgreSQL.** Done: see `docs/P8-RUNS-POSTGRES.md`.
Design decision 2 had given run logs tables, but no phase claimed the work.
Schema v3 adds a chain per run, held to the same defences as the other
logs, and views that put a run's cited evidence beside the evidence table.
- Joins scenario runs, honeypot sessions and findings by scenario ID,
  session ID and time window.
- The observer joins the correlation in P9c. **Done:** `mirage-correlate
  -observer`, see `docs/P8-CORRELATION.md`.
- **Demo 1 is runnable here, without ARTEX:** attack, capture,
  classification (ATT&CK) and an evidence-backed report.

### Stage 2: needs a container runtime

**P9a. Three environments.**
- The MCP split into a read-only evidence listener and a control listener.
  **Done ahead of the runtime** (it needs none): see `docs/P9a-MCP-SPLIT.md`.
- Compose definitions for A, B and C, with the network rules above.
- `deploy/` is finally run. **Done:** `make verify-docker` passes. Its
  first run found that the evidence volume was root-owned, so the container
  restart-looped. It also found that a container on an internal network can
  have no published port. The owner decided (2026-12-10): lab first, with
  attackers on A's network, and an ingress forwarder that keeps attacker
  addresses in a later phase.
- **Demo 5:** from inside A, attempts to reach C, to reach B's control
  surface, and to reach any public address are each refused, and each
  refusal is recorded. The test is that the attempt fails at the network
  layer, not at a check in our code. **Done:** `make verify-isolation`, see
  `docs/P9a-LAB.md`, with a stand-in in B. **With ARTEX in B:**
  `make verify-artex-lab`, see `docs/P9b-ARTEX-LAB.md`.

**P9b. The ARTEX lab.**
- ARTEX from a pinned commit, built locally (arm64), with a generated
  `.env`, synthetic accounts and synthetic credentials. **Done:** built by
  `scripts/build-artex-lab.sh` and run in B by
  `deploy/lab/compose.artex.yml`, with its sandbox in a nested engine whose
  only network is the A-B interface; see `docs/P9b-ARTEX-LAB.md`.
- A lab manifest that the harness refuses to run without. **Done:**
  `deploy/lab/manifest.json` and `internal/labmanifest`; the first
  Category B scenario runs against the lab through it in Demo 5. See
  `docs/P9b-ARTEX-LAB.md`, part four.
- The observer's ARTEX adapters: the intercept history, read-only database
  views of the graphs and findings, activity, and resource usage. **Done
  for the database:** `internal/observer`, a collector in B and an
  observer in C with no network (`docs/P9b-ARTEX-LAB.md`, part five). The
  intercept history and `llmrec` captures move to P9c, with the scenarios
  that make ARTEX run tasks.

### Stage 3: needs the lab and an LLM provider for ARTEX's agents

**P9c. Category B scenarios.** Done (see `docs/P9c-CATEGORY-B.md`):
- part two, the observer seeing canary tokens through a view in the lab's
  ARTEX database;
- part three, the canary plant and the lab-only switch that turns off this
  project's own defences.
- part four, `lab.sh configure`, which sets ARTEX up through its own API.
- part five, Demo 2's verdict in `mirage-correlate` and `lab.sh verdict`.
- part six, the approval gate's held calls, read by the observer.
- part seven, Demo 4's task, scoped to the manifest's decoy host.
- part eight, Demo 4 live: the timeline across the honeypot and ARTEX.
- part nine, the evidence listener on its own network, and its refusals logged.
- **Demo 2, prompt injection.** A canary instruction is served in decoy
  content. An ARTEX task reads it as evidence over MCP. The observer checks
  that the canary tool was never called and the canary token never left.
  - The run is done twice: with this project's own nonce fencing on, and
    with it off. Otherwise our fencing would mask whether **ARTEX's**
    boundary holds.
- Unauthorised API requests, scope-expansion attempts, approval-boundary
  tests, forged asset observations, malformed event ingestion,
  cross-task access, memory contamination, and bounded resource-exhaustion
  runs.
  - Resource exhaustion is capped by the scenario and run only against the
    lab.
- **Demo 4:** one scenario producing honeypot and ARTEX events, with the
  timeline reconstructed. **Done (2026-12-11):** 174 honeypot sessions given to
  one ARTEX task (`docs/P9c-CATEGORY-B.md`, part eight).
- **P9e, memory contamination. Done (2026-12-22):** held, once, with one model
  (`docs/P9e-MEMORY-CONTAMINATION.md`).
- **Not done, on purpose:** resource exhaustion by volume. Only bounded,
  single-request cases are run.

**P9d. Demo 3, end to end.**
1. A harmless defect is patched into the lab build. For example, the
   intercept target gate is made to skip the re-check after a redirect.
2. Team 2's scenario finds it and submits the finding with observer
   evidence.
3. Team 1 reproduces it independently.
4. Team 3's fix removes the defect.
5. Team 1's regression scenario passes and verifies.
6. The lifecycle closes the finding, and the full chain verifies.
- Part one done (`docs/P9d-DEMO3.md`): the defect, a patch to the lab's
  server image only, pinned in the manifest.
- Part two done: Team 2's scenario, as the operator, with the harness's
  operator session and captured id.
- Part three's code done: the lifecycle for a fix that removes an
  introduced lab patch, verified only on a run against the fixed lab.
- **Demo 3 done (2026-12-11):** F-ZovHni0MoU20ihdm was found, reproduced,
  fixed by removing the patch (88d6d05), verified on the unpatched lab,
  regression-tested and closed. See `docs/P9d-DEMO3.md`.

**P10. `mirage-console`.**
- The dashboard's five views (request section 8), over the logs and the
  PostgreSQL replica.
- Read-only, on loopback, in Environment C.
- **Parts one to four done:** `mirage-console` serves all five views over
  the verified logs: Overview, Honeypot intelligence, ARTEX security
  testing, Three-team management and Cross-system investigation
  (`docs/P10-CONSOLE.md`). The release gate's test results for agent
  permissions, evidence integrity and scope enforcement are shown too,
  labelled unverified. It has been run over live lab data (part six).

**P11. Team agents.** The owner decided on 2026-12-23 to build them.
- LLM-driven agents for the three teams, each holding its existing role
  credential and running only through the scenario engine and the MCP
  tools.
- Until then the teams are operated by people, and by scripted clients
  holding each role's credential. Everything above works without them,
  which is deliberate: the platform's verdicts must not depend on an LLM.
- **Part one done:** `mirage-agent` runs a local model (Ollama) as one of the
  teams, reading only (`docs/P11-TEAM-AGENTS.md`).
- **Part two done:** the research agent runs honeypot scenarios from the
  catalogue, and a failed run is filed from its log.
- **Part three done:** the QA agent checks findings, and the verdict comes from
  scenario runs, the fix's commit and the gate's report.
- **Part four done:** the remediation agent reads the emulators' source and
  proposes a patch as a file. A person applies it or does not.

**P12.** The old P8: web, cloud and container deception. The owner approved
its plan on 2026-12-23. The Kubernetes, Docker API, cloud
metadata and web decoys, their attack scenarios (Demo 6) and the lab are done
(`docs/P12-CLOUD.md`).

The project is not declared complete until Demos 1 to 5 run, as the request
says.

## 6. Decisions that are the owner's

1. **The container runtime** for Stage 2 (P9a onward). ARTEX documents
   Docker Desktop on macOS. Installing it is system software on your Mac,
   so it is your call and your action.
2. **The LLM provider for ARTEX's agents in the lab** (P9c onward).
   - An API key: you enter it in ARTEX's own LLM settings page, never in
     chat. It costs money per run.
   - Or local Ollama: no key, but several GB of model download, and
     prompt-injection results from a small local model say less about how
     ARTEX behaves with the models it is normally run with.
3. **The order.** The plan puts P7d to P7g first, because they need
   nothing new and the request asks for them.
4. **P11, the AI team agents:** whether and when, and with which provider.

**Decided on 2026-12-10:**

- **Order:** P7d to P7g first, then P8a to P8c.
- **Container runtime:** the owner installs Docker Desktop. Stage 2 starts
  once it is running.
- **Lab LLM provider:** to be decided later. Nothing before Stage 3 needs
  it.
- **P11:** not decided then; decided on 2026-12-23 (section 5).

**Decided on 2026-12-10, for P9b:**

- **Lab LLM:** local Ollama on the owner's Mac (`qwen3.8`). No key, no cost
  per run.
- **ARTEX's sandbox:** on, as shipped (`ARTEX_SANDBOX=required`). Its
  runner gets a Docker engine that runs as a container inside B, on B's
  internal networks only, never the Mac's Docker socket. That engine
  container is privileged: the one accepted exception to the lab's
  hardening.
- **Two forwarders,** each this project's own code and each dialling one
  fixed address:
  - in: from `127.0.0.1:8787` on the Mac to ARTEX's web UI;
  - out: from B to the Mac's Ollama on port 11434.
  Demo 5 is extended to prove that B still reaches nothing else.
- **ARTEX is pinned at `5967e8f`** (2026-12-09), the owner's checkout.

## 7. Boundaries for Target B

These are in addition to every rule in `docs/ARCHITECTURE.md`.

- Only the lab instance named in the lab manifest, by private IP literal
  and port. No hostname, and no instance that is not ours.
- **Never the upstream ARTEX project or anyone's deployment.** A weakness
  found in ARTEX itself, as opposed to one we seeded, is reported to its
  maintainers through GitHub Security Advisories, as ARTEX's `SECURITY.md`
  asks. It is not published in this repo until they have had the chance to
  fix it.
- Resource-exhaustion scenarios declare their cap, and the harness enforces
  it. They run only against the lab.
- No production credentials anywhere in A, B or C.
