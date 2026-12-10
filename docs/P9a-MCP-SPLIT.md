# P9a, part one: the MCP split

The adversarial plan (`docs/P8-ADVERSARIAL-PLAN.md`, section 4) puts three
environments on separate networks:

- A, the honeypot lab;
- B, the ARTEX lab;
- C, the control plane.

Only one narrow interface crosses between them: a **read-only evidence
listener** that B can reach. Until now there was one MCP endpoint, and with
`-findings-path` it served the finding lifecycle to the same callers ARTEX
uses. So the read path ARTEX needs and the control plane were one endpoint.

This half of P9a needs no container runtime, so it is done ahead of the
compose environments and Demo 5.

## Two listeners

| Listener | Flag | Token | Tools |
|---|---|---|---|
| evidence | `-mcp-addr` | `MIRAGE_MCP_TOKEN` | `list_sessions`, `get_session`, `verify_evidence`, `map_attack` |
| control | `-control-addr` | `MIRAGE_CONTROL_TOKEN` | `list_findings`, `get_finding`, `submit_finding`, `advance_finding`, `verify_evidence`, `map_attack` |

```bash
export MIRAGE_MCP_TOKEN="$(openssl rand -hex 32)"
export MIRAGE_CONTROL_TOKEN="$(openssl rand -hex 32)"
./bin/deceptiond -ssh-addr 127.0.0.1:2222 -state-dir ./.state \
  -mcp-addr 127.0.0.1:8822 \
  -control-addr 127.0.0.1:8823 -findings-path ./.state/findings.jsonl \
  -agents-file ./.state/agents.json
```

Point ARTEX at the evidence listener with the evidence token. Point the team
agents and `mirage-lifecycle -mcp` at the control listener. ARTEX is never
given the control listener's address or token.

## Two checks, both required

**A listener's surface** is what that endpoint will do for anyone.
**A credential's role** is what that caller may do. A tool runs only if
both allow it. The surface is checked first, so a finding tool called on the
evidence listener is refused even to the operator. That refusal is logged at
WARN with the agent's identity: on the evidence listener it means something
on the ARTEX side reached for the control plane. `tools/list` applies both
filters, so neither listener advertises a tool it will refuse.

## Refused at startup

`deceptiond` refuses each of these at startup, before it opens any log or
listener:

- `-findings-path` without `-control-addr`. Before P9a this put the finding
  tools on the evidence listener. It is now an error, not a silent change,
  so an old command line cannot quietly lose its finding tools or keep them
  in the wrong place.
- `-control-addr` without `-findings-path`.
- **One address for both listeners**, including the same port when either
  host is a wildcard.
- **A missing or blank token** for either listener.
- **The same token for both.** This holds even when the evidence listener is
  off, because ARTEX may hold that token from another run. Surrounding
  whitespace is ignored when comparing.

The MCP package enforces the surface itself, as well. It will not build an
evidence surface with a finding store, or a control surface without one.

`deceptiond -verify E -findings-path F` is an offline check and runs no
listener, so it is unaffected.

## Checked

**Tests:**

- `internal/mcp/surface_test.go`:
  - each listener advertises and serves only its tools, to every role, and
    the two listeners together cover every tool;
  - the evidence listener refuses finding tools to every role and logs the
    attempt;
  - the control listener runs the lifecycle;
  - the evidence token gets a 401 on the control listener;
  - a surface cannot be built with the wrong store.
- `cmd/deceptiond/listeners_test.go`:
  - every refused configuration above;
  - the listeners `deceptiond` actually builds, called over HTTP.

**On the real binary, on loopback, with throwaway tokens:**

- The evidence listener listed four tools, and refused `submit_finding`
  with a logged warning.
- The control listener listed the finding tools, and refused
  `list_sessions`.
- The evidence token got a 401 on the control listener.
- Both misconfigurations refused to start.
- Neither token appeared in the log.

**17 mutants, all caught.** They covered:

- the surface tables;
- the listing and dispatch checks;
- the store rules in `NewServer`;
- each startup refusal, including wildcard collisions and the
  whitespace-trimmed token comparison;
- the wiring: the evidence listener built as the combined surface, and the
  control listener given the evidence token;
- the refusal log line.

The wiring was untested at first: building the evidence listener with every
tool would have passed every unit test. `buildListeners` was moved out of
`main` so that a test can call the handlers it builds.

## Still to do in P9a

- The compose definitions for A, B and C.
- Actually running `deploy/`.
- Demo 5.

All three need a container runtime. In the compose files the split becomes
a network rule: the evidence listener is attached to B's network, and the
control listener only to C's.
