# Integrating with ARTEX

This subsystem is a standalone service. It does not import ARTEX code, which
keeps it clear of ARTEX's AGPL-3.0 and lets it be reviewed, tested and released
on its own.

## There is no ARTEX REST API to integrate over

Worth stating plainly, because it is the first assumption anyone makes.
`BaaRai/ARTEX` exposes almost no public HTTP surface. Enumerating route
registrations in `server/` yields only:

```
/                      /api/"               GET /api/auth/untagged
GET /api/leak          GET /api/untagged/{id}
/api/v1/deploy         /api/v1/estate
```

Those are panel and deployment endpoints, not an integration surface. There is
no documented endpoint for submitting findings or querying tasks.

## MCP is the supported extension point

ARTEX's documented way to reach an external tool is **MCP**, and ARTEX is the
**client**. From `mcphttp/client.go`:

> Package mcphttp contains remote Streamable HTTP and legacy SSE MCP clients.
> It implements the MCP "Streamable HTTP" transport: JSON-RPC over HTTP POST,
> with the server free to answer either as application/json or a
> text/event-stream (SSE) carrying the response.

So the integration direction is fixed: **this service exposes an MCP server;
ARTEX connects to it.** Four consequences fall out of ARTEX's own code, and the
P1 server is built to them:

| Constraint | Where it comes from | What it means here |
|---|---|---|
| Tools are namespaced `mcp__server__tool` | `mcphttp` ToolName | Tool names must be stable; they become part of ARTEX's prompt surface |
| Auth is an `Authorization` header from the MCP row's env map | `mcphttp` package doc | Accept `Authorization: Bearer <token>`; no other scheme |
| Responses are size-capped, and a remote MCP server is treated as untrusted | `mcpMaxRPCBytes`, "A remote MCP server is untrusted" | Keep responses small and paginated. Never assume ARTEX will accept a large blob |
| **Loopback is refused by default** | `mcphttp/ssrf.go` | See below — this bites during local development |

## The loopback problem

`mcphttp/ssrf.go` guards configured MCP URLs the way ARTEX guards webhook
delivery:

> a configured URL cannot silently reach loopback, link-local or the cloud
> metadata endpoint. A local MCP server is a legitimate setup, hence the
> explicit opt-out rather than a hardcoded allowance. The opt-out covers
> loopback only: metadata and link-local addresses stay refused.

Practical upshot, in order of preference:

1. **Bind on an RFC1918 address.** ARTEX allows those by default — the comment
   is explicit that "RFC1918 ranges are intentionally allowed: LAN MCP servers
   are a normal deployment". A Docker bridge address or a LAN address works
   with no ARTEX configuration change.
2. **Use ARTEX's loopback opt-out** if you must run on `127.0.0.1`. It exists
   precisely for this, but it is a deliberate relaxation of a defence, so
   prefer option 1.
3. Never expect link-local or metadata addresses to work. They stay refused,
   and should.

## Tool surface (P1, not yet built)

Planned, deliberately read-mostly. The honeypot is the authority on what it
observed; ARTEX is a consumer.

| Tool | Direction | Purpose |
|---|---|---|
| `list_sessions` | read | paginated session summaries |
| `get_session` | read | one session's events |
| `verify_evidence` | read | chain integrity for a range |
| `list_findings` | read | findings raised against the emulator |
| `submit_finding` | write | Team 2 lodges a structured finding |

`submit_finding` is the only writer, and it writes a finding record — never
emulator code or test files. That boundary is the point: see the capability
model in [ARCHITECTURE.md](ARCHITECTURE.md).

## What ARTEX gives us for free

Nothing is copied, but two things are worth reading before P1:

- `sandbox/artexpot_regression_test.go` documents the artifact classes that the
  **ArtexPot** research (NebuSec, November 2026) used to reach code execution
  inside an autonomous pentest agent: a cloned repository, an archive, a
  pickle, a `.pth` file, a package install and a vendored SDK. That is a
  ready-made checklist of what a deception service must never hand back to an
  agent that scrapes it.
- `knowledge/data/attack.json` is a MITRE ATT&CK corpus. P1 maps observations
  to technique IDs; the mapping table should agree with that file's IDs rather
  than inventing its own.
