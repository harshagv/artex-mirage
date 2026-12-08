# artex-mirage

A honeypot and cyber deception subsystem that reports to [ARTEX][artex] over
MCP. Defensive: it emulates services, records what reaches them, and executes
nothing.

**Status: P0.** One emulator (SSH), the observation model, and a hash-chained
evidence log. The MCP server and the three-team agent lifecycle are P1-P5; see
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the phase plan and for an
honest table of what is and is not yet proven.

> **This is a honeypot.** Credentials offered to it are recorded verbatim,
> because the credentials an attacker tries are the intelligence. The evidence
> log is therefore a credential store: it is written `0600`, and you should
> never point a real user or service at this software.

## Quick start

```bash
make check
```

That is the gate: `gofmt`, `go vet`, and the full suite under `-race`. It needs
no Docker and no network.

Run it bound to loopback, never accepting authentication:

```bash
make run-local
```

Then from another terminal:

```bash
ssh -p 2222 -o StrictHostKeyChecking=no root@127.0.0.1
```

Every attempt lands in `./.state/evidence.jsonl`. Check the chain:

```bash
./bin/deceptiond -verify ./.state/evidence.jsonl
```

To let a client reach a shell and record what it types, accept credentials
after three failures:

```bash
./bin/deceptiond -ssh-addr 127.0.0.1:2222 -state-dir ./.state -accept-after 3
```

### Serving the evidence to ARTEX over MCP

The MCP endpoint is off unless `-mcp-addr` is given, and it will not run
without a token. The token comes only from the environment — never a flag,
because command lines are readable through `ps`:

```bash
export MIRAGE_MCP_TOKEN="$(openssl rand -hex 32)"
```

```bash
./bin/deceptiond -ssh-addr 127.0.0.1:2222 -mcp-addr 127.0.0.1:8822 -state-dir ./.state -head-file ./.state/head.json -accept-creds 'admin:Autumn2026'
```

Then drive the handshake the way ARTEX does:

```bash
curl -s -X POST http://127.0.0.1:8822/mcp -H "Authorization: Bearer $MIRAGE_MCP_TOKEN" -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"artex","version":"0"}}}'
```

Note the warning it logs on a loopback bind: **ARTEX's SSRF guard refuses
loopback MCP URLs by default**, so a real ARTEX instance needs an RFC1918
address here. Loopback is for your own `curl`.

Everything the tools return is attacker-authored, so it arrives wrapped in a
nonce-fenced untrusted-data block. See
[docs/ARTEX-INTEGRATION.md](docs/ARTEX-INTEGRATION.md).

### Detecting a rewritten evidence log

The hash chain catches edits, deletions and reordering. It cannot catch a
rewrite of the whole file, because the head hash lives in that same file. So
export the head and check against it:

```bash
./bin/deceptiond -verify ./.state/evidence.jsonl -check-head ./.state/head.json
```

With `-head-file` the daemon exports the head on start, every 30s, and at
shutdown. **That only helps if the head leaves the host** — on the same disk,
writable by the same user, it is a speed bump.

### If `go` commands fail with "modules disabled"

This environment sets `GO111MODULE=off` globally. The `Makefile` pins it to
`on`, so prefer `make` over bare `go` commands, or export it yourself.

## What it actually does

| | |
|---|---|
| **Protocol** | SSH, via `golang.org/x/crypto/ssh`. Presents an OpenSSH identification string and a persistent ed25519 host key |
| **Auth** | Records every password and public key offered. Public keys are never accepted. Passwords accept on configured credentials or after N failures |
| **Sessions** | `exec` and `shell`. Shell input is recorded line by line and answered from a fixed table |
| **Refused** | Non-`session` channels (no port forwarding, ever) and `subsystem` requests such as `sftp` |
| **Limits** | Per connection: session duration, total input bytes, bytes per line, concurrent connections. Hitting one is recorded |
| **Evidence** | Append-only JSONL, SHA-256 chained, `fsync` per record, `0600` |
| **MCP (P1)** | Streamable HTTP, bearer token required, three read-only tools, session ids enforced and revocable |
| **Integrity (P1)** | Chain head exportable to a separate file; `-check-head` detects a full rewrite or truncation |
| **Fidelity** | Non-UTF-8 bytes are kept losslessly in a `<key>_raw_b64` companion entry, inside the hashed record |

## The one guarantee worth stating

The emulator never executes anything a client sends. There is no path from
input to a process, and that is enforced rather than intended:

```bash
go test ./internal/emulator/sshpot/ -run 'NoForbidden|NoDynamic' -v
```

`TestNoForbiddenImportsInModule` parses every non-test file and fails on
`os/exec`, `syscall`, `plugin`, `net/http/cgi` or `os/user`. It has been
checked against an injected, *compiling* violation — not just observed to pass.
The single exception, `syscall` in `cmd/deceptiond` for `SIGTERM`, is listed
with its reason and does not whitelist anything else.

## Fuzzing

```bash
make fuzz               # 30s per target
FUZZTIME=5m make fuzz
```

Six targets. The shell and the SSH request payload parsers are the first code
attacker bytes reach, so a panic there is a remote crash. `FuzzFence` and
`FuzzFenceJSON` assert that no payload can close the untrusted-data block
early. `FuzzPreserveRawBytes` and `FuzzAppendPreservesBytes` assert that
recorded bytes come back unchanged — the second of those found a real defect.

**Reading the output.** The exec count is not comparable between runs. Go caches
each target's corpus and reuses it, so a run starts from whatever the last one
found. Measured on `FuzzFenceJSON` at a 10s budget: 760k execs from a 4-entry
corpus, 722k from 106 entries, 410k from 133 — the rate falls as the corpus
grows, with wide run-to-run variance either way.

The engine also prints `0/sec` snapshots mid-run, which look like a hang and
are not one: the exec count plateaus for seconds and then resumes. I could not
establish why, and it is *not* baseline-coverage gathering — that completes at
elapsed 0s even with a 250-entry corpus. Read a plateau as normal, and the
absolute counts as a floor rather than a benchmark. For a number you can
compare against another clean run:

```bash
make fuzz-reset
```

That discards the accumulated corpus, which is a real cost — those inputs are
the interesting ones found so far.

`FuzzAppendPreservesBytes` fsyncs a file per execution, so it manages thousands
where the others manage millions. That is why `FuzzPreserveRawBytes` exists: it
covers the same logic as a pure function and carries the throughput.

## Container isolation is designed, not yet verified

`deploy/` describes a distroless nonroot image, read-only rootfs, all
capabilities dropped, `no-new-privileges`, pid/memory/cpu caps, and an
`internal: true` network with no route off the host.

**None of it has been run.** Docker is not installed on the development host.
Until `make verify-docker` passes, treat the container boundary as intent. The
emulator's own safety does not depend on it — it executes nothing, enforced by
test — but a honeypot should not run on one layer.

## Layout

```
cmd/deceptiond/            daemon, -verify and -check-head modes
internal/event/            observation model (no verdict fields, deliberately)
internal/evidence/         append-only hash-chained log, reader, head export
internal/emulator/sshpot/  the SSH emulator
internal/mcp/              MCP server ARTEX connects to, and the data fence
deploy/                    Dockerfile + compose isolation posture (unverified)
docs/ARCHITECTURE.md       design, safety argument, proven/unproven table
docs/ARTEX-INTEGRATION.md  the MCP contract, and why there is no REST API
```

## Licence

Apache-2.0. Nothing here is derived from ARTEX, which is AGPL-3.0; this service
talks to it over MCP and imports none of its code.

[artex]: https://github.com/BaaRai/ARTEX
