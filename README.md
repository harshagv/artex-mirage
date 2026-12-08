# artex-deception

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

### If `go` commands fail with "modules disabled"

This environment sets `GO111MODULE=off` globally. The `Makefile` pins it to
`on`, so prefer `make` over bare `go` commands, or export it yourself.

## What P0 actually does

| | |
|---|---|
| **Protocol** | SSH, via `golang.org/x/crypto/ssh`. Presents an OpenSSH identification string and a persistent ed25519 host key |
| **Auth** | Records every password and public key offered. Public keys are never accepted. Passwords accept on configured credentials or after N failures |
| **Sessions** | `exec` and `shell`. Shell input is recorded line by line and answered from a fixed table |
| **Refused** | Non-`session` channels (no port forwarding, ever) and `subsystem` requests such as `sftp` |
| **Limits** | Per connection: session duration, total input bytes, bytes per line, concurrent connections. Hitting one is recorded |
| **Evidence** | Append-only JSONL, SHA-256 chained, `fsync` per record, `0600` |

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

The shell and the SSH request payload parsers are the first code attacker bytes
reach, so a panic there is a remote crash.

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
cmd/deceptiond/            daemon and -verify mode
internal/event/            observation model (no verdict fields, deliberately)
internal/evidence/         append-only hash-chained log
internal/emulator/sshpot/  the SSH emulator
deploy/                    Dockerfile + compose isolation posture (unverified)
docs/ARCHITECTURE.md       design, safety argument, proven/unproven table
docs/ARTEX-INTEGRATION.md  the MCP contract, and why there is no REST API
```

## Licence

Apache-2.0. Nothing here is derived from ARTEX, which is AGPL-3.0; this service
talks to it over MCP and imports none of its code.

[artex]: https://github.com/BaaRai/ARTEX
