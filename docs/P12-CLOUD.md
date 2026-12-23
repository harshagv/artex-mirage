# P12: web, cloud and container deception

P12 adds what an attacker looks for once they are past the classic services:
an orchestrator, a container engine, a cloud's metadata, and the files that
leak their credentials. The owner approved the plan on 2026-12-23.

| Part | What it adds | State |
|---|---|---|
| **P12a** | A Kubernetes API server | **done** |
| P12b | A Docker Engine API left open | planned |
| P12c | A cloud metadata service | planned |
| P12d | Web decoys whose credentials the other services recognise | planned |
| P12e | Scenarios, correlation, the lab, and the website | planned |

The rules are P7's. Every service is off unless given a listen address,
runs on `internal/emulator/potnet`'s limits, and shares one persona.
**Nothing is executed, pulled, written or dialled.** Planted credentials are
generated for each installation, so none is in this repository.

## P12a: the Kubernetes API

```bash
./bin/deceptiond -kubernetes-addr 0.0.0.0:6443 -state-dir ./.state
```

It presents the API server of a one-node kubeadm cluster, Kubernetes 1.28.2
on the persona's Ubuntu 22.04 host. That is the last release in the apt
repository the project froze in 2023. A small billing application runs on it.

### The hole

`system:anonymous` is bound to `cluster-admin`, the documented mistake that
scanners look for. An attacker can:

- list pods, nodes and services, and read secrets;
- create pods, deployments and cron jobs;
- bind their own account to `cluster-admin`, get a token for it, and use it.

`-kubernetes-deny-anonymous` leaves that binding out. An anonymous client
then gets what a stock kubeadm cluster gives: `/version`, the health checks,
the `cluster-info` config map, and RBAC's refusals. Only a planted token gets
in, which makes any use of one a strong signal.

### What is planted

Three secrets in the `prod` namespace, generated once and kept in
`-state-dir/kubernetes-identity.pem` (0600):

| Secret | Contents |
|---|---|
| `ci-deployer-token` | A signed service account token with `cluster-admin` |
| `billing-db-credentials` | A database host, user and password |
| `registry-credentials` | A Docker registry login |

The token is a real RS256 token. When it comes back, from anywhere, the
signature proves it was read from this installation, and the record says
`issued_here`. The other two are not yet recognised by the other emulators.
That is P12d.

### What happens to what an attacker creates

- It is kept in memory **for their address only**. They see it when they look
  again, and no other source does.
- A created pod is scheduled, then waits for its image, then shows
  `ImagePullBackOff` for good. That is what a cluster with no way out does
  with any image, so nothing has to run.
- `exec`, `attach`, `port-forward`, `logs` and `proxy` answer
  `remote error: tls: internal error`. A real cluster does this when its
  kubelet's certificate was never approved: the node is ready, pods run, and
  nothing that goes through the kubelet works.
- Bounded at 32 objects for a source, 1,024 and 8 MiB in all, and 24 hours.

### What is recorded

Each request, before it is answered: the line, user, verb, resource, headers,
and the body's hash and first 4 KiB. A protobuf body is recorded as the JSON
it stands for. Also:

- **`auth.attempt`**, once for each credential on a connection. A token from
  elsewhere is kept, as an offered password is. A planted one is kept only as
  its hash. Client certificates and basic auth are recorded too.
- **`request.denied`**, for each thing asked for and not done:

| Reason | ATT&CK |
|---|---|
| `k8s_deploy_container`, with images, commands and mounts | T1610 Deploy Container |
| `k8s_host_escape`: privileged, host PID or IPC, a host path, a dangerous capability | T1611 Escape to Host |
| `k8s_job`, with the schedule | T1053.007 Container Orchestration Job |
| `k8s_exec`, with the command | T1609 Container Administration Command |
| `k8s_rbac_write`, with the role and who gets it | T1098.006 Additional Container Cluster Roles |
| `k8s_token_request` | T1528 Steal Application Access Token |
| `k8s_port_forward` | T1572 Protocol Tunneling, T1090 Proxy |
| `k8s_proxy_not_dialed` | T1090 Proxy |
| `k8s_delete`, `k8s_write` | none: not a technique by itself |

An attempt RBAC refused is recorded the same way. Reading secrets maps to
T1552.007, reading roles or asking "what may I do" to T1069, listing anything
else to T1613, and using a token to T1550.001.

### Decisions

- **It is served by Go's `net/http`,** which the web emulator avoids. The real
  API server is a Go `net/http` server, so malformed requests, HTTP/2 and
  plain HTTP on the TLS port are answered by the same code. A test fails the
  build if the package uses that library, or anything else, to reach out.
- **The library runs on a bounded connection.** `potnet.Session.Conn` charges
  its reads to the input budget. A library that clears a deadline gets the
  session's own back. Writing it also closed a small gap in `ReadWithin`,
  which could give time back to a session that had been told to end.
- **RBAC is evaluated, not faked.** The bindings an attacker creates are
  honoured for them, so a backdoor account works as it would.
- **The version's strings are Kubernetes' own.** Error texts, the order of
  the checks, certificate shapes and protobuf field numbers were taken from
  the v1.28.2 source, which is Apache-2.0.

### Verified

- **Tests over real TLS**, HTTP/1.1 and HTTP/2, under `-race`.
- **`FuzzAnswer`** sends arbitrary requests, each twice, so the second meets
  what the first left behind. **`FuzzDecodeProto`** and **`FuzzParseLine`**
  cover the two parsers. All are in `make fuzz`.
- **Planted bugs.** 34 were tried. 33 are caught, three of them by tests added
  after they first survived: one source seeing another's changes, the hard
  request limit, and a close recorded before the last request. The one that
  survives removes the body limit, which the connection's input budget still
  bounds.
- **Run on Linux with 4 CPUs too,** where the race detector caught what the
  development host did not: `net/http`'s HTTP/2 reader could still be running
  while the close record read the connection's byte count. Fixed in `potnet`,
  with a test that fails on the old code.
- **Driven with the real `kubectl` 1.36.1** against the built binary: `get`,
  `create`, `apply`, `run`, `exec`, `logs`, `port-forward`, `cp`, `scale`,
  `rollout restart`, `delete`, `auth can-i --list`, `auth whoami`, `create
  token`, and then the planted token after a restart with anonymous denied.
  It found two gaps, both fixed: `kubectl` sends typed objects as protobuf,
  and it asks for an OpenAPI schema before `create -f`.

### Not verified, and known differences

- **Realism against a real cluster: not measured.** It was written from the
  source and checked with a real client, not compared with a real server.
- YAML bodies are refused with 415, where a real server accepts them. What
  their text plainly says (`privileged: true`, `hostPath`) is still recorded.
  `kubectl` converts YAML itself, so this shows only to other clients.
- A deployment an attacker creates never gets pods.
- Requests are read up to 64 KiB, where a real server takes 3 MiB.
- `/metrics` and `/openapi/v2` answer 404, `managedFields` are absent, table
  columns have no descriptions, and strategic merge patches replace lists.
- Watches send what is there and then nothing.
- All clients behind one address share what they create.
- The server's certificate runs out 268 days after the first start, as an
  unrenewed kubeadm cluster's would. Deleting the identity file makes a new
  one, and forgets every planted credential with it.
