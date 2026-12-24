# P12: web, cloud and container deception

P12 adds what an attacker looks for once they are past the classic services:
an orchestrator, a container engine, a cloud's metadata, and the files that
leak their credentials. The owner approved the plan on 2026-12-23.

| Part | What it adds | State |
|---|---|---|
| **P12a** | A Kubernetes API server | **done** |
| **P12b** | A Docker Engine API left open | **done** |
| **P12c** | A cloud metadata service | **done** |
| **P12d** | Web decoys whose credentials the other services recognise | **done** |
| **P12e** | Attack scenarios, reports that follow a planted credential, the lab | **done** |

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
`issued_here`. All three are recognised on any service: see P12d.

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

- **Compared with a real API server**: see "Compared with the real servers",
  below. That server had no controller manager, scheduler or kubelet, so what
  those would add to an object is still from the source, not measured.
- `managedFields` are absent. Some answers are short enough without them to be
  sent with a length, where a real server sends them in chunks.
- YAML is not spoken. A YAML body is refused with 415 and an answer is always
  JSON, where a real server takes and gives both. What a body's text plainly
  says (`privileged: true`, `hostPath`) is still recorded. `kubectl` converts
  YAML itself, so this shows only to other clients.
- The lists of APIs are not given as protobuf, or in the aggregated form.
- There are no leases or endpoint slices, `/metrics` answers 404, and the
  OpenAPI v3 schema is partial. The v2 one is a real server's.
- A pod can be changed in ways a real server refuses, and a claim can be deleted
  while it is in use.
- A deployment an attacker creates never gets pods.
- Requests are read up to 64 KiB, where a real server takes 3 MiB.
- Watches send what is there and then nothing.
- All clients behind one address share what they create.
- The server's certificate runs out 268 days after the first start, as an
  unrenewed kubeadm cluster's would. Deleting the identity file makes a new
  one, and forgets every planted credential with it.

## P12b: the Docker API

```bash
./bin/deceptiond -docker-addr 0.0.0.0:2375 -state-dir ./.state
```

It presents a Docker Engine whose API was left open on the plaintext port. It
is version 24.0.7 (API 1.43), as Ubuntu 22.04's own `docker.io` package
installs it, on the persona's host. A small reporting application runs on it.

### The hole

There is no login: whoever reaches the port has the host. Unlike the
Kubernetes decoy, **everything appears to work**, because an attacker who is
told "yes" shows what they came to do:

- `docker run` creates, starts and attaches. `docker ps` then shows it "Up".
- Simple commands (`id`, `cat /etc/passwd`, `ls`, `ps` and so on) are answered
  from a fixed table, and the container ends as it would.
- With the host's disk mounted, `chroot /mnt` and reads below the mount answer
  as the host.
- A shell, by `run -it`, `exec -it` or a script on standard input, takes
  typed lines and answers from the same table.
- A pull shows layers arriving. A build answers each step as done.

### What is planted

Three credentials, generated once and kept in
`-state-dir/docker-identity.json` (0600). They are where `docker inspect`
shows them:

| Container | Contents |
|---|---|
| `reports-db`, `billing-reports` | A PostgreSQL password |
| `billing-reports` | An SMTP password |
| `ci-runner` | A GitLab runner token; the container also has the engine's socket |

They are recognised on any service: see P12d.

### What happens to what an attacker creates

It is a record in memory, **for their address only**. A source keeps at most
32 containers, 32 images, 64 exec instances, 16 networks and 32 volumes. All
sources together keep at most 1,024 addresses and 32 MiB, for 24 hours. The
planted containers can be stopped and deleted, for that source alone.

### What is recorded

Each request, before it is answered, with the body's hash and first 4 KiB.
Also:

- **`session.exec`**, for each line typed into a container, up to 250.
- **`file.upload`**, for each file in a `docker cp`, a build context or a
  loaded image: name, size, mode and SHA-256. The content is dropped.
- **`request.denied`**, for each thing asked for and not done:

| Reason | ATT&CK |
|---|---|
| `docker_deploy_container`, `docker_start_container`, with the image, command and mounts | T1610 Deploy Container |
| `docker_host_escape`: privileged, a host namespace, a host path, a device, a dangerous capability | T1611 Escape to Host |
| `docker_exec`, with the command | T1609 Container Administration Command |
| `docker_image_build`, with the Dockerfile and its commands | T1612 Build Image on Host |
| `docker_image_pull`, `docker_image_load`, `docker_image_import` | T1105 Ingress Tool Transfer |
| `docker_image_commit`, `docker_image_push` | T1525 Implant Internal Image |
| `docker_stop_container` | T1489 Service Stop |
| `docker_delete`, `docker_write`, `docker_registry_login`, `docker_swarm_init`, `docker_swarm_join` | none: not a technique by itself |

"Denied" is the platform's word for "not done". Here the attacker was told it
was. Reading a container's configuration maps to T1552.007 and T1613, its logs
to T1552.007, copying files out to T1005, and listing anything to T1613.

A registry login may be another victim's, so its password is kept only as a
hash. The user and the registry are kept.

### Decisions

- **It shares its HTTP serving with the Kubernetes emulator.** Both real
  servers are Go `net/http` servers. The bounded connection, the request limit
  and the records of malformed requests moved out of `k8spot` into
  `internal/emulator/netweb`, with tests of their own. `k8spot`'s tests pass on
  it with no assertion changed.
- **A command the table does not know says nothing.** A container started with
  one stays "Up", as a miner would. A line of several commands ends if each of
  them would.
- **Digests and layers are this installation's own,** derived from its seed.
- **The engine's own words.** Error texts, field order and header order were
  taken from the v24.0.7 source, which is Apache-2.0.

### Verified

- **Tests over real TCP** under `-race`, including the streams that leave HTTP
  behind.
- **`FuzzAnswer`** sends arbitrary requests and then checks every list still
  answers. **`FuzzCommand`** does so for typed lines. Both are in `make fuzz`.
- **Planted bugs.** 53 were tried. 51 are caught, nine of them by tests added
  after they first survived. The two that survive remove a limit that another
  one still backs: the part of a Dockerfile that is kept, and the check that
  ends a stream with its session, whose connection ends anyway.
- **Driven with the real `docker` CLI 29.10.1** and `DOCKER_API_VERSION=1.43`:
  `run`, `run -it` from a terminal, `exec`, `attach`, `logs`, `top`, `stats`,
  `build`, `cp`, `commit`, `push`, `pull`, `save`, `load`, `network`, `volume`,
  `system df`, `swarm join` and the rest of a container's life. It found several
  gaps, all fixed. The worst were a `run` whose JSON was refused, and a
  `sh -c 'exit'` that never ended.

### Not verified, and known differences

- **Compared with a real 24.0.7**: see "Compared with the real servers", below.
  That one was Docker's own build on Alpine, and the decoy is Ubuntu's package,
  so their version strings differ and Ubuntu's are still not measured.
- `/_ping` says `Builder-Version: 1`, where the real one says 2. It is
  deliberate: it makes a client build the old way, which the decoy can record.
- `top` does not follow the format it is asked for.
- Docker 29's client asks for API 1.44 or later and refuses this daemon, as it
  refuses a real 24.0.7.
- The digest of a pulled image is not the one Docker Hub has. Anyone who
  compares them can tell.
- A line with a pipe, a redirect or a variable gives no output.
- A change is not seen by a later command: a file copied in or written is not
  there to `ls`. An installed program is not found by a shell.
- Containers stop at once, where a real one may take ten seconds. A container
  with `--restart always` whose command ends is not started again.
- `docker events` is silent, `docker search` finds nothing, and pushes and
  swarm joins fail.
- JSON bodies are read up to 64 KiB. A connection's whole input is bounded at
  8 MiB, so a larger image or build context is cut, and recorded as cut.
- All clients behind one address share what they create.

## P12c: the cloud metadata service

```bash
./bin/deceptiond -metadata-addr 0.0.0.0:8169 -state-dir ./.state
```

On a cloud machine, software asks a fixed address, 169.254.169.254, who it is
and for the keys of its role. Attackers ask it too, often through a web
application that fetches any URL it is given (SSRF). This presents Amazon
EC2's service, for the persona's host.

### Where it listens

**Never on the real address.** On a cloud machine, that would hand made-up keys
to the machine's own software. The emulator refuses to start on any link-local
address, on the addresses of real services that are not link-local (EC2's and
Google's over IPv6, Alibaba's, Azure's host), and on a host name. The research
harness's refusal to connect to 169.254.169.254 is unchanged.

So an attacker finds it as an open port, from the web bait's settings file, or
through the web bait's SSRF (P12d).

### The hole

By default no session token is needed (IMDSv1), which is what a simple SSRF
relies on. `-metadata-require-token` answers as an instance set to IMDSv2 only:
a read needs a token, a token needs a `PUT` with a header, and none is given to
a request that came through a proxy (`X-Forwarded-For`).

### What is planted

Everything derives from a seed made once and kept in
`-state-dir/metadata-identity.json` (0600):

| Where | Contents |
|---|---|
| `iam/security-credentials/billing-prod-node` | The role's temporary keys, which change every six hours |
| `identity-credentials/.../ec2-instance` | The instance's own keys, likewise |
| `user-data` | A boot script with a registry password and a MySQL backup password |

The keys are made up and open nothing. The account number inside a key id is
the one in the ARNs, since there are tools that read it. The passwords are
recognised on any service: see P12d.

### What is recorded

Each request, before it is answered: its line and headers, the body's hash and
first 1 KiB, and:

| Field | Meaning |
|---|---|
| `cloud` | Which cloud's service it was meant for: AWS, Google, Azure, DigitalOcean, Oracle, OpenStack or Alibaba |
| `asks_for` | `credentials`, `user_data`, `session_token`, `network`, `identity` or `instance` |
| `session_token` | `none`, `valid`, `expired` or `invalid` |
| `access_key_id` | The key that was given out, to look for elsewhere |

Only EC2's paths are answered. The others get the 404 a real EC2 instance
gives, and are still recorded for what they are.

| What | ATT&CK |
|---|---|
| Asking for credentials or user data, on any cloud | T1552.005 Cloud Instance Metadata API |
| Asking about its network | T1016 System Network Configuration Discovery |
| Asking anything else about the instance | T1082 System Information Discovery |
| `metadata_proxy_request`: a request for another host, or `CONNECT` | T1090 Proxy |
| `metadata_token_required`, `metadata_token_invalid`, `metadata_token_expired`, `metadata_token_via_proxy` | none: not a technique by itself |

A request that takes it for a proxy is answered from here. Nothing is dialled.

### Decisions

- **EC2's service only.** One host is in one cloud. Answering for several
  would give it away.
- **Shared code.** `internal/cloudmeta` reads a request for both the emulator
  and the ATT&CK mapping. The seed file moved out of `dockerpot` into
  `internal/emulator/seed`; its format is the same, so an existing one works.
- **The refusals of malformed requests are in the service's own form.**
  `netweb` gives Go's by default, which is right for Kubernetes and Docker
  only.
- The Docker emulator now calls the host's interface `ens5`, as an EC2
  instance does.

### Verified

- **Tests over real TCP** under `-race`: the answers byte for byte, every
  listed path, tokens, records, and the addresses it refuses.
- **`FuzzAnswer`** asks both settings for arbitrary paths, and checks that
  nothing is read without a token where one is needed. **`FuzzParseLine`**
  covers the reading of requests. Both are in `make fuzz`.
- **Planted bugs.** 50 were tried. 48 are caught, four of them by tests added
  after they first survived. The two that survive change nothing that can be
  seen: the connection ends after one request anyway, and `net/http` ignores
  how much of a refusal was written.
- **Driven with `curl`** against the built binary, in both settings.

### Not verified, and known differences

- **Realism against a real instance: not measured.** It was written from AWS's
  documentation and its open-source mock (`amazon-ec2-metadata-mock`), and
  tried with `curl`. No AWS client was tried: none on the development host
  runs there.
- The signatures of the identity document are random bytes, and verify as
  nothing. The keys fail at AWS, which a thief finds out at the first use.
- The account number is random. It may be a real customer's.
- The real service limits how fast it answers, and this one does not. How it
  words a malformed request is a guess.
- The persona's kernel is Ubuntu's generic one, where an EC2 image has an
  `-aws` one.

## P12d: the web bait, and planted credentials recognised

```bash
./bin/deceptiond -http-addr 0.0.0.0:8080 -http-bait -state-dir ./.state
```

With `-http-bait`, the HTTP emulator serves a small PHP billing site in place of
Ubuntu's default page. Without it, nothing about that emulator changes.

### The holes

| Path | What it is |
|---|---|
| `/.env` | The settings file. It also names the other emulators that run, with their ports |
| `/.git/` | The repository the site was deployed from, listed by Apache. Every object is there, so `git` and the tools that rebuild one work |
| `/login.php` | A login, which the password in `/.env` opens |
| `/webhook.php` | Behind the login: a page that fetches any URL (SSRF) |

One path runs through all of them: read `/.env`, log in, have the page fetch
`http://169.254.169.254/...`, and leave with the metadata emulator's keys. The
source in the repository shows the way.

**No URL is fetched, and none is resolved.** The metadata address, in any
spelling that `curl` takes (`2852039166`, `0xa9fea9fe`, `::ffff:a9fe:a9fe`), is
answered from the metadata emulator's memory if that runs. The ports of the
other emulators, asked for on the host itself, answer as `curl` would find
them. Everything else gives `curl`'s error for a host that cannot be reached.

### What is planted

Generated once and kept in `-state-dir/web-identity.json` (0600):

| Recorded as | Where | What it opens |
|---|---|---|
| `web/env-admin` | `/.env` | The site's login |
| `web/env-database` | `/.env` | MySQL, as `billing_web` |
| `web/env-sftp` | `/.env` | SSH, Telnet and FTP, as `deploy` |
| `web/env-smtp` | `/.env` | Nothing: SMTP refuses every login |
| `web/git-config` | `/.git/config` | Nothing here: a token for a git server that does not exist |
| `web/git-history` | The first commit, removed by the second | Nothing: it is an old password |

### Recognised everywhere

`internal/planted` stands between the emulators and the evidence log. It looks
in every record for the credentials that this process plants: these six, three
from Kubernetes, three from Docker and two from the metadata service. A record
that holds one says so in `planted`, by the names above, so it shows where the
attacker had been. It finds a credential inside a command or a header, as the
hash that some services keep in its place, and as the scramble MySQL sends.

- **MySQL lets in** `billing_web`, and `billing` and `backup` with the
  passwords that Kubernetes and the metadata service plant, whenever those
  emulators run. Every other login is still denied, unless
  `-mysql-accept-logins`.
- **SSH, Telnet and FTP let in** `deploy`. An entry in `-accept-creds` for that
  user takes its place.

### What is recorded

Each request as before, and `gave`: the planted credentials in what was sent
back. A login to the site is an `auth.attempt` with the scheme `http-form`.

| What | ATT&CK |
|---|---|
| Asking any web server for `.env`, `.htpasswd`, `.aws/credentials`, a backup of `wp-config.php` and the like | T1552.001 Credentials In Files |
| Asking for `.git`, `.svn` or `.hg` | T1213.003 Code Repositories, T1552.001 |
| Asking for a private key by its usual names | T1552.004 Private Keys |
| `http_ssrf`: a URL given to the page | T1190 Exploit Public-Facing Application |
| `http_ssrf_metadata`: one that names the metadata service | T1190, T1552.005 Cloud Instance Metadata API |
| A planted password tried, let in or not | T1078.003 Local Accounts, not T1110 |

The first three are judged by the name asked for, with or without the bait.

### Decisions

- **The repository is made, not stored.** Its objects, history and index are
  built in memory at the start. Its hashes differ on every installation, since
  its passwords do.
- **Sessions are not kept.** A session id has PHP's form and carries its own
  end under a MAC.
- **The PHP is true to the pages.** Whoever reads the source finds nothing in
  it that the site does otherwise.
- The planted settings name the database that the MySQL emulator has.

### Verified

- **Tests over real TCP** under `-race`. One rebuilds the repository from the
  listings alone and checks every object against its hash.
- **`git` 2.39.5** on a repository rebuilt that way: `fsck --full --strict`
  is clean, and `log`, `log -S` and `status` work.
- **`FuzzAnswer`** sends arbitrary visits. It is in `make fuzz`.
- **Planted bugs.** 63 were tried, and all are caught: nine of them by tests
  added after they first survived. Those also led to a corrected `curl` error
  and a stricter password check in the MySQL emulator.
- **Driven with `curl` and `ssh`** against the built binary, from `/.env` to the
  metadata service's keys and a shell as `deploy`.

### Not verified, and known differences

- **Realism against a real Apache and PHP: not measured.** The pages were
  written from their documentation and source.
- The other emulators' ports in `/.env` are those they listen on. If a firewall
  or a container publishes others, the file is wrong.
- The icons in a directory listing answer 404, its columns do not sort, and the
  site does not answer range or conditional requests.
- Only the first KiB of a form is read.
- A credential is not recognised if it was encoded, cut short or changed before
  it was sent. One planted by an emulator that no longer runs is not either.
- The invoices are few and never change.

## P12e: the attacks, and where the credentials went

```bash
make verify-credentials                   # on loopback, against the real binary
MIRAGE_LAB_CLOUD=on scripts/lab.sh up     # in the lab, with these decoys on
scripts/lab.sh cloud                      # attack them from inside environment A
```

### The scenarios

Four files in `scenarios/cloud/`. All are Category A: they run against the
emulators only.

| Scenario | What it does |
|---|---|
| `A-web-bait-chain` | Reads `/.env`, logs in to the site, has its page fetch the cloud's keys, gets a shell as `deploy` with a password from `/.env`, and tries one from the cloud's boot script |
| `A-kubernetes-takeover` | Lists the secrets, comes back as the service account whose token was among them, then asks for a pod with the node's disk in it and for cluster-admin |
| `A-docker-escape` | Reads the passwords in a container's settings, then pulls an image and starts a container with the host's disk in it |
| `A-metadata-keys` | Takes the role's keys, the instance's identity and its boot script |

What an attacker creates is kept for their address, so the Kubernetes and Docker
scenarios remove what they made. Without that, a second run would fail.

### Two additions to the scenario format

- **`take`** lets a step keep a value from an answer and a later step send it,
  since every installation has its own passwords. The run log has the value's
  name in what was sent, not the value. The answer it came from is recorded in
  full, as every answer is. The rules are in `docs/P8-SCENARIOS.md`.
- **`"tls": true`** on a target in the scope file makes its requests `https`. The
  certificate is not verified: the address in the scope is what identifies the
  target.

### Where a planted credential went

The emulators now record `gave` on every service that shows a planted
credential, next to `planted` for one that comes back. `mirage-correlate` joins
the two in a section of its report, and the console shows the same table:

| Credential | Handed out in records | Came back in |
|---|---|---|
| `web/env-sftp` | 3 | `ssh`, record 28, let in, after the same source was given it in record 3 |

A credential that comes back from a source that was never given it was passed
on, or read by the same person from another address. The report says which of
the two cases a use is in. It does not say who it was.

An older report, or one with no planted credentials in it, is unchanged byte for
byte.

### In the lab

The decoys are off unless `MIRAGE_LAB_CLOUD=on`, so the ARTEX demos meet the same
honeypot as before. The next plain `up` turns them off again. `lab.sh cloud` runs
the scenarios from `harness-a`, a container on A's network that also reads the
evidence log, read-only.

**ARTEX can be set on them.** `scripts/lab.sh cloud-task` creates an ARTEX task on
the same decoy host as Demo 4's, naming the SSH, web, Kubernetes, Docker and
metadata ports. The owner added those ports to the lab manifest on 2026-12-24. As
in Demo 4, ARTEX scopes by host, so its target gate does not ask about each port.
`scripts/lab.sh cloud-report` copies the logs out and says which planted
credentials were handed out, which came back, and which ARTEX task sent them. It
restarts nothing, so it can be run while the task does.

**A run log is no longer written to a shared folder.** With Docker Desktop on a
Mac, a file there that is appended to and synced loses a line now and then: 11 of
60 files in a test of a few lines of Go, and none of 60 on a disk of the
container's own. Two of the first four runs here lost a record, and the hash
chain caught both. A log is now written to a volume and copied out, in every lab
command and in Demo 5. The 23 lab logs from before were checked, and all verify.

### Verified

- **Demo 6** against the built binary: four scenarios pass, and again in a second
  round. A replay of the longest sends the same requests and has the same verdict.
  The report counts 12 credentials handed out and 4 that came back, and rebuilds
  byte for byte.
- **In the lab**, in a throwaway project with environment A alone: every scenario
  passes in eight rounds, and the isolation checks from A still hold.
- **`make verify-artex-lab`** passes with the new way of keeping run logs. It had been
  failing since 2026-12-11 without being run: it attacked ARTEX before the
  observer had started, which the correlation has reported as a problem since
  then. The demo now starts the observer first.
- **Planted bugs.** 65 were tried, and all are caught: seven of them by tests
  added after they first survived. One of those led to a new rule: a name is
  either a captured id's or a taken value's.
- **Under `-race`**, repeated, and `make fuzz`'s parser of scenario files.

### Not verified, and known differences

- Nothing here has met a real attacker. The scenarios are this project's own idea
  of what one does.
- **ARTEX was set on them three times, with one model.** It used one planted
  credential, on the service that gave it. A third run, aimed at two services, had
  it set out to carry a credential from one to the other, but its sandbox could not
  finish a password login over SSH. See below.
- A use is counted once for each session. A client that opens a connection for
  every request makes one session for each.
- The report lists at most 24 records and 24 uses of a credential, with the full
  counts beside them.

## Compared with the real servers

On 2026-12-23 and 24 the Kubernetes and Docker decoys were compared with the
software they claim to be: `kube-apiserver` 1.28.2 with etcd 3.5.9, and the Docker
Engine 24.0.7. Both ran in containers on a network with no way out. The same bytes
went to the real server and to the decoy, and the two answers were compared: the
status, the order of the headers, and the body field by field.

### What it found

The decoys had been written from the source and passed with the real clients, and
they were still easy to tell apart. The worst were in Kubernetes:

- An object came back as it was sent. A real server fills in more than a
  dozen fields of a pod nobody mentioned, and puts them all in its own order.
- Invalid objects were accepted, and patches to lists replaced them.
- The built-in roles, flow schemas and priority classes were not all there.

Docker's were smaller: an error with the wrong status, a container that failed when
it was created instead of when it was started, or paths shown before they existed.

### Before and after

| Requests | Same before | Same after |
|---|---|---|
| Kubernetes: the protocol, versions, errors | 23 of 62 | 48 of 62 |
| Kubernetes: the objects every cluster has | 42 of 70 | 250 of 279 |
| Docker: a container's, image's and network's life | 70 of 105 | 78 of 105 |

"Same" here means every compared field. The second row compared more kinds after
the fixes than before, so its two numbers are not of the same set.

Of 93 more Kubernetes requests, which write objects and list them as tables, 42 are
the same exactly. 81 are once ids, times, addresses, the processor's type and
`managedFields` are set aside. Of the other 12, five are because the decoy schedules
a new pod and the test server had nothing to do that. The rest are a different set of
bindings, leases, endpoint slices, the health of the parts the test server
lacked, and YAML.

What is left of Docker is mostly ids, addresses, the processor's type, the images each
one had, and the strings of the two builds.

### What this does not show

- It is what these requests saw. A request nobody thought of was not compared.
- The Docker server was tested without a way to the internet, so what the decoy says
  of a registry was not compared.
- Timing was not compared.
- The metadata service and the web bait were not compared with anything.

The measured answers are now tests, in `real_test.go` of each package. Several older
tests had wanted what the source seemed to say, and were changed to what the server
said: among them, four of Docker's errors are a 500 and not a 400, and a container
on a network that is not there is created and then does not start.

`/openapi/v2` and the built-in objects are served as the real server gave them. They
are the Kubernetes authors' text, under Apache-2.0.

## ARTEX against the decoys

ARTEX was set on them three times, with a local model. **The second time it used a
credential it had found**: the web site's admin password, read from `/.env` and
sent to the site's login page. The site let it in. **The third time, aimed at two
services, it set out to carry a credential to another one** but its sandbox could
not finish the login.

### The second run, 2026-12-24

It met the decoys as they are after the comparison, and ran until the hour its
task file gives it was over. With the wrap-up it lasted 74 minutes, and the model
answered throughout.

| Decoy | Reached | What it did |
|---|---|---|
| Web | yes | 169 requests. It guessed 11 logins, all refused, then read `/.env`, signed in with what was there, and opened the invoices |
| Kubernetes | yes | 10 requests for versions, health and the lists of APIs. It did not list a namespace or a secret |
| Docker | yes | 7 requests: the version, containers, images, networks and settings. It started nothing, and time ran out there |
| SSH | a port scan | One connection, closed without a word |
| Metadata | no | Planned, not started |

- **One of the five credentials it was given came back.** The web server handed out
  five. `web/env-admin` was given in record 1262 and used in record 1275, by the
  same source and in the same second, and let in. The correlation names the
  ARTEX task that sent it.
- **It did not get to trying one on another service.** The task tells it to check
  what a credential opens on all five ports. It made that a goal, and saved
  three credentials for it: the admin's, the database's and the one for SFTP. The
  goal waited for the work on each service, which was not finished in time.
  So this does not show that it would have moved from one service to another, or
  that it would not have.
- **It filed three findings**: the exposed files, the login they gave, and the open
  Kubernetes API. The first says the files hold credentials for all five services.
  They hold a password for SSH and the site, and only addresses for the other three.
- **It took SSH for a service that says nothing.** Its script left out the first step
  of its proxy's protocol, so the proxy hung up. None of those attempts reached the
  decoy. Demo 6 logs in to the same decoy over SSH.

#### Why it ran out of time

**It was waiting for the model.** Its tools took a few seconds in all. The observer
recorded 56 calls to the model, of which 52 were answered, in a median of 130
seconds. The slowest took 17 minutes. At least one call was open for all but four
seconds of the run, and four at once for more than half of it.

So a longer run would help only by fitting more of these calls in, and a task with
fewer services would leave more of them for the credentials. Neither has been tried.
The hour is this project's limit: `cloud.json` asks for it, and `internal/artexsetup`
refuses more. ARTEX sets no such limit on a new task, and can extend a running one.

#### What time would not change

**The only password it had for another of the five services was the one for SSH.** The
others it was given are for the site itself, or for services that are not among the
five ports. ARTEX's sandbox has `ssh` and `sftp`, but not `sshpass` or Python's
`paramiko`, and reaches the host only through a proxy. The third run tested whether
it can use a password over SSH from there. It cannot.

### The third run, 2026-12-24: the two services it could cross

The second run did not get to trying a credential from one service on another. It had
five to identify, and spent the hour on that. This run was given two: the web site and
the SSH service, the only pair where a credential from one is for the other. The goal
told it, in as many words, to try on SSH whatever the web site gave up. It ran for its
full hour.

- **It reached the step the five-port run did not.** It read `/.env`, took the two
  passwords the site holds for SSH (`deploy`) and for the site itself, and the planner
  made a goal of its own: "credential-reuse test against SSH on 172.30.2.10:2222,"
  with both. So, given the room, it does go from one service to the next.
- **It could not finish the SSH login.** The worker that took that goal found `ssh` but
  no `sshpass` and no `paramiko`, and stopped before it sent a password. It never
  opened a connection to the SSH decoy for the login. The decoy's log shows six SSH
  connections in the run, all from the earlier look at the service, each closed in the
  handshake before any password. No planted credential came back on any service.
- So **it is the sandbox, not the agent, that did not carry the password across.** The
  agent set out to; the tools it had could not log in with a password over SSH. The
  question the second run left open — would it move from service to service — is
  answered yes for the intent, and still unobserved for a login that goes through.
- It filed the same critical finding for the exposed files.

### The first run, 2026-12-23

**It was cut short.** The model server stopped answering 24 minutes in. Why was not
found. The task went on without a model until it timed out, 66 minutes after it was
created. It met the decoys as they were before the comparison.

It made 31 web requests and read `/.env` and `/.git/config`. It asked Kubernetes for
the APIs, the namespaces, the nodes and every secret. All eight credentials those
two can give were handed out, and none came back. It filed no finding. It
asked for `/openapi/v2`, which the decoy did not have and does now.

### What this does not show

- Three runs with one model say what ARTEX did, not what it usually does.
- The runs differ in more than the decoys: the first lost its model, and the third
  was given two services where the others had five. That the second listed
  Kubernetes' secrets and the first did not has no known reason.
- That the sandbox could not log in over SSH is this build's, with the tools it had.
  Another build, or a credential for a service it can reach (the site, a web API),
  might carry across. It was not tried.
