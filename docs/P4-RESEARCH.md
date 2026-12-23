# P4: Team 2's research harness

Team 2, Security Research & Discovery, exists to find out what is wrong with
the emulator before an attacker does. For a deception product the first
question is whether a scanner can tell it from the real thing: a honeypot
that can be recognised gets skipped, and the intelligence it exists to
collect never arrives.

P4 answers that for the SSH emulator, with measurements rather than opinions,
and files the answers as findings through the lifecycle under a research
credential.

```bash
mirage-probe -scope scope.json -target emulator \
  -reference internal/probe/testdata/reference-openssh-10.5.json \
  -known internal/probe/testdata/known-differences.json \
  -submit http://10.0.0.5:8899/mcp -token-file research.token
```

## Scope comes first

The brief's first rules for this team are *"Test only explicitly authorized
ARTEX emulator instances"*, *"Never target external infrastructure"* and
*"Never escape the isolated environment"*. An agent told those things in a
prompt follows them until a hostname, a redirect or a string in the evidence
suggests otherwise. `internal/scope` is the version that does not depend on
anyone's judgement:

- **Nothing is in scope by default**, loopback included. A target is named in
  a scope file with who authorised it, and the CLI takes a *name*, never an
  address. A missing scope file is an error, not an empty scope.
- **Targets are IP literals.** A hostname is resolved by someone else's
  server; a name that resolves to 127.0.0.1 when checked and to a public
  address when connected (DNS rebinding) is the classic way past a check like
  this. With no name there is nothing to rebind.
- **Even an authorised address must be private**: loopback, RFC 1918, or IPv6
  ULA. A scope file listing a public address is refused when it is loaded.
  Link-local is refused by name because 169.254.169.254 is where cloud
  instance credentials live; carrier-grade NAT space because it is shared
  with other customers.
- **The kernel-level check.** The dialer's `Control` hook checks the address
  the socket is about to connect to, after the standard library is done and
  before `connect(2)`. If anything above it is ever wrong, no SYN leaves.
  Shown load-bearing: with the hook disabled, its test fails because the
  wrong listener receives a connection.

The reporting channel gets the same treatment: the MCP endpoint findings are
submitted to must be an IP literal in a private range, redirects are refused
(a redirect moves the request to a host the client did not choose), proxy
environment variables are ignored, responses are bounded, and the credential
comes from a file that only its owner can read, never from argv, where `ps`
would show it.

**A deliberate widening of an existing guard.** `net.Dialer.Control`'s
signature names `syscall.RawConn`, and the module forbids `syscall` outside
`cmd/deceptiond`. Nothing is *called* through it. The guard's own comment says
to add a narrow, justified exception rather than delete the rule, so
`internal/scope/scope.go` is now the second file allowed. The guard caught it
first. The P3 gate did **not** flag the change — an allowlist grew while every
assertion stayed in place, which is the "reads syntax, not meaning" blind spot
`docs/P3-QA-GATE.md` names. It is recorded here because no tool will record
it.

## The battery

Eleven fixed probes, all before authentication. **There is no flag, file or
argument through which probe bytes can be supplied.** The brief says *"Never
execute uncontrolled attacker payloads"*, and a harness that sends arbitrary
bytes is a general-purpose sender.

| Probe | Sends | Exercises |
|---|---|---|
| `silent` | nothing | RFC 4253 §4.2 |
| `valid-ident` | `SSH-2.0-mirage_probe\r\n` | baseline |
| `ident-lf-only` | identification ending `\n` | §4.2: MUST end CR LF |
| `http-request` | `GET / HTTP/1.1` | what every web scanner sends to every port |
| `ssh1-ident` | `SSH-1.5-…` | §5: SSH 1 is not this protocol |
| `ssh199-ident` | `SSH-1.99-…` from the client | §5.1: 1.99 is a server marker |
| `oversize-ident` | a 310-byte identification | §4.2: maximum 255 |
| `nul-in-ident` | a NUL inside the identification | §4.2: MUST NOT contain null |
| `lines-before-ident` | a line before the identification | §4.2: only the server may |
| `bad-packet-length` | a packet claiming 4 GiB | §6.1 |
| `kexinit-no-common` | a KEXINIT offering nothing in common | §7.1 |

Each response is normalised to properties that do not depend on the server's
version: the identification's protocol prefix and line ending, any text lines,
the SSH message numbers of the packets that follow, the disconnect reason, and
whether the server closed. The software version, the algorithm lists and byte
counts are recorded and **never compared**.

Server-supplied text is escaped and bounded before it is reported, because it
ends up in findings that agents read. `FuzzNormaliseNeverPanics` asserts that no
control character survives.

## The reference

The comparison is against a real OpenSSH: this Mac's `/usr/sbin/sshd`,
**OpenSSH 10.5p1**, run unprivileged on loopback with a throwaway host key and
**every authentication method disabled**, so nothing can log in. Its
identification is `SSH-2.0-OpenSSH_10.5`.

**It is not the version the emulator claims** (`OpenSSH_8.9p1 Ubuntu-3ubuntu0.10`).
That is why version-specific properties are not compared. Their history differs:
10.5 offers `mlkem768x25519-sha256` first, and 8.9p1 never offered it. Every
behavioural difference below is measured against 10.5. Whether 8.9p1 behaves
like 10.5 on each probe **has not been measured**. Recording an 8.9p1 reference
needs that version running somewhere — a container, once `make verify-docker`
can run.

The reference runs with **`PerSourcePenalties no`**, a departure from a stock
sshd, for a reason described below under the mistakes.

## Comparing sets, not draws

Each probe runs repeatedly (`-repeat`), and each property keeps the **set** of
values seen. A property is a difference only when the emulator gave an answer
the reference never gave:

- **Reliable**: no emulator answer ever matched a reference answer, so one
  probe tells them apart.
- **Intermittent**: some did and some did not, so a scanner that repeats the
  probe tells them apart.
- **Nothing reported** when every emulator answer is one the reference also
  gave, even if the sets differ. Variation in the reference must not become a
  finding against the emulator.

The reference fixture is 20 runs per probe. Every probe gave the identical
answer in all 20.

## What it found

Against the reference, **13 reliable differences across 5 probes and 1
intermittent one**, plus **2 contradictions** between the version the emulator
claims and the algorithms it offers:

| Finding | Reference (OpenSSH 10.5) | Emulator | Severity |
|---|---|---|---|
| HTTP request on port 22 | `Invalid SSH identification string.`, closes | silence, stays open | **medium** — every web scanner sends this |
| `SSH-1.5` client | `Protocol major versions differ.`, closes | sends KEXINIT, stays open | **medium** — SSH fingerprinting tools try this |
| NUL in identification | `Invalid SSH identification string.`, closes | KEXINIT, stays open | low |
| Line before identification | `Invalid SSH identification string.`, closes | KEXINIT, stays open | low |
| 310-byte identification | accepted, KEXINIT | **closes** — the emulator is RFC-strict, OpenSSH is lenient | low |
| Malformed first packet | KEXINIT in 20 of 20 | KEXINIT in some runs only | low, intermittent |
| Offers `mlkem768x25519-sha256` | — | claims 8.9; first released in **9.9** | **medium** — no genuine 8.9 can do this |
| Lacks `sntrup761x25519-sha512@openssh.com` | — | default since **8.9** | low — an admin could configure it away |

The version facts were checked against the OpenSSH release notes, not
recalled. `mlkem768x25519-sha256` is new and on by default in 9.9, released
2024-09-19, and absent from the 8.9 notes (2022-02-23), which add
`sntrup761x25519-sha512@openssh.com` to the defaults. The table in
`internal/probe/versions.go` holds those two facts and nothing else, each
with its source, because a table entry written from memory that turns out
wrong produces a false finding.

Two of these are worth stating plainly. The **oversize identification**
finding is the emulator being *more* correct than OpenSSH — RFC 4253 says 255
characters. For a honeypot, correct-but-unlike-OpenSSH is still a fingerprint.
The **intermittent** one comes from `x/crypto` writing its KEXINIT
concurrently with reading the client, so a malformed first packet races the
write. In-process it sent KEXINIT in 5 of 10 runs without `-race` and 0 of 10
with it; against the binary, two different answers in 20.

## Into the lifecycle

`-submit` files each difference and contradiction as a finding through
`submit_finding`, under the research credential. Driven against the built
binaries:

- **7 findings filed, every one by `research-1`**, in DISCOVERY.
- Each is pinned by the *server* to its evidence head. The emulator records
  the probes' own connections, so the evidence a finding points to includes
  the sessions that demonstrated it: 22 evidence records from the two runs.
- A second run with `-known` filed **nothing**. Known differences have been
  reported; only new ones become findings, so the harness can run on a
  schedule without flooding the queue.
- Both chains verified offline afterwards; the credential appears in no log.

`TestTheEmulatorMatchesItsRecordedFingerprint` runs the battery against the
in-process emulator on every `make check` and requires the differences to be
**exactly** the known ones. When a remediation closes a gap, or an `x/crypto`
upgrade quietly changes how the emulator looks on the wire, it fails, and
someone has to decide whether the change is wanted. After the unstable
property was marked, it passed 10 runs out of 10 without `-race` and 10 out of 10 with it.

## The time to close: measured by hand, 2026-12-23

The battery records *whether* the emulator closes a connection, not how soon.
GitHub's runner showed that the time can be seen: the emulator sent its refusal,
wrote the evidence record to disk, and only then closed. So it was measured
against this Mac's own `sshd` (its `ssh` says OpenSSH 10.6p1), both on loopback,
240 connections each. This is the median time from the refusal line to the close:

| Clients at once | OpenSSH | Emulator before | Emulator now |
|---|---|---|---|
| 1 | 0.9 ms | 3.8 ms | under 0.01 ms |
| 12 | 1.3 ms | 47.8 ms | under 0.01 ms |

The growth was the giveaway. OpenSSH's time hardly moves with load. The
emulator's did, because each record waits for the ones ahead of it.

**Fixed for SSH's refusals, and for connections over the cap on every service:**
the connection is closed first and recorded after. Tests stall the evidence log
on purpose and require the client to see the close anyway.

What this leaves:

- **It is now quicker than OpenSSH**, by about 1 ms. A client on the same machine
  can still tell. Over a network that is much harder to see than 47 ms.
- **A client that reconnects at once can now outrun the disk.** Each unwritten
  record holds one of the 64 connection slots, so in a burst of 240 a few were
  dropped with no greeting. Each drop is recorded. The cap stays: without it a
  flood would fill memory.
- **The other services still wait for the disk, about 4 ms.** They record a
  connection before they greet it. No real server of those was measured beside
  them, so whether 4 ms stands out is not known. The next section is about what
  that wait did under load.

This was not filed through the lifecycle: QA reproduces a finding from a probe or
scenario run, and neither measures time.

The command's tests had used a 200 ms window, and failed on GitHub when the disk
took longer than that. They now use the command's default, 1.5 s.

## The time to greet: the evidence log flushed each record alone

FTP, SMTP and MySQL record a connection before they greet it. The evidence log
flushed one record at a time, so clients queued for the disk behind each other,
across every service. Median time from connecting to the first byte, 120
connections each, on loopback:

| Clients at once | Service | Before | Now |
|---|---|---|---|
| 1 | FTP, SMTP, MySQL | 3.9 ms | 3.8 ms |
| 12 | FTP | 75.8 ms | 4.5 ms |
| 12 | SMTP | 75.5 ms | 4.6 ms |
| 12 | MySQL | 75.6 ms | 4.5 ms |

**Fixed:** records written while a flush runs now share the next flush. A record
is still on the disk before `Append` returns.

**Found on the way: a full disk broke the evidence log for good.** A write that
failed halfway left half a line, and the next record was added after it. On a
64 KB disk that filled up, 35 records were reported as saved, only the first 13
verified, and the honeypot refused to start again. The log now goes back to its
last good record; in the same test all 36 saved records verify.

The other four logs had the same fault, reproduced on the same disk. The
findings log was the worst: 58 findings were reported as saved, and none could be
read back. The observer's log could not be opened again, a run log ended in half
a line, and an agent's transcript had two broken lines. All four now write
through one small type, `chainlog.File`, which puts the log back in the same way.
Their tests make the kernel refuse the second half of a real write.

## Mistakes made, and how they were caught

1. **The first reference was one draw.** Its 13 differences turned out to be
   right, but only the 20-run recording showed that; one run could not.
2. **I concluded that real OpenSSH was nondeterministic, and it was not.** A
   loop of 30 SSH-1.5 connections got the version-mismatch reply 16 times and
   silence 14 times, and I wrote "OpenSSH answers in 16 of 30" into a code
   comment. The 20-run recording then showed `Not allowed at this time`, which
   is not a protocol answer: OpenSSH 9.8+ `PerSourcePenalties` penalises a
   source whose connections never attempt authentication — 1 second each,
   refusing once 15 accumulate — and my probes were exactly that. sshd's own
   log confirmed it (`activating ipv4 penalty … connections without attempting
   authentication`). With penalties off, the same loop gave the same answer
   30 times out of 30. The claim is withdrawn and the comment replaced; the
   reference config disables penalties so per-connection behaviour is what
   gets recorded, not the rate limiter.
3. **A 10-run check of the emulator binary showed no variation**, and I took
   that as stable. 20 runs showed two answers. The in-process test is what
   exposed it first.
4. **A finding summary claimed a check I had not made** ("not
   version-specific … as far as checked"). Removed before anything was filed.

The comparison model — sets, two tiers, overlap reported as nothing — came out
of 2 and 3. A model that compares single draws would have filed the reference's
rate limiter as a finding against the emulator.

## What it does not do

- **It does not fix anything.** The findings sit in DISCOVERY for Team 1 to
  reproduce and Team 3 to remediate: P5.
- **Pre-authentication only.** No probes of the auth phase or the fake shell,
  which is where a human attacker would notice most.
- **SSH only.** The other services are P6.
- **No third-party scanner has been run.** `nmap -sV` and `ssh-audit` remain
  untested; this harness asks the questions they ask, but it is not them.
- **No AI research agent.** The harness is deterministic, for the same reason
  as P3's gate: an agent should decide what to probe and read the results,
  not be the thing measuring.
- **The unstable list is a judgement.** *(Update, P5: the race it excused is
  fixed and the list is empty; see `docs/P5-REMEDIATION.md`.)* `known-differences.json` marks
  `bad-packet-length/messages` as unstable so a single-run test does not flake.
  Each entry must carry its measurement, and an entry hides only its own
  property, which a test checks. Nothing beyond that stops it being misused.
