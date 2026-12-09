# P5: Remediation, and a finding's way back to its commit

P4 measured twelve ways a scanner can tell the SSH emulator from OpenSSH and
filed them as findings. P5 fixes ten of them at their root cause. It walks
every one through the lifecycle under three separate agent credentials, and
makes the link between a finding and the commit that fixed it checkable from
either end.

```
research-1   FINDING_SUBMITTED      12 findings, from a 20-run probe of the pre-fix binary
qa-1         TEST_REQUEST           picked up
qa-1         FINDING_VALIDATED      reproduced by QA's own 20-run probe, not research's
remediation-1 REMEDIATION_SUBMITTED record built from the commit: id, files, root cause
qa-1         VERIFICATION_PASSED    commit matches the record + absent from a fresh 20-run probe
qa-1         TEST_RESULT            release gate READY on committed code
operator     ISSUE_CLOSED           10 closed; 2 left open, with the reason
```

The whole trail is in `audit/p5/`. Anyone can check it offline:

```bash
./bin/deceptiond -verify audit/p5/evidence.jsonl -findings-path audit/p5/findings.jsonl
```

## Traceability, both ways

Before P5, `REMEDIATION_SUBMITTED` moved a finding to VERIFICATION on one
sentence of text. QA had nothing to verify against.

**Finding → commit.** That transition now requires a record: the full commit
id, the files it changed, and the root cause. The finding store enforces it.
It refuses files that are QA's — tests, fixtures, anything under `qa/` — and
files outside the finding's component, so a fix for the SSH emulator cannot
also change the MCP server. It checks the role before the record, so a role
that may not remediate learns that and nothing more.

**Commit → finding.** A remediation commit names each finding in a
`Finding: F-…` trailer. `mirage-lifecycle remediate` refuses to submit a
commit for a finding it does not name, so the history says what each fix was
for, and not only the lifecycle does.

**Neither side is taken on trust.** `remediate` builds the record *from the
commit*, so it cannot claim files the commit did not touch. `verify` checks
the record against the commit both ways: claimed files the commit did not
change, and changed files the record does not mention. A commit cannot hide a
test change by leaving it out of the claim. The real file list is held to the
same rules as the claimed one.

git runs in `make trace-commit`, which hands the tool files. No Go binary runs
git: the module forbids `os/exec` outside the emulator's own process, and this
phase did not widen that.

## QA decides from evidence

| Step | Decided by | Refuses |
|---|---|---|
| reproduce | the finding's candidate reappears in QA's *own* probe run | a run filtered through the known list, which hides exactly the findings being judged |
| verify | the record matches the commit **and** the finding is absent from a fresh run | a run with fewer than 20 repeats of any probe — one P4 difference was intermittent, and a single clean run proves nothing about it |
| regress | `qagate` READY | a report on a dirty tree: regression testing judges committed code |

Each decision is written into the transition with its evidence, for example
*"commit 361e043… matches its record and names this finding; absent from a
fresh run against emulator, 20 runs per probe, compared with
SSH-2.0-OpenSSH_10.5"*.

## The fixes

### Root cause 1: x/crypto's identification exchange (9 findings)

`golang.org/x/crypto/ssh` does the identification exchange itself, and it is
lenient on purpose. Its own comment says it departs from the RFC "to make the
library usable with nonconforming servers". It skips client lines that do not
start `SSH-`, accepts any protocol version and accepts NULs, and none of that
can be configured. OpenSSH refuses each of those with a text line and closes.

**The fix (`74d5b2d`)** puts the emulator's own identification exchange in
front of x/crypto (`internal/emulator/sshpot/ident.go`), using the rules the
battery measured on OpenSSH. x/crypto then gets a connection that:

- swallows x/crypto's duplicate identification;
- replays the client's line byte for byte. The line is part of the key
  exchange hash, so it must be exact; real x/crypto clients still log in;
- holds the client's next bytes until x/crypto has written its KEXINIT. That
  fixes the P4 race, where a malformed first packet sometimes ended the
  connection before KEXINIT went out.

**One existing test stopped the first version of this fix.** Rejections were
recorded under a new phase, `identification`. Team 1's
`TestFailedHandshakeIsRecorded` failed, and that was correct:
`internal/attack` maps protocol errors to ATT&CK by `phase == "handshake"`.
The new phase would have quietly dropped identification rejections from the
mapping. The fix kept the phase and added a `stage` field. The test was not
touched.

### Root cause 2: a key exchange the claimed version never had (1 finding)

The emulator used x/crypto's default key exchanges, which lead with
`mlkem768x25519-sha256`. It claims OpenSSH 8.9p1, and ML-KEM first shipped in
OpenSSH 9.9. **The fix (`361e043`)** keeps the same list in the same order,
without ML-KEM.

## Not overfitted to the probes that found it

A fix that only satisfies the probes that found the problem has proved little.
Before the fix landed, eight more identification probes were added to the
battery, 19 in all, and the reference was recorded again: OpenSSH 10.5p1,
20 runs per probe, every answer the same every time.

On the pre-fix emulator, the new probes found **5 more differences**, all from
root cause 1. The fix's rules had been written before those answers were seen,
and they predict all 8. On the fixed binary, at 20 runs per probe, **1 of the
19 probes still differs**, the residual below. Nothing varies.

## Separation of duties, visible in `git log`

```
991559f qa: rule on the sshpot remediation, and pin the fixed behaviour     tests only
361e043 fix(sshpot): stop offering a key exchange the claimed OpenSSH lacked  no tests
74d5b2d fix(sshpot): do the SSH identification exchange the way OpenSSH does  no tests
ecbe0c5 P5a: finding-to-commit traceability, and QA decisions from evidence
```

Team 3's commits change no test. Team 1's commit changes only tests, fixtures
and the fuzz list. **The two fix commits fail the fingerprint test**, which
pins the old behaviour, until QA's commit rules on them. That is deliberate: a
fix that changes how the emulator looks on the wire has to be accepted by
someone other than its author. The branch is merged with `--no-ff`, so
`main`'s first-parent history stays green.

**What the gate did not see.** QA's commit changed what two tests expect:

- the version test now wants exactly one inconsistency, not two;
- the submission test wants exactly 2 candidates, not at least 7.

`make qa` reported 0 weakenings, because the number of assertions did not
change. This is the "syntax, not meaning" blind spot named in
`docs/P3-QA-GATE.md`. Both changes are recorded by hand in the commit, and
both are stricter than before.

## Regression tests, and proof they can fail

| Test | Broken on purpose by | Result |
|---|---|---|
| `TestKEXINITAlwaysPrecedesAMalformedPacket` (30 connections) | removing the KEXINIT gate | fails on run 1 |
| `TestTheKeyExchangeDoesNotOfferWhatTheClaimedVersionLacked` | re-adding ML-KEM | fails |
| `TestIdentificationRulesMatchTheReference` | accepting lines that are not `SSH-` | fails, naming the probe |

All three passed again once the break was removed. `FuzzIdentNeverAcceptsAnInvalidLine`
asserts that no accepted line is anything but `SSH-<digits>.<digits>-<software>`,
protocol 2 or 1.99, within x/crypto's limit: 7.9M runs, none accepted.

The P4 "unstable" list is now **empty**. The race it excused is fixed, and an
entry left there would hide the race if it came back. The fingerprint test
passed 10 runs out of 10 without `-race` and 10 out of 10 with it.

## Left open, and why

| Finding | Why it is not fixed |
|---|---|
| a 310-byte identification closes the connection; OpenSSH accepts it | x/crypto's 255-byte limit is a constant. Passing it a shortened line would break the key exchange hash. |
| `sntrup761x25519-sha512@openssh.com` not offered; 8.9 offers it by default | x/crypto does not implement it. Advertising it would break every OpenSSH 8.9–9.8 client, because they prefer it. |

Both are blocked on the SSH library, not on effort. They stay in REMEDIATION
with an operator note saying so, rather than being closed as "won't fix".

**Rechecked against x/crypto 0.52.0 (2026-12-09), when Dependabot proposed
the bump from 0.44.0. Both are still blocked.**

- The 255-byte limit is the same constant in 0.52.0.
- `sntrup761` is implemented nowhere in `x/crypto/ssh`.
- The files that would carry either change (`transport.go`, `handshake.go`
  and `kex.go`) are byte-identical between the two versions.

The bump was merged anyway, for its server-side hardening against a hostile
client:

- A rejected channel is removed from the connection, where it used to stay
  until disconnect. The emulator rejects every non-session channel.
- Unsolicited request replies are dropped. In 0.44 they could block a
  connection's read loop, and the emulator never reads those replies. That
  hazard is inferred from reading the code, not reproduced.
- Oversized RSA keys and invalid DSA parameters are rejected before
  verification.

Check again on the next x/crypto bump: compare those three files first.

## Honest limits

- **One person drove all four roles**, each with its own credential. The
  server enforced the separation: remediation was refused when it tried to pass
  its own fix, and QA was refused when it tried to close. The independence of
  judgement that separate teams would bring was not tested.
- **The intermittent P4 finding was never filed in P5.** In research's
  20-run probe of the pre-fix binary, the race did not fire once, so there was
  no difference to file. It is fixed and has a regression test, but this
  lifecycle has no finding for it. That is a property of intermittent defects
  worth stating rather than hiding.
- **Verification is behavioural.** "Absent from a fresh run" proves the
  battery can no longer see the difference. It does not prove that no
  scanner can.
- **The reference is still OpenSSH 10.5, not the claimed 8.9p1.** Every
  "matches OpenSSH" above means "matches 10.5".
- **`nmap -sV` and `ssh-audit` have still not been run.**
