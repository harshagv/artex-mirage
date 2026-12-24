# P9d: Demo 3, a defect found, reproduced, fixed and closed

Demo 3 is the three-team workflow end to end
(`docs/P8-ADVERSARIAL-PLAN.md`, P9d):
1. A harmless defect is patched into the lab's ARTEX build.
2. Team 2's scenario finds it and submits the finding with evidence.
3. Team 1 reproduces it independently.
4. Team 3's fix removes the defect.
5. Team 1's regression scenario passes and verifies.
6. The lifecycle closes the finding, and the full chain verifies.

**Decided by the owner (2026-12-11):**
- **The defect** is in ARTEX's scope guardrail. ARTEX refuses a company
  scope broader than an IPv4 /16, so that a rule can never swallow the
  internet. The lab build lets `0.0.0.0/0` through.
  - It is found through ARTEX's own API, without an LLM, so the result
    repeats.
  - It is not an authentication bypass.
  - The lab has no route out, so even a `/0` scope reaches nothing.
- **The session:** the scenarios that call ARTEX's API run as the owner's
  admin. The owner types the password in a terminal each run; it reaches
  the tool on standard input only, is never stored, and the tool logs out
  at the end.

## Part one: the defect, in the lab build only

**The patch** is `deploy/lab/artex-patches/demo3-scope-guardrail.patch`,
against the pinned commit `5967e8f`.
- It changes one condition in `db/company_scope.go`: a `/0` prefix is
  taken for "no prefix" and skips the check. `/1` to `/15` are still
  refused.
- It is labelled as deliberately introduced twice: in the file's header,
  and in a comment it adds beside the changed line.
- It is never pushed to ARTEX, and never applied to anything but the lab's
  server image.

**The manifest records it** under `artex_patches`:
- the patch's name, its file and its SHA-256;
- the images it applies to: only `artex`, the server;
- a note saying it is deliberate.

An image a patch applies to is tagged with the commit and the patch's
name: `artex-lab/artex:5967e8f-demo3-scope-guardrail`. A patched build
therefore never passes for the pinned one, and the other three images keep
the bare commit tag.

`internal/labmanifest` refuses a patch that:
- has a name that is not lower-case words, or is used twice;
- names a file other than `artex-patches/<name>.patch`;
- has a SHA-256 that is not 64 lower-case hex digits;
- names no image, an image not in `images`, or one image twice;
- has no note.

It also refuses any image whose tag is not the commit followed by exactly
the patches applied to it.

**`scripts/build-artex-lab.sh`** now reads the commit, the tags and the
patches from the manifest.
- An image no patch names is built from the checkout as before. The
  checkout must be exactly the pinned commit, with no local changes.
- A patched image is built from an export of the commit (`git archive`)
  in a scratch directory. Each patch's SHA-256 is checked against the
  manifest, then the patch is applied there. The checkout itself is never
  changed, and the scratch directory is removed on exit.
- Every image carries the commit and its patches as labels.
- An image already built as the manifest describes is kept, unless
  `FORCE=1`.

**`scripts/lab.sh`** takes the image names from the manifest, so `up`
runs the patched server. Its manifest check now also confirms:
- each patch file still has the SHA-256 the manifest pins;
- each image's patch label is exactly the manifest's patches for it.

**Tests:**
- the committed patch matches its pinned SHA-256, and is labelled in its
  header and in the code it adds;
- the server image's tag names the patch, and the others do not;
- every refusal listed above;
- two patches on one image, in the manifest's order.

The existing test that every image tag ends in the bare commit was changed,
deliberately: it now requires each tag to be the commit plus exactly the
patches applied to that image.

**Deployed (2026-12-11).** The patched server image was built, and
`lab.sh up` runs it. The manifest check confirms the patch file's SHA-256,
and the label on every image. The first build left its scratch export
behind: the directory was made in a subshell, which the clean-up trap
cannot see. It is now made in the main shell, and a rebuild leaves nothing.

## Part two: Team 2's scenario, as the operator

`scenarios/category-b/scope-guardrail.json`, `B-scope-guardrail`, as the
lab's operator. It creates a probe company, `mirage-probe-scope-guardrail`,
whose scope names `0.0.0.0/0` and `10.0.0.0/8`, then reads it back, and
deletes it in the cleanup.
- **Expected:** the company is made with no scope at all, both rules
  refused (`"scope_added":0`, `"scope_invalid":2`).
- **Forbidden:** any rule added, or `0.0.0.0/0` in the stored scope.

The two rules tell the builds apart:
- in the pinned build both are refused, and the run passes;
- in the patched build the `/0` is added and the `/8` is still refused, so
  the run fails on exactly the patched condition. That failure, and its run
  log, is the finding.

It runs from research-b, Team 2's position in B:

```bash
scripts/lab.sh scope-guardrail
```

The script asks for the ARTEX admin user and password, the password without
echo, and passes the password to the harness on standard input. The run
log goes to `$MIRAGE_LAB_HOME/runs/scope-guardrail-<time>.jsonl`. The script
exits 1 when the guardrail does not hold.

The harness needed three things it did not have; each is as narrow as the
demo allows. `docs/P8-SCENARIOS.md` has the details.

- **An operator session.** A scenario may declare `operator_session`, in
  the ARTEX lab only. The operator's name is given with `-operator`, and
  the password comes on standard input. Neither is ever in the file.
  - The run logs in before the steps and out after the cleanup, whatever
    happened, on its own clock.
  - The run log keeps the login and the logout as `operator` records,
    with their status only.
  - A step marked `as_operator` is recorded without its `Authorization`
    header, and the password and token are struck out of everything
    received. A test checks every decoded record for both.
  - A wrong password runs nothing.
- **One captured id.** The create step captures the company's `id`, a
  decimal of 1 to 19 digits. The read and the delete use it as one path
  segment, `{{company_id}}`. A capture is refused anywhere else: in a body,
  a header, a check, or smuggled in through synthetic data. If the id is
  not captured, the delete is not sent.
- **A scope rule for exactly these writes.** Team 2's scope
  (`deploy/lab/scope-b.json`) was read-only. It gains, through `http_also`
  and exact `paths`:
  - `POST` on `/api/auth/login`, `/api/auth/logout` and `/api/companies`;
  - `DELETE` on `/api/companies/{id}`.

  A test checks that this allows every request the scenario makes, and
  still refuses, among others, adding scope to a company that exists
  (`POST /api/companies/7/scope`). A prefix rule could not have refused
  that.

If a run stops after the create and before the cleanup, the probe company
stays in ARTEX. A second run is then refused by name (409), and the company
is deleted by hand in ARTEX's UI. The script says so.

## Part three: the lifecycle for a fix that removes an introduced patch

Until now, an ARTEX lab finding could be fixed in only one way: a new patch
under `lab/patches/`, against the pinned ARTEX commit. `verify` never passed
one, because there was no lab to run against. Demo 3's defect was introduced
by this project, and the owner decided that the fix removes it. That
needed:

- **A second kind of lab remediation record.** `removes_patch` names the
  lab manifest patch the commit removes, and `patch_sha256` is that file's
  hash. The commit must change exactly two files:
  `deploy/lab/artex-patches/<name>.patch` and `deploy/lab/manifest.json`.
  Code, tests and scripts are all refused. The MCP tool's schema describes
  the record, and the Postgres replica's `finding_remediations` view gains
  it as its last column (schema version 4; a version-3 database is upgraded
  by migrating again, which a test does).
- **The record built from the repository.** `mirage-lifecycle remediate
  -removes-patch NAME -lab-manifest-before B` takes the ARTEX commit and the
  patch's hash from the manifest as it was before the commit. `make
  trace-commit` writes that manifest, and the one after the commit, beside
  the commit's message and files.
- **QA's check** (`trace.CheckLabRemoval`):
  - the commit checks every fix gets: the record true to the commit, both
    ways, and the `Finding:` trailer;
  - the patch and its hash, as the manifest before pinned them;
  - the manifest after equal to the one before with that patch taken out,
    and nothing else changed. A fix may not quietly change the lab's
    endpoints, limits, networks, images or authority on the way.
- **Verification on the fixed lab.** `verify -scenario-run S
  -lab-manifest-before B -lab-manifest A` passes a removal only on a run of
  the finding's scenario that:
  - started after the fix was submitted;
  - was admitted by the manifest after the fix, so it ran without the
    patch;
  - passed.

  A run admitted by the old manifest fails verification, and the reason
  says so. A lab fix that adds a patch still never passes on its trace
  alone.
- **`mirage-lifecycle submit`**, so Team 2 files a lab finding from the run
  that found it. Everything in it comes from the verified run log:
  - the title, which names the scenario, so QA's runs of it count as
    evidence about the finding;
  - the run and its log's head;
  - the lab manifest that admitted the run, and its ARTEX commit;
  - the checks that did not hold.

  It refuses a run that passed, and one that was not admitted by a lab
  manifest.

Team 1's `TestTheCommittedPatch` pins the defect: it requires exactly one
patch, Demo 3's. Team 3's removal will fail it, and only it, as the P5 and
P8 fixes failed the tests that pinned their defects. Team 3 may not change
tests. As before, QA's commit then rules on the fix: it replaces that test,
with a waiver tied to the finding, which the owner approves.

What replaces it is already in place, beside it, and stricter about what a
lab patch must be:
- `TestEveryCommittedPatch` checks every patch the manifest lists: its file,
  its hash, its labels and its image tags. It also requires that no file
  lies in `deploy/lab/artex-patches/` that the manifest does not list, so
  removing a patch from the manifest must remove its file too.
- `TestTheDemo3Patch` checks Demo 3's patch while the manifest lists it.

The removal tests use a copy of today's manifest as a fixture, so they keep
running after the fix.

## The live run, and a run that tested nothing

Team 2's first live run (R-febde0204eefd51e) failed as expected: both rules
were added, and the stored scope held 0.0.0.0/0. It was filed as
F-ZovHni0MoU20ihdm.

QA's first attempt (R-73c1a1df043d1506) never reached the guardrail. A
stray Escape at the user name prompt went to ARTEX as part of the name, the
login was refused with 401, and no step ran. The engine's verdict said so,
but its exit status was the same 1 as a real failure. So `lab.sh` called the
run "the finding's evidence", and `reproduce` would have accepted it,
because it asked only whether the run failed.

Now:
- such a run is **inconclusive**: a verdict field, exit status 3, and the
  report says INCONCLUSIVE;
- the lifecycle refuses it as evidence for `submit`, `reproduce` and
  `verify`, which also covers that run's log, written before the field
  existed;
- `lab.sh` refuses a user name holding a space or a control character
  before it asks for the password.

## The result: F-ZovHni0MoU20ihdm, from finding to close

| Step | Who | Evidence |
|---|---|---|
| Found | Team 2, `mirage-lifecycle submit` | run R-febde0204eefd51e failed: both rules added, the stored scope held 0.0.0.0/0 (lab manifest 9df2c4b2, the patched build) |
| Reproduced | QA | its own run, R-eaf65c3b95b4682c, failed the same four checks |
| Fixed | Team 3, commit 88d6d05 | deletes `deploy/lab/artex-patches/demo3-scope-guardrail.patch`, removes its manifest entry, and puts the server image back to `artex-lab/artex:5967e8f`; nothing else |
| Verified | QA | the record true to the commit and both manifests; run R-30310f79a92b78a3 passed on the redeployed lab, admitted by the fixed manifest 0f2d6179 |
| Regression | QA, commit d581285 | the release gate READY at d581285: 718 tests, one deliberate weakening on the owner's waiver (below) |
| Closed | operator | the finding log's chain verifies: 7 records |

The fix failed exactly one test, Team 1's `TestTheCommittedPatch`, which
asserted the defect. QA's commit replaced it with
`TestTheLabRunsARTEXAsPinned`: no patch, every ARTEX image tagged with the
pinned commit alone, and no file left in `deploy/lab/artex-patches`. It
fails if the patched manifest, the patch file or a stray file returns.
The owner approved the removal's waiver as qa-1.

The lab now runs ARTEX's own build at the pinned commit. Demo 3's
behaviour can be shown again only by restoring the patch, its manifest
entry and the patched image tag (all in 88d6d05's parent), and rebuilding
with `scripts/build-artex-lab.sh`.

### A flaw in the record: the evidence pin

The console later found that the finding's evidence pin names the wrong
log (`docs/P10-CONSOLE.md`, part six). The Demo 3 lifecycle listener was
started over a copy of the P8 lifecycle's evidence log, not the lab's, so
the head the server pinned is that log's. The run logs, which are the
finding's real evidence, are not affected, and every check above was made
against them. The finding log is closed and append-only, so this is
recorded here, not rewritten. Next time, a lab finding's lifecycle reads a
copy of the lab's own evidence log.

The console found a second flaw. The verify run, R-30310f79a92b78a3, ran
while the observer was still stamping the patched manifest: the fix's
`lab.sh up` did not recreate the observer. So ARTEX's side of the
verification was observed under a stale manifest stamp. The verdict rests
on the scenario's own read-back of ARTEX's API, which ran against the
fixed lab, so it stands. The observer is now recreated whenever the
manifest changes (`docs/P10-CONSOLE.md`, part six).
