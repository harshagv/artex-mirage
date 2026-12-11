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
