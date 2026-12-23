# Sanitization provenance (for the public tree)

This tree is a sanitized projection of the discovery test surface of the
private FRITZ!Box automation development repository, prepared for public
RDTE on free GitHub Actions runners. It was produced by file-by-file
review, not bulk copy:

- Every file was read and classified PUBLIC-SAFE, SANITIZABLE, or
  PRIVATE-ONLY. PRIVATE-ONLY files were not projected.
- Private-repository references were replaced with this public
  repository's name, including schema `$id` URLs and a projector default.
- Two fixtures originally carried provenance values from a real,
  private live-device observation (a private commit revision, a real
  report digest, a timestamped correlation ID, and a private evidence
  path). Those values were replaced with clearly synthetic constants:
  - source revision `94cf27a5ffe6bd20859fc6acd61278b7009981c3`
    (= SHA-1 of the string `fritz-sanitized-synthetic-revision-v1`)
  - report SHA-256 `3bf03763a1217b2b6d240d6d05f46a88aa6fb1c288a49b1a828f3df5de3c0226`
    (= SHA-256 of the string `fritz-sanitized-synthetic-readonly-smoke-v1`)
  - evidence locator `evidence/synthetic/fritzbox-readonly-smoke.json`
  Test expectations that pinned the original values were updated to the
  synthetic constants, preserving the binding checks' logic.
- The evidence labels in those two fixtures were likewise renamed to
  say what they now are: the evidence ID is
  `evidence:synthetic-issue20-pass` and its kind is `synthetic-report`.
  These fixtures carry synthetic provenance; they are not live
  captures, and no label in this tree claims otherwise.
- Private issue-tracker URLs in one fixture were replaced with
  `private-evidence-record:issue-38` / `private-evidence-record:issue-39`.
- Test data that looks like identifiers is fictional by construction:
  locally administered MACs (`02:11:22:33:44:xx`), documentation-range
  addresses (`192.0.2.0/24`, `2001:db8::/32`), and placeholder digests.
- AVM's official public Mesh Topology schema v8.7 is NOT committed in
  this tree. CI downloads it from
  `https://fritz.support/resources/Mesh-Topology_Schema_v8.7.json`
  (32,655 bytes) and verifies SHA-256
  `5fac0c1b89af1d3ee89de24a73953d0c34e42c228a7974d80f53ce5eafdbb934`
  before running the tests; the downloaded path
  (`schemas/mesh-topology-v8.7.official.json`) is gitignored.
- The `qualification/r140` historical-replay package was NOT projected:
  it is bound to private git history and to real-device capture
  evidence. It remains private-only; a public variant would require a
  synthetic re-pin, which is a rewrite, not a sanitization.

Re-projection (2026-12-22): this tree was regenerated from the
integrated private discovery surface after the private integration of
the schema-custody, caller-report, CLI/DX-corrective, and
schema-self-description changes. New in this projection: the
`caller-report` evidence kind (projector outputs for caller-supplied
reports now validate against the published schemas), the CLI/DX
correctives (documented `--help` and exit codes, one-line errors), the
schema self-descriptions (top-level and `$defs` descriptions, plus
examples sanitized with the same replacement map as the fixtures), the
evidence-kind regression test, and the README quickstart. The
projector evidence-kind test was adapted for this tree: its docstring
and retention assertions describe the public contract
(`caller-report` + `synthetic-report`).

Re-projection (2026-12-23): the discovery-map differ's input and
output boundary fix, first integrated and reviewed in the private
tree, is projected here. The differ now parses its input maps with a
strict JSON decoder that rejects duplicate object keys and nonfinite
numbers (`NaN`, `Infinity`, and overflowing literals such as
`1e999`); previously such ambiguous inputs could be silently
normalised and two materially different maps could be reported as
equivalent. Output-write failures in the differ and in the smoke
projector are now reported as one-line errors with the documented
exit codes (differ 2, smoke projector 1) instead of tracebacks. The
accompanying regression test (`test_cli_boundary_followup.py`) uses
only fictional in-test data and is projected unchanged; the two
script changes are exactly the private fix and nothing else.

The discovery suite in this tree passes 123/123 in normal, optimized,
and site-disabled (`-S`) Python modes, standard library only.
