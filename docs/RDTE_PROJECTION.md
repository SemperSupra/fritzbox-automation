# RDTE projection

This repository's discovery test surface is a sanitized projection of
the private FRITZ!Box automation development repository, prepared so
the tests can run as public RDTE on free GitHub Actions runners.

- Fixtures are synthetic. The two fixtures derived from a private
  live-device observation carry synthetic provenance constants and the
  synthetic evidence label `evidence:synthetic-issue20-pass` /
  kind `synthetic-report`; they are not live captures. See
  `docs/SANITIZATION_PROVENANCE.md` for the full transform record.
- AVM's official Mesh v8.7 schema is not committed here. CI downloads
  it from AVM's URL and verifies its SHA-256 before running the tests
  (see `.github/workflows/fritz-rdte.yml`).
- The `qualification/r140` historical-replay package remains
  private-only and is not part of this projection.
