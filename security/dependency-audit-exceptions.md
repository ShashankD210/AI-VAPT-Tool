# Dependency audit exceptions

This file records temporary, narrowly scoped vulnerability-audit exceptions.
Every exception must have an owner, rationale, compensating controls, and a
reassessment condition. Do not add blanket package or severity suppressions.

## CVE-2026-137940 — Pillow 13.0.0

- **Package:** `Pillow` (transitive dependency of the optional reporting stack).
- **Severity:** Moderate.
- **Affected range:** Pillow versions through 13.0.0.
- **Upstream status:** The GitHub Security Advisory currently lists no patched
  PyPI version. The issue affects ImageMath integer division/modulo with the
  signed 32-bit minimum value and divisor -1, which can crash a process.
- **Exposure assessment:** The repository does not call `PIL.ImageMath` or
  perform Pillow ImageMath division/modulo operations. Pillow is present as a
  transitive dependency of the optional Matplotlib/reporting dependency chain.
  This reduces the application's direct exposure but does not make the
  installed package vulnerability disappear.
- **Compensating controls:** Keep Pillow out of any untrusted-image processing
  path; do not introduce ImageMath use without reviewing this advisory; retain
  the audit step for every other dependency and vulnerability.
- **Temporary CI treatment:** CI ignores only this exact advisory ID so that
  other known vulnerabilities continue to fail the build.
- **Reassessment/removal:** Remove the ignore immediately after a fixed PyPI
  release is available and the dependency resolver installs that fixed release.
  Re-run the audit and tests before removing this entry.

This is a temporary risk acceptance for a transitive dependency, not a claim
that the vulnerability is patched. Reassess it whenever the reporting extra or
image-processing behavior changes.
