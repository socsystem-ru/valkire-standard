# Governance Model — VALKIRE Standard (valkire.rule.v1)

## 1. Maintainer Model
The VALKIRE Standard repository follows a Maintainer-led (BDFL / Core Maintainers) governance model.
Core Maintainers hold final approval authority over:
- Changes to `spec/valkire-rule-v1.schema.json` and the `ValkireSafetyContract`.
- Official releases, tags (`vX.Y.Z`), and backward-compatibility guarantees.
- Trademark and naming compliance (`TRADEMARKS.md`).

## 2. RFC Process for Schema Changes
Any non-trivial change to the rule schema or safety contract MUST start as a GitHub Discussion in the **RFC / Schema Proposals** category before opening a Pull Request:
1. Draft RFC with problem statement, JSON Schema diff, and safety impact analysis.
2. Minimum 7-day community review window.
3. Maintainer decision: Accepted / Revised / Rejected with written rationale.

## 3. Versioning Policy (SemVer)
- **MAJOR (`v2.0.0`)**: Breaking schema changes or new mandatory fields.
- **MINOR (`v1.1.0`)**: Backward-compatible additions (optional fields, new validators, new reference rules).
- **PATCH (`v1.0.1`)**: Typo fixes, documentation clarifications, bug fixes in `valkire_lint.py`.

## 4. Safety Invariant
No rule or check that executes exploit payloads, credential brute-force, DoS, or state-mutating operations may ever be accepted into this repository.
