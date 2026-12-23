# ADR-005: VPQC Governance, Maintenance Model & Repository Creation Criteria

- **Status:** Accepted
- **Date:** 2026-12-10
- **Scope:** `vlang-science/vpqc`

## Context

New repositories in `vlang-science` require sustainable ownership, predictable CI costs, branch
governance parity with `vsl`/`vtl`, and—for cryptography—an explicit private vulnerability
disclosure and CVE process before public creation on GitHub.

## Decision

1. **Ownership & SLAs:** Defined in `MAINTAINERS.md` (48h security advisory acknowledgement,
   72h critical crypto triage, 5-business-day PR review target).
2. **Release Cadence:** Independent SemVer tags (`v0.1.0`, ...) decoupled from `vsl`/`vtl`
   lockstep releases.
3. **CI & Cost Model:** Runs exclusively on GitHub-hosted `ubuntu-24.04` runners (`VJOBS=1`,
   scoped single-package `./bin/test`) with zero GPU or paid runner dependencies.
4. **Security Disclosure:** Private GitHub Security Advisories and CVE coordination documented
   in `SECURITY.md`.
5. **PR Governance:** Enforces Danger.js linked-issue checks
   (`.github/danger/danger-core.mjs`), `tools/check_isolation.vsh`, `tools/audit_public_docs.vsh`
   (`missing_public_docs=0`), `v fmt -verify`, and `v check-md`.
6. **Creation Gate:** `gh repo create vlang-science/vpqc` is blocked until ADRs, maintenance
   model, local verification suite, and Stage 3 Gate 2 independent review all pass.
