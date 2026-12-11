# Security Policy

## Supported Versions & Audit Status

Security fixes are maintained for the latest `vpqc` minor release (`v0.4.x`) and the `main` branch.
Users should upgrade immediately when a cryptographic or side-channel advisory is published.

### Cryptographic Audit & `v1.0.0` Production Readiness Gate

- **Pre-Audit Status:** `vpqc` (`v0.4.0`) has passed internal NIST KAT / OpenSSL `4.1.1` / RFC 9180
  differential verification and `dudect` Welch t-test smoke checks (`subtle`), **but has NOT yet
  undergone an independent external cryptographic & side-channel audit**.
- **`v1.0.0` Gate:** Promotion to `v1.0.0` and production cryptographic certification are
  explicitly **blocked** until all requirements in
  [`docs/EXPERT_REVIEW_GATE.md`](docs/EXPERT_REVIEW_GATE.md) are satisfied and signed off by an
  independent cryptographer.
- **Experimental Opt-In Isolation:** Draft and custom constructions (`draft-ietf-hpke-pq` PQ-HPKE,
  `vpqc.hybrid` `X25519MLKEM768` / `Ed25519+ML-DSA-65`, and `vpqc.envelope` `VPQC` v1 wire format)
  are **disabled by default** and require explicit `allow_experimental_unaudited: true`. See
  [`docs/CRYPTO_STANDARDS_AUDIT.md`](docs/CRYPTO_STANDARDS_AUDIT.md) for the complete audit matrix.

## Reporting a Vulnerability (Private Disclosure & CVE Process)

**Do NOT report suspected cryptographic vulnerabilities, timing side-channels, key-recovery flaws,
or memory-safety bugs in public GitHub issues, discussions, or pull requests.**

1. Submit a private report via **GitHub Private Vulnerability Reporting** on the
   [VPQC Security page](https://github.com/vlang-science/vpqc/security) or directly via the
   [VPQC Security Advisories page](https://github.com/vlang-science/vpqc/security/advisories/new).
2. If private reporting is unavailable, contact the repository maintainer (`@ulises-jeremias`)
   privately before sharing technical details publicly.
3. Include:
   - Affected `vpqc` version / commit SHA and V compiler version,
   - Affected package (`subtle`, `mlkem`, `mldsa`, `slhdsa`, `hpke`, `hybrid`, `envelope`, `codec`,
     `migration`),
   - Minimal reproduction or proof-of-concept and potential security impact,
   - Any known workarounds or mitigations (never include live production keys).

## Disclosure & Remediation Workflow

- **Acknowledgement:** Maintainers target acknowledgement within **48 hours** via the private
  advisory thread.
- **Investigation & CVE Coordination:** Maintainers validate the finding, prepare a fix in a
  private temporary fork attached to the GitHub Security Advisory, and request a CVE identifier
  through GitHub when confirmed.
- **Coordinated Release:** Fixes are released as a patched SemVer tag (`v0.x.y`) simultaneously
  with public advisory disclosure and upgrade guidance.
