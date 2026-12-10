# Security Policy

## Supported Versions

Security fixes are maintained for the latest `vpqc` minor release and the `main` branch.
Users should upgrade immediately when a cryptographic or side-channel advisory is published.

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
   - Affected package (`subtle`, `mlkem`, `mldsa`, `slhdsa`, `hybrid`, `envelope`, `codec`,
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
