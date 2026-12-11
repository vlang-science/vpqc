# Changelog

All notable changes to `vlang-science/vpqc` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Organization standards parity: `CHANGELOG.md`, `CITATION.cff`, `CODE_OF_CONDUCT.md`,
  `Makefile`, `.gitattributes`, `## Installation` in `README.md`, linter configs,
  Dependabot, zizmor, MegaLinter workflow, and `changes` path-filter job in `ci.yml`.

## [0.4.0] - 2026-12-11

### Added
- Cryptographic standards audit (`docs/CRYPTO_STANDARDS_AUDIT.md`) and explicit v1.0.0 blocker
  (`docs/EXPERT_REVIEW_GATE.md`).
- Classical RFC 9180 `DHKEM(X25519, HKDF-SHA256)` HPKE Base mode verified against Appendix A.1.1
  KATs (`vpqc.hpke`).
- Explicit opt-in isolation (`allow_experimental_unaudited: true`) for draft/custom
  PQ-HPKE, `vpqc.hybrid`, and `vpqc.envelope` constructions.

## [0.3.0] - 2026-12-11

### Added
- Zero-alloc constant-time `vpqc.mlkem` (`FIPS 203`) and full 12/12 Pure-V `vpqc.slhdsa`
  (`FIPS 205`) with zero `-lcrypto` linkage (`libcrypto_count=0`).
- Bounded raw-key PEM/OID codecs (`vpqc.codec`) and X.509/PEM/CSR NIST IR 8547 / SP 800-227
  migration auditor (`vpqc.migration`).
- Verified single-core benchmarks against OpenSSL 4.1.1 and Python `cryptography 51.0.1`.

## [0.2.0] - 2026-12-10

### Added
- Pure-V `vpqc.slhdsa`, `vpqc.envelope`, `vpqc.hybrid` composite signatures, `vpqc.codec`,
  examples, and initial benchmark harness.

## [0.1.0] - 2026-12-10

### Added
- Initial isolated Pure-V post-quantum cryptography module (`dependencies: []`) covering
  `vpqc.subtle`, `vpqc.mlkem` (FIPS 203), and `vpqc.mldsa` (FIPS 204).
