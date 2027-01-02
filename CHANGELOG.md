# Changelog

All notable changes to `vlang-science/vpqc` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.1] - 2027-01-02

### Added
- `mldsa/stdlib_interop_test.v` & `hpke/stdlib_interop_test.v`: Added automated
  byte-for-byte cross-interoperability verification against V stdlib
  `x.crypto.mldsa` (FIPS 204 ML-DSA-44/65/87) and `x.crypto.hpke` (RFC 9180
  AES-128-GCM and ChaCha20-Poly1305) while preserving `dependencies: []` and
  `libcrypto_count=0` isolation (#47).

### Chore
- Updated `vlang/setup-v` CI workflow pin (#45).

## [0.5.0] - 2026-12-28

### Added
- Organization standards parity: `CHANGELOG.md`, `CITATION.cff`, `CODE_OF_CONDUCT.md`,
  `Makefile`, `.gitattributes`, `## Installation` in `README.md`, linter configs,
  Dependabot, zizmor, MegaLinter workflow, and `changes` path-filter job in `ci.yml`.
- `codec/`: DER `SubjectPublicKeyInfo` and PKCS#8 `PrivateKeyInfo` encode/parse for PQC OIDs.
- `hybrid/`: `SecP256r1MLKEM768` hybrid KEM profile, pure-V `X448`, and `X448+MLKEM1024`
  hybrid KEM profile.
- Security & testing: constant-time `ctgrind` taint check in CI, trimmed NIST ACVP ML-KEM-768
  corpus (`keyGen` + encapsulation), hardened `dudect` Welch timing tests, and expanded
  ML-KEM/SLH-DSA tamper, params-table, serialization, and property tests.

### Changed
- Upgraded toolchain to V `0.5.3` master, adopting `crypto.x25519`, `secure_zero`, `@[noalloc]`,
  and quick property tests.
- Migrated tooling scripts to V (`.vsh`) and moved third-party notices out of canonical `LICENSE`
  into `NOTICE`.

### Performance
- Added pure-V SIMD Keccak/SHA-256 paths, zero-alloc ML-DSA signing/verification paths, and
  faster X25519 scalar multiplication.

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
