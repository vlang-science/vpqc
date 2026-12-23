# VPQC Roadmap

## `v0.1.0` — Foundation & NIST PQC Standards (Released Locally)

- [x] **Cryptographic Isolation (`ADR-001`, `ADR-004`):** `dependencies: []` enforced via
      `tools/check_isolation.vsh` and CI.
- [x] **`vpqc.subtle`:** Constant-time primitives + C volatile/barrier `zeroize` preventing
      dead-store elimination.
- [x] **`vpqc.mlkem`:** Pure-V FIPS 203 (`ML-KEM-512`, `768`, `1024`) with implicit rejection,
      `ek` modulus validation, and OpenSSL 4.1.1 cross-checked KAT vectors.
- [x] **`vpqc.mldsa`:** Pure-V FIPS 204 (`ML-DSA-44`, `65`, `87`) audited wrapper over
      `x.crypto.mldsa` with context/key validation and FIPS 204 KATs.
- [x] **`vpqc.slhdsa` (v0.1):** Capability-gated FIPS 205 OpenSSL 3.5+ FFI provider.
- [x] **`vpqc.hybrid` (v0.1):** IETF `X25519MLKEM768` hybrid KEM with `SHA3-256` and labeled
      `HKDF-SHA256` combiners.
- [x] **`vpqc.migration` (v0.1):** NIST IR 8547 / SP 800-227 inventory auditor emitting JSON
      and Markdown reports.

## `v0.2.0` — Pure-V SLH-DSA, Envelopes, Composite Signatures, Codecs, Examples & Benchmarks

- [x] **Pure-V FIPS 205 SLH-DSA (`vpqc.slhdsa`):** Pure-V `SLH-DSA-SHAKE-128f` and
      `SLH-DSA-SHAKE-128s` with zero `-lcrypto` linkage, cross-checked against OpenSSL 4.1.1.
- [x] **Authenticated PQC Envelope (`vpqc.envelope`):** KEM-DEM (`ML-KEM-768` /
      `X25519MLKEM768` + `HKDF-SHA256` + `AES-256-CTR` + `HMAC-SHA256` + optional `ML-DSA-65`).
- [x] **Composite Hybrid Signatures (`vpqc.hybrid`):** `Ed25519 + ML-DSA-65` dual signatures.
- [x] **Bounded PEM & OID Codec (`vpqc.codec`):** NIST PQC CSOR OIDs + bounded PEM encode/decode.
- [x] **Expanded Migration Auditor (`vpqc.migration`):** Bounded recursive `scan_directory(path,
      max_files)` and actionable V remediation snippets.
- [x] **Runnable `examples/` & Reproducible `benchmarks/`:** 6 self-contained examples and
      `-prod` benchmarks vs OpenSSL / Python `cryptography`.

## `v0.3.0` — Extended Interoperability & Side-Channel Tooling

- [x] ASN.1 DER SubjectPublicKeyInfo (SPKI) and PKCS#8 wrappers for IETF LAMPS OIDs.
- [x] `SecP256r1MLKEM768` hybrid KEM profile alongside `X25519MLKEM768`.
- [ ] Pure-V `SLH-DSA-SHA2-128f/128s` alongside `SHAKE-128f/128s`.
- [ ] Formal constant-time / `ctgrind` taint check job in CI.
