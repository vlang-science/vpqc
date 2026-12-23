# VPQC Architecture

## 1. Ecosystem Dependency Boundary (`ADR-001` / `ADR-004`)

`vpqc` sits in an isolated trust boundary that depends **only** on V's standard library
(`crypto.*`, `x.crypto.mldsa`, `x.crypto.curve25519`, `x.crypto.chacha20poly1305`,
`encoding.base64`, `json2`, and conditionally `x.crypto.slhdsa`):

```text
          V Stdlib (crypto.*, x.crypto.*)
                        |
                        v
               vlang-science/vpqc
               (dependencies: [])
      [ZERO imports of vsl, vtl, or vql]
```

## 2. Package Architecture & Standards Alignment

| Package | Responsibility | Standardization & Key Security Invariants |
|---|---|---|
| `subtle` | Constant-time comparisons/copies and volatile `zeroize` | Compiler memory barrier prevents dead-store elimination; `dudect` Welch t-test |
| `mlkem` | Pure-V **FIPS 203** (`ML-KEM-512`, `768`, `1024`) | Exact NTT over $\mathbb{Z}_{3329}[X]/(X^{256}+1)$; `ek` modulus check `< 3329`; CT implicit rejection |
| `mldsa` | Pure-V **FIPS 204** wrapper over `x.crypto.mldsa` | Context `<= 255` bytes; explicit key/sig size checks; key `zeroize` state |
| `slhdsa` | Pure-V **FIPS 205** (all 12 SHA2/SHAKE variants) + optional OpenSSL FFI | `import x.crypto.slhdsa` isolated to `slhdsa_d_vpqc_slhdsa_openssl.v`; zero `-lcrypto` in default Pure-V build |
| `hpke` | **RFC 9180** `DHKEM(X25519, HKDF-SHA256)` + opt-in `draft-ietf-hpke-pq` | Defaults strictly to standardized RFC 9180 `0x0020`; PQ suites (`0x0041`, `0x647a` w/ X-Wing `ct_T \|\| pk_T`) require `allow_experimental_unaudited: true` |
| `hybrid` | Experimental `X25519MLKEM768` & custom `Ed25519+ML-DSA-65` | Disabled by default (`allow_experimental_unaudited: true` required); clear distinction from IETF TLS / X-Wing / LAMPS |
| `envelope` | Experimental custom `VPQC` v1 KEM-DEM envelope | Disabled by default (`allow_experimental_unaudited: true` required); `require_signature: true` requires `expected_signer` |
| `codec` | Bounded raw-key PEM armor & NIST PQC CSOR OIDs | Strict payload/input size caps + label validation (raw-key PEM, not ASN.1 SPKI/PKCS#8 DER) |
| `migration` | **NIST IR 8547 / SP 800-227** inventory auditor | Bounded recursive directory scan + X.509/PEM/CSR/DER OID scanner + JSON & Markdown reports |

## 3. Randomness, Determinism & Experimental Opt-In Separation

- Production functions (`keygen`, `encaps`, `sign`, `generate`, `seal`) obtain entropy
  exclusively via `crypto.rand.bytes`.
- Deterministic functions (`keygen_derand`, `encaps_derand`, `derive_keypair`, `from_seed`,
  `pure_from_seed`, `sig_keypair_from_seeds`, `sign_mu`) are explicitly named and documented for
  NIST/RFC KAT testing and reproducible test suites only.
- All draft or custom cryptographic constructions (`draft-ietf-hpke-pq` PQ-HPKE, `vpqc.hybrid`,
  `vpqc.envelope`) reject invocations by default unless `allow_experimental_unaudited: true` is
  passed explicitly.
- See [`docs/CRYPTO_STANDARDS_AUDIT.md`](CRYPTO_STANDARDS_AUDIT.md) and
  [`docs/EXPERT_REVIEW_GATE.md`](EXPERT_REVIEW_GATE.md) for full audit findings and the `v1.0.0`
  external review blocker.

## 4. Conditional FFI Isolation (`vpqc.slhdsa`)

V stdlib's `x.crypto.slhdsa` unconditionally emits `#flag -lcrypto` and panics at `init()` if
linked against OpenSSL < 3.5. To keep Pure-V builds portable and dependency-free:

- `slhdsa/slhdsa_pure.v`: provides 100% Pure-V FIPS 205 across all 12 standardized SHA2 & SHAKE
  parameter sets with zero C/OpenSSL linkage.
- `slhdsa/slhdsa_notd_vpqc_slhdsa_openssl.v` (default): routes all 12 parameter sets to Pure V
  with zero `-lcrypto` linkage (`has_openssl_provider() == false`).
- `slhdsa/slhdsa_d_vpqc_slhdsa_openssl.v` (`-d vpqc_slhdsa_openssl`): exposes optional OpenSSL
  3.5+ `EVP_PKEY` interop via `x.crypto.slhdsa` for cross-provider validation.
- `tools/check_isolation.vsh` enforces this boundary in CI.

## 5. Community Attribution & Scope Separation

- Classic symmetric/hash community libraries such as `bstnbuck/V-crypto` (`MIT`) remain
  independent external projects; `vpqc` avoids duplicating general-purpose legacy ciphers and
  focuses strictly on NIST-standardized PQC, RFC 9180 HPKE, isolated experimental transition
  profiles, and PQC migration tooling.
- Upstream V stdlib `x.crypto.mldsa` (`BSD-3-Clause` Go origin) and `x.crypto.slhdsa` (`MIT`)
  are acknowledged in [`LICENSE`](../LICENSE) and [`README.md`](../README.md).

## 6. Supporting Repository Directories

- `assets/`: Official vector and PNG VPQC brand assets (`vpqc-logo.svg`, `vpqc-logo.png`).
- `examples/` & `benchmarks/`: Self-contained Pure-V demonstrations and `-prod` benchmarks.
- `tools/`, `bin/`, `.github/`: Isolation/doc audits, scoped test runner, and CI/Danger policies.
