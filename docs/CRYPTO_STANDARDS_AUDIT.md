# VPQC Cryptographic Standards Audit (`v0.4.0`)

**Repository:** `vlang-science/vpqc`  
**Audit Date:** 2026-12-11  
**Target Baseline:** `v0.3.0` (`4249f28`) -> Remediated in `v0.4.0`  
**Compiler / Reference Host:** `V 0.5.3 60dc762`, `gcc 16.2.1`, OpenSSL `4.1.1`,  
Python `3.14.10` (`cryptography 51.0.1`)

---

## 1. Executive Summary

An exhaustive standards audit of all `vpqc` packages (`mlkem`, `mldsa`, `slhdsa`, `hpke`, `hybrid`,
`envelope`, `codec`, `subtle`, `migration` + X.509/DER scanner) identified **five material
standards-compliance and API-safety issues** in `v0.3.0`, all remediated in `v0.4.0`:

1. **CRITICAL / HIGH — Misattributed RFC 9180 PQ-HPKE & Unbound Combiner (`hpke/hpke.v`):**
   - `v0.3.0` labeled `ml_kem_768 (0x0041)` and `x25519_mlkem768 (0x647a)` as "RFC 9180 PQ-Hybrid
     HPKE", defaulted `CipherSuite.kem` to `.x25519_mlkem768`, and invoked `hybrid.encaps(..., mode:
     .sha3_256)` which hashed `ss_M || ss_X` **without** X-Wing `ct_T || pk_T || label` binding.
   - **Remediation (`v0.4.0`):** Implemented exact **RFC 9180 Section 4.1 `DHKEM(X25519,
     HKDF-SHA256)` (`0x0020`)** + `AES-128-GCM` (`0x0001`), set `CipherSuite.kem` default to
     `.dhkem_x25519_hkdf_sha256`, verified byte-for-byte against **RFC 9180 Appendix A.1.1**,
     switched `.x25519_mlkem768` to X-Wing `ct_T || pk_T || 0x5c2e2f2f5e5c`, and gated all
     `draft-ietf-hpke-pq` suites behind explicit `allow_experimental_unaudited: true`.
2. **HIGH — Custom Hybrid Combiners & Composite Signatures Enabled by Default (`hybrid/`):**
   - `vpqc-x25519-mlkem768-v1` (`HKDF-SHA256`), bare `SHA3-256(ss_M || ss_X)`, and custom
     `vpqc-ed25519-mldsa65-v1` (non-LAMPS wire format) were exposed as default production APIs.
   - **Remediation (`v0.4.0`):** Gated all `hybrid` KEM & composite signature keygen, key-decode,
     encaps, decaps, sign, and verify APIs behind `allow_experimental_unaudited: true` (default
     rejected) and added `.xwing_sha3_256` (`ct_T || pk_T || label`).
3. **HIGH — Custom `VPQC` v1 Envelope & Unverified-Signature Logic Bug (`envelope/envelope.v`):**
   - `envelope` exposed a custom `VPQC` v1 KEM-DEM format calling `hybrid.encaps` by default, and
     `open(..., require_signature: true)` without `expected_signer` silently skipped signature
     verification when `env.signature.len > 0`!
   - **Remediation (`v0.4.0`):** Gated all `envelope` key wrappers, `seal`, `open`, and
     `envelope_from_bytes` behind `allow_experimental_unaudited: true`, switched `.x25519_mlkem768`
     to `.xwing_sha3_256`, tracked `zeroized` on `RecipientSecretKey`, and enforced
     `require_signature: true` requires `expected_signer != none`.
4. **MEDIUM — Partial Heap Zeroization in Wrapped `x.crypto.mldsa.PrivateKey` (`mldsa/mldsa.v`):**
   - `subtle.wipe_bytes(&sk.inner, sizeof(stdmldsa.PrivateKey))` wipes inline `seed`, `k`, and
     slice headers, but `stdmldsa`'s private heap slices (`s1`, `s2`, `t0`) cannot be mutated from
     outside `x.crypto.mldsa`. Documented as a **Gate B blocker** for `v1.0.0` in
     [`EXPERT_REVIEW_GATE.md`](EXPERT_REVIEW_GATE.md).
5. **MEDIUM — Raw-Key PEM Armor vs ASN.1 SPKI/PKCS#8 (`codec/pem_oid.v`) & Migration Snippets:**
   - `codec` armors raw key bytes under custom `<ALG> PUBLIC/PRIVATE KEY` labels (not ASN.1 DER
     SPKI/PKCS#8), and `migration/audit.v` previously emitted un-gated `hybrid`/`envelope` snippets.
   - **Remediation (`v0.4.0`):** Updated `codec` docstrings accurately, updated `migration/audit.v`
     to recommend NIST FIPS 203/204/205 primitives by default (marking `vpqc.hybrid` experimental
     opt-in), and logged SPKI/PKCS#8 DER support on the `v1.0.0` gate.

---

## 2. Package-by-Package Standards Compliance Matrix

| Package | Target Standard(s) | Status (`v0.4.0`) | Default Enabled | Verification & Findings |
|---|---|---|---|---|
| `vpqc.mlkem` | **NIST FIPS 203** (`512`/`768`/`1024`) | Standardized & KAT-Verified (Pre-Audit) | Yes | Sec 7.2 `ek` mod `< 3329`, Sec 7.3 `H(ek)`, Alg 16-21 CT implicit rejection, OpenSSL `4.1.1` KATs |
| `vpqc.mldsa` | **NIST FIPS 204** (`44`/`65`/`87`) | Standardized & KAT-Verified (Pre-Audit) | Yes | Context `<= 255`, OpenSSL `4.1.1` KATs; `s1`/`s2`/`t0` heap wipe pending upstream (`Gate B`) |
| `vpqc.slhdsa` | **NIST FIPS 205** (all 12 SHA2/SHAKE) | Standardized & KAT-Verified (Pre-Audit) | Yes (Pure-V) | 12/12 OpenSSL `4.1.1` KATs, `libcrypto_count=0`; stack wipe hardening logged (`Gate B`) |
| `vpqc.hpke` (default) | **RFC 9180** `0x0020` (`DHKEM-X25519`) | Standardized & KAT-Verified (Pre-Audit) | Yes | `LabeledExtract`/`Expand`, `KeySchedule`, nonce XOR, `Export`; RFC 9180 App. A.1.1 byte-exact |
| `vpqc.hpke` (PQ) | IETF `draft-ietf-hpke-pq` (`0x0041`, `0x647a`) | **Experimental / Draft** | **No** (Opt-In) | Uses X-Wing `ct_T \|\| pk_T` binding; requires `allow_experimental_unaudited: true` |
| `vpqc.hybrid` (KEM) | `draft-ietf-tls-ecdhe-mlkem` / X-Wing / custom | **Experimental / Draft-Custom** | **No** (Opt-In) | `.xwing_sha3_256` + custom `.sha3_256` / `.hkdf_sha256`; requires `allow_experimental_unaudited: true` |
| `vpqc.hybrid` (Sig) | Custom `vpqc-ed25519-mldsa65-v1` (non-LAMPS) | **Experimental / Custom** | **No** (Opt-In) | Dual verify + zero-key checks; requires `allow_experimental_unaudited: true` |
| `vpqc.envelope` | Custom `VPQC` v1 KEM-DEM | **Experimental / Custom** | **No** (Opt-In) | Fixed `require_signature` bypass; requires `allow_experimental_unaudited: true` |
| `vpqc.codec` | NIST CSOR OIDs + RFC 4648 raw-key PEM | **Pre-Audit Utility** | Yes | All 18 NIST OIDs verified; raw-key PEM (non-SPKI/PKCS#8) documented |
| `vpqc.subtle` | CT compare/select + volatile wipe | **Pre-Audit Utility** | Yes | `wipe.h` barrier + `dudect` Welch t-test (`< 10.0` CI / `-prod` check) |
| `vpqc.migration` | **NIST IR 8547 / SP 800-227** + X.509 DER/PEM | **Pre-Audit Utility** | Yes | Bounded dir/ASN.1 DER scan (`depth <= 32`), classical & PQC OID classification |

---

## 3. Isolation & Side-Channel Verification Evidence (`2026-12-11`)

- **Zero External Dependencies:** `v.mod` declares `dependencies: []`; `tools/check_isolation.vsh`
  passed (`0` forbidden `vsl`/`vtl`/`vql` imports, `x.crypto.slhdsa` isolated to
  `slhdsa/slhdsa_d_vpqc_slhdsa_openssl.v`).
- **Zero `libcrypto` Linkage in Default Build:** `ldd` on compiled Pure-V binary confirmed
  `libcrypto_count=0` (`linux-vdso.so.1`, `libm.so.6`, `libc.so.6`, `ld-linux-x86-64.so.2`).
- **Differential & OpenSSL `4.1.1` Verification:** `tools/verify_cryptography.py` passed live
  `EVP_PKEY` KATs for `ML-KEM-512/768/1024`, `ML-DSA-44/65/87`, all 12 `SLH-DSA` parameter sets,
  X25519 + X-Wing + `vpqc` combiners, and RFC 9180 Appendix A.1.1.
- **Public Docs & Formatting:** `audit_public_docs.vsh --summary` reported `missing_public_docs=0`;
  `v fmt -verify` and `v check-md -hide-warnings` exited `0`.
- **Expert Review Gate:** `v1.0.0` production certification remains explicitly **blocked** per
  [`docs/EXPERT_REVIEW_GATE.md`](EXPERT_REVIEW_GATE.md).
