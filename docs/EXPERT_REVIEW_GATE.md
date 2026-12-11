# VPQC Independent Expert Review Gate (`v1.0.0` Blocker)

**Module:** `vlang-science/vpqc`  
**Current Version:** `v0.4.0` (Pre-Audit Beta)  
**Target Milestone:** `v1.0.0` Production Cryptographic Certification (**BLOCKED**)

---

## 1. Policy Statement

`vpqc` **`v1.0.0` MUST NOT be tagged, released, or advertised as production-certified** until an
independent external cryptographic & side-channel review signs off on every gate item below.

Internal NIST KAT verification, OpenSSL `4.1.1` differential tests, and CI `dudect` Welch
t-test smoke checks are necessary regression controls, **not** a substitute for independent
third-party cryptographic review.

---

## 2. Mandatory Sign-Off Criteria for `v1.0.0`

### Gate A — Constant-Time & Side-Channel Verification
- [ ] Full-primitive `dudect` / `ctgrind` / Valgrind-taint analysis across:
  - `vpqc.mlkem`: `kpke_keygen`, `kpke_encrypt_checked`, `kpke_decrypt`, `mlkem.decaps` (implicit
    rejection path), `keccak.v` sponge absorb/squeeze.
  - `vpqc.mldsa`: `x.crypto.mldsa` signing rejection loop & secret polynomial sampling.
  - `vpqc.slhdsa`: Pure-V `slhdsa_pure.v` `fors_sign_and_pk`, `ht_sign_into`, `wots_sign`, and
    SHA2/SHAKE PRF paths.
  - `vpqc.hpke`: `DHKEM(X25519, HKDF-SHA256)` scalar multiplication (`x.crypto.curve25519`) and
    `AES-GCM` / `ChaCha20-Poly1305` key schedule.
- [ ] Compiler assembly inspection (`gcc -O3` and `clang -O3` on `x86_64` and `aarch64`)
  confirming no compiler-introduced secret-dependent branches or conditional moves eliding CT
  masks.

### Gate B — Memory Hygiene & Secret Zeroization
- [ ] Upstream resolution or local replacement of `x.crypto.mldsa.PrivateKey` heap slices (`s1`,
  `s2`, `t0 []NttElement`) so `PrivateKey.zeroize()` wipes 100% of heap-allocated polynomial
  buffers, not only struct fields (`seed`, `k`, and slice headers).
- [ ] Explicit stack-buffer zeroization audit for `slhdsa_pure.v` (`slh_sign_internal`
  intermediate buffers `pk_fors`, `node`, `roots`, `auth`) and `mlkem` temporary buffers.
- [ ] Verification that V's GC / `-autofree` copies do not retain stale secret key slices after
  `zeroize()`.

### Gate C — Cryptographic Standards & Protocol Review
- [ ] Independent review of `vpqc.mlkem` against **NIST FIPS 203** (input validation, implicit
  rejection, domain separation).
- [ ] Independent review of `vpqc.slhdsa` (`slhdsa_pure.v`) against **NIST FIPS 205** (ADRS byte
  ordering, tree/leaf bit masking, `H_msg` / `PRF_msg`).
- [ ] Independent review of `vpqc.hpke` against **RFC 9180** (`DHKEM(X25519, HKDF-SHA256)`,
  `KeySchedule`, sequence-number overflow, `Export`).
- [ ] Resolution of experimental/draft components before promotion out of
  `allow_experimental_unaudited: true`:
  - `draft-ietf-hpke-pq` / X-Wing (`0x0041`, `0x647a`): verify against finalized RFC and official
    IETF test vectors once published.
  - `vpqc.hybrid`: align with finalized IETF TLS `X25519MLKEM768` / LAMPS
    `draft-ietf-lamps-pq-composite-sigs` ASN.1/domain-prefix prehash specs or deprecate custom
    `vpqc-*` formats.
  - `vpqc.envelope`: standardize on COSE (RFC 9052) / CMS (RFC 5652) / HPKE rather than custom
    `VPQC` v1 wire framing, or complete formal protocol specification & audit.

### Gate D — ASN.1 / X.509 Interoperability
- [ ] Implement and audit ASN.1 DER `SubjectPublicKeyInfo` (RFC 5280 / RFC 9881) and
  `PrivateKeyInfo` PKCS#8 (RFC 5958) codecs in `vpqc.codec` (replacing or complementing raw-key
  PEM armor).

---

## 3. Sign-Off Record

| Reviewer / Organization | Scope | Report Hash / Link | Date | Status |
|---|---|---|---|---|
| *Pending Independent Reviewer* | Full `vpqc` (`subtle`, `mlkem`, `mldsa`, `slhdsa`, `hpke`, `codec`, `migration`) | — | — | **OPEN — BLOCKING `v1.0.0`** |
