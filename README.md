<div align="center">
  <p>
    <img
      width="188"
      height="188"
      src="assets/vpqc-logo.svg"
      alt="VPQC post-quantum cryptography logo"
    >
  </p>
  <h1>VPQC — V Post-Quantum Cryptography</h1>

[Vlang Science](https://github.com/vlang-science) |
[vlang.io](https://vlang.io) |
[Portal](https://vlang-science.github.io/vpqc/) |
[Architecture](docs/ARCHITECTURE.md) |
[Standards Audit](docs/CRYPTO_STANDARDS_AUDIT.md) |
[Expert Review Gate](docs/EXPERT_REVIEW_GATE.md) |
[Examples](examples/) |
[Benchmarks](benchmarks/) |
[Project #5](https://github.com/orgs/vlang-science/projects/5) |
[Security](SECURITY.md) |
[Contributing](CONTRIBUTING.md)

[![CI][cibadge]][ciurl]
[![V Lint][vlintbadge]][vlinturl]
[![VPQC Portal][docsbadge]][docsurl]
[![Project #5][projectbadge]][projecturl]
[![License: MIT][licensebadge]][licenseurl]
![Pure-V PQC][purevpqcbadge]
![Zero Dependencies][zerodepsbadge]

</div>

> **Pre-Audit Notice & Production Gate (`v0.5.0`):** `vpqc` implements NIST FIPS 203/204/205 and
> RFC 9180 classical `DHKEM(X25519, HKDF-SHA256)` HPKE verified against KATs / OpenSSL `4.1.1`,
> but **has not yet completed an independent external cryptographic & side-channel audit**.
> See [`docs/EXPERT_REVIEW_GATE.md`](docs/EXPERT_REVIEW_GATE.md): **`v1.0.0` production
> certification is explicitly blocked until external expert sign-off.** Draft / custom
> constructions (PQ-HPKE per `draft-ietf-hpke-pq`, `vpqc.hybrid`, and `vpqc.envelope`) are
> disabled by default and require explicit `allow_experimental_unaudited: true` opt-in.

`vpqc` (`v0.5.0`) is the Pure-V Post-Quantum Cryptography module for the **Vlang Science**
ecosystem (`vlang-science/vpqc`). It provides NIST PQC primitives (**FIPS 203**, **FIPS 204**,
full **12/12 FIPS 205**), **RFC 9180** classical `DHKEM(X25519, HKDF-SHA256)` HPKE, explicitly
opted-in experimental/draft PQ-HPKE, hybrid KEM/composite signatures, and KEM-DEM envelopes, bounded
raw-key PEM/OID codecs, runnable examples, reproducible benchmarks, and NIST IR 8547 / SP 800-227
source + X.509/PEM/CSR migration auditing with **strict cryptographic isolation**
(`dependencies: []`, `libcrypto_count=0`).

## Installation

Install `vpqc` directly via VPM (pure V with `dependencies: []`):

```bash
v install https://github.com/vlang-science/vpqc
```

## Packages & Standardization Status

### Standardized & KAT-Verified (Pre-Audit Beta)

| Package | Standard | Implementation | Default Pure-V |
|---|---|---|---|
| `vpqc.subtle` | Constant-time & zeroization | `crypto.subtle`, volatile `wipe_bytes`, `dudect` Welch t-test | Yes |
| `vpqc.mlkem` | **FIPS 203** (`ML-KEM-512/768/1024`) | 4-way SIMD SHAKE (`simd.U64x4`), zero-alloc NTT, cached `H(ek)`, CT Barrett reduction, ACVP KATs | Yes |
| `vpqc.mldsa` | **FIPS 204** (`ML-DSA-44/65/87`) | Pure-V SIMD SHAKE (`simd.U64x4`), lazy signed NTT, zero-alloc rejection loop, `x.crypto.mldsa` cross-verified | Yes |
| `vpqc.slhdsa` | **FIPS 205** (all **12/12** sets) | Pure-V 8-way SIMD SHA-256 (`simd.U32x8`) + 4-way SIMD SHAKE + midstate caching + TreeHash (optional OpenSSL FFI) | Yes (12/12), zero `-lcrypto` |
| `vpqc.hpke` (default) | **RFC 9180** (`DHKEM(X25519, HKDF-SHA256)`) | Classical RFC 9180 Base mode (`AES-128/256-GCM`, `ChaCha20-Poly1305`), Appendix A.1.1 KAT | Yes |
| `vpqc.codec` | Bounded raw-key PEM, DER SPKI/PKCS#8 & NIST CSOR OIDs | All 12 FIPS 205 + FIPS 203/204 OIDs + size-capped raw-key PEM + strict SPKI/PKCS#8 DER | Yes |
| `vpqc.migration` | **NIST IR 8547 / SP 800-227** | Source/`v.mod` + bounded X.509/PEM/CSR/DER OID scanner | Yes |

### Experimental / Draft / Custom Constructions (Disabled by Default — Opt-In Required)

| Package / API | Specification Status | Opt-In Guard |
|---|---|---|
| `vpqc.hpke` PQ suites (`0x0041`, `0x647a`) | **Draft (`draft-ietf-hpke-pq` / X-Wing)** — NOT finalized in RFC 9180 | `allow_experimental_unaudited: true` |
| `vpqc.hybrid` (`X25519MLKEM768`) | **Draft / Custom** (X-Wing `ct_T \|\| pk_T` + custom `vpqc-x25519-mlkem768-v1`) | `allow_experimental_unaudited: true` |
| `vpqc.hybrid` (`SecP256r1MLKEM768`) | **Draft / Custom** (TLS group `0x11eb` / RFC 10024: `pk_p256 \|\| ek_mlkem768`, `ct_p256 \|\| ct_mlkem768`, 64B `ss_p256 \|\| ss_mlkem`; optional custom combiners) | `allow_experimental_unaudited: true` |
| `vpqc.hybrid` (`X448MLKEM1024`) | **Custom** (pure-V RFC 7748 X448 + ML-KEM-1024, custom `vpqc-x448-mlkem1024-v1` combiner) | `allow_experimental_unaudited: true` |
| `vpqc.hybrid` (`Ed25519+ML-DSA-65`) | **Custom** (`vpqc-ed25519-mldsa65-v1` — NOT IETF LAMPS composite-sigs) | `allow_experimental_unaudited: true` |
| `vpqc.envelope` (`VPQC` v1 KEM-DEM) | **Custom wire format** (not CMS RFC 5652 / COSE RFC 9052) | `allow_experimental_unaudited: true` |

## Benchmarks (`v0.4.0`, single-core Ryzen 9 5900X, Pure-V vs OpenSSL `4.1.1`)

- **`ML-KEM` (all 9 ops beat OpenSSL `4.1.1`):** `ML-KEM-512` `13.4/12.9/18.8 us`
  (vs `21.3/17.9/26.5 us`), `ML-KEM-768` `22.3/19.5/27.1 us` (vs `32.7/24.5/36.5 us`),
  `ML-KEM-1024` `32.0/28.1/36.8 us` (vs `49.2/33.0/48.5 us`).
- **`ML-DSA`:** beats OpenSSL `4.1.1` on all 3 keygen (`36.5/69.9/91.2 us` vs
  `39.9/78.4/107.7 us`), all 3 verify (`16.2/21.2/29.9 us` vs `31.0/51.2/88.7 us`,
  up to **2.97x** faster), and `ML-DSA-87` sign (`157.0` vs `181.9 us`).
- **`Pure-V SLH-DSA-SHAKE-128f`:** beats OpenSSL `4.1.1` across all 3 ops
  (`679.7 / 16144.1 / 1083.5 us` vs `1048.3 / 24579.4 / 1476.1 us`, **1.36x-1.54x** faster).
- **`Pure-V SLH-DSA-SHA2-128f`:** **4.76x-5.69x** faster than `v0.3.0`
  (`259.0 / 6351.5 / 445.0 us`).
- **`X25519MLKEM768`:** **1.74x-2.12x** faster via constant-time Ref10 10-limb X25519
  (`81.9 / 142.5 / 91.7 us`).
- Full isolated per-op methodology & raw tables: [`benchmarks/RESULTS.md`](benchmarks/RESULTS.md).

## Strict Isolation Contract

- `v.mod` declares `dependencies: []`.
- `vpqc` **never** imports `vsl`, `vtl`, or `vql`.
- `x.crypto.slhdsa` is imported **only** in `slhdsa/slhdsa_d_vpqc_slhdsa_openssl.v`. Default
  builds do not link `-lcrypto` (`libcrypto_count=0`) while providing all 12 Pure-V FIPS 205
  `SLH-DSA` parameter sets.
- Production `keygen`, `encaps`, `sign`, and `seal` draw randomness exclusively from
  `crypto.rand.bytes`. Deterministic `*_derand` / `from_seed` APIs are explicitly documented for
  NIST/RFC KATs and reproducible tests only.
- Unaudited / draft / custom constructions are disabled by default and require explicit
  `allow_experimental_unaudited: true`.

## Verification

Run scoped single-package tests and examples from `~/.vmodules`:

```bash
v run vpqc/tools/check_isolation.vsh --root vpqc
v run vpqc/tools/audit_public_docs.vsh --root vpqc --summary
python3 vpqc/tools/verify_cryptography.py
./vpqc/bin/test
```

Optional OpenSSL 3.5+ SLH-DSA verification (only on hosts with OpenSSL >= 3.5):

```bash
v -no-parallel -cc gcc -d vpqc_slhdsa_openssl test ./vpqc/slhdsa
```

## Documentation & Governance

- [VPQC Documentation Portal](https://vlang-science.github.io/vpqc/)
- [Cryptographic Standards Audit (`v0.4.0`)](docs/CRYPTO_STANDARDS_AUDIT.md)
- [Independent Expert Review Gate (`v1.0.0` Blocker)](docs/EXPERT_REVIEW_GATE.md)
- [Vlang Science Project #5 — VPQC Post-Quantum Cryptography](https://github.com/orgs/vlang-science/projects/5)
- [Architecture & Module Boundaries](docs/ARCHITECTURE.md)
- [Examples](examples/README.md) & [Benchmarks](benchmarks/README.md)
- [ADRs](docs/adr/README.md)
- [Security & CVE Disclosure Policy](SECURITY.md)
- [Maintainers & Maintenance Model](MAINTAINERS.md)
- [Roadmap](ROADMAP.md)
- [Agent & Contributor Guide](AGENTS.md)

## Relationship with V Stdlib `x.crypto`

V's experimental standard library includes `x.crypto.mldsa` (pure-V FIPS 204),
`x.crypto.slhdsa` (OpenSSL 3.5+ wrapper), and `x.crypto.hpke` (classical RFC 9180),
while pure-V FIPS 203 (`x.crypto.mlkem`) is proposed upstream in
[`vlang/v#39823`](https://github.com/vlang/v/issues/39823).

`vpqc` complements `vlib/x/crypto` as a unified, **100% pure-V (`libcrypto_count=0`)**
suite covering FIPS 203 ML-KEM + FIPS 204 ML-DSA + all 12/12 pure-V FIPS 205 SLH-DSA
parameter sets, opt-in hybrid PQ-HPKE / composite signatures, PEM/OID codecs, and
NIST IR 8547 migration auditing. Cross-interoperability tests in
`mldsa/stdlib_interop_test.v` and `hpke/stdlib_interop_test.v` continuously verify
byte-for-byte parity against `vlib/x/crypto`.

## Community Acknowledgements & Prior Art

`vpqc` is an independent `vlang-science` module (`MIT`) with zero external VPM dependencies,
and respectfully acknowledges prior V and open-source cryptography work:

- [`bstnbuck/V-crypto`](https://github.com/bstnbuck/V-crypto) (`MIT`) for pioneering classic
  symmetric ciphers, block modes, and hash primitives in V (external community repository,
  separately maintained and licensed).
- Upstream V standard library contributors to `x.crypto.mldsa` (ported from Go's
  `crypto/internal/fips140/mldsa`, `BSD-3-Clause`), `x.crypto.slhdsa` (`MIT`), and
  `x.crypto.curve25519` (`MIT`).
- Public NIST and IETF specifications (**FIPS 203**, **FIPS 204**, **FIPS 205**, **RFC 9180**,
  **NIST IR 8547**, **NIST SP 800-227**, `draft-ietf-hpke-pq`, `draft-connolly-cfrg-xwing-kem`,
  `draft-ietf-tls-ecdhe-mlkem`, `draft-ietf-lamps-pq-composite-sigs`).

[cibadge]: https://github.com/vlang-science/vpqc/actions/workflows/ci.yml/badge.svg
[ciurl]: https://github.com/vlang-science/vpqc/actions/workflows/ci.yml
[vlintbadge]: https://github.com/vlang-science/vpqc/actions/workflows/v-lint.yml/badge.svg
[vlinturl]: https://github.com/vlang-science/vpqc/actions/workflows/v-lint.yml
[docsbadge]: https://img.shields.io/badge/Docs-VPQC%20Portal-0F766E.svg
[docsurl]: https://vlang-science.github.io/vpqc/
[projectbadge]: https://img.shields.io/badge/Roadmap-Project%20%235-7C3AED.svg
[projecturl]: https://github.com/orgs/vlang-science/projects/5
[licensebadge]: https://img.shields.io/badge/License-MIT-blue.svg
[licenseurl]: LICENSE
[purevpqcbadge]: https://img.shields.io/badge/Pure--V-FIPS%20203%20%7C%20204%20%7C%20205%20%7C%20RFC%209180-14B8A6.svg
[zerodepsbadge]: https://img.shields.io/badge/dependencies-%5B%5D-0F172A.svg
