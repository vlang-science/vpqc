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

`vpqc` (`v0.3.0`) is the Pure-V Post-Quantum Cryptography module for the **Vlang Science**
ecosystem (`vlang-science/vpqc`). It delivers standardized NIST PQC primitives (**FIPS 203**,
**FIPS 204**, full **12/12 FIPS 205**), **RFC 9180 PQ-Hybrid HPKE**, hybrid KEM and composite
signatures, authenticated KEM-DEM envelopes, bounded PEM/OID codecs, runnable examples,
reproducible benchmarks, and NIST IR 8547 / SP 800-227 source + X.509/PEM/CSR migration auditing
with **strict cryptographic isolation** (`dependencies: []`, `libcrypto_count=0`).

## Packages

| Package | Standard | Implementation | Default Pure-V |
|---|---|---|---|
| `vpqc.subtle` | Constant-time & zeroization | `crypto.subtle`, volatile `wipe_bytes`, `dudect` Welch t-test | Yes |
| `vpqc.mlkem` | **FIPS 203** (`ML-KEM-512/768/1024`) | Zero-alloc stack SHAKE/NTT, CT Barrett reduction, KATs | Yes |
| `vpqc.mldsa` | **FIPS 204** (`ML-DSA-44/65/87`) | Pure V wrapper over `x.crypto.mldsa` with in-place zeroize | Yes |
| `vpqc.slhdsa` | **FIPS 205** (all **12/12** sets) | Pure-V `SHAKE-*` & `SHA2-*` + TreeHash (optional OpenSSL FFI) | Yes (12/12), zero `-lcrypto` |
| `vpqc.hpke` | **RFC 9180** PQ-Hybrid HPKE | `X25519MLKEM768`/`ML-KEM-768` + `HKDF-SHA256` + AEAD | Yes |
| `vpqc.hybrid` | `X25519MLKEM768` & `Ed25519+ML-DSA-65` | `x.crypto.curve25519` + `vpqc.mlkem` + `crypto.ed25519` + `vpqc.mldsa` | Yes |
| `vpqc.envelope` | Authenticated PQC KEM-DEM | `ML-KEM-768`/`X25519MLKEM768` + `HKDF-SHA256` + `AES-256-CTR` + `HMAC` | Yes |
| `vpqc.codec` | Bounded PEM armor & NIST OIDs | All 12 FIPS 205 + FIPS 203/204 OIDs + size-capped PEM | Yes |
| `vpqc.migration` | **NIST IR 8547 / SP 800-227** | Source/`v.mod` + bounded X.509/PEM/CSR/DER OID scanner | Yes |

## Benchmarks (`v0.3.0`, single-core Ryzen 9 5900X, Pure-V vs OpenSSL `4.1.1`)

- **`ML-KEM-512`:** `65.6 us/op` (**1.71x** vs `v0.2.0`; beats OpenSSL `4.1.1` `69.5 us/op`).
- **`ML-KEM-768`:** `102.5 us/op` (**1.82x** vs `v0.2.0`; decaps `37.3` vs OpenSSL `37.8 us`).
- **`ML-KEM-1024`:** `154.4 us/op` (**1.93x** vs `v0.2.0`; keygen `49.4` vs OpenSSL `49.8 us`).
- **`ML-DSA` Verify:** beats OpenSSL `4.1.1` across all 3 sizes (`ML-DSA-65`: `41.6` vs `51.2 us`,
  `ML-DSA-87`: `62.2` vs `89.1 us`).
- Full isolated per-op methodology & raw tables: [`benchmarks/RESULTS.md`](benchmarks/RESULTS.md).

## Strict Isolation Contract

- `v.mod` declares `dependencies: []`.
- `vpqc` **never** imports `vsl`, `vtl`, or `vql`.
- `x.crypto.slhdsa` is imported **only** in `slhdsa/slhdsa_d_vpqc_slhdsa_openssl.v`. Default
  builds do not link `-lcrypto` (`libcrypto_count=0`) while providing all 12 Pure-V FIPS 205
  `SLH-DSA` parameter sets.
- Production `keygen`, `encaps`, `sign`, and `seal` draw randomness exclusively from
  `crypto.rand.bytes`. Deterministic `*_derand` / `from_seed` APIs are explicitly documented for
  NIST KATs and reproducible tests only.

## Verification

Run scoped single-package tests and examples from `~/.vmodules`:

```bash
python3 vpqc/tools/check_isolation.py --root vpqc
python3 vpqc/tools/audit_public_docs.py --root vpqc --summary
./vpqc/bin/test
```

Optional OpenSSL 3.5+ SLH-DSA verification (only on hosts with OpenSSL >= 3.5):

```bash
v -no-parallel -cc gcc -d vpqc_slhdsa_openssl test ./vpqc/slhdsa
```

## Documentation & Governance

- [VPQC Documentation Portal](https://vlang-science.github.io/vpqc/)
- [Vlang Science Project #5 — VPQC Post-Quantum Cryptography](https://github.com/orgs/vlang-science/projects/5)
- [Architecture & Module Boundaries](docs/ARCHITECTURE.md)
- [Examples](examples/README.md) & [Benchmarks](benchmarks/README.md)
- [ADRs](docs/adr/README.md)
- [Security & CVE Disclosure Policy](SECURITY.md)
- [Maintainers & Maintenance Model](MAINTAINERS.md)
- [Roadmap](ROADMAP.md)
- [Agent & Contributor Guide](AGENTS.md)

## Community Acknowledgements & Prior Art

`vpqc` is an independent `vlang-science` module (`MIT`) with zero external VPM dependencies,
and respectfully acknowledges prior V and open-source cryptography work:

- [`bstnbuck/V-crypto`](https://github.com/bstnbuck/V-crypto) (`MIT`) for pioneering classic
  symmetric ciphers, block modes, and hash primitives in V (external community repository,
  separately maintained and licensed).
- Upstream V standard library contributors to `x.crypto.mldsa` (ported from Go's
  `crypto/internal/fips140/mldsa`, `BSD-3-Clause`), `x.crypto.slhdsa` (`MIT`), and
  `x.crypto.curve25519` (`MIT`).
- Public NIST post-quantum specifications (**FIPS 203**, **FIPS 204**, **FIPS 205**, **NIST IR
  8547**, **NIST SP 800-227**) and IETF `draft-ietf-tls-ecdhe-mlkem`.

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
[purevpqcbadge]: https://img.shields.io/badge/Pure--V-FIPS%20203%20%7C%20204%20%7C%20205-14B8A6.svg
[zerodepsbadge]: https://img.shields.io/badge/dependencies-%5B%5D-0F172A.svg
