# VPQC Architecture

## 1. Ecosystem Dependency Boundary (`ADR-001` / `ADR-004`)

`vpqc` sits in an isolated trust boundary that depends **only** on V's standard library
(`crypto.*`, `x.crypto.mldsa`, `x.crypto.curve25519`, `encoding.base64`, and conditionally
`x.crypto.slhdsa`):

```text
          V Stdlib (crypto.*, x.crypto.*)
                        |
                        v
               vlang-science/vpqc
               (dependencies: [])
      [ZERO imports of vsl, vtl, or vql]
```

## 2. Package Architecture

| Package | Responsibility | Key Security Invariants |
|---|---|---|
| `subtle` | Constant-time comparisons/copies and volatile `zeroize` | Compiler memory barrier prevents dead-store elimination |
| `mlkem` | Pure-V FIPS 203 (`ML-KEM-512`, `768`, `1024`) | Exact NTT over $\mathbb{Z}_{3329}[X]/(X^{256}+1)$; `ek` modulus check `< 3329`; constant-time implicit rejection |
| `mldsa` | Pure-V FIPS 204 wrapper over `x.crypto.mldsa` | Context `<= 255` bytes; explicit key/sig size checks; key `zeroize` state |
| `slhdsa` | Pure-V FIPS 205 (all 12 SHA2/SHAKE variants) + optional OpenSSL FFI | `import x.crypto.slhdsa` isolated to `slhdsa_d_vpqc_slhdsa_openssl.v`; zero `-lcrypto` in default Pure-V build |
| `hybrid` | `X25519MLKEM768` KEM & `Ed25519+ML-DSA-65` signatures | `1216 B` `ek`, `1120 B` `ct`, `32 B` `ss`; composite dual verification; zero/low-order point checks |
| `hpke` | RFC 9180 Base-mode PQ-Hybrid HPKE | `X25519MLKEM768` / `ML-KEM-768` + `HKDF-SHA256` + `ChaCha20-Poly1305` / `AES-256-GCM`; sequence nonce XOR + zeroization |
| `envelope` | Authenticated PQC KEM-DEM envelope | `HKDF-SHA256` key schedule + `AES-256-CTR` + `HMAC-SHA256` + optional `ML-DSA-65` sender binding |
| `codec` | Bounded PEM armor & NIST PQC CSOR OIDs | Strict payload/input size caps + label validation |
| `migration` | NIST IR 8547 / SP 800-227 inventory auditor | Bounded recursive directory scan + V remediation snippets + JSON & Markdown reports |

## 3. Randomness & Determinism Separation

- Production functions (`keygen`, `encaps`, `sign`, `generate`, `seal`) obtain entropy
  exclusively via `crypto.rand.bytes`.
- Deterministic functions (`keygen_derand`, `encaps_derand`, `from_seed`, `pure_from_seed`,
  `sig_keypair_from_seeds`, `sign_mu`) are explicitly named and documented for NIST ACVP/KAT
  testing and reproducible test suites only.

## 4. Conditional FFI Isolation (`vpqc.slhdsa`)

V stdlib's `x.crypto.slhdsa` unconditionally emits `#flag -lcrypto` and panics at `init()` if
linked against OpenSSL < 3.5. To keep Pure-V builds portable and dependency-free:

- `slhdsa/slhdsa_pure.v`: provides 100% Pure-V FIPS 205 `SLH-DSA-SHAKE-128f` and
  `SLH-DSA-SHAKE-128s` with zero C/OpenSSL linkage.
- `slhdsa/slhdsa_notd_vpqc_slhdsa_openssl.v` (default): routes `shake_128f`/`shake_128s` to
  Pure V and returns an explicit `!` capability error for SHA2/192/256 variants with zero
  `-lcrypto` linkage.
- `slhdsa/slhdsa_d_vpqc_slhdsa_openssl.v` (`-d vpqc_slhdsa_openssl`): exposes all 12 FIPS 205
  variants via `x.crypto.slhdsa` for hosts with OpenSSL >= 3.5.
- `tools/check_isolation.py` enforces this boundary in CI.

## 5. Community Attribution & Scope Separation

- Classic symmetric/hash community libraries such as `bstnbuck/V-crypto` (`MIT`) remain
  independent external projects; `vpqc` avoids duplicating general-purpose legacy ciphers and
  focuses strictly on NIST-standardized PQC, hybrid transition schemes, and PQC migration
  tooling.
- Upstream V stdlib `x.crypto.mldsa` (`BSD-3-Clause` Go origin) and `x.crypto.slhdsa` (`MIT`)
  are acknowledged in [`LICENSE`](../LICENSE) and [`README.md`](../README.md).

## 6. Supporting Repository Directories

- `assets/`: Official vector and PNG VPQC brand assets (`vpqc-logo.svg`, `vpqc-logo.png`).
- `examples/` & `benchmarks/`: Self-contained Pure-V demonstrations and `-prod` benchmarks.
- `tools/`, `bin/`, `.github/`: Isolation/doc audits, scoped test runner, and CI/Danger policies.
