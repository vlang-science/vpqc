# AGENTS.md — Maintainer & AI Agent Guide for `vlang-science/vpqc`

This file defines the operational and security rules for human maintainers and AI coding
agents working on `vlang-science/vpqc`. Read it alongside
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md),
[`docs/CRYPTO_STANDARDS_AUDIT.md`](docs/CRYPTO_STANDARDS_AUDIT.md),
[`docs/EXPERT_REVIEW_GATE.md`](docs/EXPERT_REVIEW_GATE.md),
[`SECURITY.md`](SECURITY.md), [`MAINTAINERS.md`](MAINTAINERS.md), and
[`CONTRIBUTING.md`](CONTRIBUTING.md).

---

## 1. Strict Cryptographic Isolation Boundary

`vpqc` (`v.mod`: `name: 'vpqc'`, `version: '0.4.0'`, `dependencies: []`) is the **isolated
cryptographic boundary** of the Vlang Science ecosystem (`ADR-001`, `ADR-004`).

- **NEVER** add `vsl`, `vtl`, `vql`, or external VPM dependencies to `v.mod`.
- **NEVER** import `vsl.*`, `vtl.*`, or `vql.*` anywhere in `vpqc`.
- **ONLY** `slhdsa/slhdsa_d_vpqc_slhdsa_openssl.v` may `import x.crypto.slhdsa`. Default Pure-V
  builds without `-d vpqc_slhdsa_openssl` MUST compile with zero `-lcrypto` linkage.
- **NEVER** enable draft or custom cryptographic constructions (`draft-ietf-hpke-pq`, `vpqc.hybrid`,
  `vpqc.envelope`) as production defaults; keep them behind `allow_experimental_unaudited: true`.
- Run `v run tools/check_isolation.vsh` before every commit or PR.

---

## 2. Canonical Directory Map

| Path | Responsibility | Notes |
|---|---|---|
| `assets/` | Brand vector logo and raster exports (`vpqc-logo.{svg,png}`) | Referenced by `README.md` |
| `subtle/` | Volatile zeroization (`wipe.h`, `wipe.v`) + `crypto.subtle` wrappers | Prevents dead-store elimination |
| `mlkem/` | Pure-V FIPS 203 (`ML-KEM-512`, `768`, `1024`) | Constant-time implicit rejection + `ek` modulus check |
| `mldsa/` | Pure-V FIPS 204 (`ML-DSA-44`, `65`, `87`) with SIMD SHAKE & lazy NTT | Cross-verified against `x.crypto.mldsa`; enforces `context.len <= 255`, `zeroize` |
| `slhdsa/` | Pure-V FIPS 205 (all 12 variants) + optional OpenSSL FFI | Paired `_d_` / `_notd_` files; zero `-lcrypto` by default |
| `hpke/` | RFC 9180 `DHKEM(X25519, HKDF-SHA256)` + opt-in `draft-ietf-hpke-pq` | Default `0x0020`; PQ suites gated via `allow_experimental_unaudited: true` |
| `hybrid/` | Experimental `X25519MLKEM768`, `SecP256r1MLKEM768`, `X448MLKEM1024` & `Ed25519+ML-DSA-65` | Gated behind `allow_experimental_unaudited: true` |
| `envelope/` | Experimental custom `VPQC` v1 KEM-DEM envelope | Gated behind `allow_experimental_unaudited: true` |
| `codec/` | Bounded raw-key PEM armor & NIST PQC CSOR OID catalog | Enforces strict input/payload size caps |
| `migration/` | NIST IR 8547 / SP 800-227 inventory + X.509/PEM/CSR/DER scanner | Bounded `scan_directory` + V remediation snippets |
| `examples/` | 7 self-contained runnable Pure-V examples | Compiled & run by `bin/test` |
| `benchmarks/` | Reproducible `-prod` benchmark suite & Python/OpenSSL baselines | Never time `v run` |
| `tools/` | `audit_public_docs.vsh`, `check_isolation.vsh`, `extract_acvp_mlkem.vsh`, `verify_cryptography.py` | Enforced in CI |
| `bin/` | Scoped single-package test & example runner (`bin/test`) | Sequential single-package `v test` invocations |
| `docs/` | `ARCHITECTURE.md`, `CRYPTO_STANDARDS_AUDIT.md`, `EXPERT_REVIEW_GATE.md`, `adr/` | |
| `.github/` | CI workflows (`ci.yml`, `v-lint.yml`, `danger.yml`) & Danger checks | Linked-issue PR policy |

Sync rule: whenever a new top-level directory is approved, update this table,
`docs/ARCHITECTURE.md`, and `knownTopLevelDirs` in `.github/danger/danger-core.mjs` together.

---

## 3. Cryptographic Hygiene Rules

1. **Randomness:** Production `keygen`, `encaps`, `sign`, and `seal` functions MUST draw entropy
   exclusively from `crypto.rand.bytes`.
2. **Deterministic APIs:** Deterministic variants MUST be named `*_derand`, `derive_keypair`,
   `from_seed`, or `*_from_seeds` with doc warnings restricting them to KATs and tests.
3. **Constant-Time & Implicit Rejection:** Never branch on secret values, private keys, or
   decrypted plaintexts. `mlkem.decaps` MUST always return a shared secret via constant-time
   comparison + `subtle.constant_time_copy`.
4. **Zeroization:** Wipe sensitive temporary keys, seeds, and shared secrets with
   `vpqc.subtle.zeroize` before returning. Never log or embed secret material in errors or
   panics.
5. **Public Documentation:** Every `pub` declaration in non-test `.v` files MUST have an
   immediate `//` doc comment (`missing_public_docs=0`).

---

## 4. Local Workstation Safety

Execute local V commands from `/home/ulisesjcf/.vmodules`, one process at a time (`pgrep -a -x
v`), wrapped in `flock` and `systemd-run --user --scope` with `MemoryMax=2G`,
`MemorySwapMax=0`, `CPUQuota=150%`, `VJOBS=1`, `v -no-parallel -cc gcc`, running **one package
per `v test` invocation**.
