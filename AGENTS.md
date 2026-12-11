# AGENTS.md — Maintainer & AI Agent Guide for `vlang-science/vpqc`

This file defines the operational and security rules for human maintainers and AI coding
agents working on `vlang-science/vpqc`. Read it alongside
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`SECURITY.md`](SECURITY.md),
[`MAINTAINERS.md`](MAINTAINERS.md), and [`CONTRIBUTING.md`](CONTRIBUTING.md).

---

## 1. Strict Cryptographic Isolation Boundary

`vpqc` (`v.mod`: `name: 'vpqc'`, `version: '0.2.0'`, `dependencies: []`) is the **isolated
cryptographic boundary** of the Vlang Science ecosystem (`ADR-001`, `ADR-004`).

- **NEVER** add `vsl`, `vtl`, `vql`, or external VPM dependencies to `v.mod`.
- **NEVER** import `vsl.*`, `vtl.*`, or `vql.*` anywhere in `vpqc`.
- **ONLY** `slhdsa/slhdsa_d_vpqc_slhdsa_openssl.v` may `import x.crypto.slhdsa`. Default Pure-V
  builds without `-d vpqc_slhdsa_openssl` MUST compile with zero `-lcrypto` linkage.
- Run `python3 tools/check_isolation.py` before every commit or PR.

---

## 2. Canonical Directory Map

| Path | Responsibility | Notes |
|---|---|---|
| `assets/` | Brand vector logo and raster exports (`vpqc-logo.{svg,png}`) | Referenced by `README.md` |
| `subtle/` | Volatile zeroization (`wipe.h`, `wipe.v`) + `crypto.subtle` wrappers | Prevents dead-store elimination |
| `mlkem/` | Pure-V FIPS 203 (`ML-KEM-512`, `768`, `1024`) | Constant-time implicit rejection + `ek` modulus check |
| `mldsa/` | Pure-V FIPS 204 wrapper over `x.crypto.mldsa` (`ML-DSA-44`, `65`, `87`) | Enforces `context.len <= 255`, length checks, `zeroize` |
| `slhdsa/` | Pure-V FIPS 205 (all 12 variants) + optional OpenSSL FFI | Paired `_d_` / `_notd_` files; zero `-lcrypto` by default |
| `hybrid/` | `X25519MLKEM768` hybrid KEM & `Ed25519+ML-DSA-65` signatures | Built on `x.crypto.curve25519`, `crypto.ed25519`, `mlkem`, `mldsa` |
| `hpke/` | RFC 9180 Base-mode PQ-Hybrid HPKE | `X25519MLKEM768` / `ML-KEM-768` + `HKDF-SHA256` + `ChaCha20-Poly1305` / `AES-256-GCM` |
| `envelope/` | Authenticated KEM-DEM PQC envelope | `HKDF-SHA256` + `AES-256-CTR` + `HMAC-SHA256` + optional `ML-DSA-65` |
| `codec/` | Bounded PEM armor & NIST PQC CSOR OID catalog | Enforces strict input/payload size caps |
| `migration/` | NIST IR 8547 / SP 800-227 inventory scanner & JSON/MD reporter | Bounded `scan_directory` + V remediation snippets |
| `examples/` | 6 self-contained runnable Pure-V examples | Compiled & run by `bin/test` |
| `benchmarks/` | Reproducible `-prod` benchmark suite & Python/OpenSSL baselines | Never time `v run` |
| `tools/` | `audit_public_docs.py`, `check_isolation.py`, `verify_cryptography.py` | Enforced in CI |
| `bin/` | Scoped single-package test & example runner (`bin/test`) | Sequential single-package `v test` invocations |
| `docs/` | `ARCHITECTURE.md` and `docs/adr/` (`ADR-001`, `ADR-004`, `ADR-005`) | |
| `.github/` | CI workflows (`ci.yml`, `v-lint.yml`, `danger.yml`) & Danger checks | Linked-issue PR policy |

Sync rule: whenever a new top-level directory is approved, update this table,
`docs/ARCHITECTURE.md`, and `knownTopLevelDirs` in `.github/danger/danger-core.mjs` together.

---

## 3. Cryptographic Hygiene Rules

1. **Randomness:** Production `keygen`, `encaps`, `sign`, and `seal` functions MUST draw entropy
   exclusively from `crypto.rand.bytes`.
2. **Deterministic APIs:** Deterministic variants MUST be named `*_derand`, `from_seed`, or
   `*_from_seeds` with doc warnings restricting them to NIST KATs and reproducible tests.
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
v`), wrapped in `flock` and `systemd-run --user --scope` with `MemoryHigh=1G`,
`MemoryMax=1536M`, `MemorySwapMax=0`, `CPUQuota=150%`, `TasksMax=64`, `VJOBS=1`, `v
-no-parallel -cc gcc`, running **one package per `v test` invocation**.
