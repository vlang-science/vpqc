# VPQC Examples

Self-contained Pure-V examples demonstrating `vpqc` `v0.4.0`:

| Example | Standard / Status | Description |
|---|---|---|
| `mlkem_key_exchange/` | **FIPS 203** | ML-KEM-768 encapsulation, decapsulation, and `zeroize` |
| `mldsa_signed_document/` | **FIPS 204** | ML-DSA-65 signing with `vpqc.codec` raw-key PEM round-trip |
| `slhdsa_pure_v_signature/` | **FIPS 205** | Pure-V `SLH-DSA-SHAKE-128f` with zero `-lcrypto` linkage |
| `hpke_rfc9180_dhkem/` | **RFC 9180** | Standardized `DHKEM(X25519, HKDF-SHA256)` Base-mode HPKE |
| `nist_ir8547_migration_audit/` | **NIST IR 8547 / SP 800-227** | Recursive source/manifest/X.509 inventory & Markdown report |
| `hybrid_x25519_mlkem768/` | **Experimental / Opt-in** | `X25519MLKEM768` hybrid KEM (`allow_experimental_unaudited: true`) |
| `pqc_authenticated_envelope/` | **Experimental / Opt-in** | Custom `VPQC` v1 KEM-DEM envelope (`allow_experimental_unaudited: true`) |

Run any example from `~/.vmodules`:

```bash
v -no-parallel -cc gcc run ./vpqc/examples/mlkem_key_exchange
```
