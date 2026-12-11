# ACVP Evidence — ML-KEM-768 (FIPS 203)

This document records the provenance, scope, and verification commands for the
trimmed NIST ACVP test corpus vendored under `mlkem/testdata/`. It is **KAT
evidence only**: it does not close any gate in
[`docs/EXPERT_REVIEW_GATE.md`](EXPERT_REVIEW_GATE.md), it is not an external
audit, and nothing here makes `vpqc` production-ready. The Pre-Audit Notice in
`README.md` remains fully in force.

## Source

| Item | Value |
| --- | --- |
| Upstream repository | <https://github.com/usnistgov/ACVP-Server> |
| Pinned commit | `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (2026-12-01) |
| KeyGen file | `gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json` |
| EncapDecap file | `gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json` |
| ACVP `vsId` | 42 (keyGen), 42 (encapDecap) |
| Extraction date | 2026-12-11 |
| Extractor | `tools/extract_acvp_mlkem.py` |

The upstream `internalProjection.json` files merge the ACVP prompt and the
expected results per test case, so every expected byte in the vendored corpus
(`ek`, `dk`, `c`, `k`) was produced by the NIST ACVP server implementation,
not by this project.

## Scope of the vendored corpus

Only the groups needed for a first reproducible, externally anchored ML-KEM
slice are vendored:

| Corpus file | ACVP group | Cases | Fields kept |
| --- | --- | --- | --- |
| `mlkem/testdata/acvp_ml_kem_768_keygen.json` | keyGen tgId 2, AFT, ML-KEM-768 | 25 | `tcid`, `d`, `z`, `ek`, `dk` |
| `mlkem/testdata/acvp_ml_kem_768_encapdecap.json` | encapDecap tgId 2, AFT, encapsulation, ML-KEM-768 | 25 | `tcid`, `ek`, `dk`, `m`, `c`, `k` |

Explicitly **not** vendored in this slice: ML-KEM-512/1024 groups, and all VAL
groups (decapsulation and encapsulation/decapsulation key checks). VAL
coverage needs a separate design for mapping ACVP `testPassed` outcomes onto
this library's error surface.

Modifications relative to upstream (extraction, 2026-12-11): the corpus is
trimmed to the two groups above, hex strings are lowercased, the upstream
`tcId` key is renamed to `tcid` so the JSON decodes directly into the V test
structs, and a small provenance header (`source`, `pinned_commit`, `vs_id`,
`parameter_set`, `test_type`, `tg_id`) is added. No test vector value
(`d`, `z`, `ek`, `dk`, `m`, `c`, `k`) is modified.

Corpus checksums (reproduce with the extractor; they are also printed by it):

```text
acvp_ml_kem_768_keygen.json     sha256=e49f41095056626129672e17f9b84536faac793e4e4efe028ec3f8ab6acbd44d
acvp_ml_kem_768_encapdecap.json sha256=8747f34b42d4f4c2b0f64e392e21c3b766a932a6954b95ba7fd910faeacd28cb
```

Regeneration (downloads the pinned upstream files):

```bash
python3 tools/extract_acvp_mlkem.py
```

## How the corpus is enforced

1. **V, byte-for-byte** — `mlkem/acvp_test.v` embeds both corpus files and
   asserts, for all 50 cases:
   - `keygen_derand(.ml_kem_768, d, z)` reproduces the NIST `ek`/`dk`;
   - `encaps_derand(ek, m)` reproduces the NIST `c`/`k`;
   - `decaps(dk, c)` returns the NIST `k` (the ACVP projection carries `dk`).
2. **OpenSSL, independent re-derivation** — `verify_acvp_mlkem_corpus` in
   `tools/verify_cryptography.py` re-derives every keyGen `(ek, dk)` from
   `seed = d || z` through OpenSSL `EVP_PKEY` ML-KEM-768 and compares
   byte-for-byte with the corpus, and checks every encapsulation record for
   FIPS 203 structural consistency (field lengths, `dk` embeds `ek`, and the
   embedded `H(ek)` matches SHA3-256 of `ek`). This confirms the corpus
   itself against a second independent implementation; it deliberately makes
   no claim about the V code, which is covered by (1).

Verification commands (per `CONTRIBUTING.md`, run from `~/.vmodules`; on the
reference workstation wrap `v` as described in `AGENTS.md` §4):

```bash
v -no-parallel -cc gcc test ./vpqc/mlkem
python3 vpqc/tools/verify_cryptography.py
```

## NIST license notice

The ACVP files are redistributed under the NIST software notice published in
the `usnistgov/ACVP-Server` README (acknowledgement: the National Institute
of Standards and Technology is the source of the original test vectors):

> NIST-developed software is provided by NIST as a public service. You may
> use, copy, and distribute copies of the software in any medium, provided
> that you keep intact this entire notice. You may improve, modify, and
> create derivative works of the software or any portion of the software, and
> you may copy and distribute such modifications or works. Modified works
> should carry a notice stating that you changed the software and should note
> the date and nature of any such change. Please explicitly acknowledge the
> National Institute of Standards and Technology as the source of the
> software.
>
> You are solely responsible for determining the appropriateness of using and
> distributing the software and you assume all risks associated with its use,
> including but not limited to the risks and costs of program errors,
> compliance with applicable laws, damage to or loss of data, programs or
> equipment, and the unavailability or interruption of operation. This
> software is not intended to be used in any situation where a failure could
> cause risk of injury or damage to property. The software developed by NIST
> employees is not subject to copyright protection within the United States.

The modifications (trimming, lowercasing, key rename, provenance header) are
described under "Scope of the vendored corpus" above and were made on
2026-12-11.
