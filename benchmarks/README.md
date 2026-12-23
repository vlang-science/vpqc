# VPQC Benchmarks

Reproducible benchmark suite for `vpqc` (`ML-KEM`, `ML-DSA`, Pure-V `SLH-DSA`,
`X25519MLKEM768`, and `envelope`), paired with OpenSSL / Python `cryptography` baselines.

## Rules

1. Compile `benchmarks/vpqc_bench.v` separately with `-prod -no-prod-options -cflags -O3 -cflags
   -fno-lto` (never time `v run`).
2. Warm-up iterations execute outside timing loops.
3. Publish hardware specs, OS, V compiler commit, flags, iteration counts, and raw results.

## Running

```bash
VJOBS=1 v -no-parallel -cc gcc -prod -no-prod-options -cflags -O3 -cflags -fno-lto \
  -o /tmp/vpqc_bench ./vpqc/benchmarks/vpqc_bench.v
v run ./vpqc/benchmarks/run_benchmarks.vsh --binary /tmp/vpqc_bench
```
