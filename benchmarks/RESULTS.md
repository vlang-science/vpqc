# VPQC v0.4.0 Benchmark Results

Measured on **2026-12-28** pinned to a single core (`taskset -c 0`) with zero external C crypto
linkage (`LIBCRYPTO_COUNT=0`).

## Environment

- **CPU:** AMD Ryzen 9 5900X 12-Core Processor (24 logical CPUs, pinned via `taskset -c 0`)
- **OS:** Linux 7.3.9-arch1-1 (`x86_64`)
- **V Compiler:** `V 0.5.3 65b0966`
- **Flags:** `-no-parallel -cc gcc -prod -no-prod-options` with
  `-cflags -O3 -cflags -march=native -cflags -fno-lto` (`VJOBS=1`)
- **OpenSSL Baseline:** `OpenSSL 4.1.1 1 Dec 2026` (`benchmarks/openssl_bench.c` via
  `gcc -O3 -march=native -lcrypto`)
- **Python Baseline:** `cryptography 51.0.1`

## Before vs After (`v0.3.0` -> `v0.4.0` SIMD + Zero-Alloc)

Median per-operation latency (`us`, single-core `taskset -c 0`) compared directly against
OpenSSL `4.1.1` (C + hand-tuned AVX2/SHA-NI assembly):

| Operation | `vpqc v0.3.0` (`us`) | `vpqc v0.4.0` (`us`) | Speedup | OpenSSL `4.1.1` (`us`) | `vpqc` vs OpenSSL |
|---|---:|---:|---:|---:|---:|
| `ML-KEM-512 keygen` | 18.8 | **13.4** | **1.40x** | 21.3 | **1.59x faster** |
| `ML-KEM-512 encaps` | 19.2 | **12.9** | **1.49x** | 17.9 | **1.39x faster** |
| `ML-KEM-512 decaps` | 24.0 | **18.8** | **1.28x** | 26.5 | **1.41x faster** |
| `ML-KEM-768 keygen` | 31.0 | **22.3** | **1.39x** | 32.7 | **1.47x faster** |
| `ML-KEM-768 encaps` | 31.2 | **19.5** | **1.60x** | 24.5 | **1.26x faster** |
| `ML-KEM-768 decaps` | 37.1 | **27.1** | **1.37x** | 36.5 | **1.35x faster** |
| `ML-KEM-1024 keygen` | 48.3 | **32.0** | **1.51x** | 49.2 | **1.54x faster** |
| `ML-KEM-1024 encaps` | 48.1 | **28.1** | **1.71x** | 33.0 | **1.17x faster** |
| `ML-KEM-1024 decaps` | 54.7 | **36.8** | **1.49x** | 48.5 | **1.32x faster** |
| `ML-DSA-44 keygen` | 94.7 | **36.5** | **2.59x** | 39.9 | **1.09x faster** |
| `ML-DSA-44 sign` | 170.7 | **89.1** | **1.92x** | 80.5 | 0.90x |
| `ML-DSA-44 verify` | 30.3 | **16.2** | **1.87x** | 31.0 | **1.91x faster** |
| `ML-DSA-65 keygen` | 165.0 | **69.9** | **2.36x** | 78.4 | **1.12x faster** |
| `ML-DSA-65 sign` | 328.3 | **141.8** | **2.32x** | 139.9 | 0.99x |
| `ML-DSA-65 verify` | 41.4 | **21.2** | **1.95x** | 51.2 | **2.42x faster** |
| `ML-DSA-87 keygen` | 257.2 | **91.2** | **2.82x** | 107.7 | **1.18x faster** |
| `ML-DSA-87 sign` | 355.3 | **157.0** | **2.26x** | 181.9 | **1.16x faster** |
| `ML-DSA-87 verify` | 60.1 | **29.9** | **2.01x** | 88.7 | **2.97x faster** |
| `Pure-V SLH-DSA-SHAKE-128f keygen` | 1686.3 | **679.7** | **2.48x** | 1048.3 | **1.54x faster** |
| `Pure-V SLH-DSA-SHAKE-128f sign` | 39515.5 | **16144.1** | **2.45x** | 24579.4 | **1.52x faster** |
| `Pure-V SLH-DSA-SHAKE-128f verify` | 2367.9 | **1083.5** | **2.19x** | 1476.1 | **1.36x faster** |
| `Pure-V SLH-DSA-SHA2-128f keygen` | 1474.8 | **259.0** | **5.69x** | 203.1 | 0.78x (vs HW SHA-NI) |
| `Pure-V SLH-DSA-SHA2-128f sign` | 34395.4 | **6351.5** | **5.42x** | 4720.3 | 0.74x (vs HW SHA-NI) |
| `Pure-V SLH-DSA-SHA2-128f verify` | 2119.5 | **445.0** | **4.76x** | 287.5 | 0.65x (vs HW SHA-NI) |
| `X25519MLKEM768 keygen` | 155.1 | **81.9** | **1.89x** | 61.2 | 0.75x |
| `X25519MLKEM768 encaps` | 301.5 | **142.5** | **2.12x** | 76.1 | 0.53x |
| `X25519MLKEM768 decaps` | 159.7 | **91.7** | **1.74x** | 61.4 | 0.67x |

## Pure-V `vpqc v0.4.0` Per-Operation Timings

| Operation | Iters | Median (`us`) | p95 (`us`) | Mean (`us/op`) | Throughput (`ops/s`) |
|---|---:|---:|---:|---:|---:|
| `ML-KEM-512 keygen` | 200 | 13.4 | 19.8 | 14.4 | 69,460.7 |
| `ML-KEM-512 encaps` | 200 | 12.9 | 20.1 | 14.0 | 71,451.2 |
| `ML-KEM-512 decaps` | 200 | 18.8 | 27.9 | 20.9 | 47,948.9 |
| `ML-KEM-768 keygen` | 200 | 22.3 | 23.0 | 22.4 | 44,551.8 |
| `ML-KEM-768 encaps` | 200 | 19.5 | 20.1 | 19.7 | 50,826.1 |
| `ML-KEM-768 decaps` | 200 | 27.1 | 76.0 | 30.4 | 32,942.2 |
| `ML-KEM-1024 keygen` | 200 | 32.0 | 33.5 | 33.2 | 30,151.4 |
| `ML-KEM-1024 encaps` | 200 | 28.1 | 30.1 | 29.3 | 34,183.7 |
| `ML-KEM-1024 decaps` | 200 | 36.8 | 42.4 | 38.5 | 26,001.8 |
| `ML-DSA-44 keygen` | 60 | 36.5 | 74.7 | 38.8 | 25,794.5 |
| `ML-DSA-44 sign` | 60 | 89.1 | 324.4 | 119.4 | 8,374.7 |
| `ML-DSA-44 verify` | 60 | 16.2 | 16.4 | 16.2 | 61,548.8 |
| `ML-DSA-65 keygen` | 60 | 69.9 | 111.1 | 73.7 | 13,561.3 |
| `ML-DSA-65 sign` | 60 | 141.8 | 478.2 | 183.2 | 5,459.9 |
| `ML-DSA-65 verify` | 60 | 21.2 | 21.4 | 21.2 | 47,115.6 |
| `ML-DSA-87 keygen` | 60 | 91.2 | 128.1 | 98.2 | 10,183.5 |
| `ML-DSA-87 sign` | 60 | 157.0 | 682.2 | 226.3 | 4,418.4 |
| `ML-DSA-87 verify` | 60 | 29.9 | 30.2 | 30.0 | 33,323.7 |
| `Pure-V SLH-DSA-SHAKE-128f keygen` | 5 | 679.7 | 706.9 | 678.3 | 1,474.2 |
| `Pure-V SLH-DSA-SHAKE-128f sign` | 5 | 16144.1 | 16909.1 | 16240.4 | 61.6 |
| `Pure-V SLH-DSA-SHAKE-128f verify` | 5 | 1083.5 | 1113.5 | 1080.2 | 925.7 |
| `Pure-V SLH-DSA-SHA2-128f keygen` | 5 | 259.0 | 296.7 | 266.0 | 3,759.1 |
| `Pure-V SLH-DSA-SHA2-128f sign` | 5 | 6351.5 | 6382.1 | 6358.6 | 157.3 |
| `Pure-V SLH-DSA-SHA2-128f verify` | 5 | 445.0 | 449.2 | 445.1 | 2,246.9 |
| `X25519MLKEM768 keygen` | 200 | 81.9 | 88.3 | 83.9 | 11,914.8 |
| `X25519MLKEM768 encaps` | 200 | 142.5 | 159.9 | 145.6 | 6,868.4 |
| `X25519MLKEM768 decaps` | 200 | 91.7 | 140.0 | 96.1 | 10,410.2 |
| `HPKE RFC9180 DHKEM-X25519 ChaCha20 1KiB hpke_seal` | 100 | 139.9 | 179.8 | 143.5 | 6,969.5 |
| `HPKE RFC9180 DHKEM-X25519 ChaCha20 1KiB hpke_open` | 100 | 79.0 | 87.1 | 81.0 | 12,345.4 |
| `HPKE X25519MLKEM768 ChaCha20 1KiB hpke_seal` | 100 | 154.2 | 205.6 | 159.8 | 6,256.2 |
| `HPKE X25519MLKEM768 ChaCha20 1KiB hpke_open` | 100 | 103.9 | 123.9 | 106.6 | 9,378.1 |
| `HPKE ML-KEM-768 AES256GCM 1KiB hpke_seal` | 100 | 222.5 | 268.1 | 227.6 | 4,394.6 |
| `HPKE ML-KEM-768 AES256GCM 1KiB hpke_open` | 100 | 233.4 | 281.4 | 237.0 | 4,219.8 |
| `Envelope X25519MLKEM768 1KiB seal` | 100 | 290.3 | 327.0 | 294.6 | 3,394.3 |
| `Envelope X25519MLKEM768 1KiB open` | 100 | 237.7 | 283.5 | 243.9 | 4,100.5 |

## OpenSSL 4.1.1 (C) & Python `cryptography 51.0.1` Reference Baselines

### OpenSSL 4.1.1 (`benchmarks/openssl_bench.c`)

| Operation | Iters | Median (`us`) | p95 (`us`) | Mean (`us/op`) | Throughput (`ops/s`) |
|---|---:|---:|---:|---:|---:|
| `OpenSSL ML-KEM-512 keygen` | 200 | 21.3 | 26.6 | 22.3 | 44,801.5 |
| `OpenSSL ML-KEM-512 encaps` | 200 | 17.9 | 22.4 | 18.7 | 53,385.3 |
| `OpenSSL ML-KEM-512 decaps` | 200 | 26.5 | 33.2 | 28.0 | 35,730.2 |
| `OpenSSL ML-KEM-768 keygen` | 200 | 32.7 | 36.3 | 33.2 | 30,155.5 |
| `OpenSSL ML-KEM-768 encaps` | 200 | 24.5 | 24.8 | 24.7 | 40,414.8 |
| `OpenSSL ML-KEM-768 decaps` | 200 | 36.5 | 39.1 | 36.9 | 27,084.4 |
| `OpenSSL ML-KEM-1024 keygen` | 200 | 49.2 | 52.3 | 49.4 | 20,251.3 |
| `OpenSSL ML-KEM-1024 encaps` | 200 | 33.0 | 33.1 | 33.1 | 30,211.6 |
| `OpenSSL ML-KEM-1024 decaps` | 200 | 48.5 | 52.1 | 48.7 | 20,517.8 |
| `OpenSSL ML-DSA-44 keygen` | 60 | 39.9 | 44.0 | 40.2 | 24,887.8 |
| `OpenSSL ML-DSA-44 sign` | 60 | 80.5 | 285.2 | 109.5 | 9,130.4 |
| `OpenSSL ML-DSA-44 verify` | 60 | 31.0 | 31.5 | 31.1 | 32,173.8 |
| `OpenSSL ML-DSA-65 keygen` | 60 | 78.4 | 82.0 | 78.5 | 12,735.9 |
| `OpenSSL ML-DSA-65 sign` | 60 | 139.9 | 445.4 | 175.7 | 5,690.1 |
| `OpenSSL ML-DSA-65 verify` | 60 | 51.2 | 55.3 | 51.5 | 19,423.6 |
| `OpenSSL ML-DSA-87 keygen` | 60 | 107.7 | 113.5 | 109.2 | 9,155.1 |
| `OpenSSL ML-DSA-87 sign` | 60 | 181.9 | 549.6 | 217.1 | 4,607.2 |
| `OpenSSL ML-DSA-87 verify` | 60 | 88.7 | 93.6 | 90.1 | 11,094.9 |
| `OpenSSL SLH-DSA-SHAKE-128f keygen` | 5 | 1048.3 | 1050.0 | 1048.3 | 953.9 |
| `OpenSSL SLH-DSA-SHAKE-128f sign` | 5 | 24579.4 | 25209.0 | 24659.2 | 40.6 |
| `OpenSSL SLH-DSA-SHAKE-128f verify` | 5 | 1476.1 | 1482.6 | 1476.0 | 677.5 |
| `OpenSSL SLH-DSA-SHA2-128f keygen` | 5 | 203.1 | 207.7 | 204.1 | 4,899.0 |
| `OpenSSL SLH-DSA-SHA2-128f sign` | 5 | 4720.3 | 4729.2 | 4719.5 | 211.9 |
| `OpenSSL SLH-DSA-SHA2-128f verify` | 5 | 287.5 | 298.9 | 289.5 | 3,453.7 |
| `OpenSSL X25519MLKEM768 keygen` | 200 | 61.2 | 67.0 | 62.0 | 16,125.9 |
| `OpenSSL X25519MLKEM768 encaps` | 200 | 76.1 | 80.4 | 76.4 | 13,082.4 |
| `OpenSSL X25519MLKEM768 decaps` | 200 | 61.4 | 61.8 | 61.7 | 16,211.8 |

### Python `cryptography 51.0.1`

| Operation | Iters | Median (`us`) | p95 (`us`) | Mean (`us/op`) | Throughput (`ops/s`) |
|---|---:|---:|---:|---:|---:|
| `Python X25519 keygen` | 200 | 28.5 | 35.8 | 31.1 | 32,201.8 |
| `Python X25519 exchange` | 200 | 23.6 | 29.6 | 25.8 | 38,789.1 |
| `Python Ed25519 keygen` | 100 | 28.4 | 28.7 | 28.5 | 35,138.1 |
| `Python Ed25519 sign` | 100 | 28.0 | 28.7 | 28.2 | 35,502.8 |
| `Python Ed25519 verify` | 100 | 79.4 | 82.9 | 79.6 | 12,564.0 |
| `Python ChaCha20-Poly1305 1KiB seal` | 200 | 1.2 | 1.3 | 1.3 | 781,433.1 |
| `Python ChaCha20-Poly1305 1KiB open` | 200 | 1.2 | 1.3 | 1.2 | 808,783.4 |
| `Python AES-256-GCM 1KiB seal` | 200 | 1.0 | 1.0 | 1.0 | 1,026,235.7 |
| `Python AES-256-GCM 1KiB open` | 200 | 1.0 | 1.0 | 1.0 | 1,027,659.5 |
