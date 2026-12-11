# VPQC v0.3.0 Benchmark Results

Measured on **2026-12-11** pinned to a single core (`taskset -c 0`) with zero external C crypto
linkage (`LIBCRYPTO_COUNT=0`).

## Environment

- **CPU:** AMD Ryzen 9 5900X 12-Core Processor (24 logical CPUs, pinned via `taskset -c 0`)
- **OS:** Linux 7.3.8-arch1-1 (`x86_64`)
- **V Compiler:** `V 0.5.3 60dc762`
- **Flags:** `-no-parallel -cc gcc -prod -no-prod-options -cflags -O3 -cflags -fno-lto` (`VJOBS=1`)
- **OpenSSL Baseline:** `OpenSSL 4.1.1 1 Dec 2026` (`benchmarks/openssl_bench.c` via
  `gcc -O3 -march=native -lcrypto`)
- **Python Baseline:** `cryptography 51.0.1`

## Before vs After (`vpqc v0.2.0` -> `vpqc v0.3.0`)

Combined roundtrip latency (`keygen+encaps+decaps` / `keygen+sign+verify`, mean `us/op`):

| Operation | `v0.2.0` (`us/op`) | `v0.3.0` (`us/op`) | Speedup |
|---|---:|---:|---:|
| `ML-KEM-512` (keygen+encaps+decaps) | 112.3 | 65.6 | **1.71x** |
| `ML-KEM-768` (keygen+encaps+decaps) | 186.6 | 102.5 | **1.82x** |
| `ML-KEM-1024` (keygen+encaps+decaps) | 298.1 | 154.4 | **1.93x** |
| `Pure-V SLH-DSA-SHAKE-128f` (keygen+sign+verify) | 54222.6 | 43603.6 | **1.24x** |

## Pure-V `vpqc v0.3.0` Per-Operation Timings

| Operation | Iters | Median (`us`) | p95 (`us`) | Mean (`us/op`) | Throughput (`ops/s`) |
|---|---:|---:|---:|---:|---:|
| `ML-KEM-512 keygen` | 200 | 18.8 | 25.6 | 20.3 | 49,348.8 |
| `ML-KEM-512 encaps` | 200 | 19.2 | 24.4 | 19.6 | 50,924.6 |
| `ML-KEM-512 decaps` | 200 | 24.0 | 29.8 | 25.7 | 38,903.3 |
| `ML-KEM-768 keygen` | 200 | 31.0 | 76.4 | 33.7 | 29,672.8 |
| `ML-KEM-768 encaps` | 200 | 31.2 | 32.2 | 31.5 | 31,747.9 |
| `ML-KEM-768 decaps` | 200 | 37.1 | 37.8 | 37.3 | 26,824.5 |
| `ML-KEM-1024 keygen` | 200 | 48.3 | 52.7 | 49.4 | 20,258.1 |
| `ML-KEM-1024 encaps` | 200 | 48.1 | 52.2 | 48.8 | 20,472.3 |
| `ML-KEM-1024 decaps` | 200 | 54.7 | 59.1 | 56.2 | 17,796.9 |
| `ML-DSA-44 keygen` | 60 | 94.7 | 145.2 | 101.5 | 9,855.1 |
| `ML-DSA-44 sign` | 60 | 170.7 | 559.8 | 222.2 | 4,500.0 |
| `ML-DSA-44 verify` | 60 | 30.3 | 35.4 | 30.8 | 32,517.4 |
| `ML-DSA-65 keygen` | 60 | 165.0 | 219.3 | 179.5 | 5,572.2 |
| `ML-DSA-65 sign` | 60 | 328.3 | 1366.4 | 445.0 | 2,247.3 |
| `ML-DSA-65 verify` | 60 | 41.4 | 45.7 | 41.6 | 24,013.1 |
| `ML-DSA-87 keygen` | 60 | 257.2 | 302.8 | 272.1 | 3,675.4 |
| `ML-DSA-87 sign` | 60 | 355.3 | 1436.9 | 456.7 | 2,189.5 |
| `ML-DSA-87 verify` | 60 | 60.1 | 76.3 | 62.2 | 16,065.1 |
| `Pure-V SLH-DSA-SHAKE-128f keygen` | 5 | 1686.3 | 1719.3 | 1691.4 | 591.2 |
| `Pure-V SLH-DSA-SHAKE-128f sign` | 5 | 39515.5 | 39714.4 | 39550.9 | 25.3 |
| `Pure-V SLH-DSA-SHAKE-128f verify` | 5 | 2367.9 | 2421.0 | 2361.3 | 423.5 |
| `Pure-V SLH-DSA-SHA2-128f keygen` | 5 | 1474.8 | 1505.0 | 1480.4 | 675.5 |
| `Pure-V SLH-DSA-SHA2-128f sign` | 5 | 34395.4 | 34406.2 | 34382.7 | 29.1 |
| `Pure-V SLH-DSA-SHA2-128f verify` | 5 | 2119.5 | 2136.8 | 2093.2 | 477.7 |
| `X25519MLKEM768 keygen` | 200 | 155.1 | 186.9 | 165.3 | 6,051.4 |
| `X25519MLKEM768 encaps` | 200 | 301.5 | 309.4 | 293.3 | 3,409.7 |
| `X25519MLKEM768 decaps` | 200 | 159.7 | 193.3 | 170.4 | 5,867.7 |
| `HPKE X25519MLKEM768 ChaCha20 1KiB hpke_seal` | 100 | 317.0 | 325.7 | 308.9 | 3,237.6 |
| `HPKE X25519MLKEM768 ChaCha20 1KiB hpke_open` | 100 | 172.3 | 208.5 | 184.4 | 5,423.4 |
| `HPKE ML-KEM-768 AES256GCM 1KiB hpke_seal` | 100 | 250.1 | 289.9 | 254.7 | 3,926.2 |
| `HPKE ML-KEM-768 AES256GCM 1KiB hpke_open` | 100 | 256.5 | 294.5 | 260.6 | 3,836.6 |
| `Envelope X25519MLKEM768 1KiB seal` | 100 | 460.3 | 468.7 | 452.2 | 2,211.6 |
| `Envelope X25519MLKEM768 1KiB open` | 100 | 316.4 | 350.7 | 327.3 | 3,055.0 |

## OpenSSL 4.1.1 (C) & Python `cryptography 51.0.1` Reference Baselines

### OpenSSL 4.1.1 (`benchmarks/openssl_bench.c`)

| Operation | Iters | Median (`us`) | p95 (`us`) | Mean (`us/op`) | Throughput (`ops/s`) |
|---|---:|---:|---:|---:|---:|
| `OpenSSL ML-KEM-512 keygen` | 200 | 21.6 | 26.9 | 22.5 | 44,440.4 |
| `OpenSSL ML-KEM-512 encaps` | 200 | 17.9 | 22.3 | 18.6 | 53,705.3 |
| `OpenSSL ML-KEM-512 decaps` | 200 | 27.3 | 34.0 | 28.4 | 35,268.0 |
| `OpenSSL ML-KEM-768 keygen` | 200 | 33.3 | 33.8 | 33.4 | 29,928.0 |
| `OpenSSL ML-KEM-768 encaps` | 200 | 24.6 | 24.8 | 24.7 | 40,469.4 |
| `OpenSSL ML-KEM-768 decaps` | 200 | 37.6 | 37.8 | 37.8 | 26,445.6 |
| `OpenSSL ML-KEM-1024 keygen` | 200 | 49.6 | 51.9 | 49.8 | 20,091.3 |
| `OpenSSL ML-KEM-1024 encaps` | 200 | 32.9 | 33.2 | 33.1 | 30,251.5 |
| `OpenSSL ML-KEM-1024 decaps` | 200 | 49.5 | 49.9 | 49.6 | 20,147.9 |
| `OpenSSL ML-DSA-44 keygen` | 60 | 39.5 | 40.3 | 39.6 | 25,227.6 |
| `OpenSSL ML-DSA-44 sign` | 60 | 96.9 | 245.3 | 110.8 | 9,026.3 |
| `OpenSSL ML-DSA-44 verify` | 60 | 31.0 | 33.8 | 31.2 | 32,041.7 |
| `OpenSSL ML-DSA-65 keygen` | 60 | 77.9 | 81.7 | 78.2 | 12,785.4 |
| `OpenSSL ML-DSA-65 sign` | 60 | 139.5 | 380.4 | 160.3 | 6,237.9 |
| `OpenSSL ML-DSA-65 verify` | 60 | 51.1 | 51.4 | 51.2 | 19,517.5 |
| `OpenSSL ML-DSA-87 keygen` | 60 | 107.0 | 110.3 | 107.3 | 9,323.0 |
| `OpenSSL ML-DSA-87 sign` | 60 | 181.1 | 427.9 | 207.3 | 4,824.5 |
| `OpenSSL ML-DSA-87 verify` | 60 | 88.8 | 92.7 | 89.1 | 11,224.4 |
| `OpenSSL SLH-DSA-SHAKE-128f keygen` | 5 | 1048.7 | 1052.3 | 1047.7 | 954.5 |
| `OpenSSL SLH-DSA-SHAKE-128f sign` | 5 | 24479.1 | 24489.7 | 24468.9 | 40.9 |
| `OpenSSL SLH-DSA-SHAKE-128f verify` | 5 | 1448.7 | 1500.0 | 1457.8 | 686.0 |
| `OpenSSL SLH-DSA-SHA2-128f keygen` | 5 | 205.2 | 205.7 | 204.8 | 4,883.8 |
| `OpenSSL SLH-DSA-SHA2-128f sign` | 5 | 4737.5 | 4770.5 | 4744.9 | 210.8 |
| `OpenSSL SLH-DSA-SHA2-128f verify` | 5 | 283.6 | 286.0 | 282.8 | 3,535.7 |
| `OpenSSL X25519MLKEM768 keygen` | 200 | 61.7 | 65.2 | 62.0 | 16,118.5 |
| `OpenSSL X25519MLKEM768 encaps` | 200 | 76.2 | 80.0 | 76.6 | 13,048.1 |
| `OpenSSL X25519MLKEM768 decaps` | 200 | 61.5 | 61.9 | 61.5 | 16,252.9 |

### Python `cryptography 51.0.1`

| Operation | Iters | Median (`us`) | p95 (`us`) | Mean (`us/op`) | Throughput (`ops/s`) |
|---|---:|---:|---:|---:|---:|
| `Python X25519 keygen` | 200 | 28.7 | 36.4 | 31.9 | 31,334.9 |
| `Python X25519 exchange` | 200 | 23.8 | 29.6 | 26.4 | 37,941.1 |
| `Python Ed25519 keygen` | 100 | 28.7 | 34.2 | 29.1 | 34,376.6 |
| `Python Ed25519 sign` | 100 | 28.1 | 32.1 | 28.4 | 35,225.6 |
| `Python Ed25519 verify` | 100 | 79.8 | 83.4 | 80.3 | 12,450.0 |
| `Python ChaCha20-Poly1305 1KiB seal` | 200 | 0.9 | 1.0 | 1.0 | 1,045,358.1 |
| `Python ChaCha20-Poly1305 1KiB open` | 200 | 0.9 | 1.0 | 0.9 | 1,094,738.7 |
| `Python AES-256-GCM 1KiB seal` | 200 | 0.7 | 0.8 | 0.7 | 1,408,569.7 |
| `Python AES-256-GCM 1KiB open` | 200 | 0.7 | 0.7 | 0.7 | 1,436,668.1 |
