#!/usr/bin/env python3
"""Reproducible isolated per-op benchmark runner: Pure-V vpqc vs OpenSSL 4.1.1 (C) vs Python cryptography.

Usage:
  1. Compile `vpqc_bench.v` separately (never time `v run`):
     VJOBS=1 v -no-parallel -cc gcc -prod -no-prod-options -cflags -O3 -cflags -fno-lto -o /tmp/vpqc_bench ./vpqc/benchmarks/vpqc_bench.v
  2. Run this script (compiles `openssl_bench.c` automatically if `--openssl-binary` is not passed):
     python3 benchmarks/run_benchmarks.py --binary /tmp/vpqc_bench
"""

from __future__ import annotations

import argparse
import os
import platform
import shutil
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

import cryptography
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305


def _summarize_py(name: str, samples_ns: list[int]) -> str:
    us = sorted(s / 1000.0 for s in samples_ns)
    n = len(us)
    med = statistics.median(us)
    p95 = us[min(n - 1, (n * 95) // 100)]
    mean = sum(us) / n
    ops = 1_000_000.0 / mean if mean > 0 else 0.0
    return f"{name}\t{n}\t{med:.1f}\t{p95:.1f}\t{mean:.1f}\t{ops:.1f}"


def bench_python_cryptography() -> list[str]:
    rows: list[str] = []

    # X25519 per-op
    kg_ns, ex_ns = [], []
    peer_pub = x25519.X25519PrivateKey.generate().public_key()
    for i in range(-20, 200):
        t0 = time.perf_counter_ns()
        sk = x25519.X25519PrivateKey.generate()
        t1 = time.perf_counter_ns()
        ss = sk.exchange(peer_pub)
        t2 = time.perf_counter_ns()
        assert len(ss) == 32
        if i >= 0:
            kg_ns.append(t1 - t0)
            ex_ns.append(t2 - t1)
    rows.append(_summarize_py("Python X25519 keygen", kg_ns))
    rows.append(_summarize_py("Python X25519 exchange", ex_ns))

    # Ed25519 per-op
    ed_kg, ed_sign, ed_ver = [], [], []
    msg = b"vpqc benchmark payload 64 bytes for signature comparison test!!"
    for i in range(-10, 100):
        t0 = time.perf_counter_ns()
        sk = ed25519.Ed25519PrivateKey.generate()
        t1 = time.perf_counter_ns()
        sig = sk.sign(msg)
        t2 = time.perf_counter_ns()
        sk.public_key().verify(sig, msg)
        t3 = time.perf_counter_ns()
        if i >= 0:
            ed_kg.append(t1 - t0)
            ed_sign.append(t2 - t1)
            ed_ver.append(t3 - t2)
    rows.append(_summarize_py("Python Ed25519 keygen", ed_kg))
    rows.append(_summarize_py("Python Ed25519 sign", ed_sign))
    rows.append(_summarize_py("Python Ed25519 verify", ed_ver))

    # ChaCha20-Poly1305 & AES-256-GCM 1 KiB AEAD per-op
    key = b"\x42" * 32
    nonce = b"\x01" * 12
    pt = b"\x55" * 1024
    aad = b"bench-aad"
    for label, aead in [("ChaCha20-Poly1305", ChaCha20Poly1305(key)), ("AES-256-GCM", AESGCM(key))]:
        enc_ns, dec_ns = [], []
        for i in range(-20, 200):
            t0 = time.perf_counter_ns()
            ct = aead.encrypt(nonce, pt, aad)
            t1 = time.perf_counter_ns()
            dec = aead.decrypt(nonce, ct, aad)
            t2 = time.perf_counter_ns()
            assert len(dec) == 1024
            if i >= 0:
                enc_ns.append(t1 - t0)
                dec_ns.append(t2 - t1)
        rows.append(_summarize_py(f"Python {label} 1KiB seal", enc_ns))
        rows.append(_summarize_py(f"Python {label} 1KiB open", dec_ns))

    return rows


def read_cpu_model() -> str:
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.exists():
        for line in cpuinfo.read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    return platform.processor() or "unknown"


def run_pinned(cmd: list[str]) -> str:
    if shutil.which("taskset"):
        cmd = ["taskset", "-c", "0", *cmd]
    return subprocess.check_output(cmd, text=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, help="Path to precompiled vpqc_bench binary")
    parser.add_argument("--openssl-binary", default="", help="Optional precompiled openssl_bench binary")
    args = parser.parse_args()

    v_ver = subprocess.check_output(["v", "version"], text=True).strip()
    ossl_ver = subprocess.check_output(["openssl", "version"], text=True).strip()
    print("=== VPQC v0.3.0 Reproducible Isolated Benchmark Report ===")
    print(f"CPU: {read_cpu_model()} ({os.cpu_count()} logical CPUs, pinned via taskset -c 0)")
    print(f"OS: {platform.system()} {platform.release()} ({platform.machine()})")
    print(f"V Compiler: {v_ver}")
    print(f"OpenSSL: {ossl_ver}")
    print(f"Python cryptography: {cryptography.__version__}")
    print("Flags: -prod -no-prod-options -cflags -O3 -cflags -fno-lto (VJOBS=1, single-core pinned)")
    print("")

    print("--- Pure-V vpqc v0.3.0 (per-op) ---")
    print(run_pinned([args.binary]).strip())
    print("")

    bench_dir = Path(__file__).resolve().parent
    ossl_c = bench_dir / "openssl_bench.c"
    tmp_ossl_bin = None
    try:
        ossl_bin = args.openssl_binary
        if not ossl_bin and ossl_c.exists():
            fd, tmp_ossl_bin = tempfile.mkstemp(prefix="vpqc_ossl_bench_")
            os.close(fd)
            subprocess.check_call(
                ["gcc", "-O3", "-march=native", str(ossl_c), "-lcrypto", "-o", tmp_ossl_bin]
            )
            ossl_bin = tmp_ossl_bin
        if ossl_bin:
            print(f"--- OpenSSL C Harness ({ossl_ver}, per-op) ---")
            print(run_pinned([ossl_bin]).strip())
            print("")
    finally:
        if tmp_ossl_bin and os.path.exists(tmp_ossl_bin):
            os.remove(tmp_ossl_bin)

    print(f"--- Python cryptography {cryptography.__version__} (per-op) ---")
    print("OPERATION\tITERS\tMEDIAN_US\tP95_US\tUS_PER_OP\tOPS_PER_SEC")
    for row in bench_python_cryptography():
        print(row)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
