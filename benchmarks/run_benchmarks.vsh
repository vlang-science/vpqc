#!/usr/bin/env -S v run

// Reproducible isolated per-op benchmark runner: Pure-V vpqc vs OpenSSL 4.1.1 (C) vs Python cryptography.
//
// Usage:
//   1. Compile `vpqc_bench.v` separately (never time `v run`):
//      VJOBS=1 v -no-parallel -cc gcc -prod -no-prod-options -cflags -O3 -cflags -march=native -cflags -fno-lto -o /tmp/vpqc_bench ./vpqc/benchmarks/vpqc_bench.v
//   2. Run this script (compiles `openssl_bench.c` automatically if `--openssl-binary` is not passed):
//      v run benchmarks/run_benchmarks.vsh --binary /tmp/vpqc_bench
import os
import runtime

const py_crypto_bench = r'
import statistics, time
import cryptography
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

def summarize(name, samples_ns):
    us = sorted(s / 1000.0 for s in samples_ns)
    n = len(us)
    med = statistics.median(us)
    p95 = us[min(n - 1, (n * 95) // 100)]
    mean = sum(us) / n
    ops = 1_000_000.0 / mean if mean > 0 else 0.0
    return f"{name}\t{n}\t{med:.1f}\t{p95:.1f}\t{mean:.1f}\t{ops:.1f}"

rows = []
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
rows.append(summarize("Python X25519 keygen", kg_ns))
rows.append(summarize("Python X25519 exchange", ex_ns))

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
rows.append(summarize("Python Ed25519 keygen", ed_kg))
rows.append(summarize("Python Ed25519 sign", ed_sign))
rows.append(summarize("Python Ed25519 verify", ed_ver))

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
    rows.append(summarize(f"Python {label} 1KiB seal", enc_ns))
    rows.append(summarize(f"Python {label} 1KiB open", dec_ns))

print(f"--- Python cryptography {cryptography.__version__} (per-op) ---")
print("OPERATION\tITERS\tMEDIAN_US\tP95_US\tUS_PER_OP\tOPS_PER_SEC")
for row in rows:
    print(row)
'

fn read_cpu_model() string {
	cpuinfo := '/proc/cpuinfo'
	if os.exists(cpuinfo) {
		content := os.read_file(cpuinfo) or { '' }
		for line in content.split_into_lines() {
			if line.starts_with('model name') {
				return line.all_after(':').trim_space()
			}
		}
	}
	u := os.uname()
	return if u.machine.len > 0 { u.machine } else { 'unknown' }
}

fn run_pinned(cmd []string) !string {
	mut full_cmd := cmd.clone()
	if _ := os.find_abs_path_of_executable('taskset') {
		full_cmd = ['taskset', '-c', '0']
		full_cmd << cmd
	}
	res := os.exec(full_cmd)
	if res.exit_code != 0 {
		return error('command ${full_cmd.join(' ')} failed (exit=${res.exit_code}): ${res.output}')
	}
	return res.output
}

fn print_help() {
	println('Usage: run_benchmarks.vsh --binary PATH [--openssl-binary PATH]')
	println('')
	println('Reproducible isolated per-op benchmark runner: Pure-V vpqc vs OpenSSL (C) vs Python cryptography.')
	println('')
	println('Options:')
	println('  --binary PATH           Path to precompiled vpqc_bench binary (required)')
	println('  --openssl-binary PATH   Optional precompiled openssl_bench binary')
	println('  -h, --help              Show this help message and exit')
}

fn main() {
	mut binary := ''
	mut openssl_binary := ''

	args := os.args[1..]
	mut i := 0
	for i < args.len {
		arg := args[i]
		if arg == '-h' || arg == '--help' {
			print_help()
			exit(0)
		} else if arg == '--binary' {
			if i + 1 >= args.len {
				eprintln('Error: --binary requires an argument')
				exit(2)
			}
			i++
			binary = args[i]
		} else if arg.starts_with('--binary=') {
			binary = arg.all_after('--binary=')
		} else if arg == '--openssl-binary' {
			if i + 1 >= args.len {
				eprintln('Error: --openssl-binary requires an argument')
				exit(2)
			}
			i++
			openssl_binary = args[i]
		} else if arg.starts_with('--openssl-binary=') {
			openssl_binary = arg.all_after('--openssl-binary=')
		} else {
			eprintln('Unknown option: ${arg}')
			exit(2)
		}
		i++
	}

	if binary.len == 0 {
		eprintln('Error: --binary is required')
		exit(2)
	}

	v_res := os.exec(['v', 'version'])
	v_ver := v_res.output.trim_space()
	ossl_res := os.exec(['openssl', 'version'])
	ossl_ver := ossl_res.output.trim_space()
	u := os.uname()

	py_ver_res := os.exec(['python3', '-c', 'import cryptography; print(cryptography.__version__)'])
	py_crypto_ver := if py_ver_res.exit_code == 0 {
		py_ver_res.output.trim_space()
	} else {
		'unavailable'
	}

	println('=== VPQC v0.4.0 Reproducible Isolated Benchmark Report ===')
	println('CPU: ${read_cpu_model()} (${runtime.nr_cpus()} logical CPUs, pinned via taskset -c 0)')
	println('OS: ${u.sysname} ${u.release} (${u.machine})')
	println('V Compiler: ${v_ver}')
	println('OpenSSL: ${ossl_ver}')
	println('Python cryptography: ${py_crypto_ver}')
	println('Flags: -prod -no-prod-options -cflags -O3 -cflags -march=native -cflags -fno-lto (VJOBS=1, single-core pinned)')
	println('')

	println('--- Pure-V vpqc v0.4.0 (per-op) ---')
	vpqc_out := run_pinned([binary]) or {
		eprintln('Error: ${err}')
		exit(1)
	}
	println(vpqc_out.trim_space())
	println('')

	bench_dir := os.real_path(@DIR)
	ossl_c := os.join_path(bench_dir, 'openssl_bench.c')
	mut tmp_ossl_bin := ''
	mut ossl_bin := openssl_binary
	if ossl_bin.len == 0 && os.exists(ossl_c) {
		tmp_ossl_bin = os.join_path(os.temp_dir(), 'vpqc_ossl_bench_${os.getpid()}')
		gcc_res := os.exec(['gcc', '-O3', '-march=native', ossl_c, '-lcrypto', '-o', tmp_ossl_bin])
		if gcc_res.exit_code != 0 {
			eprintln('Error compiling openssl_bench.c: ${gcc_res.output}')
			exit(1)
		}
		ossl_bin = tmp_ossl_bin
	}
	if ossl_bin.len > 0 {
		ossl_out := run_pinned([ossl_bin]) or {
			if tmp_ossl_bin.len > 0 && os.exists(tmp_ossl_bin) {
				os.rm(tmp_ossl_bin) or {}
			}
			eprintln('Error: ${err}')
			exit(1)
		}
		println('--- OpenSSL C Harness (${ossl_ver}, per-op) ---')
		println(ossl_out.trim_space())
		println('')
	}
	if tmp_ossl_bin.len > 0 && os.exists(tmp_ossl_bin) {
		os.rm(tmp_ossl_bin) or {}
	}

	if py_crypto_ver != 'unavailable' {
		py_out := run_pinned(['python3', '-c', py_crypto_bench]) or {
			eprintln('Error running Python cryptography benchmark: ${err}')
			exit(1)
		}
		println(py_out.trim_space())
	} else {
		println('--- Python cryptography unavailable; skipping optional Python baseline ---')
	}
}
