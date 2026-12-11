module main

import time
import vpqc.envelope
import vpqc.hpke
import vpqc.hybrid
import vpqc.mldsa
import vpqc.mlkem
import vpqc.slhdsa
import vpqc.subtle

struct BenchResult {
	name      string
	iters     int
	median_us f64
	p95_us    f64
	us_per_op f64
	ops_per_s f64
}

fn summarize_samples(name string, samples_ns []i64) BenchResult {
	mut us := []f64{len: samples_ns.len}
	mut sum := f64(0)
	for i, ns in samples_ns {
		v := f64(ns) / 1000.0
		us[i] = v
		sum += v
	}
	us.sort()
	n := us.len
	median := if n % 2 == 1 {
		us[n / 2]
	} else {
		(us[n / 2 - 1] + us[n / 2]) / 2.0
	}
	mut p95_idx := (n * 95) / 100
	if p95_idx >= n {
		p95_idx = n - 1
	}
	mean_us := sum / f64(n)
	ops_per_s := if mean_us > 0.0 { 1_000_000.0 / mean_us } else { 0.0 }
	return BenchResult{
		name:      name
		iters:     n
		median_us: median
		p95_us:    us[p95_idx]
		us_per_op: mean_us
		ops_per_s: ops_per_s
	}
}

fn bench_mlkem_per_op(kind mlkem.Kind, warmup int, iters int, mut out []BenchResult) ! {
	for _ in 0 .. warmup {
		ek, mut dk := mlkem.keygen(kind)!
		ct, mut ss1 := mlkem.encaps(&ek)!
		mut ss2 := mlkem.decaps(&dk, ct)!
		assert ss1 == ss2
		subtle.zeroize(mut ss1)
		subtle.zeroize(mut ss2)
		dk.zeroize()
	}

	mut kg_ns := []i64{len: iters}
	mut enc_ns := []i64{len: iters}
	mut dec_ns := []i64{len: iters}
	for i in 0 .. iters {
		t0 := time.sys_mono_now()
		ek, mut dk := mlkem.keygen(kind)!
		t1 := time.sys_mono_now()
		ct, mut ss1 := mlkem.encaps(&ek)!
		t2 := time.sys_mono_now()
		mut ss2 := mlkem.decaps(&dk, ct)!
		t3 := time.sys_mono_now()
		if ss1 != ss2 {
			return error('mlkem benchmark verification mismatch')
		}
		kg_ns[i] = t1 - t0
		enc_ns[i] = t2 - t1
		dec_ns[i] = t3 - t2
		subtle.zeroize(mut ss1)
		subtle.zeroize(mut ss2)
		dk.zeroize()
	}
	out << summarize_samples('${kind.name()} keygen', kg_ns)
	out << summarize_samples('${kind.name()} encaps', enc_ns)
	out << summarize_samples('${kind.name()} decaps', dec_ns)
}

fn bench_mldsa_per_op(kind mldsa.Kind, warmup int, iters int, mut out []BenchResult) ! {
	msg := 'vpqc benchmark payload 64 bytes for fips 204 signing benchmark!'.bytes()
	for _ in 0 .. warmup {
		mut sk := mldsa.generate(kind)!
		pk := sk.public_key()!
		sig := sk.sign(msg)!
		assert pk.verify(msg, sig)!
		sk.zeroize()
	}

	mut kg_ns := []i64{len: iters}
	mut sign_ns := []i64{len: iters}
	mut ver_ns := []i64{len: iters}
	for i in 0 .. iters {
		t0 := time.sys_mono_now()
		mut sk := mldsa.generate(kind)!
		t1 := time.sys_mono_now()
		pk := sk.public_key()!
		t2 := time.sys_mono_now()
		sig := sk.sign(msg)!
		t3 := time.sys_mono_now()
		ok := pk.verify(msg, sig)!
		t4 := time.sys_mono_now()
		if !ok {
			return error('mldsa benchmark verification failed')
		}
		kg_ns[i] = t1 - t0
		sign_ns[i] = t3 - t2
		ver_ns[i] = t4 - t3
		sk.zeroize()
	}
	out << summarize_samples('${kind.name()} keygen', kg_ns)
	out << summarize_samples('${kind.name()} sign', sign_ns)
	out << summarize_samples('${kind.name()} verify', ver_ns)
}

fn bench_slhdsa_per_op(kind slhdsa.Kind, warmup int, iters int, mut out []BenchResult) ! {
	msg := 'vpqc pure-v slh-dsa fips 205 benchmark payload'.bytes()
	for _ in 0 .. warmup {
		mut sk := slhdsa.pure_generate(kind)!
		pk := sk.public_key()!
		sig := sk.sign(msg, deterministic: true)!
		assert pk.verify(sig, msg)!
		sk.zeroize()
	}

	mut kg_ns := []i64{len: iters}
	mut sign_ns := []i64{len: iters}
	mut ver_ns := []i64{len: iters}
	for i in 0 .. iters {
		t0 := time.sys_mono_now()
		mut sk := slhdsa.pure_generate(kind)!
		t1 := time.sys_mono_now()
		pk := sk.public_key()!
		t2 := time.sys_mono_now()
		sig := sk.sign(msg, deterministic: true)!
		t3 := time.sys_mono_now()
		ok := pk.verify(sig, msg)!
		t4 := time.sys_mono_now()
		if !ok {
			return error('slhdsa pure benchmark verification failed')
		}
		kg_ns[i] = t1 - t0
		sign_ns[i] = t3 - t2
		ver_ns[i] = t4 - t3
		sk.zeroize()
	}
	out << summarize_samples('Pure-V ${kind.name()} keygen', kg_ns)
	out << summarize_samples('Pure-V ${kind.name()} sign', sign_ns)
	out << summarize_samples('Pure-V ${kind.name()} verify', ver_ns)
}

fn bench_hybrid_per_op(warmup int, iters int, mut out []BenchResult) ! {
	for _ in 0 .. warmup {
		ek, mut dk := hybrid.keygen(allow_experimental_unaudited: true)!
		ct, mut ss1 := hybrid.encaps(&ek, allow_experimental_unaudited: true)!
		mut ss2 := hybrid.decaps(&dk, ct, allow_experimental_unaudited: true)!
		assert ss1 == ss2
		subtle.zeroize(mut ss1)
		subtle.zeroize(mut ss2)
		dk.zeroize()
	}

	mut kg_ns := []i64{len: iters}
	mut enc_ns := []i64{len: iters}
	mut dec_ns := []i64{len: iters}
	for i in 0 .. iters {
		t0 := time.sys_mono_now()
		ek, mut dk := hybrid.keygen(allow_experimental_unaudited: true)!
		t1 := time.sys_mono_now()
		ct, mut ss1 := hybrid.encaps(&ek, allow_experimental_unaudited: true)!
		t2 := time.sys_mono_now()
		mut ss2 := hybrid.decaps(&dk, ct, allow_experimental_unaudited: true)!
		t3 := time.sys_mono_now()
		if ss1 != ss2 {
			return error('hybrid benchmark verification mismatch')
		}
		kg_ns[i] = t1 - t0
		enc_ns[i] = t2 - t1
		dec_ns[i] = t3 - t2
		subtle.zeroize(mut ss1)
		subtle.zeroize(mut ss2)
		dk.zeroize()
	}
	out << summarize_samples('X25519MLKEM768 (experimental X-Wing) keygen', kg_ns)
	out << summarize_samples('X25519MLKEM768 (experimental X-Wing) encaps', enc_ns)
	out << summarize_samples('X25519MLKEM768 (experimental X-Wing) decaps', dec_ns)
}

fn bench_hpke_per_op(kem hpke.KemId, aead hpke.AeadId, label string, warmup int, iters int, mut out []BenchResult) ! {
	payload := []u8{len: 1024, init: 0x42}
	aad := 'bench-aad'.bytes()
	info := 'vpqc-hpke-bench'.bytes()
	opt_in := !kem.is_standardized_rfc9180()
	suite := hpke.CipherSuite{
		kem:                          kem
		kdf:                          .hkdf_sha256
		aead:                         aead
		allow_experimental_unaudited: opt_in
	}
	pk, mut sk := hpke.generate_keypair(kem, allow_experimental_unaudited: opt_in)!
	defer {
		sk.zeroize()
	}
	for _ in 0 .. warmup {
		enc, ct := hpke.seal(&pk, info, aad, payload, suite)!
		mut pt := hpke.open(&sk, enc, info, aad, ct, suite)!
		assert pt.len == 1024
		subtle.zeroize(mut pt)
	}

	mut seal_ns := []i64{len: iters}
	mut open_ns := []i64{len: iters}
	for i in 0 .. iters {
		t0 := time.sys_mono_now()
		enc, ct := hpke.seal(&pk, info, aad, payload, suite)!
		t1 := time.sys_mono_now()
		mut pt := hpke.open(&sk, enc, info, aad, ct, suite)!
		t2 := time.sys_mono_now()
		if pt.len != 1024 {
			return error('hpke benchmark length mismatch')
		}
		seal_ns[i] = t1 - t0
		open_ns[i] = t2 - t1
		subtle.zeroize(mut pt)
	}
	out << summarize_samples('${label} hpke_seal', seal_ns)
	out << summarize_samples('${label} hpke_open', open_ns)
}

fn bench_envelope_per_op(warmup int, iters int, mut out []BenchResult) ! {
	payload := []u8{len: 1024, init: 0x42}
	aad := 'bench-aad'.bytes()
	ek, dk := hybrid.keygen(allow_experimental_unaudited: true)!
	r_pub := envelope.RecipientPublicKey.for_hybrid(ek, allow_experimental_unaudited: true)!
	mut r_sec := envelope.RecipientSecretKey.for_hybrid(dk, allow_experimental_unaudited: true)!
	defer {
		r_sec.zeroize()
	}
	for _ in 0 .. warmup {
		env := envelope.seal(&r_pub, payload, aad: aad, allow_experimental_unaudited: true)!
		mut pt := envelope.open(&r_sec, &env, aad: aad, allow_experimental_unaudited: true)!
		assert pt.len == 1024
		subtle.zeroize(mut pt)
	}

	mut seal_ns := []i64{len: iters}
	mut open_ns := []i64{len: iters}
	for i in 0 .. iters {
		t0 := time.sys_mono_now()
		env := envelope.seal(&r_pub, payload, aad: aad, allow_experimental_unaudited: true)!
		t1 := time.sys_mono_now()
		mut pt := envelope.open(&r_sec, &env, aad: aad, allow_experimental_unaudited: true)!
		t2 := time.sys_mono_now()
		if pt.len != 1024 {
			return error('envelope benchmark length mismatch')
		}
		seal_ns[i] = t1 - t0
		open_ns[i] = t2 - t1
		subtle.zeroize(mut pt)
	}
	out << summarize_samples('Envelope X25519MLKEM768 (experimental) 1KiB seal', seal_ns)
	out << summarize_samples('Envelope X25519MLKEM768 (experimental) 1KiB open', open_ns)
}

fn main() {
	mut results := []BenchResult{}
	bench_mlkem_per_op(.ml_kem_512, 20, 200, mut results) or { panic(err) }
	bench_mlkem_per_op(.ml_kem_768, 20, 200, mut results) or { panic(err) }
	bench_mlkem_per_op(.ml_kem_1024, 20, 200, mut results) or { panic(err) }
	bench_mldsa_per_op(.ml_dsa_44, 10, 60, mut results) or { panic(err) }
	bench_mldsa_per_op(.ml_dsa_65, 10, 60, mut results) or { panic(err) }
	bench_mldsa_per_op(.ml_dsa_87, 10, 60, mut results) or { panic(err) }
	bench_slhdsa_per_op(.shake_128f, 2, 5, mut results) or { panic(err) }
	bench_slhdsa_per_op(.sha2_128f, 2, 5, mut results) or { panic(err) }
	bench_hybrid_per_op(20, 200, mut results) or { panic(err) }
	bench_hpke_per_op(.dhkem_x25519_hkdf_sha256, .chacha20_poly1305, 'HPKE RFC9180 DHKEM-X25519 ChaCha20 1KiB',
		10, 100, mut results) or { panic(err) }
	bench_hpke_per_op(.x25519_mlkem768, .chacha20_poly1305, 'HPKE X25519MLKEM768 (experimental) ChaCha20 1KiB',
		10, 100, mut results) or { panic(err) }
	bench_hpke_per_op(.ml_kem_768, .aes_256_gcm, 'HPKE ML-KEM-768 (experimental) AES256GCM 1KiB',
		10, 100, mut results) or { panic(err) }
	bench_envelope_per_op(10, 100, mut results) or { panic(err) }

	println('OPERATION\tITERS\tMEDIAN_US\tP95_US\tUS_PER_OP\tOPS_PER_SEC')
	for r in results {
		println('${r.name}\t${r.iters}\t${r.median_us:.1f}\t${r.p95_us:.1f}\t${r.us_per_op:.1f}\t${r.ops_per_s:.1f}')
	}
}
