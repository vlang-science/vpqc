module migration

import encoding.base64
import json2
import os

fn test_classify_algorithm_categories() {
	rsa := classify_algorithm('RSA-2048') or { panic('expected classification') }
	assert rsa.classification == .quantum_vulnerable
	assert rsa.classification.label() == 'quantum-vulnerable'

	ecdsa := classify_algorithm('crypto.ecdsa') or { panic('expected classification') }
	assert ecdsa.classification == .quantum_vulnerable

	ed := classify_algorithm('crypto.ed25519') or { panic('expected classification') }
	assert ed.classification == .quantum_vulnerable

	x := classify_algorithm('x.crypto.curve25519') or { panic('expected classification') }
	assert x.classification == .quantum_vulnerable
	x2 := classify_algorithm('crypto.x25519') or { panic('expected classification') }
	assert x2.classification == .quantum_vulnerable

	aes128 := classify_algorithm('AES-128') or { panic('expected classification') }
	assert aes128.classification == .quantum_weakened

	sha1 := classify_algorithm('crypto.sha1') or { panic('expected classification') }
	assert sha1.classification == .quantum_weakened

	mlkem := classify_algorithm('ML-KEM-768') or { panic('expected classification') }
	assert mlkem.classification == .pqc_standardized

	mldsa := classify_algorithm('ML-DSA-65') or { panic('expected classification') }
	assert mldsa.classification == .pqc_standardized

	slhdsa := classify_algorithm('SLH-DSA-SHA2-128s') or { panic('expected classification') }
	assert slhdsa.classification == .pqc_standardized

	hyb := classify_algorithm('X25519MLKEM768') or { panic('expected classification') }
	assert hyb.classification == .hybrid_recommended

	assert classify_algorithm('unknown-non-crypto-token') == none
}

fn test_scan_source_vmod_and_reports() {
	src := '
import crypto.ecdsa
import x.crypto.curve25519
import crypto.sha1
import vpqc.hybrid
import vpqc.mldsa
'
	mut findings := scan_source_text('app/net.v', src)
	vmod_findings := scan_vmod("Module {\n\tname: 'sample'\n\tdependencies: ['openssl']\n}")
	findings << vmod_findings

	report := build_report('sample-service', findings)
	assert report.summary.quantum_vulnerable >= 3
	assert report.summary.quantum_weakened == 1
	assert report.summary.hybrid_recommended == 1
	assert report.summary.pqc_standardized == 1
	assert report.summary.migration_required == true

	json_str := report.to_json()
	decoded := json2.decode[InventoryReport](json_str) or { panic(err) }
	assert decoded.summary.total == report.summary.total
	assert decoded.target == 'sample-service'

	md := report.to_markdown()
	assert md.contains('NIST IR 8547')
	assert md.contains('quantum-vulnerable')
	assert md.contains('hybrid-recommended')
	assert md.contains('pqc-standardized')
}

fn test_scan_directory() {
	tmp_dir := os.join_path(os.temp_dir(), 'vpqc_migration_scan_test')
	os.rmdir_all(tmp_dir) or {}
	os.mkdir_all(tmp_dir) or { panic(err) }
	os.mkdir_all(os.join_path(tmp_dir, 'node_modules')) or { panic(err) }
	os.mkdir_all(os.join_path(tmp_dir, '.git')) or { panic(err) }
	defer {
		os.rmdir_all(tmp_dir) or {}
	}

	os.write_file(os.join_path(tmp_dir, 'v.mod'), "Module {\n\tname: 'demo'\n\tdependencies: []\n}\n") or {
		panic(err)
	}
	os.write_file(os.join_path(tmp_dir, 'main.v'), 'import vpqc.mlkem\nimport crypto.ed25519\n') or {
		panic(err)
	}
	// Should be skipped cleanly:
	os.write_file(os.join_path(tmp_dir, 'node_modules', 'ignored.v'), 'import crypto.rsa\n') or {
		panic(err)
	}
	os.write_file(os.join_path(tmp_dir, '.git', 'ignored.v'), 'import crypto.rsa\n') or {
		panic(err)
	}

	report := scan_directory(tmp_dir, 100) or { panic(err) }
	assert report.summary.files_scanned == 2
	assert report.summary.truncated == false
	assert report.summary.pqc_standardized == 1
	assert report.summary.quantum_vulnerable == 1
	assert report.summary.migration_required == true
	assert report.findings[0].v_snippet.len > 0

	// Bounded max_files check
	bounded := scan_directory(tmp_dir, 1) or { panic(err) }
	assert bounded.summary.files_scanned == 1
	assert bounded.summary.truncated == true

	if _ := scan_directory(tmp_dir, 0) {
		assert false, 'max_files <= 0 must return error'
	}
	if _ := scan_directory(os.join_path(tmp_dir, 'nonexistent'), 10) {
		assert false, 'missing directory must return error'
	}
}

fn test_scan_directory_skips_symlinks_and_bounds_depth() {
	tmp_dir := os.join_path(os.temp_dir(), 'vpqc_migration_symlink_depth_test')
	os.rmdir_all(tmp_dir) or {}
	os.mkdir_all(tmp_dir) or { panic(err) }
	defer {
		os.rmdir_all(tmp_dir) or {}
	}

	os.write_file(os.join_path(tmp_dir, 'root.v'), 'import vpqc.mlkem\n') or { panic(err) }
	// Self-referential directory symlink cycle must be skipped without infinite recursion.
	os.symlink(tmp_dir, os.join_path(tmp_dir, 'loop_dir')) or {}

	// Nested directories exceeding max_scan_depth must trigger `truncated = true`.
	mut deep := tmp_dir
	for i in 0 .. max_scan_depth + 2 {
		deep = os.join_path(deep, 'd${i}')
	}
	os.mkdir_all(deep) or { panic(err) }
	os.write_file(os.join_path(deep, 'too_deep.v'), 'import crypto.rsa\n') or { panic(err) }

	report := scan_directory(tmp_dir, 1000) or { panic(err) }
	assert report.summary.files_scanned == 1
	assert report.summary.truncated == true
	assert report.summary.quantum_vulnerable == 0
}

fn test_rsa_variants_and_non_false_positive_regression() {
	for tok in ['RSA', 'RSA-1024', 'RSA-3072', 'RSA-4096', 'RSA-OAEP'] {
		assessment := classify_algorithm(tok) or {
			assert false, 'expected quantum-vulnerable classification for ${tok}'
			return
		}
		assert assessment.classification == .quantum_vulnerable
		assert assessment.primitive == 'RSA'
	}

	// Ensure common English words containing "rsa" substring are NOT misclassified as RSA.
	for non_crypto in ['universal', 'parse_config', 'cursor', 'rehearsal'] {
		assert classify_algorithm(non_crypto) == none
	}

	json_cfg := '{\n  "kex": ["RSA-4096", "ML-KEM-768"],\n  "sig": ["ECDSA", "ML-DSA-65"],\n  "hash": ["SHA-1", "SHA-256"]\n}\n'
	findings := scan_source_text('config/algorithms.json', json_cfg)
	report := build_report('mock-json', findings)
	assert report.summary.quantum_vulnerable >= 2
	assert report.summary.quantum_weakened >= 1
	assert report.summary.pqc_standardized >= 2
	assert report.summary.migration_required == true
}

fn der_tlv(tag u8, content []u8) []u8 {
	mut out := []u8{cap: 4 + content.len}
	out << tag
	if content.len < 128 {
		out << u8(content.len)
	} else if content.len <= 255 {
		out << u8(0x81)
		out << u8(content.len)
	} else {
		out << u8(0x82)
		out << u8(content.len >> 8)
		out << u8(content.len)
	}
	out << content
	return out
}

fn der_seq(children ...[]u8) []u8 {
	mut body := []u8{}
	for c in children {
		body << c
	}
	return der_tlv(0x30, body)
}

fn der_oid(arcs []u64) []u8 {
	mut val := []u8{}
	first := arcs[0] * 40 + arcs[1]
	val << u8(first)
	for i in 2 .. arcs.len {
		mut v := arcs[i]
		mut enc := []u8{}
		enc << u8(v & 0x7f)
		v >>= 7
		for v > 0 {
			enc << u8((v & 0x7f) | 0x80)
			v >>= 7
		}
		for j := enc.len - 1; j >= 0; j-- {
			val << enc[j]
		}
	}
	return der_tlv(0x06, val)
}

fn to_pem_block(label string, der []u8) string {
	b64 := base64.encode(der)
	return '-----BEGIN ${label}-----\n${b64}\n-----END ${label}-----\n'
}

fn test_x509_pem_csr_der_oid_scanning_and_bounds() {
	// Classical RSA + sha256WithRSAEncryption DER certificate-like structure
	rsa_oid := der_oid([u64(1), 2, 840, 113549, 1, 1, 1])
	rsa_sha256_oid := der_oid([u64(1), 2, 840, 113549, 1, 1, 11])
	rsa_der := der_seq(der_seq(rsa_oid), der_seq(rsa_sha256_oid))

	// ECDSA P-256 + Ed25519 CSR-like structure
	ec_oid := der_oid([u64(1), 2, 840, 10045, 2, 1])
	p256_oid := der_oid([u64(1), 2, 840, 10045, 3, 1, 7])
	ed25519_oid := der_oid([u64(1), 3, 101, 112])
	ec_csr_der := der_seq(der_seq(ec_oid, p256_oid), der_seq(ed25519_oid))

	// PQC NIST FIPS 203/204/205 OIDs (ML-KEM-768, ML-DSA-65, SLH-DSA-SHA2-128f)
	mlkem768_oid := der_oid([u64(2), 16, 840, 1, 101, 3, 4, 4, 2])
	mldsa65_oid := der_oid([u64(2), 16, 840, 1, 101, 3, 4, 3, 18])
	slh128f_oid := der_oid([u64(2), 16, 840, 1, 101, 3, 4, 3, 21])
	pqc_der := der_seq(der_seq(mlkem768_oid), der_seq(mldsa65_oid), der_seq(slh128f_oid))

	rsa_findings := scan_der_certificate('rsa.der', rsa_der) or { panic(err) }
	assert rsa_findings.len == 2
	assert rsa_findings[0].classification == 'quantum-vulnerable'

	pqc_findings := scan_x509_pem('pqc.pem', to_pem_block('CERTIFICATE', pqc_der)) or {
		panic(err)
	}
	assert pqc_findings.len == 3
	for f in pqc_findings {
		assert f.classification == 'pqc-standardized'
	}

	// Scan directory containing .crt, .csr, .der, and .pem files
	tmp_dir := os.join_path(os.temp_dir(), 'vpqc_x509_scan_test')
	os.rmdir_all(tmp_dir) or {}
	os.mkdir_all(tmp_dir) or { panic(err) }
	defer {
		os.rmdir_all(tmp_dir) or {}
	}
	os.write_file(os.join_path(tmp_dir, 'server.crt'), to_pem_block('CERTIFICATE', rsa_der)) or {
		panic(err)
	}
	os.write_file(os.join_path(tmp_dir, 'client.csr'), to_pem_block('CERTIFICATE REQUEST',
		ec_csr_der)) or { panic(err) }
	os.write_file(os.join_path(tmp_dir, 'pqc.pem'), to_pem_block('CERTIFICATE', pqc_der)) or {
		panic(err)
	}
	os.write_file_array(os.join_path(tmp_dir, 'leaf.der'), rsa_der) or { panic(err) }

	report := scan_directory(tmp_dir, 100) or { panic(err) }
	assert report.summary.files_scanned == 4
	assert report.summary.quantum_vulnerable >= 7
	assert report.summary.pqc_standardized == 3
	assert report.summary.migration_required == true

	// Bounds & malformed DER checks
	if _ := scan_der_certificate('indef.der', [u8(0x30), 0x80, 0x00, 0x00]) {
		assert false, 'indefinite DER length must be rejected'
	}
	if _ := scan_der_certificate('trunc.der', [u8(0x30), 0x10, 0x06, 0x01]) {
		assert false, 'truncated DER must be rejected'
	}
	mut deep_der := rsa_oid.clone()
	for _ in 0 .. max_der_depth + 3 {
		deep_der = der_seq(deep_der)
	}
	if _ := scan_der_certificate('deep.der', deep_der) {
		assert false, 'excessive DER nesting depth must be rejected'
	}
}
