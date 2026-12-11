module codec

import vpqc.mldsa
import vpqc.mlkem
import vpqc.slhdsa
import vpqc.subtle

fn test_oid_catalog_and_lookups() {
	info_kem := lookup_oid('2.16.840.1.101.3.4.4.2') or { panic('expected ML-KEM-768 OID') }
	assert info_kem.algorithm == .ml_kem_768
	assert info_kem.name == 'ML-KEM-768'
	assert info_kem.public_key_size == 1184
	assert info_kem.private_key_size == 2400

	info_dsa := lookup_name('ml-dsa-65') or { panic('expected ML-DSA-65 by name') }
	assert info_dsa.oid == '2.16.840.1.101.3.4.3.18'

	info_slh := lookup_oid('2.16.840.1.101.3.4.3.27') or { panic('expected SLH-DSA-SHAKE-128f OID') }
	assert info_slh.algorithm == .slh_dsa_shake_128f
	assert info_slh.public_key_size == 32
	assert info_slh.private_key_size == 64

	// Verify all 12 official NIST FIPS 205 OIDs (.20 .. .31) are registered.
	assert all_oids().len == 18
	for sub in 20 .. 32 {
		oid := '2.16.840.1.101.3.4.3.${sub}'
		found := lookup_oid(oid) or { panic('missing FIPS 205 OID ${oid}') }
		assert found.name.starts_with('SLH-DSA-')
	}
	sha2_256f := lookup_name('SLH-DSA-SHA2-256f') or { panic('expected SLH-DSA-SHA2-256f') }
	assert sha2_256f.oid == '2.16.840.1.101.3.4.3.25'
	assert sha2_256f.public_key_size == 64
	assert sha2_256f.private_key_size == 128

	assert lookup_oid('1.2.3.4.9999') == none
	assert lookup_name('UNKNOWN-ALG') == none
}

fn test_key_pem_roundtrip_for_mlkem_mldsa_slhdsa() {
	ek, mut dk := mlkem.keygen(.ml_kem_768) or { panic(err) }
	defer {
		dk.zeroize()
	}
	ek_pem := encode_public_key_pem(.ml_kem_768, ek.bytes()) or { panic(err) }
	assert ek_pem.contains('-----BEGIN ML-KEM-768 PUBLIC KEY-----')
	ek_dec := decode_public_key_pem(ek_pem, .ml_kem_768) or { panic(err) }
	assert ek_dec == ek.bytes()

	mut sk_dsa := mldsa.generate(.ml_dsa_44) or { panic(err) }
	defer {
		sk_dsa.zeroize()
	}
	pk_dsa := sk_dsa.public_key() or { panic(err) }
	pk_dsa_pem := encode_public_key_pem(.ml_dsa_44, pk_dsa.bytes()) or { panic(err) }
	pk_dsa_dec := decode_public_key_pem(pk_dsa_pem, .ml_dsa_44) or { panic(err) }
	assert pk_dsa_dec == pk_dsa.bytes()

	mut sk_slh := slhdsa.pure_generate(.shake_128f) or { panic(err) }
	defer {
		sk_slh.zeroize()
	}
	mut sk_slh_bytes := sk_slh.bytes() or { panic(err) }
	sk_slh_pem := encode_private_key_pem(.slh_dsa_shake_128f, sk_slh_bytes) or { panic(err) }
	subtle.zeroize(mut sk_slh_bytes)
	mut sk_slh_dec := decode_private_key_pem(sk_slh_pem, .slh_dsa_shake_128f) or { panic(err) }
	assert sk_slh_dec.len == 64
	subtle.zeroize(mut sk_slh_dec)
}

fn test_pem_bounds_and_malformed_input_rejected() {
	if _ := encode_pem('BAD*LABEL', [u8(1), 2, 3]) {
		assert false, 'invalid PEM label characters must be rejected'
	}
	if _ := encode_pem('TEST', []u8{}) {
		assert false, 'empty payload must be rejected'
	}
	if _ := decode_pem('-----BEGIN A-----\nAQID\n-----END B-----\n', '') {
		assert false, 'mismatched BEGIN/END label must be rejected'
	}
	if _ := decode_pem('-----BEGIN TEST-----\nAQ==\n-----END TEST-----\nextra', 'TEST') {
		assert false, 'trailing data after END footer must be rejected'
	}
	if _ := decode_pem('-----BEGIN TEST-----\n!@#$\n-----END TEST-----\n', 'TEST') {
		assert false, 'invalid base64 must be rejected'
	}
	oversized := 'A'.repeat(max_pem_input_bytes + 1)
	if _ := decode_pem(oversized, '') {
		assert false, 'oversized PEM input must be rejected'
	}
}

fn test_corrupted_base64_padding_rejected() {
	for bad_b64 in ['====', 'A===', 'AB=C', 'AA=A', 'AAAA===='] {
		pem_text := '-----BEGIN TEST-----\n${bad_b64}\n-----END TEST-----\n'
		if _ := decode_pem(pem_text, 'TEST') {
			assert false, 'malformed base64 padding `${bad_b64}` must be rejected'
		}
	}
}
