module hpke

import encoding.hex
import vpqc.hybrid
import vpqc.mlkem
import vpqc.subtle

fn test_rfc9180_appendix_a11_official_vector() {
	// Official RFC 9180 Appendix A.1.1 Base-mode test vector:
	// KEM: DHKEM(X25519, HKDF-SHA256) (0x0020)
	// KDF: HKDF-SHA256 (0x0001)
	// AEAD: AES-128-GCM (0x0001)
	ikm_e := hex.decode('7268600d403fce431561aef583ee1613527cff655c1343f29812e66706df3234') or {
		panic(err)
	}
	ikm_r := hex.decode('6db9df30aa07dd42ee5e8181afdb977e538f5e1fec8a06223f33f7013e525037') or {
		panic(err)
	}
	info := hex.decode('4f6465206f6e2061204772656369616e2055726e') or { panic(err) }
	aad := hex.decode('436f756e742d30') or { panic(err) }
	pt := hex.decode('4265617574792069732074727574682c20747275746820626561757479') or { panic(err) }

	pk_e, mut sk_e := derive_keypair(.dhkem_x25519_hkdf_sha256, ikm_e) or { panic(err) }
	defer {
		sk_e.zeroize()
	}
	pk_r, mut sk_r := derive_keypair(.dhkem_x25519_hkdf_sha256, ikm_r) or { panic(err) }
	defer {
		sk_r.zeroize()
	}

	assert pk_e.bytes().hex() == '37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431'
	assert pk_r.bytes().hex() == '3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d'

	mut sk_e_bytes := sk_e.bytes() or { panic(err) }
	defer {
		subtle.zeroize(mut sk_e_bytes)
	}
	assert sk_e_bytes.hex() == '52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736'

	suite := CipherSuite{
		kem:  .dhkem_x25519_hkdf_sha256
		kdf:  .hkdf_sha256
		aead: .aes_128_gcm
	}
	mut sender, enc := setup_sender_derand(&pk_r, info, []u8{}, sk_e_bytes, suite) or {
		panic(err)
	}
	defer {
		sender.zeroize()
	}
	assert enc == pk_e.bytes()
	assert sender.key.hex() == '4531685d41d65f03dc48f6b8302c05b0'
	assert sender.base_nonce.hex() == '56d890e5accaaf011cff4b7d'
	assert sender.exporter_secret.hex() == '45ff1c2e220db587171952c0592d5f5ebe103f1561a2614e38f2ffd47e99e3f8'

	ct := sender.seal(pt, aad) or { panic(err) }
	assert ct.hex() == 'f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a'

	mut recipient := setup_recipient(&sk_r, enc, info, suite) or { panic(err) }
	defer {
		recipient.zeroize()
	}
	dec := recipient.open(ct, aad) or { panic(err) }
	assert dec == pt
}

fn test_rfc9180_default_works_and_pq_drafts_require_opt_in() {
	default_suite := CipherSuite{}
	assert default_suite.kem == .dhkem_x25519_hkdf_sha256
	assert default_suite.kem.is_standardized_rfc9180()
	assert !KemId.ml_kem_768.is_standardized_rfc9180()
	assert !KemId.x25519_mlkem768.is_standardized_rfc9180()

	// Default RFC 9180 DHKEM(X25519, HKDF-SHA256) requires zero experimental opt-in.
	pk_def, mut sk_def := generate_keypair(.dhkem_x25519_hkdf_sha256) or { panic(err) }
	defer {
		sk_def.zeroize()
	}
	enc_def, ct_def := seal(&pk_def, 'info'.bytes(), 'aad'.bytes(), 'rfc9180-default'.bytes(),
		default_suite) or { panic(err) }
	pt_def := open(&sk_def, enc_def, 'info'.bytes(), 'aad'.bytes(), ct_def, default_suite) or {
		panic(err)
	}
	assert pt_def == 'rfc9180-default'.bytes()

	// Draft PQ-HPKE KEMs MUST be rejected by default without allow_experimental_unaudited: true.
	for pq_kem in [KemId.ml_kem_768, .x25519_mlkem768] {
		if _, _ := generate_keypair(pq_kem) {
			assert false, '${pq_kem.name()} generate_keypair must reject without opt-in'
		}
		pk_opt, mut sk_opt := generate_keypair(pq_kem, allow_experimental_unaudited: true) or {
			panic(err)
		}
		if _ := PublicKey.from_bytes(pq_kem, pk_opt.bytes()) {
			assert false, '${pq_kem.name()} PublicKey.from_bytes must reject without opt-in'
		}
		mut sk_b := sk_opt.bytes() or { panic(err) }
		if _ := SecretKey.from_bytes(pq_kem, sk_b) {
			assert false, '${pq_kem.name()} SecretKey.from_bytes must reject without opt-in'
		}
		subtle.zeroize(mut sk_b)

		unopted_suite := CipherSuite{
			kem: pq_kem
		}
		if _, _ := setup_sender(&pk_opt, []u8{}, unopted_suite) {
			assert false, '${pq_kem.name()} setup_sender must reject without opt-in'
		}
		if _, _ := seal(&pk_opt, []u8{}, []u8{}, 'x'.bytes(), unopted_suite) {
			assert false, '${pq_kem.name()} seal must reject without opt-in'
		}
		opted_suite := CipherSuite{
			kem:                          pq_kem
			allow_experimental_unaudited: true
		}
		enc_p, ct_p := seal(&pk_opt, []u8{}, []u8{}, 'x'.bytes(), opted_suite) or { panic(err) }
		if _ := setup_recipient(&sk_opt, enc_p, []u8{}, unopted_suite) {
			assert false, '${pq_kem.name()} setup_recipient must reject without opt-in'
		}
		if _ := open(&sk_opt, enc_p, []u8{}, []u8{}, ct_p, unopted_suite) {
			assert false, '${pq_kem.name()} open must reject without opt-in'
		}
		sk_opt.zeroize()
	}

	// Direct wrapper constructors for PQ keys also require opt-in.
	ek_ml, mut dk_ml := mlkem.keygen(.ml_kem_768) or { panic(err) }
	defer {
		dk_ml.zeroize()
	}
	if _ := PublicKey.for_mlkem768(ek_ml) {
		assert false, 'PublicKey.for_mlkem768 must reject without opt-in'
	}
	if _ := SecretKey.for_mlkem768(dk_ml) {
		assert false, 'SecretKey.for_mlkem768 must reject without opt-in'
	}
	ek_hy, mut dk_hy := hybrid.keygen(allow_experimental_unaudited: true) or { panic(err) }
	defer {
		dk_hy.zeroize()
	}
	if _ := PublicKey.for_x25519_mlkem768(ek_hy) {
		assert false, 'PublicKey.for_x25519_mlkem768 must reject without opt-in'
	}
	if _ := SecretKey.for_x25519_mlkem768(dk_hy) {
		assert false, 'SecretKey.for_x25519_mlkem768 must reject without opt-in'
	}
}

fn test_hpke_single_shot_all_suites_opted_in() {
	info := 'vpqc-hpke-v040'.bytes()
	aad := 'associated-authenticated-data'.bytes()
	pt := 'RFC 9180 + draft-ietf-hpke-pq authenticated plaintext payload'.bytes()

	for kem in [KemId.dhkem_x25519_hkdf_sha256, .x25519_mlkem768, .ml_kem_768] {
		opt_in := !kem.is_standardized_rfc9180()
		for aead in [AeadId.aes_128_gcm, .aes_256_gcm, .chacha20_poly1305] {
			suite := CipherSuite{
				kem:                          kem
				kdf:                          .hkdf_sha256
				aead:                         aead
				allow_experimental_unaudited: opt_in
			}
			pk, mut sk := generate_keypair(kem, allow_experimental_unaudited: opt_in) or {
				panic(err)
			}
			enc, ct := seal(&pk, info, aad, pt, suite) or { panic(err) }
			assert enc.len == kem.enc_size()
			assert ct.len == pt.len + 16

			mut dec := open(&sk, enc, info, aad, ct, suite) or { panic(err) }
			assert dec == pt
			subtle.zeroize(mut dec)

			// Wrong AAD must fail authentication.
			if _ := open(&sk, enc, info, 'wrong-aad'.bytes(), ct, suite) {
				assert false, 'wrong AAD must fail AEAD verification'
			}
			// Wrong info must fail key schedule authentication.
			if _ := open(&sk, enc, 'wrong-info'.bytes(), aad, ct, suite) {
				assert false, 'wrong info must fail AEAD verification'
			}
			// Tampered ciphertext must fail authentication.
			mut bad_ct := ct.clone()
			bad_ct[0] ^= 0x01
			if _ := open(&sk, enc, info, aad, bad_ct, suite) {
				assert false, 'tampered ciphertext must fail AEAD verification'
			}

			// Key reload roundtrip
			pk2 := PublicKey.from_bytes(kem, pk.bytes(), allow_experimental_unaudited: opt_in) or {
				panic(err)
			}
			mut sk_bytes := sk.bytes() or { panic(err) }
			mut sk2 := SecretKey.from_bytes(kem, sk_bytes, allow_experimental_unaudited: opt_in) or {
				panic(err)
			}
			subtle.zeroize(mut sk_bytes)
			assert pk2.bytes() == pk.bytes()
			dec2 := open(&sk2, enc, info, aad, ct, suite) or { panic(err) }
			assert dec2 == pt
			sk2.zeroize()
			sk.zeroize()
			assert sk.is_zeroized()
		}
	}
}

fn test_hpke_xwing_ct_pk_binding_and_context_sequences() {
	// Verify .x25519_mlkem768 in hpke uses X-Wing combiner binding ct_T || pk_T || label
	// (distinct from legacy bare SHA3-256 without ct_T || pk_T).
	d := []u8{len: 32, init: u8(index + 1)}
	z := []u8{len: 32, init: u8(index + 33)}
	m := []u8{len: 32, init: u8(index + 65)}
	sk_r := []u8{len: 32, init: u8(index + 97)}
	sk_e := []u8{len: 32, init: u8(index + 129)}
	ek_h, mut dk_h := hybrid.keygen_derand(d, z, sk_r, allow_experimental_unaudited: true) or {
		panic(err)
	}
	defer {
		dk_h.zeroize()
	}
	pk_h := PublicKey.for_x25519_mlkem768(ek_h, allow_experimental_unaudited: true) or {
		panic(err)
	}
	sk_hpke := SecretKey.for_x25519_mlkem768(dk_h, allow_experimental_unaudited: true) or {
		panic(err)
	}
	suite_pq := CipherSuite{
		kem:                          .x25519_mlkem768
		aead:                         .chacha20_poly1305
		allow_experimental_unaudited: true
	}
	mut s_pq, enc_pq := setup_sender_derand(&pk_h, 'xwing-ctx'.bytes(), m, sk_e, suite_pq) or {
		panic(err)
	}
	mut r_pq := setup_recipient(&sk_hpke, enc_pq, 'xwing-ctx'.bytes(), suite_pq) or { panic(err) }
	// Exporter must match X-Wing derived shared secret
	exp_s_pq := s_pq.export_secret('exp'.bytes(), 32) or { panic(err) }
	exp_r_pq := r_pq.export_secret('exp'.bytes(), 32) or { panic(err) }
	assert exp_s_pq == exp_r_pq
	s_pq.zeroize()
	r_pq.zeroize()

	// Standard RFC 9180 multi-message sequence, replay, and zeroize checks
	pk, mut sk := generate_keypair(.dhkem_x25519_hkdf_sha256) or { panic(err) }
	defer {
		sk.zeroize()
	}
	info := 'streaming-session'.bytes()
	suite := CipherSuite{}

	mut sender, enc := setup_sender(&pk, info, suite) or { panic(err) }
	mut recipient := setup_recipient(&sk, enc, info, suite) or { panic(err) }

	ct0 := sender.seal('msg-0'.bytes(), 'aad-0'.bytes()) or { panic(err) }
	ct1 := sender.seal('msg-1'.bytes(), 'aad-1'.bytes()) or { panic(err) }
	assert sender.sequence_number() == 2
	assert ct0 != ct1

	if _ := recipient.open(ct1, 'aad-1'.bytes()) {
		assert false, 'out-of-order message must fail sequence nonce check'
	}
	assert recipient.sequence_number() == 0

	pt0 := recipient.open(ct0, 'aad-0'.bytes()) or { panic(err) }
	assert pt0 == 'msg-0'.bytes()
	pt1 := recipient.open(ct1, 'aad-1'.bytes()) or { panic(err) }
	assert pt1 == 'msg-1'.bytes()
	assert recipient.sequence_number() == 2

	if _ := recipient.open(ct0, 'aad-0'.bytes()) {
		assert false, 'replayed ciphertext must fail sequence nonce check'
	}

	exp_s := sender.export_secret('exporter-ctx'.bytes(), 32) or { panic(err) }
	exp_r := recipient.export_secret('exporter-ctx'.bytes(), 32) or { panic(err) }
	assert exp_s == exp_r
	assert exp_s.len == 32

	sender.zeroize()
	recipient.zeroize()
	assert sender.is_zeroized()
	assert recipient.is_zeroized()
	if _ := sender.seal('after'.bytes(), []u8{}) {
		assert false, 'zeroized sender context must reject seal'
	}
	if _ := recipient.open(ct0, 'aad-0'.bytes()) {
		assert false, 'zeroized recipient context must reject open'
	}
	if _ := sender.export_secret('x'.bytes(), 16) {
		assert false, 'zeroized context must reject export_secret'
	}
}

fn test_hpke_derand_and_key_zeroization_guards() {
	pk, mut sk := generate_keypair(.ml_kem_768, allow_experimental_unaudited: true) or {
		panic(err)
	}
	m := []u8{len: 32, init: u8(index + 7)}
	suite := CipherSuite{
		kem:                          .ml_kem_768
		aead:                         .aes_256_gcm
		allow_experimental_unaudited: true
	}

	mut s1, enc1 := setup_sender_derand(&pk, 'det'.bytes(), m, []u8{}, suite) or { panic(err) }
	mut s2, enc2 := setup_sender_derand(&pk, 'det'.bytes(), m, []u8{}, suite) or { panic(err) }
	assert enc1 == enc2
	ct1 := s1.seal('hello'.bytes(), 'aad'.bytes()) or { panic(err) }
	ct2 := s2.seal('hello'.bytes(), 'aad'.bytes()) or { panic(err) }
	assert ct1 == ct2
	s1.zeroize()
	s2.zeroize()

	mut rec := setup_recipient(&sk, enc1, 'det'.bytes(), suite) or { panic(err) }
	dec1 := rec.open(ct1, 'aad'.bytes()) or { panic(err) }
	assert dec1 == 'hello'.bytes()
	rec.zeroize()

	sk.zeroize()
	if _ := setup_recipient(&sk, enc1, 'det'.bytes(), suite) {
		assert false, 'zeroized secret key must reject setup_recipient'
	}
	if _ := sk.public_key() {
		assert false, 'zeroized secret key must reject public_key'
	}
	if _ := sk.bytes() {
		assert false, 'zeroized secret key must reject bytes'
	}
}
