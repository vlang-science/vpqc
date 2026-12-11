module hpke

import vpqc.subtle

fn test_hpke_single_shot_all_suites() {
	info := 'vpqc-hpke-v030'.bytes()
	aad := 'associated-authenticated-data'.bytes()
	pt := 'RFC 9180 post-quantum hybrid HPKE authenticated plaintext payload'.bytes()

	for kem in [KemId.x25519_mlkem768, .ml_kem_768] {
		for aead in [AeadId.chacha20_poly1305, .aes_256_gcm] {
			suite := CipherSuite{
				kem:  kem
				kdf:  .hkdf_sha256
				aead: aead
			}
			pk, mut sk := generate_keypair(kem) or { panic(err) }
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
			pk2 := PublicKey.from_bytes(kem, pk.bytes()) or { panic(err) }
			mut sk_bytes := sk.bytes() or { panic(err) }
			mut sk2 := SecretKey.from_bytes(kem, sk_bytes) or { panic(err) }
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

fn test_hpke_context_sequence_nonces_exporter_and_zeroize() {
	pk, mut sk := generate_keypair(.x25519_mlkem768) or { panic(err) }
	defer {
		sk.zeroize()
	}
	info := 'streaming-session'.bytes()
	suite := CipherSuite{
		kem:  .x25519_mlkem768
		aead: .chacha20_poly1305
	}

	mut sender, enc := setup_sender(&pk, info, suite) or { panic(err) }
	mut recipient := setup_recipient(&sk, enc, info, suite) or { panic(err) }

	// Multiple sequential messages advance seq and XOR different nonces.
	ct0 := sender.seal('msg-0'.bytes(), 'aad-0'.bytes()) or { panic(err) }
	ct1 := sender.seal('msg-1'.bytes(), 'aad-1'.bytes()) or { panic(err) }
	assert sender.sequence_number() == 2
	assert ct0 != ct1

	// Out-of-order decryption must fail and MUST NOT advance recipient seq.
	if _ := recipient.open(ct1, 'aad-1'.bytes()) {
		assert false, 'out-of-order message must fail sequence nonce check'
	}
	assert recipient.sequence_number() == 0

	pt0 := recipient.open(ct0, 'aad-0'.bytes()) or { panic(err) }
	assert pt0 == 'msg-0'.bytes()
	pt1 := recipient.open(ct1, 'aad-1'.bytes()) or { panic(err) }
	assert pt1 == 'msg-1'.bytes()
	assert recipient.sequence_number() == 2

	// Replay of ct0 must fail.
	if _ := recipient.open(ct0, 'aad-0'.bytes()) {
		assert false, 'replayed ciphertext must fail sequence nonce check'
	}

	// Exporter secrets must match on both sides.
	exp_s := sender.export_secret('exporter-ctx'.bytes(), 32) or { panic(err) }
	exp_r := recipient.export_secret('exporter-ctx'.bytes(), 32) or { panic(err) }
	assert exp_s == exp_r
	assert exp_s.len == 32

	// Zeroizing context wipes secrets and blocks further calls.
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
	pk, mut sk := generate_keypair(.ml_kem_768) or { panic(err) }
	m := []u8{len: 32, init: u8(index + 7)}
	suite := CipherSuite{
		kem:  .ml_kem_768
		aead: .aes_256_gcm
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
