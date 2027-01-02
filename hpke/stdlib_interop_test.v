module hpke

import x.crypto.hpke as std_hpke

// Cross-verifies RFC 9180 Base-mode interoperability between `vpqc.hpke` and
// V's standard library `x.crypto.hpke` in both sender/recipient directions.
fn test_stdlib_x_crypto_hpke_cross_interoperability() ! {
	ikm := []u8{len: 32, init: u8((index * 29 + 11) & 0xff)}
	info := 'vpqc-stdlib-hpke-interop'.bytes()
	aad := 'associated-header'.bytes()
	pt := 'post-quantum & classical RFC 9180 interop payload'.bytes()
	export_ctx := 'exporter-label'.bytes()

	v_pk, mut v_sk := derive_keypair(.dhkem_x25519_hkdf_sha256, ikm)!
	defer {
		v_sk.zeroize()
	}
	s_kp := std_hpke.derive_key_pair(.dhkem_x25519_sha256, ikm)!
	assert v_pk.bytes() == s_kp.public_key

	aead_pairs := [
		[AeadId.aes_128_gcm, AeadId.aes_128_gcm],
		[AeadId.chacha20_poly1305, AeadId.chacha20_poly1305],
	]
	std_aeads := [
		std_hpke.AeadId.aes128_gcm,
		std_hpke.AeadId.chacha20poly1305,
	]

	for i, pair in aead_pairs {
		v_aead := pair[0]
		s_aead := std_aeads[i]
		suite := CipherSuite{
			kem:  .dhkem_x25519_hkdf_sha256
			kdf:  .hkdf_sha256
			aead: v_aead
		}

		// Direction 1: vpqc sender -> vlib x.crypto.hpke recipient
		mut v_sender, enc1 := setup_sender(&v_pk, info, suite)!
		defer {
			v_sender.zeroize()
		}
		ct1 := v_sender.seal(pt, aad)!
		mut s_recip := std_hpke.setup_base_r(.dhkem_x25519_sha256, .hkdf_sha256, s_aead,
			enc1, s_kp.secret_key, info)!
		opened1 := s_recip.open(aad, ct1)!
		assert opened1 == pt
		assert v_sender.export_secret(export_ctx, 32)! == s_recip.export(export_ctx, 32)!

		// Direction 2: vlib x.crypto.hpke sender -> vpqc recipient
		mut s_sender, enc2 := std_hpke.setup_base_s(.dhkem_x25519_sha256, .hkdf_sha256,
			s_aead, s_kp.public_key, info)!
		ct2 := s_sender.seal(aad, pt)!
		mut v_recip := setup_recipient(&v_sk, enc2, info, suite)!
		defer {
			v_recip.zeroize()
		}
		opened2 := v_recip.open(ct2, aad)!
		assert opened2 == pt
		assert s_sender.export(export_ctx, 32)! == v_recip.export_secret(export_ctx, 32)!
	}
}
