module envelope

import vpqc.hybrid
import vpqc.mldsa
import vpqc.mlkem
import vpqc.subtle

fn test_envelope_requires_explicit_experimental_opt_in() {
	ek, mut dk := mlkem.keygen(.ml_kem_768) or { panic(err) }
	defer {
		dk.zeroize()
	}
	if _ := RecipientPublicKey.for_mlkem768(ek) {
		assert false, 'RecipientPublicKey.for_mlkem768 must reject without opt-in'
	}
	if _ := RecipientSecretKey.for_mlkem768(dk) {
		assert false, 'RecipientSecretKey.for_mlkem768 must reject without opt-in'
	}

	hek, mut hdk := hybrid.keygen(allow_experimental_unaudited: true) or { panic(err) }
	defer {
		hdk.zeroize()
	}
	if _ := RecipientPublicKey.for_hybrid(hek) {
		assert false, 'RecipientPublicKey.for_hybrid must reject without opt-in'
	}
	if _ := RecipientSecretKey.for_hybrid(hdk) {
		assert false, 'RecipientSecretKey.for_hybrid must reject without opt-in'
	}

	r_pub := RecipientPublicKey.for_mlkem768(ek, allow_experimental_unaudited: true) or {
		panic(err)
	}
	mut r_sec := RecipientSecretKey.for_mlkem768(dk, allow_experimental_unaudited: true) or {
		panic(err)
	}
	defer {
		r_sec.zeroize()
	}

	if _ := seal(&r_pub, 'secret'.bytes()) {
		assert false, 'envelope.seal must reject without opt-in'
	}
	env := seal(&r_pub, 'secret'.bytes(), allow_experimental_unaudited: true) or { panic(err) }
	wire := env.to_bytes()
	if _ := envelope_from_bytes(wire) {
		assert false, 'envelope_from_bytes must reject without opt-in'
	}
	if _ := open(&r_sec, &env) {
		assert false, 'envelope.open must reject without opt-in'
	}
}

fn test_mlkem768_and_hybrid_envelope_roundtrip_and_tamper() {
	msg := 'Top secret post-quantum envelope payload for v0.4.0!'.bytes()
	aad := 'session-id=42;suite=pqc'.bytes()

	// 1. ML-KEM-768 envelope
	ek, dk := mlkem.keygen(.ml_kem_768) or { panic(err) }
	r_pub := RecipientPublicKey.for_mlkem768(ek, allow_experimental_unaudited: true) or {
		panic(err)
	}
	mut r_sec := RecipientSecretKey.for_mlkem768(dk, allow_experimental_unaudited: true) or {
		panic(err)
	}

	env := seal(&r_pub, msg, aad: aad, allow_experimental_unaudited: true) or { panic(err) }
	wire := env.to_bytes()
	decoded := envelope_from_bytes(wire, allow_experimental_unaudited: true) or { panic(err) }

	mut pt := open(&r_sec, &decoded, aad: aad, allow_experimental_unaudited: true) or {
		panic(err)
	}
	assert pt == msg
	subtle.zeroize(mut pt)

	// Wrong AAD must fail authentication
	if _ := open(&r_sec, &decoded,
		aad:                          'wrong-aad'.bytes()
		allow_experimental_unaudited: true
	)
	{
		assert false, 'wrong AAD must fail envelope MAC check'
	}

	// Tampered ciphertext must fail authentication
	mut bad_ct := decoded.ciphertext.clone()
	bad_ct[0] ^= 0xff
	bad_env := Envelope{
		version:    decoded.version
		kem_kind:   decoded.kem_kind
		salt:       decoded.salt.clone()
		kem_ct:     decoded.kem_ct.clone()
		ciphertext: bad_ct
		tag:        decoded.tag.clone()
		signature:  decoded.signature.clone()
	}
	if _ := open(&r_sec, &bad_env, aad: aad, allow_experimental_unaudited: true) {
		assert false, 'tampered ciphertext must fail MAC verification'
	}
	r_sec.zeroize()
	assert r_sec.is_zeroized()
	if _ := open(&r_sec, &decoded, aad: aad, allow_experimental_unaudited: true) {
		assert false, 'zeroized RecipientSecretKey must reject open'
	}

	// 2. X25519MLKEM768 hybrid envelope + ML-DSA-65 sender signature binding
	hek, hdk := hybrid.keygen(allow_experimental_unaudited: true) or { panic(err) }
	hr_pub := RecipientPublicKey.for_hybrid(hek, allow_experimental_unaudited: true) or {
		panic(err)
	}
	mut hr_sec := RecipientSecretKey.for_hybrid(hdk, allow_experimental_unaudited: true) or {
		panic(err)
	}
	defer {
		hr_sec.zeroize()
	}

	mut sender_sk := mldsa.generate(.ml_dsa_65) or { panic(err) }
	defer {
		sender_sk.zeroize()
	}
	sender_pk := sender_sk.public_key() or { panic(err) }

	signed_env := seal(&hr_pub, msg,
		aad:                          aad
		signer:                       &sender_sk
		allow_experimental_unaudited: true
	) or { panic(err) }
	signed_wire := signed_env.to_bytes()
	signed_decoded := envelope_from_bytes(signed_wire, allow_experimental_unaudited: true) or {
		panic(err)
	}
	assert signed_decoded.signature.len == mldsa.Kind.ml_dsa_65.signature_size()

	// require_signature: true without expected_signer must be rejected
	if _ := open(&hr_sec, &signed_decoded,
		aad:                          aad
		require_signature:            true
		allow_experimental_unaudited: true
	)
	{
		assert false, 'require_signature: true without expected_signer must be rejected'
	}

	opened := open(&hr_sec, &signed_decoded,
		aad:                          aad
		expected_signer:              &sender_pk
		require_signature:            true
		allow_experimental_unaudited: true
	) or { panic(err) }
	assert opened == msg

	// Wrong sender public key must fail verification
	mut other_sk := mldsa.generate(.ml_dsa_65) or { panic(err) }
	defer {
		other_sk.zeroize()
	}
	other_pk := other_sk.public_key() or { panic(err) }
	if _ := open(&hr_sec, &signed_decoded,
		aad:                          aad
		expected_signer:              &other_pk
		allow_experimental_unaudited: true
	)
	{
		assert false, 'wrong sender verification key must be rejected'
	}
}
