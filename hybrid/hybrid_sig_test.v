module hybrid

import encoding.hex
import vpqc.mldsa

fn test_composite_sig_requires_explicit_experimental_opt_in() {
	if _ := generate_sig_keypair() {
		assert false, 'generate_sig_keypair() must reject without allow_experimental_unaudited: true'
	}
	s := []u8{len: 32, init: u8(index + 1)}
	if _ := sig_keypair_from_seeds(s, s) {
		assert false, 'sig_keypair_from_seeds() must reject without opt-in'
	}

	mut sk := generate_sig_keypair(allow_experimental_unaudited: true) or { panic(err) }
	defer {
		sk.zeroize()
	}
	pk := sk.public_key() or { panic(err) }
	if _ := hybrid_sig_public_key_from_bytes(pk.bytes()) {
		assert false, 'hybrid_sig_public_key_from_bytes() must reject without opt-in'
	}
	msg := 'opt-in check'.bytes()
	if _ := sk.sign(msg) {
		assert false, 'HybridSigPrivateKey.sign() must reject without opt-in'
	}
	sig := sk.sign(msg, allow_experimental_unaudited: true) or { panic(err) }
	if _ := pk.verify(msg, sig) {
		assert false, 'HybridSigPublicKey.verify() must reject without opt-in'
	}
}

fn test_ed25519_mldsa65_roundtrip_and_partial_forgery_rejection() {
	mut sk := generate_sig_keypair(allow_experimental_unaudited: true) or { panic(err) }
	pk := sk.public_key() or { panic(err) }
	assert pk.bytes().len == hybrid_sig_public_key_size()

	pk_reloaded := hybrid_sig_public_key_from_bytes(pk.bytes(), allow_experimental_unaudited: true) or {
		panic(err)
	}
	assert pk.equal(&pk_reloaded)

	msg := 'composite post-quantum signature v0.4.0'.bytes()
	sig := sk.sign(msg, context: 'doc-sign', allow_experimental_unaudited: true) or { panic(err) }
	assert sig.len == hybrid_sig_signature_size()
	assert pk_reloaded.verify(msg, sig,
		context:                      'doc-sign'
		allow_experimental_unaudited: true
	) or { panic(err) }

	// Wrong context must fail
	assert (pk_reloaded.verify(msg, sig,
		context:                      'other'
		allow_experimental_unaudited: true
	) or { false }) == false

	// Partial forgery: corrupt ONLY ML-DSA-65 part -> must fail
	mut bad_mldsa := sig.clone()
	bad_mldsa[0] ^= 0xff
	assert (pk_reloaded.verify(msg, bad_mldsa,
		context:                      'doc-sign'
		allow_experimental_unaudited: true
	) or { false }) == false

	// Partial forgery: corrupt ONLY Ed25519 part -> must fail
	mut bad_ed := sig.clone()
	bad_ed[sig.len - 1] ^= 0xff
	assert (pk_reloaded.verify(msg, bad_ed,
		context:                      'doc-sign'
		allow_experimental_unaudited: true
	) or { false }) == false

	// Truncated signature -> must return false
	assert (pk_reloaded.verify(msg, sig[..sig.len - 1],
		context:                      'doc-sign'
		allow_experimental_unaudited: true
	) or { false }) == false

	sk.zeroize()
	assert sk.is_zeroized()
	if _ := sk.sign(msg, allow_experimental_unaudited: true) {
		assert false, 'zeroized composite signing key must reject sign'
	}
}

fn test_ed25519_mldsa65_deterministic_seeds_and_validation() {
	s1 := hex.decode('0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20') or {
		panic(err)
	}
	s2 := hex.decode('201f1e1d1c1b1a191817161514131211100f0e0d0c0b0a090807060504030201') or {
		panic(err)
	}
	mut sk := sig_keypair_from_seeds(s1, s2, allow_experimental_unaudited: true) or { panic(err) }
	defer {
		sk.zeroize()
	}
	pk := sk.public_key() or { panic(err) }
	msg := 'deterministic composite signature'.bytes()
	sig1 := sk.sign(msg, deterministic: true, allow_experimental_unaudited: true) or { panic(err) }
	sig2 := sk.sign(msg, deterministic: true, allow_experimental_unaudited: true) or { panic(err) }
	assert sig1 == sig2
	assert pk.verify(msg, sig1, allow_experimental_unaudited: true) or { panic(err) }

	// Reject context > 255
	if _ := sk.sign(msg,
		context:                      'x'.repeat(mldsa.max_context_len + 1)
		allow_experimental_unaudited: true
	)
	{
		assert false, 'expected context > 255 to be rejected'
	}

	// Reject all-zero Ed25519 public key component
	mut bad_pk := pk.bytes()
	for i in mldsa.Kind.ml_dsa_65.public_key_size() .. bad_pk.len {
		bad_pk[i] = 0
	}
	if _ := hybrid_sig_public_key_from_bytes(bad_pk, allow_experimental_unaudited: true) {
		assert false, 'all-zero Ed25519 component must be rejected'
	}
}
