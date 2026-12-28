module mldsa

import crypto.sha256
import encoding.hex

struct DsaKat {
	kind       Kind
	seed_hex   string
	msg_hex    string
	context    string
	pk_sha256  string
	sig_sha256 string
}

// Official FIPS 204 test vectors matching V stdlib x.crypto.mldsa / Go crypto/internal/fips140/mldsa.
const fips204_kats = [
	DsaKat{
		kind:       .ml_dsa_44
		seed_hex:   '7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26'
		msg_hex:    '3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e2'
		context:    ''
		pk_sha256:  '678babd487c6319b5c23a54d179b513629ec1f728c3f5c50a81ef2b564ac25fe'
		sig_sha256: '59fc79b87095bccf459639b831a588fa03ec7e341800459d13b527807e118cf2'
	},
	DsaKat{
		kind:       .ml_dsa_44
		seed_hex:   '834adbb69c6115bad4692d8619f90b0cdf8a7b9c264029ac185b70b83f2801f2'
		msg_hex:    'f4b3f70c593ea3aeeb613a7f1b1de33fd75081f592305f2e4526edc09631b10958f464d889f31ba0'
		context:    'test-context'
		pk_sha256:  '7142dd3dedabd42fe95cd8163c20b1fa0726873c5124c351e1a0184266bbb0c0'
		sig_sha256: 'dc746996fabd1798c059e50909c19116b8ad9a176d68559b215698fd8391ce87'
	},
	DsaKat{
		kind:       .ml_dsa_65
		seed_hex:   '10250fda7f1368ec2967fc84ef2ae9aff268e0b1700affc6820b523a3d917135'
		msg_hex:    'f2dff2ee06bfe72b3124721d4a26c04e53a75e30e73a7a9c4a95d91c55d495e9'
		context:    ''
		pk_sha256:  'f5796043408f48fa583f50c8b0dc213db904ec2aa0ed260ade17e209483fbcfe'
		sig_sha256: '8361bb70f9ff33f5a724deae3bda69b0e196b069559aba43699529e81f54213f'
	},
	DsaKat{
		kind:       .ml_dsa_65
		seed_hex:   'dc8a684bc3b5a4d46b7efae7afdc6292988dc9acae03f8634486c1abe2781aae'
		msg_hex:    '4c02f3460d2cd4e6a463a2ba9562ee623cf0e9f82ab4d0b5c9d040a269366479dff0038abfaf2e0f'
		context:    'test-context'
		pk_sha256:  'ed9ad798178aca566a43a13f62a543d2813ce0a25cf64f0c9b434621c4196d1f'
		sig_sha256: '4b13f48b7cc3d2285818cd0a245f615b63980661fcf2d03bc2fb82232eab8c2a'
	},
	DsaKat{
		kind:       .ml_dsa_87
		seed_hex:   'a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf'
		msg_hex:    '00112233445566778899aabbccddeeff0123456789abcdef0123456789abcdef'
		context:    'vpqc-mldsa87'
		pk_sha256:  '5c7f78c4e81b02501828895ff61f0bc5d8ebcd104a13e10966a5679a41aee19e'
		sig_sha256: 'bb80a50f7f1cc0258ccdd2101396c86586722fe539560e6830b956d921a2ded7'
	},
]

fn test_fips204_kats_and_roundtrip() {
	for tv in fips204_kats {
		seed := hex.decode(tv.seed_hex) or { panic(err) }
		msg := hex.decode(tv.msg_hex) or { panic(err) }

		mut sk := from_seed(seed, tv.kind) or { panic(err) }
		pk := sk.public_key() or { panic(err) }
		assert sha256.sum(pk.bytes()).hex() == tv.pk_sha256

		sig := sk.sign(msg, deterministic: true, context: tv.context) or { panic(err) }
		assert sig.len == tv.kind.signature_size()
		assert sha256.sum(sig).hex() == tv.sig_sha256

		ok := pk.verify(msg, sig, context: tv.context) or { panic(err) }
		assert ok

		// Reload keys from serialized bytes
		mut sk_bytes := sk.bytes() or { panic(err) }
		assert sk_bytes.len == tv.kind.private_key_size()
		sk2 := private_key_from_bytes(sk_bytes, tv.kind) or { panic(err) }
		zeroize_bytes(mut sk_bytes)
		for b in sk_bytes {
			assert b == 0
		}

		pk2 := public_key_from_bytes(pk.bytes(), tv.kind) or { panic(err) }
		assert pk.equal(&pk2)
		assert pk2.verify(msg, sig, context: tv.context) or { panic(err) }
		sig2 := sk2.sign(msg, deterministic: true, context: tv.context) or { panic(err) }
		assert sig2 == sig

		sk.zeroize()
		assert sk.is_zeroized()
		if _ := sk.sign(msg) {
			assert false, 'zeroized private key must reject sign'
		}
	}
}

fn test_all_kinds_generate_sign_verify_and_tamper() {
	msg := 'vpqc fips 204 test message'.bytes()
	for kind in [Kind.ml_dsa_44, .ml_dsa_65, .ml_dsa_87] {
		mut sk := generate(kind) or { panic(err) }
		pk := sk.public_key() or { panic(err) }
		sig := sk.sign(msg, context: 'vpqc-ctx') or { panic(err) }
		assert sig.len == kind.signature_size()
		assert pk.verify(msg, sig, context: 'vpqc-ctx') or { panic(err) }

		// Wrong context must fail verification
		assert (pk.verify(msg, sig, context: 'wrong-ctx') or { false }) == false

		// Tampered signature must fail verification
		mut bad_sig := sig.clone()
		bad_sig[0] ^= 0xff
		assert (pk.verify(msg, bad_sig, context: 'vpqc-ctx') or { false }) == false

		// Wrong signature length must return false
		assert (pk.verify(msg, sig[..sig.len - 1], context: 'vpqc-ctx') or { false }) == false

		sk.zeroize()
	}
}

fn test_context_and_length_validation() {
	mut sk := generate(.ml_dsa_44) or { panic(err) }
	pk := sk.public_key() or { panic(err) }
	too_long_ctx := 'a'.repeat(256)

	if _ := sk.sign('msg'.bytes(), context: too_long_ctx) {
		assert false, 'context > 255 must be rejected in sign'
	}
	if _ := pk.verify('msg'.bytes(), []u8{len: Kind.ml_dsa_44.signature_size()},
		context: too_long_ctx
	)
	{
		assert false, 'context > 255 must be rejected in verify'
	}
	if _ := from_seed([u8(1), 2, 3], .ml_dsa_44) {
		assert false, 'invalid seed length must be rejected'
	}
	if _ := public_key_from_bytes([u8(1), 2, 3], .ml_dsa_44) {
		assert false, 'invalid public key length must be rejected'
	}
	if _ := private_key_from_bytes([u8(1), 2, 3], .ml_dsa_44) {
		assert false, 'invalid private key length must be rejected'
	}
	sk.zeroize()
}

fn test_private_key_zeroize_wipes_internal_material_and_blocks_ops() {
	seed := hex.decode('7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26') or {
		panic(err)
	}
	mut sk := from_seed(seed, .ml_dsa_44) or { panic(err) }
	assert sk.seed[..] == seed
	assert !sk.is_zeroized()

	sk.zeroize()
	assert sk.is_zeroized()

	// Verify internal backing storage of secret fields is genuinely zeroed, not just a cloned copy.
	assert sk.seed[..] == []u8{len: 32}
	assert sk.k_bytes[..] == []u8{len: 32}
	for poly in sk.s1_hat {
		for c in poly {
			assert c == 0, 's1_hat coefficient was not zeroed'
		}
	}
	for poly in sk.s2_hat {
		for c in poly {
			assert c == 0, 's2_hat coefficient was not zeroed'
		}
	}
	for poly in sk.t0_hat {
		for c in poly {
			assert c == 0, 't0_hat coefficient was not zeroed'
		}
	}

	// Idempotent second zeroize call must succeed safely.
	sk.zeroize()

	// All key-using operations must fail after zeroization.
	msg := 'after zeroize'.bytes()
	if _ := sk.public_key() {
		assert false, 'public_key() must fail after zeroize'
	}
	if _ := sk.bytes() {
		assert false, 'bytes() must fail after zeroize'
	}
	if _ := sk.seed() {
		assert false, 'seed() must fail after zeroize'
	}
	if _ := sk.sign(msg) {
		assert false, 'sign() must fail after zeroize'
	}
	if _ := sk.sign_mu([]u8{len: 64}, []u8{len: 32}) {
		assert false, 'sign_mu() must fail after zeroize'
	}
}
