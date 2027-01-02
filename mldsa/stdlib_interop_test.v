module mldsa

import x.crypto.mldsa as std_mldsa

// Cross-verifies byte-for-byte FIPS 204 interoperability between pure-V `vpqc.mldsa`
// and V's standard library `x.crypto.mldsa` across all three parameter sets.
fn test_stdlib_x_crypto_mldsa_cross_interoperability() ! {
	seed := []u8{len: 32, init: u8((index * 17 + 5) & 0xff)}
	msg := 'vlang-science vpqc <-> vlib x.crypto.mldsa interop'.bytes()
	ctx := 'fips-204-interop'

	pairs := [
		[Kind.ml_dsa_44, Kind.ml_dsa_44],
		[Kind.ml_dsa_65, Kind.ml_dsa_65],
		[Kind.ml_dsa_87, Kind.ml_dsa_87],
	]
	std_kinds := [
		std_mldsa.Kind.ml_dsa_44,
		std_mldsa.Kind.ml_dsa_65,
		std_mldsa.Kind.ml_dsa_87,
	]

	for i, pair in pairs {
		v_kind := pair[0]
		s_kind := std_kinds[i]

		mut v_sk := from_seed(seed, v_kind)!
		defer {
			v_sk.zeroize()
		}
		v_pk := v_sk.public_key()!

		mut s_sk := std_mldsa.PrivateKey.from_seed(seed, s_kind)!
		defer {
			s_sk.zeroize()
		}
		s_pk := s_sk.public_key()

		// Identical seed must produce byte-for-byte identical public & private keys.
		assert v_pk.bytes() == s_pk.bytes()
		assert v_sk.bytes()! == s_sk.bytes()

		// Deterministic signatures must be identical and mutually verifiable.
		v_sig := v_sk.sign(msg, context: ctx, deterministic: true)!
		s_sig := s_sk.sign(msg, context: ctx, deterministic: true)!
		assert v_sig == s_sig
		assert s_pk.verify(msg, v_sig, context: ctx)!
		assert v_pk.verify(msg, s_sig, context: ctx)!

		// Wrong context must fail verification on both sides.
		assert !s_pk.verify(msg, v_sig, context: 'wrong-ctx')!
		assert !v_pk.verify(msg, s_sig, context: 'wrong-ctx')!
	}
}
