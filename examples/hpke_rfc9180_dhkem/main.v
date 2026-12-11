module main

import vpqc.hpke
import vpqc.subtle

fn main() {
	// Standardized RFC 9180 Base-mode HPKE using DHKEM(X25519, HKDF-SHA256) (no opt-in required).
	pk, mut sk := hpke.generate_keypair(.dhkem_x25519_hkdf_sha256) or { panic(err) }
	defer {
		sk.zeroize()
	}

	info := 'vpqc-rfc9180-example'.bytes()
	aad := 'header-v1'.bytes()
	msg := 'Standardized RFC 9180 DHKEM(X25519, HKDF-SHA256) Base-mode HPKE'.bytes()
	suite := hpke.CipherSuite{}

	enc, ct := hpke.seal(&pk, info, aad, msg, suite) or { panic(err) }
	mut pt := hpke.open(&sk, enc, info, aad, ct, suite) or { panic(err) }
	defer {
		subtle.zeroize(mut pt)
	}

	assert pt == msg
	println('RFC 9180 HPKE DHKEM(X25519, HKDF-SHA256) OK: enc=${enc.len}B ct=${ct.len}B')
}
