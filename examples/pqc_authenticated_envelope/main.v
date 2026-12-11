module main

import vpqc.envelope
import vpqc.hybrid
import vpqc.mldsa
import vpqc.subtle

fn main() {
	// EXPERIMENTAL / CUSTOM WIRE FORMAT: VPQC v1 envelopes and hybrid KEM require explicit opt-in.
	hek, hdk := hybrid.keygen(allow_experimental_unaudited: true) or { panic(err) }
	r_pub := envelope.RecipientPublicKey.for_hybrid(hek, allow_experimental_unaudited: true) or {
		panic(err)
	}
	mut r_sec := envelope.RecipientSecretKey.for_hybrid(hdk, allow_experimental_unaudited: true) or {
		panic(err)
	}
	defer {
		r_sec.zeroize()
	}

	mut sender_sk := mldsa.generate(.ml_dsa_65) or { panic(err) }
	defer {
		sender_sk.zeroize()
	}
	sender_pk := sender_sk.public_key() or { panic(err) }

	aad := 'channel=vpqc-demo;version=1'.bytes()
	secret_msg := 'Confidential post-quantum telemetry packet'.bytes()

	env := envelope.seal(&r_pub, secret_msg,
		aad:                          aad
		signer:                       &sender_sk
		allow_experimental_unaudited: true
	) or { panic(err) }
	wire := env.to_bytes()
	parsed := envelope.envelope_from_bytes(wire, allow_experimental_unaudited: true) or {
		panic(err)
	}

	mut opened := envelope.open(&r_sec, &parsed,
		aad:                          aad
		expected_signer:              &sender_pk
		require_signature:            true
		allow_experimental_unaudited: true
	) or { panic(err) }
	defer {
		subtle.zeroize(mut opened)
	}

	assert opened == secret_msg
	println('[EXPERIMENTAL/OPT-IN] PQC Authenticated Envelope OK: wire=${wire.len}B payload=${opened.len}B')
}
