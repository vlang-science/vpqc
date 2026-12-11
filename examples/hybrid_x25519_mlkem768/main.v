module main

import vpqc.hybrid
import vpqc.subtle

fn main() {
	// EXPERIMENTAL / DRAFT: X25519MLKEM768 combiners require explicit opt-in.
	ek, mut dk := hybrid.keygen(allow_experimental_unaudited: true) or { panic(err) }
	defer {
		dk.zeroize()
	}
	ct, mut ss_sender := hybrid.encaps(&ek,
		mode:                         .xwing_sha3_256
		allow_experimental_unaudited: true
	) or { panic(err) }
	defer {
		subtle.zeroize(mut ss_sender)
	}
	mut ss_receiver := hybrid.decaps(&dk, ct,
		mode:                         .xwing_sha3_256
		allow_experimental_unaudited: true
	) or { panic(err) }
	defer {
		subtle.zeroize(mut ss_receiver)
	}

	assert ss_sender == ss_receiver
	println('[EXPERIMENTAL/OPT-IN] X25519MLKEM768 hybrid KEM (X-Wing combiner) OK: ek=${ek.bytes().len}B ct=${ct.len}B ss=${ss_sender.len}B')
}
