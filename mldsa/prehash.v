module mldsa

import crypto.sha256
import crypto.sha3
import crypto.sha512

fn prehash_oid(ph PreHash) [11]u8 {
	suffix := match ph {
		.sha2_256 { u8(0x01) }
		.sha2_384 { u8(0x02) }
		.sha2_512 { u8(0x03) }
		.sha2_224 { u8(0x04) }
		.sha2_512_224 { u8(0x05) }
		.sha2_512_256 { u8(0x06) }
		.sha3_224 { u8(0x07) }
		.sha3_256 { u8(0x08) }
		.sha3_384 { u8(0x09) }
		.sha3_512 { u8(0x0a) }
		.shake_128 { u8(0x0b) }
		.shake_256 { u8(0x0c) }
		.none { panic('mldsa: prehash_oid called with .none') }
	}
	return [u8(0x06), 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, suffix]!
}

fn prehash_message(msg []u8, ph PreHash) []u8 {
	return match ph {
		.sha2_224 { sha256.sum224(msg) }
		.sha2_256 { sha256.sum256(msg) }
		.sha2_384 { sha512.sum384(msg) }
		.sha2_512 { sha512.sum512(msg) }
		.sha2_512_224 { sha512.sum512_224(msg) }
		.sha2_512_256 { sha512.sum512_256(msg) }
		.sha3_224 { sha3.sum224(msg) }
		.sha3_256 { sha3.sum256(msg) }
		.sha3_384 { sha3.sum384(msg) }
		.sha3_512 { sha3.sum512(msg) }
		.shake_128 { sha3.shake128(msg, 32) }
		.shake_256 { sha3.shake256(msg, 64) }
		.none { panic('mldsa: prehash_message called with .none') }
	}
}

@[direct_array_access]
fn compute_mu_into(tr &[64]u8, msg []u8, context string, ph PreHash, mut mu [64]u8) {
	mut h := KeccakSponge{
		rate: 136
	}
	h.absorb(tr[..])
	if ph == .none {
		h.absorb_byte(0x00)
		h.absorb_byte(u8(context.len))
		if context != '' {
			h.absorb(context.bytes())
		}
		h.absorb(msg)
	} else {
		h.absorb_byte(0x01)
		h.absorb_byte(u8(context.len))
		if context != '' {
			h.absorb(context.bytes())
		}
		oid := prehash_oid(ph)
		h.absorb(oid[..])
		h.absorb(prehash_message(msg, ph))
	}
	h.finalize_shake()
	h.squeeze_into(mut mu[..], 64)
}
