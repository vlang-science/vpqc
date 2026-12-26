module mlkem

import quick
import vpqc.subtle

struct KemPropInput {
	kind_idx  int
	d         []u8
	z         []u8
	m         []u8
	flip_pos  int
	flip_mask u8
}

struct KemPropGenerator {}

fn (mut g KemPropGenerator) generate(mut rng quick.Rng) KemPropInput {
	kind_idx := rng.next_int_range(0, 3)
	mut d := []u8{len: seed_d_size}
	mut z := []u8{len: seed_z_size}
	mut m := []u8{len: encaps_random_size}
	for i in 0 .. 32 {
		d[i] = u8(rng.next_u64() & 0xff)
		z[i] = u8(rng.next_u64() & 0xff)
		m[i] = u8(rng.next_u64() & 0xff)
	}
	flip_pos := rng.next_int_range(0, 1500)
	flip_mask := u8(1 + rng.next_int_range(0, 255))
	return KemPropInput{
		kind_idx:  kind_idx
		d:         d
		z:         z
		m:         m
		flip_pos:  flip_pos
		flip_mask: flip_mask
	}
}

fn (mut g KemPropGenerator) render(v KemPropInput) string {
	return 'KemPropInput{kind=${v.kind_idx}, flip_pos=${v.flip_pos}}'
}

fn test_quick_mlkem_keygen_encap_decap_roundtrip() {
	kinds := [Kind.ml_kem_512, .ml_kem_768, .ml_kem_1024]
	mut gen := KemPropGenerator{}
	passed := quick.check[KemPropInput](mut gen, fn [kinds] (inp KemPropInput) bool {
		kind := kinds[inp.kind_idx]
		ek, mut dk := keygen_derand(kind, inp.d, inp.z) or { return false }
		defer {
			dk.zeroize()
		}

		// Reload keypair from bytes and confirm round-trip equality.
		ek2 := encapsulation_key_from_bytes(kind, ek.bytes()) or { return false }
		if !ek.equal(&ek2) {
			return false
		}
		mut dk_bytes := dk.bytes()
		mut dk2 := decapsulation_key_from_bytes(kind, dk_bytes) or { return false }
		subtle.zeroize(mut dk_bytes)
		defer {
			dk2.zeroize()
		}

		ct, mut ss_enc := encaps_derand(&ek2, inp.m) or { return false }
		mut ss_dec := decaps(&dk2, ct) or { return false }
		defer {
			subtle.zeroize(mut ss_enc)
			subtle.zeroize(mut ss_dec)
		}
		if subtle.constant_time_compare(ss_enc, ss_dec) != 1 {
			return false
		}

		// Tampered ciphertext must trigger implicit rejection (different 32-byte shared secret).
		mut bad_ct := ct.clone()
		bad_ct[inp.flip_pos % bad_ct.len] ^= inp.flip_mask
		mut ss_rej := decaps(&dk2, bad_ct) or { return false }
		defer {
			subtle.zeroize(mut ss_rej)
		}
		return ss_rej.len == shared_secret_size && subtle.constant_time_compare(ss_enc, ss_rej) == 0
	}, max_count: 24, seed: 2032026) or { panic(err) }
	assert passed == 24
}
