module hybrid

import quick
import vpqc.subtle

struct HybridPropInput {
	mode_idx int
	d        []u8
	z        []u8
	x_sk     []u8
	m        []u8
	eph_sk   []u8
}

struct HybridPropGenerator {}

fn (mut g HybridPropGenerator) generate(mut rng quick.Rng) HybridPropInput {
	mode_idx := rng.next_int_range(0, 3)
	mut d := []u8{len: 32}
	mut z := []u8{len: 32}
	mut x_sk := []u8{len: 32}
	mut m := []u8{len: 32}
	mut eph_sk := []u8{len: 32}
	for i in 0 .. 32 {
		d[i] = u8(rng.next_u64() & 0xff)
		z[i] = u8(rng.next_u64() & 0xff)
		x_sk[i] = u8(rng.next_u64() & 0xff)
		m[i] = u8(rng.next_u64() & 0xff)
		eph_sk[i] = u8(rng.next_u64() & 0xff)
	}
	// Guarantee non-zero scalars for Curve25519.
	x_sk[0] |= 1
	eph_sk[0] |= 1
	return HybridPropInput{
		mode_idx: mode_idx
		d:        d
		z:        z
		x_sk:     x_sk
		m:        m
		eph_sk:   eph_sk
	}
}

fn (mut g HybridPropGenerator) render(v HybridPropInput) string {
	return 'HybridPropInput{mode=${v.mode_idx}}'
}

fn test_quick_hybrid_x25519_mlkem768_roundtrip() {
	modes := [CombinerMode.xwing_sha3_256, .sha3_256, .hkdf_sha256]
	mut gen := HybridPropGenerator{}
	passed := quick.check[HybridPropInput](mut gen, fn [modes] (inp HybridPropInput) bool {
		mode := modes[inp.mode_idx]
		ek, mut dk := keygen_derand(inp.d, inp.z, inp.x_sk,
			allow_experimental_unaudited: true
		) or { return false }
		defer {
			dk.zeroize()
		}
		ct, mut ss_enc := encaps_derand(&ek, inp.m, inp.eph_sk,
			mode:                         mode
			allow_experimental_unaudited: true
		) or { return false }
		mut ss_dec := decaps(&dk, ct,
			mode:                         mode
			allow_experimental_unaudited: true
		) or { return false }
		defer {
			subtle.zeroize(mut ss_enc)
			subtle.zeroize(mut ss_dec)
		}
		return ss_enc.len == shared_secret_size && subtle.constant_time_compare(ss_enc, ss_dec) == 1
	}, max_count: 15, seed: 7682026) or { panic(err) }
	assert passed == 15
}
