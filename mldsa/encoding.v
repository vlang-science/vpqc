module mldsa

// Zero-allocation, constant-time FIPS 204 rounding, decomposition, hint generation,
// and bit-packing / bit-unpacking routines.

// power2_round implements FIPS 204 Algorithm 35: returns (r1, r0) with r = r1*2^13 + r0.
@[inline; noalloc]
fn power2_round(a_in i32) (i32, i32) {
	a := freeze(a_in)
	a1 := (a + i32(4095)) >> d
	a0 := a - (a1 << d)
	return a1, a0
}

// decompose_32 implements FIPS 204 Algorithm 36 for gamma2 = (q-1)/32 = 261888.
@[inline; noalloc]
fn decompose_32(a_in i32) (i32, i32) {
	a := freeze(a_in)
	mut a1 := (a + i32(127)) >> 7
	a1 = ((a1 * i32(1025) + i32(2097152)) >> 22) & i32(15)
	a0_raw := a - a1 * i32(523776)
	a0 := a0_raw - ((((q - 1) / 2 - a0_raw) >> 31) & q)
	return a1, a0
}

// decompose_88 implements FIPS 204 Algorithm 36 for gamma2 = (q-1)/88 = 95232.
@[inline; noalloc]
fn decompose_88(a_in i32) (i32, i32) {
	a := freeze(a_in)
	mut a1 := (a + i32(127)) >> 7
	a1 = (a1 * i32(11275) + i32(8388608)) >> 24
	a1 = a1 ^ (((i32(43) - a1) >> 31) & a1)
	a0_raw := a - a1 * i32(190464)
	a0 := a0_raw - ((((q - 1) / 2 - a0_raw) >> 31) & q)
	return a1, a0
}

@[inline; noalloc]
fn high_bits_32(a_in i32) i32 {
	a := freeze(a_in)
	mut a1 := (a + i32(127)) >> 7
	a1 = (a1 * i32(1025) + i32(2097152)) >> 22
	return a1 & i32(15)
}

@[inline; noalloc]
fn high_bits_88(a_in i32) i32 {
	a := freeze(a_in)
	mut a1 := (a + i32(127)) >> 7
	a1 = (a1 * i32(11275) + i32(8388608)) >> 24
	return a1 ^ (((i32(43) - a1) >> 31) & a1)
}

@[inline; noalloc]
fn high_bits_32_pos(a i32) i32 {
	mut a1 := (a + i32(127)) >> 7
	a1 = (a1 * i32(1025) + i32(2097152)) >> 22
	return a1 & i32(15)
}

@[inline; noalloc]
fn high_bits_88_pos(a i32) i32 {
	mut a1 := (a + i32(127)) >> 7
	a1 = (a1 * i32(11275) + i32(8388608)) >> 24
	return a1 ^ (((i32(43) - a1) >> 31) & a1)
}

@[inline; noalloc]
fn decompose_32_pos(a i32) (i32, i32) {
	a1 := high_bits_32_pos(a)
	a0_raw := a - a1 * i32(523776)
	a0 := a0_raw - ((((q - 1) / 2 - a0_raw) >> 31) & q)
	return a1, a0
}

@[inline; noalloc]
fn decompose_88_pos(a i32) (i32, i32) {
	a1 := high_bits_88_pos(a)
	a0_raw := a - a1 * i32(190464)
	a0 := a0_raw - ((((q - 1) / 2 - a0_raw) >> 31) & q)
	return a1, a0
}

// poly_high_bits_encode_into computes HighBits(w) for w[i] in (-q, q) and packs into `out[off..]`.
@[direct_array_access; noalloc]
fn poly_high_bits_encode_into(w &[256]i32, gamma2_div int, mut out []u8, off int) {
	if gamma2_div == 32 {
		for i := 0; i < 256; i += 2 {
			h0 := u8(high_bits_32_pos(caddq(w[i])))
			h1 := u8(high_bits_32_pos(caddq(w[i + 1])))
			out[off + (i >> 1)] = h0 | (h1 << 4)
		}
		return
	}
	// gamma2_div == 88 (6 bits per coeff, 192 bytes)
	for i := 0; i < 256; i += 4 {
		h0 := u8(high_bits_88_pos(caddq(w[i])))
		h1 := u8(high_bits_88_pos(caddq(w[i + 1])))
		h2 := u8(high_bits_88_pos(caddq(w[i + 2])))
		h3 := u8(high_bits_88_pos(caddq(w[i + 3])))
		o := off + (3 * (i >> 2))
		out[o + 0] = h0 | (h1 << 6)
		out[o + 1] = (h1 >> 2) | (h2 << 4)
		out[o + 2] = (h2 >> 4) | (h3 << 2)
	}
}

// poly_low_bits_exceed_bound checks if any LowBits(r) (for r[i] in (-q, q)) has |r0| >= bound.
@[direct_array_access; noalloc]
fn poly_low_bits_exceed_bound(r &[256]i32, bound i32, gamma2_div int) bool {
	mut fail := i32(0)
	if gamma2_div == 32 {
		for i in 0 .. 256 {
			_, r0 := decompose_32_pos(caddq(r[i]))
			mask := r0 >> 31
			abs_r0 := (r0 ^ mask) - mask
			fail = fail | ((bound - 1 - abs_r0) >> 31)
		}
		return fail != 0
	}
	for i in 0 .. 256 {
		_, r0 := decompose_88_pos(caddq(r[i]))
		mask := r0 >> 31
		abs_r0 := (r0 ^ mask) - mask
		fail = fail | ((bound - 1 - abs_r0) >> 31)
	}
	return fail != 0
}

// poly_make_hint_pack_into implements FIPS 204 Algorithm 39 MakeHint(-ct0, w_cs2 + ct0)
// and appends nonzero hint positions directly into `hint_pos` up to `omega`.
// Returns the updated total hint count (or `omega + 1` on overflow).
@[direct_array_access; noalloc]
fn poly_make_hint_pack_into(ct0 &[256]i32, w_cs2 &[256]i32, gamma2_div int, omega int, cur_count int, mut hint_pos [96]u8) int {
	mut count := cur_count
	if gamma2_div == 32 {
		for i in 0 .. 256 {
			v1 := high_bits_32_pos(caddq(w_cs2[i]))
			r1 := high_bits_32_pos(caddq(w_cs2[i] + ct0[i]))
			if v1 != r1 {
				if count >= omega {
					return omega + 1
				}
				hint_pos[count] = u8(i)
				count = count + 1
			}
		}
		return count
	}
	for i in 0 .. 256 {
		v1 := high_bits_88_pos(caddq(w_cs2[i]))
		r1 := high_bits_88_pos(caddq(w_cs2[i] + ct0[i]))
		if v1 != r1 {
			if count >= omega {
				return omega + 1
			}
			hint_pos[count] = u8(i)
			count = count + 1
		}
	}
	return count
}

// poly_use_hint_encode_into implements FIPS 204 Algorithm 40 UseHint and packs w1 into `out[off..]`.
@[direct_array_access; noalloc]
fn poly_use_hint_encode_into(w &[256]i32, h &[256]u8, gamma2_div int, mut out []u8, off int) {
	if gamma2_div == 32 {
		for i := 0; i < 256; i += 2 {
			r1_0, r0_0 := decompose_32(w[i])
			mut u0 := r1_0
			if h[i] != 0 {
				if r0_0 > 0 {
					u0 = (u0 + 1) & 15
				} else {
					u0 = (u0 - 1) & 15
				}
			}
			r1_1, r0_1 := decompose_32(w[i + 1])
			mut u1 := r1_1
			if h[i + 1] != 0 {
				if r0_1 > 0 {
					u1 = (u1 + 1) & 15
				} else {
					u1 = (u1 - 1) & 15
				}
			}
			out[off + (i >> 1)] = u8(u0) | (u8(u1) << 4)
		}
		return
	}
	// gamma2_div == 88 (mod 44)
	mut w1 := [256]u8{}
	for i in 0 .. 256 {
		r1, r0 := decompose_88(w[i])
		mut u := r1
		if h[i] != 0 {
			if r0 > 0 {
				u = if u == 43 { 0 } else { u + 1 }
			} else {
				u = if u == 0 { 43 } else { u - 1 }
			}
		}
		w1[i] = u8(u)
	}
	for i := 0; i < 256; i += 4 {
		o := off + (3 * (i >> 2))
		out[o + 0] = w1[i] | (w1[i + 1] << 6)
		out[o + 1] = (w1[i + 1] >> 2) | (w1[i + 2] << 4)
		out[o + 2] = (w1[i + 2] >> 4) | (w1[i + 3] << 2)
	}
}

@[direct_array_access; noalloc]
fn bit_unpack_18_into(v []u8, mut r [256]i32) {
	mut pos := 0
	for i := 0; i < 256; i += 4 {
		w0 := (u32(v[pos]) | (u32(v[pos + 1]) << 8) | (u32(v[pos + 2]) << 16)) & 0x3ffff
		w1 := ((u32(v[pos + 2]) >> 2) | (u32(v[pos + 3]) << 6) | (u32(v[pos + 4]) << 14)) & 0x3ffff
		w2 := ((u32(v[pos + 4]) >> 4) | (u32(v[pos + 5]) << 4) | (u32(v[pos + 6]) << 12)) & 0x3ffff
		w3 := ((u32(v[pos + 6]) >> 6) | (u32(v[pos + 7]) << 2) | (u32(v[pos + 8]) << 10)) & 0x3ffff
		r[i + 0] = i32(131072) - i32(w0)
		r[i + 1] = i32(131072) - i32(w1)
		r[i + 2] = i32(131072) - i32(w2)
		r[i + 3] = i32(131072) - i32(w3)
		pos += 9
	}
}

@[direct_array_access; noalloc]
fn bit_unpack_20_into(v []u8, mut r [256]i32) {
	mut pos := 0
	for i := 0; i < 256; i += 2 {
		w0 := (u32(v[pos]) | (u32(v[pos + 1]) << 8) | (u32(v[pos + 2]) << 16)) & 0xfffff
		w1 := ((u32(v[pos + 2]) >> 4) | (u32(v[pos + 3]) << 4) | (u32(v[pos + 4]) << 12)) & 0xfffff
		r[i + 0] = i32(524288) - i32(w0)
		r[i + 1] = i32(524288) - i32(w1)
		pos += 5
	}
}

@[direct_array_access; noalloc]
fn bit_pack_18_into(r &[256]i32, mut v []u8, off int) {
	mut pos := off
	for i := 0; i < 256; i += 4 {
		w0 := u32(i32(131072) - r[i + 0])
		w1 := u32(i32(131072) - r[i + 1])
		w2 := u32(i32(131072) - r[i + 2])
		w3 := u32(i32(131072) - r[i + 3])
		v[pos + 0] = u8(w0)
		v[pos + 1] = u8(w0 >> 8)
		v[pos + 2] = u8((w0 >> 16) | (w1 << 2))
		v[pos + 3] = u8(w1 >> 6)
		v[pos + 4] = u8((w1 >> 14) | (w2 << 4))
		v[pos + 5] = u8(w2 >> 4)
		v[pos + 6] = u8((w2 >> 12) | (w3 << 6))
		v[pos + 7] = u8(w3 >> 2)
		v[pos + 8] = u8(w3 >> 10)
		pos += 9
	}
}

@[direct_array_access; noalloc]
fn bit_pack_20_into(r &[256]i32, mut v []u8, off int) {
	mut pos := off
	for i := 0; i < 256; i += 2 {
		w0 := u32(i32(524288) - r[i + 0])
		w1 := u32(i32(524288) - r[i + 1])
		v[pos + 0] = u8(w0)
		v[pos + 1] = u8(w0 >> 8)
		v[pos + 2] = u8((w0 >> 16) | (w1 << 4))
		v[pos + 3] = u8(w1 >> 4)
		v[pos + 4] = u8(w1 >> 12)
		pos += 5
	}
}

@[direct_array_access; noalloc]
fn poly_pack_t1_into(t1 &[256]i32, mut out []u8, off int) {
	mut pos := off
	for i := 0; i < 256; i += 4 {
		c0 := u32(t1[i + 0])
		c1 := u32(t1[i + 1])
		c2 := u32(t1[i + 2])
		c3 := u32(t1[i + 3])
		out[pos + 0] = u8(c0)
		out[pos + 1] = u8((c0 >> 8) | (c1 << 2))
		out[pos + 2] = u8((c1 >> 6) | (c2 << 4))
		out[pos + 3] = u8((c2 >> 4) | (c3 << 6))
		out[pos + 4] = u8(c3 >> 2)
		pos += 5
	}
}

@[direct_array_access; noalloc]
fn poly_unpack_t1_shifted_into(data []u8, off int, mut out [256]i32) {
	mut pos := off
	for i := 0; i < 256; i += 4 {
		b0 := u32(data[pos + 0])
		b1 := u32(data[pos + 1])
		b2 := u32(data[pos + 2])
		b3 := u32(data[pos + 3])
		b4 := u32(data[pos + 4])
		out[i + 0] = i32((b0 | ((b1 & 0x03) << 8)) << d)
		out[i + 1] = i32(((b1 >> 2) | ((b2 & 0x0f) << 6)) << d)
		out[i + 2] = i32(((b2 >> 4) | ((b3 & 0x3f) << 4)) << d)
		out[i + 3] = i32(((b3 >> 6) | (b4 << 2)) << d)
		pos += 5
	}
}

@[direct_array_access; noalloc]
fn poly_pack_eta_into(r &[256]i32, eta int, mut out []u8, off int) {
	if eta == 2 {
		mut pos := off
		for i := 0; i < 256; i += 8 {
			t0 := u32(2 - center_q(r[i + 0]))
			t1 := u32(2 - center_q(r[i + 1]))
			t2 := u32(2 - center_q(r[i + 2]))
			t3 := u32(2 - center_q(r[i + 3]))
			t4 := u32(2 - center_q(r[i + 4]))
			t5 := u32(2 - center_q(r[i + 5]))
			t6 := u32(2 - center_q(r[i + 6]))
			t7 := u32(2 - center_q(r[i + 7]))
			out[pos + 0] = u8(t0 | (t1 << 3) | (t2 << 6))
			out[pos + 1] = u8((t2 >> 2) | (t3 << 1) | (t4 << 4) | (t5 << 7))
			out[pos + 2] = u8((t5 >> 1) | (t6 << 2) | (t7 << 5))
			pos += 3
		}
		return
	}
	// eta == 4
	for i := 0; i < 256; i += 2 {
		t0 := u32(4 - center_q(r[i + 0]))
		t1 := u32(4 - center_q(r[i + 1]))
		out[off + (i >> 1)] = u8(t0 | (t1 << 4))
	}
}

@[direct_array_access]
fn poly_unpack_eta_into(data []u8, off int, eta int, mut out [256]i32) ! {
	if eta == 2 {
		mut pos := off
		for i := 0; i < 256; i += 8 {
			b0 := u32(data[pos + 0])
			b1 := u32(data[pos + 1])
			b2 := u32(data[pos + 2])
			t0 := b0 & 7
			t1 := (b0 >> 3) & 7
			t2 := ((b0 >> 6) | (b1 << 2)) & 7
			t3 := (b1 >> 1) & 7
			t4 := (b1 >> 4) & 7
			t5 := ((b1 >> 7) | (b2 << 1)) & 7
			t6 := (b2 >> 2) & 7
			t7 := (b2 >> 5) & 7
			if t0 > 4 || t1 > 4 || t2 > 4 || t3 > 4 || t4 > 4 || t5 > 4 || t6 > 4 || t7 > 4 {
				return error('mldsa: secret coefficient out of range')
			}
			out[i + 0] = 2 - i32(t0)
			out[i + 1] = 2 - i32(t1)
			out[i + 2] = 2 - i32(t2)
			out[i + 3] = 2 - i32(t3)
			out[i + 4] = 2 - i32(t4)
			out[i + 5] = 2 - i32(t5)
			out[i + 6] = 2 - i32(t6)
			out[i + 7] = 2 - i32(t7)
			pos += 3
		}
		return
	}
	// eta == 4
	for i := 0; i < 256; i += 2 {
		b := data[off + (i >> 1)]
		t0 := u32(b & 0x0f)
		t1 := u32(b >> 4)
		if t0 > 8 || t1 > 8 {
			return error('mldsa: secret coefficient out of range')
		}
		out[i + 0] = 4 - i32(t0)
		out[i + 1] = 4 - i32(t1)
	}
}

@[direct_array_access; noalloc]
fn poly_pack_t0_into(r &[256]i32, mut out []u8, off int) {
	mut pos := off
	for i := 0; i < 256; i += 8 {
		t0 := u32(4096 - center_q(r[i + 0]))
		t1 := u32(4096 - center_q(r[i + 1]))
		t2 := u32(4096 - center_q(r[i + 2]))
		t3 := u32(4096 - center_q(r[i + 3]))
		t4 := u32(4096 - center_q(r[i + 4]))
		t5 := u32(4096 - center_q(r[i + 5]))
		t6 := u32(4096 - center_q(r[i + 6]))
		t7 := u32(4096 - center_q(r[i + 7]))
		out[pos + 0] = u8(t0)
		out[pos + 1] = u8((t0 >> 8) | (t1 << 5))
		out[pos + 2] = u8(t1 >> 3)
		out[pos + 3] = u8((t1 >> 11) | (t2 << 2))
		out[pos + 4] = u8((t2 >> 6) | (t3 << 7))
		out[pos + 5] = u8(t3 >> 1)
		out[pos + 6] = u8((t3 >> 9) | (t4 << 4))
		out[pos + 7] = u8(t4 >> 4)
		out[pos + 8] = u8((t4 >> 12) | (t5 << 1))
		out[pos + 9] = u8((t5 >> 7) | (t6 << 6))
		out[pos + 10] = u8(t6 >> 2)
		out[pos + 11] = u8((t6 >> 10) | (t7 << 3))
		out[pos + 12] = u8(t7 >> 5)
		pos += 13
	}
}

@[direct_array_access; noalloc]
fn poly_unpack_t0_into(data []u8, off int, mut out [256]i32) {
	mut pos := off
	for i := 0; i < 256; i += 8 {
		b0 := u32(data[pos + 0])
		b1 := u32(data[pos + 1])
		b2 := u32(data[pos + 2])
		b3 := u32(data[pos + 3])
		b4 := u32(data[pos + 4])
		b5 := u32(data[pos + 5])
		b6 := u32(data[pos + 6])
		b7 := u32(data[pos + 7])
		b8 := u32(data[pos + 8])
		b9 := u32(data[pos + 9])
		b10 := u32(data[pos + 10])
		b11 := u32(data[pos + 11])
		b12 := u32(data[pos + 12])
		out[i + 0] = 4096 - i32((b0 | (b1 << 8)) & 0x1fff)
		out[i + 1] = 4096 - i32(((b1 >> 5) | (b2 << 3) | (b3 << 11)) & 0x1fff)
		out[i + 2] = 4096 - i32(((b3 >> 2) | (b4 << 6)) & 0x1fff)
		out[i + 3] = 4096 - i32(((b4 >> 7) | (b5 << 1) | (b6 << 9)) & 0x1fff)
		out[i + 4] = 4096 - i32(((b6 >> 4) | (b7 << 4) | (b8 << 12)) & 0x1fff)
		out[i + 5] = 4096 - i32(((b8 >> 1) | (b9 << 7)) & 0x1fff)
		out[i + 6] = 4096 - i32(((b9 >> 6) | (b10 << 2) | (b11 << 10)) & 0x1fff)
		out[i + 7] = 4096 - i32(((b11 >> 3) | (b12 << 5)) & 0x1fff)
		pos += 13
	}
}

@[direct_array_access]
fn hint_decode_into(y []u8, p Params, mut h [8][256]u8) ! {
	if y.len != p.omega + p.k {
		return error('mldsa: invalid hint length')
	}
	mut idx := u8(0)
	for i in 0 .. p.k {
		limit := y[p.omega + i]
		if limit < idx || limit > u8(p.omega) {
			return error('mldsa: invalid hint limits')
		}
		first := idx
		for idx < limit {
			if idx > first && y[idx - 1] >= y[idx] {
				return error('mldsa: invalid hint index order')
			}
			h[i][y[idx]] = 1
			idx++
		}
	}
	for i := int(idx); i < p.omega; i++ {
		if y[i] != 0 {
			return error('mldsa: invalid hint padding')
		}
	}
}
