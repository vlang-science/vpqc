module hybrid

import vpqc.subtle

// Constant-time, zero-allocation Pure-V RFC 7748 X25519 Montgomery ladder using
// Ref10 10-limb radix-2^25.5 field arithmetic over GF(2^255 - 19).
// Uses native 64-bit integer multiplies (no software bits.mul_64) and has zero
// secret-dependent branches or memory accesses.

type Fe = [10]i32

@[direct_array_access; inline; noalloc]
fn fe_load3(s []u8, off int) i64 {
	return i64(s[off]) | (i64(s[off + 1]) << 8) | (i64(s[off + 2]) << 16)
}

@[direct_array_access; inline; noalloc]
fn fe_load4(s []u8, off int) i64 {
	return i64(s[off]) | (i64(s[off + 1]) << 8) | (i64(s[off + 2]) << 16) | (i64(s[off + 3]) << 24)
}

@[direct_array_access]
fn fe_frombytes(s []u8, mut h Fe) {
	mut h0 := fe_load4(s, 0)
	mut h1 := fe_load3(s, 4) << 6
	mut h2 := fe_load3(s, 7) << 5
	mut h3 := fe_load3(s, 10) << 3
	mut h4 := fe_load3(s, 13) << 2
	mut h5 := fe_load4(s, 16)
	mut h6 := fe_load3(s, 20) << 7
	mut h7 := fe_load3(s, 23) << 5
	mut h8 := fe_load3(s, 26) << 4
	// RFC 7748: mask off most significant bit (bit 255)
	mut h9 := (fe_load3(s, 29) & i64(0x7fffff)) << 2

	c0 := (h0 + i64(33554432)) >> 26
	h1 = h1 + c0
	h0 = h0 - (c0 << 26)
	c4 := (h4 + i64(33554432)) >> 26
	h5 = h5 + c4
	h4 = h4 - (c4 << 26)

	c1 := (h1 + i64(16777216)) >> 25
	h2 = h2 + c1
	h1 = h1 - (c1 << 25)
	c5 := (h5 + i64(16777216)) >> 25
	h6 = h6 + c5
	h5 = h5 - (c5 << 25)

	c2 := (h2 + i64(33554432)) >> 26
	h3 = h3 + c2
	h2 = h2 - (c2 << 26)
	c6 := (h6 + i64(33554432)) >> 26
	h7 = h7 + c6
	h6 = h6 - (c6 << 26)

	c3 := (h3 + i64(16777216)) >> 25
	h4 = h4 + c3
	h3 = h3 - (c3 << 25)
	c7 := (h7 + i64(16777216)) >> 25
	h8 = h8 + c7
	h7 = h7 - (c7 << 25)

	c4b := (h4 + i64(33554432)) >> 26
	h5 = h5 + c4b
	h4 = h4 - (c4b << 26)
	c8 := (h8 + i64(33554432)) >> 26
	h9 = h9 + c8
	h8 = h8 - (c8 << 26)

	c9 := (h9 + i64(16777216)) >> 25
	h0 = h0 + c9 * 19
	h9 = h9 - (c9 << 25)

	c0b := (h0 + i64(33554432)) >> 26
	h1 = h1 + c0b
	h0 = h0 - (c0b << 26)

	h[0] = i32(h0)
	h[1] = i32(h1)
	h[2] = i32(h2)
	h[3] = i32(h3)
	h[4] = i32(h4)
	h[5] = i32(h5)
	h[6] = i32(h6)
	h[7] = i32(h7)
	h[8] = i32(h8)
	h[9] = i32(h9)
}

@[direct_array_access]
fn fe_tobytes(h &Fe, mut s [32]u8) {
	mut h0 := h[0]
	mut h1 := h[1]
	mut h2 := h[2]
	mut h3 := h[3]
	mut h4 := h[4]
	mut h5 := h[5]
	mut h6 := h[6]
	mut h7 := h[7]
	mut h8 := h[8]
	mut h9 := h[9]

	mut q_val := (i32(19) * h9 + i32(16777216)) >> 25
	q_val = (h0 + q_val) >> 26
	q_val = (h1 + q_val) >> 25
	q_val = (h2 + q_val) >> 26
	q_val = (h3 + q_val) >> 25
	q_val = (h4 + q_val) >> 26
	q_val = (h5 + q_val) >> 25
	q_val = (h6 + q_val) >> 26
	q_val = (h7 + q_val) >> 25
	q_val = (h8 + q_val) >> 26
	q_val = (h9 + q_val) >> 25

	h0 = h0 + i32(19) * q_val

	mut c0 := h0 >> 26
	h1 = h1 + c0
	h0 = h0 - i32(u32(c0) << 26)
	mut c1 := h1 >> 25
	h2 = h2 + c1
	h1 = h1 - i32(u32(c1) << 25)
	mut c2 := h2 >> 26
	h3 = h3 + c2
	h2 = h2 - i32(u32(c2) << 26)
	mut c3 := h3 >> 25
	h4 = h4 + c3
	h3 = h3 - i32(u32(c3) << 25)
	mut c4 := h4 >> 26
	h5 = h5 + c4
	h4 = h4 - i32(u32(c4) << 26)
	mut c5 := h5 >> 25
	h6 = h6 + c5
	h5 = h5 - i32(u32(c5) << 25)
	mut c6 := h6 >> 26
	h7 = h7 + c6
	h6 = h6 - i32(u32(c6) << 26)
	mut c7 := h7 >> 25
	h8 = h8 + c7
	h7 = h7 - i32(u32(c7) << 25)
	mut c8 := h8 >> 26
	h9 = h9 + c8
	h8 = h8 - i32(u32(c8) << 26)
	mut c9 := h9 >> 25
	h9 = h9 - i32(u32(c9) << 25)

	u0 := u32(h0)
	u1 := u32(h1)
	u2 := u32(h2)
	u3 := u32(h3)
	u4 := u32(h4)
	u5 := u32(h5)
	u6 := u32(h6)
	u7 := u32(h7)
	u8_ := u32(h8)
	u9 := u32(h9)

	s[0] = u8(u0)
	s[1] = u8(u0 >> 8)
	s[2] = u8(u0 >> 16)
	s[3] = u8((u0 >> 24) | (u1 << 2))
	s[4] = u8(u1 >> 6)
	s[5] = u8(u1 >> 14)
	s[6] = u8((u1 >> 22) | (u2 << 3))
	s[7] = u8(u2 >> 5)
	s[8] = u8(u2 >> 13)
	s[9] = u8((u2 >> 21) | (u3 << 5))
	s[10] = u8(u3 >> 3)
	s[11] = u8(u3 >> 11)
	s[12] = u8((u3 >> 19) | (u4 << 6))
	s[13] = u8(u4 >> 2)
	s[14] = u8(u4 >> 10)
	s[15] = u8(u4 >> 18)
	s[16] = u8(u5)
	s[17] = u8(u5 >> 8)
	s[18] = u8(u5 >> 16)
	s[19] = u8((u5 >> 24) | (u6 << 1))
	s[20] = u8(u6 >> 7)
	s[21] = u8(u6 >> 15)
	s[22] = u8((u6 >> 23) | (u7 << 3))
	s[23] = u8(u7 >> 5)
	s[24] = u8(u7 >> 13)
	s[25] = u8((u7 >> 21) | (u8_ << 4))
	s[26] = u8(u8_ >> 4)
	s[27] = u8(u8_ >> 12)
	s[28] = u8((u8_ >> 20) | (u9 << 6))
	s[29] = u8(u9 >> 2)
	s[30] = u8(u9 >> 10)
	s[31] = u8(u9 >> 18)
}

@[direct_array_access; inline; noalloc]
fn fe_add(f &Fe, g &Fe, mut h Fe) {
	for i in 0 .. 10 {
		h[i] = f[i] + g[i]
	}
}

@[direct_array_access; inline; noalloc]
fn fe_sub(f &Fe, g &Fe, mut h Fe) {
	for i in 0 .. 10 {
		h[i] = f[i] - g[i]
	}
}

@[direct_array_access; inline; noalloc]
fn fe_cswap(mut f Fe, mut g Fe, b u32) {
	mask := i32(u32(0) - b)
	for i in 0 .. 10 {
		x := (f[i] ^ g[i]) & mask
		f[i] = f[i] ^ x
		g[i] = g[i] ^ x
	}
}

@[direct_array_access]
fn fe_mul(f &Fe, g &Fe, mut h Fe) {
	f0 := i64(f[0])
	f1 := i64(f[1])
	f2 := i64(f[2])
	f3 := i64(f[3])
	f4 := i64(f[4])
	f5 := i64(f[5])
	f6 := i64(f[6])
	f7 := i64(f[7])
	f8 := i64(f[8])
	f9 := i64(f[9])

	g0 := i64(g[0])
	g1 := i64(g[1])
	g2 := i64(g[2])
	g3 := i64(g[3])
	g4 := i64(g[4])
	g5 := i64(g[5])
	g6 := i64(g[6])
	g7 := i64(g[7])
	g8 := i64(g[8])
	g9 := i64(g[9])

	g1_19 := i64(19) * g1
	g2_19 := i64(19) * g2
	g3_19 := i64(19) * g3
	g4_19 := i64(19) * g4
	g5_19 := i64(19) * g5
	g6_19 := i64(19) * g6
	g7_19 := i64(19) * g7
	g8_19 := i64(19) * g8
	g9_19 := i64(19) * g9

	f1_2 := f1 + f1
	f3_2 := f3 + f3
	f5_2 := f5 + f5
	f7_2 := f7 + f7
	f9_2 := f9 + f9

	mut h0 := f0 * g0 + f1_2 * g9_19 + f2 * g8_19 + f3_2 * g7_19 + f4 * g6_19 + f5_2 * g5_19 +
		f6 * g4_19 + f7_2 * g3_19 + f8 * g2_19 + f9_2 * g1_19
	mut h1 := f0 * g1 + f1 * g0 + f2 * g9_19 + f3 * g8_19 + f4 * g7_19 + f5 * g6_19 +
		f6 * g5_19 + f7 * g4_19 + f8 * g3_19 + f9 * g2_19
	mut h2 := f0 * g2 + f1_2 * g1 + f2 * g0 + f3_2 * g9_19 + f4 * g8_19 + f5_2 * g7_19 +
		f6 * g6_19 + f7_2 * g5_19 + f8 * g4_19 + f9_2 * g3_19
	mut h3 := f0 * g3 + f1 * g2 + f2 * g1 + f3 * g0 + f4 * g9_19 + f5 * g8_19 + f6 * g7_19 +
		f7 * g6_19 + f8 * g5_19 + f9 * g4_19
	mut h4 := f0 * g4 + f1_2 * g3 + f2 * g2 + f3_2 * g1 + f4 * g0 + f5_2 * g9_19 + f6 * g8_19 +
		f7_2 * g7_19 + f8 * g6_19 + f9_2 * g5_19
	mut h5 := f0 * g5 + f1 * g4 + f2 * g3 + f3 * g2 + f4 * g1 + f5 * g0 + f6 * g9_19 +
		f7 * g8_19 + f8 * g7_19 + f9 * g6_19
	mut h6 := f0 * g6 + f1_2 * g5 + f2 * g4 + f3_2 * g3 + f4 * g2 + f5_2 * g1 + f6 * g0 +
		f7_2 * g9_19 + f8 * g8_19 + f9_2 * g7_19
	mut h7 := f0 * g7 + f1 * g6 + f2 * g5 + f3 * g4 + f4 * g3 + f5 * g2 + f6 * g1 + f7 * g0 +
		f8 * g9_19 + f9 * g8_19
	mut h8 := f0 * g8 + f1_2 * g7 + f2 * g6 + f3_2 * g5 + f4 * g4 + f5_2 * g3 + f6 * g2 +
		f7_2 * g1 + f8 * g0 + f9_2 * g9_19
	mut h9 := f0 * g9 + f1 * g8 + f2 * g7 + f3 * g6 + f4 * g5 + f5 * g4 + f6 * g3 + f7 * g2 +
		f8 * g1 + f9 * g0

	c0 := (h0 + i64(33554432)) >> 26
	h1 = h1 + c0
	h0 = h0 - (c0 << 26)
	c4 := (h4 + i64(33554432)) >> 26
	h5 = h5 + c4
	h4 = h4 - (c4 << 26)

	c1 := (h1 + i64(16777216)) >> 25
	h2 = h2 + c1
	h1 = h1 - (c1 << 25)
	c5 := (h5 + i64(16777216)) >> 25
	h6 = h6 + c5
	h5 = h5 - (c5 << 25)

	c2 := (h2 + i64(33554432)) >> 26
	h3 = h3 + c2
	h2 = h2 - (c2 << 26)
	c6 := (h6 + i64(33554432)) >> 26
	h7 = h7 + c6
	h6 = h6 - (c6 << 26)

	c3 := (h3 + i64(16777216)) >> 25
	h4 = h4 + c3
	h3 = h3 - (c3 << 25)
	c7 := (h7 + i64(16777216)) >> 25
	h8 = h8 + c7
	h7 = h7 - (c7 << 25)

	c4b := (h4 + i64(33554432)) >> 26
	h5 = h5 + c4b
	h4 = h4 - (c4b << 26)
	c8 := (h8 + i64(33554432)) >> 26
	h9 = h9 + c8
	h8 = h8 - (c8 << 26)

	c9 := (h9 + i64(16777216)) >> 25
	h0 = h0 + c9 * 19
	h9 = h9 - (c9 << 25)

	c0b := (h0 + i64(33554432)) >> 26
	h1 = h1 + c0b
	h0 = h0 - (c0b << 26)

	h[0] = i32(h0)
	h[1] = i32(h1)
	h[2] = i32(h2)
	h[3] = i32(h3)
	h[4] = i32(h4)
	h[5] = i32(h5)
	h[6] = i32(h6)
	h[7] = i32(h7)
	h[8] = i32(h8)
	h[9] = i32(h9)
}

@[direct_array_access]
fn fe_sq(f &Fe, mut h Fe) {
	f0 := i64(f[0])
	f1 := i64(f[1])
	f2 := i64(f[2])
	f3 := i64(f[3])
	f4 := i64(f[4])
	f5 := i64(f[5])
	f6 := i64(f[6])
	f7 := i64(f[7])
	f8 := i64(f[8])
	f9 := i64(f[9])

	f0_2 := f0 + f0
	f1_2 := f1 + f1
	f2_2 := f2 + f2
	f3_2 := f3 + f3
	f4_2 := f4 + f4
	f5_2 := f5 + f5
	f6_2 := f6 + f6
	f7_2 := f7 + f7
	f5_38 := i64(38) * f5
	f6_19 := i64(19) * f6
	f7_38 := i64(38) * f7
	f8_19 := i64(19) * f8
	f9_38 := i64(38) * f9

	mut h0 := f0 * f0 + f1_2 * f9_38 + f2_2 * f8_19 + f3_2 * f7_38 + f4_2 * f6_19 + f5 * f5_38
	mut h1 := f0_2 * f1 + f2 * f9_38 + f3_2 * f8_19 + f4 * f7_38 + f5_2 * f6_19
	mut h2 := f0_2 * f2 + f1_2 * f1 + f3_2 * f9_38 + f4_2 * f8_19 + f5_2 * f7_38 + f6 * f6_19
	mut h3 := f0_2 * f3 + f1_2 * f2 + f4 * f9_38 + f5_2 * f8_19 + f6 * f7_38
	mut h4 := f0_2 * f4 + f1_2 * f3_2 + f2 * f2 + f5_2 * f9_38 + f6_2 * f8_19 + f7 * f7_38
	mut h5 := f0_2 * f5 + f1_2 * f4 + f2_2 * f3 + f6 * f9_38 + f7_2 * f8_19
	mut h6 := f0_2 * f6 + f1_2 * f5_2 + f2_2 * f4 + f3_2 * f3 + f7_2 * f9_38 + f8 * f8_19
	mut h7 := f0_2 * f7 + f1_2 * f6 + f2_2 * f5 + f3_2 * f4 + f8 * f9_38
	mut h8 := f0_2 * f8 + f1_2 * f7_2 + f2_2 * f6 + f3_2 * f5_2 + f4 * f4 + f9 * f9_38
	mut h9 := f0_2 * f9 + f1_2 * f8 + f2_2 * f7 + f3_2 * f6 + f4_2 * f5

	c0 := (h0 + i64(33554432)) >> 26
	h1 = h1 + c0
	h0 = h0 - (c0 << 26)
	c4 := (h4 + i64(33554432)) >> 26
	h5 = h5 + c4
	h4 = h4 - (c4 << 26)

	c1 := (h1 + i64(16777216)) >> 25
	h2 = h2 + c1
	h1 = h1 - (c1 << 25)
	c5 := (h5 + i64(16777216)) >> 25
	h6 = h6 + c5
	h5 = h5 - (c5 << 25)

	c2 := (h2 + i64(33554432)) >> 26
	h3 = h3 + c2
	h2 = h2 - (c2 << 26)
	c6 := (h6 + i64(33554432)) >> 26
	h7 = h7 + c6
	h6 = h6 - (c6 << 26)

	c3 := (h3 + i64(16777216)) >> 25
	h4 = h4 + c3
	h3 = h3 - (c3 << 25)
	c7 := (h7 + i64(16777216)) >> 25
	h8 = h8 + c7
	h7 = h7 - (c7 << 25)

	c4b := (h4 + i64(33554432)) >> 26
	h5 = h5 + c4b
	h4 = h4 - (c4b << 26)
	c8 := (h8 + i64(33554432)) >> 26
	h9 = h9 + c8
	h8 = h8 - (c8 << 26)

	c9 := (h9 + i64(16777216)) >> 25
	h0 = h0 + c9 * 19
	h9 = h9 - (c9 << 25)

	c0b := (h0 + i64(33554432)) >> 26
	h1 = h1 + c0b
	h0 = h0 - (c0b << 26)

	h[0] = i32(h0)
	h[1] = i32(h1)
	h[2] = i32(h2)
	h[3] = i32(h3)
	h[4] = i32(h4)
	h[5] = i32(h5)
	h[6] = i32(h6)
	h[7] = i32(h7)
	h[8] = i32(h8)
	h[9] = i32(h9)
}

@[direct_array_access]
fn fe_mul121666(f &Fe, mut h Fe) {
	mut h0 := i64(f[0]) * i64(121666)
	mut h1 := i64(f[1]) * i64(121666)
	mut h2 := i64(f[2]) * i64(121666)
	mut h3 := i64(f[3]) * i64(121666)
	mut h4 := i64(f[4]) * i64(121666)
	mut h5 := i64(f[5]) * i64(121666)
	mut h6 := i64(f[6]) * i64(121666)
	mut h7 := i64(f[7]) * i64(121666)
	mut h8 := i64(f[8]) * i64(121666)
	mut h9 := i64(f[9]) * i64(121666)

	c0 := (h0 + i64(33554432)) >> 26
	h1 = h1 + c0
	h0 = h0 - (c0 << 26)
	c4 := (h4 + i64(33554432)) >> 26
	h5 = h5 + c4
	h4 = h4 - (c4 << 26)

	c1 := (h1 + i64(16777216)) >> 25
	h2 = h2 + c1
	h1 = h1 - (c1 << 25)
	c5 := (h5 + i64(16777216)) >> 25
	h6 = h6 + c5
	h5 = h5 - (c5 << 25)

	c2 := (h2 + i64(33554432)) >> 26
	h3 = h3 + c2
	h2 = h2 - (c2 << 26)
	c6 := (h6 + i64(33554432)) >> 26
	h7 = h7 + c6
	h6 = h6 - (c6 << 26)

	c3 := (h3 + i64(16777216)) >> 25
	h4 = h4 + c3
	h3 = h3 - (c3 << 25)
	c7 := (h7 + i64(16777216)) >> 25
	h8 = h8 + c7
	h7 = h7 - (c7 << 25)

	c4b := (h4 + i64(33554432)) >> 26
	h5 = h5 + c4b
	h4 = h4 - (c4b << 26)
	c8 := (h8 + i64(33554432)) >> 26
	h9 = h9 + c8
	h8 = h8 - (c8 << 26)

	c9 := (h9 + i64(16777216)) >> 25
	h0 = h0 + c9 * 19
	h9 = h9 - (c9 << 25)

	c0b := (h0 + i64(33554432)) >> 26
	h1 = h1 + c0b
	h0 = h0 - (c0b << 26)

	h[0] = i32(h0)
	h[1] = i32(h1)
	h[2] = i32(h2)
	h[3] = i32(h3)
	h[4] = i32(h4)
	h[5] = i32(h5)
	h[6] = i32(h6)
	h[7] = i32(h7)
	h[8] = i32(h8)
	h[9] = i32(h9)
}

@[direct_array_access; inline]
fn fe_mul9(f &Fe, mut h Fe) {
	mut h0 := i64(f[0]) * 9
	mut h1 := i64(f[1]) * 9
	mut h2 := i64(f[2]) * 9
	mut h3 := i64(f[3]) * 9
	mut h4 := i64(f[4]) * 9
	mut h5 := i64(f[5]) * 9
	mut h6 := i64(f[6]) * 9
	mut h7 := i64(f[7]) * 9
	mut h8 := i64(f[8]) * 9
	mut h9 := i64(f[9]) * 9

	c0 := (h0 + i64(33554432)) >> 26
	h1 = h1 + c0
	h0 = h0 - (c0 << 26)
	c4 := (h4 + i64(33554432)) >> 26
	h5 = h5 + c4
	h4 = h4 - (c4 << 26)
	c1 := (h1 + i64(16777216)) >> 25
	h2 = h2 + c1
	h1 = h1 - (c1 << 25)
	c5 := (h5 + i64(16777216)) >> 25
	h6 = h6 + c5
	h5 = h5 - (c5 << 25)
	c2 := (h2 + i64(33554432)) >> 26
	h3 = h3 + c2
	h2 = h2 - (c2 << 26)
	c6 := (h6 + i64(33554432)) >> 26
	h7 = h7 + c6
	h6 = h6 - (c6 << 26)
	c3 := (h3 + i64(16777216)) >> 25
	h4 = h4 + c3
	h3 = h3 - (c3 << 25)
	c7 := (h7 + i64(16777216)) >> 25
	h8 = h8 + c7
	h7 = h7 - (c7 << 25)
	c4b := (h4 + i64(33554432)) >> 26
	h5 = h5 + c4b
	h4 = h4 - (c4b << 26)
	c8 := (h8 + i64(33554432)) >> 26
	h9 = h9 + c8
	h8 = h8 - (c8 << 26)
	c9 := (h9 + i64(16777216)) >> 25
	h0 = h0 + c9 * 19
	h9 = h9 - (c9 << 25)
	c0b := (h0 + i64(33554432)) >> 26
	h1 = h1 + c0b
	h0 = h0 - (c0b << 26)

	h[0] = i32(h0)
	h[1] = i32(h1)
	h[2] = i32(h2)
	h[3] = i32(h3)
	h[4] = i32(h4)
	h[5] = i32(h5)
	h[6] = i32(h6)
	h[7] = i32(h7)
	h[8] = i32(h8)
	h[9] = i32(h9)
}

@[direct_array_access]
fn fe_invert(z &Fe, mut out Fe) {
	mut t0 := Fe{}
	mut t1 := Fe{}
	mut t2 := Fe{}
	mut t3 := Fe{}

	fe_sq(z, mut t0)
	fe_sq(&t0, mut t1)
	fe_sq(&t1, mut t1)
	fe_mul(z, &t1, mut t1)
	fe_mul(&t0, &t1, mut t0)
	fe_sq(&t0, mut t2)
	fe_mul(&t1, &t2, mut t1)
	fe_sq(&t1, mut t2)
	for _ in 0 .. 4 {
		fe_sq(&t2, mut t2)
	}
	fe_mul(&t2, &t1, mut t1)
	fe_sq(&t1, mut t2)
	for _ in 0 .. 9 {
		fe_sq(&t2, mut t2)
	}
	fe_mul(&t2, &t1, mut t2)
	fe_sq(&t2, mut t3)
	for _ in 0 .. 19 {
		fe_sq(&t3, mut t3)
	}
	fe_mul(&t3, &t2, mut t2)
	fe_sq(&t2, mut t2)
	for _ in 0 .. 9 {
		fe_sq(&t2, mut t2)
	}
	fe_mul(&t2, &t1, mut t1)
	fe_sq(&t1, mut t2)
	for _ in 0 .. 49 {
		fe_sq(&t2, mut t2)
	}
	fe_mul(&t2, &t1, mut t2)
	fe_sq(&t2, mut t3)
	for _ in 0 .. 99 {
		fe_sq(&t3, mut t3)
	}
	fe_mul(&t3, &t2, mut t2)
	fe_sq(&t2, mut t2)
	for _ in 0 .. 49 {
		fe_sq(&t2, mut t2)
	}
	fe_mul(&t2, &t1, mut t1)
	fe_sq(&t1, mut t1)
	for _ in 0 .. 4 {
		fe_sq(&t1, mut t1)
	}
	fe_mul(&t1, &t0, mut out)
}

// x25519_scalarmult computes RFC 7748 X25519(scalar, point) in constant time with
// zero heap allocations using the Montgomery ladder over Ref10 10-limb field elements.
@[direct_array_access]
fn x25519_scalarmult_into(scalar []u8, point []u8, is_base bool, mut out [32]u8) {
	mut e := [32]u8{}
	for i in 0 .. 32 {
		e[i] = scalar[i]
	}
	e[0] &= 248
	e[31] &= 127
	e[31] |= 64

	mut x1 := Fe{}
	if is_base {
		x1[0] = 9
	} else {
		fe_frombytes(point, mut x1)
	}

	mut x2 := Fe{}
	x2[0] = 1
	mut z2 := Fe{}
	mut x3 := x1
	mut z3 := Fe{}
	z3[0] = 1

	mut tmp0 := Fe{}
	mut tmp1 := Fe{}
	mut swap := u32(0)

	for pos := 254; pos >= 0; pos-- {
		b := u32((e[pos >> 3] >> u32(pos & 7)) & 1)
		swap ^= b
		fe_cswap(mut x2, mut x3, swap)
		fe_cswap(mut z2, mut z3, swap)
		swap = b

		fe_sub(&x3, &z3, mut tmp0)
		fe_sub(&x2, &z2, mut tmp1)
		fe_add(&x2, &z2, mut x2)
		fe_add(&x3, &z3, mut z2)
		fe_mul(&tmp0, &x2, mut z3)
		fe_mul(&z2, &tmp1, mut z2)
		fe_sq(&tmp1, mut tmp0)
		fe_sq(&x2, mut tmp1)
		fe_add(&z3, &z2, mut x3)
		fe_sub(&z3, &z2, mut z2)
		fe_mul(&tmp1, &tmp0, mut x2)
		fe_sub(&tmp1, &tmp0, mut tmp1)
		fe_sq(&z2, mut z2)
		fe_mul121666(&tmp1, mut z3)
		fe_sq(&x3, mut x3)
		fe_add(&tmp0, &z3, mut tmp0)
		if is_base {
			fe_mul9(&z2, mut z3)
		} else {
			fe_mul(&x1, &z2, mut z3)
		}
		fe_mul(&tmp1, &tmp0, mut z2)
	}

	fe_cswap(mut x2, mut x3, swap)
	fe_cswap(mut z2, mut z3, swap)

	fe_invert(&z2, mut z2)
	fe_mul(&x2, &z2, mut x2)
	fe_tobytes(&x2, mut out)

	subtle.zeroize_fixed32(mut e)
	unsafe {
		subtle.wipe_bytes(&x2[0], int(sizeof(Fe)))
		subtle.wipe_bytes(&z2[0], int(sizeof(Fe)))
		subtle.wipe_bytes(&x3[0], int(sizeof(Fe)))
		subtle.wipe_bytes(&z3[0], int(sizeof(Fe)))
		subtle.wipe_bytes(&tmp0[0], int(sizeof(Fe)))
		subtle.wipe_bytes(&tmp1[0], int(sizeof(Fe)))
	}
}

// x25519_scalar_mult computes RFC 7748 X25519(scalar, point) in constant time.
// Rejects all-zero inputs and low-order points that produce an all-zero shared secret.
pub fn x25519_scalar_mult(scalar []u8, point []u8) ![]u8 {
	if scalar.len != x25519_key_size {
		return error('hybrid: invalid X25519 scalar length ${scalar.len}, expected ${x25519_key_size}')
	}
	if point.len != x25519_key_size {
		return error('hybrid: invalid X25519 point length ${point.len}, expected ${x25519_key_size}')
	}
	if subtle.constant_time_is_zero(scalar) == 1 {
		return error('hybrid: X25519 scalar is all zeros')
	}
	if subtle.constant_time_is_zero(point) == 1 {
		return error('hybrid: X25519 point is all zeros')
	}
	is_base := subtle.constant_time_compare(point, x25519_base_point) == 1
	mut out := [32]u8{}
	x25519_scalarmult_into(scalar, point, is_base, mut out)
	if subtle.constant_time_is_zero(out[..]) == 1 {
		subtle.zeroize_fixed32(mut out)
		return error('hybrid: X25519 produced an all-zero shared secret')
	}
	res := out[..].clone()
	subtle.zeroize_fixed32(mut out)
	return res
}
