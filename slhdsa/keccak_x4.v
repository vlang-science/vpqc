module slhdsa

import simd

// 4-way SIMD Keccak-f[1600] (`simd.U64x4`) for parallel FIPS 205 SLH-DSA-SHAKE
// WOTS+ chains and FORS leaves (single-permutation PRF and F for all n in {16, 24, 32}).

@[inline]
fn rotl64_x4(x simd.U64x4, k u32) simd.U64x4 {
	return x.shl(k).or(x.shr(64 - k))
}

@[direct_array_access; inline]
fn load_u64_le_32(b &[32]u8, off int) u64 {
	return u64(b[off]) | (u64(b[off + 1]) << 8) | (u64(b[off + 2]) << 16) | (u64(b[off + 3]) << 24) | (u64(b[off + 4]) << 32) | (u64(b[off + 5]) << 40) | (u64(b[off + 6]) << 48) | (u64(b[off + 7]) << 56)
}

@[direct_array_access; inline]
fn store_u64_le_32(mut out [32]u8, off int, lane u64) {
	out[off + 0] = u8(lane)
	out[off + 1] = u8(lane >> 8)
	out[off + 2] = u8(lane >> 16)
	out[off + 3] = u8(lane >> 24)
	out[off + 4] = u8(lane >> 32)
	out[off + 5] = u8(lane >> 40)
	out[off + 6] = u8(lane >> 48)
	out[off + 7] = u8(lane >> 56)
}

@[direct_array_access]
fn keccak_f1600_x4(mut st [25]simd.U64x4) {
	mut a00 := st[0]
	mut a10 := st[1]
	mut a20 := st[2]
	mut a30 := st[3]
	mut a40 := st[4]
	mut a01 := st[5]
	mut a11 := st[6]
	mut a21 := st[7]
	mut a31 := st[8]
	mut a41 := st[9]
	mut a02 := st[10]
	mut a12 := st[11]
	mut a22 := st[12]
	mut a32 := st[13]
	mut a42 := st[14]
	mut a03 := st[15]
	mut a13 := st[16]
	mut a23 := st[17]
	mut a33 := st[18]
	mut a43 := st[19]
	mut a04 := st[20]
	mut a14 := st[21]
	mut a24 := st[22]
	mut a34 := st[23]
	mut a44 := st[24]

	for round in 0 .. 24 {
		c0 := a00.xor(a01).xor(a02).xor(a03).xor(a04)
		c1 := a10.xor(a11).xor(a12).xor(a13).xor(a14)
		c2 := a20.xor(a21).xor(a22).xor(a23).xor(a24)
		c3 := a30.xor(a31).xor(a32).xor(a33).xor(a34)
		c4 := a40.xor(a41).xor(a42).xor(a43).xor(a44)

		d0 := c4.xor(rotl64_x4(c1, 1))
		d1 := c0.xor(rotl64_x4(c2, 1))
		d2 := c1.xor(rotl64_x4(c3, 1))
		d3 := c2.xor(rotl64_x4(c4, 1))
		d4 := c3.xor(rotl64_x4(c0, 1))

		a00 = a00.xor(d0)
		a01 = a01.xor(d0)
		a02 = a02.xor(d0)
		a03 = a03.xor(d0)
		a04 = a04.xor(d0)
		a10 = a10.xor(d1)
		a11 = a11.xor(d1)
		a12 = a12.xor(d1)
		a13 = a13.xor(d1)
		a14 = a14.xor(d1)
		a20 = a20.xor(d2)
		a21 = a21.xor(d2)
		a22 = a22.xor(d2)
		a23 = a23.xor(d2)
		a24 = a24.xor(d2)
		a30 = a30.xor(d3)
		a31 = a31.xor(d3)
		a32 = a32.xor(d3)
		a33 = a33.xor(d3)
		a34 = a34.xor(d3)
		a40 = a40.xor(d4)
		a41 = a41.xor(d4)
		a42 = a42.xor(d4)
		a43 = a43.xor(d4)
		a44 = a44.xor(d4)

		b00 := a00
		b01 := rotl64_x4(a30, 28)
		b02 := rotl64_x4(a10, 1)
		b03 := rotl64_x4(a40, 27)
		b04 := rotl64_x4(a20, 62)

		b10 := rotl64_x4(a11, 44)
		b11 := rotl64_x4(a41, 20)
		b12 := rotl64_x4(a21, 6)
		b13 := rotl64_x4(a01, 36)
		b14 := rotl64_x4(a31, 55)

		b20 := rotl64_x4(a22, 43)
		b21 := rotl64_x4(a02, 3)
		b22 := rotl64_x4(a32, 25)
		b23 := rotl64_x4(a12, 10)
		b24 := rotl64_x4(a42, 39)

		b30 := rotl64_x4(a33, 21)
		b31 := rotl64_x4(a13, 45)
		b32 := rotl64_x4(a43, 8)
		b33 := rotl64_x4(a23, 15)
		b34 := rotl64_x4(a03, 41)

		b40 := rotl64_x4(a44, 14)
		b41 := rotl64_x4(a24, 61)
		b42 := rotl64_x4(a04, 18)
		b43 := rotl64_x4(a34, 56)
		b44 := rotl64_x4(a14, 2)

		a00 = b00.xor(b10.not().and(b20))
		a10 = b10.xor(b20.not().and(b30))
		a20 = b20.xor(b30.not().and(b40))
		a30 = b30.xor(b40.not().and(b00))
		a40 = b40.xor(b00.not().and(b10))

		a01 = b01.xor(b11.not().and(b21))
		a11 = b11.xor(b21.not().and(b31))
		a21 = b21.xor(b31.not().and(b41))
		a31 = b31.xor(b41.not().and(b01))
		a41 = b41.xor(b01.not().and(b11))

		a02 = b02.xor(b12.not().and(b22))
		a12 = b12.xor(b22.not().and(b32))
		a22 = b22.xor(b32.not().and(b42))
		a32 = b32.xor(b42.not().and(b02))
		a42 = b42.xor(b02.not().and(b12))

		a03 = b03.xor(b13.not().and(b23))
		a13 = b13.xor(b23.not().and(b33))
		a23 = b23.xor(b33.not().and(b43))
		a33 = b33.xor(b43.not().and(b03))
		a43 = b43.xor(b03.not().and(b13))

		a04 = b04.xor(b14.not().and(b24))
		a14 = b14.xor(b24.not().and(b34))
		a24 = b24.xor(b34.not().and(b44))
		a34 = b34.xor(b44.not().and(b04))
		a44 = b44.xor(b04.not().and(b14))

		a00 = a00.xor(simd.splat_u64x4(keccak_rc[round]))
	}

	st[0] = a00
	st[1] = a10
	st[2] = a20
	st[3] = a30
	st[4] = a40
	st[5] = a01
	st[6] = a11
	st[7] = a21
	st[8] = a31
	st[9] = a41
	st[10] = a02
	st[11] = a12
	st[12] = a22
	st[13] = a32
	st[14] = a42
	st[15] = a03
	st[16] = a13
	st[17] = a23
	st[18] = a33
	st[19] = a43
	st[20] = a04
	st[21] = a14
	st[22] = a24
	st[23] = a34
	st[24] = a44
}

// shake256_x4_f_prf computes 4 independent SHAKE-256(PK.seed || ADRS_m || M_m, n) calls
// in a single 4-way SIMD Keccak-f[1600] permutation under -prod (since 32 + 2*n <= 96 < 136).
@[direct_array_access]
fn shake256_x4_f_prf(pk_lanes &[4]u64, n int, adrs &[4][32]u8, m1 &[4][32]u8, mut out [4][32]u8) {
	n_lanes := n >> 3
	$if !prod {
		for lane in 0 .. 4 {
			mut k := Shake256State{}
			for i in 0 .. n_lanes {
				k.a[i] = pk_lanes[i]
			}
			for i in 0 .. 4 {
				k.a[n_lanes + i] = load_u64_le_32(&adrs[lane], i << 3)
			}
			for i in 0 .. n_lanes {
				k.a[n_lanes + 4 + i] = load_u64_le_32(&m1[lane], i << 3)
			}
			k.a[2 * n_lanes + 4] = u64(0x1f)
			k.a[16] = u64(0x80) << 56
			k.keccak_f1600()
			for i in 0 .. n_lanes {
				store_u64_le_32(mut out[lane], i << 3, k.a[i])
			}
		}
		return
	}
	mut st := [25]simd.U64x4{}
	for i in 0 .. n_lanes {
		st[i] = simd.splat_u64x4(pk_lanes[i])
	}
	for i in 0 .. 4 {
		o := i << 3
		st[n_lanes + i] = simd.u64x4(
			load_u64_le_32(&adrs[0], o),
			load_u64_le_32(&adrs[1], o),
			load_u64_le_32(&adrs[2], o),
			load_u64_le_32(&adrs[3], o),
		)
	}
	for i in 0 .. n_lanes {
		o := i << 3
		st[n_lanes + 4 + i] = simd.u64x4(
			load_u64_le_32(&m1[0], o),
			load_u64_le_32(&m1[1], o),
			load_u64_le_32(&m1[2], o),
			load_u64_le_32(&m1[3], o),
		)
	}
	st[2 * n_lanes + 4] = simd.splat_u64x4(u64(0x1f))
	st[16] = simd.splat_u64x4(u64(0x80) << 56)

	keccak_f1600_x4(mut st)

	for i in 0 .. n_lanes {
		v := st[i].to_array()
		o := i << 3
		store_u64_le_32(mut out[0], o, v[0])
		store_u64_le_32(mut out[1], o, v[1])
		store_u64_le_32(mut out[2], o, v[2])
		store_u64_le_32(mut out[3], o, v[3])
	}
}
