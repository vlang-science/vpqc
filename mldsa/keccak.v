module mldsa

import simd
import vpqc.subtle

// Stack-allocated scalar Keccak-f[1600] + 4-way SIMD Keccak-f[1600] (`simd.U64x4`)
// for FIPS 204 ExpandA (SHAKE128x4), ExpandS (SHAKE256x4), ExpandMask (SHAKE256x4),
// SampleInBall, and transcript hashing with zero heap allocations.

const keccak_rc = [
	u64(0x0000000000000001),
	0x0000000000008082,
	0x800000000000808a,
	0x8000000080008000,
	0x000000000000808b,
	0x0000000080000001,
	0x8000000080008081,
	0x8000000000008009,
	0x000000000000008a,
	0x0000000000000088,
	0x0000000080008009,
	0x000000008000000a,
	0x000000008000808b,
	0x800000000000008b,
	0x8000000000008089,
	0x8000000000008003,
	0x8000000000008002,
	0x8000000000000080,
	0x000000000000800a,
	0x800000008000000a,
	0x8000000080008081,
	0x8000000000008080,
	0x0000000080000001,
	0x8000000080008008,
]!

struct KeccakSponge {
mut:
	a    [25]u64
	buf  [168]u8
	pos  int
	rate int
}

@[inline]
fn rotl64(x u64, k u32) u64 {
	return (x << k) | (x >> (64 - k))
}

@[inline]
fn rotl64_x4(x simd.U64x4, k u32) simd.U64x4 {
	return x.shl(k).or(x.shr(64 - k))
}

@[direct_array_access; inline]
fn load_u64_le(b []u8, off int) u64 {
	return u64(b[off]) | (u64(b[off + 1]) << 8) | (u64(b[off + 2]) << 16) | (u64(b[off + 3]) << 24) | (u64(b[off + 4]) << 32) | (u64(b[off + 5]) << 40) | (u64(b[off + 6]) << 48) | (u64(b[off + 7]) << 56)
}

@[direct_array_access; inline]
fn load_u64_le_32(b &[32]u8, off int) u64 {
	return u64(b[off]) | (u64(b[off + 1]) << 8) | (u64(b[off + 2]) << 16) | (u64(b[off + 3]) << 24) | (u64(b[off + 4]) << 32) | (u64(b[off + 5]) << 40) | (u64(b[off + 6]) << 48) | (u64(b[off + 7]) << 56)
}

@[direct_array_access; inline]
fn load_u64_le_64(b &[64]u8, off int) u64 {
	return u64(b[off]) | (u64(b[off + 1]) << 8) | (u64(b[off + 2]) << 16) | (u64(b[off + 3]) << 24) | (u64(b[off + 4]) << 32) | (u64(b[off + 5]) << 40) | (u64(b[off + 6]) << 48) | (u64(b[off + 7]) << 56)
}

@[direct_array_access]
fn (mut k KeccakSponge) keccak_f1600() {
	mut a00 := k.a[0]
	mut a10 := k.a[1]
	mut a20 := k.a[2]
	mut a30 := k.a[3]
	mut a40 := k.a[4]
	mut a01 := k.a[5]
	mut a11 := k.a[6]
	mut a21 := k.a[7]
	mut a31 := k.a[8]
	mut a41 := k.a[9]
	mut a02 := k.a[10]
	mut a12 := k.a[11]
	mut a22 := k.a[12]
	mut a32 := k.a[13]
	mut a42 := k.a[14]
	mut a03 := k.a[15]
	mut a13 := k.a[16]
	mut a23 := k.a[17]
	mut a33 := k.a[18]
	mut a43 := k.a[19]
	mut a04 := k.a[20]
	mut a14 := k.a[21]
	mut a24 := k.a[22]
	mut a34 := k.a[23]
	mut a44 := k.a[24]

	for round in 0 .. 24 {
		c0 := a00 ^ a01 ^ a02 ^ a03 ^ a04
		c1 := a10 ^ a11 ^ a12 ^ a13 ^ a14
		c2 := a20 ^ a21 ^ a22 ^ a23 ^ a24
		c3 := a30 ^ a31 ^ a32 ^ a33 ^ a34
		c4 := a40 ^ a41 ^ a42 ^ a43 ^ a44

		d0 := c4 ^ rotl64(c1, 1)
		d1 := c0 ^ rotl64(c2, 1)
		d2 := c1 ^ rotl64(c3, 1)
		d3 := c2 ^ rotl64(c4, 1)
		d4 := c3 ^ rotl64(c0, 1)

		a00 ^= d0
		a01 ^= d0
		a02 ^= d0
		a03 ^= d0
		a04 ^= d0
		a10 ^= d1
		a11 ^= d1
		a12 ^= d1
		a13 ^= d1
		a14 ^= d1
		a20 ^= d2
		a21 ^= d2
		a22 ^= d2
		a23 ^= d2
		a24 ^= d2
		a30 ^= d3
		a31 ^= d3
		a32 ^= d3
		a33 ^= d3
		a34 ^= d3
		a40 ^= d4
		a41 ^= d4
		a42 ^= d4
		a43 ^= d4
		a44 ^= d4

		b00 := a00
		b01 := rotl64(a30, 28)
		b02 := rotl64(a10, 1)
		b03 := rotl64(a40, 27)
		b04 := rotl64(a20, 62)

		b10 := rotl64(a11, 44)
		b11 := rotl64(a41, 20)
		b12 := rotl64(a21, 6)
		b13 := rotl64(a01, 36)
		b14 := rotl64(a31, 55)

		b20 := rotl64(a22, 43)
		b21 := rotl64(a02, 3)
		b22 := rotl64(a32, 25)
		b23 := rotl64(a12, 10)
		b24 := rotl64(a42, 39)

		b30 := rotl64(a33, 21)
		b31 := rotl64(a13, 45)
		b32 := rotl64(a43, 8)
		b33 := rotl64(a23, 15)
		b34 := rotl64(a03, 41)

		b40 := rotl64(a44, 14)
		b41 := rotl64(a24, 61)
		b42 := rotl64(a04, 18)
		b43 := rotl64(a34, 56)
		b44 := rotl64(a14, 2)

		a00 = b00 ^ ((~b10) & b20)
		a10 = b10 ^ ((~b20) & b30)
		a20 = b20 ^ ((~b30) & b40)
		a30 = b30 ^ ((~b40) & b00)
		a40 = b40 ^ ((~b00) & b10)

		a01 = b01 ^ ((~b11) & b21)
		a11 = b11 ^ ((~b21) & b31)
		a21 = b21 ^ ((~b31) & b41)
		a31 = b31 ^ ((~b41) & b01)
		a41 = b41 ^ ((~b01) & b11)

		a02 = b02 ^ ((~b12) & b22)
		a12 = b12 ^ ((~b22) & b32)
		a22 = b22 ^ ((~b32) & b42)
		a32 = b32 ^ ((~b42) & b02)
		a42 = b42 ^ ((~b02) & b12)

		a03 = b03 ^ ((~b13) & b23)
		a13 = b13 ^ ((~b23) & b33)
		a23 = b23 ^ ((~b33) & b43)
		a33 = b33 ^ ((~b43) & b03)
		a43 = b43 ^ ((~b03) & b13)

		a04 = b04 ^ ((~b14) & b24)
		a14 = b14 ^ ((~b24) & b34)
		a24 = b24 ^ ((~b34) & b44)
		a34 = b34 ^ ((~b44) & b04)
		a44 = b44 ^ ((~b04) & b14)

		a00 ^= keccak_rc[round]
	}

	k.a[0] = a00
	k.a[1] = a10
	k.a[2] = a20
	k.a[3] = a30
	k.a[4] = a40
	k.a[5] = a01
	k.a[6] = a11
	k.a[7] = a21
	k.a[8] = a31
	k.a[9] = a41
	k.a[10] = a02
	k.a[11] = a12
	k.a[12] = a22
	k.a[13] = a32
	k.a[14] = a42
	k.a[15] = a03
	k.a[16] = a13
	k.a[17] = a23
	k.a[18] = a33
	k.a[19] = a43
	k.a[20] = a04
	k.a[21] = a14
	k.a[22] = a24
	k.a[23] = a34
	k.a[24] = a44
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

@[direct_array_access; inline]
fn (mut k KeccakSponge) xor_buf_and_permute() {
	lanes := k.rate >> 3
	for i in 0 .. lanes {
		o := i << 3
		k.a[i] ^= u64(k.buf[o]) | (u64(k.buf[o + 1]) << 8) | (u64(k.buf[o + 2]) << 16) | (u64(k.buf[o + 3]) << 24) | (u64(k.buf[o + 4]) << 32) | (u64(k.buf[o + 5]) << 40) | (u64(k.buf[o + 6]) << 48) | (u64(k.buf[o + 7]) << 56)
	}
	k.keccak_f1600()
}

@[direct_array_access]
fn (mut k KeccakSponge) absorb(data []u8) {
	mut off := 0
	if k.pos > 0 {
		rem := k.rate - k.pos
		take := if data.len < rem { data.len } else { rem }
		for i in 0 .. take {
			k.buf[k.pos + i] = data[i]
		}
		k.pos += take
		off = take
		if k.pos < k.rate {
			return
		}
		k.xor_buf_and_permute()
		k.pos = 0
	}
	lanes := k.rate >> 3
	for data.len - off >= k.rate {
		for i in 0 .. lanes {
			k.a[i] ^= load_u64_le(data, off + (i << 3))
		}
		k.keccak_f1600()
		off += k.rate
	}
	for i in off .. data.len {
		k.buf[i - off] = data[i]
	}
	k.pos = data.len - off
}

@[direct_array_access; inline]
fn (mut k KeccakSponge) absorb_byte(b u8) {
	k.buf[k.pos] = b
	k.pos++
	if k.pos == k.rate {
		k.xor_buf_and_permute()
		k.pos = 0
	}
}

@[direct_array_access]
fn (mut k KeccakSponge) finalize_shake() {
	for i in k.pos .. k.rate {
		k.buf[i] = 0
	}
	k.buf[k.pos] ^= 0x1f
	k.buf[k.rate - 1] ^= 0x80
	k.xor_buf_and_permute()
	k.pos = 0
}

@[direct_array_access]
fn (mut k KeccakSponge) squeeze_into(mut out []u8, out_len int) {
	mut off := 0
	for off < out_len {
		take := if out_len - off < k.rate { out_len - off } else { k.rate }
		full := take >> 3
		for i in 0 .. full {
			lane := k.a[i]
			o := off + (i << 3)
			out[o + 0] = u8(lane)
			out[o + 1] = u8(lane >> 8)
			out[o + 2] = u8(lane >> 16)
			out[o + 3] = u8(lane >> 24)
			out[o + 4] = u8(lane >> 32)
			out[o + 5] = u8(lane >> 40)
			out[o + 6] = u8(lane >> 48)
			out[o + 7] = u8(lane >> 56)
		}
		rem := take & 7
		if rem != 0 {
			lane := k.a[full]
			o := off + (full << 3)
			for j in 0 .. rem {
				out[o + j] = u8(lane >> u32(8 * j))
			}
		}
		off += take
		if off < out_len {
			k.keccak_f1600()
		}
	}
}

@[direct_array_access]
fn (mut k KeccakSponge) squeeze_block_136(mut out [136]u8) {
	for i in 0 .. 17 {
		lane := k.a[i]
		o := i << 3
		out[o + 0] = u8(lane)
		out[o + 1] = u8(lane >> 8)
		out[o + 2] = u8(lane >> 16)
		out[o + 3] = u8(lane >> 24)
		out[o + 4] = u8(lane >> 32)
		out[o + 5] = u8(lane >> 40)
		out[o + 6] = u8(lane >> 48)
		out[o + 7] = u8(lane >> 56)
	}
	k.keccak_f1600()
}

@[direct_array_access]
fn (mut k KeccakSponge) zeroize() {
	unsafe {
		subtle.wipe_bytes(&k.a[0], int(sizeof(k.a)))
		subtle.wipe_bytes(&k.buf[0], int(sizeof(k.buf)))
	}
	k.pos = 0
}

@[direct_array_access; inline; noalloc]
fn store_u64_le_168(mut buf [168]u8, off int, lane u64) {
	buf[off + 0] = u8(lane)
	buf[off + 1] = u8(lane >> 8)
	buf[off + 2] = u8(lane >> 16)
	buf[off + 3] = u8(lane >> 24)
	buf[off + 4] = u8(lane >> 32)
	buf[off + 5] = u8(lane >> 40)
	buf[off + 6] = u8(lane >> 48)
	buf[off + 7] = u8(lane >> 56)
}

@[direct_array_access; inline; noalloc]
fn store_u64_le_136(mut buf [136]u8, off int, lane u64) {
	buf[off + 0] = u8(lane)
	buf[off + 1] = u8(lane >> 8)
	buf[off + 2] = u8(lane >> 16)
	buf[off + 3] = u8(lane >> 24)
	buf[off + 4] = u8(lane >> 32)
	buf[off + 5] = u8(lane >> 40)
	buf[off + 6] = u8(lane >> 48)
	buf[off + 7] = u8(lane >> 56)
}

@[direct_array_access; inline; noalloc]
fn store_u64_le_640(mut buf [640]u8, off int, lane u64) {
	buf[off + 0] = u8(lane)
	buf[off + 1] = u8(lane >> 8)
	buf[off + 2] = u8(lane >> 16)
	buf[off + 3] = u8(lane >> 24)
	buf[off + 4] = u8(lane >> 32)
	buf[off + 5] = u8(lane >> 40)
	buf[off + 6] = u8(lane >> 48)
	buf[off + 7] = u8(lane >> 56)
}

@[direct_array_access; inline; noalloc]
fn rej_ntt_block_168(buf &[168]u8, mut out [256]i32, j int) int {
	mut idx := j
	for i := 0; i < 168 && idx < 256; i += 3 {
		cand := (u32(buf[i]) | (u32(buf[i + 1]) << 8) | (u32(buf[i + 2]) << 16)) & 0x7fffff
		if cand < u32(q) {
			out[idx] = i32(cand)
			idx++
		}
	}
	return idx
}

// sample_ntt_x4 implements 4-way parallel FIPS 204 Algorithm 30 (RejNTTPoly) over public rho.
@[direct_array_access]
fn sample_ntt_x4(rho &[32]u8, cols [4]u8, rows [4]u8, mut out0 [256]i32, mut out1 [256]i32, mut out2 [256]i32, mut out3 [256]i32) {
	mut st := [25]simd.U64x4{}
	st[0] = simd.splat_u64x4(load_u64_le_32(rho, 0))
	st[1] = simd.splat_u64x4(load_u64_le_32(rho, 8))
	st[2] = simd.splat_u64x4(load_u64_le_32(rho, 16))
	st[3] = simd.splat_u64x4(load_u64_le_32(rho, 24))
	st[4] = simd.u64x4(
		u64(cols[0]) | (u64(rows[0]) << 8) | (u64(0x1f) << 16),
		u64(cols[1]) | (u64(rows[1]) << 8) | (u64(0x1f) << 16),
		u64(cols[2]) | (u64(rows[2]) << 8) | (u64(0x1f) << 16),
		u64(cols[3]) | (u64(rows[3]) << 8) | (u64(0x1f) << 16),
	)
	st[20] = simd.splat_u64x4(u64(0x80) << 56)

	mut b0 := [168]u8{}
	mut b1 := [168]u8{}
	mut b2 := [168]u8{}
	mut b3 := [168]u8{}
	mut j0 := 0
	mut j1 := 0
	mut j2 := 0
	mut j3 := 0

	for j0 < 256 || j1 < 256 || j2 < 256 || j3 < 256 {
		keccak_f1600_x4(mut st)
		for lane in 0 .. 21 {
			v := st[lane].to_array()
			off := lane << 3
			store_u64_le_168(mut b0, off, v[0])
			store_u64_le_168(mut b1, off, v[1])
			store_u64_le_168(mut b2, off, v[2])
			store_u64_le_168(mut b3, off, v[3])
		}
		if j0 < 256 {
			j0 = rej_ntt_block_168(&b0, mut out0, j0)
		}
		if j1 < 256 {
			j1 = rej_ntt_block_168(&b1, mut out1, j1)
		}
		if j2 < 256 {
			j2 = rej_ntt_block_168(&b2, mut out2, j2)
		}
		if j3 < 256 {
			j3 = rej_ntt_block_168(&b3, mut out3, j3)
		}
	}
}

@[direct_array_access; inline; noalloc]
fn rej_eta_block_136(buf &[136]u8, eta int, mut out [256]i32, j int) int {
	mut idx := j
	if eta == 2 {
		for i := 0; i < 136 && idx < 256; i++ {
			b := buf[i]
			t0 := u32(b & 0x0f)
			t1 := u32(b >> 4)
			if t0 < 15 {
				t0_q := (t0 * 0x3334) >> 16
				out[idx] = 2 - i32(t0 - t0_q * 5)
				idx++
			}
			if t1 < 15 && idx < 256 {
				t1_q := (t1 * 0x3334) >> 16
				out[idx] = 2 - i32(t1 - t1_q * 5)
				idx++
			}
		}
		return idx
	}
	// eta == 4
	for i := 0; i < 136 && idx < 256; i++ {
		b := buf[i]
		t0 := u32(b & 0x0f)
		t1 := u32(b >> 4)
		if t0 < 9 {
			out[idx] = 4 - i32(t0)
			idx++
		}
		if t1 < 9 && idx < 256 {
			out[idx] = 4 - i32(t1)
			idx++
		}
	}
	return idx
}

// sample_bounded_x4 implements 4-way parallel FIPS 204 Algorithm 31 (RejBoundedPoly).
@[direct_array_access]
fn sample_bounded_x4(rho_prime &[64]u8, nonces [4]u16, eta int, mut out0 [256]i32, mut out1 [256]i32, mut out2 [256]i32, mut out3 [256]i32) {
	mut st := [25]simd.U64x4{}
	for lane in 0 .. 8 {
		st[lane] = simd.splat_u64x4(load_u64_le_64(rho_prime, lane << 3))
	}
	st[8] = simd.u64x4(
		u64(nonces[0]) | (u64(0x1f) << 16),
		u64(nonces[1]) | (u64(0x1f) << 16),
		u64(nonces[2]) | (u64(0x1f) << 16),
		u64(nonces[3]) | (u64(0x1f) << 16),
	)
	st[16] = simd.splat_u64x4(u64(0x80) << 56)

	mut b0 := [136]u8{}
	mut b1 := [136]u8{}
	mut b2 := [136]u8{}
	mut b3 := [136]u8{}
	mut j0 := 0
	mut j1 := 0
	mut j2 := 0
	mut j3 := 0

	for j0 < 256 || j1 < 256 || j2 < 256 || j3 < 256 {
		keccak_f1600_x4(mut st)
		for lane in 0 .. 17 {
			v := st[lane].to_array()
			off := lane << 3
			store_u64_le_136(mut b0, off, v[0])
			store_u64_le_136(mut b1, off, v[1])
			store_u64_le_136(mut b2, off, v[2])
			store_u64_le_136(mut b3, off, v[3])
		}
		if j0 < 256 {
			j0 = rej_eta_block_136(&b0, eta, mut out0, j0)
		}
		if j1 < 256 {
			j1 = rej_eta_block_136(&b1, eta, mut out1, j1)
		}
		if j2 < 256 {
			j2 = rej_eta_block_136(&b2, eta, mut out2, j2)
		}
		if j3 < 256 {
			j3 = rej_eta_block_136(&b3, eta, mut out3, j3)
		}
	}
	unsafe {
		subtle.wipe_bytes(&st[0], int(sizeof(st)))
		subtle.wipe_bytes(&b0[0], 136)
		subtle.wipe_bytes(&b1[0], 136)
		subtle.wipe_bytes(&b2[0], 136)
		subtle.wipe_bytes(&b3[0], 136)
	}
}

// expand_mask_x4 computes 4 masking polynomials y[0..3] in parallel via SHAKE256x4
// (FIPS 204 Algorithm 34 ExpandMask) using caller-owned scratch buffers wiped once on exit.
@[direct_array_access]
fn expand_mask_x4(rho_pp &[64]u8, nonces [4]u16, gamma1_bits int, mut st [25]simd.U64x4, mut b0 [640]u8, mut b1 [640]u8, mut b2 [640]u8, mut b3 [640]u8, mut out0 [256]i32, mut out1 [256]i32, mut out2 [256]i32, mut out3 [256]i32) {
	for lane in 0 .. 8 {
		st[lane] = simd.splat_u64x4(load_u64_le_64(rho_pp, lane << 3))
	}
	st[8] = simd.u64x4(
		u64(nonces[0]) | (u64(0x1f) << 16),
		u64(nonces[1]) | (u64(0x1f) << 16),
		u64(nonces[2]) | (u64(0x1f) << 16),
		u64(nonces[3]) | (u64(0x1f) << 16),
	)
	zero := simd.splat_u64x4(0)
	for lane in 9 .. 16 {
		st[lane] = zero
	}
	st[16] = simd.splat_u64x4(u64(0x80) << 56)
	for lane in 17 .. 25 {
		st[lane] = zero
	}

	// 4 full 136-byte blocks = 544 bytes
	for blk in 0 .. 4 {
		keccak_f1600_x4(mut st)
		base := blk * 136
		for lane in 0 .. 17 {
			v := st[lane].to_array()
			off := base + (lane << 3)
			store_u64_le_640(mut b0, off, v[0])
			store_u64_le_640(mut b1, off, v[1])
			store_u64_le_640(mut b2, off, v[2])
			store_u64_le_640(mut b3, off, v[3])
		}
	}
	// Final partial block: 32 bytes (4 lanes) for gamma1=2^17, 96 bytes (12 lanes) for gamma1=2^19
	keccak_f1600_x4(mut st)
	rem_lanes := if gamma1_bits == 17 { 4 } else { 12 }
	for lane in 0 .. rem_lanes {
		v := st[lane].to_array()
		off := 544 + (lane << 3)
		store_u64_le_640(mut b0, off, v[0])
		store_u64_le_640(mut b1, off, v[1])
		store_u64_le_640(mut b2, off, v[2])
		store_u64_le_640(mut b3, off, v[3])
	}

	if gamma1_bits == 17 {
		bit_unpack_18_into(b0[..576], mut out0)
		bit_unpack_18_into(b1[..576], mut out1)
		bit_unpack_18_into(b2[..576], mut out2)
		bit_unpack_18_into(b3[..576], mut out3)
	} else {
		bit_unpack_20_into(b0[..640], mut out0)
		bit_unpack_20_into(b1[..640], mut out1)
		bit_unpack_20_into(b2[..640], mut out2)
		bit_unpack_20_into(b3[..640], mut out3)
	}
}

// expand_mask_1 computes a single masking polynomial via scalar SHAKE256 into caller scratch.
@[direct_array_access]
fn expand_mask_1(rho_pp &[64]u8, nonce u16, gamma1_bits int, mut k KeccakSponge, mut buf [640]u8, mut out [256]i32) {
	k.rate = 136
	k.pos = 0
	for lane in 0 .. 8 {
		k.a[lane] = load_u64_le_64(rho_pp, lane << 3)
	}
	k.a[8] = u64(nonce) | (u64(0x1f) << 16)
	for lane in 9 .. 16 {
		k.a[lane] = 0
	}
	k.a[16] = u64(0x80) << 56
	for lane in 17 .. 25 {
		k.a[lane] = 0
	}
	k.keccak_f1600()
	nbytes := if gamma1_bits == 17 { 576 } else { 640 }
	k.squeeze_into(mut buf[..nbytes], nbytes)
	if gamma1_bits == 17 {
		bit_unpack_18_into(buf[..576], mut out)
	} else {
		bit_unpack_20_into(buf[..640], mut out)
	}
}

// sample_in_ball_into implements FIPS 204 Algorithm 29 (SampleInBall) with zero heap allocations.
@[direct_array_access]
fn sample_in_ball_into(seed []u8, tau int, mut c [256]i32) {
	for i in 0 .. 256 {
		c[i] = 0
	}
	mut k := KeccakSponge{
		rate: 136
	}
	k.absorb(seed)
	k.finalize_shake()

	mut buf := [136]u8{}
	k.squeeze_block_136(mut buf)
	mut signs := u64(0)
	for i in 0 .. 8 {
		signs |= u64(buf[i]) << u32(8 * i)
	}
	mut pos := 8
	for i := 256 - tau; i < 256; i++ {
		mut j := u8(0)
		for {
			if pos >= 136 {
				k.squeeze_block_136(mut buf)
				pos = 0
			}
			j = buf[pos]
			pos++
			if int(j) <= i {
				break
			}
		}
		c[i] = c[j]
		c[j] = 1 - 2 * i32(signs & 1)
		signs >>= 1
	}
}

// expand_a_into fills the k * l matrix A_hat using 4-way SIMD SHAKE-128.
@[direct_array_access]
fn expand_a_into(rho &[32]u8, p Params, mut a []Poly) {
	total := p.k * p.l
	mut dummy := Poly{}
	mut idx := 0
	for idx + 4 <= total {
		r0 := u8(idx / p.l)
		c0 := u8(idx % p.l)
		r1 := u8((idx + 1) / p.l)
		c1 := u8((idx + 1) % p.l)
		r2 := u8((idx + 2) / p.l)
		c2 := u8((idx + 2) % p.l)
		r3 := u8((idx + 3) / p.l)
		c3 := u8((idx + 3) % p.l)
		sample_ntt_x4(rho, [c0, c1, c2, c3]!, [r0, r1, r2, r3]!, mut a[idx], mut a[idx + 1], mut
			a[idx + 2], mut a[idx + 3])
		idx += 4
	}
	rem := total - idx
	if rem == 2 {
		// ML-DSA-65: 30 = 7*4 + 2
		r0 := u8(idx / p.l)
		c0 := u8(idx % p.l)
		r1 := u8((idx + 1) / p.l)
		c1 := u8((idx + 1) % p.l)
		sample_ntt_x4(rho, [c0, c1, c1, c1]!, [r0, r1, r1, r1]!, mut a[idx], mut a[idx + 1], mut
			dummy, mut dummy)
	}
}
