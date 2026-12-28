module slhdsa

import simd

// Zero-allocation pure-V SHA-256 block compressor with cached PK.seed midstate
// and 8-way SIMD SHA-256 (`simd.U32x8`) for parallel WOTS+ chains and FORS leaves.

const sha256_iv = [
	u32(0x6a09e667),
	0xbb67ae85,
	0x3c6ef372,
	0xa54ff53a,
	0x510e527f,
	0x9b05688c,
	0x1f83d9ab,
	0x5be0cd19,
]!

const sha256_k = [
	u32(0x428a2f98),
	0x71374491,
	0xb5c0fbcf,
	0xe9b5dba5,
	0x3956c25b,
	0x59f111f1,
	0x923f82a4,
	0xab1c5ed5,
	0xd807aa98,
	0x12835b01,
	0x243185be,
	0x550c7dc3,
	0x72be5d74,
	0x80deb1fe,
	0x9bdc06a7,
	0xc19bf174,
	0xe49b69c1,
	0xefbe4786,
	0x0fc19dc6,
	0x240ca1cc,
	0x2de92c6f,
	0x4a7484aa,
	0x5cb0a9dc,
	0x76f988da,
	0x983e5152,
	0xa831c66d,
	0xb00327c8,
	0xbf597fc7,
	0xc6e00bf3,
	0xd5a79147,
	0x06ca6351,
	0x14292967,
	0x27b70a85,
	0x2e1b2138,
	0x4d2c6dfc,
	0x53380d13,
	0x650a7354,
	0x766a0abb,
	0x81c2c92e,
	0x92722c85,
	0xa2bfe8a1,
	0xa81a664b,
	0xc24b8b70,
	0xc76c51a3,
	0xd192e819,
	0xd6990624,
	0xf40e3585,
	0x106aa070,
	0x19a4c116,
	0x1e376c08,
	0x2748774c,
	0x34b0bcb5,
	0x391c0cb3,
	0x4ed8aa4a,
	0x5b9cca4f,
	0x682e6ff3,
	0x748f82ee,
	0x78a5636f,
	0x84c87814,
	0x8cc70208,
	0x90befffa,
	0xa4506ceb,
	0xbef9a3f7,
	0xc67178f2,
]!

@[inline]
fn rotr32(x u32, k u32) u32 {
	return (x >> k) | (x << (32 - k))
}

@[inline]
fn rotr32_x8(x simd.U32x8, k u32) simd.U32x8 {
	return x.shr(k).or(x.shl(32 - k))
}

@[direct_array_access; inline]
fn load_be32_64(b &[64]u8, off int) u32 {
	return (u32(b[off]) << 24) | (u32(b[off + 1]) << 16) | (u32(b[off + 2]) << 8) | u32(b[off + 3])
}

@[direct_array_access; inline]
fn store_be32_32(mut out [32]u8, off int, v u32) {
	out[off + 0] = u8(v >> 24)
	out[off + 1] = u8(v >> 16)
	out[off + 2] = u8(v >> 8)
	out[off + 3] = u8(v)
}

@[direct_array_access]
fn sha256_compress_block(mut h [8]u32, block &[64]u8) {
	mut w := [64]u32{}
	for i in 0 .. 16 {
		w[i] = load_be32_64(block, i << 2)
	}
	for i in 16 .. 64 {
		w15 := w[i - 15]
		w2 := w[i - 2]
		s0 := rotr32(w15, 7) ^ rotr32(w15, 18) ^ (w15 >> 3)
		s1 := rotr32(w2, 17) ^ rotr32(w2, 19) ^ (w2 >> 10)
		w[i] = w[i - 16] + s0 + w[i - 7] + s1
	}

	mut a := h[0]
	mut b := h[1]
	mut c := h[2]
	mut d := h[3]
	mut e := h[4]
	mut f := h[5]
	mut g := h[6]
	mut hh := h[7]

	for i in 0 .. 64 {
		big_s1 := rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25)
		ch := (e & f) ^ ((~e) & g)
		temp1 := hh + big_s1 + ch + sha256_k[i] + w[i]
		big_s0 := rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22)
		maj := (a & b) ^ (a & c) ^ (b & c)
		temp2 := big_s0 + maj

		hh = g
		g = f
		f = e
		e = d + temp1
		d = c
		c = b
		b = a
		a = temp1 + temp2
	}

	h[0] += a
	h[1] += b
	h[2] += c
	h[3] += d
	h[4] += e
	h[5] += f
	h[6] += g
	h[7] += hh
}

@[direct_array_access]
fn sha256_precompute_midstate(pk_seed []u8, n int) [8]u32 {
	mut h := sha256_iv
	mut block := [64]u8{}
	for i in 0 .. n {
		block[i] = pk_seed[i]
	}
	sha256_compress_block(mut h, &block)
	return h
}

// Single-block SHA-256 from PK.seed midstate for PRF / F (22-byte ADRS_c || n-byte m1, n in {16, 24, 32}).
@[direct_array_access]
fn sha256_midstate_f_prf(base &[8]u32, adrs_c &[22]u8, m1 []u8, n int, mut out [32]u8) {
	mut h := *base
	mut blk := [64]u8{}
	for i in 0 .. 22 {
		blk[i] = adrs_c[i]
	}
	for i in 0 .. n {
		blk[22 + i] = m1[i]
	}
	blk[22 + n] = 0x80
	bits := u32((64 + 22 + n) * 8)
	blk[60] = u8(bits >> 24)
	blk[61] = u8(bits >> 16)
	blk[62] = u8(bits >> 8)
	blk[63] = u8(bits)

	sha256_compress_block(mut h, &blk)
	words := n >> 2
	for i in 0 .. words {
		store_be32_32(mut out, i << 2, h[i])
	}
}

// Single-block SHA-256 from PK.seed midstate for H with n == 16 (22 + 16 + 16 = 54 bytes).
@[direct_array_access]
fn sha256_midstate_h16(base &[8]u32, adrs_c &[22]u8, left []u8, right []u8, mut out [32]u8) {
	mut h := *base
	mut blk := [64]u8{}
	for i in 0 .. 22 {
		blk[i] = adrs_c[i]
	}
	for i in 0 .. 16 {
		blk[22 + i] = left[i]
		blk[38 + i] = right[i]
	}
	blk[54] = 0x80
	// (64 + 54) * 8 = 944 = 0x03b0
	blk[62] = 0x03
	blk[63] = 0xb0

	sha256_compress_block(mut h, &blk)
	for i in 0 .. 4 {
		store_be32_32(mut out, i << 2, h[i])
	}
}

// Multi-block SHA-256 from PK.seed midstate for T_l with n == 16.
@[direct_array_access]
fn sha256_midstate_tflat16(base &[8]u32, adrs_c &[22]u8, ml []u8, mut out [32]u8) {
	mut h := *base
	mut blk := [64]u8{}
	for i in 0 .. 22 {
		blk[i] = adrs_c[i]
	}
	mut pos := 22
	mut off := 0
	for off < ml.len {
		rem := 64 - pos
		take := if ml.len - off < rem { ml.len - off } else { rem }
		for i in 0 .. take {
			blk[pos + i] = ml[off + i]
		}
		pos += take
		off += take
		if pos == 64 {
			sha256_compress_block(mut h, &blk)
			pos = 0
		}
	}
	blk[pos] = 0x80
	pos++
	if pos > 56 {
		for i in pos .. 64 {
			blk[i] = 0
		}
		sha256_compress_block(mut h, &blk)
		pos = 0
	}
	for i in pos .. 56 {
		blk[i] = 0
	}
	total_bits := u64(64 + 22 + ml.len) * 8
	blk[56] = u8(total_bits >> 56)
	blk[57] = u8(total_bits >> 48)
	blk[58] = u8(total_bits >> 40)
	blk[59] = u8(total_bits >> 32)
	blk[60] = u8(total_bits >> 24)
	blk[61] = u8(total_bits >> 16)
	blk[62] = u8(total_bits >> 8)
	blk[63] = u8(total_bits)
	sha256_compress_block(mut h, &blk)

	for i in 0 .. 4 {
		store_be32_32(mut out, i << 2, h[i])
	}
}

// 8-way SIMD SHA-256 from cached PK.seed midstate for 8 parallel PRF or F calls (n in {16, 24, 32}).
// Under debug (-O0) builds, runs 8 fast scalar midstate compressions so unoptimized test runs stay fast;
// under -prod builds, executes full 8-lane `simd.U32x8` AVX2/SSE2/NEON vectorization.
@[direct_array_access]
fn sha256_x8_midstate_f_prf(base &[8]u32, adrs_c &[8][22]u8, m1 &[8][32]u8, n int, mut out [8][32]u8) {
	$if !prod {
		for lane in 0 .. 8 {
			sha256_midstate_f_prf(base, &adrs_c[lane], m1[lane][..n], n, mut out[lane])
		}
		return
	}
	mut blks := [8][64]u8{}
	bits := u32((64 + 22 + n) * 8)
	b62 := u8(bits >> 8)
	b63 := u8(bits)
	for lane in 0 .. 8 {
		for i in 0 .. 22 {
			blks[lane][i] = adrs_c[lane][i]
		}
		for i in 0 .. n {
			blks[lane][22 + i] = m1[lane][i]
		}
		blks[lane][22 + n] = 0x80
		blks[lane][62] = b62
		blks[lane][63] = b63
	}

	mut w := [64]simd.U32x8{}
	for i in 0 .. 16 {
		o := i << 2
		w[i] = simd.from_array_u32x8([
			load_be32_64(&blks[0], o),
			load_be32_64(&blks[1], o),
			load_be32_64(&blks[2], o),
			load_be32_64(&blks[3], o),
			load_be32_64(&blks[4], o),
			load_be32_64(&blks[5], o),
			load_be32_64(&blks[6], o),
			load_be32_64(&blks[7], o),
		]!)
	}
	for i in 16 .. 64 {
		w15 := w[i - 15]
		w2 := w[i - 2]
		s0 := rotr32_x8(w15, 7).xor(rotr32_x8(w15, 18)).xor(w15.shr(3))
		s1 := rotr32_x8(w2, 17).xor(rotr32_x8(w2, 19)).xor(w2.shr(10))
		w[i] = w[i - 16] + s0 + w[i - 7] + s1
	}

	h0 := simd.splat_u32x8(base[0])
	h1 := simd.splat_u32x8(base[1])
	h2 := simd.splat_u32x8(base[2])
	h3 := simd.splat_u32x8(base[3])
	h4 := simd.splat_u32x8(base[4])
	h5 := simd.splat_u32x8(base[5])
	h6 := simd.splat_u32x8(base[6])
	h7 := simd.splat_u32x8(base[7])

	mut a := h0
	mut b := h1
	mut c := h2
	mut d := h3
	mut e := h4
	mut f := h5
	mut g := h6
	mut hh := h7

	for i in 0 .. 64 {
		big_s1 := rotr32_x8(e, 6).xor(rotr32_x8(e, 11)).xor(rotr32_x8(e, 25))
		ch := e.and(f).xor(e.not().and(g))
		temp1 := hh + big_s1 + ch + simd.splat_u32x8(sha256_k[i]) + w[i]
		big_s0 := rotr32_x8(a, 2).xor(rotr32_x8(a, 13)).xor(rotr32_x8(a, 22))
		maj := a.and(b).xor(a.and(c)).xor(b.and(c))
		temp2 := big_s0 + maj

		hh = g
		g = f
		f = e
		e = d + temp1
		d = c
		c = b
		b = a
		a = temp1 + temp2
	}

	r0 := (h0 + a).to_array()
	r1 := (h1 + b).to_array()
	r2 := (h2 + c).to_array()
	r3 := (h3 + d).to_array()
	for lane in 0 .. 8 {
		store_be32_32(mut out[lane], 0, r0[lane])
		store_be32_32(mut out[lane], 4, r1[lane])
		store_be32_32(mut out[lane], 8, r2[lane])
		store_be32_32(mut out[lane], 12, r3[lane])
	}
	if n > 16 {
		r4 := (h4 + e).to_array()
		r5 := (h5 + f).to_array()
		for lane in 0 .. 8 {
			store_be32_32(mut out[lane], 16, r4[lane])
			store_be32_32(mut out[lane], 20, r5[lane])
		}
		if n > 24 {
			r6 := (h6 + g).to_array()
			r7 := (h7 + hh).to_array()
			for lane in 0 .. 8 {
				store_be32_32(mut out[lane], 24, r6[lane])
				store_be32_32(mut out[lane], 28, r7[lane])
			}
		}
	}
}
