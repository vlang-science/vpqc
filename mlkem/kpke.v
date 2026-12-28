module mlkem

import vpqc.subtle

// sample_matrix_a_into samples the k x k matrix A_hat using 4-way SIMD SHAKE-128.
@[direct_array_access]
fn sample_matrix_a_into(rho []u8, k int, mut a_hat [4][4][256]i16) {
	if k == 2 {
		sample_ntt_x4(rho, [u8(0), 1, 0, 1]!, [u8(0), 0, 1, 1]!, mut a_hat[0][0], mut
			a_hat[0][1], mut a_hat[1][0], mut a_hat[1][1])
	} else if k == 3 {
		sample_ntt_x4(rho, [u8(0), 1, 2, 0]!, [u8(0), 0, 0, 1]!, mut a_hat[0][0], mut
			a_hat[0][1], mut a_hat[0][2], mut a_hat[1][0])
		sample_ntt_x4(rho, [u8(1), 2, 0, 1]!, [u8(1), 1, 2, 2]!, mut a_hat[1][1], mut
			a_hat[1][2], mut a_hat[2][0], mut a_hat[2][1])
		sample_ntt_into(rho, 2, 2, mut a_hat[2][2])
	} else {
		// k == 4
		for i in 0 .. 4 {
			sample_ntt_x4(rho, [u8(0), 1, 2, 3]!, [u8(i), u8(i), u8(i), u8(i)]!, mut
				a_hat[i][0], mut a_hat[i][1], mut a_hat[i][2], mut a_hat[i][3])
		}
	}
}

// kpke_keygen implements FIPS 203 Algorithm 13 (K-PKE.KeyGen) with zero-alloc
// stack-allocated polynomial arrays, 4-way SIMD Keccak, and in-place NTTs.
@[direct_array_access]
fn kpke_keygen(d []u8, p Params) ([]u8, []u8) {
	mut k_dom := [u8(p.k)]
	mut g_out := [64]u8{}
	sha3_512_pair(d[..32], k_dom[..], mut g_out)
	rho := unsafe { g_out[..32] }
	sigma := unsafe { g_out[32..64] }

	mut a_hat := [4][4][256]i16{}
	sample_matrix_a_into(rho, p.k, mut a_hat)

	mut prf0 := [192]u8{}
	mut prf1 := [192]u8{}
	mut prf2 := [192]u8{}
	mut prf3 := [192]u8{}
	mut s_hat := [4][256]i16{}
	mut e_hat := [4][256]i16{}

	if p.k == 2 {
		prf_x4_into(p.eta1, sigma, [u8(0), 1, 2, 3]!, mut prf0, mut prf1, mut prf2, mut
			prf3)
		sample_poly_cbd_into(p.eta1, prf0[..], mut s_hat[0])
		sample_poly_cbd_into(p.eta1, prf1[..], mut s_hat[1])
		sample_poly_cbd_into(p.eta1, prf2[..], mut e_hat[0])
		sample_poly_cbd_into(p.eta1, prf3[..], mut e_hat[1])
		ntt_inplace(mut s_hat[0])
		ntt_inplace(mut s_hat[1])
		ntt_inplace(mut e_hat[0])
		ntt_inplace(mut e_hat[1])
	} else if p.k == 3 {
		prf_x4_into(p.eta1, sigma, [u8(0), 1, 2, 3]!, mut prf0, mut prf1, mut prf2, mut
			prf3)
		sample_poly_cbd_into(p.eta1, prf0[..], mut s_hat[0])
		sample_poly_cbd_into(p.eta1, prf1[..], mut s_hat[1])
		sample_poly_cbd_into(p.eta1, prf2[..], mut s_hat[2])
		sample_poly_cbd_into(p.eta1, prf3[..], mut e_hat[0])
		prf_x4_into(p.eta1, sigma, [u8(4), 5, 5, 5]!, mut prf0, mut prf1, mut prf2, mut
			prf3)
		sample_poly_cbd_into(p.eta1, prf0[..], mut e_hat[1])
		sample_poly_cbd_into(p.eta1, prf1[..], mut e_hat[2])
		for i in 0 .. 3 {
			ntt_inplace(mut s_hat[i])
			ntt_inplace(mut e_hat[i])
		}
	} else {
		// p.k == 4
		prf_x4_into(p.eta1, sigma, [u8(0), 1, 2, 3]!, mut prf0, mut prf1, mut prf2, mut
			prf3)
		sample_poly_cbd_into(p.eta1, prf0[..], mut s_hat[0])
		sample_poly_cbd_into(p.eta1, prf1[..], mut s_hat[1])
		sample_poly_cbd_into(p.eta1, prf2[..], mut s_hat[2])
		sample_poly_cbd_into(p.eta1, prf3[..], mut s_hat[3])
		prf_x4_into(p.eta1, sigma, [u8(4), 5, 6, 7]!, mut prf0, mut prf1, mut prf2, mut
			prf3)
		sample_poly_cbd_into(p.eta1, prf0[..], mut e_hat[0])
		sample_poly_cbd_into(p.eta1, prf1[..], mut e_hat[1])
		sample_poly_cbd_into(p.eta1, prf2[..], mut e_hat[2])
		sample_poly_cbd_into(p.eta1, prf3[..], mut e_hat[3])
		for i in 0 .. 4 {
			ntt_inplace(mut s_hat[i])
			ntt_inplace(mut e_hat[i])
		}
	}
	unsafe {
		subtle.wipe_bytes(&prf0[0], 192)
		subtle.wipe_bytes(&prf1[0], 192)
		subtle.wipe_bytes(&prf2[0], 192)
		subtle.wipe_bytes(&prf3[0], 192)
	}

	mut ek_pke := []u8{len: 384 * p.k + 32}
	mut dk_pke := []u8{len: 384 * p.k}
	mut acc := [256]i16{}
	for i in 0 .. p.k {
		for idx in 0 .. n {
			acc[idx] = 0
		}
		for j in 0 .. p.k {
			poly_basemul_mont_acc_lazy(mut acc, &a_hat[i][j], &s_hat[j])
		}
		poly_tomont_inplace(mut acc)
		poly_add_inplace(mut acc, &e_hat[i])
		byte_encode_12_into(mut ek_pke, 384 * i, &acc)
		byte_encode_12_into(mut dk_pke, 384 * i, &s_hat[i])
	}
	for i in 0 .. 32 {
		ek_pke[384 * p.k + i] = rho[i]
	}

	subtle.zeroize_fixed64(mut g_out)
	for i in 0 .. p.k {
		subtle.zeroize_i16(mut s_hat[i][..])
		subtle.zeroize_i16(mut e_hat[i][..])
	}
	subtle.zeroize_i16(mut acc[..])

	return ek_pke, dk_pke
}

// kpke_encrypt_checked implements FIPS 203 Algorithm 14 (K-PKE.Encrypt) with optional
// encapsulation key modulus check (`check_ek`) and 4-way SIMD Keccak.
@[direct_array_access]
fn kpke_encrypt_checked(ek_pke []u8, m []u8, r []u8, p Params, check_ek bool) ![]u8 {
	mut t_hat := [4][256]i16{}
	if check_ek {
		for i in 0 .. p.k {
			byte_decode_12_checked_into(ek_pke[384 * i..384 * (i + 1)], mut t_hat[i])!
		}
	} else {
		for i in 0 .. p.k {
			byte_decode_12_unchecked_into(ek_pke[384 * i..384 * (i + 1)], mut t_hat[i])
		}
	}
	rho := ek_pke[384 * p.k..384 * p.k + 32]

	mut a_hat := [4][4][256]i16{}
	sample_matrix_a_into(rho, p.k, mut a_hat)

	mut prf0 := [192]u8{}
	mut prf1 := [192]u8{}
	mut prf2 := [192]u8{}
	mut prf3 := [192]u8{}
	mut y_hat := [4][256]i16{}
	mut e1 := [4][256]i16{}
	mut e2 := [256]i16{}

	if p.k == 2 {
		// eta1 = 3 for y[0..1], eta2 = 2 for e1[0..1] and e2
		prf_x4_into(3, r, [u8(0), 1, 1, 1]!, mut prf0, mut prf1, mut prf2, mut prf3)
		sample_poly_cbd_into(3, prf0[..], mut y_hat[0])
		sample_poly_cbd_into(3, prf1[..], mut y_hat[1])
		ntt_inplace(mut y_hat[0])
		ntt_inplace(mut y_hat[1])
		prf_x4_into(2, r, [u8(2), 3, 4, 4]!, mut prf0, mut prf1, mut prf2, mut prf3)
		sample_poly_cbd_into(2, prf0[..], mut e1[0])
		sample_poly_cbd_into(2, prf1[..], mut e1[1])
		sample_poly_cbd_into(2, prf2[..], mut e2)
	} else if p.k == 3 {
		// eta1 = eta2 = 2 for all 7 polynomials
		prf_x4_into(2, r, [u8(0), 1, 2, 3]!, mut prf0, mut prf1, mut prf2, mut prf3)
		sample_poly_cbd_into(2, prf0[..], mut y_hat[0])
		sample_poly_cbd_into(2, prf1[..], mut y_hat[1])
		sample_poly_cbd_into(2, prf2[..], mut y_hat[2])
		sample_poly_cbd_into(2, prf3[..], mut e1[0])
		prf_x4_into(2, r, [u8(4), 5, 6, 6]!, mut prf0, mut prf1, mut prf2, mut prf3)
		sample_poly_cbd_into(2, prf0[..], mut e1[1])
		sample_poly_cbd_into(2, prf1[..], mut e1[2])
		sample_poly_cbd_into(2, prf2[..], mut e2)
		for i in 0 .. 3 {
			ntt_inplace(mut y_hat[i])
		}
	} else {
		// p.k == 4, eta1 = eta2 = 2 for all 9 polynomials
		prf_x4_into(2, r, [u8(0), 1, 2, 3]!, mut prf0, mut prf1, mut prf2, mut prf3)
		sample_poly_cbd_into(2, prf0[..], mut y_hat[0])
		sample_poly_cbd_into(2, prf1[..], mut y_hat[1])
		sample_poly_cbd_into(2, prf2[..], mut y_hat[2])
		sample_poly_cbd_into(2, prf3[..], mut y_hat[3])
		prf_x4_into(2, r, [u8(4), 5, 6, 7]!, mut prf0, mut prf1, mut prf2, mut prf3)
		sample_poly_cbd_into(2, prf0[..], mut e1[0])
		sample_poly_cbd_into(2, prf1[..], mut e1[1])
		sample_poly_cbd_into(2, prf2[..], mut e1[2])
		sample_poly_cbd_into(2, prf3[..], mut e1[3])
		prf_into(2, r, 8, mut prf0)
		sample_poly_cbd_into(2, prf0[..], mut e2)
		for i in 0 .. 4 {
			ntt_inplace(mut y_hat[i])
		}
	}
	unsafe {
		subtle.wipe_bytes(&prf0[0], 192)
		subtle.wipe_bytes(&prf1[0], 192)
		subtle.wipe_bytes(&prf2[0], 192)
		subtle.wipe_bytes(&prf3[0], 192)
	}

	u_stride := 32 * p.du
	mut c := []u8{len: u_stride * p.k + 32 * p.dv}
	mut acc := [256]i16{}
	for i in 0 .. p.k {
		for idx in 0 .. n {
			acc[idx] = 0
		}
		for j in 0 .. p.k {
			// A^T * y: entry (j, i)
			poly_basemul_mont_acc_lazy(mut acc, &a_hat[j][i], &y_hat[j])
		}
		poly_barrett_reduce_inplace(mut acc)
		inv_ntt_inplace(mut acc)
		poly_add_inplace(mut acc, &e1[i])
		poly_compress_encode_into(p.du, mut c, i * u_stride, &acc)
		subtle.zeroize_i16(mut e1[i][..])
	}

	mut mu := [256]i16{}
	poly_decode_decompress_into(1, m, mut mu)
	for idx in 0 .. n {
		acc[idx] = 0
	}
	for i in 0 .. p.k {
		poly_basemul_mont_acc_lazy(mut acc, &t_hat[i], &y_hat[i])
		subtle.zeroize_i16(mut y_hat[i][..])
	}
	poly_barrett_reduce_inplace(mut acc)
	inv_ntt_inplace(mut acc)
	poly_add_inplace(mut acc, &e2)
	poly_add_inplace(mut acc, &mu)
	poly_compress_encode_into(p.dv, mut c, u_stride * p.k, &acc)

	subtle.zeroize_i16(mut acc[..])
	subtle.zeroize_i16(mut e2[..])
	subtle.zeroize_i16(mut mu[..])

	return c
}

// kpke_decrypt implements FIPS 203 Algorithm 15 (K-PKE.Decrypt) with zero-alloc
// stack-allocated polynomial arrays.
@[direct_array_access]
fn kpke_decrypt(dk_pke []u8, c []u8, p Params) []u8 {
	u_stride := 32 * p.du
	u_total := u_stride * p.k

	mut acc := [256]i16{}
	mut u_poly := [256]i16{}
	mut s_poly := [256]i16{}
	for i in 0 .. p.k {
		poly_decode_decompress_into(p.du, c[i * u_stride..(i + 1) * u_stride], mut u_poly)
		ntt_inplace(mut u_poly)
		byte_decode_12_into(dk_pke[384 * i..384 * (i + 1)], mut s_poly)
		poly_basemul_mont_acc_lazy(mut acc, &s_poly, &u_poly)
	}
	poly_barrett_reduce_inplace(mut acc)
	inv_ntt_inplace(mut acc)

	mut v := [256]i16{}
	poly_decode_decompress_into(p.dv, c[u_total..], mut v)
	mut w := [256]i16{}
	poly_sub_into(&v, &acc, mut w)

	mut m := []u8{len: 32}
	poly_compress_encode_into(1, mut m, 0, &w)

	subtle.zeroize_i16(mut acc[..])
	subtle.zeroize_i16(mut u_poly[..])
	subtle.zeroize_i16(mut s_poly[..])
	subtle.zeroize_i16(mut v[..])
	subtle.zeroize_i16(mut w[..])
	return m
}
