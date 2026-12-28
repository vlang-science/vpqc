module mldsa

import crypto.rand
import simd
import vpqc.subtle

// PrivateKey wraps a validated FIPS 204 ML-DSA signing key with pre-expanded
// NTT-domain matrix and secret polynomials for zero-alloc constant-time signing.
pub struct PrivateKey {
	kind Kind
	p    Params
mut:
	seed     [32]u8
	rho      [32]u8
	k_bytes  [32]u8
	tr       [64]u8
	pk_raw   []u8
	a_hat    []Poly // k * l matrix in NTT domain
	s1_hat   []Poly // l secret polynomials in NTT domain
	s2_hat   []Poly // k secret polynomials in NTT domain
	t0_hat   []Poly // k low-order polynomials in NTT domain
	zeroized bool
}

// PublicKey wraps a validated FIPS 204 ML-DSA verification key.
pub struct PublicKey {
	kind   Kind
	p      Params
	raw    []u8
	tr     [64]u8
	a_hat  []Poly // k * l matrix in NTT domain
	t1_hat []Poly // k polynomials NTT(t1 * 2^d)
}

// validate_context ensures `context` obeys FIPS 204's 255-byte maximum.
pub fn validate_context(context string) ! {
	if context.len > max_context_len {
		return error('mldsa: context length ${context.len} exceeds FIPS 204 maximum ${max_context_len}')
	}
}

// generate creates a fresh ML-DSA signing keypair using `crypto.rand.bytes`.
pub fn generate(kind Kind) !PrivateKey {
	mut seed_slice := rand.bytes(seed_size)!
	defer {
		subtle.zeroize(mut seed_slice)
	}
	return from_seed(seed_slice, kind)
}

// from_seed deterministically derives an ML-DSA signing keypair from a 32-byte `seed`.
// WARNING: Deterministic seed derivation should only be used for NIST KAT verification,
// reproducible tests, or audited key-derivation hierarchies; production callers should
// prefer `generate`.
@[direct_array_access]
pub fn from_seed(seed []u8, kind Kind) !PrivateKey {
	if seed.len != seed_size {
		return error('mldsa: invalid seed length ${seed.len}, expected ${seed_size}')
	}
	p := kind.params()
	mut seed_arr := [32]u8{}
	for i in 0 .. 32 {
		seed_arr[i] = seed[i]
	}

	// Expand seed || k || l -> rho (32) || rho' (64) || K (32)
	mut xi := KeccakSponge{
		rate: 136
	}
	xi.absorb(seed_arr[..])
	xi.absorb_byte(u8(p.k))
	xi.absorb_byte(u8(p.l))
	xi.finalize_shake()
	mut expanded := [128]u8{}
	xi.squeeze_into(mut expanded[..], 128)
	xi.zeroize()

	mut rho := [32]u8{}
	mut rho_prime := [64]u8{}
	mut k_bytes := [32]u8{}
	for i in 0 .. 32 {
		rho[i] = expanded[i]
		k_bytes[i] = expanded[96 + i]
	}
	for i in 0 .. 64 {
		rho_prime[i] = expanded[32 + i]
	}
	unsafe {
		subtle.wipe_bytes(&expanded[0], 128)
	}

	// ExpandA (4-way SIMD SHAKE-128)
	mut a_hat := []Poly{len: p.k * p.l}
	expand_a_into(&rho, p, mut a_hat)

	// ExpandS (4-way SIMD SHAKE-256)
	mut s1 := []Poly{len: p.l}
	mut s2 := []Poly{len: p.k}
	expand_s_into(&rho_prime, p, mut s1, mut s2)
	subtle.zeroize_fixed64(mut rho_prime)

	// Transform s1 -> NTT domain
	for r in 0 .. p.l {
		ntt_inplace(mut s1[r])
	}

	// Compute t = invNTT(A_hat * s1_hat) + s2, then Power2Round(t) -> (t1, t0)
	mut pk_raw := []u8{len: p.pk_size}
	for i in 0 .. 32 {
		pk_raw[i] = rho[i]
	}
	mut t0_hat := []Poly{len: p.k}
	mut t_poly := Poly{}
	mut t1_poly := Poly{}
	for i in 0 .. p.k {
		unsafe {
			poly_pointwise_mont_into(&a_hat[i * p.l], &s1[0], mut t_poly)
			for j in 1 .. p.l {
				poly_pointwise_mont_acc(mut t_poly, &a_hat[i * p.l + j], &s1[j])
			}
		}
		poly_reduce32_inplace(mut t_poly)
		inv_ntt_tomont_inplace(mut t_poly)
		for idx in 0 .. 256 {
			t_poly[idx] += s2[i][idx]
			r1, r0 := power2_round(t_poly[idx])
			t1_poly[idx] = r1
			t0_hat[i][idx] = r0
		}
		poly_pack_t1_into(&t1_poly, mut pk_raw, 32 + i * 320)
		ntt_inplace(mut s2[i])
		ntt_inplace(mut t0_hat[i])
	}
	unsafe {
		subtle.wipe_bytes(&t_poly[0], int(sizeof(t_poly)))
	}

	// tr = H(pk, 64)
	mut tr := [64]u8{}
	mut h_tr := KeccakSponge{
		rate: 136
	}
	h_tr.absorb(pk_raw)
	h_tr.finalize_shake()
	h_tr.squeeze_into(mut tr[..], 64)

	return PrivateKey{
		kind:    kind
		p:       p
		seed:    seed_arr
		rho:     rho
		k_bytes: k_bytes
		tr:      tr
		pk_raw:  pk_raw
		a_hat:   a_hat
		s1_hat:  s1
		s2_hat:  s2
		t0_hat:  t0_hat
	}
}

@[direct_array_access]
fn expand_s_into(rho_prime &[64]u8, p Params, mut s1 []Poly, mut s2 []Poly) {
	mut dummy := Poly{}
	if p.k == 4 && p.l == 4 {
		sample_bounded_x4(rho_prime, [u16(0), 1, 2, 3]!, p.eta, mut s1[0], mut s1[1], mut
			s1[2], mut s1[3])
		sample_bounded_x4(rho_prime, [u16(4), 5, 6, 7]!, p.eta, mut s2[0], mut s2[1], mut
			s2[2], mut s2[3])
	} else if p.k == 6 && p.l == 5 {
		sample_bounded_x4(rho_prime, [u16(0), 1, 2, 3]!, p.eta, mut s1[0], mut s1[1], mut
			s1[2], mut s1[3])
		sample_bounded_x4(rho_prime, [u16(4), 5, 6, 7]!, p.eta, mut s1[4], mut s2[0], mut
			s2[1], mut s2[2])
		sample_bounded_x4(rho_prime, [u16(8), 9, 10, 10]!, p.eta, mut s2[3], mut s2[4], mut
			s2[5], mut dummy)
	} else {
		// ML-DSA-87: l=7, k=8 (15 polys = 4x4 with 1 dummy)
		sample_bounded_x4(rho_prime, [u16(0), 1, 2, 3]!, p.eta, mut s1[0], mut s1[1], mut
			s1[2], mut s1[3])
		sample_bounded_x4(rho_prime, [u16(4), 5, 6, 7]!, p.eta, mut s1[4], mut s1[5], mut
			s1[6], mut s2[0])
		sample_bounded_x4(rho_prime, [u16(8), 9, 10, 11]!, p.eta, mut s2[1], mut s2[2], mut
			s2[3], mut s2[4])
		sample_bounded_x4(rho_prime, [u16(12), 13, 14, 14]!, p.eta, mut s2[5], mut s2[6], mut
			s2[7], mut dummy)
	}
	unsafe {
		subtle.wipe_bytes(&dummy[0], int(sizeof(dummy)))
	}
}

// private_key_from_bytes decodes and validates a semi-expanded FIPS 204 private key.
@[direct_array_access]
pub fn private_key_from_bytes(raw []u8, kind Kind) !PrivateKey {
	p := kind.params()
	if raw.len != p.sk_size {
		return error('mldsa: invalid private key length ${raw.len} for ${kind.name()}, expected ${p.sk_size}')
	}
	mut rho := [32]u8{}
	mut k_bytes := [32]u8{}
	mut tr := [64]u8{}
	for i in 0 .. 32 {
		rho[i] = raw[i]
		k_bytes[i] = raw[32 + i]
	}
	for i in 0 .. 64 {
		tr[i] = raw[64 + i]
	}

	mut off := 128
	mut s1 := []Poly{len: p.l}
	for i in 0 .. p.l {
		poly_unpack_eta_into(raw, off, p.eta, mut s1[i])!
		off += p.polyeta_packed
	}
	mut s2 := []Poly{len: p.k}
	for i in 0 .. p.k {
		poly_unpack_eta_into(raw, off, p.eta, mut s2[i])!
		off += p.polyeta_packed
	}
	mut t0 := []Poly{len: p.k}
	for i in 0 .. p.k {
		poly_unpack_t0_into(raw, off, mut t0[i])
		off += 416
	}

	mut a_hat := []Poly{len: p.k * p.l}
	expand_a_into(&rho, p, mut a_hat)
	for i in 0 .. p.l {
		ntt_inplace(mut s1[i])
	}

	// Recompute t1 and verify consistency against t0 and tr
	mut pk_raw := []u8{len: p.pk_size}
	for i in 0 .. 32 {
		pk_raw[i] = rho[i]
	}
	mut t_poly := Poly{}
	mut t1_poly := Poly{}
	for i in 0 .. p.k {
		unsafe {
			poly_pointwise_mont_into(&a_hat[i * p.l], &s1[0], mut t_poly)
			for j in 1 .. p.l {
				poly_pointwise_mont_acc(mut t_poly, &a_hat[i * p.l + j], &s1[j])
			}
		}
		poly_reduce32_inplace(mut t_poly)
		inv_ntt_tomont_inplace(mut t_poly)
		for idx in 0 .. 256 {
			t_poly[idx] += s2[i][idx]
			r1, r0 := power2_round(t_poly[idx])
			t1_poly[idx] = r1
			if r0 != t0[i][idx] {
				return error('mldsa: private key inconsistent with t0')
			}
		}
		poly_pack_t1_into(&t1_poly, mut pk_raw, 32 + i * 320)
		ntt_inplace(mut s2[i])
		ntt_inplace(mut t0[i])
	}
	unsafe {
		subtle.wipe_bytes(&t_poly[0], int(sizeof(t_poly)))
	}

	mut computed_tr := [64]u8{}
	mut h_tr := KeccakSponge{
		rate: 136
	}
	h_tr.absorb(pk_raw)
	h_tr.finalize_shake()
	h_tr.squeeze_into(mut computed_tr[..], 64)
	if subtle.constant_time_compare(computed_tr[..], tr[..]) != 1 {
		return error('mldsa: private key inconsistent with public key hash')
	}

	mut rand_seed := rand.bytes(seed_size)!
	mut seed_arr := [32]u8{}
	for i in 0 .. 32 {
		seed_arr[i] = rand_seed[i]
	}
	subtle.zeroize(mut rand_seed)

	return PrivateKey{
		kind:    kind
		p:       p
		seed:    seed_arr
		rho:     rho
		k_bytes: k_bytes
		tr:      tr
		pk_raw:  pk_raw
		a_hat:   a_hat
		s1_hat:  s1
		s2_hat:  s2
		t0_hat:  t0
	}
}

// public_key_from_bytes decodes and validates a FIPS 204 public key.
@[direct_array_access]
pub fn public_key_from_bytes(raw []u8, kind Kind) !PublicKey {
	p := kind.params()
	if raw.len != p.pk_size {
		return error('mldsa: invalid public key length ${raw.len} for ${kind.name()}, expected ${p.pk_size}')
	}
	mut rho := [32]u8{}
	for i in 0 .. 32 {
		rho[i] = raw[i]
	}
	mut a_hat := []Poly{len: p.k * p.l}
	expand_a_into(&rho, p, mut a_hat)

	mut t1_hat := []Poly{len: p.k}
	for i in 0 .. p.k {
		poly_unpack_t1_shifted_into(raw, 32 + i * 320, mut t1_hat[i])
		ntt_inplace(mut t1_hat[i])
	}

	mut tr := [64]u8{}
	mut h_tr := KeccakSponge{
		rate: 136
	}
	h_tr.absorb(raw)
	h_tr.finalize_shake()
	h_tr.squeeze_into(mut tr[..], 64)

	return PublicKey{
		kind:   kind
		p:      p
		raw:    raw.clone()
		tr:     tr
		a_hat:  a_hat
		t1_hat: t1_hat
	}
}

// kind returns the ML-DSA parameter set for this private key.
pub fn (sk &PrivateKey) kind() Kind {
	return sk.kind
}

// public_key returns the corresponding verification key.
@[direct_array_access]
pub fn (sk &PrivateKey) public_key() !PublicKey {
	if sk.zeroized {
		return error('mldsa: private key has been zeroized')
	}
	p := sk.p
	mut t1_hat := []Poly{len: p.k}
	for i in 0 .. p.k {
		poly_unpack_t1_shifted_into(sk.pk_raw, 32 + i * 320, mut t1_hat[i])
		ntt_inplace(mut t1_hat[i])
	}
	return PublicKey{
		kind:   sk.kind
		p:      p
		raw:    sk.pk_raw.clone()
		tr:     sk.tr
		a_hat:  sk.a_hat.clone()
		t1_hat: t1_hat
	}
}

// bytes returns the semi-expanded private key encoding.
// Call `mldsa.zeroize_bytes(mut b)` after serialization.
@[direct_array_access]
pub fn (sk &PrivateKey) bytes() ![]u8 {
	if sk.zeroized {
		return error('mldsa: private key has been zeroized')
	}
	p := sk.p
	mut out := []u8{len: p.sk_size}
	for i in 0 .. 32 {
		out[i] = sk.rho[i]
		out[32 + i] = sk.k_bytes[i]
	}
	for i in 0 .. 64 {
		out[64 + i] = sk.tr[i]
	}
	mut off := 128
	mut tmp := Poly{}
	// inv_ntt_tomont scales by R/256; s1_hat has factor 1, so we multiply by R^-1 before inv_ntt_tomont
	// or simply convert via montgomery_reduce(x * 1) = x * R^-1 then inv_ntt_tomont!
	for i in 0 .. p.l {
		for idx in 0 .. 256 {
			tmp[idx] = montgomery_reduce(i64(sk.s1_hat[i][idx]))
		}
		inv_ntt_tomont_inplace(mut tmp)
		poly_pack_eta_into(&tmp, p.eta, mut out, off)
		off += p.polyeta_packed
	}
	for i in 0 .. p.k {
		for idx in 0 .. 256 {
			tmp[idx] = montgomery_reduce(i64(sk.s2_hat[i][idx]))
		}
		inv_ntt_tomont_inplace(mut tmp)
		poly_pack_eta_into(&tmp, p.eta, mut out, off)
		off += p.polyeta_packed
	}
	for i in 0 .. p.k {
		for idx in 0 .. 256 {
			tmp[idx] = montgomery_reduce(i64(sk.t0_hat[i][idx]))
		}
		inv_ntt_tomont_inplace(mut tmp)
		poly_pack_t0_into(&tmp, mut out, off)
		off += 416
	}
	unsafe {
		subtle.wipe_bytes(&tmp[0], int(sizeof(tmp)))
	}
	return out
}

// seed returns the 32-byte key generation seed when the key was created via `generate` or `from_seed`.
// Call `mldsa.zeroize_bytes(mut s)` after use.
pub fn (sk &PrivateKey) seed() ![]u8 {
	if sk.zeroized {
		return error('mldsa: private key has been zeroized')
	}
	return sk.seed[..].clone()
}

// sign signs `msg` under FIPS 204 ML-DSA (or HashML-DSA when `prehash != .none`).
pub fn (sk &PrivateKey) sign(msg []u8, opts SignerOpts) ![]u8 {
	if sk.zeroized {
		return error('mldsa: private key has been zeroized')
	}
	validate_context(opts.context)!
	mut mu := [64]u8{}
	compute_mu_into(&sk.tr, msg, opts.context, opts.prehash, mut mu)
	if opts.deterministic {
		rnd := [32]u8{}
		return sk.sign_internal(&mu, &rnd)
	}
	mut rnd_slice := rand.bytes(32)!
	mut rnd := [32]u8{}
	for i in 0 .. 32 {
		rnd[i] = rnd_slice[i]
	}
	subtle.zeroize(mut rnd_slice)
	defer {
		subtle.zeroize_fixed32(mut rnd)
	}
	return sk.sign_internal(&mu, &rnd)
}

// sign_mu signs a precomputed 64-byte `mu` digest using explicit 32-byte `rnd`.
// WARNING: External `rnd` injection is intended for ACVP/KAT tests; production callers
// should use `sign`.
pub fn (sk &PrivateKey) sign_mu(mu []u8, rnd []u8) ![]u8 {
	if sk.zeroized {
		return error('mldsa: private key has been zeroized')
	}
	if mu.len != 64 {
		return error('mldsa: mu must be 64 bytes, got ${mu.len}')
	}
	if rnd.len != 32 {
		return error('mldsa: rnd must be 32 bytes, got ${rnd.len}')
	}
	mut mu_arr := [64]u8{}
	mut rnd_arr := [32]u8{}
	for i in 0 .. 64 {
		mu_arr[i] = mu[i]
	}
	for i in 0 .. 32 {
		rnd_arr[i] = rnd[i]
	}
	defer {
		subtle.zeroize_fixed32(mut rnd_arr)
	}
	return sk.sign_internal(&mu_arr, &rnd_arr)
}

// sign_internal implements FIPS 204 Algorithm 7 with 100% zero-alloc stack buffers,
// 4-way SIMD ExpandMask, and early-rejection ordering.
@[direct_array_access]
fn (sk &PrivateKey) sign_internal(mu &[64]u8, rnd &[32]u8) ![]u8 {
	p := sk.p
	k := p.k
	l := p.l
	gamma1_beta := p.gamma1_val - p.beta
	gamma2_beta := p.gamma2_val - p.beta
	ch_len := p.lambda / 4
	w1_total := k * p.polyw1_packed

	// rho'' = H(K || rnd || mu, 64)
	mut rho_pp := [64]u8{}
	mut h_nonce := KeccakSponge{
		rate: 136
	}
	h_nonce.absorb(sk.k_bytes[..])
	h_nonce.absorb(rnd[..])
	h_nonce.absorb(mu[..])
	h_nonce.finalize_shake()
	h_nonce.squeeze_into(mut rho_pp[..], 64)
	h_nonce.zeroize()

	mut y := [max_l]Poly{}
	mut y_hat := [max_l]Poly{}
	mut w := [max_k]Poly{}
	mut c_hat := Poly{}
	mut tmp := Poly{}
	mut z := [max_l]Poly{}
	mut w_cs2 := [max_k]Poly{}
	mut ct0 := Poly{}
	mut hint_pos := [96]u8{}
	mut hint_limits := [max_k]u8{}
	mut w1_buf := [max_k * 192]u8{}
	mut ch := [64]u8{}
	mut dummy := Poly{}
	mut mask_st := [25]simd.U64x4{}
	mut mask_b0 := [640]u8{}
	mut mask_b1 := [640]u8{}
	mut mask_b2 := [640]u8{}
	mut mask_b3 := [640]u8{}
	mut mask_k1 := KeccakSponge{}
	mut kappa := u16(0)

	defer {
		subtle.zeroize_fixed64(mut rho_pp)
		mask_k1.zeroize()
		unsafe {
			subtle.wipe_bytes(&y[0], int(sizeof(y)))
			subtle.wipe_bytes(&y_hat[0], int(sizeof(y_hat)))
			subtle.wipe_bytes(&tmp[0], int(sizeof(tmp)))
			subtle.wipe_bytes(&w_cs2[0], int(sizeof(w_cs2)))
			subtle.wipe_bytes(&ct0[0], int(sizeof(ct0)))
			subtle.wipe_bytes(&dummy[0], int(sizeof(dummy)))
			subtle.wipe_bytes(&mask_st[0], int(sizeof(mask_st)))
			subtle.wipe_bytes(&mask_b0[0], 640)
			subtle.wipe_bytes(&mask_b1[0], 640)
			subtle.wipe_bytes(&mask_b2[0], 640)
			subtle.wipe_bytes(&mask_b3[0], 640)
		}
	}

	for _ in 0 .. max_sign_attempts {
		// ExpandMask (4-way SIMD SHAKE-256 with hoisted scratch buffers)
		if l == 4 {
			expand_mask_x4(&rho_pp, [kappa, kappa + 1, kappa + 2, kappa + 3]!, p.gamma1_bits, mut
				mask_st, mut mask_b0, mut mask_b1, mut mask_b2, mut mask_b3, mut y[0], mut
				y[1], mut y[2], mut y[3])
			kappa += 4
		} else if l == 5 {
			expand_mask_x4(&rho_pp, [kappa, kappa + 1, kappa + 2, kappa + 3]!, p.gamma1_bits, mut
				mask_st, mut mask_b0, mut mask_b1, mut mask_b2, mut mask_b3, mut y[0], mut
				y[1], mut y[2], mut y[3])
			expand_mask_1(&rho_pp, kappa + 4, p.gamma1_bits, mut mask_k1, mut mask_b0, mut
				y[4])
			kappa += 5
		} else {
			// l == 7
			expand_mask_x4(&rho_pp, [kappa, kappa + 1, kappa + 2, kappa + 3]!, p.gamma1_bits, mut
				mask_st, mut mask_b0, mut mask_b1, mut mask_b2, mut mask_b3, mut y[0], mut
				y[1], mut y[2], mut y[3])
			expand_mask_x4(&rho_pp, [kappa + 4, kappa + 5, kappa + 6, kappa + 6]!, p.gamma1_bits, mut
				mask_st, mut mask_b0, mut mask_b1, mut mask_b2, mut mask_b3, mut y[4], mut
				y[5], mut y[6], mut dummy)
			kappa += 7
		}

		// y_hat = NTT(y)
		for i in 0 .. l {
			y_hat[i] = y[i]
			ntt_inplace(mut y_hat[i])
		}

		// w = invNTT(A_hat * y_hat), pack HighBits(w) directly without copying
		for i in 0 .. k {
			poly_pointwise_mont_into(&sk.a_hat[i * l], &y_hat[0], mut w[i])
			for j in 1 .. l {
				poly_pointwise_mont_acc(mut w[i], &sk.a_hat[i * l + j], &y_hat[j])
			}
			poly_reduce32_inplace(mut w[i])
			inv_ntt_tomont_inplace(mut w[i])
			poly_high_bits_encode_into(&w[i], p.gamma2_div, mut w1_buf[..w1_total], i * p.polyw1_packed)
		}

		// c_tilde = H(mu || w1Encode(w1), lambda/4)
		mut h_ch := KeccakSponge{
			rate: 136
		}
		h_ch.absorb(mu[..])
		h_ch.absorb(w1_buf[..w1_total])
		h_ch.finalize_shake()
		h_ch.squeeze_into(mut ch[..ch_len], ch_len)

		// c_hat = NTT(SampleInBall(c_tilde))
		sample_in_ball_into(ch[..ch_len], p.tau, mut c_hat)
		ntt_inplace(mut c_hat)

		// Check z = y + c*s1: ||z||_inf < gamma1 - beta (early reject before cs2/ct0!)
		mut reject := false
		for i in 0 .. l {
			poly_pointwise_mont_into(&c_hat, &sk.s1_hat[i], mut tmp)
			inv_ntt_tomont_inplace(mut tmp)
			poly_add_into(&y[i], &tmp, mut z[i])
			if poly_chknorm_centered(&z[i], gamma1_beta) {
				reject = true
				break
			}
		}
		if reject {
			continue
		}

		// Check r0 = LowBits(w - c*s2): ||r0||_inf < gamma2 - beta (early reject before ct0!)
		for i in 0 .. k {
			poly_pointwise_mont_into(&c_hat, &sk.s2_hat[i], mut tmp)
			inv_ntt_tomont_inplace(mut tmp)
			poly_sub_into(&w[i], &tmp, mut w_cs2[i])
			if poly_low_bits_exceed_bound(&w_cs2[i], gamma2_beta, p.gamma2_div) {
				reject = true
				break
			}
		}
		if reject {
			continue
		}

		// Check ct0 = c*t0: ||ct0||_inf < gamma2 AND MakeHint count <= omega
		mut hint_count := 0
		for i in 0 .. k {
			poly_pointwise_mont_into(&c_hat, &sk.t0_hat[i], mut ct0)
			inv_ntt_tomont_inplace(mut ct0)
			if poly_chknorm_centered(&ct0, p.gamma2_val) {
				reject = true
				break
			}
			hint_count = poly_make_hint_pack_into(&ct0, &w_cs2[i], p.gamma2_div, p.omega,
				hint_count, mut hint_pos)
			if hint_count > p.omega {
				reject = true
				break
			}
			hint_limits[i] = u8(hint_count)
		}
		if reject {
			continue
		}

		// Encode signature: c_tilde || z || h
		mut sig := []u8{len: p.sig_size}
		for i in 0 .. ch_len {
			sig[i] = ch[i]
		}
		mut off := ch_len
		if p.gamma1_bits == 17 {
			for i in 0 .. l {
				bit_pack_18_into(&z[i], mut sig, off)
				off += p.polyz_packed
			}
		} else {
			for i in 0 .. l {
				bit_pack_20_into(&z[i], mut sig, off)
				off += p.polyz_packed
			}
		}
		for i in 0 .. hint_count {
			sig[off + i] = hint_pos[i]
		}
		for i in 0 .. k {
			sig[off + p.omega + i] = hint_limits[i]
		}
		return sig
	}
	return error('mldsa: signing failed after ${max_sign_attempts} attempts')
}

// zeroize wipes the underlying private key structure (including heap-allocated NTT
// buffers) in place using volatile writes and marks the key handle as zeroized so
// further operations fail.
pub fn (mut sk PrivateKey) zeroize() {
	if sk.zeroized {
		return
	}
	subtle.zeroize_fixed32(mut sk.seed)
	subtle.zeroize_fixed32(mut sk.rho)
	subtle.zeroize_fixed32(mut sk.k_bytes)
	subtle.zeroize_fixed64(mut sk.tr)
	if sk.s1_hat.len > 0 {
		unsafe {
			subtle.wipe_bytes(&u8(sk.s1_hat.data), sk.s1_hat.len * int(sizeof(Poly)))
		}
	}
	if sk.s2_hat.len > 0 {
		unsafe {
			subtle.wipe_bytes(&u8(sk.s2_hat.data), sk.s2_hat.len * int(sizeof(Poly)))
		}
	}
	if sk.t0_hat.len > 0 {
		unsafe {
			subtle.wipe_bytes(&u8(sk.t0_hat.data), sk.t0_hat.len * int(sizeof(Poly)))
		}
	}
	sk.zeroized = true
}

// is_zeroized reports whether `zeroize` has been called on this key handle.
pub fn (sk &PrivateKey) is_zeroized() bool {
	return sk.zeroized
}

// zeroize_bytes securely wipes a serialized private key or seed byte slice.
pub fn zeroize_bytes(mut buf []u8) {
	subtle.zeroize(mut buf)
}

// kind returns the ML-DSA parameter set for this public key.
pub fn (pk &PublicKey) kind() Kind {
	return pk.kind
}

// bytes returns the encoded public key bytes.
pub fn (pk &PublicKey) bytes() []u8 {
	return pk.raw.clone()
}

// tr returns the 64-byte transcript hash H(pk).
pub fn (pk &PublicKey) tr() []u8 {
	return pk.tr[..].clone()
}

// equal compares two public keys in constant time.
pub fn (pk &PublicKey) equal(other &PublicKey) bool {
	return pk.kind == other.kind && subtle.constant_time_compare(pk.raw, other.raw) == 1
}

// verify checks a FIPS 204 signature against `msg` and `opts`, validating signature length
// and context bounds.
pub fn (pk &PublicKey) verify(msg []u8, sig []u8, opts SignerOpts) !bool {
	validate_context(opts.context)!
	if sig.len != pk.p.sig_size {
		return false
	}
	mut mu := [64]u8{}
	compute_mu_into(&pk.tr, msg, opts.context, opts.prehash, mut mu)
	return pk.verify_internal(&mu, sig)
}

// verify_mu checks a FIPS 204 signature against a precomputed 64-byte `mu` digest.
pub fn (pk &PublicKey) verify_mu(mu []u8, sig []u8) !bool {
	if mu.len != 64 {
		return error('mldsa: mu must be 64 bytes, got ${mu.len}')
	}
	if sig.len != pk.p.sig_size {
		return false
	}
	mut mu_arr := [64]u8{}
	for i in 0 .. 64 {
		mu_arr[i] = mu[i]
	}
	return pk.verify_internal(&mu_arr, sig)
}

@[direct_array_access]
fn (pk &PublicKey) verify_internal(mu &[64]u8, sig []u8) bool {
	p := pk.p
	k := p.k
	l := p.l
	ch_len := p.lambda / 4
	gamma1_beta := p.gamma1_val - p.beta
	w1_total := k * p.polyw1_packed

	ch := sig[..ch_len]
	mut off := ch_len
	mut z_hat := [max_l]Poly{}
	if p.gamma1_bits == 17 {
		for i in 0 .. l {
			bit_unpack_18_into(sig[off..off + p.polyz_packed], mut z_hat[i])
			off += p.polyz_packed
			if poly_chknorm(&z_hat[i], gamma1_beta) {
				return false
			}
			ntt_inplace(mut z_hat[i])
		}
	} else {
		for i in 0 .. l {
			bit_unpack_20_into(sig[off..off + p.polyz_packed], mut z_hat[i])
			off += p.polyz_packed
			if poly_chknorm(&z_hat[i], gamma1_beta) {
				return false
			}
			ntt_inplace(mut z_hat[i])
		}
	}

	mut h := [max_k][256]u8{}
	hint_decode_into(sig[off..], p, mut h) or { return false }

	mut c_hat := Poly{}
	sample_in_ball_into(ch, p.tau, mut c_hat)
	ntt_inplace(mut c_hat)

	mut w_hat := Poly{}
	mut w1_buf := [max_k * 192]u8{}
	for i in 0 .. k {
		poly_pointwise_mont_into(&pk.a_hat[i * l], &z_hat[0], mut w_hat)
		for j in 1 .. l {
			poly_pointwise_mont_acc(mut w_hat, &pk.a_hat[i * l + j], &z_hat[j])
		}
		poly_pointwise_mont_sub(mut w_hat, &c_hat, &pk.t1_hat[i])
		poly_reduce32_inplace(mut w_hat)
		inv_ntt_tomont_inplace(mut w_hat)
		poly_use_hint_encode_into(&w_hat, &h[i], p.gamma2_div, mut w1_buf[..w1_total],
			i * p.polyw1_packed)
	}

	mut computed_ch := [64]u8{}
	mut h_ch := KeccakSponge{
		rate: 136
	}
	h_ch.absorb(mu[..])
	h_ch.absorb(w1_buf[..w1_total])
	h_ch.finalize_shake()
	h_ch.squeeze_into(mut computed_ch[..ch_len], ch_len)

	return subtle.constant_time_compare(ch, computed_ch[..ch_len]) == 1
}
