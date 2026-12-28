module mldsa

// Signed lazy-reduction Dilithium / FIPS 204 NTT, inverse NTT, Montgomery reduction,
// and polynomial arithmetic over Z_8380417 (100% constant-time, zero heap allocations).

// Centered zeta^BitRev8(k) * 2^32 mod q in [-q/2, q/2].
const zetas_i32 = [
	i32(0),
	25847,
	-2608894,
	-518909,
	237124,
	-777960,
	-876248,
	466468,
	1826347,
	2353451,
	-359251,
	-2091905,
	3119733,
	-2884855,
	3111497,
	2680103,
	2725464,
	1024112,
	-1079900,
	3585928,
	-549488,
	-1119584,
	2619752,
	-2108549,
	-2118186,
	-3859737,
	-1399561,
	-3277672,
	1757237,
	-19422,
	4010497,
	280005,
	2706023,
	95776,
	3077325,
	3530437,
	-1661693,
	-3592148,
	-2537516,
	3915439,
	-3861115,
	-3043716,
	3574422,
	-2867647,
	3539968,
	-300467,
	2348700,
	-539299,
	-1699267,
	-1643818,
	3505694,
	-3821735,
	3507263,
	-2140649,
	-1600420,
	3699596,
	811944,
	531354,
	954230,
	3881043,
	3900724,
	-2556880,
	2071892,
	-2797779,
	-3930395,
	-1528703,
	-3677745,
	-3041255,
	-1452451,
	3475950,
	2176455,
	-1585221,
	-1257611,
	1939314,
	-4083598,
	-1000202,
	-3190144,
	-3157330,
	-3632928,
	126922,
	3412210,
	-983419,
	2147896,
	2715295,
	-2967645,
	-3693493,
	-411027,
	-2477047,
	-671102,
	-1228525,
	-22981,
	-1308169,
	-381987,
	1349076,
	1852771,
	-1430430,
	-3343383,
	264944,
	508951,
	3097992,
	44288,
	-1100098,
	904516,
	3958618,
	-3724342,
	-8578,
	1653064,
	-3249728,
	2389356,
	-210977,
	759969,
	-1316856,
	189548,
	-3553272,
	3159746,
	-1851402,
	-2409325,
	-177440,
	1315589,
	1341330,
	1285669,
	-1584928,
	-812732,
	-1439742,
	-3019102,
	-3881060,
	-3628969,
	3839961,
	2091667,
	3407706,
	2316500,
	3817976,
	-3342478,
	2244091,
	-2446433,
	-3562462,
	266997,
	2434439,
	-1235728,
	3513181,
	-3520352,
	-3759364,
	-1197226,
	-3193378,
	900702,
	1859098,
	909542,
	819034,
	495491,
	-1613174,
	-43260,
	-522500,
	-655327,
	-3122442,
	2031748,
	3207046,
	-3556995,
	-525098,
	-768622,
	-3595838,
	342297,
	286988,
	-2437823,
	4108315,
	3437287,
	-3342277,
	1735879,
	203044,
	2842341,
	2691481,
	-2590150,
	1265009,
	4055324,
	1247620,
	2486353,
	1595974,
	-3767016,
	1250494,
	2635921,
	-3548272,
	-2994039,
	1869119,
	1903435,
	-1050970,
	-1333058,
	1237275,
	-3318210,
	-1430225,
	-451100,
	1312455,
	3306115,
	-1962642,
	-1279661,
	1917081,
	-2546312,
	-1374803,
	1500165,
	777191,
	2235880,
	3406031,
	-542412,
	-2831860,
	-1671176,
	-1846953,
	-2584293,
	-3724270,
	594136,
	-3776993,
	-2013608,
	2432395,
	2454455,
	-164721,
	1957272,
	3369112,
	185531,
	-1207385,
	-3183426,
	162844,
	1616392,
	3014001,
	810149,
	1652634,
	-3694233,
	-1799107,
	-3038916,
	3523897,
	3866901,
	269760,
	2213111,
	-975884,
	1717735,
	472078,
	-426683,
	1723600,
	-1803090,
	1910376,
	-1667432,
	-1104333,
	-260646,
	-3833893,
	-2939036,
	-2235985,
	-420899,
	-2286327,
	183443,
	-976891,
	1612842,
	-3545687,
	-554416,
	3919660,
	-48306,
	-1362209,
	3937738,
	1400424,
	-846154,
	1976782,
]!

const inv_ntt_f = i32(41978) // R^2 / 256 mod q

// montgomery_reduce computes a * 2^(-32) mod q in (-q, q) in constant time.
@[inline; noalloc]
fn montgomery_reduce(a i64) i32 {
	t := i32(a) * qinv
	return i32((a - i64(t) * i64(q)) >> 32)
}

// reduce32 reduces a <= 2^31 - 2^22 - 1 into (-q, q) in constant time.
@[inline; noalloc]
fn reduce32(a i32) i32 {
	t := (a + i32(4194304)) >> 23
	return a - t * q
}

// caddq adds q if a is negative, mapping (-q, q) -> [0, q - 1] branchlessly.
@[inline; noalloc]
fn caddq(a i32) i32 {
	return a + ((a >> 31) & q)
}

// freeze maps any |a| <= 2^30 to its canonical representative in [0, q - 1] branchlessly.
@[inline; noalloc]
fn freeze(a i32) i32 {
	return caddq(reduce32(a))
}

// center_q maps any |a| <= 2^30 to its centered representative in [-(q-1)/2, (q-1)/2] branchlessly.
@[inline; noalloc]
fn center_q(a_in i32) i32 {
	a := freeze(a_in)
	return a - ((((q - 1) / 2 - a) >> 31) & q)
}

// ntt_inplace computes the forward FIPS 204 NTT in place with lazy signed reductions.
@[direct_array_access; noalloc]
fn ntt_inplace(mut a [256]i32) {
	mut k := 0
	mut length := 128
	for length >= 8 {
		mut start := 0
		for start < 256 {
			k++
			zeta := i64(zetas_i32[k])
			for j := start; j < start + length; j++ {
				t := montgomery_reduce(zeta * i64(a[j + length]))
				a[j + length] = a[j] - t
				a[j] = a[j] + t
			}
			start += 2 * length
		}
		length >>= 1
	}
	// length == 4
	for start := 0; start < 256; start += 8 {
		k++
		zeta := i64(zetas_i32[k])
		for j in 0 .. 4 {
			t := montgomery_reduce(zeta * i64(a[start + 4 + j]))
			a[start + 4 + j] = a[start + j] - t
			a[start + j] = a[start + j] + t
		}
	}
	// length == 2
	for start := 0; start < 256; start += 4 {
		k++
		zeta := i64(zetas_i32[k])
		t0 := montgomery_reduce(zeta * i64(a[start + 2]))
		a[start + 2] = a[start] - t0
		a[start] = a[start] + t0

		t1 := montgomery_reduce(zeta * i64(a[start + 3]))
		a[start + 3] = a[start + 1] - t1
		a[start + 1] = a[start + 1] + t1
	}
	// length == 1
	for start := 0; start < 256; start += 2 {
		k++
		zeta := i64(zetas_i32[k])
		t0 := montgomery_reduce(zeta * i64(a[start + 1]))
		a[start + 1] = a[start] - t0
		a[start] = a[start] + t0
	}
}

// inv_ntt_tomont_inplace computes the inverse FIPS 204 NTT in place and multiplies
// by R^2/256 mod q so that inv_ntt_tomont(pointwise_mont(NTT(a), NTT(b))) == a * b.
@[direct_array_access; noalloc]
fn inv_ntt_tomont_inplace(mut a [256]i32) {
	mut k := 256
	// length == 1
	for start := 0; start < 256; start += 2 {
		k--
		zeta := i64(-zetas_i32[k])
		t := a[start]
		a[start] = t + a[start + 1]
		a[start + 1] = montgomery_reduce(zeta * i64(t - a[start + 1]))
	}
	// length == 2
	for start := 0; start < 256; start += 4 {
		k--
		zeta := i64(-zetas_i32[k])
		t0 := a[start]
		a[start] = t0 + a[start + 2]
		a[start + 2] = montgomery_reduce(zeta * i64(t0 - a[start + 2]))

		t1 := a[start + 1]
		a[start + 1] = t1 + a[start + 3]
		a[start + 3] = montgomery_reduce(zeta * i64(t1 - a[start + 3]))
	}
	// length == 4
	for start := 0; start < 256; start += 8 {
		k--
		zeta := i64(-zetas_i32[k])
		for j in 0 .. 4 {
			t := a[start + j]
			a[start + j] = t + a[start + 4 + j]
			a[start + 4 + j] = montgomery_reduce(zeta * i64(t - a[start + 4 + j]))
		}
	}
	mut length := 8
	for length < 256 {
		mut start := 0
		for start < 256 {
			k--
			zeta := i64(-zetas_i32[k])
			for j := start; j < start + length; j++ {
				t := a[j]
				a[j] = t + a[j + length]
				a[j + length] = montgomery_reduce(zeta * i64(t - a[j + length]))
			}
			start += 2 * length
		}
		length <<= 1
	}
	for i in 0 .. 256 {
		a[i] = montgomery_reduce(i64(inv_ntt_f) * i64(a[i]))
	}
}

@[direct_array_access; noalloc]
fn poly_pointwise_mont_into(a &[256]i32, b &[256]i32, mut out [256]i32) {
	for i in 0 .. 256 {
		out[i] = montgomery_reduce(i64(a[i]) * i64(b[i]))
	}
}

@[direct_array_access; noalloc]
fn poly_pointwise_mont_acc(mut acc [256]i32, a &[256]i32, b &[256]i32) {
	for i in 0 .. 256 {
		acc[i] = acc[i] + montgomery_reduce(i64(a[i]) * i64(b[i]))
	}
}

@[direct_array_access; noalloc]
fn poly_pointwise_mont_sub(mut acc [256]i32, a &[256]i32, b &[256]i32) {
	for i in 0 .. 256 {
		acc[i] = acc[i] - montgomery_reduce(i64(a[i]) * i64(b[i]))
	}
}

@[direct_array_access; noalloc]
fn poly_reduce32_inplace(mut a [256]i32) {
	for i in 0 .. 256 {
		a[i] = reduce32(a[i])
	}
}

@[direct_array_access; noalloc]
fn poly_add_into(a &[256]i32, b &[256]i32, mut out [256]i32) {
	for i in 0 .. 256 {
		out[i] = a[i] + b[i]
	}
}

@[direct_array_access; noalloc]
fn poly_sub_into(a &[256]i32, b &[256]i32, mut out [256]i32) {
	for i in 0 .. 256 {
		out[i] = a[i] - b[i]
	}
}

// poly_chknorm_centered checks centered coefficients already in [-(q-1)/2, (q-1)/2].
@[direct_array_access; noalloc]
fn poly_chknorm_centered(a &[256]i32, bound i32) bool {
	mut fail := i32(0)
	for i in 0 .. 256 {
		c := a[i]
		mask := c >> 31
		abs_c := (c ^ mask) - mask
		fail = fail | ((bound - 1 - abs_c) >> 31)
	}
	return fail != 0
}

// poly_chknorm returns true iff any coefficient has centered infinity norm >= bound.
// Scans all 256 coefficients branchlessly before returning.
@[direct_array_access; noalloc]
fn poly_chknorm(a &[256]i32, bound i32) bool {
	mut fail := i32(0)
	for i in 0 .. 256 {
		c := center_q(a[i])
		mask := c >> 31
		abs_c := (c ^ mask) - mask
		fail = fail | ((bound - 1 - abs_c) >> 31)
	}
	return fail != 0
}
