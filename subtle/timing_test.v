module subtle

import math
import time

struct TimingStats {
mut:
	n    f64
	mean f64
	m2   f64
}

fn (mut s TimingStats) push(x f64) {
	s.n += 1.0
	delta := x - s.mean
	s.mean += delta / s.n
	delta2 := x - s.mean
	s.m2 += delta * delta2
}

fn (s &TimingStats) variance() f64 {
	if s.n < 2.0 {
		return 0.0
	}
	return s.m2 / (s.n - 1.0)
}

fn welch_t_test(a []f64, b []f64) f64 {
	// Trim top 10% slowest samples per class (dudect-style outlier cropping) to filter
	// OS preemption / scheduler jitter while preserving true data-dependent timing skew.
	mut sa := a.clone()
	mut sb := b.clone()
	sa.sort()
	sb.sort()
	keep_a := (sa.len * 9) / 10
	keep_b := (sb.len * 9) / 10

	mut stat_a := TimingStats{}
	mut stat_b := TimingStats{}
	for i in 0 .. keep_a {
		stat_a.push(sa[i])
	}
	for i in 0 .. keep_b {
		stat_b.push(sb[i])
	}

	denom := math.sqrt(stat_a.variance() / stat_a.n + stat_b.variance() / stat_b.n)
	if denom <= 1e-12 {
		return 0.0
	}
	return (stat_a.mean - stat_b.mean) / denom
}

@[inline]
fn next_prng(state u64) u64 {
	mut x := state
	x ^= x << 13
	x ^= x >> 7
	x ^= x << 17
	return x
}

fn test_dudect_welch_constant_time_compare() {
	n_samples := 1200
	batch := 128
	buf_len := 1024
	a := []u8{len: buf_len, init: u8((index * 37 + 11) & 0xff)}
	b_eq := a.clone()
	mut b_diff := a.clone()
	b_diff[0] ^= 0xff

	// Warmup
	mut sink := 0
	for _ in 0 .. 200 {
		sink ^= constant_time_compare(a, b_eq)
		sink ^= constant_time_compare(a, b_diff)
	}

	mut samples_eq := []f64{cap: n_samples}
	mut samples_diff := []f64{cap: n_samples}
	mut rng := u64(0x9e3779b97f4a7c15)

	for samples_eq.len < n_samples || samples_diff.len < n_samples {
		cls := if samples_eq.len >= n_samples {
			1
		} else if samples_diff.len >= n_samples {
			0
		} else {
			rng = next_prng(rng)
			int(rng & 1)
		}

		b_ptr := if cls == 0 { b_eq } else { b_diff }
		t0 := time.sys_mono_now()
		for _ in 0 .. batch {
			sink ^= constant_time_compare(a, b_ptr)
		}
		dt := f64(time.sys_mono_now() - t0)
		if cls == 0 {
			samples_eq << dt
		} else {
			samples_diff << dt
		}
	}

	assert sink >= -1 // prevent dead-code elimination
	t_val := math.abs(welch_t_test(samples_eq, samples_diff))
	assert t_val < 10.0, 'constant_time_compare showed unexpected Welch t-statistic: ${t_val}'
}

fn test_dudect_welch_constant_time_select_and_barrett() {
	n_samples := 1200
	batch := 256
	mut rng := u64(0x517cc1b727220a95)
	mut sink := u64(0)

	// 1. constant_time_select(0 vs 1)
	mut sel0 := []f64{cap: n_samples}
	mut sel1 := []f64{cap: n_samples}
	for sel0.len < n_samples || sel1.len < n_samples {
		cls := if sel0.len >= n_samples {
			1
		} else if sel1.len >= n_samples {
			0
		} else {
			rng = next_prng(rng)
			int(rng & 1)
		}
		v_sel := if cls == 0 { 0 } else { 1 }
		t0 := time.sys_mono_now()
		mut acc := 0
		for i in 0 .. batch {
			acc ^= constant_time_select(v_sel, i + 1000, i + 2000)
		}
		dt := f64(time.sys_mono_now() - t0)
		sink ^= u64(acc)
		if cls == 0 {
			sel0 << dt
		} else {
			sel1 << dt
		}
	}
	t_sel := math.abs(welch_t_test(sel0, sel1))
	assert t_sel < 10.0, 'constant_time_select showed unexpected Welch t-statistic: ${t_sel}'

	// 2. Barrett constant-time reduction ((x * 20642679) >> 36) across x < 3329 vs x >= 3329
	// Precompute inputs outside the timed loop so only Barrett arithmetic is measured.
	mut in_lt := []u64{len: batch}
	mut in_ge := []u64{len: batch}
	for i in 0 .. batch {
		in_lt[i] = u64((i * 13) % 3329)
		in_ge[i] = u64(3329 + (i % 767))
	}
	mut bar0 := []f64{cap: n_samples}
	mut bar1 := []f64{cap: n_samples}
	for bar0.len < n_samples || bar1.len < n_samples {
		cls := if bar0.len >= n_samples {
			1
		} else if bar1.len >= n_samples {
			0
		} else {
			rng = next_prng(rng)
			int(rng & 1)
		}
		arr := if cls == 0 { in_lt } else { in_ge }
		t0 := time.sys_mono_now()
		mut acc := u64(0)
		for i in 0 .. batch {
			x := arr[i]
			q_hat := (x * u64(20642679)) >> 36
			acc ^= x - q_hat * u64(3329)
		}
		dt := f64(time.sys_mono_now() - t0)
		sink ^= acc
		if cls == 0 {
			bar0 << dt
		} else {
			bar1 << dt
		}
	}
	assert sink != max_u64
	t_bar := math.abs(welch_t_test(bar0, bar1))
	assert t_bar < 10.0, 'Barrett reduction showed unexpected Welch t-statistic: ${t_bar}'
}
