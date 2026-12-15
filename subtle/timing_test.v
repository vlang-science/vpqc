module subtle

import math
import time

// Methodology
// -----------
// These are dudect-style Welch t-tests (Reparaz, Balasch, Verbauwhede, DATE 2017):
//
// - Two classes are measured: a baseline input and an input that differs by the
//   property under test. Class order is randomized by an xorshift PRNG so slow
//   drift (frequency scaling, background load) hits both classes on average
//   instead of being attributed to one of them.
// - A sample times a batch of operations, not a single call, so timer overhead
//   is amortized and the effect being hunted is not swamped by it.
// - For constant_time_compare both classes compare the *same two allocations*:
//   the differing byte is flipped in place with `b[flip_at] ^= mask` before the
//   timed batch and restored after it (mask is 0x00 for the equal class and 0xff
//   for the differing class, so both classes perform the same read-modify-write
//   on the same cache line). Earlier versions compared `a` against two different
//   clones, which let address/cache-alignment effects masquerade as data
//   dependence.
// - Raw samples are heavy-tailed: OS preemption adds a fat right tail that
//   inflates the variance and can hide (or invent) a difference. Following
//   dudect, the pooled samples are sorted and the Welch test is repeated keeping
//   only the fastest x% of the pooled measurements, for a ladder of x. The
//   reported statistic is max |t| over the uncropped test and all crops.
// - Threshold: |t| < 10.0 passes. Dudect reads t > 10 as "probably not constant
//   time" and t > 500 as "definitely". The threshold is NOT relaxed here: taking
//   the max over crops makes the gate more sensitive, not less.
//
// Required isolation for a trustworthy verdict
// --------------------------------------------
// A timing gate is only meaningful on an otherwise idle, frequency-stable core:
//
//   Linux:   cpupower frequency-set -g performance
//            taskset -c 3 v test subtle
//   Windows: powercfg /setactive SCHEME_MIN          (High performance)
//            start /affinity 8 /wait v.exe test subtle
//
// Do not read a failure on a shared/loaded machine, a VM, or a laptop on battery
// as a leak without re-running pinned to one core with the performance governor.
//
// Expected false-positive behaviour
// ---------------------------------
// With no data dependence, |t| is approximately a standard normal draw when
// samples are i.i.d. and light-tailed: P(|t| > 4.5) is ~7e-6 per test and
// P(|t| > 10) is ~1e-23, so crossing 10 by chance is practically impossible.
// Real timing samples are neither independent nor light-tailed, and the max over
// several crops multiplies the chance of a tail excursion, so values in the
// 4.5..10 band are expected occasionally on a noisy workstation and mean
// "suspicious, re-measure under isolation", not "leak". A failure at >= 10 that
// repeats under the isolation above is a genuine finding.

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

// welch_t computes the Welch t-statistic for two samples without any cropping.
// The variance is accumulated with Welford's method for numerical stability.
fn welch_t(a []f64, b []f64) f64 {
	mut sa := TimingStats{}
	mut sb := TimingStats{}
	for x in a {
		sa.push(x)
	}
	for x in b {
		sb.push(x)
	}
	if sa.n < 2.0 || sb.n < 2.0 {
		return 0.0
	}
	denom := math.sqrt(sa.variance() / sa.n + sb.variance() / sb.n)
	if denom <= 1e-12 {
		return 0.0
	}
	return (sa.mean - sb.mean) / denom
}

// Fractions of the pooled samples kept (fastest first) for the cropped tests.
// This mirrors dudect's exponential percentile ladder scaled down to the sample
// count this suite can afford.
const timing_crop_fractions = [0.99, 0.9, 0.75, 0.5, 0.25, 0.1]

struct MaxTResult {
	t             f64
	keep_fraction f64
}

// max_welch_t returns the largest |Welch t| over the uncropped samples and over
// one-sided crops that keep the fastest `fraction` of the pooled samples
// (dudect-style: the threshold is an absolute time taken from the pooled data,
// so a slow outlier is dropped from both classes alike).
fn max_welch_t(a []f64, b []f64) MaxTResult {
	mut pooled := []f64{cap: a.len + b.len}
	pooled << a
	pooled << b
	pooled.sort()

	mut best := MaxTResult{
		t:             math.abs(welch_t(a, b))
		keep_fraction: 1.0
	}
	for fraction in timing_crop_fractions {
		keep := int(f64(pooled.len) * fraction)
		if keep < 128 {
			continue
		}
		threshold := pooled[keep - 1]
		mut ca := []f64{cap: a.len}
		mut cb := []f64{cap: b.len}
		for x in a {
			if x <= threshold {
				ca << x
			}
		}
		for x in b {
			if x <= threshold {
				cb << x
			}
		}
		if ca.len < 32 || cb.len < 32 {
			continue
		}
		t := math.abs(welch_t(ca, cb))
		if t > best.t {
			best = MaxTResult{
				t:             t
				keep_fraction: fraction
			}
		}
	}
	return best
}

@[inline]
fn next_prng(state u64) u64 {
	mut x := state
	x ^= x << 13
	x ^= x >> 7
	x ^= x << 17
	return x
}

// Samples per class. Dudect refuses to draw conclusions from fewer than 10k
// measurements in total; 6000 per class gives 12k per measurement and still
// keeps the whole file well under a minute on a normal workstation.
const timing_samples = 6000

fn test_dudect_welch_constant_time_compare() {
	batch := 128
	buf_len := 1024
	a := []u8{len: buf_len, init: u8((index * 37 + 11) & 0xff)}
	mut b := a.clone()

	// Warm up caches, branch predictors and the timer.
	mut sink := 0
	for _ in 0 .. 200 {
		sink ^= constant_time_compare(a, b)
	}

	mut samples_eq := []f64{cap: timing_samples}
	mut samples_diff := []f64{cap: timing_samples}
	mut rng := u64(0x9e3779b97f4a7c15)
	flip_at := 0
	for samples_eq.len < timing_samples || samples_diff.len < timing_samples {
		cls := if samples_eq.len >= timing_samples {
			1
		} else if samples_diff.len >= timing_samples {
			0
		} else {
			rng = next_prng(rng)
			int(rng & 1)
		}
		// Same buffer, same store, same cache line for both classes: only the
		// byte value seen by constant_time_compare differs.
		mask := u8(if cls == 0 { 0x00 } else { 0xff })
		b[flip_at] ^= mask
		t0 := time.sys_mono_now()
		for _ in 0 .. batch {
			sink ^= constant_time_compare(a, b)
		}
		dt := f64(time.sys_mono_now() - t0)
		b[flip_at] ^= mask
		if cls == 0 {
			samples_eq << dt
		} else {
			samples_diff << dt
		}
	}

	assert sink >= -1 // keep the compiler from eliminating the measured work
	assert constant_time_compare(a, b) == 1 // the flip was restored
	res := max_welch_t(samples_eq, samples_diff)
	assert res.t < 10.0, 'constant_time_compare showed unexpected Welch t-statistic: ${res.t} (max over crops, keep fraction ${res.keep_fraction})'
}

fn test_dudect_welch_constant_time_select_and_barrett() {
	batch := 256
	mut rng := u64(0x517cc1b727220a95)
	mut sink := u64(0)

	// 1. constant_time_select(0 vs 1)
	mut sel0 := []f64{cap: timing_samples}
	mut sel1 := []f64{cap: timing_samples}
	for sel0.len < timing_samples || sel1.len < timing_samples {
		cls := if sel0.len >= timing_samples {
			1
		} else if sel1.len >= timing_samples {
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
	res_sel := max_welch_t(sel0, sel1)
	assert res_sel.t < 10.0, 'constant_time_select showed unexpected Welch t-statistic: ${res_sel.t} (max over crops, keep fraction ${res_sel.keep_fraction})'

	// 2. Barrett constant-time reduction ((x * 20642679) >> 36) across x < 3329 vs x >= 3329
	// Precompute inputs outside the timed loop so only Barrett arithmetic is measured.
	mut in_lt := []u64{len: batch}
	mut in_ge := []u64{len: batch}
	for i in 0 .. batch {
		in_lt[i] = u64((i * 13) % 3329)
		in_ge[i] = u64(3329 + (i % 767))
	}
	mut bar0 := []f64{cap: timing_samples}
	mut bar1 := []f64{cap: timing_samples}
	for bar0.len < timing_samples || bar1.len < timing_samples {
		cls := if bar0.len >= timing_samples {
			1
		} else if bar1.len >= timing_samples {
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
	res_bar := max_welch_t(bar0, bar1)
	assert res_bar.t < 10.0, 'Barrett reduction showed unexpected Welch t-statistic: ${res_bar.t} (max over crops, keep fraction ${res_bar.keep_fraction})'
}

// leaky_compare is a deliberately data-dependent early-exit comparison, used to
// prove that the measurement pipeline above still detects a real timing leak.
fn leaky_compare(x []u8, y []u8) int {
	for i in 0 .. x.len {
		if x[i] != y[i] {
			return 0
		}
	}
	return 1
}

fn test_dudect_welch_detects_deliberate_leak() {
	// Positive control: if this fails, the harness (sampling, cropping or
	// statistics) is broken and the passing constant-time assertions above are
	// meaningless.
	n := 800
	batch := 64
	buf_len := 1024
	a := []u8{len: buf_len, init: u8((index * 5 + 3) & 0xff)}
	mut b := a.clone()

	mut sink := 0
	for _ in 0 .. 100 {
		sink ^= leaky_compare(a, b)
	}

	mut samples_eq := []f64{cap: n}
	mut samples_diff := []f64{cap: n}
	mut rng := u64(0x2545f4914f6cdd1d)
	for samples_eq.len < n || samples_diff.len < n {
		cls := if samples_eq.len >= n {
			1
		} else if samples_diff.len >= n {
			0
		} else {
			rng = next_prng(rng)
			int(rng & 1)
		}
		mask := u8(if cls == 0 { 0x00 } else { 0xff })
		b[0] ^= mask
		t0 := time.sys_mono_now()
		for _ in 0 .. batch {
			sink ^= leaky_compare(a, b)
		}
		dt := f64(time.sys_mono_now() - t0)
		b[0] ^= mask
		if cls == 0 {
			samples_eq << dt
		} else {
			samples_diff << dt
		}
	}

	assert sink >= -1
	res := max_welch_t(samples_eq, samples_diff)
	assert res.t > 10.0, 'the deliberate early-exit leak was not detected (max |t| = ${res.t}); the timing harness is broken'
}
