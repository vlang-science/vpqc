module subtle

import crypto.subtle as stdsubtle

// wipe_bytes overwrites `len` bytes starting at `ptr` with zeros using volatile writes
// via `crypto.subtle.secure_zero_memory` to prevent dead-store elimination.
@[unsafe]
pub fn wipe_bytes(ptr voidptr, len int) {
	if ptr == unsafe { nil } || len <= 0 {
		return
	}
	unsafe {
		stdsubtle.secure_zero_memory(ptr, len)
	}
}

// zeroize overwrites every byte of `buf` with zero using volatile writes via
// `crypto.subtle.secure_zero` so optimizing compilers cannot elide the wipe via
// dead-store elimination.
pub fn zeroize(mut buf []u8) {
	if buf.len == 0 {
		return
	}
	stdsubtle.secure_zero(mut buf)
}

// zeroize_i16 overwrites every element of `buf` with zero using volatile writes
// via `crypto.subtle.secure_zero_memory`.
pub fn zeroize_i16(mut buf []i16) {
	if buf.len == 0 {
		return
	}
	unsafe {
		stdsubtle.secure_zero_memory(buf.data, buf.len * int(sizeof(i16)))
	}
}

// zeroize_fixed32 overwrites a 32-byte fixed array with zeros using volatile writes.
pub fn zeroize_fixed32(mut buf [32]u8) {
	unsafe {
		stdsubtle.secure_zero_memory(&buf[0], 32)
	}
}

// zeroize_fixed64 overwrites a 64-byte fixed array with zeros using volatile writes.
pub fn zeroize_fixed64(mut buf [64]u8) {
	unsafe {
		stdsubtle.secure_zero_memory(&buf[0], 64)
	}
}

// constant_time_byte_eq returns 1 when x == y and 0 otherwise, without secret-dependent branches.
pub fn constant_time_byte_eq(x u8, y u8) int {
	return stdsubtle.constant_time_byte_eq(x, y)
}

// constant_time_eq returns 1 when x == y and 0 otherwise, without secret-dependent branches.
pub fn constant_time_eq(x int, y int) int {
	return stdsubtle.constant_time_eq(x, y)
}

// constant_time_select returns x when v == 1 and y when v == 0.
// Behavior is undefined if v is any value other than 0 or 1.
pub fn constant_time_select(v int, x int, y int) int {
	return stdsubtle.constant_time_select(v, x, y)
}

// constant_time_select_u8 returns x when v == 1 and y when v == 0.
// Behavior is undefined if v is any value other than 0 or 1.
pub fn constant_time_select_u8(v int, x u8, y u8) u8 {
	mask := u8(-(v & 1))
	return (x & mask) | (y & ~mask)
}

// constant_time_compare returns 1 when x and y have identical length and contents, and 0 otherwise.
// Execution time depends only on lengths, not on byte contents.
pub fn constant_time_compare(x []u8, y []u8) int {
	return stdsubtle.constant_time_compare(x, y)
}

// constant_time_copy copies y into x when v == 1 and leaves x unchanged when v == 0.
// Panics if x and y have different lengths.
pub fn constant_time_copy(v int, mut x []u8, y []u8) {
	stdsubtle.constant_time_copy(v, mut x, y)
}

// constant_time_less_or_eq returns 1 when x <= y and 0 otherwise (valid for 0 <= x, y <= 2^31 - 1).
pub fn constant_time_less_or_eq(x int, y int) int {
	return stdsubtle.constant_time_less_or_eq(x, y)
}

// constant_time_is_zero returns 1 if every byte in `buf` is zero, and 0 otherwise,
// scanning the entire slice without early exit.
pub fn constant_time_is_zero(buf []u8) int {
	mut acc := u8(0)
	for b in buf {
		acc |= b
	}
	return stdsubtle.constant_time_byte_eq(acc, 0)
}
