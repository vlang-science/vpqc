module subtle

#include <valgrind/memcheck.h>

fn C.VALGRIND_MAKE_MEM_UNDEFINED(addr voidptr, len uint) int
fn C.VALGRIND_MAKE_MEM_DEFINED(addr voidptr, len uint) int

// mark_secret marks every byte of `buf` as secret (undefined) for ctgrind
// taint tracking. Valgrind memcheck then reports any branch or memory access
// that depends on them. Only available with `-d ctgrind`.
pub fn mark_secret(mut buf []u8) {
	if buf.len == 0 {
		return
	}
	unsafe {
		C.VALGRIND_MAKE_MEM_UNDEFINED(&buf[0], uint(buf.len))
	}
}

// mark_public marks every byte of `buf` as public (defined) again, ending
// ctgrind taint tracking for them. Only available with `-d ctgrind`.
pub fn mark_public(mut buf []u8) {
	if buf.len == 0 {
		return
	}
	unsafe {
		C.VALGRIND_MAKE_MEM_DEFINED(&buf[0], uint(buf.len))
	}
}
