module subtle

// mark_secret is a no-op without `-d ctgrind`; see ctgrind_d_ctgrind.v.
pub fn mark_secret(mut buf []u8) {
	_ = buf
}

// mark_public is a no-op without `-d ctgrind`; see ctgrind_d_ctgrind.v.
pub fn mark_public(mut buf []u8) {
	_ = buf
}
