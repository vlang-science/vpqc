module subtle

fn test_ctgrind_mark_secret_and_public() {
	mut secret := []u8{len: 32, init: 0x5a}
	public := []u8{len: 32, init: 0x5a}
	mark_secret(mut secret)
	// Under ctgrind this call must not branch on the tainted bytes. The
	// result is itself tainted, so it is intentionally not asserted.
	_ := constant_time_compare(secret, public)
	mark_public(mut secret)
	assert secret[0] == 0x5a
}
