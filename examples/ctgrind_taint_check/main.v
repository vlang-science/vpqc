import os
import vpqc.subtle

// ctgrind_taint_check demonstrates secret tainting for Valgrind memcheck.
// Build with `-d ctgrind` and run under valgrind:
//
//   v -d ctgrind -o /tmp/ctgrind_probe examples/ctgrind_taint_check/
//   valgrind --error-exitcode=1 --quiet /tmp/ctgrind_probe
//
// The `negative-control` argument adds a deliberately secret-dependent
// branch, which Valgrind must report.
fn main() {
	mut secret := []u8{len: 32, init: 0x5a}
	public := []u8{len: 32, init: 0x5a}
	subtle.mark_secret(mut secret)
	// Constant-time comparison: no branch depends on the tainted bytes.
	_ := subtle.constant_time_compare(secret, public)
	if os.args.len > 1 && os.args[1] == 'negative-control' {
		// Intentionally non-constant-time: Valgrind memcheck must flag this.
		if secret[0] > 0 {
			println('secret-dependent branch taken')
		}
	}
	subtle.mark_public(mut secret)
}
