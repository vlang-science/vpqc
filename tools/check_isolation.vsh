#!/usr/bin/env -S v run

// Enforce strict cryptographic isolation for vpqc (ADR-001 / ADR-004).
//
// Verifies:
// 1. `v.mod` declares `dependencies: []`.
// 2. Zero V files import `vsl`, `vtl`, or `vql` (or any submodule thereof).
// 3. `x.crypto.slhdsa` is imported ONLY in `slhdsa/slhdsa_d_vpqc_slhdsa_openssl.v`.
// 4. No `#flag` links `-lcrypto` anywhere in `vpqc`.
import os

const forbidden_modules = ['vsl', 'vtl', 'vql']
const allowed_slhdsa_file = 'slhdsa/slhdsa_d_vpqc_slhdsa_openssl.v'

fn extract_vmod_dependencies(vmod_text string) ?string {
	mut pos := 0
	for {
		idx := vmod_text.index_after_('dependencies', pos)
		if idx < 0 {
			return none
		}
		after_key := vmod_text[idx + 'dependencies'.len..].trim_left(' \t\r\n')
		if !after_key.starts_with(':') {
			pos = idx + 'dependencies'.len
			continue
		}
		after_colon := after_key[1..].trim_left(' \t\r\n')
		if !after_colon.starts_with('[') {
			return none
		}
		close_idx := after_colon.index_(']')
		if close_idx < 0 {
			return none
		}
		return after_colon[1..close_idx].trim_space()
	}
	return none
}

fn extract_import_module(line string) ?string {
	trimmed := line.trim_left(' \t')
	if !trimmed.starts_with('import ') {
		return none
	}
	rest := trimmed[7..].trim_left(' \t')
	if rest.len == 0 {
		return none
	}
	mut end := 0
	for end < rest.len {
		ch := rest[end]
		if (ch >= `a` && ch <= `z`) || (ch >= `A` && ch <= `Z`)
			|| (ch >= `0` && ch <= `9`) || ch == `_` || ch == `.` {
			end++
		} else {
			break
		}
	}
	if end == 0 {
		return none
	}
	return rest[..end]
}

fn collect_v_files(root string, dir string, mut out []string) {
	entries := os.ls(dir) or { return }
	for entry in entries {
		if entry == '.git' {
			continue
		}
		full := os.join_path(dir, entry)
		if os.is_dir(full) {
			collect_v_files(root, full, mut out)
		} else if entry.ends_with('.v') {
			out << full.replace(root + os.path_separator, '').replace('\\', '/')
		}
	}
}

fn check_repo(root string) []string {
	mut violations := []string{}

	vmod_path := os.join_path(root, 'v.mod')
	if !os.exists(vmod_path) {
		violations << 'v.mod is missing'
	} else {
		vmod_text := os.read_file(vmod_path) or { '' }
		if inner := extract_vmod_dependencies(vmod_text) {
			if inner.len > 0 {
				violations << 'v.mod must declare `dependencies: []`, found `dependencies: [${inner}]`'
			}
		} else {
			violations << 'v.mod must declare `dependencies: []`'
		}
	}

	mut vfiles := []string{}
	collect_v_files(root, root, mut vfiles)
	vfiles.sort()

	for rel in vfiles {
		content := os.read_file(os.join_path(root, rel)) or { continue }
		lines := content.split_into_lines()
		for idx, line in lines {
			lineno := idx + 1
			stripped := line.trim_space()
			if stripped.starts_with('#flag') && stripped.contains('-lcrypto') {
				violations << '${rel}:${lineno}: direct `#flag -lcrypto` is forbidden in vpqc'
			}
			mod := extract_import_module(line) or { continue }
			top := mod.all_before('.')
			if top in forbidden_modules {
				violations << '${rel}:${lineno}: forbidden dependency import `${mod}` (vpqc must remain isolated from vsl/vtl/vql)'
			}
			if mod == 'x.crypto.slhdsa' && rel != allowed_slhdsa_file {
				violations << '${rel}:${lineno}: `import x.crypto.slhdsa` is allowed ONLY in `${allowed_slhdsa_file}`'
			}
		}
	}

	return violations
}

fn print_help() {
	println('Usage: check_isolation.vsh [--root PATH]')
	println('')
	println('Enforce strict cryptographic isolation for vpqc (ADR-001 / ADR-004).')
	println('')
	println('Options:')
	println('  --root PATH   repository root (default: .)')
	println('  -h, --help    show this help message and exit')
}

fn main() {
	mut root_arg := '.'
	args := os.args[1..]
	mut i := 0
	for i < args.len {
		arg := args[i]
		if arg == '-h' || arg == '--help' {
			print_help()
			exit(0)
		} else if arg == '--root' {
			if i + 1 >= args.len {
				eprintln('Error: --root requires an argument')
				exit(2)
			}
			i++
			root_arg = args[i]
		} else if arg.starts_with('--root=') {
			root_arg = arg.all_after('--root=')
		} else {
			eprintln('Unknown option: ${arg}')
			exit(2)
		}
		i++
	}

	root := os.real_path(root_arg)
	violations := check_repo(root)
	if violations.len > 0 {
		for v in violations {
			println('ISOLATION VIOLATION: ${v}')
		}
		exit(1)
	}
	println('vpqc isolation check passed: dependencies=[], 0 forbidden imports, SLH-DSA FFI properly gated.')
}
