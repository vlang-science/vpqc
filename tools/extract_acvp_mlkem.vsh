#!/usr/bin/env -S v run

// Copyright (C) 2026 Vlang Science / The VPQC Contributors
// Licensed under MIT
//
// Extract the trimmed NIST ACVP ML-KEM-768 corpus used by `mlkem/acvp_test.v`.
//
// Source of truth: `usnistgov/ACVP-Server` `internalProjection.json` files
// (those merge prompt + expectedResults per test case) at the pinned commit
// below. The extractor keeps only the ML-KEM-768 AFT groups:
//
// - `ML-KEM-keyGen-FIPS203` tgId 2 -> `mlkem/testdata/acvp_ml_kem_768_keygen.json`
// - `ML-KEM-encapDecap-FIPS203` tgId 2 (function=encapsulation)
//   -> `mlkem/testdata/acvp_ml_kem_768_encapdecap.json`
//
// Hex is normalized to lowercase and the upstream `tcId` field is kept as
// `tcid` so the JSON decodes directly into the V test structs. The encapDecap
// projection also carries `dk`; it is kept so the V test can additionally
// verify `decaps(dk, c) == k`.
//
// Usage:
//     v run tools/extract_acvp_mlkem.vsh [--keygen PATH] [--encapdecap PATH]
//                                        [--out-dir PATH]
//
// Without input paths the pinned upstream files are downloaded. Re-running
// must reproduce the committed corpus byte-for-byte; the SHA-256 of each
// output is printed and recorded in `docs/ACVP_EVIDENCE.md`.
import crypto.sha256
import net.http
import os
import strings
import x.json2

const pinned_commit = 'c719d09ba78c58c8a2083f0967c23fafb2e088bc'
const base_url = 'https://raw.githubusercontent.com/usnistgov/ACVP-Server/${pinned_commit}/gen-val/json-files'
const keygen_url = '${base_url}/ML-KEM-keyGen-FIPS203/internalProjection.json'
const encapdecap_url = '${base_url}/ML-KEM-encapDecap-FIPS203/internalProjection.json'
const parameter_set = 'ML-KEM-768'

fn load_projection(path string, url string) !map[string]json2.Any {
	raw := if path.len > 0 {
		os.read_file(path)!
	} else {
		resp := http.get(url)!
		if resp.status_code < 200 || resp.status_code >= 300 {
			return error('HTTP ${resp.status_code} fetching ${url}')
		}
		resp.body
	}
	decoded := json2.decode[json2.Any](raw)!
	doc := decoded.as_map()
	if 'testGroups' !in doc {
		source := if path.len > 0 { path } else { url }
		return error('unexpected ACVP projection shape from ${source}')
	}
	return doc
}

fn pick_group(doc map[string]json2.Any, function string) !map[string]json2.Any {
	groups := (doc['testGroups'] or { return error('missing testGroups') }).as_array()
	for g_any in groups {
		g := g_any.as_map()
		if (g['parameterSet'] or { json2.Any('') }).str() != parameter_set {
			continue
		}
		if (g['testType'] or { json2.Any('') }).str() != 'AFT' {
			continue
		}
		if function.len > 0 && (g['function'] or { json2.Any('') }).str() != function {
			continue
		}
		return g
	}
	return error('no AFT group for ${parameter_set} function=${function}')
}

fn json_str(s string) string {
	return json2.encode(s)
}

fn format_vs_id(doc map[string]json2.Any) string {
	v := doc['vsId'] or { return 'null' }
	if v is json2.Null {
		return 'null'
	}
	return '${v.int()}'
}

fn build_keygen_payload(doc map[string]json2.Any) !(string, int) {
	group := pick_group(doc, '')!
	tests := (group['tests'] or { return error('missing tests') }).as_array()
	tg_id := (group['tgId'] or { return error('missing tgId') }).int()

	mut sb := strings.new_builder(4096)
	sb.writeln('{')
	sb.writeln(' "source": ${json_str('usnistgov/ACVP-Server ML-KEM-keyGen-FIPS203 internalProjection.json')},')
	sb.writeln(' "pinned_commit": ${json_str(pinned_commit)},')
	sb.writeln(' "vs_id": ${format_vs_id(doc)},')
	sb.writeln(' "parameter_set": ${json_str(parameter_set)},')
	sb.writeln(' "test_type": "AFT",')
	sb.writeln(' "tg_id": ${tg_id},')
	sb.writeln(' "tests": [')
	for idx, t_any in tests {
		t := t_any.as_map()
		tcid := (t['tcId'] or { return error('missing tcId') }).int()
		d := (t['d'] or { json2.Any('') }).str().to_lower()
		z := (t['z'] or { json2.Any('') }).str().to_lower()
		ek := (t['ek'] or { json2.Any('') }).str().to_lower()
		dk := (t['dk'] or { json2.Any('') }).str().to_lower()
		comma := if idx + 1 < tests.len { ',' } else { '' }
		sb.writeln('  {')
		sb.writeln('   "tcid": ${tcid},')
		sb.writeln('   "d": ${json_str(d)},')
		sb.writeln('   "z": ${json_str(z)},')
		sb.writeln('   "ek": ${json_str(ek)},')
		sb.writeln('   "dk": ${json_str(dk)}')
		sb.writeln('  }${comma}')
	}
	sb.writeln(' ]')
	sb.writeln('}')
	return sb.str(), tests.len
}

fn build_encapdecap_payload(doc map[string]json2.Any) !(string, int) {
	group := pick_group(doc, 'encapsulation')!
	tests := (group['tests'] or { return error('missing tests') }).as_array()
	tg_id := (group['tgId'] or { return error('missing tgId') }).int()

	mut sb := strings.new_builder(4096)
	sb.writeln('{')
	sb.writeln(' "source": ${json_str('usnistgov/ACVP-Server ML-KEM-encapDecap-FIPS203 internalProjection.json')},')
	sb.writeln(' "pinned_commit": ${json_str(pinned_commit)},')
	sb.writeln(' "vs_id": ${format_vs_id(doc)},')
	sb.writeln(' "parameter_set": ${json_str(parameter_set)},')
	sb.writeln(' "test_type": "AFT",')
	sb.writeln(' "tg_id": ${tg_id},')
	sb.writeln(' "tests": [')
	for idx, t_any in tests {
		t := t_any.as_map()
		tcid := (t['tcId'] or { return error('missing tcId') }).int()
		ek := (t['ek'] or { json2.Any('') }).str().to_lower()
		dk := (t['dk'] or { json2.Any('') }).str().to_lower()
		m := (t['m'] or { json2.Any('') }).str().to_lower()
		c := (t['c'] or { json2.Any('') }).str().to_lower()
		k := (t['k'] or { json2.Any('') }).str().to_lower()
		comma := if idx + 1 < tests.len { ',' } else { '' }
		sb.writeln('  {')
		sb.writeln('   "tcid": ${tcid},')
		sb.writeln('   "ek": ${json_str(ek)},')
		sb.writeln('   "dk": ${json_str(dk)},')
		sb.writeln('   "m": ${json_str(m)},')
		sb.writeln('   "c": ${json_str(c)},')
		sb.writeln('   "k": ${json_str(k)}')
		sb.writeln('  }${comma}')
	}
	sb.writeln(' ]')
	sb.writeln('}')
	return sb.str(), tests.len
}

fn write_corpus(payload string, out_path string) !string {
	os.mkdir_all(os.dir(out_path))!
	os.write_file(out_path, payload)!
	return sha256.hexhash(payload)
}

fn print_help() {
	println('Usage: extract_acvp_mlkem.vsh [--keygen PATH] [--encapdecap PATH] [--out-dir PATH]')
	println('')
	println('Extract the trimmed NIST ACVP ML-KEM-768 corpus used by `mlkem/acvp_test.v`.')
	println('')
	println('Options:')
	println('  --keygen PATH       local keyGen internalProjection.json')
	println('  --encapdecap PATH   local encapDecap internalProjection.json')
	println('  --out-dir PATH      output directory (default: mlkem/testdata)')
	println('  -h, --help          show this help message and exit')
}

fn main() {
	default_out_dir := os.join_path(os.real_path(os.dir(@DIR)), 'mlkem', 'testdata')
	mut keygen_path := ''
	mut encap_path := ''
	mut out_dir := default_out_dir

	args := os.args[1..]
	mut i := 0
	for i < args.len {
		arg := args[i]
		if arg == '-h' || arg == '--help' {
			print_help()
			exit(0)
		} else if arg == '--keygen' {
			if i + 1 >= args.len {
				eprintln('Error: --keygen requires an argument')
				exit(2)
			}
			i++
			keygen_path = args[i]
		} else if arg.starts_with('--keygen=') {
			keygen_path = arg.all_after('--keygen=')
		} else if arg == '--encapdecap' {
			if i + 1 >= args.len {
				eprintln('Error: --encapdecap requires an argument')
				exit(2)
			}
			i++
			encap_path = args[i]
		} else if arg.starts_with('--encapdecap=') {
			encap_path = arg.all_after('--encapdecap=')
		} else if arg == '--out-dir' {
			if i + 1 >= args.len {
				eprintln('Error: --out-dir requires an argument')
				exit(2)
			}
			i++
			out_dir = args[i]
		} else if arg.starts_with('--out-dir=') {
			out_dir = arg.all_after('--out-dir=')
		} else {
			eprintln('Unknown option: ${arg}')
			exit(2)
		}
		i++
	}

	keygen_doc := load_projection(keygen_path, keygen_url) or {
		eprintln('Error loading keyGen projection: ${err}')
		exit(1)
	}
	encap_doc := load_projection(encap_path, encapdecap_url) or {
		eprintln('Error loading encapDecap projection: ${err}')
		exit(1)
	}

	kg_payload, kg_count := build_keygen_payload(keygen_doc) or {
		eprintln('Error extracting keyGen corpus: ${err}')
		exit(1)
	}
	ec_payload, ec_count := build_encapdecap_payload(encap_doc) or {
		eprintln('Error extracting encapDecap corpus: ${err}')
		exit(1)
	}

	kg_digest := write_corpus(kg_payload, os.join_path(out_dir, 'acvp_ml_kem_768_keygen.json')) or {
		eprintln('Error writing keygen corpus: ${err}')
		exit(1)
	}
	println('acvp_ml_kem_768_keygen.json: ${kg_count} cases sha256=${kg_digest}')

	ec_digest := write_corpus(ec_payload, os.join_path(out_dir, 'acvp_ml_kem_768_encapdecap.json')) or {
		eprintln('Error writing encapdecap corpus: ${err}')
		exit(1)
	}
	println('acvp_ml_kem_768_encapdecap.json: ${ec_count} cases sha256=${ec_digest}')
}
