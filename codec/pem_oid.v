module codec

import encoding.base64
import strings
import vpqc.mldsa
import vpqc.mlkem
import vpqc.slhdsa

// max_pem_input_bytes caps total PEM text input size (256 KiB) to prevent unbounded parsing.
pub const max_pem_input_bytes = 256 * 1024

// max_pem_payload_bytes caps decoded PEM payload length (128 KiB).
pub const max_pem_payload_bytes = 128 * 1024

// max_pem_label_len caps PEM header/footer label length (64 bytes).
pub const max_pem_label_len = 64

// AlgorithmId identifies a NIST PQC algorithm with standardized OID and key sizes.
pub enum AlgorithmId {
	ml_kem_512
	ml_kem_768
	ml_kem_1024
	ml_dsa_44
	ml_dsa_65
	ml_dsa_87
	slh_dsa_sha2_128s
	slh_dsa_sha2_128f
	slh_dsa_sha2_192s
	slh_dsa_sha2_192f
	slh_dsa_sha2_256s
	slh_dsa_sha2_256f
	slh_dsa_shake_128s
	slh_dsa_shake_128f
	slh_dsa_shake_192s
	slh_dsa_shake_192f
	slh_dsa_shake_256s
	slh_dsa_shake_256f
}

// OidInfo describes standardized NIST OID and encoded key sizes for an algorithm.
pub struct OidInfo {
pub:
	algorithm        AlgorithmId
	name             string
	oid              string
	public_key_size  int
	private_key_size int
}

// PemBlock holds a validated PEM label and bounded decoded binary payload.
pub struct PemBlock {
pub:
	label   string
	payload []u8
}

// oid_info returns the standardized NIST CSOR OID and key-size metadata for `id`.
pub fn oid_info(id AlgorithmId) OidInfo {
	return match id {
		.ml_kem_512 {
			OidInfo{id, 'ML-KEM-512', '2.16.840.1.101.3.4.4.1', mlkem.ek_size_512, mlkem.dk_size_512}
		}
		.ml_kem_768 {
			OidInfo{id, 'ML-KEM-768', '2.16.840.1.101.3.4.4.2', mlkem.ek_size_768, mlkem.dk_size_768}
		}
		.ml_kem_1024 {
			OidInfo{id, 'ML-KEM-1024', '2.16.840.1.101.3.4.4.3', mlkem.ek_size_1024, mlkem.dk_size_1024}
		}
		.ml_dsa_44 {
			OidInfo{id, 'ML-DSA-44', '2.16.840.1.101.3.4.3.17', mldsa.Kind.ml_dsa_44.public_key_size(), mldsa.Kind.ml_dsa_44.private_key_size()}
		}
		.ml_dsa_65 {
			OidInfo{id, 'ML-DSA-65', '2.16.840.1.101.3.4.3.18', mldsa.Kind.ml_dsa_65.public_key_size(), mldsa.Kind.ml_dsa_65.private_key_size()}
		}
		.ml_dsa_87 {
			OidInfo{id, 'ML-DSA-87', '2.16.840.1.101.3.4.3.19', mldsa.Kind.ml_dsa_87.public_key_size(), mldsa.Kind.ml_dsa_87.private_key_size()}
		}
		.slh_dsa_sha2_128s {
			OidInfo{id, 'SLH-DSA-SHA2-128s', '2.16.840.1.101.3.4.3.20', slhdsa.Kind.sha2_128s.public_key_size(), slhdsa.Kind.sha2_128s.private_key_size()}
		}
		.slh_dsa_sha2_128f {
			OidInfo{id, 'SLH-DSA-SHA2-128f', '2.16.840.1.101.3.4.3.21', slhdsa.Kind.sha2_128f.public_key_size(), slhdsa.Kind.sha2_128f.private_key_size()}
		}
		.slh_dsa_sha2_192s {
			OidInfo{id, 'SLH-DSA-SHA2-192s', '2.16.840.1.101.3.4.3.22', slhdsa.Kind.sha2_192s.public_key_size(), slhdsa.Kind.sha2_192s.private_key_size()}
		}
		.slh_dsa_sha2_192f {
			OidInfo{id, 'SLH-DSA-SHA2-192f', '2.16.840.1.101.3.4.3.23', slhdsa.Kind.sha2_192f.public_key_size(), slhdsa.Kind.sha2_192f.private_key_size()}
		}
		.slh_dsa_sha2_256s {
			OidInfo{id, 'SLH-DSA-SHA2-256s', '2.16.840.1.101.3.4.3.24', slhdsa.Kind.sha2_256s.public_key_size(), slhdsa.Kind.sha2_256s.private_key_size()}
		}
		.slh_dsa_sha2_256f {
			OidInfo{id, 'SLH-DSA-SHA2-256f', '2.16.840.1.101.3.4.3.25', slhdsa.Kind.sha2_256f.public_key_size(), slhdsa.Kind.sha2_256f.private_key_size()}
		}
		.slh_dsa_shake_128s {
			OidInfo{id, 'SLH-DSA-SHAKE-128s', '2.16.840.1.101.3.4.3.26', slhdsa.Kind.shake_128s.public_key_size(), slhdsa.Kind.shake_128s.private_key_size()}
		}
		.slh_dsa_shake_128f {
			OidInfo{id, 'SLH-DSA-SHAKE-128f', '2.16.840.1.101.3.4.3.27', slhdsa.Kind.shake_128f.public_key_size(), slhdsa.Kind.shake_128f.private_key_size()}
		}
		.slh_dsa_shake_192s {
			OidInfo{id, 'SLH-DSA-SHAKE-192s', '2.16.840.1.101.3.4.3.28', slhdsa.Kind.shake_192s.public_key_size(), slhdsa.Kind.shake_192s.private_key_size()}
		}
		.slh_dsa_shake_192f {
			OidInfo{id, 'SLH-DSA-SHAKE-192f', '2.16.840.1.101.3.4.3.29', slhdsa.Kind.shake_192f.public_key_size(), slhdsa.Kind.shake_192f.private_key_size()}
		}
		.slh_dsa_shake_256s {
			OidInfo{id, 'SLH-DSA-SHAKE-256s', '2.16.840.1.101.3.4.3.30', slhdsa.Kind.shake_256s.public_key_size(), slhdsa.Kind.shake_256s.private_key_size()}
		}
		.slh_dsa_shake_256f {
			OidInfo{id, 'SLH-DSA-SHAKE-256f', '2.16.840.1.101.3.4.3.31', slhdsa.Kind.shake_256f.public_key_size(), slhdsa.Kind.shake_256f.private_key_size()}
		}
	}
}

// all_oids returns the complete catalog of NIST PQC OIDs supported by `vpqc.codec`.
pub fn all_oids() []OidInfo {
	return [
		oid_info(.ml_kem_512),
		oid_info(.ml_kem_768),
		oid_info(.ml_kem_1024),
		oid_info(.ml_dsa_44),
		oid_info(.ml_dsa_65),
		oid_info(.ml_dsa_87),
		oid_info(.slh_dsa_sha2_128s),
		oid_info(.slh_dsa_sha2_128f),
		oid_info(.slh_dsa_sha2_192s),
		oid_info(.slh_dsa_sha2_192f),
		oid_info(.slh_dsa_sha2_256s),
		oid_info(.slh_dsa_sha2_256f),
		oid_info(.slh_dsa_shake_128s),
		oid_info(.slh_dsa_shake_128f),
		oid_info(.slh_dsa_shake_192s),
		oid_info(.slh_dsa_shake_192f),
		oid_info(.slh_dsa_shake_256s),
		oid_info(.slh_dsa_shake_256f),
	]
}

// lookup_oid looks up NIST PQC algorithm metadata by dotted OID string (e.g. `2.16.840.1.101.3.4.4.2`).
pub fn lookup_oid(oid string) ?OidInfo {
	trimmed := oid.trim_space()
	for info in all_oids() {
		if info.oid == trimmed {
			return info
		}
	}
	return none
}

// lookup_name looks up NIST PQC algorithm metadata by canonical name (case-insensitive).
pub fn lookup_name(name string) ?OidInfo {
	norm := name.trim_space().to_upper()
	for info in all_oids() {
		if info.name.to_upper() == norm {
			return info
		}
	}
	return none
}

fn validate_pem_label(label string) ! {
	if label.len == 0 || label.len > max_pem_label_len {
		return error('codec: PEM label length ${label.len} out of bounds [1, ${max_pem_label_len}]')
	}
	if label.starts_with(' ') || label.ends_with(' ') {
		return error('codec: PEM label must not have leading or trailing spaces')
	}
	for ch in label.bytes() {
		ok := (ch >= `A` && ch <= `Z`) || (ch >= `a` && ch <= `z`) || (ch >= `0` && ch <= `9`)
			|| ch == `-` || ch == ` `
		if !ok {
			return error('codec: invalid character in PEM label `${label}`')
		}
	}
}

// encode_pem encodes `payload` into bounded 64-column PEM armor with `label`.
pub fn encode_pem(label string, payload []u8) !string {
	validate_pem_label(label)!
	if payload.len == 0 || payload.len > max_pem_payload_bytes {
		return error('codec: PEM payload size ${payload.len} out of bounds [1, ${max_pem_payload_bytes}]')
	}
	b64 := base64.encode(payload)
	mut sb := strings.new_builder(b64.len + 128)
	sb.writeln('-----BEGIN ${label}-----')
	for off := 0; off < b64.len; off += 64 {
		end := if off + 64 < b64.len { off + 64 } else { b64.len }
		sb.writeln(b64[off..end])
	}
	sb.writeln('-----END ${label}-----')
	return sb.str()
}

// decode_pem parses and bounds-checks a single PEM-armored block, validating header/footer
// match and optional `expected_label`.
pub fn decode_pem(pem_text string, expected_label string) !PemBlock {
	if pem_text.len == 0 || pem_text.len > max_pem_input_bytes {
		return error('codec: PEM input size ${pem_text.len} out of bounds [1, ${max_pem_input_bytes}]')
	}
	if expected_label.len > 0 {
		validate_pem_label(expected_label)!
	}

	lines := pem_text.replace('\r\n', '\n').split('\n')
	mut start_idx := -1
	mut end_idx := -1
	mut label := ''

	for i, raw in lines {
		line := raw.trim_space()
		if line.len == 0 {
			continue
		}
		if start_idx == -1 {
			if !line.starts_with('-----BEGIN ') || !line.ends_with('-----') {
				return error('codec: expected PEM BEGIN header at line ${i + 1}')
			}
			label = line[11..line.len - 5]
			validate_pem_label(label)!
			if expected_label.len > 0 && label != expected_label {
				return error('codec: PEM label mismatch (got `${label}`, expected `${expected_label}`)')
			}
			start_idx = i
		} else {
			if line.starts_with('-----END ') && line.ends_with('-----') {
				end_label := line[9..line.len - 5]
				if end_label != label {
					return error('codec: mismatched PEM END label (`${end_label}` vs `${label}`)')
				}
				end_idx = i
				break
			}
			if line.starts_with('-----BEGIN ') {
				return error('codec: unexpected nested PEM BEGIN header')
			}
		}
	}

	if start_idx == -1 || end_idx == -1 || end_idx <= start_idx + 1 {
		return error('codec: malformed or empty PEM block')
	}
	for i in end_idx + 1 .. lines.len {
		if lines[i].trim_space().len > 0 {
			return error('codec: unexpected trailing data after PEM END footer')
		}
	}

	mut b64_buf := strings.new_builder(pem_text.len)
	for i in start_idx + 1 .. end_idx {
		part := lines[i].trim_space()
		if part.len == 0 {
			return error('codec: unexpected blank line inside PEM base64 body')
		}
		b64_buf.write_string(part)
	}
	b64_str := b64_buf.str()
	validate_rfc4648_base64(b64_str)!

	decoded := base64.decode(b64_str)
	if decoded.len == 0 || decoded.len > max_pem_payload_bytes {
		return error('codec: decoded PEM payload size ${decoded.len} out of bounds')
	}
	return PemBlock{
		label:   label
		payload: decoded
	}
}

fn b64_value(ch u8) !u8 {
	if ch >= `A` && ch <= `Z` {
		return ch - `A`
	}
	if ch >= `a` && ch <= `z` {
		return ch - `a` + 26
	}
	if ch >= `0` && ch <= `9` {
		return ch - `0` + 52
	}
	if ch == `+` {
		return 62
	}
	if ch == `/` {
		return 63
	}
	return error('codec: invalid base64 character inside PEM block')
}

// Enforces strict RFC 4648 base64 syntax, trailing-only `=` padding (<= 2), and
// canonical zero unused trailing bits (rejecting `====`, `A===`, `AB=C`, `AA=A`, `AAAA====`).
fn validate_rfc4648_base64(b64_str string) ! {
	if b64_str.len == 0 || b64_str.len % 4 != 0 {
		return error('codec: invalid base64 length inside PEM block')
	}
	bytes := b64_str.bytes()
	for i in 0 .. bytes.len - 2 {
		_ = b64_value(bytes[i])!
	}
	c2 := bytes[bytes.len - 2]
	c1 := bytes[bytes.len - 1]
	if c2 == `=` {
		if c1 != `=` {
			return error('codec: invalid non-terminal base64 padding')
		}
		v := b64_value(bytes[bytes.len - 3])!
		if (v & 0x0f) != 0 {
			return error('codec: non-canonical base64 trailing bits with == padding')
		}
	} else {
		v2 := b64_value(c2)!
		if c1 == `=` {
			if (v2 & 0x03) != 0 {
				return error('codec: non-canonical base64 trailing bits with = padding')
			}
		} else {
			_ = b64_value(c1)!
		}
	}
}

// public_key_pem_label returns the canonical bounded PEM header label for a PQC public key.
pub fn public_key_pem_label(alg AlgorithmId) string {
	return '${oid_info(alg).name} PUBLIC KEY'
}

// private_key_pem_label returns the canonical bounded PEM header label for a PQC private key.
pub fn private_key_pem_label(alg AlgorithmId) string {
	return '${oid_info(alg).name} PRIVATE KEY'
}

// encode_public_key_pem validates raw key length for `alg` and encodes raw key bytes as bounded
// PEM armor (custom `<ALG> PUBLIC KEY` label; NOT ASN.1 SubjectPublicKeyInfo DER).
pub fn encode_public_key_pem(alg AlgorithmId, raw []u8) !string {
	info := oid_info(alg)
	if raw.len != info.public_key_size {
		return error('codec: invalid ${info.name} public key size ${raw.len}, expected ${info.public_key_size}')
	}
	return encode_pem(public_key_pem_label(alg), raw)
}

// decode_public_key_pem decodes and validates a PEM-armored PQC public key for `alg`.
pub fn decode_public_key_pem(pem_text string, alg AlgorithmId) ![]u8 {
	info := oid_info(alg)
	blk := decode_pem(pem_text, public_key_pem_label(alg))!
	if blk.payload.len != info.public_key_size {
		return error('codec: decoded ${info.name} public key size ${blk.payload.len}, expected ${info.public_key_size}')
	}
	return blk.payload
}

// encode_private_key_pem validates raw key length for `alg` and encodes raw key bytes as bounded
// PEM armor (custom `<ALG> PRIVATE KEY` label; NOT ASN.1 PKCS#8 PrivateKeyInfo DER).
pub fn encode_private_key_pem(alg AlgorithmId, raw []u8) !string {
	info := oid_info(alg)
	if raw.len != info.private_key_size {
		return error('codec: invalid ${info.name} private key size ${raw.len}, expected ${info.private_key_size}')
	}
	return encode_pem(private_key_pem_label(alg), raw)
}

// decode_private_key_pem decodes and validates a PEM-armored PQC private key for `alg`.
pub fn decode_private_key_pem(pem_text string, alg AlgorithmId) ![]u8 {
	info := oid_info(alg)
	blk := decode_pem(pem_text, private_key_pem_label(alg))!
	if blk.payload.len != info.private_key_size {
		return error('codec: decoded ${info.name} private key size ${blk.payload.len}, expected ${info.private_key_size}')
	}
	return blk.payload
}
