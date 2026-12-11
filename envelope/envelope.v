module envelope

import crypto.aes
import crypto.cipher
import crypto.hkdf
import crypto.hmac
import crypto.rand
import crypto.sha256
import vpqc.hybrid
import vpqc.mldsa
import vpqc.mlkem
import vpqc.subtle

const envelope_magic = [u8(`V`), `P`, `Q`, `C`]
const envelope_version = u8(1)
const salt_size = 16
const mac_size = 32
const ctr_iv_size = 16
const aes256_key_size = 32
const max_aad_bytes = 1024 * 1024
const max_payload_bytes = 16 * 1024 * 1024
const mldsa_sig_context = 'vpqc-envelope-v1'

// KemKind selects the key encapsulation mechanism used to seal an envelope.
pub enum KemKind as u8 {
	ml_kem_768      = 1
	x25519_mlkem768 = 2
}

// EnvelopeOpts gates experimental/custom `VPQC` v1 envelope key wrapping and wire decoding.
// The `VPQC` v1 KEM-DEM format is a custom unaudited wire construction (not CMS RFC 5652 or
// COSE RFC 9052) and requires `allow_experimental_unaudited: true`.
@[params]
pub struct EnvelopeOpts {
pub:
	allow_experimental_unaudited bool
}

// RecipientPublicKey identifies a recipient's ML-KEM-768 or X25519MLKEM768 encapsulation key.
// EXPERIMENTAL / CUSTOM CONSTRUCTION: for use only with opted-in `VPQC` v1 envelopes.
pub struct RecipientPublicKey {
pub:
	kind      KemKind
	mlkem_ek  mlkem.EncapsulationKey
	hybrid_ek hybrid.EncapsulationKey
}

// RecipientSecretKey identifies a recipient's ML-KEM-768 or X25519MLKEM768 decapsulation key.
// EXPERIMENTAL / CUSTOM CONSTRUCTION: for use only with opted-in `VPQC` v1 envelopes.
pub struct RecipientSecretKey {
pub:
	kind KemKind
mut:
	mlkem_dk  mlkem.DecapsulationKey
	hybrid_dk hybrid.DecapsulationKey
	zeroized  bool
}

// SealOpts configures optional AAD, ML-DSA-65 sender authentication, and explicit opt-in
// when sealing a custom `VPQC` v1 envelope.
@[params]
pub struct SealOpts {
pub:
	aad                          []u8
	signer                       ?&mldsa.PrivateKey
	allow_experimental_unaudited bool
}

// OpenOpts configures optional AAD, ML-DSA-65 sender verification, and explicit opt-in
// when opening a custom `VPQC` v1 envelope.
@[params]
pub struct OpenOpts {
pub:
	aad                          []u8
	expected_signer              ?&mldsa.PublicKey
	require_signature            bool
	allow_experimental_unaudited bool
}

// Envelope represents a custom `VPQC` v1 authenticated post-quantum KEM-DEM payload.
// EXPERIMENTAL / CUSTOM CONSTRUCTION: not standardized (not CMS/COSE/RFC 9180);
// requires `allow_experimental_unaudited: true`.
pub struct Envelope {
pub:
	version    u8
	kem_kind   KemKind
	salt       []u8
	kem_ct     []u8
	ciphertext []u8
	tag        []u8
	signature  []u8
}

fn require_experimental_envelope(allowed bool, op string) ! {
	if !allowed {
		return error('envelope: `${op}` uses custom experimental `VPQC` v1 KEM-DEM wire format (not CMS/COSE/RFC 9180 standardized); pass `allow_experimental_unaudited: true` to opt in explicitly')
	}
}

// for_mlkem768 wraps an ML-KEM-768 encapsulation key as a RecipientPublicKey.
// EXPERIMENTAL / CUSTOM CONSTRUCTION: requires `allow_experimental_unaudited: true`.
pub fn RecipientPublicKey.for_mlkem768(ek mlkem.EncapsulationKey, opts EnvelopeOpts) !RecipientPublicKey {
	require_experimental_envelope(opts.allow_experimental_unaudited, 'RecipientPublicKey.for_mlkem768')!
	if ek.kind() != .ml_kem_768 {
		return error('envelope: expected ML-KEM-768 encapsulation key')
	}
	return RecipientPublicKey{
		kind:     .ml_kem_768
		mlkem_ek: ek
	}
}

// for_hybrid wraps an X25519MLKEM768 encapsulation key as a RecipientPublicKey.
// EXPERIMENTAL / CUSTOM CONSTRUCTION: requires `allow_experimental_unaudited: true`.
pub fn RecipientPublicKey.for_hybrid(ek hybrid.EncapsulationKey, opts EnvelopeOpts) !RecipientPublicKey {
	require_experimental_envelope(opts.allow_experimental_unaudited, 'RecipientPublicKey.for_hybrid')!
	return RecipientPublicKey{
		kind:      .x25519_mlkem768
		hybrid_ek: ek
	}
}

// for_mlkem768 wraps an ML-KEM-768 decapsulation key as a RecipientSecretKey.
// EXPERIMENTAL / CUSTOM CONSTRUCTION: requires `allow_experimental_unaudited: true`.
pub fn RecipientSecretKey.for_mlkem768(dk mlkem.DecapsulationKey, opts EnvelopeOpts) !RecipientSecretKey {
	require_experimental_envelope(opts.allow_experimental_unaudited, 'RecipientSecretKey.for_mlkem768')!
	if dk.kind() != .ml_kem_768 {
		return error('envelope: expected ML-KEM-768 decapsulation key')
	}
	return RecipientSecretKey{
		kind:     .ml_kem_768
		mlkem_dk: dk
	}
}

// for_hybrid wraps an X25519MLKEM768 decapsulation key as a RecipientSecretKey.
// EXPERIMENTAL / CUSTOM CONSTRUCTION: requires `allow_experimental_unaudited: true`.
pub fn RecipientSecretKey.for_hybrid(dk hybrid.DecapsulationKey, opts EnvelopeOpts) !RecipientSecretKey {
	require_experimental_envelope(opts.allow_experimental_unaudited, 'RecipientSecretKey.for_hybrid')!
	return RecipientSecretKey{
		kind:      .x25519_mlkem768
		hybrid_dk: dk
	}
}

// zeroize wipes the recipient secret key material and marks this key handle as zeroized.
pub fn (mut sk RecipientSecretKey) zeroize() {
	if sk.zeroized {
		return
	}
	match sk.kind {
		.ml_kem_768 { sk.mlkem_dk.zeroize() }
		.x25519_mlkem768 { sk.hybrid_dk.zeroize() }
	}
	sk.zeroized = true
}

// is_zeroized reports whether `zeroize` has been called on this recipient secret key.
pub fn (sk &RecipientSecretKey) is_zeroized() bool {
	return sk.zeroized
}

fn append_u32_be(mut dst []u8, val u32) {
	dst << u8(val >> 24)
	dst << u8(val >> 16)
	dst << u8(val >> 8)
	dst << u8(val)
}

fn read_u32_be(src []u8, off int) !u32 {
	if off < 0 || off + 4 > src.len {
		return error('envelope: unexpected end of buffer while reading u32')
	}
	return (u32(src[off]) << 24) | (u32(src[off + 1]) << 16) | (u32(src[off + 2]) << 8) | u32(src[off + 3])
}

fn derive_dem_keys(ss []u8, salt []u8, kem_kind KemKind) !([]u8, []u8, []u8) {
	mut ikm := []u8{cap: ss.len + 1}
	ikm << u8(kem_kind)
	ikm << ss
	defer {
		subtle.zeroize(mut ikm)
	}
	mut prk := hkdf.extract(sha256.new, ikm, salt)!
	defer {
		subtle.zeroize(mut prk)
	}
	enc_key := hkdf.expand(sha256.new, prk, 'vpqc-envelope-v1-enc', aes256_key_size)!
	mac_key := hkdf.expand(sha256.new, prk, 'vpqc-envelope-v1-mac', aes256_key_size)!
	iv := hkdf.expand(sha256.new, prk, 'vpqc-envelope-v1-iv', ctr_iv_size)!
	return enc_key, mac_key, iv
}

fn build_mac_transcript(kem_kind KemKind, salt []u8, kem_ct []u8, ciphertext []u8, aad []u8) []u8 {
	mut buf := []u8{cap: 32 + salt.len + kem_ct.len + ciphertext.len + aad.len}
	buf << envelope_magic
	buf << envelope_version
	buf << u8(kem_kind)
	append_u32_be(mut buf, u32(salt.len))
	buf << salt
	append_u32_be(mut buf, u32(kem_ct.len))
	buf << kem_ct
	append_u32_be(mut buf, u32(aad.len))
	buf << aad
	append_u32_be(mut buf, u32(ciphertext.len))
	buf << ciphertext
	return buf
}

fn build_sig_transcript(transcript []u8, tag []u8) []u8 {
	mut buf := []u8{cap: transcript.len + tag.len}
	buf << transcript
	buf << tag
	return buf
}

// seal encrypts and authenticates `plaintext` for `recipient` using a custom `VPQC` v1 KEM-DEM
// construction (ML-KEM-768 or X25519MLKEM768 X-Wing combiner + HKDF-SHA256 + AES-256-CTR +
// HMAC-SHA256 Encrypt-then-MAC) and optional ML-DSA-65 sender signature binding.
// EXPERIMENTAL / CUSTOM CONSTRUCTION: requires `allow_experimental_unaudited: true`.
pub fn seal(recipient &RecipientPublicKey, plaintext []u8, opts SealOpts) !Envelope {
	require_experimental_envelope(opts.allow_experimental_unaudited, 'seal')!
	if plaintext.len > max_payload_bytes {
		return error('envelope: plaintext exceeds maximum bounded payload (${max_payload_bytes} bytes)')
	}
	if opts.aad.len > max_aad_bytes {
		return error('envelope: AAD exceeds maximum bounded size (${max_aad_bytes} bytes)')
	}

	salt := rand.bytes(salt_size)!
	kem_ct, mut ss := match recipient.kind {
		.ml_kem_768 {
			mlkem.encaps(&recipient.mlkem_ek)!
		}
		.x25519_mlkem768 {
			hybrid.encaps(&recipient.hybrid_ek,
				mode:                         .xwing_sha3_256
				allow_experimental_unaudited: true
			)!
		}
	}
	defer {
		subtle.zeroize(mut ss)
	}

	mut enc_key, mut mac_key, mut iv := derive_dem_keys(ss, salt, recipient.kind)!
	defer {
		subtle.zeroize(mut enc_key)
		subtle.zeroize(mut mac_key)
		subtle.zeroize(mut iv)
	}

	block := aes.new_cipher(enc_key)!
	mut ctr := cipher.new_ctr(block, iv)
	mut ciphertext := []u8{len: plaintext.len}
	if plaintext.len > 0 {
		ctr.xor_key_stream(mut ciphertext, plaintext)
	}

	transcript := build_mac_transcript(recipient.kind, salt, kem_ct, ciphertext, opts.aad)
	tag := hmac.new(mac_key, transcript, sha256.sum256, sha256.block_size)

	mut sig := []u8{}
	if signer := opts.signer {
		if signer.kind() != .ml_dsa_65 {
			return error('envelope: sender signature requires ML-DSA-65 key, got ${signer.kind().name()}')
		}
		sig_msg := build_sig_transcript(transcript, tag)
		sig = signer.sign(sig_msg, context: mldsa_sig_context)!
	}

	return Envelope{
		version:    envelope_version
		kem_kind:   recipient.kind
		salt:       salt
		kem_ct:     kem_ct
		ciphertext: ciphertext
		tag:        tag
		signature:  sig
	}
}

// open verifies the HMAC-SHA256 tag (and optional ML-DSA-65 sender signature) in constant time
// and decrypts the envelope payload using `recipient`.
// EXPERIMENTAL / CUSTOM CONSTRUCTION: requires `allow_experimental_unaudited: true`.
pub fn open(recipient &RecipientSecretKey, env &Envelope, opts OpenOpts) ![]u8 {
	require_experimental_envelope(opts.allow_experimental_unaudited, 'open')!
	if recipient.zeroized {
		return error('envelope: recipient secret key has been zeroized')
	}
	if env.version != envelope_version {
		return error('envelope: unsupported version ${env.version}')
	}
	if env.kem_kind != recipient.kind {
		return error('envelope: KEM kind mismatch (envelope=${env.kem_kind}, key=${recipient.kind})')
	}
	if env.salt.len != salt_size {
		return error('envelope: invalid salt length ${env.salt.len}')
	}
	if env.tag.len != mac_size {
		return error('envelope: invalid MAC tag length ${env.tag.len}')
	}
	if opts.aad.len > max_aad_bytes {
		return error('envelope: AAD exceeds maximum bounded size (${max_aad_bytes} bytes)')
	}
	if env.ciphertext.len > max_payload_bytes {
		return error('envelope: ciphertext exceeds maximum bounded payload')
	}
	if opts.require_signature && opts.expected_signer == none {
		return error('envelope: require_signature=true requires expected_signer to be provided')
	}
	if opts.require_signature && env.signature.len == 0 {
		return error('envelope: sender signature required but missing')
	}

	mut ss := match recipient.kind {
		.ml_kem_768 {
			mlkem.decaps(&recipient.mlkem_dk, env.kem_ct)!
		}
		.x25519_mlkem768 {
			hybrid.decaps(&recipient.hybrid_dk, env.kem_ct,
				mode:                         .xwing_sha3_256
				allow_experimental_unaudited: true
			)!
		}
	}
	defer {
		subtle.zeroize(mut ss)
	}

	mut enc_key, mut mac_key, mut iv := derive_dem_keys(ss, env.salt, env.kem_kind)!
	defer {
		subtle.zeroize(mut enc_key)
		subtle.zeroize(mut mac_key)
		subtle.zeroize(mut iv)
	}

	transcript := build_mac_transcript(env.kem_kind, env.salt, env.kem_ct, env.ciphertext,
		opts.aad)
	expected_tag := hmac.new(mac_key, transcript, sha256.sum256, sha256.block_size)
	if subtle.constant_time_compare(env.tag, expected_tag) != 1 {
		return error('envelope: authentication failed (MAC mismatch or tampered envelope)')
	}

	if verifier := opts.expected_signer {
		if env.signature.len == 0 {
			return error('envelope: expected sender signature is missing')
		}
		if verifier.kind() != .ml_dsa_65 {
			return error('envelope: expected ML-DSA-65 verification key')
		}
		sig_msg := build_sig_transcript(transcript, env.tag)
		ok := verifier.verify(sig_msg, env.signature, context: mldsa_sig_context)!
		if !ok {
			return error('envelope: ML-DSA-65 sender signature verification failed')
		}
	}

	block := aes.new_cipher(enc_key)!
	mut ctr := cipher.new_ctr(block, iv)
	mut plaintext := []u8{len: env.ciphertext.len}
	if env.ciphertext.len > 0 {
		ctr.xor_key_stream(mut plaintext, env.ciphertext)
	}
	return plaintext
}

// to_bytes encodes the Envelope into a self-contained binary wire format.
pub fn (env &Envelope) to_bytes() []u8 {
	mut out := []u8{cap: 64 + env.salt.len + env.kem_ct.len + env.ciphertext.len + env.tag.len +
		env.signature.len}
	out << envelope_magic
	out << env.version
	out << u8(env.kem_kind)
	append_u32_be(mut out, u32(env.salt.len))
	out << env.salt
	append_u32_be(mut out, u32(env.kem_ct.len))
	out << env.kem_ct
	append_u32_be(mut out, u32(env.ciphertext.len))
	out << env.ciphertext
	append_u32_be(mut out, u32(env.tag.len))
	out << env.tag
	append_u32_be(mut out, u32(env.signature.len))
	out << env.signature
	return out
}

// envelope_from_bytes decodes and bounds-checks a serialized `VPQC` v1 Envelope.
// EXPERIMENTAL / CUSTOM CONSTRUCTION: requires `allow_experimental_unaudited: true`.
pub fn envelope_from_bytes(raw []u8, opts EnvelopeOpts) !Envelope {
	require_experimental_envelope(opts.allow_experimental_unaudited, 'envelope_from_bytes')!
	if raw.len < 26 {
		return error('envelope: serialized buffer too short (${raw.len} bytes)')
	}
	if raw[0..4] != envelope_magic {
		return error('envelope: invalid magic header')
	}
	ver := raw[4]
	if ver != envelope_version {
		return error('envelope: unsupported version ${ver}')
	}
	kem_kind := match raw[5] {
		1 { KemKind.ml_kem_768 }
		2 { KemKind.x25519_mlkem768 }
		else { return error('envelope: unknown KEM identifier ${raw[5]}') }
	}
	mut off := 6

	salt_len := int(read_u32_be(raw, off)!)
	off += 4
	if salt_len != salt_size || off + salt_len > raw.len {
		return error('envelope: invalid salt length ${salt_len}')
	}
	salt := raw[off..off + salt_len].clone()
	off += salt_len

	kem_len := int(read_u32_be(raw, off)!)
	off += 4
	expected_kem_len := match kem_kind {
		.ml_kem_768 { mlkem.ct_size_768 }
		.x25519_mlkem768 { hybrid.ciphertext_size }
	}
	if kem_len != expected_kem_len || off + kem_len > raw.len {
		return error('envelope: invalid KEM ciphertext length ${kem_len}')
	}
	kem_ct := raw[off..off + kem_len].clone()
	off += kem_len

	ct_len := int(read_u32_be(raw, off)!)
	off += 4
	if ct_len < 0 || ct_len > max_payload_bytes || off + ct_len > raw.len {
		return error('envelope: invalid payload ciphertext length ${ct_len}')
	}
	ciphertext := raw[off..off + ct_len].clone()
	off += ct_len

	tag_len := int(read_u32_be(raw, off)!)
	off += 4
	if tag_len != mac_size || off + tag_len > raw.len {
		return error('envelope: invalid MAC tag length ${tag_len}')
	}
	tag := raw[off..off + tag_len].clone()
	off += tag_len

	sig_len := int(read_u32_be(raw, off)!)
	off += 4
	if sig_len < 0 || (sig_len != 0 && sig_len != mldsa.Kind.ml_dsa_65.signature_size())
		|| off + sig_len != raw.len {
		return error('envelope: invalid signature length ${sig_len}')
	}
	signature := if sig_len > 0 { raw[off..off + sig_len].clone() } else { []u8{} }

	return Envelope{
		version:    ver
		kem_kind:   kem_kind
		salt:       salt
		kem_ct:     kem_ct
		ciphertext: ciphertext
		tag:        tag
		signature:  signature
	}
}
