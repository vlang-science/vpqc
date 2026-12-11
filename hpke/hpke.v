module hpke

import crypto.aes
import crypto.hmac
import crypto.sha256
import x.crypto.chacha20poly1305
import vpqc.hybrid
import vpqc.mlkem
import vpqc.subtle

// mode_base is the RFC 9180 Base mode identifier (0x00).
pub const mode_base = u8(0x00)

// KemId selects an RFC 9180 / IETF PQ-Hybrid Key Encapsulation Mechanism.
pub enum KemId {
	ml_kem_768      = 0x0041
	x25519_mlkem768 = 0x647a
}

// KdfId selects an RFC 9180 Key Derivation Function.
pub enum KdfId {
	hkdf_sha256 = 0x0001
}

// AeadId selects an RFC 9180 AEAD cipher.
pub enum AeadId {
	aes_256_gcm       = 0x0002
	chacha20_poly1305 = 0x0003
}

// Role distinguishes sender vs recipient HPKE encryption contexts.
pub enum Role {
	sender
	recipient
}

// CipherSuite configures the KEM, KDF, and AEAD algorithms for an HPKE session.
@[params]
pub struct CipherSuite {
pub:
	kem  KemId  = .x25519_mlkem768
	kdf  KdfId  = .hkdf_sha256
	aead AeadId = .chacha20_poly1305
}

// PublicKey wraps a validated recipient public key for `X25519MLKEM768` or `ML-KEM-768`.
pub struct PublicKey {
	kem        KemId
	hybrid_ek  hybrid.EncapsulationKey
	mlkem_ek   mlkem.EncapsulationKey
	raw_length int
}

// SecretKey wraps a recipient private key for `X25519MLKEM768` or `ML-KEM-768`.
pub struct SecretKey {
	kem KemId
mut:
	hybrid_dk hybrid.DecapsulationKey
	mlkem_dk  mlkem.DecapsulationKey
	zeroized  bool
}

// Context holds the stateful RFC 9180 key schedule, base nonce, sequence counter,
// and exporter secret for multi-message authenticated encryption.
pub struct Context {
	suite RoleSuite
mut:
	key             []u8
	base_nonce      []u8
	exporter_secret []u8
	seq             u64
	zeroized        bool
}

struct RoleSuite {
	role Role
	kem  KemId
	kdf  KdfId
	aead AeadId
}

// id returns the 16-bit RFC 9180 / IANA KEM identifier.
pub fn (k KemId) id() u16 {
	return u16(k)
}

// name returns the canonical KEM algorithm name.
pub fn (k KemId) name() string {
	return match k {
		.ml_kem_768 { 'ML-KEM-768' }
		.x25519_mlkem768 { 'X25519MLKEM768' }
	}
}

// enc_size returns the encapsulated key (`enc`) byte length for this KEM.
pub fn (k KemId) enc_size() int {
	return match k {
		.ml_kem_768 { mlkem.ct_size_768 }
		.x25519_mlkem768 { hybrid.ciphertext_size }
	}
}

// id returns the 16-bit RFC 9180 KDF identifier.
pub fn (k KdfId) id() u16 {
	return u16(k)
}

// id returns the 16-bit RFC 9180 AEAD identifier.
pub fn (a AeadId) id() u16 {
	return u16(a)
}

// PublicKey.for_x25519_mlkem768 wraps a validated `X25519MLKEM768` encapsulation key.
pub fn PublicKey.for_x25519_mlkem768(ek hybrid.EncapsulationKey) PublicKey {
	return PublicKey{
		kem:        .x25519_mlkem768
		hybrid_ek:  ek
		raw_length: hybrid.encapsulation_key_size
	}
}

// PublicKey.for_mlkem768 wraps a validated `ML-KEM-768` encapsulation key.
pub fn PublicKey.for_mlkem768(ek mlkem.EncapsulationKey) PublicKey {
	return PublicKey{
		kem:        .ml_kem_768
		mlkem_ek:   ek
		raw_length: mlkem.ek_size_768
	}
}

// PublicKey.from_bytes decodes and validates a recipient HPKE public key for `kem`.
pub fn PublicKey.from_bytes(kem KemId, raw []u8) !PublicKey {
	return match kem {
		.x25519_mlkem768 {
			ek := hybrid.encapsulation_key_from_bytes(raw)!
			PublicKey.for_x25519_mlkem768(ek)
		}
		.ml_kem_768 {
			ek := mlkem.encapsulation_key_from_bytes(.ml_kem_768, raw)!
			PublicKey.for_mlkem768(ek)
		}
	}
}

// SecretKey.for_x25519_mlkem768 wraps a validated `X25519MLKEM768` decapsulation key.
pub fn SecretKey.for_x25519_mlkem768(dk hybrid.DecapsulationKey) SecretKey {
	return SecretKey{
		kem:       .x25519_mlkem768
		hybrid_dk: dk
	}
}

// SecretKey.for_mlkem768 wraps a validated `ML-KEM-768` decapsulation key.
pub fn SecretKey.for_mlkem768(dk mlkem.DecapsulationKey) SecretKey {
	return SecretKey{
		kem:      .ml_kem_768
		mlkem_dk: dk
	}
}

// SecretKey.from_bytes decodes and validates a recipient HPKE private key for `kem`.
pub fn SecretKey.from_bytes(kem KemId, raw []u8) !SecretKey {
	return match kem {
		.x25519_mlkem768 {
			dk := hybrid.decapsulation_key_from_bytes(raw)!
			SecretKey.for_x25519_mlkem768(dk)
		}
		.ml_kem_768 {
			dk := mlkem.decapsulation_key_from_bytes(.ml_kem_768, raw)!
			SecretKey.for_mlkem768(dk)
		}
	}
}

// generate_keypair generates a fresh recipient HPKE keypair for `kem` using `crypto.rand.bytes`.
pub fn generate_keypair(kem KemId) !(PublicKey, SecretKey) {
	return match kem {
		.x25519_mlkem768 {
			ek, dk := hybrid.keygen()!
			PublicKey.for_x25519_mlkem768(ek), SecretKey.for_x25519_mlkem768(dk)
		}
		.ml_kem_768 {
			ek, dk := mlkem.keygen(.ml_kem_768)!
			PublicKey.for_mlkem768(ek), SecretKey.for_mlkem768(dk)
		}
	}
}

// kem returns the KEM identifier associated with this public key.
pub fn (pk &PublicKey) kem() KemId {
	return pk.kem
}

// bytes returns a copy of the encoded public key bytes.
pub fn (pk &PublicKey) bytes() []u8 {
	return match pk.kem {
		.x25519_mlkem768 { pk.hybrid_ek.bytes() }
		.ml_kem_768 { pk.mlkem_ek.bytes() }
	}
}

// kem returns the KEM identifier associated with this private key.
pub fn (sk &SecretKey) kem() KemId {
	return sk.kem
}

// public_key derives the matching HPKE recipient public key.
pub fn (sk &SecretKey) public_key() !PublicKey {
	if sk.zeroized {
		return error('hpke: secret key has been zeroized')
	}
	return match sk.kem {
		.x25519_mlkem768 {
			ek := sk.hybrid_dk.encapsulation_key()!
			PublicKey.for_x25519_mlkem768(ek)
		}
		.ml_kem_768 {
			ek := sk.mlkem_dk.encapsulation_key()!
			PublicKey.for_mlkem768(ek)
		}
	}
}

// bytes returns a copy of the encoded secret key bytes.
// Call `vpqc.subtle.zeroize(mut b)` after serialization.
pub fn (sk &SecretKey) bytes() ![]u8 {
	if sk.zeroized {
		return error('hpke: secret key has been zeroized')
	}
	return match sk.kem {
		.x25519_mlkem768 { sk.hybrid_dk.bytes() }
		.ml_kem_768 { sk.mlkem_dk.bytes() }
	}
}

// zeroize wipes the underlying secret key material and rejects future operations.
pub fn (mut sk SecretKey) zeroize() {
	if sk.zeroized {
		return
	}
	match sk.kem {
		.x25519_mlkem768 { sk.hybrid_dk.zeroize() }
		.ml_kem_768 { sk.mlkem_dk.zeroize() }
	}
	sk.zeroized = true
}

// is_zeroized reports whether `zeroize` has been called on this secret key.
pub fn (sk &SecretKey) is_zeroized() bool {
	return sk.zeroized
}

fn u16_be(v u16) [2]u8 {
	return [u8(v >> 8), u8(v)]
}

fn hpke_suite_id(suite CipherSuite) [10]u8 {
	k := u16_be(suite.kem.id())
	d := u16_be(suite.kdf.id())
	a := u16_be(suite.aead.id())
	return [u8(`H`), `P`, `K`, `E`, k[0], k[1], d[0], d[1], a[0], a[1]]!
}

// RFC 9180 Section 4 LabeledExtract: Extract(salt, "HPKE-v1" || suite_id || label || ikm).
fn labeled_extract(suite_id [10]u8, salt []u8, label string, ikm []u8) []u8 {
	xkey := if salt.len == 0 { []u8{len: 32} } else { salt }
	mut msg := []u8{cap: 7 + 10 + label.len + ikm.len}
	msg << 'HPKE-v1'.bytes()
	msg << suite_id[..]
	msg << label.bytes()
	msg << ikm
	defer {
		subtle.zeroize(mut msg)
	}
	return hmac.new(xkey, msg, sha256.sum, sha256.block_size)
}

// RFC 9180 Section 4 LabeledExpand: Expand(prk, I2OSP(L, 2) || "HPKE-v1" || suite_id || label || info, L).
fn labeled_expand(suite_id [10]u8, prk []u8, label string, info []u8, out_len int) ![]u8 {
	if out_len < 0 || out_len > 255 * 32 {
		return error('hpke: invalid LabeledExpand output length ${out_len}')
	}
	if out_len == 0 {
		return []u8{}
	}
	l_bytes := u16_be(u16(out_len))
	mut labeled_info := []u8{cap: 2 + 7 + 10 + label.len + info.len}
	labeled_info << l_bytes[..]
	labeled_info << 'HPKE-v1'.bytes()
	labeled_info << suite_id[..]
	labeled_info << label.bytes()
	labeled_info << info
	defer {
		subtle.zeroize(mut labeled_info)
	}

	mut out := []u8{cap: out_len}
	mut t := []u8{}
	mut counter := u8(1)
	for out.len < out_len {
		mut data := []u8{cap: t.len + labeled_info.len + 1}
		data << t
		data << labeled_info
		data << counter
		subtle.zeroize(mut t)
		t = hmac.new(prk, data, sha256.sum, sha256.block_size)
		subtle.zeroize(mut data)
		rem := out_len - out.len
		take := if rem < t.len { rem } else { t.len }
		out << t[..take]
		counter++
	}
	subtle.zeroize(mut t)
	return out
}

// RFC 9180 Section 5.1 KeySchedule(mode_base, shared_secret, info, "", "").
fn key_schedule(role Role, suite CipherSuite, shared_secret []u8, info []u8) !Context {
	suite_id := hpke_suite_id(suite)
	mut psk_id_hash := labeled_extract(suite_id, []u8{}, 'psk_id_hash', []u8{})
	mut info_hash := labeled_extract(suite_id, []u8{}, 'info_hash', info)
	mut ks_context := []u8{cap: 65}
	ks_context << mode_base
	ks_context << psk_id_hash
	ks_context << info_hash

	mut secret := labeled_extract(suite_id, shared_secret, 'secret', []u8{})
	defer {
		subtle.zeroize(mut psk_id_hash)
		subtle.zeroize(mut info_hash)
		subtle.zeroize(mut ks_context)
		subtle.zeroize(mut secret)
	}

	key := labeled_expand(suite_id, secret, 'key', ks_context, 32)!
	base_nonce := labeled_expand(suite_id, secret, 'base_nonce', ks_context, 12)!
	exporter_secret := labeled_expand(suite_id, secret, 'exp', ks_context, 32)!

	return Context{
		suite:           RoleSuite{
			role: role
			kem:  suite.kem
			kdf:  suite.kdf
			aead: suite.aead
		}
		key:             key
		base_nonce:      base_nonce
		exporter_secret: exporter_secret
		seq:             0
	}
}

// setup_sender establishes an HPKE Base-mode sender Context and encapsulated key `enc`
// for recipient `pk` using fresh CSPRNG entropy.
pub fn setup_sender(pk &PublicKey, info []u8, suite CipherSuite) !(Context, []u8) {
	if pk.kem != suite.kem {
		return error('hpke: public key KEM ${pk.kem.name()} does not match suite KEM ${suite.kem.name()}')
	}
	mut enc := []u8{}
	mut shared_secret := []u8{}
	match suite.kem {
		.x25519_mlkem768 {
			enc, shared_secret = hybrid.encaps(&pk.hybrid_ek, mode: .sha3_256)!
		}
		.ml_kem_768 {
			enc, shared_secret = mlkem.encaps(&pk.mlkem_ek)!
		}
	}
	defer {
		subtle.zeroize(mut shared_secret)
	}
	ctx := key_schedule(.sender, suite, shared_secret, info)!
	return ctx, enc
}

// setup_sender_derand deterministically establishes an HPKE Base-mode sender Context
// from explicit KEM randomness (`m` for ML-KEM-768 and optional `eph_sk` for X25519MLKEM768).
// WARNING: Intended ONLY for KAT verification and reproducible tests; production callers
// MUST use `setup_sender`.
pub fn setup_sender_derand(pk &PublicKey, info []u8, m []u8, eph_sk []u8, suite CipherSuite) !(Context, []u8) {
	if pk.kem != suite.kem {
		return error('hpke: public key KEM ${pk.kem.name()} does not match suite KEM ${suite.kem.name()}')
	}
	mut enc := []u8{}
	mut shared_secret := []u8{}
	match suite.kem {
		.x25519_mlkem768 {
			enc, shared_secret = hybrid.encaps_derand(&pk.hybrid_ek, m, eph_sk,
				mode: .sha3_256
			)!
		}
		.ml_kem_768 {
			enc, shared_secret = mlkem.encaps_derand(&pk.mlkem_ek, m)!
		}
	}
	defer {
		subtle.zeroize(mut shared_secret)
	}
	ctx := key_schedule(.sender, suite, shared_secret, info)!
	return ctx, enc
}

// setup_recipient establishes an HPKE Base-mode recipient Context from `sk` and `enc`.
pub fn setup_recipient(sk &SecretKey, enc []u8, info []u8, suite CipherSuite) !Context {
	if sk.zeroized {
		return error('hpke: secret key has been zeroized')
	}
	if sk.kem != suite.kem {
		return error('hpke: secret key KEM ${sk.kem.name()} does not match suite KEM ${suite.kem.name()}')
	}
	if enc.len != suite.kem.enc_size() {
		return error('hpke: invalid encapsulated key length ${enc.len} for ${suite.kem.name()}, expected ${suite.kem.enc_size()}')
	}
	mut shared_secret := match suite.kem {
		.x25519_mlkem768 {
			hybrid.decaps(&sk.hybrid_dk, enc, mode: .sha3_256)!
		}
		.ml_kem_768 {
			mlkem.decaps(&sk.mlkem_dk, enc)!
		}
	}
	defer {
		subtle.zeroize(mut shared_secret)
	}
	return key_schedule(.recipient, suite, shared_secret, info)
}

fn (ctx &Context) compute_nonce() ![]u8 {
	if ctx.seq == max_u64 {
		return error('hpke: sequence number overflow')
	}
	mut nonce := ctx.base_nonce.clone()
	// XOR 8-byte big-endian sequence number into the trailing 8 bytes of the 12-byte nonce.
	for i in 0 .. 8 {
		shift := u32((7 - i) * 8)
		nonce[4 + i] ^= u8(ctx.seq >> shift)
	}
	return nonce
}

// sequence_number returns the current RFC 9180 AEAD message sequence counter.
pub fn (ctx &Context) sequence_number() u64 {
	return ctx.seq
}

// seal encrypts and authenticates `plaintext` with `aad` under the current sequence nonce,
// incrementing the sequence counter on success.
pub fn (mut ctx Context) seal(plaintext []u8, aad []u8) ![]u8 {
	if ctx.zeroized {
		return error('hpke: context has been zeroized')
	}
	if ctx.suite.role != .sender {
		return error('hpke: seal is only valid on sender context')
	}
	mut nonce := ctx.compute_nonce()!
	defer {
		subtle.zeroize(mut nonce)
	}
	ct := match ctx.suite.aead {
		.chacha20_poly1305 {
			chacha20poly1305.encrypt(plaintext, ctx.key, nonce, aad)!
		}
		.aes_256_gcm {
			g := aes.new_aes_gcm(ctx.key)!
			g.encrypt(plaintext, nonce, aad)!
		}
	}
	ctx.seq++
	return ct
}

// open authenticates `aad` and decrypts `ciphertext` under the current sequence nonce,
// incrementing the sequence counter only when authentication succeeds.
pub fn (mut ctx Context) open(ciphertext []u8, aad []u8) ![]u8 {
	if ctx.zeroized {
		return error('hpke: context has been zeroized')
	}
	if ctx.suite.role != .recipient {
		return error('hpke: open is only valid on recipient context')
	}
	mut nonce := ctx.compute_nonce()!
	defer {
		subtle.zeroize(mut nonce)
	}
	pt := match ctx.suite.aead {
		.chacha20_poly1305 {
			chacha20poly1305.decrypt(ciphertext, ctx.key, nonce, aad)!
		}
		.aes_256_gcm {
			g := aes.new_aes_gcm(ctx.key)!
			g.decrypt(ciphertext, nonce, aad)!
		}
	}
	ctx.seq++
	return pt
}

// export_secret derives an application-specific secret of `length` bytes using RFC 9180 Export.
pub fn (ctx &Context) export_secret(exporter_context []u8, length int) ![]u8 {
	if ctx.zeroized {
		return error('hpke: context has been zeroized')
	}
	suite := CipherSuite{
		kem:  ctx.suite.kem
		kdf:  ctx.suite.kdf
		aead: ctx.suite.aead
	}
	return labeled_expand(hpke_suite_id(suite), ctx.exporter_secret, 'sec', exporter_context,
		length)
}

// zeroize securely wipes the AEAD key, base nonce, and exporter secret from this Context.
pub fn (mut ctx Context) zeroize() {
	if ctx.zeroized {
		return
	}
	subtle.zeroize(mut ctx.key)
	subtle.zeroize(mut ctx.base_nonce)
	subtle.zeroize(mut ctx.exporter_secret)
	ctx.zeroized = true
}

// is_zeroized reports whether `zeroize` has been called on this Context.
pub fn (ctx &Context) is_zeroized() bool {
	return ctx.zeroized
}

// seal performs single-shot RFC 9180 Base-mode HPKE encryption to `pk`, returning `(enc, ciphertext)`.
pub fn seal(pk &PublicKey, info []u8, aad []u8, plaintext []u8, suite CipherSuite) !([]u8, []u8) {
	mut ctx, enc := setup_sender(pk, info, suite)!
	defer {
		ctx.zeroize()
	}
	ct := ctx.seal(plaintext, aad)!
	return enc, ct
}

// open performs single-shot RFC 9180 Base-mode HPKE decryption using `sk` and `enc`.
pub fn open(sk &SecretKey, enc []u8, info []u8, aad []u8, ciphertext []u8, suite CipherSuite) ![]u8 {
	mut ctx := setup_recipient(sk, enc, info, suite)!
	defer {
		ctx.zeroize()
	}
	return ctx.open(ciphertext, aad)
}
