module hpke

import crypto.aes
import crypto.hmac
import crypto.rand
import crypto.sha256
import x.crypto.chacha20poly1305
import x.crypto.curve25519
import vpqc.hybrid
import vpqc.mlkem
import vpqc.subtle

// mode_base is the RFC 9180 Base mode identifier (0x00).
pub const mode_base = u8(0x00)

// x25519_key_size is the DHKEM(X25519, HKDF-SHA256) key and enc byte length (32).
pub const x25519_key_size = 32

const dhkem_x25519_suite_id = [u8(`K`), `E`, `M`, 0x00, 0x20]
const x25519_base_point = [u8(9), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0]

// KemId selects an HPKE Key Encapsulation Mechanism.
// RFC 9180 standardizes ONLY classical KEMs (`dhkem_x25519_hkdf_sha256 = 0x0020`).
// Post-quantum KEM IDs (`ml_kem_768 = 0x0041`, `x25519_mlkem768 = 0x647a`) follow
// IETF `draft-ietf-hpke-pq` (draft/unaudited) and require explicit `allow_experimental_unaudited: true`.
pub enum KemId {
	dhkem_x25519_hkdf_sha256 = 0x0020
	ml_kem_768               = 0x0041
	x25519_mlkem768          = 0x647a
}

// KdfId selects an RFC 9180 Key Derivation Function.
pub enum KdfId {
	hkdf_sha256 = 0x0001
}

// AeadId selects an RFC 9180 AEAD cipher.
pub enum AeadId {
	aes_128_gcm       = 0x0001
	aes_256_gcm       = 0x0002
	chacha20_poly1305 = 0x0003
}

// Role distinguishes sender vs recipient HPKE encryption contexts.
pub enum Role {
	sender
	recipient
}

// KeyOpts gates experimental/draft PQ-HPKE key generation and decoding.
// Standardized RFC 9180 `dhkem_x25519_hkdf_sha256` works without opt-in;
// `ml_kem_768` and `x25519_mlkem768` require `allow_experimental_unaudited: true`.
@[params]
pub struct KeyOpts {
pub:
	allow_experimental_unaudited bool
}

// CipherSuite configures the KEM, KDF, and AEAD algorithms for an HPKE session.
// Defaults to RFC 9180 standardized `DHKEM(X25519, HKDF-SHA256)` + `HKDF-SHA256` +
// `ChaCha20-Poly1305`. Draft PQ-HPKE (`ml_kem_768`, `x25519_mlkem768`) requires explicit
// `allow_experimental_unaudited: true`.
@[params]
pub struct CipherSuite {
pub:
	kem                          KemId  = .dhkem_x25519_hkdf_sha256
	kdf                          KdfId  = .hkdf_sha256
	aead                         AeadId = .chacha20_poly1305
	allow_experimental_unaudited bool
}

// PublicKey wraps a validated recipient HPKE public key.
pub struct PublicKey {
	kem        KemId
	dhkem_pk   []u8
	hybrid_ek  hybrid.EncapsulationKey
	mlkem_ek   mlkem.EncapsulationKey
	raw_length int
}

// SecretKey wraps a recipient HPKE private key.
pub struct SecretKey {
	kem KemId
mut:
	dhkem_sk  []u8
	dhkem_pk  []u8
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

// is_standardized_rfc9180 reports whether `k` is standardized in finalized RFC 9180.
// Returns true only for `dhkem_x25519_hkdf_sha256`; PQ KEMs belong to `draft-ietf-hpke-pq`.
pub fn (k KemId) is_standardized_rfc9180() bool {
	return k == .dhkem_x25519_hkdf_sha256
}

// name returns the canonical KEM algorithm name.
pub fn (k KemId) name() string {
	return match k {
		.dhkem_x25519_hkdf_sha256 { 'DHKEM(X25519, HKDF-SHA256)' }
		.ml_kem_768 { 'ML-KEM-768' }
		.x25519_mlkem768 { 'X25519MLKEM768' }
	}
}

// enc_size returns the encapsulated key (`enc`) byte length for this KEM.
pub fn (k KemId) enc_size() int {
	return match k {
		.dhkem_x25519_hkdf_sha256 { x25519_key_size }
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

// key_size returns the RFC 9180 AEAD key length `Nk` in bytes.
pub fn (a AeadId) key_size() int {
	return match a {
		.aes_128_gcm { 16 }
		.aes_256_gcm { 32 }
		.chacha20_poly1305 { 32 }
	}
}

fn require_hpke_opt_in(kem KemId, allowed bool) ! {
	if !kem.is_standardized_rfc9180() && !allowed {
		return error('hpke: KEM ${kem.name()} is governed by draft-ietf-hpke-pq (not finalized RFC 9180); pass `allow_experimental_unaudited: true` to opt in explicitly')
	}
}

fn dhkem_public_from_scalar(scalar []u8) ![]u8 {
	if scalar.len != x25519_key_size {
		return error('hpke: invalid X25519 scalar length ${scalar.len}, expected ${x25519_key_size}')
	}
	if subtle.constant_time_is_zero(scalar) == 1 {
		return error('hpke: X25519 scalar cannot be all zeros')
	}
	mut sk_work := scalar.clone()
	defer {
		subtle.zeroize(mut sk_work)
	}
	return curve25519.x25519(mut sk_work, x25519_base_point)
}

fn dhkem_shared(scalar []u8, peer_pk []u8) ![]u8 {
	if scalar.len != x25519_key_size {
		return error('hpke: invalid X25519 scalar length ${scalar.len}, expected ${x25519_key_size}')
	}
	if peer_pk.len != x25519_key_size {
		return error('hpke: invalid X25519 public key length ${peer_pk.len}, expected ${x25519_key_size}')
	}
	if subtle.constant_time_is_zero(peer_pk) == 1 {
		return error('hpke: X25519 public key is all zeros')
	}
	mut sk_work := scalar.clone()
	defer {
		subtle.zeroize(mut sk_work)
	}
	ss := curve25519.x25519(mut sk_work, peer_pk)!
	if subtle.constant_time_is_zero(ss) == 1 {
		return error('hpke: X25519 produced an all-zero shared secret')
	}
	return ss
}

// PublicKey.for_x25519 wraps a validated 32-byte RFC 9180 `DHKEM(X25519, HKDF-SHA256)` public key.
pub fn PublicKey.for_x25519(raw []u8) !PublicKey {
	if raw.len != x25519_key_size {
		return error('hpke: invalid X25519 public key length ${raw.len}, expected ${x25519_key_size}')
	}
	if subtle.constant_time_is_zero(raw) == 1 {
		return error('hpke: X25519 public key cannot be all zeros')
	}
	return PublicKey{
		kem:        .dhkem_x25519_hkdf_sha256
		dhkem_pk:   raw.clone()
		raw_length: x25519_key_size
	}
}

// PublicKey.for_x25519_mlkem768 wraps a validated `X25519MLKEM768` encapsulation key.
// EXPERIMENTAL / DRAFT (`draft-ietf-hpke-pq`): requires `allow_experimental_unaudited: true`.
pub fn PublicKey.for_x25519_mlkem768(ek hybrid.EncapsulationKey, opts KeyOpts) !PublicKey {
	require_hpke_opt_in(.x25519_mlkem768, opts.allow_experimental_unaudited)!
	return PublicKey{
		kem:        .x25519_mlkem768
		hybrid_ek:  ek
		raw_length: hybrid.encapsulation_key_size
	}
}

// PublicKey.for_mlkem768 wraps a validated `ML-KEM-768` encapsulation key.
// EXPERIMENTAL / DRAFT (`draft-ietf-hpke-pq`): requires `allow_experimental_unaudited: true`.
pub fn PublicKey.for_mlkem768(ek mlkem.EncapsulationKey, opts KeyOpts) !PublicKey {
	require_hpke_opt_in(.ml_kem_768, opts.allow_experimental_unaudited)!
	if ek.kind() != .ml_kem_768 {
		return error('hpke: expected ML-KEM-768 encapsulation key')
	}
	return PublicKey{
		kem:        .ml_kem_768
		mlkem_ek:   ek
		raw_length: mlkem.ek_size_768
	}
}

// PublicKey.from_bytes decodes and validates a recipient HPKE public key for `kem`.
// PQ KEMs require `allow_experimental_unaudited: true`.
pub fn PublicKey.from_bytes(kem KemId, raw []u8, opts KeyOpts) !PublicKey {
	require_hpke_opt_in(kem, opts.allow_experimental_unaudited)!
	return match kem {
		.dhkem_x25519_hkdf_sha256 {
			PublicKey.for_x25519(raw)
		}
		.x25519_mlkem768 {
			ek := hybrid.encapsulation_key_from_bytes(raw,
				allow_experimental_unaudited: opts.allow_experimental_unaudited
			)!
			PublicKey.for_x25519_mlkem768(ek, opts)
		}
		.ml_kem_768 {
			ek := mlkem.encapsulation_key_from_bytes(.ml_kem_768, raw)!
			PublicKey.for_mlkem768(ek, opts)
		}
	}
}

// SecretKey.for_x25519 wraps a validated 32-byte RFC 9180 `DHKEM(X25519, HKDF-SHA256)` private key.
pub fn SecretKey.for_x25519(raw []u8) !SecretKey {
	pk := dhkem_public_from_scalar(raw)!
	return SecretKey{
		kem:      .dhkem_x25519_hkdf_sha256
		dhkem_sk: raw.clone()
		dhkem_pk: pk
	}
}

// SecretKey.for_x25519_mlkem768 wraps a validated `X25519MLKEM768` decapsulation key.
// EXPERIMENTAL / DRAFT (`draft-ietf-hpke-pq`): requires `allow_experimental_unaudited: true`.
pub fn SecretKey.for_x25519_mlkem768(dk hybrid.DecapsulationKey, opts KeyOpts) !SecretKey {
	require_hpke_opt_in(.x25519_mlkem768, opts.allow_experimental_unaudited)!
	return SecretKey{
		kem:       .x25519_mlkem768
		hybrid_dk: dk
	}
}

// SecretKey.for_mlkem768 wraps a validated `ML-KEM-768` decapsulation key.
// EXPERIMENTAL / DRAFT (`draft-ietf-hpke-pq`): requires `allow_experimental_unaudited: true`.
pub fn SecretKey.for_mlkem768(dk mlkem.DecapsulationKey, opts KeyOpts) !SecretKey {
	require_hpke_opt_in(.ml_kem_768, opts.allow_experimental_unaudited)!
	if dk.kind() != .ml_kem_768 {
		return error('hpke: expected ML-KEM-768 decapsulation key')
	}
	return SecretKey{
		kem:      .ml_kem_768
		mlkem_dk: dk
	}
}

// SecretKey.from_bytes decodes and validates a recipient HPKE private key for `kem`.
// PQ KEMs require `allow_experimental_unaudited: true`.
pub fn SecretKey.from_bytes(kem KemId, raw []u8, opts KeyOpts) !SecretKey {
	require_hpke_opt_in(kem, opts.allow_experimental_unaudited)!
	return match kem {
		.dhkem_x25519_hkdf_sha256 {
			SecretKey.for_x25519(raw)
		}
		.x25519_mlkem768 {
			dk := hybrid.decapsulation_key_from_bytes(raw,
				allow_experimental_unaudited: opts.allow_experimental_unaudited
			)!
			SecretKey.for_x25519_mlkem768(dk, opts)
		}
		.ml_kem_768 {
			dk := mlkem.decapsulation_key_from_bytes(.ml_kem_768, raw)!
			SecretKey.for_mlkem768(dk, opts)
		}
	}
}

// derive_keypair deterministically derives an RFC 9180 Section 4.1 / 7.1.3 `DHKEM(X25519, HKDF-SHA256)`
// keypair from `ikm` (at least 32 bytes). Intended for RFC 9180 KAT verification and deterministic tests.
pub fn derive_keypair(kem KemId, ikm []u8, opts KeyOpts) !(PublicKey, SecretKey) {
	require_hpke_opt_in(kem, opts.allow_experimental_unaudited)!
	if kem != .dhkem_x25519_hkdf_sha256 {
		return error('hpke: derive_keypair currently supports only DHKEM(X25519, HKDF-SHA256)')
	}
	if ikm.len < x25519_key_size {
		return error('hpke: ikm length ${ikm.len} must be >= ${x25519_key_size}')
	}
	mut dkp_prk := labeled_extract(dhkem_x25519_suite_id[..], []u8{}, 'dkp_prk', ikm)
	defer {
		subtle.zeroize(mut dkp_prk)
	}
	mut sk_bytes := labeled_expand(dhkem_x25519_suite_id[..], dkp_prk, 'sk', []u8{}, x25519_key_size)!
	defer {
		subtle.zeroize(mut sk_bytes)
	}
	sk := SecretKey.for_x25519(sk_bytes)!
	pk := sk.public_key()!
	return pk, sk
}

// generate_keypair generates a fresh recipient HPKE keypair for `kem` using `crypto.rand.bytes`.
// Standardized RFC 9180 `.dhkem_x25519_hkdf_sha256` works by default; draft PQ KEMs require
// `allow_experimental_unaudited: true`.
pub fn generate_keypair(kem KemId, opts KeyOpts) !(PublicKey, SecretKey) {
	require_hpke_opt_in(kem, opts.allow_experimental_unaudited)!
	return match kem {
		.dhkem_x25519_hkdf_sha256 {
			mut ikm := rand.bytes(x25519_key_size)!
			defer {
				subtle.zeroize(mut ikm)
			}
			derive_keypair(.dhkem_x25519_hkdf_sha256, ikm, opts)
		}
		.x25519_mlkem768 {
			ek, dk := hybrid.keygen(allow_experimental_unaudited: opts.allow_experimental_unaudited)!
			pk := PublicKey.for_x25519_mlkem768(ek, opts)!
			sk := SecretKey.for_x25519_mlkem768(dk, opts)!
			pk, sk
		}
		.ml_kem_768 {
			ek, dk := mlkem.keygen(.ml_kem_768)!
			pk := PublicKey.for_mlkem768(ek, opts)!
			sk := SecretKey.for_mlkem768(dk, opts)!
			pk, sk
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
		.dhkem_x25519_hkdf_sha256 { pk.dhkem_pk.clone() }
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
		.dhkem_x25519_hkdf_sha256 {
			PublicKey.for_x25519(sk.dhkem_pk)
		}
		.x25519_mlkem768 {
			ek := sk.hybrid_dk.encapsulation_key()!
			PublicKey.for_x25519_mlkem768(ek, allow_experimental_unaudited: true)
		}
		.ml_kem_768 {
			ek := sk.mlkem_dk.encapsulation_key()!
			PublicKey.for_mlkem768(ek, allow_experimental_unaudited: true)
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
		.dhkem_x25519_hkdf_sha256 { sk.dhkem_sk.clone() }
		.x25519_mlkem768 { sk.hybrid_dk.bytes() }
		.ml_kem_768 { sk.mlkem_dk.bytes() }
	}
}

// zeroize securely wipes the underlying secret key material and rejects future operations.
pub fn (mut sk SecretKey) zeroize() {
	if sk.zeroized {
		return
	}
	match sk.kem {
		.dhkem_x25519_hkdf_sha256 {
			subtle.zeroize(mut sk.dhkem_sk)
			subtle.zeroize(mut sk.dhkem_pk)
		}
		.x25519_mlkem768 {
			sk.hybrid_dk.zeroize()
		}
		.ml_kem_768 {
			sk.mlkem_dk.zeroize()
		}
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
fn labeled_extract(suite_id []u8, salt []u8, label string, ikm []u8) []u8 {
	xkey := if salt.len == 0 { []u8{len: 32} } else { salt }
	mut msg := []u8{cap: 7 + suite_id.len + label.len + ikm.len}
	msg << 'HPKE-v1'.bytes()
	msg << suite_id
	msg << label.bytes()
	msg << ikm
	defer {
		subtle.zeroize(mut msg)
	}
	return hmac.new(xkey, msg, sha256.sum, sha256.block_size)
}

// RFC 9180 Section 4 LabeledExpand: Expand(prk, I2OSP(L, 2) || "HPKE-v1" || suite_id || label || info, L).
fn labeled_expand(suite_id []u8, prk []u8, label string, info []u8, out_len int) ![]u8 {
	if out_len < 0 || out_len > 255 * 32 {
		return error('hpke: invalid LabeledExpand output length ${out_len}')
	}
	if out_len == 0 {
		return []u8{}
	}
	l_bytes := u16_be(u16(out_len))
	mut labeled_info := []u8{cap: 2 + 7 + suite_id.len + label.len + info.len}
	labeled_info << l_bytes[..]
	labeled_info << 'HPKE-v1'.bytes()
	labeled_info << suite_id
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

fn dhkem_encap(pk_r []u8, eph_sk []u8) !([]u8, []u8) {
	pk_e := dhkem_public_from_scalar(eph_sk)!
	mut dh := dhkem_shared(eph_sk, pk_r)!
	defer {
		subtle.zeroize(mut dh)
	}
	mut kem_context := []u8{cap: 64}
	kem_context << pk_e
	kem_context << pk_r
	mut eae_prk := labeled_extract(dhkem_x25519_suite_id[..], []u8{}, 'eae_prk', dh)
	defer {
		subtle.zeroize(mut eae_prk)
	}
	ss := labeled_expand(dhkem_x25519_suite_id[..], eae_prk, 'shared_secret', kem_context,
		32)!
	return pk_e, ss
}

fn dhkem_decap(sk_r []u8, pk_r []u8, enc []u8) ![]u8 {
	mut dh := dhkem_shared(sk_r, enc)!
	defer {
		subtle.zeroize(mut dh)
	}
	mut kem_context := []u8{cap: 64}
	kem_context << enc
	kem_context << pk_r
	mut eae_prk := labeled_extract(dhkem_x25519_suite_id[..], []u8{}, 'eae_prk', dh)
	defer {
		subtle.zeroize(mut eae_prk)
	}
	return labeled_expand(dhkem_x25519_suite_id[..], eae_prk, 'shared_secret', kem_context,
		32)
}

// RFC 9180 Section 5.1 KeySchedule(mode_base, shared_secret, info, "", "").
fn key_schedule(role Role, suite CipherSuite, shared_secret []u8, info []u8) !Context {
	suite_id := hpke_suite_id(suite)
	mut psk_id_hash := labeled_extract(suite_id[..], []u8{}, 'psk_id_hash', []u8{})
	mut info_hash := labeled_extract(suite_id[..], []u8{}, 'info_hash', info)
	mut ks_context := []u8{cap: 65}
	ks_context << mode_base
	ks_context << psk_id_hash
	ks_context << info_hash

	mut secret := labeled_extract(suite_id[..], shared_secret, 'secret', []u8{})
	defer {
		subtle.zeroize(mut psk_id_hash)
		subtle.zeroize(mut info_hash)
		subtle.zeroize(mut ks_context)
		subtle.zeroize(mut secret)
	}

	key := labeled_expand(suite_id[..], secret, 'key', ks_context, suite.aead.key_size())!
	base_nonce := labeled_expand(suite_id[..], secret, 'base_nonce', ks_context, 12)!
	exporter_secret := labeled_expand(suite_id[..], secret, 'exp', ks_context, 32)!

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
// Standardized RFC 9180 `.dhkem_x25519_hkdf_sha256` works by default; draft PQ KEMs require
// `allow_experimental_unaudited: true`.
pub fn setup_sender(pk &PublicKey, info []u8, suite CipherSuite) !(Context, []u8) {
	require_hpke_opt_in(suite.kem, suite.allow_experimental_unaudited)!
	if pk.kem != suite.kem {
		return error('hpke: public key KEM ${pk.kem.name()} does not match suite KEM ${suite.kem.name()}')
	}
	mut enc := []u8{}
	mut shared_secret := []u8{}
	match suite.kem {
		.dhkem_x25519_hkdf_sha256 {
			mut ikm := rand.bytes(x25519_key_size)!
			mut dkp_prk := labeled_extract(dhkem_x25519_suite_id[..], []u8{}, 'dkp_prk',
				ikm)
			mut eph_sk := labeled_expand(dhkem_x25519_suite_id[..], dkp_prk, 'sk', []u8{},
				x25519_key_size)!
			subtle.zeroize(mut ikm)
			subtle.zeroize(mut dkp_prk)
			defer {
				subtle.zeroize(mut eph_sk)
			}
			enc, shared_secret = dhkem_encap(pk.dhkem_pk, eph_sk)!
		}
		.x25519_mlkem768 {
			enc, shared_secret = hybrid.encaps(&pk.hybrid_ek,
				mode:                         .xwing_sha3_256
				allow_experimental_unaudited: true
			)!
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
// from explicit KEM randomness (`m` for ML-KEM-768 and/or `eph_sk` for X25519/X25519MLKEM768).
// WARNING: Intended ONLY for KAT verification and reproducible tests; production callers
// MUST use `setup_sender`.
pub fn setup_sender_derand(pk &PublicKey, info []u8, m []u8, eph_sk []u8, suite CipherSuite) !(Context, []u8) {
	require_hpke_opt_in(suite.kem, suite.allow_experimental_unaudited)!
	if pk.kem != suite.kem {
		return error('hpke: public key KEM ${pk.kem.name()} does not match suite KEM ${suite.kem.name()}')
	}
	mut enc := []u8{}
	mut shared_secret := []u8{}
	match suite.kem {
		.dhkem_x25519_hkdf_sha256 {
			enc, shared_secret = dhkem_encap(pk.dhkem_pk, eph_sk)!
		}
		.x25519_mlkem768 {
			enc, shared_secret = hybrid.encaps_derand(&pk.hybrid_ek, m, eph_sk,
				mode:                         .xwing_sha3_256
				allow_experimental_unaudited: true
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
// Standardized RFC 9180 `.dhkem_x25519_hkdf_sha256` works by default; draft PQ KEMs require
// `allow_experimental_unaudited: true`.
pub fn setup_recipient(sk &SecretKey, enc []u8, info []u8, suite CipherSuite) !Context {
	require_hpke_opt_in(suite.kem, suite.allow_experimental_unaudited)!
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
		.dhkem_x25519_hkdf_sha256 {
			dhkem_decap(sk.dhkem_sk, sk.dhkem_pk, enc)!
		}
		.x25519_mlkem768 {
			hybrid.decaps(&sk.hybrid_dk, enc,
				mode:                         .xwing_sha3_256
				allow_experimental_unaudited: true
			)!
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
		.aes_128_gcm, .aes_256_gcm {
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
		.aes_128_gcm, .aes_256_gcm {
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
	sid := hpke_suite_id(suite)
	return labeled_expand(sid[..], ctx.exporter_secret, 'sec', exporter_context, length)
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
// Defaults to RFC 9180 `DHKEM(X25519, HKDF-SHA256)`. Draft PQ KEMs require `allow_experimental_unaudited: true`.
pub fn seal(pk &PublicKey, info []u8, aad []u8, plaintext []u8, suite CipherSuite) !([]u8, []u8) {
	mut ctx, enc := setup_sender(pk, info, suite)!
	defer {
		ctx.zeroize()
	}
	ct := ctx.seal(plaintext, aad)!
	return enc, ct
}

// open performs single-shot RFC 9180 Base-mode HPKE decryption using `sk` and `enc`.
// Defaults to RFC 9180 `DHKEM(X25519, HKDF-SHA256)`. Draft PQ KEMs require `allow_experimental_unaudited: true`.
pub fn open(sk &SecretKey, enc []u8, info []u8, aad []u8, ciphertext []u8, suite CipherSuite) ![]u8 {
	mut ctx := setup_recipient(sk, enc, info, suite)!
	defer {
		ctx.zeroize()
	}
	return ctx.open(ciphertext, aad)
}
