module hybrid

import crypto.ed25519
import crypto.rand
import vpqc.mldsa
import vpqc.subtle

// ed25519_public_key_size is the Ed25519 public key length in bytes (32).
pub const ed25519_public_key_size = ed25519.public_key_size

// ed25519_private_key_size is the Ed25519 private key length in bytes (64).
pub const ed25519_private_key_size = ed25519.private_key_size

// ed25519_signature_size is the Ed25519 signature length in bytes (64).
pub const ed25519_signature_size = ed25519.signature_size

// ed25519_mldsa65_domain_tag domain-separates the Ed25519 component of this custom
// `vpqc` composite signature format (NOT IETF LAMPS draft-ietf-lamps-pq-composite-sigs).
pub const ed25519_mldsa65_domain_tag = 'vpqc-ed25519-mldsa65-v1'

// hybrid_sig_public_key_size returns the composite `pk_mldsa65 || pk_ed25519` byte length.
pub fn hybrid_sig_public_key_size() int {
	return mldsa.Kind.ml_dsa_65.public_key_size() + ed25519_public_key_size
}

// hybrid_sig_signature_size returns the composite `sig_mldsa65 || sig_ed25519` byte length.
pub fn hybrid_sig_signature_size() int {
	return mldsa.Kind.ml_dsa_65.signature_size() + ed25519_signature_size
}

// HybridSigOpts configures composite Ed25519 + ML-DSA-65 signing and verification.
// EXPERIMENTAL / CUSTOM CONSTRUCTION: uses `'vpqc-ed25519-mldsa65-v1'` (NOT IETF LAMPS
// draft-ietf-lamps-pq-composite-sigs compliant) and requires `allow_experimental_unaudited: true`.
@[params]
pub struct HybridSigOpts {
pub:
	context                      string
	deterministic                bool
	allow_experimental_unaudited bool
}

// HybridSigPublicKey holds a composite `ML-DSA-65 || Ed25519` verification key.
// EXPERIMENTAL / CUSTOM CONSTRUCTION: NOT IETF LAMPS composite-sigs wire format.
pub struct HybridSigPublicKey {
	mldsa_pk   mldsa.PublicKey
	ed25519_pk []u8
	raw        []u8
}

// HybridSigPrivateKey holds a composite `ML-DSA-65 + Ed25519` signing keypair.
// EXPERIMENTAL / CUSTOM CONSTRUCTION: NOT IETF LAMPS composite-sigs wire format.
pub struct HybridSigPrivateKey {
mut:
	mldsa_sk   mldsa.PrivateKey
	ed25519_sk []u8
	zeroized   bool
}

fn require_experimental_sig(allowed bool, op string) ! {
	if !allowed {
		return error('hybrid: `${op}` uses custom experimental `' + ed25519_mldsa65_domain_tag +
			'` composite signatures (not IETF LAMPS standardized); pass `allow_experimental_unaudited: true` to opt in explicitly')
	}
}

fn build_ed25519_transcript(msg []u8, context string) []u8 {
	tag := ed25519_mldsa65_domain_tag.bytes()
	mut out := []u8{cap: tag.len + 2 + context.len + msg.len}
	out << tag
	out << u8(0)
	out << u8(context.len)
	out << context.bytes()
	out << msg
	return out
}

// generate_sig_keypair generates a fresh composite Ed25519 + ML-DSA-65 signing keypair
// using `crypto.rand.bytes`.
// EXPERIMENTAL / CUSTOM CONSTRUCTION: requires `allow_experimental_unaudited: true`.
pub fn generate_sig_keypair(opts HybridOpts) !HybridSigPrivateKey {
	require_experimental_sig(opts.allow_experimental_unaudited, 'generate_sig_keypair')!
	mldsa_sk := mldsa.generate(.ml_dsa_65)!
	mut ed_seed := rand.bytes(ed25519.seed_size)!
	defer {
		subtle.zeroize(mut ed_seed)
	}
	ed_sk := ed25519.new_key_from_seed(ed_seed)
	return HybridSigPrivateKey{
		mldsa_sk:   mldsa_sk
		ed25519_sk: []u8(ed_sk)
	}
}

// sig_keypair_from_seeds deterministically derives a composite Ed25519 + ML-DSA-65 keypair
// from two 32-byte seeds.
// WARNING: Intended ONLY for KATs and reproducible tests; requires `allow_experimental_unaudited: true`.
pub fn sig_keypair_from_seeds(mldsa_seed []u8, ed25519_seed []u8, opts HybridOpts) !HybridSigPrivateKey {
	require_experimental_sig(opts.allow_experimental_unaudited, 'sig_keypair_from_seeds')!
	if ed25519_seed.len != ed25519.seed_size {
		return error('hybrid: invalid Ed25519 seed length ${ed25519_seed.len}, expected ${ed25519.seed_size}')
	}
	mldsa_sk := mldsa.from_seed(mldsa_seed, .ml_dsa_65)!
	ed_sk := ed25519.new_key_from_seed(ed25519_seed)
	return HybridSigPrivateKey{
		mldsa_sk:   mldsa_sk
		ed25519_sk: []u8(ed_sk)
	}
}

// hybrid_sig_public_key_from_bytes decodes and validates a composite `pk_mldsa65 || pk_ed25519` key.
// EXPERIMENTAL / CUSTOM CONSTRUCTION: requires `allow_experimental_unaudited: true`.
pub fn hybrid_sig_public_key_from_bytes(raw []u8, opts HybridOpts) !HybridSigPublicKey {
	require_experimental_sig(opts.allow_experimental_unaudited, 'hybrid_sig_public_key_from_bytes')!
	expected := hybrid_sig_public_key_size()
	if raw.len != expected {
		return error('hybrid: invalid composite public key length ${raw.len}, expected ${expected}')
	}
	ml_len := mldsa.Kind.ml_dsa_65.public_key_size()
	mldsa_pk := mldsa.public_key_from_bytes(raw[..ml_len], .ml_dsa_65)!
	ed_pk := raw[ml_len..expected].clone()
	if subtle.constant_time_is_zero(ed_pk) == 1 {
		return error('hybrid: Ed25519 public key component cannot be all zeros')
	}
	return HybridSigPublicKey{
		mldsa_pk:   mldsa_pk
		ed25519_pk: ed_pk
		raw:        raw.clone()
	}
}

// public_key returns the composite `ML-DSA-65 || Ed25519` verification key.
pub fn (sk &HybridSigPrivateKey) public_key() !HybridSigPublicKey {
	if sk.zeroized {
		return error('hybrid: composite signing key has been zeroized')
	}
	mldsa_pk := sk.mldsa_sk.public_key()!
	ed_pk := ed25519.PrivateKey(sk.ed25519_sk).public_key()
	mut raw := []u8{cap: hybrid_sig_public_key_size()}
	raw << mldsa_pk.bytes()
	raw << ed_pk
	return HybridSigPublicKey{
		mldsa_pk:   mldsa_pk
		ed25519_pk: ed_pk
		raw:        raw
	}
}

// sign signs `msg` with both ML-DSA-65 and Ed25519, returning `sig_mldsa65 || sig_ed25519`.
// EXPERIMENTAL / CUSTOM CONSTRUCTION: requires `allow_experimental_unaudited: true`.
pub fn (sk &HybridSigPrivateKey) sign(msg []u8, opts HybridSigOpts) ![]u8 {
	require_experimental_sig(opts.allow_experimental_unaudited, 'HybridSigPrivateKey.sign')!
	if sk.zeroized {
		return error('hybrid: composite signing key has been zeroized')
	}
	mldsa.validate_context(opts.context)!
	sig_mldsa := sk.mldsa_sk.sign(msg,
		context:       opts.context
		deterministic: opts.deterministic
	)!
	ed_transcript := build_ed25519_transcript(msg, opts.context)
	sig_ed := ed25519.sign(ed25519.PrivateKey(sk.ed25519_sk), ed_transcript)!

	mut out := []u8{cap: sig_mldsa.len + sig_ed.len}
	out << sig_mldsa
	out << sig_ed
	return out
}

// zeroize securely wipes both ML-DSA-65 and Ed25519 secret key material.
pub fn (mut sk HybridSigPrivateKey) zeroize() {
	if sk.zeroized {
		return
	}
	sk.mldsa_sk.zeroize()
	subtle.zeroize(mut sk.ed25519_sk)
	sk.zeroized = true
}

// is_zeroized reports whether `zeroize` has been called on this composite signing key.
pub fn (sk &HybridSigPrivateKey) is_zeroized() bool {
	return sk.zeroized
}

// bytes returns a copy of the encoded composite public key (`pk_mldsa65 || pk_ed25519`).
pub fn (pk &HybridSigPublicKey) bytes() []u8 {
	return pk.raw.clone()
}

// equal compares two composite public keys in constant time.
pub fn (pk &HybridSigPublicKey) equal(other &HybridSigPublicKey) bool {
	return subtle.constant_time_compare(pk.raw, other.raw) == 1
}

// verify checks BOTH the ML-DSA-65 and Ed25519 signatures over `msg` and `opts`.
// Returns false if either signature component is invalid or malformed.
// EXPERIMENTAL / CUSTOM CONSTRUCTION: requires `allow_experimental_unaudited: true`.
pub fn (pk &HybridSigPublicKey) verify(msg []u8, sig []u8, opts HybridSigOpts) !bool {
	require_experimental_sig(opts.allow_experimental_unaudited, 'HybridSigPublicKey.verify')!
	mldsa.validate_context(opts.context)!
	if sig.len != hybrid_sig_signature_size() {
		return false
	}
	ml_sig_len := mldsa.Kind.ml_dsa_65.signature_size()
	sig_mldsa := sig[..ml_sig_len]
	sig_ed := sig[ml_sig_len..]

	mldsa_ok := pk.mldsa_pk.verify(msg, sig_mldsa, context: opts.context) or { false }
	ed_transcript := build_ed25519_transcript(msg, opts.context)
	ed_ok := ed25519.verify(ed25519.PublicKey(pk.ed25519_pk), ed_transcript, sig_ed) or { false }
	return mldsa_ok && ed_ok
}
