module mldsa

import x.crypto.mldsa as stdmldsa
import vpqc.subtle

// max_context_len is the FIPS 204 maximum context string length (255 bytes).
pub const max_context_len = 255

// seed_size is the FIPS 204 key generation seed length (32 bytes).
pub const seed_size = stdmldsa.seed_size

// Kind selects a standardized FIPS 204 ML-DSA parameter set.
pub enum Kind {
	ml_dsa_44
	ml_dsa_65
	ml_dsa_87
}

fn (k Kind) to_std() stdmldsa.Kind {
	return match k {
		.ml_dsa_44 { stdmldsa.Kind.ml_dsa_44 }
		.ml_dsa_65 { stdmldsa.Kind.ml_dsa_65 }
		.ml_dsa_87 { stdmldsa.Kind.ml_dsa_87 }
	}
}

// name returns the canonical FIPS 204 algorithm name.
pub fn (k Kind) name() string {
	return match k {
		.ml_dsa_44 { 'ML-DSA-44' }
		.ml_dsa_65 { 'ML-DSA-65' }
		.ml_dsa_87 { 'ML-DSA-87' }
	}
}

// public_key_size returns the encoded public key length in bytes.
pub fn (k Kind) public_key_size() int {
	return k.to_std().public_key_size()
}

// private_key_size returns the encoded semi-expanded private key length in bytes.
pub fn (k Kind) private_key_size() int {
	return k.to_std().private_key_size()
}

// signature_size returns the encoded signature length in bytes.
pub fn (k Kind) signature_size() int {
	return k.to_std().signature_size()
}

// PreHash selects the pre-hash function for FIPS 204 HashML-DSA.
pub enum PreHash {
	none
	sha2_224
	sha2_256
	sha2_384
	sha2_512
	sha2_512_224
	sha2_512_256
	sha3_224
	sha3_256
	sha3_384
	sha3_512
	shake_128
	shake_256
}

fn (ph PreHash) to_std() stdmldsa.PreHash {
	return match ph {
		.none { stdmldsa.PreHash.none }
		.sha2_224 { stdmldsa.PreHash.sha2_224 }
		.sha2_256 { stdmldsa.PreHash.sha2_256 }
		.sha2_384 { stdmldsa.PreHash.sha2_384 }
		.sha2_512 { stdmldsa.PreHash.sha2_512 }
		.sha2_512_224 { stdmldsa.PreHash.sha2_512_224 }
		.sha2_512_256 { stdmldsa.PreHash.sha2_512_256 }
		.sha3_224 { stdmldsa.PreHash.sha3_224 }
		.sha3_256 { stdmldsa.PreHash.sha3_256 }
		.sha3_384 { stdmldsa.PreHash.sha3_384 }
		.sha3_512 { stdmldsa.PreHash.sha3_512 }
		.shake_128 { stdmldsa.PreHash.shake_128 }
		.shake_256 { stdmldsa.PreHash.shake_256 }
	}
}

// SignerOpts configures FIPS 204 signing and verification domain separation.
@[params]
pub struct SignerOpts {
pub:
	context       string
	deterministic bool
	prehash       PreHash = .none
}

// PrivateKey wraps a validated FIPS 204 ML-DSA signing key.
pub struct PrivateKey {
	kind Kind
mut:
	inner    stdmldsa.PrivateKey
	zeroized bool
}

// PublicKey wraps a validated FIPS 204 ML-DSA verification key.
pub struct PublicKey {
	kind  Kind
	inner stdmldsa.PublicKey
}

// validate_context ensures `context` obeys FIPS 204's 255-byte maximum.
pub fn validate_context(context string) ! {
	if context.len > max_context_len {
		return error('mldsa: context length ${context.len} exceeds FIPS 204 maximum ${max_context_len}')
	}
}

// generate creates a fresh ML-DSA signing keypair using `crypto.rand.bytes`.
pub fn generate(kind Kind) !PrivateKey {
	inner := stdmldsa.PrivateKey.generate(kind.to_std())!
	return PrivateKey{
		kind:  kind
		inner: inner
	}
}

// from_seed deterministically derives an ML-DSA signing keypair from a 32-byte `seed`.
// WARNING: Deterministic seed derivation should only be used for NIST KAT verification,
// reproducible tests, or audited key-derivation hierarchies; production callers should
// prefer `generate`.
pub fn from_seed(seed []u8, kind Kind) !PrivateKey {
	if seed.len != seed_size {
		return error('mldsa: invalid seed length ${seed.len}, expected ${seed_size}')
	}
	inner := stdmldsa.PrivateKey.from_seed(seed, kind.to_std())!
	return PrivateKey{
		kind:  kind
		inner: inner
	}
}

// private_key_from_bytes decodes and validates a semi-expanded FIPS 204 private key.
pub fn private_key_from_bytes(raw []u8, kind Kind) !PrivateKey {
	expected := kind.private_key_size()
	if raw.len != expected {
		return error('mldsa: invalid private key length ${raw.len} for ${kind.name()}, expected ${expected}')
	}
	inner := stdmldsa.PrivateKey.from_bytes(raw, kind.to_std())!
	return PrivateKey{
		kind:  kind
		inner: inner
	}
}

// public_key_from_bytes decodes and validates a FIPS 204 public key.
pub fn public_key_from_bytes(raw []u8, kind Kind) !PublicKey {
	expected := kind.public_key_size()
	if raw.len != expected {
		return error('mldsa: invalid public key length ${raw.len} for ${kind.name()}, expected ${expected}')
	}
	inner := stdmldsa.PublicKey.from_bytes(raw, kind.to_std())!
	return PublicKey{
		kind:  kind
		inner: inner
	}
}

// kind returns the ML-DSA parameter set for this private key.
pub fn (sk &PrivateKey) kind() Kind {
	return sk.kind
}

// public_key returns the corresponding verification key.
pub fn (sk &PrivateKey) public_key() !PublicKey {
	if sk.zeroized {
		return error('mldsa: private key has been zeroized')
	}
	pk := sk.inner.public_key()
	return PublicKey{
		kind:  sk.kind
		inner: *pk
	}
}

// bytes returns the semi-expanded private key encoding.
// Call `mldsa.zeroize_bytes(mut b)` after serialization.
pub fn (sk &PrivateKey) bytes() ![]u8 {
	if sk.zeroized {
		return error('mldsa: private key has been zeroized')
	}
	return sk.inner.bytes()
}

// seed returns the 32-byte key generation seed when the key was created via `generate` or `from_seed`.
// Call `mldsa.zeroize_bytes(mut s)` after use.
pub fn (sk &PrivateKey) seed() ![]u8 {
	if sk.zeroized {
		return error('mldsa: private key has been zeroized')
	}
	return sk.inner.seed()
}

// sign signs `msg` under FIPS 204 ML-DSA (or HashML-DSA when `prehash != .none`).
pub fn (sk &PrivateKey) sign(msg []u8, opts SignerOpts) ![]u8 {
	if sk.zeroized {
		return error('mldsa: private key has been zeroized')
	}
	validate_context(opts.context)!
	return sk.inner.sign(msg,
		context:       opts.context
		deterministic: opts.deterministic
		prehash:       opts.prehash.to_std()
	)
}

// sign_mu signs a precomputed 64-byte `mu` digest using explicit 32-byte `rnd`.
// WARNING: External `rnd` injection is intended for ACVP/KAT tests; production callers
// should use `sign`.
pub fn (sk &PrivateKey) sign_mu(mu []u8, rnd []u8) ![]u8 {
	if sk.zeroized {
		return error('mldsa: private key has been zeroized')
	}
	if mu.len != 64 {
		return error('mldsa: mu must be 64 bytes, got ${mu.len}')
	}
	if rnd.len != 32 {
		return error('mldsa: rnd must be 32 bytes, got ${rnd.len}')
	}
	return sk.inner.sign_mu(mu, rnd)
}

// zeroize wipes the underlying private key structure (including heap-allocated NTT
// buffers) in place using volatile writes via `crypto.subtle.secure_zero` and marks
// the key handle as zeroized so further operations fail.
pub fn (mut sk PrivateKey) zeroize() {
	if sk.zeroized {
		return
	}
	sk.inner.zeroize()
	unsafe {
		subtle.wipe_bytes(&sk.inner, int(sizeof(stdmldsa.PrivateKey)))
	}
	sk.zeroized = true
}

// is_zeroized reports whether `zeroize` has been called on this key handle.
pub fn (sk &PrivateKey) is_zeroized() bool {
	return sk.zeroized
}

// zeroize_bytes securely wipes a serialized private key or seed byte slice.
pub fn zeroize_bytes(mut buf []u8) {
	subtle.zeroize(mut buf)
}

// kind returns the ML-DSA parameter set for this public key.
pub fn (pk &PublicKey) kind() Kind {
	return pk.kind
}

// bytes returns the encoded public key bytes.
pub fn (pk &PublicKey) bytes() []u8 {
	return pk.inner.bytes()
}

// tr returns the 64-byte transcript hash H(pk).
pub fn (pk &PublicKey) tr() []u8 {
	return pk.inner.tr()
}

// equal compares two public keys in constant time.
pub fn (pk &PublicKey) equal(other &PublicKey) bool {
	return pk.kind == other.kind && pk.inner.equal(&other.inner)
}

// verify checks a FIPS 204 signature against `msg` and `opts`, validating signature length
// and context bounds.
pub fn (pk &PublicKey) verify(msg []u8, sig []u8, opts SignerOpts) !bool {
	validate_context(opts.context)!
	if sig.len != pk.kind.signature_size() {
		return false
	}
	return pk.inner.verify(msg, sig,
		context: opts.context
		prehash: opts.prehash.to_std()
	)
}

// verify_mu checks a FIPS 204 signature against a precomputed 64-byte `mu` digest.
pub fn (pk &PublicKey) verify_mu(mu []u8, sig []u8) !bool {
	if mu.len != 64 {
		return error('mldsa: mu must be 64 bytes, got ${mu.len}')
	}
	if sig.len != pk.kind.signature_size() {
		return false
	}
	return pk.inner.verify_mu(mu, sig)
}
