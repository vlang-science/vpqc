module mldsa

// max_context_len is the FIPS 204 maximum context string length (255 bytes).
pub const max_context_len = 255

// seed_size is the FIPS 204 key generation seed length (32 bytes).
pub const seed_size = 32

const q = i32(8380417)
const qinv = i32(58728449) // q^(-1) mod 2^32
const n = 256
const d = 13
const max_k = 8
const max_l = 7
const max_sign_attempts = 512

// Poly represents a 256-coefficient polynomial over Z_8380417.
type Poly = [256]i32

// Kind selects a standardized FIPS 204 ML-DSA parameter set.
pub enum Kind {
	ml_dsa_44
	ml_dsa_65
	ml_dsa_87
}

struct Params {
	k              int
	l              int
	eta            int
	gamma1_bits    int
	gamma1_val     i32
	gamma2_div     int // 88 for ML-DSA-44, 32 for ML-DSA-65/87
	gamma2_val     i32 // (q-1)/gamma2_div
	lambda         int
	tau            int
	omega          int
	beta           i32 // tau * eta
	polyz_packed   int // (gamma1_bits + 1) * 32
	polyw1_packed  int // 192 for gamma2_div==88, 128 for gamma2_div==32
	polyeta_packed int // 96 for eta==2, 128 for eta==4
	pk_size        int
	sk_size        int
	sig_size       int
}

const params_44 = Params{
	k:              4
	l:              4
	eta:            2
	gamma1_bits:    17
	gamma1_val:     1 << 17
	gamma2_div:     88
	gamma2_val:     (q - 1) / 88
	lambda:         128
	tau:            39
	omega:          80
	beta:           78
	polyz_packed:   576
	polyw1_packed:  192
	polyeta_packed: 96
	pk_size:        1312
	sk_size:        2560
	sig_size:       2420
}

const params_65 = Params{
	k:              6
	l:              5
	eta:            4
	gamma1_bits:    19
	gamma1_val:     1 << 19
	gamma2_div:     32
	gamma2_val:     (q - 1) / 32
	lambda:         192
	tau:            49
	omega:          55
	beta:           196
	polyz_packed:   640
	polyw1_packed:  128
	polyeta_packed: 128
	pk_size:        1952
	sk_size:        4032
	sig_size:       3309
}

const params_87 = Params{
	k:              8
	l:              7
	eta:            2
	gamma1_bits:    19
	gamma1_val:     1 << 19
	gamma2_div:     32
	gamma2_val:     (q - 1) / 32
	lambda:         256
	tau:            60
	omega:          75
	beta:           120
	polyz_packed:   640
	polyw1_packed:  128
	polyeta_packed: 96
	pk_size:        2592
	sk_size:        4896
	sig_size:       4627
}

fn (k Kind) params() Params {
	return match k {
		.ml_dsa_44 { params_44 }
		.ml_dsa_65 { params_65 }
		.ml_dsa_87 { params_87 }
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
	return k.params().pk_size
}

// private_key_size returns the encoded semi-expanded private key length in bytes.
pub fn (k Kind) private_key_size() int {
	return k.params().sk_size
}

// signature_size returns the encoded signature length in bytes.
pub fn (k Kind) signature_size() int {
	return k.params().sig_size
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

// SignerOpts configures FIPS 204 signing and verification domain separation.
@[params]
pub struct SignerOpts {
pub:
	context       string
	deterministic bool
	prehash       PreHash = .none
}
