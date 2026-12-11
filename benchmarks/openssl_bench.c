#include <openssl/evp.h>
#include <openssl/params.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int64_t now_ns(void) {
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

static int cmp_double(const void* a, const void* b) {
	double da = *(const double*)a;
	double db = *(const double*)b;
	return (da > db) - (da < db);
}

static void print_stats(const char* name, int64_t* samples_ns, int n) {
	double* us = (double*)malloc((size_t)n * sizeof(double));
	double sum = 0.0;
	for (int i = 0; i < n; i++) {
		us[i] = (double)samples_ns[i] / 1000.0;
		sum += us[i];
	}
	qsort(us, (size_t)n, sizeof(double), cmp_double);
	double median = (n % 2 == 1) ? us[n / 2] : (us[n / 2 - 1] + us[n / 2]) / 2.0;
	int p95_idx = (n * 95) / 100;
	if (p95_idx >= n) {
		p95_idx = n - 1;
	}
	double mean_us = sum / (double)n;
	double ops_s = (mean_us > 0.0) ? (1000000.0 / mean_us) : 0.0;
	printf("%s\t%d\t%.1f\t%.1f\t%.1f\t%.1f\n", name, n, median, us[p95_idx], mean_us, ops_s);
	free(us);
}

static void bench_kem(const char* alg, int warmup, int iters) {
	int64_t* kg_ns = (int64_t*)malloc((size_t)iters * sizeof(int64_t));
	int64_t* enc_ns = (int64_t*)malloc((size_t)iters * sizeof(int64_t));
	int64_t* dec_ns = (int64_t*)malloc((size_t)iters * sizeof(int64_t));
	unsigned char ct[2048];
	unsigned char ss1[64];
	unsigned char ss2[64];

	for (int i = -warmup; i < iters; i++) {
		int64_t t0 = now_ns();
		EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
		EVP_PKEY* pkey = NULL;
		if (!kctx || EVP_PKEY_keygen_init(kctx) <= 0 || EVP_PKEY_keygen(kctx, &pkey) <= 0) {
			fprintf(stderr, "OpenSSL KEM keygen failed for %s\n", alg);
			exit(1);
		}
		EVP_PKEY_CTX_free(kctx);
		int64_t t1 = now_ns();

		EVP_PKEY_CTX* ectx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
		size_t ct_len = sizeof(ct);
		size_t ss1_len = sizeof(ss1);
		if (!ectx || EVP_PKEY_encapsulate_init(ectx, NULL) <= 0 ||
		    EVP_PKEY_encapsulate(ectx, ct, &ct_len, ss1, &ss1_len) <= 0) {
			fprintf(stderr, "OpenSSL KEM encaps failed for %s\n", alg);
			exit(1);
		}
		EVP_PKEY_CTX_free(ectx);
		int64_t t2 = now_ns();

		EVP_PKEY_CTX* dctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
		size_t ss2_len = sizeof(ss2);
		if (!dctx || EVP_PKEY_decapsulate_init(dctx, NULL) <= 0 ||
		    EVP_PKEY_decapsulate(dctx, ss2, &ss2_len, ct, ct_len) <= 0) {
			fprintf(stderr, "OpenSSL KEM decaps failed for %s\n", alg);
			exit(1);
		}
		EVP_PKEY_CTX_free(dctx);
		int64_t t3 = now_ns();

		if (ss1_len != ss2_len || memcmp(ss1, ss2, ss1_len) != 0) {
			fprintf(stderr, "OpenSSL KEM shared secret mismatch for %s\n", alg);
			exit(1);
		}
		EVP_PKEY_free(pkey);

		if (i >= 0) {
			kg_ns[i] = t1 - t0;
			enc_ns[i] = t2 - t1;
			dec_ns[i] = t3 - t2;
		}
	}

	char buf[128];
	snprintf(buf, sizeof(buf), "OpenSSL %s keygen", alg);
	print_stats(buf, kg_ns, iters);
	snprintf(buf, sizeof(buf), "OpenSSL %s encaps", alg);
	print_stats(buf, enc_ns, iters);
	snprintf(buf, sizeof(buf), "OpenSSL %s decaps", alg);
	print_stats(buf, dec_ns, iters);

	free(kg_ns);
	free(enc_ns);
	free(dec_ns);
}

static void bench_sig(const char* alg, int warmup, int iters, int deterministic) {
	int64_t* kg_ns = (int64_t*)malloc((size_t)iters * sizeof(int64_t));
	int64_t* sign_ns = (int64_t*)malloc((size_t)iters * sizeof(int64_t));
	int64_t* ver_ns = (int64_t*)malloc((size_t)iters * sizeof(int64_t));
	const unsigned char msg[] = "vpqc benchmark payload 64 bytes for fips 204/205 benchmark!!";
	size_t msg_len = sizeof(msg) - 1;
	unsigned char sig[60000];

	OSSL_PARAM sign_params[2];
	int det_val = deterministic;
	sign_params[0] = OSSL_PARAM_construct_int("deterministic", &det_val);
	sign_params[1] = OSSL_PARAM_construct_end();

	EVP_SIGNATURE* sig_alg = EVP_SIGNATURE_fetch(NULL, alg, NULL);
	if (!sig_alg) {
		fprintf(stderr, "OpenSSL EVP_SIGNATURE_fetch failed for %s\n", alg);
		exit(1);
	}

	for (int i = -warmup; i < iters; i++) {
		int64_t t0 = now_ns();
		EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
		EVP_PKEY* pkey = NULL;
		if (!kctx || EVP_PKEY_keygen_init(kctx) <= 0 || EVP_PKEY_keygen(kctx, &pkey) <= 0) {
			fprintf(stderr, "OpenSSL SIG keygen failed for %s\n", alg);
			exit(1);
		}
		EVP_PKEY_CTX_free(kctx);
		int64_t t1 = now_ns();

		EVP_PKEY_CTX* sctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
		size_t sig_len = sizeof(sig);
		if (!sctx || EVP_PKEY_sign_message_init(sctx, sig_alg, sign_params) <= 0 ||
		    EVP_PKEY_sign(sctx, sig, &sig_len, msg, msg_len) <= 0) {
			fprintf(stderr, "OpenSSL SIG sign failed for %s\n", alg);
			exit(1);
		}
		EVP_PKEY_CTX_free(sctx);
		int64_t t2 = now_ns();

		EVP_PKEY_CTX* vctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
		if (!vctx || EVP_PKEY_verify_message_init(vctx, sig_alg, NULL) <= 0 ||
		    EVP_PKEY_verify(vctx, sig, sig_len, msg, msg_len) != 1) {
			fprintf(stderr, "OpenSSL SIG verify failed for %s\n", alg);
			exit(1);
		}
		EVP_PKEY_CTX_free(vctx);
		int64_t t3 = now_ns();

		EVP_PKEY_free(pkey);

		if (i >= 0) {
			kg_ns[i] = t1 - t0;
			sign_ns[i] = t2 - t1;
			ver_ns[i] = t3 - t2;
		}
	}

	EVP_SIGNATURE_free(sig_alg);

	char buf[128];
	snprintf(buf, sizeof(buf), "OpenSSL %s keygen", alg);
	print_stats(buf, kg_ns, iters);
	snprintf(buf, sizeof(buf), "OpenSSL %s sign", alg);
	print_stats(buf, sign_ns, iters);
	snprintf(buf, sizeof(buf), "OpenSSL %s verify", alg);
	print_stats(buf, ver_ns, iters);

	free(kg_ns);
	free(sign_ns);
	free(ver_ns);
}

int main(void) {
	printf("OPERATION\tITERS\tMEDIAN_US\tP95_US\tUS_PER_OP\tOPS_PER_SEC\n");
	bench_kem("ML-KEM-512", 20, 200);
	bench_kem("ML-KEM-768", 20, 200);
	bench_kem("ML-KEM-1024", 20, 200);
	bench_sig("ML-DSA-44", 10, 60, 0);
	bench_sig("ML-DSA-65", 10, 60, 0);
	bench_sig("ML-DSA-87", 10, 60, 0);
	bench_sig("SLH-DSA-SHAKE-128f", 2, 5, 1);
	bench_sig("SLH-DSA-SHA2-128f", 2, 5, 1);
	bench_kem("X25519MLKEM768", 20, 200);
	return 0;
}
