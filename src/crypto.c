/* crypto.c - instrumented crypto abstraction over libsodium / PQClean / mbedTLS */
#define _POSIX_C_SOURCE 200809L
#include "edhoc_bench.h"

#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>

/* libsodium */
#include <sodium.h>

/* mbedTLS */
#include <mbedtls/gcm.h>

/* PQClean ML-KEM-768 / ML-DSA-44 (clean impl) - prototypes declared here to
 * avoid the two identically-named api.h headers clashing on the include path. */
int PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(uint8_t *pk, uint8_t *sk);
int PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(uint8_t *ct, uint8_t *ss,
                                          const uint8_t *pk);
int PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(uint8_t *ss, const uint8_t *ct,
                                          const uint8_t *sk);
int PQCLEAN_MLDSA44_CLEAN_crypto_sign_keypair(uint8_t *pk, uint8_t *sk);
int PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature(uint8_t *sig, size_t *siglen,
                                                const uint8_t *m, size_t mlen,
                                                const uint8_t *sk);
int PQCLEAN_MLDSA44_CLEAN_crypto_sign_verify(const uint8_t *sig, size_t siglen,
                                             const uint8_t *m, size_t mlen,
                                             const uint8_t *pk);

/* ------------------------------------------------------------------ */
/* Timing                                                              */
/* ------------------------------------------------------------------ */
double now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec / 1e3;
}

double cpu_now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec / 1e3;
}

/* ------------------------------------------------------------------ */
/* Global recording state                                              */
/* ------------------------------------------------------------------ */
op_acc_t g_op[V_COUNT][OP_COUNT];
hs_agg_t g_hs[V_COUNT];
variant_t g_variant = V_TYPE0;
role_t    g_role = ROLE_INIT;
int       g_record = 0;
double    g_processing_us = 0.0;
double    g_txrx_us = 0.0;
double    g_mem_us = 0.0;
double    g_mem_bytes = 0.0;
double    g_tx_bytes = 0.0;
double    g_rx_bytes = 0.0;

uint32_t  g_msg_sz[V_COUNT][MAX_MSGS];
uint32_t  g_msg_cnt[V_COUNT];
int       g_msg_idx = 0;

void rec_op(op_t op, double us)
{
    if (g_record) {
        g_op[g_variant][op].total_us += us;
        g_op[g_variant][op].calls += 1;
        g_op[g_variant][op].calls_this += 1;
    }
    g_processing_us += us;
}

void crypto_init(void)
{
    if (sodium_init() < 0) {
        fprintf(stderr, "libsodium init failed\n");
        exit(1);
    }
}

/* ================================================================== */
/* RAW primitives (no instrumentation)                                 */
/* ================================================================== */
void rx_x25519_keygen(uint8_t sk[X25519_SK], uint8_t pk[X25519_PK])
{
    randombytes_buf(sk, X25519_SK);
    crypto_scalarmult_curve25519_base(pk, sk);
}

void rx_x25519_dh(uint8_t ss[X25519_SS], const uint8_t sk[X25519_SK],
                  const uint8_t pk[X25519_PK])
{
    /* Return value intentionally consumed: a low-order point would yield 0,
     * which is irrelevant for a benchmark using freshly generated keys. */
    int r = crypto_scalarmult_curve25519(ss, sk, pk);
    (void)r;
}

void rx_ed25519_keygen(uint8_t pk[ED_PK], uint8_t sk[ED_SK])
{
    crypto_sign_ed25519_keypair(pk, sk);
}

void rx_ed25519_sign(uint8_t sig[ED_SIG], const uint8_t *m, size_t mlen,
                     const uint8_t sk[ED_SK])
{
    crypto_sign_ed25519_detached(sig, NULL, m, mlen, sk);
}

int rx_ed25519_verify(const uint8_t sig[ED_SIG], const uint8_t *m, size_t mlen,
                      const uint8_t pk[ED_PK])
{
    return crypto_sign_ed25519_verify_detached(sig, m, mlen, pk);
}

void rx_mlkem_keygen(uint8_t pk[MLKEM_PK], uint8_t sk[MLKEM_SK])
{
    PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(pk, sk);
}

void rx_mlkem_encaps(uint8_t ct[MLKEM_CT], uint8_t ss[MLKEM_SS],
                     const uint8_t pk[MLKEM_PK])
{
    PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(ct, ss, pk);
}

void rx_mlkem_decaps(uint8_t ss[MLKEM_SS], const uint8_t ct[MLKEM_CT],
                     const uint8_t sk[MLKEM_SK])
{
    PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(ss, ct, sk);
}

void rx_mldsa_keygen(uint8_t pk[MLDSA_PK], uint8_t sk[MLDSA_SK])
{
    PQCLEAN_MLDSA44_CLEAN_crypto_sign_keypair(pk, sk);
}

size_t rx_mldsa_sign(uint8_t sig[MLDSA_SIG], const uint8_t *m, size_t mlen,
                     const uint8_t sk[MLDSA_SK])
{
    size_t siglen = 0;
    PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature(sig, &siglen, m, mlen, sk);
    return siglen;
}

int rx_mldsa_verify(const uint8_t *sig, size_t siglen, const uint8_t *m,
                    size_t mlen, const uint8_t pk[MLDSA_PK])
{
    return PQCLEAN_MLDSA44_CLEAN_crypto_sign_verify(sig, siglen, m, mlen, pk);
}

void cx_hash(uint8_t out[HASH_LEN], const uint8_t *in, size_t inlen);

static void rx_hash(uint8_t out[HASH_LEN], const uint8_t *in, size_t inlen)
{
    crypto_hash_sha256(out, in, inlen);
}

static void rx_hkdf_extract(uint8_t prk[PRK_LEN], const uint8_t *salt,
                            size_t salt_len, const uint8_t *ikm, size_t ikm_len)
{
    crypto_kdf_hkdf_sha256_extract(prk, salt, salt_len, ikm, ikm_len);
}

static void rx_hkdf_expand(uint8_t *out, size_t out_len,
                           const uint8_t prk[PRK_LEN], const uint8_t *info,
                           size_t info_len)
{
    crypto_kdf_hkdf_sha256_expand(out, out_len, (const char *)info, info_len,
                                  prk);
}

static void rx_aead_encrypt(uint8_t *ct, uint8_t tag[AEAD_TAG],
                            const uint8_t *pt, size_t len,
                            const uint8_t key[AEAD_KEY],
                            const uint8_t iv[AEAD_IV], const uint8_t *aad,
                            size_t aad_len)
{
    mbedtls_gcm_context g;
    mbedtls_gcm_init(&g);
    mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, AEAD_KEY * 8);
    mbedtls_gcm_crypt_and_tag(&g, MBEDTLS_GCM_ENCRYPT, len, iv, AEAD_IV, aad,
                              aad_len, pt, ct, AEAD_TAG, tag);
    mbedtls_gcm_free(&g);
}

static int rx_aead_decrypt(uint8_t *pt, const uint8_t *ct, size_t len,
                           const uint8_t tag[AEAD_TAG],
                           const uint8_t key[AEAD_KEY],
                           const uint8_t iv[AEAD_IV], const uint8_t *aad,
                           size_t aad_len)
{
    mbedtls_gcm_context g;
    int rc;
    mbedtls_gcm_init(&g);
    mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, AEAD_KEY * 8);
    rc = mbedtls_gcm_auth_decrypt(&g, len, iv, AEAD_IV, aad, aad_len, tag,
                                  AEAD_TAG, ct, pt);
    mbedtls_gcm_free(&g);
    return rc;
}

/* ================================================================== */
/* INSTRUMENTED wrappers (record into g_op / g_processing_us)          */
/* ================================================================== */
#define TIMED(op_id, call)                                                     \
    do {                                                                       \
        double _t0 = now_us();                                                 \
        call;                                                                  \
        rec_op(op_id, now_us() - _t0);                                         \
    } while (0)

void cx_x25519_keygen(uint8_t sk[X25519_SK], uint8_t pk[X25519_PK])
{
    TIMED(OP_KEYGEN, rx_x25519_keygen(sk, pk));
}

void cx_x25519_dh(uint8_t ss[X25519_SS], const uint8_t sk[X25519_SK],
                  const uint8_t pk[X25519_PK])
{
    TIMED(OP_SCALARMULT, rx_x25519_dh(ss, sk, pk));
}

void cx_ed25519_keygen(uint8_t pk[ED_PK], uint8_t sk[ED_SK])
{
    TIMED(OP_KEYGEN, rx_ed25519_keygen(pk, sk));
}

void cx_ed25519_sign(uint8_t sig[ED_SIG], const uint8_t *m, size_t mlen,
                     const uint8_t sk[ED_SK])
{
    TIMED(OP_SIGN, rx_ed25519_sign(sig, m, mlen, sk));
}

int cx_ed25519_verify(const uint8_t sig[ED_SIG], const uint8_t *m, size_t mlen,
                      const uint8_t pk[ED_PK])
{
    int r;
    TIMED(OP_VERIFY, r = rx_ed25519_verify(sig, m, mlen, pk));
    return r;
}

void cx_mlkem_keygen(uint8_t pk[MLKEM_PK], uint8_t sk[MLKEM_SK])
{
    TIMED(OP_KEYGEN, rx_mlkem_keygen(pk, sk));
}

void cx_mlkem_encaps(uint8_t ct[MLKEM_CT], uint8_t ss[MLKEM_SS],
                     const uint8_t pk[MLKEM_PK])
{
    TIMED(OP_ENCAPS, rx_mlkem_encaps(ct, ss, pk));
}

void cx_mlkem_decaps(uint8_t ss[MLKEM_SS], const uint8_t ct[MLKEM_CT],
                     const uint8_t sk[MLKEM_SK])
{
    TIMED(OP_DECAPS, rx_mlkem_decaps(ss, ct, sk));
}

void cx_mldsa_keygen(uint8_t pk[MLDSA_PK], uint8_t sk[MLDSA_SK])
{
    TIMED(OP_KEYGEN, rx_mldsa_keygen(pk, sk));
}

size_t cx_mldsa_sign(uint8_t sig[MLDSA_SIG], const uint8_t *m, size_t mlen,
                     const uint8_t sk[MLDSA_SK])
{
    size_t r;
    TIMED(OP_SIGN, r = rx_mldsa_sign(sig, m, mlen, sk));
    return r;
}

int cx_mldsa_verify(const uint8_t *sig, size_t siglen, const uint8_t *m,
                    size_t mlen, const uint8_t pk[MLDSA_PK])
{
    int r;
    TIMED(OP_VERIFY, r = rx_mldsa_verify(sig, siglen, m, mlen, pk));
    return r;
}

void cx_hash(uint8_t out[HASH_LEN], const uint8_t *in, size_t inlen)
{
    TIMED(OP_HASH, rx_hash(out, in, inlen));
}

void cx_hkdf_extract(uint8_t prk[PRK_LEN], const uint8_t *salt, size_t salt_len,
                     const uint8_t *ikm, size_t ikm_len)
{
    TIMED(OP_HKDF_EXTRACT, rx_hkdf_extract(prk, salt, salt_len, ikm, ikm_len));
}

void cx_hkdf_expand(uint8_t *out, size_t out_len, const uint8_t prk[PRK_LEN],
                    const uint8_t *info, size_t info_len)
{
    TIMED(OP_HKDF_EXPAND, rx_hkdf_expand(out, out_len, prk, info, info_len));
}

void cx_aead_encrypt(uint8_t *ct, uint8_t tag[AEAD_TAG], const uint8_t *pt,
                     size_t len, const uint8_t key[AEAD_KEY],
                     const uint8_t iv[AEAD_IV], const uint8_t *aad,
                     size_t aad_len)
{
    TIMED(OP_AEAD_ENCRYPT,
          rx_aead_encrypt(ct, tag, pt, len, key, iv, aad, aad_len));
}

int cx_aead_decrypt(uint8_t *pt, const uint8_t *ct, size_t len,
                    const uint8_t tag[AEAD_TAG], const uint8_t key[AEAD_KEY],
                    const uint8_t iv[AEAD_IV], const uint8_t *aad,
                    size_t aad_len)
{
    int r;
    TIMED(OP_AEAD_DECRYPT,
          r = rx_aead_decrypt(pt, ct, len, tag, key, iv, aad, aad_len));
    return r;
}
