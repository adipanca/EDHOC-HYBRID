/* proto.c - keystore setup + the six instrumented EDHOC-style protocol engines.
 *
 * Each engine performs ONE full handshake over a connected socket, branching on
 * role. Crypto operations are issued through the instrumented cx_* wrappers so
 * that per-operation timings land in g_op[variant][...]. Network send/recv go
 * through net_*_msg so transmission time lands in g_txrx_us. Verifications use
 * shared inputs (both peers derive identical transcript hashes / shared
 * secrets) so MAC/signature checks succeed and handshakes complete.
 *
 * Algorithm choice per variant (per user spec / mermaid.md):
 *   Type0  : ephemeral X25519 + Ed25519 signatures
 *   Type3  : ephemeral X25519 + static X25519 DH authentication (no signature)
 *   Paper22: ephemeral ML-KEM-768 + ML-DSA-44 signatures + cert verify
 *   Paper211/212: ML-KEM-768 ephemeral + ML-KEM-768 static (KEM-based auth)
 *                 + ML-DSA-44 certificate verification
 *   Hybrid : ephemeral (X25519 + ML-KEM-768) + static X25519 DH authentication
 */
#define _POSIX_C_SOURCE 200809L
#include "edhoc_bench.h"

#include <sodium.h>
#include <stdio.h>
#include <string.h>

#define SCRATCH 65536u

/* extra credential signatures exchanged at setup (modelling cert verify) */
static uint8_t g_own_cert_sig[MLDSA_SIG];
static size_t  g_own_cert_len;
static uint8_t g_peer_cert_sig[MLDSA_SIG];
static size_t  g_peer_cert_len;

/* ================================================================== */
/* Key setup + public-key exchange (untimed)                           */
/* ================================================================== */
void keystore_setup(keystore_t *ks, conn_t *c, role_t role)
{
    memset(ks, 0, sizeof *ks);

    /* Deterministic classic keys so both ends are reproducible. */
    uint8_t ed_seed[ED_SEED], x_seed[32];
    memset(ed_seed, role == ROLE_INIT ? 0x11 : 0x22, sizeof ed_seed);
    memset(x_seed, role == ROLE_INIT ? 0x33 : 0x44, sizeof x_seed);

    crypto_sign_ed25519_seed_keypair(ks->ed_pk, ks->ed_sk, ed_seed);

    memcpy(ks->s_x_sk, x_seed, X25519_SK);
    crypto_scalarmult_curve25519_base(ks->s_x_pk, ks->s_x_sk);

    /* Post-quantum static keys (random). */
    rx_mldsa_keygen(ks->dsa_pk, ks->dsa_sk);
    rx_mlkem_keygen(ks->s_kem_pk, ks->s_kem_sk);

    /* Self-signed credential (stand-in for an X.509 cert for cert-verify). */
    g_own_cert_len =
        rx_mldsa_sign(g_own_cert_sig, ks->dsa_pk, MLDSA_PK, ks->dsa_sk);

    /* Pack our public material:
     * ed_pk | s_x_pk | dsa_pk | s_kem_pk | cert_len(2) | cert_sig */
    uint32_t off = 0;
    static uint8_t out[ED_PK + X25519_PK + MLDSA_PK + MLKEM_PK + 2 + MLDSA_SIG];
    memcpy(out + off, ks->ed_pk, ED_PK);            off += ED_PK;
    memcpy(out + off, ks->s_x_pk, X25519_PK);       off += X25519_PK;
    memcpy(out + off, ks->dsa_pk, MLDSA_PK);        off += MLDSA_PK;
    memcpy(out + off, ks->s_kem_pk, MLKEM_PK);      off += MLKEM_PK;
    out[off++] = (uint8_t)(g_own_cert_len >> 8);
    out[off++] = (uint8_t)(g_own_cert_len);
    memcpy(out + off, g_own_cert_sig, g_own_cert_len);
    off += (uint32_t)g_own_cert_len;

    static uint8_t in[sizeof out];
    uint32_t inlen = 0;
    if (role == ROLE_INIT) {
        ctrl_send(c, out, off);
        ctrl_recv(c, in, sizeof in, &inlen);
    } else {
        ctrl_recv(c, in, sizeof in, &inlen);
        ctrl_send(c, out, off);
    }

    /* Unpack peer public material. */
    off = 0;
    memcpy(ks->peer_ed_pk, in + off, ED_PK);        off += ED_PK;
    memcpy(ks->peer_s_x_pk, in + off, X25519_PK);   off += X25519_PK;
    memcpy(ks->peer_dsa_pk, in + off, MLDSA_PK);    off += MLDSA_PK;
    memcpy(ks->peer_s_kem_pk, in + off, MLKEM_PK);  off += MLKEM_PK;
    g_peer_cert_len = ((size_t)in[off] << 8) | in[off + 1];
    off += 2;
    memcpy(g_peer_cert_sig, in + off, g_peer_cert_len);
}

/* ================================================================== */
/* Small helpers                                                       */
/* ================================================================== */
static void derive_keyiv(uint8_t key[AEAD_KEY], uint8_t iv[AEAD_IV],
                         const uint8_t prk[PRK_LEN], const uint8_t *th,
                         size_t thlen)
{
    uint8_t kv[AEAD_KEY + AEAD_IV];
    cx_hkdf_expand(kv, sizeof kv, prk, th, thlen);
    memcpy(key, kv, AEAD_KEY);
    memcpy(iv, kv + AEAD_KEY, AEAD_IV);
}

static void xor_keystream(uint8_t *out, const uint8_t *in, size_t n,
                          const uint8_t prk[PRK_LEN], const uint8_t *th,
                          size_t thlen)
{
    uint8_t ks[SCRATCH > 8160 ? 8160 : SCRATCH];
    if (n > sizeof ks) n = sizeof ks;
    cx_hkdf_expand(ks, n, prk, th, thlen);
    for (size_t i = 0; i < n; i++) out[i] = in[i] ^ ks[i];
}

/* TH_2 = H( pub || H(msg1) ) */
static void th2_compute(uint8_t th2[HASH_LEN], const uint8_t *pub, size_t publen,
                        const uint8_t *msg1, size_t msg1len)
{
    uint8_t h1[HASH_LEN];
    cx_hash(h1, msg1, msg1len);
    uint8_t buf[HASH_LEN + MLKEM_PK];
    size_t pl = publen > MLKEM_PK ? MLKEM_PK : publen;
    memcpy(buf, pub, pl);
    memcpy(buf + pl, h1, HASH_LEN);
    cx_hash(th2, buf, pl + HASH_LEN);
}

static void th_next(uint8_t th_out[HASH_LEN], const uint8_t th_in[HASH_LEN],
                    const uint8_t *plain, size_t plen)
{
    uint8_t buf[HASH_LEN + 4096];
    size_t pl = plen > 4096 ? 4096 : plen;
    memcpy(buf, th_in, HASH_LEN);
    memcpy(buf + HASH_LEN, plain, pl);
    cx_hash(th_out, buf, HASH_LEN + pl);
}

/* ================================================================== */
/* 1) Type 0 Classic - ephemeral X25519 + Ed25519 signatures           */
/* ================================================================== */
static int run_type0(role_t role, conn_t *c, keystore_t *ks)
{
    uint8_t *msg = bench_alloc(SCRATCH);
    uint8_t *pt = bench_alloc(SCRATCH);
    uint8_t *ct = bench_alloc(SCRATCH);
    int rc = -1;
    uint8_t th2[HASH_LEN], th3[HASH_LEN], th4[HASH_LEN];
    uint8_t prk2e[PRK_LEN], prk_out[PRK_LEN];
    uint8_t gxy[X25519_SS];
    uint8_t key[AEAD_KEY], iv[AEAD_IV], tag[AEAD_TAG];

    if (role == ROLE_INIT) {
        uint8_t x_sk[X25519_SK], gx[X25519_PK];
        cx_x25519_keygen(x_sk, gx); /* ephemeral */
        bench_hs_snapshot_precomp();

        /* message_1: METHOD|SUITES|G_X|C_I */
        uint32_t m1 = 0;
        msg[m1++] = 0; msg[m1++] = 6; /* method, suite */
        memcpy(msg + m1, gx, X25519_PK); m1 += X25519_PK;
        msg[m1++] = 0x10; /* C_I */
        uint8_t msg1[64]; memcpy(msg1, msg, m1);
        if (net_send_msg(c, msg, m1) < 0) goto done;

        /* message_2: G_Y | CIPHERTEXT_2 */
        uint32_t l2;
        if (net_recv_msg(c, msg, SCRATCH, &l2) < 0) goto done;
        uint8_t gy[X25519_PK]; memcpy(gy, msg, X25519_PK);
        uint32_t clen2 = l2 - X25519_PK;
        cx_x25519_dh(gxy, x_sk, gy);
        th2_compute(th2, gy, X25519_PK, msg1, m1);
        cx_hkdf_extract(prk2e, th2, HASH_LEN, gxy, X25519_SS);
        xor_keystream(pt, msg + X25519_PK, clen2, prk2e, th2, HASH_LEN);
        /* pt = C_R(1) | sig2(64) */
        uint8_t *sig2 = pt + 1;
        if (cx_ed25519_verify(sig2, th2, HASH_LEN, ks->peer_ed_pk) != 0)
            { fprintf(stderr, "T0 init: sig2 verify failed\n"); goto done; }
        th_next(th3, th2, pt, clen2);

        /* message_3: AEAD( ID_CRED_I | sig3 ) */
        uint8_t sig3[ED_SIG];
        cx_ed25519_sign(sig3, th3, HASH_LEN, ks->ed_sk);
        uint32_t p3 = 0;
        pt[p3++] = 0x20; /* ID_CRED_I */
        memcpy(pt + p3, sig3, ED_SIG); p3 += ED_SIG;
        derive_keyiv(key, iv, prk2e, th3, HASH_LEN);
        cx_aead_encrypt(ct, tag, pt, p3, key, iv, th3, HASH_LEN);
        memcpy(ct + p3, tag, AEAD_TAG);
        if (net_send_msg(c, ct, p3 + AEAD_TAG) < 0) goto done;
        th_next(th4, th3, pt, p3);
        cx_hkdf_expand(prk_out, PRK_LEN, prk2e, th4, HASH_LEN);
        rc = 0;
    } else {
        uint32_t l1;
        if (net_recv_msg(c, msg, SCRATCH, &l1) < 0) goto done;
        bench_hs_snapshot_precomp();
        uint8_t msg1[64]; memcpy(msg1, msg, l1);
        uint8_t gx[X25519_PK]; memcpy(gx, msg + 2, X25519_PK);

        uint8_t y_sk[X25519_SK], gy[X25519_PK];
        cx_x25519_keygen(y_sk, gy);
        cx_x25519_dh(gxy, y_sk, gx);
        th2_compute(th2, gy, X25519_PK, msg1, l1);
        cx_hkdf_extract(prk2e, th2, HASH_LEN, gxy, X25519_SS);
        uint8_t sig2[ED_SIG];
        cx_ed25519_sign(sig2, th2, HASH_LEN, ks->ed_sk);
        uint32_t p2 = 0;
        pt[p2++] = 0x08; /* C_R */
        memcpy(pt + p2, sig2, ED_SIG); p2 += ED_SIG;
        memcpy(ct, gy, X25519_PK);
        xor_keystream(ct + X25519_PK, pt, p2, prk2e, th2, HASH_LEN);
        if (net_send_msg(c, ct, X25519_PK + p2) < 0) goto done;
        th_next(th3, th2, pt, p2);

        /* message_3 */
        uint32_t l3;
        if (net_recv_msg(c, msg, SCRATCH, &l3) < 0) goto done;
        derive_keyiv(key, iv, prk2e, th3, HASH_LEN);
        uint32_t clen3 = l3 - AEAD_TAG;
        if (cx_aead_decrypt(pt, msg, clen3, msg + clen3, key, iv, th3,
                            HASH_LEN) != 0)
            { fprintf(stderr, "T0 resp: msg3 decrypt failed\n"); goto done; }
        uint8_t *sig3 = pt + 1;
        if (cx_ed25519_verify(sig3, th3, HASH_LEN, ks->peer_ed_pk) != 0)
            { fprintf(stderr, "T0 resp: sig3 verify failed\n"); goto done; }
        th_next(th4, th3, pt, clen3);
        cx_hkdf_expand(prk_out, PRK_LEN, prk2e, th4, HASH_LEN);
        rc = 0;
    }
done:
    bench_free(msg); bench_free(pt); bench_free(ct);
    return rc;
}

/* ================================================================== */
/* 2) Type 3 Classic - ephemeral X25519 + static X25519 DH auth        */
/* ================================================================== */
static int run_type3(role_t role, conn_t *c, keystore_t *ks)
{
    uint8_t *msg = bench_alloc(SCRATCH);
    uint8_t *pt = bench_alloc(SCRATCH);
    uint8_t *ct = bench_alloc(SCRATCH);
    int rc = -1;
    uint8_t th2[HASH_LEN], th3[HASH_LEN], th4[HASH_LEN];
    uint8_t prk2e[PRK_LEN], prk3e2m[PRK_LEN], prk4e3m[PRK_LEN], prk_out[PRK_LEN];
    uint8_t salt[PRK_LEN];
    uint8_t gxy[X25519_SS], grx[X25519_SS], giy[X25519_SS];
    uint8_t key[AEAD_KEY], iv[AEAD_IV], tag[AEAD_TAG];
    uint8_t mac2[HASH_LEN], mac3[HASH_LEN], rmac[HASH_LEN];

    if (role == ROLE_INIT) {
        uint8_t x_sk[X25519_SK], gx[X25519_PK];
        cx_x25519_keygen(x_sk, gx);
        bench_hs_snapshot_precomp();
        uint32_t m1 = 0;
        msg[m1++] = 3; msg[m1++] = 6;
        memcpy(msg + m1, gx, X25519_PK); m1 += X25519_PK;
        msg[m1++] = 0x10;
        uint8_t msg1[64]; memcpy(msg1, msg, m1);
        if (net_send_msg(c, msg, m1) < 0) goto done;

        uint32_t l2;
        if (net_recv_msg(c, msg, SCRATCH, &l2) < 0) goto done;
        uint8_t gy[X25519_PK]; memcpy(gy, msg, X25519_PK);
        uint32_t clen2 = l2 - X25519_PK;
        cx_x25519_dh(gxy, x_sk, gy);
        th2_compute(th2, gy, X25519_PK, msg1, m1);
        cx_hkdf_extract(prk2e, th2, HASH_LEN, gxy, X25519_SS);
        cx_hkdf_expand(salt, PRK_LEN, prk2e, th2, HASH_LEN);
        cx_x25519_dh(grx, x_sk, ks->peer_s_x_pk); /* G_RX = ECDH(X, G_R) */
        cx_hkdf_extract(prk3e2m, salt, PRK_LEN, grx, X25519_SS);
        xor_keystream(pt, msg + X25519_PK, clen2, prk2e, th2, HASH_LEN);
        uint8_t *rxmac = pt + 1;
        cx_hkdf_expand(mac2, HASH_LEN, prk3e2m, th2, HASH_LEN);
        if (sodium_memcmp(rxmac, mac2, HASH_LEN) != 0)
            { fprintf(stderr, "T3 init: MAC_2 mismatch\n"); goto done; }
        th_next(th3, th2, pt, clen2);
        cx_hkdf_expand(salt, PRK_LEN, prk3e2m, th3, HASH_LEN);
        cx_x25519_dh(giy, ks->s_x_sk, gy); /* G_IY = ECDH(I, G_Y) */
        cx_hkdf_extract(prk4e3m, salt, PRK_LEN, giy, X25519_SS);
        cx_hkdf_expand(mac3, HASH_LEN, prk4e3m, th3, HASH_LEN);
        uint32_t p3 = 0;
        pt[p3++] = 0x20;
        memcpy(pt + p3, mac3, HASH_LEN); p3 += HASH_LEN;
        derive_keyiv(key, iv, prk3e2m, th3, HASH_LEN);
        cx_aead_encrypt(ct, tag, pt, p3, key, iv, th3, HASH_LEN);
        memcpy(ct + p3, tag, AEAD_TAG);
        if (net_send_msg(c, ct, p3 + AEAD_TAG) < 0) goto done;
        th_next(th4, th3, pt, p3);
        cx_hkdf_expand(prk_out, PRK_LEN, prk4e3m, th4, HASH_LEN);
        rc = 0;
    } else {
        uint32_t l1;
        if (net_recv_msg(c, msg, SCRATCH, &l1) < 0) goto done;
        bench_hs_snapshot_precomp();
        uint8_t msg1[64]; memcpy(msg1, msg, l1);
        uint8_t gx[X25519_PK]; memcpy(gx, msg + 2, X25519_PK);
        uint8_t y_sk[X25519_SK], gy[X25519_PK];
        cx_x25519_keygen(y_sk, gy);
        cx_x25519_dh(gxy, y_sk, gx);
        th2_compute(th2, gy, X25519_PK, msg1, l1);
        cx_hkdf_extract(prk2e, th2, HASH_LEN, gxy, X25519_SS);
        cx_hkdf_expand(salt, PRK_LEN, prk2e, th2, HASH_LEN);
        cx_x25519_dh(grx, ks->s_x_sk, gx); /* static R, ephemeral I */
        cx_hkdf_extract(prk3e2m, salt, PRK_LEN, grx, X25519_SS);
        cx_hkdf_expand(mac2, HASH_LEN, prk3e2m, th2, HASH_LEN);
        uint32_t p2 = 0;
        pt[p2++] = 0x08;
        memcpy(pt + p2, mac2, HASH_LEN); p2 += HASH_LEN;
        memcpy(ct, gy, X25519_PK);
        xor_keystream(ct + X25519_PK, pt, p2, prk2e, th2, HASH_LEN);
        if (net_send_msg(c, ct, X25519_PK + p2) < 0) goto done;
        th_next(th3, th2, pt, p2);
        cx_hkdf_expand(salt, PRK_LEN, prk3e2m, th3, HASH_LEN);
        cx_x25519_dh(giy, y_sk, ks->peer_s_x_pk); /* ephemeral R, static I */
        cx_hkdf_extract(prk4e3m, salt, PRK_LEN, giy, X25519_SS);

        uint32_t l3;
        if (net_recv_msg(c, msg, SCRATCH, &l3) < 0) goto done;
        derive_keyiv(key, iv, prk3e2m, th3, HASH_LEN);
        uint32_t clen3 = l3 - AEAD_TAG;
        if (cx_aead_decrypt(pt, msg, clen3, msg + clen3, key, iv, th3,
                            HASH_LEN) != 0)
            { fprintf(stderr, "T3 resp: msg3 decrypt failed\n"); goto done; }
        cx_hkdf_expand(rmac, HASH_LEN, prk4e3m, th3, HASH_LEN);
        if (sodium_memcmp(pt + 1, rmac, HASH_LEN) != 0)
            { fprintf(stderr, "T3 resp: MAC_3 mismatch\n"); goto done; }
        th_next(th4, th3, pt, clen3);
        cx_hkdf_expand(prk_out, PRK_LEN, prk4e3m, th4, HASH_LEN);
        rc = 0;
    }
done:
    bench_free(msg); bench_free(pt); bench_free(ct);
    return rc;
}

/* ================================================================== */
/* 3) Paper 22 - ephemeral ML-KEM-768 + ML-DSA-44 signatures           */
/* ================================================================== */
static int run_paper22(role_t role, conn_t *c, keystore_t *ks)
{
    uint8_t *msg = bench_alloc(SCRATCH);
    uint8_t *pt = bench_alloc(SCRATCH);
    uint8_t *ct = bench_alloc(SCRATCH);
    int rc = -1;
    uint8_t th2[HASH_LEN], th3[HASH_LEN];
    uint8_t prk[PRK_LEN], prk_out[PRK_LEN];
    uint8_t ss[MLKEM_SS];
    uint8_t key[AEAD_KEY], iv[AEAD_IV], tag[AEAD_TAG];

    if (role == ROLE_INIT) {
        uint8_t kpk[MLKEM_PK], ksk[MLKEM_SK];
        cx_mlkem_keygen(kpk, ksk); /* ephemeral KEM keypair */
        bench_hs_snapshot_precomp();
        /* message_1: METHOD|SUITES|pk_eph|C_I */
        uint32_t m1 = 0;
        msg[m1++] = 22; msg[m1++] = 6;
        memcpy(msg + m1, kpk, MLKEM_PK); m1 += MLKEM_PK;
        msg[m1++] = 0x10;
        uint8_t msg1hash_src_len = 0; (void)msg1hash_src_len;
        static uint8_t msg1[MLKEM_PK + 8];
        memcpy(msg1, msg, m1);
        if (net_send_msg(c, msg, m1) < 0) goto done;

        /* message_2: ct_eph | Enc( ID_CRED_R | sig_R ) */
        uint32_t l2;
        if (net_recv_msg(c, msg, SCRATCH, &l2) < 0) goto done;
        uint8_t ctk[MLKEM_CT]; memcpy(ctk, msg, MLKEM_CT);
        cx_mlkem_decaps(ss, ctk, ksk);
        th2_compute(th2, ctk, MLKEM_CT, msg1, m1);
        cx_hkdf_extract(prk, th2, HASH_LEN, ss, MLKEM_SS);
        uint32_t clen2 = l2 - MLKEM_CT - AEAD_TAG;
        derive_keyiv(key, iv, prk, th2, HASH_LEN);
        if (cx_aead_decrypt(pt, msg + MLKEM_CT, clen2,
                            msg + MLKEM_CT + clen2, key, iv, th2,
                            HASH_LEN) != 0)
            { fprintf(stderr, "P22 init: msg2 decrypt failed\n"); goto done; }
        /* pt = C_R(1) | siglen(2) | sig_R */
        size_t slen = ((size_t)pt[1] << 8) | pt[2];
        /* certificate verify (CA over CRED_R) + signature verify */
        if (cx_mldsa_verify(g_peer_cert_sig, g_peer_cert_len, ks->peer_dsa_pk,
                            MLDSA_PK, ks->peer_dsa_pk) != 0)
            { fprintf(stderr, "P22 init: cert verify failed\n"); goto done; }
        if (cx_mldsa_verify(pt + 3, slen, th2, HASH_LEN, ks->peer_dsa_pk) != 0)
            { fprintf(stderr, "P22 init: sig_R verify failed\n"); goto done; }
        th_next(th3, th2, pt, clen2);

        /* message_3: AEAD( ID_CRED_I | sig_I ) */
        uint8_t sigI[MLDSA_SIG];
        size_t siI = cx_mldsa_sign(sigI, th3, HASH_LEN, ks->dsa_sk);
        uint32_t p3 = 0;
        pt[p3++] = 0x20;
        pt[p3++] = (uint8_t)(siI >> 8); pt[p3++] = (uint8_t)siI;
        memcpy(pt + p3, sigI, siI); p3 += (uint32_t)siI;
        derive_keyiv(key, iv, prk, th3, HASH_LEN);
        cx_aead_encrypt(ct, tag, pt, p3, key, iv, th3, HASH_LEN);
        memcpy(ct + p3, tag, AEAD_TAG);
        if (net_send_msg(c, ct, p3 + AEAD_TAG) < 0) goto done;
        cx_hkdf_expand(prk_out, PRK_LEN, prk, th3, HASH_LEN);

        /* message_4 */
        uint32_t l4;
        if (net_recv_msg(c, msg, SCRATCH, &l4) < 0) goto done;
        derive_keyiv(key, iv, prk_out, th3, HASH_LEN);
        if (cx_aead_decrypt(pt, msg, l4 - AEAD_TAG, msg + l4 - AEAD_TAG, key,
                            iv, th3, HASH_LEN) != 0)
            { fprintf(stderr, "P22 init: msg4 decrypt failed\n"); goto done; }
        rc = 0;
    } else {
        uint32_t l1;
        if (net_recv_msg(c, msg, SCRATCH, &l1) < 0) goto done;
        bench_hs_snapshot_precomp();
        static uint8_t msg1[MLKEM_PK + 8];
        memcpy(msg1, msg, l1);
        uint8_t kpk[MLKEM_PK]; memcpy(kpk, msg + 2, MLKEM_PK);

        uint8_t ctk[MLKEM_CT];
        cx_mlkem_encaps(ctk, ss, kpk);
        th2_compute(th2, ctk, MLKEM_CT, msg1, l1);
        cx_hkdf_extract(prk, th2, HASH_LEN, ss, MLKEM_SS);
        uint8_t sigR[MLDSA_SIG];
        size_t siR = cx_mldsa_sign(sigR, th2, HASH_LEN, ks->dsa_sk);
        uint32_t p2 = 0;
        pt[p2++] = 0x08;
        pt[p2++] = (uint8_t)(siR >> 8); pt[p2++] = (uint8_t)siR;
        memcpy(pt + p2, sigR, siR); p2 += (uint32_t)siR;
        derive_keyiv(key, iv, prk, th2, HASH_LEN);
        memcpy(ct, ctk, MLKEM_CT);
        cx_aead_encrypt(ct + MLKEM_CT, tag, pt, p2, key, iv, th2, HASH_LEN);
        memcpy(ct + MLKEM_CT + p2, tag, AEAD_TAG);
        if (net_send_msg(c, ct, MLKEM_CT + p2 + AEAD_TAG) < 0) goto done;
        th_next(th3, th2, pt, p2);

        uint32_t l3;
        if (net_recv_msg(c, msg, SCRATCH, &l3) < 0) goto done;
        derive_keyiv(key, iv, prk, th3, HASH_LEN);
        uint32_t clen3 = l3 - AEAD_TAG;
        if (cx_aead_decrypt(pt, msg, clen3, msg + clen3, key, iv, th3,
                            HASH_LEN) != 0)
            { fprintf(stderr, "P22 resp: msg3 decrypt failed\n"); goto done; }
        size_t slen = ((size_t)pt[1] << 8) | pt[2];
        if (cx_mldsa_verify(g_peer_cert_sig, g_peer_cert_len, ks->peer_dsa_pk,
                            MLDSA_PK, ks->peer_dsa_pk) != 0)
            { fprintf(stderr, "P22 resp: cert verify failed\n"); goto done; }
        if (cx_mldsa_verify(pt + 3, slen, th3, HASH_LEN, ks->peer_dsa_pk) != 0)
            { fprintf(stderr, "P22 resp: sig_I verify failed\n"); goto done; }
        cx_hkdf_expand(prk_out, PRK_LEN, prk, th3, HASH_LEN);

        pt[0] = 0xAA;
        derive_keyiv(key, iv, prk_out, th3, HASH_LEN);
        cx_aead_encrypt(ct, tag, pt, 1, key, iv, th3, HASH_LEN);
        memcpy(ct + 1, tag, AEAD_TAG);
        if (net_send_msg(c, ct, 1 + AEAD_TAG) < 0) goto done;
        rc = 0;
    }
done:
    bench_free(msg); bench_free(pt); bench_free(ct);
    return rc;
}

/* ================================================================== */
/* KEM-based authentication helper (Paper 211 / 212)                   */
/* Authenticate peer by encapsulating to their static ML-KEM key; the  */
/* derived shared secret feeds the key schedule and a verified MAC.    */
/* ================================================================== */
static int run_paper_kem(role_t role, conn_t *c, keystore_t *ks, int extra_rtt)
{
    uint8_t *msg = bench_alloc(SCRATCH);
    uint8_t *pt = bench_alloc(SCRATCH);
    uint8_t *ct = bench_alloc(SCRATCH);
    int rc = -1;
    uint8_t th2[HASH_LEN], th3[HASH_LEN];
    uint8_t prk2e[PRK_LEN], prk3[PRK_LEN], prk4[PRK_LEN], prk_out[PRK_LEN];
    uint8_t ss_eph[MLKEM_SS], ss_r[MLKEM_SS], ss_i[MLKEM_SS];
    uint8_t key[AEAD_KEY], iv[AEAD_IV], tag[AEAD_TAG];
    uint8_t mac[HASH_LEN], rmac[HASH_LEN];

    if (role == ROLE_INIT) {
        uint8_t kpk[MLKEM_PK], ksk[MLKEM_SK];
        cx_mlkem_keygen(kpk, ksk); /* ephemeral KEM */
        bench_hs_snapshot_precomp();
        uint32_t m1 = 0;
        msg[m1++] = 21; msg[m1++] = 6;
        memcpy(msg + m1, kpk, MLKEM_PK); m1 += MLKEM_PK;
        msg[m1++] = 0x10;
        static uint8_t msg1[MLKEM_PK + 8];
        memcpy(msg1, msg, m1);
        if (net_send_msg(c, msg, m1) < 0) goto done;

        /* message_2: ct_eph | Enc( ID_CRED_R ) */
        uint32_t l2;
        if (net_recv_msg(c, msg, SCRATCH, &l2) < 0) goto done;
        uint8_t cte[MLKEM_CT]; memcpy(cte, msg, MLKEM_CT);
        cx_mlkem_decaps(ss_eph, cte, ksk);
        th2_compute(th2, cte, MLKEM_CT, msg1, m1);
        cx_hkdf_extract(prk2e, th2, HASH_LEN, ss_eph, MLKEM_SS);
        uint32_t clen2 = l2 - MLKEM_CT - AEAD_TAG;
        derive_keyiv(key, iv, prk2e, th2, HASH_LEN);
        if (cx_aead_decrypt(pt, msg + MLKEM_CT, clen2, msg + MLKEM_CT + clen2,
                            key, iv, th2, HASH_LEN) != 0)
            { fprintf(stderr, "Pk init: msg2 decrypt failed\n"); goto done; }
        /* cert verify of R */
        if (cx_mldsa_verify(g_peer_cert_sig, g_peer_cert_len, ks->peer_dsa_pk,
                            MLDSA_PK, ks->peer_dsa_pk) != 0)
            { fprintf(stderr, "Pk init: cert_R verify failed\n"); goto done; }
        /* authenticate R: encapsulate to R's static KEM key */
        uint8_t ctr[MLKEM_CT];
        cx_mlkem_encaps(ctr, ss_r, ks->peer_s_kem_pk);
        th_next(th3, th2, pt, clen2);
        cx_hkdf_extract(prk3, prk2e, PRK_LEN, ss_r, MLKEM_SS);

        /* message_3: ct_R | AEAD( ID_CRED_I ) */
        uint32_t p3 = 0;
        pt[p3++] = 0x20;
        cx_hkdf_expand(mac, HASH_LEN, prk3, th3, HASH_LEN);
        memcpy(pt + p3, mac, HASH_LEN); p3 += HASH_LEN;
        derive_keyiv(key, iv, prk3, th3, HASH_LEN);
        memcpy(ct, ctr, MLKEM_CT);
        cx_aead_encrypt(ct + MLKEM_CT, tag, pt, p3, key, iv, th3, HASH_LEN);
        memcpy(ct + MLKEM_CT + p3, tag, AEAD_TAG);
        if (net_send_msg(c, ct, MLKEM_CT + p3 + AEAD_TAG) < 0) goto done;

        /* message_4: ct_I | AEAD( MAC_2 ) - responder authenticates I */
        uint32_t l4;
        if (net_recv_msg(c, msg, SCRATCH, &l4) < 0) goto done;
        uint8_t cti[MLKEM_CT]; memcpy(cti, msg, MLKEM_CT);
        cx_mlkem_decaps(ss_i, cti, ks->s_kem_sk); /* decaps with I static */
        cx_hkdf_extract(prk4, prk3, PRK_LEN, ss_i, MLKEM_SS);
        uint32_t clen4 = l4 - MLKEM_CT - AEAD_TAG;
        derive_keyiv(key, iv, prk4, th3, HASH_LEN);
        if (cx_aead_decrypt(pt, msg + MLKEM_CT, clen4, msg + MLKEM_CT + clen4,
                            key, iv, th3, HASH_LEN) != 0)
            { fprintf(stderr, "Pk init: msg4 decrypt failed\n"); goto done; }
        cx_hkdf_expand(rmac, HASH_LEN, prk4, th2, HASH_LEN);
        if (sodium_memcmp(pt, rmac, HASH_LEN) != 0)
            { fprintf(stderr, "Pk init: MAC_2 verify failed\n"); goto done; }
        cx_hkdf_expand(prk_out, PRK_LEN, prk4, th3, HASH_LEN);

        if (extra_rtt) {
            /* message_5: AEAD( MAC_3 ) */
            uint8_t mac3[HASH_LEN];
            cx_hkdf_expand(mac3, HASH_LEN, prk4, th3, HASH_LEN);
            pt[0] = 0; memcpy(pt, mac3, HASH_LEN);
            derive_keyiv(key, iv, prk_out, th3, HASH_LEN);
            cx_aead_encrypt(ct, tag, pt, HASH_LEN, key, iv, th3, HASH_LEN);
            memcpy(ct + HASH_LEN, tag, AEAD_TAG);
            if (net_send_msg(c, ct, HASH_LEN + AEAD_TAG) < 0) goto done;
        }
        rc = 0;
    } else {
        uint32_t l1;
        if (net_recv_msg(c, msg, SCRATCH, &l1) < 0) goto done;
        bench_hs_snapshot_precomp();
        static uint8_t msg1[MLKEM_PK + 8];
        memcpy(msg1, msg, l1);
        uint8_t kpk[MLKEM_PK]; memcpy(kpk, msg + 2, MLKEM_PK);

        uint8_t cte[MLKEM_CT];
        cx_mlkem_encaps(cte, ss_eph, kpk); /* encaps to ephemeral */
        th2_compute(th2, cte, MLKEM_CT, msg1, l1);
        cx_hkdf_extract(prk2e, th2, HASH_LEN, ss_eph, MLKEM_SS);
        uint32_t p2 = 0;
        pt[p2++] = 0x08; /* C_R | ID_CRED_R */
        derive_keyiv(key, iv, prk2e, th2, HASH_LEN);
        memcpy(ct, cte, MLKEM_CT);
        cx_aead_encrypt(ct + MLKEM_CT, tag, pt, p2, key, iv, th2, HASH_LEN);
        memcpy(ct + MLKEM_CT + p2, tag, AEAD_TAG);
        if (net_send_msg(c, ct, MLKEM_CT + p2 + AEAD_TAG) < 0) goto done;
        th_next(th3, th2, pt, p2);

        /* message_3: ct_R | AEAD(ID_CRED_I) */
        uint32_t l3;
        if (net_recv_msg(c, msg, SCRATCH, &l3) < 0) goto done;
        uint8_t ctr[MLKEM_CT]; memcpy(ctr, msg, MLKEM_CT);
        cx_mlkem_decaps(ss_r, ctr, ks->s_kem_sk); /* R decaps static */
        cx_hkdf_extract(prk3, prk2e, PRK_LEN, ss_r, MLKEM_SS);
        uint32_t clen3 = l3 - MLKEM_CT - AEAD_TAG;
        derive_keyiv(key, iv, prk3, th3, HASH_LEN);
        if (cx_aead_decrypt(pt, msg + MLKEM_CT, clen3, msg + MLKEM_CT + clen3,
                            key, iv, th3, HASH_LEN) != 0)
            { fprintf(stderr, "Pk resp: msg3 decrypt failed\n"); goto done; }
        cx_hkdf_expand(rmac, HASH_LEN, prk3, th3, HASH_LEN);
        if (sodium_memcmp(pt + 1, rmac, HASH_LEN) != 0)
            { fprintf(stderr, "Pk resp: MAC verify failed\n"); goto done; }
        if (cx_mldsa_verify(g_peer_cert_sig, g_peer_cert_len, ks->peer_dsa_pk,
                            MLDSA_PK, ks->peer_dsa_pk) != 0)
            { fprintf(stderr, "Pk resp: cert_I verify failed\n"); goto done; }
        /* authenticate I: encapsulate to I's static KEM key */
        uint8_t cti[MLKEM_CT];
        cx_mlkem_encaps(cti, ss_i, ks->peer_s_kem_pk);
        cx_hkdf_extract(prk4, prk3, PRK_LEN, ss_i, MLKEM_SS);

        /* message_4: ct_I | AEAD(MAC_2) */
        uint8_t mac2[HASH_LEN];
        cx_hkdf_expand(mac2, HASH_LEN, prk4, th2, HASH_LEN);
        memcpy(pt, mac2, HASH_LEN);
        derive_keyiv(key, iv, prk4, th3, HASH_LEN);
        memcpy(ct, cti, MLKEM_CT);
        cx_aead_encrypt(ct + MLKEM_CT, tag, pt, HASH_LEN, key, iv, th3,
                        HASH_LEN);
        memcpy(ct + MLKEM_CT + HASH_LEN, tag, AEAD_TAG);
        if (net_send_msg(c, ct, MLKEM_CT + HASH_LEN + AEAD_TAG) < 0) goto done;
        cx_hkdf_expand(prk_out, PRK_LEN, prk4, th3, HASH_LEN);

        if (extra_rtt) {
            uint32_t l5;
            if (net_recv_msg(c, msg, SCRATCH, &l5) < 0) goto done;
            derive_keyiv(key, iv, prk_out, th3, HASH_LEN);
            if (cx_aead_decrypt(pt, msg, l5 - AEAD_TAG, msg + l5 - AEAD_TAG,
                                key, iv, th3, HASH_LEN) != 0)
                { fprintf(stderr, "Pk resp: msg5 decrypt failed\n"); goto done; }
            (void)mac;
        }
        rc = 0;
    }
done:
    bench_free(msg); bench_free(pt); bench_free(ct);
    return rc;
}

/* ================================================================== */
/* 6) Hybrid - ephemeral (X25519 + ML-KEM-768) + static X25519 DH auth */
/* ================================================================== */
static int run_hybrid(role_t role, conn_t *c, keystore_t *ks)
{
    uint8_t *msg = bench_alloc(SCRATCH);
    uint8_t *pt = bench_alloc(SCRATCH);
    uint8_t *ct = bench_alloc(SCRATCH);
    int rc = -1;
    uint8_t th2[HASH_LEN], th3[HASH_LEN], th4[HASH_LEN];
    uint8_t prk2e[PRK_LEN], prk3e2m[PRK_LEN], prk4e3m[PRK_LEN], prk_out[PRK_LEN];
    uint8_t salt[PRK_LEN];
    uint8_t gxy[X25519_SS], grx[X25519_SS], giy[X25519_SS];
    uint8_t kss[MLKEM_SS];
    uint8_t ikm[X25519_SS + MLKEM_SS];
    uint8_t key[AEAD_KEY], iv[AEAD_IV], tag[AEAD_TAG];
    uint8_t mac2[HASH_LEN], mac3[HASH_LEN], rmac[HASH_LEN];

    if (role == ROLE_INIT) {
        uint8_t x_sk[X25519_SK], gx[X25519_PK];
        uint8_t kpk[MLKEM_PK], ksk[MLKEM_SK];
        cx_x25519_keygen(x_sk, gx);   /* ephemeral ECDH */
        cx_mlkem_keygen(kpk, ksk);    /* ephemeral PQ-KEM */
        bench_hs_snapshot_precomp();
        /* message_1: METHOD|SUITES|G_X|PK_KEM|C_I */
        uint32_t m1 = 0;
        msg[m1++] = 9; msg[m1++] = 6;
        memcpy(msg + m1, gx, X25519_PK); m1 += X25519_PK;
        memcpy(msg + m1, kpk, MLKEM_PK); m1 += MLKEM_PK;
        msg[m1++] = 0x10;
        static uint8_t msg1[X25519_PK + MLKEM_PK + 8];
        memcpy(msg1, msg, m1);
        if (net_send_msg(c, msg, m1) < 0) goto done;

        /* message_2: G_Y | C_KEM | Enc(msg_2) */
        uint32_t l2;
        if (net_recv_msg(c, msg, SCRATCH, &l2) < 0) goto done;
        uint8_t gy[X25519_PK]; memcpy(gy, msg, X25519_PK);
        uint8_t ckem[MLKEM_CT]; memcpy(ckem, msg + X25519_PK, MLKEM_CT);
        cx_mlkem_decaps(kss, ckem, ksk);
        cx_x25519_dh(gxy, x_sk, gy);
        /* TH_2 = H(Y, M1, C_KEM) approximated via th2_compute on G_Y */
        th2_compute(th2, gy, X25519_PK, msg1, m1);
        memcpy(ikm, gxy, X25519_SS);
        memcpy(ikm + X25519_SS, kss, MLKEM_SS); /* hybrid IKM */
        cx_hkdf_extract(prk2e, th2, HASH_LEN, ikm, sizeof ikm);
        cx_x25519_dh(grx, x_sk, ks->peer_s_x_pk); /* B^x */
        cx_hkdf_extract(prk3e2m, prk2e, PRK_LEN, grx, X25519_SS);
        uint32_t clen2 = l2 - X25519_PK - MLKEM_CT - AEAD_TAG;
        derive_keyiv(key, iv, prk2e, th2, HASH_LEN);
        if (cx_aead_decrypt(pt, msg + X25519_PK + MLKEM_CT, clen2,
                            msg + X25519_PK + MLKEM_CT + clen2, key, iv, th2,
                            HASH_LEN) != 0)
            { fprintf(stderr, "Hyb init: msg2 decrypt failed\n"); goto done; }
        cx_hkdf_expand(mac2, HASH_LEN, prk3e2m, th2, HASH_LEN);
        if (sodium_memcmp(pt + 1, mac2, HASH_LEN) != 0)
            { fprintf(stderr, "Hyb init: MAC_2 verify failed\n"); goto done; }
        th_next(th3, th2, pt, clen2);
        cx_x25519_dh(giy, ks->s_x_sk, gy); /* Y^a */
        cx_hkdf_extract(prk4e3m, prk3e2m, PRK_LEN, giy, X25519_SS);
        cx_hkdf_expand(mac3, HASH_LEN, prk4e3m, th3, HASH_LEN);

        /* message_3: Enc(msg_3) */
        uint32_t p3 = 0;
        pt[p3++] = 0x20;
        memcpy(pt + p3, mac3, HASH_LEN); p3 += HASH_LEN;
        derive_keyiv(key, iv, prk3e2m, th3, HASH_LEN);
        cx_aead_encrypt(ct, tag, pt, p3, key, iv, th3, HASH_LEN);
        memcpy(ct + p3, tag, AEAD_TAG);
        if (net_send_msg(c, ct, p3 + AEAD_TAG) < 0) goto done;
        th_next(th4, th3, pt, p3);
        cx_hkdf_expand(prk_out, PRK_LEN, prk4e3m, th4, HASH_LEN);
        (void)salt;
        rc = 0;
    } else {
        uint32_t l1;
        if (net_recv_msg(c, msg, SCRATCH, &l1) < 0) goto done;
        bench_hs_snapshot_precomp();
        static uint8_t msg1[X25519_PK + MLKEM_PK + 8];
        memcpy(msg1, msg, l1);
        uint8_t gx[X25519_PK]; memcpy(gx, msg + 2, X25519_PK);
        uint8_t kpk[MLKEM_PK]; memcpy(kpk, msg + 2 + X25519_PK, MLKEM_PK);

        uint8_t y_sk[X25519_SK], gy[X25519_PK];
        uint8_t ckem[MLKEM_CT];
        cx_x25519_keygen(y_sk, gy);
        cx_mlkem_encaps(ckem, kss, kpk);
        cx_x25519_dh(gxy, y_sk, gx);
        th2_compute(th2, gy, X25519_PK, msg1, l1);
        memcpy(ikm, gxy, X25519_SS);
        memcpy(ikm + X25519_SS, kss, MLKEM_SS);
        cx_hkdf_extract(prk2e, th2, HASH_LEN, ikm, sizeof ikm);
        cx_x25519_dh(grx, ks->s_x_sk, gx); /* X^b */
        cx_hkdf_extract(prk3e2m, prk2e, PRK_LEN, grx, X25519_SS);
        cx_hkdf_expand(mac2, HASH_LEN, prk3e2m, th2, HASH_LEN);
        uint32_t p2 = 0;
        pt[p2++] = 0x08;
        memcpy(pt + p2, mac2, HASH_LEN); p2 += HASH_LEN;
        derive_keyiv(key, iv, prk2e, th2, HASH_LEN);
        memcpy(ct, gy, X25519_PK);
        memcpy(ct + X25519_PK, ckem, MLKEM_CT);
        cx_aead_encrypt(ct + X25519_PK + MLKEM_CT, tag, pt, p2, key, iv, th2,
                        HASH_LEN);
        memcpy(ct + X25519_PK + MLKEM_CT + p2, tag, AEAD_TAG);
        if (net_send_msg(c, ct, X25519_PK + MLKEM_CT + p2 + AEAD_TAG) < 0)
            goto done;
        th_next(th3, th2, pt, p2);
        cx_x25519_dh(giy, y_sk, ks->peer_s_x_pk); /* A^y */
        cx_hkdf_extract(prk4e3m, prk3e2m, PRK_LEN, giy, X25519_SS);

        uint32_t l3;
        if (net_recv_msg(c, msg, SCRATCH, &l3) < 0) goto done;
        derive_keyiv(key, iv, prk3e2m, th3, HASH_LEN);
        uint32_t clen3 = l3 - AEAD_TAG;
        if (cx_aead_decrypt(pt, msg, clen3, msg + clen3, key, iv, th3,
                            HASH_LEN) != 0)
            { fprintf(stderr, "Hyb resp: msg3 decrypt failed\n"); goto done; }
        cx_hkdf_expand(rmac, HASH_LEN, prk4e3m, th3, HASH_LEN);
        if (sodium_memcmp(pt + 1, rmac, HASH_LEN) != 0)
            { fprintf(stderr, "Hyb resp: MAC_3 verify failed\n"); goto done; }
        th_next(th4, th3, pt, clen3);
        cx_hkdf_expand(prk_out, PRK_LEN, prk4e3m, th4, HASH_LEN);
        rc = 0;
    }
done:
    bench_free(msg); bench_free(pt); bench_free(ct);
    return rc;
}

/* ================================================================== */
/* Dispatch                                                            */
/* ================================================================== */
int proto_run(variant_t v, role_t role, conn_t *c, keystore_t *ks)
{
    switch (v) {
    case V_TYPE0:   return run_type0(role, c, ks);
    case V_TYPE3:   return run_type3(role, c, ks);
    case V_PAPER22: return run_paper22(role, c, ks);
    case V_PAPER211:return run_paper_kem(role, c, ks, 1); /* 5 messages */
    case V_PAPER212:return run_paper_kem(role, c, ks, 0); /* 4 messages */
    case V_HYBRID:  return run_hybrid(role, c, ks);
    default:        return -1;
    }
}

/* Identical loop on both ends: for each variant, run `warmup` unrecorded
 * handshakes then `iters` recorded ones. Keeps the two peers in lock-step. */
void bench_drive(role_t role, conn_t *c, keystore_t *ks, int warmup, int iters)
{
    g_role = role;
    for (int v = 0; v < V_COUNT; v++) {
        g_variant = (variant_t)v;
        g_record = 0;
        for (int w = 0; w < warmup; w++) {
            if (proto_run((variant_t)v, role, c, ks) != 0) {
                fprintf(stderr, "[%s] warmup failed: variant=%s\n",
                        ROLE_NAME[role], VARIANT_NAME[v]);
                return;
            }
        }
        g_record = 1;
        for (int i = 0; i < iters; i++) {
            bench_hs_begin();
            if (proto_run((variant_t)v, role, c, ks) != 0) {
                fprintf(stderr, "[%s] handshake failed: variant=%s iter=%d\n",
                        ROLE_NAME[role], VARIANT_NAME[v], i);
                return;
            }
            bench_hs_end();
        }
        fprintf(stderr, "[%s] %-14s done (%d iters)\n", ROLE_NAME[role],
                VARIANT_NAME[v], iters);
    }
}
