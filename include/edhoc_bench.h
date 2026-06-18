/*
 * edhoc_bench.h - Shared declarations for the EDHOC P2P benchmark harness.
 *
 * Library mapping (fixed for fairness/consistency):
 *   X25519, Ed25519, SHA-256, HKDF -> libsodium
 *   ML-KEM-768, ML-DSA-44          -> PQClean (clean reference impl)
 *   AES-128-GCM (AEAD)             -> mbedTLS 3.6
 */
#ifndef EDHOC_BENCH_H
#define EDHOC_BENCH_H

#include <stddef.h>
#include <stdint.h>

/* ------------------------------------------------------------------ */
/* Primitive sizes                                                     */
/* ------------------------------------------------------------------ */
#define X25519_PK 32
#define X25519_SK 32
#define X25519_SS 32

#define ED_PK 32
#define ED_SK 64
#define ED_SIG 64
#define ED_SEED 32

#define MLKEM_PK 1184
#define MLKEM_SK 2400
#define MLKEM_CT 1088
#define MLKEM_SS 32

#define MLDSA_PK 1312
#define MLDSA_SK 2560
#define MLDSA_SIG 2420

#define HASH_LEN 32
#define PRK_LEN 32

#define AEAD_KEY 16
#define AEAD_IV 12
#define AEAD_TAG 16

/* ------------------------------------------------------------------ */
/* Protocol variants                                                   */
/* ------------------------------------------------------------------ */
typedef enum {
    V_TYPE0 = 0,   /* Type 0 Classic  (Ed25519 signatures)           */
    V_TYPE3,       /* Type 3 Classic  (static DH, X25519)            */
    V_PAPER22,     /* Paper 22  (ephemeral ML-KEM + ML-DSA auth)     */
    V_PAPER211,    /* Paper 211 (KEM-based auth, 5 messages)         */
    V_PAPER212,    /* Paper 212 (KEM-based auth, optimized)          */
    V_HYBRID,      /* Hybrid    (X25519 + ML-KEM)                    */
    V_COUNT
} variant_t;

extern const char *const VARIANT_NAME[V_COUNT];

/* ------------------------------------------------------------------ */
/* Roles                                                               */
/* ------------------------------------------------------------------ */
typedef enum { ROLE_INIT = 0, ROLE_RESP = 1 } role_t;
extern const char *const ROLE_NAME[2];

/* ------------------------------------------------------------------ */
/* Instrumented operations                                             */
/* ------------------------------------------------------------------ */
typedef enum {
    OP_KEYGEN = 0,
    OP_SCALARMULT,
    OP_ENCAPS,
    OP_DECAPS,
    OP_HKDF_EXTRACT,
    OP_HKDF_EXPAND,
    OP_HASH,
    OP_AEAD_ENCRYPT,
    OP_AEAD_DECRYPT,
    OP_SIGN,
    OP_VERIFY,
    OP_COUNT
} op_t;

extern const char *const OP_NAME[OP_COUNT];

/* ------------------------------------------------------------------ */
/* Timing helpers                                                      */
/* ------------------------------------------------------------------ */
double now_us(void);     /* CLOCK_MONOTONIC,            microseconds */
double cpu_now_us(void); /* CLOCK_PROCESS_CPUTIME_ID,   microseconds */

/* ------------------------------------------------------------------ */
/* Per-operation accumulators (full-handshake instrumentation)         */
/* ------------------------------------------------------------------ */
typedef struct {
    double   total_us;   /* summed over all recorded handshakes      */
    uint64_t calls;      /* summed over all recorded handshakes      */
    uint32_t calls_this; /* within the current handshake             */
} op_acc_t;

typedef struct {
    double   processing_us;
    double   txrx_us;
    double   precomp_us;
    double   overhead_us;
    double   total_us;
    double   cpu_time_us;
    double   mem_bytes;
    double   mem_us;
    double   tx_bytes;  /* on-wire payload bytes sent this role        */
    double   rx_bytes;  /* on-wire payload bytes received this role     */
    uint64_t n; /* number of handshakes folded in */
} hs_agg_t;

extern op_acc_t g_op[V_COUNT][OP_COUNT];
extern hs_agg_t g_hs[V_COUNT];

extern variant_t g_variant;
extern role_t    g_role;
extern int       g_record;        /* enable recording into g_op/g_hs */
extern double    g_processing_us; /* computation time of current hs  */
extern double    g_txrx_us;       /* network time of current hs      */
extern double    g_mem_us;        /* alloc/zeroize time of current hs */
extern double    g_mem_bytes;     /* bytes allocated this hs         */
extern double    g_tx_bytes;      /* on-wire bytes sent this hs      */
extern double    g_rx_bytes;      /* on-wire bytes received this hs  */

/* Per-message on-wire sizes (ordered EDHOC message sequence) captured from
 * the current handshake, used for MTU / fragmentation analysis. Both
 * net_send_msg and net_recv_msg append here when g_record is set, so a single
 * role reconstructs the full message sequence of the variant.               */
#define MAX_MSGS 8
extern uint32_t  g_msg_sz[V_COUNT][MAX_MSGS]; /* size of each EDHOC message  */
extern uint32_t  g_msg_cnt[V_COUNT];          /* number of messages captured */
extern int       g_msg_idx;                   /* cursor within current hs    */

void   rec_op(op_t op, double us);      /* record one crypto op       */
void  *bench_alloc(size_t n);           /* timed, zeroed allocation   */
void   bench_free(void *p);

/* Handshake lifecycle (called by protocol drivers) */
void   bench_hs_begin(void);
double bench_hs_snapshot_precomp(void); /* mark precomputation point  */
void   bench_hs_end(void);              /* fold current hs into g_hs  */

/* ------------------------------------------------------------------ */
/* Crypto microbenchmark statistics                                    */
/* ------------------------------------------------------------------ */
typedef struct {
    double avg, stddev, min, max, median;
    uint64_t iters;
    uint32_t key_length;
} stat_t;

/* Run `iters` measurements of fn(ctx) and compute statistics.         */
stat_t bench_measure(void (*fn)(void *), void *ctx, uint64_t iters,
                     uint32_t key_length);

/* ------------------------------------------------------------------ */
/* Crypto abstraction (instrumented wrappers; record into g_op)        */
/* ------------------------------------------------------------------ */
void crypto_init(void);

/* X25519 (libsodium) */
void cx_x25519_keygen(uint8_t sk[X25519_SK], uint8_t pk[X25519_PK]);
void cx_x25519_dh(uint8_t ss[X25519_SS], const uint8_t sk[X25519_SK],
                  const uint8_t pk[X25519_PK]);

/* Ed25519 (libsodium) */
void cx_ed25519_keygen(uint8_t pk[ED_PK], uint8_t sk[ED_SK]);
void cx_ed25519_sign(uint8_t sig[ED_SIG], const uint8_t *m, size_t mlen,
                     const uint8_t sk[ED_SK]);
int  cx_ed25519_verify(const uint8_t sig[ED_SIG], const uint8_t *m, size_t mlen,
                       const uint8_t pk[ED_PK]);

/* ML-KEM-768 (PQClean) */
void cx_mlkem_keygen(uint8_t pk[MLKEM_PK], uint8_t sk[MLKEM_SK]);
void cx_mlkem_encaps(uint8_t ct[MLKEM_CT], uint8_t ss[MLKEM_SS],
                     const uint8_t pk[MLKEM_PK]);
void cx_mlkem_decaps(uint8_t ss[MLKEM_SS], const uint8_t ct[MLKEM_CT],
                     const uint8_t sk[MLKEM_SK]);

/* ML-DSA-44 (PQClean) */
void cx_mldsa_keygen(uint8_t pk[MLDSA_PK], uint8_t sk[MLDSA_SK]);
size_t cx_mldsa_sign(uint8_t sig[MLDSA_SIG], const uint8_t *m, size_t mlen,
                     const uint8_t sk[MLDSA_SK]);
int  cx_mldsa_verify(const uint8_t *sig, size_t siglen, const uint8_t *m,
                     size_t mlen, const uint8_t pk[MLDSA_PK]);

/* SHA-256 (libsodium) */
void cx_hash(uint8_t out[HASH_LEN], const uint8_t *in, size_t inlen);

/* HKDF-SHA256 (libsodium) */
void cx_hkdf_extract(uint8_t prk[PRK_LEN], const uint8_t *salt, size_t salt_len,
                     const uint8_t *ikm, size_t ikm_len);
void cx_hkdf_expand(uint8_t *out, size_t out_len, const uint8_t prk[PRK_LEN],
                    const uint8_t *info, size_t info_len);

/* AES-128-GCM (mbedTLS) */
void cx_aead_encrypt(uint8_t *ct, uint8_t tag[AEAD_TAG], const uint8_t *pt,
                     size_t len, const uint8_t key[AEAD_KEY],
                     const uint8_t iv[AEAD_IV], const uint8_t *aad,
                     size_t aad_len);
int  cx_aead_decrypt(uint8_t *pt, const uint8_t *ct, size_t len,
                     const uint8_t tag[AEAD_TAG], const uint8_t key[AEAD_KEY],
                     const uint8_t iv[AEAD_IV], const uint8_t *aad,
                     size_t aad_len);

/* Raw (untimed) primitives used by the crypto microbenchmark */
void rx_x25519_keygen(uint8_t sk[X25519_SK], uint8_t pk[X25519_PK]);
void rx_x25519_dh(uint8_t ss[X25519_SS], const uint8_t sk[X25519_SK],
                  const uint8_t pk[X25519_PK]);
void rx_ed25519_keygen(uint8_t pk[ED_PK], uint8_t sk[ED_SK]);
void rx_ed25519_sign(uint8_t sig[ED_SIG], const uint8_t *m, size_t mlen,
                     const uint8_t sk[ED_SK]);
int  rx_ed25519_verify(const uint8_t sig[ED_SIG], const uint8_t *m, size_t mlen,
                       const uint8_t pk[ED_PK]);
void rx_mlkem_keygen(uint8_t pk[MLKEM_PK], uint8_t sk[MLKEM_SK]);
void rx_mlkem_encaps(uint8_t ct[MLKEM_CT], uint8_t ss[MLKEM_SS],
                     const uint8_t pk[MLKEM_PK]);
void rx_mlkem_decaps(uint8_t ss[MLKEM_SS], const uint8_t ct[MLKEM_CT],
                     const uint8_t sk[MLKEM_SK]);
void rx_mldsa_keygen(uint8_t pk[MLDSA_PK], uint8_t sk[MLDSA_SK]);
size_t rx_mldsa_sign(uint8_t sig[MLDSA_SIG], const uint8_t *m, size_t mlen,
                     const uint8_t sk[MLDSA_SK]);
int  rx_mldsa_verify(const uint8_t *sig, size_t siglen, const uint8_t *m,
                     size_t mlen, const uint8_t pk[MLDSA_PK]);

/* ------------------------------------------------------------------ */
/* Network transport (timed tx/rx -> g_txrx_us)                        */
/* ------------------------------------------------------------------ */
typedef struct {
    int fd;
} conn_t;

int  net_listen(uint16_t port);                 /* returns listen fd  */
int  net_accept(int lfd, conn_t *c);
int  net_connect(const char *host, uint16_t port, conn_t *c);
void net_close(conn_t *c);

/* Length-prefixed framed messages; send/recv time -> g_txrx_us.       */
int  net_send_msg(conn_t *c, const uint8_t *buf, uint32_t len);
int  net_recv_msg(conn_t *c, uint8_t *buf, uint32_t cap, uint32_t *len);

/* Untimed control-channel send/recv (used for the setup phase).       */
int  ctrl_send(conn_t *c, const uint8_t *buf, uint32_t len);
int  ctrl_recv(conn_t *c, uint8_t *buf, uint32_t cap, uint32_t *len);

/* ------------------------------------------------------------------ */
/* Shared key material (own secrets + peer public keys)                */
/* ------------------------------------------------------------------ */
typedef struct {
    /* Ed25519 (classic signatures) */
    uint8_t ed_pk[ED_PK], ed_sk[ED_SK];
    uint8_t peer_ed_pk[ED_PK];

    /* X25519 static (Type 3 / Hybrid static DH) */
    uint8_t s_x_sk[X25519_SK], s_x_pk[X25519_PK];
    uint8_t peer_s_x_pk[X25519_PK];

    /* ML-DSA-44 (post-quantum signatures) */
    uint8_t dsa_pk[MLDSA_PK], dsa_sk[MLDSA_SK];
    uint8_t peer_dsa_pk[MLDSA_PK];

    /* ML-KEM-768 static (KEM-based authentication) */
    uint8_t s_kem_pk[MLKEM_PK], s_kem_sk[MLKEM_SK];
    uint8_t peer_s_kem_pk[MLKEM_PK];
} keystore_t;

/* Generate own static keys (deterministic Ed25519/X25519 from role
 * seed; random ML-KEM/ML-DSA) and exchange public keys over `c`.       */
void keystore_setup(keystore_t *ks, conn_t *c, role_t role);

/* ------------------------------------------------------------------ */
/* Protocol drivers. Return 0 on success.                              */
/* Each performs ONE full handshake over connection `c`.               */
/* ------------------------------------------------------------------ */
int proto_run(variant_t v, role_t role, conn_t *c, keystore_t *ks);

/* Drives the full benchmark loop (all variants) identically on both ends. */
void bench_drive(role_t role, conn_t *c, keystore_t *ks, int warmup, int iters);

/* ------------------------------------------------------------------ */
/* CSV writers                                                         */
/* ------------------------------------------------------------------ */
void csv_write_crypto(const char *path, role_t role);
void csv_write_operation(const char *path, role_t role);
void csv_write_overhead(const char *path, role_t role);
void csv_write_processing(const char *path, role_t role);
void csv_write_network(const char *path, role_t role);
/* Per-EDHOC-message on-wire sizes for MTU / fragmentation analysis.         */
void csv_write_packetsize(const char *path, role_t role);
/* Energy estimate (initiator only): combines this run's measured
 * computation time and on-wire bytes with documented platform constants.
 * resp_proc_us[] carries the responder's measured per-variant computation
 * time so the constrained initiator (Raspberry Pi) cost can be estimated as
 * resp_proc_us[v] / PI_SPEED_RATIO. */
void csv_write_energy(const char *path, const double resp_proc_us[V_COUNT]);

#endif /* EDHOC_BENCH_H */
