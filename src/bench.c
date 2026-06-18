/* bench.c - timing statistics, allocation tracking, crypto microbenchmark,
 *           handshake aggregation and CSV writers. */
#define _POSIX_C_SOURCE 200809L
#include "edhoc_bench.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

/* ------------------------------------------------------------------ */
/* Name tables                                                         */
/* ------------------------------------------------------------------ */
const char *const VARIANT_NAME[V_COUNT] = {
    "Type0_classic", "Type3_classic", "Paper22",
    "Paper211",      "Paper212",      "Hybrid",
};

const char *const ROLE_NAME[2] = { "Initiator", "Responder" };

const char *const OP_NAME[OP_COUNT] = {
    "KeyGen",       "Scalar multiplication",
    "Encaps",       "Decaps",
    "HKDF-EXTRACT", "HKDF-EXPANDS",
    "HASH",         "AEAD_ENCRYPT",
    "AEAD_DECRYPT", "Signature",
    "Verify",
};

/* ------------------------------------------------------------------ */
/* Timed / zeroed allocation                                           */
/* ------------------------------------------------------------------ */
void *bench_alloc(size_t n)
{
    double t0 = now_us();
    void *p = malloc(n);
    if (p) memset(p, 0, n);
    g_mem_us += now_us() - t0;
    g_mem_bytes += (double)n;
    return p;
}

void bench_free(void *p) { free(p); }

/* ------------------------------------------------------------------ */
/* Handshake lifecycle                                                 */
/* ------------------------------------------------------------------ */
static double s_wall0, s_cpu0, s_precomp;

void bench_hs_begin(void)
{
    g_processing_us = 0.0;
    g_txrx_us = 0.0;
    g_mem_us = 0.0;
    g_mem_bytes = 0.0;
    g_tx_bytes = 0.0;
    g_rx_bytes = 0.0;
    s_precomp = 0.0;
    g_msg_idx = 0;
    for (int op = 0; op < OP_COUNT; op++)
        g_op[g_variant][op].calls_this = 0;
    s_wall0 = now_us();
    s_cpu0 = cpu_now_us();
}

double bench_hs_snapshot_precomp(void)
{
    s_precomp = g_processing_us; /* computation done before first message */
    return s_precomp;
}

void bench_hs_end(void)
{
    double total = now_us() - s_wall0;
    double cpu = cpu_now_us() - s_cpu0;
    double overhead = total - g_processing_us - g_txrx_us;
    if (overhead < 0) overhead = 0;

    hs_agg_t *a = &g_hs[g_variant];
    a->processing_us += g_processing_us;
    a->txrx_us += g_txrx_us;
    a->precomp_us += s_precomp;
    a->overhead_us += overhead;
    a->total_us += total;
    a->cpu_time_us += cpu;
    a->mem_bytes += g_mem_bytes;
    a->mem_us += g_mem_us;
    a->tx_bytes += g_tx_bytes;
    a->rx_bytes += g_rx_bytes;
    a->n += 1;
}

/* ------------------------------------------------------------------ */
/* Statistics                                                          */
/* ------------------------------------------------------------------ */
static int cmp_double(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

stat_t bench_measure(void (*fn)(void *), void *ctx, uint64_t iters,
                     uint32_t key_length)
{
    stat_t s;
    memset(&s, 0, sizeof s);
    s.iters = iters;
    s.key_length = key_length;
    if (iters == 0) return s;

    double *samples = malloc(iters * sizeof(double));
    if (!samples) return s;

    /* warm-up */
    fn(ctx);

    double sum = 0.0;
    for (uint64_t i = 0; i < iters; i++) {
        double t0 = now_us();
        fn(ctx);
        double dt = now_us() - t0;
        samples[i] = dt;
        sum += dt;
    }
    s.avg = sum / (double)iters;

    double var = 0.0;
    s.min = samples[0];
    s.max = samples[0];
    for (uint64_t i = 0; i < iters; i++) {
        double d = samples[i] - s.avg;
        var += d * d;
        if (samples[i] < s.min) s.min = samples[i];
        if (samples[i] > s.max) s.max = samples[i];
    }
    s.stddev = (iters > 1) ? sqrt(var / (double)(iters - 1)) : 0.0;

    qsort(samples, iters, sizeof(double), cmp_double);
    if (iters & 1)
        s.median = samples[iters / 2];
    else
        s.median = 0.5 * (samples[iters / 2 - 1] + samples[iters / 2]);

    free(samples);
    return s;
}

/* ================================================================== */
/* Crypto microbenchmark                                               */
/* ================================================================== */
typedef struct {
    uint8_t x_sk[X25519_SK], x_pk[X25519_PK], x_pk2[X25519_PK], x_ss[X25519_SS];
    uint8_t ed_pk[ED_PK], ed_sk[ED_SK], ed_sig[ED_SIG];
    uint8_t kem_pk[MLKEM_PK], kem_sk[MLKEM_SK], kem_ct[MLKEM_CT],
        kem_ss[MLKEM_SS];
    uint8_t dsa_pk[MLDSA_PK], dsa_sk[MLDSA_SK], dsa_sig[MLDSA_SIG];
    size_t dsa_siglen;
    uint8_t msg[32];
} mb_ctx;

static void m_x25519_keygen(void *p)
{
    mb_ctx *c = p;
    rx_x25519_keygen(c->x_sk, c->x_pk);
}
static void m_x25519_dh(void *p)
{
    mb_ctx *c = p;
    rx_x25519_dh(c->x_ss, c->x_sk, c->x_pk2);
}
static void m_mlkem_keygen(void *p)
{
    mb_ctx *c = p;
    rx_mlkem_keygen(c->kem_pk, c->kem_sk);
}
static void m_mlkem_encaps(void *p)
{
    mb_ctx *c = p;
    rx_mlkem_encaps(c->kem_ct, c->kem_ss, c->kem_pk);
}
static void m_mlkem_decaps(void *p)
{
    mb_ctx *c = p;
    rx_mlkem_decaps(c->kem_ss, c->kem_ct, c->kem_sk);
}
static void m_hybrid_keygen(void *p)
{
    mb_ctx *c = p;
    rx_x25519_keygen(c->x_sk, c->x_pk);
    rx_mlkem_keygen(c->kem_pk, c->kem_sk);
}
static void m_hybrid_encaps(void *p)
{
    mb_ctx *c = p;
    rx_mlkem_encaps(c->kem_ct, c->kem_ss, c->kem_pk);
    rx_x25519_dh(c->x_ss, c->x_sk, c->x_pk2);
}
static void m_hybrid_decaps(void *p)
{
    mb_ctx *c = p;
    rx_mlkem_decaps(c->kem_ss, c->kem_ct, c->kem_sk);
    rx_x25519_dh(c->x_ss, c->x_sk, c->x_pk2);
}
static void m_ed_sign(void *p)
{
    mb_ctx *c = p;
    rx_ed25519_sign(c->ed_sig, c->msg, sizeof c->msg, c->ed_sk);
}
static void m_ed_verify(void *p)
{
    mb_ctx *c = p;
    rx_ed25519_verify(c->ed_sig, c->msg, sizeof c->msg, c->ed_pk);
}
static void m_dsa_keygen(void *p)
{
    mb_ctx *c = p;
    rx_mldsa_keygen(c->dsa_pk, c->dsa_sk);
}
static void m_dsa_sign(void *p)
{
    mb_ctx *c = p;
    c->dsa_siglen = rx_mldsa_sign(c->dsa_sig, c->msg, sizeof c->msg, c->dsa_sk);
}
static void m_dsa_verify(void *p)
{
    mb_ctx *c = p;
    rx_mldsa_verify(c->dsa_sig, c->dsa_siglen, c->msg, sizeof c->msg,
                    c->dsa_pk);
}

typedef struct {
    const char *algo;
    const char *op;
    void (*fn)(void *);
    uint64_t iters;
    uint32_t key_length;
} mb_row;

void csv_write_crypto(const char *path, role_t role)
{
    (void)role;
    mb_ctx c;
    memset(&c, 0, sizeof c);

    /* Prepare key material used by the measured operations. */
    rx_x25519_keygen(c.x_sk, c.x_pk);
    rx_x25519_keygen(c.x_sk, c.x_pk2); /* a second key as the DH peer */
    rx_ed25519_keygen(c.ed_pk, c.ed_sk);
    rx_ed25519_sign(c.ed_sig, c.msg, sizeof c.msg, c.ed_sk);
    rx_mlkem_keygen(c.kem_pk, c.kem_sk);
    rx_mlkem_encaps(c.kem_ct, c.kem_ss, c.kem_pk);
    rx_mldsa_keygen(c.dsa_pk, c.dsa_sk);
    c.dsa_siglen = rx_mldsa_sign(c.dsa_sig, c.msg, sizeof c.msg, c.dsa_sk);

    const uint64_t N_FAST = 2000; /* X25519 / Ed25519 / ML-KEM */
    const uint64_t N_SLOW = 1000; /* ML-DSA                     */

    mb_row rows[] = {
        { "X25519",            "Keygen",                m_x25519_keygen, N_FAST, X25519_PK },
        { "ML-KEM-768",        "Keygen",                m_mlkem_keygen,  N_FAST, MLKEM_PK },
        { "X25519+MLKEM-768",  "Keygen",                m_hybrid_keygen, N_FAST, X25519_PK + MLKEM_PK },
        { "X25519",            "Scalar multiplication", m_x25519_dh,     N_FAST, X25519_SS },
        { "ML-KEM-768",        "Encaps",                m_mlkem_encaps,  N_FAST, MLKEM_SS },
        { "ML-KEM-768",        "Decaps",                m_mlkem_decaps,  N_FAST, MLKEM_SS },
        { "X25519+MLKEM-768",  "Encaps",                m_hybrid_encaps, N_FAST, X25519_SS + MLKEM_SS },
        { "X25519+MLKEM-768",  "Decaps",                m_hybrid_decaps, N_FAST, X25519_SS + MLKEM_SS },
        { "Ed25519",           "Signature",             m_ed_sign,       N_FAST, ED_SIG },
        { "Ed25519",           "Verify",                m_ed_verify,     N_FAST, ED_SIG },
        { "ML-DSA-44",         "Keygen",                m_dsa_keygen,    N_SLOW, MLDSA_PK },
        { "ML-DSA-44",         "Signature",             m_dsa_sign,      N_SLOW, MLDSA_SIG },
        { "ML-DSA-44",         "Verify",                m_dsa_verify,    N_SLOW, MLDSA_SIG },
    };

    FILE *f = fopen(path, "w");
    if (!f) { perror(path); return; }
    fprintf(f, "algorithm,operation,avg_us,stddev_us,min_us,max_us,median_us,"
               "iterations,key_length\n");
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        stat_t s = bench_measure(rows[i].fn, &c, rows[i].iters,
                                 rows[i].key_length);
        fprintf(f, "%s,%s,%.3f,%.3f,%.3f,%.3f,%.3f,%llu,%u\n", rows[i].algo,
                rows[i].op, s.avg, s.stddev, s.min, s.max, s.median,
                (unsigned long long)s.iters, s.key_length);
    }
    fclose(f);
    fprintf(stderr, "[csv] wrote %s\n", path);
}

/* ================================================================== */
/* Full-handshake CSV writers                                          */
/* ================================================================== */
void csv_write_operation(const char *path, role_t role)
{
    FILE *f = fopen(path, "w");
    if (!f) { perror(path); return; }
    fprintf(f, "type,role,operation,avg_time_us,calls_per_handshake,"
               "total_per_handshake_us,iterations\n");
    for (int v = 0; v < V_COUNT; v++) {
        uint64_t iters = g_hs[v].n;
        for (int op = 0; op < OP_COUNT; op++) {
            uint64_t calls = g_op[v][op].calls;
            double total = g_op[v][op].total_us;
            double avg = calls ? total / (double)calls : 0.0;
            double cph = iters ? (double)calls / (double)iters : 0.0;
            double tph = iters ? total / (double)iters : 0.0;
            fprintf(f, "%s,%s,%s,%.3f,%.3f,%.3f,%llu\n", VARIANT_NAME[v],
                    ROLE_NAME[role], OP_NAME[op], avg, cph, tph,
                    (unsigned long long)iters);
        }
    }
    fclose(f);
    fprintf(stderr, "[csv] wrote %s\n", path);
}

void csv_write_overhead(const char *path, role_t role)
{
    FILE *f = fopen(path, "w");
    if (!f) { perror(path); return; }
    fprintf(f, "type,role,cpu_time_us,cpu_usage_percentage,memory_bytes,"
               "memory_us\n");
    for (int v = 0; v < V_COUNT; v++) {
        hs_agg_t *a = &g_hs[v];
        double n = a->n ? (double)a->n : 1.0;
        double cpu = a->cpu_time_us / n;
        double total = a->total_us / n;
        double pct = total > 0 ? cpu / total * 100.0 : 0.0;
        double mem = a->mem_bytes / n;
        double memus = a->mem_us / n;
        fprintf(f, "%s,%s,%.3f,%.3f,%.0f,%.3f\n", VARIANT_NAME[v],
                ROLE_NAME[role], cpu, pct, mem, memus);
    }
    fclose(f);
    fprintf(stderr, "[csv] wrote %s\n", path);
}

void csv_write_processing(const char *path, role_t role)
{
    FILE *f = fopen(path, "w");
    if (!f) { perror(path); return; }
    fprintf(f, "type,role,processing_us,txrx_us,precomputation_us,overhead_us,"
               "total_us\n");
    for (int v = 0; v < V_COUNT; v++) {
        hs_agg_t *a = &g_hs[v];
        double n = a->n ? (double)a->n : 1.0;
        fprintf(f, "%s,%s,%.3f,%.3f,%.3f,%.3f,%.3f\n", VARIANT_NAME[v],
                ROLE_NAME[role], a->processing_us / n, a->txrx_us / n,
                a->precomp_us / n, a->overhead_us / n, a->total_us / n);
    }
    fclose(f);
    fprintf(stderr, "[csv] wrote %s\n", path);
}

/* On-wire communication cost per role (mean bytes over recorded handshakes). */
void csv_write_network(const char *path, role_t role)
{
    FILE *f = fopen(path, "w");
    if (!f) { perror(path); return; }
    fprintf(f, "type,role,tx_bytes,rx_bytes,total_bytes\n");
    for (int v = 0; v < V_COUNT; v++) {
        hs_agg_t *a = &g_hs[v];
        double n = a->n ? (double)a->n : 1.0;
        double tx = a->tx_bytes / n;
        double rx = a->rx_bytes / n;
        fprintf(f, "%s,%s,%.0f,%.0f,%.0f\n", VARIANT_NAME[v],
                ROLE_NAME[role], tx, rx, tx + rx);
    }
    fclose(f);
    fprintf(stderr, "[csv] wrote %s\n", path);
}

/* Per-EDHOC-message on-wire sizes (one row per message) plus the largest
 * single message per variant, which is what governs IP/adaptation-layer
 * fragmentation at a given MTU. Sizes are the EDHOC message payloads only
 * (the 4-byte length-prefix framing of the benchmark transport is excluded). */
void csv_write_packetsize(const char *path, role_t role)
{
    FILE *f = fopen(path, "w");
    if (!f) { perror(path); return; }
    fprintf(f, "type,role,msg_index,msg_bytes,max_msg_bytes,n_messages\n");
    for (int v = 0; v < V_COUNT; v++) {
        uint32_t cnt = g_msg_cnt[v];
        uint32_t maxb = 0;
        for (uint32_t i = 0; i < cnt; i++)
            if (g_msg_sz[v][i] > maxb) maxb = g_msg_sz[v][i];
        for (uint32_t i = 0; i < cnt; i++)
            fprintf(f, "%s,%s,%u,%u,%u,%u\n", VARIANT_NAME[v], ROLE_NAME[role],
                    i + 1, g_msg_sz[v][i], maxb, cnt);
    }
    fclose(f);
    fprintf(stderr, "[csv] wrote %s\n", path);
}
/*                                                                     */
/*   E = P_CPU_W * t_cpu[us] + E_TX_UJ_PER_BYTE * bytes   (result: uJ) */
/*                                                                     */
/* Constants are representative, documented assumptions rather than    */
/* direct power measurements:                                          */
/*   - P_CPU_W: active power of the CPU during crypto.                 */
/*   - E_TX_UJ_PER_BYTE: transmit+receive energy per byte of a typical  */
/*     low-power IoT radio (~72 mW at 250 kbit/s => ~2.3 uJ/byte).      */
/* Each role uses its own measured computation time; no cross-platform  */
/* scaling factor is applied.                                          */
/* ------------------------------------------------------------------ */
#define P_CPU_W           2.0    /* watts                              */
#define E_TX_UJ_PER_BYTE  2.3    /* microjoule per byte                */

void csv_write_energy(const char *path, const double resp_proc_us[V_COUNT])
{
    FILE *f = fopen(path, "w");
    if (!f) { perror(path); return; }
    fprintf(f, "type,role,compute_us,e_compute_uj,e_radio_uj,e_total_uj\n");
    for (int v = 0; v < V_COUNT; v++) {
        hs_agg_t *a = &g_hs[v]; /* initiator's own aggregate */
        double n = a->n ? (double)a->n : 1.0;
        double bytes = (a->tx_bytes + a->rx_bytes) / n; /* full handshake */
        double radio = E_TX_UJ_PER_BYTE * bytes;

        /* Initiator: its own measured computation time. */
        double t_init = a->processing_us / n;
        double e_init = P_CPU_W * t_init;
        fprintf(f, "%s,%s,%.3f,%.3f,%.3f,%.3f\n", VARIANT_NAME[v],
                ROLE_NAME[ROLE_INIT], t_init, e_init, radio, e_init + radio);

        /* Responder (server): measured compute time, same on-wire bytes. */
        double t_resp = resp_proc_us[v];
        double e_resp = P_CPU_W * t_resp;
        fprintf(f, "%s,%s,%.3f,%.3f,%.3f,%.3f\n", VARIANT_NAME[v],
                ROLE_NAME[ROLE_RESP], t_resp, e_resp, radio, e_resp + radio);
    }
    fclose(f);
    fprintf(stderr, "[csv] wrote %s\n", path);
}
