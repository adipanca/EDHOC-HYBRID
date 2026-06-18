/* p2p_initiator.c - benchmark client (runs on the Raspberry Pi).
 *
 * Usage: ./build/p2p_initiator <host> <port> [iterations] [warmup]
 */
#define _POSIX_C_SOURCE 200809L
#include "edhoc_bench.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define DEF_ITERS 100
#define DEF_WARMUP 5

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: %s <host> <port> [iterations] [warmup]\n",
                argv[0]);
        return 2;
    }
    const char *host = argv[1];
    uint16_t port = (uint16_t)atoi(argv[2]);
    int iters = argc > 3 ? atoi(argv[3]) : DEF_ITERS;
    int warmup = argc > 4 ? atoi(argv[4]) : DEF_WARMUP;
    if (iters <= 0) iters = DEF_ITERS;
    if (warmup < 0) warmup = DEF_WARMUP;

    crypto_init();
    mkdir("results", 0775);

    conn_t c;
    if (net_connect(host, port, &c) < 0) {
        fprintf(stderr, "cannot connect to %s:%u\n", host, port);
        return 1;
    }
    fprintf(stderr, "[Initiator] connected to %s:%u\n", host, port);

    keystore_t ks;
    keystore_setup(&ks, &c, ROLE_INIT);

    /* Synchronise loop sizing with the responder. */
    uint8_t sync[8];
    sync[0] = (uint8_t)(iters >> 24); sync[1] = (uint8_t)(iters >> 16);
    sync[2] = (uint8_t)(iters >> 8);  sync[3] = (uint8_t)iters;
    sync[4] = (uint8_t)(warmup >> 24); sync[5] = (uint8_t)(warmup >> 16);
    sync[6] = (uint8_t)(warmup >> 8);  sync[7] = (uint8_t)warmup;
    ctrl_send(&c, sync, sizeof sync);

    fprintf(stderr, "[Initiator] running %d iters (+%d warmup) x %d variants\n",
            iters, warmup, V_COUNT);
    bench_drive(ROLE_INIT, &c, &ks, warmup, iters);

    /* Receive the responder's measured per-variant computation time for the
     * energy estimate. */
    double resp_proc[V_COUNT];
    memset(resp_proc, 0, sizeof resp_proc);
    uint32_t plen = 0;
    if (ctrl_recv(&c, (uint8_t *)resp_proc, (uint32_t)sizeof resp_proc,
                  &plen) < 0 || plen != sizeof resp_proc) {
        fprintf(stderr, "[Initiator] warning: responder timing exchange failed; "
                        "energy estimate uses zero responder time\n");
    }

    net_close(&c);

    csv_write_crypto("results/benchmark_crypto_initiator.csv", ROLE_INIT);
    csv_write_operation(
        "results/benchmark_fullhandshake_operation_p2p_initiator.csv",
        ROLE_INIT);
    csv_write_overhead(
        "results/benchmark_fullhandshake_overhead_p2p_initiator.csv",
        ROLE_INIT);
    csv_write_processing(
        "results/benchmark_fullhandshake_processing_p2p_initiator.csv",
        ROLE_INIT);
    csv_write_network(
        "results/benchmark_fullhandshake_network_p2p_initiator.csv",
        ROLE_INIT);
    csv_write_packetsize(
        "results/benchmark_packetsize_p2p_initiator.csv", ROLE_INIT);
    csv_write_energy("results/benchmark_energy_estimate.csv", resp_proc);

    fprintf(stderr, "[Initiator] done. CSVs in ./results/\n");
    return 0;
}
