/* p2p_responder.c - benchmark server.
 *
 * Usage: ./build/p2p_responder <port> [bind-addr-ignored]
 */
#define _POSIX_C_SOURCE 200809L
#include "edhoc_bench.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s <port>\n", argv[0]);
        return 2;
    }
    uint16_t port = (uint16_t)atoi(argv[1]);

    crypto_init();
    mkdir("results", 0775);

    int lfd = net_listen(port);
    if (lfd < 0) {
        fprintf(stderr, "cannot listen on port %u\n", port);
        return 1;
    }
    fprintf(stderr, "[Responder] listening on port %u ...\n", port);

    conn_t c;
    if (net_accept(lfd, &c) < 0) {
        fprintf(stderr, "accept failed\n");
        return 1;
    }
    close(lfd);
    fprintf(stderr, "[Responder] client connected\n");

    keystore_t ks;
    keystore_setup(&ks, &c, ROLE_RESP);

    /* Receive loop sizing from the initiator. */
    uint8_t sync[8];
    uint32_t slen = 0;
    if (ctrl_recv(&c, sync, sizeof sync, &slen) < 0 || slen != 8) {
        fprintf(stderr, "sync failed\n");
        return 1;
    }
    int iters = ((int)sync[0] << 24) | ((int)sync[1] << 16) |
                ((int)sync[2] << 8) | (int)sync[3];
    int warmup = ((int)sync[4] << 24) | ((int)sync[5] << 16) |
                 ((int)sync[6] << 8) | (int)sync[7];

    fprintf(stderr, "[Responder] running %d iters (+%d warmup) x %d variants\n",
            iters, warmup, V_COUNT);
    bench_drive(ROLE_RESP, &c, &ks, warmup, iters);

    /* Hand the initiator our measured per-variant computation time so it can
     * estimate the constrained (Raspberry Pi) energy cost. */
    double resp_proc[V_COUNT];
    for (int v = 0; v < V_COUNT; v++) {
        double n = g_hs[v].n ? (double)g_hs[v].n : 1.0;
        resp_proc[v] = g_hs[v].processing_us / n;
    }
    ctrl_send(&c, (const uint8_t *)resp_proc, (uint32_t)sizeof resp_proc);

    net_close(&c);

    csv_write_crypto("results/benchmark_crypto_responder.csv", ROLE_RESP);
    csv_write_operation(
        "results/benchmark_fullhandshake_operation_p2p_responder.csv",
        ROLE_RESP);
    csv_write_overhead(
        "results/benchmark_fullhandshake_overhead_p2p_responder.csv",
        ROLE_RESP);
    csv_write_processing(
        "results/benchmark_fullhandshake_processing_p2p_responder.csv",
        ROLE_RESP);
    csv_write_network(
        "results/benchmark_fullhandshake_network_p2p_responder.csv",
        ROLE_RESP);
    csv_write_packetsize(
        "results/benchmark_packetsize_p2p_responder.csv", ROLE_RESP);

    fprintf(stderr, "[Responder] done. CSVs in ./results/\n");
    return 0;
}
