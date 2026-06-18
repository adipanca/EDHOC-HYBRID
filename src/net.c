/* net.c - TCP transport with framed messages; data-path send/recv accumulate
 *         into g_txrx_us so network latency is separated from computation. */
#define _POSIX_C_SOURCE 200809L
#include "edhoc_bench.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

#include <errno.h>
#include <stdio.h>
#include <string.h>

static int write_all(int fd, const uint8_t *buf, size_t len)
{
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int read_all(int fd, uint8_t *buf, size_t len)
{
    size_t off = 0;
    while (off < len) {
        ssize_t n = read(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1; /* peer closed */
        off += (size_t)n;
    }
    return 0;
}

static int send_frame(int fd, const uint8_t *buf, uint32_t len)
{
    uint8_t hdr[4];
    hdr[0] = (uint8_t)(len >> 24);
    hdr[1] = (uint8_t)(len >> 16);
    hdr[2] = (uint8_t)(len >> 8);
    hdr[3] = (uint8_t)(len);
    if (write_all(fd, hdr, 4) < 0) return -1;
    if (len && write_all(fd, buf, len) < 0) return -1;
    return 0;
}

static int recv_frame(int fd, uint8_t *buf, uint32_t cap, uint32_t *len)
{
    uint8_t hdr[4];
    if (read_all(fd, hdr, 4) < 0) return -1;
    uint32_t l = ((uint32_t)hdr[0] << 24) | ((uint32_t)hdr[1] << 16) |
                 ((uint32_t)hdr[2] << 8) | (uint32_t)hdr[3];
    if (l > cap) return -1;
    if (l && read_all(fd, buf, l) < 0) return -1;
    *len = l;
    return 0;
}

/* ------------------------------------------------------------------ */
/* Connection management                                               */
/* ------------------------------------------------------------------ */
static void set_nodelay(int fd)
{
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
}

int net_listen(uint16_t port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    a.sin_port = htons(port);
    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0) {
        perror("bind");
        close(fd);
        return -1;
    }
    if (listen(fd, 1) < 0) {
        perror("listen");
        close(fd);
        return -1;
    }
    return fd;
}

int net_accept(int lfd, conn_t *c)
{
    int fd = accept(lfd, NULL, NULL);
    if (fd < 0) return -1;
    set_nodelay(fd);
    c->fd = fd;
    return 0;
}

int net_connect(const char *host, uint16_t port, conn_t *c)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    if (inet_pton(AF_INET, host, &a.sin_addr) != 1) {
        fprintf(stderr, "bad host: %s\n", host);
        close(fd);
        return -1;
    }
    if (connect(fd, (struct sockaddr *)&a, sizeof a) < 0) {
        perror("connect");
        close(fd);
        return -1;
    }
    set_nodelay(fd);
    c->fd = fd;
    return 0;
}

void net_close(conn_t *c)
{
    if (c->fd >= 0) close(c->fd);
    c->fd = -1;
}

/* ------------------------------------------------------------------ */
/* Timed data-path I/O (counts toward g_txrx_us)                       */
/* ------------------------------------------------------------------ */
int net_send_msg(conn_t *c, const uint8_t *buf, uint32_t len)
{
    double t0 = now_us();
    int r = send_frame(c->fd, buf, len);
    g_txrx_us += now_us() - t0;
    g_tx_bytes += (double)len;
    if (g_record && g_msg_idx < MAX_MSGS) {
        g_msg_sz[g_variant][g_msg_idx++] = len;
        g_msg_cnt[g_variant] = (uint32_t)g_msg_idx;
    }
    return r;
}

int net_recv_msg(conn_t *c, uint8_t *buf, uint32_t cap, uint32_t *len)
{
    double t0 = now_us();
    int r = recv_frame(c->fd, buf, cap, len);
    g_txrx_us += now_us() - t0;
    if (r == 0) g_rx_bytes += (double)(*len);
    if (r == 0 && g_record && g_msg_idx < MAX_MSGS) {
        g_msg_sz[g_variant][g_msg_idx++] = *len;
        g_msg_cnt[g_variant] = (uint32_t)g_msg_idx;
    }
    return r;
}

/* ------------------------------------------------------------------ */
/* Untimed control-channel I/O (setup phase, not part of a handshake)  */
/* ------------------------------------------------------------------ */
int ctrl_send(conn_t *c, const uint8_t *buf, uint32_t len)
{
    return send_frame(c->fd, buf, len);
}

int ctrl_recv(conn_t *c, uint8_t *buf, uint32_t cap, uint32_t *len)
{
    return recv_frame(c->fd, buf, cap, len);
}
