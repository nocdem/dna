/*
 * stagef_src_ip.c - TEST ONLY, never part of a product build.
 *
 * STAGEF_DISTINCT_IPS=1 (stagef_env.sh) starts every node of the local
 * cluster with an address of its own, 127.0.0.(10+N), so that the address
 * rules of port 4004 (one connection per address, the reachability check's one
 * window per address) run as in production. A node listens on 0.0.0.0 and
 * announces its address ("external_ip"); what is left is the address its own
 * OUTGOING connections come from: Linux gives every loopback connection the
 * source 127.0.0.1. This library, preloaded into the node process
 * (LD_PRELOAD), binds a TCP socket that connects to 127.0.0.0/8 or to
 * 203.0.113.0/24 (STAGEF_PUBLIC_IPS=1; a documentation network, present only
 * on the loopback of the run's own network namespace) and has no address yet
 * to STAGEF_SRC_IP first. UDP, other destinations and sockets that are bound
 * already are left alone.
 *
 * A closed port, without touching the machine's firewall: while the file
 * STAGEF_BLOCK_FILE exists and holds a line "<ip>:<port>", a connection of this
 * process to that address goes to port 1 of the same address instead, where
 * nobody listens: the KERNEL refuses it, in the order of events of a real
 * closed port (EINPROGRESS, then the refusal). Returning ECONNREFUSED from
 * here is not the same: a non-blocking connect never fails at once that way.
 * The file is read at every connect.
 *
 * Built by stagef_env.sh (stagef_src_ip_lib) with
 *   cc -shared -fPIC -o $BASE_DIR/stagef_src_ip.so stagef_src_ip.c -ldl
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

static int cluster_address(const struct sockaddr_in *in)
{
    const uint32_t a = ntohl(in->sin_addr.s_addr);

    return (a >> 24) == 127 || (a >> 8) == 0xcb0071;      /* 203.0.113.0/24 */
}

static int blocked(const struct sockaddr_in *in)
{
    const char *path = getenv("STAGEF_BLOCK_FILE");
    char want[64], ip[INET_ADDRSTRLEN], line[64];
    FILE *f;
    int hit = 0;

    if (path == NULL || (f = fopen(path, "r")) == NULL)
        return 0;
    if (inet_ntop(AF_INET, &in->sin_addr, ip, sizeof(ip)) != NULL) {
        snprintf(want, sizeof(want), "%s:%u", ip, (unsigned)ntohs(in->sin_port));
        while (!hit && fgets(line, sizeof(line), f) != NULL) {
            line[strcspn(line, "\r\n")] = '\0';
            hit = strcmp(line, want) == 0;
        }
    }
    fclose(f);
    return hit;
}

int connect(int fd, const struct sockaddr *to, socklen_t len)
{
    static int (*real)(int, const struct sockaddr *, socklen_t);
    const struct sockaddr_in *in = (const struct sockaddr_in *)to;
    const char *src = getenv("STAGEF_SRC_IP");
    struct sockaddr_in closed;

    if (real == NULL)
        *(void **)&real = dlsym(RTLD_NEXT, "connect");
    if (src != NULL && to != NULL && len >= sizeof(*in) &&
        in->sin_family == AF_INET && cluster_address(in)) {
        struct sockaddr_in me;
        socklen_t ml = sizeof(me);
        int type = 0, one = 1;
        socklen_t tl = sizeof(type);
        const int e = errno;

        if (blocked(in)) {
            closed = *in;
            closed.sin_port = htons(1);
            to = (const struct sockaddr *)&closed;
            len = sizeof(closed);
        }
        if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &tl) == 0 &&
            type == SOCK_STREAM &&
            getsockname(fd, (struct sockaddr *)&me, &ml) == 0 &&
            me.sin_family == AF_INET && me.sin_port == 0 &&
            me.sin_addr.s_addr == htonl(INADDR_ANY)) {
            memset(&me, 0, sizeof(me));
            me.sin_family = AF_INET;
            if (inet_pton(AF_INET, src, &me.sin_addr) == 1) {
                /* the kernel chooses the port at connect, per destination */
                (void)setsockopt(fd, IPPROTO_IP, IP_BIND_ADDRESS_NO_PORT, &one,
                                 sizeof(one));
                (void)bind(fd, (struct sockaddr *)&me, sizeof(me));
            }
        }
        errno = e;
    }
    return real(fd, to, len);
}
