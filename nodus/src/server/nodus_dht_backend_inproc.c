/**
 * Nodus — DHT backend, in-process implementation
 *
 * The DHT runs inside this process (the combined nodus-server): the same
 * kad/kad_host.h the nodus-storage process runs, with core as its host. The
 * server reaches it through server/nodus_dht_backend.h only (decision
 * 2026-10-01-nodus-component-split.md).
 *
 * @file nodus_dht_backend_inproc.c
 */

#include "server/nodus_dht_backend.h"
#include "kad/kad_host.h"

#include <stdlib.h>

typedef struct {
    nodus_dht_backend_t base;   /* first member: ops */
    kad_host_t         *dht;
} inproc_backend_t;

static kad_host_t *inproc_dht(nodus_dht_backend_t *b) {
    return ((inproc_backend_t *)b)->dht;
}

static void inproc_client_frame(nodus_dht_backend_t *b, int slot,
                                const nodus_key_t *client_fp,
                                const uint8_t *payload, size_t len,
                                uint32_t txn_id) {
    (void)txn_id;   /* the frame carries it */
    kad_host_client_frame(inproc_dht(b), slot, client_fp, payload, len);
}

static void inproc_inter_frame(nodus_dht_backend_t *b, int slot,
                               const nodus_key_t *peer_fp, const char *peer_ip,
                               const uint8_t *payload, size_t len) {
    kad_host_inter_frame(inproc_dht(b), slot, peer_fp, peer_ip, payload, len);
}

static void inproc_session_opened(nodus_dht_backend_t *b,
                                  nodus_dht_origin_t origin) {
    kad_host_session_opened(inproc_dht(b), origin);
}

static void inproc_session_closed(nodus_dht_backend_t *b,
                                  nodus_dht_origin_t origin) {
    kad_host_session_closed(inproc_dht(b), origin);
}

static void inproc_name_answer(nodus_dht_backend_t *b, uint64_t ask,
                               kad_name_t name) {
    kad_host_on_name(inproc_dht(b), ask, name);
}

static int inproc_routing_snapshot(nodus_dht_backend_t *b,
                                   nodus_dht_peer_addr_t *out, int max) {
    return kad_host_routing(inproc_dht(b), out, max);
}

static bool inproc_read_pending(nodus_dht_backend_t *b) {
    return kad_host_read_pending(inproc_dht(b));
}

/* Its pool is polled without waiting: the server's loop waits in its own
 * polls. */
static void inproc_tick(nodus_dht_backend_t *b) {
    kad_host_poll(inproc_dht(b), 0);
    kad_host_tick(inproc_dht(b));
}

/* Nothing has to end before the server's own transports do. */
static void inproc_stop(nodus_dht_backend_t *b) {
    (void)b;
}

static void inproc_close(nodus_dht_backend_t *b) {
    kad_host_free(inproc_dht(b));
    free(b);
}

static void inproc_peer_seen(nodus_dht_backend_t *b, nodus_dht_peer_seen_t kind,
                             const nodus_key_t *node_id, const char *ip,
                             uint16_t udp_port, uint16_t tcp_port) {
    (void)b; (void)kind; (void)node_id; (void)ip; (void)udp_port; (void)tcp_port;
}

static void inproc_peer_dead(nodus_dht_backend_t *b, const nodus_key_t *node_id) {
    (void)b; (void)node_id;
}

static const nodus_dht_backend_ops_t inproc_ops = {
    .client_frame     = inproc_client_frame,
    .inter_frame      = inproc_inter_frame,
    .session_opened   = inproc_session_opened,
    .session_closed   = inproc_session_closed,
    .name_answer      = inproc_name_answer,
    .routing_snapshot = inproc_routing_snapshot,
    .read_pending     = inproc_read_pending,
    .tick             = inproc_tick,
    .stop             = inproc_stop,
    .close            = inproc_close,
    .peer_seen        = inproc_peer_seen,
    .peer_dead        = inproc_peer_dead,
};

int nodus_dht_backend_inproc_new(const nodus_dht_host_t *host,
                                 nodus_dht_backend_t **out) {
    if (!out) return -1;
    *out = NULL;
    if (!host) return -1;

    inproc_backend_t *ib = calloc(1, sizeof(*ib));
    if (!ib) return -2;
    ib->base.ops = &inproc_ops;
    ib->dht = kad_host_new(host, NULL, NULL);
    if (!ib->dht) {
        free(ib);
        return -1;
    }
    *out = &ib->base;
    return 0;
}

int nodus_dht_backend_inproc_open(nodus_dht_backend_t *b,
                                  const nodus_dht_open_t *open) {
    return b ? kad_host_open(inproc_dht(b), open) : -1;
}

kad_host_t *nodus_dht_backend_inproc_kad(nodus_dht_backend_t *b) {
    return b ? inproc_dht(b) : NULL;
}
