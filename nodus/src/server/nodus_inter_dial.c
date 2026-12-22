/* Shared pinned 4002 pool helpers. The handshake and the only send gate
 * live in nodus_inter_session (approved build plan 4.1 e). */
#include "server/nodus_inter_dial.h"
#include "server/nodus_inter_session.h"
#include <string.h>

nodus_tcp_conn_t *nodus_inter_pool_find(nodus_tcp_t *pool, const char *ip,
                                        uint16_t port,
                                        const nodus_key_t *expected_node_id) {
    if (!pool || !ip) return NULL;
    /* No pin requested: the first pool entry for ip:port, as before. */
    if (!expected_node_id)
        return nodus_tcp_find_by_addr(pool, ip, port);
    /* Pinned: only a conn WE dialed whose identity is the requested one —
     * never an accepted conn (its peer chose to call us; the pin was never
     * checked on it), never a dial pinned to another node_id, never a conn
     * proven for another node_id. Every identity the conn carries must
     * match (expected and, once proven, peer_id) and at least one must be
     * set. Pool slot order: the first such conn. */
    for (int i = 0; i < NODUS_TCP_MAX_CONNS; i++) {
        nodus_tcp_conn_t *c = pool->pool[i];
        if (!c || c->is_unix || c->port != port || strcmp(c->ip, ip) != 0)
            continue;
        if (!c->auth_initiated_by_us) continue;
        bool exp_eq = c->expected_peer_id_set &&
                      nodus_key_cmp(&c->expected_peer_id, expected_node_id) == 0;
        bool proven_eq = c->peer_id_set &&
                         nodus_key_cmp(&c->peer_id, expected_node_id) == 0;
        if (c->expected_peer_id_set && !exp_eq) continue;
        if (c->peer_id_set && !proven_eq) continue;
        if (exp_eq || proven_eq) return c;
    }
    return NULL;
}


nodus_tcp_conn_t *nodus_inter_pool_dial(nodus_tcp_t *pool, const char *ip,
                                        uint16_t port,
                                        const nodus_key_t *expected_node_id) {
    if (!pool || !expected_node_id ||
        !nodus_inter_session_chain_ready(pool->session_mode)) return NULL;
    nodus_tcp_conn_t *c = nodus_inter_pool_find(pool, ip, port, expected_node_id);
    if (c) return c;
    c = nodus_tcp_connect_pinned(pool, ip, port, expected_node_id);
    if (c) c->is_nodus = true;
    return c;
}

void nodus_inter_pool_sweep(nodus_tcp_t *pool, uint64_t now) {
    if (!pool) return;
    for (int i=0; i<NODUS_TCP_MAX_CONNS; ++i) {
        nodus_tcp_conn_t *c=pool->pool[i];
        if (c && c->state==NODUS_CONN_CONNECTED &&
            now-c->last_activity > NODUS_INTER_POOL_IDLE_SEC)
            nodus_tcp_disconnect(pool,c);
    }
}
