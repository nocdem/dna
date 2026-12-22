/**
 * Component split S4 — link probe for the DHT.
 *
 * Decision docs/plans/decisions/2026-10-01-nodus-component-split.md: the DHT
 * (src/kad/, owned by kad/kad_host.c) reaches core only through the host it is
 * given (nodus_dht_host_t) — never by calling into an auth, presence, cluster
 * or session-table object: it runs in the nodus-storage process, which would
 * then carry core.
 *
 * This program is NEVER RUN. It references every core -> DHT entry point
 * so the linker pulls the DHT objects (and everything they call, nothing
 * else) out of libnodus; tests/dht_linked.cmake then inspects the linked
 * binary's symbol table with `nm`.
 *
 * @file dht_link_probe.c
 */

#include "kad/kad_host.h"

/* `void (*)(void)` is the one function-pointer type every other converts
 * to without -Wcast-function-type. */
typedef void (*probe_fn_t)(void);

int main(void) {
    static probe_fn_t volatile keep[] = {
        (probe_fn_t)kad_host_new,
        (probe_fn_t)kad_host_open,
        (probe_fn_t)kad_host_free,
        (probe_fn_t)kad_host_poll,
        (probe_fn_t)kad_host_tick,
        (probe_fn_t)kad_host_session_opened,
        (probe_fn_t)kad_host_session_closed,
        (probe_fn_t)kad_host_client_frame,
        (probe_fn_t)kad_host_inter_frame,
        (probe_fn_t)kad_host_on_name,
        (probe_fn_t)kad_host_routing,
    };
    return keep[0] == (probe_fn_t)0;
}
