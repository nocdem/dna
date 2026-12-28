/**
 * Nodus — UDP answer limiter (port 4000)
 *
 * Bounds how many pings one source IPv4 address gets answered per second, so
 * the node cannot be used as a reflector at an address under which it is sent
 * forged pings. The caller answers the full-length pings of its configured peers
 * without asking here (nodus_server_udp_message). Fixed memory:
 * NODUS_UDP_LIMIT_SLOTS counters, addressed by a keyed hash of the address text. The key is drawn once per process (random), so a
 * sender cannot choose addresses that share one counter with a victim.
 * Addresses that happen to share a counter share its limit. Nothing grows with
 * the number of senders and there is no list walk; the hash of one packet uses
 * a temporary OpenSSL context, freed before the call returns.
 *
 * Node-local housekeeping: the clock and the random key stay inside this
 * module's caller; nothing here reaches consensus, a block or stored data.
 *
 * @file nodus_udp_limit.h
 */

#ifndef NODUS_UDP_LIMIT_H
#define NODUS_UDP_LIMIT_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Counters in the table (a power of two: the slot is the low bits of the hash). */
#define NODUS_UDP_LIMIT_SLOTS     1024

/** Answers per counter per second. NODUS_CLUSTER_MAX_PEERS is 16, and
 *  20-node test networks share 127.0.0.1 and may tick together. */
#define NODUS_UDP_LIMIT_PER_SEC   64

#define NODUS_UDP_LIMIT_KEY_LEN   8

typedef struct {
    uint64_t window;    /* the whole second this counter counts (caller's clock) */
    uint32_t count;     /* answers given in `window` */
} nodus_udp_limit_slot_t;

typedef struct {
    uint8_t                key[NODUS_UDP_LIMIT_KEY_LEN];
    nodus_udp_limit_slot_t slots[NODUS_UDP_LIMIT_SLOTS];
} nodus_udp_limit_t;

/** Zero the counters and draw the per-process key (nodus_random).
 *  @return 0, or -1 if no random key could be drawn (the table is unusable). */
int nodus_udp_limit_init(nodus_udp_limit_t *l);

/** Same with a caller-chosen key, for tests that need a fixed slot layout. */
void nodus_udp_limit_init_key(nodus_udp_limit_t *l,
                              const uint8_t key[NODUS_UDP_LIMIT_KEY_LEN]);

/** The counter an address text maps to (0 .. NODUS_UDP_LIMIT_SLOTS-1). */
unsigned nodus_udp_limit_slot(const nodus_udp_limit_t *l, const char *ip);

/**
 * True if one more answer to `ip` fits in the current second, and counts it;
 * false (drop the packet silently) once NODUS_UDP_LIMIT_PER_SEC answers were
 * given in that second. `now_sec` is a whole-second clock the caller owns
 * (the server passes monotonic seconds); a new value restarts the counter.
 */
bool nodus_udp_limit_allow(nodus_udp_limit_t *l, const char *ip,
                           uint64_t now_sec);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_UDP_LIMIT_H */
