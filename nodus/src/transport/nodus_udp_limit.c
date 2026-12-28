/**
 * Nodus — UDP answer limiter (port 4000). See nodus_udp_limit.h.
 */

#include "transport/nodus_udp_limit.h"
#include "crypto/nodus_sign.h"      /* nodus_hash, nodus_random */
#include "nodus/nodus_types.h"

#include <string.h>

#include "crypto/utils/qgp_safe_string.h"   /* Phase 03: unsafe-string poison guard */

/* The key and the longest dotted IPv4 text (15 characters; 16 leaves a byte). */
#define LIMIT_PREIMAGE_MAX  (NODUS_UDP_LIMIT_KEY_LEN + 16)

int nodus_udp_limit_init(nodus_udp_limit_t *l) {
    if (!l) return -1;
    uint8_t key[NODUS_UDP_LIMIT_KEY_LEN];
    if (nodus_random(key, sizeof(key)) != 0)
        return -1;
    nodus_udp_limit_init_key(l, key);
    return 0;
}

void nodus_udp_limit_init_key(nodus_udp_limit_t *l,
                              const uint8_t key[NODUS_UDP_LIMIT_KEY_LEN]) {
    if (!l || !key) return;
    memset(l, 0, sizeof(*l));
    memcpy(l->key, key, NODUS_UDP_LIMIT_KEY_LEN);
}

unsigned nodus_udp_limit_slot(const nodus_udp_limit_t *l, const char *ip) {
    if (!l || !ip) return 0;

    /* SHA3-512 over key || address text; the first two bytes pick the
     * counter. The text is the dotted form nodus_udp_poll produced with
     * inet_ntop, so one address has exactly one text. An address text longer
     * than an IPv4 one is cut: it cannot come from that path. */
    uint8_t pre[LIMIT_PREIMAGE_MAX];
    memcpy(pre, l->key, NODUS_UDP_LIMIT_KEY_LEN);
    size_t n = strnlen(ip, LIMIT_PREIMAGE_MAX - NODUS_UDP_LIMIT_KEY_LEN);
    memcpy(pre + NODUS_UDP_LIMIT_KEY_LEN, ip, n);

    nodus_key_t h;
    if (nodus_hash(pre, NODUS_UDP_LIMIT_KEY_LEN + n, &h) != 0)
        return 0;   /* fixed counter: a failing hash still limits */
    return (((unsigned)h.bytes[0] << 8) | h.bytes[1]) &
           (NODUS_UDP_LIMIT_SLOTS - 1);
}

bool nodus_udp_limit_allow(nodus_udp_limit_t *l, const char *ip,
                           uint64_t now_sec) {
    if (!l || !ip) return false;
    nodus_udp_limit_slot_t *s = &l->slots[nodus_udp_limit_slot(l, ip)];
    if (s->window != now_sec) {
        s->window = now_sec;
        s->count = 0;
    }
    if (s->count >= NODUS_UDP_LIMIT_PER_SEC)
        return false;
    s->count++;
    return true;
}
