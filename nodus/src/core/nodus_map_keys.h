/**
 * Nodus — duplicate-key refusal for CBOR map decoders
 *
 * Shared by the protocol decoders (nodus_tier2.c), the client's reply decoders
 * (nodus_client.c) and the old DHT value's (nodus_value.c, whose header this
 * was a part of). No encoder in this tree writes the same key twice into one
 * map, so a repeated key is always a malformed or hostile frame — and a decoder
 * that stores into one field per key would either overwrite (leaking a heap
 * field) or append twice (running a count past its allocation). Every text key
 * of a map is recorded here and a second occurrence refuses the whole decode. A
 * map with more than NODUS_MAP_MAX_KEYS text keys is refused too, so the check
 * stays complete.
 *
 * A header alone, so that a build that lists its sources one by one (the
 * browser module) needs no new entry.
 *
 * @file nodus_map_keys.h
 */

#ifndef NODUS_MAP_KEYS_H
#define NODUS_MAP_KEYS_H

#include <stddef.h>
#include <string.h>

#define NODUS_MAP_MAX_KEYS 64

typedef struct {
    const char *p[NODUS_MAP_MAX_KEYS];
    size_t      l[NODUS_MAP_MAX_KEYS];
    size_t      n;
} nodus_map_keys_t;

/**
 * Record one text key of a map.
 *
 * @param ks       Per-map key set (zero-initialised by the caller per map)
 * @param key      Key bytes (points into the frame being decoded)
 * @param key_len  Key length
 * @return 0 if the key is new, -1 if it was already seen or the set is full
 */
static inline int nodus_map_key_once(nodus_map_keys_t *ks, const char *key,
                                     size_t key_len) {
    if (!ks || (!key && key_len > 0))
        return -1;
    for (size_t j = 0; j < ks->n; j++) {
        if (ks->l[j] == key_len &&
            (key_len == 0 || memcmp(ks->p[j], key, key_len) == 0))
            return -1;                           /* duplicate key       */
    }
    if (ks->n >= NODUS_MAP_MAX_KEYS)
        return -1;                               /* check must stay complete */
    ks->p[ks->n] = key;
    ks->l[ks->n] = key_len;
    ks->n++;
    return 0;
}

#endif /* NODUS_MAP_KEYS_H */
