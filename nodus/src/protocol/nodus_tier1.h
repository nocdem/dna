/**
 * Nodus — Tier 1 Protocol (Nodus-Nodus, UDP 4000)
 *
 * The cluster heartbeat between nodes: ping and pong. The DHT has no UDP
 * message; its messages between nodes are kad/kad_wire.h's, on 4002.
 *
 * @file nodus_tier1.h
 */

#ifndef NODUS_TIER1_H
#define NODUS_TIER1_H

#include "nodus/nodus_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ── Encode (message → CBOR buffer) ─────────────────────────────── */

int nodus_t1_ping(uint32_t txn, const nodus_key_t *node_id,
                   uint8_t *buf, size_t cap, size_t *out_len);

int nodus_t1_pong(uint32_t txn, const nodus_key_t *node_id,
                   uint8_t *buf, size_t cap, size_t *out_len);

/* ── Decoded message ─────────────────────────────────────────────── */

typedef struct {
    uint32_t        txn_id;
    char            type;           /* 'q', 'r', 'e' */
    char            method[16];     /* "ping", "pong" */
    nodus_key_t     node_id;        /* the sender */
} nodus_tier1_msg_t;

/**
 * Decode a Tier 1 CBOR payload into structured message. A frame of another
 * method decodes too, with its method and nothing of its fields; one with a
 * repeated key does not. Nothing is to be freed.
 * @return 0, or -1 with msg all zero.
 */
int nodus_t1_decode(const uint8_t *buf, size_t len, nodus_tier1_msg_t *msg);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_TIER1_H */
