/**
 * Nodus — DHT messages between nodes
 *
 * Encode and decode of M1 to M4 on port 4002: find node ("kfn"), store
 * ("kst"), get ("kgt"), offer ("kof"); each as a request, an answer or an
 * error answer. And the question whether a 4002 frame is the DHT's at all.
 *
 * Governing record: docs/plans/approved/2026-12-22-new-dht-kademlia.md
 * (7.5 field tables, 7.6) with its Errata. The record map inside M2 and M3 is
 * that of kad_record.h.
 *
 * Pure functions: no socket, clock, logging or global state.
 *
 * ── Frame ──────────────────────────────────────────────────────────────
 *   { "t": number, "y": "q" | "r" | "e", "q": method, "a" or "r": map }
 * "a" with "y" = "q", otherwise "r". An error answer carries "code" and "msg"
 * and, like every frame, its method in "q": without it a 4002 error could not
 * be told apart from one that is not the DHT's.
 *
 * Decoding is strict: every field of the tables is there once, no other field
 * is there, types and lengths are those of the tables, and nothing follows the
 * map. Fields may come in any order.
 *
 * ── Memory ─────────────────────────────────────────────────────────────
 * The bodies of decoded records are BORROWED from the frame: it must stay
 * unchanged for as long as the message is used. The array of records is the
 * message's own (kad_msg_free); its size is bounded by the length of the frame,
 * because every record takes more than 7 300 bytes of it.
 *
 * ── Choices of this module (C level) ───────────────────────────────────
 *  - The error code of "busy" (L20) is the refusal reason 0x09 of 7.5. Every
 *    other code is "no answer" to the asker; this node sends
 *    NODUS_ERR_INTERNAL_ERROR when its own store failed.
 *  - What a decoder cannot judge alone is left to kad_node: that "ans" is as
 *    long as "ofs", and what makes a page usable (4.7).
 *
 * @file kad_wire.h
 */

#ifndef KAD_WIRE_H
#define KAD_WIRE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kad/kad_record.h"
#include "kad/kad_routing.h"
#include "kad/kad_store.h"

#ifdef __cplusplus
extern "C" {
#endif

#define KAD_WIRE_ERR_BUSY    KAD_REASON_BUSY

/** A frame of anything but records fits into this. */
#define KAD_WIRE_SMALL_MAX   16384

typedef enum {
    KAD_FIND = 0,               /* M1 "kfn"                                 */
    KAD_STORE,                  /* M2 "kst"                                 */
    KAD_GET,                    /* M3 "kgt"                                 */
    KAD_OFFER,                  /* M4 "kof"                                 */
    KAD_METHODS
} kad_method_t;

typedef enum {
    KAD_REQUEST = 0,
    KAD_ANSWER,
    KAD_ERROR,
    KAD_TYPES
} kad_type_t;

/** Whose is a 4002 frame. */
typedef enum {
    KAD_FRAME_OTHER = 0,        /* not the DHT's, or not readable           */
    KAD_FRAME_NEW,              /* M1 to M4                                 */
    KAD_FRAME_OLD               /* a removed method of the old DHT (7.6)    */
} kad_frame_t;

/** M3 request. */
typedef struct {
    uint8_t     kind;
    nodus_key_t key;
    bool        has_writer;     /* only this writer                         */
    nodus_key_t writer;
    bool        has_after;      /* after this writer                        */
    nodus_key_t after;
    uint32_t    budget;         /* 1 to KAD_STORE_PAGE_BYTES                */
} kad_want_t;

/** One version of an offer. */
typedef struct {
    nodus_key_t writer;
    uint64_t    seq;
    uint64_t    end;
    nodus_key_t digest;
} kad_offer_t;

/** A decoded message. Which members are set follows from method and type. */
typedef struct {
    kad_method_t  method;
    kad_type_t    type;
    uint64_t      t;
    uint16_t      port;         /* requests: "lp"                           */

    /* M1 */
    nodus_key_t   target;
    kad_contact_t nodes[KAD_K];
    size_t        node_count;

    /* M2 and M3 answers, and errors */
    uint64_t      code;
    uint8_t       reason;       /* M2 answer REFUSED                        */

    /* M2: one record; M3 answer */
    kad_record_t *recs;         /* owned; bodies borrowed from the frame    */
    size_t        rec_count;
    bool          more;
    uint64_t      next_size;

    /* M3 request */
    kad_want_t    want;

    /* M4 */
    uint8_t       kind;
    nodus_key_t   key;
    kad_offer_t   offers[KAD_STORE_OFFER_MAX];
    size_t        offer_count;
    uint8_t       ans[KAD_STORE_OFFER_MAX];
    size_t        ans_count;
} kad_msg_t;

/* ── Reading ─────────────────────────────────────────────────────── */

/** Reads no further than the method name. */
kad_frame_t kad_wire_classify(const uint8_t *frame, size_t len);

/**
 * KAD_OK: *out is set, free it with kad_msg_free. KAD_REFUSED: it does not
 * decode, or it is longer than a frame may be. KAD_FAULT: no memory or a hash
 * failure here; it says nothing about the sender. On both *out is zero.
 */
kad_verdict_t kad_wire_decode(const uint8_t *frame, size_t len, kad_msg_t *out);

void kad_msg_free(kad_msg_t *m);

/* ── Writing ─────────────────────────────────────────────────────── */

/** Room a frame with these records needs at most. */
size_t kad_wire_records_cap(const kad_record_t *const *recs, size_t count);

/* All return the length written, or 0: an argument is outside the tables, or
 * cap is too small. Small frames fit into KAD_WIRE_SMALL_MAX. */

size_t kad_wire_find(uint8_t *buf, size_t cap, uint64_t t,
                     const nodus_key_t *target, uint16_t port);
size_t kad_wire_find_answer(uint8_t *buf, size_t cap, uint64_t t,
                            const kad_contact_t *nodes, size_t count);

size_t kad_wire_store(uint8_t *buf, size_t cap, uint64_t t,
                      const kad_record_t *rec, uint16_t port);
/** reason only with KAD_STORE_REFUSED, newer only with KAD_STORE_NEWER. */
size_t kad_wire_store_answer(uint8_t *buf, size_t cap, uint64_t t, uint8_t code,
                             uint8_t reason, const kad_record_t *newer);

size_t kad_wire_get(uint8_t *buf, size_t cap, uint64_t t,
                    const kad_want_t *want, uint16_t port);
/** recs, more and next_size only with KAD_HOLDER_RECORDS. */
size_t kad_wire_get_answer(uint8_t *buf, size_t cap, uint64_t t, uint8_t code,
                           const kad_record_t *const *recs, size_t count,
                           bool more, uint64_t next_size);

size_t kad_wire_offer(uint8_t *buf, size_t cap, uint64_t t, uint8_t kind,
                      const nodus_key_t *key, const kad_offer_t *offers,
                      size_t count, uint16_t port);
size_t kad_wire_offer_answer(uint8_t *buf, size_t cap, uint64_t t,
                             const uint8_t *ans, size_t count);

size_t kad_wire_error(uint8_t *buf, size_t cap, uint64_t t, kad_method_t method,
                      uint64_t code, const char *msg);

#ifdef __cplusplus
}
#endif

#endif /* KAD_WIRE_H */
