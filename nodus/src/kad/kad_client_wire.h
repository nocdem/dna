/**
 * Nodus — DHT client wire (messages M5 `dput` and M6 `dget`)
 *
 * Encoder and decoder of the two messages between a client and its node, in
 * BOTH directions: the client's request and the node's answer. The client
 * library encodes requests and decodes answers; the node (package P5) decodes
 * requests and encodes answers; a test peer does either. One module, so the
 * two sides cannot disagree about a byte.
 *
 * Governing record: docs/plans/approved/2026-12-22-new-dht-kademlia.md
 * (4.6, 4.7, 4.10, 7.4 L16 L18, 7.5 M5 and M6 with their field tables) and
 * its Errata (7.5 M6: "rs" with UNAVAILABLE for "busy" and "lookup cut").
 *
 * Pure functions: no socket, clock, file, log or global state. Links against
 * kad_record, nodus_cbor, qgp_sha3 and qgp_dilithium only (it is compiled for
 * the node, the client library and the browser module). The only allocation
 * is one scratch record (about 7.5 KB) inside a decoder that reads an array
 * of records, freed before it returns.
 *
 * ── Envelope (as today's client frames, nodus_tier2.c enc_query_header) ──
 *   request   {"t": uint, "y": "q", "q": method, "tok": bstr, "a": {...}}
 *   answer    {"t": uint, "y": "r", "q": method, "r": {...}}
 *   error     {"t": uint, "y": "e", "r": {"code": uint, "msg": tstr}}
 * "t" is chosen by the asker and repeated in the answer; here it must fit
 * 32 bits (the client's transaction number is 32 bits; today's decoder cuts a
 * larger number silently, this one refuses it). "tok" is the session token as
 * today's enc_token writes it: 32 bytes, or an empty byte string when the
 * sender has none (on the 4001 session the client's token is all zero). The
 * keys of each map are exactly those listed, each once, in any order; the
 * frame has no byte after the map.
 *
 * ── Fields of M5 and M6 ──────────────────────────────────────────────────
 * Exactly the tables of 7.5. Where the table can be read in more than one
 * way this module takes the plain reading, stated here:
 *   - "Every field below is required unless marked optional" and "only with"
 *     is a condition: so "rs" is required with M5 code 3 or 4 and absent
 *     otherwise; "seq" is required with M5 code 2 and absent otherwise;
 *     "recs" is required with M6 code 1 and absent otherwise.
 *   - M6 "more" is required in every answer (the table gives it no
 *     condition); "next" is present exactly when "more" is true. "more" true
 *     comes only with code 1 (4.7: "more" comes with at least one entry).
 *   - M6 code 1 carries at least one record (4.7: FOUND needs one record).
 *   - M6 "rs" is optional and only with code 3, and only the reasons busy
 *     (0x09) and lookup cut (0x0A) (Errata, 7.5 M6).
 *   - M5 "rs" is a refusal reason, 0x01 to 0x0A (7.5, codes).
 *   - "ack", "n" (M5) and "ok", "n" (M6) are 0 to 8 and the first is not
 *     above "n": a count of nodes that answered cannot exceed the nodes
 *     asked. M5 code 1 needs "ack" of at least 1 (the table); codes 3 and 4
 *     need "ack" 0 (NOT STORED means no node answered STORED, 4.6).
 *   - M6 "recs" holds at most KAD_CW_RECS_MAX records (what a frame of
 *     NODUS_MAX_FRAME_TCP bytes can hold; the table states no count) and at
 *     most KAD_CW_PAGE_BYTES of record bytes, one larger record alone (L16). The
 *     writers of the records are strictly increasing (4.7: "in writer
 *     order") and with "more" "next" is the last writer returned.
 *   - A "gets" element has "kd" and "k" and, optional, "w" and "af"; "kd" is
 *     a known kind.
 * Nothing else is checked here: whether a record is authentic, is the one
 * asked for or is live is kad_record_check_read's, and the library applies it.
 *
 * ── Memory ───────────────────────────────────────────────────────────────
 * A decoded request or answer owns nothing. Every record body inside it (and
 * every message text) is BORROWED from the frame buffer passed to the
 * decoder: the buffer must stay unchanged for as long as the decoded values,
 * or a record read from kad_cw_recs_t, are used. Nothing is to be freed.
 * The structs of requests carrying a record are about 7.5 KB: allocate them
 * on the heap.
 *
 * ── Return values ────────────────────────────────────────────────────────
 * Decoders return kad_verdict_t: KAD_OK (the frame is well formed under the
 * rules above), KAD_REFUSED (it does not decode; the output is all zero) or
 * KAD_FAULT (this machine could not check: bad argument, no memory). Encoders
 * return 0, or -1 with nothing usable written: an argument outside the table,
 * a combination the table forbids, or a buffer that is too small.
 *
 * C-level choices (names, struct layout, internal codes) follow the
 * surrounding nodus code: kad_ prefix and kad_verdict_t as kad_record.h,
 * decoders fill a struct, encoders write into the caller's buffer.
 *
 * @file kad_client_wire.h
 */

#ifndef KAD_CLIENT_WIRE_H
#define KAD_CLIENT_WIRE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kad/kad_record.h"
#include "nodus/nodus_types.h"
#include "protocol/nodus_cbor.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ── Constants (7.4, 7.5) ────────────────────────────────────────── */

#define KAD_CW_METHOD_PUT      "dput"
#define KAD_CW_METHOD_GET      "dget"

/** L18: gets in one frame. */
#define KAD_CW_MAX_GETS        8
/** "ack", "n", "ok" are 0 to this. */
#define KAD_CW_COUNT_MAX       8
/** L4: usable answers a node needs to say EMPTY (Q). */
#define KAD_CW_EMPTY_QUORUM    5
/** The most records one answer frame can hold. */
#define KAD_CW_RECS_MAX        (NODUS_MAX_FRAME_TCP / KAD_RECORD_FIXED_BYTES)
/** L16: record bytes (R) of one page; one larger record comes alone. */
#define KAD_CW_PAGE_BYTES      2097152u

/** Which of the messages a frame is. */
typedef enum {
    KAD_CW_PUT = 1,
    KAD_CW_GET = 2
} kad_cw_msg_t;

/* ── Structs ─────────────────────────────────────────────────────── */

/** What a client sends with every request, and what the node reads. */
typedef struct {
    uint32_t txn;
    bool     has_token;          /* "tok" was 32 bytes; false: it was empty  */
    uint8_t  token[NODUS_SESSION_TOKEN_LEN];
} kad_cw_head_t;

/** One element of "gets". */
typedef struct {
    uint8_t     kind;
    nodus_key_t key;
    bool        has_writer;      /* "w": only this writer                    */
    nodus_key_t writer;
    bool        has_after;       /* "af": the page cursor                    */
    nodus_key_t after;
} kad_cw_get_t;

/** M5 request. About 7.5 KB. */
typedef struct {
    kad_cw_head_t head;
    kad_record_t  rec;           /* body borrowed from the frame             */
} kad_cw_put_req_t;

/** M6 request. */
typedef struct {
    kad_cw_head_t head;
    size_t        n;             /* 1 to KAD_CW_MAX_GETS                     */
    kad_cw_get_t  gets[KAD_CW_MAX_GETS];
} kad_cw_get_req_t;

/** M5 answer. */
typedef struct {
    uint32_t txn;
    uint8_t  code;               /* KAD_PUT_*                                */
    uint8_t  ack;                /* nodes that answered STORED               */
    uint8_t  asked;              /* nodes asked ("n")                        */
    uint8_t  reason;             /* KAD_REASON_*, only with NOT STORED and
                                  * REFUSED; 0 otherwise                      */
    bool     has_seq;            /* STALE only                               */
    uint64_t newer_seq;          /* information only (4.10)                  */
} kad_cw_put_ans_t;

/** The records of an answer, read one at a time (see kad_cw_recs_next). */
typedef struct {
    const uint8_t *buf;          /* the frame                                */
    size_t         len;
    size_t         pos;          /* where the next record's map starts       */
    size_t         left;         /* records not yet read                     */
} kad_cw_recs_t;

/** M6 answer: one frame, the answer to the get at position `index`. */
typedef struct {
    uint32_t      txn;
    uint8_t       index;         /* "i": 0 to KAD_CW_MAX_GETS - 1            */
    uint8_t       code;          /* KAD_GET_*                                */
    uint8_t       ok;            /* usable answers                           */
    uint8_t       asked;         /* nodes asked ("n")                        */
    uint8_t       reason;        /* "rs": KAD_REASON_BUSY or _LOOKUP_CUT with
                                  * UNAVAILABLE; 0 when absent               */
    size_t        rec_count;     /* 0 unless code is FOUND                   */
    kad_cw_recs_t recs;          /* the records, borrowed from the frame     */
    bool          more;
    nodus_key_t   next;          /* the last writer returned; with `more`    */
} kad_cw_get_ans_t;

/** What a frame is, read without looking at its body: for the code that has
 *  to choose a slot before it decodes (the client's read thread). */
typedef struct {
    uint32_t txn;
    char     type;               /* 'q' request, 'r' answer, 'e' error       */
    bool     is_put;             /* the method is "dput" (not for 'e')       */
    bool     is_get;             /* the method is "dget" (not for 'e')       */
    bool     has_index;          /* a "dget" answer: "i" was found           */
    uint8_t  index;
} kad_cw_peek_t;

/* ── Encoders ────────────────────────────────────────────────────── */

/** M5 request. token: NODUS_SESSION_TOKEN_LEN bytes, or NULL for the empty
 *  token. rec must encode (kad_record_encode). */
int kad_cw_put_req_encode(uint32_t txn, const uint8_t *token,
                          const kad_record_t *rec,
                          uint8_t *buf, size_t cap, size_t *len_out);

/** M6 request: n gets, 1 to KAD_CW_MAX_GETS. */
int kad_cw_get_req_encode(uint32_t txn, const uint8_t *token,
                          const kad_cw_get_t *gets, size_t n,
                          uint8_t *buf, size_t cap, size_t *len_out);

/** M5 answer. The fields must satisfy the rules above. */
int kad_cw_put_ans_encode(const kad_cw_put_ans_t *ans,
                          uint8_t *buf, size_t cap, size_t *len_out);

/**
 * M6 answer frame for the get at `index`. recs is an array of rec_count
 * records with their `writer` set (kad_record_sign and kad_record_decode set
 * it); rec_count is 0 unless code is KAD_GET_FOUND, where it is 1 or more.
 * more false: next must be NULL; more true: next must equal the last
 * record's writer. reason is 0 or, with UNAVAILABLE, busy / lookup cut.
 */
int kad_cw_get_ans_encode(uint32_t txn, uint8_t index, uint8_t code,
                          uint8_t ok, uint8_t asked, uint8_t reason,
                          const kad_record_t *recs, size_t rec_count,
                          bool more, const nodus_key_t *next,
                          uint8_t *buf, size_t cap, size_t *len_out);

/** Error frame as nodus_t2_error writes it. msg may be NULL. */
int kad_cw_error_encode(uint32_t txn, uint32_t code, const char *msg,
                        uint8_t *buf, size_t cap, size_t *len_out);

/* ── Decoders ────────────────────────────────────────────────────── */

kad_verdict_t kad_cw_put_req_decode(const uint8_t *buf, size_t len,
                                    kad_cw_put_req_t *out);
kad_verdict_t kad_cw_get_req_decode(const uint8_t *buf, size_t len,
                                    kad_cw_get_req_t *out);
kad_verdict_t kad_cw_put_ans_decode(const uint8_t *buf, size_t len,
                                    kad_cw_put_ans_t *out);
kad_verdict_t kad_cw_get_ans_decode(const uint8_t *buf, size_t len,
                                    kad_cw_get_ans_t *out);

/** Error frame. msg points into buf (not terminated); msg_len may be 0. */
kad_verdict_t kad_cw_error_decode(const uint8_t *buf, size_t len,
                                  uint32_t *txn_out, uint32_t *code_out,
                                  const char **msg_out, size_t *msg_len_out);

/**
 * The next record of an answer's array: 1 = *out filled (body borrowed from
 * the frame), 0 = none left, -1 = could not (cannot happen for an answer
 * kad_cw_get_ans_decode accepted, except for lack of memory in the hash).
 */
int kad_cw_recs_next(kad_cw_recs_t *it, kad_record_t *out);

/**
 * Read the envelope of a frame, and for a "dget" answer the position "i",
 * without decoding the records. KAD_OK: the envelope is well formed (keys,
 * types, "t", "y", method; the body map only skipped). The body is NOT
 * checked: a frame this accepts may still be refused by its decoder.
 */
kad_verdict_t kad_cw_peek(const uint8_t *buf, size_t len, kad_cw_peek_t *out);

#ifdef __cplusplus
}
#endif

#endif /* KAD_CLIENT_WIRE_H */
