/**
 * Nodus — DHT record core
 *
 * One record of the DHT: its key, its signed bytes, its signature, its CBOR
 * map, the checks a node and a reader make on it, and the rule that picks
 * one of two versions. Used by the storage node, the client library and the
 * browser module, so that the three can never disagree about a record.
 *
 * Governing record: docs/plans/approved/2026-12-22-new-dht-kademlia.md
 * (4.7; 7.1 C1-C5; 7.2; 7.4 L5, L8, L22; 7.5) with its Errata.
 *
 * Pure functions: no socket, file, database, clock or chain read, no
 * logging, no global state. "Now" and "has a chain name" are arguments.
 * Links against nodus_cbor, qgp_sha3 and qgp_dilithium only.
 *
 * ── Bytes ──────────────────────────────────────────────────────────────
 *   key, OWNED   SHA3-512(0x01 || SHA3-512(pk) || label)      129 bytes in
 *   key, OPEN    SHA3-512(0x02 || label)                       65 bytes in
 *
 *   M, the signed bytes:
 *     off   field                len
 *       0   version                1   0x01
 *       1   kind                   1
 *       2   key                   64
 *      66   label                 64
 *     130   writer fingerprint    64   SHA3-512(pk)
 *     194   sequence number        8   big-endian
 *     202   end time               8   big-endian, seconds since 1970 UTC,
 *                                      0 = no end
 *     210   body length            4   big-endian
 *     214   body                   n
 *
 *   signature    ML-DSA-87 over M with the FIPS 204 context
 *                "nodus.dht.record.v1" (19 bytes, no NUL). The context is
 *                NOT part of M. No other context is ever tried.
 *   R            M || pk (2592) || signature (4627)
 *   digest       SHA3-512(R)
 *
 * ── Memory ─────────────────────────────────────────────────────────────
 * A kad_record_t owns nothing. Its body is always BORROWED: after
 * kad_record_decode it points into the decoder's input buffer, otherwise at
 * the caller's bytes. There is nothing to free; the buffer must stay
 * unchanged for as long as the record is used. Copying the struct copies the
 * pointer. The struct is about 7.5 KB.
 *
 * ── Return values ──────────────────────────────────────────────────────
 * Checks return kad_verdict_t. KAD_FAULT means "this machine could not
 * check" (bad argument, no memory, hash failure): it says nothing about the
 * record or about whoever sent it. Every other function returns 0 / -1.
 *
 * @file kad_record.h
 */

#ifndef KAD_RECORD_H
#define KAD_RECORD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "nodus/nodus_types.h"
#include "protocol/nodus_cbor.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ── Constants (7.1, 7.2, 7.4) ───────────────────────────────────── */

#define KAD_RECORD_VERSION     1

/** Kinds (table K1). Every other value is refused. */
#define KAD_KIND_OWNED         0x01    /* one record per key, its owner's   */
#define KAD_KIND_OPEN          0x02    /* one entry per writer under a key  */

#define KAD_SIGN_CTX           "nodus.dht.record.v1"
#define KAD_SIGN_CTX_LEN       19      /* the literal's NUL is not signed   */

#define KAD_LABEL_BYTES        64
#define KAD_BODY_MAX           4194304u    /* L5: 4 MiB                     */
#define KAD_LIFE_MAX_SEC       2592000u    /* L8: 30 days                   */

/** M without its body. */
#define KAD_SIGNED_FIXED_BYTES 214
/** R without the body. */
#define KAD_RECORD_FIXED_BYTES \
    (KAD_SIGNED_FIXED_BYTES + NODUS_PK_BYTES + NODUS_SIG_BYTES)

/** The CBOR map of a record needs at most this many bytes besides the body. */
#define KAD_RECORD_CBOR_OVERHEAD 7342

/* ── Codes (7.5), one byte each ──────────────────────────────────── */

/** A holder's answer to a store. */
enum {
    KAD_STORE_STORED      = 0x01,
    KAD_STORE_NEWER       = 0x02,
    KAD_STORE_REFUSED     = 0x03
};

/** A client's store result. */
enum {
    KAD_PUT_STORED        = 0x01,
    KAD_PUT_STALE         = 0x02,
    KAD_PUT_NOT_STORED    = 0x03,
    KAD_PUT_REFUSED       = 0x04
};

/** A client's read result. */
enum {
    KAD_GET_FOUND         = 0x01,
    KAD_GET_EMPTY         = 0x02,
    KAD_GET_UNAVAILABLE   = 0x03
};

/** A holder's answer to one offered version. */
enum {
    KAD_OFFER_HAVE        = 0x01,
    KAD_OFFER_WANT        = 0x02,
    KAD_OFFER_UNREADABLE  = 0x03,
    KAD_OFFER_NEWER       = 0x04
};

/** A holder's answer to a get. */
enum {
    KAD_HOLDER_RECORDS    = 0x01,
    KAD_HOLDER_NOTHING    = 0x02,
    KAD_HOLDER_UNREADABLE = 0x03
};

/** Refusal reasons. 0 is not a wire value: "no reason". */
enum {
    KAD_REASON_NONE             = 0x00,
    KAD_REASON_INVALID          = 0x01,
    KAD_REASON_KEY_MISMATCH     = 0x02,
    KAD_REASON_EXPIRED          = 0x03,
    KAD_REASON_LIFE_TOO_LONG    = 0x04,
    KAD_REASON_BODY_TOO_LARGE   = 0x05,
    KAD_REASON_OWNER_FULL       = 0x06,
    KAD_REASON_NODE_FULL        = 0x07,
    KAD_REASON_CHAIN_UNREADABLE = 0x08,
    KAD_REASON_BUSY             = 0x09,
    KAD_REASON_LOOKUP_CUT       = 0x0A
};

/* ── Types ───────────────────────────────────────────────────────── */

typedef struct {
    /* Carried on the wire (7.5). */
    uint8_t        version;
    uint8_t        kind;
    uint8_t        label[KAD_LABEL_BYTES];
    nodus_pubkey_t pk;
    uint64_t       seq;         /* full range, compared as unsigned (L22)  */
    uint64_t       end;         /* full range, 0 = no end                  */
    const uint8_t *body;        /* BORROWED; may be NULL when body_len is 0 */
    size_t         body_len;
    nodus_sig_t    sig;

    /* Never carried: computed by kad_record_decode and kad_record_sign, and
     * computed again and compared by kad_record_authentic. */
    nodus_key_t    key;
    nodus_key_t    writer;
} kad_record_t;

typedef enum {
    KAD_FAULT    = -1,          /* could not be checked here               */
    KAD_OK       = 0,
    KAD_REFUSED  = 1,
    KAD_ASK_NAME = 2            /* admission only: ask for the chain name   */
} kad_verdict_t;

/** What the caller knows about the writer's chain name. The three outcomes of
 *  asking stay apart; NOT_ASKED is never taken for one of them. */
typedef enum {
    KAD_NAME_NOT_ASKED = 0,
    KAD_NAME_HAS,
    KAD_NAME_NONE,
    KAD_NAME_UNREADABLE         /* the chain cannot be read now            */
} kad_name_t;

/** What a reader asked for. */
typedef struct {
    uint8_t            kind;
    nodus_key_t        key;
    const nodus_key_t *writer;  /* only this writer; NULL = any            */
    const nodus_key_t *after;   /* page cursor: writers after this one;
                                 * NULL = from the start                   */
} kad_request_t;

typedef enum {
    KAD_READ_FAULT         = -1,    /* could not be checked here           */
    KAD_READ_OK            = 0,
    KAD_READ_NOT_AUTHENTIC = 1,     /* the whole answer is unusable        */
    KAD_READ_NOT_ASKED_FOR = 2,     /* the whole answer is unusable        */
    KAD_READ_EXPIRED       = 3      /* only this record is left out        */
} kad_read_t;

/* ── Key and bytes ───────────────────────────────────────────────── */

/** Writer fingerprint: SHA3-512 of the public key. */
int kad_writer_fp(const nodus_pubkey_t *pk, nodus_key_t *fp_out);

/** Key of a record (C1). owner is the owner's fingerprint for OWNED; it is
 *  not read for OPEN and may be NULL there. -1 on any other kind. */
int kad_key_derive(uint8_t kind, const nodus_key_t *owner,
                   const uint8_t label[KAD_LABEL_BYTES], nodus_key_t *key_out);

/** Write M (C2) / R (C4) from the record's fields as they stand, key and
 *  writer included; nothing is checked but the body length. -1 (nothing
 *  written) when the body is above KAD_BODY_MAX, is NULL with a length, or
 *  cap is below KAD_SIGNED_FIXED_BYTES / KAD_RECORD_FIXED_BYTES + body_len. */
int kad_record_signed_bytes(const kad_record_t *rec,
                            uint8_t *out, size_t cap, size_t *len_out);
int kad_record_bytes(const kad_record_t *rec,
                     uint8_t *out, size_t cap, size_t *len_out);

/** SHA3-512(R): the digest of an offer. */
int kad_record_digest(const kad_record_t *rec, nodus_key_t *digest_out);

/**
 * Sign a record. The caller has set kind, label, pk, seq, end, body and
 * body_len; this sets version, writer, key and sig.
 * Does not check that sk belongs to pk: a wrong pair yields a record that
 * kad_record_authentic refuses. On -1 sig is all zero.
 */
int kad_record_sign(kad_record_t *rec, const nodus_seckey_t *sk);

/* ── CBOR map (7.5) ──────────────────────────────────────────────── */

/**
 * Append the record's map (8 fields) to enc, as the value of "rec" or an
 * element of "recs". -1 with enc->error set when the record's version, kind
 * or body is outside the table of 7.5, or when the buffer is too small.
 */
int kad_record_encode(cbor_encoder_t *enc, const kad_record_t *rec);

/**
 * Read one record map at the decoder's position and compute key and writer.
 *
 * KAD_REFUSED: it does not decode — not a map of exactly the 8 fields, a
 * field unknown or repeated, a wrong type, a length or number outside the
 * table of 7.5 (that includes another version, another kind and a body above
 * KAD_BODY_MAX), or cut off. The fields may come in any order, and an integer
 * may use a longer CBOR form than it needs: M and R are always rebuilt from
 * the values, so the form changes nothing.
 * On KAD_REFUSED and KAD_FAULT *out is all zero and dec->error is set.
 *
 * KAD_OK says the map is well formed, NOT that the record is valid. Bytes
 * after the map stay unread, at dec->pos.
 */
kad_verdict_t kad_record_decode(cbor_decoder_t *dec, kad_record_t *out);

/* ── Validity (C5, L8) ───────────────────────────────────────────── */

/**
 * Is the record authentic: version, kind, body length, writer = SHA3-512(pk),
 * key = C1, signature. Says nothing about the end time.
 * On KAD_REFUSED *reason (may be NULL) is KAD_REASON_INVALID,
 * _BODY_TOO_LARGE or _KEY_MISMATCH, otherwise KAD_REASON_NONE.
 */
kad_verdict_t kad_record_authentic(const kad_record_t *rec, uint8_t *reason);

/** Is the end time 0 or later than now. */
bool kad_end_is_live(uint64_t end, uint64_t now);

/**
 * The lifetime rule of admission to a store (L8), and only of admission: a
 * reader never applies it.
 *   expired                              KAD_REFUSED, KAD_REASON_EXPIRED
 *   ends within 30 days of now           KAD_OK, name not looked at
 *   longer or no end, OPEN               KAD_REFUSED, KAD_REASON_LIFE_TOO_LONG
 *   longer or no end, OWNED, name is
 *     KAD_NAME_NOT_ASKED                 KAD_ASK_NAME
 *     KAD_NAME_HAS                       KAD_OK
 *     KAD_NAME_NONE                      KAD_REFUSED, KAD_REASON_LIFE_TOO_LONG
 *     KAD_NAME_UNREADABLE                KAD_REFUSED, KAD_REASON_CHAIN_UNREADABLE
 * KAD_FAULT on an unknown kind or name value.
 */
kad_verdict_t kad_life_check(uint8_t kind, uint64_t end, uint64_t now,
                             kad_name_t name, uint8_t *reason);

/**
 * Admission up to the point where the chain may be needed: authentic first,
 * then the lifetime rule with the name not asked.
 * KAD_ASK_NAME is the only result on which the caller may ask the chain; it
 * then calls kad_life_check with the same now and the answer. KAD_OK: admitted
 * by this module, no name needed (the room limits are the store's).
 */
kad_verdict_t kad_record_admit(const kad_record_t *rec, uint64_t now,
                               uint8_t *reason);

/**
 * The reader's check of one returned record (4.7, Reading), in this order:
 * authentic; what was asked for (kind, key, writer, after the cursor); live
 * by the reader's clock. The first that fails is the result. That the answer
 * belongs to an open request, and the order of writers inside a page, are the
 * caller's to check.
 */
kad_read_t kad_record_check_read(const kad_record_t *rec,
                                 const kad_request_t *req, uint64_t now);

/* ── Selection (4.7, "Which version wins") ───────────────────────── */

/** Order of two versions by sequence number, then end time (no end is the
 *  latest). <0, 0, >0; the greater wins. For an offer, which carries only
 *  these two numbers. */
int kad_version_cmp(uint64_t seq_a, uint64_t end_a,
                    uint64_t seq_b, uint64_t end_b);

/**
 * The selection rule: kad_version_cmp, then R compared byte by byte as
 * unsigned (a proper prefix is the smaller). >0: a wins; 0 only when both
 * have the same R. A total order. Both records are authentic versions of one
 * (key, writer); it does not check that.
 */
int kad_record_cmp(const kad_record_t *a, const kad_record_t *b);

/* ── Distance (4.2) ──────────────────────────────────────────────── */

/** <0 when a is closer to target than b by XOR distance, >0 when farther, 0
 *  only when a equals b. */
int kad_distance_cmp(const nodus_key_t *target,
                     const nodus_key_t *a, const nodus_key_t *b);

/** Number of leading bits two ids share, counted from the most significant
 *  bit of byte 0: 0 to 512, 512 only when they are equal. */
int kad_shared_prefix_len(const nodus_key_t *a, const nodus_key_t *b);

#ifdef __cplusplus
}
#endif

#endif /* KAD_RECORD_H */
