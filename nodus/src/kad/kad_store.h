/**
 * Nodus — DHT record store
 *
 * The records one node holds, in one SQLite file (`dht.db`): admission with
 * the limits of L5 to L8, the selection rule against what is stored, reads of
 * one record and of a page of an OPEN key, the two times per record that
 * drive republish and maintenance, offers, hand-off removal, the expiry
 * sweep and the counters. Package P2 of the plan.
 *
 * Governing record: docs/plans/approved/2026-12-22-new-dht-kademlia.md
 * (4.6 step 4; 4.7 Lifetime, Which version wins, Limits, Reading; 4.8 rules
 * 1, 3, 3a and 4; 4.12; 7.4 L5-L8, L14, L14a, L15, L16, L17, L22; 7.5 M2-M4;
 * 7.7 S1) with its Errata. Every check of a record, the lifetime rule and
 * the comparison of versions are those of kad_record.h; none is written a
 * second time here.
 *
 * No socket, no thread, no logging of record contents, no clock read: every
 * function that depends on time takes `now` (seconds since 1970 UTC, at most
 * INT64_MAX). The chain is not read here: the caller passes a function for
 * the one question "has this fingerprint a chain name" (kad_store_name_fn).
 * One kad_store_t belongs to one thread at a time; the file is opened only
 * by the storage program (S1).
 *
 * ── What is stored ─────────────────────────────────────────────────────
 * One row per (kind, key, writer): the fields of the record, its digest
 * (C4), its charge, the republish time, the maintenance time and the
 * node-specific offset of L14. seq and end are kept as 8-byte big-endian
 * values and compared as unsigned (L22); the rule that picks a winner is
 * always kad_version_cmp / kad_record_cmp, never the order of SQL.
 *
 * Charge of a row (L6, L7): body + 2592 + 4627 + 1024 bytes. "Owner" is the
 * writer's fingerprint: the owner of an OWNED record and the writer of an
 * OPEN entry. Counters (records and charged bytes, in total and per owner)
 * are kept by triggers of the file itself, in the same statement as the row
 * they count, so a row and its counters cannot disagree. Rows whose end time
 * has passed stay counted until kad_store_sweep removes them.
 *
 * ── Transactions and what a crash leaves behind ────────────────────────
 * Every function that changes the file does so in one SQLite transaction (a
 * put: BEGIN IMMEDIATE, read of the stored row and the counters, the one
 * INSERT or UPDATE, COMMIT) or in one statement (mark, remove, sweep). A
 * crash or power loss therefore leaves either the state before or the state
 * after a call, never a row without its counters or half a replacement. The
 * file runs in WAL mode with synchronous=NORMAL, as the project's other
 * SQLite files do; the price is that after a power loss (not after a process
 * crash) the last few committed calls can be missing. A record that is lost
 * that way is repaired by the holders' republish (4.8), as any other loss.
 * The file is stamped with PRAGMA user_version 1 and with the node id it was
 * made for; a file of another version or another node id is not opened.
 * No busy time-out is set: a file that is locked by someone else is a fault,
 * reported as such, not waited for.
 *
 * ── Three outcomes, never two ──────────────────────────────────────────
 * Reads answer KAD_HOLDER_RECORDS, KAD_HOLDER_NOTHING or KAD_HOLDER_UNREADABLE
 * (7.5). A database that cannot be read, or an argument that is missing, is
 * never "nothing". A put that hit a database failure is KAD_PUTRES_FAULT,
 * never stored and never refused. Functions that return 0 / 1 / -1 use -1
 * for the same thing.
 *
 * ── Ended records ──────────────────────────────────────────────────────
 * A row whose end time is not 0 and is at or before `now` (kad_end_is_live
 * false) is ended. It is left out of every read, page, cursor, byte count,
 * offer, time read, mark and iteration of that `now`, and is not "the stored
 * version" for the selection rule on a put: a live record replaces it in
 * place (the room it holds is counted once, as before). The sweep only
 * frees the room.
 *
 * ── Memory ─────────────────────────────────────────────────────────────
 * kad_store_rec_t owns its body (rec.body points into buf); free it with
 * kad_store_rec_free. kad_record_t values passed in are only read and
 * stay the caller's.
 *
 * ── Choices of this module where the plan names none (C level) ─────────
 *  - Names: kad_store_* and KAD_STORE_* / KAD_PUTRES_* / KAD_ITER_*, the
 *    style of kad_record.h.
 *  - When both the owner's limit and the node's limit are exceeded the
 *    reason is KAD_REASON_OWNER_FULL (the order of today's code and the
 *    lower code of 4.6 step 6).
 *  - A name function that is NULL, or that answers KAD_NAME_UNREADABLE, gives
 *    KAD_REASON_CHAIN_UNREADABLE; one that answers KAD_NAME_NOT_ASKED gives
 *    KAD_PUTRES_FAULT.
 *  - The version a replacement is "first admitted" with: the maintenance
 *    time is set only when a row comes into being (a new row, or a live
 *    record replacing an ended one). A replacement of a live row, a duplicate
 *    and every offer leave it alone (4.8, 3a: "after that only by the node's
 *    own finished runs"). The republish time is set by every admission, by a
 *    duplicate and by kad_store_mark_published.
 *  - A page's byte size is the length of R (KAD_RECORD_FIXED_BYTES + body),
 *    the figure L16 and L25 count with.
 *  - Iteration order is (kind, key, writer) as unsigned bytes; the due lists
 *    put the time a row fell due before it, so that on a node that does not
 *    keep up the longest waiting record comes first and none is left behind.
 *  - A stored row is not signature-checked again when it is read: it was
 *    checked when it was admitted, and every reader checks what it receives
 *    (4.7, Reading).
 *
 * @file kad_store.h
 */

#ifndef KAD_STORE_H
#define KAD_STORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kad/kad_record.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ── Constants (7.4) ─────────────────────────────────────────────── */

/** L6: fixed part of the charge of one row. */
#define KAD_STORE_ROW_FIXED_BYTES   1024u

/** L6, L7: what one row costs its owner and the node. */
#define KAD_STORE_CHARGE(body_len) \
    ((uint64_t)(body_len) + (uint64_t)NODUS_PK_BYTES + \
     (uint64_t)NODUS_SIG_BYTES + (uint64_t)KAD_STORE_ROW_FIXED_BYTES)

/** The plan's limits, the defaults of kad_store_limits_default. */
#define KAD_STORE_DEFAULT_OWNER_RECORDS  1000u                      /* L6 */
#define KAD_STORE_DEFAULT_OWNER_BYTES    (16ull * 1024 * 1024)      /* L6 */
#define KAD_STORE_DEFAULT_NODE_RECORDS   100000u                    /* L7 */
#define KAD_STORE_DEFAULT_NODE_BYTES     (500ull * 1024 * 1024)     /* L7 */

#define KAD_STORE_REPUBLISH_SEC     3600u     /* L14: 1 hour               */
#define KAD_STORE_MAINTAIN_SEC      86400u    /* L14a: 24 hours            */
#define KAD_STORE_OFFSET_MOD        600u      /* L14: offset 0 to 599 s    */
#define KAD_STORE_PAGE_BYTES        2097152u  /* L16: page of a get        */
#define KAD_STORE_OFFER_MAX         64u       /* L17: digests per offer    */

/* ── Types ───────────────────────────────────────────────────────── */

typedef struct kad_store kad_store_t;

/** The room rules. The plan's values are the defaults; a test may make them
 *  small. Zero means "nothing fits". */
typedef struct {
    uint64_t owner_records;
    uint64_t owner_bytes;
    uint64_t node_records;
    uint64_t node_bytes;
} kad_store_limits_t;

/** A record read from the store; owns its body. */
typedef struct {
    kad_record_t rec;           /* rec.body points into buf                */
    uint8_t     *buf;           /* NULL when the body is empty             */
} kad_store_rec_t;

/** The chain-name question, asked only when kad_record_admit says so. The
 *  three outcomes of 4.7 Lifetime: KAD_NAME_HAS, KAD_NAME_NONE,
 *  KAD_NAME_UNREADABLE. */
typedef kad_name_t (*kad_store_name_fn)(void *ctx, const nodus_key_t *writer);

typedef enum {
    KAD_PUTRES_FAULT   = -1,    /* database failure or bad argument        */
    KAD_PUTRES_STORED  = 1,     /* now holds this version                  */
    KAD_PUTRES_HELD    = 2,     /* held exactly this version already       */
    KAD_PUTRES_NEWER   = 3,     /* holds a version the rule prefers        */
    KAD_PUTRES_REFUSED = 4      /* reason in kad_put_out_t                 */
} kad_putres_t;

typedef struct {
    kad_putres_t    result;
    uint8_t         reason;     /* KAD_REASON_*; only with REFUSED         */
    kad_store_rec_t newer;      /* the held version; only with NEWER       */
} kad_put_out_t;

/** One row without its body: what an offer carries (key, writer, seq, end,
 *  digest C4) and the size of R. */
typedef struct {
    uint8_t     kind;
    nodus_key_t key;
    nodus_key_t writer;
    uint64_t    seq;
    uint64_t    end;
    nodus_key_t digest;
    uint64_t    size;           /* length of R                             */
    uint64_t    due;            /* when it fell due; only in the due lists
                                 * of kad_store_iter, otherwise 0          */
} kad_store_entry_t;

/** A place in the iteration order: the last entry a step returned. */
typedef struct {
    uint64_t    due;            /* looked at in the due lists only         */
    uint8_t     kind;
    nodus_key_t key;
    nodus_key_t writer;
} kad_store_pos_t;

typedef enum {
    KAD_ITER_ALL = 0,           /* every live row (transfer to a contact)  */
    KAD_ITER_REPUBLISH,         /* republish time reached (L14)            */
    KAD_ITER_MAINTAIN           /* maintenance time reached (L14a)         */
} kad_iter_t;

/** A page of an OPEN key. */
typedef struct {
    kad_store_rec_t *recs;      /* n records in writer order               */
    size_t           n;
    bool             more;      /* only with n > 0                         */
    uint64_t         next_size; /* length of R of the next entry; only with
                                 * more                                    */
} kad_store_page_t;

/** The two times of a record and when each falls due (offset included). */
typedef struct {
    uint64_t published;         /* last stored, received, offered or
                                 * offered by this node                    */
    uint64_t maintained;        /* first admitted, then own finished runs  */
    uint64_t republish_at;      /* published + 3600 + offset               */
    uint64_t maintain_at;       /* maintained + 86400 + offset             */
    uint32_t offset;            /* 0 to 599                                */
} kad_store_times_t;

typedef struct {
    uint64_t records;
    uint64_t bytes;             /* charged bytes (L6)                      */
} kad_store_stats_t;

/* ── Open and close ──────────────────────────────────────────────── */

/** The plan's limits. */
void kad_store_limits_default(kad_store_limits_t *out);

/**
 * Open (and on a new file create) `path`. node_id is this node's id; it
 * enters the offsets of L14 and is kept in the file: a file made for another
 * node id is refused. limits NULL = the plan's values.
 * NULL on any failure (not a database, other version, other node id, no
 * memory, file not writable); nothing is left open.
 */
kad_store_t *kad_store_open(const char *path, const nodus_key_t *node_id,
                            const kad_store_limits_t *limits);

/** Close; NULL is fine. */
void kad_store_close(kad_store_t *st);

/* ── Put (4.6 step 4, 4.7) ───────────────────────────────────────── */

/**
 * The one admission path, for a record from a client and from another node.
 * Order: authentic, lifetime (kad_record_admit), the name question when
 * kad_record_admit asks for it (name_fn called once, with the writer's
 * fingerprint), the selection rule against the stored version, then the room
 * rules L6 and L7, growth only: a new row is checked for its count and its
 * bytes; a replacement only when its charge is larger than the stored row's,
 * and then only for the growth; a replacement that does not grow is always
 * admitted.
 *
 * Results (out->result):
 *   STORED   the row now holds this version (new row or replacement);
 *            republish time = now; maintenance time = now for a new row.
 *   HELD     the very same version was held; republish time = now.
 *   NEWER    a version the rule prefers is held; out->newer carries it
 *            (free with kad_put_out_free); nothing changed.
 *   REFUSED  out->reason: INVALID, KEY_MISMATCH, BODY_TOO_LARGE, EXPIRED,
 *            LIFE_TOO_LONG, CHAIN_UNREADABLE, OWNER_FULL or NODE_FULL.
 *   FAULT    the database failed or an argument is missing; nothing changed.
 * out is zeroed first and must not be NULL.
 */
kad_putres_t kad_store_put(kad_store_t *st, const kad_record_t *rec,
                           uint64_t now, kad_store_name_fn name_fn,
                           void *name_ctx, kad_put_out_t *out);

void kad_store_rec_free(kad_store_rec_t *r);
void kad_put_out_free(kad_put_out_t *out);

/* ── Get (4.7 Reading, L16) ──────────────────────────────────────── */

/**
 * The one record of an OWNED key. Returns KAD_HOLDER_RECORDS (*out filled,
 * free it), KAD_HOLDER_NOTHING (none held, or it has ended) or
 * KAD_HOLDER_UNREADABLE (*out zero).
 */
int kad_store_get_owned(kad_store_t *st, const nodus_key_t *key, uint64_t now,
                        kad_store_rec_t *out);

/**
 * A page of an OPEN key in writer order (unsigned bytes): the entries whose
 * writer is after `after` (NULL = from the start), only `only_writer` when
 * given, as many as fit `budget` bytes of R (the first entry is returned
 * alone when it is larger than the budget). page->more is true when a live
 * entry follows the last returned one, and page->next_size is its size; the
 * page is full then: bytes + next_size > budget. Same three outcomes; on
 * anything but RECORDS *page is empty. Free with kad_store_page_free.
 */
int kad_store_get_page(kad_store_t *st, const nodus_key_t *key,
                       const nodus_key_t *only_writer,
                       const nodus_key_t *after, uint64_t budget,
                       uint64_t now, kad_store_page_t *page);

void kad_store_page_free(kad_store_page_t *page);

/* ── The two times (4.8 rules 1, 3a; L14, L14a) ──────────────────── */

/** The offset of L14: first 8 bytes of SHA3-512(node id || key), big-endian,
 *  mod 600. 0 / -1 (hash failure). */
int kad_store_offset(const nodus_key_t *node_id, const nodus_key_t *key,
                     uint32_t *out);

/** 1 = *out filled, 0 = no live row, -1 = fault. */
int kad_store_times(kad_store_t *st, uint8_t kind, const nodus_key_t *key,
                    const nodus_key_t *writer, uint64_t now,
                    kad_store_times_t *out);

/**
 * Move the REPUBLISH time of the row to `now`, when the live row's digest is
 * `digest`: for a duplicate received, an offer received for a held version,
 * and an offer this node sent. It cannot touch the maintenance time.
 * 1 = moved, 0 = no live row or another version, -1 = fault.
 */
int kad_store_mark_published(kad_store_t *st, uint8_t kind,
                             const nodus_key_t *key, const nodus_key_t *writer,
                             const nodus_key_t *digest, uint64_t now);

/**
 * Set the MAINTENANCE time to `now`: only for this node's own maintenance
 * run of this version that has finished (4.8, 3a). Never to be called for
 * anything that arrived from another node. Results as above.
 */
int kad_store_own_maintenance_finished(kad_store_t *st, uint8_t kind,
                                       const nodus_key_t *key,
                                       const nodus_key_t *writer,
                                       const nodus_key_t *digest,
                                       uint64_t now);

/* ── Iteration, offers ───────────────────────────────────────────── */

/**
 * One bounded step over live rows in the order of (kind, key, writer), in the
 * due lists of (due, kind, key, writer): up to `max` (at least 1) entries
 * after `after` (NULL = from the start) that match `which`. *more is true
 * when another matching row follows the last returned one. The next step
 * passes the last entry's place; nothing is held open between steps, so rows
 * added, replaced or removed meanwhile cannot break a step: a row that stays and matches throughout is
 * returned once, a row added behind the cursor is not returned, one added
 * ahead of it is. 0 / -1.
 */
int kad_store_iter(kad_store_t *st, kad_iter_t which, uint64_t now,
                   const kad_store_pos_t *after, kad_store_entry_t *out,
                   size_t max, size_t *n_out, bool *more_out);

/**
 * The entries of one key for an offer (key, writer, seq, end, digest; the
 * body is not read), live, in writer order after `after_writer` (NULL =
 * from the start), up to `max` (at least 1; an offer carries at most
 * KAD_STORE_OFFER_MAX). 0 / -1.
 */
int kad_store_key_entries(kad_store_t *st, uint8_t kind,
                          const nodus_key_t *key,
                          const nodus_key_t *after_writer, uint64_t now,
                          kad_store_entry_t *out, size_t max,
                          size_t *n_out, bool *more_out);

/**
 * A received offer against what is held (7.5 M4): KAD_OFFER_HAVE when the
 * live held version has exactly this digest; KAD_OFFER_NEWER when it is
 * preferred by sequence number and end time (kad_version_cmp); otherwise
 * KAD_OFFER_WANT (also nothing held, an ended row, and the same number and
 * end with another digest). KAD_OFFER_UNREADABLE on a fault. Read only: the
 * caller marks a HAVE with kad_store_mark_published.
 */
int kad_store_offer_answer(kad_store_t *st, uint8_t kind,
                           const nodus_key_t *key, const nodus_key_t *writer,
                           uint64_t seq, uint64_t end,
                           const nodus_key_t *digest, uint64_t now);

/* ── Removal ─────────────────────────────────────────────────────── */

/**
 * Hand-off removal (4.8 rule 3): delete the row only when the stored version
 * is still exactly the one with this digest; check and deletion are one
 * statement. 1 = deleted, 0 = absent or another version (nothing deleted),
 * -1 = fault. Ended or not.
 */
int kad_store_remove_if(kad_store_t *st, uint8_t kind, const nodus_key_t *key,
                        const nodus_key_t *writer, const nodus_key_t *digest);

/**
 * Expiry sweep (L15; the caller decides when): delete up to `max` (at least
 * 1) rows whose end time has passed at `now`, earliest first. *removed is the
 * number deleted; *more is true when ended rows remain. 0 / -1.
 */
int kad_store_sweep(kad_store_t *st, uint64_t now, size_t max,
                    size_t *removed, bool *more);

/* ── Counters ────────────────────────────────────────────────────── */

/** Records and charged bytes of the whole store (ended rows included until
 *  swept). 0 / -1. */
int kad_store_stats(kad_store_t *st, kad_store_stats_t *out);

/** The same for one owner (writer fingerprint); 0 and 0 for an owner with no
 *  row. 0 / -1. */
int kad_store_owner_stats(kad_store_t *st, const nodus_key_t *owner,
                          kad_store_stats_t *out);

#ifdef __cplusplus
}
#endif

#endif /* KAD_STORE_H */
