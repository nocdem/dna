/**
 * @file nodus_witness_ss_stream.h
 * @brief State sync SS-1 / SS-4: the canonical snapshot stream (AD-1 .. AD-3,
 *        AD-7, AD-9 framing) — encoder, chunker and streaming decoder.
 *
 * Governing plan: docs/plans/approved/2026-12-10-statesync.md §2.4 (AD-1 ..
 * AD-3, AD-7, AD-9), §5.1.1 (per-column rules), §5.1.2 (grammar, canonical
 * projection, framing), §5.1.6 (evidence bodies), §5.4.2 (decoder caps),
 * §6 (T-Z1, T-NEG).
 *
 * ── THE GRAMMAR (AD-1, AD-2; framing as plan §5.1.2) ─────────────────────
 *   stream  := table* [ad7] [ad9]
 *   table   := header row*          one per streamed catalog table, in
 *                                   catalog order (class A and A*)
 *   header  := TAG(16) ‖ u32 table_index ‖ u32 column_count
 *   TAG     := "NODUS.SNAP.v1" padded with zero bytes to 16 (first byte 'N')
 *   row     := column{column_count}
 *   column  := u8 type ‖ u32 len ‖ bytes
 *              type 0 NULL (len 0), 1 INTEGER (len 8, big-endian two's
 *              complement), 2 BLOB, 3 TEXT; no REAL.
 *   ad7     := header(table_index = NSS_SS_INDEX_AD7, column_count 2) row*
 *              rows of two BLOBs: evidence hash (64) ‖ evidence bytes,
 *              duplicate-vote items only (operator 2026-12-10, plan header),
 *              strictly ascending by hash.
 *   ad9     := header(table_index = NSS_SS_INDEX_AD9, column_count 0)
 *              record*   record := u64 k BE ‖ P × 64-byte block ids,
 *              P = DNA_V2_SEGMENT_BLOCKS, k strictly ascending.
 * The grammar is self-delimiting: at a row boundary the next byte is a type
 * byte (0..3), 'N' (the next header) or the end of the stream, so no row
 * count exists. Only the streamed columns of the catalog (roles LEAF and
 * BOUND) are written — never a D-column, a constant or a derived column
 * (the canonical export projection, plan §5.1.2). Rows are in PRIMARY KEY
 * order (the table's own pk columns; a table without one: all streamed
 * columns), compared as SQLite does: INTEGER numerically, BLOB / TEXT
 * byte-wise, a shorter prefix first.
 *
 * ── CHUNKS (AD-3) ────────────────────────────────────────────────────────
 *   chunk_hash[i] = SHA3-512(chunk_i);  metadata = u32 chunk_count BE ‖
 *   chunk_hash[0..n);  hash = SHA3-512(metadata);  format = 1.
 *
 * ── DETERMINISM ──────────────────────────────────────────────────────────
 * The stream is a pure function of the committed rows read inside ONE read
 * transaction; no clock, no randomness, no rowid order.
 *
 * Copyright (c) 2026 nocdem — SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_WITNESS_SS_STREAM_H
#define NODUS_WITNESS_SS_STREAM_H

#include <sqlite3.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NSS_TAG_LEN          16
#define NSS_HASH_LEN         64
#define NSS_SNAPSHOT_FORMAT  1u
/** The AD-3 chunk size (node constant, plan §2.4 AD-3: 8 MiB). */
#define NSS_CHUNK_SIZE_DEFAULT  (8u * 1024u * 1024u)

/** Reserved table indexes of the two side sections. Catalog tables use
 *  their ordinal among the streamed tables (0, 1, 2 ...). */
#define NSS_SS_INDEX_AD7     0xFFFF0007u
#define NSS_SS_INDEX_AD9     0xFFFF0009u

#define NSS_TYPE_NULL        0
#define NSS_TYPE_INTEGER     1
#define NSS_TYPE_BLOB        2
#define NSS_TYPE_TEXT        3

extern const uint8_t NSS_STREAM_TAG[NSS_TAG_LEN];

/* ══ encoder ═══════════════════════════════════════════════════════════ */

typedef int (*nss_sink_fn)(void *ud, const uint8_t *p, size_t n);

/** Host callbacks of the encoder for what is not in SQL. */
typedef struct {
    void *ud;
    /** AD-7: the evidence body of one committed evidence item.
     *  @return 1 = *body (malloc'd, caller frees) / *len set, a duplicate-
     *  vote item; 0 = not a duplicate-vote item (skipped, plan header
     *  clarification); -1 = unavailable (the encode fails). */
    int (*evidence_body)(void *ud, const uint8_t hash[NSS_HASH_LEN],
                         int64_t height, uint8_t **body, size_t *len);
} nss_enc_host_t;

typedef struct {
    int64_t min_evidence_height;   /* S - N, clamped at 0 by the caller     */
} nss_enc_params_t;

/** Stream the whole snapshot of the database `db` (ONE open read
 *  transaction is the caller's) into `sink`. `host` may be NULL only when no
 *  evidence row is committed at or above the minimum height.
 *  @return 0, -1 (the reason is logged: a catalog table is absent, a
 *  streamed value breaks its catalog class / bound, the sink failed). */
int nodus_ss_encode(sqlite3 *db, const nss_enc_params_t *p,
                    const nss_enc_host_t *host, nss_sink_fn sink, void *ud);

/** The AD-7 section alone (header + rows), for a producer and for tests. */
int nodus_ss_encode_ad7(sqlite3 *db, const nss_enc_params_t *p,
                        const nss_enc_host_t *host, nss_sink_fn sink,
                        void *ud);
/** The AD-9 section alone: one record per row of v2_storage_segments,
 *  its ids read from v2_blocks (every id of the segment must be present). */
int nodus_ss_encode_ad9(sqlite3 *db, nss_sink_fn sink, void *ud);

/* ══ chunker ═══════════════════════════════════════════════════════════ */

typedef struct nss_chunker nss_chunker_t;

/** Called for every finished chunk (index from 0). */
typedef int (*nss_chunk_fn)(void *ud, uint32_t index, const uint8_t *data,
                            size_t len, const uint8_t hash[NSS_HASH_LEN]);

/** @return a chunker or NULL (chunk_size 0, allocation). */
nss_chunker_t *nss_chunker_new(size_t chunk_size, nss_chunk_fn fn, void *ud);
/** A nss_sink_fn: pass the chunker as `ud`. */
int nss_chunker_write(void *chunker, const uint8_t *p, size_t n);
/** Flush the last partial chunk (an empty stream is one empty chunk? no:
 *  zero chunks). @return 0 / -1. */
int nss_chunker_finish(nss_chunker_t *c);
uint32_t nss_chunker_count(const nss_chunker_t *c);
/** AD-3 metadata of the chunks emitted so far: malloc'd `4 + 64n` bytes. */
int nss_chunker_metadata(const nss_chunker_t *c, uint8_t **meta, size_t *len);
/** snapshot hash = SHA3-512(metadata). */
int nss_chunker_snapshot_hash(const nss_chunker_t *c,
                              uint8_t hash[NSS_HASH_LEN]);
void nss_chunker_free(nss_chunker_t *c);

/* ══ decoder ═══════════════════════════════════════════════════════════ */

/** Why a stream was refused (T-NEG asserts these, not just "refused"). */
typedef enum {
    NSS_DEC_OK = 0,
    NSS_DEC_LOCAL = -1,                 /* I/O or allocation: nobody blamed  */
    NSS_DEC_BAD_TAG = 1,                /* header tag / unexpected byte      */
    NSS_DEC_BAD_ORDER,                  /* table order, index or repeat      */
    NSS_DEC_UNKNOWN_TABLE,              /* index names no streamed table     */
    NSS_DEC_BAD_COLUMN_COUNT,
    NSS_DEC_BAD_TYPE,                   /* type byte differs from the catalog */
    NSS_DEC_BAD_NULL,                   /* NULL where the catalog forbids it */
    NSS_DEC_BAD_LENGTH,                 /* over the catalog bound / not exact */
    NSS_DEC_LENGTH_PENDING,             /* the column's bound is still PENDING
                                         * and the host set no cap           */
    NSS_DEC_BAD_ORDER_PK,               /* PK not strictly ascending         */
    NSS_DEC_ROW_BOUND,                  /* per-table row bound               */
    NSS_DEC_STREAM_BOUND,               /* whole-stream byte bound           */
    NSS_DEC_CONSTRAINT,                 /* the row breaks a table constraint */
    NSS_DEC_MISSING_TABLE,              /* finish(): a catalog table absent  */
    NSS_DEC_TRAILING,                   /* finish(): a half item at the end  */
    NSS_DEC_BAD_SECTION,                /* AD-7 / AD-9 record shape          */
    NSS_DEC_NO_FILLER                   /* a non-streamed NOT NULL column has
                                         * no canonical value (init)         */
} nss_dec_err_t;

const char *nss_dec_err_name(int err);

typedef struct {
    uint64_t max_stream_bytes;      /* whole-stream bound, must be > 0       */
    uint64_t max_rows_per_table;    /* per-table row bound, must be > 0      */
    uint32_t pending_len_cap;       /* applied to every NSS_LEN_PENDING
                                     * column; 0 = such a column is REFUSED.
                                     * No catalog column is PENDING now, so
                                     * production keeps 0 (the field stays
                                     * for nodus/tools/ss0_measure.c, which
                                     * sets it).                             */
    uint32_t max_evidence_len;      /* AD-7 body bound, must be > 0          */
} nss_dec_limits_t;

typedef struct {
    void *ud;
    /** An AD-7 record that passed the shape checks (hash 64, body bound).
     *  The host verifies it against its rooted evidence rows. Non-zero =
     *  the stream is refused (NSS_DEC_BAD_SECTION). */
    int (*on_evidence)(void *ud, const uint8_t hash[NSS_HASH_LEN],
                       const uint8_t *body, size_t len);
    /** An AD-9 record whose ids the decoder already verified: the
     *  dna_v2_segment_root of the P ids equals the rooted v2_storage_segments
     *  row k of the restore database. `ids` = P*64 bytes. Non-zero =
     *  refused (NSS_DEC_BAD_SECTION). */
    int (*on_segment)(void *ud, uint64_t k, const uint8_t *ids, size_t n_ids);
} nss_dec_host_t;

typedef struct nss_dec nss_dec_t;

/** `db` is the (temporary) restore database: schema derived. The decoder
 *  EMPTIES every streamed catalog table first (the migration seeds a few
 *  rows of its own; the stream is the whole content of each table) and then
 *  inserts rows into it, in one SAVEPOINT per feed() call. Allocates its
 *  fixed working memory here, before any wire byte.
 *  @return a decoder, or NULL with *err set (NSS_DEC_NO_FILLER, LOCAL,
 *  NSS_DEC_BAD_ORDER for limits). */
nss_dec_t *nss_dec_new(sqlite3 *db, const nss_dec_limits_t *lim,
                       const nss_dec_host_t *host, int *err);

/** Feed the next bytes (one chunk, or any slice). @return 0, or the
 *  nss_dec_err_t (positive: invalid content; -1: local failure). After a
 *  non-zero return the decoder is dead. */
int nss_dec_feed(nss_dec_t *d, const uint8_t *p, size_t n);

/** End of stream: every catalog table seen in order, no half item.
 *  @return 0 / nss_dec_err_t. */
int nss_dec_finish(nss_dec_t *d);

/** Rows inserted into the table (the catalog name), 0 when unknown. */
uint64_t nss_dec_rows(const nss_dec_t *d, const char *table);
void nss_dec_free(nss_dec_t *d);

/** The number of streamed (class A / A*) catalog tables. */
size_t nss_stream_table_count(void);
/** The i-th streamed table's catalog name (catalog order). */
const char *nss_stream_table_name(size_t i);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_SS_STREAM_H */
