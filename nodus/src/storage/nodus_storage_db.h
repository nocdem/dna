/**
 * @file nodus_storage_db.h
 * @brief Light storage node, package 6 — `<data>/storage.db`: what the light
 *        node keeps between runs (plan docs/plans/approved/2026-12-23-light-
 *        storage-node.md §6.4, §5.10 rows "storage.db lost or damaged" and
 *        "Directory belongs to another chain", §5.4 last paragraph).
 *
 * One SQLite file beside light.db. It holds only things this program
 * verified itself (a header-bound root, a hash chained to a light-verified
 * header, a file it completed); the plan gives it the trust the light
 * client gives its own store (§5.1: "every root is recomputed against a new
 * proof after a restart"). NODE-LOCAL: nothing here is read by a root, a
 * vote or a block; no consensus input.
 *
 * ── TABLES (schema 1) ────────────────────────────────────────────────────
 *   meta         'schema' = 1 (u32 BE), 'chain' = the 32-byte chain id
 *   block_hash   height → the 64-byte block hash (header hash). Written when
 *                a span is complete (nodus_span_fill.h); the segment build's
 *                hash source (nodus_sdb_hash_src). Pruned from below.
 *   segments     the published segments, k ascending (nodus_sa_segment_t)
 *   chain_config the whole chain-config list in the chain's order
 *                (nodus_sa_cc_t, `pos` keeps the order)
 *   set_headers  one row per frozen set (epoch_start, S(H))
 *   set_members  the members of every stored set, ascending (nodus_sa_set_t)
 *   registry     one row per asked fingerprint: proven absent, proven row,
 *                or unknown (nodus_sa_reg_t)
 *   member_keys  fingerprint → the verified public key (nodus_sa_key_t)
 *   files        k → Root(k): the segment files THIS PROGRAM completed
 *                (plan 5.4: a file is used without a new check only when
 *                this row says so, with this root)
 *   proven       the last verified context's height, header height,
 *                app_hash, epoch length and the five proven roots
 * Integers that the chain defines as u64 are stored as the SQLite INTEGER
 * with the same 64 bits (cast both ways).
 *
 * ── THE FOUR WAYS OPENING CAN FAIL, KEPT APART ───────────────────────────
 *   NODUS_SDB_ERR_DAMAGED      the file is there and is not a storage.db
 *                              (not a SQLite file, corrupt, tables missing
 *                              or of another shape): the caller deletes it
 *                              (nodus_sdb_delete) and opens again, which
 *                              creates a new one; every file on disk is
 *                              then checked again before use (plan 5.10).
 *   NODUS_SDB_ERR_OTHER_CHAIN  the file names another chain: refuse the
 *                              role, touch nothing.
 *   NODUS_SDB_ERR_SCHEMA       a schema number other than 1: refuse,
 *                              touch nothing (a newer program wrote it).
 *   NODUS_SDB_ERR_IO           the disk or the OS said no (disk full, file
 *                              locked, no permission, path unreachable):
 *                              the file may be perfectly good. NEVER read
 *                              this as "damaged" — deleting on it would
 *                              throw away a good database for a full disk.
 *   NODUS_SDB_CREATED          there was no file (or an empty one): a new
 *                              storage.db with this chain id was made.
 *   Every later call that finds a table of the wrong shape answers
 *   NODUS_SDB_ERR_DAMAGED too.
 *
 * ── TRANSACTIONS ─────────────────────────────────────────────────────────
 *   One transaction per refresh: nodus_sdb_begin, the put calls,
 *   nodus_sdb_commit. A put call outside a transaction opens and commits
 *   its own. A process that dies inside one leaves the file as it was
 *   before nodus_sdb_begin (SQLite's rollback journal, synchronous=FULL);
 *   nothing of a half-written refresh is ever read.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_STORAGE_DB_H
#define NODUS_STORAGE_DB_H

#include "storage/nodus_storage_assign.h"          /* the row types        */
#include "witness/nodus_witness_storage_segment.h" /* nodus_seg_hash_src_t */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NODUS_SDB_SCHEMA        1u
#define NODUS_SDB_CHAIN_ID_LEN  32u

typedef enum {
    NODUS_SDB_OK = 0,
    NODUS_SDB_CREATED,
    NODUS_SDB_NONE,            /* a lookup that found nothing              */
    NODUS_SDB_ERR_ARG,
    NODUS_SDB_ERR_NOMEM,
    NODUS_SDB_ERR_DAMAGED,
    NODUS_SDB_ERR_OTHER_CHAIN,
    NODUS_SDB_ERR_SCHEMA,
    NODUS_SDB_ERR_IO,
    NODUS_SDB_ERR_CONFLICT     /* a block hash that differs from the one
                                * already stored for that height           */
} nodus_sdb_rc_t;

const char *nodus_sdb_rc_name(nodus_sdb_rc_t rc);

typedef struct nodus_sdb nodus_sdb_t;

/** Open `path`; see "THE FOUR WAYS OPENING CAN FAIL". *out is set for OK and
 *  CREATED only. */
nodus_sdb_rc_t nodus_sdb_open(const char *path,
                              const uint8_t chain_id[NODUS_SDB_CHAIN_ID_LEN],
                              nodus_sdb_t **out);
void nodus_sdb_close(nodus_sdb_t *db);

/** Delete a storage.db (and its rollback journal) — the caller's step after
 *  NODUS_SDB_ERR_DAMAGED. An absent file is not an error. @return 0 / -1. */
int nodus_sdb_delete(const char *path);

nodus_sdb_rc_t nodus_sdb_begin(nodus_sdb_t *db);
nodus_sdb_rc_t nodus_sdb_commit(nodus_sdb_t *db);
void           nodus_sdb_rollback(nodus_sdb_t *db);

/* ── the last verified context ─────────────────────────────────────────── */

typedef struct {
    uint64_t         h;             /* proof height                        */
    uint64_t         header_height; /* h + 1                               */
    uint8_t          app_hash[64];  /* of the header h + 1                 */
    uint64_t         epoch_length;
    nodus_sa_roots_t roots;
} nodus_sdb_proven_t;

nodus_sdb_rc_t nodus_sdb_put_proven(nodus_sdb_t *db,
                                    const nodus_sdb_proven_t *p);
/** NODUS_SDB_OK or NODUS_SDB_NONE (nothing stored yet). */
nodus_sdb_rc_t nodus_sdb_get_proven(nodus_sdb_t *db, nodus_sdb_proven_t *p);

/* ── the lists (each put REPLACES the whole table; each get is malloc'd) ── */

nodus_sdb_rc_t nodus_sdb_put_segments(nodus_sdb_t *db,
                                      const nodus_sa_segment_t *seg, size_t n);
nodus_sdb_rc_t nodus_sdb_get_segments(nodus_sdb_t *db, nodus_sa_segment_t **seg,
                                      size_t *n);

nodus_sdb_rc_t nodus_sdb_put_chain_config(nodus_sdb_t *db,
                                          const nodus_sa_cc_t *cc, size_t n);
nodus_sdb_rc_t nodus_sdb_get_chain_config(nodus_sdb_t *db, nodus_sa_cc_t **cc,
                                          size_t *n);

/** `sets` ascending by epoch_start, each with its members ascending. */
nodus_sdb_rc_t nodus_sdb_put_sets(nodus_sdb_t *db, const nodus_sa_set_t *sets,
                                  size_t n);
nodus_sdb_rc_t nodus_sdb_get_sets(nodus_sdb_t *db, nodus_sa_set_t **sets,
                                  size_t *n);
void nodus_sdb_sets_free(nodus_sa_set_t *sets, size_t n);

nodus_sdb_rc_t nodus_sdb_put_registry(nodus_sdb_t *db,
                                      const nodus_sa_reg_t *reg, size_t n);
nodus_sdb_rc_t nodus_sdb_get_registry(nodus_sdb_t *db, nodus_sa_reg_t **reg,
                                      size_t *n);

/** Keys are MERGED (insert or replace by fingerprint), never dropped. */
nodus_sdb_rc_t nodus_sdb_put_keys(nodus_sdb_t *db, const nodus_sa_key_t *keys,
                                  size_t n);
nodus_sdb_rc_t nodus_sdb_get_keys(nodus_sdb_t *db, nodus_sa_key_t **keys,
                                  size_t *n);

/** Everything a verified context carries, in the caller's transaction:
 *  proven, segments, chain config, the sets the context holds (set(H) and
 *  set(H - E); the oldest frozen set of the three is not in a context),
 *  keys and registry rows. */
nodus_sdb_rc_t nodus_sdb_store_context(nodus_sdb_t *db,
                                       const nodus_sa_ctx_t *ctx);

/* ── files this program completed ──────────────────────────────────────── */

nodus_sdb_rc_t nodus_sdb_put_file(nodus_sdb_t *db, uint64_t k,
                                  const uint8_t root[64]);
/** NODUS_SDB_OK (root filled) or NODUS_SDB_NONE. */
nodus_sdb_rc_t nodus_sdb_get_file(nodus_sdb_t *db, uint64_t k, uint8_t root[64]);
nodus_sdb_rc_t nodus_sdb_del_file(nodus_sdb_t *db, uint64_t k);
/** Every k ascending with its root; *ks / *roots malloc'd (NULL when 0). */
nodus_sdb_rc_t nodus_sdb_list_files(nodus_sdb_t *db, uint64_t **ks,
                                    uint8_t (**roots)[64], size_t *n);

/* ── block hashes ──────────────────────────────────────────────────────── */

/** Store hashes[i] for height first + i. A height already stored with the
 *  SAME hash is fine; with ANOTHER hash the call stores nothing and answers
 *  NODUS_SDB_ERR_CONFLICT (two spans that disagree cannot both be right). */
nodus_sdb_rc_t nodus_sdb_put_hashes(nodus_sdb_t *db, uint64_t first,
                                    const uint8_t (*hashes)[64], size_t n);
/** NODUS_SDB_OK (out filled) or NODUS_SDB_NONE. */
nodus_sdb_rc_t nodus_sdb_hash_at(nodus_sdb_t *db, uint64_t h, uint8_t out[64]);
/** Delete every hash below `h`. The caller passes the first height of the
 *  oldest period whose file is not yet complete, never more: the segment
 *  build answers "fault" when a hash it needs is gone. */
nodus_sdb_rc_t nodus_sdb_prune_hashes_below(nodus_sdb_t *db, uint64_t h);
/** The segment build's hash source over the table: 0 found, 1 absent, -1
 *  fault (nodus_seg_hash_src_t). `db` must outlive the build. */
nodus_seg_hash_src_t nodus_sdb_hash_src(nodus_sdb_t *db);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_STORAGE_DB_H */
