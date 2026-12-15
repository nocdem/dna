/**
 * @file nodus_witness_ss_tables.h
 * @brief State sync: the two node-local tables the producer / restorer add
 *        beside the ledger (plan docs/plans/approved/2026-12-10-statesync.md
 *        §3.2 rows `v2_attendance_prereset` and `v2_evidence_body_cache`).
 *
 * Both are class D: in no root, read by no block execution. They are NOT a
 * schema rung (a version bump would have to be accepted by every `ver !=
 * S22` comparer of the apply path); they are created idempotently at
 * database open (witness_post_open_gate, nodus_witness.c), so no boundary or
 * restore transaction runs DDL. The DDL lives in nodus_witness_v2_schema.c
 * next to the other rungs' DDL; this header only declares the entry point.
 *
 * v2_attendance_prereset (voter_id PK BLOB(32), signed_count, last_signed_
 *   height, boundary_height): the `v2_attendance` rows exactly as the
 *   attendance digest read them at the LATEST epoch boundary, written in the
 *   boundary transaction between the digest and the reset (K24 item 3,
 *   plan §5.1.5). Overwritten at every boundary. Read only by the producer.
 * v2_evidence_body_cache (hash PK BLOB(64), height, bytes): the verified
 *   duplicate-vote evidence bodies a restored node received (AD-7); read only
 *   by its own later producer (plan §5.1.6, §5.4.5).
 *
 * Copyright (c) 2026 nocdem — SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_WITNESS_SS_TABLES_H
#define NODUS_WITNESS_SS_TABLES_H

#include "witness/nodus_witness.h"

#include <sqlite3.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ── the snapshot-origin record (AD-8, plan §2.4, §5.4.5, §5.4.6) ────────
 * Node-local, written in the restore's durable unit, in `cmt_state`:
 *   key   "ssOrigin" (8 ASCII bytes)
 *   value u64 BE S ‖ snapshot hash (64) ‖ trusted AppHash of header S+1 (64)
 * It exists only on a database restored from a snapshot. Preflight check 5
 * reads it instead of block 1 (K24 item 1). */
#define NSS_ORIGIN_KEY "ssOrigin"
#define NSS_ORIGIN_VALUE_LEN (8 + 64 + 64)

/** Write (or replace) the record. Inside the caller's transaction.
 *  @return 0 / -1. */
int nodus_ss_origin_write(sqlite3 *db, uint64_t S,
                          const uint8_t snapshot_hash[64],
                          const uint8_t app_hash[64]);
/** Read it. @return 0 found, 1 absent, -1 fault / malformed. */
int nodus_ss_origin_read(sqlite3 *db, uint64_t *S, uint8_t snapshot_hash[64],
                         uint8_t app_hash[64]);
/** 1 the record is present and well formed, 0 otherwise (absent or
 *  unreadable: a database that is not a restored one takes the unchanged
 *  block-1 path of preflight check 5). */
int nodus_ss_origin_present(sqlite3 *db);

/** Create both tables when absent and verify their stored SQL equals this
 *  build's. Idempotent; usable inside an open transaction (SQLite DDL is
 *  transactional). A same-name table of another definition is refused.
 *  @return 0, -1 (reason in the log). */
int nodus_witness_db_ss_node_tables_ensure(nodus_witness_t *w);

/** Re-seed the running totals (v2_supply_totals, v2_bond_total,
 *  v2_validator_totals) from their rooted rows with the statements the
 *  open-time re-seed uses (plan §3.2 row `v2_supply_totals ...`, §5.4.3 d:
 *  "re-seed after bulk insert"). Inside the caller's transaction only (the
 *  open-time function opens its own). @return 0 / -1. */
int nodus_witness_db_ss_reseed_totals(nodus_witness_t *w);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_SS_TABLES_H */
