/**
 * @file nodus_witness_ss_tables.h
 * @brief State sync: the two node-local tables the producer / restorer add
 *        beside the ledger (plan docs/plans/approved/2026-12-10-statesync.md
 *        §3.2 rows `v2_attendance_prereset` and `v2_evidence_body_cache`).
 *
 * Both are class D: in no root, read by no block execution. They are NOT a
 * schema rung (a version bump would have to be accepted by every `ver !=
 * S22` comparer of the apply path); they are created idempotently by their
 * first writer. The DDL lives in nodus_witness_v2_schema.c next to the other
 * rungs' DDL; this header only declares the entry point.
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

#ifdef __cplusplus
extern "C" {
#endif

/** Create both tables when absent and verify their stored SQL equals this
 *  build's. Idempotent; usable inside an open transaction (SQLite DDL is
 *  transactional). A same-name table of another definition is refused.
 *  @return 0, -1 (reason in the log). */
int nodus_witness_db_ss_node_tables_ensure(nodus_witness_t *w);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_SS_TABLES_H */
