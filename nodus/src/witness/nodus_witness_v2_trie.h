/**
 * @file nodus_witness_v2_trie.h
 * @brief HF-9 WP2 — the eight keyed Patricia tries (plan docs/plans/
 *        approved/2026-11-04-hf9.md §4, §5): the SQLite node store, the
 *        per-leg row readers, the build from rows, the flush of the dirty
 *        keys, the leg roots.
 *
 * INERT until generation 6. HF-9 WP3 wired the generation (plan §13 WP3):
 * the activation edge (nodus_witness_v2_apply.c phase_6b_gen6_edge) calls
 * the build and turns the capture flag v2_trie_state.capture on; from
 * there phase 8-pre calls the flush and the end-of-block dirty-empty
 * assertion reads the dirty count; the SYSTEM / CORE root hooks read the
 * leg roots through nodus_witness_v2_trie_leg_root, which is also the
 * head_activate guard. Below generation 6 the capture flag is 0, so the
 * S20 triggers write no dirty key (nodus_witness_v2_schema.h) and
 * nothing here runs. EVM-only, like nodus_witness_rt_evm.c: the tries are
 * shared/evm/trie/evm_trie.{c,h} (SHA3-512 Patricia, plan §4.1) and the
 * full-rebuild cross-check shared/evm/trie/evm_trie_full.c, which both
 * live in the EVM library.
 *
 * LEGS (plan §4.2). One trie per leg; leg id = the plan's L-number.
 *
 *   leg  table                    key bytes              value (64 B)
 *   1    utxo_set                 nullifier, 64 raw      SHA3-512(0x00 ‖ D),
 *                                                         D = nodus_witness_
 *                                                         merkle_leaf_hash
 *   2    tokens                   token_id, 64 raw       dna_v2_token_leaf_hash
 *   3    v2_claims_spent          nullifier, 64 raw      dna_claims_leaf_hash
 *                                 (rows of the CORE domain only)
 *   4    v2_names                 name bytes, raw        dna_v2_name_leaf_hash
 *   5    v2_storage_nodes         node_fp, 64 raw        dna_v2_storage_node_leaf_hash
 *   6    v2_storage_segments      k, 8 B big-endian      dna_v2_segment_leaf_hash_v2
 *   7    validator_set_snapshots  epoch_start, 8 B BE    dna_v2_vset_leaf_hash
 *   8    v2_attendance_epoch      epoch_start, 8 B BE    dna_v2_attendance_leaf_hash
 *
 * ROW CHECKS. Every reader mirrors the existing generation <= 5 loader's
 * checks for its table (the line ranges are cited at each reader in the
 * .c file): a malformed row, a mid-scan error or an interrupted scan is a
 * FAULT, never a shorter trie. They are mirrors, not shared code: the
 * loaders stay byte-identical for replay. The one whole-table check the
 * segments loader makes (k = exactly 1..n) is made in the BUILD scan only;
 * a flush reads single rows.
 *
 * ERRORS. 0 ok; -1 FAULT or invalid argument, never a value (nodus/
 * CLAUDE.md "A DB failure is never a value"); the caller turns -1 into a
 * node FAULT and the host rolls the block back. Every sqlite3_bind_* result
 * is checked before its statement is stepped (HF-9 review row Z-51), also
 * in the node store here.
 *
 * DETERMINISM. Legs are processed in ascending leg id; inside a leg the
 * dirty keys are read in ascending key order (blobs by memcmp, integers
 * numerically); no unordered container decides anything.
 */
#ifndef NODUS_WITNESS_V2_TRIE_H
#define NODUS_WITNESS_V2_TRIE_H

#include <stdint.h>
#include <stddef.h>

#include "witness/nodus_witness.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NODUS_V2_TRIE_LEG_UTXO        1
#define NODUS_V2_TRIE_LEG_TOKENS      2
#define NODUS_V2_TRIE_LEG_CLAIMS      3
#define NODUS_V2_TRIE_LEG_NAMES       4
#define NODUS_V2_TRIE_LEG_REGISTRY    5
#define NODUS_V2_TRIE_LEG_SEGMENTS    6
#define NODUS_V2_TRIE_LEG_VSET        7
#define NODUS_V2_TRIE_LEG_ATTENDANCE  8
/** The HF-9 legs: build_all, the shadow loops and every per-leg array of
 *  the generation-6 code use THIS count. It does not grow with HF-10. */
#define NODUS_V2_TRIE_LEGS            8

/* ── HF-10 WP1 (plan docs/plans/approved/2026-12-04-hf10.md §7.2, P-5 /
 *    P-13 / P-14 approved 2026-12-04): the five generation-7 legs. INERT
 *    until the HF-10 edge turns the second capture gate on
 *    (nodus_witness_v2_trie_g7_edge); every function below that reaches a
 *    leg above 8 needs schema S21 (nodus_witness_v2_schema.h).
 *
 *   leg  table(s)                   key bytes                       value (64 B)
 *   9    validators ⋈ v2_validator_ validator_id, 64 raw             SHA3-512(0x00 ‖ D),
 *        roles                                                       D = SHA3-512(0x02 ‖
 *                                                                    the 5389-byte v2 body)
 *   10   delegations                delegator_hash[64] ‖            SHA3-512(0x00 ‖ D),
 *                                   validator_hash[64] (128 raw)    D = SHA3-512(0x03 ‖
 *                                                                    the 144-byte body)
 *   11   v2_slash_record            validator_id, 64 raw            SHA3-512(0x00 ‖ D),
 *                                                                    D = dna_v2_slashrec_
 *                                                                    leaf_hash ("NDS.
 *                                                                    SLASHREC.v1", 123-
 *                                                                    byte record)
 *   12   v2_evidence_committed      evidence hash, 64 raw           SHA3-512(0x00 ‖
 *                                                                    dna_v2_evcommit_leaf_hash)
 *   13   chain_config_history       param_id u8 ‖ effective_block   the chain-config leaf
 *                                   BE8 (9 bytes)                   hash over the 33-byte
 *                                                                    record, unchanged
 *
 * Keys of legs 10 and 13 are two columns (v2_trie_dirty2); legs 9, 11, 12
 * are blob-keyed (v2_trie_dirty); legs 1-8 are as before. */
#define NODUS_V2_TRIE_LEG_VALIDATOR   9
#define NODUS_V2_TRIE_LEG_DELEGATION  10
#define NODUS_V2_TRIE_LEG_SLASH       11
#define NODUS_V2_TRIE_LEG_EVCOMMIT    12
#define NODUS_V2_TRIE_LEG_CHAINCFG    13
/** The highest leg of generation 7 (the flush ceiling from the edge on). */
#define NODUS_V2_TRIE_LEGS_G7         13
/** HF-11 (plan docs/plans/approved/2026-12-09-hf11.md §2.5 step 6): the
 *  two governance legs, both blob-keyed (v2_trie_dirty): L14 proposals (key
 *  = param_id u32 BE ‖ effective u64 BE, 12 bytes) and L15 votes (key =
 *  proposal key ‖ voter fingerprint, 76 bytes). The leaf value of both is
 *  the L13 form SHA3-512(0x00 ‖ record) over the row's own columns (see
 *  rd_govprop / rd_govvote). Both are built EMPTY at the HF-11 edge. */
#define NODUS_V2_TRIE_LEG_GOVPROP     14
#define NODUS_V2_TRIE_LEG_GOVVOTE     15
/** The highest leg of generation 8 (the flush ceiling from the HF-11 edge
 *  on). */
#define NODUS_V2_TRIE_LEGS_G8         15
/** The longest canonical key of any leg (leg 10: two 64-byte hashes). Legs
 *  1-8 keep their own limit (64 bytes), legs 9, 11, 12 are 64 bytes, leg 13
 *  is 9 bytes: the limits are per leg, never this global. */
#define NODUS_V2_TRIE_KEY_MAX_G7      128

/** Build one leg's trie from the table's rows (plan §7.2 step 4, §7.4):
 *  scan ORDER BY primary key with the reader's row checks and a post-loop
 *  SQLITE_DONE check, build by evm_trie_set in that order, commit
 *  (writing the nodes to v2_trie_nodes) -> root_inc; then compute
 *  evm_trie_full_root(kvs, secured = 1, SHA3-512) over the same list ->
 *  root_full. Writes no v2_trie_roots row and no dirty row. The two roots
 *  are returned so the caller compares them (a mismatch is the caller's
 *  FAULT: the node stops and does not vote, D12).
 *  @return 0 / -1. */
int nodus_witness_v2_trie_build_leg(nodus_witness_t *w, int leg,
                                    uint8_t root_inc[64],
                                    uint8_t root_full[64]);

/* ── HF-9 WP5 (plan §11): what the node-local shadow run shares with the
 *    consensus code. The shadow keeps its own tries in v2_trie_shadow_nodes
 *    / v2_trie_shadow_roots (created by nodus_witness_v2_shadow.c) and
 *    NEVER touches v2_trie_nodes, v2_trie_roots, v2_trie_dirty or
 *    v2_trie_state. */

/** One selected row of a leg: canonical key bytes (key_len 3..64 for legs
 *  1-8; up to NODUS_V2_TRIE_KEY_MAX_G7 for the HF-10 legs) and the 64-byte
 *  leaf value. Return nonzero to abort the scan (the scan is then -1). */
typedef int (*nodus_v2_trie_row_fn)(void *ctx, const uint8_t *key,
                                    size_t key_len, const uint8_t val[64]);

/** The sorted-list element of the shadow update: canonical key bytes. The
 *  shadow runs legs 1-8 only (HF-9), so this type keeps its 64-byte key. */
typedef struct {
    uint8_t b[64];
    size_t  len;
} nodus_v2_trie_key_t;

/** Scan one leg's table ORDER BY primary key with the reader's row checks
 *  and the post-loop SQLITE_DONE check (a malformed row, a mid-scan error
 *  or an interrupted scan is -1, never a shorter list; the segments'
 *  k = 1..n contiguity is checked here too), calling `fn` for every row
 *  the leg selects, in that order. This is the scan of the build
 *  (build_leg) itself. @return 0 / -1. */
int nodus_witness_v2_trie_scan_leg(nodus_witness_t *w, int leg,
                                   nodus_v2_trie_row_fn fn, void *fn_ctx);

/** build_leg (same code, same row readers, same full-rebuild check) into
 *  the SHADOW node table v2_trie_shadow_nodes. `sink` (may be NULL) sees
 *  every selected row, in order - the shadow seeding copies the rows with
 *  it. Writes no root row. @return 0 / -1. */
int nodus_witness_v2_trie_shadow_build_leg(nodus_witness_t *w, int leg,
                                           nodus_v2_trie_row_fn sink,
                                           void *sink_ctx,
                                           uint8_t root_inc[64],
                                           uint8_t root_full[64]);

/** The step-by-step update of the consensus flush (open at `root_in`, for
 *  each key in the given ascending order: read the row by primary key with
 *  the reader's checks, set or delete; commit) against the SHADOW node
 *  table, commits, and stores the new root in v2_trie_shadow_roots (the row
 *  must exist) - the same update_leg_core the consensus flush runs, only the
 *  key source and the store differ. Any fault is -1 (nothing is
 *  returned as a root). @return 0 / -1. */
int nodus_witness_v2_trie_shadow_update_leg(nodus_witness_t *w, int leg,
                                            const nodus_v2_trie_key_t *keys,
                                            size_t n,
                                            const uint8_t root_in[64],
                                            uint8_t root_out[64]);

/** The shadow root of `leg` from v2_trie_shadow_roots (64 bytes): the
 *  source the shadow compositions read (nodus_witness_roots_v2.h). A
 *  missing or malformed row is -1. @return 0 / -1. */
int nodus_witness_v2_trie_shadow_leg_root(nodus_witness_t *w, int leg,
                                          uint8_t root[64]);

/** Build all eight legs (build_leg for leg 1..8), require root_inc ==
 *  root_full for every leg, then write v2_trie_roots (INSERT OR REPLACE,
 *  one row per leg). Nothing is written to v2_trie_roots unless all eight
 *  legs agree. @return 0 / -1 (a mismatch is -1). */
int nodus_witness_v2_trie_build_all(nodus_witness_t *w);

/** The flush (plan §5.3): for each leg in ascending leg id that has dirty
 *  keys: open the trie at v2_trie_roots(leg) (a missing or malformed row
 *  is -1), read the leg's dirty keys in ascending key order, for each key
 *  read the row by primary key with the reader's row checks (row present
 *  and selected -> evm_trie_set, else evm_trie_delete), commit, write the
 *  leg's v2_trie_roots row, close the handle, delete the leg's dirty
 *  rows. A leg without dirty keys is left untouched. Any trie -2, store
 *  fault or malformed row is -1 (the handle is closed; the next flush
 *  reopens from the committed row). Must run inside the host's block
 *  transaction (-1 outside one). @return 0 / -1. */
int nodus_witness_v2_trie_flush(nodus_witness_t *w);

/** The generation-aware flush (HF-10 WP1, plan §4.3: "the flush leg loop
 *  becomes generation-aware"): the same flush as nodus_witness_v2_trie_flush
 *  over the legs 1..`max_leg`. `max_leg` is NODUS_V2_TRIE_LEGS (8) below
 *  generation 7 — exactly nodus_witness_v2_trie_flush — and
 *  NODUS_V2_TRIE_LEGS_G7 (13) from the HF-10 edge on (the caller decides
 *  from the committed generation; this module names none). Any other value
 *  is -1. A flush to 13 needs schema S21 (the legs 9-13 tables and
 *  v2_trie_dirty2). @return 0 / -1. */
int nodus_witness_v2_trie_flush_ex(nodus_witness_t *w, int max_leg);

/** The block-start consistency of the second capture gate with the
 *  generation `gen` that judges the block (HF-10 plan §4.3: "generation <= 5
 *  -> both 0; generation 6 -> old 1, new 0; generation >= 7 -> both 1 and all
 *  42 triggers present"; the old gate's own halves stay in nodus_witness_
 *  v2_apply.c). On a schema below S21 every generation below
 *  NODUS_RT_GEN_SLASH is fine and a generation >= it is -1. On S21 the gate
 *  must read 0 below the SLASH generation, and from it 1 with the first gate
 *  1, the S20 trie shape (24 triggers) and the S21 shape (the six tables, 18
 *  + 3 triggers) all intact. A missing or unreadable gate row is -1.
 *  @return 0 / -1 (reason in the log). */
int nodus_witness_v2_trie_gate_check(nodus_witness_t *w, uint32_t gen);

/** THE flush of phase 8-pre, generation-aware (plan §4.3): the ceiling is
 *  NODUS_V2_TRIE_LEGS below the SLASH generation and NODUS_V2_TRIE_LEGS_G7
 *  from it, judged on the generation `gen` of the post-6c working set. The
 *  second gate must AGREE with `gen` (0 below, 1 from it; the cheap half of
 *  nodus_witness_v2_trie_gate_check): a disagreement is -1 and flushes
 *  nothing. @return 0 / -1. */
int nodus_witness_v2_trie_flush_for_generation(nodus_witness_t *w,
                                               uint32_t gen);

/** The committed root of `leg` from v2_trie_roots (64 bytes), leg 1..13.
 *  Refuses (-1) while a dirty key of that leg is still pending: a root read
 *  with pending keys would be stale (plan §5.3, the head_activate guard).
 *  Legs 9-13 read BOTH dirty tables (v2_trie_dirty and v2_trie_dirty2: a
 *  pending key in the table the leg does not use is as much a stale read
 *  as one in its own; HF-10 plan §3.1 F-89, red team A note); legs 1-8
 *  read v2_trie_dirty only, as before. A missing or malformed row is -1.
 *  @return 0 / -1. */
int nodus_witness_v2_trie_leg_root(nodus_witness_t *w, int leg,
                                   uint8_t root[64]);

/** Number of rows in v2_trie_dirty (all legs) plus, on a schema S21
 *  database, in v2_trie_dirty2 (the phase 13-bis count, HF-10 plan §4.3:
 *  "13-bis counts both dirty tables"). @return 0 with *n, -1. */
int nodus_witness_v2_trie_dirty_count(nodus_witness_t *w, int64_t *n);

/** Delete every row of v2_trie_dirty (all legs) — the activation edge's
 *  step 5 (plan §7.2: "clear v2_trie_dirty, set capture = 1"). Refused
 *  (-1) outside a transaction. @return 0 / -1. */
int nodus_witness_v2_trie_dirty_clear(nodus_witness_t *w);

/** Write v2_trie_state.capture (0 or 1). Only the activation edge
 *  (nodus_witness_v2_apply.c phase_6b_gen6_edge, HF-9 WP3) and a
 *  generation >= 6 genesis (nodus_witness_v2_trie_build_for_generation
 *  below) may call it (plan §5.1).
 *  Refused (-1) outside a transaction, for any value but 0 / 1 and when
 *  the row is missing. @return 0 / -1. */
int nodus_witness_v2_trie_set_capture(nodus_witness_t *w, int capture);

/** Write v2_trie_state_g7.capture, the SECOND capture gate (HF-10 plan
 *  §4.3, P-13). Only the HF-10 edge (nodus_witness_v2_trie_g7_edge) and a
 *  generation >= 7 genesis (nodus_witness_v2_trie_build_for_generation
 *  below) may call it. Refused (-1)
 *  outside a transaction, for any value but 0 / 1 and when the row is
 *  missing. @return 0 / -1. */
int nodus_witness_v2_trie_set_capture_g7(nodus_witness_t *w, int capture);

/** The one-time build of the five generation-7 legs (L9 .. L13) from their
 *  tables (plan §4.2 step 4): for each leg ORDER BY primary key through the
 *  leg's row readers, root_inc == root_full, then v2_trie_roots rows for
 *  legs 9..13 (INSERT OR REPLACE). Nothing is written unless all five legs
 *  agree. Writes no dirty row and does NOT touch legs 1-8. Needs S21.
 *  @return 0 / -1 (a mismatch is -1). */
int nodus_witness_v2_trie_build_g7(nodus_witness_t *w);

/** The HF-10 edge's trie part (plan §4.2 steps 4-5; the phase wiring, the
 *  registry switch, param 26 and D7 are HF-10 WP7's): inside the block
 *  transaction (-1 outside one),
 *    1. require the second gate at 0, the S20 trie shape (24 triggers,
 *       nodus_witness_db_s20_trie_shape_ok) and the S21 shape (the six
 *       tables, 18 + 3 triggers; nodus_witness_db_s21_shape_ok) — the 42
 *       dirty-capture triggers of plan §4.2 step 5;
 *    2. nodus_witness_v2_trie_build_g7 (L9 .. L13, inc == full, roots
 *       written);
 *    3. assert ZERO dirty rows of legs 9-13 in v2_trie_dirty and
 *       v2_trie_dirty2 (their gate was 0 until now);
 *    4. set the second gate to 1.
 *  It does NOT call nodus_witness_v2_trie_dirty_clear — the unfiltered
 *  DELETE would drop the L1-L8 keys captured earlier in block A-1, which
 *  the 8-pre flush of A-1 must still apply (plan §4.2 step 5; F-58; Sol
 *  row 3): rows of legs 1-8 stay exactly as they were. @return 0 / -1. */
int nodus_witness_v2_trie_g7_edge(nodus_witness_t *w);

/** Write v2_trie_state_g8.capture, the THIRD capture gate (HF-11). Only the
 *  HF-11 edge (nodus_witness_v2_trie_g8_edge) and a generation >= 8 genesis
 *  (nodus_witness_v2_trie_build_for_generation below) may call it. Refused (-1) outside a transaction, for any value
 *  but 0 / 1 and when the row is missing. @return 0 / -1. */
int nodus_witness_v2_trie_set_capture_g8(nodus_witness_t *w, int capture);

/** The one-time build of the two generation-8 legs (L14, L15) from their
 *  tables (empty at activation): root_inc == root_full per leg, then
 *  v2_trie_roots rows 14-15 (INSERT OR REPLACE). Nothing is written unless
 *  both legs agree. Writes no dirty row. Needs S22. @return 0 / -1. */
int nodus_witness_v2_trie_build_g8(nodus_witness_t *w);

/** The HF-11 edge's trie part (plan §2.4; the phase wiring, the registry
 *  switch, param 27 and D8 are the engine's): inside the block transaction
 *  (-1 outside one),
 *    1. require the third gate at 0, the first gate at 1 and the S20 / S22
 *       shapes (the S22 check includes the S21 shape, the 42 + 6
 *       dirty-capture triggers);
 *    2. nodus_witness_v2_trie_build_g8 (L14, L15, inc == full, roots
 *       written);
 *    3. assert ZERO dirty rows of legs 14-15 in v2_trie_dirty and
 *       v2_trie_dirty2 (their gate was 0 until now);
 *    4. set the third gate to 1.
 *  Like the g7 edge it does NOT clear any dirty row: the L1-L13 keys of
 *  block A-1 stay for the 8-pre flush. Atomicity is the caller's rollback.
 *  @return 0 / -1. */
int nodus_witness_v2_trie_g8_edge(nodus_witness_t *w);

/** The tries and the capture gates of a chain BORN at generation `gen`
 *  (mainnet genesis, plan docs/plans/approved/2026-12-11-mainnet-genesis.md
 *  D7; the genesis counterpart of the three edges — the only caller of the
 *  gate setters besides them, as their contracts above say). Inside a
 *  transaction (-1 outside one), over the genesis rows, AFTER every leg
 *  table is final (validators, roles, delegations, chain config, snapshots,
 *  treasury / pool state, genesis outputs) and BEFORE any root that reads a
 *  trie is computed:
 *    1. gen >= NODUS_RT_GEN_TRIE (6), the S20 shape — and from generation 7
 *       the S21 shape, from 8 the S22 shape — and the first gate at 0;
 *    2. nodus_witness_v2_trie_build_all (L1-L8, incremental == full),
 *       zero dirty rows, the first gate to 1;
 *    3. gen >= 7: nodus_witness_v2_trie_g7_edge (L9-L13 and the second gate);
 *       gen >= 8: nodus_witness_v2_trie_g8_edge (L14-L15 and the third gate);
 *    4. zero dirty rows in both dirty tables. The dirty tables are NOT
 *       cleared (the edges' rule): a dirty row here means a write reached a
 *       leg table after its gate was set, which is a fault of the caller.
 *  The state-sync restore runs the same build and gate steps in
 *  nodus_ss_restore_build_tries (nodus_witness_ss_restore.c), without this
 *  function's shape, gate-0 and dirty-0 checks; test_genesis_t5c compares the
 *  two on the same rows (plan T-5c).
 *  @return 0 / -1 (reason in the log); the caller rolls the transaction back
 *  on -1 — nothing here does. */
int nodus_witness_v2_trie_build_for_generation(nodus_witness_t *w,
                                               uint32_t gen);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_V2_TRIE_H */
