/**
 * @file nodus_witness_v2_schema.h
 * @brief Ledger V2 Season 5 — versioned schema + atomic migration for the
 *        INACTIVE V2 persistence layer.
 *
 * ═══ STATUS: LIVE ═══════════════════════════════════════════════════════
 * Reached on every node that opens a chain database: the post-open gate
 * reads the schema version (nodus_witness.c:1000
 * `nodus_witness_db_schema_version`, in witness_open_migrate_s18 ←
 * witness_post_open_gate ← nodus_witness_scan_chain_db ←
 * nodus_witness_init :2891) and runs the S18 rung on an S16/S17
 * version-3 database (nodus_witness.c:1023).
 * ════════════════════════════════════════════════════════════════════════
 *
 * ── Schema versioning ─────────────────────────────────────────────────
 * `PRAGMA user_version` is the schema version register (transactional in
 * SQLite — it rolls back with the enclosing transaction):
 *   0  every pre-S5 database (fresh, legacy/V1, or S4 — none ever set it)
 *   5  Ledger V2 S5 schema present
 *   6  Ledger V2 S6 schema present (S5 + the three generic
 *      manifest/claim tables below)
 *   7  Ledger V2 S7 schema present (S6 + the four generic pool-state
 *      tables below)
 *   8  Ledger V2 intent-season schema present (S7 + v2_intent_index —
 *      the semantic transaction index; see the S8 block below)
 * Any OTHER value is unknown/newer state and FAILS CLOSED: this build
 * refuses to touch a database whose schema it does not understand
 * (version 9+ rejects — no forward compatibility is ever assumed).
 *
 * ── S6 migration (nodus_witness_db_migrate_v2s6) ──────────────────────
 * Version 0 first runs the (atomic) S5 migration, then ONE atomic
 * BEGIN IMMEDIATE … COMMIT performs 5 → 6, in order:
 *   1. create the three S6 tables (IF NOT EXISTS);
 *   2. verify every required table actually exists;
 *   3. PRAGMA user_version = 6.
 * ANY failure rolls the 5 → 6 transaction back (a crash between the two
 * stages leaves a VALID version-5 database; re-running resumes).
 * Re-running after success is a no-op. Version 6 is required by the S6
 * apply engine and V2 genesis; any other value fails closed.
 *
 * ── S6 tables (generic names only) ────────────────────────────────────
 *   v2_manifests     manifest_seq PK (INTERNAL LOCATOR ONLY — appears in
 *                    no signature, nullifier, root or replay key) ·
 *                    manifest_hash UNIQUE (64, the COMMITTED identity) ·
 *                    manifest (canonical GenesisManifest v1 bytes) ·
 *                    committed_height — the committed manifest set;
 *                    manifest_root is computed over the hashes
 *   v2_dist_state    manifest_hash PK · target_domain_id ·
 *                    target_asset_ref · remaining — unclaimed
 *                    distribution value, namespaced by committed
 *                    identity + explicit target domain/asset (each
 *                    target runtime owns the rows targeting it; no
 *                    domain default exists)
 *   v2_claims_spent  nullifier PK (64) · manifest_hash · target_domain_id
 *                    · target_asset_ref · leaf_index · amount ·
 *                    claimed_height · output_id (64, the target
 *                    runtime's domain-local output identity) — the
 *                    spent-claim set; each runtime's claims_root is
 *                    computed over the rows targeting ITS domain
 *
 * ── S7 migration (nodus_witness_db_migrate_v2s7) ──────────────────────
 * Version 0/5 first runs the (atomic) S6 migration chain, then ONE
 * atomic BEGIN IMMEDIATE … COMMIT performs 6 → 7, in order:
 *   1. create the four S7 tables (IF NOT EXISTS);
 *   2. verify every required table exists AND carries EXACTLY the
 *      expected column sequence (column drift / partial tables reject);
 *   3. PRAGMA user_version = 7.
 * ANY failure rolls the 6 → 7 transaction back (a crash between stages
 * leaves a VALID version-6 database; re-running resumes). Re-running at
 * version 7 is a no-op. Version 8+ fails closed. The S7 apply engine
 * and V2 genesis require version 7.
 *
 * ── S7 tables (generic pool state — namespaced (domain_id, pool_id);
 *    NO domain or pool default exists anywhere) ───────────────────────
 *   v2_pools            (domain_id, pool_id) PK · config_version ·
 *                       tree_depth · history_limit · asset_ref (opaque,
 *                       target-runtime-interpreted) · note_count ·
 *                       note_root (32 = 4 u64 BE canonical lanes) ·
 *                       frontier (D×32 canonical filled-subtree blob;
 *                       non-meaningful levels zeroed) · nul_count ·
 *                       nul_root (64) · balance · hist_count ·
 *                       hist_next_seq — the O(D) consensus pool state
 *   v2_pool_notes       (domain_id, pool_id, position) PK · commitment
 *                       (32) · global_height · tx_index · output_slot —
 *                       the O(count) DERIVED/rebuildable commitment
 *                       list for future path serving; NOT independently
 *                       committed by pools_root (count+root are)
 *   v2_pool_nullifiers  (domain_id, pool_id, nullifier) PK ·
 *                       position UNIQUE per pool · global_height ·
 *                       tx_index · input_slot — strict-insert spent set
 *   v2_pool_roots       (domain_id, pool_id, seq) PK · note_root
 *                       (UNIQUE per pool among retained) ·
 *                       global_height — the retained newest-R
 *                       finalized-root window (R consensus-committed in
 *                       the pool config)
 *
 * ── Migration (nodus_witness_db_migrate_v2s5) ─────────────────────────
 * One atomic BEGIN IMMEDIATE … COMMIT containing, in order:
 *   1. create the six v2_* tables (IF NOT EXISTS);
 *   2. rebuild utxo_set with domain_id INTEGER NOT NULL and NO default;
 *      the copy SELECT assigns every existing (legacy) UTXO to
 *      DNA_CORE exactly once; the guard tolerates an already-present
 *      column (re-entry) and nothing else;
 *   3. verify every required table + column actually exists (a DDL that
 *      silently did nothing is a fault, not a success);
 *   4. PRAGMA user_version = 5.
 * ANY failure rolls the whole transaction back: no half-created schema,
 * the previous shape stays untouched and usable, and startup fails closed.
 * Re-running after success is a no-op (version short-circuit). The _ex
 * variant exposes deterministic fault-injection stages for the tests.
 *
 * ── UTXO domain ownership ─────────────────────────────────────────────
 * utxo_set.domain_id: NOT NULL, single column, NO SCHEMA DEFAULT ⇒
 * exactly one owning domain per UTXO, written EXPLICITLY by every
 * insert. The migration rebuilds the table; the one-time legacy
 * assignment (pre-existing DNA rows → the configured legacy CORE
 * domain, id 1) is an explicit literal in the copy SELECT — a migration
 * rule, never a lasting default. SYSTEM owns no spendable UTXOs
 * (verified: bonds/delegations live in validators/delegations tables,
 * not utxo_set).
 *
 * ── v2_* tables (columns/keys) ────────────────────────────────────────
 *   v2_blocks           global_height PK · block_id UNIQUE · prev_block_id
 *                       · epoch · tx_root · domain_updates_root ·
 *                       domains_root · global_root · vset_hash ·
 *                       tx_count · qc (NULL until QC V2 activates — slot
 *                       only). GENERIC commitments only: per-domain
 *                       roots live in v2_domain_heads/v2_root_history —
 *                       no named-domain column exists in any global
 *                       structure.
 *   v2_domain_heads     domain_id PK · head (89-byte S2 canonical
 *                       encoding, dna_v2_domain_head_encode) ·
 *                       domain_height + last_updated_global mirrors
 *                       (validated against the blob on every read)
 *   v2_domain_updates   (global_height, domain_id) PK · upd (358-byte
 *                       canonical DomainUpdate v1) · upd_hash (64)
 *   v2_root_history     (domain_id, domain_height) PK · global_height ·
 *                       state_root · upd_hash · ruleset_version ·
 *                       ruleset_hash — append-only under commits
 *   v2_tx_index         (global_height, global_index) PK · tx_id UNIQUE
 *                       (the FULL-WIRE identity — env_preflight wire_id;
 *                       the column name is the frozen S5 shape) ·
 *                       owner_domain (DNA_TX_OWNER_NONE sentinel when a
 *                       cross-domain tx has no single owner — never NULL)
 *                       · touched (canonical list: count u16 BE + u32 BE
 *                       ids strictly ascending) · wire_version
 *   v2_tx_local_index   (domain_id, domain_height, local_index) PK ·
 *                       (tx_id, domain_id) UNIQUE — tx_id is the
 *                       FULL-WIRE identity here too
 *   v2_intent_index     intent_id PK (64, the canonical WITNESS-
 *                       INDEPENDENT semantic identity, dna_env_intent_id)
 *                       · tx_id UNIQUE (64, the ONE accepted full-wire
 *                       realization) · global_height · global_index —
 *                       S8, the semantic replay backstop
 *
 * @file nodus_witness_v2_schema.h
 */

#ifndef NODUS_WITNESS_V2_SCHEMA_H
#define NODUS_WITNESS_V2_SCHEMA_H

#include "witness/nodus_witness.h"

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The S5 schema version stored in PRAGMA user_version. */
#define NODUS_V2_SCHEMA_VERSION  5u

/** The S6 schema version. */
#define NODUS_V2_SCHEMA_VERSION_S6  6u

/** The S7 schema version. */
#define NODUS_V2_SCHEMA_VERSION_S7  7u

/** The S8 schema version (intent season). */
#define NODUS_V2_SCHEMA_VERSION_S8  8u

/**
 * The O14 schema version (block-identity season) — required by the apply
 * engine/genesis.
 *
 * ADDS `v2_blocks.header BLOB NOT NULL`: the canonical 413-byte
 * BlockHeader v3 the engine built from LOCALLY DERIVED results. Before
 * O14 the row carried only the decomposed commitment columns, which
 * CANNOT reconstruct the header — `header_version`, `chain_id`,
 * `proposer_id` and `timestamp` were nowhere in the table, and three of
 * those four are inside the 405 BlockID-bound bytes. Storing the exact
 * bytes is what makes "the stored header reproduces the same BlockID
 * after restart" a checkable property rather than an assumption.
 *
 * FAILS CLOSED (pre-BEGIN) on a POPULATED `v2_blocks`, exactly as S8
 * refuses a populated `v2_tx_index` and for the same reason: a committed
 * block's header bytes cannot be back-derived from the columns that were
 * kept, so migrating anyway would leave rows whose stored identity
 * nothing can re-verify. No live chain carries V2 rows (the surface is
 * inactive; the devnet reset starts fresh), so refusal is the honest
 * answer rather than a NULL hole in the identity chain.
 */
#define NODUS_V2_SCHEMA_VERSION_S9  9u

/** Deterministic fault-injection stages for the migration tests. */
typedef enum {
    V2MIG_FAIL_NONE = 0,
    V2MIG_FAIL_AFTER_BEGIN,       /* after BEGIN, before any DDL          */
    V2MIG_FAIL_AFTER_TABLES,      /* six tables created                   */
    V2MIG_FAIL_AFTER_ALTER,       /* utxo_set.domain_id added             */
    V2MIG_FAIL_AFTER_VERIFY,      /* schema verification passed           */
    V2MIG_FAIL_BEFORE_COMMIT,     /* user_version written, pre-COMMIT     */
    /* O15B §9 — APPENDED, deliberately not inserted after AFTER_BEGIN
     * where it happens in execution order: the values above are pinned by
     * shipped tests, and renumbering them to make the enum read
     * chronologically would silently re-target every existing fault case. */
    V2MIG_FAIL_AFTER_REVALIDATE   /* in-transaction version re-read passed */
} nodus_v2_mig_fail_t;

/** Deterministic fault-injection stages for the S6 migration tests
 *  (the 5 → 6 transaction only — the embedded S5 stage has its own). */
typedef enum {
    V2S6MIG_FAIL_NONE = 0,
    V2S6MIG_FAIL_AFTER_BEGIN,     /* after BEGIN, before any DDL          */
    V2S6MIG_FAIL_AFTER_TABLES,    /* three S6 tables created              */
    V2S6MIG_FAIL_AFTER_VERIFY,    /* schema verification passed           */
    V2S6MIG_FAIL_BEFORE_COMMIT,   /* user_version written, pre-COMMIT     */
    V2S6MIG_FAIL_AFTER_REVALIDATE /* O15B: in-txn version re-read passed  */
} nodus_v2s6_mig_fail_t;

/** Read the schema version. @return 0 with *out set, -1 on fault. */
int nodus_witness_db_schema_version(nodus_witness_t *w, uint32_t *out);

/**
 * Atomic S5 migration (header contract above).
 * @return 0 migrated or already at version 5 (idempotent);
 *         -1 failure (full rollback — previous schema intact) — including
 *         an UNKNOWN user_version (neither 0 nor 5): fail closed.
 */
int nodus_witness_db_migrate_v2s5(nodus_witness_t *w);

/** Test variant: abort deterministically at `fail_at` (rolls back, -1). */
int nodus_witness_db_migrate_v2s5_ex(nodus_witness_t *w,
                                     nodus_v2_mig_fail_t fail_at);

/**
 * Atomic S6 migration (header contract above). Version 0 runs the S5
 * migration first (its own atomic transaction), then 5 → 6 atomically.
 * @return 0 migrated or already at version 6 (idempotent);
 *         -1 failure (full rollback of the running stage) — including
 *         an UNKNOWN user_version (neither 0, 5 nor 6): fail closed.
 */
int nodus_witness_db_migrate_v2s6(nodus_witness_t *w);

/** Test variant: abort deterministically at `fail_at` inside the 5 → 6
 *  transaction (rolls back, -1; the DB stays a valid version-5 schema). */
int nodus_witness_db_migrate_v2s6_ex(nodus_witness_t *w,
                                     nodus_v2s6_mig_fail_t fail_at);

/** Deterministic fault-injection stages for the S7 migration tests
 *  (the 6 → 7 transaction only — earlier stages have their own). */
typedef enum {
    V2S7MIG_FAIL_NONE = 0,
    V2S7MIG_FAIL_AFTER_BEGIN,     /* after BEGIN, before any DDL          */
    V2S7MIG_FAIL_AFTER_TABLES,    /* four S7 tables created               */
    V2S7MIG_FAIL_AFTER_VERIFY,    /* schema-shape verification passed     */
    V2S7MIG_FAIL_BEFORE_COMMIT,   /* user_version written, pre-COMMIT     */
    V2S7MIG_FAIL_AFTER_REVALIDATE /* O15B: in-txn version re-read passed  */
} nodus_v2s7_mig_fail_t;

/**
 * Atomic S7 migration (header contract above). Version 0/5 runs the S6
 * migration chain first (its own atomic transactions), then 6 → 7
 * atomically.
 * @return 0 migrated or already at version 7 (idempotent);
 *         -1 failure (full rollback of the running stage) — including
 *         an UNKNOWN user_version (neither 0, 5, 6 nor 7): fail closed.
 */
int nodus_witness_db_migrate_v2s7(nodus_witness_t *w);

/** Test variant: abort deterministically at `fail_at` inside the 6 → 7
 *  transaction (rolls back, -1; the DB stays a valid version-6 schema). */
int nodus_witness_db_migrate_v2s7_ex(nodus_witness_t *w,
                                     nodus_v2s7_mig_fail_t fail_at);

/** Deterministic fault-injection stages for the S8 migration tests
 *  (the 7 → 8 transaction only — earlier stages have their own). */
typedef enum {
    V2S8MIG_FAIL_NONE = 0,
    V2S8MIG_FAIL_AFTER_BEGIN,     /* after BEGIN, before any DDL          */
    V2S8MIG_FAIL_AFTER_TABLES,    /* v2_intent_index created              */
    V2S8MIG_FAIL_AFTER_VERIFY,    /* schema-shape verification passed     */
    V2S8MIG_FAIL_BEFORE_COMMIT,   /* user_version written, pre-COMMIT     */
    /* O15B §9 — fires after BOTH in-transaction re-checks: the schema
     * version AND the populated-`v2_tx_index` refusal, which used to run
     * pre-BEGIN where a concurrent commit could slip past it. */
    V2S8MIG_FAIL_AFTER_REVALIDATE
} nodus_v2s8_mig_fail_t;

/**
 * Atomic S8 migration (intent season). Version 0/5/6 runs the S7
 * migration chain first (its own atomic transactions), then 7 → 8
 * atomically: create v2_intent_index (intent_id BLOB PK — the canonical
 * witness-independent identity; tx_id BLOB UNIQUE — the ONE accepted
 * full-wire realization; global_height; global_index), verify the exact
 * column shape, set user_version = 8.
 *
 * FAILS CLOSED (pre-BEGIN, read-only) on a POPULATED v2_tx_index: an
 * intent_id is derivable only from the original envelope bytes, which
 * the wire index does not store, so committed pre-S8 transactions cannot
 * be backfilled — migrating anyway would leave them silently unguarded
 * against semantic replay. No live chain carries V2 rows (inactive
 * surface; the devnet reset starts fresh).
 *
 * @return 0 migrated or already at version 8 (idempotent);
 *         -1 failure (full rollback of the running stage) — including an
 *         UNKNOWN user_version (neither 0, 5, 6, 7 nor 8) and the
 *         populated-wire-index refusal above: fail closed.
 */
int nodus_witness_db_migrate_v2s8(nodus_witness_t *w);

/** Test variant: abort deterministically at `fail_at` inside the 7 → 8
 *  transaction (rolls back, -1; the DB stays a valid version-7 schema). */
int nodus_witness_db_migrate_v2s8_ex(nodus_witness_t *w,
                                     nodus_v2s8_mig_fail_t fail_at);

/** Deterministic fault-injection stages for the O14 migration tests
 *  (the 8 → 9 transaction only — earlier stages have their own). */
typedef enum {
    V2S9MIG_FAIL_NONE = 0,
    V2S9MIG_FAIL_AFTER_BEGIN,     /* after BEGIN, before any DDL          */
    V2S9MIG_FAIL_AFTER_REVALIDATE,/* O15A: in-transaction re-validation
                                   * passed, still before any mutation —
                                   * the point that proves the protected
                                   * snapshot was taken and nothing has
                                   * been dropped yet                     */
    V2S9MIG_FAIL_AFTER_TABLES,    /* v2_blocks rebuilt with `header`      */
    V2S9MIG_FAIL_AFTER_VERIFY,    /* schema-shape verification passed     */
    V2S9MIG_FAIL_BEFORE_COMMIT    /* user_version written, pre-COMMIT     */
} nodus_v2s9_mig_fail_t;

/**
 * Atomic O14 migration (block-identity season). Version 0/5/6/7 runs the
 * S8 migration chain first (its own atomic transactions), then 8 → 9
 * atomically: rebuild `v2_blocks` carrying the new `header BLOB NOT NULL`
 * column, verify the exact column shape, set user_version = 9.
 *
 * The table is REBUILT rather than ALTERed because the column is
 * NOT NULL and SQLite cannot add a NOT NULL column without a default —
 * and a defaulted header would be exactly the silent hole this column
 * exists to close. The rebuild is safe precisely because the migration
 * refuses to run on a populated table.
 *
 * FAILS CLOSED (pre-BEGIN, read-only) on a POPULATED v2_blocks: the
 * canonical header bytes of an already-committed block cannot be
 * reconstructed from the decomposed columns (proposer_id and timestamp
 * were never stored, and proposer_id is BlockID-bound), so a backfill
 * would have to invent them.
 *
 * @return 0 migrated or already at version 9 (idempotent);
 *         -1 failure (full rollback of the running stage) — including an
 *         UNKNOWN user_version and the populated-blocks refusal above.
 */
int nodus_witness_db_migrate_v2s9(nodus_witness_t *w);

/** Test variant: abort deterministically at `fail_at` inside the 8 → 9
 *  transaction (rolls back, -1; the DB stays a valid version-8 schema). */
int nodus_witness_db_migrate_v2s9_ex(nodus_witness_t *w,
                                     nodus_v2s9_mig_fail_t fail_at);

/* ── S10 migration (O15C — activation authority; now an EMPTY RUNG) ────
 *
 * O15C added the two activation-authority tables here (`v2_activation`
 * singleton + `v2_activation_readiness`, DDL single-sourced from the
 * activation module). O15J Faz 3 deleted the activation ceremony and
 * both tables with it, so THIS STAGE CREATES NO TABLE: it only advances
 * user_version 9 → 10.
 *
 * The rung is kept rather than collapsed, and that is a deliberate
 * choice, not inertia. The ladder is a chain of EXACT predecessors — S11
 * refuses any version but 10, and the pure-V2 builder climbs to S12
 * through it — and version-10 databases exist. Renumbering the ladder to
 * close the gap would invalidate every rung above it for no gain, and a
 * schema version is a permanent identifier of a shape, not a counter.
 *
 * Still purely ADDITIVE (it now adds nothing), so there is no
 * populated-data refusal. Version 11+ fails closed. */
#define NODUS_V2_SCHEMA_VERSION_S10  10u

/* The two mid-stage injection points are RETAINED at their numbers even
 * though the steps they named are gone: removing them would renumber
 * V2S10MIG_FAIL_BEFORE_COMMIT, silently repointing any caller that
 * passes it. They now abort a stage that writes only the version. */
typedef enum {
    V2S10MIG_FAIL_NONE = 0,
    V2S10MIG_FAIL_AFTER_BEGIN,      /* after BEGIN, before any DDL        */
    V2S10MIG_FAIL_AFTER_REVALIDATE, /* in-txn version re-read passed      */
    V2S10MIG_FAIL_AFTER_TABLES,     /* RETIRED step — no table is created */
    V2S10MIG_FAIL_AFTER_VERIFY,     /* RETIRED step — nothing to verify   */
    V2S10MIG_FAIL_BEFORE_COMMIT     /* user_version written, pre-COMMIT   */
} nodus_v2s10_mig_fail_t;

/** Atomic 9 → 10 version bump. Version 0/5/6/7/8 runs the S9 chain
 *  first, then 9 → 10 atomically with the O15B in-transaction
 *  revalidation. Creates no table since O15J Faz 3.
 *  @return 0 migrated or already at 10 (idempotent); -1 failure. */
int nodus_witness_db_migrate_v2s10(nodus_witness_t *w);

/** Test variant: deterministic abort inside the 9 → 10 transaction. */
int nodus_witness_db_migrate_v2s10_ex(nodus_witness_t *w,
                                      nodus_v2s10_mig_fail_t fail_at);

/* ── S11 migration — an EMPTY rung since tokenomics-v3 P4 ─────────────
 *
 * S11 used to add `v2_tx_bytes` (the wire bytes of every envelope of a
 * block, refused ones included, for the deleted BlockMessage v1 sync).
 * The table had no reader left, and its UNIQUE tx_id made a byte-identical
 * envelope in a later block fail the phase-12b insert — a FAULT that
 * halted every node (nodus/BUGS.md, 2026-09-24). P4 deleted phase 12b
 * and the table; the rung now only moves user_version to 11 (S12
 * requires a version-11 predecessor), like the empty S10 rung. The fail
 * points keep their numbers and abort an empty stage. Version 12+ fails
 * closed. */
#define NODUS_V2_SCHEMA_VERSION_S11  11u

typedef enum {
    V2S11MIG_FAIL_NONE = 0,
    V2S11MIG_FAIL_AFTER_BEGIN,      /* after BEGIN, before any DDL        */
    V2S11MIG_FAIL_AFTER_REVALIDATE, /* in-txn version re-read passed      */
    V2S11MIG_FAIL_AFTER_TABLES,     /* empty stage (table deleted in P4)  */
    V2S11MIG_FAIL_AFTER_VERIFY,     /* schema-shape verification passed   */
    V2S11MIG_FAIL_BEFORE_COMMIT     /* user_version written, pre-COMMIT   */
} nodus_v2s11_mig_fail_t;

/** Atomic O15E migration. Versions below 10 run the S9+S10 chain
 *  first, then 10 → 11 atomically with the in-transaction
 *  revalidation. @return 0 migrated or already at 11 (idempotent);
 *  -1 failure. */
int nodus_witness_db_migrate_v2s11(nodus_witness_t *w);

/** Test variant: deterministic abort inside the 10 → 11 transaction. */
int nodus_witness_db_migrate_v2s11_ex(nodus_witness_t *w,
                                      nodus_v2s11_mig_fail_t fail_at);

/* ── S12 migration (O15F Task 4): per-block canonical claim bytes ─────
 *
 * Adds TWO tables recording every committed block's applied claims:
 *
 *   v2_claim_bytes   the canonical dna_claim_encode WIRE bytes of every
 *                    claim the apply engine commits from S12 onward,
 *                    written inside the block's ONE apply transaction
 *                    (apply.c phase 12c) in block claim order — the byte
 *                    material a peer needs to re-verify and re-apply the
 *                    claim (the SAME canonical bytes admission verified).
 *   v2_claim_counts  one row per COMMITTED block (claims or not) carrying
 *                    the block's claim count. The count row is what lets a
 *                    serving seam distinguish "this block had zero claims"
 *                    from "this height predates S12" — the latter fails
 *                    closed (no row), the former serves an empty claim set.
 *
 * Purely ADDITIVE — no table is dropped or rebuilt, so there is no
 * populated-data refusal. Blocks committed BEFORE this migration have no
 * rows here and CANNOT be backfilled (the engine never persisted their
 * claim input bytes — apply.h labels claim reconstruction "a sync concern
 * ... deliberately out of scope"); serving such heights FAILS CLOSED.
 * Version 13+ fails closed. */
#define NODUS_V2_SCHEMA_VERSION_S12  12u

typedef enum {
    V2S12MIG_FAIL_NONE = 0,
    V2S12MIG_FAIL_AFTER_BEGIN,      /* after BEGIN, before any DDL        */
    V2S12MIG_FAIL_AFTER_REVALIDATE, /* in-txn version re-read passed      */
    V2S12MIG_FAIL_AFTER_TABLES,     /* both claim tables created          */
    V2S12MIG_FAIL_AFTER_VERIFY,     /* schema-shape verification passed   */
    V2S12MIG_FAIL_BEFORE_COMMIT     /* user_version written, pre-COMMIT   */
} nodus_v2s12_mig_fail_t;

/** Atomic O15F migration. Versions below 11 run the S9+S10+S11 chain
 *  first, then 11 → 12 atomically with the in-transaction
 *  revalidation. @return 0 migrated or already at 12 (idempotent);
 *  -1 failure (full rollback of the running stage) — including an
 *  UNKNOWN user_version (13+): fail closed. */
int nodus_witness_db_migrate_v2s12(nodus_witness_t *w);

/** Test variant: deterministic abort inside the 11 → 12 transaction. */
int nodus_witness_db_migrate_v2s12_ex(nodus_witness_t *w,
                                      nodus_v2s12_mig_fail_t fail_at);

/* ── S13 migration (T3 wave 1): Tendermint WAL, state row, commit cert ─
 *
 * Adds the persistence the Tendermint host will need, and NOTHING that
 * runs today — no live path reads or writes any of it in this wave.
 *
 *   tm_wal      the consensus write-ahead log: one row per own/received
 *               message, timeout and height close, keyed
 *               (protocol_id, height, seq). `bytes` is
 *               SHA3-512(payload) ‖ payload, so a flipped bit on disk is
 *               detected and HALTS a replay instead of feeding the core
 *               a message nobody signed (D-15 rev 4 (1)).
 *   tm_state    one row per protocol_id carrying the validator set the
 *               node is running a height with (same digest framing).
 *   v2_blocks   gains `commit_cert BLOB` — the CANONICAL certificate of
 *               height h, written when h+1 commits, beside the existing
 *               `qc` column which keeps the node-local SEEN certificate
 *               (D-17 rev 3; the two are deliberately kept apart).
 *
 * NAMING: D-17 rev 3 named that column `v2_blocks.commit`. In the SQLite
 * the tree links (3.44.4) `ADD COLUMN commit BLOB` is a syntax error —
 * COMMIT is a reserved word the parser does not fall back to an
 * identifier — and the quoted form would demand quoting in every future
 * statement. The column is `commit_cert`; the meaning is unchanged, no
 * wire byte moves, and the deviation is recorded in the T3 host design
 * doc §0 (Atlas D-17 rev 4 proposes the rename).
 *
 * Purely ADDITIVE — two new tables and one nullable column, nothing
 * dropped or rebuilt, so there is no populated-data refusal: existing
 * rows keep every value they had and `commit_cert` reads NULL until a
 * later block writes it. Version 14+ fails closed. */
#define NODUS_V2_SCHEMA_VERSION_S13  13u

typedef enum {
    V2S13MIG_FAIL_NONE = 0,
    V2S13MIG_FAIL_AFTER_BEGIN,      /* after BEGIN, before any DDL        */
    V2S13MIG_FAIL_AFTER_REVALIDATE, /* in-txn version re-read passed      */
    V2S13MIG_FAIL_AFTER_TABLES,     /* both tables + the column exist     */
    V2S13MIG_FAIL_AFTER_VERIFY,     /* schema-shape verification passed   */
    V2S13MIG_FAIL_BEFORE_COMMIT     /* user_version written, pre-COMMIT   */
} nodus_v2s13_mig_fail_t;

/** Atomic T3 wave-1 migration. Versions below 12 run the S9…S12 chain
 *  first, then 12 → 13 atomically with the in-transaction revalidation.
 *  @return 0 migrated or already at 13 (idempotent); -1 failure (full
 *  rollback of the running stage) — including an UNKNOWN user_version
 *  (14+): fail closed. */
int nodus_witness_db_migrate_v2s13(nodus_witness_t *w);

/** Test variant: deterministic abort inside the 12 → 13 transaction. */
int nodus_witness_db_migrate_v2s13_ex(nodus_witness_t *w,
                                      nodus_v2s13_mig_fail_t fail_at);

/* ── S14 migration (FLEET-TM-R3 W1): the Comet stores, D-17 rev 5 ────
 *
 * The cometbft @709fd12b port keeps its state the way the reference
 * does — `dbm.DB` key/value stores (store/store.go, state/store.go) —
 * so the Comet stores become (key BLOB PRIMARY KEY,
 * value BLOB NOT NULL) tables whose keys are the reference's own byte
 * strings and whose values are the proto messages the reference
 * marshals (D-17 rev 5, operator ruling 2026-09-11; rev 6 APPROVED
 * 2026-09-14 adds `cmt_wal_sync`, the FlushAndSync barrier — see below):
 *
 *   cmt_blockstore  store/store.go — `H:<h>` BlockMeta, `P:<h>:<i>`
 *                   Part, `C:<h>` Commit, `SC:<h>` seen Commit,
 *                   `EC:<h>` ExtendedCommit, `BH:<hex>` height,
 *                   `blockStore` BlockStoreState.
 *   cmt_state       state/store.go — `stateKey` State,
 *                   `validatorsKey:<h>`, `consensusParamsKey:<h>`,
 *                   `abciResponsesKey:<h>`, `lastABCIResponseKey`,
 *                   `offlineStateSyncHeightKey`.
 *   cmt_wal         S13's `tm_wal` row shape (D-15 rev 5) under the
 *                   cmt_ name — the consensus write-ahead log.
 *   cmt_wal_sync    (protocol_id INTEGER PRIMARY KEY, n INTEGER NOT
 *                   NULL) — NOT a store. It is the only way a SQLite
 *                   connection can be made to fsync on demand: D-15
 *                   rev 5 (4) routes the WAL's `Write` class through the
 *                   NORMAL connection and makes `FlushAndSync` a HOST
 *                   OBLIGATION whose mechanism is R3's under D-13, and
 *                   an empty transaction commits nothing and syncs
 *                   nothing (measured). Bumping this one row on the
 *                   `synchronous=FULL` connection is a real commit, so
 *                   it fdatasyncs the shared `-wal` file and every row
 *                   the NORMAL connection appended to it before that
 *                   moment becomes durable with it. Never read by
 *                   consensus, in no hash.
 *   cmt_light       reserved for the light-client store (R3-L);
 *                   created empty here so the schema version names it.
 *
 * DROPPED: `tm_wal` and `tm_state` (S13's — never reached a live
 * chain: no live path ever wrote them, and D-17 rev 5 supersedes the
 * `tm_state` sentence of D-15), and v2_blocks' `header`, `qc`,
 * `commit_cert` — those three carried the OLD consensus's header,
 * seen-certificate and canonical certificate; under Comet the header
 * lives in BlockMeta (`H:<h>`), the seen commit in `SC:<h>` and the
 * canonical commit in `C:<h>` (D-17 rev 5). Dropping is safe because
 * nothing written by this build under those columns is consensus
 * state anyone else agrees on: the chain is devnet, a consensus change
 * deploys as stop-all + wipe, and the S13 tables were empty by
 * construction. DROP COLUMN needs SQLite ≥ 3.35.0 — enforced by the
 * guard below (`NODUS_V2_S14_SQLITE_MIN_VERSION`), not by this comment;
 * the tree links 3.40.1 (`SQLite3_LIBRARY` in the nodus build cache),
 * measured on it.
 *
 * REACHABILITY (W1): the LIVE path still runs the S12 migration
 * (nodus_witness_v2_join.c, nodus_witness_v2_gen.c) and the schema
 * gates accept S10-S12 only; the S13 and S14 rungs are reachable ONLY
 * from the unit tests (`test_v2_schema.c`, `test_cmt_host.c`) until
 * R3-C1 flips the live path together with the apply/produce rewrite.
 * Version 15+ fails closed. */
#define NODUS_V2_SCHEMA_VERSION_S14  14u

/** The LINKED SQLite library must be at least this
 *  (`sqlite3_libversion_number()` form, MAJOR*1000000 + MINOR*1000 +
 *  PATCH): `ALTER TABLE … DROP COLUMN`, which the S14 rung issues three
 *  times, was added in SQLite 3.35.0 (2021-03-12, per SQLite's
 *  changelog); an older library reports it as a syntax error and the
 *  rung would roll back to -1 with a generic message. The S14 migration
 *  checks this FIRST — before the S13 chain, before BEGIN — and fails
 *  closed with the linked version in the log, so nothing is written by
 *  a library that cannot finish the rung. The check is against the
 *  run-time library, not the compile-time header: those can differ. */
#define NODUS_V2_S14_SQLITE_MIN_VERSION  3035000

typedef enum {
    V2S14MIG_FAIL_NONE = 0,
    V2S14MIG_FAIL_AFTER_BEGIN,      /* after BEGIN, before any DDL        */
    V2S14MIG_FAIL_AFTER_REVALIDATE, /* in-txn version re-read passed      */
    V2S14MIG_FAIL_AFTER_TABLES,     /* five tables created, drops done    */
    V2S14MIG_FAIL_AFTER_VERIFY,     /* schema-shape verification passed   */
    V2S14MIG_FAIL_BEFORE_COMMIT     /* user_version written, pre-COMMIT   */
} nodus_v2s14_mig_fail_t;

/** Atomic R3-W1 migration. Versions below 13 run the S9…S13 chain
 *  first, then 13 → 14 atomically with the in-transaction revalidation.
 *  @return 0 migrated or already at 14 (idempotent); -1 failure (full
 *  rollback of the running stage) — including an UNKNOWN user_version
 *  (15+): fail closed — and -1 BEFORE ANY WRITE when the linked SQLite
 *  is below `NODUS_V2_S14_SQLITE_MIN_VERSION` (DROP COLUMN), whatever
 *  the database's version. */
int nodus_witness_db_migrate_v2s14(nodus_witness_t *w);

/** Test variant: deterministic abort inside the 13 → 14 transaction. */
int nodus_witness_db_migrate_v2s14_ex(nodus_witness_t *w,
                                      nodus_v2s14_mig_fail_t fail_at);

/* ── S15 migration: tokenomics-v3 P1 (Q2, "clean path") ───────────────
 *
 * Two independent shape changes, one rung:
 *
 *   1. `v2_attendance(voter_id BLOB PRIMARY KEY, signed_count INTEGER
 *      NOT NULL, last_signed_height INTEGER NOT NULL)` and
 *      `v2_attendance_epoch(epoch_start INTEGER PRIMARY KEY, digest BLOB
 *      NOT NULL)` are CREATED. `voter_id` is 32 bytes = SHA3-512(pubkey)
 *      [0..31] = the cometbft address (vset_wire.h:121). Neither table
 *      is a leg of any root by itself — `v2_attendance_epoch` enters
 *      `system_state_root` only through the `attendance_root` leg
 *      (shared/dnac/ledger_roots_v2.c), computed from its COMMITTED
 *      rows, never from `v2_attendance` directly.
 *   2. `validators.last_signed_block` and
 *      `validators.signed_blocks_this_epoch` are DROPPED, when present
 *      (`PRAGMA table_info` checked first — a database that somehow
 *      reached S14 without ever having those columns, e.g. a future
 *      from-scratch fixture, is not asked to drop what it does not
 *      have). SQLite ≥ 3.35 is ALREADY required by S14
 *      (`NODUS_V2_S14_SQLITE_MIN_VERSION`) for its own three DROP
 *      COLUMNs, so this rung adds no new library requirement.
 *
 * Together: every S15 database ends at ONE validators shape (13 mutable
 * columns, `nodus_witness_validator.c`), whether it was created fresh at
 * S15 or migrated up from a chain born before this change.
 */
#define NODUS_V2_SCHEMA_VERSION_S15  15u

typedef enum {
    V2S15MIG_FAIL_NONE = 0,
    V2S15MIG_FAIL_AFTER_BEGIN,      /* after BEGIN, before any DDL        */
    V2S15MIG_FAIL_AFTER_REVALIDATE, /* in-txn version re-read passed      */
    V2S15MIG_FAIL_AFTER_TABLES,     /* attendance tables created, columns
                                     * dropped                            */
    V2S15MIG_FAIL_AFTER_VERIFY,     /* schema-shape verification passed   */
    V2S15MIG_FAIL_BEFORE_COMMIT     /* user_version written, pre-COMMIT   */
} nodus_v2s15_mig_fail_t;

/** Atomic S15 migration. Versions below 14 run the S9…S14 chain first,
 *  then 14 → 15 atomically with the in-transaction revalidation.
 *  @return 0 migrated or already at 15 (idempotent); -1 failure (full
 *  rollback of the running stage) — including an UNKNOWN user_version
 *  (16+): fail closed. */
int nodus_witness_db_migrate_v2s15(nodus_witness_t *w);

/** Test variant: deterministic abort inside the 14 → 15 transaction. */
int nodus_witness_db_migrate_v2s15_ex(nodus_witness_t *w,
                                      nodus_v2s15_mig_fail_t fail_at);

/* ── S16 migration: tokenomics-v3 P2 (rewards, fees, the reward pool) ──
 *
 * Three shape changes, one rung (design §7 P2-8):
 *
 *   1. `supply_tracking.reward_pool INTEGER NOT NULL DEFAULT 0` is ADDED
 *      when absent (`PRAGMA table_info` checked first — every DB this
 *      build created already has it from WITNESS_DB_SCHEMA and the
 *      every-open v18 leg, nodus_witness_db.c; the rung is not asked to
 *      add what is there). The supply leaf of core_state_root commits it
 *      ("NDS.SUPPLY.v2", shared/dnac/ledger_roots_v2.h).
 *   2. `v2_reward_accrual(owner_fp BLOB PRIMARY KEY, amount INTEGER NOT
 *      NULL)` is CREATED — the per-recipient accrual, a leg of
 *      core_state_root (accrual_root).
 *   3. `v2_balance_copy(epoch_start INTEGER NOT NULL, validator_fp BLOB
 *      NOT NULL, owner_fp BLOB NOT NULL, amount INTEGER NOT NULL,
 *      kind INTEGER NOT NULL (0 bond, 1 delegation — final wipe W-B),
 *      PRIMARY KEY (epoch_start, validator_fp, owner_fp, kind))` is CREATED —
 *      the frozen per-boundary balance copy, OUT of every root.
 *
 * All three also live in the base schema (nodus_witness.c) so every
 * chain DB has them from its first open at any rung; this rung's
 * CREATE TABLE IF NOT EXISTS / conditional ALTER is the path for a DB an
 * OLDER build created, and its shape verification is unconditional.
 * S16 is the ONE rung the cometbft lane accepts from this change on
 * (every S15 gate moved to S16).
 */
#define NODUS_V2_SCHEMA_VERSION_S16  16u

typedef enum {
    V2S16MIG_FAIL_NONE = 0,
    V2S16MIG_FAIL_AFTER_BEGIN,      /* after BEGIN, before any DDL        */
    V2S16MIG_FAIL_AFTER_REVALIDATE, /* in-txn version re-read passed      */
    V2S16MIG_FAIL_AFTER_TABLES,     /* column added, two tables created   */
    V2S16MIG_FAIL_AFTER_VERIFY,     /* schema-shape verification passed   */
    V2S16MIG_FAIL_BEFORE_COMMIT     /* user_version written, pre-COMMIT   */
} nodus_v2s16_mig_fail_t;

/** Atomic S16 migration. Versions below 15 run the S9…S15 chain first,
 *  then 15 → 16 atomically with the in-transaction revalidation.
 *  @return 0 migrated or already at 16 (idempotent); -1 failure (full
 *  rollback of the running stage) — including an UNKNOWN user_version
 *  (17+): fail closed. */
int nodus_witness_db_migrate_v2s16(nodus_witness_t *w);

/** Test variant: deterministic abort inside the 15 → 16 transaction. */
int nodus_witness_db_migrate_v2s16_ex(nodus_witness_t *w,
                                      nodus_v2s16_mig_fail_t fail_at);

/* ── S17 migration: Nodus EVM — the EVM domain's state (design docs/plans/
 *    2026-10-04-nodus-evm-chain-integration-design.md rev 3 §4-§7) ─────────
 *
 * One rung, every table CREATED EMPTY:
 *
 *   evm_accounts   (addr BLOB PK [32], nonce, balance [32 BE],
 *                   code_hash [32 keccak], code_size, code_digest [64
 *                   SHA3-512], storage_count, storage_root [64]) — one
 *                   row per existing EVM account; the account-trie leaf
 *                   is derived from it (design §6 substitution 5).
 *   evm_slots      (addr, slot, value [32]) PK (addr, slot) — non-zero
 *                   storage only (zero = no row).
 *   evm_code       (digest [64], chunk, bytes ≤ 8 192) PK (digest, chunk)
 *                   — contract code, shared by digest.
 *   evm_code_refs  (digest PK, refs, code_size) — the reference count
 *                   that keeps a shared code alive.
 *   evm_tickets    (ticket_id PK [64], amount_raw, dest_fp [64]).
 *   evm_meta       (id PK = 1, wei_live, wei_tickets, wei_lost [32 BE
 *                   each], account_trie_root, tickets_root [64 each]) —
 *                   one row, created by the EVM runtime's state_init at
 *                   activation, not by this rung. (The activation package
 *                   removed the C1 `reserve_raw` mirror column: the
 *                   reserve is CORE state, below.)
 *   v2_evm_reserve (id PK = 1, reserve_raw >= 0) — the CORE EVM RESERVE
 *                   bucket (design §5): ONE row, written (1, 0) by THIS
 *                   rung, moved only by the EVM generation's CORE EVMFUND
 *                   (CORE adapter supply selector 4). No generation-1/2
 *                   root, invariant or hook reads it, so its existence
 *                   moves nothing on a chain that has not voted the EVM
 *                   generation in.
 *   evm_trie_nodes (digest PK [64], rlp) — the SHA3-512 MPT node store.
 *   evm_receipts   (intent_id PK [64], global_height, item_index,
 *                   receipt, digest [64]) and
 *   evm_logs       (intent_id, log_index PK, global_height, addr, topics,
 *                   data) — the NODE-LOCAL receipt/log index (design §7):
 *                   no root reads them.
 *
 * REACHABILITY (Nodus EVM activation package): S17 is THE LIVE RUNG. Every
 * builder migrates to it (join, bundle, the genesis derivation), and an
 * S16 version-3 chain DB is migrated in place at OPEN
 * (nodus_witness.c witness_post_open_gate, before the S7 startup check)
 * — every table above is created empty and the reserve row is (1, 0), so
 * no root, invariant or block verdict of a chain that has not voted the
 * EVM generation in moves. The cometbft apply gate keeps accepting 16 or
 * 17 (a node opened by an older build mid-upgrade is still S16 until its
 * next open); every other gate (preflight, pools, the genesis gate)
 * accepts 17 — the one-rung precedent of S15 -> S16. (HF-6 sub-slice 3a:
 * S18 below is now the live rung; S17 stays accepted wherever 17 was;
 * HF-7 P1b: S19 after it.) Version 20+ fails closed. */
#define NODUS_V2_SCHEMA_VERSION_S17  17u

typedef enum {
    V2S17MIG_FAIL_NONE = 0,
    V2S17MIG_FAIL_AFTER_BEGIN,      /* after BEGIN, before any DDL        */
    V2S17MIG_FAIL_AFTER_REVALIDATE, /* in-txn version re-read passed      */
    V2S17MIG_FAIL_AFTER_TABLES,     /* the EVM tables created             */
    V2S17MIG_FAIL_AFTER_VERIFY,     /* schema-shape verification passed   */
    V2S17MIG_FAIL_BEFORE_COMMIT     /* user_version written, pre-COMMIT   */
} nodus_v2s17_mig_fail_t;

/** Atomic S17 migration. Versions below 16 run the S9…S16 chain first,
 *  then 16 → 17 atomically with the in-transaction revalidation.
 *  @return 0 migrated or already at 17 (idempotent); -1 failure (full
 *  rollback of the running stage) — including an UNKNOWN user_version
 *  (18+): fail closed. */
int nodus_witness_db_migrate_v2s17(nodus_witness_t *w);

/** Test variant: deterministic abort inside the 16 → 17 transaction. */
int nodus_witness_db_migrate_v2s17_ex(nodus_witness_t *w,
                                      nodus_v2s17_mig_fail_t fail_at);

/* ── S17 — the §18 evm_logs scan indexes (Nodus EVM red-team 1 F4) ─────────
 *
 *   evm_receipts_by_pos  evm_receipts(global_height, item_index)
 *   evm_logs_by_addr     evm_logs(addr, global_height, intent_id,
 *                                 log_index)
 *
 * NODE-LOCAL (design §7: no root, vote or block verdict reads the receipt
 * / log index). The S17 DDL creates them on every new S17 database; a
 * database that reached S17 before they existed gets them from the
 * at-open ensure step below — indexes only, NEVER a table, column, row or
 * user_version change. (The first S17 index, evm_logs_by_height, stays:
 * dropping it would be a shape change; the cursor scan does not read it.)
 */

/** Create the two scan indexes on a database AT S17 OR S18 when they are
 *  absent (one BEGIN IMMEDIATE, the version re-read inside it). Any other
 *  version: nothing (0). Called at open (nodus_witness.c, after the
 *  at-open rung). HF-6 sub-slice 3a widened the version check from S17
 *  to {S17, S18}: the at-open rung now climbs every chain database to
 *  S18 BEFORE this step runs, and S18 only adds v2_validator_roles — a
 *  database that reached S17 before the indexes existed would otherwise
 *  arrive here at S18 and never get them. HF-7 P1b widened it again to
 *  {S17, S18, S19} for the same reason: the at-open rung now climbs to
 *  S19 first (S19 = S18 + v2_replay, its index and one column).
 *  @return 0 present / created / not S17, S18 or S19; -1 fault, or an
 *  index of the same name with other key columns (refused, rolled
 *  back). */
int nodus_witness_db_ensure_v2s17_indexes(nodus_witness_t *w);

/* ── S18 migration: HF-6 sub-slice 3a — the validator-role side table
 *    (design docs/plans/2026-10-03-hf5-validator-owner-stake-design.md
 *    rev 6 §1.2, §6.3, §7; plan tasks/hf6-slice3-plan.md §1, decision D1
 *    option (i)) ─────────────────────────────────────────────────────────
 *
 * One rung, one table CREATED EMPTY:
 *
 *   v2_validator_roles (validator_id BLOB PRIMARY KEY [64],
 *                       owner_fp BLOB NOT NULL [64],
 *                       pending_consensus_pubkey BLOB NOT NULL [2592],
 *                       consensus_key_effective_epoch INTEGER NOT NULL)
 *
 * The three HF-6 validator fields that `validators` does not carry. Under
 * the HF-6 generation `validators.pubkey_hash` holds the validator_id (the
 * keys are re-valued in place at the activation edge, sub-slice 3b) and
 * this table is joined on `validator_id = validators.pubkey_hash`.
 * WHY A SIDE TABLE AND NOT NEW COLUMNS: `validators` is one of the six
 * genesis-bundle tables (nodus_witness_v2_bundle.c), and a joiner refuses
 * the stored bundle unless the table's column count equals the bundle's
 * (`apply_table`). A column added there would make every future joiner
 * refuse the live testnet's genesis bundle.
 *
 * INERT: no writer exists before the HF-6 activation edge (3b), and no
 * root, invariant or verdict reads the table, so a chain's roots do not
 * move. It is not a bundle table, so joins are unaffected. It also lives
 * in the base schema (nodus_witness.c), byte-identical; this rung's
 * CREATE TABLE IF NOT EXISTS is its own statement of the shape, verified
 * unconditionally.
 *
 * HF-6 slice 4 (design rev 6 §4) adds a SECOND table to this same
 * unreleased rung (S18 existed on branch hf6 only then; S19 is HF-7's,
 * below):
 *
 *   v2_consensus_keys (consensus_pk_hash BLOB PRIMARY KEY [64],
 *                      validator_id BLOB NOT NULL [64],
 *                      role INTEGER NOT NULL)
 *
 * the ONE consensus-key reservation table: consensus_pk_hash =
 * SHA3-512(consensus pubkey), untagged; role always 1 (the slice-6
 * pending role 2 went with ROTATE — khan decision docs/plans/decisions/
 * 2026-10-13-kurultay-18-summary.md items 1 and 4). A key appears at most
 * once. PERMANENT and append-only: its content is exactly one row per
 * validators row of ANY status, UNSTAKED included (key =
 * SHA3-512(validators.pubkey), value = its pubkey_hash = validator_id),
 * never released — so it derives from rooted state (the validators rows)
 * alone; full rule and writers: nodus_witness_validator.h. No root reads
 * it;
 * every generation-4 boundary compares it with the derivation, log-only
 * (nodus_witness_v2_keyres_diff). Not a bundle table. A database
 * already at 18 before this change gets the table from the base schema's
 * CREATE TABLE IF NOT EXISTS at open (this rung is a no-op at 18 and does
 * not re-verify its shape there).
 *
 * REACHABILITY: S18 is THE LIVE RUNG. Every builder migrates to it (join,
 * bundle, the genesis derivation) and an S16 or S17 version-3 chain DB is
 * migrated in place at OPEN (nodus_witness.c). Every gate that accepted
 * 17 also accepts 18 (S18 = S17 + one empty table). The previous binary
 * does not accept version 18 (its block-apply gate takes 16 or 17 only
 * and FAULTs; its migration ladder fails closed above 17), so a rollback
 * needs the pre-S18 copy of the data directory. Version 19+ fails
 * closed. (HF-7 P1b: S19 below is now the live rung; every gate that
 * accepts 18 also accepts 19.) */
#define NODUS_V2_SCHEMA_VERSION_S18  18u

typedef enum {
    V2S18MIG_FAIL_NONE = 0,
    V2S18MIG_FAIL_AFTER_BEGIN,      /* after BEGIN, before any DDL        */
    V2S18MIG_FAIL_AFTER_REVALIDATE, /* in-txn version re-read passed      */
    V2S18MIG_FAIL_AFTER_TABLES,     /* v2_validator_roles and
                                     * v2_consensus_keys created         */
    V2S18MIG_FAIL_AFTER_VERIFY,     /* schema-shape verification passed   */
    V2S18MIG_FAIL_BEFORE_COMMIT     /* user_version written, pre-COMMIT   */
} nodus_v2s18_mig_fail_t;

/** Atomic S18 migration. Versions below 17 run the S9…S17 chain first,
 *  then 17 → 18 atomically with the in-transaction revalidation.
 *  @return 0 migrated or already at 18 (idempotent); -1 failure (full
 *  rollback of the running stage) — including an UNKNOWN user_version
 *  (19+): fail closed. */
int nodus_witness_db_migrate_v2s18(nodus_witness_t *w);

/** Test variant: deterministic abort inside the 17 → 18 transaction. */
int nodus_witness_db_migrate_v2s18_ex(nodus_witness_t *w,
                                      nodus_v2s18_mig_fail_t fail_at);

/* ── S19 migration: HF-7 P1b — the rooted replay relation and the
 *    head-authoritative update hash (design docs/plans/2026-09-11-nodus-
 *    ledger-snapshot-design.md §10.2 item 4, §10.9, §10.11 decision D;
 *    Kurultay #27 summary docs/plans/decisions/2026-10-20-kurultay-27-
 *    hf7-p1-summary.md items 3, 6) ───────────────────────────────────────
 *
 * One rung, one table CREATED EMPTY, one index and one column:
 *
 *   v2_replay (tx_id BLOB NOT NULL PRIMARY KEY, length 64,
 *              intent_id BLOB NOT NULL UNIQUE, length 64,
 *              expiry_height INTEGER NOT NULL, >= 1)
 *   v2_replay_by_expiry  v2_replay(expiry_height)   — the prune's index
 *   v2_domain_heads.last_upd_hash BLOB              — nullable, NULL on
 *                                                     every existing row
 *
 * expiry_height is an INTEGER (khan decision D, 2026-10-20): every STORED
 * row is bounded by the HF-7 block rule (e <= H + 720), far inside the
 * int64 range; the replay root function takes the u64 value. The CHECKs
 * pin one storage class per column (typeof) as the base-schema tables of
 * nodus_witness.h do, so an expiry stored as anything but an integer
 * cannot pass the range check and silently escape the `expiry_height <=
 * H` prune.
 *
 * INERT: nothing writes or reads any of it in this build — the writers
 * (the applied item's savepoint, the prune, the head column at the HF-7
 * edge) and the readers (the replay guards, replay_root, the head's
 * previous-update read) arrive with HF-7 P1c. No root, invariant or
 * verdict moves. Neither table is a genesis-bundle table
 * (nodus_witness_v2_bundle.c BUNDLE_TABLES), so a joiner's column-count
 * check is unaffected. Unlike S18 the new table is NOT in the base schema
 * (nodus_witness.c): nothing needs it before the at-open rung has run,
 * and the column cannot live there (v2_domain_heads is the S5 rung's
 * table). The shape is verified unconditionally inside the rung: the
 * table's stored definition (types and CHECKs included) must equal what
 * this build's SQLite stores for the same statement, the index must cover
 * exactly expiry_height, and v2_domain_heads must be the S5 shape with
 * last_upd_hash (BLOB, nullable, no default) appended.
 *
 * REACHABILITY: S19 is THE LIVE RUNG. Every builder migrates to it (join,
 * bundle, the genesis derivation) and an S16, S17 or S18 version-3 chain
 * DB is migrated in place at OPEN (nodus_witness.c). Every gate that
 * accepted 18 also accepts 19 (S19 = S18 + one empty table, its index and
 * one nullable column), so a node migrated at open still replays every
 * historical fork (the EVM edge, the HF-6 edge, the lane, the genesis).
 * The previous binary does not accept version 19 (its block-apply gate
 * takes 16, 17 or 18 and FAULTs; its ladder fails closed above 18), so a
 * rollback needs the pre-S19 copy of the data directory. Version 20+
 * fails closed. */
#define NODUS_V2_SCHEMA_VERSION_S19  19u

typedef enum {
    V2S19MIG_FAIL_NONE = 0,
    V2S19MIG_FAIL_AFTER_BEGIN,      /* after BEGIN, before any DDL        */
    V2S19MIG_FAIL_AFTER_REVALIDATE, /* in-txn version re-read passed      */
    V2S19MIG_FAIL_AFTER_TABLES,     /* v2_replay, its index and
                                     * v2_domain_heads.last_upd_hash made */
    V2S19MIG_FAIL_AFTER_VERIFY,     /* schema-shape verification passed   */
    V2S19MIG_FAIL_BEFORE_COMMIT     /* user_version written, pre-COMMIT   */
} nodus_v2s19_mig_fail_t;

/** Atomic S19 migration. Versions below 18 run the S9…S18 chain first,
 *  then 18 → 19 atomically with the in-transaction revalidation.
 *  @return 0 migrated or already at 19 (idempotent); -1 failure (full
 *  rollback of the running stage) — including an UNKNOWN user_version
 *  (20+): fail closed. */
int nodus_witness_db_migrate_v2s19(nodus_witness_t *w);

/** Test variant: deterministic abort inside the 18 → 19 transaction. */
int nodus_witness_db_migrate_v2s19_ex(nodus_witness_t *w,
                                      nodus_v2s19_mig_fail_t fail_at);

/* ── S20 migration: HF-9 — the supply running totals (plan docs/plans/
 *    approved/2026-11-04-hf9.md §9.1, §5.5; decisions D8, D27) ──────────
 *
 * ONE rung. This package (WP1) creates the supply tables and triggers;
 * the later HF-9 packages add their tables to this same rung before any
 * release (plan §5.5: "S20 = S19 + the tables of §5.1, §8.4, §9.1 +
 * triggers + indexes"):
 *
 *   v2_supply_totals (token_id BLOB NOT NULL PRIMARY KEY,
 *                     utxo_total INTEGER NOT NULL)
 *       Σ utxo_set.amount per token_id, kept by three triggers on
 *       utxo_set (AFTER INSERT, AFTER DELETE, AFTER UPDATE OF amount,
 *       token_id). The native token is the 64-zero-byte token_id.
 *   v2_bond_total    (id INTEGER PRIMARY KEY CHECK(id = 1),
 *                     total INTEGER NOT NULL)
 *       Σ v2_storage_nodes.bond over status ACTIVE and EXITING, kept by
 *       three triggers on v2_storage_nodes (AFTER INSERT, AFTER DELETE,
 *       AFTER UPDATE OF bond, status).
 *
 * HF-9 WP1a adds to the same rung (amendment 2026-11-05 A4.1, A6; the
 * operator's "fihristekle."; consensus-inert: the guard's verdict is
 * unchanged):
 *
 *   index idx_utxo_foreign ON utxo_set(domain_id) WHERE domain_id != 1
 *       the partial index that holds only the rows of another domain
 *       (normally empty); it serves the ownership guard of
 *       nodus_rt_core_invariant, `SELECT COUNT(*) FROM utxo_set WHERE
 *       domain_id != 1`, from an empty B-tree instead of a scan of every
 *       coin. Created inside the rung and verified there with the whole
 *       stored text; re-created IF NOT EXISTS at every open
 *       (nodus_witness_db_s20_reseed); an index of the same name with
 *       another definition is NOT refused at open (DF-11).
 *
 * HF-9 WP2 adds to the same rung (plan §5.1, §5.2, §5.5; consensus-inert
 * until generation 6):
 *
 *   v2_trie_nodes (digest BLOB NOT NULL PRIMARY KEY, rlp BLOB NOT NULL)
 *   v2_trie_roots (leg INTEGER PRIMARY KEY, root BLOB NOT NULL)
 *   v2_trie_dirty (leg INTEGER NOT NULL, key NOT NULL, PRIMARY KEY(leg,
 *                  key)) — the primary keys written in the block
 *   v2_trie_state (id = 1, capture INTEGER NOT NULL CHECK(capture IN
 *                  (0, 1))) — the consensus capture flag, row (1, 0)
 *   v2_trie_shadow_state (id = 1, status INTEGER) — no row; the shadow
 *                  package's
 *   index v2_storage_nodes_by_status ON v2_storage_nodes(status, node_fp)
 *   24 triggers v2_trie_l<leg>_<ins|del|upd> (legs 1..8: utxo_set,
 *   tokens, v2_claims_spent, v2_names, v2_storage_nodes,
 *   v2_storage_segments, validator_set_snapshots, v2_attendance_epoch),
 *   each gated by WHEN (SELECT capture FROM v2_trie_state WHERE id = 1) =
 *   1, recording the OLD / NEW primary key in v2_trie_dirty. With capture
 *   0 (every generation this build has) they write nothing.
 *
 * HF-9 WP4 adds to the same rung (plan §8.4, §8.7, AD-6; inert until the
 * generation-6 edge writes them):
 *
 *   the CAPACITY REBUILD of v2_storage_sets (member_count 0..1024) and
 *   v2_storage_reports (bitmap <= 128 bytes): rows copied aside, DROP, the
 *   S20 statement (NODUS_V2_STSETS_DDL_S20 / NODUS_V2_STREPS_DDL_S20),
 *   rows copied back, all inside the rung's transaction (precedent: the S5
 *   rebuild of utxo_set). The per-open byte-for-byte shape check
 *   (nodus_witness.c) runs BEFORE the rung, so it expects the historical
 *   text below S20 and the S20 text from S20; generation <= 5 limits
 *   (256 / 32) stay enforced in code.
 *   v2_storage_assign (k, node_fp, score, from_h, to_h) + indexes
 *     v2_storage_assign_cur ON (k) WHERE to_h IS NULL and
 *     v2_storage_assign_by_node ON (node_fp, k)
 *   v2_storage_assign_basis (node_fp), v2_storage_assign_state (id = 1,
 *   copies, boundary), v2_storage_held (node_fp, held),
 *   v2_storage_member_epoch (epoch_start, node_fp, held_union, n_new),
 *   v2_storage_xfer_diff (node_fp, ended_x, new_x) - the one-use table of
 *   the §8.6 transition; its ROWS are cleared at B1, the table stays.
 *   Derived node state written inside the block transaction, in no root.
 *
 * Both supply tables are SEEDED from their source tables inside the migration,
 * and RE-SEEDED on every open (nodus_witness_db_s20_reseed; precedent
 * nodus/src/core/nodus_storage.c dht_hint_totals): the native row and the
 * bond row are always present after a seed, so an absent row is
 * corruption (the invariant answers -1). No generation gates them: the
 * supply check decides no proposal, root or vote.
 *
 * REACHABILITY: S20 was THE LIVE RUNG until HF-10 (S21 below). Every builder
 * migrates to it and an S16..S19 version-3 chain database was migrated in
 * place at OPEN (nodus_witness.c). Every gate that accepted 19 also accepts
 * 20. The previous binary does not accept version 20 (its gates take 16..19
 * and its ladder fails closed above 19), so a rollback needs the pre-S20
 * copy of the data directory. The S20 RUNG itself fails closed over any
 * version above 20 (HF-10 WP1: a lower rung never runs over a newer
 * schema, as the S19 rung over S20), so only fresh databases and the
 * derivation / join / bundle scratch databases call it; the at-open rung
 * calls nodus_witness_db_migrate_v2s21. */
#define NODUS_V2_SCHEMA_VERSION_S20  20u

typedef enum {
    V2S20MIG_FAIL_NONE = 0,
    V2S20MIG_FAIL_AFTER_BEGIN,      /* after BEGIN, before any DDL        */
    V2S20MIG_FAIL_AFTER_REVALIDATE, /* in-txn version re-read passed      */
    V2S20MIG_FAIL_AFTER_TABLES,     /* tables, triggers and seeds made    */
    V2S20MIG_FAIL_AFTER_VERIFY,     /* schema-shape verification passed   */
    V2S20MIG_FAIL_BEFORE_COMMIT     /* user_version written, pre-COMMIT   */
} nodus_v2s20_mig_fail_t;

/** Atomic S20 migration. Versions below 19 run the S9...S19 chain first,
 *  then 19 -> 20 atomically with the in-transaction revalidation.
 *  @return 0 migrated or already at 20 (idempotent); -1 failure (full
 *  rollback of the running stage), including an UNKNOWN user_version
 *  (21+, S21 included: the rung never runs over a newer schema): fail
 *  closed. */
int nodus_witness_db_migrate_v2s20(nodus_witness_t *w);

/** Test variant: deterministic abort inside the 19 -> 20 transaction. */
int nodus_witness_db_migrate_v2s20_ex(nodus_witness_t *w,
                                      nodus_v2s20_mig_fail_t fail_at);

/** Open-time re-seed of the supply running totals from utxo_set and
 *  v2_storage_nodes (S20 databases only; below S20 a no-op returning 0).
 *  One transaction: the old rows are deleted and the sums written again,
 *  the native row (64 zero bytes) and the bond row always included.
 *  The six supply triggers are (re)created when absent. The keyed-trie
 *  tables and the 24 dirty-capture triggers are only VERIFIED
 *  (nodus_witness_db_s20_trie_shape_ok), never recreated: a missing or
 *  altered one is -1. Must run outside any transaction.
 *  @return 0 / -1 fault (the database must not be used). */
int nodus_witness_db_s20_reseed(nodus_witness_t *w);

/** 1 = the five keyed-trie tables, the v2_storage_nodes(status, node_fp)
 *  index and all 24 dirty-capture triggers are present with the stored
 *  SQL this build generates; 0 = something is absent or altered; -1 =
 *  fault. The open-time re-seed refuses a database for a 0 (plan §5.2);
 *  later packages call it again at the activation edge and at block
 *  starts. Reads only. */
int nodus_witness_db_s20_trie_shape_ok(nodus_witness_t *w);

/** Read v2_trie_state.capture. @return 0 with *capture in {0, 1};
 *  -1 for a missing row, a stored value that is not the INTEGER 0 or 1,
 *  a second row or any read fault — never a default. */
int nodus_witness_db_s20_trie_capture(nodus_witness_t *w, int *capture);

/* ── S21 migration: HF-10 WP1 — the slashing / committed-evidence / chain-
 *    config / validator / delegation trie legs and the validator running
 *    totals (plan docs/plans/approved/2026-12-04-hf10.md §4.3, §7.2, §7.4;
 *    P-5, P-13, P-14, P-16 approved 2026-12-04) ───────────────────────────
 *
 * ONE rung, S21 = S20 + (consensus-inert until generation 7):
 *
 *   v2_slash_record (validator_id BLOB PK 64, kind, infraction_height,
 *                    evidence_block, cut_boundary, q, status, cut_source,
 *                    cut_amount) — rooted, trie leg L11 (plan §6.2). CREATED
 *                    here; its WRITER is HF-10 WP3.
 *   v2_evidence_committed (hash BLOB PK 64, height INTEGER) — rooted, trie
 *                    leg L12 (plan §5.5). CREATED here; written by WP3.
 *   v2_evidence_pending (height, hash, bytes) — node-local pool storage
 *                    (plan §5.2, DV-4), in no root, never read by apply.
 *   v2_evidence_dupkey (height, semkey, PK (height, semkey)) — node-local
 *                    keys of the duplicate-vote pairs committed blocks carried
 *                    (operator 2026-12-07, final review B-3 b): `semkey` is
 *                    the pair as `cmt_evpool_dup_key` lays it out
 *                    (length-prefixed validator address, height, round, vote
 *                    type, both block ids; no hash). Written by
 *                    `cmt_evpool_update`, pruned with the pending expiry, read
 *                    only by pool intake / gossip / the proposer's own
 *                    selection, NEVER by block validity. In no root, no trie
 *                    leg. An S21 database made before this table existed
 *                    (S21 is not deployed; it exists only on this branch)
 *                    fails the open-time shape check and is refused; there is
 *                    no migration for it.
 *   v2_trie_state_g7 (id = 1, capture) — the SECOND capture gate (plan
 *                    §4.3, P-13): written 0 by this rung, 1 only by the
 *                    HF-10 edge (nodus_witness_v2_trie_g7_edge) or a
 *                    generation >= 7 genesis.
 *   v2_trie_dirty2 (leg, k1, k2, PK (leg, k1, k2)) — the dirty table of the
 *                    two-column keys (L10 delegations: two 64-byte BLOBs;
 *                    L13 chain_config_history: two INTEGERs), no
 *                    concatenation (plan §4.3, U-10).
 *   18 triggers (3 per rooted source table: validators, v2_validator_roles,
 *                    delegations, v2_slash_record, v2_evidence_committed,
 *                    chain_config_history), gated by WHEN (SELECT capture
 *                    FROM v2_trie_state_g7 WHERE id = 1) = 1, recording the
 *                    OLD / NEW key in v2_trie_dirty (legs 9, 11, 12) or
 *                    v2_trie_dirty2 (legs 10, 13). With the gate 0 (every
 *                    generation up to 6) they write nothing.
 *   v2_validator_totals (id = 1, self_stake_total, delegated_total) — the
 *                    trigger-kept running totals of Σ validators.self_stake
 *                    and Σ validators.total_delegated (plan §7.4, P-16; the
 *                    S20 supply-totals precedent): three UNGATED triggers on
 *                    validators, seeded in the rung and RE-SEEDED on every
 *                    open of an S21 database (nodus_witness_db_s20_reseed),
 *                    read in O(1) by the supply check. The accrual sum is not
 *                    kept: v2_reward_accrual is emptied at every payday
 *                    (nodus_witness_v2_econ.c:1695), so it does not grow with
 *                    history (plan §7.4: "if it grows").
 *
 * REACHABILITY: S21 is THE LIVE RUNG. An S16..S20 version-3 chain database is
 * migrated in place at OPEN (nodus_witness.c). Every gate that accepted 20
 * also accepts 21. The previous binary does not accept version 21, so a
 * rollback needs the pre-S21 copy of the data directory. Version 22+ fails
 * closed. */
#define NODUS_V2_SCHEMA_VERSION_S21  21u

typedef enum {
    V2S21MIG_FAIL_NONE = 0,
    V2S21MIG_FAIL_AFTER_BEGIN,      /* after BEGIN, before any DDL        */
    V2S21MIG_FAIL_AFTER_REVALIDATE, /* in-txn version re-read passed      */
    V2S21MIG_FAIL_AFTER_TABLES,     /* tables, triggers and seeds made    */
    V2S21MIG_FAIL_AFTER_VERIFY,     /* schema-shape verification passed   */
    V2S21MIG_FAIL_BEFORE_COMMIT     /* user_version written, pre-COMMIT   */
} nodus_v2s21_mig_fail_t;

/** Atomic S21 migration. Versions below 20 run the S9...S20 chain first,
 *  then 20 -> 21 atomically with the in-transaction revalidation.
 *  @return 0 migrated or already at 21 (idempotent); -1 failure (full
 *  rollback of the running stage), including an UNKNOWN user_version
 *  (22+): fail closed. */
int nodus_witness_db_migrate_v2s21(nodus_witness_t *w);

/** Test variant: deterministic abort inside the 20 -> 21 transaction. */
int nodus_witness_db_migrate_v2s21_ex(nodus_witness_t *w,
                                      nodus_v2s21_mig_fail_t fail_at);

/** 1 = the seven S21 tables (v2_slash_record, v2_evidence_committed,
 *  v2_evidence_pending, v2_evidence_dupkey, v2_trie_state_g7,
 *  v2_trie_dirty2, v2_validator_totals), all 18 generation-7 dirty-capture triggers and the
 *  three running-total triggers are present with the stored SQL this build
 *  generates; 0 = something is absent or altered; -1 = fault. The open-time
 *  re-seed refuses a database for a 0; the HF-10 edge calls it before the
 *  second gate is set (plan §4.2 step 5). Reads only. */
int nodus_witness_db_s21_shape_ok(nodus_witness_t *w);

/** Read v2_trie_state_g7.capture (the second capture gate). @return 0 with
 *  *capture in {0, 1}; -1 for a missing row, a stored value that is not the
 *  INTEGER 0 or 1, a second row or any read fault — never a default. */
int nodus_witness_db_s21_trie_capture(nodus_witness_t *w, int *capture);

/* ── S22 (HF-11, plan docs/plans/approved/2026-12-09-hf11.md §2.4, §2.5
 * step 6) ───────────────────────────────────────────────────────────────
 *
 * S22 = S21 +
 *   v2_gov_proposals (pkey BLOB(12) PK = param_id u32 BE ‖ effective u64 BE,
 *                    new_value, proposal_height, nonce, proposer BLOB(64),
 *                    tx_hash BLOB(64), status IN (2, 3, 4, 5)) — the rooted
 *                    leg L14; the status column is the only one the tally
 *                    phase rewrites; idx_v2_gov_proposals_open (status,
 *                    proposal_height) serves the tally and the open-proposal
 *                    cap;
 *   v2_gov_votes     (pkey BLOB(76) PK = proposal key ‖ voter fingerprint[64],
 *                    opt IN (1, 2, 3, 4), vote_height) — the rooted leg L15;
 *   v2_trie_state_g8 (id = 1, capture) — the THIRD capture gate: written 0
 *                    by this rung, 1 only by the HF-11 edge
 *                    (nodus_witness_v2_trie_g8_edge) or a generation >= 8
 *                    genesis;
 *   6 triggers (3 per table), gated by WHEN (SELECT capture FROM
 *                    v2_trie_state_g8 WHERE id = 1) = 1, recording the OLD /
 *                    NEW pkey in v2_trie_dirty (legs 14, 15). With the gate 0
 *                    (every generation up to 7) they write nothing.
 *
 * REACHABILITY: S22 is THE LIVE RUNG. The at-open wiring calls it
 * (nodus_witness.c, the S21 -> S22 migration of the open gate, ~:1048-1072)
 * and the `ver != S21` comparers of the other modules accept S22 as well.
 * Version 23+ fails closed. */
#define NODUS_V2_SCHEMA_VERSION_S22  22u

typedef enum {
    V2S22MIG_FAIL_NONE = 0,
    V2S22MIG_FAIL_AFTER_BEGIN,      /* after BEGIN, before any DDL        */
    V2S22MIG_FAIL_AFTER_REVALIDATE, /* in-txn version re-read passed      */
    V2S22MIG_FAIL_AFTER_TABLES,     /* tables, triggers and the gate made */
    V2S22MIG_FAIL_AFTER_VERIFY,     /* schema-shape verification passed   */
    V2S22MIG_FAIL_BEFORE_COMMIT     /* user_version written, pre-COMMIT   */
} nodus_v2s22_mig_fail_t;

/** Atomic S22 migration. Versions below 21 run the S9...S21 chain first,
 *  then 21 -> 22 atomically with the in-transaction revalidation.
 *  @return 0 migrated or already at 22 (idempotent); -1 failure (full
 *  rollback of the running stage), including an UNKNOWN user_version
 *  (23+): fail closed. */
int nodus_witness_db_migrate_v2s22(nodus_witness_t *w);

/** Test variant: deterministic abort inside the 21 -> 22 transaction. */
int nodus_witness_db_migrate_v2s22_ex(nodus_witness_t *w,
                                      nodus_v2s22_mig_fail_t fail_at);

/** 1 = the S21 shape holds AND v2_gov_proposals, v2_gov_votes,
 *  v2_trie_state_g8 and the 6 generation-8 dirty-capture triggers are
 *  present with the stored SQL this build generates; 0 = something is
 *  absent or altered; -1 = fault. The HF-11 edge calls it before the third
 *  gate is set. Reads only. */
int nodus_witness_db_s22_shape_ok(nodus_witness_t *w);

/** Read v2_trie_state_g8.capture (the third capture gate). @return 0 with
 *  *capture in {0, 1}; -1 for a missing row, a stored value that is not the
 *  INTEGER 0 or 1, a second row or any read fault — never a default. */
int nodus_witness_db_s22_trie_capture(nodus_witness_t *w, int *capture);

/* ── the §18 evm_logs CURSOR SCAN (Nodus EVM red-team 1 F4) ─────────────────
 *
 * ORDER: (global_height, item_index, log_index) — the block's own order.
 * Every step walks an index in that order (no full scan, no sort):
 *   1. the next height ≥ pos.h holding a receipt (evm_receipts_by_pos) —
 *      or, with an address, a log of that address (evm_logs_by_addr);
 *   2. that height's receipts from pos.x, item order (evm_receipts_by_pos);
 *   3. each receipt's logs from pos.li, log order (the evm_logs primary
 *      key; with an address, evm_logs_by_addr — matches only);
 *   4. a MATCHING log's data, by rowid (a non-matching log's data is never
 *      loaded: the log rows select length(data)).
 * Topic filters are compared in C on the examined row (no topic index:
 * every examined row is charged, so a topic-only query is bounded by the
 * same examined-row cap — an expression index on topic0 would add a write
 * per log to block apply for a read the cap already bounds).
 *
 * WORK BOUND: every sqlite3_step is ONE EXAMINED ROW (a step answering
 * "no more rows" included). A step runs only when examined + 1 ≤
 * max_examined AND gas(examined + 1, bytes) ≤ gas_cap, where
 *   gas(e, b) = e × NODUS_EVM_RPC_GAS_PER_ROW + b × NODUS_EVM_RPC_GAS_PER_BYTE
 * and b is the reply-byte estimate of the RETURNED rows. A returned row
 * also needs the page below lim and, past the first row, the reply byte
 * budget max_bytes.
 *
 * CURSOR: pos is the first position not yet processed — every log before
 * it was examined and either returned or did not match; every unreturned
 * match is at or after it. A scan that stops before th (any bound above)
 * returns truncated = 1 and next = pos; resuming from next skips no match
 * and repeats none. A scan that reaches th returns truncated = 0.
 *
 * PURE READ of the node-local index: no write, no clock; the answer is a
 * function of the committed rows and the arguments. FAIL-CLOSED: a row
 * outside its shape (lengths, ranges, a log whose height is not its
 * receipt's) is -1, never a partial page. */
#define NODUS_EVM_RPC_GAS_PER_ROW   2100u  /* = EVM_G_COLD_STORAGE_ACCESS
                                            * (shared/evm/evm_gas.h:27):
                                            * one examined row costs one
                                            * cold storage read           */
#define NODUS_EVM_RPC_GAS_PER_BYTE  8u     /* = EVM_G_OPCODE_LOG_DATA_PER_
                                            * BYTE (evm_gas.h:126): a byte
                                            * served costs what writing it
                                            * into a log cost             */
#define NODUS_EVM_LOGS_SCAN_MAX_LIM 1000u  /* = §18 evm_logs lim cap      */
#define NODUS_EVM_LOG_POS_MAX       ((uint64_t)UINT32_MAX + 1u)
                                           /* x / li of a cursor (an index
                                            * one past the u32 range)     */
#define NODUS_EVM_LOGS_SCAN_SQL_N   6

/** The scan's statement texts (index plans pinned by test_v2_schema.c). */
extern const char *const nodus_evm_logs_scan_sql[NODUS_EVM_LOGS_SCAN_SQL_N];

typedef struct {
    uint64_t h, x, li;                 /* (height, item index, log index) */
} nodus_evm_log_pos_t;

typedef struct {
    uint64_t h, x, li;
    uint8_t  addr[32];
    uint8_t  intent_id[64];
    uint8_t  n_topics;
    uint8_t  topics[4][32];
    uint8_t *data;                     /* heap, data_len bytes            */
    size_t   data_len;
} nodus_evm_log_row_t;

typedef struct {
    nodus_evm_log_pos_t from;          /* first position examined: (fh, 0,
                                        * 0) or a cursor                  */
    uint64_t       th;                 /* last height, inclusive          */
    const uint8_t *addr;               /* 32 or NULL                      */
    const uint8_t *topic[4];           /* 32 each or NULL                 */
    uint32_t       lim;                /* 1 .. NODUS_EVM_LOGS_SCAN_MAX_LIM */
    uint64_t       max_examined;       /* examined-row cap                */
    size_t         max_bytes;          /* reply estimate past row one     */
    uint64_t       gas_cap;            /* gas(examined, bytes) ≤ this     */
} nodus_evm_logs_scan_t;

typedef struct {
    nodus_evm_log_row_t *rows;         /* heap, n of them                 */
    size_t               n;
    uint64_t             examined;     /* also on -1: the work done       */
    size_t               bytes;        /* reply estimate of rows          */
    uint64_t             gas;          /* gas(examined, bytes)            */
    int                  truncated;    /* stopped before th               */
    nodus_evm_log_pos_t  next;         /* truncated: where to resume      */
} nodus_evm_logs_page_t;

/** @return 0 (*out filled; free with nodus_witness_evm_logs_page_free) /
 *  -1 invalid arguments, a store fault or a row outside its shape (rows
 *  freed; examined / gas still report the work done). */
int nodus_witness_evm_logs_scan(nodus_witness_t *w,
                                const nodus_evm_logs_scan_t *q,
                                nodus_evm_logs_page_t *out);
void nodus_witness_evm_logs_page_free(nodus_evm_logs_page_t *p);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_V2_SCHEMA_H */
