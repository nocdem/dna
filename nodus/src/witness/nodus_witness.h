/**
 * Nodus — Witness Module (DNAC Consensus)
 *
 * All nodus nodes are automatic witnesses. Provides:
 *   - cometbft @709fd12b consensus for DNAC transaction witnessing on a
 *     version-3 chain (R3 W4 — the legacy PBFT lane this module ran
 *     before is deleted; DNAC client query handlers stay on their
 *     legacy tables per the hub/spoke boundary, unaffected by the port)
 *   - Nullifier/ledger/UTXO/block SQLite storage
 *   - DNAC client query handlers (dnac_* Tier 2 methods)
 *
 * The witness port 4004 is the ported cometbft p2p layer (fleet P2P-PORT
 * F5, nodus_witness_p2p.h): secret connections, MConnection channels
 * (consensus 0x20-0x23, mempool 0x30, genesis bundle 0x70, governance
 * approval 0x71), PEX with validator-signed ADDR records. The tier-3
 * envelope, the IDENT/roster mesh and the DHT `nodus:pk` registry are
 * deleted.
 * Single-threaded state transitions in the event loop; only the p2p
 * handshake / ADDR-record signature work runs on its worker threads.
 *
 * @file nodus_witness.h
 */

#ifndef NODUS_WITNESS_H
#define NODUS_WITNESS_H

#include "nodus/nodus_types.h"
#include "nodus/nodus_chain_config.h"  /* nodus_cc_rate_limit_table_t */
#include "protocol/nodus_tier3.h"      /* nodus_t3_cc_appr_{req,rsp}_t (0x71) */
#include "dnac/dnac.h"        /* DNAC_COMMITTEE_SIZE, DNAC_PUBKEY_SIZE */
#include <sqlite3.h>
#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Forward declarations */
struct nodus_witness_host;      /* witness/nodus_witness_host.h */
struct nodus_tcp_conn;
struct nodus_witness_p2p;

/* The node-side governance approval collection (`dnac_cc_collect`),
 * opaque — nodus_witness_chain_config.c. */
typedef struct nodus_cc_collect nodus_cc_collect_t;

/* The archive probe's runtime, opaque — nodus_witness_storage_reporter.c. */
struct nodus_stprobe_rt;
/* The archive holder's runtime, opaque — nodus_witness_storage_holder.c. */
struct nodus_sthold_rt;
/* The dnac_v3_block decoded-block cache entry, opaque —
 * nodus_witness_handlers.c. */
struct nodus_v3b_cache;

/** How long one approval collection waits for the seats it asked, from
 *  its start, in milliseconds of the MONOTONIC clock (nodus_p2p_mono_ns).
 *  The per-seat budget the CLI used when it dialed each seat itself
 *  (nodus-cli.c:1077 before this change, `nodus_client_cc_appr_send(...,
 *  5000, ...)`), kept as one total per decision
 *  2026-09-26-cc-approval-via-own-node.md (3). Tooling, not consensus:
 *  it bounds how long a CLI waits, never what any node decides. */
#define NODUS_CC_COLLECT_DEADLINE_MS  5000u

/** The joiner's p2p ID buffers (`v2_join.src` / `.excl`): a 64-hex-digit
 *  ID + NUL — CMT_P2P_ID_CAP, pinned by a _Static_assert in
 *  nodus_witness_v2_join.c (this header does not include the p2p layer). */
#define NODUS_V2_JOIN_ID_CAP        65
/** The joiner's per-join exclusion ring (decision 2026-09-27-p2p-fix-2.md
 *  (3)). ⚠ NOT GROUNDED as a number (no reference counterpart, R-P2P-5):
 *  more distinct failing peers than this only means the oldest exclusion
 *  is forgotten and that peer may be asked again — never that a peer is
 *  refused for good. */
#define NODUS_V2_JOIN_EXCLUDE_MAX   64

/* ── Witness configuration ───────────────────────────────────────── */

/** The segment directory's name bound (nodus_witness_config_t
 *  segment_dir, NUL included) and its default name under the witness
 *  data path (storage reward package B2b-2). */
#define NODUS_SEG_DIR_NAME_MAX      64
#define NODUS_SEG_DIR_DEFAULT       "segments"

typedef struct {
    /* R3 W4 — halt_auto_recover (and the halt_recovery_check it gated)
     * is deleted with the closed consensus lane: the legacy safety_halt
     * / halt_committee snapshot it read no longer exists. The recovery
     * sentinel FILE it used to arm is still checked at boot (witness.c,
     * nodus_witness_init) for the reason recorded there — a stale file
     * from an older binary must still refuse a silent boot — but nothing
     * in this tree can set safety_halt or arm a new sentinel again. */
    char     _reserved;
    /* Node-local block retention (decisions docs/plans/decisions/
     * 2026-10-03-block-pruning-7-paydays.md, 2026-10-14-role-based-
     * pruning.md; nodus_witness_role_prune.h). nodus.json
     * "retain_blocks", three meanings:
     *   absent (retain_blocks_auto true, retain_blocks 0) — AUTO: a bonded
     *     validator or a storage member keeps the last 7 paydays
     *     (NODUS_PRUNE_AUTO_RETAIN), a storage member GUARDED by its
     *     segment files; a node with no role keeps everything;
     *   0 (retain_blocks_auto false) — ARCHIVE: nothing is pruned;
     *   N > 0 — the last N blocks (the storage guard still applies).
     *     Refused at start unless greater than the chain's evidence
     *     window `max_age_num_blocks` (nodus_cmt_node_check_retain_blocks).
     * retain_blocks_auto is set only by the config loader
     * (tools/nodus_node_config.c), so a zero-initialised config is
     * ARCHIVE, as before. No consensus byte depends on either field —
     * nodes may differ. */
    int64_t  retain_blocks;
    bool     retain_blocks_auto;
    /* Storage reward package B2b-2 — the directory, UNDER the witness
     * data path, that holds this node's archive segment files
     * (nodus_witness_storage_segment.h). nodus.json "segment_dir": one
     * path component (no '/', not "." or ".."); "" (the default) =
     * NODUS_SEG_DIR_DEFAULT. Node-local; never a consensus input. */
    char     segment_dir[NODUS_SEG_DIR_NAME_MAX];
    /* HF-9 WP5 (plan docs/plans/approved/2026-11-04-hf9.md §11) - the
     * shadow run, nodus.json "hf9_shadow": "on" | "full" | "off". NODE-LOCAL
     * and never consensus (nodus_witness_v2_shadow.h). Like retain_blocks_auto
     * the loader (tools/nodus_node_config.c) sets the plan's default, ON; a
     * zero-initialised config is OFF, so nothing but the node binary runs the
     * shadow. */
    int      hf9_shadow;
    /* BUGS.md Z-39 (docs/plans/approved/2026-12-09-hf11.md §6.4) - the
     * node's 4004 mempool-gossip refusal budget, nodus.json keys
     * "gossip_refusal_budget", "gossip_addr_budget", "gossip_table_rows",
     * "gossip_work_cap", "refused_verdict_max". NODE-LOCAL SETTINGS, never
     * chain values and never a consensus input - nodes may differ. 0 =
     * that limit is disabled. The loader (tools/nodus_node_config.c) sets
     * the compiled defaults below and marks `gossip_limits_set`; a
     * zero-initialised config (tests, embedders that never ran the loader)
     * has it false and the node keeps its compiled-in defaults.
     * Applied by nodus_witness_p2p.c (lane_prepare) and
     * nodus_witness_cmt_node.c. */
    bool     gossip_limits_set;
    uint32_t gossip_offence_budget;    /* N per identity per height       */
    uint32_t gossip_addr_budget;       /* per source address per height   */
    uint32_t gossip_table_rows;        /* rows of each offender table     */
    uint64_t gossip_work_cap;          /* verifications per height        */
    uint32_t refused_verdict_max;      /* refused-item verdict entries    */
    /* HF-11 P4 (Z-34, plan docs/plans/approved/2026-12-09-hf11.md section
     * 5) - the client read service's limits (nodus_witness_read_svc.h),
     * nodus.json "read_service_readers" / "read_service_queue": reader
     * threads and job-table slots. Either 0 = the service is off and the
     * loop answers reads inline. The loader sets the compiled defaults
     * (NODUS_READ_SVC_DEFAULT_*); a zero-initialised config is OFF.
     * Node-local, never a consensus input. */
    unsigned read_service_readers;
    unsigned read_service_queue;
    /* State sync SS-1 (plan docs/plans/approved/2026-12-10-statesync.md
     * §5.0, §5.1 items 3 and 7) - the snapshot producer's node settings.
     * `snapshot_interval_epochs` I: a snapshot is produced at the epoch
     * boundaries S with (S / E) % I == 0; 0 = snapshot production OFF (the
     * zero-initialised default: a node that is not configured creates no
     * worker, opens no extra connection and writes no file).
     * `snapshot_keep`: finished snapshots kept on disk (0 is taken as 1 when
     * production is on). Node-local, never a consensus input - nodes may
     * differ. The config loader reads them (tools/nodus_node_config.c
     * :547-575, nodus.json keys of the same names); state_sync_serve /
     * state_sync_join are read at :580-590. */
    unsigned snapshot_interval_epochs;
    unsigned snapshot_keep;
    /* State sync SS-2 / SS-4 (plan §5.2, §5.4): the statesync reactor on
     * channels 0x60 / 0x61 (nodus_witness_p2p.h). BOTH default OFF; with both
     * OFF the host registers no reactor and lists no channel it does not list
     * today (its NodeInfo is byte-identical). `state_sync_serve`: serve the
     * snapshots on disk (sensible together with snapshot_interval_epochs);
     * `state_sync_join`: a pinned joiner tries a state sync before block sync
     * from genesis (nodus_witness_ss_wire.h). Node-local, never a consensus
     * input; nodus.json "state_sync_serve" / "state_sync_join" (booleans). */
    bool state_sync_serve;
    bool state_sync_join;
    /* State sync SS-R manual root (plan §4.3 items 5 and 6, K25-1: the
     * operator's own root; nodus.json "state_sync_trust_height" /
     * "state_sync_trust_hash"; the plan's `--trust-height` / `--trust-hash`
     * as node settings). `state_sync_trust_height` 0 = none (the automatic
     * root R1 is used); otherwise the 64-byte block hash at that height,
     * which the loader refuses to take alone. A manual root is also the way out of a join
     * that stopped (an attack lock or an unresolved conflict). Only read
     * with state_sync_join on. Node-local, never a consensus input. */
    uint64_t state_sync_trust_height;
    uint8_t  state_sync_trust_hash[64];
    /* The longest backwards walk of a manual root above S, in headers
     * (plan §4.3 item 6: snapshot interval x E + E); 0 = the compiled
     * default of nodus_witness_ss_wire.c. nodus.json
     * "state_sync_backwards_cap". */
    uint64_t state_sync_backwards_cap;
} nodus_witness_config_t;

/* The compiled defaults of the settings above. The refusal budget (16), the
 * per-address budget (64) and the work cap (5 000) are the operator's
 * decided values (2026-12-10, after the stagef_p2p_flood measurement: 70 376
 * signed-unbalanced items from a non-validator held the victim at exactly
 * 5 000 verifications per height, every validator signed every height, 7/7
 * identical roots). A non-validator peer is disconnected at its 17th counted
 * refusal per height, and non-validator gossip is dropped past 5 000
 * signature verifications per height. The table rows and the refused-verdict
 * bound are the plan writer's choice (one verdict entry holds up to 64 legs
 * of ~1.5 KB, so 256 entries are at most ~25 MB). */
#define NODUS_GOSSIP_OFFENCE_BUDGET_DEFAULT ((uint32_t)16)
#define NODUS_GOSSIP_ADDR_BUDGET_DEFAULT    ((uint32_t)64)
#define NODUS_GOSSIP_TABLE_ROWS_DEFAULT     ((uint32_t)256)
#define NODUS_GOSSIP_WORK_CAP_DEFAULT       ((uint64_t)5000)
#define NODUS_REFUSED_VERDICT_MAX_DEFAULT   ((uint32_t)256)

/* (HF-9 WP5: the shadow run's failure latch, `hf9_shadow_latched`, is a field
 * of nodus_witness_t below - node-local memory, never stored.) */

#define NODUS_HF9_SHADOW_OFF   0
#define NODUS_HF9_SHADOW_ON    1
#define NODUS_HF9_SHADOW_FULL  2

/* P2P-PORT F5 — nodus_witness_roster_entry_t / nodus_witness_roster_t (the
 * transport roster built from the DHT `nodus:pk` registry, ROST_R gossip
 * and IDENT) are DELETED with every writer they had: the witness port is
 * the p2p switch now, and "who is a validator" is the chain's bonded set
 * (nodus_witness_p2p.h). */

/* ── Transaction types (DNAC) ────────────────────────────────────── */

#define NODUS_W_TX_GENESIS       0
#define NODUS_W_TX_SPEND         1
#define NODUS_W_TX_BURN          2
#define NODUS_W_TX_TOKEN_CREATE  3
/* Phase 8 — stake & delegation TX types. Values MUST match
 * dnac_tx_type_t in dnac/transaction.h (DNAC_TX_STAKE .. DNAC_TX_VALIDATOR_UPDATE). */
#define NODUS_W_TX_STAKE             4
#define NODUS_W_TX_DELEGATE          5
#define NODUS_W_TX_UNSTAKE           6
#define NODUS_W_TX_UNDELEGATE        7
/* Value 8 was NODUS_W_TX_CLAIM_REWARD — removed in v0.16 reward redesign.
 * Left as a gap so VALIDATOR_UPDATE / CHAIN_CONFIG keep their wire values. */
#define NODUS_W_TX_VALIDATOR_UPDATE  9
#define NODUS_W_TX_CHAIN_CONFIG     10   /* Hard-Fork v1 parameter change */
/* Phase-C C2.2 — shielded pool TX (dual-mode V4). MUST equal
 * DNAC_TX_SHIELDED = 11 (dnac/include/dnac/dnac.h:323). Through all of C2
 * the witness admission path REJECTS this type unconditionally
 * (nodus_witness_verify.c verify_shielded_tx) — the reject→accept flip is
 * C3's first commit, atomically with the shielded apply case + state_root
 * v4 (C2 design v2 CRIT-2/G-SEC-7/G-SEC-9). */
#define NODUS_W_TX_SHIELDED         11
/* Ledger V2 S9 — pool boundary crossings. MUST equal DNAC_TX_SHIELD = 12 /
 * DNAC_TX_UNSHIELD = 13 (dnac_tx_type_t, dnac/include/dnac/dnac.h). Both are
 * V3-ONLY: they are carried exclusively by the V3 wire and are inadmissible on
 * the legacy V2 wire, whose acceptance set is FROZEN at 0..11. Admission is
 * REJECT-unconditional until activation — nodus_witness_verify.c rejects them
 * by name right after the tx-hash check. Type 14 stays UNASSIGNED. */
#define NODUS_W_TX_SHIELD           12
#define NODUS_W_TX_UNSHIELD         13
/* O15C — Ledger V2 activation authority (legacy-wire governance types).
 * RETIRED by O15J Faz 3, which deleted the activation ceremony: a V2 chain
 * is born V2, so there is no transition for these to schedule or signal.
 * The ids are KEPT DEFINED and PERMANENTLY INADMISSIBLE — no build accepts
 * them, nodus_witness_verify.c rejects both by name right after the
 * tx-hash check, and 15/16 are never reused for a new type. Type 14 stays
 * UNASSIGNED. */
#define NODUS_W_TX_V2_SCHEDULE      15
#define NODUS_W_TX_V2_READY         16
/* O15D — TRANSPORT-LOCAL discriminator for a Ledger V2 ENVELOPE riding
 * the witness mempool / T3 batch surfaces on a SUCCESSOR chain. This is
 * NOT a chain transaction type: the dnac_tx_type_t space is untouched
 * (14 stays UNASSIGNED), no wire walker or verify lane keys on it, and
 * the AUTHORITY for classification is always the envelope's 16-byte
 * wire-family marker at offset 0 ("NDS.ENVWIRE.v1", env_wire.h) — this
 * value only labels an entry whose bytes already carried that marker.
 * Deliberately far outside the chain type space so a collision with a
 * future chain type is impossible to miss. */
#define NODUS_W_TX_V2_ENVELOPE      200

/* O15F Task 3 — TRANSPORT-LOCAL discriminator for a Ledger V2 CLAIM
 * riding the witness mempool / T3 batch surfaces on a SUCCESSOR chain.
 * Like NODUS_W_TX_V2_ENVELOPE this is NOT a chain transaction type: a
 * claim has NO live wire type (the dnac_tx_type_t space and types 11-14
 * are untouched), no wire walker keys on it, and the classification
 * AUTHORITY is byte-driven — an entry whose bytes do NOT begin with the
 * envelope wire-family marker ("NDS.ENVWIRE.v1", env_wire.c:25-27) on a
 * successor is a claim; strict dna_claim_decode + admission decide
 * validity. Deliberately adjacent to 200 and far outside the chain type
 * space so a collision is impossible to miss. */
#define NODUS_W_TX_V2_CLAIM         201

/* O15F Task 1 — the SUCCESSOR active-set maximum.
 *
 * THE INVARIANT: on a successor chain no `validator_set_snapshots` row
 * with active_count > NODUS_V2_ACTIVE_SET_MAX can ever be PERSISTED. The
 * persisted snapshot is the SOLE committee authority
 * (nodus_committee_get_for_block serves it RAW to every live consumer),
 * so bounding every WRITE / SEED / RESOLVE point makes every reader safe
 * WITHOUT a divergence-prone reader clamp. Enforced fail-closed at the
 * target clamps (committee_target_for_epoch / vset_target_for_epoch), the
 * writer (nodus_witness_vset_insert), the resolver
 * (nodus_witness_v2_epoch_authority_for_epoch) and the seam
 * (early v2_successor + terminal-set precondition + carried-CC reject).
 * LEGACY chains keep the DNAC_MAX_ACTIVE_VALIDATORS ceiling byte-for-byte
 * (every guard is gated on w->v2_successor / the seam's successor build).
 * 32 <= 128, so all round-state / QC / vote arrays already fit.
 *
 * tokenomics-v3 P3-7 (docs/plans/decisions/2026-09-22-nodus-tokenomics-
 * v3-operator.md §3 2026-09-24 "P3 soruları" (4): "tavan 32 kodda sabit";
 * design docs/plans/2026-09-23-tokenomics-v3-consensus-binding-design.md
 * D-10): 30 -> 32. The same value is the default target
 * (DNAC_TARGET_ACTIVE_DEFAULT, dnac.h) and the top of the governed
 * TARGET_ACTIVE_COUNT range [7, 32] on this lane
 * (nodus_witness_rt_native.c / nodus_witness_chain_config.c); the genesis
 * config array (NODUS_V2_GEN_MAX_VALIDATORS) and the InitChain match
 * table (nodus_witness_cmt_app.c) are sized by it. Going above 32 is a
 * code change plus a separate operator decision. */
#define NODUS_V2_ACTIVE_SET_MAX     32

/* HF-4 — the on-chain names table (design docs/plans/2026-10-02-onchain-
 * names-design.md rev 4 §2 "State"), EXACTLY the design's DDL: BINARY
 * order and one storage class (typed CHECKs on every column), WITHOUT
 * ROWID. In the BASE schema (WITNESS_DB_SCHEMA, nodus_witness.c), so a
 * database of any rung gets it on open; user_version stays 16 — no
 * migration rung, no pre-H root moves (an empty table is the name leg's
 * existing tagged-empty root). The column shape is checked on EVERY open
 * against this same text (nodus_witness.c witness_ddl_shape_check —
 * the stored sqlite_master.sql must equal what this build's SQLite
 * stores for this exact statement); a mismatch refuses this node's open.
 * The body is shared so the CREATE and the check can never disagree. */
#define NODUS_V2_NAMES_DDL_BODY                                           \
    "v2_names(name BLOB NOT NULL PRIMARY KEY CHECK(typeof(name)='blob' "  \
    "AND length(name) BETWEEN 3 AND 36), owner BLOB NOT NULL UNIQUE "     \
    "CHECK(typeof(owner)='blob' AND length(owner)=64), registered_height " \
    "INTEGER NOT NULL CHECK(typeof(registered_height)='integer' AND "     \
    "registered_height >= 1)) WITHOUT ROWID"
#define NODUS_V2_NAMES_DDL                                                \
    "CREATE TABLE IF NOT EXISTS " NODUS_V2_NAMES_DDL_BODY

/* Storage reward v1 (decision docs/plans/decisions/2026-10-04-storage-
 * reward-approved.md; design docs/plans/2026-10-04-storage-reward-v1-
 * design.md rev 2.2 §1; leaf docs/plans/2026-10-04-storage-reward-
 * bytes.md item 1) — the storage registry, one row per node:
 *   node_fp            SHA3-512(node_pk), the row key (64 B)
 *   node_pk            the node's ML-DSA-87 key (DNAC_PUBKEY_SIZE B)
 *   payee_fp           since HF-6 (slice 6b-1, design 2026-10-03-hf5-
 *                      validator-owner-stake rev 6 §11.2) the OWNER: the
 *                      address the STORAGE_REGISTER v2 call names, that
 *                      authorizes STORAGE_EXIT, and to which the storage
 *                      reward accrues and the released bond returns (64
 *                      B); since 6b-2 the settlement also excludes every
 *                      report from a seat with this owner (F2, design
 *                      §11.6). The column keeps its name — the DDL text below
 *                      is shape-checked on every open — a meaning
 *                      change, no byte change
 *   bond               the registration bond, EXACTLY the STORAGE_BOND in
 *                      force at the registration (param 21, HF-6 8a — the
 *                      compiled DNAC_HF6_STORAGE_BOND_DEFAULT while no row
 *                      exists; refunded as stored
 *                      even if the parameter later moves), counted in
 *                      supply while ACTIVE or EXITING
 *   status             1 ACTIVE / 2 EXITING / 3 RELEASED
 *   registered_height  the height of the (re-)registration (>= 1)
 *   exit_height        the height of the STORAGE_EXIT (0 = none)
 *   fail_streak        archive reward (bytes doc docs/plans/2026-10-05-
 *                      archive-reward-bytes.md item 4): consecutive
 *                      settled epochs NOT OK while the member had >= 1
 *                      eligible block; 0 on OK; >= 3 skips the member
 *                      for placement (u32 range); >= L from the first
 *                      height at which a row of chain setting 28 is in
 *                      effect, and the counter then waits at L + 11 (the
 *                      largest stored value) until an epoch in which the
 *                      member was seen (nodus_witness_v2_storage.h "THE
 *                      RULE OF SETTING 28")
 *   grace_until        K9 (decision docs/plans/decisions/2026-10-05-
 *                      storage-reward-is-for-archive.md): an epoch whose
 *                      start H is < grace_until is not probed and not
 *                      paid for this node (under the rule of setting 28 it
 *                      is probed and paid when its verdict is OK);
 *                      raised at a storage boundary
 *                      H to max(grace_until, H + n·E) when the node
 *                      gains n > 0 segments (0..INT64_MAX: a u64 above
 *                      it is a fault, the stored-INTEGER rule)
 * The v2_names discipline: typed CHECKs on every column (one storage
 * class, BINARY order), WITHOUT ROWID, in the BASE schema (an empty table
 * on every chain before the storage activation — no migration rung,
 * user_version unchanged), its exact shape checked on EVERY open
 * (nodus_witness.c witness_ddl_shape_check over this same text). The
 * registry leaf hashes every column except node_pk (leaf v2, archive
 * bytes item 4); node_pk is kept so the node's identity is recoverable
 * from state. B1's 7-column shape was never on any main-line database
 * (branch p1-storage-reward only), so the column is part of the base
 * shape, not a migration; grace_until (K9) joins it the same way. */
#define NODUS_V2_STORAGE_DDL_BODY                                        \
    "v2_storage_nodes(node_fp BLOB NOT NULL PRIMARY KEY CHECK("           \
    "typeof(node_fp)='blob' AND length(node_fp)=64), node_pk BLOB NOT "   \
    "NULL CHECK(typeof(node_pk)='blob' AND length(node_pk)=2592), "       \
    "payee_fp BLOB NOT NULL CHECK(typeof(payee_fp)='blob' AND "           \
    "length(payee_fp)=64), bond INTEGER NOT NULL CHECK(typeof(bond)="     \
    "'integer' AND bond >= 0), status INTEGER NOT NULL CHECK(typeof("     \
    "status)='integer' AND status IN (1, 2, 3)), registered_height "      \
    "INTEGER NOT NULL CHECK(typeof(registered_height)='integer' AND "     \
    "registered_height >= 1), exit_height INTEGER NOT NULL CHECK(typeof(" \
    "exit_height)='integer' AND exit_height >= 0), fail_streak INTEGER "  \
    "NOT NULL CHECK(typeof(fail_streak)='integer' AND fail_streak "       \
    "BETWEEN 0 AND 4294967295), grace_until INTEGER NOT NULL CHECK("      \
    "typeof(grace_until)='integer' AND grace_until >= 0)) WITHOUT ROWID"
#define NODUS_V2_STORAGE_DDL                                              \
    "CREATE TABLE IF NOT EXISTS " NODUS_V2_STORAGE_DDL_BODY

/* Archive reward (decision docs/plans/decisions/2026-10-05-archive-
 * reward-bytes-approved.md; design docs/plans/2026-10-05-archive-reward-
 * design.md rev 4 §1-§5, rev 2.2 §2/§4/§5) — the four tables of the
 * storage leg beside the registry, same discipline (typed CHECKs, WITHOUT
 * ROWID, base schema, exact shape checked on EVERY open, preflight-
 * required). Written ONLY by the GEN_STORAGE STORAGE_REPORT exec (reports)
 * and the storage epoch boundary (nodus_witness_v2_storage.c: sets,
 * members, segments, report pruning). Empty on every chain before the
 * storage activation (their tagged-empty roots).
 *
 * v2_storage_sets — one row per frozen storage set S(H) (rev 2.2 §2,
 * bytes 2026-10-04 item 2), INCLUDING an empty set (count 0 is a real
 * sets leaf, so it needs a row of its own):
 *   epoch_start   the boundary H the set was frozen at
 *   set_hash      S(H) as frozen; the sets_root loader re-derives it from
 *                 the member rows and fails on any difference
 *   member_count  |storage_set(H)|, 0..256 */
#define NODUS_V2_STSETS_DDL_BODY                                          \
    "v2_storage_sets(epoch_start INTEGER NOT NULL PRIMARY KEY CHECK("     \
    "typeof(epoch_start)='integer' AND epoch_start >= 1), set_hash BLOB " \
    "NOT NULL CHECK(typeof(set_hash)='blob' AND length(set_hash)=64), "   \
    "member_count INTEGER NOT NULL CHECK(typeof(member_count)='integer' " \
    "AND member_count BETWEEN 0 AND 256)) WITHOUT ROWID"
#define NODUS_V2_STSETS_DDL                                               \
    "CREATE TABLE IF NOT EXISTS " NODUS_V2_STSETS_DDL_BODY

/* HF-9 WP4 (plan docs/plans/approved/2026-11-04-hf9.md §8.7, §5.5): from
 * schema S20 the table is rebuilt with the CAPACITY bound (1024) in its
 * CHECK — the only text that can hold a generation-6 set. The macros above
 * (member_count 0..256) are the historical shape and stay what a database
 * BELOW S20 holds; generation <= 5 limits stay enforced in code. The
 * per-open shape check (nodus_witness.c) expects the historical text below
 * S20 and this one from S20; the S20 rung (nodus_witness_v2_schema.c)
 * performs the rebuild inside its transaction. */
#define NODUS_V2_STSETS_DDL_S20_BODY                                      \
    "v2_storage_sets(epoch_start INTEGER NOT NULL PRIMARY KEY CHECK("     \
    "typeof(epoch_start)='integer' AND epoch_start >= 1), set_hash BLOB " \
    "NOT NULL CHECK(typeof(set_hash)='blob' AND length(set_hash)=64), "   \
    "member_count INTEGER NOT NULL CHECK(typeof(member_count)='integer' " \
    "AND member_count BETWEEN 0 AND 1024)) WITHOUT ROWID"
#define NODUS_V2_STSETS_DDL_S20                                           \
    "CREATE TABLE IF NOT EXISTS " NODUS_V2_STSETS_DDL_S20_BODY

/* v2_storage_set_members — the members of each frozen set, node_fp ASC
 * is the bitmap order (bit i = member i):
 *   epoch_start, node_fp  the key (node_fp = SHA3-512(node_pk))
 *   fail_streak           the member's registry fail_streak AS FROZEN at
 *                         epoch_start — the input of holders(k, H)
 *                         (bytes item 3 "fail_streak < 3"; "< L" from the
 *                         first height at which a row of chain setting 28
 *                         STORAGE_FAIL_LIMIT is in effect, L its value)
 *                         for the grace and handoff rule two boundaries
 *                         later (design rev 4 §2). NOT hashed by S(H)
 *                         (bytes item 2 is
 *                         node_fp only): it is a deterministic copy of
 *                         the registry leaf v2 committed at H (the
 *                         v2_balance_copy class).
 *   grace_until           K9: the member's registry grace_until AFTER
 *                         the grace update of boundary epoch_start (the
 *                         value the registry leaf commits at that
 *                         boundary) — the epoch (H, H+E] is in grace for
 *                         this member iff H < grace_until (nodus_witness_
 *                         v2_storage.h "ELIGIBILITY"; under the rule of
 *                         setting 28 such a member is asked and paid like
 *                         any other). Same copy class
 *                         as fail_streak, not hashed by S(H). */
#define NODUS_V2_STMEMB_DDL_BODY                                          \
    "v2_storage_set_members(epoch_start INTEGER NOT NULL CHECK(typeof("   \
    "epoch_start)='integer' AND epoch_start >= 1), node_fp BLOB NOT NULL "\
    "CHECK(typeof(node_fp)='blob' AND length(node_fp)=64), fail_streak "  \
    "INTEGER NOT NULL CHECK(typeof(fail_streak)='integer' AND "           \
    "fail_streak BETWEEN 0 AND 4294967295), grace_until INTEGER NOT "     \
    "NULL CHECK(typeof(grace_until)='integer' AND grace_until >= 0), "    \
    "PRIMARY KEY (epoch_start, node_fp)) WITHOUT ROWID"
#define NODUS_V2_STMEMB_DDL                                               \
    "CREATE TABLE IF NOT EXISTS " NODUS_V2_STMEMB_DDL_BODY

/* v2_storage_reports — the committed STORAGE_REPORTs (rev 2.2 §4, bytes
 * 2026-10-04 item 3), first applied (epoch_start, seat) wins:
 *   epoch_start, seat  the key (seat = index in snapshot(epoch_start))
 *   set_hash           S(H) the report was made against (== the frozen)
 *   bitmap             bitmap_len = ceil(count/8) bytes, 0..32 (LSB-first
 *                      bit i = member i) */
#define NODUS_V2_STREPS_DDL_BODY                                          \
    "v2_storage_reports(epoch_start INTEGER NOT NULL CHECK(typeof("       \
    "epoch_start)='integer' AND epoch_start >= 1), seat INTEGER NOT NULL "\
    "CHECK(typeof(seat)='integer' AND seat BETWEEN 0 AND 4294967295), "   \
    "set_hash BLOB NOT NULL CHECK(typeof(set_hash)='blob' AND "           \
    "length(set_hash)=64), bitmap BLOB NOT NULL CHECK(typeof(bitmap)="    \
    "'blob' AND length(bitmap) <= 32), PRIMARY KEY (epoch_start, seat)) " \
    "WITHOUT ROWID"
#define NODUS_V2_STREPS_DDL                                               \
    "CREATE TABLE IF NOT EXISTS " NODUS_V2_STREPS_DDL_BODY

/* HF-9 WP4: the S20 form of v2_storage_reports — bitmap up to 128 bytes
 * (ceil(1024 / 8)); the historical text above is what a database below S20
 * holds (see NODUS_V2_STSETS_DDL_S20_BODY). */
#define NODUS_V2_STREPS_DDL_S20_BODY                                      \
    "v2_storage_reports(epoch_start INTEGER NOT NULL CHECK(typeof("       \
    "epoch_start)='integer' AND epoch_start >= 1), seat INTEGER NOT NULL "\
    "CHECK(typeof(seat)='integer' AND seat BETWEEN 0 AND 4294967295), "   \
    "set_hash BLOB NOT NULL CHECK(typeof(set_hash)='blob' AND "           \
    "length(set_hash)=64), bitmap BLOB NOT NULL CHECK(typeof(bitmap)="    \
    "'blob' AND length(bitmap) <= 128), PRIMARY KEY (epoch_start, seat)) "\
    "WITHOUT ROWID"
#define NODUS_V2_STREPS_DDL_S20                                           \
    "CREATE TABLE IF NOT EXISTS " NODUS_V2_STREPS_DDL_S20_BODY

/* v2_storage_segments — the published segment list (archive bytes items
 * 1-2), never pruned:
 *   k                 the segment number (heights ((k−1)·17280, k·17280])
 *   root              Root(k) from v2_blocks.block_id
 *   published_height  the storage boundary that published it — NOT in the
 *                     leaf (bytes item 2 is (k, Root(k))); implied by the
 *                     committed segments_root history, and the input of
 *                     the grace rule (a segment is eligible in epoch
 *                     (H, H+E] only when published at or before H−E) */
#define NODUS_V2_STSEGS_DDL_BODY                                          \
    "v2_storage_segments(k INTEGER NOT NULL PRIMARY KEY CHECK(typeof(k)=" \
    "'integer' AND k >= 1), root BLOB NOT NULL CHECK(typeof(root)='blob' "\
    "AND length(root)=64), published_height INTEGER NOT NULL CHECK("      \
    "typeof(published_height)='integer' AND published_height >= 1)) "     \
    "WITHOUT ROWID"
#define NODUS_V2_STSEGS_DDL                                               \
    "CREATE TABLE IF NOT EXISTS " NODUS_V2_STSEGS_DDL_BODY
_Static_assert(DNAC_PUBKEY_SIZE == 2592,
               "NODUS_V2_STORAGE_DDL spells the node_pk length 2592");
_Static_assert(NODUS_V2_ACTIVE_SET_MAX <= DNAC_MAX_ACTIVE_VALIDATORS,
               "successor active-set max exceeds resource ceiling");
_Static_assert(DNAC_TARGET_ACTIVE_DEFAULT == NODUS_V2_ACTIVE_SET_MAX,
               "the default target and the V2 active-set ceiling are one "
               "operator number (N = 32)");
_Static_assert(DNAC_COMMITTEE_SIZE <= NODUS_V2_ACTIVE_SET_MAX,
               "the governed minimum must fit under the V2 ceiling");

/* The legacy vote record (nodus_witness_vote_t / nodus_witness_vote_record_t)
 * is deleted with its last reader, nodus_witness_cert_get, and the
 * dnac_block client RPC that called it. */

/* R3 W4 — the out-of-order vote buffer (nodus_witness_pending_vote_t,
 * NODUS_W_VOTE_BUFFER_ROUND_AHEAD/_VIEW_AHEAD/_CAP), the round state
 * (nodus_witness_round_state_t, the live PROPOSE/PREVOTE/PRECOMMIT
 * machinery), the view-change record (nodus_witness_vc_record_t,
 * nodus_witness_prepared_sig_t, nodus_witness_vc_record_clear) and the
 * VIEW_OK statement set (nodus_witness_view_ok_set_t) are all DELETED
 * with the closed consensus lane: they existed only to run the legacy
 * PBFT round, view-change and view-authority machinery, none of which
 * this build ever starts (D-17 rev 10 (9)). */

/* P2P-PORT F5 — nodus_witness_peer_t (the 4004 peer table: connection,
 * IDENT state, the T2 hello/auth state, reconnect backoff, the IDENT
 * height / skew / version advertisements) is DELETED with the 4004 half
 * of nodus_witness_peer.c. A 4004 peer is a `cmt_p2p_peer_t` owned by the
 * switch (nodus_witness_p2p.h). */

/* ── Main witness context ────────────────────────────────────────── */

typedef struct nodus_witness {
    /* The host this witness runs in (non-owning; nodus_witness_host.h):
     * identity, the node configuration subset, the session lookup. */
    const struct nodus_witness_host *host;

    /* The witness port 4004 (P2P-PORT F5): the p2p host, OWNED here.
     * NULL on a node that holds no chain and no genesis pin (it has no
     * network to join) and on a node without an ML-KEM-1024 key. */
    struct nodus_witness_p2p *p2p;

    /* Configuration */
    nodus_witness_config_t  config;

    /* Identity */
    uint8_t     my_id[NODUS_T3_WITNESS_ID_LEN];
    /* F17 A4 — my_index field removed. Consensus paths resolve
     * self-identity on-demand via committee_find_pubkey against
     * w->host->identity->pk.bytes. Transport paths that need
     * "skip self" use memcmp of witness_id against w->my_id. */

    /* R3 W4 — the legacy BFT consensus state (current_round,
     * current_view, last_committed_round, round_state), view-change
     * tracking (view_changes[], view_change_count/target/in_progress/
     * voted), the VIEW_OK authority store (viewok_acc/proof/req_sent_ms/
     * rsp_sent_ms), the P2 post-view-change deadman
     * (awaiting_propose_deadline_ms), the P3 demand-armed follower
     * deadman (last_seen_tip, tip_since_ms), the out-of-order vote
     * buffer (vote_buffer[]) and the BFT config derived from the roster
     * (bft_config) are all DELETED with the closed consensus lane: they
     * existed only to run the legacy PBFT round, view-change and
     * view-authority machinery, which this build never starts. */

    /* P2P-PORT F5 — `roster`, `pending_roster` and `last_epoch` (the
     * transport roster and its 60 s rebuild) are DELETED: see the
     * deletion note where the roster types stood. */

    /* Zone chain ID */
    uint8_t     chain_id[32];

    /* R3 W4 — g_quorum_cdh / g_quorum_cdh_set (the DISCOVER-agreed
     * genesis chain_def anchor for the legacy genesis-sync leg) are
     * deleted with the closed consensus lane: their only writer
     * (nodus_witness_bootstrap.c) and reader (nodus_witness_sync.c) are
     * both gone. */

    /* Ledger V2 (INACTIVE) — optional domain-runtime table override.
     * NULL = the compiled production table (nodus_runtime_builtin_table).
     * Tests inject synthetic runtimes here to exercise the GENERIC
     * registry/dispatch boundary; production never sets it. */
    const struct nodus_domain_runtime *v2_runtime_table;
    size_t                             v2_runtime_table_n;

    /* CC-OPS-005 / Q17 — chain_config cache observability counters.
     *
     * Framework-agnostic: plain uint64_t counters on the witness struct,
     * bumped by nodus_chain_config_get_u64 on a cache hit / miss.
     * The former proposals_committed / proposals_rejected counters are
     * DELETED: no path ever wrote them.
     *
     * Not atomic — nodus witness thread model treats these as single-
     * writer from the witness thread. */
    uint64_t    chain_config_cache_hits;            /* get_u64 cache hit */
    uint64_t    chain_config_cache_misses;          /* get_u64 cache miss / warm-up */
    /* P2P-PORT F5 — chain_config_peer_schema_mismatch (CC-OPS-002) is
     * DELETED: its only writer was the IDENT handler's version
     * comparison, deleted with IDENT. */

    /* CC-OPS-003 / Q15 Stage C.3 — per-proposer rate-limit state for the
     * w_cc_vote_req handler. Embedded (not heap) so it's zero-initialized
     * with the rest of the witness struct and needs no explicit free. */
    nodus_cc_rate_limit_table_t  cc_rate_limit;

    /* The pending node-side approval collection (`dnac_cc_collect`), or
     * NULL. At most one at a time; heap, freed when it ends and when the
     * p2p host is freed (nodus_witness_p2p_free →
     * nodus_witness_cc_collect_abort). RUNTIME ONLY — never persisted,
     * never a consensus input. */
    nodus_cc_collect_t          *cc_collect;

    /* The archive probe's runtime (storage reward package B2b-1,
     * nodus_witness_storage_reporter.h): the reporter's probing and
     * reporting epochs and the serving side's requester gaps. Heap,
     * created on first use, freed by nodus_witness_close
     * (nodus_witness_stprobe_free). RUNTIME ONLY — never persisted, never
     * a consensus input: it reaches state only through this node's own
     * signed STORAGE_REPORT (design rev 4 §7 D3). */
    struct nodus_stprobe_rt     *stprobe;

    /* The archive holder's runtime (storage reward package B2b-2,
     * nodus_witness_storage_holder.h): the must-hold list, the open
     * segment build (export / fetch), the 0x73 fetch client and the
     * serving side's per-requester budgets. Heap, created on first use,
     * freed by nodus_witness_close (nodus_witness_sthold_free). RUNTIME
     * ONLY — never a consensus input: it decides which files this node
     * keeps in its segment directory (design rev 4 §7 D4). */
    struct nodus_sthold_rt      *sthold;

    /* Z-35 — the last block the dnac_v3_block client query loaded and
     * decoded (nodus_witness_handlers.c, struct nodus_v3b_cache): the
     * decoded block bytes, keyed by (store, height, the v2_blocks block
     * id, the evidence limit). A later page of the same block reuses the decode instead of
     * reloading up to Block.MaxBytes. Every request still reads the tip,
     * the ledger row, the held range, the BlockMeta and the stored
     * FinalizeBlock response, and uses the entry only while the block's
     * BH: row exists (v3b_cache_usable). One entry, replaced by the next
     * load; heap, freed by nodus_witness_close
     * (nodus_witness_v3_block_cache_free). RUNTIME ONLY — never persisted,
     * never a consensus input: only this client query reads it.
     * `v3b_block_loads` counts the loads (a diagnostic the tests read). */
    struct nodus_v3b_cache      *v3b_cache;
    uint64_t                     v3b_block_loads;

    /* CC-OPS-004 / Q16 — chain_config_history lookup cache.
     *
     * Every finalize_block + every proposer round consults
     * nodus_chain_config_get_u64 for param overrides (inflation_start,
     * max_txs_per_block). Without a cache each lookup is a fresh SQLite
     * prepared-statement + row read (~1us). With a cache, lookup is a
     * walk over a short in-memory array (typically < 10 rows per
     * param across a chain's lifetime).
     *
     * Coherence model:
     *   - chain_config_cache_warm = false on startup / after every
     *     successful chain_config_apply INSERT (even before the outer
     *     DB transaction commits — matches CC-OPS-004's
     *     "invalidate-before-commit" mitigation).
     *   - Next lookup with !warm reloads all rows from DB and sets
     *     warm = true. Re-warm cost = single indexed SELECT.
     *   - On crash between INSERT and flag-clear: process is dead;
     *     restart warms from DB which has the (maybe) committed state.
     *     No stale cache can survive a restart.
     *
     * Sized to hold every governed param × 64 rows. A param with MORE
     * rows is not cached at all (HF-1, 0.19.80): the fill stops, the
     * cache stays COLD and every lookup takes the DB-direct path — it
     * used to keep the OLDEST 64 and answer the 64th forever
     * (nodus_witness_chain_config.c CC_CACHE_ROWS, which reads the
     * second dimension from this array). The first dimension is derived
     * from DNAC_CFG_PARAM_MAX_ID (index 0 is unused, param ids start at 1)
     * so adding a param id cannot leave the new param silently
     * unreachable behind a stale literal. HF-4 (design 2026-10-02-
     * onchain-names-design.md rev 4 §1.1) grew it to 14 rows (ids 9-13:
     * RULESET_GEN2 and NAME_PRICE_3P..6P) through that derivation —
     * without them every read of 9-13 would FAULT on every node. */
    struct {
        uint64_t new_value;
        uint64_t effective_block;
    }           chain_config_cache[DNAC_CFG_PARAM_MAX_ID + 1][64];
    int         chain_config_cache_count[DNAC_CFG_PARAM_MAX_ID + 1]; /* rows per param */
    bool        chain_config_cache_warm;
    /** HF-9 WP5 (nodus_witness_v2_shadow.h): the shadow run's failure
     *  latch - 1 once the FAULTED status could not be written. Node-local
     *  memory only; never read by any consensus path. */
    int         hf9_shadow_latched;
    /** State sync SS-1 (nodus_witness_ss_worker.h): the snapshot producer
     *  worker - NULL when snapshot production is off (the default). Created
     *  and freed by nodus_witness_cmt_node.c next to the block-saved hook
     *  that feeds it; node-local, never read by a consensus path. */
    struct nodus_ss_worker *ss_worker;
    /** HF-9 WP6 (nodus_witness_state_proof.h): the `dnac_state_proof`
     *  service - NULL = not running (every request is answered
     *  NODUS_ERR_RATE_LIMITED before any read). Created only by
     *  nodus_witness_state_proof_enable (the loop's
     *  nodus_witness_state_proof_ensure calls it), freed when the witness
     *  closes and before a chain database is opened or replaced; node-local,
     *  never read by a consensus path. */
    struct nodus_state_proof_service *state_proof;

    /** HF-11 P4 (Z-34, nodus_witness_read_svc.h): the client READ service -
     *  the read-only dnac_* methods answered on reader threads. NULL = not
     *  running (the router answers inline). `read_readers` / `read_queue_cap`
     *  are the node's limits (0 = not configured); `read_db_seen` is the
     *  database handle the last start attempt was made against (compared by
     *  address only): a replaced handle restarts the service, a failed start
     *  is not retried on the same handle. Loop-thread only; node-local,
     *  never read by a consensus path. */
    struct nodus_read_svc *read_svc;
    unsigned    read_readers;
    unsigned    read_queue_cap;
    const void *read_db_seen;
    /** 1 on a reader thread's private context (nodus_witness_read_svc.c):
     *  its connection is read-only and holds ONE read transaction while a
     *  handler runs, so the "no ledger transaction is open" test of
     *  nodus_witness_supply_view_get reads "the reader's own transaction
     *  is open" there. Always 0 on the loop's witness. */
    bool        reader_ctx;
    /** The session (public key, token) of the request being dispatched, set
     *  by nodus_witness_dispatch_dnac_session around the router call and
     *  NULL otherwise (loop thread only): how a read answered later finds
     *  its connection in a transport that carries no per-connection
     *  identity (the combined server's client port). */
    const uint8_t *req_sess_pk;
    const uint8_t *req_sess_token;
    /** Light storage node, package 3 (nodus_witness_handlers.h "fair
     *  admission"): the members' and strangers' buckets of the 4001 methods
     *  light nodes use. Created on first use, freed by nodus_witness_close.
     *  Loop-thread only; node-local, never read by a consensus path. */
    struct nodus_fair_adm *fair_adm;
    /** Wallet node list plan 7.3 N-a (nodus_witness_handlers.h "Finished light
     *  blocks kept ready"): the newest finished light blocks, built once each
     *  by the block-saved hook. Created on first use, freed by
     *  nodus_witness_close. Loop-thread only; node-local, never read by a
     *  consensus path. */
    struct nodus_lb_kept *lb_kept;
    /** The database handle the proof service was last started against (by
     *  address only, as read_db_seen): a replaced handle restarts it, a failed
     *  start is not retried on the same handle. Loop-thread only. */
    const void *state_proof_db_seen;

    /* P2P-PORT F5 — the startup chain-id quorum quarantine (Fix 3:
     * activated_at_sec, quarantined, chain_dissent_* / chain_agree_*) is
     * DELETED (witness-port session design §2R4 P1): a 4004 session whose
     * chain id differs from ours is refused before any crypto (N9) and at
     * NodeInfo CompatibleWith, and every vote's sign bytes carry the chain
     * id — the reference has no quarantine either. `next_txn_id` (the
     * tier-3 txn counter) and `peers[]` / `peer_count` (the 4004 peer
     * table) are deleted with the tier-3 envelope and the IDENT mesh. */

    /* R3 W4 — pending_forwards[]/pending_forward_count (the legacy
     * non-leader forward-response routing table), mempool (the legacy
     * in-memory TX queue) and sync_state (the legacy block-replay
     * driver) are deleted with the closed consensus lane: their only
     * readers/writers were nodus_witness_peer.c's FWD_REQ/FWD_RSP
     * handlers, nodus_witness_handlers.c's leader/forward branch,
     * nodus_witness_mempool.c and nodus_witness_sync.c, all gone. The
     * version-3 lane's mempool is the Comet reactor's own (cmt_mem.c). */

    /* Root-layout round (K3, 2026-09-25): `cached_state_root` /
     * `cached_state_root_valid` are DELETED — no code wrote them, so the
     * two readers (IDENT send, the T2 status reply's legacy branch)
     * always took their fallback. */

    /* v0.16 stage A.5: block_fee_pool field removed — fees no longer
     * accumulate in RAM. Stage C.3 wires route_tx_fee() to burn fees
     * directly into total_burned. */

    /* Phase 10 / Task 53 — per-epoch committee cache.
     *
     * Populated on the first committee query within an epoch by
     * nodus_committee_get_for_block() and reused for every subsequent
     * query in the same epoch. The cache is effectively invalidated
     * when block_height crosses an epoch boundary (the next lookup
     * sees a different e_start and triggers a recompute).
     *
     * cached_committee_epoch_start == UINT64_MAX marks the slot as
     * uninitialised (set at init + on recompute failure). The layout
     * uses raw bytes because the committee member struct is defined
     * in witness/nodus_witness_committee.h, which would be a circular
     * include. Callers MUST go through the get_for_block accessor
     * rather than touching these fields directly.
     *
     * S3: sized to DNAC_MAX_ACTIVE_VALIDATORS (128) members ×
     * (2592 pubkey + 8 total_stake + 8 self_stake + 2 commission) ≈
     * 333 KB. Kept in-struct rather than malloc-d because
     * nodus_witness_t itself is already heap-allocated
     * (nodus/src/server/nodus_server.c:6078).
     *
     * cached_committee_self_stakes is the S3 addition that closes the
     * cache's old asymmetry: before it, a cache HIT reported
     * nodus_committee_member_t.self_stake as 0 while a cache MISS
     * reported the real bond. A cache hit must produce the same answer
     * as a cache miss (root CLAUDE.md, "Verify cache symmetry"), so the
     * bond now has its own parallel array and both paths agree.
     *
     * HF-6 slice 5b: cached_committee_powers carries
     * nodus_committee_member_t.power (+ 8 B per member, ≈ 334 KB total)
     * for the same reason — filled on the miss path
     * (nodus_witness_vset_powers over the served snapshot, or the raw
     * total / DNAC_DECIMAL_UNIT on the below-generation-4 recompute),
     * copied out on a hit, so HF-2 governance and the CLI approval
     * selection weigh the same power whichever path served them. */
    uint64_t        cached_committee_epoch_start;
    int             cached_committee_count;
    uint8_t         cached_committee_pubkeys[DNAC_MAX_ACTIVE_VALIDATORS][DNAC_PUBKEY_SIZE];
    uint64_t        cached_committee_stakes[DNAC_MAX_ACTIVE_VALIDATORS];
    uint64_t        cached_committee_self_stakes[DNAC_MAX_ACTIVE_VALIDATORS];
    uint16_t        cached_committee_commission_bps[DNAC_MAX_ACTIVE_VALIDATORS];
    uint64_t        cached_committee_powers[DNAC_MAX_ACTIVE_VALIDATORS];

    /* Witness database (separate from DHT storage) */
    sqlite3     *db;
    char        data_path[256];             /* For creating chain DB on genesis */

    /* Phase 9 / Task 47 — single-transaction block commit tracker.
     *
     * Set true in nodus_witness_db_begin(), cleared in
     * nodus_witness_db_commit() / nodus_witness_db_rollback(). Used by
     * debug assertions + tests that verify the block commit path stays
     * inside exactly one outer transaction (design F-STATE-02). */
    bool        in_block_transaction;

    /* R3 W4 — safety_halt / halt_block_height / halt_timestamp /
     * halt_committee_pubkeys / halt_committee_count (the C3
     * state_root-divergence halt and its Faz 4D-E recovery snapshot),
     * last_prepared (the C5 PBFT prepared-cert tracker), reproposal_*
     * (the C5 NEW_VIEW re-proposal binding), retained_batch (MED-28's
     * retained reproposal batch), parked_propose (the O15R B′ parked
     * next-view PROPOSE) and the PR 3 Yol B auto-bootstrap state machine
     * fields (bootstrap_state and all bootstrap_* timers) are all
     * DELETED with the closed consensus lane: they existed only to run
     * or recover the legacy PBFT round and the legacy DISCOVER bootstrap,
     * neither of which this build ever starts. */
    bool        running;

    /* ── Ledger V2 ingress reachability (O15B) ───────────────────────
     *
     * `v2_ingress_armed` is the ONLY thing that makes a V2 wire message
     * dispatchable on this node. It is set exclusively by
     * nodus_witness_v2_ingress_arm(), which refuses unless the activation
     * gate is OPEN — and the gate can never be OPEN in this build (no
     * committed activation authority exists, and the preflight is
     * structurally never ready). See nodus_witness_v2_gate.h.
     *
     * It is deliberately a RUNTIME field and not a persisted one: a
     * database bit would be an operator override by another name, and the
     * ruling for this season forbids any such bypass. It is also what
     * preflight issue 13 (INGRESS_ENABLED) is COMPUTED from, so the
     * preflight reports what this node is actually doing rather than
     * arguing from the structural claim that ingress code does not exist
     * — a claim O15B itself retired by writing that code.
     *
     * `v2_gate_test_*` exist only in builds that define
     * NODUS_V2_TEST_AUTHORITY (test targets only; absent from libnodus and
     * nodus-server, proven by `nm` in test_v2_gate_linked). They are
     * declared unconditionally so the struct layout does not depend on a
     * build flag — a layout that changed with a test macro would make
     * every test exercise a different object than production does. */
    bool        v2_ingress_armed;
    bool        v2_gate_test_authority;
    bool        v2_gate_test_allow_unready;

    /* ── Ledger V2 successor production (O15D) ────────────────────────
     *
     * `v2_successor` is derived at every database open from COMMITTED
     * state only (the height-0 successor genesis manifest carrying the
     * "NDS.LEGACY.TERM.v1" source binding — the same committed authority
     * the activation gate reads); no env var, flag, config or peer input
     * can set it. While true, this chain's producer/verify/commit paths
     * run the Ledger V2 engine and the LEGACY lanes (genesis, spend
     * apply, legacy sync, legacy cert store) refuse — a successor chain
     * never produces a legacy block.
     *
     * `v2_chain32` caches nodus_witness_v2_chain_id() (derived from the
     * stored genesis document, nodus_witness_v2_gen_stored_chain_id) for
     * the frame headers and envelope admission; valid only while
     * v2_successor is true.
     *
     * `v2_chain32_valid` — THE CACHE CONTRACT of nodus_witness_v2_chain_id.
     * True ONLY while `db` is the handle witness_post_open_gate accepted
     * as a version-3 chain AND `v2_chain32` holds the id that gate read
     * from that handle's stored genesis document (nodus_witness.c, set
     * right after the memcpy). Cleared by every open that replaces `db`
     * (witness_db_open_attempt, BEFORE sqlite3_open — so every path into
     * the gate, including the gate's early refusals that close `db`,
     * starts with it false), by the gate itself before it decides, and by
     * the explicit closes in witness_db_open_fail, create_chain_db and
     * nodus_witness_close (nodus_witness.c). While true,
     * nodus_witness_v2_chain_id answers from `v2_chain32` without
     * re-reading the document; while false it derives from the document
     * exactly as before.
     *
     * Deliberately NOT keyed on `v2_successor`: the genesis derivation's
     * scratch handle (nodus_witness_v2_gen.c) and the joiner's
     * re-derivation (nodus_witness_v2_join.c) set `v2_successor` by hand
     * while `v2_chain32` is still zero, and must keep reading the
     * document. Those scratch handles DO pass the gate (create_chain_db
     * runs it) but land in its "genesis not yet stored" outcome, so this
     * flag stays false; calloc'd test and tool handles that never run the
     * gate keep it false by zero-initialisation.
     *
     * RULE for any future writer: code that writes the stored genesis
     * document ("genesisDoc" in cmt_state) on a handle whose flag may be
     * true MUST clear this flag in the same step (or re-run the gate).
     * Today no such writer exists — the three writers
     * (nodus_witness_v2_gen.c, nodus_witness_v2_bundle.c on scratch
     * handles, nodus_witness_cmt_node.c only when the row is absent)
     * never touch an accepted handle (CHAINID-CACHE red-team, LOW).
     *
     * Given up: an on-disk alteration of the stored document AFTER the
     * gate accepted it is no longer caught per call — only at the next
     * open, where the gate re-reads it canonical-strict.
     *
     * R3 W4 — v2_certpool (the bounded per-height NDS.CERT.v2 collection
     * that assembled the closed lane's QC) is DELETED with it: its only
     * producers (nodus_witness_v2_qc_try_attach, _cert_note,
     * _produce_commit) are gone. */
    bool        v2_successor;
    uint8_t     v2_chain32[32];
    bool        v2_chain32_valid;
    /* Red-team 1 F5 — the chain's FIRST block height (the stored genesis
     * document's initial_height, completed 0 → 1), computed ONCE per open
     * by witness_post_open_gate right where v2_chain32 becomes valid,
     * through nodus_witness_v2_chain_initial_height (the ONE derivation).
     * Read ONLY while v2_chain32_valid is true — the SAME handle lifecycle
     * as v2_chain32, so every clear of that flag retires this value too;
     * 0 = not derived (the accessor then derives from the document, and an
     * underivable value refuses the EVM_ACTIVE vote — fail closed). A pure
     * function of the pinned genesis document: equal on every node. */
    uint64_t    v2_initial_height;

    /* O15E Faz B — the successor sync driver's RUNTIME state (never
     * persisted; LOCAL policy only, nothing here is consensus). R3 W4 —
     * trimmed to the one field the surviving gbundle serve path uses;
     * req_peer/req_from/req_count/req_sent_ms/last_head_ms/
     * last_qcfetch_ms/qc_rr were the range-request driver's own state
     * (handle_head/_range_q/_tick, deleted with the old-lane V2 block
     * sync verbs 20-23). `last_serve_ms` (H-1 sign-amplification guard)
     * still throttles nodus_witness_v2_sync_handle_gbundle_q. */
    struct {
        uint64_t last_serve_ms;
    } v2_sync;

    /* O15E Faz D — pinned-genesis joiner bootstrap RUNTIME state. Active
     * only on a fresh node with a local pin and no successor chain yet;
     * cleared the moment the successor DB is adopted (the node then
     * behaves as an ordinary successor). While `active`, the node MUST
     * NOT propose or vote (role safety). Nothing here is persisted. */
    struct {
        int      active;                 /* 1 = fetching/deriving        */
        /* R3 W3 (D-24 rev 4 (1)): 32 bytes — the chain id. A version-3
         * chain has no genesis BLOCK to pin a 64-byte BlockID to (D-19
         * rev 6 withdrew it); the chain's only identity is the hash of
         * its stored genesis DOCUMENT (D-18 rev 4). */
        uint8_t  pin[32];                /* local trust anchor (copy)    */
        uint8_t *acc;                    /* bundle accumulator           */
        size_t   acc_len;                /* bytes received contiguously  */
        size_t   acc_total;              /* expected total (0 = unknown) */
        uint64_t last_req_ms;            /* fetch throttle               */
        /* Round-robin cursor over the witness-peer table, added
         * 2026-09-03. Before it, the tick took the FIRST identified peer
         * and broke, so a joiner whose peers[0] would not serve it asked
         * that same peer forever — measured: 1 of 13 simultaneous joiners
         * never adopted, over 9 minutes and again over 4 after a clean
         * restart. Advancing per attempt costs one interval per unhelpful
         * peer instead of the whole join. See nodus/BUGS.md. */
        uint32_t peer_rr;
        /* Rate limit for the "why am I not asking" diagnostic below, so a
         * stuck joiner names its own early return once a minute instead
         * of never (its logs showed the arm line and then silence). */
        uint64_t last_diag_ms;
        /* P2P-FIX-2 decision (3) — the ONE source peer of this download
         * (its p2p ID; "" = none chosen yet): every chunk comes from it,
         * from offset 0 to the end (nodus_witness_v2_join.c). */
        char     src[NODUS_V2_JOIN_ID_CAP];
        /* A request to `src` is out and not yet answered. */
        bool     awaiting;
        /* Peers excluded for the rest of this join attempt (a changed
         * total, a refused / unanswered chunk, a bundle that failed at
         * adopt): a FIFO ring of at most NODUS_V2_JOIN_EXCLUDE_MAX IDs,
         * `excl_next` the slot the next exclusion overwrites. */
        char     excl[NODUS_V2_JOIN_EXCLUDE_MAX][NODUS_V2_JOIN_ID_CAP];
        int      n_excl;
        int      excl_next;
        /* State sync (nodus_witness_ss_wire.h; only with the node setting
         * `state_sync_join`): a state sync attempt is running between the
         * complete bundle and its adoption. `ss_tried` = one attempt per
         * process (a failure falls back to today's adoption for good). */
        bool     ss_active;
        bool     ss_tried;
        uint64_t ss_start_ms;
        /* The verified genesis-only database derived BEFORE the attempt
         * and kept until the attempt ends (nodus_witness_v2_join.h); NULL
         * without state sync. Heap, freed by the join code. */
        struct nodus_v2_join_derived *ss_derived;
        /* The attempt's run object (nodus_witness_ss_jrun.h); NULL when no
         * attempt is running. */
        struct nss_jrun *ss_run;
    } v2_join;
    /** State sync: the ABCI application bound to the p2p statesync reactor
     *  (serving and/or joining); NULL = none (the default). Owned by the
     *  witness, freed in nodus_witness_close. */
    struct nodus_ss_app *ss_app;
    /** State sync AD-5 serving (nodus_witness_read_svc.h, "AD-5 serving"):
     *  the reader pool that builds the light-block range answers of channel
     *  0x62 off the consensus loop. NULL until the node setting
     *  state_sync_serve is on and the database is file-backed. */
    struct nodus_ss_bf_svc *ss_bf_svc;
    const void *ss_bf_db_seen;
    /** State sync 0x60 / 0x61 serving (nodus_witness_read_svc.h, "0x60 / 0x61
     *  serving"): the worker pool that reads snapshot files and builds the
     *  answers off the consensus loop. NULL until the node setting
     *  state_sync_serve is on and the snapshot directory is known. */
    struct nodus_ss_serve_svc *ss_serve_svc;
    bool ss_serve_tried;       /* one start attempt per witness lifetime */
    /** State sync AD-6 client (nodus_witness_ss_bfclient.h): the joiner's
     *  outstanding 0x62 requests; NULL when no attempt is running. */
    struct nss_bf_client *ss_bf_client;
    /** State sync SS-R retention (nodus_witness_ss_r1store.h): the database
     *  handle whose retained-pair table has been ensured (one ensure per
     *  handle); NULL = none. Set by the retention tick on EVERY node (the
     *  tick is not tied to state_sync_serve / state_sync_join; only the
     *  one-time fill is). */
    const void *ss_r1_db_seen;
    /** State sync SS-R one-time fill (nodus_witness_ss_fill.h): the loop's
     *  control block, created at the first tick with state_sync_serve or
     *  state_sync_join on; NULL otherwise. Freed by nodus_witness_close. */
    struct nss_fill *ss_fill;

    /* ── FLEET-TM-R3 W3 package C2a — the cometbft server binding ──────
     *
     * `void *` here, DELIBERATELY, not the real pointer types
     * (`nodus_cmt_node_t *`, `cmt_conr_t *`, `cmt_memr_t *`):
     * `nodus_witness_cmt_node.h` includes `witness/nodus_witness.h` for
     * `nodus_witness_t`, and `cmt_conr_t` / `cmt_memr_t` are anonymous
     * struct typedefs with no tag this header could forward-declare — a
     * real pointer field here would be a circular include. Every site that
     * dereferences these includes the real headers first and casts back
     * (nodus_witness.c — never this header). The reactors' host tables and
     * receive arena live in the p2p host (`p2p`, above;
     * nodus_witness_p2p.h "THE CONSENSUS SEAM").
     *
     * Heap-allocated because none of it belongs on this already-large
     * struct or on any stack: `nodus_cmt_node_t` alone carries three
     * ~1 MB `cmt_state_storage_t` and an ~85 KB application context
     * (nodus_witness_cmt_node.h's own warning).
     *
     * NULL/false until `nodus_witness_init` constructs them — which it
     * does only when `v2_successor` is true, i.e. only on a chain the
     * post-open gate above accepted as version-3. `cmt_live` becomes true
     * once the tick has started the two reactors (node.go:518-524's
     * genesis-time wait, checked on the tick — see witness_cmt_tick). */
    void    *cmt_node;   /* nodus_cmt_node_t*, owned                      */
    void    *cmt_conr;   /* cmt_conr_t*,       owned                      */
    void    *cmt_memr;   /* cmt_memr_t*,       owned                      */
    bool     cmt_live;
    /* ORCHESTRATOR delta 1, item C (D-23 rev 7 (19)) — the earliest of
     * the glue's and the timer's next deadline, as witness_cmt_tick last
     * returned it (host-clock nanoseconds, cmt_time_unix_nano's units).
     * Read by nodus_witness_tick to narrow the NEXT call's 4004 p2p
     * poll wait below 50 ms when a deadline is closer than that ("poll
     * wait = min(50 ms, the earliest deadline)"). RUNTIME ONLY: never
     * persisted, never hashed, never a consensus input — it only shapes
     * how promptly THIS node's own event loop notices its own timers,
     * never what it decides. INT64_MAX (nodus_witness_init's explicit
     * set, not the struct's zero-init) means "no deadline yet / lane not
     * live" and leaves the poll at its ordinary fixed 50 ms. */
    int64_t  cmt_next_deadline_ns;
} nodus_witness_t;

/* R3 W4 — nodus_witness_genesis_derive_chain_id (shared by the legacy
 * commit_genesis and the legacy genesis-sync anchor check, both deleted),
 * the NODUS_WITNESS_INTERNAL_API sync-peer-selection pair
 * (nodus_witness_sync_find_peer/_rotate_peer, un-static'd from the now
 * -deleted nodus_witness_sync.c) and nodus_witness_batch_ctx_t (carried
 * across the legacy apply_tx_to_state's N-TX batch loop, bft.c's own) are
 * all DELETED with the closed consensus lane. */

/* ── Lifecycle ───────────────────────────────────────────────────── */

/**
 * Initialize witness module. Opens the chain database and, when the node
 * holds a chain or a genesis pin, starts the 4004 p2p host.
 * Called from nodus_server_init() through the in-process chain backend —
 * all nodes are automatic witnesses.
 *
 * @param witness  Allocated witness context (caller owns)
 * @param host     The host view (nodus_witness_host.h); non-owning, must
 *                 outlive the witness
 * @param config   Witness configuration (reserved for future use)
 * @return 0 on success, -1 on failure
 */
int nodus_witness_init(nodus_witness_t *witness,
                       const struct nodus_witness_host *host,
                       const nodus_witness_config_t *config);

/**
 * Periodic tick — called from main event loop.
 * One pass of the 4004 p2p host (nodus_witness_p2p_poll — sockets,
 * handshakes, every peer, PEX), then the cometbft lane (witness_cmt_tick)
 * on a version-3 chain or the pinned-genesis joiner
 * (nodus_witness_v2_join_tick) otherwise.
 */
void nodus_witness_tick(nodus_witness_t *witness);

/* R3 W4 — nodus_witness_pending_forward_expire, nodus_witness_pool_local_demand,
 * nodus_witness_entry_verdict_t / nodus_witness_v2_entry_verdict,
 * nodus_witness_v2_entry_is_decided and nodus_witness_mempool_evict_committed
 * are all DELETED with the closed consensus lane: they judged and drained
 * the legacy `pending_forwards` table and the legacy in-memory mempool,
 * both deleted. See nodus_witness.c's own deletion note at the same names
 * for the full reasoning. */
/**
 * Clean up witness resources. Closes DB, clears state.
 */
void nodus_witness_close(nodus_witness_t *witness);

/* ── Dispatch (called from nodus_server.c) ───────────────────────── */

/* P2P-PORT F5 — nodus_witness_dispatch_t3 (the tier-3 envelope decoder,
 * wsig verifier, protocol-version gate, quarantine switch and verb
 * router, reached from the 4004 frame callback and from the 4001 `w_*`
 * forward) is DELETED: every 4004 message arrives on its channel at the
 * p2p host's reactors (nodus_witness_p2p.h), and the client port refuses
 * `w_*` methods. */

/* R3 W4 — nodus_witness_parked_propose_store / _clear (the O15R B′
 * parked next-view PROPOSE slot) are DELETED with the closed consensus
 * lane: the slot they filled (`parked_propose`) and the round state that
 * read it are both gone from nodus_witness_t. */

/**
 * Dispatch a DNAC client query ("dnac_*" methods).
 * These are post-auth, session-verified.
 * Raw payload passed for CBOR re-decode of DNAC-specific args.
 */
void nodus_witness_dispatch_dnac(nodus_witness_t *witness,
                                 struct nodus_tcp_conn *conn,
                                 const uint8_t *payload, size_t payload_len,
                                 const char *method, uint32_t txn_id);

/**
 * The same, for a transport whose connections carry no identity of their
 * own (the combined server's client port): `client_pk` / `token` are the
 * requesting session's key and token (as nodus_witness_handle_cc_collect
 * gets them). A read answered later by the read service
 * (nodus_witness_read_svc.h) finds its connection again through
 * host->find_session_conn(pk, token). Both are only read during the call.
 */
void nodus_witness_dispatch_dnac_session(
        nodus_witness_t *witness, struct nodus_tcp_conn *conn,
        const uint8_t client_pk[NODUS_PK_BYTES],
        const uint8_t token[NODUS_SESSION_TOKEN_LEN],
        const uint8_t *payload, size_t payload_len,
        const char *method, uint32_t txn_id);

/* ── Governance approvals (decision 2026-09-26-cc-approval-via-own-node.md) */

/**
 * The 4001 method `dnac_cc_collect` (nodus_witness_handlers.c), routed by
 * nodus_server.c WITH the requesting session's identity: `client_pk` and
 * `token` are that authenticated session's key and session token. Args
 * {"e": bstr — the pre-auth envelope, <= NODUS_T3_CC_APPR_E_MAX}. Starts
 * a collection (nodus_witness_cc_collect_start) or answers an error.
 */
void nodus_witness_handle_cc_collect(nodus_witness_t *w,
                                     struct nodus_tcp_conn *conn,
                                     const uint8_t client_pk[NODUS_PK_BYTES],
                                     const uint8_t token[NODUS_SESSION_TOKEN_LEN],
                                     const uint8_t *payload, size_t len,
                                     uint32_t txn_id);

/**
 * Start the node-side approval collection: refused unless `requester_pk`
 * is THIS node's own identity key, `e_len` is in (0, E_MAX], no
 * collection is pending ("busy"), the node is on a version-3 chain and
 * holds a seat of the committee it resolves at its tip. Then every OTHER
 * seat is sent the 0x71 request over its existing 4004 connection, or is
 * recorded "not connected" / "send failed". When nothing was sent the
 * collection ends at once (the reply is sent from inside this call).
 * `now_ms` is the monotonic clock in ms (the deadline's base).
 * @return 0 started (the reply follows, possibly already sent); -1
 *         refused, `err` filled — the caller answers the error.
 */
int nodus_witness_cc_collect_start(nodus_witness_t *w,
                                   const uint8_t requester_pk[NODUS_PK_BYTES],
                                   const uint8_t token[NODUS_SESSION_TOKEN_LEN],
                                   uint32_t txn_id,
                                   const uint8_t *e, size_t e_len,
                                   int64_t now_ms,
                                   char *err, size_t err_size);

/**
 * A 0x71 RESPONSE from the connected peer `peer_id` (nodus_witness_p2p.c
 * cc_receive). Taken ONLY when a collection is pending, `rsp->rq` names
 * ITS request (SHA3-512 of the envelope it sent; decision
 * 2026-09-27-p2p-fix-2.md (2)) and `peer_id` is a seat it asked and has
 * not heard from; the last awaited answer ends the collection.
 * @return true taken; false not awaited (the caller drops it).
 */
bool nodus_witness_cc_collect_on_rsp(nodus_witness_t *w, const char *peer_id,
                                     const nodus_t3_cc_appr_rsp_t *rsp);

/** Driven from the witness tick (nodus_witness_p2p_poll): ends the pending
 *  collection once `now_ms` (monotonic) reaches its deadline. */
void nodus_witness_cc_collect_tick(nodus_witness_t *w, int64_t now_ms);

/** Drop the pending collection with no reply (the p2p host is going). */
void nodus_witness_cc_collect_abort(nodus_witness_t *w);

/** nodus_witness_cc_appr_answer: the request is DROPPED — no reply at all
 *  (a requester outside the VALIDATOR subset of the bonded set, red-team
 *  H1; a storage-only member is dropped too). */
#define NODUS_CC_APPR_DROPPED 2

/**
 * The 0x71 responder's verdict WITHOUT the send (nodus_chain_config.h
 * nodus_witness_handle_cc_appr_req is this plus the send). `peer_wid` is
 * the requester's authenticated witness id (first 32 bytes of SHA3-512 of
 * its key); `requester_bonded` is whether its p2p ID is in the VALIDATOR
 * subset of the p2p host's in-memory bonded set
 * (nodus_witness_p2p_is_validator_bonded — the caller asks; a member
 * bonded only as a storage-set member is not in it).
 * Order: the per-proposer rate limit → the bonded gate (a non-bonded
 * requester is dropped before any DB work) → the rate-limit slot is
 * RECORDED for this attempt → committee resolution → the seat gate → the
 * preflight and the approval table.
 * `rsp_out` is zeroed first; a refusal never carries a signature. Every
 * answer to be sent (signed or refused) carries the request identity
 * `rsp_out->rq` = SHA3-512(req->e) (nodus_tier3.h; decision
 * 2026-09-27-p2p-fix-2.md (2)); a DROPPED one stays all zero.
 * @return 1 signed (rsp_out->ok); 0 refused (rsp_out->reason);
 *         NODUS_CC_APPR_DROPPED — send nothing; -1 bad arguments or a
 *         hash failure (nothing to send).
 */
int nodus_witness_cc_appr_answer(nodus_witness_t *w,
                                 const uint8_t peer_wid[NODUS_CC_WITNESS_ID_SIZE],
                                 bool requester_bonded,
                                 const nodus_t3_cc_appr_req_t *req,
                                 nodus_t3_cc_appr_rsp_t *rsp_out);

/* P2P-PORT F5 — nodus_witness_peer_conn_closed (cleared the 4004 peer
 * table's pointers to a closing nodus_tcp connection) is DELETED with the
 * table; 4004 connections are the p2p host's, never nodus_tcp's. */

/* R3 W4 — the QGP_FAULT_INJECT drop-predicate hook
 * (nodus_witness_drop_predicate_t, nodus_witness_test_inject_drop,
 * nodus_witness_fault_init_from_env) is DELETED with the closed
 * consensus lane: nodus_witness_dispatch_t3 no longer consults any drop
 * predicate, nodus_witness_init no longer arms one, and its only
 * implementation (nodus_witness_fault.c) is gone. tests/test_fault_inject_
 * round_skip.c still calls this API — flagged for the test-package pass,
 * not resolved here (out of this delta's whitelist: sources only). */

/**
 * Create chain-specific witness DB on genesis commit.
 * Filename: witness_<chain_id_hex>.db in data directory.
 * Sets chain_id and opens the new database.
 */
/**
 * ENGINE-INTERNAL, exposed for direct test (the precedent is
 * nodus_witness_v2_local_index_find). The RESTART path: scan
 * `witness->data_path` for a `witness_<32 hex>.db`, adopt the
 * lexicographically smallest valid name, open it, and run the SAME
 * post-open integrity gate `nodus_witness_create_chain_db` runs.
 *
 * O15A made three guarantees testable here: the gate is not skipped on
 * restart; a filename that does not carry exactly 32 hex characters is
 * IGNORED rather than parsed into a zero-padded chain id; and selection
 * follows a stable total order over names instead of readdir order.
 *
 * @return 0 with the database open and `chain_id` set, -1 when no usable
 *         chain database was found (pre-genesis) or the gate refused one.
 */
int nodus_witness_scan_chain_db(nodus_witness_t *witness);

int nodus_witness_create_chain_db(nodus_witness_t *witness,
                                    const uint8_t *chain_id);

/**
 * ORCHESTRATOR delta 10 (R3-W3-C2a-18) — EXPORTED, was `static
 * witness_cmt_live_init` (nodus_witness.c). Constructs the cometbft
 * startup table and the two reactors over the p2p host's seam
 * (`witness->p2p`, which must exist) for a version-3 chain: the SAME
 * construction `nodus_witness_init` runs on a version-3 chain at process
 * start, now also callable a second way — by the pinned-genesis joiner,
 * immediately after its own `nodus_witness_scan_chain_db(w)` (above)
 * adopts a chain mid-life. Without this second call, an adopted joiner
 * holds the chain (role set by the SAME post-open gate this scan runs)
 * but never runs consensus and never catches up — there is no blocksync
 * in this port; catch-up is the reactor's own stored-part gossip, which
 * needs the reactor this function builds. See the function's own doc
 * comment in nodus_witness.c for the full precondition proof (both
 * callers reach it only after `v2_successor`/`v2_chain32` are set by the
 * SAME gate, with `w->host`/`w->data_path` already populated at
 * process start either way) and why no tick can land between a caller's
 * scan and its call to this function.
 *
 * The entry guard (an already-populated `cmt_node`/`cmt_conr`/
 * `cmt_memr` refuses with -1, logged) makes a second call over an
 * existing construction safe to attempt — it will never silently leak
 * or double-construct — but no caller is expected to actually trigger
 * it: each of the two callers reaches this function on a path that runs
 * at most once per witness lifetime.
 *
 * @return 0 on success (`witness->cmt_node`/`conr`/`memr`
 *         populated, `cmt_live` false); -1 on any failure (including the
 *         entry guard), with every partial allocation released and the
 *         witness fields left NULL.
 */
int nodus_witness_cmt_live_init(nodus_witness_t *witness);

/**
 * PR 3 / E0 — Orphan bootstrap sentinel check (H-7 startup-side closure).
 *
 * The bootstrap path writes <data_path>/.bootstrap_in_progress BEFORE
 * any chain-DB mutation in handle_genesis_rsp, and unlinks it on the
 * success path. If we boot and the file is still present, a previous
 * FETCH_GENESIS crashed mid-write — partial chain DB may exist with a
 * placeholder block 1 row whose state is NOT authoritative.
 *
 * Action: archive every witness_<hex>.db* file under <data_path> into
 * <data_path>/archive/, unlink the sentinel, and return 1 so the
 * caller knows a recovery occurred. The witness_scan_chain_db() that
 * runs next will then find an empty data_path and the bootstrap state
 * machine will re-run DISCOVER on a clean slate.
 *
 * Returns: 0 if no sentinel present (no-op),
 *          1 if sentinel was present and recovery completed,
 *         -1 on any internal error (caller MUST refuse init).
 */
int nodus_witness_check_orphan_bootstrap_sentinel(const char *data_path);

/**
 * Phase 6 / Task 31 — read the current block fee pool.
 *
 * Returns the accumulated native DNAC fee amount for the in-progress
 * v0.16 stage A.5: nodus_witness_get_block_fee_pool removed with the
 * underlying block_fee_pool field.
 */

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_H */
