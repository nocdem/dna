/**
 * Nodus — DNAC Client Handlers
 *
 * Handles post-auth "dnac_*" Tier 2 methods:
 *   dnac_spend        — Submit TX for BFT consensus
 *   dnac_nullifier    — Check nullifier spend status
 *   dnac_ledger       — Query ledger entry by tx_hash
 *   dnac_supply       — Query supply state
 *   dnac_utxo         — Query UTXOs by owner fingerprint
 *   dnac_ledger_range — Query range of ledger entries
 *   dnac_roster       — Return witness roster
 *   dnac_v3_block     — One committed version-3 block, paged (scan-v3)
 *   dnac_balance      — One owner's transparent balance per token (scan-v3)
 *   dnac_light_block  — One LightBlock for the light client, behind the
 *                       node-wide limiter below
 *
 * CBOR request:  {"t":N, "y":"q", "q":"dnac_*", "tok":bstr, "a":{...}}
 * CBOR response: {"t":N, "y":"r", "q":"dnac_*", "r":{...}}
 *
 * @file nodus_witness_handlers.h
 */

#ifndef NODUS_WITNESS_HANDLERS_H
#define NODUS_WITNESS_HANDLERS_H

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_p2p.h"   /* HF-11 gauge: the NodeInfo build */

#include "dnac/dnac.h"       /* DNAC_PUBKEY_SIZE */
#include "witness/nodus_witness_cmt_store.h"   /* nodus_cmt_store_t (scan-v3) */
#include "witness/nodus_witness_cmt_host.h"    /* nodus_cmt_host_limits_t     */
#include "nodus/nodus.h"                       /* dnac_node_addrs row type    */

#ifdef __cplusplus
extern "C" {
#endif

/* Forward declarations */
struct nodus_tcp_conn;

/**
 * Dispatch a DNAC client query to the appropriate handler.
 *
 * @param w         Witness context
 * @param conn      Client TCP connection (for sending response)
 * @param payload   Raw CBOR payload (full T2 message)
 * @param len       Payload length
 * @param method    Decoded method name ("dnac_spend", etc.)
 * @param txn_id    Transaction ID for response correlation
 */
void nodus_witness_handle_dnac(nodus_witness_t *w,
                                struct nodus_tcp_conn *conn,
                                const uint8_t *payload, size_t len,
                                const char *method, uint32_t txn_id);

/**
 * scan-v3 — the `dnac_v3_block` answer WITHOUT its send (the handler adds
 * only the argument decode, the store/limits lookup on w->cmt_node and
 * the send; tests call this directly, test_v3_block_query.c). Wire:
 * include/nodus/nodus.h, nodus_client_dnac_v3_block. Sources and
 * fail-closed rules: the block comment above handle_dnac_v3_block in
 * nodus_witness_handlers.c.
 *
 * Pure read: no write, no transaction, no clock. Keeps the last block's
 * decoded bytes in w->v3b_cache between requests (Z-35); the meta and the
 * stored response are read on every request (the block comment above
 * the builder in nodus_witness_handlers.c says when the entry is used).
 *
 * @param store   the node's cometbft store (block store + state store)
 *                over w->db — READ only.
 * @param limits  the node's executor limits: a block whose meta exceeds
 *                them is refused, and `max_evidence` sizes the decode.
 * @param budget  item-byte budget; 0 = NODUS_DNAC_V3_BLOCK_BUDGET_MAX,
 *                clamped to [NODUS_DNAC_V3_BLOCK_BUDGET_MIN, _MAX].
 * @param out     [out] the complete T2 response frame (malloc'd; the
 *                caller frees) on success.
 * @param err_code/err_msg [out] the NODUS_ERR_* code and text the handler
 *                answers with on a refusal.
 * @return 0 / -1 refused (err_code/err_msg set when non-NULL).
 */
int nodus_witness_v3_block_build(nodus_witness_t *w,
                                 nodus_cmt_store_t *store,
                                 const nodus_cmt_host_limits_t *limits,
                                 uint32_t txn_id, uint64_t height,
                                 uint32_t from_index, uint32_t budget,
                                 uint8_t **out, size_t *out_len,
                                 int *err_code, char *err_msg,
                                 size_t err_cap);

/**
 * Z-35 — release the dnac_v3_block decoded-block cache entry
 * (w->v3b_cache); nodus_witness_close calls it. Safe on NULL / no entry.
 */
void nodus_witness_v3_block_cache_free(nodus_witness_t *w);

/** Z-35 — the height of the kept decode; 0 = no entry (diagnostic). */
uint64_t nodus_witness_v3_block_cache_height(const nodus_witness_t *w);

/**
 * scan-v3 — the `dnac_balance` answer WITHOUT its send (the handler adds
 * only the argument decode and the send; tests call this directly,
 * test_v3_block_query.c). Wire: include/nodus/nodus.h,
 * nodus_client_dnac_balance. Sources, the lock rule and the TRANSPARENT-
 * ONLY scope: the block comment above handle_dnac_balance in
 * nodus_witness_handlers.c (decision 2026-09-28-scan-v3-query.md 3a).
 *
 * Pure read: no write, no transaction, no clock, no cache.
 *
 * @param owner   NUL-terminated; must be exactly 128 lowercase hex
 *                characters (refused otherwise: NODUS_ERR_PROTOCOL_ERROR).
 * @param out     [out] the complete T2 response frame (malloc'd; the
 *                caller frees) on success.
 * @param err_code/err_msg [out] the NODUS_ERR_* code and text the handler
 *                answers with on a refusal: PROTOCOL_ERROR (owner),
 *                NOT_FOUND (no version-3 chain), TOO_LARGE (more than
 *                NODUS_DNAC_BALANCE_MAX_TOKENS tokens), INTERNAL_ERROR
 *                (a store fault, an overflow, a malformed row).
 * @return 0 / -1 refused (err_code/err_msg set when non-NULL).
 */
int nodus_witness_dnac_balance_build(nodus_witness_t *w, uint32_t txn_id,
                                     const char *owner,
                                     uint8_t **out, size_t *out_len,
                                     int *err_code, char *err_msg,
                                     size_t err_cap);

/**
 * Light client — the `dnac_light_block` answer WITHOUT its admission and
 * its send (tests call this directly, test_light_block_rpc.c). Wire:
 * include/nodus/nodus.h, nodus_client_dnac_light_block. Sources and
 * fail-closed rules: the block comment above nodus_witness_light_block_build
 * in nodus_witness_handlers.c (decision 2026-10-16-dnac-light-block-rpc.md).
 *
 * Pure read: no write, no transaction, no clock, no cache.
 *
 * @param store   the node's cometbft store — READ only.
 * @param out     [out] the complete T2 response frame (malloc'd; the
 *                caller frees) on success.
 * @param err_code/err_msg [out] the NODUS_ERR_* code and text the handler
 *                answers with on a refusal: PROTOCOL_ERROR (request),
 *                HEIGHT_TOO_HIGH, NOT_FOUND, INTERNAL_ERROR.
 * @return 0 / -1 refused.
 */
int nodus_witness_light_block_build(nodus_cmt_store_t *store,
                                    const uint8_t *payload, size_t len,
                                    uint32_t txn_id,
                                    uint8_t **out, size_t *out_len,
                                    int *err_code, char *err_msg,
                                    size_t err_cap);

/**
 * The node-wide `dnac_light_block` build rate, per second; the bucket
 * holds the same number (a burst of this many, then one build every
 * 1 s / rate). Operator decision 2026-10-19 (BUGS.md Z-44; decision
 * 2026-10-16-dnac-light-block-rpc.md item B4, set after the measurement)
 * on the ORCHESTRATOR's measurement (-O2, one worst-case build — the
 * validator-set replay from the farthest height): 15 ms at 7 validators,
 * 57 ms at 32, 220 ms at 128. At 4/s the worst case holds the witness loop
 * ~60 ms of every second at 7 validators and ~230 ms at 32.
 */
#define NODUS_LIGHT_BLOCK_RATE_PER_SEC 4
#define NODUS_LIGHT_BLOCK_INTERVAL_NS \
    (1000000000LL / (int64_t)NODUS_LIGHT_BLOCK_RATE_PER_SEC)

/**
 * The node-wide limiter in front of the build: a token bucket of
 * NODUS_LIGHT_BLOCK_RATE_PER_SEC refilled NODUS_LIGHT_BLOCK_RATE_PER_SEC
 * per second, kept as its theoretical arrival time. A zeroed struct is a
 * full bucket. NODE-LOCAL admission: nothing in it reaches a block, the
 * state, a vote or replication.
 */
typedef struct {
    int64_t tat_ns;   /* monotonic ns at which the bucket is full again */
} nodus_light_block_limiter_t;

/**
 * Take one token at `now_ns` — a reading of the node's MONOTONIC wait
 * clock (n->mono; never the wall clock).
 *
 * @return true admitted (one token taken); false refused — the limiter is
 *         then unchanged. NULL or an out-of-range `now_ns` is refused.
 */
bool nodus_witness_light_block_admit(nodus_light_block_limiter_t *lim,
                                     int64_t now_ns);

/**
 * Admission, then the build — what handle_dnac_light_block runs, with the
 * node's one limiter and its monotonic `now`; tests pass their own.
 * A refused admission answers -1 with err_code NODUS_ERR_RATE_LIMITED and
 * reads NOTHING: no decode, no store access.
 *
 * @return as nodus_witness_light_block_build.
 */
int nodus_witness_light_block_serve(nodus_light_block_limiter_t *lim,
                                    int64_t now_ns,
                                    nodus_cmt_store_t *store,
                                    const uint8_t *payload, size_t len,
                                    uint32_t txn_id,
                                    uint8_t **out, size_t *out_len,
                                    int *err_code, char *err_msg,
                                    size_t err_cap);

/* ── Finished light blocks kept ready (plan docs/plans/approved/2026-12-29-
 * wallet-node-list.md 7.3 N-a and D5) ────────────────────────────────────
 *
 * The NODUS_LB_KEPT_MAX newest FINISHED heights are built once each, when
 * the block above them is saved, and held in memory as the light block's
 * bytes. A height is finished when the block above it is stored: its commit
 * is then the canonical one, the very bytes the build answers for it today
 * (blocks.go:166-174: the seen commit only at the newest height). So the tip
 * is never kept, and nothing is kept while the node is catching up.
 *
 * Decision 2026-10-16-dnac-light-block-rpc.md B4 rejected a cache because
 * "the attacker picks a new height each time". Here no request can cause a
 * build of a kept height: the node builds it itself, one height per saved
 * block, and a height that is not kept is answered by the present way with
 * the present limits (departure D5 of the plan, named with its approval).
 *
 * NODE-LOCAL: no kept block reaches a block, a vote, a root or replication;
 * the store is only READ; the only clock is none. Memory is bounded by
 * NODUS_LB_KEPT_MAX answers of at most NODUS_DNAC_LIGHT_BLOCK_MAX_BYTES
 * (949 929 bytes at 128 validators, about 7.4 KB per validator): 1.7 MB at 7
 * validators, 7.6 MB at 32, 30 MB at 128. Loop thread only. */
#ifndef NODUS_LB_KEPT_MAX
#define NODUS_LB_KEPT_MAX 32
#endif

/** One kept answer (opaque; owned by the witness). */
typedef struct nodus_lb_kept_entry nodus_lb_kept_entry_t;

/** The job the block-saved hook runs (nodus_witness_cmt_node.c): keep height
 *  tip - 1. Returns nothing and never reaches the block: a failure is logged
 *  and that height is simply not kept. Without a version-3 chain, a consensus
 *  node with its store, or while the node waits for block sync, nothing is
 *  kept (and what was kept is dropped). */
void nodus_witness_lb_keep_after_save(nodus_witness_t *w);

/** The same job with the store and the catching-up state given (the hook's
 *  body; tests call it). Keeps height `bs_height - 1` of `store` when it is
 *  at least 1: builds it ONCE with the build's own code, drops the entries
 *  outside the newest NODUS_LB_KEPT_MAX finished heights, and drops ALL of
 *  them
 *   - when `catching_up`;
 *   - when the store's database handle changed - checked FIRST, also for a
 *     store below height 2 that keeps nothing;
 *   - when the block below the new one is not kept (a failed build, a restart,
 *     a first block): the store holds one unbroken run of blocks ending at the
 *     new height, so the kept ones must be an unbroken run ending at it too,
 *     and a chain that changed under the node cannot leave old blocks behind;
 *   - when the kept block below is not the one the new block names as its
 *     predecessor (the chain changed).
 *  @return 0 kept or nothing to keep, -1 the height could not be built (the
 *  slot is left empty). */
int nodus_witness_lb_keep(nodus_witness_t *w, nodus_cmt_store_t *store,
                          bool catching_up);

/** The kept answer for the request `payload`, or NULL when the request is
 *  not for a kept height (malformed, h = 0, the newest height, a height below
 *  the store's base, one that is not kept, or a request longer than
 *  LBK_PEEK_MAX_LEN (1024) bytes, which is not even decoded here): the caller
 *  then takes the present way WITH THE PRESENT LIMITS (admission by class and
 *  the 4 builds first), which answers every one of those exactly as before. Reads
 *  nothing from the store but its in-memory height and base. `*frame_len` is
 *  the exact size of the frame nodus_witness_lb_kept_frame makes for
 *  `txn_id`. */
const nodus_lb_kept_entry_t *
nodus_witness_lb_kept_find(nodus_witness_t *w, nodus_cmt_store_t *store,
                           const uint8_t *payload, size_t len,
                           uint32_t txn_id, size_t *frame_len);

/** The complete T2 response frame of a kept entry for `txn_id` (malloc'd):
 *  the bytes nodus_witness_light_block_build answers for the same height,
 *  made by the same encoder. @return 0 / -1. */
int nodus_witness_lb_kept_frame(const nodus_lb_kept_entry_t *e,
                                uint32_t txn_id, uint8_t **out,
                                size_t *out_len);

/** The height of a kept entry (tests). */
uint64_t nodus_witness_lb_kept_height(const nodus_lb_kept_entry_t *e);

/** How many entries are kept right now (tests, the measurement). */
size_t nodus_witness_lb_kept_count(const nodus_witness_t *w);

/** Free every kept answer (nodus_witness_close). NULL-safe. */
void nodus_witness_lb_kept_free(nodus_witness_t *w);

/* ── dnac_light_evidence — the evidence submission method (HF-10 WP2) ───
 *
 * Plan docs/plans/approved/2026-12-04-hf10.md §5.4, P-17. A light client
 * (nodus-light) sends the light-client-attack evidence it detected over
 * the pinned session. Request: "a": {"ev": bstr} — the BODY of the
 * reference's LightClientAttackEvidence proto (the bytes of the Evidence
 * wrapper's branch 2). Response: "r": {"st": u64}: 0 added, already known
 * or the evidence rule set not in force (answered without adding, plan
 * 4.4); 1 provably invalid; 2 not judgeable now / a local read failure
 * (nobody is blamed, revision 2 A-1). A malformed body is
 * PROTOCOL_ERROR. The method name is an implementation choice, beside
 * dnac_light_block.
 *
 * Order: the PER-CONNECTION bucket (kept in the connection object, before
 * any decode), the node-wide PRE-DECODE cap (counts every submission that
 * got that far), decode of the request, ValidateBasic of the evidence, the cheap pool checks (rule set
 * in force, not already pending or committed), and only THEN the
 * node-wide token — which stands in front of the expensive part, the
 * commit verification in the pool's AddEvidence (plan 5.4). So malformed,
 * duplicate or inert submissions cannot use up the node-wide budget.
 * Intake never returns the FAULT class.
 */

/** The node-wide submission rate, per second; the bucket holds the same
 *  number. PLACEHOLDER: main sets the value after measurement (two full
 *  commit verifications per submission, plan 5.4). */
#define NODUS_EVIDENCE_SUBMIT_RATE_PER_SEC 1 /* set by measurement, plan §5.4 */
#define NODUS_EVIDENCE_SUBMIT_INTERVAL_NS \
    (1000000000LL / (int64_t)NODUS_EVIDENCE_SUBMIT_RATE_PER_SEC)

/** The per-connection rate in front of the cheap checks (a decode of up to
 *  1 MiB each). The transport already allows at most NODUS_MAX_CONNS_PER_IP
 *  connections per peer IP (nodus_tcp.h), so the decode work one IP can
 *  cause is bounded by that count times this rate. No node-wide bucket sits
 *  in front of the decode: junk could drain it and refuse honest
 *  submissions. PLACEHOLDER, set by measurement like the node-wide one. */
#define NODUS_EVIDENCE_CONN_RATE_PER_SEC 2 /* set by measurement, plan §5.4 */
#define NODUS_EVIDENCE_CONN_INTERVAL_NS \
    (1000000000LL / (int64_t)NODUS_EVIDENCE_CONN_RATE_PER_SEC)

/** Token bucket in its theoretical-arrival-time form, like
 *  nodus_light_block_limiter_t; zeroed = full. Node-local admission. */
typedef struct {
    int64_t tat_ns;
} nodus_evidence_limiter_t;

/** Take one node-wide token at `now_ns` (the node's MONOTONIC wait clock).
 *  @return true admitted; false refused (limiter unchanged). */
bool nodus_witness_evidence_admit(nodus_evidence_limiter_t *lim,
                                  int64_t now_ns);
/** The same for one connection's bucket (NODUS_EVIDENCE_CONN_RATE_PER_SEC). */
bool nodus_witness_evidence_conn_admit(nodus_evidence_limiter_t *lim,
                                       int64_t now_ns);

/**
 * Per-connection admission, decode, ValidateBasic, the cheap pool checks,
 * node-wide admission, AddEvidence — what the handler runs.
 * `pool` NULL = the node has no evidence service (NOT_FOUND). Nothing is
 * decoded before the per-connection admission; the node-wide token is
 * taken only for a valid, new item.
 * @return 0 and the complete T2 response frame in `*out` (malloc'd); -1
 *         with `*err_code` / `err_msg` (RATE_LIMITED, PROTOCOL_ERROR,
 *         NOT_FOUND, INTERNAL_ERROR).
 */
int nodus_witness_evidence_submit(nodus_evidence_limiter_t *conn_lim,
                                  nodus_evidence_limiter_t *lim,
                                  int64_t now_ns, cmt_evpool_t *pool,
                                  const uint8_t *payload, size_t len,
                                  uint32_t txn_id,
                                  uint8_t **out, size_t *out_len,
                                  int *err_code, char *err_msg,
                                  size_t err_cap);

struct nodus_tcp_conn;

/** What the handler runs: `nodus_witness_evidence_submit` with the bucket
 *  stored IN the connection object (nodus_tcp_conn_t.evidence_tat_ns — it
 *  lives exactly as long as the connection) and the node's one node-wide
 *  limiter. */
int nodus_witness_evidence_submit_conn(struct nodus_tcp_conn *conn,
                                       int64_t now_ns, cmt_evpool_t *pool,
                                       const uint8_t *payload, size_t len,
                                       uint32_t txn_id,
                                       uint8_t **out, size_t *out_len,
                                       int *err_code, char *err_msg,
                                       size_t err_cap);

/* ── HF-11 governance reads (plan docs/plans/approved/2026-12-09-hf11.md
 * §2.5 steps 9, 10; operator Q-11 (a): the gauge is display only) ────────
 *
 *   dnac_gov_proposals   the proposals of the S22 tables, newest first
 *   dnac_upgrade_gauge   the build every seat of the governing committee
 *                        announced in its 4004 NodeInfo
 *
 * Both answer from THIS node's committed tip, read-only (the node-local
 * display class of dnac_node_duties: no root, vote or validity path reads
 * them). Their wire is documented above their handlers in
 * nodus_witness_handlers.c and decoded by include/nodus/nodus_client_gov.h.
 *
 * The seat lookup of the gauge is replaceable so a test can answer for
 * seats without a 4004 host: `fn(w, pk, out)` returns what
 * nodus_witness_p2p_build_by_pk returns (0 a connected peer, 1 this node,
 * 2 unknown). NULL restores the real lookup. Tests only. */
typedef int (*nodus_gauge_lookup_fn)(nodus_witness_t *w,
                                     const uint8_t pk[NODUS_PK_BYTES],
                                     nodus_witness_p2p_build_t *out);
void nodus_witness_gauge_lookup_set(nodus_gauge_lookup_fn fn);

/* ══════════════════════════════════════════════════════════════════════
 * Light storage node, package 3 — fair admission on 4001 and the rows
 * method
 *
 * Plan docs/plans/approved/2026-12-23-light-storage-node.md §5.11 "Fair
 * admission", §6.1, §6.2; decisions 2026-10-16-dnac-light-block-rpc.md (B4:
 * the node-wide total of 4 light blocks a second stays, a refusal comes
 * before any read OF THE ANSWER - the light block's store, the proof's tries,
 * the rows' tables; the admission itself reads the committed tip and, at an
 * epoch change, the two frozen member sets, at most once a second; no cache),
 * 2026-10-21-kurultay-29-summary.md (Q2 "Hep en
 * yeni kanıt", Q4 "Olmaz bu": no list with a cap),
 * 2026-12-23-kurultay-61-light-storage-node-summary.md (objection 8).
 *
 * THE PROBLEM. Light blocks, proofs and hash lists have one limit per node
 * for everyone, and a 4001 identity is free: one stranger with a session to
 * each node can take most of it, and light nodes then miss epochs, fail
 * probes and lose pay.
 *
 * THE RULE (§5.11). Inside the node-wide total each kind has a part kept
 * for MEMBERS - sessions whose authenticated key is in set(H) or set(H-E) -
 * and a smaller part for everyone else. A member has its own small limit,
 * counted by its KEY (a reconnect gains nothing). The members' bucket does
 * not lie idle: a stranger whose own bucket is empty may take from it while
 * it is FULL; it holds at least 2 answers, so a member that arrives suddenly
 * still finds one. A stranger never takes the last free reader thread
 * (stranger_reader_reserve). Hash lists (1.1 MB each) are for members only,
 * and at most one is read at a time per node.
 *
 * NODE-LOCAL. Everything here decides only whether THIS node answers now:
 * it reads committed data (the two frozen sets) and the node's monotonic
 * wait clock through the caller, and nothing it keeps reaches a block, a
 * vote, a root or replication. One thread (the witness loop) owns it.
 *
 * THE NUMBERS. The plan fixes only: light blocks 3 of 4 a second for
 * members, proofs 2 readers / 2 a second with 1.5 of them for members, hash
 * lists 1 a second, a bucket of at least 2 for members. Every other value
 * below (the strangers' buckets, the per-key limits, the rows' rates) was
 * chosen with this code. The values stayed after the measurement of
 * 2026-12-24 (nodus/tests/bench_storage_limits.c: rows and proofs; light
 * blocks and hash lists were not measured) and went out with nodus 0.27.2
 * (decision docs/plans/decisions/2026-12-25-node-release-proof-service.md);
 * each can be replaced by -D at build time or, in a test, through
 * nodus_witness_fair_adm_configure.
 * ══════════════════════════════════════════════════════════════════════ */

typedef enum {
    NODUS_ADM_LIGHT_BLOCK = 0,   /* dnac_light_block                       */
    NODUS_ADM_PROOF       = 1,   /* dnac_state_proof                       */
    NODUS_ADM_ROWS        = 2,   /* dnac_storage_rows, tables 1..5 and 7   */
    NODUS_ADM_HASHLIST    = 3,   /* dnac_storage_rows, table 6             */
    NODUS_ADM_KINDS       = 4
} nodus_adm_kind_t;

typedef enum {
    NODUS_ADM_STRANGER = 0,
    NODUS_ADM_MEMBER   = 1
} nodus_adm_class_t;

typedef enum {
    NODUS_ADM_OK                  = 0,
    NODUS_ADM_REFUSED_RATE        = 1,   /* the class's bucket is empty     */
    NODUS_ADM_REFUSED_KEY         = 2,   /* the member's own limit          */
    NODUS_ADM_REFUSED_NOT_MEMBER  = 3,   /* hash list, a stranger           */
    NODUS_ADM_REFUSED_BUSY        = 4,   /* a hash list is already read     */
    NODUS_ADM_REFUSED_BYTES       = 5,   /* the strangers' byte limit (N-b) */
    NODUS_ADM_REFUSED_SHARE       = 6    /* above the address's share and the
                                          * strangers' bucket is not full (N-e) */
} nodus_adm_result_t;

/* The internet address a stranger is counted by (N-e): IPv4 whole, IPv6 as
 * ONE address (family 6, key zero). */
typedef struct {
    uint8_t family;      /* 4 or 6 */
    uint8_t key[8];      /* IPv4: 4 bytes + 4 zero; IPv6: zero */
} nodus_adm_addr_t;

/* A bucket: one answer per `interval_ns`, `burst` answers at most; interval
 * 0 = the bucket gives nothing. */
typedef struct {
    int64_t  member_interval_ns;
    uint32_t member_burst;           /* >= 2 (the plan's "at least 2")      */
    int64_t  stranger_interval_ns;
    uint32_t stranger_burst;
    int64_t  key_interval_ns;        /* one member's own limit, 0 = none    */
    uint32_t key_burst;
} nodus_adm_kind_limits_t;

/* The share of ONE internet address inside the strangers' part (plan 7.3
 * N-e): bytes, proofs and row requests, each a bucket of its own. `table` 0 =
 * the share is off. */
typedef struct {
    int64_t  bytes_per_sec;       /* 0 = no byte share                       */
    int64_t  bytes_burst;         /* bytes                                    */
    int64_t  proof_interval_ns;   /* 0 = no proof share                       */
    uint32_t proof_burst;
    int64_t  rows_interval_ns;    /* 0 = no row-request share                 */
    uint32_t rows_burst;
    int64_t  lb_interval_ns;      /* 0 = no share of BUILT light blocks (a
                                   * kept block takes no such token)          */
    uint32_t lb_burst;
    uint32_t table;               /* addresses held at once, 0 = share off    */
} nodus_adm_share_t;

/* What the admission hands back for the charge of the answer that follows
 * (wallet node list plan 7.3 N-b, N-e): `stranger` - the answer's bytes go to
 * the strangers' bucket; `addr_set` - and to the bucket of `addr`, because the
 * request was served WITHIN the address's share. A request served above the
 * share (spare capacity: nobody else was asking), from an address that is not
 * known or found no slot, has addr_set false: bytes served from spare
 * capacity do not use up what the address is guaranteed. A member: neither. */
typedef struct nodus_adm_charge_s {
    bool             stranger;
    bool             addr_set;
    nodus_adm_addr_t addr;
} nodus_adm_charge_t;

typedef struct {
    nodus_adm_kind_limits_t kind[NODUS_ADM_KINDS];
    /** Idle reader threads a stranger's request must leave free. */
    unsigned stranger_reader_reserve;
    /** N-b: bytes a second to ALL strangers together, whatever the kind
     *  (kept blocks, built blocks, proofs, rows); 0 = off. A stranger's
     *  answer is charged to it; a member's is not. */
    int64_t  stranger_bytes_per_sec;
    int64_t  stranger_bytes_burst;
    /** N-e: what one address may use of the strangers' part. */
    nodus_adm_share_t addr;
} nodus_adm_limits_t;

/* answers per 1000 seconds, so that 1.5 a second is a whole number */
#define NODUS_ADM_MILLI_NS(per_1000_s)  (1000000000000LL / (int64_t)(per_1000_s))

/* Plan §5.11 "The limits": light blocks 3 of the node's 4 a second for
 * members. The stranger part is the rest (1 a second). */
#ifndef NODUS_ADM_LB_MEMBER_MILLI
#define NODUS_ADM_LB_MEMBER_MILLI     3000
#endif
#ifndef NODUS_ADM_LB_STRANGER_MILLI
#define NODUS_ADM_LB_STRANGER_MILLI   1000       /* 4 - 3 */
#endif
/* Plan §5.11: proofs 2 a second, 1.5 of them for members. Wallet node list
 * plan 7.3 N-d: 5 a second in all (NODUS_STATE_PROOF_PRODUCTION_RATE), 1.5
 * for members as before and 3.5 for strangers. 3.5 is a STARTING value for
 * low load: with 100 000 recent transactions one proof takes 330 ms and the
 * strangers get about 3 a second at most (plan 7.3, measurement M7a); the
 * rate the sharing still works at is decided by M7b and built in here. */
#ifndef NODUS_ADM_PROOF_MEMBER_MILLI
#define NODUS_ADM_PROOF_MEMBER_MILLI  1500
#endif
#ifndef NODUS_ADM_PROOF_STRANGER_MILLI
#define NODUS_ADM_PROOF_STRANGER_MILLI 3500      /* 5 - 1.5 */
#endif
/* Plan §5.11: hash lists 1 a second, members only. */
#ifndef NODUS_ADM_HASHLIST_MILLI
#define NODUS_ADM_HASHLIST_MILLI      1000
#endif
/* No plan number: the rows method, and every member's own limit. */
#ifndef NODUS_ADM_ROWS_MEMBER_MILLI
#define NODUS_ADM_ROWS_MEMBER_MILLI   24000
#endif
#ifndef NODUS_ADM_ROWS_STRANGER_MILLI
#define NODUS_ADM_ROWS_STRANGER_MILLI 8000
#endif
#ifndef NODUS_ADM_KEY_LB_MILLI
#define NODUS_ADM_KEY_LB_MILLI        1000
#endif
#ifndef NODUS_ADM_KEY_PROOF_MILLI
#define NODUS_ADM_KEY_PROOF_MILLI     500
#endif
#ifndef NODUS_ADM_KEY_ROWS_MILLI
#define NODUS_ADM_KEY_ROWS_MILLI      4000
#endif
/* one hash list per 10 s: it belongs to one segment file of 17280 blocks, and
 * a build needs two (its own and the next segment's for the last hash) */
#ifndef NODUS_ADM_KEY_HASHLIST_MILLI
#define NODUS_ADM_KEY_HASHLIST_MILLI  100
#endif
#ifndef NODUS_ADM_STRANGER_READER_RESERVE
#define NODUS_ADM_STRANGER_READER_RESERVE 1u     /* "never the last free reader" */
#endif

/* Bursts. The node-wide bucket BEHIND the admission (the light block's
 * NODUS_LIGHT_BLOCK_RATE_PER_SEC, the proof service's burst) must hold at least
 * the SUM of the members' and the strangers' burst of its kind, or strangers -
 * their own part plus the one token they may borrow - could empty it while the
 * members' bucket still holds an answer, and a member would be refused there
 * although plan §5.11 promises it one. nodus_witness_handlers.c asserts the
 * sums at compile time: light blocks 3 + 1 = 4 = the B4 bucket (decision
 * 2026-10-16-dnac-light-block-rpc.md, unchanged), proofs 2 + 4 = 6 =
 * NODUS_STATE_PROOF_PRODUCTION_BURST (wallet node list plan 7.3 N-d). The
 * strangers' own burst of light blocks is therefore 1; it limits only the
 * answers that are BUILT (a kept height is limited by bytes, N-b). */
#ifndef NODUS_ADM_LB_MEMBER_BURST
#define NODUS_ADM_LB_MEMBER_BURST      3
#endif
#ifndef NODUS_ADM_LB_STRANGER_BURST
#define NODUS_ADM_LB_STRANGER_BURST    1
#endif
#ifndef NODUS_ADM_PROOF_MEMBER_BURST
#define NODUS_ADM_PROOF_MEMBER_BURST   2
#endif
/* Wallet node list plan 7.3 N-d: the strangers' burst of proofs is 4 (was 1),
 * so the proof service's common bucket holds 2 + 4 = 6
 * (NODUS_STATE_PROOF_PRODUCTION_BURST, nodus_witness_state_proof.h). */
#ifndef NODUS_ADM_PROOF_STRANGER_BURST
#define NODUS_ADM_PROOF_STRANGER_BURST 4
#endif
#ifndef NODUS_ADM_ROWS_MEMBER_BURST
#define NODUS_ADM_ROWS_MEMBER_BURST    8
#endif
/* N-e: one list refresh asks four tables at once, so the strangers' burst for
 * rows goes from 2 to 4. */
#ifndef NODUS_ADM_ROWS_STRANGER_BURST
#define NODUS_ADM_ROWS_STRANGER_BURST  4
#endif
#ifndef NODUS_ADM_HASHLIST_BURST
#define NODUS_ADM_HASHLIST_BURST       2
#endif
/* One member's own bursts and rates (NODUS_ADM_KEY_*) are below the members'
 * bucket of their kind, so one member can neither take it all at one instant
 * nor hold it empty (plan §5.11: "one member cannot take it all");
 * nodus_witness_handlers.c asserts it at compile time. */
#define NODUS_ADM_KEY_LB_BURST         2
#define NODUS_ADM_KEY_PROOF_BURST      1
#define NODUS_ADM_KEY_ROWS_BURST       4
#define NODUS_ADM_KEY_HASHLIST_BURST   1

/* ── Wallet node list plan 7.3: what strangers (wallets) may use ──────────
 * Every number below is a STARTING value of the plan (N-b, N-e) that the
 * measurements M6, M7a and M7b may change, so each can be replaced with -D at
 * build time and, in a test or the measuring program, through
 * nodus_witness_fair_adm_configure. N-a is NODUS_LB_KEPT_MAX above, N-c is
 * NODUS_CHAIN_RATE_LIGHT_BLOCK_UNITS (nodus_server.h), N-d is the two proof
 * rates and the two proof bursts above together with
 * NODUS_STATE_PROOF_PRODUCTION_RATE / _BURST (nodus_witness_state_proof.h:
 * the proof service's own total, which handlers.c asserts against them).
 *
 * N-b. Bytes a second for ALL answers of the four kinds to strangers
 * together: kept blocks, built blocks, proofs and rows. The operator was told
 * "her node saniyede en çok 2 MB hat harcar" (plan 7.3). Burst = one second. */
#ifndef NODUS_ADM_STRANGER_BYTES_PER_SEC
#define NODUS_ADM_STRANGER_BYTES_PER_SEC  2000000
#endif
#ifndef NODUS_ADM_STRANGER_BYTES_BURST
#define NODUS_ADM_STRANGER_BYTES_BURST    2000000
#endif
/* The light block of a full validator set (CMT_VALSET_MAX = 128) is at most
 * cmt_pb_light_block_upper_bound(128, 128) = 949 929 bytes (shared/dnac/
 * cmt_light_block.c); test_light_block_rpc.c pins that this equals the codec's
 * bound. The wire ceiling NODUS_DNAC_LIGHT_BLOCK_MAX_BYTES (1 MiB) is above it. */
#define NODUS_ADM_LIGHT_BLOCK_LARGEST  949929u
/* N-e. One internet address gets one tenth of the strangers' part: bytes,
 * proofs and row requests. The divisor is a setting of its own so that the
 * measuring program can try others (plan 6.6 M7b). The bursts are the plan's:
 * 1 000 000 bytes admit one block of the largest size (949 929 bytes plus its
 * frame), 4 proofs, 4 row requests (one list refresh asks four tables). */
#ifndef NODUS_ADM_ADDR_SHARE_DIV
#define NODUS_ADM_ADDR_SHARE_DIV          10
#endif
#ifndef NODUS_ADM_ADDR_BYTES_PER_SEC
#define NODUS_ADM_ADDR_BYTES_PER_SEC \
    (NODUS_ADM_STRANGER_BYTES_PER_SEC / NODUS_ADM_ADDR_SHARE_DIV)
#endif
#ifndef NODUS_ADM_ADDR_BYTES_BURST
#define NODUS_ADM_ADDR_BYTES_BURST        1000000
#endif
#ifndef NODUS_ADM_ADDR_PROOF_MILLI
#define NODUS_ADM_ADDR_PROOF_MILLI \
    (NODUS_ADM_PROOF_STRANGER_MILLI / NODUS_ADM_ADDR_SHARE_DIV)   /* 350 */
#endif
#ifndef NODUS_ADM_ADDR_PROOF_BURST
#define NODUS_ADM_ADDR_PROOF_BURST        4
#endif
#ifndef NODUS_ADM_ADDR_ROWS_MILLI
#define NODUS_ADM_ADDR_ROWS_MILLI \
    (NODUS_ADM_ROWS_STRANGER_MILLI / NODUS_ADM_ADDR_SHARE_DIV)    /* 800 */
#endif
#ifndef NODUS_ADM_ADDR_ROWS_BURST
#define NODUS_ADM_ADDR_ROWS_BURST         4
#endif
/* BUILT light blocks (the tip, a height below the newest 32) have a share of
 * their own: one tenth of the strangers' 1 a second (0.1 a second, burst 4).
 * Without it one address takes all of the strangers' built blocks (measured:
 * 3.0 a second, 1 of their own and 2 borrowed from the members). A kept block
 * takes no such token: it costs no build and is limited by bytes. */
#ifndef NODUS_ADM_ADDR_LB_MILLI
#define NODUS_ADM_ADDR_LB_MILLI \
    (NODUS_ADM_LB_STRANGER_MILLI / NODUS_ADM_ADDR_SHARE_DIV)      /* 100 */
#endif
#ifndef NODUS_ADM_ADDR_LB_BURST
#define NODUS_ADM_ADDR_LB_BURST           4
#endif
/* The table of addresses is a fixed array: memory is bounded by this
 * constant (4096 slots of 48 bytes = 192 KB), never by what clients send.
 * A slot whose four buckets are full again is free to reuse, so only an
 * address that was active in the last seconds holds one (a full byte bucket
 * takes burst / rate = 5 s, a proof bucket 4 / 0.35 = 11.4 s). When more
 * addresses than that are active at once, the newcomer finds no slot and is
 * handled as an address that is not known: it gets no share of its own and is
 * served only while the strangers' bucket is full. */
#ifndef NODUS_ADM_ADDR_TABLE
#define NODUS_ADM_ADDR_TABLE              4096u
#endif
/* How many slots a lookup looks at (the table is a hash of the address with
 * linear probing over this many slots): the work of one admission is bounded. */
#define NODUS_ADM_ADDR_PROBE              8u

/** The members' capacity: set(H) and set(H-E), 1024 each (DNA_V2_STORAGE_SET_CAP). */
#define NODUS_ADM_MEMBERS_MAX  2048u

void nodus_adm_limits_default(nodus_adm_limits_t *lim);

typedef struct nodus_fair_adm nodus_fair_adm_t;

/** `lim` NULL = nodus_adm_limits_default. NULL on a limit below the plan's
 *  floor (a members' burst under 2) or an allocation failure. */
nodus_fair_adm_t *nodus_fair_adm_new(const nodus_adm_limits_t *lim);
void nodus_fair_adm_free(nodus_fair_adm_t *a);

/** Replace the members (64-byte fingerprints, any order, duplicates
 *  collapsed, at most NODUS_ADM_MEMBERS_MAX). A member that stays keeps its
 *  own counters. @return 0 / -1. */
int nodus_fair_adm_set_members(nodus_fair_adm_t *a,
                               const uint8_t (*fps)[64], size_t n);
bool nodus_fair_adm_is_member(const nodus_fair_adm_t *a, const uint8_t fp[64]);
size_t nodus_fair_adm_member_count(const nodus_fair_adm_t *a);

/** One admission at `now_ns` (the node's monotonic wait clock). `fp` is the
 *  asker's authenticated key fingerprint, NULL when the connection has none
 *  (a stranger). A refusal changes nothing. For NODUS_ADM_HASHLIST an OK
 *  marks one list as being read: the caller MUST call
 *  nodus_fair_adm_hashlist_done when that read has ended (answered, dropped
 *  or never started). */
nodus_adm_result_t nodus_fair_adm_admit(nodus_fair_adm_t *a,
                                        nodus_adm_kind_t kind,
                                        const uint8_t *fp, int64_t now_ns);
void nodus_fair_adm_hashlist_done(nodus_fair_adm_t *a);

typedef struct {
    uint64_t admitted[2][NODUS_ADM_KINDS];     /* [class][kind]              */
    uint64_t refused_rate[2][NODUS_ADM_KINDS];
    uint64_t refused_key[NODUS_ADM_KINDS];
    uint64_t refused_not_member[NODUS_ADM_KINDS];
    uint64_t refused_busy;
    uint64_t borrowed[NODUS_ADM_KINDS];        /* strangers served from the
                                                * members' full bucket       */
    /* wallet node list plan 7.3 */
    uint64_t refused_bytes[NODUS_ADM_KINDS];   /* strangers: N-b, by kind     */
    uint64_t refused_share[NODUS_ADM_KINDS];   /* strangers: N-e, by kind     */
    uint64_t kept_admitted[2];                 /* [class] kept light blocks   */
    uint64_t over_share_served[NODUS_ADM_KINDS]; /* above the share, served
                                                  * because the bucket was full */
    uint64_t bytes_charged;                    /* N-b: bytes charged in all   */
    uint64_t addr_no_slot;                     /* an address that found no
                                                * slot (table full of active
                                                * addresses)                  */
} nodus_fair_adm_counters_t;
nodus_fair_adm_counters_t nodus_fair_adm_counters(const nodus_fair_adm_t *a);

/** Addresses the table holds right now (not idle), for the measurement. */
size_t nodus_fair_adm_addr_active(const nodus_fair_adm_t *a, int64_t now_ns);

/** Admission with the strangers' limits of wallet node list plan 7.3. A
 *  member (`fp` in the members) is admitted exactly as by
 *  nodus_fair_adm_admit. A stranger, in this order, changes nothing on a
 *  refusal:
 *   1. N-b: the strangers' byte bucket must hold something (the size of the
 *      answer is not known yet: it is charged afterwards, see
 *      nodus_fair_adm_charge_bytes) - else REFUSED_BYTES;
 *   2. N-e: its address (NULL = not known) must have a token of its own in
 *      the bucket of this kind (proofs, rows) and something in its byte
 *      bucket; if not, or if the address is not known or found no slot, the
 *      request is served ONLY while the strangers' bucket of this kind and
 *      the strangers' byte bucket are both full (the node is idle for them) -
 *      else REFUSED_SHARE;
 *   3. the strangers' own bucket of the kind, then - ONLY for a request
 *      served within its address's share - the one token they may borrow from
 *      the members' full bucket, exactly as nodus_fair_adm_admit
 *      (REFUSED_RATE). A request served above the share (or from an address
 *      that is not known or has no slot) takes a token of the strangers' own
 *      bucket, which is full by step 2, and never one borrowed from the
 *      members: the members' spare token is for addresses within their share.
 *  The address's token is taken only when the request was admitted. Built
 *  light blocks have a bucket of the address like proofs and rows
 *  (limits.addr.lb_*); a KEPT block takes none. With the byte limit off
 *  (limits.stranger_bytes_per_sec 0) step 1 is skipped, with the share off
 *  (limits.addr.table 0) step 2 is and everything stays as before the share
 *  existed (own, then borrow). */
nodus_adm_result_t nodus_fair_adm_admit_from(nodus_fair_adm_t *a,
                                             nodus_adm_kind_t kind,
                                             const uint8_t *fp,
                                             const nodus_adm_addr_t *addr,
                                             int64_t now_ns);

/** The same, handing back what the charge of the answer is to go to
 *  (nodus_adm_charge_t); `charge` may be NULL. */
nodus_adm_result_t nodus_fair_adm_admit_from_ex(nodus_fair_adm_t *a,
                                                nodus_adm_kind_t kind,
                                                const uint8_t *fp,
                                                const nodus_adm_addr_t *addr,
                                                int64_t now_ns,
                                                nodus_adm_charge_t *charge);

/** Admission of a KEPT light block, whose size is known before it is sent:
 *  `bytes` is the whole frame. A member is admitted as by
 *  nodus_fair_adm_admit(LIGHT_BLOCK) (its own limits; no build is taken - the
 *  caller does not reach the 4-builds limiter). A stranger takes no light
 *  block token of its own (the kept answer needs no build); only the bytes
 *  count: the strangers' bucket must hold `bytes` (REFUSED_BYTES), its
 *  address's byte bucket must hold them or the strangers' byte bucket must be
 *  full (REFUSED_SHARE). It is charged BEFORE the send, at once, because it
 *  has to fit first: to the strangers' bytes, and to the address's only when
 *  it was served within the address's share. (The other kinds are charged
 *  after the send, for the bytes that were sent.) */
nodus_adm_result_t nodus_fair_adm_admit_kept(nodus_fair_adm_t *a,
                                             const uint8_t *fp,
                                             const nodus_adm_addr_t *addr,
                                             uint64_t bytes, int64_t now_ns);

/** Charge `bytes` of an answer to a stranger after it was built and SENT (a
 *  built light block, a proof, rows): to the strangers' byte bucket and, when
 *  `addr` is given (the admission handed it back: the request was served
 *  within the address's share), to the address's. ONE RULE FOR ALL FOUR KINDS:
 *  bytes served above the share (spare capacity) are charged to the
 *  strangers' bytes only, bytes within the share to both - spare capacity must
 *  not use up what an address is guaranteed. The bucket may go into debt: the
 *  admission above lets a request in while the bucket holds anything, so
 *  the strangers get at most the limit plus ONE answer for each request that
 *  is in work (a built block: 1; proofs: the readers; rows: the read
 *  service's readers and queue). Debt is bounded to NODUS_ADM_DEBT_MAX_NS. */
void nodus_fair_adm_charge_bytes(nodus_fair_adm_t *a,
                                 const nodus_adm_addr_t *addr,
                                 uint64_t bytes, int64_t now_ns);

/* The longest time until a byte bucket is full again, whatever was charged (a
 * bound against overflow and against a lock-out for longer than a minute). A
 * burst that needs longer than this to refill is refused as a setting
 * (nodus_fair_adm_new returns NULL): it could never be used up. In force: 1 s
 * for all strangers, 5 s for one address. */
#define NODUS_ADM_DEBT_MAX_NS  (60LL * 1000000000LL)

/* ── the witness binding ─────────────────────────────────────────────── */

/** The witness's admission state, created with the defaults on first use.
 *  NULL on allocation failure. */
nodus_fair_adm_t *nodus_witness_fair_adm(nodus_witness_t *w);

/** Replace the limits (tests, the T5 measurement). Members are kept.
 *  @return 0 / -1. */
int nodus_witness_fair_adm_configure(nodus_witness_t *w,
                                     const nodus_adm_limits_t *lim);

/** Load the members the way the chain defines them, when the epoch of the
 *  committed tip changed: set(H) and set(H-E), H = floor(tip / E) x E, from
 *  the committed rows (nodus_witness_storage_set_get). At most one read a
 *  second. A set that does not exist counts as no members. @return 1 loaded,
 *  0 nothing to do, -1 unreadable (the old members stay). */
int nodus_witness_fair_adm_refresh(nodus_witness_t *w, int64_t now_ns);

/** The authenticated key of the asker of `conn`, as a 64-byte fingerprint:
 *  the session key the combined node hands to the dispatcher
 *  (w->req_sess_pk, nodus_witness_dispatch_dnac_session) or, on the split
 *  node, the key the witness IPC preface put on the connection
 *  (conn->peer_id, nodus_witness_ipc.c). @return true when there is one. */
bool nodus_witness_requester_fp(const nodus_witness_t *w,
                                const struct nodus_tcp_conn *conn,
                                uint8_t fp_out[64]);

/** Idle reader threads a stranger's request must leave free (the limits'
 *  stranger_reader_reserve; the default when there is no state). */
unsigned nodus_witness_stranger_reader_reserve(nodus_witness_t *w);

/** Is the key `fp` in set(H) or set(H-E) now? Refreshes first. */
bool nodus_witness_key_is_member(nodus_witness_t *w, const uint8_t fp[64],
                                 int64_t now_ns);

/** Admit one request of `kind` from `conn`. `*member_out` tells the class.
 *  A refusal is already answered on `conn` with RATE_LIMITED; @return true
 *  admitted. */
bool nodus_witness_admit_request(nodus_witness_t *w,
                                 struct nodus_tcp_conn *conn,
                                 nodus_adm_kind_t kind, uint32_t txn_id,
                                 bool *member_out);

/** The same, handing back what the answer's charge goes to
 *  (nodus_fair_adm_admit_from_ex); `charge` may be NULL. The caller carries it
 *  to where the answer is sent and charges only what was sent. */
bool nodus_witness_admit_request_ex(nodus_witness_t *w,
                                    struct nodus_tcp_conn *conn,
                                    nodus_adm_kind_t kind, uint32_t txn_id,
                                    bool *member_out,
                                    nodus_adm_charge_t *charge);

/** The same for a KEPT light block of `bytes` frame bytes
 *  (nodus_fair_adm_admit_kept). */
bool nodus_witness_admit_kept(nodus_witness_t *w, struct nodus_tcp_conn *conn,
                              uint32_t txn_id, uint64_t bytes,
                              bool *member_out);

/** The internet address `conn`'s client is counted by. The split node's
 *  connection carries it from the witness IPC preface (conn->client_bucket);
 *  on the one-program node it is the connection's own address text
 *  (conn->ip: the socket peer, or the real client of a WebSocket Upgrade).
 *  Every IPv6 address is the one address (family 6, key zero): one range
 *  holds very many addresses and no wallet comes over IPv6. @return false
 *  when the address is not known (no text, "unix", does not parse). */
bool nodus_witness_requester_addr(const struct nodus_tcp_conn *conn,
                                  nodus_adm_addr_t *out);

/** Charge a stranger's answer of `bytes` (loop thread): `addr` NULL = not
 *  known. NULL-safe. nodus_witness_admit_request must have admitted the
 *  request as a stranger's. */
void nodus_witness_adm_charge(nodus_witness_t *w, const nodus_adm_addr_t *addr,
                              uint64_t bytes);

/** A hash list read has ended (read service). NULL-safe. */
void nodus_witness_fair_adm_hashlist_done(nodus_witness_t *w);

/* ── dnac_storage_rows (plan §6.1; client side in nodus.h) ───────────── */

/** The longest rows page: 1 105 920 bytes (the table 6 answer). */
#define NODUS_STORAGE_ROWS_MAX_BYTES  1105920u
#define NODUS_STORAGE_ROWS_MAX_FPS    128u

typedef struct {
    unsigned t;                                    /* 1..7                  */
    uint8_t  after[72];
    size_t   after_len;                            /* t = 1..4 only         */
    uint8_t  fps[NODUS_STORAGE_ROWS_MAX_FPS][64];  /* t = 5, 7: ascending   */
    size_t   n_fps;
    uint64_t k;                                    /* t = 6                 */
} nodus_storage_rows_req_t;

/** Decode and validate a request frame. Nothing is read from the database
 *  and nothing is allocated for a refused request.
 *  @return 0, or -1 with NODUS_ERR_PROTOCOL_ERROR and a message. */
int nodus_storage_rows_request_decode(const uint8_t *payload, size_t len,
                                      nodus_storage_rows_req_t *out,
                                      int *err_code, char *err_msg,
                                      size_t err_cap);

/** Build the answer for `req` from the database of `w` INSIDE the caller's
 *  read transaction (the read service opens one per answer: one committed
 *  snapshot). `*frame` is the complete T2 response frame (malloc'd).
 *  `member` is the asker's class: table 6 is answered to members only (a
 *  stranger gets RATE_LIMITED). @return 0, or -1 with the code (PROTOCOL_ERROR,
 *  NOT_FOUND, RATE_LIMITED, INTERNAL_ERROR) and a message. */
int nodus_storage_rows_build(nodus_witness_t *w,
                             const nodus_storage_rows_req_t *req,
                             bool member, uint32_t txn_id,
                             uint8_t **frame, size_t *frame_len,
                             int *err_code, char *err_msg, size_t err_cap);

/** TEST SEAM: the most rows one page of tables 1..4 holds (0 = the byte
 *  ceiling, the production state). Set by tests only, while nothing runs. */
void nodus_storage_rows_set_page_rows(size_t rows);

/* ── dnac_node_addrs (plan 2026-12-29-wallet-node-list 7.1; wire and client
 *    side in nodus.h) ────────────────────────────────────────────────── */

/** The room the answer is built in: 64 rows of at most 102 bytes and the
 *  envelope are 6 579 bytes at most (the answer's stated size is 6.6 KB). */
#define NODUS_NODE_ADDRS_FRAME_MAX  6656u

typedef struct {
    uint8_t fps[NODUS_DNAC_NODE_ADDRS_MAX_FPS][64];  /* strictly ascending */
    size_t  n_fps;                                   /* 1..64              */
} nodus_node_addrs_req_t;

/** Decode and validate a request frame: "fps" exactly once, 1..64 byte
 *  strings of 64 bytes, strictly ascending; unknown keys skipped. Nothing is
 *  read from any store and nothing is allocated.
 *  @return 0, or -1 with NODUS_ERR_PROTOCOL_ERROR and a message. */
int nodus_node_addrs_request_decode(const uint8_t *payload, size_t len,
                                    nodus_node_addrs_req_t *out,
                                    int *err_code, char *err_msg,
                                    size_t err_cap);

/** Encode the answer frame of `n_rows` (0..64) rows, in the order given.
 *  @return 0 and `*len_out`; -1 on NULL, too many rows or a buffer too
 *  small. The handler's own encoder, exported so that the size bound of
 *  the wire and the client decoder can be checked on the node's bytes. */
int nodus_node_addrs_reply_encode(uint32_t txn_id, uint64_t height,
                                  const nodus_dnac_node_addr_t *rows,
                                  size_t n_rows, uint8_t *buf, size_t cap,
                                  size_t *len_out);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_HANDLERS_H */
