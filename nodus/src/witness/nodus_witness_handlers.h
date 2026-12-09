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

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_HANDLERS_H */
