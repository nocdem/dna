/**
 * @file shared/dnac/cmt_evpool.h
 * @brief cometbft @v0.38.26 `evidence/pool.go` + `evidence/verify.go`
 *        ported to C for HF-10 (the evidence pool, the verification of
 *        both evidence branches, and the proposer filter).
 *
 * ═══ STATUS: HF-10 WP2 — INERT BELOW THE ACTIVATION GENERATION ═════════
 * The pool consults `env.active` for every block it judges. Below
 * generation 7 it behaves exactly like the empty binding the host has
 * today: pending evidence is none, add / update / report do nothing,
 * `check_evidence` accepts any duplicate-vote list and refuses branch 2
 * (HF-10 §4.4, DV-6).
 * ════════════════════════════════════════════════════════════════════════
 *
 * ── HOW IT DIFFERS FROM THE REFERENCE, AND WHY ─────────────────────────
 *  · NO NODE-LOCAL STATE DECIDES A VERDICT (DV-11, DV-15, DV-16). The
 *    committed set is read from rooted state through `env.committed_has`;
 *    expiry is judged from the block height and N alone (D = 1 ns makes
 *    the time half implied, plan 6.5), before any header is loaded; a
 *    pending entry may skip only the signature re-verification.
 *  · ORDERED VERDICT CLASSES (DV-15, plan 5.1). For block b (state after
 *    b-1) an item is judged by predicates over b and its own bytes, in
 *    this order: height >= b REJECT; expired REJECT; a light-client-attack
 *    item at common height b-1 REJECT; one whose conflicting height is
 *    >= b-1 REJECT; otherwise the reference verification. Only a store
 *    READ FAILURE (or data missing at a height every node holds) is a
 *    FAULT. Intake (gossip, the submission method, the consensus buffer)
 *    never returns FAULT and never blames a sender for "cannot judge".
 *  · THE PROPOSER FILTER (DV-16, plan 5.5): `cmt_evpool_pending` skips a
 *    candidate that the block predicate would refuse, before the count and
 *    byte caps, so a stale pending item cannot stall the chain.
 *  · N comes from `env.max_age_blocks` (the vote-bound constant, P-19), D
 *    is the constant 1 ns of DV-18 and is not a parameter.
 *  · The pending store is an interface (`cmt_evpool_store_t`), implemented
 *    in SQLite by the host (`v2_evidence_pending`, node-local, out of every
 *    root); the pool keeps no list of its own.
 *  · The consensus buffer is bounded (CMT_EVPOOL_BUFFER_MAX); a pair
 *    reported past the bound is dropped. Node-local hygiene: the dropped
 *    pair is not a consensus input.
 *  · The reference's clist / reactor wake-ups are not here; the reactor
 *    (cmt_evr.c) walks the store by cursor.
 *
 * Reference @v0.38.26: evidence/pool.go (:87-131, :134-229, :328-355,
 * :403-433, :459-538), evidence/verify.go (:19-100, :111-160, :168-225,
 * :232-290, :293-317), types/evidence.go. Pin record:
 * docs/plans/decisions/2026-09-30-cometbft-pin-v0.38.26.md. Plan:
 * docs/plans/approved/2026-12-04-hf10.md section 5.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef SHARED_DNAC_CMT_EVPOOL_H
#define SHARED_DNAC_CMT_EVPOOL_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#include "cmt_tmhash.h"
#include "cmt_pb.h"
#include "cmt_evidence.h"
#include "cmt_light_block.h"
#include "cmt_validator_set.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Bound of the consensus buffer (conflicting vote pairs awaiting Update). */
#define CMT_EVPOOL_BUFFER_MAX 64u

/* What `env.load` is asked for / reports found. */
#define CMT_EVPOOL_LOAD_HEADER 1u
#define CMT_EVPOOL_LOAD_COMMIT 2u   /* the CANONICAL commit of the height */
#define CMT_EVPOOL_LOAD_VALSET 4u

/** The node's committed state and stores, as the pool reads them. Every
 *  read is of committed state after the last committed block. */
typedef struct {
    void *ctx;
    /** Generation >= 7 for the block being judged? `*active` false = inert.
     *  CMT_FAULT = the registry read failed. */
    int (*active)(void *ctx, bool *active);
    /** N: evidence max age in blocks (vote-bound constant, P-19). */
    int (*max_age_blocks)(void *ctx, int64_t *n);
    /** Height of the last committed block (state.LastBlockHeight). */
    int (*tip_height)(void *ctx, int64_t *height);
    /** Is this evidence hash in the ROOTED committed set (DV-11)? */
    int (*committed_has)(void *ctx, const uint8_t hash[CMT_TMHASH_SIZE],
                         bool *found);
    /** Load the parts of `want` stored at `height` into `out` (reset by
     *  the pool first; the loader fills `out->header`, `out->commit` with
     *  `out->sigs` as its list, and `out->validator_set`). `*have` reports
     *  which of them exist. CMT_FAULT only on a read failure. */
    int (*load)(void *ctx, int64_t height, unsigned want,
                cmt_light_block_buf_t *out, unsigned *have);
} cmt_evpool_env_t;

/** The node-local pending store, keyed (height, hash) like the reference's
 *  `keySuffix` (pool.go:563-573). `bytes` is the marshal of the Evidence
 *  wrapper (pool.go:228-247 `EvidenceToProto` + `Marshal`). */
typedef struct {
    void *ctx;
    int (*has)(void *ctx, int64_t height, const uint8_t hash[CMT_TMHASH_SIZE],
               bool *found);
    int (*put)(void *ctx, int64_t height, const uint8_t hash[CMT_TMHASH_SIZE],
               const uint8_t *bytes, size_t len);
    int (*del)(void *ctx, int64_t height, const uint8_t hash[CMT_TMHASH_SIZE]);
    /** The first entry strictly after the cursor (none = from the start) in
     *  (height, hash) order. `*found` false = end of the store. A value
     *  longer than `cap` is CMT_REJECT (the pool then deletes it). */
    int (*next)(void *ctx, bool have_cursor, int64_t cursor_height,
                const uint8_t cursor_hash[CMT_TMHASH_SIZE],
                int64_t *height, uint8_t hash[CMT_TMHASH_SIZE],
                uint8_t *buf, size_t cap, size_t *len, bool *found);

    /* ── node-local table of COMMITTED duplicate-vote pairs (operator
     *    2026-12-07, HF-10 final review B-3 b) ───────────────────────────
     * The semantic key of every duplicate-vote item a committed block
     * carried, so that a variant of an already committed pair (the same
     * double sign with another unsigned `validator_index`, hence another
     * evidence hash) is not taken in as fresh evidence. The key is built by
     * `cmt_evpool_dup_key` (documented below: plain length-prefixed fields,
     * NO hash, no domain string). THE TABLE IS NODE-LOCAL: out of every
     * root, never read by apply. The pool reads it ONLY for pool intake
     * (`cmt_evpool_precheck`, `cmt_evpool_add_evidence`, which also serves
     * gossip), the proposer's own selection (`cmt_evpool_pending`) and the
     * conversion of the consensus buffer (`update`). It is NEVER read by
     * `cmt_evpool_check_evidence`, `cmt_evpool_judge` or anything else that
     * decides whether a block is valid, so two nodes whose tables differ
     * still agree on every block. A byzantine proposer can still put
     * variants into its own block; closing that would need a consensus
     * rule (outside this hard fork).
     * ALL THREE ROWS ARE OPTIONAL: a NULL row (or a `dup_has` that fails)
     * means "not known" — the item is judged in full, never rejected, and
     * a block is never faulted for it. `he` is the evidence height
     * (`cmt_evidence_item_height`), the pruning column. */
    int (*dup_has)(void *ctx, int64_t he, const uint8_t *key, size_t key_len,
                   bool *found);
    int (*dup_put)(void *ctx, int64_t he, const uint8_t *key, size_t key_len);
    /** Delete every key whose `he` is below `below_height`. */
    int (*dup_prune)(void *ctx, int64_t below_height);
} cmt_evpool_store_t;

/** The longest `cmt_evpool_dup_key`: 1 + 32 (address) + 8 + 4 + 4 +
 *  2 x (1 + 64 + 4 + 1 + 64). */
#define CMT_EVPOOL_DUPKEY_MAX 320u

/**
 * The semantic key of a duplicate-vote item — exactly what the pool's
 * same-pair comparison reads, as a length-prefixed byte string (injective;
 * all integers big-endian; NO hash and no domain string):
 *   u8 address_len, address        (the validator of both votes)
 *   i64 height, i32 round, i32 type  (the two votes agree on them)
 *   BLOCKID(vote_a), BLOCKID(vote_b)
 * BLOCKID = u8 hash_len, hash, u32 part_set_header.total,
 *           u8 part_set_header.hash_len, part_set_header.hash.
 * `validator_index`, the timestamps and the signatures are not part of it.
 * @return true and `*len` for a duplicate-vote item whose two votes name one
 *         validator, height, round and type; false otherwise (not a
 *         duplicate-vote item, a vote missing, or the votes disagree).
 */
bool cmt_evpool_dup_key(const cmt_pb_evidence_t *ev,
                        uint8_t key[CMT_EVPOOL_DUPKEY_MAX], size_t *len);

/** One conflicting vote pair waiting for Update (pool.go:512-515). */
typedef struct {
    cmt_vote_t a;
    cmt_vote_t b;
} cmt_evpool_pair_t;

typedef struct {
    cmt_evpool_env_t    env;
    cmt_evpool_store_t  store;
    uint8_t             chain_id[CMT_PB_CHAINID_MAX];
    size_t              chain_id_len;
    cmt_evpool_pair_t  *buffer;       /* heap, CMT_EVPOOL_BUFFER_MAX slots */
    size_t              buffer_len;
} cmt_evpool_t;

/** The verdict of `cmt_evpool_judge`. */
#define CMT_EVV_OK      0   /* valid for block b                              */
#define CMT_EVV_REJECT  1   /* invalid for block b (a verdict, any node)      */
#define CMT_EVV_NOTYET  2   /* rows 1, 3, 4: no node can hold the data now —
                               REJECT for a block, never blamed at intake    */
#define CMT_EVV_FAULT   3   /* a store read failed on data every node holds   */

/** Result of an intake call (gossip, submission method). */
#define CMT_EVPOOL_ADD_OK       0  /* added, or already pending / committed  */
#define CMT_EVPOOL_ADD_INVALID  1  /* provably invalid: the sender may be
                                      refused                                */
#define CMT_EVPOOL_ADD_DEFER    2  /* cannot judge now / local read failure:
                                      dropped, nobody is blamed              */

/**
 * @param chain_id the chain id the signatures are verified against.
 * Allocates the consensus buffer. @return CMT_OK; CMT_FAULT on NULL or
 * allocation failure.
 */
int  cmt_evpool_init(cmt_evpool_t *p, const cmt_evpool_env_t *env,
                     const cmt_evpool_store_t *store,
                     const uint8_t *chain_id, size_t chain_id_len);
void cmt_evpool_free(cmt_evpool_t *p);

/**
 * The ordered verdict for ONE item against block `b` (state after b-1),
 * plan 5.1. `skip_sig_reverify` is the DV-16 shortcut for a pending
 * duplicate vote: only the two signature checks are skipped; every state
 * check still runs. The committed set is the caller's business (it is a
 * separate rooted read); expiry is row 2.
 * @param verdict receives CMT_EVV_*.
 * @return CMT_OK when a verdict was reached; CMT_FAULT on NULL or
 *         allocation failure (not a verdict).
 */
int cmt_evpool_judge(cmt_evpool_t *p, int64_t b, const cmt_pb_evidence_t *ev,
                     bool skip_sig_reverify, int *verdict);

/**
 * `CheckEvidence` (pool.go:134-176) for block `b`. Inert below the
 * activation generation (any duplicate-vote list OK, branch 2 REJECT).
 * Active: each item must pass `cmt_evpool_judge` and must not be in the
 * rooted committed set; an item already pending skips only the signature
 * re-verification (a light-client-attack item is always re-verified); an
 * item verified here is added to the pending store (node-local); a hash
 * repeated inside the list is REJECT.
 * @return CMT_OK; CMT_REJECT (any invalid item); CMT_FAULT (a store read
 *         failure, or the registry read failing).
 */
int cmt_evpool_check_evidence(cmt_evpool_t *p, int64_t b,
                              const cmt_pb_evidence_t *evl, size_t n);

/**
 * `AddEvidence` (pool.go:106-131): the intake path of gossip and of the
 * submission method. Judged against the NEXT block (tip + 1). Never
 * returns a FAULT verdict.
 * @param result receives CMT_EVPOOL_ADD_*.
 * @return CMT_OK; CMT_FAULT only on NULL or allocation failure.
 */
int cmt_evpool_add_evidence(cmt_evpool_t *p, const cmt_pb_evidence_t *ev,
                            int *result);

/** `cmt_evpool_precheck` states. */
#define CMT_EVPOOL_PRE_INERT  0  /* the rule set is not in force: nothing to do */
#define CMT_EVPOOL_PRE_KNOWN  1  /* already pending or in the committed set      */
#define CMT_EVPOOL_PRE_FRESH  2  /* needs the full verification                  */
#define CMT_EVPOOL_PRE_INVALID 3 /* refused without a signature check (a REJECT:
                                    expired, time differs from the stored
                                    header, ...): answer INVALID               */
#define CMT_EVPOOL_PRE_DEFER  4  /* cannot be judged now (a height not yet
                                    judgeable, or a local read failure):
                                    answer DEFER                               */

/**
 * The cheap part of intake, before any signature is verified: is the item
 * moot (inert), already known (pending / committed), or refused / not yet
 * judgeable by a check that needs no signature (rows 1-4, expiry and the
 * stored header's time, the same verdict classes and order as
 * `cmt_evpool_add_evidence`)? Used by the submission method to charge its
 * node-wide budget only for work that costs a verification. A failed
 * committed-state read answers DEFER. @return CMT_OK; CMT_FAULT on NULL or
 * allocation failure.
 */
int cmt_evpool_precheck(cmt_evpool_t *p, const cmt_pb_evidence_t *ev,
                        int *state);

/**
 * `PendingEvidence` (pool.go:87-96) with the DV-16 proposer filter, for the
 * proposal of block `b`: candidates in (height, hash) order; each is
 * decoded, judged with the block predicate (no signature re-verification:
 * it was verified when it entered) and not committed; a failing candidate
 * is skipped and deleted from the pending store; the item cap and the byte
 * cap apply to the candidates that pass. `out` items point into `arena`.
 * @param max_bytes cap on the size of the EvidenceList proto (reference
 *        `evList.Size()`), -1 = none.
 * @return CMT_OK; CMT_FAULT on a store read failure (the proposer does not
 *         propose), NULL, or allocation failure.
 */
int cmt_evpool_pending(cmt_evpool_t *p, int64_t b, int64_t max_bytes,
                       size_t max_items, cmt_pb_evidence_t *out,
                       size_t out_cap, cmt_pb_arena_t *arena, size_t *out_len,
                       int64_t *out_size);

/**
 * `Update` (pool.go:87-131 order): after block `height` is committed —
 * the consensus buffer becomes duplicate-vote evidence (the evidence time
 * and set come from the stored header and set), the block's evidence
 * leaves the pending store, expired pending evidence is pruned. The block's
 * duplicate-vote items are also recorded in the node-local committed-pair
 * table (`dup_put`, BEFORE the buffer is converted, so a variant of a pair
 * this block carried is not made fresh) and that table is pruned by the same
 * expiry (`dup_prune`, he < height - N). Inert below
 * the activation generation. Failures of single pending-store writes are
 * node-local and do not fail the call.
 * @return CMT_OK; CMT_FAULT on NULL or allocation failure.
 */
int cmt_evpool_update(cmt_evpool_t *p, int64_t height,
                      const cmt_pb_evidence_t *evl, size_t n);

/**
 * `ReportConflictingVotes` (pool.go:152-161): buffers the pair. Votes are
 * not verified here (consensus verified them). Inert below the
 * activation generation, and a pair past CMT_EVPOOL_BUFFER_MAX is dropped.
 * @return CMT_OK; CMT_FAULT on NULL.
 */
int cmt_evpool_report_conflicting_votes(cmt_evpool_t *p, const cmt_vote_t *a,
                                        const cmt_vote_t *b);

/**
 * The CONFLICTING block height of a light-client-attack item, which the
 * reference's Misbehavior does not carry (F-81). The host hands it to the
 * application beside the Misbehavior (P-4 option 1).
 * @return CMT_OK; CMT_REJECT for a branch-1 item or a malformed body;
 *         CMT_FAULT.
 */
int cmt_evpool_conflicting_height(const cmt_pb_evidence_t *ev, int64_t *out);

#ifdef __cplusplus
}
#endif

#endif /* SHARED_DNAC_CMT_EVPOOL_H */
