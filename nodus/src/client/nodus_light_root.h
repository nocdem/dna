/**
 * @file nodus/src/client/nodus_light_root.h
 * @brief The three PURE decisions of the light client's trust root, moved
 *        out of nodus/tools/nodus-light.c so that a second program (the
 *        wallet's browser module, plan docs/plans/approved/2026-12-29-
 *        wallet-node-list.md 6.2) decides them with the same code that
 *        ctest covers. nodus-light calls them; its store reads, its clock
 *        read, its sessions, threads and every line of console output stay
 *        in nodus-light.c, in the order they had.
 *
 *  1. WHERE THE ROOT COMES FROM (nodus_light_root_decide): K25-10 / K25-12 /
 *     K25-2 steps 1-4 of THE TRUST ROOT in nodus-light.c, as a function of
 *     facts the caller has read: an operator-given root; the number of
 *     uncleared attack records; whether a stored block exists and whether
 *     it has expired; whether the program forbids an automatic root.
 *  2. DO THE ANSWERS AGREE (nodus_light_root_tally_*): K25-12 — at least N
 *     nodes must answer a block at the same height and ALL must give the
 *     same hash; no majority is ever taken. One answer after the other is
 *     added; the first different hash is a disagreement for good.
 *  3. IS A KEY IN THE SET, AND WHAT IS ITS PIN (nodus_light_root_pin_of,
 *     nodus_light_root_valset_has_key): K25-11 — a node's key is added to
 *     the node list only when it is, byte for byte, the key of a validator
 *     of the set the light client verified itself; its pin is the SHA3-512
 *     of that key (= nodus_fingerprint of the same key).
 *
 * PURE: no thread, no socket, no file, no clock, no console output, no
 * allocation. The only calls out are the SHA3-512 of the pin and the
 * comparison of two byte strings. Builds in the browser module as well.
 *
 * Governing records: docs/plans/decisions/2026-10-16-kurultay-25-summary.md
 * (items 2, 9, 10, 11, 12); plan docs/plans/approved/2026-12-29-wallet-node-
 * list.md 4.1, 6.2.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_LIGHT_ROOT_H
#define NODUS_LIGHT_ROOT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "nodus/nodus_types.h"             /* NODUS_PK_BYTES              */
#include "dnac/cmt_tmhash.h"               /* CMT_TMHASH_SIZE             */
#include "dnac/cmt_validator_set.h"        /* cmt_validator_set_t         */

#ifdef __cplusplus
extern "C" {
#endif

/* ── 1. where the root comes from ───────────────────────────────────── */

/** The three answers (the values nodus-light's LIGHT_ROOT_* macros keep). */
typedef enum {
    NODUS_LIGHT_ROOT_FROM_OPERATOR = 0, /* --trust-height / --trust-hash    */
    NODUS_LIGHT_ROOT_FROM_STORE    = 1, /* the stored block (or a locked
                                           store)                           */
    NODUS_LIGHT_ROOT_FROM_AUTO     = 2  /* K25-12: ask the pinned nodes     */
} nodus_light_root_mode_t;

/** Why: the caller prints the line that belongs to it (the texts stay in
 *  nodus-light.c). */
typedef enum {
    NODUS_LIGHT_ROOT_WHY_OPERATOR = 0,    /* step 1: given by the operator  */
    NODUS_LIGHT_ROOT_WHY_STORE_FRESH,     /* step 3: stored, not expired    */
    NODUS_LIGHT_ROOT_WHY_LOCKED,          /* step 2: an uncleared attack
                                             record: no new starting point,
                                             the store is used as it is     */
    NODUS_LIGHT_ROOT_WHY_AUTO_FIRST,      /* step 4: nothing stored         */
    NODUS_LIGHT_ROOT_WHY_AUTO_EXPIRED,    /* step 4: the stored block is 48
                                             hours old or older             */
    NODUS_LIGHT_ROOT_WHY_REFUSED_OLD_ROOT /* refused: the root was given
                                             with --trust-height, is
                                             expired, and no automatic root
                                             is allowed                     */
} nodus_light_root_why_t;

/** The facts the caller has read. The order of the steps is the order of the
 *  fields: a step that does not apply leaves the next one's facts unused. */
typedef struct {
    bool     have_trust_height;   /* step 1: the operator gave a root       */
    uint64_t attack_uncleared;    /* step 2: attack records not cleared     */
    bool     have_stored_block;   /* a stored trusted block was read        */
    bool     stored_expired;      /* it has expired (an expiry equal to now
                                     has expired, verifier.go:206-210); read
                                     only when have_stored_block            */
    bool     no_auto_root;        /* the program was started with an
                                     operator root and takes no other       */
} nodus_light_root_in_t;

/** Steps 1-4 of THE TRUST ROOT. `*mode` and `*why` are always set.
 *  @return 0; -1 only for NODUS_LIGHT_ROOT_WHY_REFUSED_OLD_ROOT (and on
 *  NULL). */
int nodus_light_root_decide(const nodus_light_root_in_t *in,
                            nodus_light_root_mode_t *mode,
                            nodus_light_root_why_t *why);

/* ── 2. do the answers agree ────────────────────────────────────────── */

/** Distinct nodes one tally can tell apart (a caller that passes node ids). */
#define NODUS_LIGHT_ROOT_TALLY_IDS_MAX 32u

typedef struct {
    uint8_t  hash[CMT_TMHASH_SIZE];   /* the hash of the first answer       */
    size_t   answers;                 /* counted answers                    */
    bool     disagreed;               /* a different hash was added: final  */
    uint8_t  ids[NODUS_LIGHT_ROOT_TALLY_IDS_MAX][64];
    size_t   n_ids;
} nodus_light_root_tally_t;

typedef enum {
    NODUS_LIGHT_ROOT_TALLY_COUNTED  = 0, /* counted                         */
    NODUS_LIGHT_ROOT_TALLY_REPEAT   = 1, /* the same node, the same hash:
                                            not counted again               */
    NODUS_LIGHT_ROOT_TALLY_DISAGREE = 2, /* a different hash: STOP (K25-12,
                                            no majority); also the same node
                                            twice with two hashes           */
    NODUS_LIGHT_ROOT_TALLY_FULL     = 3, /* more distinct nodes than one
                                            tally holds: NOT counted        */
    NODUS_LIGHT_ROOT_TALLY_ARGUMENT = 4  /* NULL                            */
} nodus_light_root_tally_result_t;

void nodus_light_root_tally_init(nodus_light_root_tally_t *t);

/** Add one answer. `node_id` (64 bytes, the key hash of the node that
 *  answered) may be NULL: then every answer counts, as nodus-light counts
 *  its slots. With an id, the same node answering twice (under two
 *  addresses) counts once. After DISAGREE the tally stays disagreed. */
nodus_light_root_tally_result_t
nodus_light_root_tally_add(nodus_light_root_tally_t *t,
                           const uint8_t *node_id,
                           const uint8_t hash[CMT_TMHASH_SIZE]);

/** True when at least `min_answers` were counted and none disagreed. */
bool nodus_light_root_tally_enough(const nodus_light_root_tally_t *t,
                                   size_t min_answers);

/* ── 3. is a key in the set, and what is its pin ────────────────────── */

/** True when `pk` is, byte for byte, the key of a validator of `vs`. */
bool nodus_light_root_valset_has_key(const cmt_validator_set_t *vs,
                                     const uint8_t pk[NODUS_PK_BYTES]);

/** The pin of a key: SHA3-512 of it. @return 0 / -1 (hash failure). */
int nodus_light_root_pin_of(const uint8_t pk[NODUS_PK_BYTES],
                            uint8_t pin[64]);

/** The two together, as the node-list refresh uses them: 1 and the pin when
 *  `pk` is a validator key of `vs`; 0 when it is not (`pin` untouched);
 *  -1 on NULL or a hash failure. */
int nodus_light_root_valset_pin(const cmt_validator_set_t *vs,
                                const uint8_t pk[NODUS_PK_BYTES],
                                uint8_t pin[64]);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_LIGHT_ROOT_H */
