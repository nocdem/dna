/**
 * @file nodus/src/client/nodus_light_root.c
 * @brief The three pure decisions of the light client's trust root —
 *        contract: nodus_light_root.h. Moved, not rewritten: the logic is
 *        that of nodus/tools/nodus-light.c root_pick_at, root_auto and
 *        valset_has_key, with the reads, the clock and the console output
 *        left in that program.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "client/nodus_light_root.h"

#include "dnac/cmt_pb.h"                   /* CMT_PB_PUBKEY_LEN           */
#include "crypto/hash/qgp_sha3.h"          /* qgp_sha3_512 — the pin      */

#include <string.h>

/* A key of the set is compared with a roster key byte for byte; the two
 * sizes must be the same 2592 (nodus_types.h, cmt_pb.h). */
_Static_assert(NODUS_PK_BYTES == CMT_PB_PUBKEY_LEN,
               "node key and validator key differ in size");

/* ── 1. where the root comes from ───────────────────────────────────── */

int nodus_light_root_decide(const nodus_light_root_in_t *in,
                            nodus_light_root_mode_t *mode,
                            nodus_light_root_why_t *why)
{
    if (mode != NULL) {
        *mode = NODUS_LIGHT_ROOT_FROM_STORE;
    }
    if (why != NULL) {
        *why = NODUS_LIGHT_ROOT_WHY_LOCKED;
    }
    if (in == NULL || mode == NULL || why == NULL) {
        return -1;
    }
    if (in->have_trust_height) {                             /* step 1 */
        *mode = NODUS_LIGHT_ROOT_FROM_OPERATOR;
        *why  = NODUS_LIGHT_ROOT_WHY_OPERATOR;
        return 0;
    }
    if (in->have_stored_block && !in->stored_expired) {      /* step 3 */
        *mode = NODUS_LIGHT_ROOT_FROM_STORE;
        *why  = NODUS_LIGHT_ROOT_WHY_STORE_FRESH;
        return 0;
    }
    if (in->attack_uncleared > 0) {                          /* step 2 (K25-10) */
        *mode = NODUS_LIGHT_ROOT_FROM_STORE;
        *why  = NODUS_LIGHT_ROOT_WHY_LOCKED;
        return 0;
    }
    if (in->no_auto_root) {
        *why = NODUS_LIGHT_ROOT_WHY_REFUSED_OLD_ROOT;
        return -1;
    }
    *mode = NODUS_LIGHT_ROOT_FROM_AUTO;                      /* step 4 */
    *why  = in->have_stored_block ? NODUS_LIGHT_ROOT_WHY_AUTO_EXPIRED
                                  : NODUS_LIGHT_ROOT_WHY_AUTO_FIRST;
    return 0;
}

/* ── 2. do the answers agree ────────────────────────────────────────── */

void nodus_light_root_tally_init(nodus_light_root_tally_t *t)
{
    if (t != NULL) {
        memset(t, 0, sizeof(*t));
    }
}

static int tally_find_id(const nodus_light_root_tally_t *t, const uint8_t *id)
{
    for (size_t i = 0; i < t->n_ids; i++) {
        if (memcmp(t->ids[i], id, sizeof(t->ids[i])) == 0) {
            return (int)i;
        }
    }
    return -1;
}

nodus_light_root_tally_result_t
nodus_light_root_tally_add(nodus_light_root_tally_t *t,
                           const uint8_t *node_id,
                           const uint8_t hash[CMT_TMHASH_SIZE])
{
    if (t == NULL || hash == NULL) {
        return NODUS_LIGHT_ROOT_TALLY_ARGUMENT;
    }
    /* A hash that differs from the first one counted is a disagreement for
     * good (K25-12, no majority): later answers, whatever they hold, cannot
     * undo it. The caller stops at the first DISAGREE. */
    if (t->disagreed) {
        return NODUS_LIGHT_ROOT_TALLY_DISAGREE;
    }
    if (t->answers > 0 && memcmp(t->hash, hash, CMT_TMHASH_SIZE) != 0) {
        t->disagreed = true;
        return NODUS_LIGHT_ROOT_TALLY_DISAGREE;
    }
    if (node_id != NULL) {
        const int at = tally_find_id(t, node_id);

        if (at >= 0) {
            return NODUS_LIGHT_ROOT_TALLY_REPEAT;
        }
        if (t->n_ids >= NODUS_LIGHT_ROOT_TALLY_IDS_MAX) {
            return NODUS_LIGHT_ROOT_TALLY_FULL;
        }
        memcpy(t->ids[t->n_ids], node_id, sizeof(t->ids[0]));
        t->n_ids++;
    }
    if (t->answers == 0) {
        memcpy(t->hash, hash, CMT_TMHASH_SIZE);
    }
    t->answers++;
    return NODUS_LIGHT_ROOT_TALLY_COUNTED;
}

bool nodus_light_root_tally_enough(const nodus_light_root_tally_t *t,
                                   size_t min_answers)
{
    return t != NULL && !t->disagreed && t->answers >= min_answers &&
           t->answers > 0;
}

/* ── 3. is a key in the set, and what is its pin ────────────────────── */

bool nodus_light_root_valset_has_key(const cmt_validator_set_t *vs,
                                     const uint8_t pk[NODUS_PK_BYTES])
{
    if (vs == NULL || pk == NULL) {
        return false;
    }
    for (size_t j = 0; j < vs->validators_len; j++) {
        const cmt_pb_public_key_t *k = &vs->validators[j].pub_key;
        if (k->present && memcmp(k->key, pk, CMT_PB_PUBKEY_LEN) == 0) {
            return true;
        }
    }
    return false;
}

int nodus_light_root_pin_of(const uint8_t pk[NODUS_PK_BYTES], uint8_t pin[64])
{
    if (pk == NULL || pin == NULL) {
        return -1;
    }
    return qgp_sha3_512(pk, NODUS_PK_BYTES, pin) == 0 ? 0 : -1;
}

int nodus_light_root_valset_pin(const cmt_validator_set_t *vs,
                                const uint8_t pk[NODUS_PK_BYTES],
                                uint8_t pin[64])
{
    if (vs == NULL || pk == NULL || pin == NULL) {
        return -1;
    }
    if (!nodus_light_root_valset_has_key(vs, pk)) {
        return 0;
    }
    return nodus_light_root_pin_of(pk, pin) == 0 ? 1 : -1;
}
