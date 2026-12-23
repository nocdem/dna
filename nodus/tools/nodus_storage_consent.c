/**
 * @file nodus_storage_consent.c
 * @brief See nodus_storage_consent.h. The body is the code that stood in
 *        nodus-cli.c cmd_validator_consent after the expiry and chain
 *        checks, moved unchanged in its order of calls.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "nodus_storage_consent.h"

#include <stdlib.h>

nodus_sc_rc_t nodus_storage_consent_sign(
        nodus_v2_consent_t *c, const uint8_t sk[DNA_VALBIND_SECKEY_LEN],
        char **text_out, size_t *len_out) {
    uint8_t msg[DNA_VALBIND_MSG_LEN];
    size_t sl = 0;
    char *text = NULL;
    size_t tl = 0;

    if (!c || !sk || !text_out || !len_out) return NODUS_SC_ERR_ARG;
    *text_out = NULL;
    *len_out = 0;

    /* the §6.1 message and its ctx signature — the codec only */
    if (dna_valbind_consent_msg(msg, c->chain32, c->op, c->subject,
                                c->owner_fp, c->consensus_pk,
                                c->expiry) != 0)
        return NODUS_SC_ERR_MESSAGE;
    if (dna_valbind_consent_sign(c->sig, &sl, msg, sk) != 0 ||
        sl != DNA_VALBIND_SIG_LEN ||
        dna_valbind_consent_verify(c->sig, sl, msg) != 0)
        return NODUS_SC_ERR_SIGN;
    if (nodus_v2_consent_text_encode(c, &text, &tl) != NODUS_V2_SPEND_OK)
        return NODUS_SC_ERR_ENCODE;

    *text_out = text;
    *len_out = tl;
    return NODUS_SC_OK;
}
