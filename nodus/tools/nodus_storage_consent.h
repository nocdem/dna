/**
 * @file nodus_storage_consent.h
 * @brief The signer of a node consent (`nodus-cli storage consent`, `validator
 *        consent --op stake`, `consent <code>`), moved out of nodus-cli.c so
 *        that `nodus-light storage consent` (light storage node, package 7,
 *        plan docs/plans/approved/2026-12-23-light-storage-node.md 5.8,
 *        11 "Packages" row 7) signs with the SAME code.
 *
 * One function. The caller has already decided everything that is a policy:
 * which chain (from its own source), whether the expiry is inside the window
 * of dna_valbind_expiry_ok at the next height, which owner. This function
 * only does what nodus-cli did after those decisions:
 *   1. the §6.1 message, built by the codec (dna_valbind_consent_msg);
 *   2. the signature with the consensus key (dna_valbind_consent_sign), and
 *      its verification once before anything is written;
 *   3. the text of the consent container (nodus_v2_consent_text_encode).
 * No file is written, nothing is printed, no key is read: the caller owns
 * the secret key and the output.
 *
 * ML-DSA-87 signing draws randomness (the vendored reference signs hedged),
 * so two signatures over the same message differ. The TEXT is therefore
 * identical to nodus-cli's old text in every line but `sig`; the test
 * (test_storage_consent) compares the other lines byte for byte and verifies
 * the signature of the new text.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_STORAGE_CONSENT_H
#define NODUS_STORAGE_CONSENT_H

#include "client/nodus_v2_stake.h"   /* nodus_v2_consent_t */
#include "dnac/valbind_wire.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    NODUS_SC_OK = 0,
    NODUS_SC_ERR_ARG,        /* NULL argument                                */
    NODUS_SC_ERR_MESSAGE,    /* the codec refused the message (op, subject)  */
    NODUS_SC_ERR_SIGN,       /* signing failed, or the signature did not
                              * verify under the embedded key (a key that
                              * does not belong to c->consensus_pk)          */
    NODUS_SC_ERR_ENCODE      /* the container text could not be made         */
} nodus_sc_rc_t;

/**
 * Sign the consent described by `c` and make its container text.
 *
 * In `c` the caller sets: op (DNA_VALBIND_OP_STAKE or _STORAGE_REGISTER),
 * chain32, subject (all zero for both ops), owner_fp, consensus_pk (the
 * public half of `sk`) and expiry (the block height the consent is valid
 * until). This function sets c->sig.
 *
 * @param text_out  heap, NUL-terminated container text (free with free());
 *                  set only on NODUS_SC_OK
 * @param len_out   its length without the NUL
 */
nodus_sc_rc_t nodus_storage_consent_sign(
        nodus_v2_consent_t *c, const uint8_t sk[DNA_VALBIND_SECKEY_LEN],
        char **text_out, size_t *len_out);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_STORAGE_CONSENT_H */
