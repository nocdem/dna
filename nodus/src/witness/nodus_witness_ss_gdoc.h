/**
 * @file nodus_witness_ss_gdoc.h
 * @brief State sync: the genesis facts a joiner needs, read from the
 *        pin-verified genesis-only database (plan docs/plans/approved/
 *        2026-12-10-statesync.md section 4.3 item 1 (the R1 anchor),
 *        section 2.3 row DV-2 (consensus parameters derived locally),
 *        section 5.3 item 2).
 *
 * The joiner derived this database from the bundle and it re-derived to the
 * local pin (nodus_witness_v2_join.h), so its "genesisDoc" row IS the
 * pinned chain's genesis document. This module decodes it the way the node's
 * own start does (nodus_witness_v2_gen_v3_decode -> to_cmt_doc ->
 * cmt_state_make_genesis) and hands out what R1 and the state provider
 * need: the chain id, the initial height, the genesis validator set, the
 * genesis AppHash and the consensus parameters.
 *
 * DV-2 (`nss_gdoc_consensus_params`). The parameters are NOT taken from a
 * peer. There are exactly two fixed functions of the genesis document: the
 * parameters as the document states them, and the same with the HF-10
 * evidence update the generation-7 edge returns (nodus_witness_cmt_app.c:
 * the update sets max_age_num_blocks = DNAC_HF10_MAX_AGE_BLOCKS,
 * max_age_duration_ns = DNAC_HF10_MAX_AGE_DURATION_NS and restates
 * max_bytes at the value in force; no other update exists there). Which of
 * the two is in force at a height is a fact of the chain, and the
 * light-verified header answers it: the candidate whose ConsensusHash equals
 * header(S+1).ConsensusHash is the one. A header that matches neither is a
 * refusal (PARAMS_UNAVAILABLE). The restored database cannot answer it,
 * because the statesync reference asks for the state BEFORE the chunks are
 * applied (Sync order AppHash -> Offer -> State -> Commit -> apply, plan A3).
 *
 * Copyright (c) 2026 nocdem - SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_WITNESS_SS_GDOC_H
#define NODUS_WITNESS_SS_GDOC_H

#include <stddef.h>
#include <stdint.h>

#include "dnac/cmt_params.h"
#include "dnac/cmt_validator_set.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct nss_gdoc nss_gdoc_t;

/** Read and decode the genesis document of the database file at `db_path`
 *  (opened read-only, closed again). NULL when the row is absent, does not
 *  decode, or on an allocation failure. */
nss_gdoc_t *nss_gdoc_load(const char *db_path);
void nss_gdoc_free(nss_gdoc_t *g);

const uint8_t *nss_gdoc_chain_id(const nss_gdoc_t *g, size_t *len);
/** The document's initial height (completed: never 0). */
int64_t nss_gdoc_initial_height(const nss_gdoc_t *g);
/** The genesis validator set; owned by `g`. */
cmt_validator_set_t *nss_gdoc_validators(nss_gdoc_t *g);
const uint8_t *nss_gdoc_app_hash(const nss_gdoc_t *g, size_t *len);

/** The consensus parameters as the genesis document states them (candidate
 *  0 of DV-2 below). @return CMT_OK / CMT_FAULT. */
int nss_gdoc_params0(const nss_gdoc_t *g, cmt_consensus_params_t *out);

/** DV-2: the consensus parameters (of the two candidates in the file
 *  header) whose hash equals `consensus_hash` (CMT_TMHASH_SIZE bytes).
 *  @return CMT_OK; CMT_REJECT when neither matches; CMT_FAULT. */
int nss_gdoc_consensus_params(const nss_gdoc_t *g, const uint8_t *consensus_hash,
                              size_t hash_len, cmt_consensus_params_t *out);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_SS_GDOC_H */
