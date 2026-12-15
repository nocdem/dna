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
 * max_bytes at the value in force; no other update exists there).
 *
 * WHICH of the two is in force is a fact of the chain at S + 1, and neither
 * a peer nor the header's ConsensusHash can say: ConsensusHash binds only
 * block.max_bytes and block.max_gas (cometbft v0.38.27 types/params.go:
 * 270-292), the two candidates differ only in the evidence fields, so they
 * hash EQUAL. The fact is read from the RESTORED database, after its app
 * hash was verified against the light-verified header (the rows of
 * chain_config_history are streamed state under that hash): the HF-10 update
 * governs height A where the param-26 row (the generation-7 vote) is
 * effective at A and the edge block A - 1 is a real block of this chain
 * (nodus_witness_v2_apply.c phase_6b_gen7_edge: row absent at block h,
 * present at h + 1). The provider's State row, asked BEFORE the chunks are
 * applied (Sync order AppHash -> Offer -> State -> Commit -> apply, plan
 * A3), carries the genesis candidate; the joiner's finish replaces it by
 * `nss_gdoc_consensus_params` before the durable unit persists the State.
 * ConsensusHash is still checked, against the candidate so chosen.
 *
 * Copyright (c) 2026 nocdem - SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_WITNESS_SS_GDOC_H
#define NODUS_WITNESS_SS_GDOC_H

#include <stddef.h>
#include <stdint.h>

#include "witness/nodus_witness.h"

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

/** Candidate 1 of DV-2: the document's parameters with the HF-10 evidence
 *  update (N, D, max_bytes restated). @return CMT_OK / CMT_FAULT. */
int nss_gdoc_params_hf10(const nss_gdoc_t *g, cmt_consensus_params_t *out);

/** DV-2, the fact: is the HF-10 evidence update in force at `height` (the
 *  parameters of S are those of S + 1)? Read from `R`'s chain_config_history
 *  with the node's own edge predicate: the param-26 row is effective at or
 *  below `height` AND absent at the chain's first block (a row effective
 *  there never fires the edge). @return 1 in force, 0 not, -1 unreadable
 *  (no database or a read fault). */
int nss_gdoc_hf10_in_force(const nss_gdoc_t *g, nodus_witness_t *R,
                           uint64_t height);

/** DV-2: the consensus parameters in force at `height` - the fixed function
 *  chosen by `nss_gdoc_hf10_in_force` on `R` - after checking that their
 *  hash equals `consensus_hash` (CMT_TMHASH_SIZE bytes, the header's).
 *  @return CMT_OK; CMT_REJECT when the length is wrong or the hash differs
 *  (nothing returned); CMT_FAULT (also when the fact is unreadable). */
int nss_gdoc_consensus_params(const nss_gdoc_t *g, nodus_witness_t *R,
                              uint64_t height, const uint8_t *consensus_hash,
                              size_t hash_len, cmt_consensus_params_t *out);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_SS_GDOC_H */
