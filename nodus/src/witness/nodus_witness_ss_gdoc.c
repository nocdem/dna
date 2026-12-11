/**
 * @file nodus_witness_ss_gdoc.c
 * @brief State sync: the genesis facts of the pin-verified genesis-only
 *        database. Contract: nodus_witness_ss_gdoc.h.
 */

#include "witness/nodus_witness_ss_gdoc.h"

#include "witness/nodus_witness_cmt_store.h"
#include "witness/nodus_witness_v2_gen.h"

#include "dnac/cmt_genesis.h"
#include "dnac/cmt_state.h"
#include "dnac/dnac.h"

#include "crypto/utils/qgp_log.h"

#include <sqlite3.h>
#include <stdlib.h>
#include <string.h>

#define LOG_TAG "W_SS_GDOC"

struct nss_gdoc {
    cmt_genesis_doc_t        doc;
    cmt_genesis_validator_t *gvals;
    cmt_state_storage_t     *storage;
    cmt_state_t              state;
    cmt_valset_scratch_t    *scratch;
};

void nss_gdoc_free(nss_gdoc_t *g)
{
    if (!g) return;
    free(g->gvals);
    free(g->storage);
    free(g->scratch);
    free(g);
}

/* the "genesisDoc" row of cmt_state, copied (heap) */
static int read_doc(const char *db_path, uint8_t **out, size_t *out_len)
{
    sqlite3 *db = NULL;
    nodus_cmt_store_t s;
    const uint8_t *val = NULL;
    size_t vlen = 0;
    int rc = -1;

    *out = NULL;
    *out_len = 0;
    if (sqlite3_open_v2(db_path, &db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return -1;
    }
    if (nodus_cmt_store_init(&s, db, false) != CMT_OK) {
        sqlite3_close(db);
        return -1;
    }
    if (nodus_cmt_store_get(&s, /*state_table=*/true,
                            NODUS_V2_GEN_GENESIS_DOC_KEY, &val, &vlen)
            == CMT_OK && val && vlen > 0) {
        uint8_t *copy = malloc(vlen);
        if (copy) {
            memcpy(copy, val, vlen);
            *out = copy;
            *out_len = vlen;
            rc = 0;
        }
    }
    nodus_cmt_store_release(&s);
    sqlite3_close(db);
    return rc;
}

nss_gdoc_t *nss_gdoc_load(const char *db_path)
{
    nss_gdoc_t *g = NULL;
    uint8_t *doc = NULL;
    size_t dlen = 0;
    nodus_v2_gen_config_t *cfg = NULL;
    nodus_v2_gen_alloc_t *allocs = NULL;
    int ok = 0;

    if (!db_path || read_doc(db_path, &doc, &dlen) != 0) return NULL;
    cfg = calloc(1, sizeof(*cfg));
    g = calloc(1, sizeof(*g));
    if (!cfg || !g) goto out;
    g->gvals = calloc(NODUS_V2_GEN_MAX_VALIDATORS, sizeof(*g->gvals));
    g->storage = calloc(1, sizeof(*g->storage));
    g->scratch = calloc(1, sizeof(*g->scratch));
    if (!g->gvals || !g->storage || !g->scratch) goto out;
    if (nodus_witness_v2_gen_v3_decode(doc, dlen, cfg, &allocs) != 0 ||
        nodus_witness_v2_gen_to_cmt_doc(cfg, &g->doc, g->gvals,
                                        NODUS_V2_GEN_MAX_VALIDATORS) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "the genesis document does not decode");
        goto out;
    }
    if (cmt_state_init(&g->state, g->storage) != CMT_OK ||
        cmt_state_make_genesis(&g->doc, NULL, NULL, g->scratch, &g->state)
            != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "the genesis state cannot be made");
        goto out;
    }
    ok = 1;
out:
    free(doc);
    free(allocs);
    free(cfg);
    if (!ok) {
        nss_gdoc_free(g);
        return NULL;
    }
    return g;
}

const uint8_t *nss_gdoc_chain_id(const nss_gdoc_t *g, size_t *len)
{
    if (!g) return NULL;
    if (len) *len = g->doc.chain_id_len;
    return g->doc.chain_id;
}

int64_t nss_gdoc_initial_height(const nss_gdoc_t *g)
{
    return g ? g->doc.initial_height : 0;
}

cmt_validator_set_t *nss_gdoc_validators(nss_gdoc_t *g)
{
    return g ? &g->state.validators : NULL;
}

const uint8_t *nss_gdoc_app_hash(const nss_gdoc_t *g, size_t *len)
{
    if (!g) return NULL;
    if (len) *len = g->doc.app_hash_len;
    return g->doc.app_hash;
}

int nss_gdoc_params0(const nss_gdoc_t *g, cmt_consensus_params_t *out)
{
    if (!g || !out) return CMT_FAULT;
    *out = g->state.consensus_params;
    return CMT_OK;
}

int nss_gdoc_consensus_params(const nss_gdoc_t *g, const uint8_t *consensus_hash,
                              size_t hash_len, cmt_consensus_params_t *out)
{
    cmt_consensus_params_t cand;
    uint8_t h[CMT_TMHASH_SIZE];
    cmt_evidence_params_t ev;
    int k, rc;

    if (!g || !consensus_hash || !out) return CMT_FAULT;
    if (hash_len != CMT_TMHASH_SIZE) return CMT_REJECT;
    /* candidate 0: the parameters as the genesis document states them;
     * candidate 1: the same with the HF-10 evidence update */
    for (k = 0; k < 2; k++) {
        cand = g->state.consensus_params;
        if (k == 1) {
            if (g->doc.has_consensus_params)
                ev = g->doc.consensus_params.evidence;
            else
                cmt_default_evidence_params(&ev);
            cand.evidence.max_age_num_blocks = DNAC_HF10_MAX_AGE_BLOCKS;
            cand.evidence.max_age_duration_ns = DNAC_HF10_MAX_AGE_DURATION_NS;
            cand.evidence.max_bytes = ev.max_bytes;
        }
        rc = cmt_consensus_params_hash(&cand, h);
        if (rc == CMT_FAULT) return CMT_FAULT;
        if (rc == CMT_OK && memcmp(h, consensus_hash, CMT_TMHASH_SIZE) == 0) {
            *out = cand;
            return CMT_OK;
        }
    }
    return CMT_REJECT;
}
