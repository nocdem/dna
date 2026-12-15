/**
 * @file test_ss_gdoc.c
 * State sync: the genesis facts of the pin-verified genesis-only database
 * (nodus_witness_ss_gdoc.h; plan docs/plans/approved/2026-12-10-statesync.md
 * section 4.3 item 1, DV-2).
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 *  · a version-3 chain derived by the production derivation
 *    (nodus_witness_v2_gen_derive_v3, the fixture's v2x_chain_open) gives
 *    its genesis document back: a chain id, an initial height >= 1, a
 *    genesis validator set (the document's committee), the genesis AppHash;
 *  · DV-2, the fact: "the HF-10 evidence update is in force at height H" is
 *    read from the restore database's chain_config_history (param 26, the
 *    generation-7 vote) with the node's own edge predicate
 *    (nodus_witness_v2_apply.c phase_6b_gen7_edge: the row absent at block h
 *    and effective at h + 1). Pinned cases, for a snapshot at S = 100 (the
 *    params in force at S + 1 = 101):
 *      no row                      -> not in force (the genesis params)
 *      row effective at S + 2      -> not in force (edge block S+1 is later)
 *      row effective at S + 1      -> IN FORCE (edge block S, the last one
 *                                     inside the snapshot)
 *      row effective far below S   -> IN FORCE
 *      row effective at the first block -> NOT in force (no edge block
 *                                     exists: the chain was born with it)
 *    and an unreadable answer (no witness) is a fault, never a default;
 *  · DV-2, the parameters: the fixed function chosen by that fact is
 *    returned byte for byte (the genesis document's evidence fields; or the
 *    HF-10 N, D with max_bytes restated), and the header's ConsensusHash is
 *    then checked against it: a hash of other block parameters, or a wrong
 *    length, is refused (CMT_REJECT) and nothing is returned;
 *  · the two candidates have EQUAL hashes (ConsensusHash binds only
 *    block.max_bytes and block.max_gas, types/params.go:270-292), so no
 *    hash can select between them: the test asserts this, which is why the
 *    fact above and not the hash decides;
 *  · a file with no genesis document, or none at all, is refused.
 * ── FLAGS / ENVIRONMENT ────────────────────────────────────────────────
 *  NODUS_WITNESS_INTERNAL_API (the fixture); no environment, no network.
 * ── LEAVES BEHIND ──────────────────────────────────────────────────────
 *  /tmp/v2x_ssgdoc_* removed by v2x_chain_close; /tmp/test_ss_gdoc_empty.db
 *  removed at the end.
 * ── HOW IT CAN LIE ─────────────────────────────────────────────────────
 *  The fixture chain is the synthetic ceremony's (seven validators, default
 *  chain parameters); its chain_config_history rows are planted by the test
 *  (a real chain writes the param-26 row at the generation-7 vote block),
 *  so the test proves the predicate and the selection, not that a live
 *  chain's row has this shape; the live testnet's document is not read.
 */

#include "v2_genesis_fixture.h"

#include "witness/nodus_witness_ss_gdoc.h"

#include "nodus/nodus_chain_config.h"
#include "dnac/dnac.h"

#include <unistd.h>

static int g_bad;
#define CHECK(c, ...) do { if (!(c)) { g_bad++; \
    fprintf(stderr, "T-SSGDOC FAIL line %d: ", __LINE__); \
    fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); } } while (0)

#define S_SNAP 100

/* plant / remove the param-26 row (the generation-7 vote) */
static int cc_row(nodus_witness_t *w, uint64_t effective)
{
    sqlite3_stmt *st = NULL;
    int rc;

    if (sqlite3_prepare_v2(w->db,
            "INSERT INTO chain_config_history (param_id, new_value, "
            "effective_block, commit_block, tx_hash, proposal_nonce, "
            "created_at_unix) VALUES (?1, ?2, ?3, 0, zeroblob(64), 1, 0)",
            -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)DNAC_CFG_RULESET_GEN_SLASH);
    sqlite3_bind_int64(st, 2, (sqlite3_int64)DNAC_CFG_RULESET_GEN_SLASH_D);
    sqlite3_bind_int64(st, 3, (sqlite3_int64)effective);
    rc = sqlite3_step(st);
    sqlite3_finalize(st);
    w->chain_config_cache_warm = false;
    return rc == SQLITE_DONE ? 0 : -1;
}

static int cc_clear(nodus_witness_t *w)
{
    int rc = sqlite3_exec(w->db, "DELETE FROM chain_config_history WHERE "
                          "param_id = 26", NULL, NULL, NULL);
    w->chain_config_cache_warm = false;
    return rc == SQLITE_OK ? 0 : -1;
}

static bool same_evidence(const cmt_consensus_params_t *a,
                          const cmt_consensus_params_t *b)
{
    return a->evidence.max_age_num_blocks == b->evidence.max_age_num_blocks &&
           a->evidence.max_age_duration_ns == b->evidence.max_age_duration_ns &&
           a->evidence.max_bytes == b->evidence.max_bytes;
}

int main(void)
{
    v2x_chain_t c;
    char path[300], hex[33];
    nss_gdoc_t *g = NULL;
    cmt_consensus_params_t p0, p1, got, other;
    uint8_t h0[CMT_TMHASH_SIZE], h1[CMT_TMHASH_SIZE], ho[CMT_TMHASH_SIZE];
    uint8_t bad[CMT_TMHASH_SIZE];
    size_t len = 0;
    int64_t ih;
    int i;

    memset(&c, 0, sizeof(c));
    if (v2x_chain_open(&c, "ssgdoc", 1) != 0) {
        fprintf(stderr, "T-SSGDOC: the fixture chain did not open\n");
        return 1;
    }
    for (i = 0; i < 16; i++) snprintf(hex + i * 2, 3, "%02x", c.chain32[i]);
    snprintf(path, sizeof(path), "%s/witness_%s.db", c.dir, hex);

    g = nss_gdoc_load(path);
    CHECK(g != NULL, "the genesis document of the derived chain loads");
    if (g == NULL) goto out;
    CHECK(nss_gdoc_chain_id(g, &len) != NULL && len > 0, "a chain id");
    ih = nss_gdoc_initial_height(g);
    CHECK(ih >= 1 && ih < S_SNAP, "an initial height >= 1 (below the "
          "snapshot of the cases)");
    {
        cmt_validator_set_t *vs = nss_gdoc_validators(g);
        CHECK(vs != NULL && vs->validators_len >= 1, "a genesis validator set");
    }
    CHECK(nss_gdoc_app_hash(g, &len) != NULL && len > 0 &&
          len <= CMT_TMHASH_SIZE, "the genesis AppHash");

    /* the two fixed candidates */
    CHECK(nss_gdoc_params0(g, &p0) == CMT_OK, "candidate 0");
    CHECK(nss_gdoc_params_hf10(g, &p1) == CMT_OK, "candidate 1");
    CHECK(p1.evidence.max_age_num_blocks == (int64_t)DNAC_HF10_MAX_AGE_BLOCKS &&
          p1.evidence.max_age_duration_ns == (int64_t)DNAC_HF10_MAX_AGE_DURATION_NS &&
          p1.evidence.max_bytes == p0.evidence.max_bytes &&
          p1.block.max_bytes == p0.block.max_bytes &&
          p1.block.max_gas == p0.block.max_gas,
          "candidate 1 is the document's with N, D replaced and max_bytes "
          "restated");
    CHECK(!same_evidence(&p0, &p1), "the candidates differ (the fixture's "
          "evidence parameters are not the HF-10 ones)");
    CHECK(cmt_consensus_params_hash(&p0, h0) == CMT_OK &&
          cmt_consensus_params_hash(&p1, h1) == CMT_OK, "the two hashes");
    CHECK(memcmp(h0, h1, CMT_TMHASH_SIZE) == 0, "the two candidates hash "
          "EQUAL: ConsensusHash binds only block.max_bytes / max_gas, so it "
          "cannot select between them");

    /* the fact: is the HF-10 update in force at S + 1 */
    CHECK(cc_clear(c.w) == 0, "no row planted");
    CHECK(nss_gdoc_hf10_in_force(g, c.w, S_SNAP + 1) == 0,
          "no param-26 row: not in force");
    CHECK(cc_row(c.w, S_SNAP + 2) == 0, "row at S+2");
    CHECK(nss_gdoc_hf10_in_force(g, c.w, S_SNAP + 1) == 0,
          "a row effective at S+2 (edge block S+1): not in force at S+1");
    CHECK(cc_clear(c.w) == 0 && cc_row(c.w, S_SNAP + 1) == 0, "row at S+1");
    CHECK(nss_gdoc_hf10_in_force(g, c.w, S_SNAP + 1) == 1,
          "a row effective at S+1 (edge block S): in force at S+1");
    CHECK(cc_clear(c.w) == 0 && cc_row(c.w, 40) == 0, "row far below S");
    CHECK(nss_gdoc_hf10_in_force(g, c.w, S_SNAP + 1) == 1,
          "a row effective far below S: in force");
    CHECK(cc_clear(c.w) == 0 && cc_row(c.w, (uint64_t)ih) == 0,
          "row at the first block");
    CHECK(nss_gdoc_hf10_in_force(g, c.w, S_SNAP + 1) == 0,
          "a row effective at the first block never fires the edge: not in "
          "force");
    CHECK(cc_clear(c.w) == 0 && cc_row(c.w, (uint64_t)ih + 1) == 0,
          "row at the second block");
    CHECK(nss_gdoc_hf10_in_force(g, c.w, S_SNAP + 1) == 1,
          "a row effective at the second block (edge block = the first): in "
          "force");
    CHECK(nss_gdoc_hf10_in_force(g, NULL, S_SNAP + 1) == -1,
          "no database: unreadable, never a default");

    /* the parameters: chosen by the fact, then the header hash */
    CHECK(cc_clear(c.w) == 0, "no row planted");
    memset(&got, 0, sizeof(got));
    CHECK(nss_gdoc_consensus_params(g, c.w, S_SNAP + 1, h0, CMT_TMHASH_SIZE,
                                    &got) == CMT_OK && same_evidence(&got, &p0) &&
          got.block.max_bytes == p0.block.max_bytes,
          "before the edge: the document's parameters");
    CHECK(cc_row(c.w, S_SNAP + 1) == 0, "row at S+1");
    memset(&got, 0, sizeof(got));
    CHECK(nss_gdoc_consensus_params(g, c.w, S_SNAP + 1, h0, CMT_TMHASH_SIZE,
                                    &got) == CMT_OK && same_evidence(&got, &p1) &&
          got.block.max_bytes == p0.block.max_bytes,
          "after the edge: the HF-10 evidence update (the SAME header hash)");
    /* a header whose ConsensusHash is of other block parameters */
    other = p0;
    other.block.max_bytes += 1;
    CHECK(cmt_consensus_params_hash(&other, ho) == CMT_OK &&
          memcmp(ho, h0, CMT_TMHASH_SIZE) != 0, "a different block hash");
    memset(&got, 0x7e, sizeof(got));
    CHECK(nss_gdoc_consensus_params(g, c.w, S_SNAP + 1, ho, CMT_TMHASH_SIZE,
                                    &got) == CMT_REJECT,
          "after the edge: a header hash of other block parameters is "
          "refused");
    CHECK(cc_clear(c.w) == 0, "cleared");
    CHECK(nss_gdoc_consensus_params(g, c.w, S_SNAP + 1, ho, CMT_TMHASH_SIZE,
                                    &got) == CMT_REJECT,
          "before the edge: a header hash of other block parameters is "
          "refused");
    memcpy(bad, h0, sizeof(bad));
    bad[7] ^= 1;
    CHECK(nss_gdoc_consensus_params(g, c.w, S_SNAP + 1, bad, CMT_TMHASH_SIZE,
                                    &got) == CMT_REJECT, "a flipped bit is "
          "refused");
    CHECK(nss_gdoc_consensus_params(g, c.w, S_SNAP + 1, h0,
                                    CMT_TMHASH_SIZE - 1, &got) == CMT_REJECT,
          "a wrong length is refused");
    CHECK(nss_gdoc_consensus_params(g, NULL, S_SNAP + 1, h0, CMT_TMHASH_SIZE,
                                    &got) == CMT_FAULT,
          "no database: a fault, no parameters");
    nss_gdoc_free(g);
    g = NULL;

    /* a file with no genesis document, and none at all */
    {
        sqlite3 *db = NULL;
        const char *e = "/tmp/test_ss_gdoc_empty.db";

        (void)unlink(e);
        CHECK(sqlite3_open(e, &db) == SQLITE_OK &&
              sqlite3_exec(db, "CREATE TABLE x(a)", NULL, NULL, NULL) ==
                  SQLITE_OK, "an empty database");
        sqlite3_close(db);
        CHECK(nss_gdoc_load(e) == NULL, "no genesis document: refused");
        (void)unlink(e);
        CHECK(nss_gdoc_load("/tmp/test_ss_gdoc_missing.db") == NULL,
              "no file: refused");
    }
out:
    nss_gdoc_free(g);
    v2x_chain_close(&c);
    if (g_bad) {
        fprintf(stderr, "T-SSGDOC: %d failure(s)\n", g_bad);
        return 1;
    }
    printf("T-SSGDOC: PASS\n");
    return 0;
}
