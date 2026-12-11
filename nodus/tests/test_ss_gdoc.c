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
 *  · DV-2: of the two fixed candidates (the document's parameters; the same
 *    with the HF-10 evidence update) the one whose hash is given is
 *    returned, byte for byte; a hash that matches neither, or a wrong
 *    length, is refused (CMT_REJECT) and nothing is returned;
 *  · a file with no genesis document, or none at all, is refused.
 * ── FLAGS / ENVIRONMENT ────────────────────────────────────────────────
 *  NODUS_WITNESS_INTERNAL_API (the fixture); no environment, no network.
 * ── LEAVES BEHIND ──────────────────────────────────────────────────────
 *  /tmp/v2x_ssgdoc_* removed by v2x_chain_close; /tmp/test_ss_gdoc_empty.db
 *  removed at the end.
 * ── HOW IT CAN LIE ─────────────────────────────────────────────────────
 *  The fixture chain is the synthetic ceremony's (seven validators, default
 *  chain parameters): the HF-10 candidate differs from the document's only
 *  in the evidence fields, which is exactly what DV-2 selects between; the
 *  live testnet's document is not read.
 */

#include "v2_genesis_fixture.h"

#include "witness/nodus_witness_ss_gdoc.h"

#include "dnac/dnac.h"

#include <unistd.h>

static int g_bad;
#define CHECK(c, ...) do { if (!(c)) { g_bad++; \
    fprintf(stderr, "T-SSGDOC FAIL line %d: ", __LINE__); \
    fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); } } while (0)

int main(void)
{
    v2x_chain_t c;
    char path[300], hex[33];
    nss_gdoc_t *g = NULL;
    cmt_consensus_params_t p0, p1, got;
    uint8_t h0[CMT_TMHASH_SIZE], h1[CMT_TMHASH_SIZE], bad[CMT_TMHASH_SIZE];
    size_t len = 0;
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
    CHECK(nss_gdoc_initial_height(g) >= 1, "an initial height >= 1");
    {
        cmt_validator_set_t *vs = nss_gdoc_validators(g);
        CHECK(vs != NULL && vs->validators_len >= 1, "a genesis validator set");
    }
    CHECK(nss_gdoc_app_hash(g, &len) != NULL && len > 0 &&
          len <= CMT_TMHASH_SIZE, "the genesis AppHash");

    /* DV-2 */
    CHECK(nss_gdoc_params0(g, &p0) == CMT_OK, "candidate 0");
    p1 = p0;
    p1.evidence.max_age_num_blocks = DNAC_HF10_MAX_AGE_BLOCKS;
    p1.evidence.max_age_duration_ns = DNAC_HF10_MAX_AGE_DURATION_NS;
    p1.evidence.max_bytes = p0.evidence.max_bytes;
    CHECK(cmt_consensus_params_hash(&p0, h0) == CMT_OK &&
          cmt_consensus_params_hash(&p1, h1) == CMT_OK, "the two hashes");
    CHECK(memcmp(h0, h1, CMT_TMHASH_SIZE) != 0, "the candidates differ (the "
          "fixture's evidence parameters are not the HF-10 ones)");
    memset(&got, 0, sizeof(got));
    CHECK(nss_gdoc_consensus_params(g, h0, CMT_TMHASH_SIZE, &got) == CMT_OK &&
          got.evidence.max_age_num_blocks == p0.evidence.max_age_num_blocks &&
          got.evidence.max_age_duration_ns == p0.evidence.max_age_duration_ns &&
          got.block.max_bytes == p0.block.max_bytes,
          "the hash of candidate 0 selects the document's parameters");
    memset(&got, 0, sizeof(got));
    CHECK(nss_gdoc_consensus_params(g, h1, CMT_TMHASH_SIZE, &got) == CMT_OK &&
          got.evidence.max_age_num_blocks == (int64_t)DNAC_HF10_MAX_AGE_BLOCKS &&
          got.evidence.max_age_duration_ns == (int64_t)DNAC_HF10_MAX_AGE_DURATION_NS &&
          got.evidence.max_bytes == p0.evidence.max_bytes &&
          got.block.max_bytes == p0.block.max_bytes,
          "the hash of candidate 1 selects the HF-10 evidence update");
    memcpy(bad, h0, sizeof(bad));
    bad[7] ^= 1;
    memset(&got, 0x7e, sizeof(got));
    CHECK(nss_gdoc_consensus_params(g, bad, CMT_TMHASH_SIZE, &got) == CMT_REJECT,
          "a hash that matches neither candidate is refused");
    CHECK(nss_gdoc_consensus_params(g, h0, CMT_TMHASH_SIZE - 1, &got) ==
          CMT_REJECT, "a wrong length is refused");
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
