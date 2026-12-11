/**
 * @file nodus/tests/test_cmt_ss_handoff.c
 * @brief State sync SS-4 hand-off (plan docs/plans/approved/2026-12-10-
 *        statesync.md §5.4 item 7, DV-10): the block-sync reactor's offline
 *        state-sync height (cometbft v0.38.27 blocksync/reactor.go:86-92).
 *
 * WHAT IT PROVES. With an empty block store and a state at S:
 *   - cmt_bsync_reactor_init_ex(.., offline = S) builds the reactor, starts
 *     its pool at S + 1 and marks it state-synced (the consensus hand-over
 *     will skip the WAL, reactor.go:431);
 *   - cmt_bsync_reactor_init (the old entry point) and offline 0 still
 *     refuse the same state (store 0 vs state S): CMT_FAULT, unchanged;
 *   - an offline height that differs from the state's height is refused;
 *   - a non-empty store ignores the offline height (store height wins) and
 *     the reactor is not marked state-synced;
 *   - a state at height 0 with offline 0 starts at the initial height
 *     (the pre-existing path, untouched).
 * The hosts are inert stubs: nothing is sent, loaded or applied (this test
 * covers construction only; the pool's behaviour after S + 1 is
 * test_cmt_bsync_reactor). No flags, no environment, nothing left behind.
 * FALSE PASS: stubbed hosts prove construction, not the network path.
 *
 * Copyright (c) 2026 nocdem - SPDX-License-Identifier: Apache-2.0
 */

#include "dnac/cmt_bsync_reactor.h"
#include "dnac/cmt_state.h"
#include "dnac/cmt_genesis.h"
#include "dnac/cmt_validator_set.h"
#include "crypto/sign/qgp_dilithium.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_bad;
#define CHECK(c, m) do { if (!(c)) { g_bad++; \
    fprintf(stderr, "T-HANDOFF FAIL line %d: %s\n", __LINE__, m); } } while (0)

static int64_t g_store_height;

static bool st_send(void *c, const char *p, uint8_t ch, const uint8_t *m, size_t l)
{ (void)c; (void)p; (void)ch; (void)m; (void)l; return true; }
static void st_bcast(void *c, uint8_t ch, const uint8_t *m, size_t l)
{ (void)c; (void)ch; (void)m; (void)l; }
static void st_stop(void *c, const char *p, int r) { (void)c; (void)p; (void)r; }
static int st_base(void *c, int64_t *o) { (void)c; *o = g_store_height ? 1 : 0; return CMT_OK; }
static int st_height(void *c, int64_t *o) { (void)c; *o = g_store_height; return CMT_OK; }
static int st_load(void *c, int64_t h, cmt_block_t **b, cmt_block_id_t *i, bool *f)
{ (void)c; (void)h; (void)b; (void)i; *f = false; return CMT_OK; }
static int st_now(void *c, cmt_time_t *o)
{ (void)c; o->seconds = 1700000000; o->nanos = 0; return CMT_OK; }
static int st_mono(void *c, int64_t *o) { (void)c; *o = 7000000000LL; return CMT_OK; }

/* a genesis state with one real validator (cmt_state_copy refuses an empty
 * state), made once */
static cmt_state_t g_gen;
static cmt_state_storage_t *g_gen_stor;

static int make_genesis(void) {
    static uint8_t pk[QGP_DSA87_PUBLICKEYBYTES], sk[QGP_DSA87_SECRETKEYBYTES];
    static cmt_genesis_validator_t gv[1];
    cmt_genesis_doc_t doc;
    cmt_valset_scratch_t *sc = calloc(1, sizeof(*sc));
    uint8_t seed[32];
    g_gen_stor = calloc(1, sizeof(*g_gen_stor));
    if (!sc || !g_gen_stor) return -1;
    memset(seed, 0x31, sizeof(seed));
    if (qgp_dsa87_keypair_derand(pk, sk, seed) != 0) return -1;
    memset(&doc, 0, sizeof(doc));
    doc.genesis_time.seconds = 1700000000;
    for (size_t i = 0; i < (size_t)CMT_PB_CHAINID_MAX; i++)
        doc.chain_id[i] = (uint8_t)(0x60u + i);
    doc.chain_id_len = (size_t)CMT_PB_CHAINID_MAX;
    doc.initial_height = 1;
    doc.validators = gv;
    doc.validators_cap = 1;
    doc.validators_len = 1;
    memset(&gv[0], 0, sizeof(gv[0]));
    gv[0].pub_key.present = true;
    memcpy(gv[0].pub_key.key, pk, sizeof(pk));
    gv[0].power = 10;
    int rc = cmt_state_init(&g_gen, g_gen_stor) == CMT_OK &&
             cmt_state_make_genesis(&doc, NULL, NULL, sc, &g_gen) == CMT_OK
                 ? 0 : -1;
    free(sc);
    return rc;
}

static int build(cmt_bsync_reactor_t *r, int64_t state_height, int64_t store_h,
                 int64_t offline, int use_ex) {
    cmt_state_storage_t *stor = calloc(1, sizeof(*stor));
    cmt_state_t st;
    cmt_bsync_host_t h;
    cmt_bsync_limits_t lim;
    if (!stor || cmt_state_init(&st, stor) != CMT_OK ||
        cmt_state_copy(&g_gen, &st) != CMT_OK) { free(stor); return -99; }
    st.last_block_height = state_height;
    memset(&h, 0, sizeof(h));
    g_store_height = store_h;
    h.try_send = (void *)st_send;
    h.send = (void *)st_send;
    h.broadcast = (void *)st_bcast;
    h.stop_peer_for_error = (void *)st_stop;
    h.bs_base = (void *)st_base;
    h.bs_height = (void *)st_height;
    h.bs_load_block = (void *)st_load;
    h.bs_load_block_extended_commit = (void *)st_load;
    h.bs_save_block = (void *)st_load;
    h.bs_save_block_with_extended_commit = (void *)st_load;
    h.ss_load_abci_params = (void *)st_load;
    h.validate_block = (void *)st_load;
    h.apply_verified_block = (void *)st_load;
    h.switch_to_consensus = (void *)st_load;
    h.now = st_now;
    h.mono = st_mono;
    lim.max_txs = 1024;
    lim.max_evidence = 8;
    int rc = use_ex ? cmt_bsync_reactor_init_ex(r, &st, false, NULL, 0, &h, &lim,
                                                offline)
                    : cmt_bsync_reactor_init(r, &st, false, NULL, 0, &h, &lim);
    free(stor);
    return rc;
}

int main(void) {
    const int64_t S = 1440;
    cmt_bsync_reactor_t *r = calloc(1, sizeof(*r));
    if (!r || make_genesis() != 0) return 1;

    CHECK(build(r, S, 0, S, 1) == CMT_OK, "offline S, store empty: built");
    CHECK(r->pool.height == S + 1, "the pool starts at S + 1");
    CHECK(r->offline_synced, "marked as resumed from a state-synced base");
    cmt_bsync_reactor_free(r);

    memset(r, 0, sizeof(*r));
    CHECK(build(r, S, 0, 0, 0) == CMT_FAULT, "init, store 0 vs state S: refused");
    memset(r, 0, sizeof(*r));
    CHECK(build(r, S, 0, 0, 1) == CMT_FAULT, "init_ex with offline 0: refused");
    memset(r, 0, sizeof(*r));
    CHECK(build(r, S, 0, S - 1, 1) == CMT_FAULT, "offline height != state: refused");
    memset(r, 0, sizeof(*r));
    CHECK(build(r, S, S, S, 1) == CMT_OK && !r->offline_synced &&
          r->pool.height == S + 1, "non-empty store: store height wins, not marked");
    cmt_bsync_reactor_free(r);
    memset(r, 0, sizeof(*r));
    CHECK(build(r, 0, 0, 0, 1) == CMT_OK && r->pool.height == 1 &&
          !r->offline_synced, "fresh node: starts at the initial height");
    cmt_bsync_reactor_free(r);

    free(r);
    if (g_bad) { fprintf(stderr, "T-HANDOFF FAIL: %d\n", g_bad); return 1; }
    printf("T-HANDOFF PASS\n");
    return 0;
}
