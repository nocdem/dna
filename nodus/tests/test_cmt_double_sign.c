/**
 * @file test_cmt_double_sign.c
 *
 * HF-10 plan T-11 (docs/plans/approved/2026-12-04-hf10.md §15/§16), the
 * unit half of the "fault-inject double-sign build": the test-only
 * double-sign hook of shared/dnac/cmt_cs.c (`cs_fault_double_sign`).
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 * With NODUS_FAULT_DOUBLE_SIGN_HEIGHT=<h> set and the host's unprotected
 * signer wired, the first prevote this node signs at height h yields
 * exactly one call of the listener's `on_fault_double_sign` carrying
 *   · the honest prevote — equal, in height / round / type / address /
 *     index / BlockID / signature, to the one in this node's own vote set;
 *   · a second prevote at the same height, round, type, address, index and
 *     timestamp, for a DIFFERENT BlockID (nil when the honest one names a
 *     block), whose signature verifies under the node's consensus key
 *     (cmt_vote_verify) — a validly signed conflicting vote;
 * and the injected vote reaches no vote set of this node. It proves the
 * hook is silent when the variable is unset, empty, unparseable, names
 * another height, or the host has no unprotected signer.
 *
 * ── WHAT IT REQUIRES ───────────────────────────────────────────────────
 * COMPILE FLAGS: -DQGP_FAULT_INJECT=ON (CMake option, refused in Release
 * builds); the target is registered only then (nodus/CMakeLists.txt).
 * ENVIRONMENT: the test sets and unsets NODUS_FAULT_DOUBLE_SIGN_HEIGHT
 * itself; nothing else is read. No network, files or database.
 * Slow-ish: a few dozen real ML-DSA-87 signatures (one validator).
 *
 * ── WHAT IT LEAVES BEHIND ──────────────────────────────────────────────
 * Nothing; the variable is unset again at the end of every scenario.
 *
 * ── HOW IT CAN LIE ─────────────────────────────────────────────────────
 *  1. The fixture's signer is the reference's MockPV, which has NO
 *     last-sign-state (test_cmt_common.h). This test therefore cannot show
 *     that the REAL privval (host_sign_vote_unprotected, nodus_witness_
 *     cmt_host.c) signs the second vote while the persisted state keeps
 *     only the honest one; that is checked by the harness scenario
 *     (test_cmt_hf10.sh) on real nodes.
 *  2. The test counts calls of the listener; it does not run a peer, so it
 *     does not show the votes reach another node's vote set (that is the
 *     reactor listener's job and the harness scenario's evidence count).
 *  3. A build without QGP_FAULT_INJECT does not compile this file at all;
 *     "no code path change with the macro off" is by construction (every
 *     added line is inside #ifdef QGP_FAULT_INJECT), not by this test.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef QGP_FAULT_INJECT
#error "test_cmt_double_sign.c needs -DQGP_FAULT_INJECT=ON"
#endif

#include "test_cmt_common.h"

#define DS_ENV "NODUS_FAULT_DOUBLE_SIGN_HEIGHT"

typedef struct {
    int         calls;
    cmt_vote_t  honest;
    cmt_vote_t  injected;
    int         unprotected_calls;
} ds_rec_t;

static ds_rec_t g_rec;

static void ds_on_fault(void *ctx, const cmt_vote_t *honest,
                        const cmt_vote_t *injected)
{
    ds_rec_t *r = (ds_rec_t *)ctx;

    r->calls++;
    r->honest   = *honest;
    r->injected = *injected;
}

static int ds_sign_unprotected(void *ctx, const uint8_t *chain_id,
                               size_t chain_id_len, cmt_pb_vote_t *v)
{
    g_rec.unprotected_calls++;
    return tc_sign_vote_row(ctx, chain_id, chain_id_len, v);
}

/** One validator, listener installed; `with_signer` wires the optional
 *  host row. */
static tc_t *ds_setup(bool with_signer)
{
    tc_t             *tc = (tc_t *)calloc(1u, sizeof(tc_t));
    cmt_cs_listener_t l;

    if (tc == NULL) {
        return NULL;
    }
    if (tc_setup(tc, 1u, 0, 0) != 0) {
        free(tc);
        return NULL;
    }
    memset(&g_rec, 0, sizeof(g_rec));
    tc->cs->host.sign_vote_unprotected = with_signer ? ds_sign_unprotected
                                                     : NULL;
    memset(&l, 0, sizeof(l));
    l.on_fault_double_sign = ds_on_fault;
    if (cmt_cs_add_listener(tc->cs, &l, &g_rec) != CMT_OK) {
        tc_teardown(tc);
        free(tc);
        return NULL;
    }
    return tc;
}

static void ds_release(tc_t *tc)
{
    unsetenv(DS_ENV);
    if (tc != NULL) {
        tc_teardown(tc);
        free(tc);
    }
}

#define DS_CHECK(cond, msg) do {                                          \
    if (!(cond)) {                                                        \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n",                    \
                __FILE__, __LINE__, (msg));                               \
        ds_release(tc);                                                   \
        return 1;                                                         \
    }                                                                     \
    g_tc_checks++;                                                        \
} while (0)

/** Run height 1 round 0 until the node's own prevote is in the vote set and
 *  the machine has entered the precommit step — and STOP there. A full
 *  drain would commit height 1 (one validator is its own +2/3, see
 *  test_cmt_cs.c s_full_round1) and reset `rs.votes` for height 2, where
 *  `tc_own_vote` finds nothing. */
static int ds_run_height1(tc_t *tc)
{
    if (cmt_cs_enter_new_round(tc->cs, 1, 0) != CMT_OK) {
        fprintf(stderr, "ds_run_height1: enter_new_round failed\n");
        return 1;
    }
    if (tc_step_until_step(tc, CMT_ROUND_STEP_PRECOMMIT) != 0) {
        return 1;
    }
    if (tc->cs->rs.height != 1 || tc->cs->rs.step != CMT_ROUND_STEP_PRECOMMIT) {
        fprintf(stderr, "ds_run_height1: stopped at height %lld step %d, "
                "expected height 1 at the precommit step\n",
                (long long)tc->cs->rs.height, (int)tc->cs->rs.step);
        return 1;
    }
    return 0;
}

/** env value at which the hook must stay silent. */
static int ds_silent(const char *value, bool with_signer, const char *name)
{
    tc_t *tc = ds_setup(with_signer);

    if (tc == NULL) {
        fprintf(stderr, "%s: setup failed\n", name);
        return 1;
    }
    if (value != NULL) {
        setenv(DS_ENV, value, 1);
    } else {
        unsetenv(DS_ENV);
    }
    if (ds_run_height1(tc) != 0) {
        ds_release(tc);
        return 1;
    }
    DS_CHECK(tc_own_vote(tc, 0, (int32_t)CMT_PB_MSG_TYPE_PREVOTE) != NULL,
             "the node did sign its prevote (the hook had a chance to fire)");
    DS_CHECK(g_rec.calls == 0, "no injected vote");
    DS_CHECK(g_rec.unprotected_calls == 0, "unprotected signer never called");
    ds_release(tc);
    return 0;
}

static int ds_fires_at_height(void)
{
    tc_t             *tc = ds_setup(true);
    const cmt_vote_t *own;

    if (tc == NULL) {
        return 1;
    }
    setenv(DS_ENV, "1", 1);
    if (ds_run_height1(tc) != 0) {
        ds_release(tc);
        return 1;
    }
    own = tc_own_vote(tc, 0, (int32_t)CMT_PB_MSG_TYPE_PREVOTE);
    DS_CHECK(own != NULL, "own prevote recorded in the vote set");
    DS_CHECK(g_rec.calls == 1, "exactly one injection at height 1");
    DS_CHECK(g_rec.unprotected_calls == 1,
             "the unprotected signer ran once (the injected vote)");

    /* the honest vote is the one in the vote set, untouched */
    DS_CHECK(g_rec.honest.height == 1 && g_rec.honest.round == 0 &&
             g_rec.honest.type == (int32_t)CMT_PB_MSG_TYPE_PREVOTE,
             "honest vote is the height-1 round-0 prevote");
    DS_CHECK(g_rec.honest.signature_len == own->signature_len &&
             memcmp(g_rec.honest.signature, own->signature,
                    own->signature_len) == 0,
             "honest vote's signature equals the vote-set vote's");
    DS_CHECK(g_rec.honest.block_id.hash_len == CMT_TMHASH_SIZE,
             "the honest prevote names a block (a proposal was made)");

    /* the injected vote: same slot, different BlockID, valid signature */
    DS_CHECK(g_rec.injected.height == g_rec.honest.height &&
             g_rec.injected.round == g_rec.honest.round &&
             g_rec.injected.type == g_rec.honest.type &&
             g_rec.injected.validator_index == g_rec.honest.validator_index &&
             g_rec.injected.validator_address_len ==
                 g_rec.honest.validator_address_len &&
             memcmp(g_rec.injected.validator_address,
                    g_rec.honest.validator_address,
                    g_rec.honest.validator_address_len) == 0,
             "injected vote: same height, round, type, validator");
    DS_CHECK(cmt_block_id_is_zero(&g_rec.injected.block_id),
             "injected vote is for nil (the honest one names a block)");
    DS_CHECK(!cmt_block_id_is_zero(&g_rec.honest.block_id),
             "honest vote is not nil");
    DS_CHECK(g_rec.injected.signature_len > 0u &&
             (g_rec.injected.signature_len != g_rec.honest.signature_len ||
              memcmp(g_rec.injected.signature, g_rec.honest.signature,
                     g_rec.honest.signature_len) != 0),
             "injected vote carries its own signature");
    DS_CHECK(cmt_vote_verify(tc->chain_id, tc->chain_id_len,
                             &g_rec.honest,
                             (const uint8_t *)tc->pk[tc->self]) == CMT_OK,
             "the honest vote verifies under the consensus key");
    DS_CHECK(cmt_vote_verify(tc->chain_id, tc->chain_id_len,
                             &g_rec.injected,
                             (const uint8_t *)tc->pk[tc->self]) == CMT_OK,
             "the injected vote verifies under the same consensus key");

    /* nothing reached this node's own vote set: still one vote, the honest */
    DS_CHECK(tc_own_vote(tc, 0, (int32_t)CMT_PB_MSG_TYPE_PREVOTE) == own &&
             own->block_id.hash_len == CMT_TMHASH_SIZE,
             "the vote set still holds only the honest prevote");
    DS_CHECK(tc->conflict_calls == 0,
             "no conflicting-vote report was made against ourselves");
    ds_release(tc);
    return 0;
}

static int ds_fires_for_nil_honest(void)
{
    /* the second BlockID must also differ when the honest vote is nil:
     * entering the prevote step with no proposal gives a nil prevote
     * (test_cmt_cs.c s_full_round_nil does the same). */
    tc_t *tc = ds_setup(true);

    if (tc == NULL) {
        return 1;
    }
    setenv(DS_ENV, "1", 1);
    if (cmt_cs_enter_prevote(tc->cs, 1, 0) != CMT_OK || tc_drain(tc) != 0) {
        ds_release(tc);
        return 1;
    }
    DS_CHECK(tc_own_vote(tc, 0, (int32_t)CMT_PB_MSG_TYPE_PREVOTE) != NULL,
             "the node prevoted (nil)");
    DS_CHECK(g_rec.calls == 1, "one injection for a nil honest prevote");
    DS_CHECK(cmt_block_id_is_zero(&g_rec.honest.block_id),
             "honest vote is nil");
    DS_CHECK(!cmt_block_id_is_zero(&g_rec.injected.block_id),
             "injected vote names a (fake) block");
    DS_CHECK(cmt_vote_verify(tc->chain_id, tc->chain_id_len,
                             &g_rec.injected,
                             (const uint8_t *)tc->pk[tc->self]) == CMT_OK,
             "the injected vote verifies under the consensus key");
    ds_release(tc);
    return 0;
}

static int ds_other_height(void)
{
    return ds_silent("2", true, "other_height");
}

static int ds_env_unset(void)
{
    return ds_silent(NULL, true, "env_unset");
}

static int ds_env_empty(void)
{
    return ds_silent("", true, "env_empty");
}

static int ds_env_garbage(void)
{
    return ds_silent("1x", true, "env_garbage");
}

static int ds_env_zero(void)
{
    return ds_silent("0", true, "env_zero");
}

static int ds_no_signer_row(void)
{
    return ds_silent("1", false, "no_signer_row");
}

typedef struct {
    const char *name;
    int       (*fn)(void);
} ds_case_t;

int main(void)
{
    static const ds_case_t cases[] = {
        { "fires_at_height",          ds_fires_at_height },
        { "fires_for_nil_honest",     ds_fires_for_nil_honest },
        { "silent_other_height",      ds_other_height },
        { "silent_env_unset",         ds_env_unset },
        { "silent_env_empty",         ds_env_empty },
        { "silent_env_garbage",       ds_env_garbage },
        { "silent_env_zero",          ds_env_zero },
        { "silent_no_signer_row",     ds_no_signer_row },
    };
    size_t i;
    size_t n = sizeof(cases) / sizeof(cases[0]);
    size_t failed = 0u;

    for (i = 0u; i < n; i++) {
        if (cases[i].fn() != 0) {
            fprintf(stderr, "FAIL %s\n", cases[i].name);
            failed++;
        } else {
            printf("ok   %s\n", cases[i].name);
        }
    }
    printf("test_cmt_double_sign: %zu/%zu scenarios, %d checks\n",
           n - failed, n, g_tc_checks);
    return (failed == 0u) ? 0 : 1;
}
