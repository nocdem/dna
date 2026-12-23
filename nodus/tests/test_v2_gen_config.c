/**
 * @file nodus/tests/test_v2_gen_config.c
 * @brief O16A — the genesis config TEXT form, the D4 idempotency
 *        comparison, the D3 partial-wipe marker and the D7 payout
 *        fingerprint derivation.
 *
 * Drives the REAL functions: nodus_v2_gen_config_parse_file,
 * nodus_witness_v2_gen_config_validate, _v3_source_commit and
 * _derive_v3. No parallel parser, no re-implemented encoder.
 * (tokenomics-v3 P4 deleted the version-2 derivation, its source_commit
 * and the parser's "absent config_version means 2" rule; the golden file
 * is a cometbft document — config_version 5 since general multisig
 * (4 since the final pre-testnet wipe W-A), with its nine [treasury]
 * blocks and two [genesis_output] blocks — and every derivation goes
 * through
 * nodus_witness_v2_gen_derive_v3 — the entry the ceremony uses.)
 *
 * Sections:
 *   §1  a golden config file parses to the expected struct, field for
 *       field — including the two constants the file may NOT name and
 *       the required config_version
 *   §2  D-I5: the same file parsed twice yields an identical
 *       source_commit, and it equals the in-memory reference's
 *   §3  every refusal, one case each, each naming what it kills
 *   §4  general multisig: a genesis destination is an address checked
 *       by shape only; a non-zero unstake_destination_pubkey is refused
 *   §5  D4 / G4: re-deriving with a different config REFUSES; with the
 *       same config it is the idempotent success it claims to be
 *   §6  D3 / G6: a derivation leaves the partial-wipe marker in the
 *       REAL data directory and leaves no scratch directory behind
 *   §7  D8: a node that RESTARTS on a derived V2 chain is recognised
 *       as holding one — w->v2_successor comes back true from the same
 *       scan nodus_witness_init runs, never routed through a bootstrap
 *       state machine (R3 W4-D: nodus_witness_bootstrap_start and the
 *       whole legacy DISCOVER/HAVE_CHAIN machine are DELETED with the
 *       closed consensus lane; there is no second opinion left to consult)
 *   §9  config_version 7 (mainnet genesis): birth_generation, owner and
 *       [param] — the filled closure equals the compiled tuples, and each
 *       refusal is a minimal pair against a text that parses (the block
 *       comment above test_v7_config_keys says what it proves and cannot)
 *
 * §7 — WHAT IT PROVES, WHAT IT NEEDS, WHAT IT LEAVES, HOW IT COULD LIE.
 *
 * PROVES: on a pure-V2 chain, the RESTART scan (nodus_witness_scan_chain_db)
 * recognises the chain and sets w->v2_successor — the only fact a node
 * bringing itself up needs, now that no separate bootstrap state machine
 * exists to disagree with it. It also pins the two facts that make a
 * HEIGHT test unusable as the discriminator: the V2 tip is 0 at genesis,
 * and the legacy `blocks` table exists-and-answers-0 rather than faulting.
 * Separately (read, not executed by this file): nodus_witness_v2_join_arm's
 * own precondition (`if (w->db) return 0;`, nodus_witness_v2_join.c:79)
 * means a node in exactly this state — a chain already open — is
 * architecturally excluded from the pinned-joiner path before its pin is
 * even consulted, which is the "fact that stands" in place of the deleted
 * bootstrap machine's HAVE_CHAIN branch.
 *
 * REQUIRES: nothing beyond a default build. No compile flag, no
 * environment variable, no network, no second process. It derives its
 * own chain from the in-file reference config.
 *
 * LEAVES BEHIND: nothing. Its own mkdtemp directory, removed on the way
 * out; it does not ride §5/§6's directory.
 *
 * HOW IT COULD LIE: if the scan silently failed to mark the chain a
 * successor, the node would go down the V1 path and a green would mean
 * nothing — so `w->v2_successor` is ASSERTED after the scan, never
 * assigned (the same discipline test_v2_gen.c:305-324 adopted after this
 * exact masking was found). R3 W4-D removed this section's second lie
 * vector along with its subject: the bootstrap_state INIT/DONE dance no
 * longer exists to be checked either way.
 *
 * ANTI-VACUITY. §3's cases are constructed so that each isolates ONE
 * rule: the over-long-line case, for example, is a line that would
 * parse perfectly if the length bound were removed, so it cannot pass
 * for a second reason. Where a case is backstopped by another guard the
 * comment says so instead of claiming a uniqueness it does not have.
 *
 * WHAT THESE TESTS WOULD DO BEFORE THIS CHANGE. §1-§3 cover a parser
 * that did not exist. §4 fails on the parent: gen_plan_build validated
 * the fingerprint's SHAPE only. §5 fails on the parent: derive returned
 * 0 on `pe == 1` without comparing source_commit. §6 fails on the
 * parent: the marker was written into the scratch directory, which was
 * then deleted. §7 fails on the parent too, and loudly: with the legacy
 * tip reading 0 the node fell through to the DISCOVER branch, whose C-1
 * gate reads seed_count from a NULL server as 0 and returns -1 — so
 * `bootstrap_start == 0` is already RED there, before the state
 * assertion is reached.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#define _DEFAULT_SOURCE   /* mkdtemp under -std=c11 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sqlite3.h>

#include "nodus_v2_gen_config.h"
#include "nodus_node_config.h"               /* §8: the nodus.json loader */
/* §7 — the restart path (scan) and the V2 tip accessor the D8 branch
 * reads. R3 W4-D dropped nodus_witness_bootstrap.h: the bootstrap state
 * machine it declared is deleted with the closed consensus lane. */
#include "witness/nodus_witness.h"
#include "witness/nodus_witness_read_svc.h"  /* NODUS_READ_SVC_DEFAULT_* */
#include "nodus_node_config.h"               /* the real nodus.json loader */
#include <getopt.h>                          /* optind */
#include "witness/nodus_witness_v2_produce.h"
#include "witness/nodus_witness_emission.h"  /* DNAC_BLOCKS_PER_YEAR,
                                              * DNAC_DECIMAL_UNIT       */
#include "witness/nodus_witness_host.h"     /* the marker name itself —
                                              * asserted through the
                                              * macro so a rename cannot
                                              * leave this test green    */
#include "witness/nodus_witness_runtime.h"   /* §9: the compiled pins and
                                              * NODUS_RT_GEN_GOV         */
#include "nodus/nodus_chain_config.h"        /* §9: the scalar rules     */
#include "dnac/dnac.h"

#include "crypto/hash/qgp_sha3.h"

static int g_fail = 0;
static int g_checks = 0;
#define CHECK(cond, msg) do {                                            \
    g_checks++;                                                          \
    if (!(cond)) {                                                       \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__,         \
                __LINE__, (msg));                                        \
        g_fail = 1;                                                      \
    } } while (0)
#define OK() do { if (g_fail) return 1; } while (0)

/* ── the §0 composition, identical to test_v2_gen.c's ────────────────── */

#define TREASURY_RAW   93000000000000000ULL          /* 930,000,000 DNAC */
/* W-A (config_version 4): the reference composition carves the nine
 * keyless treasury pools out of that remainder — pool i + 1 holds
 * (i + 1) × 10^15 raw (Σ 45 × 10^15, non-zero so every [treasury] block
 * is a real value the parser must carry) — and the single allocation
 * keeps the rest (Rule P.2: allocation + 7 × 10M + Σ pools == supply). */
#define POOL_RAW(i)    ((uint64_t)((i) + 1) * 1000000000000000ULL)
#define POOLS_RAW      45000000000000000ULL
/* General multisig (config_version 5): two genesis outputs, also carved
 * out of the remainder, so every [genesis_output] block is a real value
 * the parser must carry and keep IN FILE ORDER (output 0 is the LARGER
 * one, so a parser that sorted by amount would be caught). */
#define GENOUT_N       2u
#define GENOUT_RAW(i)  ((i) == 0 ? 3000000000000000ULL : 1000000000000000ULL)
#define GENOUTS_RAW    4000000000000000ULL
#define ALLOC_RAW      (TREASURY_RAW - POOLS_RAW - GENOUTS_RAW)
#define N_VAL          ((uint16_t)DNAC_COMMITTEE_SIZE)
#define GOLDEN_CAP     262144u

/* ── small helpers ───────────────────────────────────────────────────── */

static void rmrf(const char *dir) {
    char cmd[300];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
    if (system(cmd) != 0) { /* best effort */ }
}

static int path_exists(const char *p) {
    struct stat st;
    return stat(p, &st) == 0;
}

static void bin2hex(const uint8_t *b, size_t n, char *out) {
    static const char hexd[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i]     = hexd[b[i] >> 4];
        out[2 * i + 1] = hexd[b[i] & 0x0F];
    }
    out[2 * n] = 0;
}

/* SHA3-512(src) as 128 lowercase hex chars + NUL — the same shape
 * test_v2_gen.c:94-103 builds and the shape the graduation predicate
 * demands. */
static void hex_lower_fp(const uint8_t *src, size_t src_len, uint8_t *out129) {
    uint8_t d[64];
    qgp_sha3_512(src, src_len, d);
    bin2hex(d, 64, (char *)out129);
}

static int mkdir_tmp(char dir[128], const char *tag) {
    snprintf(dir, 128, "/tmp/test_v2_gen_config_%s_XXXXXX", tag);
    return mkdtemp(dir) ? 0 : -1;
}

/* ── the reference config, in memory ─────────────────────────────────── */

typedef struct {
    nodus_v2_gen_config_t *cfg;
    nodus_v2_gen_alloc_t  *allocs;
} cfgbox_t;

static void cfg_free(cfgbox_t *b) {
    if (!b) return;
    free(b->cfg);
    free(b->allocs);
    b->cfg = NULL;
    b->allocs = NULL;
}

/**
 * The reference composition: one treasury allocation of TREASURY_RAW
 * plus DNAC_COMMITTEE_SIZE validators each bonding
 * DNAC_SELF_STAKE_AMOUNT — 10^17 raw in total.
 *
 * @param c0_extra added to validator[0]'s commission_bps. Non-zero
 *                 produces a DIFFERENT but equally derivable config,
 *                 which is what §5 needs: commission_bps is a field of
 *                 the canonical encoding (nodus_witness_v2_gen.h:303),
 *                 so changing it changes source_commit and therefore the
 *                 chain.
 */
static int cfg_make(cfgbox_t *b, uint16_t c0_extra) {
    memset(b, 0, sizeof(*b));
    b->cfg    = calloc(1, sizeof(*b->cfg));   /* ~160 KB — never on the stack */
    b->allocs = calloc(1, sizeof(*b->allocs));
    if (!b->cfg || !b->allocs) { cfg_free(b); return -1; }

    nodus_v2_gen_config_t *c = b->cfg;
    /* General multisig: 5 is the only version (4 under W-A/W-C, 3 since
     * tokenomics-v3 P4); the tail is cfg_make_v3's. The treasury pools
     * and the genesis outputs are body-independent shared-rule fields, so
     * they are set here with the rest of the composition. */
    c->config_version        = NODUS_V2_GEN_CONFIG_VERSION_V5;
    for (size_t t = 0; t < NODUS_V2_GEN_TREASURY_POOLS; t++) {
        c->treasury[t].pool_id = (uint32_t)(t + 1);
        c->treasury[t].balance = POOL_RAW(t);
    }
    c->n_genesis_outputs = GENOUT_N;
    for (uint32_t g = 0; g < GENOUT_N; g++) {
        memset(c->genesis_outputs[g].owner, (int)(0xC1 + g), 64);
        c->genesis_outputs[g].amount = GENOUT_RAW(g);
    }
    c->total_supply_raw      = DNAC_DEFAULT_TOTAL_SUPPLY;
    c->epoch_length          = (uint64_t)DNAC_EPOCH_LENGTH;
    c->blocks_per_year       = (uint64_t)DNAC_BLOCKS_PER_YEAR;
    c->decimal_unit          = (uint64_t)DNAC_DECIMAL_UNIT;
    c->inflation_start_block = 0ULL;   /* tokenomics-v3 P2: RETIRED,
                                        * the only legal value is 0 */
    c->claim_start_height    = 0;
    c->claim_end_height      = UINT64_MAX;
    c->n_validators          = N_VAL;

    for (uint16_t i = 0; i < N_VAL; i++) {
        nodus_v2_gen_validator_t *v = &c->validators[i];
        for (size_t bb = 0; bb < DNAC_PUBKEY_SIZE; bb++) {
            v->pubkey[bb] = (uint8_t)(0x11 * (i + 1) + (bb & 0x3F));
            v->unstake_destination_pubkey[bb] = (uint8_t)(v->pubkey[bb] ^ 0x5A);
        }
        hex_lower_fp(v->unstake_destination_pubkey, DNAC_PUBKEY_SIZE,
                     v->unstake_destination_fp);
        /* general multisig ONAY 2: a genesis row's destination pubkey is
         * ALL ZERO (the fp above is only a shape-valid address) */
        memset(v->unstake_destination_pubkey, 0, DNAC_PUBKEY_SIZE);
        v->self_stake     = DNAC_SELF_STAKE_AMOUNT;
        v->commission_bps = (uint16_t)(100 * (i + 1));
    }
    c->validators[0].commission_bps =
        (uint16_t)(c->validators[0].commission_bps + c0_extra);

    {
        nodus_v2_gen_alloc_t *a = &b->allocs[0];
        memset(a->source_id, 0, sizeof(a->source_id));
        a->source_id[0]  = 0x30;
        a->source_id[63] = 0x01;
        uint8_t owner[DNAC_PUBKEY_SIZE];
        for (size_t bb = 0; bb < sizeof(owner); bb++)
            owner[bb] = (uint8_t)(0xA0 + (bb & 0x1F));
        qgp_sha3_512(owner, sizeof(owner), a->dest_binding);
        a->amount = ALLOC_RAW;
    }
    c->n_allocs = 1;
    c->allocs   = b->allocs;
    return 0;
}

/* The SAME reference composition, completed to a version-3 document —
 * the shape the golden file expresses and every derivation here uses
 * (tokenomics-v3 P4: the version-2 form is deleted). `c0_extra` is
 * cfg_make's. */
static int cfg_make_v3_ex(cfgbox_t *b, uint16_t c0_extra) {
    if (cfg_make(b, c0_extra) != 0) return -1;
    if (nodus_witness_v2_gen_v3_defaults(b->cfg) != 0) {
        cfg_free(b);
        return -1;
    }
    /* tokenomics-v3 P2 (P2-1): Rule P.2 now counts the reward reserve;
     * this reference composition spends the whole supply and is not a
     * reward test — no pool reserved. */
    b->cfg->reward_pool_initial = 0;
    b->cfg->genesis_time_ms = 1700000000000ULL;
    b->cfg->initial_height  = 1;
    if (nodus_witness_v2_gen_v3_fill_comet_rows(b->cfg) != 0) {
        cfg_free(b);
        return -1;
    }
    return 0;
}

static int cfg_make_v3(cfgbox_t *b) {
    return cfg_make_v3_ex(b, 0);
}

/* ── the reference config, as text ───────────────────────────────────── */

/* Serialise a config to the operator text form.
 *
 * Deliberately emits the SINGLE-SPACE `key = value` shape so that §3 can
 * construct an exact needle for any line it wants to mutate. The
 * alignment-padding and trailing-comment forms are exercised too, on the
 * blocks_per_year line, so §1 also proves the parser tolerates them. */
static char *golden_text(const nodus_v2_gen_config_t *c) {
    char *t = malloc(GOLDEN_CAP);
    if (!t) return NULL;
    size_t n = 0;
    char hex[2 * DNAC_PUBKEY_SIZE + 1];

#define EMIT(...) do {                                                   \
        int _w = snprintf(t + n, GOLDEN_CAP - n, __VA_ARGS__);           \
        if (_w < 0 || (size_t)_w >= GOLDEN_CAP - n) { free(t); return NULL; } \
        n += (size_t)_w;                                                 \
    } while (0)

    EMIT("# DNA Chain — version-3 genesis config (test fixture)\n");
    /* tokenomics-v3 P4: the version-3 keys the file must (config_version,
     * genesis_time_ms, initial_height) or here does (reward_pool_initial,
     * payout_interval_epochs — written explicitly so the parsed config
     * equals the in-memory reference instead of the builder's defaults)
     * name. */
    EMIT("config_version = %u\n", (unsigned)c->config_version);
    /* Version 7 only (§9): the rule-set generation the chain is born at.
     * The [validator] owners and the [param] blocks are emitted below. */
    if (c->config_version == NODUS_V2_GEN_CONFIG_VERSION_V7)
        EMIT("birth_generation = %u\n", (unsigned)c->birth_generation);
    EMIT("genesis_time_ms = %llu\n",
         (unsigned long long)c->genesis_time_ms);
    EMIT("initial_height = %llu\n",
         (unsigned long long)c->initial_height);
    EMIT("reward_pool_initial = %llu\n",
         (unsigned long long)c->reward_pool_initial);
    EMIT("payout_interval_epochs = %llu\n",
         (unsigned long long)c->payout_interval_epochs);
    /* W-C: the governed fee parameters' genesis values, written
     * explicitly for the same reason (test_wc_fee_keys covers absence). */
    EMIT("gas_price_raw_per_unit = %llu\n",
         (unsigned long long)c->gas_price_raw_per_unit);
    EMIT("token_create_fee_raw = %llu\n",
         (unsigned long long)c->token_create_fee_raw);
    EMIT("total_supply_raw = %llu\n",
         (unsigned long long)c->total_supply_raw);
    EMIT("epoch_length = %llu\n", (unsigned long long)c->epoch_length);
    /* alignment padding + a trailing comment, exercised once */
    EMIT("blocks_per_year     =   %llu     # the tokenomic year\n",
         (unsigned long long)c->blocks_per_year);
    EMIT("decimal_unit = %llu\n", (unsigned long long)c->decimal_unit);
    EMIT("inflation_start_block = %llu\n",
         (unsigned long long)c->inflation_start_block);

    for (uint16_t i = 0; i < c->n_validators; i++) {
        const nodus_v2_gen_validator_t *v = &c->validators[i];
        EMIT("\n[validator]\n");
        bin2hex(v->pubkey, DNAC_PUBKEY_SIZE, hex);
        EMIT("pubkey = %s\n", hex);
        bin2hex(v->unstake_destination_pubkey, DNAC_PUBKEY_SIZE, hex);
        EMIT("unstake_destination_pubkey = %s\n", hex);
        EMIT("unstake_destination_fp = %.128s\n",
             (const char *)v->unstake_destination_fp);
        EMIT("self_stake = %llu\n", (unsigned long long)v->self_stake);
        EMIT("commission_bps = %u\n", (unsigned)v->commission_bps);
        if (c->config_version == NODUS_V2_GEN_CONFIG_VERSION_V7) {
            bin2hex(v->owner, 64, hex);
            EMIT("owner = %s\n", hex);
        }
    }

    for (uint32_t i = 0; i < c->n_allocs; i++) {
        const nodus_v2_gen_alloc_t *a = &c->allocs[i];
        EMIT("\n[allocation]\n");
        bin2hex(a->source_id, NODUS_V2_GEN_SRCID_LEN, hex);
        EMIT("source_id = %s\n", hex);
        bin2hex(a->dest_binding, 64, hex);
        EMIT("dest_binding = %s\n", hex);
        EMIT("amount = %llu\n", (unsigned long long)a->amount);
    }

    /* W-A: the nine [treasury] blocks, LAST — pool order 1..9. */
    for (size_t i = 0; i < NODUS_V2_GEN_TREASURY_POOLS; i++) {
        EMIT("\n[treasury]\n");
        EMIT("pool_id = %u\n", (unsigned)c->treasury[i].pool_id);
        EMIT("balance = %llu\n", (unsigned long long)c->treasury[i].balance);
    }

    /* General multisig (config_version 5): the [genesis_output] blocks,
     * after the treasury, in DOCUMENT order (= each coin's index). */
    for (uint32_t i = 0; i < c->n_genesis_outputs; i++) {
        EMIT("\n[genesis_output]\n");
        bin2hex(c->genesis_outputs[i].owner, 64, hex);
        EMIT("owner = %s\n", hex);
        EMIT("amount = %llu\n",
             (unsigned long long)c->genesis_outputs[i].amount);
    }
#undef EMIT
    return t;
}

static int write_text(const char *path, const char *text) {
    FILE *fp = fopen(path, "wb");
    if (!fp) return -1;
    size_t len = strlen(text);
    int ok = (fwrite(text, 1, len, fp) == len) ? 0 : -1;
    if (fclose(fp) != 0) ok = -1;
    return ok;
}

/* Replace the FIRST occurrence of `needle`. Returns a fresh string, or
 * NULL when the needle is absent — a NULL is a broken test, not a
 * refusal under test, and every caller CHECKs it. */
static char *replace_first(const char *text, const char *needle,
                           const char *repl) {
    const char *at = strstr(text, needle);
    if (!at) return NULL;
    size_t pre = (size_t)(at - text);
    size_t nl = strlen(needle), rl = strlen(repl);
    size_t tail = strlen(at + nl);
    char *out = malloc(pre + rl + tail + 1);
    if (!out) return NULL;
    memcpy(out, text, pre);
    memcpy(out + pre, repl, rl);
    memcpy(out + pre + rl, at + nl, tail + 1);
    return out;
}

/* Write `text` with the first `needle` replaced by `repl`, then assert
 * the parser REFUSES it. `what` names the rule the case isolates. */
static void expect_refusal(const char *dir, const char *golden,
                           const char *needle, const char *repl,
                           const char *what) {
    char path[256];
    snprintf(path, sizeof(path), "%s/mutant.conf", dir);

    char *mutant = replace_first(golden, needle, repl);
    CHECK(mutant != NULL, "mutation needle must be present in the golden "
                          "file — a missing needle is a broken test, not a "
                          "passing one");
    if (!mutant) return;

    CHECK(write_text(path, mutant) == 0, "write mutant");
    nodus_v2_gen_config_t *got = NULL;
    fprintf(stderr, "  -- expecting a refusal: %s\n", what);
    CHECK(nodus_v2_gen_config_parse_file(path, &got) != 0, what);
    CHECK(got == NULL, "a refused parse must not hand back a config");
    nodus_v2_gen_config_free(got);
    free(mutant);
    unlink(path);
}

/* Refuse a file given as RAW BYTES rather than as a mutation of the
 * golden text.
 *
 * expect_refusal cannot express three of the cases below: a file
 * containing a NUL (its needle/replacement plumbing is NUL-terminated),
 * a file with no trailing newline, and a file that is empty or
 * truncated at an arbitrary offset. Writing the bytes with an explicit
 * length is the only way to put the reader in front of the input the
 * branch actually needs. */
static void expect_refusal_raw(const char *dir, const char *bytes,
                               size_t len, const char *what) {
    char path[256];
    snprintf(path, sizeof(path), "%s/mutant_raw.conf", dir);

    FILE *fp = fopen(path, "wb");
    CHECK(fp != NULL, "open raw mutant for writing");
    if (!fp) return;
    if (len > 0) {
        CHECK(fwrite(bytes, 1, len, fp) == len, "write raw mutant");
    }
    fclose(fp);

    nodus_v2_gen_config_t *got = NULL;
    fprintf(stderr, "  -- expecting a refusal: %s\n", what);
    CHECK(nodus_v2_gen_config_parse_file(path, &got) != 0, what);
    CHECK(got == NULL, "a refused parse must not hand back a config");
    nodus_v2_gen_config_free(got);
    unlink(path);
}

/* ════════════════════════════════════════════════════════════════════
 * §1 — the golden file parses to the expected struct
 * ══════════════════════════════════════════════════════════════════ */

static int test_golden_roundtrip(void) {
    printf("§1 a golden config file parses to the expected struct\n");

    cfgbox_t ref;
    CHECK(cfg_make_v3(&ref) == 0, "reference config (version 3)");
    /* W-C: NON-default fee parameters (inside the governed ranges), so a
     * round trip proves the FILE's value wins over the builder default. */
    ref.cfg->gas_price_raw_per_unit = 7;
    ref.cfg->token_create_fee_raw   = 123456789ULL;
    OK();

    char dir[128];
    CHECK(mkdir_tmp(dir, "golden") == 0, "tmpdir");
    OK();

    char *text = golden_text(ref.cfg);
    CHECK(text != NULL, "serialise the golden config");
    OK();

    char path[256];
    snprintf(path, sizeof(path), "%s/genesis.conf", dir);
    CHECK(write_text(path, text) == 0, "write golden");
    OK();

    nodus_v2_gen_config_t *got = NULL;
    CHECK(nodus_v2_gen_config_parse_file(path, &got) == 0,
          "the golden config parses");
    OK();

    /* The two the file may NOT name — set by the parser, and each has
     * exactly one legal value the builder enforces. */
    CHECK(got->claim_start_height == 0,
          "claim_start_height is forced to 0");
    CHECK(got->claim_end_height == UINT64_MAX,
          "claim_end_height is forced to UINT64_MAX");
    /* config_version is REQUIRED in the file and, since W-A, 4 is its
     * only value (3 since tokenomics-v3 P4; forced to 2 when absent
     * before P4). */
    CHECK(got->config_version == NODUS_V2_GEN_CONFIG_VERSION_V5,
          "config_version is the file's 5");
    /* General multisig: the [genesis_output] blocks round-trip IN FILE
     * ORDER (output 0 is the larger amount — a sorting parser fails). */
    {
        int go_ok = got->n_genesis_outputs == GENOUT_N;
        for (uint32_t g = 0; go_ok && g < GENOUT_N; g++) {
            uint8_t want[64];
            memset(want, (int)(0xC1 + g), 64);
            if (memcmp(got->genesis_outputs[g].owner, want, 64) != 0 ||
                got->genesis_outputs[g].amount != GENOUT_RAW(g))
                go_ok = 0;
        }
        CHECK(go_ok, "the [genesis_output] blocks round-trip in file "
                     "order, owner and amount the file's");
    }
    {
        int tr_ok = 1;
        for (size_t t = 0; t < NODUS_V2_GEN_TREASURY_POOLS; t++)
            if (got->treasury[t].pool_id != (uint32_t)(t + 1) ||
                got->treasury[t].balance != POOL_RAW(t))
                tr_ok = 0;
        CHECK(tr_ok, "W-A: the nine [treasury] blocks round-trip, pool "
                     "order 1..9, every balance the file's");
    }
    CHECK(got->genesis_time_ms == ref.cfg->genesis_time_ms &&
          got->initial_height  == ref.cfg->initial_height,
          "the two required version-3 keys round-trip");
    CHECK(got->reward_pool_initial    == ref.cfg->reward_pool_initial &&
          got->payout_interval_epochs == ref.cfg->payout_interval_epochs,
          "the reward reserve and the payday period round-trip");
    CHECK(got->gas_price_raw_per_unit == 7 &&
          got->token_create_fee_raw   == 123456789ULL,
          "W-C: the two governed fee parameters round-trip (the file's "
          "non-default values, not the builder's)");

    /* The five the file MUST name. */
    CHECK(got->total_supply_raw      == ref.cfg->total_supply_raw,
          "total_supply_raw");
    CHECK(got->epoch_length          == ref.cfg->epoch_length,
          "epoch_length");
    CHECK(got->blocks_per_year       == ref.cfg->blocks_per_year,
          "blocks_per_year (parsed through alignment padding + a comment)");
    CHECK(got->decimal_unit          == ref.cfg->decimal_unit,
          "decimal_unit");
    CHECK(got->inflation_start_block == ref.cfg->inflation_start_block,
          "inflation_start_block");

    CHECK(got->n_validators == ref.cfg->n_validators, "n_validators");
    CHECK(got->n_allocs     == ref.cfg->n_allocs,     "n_allocs");
    OK();

    /* Validator blocks are consumed IN FILE ORDER — the canonical
     * pubkey-ASC ordering is the builder's job (gen_plan_build's
     * val_idx), never the parser's, so this is a positional compare. */
    for (uint16_t i = 0; i < ref.cfg->n_validators; i++) {
        const nodus_v2_gen_validator_t *a = &ref.cfg->validators[i];
        const nodus_v2_gen_validator_t *b = &got->validators[i];
        CHECK(memcmp(a->pubkey, b->pubkey, DNAC_PUBKEY_SIZE) == 0,
              "validator pubkey round-trips");
        CHECK(memcmp(a->unstake_destination_pubkey,
                     b->unstake_destination_pubkey, DNAC_PUBKEY_SIZE) == 0,
              "validator payout pubkey round-trips");
        CHECK(memcmp(a->unstake_destination_fp, b->unstake_destination_fp,
                     DNAC_FINGERPRINT_SIZE) == 0,
              "validator payout fingerprint round-trips, NUL included");
        CHECK(a->self_stake     == b->self_stake,     "self_stake");
        CHECK(a->commission_bps == b->commission_bps, "commission_bps");
    }
    for (uint32_t i = 0; i < ref.cfg->n_allocs; i++) {
        const nodus_v2_gen_alloc_t *a = &ref.cfg->allocs[i];
        const nodus_v2_gen_alloc_t *b = &got->allocs[i];
        CHECK(memcmp(a->source_id, b->source_id,
                     NODUS_V2_GEN_SRCID_LEN) == 0, "alloc source_id");
        CHECK(memcmp(a->dest_binding, b->dest_binding, 64) == 0,
              "alloc dest_binding");
        CHECK(a->amount == b->amount, "alloc amount");
    }

    /* A well-formed file is not automatically a derivable one, but this
     * one is — which is what makes §5's derivations possible. */
    CHECK(nodus_witness_v2_gen_config_validate(got) == 0 &&
          nodus_witness_v2_gen_v3_validate(got) == 0,
          "the golden config is derivable");

    nodus_v2_gen_config_free(got);
    free(text);
    cfg_free(&ref);
    rmrf(dir);
    OK();
    printf("  ok: every field round-trips and the two forced constants "
           "are set\n");
    return 0;
}

/* ════════════════════════════════════════════════════════════════════
 * §2 — D-I5: the parser is a pure function of the file's bytes
 * ══════════════════════════════════════════════════════════════════ */

static int test_determinism_twin(void) {
    printf("§2 D-I5 — the same file twice yields the same source_commit\n");

    cfgbox_t ref;
    CHECK(cfg_make_v3(&ref) == 0, "reference config (version 3)");
    OK();

    char dir[128];
    CHECK(mkdir_tmp(dir, "twin") == 0, "tmpdir");
    OK();

    char *text = golden_text(ref.cfg);
    CHECK(text != NULL, "serialise");
    OK();
    char path[256];
    snprintf(path, sizeof(path), "%s/genesis.conf", dir);
    CHECK(write_text(path, text) == 0, "write");
    OK();

    nodus_v2_gen_config_t *a = NULL, *b = NULL;
    CHECK(nodus_v2_gen_config_parse_file(path, &a) == 0, "parse 1");
    CHECK(nodus_v2_gen_config_parse_file(path, &b) == 0, "parse 2");
    OK();

    uint8_t ca[NODUS_V2_GEN_SRCCOMMIT_LEN];
    uint8_t cb[NODUS_V2_GEN_SRCCOMMIT_LEN];
    uint8_t cr[NODUS_V2_GEN_SRCCOMMIT_LEN];
    /* tokenomics-v3 P4: the version-3 source_commit — the whole document
     * with chain_id and app_hash zeroed, so it covers the tail the file
     * now carries too (the version-2 one is deleted). */
    CHECK(nodus_witness_v2_gen_v3_source_commit(a, ca) == 0, "commit 1");
    CHECK(nodus_witness_v2_gen_v3_source_commit(b, cb) == 0, "commit 2");
    CHECK(nodus_witness_v2_gen_v3_source_commit(ref.cfg, cr) == 0,
          "commit of the in-memory reference");
    OK();

    CHECK(memcmp(ca, cb, sizeof(ca)) == 0,
          "two parses of one file produce the SAME source_commit — the "
          "determinism twin for D-I5");
    /* The stronger claim: the TEXT form is a faithful carrier. If the
     * parser dropped, defaulted or re-ordered anything that reaches the
     * canonical encoding, this would differ from the struct that was
     * serialised — and a different source_commit is a different chain
     * id, which is a fleet that cannot join itself. */
    CHECK(memcmp(ca, cr, sizeof(ca)) == 0,
          "the parsed config commits to the SAME digest as the struct it "
          "was serialised from");

    nodus_v2_gen_config_free(a);
    nodus_v2_gen_config_free(b);
    free(text);
    cfg_free(&ref);
    rmrf(dir);
    OK();
    printf("  ok: parse is a pure function of the file bytes\n");
    return 0;
}

/* ════════════════════════════════════════════════════════════════════
 * §3 — the refusals
 * ══════════════════════════════════════════════════════════════════ */

static int test_refusals(void) {
    printf("§3 every malformed config is REFUSED, never repaired\n");

    cfgbox_t ref;
    CHECK(cfg_make_v3(&ref) == 0, "reference config (version 3)");
    OK();
    char dir[128];
    CHECK(mkdir_tmp(dir, "refuse") == 0, "tmpdir");
    OK();
    char *g = golden_text(ref.cfg);
    CHECK(g != NULL, "serialise");
    OK();

    /* Every needle and every replacement is built from the SAME compiled
     * constant the golden file was written with. A hardcoded "720" would
     * silently stop matching under -DDNAC_EPOCH_LENGTH=<n>, and
     * expect_refusal would then fail on its missing-needle CHECK rather
     * than quietly passing — but building them is cheaper than relying
     * on that. */
    char epoch_line[64], supply_line[80], amount_line[80];
    snprintf(epoch_line, sizeof(epoch_line), "epoch_length = %llu\n",
             (unsigned long long)DNAC_EPOCH_LENGTH);
    snprintf(supply_line, sizeof(supply_line),
             "total_supply_raw = %llu\n",
             (unsigned long long)DNAC_DEFAULT_TOTAL_SUPPLY);
    snprintf(amount_line, sizeof(amount_line), "amount = %llu\n",
             (unsigned long long)ALLOC_RAW);

    /* DUPLICATE KEY. Appending a SECOND identical line means the value
     * is not in dispute — only the repetition is. A parser that resolved
     * duplicates by first-wins or last-wins would produce a struct here
     * and would be a parser another build could disagree with. */
    {
        char dup[160];
        snprintf(dup, sizeof(dup), "%s%s", epoch_line, epoch_line);
        expect_refusal(dir, g, epoch_line, dup,
                       "a duplicate key REFUSES");
    }

    /* UNKNOWN KEY. A one-character typo. Without the rule the struct
     * keeps calloc's zero in epoch_length and the builder then refuses
     * for the WRONG reason ("epoch_length 0 != 720"), pointing the
     * operator at the wrong line. */
    {
        char typo[64];
        snprintf(typo, sizeof(typo), "epoch_lenght = %llu\n",
                 (unsigned long long)DNAC_EPOCH_LENGTH);
        expect_refusal(dir, g, epoch_line, typo,
                       "an unknown key REFUSES");
    }

    /* MISSING REQUIRED KEY — the top-level section, decided at the first
     * [validator] header. */
    expect_refusal(dir, g, epoch_line, "",
                   "a missing required top-level key REFUSES");

    /* A TOP-LEVEL KEY INSIDE A BLOCK is an unknown key in that block,
     * not a reopened top-level scope. The line is ADDED inside the first
     * [validator] block and deliberately LEFT in place at the top, so
     * the top-level section is still complete and the refusal cannot
     * come from the missing-key rule instead. A parser that silently
     * reopened the top-level scope would accept this file — which is
     * exactly the "meaning depends on where the reader thinks a block
     * ends" ambiguity. */
    {
        char moved[256];
        snprintf(moved, sizeof(moved), "[validator]\n%s", epoch_line);
        expect_refusal(dir, g, "[validator]\n", moved,
                       "a top-level key inside a [validator] block "
                       "REFUSES");
    }

    /* INTEGER OUT OF RANGE — 2^64, one past the type. A clamp here would
     * silently change the committed supply; the whole point of the rule
     * is that there is no value to clamp TO. */
    expect_refusal(dir, g, supply_line,
                   "total_supply_raw = 18446744073709551616\n",
                   "an out-of-range integer REFUSES (never clamps)");

    /* INTEGER WITH TRAILING GARBAGE. strtoull would accept this and
     * report the leading digits with an endptr nobody checked. */
    {
        char garb[96];
        snprintf(garb, sizeof(garb), "total_supply_raw = %llux\n",
                 (unsigned long long)DNAC_DEFAULT_TOTAL_SUPPLY);
        expect_refusal(dir, g, supply_line, garb,
                       "an integer with trailing garbage REFUSES");
    }

    /* A SIGN is not a number here. strtoull accepts "+1" and even
     * wraps "-1" to UINT64_MAX. */
    {
        char signed_line[64];
        snprintf(signed_line, sizeof(signed_line), "epoch_length = +%llu\n",
                 (unsigned long long)DNAC_EPOCH_LENGTH);
        expect_refusal(dir, g, epoch_line, signed_line,
                       "a signed integer REFUSES");
    }

    /* UPPERCASE HEX. Accepted by a naive isxdigit check; refused here
     * because the graduation predicate downstream
     * (nodus_witness_v2_epoch.c:93-99) accepts lowercase only, so a
     * config that got this far would derive a chain that HALTS at its
     * first retirement. Mutating dest_binding (not the fingerprint)
     * proves the rule is charset-wide and not a fingerprint special
     * case. */
    {
        char *at = strstr(g, "dest_binding = ");
        CHECK(at != NULL, "dest_binding present");
        if (at) {
            /* "dest_binding = " is 15 bytes, the value 128 → 143. */
            char needle[160], repl[160];
            snprintf(needle, sizeof(needle), "%.143s", at);
            snprintf(repl, sizeof(repl), "%s", needle);
            repl[strlen("dest_binding = ")] = 'A';
            expect_refusal(dir, g, needle, repl,
                           "an UPPERCASE hex character REFUSES");
        }
    }

    /* SHORT HEX and LONG HEX — the length is exact, and neither
     * direction is repaired. A short pubkey that was zero-extended and a
     * long one that was truncated are both a DIFFERENT validator, hence
     * a different chain, reported as success.
     *
     * ⚠ HOW THE SHORT CASE CAN LIE, and it does not say so on its own.
     * The SHORT mutant is BACKSTOPPED: it is 5183 characters, so even
     * with nv2gc_hex's exact-length test deleted the decode loop would
     * still read index 5183 — the NUL terminator — and refuse on the
     * charset test instead. This is structural, not incidental: any
     * short value is caught that way, because the loop always reads to
     * the full expected length. So a green SHORT case proves "a short
     * value is refused" and proves NOTHING about which rule refused it.
     *
     * The LONG case is the non-vacuous half and carries the weight:
     * without the length test it would decode the first 5184 characters
     * and silently truncate, which is exactly the "reported as success"
     * failure above. Do not delete the LONG case on the grounds that
     * SHORT already covers the length rule — it does not. */
    {
        char short_pk[2 * DNAC_PUBKEY_SIZE + 32];
        char long_pk[2 * DNAC_PUBKEY_SIZE + 32];
        char full_pk[2 * DNAC_PUBKEY_SIZE + 32];
        char hex[2 * DNAC_PUBKEY_SIZE + 1];
        bin2hex(ref.cfg->validators[0].pubkey, DNAC_PUBKEY_SIZE, hex);
        snprintf(full_pk,  sizeof(full_pk),  "pubkey = %s\n", hex);
        snprintf(long_pk,  sizeof(long_pk),  "pubkey = %s0\n", hex);
        hex[2 * DNAC_PUBKEY_SIZE - 1] = 0;
        snprintf(short_pk, sizeof(short_pk), "pubkey = %s\n", hex);
        expect_refusal(dir, g, full_pk, short_pk,
                       "a SHORT hex field REFUSES");
        expect_refusal(dir, g, full_pk, long_pk,
                       "a LONG hex field REFUSES");
    }

    /* AN OVER-LONG LINE. Constructed so that it would parse PERFECTLY
     * if the length bound were removed — the padding is trailing
     * whitespace the trimmer would discard — so this case can only pass
     * for the reason its name gives. */
    {
        size_t pad = 8300;
        char *ov = malloc(pad + 128);
        CHECK(ov != NULL, "alloc");
        if (ov) {
            int w = snprintf(ov, pad + 128, "epoch_length = %llu",
                             (unsigned long long)DNAC_EPOCH_LENGTH);
            memset(ov + w, ' ', pad);
            ov[w + (int)pad] = '\n';
            ov[w + (int)pad + 1] = 0;
            expect_refusal(dir, g, epoch_line, ov,
                           "an over-long line REFUSES (never truncates)");
            free(ov);
        }
    }

    /* A CARRIAGE RETURN. Not normalised: normalisation is a
     * transformation of the operator's bytes, and this parser performs
     * none. Only the line ending changes — the value is untouched — so
     * the case isolates the CR rule. */
    {
        char crlf[64];
        snprintf(crlf, sizeof(crlf), "epoch_length = %llu\r\n",
                 (unsigned long long)DNAC_EPOCH_LENGTH);
        expect_refusal(dir, g, epoch_line, crlf,
                       "a CRLF line ending REFUSES");
    }

    /* AN [allocation] BLOCK MISSING A KEY — decided at the first
     * [treasury] header that follows it (W-A: the treasury blocks are the
     * last ones in the file). */
    expect_refusal(dir, g, amount_line, "",
                   "an incomplete [allocation] block REFUSES");

    /* NAMING A FORCED CONSTANT. It is an unknown key, which is how the
     * operator learns it is not a knob — rather than setting it to the
     * one legal value and being told nothing. Note this ALSO removes
     * epoch_length, so the missing-key rule would refuse it too; the
     * uniqueness this case claims is only that naming the constant is
     * not ACCEPTED, and the comment says so rather than overstating. */
    expect_refusal(dir, g, epoch_line, "claim_start_height = 0\n",
                   "naming claim_start_height REFUSES (it is not settable)");

    /* AN EMPTY VALUE is refused, not read as zero. */
    expect_refusal(dir, g, epoch_line, "epoch_length =\n",
                   "an empty value REFUSES");

    /* AN UNKNOWN BLOCK HEADER. */
    expect_refusal(dir, g, "[allocation]\n", "[allocations]\n",
                   "an unknown block header REFUSES");

    /* ── tokenomics-v3 P4 (OBLIGATION atlas-dec-71525f3b): VERSION 2 IS
     * DELETED. A file that names 2 is refused at the line, and a file
     * that names NO version is refused rather than read as 2 (the pre-P4
     * rule) or guessed as 3. Everything else in these mutants is the
     * golden, derivable document, so the version is the only defect.
     * RED ON THE PRE-P4 TREE: both parsed (absent meant 2, and 2 was a
     * legal value).
     * MUTANT KILLED: re-admitting 2 in nv2gc_assign_top, or restoring the
     * "absent means 2" default at EOF. */
    expect_refusal(dir, g, "config_version = 5\n", "config_version = 2\n",
                   "config_version 2 (the deleted schema) REFUSES");
    expect_refusal(dir, g, "config_version = 5\n", "",
                   "a file with NO config_version REFUSES");
    /* W-A: version 3 is RETIRED — refused at the line, the rest of the
     * mutant is the golden version-5 document.
     * MUTANT KILLED: accepting NODUS_V2_GEN_CONFIG_VERSION_V3 in
     * nv2gc_assign_top. */
    expect_refusal(dir, g, "config_version = 5\n", "config_version = 3\n",
                   "config_version 3 (retired by W-A) REFUSES");
    /* General multisig (ONAY 2): version 4 is RETIRED the same way.
     * MUTANT KILLED: accepting NODUS_V2_GEN_CONFIG_VERSION_V4. */
    expect_refusal(dir, g, "config_version = 5\n", "config_version = 4\n",
                   "config_version 4 (retired by general multisig) "
                   "REFUSES");

    /* ── General multisig: the [genesis_output] blocks ────────────────
     * Each mutant changes ONE thing about the LAST block (output 1).
     * KILLED BY: a missing-key / unknown-key / hex / P.2 rule dropped. */
    {
        char hex1[129], blk[256];
        uint8_t ow[64];
        memset(ow, 0xC2, 64);
        bin2hex(ow, 64, hex1);
        snprintf(blk, sizeof(blk), "owner = %s\namount = %llu\n", hex1,
                 (unsigned long long)GENOUT_RAW(1));
        expect_refusal(dir, g, blk, "",
                       "a [genesis_output] block with no keys REFUSES");
        {
            char noamt[160];
            snprintf(noamt, sizeof(noamt), "owner = %s\n", hex1);
            expect_refusal(dir, g, blk, noamt,
                           "a [genesis_output] block without amount "
                           "REFUSES");
        }
        {
            char unk[300];
            snprintf(unk, sizeof(unk), "owner = %s\nindex = 1\namount = "
                     "%llu\n", hex1, (unsigned long long)GENOUT_RAW(1));
            expect_refusal(dir, g, blk, unk,
                           "an unknown key in a [genesis_output] block "
                           "REFUSES");
        }
        {
            char shorthex[300];
            snprintf(shorthex, sizeof(shorthex), "owner = %.126s\namount = "
                     "%llu\n", hex1, (unsigned long long)GENOUT_RAW(1));
            expect_refusal(dir, g, blk, shorthex,
                           "a 126-hex genesis-output owner REFUSES");
        }
        {
            char zero[300];
            snprintf(zero, sizeof(zero), "owner = %0128d\namount = %llu\n",
                     0, (unsigned long long)GENOUT_RAW(1));
            expect_refusal(dir, g, blk, zero,
                           "an all-zero genesis-output owner REFUSES "
                           "(gen_plan_build)");
        }
        {
            char more[300];
            snprintf(more, sizeof(more), "owner = %s\namount = %llu\n",
                     hex1, (unsigned long long)(GENOUT_RAW(1) + 1));
            expect_refusal(dir, g, blk, more,
                           "a genesis output one raw unit too large "
                           "REFUSES (Rule P.2)");
        }
    }

    /* ── W-A: the [treasury] blocks ───────────────────────────────────
     * Each mutant changes ONE thing about the nine blocks at the end of
     * the golden file. */
    {
        char b9[96];
        snprintf(b9, sizeof(b9), "pool_id = 9\nbalance = %llu\n",
                 (unsigned long long)POOL_RAW(8));
        /* a MISSING pool (block 9 emptied to a bare header → incomplete)
         * and a whole block removed (8 blocks) */
        expect_refusal(dir, g, b9, "",
                       "a [treasury] block with no keys REFUSES");
        {
            char hb9[112];
            snprintf(hb9, sizeof(hb9), "\n[treasury]\n%s", b9);
            expect_refusal(dir, g, hb9, "\n",
                           "EIGHT [treasury] blocks REFUSE (exactly nine)");
            char ten[256];
            snprintf(ten, sizeof(ten), "%s\n[treasury]\npool_id = 10\n"
                     "balance = 0\n", hb9);
            expect_refusal(dir, g, hb9, ten,
                           "a TENTH [treasury] block REFUSES (array bound)");
        }
        /* out of order: block 9 names pool 8 */
        {
            char b9as8[96];
            snprintf(b9as8, sizeof(b9as8), "pool_id = 8\nbalance = %llu\n",
                     (unsigned long long)POOL_RAW(8));
            expect_refusal(dir, g, b9, b9as8,
                           "a [treasury] block out of pool order REFUSES");
        }
        /* a missing balance key, and a non-integer balance */
        {
            char nobal[32];
            snprintf(nobal, sizeof(nobal), "pool_id = 9\n");
            expect_refusal(dir, g, b9, nobal,
                           "a [treasury] block without balance REFUSES");
            char badbal[64];
            snprintf(badbal, sizeof(badbal), "pool_id = 9\nbalance = -1\n");
            expect_refusal(dir, g, b9, badbal,
                           "a negative treasury balance REFUSES");
        }
        /* an unknown key inside a [treasury] block */
        {
            char unk[128];
            snprintf(unk, sizeof(unk), "pool_id = 9\npool = 9\nbalance = "
                     "%llu\n", (unsigned long long)POOL_RAW(8));
            expect_refusal(dir, g, b9, unk,
                           "an unknown key in a [treasury] block REFUSES");
        }
        /* a pool_id that is not a uint32 */
        {
            char big[96];
            snprintf(big, sizeof(big), "pool_id = 4294967305\nbalance = "
                     "%llu\n", (unsigned long long)POOL_RAW(8));
            expect_refusal(dir, g, b9, big,
                           "a pool_id above UINT32_MAX REFUSES (never "
                           "truncated to 9)");
        }
    }

    /* ── THE BRANCHES THE FIRST CUT LEFT UNCOVERED ───────────────────
     * Found by a read-only review of this file, not by a failure. Each
     * one is a distinct refusal branch in the parser that no case above
     * reaches. Their absence did not mean the parser was wrong — it
     * meant a green run said less than it appeared to. */

    /* A file whose FIRST byte is a NUL, and a NUL in the middle of a
     * line. The reader refuses both rather than treating either as a
     * terminator, because a truncated line is a DIFFERENT config that
     * would derive silently. */
    {
        char nul_mid[64];
        size_t n = 0;
        memcpy(nul_mid, "epoch_length = 7", 16); n += 16;
        nul_mid[n++] = '\0';
        memcpy(nul_mid + n, "20\n", 3); n += 3;
        expect_refusal_raw(dir, nul_mid, n,
                           "an embedded NUL byte REFUSES");
    }

    /* A LONE CR, not part of a CRLF. Refused, never normalised: a parser
     * that silently repairs line endings is a parser whose output
     * depends on which editor wrote the file. */
    expect_refusal(dir, g, "decimal_unit", "decimal\runit",
                   "a lone CR REFUSES");

    /* AN EMPTY FILE — the top-level required keys are all missing, and
     * the EOF scope close is the branch that must catch it. */
    expect_refusal_raw(dir, "", 0, "an empty file REFUSES");

    /* A FILE WITH NO TRAILING NEWLINE. Every mutant above ends in '\n',
     * so the readline path that returns the final unterminated line was
     * never exercised. Here the last line is a truncated key, so the
     * refusal proves the line was READ (not dropped) as well. */
    {
        /* W-A: the truncated key is the last [treasury] block's
         * `balance` line: everything up to it, then "balanc" with no
         * newline (general multisig: the [genesis_output] blocks after
         * it are dropped with the rest — the refusal is the truncated
         * line, reached first). */
        const char *last = NULL;
        for (const char *p = strstr(g, "\nbalance = "); p;
             p = strstr(p + 1, "\nbalance = "))
            last = p;
        CHECK(last != NULL, "needle present");
        if (last) {
            size_t head = (size_t)(last - g) + 1;    /* keep the '\n'   */
            char *trunc = malloc(head + 8);
            CHECK(trunc != NULL, "alloc");
            if (trunc) {
                memcpy(trunc, g, head);
                memcpy(trunc + head, "balanc", 6);
                expect_refusal_raw(dir, trunc, head + 6,
                                   "a final line with NO trailing newline "
                                   "is still read, and still refused");
                free(trunc);
            }
        }
    }

    /* A DUPLICATE KEY INSIDE A BLOCK. §3 already covers a duplicate at
     * the top level; the per-scope `seen` bitmask is reset on every
     * scope change, so the block-scoped half is a different branch. */
    expect_refusal(dir, g, "commission_bps", "self_stake",
                   "a duplicate key INSIDE a block REFUSES");

    /* MORE [validator] BLOCKS THAN THE ARRAY HOLDS. The bound is
     * NODUS_V2_GEN_MAX_VALIDATORS and it is the parser's own, checked
     * before any write — not the exact-count rule, which stays the
     * builder's. The blocks are copies of one another: the parser has no
     * opinion about duplicate pubkeys (the builder does), so a copy is
     * enough to walk the array off its end if the bound were missing.
     *
     * ⚠ NOT COVERED, and deliberately: the matching ceiling on
     * [allocation] blocks (NODUS_V2_GEN_MAX_ALLOCS = 65536). Exercising
     * it means generating a ~17 MB config file inside a unit test for
     * one bounds check of the same shape as this one. The bound was read
     * instead. If that trade ever looks wrong, this is the note that
     * says it was a trade. */
    {
        const char *vb = strstr(g, "[validator]");
        const char *ab = strstr(g, "[allocation]");
        CHECK(vb != NULL && ab != NULL && ab > vb, "blocks present");
        if (vb && ab && ab > vb) {
            /* [vb, ab) is ALL seven [validator] blocks, so every copy
             * adds seven: 7 + 24 × 7 = 175 blocks, far past the bound
             * (NODUS_V2_GEN_MAX_VALIDATORS, 32 since tokenomics-v3 P3-7).
             * The earlier "one block" / "31 validators" notes here were
             * wrong about the span; the refusal was never in doubt. */
            size_t blk = (size_t)(ab - vb);          /* the 7 blocks     */
            size_t need = strlen(g) + blk * 24 + 1;
            char *big = calloc(1, need);
            CHECK(big != NULL, "alloc oversize config");
            if (big) {
                size_t head = (size_t)(ab - g);
                memcpy(big, g, head);                /* 7 validators     */
                size_t n = head;
                for (int i = 0; i < 24; i++) {       /* -> 175 blocks    */
                    memcpy(big + n, vb, blk);
                    n += blk;
                }
                strcpy(big + n, ab);                 /* the allocations  */
                expect_refusal_raw(dir, big, strlen(big),
                                   "more [validator] blocks than the array "
                                   "holds REFUSES");
                free(big);
            }
        }
    }

    /* ZERO [allocation] BLOCKS. n_allocs == 0 with a NULL array is the
     * shape the downstream builder must refuse without dereferencing.
     *
     * This case FOUND A REAL GAP: the parser accepted it and left the
     * refusal to gen_plan_build. Both refuse now, and the parser's
     * message is the one an operator can act on. */
    {
        /* W-A: the nine [treasury] blocks follow the allocation, so the
         * allocation span [allocation .. first [treasury]) is CUT OUT and
         * the treasury is kept — otherwise the refusal could come from
         * the treasury count instead of the allocation count. */
        char *at = strstr(g, "[allocation]");
        char *tb = strstr(g, "[treasury]");
        CHECK(at != NULL && tb != NULL && tb > at,
              "allocation and treasury blocks present");
        if (at && tb && tb > at) {
            size_t head = (size_t)(at - g);
            size_t tail = strlen(tb);
            char *noalloc = malloc(head + tail + 1);
            CHECK(noalloc != NULL, "alloc");
            if (noalloc) {
                memcpy(noalloc, g, head);
                memcpy(noalloc + head, tb, tail + 1);
                expect_refusal_raw(dir, noalloc, head + tail,
                                   "a config with ZERO [allocation] blocks "
                                   "REFUSES");
                free(noalloc);
            }
        }
    }

    free(g);
    cfg_free(&ref);
    rmrf(dir);
    OK();
    printf("  ok: every malformed config is refused\n");
    return 0;
}

/* ════════════════════════════════════════════════════════════════════
 * §4 — general multisig (decision 2026-09-29-general-multisig.md ONAY
 *      2): a genesis row's destination is an ADDRESS (shape only) and
 *      its unstake_destination_pubkey MUST be all zero. (The former D7 /
 *      G7 rule "fp == SHA3-512(dest pubkey)" is REPLACED — a multisig
 *      address derives from no single key.)
 * ══════════════════════════════════════════════════════════════════ */

static int test_payout_fp_derivation(void) {
    printf("§4 genesis destination: address by shape, dest pubkey all "
           "zero\n");

    cfgbox_t ref;
    CHECK(cfg_make(&ref, 0) == 0, "reference config");
    OK();

    /* The ACCEPT half: zero dest pubkeys, shape-valid addresses. */
    CHECK(nodus_witness_v2_gen_config_validate(ref.cfg) == 0,
          "zero dest pubkeys with shape-valid destination addresses are "
          "accepted");

    /* An address that derives from NO key in the config (SHA3 of the
     * validator's own signing key, well-shaped) is ACCEPTED — the old
     * derivation rule is gone. KILLED BY: restoring D7. */
    {
        cfgbox_t other;
        CHECK(cfg_make(&other, 0) == 0, "config");
        OK();
        hex_lower_fp(other.cfg->validators[3].pubkey, DNAC_PUBKEY_SIZE,
                     other.cfg->validators[3].unstake_destination_fp);
        CHECK(nodus_witness_v2_gen_config_validate(other.cfg) == 0,
              "a well-shaped destination that derives from no carried "
              "key is ACCEPTED (address by shape only)");
        cfg_free(&other);
    }

    /* The REFUSE half: one non-zero byte anywhere in one validator's
     * unstake_destination_pubkey (first byte, last byte).
     * KILLED BY: dropping the all-zero rule in gen_plan_build. */
    {
        cfgbox_t bad;
        CHECK(cfg_make(&bad, 0) == 0, "config");
        OK();
        bad.cfg->validators[2].unstake_destination_pubkey[0] = 0x01;
        CHECK(nodus_witness_v2_gen_config_validate(bad.cfg) != 0,
              "a non-zero first byte of unstake_destination_pubkey "
              "REFUSES");
        bad.cfg->validators[2].unstake_destination_pubkey[0] = 0x00;
        bad.cfg->validators[2]
            .unstake_destination_pubkey[DNAC_PUBKEY_SIZE - 1] = 0x80;
        CHECK(nodus_witness_v2_gen_config_validate(bad.cfg) != 0,
              "a non-zero last byte of unstake_destination_pubkey "
              "REFUSES");
        cfg_free(&bad);
    }

    cfg_free(&ref);
    OK();
    printf("  ok: address by shape; the destination pubkey is all zero\n");
    return 0;
}

/* ════════════════════════════════════════════════════════════════════
 * §5 + §6 — D4 idempotency and the D3 marker, over real derivations
 * ══════════════════════════════════════════════════════════════════ */

static int test_derive_idempotency_and_marker(void) {
    printf("§5/§6 D4 idempotency compares the chain; D3 lands the marker\n");

    /* tokenomics-v3 P4: both configs are complete version-3 documents and
     * every derivation below is nodus_witness_v2_gen_derive_v3 — the
     * ceremony's entry; the version-2 derivation these properties were
     * first proven on is deleted. D4's comparison is the same one there
     * (gen_chain_db_scan's source_commit against the config's). */
    cfgbox_t A, B;
    CHECK(cfg_make_v3_ex(&A, 0)  == 0, "config A");
    CHECK(cfg_make_v3_ex(&B, 50) == 0,
          "config B (validator[0] commission +50)");
    OK();

    /* B must be a DIFFERENT but equally derivable config, or §5 would be
     * measuring an ordinary validation failure. */
    CHECK(nodus_witness_v2_gen_v3_validate(A.cfg) == 0, "A derivable");
    CHECK(nodus_witness_v2_gen_v3_validate(B.cfg) == 0, "B derivable");
    {
        uint8_t ca[NODUS_V2_GEN_SRCCOMMIT_LEN];
        uint8_t cb[NODUS_V2_GEN_SRCCOMMIT_LEN];
        CHECK(nodus_witness_v2_gen_v3_source_commit(A.cfg, ca) == 0,
              "commit A");
        CHECK(nodus_witness_v2_gen_v3_source_commit(B.cfg, cb) == 0,
              "commit B");
        CHECK(memcmp(ca, cb, sizeof(ca)) != 0,
              "A and B commit to DIFFERENT digests");
    }
    OK();

    char dir[128];
    CHECK(mkdir_tmp(dir, "derive") == 0, "tmpdir");
    OK();

    uint8_t chain_a[32];
    memset(chain_a, 0, sizeof(chain_a));
    CHECK(nodus_witness_v2_gen_derive_v3(dir, A.cfg, chain_a) == 0,
          "config A derives a chain");
    OK();

    /* ── §6 — DERIVATION MUST *NOT* ARM THE PARTIAL-WIPE GATE ────────
     *
     * The marker does not mean "a chain exists" but "this node has completed
     * a start with a chain" (server/nodus_partial_wipe.h). The derivation is
     * the ceremony before any start: it may run on another host, and its
     * result is copied from there. Core or the witness writes the marker when
     * it has the chain open. So: after a derivation and before any program has
     * run, the marker MUST be absent.
     *
     * The write itself and the check that reads it: test_partial_wipe. */
    {
        char marker[256], scratch[256];
        snprintf(marker,  sizeof(marker),  "%s/%s", dir,
                 NODUS_PARTIAL_WIPE_GENESIS_MARKER);
        snprintf(scratch, sizeof(scratch), "%s/v2gen.tmp", dir);
        CHECK(!path_exists(marker),
              "derivation does NOT write the partial-wipe marker — no "
              "program has started with this chain yet");
        CHECK(!path_exists(scratch),
              "the scratch directory is gone");
    }

    /* ── §5 D4 / G4 — a DIFFERENT config must not report success ────
     * On the parent build this returns 0 and leaves A's chain in place,
     * which is the whole defect: the operator edits the config, re-runs,
     * is told "nothing to derive", and ships a fleet configured against
     * a chain id that no longer matches anything. */
    CHECK(nodus_witness_v2_gen_derive_v3(dir, B.cfg, NULL) != 0,
          "re-deriving with a DIFFERENT config REFUSES");

    /* And the refusal changed nothing: A's chain is still the one here,
     * so the fail-closed promise holds at the directory level too. */
    CHECK(nodus_witness_v2_gen_derive_v3(dir, A.cfg, NULL) == 0,
          "re-deriving with the SAME config is the idempotent success it "
          "claims to be");

    cfg_free(&A);
    cfg_free(&B);
    rmrf(dir);
    OK();
    printf("  ok: idempotency compares the chain, and the marker lands\n");
    return 0;
}

/* ════════════════════════════════════════════════════════════════════
 * §7 — D8: a node holding a chain must not be told it has none
 *
 * R3 W3 (D-17 rev 10 (8)/(9)): the merged tree's post-open chain-role
 * gate now refuses a version-2 chain on RESTART too — the closed lane's
 * own approved closure — so this section derives a VERSION-3 chain
 * instead. The property it proves is lane-independent: a node holding a
 * real chain must not be told it has none, whichever schema that chain
 * is at.
 *
 * The production sequence, in order, with nothing stubbed: derive a real
 * chain, then RESTART on it through nodus_witness_scan_chain_db, the same
 * function nodus_witness_init calls. R3 W4-D deleted the bootstrap state
 * machine (nodus_witness_bootstrap_start) that used to run after the scan
 * and re-confirm the same fact through its own HAVE_CHAIN branch; the scan
 * result is now the only opinion there is, so this section stops at it.
 * ══════════════════════════════════════════════════════════════════ */

static int test_bootstrap_start_on_a_v2_chain(void) {
    printf("§7 D8 a restart on a derived version-3 chain is recognised "
           "as holding one\n");

    cfgbox_t A;
    CHECK(cfg_make_v3(&A) == 0, "config A (version 3)");
    OK();

    char dir[128];
    CHECK(mkdir_tmp(dir, "bootstrap") == 0, "tmpdir");
    OK();

    /* out_chain32 is optional and not asserted here — the chain id is
     * §1-§2's subject; this section only needs the chain to exist. */
    CHECK(nodus_witness_v2_gen_derive_v3(dir, A.cfg, NULL) == 0,
          "a real version-3 chain is derived into the data directory");
    cfg_free(&A);
    OK();

    /* Multi-MB struct — heap, the same way test_v2_gen.c:299 and
     * test_v2_restart_gate.c:129 build theirs. UINT64_MAX is not
     * cosmetic: a calloc'd handle carries cached_committee_epoch_start
     * == 0, which the committee cache reads as a VALID hit for epoch 0
     * with count 0 (nodus_witness_committee.c:512-529). The witness
     * itself installs UINT64_MAX for exactly this reason (nodus_witness.c;
     * the hazard is spelt out at nodus_witness_v2_gen.c:1361), and without
     * it any committee-cache read on this handle would take a fabricated
     * cache hit instead of reading the epoch-0 snapshot the derivation
     * seeded — this fixture matches that same precaution even though
     * nothing in this section calls the committee cache directly. */
    nodus_witness_t *w = calloc(1, sizeof(*w));
    CHECK(w != NULL, "witness alloc");
    OK();
    w->cached_committee_epoch_start = UINT64_MAX;
    snprintf(w->data_path, sizeof(w->data_path), "%s", dir);
    /* w->host stays NULL — the restart path under test
     * (nodus_witness_scan_chain_db) does not read it. */

    CHECK(nodus_witness_scan_chain_db(w) == 0,
          "the derived chain reopens through the RESTART path");
    CHECK(w->db != NULL, "the restart leaves an open handle");
    CHECK(w->v2_successor,
          "production's OWN role derivation calls it a V2-successor-lane "
          "chain (version-2 or version-3 alike) — ASSERTED, never "
          "assigned: a scan that stopped recognising the chain must fail "
          "here, not route the rest of this test through the V1 path "
          "and report green");
    OK();

    /* ── The two facts that make a HEIGHT test unusable as the
     * discriminator. Both are the reason the branch keys on
     * w->v2_successor instead. */
    {
        uint64_t v2_tip = UINT64_MAX;
        CHECK(nodus_witness_v2_tip_height(w, &v2_tip) == 0 && v2_tip == 0,
              "a version-3 chain writes NO genesis block row at all "
              "(D-19 rev 6) — COALESCE(MAX(global_height),0) over the "
              "empty v2_blocks table answers 0 — so a tip test still "
              "cannot tell a freshly derived chain from an empty table");

        sqlite3_stmt *st = NULL;
        int prc = sqlite3_prepare_v2(
            w->db, "SELECT COALESCE(MAX(height), 0) FROM blocks",
            -1, &st, NULL);
        CHECK(prc == SQLITE_OK,
              "the legacy `blocks` table EXISTS on a derived chain — "
              "every open applies the full base schema "
              "(nodus_witness.c:63, exec at :516) — so chain_tip_height "
              "does not fault into the tip<0 refusal");
        if (prc == SQLITE_OK) {
            CHECK(sqlite3_step(st) == SQLITE_ROW &&
                  sqlite3_column_int64(st, 0) == 0,
                  "and what it answers is 0: the confident wrong answer "
                  "that used to send this node into legacy DISCOVER");
            sqlite3_finalize(st);
        }
    }

    /* R3 W4-D — the bootstrap_state INIT/DONE dance that used to run here
     * (nodus_witness_bootstrap_start) is DELETED with the closed consensus
     * lane. The property this section proves — a node holding a chain
     * must not be told it has none — is already fully established by the
     * scan + w->v2_successor assertion above: there is no second opinion
     * left to consult, so there is nothing further to assert here. */

    if (w->db) { sqlite3_close(w->db); w->db = NULL; }
    free(w);
    rmrf(dir);
    OK();
    printf("  ok: a version-3 chain is recognised as a chain\n");
    return 0;
}

/* ════════════════════════════════════════════════════════════════════
 * §W-C — the two governed fee keys: optional, defaulted, never doubled
 *
 * Final pre-testnet wipe W-C (decisions 2026-09-25-gas-price.md "Son
 * wipe paketi" and 2026-09-28-token-create-fee-governance.md). Proves:
 *   - a file that does NOT name gas_price_raw_per_unit /
 *     token_create_fee_raw parses to the BUILDER's defaults, 121 and
 *     10^11 (nodus_witness_v2_gen_v3_defaults) — false if the parser
 *     left them 0 (a 0 token fee is then refused only at derivation) or
 *     restated its own numbers;
 *   - naming either twice REFUSES (the file's duplicate-key rule);
 *   - a value outside the governed range PARSES (the parser decides no
 *     value) but the derivation's verdict refuses it.
 * ══════════════════════════════════════════════════════════════════ */

static int test_wc_fee_keys(void) {
    printf("§W-C the governed fee keys: default, duplicate, range\n");

    cfgbox_t ref;
    CHECK(cfg_make_v3(&ref) == 0, "reference config");
    ref.cfg->gas_price_raw_per_unit = 7;          /* non-default, so an */
    ref.cfg->token_create_fee_raw   = 123456789ULL; /* absent key shows */
    OK();

    char dir[128];
    CHECK(mkdir_tmp(dir, "wcfee") == 0, "tmpdir");
    OK();
    char *text = golden_text(ref.cfg);
    CHECK(text != NULL, "serialise");
    OK();

    char path[256];
    snprintf(path, sizeof(path), "%s/nofee.conf", dir);
    char *t1 = replace_first(text, "gas_price_raw_per_unit = 7\n", "");
    char *t2 = t1 ? replace_first(t1, "token_create_fee_raw = 123456789\n",
                                  "") : NULL;
    CHECK(t1 != NULL && t2 != NULL, "both fee lines are in the golden");
    OK();
    CHECK(write_text(path, t2) == 0, "write");
    nodus_v2_gen_config_t *got = NULL;
    CHECK(nodus_v2_gen_config_parse_file(path, &got) == 0,
          "a file without the two fee keys parses");
    OK();
    CHECK(got->gas_price_raw_per_unit == 121ULL &&
          got->token_create_fee_raw   == 100000000000ULL,
          "absent keys take the builder's defaults (121; 10^11)");
    CHECK(nodus_witness_v2_gen_v3_validate(got) == 0,
          "and the defaulted config is derivable");
    nodus_v2_gen_config_free(got);
    got = NULL;
    OK();

    expect_refusal(dir, text, "gas_price_raw_per_unit = 7\n",
                   "gas_price_raw_per_unit = 7\n"
                   "gas_price_raw_per_unit = 7\n",
                   "a duplicate gas_price_raw_per_unit REFUSES");
    expect_refusal(dir, text, "token_create_fee_raw = 123456789\n",
                   "token_create_fee_raw = 123456789\n"
                   "token_create_fee_raw = 123456789\n",
                   "a duplicate token_create_fee_raw REFUSES");
    OK();

    /* Out of range: the parser accepts the number, the verdict refuses
     * it — below the 10^8 floor, above the 10^15 ceiling, and a gas
     * price above DNAC_CFG_MAX_GAS_PRICE. */
    {
        static const struct { const char *needle, *repl, *what; } rng[] = {
            { "token_create_fee_raw = 123456789\n",
              "token_create_fee_raw = 99999999\n",
              "token_create_fee_raw 10^8 - 1 is refused by the verdict" },
            { "token_create_fee_raw = 123456789\n",
              "token_create_fee_raw = 1000000000000001\n",
              "token_create_fee_raw 10^15 + 1 is refused by the verdict" },
            { "gas_price_raw_per_unit = 7\n",
              "gas_price_raw_per_unit = 1000001\n",
              "gas_price_raw_per_unit MAX + 1 is refused by the verdict" },
        };
        for (size_t i = 0; i < sizeof(rng) / sizeof(rng[0]); i++) {
            char *m = replace_first(text, rng[i].needle, rng[i].repl);
            CHECK(m != NULL, "needle present");
            if (!m) continue;
            CHECK(write_text(path, m) == 0, "write");
            nodus_v2_gen_config_t *g2 = NULL;
            CHECK(nodus_v2_gen_config_parse_file(path, &g2) == 0,
                  "the parser decides no value — it parses");
            if (g2) {
                CHECK(nodus_witness_v2_gen_v3_validate(g2) != 0,
                      rng[i].what);
                nodus_v2_gen_config_free(g2);
            }
            free(m);
        }
        /* the two bounds themselves are legal */
        char *lo = replace_first(text, "token_create_fee_raw = 123456789\n",
                                 "token_create_fee_raw = 100000000\n");
        CHECK(lo != NULL && write_text(path, lo) == 0, "write floor");
        nodus_v2_gen_config_t *g3 = NULL;
        CHECK(nodus_v2_gen_config_parse_file(path, &g3) == 0 && g3 &&
              nodus_witness_v2_gen_v3_validate(g3) == 0,
              "token_create_fee_raw exactly 10^8 is derivable");
        nodus_v2_gen_config_free(g3);
        free(lo);
    }

    free(t2);
    free(t1);
    free(text);
    cfg_free(&ref);
    rmrf(dir);
    OK();
    printf("  ok: defaults, duplicates and ranges behave\n");
    return 0;
}

/* ════════════════════════════════════════════════════════════════════
 * §HF-10 — config_version 6: the optional `unlock_block` on genesis
 * outputs (plan docs/plans/approved/2026-12-04-hf10.md §10, T-10;
 * decision docs/plans/decisions/2026-12-04-hf10-blueteam-answers.md
 * item 9: only direct genesis outputs carry a lock).
 *
 * PROVES (parser + the shared builder rules it feeds, no database):
 *   - a version-6 file with NO unlock_block parses to the same outputs
 *     as the version-5 reference, every unlock_block 0, and validates;
 *   - an `unlock_block` on [genesis_output] blocks is carried per block
 *     in file order (0 .. INT64_MAX inclusive) and validates;
 *   - REFUSED: unlock_block in a version-5 file (even 0 — the version
 *     has no field, a silent drop would be a different chain), in an
 *     [allocation] block, above INT64_MAX, beyond u64, malformed
 *     (letters, sign, hex prefix, empty), and duplicated.
 * COMPILE FLAGS: none. ENVIRONMENT: none. LEAVES: its mkdtemp dir,
 * removed on exit (left only if a CHECK aborts the run).
 * HOW IT COULD LIE: a needle that is absent makes expect_refusal fail
 * loudly (never pass); a refusal for the WRONG reason would still pass —
 * each mutant therefore changes exactly one thing against a version-6
 * file that parses (the positive case above them proves that baseline).
 * ══════════════════════════════════════════════════════════════════ */

static int test_vesting_keys(void) {
    printf("§HF-10 config_version 6: unlock_block on genesis outputs\n");

    cfgbox_t ref5, ref6;
    CHECK(cfg_make_v3(&ref5) == 0 && cfg_make_v3(&ref6) == 0, "references");
    OK();
    ref6.cfg->config_version = NODUS_V2_GEN_CONFIG_VERSION_V6;
    char dir[128];
    CHECK(mkdir_tmp(dir, "vesting") == 0, "tmpdir");
    OK();
    char *t5 = golden_text(ref5.cfg);
    char *t6 = golden_text(ref6.cfg);
    CHECK(t5 && t6, "serialise");
    OK();

    char path[256];
    snprintf(path, sizeof(path), "%s/vesting.conf", dir);

    /* the two [genesis_output] blocks of the golden text, by their
     * amount line (each is unique in the file) */
    char amt0[64], amt1[64], amt0u[96], amt1u[96], ub[64];
    snprintf(amt0, sizeof(amt0), "amount = %llu\n",
             (unsigned long long)GENOUT_RAW(0));
    snprintf(amt1, sizeof(amt1), "amount = %llu\n",
             (unsigned long long)GENOUT_RAW(1));

    /* (1) version 6, no unlock_block anywhere */
    CHECK(write_text(path, t6) == 0, "write");
    nodus_v2_gen_config_t *got = NULL;
    CHECK(nodus_v2_gen_config_parse_file(path, &got) == 0 && got,
          "a version-6 file without unlock_block parses");
    OK();
    CHECK(got->config_version == NODUS_V2_GEN_CONFIG_VERSION_V6 &&
          got->n_genesis_outputs == GENOUT_N, "version 6, two outputs");
    for (uint32_t g = 0; g < GENOUT_N; g++)
        CHECK(got->genesis_outputs[g].unlock_block == 0 &&
              got->genesis_outputs[g].amount == GENOUT_RAW(g) &&
              memcmp(got->genesis_outputs[g].owner,
                     ref5.cfg->genesis_outputs[g].owner, 64) == 0,
              "default 0; the same outputs as the version-5 reference");
    CHECK(nodus_witness_v2_gen_v3_validate(got) == 0,
          "the version-6 config is derivable");
    nodus_v2_gen_config_free(got);
    got = NULL;
    OK();

    /* (2) per-block locks, file order, the bound itself */
    snprintf(ub, sizeof(ub), "%s", "unlock_block = 3153600\n");
    snprintf(amt0u, sizeof(amt0u), "%s%s", amt0, ub);
    snprintf(amt1u, sizeof(amt1u), "%sunlock_block = 9223372036854775807\n",
             amt1);
    {
        char *m = replace_first(t6, amt0, amt0u);
        char *m2 = m ? replace_first(m, amt1, amt1u) : NULL;
        CHECK(m && m2, "needles present");
        OK();
        CHECK(write_text(path, m2) == 0, "write");
        CHECK(nodus_v2_gen_config_parse_file(path, &got) == 0 && got,
              "unlock_block on both outputs parses");
        OK();
        CHECK(got->genesis_outputs[0].unlock_block == 3153600ULL &&
              got->genesis_outputs[1].unlock_block ==
                  (uint64_t)INT64_MAX, "each block keeps its own lock");
        CHECK(nodus_witness_v2_gen_v3_validate(got) == 0,
              "locked outputs are derivable");
        nodus_v2_gen_config_free(got);
        got = NULL;
        free(m2); free(m);
    }

    /* (3) refusals — each against the version-6 text */
    static const struct { const char *val, *what; } bad[] = {
        { "9223372036854775808", "unlock_block INT64_MAX + 1 REFUSES" },
        { "18446744073709551616", "unlock_block beyond u64 REFUSES" },
        { "abc",   "a non-numeric unlock_block REFUSES" },
        { "-1",    "a signed unlock_block REFUSES" },
        { "0x10",  "a hex-prefixed unlock_block REFUSES" },
        { "12x",   "a trailing byte after the digits REFUSES" },
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char repl[160];
        snprintf(repl, sizeof(repl), "%sunlock_block = %s\n", amt1,
                 bad[i].val);
        expect_refusal(dir, t6, amt1, repl, bad[i].what);
    }
    {
        char repl[160];
        snprintf(repl, sizeof(repl), "%sunlock_block = 5\nunlock_block = 5\n",
                 amt1);
        expect_refusal(dir, t6, amt1, repl,
                       "a duplicate unlock_block REFUSES");
        snprintf(repl, sizeof(repl), "%sunlock_block = \n", amt1);
        expect_refusal(dir, t6, amt1, repl,
                       "an empty unlock_block REFUSES");
    }
    /* version 5 has no field for it — even 0 is refused, not dropped */
    {
        char repl[160];
        snprintf(repl, sizeof(repl), "%sunlock_block = 0\n", amt1);
        expect_refusal(dir, t5, amt1, repl,
                       "unlock_block in a version-5 file REFUSES");
        snprintf(repl, sizeof(repl), "%sunlock_block = 100\n", amt1);
        expect_refusal(dir, t5, amt1, repl,
                       "a nonzero unlock_block in a version-5 file "
                       "REFUSES");
    }
    /* claimable allocations cannot be locked (decision item 9) */
    {
        char aline[64], repl[160];
        snprintf(aline, sizeof(aline), "amount = %llu\n",
                 (unsigned long long)ref6.cfg->allocs[0].amount);
        snprintf(repl, sizeof(repl), "%sunlock_block = 5\n", aline);
        expect_refusal(dir, t6, aline, repl,
                       "unlock_block in an [allocation] block REFUSES "
                       "even under version 6");
    }
    /* a version past the newest schema this build has is refused. This
     * case read "config_version 7 REFUSES / version 7 is no schema of this
     * build" until version 7 became a schema (WP-1): relabelling the
     * version-6 text as 7 now fails for the missing version-7 keys, which
     * §9 isolates one key at a time. 8 is the next number with no schema. */
    expect_refusal(dir, t6, "config_version = 6\n", "config_version = 8\n",
                   "config_version 8 (no schema) REFUSES");

    free(t6);
    free(t5);
    cfg_free(&ref6);
    cfg_free(&ref5);
    rmrf(dir);
    OK();
    printf("  ok: version 6 carries the lock on genesis outputs only\n");
    return 0;
}

/* ════════════════════════════════════════════════════════════════════ *
 * §8 — BUGS.md Z-39: the node's 4004 gossip refusal-budget settings in
 * nodus.json (nodus_witness_config_t gossip_* / refused_verdict_max,
 * read by tools/nodus_node_config.c).
 *
 * PROVES: through the REAL loader (nodus_node_config_load_storage — the
 * same load_config_json nodus-server and nodus-witness reach): with no key
 * present every setting is the PLACEHOLDER default and `gossip_limits_set`
 * is true; each key, when present, replaces exactly its own setting; 0 is
 * accepted everywhere (= disabled); a negative number, a string, a
 * fraction, a value above its width, and a budget above 0 with 0 table
 * rows (the reactor would refuse it at run time) each refuse the start
 * (return 1). WHAT IT DOES NOT PROVE: that the node applies the values
 * (nodus_witness_p2p.c lane_prepare, nodus_witness_cmt_node.c — wiring
 * only, exercised by the node's own start). HOW IT CAN LIE: the two
 * "ok" files carry witness_external/storage_external true only so the
 * storage loader returns -1 (start) as test_presence_dial_pin.c's own
 * fixtures do; a loader that ignored the keys would fail the value checks,
 * one that refused everything would fail the positive checks.
 * Compile flags: none (the target links tools/nodus_node_config.c).
 * Environment: none. Leaves behind: nothing (its temp file is unlinked). */
static int gossip_cfg_load(const char *path, const char *json,
                           nodus_server_config_t *cfg)
{
    char *argv[] = { "nodus-core", "-c", (char *)path, NULL };
    FILE *f = fopen(path, "w");

    if (!f) {
        return -99;
    }
    fputs(json, f);
    fclose(f);
    optind = 1;
    memset(cfg, 0, sizeof(*cfg));
    return nodus_node_config_load_storage(3, argv, "Nodus Core", cfg);
}

/* The DHT's first contacts without the witness-side parts (nodus-storage,
 * nodus-core): the config file's own "persistent_peers", then the seeds
 * written with an id at udp port + 4; a seed without an id adds none. This is
 * the form a node without a network file has.
 * PROVES: the list the storage program passes to the DHT is read from the
 * config file, as an array and as one comma-separated string, in that order.
 * WHAT IT DOES NOT PROVE: that the DHT dials them (the harness does).
 * HOW IT CAN LIE: a loader that filled the list from anywhere else would
 * still have to produce these exact strings. Flags, environment: none.
 * Leaves behind: nothing. */
static int test_storage_first_contacts(void) {
    char                  path[] = "/tmp/nodus_first_cfg_XXXXXX";
    int                   fd = mkstemp(path);
    nodus_server_config_t *cfg = calloc(1, sizeof(*cfg));

    CHECK(fd >= 0 && cfg != NULL, "temp file and config");
    if (fd >= 0) { close(fd); }
    if (!cfg || fd < 0) { if (fd >= 0) { unlink(path); } free(cfg); return 1; }

    CHECK(gossip_cfg_load(path,
              "{\"storage_external\":true,\"witness_external\":true,"
              "\"seed_nodes\":[\"10.0.0.9:4000\",\"cc@10.0.0.3:4000\"],"
              "\"persistent_peers\":[\"aa@10.0.0.1:4004\",\"bb@10.0.0.2:4004\"]}",
              cfg) == -1, "a config with persistent_peers starts");
    CHECK(cfg->p2p.n_persistent_peers == 3 &&
          strcmp(cfg->p2p.persistent_peers[0], "aa@10.0.0.1:4004") == 0 &&
          strcmp(cfg->p2p.persistent_peers[1], "bb@10.0.0.2:4004") == 0 &&
          strcmp(cfg->p2p.persistent_peers[2], "cc@10.0.0.3:4004") == 0,
          "the config file's peers, then the seed with an id");
    CHECK(cfg->seed_count == 2, "both seeds stay cluster seeds");

    CHECK(gossip_cfg_load(path,
              "{\"storage_external\":true,\"witness_external\":true,"
              "\"allow_duplicate_ip\":true,"
              "\"persistent_peers\":\"aa@10.0.0.1:4004, bb@10.0.0.2:4004\"}",
              cfg) == -1, "the comma-separated form starts");
    CHECK(cfg->p2p.n_persistent_peers == 2 &&
          strcmp(cfg->p2p.persistent_peers[1], "bb@10.0.0.2:4004") == 0 &&
          cfg->p2p.allow_duplicate_ip, "both peers and allow_duplicate_ip");

    CHECK(gossip_cfg_load(path,
              "{\"storage_external\":true,\"witness_external\":true}",
              cfg) == -1 && cfg->p2p.n_persistent_peers == 0,
          "no key: no first contact");
    CHECK(unlink(path) == 0, "temp file removed");
    free(cfg);
    OK();
    printf("  ok: the DHT's first contacts are read from the config file\n");
    return 0;
}

static int test_gossip_config_keys(void) {
    char                  path[] = "/tmp/nodus_gossip_cfg_XXXXXX";
    int                   fd = mkstemp(path);
    nodus_server_config_t *cfg = calloc(1, sizeof(*cfg));
    static const char    *bad[] = {
        "\"gossip_refusal_budget\":-1",
        "\"gossip_refusal_budget\":\"16\"",
        "\"gossip_addr_budget\":2.5",
        "\"gossip_table_rows\":4294967296",
        "\"gossip_work_cap\":-5",
        "\"refused_verdict_max\":\"x\"",
        /* a budget with no rows to count in */
        "\"gossip_refusal_budget\":5,\"gossip_table_rows\":0"
    };
    size_t i;

    CHECK(fd >= 0 && cfg != NULL, "temp file and config");
    if (fd >= 0) { close(fd); }
    if (!cfg || fd < 0) { return 1; }

    CHECK(gossip_cfg_load(path, "{\"storage_external\":true,\"witness_external\":true}",
                          cfg) == -1, "a config with no gossip key starts");
    CHECK(cfg->witness.gossip_limits_set &&
          cfg->witness.gossip_offence_budget == NODUS_GOSSIP_OFFENCE_BUDGET_DEFAULT &&
          cfg->witness.gossip_addr_budget == NODUS_GOSSIP_ADDR_BUDGET_DEFAULT &&
          cfg->witness.gossip_table_rows == NODUS_GOSSIP_TABLE_ROWS_DEFAULT &&
          cfg->witness.gossip_work_cap == NODUS_GOSSIP_WORK_CAP_DEFAULT &&
          cfg->witness.refused_verdict_max == NODUS_REFUSED_VERDICT_MAX_DEFAULT,
          "absent keys: the placeholder defaults, marked as set");

    CHECK(gossip_cfg_load(path,
              "{\"storage_external\":true,\"witness_external\":true,"
              "\"gossip_refusal_budget\":7,\"gossip_addr_budget\":9,"
              "\"gossip_table_rows\":11,\"gossip_work_cap\":13,"
              "\"refused_verdict_max\":15}", cfg) == -1,
          "every key present starts");
    CHECK(cfg->witness.gossip_offence_budget == 7 && cfg->witness.gossip_addr_budget == 9 &&
          cfg->witness.gossip_table_rows == 11 && cfg->witness.gossip_work_cap == 13 &&
          cfg->witness.refused_verdict_max == 15, "each key replaces its own setting");

    CHECK(gossip_cfg_load(path,
              "{\"storage_external\":true,\"witness_external\":true,"
              "\"gossip_refusal_budget\":0,\"gossip_addr_budget\":0,"
              "\"gossip_table_rows\":0,\"gossip_work_cap\":0,"
              "\"refused_verdict_max\":0}", cfg) == -1,
          "0 everywhere (disabled) starts");
    CHECK(cfg->witness.gossip_limits_set && cfg->witness.gossip_offence_budget == 0 &&
          cfg->witness.gossip_work_cap == 0 && cfg->witness.refused_verdict_max == 0,
          "0 means disabled, not 'use the default'");

    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char json[256];

        snprintf(json, sizeof(json),
                 "{\"storage_external\":true,\"witness_external\":true,%s}", bad[i]);
        CHECK(gossip_cfg_load(path, json, cfg) == 1, bad[i]);
    }
    CHECK(unlink(path) == 0, "temp file removed");
    free(cfg);
    OK();
    printf("  ok: the gossip refusal-budget settings are read, defaulted and refused correctly\n");
    return 0;
}

/* ════════════════════════════════════════════════════════════════════ */

/* HF-11 P4 (Z-34): nodus.json "read_service_readers" / "read_service_queue"
 * through the real loader (nodus_node_config_load_storage: the same JSON
 * pass nodus-server and nodus-witness run, without their witness-side
 * parts). Proves: no key = the compiled defaults; both keys = used; 0 = off
 * (the field is 0, which the witness reads as "reads inline"); a
 * non-integer, negative or over-width value makes the load fail (return 1,
 * not -1 = start). It can falsely pass if the loader refused every file
 * (the positive cases would fail first). */
static int load_read_service(const char *path, const char *json,
                             nodus_server_config_t *cfg) {
    char *argv[] = {"nodus-test", "-c", (char *)path, NULL};
    CHECK(write_text(path, json) == 0, "write the config");
    memset(cfg, 0, sizeof(*cfg));
    optind = 1;
    return nodus_node_config_load_storage(3, argv, "Nodus Test", cfg);
}

static int test_read_service_keys(void) {
    printf("§HF-11 Z-34: read_service_readers / read_service_queue\n");
    char dir[128], path[160];
    CHECK(mkdir_tmp(dir, "rsvc") == 0, "tmpdir");
    OK();
    snprintf(path, sizeof(path), "%s/nodus.json", dir);
    nodus_server_config_t cfg;

    CHECK(load_read_service(path, "{}", &cfg) == -1, "no keys loads");
    CHECK(cfg.witness.read_service_readers == NODUS_READ_SVC_DEFAULT_READERS &&
          cfg.witness.read_service_queue == NODUS_READ_SVC_DEFAULT_QUEUE &&
          NODUS_READ_SVC_DEFAULT_READERS == 4u &&
          NODUS_READ_SVC_DEFAULT_QUEUE == 64u,
          "no keys: the compiled defaults 4 / 64");

    CHECK(load_read_service(path, "{\"read_service_readers\":8,"
                            "\"read_service_queue\":128}", &cfg) == -1,
          "both keys load");
    CHECK(cfg.witness.read_service_readers == 8 &&
          cfg.witness.read_service_queue == 128, "both keys are used");

    CHECK(load_read_service(path, "{\"read_service_readers\":2}", &cfg) == -1,
          "one key loads");
    CHECK(cfg.witness.read_service_readers == 2 &&
          cfg.witness.read_service_queue == NODUS_READ_SVC_DEFAULT_QUEUE,
          "one key: the other keeps its default");

    CHECK(load_read_service(path, "{\"read_service_readers\":0,"
                            "\"read_service_queue\":0}", &cfg) == -1,
          "zero loads");
    CHECK(cfg.witness.read_service_readers == 0 &&
          cfg.witness.read_service_queue == 0, "0 / 0 = the service is off");

    static const char *const bad[] = {
        "{\"read_service_readers\":\"4\"}",        /* a string          */
        "{\"read_service_readers\":2.5}",          /* not an integer    */
        "{\"read_service_readers\":-1}",           /* negative          */
        "{\"read_service_readers\":4294967296}",   /* over 32 bits      */
        "{\"read_service_readers\":true}",
        "{\"read_service_queue\":\"64\"}",
        "{\"read_service_queue\":2.5}",
        "{\"read_service_queue\":-1}",
        "{\"read_service_queue\":4294967296}",
        "{\"read_service_queue\":null}",
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        int rc = load_read_service(path, bad[i], &cfg);
        if (rc != 1) fprintf(stderr, "accepted: %s (rc %d)\n", bad[i], rc);
        CHECK(rc == 1, "a malformed value makes the load fail");
    }
    rmrf(dir);
    OK();
    printf("  ok: defaults, both keys, off, malformed\n");
    return 0;
}

/* ════════════════════════════════════════════════════════════════════ *
 * §9 — mainnet genesis (plan 2026-12-11-mainnet-genesis, WP-1 config
 * tool): config_version 7 adds the required top-level `birth_generation`,
 * a required `owner` in every [validator] block and the optional [param]
 * blocks (`param_id`, `value`).
 *
 * PROVES: through the REAL parser (nodus_v2_gen_config_parse_file, the
 * same call the ceremony makes)
 *   (1) a complete version-7 text parses, and the closure the parser FILLS
 *       equals the compiled values — the three pins against
 *       nodus_runtime_for_generation (the EVM pin walked down from the
 *       birth generation), the 21 rows against id/macro pairs written in
 *       THIS file from dnac.h, not read from the filler;
 *   (2) a [param] block carries a governed value into its row, and rows
 *       stay ascending whatever the order of the blocks;
 *   (3) each refusal is a MINIMAL PAIR with (1): the same text with exactly
 *       one line added, removed or changed. The parser returns only -1 and
 *       logs its reason, so a refusal proves its message only because the
 *       un-mutated text is shown to parse first. The cases:
 *       birth_generation missing / repeated / 0 / 7 / 9; an owner missing /
 *       all zero / short; a [param] block naming a SWITCH id with its
 *       correct literal, a repeated governed id, or a foreign id (0, 1, 5,
 *       6, 16, 200, 255), a governed value outside the scalar rules'
 *       range, a [param] block missing a key; a version-7 key (birth_
 *       generation, owner, [param]) under version 5 or 6; version 8 (no
 *       schema); a version-6 text merely relabelled 7.
 *
 * WHAT IT DOES NOT PROVE: the derivation of a version-7 document (WP-2;
 * derive_v3 still refuses version 7 — nothing here calls it), the byte
 * layout (test_v2_gen.c §12), the checker script.
 * REQUIRES: a build with NODUS_EVM_ENABLED (NODUS_RT_GEN_MAX = 8) and a
 * non-zero D7 / D8 literal in dnac.h (an epoch length / governance window
 * without one cannot fill the switch rows); otherwise the positive half is
 * NOT RUN and says so loudly — that is missing coverage, not a pass. A
 * build without the EVM runtime accepts no birth generation: the same text
 * must be REFUSED there.
 * COMPILE FLAGS: none. ENVIRONMENT: none. LEAVES BEHIND: nothing (its own
 * mkdtemp directory, removed).
 * HOW IT CAN LIE: a refusal for a different reason than the case names is
 * excluded only by the minimal-pair construction (one line differs from a
 * text that parses); the rule it lands on is read from the log line the
 * parser prints beside "expecting a refusal". The row table below was
 * transcribed from the same dnac.h the builder reads; a macro that is
 * wrong in both would agree (the literals themselves are pinned by
 * test_v2_gen.c's oracle vectors).
 * ════════════════════════════════════════════════════════════════════ */

static void v7c_owner(uint8_t out[64], int k) {
    for (int b = 0; b < 64; b++)
        out[b] = (uint8_t)(0x40 + 7 * k + (b & 0x1F));
}

#ifdef NODUS_EVM_ENABLED

/* The refusal table below spells param 25's bounds as the literals 16 / 17;
 * this ties them to the macro they come from. */
_Static_assert(DNAC_CFG_MAX_STORAGE_COPIES == 16u,
               "§9 spells param 25's maximum as 16");

/* A fresh string: `text` followed by `extra`. */
static char *concat_text(const char *text, const char *extra) {
    size_t a = strlen(text), b = strlen(extra);
    char *out = malloc(a + b + 1);
    if (!out) return NULL;
    memcpy(out, text, a);
    memcpy(out + a, extra, b + 1);
    return out;
}

/* Refuse `text` + `extra` (a mutation by APPENDING blocks). */
static void expect_refusal_appended(const char *dir, const char *text,
                                    const char *extra, const char *what) {
    char *m = concat_text(text, extra);
    CHECK(m != NULL, "alloc");
    if (!m) return;
    expect_refusal_raw(dir, m, strlen(m), what);
    free(m);
}

/* What a birth-generation-8 closure MUST hold, written out from dnac.h
 * (the same transcription test_v2_gen.c §12b pins; NOT read from the
 * filler). */
static const struct { uint8_t id; uint64_t value; } V7C_WANT_ROWS[21] = {
    {  4, DNAC_TARGET_ACTIVE_DEFAULT },
    {  7, DNAC_CFG_HF2_ACTIVE_ON },
    {  8, DNAC_CFG_HF3_ACTIVE_ON },
    {  9, DNAC_CFG_RULESET_GEN2_D2 },
    { 10, DNAC_NAME_PRICE_3P_DEFAULT },
    { 11, DNAC_NAME_PRICE_4P_DEFAULT },
    { 12, DNAC_NAME_PRICE_5P_DEFAULT },
    { 13, DNAC_NAME_PRICE_6P_DEFAULT },
    { 14, DNAC_CFG_EVM_ACTIVE_D },
    { 15, DNAC_EVM_BLOCK_GAS_LIMIT_DEFAULT },
    { 17, DNAC_CFG_DELEGATE_NAME_REQUIRED_ON },
    { 18, DNAC_CFG_RULESET_GEN_ROLES_D },
    { 19, DNAC_HF6_STAKE_MIN_DEFAULT },
    { 20, DNAC_HF6_POWER_CAP_BPS_DEFAULT },
    { 21, DNAC_HF6_STORAGE_BOND_DEFAULT },
    { 22, DNAC_CFG_RULESET_GEN_ROOTS_D },
    { 23, DNAC_CFG_MLDSA_ACTIVE_D },
    { 24, DNAC_CFG_RULESET_GEN_TRIE_D },
    { 25, DNAC_STORAGE_COPIES_DEFAULT },
    { 26, DNAC_CFG_RULESET_GEN_SLASH_D },
    { 27, DNAC_CFG_RULESET_GEN_GOV_D },
};

/* The closure of a parsed version-7 config against the transcription
 * above, with `over_id` (0 = none) carrying `over_value` instead of its
 * default. */
static void v7c_check_closure(const nodus_v2_gen_config_t *got,
                              uint8_t over_id, uint64_t over_value,
                              uint8_t over2_id, uint64_t over2_value) {
    CHECK(got->pin_count == 3, "three registry pins (SYSTEM, CORE, EVM)");
    /* domain ids 0 SYSTEM, 1 CORE, 2 EVM (shared/dnac/ledger_ids.h:52-60);
     * generations 4-8 have no EVM slot, so the EVM entry is the newest
     * generation at or below the birth generation that has one. */
    const nodus_domain_runtime_t *pr[3];
    pr[0] = nodus_runtime_for_generation(NODUS_RT_GEN_GOV, 0);
    pr[1] = nodus_runtime_for_generation(NODUS_RT_GEN_GOV, 1);
    pr[2] = NULL;
    uint32_t eg = 0;
    for (uint32_t g = NODUS_RT_GEN_GOV; g >= 1 && !pr[2]; g--) {
        pr[2] = nodus_runtime_for_generation(g, 2);
        eg = g;
    }
    CHECK(pr[0] && pr[1] && pr[2], "the compiled entries exist");
    CHECK(eg == 3, "the EVM pin is generation 3's (plan D1 V7-6)");
    if (!pr[0] || !pr[1] || !pr[2]) return;
    for (uint32_t i = 0; i < 3; i++) {
        CHECK(got->pins[i].domain_id == i, "pins ascend by domain id");
        CHECK(got->pins[i].runtime_kind == pr[i]->runtime_kind,
              "pin runtime_kind is the compiled one");
        CHECK(got->pins[i].runtime_abi == pr[i]->runtime_abi,
              "pin runtime_abi is the compiled one");
        CHECK(got->pins[i].ruleset_version == pr[i]->ruleset_version,
              "pin ruleset_version is the compiled one");
        CHECK(memcmp(got->pins[i].ruleset_hash, pr[i]->ruleset_hash, 64) == 0,
              "pin ruleset_hash is the compiled one");
    }
    CHECK(got->param_row_count == 21,
          "11 switch rows + 10 governed rows");
    for (uint16_t i = 0; i < 21 && i < got->param_row_count; i++) {
        uint64_t want = V7C_WANT_ROWS[i].value;
        if (over_id && V7C_WANT_ROWS[i].id == over_id) want = over_value;
        if (over2_id && V7C_WANT_ROWS[i].id == over2_id) want = over2_value;
        CHECK(got->param_rows[i].param_id == V7C_WANT_ROWS[i].id,
              "rows strictly ascending, exactly the required ids");
        CHECK(got->param_rows[i].value == want,
              "each row holds the dnac.h literal / default, or the value "
              "the file named");
    }
}

static int test_v7_config_keys(void) {
    printf("§9 config_version 7: birth_generation, owner, [param]\n");

    for (size_t i = 0; i < 21; i++)
        if (V7C_WANT_ROWS[i].value == 0) {
            printf("  ⚠ §9 NOT RUN — dnac.h has no literal for id %u at "
                   "this epoch length / governance window (a version-7 "
                   "document cannot be filled by this build). That "
                   "coverage did NOT happen.\n",
                   (unsigned)V7C_WANT_ROWS[i].id);
            return 0;
        }

    cfgbox_t ref7, ref6, ref5;
    CHECK(cfg_make_v3(&ref7) == 0 && cfg_make_v3(&ref6) == 0 &&
          cfg_make_v3(&ref5) == 0, "references");
    OK();
    ref7.cfg->config_version   = NODUS_V2_GEN_CONFIG_VERSION_V7;
    ref7.cfg->birth_generation = NODUS_RT_GEN_GOV;
    ref6.cfg->config_version   = NODUS_V2_GEN_CONFIG_VERSION_V6;
    for (uint16_t k = 0; k < ref7.cfg->n_validators; k++)
        v7c_owner(ref7.cfg->validators[k].owner, (int)k);
    char dir[128];
    CHECK(mkdir_tmp(dir, "v7") == 0, "tmpdir");
    OK();
    char *t7 = golden_text(ref7.cfg);
    char *t6 = golden_text(ref6.cfg);
    char *t5 = golden_text(ref5.cfg);
    CHECK(t7 && t6 && t5, "serialise");
    OK();

    char path[256];
    snprintf(path, sizeof(path), "%s/v7.conf", dir);
    nodus_v2_gen_config_t *got = NULL;

    /* (1) the complete version-7 text parses; its closure is the build's */
    CHECK(write_text(path, t7) == 0, "write");
    CHECK(nodus_v2_gen_config_parse_file(path, &got) == 0 && got,
          "a complete version-7 file parses (the base of every refusal "
          "below)");
    OK();
    CHECK(got->config_version == NODUS_V2_GEN_CONFIG_VERSION_V7 &&
          got->birth_generation == NODUS_RT_GEN_GOV,
          "version 7, birth generation 8");
    for (uint16_t k = 0; k < ref7.cfg->n_validators; k++)
        CHECK(memcmp(got->validators[k].owner,
                     ref7.cfg->validators[k].owner, 64) == 0,
              "each validator's owner is the one written");
    v7c_check_closure(got, 0, 0, 0, 0);
    nodus_v2_gen_config_free(got);
    got = NULL;
    OK();

    /* (2) governed values: one non-default id; two ids in descending file
     * order. The legal values come from the scalar rules' own bounds, and
     * the precondition CHECKs say they are legal (and not the default). */
    const uint64_t copies = DNAC_CFG_MAX_STORAGE_COPIES;
    const uint64_t cap    = DNAC_CFG_MIN_POWER_CAP_BPS;
    CHECK(nodus_chain_config_scalar_rules(25, copies, 1, 2, 0, 0) == 0 &&
          copies != DNAC_STORAGE_COPIES_DEFAULT,
          "(precondition) param 25 = its maximum is legal and not the "
          "default");
    CHECK(nodus_chain_config_scalar_rules(20, cap, 1, 2, 0, 0) == 0 &&
          cap != DNAC_HF6_POWER_CAP_BPS_DEFAULT,
          "(precondition) param 20 = its minimum is legal and not the "
          "default");
    CHECK(nodus_chain_config_scalar_rules(25, copies + 1, 1, 2, 0, 0) != 0,
          "(precondition) param 25 above its maximum is refused by the "
          "scalar rules");
    OK();
    char extra[256];
    snprintf(extra, sizeof(extra), "\n[param]\nparam_id = 25\nvalue = %llu\n",
             (unsigned long long)copies);
    {
        char *m = concat_text(t7, extra);
        CHECK(m && write_text(path, m) == 0, "write");
        CHECK(nodus_v2_gen_config_parse_file(path, &got) == 0 && got,
              "one [param] block with a legal non-default value parses");
        OK();
        v7c_check_closure(got, 25, copies, 0, 0);
        nodus_v2_gen_config_free(got);
        got = NULL;
        free(m);
    }
    snprintf(extra, sizeof(extra),
             "\n[param]\nparam_id = 25\nvalue = %llu\n"
             "\n[param]\nparam_id = 20\nvalue = %llu\n",
             (unsigned long long)copies, (unsigned long long)cap);
    {
        char *m = concat_text(t7, extra);
        CHECK(m && write_text(path, m) == 0, "write");
        CHECK(nodus_v2_gen_config_parse_file(path, &got) == 0 && got,
              "two [param] blocks (25 then 20) parse");
        OK();
        v7c_check_closure(got, 25, copies, 20, cap);
        nodus_v2_gen_config_free(got);
        got = NULL;
        free(m);
    }

    /* (3) refusals — each the base text with ONE line changed */
    char own0[129], own0_line[160], zero_line[160], short_line[160];
    bin2hex(ref7.cfg->validators[0].owner, 64, own0);
    snprintf(own0_line, sizeof(own0_line), "owner = %s\n", own0);
    {
        char z[129];
        memset(z, '0', 128);
        z[128] = '\0';
        snprintf(zero_line, sizeof(zero_line), "owner = %s\n", z);
    }
    snprintf(short_line, sizeof(short_line), "owner = %.126s\n", own0);

    /* birth_generation */
    expect_refusal(dir, t7, "birth_generation = 8\n", "",
                   "a version-7 file without birth_generation REFUSES");
    expect_refusal(dir, t7, "birth_generation = 8\n",
                   "birth_generation = 8\nbirth_generation = 8\n",
                   "a repeated birth_generation REFUSES");
    expect_refusal(dir, t7, "birth_generation = 8\n",
                   "birth_generation = 0\n", "birth_generation 0 REFUSES");
    expect_refusal(dir, t7, "birth_generation = 8\n",
                   "birth_generation = 7\n",
                   "birth_generation 7 (below the accepted set) REFUSES");
    expect_refusal(dir, t7, "birth_generation = 8\n",
                   "birth_generation = 9\n",
                   "birth_generation 9 (above this build's newest "
                   "generation) REFUSES");
    /* owner */
    expect_refusal(dir, t7, own0_line, "",
                   "a [validator] block without owner REFUSES");
    expect_refusal(dir, t7, own0_line, zero_line,
                   "an all-zero validator owner REFUSES");
    expect_refusal(dir, t7, own0_line, short_line,
                   "a 126-character owner REFUSES");
    {
        char twice[320];
        snprintf(twice, sizeof(twice), "%s%s", own0_line, own0_line);
        expect_refusal(dir, t7, own0_line, twice,
                       "a repeated owner key REFUSES");
    }
    /* [param] */
    {
        static const struct { const char *block, *what; } bad[] = {
            { "\n[param]\nparam_id = 25\nvalue = 17\n",
              "a governed value above the scalar rules' range REFUSES" },
            { "\n[param]\nparam_id = 25\n",
              "a [param] block without value REFUSES" },
            { "\n[param]\nvalue = 16\n",
              "a [param] block without param_id REFUSES" },
            { "\n[param]\nparam_id = 25\nvalue = abc\n",
              "a non-numeric [param] value REFUSES" },
            { "\n[param]\nparam_id = 25\nvalue = 16\n"
              "\n[param]\nparam_id = 25\nvalue = 16\n",
              "a repeated governed id (two [param] blocks) REFUSES" },
            { "\n[param]\nparam_id = 0\nvalue = 1\n",
              "[param] id 0 (no parameter) REFUSES" },
            { "\n[param]\nparam_id = 1\nvalue = 1\n",
              "[param] id 1 (retired) REFUSES" },
            { "\n[param]\nparam_id = 5\nvalue = 121\n",
              "[param] id 5 (gas price, a fixed top-level field) REFUSES" },
            { "\n[param]\nparam_id = 6\nvalue = 100000000000\n",
              "[param] id 6 (token create fee, a fixed field) REFUSES" },
            { "\n[param]\nparam_id = 16\nvalue = 1\n",
              "[param] id 16 (retired) REFUSES" },
            { "\n[param]\nparam_id = 200\nvalue = 1\n",
              "[param] id 200 (the economic band) REFUSES" },
            { "\n[param]\nparam_id = 255\nvalue = 1\n",
              "[param] id 255 REFUSES" },
        };
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
            expect_refusal_appended(dir, t7, bad[i].block, bad[i].what);
        /* a SWITCH id is the build's, never the file's — even with its
         * own correct literal */
        snprintf(extra, sizeof(extra), "\n[param]\nparam_id = 9\nvalue = %llu\n",
                 (unsigned long long)DNAC_CFG_RULESET_GEN2_D2);
        expect_refusal_appended(dir, t7, extra,
                                "[param] naming switch id 9 with its "
                                "correct compiled literal REFUSES");
        snprintf(extra, sizeof(extra), "\n[param]\nparam_id = 27\nvalue = %llu\n",
                 (unsigned long long)DNAC_CFG_RULESET_GEN_GOV_D);
        expect_refusal_appended(dir, t7, extra,
                                "[param] naming switch id 27 with its "
                                "correct compiled literal REFUSES");
    }
    /* a version-7 key under version 5 or 6 (the parser would otherwise
     * drop it from the encoding) */
    expect_refusal(dir, t6, "config_version = 6\n",
                   "config_version = 6\nbirth_generation = 8\n",
                   "birth_generation under version 6 REFUSES");
    expect_refusal(dir, t5, "config_version = 5\n",
                   "config_version = 5\nbirth_generation = 8\n",
                   "birth_generation under version 5 REFUSES");
    {
        char repl[200];
        snprintf(repl, sizeof(repl), "commission_bps = 100\n%s", own0_line);
        expect_refusal(dir, t6, "commission_bps = 100\n", repl,
                       "owner under version 6 REFUSES");
        expect_refusal(dir, t5, "commission_bps = 100\n", repl,
                       "owner under version 5 REFUSES");
    }
    expect_refusal_appended(dir, t6,
                            "\n[param]\nparam_id = 25\nvalue = 16\n",
                            "[param] under version 6 REFUSES");
    expect_refusal_appended(dir, t5,
                            "\n[param]\nparam_id = 25\nvalue = 16\n",
                            "[param] under version 5 REFUSES");
    /* versions */
    expect_refusal(dir, t7, "config_version = 7\n", "config_version = 8\n",
                   "config_version 8 (no schema) REFUSES");
    expect_refusal(dir, t6, "config_version = 6\n", "config_version = 7\n",
                   "a version-6 text relabelled 7 (no version-7 keys) "
                   "REFUSES");

    free(t7);
    free(t6);
    free(t5);
    cfg_free(&ref7);
    cfg_free(&ref6);
    cfg_free(&ref5);
    rmrf(dir);
    OK();
    printf("  ok: complete document, closure, governed rows, refusals\n");
    return 0;
}

#else  /* !NODUS_EVM_ENABLED */

/* A build without the EVM runtime has NODUS_RT_GEN_MAX = 2: no birth
 * generation is accepted, so the complete version-7 text must be REFUSED
 * (the positive half of §9 needs the EVM build). */
static int test_v7_config_keys(void) {
    printf("§9 (non-EVM build) a version-7 file is refused\n");
    cfgbox_t ref7;
    CHECK(cfg_make_v3(&ref7) == 0, "reference");
    OK();
    ref7.cfg->config_version   = NODUS_V2_GEN_CONFIG_VERSION_V7;
    ref7.cfg->birth_generation = 8;
    for (uint16_t k = 0; k < ref7.cfg->n_validators; k++)
        v7c_owner(ref7.cfg->validators[k].owner, (int)k);
    char dir[128];
    CHECK(mkdir_tmp(dir, "v7n") == 0, "tmpdir");
    OK();
    char *t7 = golden_text(ref7.cfg);
    CHECK(t7 != NULL, "serialise");
    OK();
    expect_refusal_raw(dir, t7, strlen(t7),
                       "a complete version-7 file REFUSES in a build "
                       "with no birth generation");
    free(t7);
    cfg_free(&ref7);
    rmrf(dir);
    OK();
    printf("  ⚠ §9's positive half NOT RUN — this build has no EVM "
           "runtime. That coverage did NOT happen.\n");
    return 0;
}

#endif /* NODUS_EVM_ENABLED */

int main(void) {
    printf("=== test_v2_gen_config — the V2 genesis config text form ===\n");
    if (test_read_service_keys()) goto fail;
    if (test_golden_roundtrip()) goto fail;
    if (test_wc_fee_keys()) goto fail;
    if (test_vesting_keys()) goto fail;
    if (test_v7_config_keys()) goto fail;
    if (test_determinism_twin()) goto fail;
    if (test_refusals()) goto fail;
    if (test_payout_fp_derivation()) goto fail;
    if (test_derive_idempotency_and_marker()) goto fail;
    if (test_bootstrap_start_on_a_v2_chain()) goto fail;
    if (test_storage_first_contacts()) goto fail;
    if (test_gossip_config_keys()) goto fail;
    if (g_fail) goto fail;
    printf("=== PASS (%d checks) ===\n", g_checks);
    return 0;
fail:
    printf("=== FAIL (%d checks) ===\n", g_checks);
    return 1;
}
