/**
 * @file nodus/tests/test_hf10_vesting.c
 * @brief HF-10 WP6, plan row T-10 (docs/plans/approved/2026-12-04-hf10.md
 *        §10, §15 T-10) — the vesting lock MECHANISM: genesis
 *        config_version 6, an optional `unlock_block` on genesis OUTPUTS.
 *
 * Decision: docs/plans/decisions/2026-12-04-hf10-blueteam-answers.md
 * item 9 (operator "b evet"): only direct genesis outputs carry a lock;
 * claimable allocations are unchanged and cannot be locked. No schedule
 * value is chosen here — the tranche test uses the operator's EXAMPLE
 * shape (six outputs, one every half year) as a mechanism vector only.
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 *  A. DOCUMENT (encode / decode, no database):
 *   A1. version 5 keeps its bytes: entry width 72 (owner 64 | amount 8),
 *       the entry bytes are written exactly where they always were, and
 *       a nonzero unlock_block under version 5 is REFUSED by the encoder
 *       and the validator instead of being dropped.
 *   A2. version 6 entry = the version-5 entry + unlock_block u64 BE at the
 *       END (80 bytes); the document is 8 bytes longer per output; every
 *       other byte of the document is the version-5 document's except the
 *       config_version field; the strict decoder returns the same
 *       outputs; a version-6 document with the entry width of version 5
 *       (and the reverse) is refused (no trailing byte, no short read).
 *   A3. version 6 with unlock_block 0 on every output carries the SAME
 *       outputs as version 5 but is a DIFFERENT document: source_commit
 *       and chain_id differ (the version is inside the hashed bytes).
 *   A4. unlock_block bound: INT64_MAX accepted, INT64_MAX + 1 refused.
 *   A5. the operator's example shape — six tranches, one every half year
 *       (unlock heights k * DNAC_BLOCKS_PER_YEAR / 2, k = 1..6) — encodes
 *       and decodes in order, each entry with its own height.
 *  B. GENESIS STATE (a real derivation through nodus_witness_v2_gen_
 *     derive_v3 and the production open path, v2_genesis_fixture.h):
 *   B1. the version-6 chain's utxo_set rows carry the configured
 *       unlock_block, written by gen_seed_outputs; the coin identity is
 *       still NDS.GENOUT.v1 over (that chain's source_commit, index).
 *   B2. the version-5 chain of the same outputs and the version-6 chain
 *       with every unlock_block 0 hold the same (owner, amount, token,
 *       height, unlock 0, domain) rows per index. Their nullifiers DIFFER
 *       by construction: the identity hashes source_commit, which hashes
 *       the document, which carries the version.
 *   B3. the stored document of the version-6 chain decodes back with the
 *       locks (the joiner's re-derivation input), and the lock read by the
 *       lookup the lock gate shares (nodus_witness_utxo_lookup_ex) is the
 *       configured one.
 *       The gate refuses `unlock >= global_height`
 *       (nodus_witness_rt_native.c:3038-3039 and the four sibling
 *       gates), so a coin is refused AT its unlock_block and spendable
 *       from unlock_block + 1; that boundary is the existing rule's and
 *       is NOT re-implemented in this file (see NOT DRIVEN HERE).
 *
 * ── NOT DRIVEN HERE (listed, not hidden) ───────────────────────────────
 * The five input-consuming executors (SPEND, TOKEN_CREATE, NAME, STAKE/
 * DELEGATE funding, EVM funding) are static in nodus_witness_rt_native.c;
 * driving them needs the signed-envelope machinery that lives only inside
 * test_v2_native.c (not in this WP's whitelist). The lock rule itself is
 * UNCHANGED by WP6 and is already driven by test_v2_native.c for a stored
 * `unlock_block` (locked SPEND, TOKEN_CREATE, DELEGATE, release). What WP6
 * adds is that a GENESIS row carries a nonzero value; B1/B3 prove the row.
 *
 * ── FLAGS vs ENVIRONMENT ───────────────────────────────────────────────
 * Compile flags: none of its own (NODUS_WITNESS_INTERNAL_API from
 * register_witness_test). It follows the build's DNAC_EPOCH_LENGTH /
 * DNAC_BLOCKS_PER_YEAR (the fixture's own constants), so it holds at
 * production and at short-epoch settings; the tranche heights are computed
 * from DNAC_BLOCKS_PER_YEAR. Environment: none; no network.
 *
 * ── LEAVES BEHIND ──────────────────────────────────────────────────────
 * Nothing: every derivation lives in a /tmp/v2x_hf10vest*_XXXXXX
 * directory removed by v2x_chain_close (left behind only if a CHECK
 * aborts the process).
 *
 * ── HOW IT COULD LIE ───────────────────────────────────────────────────
 *  - A lock height already passed at the time of the run would make the
 *    gate a no-op; here every lock is far above genesis height (>= 1),
 *    and a column silently written as 0 fails B1 and B3.
 *  - No executor is executed: a gate that stopped reading the stored
 *    value would not be caught here (test_v2_native.c's locked-input
 *    cases are that coverage), and the unlock_block + 1 boundary on an
 *    executor is UNVERIFIED by this file.
 *  - The version-5 byte-identity control is structural (A1) plus the
 *    pinned goldens of test_hf4_genesis / test_v2_gen /
 *    test_v2_gen_config, which this change must leave green; this file
 *    pins no new golden of the base because it was written without
 *    running the base.
 *
 * Copyright (c) 2026 nocdem — SPDX-License-Identifier: Apache-2.0
 */

#define NODUS_WITNESS_INTERNAL_API 1

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sqlite3.h>

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_db.h"
#include "witness/nodus_witness_v2_gen.h"
#include "witness/nodus_witness_emission.h"
#include "dnac/dnac.h"
#include "crypto/hash/qgp_sha3.h"

#include "v2_genesis_fixture.h"

#define CHECK(cond, msg) do {                                            \
    if (!(cond)) {                                                       \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__,         \
                __LINE__, (msg));                                        \
        exit(1);                                                         \
    } } while (0)

#define N_OUT      7u
#define HALF_YEAR  ((uint64_t)DNAC_BLOCKS_PER_YEAR / 2u)
#define OUT_AMT    1000000000000000ULL          /* 10^15 raw per output */

/* ── helpers ─────────────────────────────────────────────────────────── */

/* A derivable config with N_OUT genesis outputs: output 0 unlocked, 1..6
 * the six half-year tranches (unlock k * HALF_YEAR). `version` 5 or 6;
 * under 5 every unlock is forced to 0 (the version has no field).
 * Rule P.2: the allocation shrinks by Σ outputs. */
static int make_cfg(v2x_cfgbox_t *box, uint32_t version, int locked) {
    if (v2x_cfg_make(box, 0) != 0) return -1;
    nodus_v2_gen_config_t *c = box->cfg;
    c->config_version = version;
    c->n_genesis_outputs = N_OUT;
    for (uint32_t i = 0; i < N_OUT; i++) {
        memset(c->genesis_outputs[i].owner, (int)(0xC1 + i), 64);
        c->genesis_outputs[i].amount = OUT_AMT + i;   /* distinct per index */
        c->genesis_outputs[i].unlock_block =
            (locked && version == NODUS_V2_GEN_CONFIG_VERSION_V6 && i > 0)
                ? (uint64_t)i * HALF_YEAR : 0;
    }
    uint64_t sum = 0;
    for (uint32_t i = 0; i < N_OUT; i++) sum += OUT_AMT + i;
    box->allocs[0].amount -= sum;
    return 0;
}

/* the offset of the genesis-output section = total - 4 - n * entry */
static size_t out_section(size_t total, uint32_t version) {
    size_t w = (version == NODUS_V2_GEN_CONFIG_VERSION_V6) ? 80u : 72u;
    return total - (size_t)N_OUT * w - 4u;
}

static uint64_t rd64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}

/* ── A. the document ─────────────────────────────────────────────────── */

static void test_document(void) {
    v2x_cfgbox_t b5, b6z, b6l;
    CHECK(make_cfg(&b5, NODUS_V2_GEN_CONFIG_VERSION_V5, 0) == 0, "cfg v5");
    CHECK(make_cfg(&b6z, NODUS_V2_GEN_CONFIG_VERSION_V6, 0) == 0, "cfg v6 zero");
    CHECK(make_cfg(&b6l, NODUS_V2_GEN_CONFIG_VERSION_V6, 1) == 0, "cfg v6 lock");

    uint8_t *d5 = NULL, *d6z = NULL, *d6l = NULL;
    size_t l5 = 0, l6z = 0, l6l = 0;
    CHECK(nodus_witness_v2_gen_v3_encode(b5.cfg, &d5, &l5) == 0, "enc v5");
    CHECK(nodus_witness_v2_gen_v3_encode(b6z.cfg, &d6z, &l6z) == 0, "enc v6z");
    CHECK(nodus_witness_v2_gen_v3_encode(b6l.cfg, &d6l, &l6l) == 0, "enc v6l");

    /* A1: version 5 — 72-byte entries at the end, owner | amount. */
    size_t s5 = out_section(l5, NODUS_V2_GEN_CONFIG_VERSION_V5);
    CHECK(d5[s5] == 0 && d5[s5 + 1] == 0 && d5[s5 + 2] == 0 &&
          d5[s5 + 3] == N_OUT, "v5: output count");
    for (uint32_t i = 0; i < N_OUT; i++) {
        const uint8_t *e = d5 + s5 + 4 + (size_t)i * 72;
        CHECK(memcmp(e, b5.cfg->genesis_outputs[i].owner, 64) == 0,
              "v5 entry owner");
        CHECK(rd64(e + 64) == OUT_AMT + i, "v5 entry amount");
    }
    /* a version-5 config with a lock has no place to carry it: refused */
    {
        v2x_cfgbox_t bad;
        CHECK(make_cfg(&bad, NODUS_V2_GEN_CONFIG_VERSION_V5, 0) == 0, "cfg");
        bad.cfg->genesis_outputs[2].unlock_block = 5;
        uint8_t *x = NULL; size_t xl = 0;
        CHECK(nodus_witness_v2_gen_v3_encode(bad.cfg, &x, &xl) != 0,
              "A1: v5 + unlock_block must not encode");
        CHECK(nodus_witness_v2_gen_config_validate(bad.cfg) != 0,
              "A1: v5 + unlock_block must not validate");
        free(x);
        v2x_cfg_free(&bad);
    }

    /* A2: version 6 — 80-byte entries; the rest of the document is v5's. */
    CHECK(l6z == l5 + (size_t)N_OUT * 8u && l6l == l6z, "v6 length");
    size_t s6 = out_section(l6l, NODUS_V2_GEN_CONFIG_VERSION_V6);
    CHECK(s6 == s5, "v6: the output section starts where v5's does");
    CHECK(memcmp(d5, d6z, NODUS_V2_GEN_CFG_TAG_LEN) == 0, "tag identical");
    CHECK(d6z[NODUS_V2_GEN_CFG_TAG_LEN + 3] == 6 &&
          d5[NODUS_V2_GEN_CFG_TAG_LEN + 3] == 5, "config_version bytes");
    /* everything between the version field and the output section */
    CHECK(memcmp(d5 + NODUS_V2_GEN_CFG_TAG_LEN + 4,
                 d6z + NODUS_V2_GEN_CFG_TAG_LEN + 4,
                 s5 - NODUS_V2_GEN_CFG_TAG_LEN - 4) == 0,
          "A2: all bytes before the output section equal v5's");
    for (uint32_t i = 0; i < N_OUT; i++) {
        const uint8_t *e5 = d5 + s5 + 4 + (size_t)i * 72;
        const uint8_t *e6 = d6l + s6 + 4 + (size_t)i * 80;
        CHECK(memcmp(e5, e6, 72) == 0, "A2: v6 entry starts with v5's entry");
        CHECK(rd64(e6 + 72) == b6l.cfg->genesis_outputs[i].unlock_block,
              "A2: unlock_block u64 BE at the end of the entry");
        const uint8_t *z6 = d6z + s6 + 4 + (size_t)i * 80;
        CHECK(rd64(z6 + 72) == 0, "A3: unlocked entry writes 0");
    }
    {   /* decode returns the locks */
        nodus_v2_gen_config_t *o = calloc(1, sizeof(*o));
        nodus_v2_gen_alloc_t *al = NULL;
        CHECK(o != NULL, "alloc");
        CHECK(nodus_witness_v2_gen_v3_decode(d6l, l6l, o, &al) == 0,
              "decode v6");
        CHECK(o->config_version == NODUS_V2_GEN_CONFIG_VERSION_V6 &&
              o->n_genesis_outputs == N_OUT, "decoded shape");
        for (uint32_t i = 0; i < N_OUT; i++)
            CHECK(o->genesis_outputs[i].unlock_block ==
                  b6l.cfg->genesis_outputs[i].unlock_block &&
                  o->genesis_outputs[i].amount == OUT_AMT + i,
                  "A2/A5: decoded output carries its own lock, in order");
        free(al); free(o);
    }
    {   /* the width must follow the version: no cross-reading */
        nodus_v2_gen_config_t *o = calloc(1, sizeof(*o));
        nodus_v2_gen_alloc_t *al = NULL;
        CHECK(o != NULL, "alloc");
        uint8_t *m = malloc(l6l);
        CHECK(m != NULL, "alloc");
        memcpy(m, d6l, l6l);
        m[NODUS_V2_GEN_CFG_TAG_LEN + 3] = 5;     /* v6 bytes, v5 label */
        CHECK(nodus_witness_v2_gen_v3_decode(m, l6l, o, &al) != 0,
              "A2: v6 entries under a v5 label must not decode");
        free(al); al = NULL;
        memcpy(m, d5, l5);
        m[NODUS_V2_GEN_CFG_TAG_LEN + 3] = 6;     /* v5 bytes, v6 label */
        CHECK(nodus_witness_v2_gen_v3_decode(m, l5, o, &al) != 0,
              "A2: v5 entries under a v6 label must not decode");
        free(al); free(m); free(o);
    }

    /* A3: version 6 / lock 0 is the same outputs, a different document. */
    {
        uint8_t sc5[NODUS_V2_GEN_SRCCOMMIT_LEN], sc6[NODUS_V2_GEN_SRCCOMMIT_LEN];
        uint8_t ci5[NODUS_V2_GEN_CHAIN_ID_LEN], ci6[NODUS_V2_GEN_CHAIN_ID_LEN];
        CHECK(nodus_witness_v2_gen_v3_source_commit(b5.cfg, sc5) == 0 &&
              nodus_witness_v2_gen_v3_source_commit(b6z.cfg, sc6) == 0, "sc");
        CHECK(nodus_witness_v2_gen_chain_id(b5.cfg, ci5) == 0 &&
              nodus_witness_v2_gen_chain_id(b6z.cfg, ci6) == 0, "ci");
        CHECK(memcmp(sc5, sc6, sizeof(sc5)) != 0, "A3: source_commit differs");
        CHECK(memcmp(ci5, ci6, sizeof(ci5)) != 0, "A3: chain_id differs");
    }

    /* A4: the bound. */
    {
        b6l.cfg->genesis_outputs[3].unlock_block = (uint64_t)INT64_MAX;
        uint8_t *x = NULL; size_t xl = 0;
        CHECK(nodus_witness_v2_gen_v3_encode(b6l.cfg, &x, &xl) == 0,
              "A4: INT64_MAX is the largest legal lock");
        free(x);
        b6l.cfg->genesis_outputs[3].unlock_block = (uint64_t)INT64_MAX + 1u;
        x = NULL;
        CHECK(nodus_witness_v2_gen_v3_encode(b6l.cfg, &x, &xl) != 0,
              "A4: INT64_MAX + 1 must be refused");
        CHECK(nodus_witness_v2_gen_config_validate(b6l.cfg) != 0,
              "A4: INT64_MAX + 1 must not validate");
        free(x);
    }

    /* A5: the example shape, literal at production parameters. */
    if ((uint64_t)DNAC_BLOCKS_PER_YEAR == 6307200ULL)
        CHECK(HALF_YEAR == 3153600ULL, "half year = 3 153 600 blocks");

    free(d5); free(d6z); free(d6l);
    v2x_cfg_free(&b5); v2x_cfg_free(&b6z); v2x_cfg_free(&b6l);
}

/* ── B. the genesis state ────────────────────────────────────────────── */

typedef struct {
    uint64_t amount;
    uint64_t unlock;
    uint64_t height;
    uint64_t domain;
    char     owner[129];
    uint8_t  token[64];
    int      found;
} row_t;

static int read_row(sqlite3 *db, const uint8_t nul[64], row_t *r) {
    memset(r, 0, sizeof(*r));
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT owner, amount, token_id, block_height, unlock_block, "
            "domain_id FROM utxo_set WHERE nullifier = ?1",
            -1, &st, NULL) != SQLITE_OK) return -1;
    sqlite3_bind_blob(st, 1, nul, 64, SQLITE_STATIC);
    int rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        const unsigned char *o = sqlite3_column_text(st, 0);
        if (o) snprintf(r->owner, sizeof(r->owner), "%s", (const char *)o);
        r->amount = (uint64_t)sqlite3_column_int64(st, 1);
        const void *t = sqlite3_column_blob(st, 2);
        if (t && sqlite3_column_bytes(st, 2) == 64) memcpy(r->token, t, 64);
        r->height = (uint64_t)sqlite3_column_int64(st, 3);
        r->unlock = (uint64_t)sqlite3_column_int64(st, 4);
        r->domain = (uint64_t)sqlite3_column_int64(st, 5);
        r->found = 1;
    }
    sqlite3_finalize(st);
    return rc == SQLITE_ROW || rc == SQLITE_DONE ? 0 : -1;
}

static void open_chain(v2x_chain_t *c, const char *tag, uint32_t version,
                       int locked) {
    v2x_cfgbox_t b;
    CHECK(make_cfg(&b, version, locked) == 0, "cfg");
    CHECK(v2x_chain_open_cfg(c, tag, &b) == 0, "derive + open the chain");
}

static void out_nullifiers(const v2x_chain_t *c, uint8_t nul[N_OUT][64]) {
    uint8_t sc[NODUS_V2_GEN_SRCCOMMIT_LEN];
    CHECK(nodus_witness_v2_gen_v3_source_commit(c->box.cfg, sc) == 0, "sc");
    for (uint32_t i = 0; i < N_OUT; i++)
        CHECK(nodus_witness_v2_gen_output_nullifier(sc, i, nul[i]) == 0,
              "identity");
}

static void test_genesis_state(void) {
    v2x_chain_t c5, c6z, c6l;
    open_chain(&c5,  "hf10vest5", NODUS_V2_GEN_CONFIG_VERSION_V5, 0);
    open_chain(&c6z, "hf10vest6z", NODUS_V2_GEN_CONFIG_VERSION_V6, 0);
    open_chain(&c6l, "hf10vest6l", NODUS_V2_GEN_CONFIG_VERSION_V6, 1);

    uint8_t n5[N_OUT][64], n6z[N_OUT][64], n6l[N_OUT][64];
    out_nullifiers(&c5, n5);
    out_nullifiers(&c6z, n6z);
    out_nullifiers(&c6l, n6l);

    sqlite3_int64 rows = -1;
    CHECK(v2x_count(c6l.w->db, "SELECT COUNT(*) FROM utxo_set", &rows) == 0 &&
          rows == (sqlite3_int64)N_OUT, "B1: exactly the document's outputs");

    for (uint32_t i = 0; i < N_OUT; i++) {
        row_t r5, r6z, r6l;
        CHECK(read_row(c5.w->db, n5[i], &r5) == 0 && r5.found, "row v5");
        CHECK(read_row(c6z.w->db, n6z[i], &r6z) == 0 && r6z.found,
              "row v6 zero");
        CHECK(read_row(c6l.w->db, n6l[i], &r6l) == 0 && r6l.found,
              "B1: the identity is NDS.GENOUT.v1 over (source_commit, index)");
        /* B1: the configured lock reached the row */
        uint64_t want = (i == 0) ? 0 : (uint64_t)i * HALF_YEAR;
        CHECK(r6l.unlock == want, "B1: row carries the configured lock");
        CHECK(r6l.unlock != 0 || i == 0, "B1: a locked row is nonzero");
        CHECK(r6l.amount == OUT_AMT + i && r6l.height == 0, "B1: amount");
        /* B2: v5 and v6/0 hold the same rows per index */
        CHECK(r5.unlock == 0 && r6z.unlock == 0, "B2: unlocked rows");
        CHECK(r5.amount == r6z.amount && r5.height == r6z.height &&
              r5.domain == r6z.domain &&
              strcmp(r5.owner, r6z.owner) == 0 &&
              memcmp(r5.token, r6z.token, 64) == 0,
              "B2: v6 with lock 0 = the v5 row, field for field");
        CHECK(memcmp(n5[i], n6z[i], 64) != 0,
              "B2: the nullifiers differ (source_commit carries the version)");
        CHECK(strcmp(r6l.owner, r6z.owner) == 0 && r6l.amount == r6z.amount,
              "B2: the lock changes nothing but unlock_block");

        /* B3: the lookup the lock gate shares reads the same value */
        uint64_t amt = 0, unl = ~0ULL;
        CHECK(nodus_witness_utxo_lookup_ex(c6l.w, n6l[i], &amt, NULL, NULL,
                                           &unl) == 0, "lookup");
        CHECK(unl == want && amt == OUT_AMT + i, "B3: lookup lock");
    }

    /* B3: the stored document decodes back with the locks. */
    {
        nodus_v2_gen_config_t *o = calloc(1, sizeof(*o));
        nodus_v2_gen_alloc_t *al = NULL;
        CHECK(o != NULL, "alloc");
        CHECK(nodus_witness_v2_gen_stored_doc(c6l.w, o, &al) == 0,
              "B3: the stored document is canonical-strict valid");
        CHECK(o->config_version == NODUS_V2_GEN_CONFIG_VERSION_V6, "version");
        for (uint32_t i = 0; i < N_OUT; i++)
            CHECK(o->genesis_outputs[i].unlock_block ==
                  c6l.box.cfg->genesis_outputs[i].unlock_block,
                  "B3: the stored document keeps each lock");
        free(al); free(o);
    }

    v2x_chain_close(&c5); v2x_chain_close(&c6z); v2x_chain_close(&c6l);
}

int main(void) {
    test_document();
    test_genesis_state();
    printf("test_hf10_vesting: OK\n");
    return 0;
}
