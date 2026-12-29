/**
 * @file nodus/tests/test_light_block_rpc.c
 * @brief `dnac_light_block` — the light client's block source over pinned
 *        4001: the node's answer (nodus_witness_light_block_build, the
 *        handler without its send), the client's request encoder and
 *        reply decoder, and the pinned provider
 *        (nodus/src/client/nodus_light_provider.c).
 *
 * Governing records: docs/plans/decisions/2026-10-16-dnac-light-block-
 * rpc.md (APPROVED B1-B4), docs/plans/decisions/2026-10-16-kurultay-25-
 * summary.md item 8 (never an unpinned provider). Reference @v0.38.26:
 * rpc/core/blocks.go:153-174 (Commit), rpc/core/consensus.go:20-45
 * (Validators), rpc/core/env.go:173-191 (getHeight),
 * light/provider/http/http.go, light/provider/errors.go.
 *
 * ── WHAT THIS PROVES ────────────────────────────────────────────────────
 *  t_server — over a REAL derived version-3 chain driven through the REAL
 *    host pipeline (test_v3_block_query.c's fixture, this file's own copy):
 *      · an empty block store answers h = 0 with NOT_FOUND;
 *      · four empty blocks are committed; the tip's SEEN commit is
 *        replaced by a real signed one (the fixture's commit_height saves
 *        an unsigned seen commit, which CommitFromProto refuses);
 *      · the client encoder's request reaches the node's argument decode
 *        (the round trip: client encode → node build → client decode);
 *      · h = 0 resolves to the store height and answers the SAME bytes as
 *        h = tip; two builds answer identical frames (Determinism);
 *      · a mid height (2) answers the CANONICAL commit — the C:2 row,
 *        which is the commit block 3 carries — and the tip (4) the SEEN
 *        commit just saved (no C:4 exists; blocks.go:166-174);
 *      · every answered "lb" decodes (cmt_light_block_decode) AND passes
 *        LightBlock.ValidateBasic for the chain id (header ↔ set hash,
 *        commit ↔ header), with header height = the resolved height and a
 *        full signature list;
 *      · h above the tip answers NODUS_ERR_HEIGHT_TOO_HIGH (22);
 *      · a deleted C:3 row answers NOT_FOUND "commit not held"; after
 *        PruneBlocks(3) heights 1 and 2 (below the base) answer NOT_FOUND;
 *      · BUGS.md Z-45 (coverage pins; the mapping is as approved — decision
 *        2026-10-16-dnac-light-block-rpc.md B3 / §4 and its 2026-11-20
 *        operator clarification: a row missing INSIDE the stored range is
 *        NOT_FOUND, only a read fault is INTERNAL_ERROR): at a held height
 *        a deleted block-meta row ("H:3") answers NOT_FOUND "block not
 *        held" and a deleted validator-set row ("validatorsKey:4", tip and
 *        h = 0) answers NOT_FOUND "validator set not held" — each pinned by
 *        the answer's message as well as its code, so a failure is
 *        attributable to the handler line that produced it (see t_server);
 *      · a malformed request (no args map, "h" not a uint, "h" twice, no
 *        "h") answers PROTOCOL_ERROR; an open transaction on the
 *        connection answers INTERNAL_ERROR;
 *      · the wire ceiling NODUS_DNAC_LIGHT_BLOCK_MAX_BYTES holds the
 *        codec's bound for a full set;
 *      · ADMISSION (nodus_witness_light_block_serve, BUGS.md Z-44): with
 *        an open transaction on the connection — the build's FIRST store
 *        touch, the autocommit check, then answers INTERNAL_ERROR — four
 *        requests at one `now` reach the build (INTERNAL_ERROR) and the
 *        fifth answers RATE_LIMITED with no frame: it never reached the
 *        store; a NULL store behind an empty bucket answers RATE_LIMITED
 *        too; after ROLLBACK and one interval a request is served whole.
 *  HF-10 §5.4 (T-15, provider ↔ node wire path), inside t_client_net: the
 *    provider's report_evidence of a light-client-attack evidence with a
 *    JUNK body is sent over the same socketpair session to the node's real
 *    nodus_witness_evidence_submit; the node refuses it as PROTOCOL_ERROR
 *    "the evidence is not valid" — which proves the request frame is a
 *    request the node's decoder reads ("ev" found). It does NOT prove an
 *    accepted evidence (st 0/1/2 on the wire): that needs a valid body and
 *    a pool that judges it (test_cmt_evpool.c section 8 does that on the
 *    node side; the reply parser is pinned by test_hf10_client_evidence.c).
 *  t_client_net — nodus_client_dnac_light_block's network half (send,
 *    wait, decode, the height-match refusal, the copy) and the pinned
 *    provider over it, against a node thread that serves the fixture store
 *    through nodus_witness_light_block_build: a client in READY state whose
 *    connection is one end of an AF_UNIX socketpair (the harness of
 *    test_committee_query_rpc.c / test_hf6_readers.c: a bare
 *    nodus_tcp_conn_t on the fd); the node thread reads the request FRAME
 *    off the other end, builds the answer from the store and hands the
 *    reply to the client's own frame callback. Asserted end to end:
 *      · h = 0 returns the tip (4) and bytes identical to the node's own
 *        build for h = 4; h = 2 returns height 2 and the C:2 bytes;
 *      · h = 5 (tip + 1) returns NODUS_ERR_HEIGHT_TOO_HIGH with the same
 *        server error code, no light block;
 *      · a reply whose height is NOT the one asked (the node thread serves
 *        3 for an ask of 2) is REFUSED with NODUS_ERR_PROTOCOL_ERROR and
 *        server error 0 (http.go:70-74), no light block;
 *      · through the pinned provider (nodus_light_provider.c:40-66):
 *        h = 2 decodes into the buffer (header height 2); HEIGHT_TOO_HIGH →
 *        CMT_LIGHT_PROVIDER_ERR_HEIGHT_TOO_HIGH; the height skew →
 *        BAD_LIGHT_BLOCK with reason CMT_REJECT; a deleted C:3 row (h = 3)
 *        and a deleted validator-set row (tip) → NODUS_ERR_NOT_FOUND on the
 *        wire → CMT_LIGHT_PROVIDER_ERR_LIGHT_BLOCK_NOT_FOUND.
 *  t_limiter — nodus_witness_light_block_admit alone: the rate is 4/s
 *    (operator decision 2026-10-19); a burst of exactly 4 at one `now`,
 *    the 5th refused and the refusal leaves the bucket unchanged; one
 *    interval later exactly one more; 10 s later the bucket holds 4, not
 *    more; 200 ms steps (shorter than an interval) still refill — partial
 *    progress is kept; NULL, a negative and an unrepresentable `now` are
 *    refused.
 *  t_decoder — the client decoder on hand-built replies: a valid reply
 *    decodes (and an unknown key carrying a map is skipped); h = 0, a
 *    missing "h" or "lb", a duplicate key, a non-uint "h", a text "lb", an
 *    empty "lb", an "lb" of MAX + 1 bytes and every truncation are
 *    REFUSED; the request encoder refuses a buffer that is too small.
 *  t_provider_pin — nodus_light_provider_init REFUSES a client with no
 *    pin list, with a NULL list and a count, with a list and count 0; a
 *    pinned client is accepted and its table's chain_id row answers the
 *    configured bytes; a chain id of length 0 or > CMT_MAX_CHAIN_ID_LEN is
 *    refused; light_block on a client whose pin was removed after init is
 *    CMT_FAULT.
 *  t_provider_errors — nodus_light_provider_map_error over every class
 *    (NOT_FOUND, HEIGHT_TOO_HIGH, RATE_LIMITED → NO_RESPONSE, another node
 *    error, timeout, transport, a refused reply, success); light_block on a pinned client that is
 *    not connected answers NO_RESPONSE through the REAL client call; a
 *    negative height is CMT_FAULT; report_evidence records locally and
 *    refuses NULL.
 *
 *  t_kept — the finished light blocks kept ready and what strangers and
 *    members may take of them (wallet node list plan docs/plans/approved/
 *    2026-12-29-wallet-node-list.md 7.3 N-a, N-b, N-c, N-e; 12.1 rows N1).
 *    A real derived chain of 40 blocks is committed through the real host
 *    pipeline; after each block the hook's job (nodus_witness_lb_keep, the
 *    body of the block-saved hook) runs on a node SHELL (a bare
 *    nodus_cmt_node_t with the block store of the same database and a test
 *    wait clock) and the REAL handler (nodus_witness_handle_dnac) answers
 *    under a reply capture for made-up connections (strangers: an address, no
 *    key; members: a key the test planted into the fair admission):
 *      K0 exactly the 32 newest FINISHED heights (8..39 of 40) are kept; the
 *         33rd (7), the tip (40), h = 0 and a height above the store are not;
 *      K1 for every length of the transaction number (0, 1, 23, 24, 255, 256,
 *         65535, 65536, 2^31-1, 2^32-1) a kept frame is byte for byte the
 *         present answer (nodus_witness_light_block_build) for the same
 *         height, and its length is the one the admission charges; the block
 *         kept for 39 is the CANONICAL one (it differs from what the node
 *         said while 39 was the tip, whose seen commit has an absent
 *         signature) and the light client decodes and verifies it;
 *      K2 with the node-wide 4 builds used up (four builds of the tip served,
 *         the fifth refused by the node-wide limit) ten kept heights and the
 *         32nd are answered in the same instant, while the 33rd and the tip
 *         are refused by that limit: a kept height takes no build;
 *      K3 a stranger's request the strangers' bytes refuse (a kept block, or
 *         the tip) starts no build and takes no build token: four members
 *         then get their four builds and the fifth is refused by the node-wide
 *         limit; a member's kept block is served while the strangers' bytes
 *         are in debt; after the debt is paid the strangers are served again;
 *      K4 one address over three sessions and three keys gets its two blocks
 *         and is then refused for its share (not for the bytes), a second
 *         address is served in the same instant, with nobody else asking the
 *         first is served ABOVE its share and, right after, refused again;
 *      K5 the hook's job fails for one height (its validator set row is gone):
 *         the block is saved, that height is not kept, the others stay, the
 *         present way answers it as before; when the next block is kept the
 *         block below it is missing, so ALL older ones are dropped (the kept
 *         blocks are one unbroken run ending at the new height);
 *      K6 nothing is kept (and what was kept is dropped) while the node
 *         catches up, and kept again afterwards;
 *      K7 with another database handle everything kept is dropped;
 *      K8 N-c: a light block request weighs 10 of the session's 300 (30 in
 *         10 s), the other methods keep their weight;
 *      K9 the handle is checked BEFORE a store below height 2 returns: a store
 *         of another database at height 0 drops what was kept;
 *      K10 built blocks have a share of the address (0.1 a second, burst 4):
 *         one address asking at every 100 ms for 10 s gets 2 at one instant,
 *         its burst and then what is idle, while another address asking once
 *         a second gets at least its burst of 4. K1 also verifies the kept
 *         block of 39 with VerifyCommitLight (signatures), and a changed
 *         signature byte is refused.
 *
 * ── WHAT IT REQUIRES ────────────────────────────────────────────────────
 * Compile flags: none beyond a default build (NODUS_WITNESS_INTERNAL_API
 * is set by the CMake target, as for test_v3_block_query). Environment:
 * none. SQLite >= 3.35.0. No network, no port (t_client_net uses an
 * AF_UNIX socketpair and one thread of its own, joined before it returns;
 * the CMake target already links pthread).
 *
 * ── WHAT IT LEAVES BEHIND ───────────────────────────────────────────────
 * One `/tmp/test_lbrpc_*` directory per fixture, removed at close. A case
 * that aborts through CHECK leaves its directory behind (and, in
 * t_client_net, a node thread blocked on its socket until the process
 * exits).
 *
 * ── HOW IT CAN LIE ──────────────────────────────────────────────────────
 *  1. The handler's own layer (the w->cmt_node lookup, the "no version-3
 *     chain" refusal, the n->mono read, the node's ONE file-static limiter,
 *     the send) is NOT driven: the builder and the serve seam are called
 *     with the fixture's store and the test's own limiter and `now`. The
 *     front-door charge (nodus_server.c) is not driven either.
 *  2. t_client_net drives the client's request send (nodus_tcp_send onto a
 *     real fd), its wait, decode, height-match and copy, and the provider —
 *     but NOT the transport's READ side: the node thread hands the reply to
 *     the client's frame callback (tcp->on_frame, the function the read path
 *     calls) instead of writing it to a socket the client polls, because a
 *     bare connection is not in the transport's pool. The node thread is
 *     the test's, not the witness handler: the node's send, limiter and
 *     front-door charge are not on this path. The client runs in its
 *     local-tool configuration (no secret connection, no read thread) with
 *     a pin list set only so the provider accepts it. A framing or
 *     encryption fault on the real 4001 session is not caught here.
 *  3. The tip's seen commit is written by the TEST (a real signed commit
 *     through nodus_cmt_bs_save_seen_commit), not by consensus; the
 *     missing C:3, H:3 and validatorsKey:4 rows are rows the test DELETED
 *     from a healthy store, not a store a crash or a prune left that way.
 *     The blocks are empty.
 *  4. The Z-45 message checks pin a handler's message text: a reword of
 *     "block not held" / "commit not held" / "validator set not held" fails
 *     them although the classification is unchanged — a deliberate pin of
 *     which branch answered, not of the wording's merit. "validatorsKey:4"
 *     is the row nodus_cmt_ss_load_validators(4) reads (the tip answers
 *     before the delete, so a different key would show as a failed
 *     "answers before" check, not as a pass).
 *  5. "No store read" on a refusal is shown by OUTCOME (RATE_LIMITED, not
 *     the INTERNAL_ERROR the store's first check would answer), not by a
 *     counter of store calls.
 *  6. Nothing here was RUN by its author (BUILDER: compile only). Every
 *     expectation is an expectation.
 *  7. t_kept: the 4-builds limiter is the handler's file-static one, so the
 *     cases use clocks 1000 s, 2000 s ... apart, each refilling it; a case
 *     that runs less than a second after another would find it half empty.
 *     The clock is the shell's `mono`, never real time. The fair admission is
 *     refreshed from the committed storage sets once per second of THAT
 *     clock: this fixture has none, so members planted by plant_members
 *     survive only inside one second of it (every case that needs them stays
 *     inside one second). The class buckets are made wide on purpose
 *     (kept_limits): a stranger refused in K3/K4 is refused by the bytes or
 *     the share, not by a class bucket (the messages are checked). The
 *     tip's seen commit is signed by the TEST (as t_server). "Starts no build"
 *     is shown by the count of builds the node-wide limiter still allows, not
 *     by a counter of store reads. K7 shows the handle test of the kept
 *     blocks; the check that a kept block is the predecessor of the next one
 *     (a changed chain on the SAME handle) is code-read only: this fixture
 *     has no second chain on one database.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#define NODUS_WITNESS_INTERNAL_API 1

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <inttypes.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/socket.h>
#include <fcntl.h>
#include <sqlite3.h>

#include "crypto/hash/qgp_sha3.h"
#include "crypto/sign/qgp_dilithium.h"

#include "nodus/nodus.h"
#include "witness/nodus_witness.h"
#include "witness/nodus_witness_db.h"
#include "witness/nodus_witness_v2_apply.h"
#include "witness/nodus_witness_v2_produce.h"
#include "witness/nodus_witness_v2_gen.h"
#include "witness/nodus_witness_emission.h"      /* DNAC_DECIMAL_UNIT   */
#include "witness/nodus_witness_cmt_store.h"
#include "witness/nodus_witness_cmt_host.h"
#include "witness/nodus_witness_cmt_app.h"
#include "witness/nodus_witness_handlers.h"
#include "witness/nodus_witness_cmt_node.h"      /* t_kept: a node shell        */
#include "witness/nodus_witness_read_svc.h"      /* t_kept: the reply capture   */
#include "server/nodus_server.h"
#include "protocol/nodus_cbor.h"
#include "protocol/nodus_tier2.h"
#include "protocol/nodus_wire.h"
#include "transport/nodus_tcp.h"
#include "client/nodus_light_provider.h"

#include "dnac/dnac.h"
#include "dnac/ledger_ids.h"
#include "dnac/cmt_genesis.h"
#include "dnac/cmt_state.h"
#include "dnac/cmt_block.h"
#include "dnac/cmt_vote.h"
#include "dnac/cmt_validator_set.h"
#include "dnac/cmt_part_set.h"
#include "dnac/cmt_light_block.h"
#include "dnac/cmt_validation.h"  /* K1: VerifyCommitLight */
#include "dnac/cmt_evpool.h"      /* HF-10 §5.4: the node's real evidence intake */
#include "dnac/cmt_pb.h"
#include "dnac/cmt_light_provider.h"

#define CHECK(cond, msg) do {                                              \
    if (!(cond)) {                                                         \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, \
                (msg));                                                    \
        return 1;                                                          \
    }                                                                      \
    g_checks++;                                                            \
} while (0)

static int g_checks = 0;

static const uint8_t TOKEN[NODUS_SESSION_TOKEN_LEN] = { 0x5A };

/* ══ deterministic REAL keys — test_v3_block_query.c make_keys ════════ */

#define N_KEYS       ((int)DNAC_COMMITTEE_SIZE)
#define TREASURY_RAW 93000000000000000ULL
#define GEN_TIME_MS  1767225600000ULL

typedef struct {
    uint8_t pk[QGP_DSA87_PUBLICKEYBYTES];
    uint8_t sk[QGP_DSA87_SECRETKEYBYTES];
    uint8_t voter[32];
    char    fp[129];
} keyset_t;

static keyset_t g_ks[N_KEYS];

static void hex64(const uint8_t raw[64], char out[129])
{
    static const char hexd[] = "0123456789abcdef";
    for (int i = 0; i < 64; i++) {
        out[2 * i]     = hexd[raw[i] >> 4];
        out[2 * i + 1] = hexd[raw[i] & 0x0F];
    }
    out[128] = '\0';
}

static int make_keys(void)
{
    for (int i = 0; i < N_KEYS; i++) {
        uint8_t seed[32], full[64];

        memset(seed, (uint8_t)(0x40 + i), sizeof(seed));
        if (qgp_dsa87_keypair_derand(g_ks[i].pk, g_ks[i].sk, seed) != 0)
            return -1;
        if (qgp_sha3_512(g_ks[i].pk, QGP_DSA87_PUBLICKEYBYTES, full) != 0)
            return -1;
        memcpy(g_ks[i].voter, full, 32);
        hex64(full, g_ks[i].fp);
    }
    return 0;
}

static void rmrf(const char *path)
{
    char cmd[300];

    if (!path || !path[0]) return;
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", path);
    if (system(cmd) != 0) { /* best effort */ }
}

/* ══ FIXTURE — test_v3_block_query.c:248-655, this file's own copy (the
 * tree's per-file fixture convention) ═════════════════════════════════ */

typedef struct {
    nodus_v2_gen_config_t *cfg;
    nodus_v2_gen_alloc_t  *allocs;
} cfgbox_t;

static void cfg_free(cfgbox_t *b)
{
    if (b) {
        free(b->cfg);
        free(b->allocs);
        memset(b, 0, sizeof(*b));
    }
}

static int cfg_make_v3_real(cfgbox_t *b)
{
    nodus_v2_gen_config_t *c;

    memset(b, 0, sizeof(*b));
    b->cfg    = calloc(1, sizeof(*b->cfg));      /* ~240 KB: never stack */
    b->allocs = calloc(1, sizeof(*b->allocs));
    if (!b->cfg || !b->allocs) {
        cfg_free(b);
        return -1;
    }
    c = b->cfg;
    c->config_version        = NODUS_V2_GEN_CONFIG_VERSION_V3;
    c->total_supply_raw      = DNAC_DEFAULT_TOTAL_SUPPLY;
    c->epoch_length          = (uint64_t)DNAC_EPOCH_LENGTH;
    c->blocks_per_year       = (uint64_t)DNAC_BLOCKS_PER_YEAR;
    c->decimal_unit          = (uint64_t)DNAC_DECIMAL_UNIT;
    c->inflation_start_block = 0ULL;
    c->claim_start_height    = 0;
    c->claim_end_height      = UINT64_MAX;
    c->n_validators          = (uint16_t)N_KEYS;
    for (uint16_t k = 0; k < (uint16_t)N_KEYS; k++) {
        nodus_v2_gen_validator_t *v = &c->validators[k];
        uint8_t d[64];
        char    h[129];

        memcpy(v->pubkey, g_ks[k].pk, DNAC_PUBKEY_SIZE);
        for (size_t bb = 0; bb < DNAC_PUBKEY_SIZE; bb++)
            v->unstake_destination_pubkey[bb] = (uint8_t)(v->pubkey[bb] ^ 0x5A);
        qgp_sha3_512(v->unstake_destination_pubkey, DNAC_PUBKEY_SIZE, d);
        hex64(d, h);
        memcpy(v->unstake_destination_fp, h, 129);
        memset(v->unstake_destination_pubkey, 0, DNAC_PUBKEY_SIZE);
        v->self_stake     = DNAC_SELF_STAKE_AMOUNT;
        v->commission_bps = (uint16_t)(100 * (k + 1));
    }
    memset(b->allocs[0].source_id, 0, sizeof(b->allocs[0].source_id));
    b->allocs[0].source_id[0] = 0x30;
    qgp_sha3_512(g_ks[0].pk, DNAC_PUBKEY_SIZE, b->allocs[0].dest_binding);
    b->allocs[0].amount = TREASURY_RAW;
    c->n_allocs = 1;
    c->allocs   = b->allocs;

    if (nodus_witness_v2_gen_v3_defaults(c) != 0) {
        cfg_free(b);
        return -1;
    }
    c->reward_pool_initial    = 0;
    c->gas_price_raw_per_unit = 0;
    c->genesis_time_ms        = GEN_TIME_MS;
    c->initial_height         = 1;
    if (nodus_witness_v2_gen_v3_fill_comet_rows(c) != 0) {
        cfg_free(b);
        return -1;
    }
    return 0;
}

typedef struct {
    nodus_witness_t *w;
    nodus_server_t  *srv;
    nodus_witness_host_t host;
    cfgbox_t         box;
    char             dir[128];
    uint8_t          chain32[32];
} gfx_t;

static int gfx_open(gfx_t *g, const char *tag)
{
    char path[600];

    memset(g, 0, sizeof(*g));
    if (cfg_make_v3_real(&g->box) != 0) return -1;
    if (nodus_witness_v2_gen_v3_validate(g->box.cfg) != 0) return -1;
    snprintf(g->dir, sizeof(g->dir), "/tmp/test_lbrpc_%s_XXXXXX", tag);
    if (!mkdtemp(g->dir)) return -1;
    if (nodus_witness_v2_gen_derive_v3(g->dir, g->box.cfg, g->chain32) != 0)
        return -1;
    {
        char hex[33];
        for (int i = 0; i < 16; i++)
            snprintf(hex + 2 * i, 3, "%02x", g->chain32[i]);
        hex[32] = '\0';
        snprintf(path, sizeof(path), "%s/witness_%s.db", g->dir, hex);
    }
    g->w   = calloc(1, sizeof(*g->w));           /* multi-MB: never stack */
    g->srv = calloc(1, sizeof(*g->srv));
    if (!g->w || !g->srv) return -1;
    if (sqlite3_open_v2(path, &g->w->db, SQLITE_OPEN_READWRITE, NULL)
        != SQLITE_OK)
        return -1;
    snprintf(g->w->data_path, sizeof(g->w->data_path), "%s", g->dir);
    g->w->cached_committee_epoch_start = UINT64_MAX;
    g->w->v2_successor     = true;
    g->w->v2_ingress_armed = true;
    memcpy(g->w->v2_chain32, g->chain32, 32);
    memcpy(g->srv->identity.pk.bytes, g_ks[0].pk, NODUS_PK_BYTES);
    memcpy(g->srv->identity.sk.bytes, g_ks[0].sk, QGP_DSA87_SECRETKEYBYTES);
    memcpy(g->srv->identity.node_id.bytes, g_ks[0].voter, 32);
    nodus_server_witness_host(g->srv, &g->host);
    g->w->host = &g->host;
    memcpy(g->w->my_id, g_ks[0].voter, 32);
    return 0;
}

static void gfx_close(gfx_t *g)
{
    if (g->w) {
        if (g->w->db) sqlite3_close(g->w->db);
        free(g->w);
        g->w = NULL;
    }
    free(g->srv);
    g->srv = NULL;
    cfg_free(&g->box);
    rmrf(g->dir);
}

#define TXS_CAP   8u
#define PARTS_CAP 16u

static int t_now(void *ctx, cmt_time_t *out)
{
    (void)ctx;
    memset(out, 0, sizeof(*out));
    return CMT_OK;
}

static int t_mono(void *ctx, int64_t *out_ns)
{
    (void)ctx;
    *out_ns = 7LL * 1000000000LL;
    return CMT_OK;
}

typedef struct {
    nodus_cmt_store_t      *store;
    nodus_cmt_blockexec_t  *be;
    nodus_cmt_app_ledger_t *ledger;
    nodus_cmt_app_t         app_if;
    nodus_cmt_mempool_if_t  mp_if;
    nodus_cmt_evpool_if_t   ev_if;
    nodus_cmt_host_limits_t lim;
    cmt_state_storage_t    *stor;
    cmt_state_t            *state;
    cmt_valset_scratch_t   *vscratch;
    cmt_state_block_scratch_t *bscratch;
    cmt_genesis_doc_t       doc;
    cmt_genesis_validator_t gvals[DNAC_COMMITTEE_SIZE];
    cmt_block_t            *blk;
    cmt_pb_bytes_t          txs[TXS_CAP];
    cmt_commit_t            last_commit;
    cmt_commit_sig_t       *last_sigs;
    uint8_t                 chain_id[32];
    uint8_t                *part_scratch;
    size_t                  part_scratch_cap;
    cmt_part_t             *parts;
    uint8_t                *save_scratch;
    size_t                  save_cap;
    cmt_block_id_t          bid;
} exec_t;

static void exec_free(exec_t *x)
{
    if (x->be) {
        nodus_cmt_blockexec_release(x->be);
        free(x->be);
    }
    if (x->store) {
        nodus_cmt_store_release(x->store);
        free(x->store);
    }
    nodus_cmt_app_ledger_release(x->ledger);
    free(x->ledger);
    free(x->stor);
    free(x->state);
    free(x->vscratch);
    free(x->bscratch);
    free(x->blk);
    free(x->last_sigs);
    free(x->parts);
    free(x->part_scratch);
    free(x->save_scratch);
    memset(x, 0, sizeof(*x));
}

static int gfx_doc(gfx_t *g, cmt_genesis_doc_t *doc,
                   cmt_genesis_validator_t *gvals)
{
    if (nodus_witness_v2_committed_global_root(g->w, g->box.cfg->app_hash)
        != 0)
        return -1;
    memcpy(g->box.cfg->chain_id, g->chain32, NODUS_V2_GEN_CHAIN_ID_LEN);
    return nodus_witness_v2_gen_to_cmt_doc(g->box.cfg, doc, gvals,
                                           DNAC_COMMITTEE_SIZE);
}

static int exec_init(exec_t *x, gfx_t *g)
{
    memset(x, 0, sizeof(*x));
    x->store     = calloc(1, sizeof(*x->store));
    x->be        = calloc(1, sizeof(*x->be));
    x->ledger    = calloc(1, sizeof(*x->ledger));
    x->stor      = calloc(1, sizeof(*x->stor));
    x->state     = calloc(1, sizeof(*x->state));
    x->vscratch  = calloc(1, sizeof(*x->vscratch));
    x->bscratch  = calloc(1, sizeof(*x->bscratch));
    x->blk       = calloc(1, sizeof(*x->blk));
    x->last_sigs = calloc(CMT_VALSET_MAX, sizeof(*x->last_sigs));
    x->parts     = calloc(PARTS_CAP, sizeof(*x->parts));
    x->part_scratch_cap = (size_t)PARTS_CAP * CMT_BLOCK_PART_SIZE_BYTES;
    x->part_scratch     = malloc(x->part_scratch_cap);
    x->save_cap         = (size_t)1u << 20;
    x->save_scratch     = malloc(x->save_cap);
    if (!x->store || !x->be || !x->ledger || !x->stor || !x->state ||
        !x->vscratch || !x->bscratch || !x->blk || !x->last_sigs ||
        !x->parts || !x->part_scratch || !x->save_scratch)
        return -1;
    if (nodus_cmt_store_init(x->store, g->w->db, false) != CMT_OK) return -1;
    memcpy(x->chain_id, g->chain32, 32);
    if (gfx_doc(g, &x->doc, x->gvals) != 0) return -1;
    if (nodus_cmt_app_ledger_init(x->ledger, g->w, &x->doc) != CMT_OK ||
        nodus_cmt_app_ledger_build(&x->app_if, x->ledger) != CMT_OK)
        return -1;
    x->mp_if = nodus_cmt_nop_mempool;
    x->ev_if = nodus_cmt_empty_evpool;
    x->lim.max_txs      = TXS_CAP;
    x->lim.tx_arena_cap = 2u * 1024u * 1024u;
    x->lim.max_evidence = 4;
    if (nodus_cmt_blockexec_init(x->be, x->store, &x->app_if, &x->mp_if,
                                 &x->ev_if, NULL, NULL, t_now, NULL, t_mono,
                                 NULL, NULL, NULL, &x->lim) != CMT_OK)
        return -1;
    if (cmt_state_init(x->state, x->stor) != CMT_OK ||
        cmt_state_make_genesis(&x->doc, NULL, NULL, x->vscratch, x->state)
            != CMT_OK)
        return -1;
    return nodus_cmt_ss_save(x->store, x->state) == CMT_OK ? 0 : -1;
}

static bool block_id_is_complete(const cmt_block_id_t *bid)
{
    return bid->hash_len == CMT_TMHASH_SIZE &&
           bid->part_set_header.total > 0 &&
           bid->part_set_header.hash_len == CMT_TMHASH_SIZE;
}

static int app_sign_vote(void *ctx, const uint8_t *chain_id,
                         size_t chain_id_len, cmt_pb_vote_t *v)
{
    const keyset_t *k = (const keyset_t *)ctx;
    uint8_t         sb[CMT_VOTE_SIGN_BYTES_MAX];
    size_t          sb_len = 0, sig_len = 0;

    if (cmt_vote_sign_bytes(chain_id, chain_id_len, v, sb, sizeof(sb),
                            &sb_len) != CMT_OK)
        return CMT_FAULT;
    if (qgp_dsa87_sign(v->signature, &sig_len, sb, sb_len, k->sk) != 0)
        return CMT_FAULT;
    v->signature_len = sig_len;
    return CMT_OK;
}

/* A precommit per validator for (height, bid) into x->last_commit. */
static int exec_make_last_commit(exec_t *x, int64_t height,
                                 const cmt_block_id_t *bid)
{
    cmt_validator_set_t  vals;
    cmt_validator_t     *storage = NULL;
    cmt_vote_t          *vote = NULL;
    size_t               i;
    int                  rc = -1;

    storage = calloc(CMT_VALSET_MAX, sizeof(*storage));
    vote    = calloc(1, sizeof(*vote));
    if (!storage || !vote || !block_id_is_complete(bid)) goto done;
    if (cmt_validator_set_init(&vals, storage, CMT_VALSET_MAX) != CMT_OK ||
        nodus_cmt_ss_load_validators(x->store, height, &vals) != CMT_OK)
        goto done;
    if (vals.validators_len > CMT_VALSET_MAX) goto done;
    for (i = 0; i < vals.validators_len; i++) {
        const keyset_t *k = NULL;
        bool recoverable = false;

        for (int j = 0; j < N_KEYS; j++) {
            if (memcmp(g_ks[j].voter, vals.validators[i].address, 32) == 0) {
                k = &g_ks[j];
                break;
            }
        }
        if (!k) goto done;
        memset(vote, 0, sizeof(*vote));
        memcpy(vote->validator_address, k->voter, 32);
        vote->validator_address_len = 32;
        vote->validator_index = (int32_t)i;
        vote->height          = height;
        vote->round           = 0;
        vote->type            = (int32_t)CMT_PB_MSG_TYPE_PRECOMMIT;
        vote->block_id        = *bid;
        vote->timestamp       = x->state->last_block_time;
        if (cmt_sign_and_check_vote(vote, app_sign_vote, (void *)k,
                                    x->chain_id, 32, false,
                                    &recoverable) != CMT_OK)
            goto done;
        if (cmt_vote_commit_sig(vote, &x->last_sigs[i]) != CMT_OK) goto done;
    }
    memset(&x->last_commit, 0, sizeof(x->last_commit));
    x->last_commit.height         = height;
    x->last_commit.round          = 0;
    x->last_commit.block_id       = *bid;
    x->last_commit.signatures     = x->last_sigs;
    x->last_commit.signatures_cap = CMT_VALSET_MAX;
    x->last_commit.signatures_len = vals.validators_len;
    rc = 0;
done:
    free(vote);
    free(storage);
    return rc;
}

/* Commit height `h` with x->txs[0..n): MakeBlock, its COMPLETE BlockID,
 * ApplyVerifiedBlock and SaveBlock — test_v3_block_query.c commit_height. */
static int commit_height(exec_t *x, int64_t h, size_t n)
{
    cmt_data_t     data;
    cmt_part_set_t ps;
    cmt_commit_t   seen;

    if (h > 1 && exec_make_last_commit(x, h - 1, &x->bid) != 0) return -1;
    if (h == x->state->initial_height) {
        memset(&x->last_commit, 0, sizeof(x->last_commit));
        x->last_commit.signatures     = x->last_sigs;
        x->last_commit.signatures_cap = CMT_VALSET_MAX;
        x->last_commit.signatures_len = 0;
    }
    memset(&data, 0, sizeof(data));
    data.txs     = x->txs;
    data.txs_cap = TXS_CAP;
    data.txs_len = n;
    memset(x->blk, 0, sizeof(*x->blk));
    if (cmt_state_make_block(x->state, h, &data, &x->last_commit, NULL,
                             x->state->validators.proposer.address,
                             x->state->validators.proposer.address_len,
                             CMT_MEDIAN_RULE_LEGACY,
                             x->bscratch, x->blk) != CMT_OK)
        return -1;
    memset(&x->bid, 0, sizeof(x->bid));
    if (cmt_block_hash(x->blk, x->bid.hash) != CMT_OK) return -1;
    x->bid.hash_len = CMT_TMHASH_SIZE;
    if (cmt_block_make_part_set(x->blk, CMT_BLOCK_PART_SIZE_BYTES,
                                x->part_scratch, x->part_scratch_cap,
                                x->parts, PARTS_CAP, &ps) != CMT_OK ||
        cmt_part_set_header(&ps, &x->bid.part_set_header) != CMT_OK ||
        !block_id_is_complete(&x->bid))
        return -1;
    if (nodus_cmt_host_apply_verified_block(x->be, &x->bid, x->blk,
                                            x->state) != CMT_OK)
        return -1;
    memset(&seen, 0, sizeof(seen));
    seen.height   = h;
    seen.round    = 0;
    seen.block_id = x->bid;
    return nodus_cmt_bs_save_block(x->store, x->blk, &ps, &seen,
                                   x->save_scratch, x->save_cap) == CMT_OK
               ? 0 : -1;
}

/* ══ helpers ═════════════════════════════════════════════════════════ */

/** One request through the client encoder and the node builder.
 *  Returns the builder's rc; `*frame` is heap on 0. */
static int ask(nodus_cmt_store_t *store, uint64_t h, uint8_t **frame,
               size_t *frame_len, int *ecode)
{
    uint8_t req[512];
    size_t  req_len = 0;
    char    emsg[128];

    *frame = NULL;
    *frame_len = 0;
    *ecode = 0;
    if (nodus_dnac_light_block_request_encode(7, TOKEN, h, req, sizeof(req),
                                              &req_len) != 0)
        return -2;
    return nodus_witness_light_block_build(store, req, req_len, 7, frame,
                                           frame_len, ecode, emsg,
                                           sizeof(emsg));
}

/** As ask(), keeping the node's refusal message (which handler branch
 *  answered). Used only where a refusal is expected: a frame, if the build
 *  unexpectedly answers one, is freed and rc 0 returned for the caller's
 *  CHECK to refuse. */
static int ask_msg(nodus_cmt_store_t *store, uint64_t h, int *ecode,
                   char *emsg, size_t emsg_cap)
{
    uint8_t  req[512];
    size_t   req_len = 0;
    uint8_t *frame = NULL;
    size_t   frame_len = 0;
    int      rc;

    *ecode = 0;
    emsg[0] = '\0';
    if (nodus_dnac_light_block_request_encode(7, TOKEN, h, req, sizeof(req),
                                              &req_len) != 0)
        return -2;
    rc = nodus_witness_light_block_build(store, req, req_len, 7, &frame,
                                         &frame_len, ecode, emsg, emsg_cap);
    free(frame);
    return rc;
}

/** As ask(), through the admission seam with the caller's limiter. */
static int serve(nodus_light_block_limiter_t *lim, int64_t now_ns,
                 nodus_cmt_store_t *store, uint64_t h, uint8_t **frame,
                 size_t *frame_len, int *ecode)
{
    uint8_t req[512];
    size_t  req_len = 0;
    char    emsg[128];

    *frame = NULL;
    *frame_len = 0;
    *ecode = 0;
    if (nodus_dnac_light_block_request_encode(7, TOKEN, h, req, sizeof(req),
                                              &req_len) != 0)
        return -2;
    return nodus_witness_light_block_serve(lim, now_ns, store, req, req_len,
                                           7, frame, frame_len, ecode, emsg,
                                           sizeof(emsg));
}

/** A hand-built request whose args map is `args_body` (raw CBOR, `n`
 *  entries); with n < 0 the "a" key is left out. */
static int ask_raw(nodus_cmt_store_t *store, int n,
                   void (*args_body)(cbor_encoder_t *), int *ecode)
{
    uint8_t        req[512];
    cbor_encoder_t e;
    uint8_t       *frame = NULL;
    size_t         frame_len = 0;
    char           emsg[128];
    int            rc;

    cbor_encoder_init(&e, req, sizeof(req));
    cbor_encode_map(&e, n < 0 ? 4 : 5);
    cbor_encode_cstr(&e, "t");   cbor_encode_uint(&e, 9);
    cbor_encode_cstr(&e, "y");   cbor_encode_cstr(&e, "q");
    cbor_encode_cstr(&e, "q");   cbor_encode_cstr(&e, "dnac_light_block");
    cbor_encode_cstr(&e, "tok"); cbor_encode_bstr(&e, TOKEN, sizeof(TOKEN));
    if (n >= 0) {
        cbor_encode_cstr(&e, "a");
        cbor_encode_map(&e, (size_t)n);
        if (args_body) args_body(&e);
    }
    *ecode = 0;
    rc = nodus_witness_light_block_build(store, req, cbor_encoder_len(&e), 9,
                                         &frame, &frame_len, ecode, emsg,
                                         sizeof(emsg));
    free(frame);
    return rc;
}

static void args_h_text(cbor_encoder_t *e)
{
    cbor_encode_cstr(e, "h"); cbor_encode_cstr(e, "4");
}

static void args_h_twice(cbor_encoder_t *e)
{
    cbor_encode_cstr(e, "h"); cbor_encode_uint(e, 2);
    cbor_encode_cstr(e, "h"); cbor_encode_uint(e, 3);
}

static void args_no_h(cbor_encoder_t *e)
{
    cbor_encode_cstr(e, "x"); cbor_encode_uint(e, 2);
}

/** Decode a reply frame through the client decoder and the codec, and
 *  check the light block's shape against `want_h`. */
static int check_lb(const uint8_t *frame, size_t frame_len, uint64_t want_h,
                    const uint8_t chain32[32], size_t want_sigs,
                    cmt_light_block_buf_t *buf)
{
    uint64_t       h = 0;
    const uint8_t *lb = NULL;
    size_t         lb_len = 0;

    CHECK(nodus_dnac_light_block_decode(frame, frame_len, &h, &lb, &lb_len)
              == 0, "the reply decodes");
    CHECK(h == want_h, "the reply carries the resolved height");
    CHECK(lb_len > 0 && lb_len <= NODUS_DNAC_LIGHT_BLOCK_MAX_BYTES,
          "lb within the ceiling");
    CHECK(cmt_light_block_decode(lb, lb_len, CMT_BLOCK_PROTOCOL, buf)
              == CMT_OK, "lb decodes as a LightBlock");
    CHECK(buf->lb.signed_header != NULL &&
          buf->lb.signed_header->header != NULL &&
          buf->lb.signed_header->commit != NULL &&
          buf->lb.validator_set != NULL, "every member present");
    CHECK(buf->lb.signed_header->header->height == (int64_t)want_h,
          "header height = resolved height");
    CHECK(buf->lb.signed_header->commit->height == (int64_t)want_h,
          "commit height = resolved height");
    CHECK(buf->lb.signed_header->commit->signatures_len == want_sigs,
          "a full signature list");
    CHECK(buf->lb.validator_set->validators_len == (size_t)N_KEYS,
          "the whole validator set");
    CHECK(cmt_light_block_validate_basic(&buf->lb, chain32, 32,
                                         CMT_BLOCK_PROTOCOL) == CMT_OK,
          "LightBlock.ValidateBasic passes");
    return 0;
}

/* ══ t_server ════════════════════════════════════════════════════════ */

static int t_server(void)
{
    gfx_t                  g;
    exec_t                 x;
    cmt_light_block_buf_t *buf = NULL;
    cmt_commit_sig_t      *c3sigs = NULL;
    cmt_commit_t           c3;
    uint8_t               *f0 = NULL, *ftip = NULL, *ftip2 = NULL, *f2 = NULL;
    size_t                 l0 = 0, ltip = 0, ltip2 = 0, l2 = 0;
    uint8_t               *f = NULL;
    size_t                 fl = 0;
    int                    ecode = 0;
    char                   emsg[128];
    bool                   found = false;
    uint64_t               pruned = 0;
    int64_t                evp = 0;

    CHECK(cmt_pb_light_block_upper_bound(CMT_VALSET_MAX, CMT_VALSET_MAX) > 0 &&
          cmt_pb_light_block_upper_bound(CMT_VALSET_MAX, CMT_VALSET_MAX) <=
              NODUS_DNAC_LIGHT_BLOCK_MAX_BYTES,
          "the wire ceiling holds a full set's light block");

    CHECK(gfx_open(&g, "srv") == 0, "fixture opens");
    CHECK(exec_init(&x, &g) == 0, "executor initialises");
    buf    = cmt_light_block_buf_new();
    c3sigs = calloc(CMT_VALSET_MAX, sizeof(*c3sigs));
    CHECK(buf != NULL && c3sigs != NULL, "allocations");

    /* an empty block store: nothing to answer */
    CHECK(ask(x.store, 0, &f, &fl, &ecode) != 0 &&
          ecode == NODUS_ERR_NOT_FOUND, "empty store: h=0 is NOT_FOUND");

    for (int64_t h = 1; h <= 4; h++)
        CHECK(commit_height(&x, h, 0) == 0, "an empty block commits");
    CHECK(nodus_cmt_bs_height(x.store) == 4, "store height 4");

    /* the tip's SEEN commit: a real signed one (HOW IT CAN LIE 3) */
    CHECK(exec_make_last_commit(&x, 4, &x.bid) == 0, "tip commit signed");
    CHECK(nodus_cmt_bs_save_seen_commit(x.store, 4, &x.last_commit,
                                        x.save_scratch, x.save_cap) == CMT_OK,
          "tip seen commit saved");

    /* h = 0 → the store height; same bytes as h = tip; deterministic */
    CHECK(ask(x.store, 0, &f0, &l0, &ecode) == 0, "h=0 answers");
    CHECK(ask(x.store, 4, &ftip, &ltip, &ecode) == 0, "h=tip answers");
    CHECK(ask(x.store, 4, &ftip2, &ltip2, &ecode) == 0, "h=tip again");
    CHECK(ltip == ltip2 && memcmp(ftip, ftip2, ltip) == 0,
          "two builds answer identical frames");
    {
        uint64_t       h0 = 0, ht = 0;
        const uint8_t *lb0 = NULL, *lbt = NULL;
        size_t         n0 = 0, nt = 0;

        CHECK(nodus_dnac_light_block_decode(f0, l0, &h0, &lb0, &n0) == 0 &&
              nodus_dnac_light_block_decode(ftip, ltip, &ht, &lbt, &nt) == 0,
              "both decode");
        CHECK(h0 == 4 && ht == 4, "h=0 resolves to the tip");
        CHECK(n0 == nt && memcmp(lb0, lbt, n0) == 0,
              "h=0 and h=tip carry the same light block");
    }

    /* the tip: the SEEN commit (no C:4 exists — blocks.go:166-170) */
    CHECK(nodus_cmt_bs_load_block_commit(x.store, 4, c3sigs, CMT_VALSET_MAX,
                                         &c3, &found) == CMT_OK && !found,
          "no canonical commit at the tip");
    if (check_lb(ftip, ltip, 4, g.chain32, (size_t)N_KEYS, buf) != 0)
        return 1;
    CHECK(memcmp(buf->lb.signed_header->commit->block_id.hash,
                 x.bid.hash, CMT_TMHASH_SIZE) == 0,
          "tip commit is for the tip block");
    CHECK(memcmp(buf->lb.signed_header->commit->signatures[0].signature,
                 x.last_commit.signatures[0].signature,
                 x.last_commit.signatures[0].signature_len) == 0,
          "tip commit is the seen commit saved");

    /* a mid height: the CANONICAL commit (C:2, carried by block 3) */
    CHECK(ask(x.store, 2, &f2, &l2, &ecode) == 0, "h=2 answers");
    if (check_lb(f2, l2, 2, g.chain32, (size_t)N_KEYS, buf) != 0) return 1;
    CHECK(nodus_cmt_bs_load_block_commit(x.store, 2, c3sigs, CMT_VALSET_MAX,
                                         &c3, &found) == CMT_OK && found,
          "C:2 held");
    CHECK(c3.signatures_len ==
              buf->lb.signed_header->commit->signatures_len &&
          memcmp(c3.block_id.hash,
                 buf->lb.signed_header->commit->block_id.hash,
                 CMT_TMHASH_SIZE) == 0 &&
          memcmp(c3.signatures[0].signature,
                 buf->lb.signed_header->commit->signatures[0].signature,
                 c3.signatures[0].signature_len) == 0,
          "mid-height commit = the canonical C:2 row");

    /* above the tip → 22 */
    CHECK(ask(x.store, 5, &f, &fl, &ecode) != 0 &&
          ecode == NODUS_ERR_HEIGHT_TOO_HIGH && f == NULL,
          "h above the tip is HEIGHT_TOO_HIGH");
    CHECK(NODUS_ERR_HEIGHT_TOO_HIGH == 22, "the code is 22");
    CHECK(ask(x.store, UINT64_MAX, &f, &fl, &ecode) != 0 &&
          ecode == NODUS_ERR_HEIGHT_TOO_HIGH, "h = UINT64_MAX too");

    /* malformed requests */
    CHECK(ask_raw(x.store, -1, NULL, &ecode) != 0 &&
          ecode == NODUS_ERR_PROTOCOL_ERROR, "no args map");
    CHECK(ask_raw(x.store, 1, args_h_text, &ecode) != 0 &&
          ecode == NODUS_ERR_PROTOCOL_ERROR, "h not a uint");
    CHECK(ask_raw(x.store, 2, args_h_twice, &ecode) != 0 &&
          ecode == NODUS_ERR_PROTOCOL_ERROR, "h twice");
    CHECK(ask_raw(x.store, 1, args_no_h, &ecode) != 0 &&
          ecode == NODUS_ERR_PROTOCOL_ERROR, "no h");

    /* an open transaction: only committed state answers */
    CHECK(sqlite3_exec(g.w->db, "BEGIN", NULL, NULL, NULL) == SQLITE_OK,
          "begin");
    CHECK(ask(x.store, 2, &f, &fl, &ecode) != 0 &&
          ecode == NODUS_ERR_INTERNAL_ERROR, "open transaction refused");
    CHECK(sqlite3_exec(g.w->db, "ROLLBACK", NULL, NULL, NULL) == SQLITE_OK,
          "rollback");

    /* ADMISSION: the limiter refuses BEFORE the store. With an open
     * transaction the build's first store touch answers INTERNAL_ERROR; a
     * request that never reaches the store answers RATE_LIMITED. */
    {
        nodus_light_block_limiter_t lim;
        const int64_t               t0 = 7LL * 1000000000LL;

        memset(&lim, 0, sizeof(lim));
        CHECK(sqlite3_exec(g.w->db, "BEGIN", NULL, NULL, NULL) == SQLITE_OK,
              "begin (admission)");
        for (int i = 0; i < NODUS_LIGHT_BLOCK_RATE_PER_SEC; i++)
            CHECK(serve(&lim, t0, x.store, 2, &f, &fl, &ecode) != 0 &&
                  ecode == NODUS_ERR_INTERNAL_ERROR && f == NULL,
                  "an admitted request reaches the store");
        CHECK(serve(&lim, t0, x.store, 2, &f, &fl, &ecode) != 0 &&
              ecode == NODUS_ERR_RATE_LIMITED && f == NULL && fl == 0,
              "the 5th at one now is RATE_LIMITED without a store read");
        CHECK(NODUS_ERR_RATE_LIMITED == 4, "the code is 4");
        CHECK(serve(&lim, t0, NULL, 2, &f, &fl, &ecode) != 0 &&
              ecode == NODUS_ERR_RATE_LIMITED && f == NULL,
              "an empty bucket refuses even with no store at all");
        CHECK(sqlite3_exec(g.w->db, "ROLLBACK", NULL, NULL, NULL)
                  == SQLITE_OK, "rollback (admission)");
        CHECK(serve(&lim, t0, x.store, 2, &f, &fl, &ecode) != 0 &&
              ecode == NODUS_ERR_RATE_LIMITED,
              "still refused at the same now with the store usable");
        CHECK(serve(&lim, t0 + NODUS_LIGHT_BLOCK_INTERVAL_NS, x.store, 2,
                    &f, &fl, &ecode) == 0 && f != NULL,
              "one interval later a request is served");
        if (check_lb(f, fl, 2, g.chain32, (size_t)N_KEYS, buf) != 0)
            return 1;
        free(f);
        f = NULL;
    }

    /* a missing commit row at a held height → NOT_FOUND */
    CHECK(nodus_cmt_store_delete(x.store, false, "C:3") == CMT_OK,
          "C:3 deleted");
    CHECK(ask(x.store, 3, &f, &fl, &ecode) != 0 &&
          ecode == NODUS_ERR_NOT_FOUND, "absent commit is NOT_FOUND");
    CHECK(ask_msg(x.store, 3, &ecode, emsg, sizeof(emsg)) != 0 &&
          ecode == NODUS_ERR_NOT_FOUND &&
          strcmp(emsg, "commit not held") == 0,
          "absent commit: NOT_FOUND from the commit-not-held branch");

    /* pruned: below the base → NOT_FOUND (env.go:183-187) */
    CHECK(nodus_cmt_bs_prune_blocks(x.store, 3, x.state, &pruned, &evp)
              == CMT_OK, "prune to 3");
    CHECK(nodus_cmt_bs_base(x.store) == 3, "base moved to 3");
    CHECK(ask(x.store, 1, &f, &fl, &ecode) != 0 &&
          ecode == NODUS_ERR_NOT_FOUND, "pruned h=1 is NOT_FOUND");
    CHECK(ask(x.store, 2, &f, &fl, &ecode) != 0 &&
          ecode == NODUS_ERR_NOT_FOUND, "pruned h=2 is NOT_FOUND");
    CHECK(ask(x.store, 4, &f, &fl, &ecode) == 0, "the tip still answers");
    free(f);
    f = NULL;

    /* BUGS.md Z-45 — a row missing INSIDE the stored range (base 3 <= h <=
     * tip 4) is NOT_FOUND, not INTERNAL_ERROR (decision 2026-10-16-dnac-
     * light-block-rpc.md B3 / §4; operator 2026-11-20 "Z45 tamam olur").
     * The two cases below answer today; they fail if the classification
     * changes:
     *   · block meta: handler `!found` branch after nodus_cmt_bs_load_block_
     *     meta ("block not held", nodus_witness_handlers.c ~:5640-5643).
     *     Re-classing that lbk_fail to NODUS_ERR_INTERNAL_ERROR fails the
     *     ecode check; making the branch fall through (so the commit and
     *     validator reads run on a missing header) fails the message check.
     *   · validator set: handler `crc == CMT_REJECT` branch after nodus_cmt_
     *     ss_load_validators ("validator set not held", ~:5673-5677).
     *     Re-classing it to INTERNAL_ERROR fails the ecode check; deleting
     *     the branch drops CMT_REJECT into the `crc != CMT_OK` branch
     *     ("validator set unreadable", INTERNAL_ERROR) and fails both.
     * The message pins WHICH branch answered: H:3 is deleted on top of the
     * already deleted C:3, and meta is read first, so "block not held" (not
     * "commit not held") shows the meta branch. */
    CHECK(nodus_cmt_store_delete(x.store, false, "H:3") == CMT_OK,
          "H:3 (block meta) deleted");
    CHECK(ask_msg(x.store, 3, &ecode, emsg, sizeof(emsg)) != 0 &&
          ecode == NODUS_ERR_NOT_FOUND &&
          strcmp(emsg, "block not held") == 0,
          "absent block meta at a held height is NOT_FOUND (block not held)");
    CHECK(ask(x.store, 4, &f, &fl, &ecode) == 0,
          "the tip answers before its validator set is deleted");
    free(f);
    f = NULL;
    CHECK(nodus_cmt_store_delete(x.store, true, "validatorsKey:4") == CMT_OK,
          "validatorsKey:4 (validator set) deleted");
    CHECK(ask_msg(x.store, 4, &ecode, emsg, sizeof(emsg)) != 0 &&
          ecode == NODUS_ERR_NOT_FOUND &&
          strcmp(emsg, "validator set not held") == 0,
          "absent validator set at a held height is NOT_FOUND");
    CHECK(ask_msg(x.store, 0, &ecode, emsg, sizeof(emsg)) != 0 &&
          ecode == NODUS_ERR_NOT_FOUND &&
          strcmp(emsg, "validator set not held") == 0,
          "h = 0 resolves to that tip: the same refusal");

    free(f0);
    free(ftip);
    free(ftip2);
    free(f2);
    free(c3sigs);
    cmt_light_block_buf_free(buf);
    exec_free(&x);
    gfx_close(&g);
    return 0;
}

/* ══ t_kept — the finished light blocks kept ready, and what strangers and
 *    members may take of them (wallet node list plan 7.3 N-a .. N-e) ═════
 *
 * What it proves, how it can lie, what it leaves: the file header (t_kept).
 * A real derived chain of 40 blocks is committed through the real host
 * pipeline; after each block the hook's job (nodus_witness_lb_keep, the body
 * of nodus_witness_lb_keep_after_save) runs on a node SHELL (a bare
 * nodus_cmt_node_t holding the block store of the same database and a test
 * wait clock), and the REAL handler (nodus_witness_handle_dnac, "dnac_light_
 * block") answers under a reply capture for connections the test makes up:
 * strangers have an address (client_bucket) and no key, members a key
 * (peer_id) the test planted into the fair admission. */

#define NS_PER_S 1000000000LL

static int64_t g_kept_now;
static int kept_mono(void *ctx, int64_t *out_ns)
{
    (void)ctx;
    *out_ns = g_kept_now;
    return CMT_OK;
}

/* the shell's store follows the database: a store reads its height when it
 * is opened (so it is opened again after every block) */
static int shell_refresh(nodus_cmt_node_t *n, sqlite3 *db)
{
    if (n->store_ready) nodus_cmt_store_release(&n->store);
    n->store_ready = false;
    if (nodus_cmt_store_init(&n->store, db, false) != CMT_OK) return -1;
    n->store_ready = true;
    return 0;
}

typedef struct {
    int      code;           /* the error's code, 0 for an answer          */
    char     msg[128];
    uint8_t *frame;          /* the answer, malloc'd                       */
    size_t   flen;
} kans_t;

/* one `dnac_light_block` request through the real handler */
static int kept_ask(nodus_witness_t *w, nodus_tcp_conn_t *conn, uint64_t h,
                    uint32_t txn, kans_t *r)
{
    uint8_t              req[512];
    size_t               rl = 0;
    nodus_read_capture_t cap;
    nodus_tier2_msg_t    m;

    memset(r, 0, sizeof(*r));
    if (nodus_dnac_light_block_request_encode(txn, TOKEN, h, req, sizeof(req),
                                              &rl) != 0)
        return -1;
    nodus_read_capture_begin(&cap);
    nodus_witness_handle_dnac(w, conn, req, rl, "dnac_light_block", txn);
    nodus_read_capture_end();
    if (cap.n != 1) {
        nodus_read_capture_free(&cap);
        return -1;
    }
    memset(&m, 0, sizeof(m));
    if (nodus_t2_decode(cap.frames[0].data, cap.frames[0].len, &m) != 0) {
        nodus_read_capture_free(&cap);
        return -1;
    }
    if (m.type == 'e') {
        r->code = m.error_code;
        snprintf(r->msg, sizeof(r->msg), "%s", m.error_msg);
    } else {
        r->frame = malloc(cap.frames[0].len);
        if (r->frame) {
            memcpy(r->frame, cap.frames[0].data, cap.frames[0].len);
            r->flen = cap.frames[0].len;
        }
    }
    nodus_t2_msg_free(&m);
    nodus_read_capture_free(&cap);
    return 0;
}

static void kans_free(kans_t *r)
{
    free(r->frame);
    memset(r, 0, sizeof(*r));
}

/* the answer of the present way (the build), for a transaction number */
static int present_frame(nodus_cmt_store_t *store, uint64_t h, uint32_t txn,
                         uint8_t **frame, size_t *flen)
{
    uint8_t req[512];
    size_t  rl = 0;
    int     ecode = 0;
    char    emsg[128];

    if (nodus_dnac_light_block_request_encode(txn, TOKEN, h, req, sizeof(req),
                                              &rl) != 0)
        return -1;
    return nodus_witness_light_block_build(store, req, rl, txn, frame, flen,
                                           &ecode, emsg, sizeof(emsg));
}

/* the limits of a case: the light block buckets wide (the cases are about
 * bytes, the 4 builds and the address, not about the class buckets), the
 * strangers' bytes and the address's as given (0 = off) */
static void kept_limits(nodus_adm_limits_t *l, int64_t bytes_per_sec,
                        int64_t bytes_burst, int64_t addr_per_sec,
                        int64_t addr_burst, uint32_t table)
{
    nodus_adm_limits_default(l);
    for (int k = 0; k < NODUS_ADM_KINDS; k++) {
        l->kind[k].member_interval_ns = 1000000;
        l->kind[k].member_burst = 100;
        if (l->kind[k].stranger_interval_ns) {
            l->kind[k].stranger_interval_ns = 1000000;
            l->kind[k].stranger_burst = 100;
        }
        l->kind[k].key_interval_ns = 1000000;
        l->kind[k].key_burst = 50;
    }
    l->stranger_bytes_per_sec = bytes_per_sec;
    l->stranger_bytes_burst   = bytes_burst;
    l->addr.bytes_per_sec     = addr_per_sec;
    l->addr.bytes_burst       = addr_burst;
    l->addr.proof_interval_ns = 0;
    l->addr.rows_interval_ns  = 0;
    l->addr.table             = table;
}

static nodus_tcp_conn_t *stranger_conn(uint8_t d)
{
    nodus_tcp_conn_t *c = calloc(1, sizeof(*c));
    if (!c) return NULL;
    c->client_bucket_set = true;
    c->client_bucket.family = 4;
    c->client_bucket.key[0] = 203; c->client_bucket.key[2] = 113;
    c->client_bucket.key[3] = d;
    return c;
}

static nodus_tcp_conn_t *member_conn(uint8_t d)
{
    nodus_tcp_conn_t *c = calloc(1, sizeof(*c));
    if (!c) return NULL;
    c->peer_id_set = true;
    memset(c->peer_id.bytes, d, sizeof(c->peer_id.bytes));
    return c;
}

/* the members' keys of a case, planted the way the chain would: the admission
 * is refreshed once (it reads the committed sets, none here), then the
 * members are set; everything of the case runs at this one second */
static int plant_members(nodus_witness_t *w, int64_t now, const uint8_t *ds,
                         size_t n)
{
    uint8_t fps[8][64];
    nodus_fair_adm_t *a = nodus_witness_fair_adm(w);
    if (!a || n > 8) return -1;
    (void)nodus_witness_fair_adm_refresh(w, now);
    for (size_t i = 0; i < n; i++) memset(fps[i], ds[i], 64);
    return nodus_fair_adm_set_members(a, (const uint8_t (*)[64])fps, n);
}

static int is_answer(const kans_t *r, uint64_t want_h)
{
    uint64_t       h = 0;
    const uint8_t *lb = NULL;
    size_t         n = 0;
    return r->code == 0 && r->frame &&
           nodus_dnac_light_block_decode(r->frame, r->flen, &h, &lb, &n) == 0 &&
           h == want_h && n > 0;
}

static int t_kept(void)
{
    gfx_t                  g;
    exec_t                 x;
    nodus_cmt_node_t      *shell = calloc(1, sizeof(*shell));
    cmt_light_block_buf_t *buf = cmt_light_block_buf_new();
    nodus_adm_limits_t     lim;
    nodus_fair_adm_t      *adm;
    kans_t                 r;
    uint8_t                req[512];
    size_t                 rl = 0, L = 0;
    uint8_t               *f = NULL, *f2 = NULL;
    size_t                 fl = 0, fl2 = 0;
    uint8_t               *tip39 = NULL;
    size_t                 tip39_len = 0;
    int                    rc = 1;

    CHECK(shell != NULL && buf != NULL, "allocations");
    CHECK(gfx_open(&g, "kept") == 0, "fixture opens");
    CHECK(exec_init(&x, &g) == 0, "executor initialises");
    g.w->cmt_node = shell;
    shell->mono = kept_mono;
    g_kept_now = 10LL * 1000000000LL;

    /* 40 blocks; after each one the hook's job. At height 39 the seen commit
     * of the tip is made to differ from the canonical one that block 40 will
     * carry: its first signature is ABSENT. The present answer for 39 as the
     * tip is kept apart, to be compared with what is kept for 39 later. */
    for (int64_t h = 1; h <= 40; h++) {
        CHECK(commit_height(&x, h, 0) == 0, "an empty block commits");
        if (h == 39) {
            CHECK(exec_make_last_commit(&x, 39, &x.bid) == 0, "commit 39");
            /* the library's own absent entry (types/block.go:620-626): flag
             * Absent, no address, no signature, the zero time that
             * ValidateBasic demands (block.go:671-679) */
            cmt_new_commit_sig_absent(&x.last_commit.signatures[0]);
            CHECK(nodus_cmt_bs_save_seen_commit(x.store, 39, &x.last_commit,
                                                x.save_scratch, x.save_cap)
                      == CMT_OK, "seen commit of 39 with an absent signature");
            CHECK(present_frame(x.store, 39, 7, &tip39, &tip39_len) == 0,
                  "the present answer for 39 as the TIP (its seen commit)");
        }
        CHECK(shell_refresh(shell, g.w->db) == 0, "the shell's store follows");
        CHECK(nodus_witness_lb_keep(g.w, &shell->store, false) == 0,
              "the hook's job keeps the finished height");
    }
    /* the tip of 40 has a real signed seen commit (as t_server) */
    CHECK(exec_make_last_commit(&x, 40, &x.bid) == 0 &&
          nodus_cmt_bs_save_seen_commit(x.store, 40, &x.last_commit,
                                        x.save_scratch, x.save_cap) == CMT_OK,
          "the tip's seen commit is signed");
    CHECK(shell_refresh(shell, g.w->db) == 0 && nodus_cmt_bs_height(&shell->store) == 40,
          "the shell sees height 40");

    /* the number the admission's burst is made for is the codec's bound */
    CHECK(cmt_pb_light_block_upper_bound(CMT_VALSET_MAX, CMT_VALSET_MAX) ==
              (size_t)NODUS_ADM_LIGHT_BLOCK_LARGEST,
          "K0: the largest light block (949 929 bytes) is the codec's bound");

    /* ── K0. exactly the 32 newest FINISHED heights, 8 .. 39 ─────────── */
    CHECK(nodus_witness_lb_kept_count(g.w) == (size_t)NODUS_LB_KEPT_MAX,
          "K0: 32 entries are kept");
    for (uint64_t h = 0; h <= 41; h++) {
        const bool want = h >= 8 && h <= 39;
        const nodus_lb_kept_entry_t *e;
        CHECK(nodus_dnac_light_block_request_encode(7, TOKEN, h, req, sizeof(req),
                                                    &rl) == 0, "request");
        e = nodus_witness_lb_kept_find(g.w, &shell->store, req, rl, 7, &L);
        CHECK((e != NULL) == want,
              "K0: heights 8..39 are kept; 7 (the 33rd), the tip 40, 0 (the "
              "newest) and 41 (above the store) are not");
        CHECK(!e || nodus_witness_lb_kept_height(e) == h, "K0: the entry is that height");
    }

    /* ── K1. the bytes are those of the present answer, whatever the number ─ */
    {
        static const uint32_t txns[] = { 0, 1, 23, 24, 255, 256, 65535, 65536,
                                         0x7FFFFFFFu, 0xFFFFFFFFu };
        static const uint64_t hs[] = { 8, 20, 39 };
        for (size_t i = 0; i < sizeof(hs) / sizeof(hs[0]); i++)
            for (size_t j = 0; j < sizeof(txns) / sizeof(txns[0]); j++) {
                const nodus_lb_kept_entry_t *e;
                size_t want_len = 0;
                CHECK(nodus_dnac_light_block_request_encode(txns[j], TOKEN, hs[i],
                          req, sizeof(req), &rl) == 0, "request");
                e = nodus_witness_lb_kept_find(g.w, &shell->store, req, rl, txns[j],
                                               &want_len);
                CHECK(e != NULL, "K1: kept");
                CHECK(nodus_witness_lb_kept_frame(e, txns[j], &f, &fl) == 0 &&
                      present_frame(&shell->store, hs[i], txns[j], &f2, &fl2) == 0,
                      "K1: both frames");
                CHECK(fl == fl2 && fl == want_len && memcmp(f, f2, fl) == 0,
                      "K1: the kept frame is byte for byte the present answer, "
                      "its length is the one admission charged, for every "
                      "length of the transaction number");
                free(f); free(f2); f = f2 = NULL;
            }
    }
    /* the kept block of 39 is the CANONICAL one: it is not what the node said
     * when 39 was the tip, and it is a block the light client verifies */
    {
        const nodus_lb_kept_entry_t *e;
        CHECK(nodus_dnac_light_block_request_encode(7, TOKEN, 39, req, sizeof(req),
                                                    &rl) == 0 &&
              (e = nodus_witness_lb_kept_find(g.w, &shell->store, req, rl, 7, &L)) != NULL &&
              nodus_witness_lb_kept_frame(e, 7, &f, &fl) == 0, "kept 39");
        CHECK(fl != tip39_len || memcmp(f, tip39, fl) != 0,
              "K1: what is kept for 39 differs from the answer given while 39 "
              "was the tip (the seen commit had an absent signature)");
        if (check_lb(f, fl, 39, g.chain32, (size_t)N_KEYS, buf) != 0) return 1;
        /* the light client's own verification of the commit against the set
         * (types/validation.go VerifyCommitLight): the SIGNATURES, not only
         * the shape. The validators signed this chain with these keys. */
        {
            /* the decoded commit lives in `buf`, which this test owns: the
             * negative control below may change a byte of it */
            cmt_commit_t *cm = (cmt_commit_t *)buf->lb.signed_header->commit;
            CHECK(cmt_verify_commit_light(g.chain32, 32, buf->lb.validator_set,
                                          &cm->block_id, 39, cm, NULL) == CMT_OK,
                  "K1: the kept block of 39 passes the light client's commit "
                  "verification (signatures checked against the set)");
            /* negative control: ONE signature byte changed is refused. The
             * first signature is checked first (validator-index order), so
             * the change cannot be skipped by the early exit at 2/3. */
            cm->signatures[0].signature[0] ^= 0x01;
            CHECK(cmt_verify_commit_light(g.chain32, 32, buf->lb.validator_set,
                                          &cm->block_id, 39, cm, NULL) != CMT_OK,
                  "K1: with one signature byte changed the verification refuses");
        }
        free(f); f = NULL;
    }

    /* ── K2. kept heights are outside the 4 builds and the strangers' ──────
     * class bucket; the tip and the 33rd height are not ───────────────── */
    {
        nodus_tcp_conn_t *s = stranger_conn(1);
        int built = 0, kept = 0;
        CHECK(s != NULL, "alloc");
        kept_limits(&lim, 0, 0, 0, 0, 0);          /* bytes and share off */
        CHECK(nodus_witness_fair_adm_configure(g.w, &lim) == 0, "limits");
        adm = nodus_witness_fair_adm(g.w);
        g_kept_now = 1000LL * 1000000000LL;
        for (int i = 0; i < 4; i++) {
            CHECK(kept_ask(g.w, s, 0, (uint32_t)(10 + i), &r) == 0, "ask");
            if (is_answer(&r, 40)) built++;
            kans_free(&r);
        }
        CHECK(built == 4, "K2: four builds of the tip are served");
        CHECK(kept_ask(g.w, s, 0, 20, &r) == 0 && r.code == NODUS_ERR_RATE_LIMITED &&
              strstr(r.msg, "light block rate limit") != NULL,
              "K2: the fifth build is refused by the node-wide 4 builds");
        kans_free(&r);
        for (uint64_t h = 30; h <= 39; h++) {
            CHECK(kept_ask(g.w, s, h, (uint32_t)(100 + h), &r) == 0, "ask");
            if (is_answer(&r, h)) kept++;
            kans_free(&r);
        }
        CHECK(kept == 10, "K2: ten kept heights are answered in the same instant "
              "the build limit is used up (not one of them took a build)");
        CHECK(kept_ask(g.w, s, 8, 200, &r) == 0 && is_answer(&r, 8),
              "K2: the 32nd height (8) is kept");
        kans_free(&r);
        CHECK(kept_ask(g.w, s, 7, 201, &r) == 0 && r.code == NODUS_ERR_RATE_LIMITED,
              "K2: the 33rd height (7) is built, and the build limit is used up");
        kans_free(&r);
        CHECK(kept_ask(g.w, s, 40, 202, &r) == 0 && r.code == NODUS_ERR_RATE_LIMITED,
              "K2: the tip is built, and the build limit is used up");
        kans_free(&r);
        CHECK(nodus_fair_adm_counters(adm).kept_admitted[NODUS_ADM_STRANGER] == 11,
              "K2: eleven kept answers were counted as strangers'");
        free(s);
    }

    /* ── K3. N-b: a request the bytes refuse starts no build; a member is
     * served while they are used up; after a second they are back ──────── */
    {
        nodus_tcp_conn_t *s1 = stranger_conn(1), *s2 = stranger_conn(2);
        nodus_tcp_conn_t *m[5];
        const uint8_t ds[5] = { 0x11, 0x12, 0x13, 0x14, 0x15 };
        int served = 0;
        for (int i = 0; i < 5; i++) m[i] = member_conn(ds[i]);
        CHECK(s1 && s2 && m[0] && m[1] && m[2] && m[3] && m[4], "alloc");
        CHECK(nodus_dnac_light_block_request_encode(7, TOKEN, 39, req, sizeof(req),
                                                    &rl) == 0 &&
              nodus_witness_lb_kept_find(g.w, &shell->store, req, rl, 7, &L) != NULL,
              "the size of a kept frame");
        /* the strangers' bytes: a frame a second, a burst of two frames; the
         * address share is off */
        kept_limits(&lim, (int64_t)L, (int64_t)L * 2, 0, 0, 0);
        CHECK(nodus_witness_fair_adm_configure(g.w, &lim) == 0, "limits");
        adm = nodus_witness_fair_adm(g.w);
        g_kept_now = 2000LL * 1000000000LL;
        CHECK(plant_members(g.w, g_kept_now, ds, 5) == 0, "members");
        CHECK(kept_ask(g.w, s1, 39, 7, &r) == 0 && is_answer(&r, 39),
              "K3: a stranger's kept block that fits the bytes is served");
        kans_free(&r);
        /* five more frames are charged as if readers had built them (rows and
         * proofs are charged after the build): the strangers are in debt */
        nodus_witness_adm_charge(g.w, NULL, (uint64_t)L * 5);
        CHECK(kept_ask(g.w, s2, 38, 8, &r) == 0 && r.code == NODUS_ERR_RATE_LIMITED &&
              strstr(r.msg, "byte limit") != NULL,
              "K3: the next kept block is refused by the strangers' bytes");
        kans_free(&r);
        CHECK(kept_ask(g.w, s2, 0, 9, &r) == 0 && r.code == NODUS_ERR_RATE_LIMITED &&
              strstr(r.msg, "byte limit") != NULL,
              "K3: a stranger's request for the tip is refused by the bytes too");
        kans_free(&r);
        /* that refusal started no build and took no build token: the four
         * builds are all still there for the members */
        for (int i = 0; i < 5; i++) {
            CHECK(kept_ask(g.w, m[i], 0, (uint32_t)(30 + i), &r) == 0, "ask");
            if (i < 4)
                CHECK(is_answer(&r, 40), "K3: a member's build is served while the "
                      "strangers' bytes are used up (4 of 4: the refused stranger "
                      "took none)");
            else
                CHECK(r.code == NODUS_ERR_RATE_LIMITED &&
                      strstr(r.msg, "light block rate limit") != NULL,
                      "K3: the fifth build is the node-wide limit's");
            if (i < 4) served++;
            kans_free(&r);
        }
        CHECK(served == 4, "K3: four members served");
        CHECK(kept_ask(g.w, m[0], 20, 40, &r) == 0 && is_answer(&r, 20),
              "K3: a member's kept block is served while the strangers' bytes are used up");
        kans_free(&r);
        CHECK(nodus_fair_adm_counters(adm).kept_admitted[NODUS_ADM_MEMBER] == 1 &&
              nodus_fair_adm_counters(adm).refused_bytes[NODUS_ADM_LIGHT_BLOCK] == 2,
              "K3: counted by reason and class");
        /* afterwards normal again: the debt of 6 frames (6 s at one frame a
         * second) is paid after 6 s and the bucket holds its burst of two */
        g_kept_now += 6 * NS_PER_S;
        CHECK(kept_ask(g.w, s2, 38, 41, &r) == 0 && is_answer(&r, 38),
              "K3: six seconds later the strangers' bytes are back");
        kans_free(&r);
        free(s1); free(s2);
        for (int i = 0; i < 5; i++) free(m[i]);
    }

    /* ── K4. N-e: one address over many sessions and keys; another address
     * is served; idle, the first is served above its share ─────────────── */
    {
        nodus_tcp_conn_t *a1 = stranger_conn(7), *a2 = stranger_conn(7),
                         *a3 = stranger_conn(7), *b = stranger_conn(8);
        CHECK(a1 && a2 && a3 && b, "alloc");
        /* three sessions of one address, three different keys */
        memset(a1->peer_id.bytes, 0x61, 64); a1->peer_id_set = true;
        memset(a2->peer_id.bytes, 0x62, 64); a2->peer_id_set = true;
        memset(a3->peer_id.bytes, 0x63, 64); a3->peer_id_set = true;
        /* all strangers' bytes: plenty (10 frames a second); an address: two
         * and a half frames of burst, one frame a second */
        kept_limits(&lim, (int64_t)L * 10, (int64_t)L * 10, (int64_t)L,
                    (int64_t)L * 5 / 2, 64);
        CHECK(nodus_witness_fair_adm_configure(g.w, &lim) == 0, "limits");
        adm = nodus_witness_fair_adm(g.w);
        g_kept_now = 3000LL * 1000000000LL;
        CHECK(kept_ask(g.w, a1, 39, 1, &r) == 0 && is_answer(&r, 39), "K4: first");
        kans_free(&r);
        CHECK(kept_ask(g.w, a2, 38, 2, &r) == 0 && is_answer(&r, 38), "K4: second, another key");
        kans_free(&r);
        CHECK(kept_ask(g.w, a3, 37, 3, &r) == 0 && r.code == NODUS_ERR_RATE_LIMITED &&
              strstr(r.msg, "share") != NULL,
              "K4: the third session of the SAME address is refused for its share "
              "(not for the strangers' bytes: there is room)");
        kans_free(&r);
        CHECK(kept_ask(g.w, b, 37, 4, &r) == 0 && is_answer(&r, 37),
              "K4: a second address gets its answer in the same instant");
        kans_free(&r);
        /* the strangers' bucket (3 frames = 0.3 s of bytes) is full again at
         * +0.4 s although the first address's own share is not: served above
         * its share, counted */
        g_kept_now += 4 * NS_PER_S / 10;
        CHECK(kept_ask(g.w, a3, 36, 5, &r) == 0 && is_answer(&r, 36),
              "K4: with nobody else asking the first address is served above its share");
        kans_free(&r);
        CHECK(nodus_fair_adm_counters(adm).over_share_served[NODUS_ADM_LIGHT_BLOCK] == 1,
              "K4: counted as above its share");
        CHECK(kept_ask(g.w, a1, 35, 6, &r) == 0 && r.code == NODUS_ERR_RATE_LIMITED &&
              strstr(r.msg, "share") != NULL,
              "K4: and at once after it the node is not idle: refused again");
        kans_free(&r);
        free(a1); free(a2); free(a3); free(b);
    }

    /* ── K5. the hook's job fails: the block is saved, the height is not
     * kept, the other heights stay, the next block is kept ──────────────── */
    {
        nodus_tcp_conn_t *s = stranger_conn(9);
        CHECK(s != NULL, "alloc");
        CHECK(commit_height(&x, 41, 0) == 0, "block 41 commits");
        CHECK(nodus_cmt_store_delete(x.store, true, "validatorsKey:40") == CMT_OK,
              "the validator set row of 40 is deleted");
        CHECK(shell_refresh(shell, g.w->db) == 0 &&
              nodus_cmt_bs_height(&shell->store) == 41, "the shell sees height 41");
        CHECK(nodus_witness_lb_keep(g.w, &shell->store, false) != 0,
              "K5: the job reports that 40 could not be built");
        CHECK(nodus_cmt_bs_height(&shell->store) == 41,
              "K5: the block itself is saved");
        CHECK(nodus_dnac_light_block_request_encode(7, TOKEN, 40, req, sizeof(req),
                                                    &rl) == 0 &&
              nodus_witness_lb_kept_find(g.w, &shell->store, req, rl, 7, &L) == NULL,
              "K5: 40 is not kept");
        CHECK(nodus_dnac_light_block_request_encode(7, TOKEN, 39, req, sizeof(req),
                                                    &rl) == 0 &&
              nodus_witness_lb_kept_find(g.w, &shell->store, req, rl, 7, &L) != NULL,
              "K5: 39 is still kept");
        CHECK(nodus_witness_lb_kept_count(g.w) == 31,
              "K5: 9..39 are kept (8 left the window)");
        kept_limits(&lim, 0, 0, 0, 0, 0);
        CHECK(nodus_witness_fair_adm_configure(g.w, &lim) == 0, "limits");
        g_kept_now = 4000LL * 1000000000LL;
        CHECK(kept_ask(g.w, s, 40, 9, &r) == 0 && r.code == NODUS_ERR_NOT_FOUND &&
              strcmp(r.msg, "validator set not held") == 0,
              "K5: the present way answers 40 exactly as before");
        kans_free(&r);
        CHECK(commit_height(&x, 42, 0) == 0 && shell_refresh(shell, g.w->db) == 0 &&
              nodus_witness_lb_keep(g.w, &shell->store, false) == 0,
              "K5: the next block is kept again");
        CHECK(nodus_dnac_light_block_request_encode(7, TOKEN, 41, req, sizeof(req),
                                                    &rl) == 0 &&
              nodus_witness_lb_kept_find(g.w, &shell->store, req, rl, 7, &L) != NULL,
              "K5: 41 is kept");
        /* the block below it (40) is NOT kept: the kept blocks must be one
         * unbroken run ending at the new height like the store's own, so
         * everything older goes (a changed chain cannot leave old blocks) */
        CHECK(nodus_witness_lb_kept_count(g.w) == 1 &&
              nodus_dnac_light_block_request_encode(7, TOKEN, 39, req, sizeof(req),
                                                    &rl) == 0 &&
              nodus_witness_lb_kept_find(g.w, &shell->store, req, rl, 7, &L) == NULL,
              "K5: with 40 missing, 9..39 are dropped when 41 is kept: one entry");
        free(s);
    }

    /* ── K6. nothing is kept while the node catches up ──────────────────── */
    CHECK(nodus_witness_lb_keep(g.w, &shell->store, true) == 0 &&
          nodus_witness_lb_kept_count(g.w) == 0,
          "K6: catching up: everything is dropped");
    CHECK(nodus_dnac_light_block_request_encode(7, TOKEN, 39, req, sizeof(req),
                                                &rl) == 0 &&
          nodus_witness_lb_kept_find(g.w, &shell->store, req, rl, 7, &L) == NULL,
          "K6: and nothing is answered from memory");
    CHECK(nodus_witness_lb_keep(g.w, &shell->store, false) == 0 &&
          nodus_witness_lb_kept_count(g.w) == 1,
          "K6: afterwards only the newest finished height is kept");

    /* ── K7. a replaced database handle: nothing of the old chain stays ──── */
    {
        sqlite3           *db2 = NULL;
        nodus_cmt_store_t *st2 = calloc(1, sizeof(*st2));
        const char        *path = sqlite3_db_filename(g.w->db, "main");
        CHECK(st2 != NULL, "alloc");
        CHECK(nodus_witness_lb_keep(g.w, &shell->store, false) == 0, "refill");
        CHECK(nodus_dnac_light_block_request_encode(7, TOKEN, 41, req, sizeof(req),
                                                    &rl) == 0, "request");
        CHECK(nodus_witness_lb_kept_find(g.w, &shell->store, req, rl, 7, &L) != NULL,
              "K7: 41 is kept before the handle changes");
        CHECK(path && sqlite3_open_v2(path, &db2, SQLITE_OPEN_READWRITE, NULL) == SQLITE_OK &&
              nodus_cmt_store_init(st2, db2, false) == CMT_OK, "a second handle");
        CHECK(nodus_witness_lb_keep(g.w, st2, false) == 0 &&
              nodus_witness_lb_kept_count(g.w) == 1,
              "K7: with another handle all that was kept is dropped, one is kept anew");
        CHECK(nodus_witness_lb_kept_find(g.w, &shell->store, req, rl, 7, &L) == NULL,
              "K7: the old handle's store is not answered from the new entries");
        nodus_cmt_store_release(st2);
        free(st2);
        sqlite3_close(db2);
    }

    /* ── K9. the database handle is checked BEFORE a store too low to keep
     * anything returns: a store of another database at height 0 drops what
     * was kept (it must not outlive its handle) ───────────────────────────── */
    {
        gfx_t              g2;
        nodus_cmt_store_t *st3 = calloc(1, sizeof(*st3));
        CHECK(st3 != NULL, "alloc");
        CHECK(nodus_witness_lb_kept_count(g.w) == 1, "K9: one block is kept");
        CHECK(gfx_open(&g2, "kept2") == 0 &&
              nodus_cmt_store_init(st3, g2.w->db, false) == CMT_OK &&
              nodus_cmt_bs_height(st3) == 0, "K9: a second chain with no block");
        CHECK(nodus_witness_lb_keep(g.w, st3, false) == 0 &&
              nodus_witness_lb_kept_count(g.w) == 0,
              "K9: its store (height 0, another handle) keeps nothing and drops "
              "what was kept");
        nodus_cmt_store_release(st3);
        free(st3);
        gfx_close(&g2);
    }

    /* ── K10. BUILT blocks have a share of the address too (7.3 N-e), and the
     * members' spare token is for addresses within their share only: one
     * address asks for a built block (height 41: not kept now) at every step of
     * 100 ms for 10 s, another asks once a second, at the half second. The
     * plan's numbers written out: strangers 1 built block a second (burst 1),
     * members 3 a second (burst 3), an address 0.1 a second (burst 4). ───── */
    {
        nodus_tcp_conn_t *ga = stranger_conn(20), *gb = stranger_conn(21);
        int a_served = 0, b_served = 0, b_asked = 0, a_first = 0;
        nodus_adm_limits_t pl;
        CHECK(ga && gb, "alloc");
        nodus_adm_limits_default(&pl);
        pl.kind[NODUS_ADM_LIGHT_BLOCK].stranger_interval_ns = NODUS_ADM_MILLI_NS(1000);
        pl.kind[NODUS_ADM_LIGHT_BLOCK].stranger_burst = 1;
        pl.kind[NODUS_ADM_LIGHT_BLOCK].member_interval_ns = NODUS_ADM_MILLI_NS(3000);
        pl.kind[NODUS_ADM_LIGHT_BLOCK].member_burst = 3;
        pl.stranger_bytes_per_sec = 2000000; pl.stranger_bytes_burst = 2000000;
        pl.addr.bytes_per_sec = 200000;      pl.addr.bytes_burst = 1000000;
        pl.addr.lb_interval_ns = NODUS_ADM_MILLI_NS(100);
        pl.addr.lb_burst = 4;
        pl.addr.table = 64;
        CHECK(nodus_witness_fair_adm_configure(g.w, &pl) == 0, "limits");
        adm = nodus_witness_fair_adm(g.w);
        /* one instant: the address gets its own token and the one borrowed */
        g_kept_now = 6000LL * NS_PER_S;
        for (int i = 0; i < 20; i++) {
            CHECK(kept_ask(g.w, ga, 41, (uint32_t)(300 + i), &r) == 0, "ask");
            if (is_answer(&r, 41)) a_first++;
            kans_free(&r);
        }
        CHECK(a_first == 2, "K10: at one instant an address gets 2 built blocks "
              "(the strangers' own token and the one borrowed), not 3 a second");
        for (int step = 1; step <= 100; step++) {
            g_kept_now = 6000LL * NS_PER_S + (int64_t)step * NS_PER_S / 10;
            CHECK(kept_ask(g.w, ga, 41, (uint32_t)(400 + step), &r) == 0, "ask");
            if (is_answer(&r, 41)) a_served++;
            kans_free(&r);
            if (step % 10 == 5) {              /* once a second, at +0.5 s */
                CHECK(kept_ask(g.w, gb, 41, (uint32_t)(600 + step), &r) == 0, "ask");
                b_asked++;
                if (is_answer(&r, 41)) b_served++;
                kans_free(&r);
            }
        }
        CHECK(b_asked == 10 && b_served >= 4,
              "K10: the other address, asking once a second beside one that asks "
              "without pause, gets at least its burst of 4 built blocks");
        CHECK(a_served <= 4 + 10,
              "K10: the address that asks without pause gets its burst and then "
              "at most what the strangers' bucket leaves idle (one a second)");
        CHECK(nodus_fair_adm_counters(adm).over_share_served[NODUS_ADM_LIGHT_BLOCK] > 0 &&
              nodus_fair_adm_counters(adm).refused_share[NODUS_ADM_LIGHT_BLOCK] > 0,
              "K10: served above the share while idle, refused for the share while not");
        free(ga); free(gb);
    }

    /* ── K8. N-c: a light block request costs 10 of the session's 300 ────── */
    {
        nodus_session_t *s = calloc(1, sizeof(*s));
        int n = 0;
        CHECK(s != NULL, "alloc");
        CHECK(nodus_chain_request_units("dnac_light_block", 100) == 10 &&
              NODUS_CHAIN_RATE_LIGHT_BLOCK_UNITS == 10,
              "K8: a light block request weighs 10");
        CHECK(nodus_chain_request_units("dnac_state_proof", 100) == 1 &&
              nodus_chain_request_units("dnac_storage_rows", 100) == 1 &&
              nodus_chain_request_units("dnac_spend", 4627 * 3) == 3 &&
              nodus_chain_request_units(NULL, 0) == 1,
              "K8: the others keep their weight (spend by size)");
        for (int i = 0; i < 100; i++)
            if (nodus_session_chain_charge(
                    s, nodus_chain_request_units("dnac_light_block", 60), 1000))
                n++;
        CHECK(n == 30, "K8: a session gets 30 light block requests in 10 s");
        CHECK(nodus_session_chain_charge(s, 1, 1000 + NODUS_CHAIN_RATE_WINDOW_MS),
              "K8: and the window opens again after 10 s");
        free(s);
    }
    rc = 0;

    free(tip39);
    cmt_light_block_buf_free(buf);
    exec_free(&x);
    if (shell->store_ready) nodus_cmt_store_release(&shell->store);
    g.w->cmt_node = NULL;
    nodus_fair_adm_free(g.w->fair_adm);
    g.w->fair_adm = NULL;
    nodus_witness_lb_kept_free(g.w);
    free(shell);
    gfx_close(&g);
    return rc;
}

/* ══ t_client_net — the client's network half over a socketpair ═══════
 *
 * What it proves, how it can lie, what it leaves: the file header
 * (t_client_net; HOW IT CAN LIE 2). The "node" is a thread that reads one
 * request frame at a time off its end of the socketpair, decodes the txn
 * id, builds the answer from the fixture store with the node's own
 * builder (an error answer through nodus_t2_error, as send_error does) and
 * hands it to the client's frame callback. skew_h != 0 makes it build the
 * answer for THAT height whatever was asked — the hostile / buggy node the
 * client's height-match refusal exists for. */

#define NODE_RX_CAP 4096u

typedef struct {
    int                  fd;         /* the node's end of the socketpair   */
    nodus_cmt_store_t   *store;
    nodus_client_t      *client;
    atomic_uint_fast64_t skew_h;     /* 0 = honest                         */
    atomic_int           served;     /* requests answered                  */
    atomic_int           bad;        /* harness faults (never expected)    */
    /* HF-10 §5.4 (T-15): dnac_light_evidence is answered by the node's REAL
     * submission function over a pool the body never reaches (a junk body
     * is refused by ValidateBasic first). `ev_perr` counts the requests it
     * refused as PROTOCOL_ERROR "the evidence is not valid" — which it can
     * only say after decoding the request map and finding "ev". */
    cmt_evpool_t        *pool;
    nodus_evidence_limiter_t ev_conn, ev_node;
    atomic_int           ev_perr;
    atomic_int           ev_other;   /* any other answer to it             */
} fake_node_t;

static void fake_node_answer(fake_node_t *n, const uint8_t *payload,
                             size_t plen)
{
    nodus_tier2_msg_t  msg;
    uint8_t            skew_req[512];
    uint8_t            errbuf[256];
    const uint8_t     *req = payload;
    size_t             req_len = plen, errlen = 0, frame_len = 0;
    uint8_t           *frame = NULL;
    uint32_t           txn;
    bool               is_lb;
    int                ecode = 0;
    char               emsg[128];
    uint64_t           skew = (uint64_t)atomic_load(&n->skew_h);
    nodus_tcp_t       *tcp = (nodus_tcp_t *)n->client->tcp;

    memset(&msg, 0, sizeof(msg));
    if (nodus_t2_decode(payload, plen, &msg) != 0) {
        atomic_fetch_add(&n->bad, 1);
        return;
    }
    txn   = msg.txn_id;
    is_lb = strcmp(msg.method, "dnac_light_block") == 0;
    if (strcmp(msg.method, "dnac_light_evidence") == 0) {
        /* HF-10 §5.4: the node's own function, the whole request payload */
        uint8_t *ef = NULL;
        size_t   efl = 0, errl = 0;
        int      ec = 0;
        char     em[128];

        nodus_t2_msg_free(&msg);
        if (nodus_witness_evidence_submit(&n->ev_conn, &n->ev_node,
                                          10000000000LL, n->pool, payload,
                                          plen, txn, &ef, &efl, &ec, em,
                                          sizeof(em)) == 0) {
            atomic_fetch_add(&n->ev_other, 1);
            tcp->on_frame(NULL, ef, efl, tcp->cb_ctx);
        } else {
            if (ec == NODUS_ERR_PROTOCOL_ERROR &&
                strcmp(em, "the evidence is not valid") == 0)
                atomic_fetch_add(&n->ev_perr, 1);
            else
                atomic_fetch_add(&n->ev_other, 1);
            if (nodus_t2_error(txn, ec ? ec : NODUS_ERR_INTERNAL_ERROR, em,
                               errbuf, sizeof(errbuf), &errlen) == 0)
                tcp->on_frame(NULL, errbuf, errlen, tcp->cb_ctx);
            else
                atomic_fetch_add(&n->bad, 1);
        }
        free(ef);
        return;
    }
    nodus_t2_msg_free(&msg);
    if (!is_lb) {
        atomic_fetch_add(&n->bad, 1);
        return;
    }
    /* counted BEFORE the reply is delivered: the client returns the moment
     * it is, and the test reads the count right after its last call */
    atomic_fetch_add(&n->served, 1);
    if (skew != 0) {
        if (nodus_dnac_light_block_request_encode(txn, TOKEN, skew, skew_req,
                                                  sizeof(skew_req),
                                                  &req_len) != 0) {
            atomic_fetch_add(&n->bad, 1);
            return;
        }
        req = skew_req;
    }
    if (nodus_witness_light_block_build(n->store, req, req_len, txn, &frame,
                                        &frame_len, &ecode, emsg,
                                        sizeof(emsg)) == 0) {
        tcp->on_frame(NULL, frame, frame_len, tcp->cb_ctx);
    } else if (nodus_t2_error(txn, ecode ? ecode : NODUS_ERR_INTERNAL_ERROR,
                              emsg, errbuf, sizeof(errbuf), &errlen) == 0) {
        tcp->on_frame(NULL, errbuf, errlen, tcp->cb_ctx);
    } else {
        atomic_fetch_add(&n->bad, 1);
    }
    free(frame);
}

static void *fake_node_thread(void *arg)
{
    fake_node_t *n = (fake_node_t *)arg;
    uint8_t     *rx = malloc(NODE_RX_CAP);
    size_t       have = 0;

    if (!rx) {
        atomic_fetch_add(&n->bad, 1);
        return NULL;
    }
    for (;;) {
        nodus_frame_t fr;
        int           used = nodus_frame_decode(rx, have, &fr);
        ssize_t       r;

        if (used < 0 || (used == 0 && have == NODE_RX_CAP)) {
            atomic_fetch_add(&n->bad, 1);
            break;
        }
        if (used > 0) {
            fake_node_answer(n, fr.payload, fr.payload_len);
            memmove(rx, rx + used, have - (size_t)used);
            have -= (size_t)used;
            continue;
        }
        r = read(n->fd, rx + have, NODE_RX_CAP - have);
        if (r > 0) {
            have += (size_t)r;
        } else if (r < 0 && errno == EINTR) {
            continue;
        } else {
            break;                          /* EOF: the test shut us down */
        }
    }
    free(rx);
    return NULL;
}

/** The lb bytes of the node's own answer for `h` (what the client must
 *  hand back byte for byte). `*frame` is heap; `*lb` points into it. */
static int node_lb_bytes(nodus_cmt_store_t *store, uint64_t h,
                         uint8_t **frame, const uint8_t **lb, size_t *lb_len)
{
    size_t   fl = 0;
    int      ecode = 0;
    uint64_t dh = 0;

    if (ask(store, h, frame, &fl, &ecode) != 0) return -1;
    if (nodus_dnac_light_block_decode(*frame, fl, &dh, lb, lb_len) != 0 ||
        dh != h)
        return -1;
    return 0;
}

static int t_client_net(void)
{
    gfx_t                  g;
    exec_t                 x;
    fake_node_t            node;
    pthread_t              tid;
    nodus_client_t        *c = calloc(1, sizeof(*c));
    nodus_identity_t      *id = calloc(1, sizeof(*id));
    nodus_client_config_t  cfg;
    nodus_tcp_conn_t      *conn = calloc(1, sizeof(*conn));
    nodus_key_t            pins[1];
    nodus_light_provider_t p;
    cmt_light_provider_t   t;
    cmt_evpool_t           evpool;
    cmt_light_provider_error_t perr;
    cmt_light_block_buf_t *buf = cmt_light_block_buf_new();
    int                    sv[2] = { -1, -1 };
    uint64_t               h = 0;
    uint8_t               *lb = NULL, *nframe = NULL;
    const uint8_t         *nlb = NULL;
    size_t                 lb_len = 0, nlb_len = 0;
    int                    serr = 0;

    CHECK(c && id && conn && buf, "allocations");
    CHECK(gfx_open(&g, "net") == 0, "fixture opens");
    CHECK(exec_init(&x, &g) == 0, "executor initialises");
    for (int64_t k = 1; k <= 4; k++)
        CHECK(commit_height(&x, k, 0) == 0, "an empty block commits");
    CHECK(exec_make_last_commit(&x, 4, &x.bid) == 0, "tip commit signed");
    CHECK(nodus_cmt_bs_save_seen_commit(x.store, 4, &x.last_commit,
                                        x.save_scratch, x.save_cap) == CMT_OK,
          "tip seen commit saved");

    /* the client: local-tool configuration (no secret connection, no read
     * thread); the pin list is only what nodus_light_provider_init asks of
     * a client — nothing dials it */
    memset(&cfg, 0, sizeof(cfg));
    memset(pins, 0x44, sizeof(pins));
    cfg.local_tool_sock        = "/nonexistent/test_lbrpc_never_dialled";
    cfg.pinned_server_fps      = pins;
    cfg.pinned_server_fp_count = 1;
    cfg.request_timeout_ms     = 5000;
    CHECK(nodus_client_init(c, &cfg, id) == 0, "client initialises");
    CHECK(nodus_light_provider_init(&p, c, g.chain32, sizeof(g.chain32),
                                    CMT_BLOCK_PROTOCOL, &t) == CMT_OK,
          "pinned provider");

    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "socketpair");
    CHECK(fcntl(sv[0], F_SETFL, O_NONBLOCK) == 0, "client end non-blocking");
    conn->fd    = sv[0];
    conn->state = NODUS_CONN_CONNECTED;
    c->conn     = conn;
    c->state    = NODUS_CLIENT_READY;

    memset(&node, 0, sizeof(node));
    node.fd     = sv[1];
    node.store  = x.store;
    node.client = c;
    atomic_store(&node.skew_h, 0);
    {   /* HF-10 §5.4: a pool the evidence row's junk body never reaches */
        cmt_evpool_env_t   evenv;
        cmt_evpool_store_t evst;
        memset(&evenv, 0, sizeof(evenv));
        memset(&evst, 0, sizeof(evst));
        CHECK(cmt_evpool_init(&evpool, &evenv, &evst,
                              (const uint8_t *)"x", 1) == CMT_OK, "pool");
        node.pool = &evpool;
    }
    CHECK(pthread_create(&tid, NULL, fake_node_thread, &node) == 0,
          "node thread starts");

    /* h = 0 → the latest (4); the bytes are the node's own build for 4 */
    CHECK(nodus_client_dnac_light_block(c, 0, &h, &lb, &lb_len, &serr) == 0 &&
          serr == 0 && lb != NULL, "h=0: the client call succeeds");
    CHECK(h == 4, "h=0: the reply is for the tip");
    CHECK(node_lb_bytes(x.store, 4, &nframe, &nlb, &nlb_len) == 0 &&
          lb_len == nlb_len && memcmp(lb, nlb, lb_len) == 0,
          "h=0: the client's bytes are the node's light block for the tip");
    free(lb); lb = NULL;
    free(nframe); nframe = NULL;

    /* a middle height */
    CHECK(nodus_client_dnac_light_block(c, 2, &h, &lb, &lb_len, &serr) == 0 &&
          serr == 0 && lb != NULL && h == 2, "h=2: the client call succeeds");
    CHECK(node_lb_bytes(x.store, 2, &nframe, &nlb, &nlb_len) == 0 &&
          lb_len == nlb_len && memcmp(lb, nlb, lb_len) == 0,
          "h=2: the client's bytes are the node's light block for 2");
    free(lb); lb = NULL;
    free(nframe); nframe = NULL;

    /* through the provider: decodes, header height as asked */
    memset(&perr, 0x7F, sizeof(perr));
    CHECK(p.too_high == 0, "no node has answered \"too high\" yet");
    CHECK(t.light_block(t.ctx, 2, buf, &perr) == CMT_OK &&
          perr.code == CMT_LIGHT_PROVIDER_ERR_NONE &&
          buf->lb.signed_header != NULL &&
          buf->lb.signed_header->header->height == 2,
          "provider h=2: a decoded light block for height 2");

    /* tip + 1 → HEIGHT_TOO_HIGH, end to end */
    CHECK(nodus_client_dnac_light_block(c, 5, &h, &lb, &lb_len, &serr)
              == NODUS_ERR_HEIGHT_TOO_HIGH &&
          serr == NODUS_ERR_HEIGHT_TOO_HIGH && lb == NULL && lb_len == 0 &&
          h == 0, "h=5: HEIGHT_TOO_HIGH, no light block");
    CHECK(t.light_block(t.ctx, 5, buf, &perr) == CMT_REJECT &&
          perr.code == CMT_LIGHT_PROVIDER_ERR_HEIGHT_TOO_HIGH,
          "provider h=5: HEIGHT_TOO_HIGH");
    CHECK(p.too_high == 5, "and the provider keeps that height");

    /* a reply for another height than asked: refused (http.go:70-74) */
    atomic_store(&node.skew_h, 3);
    CHECK(nodus_client_dnac_light_block(c, 2, &h, &lb, &lb_len, &serr)
              == NODUS_ERR_PROTOCOL_ERROR &&
          serr == 0 && lb == NULL && lb_len == 0 && h == 0,
          "asked 2, answered 3: the height-match refusal");
    memset(&perr, 0x7F, sizeof(perr));
    CHECK(t.light_block(t.ctx, 2, buf, &perr) == CMT_REJECT &&
          perr.code == CMT_LIGHT_PROVIDER_ERR_BAD_LIGHT_BLOCK &&
          perr.reason == CMT_REJECT,
          "provider: a height-skewed reply is BAD_LIGHT_BLOCK");
    atomic_store(&node.skew_h, 0);

    /* NOT_FOUND on the wire → LIGHT_BLOCK_NOT_FOUND (provider.c:40-66):
     * a held non-tip height whose commit row is gone, then the tip whose
     * validator-set row is gone (the Z-45 cases, end to end) */
    CHECK(nodus_cmt_store_delete(x.store, false, "C:3") == CMT_OK,
          "C:3 deleted");
    CHECK(nodus_client_dnac_light_block(c, 3, &h, &lb, &lb_len, &serr)
              == NODUS_ERR_NOT_FOUND && serr == NODUS_ERR_NOT_FOUND &&
          lb == NULL, "h=3, commit row gone: NOT_FOUND on the wire");
    memset(&perr, 0x7F, sizeof(perr));
    CHECK(t.light_block(t.ctx, 3, buf, &perr) == CMT_REJECT &&
          perr.code == CMT_LIGHT_PROVIDER_ERR_LIGHT_BLOCK_NOT_FOUND &&
          perr.reason == CMT_OK,
          "provider h=3: LIGHT_BLOCK_NOT_FOUND");
    CHECK(nodus_cmt_store_delete(x.store, true, "validatorsKey:4") == CMT_OK,
          "validatorsKey:4 deleted");
    memset(&perr, 0x7F, sizeof(perr));
    CHECK(t.light_block(t.ctx, 0, buf, &perr) == CMT_REJECT &&
          perr.code == CMT_LIGHT_PROVIDER_ERR_LIGHT_BLOCK_NOT_FOUND &&
          perr.reason == CMT_OK,
          "provider h=0, validator set gone: LIGHT_BLOCK_NOT_FOUND");

    /* HF-10 §5.4 (T-15, provider ↔ node wire path): a light-client-attack
     * evidence whose body is junk (a truncated length) goes over the REAL
     * pinned session to the node's REAL submission function. The node can
     * answer PROTOCOL_ERROR "the evidence is not valid" only after it has
     * decoded the request map and found "ev"; the client counts one send,
     * no acknowledgement (an error is not an st), and report_evidence still
     * returns CMT_OK. */
    {
        static const uint8_t junk[] = { 0x0a, 0x7f };
        cmt_pb_evidence_t   *evi = calloc(1, sizeof(*evi));

        CHECK(evi != NULL, "evidence alloc");
        evi->has_light_client_attack_evidence = true;
        evi->light_client_attack_evidence.data = junk;
        evi->light_client_attack_evidence.len = sizeof(junk);
        CHECK(t.report_evidence(t.ctx, evi) == CMT_OK &&
              p.evidence_recorded == 1 && p.evidence_sent == 1 &&
              p.evidence_acked == 0,
              "evidence: recorded, one send, no ack, CMT_OK");
        free(evi);
        CHECK(atomic_load(&node.ev_perr) == 1 &&
              atomic_load(&node.ev_other) == 0,
              "evidence: the node's real intake decoded the request, found "
              "\"ev\" and refused the body as PROTOCOL_ERROR");
    }

    /* every request was answered by the node thread, and it never faulted */
    CHECK(atomic_load(&node.served) == 10, "ten requests reached the node");
    CHECK(atomic_load(&node.bad) == 0, "the node thread never faulted");

    /* teardown: client off the connection first, then the thread */
    c->state = NODUS_CLIENT_DISCONNECTED;
    c->conn  = NULL;
    shutdown(sv[0], SHUT_RDWR);
    pthread_join(tid, NULL);
    cmt_evpool_free(&evpool);
    close(sv[0]);
    close(sv[1]);
    free(conn->wbuf);
    free(conn->rbuf);
    free(conn);
    nodus_client_close(c);
    free(c);
    free(id);
    cmt_light_block_buf_free(buf);
    exec_free(&x);
    gfx_close(&g);
    return 0;
}

/* ══ t_limiter — the node-wide admission alone ═══════════════════════ */

static int t_limiter(void)
{
    nodus_light_block_limiter_t lim, before;
    const int64_t               t0 = 1000LL * 1000000000LL;
    const int64_t               iv = NODUS_LIGHT_BLOCK_INTERVAL_NS;
    int                         n;

    /* the operator's numbers (2026-10-19): 4 per second, capacity 4 */
    CHECK(NODUS_LIGHT_BLOCK_RATE_PER_SEC == 4, "rate is 4/s");
    CHECK(iv == 250000000LL, "one token per 250 ms");

    /* a zeroed limiter is a full bucket: exactly 4 at one now */
    memset(&lim, 0, sizeof(lim));
    for (int i = 0; i < 4; i++)
        CHECK(nodus_witness_light_block_admit(&lim, t0), "burst admitted");
    before = lim;
    CHECK(!nodus_witness_light_block_admit(&lim, t0), "the 5th is refused");
    CHECK(memcmp(&before, &lim, sizeof(lim)) == 0,
          "a refusal leaves the bucket unchanged");
    CHECK(!nodus_witness_light_block_admit(&lim, t0 + iv - 1),
          "1 ns short of an interval: still refused");

    /* one interval later: exactly one more */
    CHECK(nodus_witness_light_block_admit(&lim, t0 + iv), "refilled one");
    CHECK(!nodus_witness_light_block_admit(&lim, t0 + iv), "and only one");

    /* a long pause: the bucket is full, never more than 4 */
    n = 0;
    for (int i = 0; i < 10; i++)
        if (nodus_witness_light_block_admit(&lim, t0 + 10LL * 1000000000LL))
            n++;
    CHECK(n == 4, "after 10 s the bucket holds 4, not 40");

    /* steps shorter than one interval accumulate (no progress lost) */
    {
        const int64_t s0 = t0 + 100LL * 1000000000LL;
        const int64_t step = 200000000LL;              /* 200 ms < 250 ms */

        memset(&lim, 0, sizeof(lim));
        for (int i = 0; i < 4; i++)
            CHECK(nodus_witness_light_block_admit(&lim, s0), "drain");
        CHECK(!nodus_witness_light_block_admit(&lim, s0 + step),
              "200 ms: not yet a token");
        CHECK(nodus_witness_light_block_admit(&lim, s0 + 2 * step),
              "400 ms: one token (250 ms passed)");
        CHECK(!nodus_witness_light_block_admit(&lim, s0 + 2 * step),
              "400 ms: only one");
        /* only 200 ms since the last admission, but the second token was
         * due at 500 ms: a limiter that restarted its clock at each
         * admission would refuse here */
        CHECK(nodus_witness_light_block_admit(&lim, s0 + 3 * step),
              "600 ms: the token due at 500 ms");
        CHECK(!nodus_witness_light_block_admit(&lim, s0 + 3 * step),
              "600 ms: only that one");
    }

    /* refused inputs */
    memset(&lim, 0, sizeof(lim));
    CHECK(!nodus_witness_light_block_admit(NULL, t0), "NULL refused");
    CHECK(!nodus_witness_light_block_admit(&lim, -1), "negative now refused");
    CHECK(!nodus_witness_light_block_admit(&lim, INT64_MAX),
          "an unrepresentable now refused");
    CHECK(lim.tat_ns == 0, "refused inputs change nothing");
    return 0;
}

/* ══ t_decoder — hand-built replies ══════════════════════════════════ */

/* R_VALID, not R_OK: <unistd.h> defines R_OK (access(2)) */
enum { R_VALID, R_H0, R_NO_H, R_NO_LB, R_DUP_H, R_H_TEXT, R_LB_TEXT,
       R_LB_EMPTY, R_LB_OVER, R_UNKNOWN_MAP };

static size_t build_reply(int mode, const uint8_t *lb, size_t lb_len,
                          uint8_t *out, size_t cap)
{
    cbor_encoder_t e;
    size_t         n = 2;

    if (mode == R_NO_H || mode == R_NO_LB) n = 1;
    if (mode == R_DUP_H || mode == R_UNKNOWN_MAP) n = 3;
    cbor_encoder_init(&e, out, cap);
    cbor_encode_map(&e, 4);
    cbor_encode_cstr(&e, "t"); cbor_encode_uint(&e, 3);
    cbor_encode_cstr(&e, "y"); cbor_encode_cstr(&e, "r");
    cbor_encode_cstr(&e, "q"); cbor_encode_cstr(&e, "dnac_light_block");
    cbor_encode_cstr(&e, "r");
    cbor_encode_map(&e, n);
    if (mode == R_UNKNOWN_MAP) {
        cbor_encode_cstr(&e, "zz");
        cbor_encode_map(&e, 1);
        cbor_encode_cstr(&e, "k"); cbor_encode_uint(&e, 1);
    }
    if (mode != R_NO_H) {
        cbor_encode_cstr(&e, "h");
        if (mode == R_H_TEXT) cbor_encode_cstr(&e, "5");
        else cbor_encode_uint(&e, mode == R_H0 ? 0 : 5);
    }
    if (mode == R_DUP_H) {
        cbor_encode_cstr(&e, "h"); cbor_encode_uint(&e, 5);
    }
    if (mode != R_NO_LB) {   /* R_DUP_H: h, h, lb — three whole pairs */
        cbor_encode_cstr(&e, "lb");
        if (mode == R_LB_TEXT) cbor_encode_cstr(&e, "x");
        else if (mode == R_LB_EMPTY) cbor_encode_bstr(&e, lb, 0);
        else cbor_encode_bstr(&e, lb, lb_len);
    }
    return cbor_encoder_len(&e);
}

static int t_decoder(void)
{
    uint8_t        lb[16];
    uint8_t        frame[256];
    uint8_t        req[512];
    size_t         len, req_len = 0;
    uint64_t       h = 0;
    const uint8_t *out = NULL;
    size_t         out_len = 0;
    uint8_t       *big = NULL, *bigf = NULL;

    memset(lb, 0xAB, sizeof(lb));

    /* the control */
    len = build_reply(R_VALID, lb, sizeof(lb), frame, sizeof(frame));
    CHECK(len > 0, "control encodes");
    CHECK(nodus_dnac_light_block_decode(frame, len, &h, &out, &out_len) == 0,
          "a valid reply decodes");
    CHECK(h == 5 && out_len == sizeof(lb) && memcmp(out, lb, sizeof(lb)) == 0,
          "fields as sent");
    CHECK(out >= frame && out + out_len <= frame + len,
          "lb points into the reply");

    /* every truncation is refused */
    for (size_t cut = 0; cut < len; cut++)
        CHECK(nodus_dnac_light_block_decode(frame, cut, &h, &out, &out_len)
                  != 0 && out == NULL && h == 0, "a truncated reply is refused");

    len = build_reply(R_UNKNOWN_MAP, lb, sizeof(lb), frame, sizeof(frame));
    CHECK(nodus_dnac_light_block_decode(frame, len, &h, &out, &out_len) == 0 &&
          h == 5, "an unknown key carrying a map is skipped");

    {
        static const int bad[] = { R_H0, R_NO_H, R_NO_LB, R_DUP_H, R_H_TEXT,
                                   R_LB_TEXT, R_LB_EMPTY };
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            len = build_reply(bad[i], lb, sizeof(lb), frame, sizeof(frame));
            CHECK(len > 0, "hostile reply encodes");
            CHECK(nodus_dnac_light_block_decode(frame, len, &h, &out,
                                                &out_len) != 0 &&
                  out == NULL && out_len == 0 && h == 0,
                  "a hostile reply is refused");
        }
    }

    /* an lb one byte above the ceiling */
    big  = calloc(1, (size_t)NODUS_DNAC_LIGHT_BLOCK_MAX_BYTES + 1u);
    bigf = malloc((size_t)NODUS_DNAC_LIGHT_BLOCK_MAX_BYTES + 256u);
    CHECK(big != NULL && bigf != NULL, "allocations");
    len = build_reply(R_LB_OVER, big,
                      (size_t)NODUS_DNAC_LIGHT_BLOCK_MAX_BYTES + 1u, bigf,
                      (size_t)NODUS_DNAC_LIGHT_BLOCK_MAX_BYTES + 256u);
    CHECK(len > NODUS_DNAC_LIGHT_BLOCK_MAX_BYTES, "oversize reply encodes");
    CHECK(nodus_dnac_light_block_decode(bigf, len, &h, &out, &out_len) != 0,
          "lb above the ceiling is refused");
    /* exactly the ceiling decodes */
    len = build_reply(R_LB_OVER, big, (size_t)NODUS_DNAC_LIGHT_BLOCK_MAX_BYTES,
                      bigf, (size_t)NODUS_DNAC_LIGHT_BLOCK_MAX_BYTES + 256u);
    CHECK(nodus_dnac_light_block_decode(bigf, len, &h, &out, &out_len) == 0 &&
          out_len == NODUS_DNAC_LIGHT_BLOCK_MAX_BYTES,
          "lb at the ceiling decodes");
    free(big);
    free(bigf);

    /* NULL arguments */
    len = build_reply(R_VALID, lb, sizeof(lb), frame, sizeof(frame));
    CHECK(nodus_dnac_light_block_decode(NULL, len, &h, &out, &out_len) != 0 &&
          nodus_dnac_light_block_decode(frame, len, NULL, &out, &out_len) != 0,
          "NULL refused");

    /* the request encoder */
    CHECK(nodus_dnac_light_block_request_encode(1, TOKEN, 42, req,
                                                sizeof(req), &req_len) == 0 &&
          req_len > 0, "request encodes");
    CHECK(nodus_dnac_light_block_request_encode(1, TOKEN, 42, req, 8,
                                                &req_len) != 0 &&
          req_len == 0, "request encoder refuses a small buffer");
    return 0;
}

/* ══ t_provider_pin ══════════════════════════════════════════════════ */

static const uint8_t CHAIN[32] = { 1, 2, 3, 4, 5, 6, 7, 8 };

static int t_provider_pin(void)
{
    nodus_client_t         *c = calloc(1, sizeof(*c));
    nodus_light_provider_t  p;
    cmt_light_provider_t    t;
    nodus_key_t             pins[1];
    const uint8_t          *cid = NULL;
    size_t                  cid_len = 0;
    cmt_light_block_buf_t  *buf = cmt_light_block_buf_new();
    cmt_light_provider_error_t err;
    uint8_t                 long_id[CMT_MAX_CHAIN_ID_LEN + 1];

    CHECK(c != NULL && buf != NULL, "allocations");
    memset(pins, 0x11, sizeof(pins));
    memset(long_id, 0x22, sizeof(long_id));

    /* no pin at all */
    c->config.pinned_server_fps      = NULL;
    c->config.pinned_server_fp_count = 0;
    CHECK(nodus_light_provider_init(&p, c, CHAIN, sizeof(CHAIN),
                                    CMT_BLOCK_PROTOCOL, &t) == CMT_REJECT,
          "an unpinned client is refused");
    CHECK(t.light_block == NULL && t.ctx == NULL && p.client == NULL,
          "a refused init leaves nothing bound");
    /* a count without a list */
    c->config.pinned_server_fp_count = 1;
    CHECK(nodus_light_provider_init(&p, c, CHAIN, sizeof(CHAIN),
                                    CMT_BLOCK_PROTOCOL, &t) == CMT_REJECT,
          "count without a list is refused");
    /* a list with count 0 */
    c->config.pinned_server_fps      = pins;
    c->config.pinned_server_fp_count = 0;
    CHECK(nodus_light_provider_init(&p, c, CHAIN, sizeof(CHAIN),
                                    CMT_BLOCK_PROTOCOL, &t) == CMT_REJECT,
          "list with count 0 is refused");
    CHECK(!nodus_light_provider_config_pinned(&c->config) &&
          !nodus_light_provider_config_pinned(NULL), "pinned predicate");

    /* pinned */
    c->config.pinned_server_fp_count = 1;
    CHECK(nodus_light_provider_config_pinned(&c->config), "pinned");
    CHECK(nodus_light_provider_init(&p, c, CHAIN, 0, CMT_BLOCK_PROTOCOL, &t)
              == CMT_REJECT, "empty chain id refused");
    CHECK(nodus_light_provider_init(&p, c, long_id, sizeof(long_id),
                                    CMT_BLOCK_PROTOCOL, &t) == CMT_REJECT,
          "chain id above MaxChainIDLen refused");
    CHECK(nodus_light_provider_init(&p, c, CHAIN, sizeof(CHAIN),
                                    CMT_BLOCK_PROTOCOL, &t) == CMT_OK,
          "a pinned client is accepted");
    CHECK(t.ctx == &p && t.chain_id && t.light_block && t.report_evidence,
          "every row bound");
    CHECK(t.chain_id(t.ctx, &cid, &cid_len) == CMT_OK &&
          cid_len == sizeof(CHAIN) && memcmp(cid, CHAIN, sizeof(CHAIN)) == 0,
          "chain_id answers the configured bytes");
    CHECK(nodus_light_provider_init(NULL, c, CHAIN, sizeof(CHAIN),
                                    CMT_BLOCK_PROTOCOL, &t) == CMT_FAULT &&
          nodus_light_provider_init(&p, NULL, CHAIN, sizeof(CHAIN),
                                    CMT_BLOCK_PROTOCOL, &t) == CMT_FAULT,
          "NULL is CMT_FAULT");

    /* the pin removed after init: the call refuses */
    CHECK(nodus_light_provider_init(&p, c, CHAIN, sizeof(CHAIN),
                                    CMT_BLOCK_PROTOCOL, &t) == CMT_OK,
          "re-init");
    c->config.pinned_server_fps = NULL;
    CHECK(t.light_block(t.ctx, 1, buf, &err) == CMT_FAULT &&
          err.code == CMT_LIGHT_PROVIDER_ERR_NONE,
          "an unpinned client at call time is CMT_FAULT");

    cmt_light_block_buf_free(buf);
    free(c);
    return 0;
}

/* ══ t_provider_errors ═══════════════════════════════════════════════ */

static int t_provider_errors(void)
{
    static const struct {
        int rc, server_err, want_ret, want_code;
    } rows[] = {
        { 0, 0, CMT_OK, CMT_LIGHT_PROVIDER_ERR_NONE },
        { NODUS_ERR_NOT_FOUND, NODUS_ERR_NOT_FOUND, CMT_REJECT,
          CMT_LIGHT_PROVIDER_ERR_LIGHT_BLOCK_NOT_FOUND },
        { NODUS_ERR_HEIGHT_TOO_HIGH, NODUS_ERR_HEIGHT_TOO_HIGH, CMT_REJECT,
          CMT_LIGHT_PROVIDER_ERR_HEIGHT_TOO_HIGH },
        { NODUS_ERR_INTERNAL_ERROR, NODUS_ERR_INTERNAL_ERROR, CMT_REJECT,
          CMT_LIGHT_PROVIDER_ERR_NONE },
        /* a busy node (the node-wide limiter): the benign class, so the
         * light client keeps the provider (BUGS.md Z-45; header DEVIATION) */
        { NODUS_ERR_RATE_LIMITED, NODUS_ERR_RATE_LIMITED, CMT_REJECT,
          CMT_LIGHT_PROVIDER_ERR_NO_RESPONSE },
        /* the node ANSWERED protocol error (e.g. an older node without
         * the method): unnamed, not a bad block */
        { NODUS_ERR_PROTOCOL_ERROR, NODUS_ERR_PROTOCOL_ERROR, CMT_REJECT,
          CMT_LIGHT_PROVIDER_ERR_NONE },
        { NODUS_ERR_TIMEOUT, 0, CMT_REJECT,
          CMT_LIGHT_PROVIDER_ERR_NO_RESPONSE },
        { -1, 0, CMT_REJECT, CMT_LIGHT_PROVIDER_ERR_NO_RESPONSE },
        /* the reply was refused HERE: a bad light block */
        { NODUS_ERR_PROTOCOL_ERROR, 0, CMT_REJECT,
          CMT_LIGHT_PROVIDER_ERR_BAD_LIGHT_BLOCK },
    };
    nodus_client_t            *c = calloc(1, sizeof(*c));
    nodus_light_provider_t     p;
    cmt_light_provider_t       t;
    nodus_key_t                pins[1];
    cmt_light_block_buf_t     *buf = cmt_light_block_buf_new();
    cmt_light_provider_error_t err;
    cmt_pb_evidence_t         *ev = calloc(1, sizeof(*ev));

    CHECK(c != NULL && buf != NULL && ev != NULL, "allocations");
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        memset(&err, 0x7F, sizeof(err));
        CHECK(nodus_light_provider_map_error(rows[i].rc, rows[i].server_err,
                                             &err) == rows[i].want_ret,
              "map: return");
        CHECK(err.code == rows[i].want_code, "map: code");
        CHECK(err.reason == (rows[i].want_code ==
                                     CMT_LIGHT_PROVIDER_ERR_BAD_LIGHT_BLOCK
                                 ? CMT_REJECT : CMT_OK),
              "map: reason only on BAD_LIGHT_BLOCK");
    }
    CHECK(nodus_light_provider_map_error(NODUS_ERR_TIMEOUT, 0, NULL)
              == CMT_REJECT, "map: NULL err allowed");

    /* the REAL call on a pinned client that is not connected */
    memset(pins, 0x33, sizeof(pins));
    c->config.pinned_server_fps      = pins;
    c->config.pinned_server_fp_count = 1;
    c->state = NODUS_CLIENT_DISCONNECTED;
    CHECK(nodus_light_provider_init(&p, c, CHAIN, sizeof(CHAIN),
                                    CMT_BLOCK_PROTOCOL, &t) == CMT_OK,
          "pinned provider");
    CHECK(t.light_block(t.ctx, 3, buf, &err) == CMT_REJECT &&
          err.code == CMT_LIGHT_PROVIDER_ERR_NO_RESPONSE,
          "a client that is not connected answers NO_RESPONSE");
    CHECK(buf->lb.signed_header == NULL && buf->lb.validator_set == NULL,
          "nothing decoded on a refusal");
    CHECK(t.light_block(t.ctx, -1, buf, &err) == CMT_FAULT &&
          err.code == CMT_LIGHT_PROVIDER_ERR_NONE,
          "a negative height is CMT_FAULT");
    CHECK(t.light_block(t.ctx, 3, NULL, &err) == CMT_FAULT, "NULL out");

    /* report_evidence: local record only */
    ev->has_duplicate_vote_evidence = true;
    CHECK(t.report_evidence(t.ctx, ev) == CMT_OK && p.evidence_recorded == 1,
          "evidence recorded locally");
    CHECK(t.report_evidence(t.ctx, ev) == CMT_OK && p.evidence_recorded == 2,
          "and counted");
    CHECK(t.report_evidence(t.ctx, NULL) == CMT_FAULT &&
          p.evidence_recorded == 2, "NULL evidence is CMT_FAULT");

    free(ev);
    cmt_light_block_buf_free(buf);
    free(c);
    return 0;
}

int main(void)
{
    static const struct {
        const char *name;
        int (*fn)(void);
    } cases[] = {
        { "server",          t_server },
        { "kept",            t_kept },
        { "client_net",      t_client_net },
        { "limiter",        t_limiter },
        { "decoder",         t_decoder },
        { "provider_pin",    t_provider_pin },
        { "provider_errors", t_provider_errors },
    };
    size_t i, failed = 0, ncases = sizeof(cases) / sizeof(cases[0]);

    if (make_keys() != 0) {
        fprintf(stderr, "test_light_block_rpc: key generation failed\n");
        return 1;
    }
    for (i = 0; i < ncases; i++) {
        int rc = cases[i].fn();
        fprintf(stderr, "%-24s %s\n", cases[i].name, rc == 0 ? "ok" : "FAIL");
        if (rc != 0) failed++;
    }
    fprintf(stderr, "test_light_block_rpc: %zu/%zu cases passed, %d checks\n",
            ncases - failed, ncases, g_checks);
    return failed ? 1 : 0;
}
