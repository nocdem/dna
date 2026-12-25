/**
 * @file test_fetch_dial.c
 * @brief Light storage node, package 5 step 2 — T7 of the plan on REAL 4004
 *        hosts: the fetch client (storage/nodus_seg_fetch.h) with the REAL
 *        adapter (storage/nodus_seg_fetch_p2p.h) over a real host, on a real
 *        segment build of generated blocks, dialling holders from their SIGNED
 *        address records, asking validators for a missing record over channel
 *        0x74, and the host's budget of 8 places and its idle close.
 *        Plan docs/plans/approved/2026-12-23-light-storage-node.md §5.4, §5.7,
 *        §6.3, §10 T7.
 *
 * ── THE WORLD ──────────────────────────────────────────────────────────────
 * Up to 16 REAL hosts (real ML-DSA-87 / ML-KEM-1024 keys, real worker threads,
 * real loopback sockets), each on its OWN address 127.0.0.x with the test-only
 * dial source; allow_duplicate_ip is OFF everywhere (the production setting);
 * only addr_book_strict is off. PEX is ON (the address book exists only with
 * PEX) but its ensure period is set to an hour on every host, so no host
 * dials or asks for addresses by PEX: a connection to a holder exists only
 * because the adapter dialled it, and a record reaches the fetching side only
 * through channel 0x74 or the test's own add_signed call.
 *   N[0]      M  the fetching side: host with the eligibility rows (validators
 *                PINNED, holders MEMBER), the "is a member" row, budget of 8
 *                holder places, channel 0x74 with events, the real adapter and
 *                the real fetch client bound to a real build.
 *   N[1..4]   V  validators (M dials them): channel 0x74 service, address book
 *                the test fills, 0x73 answers from the fixture.
 *   N[5..13]  H  holders H1 … H9: 0x73 answers from the fixture.
 *   N[15]     Z  an identity only (signs a forged record).
 * The serving behaviour of each node (good, refuse, alternate good / refuse,
 * silent) is the test's. The blocks are NH generated heights (parts, Merkle
 * proofs, headers that hash to the block ids the build's hash source gives),
 * answered in the real 0x73 encoding; the build never completes (the
 * fixture is NH heights of a segment of P), which is not what is proven.
 * Time is the monotonic clock of the host; a message waits for the 100 ms
 * flush throttle before it is written, so a request costs about 0.2 s: every
 * wait is a BOUNDED loop (a bound in milliseconds) whose expiry FAILS the
 * case and is a condition, never a sleep.
 *
 * ── THE CASES (each: what it proves — break — how it can pass falsely) ─────
 *  dial       A holder that is not connected and whose signed record is in the
 *             book is dialled by the adapter (the host's place count 1, the
 *             adapter's dial counter 1) and serves; no record is asked for.
 *             Break: nodus_seg_fetch_p2p.c dial: `return NODUS_SEG_FETCH_DIAL_
 *             NO_ADDRESS;` as the first statement → never served. Falsely: a
 *             connection made another way (the hour-long PEX period and the
 *             counters exclude it).
 *  prev       The same for a holder only in set(H − E). Break: nodus_seg_fetch.c
 *             build_list: loop `pass < 1`. Falsely: a holder in both sets.
 *  notfound   The record is missing: the validator asked FIRST answers "not
 *             found", the one asked SECOND has it; the record is taken, the
 *             holder dialled and served; the first question goes to the first
 *             eligible peer (the lookup counter starts at 0), the second to the
 *             second, at once. Break: nodus_seg_fetch_p2p.c on_event: replace
 *             `if (!e->waiting || strcmp(ev->peer_id, e->cur) != 0) return;` by
 *             `return;` → the second is asked only after 2 500 ms (the case then
 *             fails its 1 000 ms check).
 *  silent     The validator asked first says nothing (its host is not polled):
 *             the second is asked NODUS_SEG_FETCH_P2P_ASK_MS (2 500 ms) later,
 *             not before (within 600 ms after), and delivers. Break: set
 *             NODUS_SEG_FETCH_P2P_ASK_MS to 700 (the case has the number
 *             itself). Falsely: the silent host answers when polled again (it
 *             is not polled during the case).
 *  none       None of the four has the record: four questions to four DIFFERENT
 *             peers, nobody dialled, the fetch goes on with the other peers
 *             (they answer good / refuse alternately; requests keep leaving), and
 *             after the client's wait (10 s + 30 s) a SECOND lookup asks again,
 *             starting at another peer than the first (the start moves by one).
 *             Break: nodus_seg_fetch_p2p.c ask_record: `e->start = 0;`.
 *  dead       The record in the book names a dead address (port 1); a NEWER record
 *             (sequence number 2, the right port) is held by the validators: the
 *             dial fails, the record is asked for, the newer one is taken
 *             (sequence 2 in the book) and the holder is reached.
 *             Break: nodus_seg_fetch_p2p.c dial: answer NO_ADDRESS when the record's
 *             sequence number is above 1 (the newer record is never used).
 *  nokey      A record that arrives before the member's key is known is refused by
 *             the book (CMT_P2P_AB_ERR_NOT_BONDED) and not used (the holder is not
 *             dialled while it is refused); after the key is there the next lookup
 *             brings it and the holder is reached. Break: nodus_seg_fetch_p2p.c
 *             on_event: accept on `ev->found` alone (drop the record_result test)
 *             → the lookup ends after the first refused answer (the case then
 *             fails at "four answers").
 *  wrongkey   A record for the holder signed with ANOTHER key is refused by the book
 *             (it never appears) and the holder is never dialled.
 *  badsig     A record signed with ANOTHER key arrives from the peer asked first
 *             (the test hands it to M's real book and the adapter the event the
 *             host reports, the signature check queued): while it is being checked
 *             nobody else is asked; the check fails, the second validator is
 *             asked then (not after 2 500 ms), has the good record, and the holder
 *             is reached. Break: nodus_seg_fetch_p2p.c on_event: `e->verifying =
 *             true;` → `e->used = 0;` (the lookup ends with the bad record: the
 *             second question comes with the next lookup, 40 s later). Falsely:
 *             the event is made by the test; the host's own path to it is
 *             test_p2p_reach's S16.
 *  unsigned   An unsigned address of the holder in the book (not a member: accepted
 *             by the book; a member: refused as UNSIGNED_BONDED) is never dialled.
 *             No one-line break expresses "use the unsigned entry"; the control
 *             is the has_address check: the unsigned entry IS in the book while
 *             no dial leaves.
 *  idle       An idle fetch connection is closed by the host (the budget's idle time
 *             is 12 s here, above the client's 10 s wait for a dial, as the plan's
 *             60 s are) and is dialled again when the holder is needed: two
 *             connections to the holder in all, served again after the second.
 *             Break: nodus_p2p_host.c holders_tick: `now - h->holders[i].last_ns <
 *             h->budget.holder_idle_ns` → `1 ||` (never closed): the case fails at
 *             the closing check.
 *  eight      Nine holders with records, eight places: eight are dialled and
 *             connected, the ninth is NOT dialled and its record is NOT asked for
 *             (no question at all while the places are full), and it is dialled
 *             and served once a place is free (one of the eight goes away).
 *             Two limits of 8 hold this, the client's count and the host's
 *             places, so no single line breaks it: the client's is broken in
 *             test_seg_fetch (eight), the host's in the next case.
 *  places     The host has two places, fewer than the client's eight: with three
 *             holders two are connected, the third is not dialled and its record is
 *             NOT asked for (a full host is no wrong address); it is dialled and
 *             served once a place is free. Break: nodus_seg_fetch_p2p.c dial: map
 *             NODUS_P2P_HOLDER_FULL to CANNOT → the record is asked for.
 *  nextseg    The next segment (a new build, the same client) uses the connection
 *             of the one before: one connection to the holder in all, one place,
 *             served again. No single line of the client breaks it: whether a
 *             holder is connected is asked of the host each time. The control is
 *             `idle`, where the closed connection does bring a second dial and
 *             the same two counters show 2.
 *
 * ── PARAMETERS ─────────────────────────────────────────────────────────────
 * Release or ASan/UBSan build; no compile flag; no environment. Short-epoch builds
 * are not different (no epoch here). allow_duplicate_ip off, addr_book_strict off,
 * PEX on with an hour's period, holder places 8, idle 60 s (12 s in `idle`), the
 * random wait before a holder dial as in production (below 3 s),
 * outbound peers 30 (M holds 4 validators + 8 holders). Ports: kernel-chosen on
 * 127.0.0.x. Run time: the waits are the fetch client's own (10 s dial bound, 30 s
 * retry); the longest cases (notfound, none, nokey) take about a minute each.
 *
 * With case names as arguments only those run; without one all run in one
 * process, one after the other (about 7 minutes; each case has its own build
 * directory name, so they can). ctest has one test per case, test_fetch_dial_<case>
 * (CMakeLists.txt; the list there is the table in main), which may run side by
 * side: the ports are the kernel's.
 *
 * ── WHAT IT LEAVES BEHIND ──────────────────────────────────────────────────
 * /tmp/test_fetch_dial_XXXXXX with one directory per host and one per build; removed
 * at the end (the removal is a CHECK), kept (path logged) on failure.
 *
 * ── HOW IT CAN PASS FALSELY ────────────────────────────────────────────────
 *  · Distinct source addresses are loopback addresses of one machine; no NAT.
 *  · The serving side is the test's own function over the same fixture; the
 *    client's COMPLETE event and the publish are test_storage_segment's.
 *  · "No question" and "no dial" are read from the adapter's counters and the
 *    hosts' connection sets; a bug that dials through another path would show as
 *    a connection without a counted dial (checked in `dial` and `eight`).
 *  · Timing checks have slack of 600 ms for the pass granularity (about 16 ms per
 *    pass with 16 hosts) and the flush throttle.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "net/nodus_p2p_host.h"
#include "net/nodus_p2p_reach.h"
#include "storage/nodus_seg_fetch.h"
#include "storage/nodus_seg_fetch_p2p.h"
#include "witness/nodus_witness_storage_fetch.h"
#include "witness/nodus_witness_storage_probe.h"
#include "witness/nodus_witness_storage_segment.h"

#include "dnac/cmt_block.h"
#include "dnac/cmt_p2p_addrbook.h"
#include "dnac/cmt_p2p_peer.h"
#include "dnac/cmt_p2p_pex.h"
#include "dnac/cmt_part_set.h"
#include "dnac/cmt_pb.h"
#include "crypto/nodus_sign.h"
#include "crypto/hash/qgp_sha3.h"
#include "crypto/sign/qgp_dilithium.h"
#include "crypto/enc/qgp_mlkem.h"
#include "crypto/utils/qgp_log.h"

#include <dirent.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define LOG_TAG "TEST_FETCH_DIAL"

#define NN        16
#define IDX_M     0
#define IDX_V1    1
#define N_VAL     4
#define IDX_H1    5            /* H1 … H9 = 5 … 13 */
#define IDX_Z     15
#define CH_STFETCH 0x73
#define NH        400u

static int g_checks = 0;

#define CHECK(cond, msg) do {                                              \
    if (!(cond)) {                                                         \
        QGP_LOG_ERROR(LOG_TAG, "CHECK failed at %s:%d: %s", __FILE__,      \
                      __LINE__, (msg));                                    \
        rc = 1;                                                            \
        goto out;                                                          \
    }                                                                      \
    g_checks++;                                                            \
} while (0)

/* ══ the generated blocks (as test_seg_fetch.c) ═══════════════════════════ */

static const uint8_t SEG_CHAIN[32] = {
    'f','e','t','c','h','-','d','i','a','l','-','c','h','a','i','n',
    't','e','s','t','-','0','0','0','0','0','0','0','0','0','0','1'
};

static uint8_t g_v2[NH + 2][64];
static uint8_t g_data[NH + 1][200];
static size_t  g_data_len[NH + 1];
static uint8_t g_hdr[NH + 2][NODUS_SEG_HEADER_MAX];
static size_t  g_hdr_len[NH + 2];
static uint8_t g_proof[NH + 1][NODUS_STPROBE_PROOF_MAX];
static size_t  g_proof_len[NH + 1];

static void fill(uint8_t *p, size_t n, uint8_t seed)
{
    size_t i;

    for (i = 0; i < n; i++) {
        p[i] = (uint8_t)(seed + i * 7u);
    }
}

static int fixture_build(void)
{
    cmt_part_t parts[2];
    const char seed[] = "fetch-dial-fixture-block-0";
    uint64_t h;

    if (qgp_sha3_512((const uint8_t *)seed, sizeof(seed), g_v2[1]) != 0) {
        return -1;
    }
    for (h = 1; h <= NH; h++) {
        cmt_part_set_t ps;
        cmt_part_set_header_t psh;
        cmt_pb_header_t hd;
        size_t j;

        g_data_len[h] = 120u + (size_t)(h % 50u);
        for (j = 0; j < g_data_len[h]; j++) {
            g_data[h][j] = (uint8_t)(h * 31u + j * 7u);
        }
        if (cmt_new_part_set_from_data(g_data[h], g_data_len[h],
                                       CMT_BLOCK_PART_SIZE_BYTES, parts, 2, &ps) != CMT_OK ||
            cmt_part_set_header(&ps, &psh) != CMT_OK || ps.total != 1 ||
            cmt_pb_proof_marshal(&parts[0].proof, g_proof[h], sizeof(g_proof[h]),
                                 &g_proof_len[h]) != CMT_OK) {
            return -1;
        }
        cmt_pb_header_init(&hd);
        hd.version.block = CMT_BLOCK_PROTOCOL;
        memcpy(hd.chain_id, SEG_CHAIN, 32);
        hd.chain_id_len = 32;
        hd.height = (int64_t)h + 1;
        hd.time.seconds = 1700000000 + (int64_t)h + 1;
        hd.time.nanos = 0;
        memcpy(hd.last_block_id.hash, g_v2[h], 64);
        hd.last_block_id.hash_len = 64;
        hd.last_block_id.part_set_header = psh;
        fill(hd.last_commit_hash, 64, 1);      hd.last_commit_hash_len = 64;
        fill(hd.data_hash, 64, 2);             hd.data_hash_len = 64;
        fill(hd.validators_hash, 64, 3);       hd.validators_hash_len = 64;
        fill(hd.next_validators_hash, 64, 4);  hd.next_validators_hash_len = 64;
        fill(hd.consensus_hash, 64, 5);        hd.consensus_hash_len = 64;
        fill(hd.app_hash, 64, 6);              hd.app_hash_len = 64;
        fill(hd.last_results_hash, 64, 7);     hd.last_results_hash_len = 64;
        fill(hd.evidence_hash, 64, 8);         hd.evidence_hash_len = 64;
        fill(hd.proposer_address, 32, 9);      hd.proposer_address_len = 32;
        if (cmt_header_hash(&hd, g_v2[h + 1]) != CMT_OK ||
            cmt_pb_header_marshal(&hd, g_hdr[h + 1], sizeof(g_hdr[h + 1]),
                                  &g_hdr_len[h + 1]) != CMT_OK) {
            return -1;
        }
    }
    return 0;
}

static int arr_hash_at(void *ctx, uint64_t h, uint8_t out[64])
{
    (void)ctx;
    if (h < 1 || h > NH + 1) {
        return 1;
    }
    memcpy(out, g_v2[h], 64);
    return 0;
}

static int build_answer(const nodus_stfetch_req_t *rq_, const uint8_t rq[64],
                        uint8_t *out, size_t cap, size_t *len)
{
    int with_hdr = rq_->cont == NODUS_STFETCH_CONT_FIRST;

    if (rq_->h < 1 || rq_->h > NH || rq_->part != 0) {
        return -1;
    }
    return nodus_stfetch_ans_encode(rq, with_hdr ? g_hdr[rq_->h + 1] : NULL,
                                    with_hdr ? g_hdr_len[rq_->h + 1] : 0,
                                    g_data[rq_->h], g_data_len[rq_->h], g_proof[rq_->h],
                                    g_proof_len[rq_->h], out, cap, len);
}

/* ══ the hosts ═════════════════════════════════════════════════════════════ */

typedef enum { BEH_GOOD = 0, BEH_REFUSE, BEH_ALT, BEH_SILENT } beh_t;

typedef struct {
    nodus_identity_t id;
    nodus_p2p_host_t h;
    char             dir[256];
    char             sid[CMT_P2P_ID_CAP];
    char             ipstr[24];
    cmt_p2p_ip_t     ip;
    uint8_t          fp[64];
    uint16_t         port;
    bool             built;
} node_t;

static node_t N[NN];
static int    g_idx[NN];
static int    g_dirs;

static int    g_class[NN];             /* CMT_P2P_PEER_CLASS_*                */
static bool   g_member[NN];            /* the book's "is a member" row        */
static bool   g_key[NN];               /* bonded_pubkey answers               */
static beh_t  g_beh[NN];               /* the 0x73 serving behaviour          */
static unsigned g_req[NN];             /* 0x73 requests received              */
static unsigned g_served[NN];          /* answered with a piece               */
static bool   g_frozen[NN];            /* not polled: says nothing            */
static unsigned g_conn[NN];            /* times M saw this peer connect       */
static bool   g_was[NN];
static bool   g_dead;

static int idx_of(const char *id)
{
    int i;

    for (i = 0; i < NN; i++) {
        if (N[i].sid[0] != '\0' && strcmp(N[i].sid, id) == 0) {
            return i;
        }
    }
    return -1;
}

static int pol_class(void *ctx, const char *id)
{
    int i = idx_of(id);

    (void)ctx;
    return i >= 0 ? g_class[i] : CMT_P2P_PEER_CLASS_NONE;
}

static bool pol_is_member(void *ctx, const char *id)
{
    int i = idx_of(id);

    (void)ctx;
    return i >= 0 && g_member[i];
}

/* The reachability service's "member": M is one, so it is given the signed
 * records it asks for (a stranger is told "not found", test_p2p_reach S35). */
static bool reach_member(void *ctx, const char *id)
{
    (void)ctx;
    return idx_of(id) == IDX_M;
}

static int pol_bonded_count(void *ctx)
{
    int i, n = 0;

    (void)ctx;
    for (i = 0; i < NN; i++) {
        n += g_class[i] != CMT_P2P_PEER_CLASS_NONE ? 1 : 0;
    }
    return n;
}

static bool pol_bonded_pubkey(void *ctx, const char *id, uint8_t pk[QGP_DSA87_PUBLICKEYBYTES])
{
    int i = idx_of(id);

    (void)ctx;
    if (i < 0 || !g_key[i]) {
        return false;
    }
    memcpy(pk, N[i].id.pk.bytes, QGP_DSA87_PUBLICKEYBYTES);
    return true;
}

static int ident_make(nodus_identity_t *id, uint8_t dsa_seed, uint8_t kem_coin)
{
    uint8_t seed[32];
    uint8_t coins[QGP_MLKEM1024_COINS_BYTES];

    memset(id, 0, sizeof(*id));
    memset(seed, dsa_seed, sizeof(seed));
    if (qgp_dsa87_keypair_derand(id->pk.bytes, id->sk.bytes, seed) != 0 ||
        qgp_sha3_512(id->pk.bytes, NODUS_PK_BYTES, id->node_id.bytes) != 0) {
        return -1;
    }
    memset(coins, kem_coin, sizeof(coins));
    if (qgp_mlkem1024_keypair_derand(id->mlkem_pk, id->mlkem_sk, coins) != 0) {
        return -1;
    }
    id->has_mlkem = true;
    return 0;
}

static int64_t now_ms(void)
{
    return nodus_p2p_mono_ns(NULL) / 1000000;
}

/* the fetch client and the adapter (set up per case) */
static nodus_seg_fetch_t     *g_f;
static nodus_seg_fetch_p2p_t *g_ad;
static nodus_seg_build_t     *g_b;

/* an answer for M's client; a request for a serving node */
static void t_receive(void *ctx, cmt_p2p_peer_t *src, uint8_t ch_id, const uint8_t *msg,
                      size_t len)
{
    const int i = *(const int *)ctx;
    nodus_stfetch_req_t req;
    uint8_t rq[64], ans[NODUS_STFETCH_MSG_MAX];
    size_t al = 0;
    beh_t b;

    (void)ch_id;
    if (i == IDX_M) {
        nodus_seg_fetch_ev_t ev = NODUS_SEG_FETCH_EV_NONE;

        if (g_f != NULL) {
            (void)nodus_seg_fetch_on_message(g_f, cmt_p2p_peer_id(src), msg, len, now_ms(), &ev);
        }
        return;
    }
    if (nodus_stfetch_req_decode(msg, len, &req) != 0 || nodus_stfetch_req_id(&req, rq) != 0) {
        return;
    }
    g_req[i]++;
    b = g_beh[i];
    if (b == BEH_ALT) {
        b = (g_req[i] % 2) ? BEH_GOOD : BEH_REFUSE;
    }
    if (b == BEH_SILENT) {
        return;
    }
    if (b == BEH_REFUSE) {
        uint8_t ref[NODUS_STFETCH_REFUSAL_LEN];

        if (nodus_stfetch_ans_refusal(rq, NODUS_STFETCH_REF_NOT_HELD, ref) == 0) {
            (void)nodus_p2p_host_send(&N[i].h, cmt_p2p_peer_id(src), CH_STFETCH, ref, sizeof(ref));
        }
        return;
    }
    if (build_answer(&req, rq, ans, sizeof(ans), &al) == 0 &&
        nodus_p2p_host_send(&N[i].h, cmt_p2p_peer_id(src), CH_STFETCH, ans, al)) {
        g_served[i]++;
    }
}

static const cmt_p2p_ch_desc_t g_desc[1] = { {
    .id = CH_STFETCH,
    .priority = 1,
    .send_queue_capacity = 4,
    .recv_buffer_capacity = 0,
    .recv_message_capacity = (int)NODUS_STFETCH_MSG_MAX,
} };

static const cmt_p2p_ch_desc_t *t_channels(void *ctx, int *n)
{
    (void)ctx;
    *n = 1;
    return g_desc;
}

static void t_peer(void *ctx, cmt_p2p_peer_t *peer)
{
    (void)ctx;
    (void)peer;
}

static void t_remove(void *ctx, cmt_p2p_peer_t *peer, int reason)
{
    (void)ctx;
    (void)peer;
    (void)reason;
}

typedef struct {
    const char *ip;
    int64_t     holder_idle_ns;          /* M only; 0 = the plan's 60 s          */
} spec_t;

static int node_build(int i, const char *root, const uint8_t chain[32], const spec_t *s)
{
    static const uint8_t chans[1] = { CH_STFETCH };
    node_t *n = &N[i];
    nodus_p2p_host_params_t prm;
    nodus_p2p_reach_cfg_t rcfg;
    nodus_p2p_config_t cfg;
    cmt_p2p_reactor_t r;

    memset(n, 0, sizeof(*n));
    g_idx[i] = i;
    snprintf(n->dir, sizeof(n->dir), "%s/N%d", root, g_dirs++);
    snprintf(n->ipstr, sizeof(n->ipstr), "%s", s->ip);
    if (mkdir(n->dir, 0700) != 0 ||
        ident_make(&n->id, (uint8_t)(0x51 + i), (uint8_t)(0xa1 + i)) != 0 ||
        cmt_p2p_pubkey_to_id(n->id.pk.bytes, n->sid) != CMT_OK ||
        qgp_sha3_512(n->id.pk.bytes, NODUS_PK_BYTES, n->fp) != 0 ||
        !cmt_p2p_ip_parse(s->ip, strlen(s->ip), &n->ip)) {
        return -1;
    }
    if (i == IDX_Z) {
        return 0;                            /* an identity only */
    }
    nodus_p2p_config_default(&cfg);
    cfg.pex = true;                          /* the address book exists with PEX */
    cfg.addr_book_strict = false;            /* the only filter off */
    cfg.allow_duplicate_ip = false;          /* production */
    if (i == IDX_M) {
        cfg.max_num_outbound_peers = 30;     /* 4 validators + 8 holders and more */
    }
    memset(&r, 0, sizeof(r));
    r.name = "TESTFETCH";
    r.ctx = &g_idx[i];
    r.get_channels = t_channels;
    r.add_peer = t_peer;
    r.remove_peer = t_remove;
    r.receive = t_receive;
    memset(&prm, 0, sizeof(prm));
    prm.identity = &n->id;
    prm.chain_id = chain;
    prm.cfg = &cfg;
    prm.listen_ip = s->ip;
    prm.listen_port = 0;
    prm.external_ip = "";
    prm.data_path = n->dir;
    prm.seq_dir = n->dir;
    prm.open_listener = true;
    prm.channels = chans;
    prm.n_channels = 1;
    prm.reactors = &r;
    prm.n_reactors = 1;
    prm.reach_channel = true;
    prm.policy.bonded_pubkey = pol_bonded_pubkey;
    if (i == IDX_M) {
        prm.policy.peer_class = pol_class;
        prm.policy.is_member = pol_is_member;
        prm.policy.bonded_count = pol_bonded_count;
        prm.budget.holder_places = NODUS_P2P_BUDGET_HOLDER_PLACES;
        prm.budget.holder_idle_ns = s->holder_idle_ns != 0 ? s->holder_idle_ns
                                                           : NODUS_P2P_BUDGET_IDLE_NS;
        prm.budget.holder_jitter_ns = NODUS_P2P_BUDGET_HOLDER_JITTER_NS;
    }
    n->built = true;
    if (nodus_p2p_host_init(&n->h, &prm) != 0 ||
        nodus_p2p_host_set_dial_source(&n->h, s->ip) != 0) {
        return -1;
    }
    if (n->h.pex != NULL) {                  /* no dial and no question by PEX */
        cmt_p2p_pex_set_ensure_peers_period(n->h.pex, 3600LL * 1000 * 1000 * 1000);
    }
    memset(&rcfg, 0, sizeof(rcfg));
    rcfg.events = (i == IDX_M);
    rcfg.policy.is_member = reach_member;
    if (nodus_p2p_reach_enable(&n->h, &rcfg) != 0 || nodus_p2p_host_start(&n->h) != 0) {
        return -1;
    }
    n->port = nodus_p2p_host_listen_port(&n->h);
    return n->port != 0 ? 0 : -1;
}

static void free_all(void)
{
    int i;

    for (i = 0; i < NN; i++) {
        if (N[i].built) {
            nodus_p2p_host_free(&N[i].h);
            N[i].built = false;
        }
        N[i].sid[0] = '\0';
        g_class[i] = 0;
        g_member[i] = false;
        g_key[i] = false;
        g_beh[i] = BEH_GOOD;
        g_req[i] = 0;
        g_served[i] = 0;
        g_frozen[i] = false;
        g_conn[i] = 0;
        g_was[i] = false;
    }
    g_dead = false;
}

static void rmrf(const char *root)
{
    static const char *const names[] = { "nodus.addr_seq", "nodus.addr_seq.tmp",
                                         "p2p_addrbook.pb", "p2p_addrbook.pb.tmp" };
    char p[512];
    int i, k;

    for (i = 0; i < g_dirs; i++) {
        for (k = 0; k < 4; k++) {
            snprintf(p, sizeof(p), "%s/N%d/%s", root, i, names[k]);
            (void)unlink(p);
        }
        snprintf(p, sizeof(p), "%s/N%d", root, i);
        (void)rmdir(p);
    }
}

static void rm_flat(const char *path)
{
    DIR *d = opendir(path);
    struct dirent *e;

    if (d != NULL) {
        while ((e = readdir(d)) != NULL) {
            char p[1024];

            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) {
                continue;
            }
            snprintf(p, sizeof(p), "%s/%s", path, e->d_name);
            if (unlink(p) != 0) {
                rm_flat(p);
            }
        }
        closedir(d);
    }
    (void)rmdir(path);
}

/* ══ records ═══════════════════════════════════════════════════════════════ */

/* The signed ADDR record naming `who` at its own IP and `port`, signed by
 * `signer`'s key (the same node for a good record, another one for a forged
 * one). */
static int make_record(const uint8_t chain[32], int who, int signer, uint16_t port,
                       uint64_t seq, uint8_t rec[CMT_P2P_ADDR_REC_SIZE])
{
    nodus_sig_t sig;

    if (cmt_p2p_addr_rec_payload(chain, N[who].fp, &N[who].ip, port, seq, rec) != CMT_OK ||
        nodus_sign_witness_addr(&sig, rec, CMT_P2P_ADDR_REC_PAYLOAD_SIZE,
                                &N[signer].id.sk) != 0) {
        return -1;
    }
    memcpy(rec + CMT_P2P_ADDR_REC_PAYLOAD_SIZE, sig.bytes, CMT_P2P_ADDR_REC_SIG_SIZE);
    return 0;
}

static cmt_p2p_netaddr_t addr_of(int i)
{
    cmt_p2p_netaddr_t na;

    memset(&na, 0, sizeof(na));
    (void)cmt_p2p_netaddr_new(N[i].sid, &N[i].ip, N[i].port, &na);
    return na;
}

/* Put the record of `who` into the book of `target`; the add result. */
static int put_record(const uint8_t chain[32], int target, int who, int signer,
                      uint16_t port, uint64_t seq)
{
    static uint8_t rec[CMT_P2P_ADDR_REC_SIZE];
    cmt_p2p_netaddr_t src = addr_of(who);

    if (make_record(chain, who, signer, port, seq, rec) != 0) {
        return -1;
    }
    return cmt_p2p_addrbook_add_signed(N[target].h.book, NULL, &src, rec,
                                       CMT_P2P_ADDR_REC_SIZE, NULL);
}

static uint64_t book_seq(int target, int who)
{
    uint64_t seq = 0;

    return cmt_p2p_addrbook_record(N[target].h.book, N[who].sid, &seq) != NULL ? seq : 0;
}

/* ══ driving ═══════════════════════════════════════════════════════════════ */

typedef struct {
    char     peer[CMT_P2P_ID_CAP];
    uint8_t  fp[64];
    bool     found;
    int      result;
    int64_t  t;
} evrec_t;

static evrec_t  g_ev[64];
static int      g_nev;
static uint64_t g_q_seen;
static int64_t  g_qt[64];                 /* the time of each question          */

static void one_pass(void)
{
    int i;
    int64_t t;

    for (i = 0; i < NN; i++) {
        if (N[i].built && !g_frozen[i] && nodus_p2p_host_poll(&N[i].h, 1) != 0) {
            g_dead = true;
        }
    }
    t = now_ms();
    for (i = 1; i < NN; i++) {
        const bool has = N[i].built && nodus_p2p_host_has_peer(&N[IDX_M].h, N[i].sid);

        if (has && !g_was[i]) {
            g_conn[i]++;
        }
        g_was[i] = has;
    }
    if (g_ad != NULL) {
        nodus_p2p_reach_event_t ev;
        uint64_t q;

        while (nodus_p2p_reach_next_event(&N[IDX_M].h, &ev)) {
            if (ev.kind != NODUS_P2P_REACH_EV_RECORD) {
                continue;
            }
            if (g_nev < (int)(sizeof(g_ev) / sizeof(g_ev[0]))) {
                evrec_t *e = &g_ev[g_nev++];

                snprintf(e->peer, sizeof(e->peer), "%s", ev.peer_id);
                memcpy(e->fp, ev.fp, 64);
                e->found = ev.found;
                e->result = ev.record_result;
                e->t = t;
            }
            nodus_seg_fetch_p2p_on_event(g_ad, &ev, t);
        }
        nodus_seg_fetch_p2p_poll(g_ad, t);
        q = nodus_seg_fetch_p2p_questions(g_ad);
        while (g_q_seen < q && g_q_seen < 64) {
            g_qt[g_q_seen++] = t;
        }
    }
    if (g_f != NULL) {
        (void)nodus_seg_fetch_tick(g_f, t);
    }
}

typedef bool (*pred_fn)(void *ctx);

/* Run until `pred` holds; false at the bound (ms) or when a host died. */
static bool drive(pred_fn pred, void *ctx, int bound_ms)
{
    const int64_t end = now_ms() + bound_ms;

    for (;;) {
        one_pass();
        if (g_dead) {
            return false;
        }
        if (pred(ctx)) {
            return true;
        }
        if (now_ms() >= end) {
            return false;
        }
    }
}

/* Run for `ms`; `watch` (may be NULL) must hold the whole time. */
static bool spin(int ms, pred_fn watch, void *ctx)
{
    const int64_t end = now_ms() + ms;

    for (;;) {
        one_pass();
        if (g_dead || (watch != NULL && !watch(ctx))) {
            return false;
        }
        if (now_ms() >= end) {
            return true;
        }
    }
}

typedef struct {
    int      idx;
    unsigned n;
} cnt_t;

static bool pred_served(void *ctx)
{
    const cnt_t *c = ctx;

    return g_served[c->idx] >= c->n;
}

static bool pred_connected(void *ctx)
{
    return nodus_p2p_host_has_peer(&N[IDX_M].h, N[*(const int *)ctx].sid);
}

static bool pred_gone(void *ctx)
{
    return !nodus_p2p_host_has_peer(&N[IDX_M].h, N[*(const int *)ctx].sid);
}

static bool pred_events(void *ctx)
{
    return g_nev >= *(const int *)ctx;
}

static bool pred_validators_up(void *ctx)
{
    int i;

    (void)ctx;
    for (i = IDX_V1; i < IDX_V1 + N_VAL; i++) {
        if (!nodus_p2p_host_has_peer(&N[IDX_M].h, N[i].sid)) {
            return false;
        }
    }
    return true;
}

typedef struct {
    int      target, who;
    uint64_t seq;
} bookseq_t;

static bool pred_book_seq(void *ctx)
{
    const bookseq_t *b = ctx;

    return book_seq(b->target, b->who) >= b->seq;
}

/* the holder never gets connected, served or dialled while this holds */
static bool watch_untouched(void *ctx)
{
    const int i = *(const int *)ctx;

    return !nodus_p2p_host_has_peer(&N[IDX_M].h, N[i].sid) && g_conn[i] == 0 &&
           g_served[i] == 0;
}

/* ══ one world ═════════════════════════════════════════════════════════════ */

static int g_hold[2][16];                  /* node indexes; -1 = end            */

static void hold_clear(void)
{
    int a, b;

    for (a = 0; a < 2; a++) {
        for (b = 0; b < 16; b++) {
            g_hold[a][b] = -1;
        }
    }
}

static void hold_add(int which, int idx)
{
    int b;

    for (b = 0; b < 16; b++) {
        if (g_hold[which][b] < 0) {
            g_hold[which][b] = idx;
            return;
        }
    }
}

/* Hosts: M, the four validators, `nh` holders. */
static int world_build(const char *root, const uint8_t chain[32], int nh, int64_t idle_ns)
{
    spec_t sp;
    char ip[24];
    int i;

    free_all();
    hold_clear();
    g_nev = 0;
    g_q_seen = 0;
    for (i = 0; i < N_VAL; i++) {
        g_class[IDX_V1 + i] = CMT_P2P_PEER_CLASS_PINNED;
        g_key[IDX_V1 + i] = true;
        g_beh[IDX_V1 + i] = BEH_REFUSE;
    }
    for (i = 0; i < nh; i++) {
        g_class[IDX_H1 + i] = CMT_P2P_PEER_CLASS_MEMBER;
        g_key[IDX_H1 + i] = true;
        g_beh[IDX_H1 + i] = BEH_GOOD;
    }
    memset(&sp, 0, sizeof(sp));
    for (i = 0; i < N_VAL; i++) {
        snprintf(ip, sizeof(ip), "127.0.0.%d", 151 + i);
        sp.ip = ip;
        if (node_build(IDX_V1 + i, root, chain, &sp) != 0) {
            return -1;
        }
    }
    for (i = 0; i < nh; i++) {
        snprintf(ip, sizeof(ip), "127.0.0.%d", 160 + i);
        sp.ip = ip;
        if (node_build(IDX_H1 + i, root, chain, &sp) != 0) {
            return -1;
        }
    }
    snprintf(ip, sizeof(ip), "127.0.0.150");
    sp.ip = ip;
    sp.holder_idle_ns = idle_ns;
    if (node_build(IDX_M, root, chain, &sp) != 0) {
        return -1;
    }
    sp.ip = "127.0.0.170";
    sp.holder_idle_ns = 0;
    return node_build(IDX_Z, root, chain, &sp);          /* the forger's identity */
}

/* M dials the four validators; they are up, and a second passes (the PEX
 * exchange at connect is over before any record is put into a book). */
static bool validators_connect(void)
{
    char s[N_VAL][CMT_P2P_NETADDR_STR_MAX];
    const char *list[N_VAL];
    int i;

    for (i = 0; i < N_VAL; i++) {
        snprintf(s[i], sizeof(s[i]), "%s@%s:%u", N[IDX_V1 + i].sid, N[IDX_V1 + i].ipstr,
                 (unsigned)N[IDX_V1 + i].port);
        list[i] = s[i];
    }
    return nodus_p2p_host_set_dial_list(&N[IDX_M].h, list, N_VAL) == 0 &&
           drive(pred_validators_up, NULL, 30000) && spin(1500, NULL, NULL);
}

/* the validators that M asks, in M's peer order */
static int eligible(int out[N_VAL])
{
    int i, n = 0;
    char id[CMT_P2P_ID_CAP];

    for (i = 0; i < nodus_p2p_host_peer_count(&N[IDX_M].h) && n < N_VAL; i++) {
        int k;

        if (!nodus_p2p_host_peer_id_at(&N[IDX_M].h, i, id)) {
            continue;
        }
        k = idx_of(id);
        if (k >= 0 && g_class[k] == CMT_P2P_PEER_CLASS_PINNED) {
            out[n++] = k;
        }
    }
    return n;
}

/* ── the client ─────────────────────────────────────────────────────────── */

static int r_holders(void *c, uint64_t k, int prev, uint8_t (*fp)[64], size_t cap, size_t *n)
{
    size_t m = 0;
    int b;

    (void)c;
    (void)k;
    for (b = 0; b < 16 && g_hold[prev][b] >= 0 && m < cap; b++) {
        memcpy(fp[m++], N[g_hold[prev][b]].fp, 64);
    }
    *n = m;
    return 0;
}

static int r_peer_count(void *c)
{
    (void)c;
    return nodus_p2p_host_peer_count(&N[IDX_M].h);
}

static int r_peer_id(void *c, int i, char out[NODUS_SEG_FETCH_PEER_ID_CAP])
{
    (void)c;
    return nodus_p2p_host_peer_id_at(&N[IDX_M].h, i, out) ? 1 : 0;
}

static int r_connected(void *c, const char *id)
{
    (void)c;
    return nodus_p2p_host_has_peer(&N[IDX_M].h, id) ? 1 : 0;
}

static int r_send(void *c, const char *id, const uint8_t *msg, size_t len)
{
    (void)c;
    return nodus_p2p_host_send(&N[IDX_M].h, id, CH_STFETCH, msg, len) ? 1 : 0;
}

static bool is_validator(void *ctx, const char *id)
{
    const int i = idx_of(id);

    (void)ctx;
    return i >= 0 && g_class[i] == CMT_P2P_PEER_CLASS_PINNED;
}

static int build_open(const char *root, const char *name, nodus_seg_build_t **b)
{
    static nodus_seg_hash_src_t src;
    char dir[512];

    snprintf(dir, sizeof(dir), "%s/%s", root, name);
    if (mkdir(dir, 0700) != 0) {
        return -1;
    }
    src.ctx = NULL;
    src.hash_at = arr_hash_at;
    return nodus_seg_build_open_src(dir, 1, &src, b);
}

/* The adapter and the real client over a real build, bound. */
static int client_open(const char *root, const char *name)
{
    nodus_seg_fetch_host_t host;
    nodus_seg_fetch_p2p_cfg_t fc;

    if (build_open(root, name, &g_b) != 0) {
        return -1;
    }
    memset(&fc, 0, sizeof(fc));
    fc.host = &N[IDX_M].h;
    fc.is_asked = is_validator;
    g_ad = nodus_seg_fetch_p2p_new(&fc);
    memset(&host, 0, sizeof(host));
    host.holders = r_holders;
    host.peer_count = r_peer_count;
    host.peer_id = r_peer_id;
    host.connected = r_connected;
    host.send = r_send;
    g_f = nodus_seg_fetch_new(&host, N[IDX_M].fp);
    if (g_ad == NULL || g_f == NULL) {
        return -1;
    }
    nodus_seg_fetch_p2p_attach(g_ad, g_f);
    nodus_seg_fetch_bind(g_f, g_b);
    return 0;
}

static void client_close(void)
{
    if (g_f != NULL) {
        nodus_seg_fetch_unbind(g_f);
        nodus_seg_fetch_free(g_f);
        g_f = NULL;
    }
    nodus_seg_fetch_p2p_free(g_ad);
    g_ad = NULL;
    if (g_b != NULL) {
        nodus_seg_build_free(g_b);
        g_b = NULL;
    }
}

/* ══ the cases ═════════════════════════════════════════════════════════════ */

#define H(n) (IDX_H1 + (n) - 1)

static int run_dial(const char *root, const uint8_t chain[32])
{
    int rc = 0;
    cnt_t want = { H(1), 3 };

    CHECK(world_build(root, chain, 1, 0) == 0, "dial: the hosts");
    CHECK(validators_connect(), "dial: M is connected to the four validators");
    hold_add(0, H(1));
    CHECK(put_record(chain, IDX_M, H(1), H(1), N[H(1)].port, 1) != -1, "dial: the record is put");
    CHECK(drive(pred_book_seq, &(bookseq_t){ IDX_M, H(1), 1 }, 10000),
          "dial: the signed record is in M's book");
    CHECK(!nodus_p2p_host_has_peer(&N[IDX_M].h, N[H(1)].sid), "dial: the holder is not connected");
    CHECK(client_open(root, "dial") == 0, "dial: the client over a real build");
    CHECK(drive(pred_served, &want, 60000), "dial: the holder was dialled and delivers (bounded wait)");
    CHECK(nodus_seg_fetch_p2p_dials(g_ad) == 1 && g_conn[H(1)] == 1,
          "dial: ONE dial of the adapter, one connection");
    CHECK(N[IDX_M].h.n_holders == 1, "dial: it holds a place of the host");
    CHECK(nodus_seg_fetch_p2p_questions(g_ad) == 0, "dial: no record was asked for");
out:
    client_close();
    return rc;
}

static int run_prev(const char *root, const uint8_t chain[32])
{
    int rc = 0;
    cnt_t want = { H(1), 3 };

    CHECK(world_build(root, chain, 2, 0) == 0, "prev: the hosts");
    CHECK(validators_connect(), "prev: validators");
    hold_add(0, H(2));                       /* in set(H): no record, unreachable */
    hold_add(1, H(1));                       /* only in set(H - E)                */
    CHECK(put_record(chain, IDX_M, H(1), H(1), N[H(1)].port, 1) != -1, "prev: the record");
    CHECK(drive(pred_book_seq, &(bookseq_t){ IDX_M, H(1), 1 }, 10000), "prev: in the book");
    CHECK(client_open(root, "prev") == 0, "prev: the client");
    CHECK(drive(pred_served, &want, 60000), "prev: the holder of set(H - E) delivers");
    CHECK(g_conn[H(2)] == 0 && g_served[H(2)] == 0, "prev: the other holder (no record) was never reached");
out:
    client_close();
    return rc;
}

static int run_notfound(const char *root, const uint8_t chain[32])
{
    int rc = 0, el[N_VAL], n;
    cnt_t want = { H(1), 3 };

    CHECK(world_build(root, chain, 1, 0) == 0, "notfound: the hosts");
    CHECK(validators_connect(), "notfound: validators");
    n = eligible(el);
    CHECK(n == N_VAL, "notfound: four validators to ask");
    hold_add(0, H(1));
    /* the SECOND validator in M's order holds the record, the first does not */
    CHECK(put_record(chain, el[1], H(1), H(1), N[H(1)].port, 1) != -1, "notfound: the record in V2");
    CHECK(drive(pred_book_seq, &(bookseq_t){ el[1], H(1), 1 }, 10000), "notfound: held by the second");
    CHECK(book_seq(IDX_M, H(1)) == 0, "notfound: M has none");
    CHECK(client_open(root, "notfound") == 0, "notfound: the client");
    CHECK(drive(pred_events, &(int){ 2 }, 30000), "notfound: two answers arrived (bounded wait)");
    CHECK(strcmp(g_ev[0].peer, N[el[0]].sid) == 0 && !g_ev[0].found,
          "notfound: the FIRST asked (the first eligible peer) answered 'not found'");
    CHECK(strcmp(g_ev[1].peer, N[el[1]].sid) == 0 && g_ev[1].found &&
          (g_ev[1].result == CMT_P2P_AB_OK || g_ev[1].result == CMT_P2P_AB_PENDING),
          "notfound: the SECOND asked has it and the book took it");
    CHECK(g_ev[1].t - g_ev[0].t < 1000,
          "notfound: the second was asked at once on 'not found', not after the time-out");
    CHECK(drive(pred_served, &want, 60000), "notfound: the holder is dialled and delivers (bounded wait)");
    CHECK(book_seq(IDX_M, H(1)) == 1, "notfound: the record is in M's book");
out:
    client_close();
    return rc;
}

static int run_silent(const char *root, const uint8_t chain[32])
{
    int rc = 0, el[N_VAL], n;
    cnt_t want = { H(1), 3 };

    CHECK(world_build(root, chain, 1, 0) == 0, "silent: the hosts");
    CHECK(validators_connect(), "silent: validators");
    n = eligible(el);
    CHECK(n == N_VAL, "silent: four validators");
    hold_add(0, H(1));
    CHECK(put_record(chain, el[1], H(1), H(1), N[H(1)].port, 1) != -1, "silent: the record in V2");
    CHECK(drive(pred_book_seq, &(bookseq_t){ el[1], H(1), 1 }, 10000), "silent: held");
    g_frozen[el[0]] = true;                  /* the first one says nothing */
    CHECK(client_open(root, "silent") == 0, "silent: the client");
    CHECK(drive(pred_events, &(int){ 1 }, 30000), "silent: the second answered (bounded wait)");
    CHECK(g_q_seen >= 2, "silent: two questions left");
    /* the first question is counted one pass (about 20 ms) after it left */
    /* (the number itself, not the constant: four questions fit into the 10 s of
     * the fetch client's wait) */
    CHECK(g_qt[1] - g_qt[0] >= 2500 - 150 && g_qt[1] - g_qt[0] < 2500 + 600,
          "silent: the second was asked 2 500 ms after the first, not before");
    CHECK(strcmp(g_ev[0].peer, N[el[1]].sid) == 0 && g_ev[0].found, "silent: and it delivered the record");
    CHECK(drive(pred_served, &want, 60000), "silent: the holder is dialled and delivers");
out:
    client_close();
    return rc;
}

static int run_none(const char *root, const uint8_t chain[32])
{
    int rc = 0, el[N_VAL], n, i;
    unsigned served_v = 0;

    CHECK(world_build(root, chain, 1, 0) == 0, "none: the hosts");
    CHECK(validators_connect(), "none: validators");
    n = eligible(el);
    CHECK(n == N_VAL, "none: four validators");
    for (i = 0; i < N_VAL; i++) {
        g_beh[el[i]] = BEH_ALT;              /* the fetch goes on with them */
    }
    hold_add(0, H(1));
    CHECK(client_open(root, "none") == 0, "none: the client");
    CHECK(drive(pred_events, &(int){ 4 }, 30000), "none: four answers (bounded wait)");
    for (i = 0; i < 4; i++) {
        int j;

        CHECK(!g_ev[i].found, "none: nobody has it");
        for (j = 0; j < i; j++) {
            CHECK(strcmp(g_ev[i].peer, g_ev[j].peer) != 0, "none: four DIFFERENT peers");
        }
    }
    CHECK(nodus_seg_fetch_p2p_questions(g_ad) == 4, "none: exactly four questions in the first lookup");
    CHECK(!nodus_p2p_host_has_peer(&N[IDX_M].h, N[H(1)].sid) && g_conn[H(1)] == 0,
          "none: the holder is not dialled");
    /* the client's wait: 10 s, then one more dial, then 30 s; a second lookup */
    CHECK(drive(pred_events, &(int){ 8 }, 90000), "none: a second lookup asks again (bounded wait)");
    CHECK(strcmp(g_ev[4].peer, g_ev[0].peer) != 0,
          "none: the second lookup starts at ANOTHER peer than the first");
    for (i = 0; i < N_VAL; i++) {
        served_v += g_served[el[i]];
    }
    CHECK(served_v > 10, "none: the fetch went on with the other peers meanwhile");
out:
    client_close();
    return rc;
}

static int run_dead(const char *root, const uint8_t chain[32])
{
    int rc = 0, i;
    cnt_t want = { H(1), 3 };

    CHECK(world_build(root, chain, 1, 0) == 0, "dead: the hosts");
    CHECK(validators_connect(), "dead: validators");
    hold_add(0, H(1));
    CHECK(put_record(chain, IDX_M, H(1), H(1), 1, 1) != -1, "dead: the old record (port 1)");
    CHECK(drive(pred_book_seq, &(bookseq_t){ IDX_M, H(1), 1 }, 10000), "dead: in the book");
    for (i = 0; i < N_VAL; i++) {
        CHECK(put_record(chain, IDX_V1 + i, H(1), H(1), N[H(1)].port, 2) != -1,
              "dead: the newer record in a validator");
    }
    CHECK(drive(pred_book_seq, &(bookseq_t){ IDX_V1 + N_VAL - 1, H(1), 2 }, 10000),
          "dead: held by the validators");
    CHECK(client_open(root, "dead") == 0, "dead: the client");
    CHECK(drive(pred_served, &want, 90000), "dead: the holder is reached in the end (bounded wait)");
    CHECK(book_seq(IDX_M, H(1)) == 2, "dead: through the NEWER record (sequence 2 in M's book)");
    CHECK(nodus_seg_fetch_p2p_dials(g_ad) >= 2, "dead: the dead address was dialled first, the new one after");
out:
    client_close();
    return rc;
}

static int run_nokey(const char *root, const uint8_t chain[32])
{
    int rc = 0, i;
    cnt_t want = { H(1), 3 };

    CHECK(world_build(root, chain, 1, 0) == 0, "nokey: the hosts");
    CHECK(validators_connect(), "nokey: validators");
    hold_add(0, H(1));
    g_member[H(1)] = true;                   /* a member of the sets ...              */
    for (i = 0; i < N_VAL; i++) {
        CHECK(put_record(chain, IDX_V1 + i, H(1), H(1), N[H(1)].port, 1) != -1,
              "nokey: the validators hold the record (the key is known to them)");
    }
    CHECK(drive(pred_book_seq, &(bookseq_t){ IDX_V1 + N_VAL - 1, H(1), 1 }, 10000), "nokey: held");
    g_key[H(1)] = false;                     /* ... whose key M does not know yet     */
    CHECK(client_open(root, "nokey") == 0, "nokey: the client");
    CHECK(drive(pred_events, &(int){ 4 }, 30000), "nokey: four answers (bounded wait)");
    for (i = 0; i < 4; i++) {
        CHECK(g_ev[i].found && g_ev[i].result == CMT_P2P_AB_ERR_NOT_BONDED,
              "nokey: the record arrived and the book refused it: its key is not known");
    }
    CHECK(book_seq(IDX_M, H(1)) == 0, "nokey: it is not in the book");
    CHECK(spin(9000, watch_untouched, &(int){ H(1) }), "nokey: and the holder is not dialled meanwhile");
    g_key[H(1)] = true;                      /* the key is there now                  */
    CHECK(drive(pred_served, &want, 120000),
          "nokey: after the key is there the next lookup brings the record and the holder delivers");
    CHECK(book_seq(IDX_M, H(1)) == 1, "nokey: the record is in the book");
out:
    client_close();
    return rc;
}

static int run_wrongkey(const char *root, const uint8_t chain[32])
{
    int rc = 0, arc;

    CHECK(world_build(root, chain, 1, 0) == 0, "wrongkey: the hosts");
    CHECK(validators_connect(), "wrongkey: validators");
    hold_add(0, H(1));
    /* the record names H1 and H1's address but is signed by Z */
    arc = put_record(chain, IDX_M, H(1), IDX_Z, N[H(1)].port, 1);
    CHECK(arc == CMT_P2P_AB_PENDING || arc == CMT_P2P_AB_ERR_RECORD_SIG,
          "wrongkey: the book checks the signature");
    CHECK(spin(1500, NULL, NULL), "wrongkey: time for the signature check");
    CHECK(book_seq(IDX_M, H(1)) == 0, "wrongkey: a record signed with another key is not in the book");
    CHECK(client_open(root, "wrongkey") == 0, "wrongkey: the client");
    CHECK(spin(10000, watch_untouched, &(int){ H(1) }), "wrongkey: the holder is never dialled");
    CHECK(nodus_seg_fetch_p2p_dials(g_ad) == 0, "wrongkey: no dial was made");
out:
    client_close();
    return rc;
}

static bool pred_questions(void *ctx)
{
    return g_ad != NULL && nodus_seg_fetch_p2p_questions(g_ad) >= *(uint64_t *)ctx;
}

/* `old`: M already holds an older record of the holder, with a port nobody
 * listens on; the forged one must not pass for the answer because of it. */
static int badsig(const char *root, const uint8_t chain[32], int old)
{
    const uint64_t good = old ? 2 : 1;
    int rc = 0, el[N_VAL], n, arc;
    cnt_t want = { H(1), 3 };
    nodus_p2p_reach_event_t ev;
    uint64_t one = 1, two = 2;

    CHECK(world_build(root, chain, 1, 0) == 0, "badsig: the hosts");
    CHECK(validators_connect(), "badsig: validators");
    n = eligible(el);
    CHECK(n == N_VAL, "badsig: four validators");
    hold_add(0, H(1));
    CHECK(put_record(chain, el[1], H(1), H(1), N[H(1)].port, good) != -1, "badsig: the record in V2");
    CHECK(drive(pred_book_seq, &(bookseq_t){ el[1], H(1), good }, 10000), "badsig: held");
    if (old) {
        CHECK(put_record(chain, IDX_M, H(1), H(1), 1, 1) != -1, "badsig: an old record in M");
        CHECK(drive(pred_book_seq, &(bookseq_t){ IDX_M, H(1), 1 }, 10000), "badsig: held by M");
    }
    g_frozen[el[0]] = true;                  /* the first one: the test speaks for it */
    CHECK(client_open(root, old ? "badsigold" : "badsig") == 0, "badsig: the client");
    CHECK(drive(pred_questions, &one, 30000), "badsig: the first question left");
    arc = put_record(chain, IDX_M, H(1), IDX_Z, N[H(1)].port, good + 1);
    CHECK(arc == CMT_P2P_AB_PENDING, "badsig: the forged record's signature is being checked");
    memset(&ev, 0, sizeof(ev));
    ev.kind = NODUS_P2P_REACH_EV_RECORD;
    snprintf(ev.peer_id, sizeof(ev.peer_id), "%s", N[el[0]].sid);
    ev.found = true;
    ev.record_result = arc;
    memcpy(ev.fp, N[H(1)].fp, 64);
    nodus_seg_fetch_p2p_on_event(g_ad, &ev, now_ms());
    nodus_seg_fetch_p2p_poll(g_ad, now_ms());
    CHECK(nodus_seg_fetch_p2p_lookups(g_ad) == 1 && nodus_seg_fetch_p2p_questions(g_ad) == 1,
          "badsig: while it is checked the lookup stays open and nobody else is asked");
    CHECK(drive(pred_questions, &two, 30000), "badsig: a second question left");
    CHECK(g_qt[1] - g_qt[0] < 1500, "badsig: when the signature was found wrong, not after a time-out");
    CHECK(drive(pred_served, &want, 60000), "badsig: the good record arrived, the holder delivers");
    CHECK(book_seq(IDX_M, H(1)) == good, "badsig: and is in M's book");
out:
    client_close();
    return rc;
}

static int run_badsig(const char *root, const uint8_t chain[32])
{
    return badsig(root, chain, 0);
}

/* Break: in nodus_seg_fetch_p2p_poll drop `&& seq > e->seq0`. */
static int run_badsigold(const char *root, const uint8_t chain[32])
{
    return badsig(root, chain, 1);
}

static int run_unsigned(const char *root, const uint8_t chain[32])
{
    int rc = 0;
    cmt_p2p_netaddr_t na, src;
    char joined[1][CMT_P2P_ID_CAP];

    CHECK(world_build(root, chain, 1, 0) == 0, "unsigned: the hosts");
    CHECK(validators_connect(), "unsigned: validators");
    hold_add(0, H(1));
    g_key[H(1)] = false;                     /* not (yet) a bonded identity            */
    na = addr_of(H(1));
    src = addr_of(IDX_V1);
    CHECK(cmt_p2p_addrbook_add_address(N[IDX_M].h.book, &na, &src) == CMT_P2P_AB_OK &&
          cmt_p2p_addrbook_has_address(N[IDX_M].h.book, &na),
          "unsigned: an UNSIGNED address of the holder is in M's book");
    CHECK(client_open(root, "unsigned") == 0, "unsigned: the client");
    CHECK(spin(10000, watch_untouched, &(int){ H(1) }),
          "unsigned: the holder is never dialled from an unsigned address");
    CHECK(nodus_seg_fetch_p2p_dials(g_ad) == 0, "unsigned: no dial");
    /* a member: the unsigned entry goes and a new one is refused */
    g_member[H(1)] = true;
    memcpy(joined[0], N[H(1)].sid, CMT_P2P_ID_CAP);
    (void)nodus_p2p_host_sets_changed(&N[IDX_M].h, (const char (*)[CMT_P2P_ID_CAP])joined, 1);
    CHECK(!cmt_p2p_addrbook_has_address(N[IDX_M].h.book, &na), "unsigned: the entry of a member is purged");
    CHECK(cmt_p2p_addrbook_add_address(N[IDX_M].h.book, &na, &src) == CMT_P2P_AB_ERR_UNSIGNED_BONDED,
          "unsigned: an unsigned address of a member is refused");
    CHECK(spin(3000, watch_untouched, &(int){ H(1) }), "unsigned: still never dialled");
out:
    client_close();
    return rc;
}

static int run_idle(const char *root, const uint8_t chain[32])
{
    int rc = 0, i;
    cnt_t want1 = { H(1), 3 };
    cnt_t want2;

    CHECK(world_build(root, chain, 1, 12LL * 1000 * 1000 * 1000) == 0, "idle: the hosts (idle time 12 s)");
    CHECK(validators_connect(), "idle: validators");
    hold_add(0, H(1));
    CHECK(put_record(chain, IDX_M, H(1), H(1), N[H(1)].port, 1) != -1, "idle: the record");
    CHECK(drive(pred_book_seq, &(bookseq_t){ IDX_M, H(1), 1 }, 10000), "idle: in the book");
    CHECK(client_open(root, "idle") == 0, "idle: the client");
    CHECK(drive(pred_served, &want1, 60000), "idle: the holder was dialled and delivers");
    CHECK(g_conn[H(1)] == 1, "idle: one connection");
    /* H1 now refuses once and the validators serve: nothing goes to H1 */
    g_beh[H(1)] = BEH_REFUSE;
    for (i = 0; i < N_VAL; i++) {
        g_beh[IDX_V1 + i] = BEH_GOOD;
    }
    CHECK(drive(pred_gone, &(int){ H(1) }, 30000),
          "idle: the idle fetch connection is closed by the host (bounded wait)");
    CHECK(N[IDX_M].h.n_holders == 0, "idle: and its place is free");
    /* the validators now alternate, so the cursor comes round to H1 again */
    g_beh[H(1)] = BEH_GOOD;
    for (i = 0; i < N_VAL; i++) {
        g_beh[IDX_V1 + i] = BEH_ALT;
    }
    want2.idx = H(1);
    want2.n = g_served[H(1)] + 3;
    CHECK(drive(pred_served, &want2, 90000),
          "idle: dialled again when the holder is needed, and served (bounded wait)");
    CHECK(g_conn[H(1)] == 2 && nodus_seg_fetch_p2p_dials(g_ad) == 2, "idle: two connections, two dials");
out:
    client_close();
    return rc;
}

static int run_eight(const char *root, const uint8_t chain[32])
{
    int rc = 0, i, up = 0;
    cnt_t want9 = { H(9), 3 };
    uint8_t fp9[64];

    CHECK(world_build(root, chain, 9, 0) == 0, "eight: the hosts (nine holders)");
    CHECK(validators_connect(), "eight: validators");
    for (i = 1; i <= 9; i++) {
        hold_add(0, H(i));
        CHECK(put_record(chain, IDX_M, H(i), H(i), N[H(i)].port, 1) != -1, "eight: a record");
        g_beh[H(i)] = i == 9 ? BEH_GOOD : BEH_REFUSE;
    }
    CHECK(drive(pred_book_seq, &(bookseq_t){ IDX_M, H(9), 1 }, 15000), "eight: all nine records are in the book");
    memcpy(fp9, N[H(9)].fp, 64);
    CHECK(client_open(root, "eight") == 0, "eight: the client");
    CHECK(drive(pred_connected, &(int){ H(8) }, 60000), "eight: the eighth holder is connected (bounded wait)");
    CHECK(spin(9000, NULL, NULL), "eight: a round more");
    for (i = 1; i <= 8; i++) {
        up += nodus_p2p_host_has_peer(&N[IDX_M].h, N[H(i)].sid) ? 1 : 0;
    }
    CHECK(up == 8 && N[IDX_M].h.n_holders == 8, "eight: eight holders are connected, eight places");
    CHECK(!nodus_p2p_host_has_peer(&N[IDX_M].h, N[H(9)].sid) && g_conn[H(9)] == 0,
          "eight: the ninth is NOT dialled");
    CHECK(nodus_seg_fetch_p2p_questions(g_ad) == 0, "eight: and no record was asked for while the places are full");
    CHECK(nodus_seg_fetch_p2p_dials(g_ad) == 8, "eight: exactly eight dials");
    /* a place is free: one of the eight goes away */
    nodus_p2p_host_free(&N[H(8)].h);
    N[H(8)].built = false;
    CHECK(drive(pred_served, &want9, 120000),
          "eight: the ninth is dialled as soon as a place is free, and delivers (bounded wait)");
    for (i = 0; i < g_nev; i++) {
        CHECK(memcmp(g_ev[i].fp, fp9, 64) != 0, "eight: the ninth's record was never asked for");
    }
out:
    client_close();
    return rc;
}

static int run_places(const char *root, const uint8_t chain[32])
{
    int rc = 0, i;
    cnt_t want3 = { H(3), 3 };

    CHECK(world_build(root, chain, 3, 0) == 0, "places: the hosts (three holders)");
    N[IDX_M].h.budget.holder_places = 2;
    CHECK(validators_connect(), "places: validators");
    for (i = 1; i <= 3; i++) {
        hold_add(0, H(i));
        CHECK(put_record(chain, IDX_M, H(i), H(i), N[H(i)].port, 1) != -1, "places: a record");
        g_beh[H(i)] = i == 3 ? BEH_GOOD : BEH_REFUSE;
    }
    CHECK(drive(pred_book_seq, &(bookseq_t){ IDX_M, H(3), 1 }, 15000), "places: the records are in the book");
    CHECK(client_open(root, "places") == 0, "places: the client");
    CHECK(drive(pred_connected, &(int){ H(2) }, 60000), "places: the second holder is connected (bounded wait)");
    CHECK(spin(9000, NULL, NULL), "places: a round more");
    CHECK(nodus_p2p_host_has_peer(&N[IDX_M].h, N[H(1)].sid) &&
          nodus_p2p_host_has_peer(&N[IDX_M].h, N[H(2)].sid) && N[IDX_M].h.n_holders == 2,
          "places: two holders are connected, two places");
    CHECK(g_conn[H(3)] == 0 && nodus_seg_fetch_p2p_dials(g_ad) == 2, "places: the third is NOT dialled");
    CHECK(nodus_seg_fetch_dials_open(g_f) == 2, "places: the client's own limit is not what holds it back");
    CHECK(nodus_seg_fetch_p2p_questions(g_ad) == 0, "places: and its record is not asked for");
    nodus_p2p_host_free(&N[H(2)].h);         /* a place is free */
    N[H(2)].built = false;
    CHECK(drive(pred_served, &want3, 120000),
          "places: the third is dialled once a place is free, and delivers (bounded wait)");
out:
    client_close();
    return rc;
}

static int run_nextseg(const char *root, const uint8_t chain[32])
{
    int rc = 0;
    cnt_t want = { H(1), 3 };
    unsigned before;

    CHECK(world_build(root, chain, 1, 0) == 0, "nextseg: the hosts");
    CHECK(validators_connect(), "nextseg: validators");
    hold_add(0, H(1));
    CHECK(put_record(chain, IDX_M, H(1), H(1), N[H(1)].port, 1) != -1, "nextseg: the record");
    CHECK(drive(pred_book_seq, &(bookseq_t){ IDX_M, H(1), 1 }, 10000), "nextseg: in the book");
    CHECK(client_open(root, "nextseg_a") == 0, "nextseg: the client, first segment");
    CHECK(drive(pred_served, &want, 60000), "nextseg: the holder delivers for the first segment");
    CHECK(g_conn[H(1)] == 1 && nodus_seg_fetch_p2p_dials(g_ad) == 1, "nextseg: one dial");
    /* the next segment: a new build, the same client and adapter */
    nodus_seg_fetch_unbind(g_f);
    nodus_seg_build_free(g_b);
    g_b = NULL;
    CHECK(build_open(root, "nextseg_b", &g_b) == 0, "nextseg: the second build");
    nodus_seg_fetch_bind(g_f, g_b);
    before = g_served[H(1)];
    want.n = before + 3;
    CHECK(drive(pred_served, &want, 60000), "nextseg: the holder delivers for the second segment too");
    CHECK(g_conn[H(1)] == 1 && nodus_seg_fetch_p2p_dials(g_ad) == 1,
          "nextseg: through the SAME connection: no second dial");
    CHECK(N[IDX_M].h.n_holders == 1, "nextseg: one place");
out:
    client_close();
    return rc;
}

int main(int argc, char **argv)
{
    int rc = 0, bad = 0, ran = 0;
    static const uint8_t chain[32] = {
        0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c,
        0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c,
        0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c,
        0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c };
    char root[] = "/tmp/test_fetch_dial_XXXXXX";
    bool have_root = false;
    struct { const char *name; int (*fn)(const char *, const uint8_t *); } c[] = {
        { "dial", run_dial },         { "prev", run_prev },
        { "notfound", run_notfound }, { "silent", run_silent },
        { "none", run_none },         { "dead", run_dead },
        { "nokey", run_nokey },       { "wrongkey", run_wrongkey },
        { "badsig", run_badsig },     { "badsigold", run_badsigold },
        { "unsigned", run_unsigned }, { "idle", run_idle },
        { "eight", run_eight },       { "places", run_places },
        { "nextseg", run_nextseg },
    };
    size_t i;

    CHECK(mkdtemp(root) != NULL, "mkdtemp");
    have_root = true;
    CHECK(fixture_build() == 0, "the generated blocks");
    for (i = 0; i < sizeof(c) / sizeof(c[0]); i++) {   /* every case, also after a failure */
        const int64_t t = now_ms();
        int a = 1, r;

        while (a < argc && strcmp(argv[a], c[i].name) != 0) {
            a++;
        }
        if (argc > 1 && a == argc) {
            continue;                                  /* names given: only those */
        }
        r = c[i].fn(root, chain);
        printf("%-10s %s (%lld ms)\n", c[i].name, r ? "FAIL" : "ok", (long long)(now_ms() - t));
        fflush(stdout);
        free_all();
        bad += r != 0;
        ran++;
    }
    CHECK(ran > 0 && bad == 0, "every case passed");
    free_all();
    rmrf(root);
    rm_flat(root);
    CHECK(access(root, F_OK) != 0, "the temporary directory is removed");
    have_root = false;
out:
    client_close();
    free_all();
    if (rc == 0) {
        QGP_LOG_INFO(LOG_TAG, "test_fetch_dial: all %d checks passed", g_checks);
    } else {
        QGP_LOG_ERROR(LOG_TAG, "test_fetch_dial: FAILED (%d checks passed before the failure; "
                      "%s left behind)", g_checks, have_root ? root : "nothing");
    }
    return rc;
}
