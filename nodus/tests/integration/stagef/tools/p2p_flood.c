/*
 * stagef_p2p_flood — TEST-ONLY localhost 4004 mempool-gossip flood client
 * for the Nodus Genesis Protocol harness (BUGS.md Z-39, WP-P0).
 *
 * PURPOSE (defensive measurement of OUR OWN node). The 4001 client port
 * bench (stagef_rpc_flood) never reaches `mem_receive`
 * (nodus_witness_p2p.c): a transaction submitted over 4001 enters CheckTx
 * through the RPC handler, not through the 4004 mempool reactor. This tool
 * is a 4004 PEER. It dials ONE node's p2p port (127.0.0.1 only — a
 * localhost harness cluster from stagef_up_v2.sh, never a live node),
 * completes the secret-connection handshake as a real node does (the same
 * nodus_p2p_host the node embeds), and sends `Message{Txs{[tx]}}` on the
 * mempool channel 0x30, one transaction per message, as the reference's
 * broadcast routine does. The questions it lets the harness answer:
 *   · does the victim still sign every committed height under the flood
 *     (the bench script's job: it asserts no threshold here);
 *   · how many items does the victim tolerate per connection before it
 *     disconnects this peer (the refusal budget), and does a reconnect
 *     within the same height reset that allowance (it must not);
 *   · how many signature verifications per height does the victim spend
 *     (the work cap) — read from the victim's log by the harness.
 *
 * MODES (what each item is)
 *   garbage        the 16-byte envelope family marker, then random bytes:
 *                  the strict codec refuses it — the application answers
 *                  MALFORMED (code 102), a COUNTED class. It costs the
 *                  victim no signature work.
 *   spend-absent   a well-formed CORE SPEND over a FABRICATED input
 *                  (random 64 bytes), validly signed by this tool's
 *                  identity: refused by the Z-49 pre-check as INPUT_ABSENT
 *                  (code 101) BEFORE any signature work — NOT counted, so
 *                  the victim must NOT disconnect this peer. The negative
 *                  control.
 *   spend-unbalanced  a well-formed, correctly signed CORE SPEND over a
 *                  REAL coin (`--coin-nul`, owned by the identity) whose
 *                  outputs are sized from `--coin-amount`, which must be
 *                  LARGER than the coin's real amount: authorization
 *                  passes (one verification) and the conservation check
 *                  refuses it at execution (nodus_witness_rt_native.c
 *                  :3205-3214) — code REJECTED, NOT counted as an offence,
 *                  but a unit of the per-height work cap. This is the
 *                  plan's "correctly signed items refused at execution".
 *                  The signature is hedged-randomized, so every item has a
 *                  fresh wire_id.
 *
 * WHICH IDENTITY (the false-pass modes — READ THIS)
 *   The victim's switch admits an inbound 4004 peer that is NOT in its
 *   bonded set as an ordinary inbound peer, up to max_num_inbound_peers
 *   (cmt_p2p_switch.c:1045-1053; a bonded peer is "unconditional" and
 *   bypasses that cap, cmt_p2p_switch.h ADMISSION), and then gives it a
 *   consensus-lane index and a mempool slot (nodus_witness_p2p.c
 *   lane_slot_for / lane_memr_add). So the realistic attacker is a FRESH
 *   KEY: with no `--identity` this tool generates an ephemeral ML-DSA-87 /
 *   ML-KEM-1024 identity in memory (written nowhere) and is, for the
 *   victim, a non-exempt peer — the budget and the work cap apply to it.
 *   `--identity DIR` loads node identity files instead (nodus_identity_
 *   load): with a VALIDATOR's identity the victim EXEMPTS the peer (Q-15:
 *   `nodus_witness_p2p_is_validator_bonded`) and nothing here is counted
 *   or capped — use it only for the exempt control run.
 *   The tool cannot see the victim's decisions; it reports what it can
 *   observe and prints a WARNING line for each way a run can prove nothing:
 *     · NOT CONNECTED  — never connected within `--connect-wait` seconds
 *       (wrong chain id or address, the victim's inbound cap full, its
 *       duplicate-IP filter refusing a second connection from 127.0.0.1
 *       when allow_duplicate_ip is false). Exit 2. No item reached the
 *       victim's mem_receive.
 *     · the victim never disconnected this peer in a COUNTED mode — the
 *       identity is exempt (a validator), the budget was not reached, the
 *       victim runs a build without the budget, or the items were dropped
 *       by the work cap before CheckTx. Exit 3. The run proves nothing
 *       about the budget.
 *     · a disconnect in the NEGATIVE-CONTROL mode (spend-absent) — the
 *       class was counted that must not be. Exit 4.
 *   spend-unbalanced needs a REAL coin owned by the loaded identity, so it
 *   needs `--identity` of that coin's owner (a coin holder is not
 *   necessarily a validator; if it is, the peer is exempt — the work cap
 *   does not apply and the run proves nothing about it).
 *
 * SIGTERM or SIGINT ends the run before --seconds; it still reports.
 *
 * WHAT IT REPORTS: items sent, send refusals, connections made, the items
 * sent on EACH connection (the first connection ends at the victim's
 * budget + 1; a later connection inside the same height ends after about
 * one item — the allowance is the identity's), and the exit verdict.
 *
 * COMPILE FLAGS: none beyond the nodus target's (NODUS_CLI_HAS_DNAC=1,
 * DNAC_TX_BUILDER_ONLY=1, as stagef_rpc_flood). ENVIRONMENT: none read.
 * LEAVES BEHIND: its data directory (`--data-dir`, default
 * /tmp/stagef_p2p_flood.<pid>, mode 0700: the host's address-book and
 * sequence files); remove it after the run. NOT a ctest, never part of
 * genesis_protocol_v2.sh; this file was compiled, not run, by its author.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <inttypes.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>

#include "net/nodus_p2p_host.h"
#include "dnac/cmt_pb_mempool.h"
#include "dnac/cmt_mem.h"                   /* CMT_MEM_CHANNEL              */
#include "dnac/cmt_p2p_peer.h"
#include "nodus/nodus.h"
#include "nodus/nodus_types.h"
#include "nodus/nodus_v2_spend.h"
#include "crypto/nodus_identity.h"          /* load / generate              */
#include "crypto/nodus_sign.h"              /* nodus_random                 */
#include "crypto/hash/qgp_sha3.h"           /* qgp_sha3_512                 */
#include "witness/nodus_witness_runtime.h"  /* compiled ruleset table       */
#include "dnac/ledger_ids.h"
#include "dnac/dnac.h"                      /* DNAC_MIN_FEE_RAW             */

#define FLOOD_MAX_CONNS      64      /* per-connection counters kept          */
#define FLOOD_FAKE_COIN_RAW  ((uint64_t)1000000000000ULL)   /* 10^12 raw     */
#define FLOOD_EXPIRY_AHEAD   ((uint64_t)NODUS_CMT_APP_MAX_EXPIRY_AHEAD - 10u)
#define FLOOD_MEM_RECV_CAP   1048584 /* cmt_memr.h "DECODE STORAGE"           */
#define FLOOD_MARKER_LEN     16      /* "NDS.ENVWIRE.v1" zero-padded          */

enum flood_mode { MODE_GARBAGE, MODE_SPEND_ABSENT, MODE_SPEND_UNBALANCED };

static const cmt_p2p_ch_desc_t g_mem_desc[1] = { {
    .id = (uint8_t)CMT_MEM_CHANNEL,
    .priority = 5,
    .send_queue_capacity = 1000,
    .recv_buffer_capacity = 0,
    .recv_message_capacity = FLOOD_MEM_RECV_CAP,
} };

/* ── the (silent) reactor on 0x30: the victim's own gossip is ignored ─── */

static const cmt_p2p_ch_desc_t *fl_channels(void *ctx, int *n)
{
    (void)ctx;
    *n = 1;
    return g_mem_desc;
}
static void fl_add_peer(void *ctx, cmt_p2p_peer_t *peer) { (void)ctx; (void)peer; }
static void fl_remove_peer(void *ctx, cmt_p2p_peer_t *peer, int reason)
{
    (void)ctx; (void)peer; (void)reason;
}
static void fl_receive(void *ctx, cmt_p2p_peer_t *src, uint8_t ch_id,
                       const uint8_t *msg, size_t len)
{
    (void)ctx; (void)src; (void)ch_id; (void)msg; (void)len;
}

/* ── the shared builder's inputs (as stagef_rpc_flood, without the RPC) ── */

static int flood_rand(void *ctx, uint8_t *buf, size_t len)
{
    (void)ctx;
    return nodus_random(buf, len);
}

/* The compiled ruleset of generation `gen`: its (SYSTEM meter policy, CORE
 * ruleset). The node under test must run the SAME generation — an envelope
 * built for another one is refused before any of the checks this tool
 * exists to exercise, and costs no signature work. There is NO default:
 * the caller passes the generation the node names (`nodus-cli -s HOST -p
 * PORT ruleset-info`, "generation=N"). The former default "the highest the
 * tree carries" was a false pass: a fresh harness cluster runs generation 1
 * until the hard-fork votes, so every spend item was refused early (main,
 * 2026-12-10, the first Z-39 WP-P0 spend-unbalanced run: 70 027 items, zero
 * work units). */
static int flood_ruleset(uint32_t gen, nodus_v2_ruleset_id_t *rs_out)
{
    uint32_t g = gen;

    if (g == 0 || g > nodus_runtime_generation_count()) {
        fprintf(stderr, "spend modes need --generation G (1..%u): the generation "
                "the node names (nodus-cli ruleset-info)\n",
                (unsigned)nodus_runtime_generation_count());
        return -1;
    }
    const nodus_domain_runtime_t *s = nodus_runtime_for_generation(g, DNA_DOMAIN_SYSTEM);
    const nodus_domain_runtime_t *c = nodus_runtime_for_generation(g, DNA_DOMAIN_CORE);

    if (!s || !c || !s->meter_policy) {
        fprintf(stderr, "the compiled table has no generation %u\n", (unsigned)g);
        return -1;
    }
    memset(rs_out, 0, sizeof(*rs_out));
    rs_out->core_ruleset_version = c->ruleset_version;
    memcpy(rs_out->core_ruleset_hash, c->ruleset_hash, 64);
    rs_out->meter_policy = s->meter_policy;
    return 0;
}

struct build_cfg {
    nodus_v2_ruleset_id_t rs;
    uint8_t               chain32[DNA_CHAIN_ID_LEN];
    uint64_t              tip;
    uint64_t              gas_price;
    const nodus_identity_t *id;
    int                   have_coin;
    uint8_t               coin_nul[64];
    uint64_t              coin_amount;
};

/* ONE well-formed CORE SPEND envelope, self-sent, amount_all, fee at the
 * floor. The input is the real coin (`have_coin`) with the CLAIMED amount,
 * or a fabricated one. Same plan + build path nodus-cli uses. */
static int flood_build_spend(const struct build_cfg *bc,
                             nodus_v2_spend_built_t *built_out)
{
    const uint64_t fee_floor = DNAC_MIN_FEE_RAW > NODUS_W_BASE_TX_FEE
                             ? DNAC_MIN_FEE_RAW : NODUS_W_BASE_TX_FEE;
    uint8_t                 sender_raw[64];
    nodus_v2_coin_t         coin;
    nodus_v2_spend_plan_req_t preq;
    nodus_v2_spend_plan_t  *plans = NULL;
    nodus_v2_spend_build_req_t breq;
    nodus_v2_spend_err_t    pe, be;
    long                    pcount = 0;
    uint64_t                fee = fee_floor;
    int                     prc, brc;

    if (qgp_sha3_512(bc->id->pk.bytes, DNAC_PUBKEY_SIZE, sender_raw) != 0) {
        return -1;
    }
    memset(&coin, 0, sizeof(coin));
    if (bc->have_coin) {
        memcpy(coin.nul, bc->coin_nul, 64);
        coin.amount = bc->coin_amount;
    } else {
        if (nodus_random(coin.nul, 64) != 0) {
            return -1;
        }
        coin.amount = FLOOD_FAKE_COIN_RAW;
    }
    coin.kind = 0;                                      /* native */
    coin.used = 0;

    memset(&preq, 0, sizeof(preq));
    preq.rs         = &bc->rs;
    preq.order      = NODUS_V2_SPEND_ORDER_LARGEST_FIRST;
    preq.is_native  = 1;
    preq.amount_all = 1;
    preq.fee        = fee_floor;
    preq.gas_price  = bc->gas_price;
    preq.count      = 1;
    preq.no_consolidation = 1;
    memset(&pe, 0, sizeof(pe));
    prc = nodus_v2_spend_plan(&preq, &coin, 1, &plans, &pcount, &fee, &pe);
    if (prc != NODUS_V2_SPEND_OK || pcount != 1 || !plans) {
        fprintf(stderr, "spend plan failed (rc=%d, pcount=%ld)\n", prc, pcount);
        free(plans);
        return -1;
    }

    memset(&breq, 0, sizeof(breq));
    breq.rs         = &bc->rs;
    breq.chain32    = bc->chain32;
    breq.tip        = bc->tip;
    breq.expiry_height = bc->tip + FLOOD_EXPIRY_AHEAD;
    breq.pk         = bc->id->pk.bytes;
    breq.sk         = bc->id->sk.bytes;
    breq.to_fp      = sender_raw;
    breq.amount_all = 1;
    breq.fee        = fee;
    breq.gas_price  = bc->gas_price;
    breq.coins      = &coin;
    breq.plan       = &plans[0];
    breq.rand       = flood_rand;
    breq.shard_m    = 1;
    breq.shard_i    = 0;
    memset(&be, 0, sizeof(be));
    brc = nodus_v2_spend_build(&breq, built_out, &be);
    free(plans);
    if (brc != NODUS_V2_SPEND_OK) {
        fprintf(stderr, "spend build failed (rc=%d)\n", brc);
        return -1;
    }
    return 0;
}

/* One Txs message carrying `tx`. @return 0 and *len / -1. */
static int flood_wrap(const uint8_t *tx, size_t tx_len, uint8_t *out,
                      size_t cap, size_t *len)
{
    cmt_pb_bytes_t           one;
    cmt_pb_mempool_message_t m;

    one.data = tx;
    one.len  = tx_len;
    m.txs.txs     = &one;
    m.txs.txs_cap = 1;
    cmt_pb_mempool_message_init(&m);
    m.sum         = CMT_PB_MEMPOOL_MSG_TXS;
    m.txs.txs_len = 1;
    return cmt_pb_mempool_message_marshal(&m, out, cap, len) == CMT_OK ? 0 : -1;
}

static int64_t now_ns(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

static int hex_decode(const char *hex, uint8_t *out, size_t out_len)
{
    size_t i;

    if (strlen(hex) != out_len * 2) {
        return -1;
    }
    for (i = 0; i < out_len; i++) {
        unsigned v;

        if (sscanf(hex + 2 * i, "%2x", &v) != 1) {
            return -1;
        }
        out[i] = (uint8_t)v;
    }
    return 0;
}

static void usage(void)
{
    fprintf(stderr,
        "usage: stagef_p2p_flood --target ID@127.0.0.1:PORT --chain-id HEX64\n"
        "         --mode garbage|spend-absent|spend-unbalanced --seconds D\n"
        "         [--identity DIR] [--rate R] [--connect-wait S] [--data-dir DIR]\n"
        "         [--tip N --gas-price N --generation G]   (spend modes)\n"
        "         [--coin-nul HEX128 --coin-amount RAW]    (spend-unbalanced)\n"
        "  --chain-id : the chain id the victim reports as its network, 64 hex\n"
        "  --rate     : items per second (default 100; 0 = as fast as the host takes them)\n");
}

/* SIGTERM / SIGINT end the run early; the totals are printed all the same. */
static volatile sig_atomic_t g_stop;
static void on_stop(int sig) { (void)sig; g_stop = 1; }

int main(int argc, char **argv)
{
    const char *target = NULL, *chain_hex = NULL, *ident_dir = NULL;
    const char *data_dir = NULL, *mode_s = NULL, *coin_hex = NULL;
    uint64_t    seconds = 0, rate = 100, connect_wait = 10;
    uint64_t    coin_amount = 0;
    struct build_cfg *bc;
    enum flood_mode  mode;
    nodus_identity_t *id;
    nodus_p2p_config_t cfg;
    nodus_p2p_host_t *h;
    nodus_p2p_host_params_t prm;
    cmt_p2p_reactor_t r;
    static const uint8_t chans[1] = { (uint8_t)CMT_MEM_CHANNEL };
    char     data_buf[128], target_id[CMT_P2P_ID_CAP];
    uint8_t  chain32[32];
    uint32_t generation = 0;
    uint8_t *msg;
    uint64_t sent = 0, send_fail = 0, conns = 0, disconnects = 0, cur_items = 0;
    uint64_t per_conn[FLOOD_MAX_CONNS];
    bool     connected = false, ever_connected = false;
    int64_t  t_start, t_end, t_connect_deadline, next_send, next_report = 0;
    int      i, rc = 0;
    const char *at;

    memset(per_conn, 0, sizeof(per_conn));
    for (i = 1; i < argc; i++) {
        if (i + 1 >= argc) { usage(); return 1; }
        if (!strcmp(argv[i], "--target")) target = argv[++i];
        else if (!strcmp(argv[i], "--chain-id")) chain_hex = argv[++i];
        else if (!strcmp(argv[i], "--identity")) ident_dir = argv[++i];
        else if (!strcmp(argv[i], "--data-dir")) data_dir = argv[++i];
        else if (!strcmp(argv[i], "--mode")) mode_s = argv[++i];
        else if (!strcmp(argv[i], "--seconds")) seconds = strtoull(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "--rate")) rate = strtoull(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "--connect-wait")) connect_wait = strtoull(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "--generation")) generation = (uint32_t)strtoul(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "--coin-nul")) coin_hex = argv[++i];
        else if (!strcmp(argv[i], "--coin-amount")) coin_amount = strtoull(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "--tip") || !strcmp(argv[i], "--gas-price")) {
            /* parsed below, once the build config exists */
            ++i;
        } else { usage(); return 1; }
    }
    if (!target || !chain_hex || !mode_s || seconds == 0 ||
        hex_decode(chain_hex, chain32, 32) != 0) {
        usage();
        return 1;
    }
    if (!strcmp(mode_s, "garbage")) mode = MODE_GARBAGE;
    else if (!strcmp(mode_s, "spend-absent")) mode = MODE_SPEND_ABSENT;
    else if (!strcmp(mode_s, "spend-unbalanced")) mode = MODE_SPEND_UNBALANCED;
    else { usage(); return 1; }
    at = strchr(target, '@');
    if (!at || (size_t)(at - target) >= sizeof(target_id) ||
        strstr(target, "@127.0.0.1:") == NULL) {
        fprintf(stderr, "--target must be ID@127.0.0.1:PORT (localhost only)\n");
        return 1;
    }
    memcpy(target_id, target, (size_t)(at - target));
    target_id[at - target] = '\0';

    bc  = (struct build_cfg *)calloc(1, sizeof(*bc));
    id  = (nodus_identity_t *)calloc(1, sizeof(*id));
    h   = (nodus_p2p_host_t *)calloc(1, sizeof(*h));
    msg = (uint8_t *)malloc(FLOOD_MEM_RECV_CAP);
    if (!bc || !id || !h || !msg) {
        fprintf(stderr, "out of memory\n");
        return 1;
    }
    for (i = 1; i + 1 < argc; i++) {
        if (!strcmp(argv[i], "--tip")) bc->tip = strtoull(argv[i + 1], NULL, 10);
        if (!strcmp(argv[i], "--gas-price")) bc->gas_price = strtoull(argv[i + 1], NULL, 10);
    }
    if (ident_dir) {
        if (nodus_identity_load(ident_dir, id) != 0) {
            fprintf(stderr, "cannot load the identity in %s\n", ident_dir);
            return 1;
        }
    } else if (nodus_identity_generate(id) != 0) {
        fprintf(stderr, "cannot generate an ephemeral identity\n");
        return 1;
    }
    bc->id = id;
    memcpy(bc->chain32, chain32, 32);
    if (mode != MODE_GARBAGE) {
        if (bc->tip == 0 || flood_ruleset(generation, &bc->rs) != 0) {
            fprintf(stderr, "spend modes need --tip N (the victim's committed tip) "
                    "and --generation G (the generation it names)\n");
            return 1;
        }
        if (mode == MODE_SPEND_UNBALANCED) {
            if (!ident_dir || !coin_hex ||
                hex_decode(coin_hex, bc->coin_nul, 64) != 0 || coin_amount == 0) {
                fprintf(stderr, "spend-unbalanced needs --identity DIR (the coin's "
                        "owner), --coin-nul HEX128 and --coin-amount RAW (larger "
                        "than the coin's real amount)\n");
                return 1;
            }
            bc->have_coin   = 1;
            bc->coin_amount = coin_amount;
        }
    }

    /* the p2p host: dial only, one persistent peer, no PEX */
    nodus_p2p_config_default(&cfg);
    cfg.pex = false;
    cfg.addr_book_strict = false;
    cfg.allow_duplicate_ip = true;
    if (nodus_p2p_config_add_persistent(&cfg, target) != 0) {
        fprintf(stderr, "bad --target\n");
        return 1;
    }
    if (!data_dir) {
        snprintf(data_buf, sizeof(data_buf), "/tmp/stagef_p2p_flood.%d", (int)getpid());
        data_dir = data_buf;
    }
    if (mkdir(data_dir, 0700) != 0 && access(data_dir, W_OK) != 0) {
        fprintf(stderr, "cannot create %s\n", data_dir);
        return 1;
    }
    memset(&r, 0, sizeof(r));
    r.name = "FLOOD";
    r.ctx = NULL;
    r.get_channels = fl_channels;
    r.add_peer = fl_add_peer;
    r.remove_peer = fl_remove_peer;
    r.receive = fl_receive;
    memset(&prm, 0, sizeof(prm));
    prm.identity = id;
    prm.chain_id = chain32;
    prm.cfg = &cfg;
    prm.listen_ip = "127.0.0.1";
    prm.listen_port = 0;
    prm.external_ip = "";
    prm.data_path = data_dir;
    prm.seq_dir = data_dir;
    prm.open_listener = false;
    prm.n_workers = 0;
    prm.channels = chans;
    prm.n_channels = 1;
    prm.reactors = &r;
    prm.n_reactors = 1;
    if (nodus_p2p_host_init(h, &prm) != 0 || nodus_p2p_host_start(h) != 0) {
        fprintf(stderr, "the p2p host could not start\n");
        nodus_p2p_host_free(h);
        return 1;
    }
    setvbuf(stdout, NULL, _IOLBF, 0);                /* a log file shows each line at once */
    signal(SIGTERM, on_stop);
    signal(SIGINT, on_stop);
    printf("stagef_p2p_flood: identity %s -> %s, mode %s, %" PRIu64 " s, rate %" PRIu64 "/s\n",
           nodus_p2p_host_id(h), target, mode_s, seconds, rate);

    t_start = now_ns();
    t_connect_deadline = t_start + (int64_t)connect_wait * 1000000000LL;
    t_end = 0;
    next_send = 0;
    for (;;) {
        int64_t now = now_ns();
        bool    up;

        if (nodus_p2p_host_poll(h, 1) != 0) {
            fprintf(stderr, "the p2p host stopped\n");
            rc = 1;
            break;
        }
        up = nodus_p2p_host_has_peer(h, target_id);
        if (up && !connected) {
            connected = true;
            ever_connected = true;
            if (t_end == 0) {
                t_end = now + (int64_t)seconds * 1000000000LL;
            }
            if (conns < FLOOD_MAX_CONNS) { per_conn[conns] = 0; }
            conns++;
            cur_items = 0;
            printf("connected (connection %" PRIu64 ")\n", conns);
        } else if (!up && connected) {
            connected = false;
            disconnects++;
            printf("disconnected by the victim after %" PRIu64 " items (connection %" PRIu64 ")\n",
                   cur_items, conns);
        }
        if (!ever_connected && now > t_connect_deadline) {
            printf("NOT CONNECTED within %" PRIu64 " s: no item reached the victim's "
                   "mem_receive (identity not bonded, wrong chain id or address)\n",
                   connect_wait);
            rc = 2;
            break;
        }
        if (g_stop || (t_end != 0 && now >= t_end)) {
            break;
        }
        if (connected && now >= next_report) {       /* once a second, for a script that waits for a count */
            printf("so far %" PRIu64 "\n", sent);
            next_report = now + 1000000000LL;
        }
        if (!connected || (rate != 0 && now < next_send)) {
            continue;
        }
        {
            size_t         mlen = 0;
            uint8_t        item[FLOOD_MEM_RECV_CAP / 8];
            size_t         ilen = 0;
            nodus_v2_spend_built_t built;
            bool           have_item = false;

            memset(&built, 0, sizeof(built));
            if (mode == MODE_GARBAGE) {
                static const uint8_t fam[FLOOD_MARKER_LEN] = {
                    'N','D','S','.','E','N','V','W','I','R','E','.','v','1', 0, 0
                };

                memcpy(item, fam, sizeof(fam));
                if (nodus_random(item + sizeof(fam), 48) != 0) { rc = 1; break; }
                ilen = sizeof(fam) + 48;
                have_item = true;
            } else if (flood_build_spend(bc, &built) == 0 &&
                       built.env_len <= sizeof(item)) {
                memcpy(item, built.env, built.env_len);
                ilen = built.env_len;
                have_item = true;
            }
            nodus_v2_spend_built_free(&built);
            if (!have_item) {
                fprintf(stderr, "could not build an item\n");
                rc = 1;
                break;
            }
            if (flood_wrap(item, ilen, msg, FLOOD_MEM_RECV_CAP, &mlen) != 0) {
                fprintf(stderr, "could not wrap an item\n");
                rc = 1;
                break;
            }
            if (nodus_p2p_host_send(h, target_id, (uint8_t)CMT_MEM_CHANNEL, msg, mlen)) {
                sent++;
                cur_items++;
                if (conns > 0 && conns <= FLOOD_MAX_CONNS) { per_conn[conns - 1] = cur_items; }
            } else {
                send_fail++;
            }
            next_send = rate != 0 ? now + 1000000000LL / (int64_t)rate : 0;
        }
    }

    printf("items sent %" PRIu64 ", send refusals %" PRIu64 ", connections %" PRIu64
           ", disconnects by the victim %" PRIu64 "\n", sent, send_fail, conns, disconnects);
    for (i = 0; i < (int)(conns < FLOOD_MAX_CONNS ? conns : FLOOD_MAX_CONNS); i++) {
        printf("  connection %d: %" PRIu64 " items\n", i + 1, per_conn[i]);
    }
    if (rc == 0 && ever_connected) {
        if (mode == MODE_SPEND_ABSENT && disconnects > 0) {
            printf("VERDICT: the victim disconnected this peer on input-absent items: "
                   "a class that must NOT be counted was counted\n");
            rc = 4;
        } else if (mode == MODE_GARBAGE && disconnects == 0) {
            printf("WARNING: counted-class items (garbage) and the victim never "
                   "disconnected this peer: the identity is exempt (a validator), the "
                   "budget was not reached, the build has no budget, or the work cap "
                   "dropped the items before CheckTx. This run proves nothing about "
                   "the budget.\n");
            rc = 3;
        } else {
            printf("VERDICT: observed; read the victim's log and the harness windows "
                   "for signing and verification counts (this tool asserts nothing)\n");
        }
    }
    nodus_p2p_host_free(h);
    free(msg);
    free(h);
    free(id);
    free(bc);
    return rc;
}
