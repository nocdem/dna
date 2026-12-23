/**
 * @file nodus_witness_ss_jrun.c
 * @brief State sync: the joiner's run. Contract: nodus_witness_ss_jrun.h.
 */

#define _GNU_SOURCE
#include "witness/nodus_witness_ss_jrun.h"

#include "witness/nodus_witness_db.h"
#include "witness/nodus_witness_ss_backfill.h"
#include "witness/nodus_witness_ss_bfclient.h"
#include "witness/nodus_witness_ss_bffetch.h"
#include "witness/nodus_witness_ss_gdoc.h"
#include "witness/nodus_witness_ss_join.h"
#include "witness/nodus_witness_ss_provider.h"
#include "witness/nodus_witness_ss_r1mem.h"
#include "witness/nodus_witness_ss_r1store.h"
#include "witness/nodus_witness_ss_root.h"
#include "witness/nodus_witness_ss_unit.h"
#include "witness/nodus_witness_v2_gen.h"
#include "witness/nodus_witness_v2_schema.h"
#include "nodus/nodus_chain_config.h"

#include "dnac/cmt_light_client.h"
#include "dnac/cmt_light_store.h"
#include "dnac/cmt_state.h"
#include "dnac/dnac.h"

#include "storage/nodus_fs.h"   /* nodus_fs_mkdir */
#include "crypto/utils/qgp_log.h"

#include <errno.h>
#include <pthread.h>
#include <sqlite3.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define LOG_TAG "W_SS_JRUN"

/* ══ parameters ═══════════════════════════════════════════════════════ */

static cmt_time_t wall_now(void *ctx)
{
    struct timespec ts;
    cmt_time_t t;
    (void)ctx;
    clock_gettime(CLOCK_REALTIME, &ts);
    t.seconds = (int64_t)ts.tv_sec;
    t.nanos = (int32_t)ts.tv_nsec;
    return t;
}

void nss_jrun_params_default(nss_jrun_params_t *p)
{
    memset(p, 0, sizeof(*p));
    p->epoch_length = (uint64_t)DNAC_EPOCH_LENGTH;
    p->evidence_window_n = (int64_t)DNAC_HF10_MAX_AGE_BLOCKS;
    /* plan 4.4 item 2: an honest pruned node keeps 120 960 blocks; a
     * snapshot must lie inside that with a margin of two epochs */
    p->recent_window = 120960;
    p->recent_margin = 2 * (int64_t)DNAC_EPOCH_LENGTH;
    p->block_protocol = (uint64_t)CMT_BLOCK_PROTOCOL;
    p->max_reask = 3;
    p->max_examine_attempts = 3;
    p->trusting_period_ns = (int64_t)48 * 3600 * 1000000000LL;     /* K25-2 */
    /* plan 4.3 item 6: snapshot interval (24 epochs) x E + E */
    p->backwards_cap = 25u * (uint64_t)DNAC_EPOCH_LENGTH;
    p->peer_wait_polls = 600;                                      /* 60 s */
    p->discovery_budget_ms = 300000;                               /* 5 min */
    p->max_walk_requests = 200000;
    p->walk_budget_ms = 1800000;                                   /* 30 min */
    p->detect_fetch_timeout_ms = 4000;
    p->prefetch_window = NSS_PF_WINDOW_MAX;
    p->prefetch_per_peer = NSS_PF_PER_PEER_DEF;
    p->now = wall_now;
}

static nss_jrun_params_t g_params;
static bool g_params_set;

void nss_jrun_params_set(const nss_jrun_params_t *p)
{
    if (p) { g_params = *p; g_params_set = true; }
    else g_params_set = false;
}

void nss_jrun_params_get(nss_jrun_params_t *out)
{
    if (g_params_set) *out = g_params;
    else nss_jrun_params_default(out);
    if (!out->now) out->now = wall_now;
}
#define params_get nss_jrun_params_get

/* ══ the run ══════════════════════════════════════════════════════════ */

enum { K_APP = 0, K_STATE = 1, K_COMMIT = 2, K_N = 3 };
enum { SL_IDLE = 0, SL_QUEUED, SL_RUNNING, SL_OK, SL_REJECT };

typedef struct {
    int      st;
    uint64_t S;
    uint8_t  hash[CMT_TMHASH_SIZE];
    size_t   hash_len;
    void    *handle;
    uint64_t version;
} slot_t;

/* a state / commit handle handed to the syncer */
enum { H_STATE = 0x5354, H_COMMIT = 0x434d };
typedef struct {
    int                  tag;
    cmt_state_storage_t *storage;
    cmt_state_t          st;
} state_h_t;
typedef struct {
    int                    tag;
    cmt_light_block_buf_t *lb;
} commit_h_t;

/* the host rows' shim contexts: one ctx per row table */
typedef struct {
    nss_bf_fetch_t *f;
    nss_r1_mem_t   *mem;
    atomic_int     *abandon;     /* set by the loop (row_poll), read by the walk */
} r1ctx_t;
typedef struct {
    nss_bf_fetch_t      *f;
    nodus_ss_bf_store_t *store;
} bfctx_t;
struct nss_jrun;
typedef struct {
    nss_bf_fetch_t *f;
    size_t          idx;
    struct nss_jrun *r;          /* the run: its backwards prefetch          */
} mpctx_t;

struct nss_jrun {
    nodus_witness_t *w;                       /* loop only                   */
    nss_jrun_params_t prm;
    char     data_dir[512];
    char     restore_dir[560];
    char     restore_path[640];
    char     genesis_path[512];
    uint8_t  chain32[32];
    nss_gdoc_t *gd;
    nss_bf_client_t *client;
    bool     manual;
    int64_t  trust_h;
    uint8_t  trust_hash[64];
    uint64_t back_cap;
    char     light_path[560];
    void    *user;                            /* the loop's bookkeeping     */

    pthread_t th;
    bool      th_on;
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    bool      stop;
    int       state;
    nss_r1_result_t term;
    bool      term_manual;
    int       root_kind;
    slot_t    slot[K_N];
    /* the syncer asked for another snapshot while this one's root walk still
     * ran: the walk stops between two requests (nss_r1_host_t.cancelled).
     * Set under mu with a slot RUNNING, cleared under mu when the worker
     * takes the next request. */
    atomic_int abandon;

    /* finish */
    bool      fin_req;
    int       fin_phase;                      /* FIN_*                        */
    int       fin_result;                     /* 1 done, 0 failed            */
    nodus_ss_app_result_t fin_res;
    void     *fin_state, *fin_commit;
    bool      restore_open;                   /* the loop's open_restore     */

    /* worker-owned */
    nss_bf_fetch_t *fetch;
    r1ctx_t     r1c;
    nss_r1_mem_t *mem;
    nss_root_r1_t *r1;
    nss_root_lc_t *lc;
    cmt_light_store_db_t *lstore_db;
    cmt_light_store_t     lstore;
    nodus_ss_root_source_t src;
    nodus_ss_provider_t   *prov;
    nodus_ss_peer_provider_t *holders;
    cmt_light_client_peer_t  *lcpeers;
    mpctx_t  *mpc;
    int64_t   newest;
    /* the manual / stored root's backwards walk: the light client asks the
     * heights below its first trusted block one at a time; the prefetch
     * (nodus_witness_ss_bffetch.h) has them requested from several peers
     * ahead of it. Worker thread only. */
    nss_pf_t *pf;
    uint64_t  pf_S;                           /* the snapshot it was built for */
    int64_t   pf_top, pf_low;                 /* plan: top, top-1 ... low     */
    cmt_light_block_buf_t *pf_tmp;
    int64_t   pf_last_h;                      /* the last prefetched answer   */
    size_t    pf_last_src;                    /* handed to the light client   */
    bool      pf_last_valid;
};

/* ══ R1 host shims (one ctx per table) ════════════════════════════════ */

static int r1_fetch(void *c, size_t p, int64_t f, int64_t t, size_t mx,
                    cmt_light_block_buf_t **o, size_t oc, size_t *on, bool *mo)
{
    return nss_bf_fetch_window(((r1ctx_t *)c)->f, p, f, t, mx, o, oc, on, mo);
}
static int r1_range(void *c, size_t p, int64_t *lo, int64_t *hi)
{
    return nss_bf_fetch_range(((r1ctx_t *)c)->f, p, lo, hi);
}
static bool r1_cancelled(void *c)
{
    r1ctx_t *x = c;
    return x->abandon && atomic_load(x->abandon) != 0;
}
static void r1_reject(void *c, size_t p, int rs, int64_t h)
{
    nss_bf_fetch_reject(((r1ctx_t *)c)->f, p, rs, h);
}
static int r1_put(void *c, const cmt_light_block_t *lb)
{
    return nss_r1_mem_put(((r1ctx_t *)c)->mem, lb);
}
static int r1_floor(void *c, int64_t h, cmt_light_block_buf_t *o, bool *f)
{
    return nss_r1_mem_floor(((r1ctx_t *)c)->mem, h, o, f);
}

/* ══ the manual root's providers over the 0x62 fetches ════════════════ */

/* The backwards walk of the manual or stored root (plan 4.3 items 4 and 6):
 * the light client fetches one height at a time and checks each (its own
 * ValidateBasic / height / hash-chain checks run on whatever this row
 * returns). With a prefetch running the block may already be here, fetched
 * from another peer: it is copied into the light client's buffer and is as
 * untrusted as a direct answer. A height asked AGAIN right after it was
 * handed out means the light client rejected that block (it then replaces
 * its primary and re-asks): the peer that sent it is blamed and not used
 * for the rest of the walk. Anything not prefetched is asked of the
 * provider's own peer, as before. */
static int mp_fetch(void *ctx, int64_t h, cmt_light_block_buf_t *out,
                    cmt_light_provider_error_t *err)
{
    mpctx_t *m = ctx;
    nss_jrun_t *r = m->r;

    if (r && r->pf && r->pf_tmp && h >= r->pf_low && h <= r->pf_top) {
        cmt_light_block_buf_t *slot[1] = { r->pf_tmp };
        size_t n = 0, src = 0;
        bool more = false;

        if (r->pf_last_valid && r->pf_last_h == h) {
            nss_pf_blame(r->pf, r->pf_last_src);
            QGP_LOG_WARN(LOG_TAG, "height %lld asked again: the block "
                         "peer %zu sent for it was not accepted",
                         (long long)h, r->pf_last_src);
        }
        r->pf_last_valid = false;
        if (nss_pf_take(r->pf, h, h, slot, 1u, &n, &more, &src)) {
            uint8_t *bytes = NULL;
            size_t len = 0;
            bool ok = false;

            r->pf_tmp = slot[0];
            if (n == 1u && r->pf_tmp->lb.signed_header != NULL &&
                r->pf_tmp->lb.signed_header->header != NULL &&
                r->pf_tmp->lb.signed_header->header->height == h &&
                cmt_light_block_encode(&r->pf_tmp->lb, &bytes, &len) ==
                    CMT_OK) {
                ok = cmt_light_block_decode(bytes, len,
                                            r->prm.block_protocol, out) ==
                     CMT_OK;
            }
            free(bytes);
            if (ok) {
                r->pf_last_h = h;
                r->pf_last_src = src;
                r->pf_last_valid = true;
                if (err) {
                    err->code = CMT_LIGHT_PROVIDER_ERR_NONE;
                    err->reason = 0;
                }
                return CMT_OK;
            }
        }
    }
    return nss_bf_fetch_light_block(m->f, m->idx, h, out, err);
}

/* the plan of the backwards walk: top, top - 1, ... low */
static bool back_plan(void *ctx, uint64_t idx, int64_t *from, int64_t *to,
                      size_t *max_count)
{
    const nss_jrun_t *r = ctx;
    int64_t h = r->pf_top - (int64_t)idx;

    if (h < r->pf_low || h < 1) return false;
    *from = h;
    *to = h;
    *max_count = 1u;
    return true;
}

static void back_prefetch_stop(nss_jrun_t *r)
{
    nss_pf_free(r->pf);
    r->pf = NULL;
    cmt_light_block_buf_free(r->pf_tmp);
    r->pf_tmp = NULL;
    r->pf_last_valid = false;
}

/* Start the prefetch of the heights between the light client's first
 * trusted block and snapshot S (the manual / stored root's walk reaches
 * S + 2, S + 1 and S by going down). Nothing to pipeline below two heights
 * or with fewer than two peers: the walk then asks one at a time. */
static void back_prefetch_start(nss_jrun_t *r, uint64_t S)
{
    nss_pf_config_t pc;
    int64_t first = 0, count;

    if (r->pf && r->pf_S == S) return;
    if (r->pf) back_prefetch_stop(r);
    if (r->prm.prefetch_window == 0u || !r->lc ||
        !r->lstore.first_light_block_height || r->fetch->n_peers < 2u) {
        QGP_LOG_INFO(LOG_TAG, "snapshot %llu: no backwards prefetch (window "
                     "%u, light client %s, store query %s, %zu peers)",
                     (unsigned long long)S, r->prm.prefetch_window,
                     r->lc ? "built" : "none",
                     r->lstore.first_light_block_height ? "bound" : "unbound",
                     r->fetch->n_peers);
        return;
    }
    if (r->lstore.first_light_block_height(r->lstore.ctx, &first) != CMT_OK ||
        first <= 1) {
        QGP_LOG_INFO(LOG_TAG, "snapshot %llu: no backwards prefetch (the "
                     "light store's lowest height is %lld)",
                     (unsigned long long)S, (long long)first);
        return;
    }
    /* the heights S, S + 1, S + 2 are the targets: the light client also
     * asks its WITNESSES for them (the cross-check of the target must come
     * from the witness itself), so they are never served from the prefetch;
     * the walk down to S + 3 is only the primary's */
    r->pf_top = first - 1;
    r->pf_low = (int64_t)S + 3;
    count = r->pf_top - r->pf_low + 1;
    if (count < 2) {
        QGP_LOG_INFO(LOG_TAG, "snapshot %llu: no backwards prefetch (%lld "
                     "heights between S + 3 and the root)",
                     (unsigned long long)S, (long long)count);
        return;
    }
    if ((uint64_t)count > r->back_cap) {
        r->pf_low = r->pf_top - (int64_t)r->back_cap + 1;
        count = (int64_t)r->back_cap;
    }
    r->pf_tmp = cmt_light_block_buf_new();
    if (!r->pf_tmp) return;
    memset(&pc, 0, sizeof(pc));
    pc.fetch = nss_bf_fetch_window;
    pc.fetch_ctx = r->fetch;
    pc.plan = back_plan;
    pc.plan_ctx = r;
    pc.n_peers = r->fetch->n_peers;
    pc.window = r->prm.prefetch_window > NSS_PF_WINDOW_MAX
                    ? NSS_PF_WINDOW_MAX : r->prm.prefetch_window;
    pc.per_peer = r->prm.prefetch_per_peer;
    pc.budget = (uint64_t)count + (uint64_t)count / 8u + 8u;
    pc.out_cap = 1u;
    r->pf = nss_pf_new(&pc);
    if (!r->pf) {
        QGP_LOG_WARN(LOG_TAG, "snapshot %llu: the backwards prefetch could "
                     "not start (%lld heights, %zu peers)",
                     (unsigned long long)S, (long long)count,
                     r->fetch->n_peers);
        cmt_light_block_buf_free(r->pf_tmp);
        r->pf_tmp = NULL;
        return;
    }
    r->pf_S = S;
    QGP_LOG_INFO(LOG_TAG, "the backwards walk from height %lld down to %lld "
                 "is prefetched from %zu peers", (long long)first,
                 (long long)r->pf_low, r->fetch->n_peers);
}
static int mp_record(void *ctx, const cmt_pb_evidence_t *ev)
{
    (void)ctx; (void)ev;
    QGP_LOG_ERROR(LOG_TAG, "%s", "the light client recorded a light client "
                  "attack: the join stops (K25-10)");
    return CMT_OK;
}

/* ══ the consensus parameters row of the provider (DV-2) ═══════════════ */

/* The provider asks for the State BEFORE any chunk is applied (plan A3), so
 * the restore database cannot yet say whether the HF-10 evidence update is
 * in force. The row returns the genesis document's parameters (a fixed
 * function of the local document, no peer input); the provider checks them
 * against header(S+1).ConsensusHash, which binds only the block fields and
 * so holds for both candidates. The State is not persisted until
 * jr_finish has replaced the parameters by the fact read from the restored
 * database (nss_gdoc_consensus_params). */
static int jr_params(void *ctx, int64_t height, cmt_consensus_params_t *out)
{
    nss_jrun_t *r = ctx;

    (void)height;
    return nss_gdoc_params0(r->gd, out);
}

/* ══ phase A ══════════════════════════════════════════════════════════ */

static void sleep_ms(long ms)
{
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

static bool stopped(nss_jrun_t *r)
{
    bool s;
    pthread_mutex_lock(&r->mu);
    s = r->stop;
    pthread_mutex_unlock(&r->mu);
    return s;
}

static void set_state(nss_jrun_t *r, int st)
{
    pthread_mutex_lock(&r->mu);
    r->state = st;
    pthread_cond_broadcast(&r->cv);
    pthread_mutex_unlock(&r->mu);
}

static void set_terminal(nss_jrun_t *r, const nss_r1_result_t *res, bool manual)
{
    pthread_mutex_lock(&r->mu);
    r->term = *res;
    r->term_manual = manual;
    r->state = NSS_JR_TERMINAL;
    pthread_cond_broadcast(&r->cv);
    pthread_mutex_unlock(&r->mu);
}

/* the manual or stored root: the one light client over the peers */
static int build_lc(nss_jrun_t *r, bool has_root)
{
    size_t n = r->fetch->n_peers, i, np = 0;
    nss_root_lc_config_t cfg;
    cmt_light_client_error_t err;
    size_t idlen;
    int rc;
    const uint8_t *chain_id = nss_gdoc_chain_id(r->gd, &idlen);

    if (n < 2) {
        QGP_LOG_WARN(LOG_TAG, "%s", "a manual root needs a primary and at "
                     "least one witness (the init agreement of K25 item 9): "
                     "fewer peers are connected");
        return CMT_REJECT;
    }
    r->holders = calloc(n, sizeof(*r->holders));
    r->lcpeers = calloc(n, sizeof(*r->lcpeers));
    r->mpc = calloc(n, sizeof(*r->mpc));
    if (!r->holders || !r->lcpeers || !r->mpc) return CMT_FAULT;
    for (i = 0; i < n; i++) {
        nodus_ss_peer_t pe;
        size_t l = strlen(r->fetch->peers[i]);
        r->mpc[i].f = r->fetch;
        r->mpc[i].idx = i;
        r->mpc[i].r = r;
        memset(&pe, 0, sizeof(pe));
        pe.ctx = &r->mpc[i];
        pe.fetch = mp_fetch;
        pe.record_evidence = mp_record;
        if (nodus_ss_peer_provider_init(&r->holders[np], chain_id, idlen, &pe,
                                        &r->lcpeers[np].provider) != CMT_OK)
            continue;
        r->lcpeers[np].id = (const uint8_t *)r->fetch->peers[i];
        r->lcpeers[np].id_len = l > CMT_LIGHT_CLIENT_PEER_ID_MAX
                                    ? CMT_LIGHT_CLIENT_PEER_ID_MAX : l;
        np++;
    }
    if (np < 2) return CMT_REJECT;

    if (!r->lstore_db) {
        if (cmt_light_store_db_open(r->light_path, chain_id, idlen,
                                    r->prm.block_protocol, &r->lstore_db)
            != CMT_OK) {
            QGP_LOG_ERROR(LOG_TAG, "the light store %s cannot be opened",
                          r->light_path);
            return CMT_FAULT;
        }
        cmt_light_store_db_bind(r->lstore_db, &r->lstore);
    }
    memset(&cfg, 0, sizeof(cfg));
    cfg.chain_id = chain_id;
    cfg.chain_id_len = idlen;
    cfg.trusting_period_ns = r->prm.trusting_period_ns;
    cfg.has_root = has_root;
    if (has_root) {
        cfg.trust_height = r->trust_h;
        memcpy(cfg.trust_hash, r->trust_hash, 64);
    }
    cfg.primary = r->lcpeers[0];
    cfg.witnesses = &r->lcpeers[1];
    cfg.n_witnesses = np - 1;
    cfg.store = &r->lstore;
    cmt_light_client_options_default(&cfg.opts);
    cfg.opts.block_protocol = r->prm.block_protocol;
    cfg.opts.max_trace_len = 64u;
    cfg.opts.max_verify_steps = 4096u;
    cfg.opts.max_skipping_cache = 4096u;
    cfg.opts.max_backwards_steps = r->back_cap;
    cfg.now = r->prm.now;
    cfg.now_ctx = r->prm.now_ctx;
    memset(&err, 0, sizeof(err));
    rc = nss_root_lc_new(&cfg, &r->lc, &err);
    if (rc != CMT_OK) {
        QGP_LOG_WARN(LOG_TAG, "the %s root was refused by the light client "
                     "(code %d)", has_root ? "manual" : "stored", err.code);
        if (err.code == CMT_LIGHT_CLIENT_ERR_ATTACK_LOCKED ||
            err.code == CMT_LIGHT_CLIENT_ERR_LIGHT_CLIENT_ATTACK) {
            nss_r1_result_t t;
            memset(&t, 0, sizeof(t));
            t.code = NSS_R1_ATTACK;
            set_terminal(r, &t, true);
            return CMT_REJECT;
        }
        return rc;
    }
    nss_root_lc_source(r->lc, &r->src);
    return CMT_OK;
}

/* R1: the genesis anchor and the walk to the newest advertised height */
static int build_r1(nss_jrun_t *r)
{
    nss_r1_config_t cfg;
    nss_r1_host_t host;
    nss_r1_result_t res;
    size_t i, alen = 0, clen = 0;
    int64_t newest = 0;
    const uint8_t *ah = nss_gdoc_app_hash(r->gd, &alen);
    const uint8_t *cid = nss_gdoc_chain_id(r->gd, &clen);
    int rc;

    for (i = 0; i < r->fetch->n_peers; i++)
        if (r->fetch->peer_hi[i] > newest) newest = r->fetch->peer_hi[i];
    r->newest = newest;
    r->mem = nss_r1_mem_new(r->prm.block_protocol);
    if (!r->mem) return CMT_FAULT;
    r->r1c.f = r->fetch;
    r->r1c.mem = r->mem;
    r->r1c.abandon = &r->abandon;

    memset(&cfg, 0, sizeof(cfg));
    cfg.chain_id = cid;
    cfg.chain_id_len = clen;
    cfg.block_protocol = r->prm.block_protocol;
    cfg.initial_height = nss_gdoc_initial_height(r->gd);
    cfg.epoch_length = r->prm.epoch_length;
    cfg.genesis_set = nss_gdoc_validators(r->gd);
    if (alen > CMT_TMHASH_SIZE) return CMT_FAULT;
    memcpy(cfg.genesis_app_hash, ah, alen);
    cfg.genesis_app_hash_len = alen;
    cfg.now = r->prm.now;                /* read per verification step     */
    cfg.now_ctx = r->prm.now_ctx;
    cfg.max_clock_drift = CMT_LIGHT_CLIENT_DEFAULT_MAX_CLOCK_DRIFT;
    /* the walk costs about one request per epoch; the detector and its
     * examine walks spend from the same budget (plan 4.4 item 4). The budget
     * is a fixed ceiling, NOT a function of the height a peer advertises: a
     * free identity advertising a huge height must not size what the node
     * spends (PROPOSAL, not a plan figure) */
    cfg.max_requests = r->prm.max_walk_requests;
    cfg.max_reask = r->prm.max_reask;
    cfg.max_examine_attempts = r->prm.max_examine_attempts;
    cfg.min_match = 1;
    cfg.prefetch_window = r->prm.prefetch_window;
    cfg.prefetch_per_peer = r->prm.prefetch_per_peer;

    memset(&host, 0, sizeof(host));
    host.ctx = &r->r1c;
    host.peer_count = r->fetch->n_peers;
    host.peer_range = r1_range;
    host.cancelled = r1_cancelled;
    host.fetch = r1_fetch;
    host.reject_peer = r1_reject;
    host.pair_put = r1_put;
    host.pair_floor = r1_floor;
    r->r1 = nss_root_r1_new(&cfg, &host, r->prm.recent_window,
                            r->prm.recent_margin);
    if (!r->r1) return CMT_FAULT;
    nss_root_r1_source(r->r1, &r->src);

    /* The targets: the distinct advertised heights, highest first (at most
     * four). A peer that advertises a height it cannot serve (a lie, or a
     * node that is behind its own claim) makes the walk to it fail; the
     * walk keeps what it verified, so the next, lower target continues from
     * there. With no advertisement the walk is the anchor alone and the
     * snapshot's own S+2 decides how far it goes. */
    {
        int64_t tg[4] = { 0, 0, 0, 0 };
        size_t nt = 0, k;

        for (i = 0; i < r->fetch->n_peers; i++) {
            int64_t h = r->fetch->peer_hi[i];
            bool seen = false;

            if (h < 1) continue;
            for (k = 0; k < nt; k++) if (tg[k] == h) seen = true;
            if (seen) continue;
            if (nt < 4) { tg[nt++] = h; }
            else if (h > tg[3]) { tg[3] = h; }          /* keep the highest 4 */
            for (k = nt; k-- > 1;)                      /* descending order  */
                if (tg[k] > tg[k - 1]) {
                    int64_t t = tg[k]; tg[k] = tg[k - 1]; tg[k - 1] = t;
                }
        }
        QGP_LOG_INFO(LOG_TAG, "the automatic root: anchoring at the genesis "
                     "and walking to the newest advertised height (%zu "
                     "candidate heights, %zu peers)", nt, r->fetch->n_peers);
        if (nt == 0) tg[nt++] = 0;
        for (k = 0; k < nt; k++) {
            rc = nss_root_r1_walk(r->r1, tg[k], &res);
            if (rc == CMT_OK) {
                /* the newest-height detection now, before READY: an
                 * examination from the pinned genesis must not run on the
                 * syncer's 30 s provider rows (nss_root_r1_screen) */
                rc = nss_root_r1_screen(r->r1, &res);
                if (rc == CMT_OK) return CMT_OK;
                if (rc == CMT_FAULT) return CMT_FAULT;
                QGP_LOG_WARN(LOG_TAG, "the detection at the newest height "
                             "%lld ended the join (code %d, height %lld)",
                             (long long)nss_root_r1_trusted_height(r->r1),
                             res.code, (long long)res.height);
                set_terminal(r, &res, false);
                return CMT_REJECT;
            }
            if (rc == CMT_FAULT) return CMT_FAULT;
            QGP_LOG_WARN(LOG_TAG, "the root walk to height %lld ended without "
                         "a root (code %d, reason %d, height %lld, %llu "
                         "requests)", (long long)tg[k], res.code, res.reason,
                         (long long)res.height,
                         (unsigned long long)res.requests);
            if (res.code == NSS_R1_ATTACK || res.code == NSS_R1_UNRESOLVED) {
                set_terminal(r, &res, false);
                return CMT_REJECT;
            }
            if (res.code == NSS_R1_FAILED &&
                res.reason == NSS_R1_WHY_BAD_ANCHOR)
                return CMT_REJECT;                /* no target can help    */
        }
    }
    return CMT_REJECT;
}

static bool file_exists(const char *p)
{
    struct stat st;
    return stat(p, &st) == 0;
}

static void *jr_main(void *arg);

/* phase A. true = READY */
static bool phase_a(nss_jrun_t *r)
{
    unsigned polls;
    int rc;
    nodus_ss_provider_config_t pc;
    size_t clen = 0;
    const uint8_t *cid = nss_gdoc_chain_id(r->gd, &clen);

    r->fetch = calloc(1, sizeof(*r->fetch));
    if (!r->fetch) return false;
    for (polls = 0;; polls++) {
        nss_bf_fetch_init(r->fetch, r->client, r->prm.block_protocol);
        if (r->prm.fetch_timeout_ns > 0)
            r->fetch->timeout_ns = r->prm.fetch_timeout_ns;
        if (r->prm.fetch_busy_wait_ns > 0)
            r->fetch->busy_wait_ns = r->prm.fetch_busy_wait_ns;
        if (r->fetch->n_peers >= 1) break;
        if (polls >= r->prm.peer_wait_polls || stopped(r)) {
            QGP_LOG_WARN(LOG_TAG, "%s", "no peer answered on the range "
                         "channel in time: the attempt falls back");
            return false;
        }
        sleep_ms(100);
    }

    if (r->manual) {
        rc = build_lc(r, true);
        r->root_kind = NODUS_SS_ROOT_MANUAL;
    } else if (file_exists(r->light_path) &&
               (rc = build_lc(r, false)) == CMT_OK) {
        r->root_kind = NODUS_SS_ROOT_STORED;
    } else {
        if (r->state == NSS_JR_TERMINAL) return false;
        if (r->lc) { nss_root_lc_free(r->lc); r->lc = NULL; }
        rc = build_r1(r);
        r->root_kind = NODUS_SS_ROOT_R1;
        if (rc == CMT_OK && r->prm.fetch_timeout_ns <= 0 &&
            r->prm.detect_fetch_timeout_ms > 0) {
            /* from here the fetches are the detector's compares, which run
             * inside the syncer's 30 s provider row: a short deadline and
             * one BUSY retry per request (worst case about 8.5 s for each
             * silent witness; with four silent witnesses the row's 30 s
             * can be exceeded and that snapshot is rejected - the result
             * stays latched for its S) */
            r->fetch->timeout_ns =
                (int64_t)r->prm.detect_fetch_timeout_ms * 1000000LL;
            r->fetch->busy_retries = 1;
        }
    }
    if (rc != CMT_OK) return false;

    memset(&pc, 0, sizeof(pc));
    pc.chain_id = cid;
    pc.chain_id_len = clen;
    pc.initial_height = nss_gdoc_initial_height(r->gd);
    pc.block_protocol = r->prm.block_protocol;
    pc.min_witnesses = 1;
    pc.root = r->src;
    pc.consensus_params = jr_params;
    pc.params_ctx = r;
    if (nodus_ss_provider_new(&pc, &r->prov) != CMT_OK) return false;
    return true;
}

/* ══ phase B: one provider request ════════════════════════════════════ */

/* R1: prepare(S) before the provider asks; the manual and stored roots need
 * none. CMT_OK = go on. */
static int prepare(nss_jrun_t *r, uint64_t S)
{
    nss_r1_result_t res;
    int rc;

    if (!r->r1) {
        /* a manual or stored root: the backwards walk's prefetch for S */
        back_prefetch_start(r, S);
        return CMT_OK;
    }
    /* the advertised heights as of now, not as of the root's build: the
     * root refuses a snapshot above them at once (nss_root_r1_prepare) */
    nss_bf_fetch_refresh_heights(r->fetch);
    rc = nss_root_r1_prepare(r->r1, (int64_t)S, &res);
    if (rc == CMT_OK) return CMT_OK;
    if (rc == CMT_REJECT &&
        (res.code == NSS_R1_ATTACK || res.code == NSS_R1_UNRESOLVED))
        set_terminal(r, &res, false);
    else if (rc == CMT_REJECT)
        QGP_LOG_WARN(LOG_TAG, "snapshot %llu: no usable root (code %d, "
                     "reason %d)", (unsigned long long)S, res.code,
                     res.reason);
    return rc;
}

/* after a provider error: a terminal outcome of the root */
static void after_error(nss_jrun_t *r, const nodus_ss_error_t *err)
{
    nss_r1_result_t t;

    if (r->r1 && nss_root_r1_terminal(r->r1, &t) != NSS_R1_OK) {
        set_terminal(r, &t, false);
        return;
    }
    if (r->lc && err->code == NODUS_SS_ERR_ROOT &&
        (err->root_code == CMT_LIGHT_CLIENT_ERR_LIGHT_CLIENT_ATTACK ||
         err->root_code == CMT_LIGHT_CLIENT_ERR_ATTACK_LOCKED)) {
        memset(&t, 0, sizeof(t));
        t.code = NSS_R1_ATTACK;
        set_terminal(r, &t, true);
    }
}

static void serve_one(nss_jrun_t *r, int kind, uint64_t S)
{
    nodus_ss_error_t err;
    slot_t out;
    int rc;

    memset(&out, 0, sizeof(out));
    memset(&err, 0, sizeof(err));
    rc = prepare(r, S);
    if (rc != CMT_OK) goto done_reject;
    if (kind == K_APP) {
        out.hash_len = 0;
        rc = nodus_ss_provider_app_hash(r->prov, (int64_t)S, out.hash,
                                        &out.hash_len, &err);
    } else if (kind == K_STATE) {
        state_h_t *h = calloc(1, sizeof(*h));
        if (!h) goto done_reject;
        h->tag = H_STATE;
        h->storage = calloc(1, sizeof(*h->storage));
        if (!h->storage || cmt_state_init(&h->st, h->storage) != CMT_OK) {
            free(h->storage);
            free(h);
            goto done_reject;
        }
        rc = nodus_ss_provider_state(r->prov, (int64_t)S, &h->st, NULL, &err);
        if (rc == CMT_OK) {
            out.handle = h;
            out.version = h->st.version.consensus.app;
        } else {
            free(h->storage);
            free(h);
        }
    } else {
        commit_h_t *h = calloc(1, sizeof(*h));
        if (!h) goto done_reject;
        h->tag = H_COMMIT;
        h->lb = cmt_light_block_buf_new();
        if (!h->lb) { free(h); goto done_reject; }
        rc = nodus_ss_provider_commit(r->prov, (int64_t)S, h->lb, &err);
        if (rc == CMT_OK) out.handle = h;
        else { cmt_light_block_buf_free(h->lb); free(h); }
    }
    if (rc != CMT_OK) {
        QGP_LOG_WARN(LOG_TAG, "the provider refused %s(%llu): code %d at "
                     "height %lld (root code %d)",
                     kind == K_APP ? "AppHash" : kind == K_STATE ? "State"
                                                                  : "Commit",
                     (unsigned long long)S, err.code, (long long)err.height,
                     err.root_code);
        after_error(r, &err);
        goto done_reject;
    }
    pthread_mutex_lock(&r->mu);
    r->slot[kind].hash_len = out.hash_len;
    memcpy(r->slot[kind].hash, out.hash, CMT_TMHASH_SIZE);
    r->slot[kind].handle = out.handle;
    r->slot[kind].version = out.version;
    r->slot[kind].st = SL_OK;
    pthread_cond_broadcast(&r->cv);
    pthread_mutex_unlock(&r->mu);
    return;
done_reject:
    pthread_mutex_lock(&r->mu);
    r->slot[kind].st = SL_REJECT;
    pthread_cond_broadcast(&r->cv);
    pthread_mutex_unlock(&r->mu);
}

/* ══ phase C: the finish ══════════════════════════════════════════════ */

/* the backfill walk's host rows share ONE ctx (a bfctx_t): thin shims split
 * it into the fetch object and the store */
static int bf_fetch(void *c, size_t p, int64_t f, int64_t t, size_t mx,
                    cmt_light_block_buf_t **o, size_t oc, size_t *on, bool *mo)
{
    return nss_bf_fetch_window(((bfctx_t *)c)->f, p, f, t, mx, o, oc, on, mo);
}
static int bf_range(void *c, size_t p, int64_t *lo, int64_t *hi)
{
    return nss_bf_fetch_range(((bfctx_t *)c)->f, p, lo, hi);
}
static void bf_reject(void *c, size_t p, int rs, int64_t h)
{
    nss_bf_fetch_reject(((bfctx_t *)c)->f, p, rs, h);
}
static int bf_emit(void *c, const nodus_ss_bf_row_t *row)
{
    return nodus_ss_bf_store_emit(((bfctx_t *)c)->store, row);
}
static int bf_rooted(void *c, int64_t h, uint8_t out[CMT_TMHASH_SIZE],
                     bool *found)
{
    return nodus_ss_bf_store_rooted_id(((bfctx_t *)c)->store, h, out, found);
}

static void close_witness(nodus_witness_t *R)
{
    if (!R) return;
    R->v2_runtime_table = NULL;
    R->v2_runtime_table_n = 0;
    if (R->db) sqlite3_close(R->db);
    free(R);
}

/* the retained R1 pairs and the scan marks, into the restore database */
static int write_pairs(nss_jrun_t *r, nodus_witness_t *R)
{
    nss_r1store_ctx_t cx;
    cmt_light_block_buf_t *b;
    size_t i, n;
    int rc = -1;
    uint8_t one = 1;

    if (!r->mem) return 0;                       /* a manual root: none     */
    b = cmt_light_block_buf_new();
    if (!b) return -1;
    if (nss_r1store_ensure(R->db) != 0 ||
        sqlite3_exec(R->db, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK)
        goto out;
    cx.db = R->db;
    cx.block_protocol = r->prm.block_protocol;
    n = nss_r1_mem_count(r->mem);
    for (i = 0; i < n; i++) {
        bool found = false;
        int64_t h = nss_r1_mem_height_at(r->mem, i);

        if (nss_r1_mem_floor(r->mem, h, b, &found) != CMT_OK || !found ||
            nss_r1store_put_row(&cx, &b->lb) != CMT_OK)
            goto rollback;
    }
    /* the walk verified every change pair from the genesis to its newest
     * height: the one-time fill is complete, and the retention tick scans
     * on from there */
    if (nss_r1store_scan_put(R->db, nss_root_r1_trusted_height(r->r1)) != 0 ||
        nss_r1store_put(R->db, NSS_R1_ROW_FILL, &one, 1) != 0 ||
        sqlite3_exec(R->db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK)
        goto rollback;
    rc = 0;
    goto out;
rollback:
    sqlite3_exec(R->db, "ROLLBACK", NULL, NULL, NULL);
out:
    cmt_light_block_buf_free(b);
    return rc;
}

static int jr_finish(nss_jrun_t *r)
{
    nodus_witness_t *R = r->fin_res.R;
    uint64_t S = r->fin_res.S;
    nodus_ss_bf_store_t *store = NULL;
    nss_bf_fetch_t *f2 = NULL;
    cmt_light_block_buf_t *nb = NULL;
    nodus_ss_bf_host_t host;
    nodus_ss_bf_config_t cfg;
    nodus_ss_bf_result_t bres;
    bfctx_t bc;
    nodus_ss_unit_in_t in;
    state_h_t *sh = r->fin_state;
    commit_h_t *ch = r->fin_commit;
    size_t clen = 0;
    const uint8_t *cid = nss_gdoc_chain_id(r->gd, &clen);
    int64_t low;
    uint64_t span;
    bool back = false;
    int code = 0, rc, ret = -1;

    if (!R) return -1;
    if (!sh || !ch || prepare(r, S) != CMT_OK) goto out;
    nb = cmt_light_block_buf_new();
    store = calloc(1, sizeof(*store));
    f2 = calloc(1, sizeof(*f2));
    if (!nb || !store || !f2) goto out;
    /* the light-verified header S+1 anchors the backfill walk */
    if (r->src.light_block(r->src.ctx, (int64_t)S + 1, nb, &back, &code)
        != CMT_OK) {
        QGP_LOG_WARN(LOG_TAG, "%s", "header S+1 is no longer available "
                     "from the root");
        goto out;
    }
    /* DV-2: the consensus parameters in force at S+1, from the restored
     * database (its app hash was verified before R was handed over) and the
     * genesis document, then checked against header(S+1).ConsensusHash. The
     * State the provider returned carried the genesis candidate. */
    rc = nss_gdoc_consensus_params(r->gd, R, S + 1,
                                   nb->header.consensus_hash,
                                   nb->header.consensus_hash_len,
                                   &sh->st.consensus_params);
    if (rc != CMT_OK) {
        QGP_LOG_WARN(LOG_TAG, "the consensus parameters at S+1 cannot be "
                     "derived or do not match header S+1 (rc %d)", rc);
        goto out;
    }
    low = nodus_ss_bf_low_height(nss_gdoc_initial_height(r->gd), (int64_t)S,
                                 r->prm.evidence_window_n);
    if (low < 1) goto out;
    span = (uint64_t)((int64_t)S - low + 1);

    nss_bf_fetch_init(f2, r->client, r->prm.block_protocol);
    if (r->prm.fetch_timeout_ns > 0) f2->timeout_ns = r->prm.fetch_timeout_ns;
    if (r->prm.fetch_busy_wait_ns > 0)
        f2->busy_wait_ns = r->prm.fetch_busy_wait_ns;
    if (nodus_ss_bf_store_open(store, R, r->fin_res.app_hash) != 0) goto out;
    {
        /* an initial height of 0 means 1 (nodus_ss_bf_low_height) */
        const int64_t ih = nss_gdoc_initial_height(r->gd);
        store->initial_height = ih == 0 ? 1 : ih;
    }
    bc.f = f2;
    bc.store = store;
    memset(&host, 0, sizeof(host));
    host.ctx = &bc;                          /* the shims split it again    */
    host.peer_count = f2->n_peers;
    host.peer_range = bf_range;
    host.fetch = bf_fetch;
    host.reject_peer = bf_reject;
    host.emit_row = bf_emit;
    host.rooted_block_id = bf_rooted;
    memset(&cfg, 0, sizeof(cfg));
    cfg.chain_id = cid;
    cfg.chain_id_len = clen;
    cfg.block_protocol = r->prm.block_protocol;
    /* G3 bounds of this download: twice the range in blocks, and the
     * requests of that many windows with generous slack for BUSY answers */
    cfg.limits.window = NSS_BF_M;
    cfg.limits.total_max_blocks = 2u * span + 64u;
    cfg.limits.per_peer_max_blocks = cfg.limits.total_max_blocks;
    cfg.limits.total_max_requests = 4u * (span / NSS_BF_M + 16u) + 1024u;
    cfg.limits.per_peer_max_requests = cfg.limits.total_max_requests;
    memset(&bres, 0, sizeof(bres));
    QGP_LOG_INFO(LOG_TAG, "backfill of %llu heights [%lld, %llu] below the "
                 "snapshot over %zu peers", (unsigned long long)span,
                 (long long)low, (unsigned long long)S, f2->n_peers);
    rc = nodus_ss_bf_run(&cfg, &host, nb->lb.signed_header->header, low, &bres);
    if (rc != CMT_OK || bres.code != NODUS_SS_BF_OK) {
        QGP_LOG_WARN(LOG_TAG, "the backfill ended at height %lld (rc %d, "
                     "code %d, %llu requests)", (long long)bres.next_height,
                     rc, bres.code, (unsigned long long)bres.requests);
        (void)nodus_ss_bf_store_close(store, false);
        goto out;
    }
    if (nodus_ss_bf_store_close(store, true) != 0) goto out;

    if (write_pairs(r, R) != 0) {
        QGP_LOG_WARN(LOG_TAG, "%s", "the retained change pairs could not be "
                     "written onto the restore database");
        goto out;
    }

    /* the durable unit (DV-5): one transaction */
    memset(&in, 0, sizeof(in));
    in.S = S;
    memcpy(in.snapshot_hash, r->fin_res.snapshot_hash, 64);
    memcpy(in.app_hash, r->fin_res.app_hash, 64);
    in.state = &sh->st;
    in.seen_commit = ch->lb->lb.signed_header->commit;
    in.header_s = ch->lb->lb.signed_header->header;
    in.block_id_s = &ch->lb->lb.signed_header->commit->block_id;
    in.live_db_path = r->genesis_path;
    if (nodus_ss_unit_write(R, &in) != 0) {
        QGP_LOG_WARN(LOG_TAG, "%s", "the durable unit was not written");
        goto out;
    }
    ret = 0;
out:
    /* the worker owns R from the hand-off on: it is closed here (the file
     * stays for the rename, or for discard) */
    close_witness(R);
    r->fin_res.R = NULL;
    cmt_light_block_buf_free(nb);
    free(store);
    free(f2);
    return ret;
}

/* ══ the worker ═══════════════════════════════════════════════════════ */

enum { FIN_NONE = 0, FIN_REQ, FIN_RUN, FIN_DONE };

static void *jr_main(void *arg)
{
    nss_jrun_t *r = arg;

    if (!phase_a(r)) {
        pthread_mutex_lock(&r->mu);
        if (r->state == NSS_JR_WALKING) r->state = NSS_JR_FAILED;
        pthread_cond_broadcast(&r->cv);
        pthread_mutex_unlock(&r->mu);
        return NULL;
    }
    set_state(r, NSS_JR_READY);
    for (;;) {
        int kind = -1, k;
        uint64_t S = 0;
        bool fin = false;

        pthread_mutex_lock(&r->mu);
        for (;;) {
            if (r->stop) { pthread_mutex_unlock(&r->mu); return NULL; }
            for (k = 0; k < K_N && kind < 0; k++) {
                if (r->slot[k].st == SL_QUEUED) {
                    kind = k;
                    S = r->slot[k].S;
                    r->slot[k].st = SL_RUNNING;
                    atomic_store(&r->abandon, 0);   /* a new request */
                }
            }
            if (kind < 0 && r->fin_phase == FIN_REQ) {
                fin = true;
                r->fin_phase = FIN_RUN;
            }
            if (kind >= 0 || fin) break;
            pthread_cond_wait(&r->cv, &r->mu);
        }
        pthread_mutex_unlock(&r->mu);
        if (kind >= 0) {
            serve_one(r, kind, S);
        } else {
            int rc = jr_finish(r);
            pthread_mutex_lock(&r->mu);
            r->fin_result = rc == 0 ? 1 : 0;
            r->fin_phase = FIN_DONE;
            pthread_cond_broadcast(&r->cv);
            pthread_mutex_unlock(&r->mu);
        }
    }
}

/* ══ the loop's side ══════════════════════════════════════════════════ */

nss_jrun_t *nss_jrun_start(nodus_witness_t *w, const nodus_v2_join_derived_t *d)
{
    nss_jrun_t *r;

    if (!w || !d || !d->valid) return NULL;
    r = calloc(1, sizeof(*r));
    if (!r) return NULL;
    r->w = w;
    params_get(&r->prm);
    snprintf(r->data_dir, sizeof(r->data_dir), "%s", w->data_path);
    snprintf(r->restore_dir, sizeof(r->restore_dir), "%s/.v2join.restore",
             w->data_path);
    snprintf(r->light_path, sizeof(r->light_path), "%s/state_sync_light.db",
             w->data_path);
    snprintf(r->genesis_path, sizeof(r->genesis_path), "%s", d->genesis_path);
    memcpy(r->chain32, d->chain32, 32);
    if (w->config.state_sync_trust_height > 0) {
        r->manual = true;
        r->trust_h = (int64_t)w->config.state_sync_trust_height;
        memcpy(r->trust_hash, w->config.state_sync_trust_hash, 64);
    }
    r->back_cap = w->config.state_sync_backwards_cap > 0
                      ? w->config.state_sync_backwards_cap
                      : r->prm.backwards_cap;
    r->gd = nss_gdoc_load(r->genesis_path);
    r->client = nss_bf_client_new();
    if (!r->gd || !r->client) goto fail;
    pthread_mutex_init(&r->mu, NULL);
    pthread_cond_init(&r->cv, NULL);
    w->ss_bf_client = (struct nss_bf_client *)r->client;
    nss_jrun_pump(r);                   /* the peer snapshot, before the worker */
    if (pthread_create(&r->th, NULL, jr_main, r) != 0) {
        w->ss_bf_client = NULL;
        pthread_cond_destroy(&r->cv);
        pthread_mutex_destroy(&r->mu);
        goto fail;
    }
    r->th_on = true;
    return r;
fail:
    nss_gdoc_free(r->gd);
    nss_bf_client_free(r->client);
    free(r);
    return NULL;
}

void nss_jrun_free(nss_jrun_t *r)
{
    int k;

    if (!r) return;
    pthread_mutex_lock(&r->mu);
    r->stop = true;
    pthread_cond_broadcast(&r->cv);
    pthread_mutex_unlock(&r->mu);
    nss_bf_client_stop(r->client);       /* wakes a fetch waiting for an answer */
    if (r->th_on) pthread_join(r->th, NULL);
    back_prefetch_stop(r);               /* its threads use r->fetch          */
    nodus_ss_provider_free(r->prov);
    nss_root_r1_free(r->r1);
    nss_root_lc_free(r->lc);
    if (r->lstore_db) cmt_light_store_db_close(r->lstore_db);
    nss_r1_mem_free(r->mem);
    free(r->fetch);
    free(r->holders);
    free(r->lcpeers);
    free(r->mpc);
    for (k = 0; k < K_N; k++)
        if (r->slot[k].handle) nss_jrun_row_release(r->slot[k].handle);
    if (r->fin_res.R) close_witness(r->fin_res.R);
    nss_gdoc_free(r->gd);
    if (r->w) r->w->ss_bf_client = NULL;
    nss_bf_client_free(r->client);
    pthread_cond_destroy(&r->cv);
    pthread_mutex_destroy(&r->mu);
    free(r);
}

void *nss_jrun_user(nss_jrun_t *r) { return r ? r->user : NULL; }
void nss_jrun_set_user(nss_jrun_t *r, void *u) { if (r) r->user = u; }

int nss_jrun_state(nss_jrun_t *r)
{
    int s;
    if (!r) return NSS_JR_FAILED;
    pthread_mutex_lock(&r->mu);
    s = r->state;
    pthread_mutex_unlock(&r->mu);
    return s;
}

void nss_jrun_terminal(nss_jrun_t *r, nss_r1_result_t *res, bool *manual)
{
    if (!r) return;
    pthread_mutex_lock(&r->mu);
    if (res) *res = r->term;
    if (manual) *manual = r->term_manual;
    pthread_mutex_unlock(&r->mu);
}

int nss_jrun_root_kind(nss_jrun_t *r)
{
    int k;
    if (!r) return 0;
    pthread_mutex_lock(&r->mu);
    k = r->root_kind;
    pthread_mutex_unlock(&r->mu);
    return k;
}

void nss_jrun_pump(nss_jrun_t *r)
{
    nss_bf_io_t io;
    if (!r) return;
    nodus_witness_ss_bfclient_io(r->w, &io);
    nss_bf_client_pump(r->client, &io);
}

/* ══ the provider rows ════════════════════════════════════════════════ */

static int row_poll(nss_jrun_t *r, int kind, uint64_t S, slot_t *copy)
{
    slot_t *s;
    int ret = CMT_SS_ROW_PENDING;

    if (!r) return CMT_REJECT;
    pthread_mutex_lock(&r->mu);
    s = &r->slot[kind];
    if (r->state == NSS_JR_FAILED || r->state == NSS_JR_TERMINAL) {
        ret = CMT_REJECT;
        goto out;
    }
    if (r->state == NSS_JR_WALKING) goto out;           /* PENDING */
    if (s->st != SL_IDLE && s->S != S) {
        if (s->st == SL_RUNNING) {                      /* the old one runs */
            /* the syncer has moved on: the old root walk must not hold the
             * worker (T-HX15 RUN B); it stops between two requests */
            atomic_store(&r->abandon, 1);
            goto out;
        }
        if (s->st == SL_OK && s->handle) {
            void *h = s->handle;
            s->handle = NULL;
            pthread_mutex_unlock(&r->mu);
            nss_jrun_row_release(h);
            pthread_mutex_lock(&r->mu);
        }
        s->st = SL_IDLE;
    }
    switch (s->st) {
    case SL_IDLE:
        s->S = S;
        s->st = SL_QUEUED;
        pthread_cond_broadcast(&r->cv);
        break;
    case SL_OK:
        *copy = *s;
        s->handle = NULL;
        s->st = SL_IDLE;
        ret = CMT_OK;
        break;
    case SL_REJECT:
        s->st = SL_IDLE;
        ret = CMT_REJECT;
        break;
    default:
        break;                                          /* QUEUED / RUNNING */
    }
out:
    pthread_mutex_unlock(&r->mu);
    return ret;
}

int nss_jrun_row_app_hash(nss_jrun_t *r, uint64_t S, uint8_t out[64], size_t *len)
{
    slot_t c;
    int rc = row_poll(r, K_APP, S, &c);
    if (rc == CMT_OK) { memcpy(out, c.hash, CMT_TMHASH_SIZE); *len = c.hash_len; }
    return rc;
}

int nss_jrun_row_state(nss_jrun_t *r, uint64_t S, void **handle,
                       uint64_t *app_version)
{
    slot_t c;
    int rc = row_poll(r, K_STATE, S, &c);
    if (rc == CMT_OK) { *handle = c.handle; *app_version = c.version; }
    return rc;
}

int nss_jrun_row_commit(nss_jrun_t *r, uint64_t S, void **handle)
{
    slot_t c;
    int rc = row_poll(r, K_COMMIT, S, &c);
    if (rc == CMT_OK) *handle = c.handle;
    return rc;
}

void nss_jrun_row_release(void *handle)
{
    int tag;
    if (!handle) return;
    memcpy(&tag, handle, sizeof(tag));
    if (tag == H_STATE) {
        state_h_t *h = handle;
        free(h->storage);
        free(h);
    } else if (tag == H_COMMIT) {
        commit_h_t *h = handle;
        cmt_light_block_buf_free(h->lb);
        free(h);
    }
}

/* ══ the restore database ═════════════════════════════════════════════ */

int nss_jrun_open_restore(nss_jrun_t *r, uint64_t S, nodus_witness_t **out)
{
    nodus_witness_t *R;
    char hex[33];
    int i;

    (void)S;
    if (!r || !out) return -1;
    R = calloc(1, sizeof(*R));
    if (!R) return -1;
    R->cached_committee_epoch_start = UINT64_MAX;
    R->host = r->w->host;                  /* identity only; no signing here */
    nodus_witness_v2_scratch_clear(r->restore_dir);
    if (nodus_fs_mkdir(r->restore_dir) != 0 && errno != EEXIST) goto fail;
    snprintf(R->data_path, sizeof(R->data_path), "%s", r->restore_dir);
    for (i = 0; i < 16; i++) snprintf(hex + i * 2, 3, "%02x", r->chain32[i]);
    snprintf(r->restore_path, sizeof(r->restore_path), "%s/witness_%s.db",
             r->restore_dir, hex);
    /* the schema-only, genesis-less database the restore decoder fills: the
     * same creation and migrations the derivation of the genesis ran */
    if (nodus_witness_create_chain_db(R, r->chain32) != 0) goto fail;
    R->v2_successor = 1;
    if (nodus_witness_db_migrate_v2s20(R) != 0 ||
        nodus_chain_config_db_migrate(R) != 0 ||
        nodus_witness_db_migrate_v2s22(R) != 0)
        goto fail;
    r->restore_open = true;
    *out = R;
    return 0;
fail:
    close_witness(R);
    nodus_witness_v2_scratch_clear(r->restore_dir);
    return -1;
}

void nss_jrun_close_restore(nss_jrun_t *r, nodus_witness_t *R)
{
    close_witness(R);
    if (r) {
        nodus_witness_v2_scratch_clear(r->restore_dir);
        r->restore_open = false;
    }
}

void nss_jrun_discard(nss_jrun_t *r)
{
    if (r) nodus_witness_v2_scratch_clear(r->restore_dir);
}

/* ══ the finish ═══════════════════════════════════════════════════════ */

int nss_jrun_finish_start(nss_jrun_t *r, const nodus_ss_app_result_t *res,
                          void *state_handle, void *commit_handle)
{
    if (!r || !res || !state_handle || !commit_handle) return -1;
    pthread_mutex_lock(&r->mu);
    if (r->fin_phase != FIN_NONE || r->state != NSS_JR_READY) {
        pthread_mutex_unlock(&r->mu);
        return -1;
    }
    r->fin_res = *res;
    r->fin_state = state_handle;
    r->fin_commit = commit_handle;
    r->fin_phase = FIN_REQ;
    pthread_cond_broadcast(&r->cv);
    pthread_mutex_unlock(&r->mu);
    return 0;
}

int nss_jrun_finish_state(nss_jrun_t *r, const char **restore_path)
{
    int ret = -1;

    if (!r) return 0;
    pthread_mutex_lock(&r->mu);
    if (r->fin_phase == FIN_DONE) {
        ret = r->fin_result;
        if (ret == 1 && restore_path) *restore_path = r->restore_path;
    }
    pthread_mutex_unlock(&r->mu);
    return ret;
}
