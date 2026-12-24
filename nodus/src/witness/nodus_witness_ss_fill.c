/**
 * @file nodus_witness_ss_fill.c
 * @brief State sync SS-R: the one-time fill of the retained change pairs.
 *        Contract: nodus_witness_ss_fill.h.
 */

#define _GNU_SOURCE
#include "witness/nodus_witness_ss_fill.h"

#include "witness/nodus_witness_cmt_store.h"
#include "witness/nodus_witness_p2p.h"
#include "witness/nodus_witness_ss_bfclient.h"
#include "witness/nodus_witness_ss_bffetch.h"
#include "witness/nodus_witness_ss_gdoc.h"
#include "witness/nodus_witness_ss_r1.h"
#include "witness/nodus_witness_ss_r1store.h"

#include "dnac/cmt_light_client.h"
#include "dnac/dnac.h"

#include "crypto/utils/qgp_log.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define LOG_TAG "W_SS_FILL"

/* ══ the drain (loop side; also the unit test's seam) ═════════════════ */

bool nss_fill_marker(sqlite3 *db)
{
    uint8_t *b = NULL;
    size_t n = 0;
    bool found = false;

    if (!db) return false;
    if (nss_r1store_get(db, NSS_R1_ROW_FILL, &b, &n, &found) != 0) return false;
    free(b);
    return found;
}

int nss_fill_drain(sqlite3 *db, nss_r1_mem_t *mem, size_t *cursor,
                   size_t max_rows, uint64_t block_protocol, bool *done,
                   bool *gapped)
{
    nss_r1store_ctx_t cx;
    cmt_light_block_buf_t *b;
    size_t n, i, end;
    uint8_t one = 1;
    int rc = -1;

    if (done) *done = false;
    if (gapped) *gapped = false;
    if (!db || !mem || !cursor || max_rows == 0 || !done || !gapped) return -1;
    if (sqlite3_get_autocommit(db) == 0) return -1;     /* never join a txn */
    b = cmt_light_block_buf_new();
    if (!b) return -1;
    if (nss_r1store_ensure(db) != 0 ||
        sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK)
        goto out;
    cx.db = db;
    cx.block_protocol = block_protocol;
    n = nss_r1_mem_count(mem);
    end = *cursor + max_rows < n ? *cursor + max_rows : n;
    for (i = *cursor; i < end; i++) {
        bool found = false;
        int64_t h = nss_r1_mem_height_at(mem, i);

        if (nss_r1_mem_floor(mem, h, b, &found) != CMT_OK || !found ||
            nss_r1store_put_row(&cx, &b->lb) != CMT_OK)
            goto rollback;
    }
    if (end == n) {
        /* the retention tick found a gap (nss_r1store_note_gap) while this
         * fill ran with its older target: the rows stay, the marker does
         * not, and the fill runs again with the new base. Read in THIS
         * transaction, the tick's writes are its own transactions. */
        if (nss_r1store_gap_pending(db))
            *gapped = true;
        else if (nss_r1store_put(db, NSS_R1_ROW_FILL, &one, 1) != 0)
            goto rollback;                               /* marker LAST     */
    }
    if (sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK) {
        *gapped = false;
        goto rollback;
    }
    *cursor = end;
    *done = (end == n);
    rc = 0;
    goto out;
rollback:
    sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
out:
    cmt_light_block_buf_free(b);
    return rc;
}

/* ══ the worker ═══════════════════════════════════════════════════════ */

enum { PH_IDLE = 0, PH_RUNNING, PH_DRAIN, PH_DONE };
enum { WK_RUN = 0, WK_OK, WK_FAILED };

typedef struct {
    nss_bf_fetch_t *f;
    nss_r1_mem_t   *mem;
} fctx_t;

struct nss_fill {
    int       phase;
    unsigned  attempts;
    int64_t   next_check_ms;

    /* worker */
    pthread_t th;
    bool      th_on;
    int       wk;                       /* WK_*, atomic                     */
    int       stop;                     /* atomic                           */
    nss_bf_client_t *client;
    nss_gdoc_t *gd;
    nss_bf_fetch_t *fetch;
    fctx_t    ctx;
    nss_r1_mem_t *mem;
    int64_t   target;
    uint64_t  epoch;
    size_t    cursor;
    char      db_path[640];
};

static int64_t mono_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000 + (int64_t)ts.tv_nsec / 1000000;
}

static int f_fetch(void *c, size_t p, int64_t f, int64_t t, size_t mx,
                   cmt_light_block_buf_t **o, size_t oc, size_t *on, bool *mo)
{
    return nss_bf_fetch_window(((fctx_t *)c)->f, p, f, t, mx, o, oc, on, mo);
}
static int f_range(void *c, size_t p, int64_t *lo, int64_t *hi)
{
    return nss_bf_fetch_range(((fctx_t *)c)->f, p, lo, hi);
}
static void f_reject(void *c, size_t p, int rs, int64_t h)
{
    nss_bf_fetch_reject(((fctx_t *)c)->f, p, rs, h);
}
static int f_put(void *c, const cmt_light_block_t *lb)
{
    return nss_r1_mem_put(((fctx_t *)c)->mem, lb);
}
static int f_floor(void *c, int64_t h, cmt_light_block_buf_t *o, bool *fd)
{
    return nss_r1_mem_floor(((fctx_t *)c)->mem, h, o, fd);
}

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

static void *fill_main(void *arg)
{
    struct nss_fill *f = arg;
    nss_r1_config_t cfg;
    nss_r1_host_t host;
    nss_r1_result_t res;
    nss_r1_t *r1 = NULL;
    size_t clen = 0, alen = 0;
    const uint8_t *cid = nss_gdoc_chain_id(f->gd, &clen);
    const uint8_t *ah = nss_gdoc_app_hash(f->gd, &alen);
    unsigned polls;
    int ok = 0;

    f->fetch = calloc(1, sizeof(*f->fetch));
    if (!f->fetch || alen > CMT_TMHASH_SIZE) goto done;
    for (polls = 0;; polls++) {
        nss_bf_fetch_init(f->fetch, f->client, (uint64_t)CMT_BLOCK_PROTOCOL);
        if (f->fetch->n_peers >= 1) break;
        if (polls >= 100 || __atomic_load_n(&f->stop, __ATOMIC_ACQUIRE))
            goto done;
        {
            struct timespec ts = { 0, 100 * 1000000L };
            nanosleep(&ts, NULL);
        }
    }
    f->ctx.f = f->fetch;
    f->ctx.mem = f->mem;
    memset(&cfg, 0, sizeof(cfg));
    cfg.chain_id = cid;
    cfg.chain_id_len = clen;
    cfg.block_protocol = (uint64_t)CMT_BLOCK_PROTOCOL;
    cfg.initial_height = nss_gdoc_initial_height(f->gd);
    cfg.epoch_length = f->epoch;
    cfg.genesis_set = nss_gdoc_validators(f->gd);
    memcpy(cfg.genesis_app_hash, ah, alen);
    cfg.genesis_app_hash_len = alen;
    cfg.now = wall_now;                 /* read per verification step      */
    cfg.now_ctx = NULL;
    cfg.max_clock_drift = CMT_LIGHT_CLIENT_DEFAULT_MAX_CLOCK_DRIFT;
    cfg.max_requests = 8u * ((uint64_t)f->target / f->epoch + 16u) + 2048u;
    cfg.max_reask = 3;
    cfg.max_examine_attempts = 1;       /* no detector runs in a fill       */
    cfg.min_match = 1;
    memset(&host, 0, sizeof(host));
    host.ctx = &f->ctx;
    host.peer_count = f->fetch->n_peers;
    host.peer_range = f_range;
    host.fetch = f_fetch;
    host.reject_peer = f_reject;
    host.pair_put = f_put;
    host.pair_floor = f_floor;
    r1 = nss_r1_new(&cfg, &host);
    if (!r1) goto done;
    if (nss_r1_anchor(r1, &res) == CMT_OK &&
        nss_r1_walk_to(r1, f->target, &res) == CMT_OK)
        ok = 1;
    else
        QGP_LOG_WARN(LOG_TAG, "the fill walk ended without the pairs (code "
                     "%d, reason %d, height %lld)", res.code, res.reason,
                     (long long)res.height);
done:
    nss_r1_free(r1);
    __atomic_store_n(&f->wk, ok ? WK_OK : WK_FAILED, __ATOMIC_RELEASE);
    return NULL;
}

/* stop and join the worker, free what only it used (the pairs stay) */
static void worker_end(nodus_witness_t *w, struct nss_fill *f)
{
    if (f->client) {
        __atomic_store_n(&f->stop, 1, __ATOMIC_RELEASE);
        nss_bf_client_stop(f->client);
    }
    if (f->th_on) {
        pthread_join(f->th, NULL);
        f->th_on = false;
    }
    free(f->fetch);
    f->fetch = NULL;
    nss_gdoc_free(f->gd);
    f->gd = NULL;
    if (f->client) {
        if (w && w->ss_bf_client == (struct nss_bf_client *)f->client)
            w->ss_bf_client = NULL;
        nss_bf_client_free(f->client);
        f->client = NULL;
    }
}

void nodus_witness_ss_fill_free(nodus_witness_t *w)
{
    struct nss_fill *f;

    if (!w || !(f = w->ss_fill)) return;
    worker_end(w, f);
    nss_r1_mem_free(f->mem);
    free(f);
    w->ss_fill = NULL;
}

/* is a fill due? Sets *target (the base the retention tick starts at) */
static int fill_due(nodus_witness_t *w, int64_t *target, bool *mark_only)
{
    nodus_cmt_store_t st;
    int64_t base;

    *mark_only = false;
    if (nodus_cmt_store_init(&st, w->db, false) != CMT_OK) return -1;
    base = nodus_cmt_bs_base(&st);
    nodus_cmt_store_release(&st);
    if (base < 1) return 0;                       /* no block yet            */
    if (base <= (int64_t)w->v2_initial_height ||
        base <= 1) {                              /* nothing below the base  */
        *mark_only = true;
        return 1;
    }
    *target = base;
    return 1;
}

void nodus_witness_ss_fill_tick(nodus_witness_t *w)
{
    struct nss_fill *f;
    int64_t now;
    int64_t target = 0;
    bool mark_only = false;

    if (!w || !w->db || !w->p2p || !w->v2_successor || w->v2_join.active ||
        !(w->config.state_sync_serve || w->config.state_sync_join))
        return;
    f = w->ss_fill;
    if (!f) {
        f = calloc(1, sizeof(*f));
        if (!f) return;
        w->ss_fill = f;
    }
    now = mono_ms();

    if (f->phase == PH_DONE) {
        /* the retention tick clears the marker when it finds a gap between
         * its watermark and the block-store base (nss_r1store_note_gap): the
         * fill then runs again, so a finished fill keeps looking */
        if (now < f->next_check_ms) return;
        f->next_check_ms = now + NSS_FILL_CHECK_MS;
        if (sqlite3_get_autocommit(w->db) == 0 || nss_fill_marker(w->db))
            return;
        QGP_LOG_INFO(LOG_TAG, "%s", "the fill marker was cleared (a gap "
                     "below the block-store base): the one-time fill runs "
                     "again");
        f->phase = PH_IDLE;
        f->attempts = 0;
        return;
    }

    if (f->phase == PH_RUNNING) {
        nss_bf_io_t io;
        int wk = __atomic_load_n(&f->wk, __ATOMIC_ACQUIRE);

        nodus_witness_ss_bfclient_io(w, &io);
        nss_bf_client_pump(f->client, &io);
        if (wk == WK_RUN) return;
        worker_end(w, f);
        if (wk == WK_OK) {
            f->phase = PH_DRAIN;
            f->cursor = 0;
        } else {
            f->phase = PH_IDLE;
            f->attempts++;
            f->next_check_ms = now + NSS_FILL_RETRY_MS;
            nss_r1_mem_free(f->mem);
            f->mem = NULL;
            QGP_LOG_WARN(LOG_TAG, "the one-time fill failed (attempt %u of "
                         "%u)", f->attempts, NSS_FILL_ATTEMPTS);
        }
        return;
    }

    if (f->phase == PH_DRAIN) {
        bool done = false, gapped = false;

        if (nss_fill_drain(w->db, f->mem, &f->cursor, NSS_FILL_BATCH,
                           (uint64_t)CMT_BLOCK_PROTOCOL, &done,
                           &gapped) != 0)
            return;                    /* a transaction is open: next tick */
        if (done && gapped) {
            /* the rows are kept, no marker: run again to the new base */
            f->attempts++;
            f->next_check_ms = now + NSS_FILL_CHECK_MS;
            nss_r1_mem_free(f->mem);
            f->mem = NULL;
            f->phase = PH_IDLE;
            QGP_LOG_WARN(LOG_TAG, "a gap below the block-store base was "
                         "found while the fill ran: no marker written, the "
                         "fill runs again (attempt %u of %u)", f->attempts,
                         NSS_FILL_ATTEMPTS);
            return;
        }
        if (done) {
            QGP_LOG_INFO(LOG_TAG, "the one-time fill is complete: %zu "
                         "change pairs retained", f->cursor);
            nss_r1_mem_free(f->mem);
            f->mem = NULL;
            f->phase = PH_DONE;
        }
        return;
    }

    /* PH_IDLE: is a fill due? (looked at once a NSS_FILL_CHECK_MS) */
    if (now < f->next_check_ms || f->attempts >= NSS_FILL_ATTEMPTS) return;
    f->next_check_ms = now + NSS_FILL_CHECK_MS;
    if (w->ss_r1_db_seen != (const void *)w->db) return;   /* table not yet */
    if (sqlite3_get_autocommit(w->db) == 0) return;
    if (nss_fill_marker(w->db)) { f->phase = PH_DONE; return; }
    if (fill_due(w, &target, &mark_only) != 1) return;
    if (mark_only) {
        uint8_t one = 1;
        if (nss_r1store_put(w->db, NSS_R1_ROW_FILL, &one, 1) == 0)
            f->phase = PH_DONE;
        return;
    }
    {
        /* a peer that can be asked: one that lists channel 0x62 (a light
         * storage node does not; with only such peers the walk would fail and
         * use up an attempt) */
        nss_bf_io_t io;
        char one[1][NSS_BFC_PEER_CAP];

        nodus_witness_ss_bfclient_io(w, &io);
        if (io.peers(io.ctx, one, 1) < 1 || w->ss_bf_client != NULL)
            return;                    /* no peer to ask / the client is busy */
    }
    /* the target is the base of this moment; a gap the tick finds from now
     * on (a newer base) is recorded for the last batch (nss_fill_drain) */
    if (nss_r1store_gap_clear(w->db) != 0) return;

    {
        const char *p = sqlite3_db_filename(w->db, "main");

        if (!p || strlen(p) >= sizeof(f->db_path)) return;
        snprintf(f->db_path, sizeof(f->db_path), "%s", p);
    }
    f->gd = nss_gdoc_load(f->db_path);
    f->client = nss_bf_client_new();
    f->mem = nss_r1_mem_new((uint64_t)CMT_BLOCK_PROTOCOL);
    f->target = target;
    f->epoch = (uint64_t)DNAC_EPOCH_LENGTH;
    f->wk = WK_RUN;
    f->stop = 0;
    if (!f->gd || !f->client || !f->mem) goto fail;
    w->ss_bf_client = (struct nss_bf_client *)f->client;
    {
        nss_bf_io_t io;
        nodus_witness_ss_bfclient_io(w, &io);
        nss_bf_client_pump(f->client, &io);          /* the peer snapshot   */
    }
    if (pthread_create(&f->th, NULL, fill_main, f) != 0) goto fail;
    f->th_on = true;
    f->phase = PH_RUNNING;
    QGP_LOG_INFO(LOG_TAG, "one-time fill started: the change pairs below "
                 "height %lld are verified from the genesis", (long long)target);
    return;
fail:
    worker_end(w, f);
    nss_r1_mem_free(f->mem);
    f->mem = NULL;
    f->attempts++;
    f->next_check_ms = now + NSS_FILL_RETRY_MS;
}
