/**
 * @file nodus_witness_read_svc.c
 * @brief The client READ service (HF-11 P4 part 1, BUGS.md Z-34) - see
 *        nodus_witness_read_svc.h for the contract.
 */

#include "witness/nodus_witness_read_svc.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sqlite3.h>

#include "crypto/utils/qgp_log.h"
#include "protocol/nodus_tier2.h"
#include "transport/nodus_tcp.h"
#include "witness/nodus_witness_host.h"
#include "witness/nodus_witness_runtime.h"

#define LOG_TAG "WITNESS-READ"

/* ── the method table ──────────────────────────────────────────────── */

static const struct {
    const char          *name;
    nodus_read_method_t  id;
} METHODS[] = {
    { "dnac_supply",               NODUS_READ_M_SUPPLY },
    { "dnac_utxo",                 NODUS_READ_M_UTXO },
    { "dnac_msig_utxo",            NODUS_READ_M_MSIG_UTXO },
    { "dnac_msig_addr_history",    NODUS_READ_M_MSIG_ADDR_HISTORY },
    { "dnac_addr_history",         NODUS_READ_M_ADDR_HISTORY },
    { "dnac_balance",              NODUS_READ_M_BALANCE },
    { "dnac_delegations",          NODUS_READ_M_DELEGATIONS },
    { "dnac_token_list",           NODUS_READ_M_TOKEN_LIST },
    { "dnac_token_info",           NODUS_READ_M_TOKEN_INFO },
    { "dnac_ruleset_info",         NODUS_READ_M_RULESET_INFO },
    { "dnac_name_lookup",          NODUS_READ_M_NAME_LOOKUP },
    { "dnac_name_of",              NODUS_READ_M_NAME_OF },
    { "dnac_validator_list_query", NODUS_READ_M_VALIDATOR_LIST },
};
_Static_assert(sizeof(METHODS) / sizeof(METHODS[0]) ==
                   (size_t)NODUS_READ_M_COUNT - 1,
               "one table row per served method");

nodus_read_method_t nodus_read_method_of(const char *method)
{
    if (!method) return NODUS_READ_M_NONE;
    for (size_t i = 0; i < sizeof(METHODS) / sizeof(METHODS[0]); i++)
        if (strcmp(method, METHODS[i].name) == 0) return METHODS[i].id;
    return NODUS_READ_M_NONE;
}

/* ── what a handler reads of the witness and of the connection ─────── */

void nodus_read_env_capture(const nodus_witness_t *w, nodus_read_env_t *env)
{
    memset(env, 0, sizeof(*env));
    if (!w) return;
    memcpy(env->chain_id, w->chain_id, sizeof(env->chain_id));
    env->v2_successor = w->v2_successor;
    memcpy(env->v2_chain32, w->v2_chain32, sizeof(env->v2_chain32));
    env->v2_chain32_valid = w->v2_chain32_valid;
    env->v2_initial_height = w->v2_initial_height;
    env->addr_history_index = w->host && w->host->config.addr_history_index;
}

void nodus_read_peer_capture(const struct nodus_tcp_conn *conn,
                             nodus_read_peer_t *peer)
{
    memset(peer, 0, sizeof(*peer));
    if (!conn) return;
    peer->set = conn->peer_id_set;
    peer->id = conn->peer_id;
    peer->pk = conn->peer_pk;
}

/* ── the reply sink (thread-local capture) ─────────────────────────── */

static __thread nodus_read_capture_t *t_capture;

void nodus_read_capture_begin(nodus_read_capture_t *cap)
{
    memset(cap, 0, sizeof(*cap));
    t_capture = cap;
}

void nodus_read_capture_end(void)
{
    t_capture = NULL;
}

bool nodus_read_capture_active(void)
{
    return t_capture != NULL;
}

void nodus_read_capture_free(nodus_read_capture_t *cap)
{
    if (!cap) return;
    for (size_t i = 0; i < cap->n; i++) free(cap->frames[i].data);
    free(cap->frames);
    memset(cap, 0, sizeof(*cap));
}

static void capture_add(nodus_read_capture_t *cap, const uint8_t *buf,
                        size_t len)
{
    if (cap->overflow || cap->oom) return;
    if (len > NODUS_READ_SVC_MAX_REPLY ||
        cap->bytes > NODUS_READ_SVC_MAX_REPLY - len) {
        cap->overflow = true;
        return;
    }
    if (cap->n == cap->cap) {
        size_t nc = cap->cap ? cap->cap * 2 : 4;
        nodus_read_frame_t *nf = realloc(cap->frames, nc * sizeof(*nf));
        if (!nf) { cap->oom = true; return; }
        cap->frames = nf;
        cap->cap = nc;
    }
    uint8_t *copy = malloc(len ? len : 1);
    if (!copy) { cap->oom = true; return; }
    if (len) memcpy(copy, buf, len);
    cap->frames[cap->n].data = copy;
    cap->frames[cap->n].len = len;
    cap->n++;
    cap->bytes += len;
}

int nodus_read_reply_send(struct nodus_tcp_conn *conn, const uint8_t *buf,
                          size_t len)
{
    if (t_capture) {
        if (!buf) return -1;
        capture_add(t_capture, buf, len);
        return 0;
    }
    return nodus_tcp_send(conn, buf, len);
}

/* one error frame, the way the handlers' send_error builds it */
static int error_frame(nodus_read_capture_t *cap, uint32_t txn, int code,
                       const char *msg)
{
    uint8_t buf[512];
    size_t len = 0;
    if (nodus_t2_error(txn, code, msg, buf, sizeof(buf), &len) != 0)
        return -1;
    capture_add(cap, buf, len);
    return (cap->oom || cap->overflow) ? -1 : 0;
}

/* ── the service ───────────────────────────────────────────────────── */

enum { JOB_IDLE = 0, JOB_QUEUED = 1, JOB_RUNNING = 2, JOB_DONE = 3 };

typedef struct {
    int                  state;            /* under svc->mu */
    nodus_read_method_t  method;
    uint32_t             txn;
    nodus_read_env_t     env;
    nodus_read_peer_t    peer;
    uint8_t              tag[NODUS_READ_SVC_TAG_MAX];
    size_t               tag_len;
    uint8_t             *payload;          /* malloc'd copy of the request */
    size_t               payload_len;
    nodus_read_capture_t answer;
} job_t;

struct nodus_read_svc;

typedef struct {
    struct nodus_read_svc *svc;
    nodus_witness_t       *ctx;            /* the reader's private context */
    nodus_witness_host_t  *host;           /* its host view (config only)  */
    struct nodus_tcp_conn *conn;           /* its connection shell         */
} reader_t;

struct nodus_read_svc {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    int             stop;
    unsigned        n_readers;
    unsigned        cap;
    job_t          *jobs;
    unsigned       *fifo;                  /* slot indexes, oldest first    */
    unsigned        fifo_head, fifo_count;
    unsigned        free_count;
    reader_t       *readers;
    pthread_t      *th;
    unsigned        started;
    pthread_t       creator;
    atomic_uint_fast64_t submitted, refused_full, refused_size, started_n,
                         finished_n, delivered, dropped, loop_runs;
};

static _Atomic(void (*)(void *, uint32_t)) g_stage_hook;
static _Atomic(void *) g_stage_ctx;

void nodus_read_svc_set_stage_hook(void (*fn)(void *ctx, uint32_t job_txn),
                                   void *ctx)
{
    atomic_store(&g_stage_ctx, ctx);
    atomic_store(&g_stage_hook, fn);
}

/* A private read-only context: a heap witness whose only members set are a
 * SQLITE_OPEN_READONLY connection and the marker that tells
 * nodus_witness_supply_view_get its transaction is the reader's own. The
 * immutable-after-open fields the handlers read are filled per job. */
static nodus_witness_t *reader_ctx_open(const char *db_path)
{
    nodus_witness_t *w = calloc(1, sizeof(*w));   /* multi-MB: heap */
    if (!w) return NULL;
    if (sqlite3_open_v2(db_path, &w->db, SQLITE_OPEN_READONLY, NULL)
        != SQLITE_OK) {
        if (w->db) sqlite3_close(w->db);
        free(w);
        return NULL;
    }
    w->reader_ctx = true;
    return w;
}

static void reader_close(reader_t *r)
{
    if (r->ctx) {
        if (r->ctx->db) sqlite3_close(r->ctx->db);
        free(r->ctx);
    }
    free(r->host);
    free(r->conn);
    memset(r, 0, sizeof(*r));
}

/* run one job on its reader: ONE read transaction, the very handler the
 * loop runs, the frames it sends kept for the loop */
static void run_job(reader_t *r, job_t *j)
{
    nodus_witness_t *w = r->ctx;
    nodus_read_capture_t *ans = &j->answer;
    int in_txn = 0;

    /* what the handlers read of the witness and of the connection */
    memcpy(w->chain_id, j->env.chain_id, sizeof(w->chain_id));
    w->v2_successor = j->env.v2_successor;
    memcpy(w->v2_chain32, j->env.v2_chain32, sizeof(w->v2_chain32));
    w->v2_chain32_valid = j->env.v2_chain32_valid;
    w->v2_initial_height = j->env.v2_initial_height;
    r->host->config.addr_history_index = j->env.addr_history_index;
    r->conn->peer_id_set = j->peer.set;
    r->conn->peer_id = j->peer.id;
    r->conn->peer_pk = j->peer.pk;

    nodus_read_capture_begin(ans);
    if (sqlite3_exec(w->db, "BEGIN", NULL, NULL, NULL) == SQLITE_OK) {
        in_txn = 1;
        /* a deferred BEGIN pins no snapshot until the first read: take it
         * now, so every statement of the handler sees the one snapshot */
        sqlite3_stmt *pin = NULL;
        if (sqlite3_prepare_v2(w->db, "SELECT 1 FROM sqlite_master LIMIT 1",
                               -1, &pin, NULL) == SQLITE_OK) {
            int prc = sqlite3_step(pin);
            sqlite3_finalize(pin);
            if (prc != SQLITE_ROW && prc != SQLITE_DONE) in_txn = 0;
        } else {
            in_txn = 0;
        }
    }
    if (in_txn) {
        void (*hook)(void *, uint32_t) = atomic_load(&g_stage_hook);
        if (hook) hook(atomic_load(&g_stage_ctx), j->txn);
        if (nodus_witness_read_method_run(w, r->conn, j->payload,
                                          j->payload_len, j->method,
                                          j->txn) != 0)
            error_frame(ans, j->txn, NODUS_ERR_INTERNAL_ERROR,
                        "internal error");
    }
    if (sqlite3_get_autocommit(w->db) == 0)
        sqlite3_exec(w->db, "ROLLBACK", NULL, NULL, NULL);
    nodus_read_capture_end();

    if (!in_txn) {
        /* never an empty answer: the asker is told the read failed */
        nodus_read_capture_free(ans);
        QGP_LOG_ERROR(LOG_TAG, "%s", "cannot open a read transaction");
        error_frame(ans, j->txn, NODUS_ERR_INTERNAL_ERROR,
                    "cannot begin a read transaction");
    } else if (ans->overflow || ans->oom) {
        /* never a truncated or partial answer */
        int code = NODUS_ERR_INTERNAL_ERROR;
        const char *msg = ans->overflow ? "answer above the frame ceiling"
                                        : "allocation failed";
        nodus_read_capture_free(ans);
        error_frame(ans, j->txn, code, msg);
    }
}

static void *reader_main(void *arg)
{
    reader_t *r = arg;
    struct nodus_read_svc *svc = r->svc;
    for (;;) {
        pthread_mutex_lock(&svc->mu);
        while (!svc->stop && svc->fifo_count == 0)
            pthread_cond_wait(&svc->cv, &svc->mu);
        if (svc->stop) {
            pthread_mutex_unlock(&svc->mu);
            return NULL;
        }
        unsigned idx = svc->fifo[svc->fifo_head];
        svc->fifo_head = (svc->fifo_head + 1) % svc->cap;
        svc->fifo_count--;
        job_t *j = &svc->jobs[idx];
        j->state = JOB_RUNNING;
        pthread_mutex_unlock(&svc->mu);

        atomic_fetch_add(&svc->started_n, 1);
        if (pthread_equal(pthread_self(), svc->creator))
            atomic_fetch_add(&svc->loop_runs, 1);
        run_job(r, j);
        atomic_fetch_add(&svc->finished_n, 1);

        pthread_mutex_lock(&svc->mu);
        j->state = JOB_DONE;
        pthread_mutex_unlock(&svc->mu);
    }
}

nodus_read_svc_t *nodus_read_svc_new(const char *db_path,
                                     const nodus_read_svc_limits_t *lim)
{
    if (!db_path || !lim || lim->readers == 0 || lim->queue_cap == 0)
        return NULL;
    /* the lazily initialised runtime statics (nodus_witness_runtime.c
     * table_get): initialised here, on the creating thread, before any
     * reader exists; read-only afterwards */
    if (!nodus_runtime_all_table(NULL)) return NULL;

    struct nodus_read_svc *svc = calloc(1, sizeof(*svc));
    if (!svc) return NULL;
    pthread_mutex_init(&svc->mu, NULL);
    pthread_cond_init(&svc->cv, NULL);
    svc->creator = pthread_self();
    svc->n_readers = lim->readers;
    svc->cap = lim->queue_cap;
    svc->free_count = lim->queue_cap;
    svc->jobs = calloc(svc->cap, sizeof(*svc->jobs));
    svc->fifo = calloc(svc->cap, sizeof(*svc->fifo));
    svc->readers = calloc(svc->n_readers, sizeof(*svc->readers));
    svc->th = calloc(svc->n_readers, sizeof(*svc->th));
    if (!svc->jobs || !svc->fifo || !svc->readers || !svc->th) goto bad;
    for (unsigned i = 0; i < svc->n_readers; i++) {
        reader_t *r = &svc->readers[i];
        r->svc = svc;
        r->ctx = reader_ctx_open(db_path);
        r->host = calloc(1, sizeof(*r->host));
        r->conn = calloc(1, sizeof(*r->conn));
        if (!r->ctx || !r->host || !r->conn) goto bad;
        r->ctx->host = r->host;
    }
    for (unsigned i = 0; i < svc->n_readers; i++) {
        if (pthread_create(&svc->th[i], NULL, reader_main,
                           &svc->readers[i]) != 0)
            goto bad;
        svc->started++;
    }
    return svc;
bad:
    nodus_read_svc_free(svc, NULL, NULL);
    return NULL;
}

nodus_read_svc_counters_t nodus_read_svc_counters(nodus_read_svc_t *svc)
{
    nodus_read_svc_counters_t c;
    memset(&c, 0, sizeof(c));
    if (!svc) return c;
    c.submitted = atomic_load(&svc->submitted);
    c.refused_full = atomic_load(&svc->refused_full);
    c.refused_size = atomic_load(&svc->refused_size);
    c.started = atomic_load(&svc->started_n);
    c.finished = atomic_load(&svc->finished_n);
    c.delivered = atomic_load(&svc->delivered);
    c.dropped = atomic_load(&svc->dropped);
    c.loop_runs = atomic_load(&svc->loop_runs);
    return c;
}

int nodus_read_svc_submit(nodus_read_svc_t *svc, nodus_read_method_t m,
                          const nodus_read_env_t *env,
                          const nodus_read_peer_t *peer,
                          const uint8_t *payload, size_t len,
                          uint32_t txn_id, const void *tag, size_t tag_len)
{
    if (!svc || !env || !peer || !payload || m <= NODUS_READ_M_NONE ||
        m >= NODUS_READ_M_COUNT || tag_len > NODUS_READ_SVC_TAG_MAX ||
        (tag_len && !tag))
        return NODUS_READ_SUBMIT_FAULT;
    if (len > NODUS_READ_SVC_MAX_PAYLOAD) {
        atomic_fetch_add(&svc->refused_size, 1);
        return NODUS_READ_SUBMIT_TOO_LARGE;
    }

    pthread_mutex_lock(&svc->mu);
    if (svc->free_count == 0) {
        pthread_mutex_unlock(&svc->mu);
        atomic_fetch_add(&svc->refused_full, 1);
        return NODUS_READ_SUBMIT_FULL;
    }
    job_t *job = NULL;
    unsigned idx = 0;
    for (; idx < svc->cap; idx++)
        if (svc->jobs[idx].state == JOB_IDLE) { job = &svc->jobs[idx]; break; }
    if (!job) {                           /* free_count disagrees: refuse */
        pthread_mutex_unlock(&svc->mu);
        atomic_fetch_add(&svc->refused_full, 1);
        return NODUS_READ_SUBMIT_FULL;
    }
    /* the copy is made under the lock, but only for an admitted request;
     * a refused one allocated nothing */
    uint8_t *copy = malloc(len ? len : 1);
    if (!copy) {
        pthread_mutex_unlock(&svc->mu);
        return NODUS_READ_SUBMIT_FAULT;
    }
    if (len) memcpy(copy, payload, len);
    job->method = m;
    job->txn = txn_id;
    job->env = *env;
    job->peer = *peer;
    if (tag_len) memcpy(job->tag, tag, tag_len);
    job->tag_len = tag_len;
    job->payload = copy;
    job->payload_len = len;
    memset(&job->answer, 0, sizeof(job->answer));
    job->state = JOB_QUEUED;
    svc->free_count--;
    svc->fifo[(svc->fifo_head + svc->fifo_count) % svc->cap] = idx;
    svc->fifo_count++;
    pthread_cond_signal(&svc->cv);
    pthread_mutex_unlock(&svc->mu);
    atomic_fetch_add(&svc->submitted, 1);
    return NODUS_READ_SUBMIT_OK;
}

size_t nodus_read_svc_poll(nodus_read_svc_t *svc, nodus_read_done_fn done,
                           void *user)
{
    size_t n = 0;
    if (!svc || !done) return 0;
    for (unsigned i = 0; i < svc->cap; i++) {
        job_t *j = &svc->jobs[i];
        uint8_t tag[NODUS_READ_SVC_TAG_MAX];
        nodus_read_capture_t answer;
        pthread_mutex_lock(&svc->mu);
        if (j->state != JOB_DONE) { pthread_mutex_unlock(&svc->mu); continue; }
        memcpy(tag, j->tag, sizeof(tag));
        answer = j->answer;                   /* ownership moves out */
        memset(&j->answer, 0, sizeof(j->answer));
        free(j->payload);
        j->payload = NULL;
        j->state = JOB_IDLE;                  /* the slot is free after this */
        svc->free_count++;
        pthread_mutex_unlock(&svc->mu);
        atomic_fetch_add(&svc->delivered, 1);
        done(user, tag, &answer, 0);
        n++;
    }
    return n;
}

static size_t count_state(nodus_read_svc_t *svc, int state)
{
    size_t n = 0;
    if (!svc) return 0;
    pthread_mutex_lock(&svc->mu);
    for (unsigned i = 0; i < svc->cap; i++)
        if (svc->jobs[i].state == state) n++;
    pthread_mutex_unlock(&svc->mu);
    return n;
}

size_t nodus_read_svc_published(nodus_read_svc_t *svc)
{
    return count_state(svc, JOB_DONE);
}

size_t nodus_read_svc_queued(nodus_read_svc_t *svc)
{
    return count_state(svc, JOB_QUEUED);
}

size_t nodus_read_svc_running(nodus_read_svc_t *svc)
{
    return count_state(svc, JOB_RUNNING);
}

int nodus_read_svc_stopping(nodus_read_svc_t *svc)
{
    int s;
    if (!svc) return 0;
    pthread_mutex_lock(&svc->mu);
    s = svc->stop;
    pthread_mutex_unlock(&svc->mu);
    return s;
}

void nodus_read_svc_free(nodus_read_svc_t *svc, nodus_read_done_fn done,
                         void *user)
{
    if (!svc) return;
    pthread_mutex_lock(&svc->mu);
    svc->stop = 1;
    pthread_cond_broadcast(&svc->cv);
    pthread_mutex_unlock(&svc->mu);
    for (unsigned i = 0; i < svc->started; i++) pthread_join(svc->th[i], NULL);
    /* every job that never reached the loop is handed back exactly once */
    for (unsigned i = 0; svc->jobs && i < svc->cap; i++) {
        job_t *j = &svc->jobs[i];
        if (j->state != JOB_IDLE) {
            atomic_fetch_add(&svc->dropped, 1);
            if (done) done(user, j->tag, NULL, 1);
        }
        free(j->payload);
        nodus_read_capture_free(&j->answer);
    }
    for (unsigned i = 0; svc->readers && i < svc->n_readers; i++)
        reader_close(&svc->readers[i]);
    free(svc->readers);
    free(svc->jobs);
    free(svc->fifo);
    free(svc->th);
    pthread_cond_destroy(&svc->cv);
    pthread_mutex_destroy(&svc->mu);
    free(svc);
}

/* ── the witness binding (the loop) ────────────────────────────────── */

/* Who asked. kind 1: the transport's own identity (the session generation
 * the transport stamps in session mode, nodus_tcp.c, and the serial the
 * witness IPC listener stamps into conn->user_data at accept,
 * nodus_witness_ipc.c; a replacement connection in the same slot carries
 * another one). kind 2: the session handle (public key + token) of a
 * transport that carries neither (the combined server's client port), found
 * again through host->find_session_conn - the lookup a delayed
 * dnac_cc_collect reply uses. */
typedef struct {
    struct nodus_tcp *tcp;
    int               slot;
    uint64_t          generation;
    uint64_t          serial;
} conn_id_t;

typedef struct {
    int      kind;
    uint32_t txn;       /* the request's txn: a dropped job still needs it */
    conn_id_t id;
    uint8_t  token[NODUS_SESSION_TOKEN_LEN];
    uint8_t  pk[NODUS_PK_BYTES];
} route_tag_t;

_Static_assert(sizeof(route_tag_t) <= NODUS_READ_SVC_TAG_MAX,
               "the completion tag fits the job slot's tag area");
_Static_assert(sizeof(uintptr_t) >= sizeof(uint64_t),
               "conn->user_data must carry the 64-bit IPC serial untruncated");

enum { ROUTE_TRANSPORT = 1, ROUTE_SESSION = 2 };

/* 0 and *id filled, or -1: neither a generation nor a serial */
static int conn_id_of(struct nodus_tcp_conn *conn, conn_id_t *id)
{
    if (!conn || !conn->tcp_parent) return -1;
    id->tcp = conn->tcp_parent;
    id->slot = conn->slot;
    id->generation = conn->generation;
    id->serial = (uint64_t)(uintptr_t)conn->user_data;
    return (id->generation == 0 && id->serial == 0) ? -1 : 0;
}

static struct nodus_tcp_conn *conn_alive(const conn_id_t *id)
{
    if (!id->tcp || id->slot < 0 || id->slot >= NODUS_TCP_MAX_CONNS)
        return NULL;
    nodus_tcp_conn_t *c = id->tcp->pool[id->slot];
    if (!c || c->close_pending || c->generation != id->generation ||
        (uint64_t)(uintptr_t)c->user_data != id->serial)
        return NULL;
    return c;
}

static void send_error_now(struct nodus_tcp_conn *conn, uint32_t txn,
                           int code, const char *msg)
{
    uint8_t buf[512];
    size_t len = 0;
    if (nodus_t2_error(txn, code, msg, buf, sizeof(buf), &len) == 0)
        nodus_tcp_send(conn, buf, len);
}

static void deliver(void *user, const void *tag, nodus_read_capture_t *ans,
                    int dropped)
{
    nodus_witness_t *w = user;
    /* Runs on the loop thread only: nodus_read_svc_poll is called from the
     * tick, and nodus_read_svc_free (the dropped hand-back) joins its
     * readers before it calls this, from stop_service on the loop. */
    if (tag && (dropped || ans)) {
        route_tag_t t;
        struct nodus_tcp_conn *c = NULL;
        memcpy(&t, tag, sizeof(t));
        if (t.kind == ROUTE_TRANSPORT)
            c = conn_alive(&t.id);
        else if (t.kind == ROUTE_SESSION && w->host &&
                 w->host->find_session_conn)
            c = w->host->find_session_conn(w->host->ctx, t.pk, t.token);
        /* the connection that asked, if it still is: otherwise nothing */
        if (c && !c->close_pending) {
            if (dropped)
                /* the service was stopped under this job (database handle
                 * replaced, limits changed): the one answer it will ever
                 * get. RATE_LIMITED is what the service already answers a
                 * full queue with, and the clients read it as "busy, try
                 * again" (nodus_light_provider.c, the benign class). */
                send_error_now(c, t.txn, NODUS_ERR_RATE_LIMITED,
                               "the read service restarted, retry later");
            else
                for (size_t i = 0; i < ans->n; i++)
                    nodus_tcp_send(c, ans->frames[i].data,
                                   ans->frames[i].len);
        }
    }
    if (ans) nodus_read_capture_free(ans);
}

static void stop_service(nodus_witness_t *w)
{
    nodus_read_svc_t *svc = w->read_svc;
    w->read_svc = NULL;
    w->read_db_seen = NULL;
    nodus_read_svc_free(svc, deliver, w);
}

static void ensure_service(nodus_witness_t *w)
{
    /* a replaced (or closed) database handle: the readers hold connections
     * to the old file */
    if (w->read_svc && w->read_db_seen != (const void *)w->db)
        stop_service(w);
    if (w->read_svc || w->read_readers == 0 || w->read_queue_cap == 0 ||
        !w->db)
        return;
    /* one attempt per database handle */
    if (w->read_db_seen == (const void *)w->db) return;
    w->read_db_seen = w->db;

    const char *path = sqlite3_db_filename(w->db, "main");
    if (!path || !*path) {
        QGP_LOG_WARN(LOG_TAG, "%s", "the chain database is not file-backed: "
                     "client reads stay on the loop");
        return;
    }
    nodus_read_svc_limits_t lim = { w->read_readers, w->read_queue_cap };
    w->read_svc = nodus_read_svc_new(path, &lim);
    if (!w->read_svc)
        QGP_LOG_ERROR(LOG_TAG, "%s", "the read service could not start: "
                      "client reads stay on the loop");
}

int nodus_witness_read_svc_configure(nodus_witness_t *w, unsigned readers,
                                     unsigned queue_cap)
{
    if (!w) return -1;
    if (readers == 0 || queue_cap == 0) {
        readers = 0;
        queue_cap = 0;
    }
    if (w->read_svc &&
        (readers != w->read_readers || queue_cap != w->read_queue_cap))
        stop_service(w);
    w->read_readers = readers;
    w->read_queue_cap = queue_cap;
    ensure_service(w);
    return 0;
}

void nodus_witness_read_svc_tick(nodus_witness_t *w)
{
    if (!w) return;
    ensure_service(w);
    if (w->read_svc) nodus_read_svc_poll(w->read_svc, deliver, w);
}

int nodus_witness_read_svc_running(const nodus_witness_t *w)
{
    return w && w->read_svc != NULL;
}

nodus_read_svc_t *nodus_witness_read_svc_of(const nodus_witness_t *w)
{
    return w ? w->read_svc : NULL;
}

void nodus_witness_read_svc_disable(nodus_witness_t *w)
{
    if (!w) return;
    if (w->read_svc) stop_service(w);
    w->read_readers = 0;
    w->read_queue_cap = 0;
}

int nodus_witness_read_svc_route(nodus_witness_t *w,
                                 struct nodus_tcp_conn *conn,
                                 const uint8_t *payload, size_t len,
                                 nodus_read_method_t m, uint32_t txn_id)
{
    /* a capture on this thread is a caller comparing the inline answer
     * (the tests): serve it inline */
    if (!w || !conn || !payload || !w->read_svc || nodus_read_capture_active())
        return 0;

    route_tag_t t;
    memset(&t, 0, sizeof(t));
    t.txn = txn_id;
    if (conn_id_of(conn, &t.id) == 0) {
        t.kind = ROUTE_TRANSPORT;
    } else if (w->req_sess_pk && w->req_sess_token && w->host &&
               w->host->find_session_conn) {
        t.kind = ROUTE_SESSION;
        memcpy(t.pk, w->req_sess_pk, sizeof(t.pk));
        memcpy(t.token, w->req_sess_token, sizeof(t.token));
    } else {
        /* nothing tells this connection from a replacement: it cannot be
         * answered later, so it is answered now, as before the service */
        return 0;
    }

    nodus_read_env_t env;
    nodus_read_peer_t peer;
    nodus_read_env_capture(w, &env);
    nodus_read_peer_capture(conn, &peer);

    int rc = nodus_read_svc_submit(w->read_svc, m, &env, &peer, payload, len,
                                   txn_id, &t, sizeof(t));
    switch (rc) {
    case NODUS_READ_SUBMIT_OK:
        break;
    case NODUS_READ_SUBMIT_FULL:
        send_error_now(conn, txn_id, NODUS_ERR_RATE_LIMITED,
                       "the read service is busy, retry later");
        break;
    case NODUS_READ_SUBMIT_TOO_LARGE:
        send_error_now(conn, txn_id, NODUS_ERR_PROTOCOL_ERROR,
                       "request too large");
        break;
    default:
        send_error_now(conn, txn_id, NODUS_ERR_INTERNAL_ERROR,
                       "allocation failed");
        break;
    }
    return 1;
}
