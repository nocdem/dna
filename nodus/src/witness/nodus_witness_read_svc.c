/**
 * @file nodus_witness_read_svc.c
 * @brief The client READ service (HF-11 P4 part 1, BUGS.md Z-34) - see
 *        nodus_witness_read_svc.h for the contract.
 */

#include "witness/nodus_witness_read_svc.h"
#include "witness/nodus_witness_handlers.h"   /* the fair admission's hash list flag */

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

/* The class of the asker of the job this thread is running. Thread-local like
 * the capture: a reader runs one job at a time. */
static __thread bool t_job_member;

bool nodus_read_job_member(void)
{
    return t_job_member;
}

void nodus_read_job_set_member(bool member)
{
    t_job_member = member;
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
    t_job_member = j->peer.member;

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
    t_job_member = false;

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
        /* the oldest member's job, else the oldest of all; the order of the
         * others does not change */
        unsigned at = 0;
        for (unsigned i = 0; i < svc->fifo_count; i++)
            if (svc->jobs[svc->fifo[(svc->fifo_head + i) % svc->cap]].peer.member) {
                at = i;
                break;
            }
        unsigned idx = svc->fifo[(svc->fifo_head + at) % svc->cap];
        for (unsigned i = at; i > 0; i--)
            svc->fifo[(svc->fifo_head + i) % svc->cap] =
                svc->fifo[(svc->fifo_head + i - 1) % svc->cap];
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
        m >= NODUS_READ_M_LAST || tag_len > NODUS_READ_SVC_TAG_MAX ||
        (tag_len && !tag))
        return NODUS_READ_SUBMIT_FAULT;
    if (len > NODUS_READ_SVC_MAX_PAYLOAD) {
        atomic_fetch_add(&svc->refused_size, 1);
        return NODUS_READ_SUBMIT_TOO_LARGE;
    }

    pthread_mutex_lock(&svc->mu);
    /* the last slots are for members: other readers cannot fill the table */
    if (svc->free_count <=
        (peer->member ? 0u : svc->cap / NODUS_READ_SVC_MEMBER_PART)) {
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
    uint8_t  hashlist;  /* a table-6 read: the admission is told at the end */
    /* wallet node list plan 7.3: a stranger's rows request: its answer is
     * charged to the byte limits when it is delivered, with the address it
     * was asked from (the way conn_tag_t of nodus_witness_state_proof.c does) */
    uint8_t  rows_stranger;
    uint8_t  addr_set;
    nodus_adm_addr_t addr;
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

/* Is the answer rows, not an error? The first frame is decoded as the client
 * would (type 'r' against 'e'). */
static bool answer_has_rows(const nodus_read_capture_t *ans)
{
    nodus_tier2_msg_t m;
    bool rows;
    memset(&m, 0, sizeof(m));
    if (nodus_t2_decode(ans->frames[0].data, ans->frames[0].len, &m) != 0) {
        nodus_t2_msg_free(&m);
        return false;
    }
    rows = m.type == 'r';
    nodus_t2_msg_free(&m);
    return rows;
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
        /* the one hash list read of the node has ended, whoever is still
         * there to receive it */
        if (t.hashlist)
            nodus_witness_fair_adm_hashlist_done(w);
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
            else {
                /* wallet node list plan 7.3 N-b, N-e: a STRANGER's rows
                 * answer is charged to the strangers' bytes and to its
                 * address's, for the bytes really sent (a frame that
                 * nodus_tcp_send refused is not counted), here on the loop:
                 * the size is known only now. An error answer carries no rows
                 * and is not charged; the other methods, a member's rows, a
                 * dropped job and a dead connection never reach this. */
                const bool charge = t.rows_stranger && ans->n >= 1 &&
                                    answer_has_rows(ans);
                uint64_t sent = 0;
                for (size_t i = 0; i < ans->n; i++)
                    if (nodus_tcp_send(c, ans->frames[i].data,
                                       ans->frames[i].len) == 0)
                        sent += ans->frames[i].len;
                if (charge && sent)
                    nodus_witness_adm_charge(w, t.addr_set ? &t.addr : NULL,
                                             sent);
            }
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
    /* AD-5: the state sync range answers go out on the same pass (a no-op
     * without the node setting state_sync_serve) */
    nodus_witness_ss_bf_tick(w);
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
    nodus_witness_ss_bf_disable(w);     /* the AD-5 readers hold the file too */
}

unsigned nodus_read_svc_idle_readers(nodus_read_svc_t *svc)
{
    unsigned busy = 0;
    if (!svc) return 0;
    pthread_mutex_lock(&svc->mu);
    for (unsigned i = 0; i < svc->cap; i++)
        if (svc->jobs[i].state == JOB_QUEUED || svc->jobs[i].state == JOB_RUNNING)
            busy++;
    pthread_mutex_unlock(&svc->mu);
    return busy >= svc->n_readers ? 0 : svc->n_readers - busy;
}

/* the shared body: 1 queued, 2 refused with the error sent, 0 not routed */
static int route_common(nodus_witness_t *w, struct nodus_tcp_conn *conn,
                        const uint8_t *payload, size_t len,
                        nodus_read_method_t m, uint32_t txn_id, bool member,
                        bool hashlist, bool stranger_rule, unsigned keep_idle,
                        const nodus_adm_charge_t *charge)
{
    /* a capture on this thread is a caller comparing the inline answer
     * (the tests): serve it inline */
    if (!w || !conn || !payload || !w->read_svc || nodus_read_capture_active())
        return 0;

    route_tag_t t;
    memset(&t, 0, sizeof(t));
    t.txn = txn_id;
    t.hashlist = hashlist ? 1 : 0;
    /* the rows method, a stranger: what the admission handed back for the
     * charge travels with the job (the address is not asked for again) */
    if (stranger_rule && !member && charge && charge->stranger) {
        t.rows_stranger = 1;
        t.addr_set = charge->addr_set ? 1 : 0;
        if (charge->addr_set) t.addr = charge->addr;
    }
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

    /* a stranger never takes the last free reader (plan §5.11): refused
     * before anything is copied */
    if (stranger_rule && !member &&
        nodus_read_svc_idle_readers(w->read_svc) <= keep_idle) {
        send_error_now(conn, txn_id, NODUS_ERR_RATE_LIMITED,
                       "the read service is busy, retry later");
        return 2;
    }

    nodus_read_env_t env;
    nodus_read_peer_t peer;
    nodus_read_env_capture(w, &env);
    nodus_read_peer_capture(conn, &peer);
    peer.member = member;

    int rc = nodus_read_svc_submit(w->read_svc, m, &env, &peer, payload, len,
                                   txn_id, &t, sizeof(t));
    switch (rc) {
    case NODUS_READ_SUBMIT_OK:
        return 1;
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
    return 2;
}

int nodus_witness_read_svc_route(nodus_witness_t *w,
                                 struct nodus_tcp_conn *conn,
                                 const uint8_t *payload, size_t len,
                                 nodus_read_method_t m, uint32_t txn_id)
{
    /* the moved methods: every refusal was answered, "taken" either way */
    return route_common(w, conn, payload, len, m, txn_id, false, false,
                        false, 0, NULL) != 0;
}

int nodus_witness_read_svc_route_rows(nodus_witness_t *w,
                                      struct nodus_tcp_conn *conn,
                                      const uint8_t *payload, size_t len,
                                      uint32_t txn_id, bool member,
                                      bool hashlist, unsigned keep_idle,
                                      const nodus_adm_charge_t *charge)
{
    return route_common(w, conn, payload, len, NODUS_READ_M_STORAGE_ROWS,
                        txn_id, member, hashlist, true, keep_idle, charge);
}

/* ══ AD-5 serving: the state sync light-block range answers ═══════════════
 * Contract: nodus_witness_read_svc.h "AD-5 serving". */

#include <time.h>

#include "dnac/cmt_light_block.h"
#include "witness/nodus_witness_cmt_store.h"
#include "witness/nodus_witness_p2p.h"
#include "witness/nodus_witness_ss_r1store.h"

#undef LOG_TAG
#define LOG_TAG "WITNESS-SSBF"

void nodus_ss_bf_svc_limits_default(nodus_ss_bf_svc_limits_t *l)
{
    if (!l) return;
    memset(l, 0, sizeof(*l));
    l->readers = NODUS_SS_BF_DEFAULT_READERS;
    l->queue_cap = NODUS_SS_BF_DEFAULT_QUEUE;
    l->peer_inflight_max = NODUS_SS_BF_DEFAULT_PEER_INFLIGHT;
    l->peers_max = NODUS_SS_BF_DEFAULT_PEERS;
    l->held_bytes_max = NODUS_SS_BF_DEFAULT_HELD_BYTES;
    l->node_rate = NODUS_SS_BF_DEFAULT_NODE_RATE;
    l->node_burst = NODUS_SS_BF_DEFAULT_NODE_BURST;
    l->peer_rate = NODUS_SS_BF_DEFAULT_PEER_RATE;
    l->peer_burst = NODUS_SS_BF_DEFAULT_PEER_BURST;
}

static int64_t mono_now_ns(void *ctx)
{
    struct timespec ts;
    (void)ctx;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

/* ── the build (a reader's job; also the tests') ────────────────────────── */

static int busy_message(uint64_t request_id, uint8_t **msg, size_t *len)
{
    nss_bf_resp_t r;
    memset(&r, 0, sizeof(r));
    r.request_id = request_id;
    r.busy = true;
    size_t n = nss_bf_resp_encoded_len(&r);
    uint8_t *m = n ? malloc(n) : NULL;
    if (!m) return -1;
    if (nss_bf_resp_encode(&r, m, n) != n) { free(m); return -1; }
    *msg = m;
    *len = n;
    return 0;
}

/* one light block of height h from the open snapshot: 1 = built into
 * `*bytes`, 0 = a row is not held, -1 = a read or encode fault */
static int build_one(nodus_cmt_store_t *st, int64_t h, int64_t tip,
                     nodus_cmt_block_meta_t *meta, cmt_commit_sig_t *sigs,
                     cmt_validator_t *vals_storage, uint8_t **bytes,
                     size_t *blen)
{
    bool found = false;
    cmt_commit_t commit;
    cmt_validator_set_t vals;
    cmt_signed_header_t sh;
    cmt_light_block_t lb;
    int crc = nodus_cmt_bs_load_block_meta(st, h, meta, &found);
    if (crc != CMT_OK) return -1;
    if (!found) return 0;
    memset(&commit, 0, sizeof(commit));
    /* the seen commit at the store height, the canonical one below it
     * (rpc/core/blocks.go:166-174, as dnac_light_block) */
    if (h == tip)
        crc = nodus_cmt_bs_load_seen_commit(st, h, sigs, CMT_VALSET_MAX,
                                            &commit, &found);
    else
        crc = nodus_cmt_bs_load_block_commit(st, h, sigs, CMT_VALSET_MAX,
                                             &commit, &found);
    if (crc != CMT_OK) return -1;
    if (!found) return 0;
    if (cmt_validator_set_init(&vals, vals_storage, CMT_VALSET_MAX) != CMT_OK)
        return -1;
    crc = nodus_cmt_ss_load_validators(st, h, &vals);
    if (crc == CMT_REJECT) return 0;
    if (crc != CMT_OK) return -1;
    sh.header = &meta->header;
    sh.commit = &commit;
    lb.signed_header = &sh;
    lb.validator_set = &vals;
    *bytes = NULL;
    *blen = 0;
    if (cmt_light_block_encode(&lb, bytes, blen) != CMT_OK) return -1;
    if (*blen == 0 || *blen > NSS_BF_LB_BOUND) {
        free(*bytes);
        *bytes = NULL;
        return -1;
    }
    return 1;
}

int nodus_ss_light_block_bytes(nodus_cmt_store_t *st, int64_t h, int64_t tip,
                               uint8_t **bytes, size_t *len)
{
    nodus_cmt_block_meta_t *meta = calloc(1, sizeof(*meta));
    cmt_commit_sig_t *sigs = calloc(CMT_VALSET_MAX, sizeof(*sigs));
    cmt_validator_t *vals_storage = calloc(CMT_VALSET_MAX, sizeof(*vals_storage));
    int rc = -1;
    if (st && bytes && len && meta && sigs && vals_storage)
        rc = build_one(st, h, tip, meta, sigs, vals_storage, bytes, len);
    free(vals_storage);
    free(sigs);
    free(meta);
    return rc;
}

/* A retained SS-R change-height block (nodus_witness_ss_r1store.h) of height
 * h, appended to the answer as stored: 1 appended, 0 not retained, -1 fault. */
static int add_retained(sqlite3 *db, int64_t h, nss_bf_resp_t *resp,
                        uint8_t **lbs, int64_t *last)
{
    uint8_t *b = NULL;
    size_t bl = 0;
    bool found = false;
    if (nss_r1store_get(db, h, &b, &bl, &found) != 0) return -1;
    if (!found) return 0;
    if (bl == 0 || bl > NSS_BF_LB_BOUND) {
        free(b);
        return -1;
    }
    lbs[resp->n] = b;
    resp->lb[resp->n] = b;
    resp->lb_len[resp->n] = bl;
    resp->n++;
    *last = h;
    return 1;
}

/* append height h to the answer when its three rows are held; 0 or -1 */
static int add_height(nodus_cmt_store_t *st, int64_t h, int64_t tip,
                      nodus_cmt_block_meta_t *meta, cmt_commit_sig_t *sigs,
                      cmt_validator_t *vals_storage, nss_bf_resp_t *resp,
                      uint8_t **lbs, int64_t *last)
{
    size_t bl = 0;
    int b = build_one(st, h, tip, meta, sigs, vals_storage, &lbs[resp->n],
                      &bl);
    if (b < 0) return -1;
    if (b == 1) {
        resp->lb[resp->n] = lbs[resp->n];
        resp->lb_len[resp->n] = bl;
        resp->n++;
        *last = h;
    }
    return 0;
}

#ifdef QGP_FAULT_INJECT
/* TEST ONLY (-DQGP_FAULT_INJECT=ON, Debug builds; the stagef scenario
 * test_ss_join.sh sets it on ONE node's restart): NODUS_FAULT_SS_DISAGREE=<m>
 * makes this node a provider that DISAGREES: EVERY light block of height
 * h >= m this node serves, in every request shape (a single height, a range,
 * the walk's pair, the detector's examine walk), has its AppHash first byte
 * flipped and the commit's block id recomputed to the new header hash. Such a
 * block still passes LightBlock.ValidateBasic (the header hash matches the
 * commit's block id) but differs from the honest block and fails the
 * signature check: it makes the detector examine the witness and find it bad
 * (nodus_witness_ss_r1.c examine, EX_BAD). No request order decides the
 * outcome (an earlier version latched the first single-height request, so
 * which peer walked mattered). Blocks of height < m are served unchanged. */
static void fault_disagree(nss_bf_resp_t *resp, uint8_t **lbs)
{
    const char *e = getenv("NODUS_FAULT_SS_DISAGREE");
    long long m = e ? strtoll(e, NULL, 10) : 0;
    cmt_light_block_buf_t *b;

    if (m < 1 || resp->n == 0) return;
    b = cmt_light_block_buf_new();
    if (!b) return;
    for (size_t k = 0; k < resp->n; k++) {
        uint8_t id[CMT_TMHASH_SIZE], *nb = NULL;
        size_t nl = 0;
        int64_t h;

        if (cmt_light_block_decode(lbs[k], resp->lb_len[k], CMT_BLOCK_PROTOCOL,
                                   b) != CMT_OK || b->header.app_hash_len == 0)
            continue;
        h = b->header.height;
        if (h < (int64_t)m) continue;
        b->header.app_hash[0] ^= 0x01u;
        if (cmt_header_hash(&b->header, id) != CMT_OK) continue;
        memcpy(b->commit.block_id.hash, id, CMT_TMHASH_SIZE);
        if (cmt_light_block_encode(&b->lb, &nb, &nl) != CMT_OK) continue;
        if (nl == 0 || nl > NSS_BF_LB_BOUND) { free(nb); continue; }
        free(lbs[k]);
        lbs[k] = nb;
        resp->lb[k] = nb;
        resp->lb_len[k] = nl;
        QGP_LOG_WARN(LOG_TAG, "QGP_FAULT_INJECT: serving a disagreeing light "
                     "block at height %lld", (long long)h);
    }
    cmt_light_block_buf_free(b);
}
#endif

int nodus_ss_bf_serve_range(sqlite3 *db, int64_t initial_height,
                            const nss_bf_req_t *req,
                            int64_t (*next_held)(void *ctx, int64_t from),
                            void *extra_ctx, uint8_t **msg, size_t *msg_len,
                            unsigned *built, unsigned *examined)
{
    nodus_cmt_store_t st;
    nodus_cmt_block_meta_t *meta = NULL;
    cmt_commit_sig_t *sigs = NULL;
    cmt_validator_t *vals_storage = NULL;
    uint8_t *lbs[NSS_BF_M];
    nss_bf_resp_t resp;
    int rc = -1;
    int store_ok = 0;

    if (msg) *msg = NULL;
    if (msg_len) *msg_len = 0;
    if (built) *built = 0;
    if (examined) *examined = 0;
    if (!db || !req || !msg || !msg_len || req->max_count < 1 ||
        req->max_count > NSS_BF_M || req->from_height < 1 ||
        req->to_height < req->from_height)
        return -1;
    memset(lbs, 0, sizeof(lbs));
    memset(&resp, 0, sizeof(resp));
    resp.request_id = req->request_id;
    if (sqlite3_get_autocommit(db) != 0) return -1;   /* only a snapshot */

    if (nodus_cmt_store_init(&st, db, false) != CMT_OK) return -1;
    store_ok = 1;
    meta = calloc(1, sizeof(*meta));
    sigs = calloc(CMT_VALSET_MAX, sizeof(*sigs));
    vals_storage = calloc(CMT_VALSET_MAX, sizeof(*vals_storage));
    if (!meta || !sigs || !vals_storage) goto done;

    /* read at init, inside this transaction: the base and the height of the
     * SAME snapshot every row below is read from */
    int64_t base = nodus_cmt_bs_base(&st);
    int64_t tip = nodus_cmt_bs_height(&st);
    int64_t lo = base > 0 ? base : 1;
    int64_t hi = req->to_height < tip ? req->to_height : tip;
    unsigned want = req->max_count;
    int64_t last = 0;
    unsigned budget = want * NSS_BF_EXAM_FACTOR;   /* heights EXAMINED */
    unsigned ex = 0;
    bool more = false;

    /* The work of one request is bounded by heights EXAMINED (each one a
     * store read), not only by blocks built: want x NSS_BF_EXAM_FACTOR.
     *
     * Heights BELOW the base are never served, with two exceptions that
     * are lists, not ranges: the initial height (H:1 survives pruning; on a
     * pruned node its commit does not, so it is then simply absent) and the
     * SS-R retained change pairs, which `next_held` ENUMERATES (the least
     * held height >= from, 0 = none): the cost is one call per candidate,
     * never one per height of the range. Both come first, ascending. A
     * backfilled row below the base is unreachable here (U-8). */
    int64_t below_hi = (lo - 1 < req->to_height) ? lo - 1 : req->to_height;
    int64_t from = req->from_height;
    bool below_open = false;       /* a below-base candidate was left over */
    for (;;) {
        int64_t cand = 0;
        if (initial_height > 0 && initial_height >= from)
            cand = initial_height;
        /* the SS-R retained pairs: the caller's enumerator when given (the
         * tests), else the node's own retention table (one statement; 0 when
         * the table does not exist: before the retention tick's first run) */
        {
            int64_t k = next_held ? next_held(extra_ctx, from)
                                  : nss_r1store_next(db, from);
            if (k >= from && (cand == 0 || k < cand)) cand = k;
        }
        if (cand == 0 || cand > below_hi) break;
        if (resp.n >= want || budget == 0) { below_open = true; break; }
        budget--;
        ex++;
        /* a retained row is served as stored; otherwise the three rows of
         * the CometBFT stores (the initial height) */
        if (!next_held) {
            int ar = add_retained(db, cand, &resp, lbs, &last);
            if (ar < 0) goto done;
            if (ar == 1) { from = cand + 1; continue; }
        }
        if (add_height(&st, cand, tip, meta, sigs, vals_storage, &resp, lbs,
                       &last) != 0)
            goto done;
        from = cand + 1;
    }
    int64_t h = (req->from_height > lo ? req->from_height : lo);
    if (!below_open) {
        for (; h <= hi && resp.n < want && budget > 0; h++) {
            budget--;
            ex++;
            if (add_height(&st, h, tip, meta, sigs, vals_storage, &resp, lbs,
                           &last) != 0)
                goto done;
        }
    }
    /* `more`: a held height may remain above the last one returned - a
     * below-base candidate left over, or an unexamined height of the range */
    more = below_open || h <= hi;
    if (examined) *examined = ex;
    if (resp.n == 0 && more) {
        /* the examined bound ran out before any block: the asker cannot
         * advance on `more` alone, so this is "cannot answer within the
         * bound" (BUSY), not an empty "none held" */
        rc = 1;
        goto done;
    }
    resp.more = more;
#ifdef QGP_FAULT_INJECT
    fault_disagree(&resp, lbs);
#endif
    {
        size_t n = nss_bf_resp_encoded_len(&resp);
        uint8_t *m = n ? malloc(n) : NULL;
        if (!m) goto done;
        if (nss_bf_resp_encode(&resp, m, n) != n) { free(m); goto done; }
        *msg = m;
        *msg_len = n;
        if (built) *built = (unsigned)resp.n;
    }
    rc = 0;
done:
    for (size_t i = 0; i < NSS_BF_M; i++) free(lbs[i]);
    free(vals_storage);
    free(sigs);
    free(meta);
    if (store_ok) nodus_cmt_store_release(&st);
    return rc;
}

/* ── the pool ─────────────────────────────────────────────────────────── */

enum { BJ_IDLE = 0, BJ_QUEUED = 1, BJ_RUNNING = 2, BJ_DONE = 3 };

typedef struct {
    int           state;                    /* under mu */
    unsigned      slot;                     /* requester slot */
    char          peer[NODUS_SS_BF_PEER_ID_CAP];
    nss_bf_req_t  req;
    int64_t       initial_height;
    uint8_t      *answer;                   /* encoded response */
    size_t        answer_len;
} bfjob_t;

typedef struct {
    bool     used;
    char     id[NODUS_SS_BF_PEER_ID_CAP];
    unsigned inflight;                      /* jobs in any non-IDLE state */
    uint64_t tokens;                        /* nano-builds */
    int64_t  last_ns;
} bfpeer_t;

typedef struct {
    struct nodus_ss_bf_svc *svc;
    sqlite3                *db;
} bfreader_t;

struct nodus_ss_bf_svc {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    int             stop;
    nodus_ss_bf_svc_limits_t lim;
    bfjob_t        *jobs;
    bfpeer_t       *peers;
    unsigned        rr;                     /* last served requester slot */
    unsigned        free_count;
    unsigned        queued_count;
    uint64_t        node_tokens;
    int64_t         node_last_ns;
    bool            node_init;
    bfreader_t     *readers;
    pthread_t      *th;
    unsigned        started;
    pthread_t       creator;
    uint64_t        held_bytes;             /* under mu */
    atomic_uint_fast64_t submitted, refused_full, refused_peer, refused_peers,
                         refused_rate_node, refused_rate_peer, refused_held,
                         busy_faults, started_n, finished_n, built_n,
                         delivered, loop_runs, held_peak;
};

static _Atomic(void (*)(void *, const char *, uint64_t)) g_bf_hook;
static _Atomic(void *) g_bf_hook_ctx;

void nodus_ss_bf_svc_set_stage_hook(void (*fn)(void *ctx, const char *peer_id,
                                               uint64_t request_id),
                                    void *ctx)
{
    atomic_store(&g_bf_hook_ctx, ctx);
    atomic_store(&g_bf_hook, fn);
}

/* one reader job: ONE read transaction, the build, the answer kept */
static void bf_run_job(bfreader_t *r, bfjob_t *j)
{
    sqlite3 *db = r->db;
    uint8_t *msg = NULL;
    size_t len = 0;
    unsigned built = 0;
    int ok = -1;
    int in_txn = 0;

    if (sqlite3_exec(db, "BEGIN", NULL, NULL, NULL) == SQLITE_OK) {
        sqlite3_stmt *pin = NULL;
        in_txn = 1;
        /* a deferred BEGIN pins no snapshot until the first read */
        if (sqlite3_prepare_v2(db, "SELECT 1 FROM sqlite_master LIMIT 1", -1,
                               &pin, NULL) == SQLITE_OK) {
            int prc = sqlite3_step(pin);
            sqlite3_finalize(pin);
            if (prc != SQLITE_ROW && prc != SQLITE_DONE) in_txn = 0;
        } else {
            in_txn = 0;
        }
    }
    if (in_txn) {
        void (*hook)(void *, const char *, uint64_t) = atomic_load(&g_bf_hook);
        if (hook) hook(atomic_load(&g_bf_hook_ctx), j->peer, j->req.request_id);
        ok = nodus_ss_bf_serve_range(db, j->initial_height, &j->req, NULL,
                                     NULL, &msg, &len, &built, NULL);
    }
    if (sqlite3_get_autocommit(db) == 0)
        sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    atomic_fetch_add(&r->svc->built_n, built);
    if (ok != 0) {
        free(msg);
        msg = NULL;
        /* ok == 1: the examined bound ran out (BUSY, not a fault) */
        if (ok < 0) atomic_fetch_add(&r->svc->busy_faults, 1);
        if (busy_message(j->req.request_id, &msg, &len) != 0) {
            msg = NULL;
            len = 0;
        }
    }
    j->answer = msg;
    j->answer_len = len;
}

/* the next queued job in ROUND-ROBIN order over requester slots; under mu */
static bfjob_t *bf_pick(struct nodus_ss_bf_svc *svc)
{
    unsigned np = svc->lim.peers_max;
    for (unsigned k = 1; k <= np; k++) {
        unsigned slot = (svc->rr + k) % np;
        for (unsigned i = 0; i < svc->lim.queue_cap; i++) {
            bfjob_t *j = &svc->jobs[i];
            if (j->state == BJ_QUEUED && j->slot == slot) {
                svc->rr = slot;
                return j;
            }
        }
    }
    return NULL;
}

static void *bf_reader_main(void *arg)
{
    bfreader_t *r = arg;
    struct nodus_ss_bf_svc *svc = r->svc;
    for (;;) {
        pthread_mutex_lock(&svc->mu);
        while (!svc->stop && svc->queued_count == 0)
            pthread_cond_wait(&svc->cv, &svc->mu);
        if (svc->stop) {
            pthread_mutex_unlock(&svc->mu);
            return NULL;
        }
        bfjob_t *j = bf_pick(svc);
        if (!j) {                           /* queued_count disagrees */
            svc->queued_count = 0;
            pthread_mutex_unlock(&svc->mu);
            continue;
        }
        j->state = BJ_RUNNING;
        svc->queued_count--;
        pthread_mutex_unlock(&svc->mu);

        atomic_fetch_add(&svc->started_n, 1);
        if (pthread_equal(pthread_self(), svc->creator))
            atomic_fetch_add(&svc->loop_runs, 1);
        bf_run_job(r, j);
        atomic_fetch_add(&svc->finished_n, 1);

        pthread_mutex_lock(&svc->mu);
        /* queued bytes: a finished answer over the bound becomes BUSY */
        if (j->answer &&
            svc->held_bytes + j->answer_len > svc->lim.held_bytes_max) {
            uint8_t *m = NULL;
            size_t l = 0;
            atomic_fetch_add(&svc->refused_held, 1);
            free(j->answer);
            j->answer = NULL;
            j->answer_len = 0;
            if (busy_message(j->req.request_id, &m, &l) == 0) {
                j->answer = m;
                j->answer_len = l;
            }
        }
        svc->held_bytes += j->answer_len;
        {
            uint64_t peak = atomic_load(&svc->held_peak);
            if (svc->held_bytes > peak) atomic_store(&svc->held_peak, svc->held_bytes);
        }
        j->state = BJ_DONE;
        pthread_mutex_unlock(&svc->mu);
    }
}

nodus_ss_bf_svc_t *nodus_ss_bf_svc_new(const char *db_path,
                                       const nodus_ss_bf_svc_limits_t *lim)
{
    if (!db_path || !lim || lim->readers == 0 || lim->queue_cap == 0 ||
        lim->peer_inflight_max == 0 || lim->peers_max == 0 ||
        lim->held_bytes_max == 0 || lim->node_rate == 0 ||
        lim->node_burst == 0 || lim->peer_rate == 0 || lim->peer_burst == 0)
        return NULL;
    struct nodus_ss_bf_svc *svc = calloc(1, sizeof(*svc));
    if (!svc) return NULL;
    pthread_mutex_init(&svc->mu, NULL);
    pthread_cond_init(&svc->cv, NULL);
    svc->creator = pthread_self();
    svc->lim = *lim;
    if (!svc->lim.now_ns) svc->lim.now_ns = mono_now_ns;
    svc->free_count = lim->queue_cap;
    svc->rr = lim->peers_max - 1;           /* the first pick is slot 0 */
    svc->jobs = calloc(lim->queue_cap, sizeof(*svc->jobs));
    svc->peers = calloc(lim->peers_max, sizeof(*svc->peers));
    svc->readers = calloc(lim->readers, sizeof(*svc->readers));
    svc->th = calloc(lim->readers, sizeof(*svc->th));
    if (!svc->jobs || !svc->peers || !svc->readers || !svc->th) goto bad;
    for (unsigned i = 0; i < lim->readers; i++) {
        svc->readers[i].svc = svc;
        if (sqlite3_open_v2(db_path, &svc->readers[i].db,
                            SQLITE_OPEN_READONLY, NULL) != SQLITE_OK)
            goto bad;
    }
    for (unsigned i = 0; i < lim->readers; i++) {
        if (pthread_create(&svc->th[i], NULL, bf_reader_main,
                           &svc->readers[i]) != 0)
            goto bad;
        svc->started++;
    }
    return svc;
bad:
    nodus_ss_bf_svc_free(svc);
    return NULL;
}

/* a bucket in nano-builds; refill is exact integer arithmetic and never
 * overflows: a refill that would reach the cap sets it, one below adds less
 * than the cap */
static void bf_refill(uint64_t *tokens, int64_t *last, bool *init,
                      uint32_t rate, uint32_t burst, int64_t now)
{
    const uint64_t cap = (uint64_t)burst * 1000000000ull;
    if (init && !*init) { *tokens = cap; *last = now; *init = true; return; }
    int64_t el = now > *last ? now - *last : 0;
    *last = now > *last ? now : *last;
    if (*tokens >= cap) { *tokens = cap; return; }
    if ((uint64_t)el >= (cap - *tokens) / rate + 1u) *tokens = cap;
    else *tokens += (uint64_t)el * rate;
}

int nodus_ss_bf_svc_submit(nodus_ss_bf_svc_t *svc, const char *peer_id,
                           const nss_bf_req_t *req, int64_t initial_height)
{
    if (!svc || !peer_id || !req || strlen(peer_id) >= NODUS_SS_BF_PEER_ID_CAP ||
        req->max_count < 1 || req->max_count > NSS_BF_M ||
        req->from_height < 1 || req->to_height < req->from_height)
        return NODUS_SS_BF_SUBMIT_FAULT;
    uint64_t span = (uint64_t)req->to_height - (uint64_t)req->from_height + 1u;
    uint32_t cost = span < req->max_count ? (uint32_t)span : req->max_count;
    int64_t now = svc->lim.now_ns(svc->lim.now_ctx);
    int rc = NODUS_SS_BF_SUBMIT_OK;

    pthread_mutex_lock(&svc->mu);
    /* the requester's slot */
    bfpeer_t *p = NULL;
    unsigned slot = 0;
    for (unsigned i = 0; i < svc->lim.peers_max; i++)
        if (svc->peers[i].used && strcmp(svc->peers[i].id, peer_id) == 0) {
            p = &svc->peers[i];
            slot = i;
            break;
        }
    if (!p) {
        for (unsigned i = 0; i < svc->lim.peers_max; i++)
            if (!svc->peers[i].used) { p = &svc->peers[i]; slot = i; break; }
        if (!p)                              /* reclaim an idle requester */
            for (unsigned i = 0; i < svc->lim.peers_max; i++)
                if (svc->peers[i].inflight == 0) {
                    p = &svc->peers[i];
                    slot = i;
                    break;
                }
        if (!p) {
            rc = NODUS_SS_BF_SUBMIT_BUSY_PEERS;
            atomic_fetch_add(&svc->refused_peers, 1);
            goto out;
        }
        memset(p, 0, sizeof(*p));
        p->used = true;
        snprintf(p->id, sizeof(p->id), "%s", peer_id);
        p->tokens = (uint64_t)svc->lim.peer_burst * 1000000000ull;
        p->last_ns = now;
    }
    if (p->inflight >= svc->lim.peer_inflight_max) {
        rc = NODUS_SS_BF_SUBMIT_BUSY_PEER;
        atomic_fetch_add(&svc->refused_peer, 1);
        goto out;
    }
    if (svc->free_count == 0) {
        rc = NODUS_SS_BF_SUBMIT_BUSY_FULL;
        atomic_fetch_add(&svc->refused_full, 1);
        goto out;
    }
    bf_refill(&svc->node_tokens, &svc->node_last_ns, &svc->node_init,
              svc->lim.node_rate, svc->lim.node_burst, now);
    bf_refill(&p->tokens, &p->last_ns, NULL, svc->lim.peer_rate,
              svc->lim.peer_burst, now);
    {
        const uint64_t c = (uint64_t)cost * 1000000000ull;
        if (svc->node_tokens < c) {
            rc = NODUS_SS_BF_SUBMIT_BUSY_RATE;
            atomic_fetch_add(&svc->refused_rate_node, 1);
            goto out;
        }
        if (p->tokens < c) {
            rc = NODUS_SS_BF_SUBMIT_BUSY_RATE;
            atomic_fetch_add(&svc->refused_rate_peer, 1);
            goto out;
        }
        svc->node_tokens -= c;
        p->tokens -= c;
    }
    {
        bfjob_t *j = NULL;
        for (unsigned i = 0; i < svc->lim.queue_cap; i++)
            if (svc->jobs[i].state == BJ_IDLE) { j = &svc->jobs[i]; break; }
        if (!j) {                           /* free_count disagrees: refuse */
            rc = NODUS_SS_BF_SUBMIT_BUSY_FULL;
            atomic_fetch_add(&svc->refused_full, 1);
            goto out;
        }
        memset(j, 0, sizeof(*j));
        j->slot = slot;
        snprintf(j->peer, sizeof(j->peer), "%s", peer_id);
        j->req = *req;
        j->initial_height = initial_height;
        j->state = BJ_QUEUED;
        p->inflight++;
        svc->free_count--;
        svc->queued_count++;
        atomic_fetch_add(&svc->submitted, 1);
        pthread_cond_signal(&svc->cv);
    }
out:
    pthread_mutex_unlock(&svc->mu);
    return rc;
}

size_t nodus_ss_bf_svc_poll(nodus_ss_bf_svc_t *svc, nodus_ss_bf_done_fn done,
                            void *user)
{
    size_t n = 0;
    if (!svc || !done) return 0;
    for (unsigned i = 0; i < svc->lim.queue_cap; i++) {
        bfjob_t *j = &svc->jobs[i];
        char peer[NODUS_SS_BF_PEER_ID_CAP];
        uint8_t *ans;
        size_t len;
        pthread_mutex_lock(&svc->mu);
        if (j->state != BJ_DONE) { pthread_mutex_unlock(&svc->mu); continue; }
        memcpy(peer, j->peer, sizeof(peer));
        ans = j->answer;
        len = j->answer_len;
        j->answer = NULL;
        j->answer_len = 0;
        svc->held_bytes -= len;
        if (svc->peers[j->slot].inflight > 0) svc->peers[j->slot].inflight--;
        j->state = BJ_IDLE;
        svc->free_count++;
        pthread_mutex_unlock(&svc->mu);
        atomic_fetch_add(&svc->delivered, 1);
        if (ans) done(user, peer, ans, len);
        free(ans);
        n++;
    }
    return n;
}

nodus_ss_bf_counters_t nodus_ss_bf_svc_counters(nodus_ss_bf_svc_t *svc)
{
    nodus_ss_bf_counters_t c;
    memset(&c, 0, sizeof(c));
    if (!svc) return c;
    c.submitted = atomic_load(&svc->submitted);
    c.refused_full = atomic_load(&svc->refused_full);
    c.refused_peer = atomic_load(&svc->refused_peer);
    c.refused_peers = atomic_load(&svc->refused_peers);
    c.refused_rate_node = atomic_load(&svc->refused_rate_node);
    c.refused_rate_peer = atomic_load(&svc->refused_rate_peer);
    c.refused_held = atomic_load(&svc->refused_held);
    c.busy_faults = atomic_load(&svc->busy_faults);
    c.started = atomic_load(&svc->started_n);
    c.finished = atomic_load(&svc->finished_n);
    c.built = atomic_load(&svc->built_n);
    c.delivered = atomic_load(&svc->delivered);
    c.loop_runs = atomic_load(&svc->loop_runs);
    c.held_bytes_peak = atomic_load(&svc->held_peak);
    pthread_mutex_lock(&svc->mu);
    c.held_bytes = svc->held_bytes;
    pthread_mutex_unlock(&svc->mu);
    return c;
}

static size_t bf_count(nodus_ss_bf_svc_t *svc, int state)
{
    size_t n = 0;
    if (!svc) return 0;
    pthread_mutex_lock(&svc->mu);
    for (unsigned i = 0; i < svc->lim.queue_cap; i++)
        if (svc->jobs[i].state == state) n++;
    pthread_mutex_unlock(&svc->mu);
    return n;
}
size_t nodus_ss_bf_svc_queued(nodus_ss_bf_svc_t *s)    { return bf_count(s, BJ_QUEUED); }
size_t nodus_ss_bf_svc_running(nodus_ss_bf_svc_t *s)   { return bf_count(s, BJ_RUNNING); }
size_t nodus_ss_bf_svc_published(nodus_ss_bf_svc_t *s) { return bf_count(s, BJ_DONE); }

size_t nodus_ss_bf_svc_inflight(nodus_ss_bf_svc_t *svc, const char *peer_id)
{
    size_t n = 0;
    if (!svc || !peer_id) return 0;
    pthread_mutex_lock(&svc->mu);
    for (unsigned i = 0; i < svc->lim.peers_max; i++)
        if (svc->peers[i].used && strcmp(svc->peers[i].id, peer_id) == 0)
            n = svc->peers[i].inflight;
    pthread_mutex_unlock(&svc->mu);
    return n;
}

void nodus_ss_bf_svc_free(nodus_ss_bf_svc_t *svc)
{
    if (!svc) return;
    pthread_mutex_lock(&svc->mu);
    svc->stop = 1;
    pthread_cond_broadcast(&svc->cv);
    pthread_mutex_unlock(&svc->mu);
    for (unsigned i = 0; i < svc->started; i++) pthread_join(svc->th[i], NULL);
    for (unsigned i = 0; svc->jobs && i < svc->lim.queue_cap; i++)
        free(svc->jobs[i].answer);
    for (unsigned i = 0; svc->readers && i < svc->lim.readers; i++)
        if (svc->readers[i].db) sqlite3_close(svc->readers[i].db);
    free(svc->readers);
    free(svc->jobs);
    free(svc->peers);
    free(svc->th);
    pthread_cond_destroy(&svc->cv);
    pthread_mutex_destroy(&svc->mu);
    free(svc);
}

/* ── the witness binding (the loop) ─────────────────────────────────────── */

nodus_ss_bf_svc_t *nodus_witness_ss_bf_svc_of(const nodus_witness_t *w)
{
    return w ? w->ss_bf_svc : NULL;
}

static void bf_send(nodus_witness_t *w, const char *peer, const uint8_t *msg,
                    size_t len)
{
    if (w->p2p)
        (void)nodus_witness_p2p_send(w->p2p, peer, NODUS_P2P_CH_SSBACKFILL, msg,
                                     len);
}

static void bf_send_busy(nodus_witness_t *w, const char *peer, uint64_t id)
{
    uint8_t *m = NULL;
    size_t l = 0;
    if (busy_message(id, &m, &l) == 0) {
        bf_send(w, peer, m, l);
        free(m);
    }
}

int nodus_witness_ss_bf_receive(nodus_witness_t *w, const char *peer_id,
                                const uint8_t *msg, size_t len)
{
    int kind = NSS_BF_KIND_NONE;
    uint64_t id = 0;
    if (!w || !peer_id || nss_bf_peek(msg, len, &kind, &id) != 0) return -1;
    if (kind != NSS_BF_KIND_REQUEST) return 0;      /* a response: the joiner's */
    nss_bf_req_t req;
    if (nss_bf_req_decode(msg, len, &req) != 0) return -1;
    /* a node that serves nothing says so (BUSY), not "none held": an empty
     * answer would read as a lie to an asker that saw this node's range */
    if (!w->config.state_sync_serve || !w->ss_bf_svc) {
        bf_send_busy(w, peer_id, req.request_id);
        return 0;
    }
    int rc = nodus_ss_bf_svc_submit(w->ss_bf_svc, peer_id, &req,
                                    (int64_t)w->v2_initial_height);
    if (rc != NODUS_SS_BF_SUBMIT_OK) bf_send_busy(w, peer_id, req.request_id);
    return 0;
}

static void bf_deliver(void *user, const char *peer, const uint8_t *msg,
                       size_t len)
{
    bf_send((nodus_witness_t *)user, peer, msg, len);
}

static void bf_stop(nodus_witness_t *w)
{
    nodus_ss_bf_svc_t *svc = w->ss_bf_svc;
    w->ss_bf_svc = NULL;
    w->ss_bf_db_seen = NULL;
    nodus_ss_bf_svc_free(svc);
}

static void ss_serve_tick(nodus_witness_t *w);     /* 0x60 / 0x61 serving, below */
static void ss_serve_stop(nodus_witness_t *w);

void nodus_witness_ss_bf_tick(nodus_witness_t *w)
{
    if (!w) return;
    /* SS-R retention (nodus_witness_ss_r1store.h): runs on every node,
     * whatever state_sync_serve / state_sync_join say (plan 4.3 item 3) */
    (void)nodus_witness_ss_r1_retain_tick(w);
    if (!w->config.state_sync_serve) return;
    /* a replaced (or closed) database handle: the readers hold the old file */
    if (w->ss_bf_svc && w->ss_bf_db_seen != (const void *)w->db) bf_stop(w);
    if (!w->ss_bf_svc && w->db && w->ss_bf_db_seen != (const void *)w->db) {
        w->ss_bf_db_seen = w->db;            /* one attempt per handle */
        const char *path = sqlite3_db_filename(w->db, "main");
        if (!path || !*path) {
            QGP_LOG_WARN(LOG_TAG, "%s", "the chain database is not "
                         "file-backed: AD-5 requests are answered BUSY");
        } else {
            nodus_ss_bf_svc_limits_t lim;
            nodus_ss_bf_svc_limits_default(&lim);
            w->ss_bf_svc = nodus_ss_bf_svc_new(path, &lim);
            if (!w->ss_bf_svc)
                QGP_LOG_ERROR(LOG_TAG, "%s", "the AD-5 serving pool could not "
                              "start: requests are answered BUSY");
        }
    }
    if (w->ss_bf_svc) nodus_ss_bf_svc_poll(w->ss_bf_svc, bf_deliver, w);
    ss_serve_tick(w);
}

void nodus_witness_ss_bf_disable(nodus_witness_t *w)
{
    if (w && w->ss_bf_svc) bf_stop(w);
    if (w) ss_serve_stop(w);
}

/* ══ 0x60 / 0x61 serving: snapshot lists and chunks, off the loop ═════════
 * Contract: nodus_witness_read_svc.h "0x60 / 0x61 serving". */

#include "witness/nodus_witness_ss_app.h"
_Static_assert(NODUS_SS_SERVE_DEFAULT_PEER_INFLIGHT >= CMT_SS_DEFAULT_CHUNK_FETCHERS,
               "a joiner's concurrent chunk requests to one peer must be admitted");
_Static_assert(NODUS_SS_SERVE_DEFAULT_PEER_INFLIGHT * NODUS_SS_SERVE_CHUNK_RESERVE <=
                   NODUS_SS_SERVE_DEFAULT_HELD_BYTES,
               "one joiner's concurrent chunk jobs fit the reserved-bytes bound");

#undef LOG_TAG
#define LOG_TAG "WITNESS-SSSERVE"

void nodus_ss_serve_limits_default(nodus_ss_serve_limits_t *l)
{
    if (!l) return;
    memset(l, 0, sizeof(*l));
    l->workers = NODUS_SS_SERVE_DEFAULT_WORKERS;
    l->queue_cap = NODUS_SS_SERVE_DEFAULT_QUEUE;
    l->peer_inflight_max = NODUS_SS_SERVE_DEFAULT_PEER_INFLIGHT;
    l->peers_max = NODUS_SS_SERVE_DEFAULT_PEERS;
    l->held_bytes_max = NODUS_SS_SERVE_DEFAULT_HELD_BYTES;
    l->deliver_per_tick = NODUS_SS_SERVE_DEFAULT_DELIVER_PER_TICK;
}

enum { SJ_IDLE = 0, SJ_QUEUED = 1, SJ_RUNNING = 2, SJ_DONE = 3 };

typedef struct {
    int      state;                         /* under mu */
    unsigned slot;                          /* requester slot */
    char     peer[NODUS_SS_BF_PEER_ID_CAP];
    uint8_t  channel;
    uint64_t height;
    uint32_t format, index;
    uint64_t reserve;                       /* bytes reserved at admission */
    bool     cancel;                        /* the requester left (under mu) */
    cmt_ss_out_msg_t out[CMT_SS_RECENT_SNAPSHOTS];
    size_t   n_out;
} ssjob_t;

typedef struct {
    bool     used;
    char     id[NODUS_SS_BF_PEER_ID_CAP];
    unsigned inflight;                      /* jobs in any non-IDLE state */
} sspeer_t;

struct nodus_ss_serve_svc {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    int             stop;
    nodus_ss_serve_limits_t lim;
    char           *dir;
    ssjob_t        *jobs;
    sspeer_t       *peers;
    unsigned        rr;                     /* last served requester slot */
    unsigned        poll_at;                /* next job slot polled */
    unsigned        free_count;
    unsigned        queued_count;
    uint64_t        reserved;               /* under mu */
    pthread_t      *th;
    unsigned        started;
    pthread_t       creator;
    atomic_uint_fast64_t submitted, refused_full, refused_peer, refused_peers,
                         refused_bytes, started_n, finished_n, delivered,
                         discarded, loop_runs, reserved_peak;
};

static _Atomic(void (*)(void *, const char *, uint8_t)) g_ss_hook;
static _Atomic(void *) g_ss_hook_ctx;

void nodus_ss_serve_svc_set_stage_hook(void (*fn)(void *ctx, const char *peer_id,
                                                  uint8_t channel),
                                       void *ctx)
{
    atomic_store(&g_ss_hook_ctx, ctx);
    atomic_store(&g_ss_hook, fn);
}

/* the job's reservation is released and the slot returns to the table; under mu */
static void ss_release(struct nodus_ss_serve_svc *svc, ssjob_t *j)
{
    if (svc->peers[j->slot].inflight > 0) svc->peers[j->slot].inflight--;
    svc->reserved -= j->reserve;
    memset(j, 0, sizeof(*j));
    j->state = SJ_IDLE;
    svc->free_count++;
}

/* the next queued job in ROUND-ROBIN order over requester slots; under mu */
static ssjob_t *ss_pick(struct nodus_ss_serve_svc *svc)
{
    unsigned np = svc->lim.peers_max;
    for (unsigned k = 1; k <= np; k++) {
        unsigned slot = (svc->rr + k) % np;
        for (unsigned i = 0; i < svc->lim.queue_cap; i++) {
            ssjob_t *j = &svc->jobs[i];
            if (j->state == SJ_QUEUED && j->slot == slot) {
                svc->rr = slot;
                return j;
            }
        }
    }
    return NULL;
}

static void *ss_worker_main(void *arg)
{
    struct nodus_ss_serve_svc *svc = arg;
    for (;;) {
        pthread_mutex_lock(&svc->mu);
        while (!svc->stop && svc->queued_count == 0)
            pthread_cond_wait(&svc->cv, &svc->mu);
        if (svc->stop) {
            pthread_mutex_unlock(&svc->mu);
            return NULL;
        }
        ssjob_t *j = ss_pick(svc);
        if (!j) {                           /* queued_count disagrees */
            svc->queued_count = 0;
            pthread_mutex_unlock(&svc->mu);
            continue;
        }
        j->state = SJ_RUNNING;
        svc->queued_count--;
        /* the request fields are copied out: the table slot stays ours but a
         * peer_gone may flag it while the files are read */
        char     peer[NODUS_SS_BF_PEER_ID_CAP];
        uint8_t  channel = j->channel;
        uint64_t height = j->height;
        uint32_t format = j->format, index = j->index;
        memcpy(peer, j->peer, sizeof(peer));
        pthread_mutex_unlock(&svc->mu);

        atomic_fetch_add(&svc->started_n, 1);
        if (pthread_equal(pthread_self(), svc->creator))
            atomic_fetch_add(&svc->loop_runs, 1);
        {
            void (*hook)(void *, const char *, uint8_t) = atomic_load(&g_ss_hook);
            if (hook) hook(atomic_load(&g_ss_hook_ctx), peer, channel);
        }
        cmt_ss_out_msg_t out[CMT_SS_RECENT_SNAPSHOTS];
        size_t n = 0;
        memset(out, 0, sizeof(out));
        if (nodus_ss_app_serve_request(svc->dir, channel, height, format, index,
                                       out, &n) != CMT_OK)
            n = 0;                          /* a read fault: nothing to send */
        atomic_fetch_add(&svc->finished_n, 1);

        pthread_mutex_lock(&svc->mu);
        memcpy(j->out, out, sizeof(out));
        j->n_out = n;
        j->state = SJ_DONE;
        pthread_mutex_unlock(&svc->mu);
    }
}

nodus_ss_serve_svc_t *nodus_ss_serve_svc_new(const char *snapshot_dir,
                                             const nodus_ss_serve_limits_t *lim)
{
    if (!snapshot_dir || !lim || lim->workers == 0 || lim->queue_cap == 0 ||
        lim->peer_inflight_max == 0 || lim->peers_max == 0 ||
        lim->held_bytes_max == 0 || lim->deliver_per_tick == 0)
        return NULL;
    struct nodus_ss_serve_svc *svc = calloc(1, sizeof(*svc));
    if (!svc) return NULL;
    pthread_mutex_init(&svc->mu, NULL);
    pthread_cond_init(&svc->cv, NULL);
    svc->creator = pthread_self();
    svc->lim = *lim;
    svc->free_count = lim->queue_cap;
    svc->rr = lim->peers_max - 1;           /* the first pick is slot 0 */
    svc->dir = strdup(snapshot_dir);
    svc->jobs = calloc(lim->queue_cap, sizeof(*svc->jobs));
    svc->peers = calloc(lim->peers_max, sizeof(*svc->peers));
    svc->th = calloc(lim->workers, sizeof(*svc->th));
    if (!svc->dir || !svc->jobs || !svc->peers || !svc->th) goto bad;
    for (unsigned i = 0; i < lim->workers; i++) {
        if (pthread_create(&svc->th[i], NULL, ss_worker_main, svc) != 0)
            goto bad;
        svc->started++;
    }
    return svc;
bad:
    nodus_ss_serve_svc_free(svc);
    return NULL;
}

int nodus_ss_serve_svc_submit(nodus_ss_serve_svc_t *svc, const char *peer_id,
                              uint8_t channel, uint64_t height, uint32_t format,
                              uint32_t index)
{
    if (!svc || !peer_id || strlen(peer_id) >= NODUS_SS_BF_PEER_ID_CAP ||
        (channel != CMT_SS_SNAPSHOT_CHANNEL && channel != CMT_SS_CHUNK_CHANNEL))
        return NODUS_SS_SERVE_SUBMIT_FAULT;
    const uint64_t reserve = channel == CMT_SS_CHUNK_CHANNEL
                                 ? NODUS_SS_SERVE_CHUNK_RESERVE
                                 : NODUS_SS_SERVE_LIST_RESERVE;
    int rc = NODUS_SS_SERVE_SUBMIT_OK;

    pthread_mutex_lock(&svc->mu);
    /* the requester's slot */
    sspeer_t *p = NULL;
    unsigned slot = 0;
    for (unsigned i = 0; i < svc->lim.peers_max; i++)
        if (svc->peers[i].used && strcmp(svc->peers[i].id, peer_id) == 0) {
            p = &svc->peers[i];
            slot = i;
            break;
        }
    if (!p) {
        for (unsigned i = 0; i < svc->lim.peers_max; i++)
            if (!svc->peers[i].used) { p = &svc->peers[i]; slot = i; break; }
        if (!p)                              /* reclaim an idle requester */
            for (unsigned i = 0; i < svc->lim.peers_max; i++)
                if (svc->peers[i].inflight == 0) {
                    p = &svc->peers[i];
                    slot = i;
                    break;
                }
        if (!p) {
            rc = NODUS_SS_SERVE_SUBMIT_BUSY_PEERS;
            atomic_fetch_add(&svc->refused_peers, 1);
            goto out;
        }
        memset(p, 0, sizeof(*p));
        p->used = true;
        snprintf(p->id, sizeof(p->id), "%s", peer_id);
    }
    if (p->inflight >= svc->lim.peer_inflight_max) {
        rc = NODUS_SS_SERVE_SUBMIT_BUSY_PEER;
        atomic_fetch_add(&svc->refused_peer, 1);
        goto out;
    }
    if (svc->free_count == 0) {
        rc = NODUS_SS_SERVE_SUBMIT_BUSY_FULL;
        atomic_fetch_add(&svc->refused_full, 1);
        goto out;
    }
    if (svc->reserved + reserve > svc->lim.held_bytes_max) {
        rc = NODUS_SS_SERVE_SUBMIT_BUSY_BYTES;
        atomic_fetch_add(&svc->refused_bytes, 1);
        goto out;
    }
    {
        ssjob_t *j = NULL;
        for (unsigned i = 0; i < svc->lim.queue_cap; i++)
            if (svc->jobs[i].state == SJ_IDLE) { j = &svc->jobs[i]; break; }
        if (!j) {                           /* free_count disagrees: refuse */
            rc = NODUS_SS_SERVE_SUBMIT_BUSY_FULL;
            atomic_fetch_add(&svc->refused_full, 1);
            goto out;
        }
        memset(j, 0, sizeof(*j));
        j->slot = slot;
        snprintf(j->peer, sizeof(j->peer), "%s", peer_id);
        j->channel = channel;
        j->height = height;
        j->format = format;
        j->index = index;
        j->reserve = reserve;
        j->state = SJ_QUEUED;
        p->inflight++;
        svc->free_count--;
        svc->queued_count++;
        svc->reserved += reserve;
        {
            uint64_t peak = atomic_load(&svc->reserved_peak);
            if (svc->reserved > peak) atomic_store(&svc->reserved_peak, svc->reserved);
        }
        atomic_fetch_add(&svc->submitted, 1);
        pthread_cond_signal(&svc->cv);
    }
out:
    pthread_mutex_unlock(&svc->mu);
    return rc;
}

static void ss_free_out(ssjob_t *j)
{
    for (size_t k = 0; k < CMT_SS_RECENT_SNAPSHOTS; k++) free(j->out[k].bytes);
}

size_t nodus_ss_serve_svc_poll(nodus_ss_serve_svc_t *svc,
                               nodus_ss_serve_done_fn done, void *user)
{
    size_t n = 0;
    if (!svc || !done) return 0;
    /* a rotating start: no job slot is polled ahead of another forever */
    for (unsigned k = 0; k < svc->lim.queue_cap && n < svc->lim.deliver_per_tick; k++) {
        unsigned i = (svc->poll_at + k) % svc->lim.queue_cap;
        ssjob_t *j = &svc->jobs[i];
        char peer[NODUS_SS_BF_PEER_ID_CAP];
        cmt_ss_out_msg_t out[CMT_SS_RECENT_SNAPSHOTS];
        size_t n_out;
        bool cancel;
        pthread_mutex_lock(&svc->mu);
        if (j->state != SJ_DONE) { pthread_mutex_unlock(&svc->mu); continue; }
        memcpy(peer, j->peer, sizeof(peer));
        memcpy(out, j->out, sizeof(out));
        n_out = j->n_out;
        cancel = j->cancel;
        memset(j->out, 0, sizeof(j->out));
        ss_release(svc, j);
        pthread_mutex_unlock(&svc->mu);
        if (cancel) {
            atomic_fetch_add(&svc->discarded, 1);
        } else {
            for (size_t m = 0; m < n_out; m++)
                done(user, peer, out[m].channel, out[m].bytes, out[m].len);
            atomic_fetch_add(&svc->delivered, 1);
            n++;
        }
        for (size_t m = 0; m < CMT_SS_RECENT_SNAPSHOTS; m++) free(out[m].bytes);
        svc->poll_at = (i + 1) % svc->lim.queue_cap;
    }
    return n;
}

void nodus_ss_serve_svc_peer_gone(nodus_ss_serve_svc_t *svc, const char *peer_id)
{
    if (!svc || !peer_id) return;
    pthread_mutex_lock(&svc->mu);
    for (unsigned i = 0; i < svc->lim.queue_cap; i++) {
        ssjob_t *j = &svc->jobs[i];
        if (j->state == SJ_IDLE || strcmp(j->peer, peer_id) != 0) continue;
        if (j->state == SJ_QUEUED) {         /* never started: no file access */
            svc->queued_count--;
            ss_release(svc, j);
        } else {
            j->cancel = true;                /* discarded when polled */
        }
    }
    pthread_mutex_unlock(&svc->mu);
}

nodus_ss_serve_counters_t nodus_ss_serve_svc_counters(nodus_ss_serve_svc_t *svc)
{
    nodus_ss_serve_counters_t c;
    memset(&c, 0, sizeof(c));
    if (!svc) return c;
    c.submitted = atomic_load(&svc->submitted);
    c.refused_full = atomic_load(&svc->refused_full);
    c.refused_peer = atomic_load(&svc->refused_peer);
    c.refused_peers = atomic_load(&svc->refused_peers);
    c.refused_bytes = atomic_load(&svc->refused_bytes);
    c.started = atomic_load(&svc->started_n);
    c.finished = atomic_load(&svc->finished_n);
    c.delivered = atomic_load(&svc->delivered);
    c.discarded = atomic_load(&svc->discarded);
    c.loop_runs = atomic_load(&svc->loop_runs);
    c.reserved_peak = atomic_load(&svc->reserved_peak);
    pthread_mutex_lock(&svc->mu);
    c.reserved_bytes = svc->reserved;
    pthread_mutex_unlock(&svc->mu);
    return c;
}

static size_t ss_count(nodus_ss_serve_svc_t *svc, int state)
{
    size_t n = 0;
    if (!svc) return 0;
    pthread_mutex_lock(&svc->mu);
    for (unsigned i = 0; i < svc->lim.queue_cap; i++)
        if (svc->jobs[i].state == state) n++;
    pthread_mutex_unlock(&svc->mu);
    return n;
}
size_t nodus_ss_serve_svc_queued(nodus_ss_serve_svc_t *s)    { return ss_count(s, SJ_QUEUED); }
size_t nodus_ss_serve_svc_running(nodus_ss_serve_svc_t *s)   { return ss_count(s, SJ_RUNNING); }
size_t nodus_ss_serve_svc_published(nodus_ss_serve_svc_t *s) { return ss_count(s, SJ_DONE); }

size_t nodus_ss_serve_svc_inflight(nodus_ss_serve_svc_t *svc, const char *peer_id)
{
    size_t n = 0;
    if (!svc || !peer_id) return 0;
    pthread_mutex_lock(&svc->mu);
    for (unsigned i = 0; i < svc->lim.peers_max; i++)
        if (svc->peers[i].used && strcmp(svc->peers[i].id, peer_id) == 0)
            n = svc->peers[i].inflight;
    pthread_mutex_unlock(&svc->mu);
    return n;
}

void nodus_ss_serve_svc_free(nodus_ss_serve_svc_t *svc)
{
    if (!svc) return;
    pthread_mutex_lock(&svc->mu);
    svc->stop = 1;
    pthread_cond_broadcast(&svc->cv);
    pthread_mutex_unlock(&svc->mu);
    for (unsigned i = 0; i < svc->started; i++) pthread_join(svc->th[i], NULL);
    for (unsigned i = 0; svc->jobs && i < svc->lim.queue_cap; i++)
        ss_free_out(&svc->jobs[i]);
    free(svc->jobs);
    free(svc->peers);
    free(svc->th);
    free(svc->dir);
    pthread_cond_destroy(&svc->cv);
    pthread_mutex_destroy(&svc->mu);
    free(svc);
}

/* ── the witness binding (the loop) ─────────────────────────────────────── */

nodus_ss_serve_svc_t *nodus_witness_ss_serve_svc_of(const nodus_witness_t *w)
{
    return w ? w->ss_serve_svc : NULL;
}

int nodus_witness_ss_serve_submit(nodus_witness_t *w, const char *peer_id,
                                  uint8_t channel, uint64_t height,
                                  uint32_t format, uint32_t index)
{
    if (!w || !w->ss_serve_svc) return CMT_REJECT;
    return nodus_ss_serve_svc_submit(w->ss_serve_svc, peer_id, channel, height,
                                     format, index) == NODUS_SS_SERVE_SUBMIT_OK
               ? CMT_OK : CMT_REJECT;
}

void nodus_witness_ss_serve_peer_gone(nodus_witness_t *w, const char *peer_id)
{
    if (w && w->ss_serve_svc) nodus_ss_serve_svc_peer_gone(w->ss_serve_svc, peer_id);
}

static void ss_deliver(void *user, const char *peer, uint8_t channel,
                       const uint8_t *msg, size_t len)
{
    nodus_witness_t *w = user;
    if (w->p2p) (void)nodus_witness_p2p_send(w->p2p, peer, channel, msg, len);
}

/* every tick: start the pool once the snapshot directory is known, deliver
 * (a bounded number of) finished answers */
static void ss_serve_tick(nodus_witness_t *w)
{
    if (!w->ss_serve_svc && !w->ss_serve_tried && w->ss_app) {
        const char *dir = nodus_ss_app_snapshot_dir((const nodus_ss_app_t *)w->ss_app);
        if (dir) {
            nodus_ss_serve_limits_t lim;
            w->ss_serve_tried = true;        /* one attempt */
            nodus_ss_serve_limits_default(&lim);
            w->ss_serve_svc = nodus_ss_serve_svc_new(dir, &lim);
            if (!w->ss_serve_svc)
                QGP_LOG_ERROR(LOG_TAG, "%s", "the snapshot serving pool could "
                              "not start: 0x60 / 0x61 requests are dropped");
        }
    }
    if (w->ss_serve_svc) nodus_ss_serve_svc_poll(w->ss_serve_svc, ss_deliver, w);
}

static void ss_serve_stop(nodus_witness_t *w)
{
    nodus_ss_serve_svc_t *svc = w->ss_serve_svc;
    w->ss_serve_svc = NULL;
    w->ss_serve_tried = false;       /* a later start (new adapter) may retry */
    nodus_ss_serve_svc_free(svc);
}
