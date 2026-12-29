/**
 * @file nodus/tests/bench_storage_limits.c
 * @brief T5 of the light storage node plan (package 3): the MEASUREMENT of the
 *        4001 limits - not a test, it asserts nothing and prints numbers.
 *
 * Plan docs/plans/approved/2026-12-23-light-storage-node.md §5.11 ("The
 * limits", "What a proof costs"), §10 row T5. The values the program runs with
 * are the ones of nodus_witness_handlers.h (-D overridable).
 *
 * ── FOUR MODES (the fourth, `wallets`, is the measurement M7b of the wallet
 *    node list plan 6.6; its description, options and commands are in the
 *    block comment above run_wallets) ──────────────────────────────────────
 *  lightblock  M6 of docs/plans/2026-12-29-wallet-node-list-plan.md (6.6, 7.3):
 *         the time to BUILD one dnac_light_block answer on a node that has a
 *         block store, at 7, 32 and 128 validators. A private store (two
 *         SQLite tables, the ones the node's cometbft stores use) is filled
 *         through the production writers - nodus_cmt_ss_backfill_put and
 *         nodus_cmt_bs_save_seen_commit - with blocks whose commits carry a
 *         REAL ML-DSA-87 signature of every validator, and asked through
 *         nodus_witness_light_block_build (the function the handler runs once
 *         its admission lets a request in), with the client's own request
 *         encoder: the answer is the handler's, not a copy of it. Three
 *         questions per store, --repeat times each (min / median / max in
 *         ms, and the size of the answer's frame in bytes):
 *           newest_seen_commit        the newest height; the answer carries
 *                                     the SEEN commit of the tip
 *           newest_canonical_commit   the same height once the next block is
 *                                     there; the answer carries the
 *                                     canonical commit
 *           lowest_held_height        the lowest height the store holds
 *         The validator set a request loads is read from the row of its
 *         height and, when that row holds no set, REPLAYED from the height
 *         the set last changed (nodus_cmt_ss_load_validators: the proposer
 *         priority is incremented once per block, at most 99 998 times: the
 *         October measurement of nodus_witness_handlers.h:149-157 was this
 *         replay from the farthest height). --replay lists the distances
 *         (default 0 and 99998: 0 = every height holds the full set, nothing
 *         to replay; 99998 = the set last changed 99 998 blocks below the
 *         tip, the farthest a checkpoint rule allows); every line prints the
 *         steps the replay really took (validator_replay_steps).
 *         Options: --validators LIST (default 7,32,128), --replay LIST,
 *         --repeat N (at most 1024; default 5).
 *         Command (on deus-linux under /ai/nodus, Main runs it):
 *           ./bench_storage_limits lightblock --validators 7,32,128 --replay 0,99998 --repeat 30
 *         Measured: the build alone, on this program's monotonic clock.
 *         NOT measured: the admission (nodus_witness_light_block_serve), the
 *         send, the front-door charge, the witness loop beside it, a cold
 *         cache (the store is read warm, the first of the repeats is the
 *         coldest). The store has 3 to 4 blocks, not the node's hundreds of
 *         thousands: only the replay distance and the validator count are
 *         the real ones, and a store's size does not enter the answer. The
 *         signatures are real but the blocks are not a chain a light client
 *         verifies (no application hashes): the answer's bytes and its build
 *         are those of a real block of N validators. The fixture can be
 *         wrong in one way: the tip is 199 999 and the "deep" set row is at
 *         100 001, so a change of NODUS_CMT_VALSET_CHECKPOINT_INTERVAL in
 *         nodus_witness_cmt_store.h changes what 99998 means.
 *         Leaves behind: /tmp/bench_lightblock_XXXXXX per store, removed at
 *         the end of that store.
 *  legs   For each leg 1..15 the time of nodus_state_proof_build with 128
 *         ABSENT keys of the leg's key shape (a worst case of the proof's own
 *         work: every key walks a path to its absence), on a private read-only
 *         context, repeated --repeat times: min / median / max in ms, and the
 *         size of the answer's frame for the 128 keys and for one key. It needs
 *         a generation-8 database (--db PATH, a COPY of a node's or of the
 *         harness's database: the program opens it read-only but a copy is
 *         the rule), because the legs 5 to 15 exist only there. With
 *         --grow-replay R it first writes R rows into the copy's v2_replay
 *         table (the table every proof reads whole to build its root, plan
 *         §5.11) - so the copy must be writable and disposable. Run it with the
 *         copy as it is and again with --grow-replay 1000000 for "live" and
 *         "grown".
 *  load   The admission under competition. A witness over a database (a
 *         fixture of --members members with their keys, or --db PATH with its
 *         own members taken from its sets) serves the real handlers on its
 *         loop thread; --active member threads run the refresh a light node
 *         runs (table 1, 2, 3, 4, then 128 registry rows, 128 keys, and a proof
 *         of leg 5 for those 128 keys) in a loop, each as a different member
 *         key; --strangers threads ask as fast as the answers come, each with a
 *         key of its own that is in no set. --mode split reaches the loop
 *         through the witness's unix socket and the ipc_hello preface (the real
 *         nodus_witness_ipc listener and handlers; the session key is
 *         conn->peer_id); --mode combined reaches it the way the combined node
 *         does, nodus_witness_dispatch_dnac_session with the session key in
 *         w->req_sess_pk and the connection found again by host->find_session_conn
 *         (a unix socket stands for the client port). Printed per class:
 *         requests, answers, RATE_LIMITED, other errors, latency p50 / p95 /
 *         max, and per member refresh: how long it took and how many refusals
 *         it met. The admission counters and the read service's counters close
 *         the report.
 *
 * ── THE EXACT COMMANDS (Main runs them; on deus-linux under /ai/nodus) ──
 *   cd <build> && make bench_storage_limits
 *   # proof cost per leg, live size and grown (a COPY of a generation-8 db):
 *   ./bench_storage_limits legs --db /ai/nodus/<copy>/chain.db --repeat 5
 *   ./bench_storage_limits legs --db /ai/nodus/<copy>/chain.db --repeat 5 --grow-replay 1000000
 *   # admission, split node, 5 and 1024 members, strangers competing:
 *   ./bench_storage_limits load --mode split --members 5    --active 5   --strangers 16 --seconds 60
 *   ./bench_storage_limits load --mode split --members 1024 --active 64  --strangers 16 --seconds 60
 *   # the same on the combined node:
 *   ./bench_storage_limits load --mode combined --members 5    --active 5  --strangers 16 --seconds 60
 *   ./bench_storage_limits load --mode combined --members 1024 --active 64 --strangers 16 --seconds 60
 *   # a grown v2_replay table in the load (the proofs then cost what a live
 *   # node's cost; needs a generation-8 --db copy, the fixture has no tries):
 *   ./bench_storage_limits load --mode split --db /ai/nodus/<copy>/chain.db --active 32 --strangers 16 --seconds 60 --grow-replay 1000000
 *   # the T5 cases beyond the plain load (each an option of `load`):
 *   #   strangers getting the members' unused part (no member asks at all):
 *   ./bench_storage_limits load --mode split --members 5 --strangers-only --strangers 16 --seconds 30
 *   #   all session places taken (960 idle sessions held open at the witness, split only;
 *   #   both ends are in this process, so first: ulimit -n 8192):
 *   ./bench_storage_limits load --mode split --members 5 --active 5 --strangers 16 --idle-sessions 960 --seconds 60
 *   #   one node down (the node serves nothing for 15 s from a third of the run):
 *   ./bench_storage_limits load --mode split --members 5 --active 5 --strangers 16 --outage 15 --seconds 60
 *   #   an epoch boundary (the member set changes at second 20: half leave, up to 4 strangers join):
 *   ./bench_storage_limits load --mode split --members 1024 --active 64 --strangers 16 --boundary-at 20 --seconds 60
 *   #   paging of the tables in the refresh (the member tables are small; force pages of 100 rows):
 *   ./bench_storage_limits load --mode split --members 1024 --active 16 --strangers 4 --page-rows 100 --seconds 30
 *   Options: --readers N (read service, default 4) --queue N (default 64)
 *   --proof-readers N --proof-rate N (default 2 and 2, the plan's starting
 *   values) --seconds T (default 20) --no-proofs. Every number is a whole
 *   decimal of at least 1 (--active and --strangers: at least 0); anything
 *   else, --repeat 0 included, is refused.
 *
 * ── WHAT IS AND IS NOT PRODUCED ─────────────────────────────────────────
 *  - A refresh counts as complete only when every page was read (`more` false),
 *    every answer decoded and none was an error; error answers are counted in
 *    "other" and as FAILED refreshes, apart from RATE_LIMITED refusals.
 *  - A refresh asks for a light block too (plan §5.2), but this program has no
 *    consensus node: the handler answers NOT_FOUND before its admission, so the
 *    light block path and its admission are NOT measured; the count of such
 *    answers is printed. Measuring it needs a node with a block store: the
 *    build is measured by the lightblock mode above, its admission still is
 *    not.
 *  - "legs" and "load --db" refuse to time anything unless a proof was really
 *    produced and verified (the build verifies the batch and the composition
 *    before it answers; the frame is then decoded and must carry one result per
 *    key and a composition). --grow-replay changes a table that is part of the
 *    committed root, so on the DISPOSABLE copy the tip row's global_root is
 *    rewritten to the root the grown tables compose to (the service's own
 *    comparison partner): the proof is complete and verifies, its AppHash is not
 *    the chain's.
 *  - "one node down" is the NODE's silence (nothing is polled for the window);
 *    what the light client does meanwhile (another provider) is its program's,
 *    so what is measured is the recovery and the backlog, not the client's
 *    fallback. The 960 places are the core server's and are tested (E of
 *    test_fair_admission.c); --idle-sessions loads the witness with that many
 *    held sockets.
 *
 * ── WHAT IT DOES NOT COVER ──────────────────────────────────────────────
 *  The fixture database has NO tries, so with a fixture the proofs are off and
 *  proof timings come from --db only; its row answers are real. A warm cache is
 *  the normal state of SQLite here; cold numbers need a fresh process and a
 *  dropped page cache. The strangers are slower than the limit only if
 *  --strangers is small: the stranger count is a parameter, report it with the
 *  numbers. The T5 cases of the plan - strangers getting the members' unused
 *  part, all places taken, one node down, a boundary - are the options below
 *  and what each one is and is not is stated under "WHAT IS AND IS NOT
 *  PRODUCED".
 *
 * ── LEFT BEHIND ─────────────────────────────────────────────────────────
 *  load with a fixture: /tmp/bench_storage_limits_XXXXXX, removed at exit.
 *  lightblock: /tmp/bench_lightblock_XXXXXX, one per store, removed after it.
 *  Nothing else is written; --grow-replay writes into the copy it is given.
 */

#include "witness/nodus_witness_v2_storage.h"
#include "witness/nodus_witness.h"
#include "witness/nodus_witness_db.h"
#include "witness/nodus_witness_handlers.h"
#include "witness/nodus_witness_host.h"
#include "witness/nodus_witness_ipc.h"
#include "witness/nodus_witness_read_svc.h"
#include "witness/nodus_witness_state_proof.h"
#include "witness/nodus_witness_roots_v2.h"      /* the proof legs (reanchor) */
#include "witness/nodus_witness_v2_produce.h"   /* nodus_witness_v2_tip_height */
#include "witness/nodus_witness_v2_schema.h"
#include "witness/nodus_witness_cmt_node.h"      /* the node's wait clock, see bench_node */
#include "witness/nodus_witness_cmt_store.h"     /* lightblock: the block store and state store */
#include "witness/nodus_witness_ss_unit.h"       /* lightblock: nodus_cmt_ss_backfill_put */
#include "nodus/nodus.h"
#include "protocol/nodus_cbor.h"
#include "protocol/nodus_tier2.h"
#include "transport/nodus_tcp.h"

#include "dnac/dnac.h"
#include "dnac/ledger_roots_v2.h"
#include "dnac/cmt_block.h"                      /* lightblock: headers, commits */
#include "dnac/cmt_light_block.h"
#include "dnac/cmt_pb_store.h"
#include "dnac/cmt_validator_set.h"
#include "dnac/cmt_vote.h"
#include "crypto/hash/qgp_sha3.h"
#include "crypto/sign/qgp_dilithium.h"           /* lightblock: the validators' real signatures */

#include <dirent.h>
#include <pthread.h>
#include <sqlite3.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define E_LEN  ((uint64_t)DNAC_EPOCH_LENGTH)

static int64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

static int bench_mono(void *ctx, int64_t *out) {
    (void)ctx;
    *out = now_ns();
    return CMT_OK;
}

static int cmp_i64(const void *a, const void *b) {
    int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;
    return x < y ? -1 : x > y;
}

static void rmrf(const char *path) {
    DIR *d = opendir(path);
    if (d) {
        struct dirent *e;
        while ((e = readdir(d)) != NULL) {
            char c[512];
            struct stat st;
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
            snprintf(c, sizeof(c), "%s/%s", path, e->d_name);
            if (lstat(c, &st) == 0) {
                if (S_ISDIR(st.st_mode)) rmrf(c); else (void)unlink(c);
            }
        }
        closedir(d);
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

/* ── options ─────────────────────────────────────────────────────────── */

typedef struct {
    const char *cmd, *mode, *db;
    unsigned members, active, strangers, readers, queue, proof_readers,
             proof_rate, seconds, repeat;
    uint64_t grow_replay;
    int no_proofs;
    unsigned idle_sessions;    /* split: extra idle sessions held open        */
    unsigned outage;           /* seconds the loop does not serve, mid-run     */
    unsigned boundary_at;      /* second at which the member set changes (0 = never) */
    unsigned page_rows;        /* rows per page of tables 1..4 (0 = the byte ceiling) */
    const char *validators;    /* lightblock: comma list of validator counts */
    const char *replay;        /* lightblock: comma list of replay distances  */
    /* wallets (M7b) */
    unsigned attack_sessions;  /* sessions of each attacking address          */
    unsigned crowd;            /* honest wallets behind ONE address            */
    unsigned recover;          /* seconds watched after the attack stops       */
    unsigned stranger_proof_milli; /* strangers' proofs, per 1000 s (3500 = 3.5/s) */
    unsigned share_div;        /* an address's share = the strangers' part / this */
    const char *phases;        /* letters of the phases to run                 */
} opts_t;

/* A whole decimal number of at least `min` (and at most `max`): anything else
 * (empty, a sign, trailing text, 0 where 1 is the least) is refused, never
 * read as 0 (atoi) and never used as a divisor or a loop bound. */
static int num(const char *v, uint64_t min, uint64_t max, uint64_t *out) {
    char *end = NULL;
    unsigned long long x;
    if (!v || !*v || *v == '-' || *v == '+') return -1;
    x = strtoull(v, &end, 10);
    if (*end || x < min || x > max) return -1;
    *out = x;
    return 0;
}

static int parse(int argc, char **argv, opts_t *o) {
    memset(o, 0, sizeof(*o));
    o->mode = "split"; o->members = 5; o->active = 5; o->strangers = 4;
    o->readers = 4; o->queue = 64; o->proof_readers = 2; o->proof_rate = 2;
    o->seconds = 20; o->repeat = 5;
    o->attack_sessions = 8; o->crowd = 20; o->recover = 10;
    o->stranger_proof_milli = NODUS_ADM_PROOF_STRANGER_MILLI;
    o->share_div = NODUS_ADM_ADDR_SHARE_DIV;
    o->phases = "ABCDE";
    if (argc < 2) return -1;
    o->cmd = argv[1];
    for (int i = 2; i < argc; i++) {
        const char *a = argv[i];
        const char *v = i + 1 < argc ? argv[i + 1] : NULL;
        uint64_t x = 0;
        if (!strcmp(a, "--no-proofs")) { o->no_proofs = 1; continue; }
        if (!strcmp(a, "--strangers-only")) { o->active = 0; continue; }   /* the members' part unused */
        if (!v) return -1;
        if (!strcmp(a, "--mode")) o->mode = v;
        else if (!strcmp(a, "--db")) o->db = v;
        else if (!strcmp(a, "--validators")) o->validators = v;
        else if (!strcmp(a, "--replay")) o->replay = v;
        else if (!strcmp(a, "--phases")) o->phases = v;
        else if (!strcmp(a, "--attack-sessions")) { if (num(v, 1, 64, &x)) return -1; o->attack_sessions = (unsigned)x; }
        else if (!strcmp(a, "--crowd")) { if (num(v, 1, 200, &x)) return -1; o->crowd = (unsigned)x; }
        else if (!strcmp(a, "--recover")) { if (num(v, 1, 3600, &x)) return -1; o->recover = (unsigned)x; }
        else if (!strcmp(a, "--stranger-proof-milli")) { if (num(v, 1, 1000000, &x)) return -1; o->stranger_proof_milli = (unsigned)x; }
        else if (!strcmp(a, "--share-div")) { if (num(v, 1, 1000, &x)) return -1; o->share_div = (unsigned)x; }
        else if (!strcmp(a, "--members")) { if (num(v, 1, 1024, &x)) return -1; o->members = (unsigned)x; }
        else if (!strcmp(a, "--active")) { if (num(v, 0, 4096, &x)) return -1; o->active = (unsigned)x; }
        else if (!strcmp(a, "--strangers")) { if (num(v, 0, 4096, &x)) return -1; o->strangers = (unsigned)x; }
        else if (!strcmp(a, "--readers")) { if (num(v, 1, 256, &x)) return -1; o->readers = (unsigned)x; }
        else if (!strcmp(a, "--queue")) { if (num(v, 1, 65536, &x)) return -1; o->queue = (unsigned)x; }
        else if (!strcmp(a, "--proof-readers")) { if (num(v, 1, 256, &x)) return -1; o->proof_readers = (unsigned)x; }
        else if (!strcmp(a, "--proof-rate")) { if (num(v, 1, 100000, &x)) return -1; o->proof_rate = (unsigned)x; }
        else if (!strcmp(a, "--seconds")) { if (num(v, 1, 86400, &x)) return -1; o->seconds = (unsigned)x; }
        else if (!strcmp(a, "--repeat")) { if (num(v, 1, 1000000, &x)) return -1; o->repeat = (unsigned)x; }
        else if (!strcmp(a, "--grow-replay")) { if (num(v, 1, 1ull << 40, &x)) return -1; o->grow_replay = x; }
        else if (!strcmp(a, "--idle-sessions")) { if (num(v, 1, 1000, &x)) return -1; o->idle_sessions = (unsigned)x; }
        else if (!strcmp(a, "--outage")) { if (num(v, 1, 86400, &x)) return -1; o->outage = (unsigned)x; }
        else if (!strcmp(a, "--boundary-at")) { if (num(v, 1, 86400, &x)) return -1; o->boundary_at = (unsigned)x; }
        else if (!strcmp(a, "--page-rows")) { if (num(v, 1, 1000000, &x)) return -1; o->page_rows = (unsigned)x; }
        else return -1;
        i++;
    }
    return 0;
}

static int grow_replay(sqlite3 *db, uint64_t rows) {
    sqlite3_stmt *st = NULL;
    if (!rows) return 0;
    if (sqlite3_exec(db, "BEGIN", NULL, NULL, NULL) != SQLITE_OK) return -1;
    if (sqlite3_prepare_v2(db, "INSERT INTO v2_replay (tx_id, intent_id, "
            "expiry_height) VALUES (?1, ?2, ?3)", -1, &st, NULL) != SQLITE_OK)
        return -1;
    for (uint64_t i = 0; i < rows; i++) {
        uint8_t a[64], b[64], pre[16] = "bench-replay";
        for (int j = 0; j < 4; j++) pre[12 + j] = (uint8_t)(i >> (8 * j));
        (void)qgp_sha3_512(pre, 16, a);
        pre[0] ^= 0xFF;
        (void)qgp_sha3_512(pre, 16, b);
        sqlite3_reset(st);
        sqlite3_bind_blob(st, 1, a, 64, SQLITE_STATIC);
        sqlite3_bind_blob(st, 2, b, 64, SQLITE_STATIC);
        sqlite3_bind_int64(st, 3, (sqlite3_int64)(1 + i));
        if (sqlite3_step(st) != SQLITE_DONE) { sqlite3_finalize(st); return -1; }
    }
    sqlite3_finalize(st);
    return sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_OK ? 0 : -1;
}

/* v2_replay is one leaf of the committed global root (plan §5.11: every proof
 * reads the whole table to build its root). Growing it makes the table's root
 * differ from the AppHash committed in the tip row, and the service then
 * refuses to build ("the legs do not compose to the committed AppHash"). On
 * the DISPOSABLE copy this program is given, the tip row's global_root is
 * rewritten to the root the grown tables now compose to (the legs' own
 * computation, nodus_witness_proof_legs_load - the service's comparison
 * partner), the way test_hf9_proof_service.c anchors its fixtures. The proof
 * built afterwards is therefore complete and verifies; its AppHash is not the
 * chain's, which a timing measurement does not need. @return 0 / -1. */
static int reanchor(sqlite3 *db)
{
    nodus_witness_t *w = calloc(1, sizeof(*w));
    nodus_witness_proof_legs_t legs;
    sqlite3_stmt *st = NULL;
    uint64_t tip = 0;
    int rc = -1;
    if (!w) return -1;
    w->db = db;
    memset(&legs, 0, sizeof(legs));
    if (nodus_witness_v2_tip_height(w, &tip) == 0 && tip > 0 &&
        nodus_witness_proof_legs_load(w, &legs) == 0 &&
        sqlite3_prepare_v2(db, "UPDATE v2_blocks SET global_root = ?1 "
                           "WHERE global_height = ?2", -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_blob(st, 1, legs.global_root, 64, SQLITE_STATIC);
        sqlite3_bind_int64(st, 2, (sqlite3_int64)tip);
        if (sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(db) == 1) rc = 0;
        sqlite3_finalize(st);
    }
    nodus_witness_proof_legs_free(&legs);
    free(w);
    return rc;
}

/* ── legs ────────────────────────────────────────────────────────────── */

static size_t leg_key_len(int leg) {
    switch (leg) {
    case 4: return 36;
    case 6: case 7: case 8: return 8;
    case 10: return 128;
    case 13: return 9;
    case 14: return 12;
    case 15: return 76;
    default: return 64;
    }
}

static int run_legs(const opts_t *o) {
    if (!o->db) { fprintf(stderr, "legs needs --db PATH (a generation-8 copy)\n"); return 2; }
    if (o->grow_replay) {
        sqlite3 *db = NULL;
        if (sqlite3_open_v2(o->db, &db, SQLITE_OPEN_READWRITE, NULL) != SQLITE_OK ||
            grow_replay(db, o->grow_replay) != 0 || reanchor(db) != 0) {
            fprintf(stderr, "cannot grow v2_replay in %s and bring the copy to a "
                    "consistent committed state\n", o->db);
            if (db) sqlite3_close(db);
            return 2;
        }
        sqlite3_close(db);
        printf("v2_replay grown by %llu rows, tip row re-anchored\n",
               (unsigned long long)o->grow_replay);
    }
    nodus_witness_t *ctx = nodus_state_proof_ctx_open(o->db);
    if (!ctx) { fprintf(stderr, "cannot open %s read-only\n", o->db); return 2; }
    int failed = 0;
    printf("%-4s %-9s %-9s %-9s %-11s %-9s %s\n", "leg", "min_ms", "median_ms", "max_ms",
           "bytes_128", "bytes_1", "result");
    for (int leg = 1; leg <= NODUS_STATE_PROOF_LEGS; leg++) {
        nodus_state_proof_req_t *req = calloc(1, sizeof(*req));
        int64_t *t = calloc(o->repeat ? o->repeat : 1, sizeof(*t));
        int ec = 0;
        char em[96] = "";
        size_t rc_ok = 0, bytes_all = 0, bytes_one = 0;
        if (!req || !t) return 2;
        req->leg = leg;
        req->n_keys = NODUS_STATE_PROOF_MAX_KEYS;
        for (size_t i = 0; i < req->n_keys; i++) {
            uint8_t pre[8] = "bench-k";
            req->key_len[i] = leg_key_len(leg);
            pre[7] = (uint8_t)leg;
            for (size_t j = 0; j < req->key_len[i]; j++)
                req->keys[i][j] = (uint8_t)(pre[j % 8] * 31u + i * 7u + j);
        }
        for (unsigned r = 0; r < o->repeat; r++) {
            uint8_t *frame = NULL;
            size_t flen = 0;
            nodus_state_proof_stats_t st;
            int64_t t0 = now_ns();
            int rc = nodus_state_proof_build(ctx, req, 1, &frame, &flen, &st, &ec,
                                             em, sizeof(em));
            t[r] = now_ns() - t0;
            /* a time counts only for a proof that was really produced and
             * verified: the build verifies the batch against its leg root and
             * the composition against the committed AppHash before it returns
             * 0 (nodus_witness_state_proof.h); the frame is then read by the
             * client decoder, which must find one result per key and a
             * composition. Anything else is a failure of the run. */
            if (rc == 0) {
                nodus_dnac_state_proof_t p;
                if (nodus_dnac_state_proof_decode(frame, flen, req->n_keys, &p) == 0) {
                    if (p.n_res == req->n_keys && p.n_cp >= 1) rc_ok++;
                    nodus_dnac_state_proof_free(&p);
                }
                bytes_all = flen;
            }
            free(frame);
        }
        {   /* the answer's size for ONE key of the same leg (not timed) */
            uint8_t *frame = NULL;
            size_t flen = 0;
            nodus_state_proof_stats_t st;
            const size_t n = req->n_keys;
            req->n_keys = 1;
            if (nodus_state_proof_build(ctx, req, 1, &frame, &flen, &st, &ec, em,
                                        sizeof(em)) == 0) bytes_one = flen;
            free(frame);
            req->n_keys = n;
        }
        qsort(t, o->repeat, sizeof(*t), cmp_i64);
        if (rc_ok == o->repeat) {
            printf("%-4d %-9.1f %-9.1f %-9.1f %-11zu %-9zu %s\n", leg, t[0] / 1e6,
                   t[o->repeat / 2] / 1e6, t[o->repeat - 1] / 1e6, bytes_all, bytes_one, "ok");
        } else {
            printf("%-4d %-9s %-9s %-9s FAILED: %zu of %u builds produced a "
                   "verified proof (%s)\n", leg, "-", "-", "-", rc_ok, o->repeat,
                   ec ? em : "decode");
            failed++;
        }
        free(req);
        free(t);
    }
    nodus_state_proof_ctx_close(ctx);
    if (failed) {
        fprintf(stderr, "%d leg(s) produced no verified proof: no time is reported "
                "for them; the database must be a generation-8 copy whose "
                "committed state is consistent\n", failed);
        return 1;
    }
    return 0;
}

/* ── load ────────────────────────────────────────────────────────────── */

typedef struct {
    uint8_t pk[DNAC_PUBKEY_SIZE];
    uint8_t fp[64];
    uint8_t tk[NODUS_SESSION_TOKEN_LEN];
} ident_t;

static nodus_witness_t *g_w;
static ident_t *g_members;             /* the members' keys, ascending by fp */
static size_t   g_nmem;
static char     g_dir[64], g_sock[NODUS_TCP_UNIX_PATH_MAX];   /* short: a unix socket path is under 108 bytes */
static _Atomic int g_stop;
static opts_t   g_o;

/* the combined node's stand-in for the client port */
static nodus_tcp_t       g_front;
static nodus_witness_host_t g_host;
typedef struct { nodus_tcp_conn_t *conn; uint8_t pk[NODUS_PK_BYTES];
                 uint8_t tk[NODUS_SESSION_TOKEN_LEN]; int set; } fsess_t;
static fsess_t g_fs[NODUS_TCP_MAX_CONNS];

static nodus_tcp_conn_t *host_find(void *ctx, const uint8_t pk[NODUS_PK_BYTES],
                                   const uint8_t tk[NODUS_SESSION_TOKEN_LEN]) {
    (void)ctx;
    for (int i = 0; i < NODUS_TCP_MAX_CONNS; i++)
        if (g_fs[i].set && g_fs[i].conn && !g_fs[i].conn->close_pending &&
            !memcmp(g_fs[i].pk, pk, NODUS_PK_BYTES) &&
            !memcmp(g_fs[i].tk, tk, NODUS_SESSION_TOKEN_LEN))
            return g_fs[i].conn;
    return NULL;
}

static void front_on_frame(nodus_tcp_conn_t *conn, const uint8_t *p, size_t len,
                           void *ctx) {
    (void)ctx;
    fsess_t *s = &g_fs[conn->slot];
    if (!s->set) {                      /* the first frame: {"pk","tk"} */
        cbor_decoder_t d;
        cbor_decoder_init(&d, p, len);
        cbor_item_t m = cbor_decode_next(&d);
        if (m.type != CBOR_ITEM_MAP || m.count != 2) return;
        for (int i = 0; i < 2; i++) {
            cbor_item_t k = cbor_decode_next(&d), v = cbor_decode_next(&d);
            if (k.type != CBOR_ITEM_TSTR || v.type != CBOR_ITEM_BSTR) return;
            if (k.tstr.ptr[0] == 'p' && v.bstr.len == NODUS_PK_BYTES)
                memcpy(s->pk, v.bstr.ptr, NODUS_PK_BYTES);
            else if (k.tstr.ptr[0] == 't' && v.bstr.len == NODUS_SESSION_TOKEN_LEN)
                memcpy(s->tk, v.bstr.ptr, NODUS_SESSION_TOKEN_LEN);
        }
        s->conn = conn;
        s->set = 1;
        return;
    }
    nodus_tier2_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    if (nodus_t2_decode(p, len, &msg) != 0) { nodus_t2_msg_free(&msg); return; }
    nodus_witness_dispatch_dnac_session(g_w, conn, s->pk, s->tk, p, len,
                                        msg.method, msg.txn_id);
    nodus_t2_msg_free(&msg);
}

static void front_on_disconnect(nodus_tcp_conn_t *conn, void *ctx) {
    (void)ctx;
    memset(&g_fs[conn->slot], 0, sizeof(g_fs[conn->slot]));
}

/* BOUNDARY (--boundary-at S): at second S the member set changes the way an
 * epoch boundary changes it: set(H + E) is frozen = the first half of the old
 * members plus the first strangers (they JOIN and become members), a block at
 * H + E is committed (the tip, a copy of the old tip's row so that the proofs'
 * committed root still matches), and the admission reloads the members at its
 * next refresh (at most a second later). Members that leave stay members for
 * this epoch (set(H) U set(H-E)), as on the chain. Runs on the LOOP thread (the
 * witness's own handle). */
static nodus_tcp_t g_idle;                /* the idle sessions' one client */
static void fail_run(const char *why);
static int memcmp_64(const void *a, const void *b) { return memcmp(a, b, 64); }
static int64_t g_t0_ns;
static const ident_t *g_join[4];
static size_t g_njoin;

static void do_boundary(void) {
    uint64_t tip = 0, H1;
    size_t n = g_nmem / 2 ? g_nmem / 2 : 1, total = n + g_njoin;
    uint8_t (*fps)[64] = malloc(total * 64);
    uint8_t sh[64];
    sqlite3_stmt *st = NULL;
    char sql[640];
    if (!fps || nodus_witness_v2_tip_height(g_w, &tip) != 0) { free(fps); fail_run("boundary: tip unreadable"); return; }
    H1 = (tip / E_LEN) * E_LEN + E_LEN;
    for (size_t i = 0; i < n; i++) memcpy(fps[i], g_members[i].fp, 64);
    for (size_t i = 0; i < g_njoin; i++) memcpy(fps[n + i], g_join[i]->fp, 64);
    qsort(fps, total, 64, memcmp_64);
    if (dna_v2_storage_set_hash_lim(H1, (const uint8_t (*)[64])fps, total,
                                    DNA_V2_STORAGE_SET_CAP, sh) != 0 ||
        sqlite3_exec(g_w->db, "BEGIN", NULL, NULL, NULL) != SQLITE_OK ||
        sqlite3_prepare_v2(g_w->db, "INSERT INTO v2_storage_sets (epoch_start, "
                           "set_hash, member_count) VALUES (?1, ?2, ?3)", -1, &st, NULL) != SQLITE_OK) {
        free(fps);
        fail_run("boundary: the new set cannot be written");
        return;
    }
    sqlite3_bind_int64(st, 1, (sqlite3_int64)H1);
    sqlite3_bind_blob(st, 2, sh, 64, SQLITE_STATIC);
    sqlite3_bind_int(st, 3, (int)total);
    sqlite3_step(st);
    sqlite3_finalize(st);
    sqlite3_prepare_v2(g_w->db, "INSERT INTO v2_storage_set_members (epoch_start, "
                       "node_fp, fail_streak, grace_until) VALUES (?1, ?2, 0, 0)", -1, &st, NULL);
    for (size_t i = 0; i < total; i++) {
        sqlite3_reset(st);
        sqlite3_bind_int64(st, 1, (sqlite3_int64)H1);
        sqlite3_bind_blob(st, 2, fps[i], 64, SQLITE_STATIC);
        sqlite3_step(st);
    }
    sqlite3_finalize(st);
    snprintf(sql, sizeof(sql),
             "INSERT INTO v2_blocks (global_height, block_id, prev_block_id, epoch, "
             "tx_root, domain_updates_root, domains_root, global_root, vset_hash, "
             "tx_count) SELECT %llu, randomblob(64), block_id, epoch, tx_root, "
             "domain_updates_root, domains_root, global_root, vset_hash, tx_count "
             "FROM v2_blocks WHERE global_height = %llu",
             (unsigned long long)H1, (unsigned long long)tip);
    if (sqlite3_exec(g_w->db, sql, NULL, NULL, NULL) != SQLITE_OK ||
        sqlite3_exec(g_w->db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK)
        fail_run("boundary: the new tip cannot be written");
    else
        printf("[%.1f s] boundary: set(%llu) = %zu old members + %zu joiners\n",
               (double)(now_ns() - g_t0_ns) / 1e9, (unsigned long long)H1, n, g_njoin);
    free(fps);
}

static void *loop_main(void *arg) {
    nodus_witness_ipc_t *ipc = arg;
    int boundary_done = 0;
    while (!atomic_load(&g_stop)) {
        const double el = (double)(now_ns() - g_t0_ns) / 1e9;
        /* OUTAGE (--outage S): the node does not serve for S seconds from a third
         * of the run: its sockets are not polled, so requests wait unanswered, as
         * to a client whose node is down; what is measured is the recovery */
        if (g_o.outage && el >= g_o.seconds / 3.0 && el < g_o.seconds / 3.0 + g_o.outage) {
            usleep(5000);
            continue;
        }
        if (g_o.boundary_at && !boundary_done && el >= g_o.boundary_at) {
            boundary_done = 1;
            do_boundary();
        }
        if (ipc) nodus_witness_ipc_poll(ipc, 2);
        else nodus_tcp_poll(&g_front, 2);
        nodus_witness_read_svc_tick(g_w);
        nodus_witness_state_proof_poll(g_w);
    }
    return NULL;
}

/* per-class results */
typedef struct {
    _Atomic uint64_t sent, answered, limited, other;
    pthread_mutex_t  mu;
    int64_t         *lat;
    size_t           n, cap;
    int64_t         *refresh;          /* members: per refresh, ns */
    uint64_t        *refresh_ref;      /* refusals met in it */
    size_t           nr, rcap;
} cls_t;
static cls_t g_cls[2];                 /* 0 = members, 1 = strangers */

/* A failed allocation of a result buffer stops the run with an error: the old
 * buffer is KEPT (never overwritten by a failed realloc) and the run does not
 * go on to report numbers it silently lost samples of. */
static _Atomic int g_fail;
static _Atomic uint64_t g_refresh_failed;      /* refreshes that met an error answer */
static _Atomic uint64_t g_lb_unserved;         /* light blocks the harness cannot serve */

static void fail_run(const char *why) {
    if (!atomic_exchange(&g_fail, 1)) fprintf(stderr, "bench_storage_limits: %s - the run is stopped\n", why);
    atomic_store(&g_stop, 1);
}

static void rec(cls_t *c, int64_t lat) {
    pthread_mutex_lock(&c->mu);
    if (c->n == c->cap) {
        size_t nc = c->cap ? c->cap * 2 : 4096;
        int64_t *nb = realloc(c->lat, nc * sizeof(*c->lat));
        if (!nb) {
            pthread_mutex_unlock(&c->mu);
            fail_run("out of memory for the latency samples");
            return;
        }
        c->lat = nb;
        c->cap = nc;
    }
    c->lat[c->n++] = lat;
    pthread_mutex_unlock(&c->mu);
}

typedef struct { int cls; unsigned idx; ident_t id; } th_t;

typedef struct {
    nodus_tcp_t tcp;
    nodus_tcp_conn_t *c;
    int reply;                 /* -1 none yet */
    uint8_t *raw;              /* the last answer frame (a copy), or NULL */
    size_t raw_len;
    char err[128];             /* the text of the last error answer, "" for an answer */
} cli_t;

/* the answer frame of a request: 0 answered, 1 RATE_LIMITED, 2 another error;
 * the frame is kept for the caller to read (pages, proofs) */
static void cli_on_frame(nodus_tcp_conn_t *c, const uint8_t *p, size_t len, void *ctx) {
    cli_t *cl = ctx;
    nodus_tier2_msg_t m;
    (void)c;
    memset(&m, 0, sizeof(m));
    free(cl->raw);
    cl->err[0] = '\0';
    cl->raw = malloc(len ? len : 1);
    if (cl->raw) { memcpy(cl->raw, p, len); cl->raw_len = len; }
    else cl->raw_len = 0;
    if (!cl->raw)
        cl->reply = 2;
    else if (nodus_t2_decode(p, len, &m) == 0) {
        cl->reply = m.type == 'e' ? (m.error_code == NODUS_ERR_RATE_LIMITED ? 1 : 2) : 0;
        if (m.type == 'e') snprintf(cl->err, sizeof(cl->err), "%s", m.error_msg);
    } else
        cl->reply = 2;
    nodus_t2_msg_free(&m);
}

/* `ip` (split mode only, NULL = none): the client's address as the core's
 * transport would put it into the witness IPC preface ("ip"), the unit the
 * strangers' share is counted by (nodus_witness_ipc.c, ipc_on_first_frame). */
static int cli_open_ip(cli_t *cl, const ident_t *id, const char *sock, int split,
                       const char *ip) {
    uint8_t first[NODUS_PK_BYTES + 160];
    cbor_encoder_t e;
    memset(cl, 0, sizeof(*cl));
    cl->reply = -1;
    nodus_tcp_init(&cl->tcp, -1);
    cl->tcp.on_frame = cli_on_frame;
    cl->tcp.cb_ctx = cl;
    cl->c = nodus_tcp_unix_connect(&cl->tcp, sock, NODUS_TCP_UNIX_UID_SELF);
    if (!cl->c) return -1;
    cbor_encoder_init(&e, first, sizeof(first));
    cbor_encode_map(&e, split ? (ip ? 4 : 3) : 2);
    if (split) { cbor_encode_cstr(&e, "q"); cbor_encode_cstr(&e, NODUS_WITNESS_IPC_Q_HELLO); }
    cbor_encode_cstr(&e, "pk"); cbor_encode_bstr(&e, id->pk, NODUS_PK_BYTES);
    cbor_encode_cstr(&e, "tk"); cbor_encode_bstr(&e, id->tk, NODUS_SESSION_TOKEN_LEN);
    if (split && ip) { cbor_encode_cstr(&e, "ip"); cbor_encode_cstr(&e, ip); }
    return nodus_tcp_send(cl->c, first, cbor_encoder_len(&e));
}

static int cli_open(cli_t *cl, const ident_t *id, const char *sock, int split) {
    return cli_open_ip(cl, id, sock, split, NULL);
}

static int cli_call(cli_t *cl, const uint8_t *frame, size_t len, int64_t *lat) {
    int64_t t0 = now_ns();
    cl->reply = -1;
    if (nodus_tcp_send(cl->c, frame, len) != 0) return -1;
    while (cl->reply < 0 && !atomic_load(&g_stop)) {
        nodus_tcp_poll(&cl->tcp, 2);
        if (now_ns() - t0 > 60LL * 1000000000LL) return -1;
    }
    *lat = now_ns() - t0;
    return cl->reply < 0 ? -1 : cl->reply;
}

static void account(cls_t *c, int r, int64_t lat) {
    atomic_fetch_add(&c->sent, 1);
    if (r == 0) { atomic_fetch_add(&c->answered, 1); rec(c, lat); }
    else if (r == 1) atomic_fetch_add(&c->limited, 1);
    else atomic_fetch_add(&c->other, 1);
}

/* Send `buf` until it is served: a RATE_LIMITED answer is retried after a back-off, as a
 * client does. -1 closed or stopped, 0 answered, 2 an error answer. `lb` marks a
 * light block request: this program has no consensus node, so the handler answers it
 * NOT_FOUND ("serves no version-3 chain") BEFORE its admission - counted apart
 * (g_lb_unserved), neither a refresh failure nor a stranger-or-member error. */
static int call_served(cli_t *cl, cls_t *c, const uint8_t *buf, size_t len,
                       uint64_t *refusals, int lb) {
    for (;;) {
        int64_t lat = 0;
        int r = cli_call(cl, buf, len, &lat);
        if (r < 0) return -1;
        if (r == 2 && lb) { atomic_fetch_add(&g_lb_unserved, 1); return 0; }
        account(c, r, lat);
        if (r != 1) return r;
        (*refusals)++;
        usleep(20000);                                  /* a client's own back-off */
        if (atomic_load(&g_stop)) return -1;
    }
}

/* One refresh of a light storage node (plan §5.2): a light block, tables 1..4
 * read page by page until `more` is false, 128 registry rows, 128 keys, and a
 * proof of leg 5 for the 128. It counts as COMPLETE only when every page was
 * read and no answer was an error; an error makes it a failed refresh
 * (g_refresh_failed) and the error is counted apart in the class's "other".
 * @return -1 stopped, 0 complete, 1 failed. */
static int one_refresh(cli_t *cl, const th_t *t, cls_t *c, uint32_t *txn) {
    uint8_t buf[16384];
    size_t len = 0;
    const int64_t r0 = now_ns();
    uint64_t refusals = 0;
    uint8_t fps[128][64];
    const size_t nfp = g_nmem < 128 ? g_nmem : 128;
    int bad = 0, r;
    for (size_t i = 0; i < nfp; i++) memcpy(fps[i], g_members[i].fp, 64);

    if (nodus_dnac_light_block_request_encode((*txn)++, t->id.tk, 0, buf,
                                              sizeof(buf), &len) == 0 &&
        call_served(cl, c, buf, len, &refusals, 1) < 0)
        return -1;

    for (unsigned tbl = 1; tbl <= 4 && !bad; tbl++) {
        uint8_t after[72];
        size_t after_len = 0;
        for (unsigned page = 0; page < 1000000; page++) {
            nodus_dnac_storage_rows_t out;
            if (nodus_dnac_storage_rows_request_encode(
                    (*txn)++, t->id.tk, tbl, after_len ? after : NULL, after_len,
                    NULL, 0, 0, buf, sizeof(buf), &len) != 0) { bad = 1; break; }
            r = call_served(cl, c, buf, len, &refusals, 0);
            if (r < 0) return -1;
            if (r == 2 || nodus_dnac_storage_rows_decode(
                    cl->raw, cl->raw_len, tbl, after_len ? after : NULL, after_len,
                    NULL, 0, (uint64_t)DNA_V2_SEGMENT_BLOCKS, &out) != 0) {
                bad = 1;
                break;
            }
            if (!out.more) break;                       /* every page read */
            {   /* the key of the last row received */
                const size_t rl = nodus_dnac_storage_rows_row_len(tbl);
                const uint8_t *last;
                if (out.rows_len < rl) { bad = 1; break; }
                last = out.rows + out.rows_len - rl;
                if (tbl == 4) { after[0] = last[0]; memcpy(after + 1, last + 9, 8); }
                else memcpy(after, last, nodus_dnac_storage_rows_key_len(tbl));
                after_len = nodus_dnac_storage_rows_key_len(tbl);
            }
        }
    }
    for (unsigned tbl = 5; tbl <= 7 && !bad; tbl += 2) {
        nodus_dnac_storage_rows_t out;
        if (nodus_dnac_storage_rows_request_encode(
                (*txn)++, t->id.tk, tbl, NULL, 0, (const uint8_t (*)[64])fps, nfp,
                0, buf, sizeof(buf), &len) != 0) { bad = 1; break; }
        r = call_served(cl, c, buf, len, &refusals, 0);
        if (r < 0) return -1;
        if (r == 2 || nodus_dnac_storage_rows_decode(
                cl->raw, cl->raw_len, tbl, NULL, 0, (const uint8_t (*)[64])fps, nfp,
                (uint64_t)DNA_V2_SEGMENT_BLOCKS, &out) != 0)
            bad = 1;
    }
    if (!bad && !g_o.no_proofs) {
        const uint8_t *keys[128];
        size_t kl[128];
        nodus_dnac_state_proof_t p;
        for (size_t i = 0; i < nfp; i++) { keys[i] = fps[i]; kl[i] = 64; }
        if (nodus_dnac_state_proof_request_encode((*txn)++, t->id.tk, 5, keys, kl,
                                                  nfp, buf, sizeof(buf), &len) != 0) {
            bad = 1;
        } else {
            r = call_served(cl, c, buf, len, &refusals, 0);
            if (r < 0) return -1;
            /* a proof counts only when it decodes with one result per key and a
             * composition (what the service verified before it answered) */
            if (r == 2 || nodus_dnac_state_proof_decode(cl->raw, cl->raw_len, nfp, &p) != 0)
                bad = 1;
            else {
                if (p.n_cp < 1) bad = 1;
                nodus_dnac_state_proof_free(&p);
            }
        }
    }
    if (bad) {
        atomic_fetch_add(&g_refresh_failed, 1);
        return 1;
    }
    pthread_mutex_lock(&c->mu);
    if (c->nr == c->rcap) {
        size_t nc = c->rcap ? c->rcap * 2 : 256;
        int64_t *a = realloc(c->refresh, nc * sizeof(*a));
        uint64_t *b;
        if (a) c->refresh = a;                          /* the old buffer is kept on a failure */
        b = a ? realloc(c->refresh_ref, nc * sizeof(*b)) : NULL;
        if (b) c->refresh_ref = b;
        if (!a || !b) {
            pthread_mutex_unlock(&c->mu);
            fail_run("out of memory for the refresh samples");
            return -1;
        }
        c->rcap = nc;
    }
    c->refresh[c->nr] = now_ns() - r0;
    c->refresh_ref[c->nr++] = refusals;
    pthread_mutex_unlock(&c->mu);
    return 0;
}

static void *member_main(void *arg) {
    th_t *t = arg;
    cli_t cl;
    cls_t *c = &g_cls[0];
    if (cli_open(&cl, &t->id, g_sock, strcmp(g_o.mode, "split") == 0) != 0) return NULL;
    uint32_t txn = 1;
    while (!atomic_load(&g_stop)) {
        const int rc = one_refresh(&cl, t, c, &txn);
        if (rc < 0) break;                              /* closed / stopped */
        if (rc == 0) continue;                          /* counted by one_refresh */
    }
    free(cl.raw);
    nodus_tcp_close(&cl.tcp);
    return NULL;
}

static void *stranger_main(void *arg) {
    th_t *t = arg;
    cli_t cl;
    cls_t *c = &g_cls[1];
    uint8_t buf[16384], fps[1][64];
    size_t len = 0;
    uint32_t txn = 1;
    if (cli_open(&cl, &t->id, g_sock, strcmp(g_o.mode, "split") == 0) != 0) return NULL;
    memcpy(fps[0], g_members[t->idx % g_nmem].fp, 64);
    while (!atomic_load(&g_stop)) {
        int64_t lat = 0;
        int r;
        /* alternate the cheap rows and (unless --no-proofs) the proof */
        if (!g_o.no_proofs && (txn & 3u) == 0) {
            const uint8_t *keys[1] = { fps[0] };
            const size_t kl[1] = { 64 };
            if (nodus_dnac_state_proof_request_encode(txn++, t->id.tk, 5, keys, kl, 1,
                                                      buf, sizeof(buf), &len) != 0)
                break;
        } else if (nodus_dnac_storage_rows_request_encode(
                       txn++, t->id.tk, 5, NULL, 0, (const uint8_t (*)[64])fps, 1, 0,
                       buf, sizeof(buf), &len) != 0)
            break;
        r = cli_call(&cl, buf, len, &lat);
        if (r < 0) break;
        account(c, r, lat);                              /* no back-off: full speed */
    }
    free(cl.raw);
    nodus_tcp_close(&cl.tcp);
    return NULL;
}

static double pct(int64_t *v, size_t n, double p) {
    if (!n) return 0;
    qsort(v, n, sizeof(*v), cmp_i64);
    size_t i = (size_t)(p * (double)(n - 1));
    return (double)v[i] / 1e6;
}

static int fixture(void) {
    uint8_t c16[16];
    g_w = calloc(1, sizeof(*g_w));
    if (!g_w) return -1;
    snprintf(g_dir, sizeof(g_dir), "/tmp/bench_storage_limits_XXXXXX");
    if (!mkdtemp(g_dir)) return -1;
    snprintf(g_w->data_path, sizeof(g_w->data_path), "%s", g_dir);
    memset(c16, 0x49, sizeof(c16));
    if (nodus_witness_create_chain_db(g_w, c16) != 0 ||
        nodus_witness_db_migrate_v2s20(g_w) != 0)
        return -1;
    return 0;
}

static int cmp_ident(const void *a, const void *b) {
    return memcmp(((const ident_t *)a)->fp, ((const ident_t *)b)->fp, 64);
}

static int plant(unsigned n) {
    sqlite3 *db = g_w->db;
    sqlite3_stmt *st = NULL, *ns = NULL, *ms = NULL;
    uint64_t H = 24 * E_LEN;
    g_members = calloc(n, sizeof(*g_members));
    if (!g_members) return -1;
    for (unsigned i = 0; i < n; i++) {
        ident_t *id = &g_members[i];
        for (size_t j = 0; j < sizeof(id->pk); j++)
            id->pk[j] = (uint8_t)(i * 131u + j * 7u + 3u);
        id->pk[0] = (uint8_t)i; id->pk[1] = (uint8_t)(i >> 8); id->pk[2] = 0x5B;
        (void)qgp_sha3_512(id->pk, sizeof(id->pk), id->fp);
        memset(id->tk, (int)(i & 0xFF), sizeof(id->tk));
    }
    qsort(g_members, n, sizeof(*g_members), cmp_ident);
    g_nmem = n;
    sqlite3_exec(db, "BEGIN", NULL, NULL, NULL);
    {
        uint8_t (*fps)[64] = malloc((size_t)n * 64), sh[64];
        if (!fps) return -1;
        for (unsigned i = 0; i < n; i++) memcpy(fps[i], g_members[i].fp, 64);
        if (dna_v2_storage_set_hash_lim(H, (const uint8_t (*)[64])fps, n,
                                        DNA_V2_STORAGE_SET_CAP, sh) != 0)
            return -1;
        sqlite3_prepare_v2(db, "INSERT INTO v2_storage_sets (epoch_start, "
                           "set_hash, member_count) VALUES (?1, ?2, ?3)", -1, &st, NULL);
        sqlite3_bind_int64(st, 1, (sqlite3_int64)H);
        sqlite3_bind_blob(st, 2, sh, 64, SQLITE_STATIC);
        sqlite3_bind_int(st, 3, (int)n);
        sqlite3_step(st);
        sqlite3_finalize(st);
        free(fps);
    }
    sqlite3_prepare_v2(db, "INSERT INTO v2_storage_set_members (epoch_start, "
                       "node_fp, fail_streak, grace_until) VALUES (?1, ?2, 0, 0)",
                       -1, &ms, NULL);
    sqlite3_prepare_v2(db, "INSERT INTO v2_storage_nodes (node_fp, node_pk, "
                       "payee_fp, bond, status, registered_height, exit_height, "
                       "fail_streak, grace_until) VALUES (?1, ?2, zeroblob(64), "
                       "100000, 1, 1, 0, 0, 0)", -1, &ns, NULL);
    for (unsigned i = 0; i < n; i++) {
        sqlite3_reset(ms);
        sqlite3_bind_int64(ms, 1, (sqlite3_int64)H);
        sqlite3_bind_blob(ms, 2, g_members[i].fp, 64, SQLITE_STATIC);
        sqlite3_step(ms);
        sqlite3_reset(ns);
        sqlite3_bind_blob(ns, 1, g_members[i].fp, 64, SQLITE_STATIC);
        sqlite3_bind_blob(ns, 2, g_members[i].pk, DNAC_PUBKEY_SIZE, SQLITE_STATIC);
        sqlite3_step(ns);
    }
    sqlite3_finalize(ms);
    sqlite3_finalize(ns);
    sqlite3_exec(db, "INSERT INTO v2_storage_segments (k, root, published_height) "
                 "VALUES (1, zeroblob(64), 5)", NULL, NULL, NULL);
    {   /* the tip: one block row AT H = 24 E, so that floor(tip / E) x E is the
         * boundary the set was planted at, at every epoch length */
        char sql[512];
        snprintf(sql, sizeof(sql),
                 "INSERT INTO v2_blocks (global_height, block_id, "
                 "prev_block_id, epoch, tx_root, domain_updates_root, "
                 "domains_root, global_root, vset_hash, tx_count) "
                 "VALUES (%llu, randomblob(64), zeroblob(64), 0, zeroblob(64), "
                 "zeroblob(64), zeroblob(64), zeroblob(64), zeroblob(64), 0)",
                 (unsigned long long)H);
        if (sqlite3_exec(db, sql, NULL, NULL, NULL) != SQLITE_OK) {
            fprintf(stderr, "fixture: no tip row: %s\n", sqlite3_errmsg(db));
            return -1;
        }
    }
    /* the rule-set row of generation 6 (parameter 24), in effect from block 1:
     * without it a frozen set holds at most 256 members (generation 5) and a
     * larger one is refused, so every member would be a stranger here */
    if (sqlite3_exec(db, "INSERT INTO chain_config_history (param_id, new_value, "
                         "effective_block, commit_block, tx_hash, proposal_nonce, "
                         "created_at_unix) VALUES (24, 1, 1, 0, zeroblob(64), 1, 0)",
                     NULL, NULL, NULL) != SQLITE_OK ||
        sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK) {
        fprintf(stderr, "fixture: %s\n", sqlite3_errmsg(db));
        return -1;
    }
    {   /* the node itself must read the set as frozen, with every member */
        nodus_storage_set_t *set = calloc(1, sizeof(*set));
        const int rc = set ? nodus_witness_storage_set_get(g_w, H, set) : -1;
        const uint32_t cnt = rc == 0 ? set->count : 0;
        free(set);
        if (rc != 0 || cnt != n) {
            fprintf(stderr, "fixture: the node reads the set as rc %d, %u of %u members\n",
                    rc, cnt, n);
            return -1;
        }
    }
    return 0;
}

/* members from an existing database: the keys of set(H) from the registry */
static int members_from_db(void) {
    sqlite3_stmt *st = NULL;
    uint64_t tip = 0;
    if (nodus_witness_v2_tip_height(g_w, &tip) != 0) return -1;
    const uint64_t H = (tip / E_LEN) * E_LEN;
    if (sqlite3_prepare_v2(g_w->db,
            "SELECT n.node_fp, n.node_pk FROM v2_storage_set_members m "
            "JOIN v2_storage_nodes n ON n.node_fp = m.node_fp "
            "WHERE m.epoch_start = ?1 ORDER BY m.node_fp", -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)H);
    size_t cap = 0;
    while (sqlite3_step(st) == SQLITE_ROW) {
        if (g_nmem == cap) {
            ident_t *nm;
            cap = cap ? cap * 2 : 64;
            nm = realloc(g_members, cap * sizeof(*g_members));
            if (!nm) {                       /* the old buffer is kept and freed at exit */
                sqlite3_finalize(st);
                fprintf(stderr, "out of memory for the members\n");
                return -1;
            }
            g_members = nm;
        }
        ident_t *id = &g_members[g_nmem];
        memset(id, 0, sizeof(*id));
        if (sqlite3_column_bytes(st, 0) != 64 ||
            sqlite3_column_bytes(st, 1) != DNAC_PUBKEY_SIZE)
            continue;
        memcpy(id->fp, sqlite3_column_blob(st, 0), 64);
        memcpy(id->pk, sqlite3_column_blob(st, 1), DNAC_PUBKEY_SIZE);
        memset(id->tk, (int)(g_nmem & 0xFF), sizeof(id->tk));
        g_nmem++;
    }
    sqlite3_finalize(st);
    printf("members of set(%llu) from the database: %zu\n", (unsigned long long)H, g_nmem);
    return g_nmem ? 0 : -1;
}

static void report(const char *name, cls_t *c, double secs) {
    uint64_t ans = atomic_load(&c->answered), lim = atomic_load(&c->limited);
    printf("%-9s sent %-8llu answered %-8llu (%.1f/s) rate_limited %-8llu other %-6llu  "
           "latency ms p50 %.2f p95 %.2f max %.2f\n", name,
           (unsigned long long)atomic_load(&c->sent), (unsigned long long)ans,
           (double)ans / secs, (unsigned long long)lim,
           (unsigned long long)atomic_load(&c->other), pct(c->lat, c->n, 0.5),
           pct(c->lat, c->n, 0.95), pct(c->lat, c->n, 1.0));
}

/* The witness of a `load` or `wallets` run: over a COPY of a node's database
 * (--db, with --grow-replay rows added to v2_replay and the tip re-anchored,
 * the members taken from its sets, one real proof produced before any time is
 * counted) or over the fixture (--members members planted, no tries).
 * @return 0, or -1 with the reason on stderr. */
static int prepare_witness(const opts_t *o) {
    if (o->db) {
        g_w = calloc(1, sizeof(*g_w));
        if (!g_w || sqlite3_open_v2(o->db, &g_w->db, SQLITE_OPEN_READWRITE, NULL) != SQLITE_OK) {
            fprintf(stderr, "cannot open %s\n", o->db);
            return -1;
        }
        snprintf(g_dir, sizeof(g_dir), "/tmp/bench_storage_limits_XXXXXX");
        if (!mkdtemp(g_dir)) return -1;
        if (grow_replay(g_w->db, o->grow_replay) != 0 ||
            (o->grow_replay && reanchor(g_w->db) != 0) || members_from_db() != 0) {
            fprintf(stderr, "cannot prepare %s (grow, re-anchor, members)\n", o->db);
            return -1;
        }
        if (!o->no_proofs) {              /* a proof must really be produced before a time is counted */
            nodus_witness_t *ctx = nodus_state_proof_ctx_open(o->db);
            nodus_state_proof_req_t *rq = calloc(1, sizeof(*rq));
            uint8_t *frame = NULL;
            size_t flen = 0;
            int ec = 0;
            char em[96] = "";
            nodus_state_proof_stats_t st;
            nodus_dnac_state_proof_t p;
            int ok = 0;
            if (ctx && rq) {
                rq->leg = 5;
                rq->n_keys = 1;
                rq->key_len[0] = 64;
                memset(rq->keys[0], 0x5A, 64);
                ok = nodus_state_proof_build(ctx, rq, 1, &frame, &flen, &st, &ec, em, sizeof(em)) == 0 &&
                     nodus_dnac_state_proof_decode(frame, flen, 1, &p) == 0;
                if (ok) { ok = p.n_cp >= 1; nodus_dnac_state_proof_free(&p); }
            }
            free(frame); free(rq);
            if (ctx) nodus_state_proof_ctx_close(ctx);
            if (!ok) {
                fprintf(stderr, "no verified proof can be produced from %s (%s): the "
                        "measurement would count refusals, not proofs\n", o->db, em);
                return -1;
            }
        }
    } else {
        if (fixture() != 0 || plant(o->members) != 0 || grow_replay(g_w->db, o->grow_replay) != 0) {
            fprintf(stderr, "fixture failed\n");
            return -1;
        }
    }
    return 0;
}

static int run_load(const opts_t *o) {
    const int split = strcmp(o->mode, "split") == 0;
    nodus_witness_ipc_t *ipc = NULL;
    pthread_t loop, *th;
    th_t *ths;
    unsigned nth = o->active + o->strangers;
    g_o = *o;
    o = &g_o;
    if (!split && strcmp(o->mode, "combined") != 0) { fprintf(stderr, "--mode split|combined\n"); return 2; }
    if (o->members > DNA_V2_STORAGE_SET_CAP) { fprintf(stderr, "--members at most 1024\n"); return 2; }
    if (o->idle_sessions && !split) {
        fprintf(stderr, "--idle-sessions is for --mode split: the session places are "
                "the core server's, the witness holds one socket per session\n");
        return 2;
    }
    if (!o->db && !g_o.no_proofs) {       /* the fixture has no tries: no proof can be produced */
        g_o.no_proofs = 1;
        printf("note: the fixture database has no tries, proofs are off (use --db)\n");
    }
    for (int i = 0; i < 2; i++) pthread_mutex_init(&g_cls[i].mu, NULL);

    if (prepare_witness(o) != 0) return 2;
    {   /* the proof handler reads the node's MONOTONIC wait clock from its
         * consensus node (nodus_witness_handlers.c, handle_dnac_state_proof);
         * without one every proof request is refused with an internal error and
         * nothing is measured. This node has the clock and nothing else: its
         * store is not ready, so a light block is still answered NOT_FOUND. */
        nodus_cmt_node_t *node = calloc(1, sizeof(*node));
        if (!node) return 2;
        node->mono = bench_mono;
        g_w->cmt_node = node;
    }
    {   /* `load` measures the CLASS parts (members, strangers, the key's own
         * limit). Wallet node list plan 7.3 added two limits for strangers on
         * top (their bytes, the share of an address); the strangers of this
         * mode have no address and would be refused for the share nearly all
         * the time, so both are switched off here and measured by `wallets`. */
        nodus_adm_limits_t lim;
        nodus_adm_limits_default(&lim);
        lim.stranger_bytes_per_sec = 0;
        lim.stranger_bytes_burst = 0;
        lim.addr.table = 0;
        if (nodus_witness_fair_adm_configure(g_w, &lim) != 0) return 2;
    }
    {   /* the loop's witness: the host and the services */
        memset(&g_host, 0, sizeof(g_host));
        g_host.find_session_conn = host_find;
        if (!split) g_w->host = &g_host;
        if (o->page_rows) nodus_storage_rows_set_page_rows(o->page_rows);
        (void)nodus_witness_read_svc_configure(g_w, o->readers, o->queue);
        if (!o->no_proofs) {
            /* the node-wide bucket holds the members' and the strangers' bursts
             * together (nodus_witness_handlers.h), whatever the rate */
            const nodus_state_proof_limits_t lim = {
                o->proof_readers, o->proof_rate,
                o->proof_rate > NODUS_STATE_PROOF_PRODUCTION_BURST
                    ? o->proof_rate : NODUS_STATE_PROOF_PRODUCTION_BURST };
            if (nodus_witness_state_proof_ensure_with(g_w, &lim) != 1) {
                fprintf(stderr, "the proof service could not start\n");
                return 2;
            }
        }
    }
    snprintf(g_sock, sizeof(g_sock), "%s/%s.sock", g_dir, split ? "witness" : "front");
    if (split) {
        nodus_witness_ipc_handlers_t h;
        nodus_witness_ipc_handlers_for(g_w, &h);
        ipc = nodus_witness_ipc_new(&h);
        if (!ipc || nodus_witness_ipc_listen(ipc, g_sock) != 0) { fprintf(stderr, "listen\n"); return 2; }
    } else {
        nodus_tcp_init(&g_front, -1);
        g_front.on_frame = front_on_frame;
        g_front.on_disconnect = front_on_disconnect;
        if (nodus_tcp_unix_listen(&g_front, g_sock, NODUS_TCP_UNIX_UID_SELF) != 0) {
            fprintf(stderr, "listen\n");
            return 2;
        }
    }
    printf("mode %s, members %zu, active %u, strangers %u, readers %u, queue %u, proofs %s "
           "(%u readers, %u/s), %u s\n", o->mode, g_nmem, o->active, o->strangers,
           o->readers, o->queue, o->no_proofs ? "off" : "on", o->proof_readers,
           o->proof_rate, o->seconds);

    ths = calloc(nth ? nth : 1, sizeof(*ths));
    th = calloc(nth ? nth : 1, sizeof(*th));
    if (!ths || !th) return 2;
    /* The identities of the strangers first: the boundary promotes some of them */
    for (unsigned i = o->active; i < nth; i++) {
        ident_t *id = &ths[i].id;
        for (size_t j = 0; j < sizeof(id->pk); j++)
            id->pk[j] = (uint8_t)(i * 17u + j * 3u + 9u);
        id->pk[0] = (uint8_t)i; id->pk[1] = 0xEE; id->pk[2] = 0x33;
        (void)qgp_sha3_512(id->pk, sizeof(id->pk), id->fp);
        memset(id->tk, 0xE0 + (int)(i & 0xF), sizeof(id->tk));
        if (g_njoin < 4) g_join[g_njoin++] = id;
    }
    /* ALL SESSION PLACES TAKEN (--idle-sessions N, split): N idle sessions held
     * open on the witness's socket by one extra client, as 960 light nodes that
     * stay connected would; the load then runs against a witness that holds
     * them. The core server's cap of 960 and the places kept for members are
     * NOT here (they are the server's, tested in test_fair_admission.c E). */
    if (o->idle_sessions) {
        nodus_tcp_init(&g_idle, -1);
        for (unsigned i = 0; i < o->idle_sessions; i++) {
            ident_t *id = calloc(1, sizeof(*id));
            uint8_t first[NODUS_PK_BYTES + 128];
            cbor_encoder_t e;
            nodus_tcp_conn_t *c;
            if (!id) { fprintf(stderr, "out of memory\n"); return 2; }
            for (size_t j = 0; j < sizeof(id->pk); j++)
                id->pk[j] = (uint8_t)(i * 29u + j * 5u + 4u);
            id->pk[0] = (uint8_t)i; id->pk[1] = (uint8_t)(i >> 8); id->pk[2] = 0x1D;
            memset(id->tk, (int)(i & 0xFF), sizeof(id->tk));
            cbor_encoder_init(&e, first, sizeof(first));
            cbor_encode_map(&e, 3);
            cbor_encode_cstr(&e, "q");  cbor_encode_cstr(&e, NODUS_WITNESS_IPC_Q_HELLO);
            cbor_encode_cstr(&e, "pk"); cbor_encode_bstr(&e, id->pk, NODUS_PK_BYTES);
            cbor_encode_cstr(&e, "tk"); cbor_encode_bstr(&e, id->tk, NODUS_SESSION_TOKEN_LEN);
            free(id);
            c = nodus_tcp_unix_connect(&g_idle, g_sock, NODUS_TCP_UNIX_UID_SELF);
            if (!c || nodus_tcp_send(c, first, cbor_encoder_len(&e)) != 0) {
                fprintf(stderr, "idle session %u could not be opened\n", i);
                return 2;
            }
            nodus_witness_ipc_poll(ipc, 1);
        }
        printf("%u idle sessions held open\n", o->idle_sessions);
    }
    g_t0_ns = now_ns();
    pthread_create(&loop, NULL, loop_main, ipc);
    for (unsigned i = 0; i < nth; i++) {
        const int member = i < o->active;
        ths[i].cls = member ? 0 : 1;
        ths[i].idx = i;
        if (member) {
            ths[i].id = g_members[i % g_nmem];
        }                                 /* a stranger's key was made above: in no set */
        pthread_create(&th[i], NULL, member ? member_main : stranger_main, &ths[i]);
    }
    const int64_t t0 = now_ns();
    while ((double)(now_ns() - t0) / 1e9 < (double)o->seconds && !atomic_load(&g_fail)) {
        if (o->idle_sessions) nodus_tcp_poll(&g_idle, 20);   /* the idle sessions stay open */
        else usleep(20000);
    }
    atomic_store(&g_stop, 1);
    for (unsigned i = 0; i < nth; i++) pthread_join(th[i], NULL);
    pthread_join(loop, NULL);
    const double secs = (double)(now_ns() - t0) / 1e9;

    report("members", &g_cls[0], secs);
    report("strangers", &g_cls[1], secs);
    if (g_cls[0].nr) {
        int64_t *v = g_cls[0].refresh;
        uint64_t refs = 0;
        for (size_t i = 0; i < g_cls[0].nr; i++) refs += g_cls[0].refresh_ref[i];
        printf("member refreshes: %zu completed, time ms p50 %.1f p95 %.1f max %.1f, "
               "refusals per refresh %.2f\n", g_cls[0].nr, pct(v, g_cls[0].nr, 0.5),
               pct(v, g_cls[0].nr, 0.95), pct(v, g_cls[0].nr, 1.0),
               (double)refs / (double)g_cls[0].nr);
    } else {
        printf("member refreshes: none completed\n");
    }
    printf("member refreshes FAILED (an error answer or an unreadable page, counted apart "
           "from the refusals): %llu\n", (unsigned long long)atomic_load(&g_refresh_failed));
    if (atomic_load(&g_lb_unserved))
        printf("light blocks asked: %llu, answered NOT_FOUND by the handler before its "
               "admission (this program has no consensus node, so the light block path "
               "is not measured here)\n", (unsigned long long)atomic_load(&g_lb_unserved));
    if (g_o.boundary_at)
        printf("note: the %zu strangers that joined at the boundary are members from then on; they "
               "keep asking at full speed and their answers stay in the \"strangers\" line (the "
               "admission table below counts them as members, and their own limit as \"key\")\n",
               g_njoin);
    printf("members at the end: %zu\n", nodus_fair_adm_member_count(nodus_witness_fair_adm(g_w)));
    {
        nodus_fair_adm_counters_t c = nodus_fair_adm_counters(nodus_witness_fair_adm(g_w));
        static const char *const kn[NODUS_ADM_KINDS] = { "light_block", "proof", "rows", "hashlist" };
        printf("admission: member admitted / refused rate, stranger admitted / refused / borrowed, key refusals\n");
        for (int k = 0; k < NODUS_ADM_KINDS; k++)
            printf("  %-11s member %llu / %llu  stranger %llu / %llu / %llu  key %llu  not_member %llu\n",
                   kn[k], (unsigned long long)c.admitted[1][k],
                   (unsigned long long)c.refused_rate[1][k],
                   (unsigned long long)c.admitted[0][k],
                   (unsigned long long)c.refused_rate[0][k],
                   (unsigned long long)c.borrowed[k], (unsigned long long)c.refused_key[k],
                   (unsigned long long)c.refused_not_member[k]);
        if (nodus_witness_read_svc_of(g_w)) {
            nodus_read_svc_counters_t r = nodus_read_svc_counters(nodus_witness_read_svc_of(g_w));
            printf("read service: submitted %llu finished %llu delivered %llu refused_full %llu\n",
                   (unsigned long long)r.submitted, (unsigned long long)r.finished,
                   (unsigned long long)r.delivered, (unsigned long long)r.refused_full);
        }
        if (g_w->state_proof) {
            nodus_state_proof_counters_t p = nodus_state_proof_service_counters(g_w->state_proof);
            printf("proof service: decoded %llu handed_off %llu refused_rate %llu refused_busy %llu builds_done %llu\n",
                   (unsigned long long)p.decoded, (unsigned long long)p.handed_off,
                   (unsigned long long)p.refused_rate, (unsigned long long)p.refused_busy,
                   (unsigned long long)p.builds_done);
        }
    }
    nodus_witness_state_proof_disable(g_w);
    nodus_witness_read_svc_disable(g_w);
    if (o->idle_sessions) nodus_tcp_close(&g_idle);
    if (ipc) nodus_witness_ipc_free(ipc); else nodus_tcp_close(&g_front);
    nodus_fair_adm_free(g_w->fair_adm);
    sqlite3_close(g_w->db);
    free(g_w);
    rmrf(g_dir);
    free(ths); free(th);
    free(g_members);
    if (atomic_load(&g_fail)) {
        fprintf(stderr, "the run failed: the numbers above are not a measurement\n");
        return 1;
    }
    return 0;
}

/* ══ lightblock — the build of one dnac_light_block answer (M6) ═══════════
 * Plan docs/plans/2026-12-29-wallet-node-list-plan.md 6.6 M6 and 7.3. A node
 * with a REAL block store (the production writer nodus_cmt_ss_backfill_put
 * and nodus_cmt_bs_save_seen_commit, over the same two SQLite tables the
 * node uses) holding N validators with real ML-DSA-87 signatures, asked
 * through nodus_witness_light_block_build — the function the handler runs
 * after its admission, with the client's own request encoder, so the code
 * path timed is the handler's. The validator set a request loads is
 * replayed from the height it last changed (nodus_cmt_ss_load_validators:
 * proposer priority incremented once per block since), so the cost depends
 * on that distance: --replay is a list of those distances (0 = the store
 * holds the full set at every height, nothing to replay). */

#define LB_CHAIN "bench-lightblock"
#define LB_T0    ((int64_t)1790000000)
#define LB_TIP   ((int64_t)199999)     /* 1 below a checkpoint (every 100000): the longest replay */

static uint8_t lb_pk[CMT_VALSET_MAX][QGP_DSA87_PUBLICKEYBYTES];
static uint8_t lb_sk[CMT_VALSET_MAX][QGP_DSA87_SECRETKEYBYTES];
static uint8_t lb_addr[CMT_VALSET_MAX][CMT_ADDRESS_SIZE];

typedef struct {
    cmt_validator_t       storage[CMT_VALSET_MAX];
    cmt_validator_set_t   vs;
} lb_set_t;

typedef struct {
    cmt_header_t     h;
    cmt_commit_sig_t sigs[CMT_VALSET_MAX];
    cmt_commit_t     c;
} lb_blk_t;

typedef struct {
    char                   dir[64];
    sqlite3               *db;
    nodus_cmt_store_t      st;
    int                    st_ok;
    size_t                 n;
    lb_set_t              *set;
    lb_blk_t              *blk;
    cmt_valset_scratch_t  *scratch;
    uint8_t               *save;
    size_t                 save_cap;
    cmt_block_id_t         prev_bid;
    uint8_t                prev_commit_hash[CMT_TMHASH_SIZE];
} lb_fx_t;

static void lb_pat(uint8_t *dst, size_t n, uint8_t seed) {
    for (size_t i = 0; i < n; i++) dst[i] = (uint8_t)((seed + 7u * (unsigned)i) & 0xFFu);
}

static int lb_keys(void) {
    static int done;
    uint8_t seed[32];
    if (done) return 0;
    for (size_t i = 0; i < (size_t)CMT_VALSET_MAX; i++) {
        memset(seed, (uint8_t)(0x61 + (i & 0xFF)), sizeof(seed));
        seed[0] = (uint8_t)i;
        seed[2] = 0x4D;                /* 'M': the M6 seed family */
        if (qgp_dsa87_keypair_derand(lb_pk[i], lb_sk[i], seed) != 0 ||
            cmt_pubkey_address(lb_pk[i], lb_addr[i]) != CMT_OK) return -1;
    }
    done = 1;
    return 0;
}

static int lb_set_hash(lb_fx_t *f, uint8_t out[CMT_TMHASH_SIZE]) {
    size_t cap = (size_t)CMT_VALSET_MAX * (size_t)CMT_VALIDATOR_BYTES_MAX;
    uint8_t *scratch = malloc(cap);
    cmt_merkle_item_t *items = malloc((size_t)CMT_VALSET_MAX * sizeof(*items));
    int rc = -1;
    if (scratch && items &&
        cmt_validator_set_hash(&f->set->vs, scratch, cap, items, CMT_VALSET_MAX, out) == CMT_OK)
        rc = 0;
    free(items);
    free(scratch);
    return rc;
}

static int lb_exec(sqlite3 *db, const char *sql) {
    char *e = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &e);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "lightblock: sql %s: %s\n", sql, e ? e : "?");
        sqlite3_free(e);
    }
    return rc;
}

static void lb_close(lb_fx_t *f) {
    if (f->st_ok) nodus_cmt_store_release(&f->st);
    if (f->db) sqlite3_close(f->db);
    free(f->set); free(f->blk); free(f->scratch); free(f->save);
    if (f->dir[0]) rmrf(f->dir);
    memset(f, 0, sizeof(*f));
}

/* An empty store of `n` validators (equal power 10, keys 0..n-1). */
static int lb_open(lb_fx_t *f, size_t n) {
    cmt_validator_t     list[CMT_VALSET_MAX];
    cmt_pb_public_key_t pk;
    char                path[96];

    memset(f, 0, sizeof(*f));
    f->n = n;
    if (lb_keys() != 0) return -1;
    snprintf(f->dir, sizeof(f->dir), "/tmp/bench_lightblock_XXXXXX");
    if (!mkdtemp(f->dir)) { f->dir[0] = '\0'; return -1; }
    snprintf(path, sizeof(path), "%s/db", f->dir);
    if (sqlite3_open_v2(path, &f->db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) != SQLITE_OK) return -1;
    if (lb_exec(f->db, "PRAGMA synchronous=OFF") != SQLITE_OK ||
        lb_exec(f->db, "CREATE TABLE cmt_blockstore (key BLOB PRIMARY KEY, value BLOB NOT NULL)") != SQLITE_OK ||
        lb_exec(f->db, "CREATE TABLE cmt_state (key BLOB PRIMARY KEY, value BLOB NOT NULL)") != SQLITE_OK)
        return -1;
    f->set     = calloc(1, sizeof(*f->set));
    f->blk     = calloc(1, sizeof(*f->blk));
    f->scratch = calloc(1, sizeof(*f->scratch));
    f->save_cap = (size_t)1u << 20;
    f->save    = malloc(f->save_cap);
    if (!f->set || !f->blk || !f->scratch || !f->save) return -1;
    if (nodus_cmt_store_init(&f->st, f->db, false) != CMT_OK) return -1;
    f->st_ok = 1;
    for (size_t i = 0; i < n; i++) {
        memset(&pk, 0, sizeof(pk));
        pk.present = true;
        memcpy(pk.key, lb_pk[i], QGP_DSA87_PUBLICKEYBYTES);
        if (cmt_validator_new(&pk, 10, &list[i]) != CMT_OK) return -1;
    }
    if (cmt_validator_set_init(&f->set->vs, f->set->storage, CMT_VALSET_MAX) != CMT_OK ||
        cmt_validator_set_new(&f->set->vs, list, n, f->scratch) != CMT_OK) return -1;
    lb_pat(f->prev_commit_hash, CMT_TMHASH_SIZE, 0x03);
    {
        uint8_t z[CMT_TMHASH_SIZE];
        lb_pat(z, sizeof(z), 0x01);
        memset(&f->prev_bid, 0, sizeof(f->prev_bid));
        memcpy(f->prev_bid.hash, z, CMT_TMHASH_SIZE);
        f->prev_bid.hash_len = CMT_TMHASH_SIZE;
        f->prev_bid.part_set_header.total = 1;
        lb_pat(f->prev_bid.part_set_header.hash, CMT_TMHASH_SIZE, 0x02);
        f->prev_bid.part_set_header.hash_len = CMT_TMHASH_SIZE;
    }
    return 0;
}

/* Height h: a header over the set, a commit signed by EVERY validator (real
 * signatures over the commit's vote sign bytes), written through the
 * production writer (H:h, C:h and a FULL validators row for h). */
static int lb_put_height(lb_fx_t *f, int64_t h) {
    cmt_header_t *hd = &f->blk->h;
    cmt_commit_t *cm = &f->blk->c;
    uint8_t vh[CMT_TMHASH_SIZE], hh[CMT_TMHASH_SIZE], cons[CMT_TMHASH_SIZE];

    if (lb_set_hash(f, vh) != 0 ||
        cmt_tmhash_sum((const uint8_t *)"lb-cons", 7, cons) != CMT_OK) return -1;
    cmt_pb_header_init(hd);
    hd->version.block = CMT_BLOCK_PROTOCOL;
    memcpy(hd->chain_id, LB_CHAIN, strlen(LB_CHAIN));
    hd->chain_id_len = strlen(LB_CHAIN);
    hd->height = h;
    hd->time.seconds = LB_T0 + h * 5;
    hd->last_block_id = f->prev_bid;
    memcpy(hd->last_commit_hash, f->prev_commit_hash, CMT_TMHASH_SIZE);
    hd->last_commit_hash_len = CMT_TMHASH_SIZE;
    lb_pat(hd->data_hash, CMT_TMHASH_SIZE, 0x10);
    hd->data_hash_len = CMT_TMHASH_SIZE;
    memcpy(hd->validators_hash, vh, CMT_TMHASH_SIZE);
    hd->validators_hash_len = CMT_TMHASH_SIZE;
    memcpy(hd->next_validators_hash, vh, CMT_TMHASH_SIZE);
    hd->next_validators_hash_len = CMT_TMHASH_SIZE;
    memcpy(hd->consensus_hash, cons, CMT_TMHASH_SIZE);
    hd->consensus_hash_len = CMT_TMHASH_SIZE;
    lb_pat(hd->app_hash, CMT_TMHASH_SIZE, (uint8_t)(0x40 + h));
    hd->app_hash_len = CMT_TMHASH_SIZE;
    lb_pat(hd->last_results_hash, CMT_TMHASH_SIZE, (uint8_t)(0x60 + h));
    hd->last_results_hash_len = CMT_TMHASH_SIZE;
    lb_pat(hd->evidence_hash, CMT_TMHASH_SIZE, 0x11);
    hd->evidence_hash_len = CMT_TMHASH_SIZE;
    memcpy(hd->proposer_address, f->set->vs.validators[0].address, CMT_ADDRESS_SIZE);
    hd->proposer_address_len = CMT_ADDRESS_SIZE;
    if (cmt_header_hash(hd, hh) != CMT_OK) return -1;

    cmt_pb_commit_init(cm);
    cm->signatures     = f->blk->sigs;
    cm->signatures_cap = (size_t)CMT_VALSET_MAX;
    cm->signatures_len = f->n;
    cm->height         = h;
    memset(&cm->block_id, 0, sizeof(cm->block_id));
    memcpy(cm->block_id.hash, hh, CMT_TMHASH_SIZE);
    cm->block_id.hash_len = CMT_TMHASH_SIZE;
    cm->block_id.part_set_header.total = 1;
    lb_pat(cm->block_id.part_set_header.hash, CMT_TMHASH_SIZE, (uint8_t)(0x70 + h));
    cm->block_id.part_set_header.hash_len = CMT_TMHASH_SIZE;
    for (size_t i = 0; i < f->n; i++) {
        cmt_commit_sig_t *cs = &cm->signatures[i];
        uint8_t sb[CMT_VOTE_SIGN_BYTES_MAX];
        size_t sb_len = 0, siglen = 0;
        size_t k;
        memset(cs, 0, sizeof(*cs));
        cs->block_id_flag = (int32_t)CMT_BLOCK_ID_FLAG_COMMIT;
        memcpy(cs->validator_address, f->set->vs.validators[i].address, CMT_ADDRESS_SIZE);
        cs->validator_address_len = CMT_ADDRESS_SIZE;
        cs->timestamp.seconds = hd->time.seconds + 1;
        for (k = 0; k < f->n; k++)
            if (memcmp(lb_addr[k], cs->validator_address, CMT_ADDRESS_SIZE) == 0) break;
        if (k == f->n ||
            cmt_commit_vote_sign_bytes(cm, (const uint8_t *)LB_CHAIN, strlen(LB_CHAIN),
                                       (int32_t)i, sb, sizeof(sb), &sb_len) != CMT_OK ||
            qgp_dsa87_sign(cs->signature, &siglen, sb, sb_len, lb_sk[k]) != 0) return -1;
        cs->signature_len = siglen;
    }
    f->prev_bid = cm->block_id;
    if (cmt_commit_hash(cm, f->prev_commit_hash) != CMT_OK) return -1;
    return nodus_cmt_ss_backfill_put(&f->st, h, &cm->block_id, hd, cm,
                                     &f->set->vs) == CMT_OK ? 0 : -1;
}

/* The tip: its SEEN commit (the commit of the block put last) and the block
 * store's base and height. The store object reads base and height once, when
 * it is opened (nodus_cmt_store_init, store.go:67-76), and only its own block
 * writer moves them on; the heights here are not written by that one, so the
 * store is opened again, as a node does at its start. */
static int lb_publish(lb_fx_t *f, int64_t base, int64_t tip) {
    cmt_pb_block_store_state_t bss = { base, tip };
    if (nodus_cmt_bs_save_seen_commit(&f->st, tip, &f->blk->c, f->save, f->save_cap) != CMT_OK)
        return -1;
    if (nodus_cmt_bs_save_block_store_state(&f->st, &bss) != CMT_OK) return -1;
    nodus_cmt_store_release(&f->st);
    f->st_ok = 0;
    if (nodus_cmt_store_init(&f->st, f->db, false) != CMT_OK) return -1;
    f->st_ok = 1;
    return nodus_cmt_bs_height(&f->st) == tip ? 0 : -1;
}

/* Height h's validators row becomes "unchanged since `changed`": no set in
 * it, so a reader replays from the row of `changed` (state/store.go:589-590). */
static int lb_pointer_row(lb_fx_t *f, int64_t h, int64_t changed) {
    cmt_pb_validators_info_t vi;
    char key[NODUS_CMT_STORE_KEY_MAX];
    size_t n = 0;
    cmt_pb_store_validators_info_init(&vi);
    vi.has_validator_set = false;
    vi.last_height_changed = changed;
    if (cmt_pb_store_validators_info_marshal(&vi, f->save, f->save_cap, &n) != CMT_OK) return -1;
    snprintf(key, sizeof(key), "validatorsKey:%lld", (long long)h);
    return nodus_cmt_store_set(&f->st, true, key, f->save, n) == CMT_OK ? 0 : -1;
}

/* `repeat` builds of the answer for height h; the answer's frame size, and
 * the times in ns. Refuses to time anything but a real answer. */
static int lb_time(lb_fx_t *f, uint64_t h, unsigned repeat, int64_t *ns, size_t *bytes) {
    static const uint8_t token[NODUS_SESSION_TOKEN_LEN] = { 0x5A };
    uint8_t req[512];
    size_t  req_len = 0;
    if (nodus_dnac_light_block_request_encode(7, token, h, req, sizeof(req), &req_len) != 0) return -1;
    for (unsigned i = 0; i < repeat; i++) {
        uint8_t *frame = NULL;
        size_t   frame_len = 0;
        int      ecode = 0;
        char     emsg[128];
        int64_t  t0 = now_ns();
        int      rc = nodus_witness_light_block_build(&f->st, req, req_len, 7, &frame,
                                                       &frame_len, &ecode, emsg, sizeof(emsg));
        int64_t  t1 = now_ns();
        if (rc != 0 || !frame || frame_len == 0) {
            fprintf(stderr, "lightblock: the build for height %llu was refused (code %d: %s)\n",
                    (unsigned long long)h, ecode, emsg);
            free(frame);
            return -1;
        }
        *bytes = frame_len;
        ns[i] = t1 - t0;
        free(frame);
    }
    return 0;
}

static void lb_report(size_t n, int64_t replay_since, const char *what, uint64_t h,
                      int64_t ns_unsorted[], unsigned repeat, size_t bytes, int64_t changed) {
    int64_t sorted[1024];
    int64_t stored = nodus_cmt_last_stored_height_for((int64_t)h, changed);
    memcpy(sorted, ns_unsorted, repeat * sizeof(sorted[0]));
    qsort(sorted, repeat, sizeof(sorted[0]), cmp_i64);
    printf("lightblock validators=%zu replay_setting=%lld what=%s height=%llu "
           "validator_replay_steps=%lld answer_bytes=%zu repeat=%u "
           "build_ms min=%.3f median=%.3f max=%.3f\n",
           n, (long long)replay_since, what, (unsigned long long)h,
           (long long)(changed == 0 ? 0 : (int64_t)h - stored), bytes, repeat,
           sorted[0] / 1e6, sorted[repeat / 2] / 1e6, sorted[repeat - 1] / 1e6);
    fflush(stdout);
}

/* One store of `n` validators whose set last changed `replay` blocks below the
 * tip (0: every height holds the full set); three heights and the next block. */
static int lb_one(size_t n, int64_t replay, unsigned repeat) {
    lb_fx_t f;
    int64_t base = LB_TIP - 2, ns[1024], changed = 0;
    size_t  bytes = 0;
    int     rc = -1;

    if (lb_open(&f, n) != 0) { fprintf(stderr, "lightblock: store setup failed\n"); goto out; }
    if (replay > 0) {
        changed = LB_TIP - replay;                         /* the row that holds the set */
        if (lb_put_height(&f, changed) != 0) goto fail;
    }
    for (int64_t h = base; h <= LB_TIP; h++) {
        if (lb_put_height(&f, h) != 0) goto fail;
        if (replay > 0 && lb_pointer_row(&f, h, changed) != 0) goto fail;
    }
    if (lb_publish(&f, base, LB_TIP) != 0) goto fail;
    /* 1. the newest height: the SEEN commit */
    if (lb_time(&f, (uint64_t)LB_TIP, repeat, ns, &bytes) != 0) goto out;
    lb_report(n, replay, "newest_seen_commit", (uint64_t)LB_TIP, ns, repeat, bytes, changed);
    /* 2. the next block is there: the same height now answers the CANONICAL commit */
    if (lb_put_height(&f, LB_TIP + 1) != 0 || lb_publish(&f, base, LB_TIP + 1) != 0) goto fail;
    if (lb_time(&f, (uint64_t)LB_TIP, repeat, ns, &bytes) != 0) goto out;
    lb_report(n, replay, "newest_canonical_commit", (uint64_t)LB_TIP, ns, repeat, bytes, changed);
    /* 3. the lowest height the store holds */
    if (lb_time(&f, (uint64_t)base, repeat, ns, &bytes) != 0) goto out;
    lb_report(n, replay, "lowest_held_height", (uint64_t)base, ns, repeat, bytes, changed);
    rc = 0;
    goto out;
fail:
    fprintf(stderr, "lightblock: writing the fixture failed (validators %zu, replay %lld)\n",
            n, (long long)replay);
out:
    lb_close(&f);
    return rc;
}

/* A comma list of whole numbers in [min, max] into out[]; the count, or -1. */
static int lb_list(const char *s, uint64_t min, uint64_t max, uint64_t *out, size_t cap) {
    size_t n = 0;
    while (*s) {
        char *end = NULL;
        unsigned long long x;
        if (*s == '-' || *s == '+' || n >= cap) return -1;
        x = strtoull(s, &end, 10);
        if (end == s || x < min || x > max || (*end != ',' && *end != '\0')) return -1;
        out[n++] = x;
        s = *end ? end + 1 : end;
        if (!*s && end[0] == ',') return -1;
    }
    return n ? (int)n : -1;
}

static int run_lightblock(const opts_t *o) {
    uint64_t counts[8], replays[8];
    int nc, nr;

    nc = lb_list(o->validators ? o->validators : "7,32,128", 1, CMT_VALSET_MAX, counts, 8);
    nr = lb_list(o->replay ? o->replay : "0,99998", 0, (uint64_t)NODUS_CMT_VALSET_CHECKPOINT_INTERVAL - 2,
                 replays, 8);
    if (nc < 0 || nr < 0 || o->repeat > 1024) {
        fprintf(stderr, "lightblock: --validators and --replay are comma lists of whole numbers "
                "(validators 1..%d, replay 0 or 2..%d), --repeat at most 1024\n",
                (int)CMT_VALSET_MAX, NODUS_CMT_VALSET_CHECKPOINT_INTERVAL - 2);
        return 2;
    }
    for (int i = 0; i < nr; i++) {
        if (replays[i] == 1) {
            fprintf(stderr, "lightblock: --replay 1 is not a store (the set would change inside the held "
                    "heights); use 0 or at least 2\n");
            return 2;
        }
    }
    printf("lightblock: tip %lld, repeat %u, wall clock of this program (monotonic), the handler's own "
           "build without its admission and its send\n", (long long)LB_TIP, o->repeat);
    for (int i = 0; i < nc; i++)
        for (int j = 0; j < nr; j++)
            if (lb_one((size_t)counts[i], (int64_t)replays[j], o->repeat) != 0) return 1;
    return 0;
}

/* ══ wallets — M7b: what wallets get while one address, then ten, ask without
 *    pause (wallet node list plan 6.6 M7b, 7.3 N-b / N-e / N-a) ════════════
 *
 * A node with ALL of it real: the witness over the fixture or a copy of a
 * node's database (proofs and rows: the real read and proof services), a
 * block store of --validators validators with real signatures and the 32
 * newest finished light blocks KEPT by the hook's own job
 * (nodus_witness_lb_keep), the real handlers behind the real witness IPC
 * listener (split node), and clients that tell the node their address in the
 * IPC preface ("ip") as the core's transport would. The limits are the build's
 * (-D) except the two settings of this program: --stranger-proof-milli (the
 * strangers' proof rate, per 1000 s) and --share-div (an address's share = the
 * strangers' part / this).
 *
 * Who asks, in each phase (the phase letters of --phases):
 *   A  the honest wallet and the member alone                       (baseline)
 *   B  + ONE address, --attack-sessions sessions of their own keys,
 *      asking without pause for kept blocks, the tip (a built block), proofs
 *      and rows                                                  (--seconds s)
 *   C  + TEN such addresses
 *   D  --crowd honest wallets behind ONE address (each its own key and
 *      session, each asking for an opening as often as it can)
 *   E  the crowd of D and ONE attacking address
 * and always: ONE honest wallet at its own address (an opening = 3 kept light
 * blocks, the 4 tables of a list refresh, and one proof when the database has
 * tries), and ONE member (the key of a registered storage node, own address,
 * the same openings). A refused request is asked again after 50 ms, as a
 * client does, and counted as a refusal of its reason; an opening that is not
 * complete in 20 s counts as failed.
 *
 * Printed per phase: for every class and kind the answers and the refusals PER
 * SECOND, the refusals by reason (the error text of the node: strangers'
 * bytes, share of the address, class bucket, the member's own limit, the 4
 * builds, the proof service's rate, readers busy, other); for the honest
 * wallets and the member the openings per second, the time of an opening
 * (p50, p95, max), the refusals met per opening and the failed openings; and
 * after the attack stops, how long until the single honest wallet again
 * completes an opening with no refusal ("normal again"), watched --recover
 * seconds. Then the node's own admission counters.
 *
 * Split node only (the address comes in the preface). Command (on deus-linux
 * under /ai/nodus; Main runs it; the fixture has no tries, so proofs are off;
 * a --db copy of a generation-8 database has them):
 *   ./bench_storage_limits wallets --validators 7 --members 5 --seconds 20 --recover 10
 *   ./bench_storage_limits wallets --validators 128 --seconds 20
 *   ./bench_storage_limits wallets --db /ai/nodus/<copy>/chain.db --seconds 20
 *   ./bench_storage_limits wallets --db /ai/nodus/<copy>/chain.db --grow-replay 100000
 *   ./bench_storage_limits wallets --stranger-proof-milli 2000 --share-div 20
 * NOT measured: the effect on block time (there is no consensus node), the
 * work of the core's transport, a real network, the block store of a node
 * with 100 000 blocks (this one has 40: the answers' size and build are the
 * real ones, the store's size does not enter them). The 4 builds are the
 * handler's own limiter, the hook that keeps the blocks is the real job
 * run by the program 32 times, not by a consensus node.
 * Leaves behind: /tmp/bench_storage_limits_XXXXXX and /tmp/bench_lightblock_XXXXXX,
 * removed at the end. */

enum { WL_LB_KEPT = 0, WL_LB_BUILT, WL_PROOF, WL_ROWS, WL_KINDS };
enum { WL_R_CLASS = 0, WL_R_BYTES, WL_R_SHARE, WL_R_KEY, WL_R_BUILDS,
       WL_R_SERVICE, WL_R_BUSY, WL_R_OTHER, WL_REASONS };
enum { WL_C_ATTACK = 0, WL_C_HONEST, WL_C_MEMBER, WL_C_CROWD, WL_CLASSES };

static const char *const wl_kind_name[WL_KINDS] = { "light_block_kept", "light_block_tip",
                                                    "proof", "rows" };
static const char *const wl_reason_name[WL_REASONS] = { "class", "bytes", "share", "key",
                                                        "builds", "service", "busy", "other" };
static const char *const wl_class_name[WL_CLASSES] = { "attackers", "honest", "member", "crowd" };

#define WL_TIP        40            /* the store's height: 8..39 are kept   */
#define WL_OPEN_MAX_S 20            /* an opening that takes longer failed   */

typedef struct {
    _Atomic uint64_t asked[WL_KINDS], answered[WL_KINDS], other_err[WL_KINDS];
    _Atomic uint64_t refused[WL_KINDS][WL_REASONS];
} wl_stat_t;

typedef struct {
    int64_t  start, dur;            /* ns, on this program's clock          */
    uint32_t refusals;
    int      ok;
} wl_open_t;

typedef struct {
    pthread_mutex_t mu;
    wl_open_t *v;
    size_t     n, cap;
} wl_opens_t;

static wl_stat_t   g_wl_stat[WL_CLASSES];
static wl_opens_t  g_wl_open[WL_CLASSES];
static _Atomic int g_wl_stop_attack, g_wl_stop_all;
static lb_fx_t     g_wl_lb;
static nodus_cmt_node_t *g_wl_node;
static int         g_wl_proofs;            /* proofs are asked (a database with tries) */

typedef struct {
    int     cls;                    /* WL_C_*                                */
    ident_t id;
    char    ip[40];
    int     attacker;               /* asks without pause, else an opening loop */
} wl_th_t;

static int wl_reason(const char *err) {
    if (strstr(err, "byte limit")) return WL_R_BYTES;
    if (strstr(err, "share of this address")) return WL_R_SHARE;
    if (strstr(err, "per-key")) return WL_R_KEY;
    if (strstr(err, "light block rate limit")) return WL_R_BUILDS;
    if (strstr(err, "state proof rate limit")) return WL_R_SERVICE;
    if (strstr(err, "busy")) return WL_R_BUSY;
    if (strstr(err, "rate limit reached")) return WL_R_CLASS;
    return WL_R_OTHER;
}

/* One request until it is answered or `give_up_ns` has passed; `retry` asks
 * again after 50 ms (an honest client), else a refusal is final (an attacker
 * asks the next thing at once). Returns 1 answered, 0 refused (final) or given
 * up, -1 the connection or the run is gone. *refusals counts the refusals met. */
static int wl_ask(cli_t *cl, wl_stat_t *st, int kind, const uint8_t *buf, size_t len,
                  int retry, int64_t give_up_ns, uint32_t *refusals) {
    for (;;) {
        int64_t lat = 0;
        int r;
        atomic_fetch_add(&st->asked[kind], 1);
        r = cli_call(cl, buf, len, &lat);
        if (r < 0) return -1;
        if (r == 0) { atomic_fetch_add(&st->answered[kind], 1); return 1; }
        if (r == 1) {
            atomic_fetch_add(&st->refused[kind][wl_reason(cl->err)], 1);
            if (refusals) (*refusals)++;
        } else {
            atomic_fetch_add(&st->other_err[kind], 1);   /* e.g. proofs on a database without tries */
            return 0;
        }
        if (!retry || now_ns() > give_up_ns || atomic_load(&g_wl_stop_all)) return 0;
        usleep(50000);
    }
}

static int wl_req_lb(const ident_t *id, uint32_t txn, uint64_t h, uint8_t *buf, size_t cap,
                     size_t *len) {
    return nodus_dnac_light_block_request_encode(txn, id->tk, h, buf, cap, len);
}

static int wl_req_proof(const ident_t *id, uint32_t txn, uint8_t *buf, size_t cap, size_t *len) {
    const uint8_t *keys[1];
    const size_t kl[1] = { 64 };
    keys[0] = g_members[0].fp;
    return nodus_dnac_state_proof_request_encode(txn, id->tk, 5, keys, kl, 1, buf, cap, len);
}

static int wl_req_rows(const ident_t *id, uint32_t txn, unsigned tbl, uint8_t *buf, size_t cap,
                       size_t *len) {
    uint8_t fps[1][64];
    memcpy(fps[0], g_members[0].fp, 64);
    if (tbl == 5)
        return nodus_dnac_storage_rows_request_encode(txn, id->tk, 5, NULL, 0,
                   (const uint8_t (*)[64])fps, 1, 0, buf, cap, len);
    return nodus_dnac_storage_rows_request_encode(txn, id->tk, tbl, NULL, 0, NULL, 0, 0, buf,
                                                  cap, len);
}

/* An honest opening: the starting block two below the newest and two more (D9),
 * the four tables of a list refresh, one proof. Returns 1 complete, 0 failed,
 * -1 gone. */
static int wl_opening(cli_t *cl, const wl_th_t *t, uint32_t *txn, wl_opens_t *rec) {
    wl_stat_t *st = &g_wl_stat[t->cls];
    uint8_t buf[2048];
    size_t len = 0;
    uint32_t refusals = 0;
    const int64_t t0 = now_ns(), limit = t0 + (int64_t)WL_OPEN_MAX_S * 1000000000LL;
    int ok = 1, r;
    for (unsigned i = 0; i < 3 && ok == 1; i++) {
        if (wl_req_lb(&t->id, (*txn)++, (uint64_t)(WL_TIP - 2 - i), buf, sizeof(buf), &len) != 0) return -1;
        r = wl_ask(cl, st, WL_LB_KEPT, buf, len, 1, limit, &refusals);
        if (r < 0) return -1;
        ok = r;
    }
    for (unsigned tbl = 1; tbl <= 4 && ok == 1; tbl++) {
        if (wl_req_rows(&t->id, (*txn)++, tbl, buf, sizeof(buf), &len) != 0) return -1;
        r = wl_ask(cl, st, WL_ROWS, buf, len, 1, limit, &refusals);
        if (r < 0) return -1;
        ok = r;
    }
    if (ok == 1 && g_wl_proofs) {
        if (wl_req_proof(&t->id, (*txn)++, buf, sizeof(buf), &len) != 0) return -1;
        r = wl_ask(cl, st, WL_PROOF, buf, len, 1, limit, &refusals);
        if (r < 0) return -1;
        ok = r;
    }
    pthread_mutex_lock(&rec->mu);
    if (rec->n == rec->cap) {
        const size_t nc = rec->cap ? rec->cap * 2 : 256;
        wl_open_t *nv = realloc(rec->v, nc * sizeof(*nv));
        if (!nv) { pthread_mutex_unlock(&rec->mu); fail_run("out of memory for the openings"); return -1; }
        rec->v = nv;
        rec->cap = nc;
    }
    rec->v[rec->n].start = t0;
    rec->v[rec->n].dur = now_ns() - t0;
    rec->v[rec->n].refusals = refusals;
    rec->v[rec->n].ok = ok == 1;
    rec->n++;
    pthread_mutex_unlock(&rec->mu);
    return ok == 1;
}

static void *wl_honest_main(void *arg) {
    wl_th_t *t = arg;
    cli_t cl;
    uint32_t txn = 1;
    if (cli_open_ip(&cl, &t->id, g_sock, 1, t->ip) != 0) return NULL;
    while (!atomic_load(&g_wl_stop_all)) {
        if (wl_opening(&cl, t, &txn, &g_wl_open[t->cls]) < 0) break;
        usleep(t->cls == WL_C_CROWD ? 20000 : 100000);     /* a wallet that is open again soon */
    }
    free(cl.raw);
    nodus_tcp_close(&cl.tcp);
    return NULL;
}

static void *wl_attack_main(void *arg) {
    wl_th_t *t = arg;
    wl_stat_t *st = &g_wl_stat[WL_C_ATTACK];
    cli_t cl;
    uint8_t buf[2048];
    size_t len = 0;
    uint32_t txn = 1;
    unsigned i = (unsigned)t->id.pk[0];
    if (cli_open_ip(&cl, &t->id, g_sock, 1, t->ip) != 0) return NULL;
    while (!atomic_load(&g_wl_stop_attack) && !atomic_load(&g_wl_stop_all)) {
        int kind = (int)(i++ % (g_wl_proofs ? 4u : 3u));
        int r;
        if (kind == WL_LB_KEPT) {
            if (wl_req_lb(&t->id, txn++, (uint64_t)(WL_TIP - 32 + (i % 32)), buf, sizeof(buf), &len) != 0) break;
        } else if (kind == WL_LB_BUILT) {
            if (wl_req_lb(&t->id, txn++, 0, buf, sizeof(buf), &len) != 0) break;
        } else if (kind == 2 && g_wl_proofs) {
            kind = WL_PROOF;
            if (wl_req_proof(&t->id, txn++, buf, sizeof(buf), &len) != 0) break;
        } else {
            kind = WL_ROWS;
            if (wl_req_rows(&t->id, txn++, 5, buf, sizeof(buf), &len) != 0) break;
        }
        r = wl_ask(&cl, st, kind, buf, len, 0, 0, NULL);     /* no back-off: full speed */
        if (r < 0) break;
    }
    free(cl.raw);
    nodus_tcp_close(&cl.tcp);
    return NULL;
}

static void wl_ident(ident_t *id, unsigned seed, int member) {
    if (member) { *id = g_members[seed % g_nmem]; return; }
    for (size_t j = 0; j < sizeof(id->pk); j++)
        id->pk[j] = (uint8_t)(seed * 17u + j * 3u + 9u);
    id->pk[0] = (uint8_t)seed; id->pk[1] = (uint8_t)(seed >> 8); id->pk[2] = 0x7C;
    (void)qgp_sha3_512(id->pk, sizeof(id->pk), id->fp);
    memset(id->tk, 0x80 + (int)(seed & 0x3F), sizeof(id->tk));
}

/* what one class of openings did: per second, durations, refusals per opening */
static void wl_report_opens(const char *name, wl_opens_t *r, double secs) {
    size_t ok = 0, bad = 0;
    uint64_t refs = 0;
    int64_t *d;
    if (!r->n) { printf("  %-9s no opening was completed or failed\n", name); return; }
    d = malloc(r->n * sizeof(*d));
    if (!d) return;
    for (size_t i = 0; i < r->n; i++) {
        refs += r->v[i].refusals;
        if (r->v[i].ok) d[ok++] = r->v[i].dur; else bad++;
    }
    printf("  %-9s openings %zu (%.2f/s) failed %zu  refusals per opening %.2f", name, ok,
           (double)ok / secs, bad, (double)refs / (double)r->n);
    if (ok) printf("  time ms p50 %.1f p95 %.1f max %.1f", pct(d, ok, 0.5), pct(d, ok, 0.95),
                   pct(d, ok, 1.0));
    printf("\n");
    free(d);
}

static void wl_report_class(int cls, double secs) {
    wl_stat_t *s = &g_wl_stat[cls];
    for (int k = 0; k < WL_KINDS; k++) {
        const uint64_t asked = atomic_load(&s->asked[k]);
        uint64_t ref = 0;
        if (!asked) continue;
        printf("  %-9s %-16s asked %.1f/s answered %.1f/s refused", wl_class_name[cls],
               wl_kind_name[k], (double)asked / secs,
               (double)atomic_load(&s->answered[k]) / secs);
        for (int r = 0; r < WL_REASONS; r++) ref += atomic_load(&s->refused[k][r]);
        printf(" %.1f/s (", (double)ref / secs);
        for (int r = 0, first = 1; r < WL_REASONS; r++) {
            const uint64_t c = atomic_load(&s->refused[k][r]);
            if (!c) continue;
            printf("%s%s %.1f/s", first ? "" : ", ", wl_reason_name[r], (double)c / secs);
            first = 0;
        }
        printf(")");
        if (atomic_load(&s->other_err[k]))
            printf(" other_errors %llu", (unsigned long long)atomic_load(&s->other_err[k]));
        printf("\n");
    }
}

/* one phase; returns 0, or -1 when the run failed */
static int wl_phase(char letter, const char *title, unsigned attack_addrs, unsigned crowd,
                    const opts_t *o) {
    const unsigned nattack = attack_addrs * o->attack_sessions;
    const unsigned nth = 2 + crowd + nattack;
    wl_th_t *ths = calloc(nth, sizeof(*ths));
    pthread_t *th = calloc(nth, sizeof(*th));
    char *up = calloc(nth, 1);                 /* 1 = this thread was started */
    unsigned k = 0, i;
    int64_t t_start, t_stop = 0;
    unsigned seed = 1000 + (unsigned)letter * 100;
    if (!ths || !th || !up) { free(ths); free(th); free(up); return -1; }
    for (int c = 0; c < WL_CLASSES; c++) {
        wl_stat_t *s = &g_wl_stat[c];
        memset(s, 0, sizeof(*s));
        g_wl_open[c].n = 0;
    }
    atomic_store(&g_wl_stop_attack, 0);
    atomic_store(&g_wl_stop_all, 0);
    /* the single honest wallet, its own address */
    ths[k].cls = WL_C_HONEST; wl_ident(&ths[k].id, seed + k, 0);
    snprintf(ths[k].ip, sizeof(ths[k].ip), "192.0.2.1"); k++;
    /* the member: a registered storage node's key, its own address */
    ths[k].cls = WL_C_MEMBER; wl_ident(&ths[k].id, (unsigned)k, 1);
    snprintf(ths[k].ip, sizeof(ths[k].ip), "192.0.2.2"); k++;
    for (i = 0; i < crowd; i++, k++) {                      /* ONE address, many wallets */
        ths[k].cls = WL_C_CROWD; wl_ident(&ths[k].id, seed + k, 0);
        snprintf(ths[k].ip, sizeof(ths[k].ip), "198.51.100.1");
    }
    for (unsigned a = 0; a < attack_addrs; a++)
        for (unsigned s = 0; s < o->attack_sessions; s++, k++) {
            ths[k].cls = WL_C_ATTACK; ths[k].attacker = 1; wl_ident(&ths[k].id, seed + k, 0);
            snprintf(ths[k].ip, sizeof(ths[k].ip), "203.0.%u.%u", 113 + a / 250, 1 + a % 250);
        }
    printf("\nphase %c: %s (%u attacking address%s x %u sessions, %u honest wallets behind one "
           "address, %u s + %u s)\n", letter, title, attack_addrs, attack_addrs == 1 ? "" : "es",
           o->attack_sessions, crowd, o->seconds, o->recover);
    fflush(stdout);
    t_start = now_ns();
    /* a thread that cannot be started ends the run with an error; only the
     * threads that were started are joined */
    for (i = 0; i < nth; i++) {
        if (pthread_create(&th[i], NULL, ths[i].attacker ? wl_attack_main : wl_honest_main,
                           &ths[i]) != 0) {
            fail_run("a client thread of the phase could not be started");
            break;
        }
        up[i] = 1;
    }
    while ((double)(now_ns() - t_start) / 1e9 < (double)o->seconds && !atomic_load(&g_fail))
        usleep(20000);
    atomic_store(&g_wl_stop_attack, 1);
    t_stop = now_ns();
    for (i = 0; i < nth; i++)
        if (up[i] && ths[i].attacker) pthread_join(th[i], NULL);
    while ((double)(now_ns() - t_stop) / 1e9 < (double)o->recover && !atomic_load(&g_fail))
        usleep(20000);
    atomic_store(&g_wl_stop_all, 1);
    for (i = 0; i < nth; i++)
        if (up[i] && !ths[i].attacker) pthread_join(th[i], NULL);
    {
        const double secs = (double)(now_ns() - t_start) / 1e9;
        const double during = (double)(t_stop - t_start) / 1e9;
        printf("counts per second over the %.0f s of the attack (the honest classes: over the whole "
               "phase, %.0f s):\n", during, secs);
        wl_report_class(WL_C_ATTACK, during);
        wl_report_class(WL_C_HONEST, secs);
        wl_report_class(WL_C_MEMBER, secs);
        wl_report_class(WL_C_CROWD, secs);
        printf("openings:\n");
        wl_report_opens("honest", &g_wl_open[WL_C_HONEST], secs);
        wl_report_opens("member", &g_wl_open[WL_C_MEMBER], secs);
        if (crowd) wl_report_opens("crowd", &g_wl_open[WL_C_CROWD], secs);
        /* normal again: the time from the attack's stop until the first opening of the
         * single honest wallet that began after it, was COMPLETE and met no refusal
         * (to its completion, not to its start) */
        if (nattack) {
            wl_opens_t *r = &g_wl_open[WL_C_HONEST];
            double again = -1;
            for (size_t j = 0; j < r->n; j++)
                if (r->v[j].start >= t_stop && r->v[j].ok && r->v[j].refusals == 0) {
                    again = (double)(r->v[j].start + r->v[j].dur - t_stop) / 1e9;
                    break;
                }
            if (again >= 0)
                printf("normal again: the honest wallet's first complete opening without a "
                       "refusal ended %.2f s after the attack stopped\n", again);
            else
                printf("normal again: NOT within %u s of the attack stopping\n", o->recover);
        }
    }
    if (nattack) printf("(attackers stopped at %.1f s; their line above is the whole attack)\n",
                        (double)(t_stop - t_start) / 1e9);
    fflush(stdout);
    free(ths);
    free(th);
    free(up);
    return atomic_load(&g_fail) ? -1 : 0;
}

static int run_wallets(const opts_t *o) {
    nodus_witness_ipc_t *ipc = NULL;
    pthread_t loop;
    nodus_adm_limits_t lim;
    uint64_t nval = 7;
    int rc = 2;
    g_o = *o;
    o = &g_o;
    g_o.mode = "split";
    if (o->validators && lb_list(o->validators, 1, CMT_VALSET_MAX, &nval, 1) != 1) {
        fprintf(stderr, "wallets: --validators is ONE number 1..%d\n", (int)CMT_VALSET_MAX);
        return 2;
    }
    if (o->members > DNA_V2_STORAGE_SET_CAP) { fprintf(stderr, "--members at most 1024\n"); return 2; }
    if (!o->db) g_o.no_proofs = 1;
    g_wl_proofs = o->db != NULL && !o->no_proofs;
    for (int i = 0; i < 2; i++) pthread_mutex_init(&g_cls[i].mu, NULL);
    for (int i = 0; i < WL_CLASSES; i++) pthread_mutex_init(&g_wl_open[i].mu, NULL);
    if (!o->db)
        printf("note: the fixture database has no tries: proofs are off (use --db)\n");
    if (prepare_witness(o) != 0) return 2;

    /* the node: its wait clock, a block store with the newest finished blocks kept */
    g_wl_node = calloc(1, sizeof(*g_wl_node));
    if (!g_wl_node) return 2;
    g_wl_node->mono = bench_mono;
    g_w->cmt_node = g_wl_node;
    g_w->v2_successor = true;
    if (lb_open(&g_wl_lb, (size_t)nval) != 0) { fprintf(stderr, "wallets: block store setup failed\n"); return 2; }
    for (int64_t h = 1; h <= WL_TIP; h++)
        if (lb_put_height(&g_wl_lb, h) != 0) { fprintf(stderr, "wallets: block %lld could not be written\n", (long long)h); goto out; }
    /* the hook's job after each saved block, as the node runs it: height t - 1 is kept when t is saved */
    for (int64_t t = WL_TIP - (int64_t)NODUS_LB_KEPT_MAX + 1; t <= WL_TIP; t++)
        if (lb_publish(&g_wl_lb, 1, t) != 0 ||
            nodus_witness_lb_keep(g_w, &g_wl_lb.st, false) != 0) {
            fprintf(stderr, "wallets: block %lld could not be kept\n", (long long)t - 1);
            goto out;
        }
    if (nodus_cmt_store_init(&g_wl_node->store, g_wl_lb.db, false) != CMT_OK ||
        nodus_cmt_bs_height(&g_wl_node->store) != WL_TIP) {
        fprintf(stderr, "wallets: the node's store cannot be opened\n");
        goto out;
    }
    g_wl_node->store_ready = true;
    printf("block store: %llu validators, height %d, %zu light blocks kept\n",
           (unsigned long long)nval, WL_TIP, nodus_witness_lb_kept_count(g_w));
    {   /* the size of a kept frame, printed so that the byte limits can be read against it */
        uint8_t req[256];
        size_t rl = 0, fl = 0;
        const nodus_lb_kept_entry_t *e;
        if (nodus_dnac_light_block_request_encode(7, g_members[0].tk, WL_TIP - 2, req, sizeof(req), &rl) == 0 &&
            (e = nodus_witness_lb_kept_find(g_w, &g_wl_node->store, req, rl, 7, &fl)) != NULL)
            printf("a kept light block (height %d) is %zu bytes on the wire\n", WL_TIP - 2, fl);
    }

    /* the limits of the run: the build's, with the two settings of this program */
    nodus_adm_limits_default(&lim);
    lim.kind[NODUS_ADM_PROOF].stranger_interval_ns = NODUS_ADM_MILLI_NS(o->stranger_proof_milli);
    {
        const int64_t pm = (int64_t)o->stranger_proof_milli / (int64_t)o->share_div;
        const int64_t rm = (int64_t)NODUS_ADM_ROWS_STRANGER_MILLI / (int64_t)o->share_div;
        lim.addr.proof_interval_ns = NODUS_ADM_MILLI_NS(pm > 0 ? pm : 1);
        const int64_t lm = (int64_t)NODUS_ADM_LB_STRANGER_MILLI / (int64_t)o->share_div;
        lim.addr.rows_interval_ns = NODUS_ADM_MILLI_NS(rm > 0 ? rm : 1);
        lim.addr.lb_interval_ns = NODUS_ADM_MILLI_NS(lm > 0 ? lm : 1);   /* built blocks */
    }
    lim.addr.bytes_per_sec = lim.stranger_bytes_per_sec / (int64_t)o->share_div;
    if (lim.addr.bytes_per_sec <= 0) lim.addr.bytes_per_sec = 1;
    if (nodus_witness_fair_adm_configure(g_w, &lim) != 0) { fprintf(stderr, "wallets: limits refused\n"); goto out; }
    (void)nodus_witness_read_svc_configure(g_w, o->readers, o->queue);
    if (g_wl_proofs) {
        const unsigned total_milli = (unsigned)NODUS_ADM_PROOF_MEMBER_MILLI + o->stranger_proof_milli;
        const nodus_state_proof_limits_t plim = {
            o->proof_readers, (total_milli + 999u) / 1000u,
            (unsigned)NODUS_ADM_PROOF_MEMBER_BURST + (unsigned)NODUS_ADM_PROOF_STRANGER_BURST };
        if (nodus_witness_state_proof_ensure_with(g_w, &plim) != 1) {
            fprintf(stderr, "the proof service could not start\n");
            goto out;
        }
    }
    snprintf(g_sock, sizeof(g_sock), "%s/witness.sock", g_dir);
    {
        nodus_witness_ipc_handlers_t h;
        nodus_witness_ipc_handlers_for(g_w, &h);
        ipc = nodus_witness_ipc_new(&h);
        if (!ipc || nodus_witness_ipc_listen(ipc, g_sock) != 0) { fprintf(stderr, "listen\n"); goto out; }
    }
    printf("wallets: validators %llu, members %zu, strangers' bytes %lld/s (burst %lld), an address "
           "%lld/s (burst %lld) = 1/%u, strangers' proofs %u per 1000 s (burst %u), an address 1/%u "
           "of it, 4 builds a second, proofs %s\n", (unsigned long long)nval, g_nmem,
           (long long)lim.stranger_bytes_per_sec, (long long)lim.stranger_bytes_burst,
           (long long)lim.addr.bytes_per_sec, (long long)lim.addr.bytes_burst, o->share_div,
           o->stranger_proof_milli, (unsigned)NODUS_ADM_PROOF_STRANGER_BURST, o->share_div,
           g_wl_proofs ? "on" : "off");
    g_t0_ns = now_ns();
    if (pthread_create(&loop, NULL, loop_main, ipc) != 0) {
        fprintf(stderr, "wallets: the node's loop thread could not be started\n");
        goto out;
    }
    rc = 0;
    for (const char *p = o->phases; *p && rc == 0; p++) {
        int r;
        switch (*p) {
        case 'A': r = wl_phase('A', "the honest wallet and the member alone", 0, 0, o); break;
        case 'B': r = wl_phase('B', "one attacking address", 1, 0, o); break;
        case 'C': r = wl_phase('C', "ten attacking addresses", 10, 0, o); break;
        case 'D': r = wl_phase('D', "honest wallets behind one address", 0, o->crowd, o); break;
        case 'E': r = wl_phase('E', "honest wallets behind one address, and one attacking address",
                               1, o->crowd, o); break;
        default:
            fprintf(stderr, "wallets: --phases takes the letters A B C D E\n");
            r = -1;
        }
        if (r != 0) rc = 1;
    }
    atomic_store(&g_stop, 1);
    pthread_join(loop, NULL);
    {
        nodus_fair_adm_counters_t c = nodus_fair_adm_counters(nodus_witness_fair_adm(g_w));
        static const char *const kn[NODUS_ADM_KINDS] = { "light_block", "proof", "rows", "hashlist" };
        printf("\nthe node's admission counters over the whole run:\n");
        for (int k = 0; k < NODUS_ADM_KINDS; k++)
            printf("  %-11s member admitted %llu refused %llu key %llu | stranger admitted %llu "
                   "refused_rate %llu bytes %llu share %llu over_share_served %llu borrowed %llu\n",
                   kn[k], (unsigned long long)c.admitted[1][k], (unsigned long long)c.refused_rate[1][k],
                   (unsigned long long)c.refused_key[k], (unsigned long long)c.admitted[0][k],
                   (unsigned long long)c.refused_rate[0][k], (unsigned long long)c.refused_bytes[k],
                   (unsigned long long)c.refused_share[k], (unsigned long long)c.over_share_served[k],
                   (unsigned long long)c.borrowed[k]);
        printf("  kept light blocks served: strangers %llu members %llu; bytes charged to strangers "
               "%llu; addresses without a slot %llu; addresses active at the end %zu\n",
               (unsigned long long)c.kept_admitted[0], (unsigned long long)c.kept_admitted[1],
               (unsigned long long)c.bytes_charged, (unsigned long long)c.addr_no_slot,
               nodus_fair_adm_addr_active(nodus_witness_fair_adm(g_w), now_ns()));
        if (g_w->state_proof) {
            nodus_state_proof_counters_t p = nodus_state_proof_service_counters(g_w->state_proof);
            printf("  proof service: decoded %llu handed_off %llu refused_rate %llu refused_busy %llu\n",
                   (unsigned long long)p.decoded, (unsigned long long)p.handed_off,
                   (unsigned long long)p.refused_rate, (unsigned long long)p.refused_busy);
        }
        if (nodus_witness_read_svc_of(g_w)) {
            nodus_read_svc_counters_t r = nodus_read_svc_counters(nodus_witness_read_svc_of(g_w));
            printf("  read service: submitted %llu finished %llu refused_full %llu\n",
                   (unsigned long long)r.submitted, (unsigned long long)r.finished,
                   (unsigned long long)r.refused_full);
        }
    }
out:
    nodus_witness_state_proof_disable(g_w);
    nodus_witness_read_svc_disable(g_w);
    if (ipc) nodus_witness_ipc_free(ipc);
    if (g_wl_node && g_wl_node->store_ready) nodus_cmt_store_release(&g_wl_node->store);
    g_w->cmt_node = NULL;
    nodus_witness_lb_kept_free(g_w);
    free(g_wl_node);
    lb_close(&g_wl_lb);
    nodus_fair_adm_free(g_w->fair_adm);
    sqlite3_close(g_w->db);
    free(g_w);
    rmrf(g_dir);
    free(g_members);
    for (int i = 0; i < WL_CLASSES; i++) free(g_wl_open[i].v);
    if (atomic_load(&g_fail)) {
        fprintf(stderr, "the run failed: the numbers above are not a measurement\n");
        return 1;
    }
    return rc;
}

int main(int argc, char **argv) {
    opts_t o;
    if (parse(argc, argv, &o) != 0 ||
        (strcmp(o.cmd, "legs") && strcmp(o.cmd, "load") && strcmp(o.cmd, "lightblock") &&
         strcmp(o.cmd, "wallets"))) {
        fprintf(stderr, "usage: %s legs --db PATH [--repeat N] [--grow-replay R]\n"
                "       %s load [--mode split|combined] [--members N] [--active N] "
                "[--strangers N] [--seconds T] [--db PATH] [--grow-replay R] "
                "[--readers N] [--queue N] [--proof-readers N] [--proof-rate N] [--no-proofs]\n"
                "       %s lightblock [--validators 7,32,128] [--replay 0,99998] [--repeat N]\n"
                "       %s wallets [--validators N] [--members N] [--db PATH] [--grow-replay R] "
                "[--seconds T] [--recover T] [--attack-sessions N] [--crowd N] [--phases ABCDE] "
                "[--stranger-proof-milli M] [--share-div D] [--readers N] [--queue N] "
                "[--proof-readers N]\n",
                argv[0], argv[0], argv[0], argv[0]);
        return 2;
    }
    if (strcmp(o.cmd, "lightblock") == 0) return run_lightblock(&o);
    if (strcmp(o.cmd, "wallets") == 0) return run_wallets(&o);
    return strcmp(o.cmd, "legs") == 0 ? run_legs(&o) : run_load(&o);
}
