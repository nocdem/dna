/**
 * @file nodus/tests/test_fair_admission.c
 * @brief Fair admission on 4001 (light storage node plan §5.11, package 3):
 *        the members' part, the member's own limit, the stranger that may
 *        borrow only from a FULL members' bucket, hash lists for members only
 *        and one at a time, the reader a stranger never takes, the session key
 *        reaching the handler on the combined and on the split node, the proof
 *        service's reader reserve, and the last session places of the split
 *        node. The admission cases of T4 (plan §10).
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 *  A. The buckets (nodus_fair_adm_*, time injected): a member's own key
 *     limit refuses before the members' bucket is touched (REFUSED_KEY, the
 *     bucket not spent); the members' bucket runs empty (REFUSED_RATE) and
 *     refills; a stranger gets its own bucket (2) plus ONE token borrowed
 *     from the members' bucket while that is full, and no more: 1000
 *     strangers at one instant get 3 in all; after the borrow the members'
 *     bucket still holds two answers, so two members that arrive suddenly are
 *     both admitted and a third is not; hash lists: a stranger is
 *     NOT_MEMBER, one list at a time (BUSY until hashlist_done), a member's
 *     own limit (one per 10 s); for each of the four kinds one member that asks
 *     without end is stopped by its own limit and another member is served at
 *     the same instant; set_members keeps the counters of a member that stays and a
 *     removed member becomes a stranger; a members' burst below 2 is refused
 *     by nodus_fair_adm_new.
 *  B. The class from the chain: sets 24E {A, B}, 23E {Prev, A}, 22E {Old} in a
 *     file database whose tip is 24E. Through the COMBINED node's real entry
 *     point (nodus_witness_dispatch_dnac_session, the session key
 *     w->req_sess_pk): A and Prev (the key of set(H-E)) are admitted as
 *     members, Old (in no current set) and a connection with no key as
 *     strangers. Through the SPLIT node's real entry point (a unix socket, the
 *     preface ipc_hello, the real nodus_witness_ipc handlers bound to the
 *     witness): the same, from conn->peer_id.
 *  C. The reader a stranger never takes (split node, a read service of 2
 *     readers, a stage hook that holds the readers): a stranger's request takes
 *     the first reader; a second stranger is answered RATE_LIMITED because
 *     only one reader is left; a member takes the last reader. Hash lists: with
 *     one read in flight a second member gets RATE_LIMITED (BUSY), a stranger
 *     gets RATE_LIMITED (members only); after the answer is delivered the next
 *     member is admitted and its answer is 64 x P bytes.
 *  D. The proof service (combined node's session route): with the production
 *     start function (nodus_witness_state_proof_ensure_with) and two readers
 *     held, a request that must leave one reader idle (keep_idle 1) is refused
 *     RATE_LIMITED after one reader is taken and the limiter's token is not
 *     spent, a member's (0) takes the last, and the next is refused; the
 *     request from a connection with no identity of its own is routed by the
 *     session handle, found again by the host's find_session_conn at delivery
 *     (counted). The production start (nodus_witness_state_proof_ensure, what
 *     the witness loop calls): nothing on a database that is not a version-3
 *     chain, the service with the compiled readers on one that is, the same
 *     service on the next call; in a build with
 *     NODUS_STATE_PROOF_PRODUCTION_ENABLED 0 nothing at all.
 *  E. The last session places of the split node (the real chain backend, the
 *     real listener, the control question ipc_member): with 3 places and 1 kept
 *     for members, two strangers take the first two; a third stranger's first
 *     request raises the question and is answered "no witness", its second
 *     (the answer is no) also; a member's first request is refused and raises
 *     the question, the second is forwarded (the answer is yes); once all 3
 *     places are taken even a member is refused (the cap). Between the
 *     member's question and its second request 200 other keys ask on another
 *     connection and are answered no: the member's answer is still there
 *     (break: one table of answers shared by all connections). Then with 4
 *     places, 3 of them for members: one member gets two sessions
 *     (NODUS_CHAIN_IPC_MEMBER_KEY_PLACES), its third is refused while a place
 *     is free, and another member gets that place (break: delete the
 *     ipc_key_sessions test in ipc_session_conn).
 *
 *  F. The strangers' byte limit and the share of one address (wallet node list
 *     plan docs/plans/approved/2026-12-29-wallet-node-list.md 7.3 N-b, N-e;
 *     nodus_fair_adm_admit_from / _admit_kept / _charge_bytes, time injected,
 *     the plan's numbers written out in plan_limits): the burst of an address
 *     admits ONE block of the largest size (949 929 bytes and its frame) and
 *     its second is refused for the share; a second address is served; the
 *     strangers' bytes are then used up (REFUSED_BYTES, a different reason
 *     from the share's); a member is not limited by them; above its share an
 *     address is served only while the strangers' bucket is full (nobody else
 *     asks), and not again right after; an address that is not known has no
 *     share of its own; one address asking for proofs without pause gets its
 *     burst of 4 and no more while a second address is served in the same
 *     second; the same for 4 row requests; the charge after the answer: a
 *     request is let in while the bucket holds anything, so 1 900 000 and then
 *     1 000 000 charged leave the strangers in debt of 900 000 bytes (the
 *     limit plus ONE answer), refused until 0.45 s have paid it, and a member
 *     is admitted in debt; the table of 8 addresses: with all 8 active the
 *     ninth finds no slot and is treated as unknown, and the slots are free
 *     again when their buckets are full; both limits off give the old
 *     answers; a negative rate and a table above 64 K slots are refused;
 *     F9 built light blocks have a share of the address (0.1 a second, burst
 *     4) and a kept block takes no such token; the members' spare token is
 *     for addresses within their share only (a request served above the share
 *     borrows nothing: a second address is then served by it); F10 what the
 *     admission hands back for the charge (strangers and address within the
 *     share; strangers only above it, for an unknown address; nothing for a
 *     member); F11 a charge at a clock next to INT64_MAX overflows nothing.
 *  G. The binding (nodus_witness_requester_addr, nodus_witness_admit_request,
 *     nodus_witness_adm_charge) with the node's wait clock replaced by a test
 *     clock (a node shell with `mono`): an IPv4 text is the address whole; two
 *     IPv6 clients of different ranges, and a /64 from the witness IPC
 *     preface, are the ONE IPv6 address; an IPv4-mapped IPv6 text is its IPv4
 *     address; "unix" and an empty text are no address; through the real
 *     admission one IPv4 address asking without pause gets 4 proofs and then a
 *     refusal that says "share", a second address is served; four proofs from
 *     one IPv6 range leave nothing for another range; a member (its key on
 *     the connection) is admitted beside strangers that are refused; rows
 *     a charge of 3 MB puts the strangers' bytes into debt and they refuse
 *     ("byte limit"), and the node is normal again once the debt is paid.
 *  C also pins the delivery of rows: the answer of a STRANGER's rows request,
 *  built on a reader thread, is charged to the strangers' bytes by the read
 *  service's deliver() (exactly its frame size) and a member's is not.
 *  H. Rows charged to the ADDRESS (split node, real read service, a shell
 *     clock): a stranger's rows answer asked from 198.51.100.8 (the preface's
 *     "ip") lowers the strangers' bytes by exactly the frame sent; with the
 *     address's byte burst set to exactly that frame, the same address is
 *     then refused for its SHARE ("share" in the text) while the strangers'
 *     bucket is not full; a member's rows answer charges nothing; a job whose
 *     connection went away before the answer was delivered charges nothing
 *     (the job is delivered, counted, and the bytes counter does not move).
 *
 * ── PARAMETERS ──────────────────────────────────────────────────────────
 *  Default limits except where a case relaxes them (C relaxes the rates, not
 *  the rules; B, C and D switch the share of an address off, F and G write
 *  the plan's numbers out). Build epoch length (24 E = P blocks are inserted
 *  for table 6). register_witness_test (NODUS_WITNESS_INTERNAL_API); unix
 *  sockets under a /tmp directory, no TCP port. F and G need no clock but the
 *  injected one; no sleeps except C's bounded waits.
 *
 * ── LEFT BEHIND ─────────────────────────────────────────────────────────
 *  /tmp/test_fair_admission_XXXXXX and /tmp/test_fair_admission2_XXXXXX,
 *  removed at exit.
 *
 * ── HOW IT CAN PASS FALSELY ─────────────────────────────────────────────
 *  The lines that fail: the borrow's "member bucket full" test in
 *  nodus_fair_adm_admit (A: 1000 strangers get more than 3), the stranger
 *  reserve in route_common (C: the second stranger is queued), the idle count
 *  in nodus_state_proof_submit_ex (D), the member question in
 *  ipc_session_conn (E: the third stranger gets a socket), conn->peer_id in
 *  nodus_witness_requester_fp (B split). C and E wait for events with bounded
 *  rounds and FAIL if they do not come (never pass on a timeout). The proof
 *  service's builds fail on this fixture (no tries): D proves admission and
 *  routing, not a proof.
 *  F and G: both addresses could fall into ONE bucket, or none could be set,
 *  and "the second address is served" would still pass for another reason
 *  (the class bucket alone): so G1 checks the address each connection yields
 *  on its own, F1 and F4 check the reason of each refusal (REFUSED_SHARE
 *  against REFUSED_BYTES, "share" against "byte limit") and the counters. The
 *  test clock is the node shell's and never moves by itself: a refill that
 *  only works because real time passed cannot pass here. The share could be
 *  vacuous if the strangers' bucket were always full: F1's second request
 *  refused for the share and F2's over-share count show it is not. The
 *  reader-thread charge (C) is exact only for the two-reader fixture of C.
 */

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_db.h"
#include "witness/nodus_witness_handlers.h"
#include "witness/nodus_witness_cmt_node.h"      /* G: a node shell with the wait clock */
#include "dnac/cmt_tmhash.h"                     /* CMT_OK */
#include "witness/nodus_witness_host.h"
#include "witness/nodus_witness_ipc.h"
#include "witness/nodus_witness_read_svc.h"
#include "witness/nodus_witness_state_proof.h"
#include "witness/nodus_witness_v2_schema.h"
#include "server/nodus_chain_backend.h"
#include "nodus/nodus.h"
#include "protocol/nodus_cbor.h"
#include "protocol/nodus_tier2.h"
#include "transport/nodus_tcp.h"
#include "crypto/nodus_sign.h"

#include "dnac/dnac.h"
#include "dnac/ledger_roots_v2.h"
#include "crypto/hash/qgp_sha3.h"

#include <dirent.h>
#include <sqlite3.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_checks = 0;
static char g_ctx[96] = "(setup)";

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s [%s]\n", __FILE__, \
                __LINE__, (msg), g_ctx); \
        return 1; \
    } \
    g_checks++; \
} while (0)

#define E_LEN  ((uint64_t)DNAC_EPOCH_LENGTH)
#define P_LEN  ((uint64_t)DNA_V2_SEGMENT_BLOCKS)
#define NS     1000000000LL
#define POLL_ROUNDS 600

static nodus_witness_t *g_w;
static char g_dir[64], g_dir2[64];     /* short: a unix socket path is under 108 bytes */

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

static int sqlx(const char *sql) {
    char *err = NULL;
    if (sqlite3_exec(g_w->db, sql, NULL, NULL, &err) != SQLITE_OK) {
        fprintf(stderr, "SQL failed: %s [%s]\n", err ? err : "?", sql);
        sqlite3_free(err);
        return -1;
    }
    return 0;
}

/* ── keys ─────────────────────────────────────────────────────────────── */

typedef struct {
    uint8_t pk[DNAC_PUBKEY_SIZE];
    uint8_t fp[64];
    uint8_t tk[NODUS_SESSION_TOKEN_LEN];
} ident_t;

static ident_t *mk_ident(unsigned seed) {
    ident_t *id = calloc(1, sizeof(*id));
    if (!id) return NULL;
    for (size_t j = 0; j < sizeof(id->pk); j++)
        id->pk[j] = (uint8_t)(seed * 31u + j * 7u + 1u);
    id->pk[0] = (uint8_t)seed;
    id->pk[1] = (uint8_t)(seed >> 8);
    (void)qgp_sha3_512(id->pk, sizeof(id->pk), id->fp);
    memset(id->tk, (int)(0x30 + seed), sizeof(id->tk));
    return id;
}

static int cmp64(const void *a, const void *b) { return memcmp(a, b, 64); }

/* a set of `n` members at boundary H, ascending, planted as the freeze would */
static int plant_set(uint64_t H, const ident_t *const *ids, unsigned n) {
    uint8_t fps[4][64], sh[64];
    sqlite3_stmt *st = NULL;
    for (unsigned i = 0; i < n; i++) memcpy(fps[i], ids[i]->fp, 64);
    qsort(fps, n, 64, cmp64);
    if (dna_v2_storage_set_hash(H, (const uint8_t (*)[64])fps, n, sh) != 0)
        return -1;
    if (sqlite3_prepare_v2(g_w->db, "INSERT INTO v2_storage_sets (epoch_start, "
            "set_hash, member_count) VALUES (?1, ?2, ?3)", -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)H);
    sqlite3_bind_blob(st, 2, sh, 64, SQLITE_STATIC);
    sqlite3_bind_int(st, 3, (int)n);
    if (sqlite3_step(st) != SQLITE_DONE) { sqlite3_finalize(st); return -1; }
    sqlite3_finalize(st);
    for (unsigned i = 0; i < n; i++) {
        if (sqlite3_prepare_v2(g_w->db, "INSERT INTO v2_storage_set_members "
                "(epoch_start, node_fp, fail_streak, grace_until) VALUES "
                "(?1, ?2, 0, 0)", -1, &st, NULL) != SQLITE_OK)
            return -1;
        sqlite3_bind_int64(st, 1, (sqlite3_int64)H);
        sqlite3_bind_blob(st, 2, fps[i], 64, SQLITE_STATIC);
        if (sqlite3_step(st) != SQLITE_DONE) { sqlite3_finalize(st); return -1; }
        sqlite3_finalize(st);
    }
    return 0;
}

static void block_id(uint64_t h, uint8_t out[64]) {
    uint8_t pre[16] = "adm-blk.";
    for (int i = 0; i < 8; i++) pre[8 + i] = (uint8_t)(h >> (56 - 8 * i));
    (void)qgp_sha3_512(pre, sizeof(pre), out);
}

static int plant_blocks(uint64_t last) {
    sqlite3_stmt *st = NULL;
    if (sqlx("BEGIN") != 0) return -1;
    if (sqlite3_prepare_v2(g_w->db,
            "INSERT INTO v2_blocks (global_height, block_id, prev_block_id, "
            "epoch, tx_root, domain_updates_root, domains_root, global_root, "
            "vset_hash, tx_count) VALUES (?1, ?2, zeroblob(64), "
            "0, zeroblob(64), zeroblob(64), zeroblob(64), zeroblob(64), "
            "zeroblob(64), 0)", -1, &st, NULL) != SQLITE_OK)
        return -1;
    for (uint64_t h = 1; h <= last; h++) {
        uint8_t id[64];
        block_id(h, id);
        sqlite3_reset(st);
        sqlite3_bind_int64(st, 1, (sqlite3_int64)h);
        sqlite3_bind_blob(st, 2, id, 64, SQLITE_STATIC);
        if (sqlite3_step(st) != SQLITE_DONE) { sqlite3_finalize(st); return -1; }
    }
    sqlite3_finalize(st);
    return sqlx("COMMIT");
}

/* ── A: the buckets ──────────────────────────────────────────────────── */

static int test_pure(void) {
    nodus_adm_limits_t lim;
    nodus_adm_limits_default(&lim);
    nodus_fair_adm_t *a = nodus_fair_adm_new(&lim);
    ident_t *m1 = mk_ident(1), *m2 = mk_ident(2), *m3 = mk_ident(3), *s1 = mk_ident(9);
    uint8_t mem[2][64];
    const int64_t T = 100 * NS;
    CHECK(a && m1 && m2 && m3 && s1, "alloc");
    memcpy(mem[0], m1->fp, 64);
    memcpy(mem[1], m2->fp, 64);
    CHECK(nodus_fair_adm_set_members(a, (const uint8_t (*)[64])mem, 2) == 0 &&
          nodus_fair_adm_is_member(a, m1->fp) && !nodus_fair_adm_is_member(a, s1->fp),
          "two members");

    /* the key limit refuses before the members' bucket is touched */
    CHECK(nodus_fair_adm_admit(a, NODUS_ADM_LIGHT_BLOCK, m1->fp, T) == NODUS_ADM_OK &&
          nodus_fair_adm_admit(a, NODUS_ADM_LIGHT_BLOCK, m1->fp, T) == NODUS_ADM_OK,
          "a member's burst of 2");
    CHECK(nodus_fair_adm_admit(a, NODUS_ADM_LIGHT_BLOCK, m1->fp, T) == NODUS_ADM_REFUSED_KEY,
          "the third of one key is refused by the key's own limit");
    CHECK(nodus_fair_adm_admit(a, NODUS_ADM_LIGHT_BLOCK, m2->fp, T) == NODUS_ADM_OK,
          "the key's refusal did not spend the members' bucket (3rd token)");
    CHECK(nodus_fair_adm_admit(a, NODUS_ADM_LIGHT_BLOCK, m2->fp, T) == NODUS_ADM_REFUSED_RATE,
          "the members' bucket of 3 is empty");
    CHECK(nodus_fair_adm_admit(a, NODUS_ADM_LIGHT_BLOCK, m2->fp, T + NS / 3) == NODUS_ADM_OK,
          "it refills at 3 a second");

    /* a stranger: its own bucket (1) + one borrowed from a FULL members' bucket */
    nodus_fair_adm_free(a);
    a = nodus_fair_adm_new(&lim);
    CHECK(a && nodus_fair_adm_set_members(a, (const uint8_t (*)[64])mem, 2) == 0, "again");
    unsigned got = 0;
    for (int i = 0; i < 1000; i++)
        if (nodus_fair_adm_admit(a, NODUS_ADM_LIGHT_BLOCK, s1->fp, T) == NODUS_ADM_OK)
            got++;
    CHECK(got == 2, "1000 strangers at one instant get 2 (1 own + 1 borrowed), no more");
    {
        nodus_fair_adm_counters_t c = nodus_fair_adm_counters(a);
        CHECK(c.borrowed[NODUS_ADM_LIGHT_BLOCK] == 1 &&
              c.admitted[NODUS_ADM_STRANGER][NODUS_ADM_LIGHT_BLOCK] == 2 &&
              c.refused_rate[NODUS_ADM_STRANGER][NODUS_ADM_LIGHT_BLOCK] == 998,
              "one borrowed, 998 refused");
    }
    CHECK(nodus_fair_adm_admit(a, NODUS_ADM_LIGHT_BLOCK, NULL, T) == NODUS_ADM_REFUSED_RATE,
          "a connection with no key is a stranger");
    CHECK(nodus_fair_adm_admit(a, NODUS_ADM_LIGHT_BLOCK, m1->fp, T) == NODUS_ADM_OK &&
          nodus_fair_adm_admit(a, NODUS_ADM_LIGHT_BLOCK, m2->fp, T) == NODUS_ADM_OK,
          "after the borrow two members that arrive suddenly are both served");
    CHECK(nodus_fair_adm_admit(a, NODUS_ADM_LIGHT_BLOCK, m1->fp, T) == NODUS_ADM_REFUSED_RATE,
          "and the members' part is then used up");

    /* hash lists: members only, one at a time, their own limit */
    CHECK(nodus_fair_adm_admit(a, NODUS_ADM_HASHLIST, s1->fp, T) == NODUS_ADM_REFUSED_NOT_MEMBER,
          "a stranger gets no hash list");
    CHECK(nodus_fair_adm_admit(a, NODUS_ADM_HASHLIST, m1->fp, T) == NODUS_ADM_OK,
          "a member gets one");
    CHECK(nodus_fair_adm_admit(a, NODUS_ADM_HASHLIST, m2->fp, T) == NODUS_ADM_REFUSED_BUSY,
          "a second at once is refused: one read at a time");
    nodus_fair_adm_hashlist_done(a);
    CHECK(nodus_fair_adm_admit(a, NODUS_ADM_HASHLIST, m2->fp, T) == NODUS_ADM_OK,
          "after the first ended the next member is served");
    nodus_fair_adm_hashlist_done(a);
    CHECK(nodus_fair_adm_admit(a, NODUS_ADM_HASHLIST, m1->fp, T + 9 * NS) == NODUS_ADM_REFUSED_KEY,
          "one member gets one list per 10 s");
    CHECK(nodus_fair_adm_admit(a, NODUS_ADM_HASHLIST, m1->fp, T + 10 * NS) == NODUS_ADM_OK,
          "after 10 s it is served again");
    nodus_fair_adm_hashlist_done(a);

    /* One member asks without end, then another arrives, for every kind: the
     * first is stopped by its OWN limit and the second is served at the same
     * instant. Break: a key burst equal to the members' burst in
     * nodus_adm_limits_default (the compile-time check there refuses it too):
     * the first is then stopped by the empty bucket, and so is the second. */
    for (int k = 0; k < NODUS_ADM_KINDS; k++) {
        nodus_fair_adm_free(a);
        a = nodus_fair_adm_new(&lim);
        CHECK(a && nodus_fair_adm_set_members(a, (const uint8_t (*)[64])mem, 2) == 0, "again");
        nodus_adm_result_t r = NODUS_ADM_OK;
        for (int i = 0; i < 100 && r == NODUS_ADM_OK; i++) {
            r = nodus_fair_adm_admit(a, (nodus_adm_kind_t)k, m1->fp, T);
            if (r == NODUS_ADM_OK && k == NODUS_ADM_HASHLIST) nodus_fair_adm_hashlist_done(a);
        }
        CHECK(r == NODUS_ADM_REFUSED_KEY, "one member is stopped by its own limit");
        CHECK(nodus_fair_adm_admit(a, (nodus_adm_kind_t)k, m2->fp, T) == NODUS_ADM_OK,
              "and another member is served at the same instant");
    }

    /* set_members: a member that stays keeps its counters; a removed one is a stranger */
    nodus_fair_adm_free(a);
    a = nodus_fair_adm_new(&lim);
    memcpy(mem[0], m1->fp, 64);
    memcpy(mem[1], m2->fp, 64);
    CHECK(a && nodus_fair_adm_set_members(a, (const uint8_t (*)[64])mem, 2) == 0 &&
          nodus_fair_adm_admit(a, NODUS_ADM_PROOF, m1->fp, T) == NODUS_ADM_OK,
          "m1 uses its key's burst of 1 for proofs");
    memcpy(mem[1], m3->fp, 64);                           /* m2 leaves, m3 joins */
    CHECK(nodus_fair_adm_set_members(a, (const uint8_t (*)[64])mem, 2) == 0 &&
          nodus_fair_adm_admit(a, NODUS_ADM_PROOF, m1->fp, T) == NODUS_ADM_REFUSED_KEY,
          "m1 stayed: its counters are kept");
    CHECK(!nodus_fair_adm_is_member(a, m2->fp) && nodus_fair_adm_is_member(a, m3->fp),
          "m2 left, m3 joined");

    /* the plan's floor: a members' bucket under 2 is refused */
    {
        nodus_adm_limits_t bad = lim;
        bad.kind[NODUS_ADM_ROWS].member_burst = 1;
        CHECK(nodus_fair_adm_new(&bad) == NULL, "a members' burst of 1 is refused");
    }
    nodus_fair_adm_free(a);

    /* The two layers of the light block, both REAL: the fair admission and the
     * node-wide bucket behind it (nodus_witness_light_block_admit, the B4
     * total of 4). Strangers take all they can; then a member asks and is
     * served by BOTH layers, because the members' bucket still holds an answer
     * and the node-wide bucket holds the sum of the two parts' bursts (3 + 1).
     * Break: NODUS_ADM_LB_STRANGER_BURST 2 (strangers then empty the total
     * down to 1 while the members' bucket holds 2: the second member is
     * refused by the total). */
    {
        nodus_light_block_limiter_t total;
        nodus_fair_adm_t *b = nodus_fair_adm_new(&lim);
        unsigned served = 0;
        memset(&total, 0, sizeof(total));
        memcpy(mem[0], m1->fp, 64);
        memcpy(mem[1], m2->fp, 64);          /* (mem held m1, m3 above) */
        CHECK(b && nodus_fair_adm_set_members(b, (const uint8_t (*)[64])mem, 2) == 0,
              "layers: members");
        for (int i = 0; i < 1000; i++)
            if (nodus_fair_adm_admit(b, NODUS_ADM_LIGHT_BLOCK, s1->fp, T) == NODUS_ADM_OK &&
                nodus_witness_light_block_admit(&total, T))
                served++;
        CHECK(served == 2, "strangers are served 2 by both layers");
        CHECK(nodus_fair_adm_admit(b, NODUS_ADM_LIGHT_BLOCK, m1->fp, T) == NODUS_ADM_OK &&
              nodus_witness_light_block_admit(&total, T),
              "a member that arrives suddenly is served by both layers");
        CHECK(nodus_fair_adm_admit(b, NODUS_ADM_LIGHT_BLOCK, m2->fp, T) == NODUS_ADM_OK &&
              nodus_witness_light_block_admit(&total, T),
              "and the second member, while the members' bucket holds an answer");
        CHECK(!nodus_witness_light_block_admit(&total, T),
              "the node-wide 4 are then used up (the total stays 4)");
        nodus_fair_adm_free(b);
    }
    free(m1); free(m2); free(m3); free(s1);
    return 0;
}

/* ── F: the strangers' byte limit and the share of an address (wallet node
 *    list plan 7.3 N-b, N-e), the pure buckets, time injected ────────────── */

/* The limits of the plan written out (not read from the -D defaults), so that
 * every number below is the plan's whatever the build says: 2 000 000 bytes a
 * second with a burst of 2 000 000 for all strangers; one tenth for an
 * address: 200 000 bytes (burst 1 000 000), 0.35 proofs (burst 4), 0.8 row
 * requests (burst 4); proofs 1.5 + 3.5 a second (bursts 2 + 4), rows 24 + 8
 * (bursts 8 + 4); a table of 8 addresses (the probe is 8, so the whole table
 * is always looked at). */
static void plan_limits(nodus_adm_limits_t *l) {
    nodus_adm_limits_default(l);
    l->kind[NODUS_ADM_PROOF].member_interval_ns = NODUS_ADM_MILLI_NS(1500);
    l->kind[NODUS_ADM_PROOF].member_burst = 2;
    l->kind[NODUS_ADM_PROOF].stranger_interval_ns = NODUS_ADM_MILLI_NS(3500);
    l->kind[NODUS_ADM_PROOF].stranger_burst = 4;
    l->kind[NODUS_ADM_ROWS].stranger_interval_ns = NODUS_ADM_MILLI_NS(8000);
    l->kind[NODUS_ADM_ROWS].stranger_burst = 4;
    l->stranger_bytes_per_sec = 2000000;
    l->stranger_bytes_burst   = 2000000;
    l->addr.bytes_per_sec     = 200000;
    l->addr.bytes_burst       = 1000000;
    l->addr.proof_interval_ns = NODUS_ADM_MILLI_NS(350);
    l->addr.proof_burst       = 4;
    l->addr.rows_interval_ns  = NODUS_ADM_MILLI_NS(800);
    l->addr.rows_burst        = 4;
    /* built light blocks: strangers 1 a second (burst 1), members 3 a second
     * (burst 3); an address 0.1 a second with a burst of 4 */
    l->kind[NODUS_ADM_LIGHT_BLOCK].stranger_interval_ns = NODUS_ADM_MILLI_NS(1000);
    l->kind[NODUS_ADM_LIGHT_BLOCK].stranger_burst = 1;
    l->kind[NODUS_ADM_LIGHT_BLOCK].member_interval_ns = NODUS_ADM_MILLI_NS(3000);
    l->kind[NODUS_ADM_LIGHT_BLOCK].member_burst = 3;
    l->addr.lb_interval_ns    = NODUS_ADM_MILLI_NS(100);
    l->addr.lb_burst          = 4;
    l->addr.table             = 8;
}

static nodus_adm_addr_t v4(uint8_t d) {
    nodus_adm_addr_t a;
    memset(&a, 0, sizeof(a));
    a.family = 4;
    a.key[0] = 10; a.key[3] = d;
    return a;
}

static int test_share(void) {
    nodus_adm_limits_t lim;
    nodus_fair_adm_t *a;
    nodus_fair_adm_counters_t c;
    const int64_t T = 100 * NS;
    /* the largest light block's frame: its bytes (949 929) and the envelope */
    const uint64_t BIG = (uint64_t)NODUS_ADM_LIGHT_BLOCK_LARGEST + 256u;
    nodus_adm_addr_t A1 = v4(1), A2 = v4(2), A3 = v4(3);
    ident_t *m1 = mk_ident(401);
    uint8_t mem[1][64];

    snprintf(g_ctx, sizeof(g_ctx), "F share");
    plan_limits(&lim);
    CHECK(m1 != NULL, "alloc");
    memcpy(mem[0], m1->fp, 64);

    /* F1. A kept block: the burst of an address admits ONE block of the
     * largest size; a second address is served while the strangers' bytes
     * hold it; then the strangers' bytes are used up. */
    a = nodus_fair_adm_new(&lim);
    CHECK(a != NULL, "limits accepted");
    CHECK(nodus_fair_adm_admit_kept(a, NULL, &A1, BIG, T) == NODUS_ADM_OK,
          "F1: the largest block passes the burst of an address (1 000 000)");
    CHECK(nodus_fair_adm_admit_kept(a, NULL, &A1, BIG, T) == NODUS_ADM_REFUSED_SHARE,
          "F1: the second block of the same address is above its share and the "
          "node is not idle for strangers");
    CHECK(nodus_fair_adm_admit_kept(a, NULL, &A2, BIG, T) == NODUS_ADM_OK,
          "F1: a second address is served: the strangers' 2 000 000 hold it");
    CHECK(nodus_fair_adm_admit_kept(a, NULL, &A3, BIG, T) == NODUS_ADM_REFUSED_BYTES,
          "F1: the strangers' bytes are used up (1 900 400 of 2 000 000)");
    c = nodus_fair_adm_counters(a);
    CHECK(c.kept_admitted[NODUS_ADM_STRANGER] == 2 && c.refused_share[NODUS_ADM_LIGHT_BLOCK] == 1 &&
          c.refused_bytes[NODUS_ADM_LIGHT_BLOCK] == 1 && c.bytes_charged == 2 * BIG,
          "F1: the counters name each refusal by its reason");
    /* a member is not limited by the strangers' bytes, and takes no build */
    CHECK(nodus_fair_adm_set_members(a, (const uint8_t (*)[64])mem, 1) == 0 &&
          nodus_fair_adm_admit_kept(a, m1->fp, NULL, BIG, T) == NODUS_ADM_OK,
          "F1: a member's kept block is admitted while the strangers' bytes are used up");
    CHECK(nodus_fair_adm_counters(a).kept_admitted[NODUS_ADM_MEMBER] == 1,
          "F1: counted as a member's");
    nodus_fair_adm_free(a);

    /* F2. Above its share an address is served only while the strangers'
     * bucket is full: nobody else is asking. */
    a = nodus_fair_adm_new(&lim);
    CHECK(a != NULL, "limits accepted");
    CHECK(nodus_fair_adm_admit_kept(a, NULL, &A1, BIG, T) == NODUS_ADM_OK, "F2: first");
    CHECK(nodus_fair_adm_admit_kept(a, NULL, &A1, BIG, T + NS / 2) == NODUS_ADM_OK,
          "F2: half a second later the strangers' bytes (950 200 = 0.475 s) are "
          "full again: the same address is served ABOVE its share");
    CHECK(nodus_fair_adm_counters(a).over_share_served[NODUS_ADM_LIGHT_BLOCK] == 1,
          "F2: counted as served above its share");
    CHECK(nodus_fair_adm_admit_kept(a, NULL, &A1, BIG, T + NS / 2) == NODUS_ADM_REFUSED_SHARE,
          "F2: and right after it the node is no longer idle for strangers");
    nodus_fair_adm_free(a);

    /* F3. An address that is not known has no share of its own. */
    a = nodus_fair_adm_new(&lim);
    CHECK(a != NULL, "limits accepted");
    CHECK(nodus_fair_adm_admit_from(a, NODUS_ADM_PROOF, NULL, NULL, T) == NODUS_ADM_OK,
          "F3: unknown address: the first is served (the buckets are full)");
    CHECK(nodus_fair_adm_admit_from(a, NODUS_ADM_PROOF, NULL, NULL, T) == NODUS_ADM_REFUSED_SHARE,
          "F3: the second at once is not (it has no share of its own, the bucket is not full)");
    CHECK(nodus_fair_adm_admit_from(a, NODUS_ADM_PROOF, NULL, NULL, T + NS) == NODUS_ADM_OK,
          "F3: a second later the strangers' bucket is full again: served");
    nodus_fair_adm_free(a);

    /* F4. Proofs: one address asking without pause gets its burst of 4, then
     * is refused, while a second address is served in the same second. */
    a = nodus_fair_adm_new(&lim);
    CHECK(a != NULL, "limits accepted");
    {
        int got = 0;
        for (int i = 0; i < 100; i++)
            if (nodus_fair_adm_admit_from(a, NODUS_ADM_PROOF, NULL, &A1, T) == NODUS_ADM_OK)
                got++;
        CHECK(got == 4, "F4: one address gets the burst of 4 proofs and no more");
    }
    CHECK(nodus_fair_adm_admit_from(a, NODUS_ADM_PROOF, NULL, &A1, T) == NODUS_ADM_REFUSED_SHARE,
          "F4: refused for its share (not for the strangers' rate)");
    CHECK(nodus_fair_adm_admit_from(a, NODUS_ADM_PROOF, NULL, &A2, T + 3 * NS / 10) == NODUS_ADM_OK,
          "F4: another address is served 0.3 s later (3.5 a second refilled one)");
    CHECK(nodus_fair_adm_admit_from(a, NODUS_ADM_PROOF, NULL, &A1, T + 3 * NS / 10) == NODUS_ADM_REFUSED_SHARE,
          "F4: the greedy address still is not");
    CHECK(nodus_fair_adm_admit_from(a, NODUS_ADM_PROOF, NULL, &A1, T + 12 * NS) == NODUS_ADM_OK,
          "F4: afterwards (its 4 tokens at 0.35 a second take 11.4 s) it is served again");
    nodus_fair_adm_free(a);

    /* F5. Rows: a share of 0.8 request a second with a burst of 4. */
    a = nodus_fair_adm_new(&lim);
    CHECK(a != NULL, "limits accepted");
    {
        int got = 0;
        for (int i = 0; i < 100; i++)
            if (nodus_fair_adm_admit_from(a, NODUS_ADM_ROWS, NULL, &A1, T) == NODUS_ADM_OK)
                got++;
        CHECK(got == 4, "F5: one address gets the burst of 4 row requests");
    }
    nodus_fair_adm_free(a);

    /* F6. The charge after the answer: a request is let in while the bucket
     * holds anything, so the strangers get the limit plus ONE answer for each
     * request in work, never more. */
    a = nodus_fair_adm_new(&lim);
    CHECK(a != NULL, "limits accepted");
    CHECK(nodus_fair_adm_admit_from(a, NODUS_ADM_PROOF, NULL, &A1, T) == NODUS_ADM_OK,
          "F6: first request");
    nodus_fair_adm_charge_bytes(a, &A1, 1900000, T);
    CHECK(nodus_fair_adm_admit_from(a, NODUS_ADM_PROOF, NULL, &A2, T) == NODUS_ADM_OK,
          "F6: 100 000 bytes are left: the second request is let in (its size is not known yet)");
    nodus_fair_adm_charge_bytes(a, &A2, 1000000, T);
    CHECK(nodus_fair_adm_admit_from(a, NODUS_ADM_PROOF, NULL, &A3, T) == NODUS_ADM_REFUSED_BYTES,
          "F6: in debt (2 900 000 charged: the limit plus one answer): refused");
    CHECK(nodus_fair_adm_counters(a).bytes_charged == 2900000,
          "F6: the charges are counted");
    CHECK(nodus_fair_adm_admit_from(a, NODUS_ADM_PROOF, NULL, &A3, T + 440000000LL) == NODUS_ADM_REFUSED_BYTES,
          "F6: 0.44 s later the debt of 900 000 bytes (0.45 s) is not paid yet");
    CHECK(nodus_fair_adm_admit_from(a, NODUS_ADM_PROOF, NULL, &A3, T + 460000000LL) == NODUS_ADM_OK,
          "F6: 0.46 s later the bucket holds something again: normal");
    /* a member is never limited by the strangers' bytes */
    CHECK(nodus_fair_adm_set_members(a, (const uint8_t (*)[64])mem, 1) == 0, "member");
    nodus_fair_adm_charge_bytes(a, &A3, 5000000, T + NS);          /* deep debt */
    CHECK(nodus_fair_adm_admit_from(a, NODUS_ADM_PROOF, m1->fp, NULL, T + NS) == NODUS_ADM_OK,
          "F6: a member is admitted while the strangers are in debt");
    nodus_fair_adm_free(a);

    /* F7. The table of addresses is bounded: with all 8 slots active the ninth
     * address finds none and is treated as an address that is not known. */
    a = nodus_fair_adm_new(&lim);
    CHECK(a != NULL, "limits accepted");
    for (uint8_t d = 1; d <= 8; d++) {
        nodus_adm_addr_t x = v4((uint8_t)(10 + d));
        CHECK(nodus_fair_adm_admit_kept(a, NULL, &x, 1000, T) == NODUS_ADM_OK, "F7: eight addresses");
    }
    CHECK(nodus_fair_adm_addr_active(a, T) == 8, "F7: eight slots are active");
    {
        nodus_adm_addr_t x = v4(99);
        CHECK(nodus_fair_adm_admit_kept(a, NULL, &x, 1000, T) == NODUS_ADM_REFUSED_SHARE,
              "F7: the ninth finds no slot: no share of its own, the bucket is not full");
        CHECK(nodus_fair_adm_counters(a).addr_no_slot >= 1, "F7: counted");
        CHECK(nodus_fair_adm_admit_kept(a, NULL, &x, 1000, T + NS) == NODUS_ADM_OK &&
              nodus_fair_adm_addr_active(a, T + NS) <= 1,
              "F7: a second later the slots are free again (every bucket is full)");
    }
    nodus_fair_adm_free(a);

    /* F8. The limits can be switched off, and a setting that cannot be meant
     * is refused. */
    {
        nodus_adm_limits_t off = lim;
        off.stranger_bytes_per_sec = 0; off.stranger_bytes_burst = 0;
        off.addr.table = 0;
        a = nodus_fair_adm_new(&off);
        CHECK(a != NULL, "F8: off is accepted");
        int got = 0;
        for (int i = 0; i < 100; i++)
            if (nodus_fair_adm_admit_from(a, NODUS_ADM_PROOF, NULL, NULL, T) == NODUS_ADM_OK) got++;
        CHECK(got == 5, "F8: with both off a stranger gets its own 4 and the one borrowed, as before");
        nodus_fair_adm_free(a);
        off = lim;
        off.stranger_bytes_per_sec = -1;
        CHECK(nodus_fair_adm_new(&off) == NULL, "F8: a negative byte rate is refused");
        off = lim;
        off.addr.table = 70000;
        CHECK(nodus_fair_adm_new(&off) == NULL, "F8: a table above 64 K slots is refused");
        off = lim;
        off.addr.lb_interval_ns = NODUS_ADM_MILLI_NS(100);
        off.addr.lb_burst = 0;
        CHECK(nodus_fair_adm_new(&off) == NULL, "F8: a built-block share with no burst is refused");
        off.addr.lb_interval_ns = -1;
        CHECK(nodus_fair_adm_new(&off) == NULL, "F8: a negative built-block interval is refused");
    }

    /* F9. BUILT light blocks have a share of the address (0.1 a second, burst
     * 4), a KEPT block takes no such token, and the members' spare token is
     * for addresses within their share only. */
    a = nodus_fair_adm_new(&lim);
    CHECK(a != NULL, "limits accepted");
    {
        nodus_adm_charge_t ch;
        for (int i = 0; i < 3; i++)
            CHECK(nodus_fair_adm_admit_kept(a, NULL, &A1, 1000, T) == NODUS_ADM_OK,
                  "F9: kept blocks (they take no built-block token)");
        CHECK(nodus_fair_adm_admit_from_ex(a, NODUS_ADM_LIGHT_BLOCK, NULL, &A1, T, &ch) == NODUS_ADM_OK &&
              ch.stranger && ch.addr_set && memcmp(&ch.addr, &A1, sizeof(A1)) == 0,
              "F9: a built block within the share: the strangers' own token; the "
              "charge is handed back with the address");
        CHECK(nodus_fair_adm_admit_from(a, NODUS_ADM_LIGHT_BLOCK, NULL, &A1, T) == NODUS_ADM_OK,
              "F9: the second at one instant: the token borrowed from the members");
        CHECK(nodus_fair_adm_admit_from(a, NODUS_ADM_LIGHT_BLOCK, NULL, &A1, T) == NODUS_ADM_REFUSED_RATE,
              "F9: the third: the strangers' 1 a second and the members' spare are used");
        CHECK(nodus_fair_adm_admit_from(a, NODUS_ADM_LIGHT_BLOCK, NULL, &A2, T) == NODUS_ADM_REFUSED_RATE,
              "F9: another address at that instant finds nothing either");
        CHECK(nodus_fair_adm_admit_from(a, NODUS_ADM_LIGHT_BLOCK, NULL, &A2, T + NS / 2) == NODUS_ADM_OK,
              "F9: half a second later it is served (the members' bucket is full again)");
        CHECK(nodus_fair_adm_admit_from(a, NODUS_ADM_LIGHT_BLOCK, NULL, &A1, T + NS / 2) == NODUS_ADM_REFUSED_RATE,
              "F9: the first address waits");
        CHECK(nodus_fair_adm_admit_from(a, NODUS_ADM_LIGHT_BLOCK, NULL, &A1, T + NS) == NODUS_ADM_OK &&
              nodus_fair_adm_admit_from(a, NODUS_ADM_LIGHT_BLOCK, NULL, &A1, T + 2 * NS) == NODUS_ADM_OK,
              "F9: its 3rd and 4th token (the burst of 4 is then used up)");
        CHECK(nodus_fair_adm_admit_from_ex(a, NODUS_ADM_LIGHT_BLOCK, NULL, &A1, T + 3 * NS, &ch) == NODUS_ADM_OK &&
              ch.stranger && !ch.addr_set,
              "F9: above its share, served because the strangers' bucket is idle: "
              "the charge goes to the strangers' bytes ONLY (no address)");
        CHECK(nodus_fair_adm_counters(a).over_share_served[NODUS_ADM_LIGHT_BLOCK] == 1,
              "F9: counted as served above the share");
        CHECK(nodus_fair_adm_admit_from(a, NODUS_ADM_LIGHT_BLOCK, NULL, &A1, T + 3 * NS) == NODUS_ADM_REFUSED_SHARE,
              "F9: and at once after it, refused for the share");
        CHECK(nodus_fair_adm_admit_from(a, NODUS_ADM_LIGHT_BLOCK, NULL, &A2, T + 3 * NS) == NODUS_ADM_OK,
              "F9: the second address, within its share, is served by the token the "
              "first one's request above its share did not borrow");
    }
    nodus_fair_adm_free(a);

    /* F10. What the admission hands back for the charge, for proofs, a member
     * and an address that is not known. */
    a = nodus_fair_adm_new(&lim);
    CHECK(a != NULL, "limits accepted");
    {
        nodus_adm_charge_t ch;
        CHECK(nodus_fair_adm_admit_from_ex(a, NODUS_ADM_PROOF, NULL, &A1, T, &ch) == NODUS_ADM_OK &&
              ch.stranger && ch.addr_set && memcmp(&ch.addr, &A1, sizeof(A1)) == 0,
              "F10: a proof within the share: the strangers and the address");
        CHECK(nodus_fair_adm_admit_from_ex(a, NODUS_ADM_PROOF, NULL, NULL, T + NS, &ch) == NODUS_ADM_OK &&
              ch.stranger && !ch.addr_set,
              "F10: an address that is not known: the strangers only");
        CHECK(nodus_fair_adm_set_members(a, (const uint8_t (*)[64])mem, 1) == 0 &&
              nodus_fair_adm_admit_from_ex(a, NODUS_ADM_PROOF, m1->fp, &A1, T + 5 * NS, &ch) == NODUS_ADM_OK &&
              !ch.stranger && !ch.addr_set,
              "F10: a member: nothing is charged");
    }
    nodus_fair_adm_free(a);

    /* F11. The byte buckets saturate: at a clock next to the end of the
     * integers a charge overflows nothing (a run under UBSan traps it). */
    a = nodus_fair_adm_new(&lim);
    CHECK(a != NULL, "limits accepted");
    {
        const int64_t late = INT64_MAX - 10;
        nodus_fair_adm_charge_bytes(a, &A1, 5000000, late);
        nodus_fair_adm_charge_bytes(a, &A1, 5000000, late);
        (void)nodus_fair_adm_admit_kept(a, NULL, &A1, 1000, late);
        (void)nodus_fair_adm_admit_from(a, NODUS_ADM_PROOF, NULL, &A2, late);
        CHECK(nodus_fair_adm_counters(a).bytes_charged >= 10000000,
              "F11: the charges were made, none overflowed");
    }
    nodus_fair_adm_free(a);
    free(m1);
    return 0;
}

/* ── G: the witness binding of the share: the address of a connection, the
 *    admission with the node's clock, the bytes handed over by the readers ── */

static int64_t g_shell_now;
static int shell_mono(void *ctx, int64_t *out) {
    (void)ctx;
    *out = g_shell_now;
    return CMT_OK;
}

static int refusal_text(nodus_read_capture_t *cap, char *msg, size_t cap_len) {
    nodus_tier2_msg_t m;
    int code = -1;
    memset(&m, 0, sizeof(m));
    msg[0] = '\0';
    if (cap->n >= 1 && nodus_t2_decode(cap->frames[0].data, cap->frames[0].len, &m) == 0) {
        code = m.type == 'e' ? m.error_code : 0;
        snprintf(msg, cap_len, "%s", m.error_msg);
    }
    nodus_t2_msg_free(&m);
    return code;
}

/* one admission of `kind` from `conn` through the witness's own function:
 * 1 admitted, 0 refused (the message in `msg`) */
static int ask_kind(nodus_tcp_conn_t *conn, nodus_adm_kind_t kind, char *msg,
                    size_t msg_cap, bool *member) {
    nodus_read_capture_t cap;
    bool ok;
    nodus_read_capture_begin(&cap);
    ok = nodus_witness_admit_request(g_w, conn, kind, 7, member);
    nodus_read_capture_end();
    msg[0] = '\0';
    if (!ok) {
        const int code = refusal_text(&cap, msg, msg_cap);
        /* a refusal other than RATE_LIMITED is not what these cases look for:
         * its code is put in the message, so that the check on the message
         * fails and says what came */
        if (code != NODUS_ERR_RATE_LIMITED)
            snprintf(msg, msg_cap, "unexpected answer, code %d", code);
    }
    nodus_read_capture_free(&cap);
    return ok ? 1 : 0;
}

static void set_ip(nodus_tcp_conn_t *c, const char *ip) {
    snprintf(c->ip, sizeof(c->ip), "%s", ip);
}

static int test_binding(const ident_t *A) {
    nodus_cmt_node_t *shell = calloc(1, sizeof(*shell));
    nodus_tcp_conn_t *ca = calloc(1, sizeof(*ca)), *cb = calloc(1, sizeof(*cb)),
                     *c6a = calloc(1, sizeof(*c6a)), *c6b = calloc(1, sizeof(*c6b)),
                     *cm = calloc(1, sizeof(*cm));
    nodus_adm_limits_t lim;
    nodus_adm_addr_t ad;
    char msg[128];
    bool member = false;
    void *saved_node = g_w->cmt_node;
    const int64_t T = 1000 * NS;
    int rc = 1;

    snprintf(g_ctx, sizeof(g_ctx), "G binding");
    CHECK(shell && ca && cb && c6a && c6b && cm, "alloc");
    shell->mono = shell_mono;
    g_w->cmt_node = shell;                 /* only the wait clock is read (adm_now) */
    g_shell_now = T;

    /* G1. The address a connection is counted by (header: IPv6 as one). */
    set_ip(ca, "192.0.2.1");
    CHECK(nodus_witness_requester_addr(ca, &ad) && ad.family == 4 &&
          ad.key[0] == 192 && ad.key[1] == 0 && ad.key[2] == 2 && ad.key[3] == 1 &&
          ad.key[4] == 0, "G1: an IPv4 text is the address whole");
    set_ip(cb, "192.0.2.2");
    {
        nodus_adm_addr_t bd;
        CHECK(nodus_witness_requester_addr(cb, &bd) && memcmp(&ad, &bd, sizeof(ad)) != 0,
              "G1: two IPv4 clients are two addresses");
    }
    set_ip(c6a, "2001:db8:1::5");
    set_ip(c6b, "2001:db8:2:77::9");
    {
        nodus_adm_addr_t x, y;
        CHECK(nodus_witness_requester_addr(c6a, &x) && nodus_witness_requester_addr(c6b, &y) &&
              x.family == 6 && memcmp(&x, &y, sizeof(x)) == 0,
              "G1: two IPv6 clients of DIFFERENT ranges are the one address");
    }
    {
        nodus_tcp_conn_t *c = calloc(1, sizeof(*c));
        nodus_adm_addr_t x;
        CHECK(c != NULL, "alloc");
        set_ip(c, "::ffff:192.0.2.1");
        CHECK(nodus_witness_requester_addr(c, &x) && memcmp(&x, &ad, sizeof(x)) == 0,
              "G1: an IPv4-mapped IPv6 text is the IPv4 address it carries");
        set_ip(c, "unix");
        CHECK(!nodus_witness_requester_addr(c, &x), "G1: \"unix\" is not an address");
        set_ip(c, "");
        CHECK(!nodus_witness_requester_addr(c, &x), "G1: no text is not an address");
        /* the split node: the witness IPC preface's address wins, IPv6 collapses */
        set_ip(c, "unix");
        c->client_bucket_set = true;
        c->client_bucket.family = 6;
        memset(c->client_bucket.key, 0xAB, sizeof(c->client_bucket.key));
        CHECK(nodus_witness_requester_addr(c, &x) && x.family == 6 &&
              x.key[0] == 0 && x.key[7] == 0, "G1: a /64 from the preface is the one IPv6 address");
        c->client_bucket.family = 4;
        memset(c->client_bucket.key, 0, sizeof(c->client_bucket.key));
        c->client_bucket.key[0] = 198; c->client_bucket.key[1] = 51;
        c->client_bucket.key[2] = 100; c->client_bucket.key[3] = 9;
        CHECK(nodus_witness_requester_addr(c, &x) && x.family == 4 && x.key[0] == 198,
              "G1: an IPv4 address from the preface");
        free(c);
    }

    /* G2. Two addresses through the real admission: the greedy one is stopped
     * by its share, the other is served; the clock is the shell's. */
    plan_limits(&lim);
    lim.addr.table = 64;
    CHECK(nodus_witness_fair_adm_configure(g_w, &lim) == 0, "limits");
    g_shell_now = T;
    {
        int got = 0;
        for (int i = 0; i < 20; i++)
            if (ask_kind(ca, NODUS_ADM_PROOF, msg, sizeof(msg), &member)) got++;
        CHECK(got == 4, "G2: one address asking without pause gets 4 proofs");
        CHECK(!ask_kind(ca, NODUS_ADM_PROOF, msg, sizeof(msg), &member) &&
              strstr(msg, "share") != NULL, "G2: refused with the share's reason");
    }
    g_shell_now = T + 3 * NS / 10;
    CHECK(ask_kind(cb, NODUS_ADM_PROOF, msg, sizeof(msg), &member) && !member,
          "G2: the second address gets its answer (a stranger)");
    CHECK(!ask_kind(ca, NODUS_ADM_PROOF, msg, sizeof(msg), &member),
          "G2: the first still waits");

    /* G3. All IPv6 clients are one address: 4 proofs from the first range,
     * the fifth from another range is refused. */
    CHECK(nodus_witness_fair_adm_configure(g_w, &lim) == 0, "fresh buckets");
    g_shell_now = T + 100 * NS;
    {
        int got = 0;
        for (int i = 0; i < 4; i++)
            if (ask_kind(c6a, NODUS_ADM_PROOF, msg, sizeof(msg), &member)) got++;
        CHECK(got == 4, "G3: four proofs from one IPv6 range");
        CHECK(!ask_kind(c6b, NODUS_ADM_PROOF, msg, sizeof(msg), &member) &&
              strstr(msg, "share") != NULL,
              "G3: a client of ANOTHER range finds the part already used");
        CHECK(ask_kind(ca, NODUS_ADM_PROOF, msg, sizeof(msg), &member),
              "G3: an IPv4 address is served beside them");
    }

    /* G4. A member (its key on the connection, the split node's way) is not
     * touched by any of it. */
    cm->peer_id_set = true;
    memcpy(cm->peer_id.bytes, A->fp, 64);
    CHECK(nodus_witness_fair_adm_configure(g_w, &lim) == 0, "fresh buckets");
    g_shell_now = T + 200 * NS;
    {
        int got = 0;
        set_ip(cm, "192.0.2.50");
        for (int i = 0; i < 2; i++)                    /* the key's burst is 1 for proofs */
            if (ask_kind(cm, NODUS_ADM_PROOF, msg, sizeof(msg), &member) && member) got++;
        CHECK(got == 1, "G4: A (set(H)) is a member and has its own limit");
        for (int i = 0; i < 20; i++) (void)ask_kind(cb, NODUS_ADM_PROOF, msg, sizeof(msg), &member);
        CHECK(nodus_fair_adm_counters(nodus_witness_fair_adm(g_w)).refused_share[NODUS_ADM_PROOF] > 0,
              "G4: strangers were refused for their share meanwhile");
    }

    /* G5. A charge of 3 MB (what the delivery of rows answers makes,
     * nodus_witness_adm_charge) puts the strangers' bytes into debt: they
     * are refused for their bytes until it is paid. */
    CHECK(nodus_witness_fair_adm_configure(g_w, &lim) == 0, "fresh buckets");
    g_shell_now = T + 300 * NS;
    CHECK(ask_kind(ca, NODUS_ADM_ROWS, msg, sizeof(msg), &member), "G5: a stranger's rows");
    {
        const uint64_t before = nodus_fair_adm_counters(nodus_witness_fair_adm(g_w)).bytes_charged;
        nodus_witness_adm_charge(g_w, NULL, 3000000);
        CHECK(!ask_kind(cb, NODUS_ADM_ROWS, msg, sizeof(msg), &member) &&
              strstr(msg, "byte limit") != NULL,
              "G5: the strangers' bytes are in debt");
        CHECK(nodus_fair_adm_counters(nodus_witness_fair_adm(g_w)).bytes_charged == before + 3000000,
              "G5: the whole 3 MB was charged, once");
    }
    g_shell_now = T + 305 * NS;                          /* 1 s of debt (3 MB - 2 MB) is long paid */
    CHECK(ask_kind(cb, NODUS_ADM_ROWS, msg, sizeof(msg), &member), "G5: normal again");
    rc = 0;

    g_w->cmt_node = saved_node;
    free(shell); free(ca); free(cb); free(c6a); free(c6b); free(cm);
    return rc;
}

/* ── the split node's entry: a unix socket, the preface, the real handlers ── */

#define NSESS 8
static nodus_tcp_t       g_raw;
static nodus_tcp_conn_t *g_sess[NSESS];
static int               g_nframes[NSESS];
static uint8_t          *g_last[NSESS];
static size_t            g_last_len[NSESS];

static void raw_on_frame(nodus_tcp_conn_t *conn, const uint8_t *payload,
                         size_t len, void *ctx) {
    (void)ctx;
    for (int i = 0; i < NSESS; i++)
        if (g_sess[i] == conn) {
            free(g_last[i]);
            g_last[i] = malloc(len ? len : 1);
            if (g_last[i]) memcpy(g_last[i], payload, len);
            g_last_len[i] = g_last[i] ? len : 0;
            g_nframes[i]++;
        }
}

static void pump(nodus_witness_ipc_t *ipc) {
    nodus_witness_ipc_poll(ipc, 3);
    nodus_tcp_poll(&g_raw, 3);
    nodus_witness_read_svc_tick(g_w);
}

static int open_session(int idx, nodus_witness_ipc_t *ipc, const char *sock,
                        const ident_t *id) {
    uint8_t first[NODUS_PK_BYTES + 128];
    cbor_encoder_t e;
    cbor_encoder_init(&e, first, sizeof(first));
    cbor_encode_map(&e, 3);
    cbor_encode_cstr(&e, "q");  cbor_encode_cstr(&e, NODUS_WITNESS_IPC_Q_HELLO);
    cbor_encode_cstr(&e, "pk"); cbor_encode_bstr(&e, id->pk, NODUS_PK_BYTES);
    cbor_encode_cstr(&e, "tk"); cbor_encode_bstr(&e, id->tk, NODUS_SESSION_TOKEN_LEN);
    g_nframes[idx] = 0;
    free(g_last[idx]);
    g_last[idx] = NULL;
    g_last_len[idx] = 0;
    g_sess[idx] = nodus_tcp_unix_connect(&g_raw, sock, NODUS_TCP_UNIX_UID_SELF);
    if (!g_sess[idx]) return -1;
    if (nodus_tcp_send(g_sess[idx], first, cbor_encoder_len(&e)) != 0) return -1;
    for (int i = 0; i < 10; i++) pump(ipc);
    return 0;
}

static int send_rows(int idx, unsigned t, uint64_t k, uint32_t txn,
                     const ident_t *id) {
    uint8_t buf[256];
    size_t len = 0;
    if (nodus_dnac_storage_rows_request_encode(txn, id->tk, t, NULL, 0, NULL, 0,
                                               k, buf, sizeof(buf), &len) != 0)
        return -1;
    return nodus_tcp_send(g_sess[idx], buf, len);
}

/* the last frame of session idx as an error: its code, or 0 when it is not */
static int last_error(int idx, char *msg, size_t cap) {
    nodus_tier2_msg_t m;
    memset(&m, 0, sizeof(m));
    if (!g_last[idx] || nodus_t2_decode(g_last[idx], g_last_len[idx], &m) != 0)
        return -1;
    int code = m.type == 'e' ? m.error_code : 0;
    if (msg && cap) snprintf(msg, cap, "%s", m.error_msg);
    nodus_t2_msg_free(&m);
    return code;
}

static int wait_frames(nodus_witness_ipc_t *ipc, int idx, int n) {
    for (int i = 0; i < POLL_ROUNDS && g_nframes[idx] < n; i++) pump(ipc);
    return g_nframes[idx] >= n ? 0 : -1;
}

/* the stage hook that holds the readers */
static _Atomic int g_hold;
static _Atomic int g_in_hook;
static void hold_hook(void *ctx, uint32_t txn) {
    (void)ctx; (void)txn;
    atomic_fetch_add(&g_in_hook, 1);
    while (atomic_load(&g_hold)) usleep(1000);
}
static void hold_hook_sp(void *ctx) { hold_hook(ctx, 0); }

static int wait_hook(nodus_witness_ipc_t *ipc, int n) {
    for (int i = 0; i < POLL_ROUNDS && atomic_load(&g_in_hook) < n; i++) pump(ipc);
    return atomic_load(&g_in_hook) >= n ? 0 : -1;
}

/* ── the combined node's entry ─────────────────────────────────────────── */

static int rows_t2(const ident_t *id, uint8_t *buf, size_t cap, size_t *len) {
    return nodus_dnac_storage_rows_request_encode(5, id->tk, 2, NULL, 0, NULL, 0,
                                                  0, buf, cap, len);
}

static int test_class(nodus_witness_ipc_t *ipc, const char *sock, ident_t *A,
                      ident_t *Prev, ident_t *Old) {
    uint8_t buf[256];
    size_t len = 0;
    nodus_read_capture_t cap;
    nodus_tcp_conn_t *conn = calloc(1, sizeof(*conn));
    nodus_fair_adm_t *adm = nodus_witness_fair_adm(g_w);
    CHECK(conn && adm, "alloc");

    snprintf(g_ctx, sizeof(g_ctx), "B combined");
    {
        const ident_t *who[4] = { A, Prev, Old, NULL };
        uint64_t m0 = nodus_fair_adm_counters(adm).admitted[NODUS_ADM_MEMBER][NODUS_ADM_ROWS];
        uint64_t s0 = nodus_fair_adm_counters(adm).admitted[NODUS_ADM_STRANGER][NODUS_ADM_ROWS];
        for (int i = 0; i < 4; i++) {
            const ident_t *id = who[i] ? who[i] : A;
            CHECK(rows_t2(id, buf, sizeof(buf), &len) == 0, "encode");
            nodus_read_capture_begin(&cap);
            if (who[i])
                nodus_witness_dispatch_dnac_session(g_w, conn, id->pk, id->tk, buf,
                                                    len, "dnac_storage_rows", 5);
            else   /* a connection with no session handle and no preface key */
                nodus_witness_dispatch_dnac(g_w, conn, buf, len, "dnac_storage_rows", 5);
            nodus_read_capture_end();
            nodus_read_capture_free(&cap);
        }
        nodus_fair_adm_counters_t c = nodus_fair_adm_counters(adm);
        CHECK(c.admitted[NODUS_ADM_MEMBER][NODUS_ADM_ROWS] == m0 + 2,
              "A (set(H)) and Prev (set(H-E)) reach the handler as members");
        CHECK(c.admitted[NODUS_ADM_STRANGER][NODUS_ADM_ROWS] == s0 + 2,
              "Old (in no current set) and a connection with no key are strangers");
    }
    free(conn);

    snprintf(g_ctx, sizeof(g_ctx), "B split");
    {
        ident_t *keys[3] = { A, Prev, Old };
        uint64_t m0 = nodus_fair_adm_counters(adm).admitted[NODUS_ADM_MEMBER][NODUS_ADM_ROWS];
        uint64_t s0 = nodus_fair_adm_counters(adm).admitted[NODUS_ADM_STRANGER][NODUS_ADM_ROWS];
        for (int i = 0; i < 3; i++) {
            CHECK(open_session(i, ipc, sock, keys[i]) == 0, "session");
            CHECK(send_rows(i, 2, 0, 11, keys[i]) == 0, "request");
            CHECK(wait_frames(ipc, i, 1) == 0, "an answer");   /* "not served": no read service yet */
            CHECK(last_error(i, NULL, 0) == NODUS_ERR_RATE_LIMITED,
                  "no read service: rows are not read on the loop");
        }
        nodus_fair_adm_counters_t c = nodus_fair_adm_counters(adm);
        CHECK(c.admitted[NODUS_ADM_MEMBER][NODUS_ADM_ROWS] == m0 + 2 &&
              c.admitted[NODUS_ADM_STRANGER][NODUS_ADM_ROWS] == s0 + 1,
              "through the preface: A and Prev members, Old a stranger");
        for (int i = 0; i < 3; i++) {
            nodus_tcp_disconnect(&g_raw, g_sess[i]);
            g_sess[i] = NULL;
        }
        for (int i = 0; i < 10; i++) pump(ipc);
    }
    return 0;
}

/* ── C: the reader a stranger never takes; hash lists ───────────────────── */

/* B, C and D are about class, order and readers, not about rates: the buckets
 * are made wide (the rules - members only, one list, the reserve - stay) */
static int relax_limits(void) {
    nodus_adm_limits_t lim;
    nodus_adm_limits_default(&lim);
    for (int k = 0; k < NODUS_ADM_KINDS; k++) {
        lim.kind[k].member_interval_ns = 1000000; lim.kind[k].member_burst = 50;
        if (lim.kind[k].stranger_interval_ns) {
            lim.kind[k].stranger_interval_ns = 1000000; lim.kind[k].stranger_burst = 50;
        }
        lim.kind[k].key_interval_ns = 1000000; lim.kind[k].key_burst = 50;
    }
    /* the share of an address has its own cases (F, G): these connections
     * have no address (a unix socket, a bare connection), and an address that
     * is not known is served only while the strangers' bucket is full */
    lim.addr.table = 0;
    return nodus_witness_fair_adm_configure(g_w, &lim);
}

static int test_readers(nodus_witness_ipc_t *ipc, const char *sock, ident_t *A,
                        ident_t *B, ident_t *S1, ident_t *S2) {
    CHECK(nodus_witness_read_svc_configure(g_w, 2, 8) == 0 &&
          nodus_witness_read_svc_running(g_w), "a read service of 2 readers");
    atomic_store(&g_in_hook, 0);

    snprintf(g_ctx, sizeof(g_ctx), "C readers");
    atomic_store(&g_hold, 1);
    nodus_read_svc_set_stage_hook(hold_hook, NULL);
    CHECK(open_session(0, ipc, sock, S1) == 0 && open_session(1, ipc, sock, S2) == 0 &&
          open_session(2, ipc, sock, A) == 0, "sessions");
    CHECK(send_rows(0, 2, 0, 21, S1) == 0, "S1 asks");
    CHECK(wait_hook(ipc, 1) == 0, "the stranger's request holds a reader");
    CHECK(send_rows(1, 2, 0, 22, S2) == 0 && wait_frames(ipc, 1, 1) == 0, "S2 asks");
    CHECK(last_error(1, NULL, 0) == NODUS_ERR_RATE_LIMITED,
          "the second stranger is refused: only one reader is left");
    CHECK(nodus_read_svc_counters(nodus_witness_read_svc_of(g_w)).submitted == 1,
          "it was not queued");
    CHECK(send_rows(2, 2, 0, 23, A) == 0 && wait_hook(ipc, 2) == 0,
          "a member takes the last reader");
    atomic_store(&g_hold, 0);
    CHECK(wait_frames(ipc, 0, 1) == 0 && wait_frames(ipc, 2, 1) == 0, "answers");
    {
        nodus_dnac_storage_rows_t r;
        CHECK(last_error(0, NULL, 0) == 0 && last_error(2, NULL, 0) == 0 &&
              nodus_dnac_storage_rows_decode(g_last[0], g_last_len[0], 2, NULL, 0,
                                             NULL, 0, P_LEN, &r) == 0 &&
              nodus_dnac_storage_rows_decode(g_last[2], g_last_len[2], 2, NULL, 0,
                                             NULL, 0, P_LEN, &r) == 0,
              "the two answers are rows frames");
    }
    /* the size of the stranger's answer (the member's is not charged): handed
     * over by its reader, charged at the next admission (the hash-list
     * requests below) - see the check after them */
    const size_t s1_answer_len = g_last_len[0];
    CHECK(s1_answer_len > 0, "the stranger's answer has a size");

    snprintf(g_ctx, sizeof(g_ctx), "C hash lists");
    for (int i = 0; i < 3; i++) g_nframes[i] = 0;
    CHECK(open_session(3, ipc, sock, B) == 0, "session B");
    atomic_store(&g_hold, 1);
    atomic_store(&g_in_hook, 0);
    CHECK(send_rows(2, 6, 1, 31, A) == 0 && wait_hook(ipc, 1) == 0,
          "a member's hash list is being read");
    CHECK(send_rows(3, 6, 1, 32, B) == 0 && wait_frames(ipc, 3, 1) == 0, "B asks");
    {
        char msg[128];
        CHECK(last_error(3, msg, sizeof(msg)) == NODUS_ERR_RATE_LIMITED,
              "a second member's list is refused while one is read");
        CHECK(strstr(msg, "being read") != NULL, "the reason is the one read at a time");
    }
    CHECK(send_rows(0, 6, 1, 33, S1) == 0 && wait_frames(ipc, 0, 1) == 0, "S1 asks");
    {
        char msg[128];
        CHECK(last_error(0, msg, sizeof(msg)) == NODUS_ERR_RATE_LIMITED &&
              strstr(msg, "members") != NULL, "a stranger gets no hash list");
    }
    atomic_store(&g_hold, 0);
    CHECK(wait_frames(ipc, 2, 1) == 0, "the member's list arrives");
    {
        nodus_dnac_storage_rows_t r;
        CHECK(nodus_dnac_storage_rows_decode(g_last[2], g_last_len[2], 6, NULL, 0,
                                             NULL, 0, P_LEN, &r) == 0 &&
              r.rows_len == (size_t)(P_LEN * 64u), "exactly 64 x P bytes");
    }
    CHECK(send_rows(3, 6, 1, 34, B) == 0 && wait_frames(ipc, 3, 2) == 0 &&
          last_error(3, NULL, 0) == 0, "after it the next member is served");
    nodus_read_svc_set_stage_hook(NULL, NULL);
    {
        nodus_fair_adm_counters_t c = nodus_fair_adm_counters(nodus_witness_fair_adm(g_w));
        CHECK(c.refused_busy == 1 && c.refused_not_member[NODUS_ADM_HASHLIST] == 1,
              "one refused busy, one refused as a stranger");
        /* wallet node list plan 7.3 N-b: the stranger's rows were built on a
         * reader thread; deliver() in nodus_witness_read_svc.c charged the
         * frames it sent to the strangers' bytes on the loop. Exactly that one
         * answer: the members' two answers and every refusal are not in it.
         * Break: delete the nodus_witness_adm_charge call in that deliver()
         * (0 is charged), or drop `t.rows_stranger` there (the members'
         * answers are charged too). */
        CHECK(c.bytes_charged == (uint64_t)s1_answer_len,
              "the stranger's rows answer was charged to the strangers' bytes, once, "
              "and a member's was not");
    }
    for (int i = 0; i < 4; i++) {
        if (g_sess[i]) nodus_tcp_disconnect(&g_raw, g_sess[i]);
        g_sess[i] = NULL;
    }
    for (int i = 0; i < 10; i++) pump(ipc);
    return 0;
}

/* ── H: rows charged to the address (wallet node list plan 7.3 N-b, N-e) ── */

/* a session whose preface carries the client's address ("ip"), as the core's
 * transport sends it (nodus_chain_backend_ipc.c) */
static int open_session_ip(int idx, nodus_witness_ipc_t *ipc, const char *sock,
                           const ident_t *id, const char *ip) {
    uint8_t first[NODUS_PK_BYTES + 160];
    cbor_encoder_t e;
    cbor_encoder_init(&e, first, sizeof(first));
    cbor_encode_map(&e, 4);
    cbor_encode_cstr(&e, "q");  cbor_encode_cstr(&e, NODUS_WITNESS_IPC_Q_HELLO);
    cbor_encode_cstr(&e, "pk"); cbor_encode_bstr(&e, id->pk, NODUS_PK_BYTES);
    cbor_encode_cstr(&e, "tk"); cbor_encode_bstr(&e, id->tk, NODUS_SESSION_TOKEN_LEN);
    cbor_encode_cstr(&e, "ip"); cbor_encode_cstr(&e, ip);
    g_nframes[idx] = 0;
    free(g_last[idx]);
    g_last[idx] = NULL;
    g_last_len[idx] = 0;
    g_sess[idx] = nodus_tcp_unix_connect(&g_raw, sock, NODUS_TCP_UNIX_UID_SELF);
    if (!g_sess[idx]) return -1;
    if (nodus_tcp_send(g_sess[idx], first, cbor_encoder_len(&e)) != 0) return -1;
    for (int i = 0; i < 10; i++) pump(ipc);
    return 0;
}

static void h_limits(nodus_adm_limits_t *lim, int64_t str_per_sec, int64_t str_burst,
                     int64_t addr_per_sec, int64_t addr_burst) {
    nodus_adm_limits_default(lim);
    for (int k = 0; k < NODUS_ADM_KINDS; k++) {
        lim->kind[k].member_interval_ns = 1000000; lim->kind[k].member_burst = 50;
        if (lim->kind[k].stranger_interval_ns) {
            lim->kind[k].stranger_interval_ns = 1000000; lim->kind[k].stranger_burst = 50;
        }
        lim->kind[k].key_interval_ns = 1000000; lim->kind[k].key_burst = 50;
    }
    lim->stranger_bytes_per_sec = str_per_sec;
    lim->stranger_bytes_burst   = str_burst;
    lim->addr.bytes_per_sec     = addr_per_sec;
    lim->addr.bytes_burst       = addr_burst;
    lim->addr.proof_interval_ns = 0;
    lim->addr.rows_interval_ns  = 0;      /* rows are limited here by bytes only */
    lim->addr.table             = 16;
}

static int test_rows_address(nodus_witness_ipc_t *ipc, const char *sock, ident_t *A,
                             ident_t *S1, ident_t *S2) {
    nodus_cmt_node_t *shell = calloc(1, sizeof(*shell));
    void *saved_node = g_w->cmt_node;
    nodus_adm_limits_t lim;
    nodus_fair_adm_t *adm;
    size_t L;
    char msg[128];
    CHECK(shell != NULL, "alloc");
    shell->mono = shell_mono;
    g_w->cmt_node = shell;
    g_shell_now = 5000 * NS;
    snprintf(g_ctx, sizeof(g_ctx), "H rows to the address");

    /* H1. a stranger's rows answer is charged to the strangers' bytes by
     * exactly the frame sent, and its address gets a slot */
    h_limits(&lim, 2000000, 2000000, 200000, 1000000);
    CHECK(nodus_witness_fair_adm_configure(g_w, &lim) == 0, "limits");
    adm = nodus_witness_fair_adm(g_w);
    CHECK(open_session_ip(0, ipc, sock, S1, "198.51.100.7") == 0, "session");
    CHECK(send_rows(0, 2, 0, 41, S1) == 0 && wait_frames(ipc, 0, 1) == 0 &&
          last_error(0, NULL, 0) == 0, "H1: the stranger's rows are answered");
    L = g_last_len[0];
    CHECK(L > 0 && nodus_fair_adm_counters(adm).bytes_charged == (uint64_t)L,
          "H1: the strangers' bytes were lowered by exactly the frame the client received");
    CHECK(nodus_fair_adm_addr_active(adm, 0) == 1,
          "H1: and the asker's address holds a slot with those bytes");

    /* H2. a member's rows answer is charged to nobody */
    CHECK(open_session_ip(1, ipc, sock, A, "198.51.100.9") == 0 &&
          send_rows(1, 2, 0, 42, A) == 0 && wait_frames(ipc, 1, 1) == 0 &&
          last_error(1, NULL, 0) == 0, "H2: a member's rows are answered");
    CHECK(nodus_fair_adm_counters(adm).bytes_charged == (uint64_t)L,
          "H2: the member's answer was not charged");

    /* a burst that needs more than NODUS_ADM_DEBT_MAX_NS to refill is refused
     * as a setting, for the address and for all strangers: a charge is cut at
     * that time, so such a bucket would never run empty */
    CHECK(L > 60, "H3: the frame is longer than 60 bytes (the two settings below)");
    h_limits(&lim, 2000000, 2000000, 1, (int64_t)L);
    CHECK(nodus_witness_fair_adm_configure(g_w, &lim) != 0,
          "H3: an address burst that never runs empty is refused");
    h_limits(&lim, 1, (int64_t)L, 200000, 1000000);
    CHECK(nodus_witness_fair_adm_configure(g_w, &lim) != 0,
          "H3: and so is a strangers' burst");

    /* H3. the address's byte burst is exactly one such frame (refilled in about
     * 10 s, and the test's clock stands still): after the answer it has nothing
     * left, and the strangers' bucket (burst 10 frames) is not full */
    h_limits(&lim, (int64_t)L, (int64_t)L * 10, ((int64_t)L + 9) / 10, (int64_t)L);
    CHECK(nodus_witness_fair_adm_configure(g_w, &lim) == 0, "limits");
    adm = nodus_witness_fair_adm(g_w);
    CHECK(open_session_ip(2, ipc, sock, S2, "198.51.100.8") == 0 &&
          send_rows(2, 2, 0, 41, S2) == 0 && wait_frames(ipc, 2, 1) == 0 &&
          last_error(2, NULL, 0) == 0, "H3: the first rows of the address are answered");
    CHECK(g_last_len[2] == L && nodus_fair_adm_counters(adm).bytes_charged == (uint64_t)L,
          "H3: charged by exactly the frame");
    CHECK(send_rows(2, 2, 0, 41, S2) == 0 && wait_frames(ipc, 2, 2) == 0 &&
          last_error(2, msg, sizeof(msg)) == NODUS_ERR_RATE_LIMITED &&
          strstr(msg, "share") != NULL,
          "H3: the same address is refused for its SHARE: its bytes are used up "
          "and the strangers' bucket is not full");
    CHECK(nodus_fair_adm_counters(adm).refused_share[NODUS_ADM_ROWS] == 1 &&
          nodus_fair_adm_counters(adm).bytes_charged == (uint64_t)L,
          "H3: counted as a share refusal, nothing more charged");

    /* H4. a job whose connection went away is delivered and charges nothing */
    {
        nodus_read_svc_t *svc = nodus_witness_read_svc_of(g_w);
        const uint64_t delivered0 = nodus_read_svc_counters(svc).delivered;
        CHECK(open_session_ip(3, ipc, sock, S1, "198.51.100.10") == 0, "session");
        atomic_store(&g_hold, 1);
        atomic_store(&g_in_hook, 0);
        nodus_read_svc_set_stage_hook(hold_hook, NULL);
        CHECK(send_rows(3, 2, 0, 43, S1) == 0 && wait_hook(ipc, 1) == 0,
              "H4: the request holds a reader");
        nodus_tcp_disconnect(&g_raw, g_sess[3]);
        g_sess[3] = NULL;
        for (int i = 0; i < 20; i++) pump(ipc);          /* the witness sees the close */
        atomic_store(&g_hold, 0);
        for (int i = 0; i < POLL_ROUNDS &&
             nodus_read_svc_counters(svc).delivered == delivered0; i++) pump(ipc);
        nodus_read_svc_set_stage_hook(NULL, NULL);
        CHECK(nodus_read_svc_counters(svc).delivered == delivered0 + 1,
              "H4: the job was delivered");
        CHECK(nodus_fair_adm_counters(adm).bytes_charged == (uint64_t)L,
              "H4: and nothing was charged: nobody was there to send it to");
    }
    for (int i = 0; i < 4; i++) {
        if (g_sess[i]) nodus_tcp_disconnect(&g_raw, g_sess[i]);
        g_sess[i] = NULL;
    }
    for (int i = 0; i < 10; i++) pump(ipc);
    g_w->cmt_node = saved_node;
    free(shell);
    CHECK(relax_limits() == 0, "the wide buckets again");
    return 0;
}

/* ── D: the proof service ──────────────────────────────────────────────── */

static int g_find_calls;
static nodus_tcp_conn_t *find_none(void *ctx, const uint8_t pk[NODUS_PK_BYTES],
                                   const uint8_t token[NODUS_SESSION_TOKEN_LEN]) {
    (void)ctx; (void)pk; (void)token;
    g_find_calls++;
    return NULL;                       /* the session is gone: nothing is sent */
}

static int test_proof(ident_t *A) {
    snprintf(g_ctx, sizeof(g_ctx), "D proof service");
    {
        const bool succ = g_w->v2_successor;
        g_w->v2_successor = false;
        nodus_witness_state_proof_ensure(g_w);
        CHECK(!nodus_witness_state_proof_enabled(g_w) &&
              g_w->state_proof_db_seen == NULL,
              "not a version-3 chain: nothing starts, no attempt is recorded");
        g_w->v2_successor = true;
        nodus_witness_state_proof_ensure(g_w);
#if NODUS_STATE_PROOF_PRODUCTION_ENABLED
        const struct nodus_state_proof_service *first = g_w->state_proof;
        CHECK(first != NULL &&
              nodus_state_proof_service_idle(g_w->state_proof) ==
                  NODUS_STATE_PROOF_PRODUCTION_READERS,
              "the production start runs the compiled number of readers");
        nodus_witness_state_proof_ensure(g_w);
        CHECK(g_w->state_proof == first, "the next pass keeps the service");
        nodus_witness_state_proof_disable(g_w);
#else
        CHECK(!nodus_witness_state_proof_enabled(g_w),
              "the production switch is off: nothing starts");
#endif
        g_w->v2_successor = succ;
    }
    const nodus_state_proof_limits_t lim = { 2, 1000, 0 };
    CHECK(nodus_witness_state_proof_ensure_with(g_w, &lim) == 1 &&
          nodus_witness_state_proof_enabled(g_w) &&
          nodus_witness_state_proof_ensure_with(g_w, &lim) == 1,
          "the start with explicit limits, and again");
    nodus_state_proof_service_t *svc = g_w->state_proof;
    uint8_t token[NODUS_SESSION_TOKEN_LEN], req[512];
    uint8_t key[64], zero_tag[NODUS_STATE_PROOF_TAG_MAX];
    const uint8_t *keys[1] = { key };
    const size_t klen[1] = { 64 };
    size_t len = 0;
    int ec = 0;
    char em[96];
    nodus_witness_host_t host;
    nodus_tcp_conn_t *conn = calloc(1, sizeof(*conn));
    memset(token, 0x42, sizeof(token));
    memset(key, 0x07, sizeof(key));
    memset(zero_tag, 0, sizeof(zero_tag));
    memset(&host, 0, sizeof(host));
    host.find_session_conn = find_none;
    CHECK(conn != NULL, "alloc");
    CHECK(nodus_dnac_state_proof_request_encode(1, token, 1, keys, klen, 1, req,
                                                sizeof(req), &len) == 0, "request");

    atomic_store(&g_hold, 1);
    atomic_store(&g_in_hook, 0);
    nodus_state_proof_set_stage_hook(hold_hook_sp, NULL);
    /* the combined node's route: no identity on the connection, the session handle */
    g_w->host = &host;
    g_w->req_sess_pk = A->pk;
    g_w->req_sess_token = A->tk;
    nodus_witness_state_proof_handle_ex(g_w, conn, req, len, 1, 10 * NS, 1);
    g_w->req_sess_pk = NULL;
    g_w->req_sess_token = NULL;
    CHECK(nodus_state_proof_service_counters(svc).handed_off == 1,
          "a request from a session-only connection is handed to a reader");
    for (int i = 0; i < 2000 && atomic_load(&g_in_hook) < 1; i++) usleep(1000);
    CHECK(atomic_load(&g_in_hook) == 1, "its reader holds it");
    CHECK(nodus_state_proof_submit_ex(svc, 10 * NS, req, len, 2, zero_tag,
                                      sizeof(zero_tag), 1, &ec, em, sizeof(em)) != 0 &&
          ec == NODUS_ERR_RATE_LIMITED,
          "a stranger's request (keep 1) is refused: one reader is left");
    CHECK(nodus_state_proof_service_counters(svc).refused_busy == 1 &&
          nodus_state_proof_service_idle(svc) == 1, "refused as busy, one reader idle");
    CHECK(nodus_state_proof_submit_ex(svc, 10 * NS, req, len, 3, zero_tag,
                                      sizeof(zero_tag), 0, &ec, em, sizeof(em)) == 0,
          "a member's request takes the last reader");
    CHECK(nodus_state_proof_submit_ex(svc, 10 * NS, req, len, 4, zero_tag,
                                      sizeof(zero_tag), 0, &ec, em, sizeof(em)) != 0 &&
          ec == NODUS_ERR_RATE_LIMITED, "and the next is refused");
    atomic_store(&g_hold, 0);
    for (int i = 0; i < 4000 && nodus_state_proof_service_published(svc) < 2; i++)
        usleep(1000);
    CHECK(nodus_state_proof_service_published(svc) == 2, "both builds finished");
    nodus_state_proof_set_stage_hook(NULL, NULL);
    nodus_witness_state_proof_poll(g_w);
    CHECK(g_find_calls == 1,
          "the answer of the session-routed request looked its session up once");
    nodus_witness_state_proof_disable(g_w);
    g_w->host = NULL;
    free(conn);

    /* Point 5: the marker of the stopped service goes with it, so a database
     * reopened at the same address is started again. Break: delete the line
     * `w->state_proof_db_seen = NULL;` in nodus_witness_state_proof_disable. */
    CHECK(g_w->state_proof_db_seen == NULL, "disable clears the marker");
    CHECK(nodus_witness_state_proof_ensure_with(g_w, &lim) == 1,
          "the same handle is started again after a stop");
    nodus_witness_state_proof_disable(g_w);
    {   /* a FAILED start is not retried on the same handle: one attempt */
        nodus_witness_t *m = calloc(1, sizeof(*m));
        CHECK(m != NULL && sqlite3_open(":memory:", &m->db) == SQLITE_OK, "memory db");
        CHECK(nodus_witness_state_proof_ensure_with(m, &lim) == 0 &&
              m->state_proof_db_seen == (const void *)m->db,
              "an in-memory database cannot start: one attempt is recorded");
        sqlite3_close(m->db);
        free(m);
    }

    /* Point 3, the real two layers: the fair admission and the service's own
     * node-wide bucket, with the production burst. Strangers take all they
     * can (their own part and the one they may borrow); then a member asks and
     * is served by both. Break: in limiter_check use s->rate for the burst
     * (the old bucket of 2 is emptied by the two strangers). */
    {
        const nodus_state_proof_limits_t prod = {
            8, NODUS_STATE_PROOF_PRODUCTION_RATE, NODUS_STATE_PROOF_PRODUCTION_BURST };
        nodus_adm_limits_t al;
        nodus_fair_adm_t *adm;
        ident_t *m1 = mk_ident(301), *s1 = mk_ident(302);
        uint8_t mem[1][64];
        unsigned served = 0;
        const int64_t T = 50 * NS;
        nodus_adm_limits_default(&al);
        adm = nodus_fair_adm_new(&al);
        CHECK(m1 && s1 && adm, "alloc");
        memcpy(mem[0], m1->fp, 64);
        CHECK(nodus_fair_adm_set_members(adm, (const uint8_t (*)[64])mem, 1) == 0 &&
              nodus_witness_state_proof_ensure_with(g_w, &prod) == 1, "service");
        svc = g_w->state_proof;
        for (int i = 0; i < 100; i++)
            if (nodus_fair_adm_admit(adm, NODUS_ADM_PROOF, s1->fp, T) == NODUS_ADM_OK &&
                nodus_state_proof_submit_ex(svc, T, req, len, (uint32_t)(100 + i),
                                            zero_tag, sizeof(zero_tag), 1, &ec,
                                            em, sizeof(em)) == 0)
                served++;
        CHECK(served == 5, "strangers are served 5: their burst of 4 and the borrowed one");
        CHECK(nodus_fair_adm_admit(adm, NODUS_ADM_PROOF, m1->fp, T) == NODUS_ADM_OK &&
              nodus_state_proof_submit_ex(svc, T, req, len, 900, zero_tag,
                                          sizeof(zero_tag), 0, &ec, em,
                                          sizeof(em)) == 0,
              "a member that arrives suddenly is served by both layers");
        for (int i = 0; i < 4000 && nodus_state_proof_service_published(svc) < 6; i++)
            usleep(1000);
        nodus_witness_state_proof_poll(g_w);
        nodus_witness_state_proof_disable(g_w);
        nodus_fair_adm_free(adm);
        free(m1); free(s1);
    }
    return 0;
}

/* ── E: the last session places of the split node ───────────────────────── */

static nodus_tcp_t       g_front;
static nodus_tcp_t       g_cli;
static nodus_tcp_conn_t *g_fc[6];
static int               g_nfc;
static int               g_cli_frames;
static uint8_t           g_cli_last[1024];
static size_t            g_cli_last_len;

static void front_on_accept(nodus_tcp_conn_t *c, void *ctx) {
    (void)ctx;
    if (g_nfc < 6) g_fc[g_nfc++] = c;
}

static void cli_on_frame(nodus_tcp_conn_t *c, const uint8_t *p, size_t len, void *ctx) {
    (void)c; (void)ctx;
    g_cli_frames++;
    g_cli_last_len = len <= sizeof(g_cli_last) ? len : 0;
    if (g_cli_last_len) memcpy(g_cli_last, p, len);
}

static uint8_t g_member_fp[64];
static int     g_calls[6];
static ident_t *g_ids[6];

static void h_dispatch(void *ctx, nodus_tcp_conn_t *conn, const uint8_t *payload,
                       size_t len, const char *method, uint32_t txn) {
    static const uint8_t reply[] = { 0xA1, 0x61, 0x78, 0x18, 0x2A };
    (void)ctx; (void)payload; (void)len; (void)method; (void)txn;
    for (int i = 0; i < 6; i++)
        if (g_ids[i] && conn->peer_id_set &&
            memcmp(conn->peer_id.bytes, g_ids[i]->fp, 64) == 0)
            g_calls[i]++;
    nodus_tcp_send(conn, reply, sizeof(reply));
}
static void h_cc(void *c, nodus_tcp_conn_t *conn, const uint8_t pk[NODUS_PK_BYTES],
                 const uint8_t t[NODUS_SESSION_TOKEN_LEN], const uint8_t *p,
                 size_t l, uint32_t x) {
    (void)c; (void)conn; (void)pk; (void)t; (void)p; (void)l; (void)x;
}
static void h_status(void *c, nodus_witness_ipc_status_t *o) {
    (void)c;
    memset(o, 0, sizeof(*o));
    o->chain_open = true;
}
static int g_member_asks;           /* questions the witness stand-in received */
static int h_member(void *ctx, const nodus_key_t *fp) {
    (void)ctx;
    g_member_asks++;
    return memcmp(fp->bytes, g_member_fp, 64) == 0 ? 1 : 0;
}

static void poll_e(nodus_chain_backend_t *b, nodus_witness_ipc_t *ipc) {
    b->ops->tick(b);
    nodus_witness_ipc_poll(ipc, 3);
    b->ops->tick(b);
    nodus_tcp_poll(&g_front, 3);
    nodus_tcp_poll(&g_cli, 3);
}

static int e_request(nodus_chain_backend_t *b, nodus_witness_ipc_t *ipc, int i,
                     uint32_t txn, int *calls_before, int *frames_before) {
    uint8_t frame[256];
    cbor_encoder_t e;
    *calls_before = g_calls[i];
    *frames_before = g_cli_frames;
    cbor_encoder_init(&e, frame, sizeof(frame));
    cbor_encode_map(&e, 4);
    cbor_encode_cstr(&e, "t");   cbor_encode_uint(&e, txn);
    cbor_encode_cstr(&e, "y");   cbor_encode_cstr(&e, "q");
    cbor_encode_cstr(&e, "q");   cbor_encode_cstr(&e, "dnac_test");
    cbor_encode_cstr(&e, "tok"); cbor_encode_bstr(&e, g_ids[i]->tk, NODUS_SESSION_TOKEN_LEN);
    b->ops->dispatch_dnac(b, g_fc[i], g_ids[i]->pk, g_ids[i]->tk, frame,
                          cbor_encoder_len(&e), "dnac_test", txn);
    for (int r = 0; r < POLL_ROUNDS && g_cli_frames == *frames_before &&
                    g_calls[i] == *calls_before; r++)
        poll_e(b, ipc);
    for (int r = 0; r < 30; r++) poll_e(b, ipc);
    return 0;
}

static int is_no_witness(void) {
    nodus_tier2_msg_t m;
    int ok;
    memset(&m, 0, sizeof(m));
    ok = g_cli_last_len && nodus_t2_decode(g_cli_last, g_cli_last_len, &m) == 0 &&
         m.type == 'e' && strcmp(m.error_msg, NODUS_CHAIN_NO_WITNESS_MSG) == 0;
    nodus_t2_msg_free(&m);
    return ok;
}

static int test_places(void) {
    snprintf(g_ctx, sizeof(g_ctx), "E session places");
    char wsock[NODUS_TCP_UNIX_PATH_MAX], fsock[NODUS_TCP_UNIX_PATH_MAX];
    nodus_witness_ipc_sock_path(g_dir2, wsock, sizeof(wsock));
    snprintf(fsock, sizeof(fsock), "%s/front.sock", g_dir2);
    for (int i = 0; i < 6; i++) g_ids[i] = mk_ident(100 + (unsigned)i);
    memcpy(g_member_fp, g_ids[3]->fp, 64);          /* session 3 is the member */

    nodus_witness_ipc_handlers_t h;
    memset(&h, 0, sizeof(h));
    h.dispatch_dnac = h_dispatch;
    h.cc_collect = h_cc;
    h.status = h_status;
    h.member = h_member;
    nodus_witness_ipc_t *ipc = nodus_witness_ipc_new(&h);
    CHECK(ipc && nodus_witness_ipc_listen(ipc, wsock) == 0, "witness listener");
    nodus_tcp_init(&g_front, -1);
    nodus_tcp_init(&g_cli, -1);
    g_front.on_accept = front_on_accept;
    g_cli.on_frame = cli_on_frame;
    CHECK(nodus_tcp_unix_listen(&g_front, fsock, NODUS_TCP_UNIX_UID_SELF) == 0, "front");
    for (int i = 0; i < 5; i++) {
        CHECK(nodus_tcp_unix_connect(&g_cli, fsock, NODUS_TCP_UNIX_UID_SELF) != NULL,
              "client connect");
        for (int r = 0; r < POLL_ROUNDS && g_nfc < i + 1; r++) nodus_tcp_poll(&g_front, 3);
        CHECK(g_nfc == i + 1, "client accepted");
    }
    nodus_chain_backend_t *b = NULL;
    CHECK(nodus_chain_backend_ipc_open(g_dir2, &b) == 0 && b, "backend");
    nodus_chain_backend_ipc_test_set_places(b, 3, 1);   /* 3 places, the last 1 for members */
    for (int r = 0; r < POLL_ROUNDS && !b->ops->chain_open(b); r++) poll_e(b, ipc);
    CHECK(b->ops->chain_open(b), "control connection up");

    int cb, fb;
    /* sessions 0 and 1: strangers, the first two places */
    for (int i = 0; i < 2; i++) {
        e_request(b, ipc, i, (uint32_t)(10 + i), &cb, &fb);
        CHECK(g_calls[i] == cb + 1, "a stranger gets one of the first places");
    }
    /* Point 4: an open question that is not answered is asked again once it
     * is older than the limit. The two requests of session 2 are sent with NO
     * poll between them (so the first question cannot have been answered) and
     * 5 ms apart with a limit of 1 ms; the witness stand-in must receive TWO
     * questions. Break: delete the age test in ipc_member_verdict (the second
     * request then finds the key "already asked" and nothing is asked). */
    {
        uint8_t fr[256];
        cbor_encoder_t e;
        int before = g_member_asks;
        nodus_chain_backend_ipc_test_set_ask_age(b, 1);
        for (int k = 0; k < 2; k++) {
            cbor_encoder_init(&e, fr, sizeof(fr));
            cbor_encode_map(&e, 4);
            cbor_encode_cstr(&e, "t");   cbor_encode_uint(&e, (uint64_t)(15 + k));
            cbor_encode_cstr(&e, "y");   cbor_encode_cstr(&e, "q");
            cbor_encode_cstr(&e, "q");   cbor_encode_cstr(&e, "dnac_test");
            cbor_encode_cstr(&e, "tok"); cbor_encode_bstr(&e, g_ids[2]->tk, NODUS_SESSION_TOKEN_LEN);
            b->ops->dispatch_dnac(b, g_fc[2], g_ids[2]->pk, g_ids[2]->tk, fr,
                                  cbor_encoder_len(&e), "dnac_test", (uint32_t)(15 + k));
            if (k == 0) usleep(5000);
        }
        for (int r = 0; r < 60; r++) poll_e(b, ipc);
        CHECK(g_member_asks == before + 2,
              "an unanswered question is asked again after its age limit");
        nodus_chain_backend_ipc_test_set_ask_age(b, NODUS_CHAIN_IPC_MEMBER_ASK_AGE_MS);
    }
    /* Point 6: the test seams ignore a backend that is not the IPC one's. A
     * fake backend with other ops, followed by a canary, must be left alone.
     * Break: replace ipc_only(b) by a plain cast in the seams. */
    {
        static struct { nodus_chain_backend_t base; uint8_t canary[8192]; } fake;
        static nodus_chain_backend_ops_t other_ops;
        uint8_t want[8192];
        fake.base.ops = &other_ops;
        memset(fake.canary, 0xA5, sizeof(fake.canary));
        memcpy(want, fake.canary, sizeof(want));
        nodus_chain_backend_ipc_test_set_places(&fake.base, 5, 2);
        nodus_chain_backend_ipc_test_set_ask_age(&fake.base, 9);
        CHECK(fake.base.ops == &other_ops && memcmp(fake.canary, want, sizeof(want)) == 0,
              "a backend that is not the IPC one's is not written to");
    }
    /* session 2: a stranger asks for the last place */
    e_request(b, ipc, 2, 20, &cb, &fb);
    CHECK(g_calls[2] == 0 && is_no_witness(), "a stranger's first request for the last place is refused");
    e_request(b, ipc, 2, 21, &cb, &fb);
    CHECK(g_calls[2] == 0 && is_no_witness(),
          "and the second too: the witness said it is not a member");
    /* session 3: the member: the first request raises the question */
    e_request(b, ipc, 3, 30, &cb, &fb);
    CHECK(g_calls[3] == 0 && is_no_witness(), "a member's first request raises the question");
    /* 200 other keys ask through another connection meanwhile */
    {
        static uint8_t pk[NODUS_PK_BYTES];
        const int asks = g_member_asks;
        uint8_t fr[256];
        cbor_encoder_t e;
        for (int k = 0; k < 200; k++) {
            memcpy(pk, g_ids[2]->pk, sizeof(pk));
            pk[0] = (uint8_t)k;
            pk[1] = 0xEE;
            cbor_encoder_init(&e, fr, sizeof(fr));
            cbor_encode_map(&e, 4);
            cbor_encode_cstr(&e, "t");   cbor_encode_uint(&e, (uint64_t)(1000 + k));
            cbor_encode_cstr(&e, "y");   cbor_encode_cstr(&e, "q");
            cbor_encode_cstr(&e, "q");   cbor_encode_cstr(&e, "dnac_test");
            cbor_encode_cstr(&e, "tok"); cbor_encode_bstr(&e, g_ids[2]->tk, NODUS_SESSION_TOKEN_LEN);
            b->ops->dispatch_dnac(b, g_fc[2], pk, g_ids[2]->tk, fr,
                                  cbor_encoder_len(&e), "dnac_test", (uint32_t)(1000 + k));
            for (int r = 0; r < POLL_ROUNDS && g_member_asks < asks + k + 1; r++)
                poll_e(b, ipc);
            CHECK(g_member_asks == asks + k + 1, "each of the other keys is asked about");
        }
        for (int r = 0; r < 30; r++) poll_e(b, ipc);
    }
    e_request(b, ipc, 3, 31, &cb, &fb);
    CHECK(g_calls[3] == 1, "the second finds the answer yes and is forwarded");
    /* session 4: a member would not matter now: all places are taken */
    memcpy(g_member_fp, g_ids[4]->fp, 64);
    e_request(b, ipc, 4, 40, &cb, &fb);
    e_request(b, ipc, 4, 41, &cb, &fb);
    CHECK(g_calls[4] == 0 && is_no_witness(), "with every place taken even a member is refused");

    b->ops->close(b);

    /* one member cannot take every place kept for members */
    b = NULL;
    CHECK(nodus_chain_backend_ipc_open(g_dir2, &b) == 0 && b, "backend 2");
    nodus_chain_backend_ipc_test_set_places(b, 4, 3);
    for (int r = 0; r < POLL_ROUNDS && !b->ops->chain_open(b); r++) poll_e(b, ipc);
    CHECK(b->ops->chain_open(b), "control connection 2 up");
    {
        ident_t *keep1 = g_ids[1], *keep2 = g_ids[2];
        e_request(b, ipc, 0, 50, &cb, &fb);
        CHECK(g_calls[0] == cb + 1, "a stranger takes the one common place");
        memcpy(g_member_fp, g_ids[3]->fp, 64);
        g_ids[1] = g_ids[2] = NULL;          /* connections 1, 2, 3: one key */
        g_calls[3] = 0;
        for (int i = 1; i <= 3; i++) {
            nodus_tcp_conn_t *own = g_fc[3];
            g_fc[3] = g_fc[i];
            e_request(b, ipc, 3, (uint32_t)(60 + 2 * i), &cb, &fb);
            e_request(b, ipc, 3, (uint32_t)(61 + 2 * i), &cb, &fb);
            g_fc[3] = own;
            CHECK(g_calls[3] == (i < 3 ? i : 2),
                  "one member gets two sessions, its third is refused");
        }
        CHECK(is_no_witness(), "with the usual answer");
        g_ids[1] = keep1;
        g_ids[2] = keep2;
        memcpy(g_member_fp, g_ids[4]->fp, 64);
        g_calls[4] = 0;
        e_request(b, ipc, 4, 70, &cb, &fb);
        e_request(b, ipc, 4, 71, &cb, &fb);
        CHECK(g_calls[4] == 1, "the last place is there for another member");
    }

    b->ops->close(b);
    nodus_witness_ipc_free(ipc);
    nodus_tcp_close(&g_cli);
    nodus_tcp_close(&g_front);
    for (int i = 0; i < 6; i++) free(g_ids[i]);
    return 0;
}

int main(void) {
    if (test_pure() != 0) return 1;
    if (test_share() != 0) return 1;

    ident_t *A = mk_ident(201), *B = mk_ident(202), *Prev = mk_ident(203),
            *Old = mk_ident(204), *S1 = mk_ident(205), *S2 = mk_ident(206);
    CHECK(A && B && Prev && Old && S1 && S2, "alloc");

    g_w = calloc(1, sizeof(*g_w));
    CHECK(g_w != NULL, "alloc");
    snprintf(g_dir, sizeof(g_dir), "/tmp/test_fair_admission_XXXXXX");
    snprintf(g_dir2, sizeof(g_dir2), "/tmp/test_fair_admission2_XXXXXX");
    CHECK(mkdtemp(g_dir) != NULL && mkdtemp(g_dir2) != NULL, "tmpdir");
    snprintf(g_w->data_path, sizeof(g_w->data_path), "%s", g_dir);
    uint8_t c16[16];
    memset(c16, 0x48, sizeof(c16));
    CHECK(nodus_witness_create_chain_db(g_w, c16) == 0 &&
          nodus_witness_db_migrate_v2s20(g_w) == 0, "fixture database");
    {
        const ident_t *s24[2] = { A, B }, *s23[2] = { Prev, A }, *s22[1] = { Old };
        CHECK(plant_set(24 * E_LEN, s24, 2) == 0 && plant_set(23 * E_LEN, s23, 2) == 0 &&
              plant_set(22 * E_LEN, s22, 1) == 0, "sets 24E, 23E, 22E");
        /* the tip is P = 24 E: H = 24 E; segment 1 for table 6 */
        CHECK(plant_blocks(P_LEN) == 0, "P blocks");
        CHECK(sqlx("INSERT INTO v2_storage_segments (k, root, published_height) "
                   "VALUES (1, zeroblob(64), 5)") == 0, "segment 1");
    }

    char wsock[NODUS_TCP_UNIX_PATH_MAX];
    nodus_witness_ipc_sock_path(g_dir, wsock, sizeof(wsock));
    nodus_witness_ipc_handlers_t h;
    nodus_witness_ipc_handlers_for(g_w, &h);
    nodus_witness_ipc_t *ipc = nodus_witness_ipc_new(&h);
    CHECK(ipc && nodus_witness_ipc_listen(ipc, wsock) == 0, "the witness's own listener");
    nodus_tcp_init(&g_raw, -1);
    g_raw.on_frame = raw_on_frame;

    CHECK(relax_limits() == 0, "wide buckets for B, C and D");
    CHECK(test_class(ipc, wsock, A, Prev, Old) == 0, "B");
    CHECK(test_readers(ipc, wsock, A, B, S1, S2) == 0, "C");
    CHECK(test_rows_address(ipc, wsock, A, S1, S2) == 0, "H");
    CHECK(test_proof(A) == 0, "D");
    CHECK(test_binding(A) == 0, "G");

    nodus_witness_read_svc_disable(g_w);
    nodus_tcp_close(&g_raw);
    nodus_witness_ipc_free(ipc);
    CHECK(test_places() == 0, "E");

    nodus_fair_adm_free(g_w->fair_adm);
    sqlite3_close(g_w->db);
    free(g_w);
    rmrf(g_dir);
    rmrf(g_dir2);
    for (int i = 0; i < NSESS; i++) free(g_last[i]);
    free(A); free(B); free(Prev); free(Old); free(S1); free(S2);
    printf("test_fair_admission: %d checks passed\n", g_checks);
    return 0;
}
