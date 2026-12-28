/**
 * @file nodus/tests/test_light_storage_chain.c
 * @brief Light storage node, package 7 step 1, plan rows T10, the chain part
 *        of T13 and the cases of T3 where the refresh decides what to do next
 *        (docs/plans/approved/2026-12-23-light-storage-node.md section 10):
 *        tools/nodus_light_storage.c (what the two threads share) and
 *        tools/nodus_light_storage_chain.c (the refresh, when it runs, the
 *        sessions), driven by SCRIPTED NODES over a generation-8 state built
 *        in this file (the fixture of test_storage_assign_verify.c, copied:
 *        it is file-static there).
 *
 * ── WHAT IT PROVES, group by group ──────────────────────────────────────
 *  A  first refresh from nothing: one proof, every list once, the registry
 *     rows, the keys of both sets once (128 a request), a second build with
 *     them, storage.db written in one transaction, the hub's context,
 *     status and hold list (compared with the holders of nodus_sa_holders).
 *  B  a second refresh fetches only what grew: segments from the last key
 *     held (`after` = that k), members / sets / chain config / keys not at
 *     all (requests counted).
 *  C  a later chain-config vote that sorts BEFORE a row already held: the
 *     whole list is read again (no `after`), the context holds it in order.
 *  D  a node that hides an R row, rows of another height, a dropped row (with
 *     and without a cache), a proof that does not verify, a malformed
 *     answer: another node; the old context stays; blame counted as the
 *     header says (none for another height).
 *  E  all nodes silent / rate limited / "unknown DNAC method" / old: no
 *     context, the old one stays, every wait named and bounded (the total
 *     is compared with NLSC_WAIT_BUDGET_NS; time is this file's counter);
 *     nodes that recover after a wait; header h + 1 not there yet (only
 *     h + 1 is ever asked for) and never there.
 *  F  publication rules: an older result never replaces a newer one; the
 *     latest trusted height only rises; files are paused from a header of a
 *     newer EPOCH (a newer header of the same epoch pauses nothing, group P);
 *     a context in use while it is replaced is freed by its last
 *     user (threads; build with -DNODUS_LS_TSAN=ON for ThreadSanitizer).
 *  G  askers: unknown, active, exiting, left out; more than 127; own key
 *     dropped from the askers; every proof's keys strictly ascending 1..128
 *     including this node's.
 *  H  members: one that left at the boundary (released, still in set(H-E)),
 *     one that left before its first set (out only from two epochs after the
 *     epoch of its exit; break: own_state without the exit height),
 *     one exchanged with the set size unchanged, a proof refused during that
 *     change (stale rows of an older height: no fault; labelled with the
 *     proof's height: a bad node).
 *  I  storage.db: lost, damaged, of another chain, of another schema, disk
 *     error (locked file), a restart that reads it (nothing believed without
 *     a new proof; a tampered stored list is dropped, not blamed on a node).
 *  J  the chain cannot carry the role: epoch length 15 against 720 and the
 *     other way, row 202 missing / doubled, a newer generation (update
 *     required), an older generation (an older node: no fault).
 *  K  when a refresh runs and when the sessions are open (tables), the
 *     schedule for the first, a middle and the last member at 5 and 1024
 *     members and after a change of the set, the boundary refresh in place
 *     of the ordinary one, probe and asker at once, the retry floor.
 *  L  the deletion decision, every condition one by one, and the height
 *     advancing between the decision and the file.
 *  M  the downloader's light-block requests through the hub; the mutex is
 *     free during every callback (nls_idle inside each scripted node).
 *  R  the storage-offline rule (chain setting 28, storage-offline plan 5.4
 *     point 5): the rule at H the context computes (no row, a voted 2 or 73 =
 *     the old rule; 3, 24, 72 = the new rule, a row of 3 included; a row that
 *     takes effect after H is not yet the rule) and that this node is skipped
 *     exactly when its counter has reached THAT limit (counters from 2 to
 *     below and at / above it); a setting the program does not know in effect
 *     at H (ids 29, 203, 255) = "update required", in effect later = nothing
 *     yet, ids inside the economic band and 28 are known.
 *  P  one state proof per epoch (decision 2026-12-25, docs/plans/decisions/
 *     2026-12-25-light-storage-proof-per-epoch.md): boundary_of and the
 *     announced height of the hub; files pause only for a newer EPOCH; askers
 *     counted in epochs (kept for the epoch of the last request and the one
 *     after, tries used up = quiet until the next epoch, a mark against a
 *     context that is no longer current causes nothing); the look at the own
 *     registry row (same, changed, left out, silent, rate limited, malformed,
 *     older than the proof, a lying node); a context that lacks the seats of
 *     H + 2 or member keys is completed soon (a key request that got no
 *     answer, was malformed or had a rejected key is reported, "none of them
 *     kept" and a short answer are not); a whole BOUNDARY against the
 *     scheduler with the block times measured on a quiet chain (H + 1 4.4 s,
 *     H + 2 4.6 s after it, then 64.6 s), at 4.7 s and at 64.6 s a block, with the
 *     validators asked every 2 s near the boundary, also when the first node
 *     asked is a block behind and when the validators change at H: the
 *     context of H is published before the first validator's probe (tip H + 2,
 *     10 s) runs out, one proof (two when the first node was behind), no look
 *     for a header; a negative control with the old ask gap of 60 s fails that
 *     bound. K: the announced epoch starts the refresh at once (start delay of
 *     the place, the epoch and its stamp follow the highest height, a published
 *     refresh still in the old epoch is asked again after 2 s three times and
 *     then per interval, a failed one counts nothing and waits the retry
 *     floor, a header is looked for first only when a whole epoch was missed
 *     and later only per interval after a failed refresh, no context: the look
 *     is offered when the refresh must wait). Changed existing checks, with the
 *     reason: F (a newer header of the same epoch no longer pauses files), G
 *     (askers need a context to be found missing in, the max-age parameters are
 *     gone), K (a header is looked for only for a reason, a newer header of the
 *     same epoch starts no refresh, NLSC_WHY_HEADER is gone; the look "at once"
 *     for an announced newer epoch is gone, the refresh comes at once instead;
 *     nlsc_boundary_delay_ns takes the boundary). Nothing else was weakened. The
 *     scheduler cases of P use the pure functions only (the loop of the program
 *     is driven by the same state, nlsc_sched_in_t). Compile flags: none (E =
 *     DNAC_EPOCH_LENGTH, 15 in the short build; no literal 720). Leaves nothing
 *     behind. Can pass falsely: the boundary case is a model of the loop and of
 *     the refresh's waits (the loop's bookkeeping is the helpers it calls,
 *     nlsc_note_check and nlsc_note_refresh), not the thread itself; the ask
 *     gaps are a copy of the host's rule, pinned in test_light_storage_host.
 *
 * ── PARAMETERS ──────────────────────────────────────────────────────────
 *  E = DNAC_EPOCH_LENGTH of the build (720 shipped, 15 in the short-epoch
 *  build); P is not used. h = 8E + 3 (H = 8E), sets 6E, 7E, 8E, 12 registered
 *  nodes, 11 segments, R(H - E) = 6, R(H) = 5; 3 scripted nodes unless a case
 *  says otherwise; threads: 4 readers, 400 contexts. 1024 members only in
 *  the pure schedule. Time is the file's own counter (env.now); nothing
 *  sleeps. Every loop of a thread case is bounded and the expiry of its
 *  bound fails the case.
 *
 * ── WHAT IT LEAVES BEHIND ───────────────────────────────────────────────
 *  A mkdtemp directory under $TMPDIR with storage.db files, removed at the
 *  end (also on a failed check). Nothing else.
 *
 * ── HOW IT CAN PASS FALSELY ─────────────────────────────────────────────
 *  - The fixture's roots come from the same trie library the module calls;
 *    the chain's own roots are pinned by test_storage_assign / test_hf9_kat.
 *  - The scripted node pages and filters `after` itself; a wrong `after`
 *    would be a wrong test, not a wrong module (the keys asked are logged
 *    and checked against the last row of the previous page).
 *  - The holders used as the expected hold list come from nodus_sa_holders,
 *    which the module's own context uses: the hold LIST is compared with
 *    the module's, the holders function is pinned by test_storage_assign.
 *  - The thread case proves no use-after-free under ASan and no data race
 *    under TSan only when built that way; in a plain build it proves the
 *    counts (every context destroyed exactly once, never while held).
 *  - The "mutex free" assertion is a try-lock at callback entry: it proves
 *    the module does not hold the hub's mutex across a callback, not that
 *    no other lock exists.
 *
 * ── MUTATIONS (one line each; apply, build -Werror, run, expect the group) ─
 *  M1  chain.c attempt(): `pf.h + 1 < latest.height` -> `0` .......... E old
 *  M2  chain.c attempt(): header_at(pf.h + 1) -> header_at(pf.h) ...... E, A
 *  M3  chain.c nlsc_refresh(): `wrong[node] = 1` removed ............... D
 *  M4  chain.c attempt(): segments always read whole (`st->have[L_SEG]`
 *      test dropped) ................................................... B
 *  M5  chain.c attempt(): cc read with `prefix` as segments ............ C
 *  M6  chain.c attempt() default case: `rc = A_AGAIN` -> `rc = A_WRONG`
 *      for a cached list .............................................. I
 *  M7  chain.c nlsc_refresh(): `NLSC_ROUND_WAIT_NS << round` -> constant
 *      0 (no wait) ..................................................... E
 *  M8  chain.c do_wait(): the budget clamp removed ..................... E
 *  M9  chain.c status/own row UNKNOWN branch removed ................... G
 *  M10 light_storage.c nls_publish(): `<` -> `<=` in the stale test .... F
 *  M11 light_storage.c nls_note_trusted(): `>` -> `!=` ................. F
 *  M12 light_storage.c nls_ctx_release(): drop the `--c->refs` ......... F
 *  M13 light_storage.c nls_next_delete(): height_unchanged = 1 ......... L
 *  M14 chain.c nlsc_boundary_delay_ns(): drop the `place + seats` test . K
 *  M15 chain.c nlsc_sched(): the boundary test dropped (every newer header
 *      of the same epoch starts a refresh again) ....................... K, P
 *  M16 chain.c nlsc_db_open(): IO also deletes the file ................ I
 *  M17 chain.c attempt(): `if (pf.generation < ...) SOFT` removed ...... J
 *  M18 chain.c fetch_list(): the NLSC_LIST_MAX_BYTES test removed (the case
 *      ends only when memory does: run it with ulimit -v) .............. D
 *  M20 chain.c attempt(): every asker goes to nls_askers_included (`if (!g ||
 *      g->state == NODUS_SA_REG_UNKNOWN)` to `if (0)`) ................. G
 *  M21 nodus_light_storage.c nls_askers_left_out(): `++a->left_out >=` to
 *      `0 >=` (asked for without an end) .............................. G
 *  M19 chain.c nlsc_refresh(): nls_askers_included called right after
 *      nls_askers_pick ................................................. G
 *  M20 chain.c attempt(): header_step never doubled .................... E
 *  M21 chain.h NLSC_WAIT_BUDGET_NS 60 s ................................ E
 *  M22 chain.c own_state(): EXITING only with in_h ..................... H
 *  M24 chain.c attempt(): `pf.generation > ...` -> A_ROLE ............. J
 *  M25 chain.c attempt(): the question for header h removed ........... E
 *  M26 chain.c nlsc_refresh(): the cursor moves only on A_DONE ......... E
 *  M27 chain.c fetch_list(): the deadline test removed ................. D
 *  M28 chain.c fetch_list(): `memcmp(next, after, nl) <= 0` test removed D
 *  M29 chain.c nlsc_serve_requests(): start 0 .......................... M
 *  M30 light_storage.c nls_publish(): epoch_wanted cleared only when
 *      covered ......................................................... F
 *  M31 chain.c nlsc_sched(): the probe always at now_ns ................ K
 *  M32 chain.c nlsc_refresh(): `from` taken anew for every try ......... D
 *  M33 chain.c nlsc_serve_requests(): lb_last never found .............. M
 *  M34 chain.c attempt(): header h not noted ........................... E
 *  M23 chain.c seats_for(): `if (wr == 1)` -> always A_SOFT (no wait) .. H
 *  M35 chain.c serve_hash_lists(): the `memcmp(calc, root, 64) == 0` test
 *      removed (a list that is not the proven one is handed over) ...... N
 *  M36 chain.c hl_wanted(): `|| c->sa->hold[i] + 1 == k` -> `|| 1` (a list
 *      is asked of the nodes for any published k) ...................... N
 */

#include "nodus_light_storage_chain.h"

#include "crypto/hash/qgp_sha3.h"
#include "dnac/dnac.h"
#include "dnac/domain_wire.h"
#include "dnac/ledger_ids.h"
#include "dnac/ledger_roots_v2.h"
#include "evm/trie/evm_trie.h"
#include "evm/trie/evm_trie_full.h"
#include "evm/trie/evm_trie_proof.h"

#include <pthread.h>
#include <sched.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define E_LEN   ((uint64_t)DNAC_EPOCH_LENGTH)
#define NMX     1100u
#define ME      3u
#define ASKER   5u

static int g_checks = 0;
static char g_ctx[160] = "(setup)";

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s [%s]\n", __FILE__, \
                __LINE__, (msg), g_ctx); \
        return 1; \
    } \
    g_checks++; \
} while (0)

/* ── the nodes ───────────────────────────────────────────────────────── */

static uint8_t g_pk[NMX][DNAC_PUBKEY_SIZE];
static uint8_t g_fp[NMX][64];
static uint8_t g_stranger[64];

static void put_be64(uint64_t v, uint8_t *o) {
    for (int i = 7; i >= 0; i--) { o[i] = (uint8_t)v; v >>= 8; }
}
static void put_be32(uint32_t v, uint8_t *o) {
    o[0] = (uint8_t)(v >> 24); o[1] = (uint8_t)(v >> 16);
    o[2] = (uint8_t)(v >> 8);  o[3] = (uint8_t)v;
}

static int nodes_init(void) {
    for (unsigned i = 0; i < NMX; i++) {
        for (size_t j = 0; j < DNAC_PUBKEY_SIZE; j++)
            g_pk[i][j] = (uint8_t)(i * 37u + j * 11u + 5u);
        g_pk[i][0] = (uint8_t)(i & 0xff);
        g_pk[i][1] = (uint8_t)(i >> 8);
        g_pk[i][2] = 0xC3;
        if (qgp_sha3_512(g_pk[i], DNAC_PUBKEY_SIZE, g_fp[i]) != 0) return -1;
    }
    const uint8_t s[] = "pkg7-stranger";
    return qgp_sha3_512(s, sizeof(s), g_stranger);
}

static int idx_of_fp(const uint8_t fp[64]) {
    for (unsigned i = 0; i < NMX; i++)
        if (memcmp(g_fp[i], fp, 64) == 0) return (int)i;
    return -1;
}

/* ── the spec of one chain state ─────────────────────────────────────── */

typedef struct { uint8_t param; uint64_t v, eff, cb, nonce; } ccs_t;

typedef struct {
    uint64_t epoch;
    size_t   n;
    unsigned m[16];
    uint32_t fs[16];
    uint64_t gr[16];
} setspec_t;

typedef struct {
    unsigned  nm;               /* registered nodes 0..nm-1                 */
    uint64_t  h;
    ccs_t     cc[24];
    size_t    ncc;
    setspec_t set[4];
    size_t    nset;
    uint64_t  seg_pub[40];
    size_t    nseg;
    uint8_t   reg_status[16];
    uint64_t  me_exit;          /* exit height of this node's row; 0 = the usual */
} spec_t;

static void spec_cc(spec_t *s, uint8_t p, uint64_t v, uint64_t eff,
                    uint64_t nonce) {
    s->cc[s->ncc++] = (ccs_t){ p, v, eff, eff, nonce };
}

static setspec_t *spec_set(spec_t *s, uint64_t epoch, const unsigned *m,
                           size_t n) {
    setspec_t *x = &s->set[s->nset++];
    memset(x, 0, sizeof(*x));
    x->epoch = epoch;
    x->n = n;
    for (size_t i = 0; i < n; i++) x->m[i] = m[i];
    return x;
}

/* The base chain: h = 8E + 3; sets 6E (0..7), 7E (0..9), 8E (0..10); node 2
 * skipped in set(8E); 11 segments, the last published after H. */
static void spec_base(spec_t *s) {
    static const unsigned m8[8] = { 0, 1, 2, 3, 4, 5, 6, 7 };
    static const unsigned m10[10] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9 };
    static const unsigned m11[11] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
    memset(s, 0, sizeof(*s));
    s->nm = 12;
    s->h = 8 * E_LEN + 3;
    spec_cc(s, 24, 1, 5 * E_LEN + 2, 2);
    spec_cc(s, 25, 6, 7 * E_LEN, 3);
    spec_cc(s, 25, 5, 8 * E_LEN, 4);
    spec_cc(s, 202, E_LEN, 0, 0);
    spec_set(s, 6 * E_LEN, m8, 8);
    spec_set(s, 7 * E_LEN, m10, 10)->fs[6] = 1;
    setspec_t *c = spec_set(s, 8 * E_LEN, m11, 11);
    c->fs[2] = 3;
    c->gr[4] = 8 * E_LEN + 10;
    for (int k = 0; k < 4; k++) s->seg_pub[s->nseg++] = 5 * E_LEN;
    for (int k = 0; k < 4; k++) s->seg_pub[s->nseg++] = 6 * E_LEN;
    for (int k = 0; k < 2; k++) s->seg_pub[s->nseg++] = 7 * E_LEN;
    s->seg_pub[s->nseg++] = 8 * E_LEN + 2;
    for (unsigned i = 0; i < 16; i++) s->reg_status[i] = DNA_V2_STORAGE_ACTIVE;
    s->reg_status[ASKER] = DNA_V2_STORAGE_EXITING;
}

static void seg_root_of(uint64_t k, uint8_t out[64]) {
    uint8_t pre[16] = "pkg7-seg........";
    put_be64(k, pre + 8);
    (void)qgp_sha3_512(pre, sizeof(pre), out);
}

/* ── the in-memory node store of the registry trie ───────────────────── */

typedef struct { uint8_t d[64]; uint8_t *rlp; size_t n; } mnode_t;
typedef struct { mnode_t *v; size_t n, cap; } mstore_t;

static int ms_get(void *ctx, const uint8_t dg[64], uint8_t **rlp, size_t *len) {
    mstore_t *s = ctx;
    for (size_t i = 0; i < s->n; i++)
        if (memcmp(s->v[i].d, dg, 64) == 0) {
            uint8_t *c = malloc(s->v[i].n);
            if (!c) return -2;
            memcpy(c, s->v[i].rlp, s->v[i].n);
            *rlp = c;
            *len = s->v[i].n;
            return 0;
        }
    return 1;
}

static int ms_put(void *ctx, const uint8_t dg[64], const uint8_t *rlp,
                  size_t len) {
    mstore_t *s = ctx;
    for (size_t i = 0; i < s->n; i++)
        if (memcmp(s->v[i].d, dg, 64) == 0) return 0;
    if (s->n == s->cap) {
        size_t nc = s->cap ? s->cap * 2 : 64;
        mnode_t *nv = realloc(s->v, nc * sizeof(*nv));
        if (!nv) return -2;
        s->v = nv;
        s->cap = nc;
    }
    s->v[s->n].rlp = malloc(len);
    if (!s->v[s->n].rlp) return -2;
    memcpy(s->v[s->n].rlp, rlp, len);
    memcpy(s->v[s->n].d, dg, 64);
    s->v[s->n].n = len;
    s->n++;
    return 0;
}

static void ms_free(mstore_t *s) {
    for (size_t i = 0; i < s->n; i++) free(s->v[i].rlp);
    free(s->v);
    memset(s, 0, sizeof(*s));
}

static int trie_root2(const uint8_t *keys, size_t klen,
                      const uint8_t (*vals)[64], size_t n, uint8_t root[64],
                      mstore_t *keep) {
    mstore_t ms;
    memset(&ms, 0, sizeof(ms));
    evm_trie_store_t st = { &ms, ms_get, ms_put };
    uint8_t empty[64], inc[64], full[64];
    evm_trie_t *t = NULL;
    int rc = -1;
    if (evm_trie_empty_root(empty) != 0 || evm_trie_open(&st, empty, &t) != 0)
        goto out;
    for (size_t i = 0; i < n; i++)
        if (evm_trie_set(t, keys + i * klen, klen, vals[i], 64) != 0) goto out;
    if (evm_trie_commit(t, inc) != 0) goto out;
    {
        evm_trie_full_kv *kv = n ? malloc(n * sizeof(*kv)) : NULL;
        if (n && !kv) goto out;
        for (size_t i = 0; i < n; i++) {
            kv[i].key = keys + i * klen;
            kv[i].key_len = klen;
            kv[i].val = vals[i];
            kv[i].val_len = 64;
        }
        int frc = evm_trie_full_root(kv, n, 1, EVM_TRIE_FULL_SHA3_512, full);
        free(kv);
        if (frc != 0 || memcmp(inc, full, 64) != 0) goto out;
    }
    memcpy(root, inc, 64);
    rc = 0;
out:
    evm_trie_close(t);
    if (rc == 0 && keep) *keep = ms; else ms_free(&ms);
    return rc;
}

/* ── one chain state as nodes would serve it ─────────────────────────── */

typedef struct {
    spec_t   sp;
    uint8_t *members, *sets, *segs, *cc;
    size_t   members_len, sets_len, segs_len, cc_len;
    uint64_t h;
    uint8_t  lr[64], app_hash[64];
    dna_v2_proof_step_t steps[DNA_V2_PROOF_STEPS_MAX];
    size_t   n_steps;
    uint8_t  roots[5][64];             /* registry sets segs cc stmem       */
    mstore_t ms;                       /* the registry trie's nodes         */
} world_t;

static void world_free(world_t *w) {
    free(w->members); free(w->sets); free(w->segs); free(w->cc);
    ms_free(&w->ms);
    memset(w, 0, sizeof(*w));
}

static void reg_row_bytes(unsigned i, uint8_t status, uint64_t me_exit, uint8_t *p) {
    memcpy(p, g_fp[i], 64);
    memset(p + 64, (int)(0x50 + (i & 0x0f)), 64);
    put_be64(1000u + i, p + 128);
    p[136] = status;
    put_be64(1u + i, p + 137);
    put_be64(status == DNA_V2_STORAGE_ACTIVE ? 0u :
             i == ME && me_exit != 0 ? me_exit : 9u + i, p + 145);
    put_be32(i % 3u, p + 153);
    put_be64(i % 4u, p + 157);
}

static void reg_row_decode(const uint8_t *p, dna_v2_storage_node_row_t *r) {
    memcpy(r->node_fp, p, 64);
    memcpy(r->payee_fp, p + 64, 64);
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[128 + i];
    r->bond = v;
    r->status = p[136];
    v = 0; for (int i = 0; i < 8; i++) v = (v << 8) | p[137 + i];
    r->registered_height = v;
    v = 0; for (int i = 0; i < 8; i++) v = (v << 8) | p[145 + i];
    r->exit_height = v;
    r->fail_streak = ((uint32_t)p[153] << 24) | ((uint32_t)p[154] << 16) |
                     ((uint32_t)p[155] << 8) | p[156];
    v = 0; for (int i = 0; i < 8; i++) v = (v << 8) | p[157 + i];
    r->grace_until = v;
}

static int world_make(world_t *w, const spec_t *sp) {
    memset(w, 0, sizeof(*w));
    w->sp = *sp;
    w->h = sp->h;

    size_t total = 0, nhdr = sp->nset;
    for (size_t i = 0; i < sp->nset; i++) total += sp->set[i].n;
    w->members = malloc((total ? total : 1) * NODUS_SA_MEMBER_ROW_LEN);
    w->sets = malloc((nhdr ? nhdr : 1) * NODUS_SA_SETHDR_ROW_LEN);
    dna_v2_stmem_row_t *mr = malloc((total ? total : 1) * sizeof(*mr));
    uint64_t *he = malloc((nhdr ? nhdr : 1) * sizeof(*he));
    uint8_t (*hh)[64] = malloc((nhdr ? nhdr : 1) * 64);
    if (!w->members || !w->sets || !mr || !he || !hh) return -1;
    size_t mi = 0;
    for (size_t s = 0; s < sp->nset; s++) {
        const setspec_t *ss = &sp->set[s];
        unsigned order[16], pos[16];
        for (size_t i = 0; i < ss->n; i++) { order[i] = ss->m[i]; pos[i] = (unsigned)i; }
        for (size_t i = 1; i < ss->n; i++)
            for (size_t j = i; j > 0 &&
                 memcmp(g_fp[order[j - 1]], g_fp[order[j]], 64) > 0; j--) {
                unsigned t = order[j]; order[j] = order[j - 1]; order[j - 1] = t;
                t = pos[j]; pos[j] = pos[j - 1]; pos[j - 1] = t;
            }
        uint8_t (*fps)[64] = malloc((ss->n ? ss->n : 1) * 64);
        if (!fps) return -1;
        for (size_t i = 0; i < ss->n; i++) {
            uint8_t *p = w->members + mi * NODUS_SA_MEMBER_ROW_LEN;
            put_be64(ss->epoch, p);
            memcpy(p + 8, g_fp[order[i]], 64);
            put_be32(ss->fs[pos[i]], p + 72);
            put_be64(ss->gr[pos[i]], p + 76);
            mr[mi].epoch_start = ss->epoch;
            memcpy(mr[mi].node_fp, g_fp[order[i]], 64);
            mr[mi].fail_streak = ss->fs[pos[i]];
            mr[mi].grace_until = ss->gr[pos[i]];
            memcpy(fps[i], g_fp[order[i]], 64);
            mi++;
        }
        uint8_t sh[64];
        if (dna_v2_storage_set_hash_lim(ss->epoch, (const uint8_t (*)[64])fps,
                ss->n, DNA_V2_STORAGE_SET_LIMIT_GEN6, sh) != 0) return -1;
        he[s] = ss->epoch;
        memcpy(hh[s], sh, 64);
        put_be64(ss->epoch, w->sets + s * NODUS_SA_SETHDR_ROW_LEN);
        memcpy(w->sets + s * NODUS_SA_SETHDR_ROW_LEN + 8, sh, 64);
        free(fps);
    }
    w->members_len = total * NODUS_SA_MEMBER_ROW_LEN;
    w->sets_len = nhdr * NODUS_SA_SETHDR_ROW_LEN;
    if (dna_v2_stmem_root(mr, total, w->roots[4]) != 0 ||
        dna_v2_storage_sets_root(he, (const uint8_t (*)[64])hh, nhdr,
                                 w->roots[1]) != 0)
        return -1;
    free(mr); free(he); free(hh);

    w->segs = malloc((sp->nseg ? sp->nseg : 1) * NODUS_SA_SEGMENT_ROW_LEN);
    uint8_t *sk = malloc((sp->nseg ? sp->nseg : 1) * 8);
    uint8_t (*sv)[64] = malloc((sp->nseg ? sp->nseg : 1) * 64);
    if (!w->segs || !sk || !sv) return -1;
    for (size_t i = 0; i < sp->nseg; i++) {
        uint8_t *p = w->segs + i * NODUS_SA_SEGMENT_ROW_LEN;
        uint8_t root[64];
        seg_root_of(i + 1, root);
        put_be64(i + 1, p);
        memcpy(p + 8, root, 64);
        put_be64(sp->seg_pub[i], p + 72);
        put_be64(i + 1, sk + i * 8);
        if (dna_v2_segment_leaf_hash_v2(i + 1, root, sp->seg_pub[i], sv[i]) != 0)
            return -1;
    }
    w->segs_len = sp->nseg * NODUS_SA_SEGMENT_ROW_LEN;
    if (trie_root2(sk, 8, (const uint8_t (*)[64])sv, sp->nseg, w->roots[2],
                   NULL) != 0) return -1;
    free(sk); free(sv);

    w->cc = malloc((sp->ncc ? sp->ncc : 1) * NODUS_SA_CHAINCFG_ROW_LEN);
    uint8_t *ck = malloc((sp->ncc ? sp->ncc : 1) * 9);
    uint8_t (*cv)[64] = malloc((sp->ncc ? sp->ncc : 1) * 64);
    if (!w->cc || !ck || !cv) return -1;
    for (size_t i = 0; i < sp->ncc; i++) {
        const ccs_t *r = &sp->cc[i];
        uint8_t *p = w->cc + i * NODUS_SA_CHAINCFG_ROW_LEN;
        p[0] = r->param;
        put_be64(r->v, p + 1);
        put_be64(r->eff, p + 9);
        put_be64(r->cb, p + 17);
        put_be64(r->nonce, p + 25);
        ck[i * 9] = r->param;
        put_be64(r->eff, ck + i * 9 + 1);
        if (dna_v2_chain_config_leaf_hash(r->param, r->v, r->eff, r->cb,
                                          r->nonce, cv[i]) != 0) return -1;
    }
    w->cc_len = sp->ncc * NODUS_SA_CHAINCFG_ROW_LEN;
    if (trie_root2(ck, 9, (const uint8_t (*)[64])cv, sp->ncc, w->roots[3],
                   NULL) != 0) return -1;
    free(ck); free(cv);

    {
        uint8_t *rk = malloc((sp->nm ? sp->nm : 1) * 64);
        uint8_t (*rv)[64] = malloc((sp->nm ? sp->nm : 1) * 64);
        if (!rk || !rv) return -1;
        for (unsigned i = 0; i < sp->nm; i++) {
            uint8_t row[NODUS_SA_REGISTRY_ROW_LEN];
            dna_v2_storage_node_row_t d;
            reg_row_bytes(i, sp->reg_status[i], sp->me_exit, row);
            reg_row_decode(row, &d);
            memcpy(rk + i * 64, g_fp[i], 64);
            if (dna_v2_storage_node_leaf_hash(&d, rv[i]) != 0) return -1;
        }
        if (trie_root2(rk, 64, (const uint8_t (*)[64])rv, sp->nm, w->roots[0],
                       &w->ms) != 0) return -1;
        free(rk); free(rv);
    }

    uint8_t core[7][64], stor[4][64], sys[16][64], luh[1][64];
    for (int i = 0; i < 7; i++) memset(core[i], 0x10 + i, 64);
    for (int i = 0; i < 16; i++) memset(sys[i], 0x40 + i, 64);
    memcpy(stor[0], w->roots[0], 64);
    memcpy(stor[1], w->roots[1], 64);
    memset(stor[2], 0xA5, 64);
    memcpy(stor[3], w->roots[2], 64);
    memcpy(sys[2], w->roots[3], 64);
    memcpy(sys[11], w->roots[4], 64);
    if (dna_v2_storage_root_v3(stor[0], stor[1], stor[2], stor[3], sys[8]) != 0)
        return -1;
    dna_v2_domain_head_t head;
    memset(&head, 0, sizeof(head));
    head.domain_id = DNA_DOMAIN_SYSTEM;
    head.domain_height = sp->h;
    head.last_updated_global_height = sp->h;
    head.ruleset_version = 14;
    head.status = (uint8_t)DNA_DOMST_ACTIVE;
    if (dna_v2_system_root_v9(sys[0], sys[1], sys[2], sys[3], sys[4], sys[5],
            sys[6], sys[7], sys[8], sys[9], sys[10], sys[11], sys[12],
            sys[13], sys[14], sys[15], head.domain_state_root) != 0)
        return -1;
    memset(luh[0], 0x77, 64);
    dna_v2_proof_legs_t in;
    memset(&in, 0, sizeof(in));
    in.core = (const uint8_t (*)[64])core;
    in.stor = (const uint8_t (*)[64])stor;
    in.sys = (const uint8_t (*)[64])sys;
    in.heads = &head;
    in.luh = (const uint8_t (*)[64])luh;
    in.n_heads = 1;
    memset(in.replay, 0x88, 64);
    in.sys_v8 = 1;
    in.sys_v9 = 1;
    if (dna_v2_state_proof_cp_build(5, &in, w->steps, &w->n_steps, w->lr,
                                    w->app_hash) != 0 ||
        memcmp(w->lr, w->roots[0], 64) != 0)
        return -1;
    return 0;
}

/* the registry rows a world holds for `fps` (ascending): present ones only */
static size_t world_reg_rows(const world_t *w, const uint8_t (*fps)[64],
                             size_t n, int skip_idx, uint8_t *out) {
    size_t len = 0;
    for (size_t i = 0; i < n; i++) {
        int x = idx_of_fp(fps[i]);
        if (x < 0 || (unsigned)x >= w->sp.nm || x == skip_idx) continue;
        reg_row_bytes((unsigned)x, w->sp.reg_status[x], w->sp.me_exit, out + len);
        len += NODUS_SA_REGISTRY_ROW_LEN;
    }
    return len;
}

/* ── the scripted nodes and the world around them ────────────────────── */

#define MAXN 8

enum { PM_OK = 0, PM_SILENT, PM_RATE, PM_UNKNOWN, PM_BAD, PM_FLIP_LR };
enum { TK_NONE = 0, TK_DROP_IDX, TK_DROP_LAST, TK_FLIP, TK_STALE,
       TK_ENDLESS,               /* full pages of rows, always "more"        */
       TK_STUCK,                 /* the same page again and again            */
       TK_SLOW };                /* one row a page, a second each            */
#define ENDLESS_PAGE ((size_t)(12800u * NODUS_SA_SEGMENT_ROW_LEN))   /* 1 MB  */

typedef struct {
    size_t   world;              /* the state this node answers from         */
    int      mode;               /* PM_*                                     */
    int      gen;                /* generation reported, 0 = 8               */
    int64_t  silent_until_ns;    /* silent while env.now is below this       */
    unsigned tk_table;           /* table the tamper applies to (1..4)       */
    int      tk_kind;            /* TK_*                                     */
    int      tk_arg;             /* TK_DROP_IDX: the row; TK_STALE: world    */
    int64_t  rows_h_delta;       /* added to every page height               */
    uint64_t rows_h_force;       /* if non-zero: every page height           */
    uint64_t lie_h;              /* if non-zero: the height the proof names  */
    int64_t  reg_ns;             /* the registry answer takes this long      */
    int      skip_reg_idx;       /* a registry row left out, -1 = none       */
    int      reg_flip;           /* the status byte of every registry row answered
                                  * is turned over (a node that lies about a row;
                                  * the look at the own row)                  */
    int      reg_bad_len;        /* the registry answer is 7 bytes too long (malformed) */
    int      key_mode;           /* KM_*: how this node answers the key table (7) */
    unsigned n_proof, n_rows[8];
} snode_t;
enum { KM_OK = 0, KM_SILENT, KM_BAD_LEN, KM_REJECT, KM_NONE, KM_SHORT };

typedef struct {
    nls_t   *hub;
    const world_t *worlds[6];
    size_t   nworlds;
    snode_t  node[MAXN];
    size_t   nnodes;
    uint8_t  me[64];
    /* the clock */
    int64_t  now, waited;
    unsigned waits;
    /* the headers */
    uint64_t visible_max;        /* headers up to this exist                 */
    uint64_t appear_max;         /* more appear when now >= appear_at        */
    int64_t  appear_at;
    uint64_t vchange;            /* from this height validators_hash = V2    */
    uint64_t latest_lag;         /* `latest` is this much below what exists  */
    int64_t  h2_at;              /* header h + 2 exists from this time on (the
                                  * latest one stays h + 1 until it is asked) */
    uint64_t hdr_log[64];
    unsigned n_hdr_log;
    /* what the nodes saw */
    unsigned busy;               /* callbacks entered with the mutex held    */
    unsigned bad_keys;           /* proofs asked with keys out of order etc. */
    size_t   last_asked_n;
    size_t   first_node;         /* the first node asked for a proof since it
                                  * was set to MAXN                          */
    unsigned rows_req[8];
    size_t   last_after_len[8];
    uint8_t  last_after[8][72];
    size_t   page_rows;          /* 0 = a list in one page                   */
    size_t   lb_nodes_silent;    /* light block: the first n nodes are silent */
    unsigned lb_calls;
    unsigned hl_calls;           /* hash list: calls of the row               */
    int      hl_mode;            /* 0 silent, 1 a list of 64 x P bytes that is
                                  * not the proven one, 2 a short list        */
} env_t;

static void env_init(env_t *e, nls_t *hub, const world_t **ws, size_t nw,
                     size_t nnodes) {
    memset(e, 0, sizeof(*e));
    e->hub = hub;
    for (size_t i = 0; i < nw; i++) e->worlds[i] = ws[i];
    e->nworlds = nw;
    e->nnodes = nnodes;
    for (size_t i = 0; i < MAXN; i++) e->node[i].skip_reg_idx = -1;
    memcpy(e->me, g_fp[ME], 64);
    e->now = 1000000000LL;
    e->visible_max = ws[0]->h + 1;
    e->first_node = MAXN;
}

static void env_idle(env_t *e) {
    if (!nls_idle(e->hub)) e->busy++;
}

static int64_t io_now(void *u) { return ((env_t *)u)->now; }

static int io_wait(void *u, int64_t ns, nlsc_wait_t why) {
    env_t *e = u;
    (void)why;
    env_idle(e);
    e->now += ns;
    e->waited += ns;
    e->waits++;
    /* a runaway loop in the module ends here, and the case fails on its
     * outcome (STOPPED), not by hanging */
    return e->waits > 400 ? 1 : 0;
}

static size_t io_node_count(void *u) { return ((env_t *)u)->nnodes; }

static uint64_t env_latest(const env_t *e) {
    return (e->appear_max && e->now >= e->appear_at && e->appear_max > e->visible_max)
               ? e->appear_max : e->visible_max;
}

static void hash_of_height(uint64_t x, uint8_t salt, uint8_t out[64]) {
    uint8_t b[9];
    put_be64(x, b);
    b[8] = salt;
    (void)qgp_sha3_512(b, sizeof(b), out);
}

static void vset_hash(const env_t *e, uint64_t x, uint8_t out[64]) {
    memset(out, e->vchange && x >= e->vchange ? 0x92 : 0x91, 64);
}

static void fill_header(const env_t *e, uint64_t x, nlsc_header_t *h) {
    memset(h, 0, sizeof(*h));
    h->height = x;
    hash_of_height(x, 0xA0, h->app_hash);
    for (size_t i = 0; i < e->nworlds; i++)
        if (e->worlds[i]->h + 1 == x) memcpy(h->app_hash, e->worlds[i]->app_hash, 64);
    vset_hash(e, x, h->validators_hash);
    vset_hash(e, x + 1, h->next_validators_hash);
}

static int io_latest(void *u, nlsc_header_t *out) {
    env_t *e = u;
    env_idle(e);
    fill_header(e, env_latest(e) - e->latest_lag, out);
    return 0;
}

static nlsc_h_t io_header_at(void *u, uint64_t x, nlsc_header_t *out) {
    env_t *e = u;
    env_idle(e);
    if (e->n_hdr_log < 64) e->hdr_log[e->n_hdr_log++] = x;
    if (x == 0) return NLSC_H_FAIL;
    if (e->h2_at && x == e->visible_max + 1 && e->now >= e->h2_at) e->visible_max = x;
    if (x > env_latest(e)) return NLSC_H_NOT_YET;
    fill_header(e, x, out);
    return NLSC_H_OK;
}

static int io_validators_at(void *u, uint64_t x, nlsc_valset_t *out) {
    env_t *e = u;
    env_idle(e);
    memset(out, 0, sizeof(*out));
    vset_hash(e, x, out->hash);
    out->n = e->vchange && x >= e->vchange ? 5 : 4;
    out->fp = malloc(out->n * 64);
    if (!out->fp) return -1;
    for (size_t i = 0; i < out->n; i++) memcpy(out->fp[i], g_fp[i], 64);
    return 0;
}

/* the owners of what the nodes hand out */
typedef struct { int kind; } owner_t;
typedef struct {
    int kind;                       /* 1 = proof nodes                       */
    uint8_t **own;
    const uint8_t **np;
    size_t *nl;
    size_t n;
} proof_owner_t;
typedef struct { int kind; uint8_t *buf; } rows_owner_t;   /* kind 2         */

static void io_release(void *u, void *owner) {
    owner_t *o = owner;
    (void)u;
    if (!o) return;
    if (o->kind == 1) {
        proof_owner_t *p = owner;
        for (size_t i = 0; i < p->n; i++) free(p->own[i]);
        free(p->own); free(p->np); free(p->nl);
    } else {
        free(((rows_owner_t *)owner)->buf);
    }
    free(owner);
}

static nlsc_reply_t mode_reply(const snode_t *n, int64_t now) {
    if (now < n->silent_until_ns) return NLSC_R_SILENT;
    switch (n->mode) {
    case PM_SILENT:  return NLSC_R_SILENT;
    case PM_RATE:    return NLSC_R_RATE_LIMITED;
    case PM_UNKNOWN: return NLSC_R_UNKNOWN_METHOD;
    default:         return NLSC_R_OK;
    }
}

static nlsc_reply_t io_proof(void *u, size_t node, const uint8_t (*keys)[64],
                             size_t n_keys, nlsc_proof_t *out) {
    env_t *e = u;
    snode_t *sn = &e->node[node];
    const world_t *w = e->worlds[sn->world];
    nlsc_reply_t r;
    int has_me = 0;
    env_idle(e);
    sn->n_proof++;
    if (e->first_node == MAXN) e->first_node = node;
    e->last_asked_n = n_keys;
    if (n_keys < 1 || n_keys > 128) e->bad_keys++;
    for (size_t i = 0; i < n_keys; i++) {
        if (i && memcmp(keys[i - 1], keys[i], 64) >= 0) e->bad_keys++;
        if (memcmp(keys[i], e->me, 64) == 0) has_me = 1;
    }
    if (!has_me) e->bad_keys++;
    r = mode_reply(sn, e->now);
    if (r != NLSC_R_OK) return r;
    if (sn->mode == PM_BAD) return NLSC_R_BAD;

    proof_owner_t *po = calloc(1, sizeof(*po));
    mstore_t *ms = (mstore_t *)&w->ms;
    evm_trie_store_t st = { ms, ms_get, ms_put };
    evm_trie_proof_set_t set = {0};
    if (!po) return NLSC_R_SILENT;
    po->kind = 1;
    for (size_t i = 0; i < n_keys; i++) {
        uint8_t path[64];
        if (evm_trie_proof_path_of_key(keys[i], 64, path) != 0 ||
            evm_trie_prove_path(&st, w->roots[0], path, &set) != 0 ||
            0) {
            free(po);
            return NLSC_R_SILENT;
        }
    }
    if (evm_trie_proof_set_finish(&set) != 0) { free(po); return NLSC_R_SILENT; }
    po->n = set.n;
    po->own = calloc(set.n + 1, sizeof(*po->own));
    po->np = calloc(set.n + 1, sizeof(*po->np));
    po->nl = calloc(set.n + 1, sizeof(*po->nl));
    if (!po->own || !po->np || !po->nl) { free(po); return NLSC_R_SILENT; }
    for (size_t i = 0; i < set.n; i++) {
        po->own[i] = malloc(set.v[i].len);
        if (!po->own[i]) return NLSC_R_SILENT;
        memcpy(po->own[i], set.v[i].rlp, set.v[i].len);
        po->np[i] = po->own[i];
        po->nl[i] = set.v[i].len;
    }
    evm_trie_proof_set_free(&set);
    memset(out, 0, sizeof(*out));
    out->h = sn->lie_h ? sn->lie_h : w->h;
    out->generation = sn->gen ? sn->gen : NODUS_SA_RULESET_GEN;
    memcpy(out->lr, w->lr, 64);
    if (sn->mode == PM_FLIP_LR) out->lr[0] ^= 1;
    out->steps = w->steps;
    out->n_steps = w->n_steps;
    out->nodes = po->np;
    out->node_lens = po->nl;
    out->n_nodes = po->n;
    out->owner = po;
    return NLSC_R_OK;
}

static const uint8_t *world_list(const world_t *w, unsigned t, size_t *len) {
    switch (t) {
    case 1: *len = w->members_len; return w->members;
    case 2: *len = w->sets_len;    return w->sets;
    case 3: *len = w->segs_len;    return w->segs;
    default: *len = w->cc_len;     return w->cc;
    }
}

static size_t row_len_of(unsigned t) {
    static const size_t rl[5] = { 0, NODUS_SA_MEMBER_ROW_LEN,
        NODUS_SA_SETHDR_ROW_LEN, NODUS_SA_SEGMENT_ROW_LEN,
        NODUS_SA_CHAINCFG_ROW_LEN };
    return rl[t];
}

/* the `after` key of a row (plan 6.1): what the module must send back */
static size_t key_of_row(unsigned t, const uint8_t *r, uint8_t key[72]) {
    switch (t) {
    case 1: memcpy(key, r, 72); return 72;
    case 2:
    case 3: memcpy(key, r, 8); return 8;
    default: key[0] = r[0]; memcpy(key + 1, r + 9, 8); return 9;
    }
}

static nlsc_reply_t io_rows(void *u, size_t node, unsigned t,
                            const uint8_t *after, size_t alen,
                            const uint8_t (*fps)[64], size_t nf,
                            nlsc_rows_t *out) {
    env_t *e = u;
    snode_t *sn = &e->node[node];
    const world_t *w = e->worlds[sn->world];
    nlsc_reply_t r;
    rows_owner_t *ro;
    uint8_t *buf;
    size_t len = 0;
    uint64_t height;
    int more = 0;
    env_idle(e);
    sn->n_rows[t]++;
    e->rows_req[t]++;
    if (t <= 4) {
        e->last_after_len[t] = alen;
        if (alen) memcpy(e->last_after[t], after, alen);
    }
    r = mode_reply(sn, e->now);
    if (r != NLSC_R_OK) return r;
    if (sn->mode == PM_BAD && t != 5 && t != 7) return NLSC_R_BAD;

    if (sn->tk_kind == TK_STALE && sn->tk_table == t) w = e->worlds[sn->tk_arg];
    height = w->h;
    if (sn->tk_kind == TK_STALE && sn->tk_table == t) height = w->h;
    if (sn->rows_h_force) height = sn->rows_h_force;
    height = (uint64_t)((int64_t)height + sn->rows_h_delta);

    ro = calloc(1, sizeof(*ro));
    if (!ro) return NLSC_R_SILENT;
    ro->kind = 2;
    if (sn->tk_table == t && (sn->tk_kind == TK_ENDLESS ||
                              sn->tk_kind == TK_STUCK || sn->tk_kind == TK_SLOW)) {
        uint64_t k = 0;                        /* segment rows, k ascending   */
        len = sn->tk_kind == TK_ENDLESS ? ENDLESS_PAGE : NODUS_SA_SEGMENT_ROW_LEN;
        buf = calloc(1, len);
        if (!buf) { free(ro); return NLSC_R_SILENT; }
        for (int i = 0; alen == 8 && i < 8; i++) k = k << 8 | after[i];
        if (sn->tk_kind == TK_STUCK) k = 0;
        for (size_t i = 0; i < len / NODUS_SA_SEGMENT_ROW_LEN; i++)
            put_be64(++k, buf + i * NODUS_SA_SEGMENT_ROW_LEN);
        if (sn->tk_kind == TK_SLOW) e->now += 1000000000LL;
        more = 1;
    } else if (t >= 1 && t <= 4) {
        size_t all_len, rl = row_len_of(t), cnt = 0, first = 0;
        const uint8_t *all = world_list(w, t, &all_len);
        size_t n = all_len / rl;
        /* first row above `after` */
        while (first < n) {
            uint8_t key[72];
            size_t kl = key_of_row(t, all + first * rl, key);
            if (!alen || (kl == alen && memcmp(key, after, alen) > 0)) break;
            first++;
        }
        cnt = n - first;
        if (e->page_rows && cnt > e->page_rows) { cnt = e->page_rows; more = 1; }
        buf = malloc(cnt * rl + 1);
        if (!buf) { free(ro); return NLSC_R_SILENT; }
        memcpy(buf, all + first * rl, cnt * rl);
        len = cnt * rl;
        if (sn->tk_table == t && !more) {
            if (sn->tk_kind == TK_DROP_LAST && len >= rl) {
                len -= rl;
            } else if (sn->tk_kind == TK_DROP_IDX && (size_t)sn->tk_arg < n &&
                       (size_t)sn->tk_arg >= first &&
                       (size_t)sn->tk_arg - first < cnt) {
                size_t i = (size_t)sn->tk_arg - first;
                memmove(buf + i * rl, buf + (i + 1) * rl, (cnt - i - 1) * rl);
                len -= rl;
            } else if (sn->tk_kind == TK_FLIP && len >= rl) {
                buf[1] ^= 1;
            }
        }
    } else if (t == 5) {
        e->now += sn->reg_ns;
        buf = malloc(nf * NODUS_SA_REGISTRY_ROW_LEN + 16);
        if (!buf) { free(ro); return NLSC_R_SILENT; }
        len = world_reg_rows(w, fps, nf, sn->skip_reg_idx, buf);
        if (sn->reg_flip)
            for (size_t o = 0; o < len; o += NODUS_SA_REGISTRY_ROW_LEN)
                buf[o + 136] ^= 1;                      /* the status byte    */
        if (sn->reg_bad_len && len) len += 7;           /* malloc'd nf rows + 1 */
        height = w->h + (uint64_t)sn->rows_h_delta;
    } else {
        if (sn->key_mode == KM_SILENT) { free(ro); return NLSC_R_SILENT; }
        buf = malloc(nf * NODUS_SA_KEY_ROW_LEN + 16);
        if (!buf) { free(ro); return NLSC_R_SILENT; }
        for (size_t i = 0; i < nf; i++) {
            int x = idx_of_fp(fps[i]);
            if (x < 0) continue;
            memcpy(buf + len, g_fp[x], 64);
            memcpy(buf + len + 64, g_pk[x], DNAC_PUBKEY_SIZE);
            len += NODUS_SA_KEY_ROW_LEN;
        }
        /* the answers of a node that does not give the keys it was asked for */
        if (sn->key_mode == KM_BAD_LEN && len) len += 7;            /* malformed */
        if (sn->key_mode == KM_REJECT && len) buf[64] ^= 1;         /* a key whose hash is not its fingerprint */
        if (sn->key_mode == KM_NONE) len = 0;                       /* none kept */
        if (sn->key_mode == KM_SHORT && len >= NODUS_SA_KEY_ROW_LEN)
            len -= NODUS_SA_KEY_ROW_LEN;                            /* a short, honest answer */
        height = w->h;
    }
    ro->buf = buf;
    memset(out, 0, sizeof(*out));
    out->height = height;
    out->rows = buf;
    out->len = len;
    out->more = more;
    out->owner = ro;
    return NLSC_R_OK;
}

static nlsc_reply_t io_light_block(void *u, size_t node, uint64_t height,
                                   uint8_t **bytes, size_t *len) {
    env_t *e = u;
    env_idle(e);
    e->lb_calls++;
    if (node < e->lb_nodes_silent) return NLSC_R_SILENT;
    *bytes = malloc(9);
    if (!*bytes) return NLSC_R_SILENT;
    put_be64(height, *bytes);
    (*bytes)[8] = (uint8_t)node;
    *len = 9;
    return NLSC_R_OK;
}

/* The hash list service of table 6: this fixture's roots are not the roots of
 * any list, so every list a node can send here is a wrong one; the right list
 * is accepted in test_light_storage_files (real segments, real Root(k)). */
static nlsc_reply_t io_hash_list(void *u, size_t node, uint64_t k,
                                 uint8_t **bytes, size_t *len) {
    env_t *e = u;
    const size_t L = (size_t)DNA_V2_SEGMENT_BLOCKS * 64u;
    (void)node;
    (void)k;
    env_idle(e);
    e->hl_calls++;
    if (e->hl_mode == 0) return NLSC_R_SILENT;
    *len = e->hl_mode == 2 ? L - 64u : L;
    *bytes = calloc(1, *len);
    return *bytes ? NLSC_R_OK : NLSC_R_SILENT;
}

static void io_fill(nlsc_io_t *io, env_t *e) {
    memset(io, 0, sizeof(*io));
    io->user = e;
    io->now_ns = io_now;
    io->wait_ns = io_wait;
    io->node_count = io_node_count;
    io->latest = io_latest;
    io->header_at = io_header_at;
    io->validators_at = io_validators_at;
    io->state_proof = io_proof;
    io->rows = io_rows;
    io->light_block = io_light_block;
    io->hash_list = io_hash_list;
    io->release = io_release;
}

/* ── a rig: hub + chain object + scripted nodes ──────────────────────── */

typedef struct {
    nls_t    *hub;
    nlsc_t   *st;
    nlsc_io_t io;
    env_t     env;
} rig_t;

static int rig_open(rig_t *r, const world_t **ws, size_t nw, size_t nnodes,
                    nodus_sdb_t *db) {
    nlsc_cfg_t cfg;
    memset(r, 0, sizeof(*r));
    r->hub = nls_new();
    if (!r->hub) return -1;
    env_init(&r->env, r->hub, ws, nw, nnodes);
    io_fill(&r->io, &r->env);
    memset(&cfg, 0, sizeof(cfg));
    memcpy(cfg.me, g_fp[ME], 64);
    cfg.db = db;
    cfg.seats = 4;
    r->st = nlsc_new(&cfg);
    return r->st ? 0 : -1;
}

static void rig_close(rig_t *r) {
    nlsc_free(r->st);
    nls_free(r->hub);
    memset(r, 0, sizeof(*r));
}

static int rig_refresh(rig_t *r, nlsc_result_t *res) {
    unsigned before = r->env.busy;
    int rc = nlsc_refresh(r->st, &r->io, r->hub, res);
    if (res->out != NLSC_OUT_PUBLISHED)              /* helps to read a failure */
        fprintf(stderr, "  [%s] refresh: out %d, last refusal %s, %u wrong\n",
                g_ctx, (int)res->out, nodus_sa_status_name(res->why),
                res->nodes_wrong);
    if (r->env.busy != before) {
        fprintf(stderr, "a callback ran with the hub's mutex held\n");
        return -2;
    }
    return rc;
}

/* point the clock's visible headers at world `i` */
static void rig_see(rig_t *r, size_t i) {
    r->env.visible_max = r->env.worlds[i]->h + 1;
}

/* the hold list the chain's own functions give for `fp` over a context */
static size_t expect_hold(const nodus_sa_ctx_t *c, const uint8_t fp[64],
                          uint64_t *ks) {
    size_t n = 0;
    for (size_t i = 0; i < c->n_seg; i++) {
        int in = 0;
        for (int prev = 0; prev < 2 && !in; prev++) {
            const uint8_t *hold[DNA_V2_STORAGE_HOLDERS_CAP];
            size_t nh = 0;
            if (nodus_sa_holders(c, i, prev, hold, &nh) != 0) continue;
            for (size_t j = 0; j < nh; j++)
                if (memcmp(hold[j], fp, 64) == 0) in = 1;
        }
        if (in) ks[n++] = c->seg[i].k;
    }
    return n;
}

static int hold_equals_expected(const nodus_sa_ctx_t *c) {
    uint64_t ks[64];
    size_t n = expect_hold(c, g_fp[ME], ks);
    if (n != c->n_hold) return 0;
    for (size_t i = 0; i < n; i++)
        if (ks[i] != c->hold[i]) return 0;
    return 1;
}

/* ── the worlds the cases use ────────────────────────────────────────── */

static world_t W0, W1, W2;         /* base, grown, chain-config vote           */

static int build_worlds(void) {
    spec_t s;
    spec_base(&s);
    if (world_make(&W0, &s) != 0) return -1;

    /* W1: five blocks later, one more segment (published after W0's h) */
    s.h = W0.h + 5;
    s.seg_pub[s.nseg++] = 8 * E_LEN + 4;
    if (world_make(&W1, &s) != 0) return -1;

    /* W2: ten blocks later, a vote that sorts BEFORE the rows held for
     * parameter 25 (effective 7E - 1 < 7E) */
    s.h = W0.h + 10;
    {
        ccs_t keep[5] = { { 0, 0, 0, 0, 0 } };
        size_t nk = 0;
        for (size_t i = 0; i < s.ncc; i++) keep[nk++] = s.cc[i];
        s.ncc = 0;
        s.cc[s.ncc++] = keep[0];                       /* (24, 5E + 2)       */
        s.cc[s.ncc++] = (ccs_t){ 25, 9, 7 * E_LEN - 1, 7 * E_LEN - 1, 5 };
        for (size_t i = 1; i < nk; i++) s.cc[s.ncc++] = keep[i];
    }
    if (world_make(&W2, &s) != 0) return -1;
    return 0;
}

static void worlds_free(void) {
    world_free(&W0); world_free(&W1); world_free(&W2);
}

/* ── temp directory ──────────────────────────────────────────────────── */

static char g_dir[256];

static void path_of(const char *name, char *out, size_t cap) {
    snprintf(out, cap, "%s/%s", g_dir, name);
}

static void rm_db(const char *name) {
    char p[300];
    path_of(name, p, sizeof(p));
    (void)unlink(p);
    snprintf(p, sizeof(p), "%s/%s-journal", g_dir, name);
    (void)unlink(p);
}

static const uint8_t g_chain_id[NODUS_SDB_CHAIN_ID_LEN] = {
    0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,
    0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,
    0x11,0x11,0x11,0x11 };

/* ═══ A, B, C: first refresh, only what grew, a vote that sorts first ═══ */

static int group_abc(void) {
    rig_t r;
    nlsc_result_t res;
    nodus_sdb_t *db = NULL;
    char path[300];
    const world_t *ws[3] = { &W0, &W1, &W2 };
    nls_ctx_t *c;
    nls_status_t sts;

    snprintf(g_ctx, sizeof(g_ctx), "A first refresh");
    path_of("a.db", path, sizeof(path));
    rm_db("a.db");
    CHECK(nlsc_db_open(path, g_chain_id, &db) == NLSC_DB_CREATED, "db created");
    CHECK(rig_open(&r, ws, 3, 3, db) == 0, "rig");
    CHECK(rig_refresh(&r, &res) == 0, "refresh");
    CHECK(res.out == NLSC_OUT_PUBLISHED, "published");
    CHECK(res.req_proof == 1 && res.req_members == 1 && res.req_sets == 1 &&
          res.req_segments == 1 && res.req_cc == 1 && res.req_registry == 1,
          "one request for each list, one proof");
    CHECK(res.req_keys == 1, "keys of both sets, 128 a request: one request");
    CHECK(res.builds == 2, "built again with the keys");
    CHECK(res.nodes_wrong == 0 && res.waited_ns == 0, "no fault, no wait");
    CHECK(res.db_rc == NODUS_SDB_OK, "storage.db written");
    CHECK(r.env.bad_keys == 0, "keys of the proof: ascending, 1..128, with me");
    CHECK(r.env.last_asked_n == 1, "own key only");
    c = nls_acquire(r.hub);
    CHECK(c != NULL, "a context is current");
    CHECK(c->h == W0.h && c->header_height == W0.h + 1, "heights");
    CHECK(memcmp(c->app_hash, W0.app_hash, 64) == 0, "app_hash of h + 1");
    CHECK(c->sa->n_seg == W0.sp.nseg && c->sa->n_cc == W0.sp.ncc, "lists");
    CHECK(c->sa->n_missing == 0 && c->sa->n_keys > 0, "the keys were fetched");
    CHECK(c->seats.known && c->seats.height == W0.h + 2 && c->seats.n == 4,
          "seat set of H + 2 known (next_validators_hash is a held set)");
    CHECK(r.env.n_hdr_log == 1 && r.env.hdr_log[0] == W0.h + 1,
          "only header h + 1 was asked for");
    CHECK(hold_equals_expected(c->sa) && c->sa->n_hold > 0,
          "hold list equals the holders'");
    CHECK(nls_files_allowed(r.hub, c), "files may be served");
    nls_status_get(r.hub, &sts);
    CHECK(sts.state == NLS_ST_ACTIVE && sts.h == W0.h && sts.n_hold == c->sa->n_hold,
          "status: active");
    CHECK(nls_latest_trusted(r.hub) == W0.h + 1, "latest trusted");
    nls_ctx_release(c);
    {
        nodus_sdb_proven_t pv;
        nodus_sa_segment_t *sg = NULL;
        size_t n = 0;
        CHECK(nodus_sdb_get_proven(db, &pv) == NODUS_SDB_OK && pv.h == W0.h,
              "stored: the proven height");
        CHECK(nodus_sdb_get_segments(db, &sg, &n) == NODUS_SDB_OK &&
              n == W0.sp.nseg, "stored: the segments");
        free(sg);
    }

    snprintf(g_ctx, sizeof(g_ctx), "B only what grew");
    r.env.visible_max = W1.h + 1;
    for (size_t i = 0; i < 3; i++) r.env.node[i].world = 1;
    memset(r.env.rows_req, 0, sizeof(r.env.rows_req));
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "refresh 2");
    CHECK(res.req_members == 0 && res.req_sets == 0 && res.req_cc == 0 &&
          res.req_keys == 0, "members, sets, chain config, keys: not asked");
    CHECK(res.req_segments == 1 && res.req_registry == 1 && res.req_proof == 1,
          "segments, registry, proof: once");
    CHECK(res.builds == 1, "one build");
    CHECK(r.env.last_after_len[3] == 8 &&
          memcmp(r.env.last_after[3], W0.segs + (W0.sp.nseg - 1) * 80, 8) == 0,
          "segments: from the last key held");
    c = nls_acquire(r.hub);
    CHECK(c->h == W1.h && c->sa->n_seg == W1.sp.nseg, "the new segment is there");
    CHECK(hold_equals_expected(c->sa), "hold list");
    nls_ctx_release(c);

    snprintf(g_ctx, sizeof(g_ctx), "C a vote that sorts first");
    r.env.visible_max = W2.h + 1;
    for (size_t i = 0; i < 3; i++) r.env.node[i].world = 2;
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "refresh 3");
    CHECK(res.req_cc == 1 && r.env.last_after_len[4] == 0,
          "chain config: the whole list, no `after`");
    CHECK(res.req_segments == 0 && res.req_members == 0 && res.req_sets == 0,
          "nothing else changed");
    c = nls_acquire(r.hub);
    CHECK(c->sa->n_cc == W2.sp.ncc && c->sa->cc[1].param_id == 25 &&
          c->sa->cc[1].effective_block == 7 * E_LEN - 1, "the vote sits in order");
    CHECK(hold_equals_expected(c->sa), "hold list");
    nls_ctx_release(c);

    snprintf(g_ctx, sizeof(g_ctx), "paging across a page border");
    {   /* a fresh chain object over the same nodes: pages of 3 rows */
        rig_t p;
        CHECK(rig_open(&p, ws, 3, 1, NULL) == 0, "rig");
        p.env.page_rows = 3;
        CHECK(rig_refresh(&p, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "paged");
        CHECK(res.req_segments == (W0.sp.nseg + 2) / 3 + 0 &&
              res.req_members >= 4 && res.req_cc == 2,
              "every list read to its last page, `after` continued");
        rig_close(&p);
    }
    rig_close(&r);
    nodus_sdb_close(db);
    return 0;
}

/* ═══ D: nodes that lie ═════════════════════════════════════════════════ */

static int group_d(void) {
    rig_t r;
    nlsc_result_t res;
    nls_ctx_t *c;
    const world_t *ws[3] = { &W0, &W1, &W2 };
    nls_status_t sts;

    snprintf(g_ctx, sizeof(g_ctx), "D hides an R row, from nothing");
    CHECK(rig_open(&r, ws, 3, 3, NULL) == 0, "rig");
    r.env.node[0].tk_table = 4;
    r.env.node[0].tk_kind = TK_DROP_IDX;
    r.env.node[0].tk_arg = 2;                 /* (25, 5, 8E): the R of H     */
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "another node");
    CHECK(res.nodes_wrong == 1 && res.why == NODUS_SA_ROOT_CHAINCFG, "blamed once");
    CHECK(r.env.node[1].n_proof == 1 && r.env.node[2].n_proof == 0,
          "the next node only");
    c = nls_acquire(r.hub);
    CHECK(c && c->sa->n_cc == W0.sp.ncc, "the whole list");
    nls_ctx_release(c);

    snprintf(g_ctx, sizeof(g_ctx), "D all nodes hide it: the old context stays");
    for (size_t i = 0; i < 3; i++) {
        r.env.node[i].world = 2;
        r.env.node[i].tk_table = 4;
        r.env.node[i].tk_kind = TK_DROP_IDX;
        r.env.node[i].tk_arg = 3;             /* (25, 5, 8E) in W2's list   */
    }
    rig_see(&r, 2);
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_NO_PROOF, "none");
    CHECK(res.nodes_wrong == 3 && res.waited_ns == 0,
          "every node counted wrong once; nothing to wait for");
    c = nls_acquire(r.hub);
    CHECK(c && c->h == W0.h, "the old context is still current");
    nls_ctx_release(c);
    nls_status_get(r.hub, &sts);
    CHECK(sts.state == NLS_ST_NO_PROOF && sts.refresh_failures == 1, "status");
    rig_close(&r);

    snprintf(g_ctx, sizeof(g_ctx), "D rows of another height: no fault");
    CHECK(rig_open(&r, ws, 3, 3, NULL) == 0, "rig");
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "first");
    for (size_t i = 0; i < 3; i++) r.env.node[i].world = 1;
    rig_see(&r, 1);
    /* node 1 (a refresh starts at the node after the last one that served)
     * answers the proof of W1 with the segments of W0 (an older state, named
     * with its own height) */
    r.env.node[1].tk_table = 3;
    r.env.node[1].tk_kind = TK_STALE;
    r.env.node[1].tk_arg = 0;
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "second");
    CHECK(res.nodes_wrong == 0, "another height is no fault");
    CHECK(r.env.node[1].n_proof == 1 + NLSC_AGAIN_MAX,
          "asked again a bounded number of times, then the next node");
    CHECK(r.env.node[2].n_proof == 1 && r.env.node[0].n_proof == 1, "the next node");
    rig_close(&r);

    snprintf(g_ctx, sizeof(g_ctx), "D a dropped row with a cache");
    CHECK(rig_open(&r, ws, 3, 3, NULL) == 0, "rig");
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "first");
    for (size_t i = 0; i < 3; i++) r.env.node[i].world = 1;
    rig_see(&r, 1);
    r.env.node[1].tk_table = 3;
    r.env.node[1].tk_kind = TK_DROP_LAST;
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "second");
    CHECK(res.nodes_wrong == 1, "the node that dropped it");
    CHECK(r.env.node[1].n_rows[3] == 2,
          "the cache was tried, then the list read whole from the same node");
    CHECK(res.req_segments == 3, "and once more whole from the next node");
    c = nls_acquire(r.hub);
    CHECK(c && c->h == W1.h && c->sa->n_seg == W1.sp.nseg, "published");
    nls_ctx_release(c);
    rig_close(&r);

    snprintf(g_ctx, sizeof(g_ctx), "D a node that pages without end");
    CHECK(rig_open(&r, ws, 3, 3, NULL) == 0, "rig");
    r.env.node[0].tk_table = 3;
    r.env.node[0].tk_kind = TK_ENDLESS;
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "the next node");
    CHECK(res.nodes_wrong == 1, "the endless node is wrong");
    CHECK(r.env.node[0].n_rows[3] == NLSC_LIST_MAX_BYTES / ENDLESS_PAGE + 1,
          "read up to the size of a list and not further");
    rig_close(&r);

    snprintf(g_ctx, sizeof(g_ctx), "D a node that sends the same page again");
    CHECK(rig_open(&r, ws, 3, 3, NULL) == 0, "rig");
    r.env.node[0].tk_table = 3;
    r.env.node[0].tk_kind = TK_STUCK;
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "the next node");
    CHECK(res.nodes_wrong == 1 && r.env.node[0].n_rows[3] == 2, "wrong at the second page");
    rig_close(&r);

    snprintf(g_ctx, sizeof(g_ctx), "D a node that takes for ever");
    CHECK(rig_open(&r, ws, 3, 3, NULL) == 0, "rig");
    r.env.node[0].tk_table = 3;
    r.env.node[0].tk_kind = TK_SLOW;
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "the next node");
    CHECK(res.nodes_wrong == 0 &&
          r.env.node[0].n_rows[3] == NLSC_NODE_TIME_NS / 1000000000LL + 1,
          "left after its time, not blamed");
    rig_close(&r);

    snprintf(g_ctx, sizeof(g_ctx), "D the time of a node runs over all its tries");
    CHECK(rig_open(&r, ws, 3, 3, NULL) == 0, "rig");
    r.env.node[0].tk_table = 3;           /* rows of another height: "again"  */
    r.env.node[0].tk_kind = TK_STALE;
    r.env.node[0].tk_arg = 1;
    r.env.node[0].reg_ns = NLSC_NODE_TIME_NS / 2 + 1;     /* each try is slow */
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "the next node");
    CHECK(r.env.node[0].n_proof == 2 && res.nodes_wrong == 0,
          "two slow tries and not 1 + NLSC_AGAIN_MAX");
    rig_close(&r);

    snprintf(g_ctx, sizeof(g_ctx), "D a proof that does not verify / is malformed");
    CHECK(rig_open(&r, ws, 3, 3, NULL) == 0, "rig");
    r.env.node[0].mode = PM_FLIP_LR;
    r.env.node[1].mode = PM_BAD;
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "third node");
    CHECK(res.nodes_wrong == 2, "two nodes counted wrong");
    CHECK(r.env.node[2].n_proof == 1, "the third answered");
    CHECK(r.env.node[0].n_rows[1] == 0, "no rows are fetched under a bad proof");
    rig_close(&r);

    snprintf(g_ctx, sizeof(g_ctx), "D a wrong node is not asked again in this run");
    CHECK(rig_open(&r, ws, 3, 2, NULL) == 0, "rig");
    r.env.node[0].mode = PM_BAD;
    r.env.node[1].silent_until_ns = r.env.now + NLSC_ROUND_WAIT_NS;
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "after one wait");
    CHECK(res.nodes_wrong == 1 && r.env.node[0].n_proof == 1 &&
          r.env.node[1].n_proof == 2, "only the silent one is asked again");
    rig_close(&r);

    snprintf(g_ctx, sizeof(g_ctx), "D chain config changed in transit (row 202)");
    CHECK(rig_open(&r, ws, 3, 3, NULL) == 0, "rig");
    r.env.node[0].tk_table = 4;
    r.env.node[0].tk_kind = TK_FLIP;
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "published");
    CHECK(res.nodes_wrong == 1 && res.why == NODUS_SA_ROOT_CHAINCFG, "caught by the root");
    rig_close(&r);
    return 0;
}

/* ═══ E: silence, limits, old nodes, the header that is not there ═══════ */

static int group_e(void) {
    rig_t r;
    nlsc_result_t res;
    nls_ctx_t *c;
    const world_t *ws[3] = { &W0, &W1, &W2 };
    static const int modes[3] = { PM_SILENT, PM_RATE, PM_UNKNOWN };
    nls_status_t sts;

    for (int m = 0; m < 3; m++) {
        snprintf(g_ctx, sizeof(g_ctx), "E all nodes mode %d", modes[m]);
        CHECK(rig_open(&r, ws, 3, 3, NULL) == 0, "rig");
        CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "first");
        rig_see(&r, 1);
        for (size_t i = 0; i < 3; i++) {
            r.env.node[i].world = 1;
            r.env.node[i].mode = modes[m];
        }
        CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_NO_PROOF, "no proof");
        CHECK(res.nodes_wrong == 0, "no fault of the content");
        CHECK(res.waited_ns == NLSC_ROUND_WAIT_NS + (NLSC_ROUND_WAIT_NS << 1),
              "two named waits between three rounds");
        CHECK(res.waited_ns <= NLSC_WAIT_BUDGET_NS && r.env.waited == res.waited_ns,
              "within the budget");
        CHECK(r.env.node[0].n_proof == 1 + NLSC_ROUNDS, "each node once a round");
        c = nls_acquire(r.hub);
        CHECK(c && c->h == W0.h, "the old context stays");
        nls_ctx_release(c);
        nls_status_get(r.hub, &sts);
        CHECK(sts.state == NLS_ST_NO_PROOF, "status says so");
        rig_close(&r);
    }

    snprintf(g_ctx, sizeof(g_ctx), "E all nodes old");
    CHECK(rig_open(&r, ws, 3, 3, NULL) == 0, "rig");
    r.env.node[0].world = r.env.node[1].world = r.env.node[2].world = 1;
    rig_see(&r, 1);
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "first at W1");
    for (size_t i = 0; i < 3; i++) r.env.node[i].world = 0;     /* W0 is older */
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_NO_PROOF, "old");
    CHECK(res.nodes_wrong == 0 && res.waited_ns <= NLSC_WAIT_BUDGET_NS,
          "no fault, bounded");
    c = nls_acquire(r.hub);
    CHECK(c && c->h == W1.h, "never goes back");
    nls_ctx_release(c);
    rig_close(&r);

    snprintf(g_ctx, sizeof(g_ctx), "E silent, then answering after one wait");
    CHECK(rig_open(&r, ws, 3, 3, NULL) == 0, "rig");
    for (size_t i = 0; i < 3; i++)
        r.env.node[i].silent_until_ns = r.env.now + NLSC_ROUND_WAIT_NS;
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "published");
    CHECK(res.waited_ns == NLSC_ROUND_WAIT_NS, "exactly one named wait");
    CHECK(r.env.node[0].n_proof == 2, "the first node, again after the wait");
    rig_close(&r);

    snprintf(g_ctx, sizeof(g_ctx), "E a node that answers with an older proof");
    CHECK(rig_open(&r, ws, 3, 3, NULL) == 0, "rig");
    r.env.node[0].world = 0;
    r.env.node[1].world = 1;
    r.env.node[2].world = 1;
    rig_see(&r, 1);                     /* the latest header is W1's        */
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "published");
    CHECK(res.nodes_wrong == 0 && r.env.node[0].n_rows[3] == 0,
          "node 0's proof was older than the latest header: skipped, no fault");
    c = nls_acquire(r.hub);
    CHECK(c && c->h == W1.h, "the newer proof");
    nls_ctx_release(c);
    rig_close(&r);

    snprintf(g_ctx, sizeof(g_ctx), "E header h + 1 not there yet");
    CHECK(rig_open(&r, ws, 3, 3, NULL) == 0, "rig");
    r.env.visible_max = W0.h;           /* h + 1 appears 6 s from now        */
    r.env.appear_max = W0.h + 1;
    r.env.appear_at = r.env.now + 3 * NLSC_HEADER_STEP_NS;
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "published");
    CHECK(res.waited_ns == 3 * NLSC_HEADER_STEP_NS && r.env.waits == 2,
          "one step, then twice as long");
    for (unsigned i = 0; i < r.env.n_hdr_log; i++)
        CHECK(r.env.hdr_log[i] == W0.h + 1, "only h + 1, never h");
    CHECK(res.req_proof == 1, "the same proof is kept while waiting");
    rig_close(&r);

    snprintf(g_ctx, sizeof(g_ctx), "E a node names a height the chain has not reached");
    CHECK(rig_open(&r, ws, 3, 3, NULL) == 0, "rig");
    r.env.node[0].lie_h = W0.h + 1000;
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "the next node");
    CHECK(res.waited_ns == 0 && res.nodes_wrong == 0 && r.env.node[1].n_proof == 1,
          "it is not waited for");
    CHECK(nls_latest_trusted(r.hub) == W0.h + 1, "and nothing of it is believed");
    rig_close(&r);

    snprintf(g_ctx, sizeof(g_ctx), "E no node stays the first one after a failure");
    CHECK(rig_open(&r, ws, 3, 3, NULL) == 0, "rig");
    r.env.visible_max = W0.h;            /* every node is waited for, in vain */
    for (unsigned i = 0; i < 3; i++) {
        const unsigned before = r.env.node[i].n_proof;
        CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_NO_PROOF, "no proof");
        CHECK(r.env.first_node == i && r.env.node[i].n_proof > before, "the next one first");
        r.env.first_node = MAXN;
    }
    rig_close(&r);

    snprintf(g_ctx, sizeof(g_ctx), "E a chain without transactions: 60 s a block");
    CHECK(rig_open(&r, ws, 3, 3, NULL) == 0, "rig");
    r.env.visible_max = W0.h;
    r.env.appear_max = W0.h + 1;
    r.env.appear_at = r.env.now + 64LL * 1000000000LL;     /* and its commit   */
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "published");
    CHECK(res.req_proof == 1 && r.env.n_hdr_log <= 8, "one proof, few questions");
    rig_close(&r);

    snprintf(g_ctx, sizeof(g_ctx), "E header h itself is new: the files pause at once");
    CHECK(rig_open(&r, ws, 3, 3, NULL) == 0, "rig");
    r.env.visible_max = W0.h;
    r.env.latest_lag = 1;                /* the light client knows h - 1     */
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_NO_PROOF, "h + 1 never comes");
    CHECK(nls_latest_trusted(r.hub) == W0.h, "the verified header h is the latest");
    rig_close(&r);

    snprintf(g_ctx, sizeof(g_ctx), "E header h + 1 never there");
    CHECK(rig_open(&r, ws, 3, 3, NULL) == 0, "rig");
    r.env.visible_max = W0.h;
    r.env.appear_max = W0.h + 1;
    r.env.appear_at = r.env.now + 100000LL * 1000000000LL;
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_NO_PROOF, "no proof");
    CHECK(res.waited_ns == NLSC_WAIT_BUDGET_NS && r.env.waited == NLSC_WAIT_BUDGET_NS,
          "the whole budget and not a nanosecond more");
    CHECK(res.nodes_wrong == 0, "no fault");
    for (unsigned i = 0; i < r.env.n_hdr_log; i++)
        CHECK(r.env.hdr_log[i] == W0.h + 1, "never header h");
    nls_status_get(r.hub, &sts);
    CHECK(sts.state == NLS_ST_NO_PROOF, "status");
    rig_close(&r);
    return 0;
}

/* ═══ F: publication rules and the shared context with threads ══════════ */

typedef struct { uint64_t magic; int dead; } fake_sa_t;
#define FAKE_MAGIC 0xFEEDFACE12345678ULL

static pthread_mutex_t g_fm = PTHREAD_MUTEX_INITIALIZER;
static unsigned g_destroyed;

static void fake_free(nodus_sa_ctx_t *sa) {
    fake_sa_t *f = (fake_sa_t *)sa;
    pthread_mutex_lock(&g_fm);
    f->magic = 0;
    f->dead = 1;
    g_destroyed++;
    pthread_mutex_unlock(&g_fm);
    free(f);
}

static nls_ctx_t *fake_ctx(nls_t *hub, uint64_t h, uint8_t salt, int gen,
                           uint64_t boundary) {
    uint8_t app[64];
    nls_seats_t seats;
    fake_sa_t *f = calloc(1, sizeof(*f));
    memset(app, salt, sizeof(app));
    memset(&seats, 0, sizeof(seats));
    if (!f) return NULL;
    f->magic = FAKE_MAGIC;
    nls_ctx_t *c = nls_ctx_new(hub, (nodus_sa_ctx_t *)f, h, app, gen, boundary,
                               E_LEN, &seats, 0, fake_free);
    if (!c) free(f);
    return c;
}

#define THREADS    4
#define PUBLISHES  400
#define SPIN_BOUND 20000000UL

typedef struct {
    nls_t *hub;
    int stop;                       /* __atomic: set by the publisher        */
    unsigned seen_bad;
    unsigned long acquired;         /* __atomic: the publisher waits for the 1st */
} reader_t;

static void *reader_main(void *p) {
    reader_t *r = p;
    unsigned long spins = 0;
    while (!__atomic_load_n(&r->stop, __ATOMIC_ACQUIRE) && spins++ < SPIN_BOUND) {
        nls_ctx_t *c = nls_acquire(r->hub);
        if (!c) { sched_yield(); continue; }
        for (int i = 0; i < 4; i++) {
            const fake_sa_t *f = (const fake_sa_t *)c->sa;
            if (f->magic != FAKE_MAGIC || f->dead) r->seen_bad++;
            sched_yield();
        }
        __atomic_fetch_add(&r->acquired, 1, __ATOMIC_RELEASE);
        nls_ctx_release(c);
    }
    if (spins >= SPIN_BOUND) r->seen_bad += 1000000;   /* the bound expired */
    return NULL;
}

static int group_f(void) {
    nls_t *hub = nls_new();
    nls_ctx_t *c;
    nls_pub_t pr;

    snprintf(g_ctx, sizeof(g_ctx), "F publication rule");
    CHECK(hub != NULL, "hub");
    g_destroyed = 0;
    CHECK(nls_acquire(hub) == NULL, "nothing published yet");
    CHECK(nls_publish(hub, fake_ctx(hub, 100, 1, 8, 0)) == NLS_PUB_REPLACED, "first");
    CHECK(nls_publish(hub, fake_ctx(hub, 105, 2, 8, 0)) == NLS_PUB_REPLACED, "newer");
    CHECK(g_destroyed == 1, "the replaced one is freed (nobody holds it)");
    pr = nls_publish(hub, fake_ctx(hub, 101, 3, 8, 0));
    CHECK(pr == NLS_PUB_STALE, "an older result that arrives late");
    CHECK(g_destroyed == 2, "and is released");
    c = nls_acquire(hub);
    CHECK(c && c->h == 105, "the newer context is still current");
    CHECK(nls_publish(hub, fake_ctx(hub, 105, 9, 8, 0)) == NLS_PUB_CONFLICT,
          "the same header with another app_hash");
    CHECK(nls_conflicts(hub) == 1, "counted");
    CHECK(nls_publish(hub, fake_ctx(hub, 105, 2, 8, nls_boundary_of(106, E_LEN))) ==
              NLS_PUB_REPLACED,
          "the same header, the same app_hash: replaced as a whole");
    CHECK(c->sa != NULL && ((fake_sa_t *)c->sa)->magic == FAKE_MAGIC,
          "a context in use survives its replacement");
    {
        unsigned before = g_destroyed;
        nls_ctx_release(c);
        CHECK(g_destroyed == before + 1, "freed by its last user");
    }

    snprintf(g_ctx, sizeof(g_ctx), "F latest trusted height only rises");
    CHECK(nls_note_trusted(hub, 106) == 1 && nls_latest_trusted(hub) == 106, "rise");
    CHECK(nls_note_trusted(hub, 50) == 0 && nls_latest_trusted(hub) == 106,
          "a header from the past never becomes the latest");
    c = nls_acquire(hub);
    CHECK(c->header_height == 106 && nls_files_allowed(hub, c), "equal: files");
    /* CHANGED by the decision 2026-12-25 (one proof per epoch): a newer verified
     * header of the SAME epoch no longer pauses the files; only one of a newer
     * epoch does (before: any newer header did) */
    CHECK(nls_note_trusted(hub, 107) == 1 && nls_files_allowed(hub, c),
          "a newer verified header of the same epoch pauses nothing");
    {
        nls_status_t sx;
        const uint64_t cb = c->boundary;
        CHECK(nls_note_trusted(hub, cb + E_LEN) == 1 && nls_files_allowed(hub, c),
              "the last block of the context's epoch is still its epoch");
        nls_status_get(hub, &sx);
        CHECK(!sx.files_paused, "status: not paused");
        CHECK(nls_note_trusted(hub, cb + E_LEN + 1) == 1 &&
                  !nls_files_allowed(hub, c),
              "the first header of the next epoch pauses the files");
        nls_status_get(hub, &sx);
        CHECK(sx.files_paused, "status: paused by the same rule");
    }
    nls_ctx_release(c);

    snprintf(g_ctx, sizeof(g_ctx), "F epoch wanted by a probe");
    nls_request_epoch(hub, 9 * E_LEN + 1);
    CHECK(nls_epoch_wanted(hub) == 0, "no boundary: ignored");
    nls_request_epoch(hub, 9 * E_LEN);
    CHECK(nls_epoch_wanted(hub) == 9 * E_LEN, "recorded");
    CHECK(nls_publish(hub, fake_ctx(hub, 200, 4, 8, 8 * E_LEN)) == NLS_PUB_REPLACED, "boundary below");
    CHECK(nls_epoch_wanted(hub) == 0, "one refresh per request, whatever it reached");
    nls_request_epoch(hub, 9 * E_LEN);
    CHECK(nls_epoch_wanted(hub) == 9 * E_LEN, "asked again while a probe is held");
    CHECK(nls_publish(hub, fake_ctx(hub, 201, 5, 8, 9 * E_LEN)) == NLS_PUB_REPLACED, "boundary equal");
    CHECK(nls_epoch_wanted(hub) == 0, "covered: cleared");
    nls_request_epoch(hub, 9 * E_LEN);
    CHECK(nls_epoch_wanted(hub) == 0, "an epoch the context covers needs nothing");

    snprintf(g_ctx, sizeof(g_ctx), "F threads");
    {
        reader_t rd[THREADS];
        pthread_t th[THREADS];
        unsigned bad = 0, idle = 0;
        nls_free(hub);
        hub = nls_new();
        g_destroyed = 0;
        for (int i = 0; i < THREADS; i++) {
            memset(&rd[i], 0, sizeof(rd[i]));
            rd[i].hub = hub;
            CHECK(pthread_create(&th[i], NULL, reader_main, &rd[i]) == 0, "thread");
        }
        /* the readers start when the machine lets them: the first context waits
         * for each of them to have used it once, so that the others are
         * published while all of them read (on a busy machine every publication
         * could be over before one reader ran). A reader that never gets there
         * ends at SPIN_BOUND and is counted as bad */
        CHECK(nls_publish(hub, fake_ctx(hub, 999, 7, 8, 0)) == NLS_PUB_REPLACED,
              "the first one");
        for (int i = 0; i < THREADS; i++)
            for (unsigned long s = 0; s < SPIN_BOUND &&
                     __atomic_load_n(&rd[i].acquired, __ATOMIC_ACQUIRE) == 0; s++)
                sched_yield();
        for (unsigned i = 0; i < PUBLISHES; i++) {
            nls_ctx_t *n = fake_ctx(hub, 1000 + i, 7, 8, 0);
            CHECK(n && nls_publish(hub, n) == NLS_PUB_REPLACED, "publish");
            nls_note_trusted(hub, 1001 + i);
            if ((i & 15) == 0) sched_yield();
        }
        for (int i = 0; i < THREADS; i++)
            __atomic_store_n(&rd[i].stop, 1, __ATOMIC_RELEASE);
        for (int i = 0; i < THREADS; i++) {
            pthread_join(th[i], NULL);
            bad += rd[i].seen_bad;
            idle += rd[i].acquired == 0;
        }
        CHECK(bad == 0, "no reader ever saw a freed context, no bound expired");
        CHECK(idle == 0, "every reader did run");
        nls_free(hub);
        hub = NULL;
        CHECK(g_destroyed == PUBLISHES + 1, "every context destroyed exactly once");
    }
    return 0;
}

/* ═══ G: askers ═════════════════════════════════════════════════════════ */

/* The decision 2026-12-25: an asker counts as unserved only against the context
 * that is current (the host found no status of it there). So these cases first
 * publish a context (one refresh with no asker) and hand the askers over with it
 * as the context they were found missing in. `*c0` is released by the caller. */
static int g_prime(rig_t *r, nls_ctx_t **c0) {
    nlsc_result_t res;
    CHECK(rig_refresh(r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "primed");
    *c0 = nls_acquire(r->hub);
    CHECK(*c0 != NULL, "a context to ask against");
    return 0;
}

static int group_g(void) {
    rig_t r;
    nlsc_result_t res;
    nls_ctx_t *c, *c0;
    const world_t *ws[1] = { &W0 };

    /* CHANGED by the decision 2026-12-25: nls_request_asker takes the context the
     * host found the status missing in (NULL = only remember), and the age limit
     * (max_age_ns / NLSC_BLOCK_NS) is gone: askers are counted in epochs */
    snprintf(g_ctx, sizeof(g_ctx), "G askers: unknown, active, exiting, left out");
    CHECK(rig_open(&r, ws, 1, 2, NULL) == 0, "rig");
    if (g_prime(&r, &c0)) return 1;
    nls_request_asker(r.hub, g_fp[4], r.env.now, c0);          /* active          */
    nls_request_asker(r.hub, g_fp[ASKER], r.env.now, c0);      /* exiting         */
    nls_request_asker(r.hub, g_stranger, r.env.now, c0);       /* not registered  */
    nls_request_asker(r.hub, g_fp[7], r.env.now, c0);          /* left out        */
    nls_request_asker(r.hub, g_fp[ME], r.env.now, c0);         /* this node       */
    nls_ctx_release(c0);
    CHECK(nls_askers_unserved(r.hub, g_fp[ME]) == 4,
          "four askers wait (this node's own key is not an asker)");
    r.env.node[1].skip_reg_idx = 7;              /* the refresh starts at node 1 */
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "published");
    CHECK(r.env.last_asked_n == 5 && r.env.bad_keys == 0,
          "own key + four askers, ascending, the own key once");
    c = nls_acquire(r.hub);
    {
        const nodus_sa_reg_t *a = nodus_sa_reg_of(c->sa, g_fp[4]);
        const nodus_sa_reg_t *x = nodus_sa_reg_of(c->sa, g_fp[ASKER]);
        const nodus_sa_reg_t *s = nodus_sa_reg_of(c->sa, g_stranger);
        const nodus_sa_reg_t *l = nodus_sa_reg_of(c->sa, g_fp[7]);
        CHECK(a && a->state == NODUS_SA_REG_PROVEN &&
              a->row.status == DNA_V2_STORAGE_ACTIVE, "active asker");
        CHECK(x && x->state == NODUS_SA_REG_PROVEN &&
              x->row.status == DNA_V2_STORAGE_EXITING, "exiting asker");
        CHECK(s && s->state == NODUS_SA_REG_NOT_REGISTERED, "unknown asker");
        CHECK(l && l->state == NODUS_SA_REG_UNKNOWN,
              "a row left out is unknown, never absent");
    }
    nls_ctx_release(c);
    CHECK(nls_askers_unserved(r.hub, g_fp[ME]) == 1,
          "three are served, the one left out still waits");
    r.env.visible_max = W0.h + 1;
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED,
          "the next refresh asks the next node");
    c = nls_acquire(r.hub);
    {
        const nodus_sa_reg_t *l = nodus_sa_reg_of(c->sa, g_fp[7]);
        CHECK(l && l->state == NODUS_SA_REG_PROVEN, "which has the row");
    }
    nls_ctx_release(c);
    CHECK(nls_askers_unserved(r.hub, g_fp[ME]) == 0, "all served");
    rig_close(&r);

    snprintf(g_ctx, sizeof(g_ctx), "G an asker every node leaves out");
    CHECK(rig_open(&r, ws, 1, 2, NULL) == 0, "rig");
    if (g_prime(&r, &c0)) return 1;
    r.env.node[0].skip_reg_idx = 7;
    r.env.node[1].skip_reg_idx = 7;
    nls_request_asker(r.hub, g_fp[7], r.env.now, c0);
    nls_ctx_release(c0);
    for (unsigned i = 1; i <= NLS_ASKER_TRIES; i++) {
        CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "published");
        CHECK(nls_askers_unserved(r.hub, g_fp[ME]) ==
                  (i < NLS_ASKER_TRIES ? 1u : 0u),
              "it waits NLS_ASKER_TRIES refreshes and drives no more after them");
    }
    /* and when it asks again in the same epoch: remembered, but no refresh */
    c0 = nls_acquire(r.hub);
    nls_request_asker(r.hub, g_fp[7], r.env.now, c0);
    nls_ctx_release(c0);
    CHECK(nls_askers_unserved(r.hub, g_fp[ME]) == 0,
          "tries used up: no refresh because of it before the next epoch");
    rig_close(&r);

    snprintf(g_ctx, sizeof(g_ctx), "G askers of a refresh that fails, and of one that changes node");
    CHECK(rig_open(&r, ws, 1, 2, NULL) == 0, "rig");
    if (g_prime(&r, &c0)) return 1;
    nls_request_asker(r.hub, g_fp[4], r.env.now, c0);
    nls_request_asker(r.hub, g_fp[ASKER], r.env.now, c0);
    nls_ctx_release(c0);
    r.env.node[0].mode = r.env.node[1].mode = PM_SILENT;
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_NO_PROOF, "no proof");
    CHECK(nls_askers_unserved(r.hub, g_fp[ME]) == 2,
          "nobody was served by it");
    r.env.node[1].mode = PM_OK;                 /* asked second this time    */
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "the second node");
    CHECK(r.env.node[0].n_proof > NLSC_ROUNDS && r.env.last_asked_n == 3,
          "the second node is asked for the same askers");
    c = nls_acquire(r.hub);
    CHECK(c && nodus_sa_reg_of(c->sa, g_fp[4])->state == NODUS_SA_REG_PROVEN &&
          nodus_sa_reg_of(c->sa, g_fp[ASKER])->state == NODUS_SA_REG_PROVEN,
          "both are in the context");
    nls_ctx_release(c);
    CHECK(nls_askers_unserved(r.hub, g_fp[ME]) == 0, "and served");
    rig_close(&r);

    snprintf(g_ctx, sizeof(g_ctx), "G more than 127 askers, in turns");
    CHECK(rig_open(&r, ws, 1, 1, NULL) == 0, "rig");
    if (g_prime(&r, &c0)) return 1;
    for (unsigned i = 0; i < 130; i++) {
        uint8_t fp[64];
        memset(fp, 0, sizeof(fp));
        fp[0] = (uint8_t)(i + 1);
        fp[1] = 0xEE;
        nls_request_asker(r.hub, fp, r.env.now, c0);
    }
    nls_ctx_release(c0);
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "first");
    CHECK(r.env.last_asked_n == 128 && r.env.bad_keys == 0,
          "own key + 127 askers = 128 keys");
    CHECK(nls_askers_unserved(r.hub, g_fp[ME]) == 3,
          "three take their turn later (not left out for a whole epoch)");
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "second");
    CHECK(r.env.last_asked_n == 128 && nls_askers_unserved(r.hub, g_fp[ME]) == 0,
          "the three first (those never included), then fill");
    rig_close(&r);

    snprintf(g_ctx, sizeof(g_ctx), "G this node's own row left out: another node");
    CHECK(rig_open(&r, ws, 1, 2, NULL) == 0, "rig");
    r.env.node[0].skip_reg_idx = ME;
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "published");
    CHECK(res.nodes_wrong == 1 && res.why == NODUS_SA_REGISTRY_ROW,
          "the node that left it out is counted wrong");
    c = nls_acquire(r.hub);
    CHECK(c && nodus_sa_reg_of(c->sa, g_fp[ME])->state == NODUS_SA_REG_PROVEN,
          "the context is the other node's");
    nls_ctx_release(c);
    rig_close(&r);
    return 0;
}

/* ═══ H: members that leave, change, and a proof refused meanwhile ═════ */

/* H = 9E. (8E, 9E] is the epoch before: refused in the whole epoch that starts at
 * 9E; (7E, 8E] and before: taken. */
static const uint64_t g_exit[4] = { 9 * E_LEN, 8 * E_LEN + 1, 8 * E_LEN, 7 * E_LEN + 1 };
static world_t WA, WB, WC, WX, WR[4];

static int build_boundary_worlds(void) {
    spec_t s;
    static const unsigned m10[10] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9 };
    static const unsigned m11[11] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
    static const unsigned m_leave[10] = { 0, 1, 2, 4, 5, 6, 7, 8, 9, 10 };
    static const unsigned m_swap[11] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 11 };
    spec_base(&s);
    if (world_make(&WA, &s) != 0) return -1;      /* h = 8E + 3              */

    /* WB: the next epoch (h = 9E + 3): node 3 (this node) left, status
     * RELEASED; sets 7E, 8E, 9E */
    s.h = 9 * E_LEN + 3;
    s.nset = 0;
    spec_set(&s, 7 * E_LEN, m10, 10);
    spec_set(&s, 8 * E_LEN, m11, 11);
    spec_set(&s, 9 * E_LEN, m_leave, 10);
    s.reg_status[ME] = DNA_V2_STORAGE_RELEASED;
    s.seg_pub[s.nseg++] = 9 * E_LEN + 1;
    if (world_make(&WB, &s) != 0) return -1;

    /* WC: the same epoch, node 10 exchanged for node 11, the same size. Its
     * own height: the header of a height carries one app_hash (fill_header) */
    s.h = 9 * E_LEN + 4;
    s.nset = 0;
    spec_set(&s, 7 * E_LEN, m10, 10);
    spec_set(&s, 8 * E_LEN, m11, 11);
    spec_set(&s, 9 * E_LEN, m_swap, 11);
    s.reg_status[ME] = DNA_V2_STORAGE_ACTIVE;
    if (world_make(&WC, &s) != 0) return -1;

    /* WX: this node registered and left again before any set was frozen with
     * it: EXITING, in no set */
    s.nset = 0;
    spec_set(&s, 7 * E_LEN, m_leave, 7);
    spec_set(&s, 8 * E_LEN, m_leave, 9);
    spec_set(&s, 9 * E_LEN, m_leave, 10);
    s.reg_status[ME] = DNA_V2_STORAGE_EXITING;
    if (world_make(&WX, &s) != 0) return -1;

    /* WR: the same, RELEASED, by exit height (g_exit): the chain takes a new
     * registration from two epochs after the epoch of the exit on */
    s.reg_status[ME] = DNA_V2_STORAGE_RELEASED;
    for (size_t i = 0; i < 4; i++) {
        s.me_exit = g_exit[i];
        if (world_make(&WR[i], &s) != 0) return -1;
    }
    return 0;
}

static int group_h(void) {
    rig_t r;
    nlsc_result_t res;
    nls_ctx_t *c;
    const world_t *ws[3] = { &WA, &WB, &WC };
    nls_status_t sts;

    snprintf(g_ctx, sizeof(g_ctx), "H a member that left at the boundary");
    CHECK(rig_open(&r, ws, 3, 2, NULL) == 0, "rig");
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "epoch 8E");
    c = nls_acquire(r.hub);
    CHECK(c && c->sa->boundary == 8 * E_LEN && c->sa->have_set_h, "H = 8E");
    nls_ctx_release(c);
    for (size_t i = 0; i < 2; i++) r.env.node[i].world = 1;
    rig_see(&r, 1);
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "epoch 9E");
    CHECK(res.req_members == 1 && res.req_sets == 1,
          "members and set headers changed: read again, whole");
    c = nls_acquire(r.hub);
    CHECK(c->sa->boundary == 9 * E_LEN, "H = 9E");
    {
        int in_h = 0, in_prev = 0;
        for (size_t i = 0; i < c->sa->set_h.n; i++)
            if (!memcmp(c->sa->set_h.fp[i], g_fp[ME], 64)) in_h = 1;
        for (size_t i = 0; i < c->sa->set_prev.n; i++)
            if (!memcmp(c->sa->set_prev.fp[i], g_fp[ME], 64)) in_prev = 1;
        CHECK(!in_h && in_prev, "gone from set(H), still in set(H - E)");
    }
    CHECK(hold_equals_expected(c->sa) && c->sa->n_hold > 0 &&
          c->sa->n_probe == 0,
          "it still has files to hold for one epoch and is not probed");
    nls_status_get(r.hub, &sts);
    CHECK(sts.state == NLS_ST_RELEASED_PREV, "released, serving the previous set");
    nls_ctx_release(c);
    rig_close(&r);

    snprintf(g_ctx, sizeof(g_ctx), "H left before the first frozen set");
    {
        const world_t *wx[1] = { &WX };
        CHECK(rig_open(&r, wx, 1, 1, NULL) == 0, "rig");
        CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "epoch 9E");
        nls_status_get(r.hub, &sts);
        CHECK(sts.state == NLS_ST_EXITING && sts.n_hold == 0,
              "exiting, not yet released, and nothing to hold");
        rig_close(&r);
    }

    for (size_t i = 0; i < 4; i++) {
        const world_t *wr[1] = { &WR[i] };

        snprintf(g_ctx, sizeof(g_ctx), "H released, in no set, exit height %llu",
                 (unsigned long long)g_exit[i]);
        CHECK(rig_open(&r, wr, 1, 1, NULL) == 0, "rig");
        CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "epoch 9E");
        nls_status_get(r.hub, &sts);
        CHECK(sts.n_hold == 0 &&
              sts.state == (i < 2 ? NLS_ST_RELEASED_PREV : NLS_ST_RELEASED_OUT),
              "out only when the chain takes a new registration in the next block");
        rig_close(&r);
    }

    for (int there = 0; there < 2; there++) {
        const world_t *wx[1] = { &WX };
        snprintf(g_ctx, sizeof(g_ctx), "H the validators change at H + 2, header %s",
                 there ? "one block later" : "never there");
        CHECK(rig_open(&r, wx, 1, 1, NULL) == 0, "rig");
        r.env.vchange = WX.h + 2;
        if (there) r.env.h2_at = r.env.now + 5LL * 1000000000LL;
        CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "published");
        c = nls_acquire(r.hub);
        CHECK(c && c->seats.known == there && c->seats.height == WX.h + 2, "the seats");
        if (there)
            CHECK(c->seats.n == 5 && c->seats.hash[0] == 0x92 && r.env.waits == 2 &&
                  nls_latest_trusted(r.hub) == WX.h + 2,
                  "the set of H + 2, after 2 s and 4 s");
        else
            CHECK(c->seats.n == 0 && res.waited_ns == NLSC_WAIT_BUDGET_NS,
                  "unknown after the budget, and the context is there");
        nls_ctx_release(c);
        rig_close(&r);
    }

    snprintf(g_ctx, sizeof(g_ctx), "H exchanged with the set size unchanged");
    CHECK(rig_open(&r, ws, 3, 2, NULL) == 0, "rig");
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "epoch 8E");
    for (size_t i = 0; i < 2; i++) r.env.node[i].world = 2;
    rig_see(&r, 2);
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "epoch 9E");
    CHECK(res.req_members == 1, "the members root changed with the size");
    c = nls_acquire(r.hub);
    {
        int has10 = 0, has11 = 0;
        for (size_t i = 0; i < c->sa->set_h.n; i++) {
            if (!memcmp(c->sa->set_h.fp[i], g_fp[10], 64)) has10 = 1;
            if (!memcmp(c->sa->set_h.fp[i], g_fp[11], 64)) has11 = 1;
        }
        CHECK(c->sa->set_h.n == 11 && !has10 && has11, "the exchange is in");
        CHECK(c->sa->n_missing == 0, "the new member's key was fetched");
    }
    nls_ctx_release(c);
    rig_close(&r);

    snprintf(g_ctx, sizeof(g_ctx), "H the proof refused during the change");
    CHECK(rig_open(&r, ws, 3, 2, NULL) == 0, "rig");
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "epoch 8E");
    for (size_t i = 0; i < 2; i++) r.env.node[i].world = 2;
    rig_see(&r, 2);
    /* node 1 (asked first now): the proof of the NEW epoch, the members of the
     * OLD one with the old height: no fault, another proof (then the next
     * node) */
    r.env.node[1].tk_table = 1;
    r.env.node[1].tk_kind = TK_STALE;
    r.env.node[1].tk_arg = 0;
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "published");
    CHECK(res.nodes_wrong == 0, "stale rows named with their own height: no fault");
    CHECK(r.env.node[1].n_proof == 1 + NLSC_AGAIN_MAX, "asked again a bounded number of times");
    rig_close(&r);

    snprintf(g_ctx, sizeof(g_ctx), "H stale rows labelled with the proof's height");
    CHECK(rig_open(&r, ws, 3, 2, NULL) == 0, "rig");
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "epoch 8E");
    for (size_t i = 0; i < 2; i++) r.env.node[i].world = 2;
    rig_see(&r, 2);
    r.env.node[1].tk_table = 1;
    r.env.node[1].tk_kind = TK_STALE;
    r.env.node[1].tk_arg = 0;
    r.env.node[1].rows_h_force = WC.h;
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "published");
    CHECK(res.nodes_wrong == 1 && res.why == NODUS_SA_ROOT_MEMBERS,
          "the same height: a bad node");
    CHECK(r.env.node[1].n_proof == 1, "not asked again");
    rig_close(&r);
    return 0;
}

/* ═══ I: storage.db ═════════════════════════════════════════════════════ */

static int file_size(const char *p, long *sz) {
    struct stat sb;
    if (stat(p, &sb) != 0) return -1;
    *sz = (long)sb.st_size;
    return 0;
}

static int group_i(void) {
    char path[300];
    nodus_sdb_t *db = NULL;
    uint8_t other[NODUS_SDB_CHAIN_ID_LEN];
    long s1 = 0, s2 = 0;

    snprintf(g_ctx, sizeof(g_ctx), "I the five results of opening");
    path_of("i.db", path, sizeof(path));
    rm_db("i.db");
    CHECK(nlsc_db_open(path, g_chain_id, &db) == NLSC_DB_CREATED, "lost: created");
    CHECK(nlsc_db_state(NLSC_DB_CREATED) == NLS_ST_STARTING, "and the role starts");
    nodus_sdb_close(db);
    db = NULL;
    CHECK(nlsc_db_open(path, g_chain_id, &db) == NLSC_DB_READY, "ready");
    nodus_sdb_close(db);

    {   /* damaged: a file that is not a storage.db */
        FILE *f = fopen(path, "wb");
        char junk[1000];
        memset(junk, 0x5A, sizeof(junk));
        CHECK(f != NULL, "open junk");
        fwrite(junk, 1, sizeof(junk), f);
        fclose(f);
        db = NULL;
        CHECK(nlsc_db_open(path, g_chain_id, &db) == NLSC_DB_REPLACED && db,
              "damaged: replaced by a new one");
        nodus_sdb_close(db);
    }

    memset(other, 0x22, sizeof(other));
    CHECK(file_size(path, &s1) == 0, "size");
    db = NULL;
    CHECK(nlsc_db_open(path, other, &db) == NLSC_DB_REFUSE_OTHER_CHAIN && !db,
          "another chain: refused");
    CHECK(nlsc_db_state(NLSC_DB_REFUSE_OTHER_CHAIN) == NLS_ST_OTHER_CHAIN, "state");
    CHECK(file_size(path, &s2) == 0 && s1 == s2, "and the file is untouched");

    {   /* another schema */
        sqlite3 *raw = NULL;
        CHECK(sqlite3_open(path, &raw) == SQLITE_OK, "raw open");
        CHECK(sqlite3_exec(raw, "UPDATE meta SET value=x'00000002' WHERE key='schema'",
                           NULL, NULL, NULL) == SQLITE_OK, "schema 2");
        sqlite3_close(raw);
        CHECK(file_size(path, &s1) == 0, "size");
        db = NULL;
        CHECK(nlsc_db_open(path, g_chain_id, &db) == NLSC_DB_REFUSE_SCHEMA && !db,
              "another schema: refused");
        CHECK(nlsc_db_state(NLSC_DB_REFUSE_SCHEMA) == NLS_ST_NEWER_DIRECTORY,
              "and the state says that a newer program wrote it");
        CHECK(file_size(path, &s2) == 0 && s1 == s2, "and the file is untouched");
    }

    {   /* disk error: a path that cannot be reached; a good file elsewhere
         * is never deleted for it */
        char bad[400];
        snprintf(bad, sizeof(bad), "%s/no-such-dir/x.db", g_dir);
        db = NULL;
        CHECK(nlsc_db_open(bad, g_chain_id, &db) == NLSC_DB_STOP_IO && !db,
              "unreachable path: stop, keep what is complete");
        CHECK(nlsc_db_state(NLSC_DB_STOP_IO) == NLS_ST_DISK, "state");
        CHECK(file_size(path, &s2) == 0 && s1 == s2, "the other file is still there");
    }
    rm_db("i.db");

    {   /* a write that fails during a refresh: the context is still used */
        rig_t r;
        nlsc_result_t res;
        sqlite3 *raw = NULL;
        const world_t *ws[1] = { &W0 };
        nodus_sdb_t *wdb = NULL;
        nls_status_t sts;
        path_of("w.db", path, sizeof(path));
        rm_db("w.db");
        CHECK(nlsc_db_open(path, g_chain_id, &wdb) == NLSC_DB_CREATED, "created");
        CHECK(rig_open(&r, ws, 1, 2, wdb) == 0, "rig");
        CHECK(sqlite3_open(path, &raw) == SQLITE_OK, "raw");
        CHECK(sqlite3_exec(raw, "BEGIN EXCLUSIVE", NULL, NULL, NULL) == SQLITE_OK,
              "the file is locked by someone else");
        CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED,
              "the verified context is published all the same");
        CHECK(res.db_rc == NODUS_SDB_ERR_IO, "the write said I/O");
        nls_status_get(r.hub, &sts);
        CHECK(sts.state == NLS_ST_ACTIVE && sts.db_failed,
              "the state is the proven one, and the failed write is told beside it");
        sqlite3_exec(raw, "ROLLBACK", NULL, NULL, NULL);
        sqlite3_close(raw);
        r.env.visible_max = W0.h + 1;
        CHECK(rig_refresh(&r, &res) == 0 && res.db_rc == NODUS_SDB_OK,
              "the lock is gone: the next refresh stores");
        nls_status_get(r.hub, &sts);
        CHECK(sts.state == NLS_ST_ACTIVE && !sts.db_failed, "told no more");
        rig_close(&r);
        nodus_sdb_close(wdb);
        wdb = NULL;

        /* a good file that cannot be read now is a disk error, not a damaged
         * file: it stays */
        CHECK(sqlite3_open(path, &raw) == SQLITE_OK, "raw");
        CHECK(sqlite3_exec(raw, "BEGIN EXCLUSIVE", NULL, NULL, NULL) == SQLITE_OK,
              "locked by someone else");
        CHECK(file_size(path, &s1) == 0, "size");
        CHECK(nlsc_db_open(path, g_chain_id, &wdb) == NLSC_DB_STOP_IO && !wdb,
              "a locked file: stop");
        CHECK(file_size(path, &s2) == 0 && s1 == s2, "it was not deleted");
        sqlite3_exec(raw, "ROLLBACK", NULL, NULL, NULL);
        sqlite3_close(raw);
        CHECK(nlsc_db_open(path, g_chain_id, &wdb) == NLSC_DB_READY && wdb,
              "and it is read when the lock is gone");
        nodus_sdb_close(wdb);
        rm_db("w.db");
    }

    {   /* a restart: what was stored is read, nothing is believed */
        rig_t r, r2;
        nlsc_result_t res;
        const world_t *ws[2] = { &W0, &W1 };
        nodus_sdb_t *d1 = NULL, *d2 = NULL;
        nodus_sdb_rc_t drc;
        path_of("r.db", path, sizeof(path));
        rm_db("r.db");
        CHECK(nlsc_db_open(path, g_chain_id, &d1) == NLSC_DB_CREATED, "created");
        CHECK(rig_open(&r, ws, 2, 2, d1) == 0, "rig");
        CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "first");
        rig_close(&r);
        nodus_sdb_close(d1);

        CHECK(nlsc_db_open(path, g_chain_id, &d2) == NLSC_DB_READY, "reopened");
        CHECK(rig_open(&r2, ws, 2, 2, d2) == 0, "rig");
        CHECK(nlsc_load(r2.st, &drc) == 0, "loaded");
        CHECK(nlsc_last_h(r2.st) == W0.h, "the last verified height is known");
        for (size_t i = 0; i < 2; i++) r2.env.node[i].world = 0;
        CHECK(rig_refresh(&r2, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "refresh");
        CHECK(res.req_segments == 0 && res.req_cc == 0,
              "segments and chain config: the stored lists, root unchanged");
        CHECK(res.req_members == 1 && res.req_sets == 1,
              "members and set headers are never kept across a run");
        CHECK(res.req_keys == 0, "the stored keys are used");
        CHECK(res.nodes_wrong == 0, "no fault");
        rig_close(&r2);
        nodus_sdb_close(d2);

        /* tampered: the stored segments are not what the chain proves */
        {
            sqlite3 *raw = NULL;
            rig_t r3;
            nodus_sdb_t *d3 = NULL;
            CHECK(sqlite3_open(path, &raw) == SQLITE_OK, "raw");
            CHECK(sqlite3_exec(raw, "DELETE FROM segments WHERE k = "
                               "(SELECT MAX(k) FROM segments)", NULL, NULL,
                               NULL) == SQLITE_OK, "a segment removed from storage.db");
            sqlite3_close(raw);
            CHECK(nlsc_db_open(path, g_chain_id, &d3) == NLSC_DB_READY, "reopened");
            CHECK(rig_open(&r3, ws, 2, 2, d3) == 0, "rig");
            CHECK(nlsc_load(r3.st, &drc) == 0, "loaded");
            CHECK(rig_refresh(&r3, &res) == 0 && res.out == NLSC_OUT_PUBLISHED,
                  "refresh");
            CHECK(res.nodes_wrong == 0,
                  "a damaged store is dropped and read again, no node blamed");
            CHECK(res.req_segments >= 1, "the list was read again");
            rig_close(&r3);
            nodus_sdb_close(d3);
        }
        rm_db("r.db");
    }
    return 0;
}

/* ═══ J: the chain cannot carry the role ═══════════════════════════════ */

static int role_case(const char *name, const spec_t *sp, nodus_sa_status_t why,
                     nls_state_t state) {
    world_t w;
    rig_t r;
    nlsc_result_t res;
    nls_status_t sts;
    const world_t *ws[1] = { &w };
    snprintf(g_ctx, sizeof(g_ctx), "J %s", name);
    CHECK(world_make(&w, sp) == 0, "world");
    CHECK(rig_open(&r, ws, 1, 3, NULL) == 0, "rig");
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_ROLE, "role refused");
    CHECK(res.why == why, nodus_sa_status_name(res.why));
    CHECK(res.nodes_wrong == 0 && res.waited_ns == 0 && r.env.node[0].n_proof == 1 &&
          r.env.node[1].n_proof == 0, "another node does not help: no more asked");
    nls_status_get(r.hub, &sts);
    CHECK(sts.state == state, "state");
    CHECK(nls_acquire(r.hub) == NULL, "no context");
    rig_close(&r);
    world_free(&w);
    return 0;
}

static int group_j(void) {
    spec_t s;
    rig_t r;
    nlsc_result_t res;
    const world_t *ws[1] = { &W0 };

    spec_base(&s);
    s.cc[3].v = E_LEN == 720 ? 15 : 720;       /* the other chain's length   */
    if (role_case("epoch length of another chain", &s,
                  NODUS_SA_EPOCH_LENGTH_DIFFERS, NLS_ST_EPOCH_DIFFERS)) return 1;

    spec_base(&s);
    s.ncc = 3;                                 /* row 202 gone               */
    if (role_case("row 202 missing", &s, NODUS_SA_EPOCH_ROW_MISSING,
                  NLS_ST_ROLE_REFUSED)) return 1;

    spec_base(&s);
    spec_cc(&s, 202, E_LEN, 1, 1);             /* a second row 202           */
    if (role_case("row 202 doubled", &s, NODUS_SA_EPOCH_ROW_DOUBLED,
                  NLS_ST_ROLE_REFUSED)) return 1;

    snprintf(g_ctx, sizeof(g_ctx), "J one node says a newer generation: only its word");
    CHECK(rig_open(&r, ws, 1, 3, NULL) == 0, "rig");
    r.env.node[0].gen = NODUS_SA_RULESET_GEN + 1;
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED &&
          res.nodes_wrong == 0, "the next node gives a proof");
    r.env.node[1].mode = r.env.node[2].mode = PM_SILENT;
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_NO_PROOF,
          "the others silent: no proof, and no word about an update");
    rig_close(&r);

    snprintf(g_ctx, sizeof(g_ctx), "J a newer generation: update required");
    CHECK(rig_open(&r, ws, 1, 2, NULL) == 0, "rig");
    r.env.node[0].gen = r.env.node[1].gen = NODUS_SA_RULESET_GEN + 1;
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_ROLE &&
          res.why == NODUS_SA_GENERATION, "generation 9");
    {
        nls_status_t sts;
        nls_status_get(r.hub, &sts);
        CHECK(sts.state == NLS_ST_UPDATE_REQUIRED, "update required");
    }
    rig_close(&r);

    snprintf(g_ctx, sizeof(g_ctx), "J an older generation is an older node");
    CHECK(rig_open(&r, ws, 1, 2, NULL) == 0, "rig");
    r.env.node[0].gen = NODUS_SA_RULESET_GEN - 1;
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "next node");
    CHECK(res.nodes_wrong == 0 && r.env.node[1].n_proof == 1,
          "no fault; the other node answered");
    rig_close(&r);
    return 0;
}

/* ═══ K: when a refresh runs, the sessions ═════════════════════════════ */

#define SEC(x) ((int64_t)(x) * 1000000000LL)

/* A node inside an epoch with a context: the validators answered a second ago
 * and announce a height of the same epoch, the look at the own row is far away
 * (SEC(100000)): the decision 2026-12-25 offers a header check, a refresh or a
 * look at the own row only for a reason, so what this state offers is the look
 * at the own row, far away, which is how "nothing is due" reads below.
 * CHANGED: the base state used to have a header check due (last_check long ago);
 * that is now due only while one of the four reasons holds. */
static void sched_base(nlsc_sched_in_t *in, uint64_t members) {
    nlsc_sched_init(in, SEC(100));
    in->epoch_length = E_LEN;
    in->members = members;
    in->have_ctx = 1;
    in->ctx_header_height = 8 * E_LEN + 4;
    in->ctx_boundary = 8 * E_LEN;
    in->latest_header_height = in->ctx_header_height;
    nlsc_note_announced(in, in->ctx_header_height, SEC(4999));   /* epoch 8E */
    in->last_check_ns = SEC(1000);
    in->last_look_ns = SEC(100000);
    in->has_place = 1;
    in->last_set_epoch = 8 * E_LEN;
    in->seats = 8;
}

static int group_k(void) {
    nlsc_sched_in_t in;
    nlsc_sched_out_t out;
    const int64_t t0 = SEC(5000);

    snprintf(g_ctx, sizeof(g_ctx), "K the interval c");
    CHECK(nlsc_interval_ns(5) == SEC(60), "5 members: 60 s");
    CHECK(nlsc_interval_ns(120) == SEC(60), "120 members: still 60 s");
    CHECK(nlsc_interval_ns(121) == SEC(60) + 500000000LL, "121 members: 60.5 s");
    CHECK(nlsc_interval_ns(1024) == SEC(512), "1024 members: 512 s");
    CHECK(nlsc_interval_ns(0) == SEC(60), "no set: 60 s");

    snprintf(g_ctx, sizeof(g_ctx), "K first refresh, then the look for a header");
    nlsc_sched_init(&in, t0);
    in.epoch_length = E_LEN;
    nlsc_sched(&in, t0, &out);
    CHECK(out.act == NLSC_ACT_REFRESH && out.why == NLSC_WHY_FIRST && out.at_ns == t0,
          "no context: refresh now");
    nlsc_sched_init(&in, t0 - SEC(10));          /* a header check too: no context */
    in.epoch_length = E_LEN;
    in.last_check_ns = t0 - SEC(10);
    in.announced_rose_ns = t0 - SEC(1);
    nlsc_sched(&in, t0, &out);
    CHECK(out.act == NLSC_ACT_REFRESH, "the refresh first");
    sched_base(&in, 5);
    nlsc_sched(&in, t0, &out);
    CHECK(out.act == NLSC_ACT_LOOK_OWN && out.at_ns > t0 + SEC(3600),
          "inside an epoch, validators answering, same epoch announced: no header "
          "check and no refresh is offered (only the far look at the own row)");
    /* the four reasons for a look at a header (decision 2026-12-25 point 2) */
    snprintf(g_ctx, sizeof(g_ctx), "K a header is looked for only for a reason");
    sched_base(&in, 5);
    in.announced_rose_ns = t0 - SEC(181);                          /* c. silent    */
    nlsc_sched(&in, t0, &out);
    CHECK(out.act == NLSC_ACT_CHECK_HEADER && out.why == NLSC_WHY_INTERVAL &&
          out.at_ns == t0, "c. silent for 180 s, the last check long ago: now");
    in.last_check_ns = t0 - SEC(10);
    nlsc_sched(&in, t0, &out);
    CHECK(out.act == NLSC_ACT_CHECK_HEADER && out.at_ns == t0 + SEC(50),
          "5 members: 60 s after the last check");
    in.announced_rose_ns = t0 - SEC(179);
    nlsc_sched(&in, t0, &out);
    CHECK(out.act != NLSC_ACT_CHECK_HEADER, "silent for 179 s only: not yet");
    sched_base(&in, 5);                          /* never an answer: from the start */
    in.announced_rose_ns = -1;
    in.start_ns = t0 - SEC(100);
    nlsc_sched(&in, t0, &out);
    CHECK(out.act != NLSC_ACT_CHECK_HEADER, "no answer yet, 100 s since the start");
    in.start_ns = t0 - SEC(180);
    nlsc_sched(&in, t0, &out);
    CHECK(out.act == NLSC_ACT_CHECK_HEADER, "no answer ever, 180 s since the start: "
          "the program works as it did before");
    /* what counts as a rise: a validator that stands still, or a middle that goes
     * down and up again, is no chain that runs; a wrong height far above is
     * forgotten */
    sched_base(&in, 5);
    in.announced_height = in.announced_top = 0;
    nlsc_note_announced(&in, 100 * E_LEN + 5, t0 - SEC(300));
    nlsc_note_announced(&in, 100 * E_LEN + 5, t0 - SEC(1));
    CHECK(in.announced_rose_ns == t0 - SEC(300), "answers with the same height: no rise");
    nlsc_note_announced(&in, 100 * E_LEN + 4, t0 - SEC(1));
    nlsc_note_announced(&in, 100 * E_LEN + 5, t0);
    CHECK(in.announced_rose_ns == t0 - SEC(300) &&
              in.announced_height == 100 * E_LEN + 5,
          "a block down and up again: the height follows, no rise");
    in.ctx_boundary = 100 * E_LEN;                  /* the announced epoch is known */
    nlsc_sched(&in, t0, &out);
    CHECK(out.act == NLSC_ACT_CHECK_HEADER,
          "validators that answer and stand still: the look by interval");
    nlsc_note_announced(&in, 100 * E_LEN + 6, t0);
    nlsc_sched(&in, t0, &out);
    CHECK(out.act != NLSC_ACT_CHECK_HEADER, "it rises: no look");
    nlsc_note_announced(&in, (uint64_t)1 << 60, t0);
    nlsc_note_announced(&in, 100 * E_LEN + 7, t0 + SEC(1));
    CHECK(in.announced_top == 100 * E_LEN + 7 && in.announced_rose_ns == t0 + SEC(1),
          "a height far too high is forgotten with the next answer");
    nlsc_note_announced(&in, 0, t0 + SEC(2));
    CHECK(in.announced_height == 100 * E_LEN + 7, "height 0: nothing");
    sched_base(&in, 1024);
    in.announced_rose_ns = t0 - SEC(500);
    in.last_check_ns = t0 - SEC(10);
    nlsc_sched(&in, t0, &out);
    CHECK(out.act == NLSC_ACT_CHECK_HEADER && out.at_ns == t0 + SEC(502),
          "1024 members: 512 s after the last check");
    sched_base(&in, 5);                                         /* d. no network */
    in.no_network = 1;
    in.last_check_ns = t0 - SEC(10);
    nlsc_sched(&in, t0, &out);
    CHECK(out.act == NLSC_ACT_CHECK_HEADER && out.at_ns == t0 + SEC(50),
          "d. the last look said no network: by interval");
    /* CHANGED: a newer announced epoch used to start a look for a header at once
     * and the refresh after the header; now the refresh starts at once, from the
     * announced height H, and verifies header H + 1 itself. A look comes first
     * only when a whole epoch was missed, and again only when the refresh
     * failed. */
    snprintf(g_ctx, sizeof(g_ctx), "K the announced epoch starts the refresh at once");
    sched_base(&in, 5);
    in.last_check_ns = t0 - SEC(10);
    nlsc_note_announced(&in, 9 * E_LEN - 1, t0 - SEC(5));
    nlsc_sched(&in, t0, &out);
    CHECK(in.announced_b == 8 * E_LEN && out.act == NLSC_ACT_NONE,
          "H - 1 announced: still the epoch before; nothing is due, and no look at "
          "the own row is begun in the last blocks before an epoch");
    {
        nlsc_sched_in_t q;
        for (uint64_t to = 1; to <= NLSC_QUIET_BLOCKS + 1; to++) {
            sched_base(&q, 5);
            nlsc_note_announced(&q, 9 * E_LEN - to, t0 - SEC(5));
            nlsc_sched(&q, t0, &out);
            CHECK(out.act == (to <= NLSC_QUIET_BLOCKS ? NLSC_ACT_NONE
                                                      : NLSC_ACT_LOOK_OWN),
                  "the look at the own row: not within 3 blocks of the next epoch");
        }
        sched_base(&q, 5);
        q.start_ns = t0 - NLSC_STATUS_SILENT_NS;
        nlsc_note_announced(&q, 9 * E_LEN - 1, t0 - NLSC_STATUS_SILENT_NS);
        q.last_check_ns = -1;
        nlsc_sched(&q, t0, &out);
        CHECK(out.act == NLSC_ACT_CHECK_HEADER && out.at_ns == t0,
              "a chain that stands there: the look for a header by interval goes on "
              "(it does the upkeep as well)");
    }
    nlsc_note_announced(&in, 9 * E_LEN, t0 - SEC(3));
    CHECK(in.announced_b == 9 * E_LEN && in.announced_b_ns == t0 - SEC(3),
          "H announced: epoch H, at the stamp of that answer");
    nlsc_sched(&in, t0, &out);
    CHECK(out.act == NLSC_ACT_REFRESH && out.why == NLSC_WHY_BOUNDARY &&
              out.at_ns == t0,
          "a refresh, no look for a header before it (5 members, 8 seats: at once)");
    nlsc_note_announced(&in, 9 * E_LEN - 1, t0 - SEC(1));   /* the middle flaps */
    CHECK(in.announced_b == 9 * E_LEN && in.announced_b_ns == t0 - SEC(3),
          "the epoch and its stamp follow the highest height: a middle that goes "
          "down a block does not start the delay again");
    nlsc_note_announced(&in, 9 * E_LEN + E_LEN / 2, t0);
    CHECK(in.announced_b_ns == t0 - SEC(3), "a rise inside the epoch is no new epoch");

    snprintf(g_ctx, sizeof(g_ctx), "K the announced epoch: the start delay of the place");
    sched_base(&in, 1024);
    in.place = 600;
    in.last_check_ns = t0 - SEC(10);
    nlsc_note_announced(&in, 9 * E_LEN, t0);
    nlsc_sched(&in, t0, &out);
    CHECK(out.act == NLSC_ACT_REFRESH && out.why == NLSC_WHY_BOUNDARY &&
              out.at_ns == t0 + SEC(300),
          "place 600 of 1024: 300 s after the announcement (and no earlier look "
          "for a header is offered)");
    in.place = 1020;                                  /* among the last 8 seats */
    nlsc_sched(&in, t0, &out);
    CHECK(out.at_ns == t0, "the last seats: at once");
    in.place = 600;
    in.last_set_epoch = 7 * E_LEN;
    nlsc_sched(&in, t0, &out);
    CHECK(out.at_ns == t0, "a last verified set that is not set(H - E): at once");

    snprintf(g_ctx, sizeof(g_ctx), "K a refresh in the old epoch is asked again");
    sched_base(&in, 5);
    in.last_check_ns = t0;
    nlsc_note_announced(&in, 9 * E_LEN, t0);
    for (unsigned i = 1; i <= NLSC_AGAIN_TRIES + 1; i++) {
        const int64_t t = t0 + (int64_t)i * SEC(3);
        nlsc_note_refresh(&in, NLSC_WHY_BOUNDARY, 1, t);   /* published, still old */
        in.last_look_ns = SEC(100000);
        nlsc_sched(&in, t + 1, &out);
        if (i <= NLSC_AGAIN_TRIES)
            CHECK(out.act == NLSC_ACT_REFRESH && out.why == NLSC_WHY_BOUNDARY &&
                      out.at_ns == t + NLSC_AGAIN_NS && in.again_n == i,
                  "again after 2 s, three times");
        else
            CHECK(out.act == NLSC_ACT_REFRESH && out.at_ns == t + SEC(60) &&
                      in.again_n == i,
                  "after the third repeat: once per interval");
    }
    nlsc_note_announced(&in, 10 * E_LEN, t0 + SEC(100));      /* the next epoch */
    in.ctx_boundary = 9 * E_LEN;
    nlsc_note_refresh(&in, NLSC_WHY_BOUNDARY, 1, t0 + SEC(101));
    CHECK(in.again_b == 10 * E_LEN && in.again_n == 1,
          "the count belongs to one announced epoch and starts again with the next");
    /* one that names a higher epoch with every answer: the first refresh of an
     * epoch comes at the earliest 10 s after the last one of this kind */
    sched_base(&in, 5);
    in.last_check_ns = t0;
    nlsc_note_announced(&in, 9 * E_LEN, t0);
    nlsc_note_refresh(&in, NLSC_WHY_BOUNDARY, 1, t0 + SEC(1));
    nlsc_note_announced(&in, 10 * E_LEN, t0 + SEC(2));
    in.ctx_boundary = 9 * E_LEN;
    in.last_set_epoch = 9 * E_LEN;
    in.last_look_ns = SEC(100000);
    nlsc_sched(&in, t0 + SEC(2), &out);
    CHECK(out.act == NLSC_ACT_REFRESH && out.why == NLSC_WHY_BOUNDARY &&
              out.at_ns == t0 + SEC(1) + NLSC_PROBE_GAP_NS,
          "another epoch announced a second later: not before 10 s are over");
    nlsc_sched(&in, t0 + SEC(3600), &out);
    CHECK(out.act == NLSC_ACT_REFRESH && out.at_ns == t0 + SEC(3600),
          "a real epoch later: at once");
    sched_base(&in, 5);
    in.last_check_ns = t0;
    nlsc_note_announced(&in, 9 * E_LEN, t0);
    nlsc_note_refresh(&in, NLSC_WHY_BOUNDARY, 0, t0 + SEC(2));  /* failed          */
    CHECK(in.again_n == 0, "a failed refresh is not counted (the retry floor is)");
    nlsc_note_refresh(&in, NLSC_WHY_ASKER, 1, t0 + SEC(3));
    CHECK(in.again_n == 0, "nor a published one of another kind");
    in.retry_not_before_ns = t0 + SEC(10);
    nlsc_sched(&in, t0 + SEC(3), &out);
    CHECK(out.act == NLSC_ACT_REFRESH && out.at_ns == t0 + SEC(10),
          "a failed refresh: NLSC_RETRY_NS as for every trigger");

    snprintf(g_ctx, sizeof(g_ctx), "K a header is looked for: a failed refresh, a missed epoch");
    sched_base(&in, 5);
    in.last_check_ns = t0 - SEC(10);
    nlsc_note_announced(&in, 9 * E_LEN, t0);
    in.retry_not_before_ns = t0 + SEC(1000);          /* the last refresh failed  */
    nlsc_sched(&in, t0, &out);
    CHECK(out.act == NLSC_ACT_CHECK_HEADER && out.at_ns == t0 + SEC(50),
          "b. a newer epoch is announced and the last refresh failed: per interval");
    sched_base(&in, 5);
    in.last_check_ns = t0 - SEC(10);
    nlsc_note_announced(&in, 10 * E_LEN + 3, t0);     /* a whole epoch missed     */
    nlsc_sched(&in, t0, &out);
    CHECK(out.act == NLSC_ACT_CHECK_HEADER && out.at_ns == t0,
          "a. a whole epoch missed: the first look at once, before the refresh");
    nlsc_note_check(&in, t0);
    CHECK(in.checked_boundary == 10 * E_LEN && in.last_check_ns == t0,
          "the look is noted for that epoch");
    nlsc_sched(&in, t0 + SEC(5), &out);
    CHECK(out.act == NLSC_ACT_REFRESH && out.why == NLSC_WHY_BOUNDARY &&
              out.at_ns == t0 + SEC(5),
          "after the look the announced refresh is offered");
    in.retry_not_before_ns = t0 + SEC(1000);          /* ... and it failed        */
    nlsc_sched(&in, t0 + SEC(5), &out);
    CHECK(out.act == NLSC_ACT_CHECK_HEADER && out.at_ns == t0 + SEC(60),
          "a. the later looks: per interval");
    nlsc_note_announced(&in, 11 * E_LEN + 1, t0 + SEC(6));
    nlsc_sched(&in, t0 + SEC(7), &out);
    CHECK(out.act == NLSC_ACT_CHECK_HEADER && out.at_ns == t0 + NLSC_PROBE_GAP_NS,
          "another newer epoch missed: again, 10 s after the look before");
    sched_base(&in, 5);                          /* the epoch after: no look at all */
    in.last_check_ns = t0 - SEC(10);
    nlsc_note_announced(&in, 10 * E_LEN, t0);
    in.ctx_boundary = 9 * E_LEN;
    in.last_set_epoch = 9 * E_LEN;
    nlsc_sched(&in, t0, &out);
    CHECK(out.act == NLSC_ACT_REFRESH && out.at_ns == t0,
          "exactly one epoch above the context: refresh, no look");

    snprintf(g_ctx, sizeof(g_ctx), "K a context that lacks something is completed soon");
    sched_base(&in, 5);
    in.seats_missing = 1;
    in.last_refresh_ns = t0 - SEC(3);
    nlsc_sched(&in, t0, &out);
    CHECK(out.act == NLSC_ACT_REFRESH && out.why == NLSC_WHY_INCOMPLETE &&
              out.at_ns == t0 + SEC(7),
          "seats not known: a refresh NLSC_RETRY_NS after the last one");
    in.seats_missing = 0;
    in.keys_missing = 1;
    nlsc_sched(&in, t0, &out);
    CHECK(out.act == NLSC_ACT_REFRESH && out.why == NLSC_WHY_INCOMPLETE &&
              out.at_ns == t0 - SEC(3) + SEC(60),
          "keys missing: after c");
    in.last_refresh_ns = -1;
    nlsc_sched(&in, t0, &out);
    CHECK(out.why == NLSC_WHY_INCOMPLETE && out.at_ns == t0, "no refresh yet: now");
    in.retry_not_before_ns = t0 + SEC(10);
    nlsc_sched(&in, t0, &out);
    CHECK(out.why == NLSC_WHY_INCOMPLETE && out.at_ns == t0 + SEC(10),
          "after a failed one the retry floor holds");
    in.keys_missing = 0;
    in.retry_not_before_ns = -1;
    nlsc_sched(&in, t0, &out);
    CHECK(out.act == NLSC_ACT_LOOK_OWN, "nothing missing: nothing is due");
    nlsc_note_refresh(&in, NLSC_WHY_INCOMPLETE, 1, t0 + SEC(1));
    CHECK(in.last_refresh_ns == t0 + SEC(1), "the end of any refresh is noted");

    sched_base(&in, 5);                          /* a. no context yet: see FIRST  */
    in.have_ctx = 0;
    nlsc_sched(&in, t0, &out);
    CHECK(out.act == NLSC_ACT_REFRESH && out.why == NLSC_WHY_FIRST,
          "a. no context: the refresh comes first");
    in.retry_not_before_ns = t0 + SEC(1000);     /* ... and while it must wait */
    nlsc_sched(&in, t0, &out);
    CHECK(out.act == NLSC_ACT_CHECK_HEADER && out.why == NLSC_WHY_INTERVAL &&
              out.at_ns == t0,
          "a. no context: the look for a header is offered (the last one was long ago)");

    snprintf(g_ctx, sizeof(g_ctx), "K a newer header of the same epoch starts no refresh");
    sched_base(&in, 5);
    in.last_check_ns = t0;
    in.latest_header_height = in.ctx_header_height + 1;
    nlsc_sched(&in, t0, &out);
    CHECK(out.act == NLSC_ACT_LOOK_OWN, "CHANGED: before, a refresh was due at once "
          "(NLSC_WHY_HEADER, now removed)");
    in.latest_header_height = in.ctx_header_height + E_LEN - 5;     /* last block */
    nlsc_sched(&in, t0, &out);
    CHECK(out.act == NLSC_ACT_LOOK_OWN, "still the same epoch");

    snprintf(g_ctx, sizeof(g_ctx), "K the own row: its refresh and its look");
    sched_base(&in, 5);
    in.own_unknown = 1;                           /* the state is STATUS_UNKNOWN  */
    nlsc_sched(&in, t0, &out);
    CHECK(out.act == NLSC_ACT_REFRESH && out.why == NLSC_WHY_OWN && out.at_ns == t0,
          "OWN: the hub state is STATUS_UNKNOWN (or the write failed)");
    in.last_own_refresh_ns = t0 - SEC(10);
    nlsc_sched(&in, t0, &out);
    CHECK(out.why == NLSC_WHY_OWN && out.at_ns == t0 + SEC(50),
          "at most once per interval");
    in.own_unknown = 0;
    in.own_changed = 1;                           /* the look said "changed"      */
    in.last_own_refresh_ns = -1;
    nlsc_sched(&in, t0, &out);
    CHECK(out.act == NLSC_ACT_REFRESH && out.why == NLSC_WHY_OWN && out.at_ns == t0,
          "OWN: the look said changed");
    in.own_changed = 0;
    sched_base(&in, 5);
    in.last_look_ns = -1;
    nlsc_sched(&in, t0, &out);
    CHECK(out.act == NLSC_ACT_LOOK_OWN && out.at_ns == t0, "the look, never made: now");
    in.last_look_ns = t0 - SEC(10);
    nlsc_sched(&in, t0, &out);
    CHECK(out.act == NLSC_ACT_LOOK_OWN && out.at_ns == t0 + SEC(50),
          "the look once per interval");
    nlsc_note_refresh(&in, NLSC_WHY_OWN, 1, t0);
    CHECK(in.last_own_refresh_ns == t0 && in.last_look_ns == t0,
          "a published refresh starts the next look's interval");
    nlsc_note_refresh(&in, NLSC_WHY_ASKER, 0, t0 + 1);
    CHECK(in.last_unknown_refresh_ns == t0 + 1 && in.last_look_ns == t0,
          "a refresh that published nothing leaves the look alone");
    in.have_ctx = 0;
    in.last_look_ns = -1;
    nlsc_sched(&in, t0, &out);
    CHECK(out.act != NLSC_ACT_LOOK_OWN, "no look without a context");

    snprintf(g_ctx, sizeof(g_ctx), "K the boundary: the order by place");
    {
        static const uint64_t members[2] = { 5, 1024 };
        for (int m = 0; m < 2; m++) {
            const uint64_t n = members[m];
            uint64_t places[3] = { 0, n / 2, n - 1 };
            for (int p = 0; p < 3; p++) {
                sched_base(&in, n);
                in.last_check_ns = t0;
                in.ctx_header_height = 8 * E_LEN + 1;
                in.latest_header_height = 9 * E_LEN + 1;     /* H + 1 of 9E */
                in.boundary_header_ns = t0;
                in.place = places[p];
                nlsc_sched(&in, t0, &out);
                CHECK(out.act == NLSC_ACT_REFRESH && out.why == NLSC_WHY_BOUNDARY,
                      "the boundary refresh");
                if (n == 5) {
                    CHECK(out.at_ns == t0, "5 members and 8 seats: all at once");
                } else if (p == 0) {
                    CHECK(out.at_ns == t0, "the first member: place 0, i / 2 = 0 s");
                } else if (p == 1) {
                    CHECK(out.at_ns == t0 + SEC(256), "a middle member: 512 / 2 s");
                } else {
                    CHECK(out.at_ns == t0, "the last member of 1024: at once");
                }
            }
        }
        sched_base(&in, 1024);
        in.last_check_ns = t0;
        in.latest_header_height = 9 * E_LEN + 1;
        in.boundary_header_ns = t0;
        in.place = 1015;
        nlsc_sched(&in, t0, &out);
        CHECK(out.at_ns == t0 + (int64_t)1015 * 500000000LL, "1015: 507.5 s");
        in.place = 1016;
        nlsc_sched(&in, t0, &out);
        CHECK(out.at_ns == t0, "1016 is among the last 8 seats: at once");

        snprintf(g_ctx, sizeof(g_ctx), "K after a change of the set");
        in.place = 600;
        in.last_set_epoch = 7 * E_LEN;        /* the last verified set is not set(H - E) */
        nlsc_sched(&in, t0, &out);
        CHECK(out.at_ns == t0, "last verified set is not set(H - E): at once");
        in.last_set_epoch = 8 * E_LEN;
        in.has_place = 0;
        nlsc_sched(&in, t0, &out);
        CHECK(out.at_ns == t0, "a node without a place: at once");
        in.has_place = 1;
        in.place = 600;
        nlsc_sched(&in, t0, &out);
        CHECK(out.at_ns == t0 + SEC(300), "and with the place back: 300 s");

        snprintf(g_ctx, sizeof(g_ctx), "K the boundary takes the place of the ordinary one");
        CHECK(out.why == NLSC_WHY_BOUNDARY && out.at_ns > t0,
              "not the ordinary refresh at once");
        in.probe_epoch = 9 * E_LEN;
        nlsc_sched(&in, t0, &out);
        CHECK(out.why == NLSC_WHY_PROBE && out.at_ns == t0,
              "a probe naming the epoch starts it at once, before the order");
        in.last_probe_refresh_ns = t0 - SEC(3);
        nlsc_sched(&in, t0, &out);
        CHECK(out.why == NLSC_WHY_PROBE && out.at_ns == t0 + SEC(7),
              "the next one of that kind 10 s after the last");
        in.last_probe_refresh_ns = -1;
        in.probe_epoch = 8 * E_LEN;           /* an epoch already verified */
        nlsc_sched(&in, t0, &out);
        CHECK(out.why == NLSC_WHY_BOUNDARY, "a probe of a verified epoch changes nothing");
    }

    snprintf(g_ctx, sizeof(g_ctx), "K an unknown asker: at most one per 10 s");
    sched_base(&in, 5);
    in.last_check_ns = t0;
    in.unknown_asker = 1;
    nlsc_sched(&in, t0, &out);
    CHECK(out.why == NLSC_WHY_ASKER && out.at_ns == t0, "at once");
    in.last_unknown_refresh_ns = t0 - SEC(4);
    nlsc_sched(&in, t0, &out);
    CHECK(out.why == NLSC_WHY_ASKER && out.at_ns == t0 + SEC(6), "not before 10 s");
    in.last_unknown_refresh_ns = t0 - SEC(11);
    nlsc_sched(&in, t0, &out);
    CHECK(out.why == NLSC_WHY_ASKER && out.at_ns == t0, "after 10 s: at once");

    snprintf(g_ctx, sizeof(g_ctx), "K the retry floor");
    in.retry_not_before_ns = t0 + SEC(10);
    in.probe_epoch = 9 * E_LEN;
    nlsc_sched(&in, t0, &out);
    CHECK(out.act == NLSC_ACT_REFRESH && out.at_ns == t0 + SEC(10),
          "a failed refresh holds every trigger back");

    snprintf(g_ctx, sizeof(g_ctx), "K the seat set of H + 2");
    {
        uint8_t held[3][64], next[64];
        memset(held[0], 1, 64); memset(held[1], 2, 64); memset(held[2], 3, 64);
        memset(next, 2, 64);
        CHECK(nlsc_seat_source(next, (const uint8_t (*)[64])held, 3) == 1,
              "a held set whose hash is next_validators_hash");
        memset(next, 9, 64);
        CHECK(nlsc_seat_source(next, (const uint8_t (*)[64])held, 3) == -1,
              "otherwise header H + 2 is verified");
        CHECK(nlsc_seat_source(next, (const uint8_t (*)[64])held, 0) == -1, "none held");
    }

    snprintf(g_ctx, sizeof(g_ctx), "K the sessions");
    CHECK(nlsc_sessions(5, 0, 0, t0, t0 + SEC(1000)) == NLSC_SESS_OPEN_NOW,
          "c = 60 s: always open");
    CHECK(nlsc_sessions(5, 1, 0, t0, t0 + SEC(1000)) == NLSC_SESS_KEEP, "and kept");
    CHECK(nlsc_sessions(1024, 1, 0, t0, t0 + SEC(100)) == NLSC_SESS_CLOSE_NOW,
          "c > 60 s, nothing due: closed after the refresh");
    CHECK(nlsc_sessions(1024, 0, 0, t0, t0 + SEC(100)) == NLSC_SESS_KEEP, "stays closed");
    CHECK(nlsc_sessions(1024, 0, 0, t0, t0 + SEC(4)) == NLSC_SESS_OPEN_NOW,
          "opened shortly before the work is due");
    CHECK(nlsc_sessions(1024, 0, 0, t0, t0) == NLSC_SESS_OPEN_NOW, "or when it is due");
    CHECK(nlsc_sessions(1024, 1, 1, t0, t0 + SEC(100)) == NLSC_SESS_KEEP,
          "never closed while work runs");
    CHECK(nlsc_sessions(1024, 0, 1, t0, t0 + SEC(100)) == NLSC_SESS_OPEN_NOW,
          "and opened if it runs without them");
    return 0;
}

/* ═══ L: the deletion decision ═════════════════════════════════════════ */

static int in_list(const uint64_t *a, size_t n, uint64_t v) {
    for (size_t i = 0; i < n; i++) if (a[i] == v) return 1;
    return 0;
}

/* a published context of `sp` for node ME, from a refresh over three nodes */
static int ctx_of(const spec_t *sp, world_t *w, rig_t *r, nls_ctx_t **c) {
    nlsc_result_t res;
    const world_t *ws[1];
    if (world_make(w, sp) != 0) return -1;
    ws[0] = w;
    if (rig_open(r, ws, 1, 1, NULL) != 0) return -1;
    if (rig_refresh(r, &res) != 0 || res.out != NLSC_OUT_PUBLISHED) return -1;
    *c = nls_acquire(r->hub);
    return *c ? 0 : -1;
}

static int group_l(void) {
    spec_t s;
    world_t w;
    rig_t r;
    nls_ctx_t *c = NULL;
    uint64_t disk[64], k = 0, busy[2];
    size_t nd = 0;
    nodus_retain_why_t why;

    snprintf(g_ctx, sizeof(g_ctx), "L every condition holds");
    spec_base(&s);
    CHECK(ctx_of(&s, &w, &r, &c) == 0, "context");
    CHECK(c->sa->n_hold > 0 && c->sa->n_hold < 11 && c->sa->assigned, "a hold list");
    for (uint64_t i = 1; i <= 30; i++) disk[nd++] = i;
    {
        /* the files below the 7 newest on disk, published, not held */
        uint64_t expect[32];
        size_t ne = 0;
        for (size_t i = 0; i + 7 < nd; i++)
            if (disk[i] <= 11 && !in_list(c->sa->hold, c->sa->n_hold, disk[i]))
                expect[ne++] = disk[i];
        CHECK(ne >= 2, "a fixture that has files to delete");
        why = nls_next_delete(r.hub, c, 1, disk, nd, NULL, 0, g_fp[ME], &k);
        CHECK(why == NODUS_RETAIN_DELETE && k == expect[0], "the smallest one");
        CHECK(!in_list(c->sa->hold, c->sa->n_hold, k), "never one that is held");
        CHECK(k <= 11, "published");

        snprintf(g_ctx, sizeof(g_ctx), "L busy files are not chosen");
        busy[0] = expect[0];
        why = nls_next_delete(r.hub, c, 1, disk, nd, busy, 1, g_fp[ME], &k);
        CHECK(why == NODUS_RETAIN_DELETE && k == expect[1], "the next one");

        snprintf(g_ctx, sizeof(g_ctx), "L the whole run, file by file");
        {
            size_t left = nd;
            unsigned deleted = 0;
            while ((why = nls_next_delete(r.hub, c, 1, disk, left, NULL, 0,
                                          g_fp[ME], &k)) == NODUS_RETAIN_DELETE) {
                size_t at = 0;
                CHECK(k <= 11 && !in_list(c->sa->hold, c->sa->n_hold, k),
                      "published and not held");
                while (at < left && disk[at] != k) at++;
                CHECK(at + 7 < left, "outside the 7 newest on disk");
                memmove(disk + at, disk + at + 1, (left - at - 1) * sizeof(*disk));
                left--;
                CHECK(++deleted < 64, "bounded");
            }
            CHECK(why == NODUS_RETAIN_NOTHING, "then nothing");
            CHECK(deleted == ne, "exactly the files that were allowed");
            for (size_t i = 0; i < c->sa->n_hold; i++)
                CHECK(in_list(disk, left, c->sa->hold[i]) ||
                      c->sa->hold[i] > 11, "every held file is still there");
            CHECK(in_list(disk, left, 12) && in_list(disk, left, 29),
                  "a number above the newest published is never deleted");
        }
    }

    snprintf(g_ctx, sizeof(g_ctx), "L no complete refresh in this run");
    nd = 0;
    for (uint64_t i = 1; i <= 30; i++) disk[nd++] = i;
    why = nls_next_delete(r.hub, c, 0, disk, nd, NULL, 0, g_fp[ME], &k);
    CHECK(why == NODUS_RETAIN_NOT_VERIFIED, "not verified");

    snprintf(g_ctx, sizeof(g_ctx), "L the height advances between decision and file");
    why = nls_next_delete(r.hub, c, 1, disk, nd, NULL, 0, g_fp[ME], &k);
    CHECK(why == NODUS_RETAIN_DELETE, "the decision");
    /* CHANGED (decision 2026-12-25): a newer header of the same epoch moves
     * nothing the decision reads; one of the next epoch does */
    CHECK(nls_note_trusted(r.hub, c->header_height + 1) == 1, "a newer header");
    why = nls_next_delete(r.hub, c, 1, disk, nd, NULL, 0, g_fp[ME], &k);
    CHECK(why == NODUS_RETAIN_DELETE, "the same epoch: the decision stands");
    CHECK(nls_note_trusted(r.hub, c->boundary + E_LEN + 1) == 1, "a header of the next epoch");
    why = nls_next_delete(r.hub, c, 1, disk, nd, NULL, 0, g_fp[ME], &k);
    CHECK(why == NODUS_RETAIN_HEIGHT_MOVED, "compared again before the file: nothing is deleted");
    nls_ctx_release(c);
    rig_close(&r);
    world_free(&w);

    snprintf(g_ctx, sizeof(g_ctx), "L no assignment (set(H) missing)");
    spec_base(&s);
    s.nset = 2;                                   /* 6E and 7E only          */
    CHECK(ctx_of(&s, &w, &r, &c) == 0, "context");
    CHECK(!c->sa->assigned, "no assignment");
    why = nls_next_delete(r.hub, c, 1, disk, nd, NULL, 0, g_fp[ME], &k);
    CHECK(why == NODUS_RETAIN_NO_ASSIGNMENT, "delete nothing");
    nls_ctx_release(c);
    rig_close(&r);
    world_free(&w);

    snprintf(g_ctx, sizeof(g_ctx), "L own row not in set(H)");
    spec_base(&s);
    {
        static const unsigned no_me[10] = { 0, 1, 2, 4, 5, 6, 7, 8, 9, 10 };
        s.nset = 2;
        spec_set(&s, 8 * E_LEN, no_me, 10);
    }
    CHECK(ctx_of(&s, &w, &r, &c) == 0, "context");
    why = nls_next_delete(r.hub, c, 1, disk, nd, NULL, 0, g_fp[ME], &k);
    CHECK(why == NODUS_RETAIN_NOT_IN_SET, "a node outside the verified set deletes nothing");
    nls_ctx_release(c);
    rig_close(&r);
    world_free(&w);

    snprintf(g_ctx, sizeof(g_ctx), "L skipped: fail_streak 3 keeps the files");
    spec_base(&s);
    s.set[2].fs[ME] = 3;
    CHECK(ctx_of(&s, &w, &r, &c) == 0, "context");
    why = nls_next_delete(r.hub, c, 1, disk, nd, NULL, 0, g_fp[ME], &k);
    CHECK(why == NODUS_RETAIN_SKIPPED, "skipped");
    nls_ctx_release(c);
    rig_close(&r);
    world_free(&w);

    snprintf(g_ctx, sizeof(g_ctx), "L fail_streak 2 is not skipped");
    spec_base(&s);
    s.set[2].fs[ME] = 2;
    CHECK(ctx_of(&s, &w, &r, &c) == 0, "context");
    why = nls_next_delete(r.hub, c, 1, disk, nd, NULL, 0, g_fp[ME], &k);
    CHECK(why == NODUS_RETAIN_DELETE, "two is below the line");
    nls_ctx_release(c);
    rig_close(&r);
    world_free(&w);
    return 0;
}

/* ═══ M: the downloader's light-block requests ═════════════════════════ */

static int group_m(void) {
    rig_t r;
    const world_t *ws[1] = { &W0 };
    uint8_t *b = NULL;
    size_t len = 0;

    snprintf(g_ctx, sizeof(g_ctx), "M a light block for the downloader");
    CHECK(rig_open(&r, ws, 1, 3, NULL) == 0, "rig");
    r.env.lb_nodes_silent = 1;
    CHECK(nls_lb_request(r.hub, 17280) == 0 && nls_lb_request(r.hub, 17280) == 0,
          "idempotent");
    CHECK(nls_lb_result(r.hub, 17280, &b, &len) == NLS_LB_PENDING, "pending");
    CHECK(nlsc_serve_requests(r.st, &r.io, r.hub) == 1, "served");
    CHECK(r.env.busy == 0, "no callback ran with the mutex held");
    CHECK(r.env.lb_calls == 2, "the silent node first, the next one answered");
    CHECK(nls_lb_result(r.hub, 17280, &b, &len) == NLS_LB_DONE && len == 9 && b,
          "done");
    CHECK(b[8] == 1, "from node 1");
    free(b);
    CHECK(nls_lb_result(r.hub, 17280, &b, &len) == NLS_LB_NONE, "handed out once");

    r.env.lb_nodes_silent = 0;           /* the host refused that block and asks
                                          * again: another node answers       */
    for (int i = 0; i < 3; i++) {
        CHECK(nls_lb_request(r.hub, 17280) == 0, "again");
        CHECK(nlsc_serve_requests(r.st, &r.io, r.hub) == 1, "served");
        CHECK(nls_lb_result(r.hub, 17280, &b, &len) == NLS_LB_DONE && b &&
              b[8] == (2 + i) % 3, "from the next node each time (node 1 was the last)");
        free(b);
        b = NULL;
    }

    /* two heights in turn: each goes on at the node after its own last one,
     * not after the other's (with a shared place in the row each of them would
     * meet the same node again) */
    {
        unsigned from[2][3];
        for (int i = 0; i < 6; i++) {
            const uint64_t ht = i % 2 ? 34560 : 51840;
            CHECK(nls_lb_request(r.hub, ht) == 0, "in turn");
            CHECK(nlsc_serve_requests(r.st, &r.io, r.hub) == 1, "served");
            CHECK(nls_lb_result(r.hub, ht, &b, &len) == NLS_LB_DONE && b, "done");
            from[i % 2][i / 2] = b[8];
            free(b);
            b = NULL;
        }
        for (int j = 0; j < 2; j++)
            CHECK(from[j][1] == (from[j][0] + 1) % 3 && from[j][2] == (from[j][0] + 2) % 3,
                  "every node once");
    }
    r.env.lb_nodes_silent = 3;
    CHECK(nls_lb_request(r.hub, 5) == 0, "request");
    CHECK(nlsc_serve_requests(r.st, &r.io, r.hub) == 1, "served");
    CHECK(nls_lb_result(r.hub, 5, &b, &len) == NLS_LB_FAILED, "every node silent: failed");
    for (uint64_t i = 0; i < NLS_LB_MAX; i++)
        CHECK(nls_lb_request(r.hub, 100 + i) == 0, "queue");
    CHECK(nls_lb_request(r.hub, 999) == -1, "the queue is bounded");
    rig_close(&r);
    return 0;
}

/* ═══ N: the hash lists of the assigned files (plan 5.4) ═══════════════ */

static int group_n(void) {
    spec_t s;
    world_t w;
    rig_t r;
    nls_ctx_t *c = NULL;
    uint64_t k_hold = 0, k_other = 0;
    uint8_t *b = NULL;
    size_t len = 0;

    snprintf(g_ctx, sizeof(g_ctx), "N a hash list is asked only for the hold list");
    spec_base(&s);
    CHECK(ctx_of(&s, &w, &r, &c) == 0, "context");
    k_hold = c->sa->hold[0];
    for (uint64_t k = 1; k <= c->sa->n_seg && !k_other; k++)
        if (!in_list(c->sa->hold, c->sa->n_hold, k) &&
            !in_list(c->sa->hold, c->sa->n_hold, k - 1))
            k_other = k;
    CHECK(k_hold && k_other, "a fixture with a k that is neither held nor after a held one");
    nls_ctx_release(c);

    CHECK(nls_hl_request(r.hub, k_other) == 0 && nls_hl_request(r.hub, k_other) == 0,
          "idempotent");
    CHECK(nlsc_serve_requests(r.st, &r.io, r.hub) == 1, "served");
    CHECK(r.env.hl_calls == 0, "no node was asked for a list that is not needed");
    CHECK(nls_hl_result(r.hub, k_other, &b, &len) == NLS_LB_FAILED, "failed at once");

    snprintf(g_ctx, sizeof(g_ctx), "N a list that is not the proven one counts the node wrong");
    r.env.hl_mode = 1;
    CHECK(nls_hl_request(r.hub, k_hold) == 0, "request");
    CHECK(nls_hl_result(r.hub, k_hold, &b, &len) == NLS_LB_PENDING, "pending");
    CHECK(nlsc_serve_requests(r.st, &r.io, r.hub) == 1, "served");
    CHECK(r.env.hl_calls == (unsigned)r.env.nnodes, "every node was asked once");
    CHECK(nls_hl_result(r.hub, k_hold, &b, &len) == NLS_LB_FAILED && !b,
          "no list arrives: nothing unchecked is handed over");
    r.env.hl_calls = 0;
    r.env.hl_mode = 2;                       /* a list that is too short        */
    CHECK(nls_hl_request(r.hub, k_hold) == 0, "request");
    CHECK(nlsc_serve_requests(r.st, &r.io, r.hub) == 1, "served");
    CHECK(nls_hl_result(r.hub, k_hold, &b, &len) == NLS_LB_FAILED, "a short list fails");
    r.env.hl_mode = 0;                       /* silent                          */
    CHECK(nls_hl_request(r.hub, k_hold) == 0, "request");
    CHECK(nlsc_serve_requests(r.st, &r.io, r.hub) == 1, "served");
    CHECK(nls_hl_result(r.hub, k_hold, &b, &len) == NLS_LB_FAILED, "a silent node fails");

    snprintf(g_ctx, sizeof(g_ctx), "N the queue is bounded and a request can be cancelled");
    CHECK(nls_hl_request(r.hub, 1) == 0 && nls_hl_request(r.hub, 2) == 0 &&
          nls_hl_request(r.hub, 3) == -1, "NLS_HL_MAX requests at once");
    nls_hl_cancel(r.hub, 1);
    CHECK(nls_hl_result(r.hub, 1, &b, &len) == NLS_LB_NONE, "cancelled");
    CHECK(nls_hl_request(r.hub, 3) == 0, "its place is free again");
    rig_close(&r);
    world_free(&w);
    return 0;
}

/* ═══ main ═════════════════════════════════════════════════════════════ */

/* ═══ P: one proof per epoch (decision 2026-12-25) ═════════════════════
 *  P1 the hub: boundary_of, the announced height, files and the epoch, the
 *     askers counted in epochs;
 *  P2 the look at this node's own registry row: same, changed, absent,
 *     no answer, rate limited, malformed, older than the proof, a node that
 *     lies (one refresh, then quiet);
 *  P3 a whole epoch against the scheduler, with one block per 64.6 s and one
 *     per 4.7 s: one proof, a few header checks. */

static int group_p_hub(void) {
    nls_t *hub = nls_new();
    nls_ctx_t *c;
    uint64_t ah = 0;
    int64_t as = 0;
    const uint64_t B = 4 * E_LEN;

    snprintf(g_ctx, sizeof(g_ctx), "P boundary_of");
    CHECK(nls_boundary_of(0, E_LEN) == 0 && nls_boundary_of(1, E_LEN) == 0 &&
          nls_boundary_of(E_LEN, E_LEN) == 0 &&
          nls_boundary_of(E_LEN + 1, E_LEN) == E_LEN &&
          nls_boundary_of(2 * E_LEN, E_LEN) == E_LEN &&
          nls_boundary_of(2 * E_LEN + 1, E_LEN) == 2 * E_LEN,
          "x = H belongs to the epoch before H; H + 1 opens the epoch of H");

    snprintf(g_ctx, sizeof(g_ctx), "P the announced height");
    CHECK(nls_announced(hub, &ah, &as) == 0, "nothing noted: nothing there");
    nls_note_announced(hub, 0, -1);
    CHECK(nls_announced(hub, &ah, &as) == 0, "height 0 and no stamp: ignored");
    nls_note_announced(hub, 1000, 50);
    CHECK(nls_announced(hub, &ah, &as) == 1 && ah == 1000 && as == 50, "noted");
    nls_note_announced(hub, 1002, 40);
    CHECK(nls_announced(hub, &ah, &as) == 1 && ah == 1002 && as == 50,
          "the height is the latest given; the stamp only rises");
    nls_note_announced(hub, 0, 90);
    CHECK(nls_announced(hub, &ah, &as) == 1 && ah == 1002 && as == 90,
          "a stamp alone moves the stamp");

    snprintf(g_ctx, sizeof(g_ctx), "P files follow the epoch of the context");
    g_destroyed = 0;
    CHECK(nls_publish(hub, fake_ctx(hub, B + 3, 1, 8, B)) == NLS_PUB_REPLACED,
          "a context of epoch B");
    c = nls_acquire(hub);
    CHECK(nls_note_trusted(hub, B + 4) == 1 && nls_files_allowed(hub, c), "its header");
    CHECK(nls_note_trusted(hub, B + E_LEN - 1) == 1 && nls_files_allowed(hub, c),
          "a newer header of the same epoch: files go on");
    CHECK(nls_note_trusted(hub, B + E_LEN) == 1 && nls_files_allowed(hub, c),
          "the last block of the epoch: files go on");
    CHECK(nls_note_trusted(hub, B + E_LEN + 1) == 1 && !nls_files_allowed(hub, c),
          "the first block of the next epoch: files pause (until its context)");
    nls_ctx_release(c);
    CHECK(nls_publish(hub, fake_ctx(hub, B + E_LEN + 3, 2, 8, B + E_LEN)) ==
              NLS_PUB_REPLACED, "the context of the next epoch");
    c = nls_acquire(hub);
    CHECK(nls_files_allowed(hub, c), "serves files again");
    nls_ctx_release(c);

    snprintf(g_ctx, sizeof(g_ctx), "P askers are counted in epochs");
    {
        nls_t *h2 = nls_new();
        uint8_t me[64], a1[64], a2[64], pick[4][64];
        nls_ctx_t *c0;
        memset(me, 1, 64); memset(a1, 2, 64); memset(a2, 3, 64);
        CHECK(nls_publish(h2, fake_ctx(h2, B + 3, 1, 8, B)) == NLS_PUB_REPLACED, "ctx B");
        c0 = nls_acquire(h2);
        nls_request_asker(h2, a1, 10, c0);              /* no status in c0      */
        nls_request_asker(h2, a2, 11, NULL);            /* only remembered      */
        nls_request_asker(h2, me, 12, c0);              /* this node: never one */
        nls_ctx_release(c0);
        CHECK(nls_askers_unserved(h2, me) == 1, "one unserved, one only remembered");
        CHECK(nls_askers_pick(h2, me, pick, 4) == 2 &&
                  memcmp(pick[0], a1, 64) == 0 && memcmp(pick[1], a2, 64) == 0,
              "the unserved first, then the remembered one; never this node");
        nls_askers_included(h2, (const uint8_t (*)[64])pick, 1, 1);
        CHECK(nls_askers_unserved(h2, me) == 0, "a proof that carries it serves it");
        /* an asker against a context that is not the current one causes nothing */
        CHECK(nls_publish(h2, fake_ctx(h2, B + 5, 1, 8, B)) == NLS_PUB_REPLACED, "ctx B again");
        nls_request_asker(h2, a2, 20, c0 = nls_acquire(h2));
        nls_ctx_release(c0);
        CHECK(nls_askers_unserved(h2, me) == 1, "unserved in the current context");
        {
            nls_ctx_t *old = nls_acquire(h2);               /* the one found missing in */
            CHECK(nls_publish(h2, fake_ctx(h2, B + 7, 1, 8, B)) == NLS_PUB_REPLACED, "newer");
            nls_request_asker(h2, a1, 21, old);
            nls_ctx_release(old);
            CHECK(nls_askers_unserved(h2, me) == 1,
                  "a mark against an older context causes no refresh");
        }
        /* the epoch changes: asked in the epoch before = kept */
        CHECK(nls_publish(h2, fake_ctx(h2, B + E_LEN + 3, 2, 8, B + E_LEN)) ==
                  NLS_PUB_REPLACED, "ctx B + E");
        CHECK(nls_askers_unserved(h2, me) == 1 &&
                  nls_askers_pick(h2, me, pick, 4) == 2,
              "asked in the epoch before: still there (and still carried)");
        CHECK(nls_publish(h2, fake_ctx(h2, B + 2 * E_LEN + 3, 3, 8, B + 2 * E_LEN)) ==
                  NLS_PUB_REPLACED, "ctx B + 2E");
        CHECK(nls_askers_unserved(h2, me) == 0 &&
                  nls_askers_pick(h2, me, pick, 4) == 0,
              "asked neither in this epoch nor in the one before: forgotten");
        /* tries used up: quiet until the next epoch */
        c0 = nls_acquire(h2);
        nls_request_asker(h2, a1, 30, c0);
        CHECK(nls_askers_unserved(h2, me) == 1, "back in the table");
        for (unsigned i = 0; i < NLS_ASKER_TRIES; i++)
            nls_askers_left_out(h2, (const uint8_t (*)[64])&a1, 1, 5);
        CHECK(nls_askers_unserved(h2, me) == 0, "tries used up");
        nls_request_asker(h2, a1, 31, c0);
        CHECK(nls_askers_unserved(h2, me) == 0, "asks again in the same epoch: quiet");
        nls_ctx_release(c0);
        CHECK(nls_publish(h2, fake_ctx(h2, B + 3 * E_LEN + 3, 4, 8, B + 3 * E_LEN)) ==
                  NLS_PUB_REPLACED, "the next epoch");
        c0 = nls_acquire(h2);
        nls_request_asker(h2, a1, 32, c0);
        CHECK(nls_askers_unserved(h2, me) == 1, "the next epoch: it counts again");
        nls_ctx_release(c0);
        nls_free(h2);
    }
    nls_free(hub);
    return 0;
}

/* The row of this node, ME, as W0 holds it. A node `n` answers it; the look goes
 * to node 0 first, then 1, ... */
static int group_p_look(void) {
    rig_t r;
    nlsc_result_t res;
    nlsc_sched_in_t in;
    const world_t *ws[1] = { &W0 };

    snprintf(g_ctx, sizeof(g_ctx), "P look: before a context there is nothing to compare");
    CHECK(rig_open(&r, ws, 1, 3, NULL) == 0, "rig");
    CHECK(nlsc_look_own(r.st, &r.io) == NLSC_LOOK_NOTHING &&
              r.env.rows_req[5] == 1, "asked, nothing known to compare with");
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "published");

    snprintf(g_ctx, sizeof(g_ctx), "P look: the same row");
    r.env.rows_req[5] = 0;
    CHECK(nlsc_look_own(r.st, &r.io) == NLSC_LOOK_SAME, "same");
    CHECK(r.env.rows_req[5] == 1, "ONE request to ONE node");
    memset(&in, 0, sizeof(in));
    nlsc_sched_fill(r.st, &in);
    CHECK(!in.own_changed, "nothing marked");

    snprintf(g_ctx, sizeof(g_ctx), "P look: no answer, rate limited, malformed, older");
    for (int k = 0; k < 4; k++) {
        r.env.node[0].mode = r.env.node[1].mode = r.env.node[2].mode =
            k == 0 ? PM_SILENT : k == 1 ? PM_RATE : PM_OK;
        for (int i = 0; i < 3; i++) {
            r.env.node[i].reg_bad_len = k == 2;
            r.env.node[i].rows_h_delta = k == 3 ? -1 : 0;
        }
        CHECK(nlsc_look_own(r.st, &r.io) == NLSC_LOOK_NOTHING,
              "nothing happens");
    }
    for (int i = 0; i < 3; i++) {
        r.env.node[i].mode = PM_OK;
        r.env.node[i].reg_bad_len = 0;
        r.env.node[i].rows_h_delta = 0;
    }
    memset(&in, 0, sizeof(in));
    nlsc_sched_fill(r.st, &in);
    CHECK(!in.own_changed, "and nothing is marked");

    snprintf(g_ctx, sizeof(g_ctx), "P look: the row is left out of the answer, or changed");
    r.env.node[0].skip_reg_idx = ME;
    r.env.node[1].reg_flip = 1;
    r.env.rows_req[5] = 0;
    {
        unsigned seen_changed = 0;
        for (int i = 0; i < 3; i++) {
            nlsc_look_t l = nlsc_look_own(r.st, &r.io);
            seen_changed += l == NLSC_LOOK_CHANGED;
        }
        CHECK(seen_changed >= 2, "the node that leaves it out and the one that "
              "turns it over are both 'changed' (the third node: same)");
    }
    memset(&in, 0, sizeof(in));
    nlsc_sched_fill(r.st, &in);
    CHECK(in.own_changed, "marked");

    snprintf(g_ctx, sizeof(g_ctx), "P look: a lying node costs one refresh, then quiet");
    nlsc_sched_init(&in, 0);
    nlsc_sched_fill(r.st, &in);             /* the module's own fields + the mark */
    in.latest_header_height = in.ctx_header_height;
    nlsc_note_announced(&in, in.ctx_header_height, SEC(4999));   /* the same epoch */
    in.last_look_ns = SEC(100000);
    CHECK(in.own_changed, "the mark comes with the fill");
    {
        nlsc_sched_out_t out;
        nlsc_sched(&in, SEC(5000), &out);
        CHECK(out.act == NLSC_ACT_REFRESH && out.why == NLSC_WHY_OWN,
              "an own refresh is due");
    }
    /* the refresh ends published (the node asked first is honest): the mark is
     * settled by the proof */
    r.env.node[0].skip_reg_idx = -1;
    r.env.node[1].reg_flip = 0;
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "published");
    nlsc_sched_fill(r.st, &in);
    CHECK(!in.own_changed, "cleared by the refresh that ended published");
    {
        nlsc_sched_out_t out;
        nlsc_note_refresh(&in, NLSC_WHY_OWN, 1, SEC(5000));
        nlsc_sched(&in, SEC(5001), &out);
        CHECK(out.act == NLSC_ACT_LOOK_OWN && out.at_ns == SEC(5060),
              "quiet: the next look is one interval away");
    }
    rig_close(&r);
    return 0;
}

/* A context that lacks something is completed soon (NLSC_WHY_INCOMPLETE).
 * What it proves: after a refresh that published without the seats of H + 2, or
 * whose key request got no answer, was malformed or had a rejected key, the
 * module reports it (nlsc_sched_fill) and the scheduler offers a refresh after
 * NLSC_RETRY_NS (seats) or c (keys); a short honest answer and "none of them
 * kept" are answers and report nothing; the next refresh that has what was
 * missing clears the report. Flags: none. Leaves nothing behind. Can pass falsely:
 * the scripted node's key table answers the way KM_* says, not like a real node. */
static void incomplete_sched(const nlsc_t *st, nlsc_sched_in_t *in,
                             int64_t last_refresh, int64_t now,
                             nlsc_sched_out_t *out) {
    nlsc_sched_init(in, 0);
    nlsc_sched_fill(st, in);
    in->latest_header_height = in->ctx_header_height;
    nlsc_note_announced(in, in->ctx_header_height, SEC(4999));
    in->last_look_ns = SEC(100000);
    in->last_refresh_ns = last_refresh;
    nlsc_sched(in, now, out);
}

static int group_p_incomplete(void) {
    rig_t r;
    nlsc_result_t res;
    nlsc_sched_in_t in;
    nlsc_sched_out_t out;
    nls_ctx_t *c;
    const world_t *ws[1] = { &W0 };
    const world_t *wx[1] = { &WX };
    static const int bad[3] = { KM_SILENT, KM_BAD_LEN, KM_REJECT };
    static const int fine[2] = { KM_NONE, KM_SHORT };

    for (int k = 0; k < 3; k++) {
        snprintf(g_ctx, sizeof(g_ctx), "P incomplete: key request mode %d", bad[k]);
        CHECK(rig_open(&r, ws, 1, 1, NULL) == 0, "rig");
        r.env.node[0].key_mode = bad[k];
        CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED &&
                  res.req_keys >= 1, "published; the keys were asked for");
        c = nls_acquire(r.hub);
        CHECK(c && c->sa->n_missing > 0, "the context is without the keys");
        nls_ctx_release(c);
        incomplete_sched(r.st, &in, SEC(5000), SEC(5001), &out);
        CHECK(in.keys_missing == 1 && in.seats_missing == 0, "reported");
        CHECK(out.act == NLSC_ACT_REFRESH && out.why == NLSC_WHY_INCOMPLETE &&
                  out.at_ns == SEC(5000) + nlsc_interval_ns(in.members),
              "a refresh after c");
        r.env.node[0].key_mode = KM_OK;
        CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "again");
        c = nls_acquire(r.hub);
        CHECK(c && c->sa->n_missing == 0, "the keys came");
        nls_ctx_release(c);
        incomplete_sched(r.st, &in, SEC(5000), SEC(5001), &out);
        CHECK(in.keys_missing == 0 && out.act == NLSC_ACT_LOOK_OWN,
              "cleared by the context that has them");
        rig_close(&r);
    }
    for (int k = 0; k < 2; k++) {
        snprintf(g_ctx, sizeof(g_ctx), "P incomplete: an answer is an answer, mode %d",
                 fine[k]);
        CHECK(rig_open(&r, ws, 1, 1, NULL) == 0, "rig");
        r.env.node[0].key_mode = fine[k];
        CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "published");
        incomplete_sched(r.st, &in, SEC(5000), SEC(5001), &out);
        CHECK(in.keys_missing == 0 && out.act == NLSC_ACT_LOOK_OWN,
              "'none of them kept' and a short answer remember nothing");
        rig_close(&r);
    }

    snprintf(g_ctx, sizeof(g_ctx), "P incomplete: the seats of H + 2, and both");
    CHECK(rig_open(&r, wx, 1, 1, NULL) == 0, "rig");
    r.env.vchange = WX.h + 2;
    r.env.node[0].key_mode = KM_SILENT;
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "published");
    c = nls_acquire(r.hub);
    CHECK(c && !c->seats.known, "without the seats");
    nls_ctx_release(c);
    incomplete_sched(r.st, &in, SEC(5000), SEC(5001), &out);
    CHECK(in.seats_missing == 1 && in.keys_missing == 1, "both reported");
    CHECK(out.act == NLSC_ACT_REFRESH && out.why == NLSC_WHY_INCOMPLETE &&
              out.at_ns == SEC(5000) + NLSC_RETRY_NS,
          "the seats first: NLSC_RETRY_NS after the last refresh");
    r.env.node[0].key_mode = KM_OK;
    r.env.h2_at = r.env.now + 5LL * 1000000000LL;
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "again");
    c = nls_acquire(r.hub);
    CHECK(c && c->seats.known && c->sa->n_missing == 0, "seats and keys are there");
    nls_ctx_release(c);
    incomplete_sched(r.st, &in, SEC(5000), SEC(5001), &out);
    CHECK(in.seats_missing == 0 && in.keys_missing == 0 &&
              out.act == NLSC_ACT_LOOK_OWN, "both cleared");
    rig_close(&r);
    return 0;
}

/* One epoch boundary against the scheduler, with the block times of a chain
 * (measured on a quiet chain, live heights 1190160.. and the harness: block H, a
 * boundary, commits; H + 1 4.4 s later; H + 2 4.6 s after that; H + 3 64.6 s
 * after that) and the way the host asks the validators (nlsh_status_ask_gap_ns,
 * pinned by test_light_storage_host: 2 s within 3 blocks of a multiple of E,
 * 10 s within 15, else 60 s; copied below). The refresh is a MODEL of
 * nlsc_refresh: the node asked answers with its tip h, the header h + 1 is
 * looked for with its growing steps (2 s to 16 s), the seats of H + 2 need header
 * H + 2 when the proof is the one of H and the validators change there; the waits
 * of one refresh share NLSC_WAIT_BUDGET_NS: spent on the header it is a failed
 * refresh, spent on the seats a context without seats, which is completed by the
 * next refresh (such a context answers no probe, so it does not count as there).
 * What it proves: with the announced epoch acted on at once, the context of H is
 * published before the first validator's probe (it probes at tip H + 2 and waits
 * 10 s, the reporter's budget) runs out, also when the node asked is a block
 * behind and when the validators change at H; one proof for the epoch (one more
 * when the first node was behind, and one more when the seats did not come within
 * the budget: only with 64.6 s between H + 1 and H + 2, which a chain whose
 * validators report at every boundary does not have); no look for a header; the
 * own row looked at once per interval. Flags: none; E = DNAC_EPOCH_LENGTH of the build. Can pass falsely:
 * every model above (the real host and refresh are covered by their own tests;
 * the pieces here are the scheduler's pure functions). */
typedef struct {
    int64_t pace;                       /* ns a block                              */
    int     fast;                       /* H + 1 and H + 2 as measured             */
} simc_t;

#define SIM_TH SEC(100000)              /* the commit time of block H              */

static int64_t sim_t(uint64_t n, const simc_t *c) {
    const uint64_t H = 9 * E_LEN;
    int64_t t1, t2;
    if (n <= H) return SIM_TH - (int64_t)(H - n) * c->pace;
    t1 = SIM_TH + (c->fast ? 4400000000LL : c->pace);
    if (n == H + 1) return t1;
    t2 = t1 + (c->fast ? 4600000000LL : c->pace);
    return t2 + (int64_t)(n - H - 2) * c->pace;
}

static int64_t sim_ask_gap(uint64_t announced) {
    const uint64_t to = (announced / E_LEN + 1) * E_LEN - announced;
    return to <= 3 ? SEC(2) : to <= 15 ? SEC(10) : SEC(60);
}

typedef struct {
    int64_t  pub_ns;                    /* the context of H published; 0 = never   */
    unsigned refreshes, checks, looks, minutes;
} simr_t;

/* The waits of one refresh for something that is there from `ready` on: 2, 4, 8,
 * 16, 16 ... s as in the module, out of the refresh's one budget.
 * @return 1 = there (*now moved on to the look that finds it), 0 = budget spent. */
static int sim_wait(int64_t *now, int64_t ready, int64_t *budget) {
    int64_t step = NLSC_HEADER_STEP_NS;
    while (*now < ready) {
        const int64_t w = step < *budget ? step : *budget;
        if (w <= 0) return 0;
        *now += w;
        *budget -= w;
        if (step < NLSC_HEADER_STEP_MAX_NS) step *= 2;
    }
    return 1;
}

/* lag: the blocks the node asked first is behind. vchange: the validators change
 * at H. ask_fixed: when > 0 every ask gap is this (the old 60 s, a negative
 * control); its first ask is a second before block H. */
static void sim_run(const simc_t *c, uint64_t lag, int vchange, int64_t ask_fixed,
                    simr_t *o) {
    nlsc_sched_in_t in;
    nlsc_sched_out_t out;
    const uint64_t B = 8 * E_LEN, H = 9 * E_LEN;
    uint64_t tip = B + 4;
    int64_t now = sim_t(B + 4, c), next_ask, t_end;
    const int64_t t_start = now;
    unsigned boundary_tries = 0;
    memset(o, 0, sizeof(*o));
    nlsc_sched_init(&in, now - SEC(100));
    in.epoch_length = E_LEN;
    in.members = 5;
    in.have_ctx = 1;
    in.ctx_header_height = B + 4;
    in.latest_header_height = B + 4;
    in.ctx_boundary = B;
    in.has_place = 1;
    in.last_set_epoch = B;
    in.seats = 8;
    in.last_check_ns = now;
    in.last_look_ns = now;
    nlsc_note_announced(&in, tip, now);
    next_ask = ask_fixed > 0 ? sim_t(H, c) - SEC(1) : now;
    /* half an epoch past the boundary, so that exactly one boundary is crossed */
    t_end = sim_t(H + E_LEN / 2, c);
    o->minutes = (unsigned)((t_end - t_start) / SEC(60));
    for (; now < t_end; now += 100000000LL) {
        while (sim_t(tip + 1, c) <= now) tip++;
        if (now >= next_ask) {
            nlsc_note_announced(&in, tip, now);
            next_ask = now + (ask_fixed > 0 ? ask_fixed : sim_ask_gap(tip));
        }
        nlsc_sched(&in, now, &out);
        if (out.at_ns > now) continue;
        if (out.act == NLSC_ACT_CHECK_HEADER) {
            o->checks++;
            nlsc_note_check(&in, now);
        } else if (out.act == NLSC_ACT_LOOK_OWN) {
            o->looks++;
            in.last_look_ns = now;
        } else if (out.act == NLSC_ACT_REFRESH) {
            /* the node asked: its tip, or a block behind for the first try of
             * the boundary; header h + 1 is waited for, header H + 2 too when
             * the proof is the one of H and the validators change there */
            const uint64_t h = tip - (out.why == NLSC_WHY_BOUNDARY &&
                                      boundary_tries++ == 0 ? lag : 0);
            int64_t budget = NLSC_WAIT_BUDGET_NS;
            int seated;
            o->refreshes++;
            if (!sim_wait(&now, sim_t(h + 1, c), &budget)) {  /* a failed refresh */
                in.retry_not_before_ns = now + NLSC_RETRY_NS;
                nlsc_note_refresh(&in, out.why, 0, now);
                continue;
            }
            seated = !(vchange && h == H) ||
                     sim_wait(&now, sim_t(H + 2, c), &budget);
            now += 200000000LL;                         /* the lists             */
            in.ctx_header_height = in.latest_header_height = h + 1;
            in.ctx_boundary = nls_boundary_of(h + 1, E_LEN);
            in.last_set_epoch = in.ctx_boundary;
            in.retry_not_before_ns = -1;
            in.seats_missing = !seated;
            nlsc_note_refresh(&in, out.why, 1, now);
            if (in.ctx_boundary == H && seated && o->pub_ns == 0) o->pub_ns = now;
        }
    }
}

static int group_p_epoch(void) {
    static const simc_t chains[3] = {
        { 4700000000LL, 0 },            /* a chain with traffic                    */
        { 64600000000LL, 0 },           /* quiet, every block 64.6 s               */
        { 64600000000LL, 1 }            /* quiet, the boundary's two blocks fast   */
    };
    static const char *names[3] = { "4.7 s a block", "64.6 s a block",
                                    "64.6 s, H + 1 and H + 2 as measured" };
    simr_t o;

    for (int ci = 0; ci < 3; ci++)
        for (unsigned lag = 0; lag < 2; lag++)
            for (int vc = 0; vc < 2; vc++) {
                const int64_t p2 = sim_t(9 * E_LEN + 2, &chains[ci]);
                snprintf(g_ctx, sizeof(g_ctx), "P a whole boundary, %s, node %u "
                         "block(s) behind, validators %s", names[ci], lag,
                         vc ? "change at H" : "unchanged");
                sim_run(&chains[ci], lag, vc, 0, &o);
                CHECK(o.pub_ns >= sim_t(9 * E_LEN + 1, &chains[ci]),
                      "the context of H is published, not before header H + 1");
                CHECK(o.pub_ns <= p2 + SEC(10),
                      "before the first validator's probe (tip H + 2, 10 s) runs out");
                CHECK(o.refreshes == 1 + lag + (ci == 1 && vc),
                      "one proof for the epoch, one more when the first node was a "
                      "block behind, one more when the seats took too long");
                CHECK(o.checks == 0, "no look for a header");
                /* 5 members: the interval is a minute; each proof starts it
                 * again (one look lost at most for each), and none is begun in
                 * the last 3 blocks before the epoch */
                CHECK(o.looks <= o.minutes &&
                          o.looks + 4 + (unsigned)(3 * chains[ci].pace / SEC(60)) >=
                              o.minutes,
                      "the own row is looked at once per interval, the proof apart");
            }

    snprintf(g_ctx, sizeof(g_ctx), "P the old ask gap of 60 s would be too slow "
             "(negative control)");
    sim_run(&chains[2], 0, 1, SEC(60), &o);
    CHECK(o.pub_ns > sim_t(9 * E_LEN + 2, &chains[2]) + SEC(10),
          "with the validators asked once a minute the context comes after the "
          "probe's budget: the model sees a slow answer");
    return 0;
}

/* ═══ R: the storage rule (chain setting 28) and an unknown setting ═════ */

/* The spec of the base chain with the storage rule's row `row28` (0 = no row,
 * else its value, effective at 7E), an unknown / known setting row `other`
 * (0 = none; id `other` at `other_eff`) and the counter `fs` of this node in
 * set(8E). The rows stay in key order (param id, effective block). */
static void rule_spec(spec_t *s, uint64_t row28, uint8_t other,
                      uint64_t other_eff, uint32_t fs) {
    spec_base(s);
    s->ncc = 3;                                /* 24, 25, 25: row 202 goes after */
    if (row28) spec_cc(s, 28, row28, 7 * E_LEN, 7);
    if (other && other < 202) spec_cc(s, other, 1, other_eff, 8);
    spec_cc(s, 202, E_LEN, 0, 0);
    if (other && other > 202) spec_cc(s, other, 1, other_eff, 8);
    s->set[2].fs[ME] = fs;                     /* this node in set(8E): m = 0..10 */
}

/* A refresh that publishes: the rule at H the context computed and the state of
 * this node (skipped = its counter has reached the limit of THAT rule). */
static int rule_case(const char *name, const spec_t *sp, uint32_t want_limit,
                     int want_new, nls_state_t want_state) {
    world_t w;
    rig_t r;
    nlsc_result_t res;
    nls_status_t sts;
    nls_ctx_t *c;
    const world_t *ws[1] = { &w };
    snprintf(g_ctx, sizeof(g_ctx), "R %s", name);
    CHECK(world_make(&w, sp) == 0, "world");
    CHECK(rig_open(&r, ws, 1, 3, NULL) == 0, "rig");
    CHECK(rig_refresh(&r, &res) == 0 && res.out == NLSC_OUT_PUBLISHED, "published");
    c = nls_acquire(r.hub);
    CHECK(c != NULL, "a context");
    CHECK(c->sa->rule_h.fail_limit == want_limit &&
          (c->sa->rule_h.paid_in_grace != 0) == want_new,
          "the storage rule at H");
    nls_status_get(r.hub, &sts);
    CHECK(sts.state == want_state, "the state of this node");
    nls_ctx_release(c);
    rig_close(&r);
    world_free(&w);
    return 0;
}

static int group_rule(void) {
    spec_t s;
    const uint8_t unknown_id = (uint8_t)(DNAC_CFG_PARAM_MAX_ID + 1);

    /* the old rule (no row of 28, or a value outside 3..72): limit 3, a counter
     * of 5 is skipped */
    rule_spec(&s, 0, 0, 0, 5);
    if (rule_case("no row: the old rule, counter 5 skipped", &s, 3, 0, NLS_ST_SKIPPED))
        return 1;
    rule_spec(&s, 0, 0, 0, 2);
    if (rule_case("no row, counter 2 placed", &s, 3, 0, NLS_ST_ACTIVE)) return 1;
    rule_spec(&s, 2, 0, 0, 5);
    if (rule_case("a voted 2 is no rule: the old rule", &s, 3, 0, NLS_ST_SKIPPED))
        return 1;
    rule_spec(&s, 73, 0, 0, 5);
    if (rule_case("a voted 73 is no rule: the old rule", &s, 3, 0, NLS_ST_SKIPPED))
        return 1;
    /* the new rule: the state follows the limit, never the number 3 */
    rule_spec(&s, 24, 0, 0, 5);
    if (rule_case("L = 24, counter 5: still placed", &s, 24, 1, NLS_ST_ACTIVE))
        return 1;
    rule_spec(&s, 24, 0, 0, 23);
    if (rule_case("L = 24, counter 23: placed", &s, 24, 1, NLS_ST_ACTIVE)) return 1;
    rule_spec(&s, 24, 0, 0, 24);
    if (rule_case("L = 24, counter 24: skipped", &s, 24, 1, NLS_ST_SKIPPED)) return 1;
    rule_spec(&s, 3, 0, 0, 2);
    if (rule_case("a row of 3 is the new rule, counter 2 placed", &s, 3, 1,
                  NLS_ST_ACTIVE)) return 1;
    rule_spec(&s, 3, 0, 0, 3);
    if (rule_case("a row of 3 is the new rule, counter 3 skipped", &s, 3, 1,
                  NLS_ST_SKIPPED)) return 1;
    rule_spec(&s, 72, 0, 0, 71);
    if (rule_case("L = 72, counter 71: placed", &s, 72, 1, NLS_ST_ACTIVE)) return 1;
    /* a row that takes effect after H is not the rule at H (7E and H = 8E: here
     * the row is moved above the boundary) */
    rule_spec(&s, 0, 0, 0, 5);
    s.ncc = 3;
    spec_cc(&s, 28, 24, 8 * E_LEN + 1, 9);
    spec_cc(&s, 202, E_LEN, 0, 0);
    if (rule_case("a row effective after H: not yet", &s, 3, 0, NLS_ST_SKIPPED))
        return 1;

    /* a setting this program does not know, in effect at H: "update required";
     * in effect later: nothing yet; a known id (the economic band, 28) never */
    rule_spec(&s, 0, unknown_id, 8 * E_LEN, 0);
    if (role_case("an unknown setting in effect at H", &s, NODUS_SA_UNKNOWN_SETTING,
                  NLS_ST_UPDATE_REQUIRED)) return 1;
    rule_spec(&s, 0, unknown_id, 7 * E_LEN, 0);
    if (role_case("an unknown setting in effect before H", &s,
                  NODUS_SA_UNKNOWN_SETTING, NLS_ST_UPDATE_REQUIRED)) return 1;
    rule_spec(&s, 24, 255, 8 * E_LEN, 0);
    if (role_case("id 255 in effect at H, with the rule's row beside it", &s,
                  NODUS_SA_UNKNOWN_SETTING, NLS_ST_UPDATE_REQUIRED)) return 1;
    rule_spec(&s, 0, 203, 8 * E_LEN, 0);
    if (role_case("id 203 (above the economic band) in effect at H", &s,
                  NODUS_SA_UNKNOWN_SETTING, NLS_ST_UPDATE_REQUIRED)) return 1;
    rule_spec(&s, 0, unknown_id, 8 * E_LEN + 1, 0);
    if (rule_case("an unknown setting that takes effect after H: nothing yet", &s,
                  3, 0, NLS_ST_ACTIVE)) return 1;
    rule_spec(&s, 0, 201, 0, 0);               /* inside the economic band: known */
    if (rule_case("id 201 (economic band) is known", &s, 3, 0, NLS_ST_ACTIVE))
        return 1;
    return 0;
}

int main(void) {
    const char *tmp = getenv("TMPDIR");
    int rc = 0;
    if (nodes_init() != 0) { fprintf(stderr, "nodes_init\n"); return 1; }
    snprintf(g_dir, sizeof(g_dir), "%s/lschain-XXXXXX", tmp && *tmp ? tmp : "/tmp");
    if (!mkdtemp(g_dir)) { fprintf(stderr, "mkdtemp\n"); return 1; }
    if (build_worlds() != 0 || build_boundary_worlds() != 0) {
        fprintf(stderr, "fixture failed\n");
        rc = 1;
        goto done;
    }
    if (group_abc() || group_d() || group_e() || group_f() || group_g() ||
        group_h() || group_i() || group_j() || group_k() || group_l() ||
        group_m() || group_n() || group_rule() || group_p_hub() ||
        group_p_look() || group_p_incomplete() || group_p_epoch()) {
        rc = 1;
        goto done;
    }
    printf("test_light_storage_chain: %d checks passed\n", g_checks);
done:
    worlds_free();
    world_free(&WA); world_free(&WB); world_free(&WC); world_free(&WX);
    for (size_t i = 0; i < 4; i++) world_free(&WR[i]);
    {
        const char *names[] = { "a.db", "i.db", "w.db", "r.db" };
        for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) rm_db(names[i]);
        (void)rmdir(g_dir);
    }
    return rc;
}
