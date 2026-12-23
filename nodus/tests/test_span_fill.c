/**
 * @file test_span_fill.c
 * @brief Light storage node, package 6 — the downloader of fresh blocks
 *        (src/storage/nodus_span_fill.h; plan docs/plans/approved/2026-12-23-
 *        light-storage-node.md §5.6, §6.4, §10 T9).
 *
 * THE FIXTURE: a REAL chain of blocks over the heights P+1 … P+MAX (P the
 * segment length, MAX = NODUS_SPAN_MAX_BLOCKS = P + 2E; 17 280 and 18 720
 * in production). Every block is a decodable cometbft Block: header (chain
 * id, strictly rising time, last_block_id naming the block below it with its
 * part-set header), one transaction (100 … 149 bytes; every height ≡ 7 mod
 * 1000 carries 70 000 bytes = two parts), an evidence list, and a LastCommit
 * that hashes to header.last_commit_hash (one ABSENT signature — shape only —
 * except in the one block that carries a REAL terminal commit: block 2P + 1
 * holds the commit of 2P, signed by four ML-DSA-87 validators of a fixed set
 * whose hash is validators_hash of every header). Part sets, block ids and
 * header hashes are the real functions' (cmt_block_marshal,
 * cmt_new_part_set_from_data, cmt_header_hash). The "peers" are fake 0x40
 * endpoints that answer from this chain, in the real message encoding.
 * Only the signed commit uses signatures; the other blocks are never checked
 * for them (the span binds blocks by hash and part set; the segment build
 * verifies the one terminal commit).
 *
 * PARAMETERS: P = DNA_V2_SEGMENT_BLOCKS, E = DNAC_EPOCH_LENGTH of the build
 * (production 17 280 / 720; the short-epoch build 360 / 15 runs the same
 * cases with MAX = 390). The wait case uses 5 200 000-byte blocks (80 parts
 * each) and the plan's 64 MB.
 *
 * Every case below names the ONE-LINE BREAK in nodus_span_fill.c that makes
 * it fail, what it leaves behind and how it could pass falsely. All files go
 * under one mkdtemp directory in $TMPDIR, removed at the end (also after a
 * failure); the database of one case is a file in it. No environment.
 *
 *  binding      the top block is accepted ONLY on T's own header and part
 *               set. (a) nodus_span_top_from_signed refuses a commit of
 *               another height, a block id whose hash is not the header's, a
 *               64-byte rule violation, a zero part count; accepts the real
 *               pair. (b) an honest block against a T with another hash is
 *               refused V_TOP_HASH and its peer closed; against a T with
 *               another part-set hash V_PARTS; against the right T it is
 *               accepted. Break: delete the `memcmp(a->hash, s->top.hash)`
 *               test in verify_block → (b) first half passes through.
 *               Falsely: a peer that sends nothing (the case counts the
 *               CLOSE it must see, with its detail).
 *  sizes        spans of 1, MAX - 1 and MAX blocks, five honest peers: the
 *               span completes, hashes[] equals the fixture's block ids
 *               (low … high), the spool holds every block byte-equal to the
 *               fixture's marshalled block (so what was written is what was
 *               verified), no more than 4 requests were ever in flight to a
 *               peer and none above the cursor or more than 15 below it
 *               (and both bounds were reached: 4 and 15). Break:
 *               NODUS_SPAN_PER_PEER 5, or
 *               AHEAD 17 → the bound check fails. Falsely: fewer peers than
 *               the bound needs (five peers × 4 ≥ 16 here).
 *  answers      peers that answer in REVERSE order, "no block" for a range,
 *               TWICE, 20 s LATE and never (SILENT), next to honest ones:
 *               the span completes with the right hashes; the doubled
 *               answer closes its peer UNSOLICITED, the late and the silent
 *               one TIMEOUT at 15 s (not before), the reversed and the
 *               no-block peer stay; the late answer that arrives after the
 *               close changes nothing. Break: do not clear `pend` in
 *               pend_remove → the doubled answer is accepted twice / the
 *               unsolicited close is missing.
 *  wrong        a peer asked first serves a wrong block at the top, in the
 *               middle and at the end (the lowest block): (i) the right
 *               block with one transaction byte changed → V_DECODE (its
 *               data hash), (ii) a VALID block of the right height from
 *               another history → V_TOP_HASH at the top, V_CHAIN below. It
 *               is closed BAD_BLOCK with that detail, nothing of it is
 *               written, an honest peer completes the span, the spool equals
 *               the fixture. A wrong `low_hash` makes the honest lowest block
 *               V_LOW. Break: the block below is refused twice over (the
 *               reference's VerifyBackwards and verify_block's own hash
 *               comparison), so ONE line cannot let (ii) through; the single
 *               line that fails here is, in the top branch, `!= 0` to `== 0`
 *               on the memcmp with s->top.hash (the top cases). The
 *               reference's own chain-id and time checks have their case:
 *               chain_checks. Falsely: the bad peer is
 *               never asked for that height (it is the ONLY peer until it
 *               is closed, so it is asked for every height; the case
 *               checks that it was closed with that height and reason).
 *  restart      (a) a span closed in the middle and opened again resumes at
 *               the same height with its hashes and completes; (b) a torn
 *               last record is cut; (c) a record changed on disk is cut AT
 *               that record (the span restarts from there, completes); (d) a
 *               file opened with another top header is cut to nothing; (e)
 *               a complete file is COMPLETE at once; (f) nodus_span_discard
 *               removes it. Break: in replay() ignore a failed verify_block
 *               → (c) accepts the changed record.
 *  fault        a failure of THIS machine is not the peer's and not the file's:
 *               the digest of one block fails once (cmt_new_part_set_from_data
 *               answers CMT_FAULT) → no peer is closed, the block is asked
 *               for again and the span completes; a disk read fails while a
 *               half-full span file is opened again → ERR_IO, the file keeps
 *               its size, and the next open resumes at the same height; a
 *               spool index leaves such a file out, the file stays. Break: in
 *               accept_at_cursor delete the V_FAULT branch → the peer is
 *               closed; in replay `return -1` to `break` → the file is cut.
 *  spool        the spool as a whole: files listed with their ranges, the
 *               highest complete height, lookup, a span over heights another
 *               file covers is refused (ERR_OVERLAP), nodus_span_gc deletes
 *               exactly the files below the first needed height. Break:
 *               `<` to `<=` in the gc test → the file that holds the block
 *               after the period is deleted.
 *  period       T9's period case: span A (P … 2P) closed and resumed; the
 *               writer says NOT_READY (block 2P + 1 missing); span B (2P …
 *               2P + 1, the block after the period waiting) completes; the
 *               writer builds segment 2 from BOTH files, stops at the
 *               validator set (NEED_VALSET), is closed there and reopened
 *               (its resume scan re-verifies the file and stops there again),
 *               refuses a WRONG set (V_COMMIT_VALSET), accepts the right one,
 *               adds the commit that block 2P + 1 carries, publishes; the
 *               root equals dna_v2_segment_root over the block ids; seg-2.dat
 *               / .idx / .ok are BYTE-EQUAL to a full node's export of the
 *               same chain (nodus_seg_export_step from a block store); the
 *               segment is held; a second open says HELD; gc keeps B.
 *               A copy whose first block is changed on disk is REFUSED by
 *               the build at that height (V_PROOF), nothing published.
 *               Break: in the writer take the part set of block h + 1 → the
 *               build refuses the first part. Falsely: a chain whose parts
 *               are all one-part blocks (here every 1000th has two).
 *  wait         64 MB of early blocks: five peers, five-million-byte blocks,
 *               the peer asked for the next needed height holds its answer
 *               for 10 s while the others answer at once: the bytes waiting
 *               never exceed NODUS_SPAN_WAIT_BYTES (peak counter), blocks
 *               that did not fit were dropped (dropped_for_memory > 0) and
 *               asked again, the next needed height is always admitted, the
 *               span completes. Break: remove the `wait_bytes + len >
 *               wait_bytes` test → the peak exceeds 64 MB. Falsely: a peer
 *               set too small to fill the window (five × 4 ≥ 16).
 *  protocol     the 0x40 messages around the blocks: a peer is asked for its
 *               status first; our answer to StatusRequest is height 0, base
 *               0 and to BlockRequest "no block" (bytes pinned); an unknown
 *               peer is ignored; an unsolicited block closes its peer
 *               (UNSOLICITED), garbage MALFORMED, a block above the size
 *               limit TOO_BIG; a silent peer is closed at exactly 15 s and
 *               not at 14.9 s, its request goes to the peer added after.
 *  retention    the pure decision of 5.6 / 5.10: each condition of
 *               "Deletion" alone blocks it (not verified, height moved, no
 *               assignment, not in the set, fail_streak 3), the 7 newest
 *               complete files stay, the hold list stays, a number above the
 *               newest published segment stays, a busy file stays, the
 *               smallest other one goes; bad input; the count of `status`
 *               ("3 of 7", a gap, the first week). Break: `>=` to `>` on the
 *               fail-streak test → the skipped node deletes.
 *  flood        a peer that asks 5000 times without the caller draining:
 *               exactly NODUS_SPAN_ANSWER_QUEUE_MAX answers wait, and a
 *               request and a close queued meanwhile are NOT dropped; after
 *               the drain the next question is answered. A message of the
 *               limit + 5 bytes is decoded (malformed), one byte more is
 *               TOO_BIG before the decoder (limit lowered to 150: 155/156).
 *               Break: delete the `if (o->answer && s->q_answers >= …)
 *               return;` line in out_push → 5000 answers; `>` to `>=` on
 *               the message length → 155 is TOO_BIG. Leaves nothing.
 *               Falsely: a caller that drains in the loop (this one does not).
 *  msgfault     the linker wraps make cmt_bsync_msg_sig_count, _unmarshal and
 *               cmt_bsync_validate_msg answer CMT_FAULT once, for a peer's
 *               block response at t0 + 10 s, its requests being due at
 *               t0 + 15 s: nobody is closed, the peer's requests are free
 *               again and asked again with NEW deadlines (no time-out at
 *               t0 + 16 s, one at t0 + 26 s). Break: delete the
 *               `peer_requests_reset(s, p);` line of the case (one of
 *               three) → the old deadline closes the peer at t0 + 16 s.
 *               Answers already on the way are dropped, as many as were
 *               open (4), and one more closes the peer (break: delete
 *               `p->late = p->n_pend;` → the first late one closes it).
 *  canon        a spool record whose bytes carry an unknown field (decoded
 *               and re-marshalled it is the original block): the resume
 *               check cuts the file AT it; the index of before the check is a
 *               stale snapshot, a new one shows the cut; the block is fetched
 *               again in its marshalled form. A file with one record more
 *               than high - low: the index stops at low + 1 and the resume
 *               cuts the extra record. Break: delete the `memcmp(a.canon,
 *               buf, …)` operand in replay → the record is taken; `f->high
 *               - f->low` back to `f->high` in file_index → the extra record
 *               is indexed.
 *  listing      readdir fails after one entry (linker wrap): the spool open,
 *               nodus_span_gc (it deletes nothing) and the overlap check of
 *               nodus_span_open all answer an error, never a shorter list.
 *               Break: delete the `if (errno != 0)` test after the readdir
 *               loop → the shorter list is returned. The Windows
 *               FindNextFileW branch is only compiled.
 *  chain_checks a chain whose hashes all link but one block has another
 *               chain id (mode 1) or the same time as its child (mode 2):
 *               refused V_CHAIN, its peer closed, the span stands at it.
 *               Only cmt_light_verify_backwards can refuse these (the hash
 *               comparison passes). Break: replace the call in verify_block
 *               by `rc = CMT_OK;` → the block is accepted and the case fails.
 *
 * WHAT IT DOES NOT COVER (how it can lie): no socket and no real clock (the
 * time is a counter the cases advance by 100 ms a round); the peers are
 * written by the same author as the machine and answer in the real message
 * encoding but cannot surprise it the way a hostile implementation could
 * (the malformed-message case feeds garbage bytes); process memory is not
 * measured, the machine's own counter of waiting bytes is (decoding one
 * block needs about three times its size on top, see the header); the
 * validator set comes from the fixture, never from a light store or a
 * dnac_light_block request (package 7); the Windows directory listing is only
 * compiled, never run here.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "storage/nodus_span_fill.h"
#include "storage/nodus_storage_db.h"
#include "storage/nodus_fs.h"
#include "witness/nodus_witness_cmt_store.h"
#include "witness/nodus_witness_storage_segment.h"

#include "dnac/dnac.h"
#include "dnac/cmt_block.h"
#include "dnac/cmt_bsync_msgs.h"
#include "dnac/cmt_merkle.h"
#include "dnac/cmt_part_set.h"
#include "dnac/cmt_pb.h"
#include "dnac/cmt_pb_store.h"
#include "dnac/cmt_validator_set.h"
#include "dnac/cmt_vote.h"
#include "dnac/ledger_roots_v2.h"
#include "crypto/hash/qgp_sha3.h"
#include "crypto/sign/qgp_dilithium.h"

#include <dirent.h>
#include <errno.h>
#include <inttypes.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

static int g_checks;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, \
                (msg)); \
        return 1; \
    } \
    g_checks++; \
} while (0)

#define P_LEN  ((uint64_t)DNA_V2_SEGMENT_BLOCKS)
#define MAXB   ((uint64_t)NODUS_SPAN_MAX_BLOCKS)
#define NS(x)  ((int64_t)(x) * 1000000000LL)

static char g_dir[512];

static const uint8_t CHAIN[32] = {
    's','p','a','n','-','f','i','l','l','-','f','i','x','t','u','r',
    'e','-','c','h','a','i','n','-','0','0','0','0','0','0','0','1'
};

static void fill(uint8_t *p, size_t n, uint8_t seed) {
    for (size_t i = 0; i < n; i++) p[i] = (uint8_t)(seed + i * 7u);
}

/* ── directories and files ───────────────────────────────────────────── */

static void rm_dir_flat(const char *path) {
    DIR *d = opendir(path);
    struct dirent *e;
    if (!d) return;
    while ((e = readdir(d)) != NULL) {
        char p[1024];
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        snprintf(p, sizeof(p), "%s/%s", path, e->d_name);
        unlink(p);
    }
    closedir(d);
    rmdir(path);
}

/* A fresh, empty sub-directory of the test directory. */
static int mk_sub(const char *name, char *out, size_t cap) {
    snprintf(out, cap, "%s/%s", g_dir, name);
    rm_dir_flat(out);
    return mkdir(out, 0700);
}

static void rm_all(void) {
    DIR *d = opendir(g_dir);
    struct dirent *e;
    if (d) {
        while ((e = readdir(d)) != NULL) {
            char p[1024];
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
            snprintf(p, sizeof(p), "%s/%s", g_dir, e->d_name);
            rm_dir_flat(p);          /* a directory */
            unlink(p);               /* or a file   */
        }
        closedir(d);
    }
    rmdir(g_dir);
}

static uint8_t *slurp(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    uint8_t *b;
    long n;
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0 || (n = ftell(f)) < 0 ||
        fseek(f, 0, SEEK_SET) != 0) { fclose(f); return NULL; }
    b = malloc((size_t)n + 1);
    if (!b || fread(b, 1, (size_t)n, f) != (size_t)n) { free(b); fclose(f); return NULL; }
    fclose(f);
    *len = (size_t)n;
    return b;
}

static int files_equal(const char *a, const char *b) {
    size_t la = 0, lb = 0;
    uint8_t *x = slurp(a, &la), *y = slurp(b, &lb);
    int eq = x && y && la == lb && memcmp(x, y, la) == 0;
    free(x);
    free(y);
    return eq;
}

static int flip_byte(const char *path, long off) {
    FILE *f = fopen(path, "r+b");
    int c;
    if (!f) return -1;
    if (fseek(f, off, SEEK_SET) != 0 || (c = fgetc(f)) == EOF ||
        fseek(f, off, SEEK_SET) != 0 || fputc(c ^ 0x5a, f) == EOF) {
        fclose(f);
        return -1;
    }
    return fclose(f);
}

static long file_size(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 ? (long)st.st_size : -1;
}

static int span_file(const char *dir, uint64_t low, uint64_t high, char *out,
                     size_t cap) {
    snprintf(out, cap, "%s/span-%" PRIu64 "-%" PRIu64 ".tmp", dir, low, high);
    return 0;
}

/* ── validators(2P): a real set that signs the terminal commit ───────── */

#define NVALS 4

static uint8_t             g_pk[NVALS][QGP_DSA87_PUBLICKEYBYTES];
static uint8_t             g_sk[NVALS][QGP_DSA87_SECRETKEYBYTES];
static cmt_validator_t     g_vstore[NVALS];
static cmt_validator_set_t g_vs;
static int                 g_key_of[NVALS];
static uint8_t             g_vhash[64];
static uint8_t            *g_valset;          /* ValidatorSet proto          */
static size_t              g_valset_len;
static uint8_t            *g_valset_bad;      /* the same with a power moved */
static size_t              g_valset_bad_len;

static int vs_build(void) {
    static const int64_t power[NVALS] = { 10, 20, 30, 40 };
    cmt_validator_t *list = calloc(NVALS, sizeof(*list));
    cmt_valset_scratch_t *scratch = malloc(sizeof(*scratch));
    int ret = -1;
    if (!list || !scratch) goto done;
    for (int i = 0; i < NVALS; i++) {
        uint8_t seed[32];
        cmt_pb_public_key_t pk;
        memset(seed, 0x61 + i, sizeof(seed));
        memset(&pk, 0, sizeof(pk));
        if (qgp_dsa87_keypair_derand(g_pk[i], g_sk[i], seed) != 0) goto done;
        pk.present = true;
        memcpy(pk.key, g_pk[i], QGP_DSA87_PUBLICKEYBYTES);
        if (cmt_validator_new(&pk, power[i], &list[i]) != CMT_OK) goto done;
    }
    if (cmt_validator_set_init(&g_vs, g_vstore, NVALS) != CMT_OK ||
        cmt_validator_set_new(&g_vs, list, NVALS, scratch) != CMT_OK)
        goto done;
    for (int i = 0; i < NVALS; i++) {
        g_key_of[i] = -1;
        for (int j = 0; j < NVALS; j++) {
            uint8_t a[32];
            if (cmt_pubkey_address(g_pk[j], a) != CMT_OK) goto done;
            if (g_vs.validators[i].address_len == 32u &&
                memcmp(g_vs.validators[i].address, a, 32) == 0)
                g_key_of[i] = j;
        }
        if (g_key_of[i] < 0) goto done;
    }
    {
        const size_t n = g_vs.validators_len;
        uint8_t *sc = malloc(n * CMT_VALIDATOR_BYTES_MAX);
        cmt_merkle_item_t *items = calloc(n, sizeof(*items));
        int ok = sc && items &&
                 cmt_validator_set_hash(&g_vs, sc, n * CMT_VALIDATOR_BYTES_MAX,
                                        items, n, g_vhash) == CMT_OK;
        free(items);
        free(sc);
        if (!ok) goto done;
    }
    ret = 0;
done:
    free(scratch);
    free(list);
    return ret;
}

/* the ValidatorSet proto of g_vs (and of a copy with one power moved) */
static int valset_protos(void) {
    cmt_pb_validator_set_t *pb = calloc(1, sizeof(*pb));
    cmt_pb_validator_t *pv = calloc(CMT_VALSET_MAX, sizeof(*pv));
    int ret = -1;
    if (!pb || !pv) goto done;
    pb->validators = pv;
    pb->validators_cap = CMT_VALSET_MAX;
    g_valset = malloc(NODUS_SEG_VALSET_MAX);
    g_valset_bad = malloc(NODUS_SEG_VALSET_MAX);
    if (!g_valset || !g_valset_bad) goto done;
    if (cmt_validator_set_to_proto(&g_vs, pb) != CMT_OK ||
        cmt_pb_validator_set_marshal(pb, g_valset, NODUS_SEG_VALSET_MAX,
                                     &g_valset_len) != CMT_OK)
        goto done;
    pb->validators[0].voting_power += 1;       /* another set: another hash */
    if (cmt_pb_validator_set_marshal(pb, g_valset_bad, NODUS_SEG_VALSET_MAX,
                                     &g_valset_bad_len) != CMT_OK)
        goto done;
    ret = 0;
done:
    free(pv);
    free(pb);
    return ret;
}

/* ── the chain ───────────────────────────────────────────────────────── */

typedef struct {
    uint8_t  hash[64];
    uint32_t total;
    uint8_t  phash[64];
} fx_id_t;

static struct {
    uint64_t  base;            /* the virtual block `base`: only its id   */
    uint64_t  n;               /* blocks base + 1 … base + n              */
    fx_id_t  *id;              /* [0 … n]                                  */
    uint8_t **blk;             /* [1 … n] the marshalled block            */
    size_t   *len;
    uint8_t **hdr;             /* [1 … n] its header proto                */
    size_t   *hdr_len;
    size_t    big_len;         /* 0 = ordinary sizes, else every tx       */
    uint64_t  sign_h;          /* block sign_h + 1 carries a real commit  */
} FX;

static size_t tx_len_of(uint64_t h) {
    if (FX.big_len) return FX.big_len;
    return (h % 1000u == 7u) ? 70000u + (size_t)(h % 13u)
                             : 100u + (size_t)(h % 50u);
}

/* It starts with a text no other field of a block holds: bad_bytes() finds
 * the transaction by its first 16 bytes, and fill()'s pattern (the header's
 * hash fields) has the same step as the bytes after it. */
static void tx_fill(uint8_t *tx, size_t n, uint64_t h, int salt) {
    static const char mark[16] = "span-fill tx  >>";
    for (size_t j = 0; j < n; j++)
        tx[j] = j < sizeof(mark) ? (uint8_t)mark[j]
              : (uint8_t)(h * 31u + j * 7u + (uint64_t)salt * 101u + 3u);
}

/* The case "chain_checks" builds a chain whose hashes all link (every block
 * names the hash of the one below it) but in which block g_var_h has another
 * chain id (mode 1) or the same time as its child (mode 2). */
static uint64_t g_var_h;
static int      g_var_mode;

/* Block h on top of `prev`: salt 0 is the chain's, another salt a valid
 * block of the same height and parent with other contents. */
static int gen_block(uint64_t h, int salt, const fx_id_t *prev, uint8_t **out,
                     size_t *out_len, fx_id_t *id, uint8_t **hdr_out,
                     size_t *hdr_len) {
    const size_t tl = tx_len_of(h);
    const int sign = FX.sign_h != 0 && h == FX.sign_h + 1;
    uint8_t *tx = malloc(tl);
    cmt_commit_sig_t *sigs = calloc(NVALS, sizeof(*sigs));
    cmt_pb_bytes_t txb;
    cmt_data_t d;
    cmt_pb_commit_t c;
    cmt_block_t b;
    cmt_part_set_t ps;
    cmt_part_t *parts = NULL;
    uint8_t *buf = NULL, *hb = NULL;
    size_t cap = tl + 200000u, n = 0, hl = 0, total;
    int ret = -1;

    if (!tx || !sigs) goto done;
    tx_fill(tx, tl, h, salt);
    cmt_pb_commit_init(&c);
    c.height = (int64_t)(h - 1);
    c.round = 0;
    memcpy(c.block_id.hash, prev->hash, 64);
    c.block_id.hash_len = 64;
    c.block_id.part_set_header.total = prev->total;
    memcpy(c.block_id.part_set_header.hash, prev->phash, 64);
    c.block_id.part_set_header.hash_len = 64;
    c.signatures = sigs;
    c.signatures_cap = NVALS;
    if (sign) {
        c.signatures_len = NVALS;
        for (int i = 0; i < NVALS; i++) {
            cmt_pb_commit_sig_init(&sigs[i]);
            sigs[i].block_id_flag = CMT_BLOCK_ID_FLAG_COMMIT;
            memcpy(sigs[i].validator_address, g_vs.validators[i].address, 32);
            sigs[i].validator_address_len = 32;
            sigs[i].timestamp.seconds = 1700000000 + (int64_t)h - 1;
            sigs[i].timestamp.nanos = i;
        }
        for (int i = 0; i < NVALS; i++) {
            uint8_t sb[CMT_VOTE_SIGN_BYTES_MAX];
            size_t sbl = 0, sl = 0;
            if (cmt_commit_vote_sign_bytes(&c, CHAIN, sizeof(CHAIN), (int32_t)i,
                                           sb, sizeof(sb), &sbl) != CMT_OK ||
                qgp_dsa87_sign(sigs[i].signature, &sl, sb, sbl,
                               g_sk[g_key_of[i]]) != 0)
                goto done;
            sigs[i].signature_len = sl;
        }
    } else {
        c.signatures_len = 1;
        cmt_pb_commit_sig_init(&sigs[0]);
        sigs[0].block_id_flag = CMT_BLOCK_ID_FLAG_ABSENT;
    }

    txb.data = tx;
    txb.len = tl;
    memset(&d, 0, sizeof(d));
    cmt_pb_data_init(&d);
    d.txs = &txb;
    d.txs_cap = 1;
    d.txs_len = 1;
    if (cmt_make_block((int64_t)h, CMT_BLOCK_PROTOCOL, 0, &d, &c, NULL, &b) !=
        CMT_OK)
        goto done;
    memcpy(b.header.chain_id, CHAIN, 32);
    b.header.chain_id_len = 32;
    b.header.time.seconds = 1700000000 + (int64_t)h;
    b.header.time.nanos = 0;
    if (g_var_h && h == g_var_h) {      /* the one block of the "chain_checks" case */
        if (g_var_mode == 1) b.header.chain_id[31] ^= 0x01;   /* another chain id */
        if (g_var_mode == 2) b.header.time.seconds += 1;      /* as late as its child */
    }
    memcpy(b.header.last_block_id.hash, prev->hash, 64);
    b.header.last_block_id.hash_len = 64;
    b.header.last_block_id.part_set_header.total = prev->total;
    memcpy(b.header.last_block_id.part_set_header.hash, prev->phash, 64);
    b.header.last_block_id.part_set_header.hash_len = 64;
    memcpy(b.header.validators_hash, g_vhash, 64);
    b.header.validators_hash_len = 64;
    memcpy(b.header.next_validators_hash, g_vhash, 64);
    b.header.next_validators_hash_len = 64;
    fill(b.header.consensus_hash, 64, 5);   b.header.consensus_hash_len = 64;
    fill(b.header.app_hash, 64, 6);         b.header.app_hash_len = 64;
    fill(b.header.last_results_hash, 64, 7); b.header.last_results_hash_len = 64;
    memcpy(b.header.proposer_address, g_vs.validators[0].address, 32);
    b.header.proposer_address_len = 32;

    buf = malloc(cap);
    hb = malloc(NODUS_SEG_HEADER_MAX);
    if (!buf || !hb) goto done;
    if (cmt_block_marshal(&b, buf, cap, &n) != CMT_OK ||
        cmt_header_hash(&b.header, id->hash) != CMT_OK ||
        cmt_pb_header_marshal(&b.header, hb, NODUS_SEG_HEADER_MAX, &hl) != CMT_OK)
        goto done;
    total = (n + CMT_BLOCK_PART_SIZE_BYTES - 1u) / CMT_BLOCK_PART_SIZE_BYTES;
    parts = calloc(total, sizeof(*parts));
    if (!parts ||
        cmt_new_part_set_from_data(buf, n, CMT_BLOCK_PART_SIZE_BYTES, parts,
                                   total, &ps) != CMT_OK)
        goto done;
    id->total = ps.total;
    memcpy(id->phash, ps.hash, 64);
    *out = realloc(buf, n);
    if (!*out) goto done;
    buf = NULL;
    *out_len = n;
    *hdr_out = hb;
    hb = NULL;
    *hdr_len = hl;
    ret = 0;
done:
    free(parts);
    free(buf);
    free(hb);
    free(sigs);
    free(tx);
    return ret;
}

static void fx_free(void) {
    if (FX.blk) for (uint64_t i = 1; i <= FX.n; i++) free(FX.blk[i]);
    if (FX.hdr) for (uint64_t i = 1; i <= FX.n; i++) free(FX.hdr[i]);
    free(FX.id);
    free(FX.blk);
    free(FX.len);
    free(FX.hdr);
    free(FX.hdr_len);
    memset(&FX, 0, sizeof(FX));
}

static int fx_build(uint64_t base, uint64_t n, size_t big_len, uint64_t sign_h) {
    fx_free();
    FX.base = base;
    FX.n = n;
    FX.big_len = big_len;
    FX.sign_h = sign_h;
    FX.id = calloc(n + 1, sizeof(*FX.id));
    FX.blk = calloc(n + 1, sizeof(*FX.blk));
    FX.len = calloc(n + 1, sizeof(*FX.len));
    FX.hdr = calloc(n + 1, sizeof(*FX.hdr));
    FX.hdr_len = calloc(n + 1, sizeof(*FX.hdr_len));
    if (!FX.id || !FX.blk || !FX.len || !FX.hdr || !FX.hdr_len) return -1;
    /* the block below the first one: a made-up id (its block is not in
     * the chain; only its hash is named) */
    fill(FX.id[0].hash, 64, 0xe0);
    FX.id[0].total = 1;
    fill(FX.id[0].phash, 64, 0xe1);
    for (uint64_t i = 1; i <= n; i++)
        if (gen_block(base + i, 0, &FX.id[i - 1], &FX.blk[i], &FX.len[i],
                      &FX.id[i], &FX.hdr[i], &FX.hdr_len[i]) != 0) {
            fprintf(stderr, "gen_block %" PRIu64 " failed\n", base + i);
            return -1;
        }
    return 0;
}

static uint64_t fx_hi(void) { return FX.base + FX.n; }

static nodus_span_top_t top_of(uint64_t h) {
    nodus_span_top_t t;
    const fx_id_t *id = &FX.id[h - FX.base];
    memset(&t, 0, sizeof(t));
    t.height = h;
    memcpy(t.hash, id->hash, 64);
    t.parts_total = id->total;
    memcpy(t.parts_hash, id->phash, 64);
    return t;
}

/* ── fake peers and the loop that drives the machine ─────────────────── */

typedef enum {
    PB_HONEST = 0, PB_REVERSE, PB_DOUBLE, PB_LATE, PB_SILENT
} pmode_t;

typedef struct { int64_t at; uint8_t *msg; size_t len; int is_block; uint64_t h; } qmsg_t;

#define MAXP 8

typedef struct {
    uint32_t id;
    pmode_t  mode;
    int64_t  base, height;       /* the status it reports                   */
    uint64_t nob_lo, nob_hi;     /* heights it answers "no block" (hi != 0) */
    uint64_t bad_h[4];
    size_t   n_bad;
    int      bad_kind;           /* 1: a transaction byte changed; 2: another
                                  * valid block of the same height          */
    uint64_t hold_h;             /* the answer for this height is held      */
    int64_t  hold_ns;
    int      closed, close_code, close_detail;
    uint64_t close_h;
    uint64_t out_h[16];
    size_t   n_out;
    qmsg_t  *q;
    size_t   nq, cq;
    uint64_t served;
} fpeer_t;

typedef struct {
    nodus_span_t *s;
    fpeer_t       p[MAXP];
    size_t        np;
    int64_t       now;
    int           violated;
    size_t        max_out;       /* most requests in flight to one peer     */
    uint64_t      max_ahead;     /* deepest request below the cursor        */
    uint64_t      above_cursor;  /* requests above the cursor               */
    int           no_peer_events;
    uint64_t      requests;
} sim_t;

static int enc_msg(const cmt_bsync_msg_t *m, uint8_t **out, size_t *len) {
    size_t cap = cmt_bsync_msg_size(m) + 16;
    *out = malloc(cap);
    if (!*out) return -1;
    return cmt_bsync_msg_marshal(m, *out, cap, len) == CMT_OK ? 0 : -1;
}

static void peer_queue(fpeer_t *p, int64_t at, int is_block, uint64_t h,
                       const cmt_bsync_msg_t *m) {
    uint8_t *b;
    size_t n;
    if (enc_msg(m, &b, &n) != 0) return;
    if (p->nq == p->cq) {
        size_t nc = p->cq ? p->cq * 2 : 32;
        qmsg_t *g = realloc(p->q, nc * sizeof(*g));
        if (!g) { free(b); return; }
        p->q = g;
        p->cq = nc;
    }
    p->q[p->nq].at = at;
    p->q[p->nq].msg = b;
    p->q[p->nq].len = n;
    p->q[p->nq].is_block = is_block;
    p->q[p->nq].h = h;
    p->nq++;
}

static void queue_block(sim_t *m, fpeer_t *p, int64_t at, uint64_t h,
                        const uint8_t *bytes, size_t len) {
    cmt_bsync_msg_t r;
    cmt_bsync_msg_init(&r);
    r.kind = CMT_BSYNC_MSG_BLOCK_RESPONSE;
    r.has_block = true;
    r.block = bytes;
    r.block_len = len;
    (void)m;
    peer_queue(p, at, 1, h, &r);
}

static void queue_noblock(fpeer_t *p, int64_t at, uint64_t h) {
    cmt_bsync_msg_t r;
    cmt_bsync_msg_init(&r);
    r.kind = CMT_BSYNC_MSG_NO_BLOCK_RESPONSE;
    r.height = (int64_t)h;
    peer_queue(p, at, 1, h, &r);
}

static fpeer_t *sim_peer(sim_t *m, pmode_t mode) {
    fpeer_t *p = &m->p[m->np];
    memset(p, 0, sizeof(*p));
    p->id = (uint32_t)(m->np + 1);
    p->mode = mode;
    p->base = 1;
    p->height = (int64_t)fx_hi();
    m->np++;
    return p;
}

static fpeer_t *peer_by_id(sim_t *m, uint32_t id) {
    for (size_t i = 0; i < m->np; i++)
        if (m->p[i].id == id) return &m->p[i];
    return NULL;
}

static void out_add(fpeer_t *p, uint64_t h) {
    if (p->n_out < 16) p->out_h[p->n_out++] = h;
}

static void out_del(fpeer_t *p, uint64_t h) {
    for (size_t i = 0; i < p->n_out; i++)
        if (p->out_h[i] == h) { p->out_h[i] = p->out_h[--p->n_out]; return; }
}

/* A wrong version of block h for the bad peers. */
static int bad_bytes(const fpeer_t *p, uint64_t h, uint8_t **out, size_t *len) {
    if (p->bad_kind == 2) {
        fx_id_t id;
        uint8_t *hdr = NULL;
        size_t hl = 0;
        int rc = gen_block(h, 1, &FX.id[h - 1 - FX.base], out, len, &id, &hdr, &hl);
        free(hdr);
        return rc;
    }
    /* the right block, one byte of its transaction changed */
    {
        uint8_t needle[16], *b;
        const size_t n = FX.len[h - FX.base];
        size_t off = 0;
        int found = 0;
        const size_t tl = tx_len_of(h);
        uint8_t *tx = malloc(tl);
        if (!tx) return -1;
        tx_fill(tx, tl, h, 0);
        memcpy(needle, tx, 16);
        free(tx);
        b = malloc(n);
        if (!b) return -1;
        memcpy(b, FX.blk[h - FX.base], n);
        for (; off + 16 <= n; off++)
            if (memcmp(b + off, needle, 16) == 0) { found = 1; break; }
        if (!found) { free(b); return -1; }
        b[off + 5] ^= 0x40;
        *out = b;
        *len = n;
        return 0;
    }
}

static void serve_request(sim_t *m, fpeer_t *p, uint64_t h) {
    int64_t at = m->now;
    int bad = 0;
    p->served++;
    if (p->mode == PB_SILENT) return;
    if (p->nob_hi && h >= p->nob_lo && h <= p->nob_hi) {
        queue_noblock(p, at, h);
        return;
    }
    if (h <= FX.base || h > fx_hi()) { queue_noblock(p, at, h); return; }
    if (p->mode == PB_LATE) at += NS(20);
    if (p->hold_h == h) at += p->hold_ns;
    for (size_t i = 0; i < p->n_bad; i++)
        if (p->bad_h[i] == h) bad = 1;
    if (bad) {
        uint8_t *b = NULL;
        size_t n = 0;
        if (bad_bytes(p, h, &b, &n) == 0) {
            queue_block(m, p, at, h, b, n);
            free(b);
        }
        return;
    }
    queue_block(m, p, at, h, FX.blk[h - FX.base], FX.len[h - FX.base]);
    if (p->mode == PB_DOUBLE)
        queue_block(m, p, at, h, FX.blk[h - FX.base], FX.len[h - FX.base]);
}

static void sim_pump(sim_t *m) {
    nodus_span_out_t o;
    while (nodus_span_take(m->s, &o)) {
        fpeer_t *p = peer_by_id(m, o.peer);
        if (o.kind == NODUS_SPAN_OUT_EVENT) {
            if (o.code == NODUS_SPAN_EV_NO_PEER) m->no_peer_events++;
            continue;
        }
        if (!p) continue;
        if (o.kind == NODUS_SPAN_OUT_CLOSE) {
            p->closed = 1;
            p->close_code = o.code;
            p->close_detail = o.detail;
            p->close_h = o.height;
            p->n_out = 0;
            continue;
        }
        if (p->closed) continue;
        {
            cmt_bsync_msg_t r;
            nodus_span_stats_t st;
            cmt_bsync_msg_init(&r);
            if (cmt_bsync_msg_unmarshal(o.msg, o.msg_len, &r) != CMT_OK) {
                m->violated = 1;
                continue;
            }
            if (r.kind == CMT_BSYNC_MSG_STATUS_REQUEST) {
                cmt_bsync_msg_t a;
                cmt_bsync_msg_init(&a);
                a.kind = CMT_BSYNC_MSG_STATUS_RESPONSE;
                a.base = p->base;
                a.height = p->height;
                peer_queue(p, m->now, 0, 0, &a);
            } else if (r.kind == CMT_BSYNC_MSG_BLOCK_REQUEST) {
                const uint64_t h = (uint64_t)r.height;
                nodus_span_stats(m->s, &st);
                m->requests++;
                if (p->n_out >= NODUS_SPAN_PER_PEER) m->violated = 1;
                if (h > st.next_height) m->above_cursor++;
                else if (st.next_height - h >= NODUS_SPAN_AHEAD) m->violated = 1;
                else if (st.next_height - h > m->max_ahead)
                    m->max_ahead = st.next_height - h;
                out_add(p, h);
                if (p->n_out > m->max_out) m->max_out = p->n_out;
                serve_request(m, p, h);
            }
            cmt_bsync_msg_release(&r);
        }
    }
}

static void sim_deliver(sim_t *m) {
    for (size_t i = 0; i < m->np; i++) {
        fpeer_t *p = &m->p[i];
        size_t due[256], nd = 0;
        for (size_t j = 0; j < p->nq && nd < 256; j++)
            if (p->q[j].msg && p->q[j].at <= m->now) due[nd++] = j;
        if (p->mode == PB_REVERSE) {
            for (size_t a = 0; a < nd / 2; a++) {
                size_t t = due[a];
                due[a] = due[nd - 1 - a];
                due[nd - 1 - a] = t;
            }
        }
        for (size_t a = 0; a < nd; a++) {
            qmsg_t *e = &p->q[due[a]];
            if (!p->closed) {
                nodus_span_on_message(m->s, p->id, e->msg, e->len, m->now);
                if (e->is_block) out_del(p, e->h);
            }
            free(e->msg);
            e->msg = NULL;
        }
        /* compact */
        {
            size_t w = 0;
            for (size_t j = 0; j < p->nq; j++)
                if (p->q[j].msg) p->q[w++] = p->q[j];
            p->nq = w;
        }
    }
}

static void sim_round(sim_t *m) {
    nodus_span_poll(m->s, m->now);
    sim_pump(m);
    sim_deliver(m);
    sim_pump(m);
    m->now += 100000000LL;           /* 100 ms */
}

static void sim_run(sim_t *m, size_t max_rounds) {
    for (size_t r = 0; r < max_rounds; r++) {
        if (nodus_span_state(m->s) != NODUS_SPAN_ACTIVE) break;
        sim_round(m);
    }
}

static void sim_free(sim_t *m) {
    for (size_t i = 0; i < m->np; i++) {
        for (size_t j = 0; j < m->p[i].nq; j++) free(m->p[i].q[j].msg);
        free(m->p[i].q);
    }
    nodus_span_free(m->s);
    memset(m, 0, sizeof(*m));
}

/* a machine over (low, high] on `dir`, peers added by the caller */
static int sim_open(sim_t *m, const char *dir, uint64_t low, uint64_t high,
                    const uint8_t *low_hash) {
    nodus_span_top_t top = top_of(high);
    memset(m, 0, sizeof(*m));
    m->now = NS(100);
    return nodus_span_open(NULL, dir, &top, low, low_hash, &m->s) == NODUS_SPAN_OK
               ? 0 : -1;
}

static void sim_attach(sim_t *m) {
    for (size_t i = 0; i < m->np; i++)
        nodus_span_peer_add(m->s, m->p[i].id, m->now);
}

/* complete: hashes equal the fixture's ids, spool equals the fixture */
static int check_complete(sim_t *m, const char *dir, uint64_t low, uint64_t high) {
    uint64_t first = 0;
    size_t n = 0;
    const uint8_t (*hs)[64];
    nodus_spool_t *sp = NULL;
    CHECK(nodus_span_state(m->s) == NODUS_SPAN_COMPLETE, "state COMPLETE");
    hs = nodus_span_hashes(m->s, &first, &n);
    CHECK(hs && first == low && n == high - low + 1, "hash range");
    for (uint64_t h = low; h <= high; h++)
        CHECK(memcmp(hs[h - low], FX.id[h - FX.base].hash, 64) == 0,
              "hash equals the fixture's block id");
    CHECK(nodus_spool_open(dir, &sp) == 0 && sp, "spool open");
    for (uint64_t h = low + 1; h <= high; h++) {
        uint8_t *b = NULL;
        size_t bl = 0;
        CHECK(nodus_spool_get(sp, h, &b, &bl) == 0, "block in the spool");
        CHECK(bl == FX.len[h - FX.base] && memcmp(b, FX.blk[h - FX.base], bl) == 0,
              "the spool holds the block as marshalled (what was verified)");
        free(b);
    }
    nodus_spool_close(sp);
    return 0;
}

/* ── binding ─────────────────────────────────────────────────────────── */

static int t_binding(void) {
    char dir[512];
    sim_t m;
    nodus_span_top_t top;
    const uint64_t low = FX.base + 10, high = FX.base + 13;

    /* (a) the signed header the light client verified */
    {
        cmt_pb_header_t hd;
        cmt_pb_commit_t c;
        cmt_commit_sig_t sig;
        cmt_signed_header_t sh;
        const uint64_t h = FX.base + 5;
        cmt_pb_header_init(&hd);
        CHECK(cmt_pb_header_unmarshal(FX.hdr[h - FX.base], FX.hdr_len[h - FX.base],
                                      &hd) == CMT_OK, "decode the header");
        cmt_pb_commit_init(&c);
        cmt_pb_commit_sig_init(&sig);
        c.height = (int64_t)h;
        memcpy(c.block_id.hash, FX.id[h - FX.base].hash, 64);
        c.block_id.hash_len = 64;
        c.block_id.part_set_header.total = FX.id[h - FX.base].total;
        memcpy(c.block_id.part_set_header.hash, FX.id[h - FX.base].phash, 64);
        c.block_id.part_set_header.hash_len = 64;
        c.signatures = &sig;
        c.signatures_cap = 1;
        c.signatures_len = 1;
        sh.header = &hd;
        sh.commit = &c;
        CHECK(nodus_span_top_from_signed(&sh, &top) == 0, "the real pair");
        CHECK(top.height == h && !memcmp(top.hash, FX.id[h - FX.base].hash, 64) &&
              top.parts_total == FX.id[h - FX.base].total &&
              !memcmp(top.parts_hash, FX.id[h - FX.base].phash, 64),
              "the top from the pair");
        c.height = (int64_t)h + 1;
        CHECK(nodus_span_top_from_signed(&sh, &top) != 0, "commit of another height");
        c.height = (int64_t)h;
        c.block_id.hash[3] ^= 1;
        CHECK(nodus_span_top_from_signed(&sh, &top) != 0, "block id of another header");
        c.block_id.hash[3] ^= 1;
        c.block_id.part_set_header.hash_len = 32;
        CHECK(nodus_span_top_from_signed(&sh, &top) != 0, "part-set hash not 64 bytes");
        c.block_id.part_set_header.hash_len = 64;
        c.block_id.part_set_header.total = 0;
        CHECK(nodus_span_top_from_signed(&sh, &top) != 0, "zero parts");
        c.block_id.part_set_header.total = FX.id[h - FX.base].total;
        sh.commit = NULL;
        CHECK(nodus_span_top_from_signed(&sh, &top) != 0, "no commit");
        CHECK(nodus_span_top_from_signed(NULL, &top) != 0, "NULL");
    }

    /* (b) the top block against a T that is not its own */
    CHECK(mk_sub("binding", dir, sizeof(dir)) == 0, "dir");
    {
        nodus_span_top_t t1 = top_of(high), t2 = top_of(high);
        nodus_span_stats_t st;
        t1.hash[7] ^= 1;
        t2.parts_hash[7] ^= 1;
        for (int w = 0; w < 2; w++) {
            memset(&m, 0, sizeof(m));
            m.now = NS(100);
            CHECK(nodus_span_open(NULL, dir, w ? &t2 : &t1, low, NULL, &m.s) ==
                  NODUS_SPAN_OK, "open with a T that is not the block's");
            sim_peer(&m, PB_HONEST);
            sim_attach(&m);
            sim_run(&m, 60);
            nodus_span_stats(m.s, &st);
            CHECK(nodus_span_state(m.s) == NODUS_SPAN_ACTIVE && st.accepted == 0,
                  "nothing accepted");
            CHECK(m.p[0].closed && m.p[0].close_code == NODUS_SPAN_CLOSE_BAD_BLOCK &&
                  m.p[0].close_detail == (w ? NODUS_SPAN_V_PARTS : NODUS_SPAN_V_TOP_HASH) &&
                  m.p[0].close_h == high,
                  "the peer is closed with the reason");
            sim_free(&m);
            {
                char f[600];
                span_file(dir, low, high, f, sizeof(f));
                CHECK(file_size(f) == 0, "nothing was written");
            }
        }
    }
    /* the right T: the same peer is accepted */
    CHECK(sim_open(&m, dir, low, high, NULL) == 0, "open");
    sim_peer(&m, PB_HONEST);
    sim_attach(&m);
    sim_run(&m, 100);
    CHECK(!m.p[0].closed, "the honest peer stays");
    CHECK(check_complete(&m, dir, low, high) == 0, "complete");
    sim_free(&m);
    return 0;
}

/* ── sizes ───────────────────────────────────────────────────────────── */

static int run_span(const char *name, uint64_t low, uint64_t high, size_t npeers) {
    char dir[512];
    sim_t m;
    size_t rounds = (size_t)(high - low) * 2 + 400;
    CHECK(mk_sub(name, dir, sizeof(dir)) == 0, "dir");
    CHECK(sim_open(&m, dir, low, high, NULL) == 0, "open");
    for (size_t i = 0; i < npeers; i++) sim_peer(&m, PB_HONEST);
    sim_attach(&m);
    sim_run(&m, rounds);
    CHECK(!m.violated, "no request outside the 4-per-peer / 16-ahead window");
    CHECK(m.above_cursor == 0, "nothing asked above the cursor");
    CHECK(check_complete(&m, dir, low, high) == 0, "complete and equal");
    if (high - low >= 16 && npeers >= 4) {
        CHECK(m.max_out == NODUS_SPAN_PER_PEER, "4 in flight to a peer were reached");
        CHECK(m.max_ahead == NODUS_SPAN_AHEAD - 1, "15 below the cursor were reached");
    }
    for (size_t i = 0; i < m.np; i++)
        CHECK(!m.p[i].closed, "no honest peer was closed");
    sim_free(&m);
    return 0;
}

static int t_sizes(void) {
    CHECK(run_span("sz1", FX.base + 100, FX.base + 101, 5) == 0, "span of 1");
    CHECK(run_span("szmax1", FX.base, FX.base + MAXB - 1, 5) == 0, "span of MAX - 1");
    CHECK(run_span("szmax", FX.base, FX.base + MAXB, 5) == 0, "span of MAX");
    return 0;
}

/* ── answers ─────────────────────────────────────────────────────────── */

static int t_answers(void) {
    char dir[512];
    sim_t m;
    const uint64_t low = FX.base + 20, high = FX.base + 220;
    fpeer_t *rev, *nob, *dbl, *late, *sil, *hon;

    CHECK(mk_sub("answers", dir, sizeof(dir)) == 0, "dir");
    CHECK(sim_open(&m, dir, low, high, NULL) == 0, "open");
    rev = sim_peer(&m, PB_REVERSE);
    nob = sim_peer(&m, PB_HONEST);
    nob->nob_lo = low + 30;
    nob->nob_hi = low + 60;
    dbl = sim_peer(&m, PB_DOUBLE);
    late = sim_peer(&m, PB_LATE);
    sil = sim_peer(&m, PB_SILENT);
    hon = sim_peer(&m, PB_HONEST);
    sim_attach(&m);
    /* just under 15 s nobody is closed for time yet */
    sim_run(&m, 120);                       /* 12 s */
    CHECK(!late->closed && !sil->closed, "not closed for time before 15 s");
    sim_run(&m, 3000);
    CHECK(check_complete(&m, dir, low, high) == 0, "complete and equal");
    CHECK(dbl->closed && dbl->close_code == NODUS_SPAN_CLOSE_UNSOLICITED,
          "the doubled answer closes its peer");
    CHECK(late->closed && late->close_code == NODUS_SPAN_CLOSE_TIMEOUT,
          "the late peer is closed for time");
    CHECK(sil->closed && sil->close_code == NODUS_SPAN_CLOSE_TIMEOUT,
          "the silent peer is closed for time");
    CHECK(!rev->closed && !nob->closed && !hon->closed,
          "reversed, no-block and honest peers stay");
    sim_free(&m);
    return 0;
}

/* ── wrong ───────────────────────────────────────────────────────────── */

static int t_wrong_one(const char *name, uint64_t low, uint64_t high,
                       uint64_t bad_h, int kind, int want_detail) {
    char dir[512];
    sim_t m;
    fpeer_t *bad, *hon;
    CHECK(mk_sub(name, dir, sizeof(dir)) == 0, "dir");
    CHECK(sim_open(&m, dir, low, high, NULL) == 0, "open");
    /* The bad peer is alone at first, so it is asked for every height and
     * must answer the wrong one; the honest peer joins after it is closed. */
    bad = sim_peer(&m, PB_HONEST);
    bad->bad_h[bad->n_bad++] = bad_h;
    bad->bad_kind = kind;
    sim_attach(&m);
    sim_run(&m, 3000);
    CHECK(bad->closed && bad->close_code == NODUS_SPAN_CLOSE_BAD_BLOCK &&
          bad->close_detail == want_detail && bad->close_h == bad_h,
          "the peer that sent the wrong block is closed with the reason");
    {
        nodus_span_stats_t st;
        nodus_span_stats(m.s, &st);
        CHECK(nodus_span_state(m.s) == NODUS_SPAN_ACTIVE && st.next_height == bad_h &&
              st.last_refusal == (nodus_span_v_t)want_detail,
              "the wrong block was not taken: the span stands at its height");
    }
    hon = sim_peer(&m, PB_HONEST);
    CHECK(nodus_span_peer_add(m.s, hon->id, m.now) == 0, "the honest peer joins");
    sim_run(&m, 3000);
    CHECK(!hon->closed, "the honest peer stays");
    CHECK(check_complete(&m, dir, low, high) == 0, "complete and equal");
    sim_free(&m);
    return 0;
}

static int t_wrong(void) {
    const uint64_t low = FX.base + 300, high = FX.base + 400;
    /* wrong data: the block's own validation refuses it, wherever it is */
    CHECK(t_wrong_one("w_top_d", low, high, high, 1, NODUS_SPAN_V_DECODE) == 0, "top, data");
    CHECK(t_wrong_one("w_mid_d", low, high, low + 50, 1, NODUS_SPAN_V_DECODE) == 0, "middle, data");
    CHECK(t_wrong_one("w_end_d", low, high, low + 1, 1, NODUS_SPAN_V_DECODE) == 0, "end, data");
    /* a valid block from another history: the binding refuses it */
    CHECK(t_wrong_one("w_top_a", low, high, high, 2, NODUS_SPAN_V_TOP_HASH) == 0, "top, alt");
    CHECK(t_wrong_one("w_mid_a", low, high, low + 50, 2, NODUS_SPAN_V_CHAIN) == 0, "middle, alt");
    CHECK(t_wrong_one("w_end_a", low, high, low + 1, 2, NODUS_SPAN_V_CHAIN) == 0, "end, alt");

    /* a wrong trusted hash for `low`: the honest lowest block is refused */
    {
        char dir[512];
        sim_t m;
        uint8_t lh[64];
        nodus_span_stats_t st;
        memcpy(lh, FX.id[low - FX.base].hash, 64);
        lh[0] ^= 1;
        CHECK(mk_sub("w_low", dir, sizeof(dir)) == 0, "dir");
        CHECK(sim_open(&m, dir, low, low + 20, lh) == 0, "open");
        sim_peer(&m, PB_HONEST);
        sim_attach(&m);
        sim_run(&m, 300);
        nodus_span_stats(m.s, &st);
        CHECK(nodus_span_state(m.s) == NODUS_SPAN_ACTIVE && st.last_refusal == NODUS_SPAN_V_LOW &&
              st.next_height == low + 1, "the lowest block names another hash than low_hash");
        CHECK(m.p[0].closed && m.p[0].close_detail == NODUS_SPAN_V_LOW, "its peer is closed (V_LOW)");
        sim_free(&m);
    }
    return 0;
}

/* ── fault ───────────────────────────────────────────────────────────── */

static int g_fail_digest;              /* the next part set answers FAULT    */
static int g_fail_read_after = -1;     /* that many reads work, then fail    */

int __real_cmt_new_part_set_from_data(const uint8_t *data, size_t len, uint32_t part_size,
                                      cmt_part_t *parts, size_t cap, cmt_part_set_t *out);
int __wrap_cmt_new_part_set_from_data(const uint8_t *data, size_t len, uint32_t part_size,
                                      cmt_part_t *parts, size_t cap, cmt_part_set_t *out);
int __wrap_cmt_new_part_set_from_data(const uint8_t *data, size_t len, uint32_t part_size,
                                      cmt_part_t *parts, size_t cap, cmt_part_set_t *out) {
    if (g_fail_digest) { g_fail_digest = 0; return CMT_FAULT; }
    return __real_cmt_new_part_set_from_data(data, len, part_size, parts, cap, out);
}

int __real_nodus_fs_pread_all(int fd, uint8_t *p, size_t n, uint64_t off);
int __wrap_nodus_fs_pread_all(int fd, uint8_t *p, size_t n, uint64_t off);
int __wrap_nodus_fs_pread_all(int fd, uint8_t *p, size_t n, uint64_t off) {
    if (g_fail_read_after == 0) return -1;
    if (g_fail_read_after > 0) g_fail_read_after--;
    return __real_nodus_fs_pread_all(fd, p, n, off);
}

static int t_fault(void) {
    char dir[512], f[600];
    sim_t m;
    nodus_span_stats_t st;
    nodus_span_t *s = NULL;
    nodus_spool_t *sp = NULL;
    struct stat before, after;
    const uint64_t low = FX.base + 800, high = FX.base + 900;
    nodus_span_top_t top = top_of(high);
    uint64_t mid;

    CHECK(mk_sub("fault", dir, sizeof(dir)) == 0, "dir");
    span_file(dir, low, high, f, sizeof(f));
    CHECK(sim_open(&m, dir, low, high, NULL) == 0, "open");
    sim_peer(&m, PB_HONEST);
    sim_attach(&m);
    g_fail_digest = 1;
    for (int i = 0; i < 4000 && nodus_span_state(m.s) == NODUS_SPAN_ACTIVE; i++) {
        sim_round(&m);
        nodus_span_stats(m.s, &st);
        if (st.next_height <= low + 50) break;
    }
    nodus_span_stats(m.s, &st);
    mid = st.next_height;
    CHECK(!g_fail_digest && st.last_refusal == NODUS_SPAN_V_FAULT, "the digest failed once");
    CHECK(!m.p[0].closed && mid > low && mid < high,
          "the peer stays and the span went on past the failure");
    sim_free(&m);

    /* the index reads the framing of each record, then the replay reads the
     * records: fail in both, at the first and at a later read */
    CHECK(stat(f, &before) == 0, "stat");
    {
        const int n = (int)(high - mid);
        const int at[] = { 0, n / 2, n, n + n / 2 };
        for (size_t i = 0; i < sizeof(at) / sizeof(at[0]); i++) {
            g_fail_read_after = at[i];
            CHECK(nodus_span_open(NULL, dir, &top, low, NULL, &s) == NODUS_SPAN_ERR_IO && !s,
                  "a failing read is an I/O error");
            g_fail_read_after = -1;
            CHECK(stat(f, &after) == 0 && after.st_size == before.st_size,
                  "the file is not cut");
        }
    }
    g_fail_read_after = 0;
    CHECK(nodus_spool_open(dir, &sp) == 0 && sp && nodus_spool_files(sp, NULL, 0) == 0 &&
              nodus_spool_have(sp, high) == 0,
          "a file that cannot be read now is left out of the index");
    g_fail_read_after = -1;
    nodus_spool_close(sp);
    CHECK(stat(f, &after) == 0 && after.st_size == before.st_size, "and stays on disk");

    CHECK(sim_open(&m, dir, low, high, NULL) == 0, "reopen");
    nodus_span_stats(m.s, &st);
    CHECK(st.next_height == mid, "resumed where the file had reached");
    sim_peer(&m, PB_HONEST);
    sim_attach(&m);
    sim_run(&m, 4000);
    CHECK(check_complete(&m, dir, low, high) == 0, "complete");
    sim_free(&m);
    return 0;
}

/* ── restart ─────────────────────────────────────────────────────────── */

static int t_restart(void) {
    char dir[512], f[600];
    sim_t m;
    nodus_span_stats_t st;
    const uint64_t low = FX.base + 500, high = FX.base + 700;
    size_t rec_off[300];
    uint64_t mid;

    /* byte offset of record i (height high - i) in the file */
    {
        size_t off = 0;
        for (uint64_t i = 0; i <= high - low; i++) {
            rec_off[i] = off;
            off += 12 + FX.len[high - i - FX.base];
        }
    }

    CHECK(mk_sub("restart", dir, sizeof(dir)) == 0, "dir");
    span_file(dir, low, high, f, sizeof(f));

    /* (a) closed in the middle, opened again */
    CHECK(sim_open(&m, dir, low, high, NULL) == 0, "open");
    sim_peer(&m, PB_HONEST);
    sim_attach(&m);
    for (int i = 0; i < 4000 && nodus_span_state(m.s) == NODUS_SPAN_ACTIVE; i++) {
        sim_round(&m);
        nodus_span_stats(m.s, &st);
        if (st.next_height <= low + (high - low) / 2) break;
    }
    nodus_span_stats(m.s, &st);
    mid = st.next_height;
    CHECK(mid > low && mid < high, "stopped in the middle");
    sim_free(&m);

    CHECK(sim_open(&m, dir, low, high, NULL) == 0, "reopen");
    nodus_span_stats(m.s, &st);
    CHECK(nodus_span_state(m.s) == NODUS_SPAN_ACTIVE && st.next_height == mid &&
          st.accepted == high - mid,
          "resumed at the height the file reached (the accepted blocks, no more)");
    sim_peer(&m, PB_HONEST);
    sim_attach(&m);
    sim_run(&m, 4000);
    CHECK(check_complete(&m, dir, low, high) == 0, "complete after the resume");

    /* (e) a complete file is COMPLETE at once */
    sim_free(&m);
    CHECK(sim_open(&m, dir, low, high, NULL) == 0, "reopen a complete file");
    CHECK(nodus_span_state(m.s) == NODUS_SPAN_COMPLETE, "COMPLETE at once");
    CHECK(check_complete(&m, dir, low, high) == 0, "and equal");
    {
        nodus_span_out_t o;
        int ev = 0;
        while (nodus_span_take(m.s, &o))
            if (o.kind == NODUS_SPAN_OUT_EVENT && o.code == NODUS_SPAN_EV_COMPLETE) ev++;
        CHECK(ev == 1, "one COMPLETE event");
    }
    sim_free(&m);

    /* (b) a torn last record: cut at the last whole one and finished */
    {
        long sz = file_size(f);
        CHECK(sz > 0 && truncate(f, sz - 7) == 0, "tear the last record");
        CHECK(sim_open(&m, dir, low, high, NULL) == 0, "reopen torn");
        nodus_span_stats(m.s, &st);
        CHECK(nodus_span_state(m.s) == NODUS_SPAN_ACTIVE && st.next_height == low + 1 &&
              file_size(f) == (long)rec_off[high - low - 1],
              "the torn block is asked for again, the file ends where it began");
        sim_peer(&m, PB_HONEST);
        sim_attach(&m);
        sim_run(&m, 300);
        CHECK(check_complete(&m, dir, low, high) == 0, "complete");
        sim_free(&m);
    }

    /* (c) a record changed on disk: cut AT that record */
    {
        const uint64_t bad_h = high - 40;
        const long at = (long)rec_off[high - bad_h] + 12 + 3;
        CHECK(flip_byte(f, at) == 0, "change a byte of a record");
        CHECK(sim_open(&m, dir, low, high, NULL) == 0, "reopen changed");
        nodus_span_stats(m.s, &st);
        CHECK(nodus_span_state(m.s) == NODUS_SPAN_ACTIVE && st.next_height == bad_h &&
              file_size(f) == (long)rec_off[high - bad_h],
              "cut at the changed record, the blocks above it kept");
        sim_peer(&m, PB_HONEST);
        sim_attach(&m);
        sim_run(&m, 1000);
        CHECK(check_complete(&m, dir, low, high) == 0, "complete");
        sim_free(&m);
    }

    /* (d) another top header: nothing of the file is used */
    {
        nodus_span_top_t t = top_of(high);
        t.hash[1] ^= 1;
        memset(&m, 0, sizeof(m));
        m.now = NS(100);
        CHECK(nodus_span_open(NULL, dir, &t, low, NULL, &m.s) == NODUS_SPAN_OK, "open");
        nodus_span_stats(m.s, &st);
        CHECK(nodus_span_state(m.s) == NODUS_SPAN_ACTIVE && st.next_height == high &&
              file_size(f) == 0, "the file is cut to nothing");
        sim_free(&m);
    }

    /* (f) discard */
    CHECK(nodus_span_discard(dir, low, high) == 0 && file_size(f) < 0, "discard");
    CHECK(nodus_span_discard(dir, low, high) == 0, "discard of an absent file is fine");
    return 0;
}

/* ── spool ───────────────────────────────────────────────────────────── */

static int t_spool(void) {
    char dir[512];
    sim_t m;
    nodus_spool_t *sp = NULL;
    nodus_span_info_t info[8];
    nodus_span_top_t top;
    nodus_span_t *s2 = NULL;
    const uint64_t a_lo = FX.base + 1000, a_hi = FX.base + 1010, b_hi = FX.base + 1020;

    CHECK(mk_sub("spool", dir, sizeof(dir)) == 0, "dir");
    CHECK(sim_open(&m, dir, a_lo, a_hi, NULL) == 0, "open A");
    sim_peer(&m, PB_HONEST);
    sim_attach(&m);
    sim_run(&m, 200);
    CHECK(nodus_span_state(m.s) == NODUS_SPAN_COMPLETE, "A complete");
    sim_free(&m);
    CHECK(sim_open(&m, dir, a_hi, b_hi, NULL) == 0, "open B above A");
    sim_peer(&m, PB_HONEST);
    sim_attach(&m);
    sim_run(&m, 200);
    CHECK(nodus_span_state(m.s) == NODUS_SPAN_COMPLETE, "B complete");
    sim_free(&m);

    CHECK(nodus_spool_open(dir, &sp) == 0, "spool open");
    CHECK(nodus_spool_files(sp, info, 8) == 2, "two files");
    CHECK(info[0].low == a_lo && info[0].high == a_hi && info[0].lowest == a_lo + 1 &&
          info[1].low == a_hi && info[1].high == b_hi && info[1].lowest == a_hi + 1 &&
          info[0].bytes > 0, "listed ascending by high, with their ranges");
    CHECK(nodus_spool_complete_to(sp, a_lo) == b_hi, "complete up to the top of B");
    CHECK(nodus_spool_complete_to(sp, a_lo + 1) == b_hi, "from a height inside");
    CHECK(nodus_spool_complete_to(sp, a_lo - 1) == a_lo - 1, "a gap below: nothing");
    CHECK(nodus_spool_complete_to(sp, b_hi) == b_hi, "above the top: nothing");
    CHECK(nodus_spool_have(sp, a_lo + 1) && nodus_spool_have(sp, b_hi) &&
          !nodus_spool_have(sp, a_lo) && !nodus_spool_have(sp, b_hi + 1), "have");
    nodus_spool_close(sp);

    /* a span over heights another file holds */
    top = top_of(a_hi + 5);
    CHECK(nodus_span_open(NULL, dir, &top, a_lo + 2, NULL, &s2) == NODUS_SPAN_ERR_OVERLAP && !s2,
          "a span that overlaps a file is refused");
    top = top_of(a_lo + 3);
    CHECK(nodus_span_open(NULL, dir, &top, a_lo - 7, NULL, &s2) == NODUS_SPAN_ERR_OVERLAP && !s2,
          "also from below");
    top = top_of(a_lo);
    CHECK(nodus_span_open(NULL, dir, &top, a_lo - 7, NULL, &s2) == NODUS_SPAN_OK && s2,
          "adjacent (it ends where A starts) is fine");
    nodus_span_free(s2);
    CHECK(nodus_span_discard(dir, a_lo - 7, a_lo) == 0, "remove the empty file again");
    top = top_of(a_lo + 1);
    CHECK(nodus_span_open(NULL, dir, &top, a_lo + 1, NULL, &s2) == NODUS_SPAN_ERR_ARGUMENT,
          "low >= high is refused");
    {
        char dir2[512];
        CHECK(mk_sub("spool_max", dir2, sizeof(dir2)) == 0, "dir");
        top = top_of(FX.base + MAXB);
        CHECK(nodus_span_open(NULL, dir2, &top, FX.base - 1, NULL, &s2) ==
              NODUS_SPAN_ERR_ARGUMENT && !s2, "a span of MAX + 1 blocks is refused");
        CHECK(nodus_span_open(NULL, dir2, &top, FX.base, NULL, &s2) == NODUS_SPAN_OK && s2,
              "a span of MAX blocks is fine");
        nodus_span_free(s2);
    }

    /* gc: below the first needed height, and not the file that holds it */
    CHECK(nodus_span_gc(dir, a_hi) == 0, "nothing below a_hi (A ends AT it)");
    CHECK(nodus_span_gc(dir, a_hi + 1) == 1, "A is below a_hi + 1");
    CHECK(nodus_spool_open(dir, &sp) == 0 && nodus_spool_files(sp, info, 8) == 1 &&
          info[0].high == b_hi, "only B is left");
    nodus_spool_close(sp);
    CHECK(nodus_span_gc(dir, 1u << 30) == 1, "B too, above everything");
    CHECK(nodus_span_gc("/nonexistent-dir-for-test", 5) == 0, "a missing directory has no files");
    return 0;
}

/* ── the full node's export of a period, for the byte comparison ─────── */

typedef struct {
    sqlite3          *db;
    nodus_cmt_store_t store;
} fxstore_t;

static int arr_hash_at(void *ctx, uint64_t h, uint8_t out[64]) {
    (void)ctx;
    if (h < FX.base || h > fx_hi()) return 1;
    memcpy(out, FX.id[h - FX.base].hash, 64);
    return 0;
}

/* The payload of the first length-delimited field `field` of a protobuf
 * message (a Block's field 4 is its last_commit). 0 / -1. */
static int block_field(const uint8_t *b, size_t bl, uint64_t field, uint8_t *out,
                       size_t cap, size_t *n) {
    size_t i = 0;
    while (i < bl) {
        uint64_t tag = 0, l = 0;
        unsigned sh = 0;
        for (;;) {
            if (i >= bl || sh > 63) return -1;
            tag |= (uint64_t)(b[i] & 0x7f) << sh;
            sh += 7;
            if (!(b[i++] & 0x80)) break;
        }
        if ((tag & 7) != 2) return -1;
        sh = 0;
        for (;;) {
            if (i >= bl || sh > 63) return -1;
            l |= (uint64_t)(b[i] & 0x7f) << sh;
            sh += 7;
            if (!(b[i++] & 0x80)) break;
        }
        if (l > bl - i) return -1;
        if (tag >> 3 == field) {
            if (l > cap) return -1;
            memcpy(out, b + i, (size_t)l);
            *n = (size_t)l;
            return 0;
        }
        i += (size_t)l;
    }
    return -1;
}

/* Period k = 2: P:h:i, H:(h+1), C:2P, validatorsKey:2P of the fixture. */
static int store_build(fxstore_t *fs, uint64_t k) {
    const uint64_t first = (k - 1) * P_LEN + 1, last = k * P_LEN;
    uint8_t *buf = malloc(NODUS_SEG_PART_PROTO_MAX + 100000);
    cmt_pb_block_meta_t *bm = calloc(1, sizeof(*bm));
    cmt_part_t *parts = calloc(CMT_PART_SET_MAX_PARTS, sizeof(*parts));
    cmt_pb_validators_info_t *vi = calloc(1, sizeof(*vi));
    cmt_pb_validator_t *pv = calloc(CMT_VALSET_MAX, sizeof(*pv));
    char key[NODUS_CMT_STORE_KEY_MAX];
    int ret = -1;
    memset(fs, 0, sizeof(*fs));
    if (!buf || !bm || !parts || !vi || !pv) goto done;
    if (sqlite3_open(":memory:", &fs->db) != SQLITE_OK) goto done;
    if (sqlite3_exec(fs->db,
            "CREATE TABLE cmt_blockstore (key BLOB PRIMARY KEY, value BLOB NOT NULL);"
            "CREATE TABLE cmt_state (key BLOB PRIMARY KEY, value BLOB NOT NULL);"
            "CREATE TABLE v2_blocks (global_height INTEGER PRIMARY KEY, "
            "block_id BLOB NOT NULL);", NULL, NULL, NULL) != SQLITE_OK)
        goto done;
    if (nodus_cmt_store_init(&fs->store, fs->db, false) != CMT_OK) goto done;
    if (sqlite3_exec(fs->db, "BEGIN", NULL, NULL, NULL) != SQLITE_OK) goto done;
    for (uint64_t h = first; h <= last + 1; h++) {
        cmt_part_set_t ps;
        const size_t bi = (size_t)(h - FX.base);
        const size_t total = (FX.len[bi] + CMT_BLOCK_PART_SIZE_BYTES - 1u) /
                             CMT_BLOCK_PART_SIZE_BYTES;
        size_t n = 0;
        if (h <= last) {
            if (cmt_new_part_set_from_data(FX.blk[bi], FX.len[bi],
                                           CMT_BLOCK_PART_SIZE_BYTES, parts, total, &ps)
                != CMT_OK)
                goto done;
            for (uint32_t i = 0; i < ps.total; i++) {
                if (cmt_pb_part_marshal(&parts[i], buf, NODUS_SEG_PART_PROTO_MAX, &n) != CMT_OK)
                    goto done;
                snprintf(key, sizeof(key), "P:%" PRId64 ":%d", (int64_t)h, (int)i);
                if (nodus_cmt_store_set(&fs->store, false, key, buf, n) != CMT_OK)
                    goto done;
            }
        }
        if (h >= first + 1) {            /* H:h = the meta of block h, header(h) */
            cmt_pb_store_block_meta_init(bm);
            memcpy(bm->block_id.hash, FX.id[bi].hash, 64);
            bm->block_id.hash_len = 64;
            bm->block_id.part_set_header.total = FX.id[bi].total;
            memcpy(bm->block_id.part_set_header.hash, FX.id[bi].phash, 64);
            bm->block_id.part_set_header.hash_len = 64;
            if (cmt_pb_header_unmarshal(FX.hdr[bi], FX.hdr_len[bi], &bm->header) != CMT_OK)
                goto done;
            bm->block_size = (int64_t)FX.len[bi];
            if (cmt_pb_store_block_meta_marshal(bm, buf, NODUS_SEG_PART_PROTO_MAX, &n) != CMT_OK)
                goto done;
            snprintf(key, sizeof(key), "H:%" PRId64, (int64_t)h);
            if (nodus_cmt_store_set(&fs->store, false, key, buf, n) != CMT_OK)
                goto done;
        }
    }
    {
        /* C:last = the last_commit of block last + 1 */
        size_t n = 0;
        uint8_t *cb = malloc(NODUS_SEG_COMMIT_MAX);
        if (!cb) goto done;
        /* the block's field 4 is its last_commit, marshalled as a full
         * node's block store holds it (C:last) */
        if (block_field(FX.blk[last + 1 - FX.base], FX.len[last + 1 - FX.base], 4,
                        cb, NODUS_SEG_COMMIT_MAX, &n) != 0) {
            free(cb);
            goto done;
        }
        snprintf(key, sizeof(key), "C:%" PRId64, (int64_t)last);
        if (nodus_cmt_store_set(&fs->store, false, key, cb, n) != CMT_OK) {
            free(cb);
            goto done;
        }
        free(cb);
    }
    {
        uint8_t *vb = malloc(65536);
        size_t vl = 0;
        if (!vb) goto done;
        vi->validator_set.validators = pv;
        vi->validator_set.validators_cap = CMT_VALSET_MAX;
        cmt_pb_store_validators_info_init(vi);
        vi->last_height_changed = (int64_t)last;
        if (cmt_validator_set_to_proto(&g_vs, &vi->validator_set) != CMT_OK) { free(vb); goto done; }
        vi->has_validator_set = true;
        if (cmt_pb_store_validators_info_marshal(vi, vb, 65536, &vl) != CMT_OK) { free(vb); goto done; }
        snprintf(key, sizeof(key), "validatorsKey:%" PRId64, (int64_t)last);
        if (nodus_cmt_store_set(&fs->store, true, key, vb, vl) != CMT_OK) { free(vb); goto done; }
        free(vb);
    }
    if (sqlite3_exec(fs->db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK) goto done;
    fs->store.base = (int64_t)first;
    fs->store.height = (int64_t)last + 1;
    ret = 0;
done:
    free(pv);
    free(vi);
    free(parts);
    free(bm);
    free(buf);
    return ret;
}

static void store_free(fxstore_t *fs) {
    if (fs->db) {
        nodus_cmt_store_release(&fs->store);
        sqlite3_close(fs->db);
    }
    memset(fs, 0, sizeof(*fs));
}

/* ── period ──────────────────────────────────────────────────────────── */

static int fill_span(const char *dir, uint64_t low, uint64_t high, size_t npeers) {
    sim_t m;
    CHECK(sim_open(&m, dir, low, high, NULL) == 0, "open");
    for (size_t i = 0; i < npeers; i++) sim_peer(&m, PB_HONEST);
    sim_attach(&m);
    sim_run(&m, (size_t)(high - low) * 2 + 400);
    CHECK(nodus_span_state(m.s) == NODUS_SPAN_COMPLETE, "span complete");
    sim_free(&m);
    return 0;
}

static int put_span_hashes(nodus_sdb_t *db, const char *dir, uint64_t low,
                           uint64_t high) {
    sim_t m;
    uint64_t first = 0;
    size_t n = 0;
    const uint8_t (*hs)[64];
    CHECK(sim_open(&m, dir, low, high, NULL) == 0, "reopen (the resume check)");
    CHECK(nodus_span_state(m.s) == NODUS_SPAN_COMPLETE, "complete after the resume");
    CHECK(check_complete(&m, dir, low, high) == 0, "equal to the fixture");
    hs = nodus_span_hashes(m.s, &first, &n);
    CHECK(hs != NULL, "hashes");
    CHECK(nodus_sdb_put_hashes(db, first, hs, n) == NODUS_SDB_OK, "stored");
    sim_free(&m);
    return 0;
}

static int t_period(void) {
    char dir[512], dir2[512], p1[600], p2[600];
    const uint64_t k = 2, a_lo = P_LEN, a_hi = 2 * P_LEN, b_hi = 2 * P_LEN + 1;
    nodus_spool_t *sp = NULL;
    nodus_sdb_t *db = NULL;
    nodus_spanw_t *w = NULL;
    nodus_seg_hash_src_t hs;
    nodus_seg_v_t why = NODUS_SEG_V_OK;
    uint64_t at = 0;
    uint8_t chain_id[32], root[64], want[64];
    nodus_spanw_status_t st;
    fxstore_t fs;

    CHECK(mk_sub("period", dir, sizeof(dir)) == 0, "dir");
    CHECK(mk_sub("period_ex", dir2, sizeof(dir2)) == 0, "dir of the export");
    memset(chain_id, 0x33, sizeof(chain_id));
    snprintf(p1, sizeof(p1), "%s/storage.db", dir);

    /* span A, closed and resumed; its hashes go to storage.db */
    CHECK(nodus_sdb_open(p1, chain_id, &db) == NODUS_SDB_CREATED, "storage.db");
    CHECK(fill_span(dir, a_lo, a_hi, 4) == 0, "span A");
    CHECK(put_span_hashes(db, dir, a_lo, a_hi) == 0,
          "A is COMPLETE after the resume check; its hashes are stored");
    hs = nodus_sdb_hash_src(db);
    /* block 2P + 1 is missing: the writer is not ready */
    CHECK(nodus_spool_open(dir, &sp) == 0, "spool");
    CHECK(nodus_spanw_open(sp, dir, k, &hs, &w) == NODUS_SPANW_OPEN_NOT_READY && !w,
          "block 2P + 1 is not there yet");
    nodus_spool_close(sp);
    sp = NULL;

    /* span B: the block after the period */
    CHECK(fill_span(dir, a_hi, b_hi, 1) == 0, "span B");
    CHECK(put_span_hashes(db, dir, a_hi, b_hi) == 0,
          "hashes of B (height 2P is stored by A as well: the same hash)");
    CHECK(nodus_spool_open(dir, &sp) == 0, "spool");
    CHECK(nodus_spool_complete_to(sp, a_lo) == b_hi, "both files together are complete");

    /* the writer: all heights, then the validator set */
    CHECK(nodus_spanw_open(sp, dir, k, &hs, &w) == NODUS_SPANW_OPEN_OK && w, "writer");
    do { st = nodus_spanw_step(w, 5000, &why, &at); } while (st == NODUS_SPANW_MORE);
    CHECK(st == NODUS_SPANW_NEED_VALSET && at == a_hi, "stops at the set of 2P");
    /* closed here and reopened: the resume scan re-verifies and stops again */
    nodus_spanw_free(w);
    w = NULL;
    CHECK(nodus_spanw_open(sp, dir, k, &hs, &w) == NODUS_SPANW_OPEN_OK && w, "reopen");
    do { st = nodus_spanw_step(w, 5000, &why, &at); } while (st == NODUS_SPANW_MORE);
    CHECK(st == NODUS_SPANW_NEED_VALSET && at == a_hi, "stops there again");
    CHECK(nodus_spanw_put_valset(w, g_valset_bad, g_valset_bad_len) ==
          NODUS_SEG_V_COMMIT_VALSET, "a wrong set is refused");
    CHECK(nodus_spanw_put_valset(w, g_valset, g_valset_len) == NODUS_SEG_V_OK, "the right set");
    do { st = nodus_spanw_step(w, 5000, &why, &at); } while (st == NODUS_SPANW_MORE);
    CHECK(st == NODUS_SPANW_READY, "the commit of block 2P + 1 verifies");
    CHECK(nodus_spanw_finish(w, root) == 0, "published");
    w = NULL;
    CHECK(nodus_seg_held(dir, k) == 1, "the segment is held");

    /* Root(k) over the fixture's ids of heights P + 1 … 2P */
    {
        uint8_t (*all)[64] = malloc((size_t)P_LEN * 64);
        CHECK(all != NULL, "alloc");
        for (uint64_t i = 0; i < P_LEN; i++)
            memcpy(all[i], FX.id[(k - 1) * P_LEN + 1 + i - FX.base].hash, 64);
        CHECK(dna_v2_segment_root(k, (const uint8_t (*)[64])all, want) == 0, "root");
        free(all);
        CHECK(memcmp(root, want, 64) == 0, "Root(k) equals the chain's");
    }
    CHECK(nodus_spanw_open(sp, dir, k, &hs, &w) == NODUS_SPANW_OPEN_HELD && !w, "a second open: HELD");
    nodus_spool_close(sp);
    sp = NULL;

    /* byte-equal to a full node's export */
    CHECK(store_build(&fs, k) == 0, "the block store of a full node");
    {
        nodus_seg_build_t *b = NULL;
        nodus_seg_hash_src_t src;
        int rc;
        src.ctx = NULL;
        src.hash_at = arr_hash_at;
        CHECK(nodus_seg_build_open_src(dir2, k, &src, &b) == 0 && b, "export build");
        while (nodus_seg_build_resume_step(b, 4096) == 0) { }
        for (;;) {
            rc = nodus_seg_export_step(b, &fs.store, 4096, NULL);
            if (rc == 1) break;
            CHECK(rc == 0, "export step");
        }
        CHECK(nodus_seg_build_finish(b) == 0, "export published");
    }
    store_free(&fs);
    {
        static const char *const ext[3] = { "dat", "idx", "ok" };
        for (int i = 0; i < 3; i++) {
            snprintf(p1, sizeof(p1), "%s/seg-%" PRIu64 ".%s", dir, k, ext[i]);
            snprintf(p2, sizeof(p2), "%s/seg-%" PRIu64 ".%s", dir2, k, ext[i]);
            CHECK(file_size(p1) > 0 && files_equal(p1, p2),
                  "the light node's segment file is byte-equal to the full node's");
        }
    }

    /* gc: A is below block 2P + 1; B holds the block after the period */
    CHECK(nodus_span_gc(dir, b_hi) == 1, "A goes");
    CHECK(nodus_spool_open(dir, &sp) == 0 && nodus_spool_have(sp, b_hi) &&
          !nodus_spool_have(sp, a_hi), "B stays: it holds block 2P + 1");
    nodus_spool_close(sp);
    sp = NULL;
    nodus_sdb_close(db);

    /* a spool whose first block is changed: the build refuses it */
    {
        char dir3[512], f3[600], f1[600];
        long off;
        CHECK(mk_sub("period_bad", dir3, sizeof(dir3)) == 0, "dir");
        CHECK(fill_span(dir3, a_lo, a_hi, 4) == 0, "span A again");
        CHECK(fill_span(dir3, a_hi, b_hi, 1) == 0, "span B again");
        snprintf(p1, sizeof(p1), "%s/storage.db", dir3);
        CHECK(nodus_sdb_open(p1, chain_id, &db) == NODUS_SDB_CREATED, "storage.db");
        CHECK(put_span_hashes(db, dir3, a_lo, a_hi) == 0, "hashes of A");
        CHECK(put_span_hashes(db, dir3, a_hi, b_hi) == 0, "hashes of B");
        hs = nodus_sdb_hash_src(db);
        span_file(dir3, a_lo, a_hi, f3, sizeof(f3));
        span_file(dir3, a_hi, b_hi, f1, sizeof(f1));
        (void)f1;
        /* the lowest record of A is block P + 1: the last record */
        off = file_size(f3) - (long)FX.len[a_lo + 1 - FX.base] + 20;
        CHECK(flip_byte(f3, off) == 0, "change a byte of block P + 1");
        CHECK(nodus_spool_open(dir3, &sp) == 0, "spool");
        CHECK(nodus_spanw_open(sp, dir3, k, &hs, &w) == NODUS_SPANW_OPEN_OK && w, "writer");
        do { st = nodus_spanw_step(w, 5000, &why, &at); } while (st == NODUS_SPANW_MORE);
        CHECK(st == NODUS_SPANW_REFUSED && at == a_lo + 1 && why != NODUS_SEG_V_OK,
              "the build refuses the changed block at its height");
        nodus_spanw_discard(w);
        w = NULL;
        CHECK(nodus_seg_held(dir3, k) == 0, "nothing was published");
        nodus_spool_close(sp);
        nodus_sdb_close(db);
    }
    return 0;
}

/* ── wait ────────────────────────────────────────────────────────────── */

static int t_wait(void) {
    char dir[512];
    sim_t m;
    nodus_span_stats_t st;
    const uint64_t low = FX.base, high = FX.base + 24;
    fpeer_t *first;

    CHECK(mk_sub("wait", dir, sizeof(dir)) == 0, "dir");
    CHECK(sim_open(&m, dir, low, high, NULL) == 0, "open");
    first = sim_peer(&m, PB_HONEST);
    first->hold_h = high;            /* the next needed height is held */
    first->hold_ns = NS(10);
    for (int i = 0; i < 4; i++) sim_peer(&m, PB_HONEST);
    sim_attach(&m);
    sim_run(&m, 6000);
    nodus_span_stats(m.s, &st);
    CHECK(st.waiting_peak <= NODUS_SPAN_WAIT_BYTES, "the early blocks never exceeded 64 MB");
    CHECK(st.waiting_peak >= (uint64_t)3 * FX.big_len, "and the wait was really used");
    CHECK(st.dropped_for_memory > 0, "blocks that did not fit were dropped and asked again");
    CHECK(check_complete(&m, dir, low, high) == 0, "complete and equal");
    CHECK(st.waiting_bytes == 0, "nothing waits at the end");
    for (size_t i = 0; i < m.np; i++)
        CHECK(!m.p[i].closed, "a dropped block is no fault of its peer");
    sim_free(&m);
    return 0;
}

/* ── protocol ────────────────────────────────────────────────────────── */

static int take_all(nodus_span_t *s, nodus_span_out_t *o, size_t cap, size_t *n) {
    *n = 0;
    while (*n < cap && nodus_span_take(s, &o[*n])) (*n)++;
    return 0;
}

static int t_protocol(void) {
    char dir[512];
    sim_t m;
    nodus_span_out_t o[64];
    size_t n;
    const uint64_t low = FX.base + 800, high = FX.base + 810;
    static const uint8_t status_req[2] = { 0x22, 0x00 };
    static const uint8_t status_resp0[2] = { 0x2a, 0x00 };
    uint8_t buf[64];
    size_t bl;
    cmt_bsync_msg_t r;

    CHECK(mk_sub("protocol", dir, sizeof(dir)) == 0, "dir");
    CHECK(sim_open(&m, dir, low, high, NULL) == 0, "open");
    /* a peer is asked for its status first */
    CHECK(nodus_span_peer_add(m.s, 7, m.now) == 0, "add peer 7");
    take_all(m.s, o, 64, &n);
    CHECK(n == 1 && o[0].kind == NODUS_SPAN_OUT_SEND && o[0].peer == 7 &&
          o[0].msg_len == 2 && !memcmp(o[0].msg, status_req, 2), "StatusRequest `22 00`");
    nodus_span_poll(m.s, m.now);
    take_all(m.s, o, 64, &n);
    CHECK(n == 1 && o[0].kind == NODUS_SPAN_OUT_EVENT && o[0].code == NODUS_SPAN_EV_NO_PEER &&
          o[0].height == high,
          "no block is asked of a peer whose status is not known: the event says the "
          "next height has no peer");
    nodus_span_poll(m.s, m.now);
    take_all(m.s, o, 64, &n);
    CHECK(n == 0, "and it says so once");

    /* our answers: height 0, base 0; "no block" */
    nodus_span_on_message(m.s, 7, status_req, 2, m.now);
    take_all(m.s, o, 64, &n);
    CHECK(n == 1 && o[0].kind == NODUS_SPAN_OUT_SEND && o[0].msg_len == 2 &&
          !memcmp(o[0].msg, status_resp0, 2), "StatusResponse{0, 0} = `2a 00`");
    cmt_bsync_msg_init(&r);
    r.kind = CMT_BSYNC_MSG_BLOCK_REQUEST;
    r.height = 12345;
    CHECK(cmt_bsync_msg_marshal(&r, buf, sizeof(buf), &bl) == CMT_OK, "encode a BlockRequest");
    nodus_span_on_message(m.s, 7, buf, bl, m.now);
    take_all(m.s, o, 64, &n);
    {
        cmt_bsync_msg_t a;
        CHECK(n == 1 && o[0].kind == NODUS_SPAN_OUT_SEND, "one answer");
        cmt_bsync_msg_init(&a);
        CHECK(cmt_bsync_msg_unmarshal(o[0].msg, o[0].msg_len, &a) == CMT_OK &&
              a.kind == CMT_BSYNC_MSG_NO_BLOCK_RESPONSE && a.height == 12345,
              "NoBlockResponse for that height");
        cmt_bsync_msg_release(&a);
    }
    /* an unknown peer is ignored */
    nodus_span_on_message(m.s, 99, status_req, 2, m.now);
    take_all(m.s, o, 64, &n);
    CHECK(n == 0, "nothing for a peer that was never added");

    /* garbage and an empty message */
    {
        static const uint8_t junk[5] = { 0xff, 0xff, 0xff, 0xff, 0xff };
        nodus_span_on_message(m.s, 7, junk, sizeof(junk), m.now);
        take_all(m.s, o, 64, &n);
        CHECK(n == 1 && o[0].kind == NODUS_SPAN_OUT_CLOSE && o[0].peer == 7 &&
              o[0].code == NODUS_SPAN_CLOSE_MALFORMED, "garbage closes MALFORMED");
        nodus_span_on_message(m.s, 7, junk, sizeof(junk), m.now);
        take_all(m.s, o, 64, &n);
        CHECK(n == 0, "and the peer is gone: nothing more");
    }
    sim_free(&m);

    /* an unsolicited block, a block over the limit */
    CHECK(sim_open(&m, dir, low, high, NULL) == 0, "open");
    CHECK(nodus_span_peer_add(m.s, 1, m.now) == 0, "peer 1");
    CHECK(nodus_span_peer_add(m.s, 2, m.now) == 0, "peer 2");
    take_all(m.s, o, 64, &n);
    {
        cmt_bsync_msg_t sr;
        cmt_bsync_msg_init(&sr);
        sr.kind = CMT_BSYNC_MSG_STATUS_RESPONSE;
        sr.base = 1;
        sr.height = (int64_t)fx_hi();
        CHECK(cmt_bsync_msg_marshal(&sr, buf, sizeof(buf), &bl) == CMT_OK, "status");
        nodus_span_on_message(m.s, 1, buf, bl, m.now);
        nodus_span_on_message(m.s, 2, buf, bl, m.now);
    }
    {
        uint8_t *b = NULL;
        size_t l = 0;
        cmt_bsync_msg_t br;
        cmt_bsync_msg_init(&br);
        br.kind = CMT_BSYNC_MSG_BLOCK_RESPONSE;
        br.has_block = true;
        br.block = FX.blk[high - 3 - FX.base];
        br.block_len = FX.len[high - 3 - FX.base];
        CHECK(enc_msg(&br, &b, &l) == 0, "encode");
        nodus_span_on_message(m.s, 1, b, l, m.now);   /* nothing was asked yet */
        take_all(m.s, o, 64, &n);
        CHECK(n == 1 && o[0].kind == NODUS_SPAN_OUT_CLOSE && o[0].peer == 1 &&
              o[0].code == NODUS_SPAN_CLOSE_UNSOLICITED, "an unsolicited block closes UNSOLICITED");
        free(b);
    }
    sim_free(&m);

    {
        nodus_span_cfg_t cfg;
        nodus_span_top_t top = top_of(high);
        nodus_span_t *s = NULL;
        uint8_t *b = NULL;
        size_t l = 0;
        cmt_bsync_msg_t br, sr;
        memset(&cfg, 0, sizeof(cfg));
        cfg.max_block_bytes = 150;        /* the top block is longer than this */
        CHECK(mk_sub("protocol2", dir, sizeof(dir)) == 0, "dir");
        CHECK(nodus_span_open(&cfg, dir, &top, low, NULL, &s) == NODUS_SPAN_OK, "open");
        CHECK(nodus_span_peer_add(s, 1, NS(100)) == 0, "peer");
        take_all(s, o, 64, &n);
        cmt_bsync_msg_init(&sr);
        sr.kind = CMT_BSYNC_MSG_STATUS_RESPONSE;
        sr.base = 1;
        sr.height = (int64_t)fx_hi();
        CHECK(cmt_bsync_msg_marshal(&sr, buf, sizeof(buf), &bl) == CMT_OK, "status");
        nodus_span_on_message(s, 1, buf, bl, NS(100));
        nodus_span_poll(s, NS(100));
        take_all(s, o, 64, &n);
        CHECK(n >= 1 && o[0].kind == NODUS_SPAN_OUT_SEND, "the top block is asked for");
        cmt_bsync_msg_init(&br);
        br.kind = CMT_BSYNC_MSG_BLOCK_RESPONSE;
        br.has_block = true;
        br.block = FX.blk[high - FX.base];
        br.block_len = FX.len[high - FX.base];
        CHECK(br.block_len > 150, "the fixture block is over the lowered limit");
        CHECK(enc_msg(&br, &b, &l) == 0, "encode");
        nodus_span_on_message(s, 1, b, l, NS(100));
        take_all(s, o, 64, &n);
        CHECK(n == 1 && o[0].kind == NODUS_SPAN_OUT_CLOSE && o[0].code == NODUS_SPAN_CLOSE_TOO_BIG,
              "a block over the size limit closes TOO_BIG");
        free(b);
        nodus_span_free(s);
    }

    /* the 15 s time-out: not at 14.9 s, at 15 s; its request goes on */
    CHECK(mk_sub("protocol3", dir, sizeof(dir)) == 0, "dir");
    CHECK(sim_open(&m, dir, low, low + 3, NULL) == 0, "open");
    sim_peer(&m, PB_SILENT);
    sim_attach(&m);
    sim_round(&m);                              /* status asked, answered   */
    {
        const int64_t t_req = m.now;
        nodus_span_poll(m.s, t_req);            /* the requests go out      */
        sim_pump(&m);
        CHECK(m.p[0].n_out > 0, "requests are out");
        nodus_span_poll(m.s, t_req + NS(15) - 100000000LL);   /* 14.9 s later */
        sim_pump(&m);
        CHECK(!m.p[0].closed, "not closed at 14.9 s");
        nodus_span_poll(m.s, t_req + NS(15));
        sim_pump(&m);
        CHECK(m.p[0].closed && m.p[0].close_code == NODUS_SPAN_CLOSE_TIMEOUT,
              "closed at 15 s");
        m.now = t_req + NS(15);
    }
    sim_peer(&m, PB_HONEST);
    nodus_span_peer_add(m.s, m.p[1].id, m.now);
    sim_run(&m, 300);
    CHECK(nodus_span_state(m.s) == NODUS_SPAN_COMPLETE, "the peer added after finishes it");
    sim_free(&m);
    return 0;
}

/* ── retention ───────────────────────────────────────────────────────── */

static nodus_retain_in_t ret_base(const uint64_t *disk, size_t nd) {
    nodus_retain_in_t in;
    memset(&in, 0, sizeof(in));
    in.refresh_verified = 1;
    in.height_unchanged = 1;
    in.assigned = 1;
    in.own_in_set = 1;
    in.own_fail_streak = 0;
    in.newest_published = 100;
    in.on_disk = disk;
    in.n_disk = nd;
    return in;
}

static int t_retention(void) {
    static const uint64_t disk10[10] = { 91, 92, 93, 94, 95, 96, 97, 98, 99, 100 };
    static const uint64_t disk7[7] = { 94, 95, 96, 97, 98, 99, 100 };
    nodus_retain_in_t in;
    uint64_t k = 0;
    size_t of = 0;

    /* ten files: the seven newest (94 … 100) stay, 91 is the smallest outside */
    in = ret_base(disk10, 10);
    CHECK(nodus_retain_next_delete(&in, &k) == NODUS_RETAIN_DELETE && k == 91, "91 may go");
    /* the hold list keeps it, the next one goes */
    {
        static const uint64_t hold[2] = { 91, 93 };
        in.hold = hold;
        in.n_hold = 2;
        CHECK(nodus_retain_next_delete(&in, &k) == NODUS_RETAIN_DELETE && k == 92, "92 goes: 91 is held");
        {
            static const uint64_t busy[1] = { 92 };
            in.busy = busy;
            in.n_busy = 1;
            CHECK(nodus_retain_next_delete(&in, &k) == NODUS_RETAIN_NOTHING, "92 is busy, 91 and 93 held");
            in.busy = NULL;
            in.n_busy = 0;
        }
    }
    in = ret_base(disk7, 7);
    CHECK(nodus_retain_next_delete(&in, &k) == NODUS_RETAIN_NOTHING, "seven files: all stay");

    /* a number above the newest published segment is never deleted */
    in = ret_base(disk10, 10);
    in.newest_published = 90;
    CHECK(nodus_retain_next_delete(&in, &k) == NODUS_RETAIN_NOTHING, "91 is not published yet");
    in.newest_published = 91;
    CHECK(nodus_retain_next_delete(&in, &k) == NODUS_RETAIN_DELETE && k == 91, "published: 91 goes");

    /* each condition of "Deletion" alone */
    in = ret_base(disk10, 10);
    in.refresh_verified = 0;
    CHECK(nodus_retain_next_delete(&in, &k) == NODUS_RETAIN_NOT_VERIFIED, "no complete refresh in this run");
    in = ret_base(disk10, 10);
    in.height_unchanged = 0;
    CHECK(nodus_retain_next_delete(&in, &k) == NODUS_RETAIN_HEIGHT_MOVED, "the latest height moved");
    in = ret_base(disk10, 10);
    in.assigned = 0;
    CHECK(nodus_retain_next_delete(&in, &k) == NODUS_RETAIN_NO_ASSIGNMENT, "set(H) missing");
    in = ret_base(disk10, 10);
    in.own_in_set = 0;
    CHECK(nodus_retain_next_delete(&in, &k) == NODUS_RETAIN_NOT_IN_SET, "own row not in set(H)");
    in = ret_base(disk10, 10);
    in.own_fail_streak = 2;
    CHECK(nodus_retain_next_delete(&in, &k) == NODUS_RETAIN_DELETE, "fail_streak 2: still deletes");
    in.own_fail_streak = 3;
    CHECK(nodus_retain_next_delete(&in, &k) == NODUS_RETAIN_SKIPPED, "fail_streak 3: skipped, keeps its files");
    in.own_fail_streak = 1000;
    CHECK(nodus_retain_next_delete(&in, &k) == NODUS_RETAIN_SKIPPED, "and above");

    /* bad input */
    in = ret_base(disk10, 10);
    CHECK(nodus_retain_next_delete(NULL, &k) == NODUS_RETAIN_BAD_INPUT, "NULL");
    CHECK(nodus_retain_next_delete(&in, NULL) == NODUS_RETAIN_BAD_INPUT, "no output");
    {
        static const uint64_t unsorted[3] = { 5, 4, 6 };
        in.on_disk = unsorted;
        in.n_disk = 3;
        CHECK(nodus_retain_next_delete(&in, &k) == NODUS_RETAIN_BAD_INPUT, "files not ascending");
        in = ret_base(disk10, 10);
        in.hold = unsorted;
        in.n_hold = 3;
        CHECK(nodus_retain_next_delete(&in, &k) == NODUS_RETAIN_BAD_INPUT, "hold list not ascending");
    }

    /* the count of `status` */
    CHECK(nodus_retain_count(disk7, 7, 100, &of) == 7 && of == 7, "7 of 7");
    {
        static const uint64_t three[3] = { 98, 99, 100 };
        CHECK(nodus_retain_count(three, 3, 100, &of) == 3 && of == 7, "3 of 7 in the third week");
    }
    {
        static const uint64_t gap[4] = { 90, 98, 100, 101 };
        CHECK(nodus_retain_count(gap, 4, 100, &of) == 3,
              "a gap: 98, 100, 101 of 95 .. 101; 90 is outside the window");
    }
    {
        static const uint64_t first[2] = { 1, 2 };
        CHECK(nodus_retain_count(first, 2, 2, &of) == 2, "the first periods: 2 of 7");
    }
    CHECK(nodus_retain_count(NULL, 0, 0, &of) == 0, "nothing at all");
    CHECK(nodus_retain_count(NULL, 0, 50, &of) == 0 && of == 7, "nothing on disk, 50 published");
    return 0;
}

/* ── flood (the output queue and the size of a message) ──────────────── */

static int t_flood(void) {
    char dir[512];
    nodus_span_t *s = NULL;
    nodus_span_top_t top;
    nodus_span_out_t o[512];
    size_t n, answers, requests, closes;
    static const uint8_t sreq[2] = { 0x22, 0x00 };
    static const uint8_t junk[5] = { 0xff, 0xff, 0xff, 0xff, 0xff };
    const uint64_t low = FX.base + 900, high = FX.base + 910;
    const int64_t t0 = NS(100);

    CHECK(mk_sub("flood", dir, sizeof(dir)) == 0, "dir");
    top = top_of(high);
    CHECK(nodus_span_open(NULL, dir, &top, low, NULL, &s) == NODUS_SPAN_OK, "open");
    CHECK(nodus_span_peer_add(s, 1, t0) == 0, "peer 1");
    take_all(s, o, 512, &n);                         /* its status question */

    /* a peer that asks without end, the caller not draining */
    for (int i = 0; i < 5000; i++) nodus_span_on_message(s, 1, sreq, 2, t0);
    /* what is never dropped: a request, a close */
    CHECK(nodus_span_peer_add(s, 2, t0) == 0, "peer 2 joins while 64 answers wait");
    nodus_span_on_message(s, 1, junk, sizeof(junk), t0);      /* a close */
    take_all(s, o, 512, &n);
    answers = requests = closes = 0;
    for (size_t i = 0; i < n; i++) {
        if (o[i].kind == NODUS_SPAN_OUT_SEND && o[i].answer) answers++;
        else if (o[i].kind == NODUS_SPAN_OUT_SEND) requests++;
        else if (o[i].kind == NODUS_SPAN_OUT_CLOSE && o[i].code == NODUS_SPAN_CLOSE_MALFORMED)
            closes++;
    }
    CHECK(answers == NODUS_SPAN_ANSWER_QUEUE_MAX,
          "5000 questions leave exactly the bound of answers in the queue");
    CHECK(requests == 1 && closes == 1,
          "a request and a close are never dropped, also when the answers are at the bound");
    /* drained: room again */
    nodus_span_on_message(s, 2, sreq, 2, t0);
    take_all(s, o, 512, &n);
    CHECK(n == 1 && o[0].answer == 1, "after the drain the next question is answered");
    nodus_span_free(s);

    /* the largest valid message is the block limit + 5: one byte more is
     * refused before it is decoded, the limit itself is only malformed */
    {
        nodus_span_cfg_t cfg;
        uint8_t zeros[160];
        memset(&cfg, 0, sizeof(cfg));
        memset(zeros, 0, sizeof(zeros));
        cfg.max_block_bytes = 150;                     /* messages up to 155 */
        CHECK(mk_sub("flood2", dir, sizeof(dir)) == 0, "dir");
        CHECK(nodus_span_open(&cfg, dir, &top, low, NULL, &s) == NODUS_SPAN_OK, "open");
        CHECK(nodus_span_peer_add(s, 1, t0) == 0 && nodus_span_peer_add(s, 2, t0) == 0, "peers");
        take_all(s, o, 512, &n);
        nodus_span_on_message(s, 1, zeros, 155, t0);
        take_all(s, o, 512, &n);
        CHECK(n == 1 && o[0].kind == NODUS_SPAN_OUT_CLOSE && o[0].code == NODUS_SPAN_CLOSE_MALFORMED,
              "155 bytes (the limit) go to the decoder and are malformed");
        nodus_span_on_message(s, 2, zeros, 156, t0);
        take_all(s, o, 512, &n);
        CHECK(n == 1 && o[0].kind == NODUS_SPAN_OUT_CLOSE && o[0].code == NODUS_SPAN_CLOSE_TOO_BIG,
              "156 bytes are refused TOO_BIG before the decoder");
        nodus_span_free(s);
    }
    return 0;
}

/* ── msgfault (this machine fails while it reads a message) ──────────── */

static int g_fault_sigcount, g_fault_unmarshal, g_fault_validate;

int __real_cmt_bsync_msg_sig_count(const uint8_t *in, size_t len, bool *a, size_t *b, size_t *c);
int __wrap_cmt_bsync_msg_sig_count(const uint8_t *in, size_t len, bool *a, size_t *b, size_t *c);
int __wrap_cmt_bsync_msg_sig_count(const uint8_t *in, size_t len, bool *a, size_t *b, size_t *c) {
    if (g_fault_sigcount) { g_fault_sigcount = 0; return CMT_FAULT; }
    return __real_cmt_bsync_msg_sig_count(in, len, a, b, c);
}
int __real_cmt_bsync_msg_unmarshal(const uint8_t *in, size_t len, cmt_bsync_msg_t *out);
int __wrap_cmt_bsync_msg_unmarshal(const uint8_t *in, size_t len, cmt_bsync_msg_t *out);
int __wrap_cmt_bsync_msg_unmarshal(const uint8_t *in, size_t len, cmt_bsync_msg_t *out) {
    if (g_fault_unmarshal) { g_fault_unmarshal = 0; return CMT_FAULT; }
    return __real_cmt_bsync_msg_unmarshal(in, len, out);
}
int __real_cmt_bsync_validate_msg(const cmt_bsync_msg_t *m, cmt_bsync_msg_err_t *err);
int __wrap_cmt_bsync_validate_msg(const cmt_bsync_msg_t *m, cmt_bsync_msg_err_t *err);
int __wrap_cmt_bsync_validate_msg(const cmt_bsync_msg_t *m, cmt_bsync_msg_err_t *err) {
    if (g_fault_validate) { g_fault_validate = 0; return CMT_FAULT; }
    return __real_cmt_bsync_validate_msg(m, err);
}

/* Block h of the fixture as a block response of `peer`. */
static int send_block(nodus_span_t *s, uint32_t peer, uint64_t h, int64_t now) {
    cmt_bsync_msg_t r;
    uint8_t *b = NULL;
    size_t l = 0;
    cmt_bsync_msg_init(&r);
    r.kind = CMT_BSYNC_MSG_BLOCK_RESPONSE;
    r.has_block = true;
    r.block = FX.blk[h - FX.base];
    r.block_len = FX.len[h - FX.base];
    if (enc_msg(&r, &b, &l) != 0) return -1;
    nodus_span_on_message(s, peer, b, l, now);
    free(b);
    return 0;
}

static int t_msgfault(void) {
    int *flags[3] = { &g_fault_sigcount, &g_fault_unmarshal, &g_fault_validate };
    static const char *const names[3] = { "sig_count", "unmarshal", "validate" };
    const uint64_t high = FX.base + 960, low = FX.base + 950;

    for (int k = 0; k < 3; k++) {
        char dir[512], nm[32];
        nodus_span_t *s = NULL;
        nodus_span_top_t top = top_of(high);
        nodus_span_out_t o[64];
        nodus_span_stats_t st;
        cmt_bsync_msg_t r;
        uint8_t *b = NULL;
        size_t l = 0, n;
        const int64_t t0 = NS(100), tf = t0 + NS(10);

        snprintf(nm, sizeof(nm), "msgfault%d", k);
        CHECK(mk_sub(nm, dir, sizeof(dir)) == 0, "dir");
        CHECK(nodus_span_open(NULL, dir, &top, low, NULL, &s) == NODUS_SPAN_OK, "open");
        CHECK(nodus_span_peer_add(s, 1, t0) == 0, "peer");
        take_all(s, o, 64, &n);
        cmt_bsync_msg_init(&r);
        r.kind = CMT_BSYNC_MSG_STATUS_RESPONSE;
        r.base = 1;
        r.height = (int64_t)fx_hi();
        CHECK(enc_msg(&r, &b, &l) == 0, "status");
        nodus_span_on_message(s, 1, b, l, t0);
        free(b);
        nodus_span_poll(s, t0);                       /* requests, deadline t0 + 15 s */
        take_all(s, o, 64, &n);
        nodus_span_stats(s, &st);
        CHECK(st.in_flight > 0, "requests are out");

        /* at t0 + 10 s the block of the next needed height arrives, and
         * the machine fails reading it */
        cmt_bsync_msg_init(&r);
        r.kind = CMT_BSYNC_MSG_BLOCK_RESPONSE;
        r.has_block = true;
        r.block = FX.blk[high - FX.base];
        r.block_len = FX.len[high - FX.base];
        CHECK(enc_msg(&r, &b, &l) == 0, "block");
        *flags[k] = 1;
        nodus_span_on_message(s, 1, b, l, tf);
        free(b);
        CHECK(*flags[k] == 0, names[k]);               /* the wrap was reached */
        take_all(s, o, 64, &n);
        for (size_t i = 0; i < n; i++)
            CHECK(o[i].kind != NODUS_SPAN_OUT_CLOSE, "no peer is closed for OUR failure");
        nodus_span_stats(s, &st);
        CHECK(st.in_flight == 0, "its open requests are back to \"not asked\"");

        /* the answer to its second request was on the way: dropped */
        CHECK(send_block(s, 1, high - 1, tf) == 0, "late block");
        take_all(s, o, 64, &n);
        CHECK(n == 0, "a late answer closes nobody");

        /* asked again with a new deadline: no time-out at t0 + 16 s (the old
         * deadline was t0 + 15 s), one at the new deadline + 1 s */
        nodus_span_poll(s, tf);
        take_all(s, o, 64, &n);
        CHECK(n > 0 && o[0].kind == NODUS_SPAN_OUT_SEND, "asked again");
        nodus_span_poll(s, t0 + NS(16));
        take_all(s, o, 64, &n);
        for (size_t i = 0; i < n; i++)
            CHECK(o[i].kind != NODUS_SPAN_OUT_CLOSE, "no time-out for a request it did not cause");
        nodus_span_poll(s, tf + NS(16));
        take_all(s, o, 64, &n);
        CHECK(n >= 1 && o[0].kind == NODUS_SPAN_OUT_CLOSE && o[0].code == NODUS_SPAN_CLOSE_TIMEOUT,
              "the new deadline does run out");

        /* no more late answers than there were open requests */
        CHECK(nodus_span_peer_add(s, 2, tf) == 0, "peer 2");
        cmt_bsync_msg_init(&r);
        r.kind = CMT_BSYNC_MSG_STATUS_RESPONSE;
        r.base = 1;
        r.height = (int64_t)fx_hi();
        CHECK(enc_msg(&r, &b, &l) == 0, "status");
        nodus_span_on_message(s, 2, b, l, tf);
        nodus_span_poll(s, tf + NS(16));
        nodus_span_stats(s, &st);
        CHECK(st.in_flight == NODUS_SPAN_PER_PEER, "its requests are out");
        *flags[k] = 1;
        nodus_span_on_message(s, 2, b, l, tf + NS(16));     /* cannot be read */
        free(b);
        take_all(s, o, 64, &n);
        for (uint32_t i = 0; i < NODUS_SPAN_PER_PEER; i++)
            CHECK(send_block(s, 2, high - i, tf + NS(16)) == 0, "late block");
        take_all(s, o, 64, &n);
        CHECK(n == 0, "as many late answers as open requests are dropped");
        CHECK(send_block(s, 2, high, tf + NS(16)) == 0, "one more");
        take_all(s, o, 64, &n);
        CHECK(n == 1 && o[0].kind == NODUS_SPAN_OUT_CLOSE &&
              o[0].code == NODUS_SPAN_CLOSE_UNSOLICITED, "one more is unsolicited");
        nodus_span_free(s);
    }
    return 0;
}

/* ── span files written by hand (non-canonical record, extra record) ─── */

/* Records high … low + 1 of the fixture; the record of `bad_h` gets two
 * bytes after its block (an unknown protobuf field, which the decoder skips
 * and the marshaller does not write); `extra` adds one more whole record for
 * height `low`. */
static int write_span(const char *dir, uint64_t low, uint64_t high, uint64_t bad_h,
                      int extra) {
    char path[600];
    FILE *f;
    int rc = -1;
    span_file(dir, low, high, path, sizeof(path));
    f = fopen(path, "wb");
    if (!f) return -1;
    const uint64_t last_h = extra ? low : low + 1;
    for (uint64_t h = high; h >= last_h; h--) {
        const uint8_t *b = FX.blk[h - FX.base];
        size_t n = FX.len[h - FX.base];
        const size_t add = (h == bad_h) ? 2u : 0u;
        uint8_t pre[12], extra_field[2] = { 0x30, 0x01 };    /* field 6, varint 1 */
        for (int i = 0; i < 8; i++) pre[i] = (uint8_t)(h >> (56 - 8 * i));
        for (int i = 0; i < 4; i++) pre[8 + i] = (uint8_t)((n + add) >> (24 - 8 * i));
        if (fwrite(pre, 1, 12, f) != 12 || fwrite(b, 1, n, f) != n ||
            (add && fwrite(extra_field, 1, 2, f) != 2))
            goto done;
    }
    rc = 0;
done:
    if (fclose(f) != 0) rc = -1;
    return rc;
}

static int t_canon(void) {
    char dir[512], f[600];
    sim_t m;
    nodus_span_stats_t st;
    nodus_spool_t *old = NULL, *fresh = NULL;
    const uint64_t low = FX.base + 1010, high = FX.base + 1030, bad_h = high - 5;
    size_t cut = 0;

    /* (a) a record whose bytes carry an unknown field: the decoder skips it, the
     * marshalled block is the original, so what the check compared is not
     * what is on disk — the record is changed and the file is cut there */
    CHECK(mk_sub("canon", dir, sizeof(dir)) == 0, "dir");
    CHECK(write_span(dir, low, high, bad_h, 0) == 0, "write the file");
    span_file(dir, low, high, f, sizeof(f));
    for (uint64_t h = high; h > bad_h; h--) cut += 12 + FX.len[h - FX.base];
    CHECK(nodus_spool_open(dir, &old) == 0 && nodus_spool_have(old, bad_h) &&
          nodus_spool_have(old, low + 1), "before the check the index sees every record");
    CHECK(sim_open(&m, dir, low, high, NULL) == 0, "open (the resume check)");
    nodus_span_stats(m.s, &st);
    CHECK(nodus_span_state(m.s) == NODUS_SPAN_ACTIVE && st.next_height == bad_h &&
          file_size(f) == (long)cut, "cut AT the record with the unknown field");
    /* the index of before the check is a snapshot: it still believes the cut
     * records exist; an index opened now does not */
    CHECK(nodus_spool_have(old, low + 1), "the old snapshot is stale (documented)");
    CHECK(nodus_spool_open(dir, &fresh) == 0 && nodus_spool_have(fresh, bad_h + 1) &&
          !nodus_spool_have(fresh, bad_h) && !nodus_spool_have(fresh, low + 1),
          "a new index shows the file as the check left it");
    nodus_spool_close(old);
    nodus_spool_close(fresh);
    sim_peer(&m, PB_HONEST);
    sim_attach(&m);
    sim_run(&m, 600);
    CHECK(check_complete(&m, dir, low, high) == 0, "fetched again in its marshalled form");
    sim_free(&m);

    /* (b) more records than high - low: the extra one is a torn tail */
    CHECK(mk_sub("canon2", dir, sizeof(dir)) == 0, "dir");
    CHECK(write_span(dir, low, high, 0, 1) == 0, "write the file with one record too many");
    span_file(dir, low, high, f, sizeof(f));
    {
        nodus_span_info_t info[2];
        CHECK(nodus_spool_open(dir, &old) == 0 && nodus_spool_files(old, info, 2) == 1 &&
              info[0].lowest == low + 1 && !nodus_spool_have(old, low) &&
              nodus_spool_have(old, low + 1), "the index stops at low + 1");
        nodus_spool_close(old);
    }
    {
        long full = 0;
        for (uint64_t h = high; h > low; h--) full += 12 + (long)FX.len[h - FX.base];
        CHECK(sim_open(&m, dir, low, high, NULL) == 0, "open");
        CHECK(nodus_span_state(m.s) == NODUS_SPAN_COMPLETE && file_size(f) == full,
              "complete, and the extra record is cut off");
        sim_free(&m);
    }
    return 0;
}

/* ── listing (readdir fails in the middle) ───────────────────────────── */

static int g_rd_after = -1;

struct dirent *__real_readdir(DIR *d);
struct dirent *__wrap_readdir(DIR *d);
struct dirent *__wrap_readdir(DIR *d) {
    if (g_rd_after == 0) { errno = EIO; return NULL; }
    if (g_rd_after > 0) g_rd_after--;
    return __real_readdir(d);
}

static int t_listing(void) {
    char dir[512], f[600];
    nodus_spool_t *sp = NULL;
    nodus_span_top_t top;
    nodus_span_t *s = NULL;
    const uint64_t a_lo = FX.base + 1040, a_hi = FX.base + 1045, b_hi = FX.base + 1050;

    CHECK(mk_sub("listing", dir, sizeof(dir)) == 0, "dir");
    CHECK(write_span(dir, a_lo, a_hi, 0, 0) == 0 && write_span(dir, a_hi, b_hi, 0, 0) == 0,
          "two span files");
    span_file(dir, a_lo, a_hi, f, sizeof(f));

    g_rd_after = 1;                       /* one entry, then an I/O error */
    CHECK(nodus_spool_open(dir, &sp) == -1 && !sp, "a failing listing is an error, not a shorter list");
    g_rd_after = 1;
    CHECK(nodus_span_gc(dir, (uint64_t)1 << 40) == -1, "gc does not delete on a listing that failed");
    CHECK(file_size(f) > 0, "and nothing was deleted");
    g_rd_after = 1;
    top = top_of(a_hi + 2);
    CHECK(nodus_span_open(NULL, dir, &top, a_lo + 1, NULL, &s) == NODUS_SPAN_ERR_IO && !s,
          "an overlap check over a failed listing is an I/O error, not 'no overlap'");
    g_rd_after = -1;
    CHECK(nodus_spool_open(dir, &sp) == 0 && nodus_spool_files(sp, NULL, 0) == 2,
          "without the failure both files are listed");
    nodus_spool_close(sp);
    return 0;
}

/* ── chain_checks (a hash chain that links but is not one chain) ─────── */

static int t_chain_checks(void) {
    for (int mode = 1; mode <= 2; mode++) {
        char dir[512], nm[32];
        sim_t m;
        nodus_span_stats_t st;
        const uint64_t base = P_LEN, bad_h = base + 3, high = base + 6;
        g_var_h = bad_h;
        g_var_mode = mode;
        CHECK(fx_build(base, 6, 0, 0) == 0, "a chain of 6 blocks");
        g_var_h = 0;
        snprintf(nm, sizeof(nm), "chainchk%d", mode);
        CHECK(mk_sub(nm, dir, sizeof(dir)) == 0, "dir");
        CHECK(sim_open(&m, dir, base, high, NULL) == 0, "open");
        sim_peer(&m, PB_HONEST);
        sim_attach(&m);
        sim_run(&m, 300);
        nodus_span_stats(m.s, &st);
        CHECK(nodus_span_state(m.s) == NODUS_SPAN_ACTIVE && st.next_height == bad_h &&
              st.last_refusal == NODUS_SPAN_V_CHAIN,
              mode == 1 ? "a block of another chain id is refused although the hash links"
                        : "a block as late as its child is refused although the hash links");
        CHECK(m.p[0].closed && m.p[0].close_code == NODUS_SPAN_CLOSE_BAD_BLOCK &&
              m.p[0].close_detail == NODUS_SPAN_V_CHAIN && m.p[0].close_h == bad_h,
              "its peer is closed");
        sim_free(&m);
    }
    return 0;
}

/* ── main ────────────────────────────────────────────────────────────── */

int main(void) {
    const char *tmp = getenv("TMPDIR");
    int rc = 0;
    snprintf(g_dir, sizeof(g_dir), "%s/test_span_fill.XXXXXX",
             tmp && *tmp ? tmp : "/tmp");
    if (!mkdtemp(g_dir)) {
        perror("mkdtemp");
        return 1;
    }
    if (vs_build() != 0 || valset_protos() != 0) {
        fprintf(stderr, "the validator fixture could not be built\n");
        rm_all();
        return 1;
    }
    /* the chain over P + 1 … P + max(MAX, 1100) (the cases use heights up
     * to base + 1100 whatever the epoch length); block 2P + 1 carries the
     * signed commit */
    if (fx_build(P_LEN, MAXB < 1100 ? 1100 : MAXB, 0, 2 * P_LEN) != 0) {
        fprintf(stderr, "the chain fixture could not be built\n");
        rm_all();
        return 1;
    }
    {
        struct { const char *name; int (*fn)(void); } cases[] = {
            {"binding", t_binding}, {"sizes", t_sizes}, {"answers", t_answers},
            {"wrong", t_wrong},     {"restart", t_restart}, {"spool", t_spool},
            {"fault", t_fault},     {"period", t_period},
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            int r = cases[i].fn();
            printf("%-10s %s\n", cases[i].name, r ? "FAIL" : "ok");
            fflush(stdout);
            if (r) { rc = 1; break; }
        }
    }
    if (rc == 0) {
        /* the protocol case is small; the wait case needs its own chain of
         * 5 200 000-byte blocks */
        int r = t_protocol();
        printf("%-10s %s\n", "protocol", r ? "FAIL" : "ok");
        if (r) rc = 1;
        if (!rc) {
            r = t_retention();
            printf("%-10s %s\n", "retention", r ? "FAIL" : "ok");
            if (r) rc = 1;
        }
        {
            /* the cases that need the standard chain, still alive here */
            struct { const char *name; int (*fn)(void); } more[] = {
                {"flood", t_flood},     {"msgfault", t_msgfault},
                {"canon", t_canon},     {"listing", t_listing},
            };
            for (size_t i = 0; !rc && i < sizeof(more) / sizeof(more[0]); i++) {
                r = more[i].fn();
                printf("%-10s %s\n", more[i].name, r ? "FAIL" : "ok");
                fflush(stdout);
                if (r) rc = 1;
            }
        }
        if (!rc) {
            if (fx_build(P_LEN, 24, 5200000u, 0) != 0) {
                fprintf(stderr, "the big-block chain could not be built\n");
                rc = 1;
            } else {
                r = t_wait();
                printf("%-10s %s\n", "wait", r ? "FAIL" : "ok");
                if (r) rc = 1;
            }
        }
        if (!rc) {
            r = t_chain_checks();                 /* builds its own chains */
            printf("%-10s %s\n", "chain_checks", r ? "FAIL" : "ok");
            if (r) rc = 1;
        }
    }
    fx_free();
    free(g_valset);
    free(g_valset_bad);
    rm_all();
    printf("%d checks, %s\n", g_checks, rc ? "FAILED" : "all passed");
    return rc;
}
