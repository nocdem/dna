/**
 * @file test_storage_segment.c
 * @brief Storage reward v1 rev 4 (the ARCHIVE reward), package B2b-2 —
 *        the segment file (nodus_witness_storage_segment.h), the channel
 *        0x73 wire and serving side (nodus_witness_storage_fetch.h), the
 *        holder's must-hold / deletion rule (nodus_witness_storage_
 *        holder.h) and the 0x72 probe answered from a file.
 *
 * Decisions: docs/plans/decisions/2026-10-05-storage-reward-is-for-
 * archive.md, 2026-10-05-archive-reward-bytes-approved.md (bytes doc §6
 * chain, §7 file), 2026-10-05-kurultay-7-archive-reward-summary.md
 * (items 2, 4, 5, 7), 2026-10-03-block-pruning-7-paydays.md.
 *
 * THE FIXTURE (built once): a block store and a v2_blocks table holding a
 * REAL chain over segment k = 1 — block h (h = 1 … 17280) is a small
 * payload (one part; every height ≡ 7 mod 1000 is 70 000+ bytes, two
 * parts), header(h+1) names block h by v2_blocks[h] and its part-set
 * header, v2_blocks[h+1] = cmt_header_hash(header(h+1)); H:(h+1) holds
 * that header, P:h:i the parts, C:17280 a commit whose hash is
 * header(17281).last_commit_hash. 17280 is the consensus constant and is
 * not shrunk. K8a: validators(17280) is a REAL set of four ML-DSA-87 keys
 * (fixed seeds, built as test_cmt_validation.c builds its set); header(
 * 17280).validators_hash is its cmt_validator_set_hash; every validator
 * signs C:17280 over Commit.VoteSignBytes; the state table holds it as a
 * checkpoint ValidatorsInfo row at validatorsKey:17280. A second commit
 * differs only in round = 1: same Commit.Hash (checked when the fixture is
 * built), signatures that do not verify.
 *
 * WHAT EACH CASE PINS DOWN
 *  roundtrip        export from the store → publish → read back: the data
 *                   file header (tag, k, count) and the first record's
 *                   prefix (h, header length, header(2) bytes, part
 *                   count); index size 207 420 with every entry matching
 *                   a re-read of its record; the index tail: commit_off /
 *                   commit_len at C:17280 after its prefix, valset_off =
 *                   commit_off + commit_len + 4, valset_len, the set
 *                   record = vlen ‖ the ValidatorSet proto, ending the
 *                   file; the record's bytes are what LoadValidators(
 *                   17280) → to_proto → marshal yields; marker size 105,
 *                   its tag, k, sizes, flags 0x01 (K8a: signatures always
 *                   verified) and SHA3-512(index); every part read back
 *                   equals the store's raw P:h:i (heights 1, 7, 1007,
 *                   9000, 17280 — single and two-part blocks);
 *                   header(h+1) equals the marshalled meta; the commit
 *                   equals C:17280, the set the expected record; held == 1.
 *  reader_io_fault  a size or read call that fails while a held segment is
 *                   opened (marker, index size, index, data size) answers
 *                   -1, never 0 "not held"; without the failure it is held
 *                   before and after. Linker wraps, no file is changed.
 *  build_open_fault the header read of an existing partial seg-1.dat.tmp
 *                   (header + 200 bytes) fails once (g_io_pread): the build
 *                   open answers -1 and the file keeps its size; without
 *                   the failure it opens. Then the resume scan meets the
 *                   200 bytes and the cut fails once (g_io_trunc): the step
 *                   answers -1, the next one cuts to the data header (break:
 *                   return 1 where scan_cut returns -1). Break of the open:
 *                   in nodus_seg_build_open_src
 *                   turn the `!= 0` of the header read back into an
 *                   `== 0 &&` condition on `fresh = 0` (the failed read then
 *                   makes the file "fresh" and it is cut to zero) → the size
 *                   check fails. Leaves a directory under the test root
 *                   (removed with it). Falsely: if the wrap is not hit first
 *                   (the case checks g_io_pread reached 0).
 *  win_fixture      NOT a check: the producer of the Windows reader test's
 *                   fixture (nodus/tests/test_seg_file_win.c, package
 *                   P-B4). Only with NODUS_SEG_WIN_FIXTURE=<dir>: copies
 *                   roundtrip's seg-1.{dat,idx,ok} into <dir> and writes
 *                   <dir>/expected.bin from the fixture STORE (headers,
 *                   raw parts of h = 1, 7, P/2, P; C:P; the set record).
 *                   Unset (ctest): writes nothing, prints so, passes —
 *                   it proves nothing either way.
 *  hash_src        the build's hash source (design 2026-10-19-windows-
 *                   light-storage §3 B1): a source that is NOT the ledger
 *                   (the fixture's in-memory hash array G.v2, the same
 *                   hashes v2_blocks holds) and the explicit
 *                   nodus_seg_hash_src_ledger source each export segment
 *                   1 into .dat / .idx / .ok byte-identical to the
 *                   nodus_seg_build_open export; NULL source / NULL
 *                   hash_at / NULL ledger refused; a wrong hash at height
 *                   2 refuses header(2) with V_HEADER_HASH, at height 1
 *                   with V_BLOCK_ID — the same verdict a tampered
 *                   v2_blocks row gives, nothing written; "absent" (1)
 *                   gives V_NO_LEDGER exactly as a deleted v2_blocks row,
 *                   "fault" (-1) V_FAULT exactly as v2_blocks being
 *                   unreadable (the table renamed away); on the resume
 *                   scan of a partial file (heights 1 … 3) an absent or
 *                   faulting hash at 2 — array or ledger — returns -1
 *                   and leaves the file uncut; the honest source then
 *                   resumes at height 4. The ledger rows / table are
 *                   restored before each check.
 *  hashlist_build  (storage package 5; replaces the case light_hashlist of
 *                   the removed storage/nodus_light_hashlist.*, whose
 *                   backward header pass the table-6 answer made
 *                   unnecessary) T8 "the right one builds a file": the P
 *                   hashes of segment 1 as ONE answer (64 × P bytes,
 *                   G.v2[1 … P]) against the proven Root(1)
 *                   (dna_v2_segment_root), the hash of height P+1 from
 *                   the downloader; a list with one hash changed is
 *                   refused (NODUS_HL_ROOT); the accepted list is the
 *                   build's hash source and every piece, fetched through
 *                   the portable client (storage/nodus_seg_fetch.h) from
 *                   the serving side's own answers over the fixture
 *                   store, publishes .dat / .idx / .ok byte-identical to
 *                   the full node's export, in exactly one request per
 *                   part + the set + the commit. Break: in
 *                   nodus_seg_hashlist_src answer height last + 1 from
 *                   row 0 → the build refuses header(P) (V_HEADER_HASH)
 *                   and the fetch never completes (bounded: the case
 *                   fails). Leaves a directory under the test root.
 *                   Falsely: a hash source that returns G.v2 for ANY
 *                   height (this one answers 1 for heights outside).
 *  file_check      (storage package 5, T7, plan 5.4 last paragraph) a file
 *                   already on disk. The decision (nodus_seg_file_use):
 *                   recorded with this Root(k) → used; otherwise checked.
 *                   (1) a good COPIED file: nodus_seg_open_checked takes
 *                   it out of the published state (it is not held during
 *                   the check), the resume scan verifies every record, the
 *                   client reports COMPLETE with NOT ONE request sent, it
 *                   is published again byte for byte. (2) a byte of the
 *                   record of height P − 10 damaged while the marker says
 *                   held: the scan stops AT that height, the file is cut
 *                   exactly there, only the rest (11 heights, the set, the
 *                   commit) is fetched — none below the damage — and the
 *                   result equals the original. (3) a crash at each step
 *                   of taking it out of the published state (the file
 *                   layer's n-th unlink or rename fails without effect,
 *                   n = 1 … all of them): afterwards the segment is
 *                   either still held with its files untouched or not
 *                   held, and a restart checks it again and publishes the
 *                   same bytes; also a crash after the move back. Break:
 *                   in nodus_seg_unpublish skip the marker's unlink → the
 *                   segment stays held during the check (check 1). Leaves
 *                   directories under the test root (removed with it).
 *                   Falsely: a good file passing because the scan was
 *                   skipped (check 1 needs `build_next == 1` AFTER the
 *                   scan and the damaged copy shows the scan runs).
 *  completeness    nothing is written for a piece that fails: a tampered
 *                   part (V_PROOF), a part with another index, a header
 *                   of another height / another chain position; K8a: the
 *                   set comes BEFORE the commit (a commit without it is
 *                   V_ORDER); a set with a changed power or two members
 *                   swapped (V_COMMIT_VALSET: another root than
 *                   header(17280).validators_hash), a key byte changed
 *                   (V_VALSET_DECODE: the address no longer matches),
 *                   truncated, empty or past NODUS_SEG_VALSET_MAX — all
 *                   refused, nothing written; the honest set is held, not
 *                   written; a commit with a flipped signature byte
 *                   (V_COMMIT_HASH); the round-1 commit — hash, height and
 *                   block_id all match, the SIGNATURES refuse it
 *                   (V_COMMIT_SIGS, the gap K8 left open); the honest
 *                   commit writes the commit and set records together;
 *                   finish refuses an incomplete build; a marker with
 *                   flags 0 or an unknown bit is not held, 0x01 again is;
 *                   a .dat without a valid marker is not held and goes
 *                   back to the resume scan, which re-verifies the commit
 *                   and set records from the file (complete at once); a
 *                   marker whose index hash does not match is not held.
 *  fetch_wire       the 0x73 request bytes at their offsets, rq = SHA3-512
 *                   of the 37-byte body; every malformed request refused
 *                   (short, long, kind, tag, padding, k 0, h outside k,
 *                   commit not at k·P, cont 2); K8a: the set selector
 *                   0xFFFFFFFE only at k·P, at offset 33 on the wire, and
 *                   no other selector above the part cap; an answer's
 *                   refusal is exactly kind ‖ rq ‖ code; an OK answer
 *                   decodes only within its bounds, without a trailing
 *                   byte; the shape rule (header iff cont 0, commit has
 *                   no proof, a part has one, the set: a body of 1 …
 *                   NODUS_SEG_VALSET_MAX and no proof). (The per-requester
 *                   byte budget is gone — K6a.)
 *  fetch_e2e        a whole segment FETCHED piece by piece from a held
 *                   file (answers encoded, decoded, shape-checked, every
 *                   piece verified by the build) is byte-identical to the
 *                   export — 17 280 + 18 part requests, the set, the
 *                   commit; the store and the file give the same answer
 *                   (parts, the commit, the set); the set piece's body is
 *                   exactly the set record; a state store without
 *                   validators(17280) does not answer the set, the held
 *                   file does; a corrupted answer (a proof byte; a key
 *                   byte of the set) is refused before it is written.
 *  resume           a partial build closed mid-block with a torn tail is
 *                   reopened, re-verified, cut to the last complete
 *                   record and finished — byte-identical to the export; a
 *                   partial file whose record on disk was tampered is cut
 *                   AT that record. K8a: a torn set record and a set
 *                   record tampered on disk are both cut at the START of
 *                   the commit record (the set is needed again), re-added
 *                   and finished byte-identical; with validators(17280)
 *                   removed from the state store the export stops at the
 *                   set (-1, V_OK), the set and then the commit are
 *                   fetched from the held file and the file publishes
 *                   byte-identical; bytes after a good commit + set pair
 *                   are cut and the build is complete.
 *  serve_refusals   nodus_witness_stfetch_serve: no epoch yet, no frozen
 *                   set, requester not in the set, in the set but no
 *                   registry row, EXITING, segment not published, nothing
 *                   held; then the file is asked about only when the ledger
 *                   has a row at its last height: none is a FAULT, this
 *                   chain's block gives OK from the held file, another
 *                   chain's block NOT_HELD; a piece the block store has is
 *                   served with the other chain's row and with no row at
 *                   that height (the file is not asked about). Break: in
 *                   nodus_witness_stfetch_serve call answer_build with
 *                   `seg_dir` instead of NULL (the other chain's file is
 *                   served).
 *  overlap_delete   must-hold over a displaced holder: held at H (holder),
 *                   still held at H+E (the overlap epoch, still probed),
 *                   deleted at H+2E; the deletion removes only published
 *                   segments (a file of an unpublished k stays); nothing
 *                   is deleted while storage_set(H) is absent.
 *  probe_serve_file nodus_witness_stprobe_serve (step 5) with NO block store,
 *                   this node a member of storage_set(H) that segment 1 is
 *                   assigned to at H, the requester seated in snapshot(H)
 *                   (written through nodus_witness_vset_insert), the segment
 *                   directory found through w->data_path and
 *                   w->config.segment_dir (nodus_witness_sthold_dir): the
 *                   ledger's row of segment 1's last height is this chain's
 *                   block → OK, and the samples pass the check the reporter
 *                   makes (the case near "the reporter's chain accepts it" of
 *                   probe_from_file); that row names another block (another
 *                   chain) → NOT_HELD; no row → FAULT; a refusal writes no
 *                   length. Epoch length 720 only (the fixture's).
 *                   Break: in nodus_witness_stprobe_serve (reporter.c) read the
 *                   file without asking nodus_witness_sthold_held (take
 *                   `held` as 1): the other chain's file answers OK and the
 *                   missing row answers OK. Falsely: the segment is assigned
 *                   through the legacy walk (no chain_config table, so
 *                   generation 6 is off); the generation-6 rows are not read
 *                   here.
 *  probe_from_file  LAST (it prunes the fixture): the 0x72 answer built
 *                   from the block store; the sampled blocks deleted from
 *                   the store (pruned) → the store says NOT_HELD and the
 *                   segment file answers with the SAME bytes, which the
 *                   reporter's chain accepts against v2_blocks.
 *
 * WHAT IT DOES NOT COVER (how it can lie): the validator set is four
 * validators with one block's commit — a set changing across the segment
 * and a set at the 128 cap are not built; a set ROW that is not a
 * checkpoint (LoadValidators' walk back to the last checkpoint) is not
 * exercised, only a checkpoint row; the 4004 transport (0x73 on a live
 * host, peer rotation, timeouts), the holder's tick (its export → fetch
 * switch, its rotate on a refused set) run only on a live node (no harness
 * scenario in this package); the retain_blocks warning that used to sit
 * here is gone — the role-based prune guard (nodus_witness_role_prune.c)
 * replaced it;
 * nodus_witness_sthold_on_msg itself (the serving side's message entry)
 * is not driven here. hash_src: a source whose answer at one height
 * changes between two calls is not exercised (the contract forbids it,
 * nothing enforces it). hashlist_build / file_check: the peer is the
 * serving side's own answer builder, called in the same thread (no 4004
 * transport, no time-out); a crash is the file layer failing at the n-th
 * unlink or rename without effect, not a process death.
 *
 * Requirements: a default build; no environment (NODUS_SEG_WIN_FIXTURE is
 * optional, win_fixture above — it leaves its <dir> behind). Writes under a fresh
 * mkdtemp directory in $TMPDIR (or /tmp) and removes it at the end; the
 * databases are in memory. Run time: the fixture builds 17 280 blocks.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_cmt_store.h"
#include "witness/nodus_witness_storage_segment.h"
#include "witness/nodus_witness_storage_fetch.h"
#include "witness/nodus_witness_storage_holder.h"
#include "witness/nodus_witness_storage_probe.h"
#include "witness/nodus_witness_storage_reporter.h"
#include "witness/nodus_witness_v2_storage.h"
#include "witness/nodus_witness_host.h"
#include "witness/nodus_witness_vset.h"
#include "crypto/nodus_identity.h"
#include "dnac/vset_wire.h"
#include "storage/nodus_seg_fetch.h"
#include "storage/nodus_fs.h"

#include "dnac/dnac.h"
#include "dnac/cmt_block.h"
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
#include <fcntl.h>
#include <inttypes.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, \
                (msg)); \
        return 1; \
    } \
    g_checks++; \
} while (0)

static int g_checks = 0;

#define E_LEN  ((uint64_t)DNAC_EPOCH_LENGTH)
#define P_LEN  ((uint64_t)DNA_V2_SEGMENT_BLOCKS)

static const uint8_t CHAIN[32] = {
    0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1,
    0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1,
    0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1,
    0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1 };

static void fill(uint8_t *p, size_t n, uint8_t seed) {
    for (size_t i = 0; i < n; i++) p[i] = (uint8_t)(seed + i * 13u);
}
static uint64_t be64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}
static uint32_t be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

/* ── temp directories ────────────────────────────────────────────────── */

static char g_root[512];

static void rm_tree(const char *path) {
    DIR *d = opendir(path);
    if (d) {
        struct dirent *e;
        while ((e = readdir(d)) != NULL) {
            if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
                continue;
            char p[1024];
            snprintf(p, sizeof(p), "%s/%s", path, e->d_name);
            struct stat st;
            if (lstat(p, &st) == 0 && S_ISDIR(st.st_mode)) rm_tree(p);
            else unlink(p);
        }
        closedir(d);
    }
    rmdir(path);
}

static int mk_sub(const char *name, char *out, size_t cap) {
    int n = snprintf(out, cap, "%s/%s", g_root, name);
    if (n < 0 || (size_t)n >= cap) return -1;
    return mkdir(out, 0700) == 0 ? 0 : -1;
}

/* Whole file into a malloc'd buffer. */
static uint8_t *slurp(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *b = n > 0 ? malloc((size_t)n) : NULL;
    if (b && fread(b, 1, (size_t)n, f) != (size_t)n) { free(b); b = NULL; }
    fclose(f);
    if (b) *len = (size_t)n;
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

static int file_exists(const char *p) {
    struct stat st;
    return stat(p, &st) == 0;
}

/* ══ the fixture ═══════════════════════════════════════════════════════ */

typedef struct {
    sqlite3           *db;          /* cmt tables + v2_blocks            */
    nodus_cmt_store_t  store;
    uint8_t          (*v2)[64];     /* v2[h], h = 0 … P+1                 */
    uint8_t           *commit;      /* C:P, signed by validators(P)       */
    size_t             commit_len;
    uint8_t           *commit_r1;   /* the same commit with round 1: same
                                     * Commit.Hash, signatures invalid    */
    size_t             commit_r1_len;
    uint8_t           *valset;      /* validators(P) as the set record
                                     * expects it (to_proto + marshal)    */
    size_t             valset_len;
    uint8_t           *vinfo;       /* the state row validatorsKey:P      */
    size_t             vinfo_len;
    char               export_dir[512];   /* the published export        */
} sfx_t;

static sfx_t G;

/* ── validators(17280): a real set that signs the terminal commit ──────
 * Built as test_cmt_validation.c builds its set: four ML-DSA-87 keys from
 * fixed seeds (qgp_dsa87_keypair_derand), cmt_validator_new,
 * cmt_validator_set_new (which SORTS by power), then which key sits at
 * which index of the sorted set, by matching addresses. */

#define NVALS 4

static uint8_t             g_pk[NVALS][QGP_DSA87_PUBLICKEYBYTES];
static uint8_t             g_sk[NVALS][QGP_DSA87_SECRETKEYBYTES];
static cmt_validator_t     g_vstore[NVALS];
static cmt_validator_set_t g_vs;
static int                 g_key_of[NVALS];

static int vs_build(void) {
    static const int64_t power[NVALS] = { 10, 20, 30, 40 };
    cmt_validator_t *list = calloc(NVALS, sizeof(*list));
    cmt_valset_scratch_t *scratch = malloc(sizeof(*scratch));
    int ret = -1;
    if (!list || !scratch) goto done;
    for (int i = 0; i < NVALS; i++) {
        uint8_t seed[32];
        cmt_pb_public_key_t pk;
        memset(seed, 0x51 + i, sizeof(seed));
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
    ret = 0;
done:
    free(scratch);
    free(list);
    return ret;
}

/* cmt_validator_set_hash of a set — header(17280).validators_hash. */
static int vs_hash(const cmt_validator_set_t *vs, uint8_t out[64]) {
    const size_t n = vs->validators_len;
    uint8_t *scratch = malloc(n * CMT_VALIDATOR_BYTES_MAX);
    cmt_merkle_item_t *items = calloc(n, sizeof(*items));
    int ok = scratch && items &&
             cmt_validator_set_hash(vs, scratch, n * CMT_VALIDATOR_BYTES_MAX,
                                    items, n, out) == CMT_OK;
    free(items);
    free(scratch);
    return ok ? 0 : -1;
}

/* A ValidatorSet proto (`pb` with CMT_VALSET_MAX slots of storage). */
static cmt_pb_validator_set_t *pbvs_new(void) {
    cmt_pb_validator_set_t *pb = calloc(1, sizeof(*pb));
    cmt_pb_validator_t *pv = calloc(CMT_VALSET_MAX, sizeof(*pv));
    if (!pb || !pv) { free(pv); free(pb); return NULL; }
    pb->validators = pv;
    pb->validators_cap = CMT_VALSET_MAX;
    return pb;
}
static void pbvs_free(cmt_pb_validator_set_t *pb) {
    if (pb) free(pb->validators);
    free(pb);
}

static int v2_put(sqlite3 *db, uint64_t h, const uint8_t id[64]) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "INSERT INTO v2_blocks (global_height, "
                           "block_id) VALUES (?1, ?2)", -1, &st, NULL)
            != SQLITE_OK)
        return -1;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)h);
    sqlite3_bind_blob(st, 2, id, 64, SQLITE_TRANSIENT);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    return rc == SQLITE_DONE ? 0 : -1;
}

static void hdr_fill(uint64_t hp1, const uint8_t prev[64],
                     const cmt_part_set_header_t *psh, cmt_pb_header_t *hd) {
    cmt_pb_header_init(hd);
    hd->version.block = CMT_BLOCK_PROTOCOL;
    memcpy(hd->chain_id, CHAIN, 32);
    hd->chain_id_len = 32;
    hd->height = (int64_t)hp1;
    hd->time.seconds = 1700000000 + (int64_t)hp1;
    hd->time.nanos = 0;
    memcpy(hd->last_block_id.hash, prev, 64);
    hd->last_block_id.hash_len = 64;
    hd->last_block_id.part_set_header = *psh;
    fill(hd->last_commit_hash, 64, 1);      hd->last_commit_hash_len = 64;
    fill(hd->data_hash, 64, 2);             hd->data_hash_len = 64;
    fill(hd->validators_hash, 64, 3);       hd->validators_hash_len = 64;
    fill(hd->next_validators_hash, 64, 4);  hd->next_validators_hash_len = 64;
    fill(hd->consensus_hash, 64, 5);        hd->consensus_hash_len = 64;
    fill(hd->app_hash, 64, 6);              hd->app_hash_len = 64;
    fill(hd->last_results_hash, 64, 7);     hd->last_results_hash_len = 64;
    fill(hd->evidence_hash, 64, 8);         hd->evidence_hash_len = 64;
    fill(hd->proposer_address, 32, 9);      hd->proposer_address_len = 32;
}

/* The commit of P naming block_id {v2[P], psh}, every validator of g_vs
 * signing over Commit.VoteSignBytes(CHAIN, i) (validation.go's bytes, as
 * test_cmt_validation.c signs them) — into G.commit; and the same commit
 * with round 1 into G.commit_r1: Commit.Hash covers the signatures only,
 * so its hash is the same (checked here), but the sign bytes include the
 * round, so cmt_verify_commit refuses it. */
static int commit_build(const uint8_t bh[64], const cmt_part_set_header_t *psh,
                        uint8_t chash[64]) {
    cmt_pb_commit_t c;
    cmt_pb_commit_sig_t *sigs = calloc(NVALS, sizeof(*sigs));
    if (!sigs) return -1;
    cmt_pb_commit_init(&c);
    c.height = (int64_t)P_LEN;
    c.round = 0;
    memcpy(c.block_id.hash, bh, 64);
    c.block_id.hash_len = 64;
    c.block_id.part_set_header = *psh;
    c.signatures = sigs;
    c.signatures_cap = NVALS;
    c.signatures_len = NVALS;
    for (int i = 0; i < NVALS; i++) {
        cmt_pb_commit_sig_init(&sigs[i]);
        sigs[i].block_id_flag = CMT_BLOCK_ID_FLAG_COMMIT;
        memcpy(sigs[i].validator_address, g_vs.validators[i].address, 32);
        sigs[i].validator_address_len = 32;
        sigs[i].timestamp.seconds = 1700000000 + (int64_t)P_LEN;
        sigs[i].timestamp.nanos = i;
    }
    int ret = -1;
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
    if (cmt_pb_commit_marshal(&c, G.commit, NODUS_SEG_COMMIT_MAX,
                              &G.commit_len) != CMT_OK ||
        cmt_commit_hash(&c, chash) != CMT_OK)
        goto done;
    {
        uint8_t h1[64];
        c.round = 1;
        if (cmt_pb_commit_marshal(&c, G.commit_r1, NODUS_SEG_COMMIT_MAX,
                                  &G.commit_r1_len) != CMT_OK ||
            cmt_commit_hash(&c, h1) != CMT_OK ||
            memcmp(h1, chash, 64) != 0 ||
            (G.commit_r1_len == G.commit_len &&
             memcmp(G.commit_r1, G.commit, G.commit_len) == 0))
            goto done;                  /* the premise of the round test */
    }
    ret = 0;
done:
    free(sigs);
    return ret;
}

/* validators(P) into the STATE table as the cmt state store keeps it
 * (a checkpoint ValidatorsInfo row, nodus_witness_cmt_store.c
 * save_validators_info), and the set record's expected bytes. */
static int vs_store(void) {
    char key[NODUS_CMT_STORE_KEY_MAX];
    cmt_pb_validators_info_t *vi = calloc(1, sizeof(*vi));
    cmt_pb_validator_set_t *pb = pbvs_new();
    cmt_pb_validator_t *pv = calloc(CMT_VALSET_MAX, sizeof(*pv));
    int ret = -1;
    if (!vi || !pb || !pv) goto done;
    vi->validator_set.validators = pv;
    vi->validator_set.validators_cap = CMT_VALSET_MAX;
    cmt_pb_store_validators_info_init(vi);
    vi->last_height_changed = (int64_t)P_LEN;
    if (cmt_validator_set_to_proto(&g_vs, &vi->validator_set) != CMT_OK)
        goto done;
    vi->has_validator_set = true;
    if (cmt_pb_store_validators_info_marshal(vi, G.vinfo, 65536,
                                             &G.vinfo_len) != CMT_OK)
        goto done;
    snprintf(key, sizeof(key), "validatorsKey:%" PRId64, (int64_t)P_LEN);
    if (nodus_cmt_store_set(&G.store, true, key, G.vinfo, G.vinfo_len)
            != CMT_OK)
        goto done;
    if (cmt_validator_set_to_proto(&g_vs, pb) != CMT_OK ||
        cmt_pb_validator_set_marshal(pb, G.valset, NODUS_SEG_VALSET_MAX,
                                     &G.valset_len) != CMT_OK)
        goto done;
    ret = 0;
done:
    free(pv);
    pbvs_free(pb);
    free(vi);
    return ret;
}

/* Remove / restore validatorsKey:P (a state store that pruned it). */
static int vs_state(bool present) {
    char key[NODUS_CMT_STORE_KEY_MAX];
    snprintf(key, sizeof(key), "validatorsKey:%" PRId64, (int64_t)P_LEN);
    if (present)
        return nodus_cmt_store_set(&G.store, true, key, G.vinfo,
                                   G.vinfo_len) == CMT_OK ? 0 : -1;
    return nodus_cmt_store_delete(&G.store, true, key) == CMT_OK ? 0 : -1;
}

static int fx_build(void) {
    memset(&G, 0, sizeof(G));
    if (sqlite3_open(":memory:", &G.db) != SQLITE_OK) return -1;
    if (sqlite3_exec(G.db,
            "CREATE TABLE cmt_blockstore (key BLOB PRIMARY KEY, "
            "value BLOB NOT NULL);"
            "CREATE TABLE cmt_state (key BLOB PRIMARY KEY, "
            "value BLOB NOT NULL);"
            "CREATE TABLE v2_blocks (global_height INTEGER PRIMARY KEY, "
            "block_id BLOB NOT NULL);", NULL, NULL, NULL) != SQLITE_OK)
        return -1;
    if (nodus_cmt_store_init(&G.store, G.db, false) != CMT_OK) return -1;
    G.v2 = calloc(P_LEN + 2, 64);
    G.commit = malloc(NODUS_SEG_COMMIT_MAX);
    G.commit_r1 = malloc(NODUS_SEG_COMMIT_MAX);
    G.valset = malloc(NODUS_SEG_VALSET_MAX);
    G.vinfo = malloc(65536);
    uint8_t *data = malloc(70100);
    cmt_part_t *parts = calloc(4, sizeof(*parts));
    cmt_pb_header_t *hd = calloc(1, sizeof(*hd));
    cmt_pb_block_meta_t *bm = calloc(1, sizeof(*bm));
    uint8_t *buf = malloc(90000);
    uint8_t vhash[64];
    int ret = -1;
    char key[NODUS_CMT_STORE_KEY_MAX];
    if (!G.v2 || !G.commit || !G.commit_r1 || !G.valset || !G.vinfo ||
        !data || !parts || !hd || !bm || !buf)
        goto done;
    if (vs_build() != 0 || vs_hash(&g_vs, vhash) != 0) goto done;
    if (sqlite3_exec(G.db, "BEGIN", NULL, NULL, NULL) != SQLITE_OK) goto done;
    {
        const char seed[] = "segment-fixture-block-0";
        if (qgp_sha3_512((const uint8_t *)seed, sizeof(seed), G.v2[1]) != 0 ||
            v2_put(G.db, 1, G.v2[1]) != 0)
            goto done;
    }
    for (uint64_t h = 1; h <= P_LEN; h++) {
        const size_t len = (h % 1000u == 7u) ? 70000u + (size_t)(h % 13u)
                                             : 120u + (size_t)(h % 50u);
        for (size_t j = 0; j < len; j++)
            data[j] = (uint8_t)(h * 31u + j * 7u);
        cmt_part_set_t ps;
        cmt_part_set_header_t psh;
        if (cmt_new_part_set_from_data(data, len, CMT_BLOCK_PART_SIZE_BYTES,
                                       parts, 4, &ps) != CMT_OK ||
            cmt_part_set_header(&ps, &psh) != CMT_OK)
            goto done;
        for (uint32_t i = 0; i < ps.total; i++) {
            size_t n = 0;
            if (cmt_pb_part_marshal(&parts[i], buf, 90000, &n) != CMT_OK)
                goto done;
            snprintf(key, sizeof(key), "P:%" PRId64 ":%d", (int64_t)h, (int)i);
            if (nodus_cmt_store_set(&G.store, false, key, buf, n) != CMT_OK)
                goto done;
        }
        hdr_fill(h + 1, G.v2[h], &psh, hd);
        if (h + 1 == P_LEN)             /* header(P) names validators(P) */
            memcpy(hd->validators_hash, vhash, 64);
        if (h == P_LEN) {
            uint8_t ch[64];
            if (commit_build(G.v2[h], &psh, ch) != 0) goto done;
            memcpy(hd->last_commit_hash, ch, 64);
            snprintf(key, sizeof(key), "C:%" PRId64, (int64_t)h);
            if (nodus_cmt_store_set(&G.store, false, key, G.commit,
                                    G.commit_len) != CMT_OK)
                goto done;
        }
        if (cmt_header_hash(hd, G.v2[h + 1]) != CMT_OK ||
            v2_put(G.db, h + 1, G.v2[h + 1]) != 0)
            goto done;
        size_t n = 0;
        cmt_pb_store_block_meta_init(bm);
        memcpy(bm->block_id.hash, G.v2[h + 1], 64);
        bm->block_id.hash_len = 64;
        bm->block_id.part_set_header.total = 1;
        fill(bm->block_id.part_set_header.hash, 64, 0x77);
        bm->block_id.part_set_header.hash_len = 64;
        bm->header = *hd;
        bm->block_size = 1000;
        if (cmt_pb_store_block_meta_marshal(bm, buf, 90000, &n) != CMT_OK)
            goto done;
        snprintf(key, sizeof(key), "H:%" PRId64, (int64_t)(h + 1));
        if (nodus_cmt_store_set(&G.store, false, key, buf, n) != CMT_OK)
            goto done;
    }
    if (vs_store() != 0) goto done;
    if (sqlite3_exec(G.db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK) goto done;
    /* the store's Base / Height (store.go:57-58) as a node holding the
     * whole range would have them */
    G.store.base = 1;
    G.store.height = (int64_t)P_LEN + 1;
    ret = 0;
done:
    free(buf);
    free(bm);
    free(hd);
    free(parts);
    free(data);
    return ret;
}

/* Export segment 1 from the fixture store into `dir`, finish. */
static int export_all(const char *dir) {
    nodus_seg_build_t *b = NULL;
    if (nodus_seg_build_open(dir, 1, G.db, &b) != 0) return -1;
    while (nodus_seg_build_resume_step(b, 4096) == 0) { }
    for (;;) {
        int rc = nodus_seg_export_step(b, &G.store, 4096, NULL);
        if (rc == 1) break;
        if (rc < 0) { nodus_seg_build_free(b); return -1; }
    }
    return nodus_seg_build_finish(b);
}

static int raw_get(const char *key, uint8_t *out, size_t cap, size_t *len) {
    const uint8_t *v = NULL;
    size_t n = 0;
    if (nodus_cmt_store_get(&G.store, false, key, &v, &n) != CMT_OK ||
        n == 0 || n > cap)
        return -1;
    memcpy(out, v, n);
    *len = n;
    return 0;
}

/* ══ roundtrip ═════════════════════════════════════════════════════════ */

static int t_roundtrip(void) {
    char p[NODUS_SEG_PATH_MAX];
    CHECK(mk_sub("export", G.export_dir, sizeof(G.export_dir)) == 0, "dir");
    CHECK(nodus_seg_held(G.export_dir, 1) == 0, "nothing held before");
    CHECK(nodus_seg_store_has(&G.store, 1), "the store has segment 1");
    CHECK(!nodus_seg_store_has(&G.store, 2), "but not segment 2");
    CHECK(export_all(G.export_dir) == 0, "export + publish");
    CHECK(nodus_seg_held(G.export_dir, 1) == 1, "held after publish");
    CHECK(nodus_seg_path(G.export_dir, 1, NODUS_SEG_F_DAT_TMP, p,
                         sizeof(p)) == 0 && !file_exists(p),
          "no temporary left");

    /* the data file: header and the first record's prefix */
    size_t dl = 0, il = 0, ml = 0;
    CHECK(nodus_seg_path(G.export_dir, 1, NODUS_SEG_F_DAT, p, sizeof(p)) == 0,
          "path");
    uint8_t *dat = slurp(p, &dl);
    CHECK(dat && dl > NODUS_SEG_DATA_HDR_LEN, "data file");
    {
        static const uint8_t tag[16] = { 'N', 'D', 'S', '.', 'S', 'E', 'G',
                                         'F', 'I', 'L', 'E', '.', 'v', '1',
                                         0, 0 };
        CHECK(memcmp(dat, tag, 16) == 0, "data tag NDS.SEGFILE.v1 padded");
    }
    CHECK(be64(dat + 16) == 1 && be32(dat + 24) == 17280u, "k, count");
    const uint8_t *r0 = dat + NODUS_SEG_DATA_HDR_LEN;
    CHECK(be64(r0) == 1, "record 0 is height 1");
    const uint32_t hl0 = be32(r0 + 8);
    {
        nodus_cmt_block_meta_t *m = malloc(sizeof(*m));
        uint8_t hb[NODUS_SEG_HEADER_MAX];
        size_t n = 0;
        bool found = false;
        CHECK(m && nodus_cmt_bs_load_block_meta(&G.store, 2, m, &found) ==
                       CMT_OK && found, "meta 2");
        CHECK(cmt_pb_header_marshal(&m->header, hb, sizeof(hb), &n) == CMT_OK,
              "marshal header(2)");
        CHECK(n == hl0 && memcmp(r0 + 12, hb, n) == 0,
              "record 0 carries header(2), the successor header");
        CHECK(be32(r0 + 12 + hl0) == 1, "height 1 has one part");
        free(m);
    }

    /* the index */
    CHECK(nodus_seg_path(G.export_dir, 1, NODUS_SEG_F_IDX, p, sizeof(p)) == 0,
          "path");
    uint8_t *idx = slurp(p, &il);
    CHECK(idx && il == NODUS_SEG_INDEX_LEN && il == 207420u, "index size");
    CHECK(be64(idx + 16) == 1 && be32(idx + 24) == 17280u, "index k, count");
    CHECK(be64(idx + 28) == NODUS_SEG_DATA_HDR_LEN && be32(idx + 36) == 1,
          "entry 0: offset of record 0, one part");
    {
        /* commit_off u64 ‖ commit_len u32 ‖ valset_off u64 ‖ valset_len
         * u32 ‖ data_size u64 */
        const uint8_t *t = idx + 28 + 17280u * 12u;
        CHECK(be64(t + 24) == dl, "index data_size");
        CHECK(be32(t + 8) == G.commit_len &&
              be32(dat + be64(t) - 4) == G.commit_len &&
              memcmp(dat + be64(t), G.commit, G.commit_len) == 0,
              "commit offset / length point at C:17280, after its prefix");
        CHECK(be64(t + 12) == be64(t) + G.commit_len + 4u,
              "the set record follows the commit record");
        CHECK(be32(t + 20) == G.valset_len &&
              be32(dat + be64(t + 12) - 4) == G.valset_len &&
              memcmp(dat + be64(t + 12), G.valset, G.valset_len) == 0,
              "the set record is vlen ‖ validators(17280) as a ValidatorSet "
              "proto");
        CHECK(be64(t + 12) + G.valset_len == dl,
              "the set record ends the data file");
    }
    {
        /* the set record's bytes are what the state store yields */
        uint8_t *vb = malloc(NODUS_SEG_VALSET_MAX);
        size_t vl = 0;
        CHECK(vb && nodus_seg_valset_from_store(&G.store, P_LEN, vb,
                                                NODUS_SEG_VALSET_MAX, &vl)
                        == 0 && vl == G.valset_len &&
              memcmp(vb, G.valset, vl) == 0,
              "LoadValidators(17280) → to_proto → marshal");
        CHECK(nodus_seg_valset_from_store(&G.store, P_LEN - 1, vb,
                                          NODUS_SEG_VALSET_MAX, &vl) == 1,
              "no row at 17279: absent");
        CHECK(G.valset_len <= (NVALS + 1u) * NODUS_SEG_VALIDATOR_PB_MAX + 11u,
              "a 4-validator set is within the per-validator bound the "
              "NODUS_SEG_VALSET_MAX derivation uses");
        free(vb);
    }
    for (uint64_t h = 1; h <= P_LEN; h += 997) {
        const uint8_t *e = idx + 28 + (h - 1) * 12;
        CHECK(be64(dat + be64(e)) == h, "every sampled entry points at its "
              "record");
    }

    /* the marker */
    CHECK(nodus_seg_path(G.export_dir, 1, NODUS_SEG_F_OK, p, sizeof(p)) == 0,
          "path");
    uint8_t *mk = slurp(p, &ml);
    CHECK(mk && ml == 105u, "marker size");
    {
        static const uint8_t tag[16] = { 'N', 'D', 'S', '.', 'S', 'E', 'G',
                                         'D', 'O', 'N', 'E', '.', 'v', '1',
                                         0, 0 };
        uint8_t hx[64];
        CHECK(memcmp(mk, tag, 16) == 0, "marker tag");
        CHECK(be64(mk + 16) == 1 && be64(mk + 24) == dl &&
              be64(mk + 32) == il, "marker k / sizes");
        CHECK(mk[40] == NODUS_SEG_FLAG_SIGS,
              "flags bit 0: the commit's signatures verified (K8a)");
        CHECK(qgp_sha3_512(idx, il, hx) == 0 && memcmp(hx, mk + 41, 64) == 0,
              "marker carries SHA3-512(index)");
    }

    /* read back through the reader */
    nodus_seg_reader_t *r = NULL;
    CHECK(nodus_seg_reader_open(G.export_dir, 1, &r) == 0, "reader");
    CHECK(nodus_seg_reader_flags(r) == NODUS_SEG_FLAG_SIGS, "reader flags");
    {
        static const uint64_t hs[5] = { 1, 7, 1007, 9000, 17280 };
        uint8_t *a = malloc(NODUS_SEG_PART_PROTO_MAX);
        uint8_t *b = malloc(NODUS_SEG_PART_PROTO_MAX);
        uint8_t hb[NODUS_SEG_HEADER_MAX];
        CHECK(a && b, "alloc");
        for (int i = 0; i < 5; i++) {
            uint32_t n = 0;
            size_t hlen = 0;
            CHECK(nodus_seg_reader_get(r, hs[i], hb, &hlen, &n, 0, NULL,
                                       NULL) == 0, "header + count");
            CHECK(n == ((hs[i] % 1000u == 7u) ? 2u : 1u), "part count");
            for (uint32_t j = 0; j < n; j++) {
                size_t la = 0, lb = 0;
                char key[NODUS_CMT_STORE_KEY_MAX];
                snprintf(key, sizeof(key), "P:%" PRId64 ":%d",
                         (int64_t)hs[i], (int)j);
                CHECK(nodus_seg_reader_get(r, hs[i], NULL, NULL, &n, j, a,
                                           &la) == 0, "part");
                CHECK(raw_get(key, b, NODUS_SEG_PART_PROTO_MAX, &lb) == 0 &&
                      la == lb && memcmp(a, b, la) == 0,
                      "the part as stored (P:h:i)");
            }
            uint32_t n2 = 0;
            size_t la = 0;
            CHECK(nodus_seg_reader_get(r, hs[i], NULL, NULL, &n2, n, a, &la)
                      == 1, "a part past the count");
        }
        uint32_t n = 0;
        CHECK(nodus_seg_reader_get(r, 0, NULL, NULL, &n, 0, NULL, NULL) == 1 &&
              nodus_seg_reader_get(r, P_LEN + 1, NULL, NULL, &n, 0, NULL,
                                   NULL) == 1, "heights outside segment 1");
        size_t cl = 0;
        uint8_t *cb = malloc(NODUS_SEG_COMMIT_MAX);
        CHECK(cb && nodus_seg_reader_commit(r, cb, NODUS_SEG_COMMIT_MAX, &cl)
                        == 0 && cl == G.commit_len &&
              memcmp(cb, G.commit, cl) == 0, "the terminal commit");
        CHECK(nodus_seg_reader_valset(r, cb, NODUS_SEG_VALSET_MAX, &cl) == 0 &&
              cl == G.valset_len && memcmp(cb, G.valset, cl) == 0,
              "the validator set");
        CHECK(nodus_seg_reader_valset(r, cb, G.valset_len - 1, &cl) != 0,
              "a buffer too small for the set");
        free(cb);
        free(a);
        free(b);
    }
    nodus_seg_reader_close(r);
    CHECK(nodus_seg_build_open(G.export_dir, 1, G.db, &(nodus_seg_build_t *){
              NULL }) != 0 && nodus_seg_held(G.export_dir, 1) == 1,
          "a held segment is never reopened (its marker stays)");
    free(mk);
    free(idx);
    free(dat);
    return 0;
}

/* ══ win_fixture — the Windows reader test's input (P-B4) ══════════════
 * Not a check of this file: a PRODUCER for nodus/tests/test_seg_file_win.c.
 * With NODUS_SEG_WIN_FIXTURE=<dir> set, it copies the segment roundtrip
 * published (seg-1.dat, seg-1.idx, seg-1.ok) into <dir> (created, one
 * level, when absent) and writes <dir>/expected.bin from the FIXTURE STORE
 * (not from the reader):
 *   "NDS.SEGWINFX.v1" padded with 0x00 to 16 ‖ k u64 ‖ n u32 ‖
 *   n × ( h u64 ‖ n_parts u32 ‖ hdr_len u32 ‖ header(h+1) [hdr_len] ‖
 *         n_parts × ( plen u32 ‖ the raw stored P:h:i [plen] ) ) ‖
 *   clen u32 ‖ C:P [clen] ‖ vlen u32 ‖ the set record proto [vlen]
 * (big-endian), for h = 1, 7, P/2, P. Unset: nothing is written and the
 * case says so. */

#define WINFX_TAG "NDS.SEGWINFX.v1"

static int winfx_app(uint8_t *b, size_t cap, size_t *off, const void *p,
                     size_t n) {
    if (n > cap - *off) return -1;
    memcpy(b + *off, p, n);
    *off += n;
    return 0;
}

static int winfx_app32(uint8_t *b, size_t cap, size_t *off, uint32_t v) {
    uint8_t x[4] = { (uint8_t)(v >> 24), (uint8_t)(v >> 16),
                     (uint8_t)(v >> 8), (uint8_t)v };
    return winfx_app(b, cap, off, x, 4);
}

static int winfx_app64(uint8_t *b, size_t cap, size_t *off, uint64_t v) {
    uint8_t x[8];
    for (int i = 7; i >= 0; i--) { x[i] = (uint8_t)v; v >>= 8; }
    return winfx_app(b, cap, off, x, 8);
}

static int winfx_write(const char *path, const uint8_t *b, size_t n) {
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    int ok = fwrite(b, 1, n, f) == n;
    if (fclose(f) != 0) ok = 0;
    return ok ? 0 : -1;
}

static int t_win_fixture(void) {
    const char *dir = getenv("NODUS_SEG_WIN_FIXTURE");
    if (!dir || !dir[0]) {
        fprintf(stderr, "win_fixture: not requested (NODUS_SEG_WIN_FIXTURE "
                "unset) — nothing written\n");
        return 0;
    }
    CHECK(mkdir(dir, 0700) == 0 || errno == EEXIST, "fixture directory");

    /* the three published files, byte for byte */
    static const nodus_seg_file_t files[3] = {
        NODUS_SEG_F_DAT, NODUS_SEG_F_IDX, NODUS_SEG_F_OK };
    for (int i = 0; i < 3; i++) {
        char src[NODUS_SEG_PATH_MAX], dst[NODUS_SEG_PATH_MAX];
        size_t n = 0;
        CHECK(nodus_seg_path(G.export_dir, 1, files[i], src, sizeof(src)) ==
                  0 && nodus_seg_path(dir, 1, files[i], dst, sizeof(dst)) == 0,
              "paths");
        uint8_t *b = slurp(src, &n);
        CHECK(b && winfx_write(dst, b, n) == 0, "copy a published file");
        free(b);
    }

    /* expected.bin from the store */
    const uint64_t hs[4] = { 1, 7, P_LEN / 2, P_LEN };
    const size_t cap = 28u + 4u * (16u + NODUS_SEG_HEADER_MAX +
                                   2u * (4u + NODUS_SEG_PART_PROTO_MAX)) +
                       8u + NODUS_SEG_COMMIT_MAX + NODUS_SEG_VALSET_MAX;
    uint8_t *x = malloc(cap);
    uint8_t *hb = malloc(NODUS_SEG_HEADER_MAX);
    uint8_t *pb = malloc(NODUS_SEG_PART_PROTO_MAX);
    nodus_cmt_block_meta_t *m = malloc(sizeof(*m));
    CHECK(x && hb && pb && m, "alloc");
    size_t off = 0;
    {
        uint8_t tag[16] = { 0 };
        memcpy(tag, WINFX_TAG, sizeof(WINFX_TAG) - 1);
        CHECK(winfx_app(x, cap, &off, tag, 16) == 0 &&
              winfx_app64(x, cap, &off, 1) == 0 &&
              winfx_app32(x, cap, &off, 4) == 0, "head");
    }
    for (int i = 0; i < 4; i++) {
        const uint64_t h = hs[i];
        bool found = false;
        size_t hl = 0;
        CHECK(nodus_cmt_bs_load_block_meta(&G.store, (int64_t)(h + 1), m,
                                           &found) == CMT_OK && found,
              "meta h+1");
        CHECK(cmt_pb_header_marshal(&m->header, hb, NODUS_SEG_HEADER_MAX,
                                    &hl) == CMT_OK && hl > 0,
              "header(h+1)");
        const uint32_t np = m->header.last_block_id.part_set_header.total;
        CHECK(np >= 1 && np <= 2, "the fixture's blocks have 1 or 2 parts");
        CHECK(winfx_app64(x, cap, &off, h) == 0 &&
              winfx_app32(x, cap, &off, np) == 0 &&
              winfx_app32(x, cap, &off, (uint32_t)hl) == 0 &&
              winfx_app(x, cap, &off, hb, hl) == 0, "height head");
        for (uint32_t j = 0; j < np; j++) {
            char key[NODUS_CMT_STORE_KEY_MAX];
            size_t pl = 0;
            snprintf(key, sizeof(key), "P:%" PRId64 ":%d", (int64_t)h,
                     (int)j);
            CHECK(raw_get(key, pb, NODUS_SEG_PART_PROTO_MAX, &pl) == 0,
                  "raw part");
            CHECK(winfx_app32(x, cap, &off, (uint32_t)pl) == 0 &&
                  winfx_app(x, cap, &off, pb, pl) == 0, "part");
        }
    }
    CHECK(winfx_app32(x, cap, &off, (uint32_t)G.commit_len) == 0 &&
          winfx_app(x, cap, &off, G.commit, G.commit_len) == 0 &&
          winfx_app32(x, cap, &off, (uint32_t)G.valset_len) == 0 &&
          winfx_app(x, cap, &off, G.valset, G.valset_len) == 0,
          "commit and set");
    {
        char ep[NODUS_SEG_PATH_MAX];
        int n = snprintf(ep, sizeof(ep), "%s/expected.bin", dir);
        CHECK(n > 0 && (size_t)n < sizeof(ep) &&
              winfx_write(ep, x, off) == 0, "expected.bin");
    }
    fprintf(stderr, "win_fixture: segment 1 (P = %" PRIu64 ") and "
            "expected.bin written to %s\n", (uint64_t)P_LEN, dir);
    free(m);
    free(pb);
    free(hb);
    free(x);
    return 0;
}

/* ══ completeness ══════════════════════════════════════════════════════ */

/* header(h+1) proto and the raw part i of height h, from the fixture */
static int piece(uint64_t h, uint32_t i, uint8_t *hb, size_t *hl,
                 uint8_t *pp, size_t *pl) {
    nodus_cmt_block_meta_t *m = malloc(sizeof(*m));
    bool found = false;
    int ret = -1;
    char key[NODUS_CMT_STORE_KEY_MAX];
    if (m && nodus_cmt_bs_load_block_meta(&G.store, (int64_t)h + 1, m,
                                          &found) == CMT_OK && found &&
        cmt_pb_header_marshal(&m->header, hb, NODUS_SEG_HEADER_MAX, hl)
            == CMT_OK) {
        snprintf(key, sizeof(key), "P:%" PRId64 ":%d", (int64_t)h, (int)i);
        if (!pp || raw_get(key, pp, NODUS_SEG_PART_PROTO_MAX, pl) == 0)
            ret = 0;
    }
    free(m);
    return ret;
}

static int t_completeness(void) {
    char dir[512], p[NODUS_SEG_PATH_MAX];
    CHECK(mk_sub("complete", dir, sizeof(dir)) == 0, "dir");
    nodus_seg_build_t *b = NULL;
    CHECK(nodus_seg_build_open(dir, 1, G.db, &b) == 0, "open");
    CHECK(nodus_seg_build_resume_step(b, 1) == 1, "nothing to resume");
    CHECK(nodus_seg_build_finish(b) != 0, "finish refuses an empty build");

    uint8_t hb[NODUS_SEG_HEADER_MAX], *pp = malloc(NODUS_SEG_PART_PROTO_MAX);
    size_t hl = 0, pl = 0;
    CHECK(pp && piece(1, 0, hb, &hl, pp, &pl) == 0, "piece 1");
    CHECK(nodus_seg_path(dir, 1, NODUS_SEG_F_DAT_TMP, p, sizeof(p)) == 0,
          "path");
    struct stat st0, st1;
    CHECK(stat(p, &st0) == 0 && st0.st_size == NODUS_SEG_DATA_HDR_LEN,
          "only the data header so far");

    /* a part before its header */
    CHECK(nodus_seg_build_put_part_proto(b, 1, 0, pp, pl) == NODUS_SEG_V_ORDER,
          "a part needs its header first");
    /* header(h+1) of the wrong height, then of the wrong chain position */
    {
        uint8_t h2[NODUS_SEG_HEADER_MAX];
        size_t l2 = 0;
        CHECK(piece(2, 0, h2, &l2, NULL, NULL) == 0, "header(3)");
        CHECK(nodus_seg_build_put_header(b, 1, h2, l2) ==
              NODUS_SEG_V_HEADER_HASH, "header(3) offered as header(2)");
        uint8_t bad[NODUS_SEG_HEADER_MAX];
        memcpy(bad, hb, hl);
        bad[hl / 2] ^= 0x01;
        nodus_seg_v_t v = nodus_seg_build_put_header(b, 1, bad, hl);
        CHECK(v == NODUS_SEG_V_HEADER_HASH || v == NODUS_SEG_V_HEADER_DECODE,
              "a flipped header byte");
        CHECK(nodus_seg_build_put_header(b, 2, hb, hl) == NODUS_SEG_V_ORDER,
              "not the height the build is on");
    }
    CHECK(stat(p, &st1) == 0 && st1.st_size == st0.st_size,
          "a refused header writes nothing");
    CHECK(nodus_seg_build_put_header(b, 1, hb, hl) == NODUS_SEG_V_OK, "header");
    CHECK(stat(p, &st0) == 0, "stat");
    {
        /* the part's payload is the proto's field 2: flip its last byte —
         * the proof no longer holds */
        uint8_t *bad = malloc(pl);
        CHECK(bad != NULL, "alloc");
        memcpy(bad, pp, pl);
        cmt_part_t *pt = malloc(sizeof(*pt));
        uint8_t *ab = malloc(CMT_BLOCK_PART_SIZE_BYTES);
        cmt_pb_arena_t ar = { ab, CMT_BLOCK_PART_SIZE_BYTES, 0 };
        CHECK(pt && ab && cmt_pb_part_unmarshal(pp, pl, pt, &ar) == CMT_OK,
              "decode the part");
        /* find the payload inside the proto and flip its first byte */
        const uint8_t *pay = pt->bytes.data;
        size_t at = 0;
        for (; at + pt->bytes.len <= pl; at++)
            if (memcmp(pp + at, pay, pt->bytes.len) == 0) break;
        CHECK(at + pt->bytes.len <= pl, "payload located");
        bad[at] ^= 0x5A;
        CHECK(nodus_seg_build_put_part_proto(b, 1, 0, bad, pl) ==
              NODUS_SEG_V_PROOF, "a tampered part: the proof refuses it");
        CHECK(nodus_seg_build_put_part(b, 1, 0, bad + at, pt->bytes.len,
                                       pp, 0) != NODUS_SEG_V_OK,
              "a part with no proof");
        free(ab);
        free(pt);
        free(bad);
    }
    CHECK(nodus_seg_build_put_part_proto(b, 1, 1, pp, pl) == NODUS_SEG_V_ORDER,
          "part 1 before part 0");
    CHECK(stat(p, &st1) == 0 && st1.st_size == st0.st_size,
          "a refused part writes nothing");
    CHECK(nodus_seg_build_put_part_proto(b, 1, 0, pp, pl) == NODUS_SEG_V_OK,
          "the honest part");
    {
        /* height 2: another block's parts offered in its place */
        uint8_t h3[NODUS_SEG_HEADER_MAX], hx[NODUS_SEG_HEADER_MAX];
        size_t l3 = 0, lx = 0, p7l = 0;
        uint8_t *p7 = malloc(NODUS_SEG_PART_PROTO_MAX);
        CHECK(p7 && piece(2, 0, h3, &l3, NULL, NULL) == 0 &&
              piece(1007, 1, hx, &lx, p7, &p7l) == 0, "pieces");
        CHECK(nodus_seg_build_put_header(b, 2, h3, l3) == NODUS_SEG_V_OK,
              "header(3)");
        CHECK(nodus_seg_build_put_part_proto(b, 2, 0, pp, pl) ==
              NODUS_SEG_V_PROOF,
              "block 1's part 0 for block 2's: the proof refuses it");
        CHECK(nodus_seg_build_put_part_proto(b, 2, 0, p7, p7l) ==
              NODUS_SEG_V_PART_INDEX,
              "block 1007's part 1 for part 0: another index");
        free(p7);
    }
    nodus_seg_build_discard(b);
    CHECK(!file_exists(p), "discard removes the temporary");

    /* a commit refused: build a fresh one up to the commit by export,
     * then offer bad commits */
    CHECK(nodus_seg_build_open(dir, 1, G.db, &b) == 0 &&
          nodus_seg_build_resume_step(b, 1) == 1, "reopen");
    /* every height but the last by export (an export step that reaches
     * the end adds the commit too), the last one by hand */
    CHECK(nodus_seg_export_step(b, &G.store, (uint32_t)P_LEN - 1, NULL) == 0,
          "heights 1 … 17279");
    {
        size_t lp = 0;
        CHECK(piece(P_LEN, 0, hb, &hl, pp, &lp) == 0, "piece 17280");
        CHECK(nodus_seg_build_put_header(b, P_LEN, hb, hl) == NODUS_SEG_V_OK &&
              nodus_seg_build_put_part_proto(b, P_LEN, 0, pp, lp) ==
                  NODUS_SEG_V_OK, "height 17280");
        uint64_t h = 0;
        uint32_t part = 0;
        bool nh = true;
        CHECK(nodus_seg_build_next(b, &h, &part, &nh) == 0 && h == P_LEN &&
              part == NODUS_SEG_PART_VALSET && !nh,
              "the validator set is next (before the commit), header(17281) "
              "already held");
    }
    CHECK(stat(p, &st0) == 0, "stat");
    CHECK(nodus_seg_build_put_commit(b, G.commit, G.commit_len) ==
          NODUS_SEG_V_ORDER, "no commit before its validator set");

    /* K8a: the set — tampered sets refused, nothing written */
    {
        cmt_pb_validator_set_t *pb = pbvs_new();
        uint8_t *bad = malloc(NODUS_SEG_VALSET_MAX + 1u);
        size_t bl = 0;
        CHECK(pb && bad, "alloc");
        /* a voting power changed: decodes, hashes to another root */
        CHECK(cmt_pb_validator_set_unmarshal(G.valset, G.valset_len, pb) ==
              CMT_OK && pb->validators_len == NVALS, "decode the set");
        pb->validators[0].voting_power += 1;
        CHECK(cmt_pb_validator_set_marshal(pb, bad, NODUS_SEG_VALSET_MAX, &bl)
                  == CMT_OK, "re-marshal");
        CHECK(nodus_seg_build_put_valset(b, bad, bl) ==
              NODUS_SEG_V_COMMIT_VALSET,
              "a tampered set (a power changed): its hash is not "
              "header(17280).validators_hash");
        /* two members swapped: same members, another order, another root */
        CHECK(cmt_pb_validator_set_unmarshal(G.valset, G.valset_len, pb) ==
              CMT_OK, "decode the set");
        {
            cmt_pb_validator_t *t = malloc(sizeof(*t));
            CHECK(t != NULL, "alloc");
            *t = pb->validators[0];
            pb->validators[0] = pb->validators[1];
            pb->validators[1] = *t;
            free(t);
        }
        CHECK(cmt_pb_validator_set_marshal(pb, bad, NODUS_SEG_VALSET_MAX, &bl)
                  == CMT_OK, "re-marshal");
        CHECK(nodus_seg_build_put_valset(b, bad, bl) ==
              NODUS_SEG_V_COMMIT_VALSET, "a reordered set: another root");
        /* a key byte changed: the address no longer matches its key */
        CHECK(cmt_pb_validator_set_unmarshal(G.valset, G.valset_len, pb) ==
              CMT_OK, "decode the set");
        pb->validators[2].pub_key.key[100] ^= 0x01;
        CHECK(cmt_pb_validator_set_marshal(pb, bad, NODUS_SEG_VALSET_MAX, &bl)
                  == CMT_OK, "re-marshal");
        CHECK(nodus_seg_build_put_valset(b, bad, bl) ==
              NODUS_SEG_V_VALSET_DECODE,
              "a key that does not match its address: ValidateBasic refuses");
        CHECK(nodus_seg_build_put_valset(b, G.valset, G.valset_len - 3) ==
              NODUS_SEG_V_VALSET_DECODE, "a truncated set does not decode");
        memset(bad, 0, NODUS_SEG_VALSET_MAX + 1u);
        CHECK(nodus_seg_build_put_valset(b, bad, NODUS_SEG_VALSET_MAX + 1u) ==
              NODUS_SEG_V_BOUNDS, "a set past NODUS_SEG_VALSET_MAX");
        CHECK(nodus_seg_build_put_valset(b, bad, 0) == NODUS_SEG_V_BOUNDS,
              "an empty set");
        CHECK(nodus_seg_build_put_commit(b, G.commit, G.commit_len) ==
              NODUS_SEG_V_ORDER, "a refused set leaves no set held");
        free(bad);
        pbvs_free(pb);
    }
    CHECK(stat(p, &st1) == 0 && st1.st_size == st0.st_size,
          "a refused set writes nothing");
    CHECK(nodus_seg_build_put_valset(b, G.valset, G.valset_len) ==
          NODUS_SEG_V_OK, "the honest set");
    CHECK(nodus_seg_build_put_valset(b, G.valset, G.valset_len) ==
          NODUS_SEG_V_ORDER, "only one set");
    CHECK(stat(p, &st1) == 0 && st1.st_size == st0.st_size,
          "a verified set is held, not written yet");
    {
        uint64_t h = 0;
        uint32_t part = 0;
        bool nh = true;
        CHECK(nodus_seg_build_next(b, &h, &part, &nh) == 0 && h == P_LEN &&
              part == NODUS_SEG_PART_COMMIT && !nh, "then the commit");
    }
    {
        uint8_t *bad = malloc(G.commit_len);
        CHECK(bad != NULL, "alloc");
        memcpy(bad, G.commit, G.commit_len);
        bad[G.commit_len - 10] ^= 0x01;          /* inside a signature */
        nodus_seg_v_t v = nodus_seg_build_put_commit(b, bad, G.commit_len);
        CHECK(v == NODUS_SEG_V_COMMIT_HASH || v == NODUS_SEG_V_COMMIT_DECODE,
              "a flipped commit byte breaks the hash binding");
        free(bad);
        /* the commit with round 1: Commit.Hash, height and block_id all
         * match header(17281) — only the signatures can refuse it (under
         * K8 a pruned node accepted it) */
        CHECK(nodus_seg_build_put_commit(b, G.commit_r1, G.commit_r1_len) ==
              NODUS_SEG_V_COMMIT_SIGS,
              "a commit whose signatures do not verify (round changed) is "
              "refused by the signature check");
        CHECK(stat(p, &st1) == 0 && st1.st_size == st0.st_size,
              "a refused commit writes nothing");
        CHECK(nodus_seg_build_finish(b) != 0,
              "finish refuses a build without its terminal commit");
        CHECK(nodus_seg_build_put_commit(b, G.commit, G.commit_len) ==
              NODUS_SEG_V_OK, "the honest commit, signatures verified");
        CHECK(stat(p, &st1) == 0 &&
              (uint64_t)st1.st_size == (uint64_t)st0.st_size + 8u +
                                       G.commit_len + G.valset_len,
              "commit record and set record written together");
        CHECK(nodus_seg_build_put_commit(b, G.commit, G.commit_len) ==
              NODUS_SEG_V_ORDER, "only one terminal commit");
        CHECK(nodus_seg_build_put_valset(b, G.valset, G.valset_len) ==
              NODUS_SEG_V_ORDER, "no set after the commit");
    }
    CHECK(nodus_seg_build_finish(b) == 0, "complete → published");
    CHECK(nodus_seg_held(dir, 1) == 1, "held");

    /* a marker that does not agree: not held; a .dat without a marker is
     * moved back to the resume scan */
    {
        char ok[NODUS_SEG_PATH_MAX], dat[NODUS_SEG_PATH_MAX];
        CHECK(nodus_seg_path(dir, 1, NODUS_SEG_F_OK, ok, sizeof(ok)) == 0 &&
              nodus_seg_path(dir, 1, NODUS_SEG_F_DAT, dat, sizeof(dat)) == 0,
              "paths");
        size_t ml = 0;
        uint8_t *mk = slurp(ok, &ml);
        CHECK(mk && ml == 105 && mk[40] == NODUS_SEG_FLAG_SIGS, "marker");
        /* K8a: flags bit 0 is always 1 — a marker without it is not valid */
        mk[40] = 0;
        FILE *f = fopen(ok, "wb");
        CHECK(f && fwrite(mk, 1, ml, f) == ml, "rewrite marker");
        fclose(f);
        CHECK(nodus_seg_held(dir, 1) == 0,
              "flags 0 (signatures not verified): not held");
        mk[40] = 0x03;
        f = fopen(ok, "wb");
        CHECK(f && fwrite(mk, 1, ml, f) == ml, "rewrite marker");
        fclose(f);
        CHECK(nodus_seg_held(dir, 1) == 0, "an unknown flag bit: not held");
        mk[40] = NODUS_SEG_FLAG_SIGS;
        f = fopen(ok, "wb");
        CHECK(f && fwrite(mk, 1, ml, f) == ml, "rewrite marker");
        fclose(f);
        CHECK(nodus_seg_held(dir, 1) == 1, "flags 0x01 again: held");
        mk[41] ^= 1;                              /* the index hash */
        f = fopen(ok, "wb");
        CHECK(f && fwrite(mk, 1, ml, f) == ml, "rewrite marker");
        fclose(f);
        free(mk);
        CHECK(nodus_seg_held(dir, 1) == 0, "an index hash mismatch: not held");
        CHECK(unlink(ok) == 0, "drop the marker");
        CHECK(nodus_seg_held(dir, 1) == 0, "no marker: not held");
        CHECK(nodus_seg_build_open(dir, 1, G.db, &b) == 0,
              "reopen a published file without a marker");
        CHECK(!file_exists(dat) && file_exists(p),
              "the data file is back under the resume scan");
        int rc;
        while ((rc = nodus_seg_build_resume_step(b, 4096)) == 0) { }
        CHECK(rc == 1, "every record re-verified");
        uint64_t h = 0;
        uint32_t part = 0;
        bool nh = false;
        CHECK(nodus_seg_build_next(b, &h, &part, &nh) == 1,
              "the scan keeps every height and the commit + set records "
              "(re-verified from the file, no state store involved)");
        CHECK(nodus_seg_build_finish(b) == 0, "finished again");
        char ref[NODUS_SEG_PATH_MAX];
        CHECK(nodus_seg_path(G.export_dir, 1, NODUS_SEG_F_DAT, ref,
                             sizeof(ref)) == 0 && files_equal(dat, ref),
              "identical to the export");
    }
    free(pp);
    return 0;
}

/* ══ fetch_wire ════════════════════════════════════════════════════════ */

/* reader_io_fault: linker wraps of the file layer (nodus/CMakeLists.txt);
 * the g_io_*-th call from now fails, 0 = none. */
static int g_io_size, g_io_pread, g_io_once, g_io_trunc;
int __real_nodus_fs_size(int fd, uint64_t *size_out);
int __wrap_nodus_fs_size(int fd, uint64_t *size_out);
int __wrap_nodus_fs_size(int fd, uint64_t *size_out) {
    if (g_io_size > 0 && --g_io_size == 0) { errno = EIO; return -1; }
    return __real_nodus_fs_size(fd, size_out);
}
int __real_nodus_fs_truncate(int fd, uint64_t len);
int __wrap_nodus_fs_truncate(int fd, uint64_t len);
int __wrap_nodus_fs_truncate(int fd, uint64_t len) {
    if (g_io_trunc > 0 && --g_io_trunc == 0) { errno = EIO; return -1; }
    return __real_nodus_fs_truncate(fd, len);
}
int __real_nodus_fs_pread_all(int fd, uint8_t *p, size_t n, uint64_t off);
int __wrap_nodus_fs_pread_all(int fd, uint8_t *p, size_t n, uint64_t off);
int __wrap_nodus_fs_pread_all(int fd, uint8_t *p, size_t n, uint64_t off) {
    if (g_io_pread > 0 && --g_io_pread == 0) { errno = EIO; return -1; }
    return __real_nodus_fs_pread_all(fd, p, n, off);
}
int64_t __real_nodus_fs_read_once(int fd, uint8_t *p, size_t n);
int64_t __wrap_nodus_fs_read_once(int fd, uint8_t *p, size_t n);
int64_t __wrap_nodus_fs_read_once(int fd, uint8_t *p, size_t n) {
    if (g_io_once > 0 && --g_io_once == 0) { errno = EIO; return -1; }
    return __real_nodus_fs_read_once(fd, p, n);
}

static int t_reader_io_fault(void) {
    struct { int *which; int nth; const char *name; } f[] = {
        { &g_io_once, 1, "the marker cannot be read: fault, not \"not held\"" },
        { &g_io_size, 1, "the index size cannot be read: fault" },
        { &g_io_pread, 1, "the index cannot be read: fault" },
        { &g_io_size, 2, "the data file's size cannot be read: fault" },
    };
    CHECK(nodus_seg_held(G.export_dir, 1) == 1, "held");
    for (size_t i = 0; i < sizeof(f) / sizeof(f[0]); i++) {
        *f[i].which = f[i].nth;
        const int rc = nodus_seg_held(G.export_dir, 1);
        const int used = *f[i].which == 0;
        *f[i].which = 0;
        CHECK(used && rc == -1, f[i].name);
    }
    CHECK(nodus_seg_held(G.export_dir, 1) == 1, "held again");
    return 0;
}

/* build_open_fault: the header of an existing partial .dat.tmp cannot be
 * read. The build refuses to open (-1) and the file is NOT cut to zero. */
static int t_build_open_fault(void) {
    char dir[512], path[600];
    nodus_seg_build_t *b = NULL;
    uint64_t before = 0, after = 0;
    int fd;

    CHECK(mk_sub("build_fault", dir, sizeof(dir)) == 0, "dir");
    CHECK(nodus_seg_build_open(dir, 1, G.db, &b) == 0 && b, "a fresh build");
    nodus_seg_build_free(b);                  /* the .dat.tmp stays */
    CHECK(nodus_seg_path(dir, 1, NODUS_SEG_F_DAT_TMP, path, sizeof(path)) == 0,
          "path");
    {   /* a partial file: the data header and 200 more bytes */
        uint8_t junk[200];
        memset(junk, 0x5c, sizeof(junk));
        fd = nodus_fs_open_rw_create(path);
        CHECK(fd >= 0 && nodus_fs_size(fd, &before) == 0 &&
              nodus_fs_pwrite_all(fd, junk, sizeof(junk), before) == 0 &&
              nodus_fs_size(fd, &before) == 0, "append bytes after the header");
        nodus_fs_close(fd);
    }
    CHECK(before > NODUS_SEG_DATA_HDR_LEN, "a partial file");

    g_io_pread = 1;                           /* the header read fails */
    b = NULL;
    CHECK(nodus_seg_build_open(dir, 1, G.db, &b) == -1 && !b && g_io_pread == 0,
          "an unreadable header is an error, not a new file");
    g_io_pread = 0;
    fd = nodus_fs_open_read(path);
    CHECK(fd >= 0 && nodus_fs_size(fd, &after) == 0, "stat");
    nodus_fs_close(fd);
    CHECK(after == before, "the file stays as it was (not cut to zero)");

    /* without the fault the same file is resumed; its 200 bytes are no height
     * record. When they cannot be cut off, that is a fault and not an ended
     * scan: a build that went on would write in front of unverified bytes. */
    CHECK(nodus_seg_build_open(dir, 1, G.db, &b) == 0 && b, "opens again");
    g_io_trunc = 1;
    CHECK(nodus_seg_build_resume_step(b, 8) == -1 && g_io_trunc == 0,
          "a cut that fails is a fault");
    g_io_trunc = 0;
    CHECK(nodus_seg_build_resume_step(b, 8) == 1, "the next step cuts");
    nodus_seg_build_free(b);
    fd = nodus_fs_open_read(path);
    CHECK(fd >= 0 && nodus_fs_size(fd, &after) == 0, "stat");
    nodus_fs_close(fd);
    CHECK(after == NODUS_SEG_DATA_HDR_LEN, "only the data header is left");
    return 0;
}

static int t_fetch_wire(void) {
    nodus_stfetch_req_t r = { 3, 2 * P_LEN + 5, 1, NODUS_STFETCH_CONT_FIRST };
    nodus_stfetch_req_t d;
    uint8_t m[NODUS_STFETCH_REQ_MSG_LEN];
    CHECK(nodus_stfetch_req_encode(&r, m) == 0, "encode");
    CHECK(sizeof(m) == 38 && m[0] == NODUS_STFETCH_KIND_REQ, "kind ‖ 37");
    {
        static const uint8_t tag[16] = { 'N', 'D', 'S', '.', 'S', 'T', 'F',
                                         'E', 'T', 'C', 'H', '.', 'v', '1',
                                         0, 0 };
        CHECK(memcmp(m + 1, tag, 16) == 0, "padded tag");
    }
    CHECK(be64(m + 17) == 3 && be64(m + 25) == 2 * P_LEN + 5 &&
          be32(m + 33) == 1 && m[37] == 0, "k, h, part, cont at their offsets");
    {
        uint8_t rq[64], want[64];
        CHECK(nodus_stfetch_req_id(&r, rq) == 0 &&
              qgp_sha3_512(m + 1, 37, want) == 0 && memcmp(rq, want, 64) == 0,
              "rq = SHA3-512(the 37 body bytes)");
    }
    CHECK(nodus_stfetch_req_decode(m, sizeof(m), &d) == 0 && d.k == r.k &&
          d.h == r.h && d.part == r.part && d.cont == r.cont, "round trip");
    CHECK(nodus_stfetch_req_decode(m, sizeof(m) - 1, &d) != 0, "short");
    {
        uint8_t l[NODUS_STFETCH_REQ_MSG_LEN + 1];
        memcpy(l, m, sizeof(m));
        l[sizeof(m)] = 0;
        CHECK(nodus_stfetch_req_decode(l, sizeof(l), &d) != 0, "long");
    }
#define MUT(off, val, what) do { \
        uint8_t x[NODUS_STFETCH_REQ_MSG_LEN]; \
        memcpy(x, m, sizeof(m)); \
        x[off] = (uint8_t)(val); \
        CHECK(nodus_stfetch_req_decode(x, sizeof(x), &d) != 0, what); \
    } while (0)
    MUT(0, NODUS_STFETCH_KIND_ANS, "wrong kind");
    MUT(1 + 13, '2', "wrong tag");
    MUT(1 + 15, 1, "tag padding not zero");
    MUT(37, 2, "cont 2");
#undef MUT
    {
        nodus_stfetch_req_t q = r;
        q.k = 0;
        CHECK(nodus_stfetch_req_encode(&q, m) != 0, "k 0");
        q = r;
        q.h = 2 * P_LEN;                         /* segment 2's last */
        CHECK(nodus_stfetch_req_encode(&q, m) != 0, "h outside segment k");
        q = r;
        q.part = NODUS_SEG_PART_COMMIT;
        CHECK(nodus_stfetch_req_encode(&q, m) != 0, "commit not at k·P");
        q.h = 3 * P_LEN;
        CHECK(nodus_stfetch_req_encode(&q, m) == 0 &&
              nodus_stfetch_req_decode(m, sizeof(m), &d) == 0 &&
              d.part == NODUS_SEG_PART_COMMIT, "commit at k·P");
        /* K8a: the validator-set selector 0xFFFFFFFE */
        q = r;
        q.part = NODUS_SEG_PART_VALSET;
        CHECK(nodus_stfetch_req_encode(&q, m) != 0, "set not at k·P");
        q.h = 3 * P_LEN;
        CHECK(nodus_stfetch_req_encode(&q, m) == 0 &&
              be32(m + 33) == 0xFFFFFFFEu &&
              nodus_stfetch_req_decode(m, sizeof(m), &d) == 0 &&
              d.part == NODUS_SEG_PART_VALSET && d.h == 3 * P_LEN,
              "set at k·P: part 0xFFFFFFFE on the wire");
        q.part = 0xFFFFFFFDu;
        CHECK(nodus_stfetch_req_encode(&q, m) != 0,
              "no other selector above the part cap");
    }

    /* answers */
    uint8_t rq[64], ref[NODUS_STFETCH_REFUSAL_LEN];
    nodus_stfetch_ans_view_t a;
    fill(rq, 64, 0x31);
    CHECK(nodus_stfetch_ans_refusal(rq, NODUS_STFETCH_OK, ref) != 0,
          "OK is never a refusal");
    CHECK(nodus_stfetch_ans_refusal(rq, NODUS_STFETCH_REF_NOT_HELD, ref)
          == 0 && ref[0] == NODUS_STFETCH_KIND_ANS &&
          memcmp(ref + 1, rq, 64) == 0 &&
          ref[65] == NODUS_STFETCH_REF_NOT_HELD, "kind ‖ rq ‖ code");
    CHECK(nodus_stfetch_ans_decode(ref, sizeof(ref), &a) == 0 &&
          a.code == NODUS_STFETCH_REF_NOT_HELD, "refusal decodes");
    {
        uint8_t l[NODUS_STFETCH_REFUSAL_LEN + 1];
        memcpy(l, ref, sizeof(ref));
        l[sizeof(ref)] = 0;
        CHECK(nodus_stfetch_ans_decode(l, sizeof(l), &a) != 0,
              "a refusal carries nothing more");
    }
    {
        /* only the defined refusal codes decode; 5 is retired (K6a) and
         * 7..255 are undefined */
        const uint8_t good[5] = {
            NODUS_STFETCH_REF_NOT_MEMBER, NODUS_STFETCH_REF_UNKNOWN_SET,
            NODUS_STFETCH_REF_NOT_PUBLISHED, NODUS_STFETCH_REF_NOT_HELD,
            NODUS_STFETCH_REF_FAULT };
        const uint8_t bad[3] = { 5, 7, 0xFF };
        uint8_t m[NODUS_STFETCH_REFUSAL_LEN];
        memcpy(m, ref, sizeof(ref));
        for (size_t i = 0; i < sizeof(good); i++) {
            m[65] = good[i];
            CHECK(nodus_stfetch_ans_decode(m, sizeof(m), &a) == 0 &&
                  a.code == good[i] && memcmp(a.rq, rq, 64) == 0,
                  "a defined refusal decodes with its code");
        }
        for (size_t i = 0; i < sizeof(bad); i++) {
            m[65] = bad[i];
            CHECK(nodus_stfetch_ans_decode(m, sizeof(m), &a) != 0,
                  "a retired or undefined code is a malformed answer");
        }
    }
    uint8_t *out = malloc(NODUS_STFETCH_MSG_MAX + 1);
    uint8_t hdr[100], body[300], proof[80];
    size_t len = 0;
    CHECK(out != NULL, "alloc");
    fill(hdr, sizeof(hdr), 1);
    fill(body, sizeof(body), 2);
    fill(proof, sizeof(proof), 3);
    CHECK(nodus_stfetch_ans_encode(rq, hdr, sizeof(hdr), body, sizeof(body),
                                   proof, sizeof(proof), out,
                                   NODUS_STFETCH_MSG_MAX, &len) == 0 &&
          len == 66 + 12 + 100 + 300 + 80, "OK answer length");
    CHECK(nodus_stfetch_ans_decode(out, len, &a) == 0 && a.hdr_len == 100 &&
          a.body_len == 300 && a.proof_len == 80 &&
          memcmp(a.body, body, 300) == 0, "OK answer decodes");
    CHECK(nodus_stfetch_ans_decode(out, len - 1, &a) != 0, "truncated");
    out[len] = 0;
    CHECK(nodus_stfetch_ans_decode(out, len + 1, &a) != 0, "trailing byte");
    out[66] = 0; out[67] = 0; out[68] = 0x08; out[69] = 0x01;   /* 2049 */
    CHECK(nodus_stfetch_ans_decode(out, len, &a) != 0, "header past 2048");
    CHECK(nodus_stfetch_ans_encode(rq, hdr, sizeof(hdr), body, sizeof(body),
                                   proof, NODUS_STPROBE_PROOF_MAX + 1, out,
                                   NODUS_STFETCH_MSG_MAX, &len) != 0,
          "proof past 8192 not encoded");

    /* the shape rule */
    {
        nodus_stfetch_req_t pr = { 1, 5, 0, NODUS_STFETCH_CONT_FIRST };
        nodus_stfetch_req_t cr = { 1, P_LEN, NODUS_SEG_PART_COMMIT,
                                   NODUS_STFETCH_CONT_HAVE_HDR };
        nodus_stfetch_ans_view_t v;
        memset(&v, 0, sizeof(v));
        v.code = NODUS_STFETCH_OK;
        v.hdr = hdr;  v.hdr_len = 100;
        v.body = body; v.body_len = 300;
        v.proof = proof; v.proof_len = 80;
        CHECK(nodus_stfetch_ans_shape_ok(&pr, &v), "part with header + proof");
        v.hdr_len = 0;
        CHECK(!nodus_stfetch_ans_shape_ok(&pr, &v),
              "cont 0 needs the header");
        v.hdr_len = 100;
        v.proof_len = 0;
        CHECK(!nodus_stfetch_ans_shape_ok(&pr, &v), "a part needs its proof");
        CHECK(!nodus_stfetch_ans_shape_ok(&cr, &v),
              "cont 1 must not carry a header");
        v.hdr_len = 0;
        CHECK(nodus_stfetch_ans_shape_ok(&cr, &v), "commit: body, no proof");
        v.proof_len = 80;
        CHECK(!nodus_stfetch_ans_shape_ok(&cr, &v), "commit with a proof");
        {
            nodus_stfetch_req_t vr = { 1, P_LEN, NODUS_SEG_PART_VALSET,
                                       NODUS_STFETCH_CONT_HAVE_HDR };
            CHECK(!nodus_stfetch_ans_shape_ok(&vr, &v), "set with a proof");
            v.proof_len = 0;
            CHECK(nodus_stfetch_ans_shape_ok(&vr, &v), "set: body, no proof");
            v.body_len = 0;
            CHECK(!nodus_stfetch_ans_shape_ok(&vr, &v), "set: empty body");
            v.body_len = NODUS_SEG_VALSET_MAX + 1u;
            CHECK(!nodus_stfetch_ans_shape_ok(&vr, &v),
                  "set: body past NODUS_SEG_VALSET_MAX");
            v.body_len = 300;
            v.proof_len = 80;
        }
        v.code = NODUS_STFETCH_REF_NOT_HELD;
        CHECK(!nodus_stfetch_ans_shape_ok(&cr, &v), "a refusal has no shape");
    }
    free(out);
    return 0;
}

/* ══ fetch_e2e ═════════════════════════════════════════════════════════
 * The client loop without a network: next → request → the server's
 * answer (from the HELD export) → encode / decode / shape → put. */

static int fetch_one(nodus_seg_build_t *b, const char *src_dir,
                     nodus_cmt_store_t *src_store, uint8_t *ans,
                     int corrupt) {
    uint64_t h = 0;
    uint32_t part = 0;
    bool nh = false;
    if (nodus_seg_build_next(b, &h, &part, &nh) != 0) return -1;
    nodus_stfetch_req_t r = { nodus_seg_build_k(b), h, part,
                              nh ? NODUS_STFETCH_CONT_FIRST
                                 : NODUS_STFETCH_CONT_HAVE_HDR };
    uint8_t m[NODUS_STFETCH_REQ_MSG_LEN];
    nodus_stfetch_req_t got;
    size_t len = 0;
    if (nodus_stfetch_req_encode(&r, m) != 0 ||
        nodus_stfetch_req_decode(m, sizeof(m), &got) != 0)
        return -1;
    if (nodus_stfetch_answer_build(src_store, src_dir, &got, ans,
                                   NODUS_STFETCH_MSG_MAX, &len)
            != NODUS_STFETCH_OK)
        return -1;
    nodus_stfetch_ans_view_t a;
    if (nodus_stfetch_ans_decode(ans, len, &a) != 0 ||
        !nodus_stfetch_ans_shape_ok(&r, &a))
        return -1;
    if (corrupt == 1)
        ans[len - 1] ^= 0x01;             /* the last byte of proof/body */
    else if (corrupt == 2 && a.body_len > 100)  /* the set: a byte of
                                                 * validators[0]'s key */
        ans[(size_t)(a.body - ans) + 100u] ^= 0x01;
    nodus_seg_v_t v = NODUS_SEG_V_OK;
    if (a.hdr_len) v = nodus_seg_build_put_header(b, h, a.hdr, a.hdr_len);
    if (v != NODUS_SEG_V_OK) return 2;
    if (part == NODUS_SEG_PART_VALSET)
        v = nodus_seg_build_put_valset(b, a.body, a.body_len);
    else if (part == NODUS_SEG_PART_COMMIT)
        v = nodus_seg_build_put_commit(b, a.body, a.body_len);
    else
        v = nodus_seg_build_put_part(b, h, part, a.body, a.body_len, a.proof,
                                     a.proof_len);
    return v == NODUS_SEG_V_OK ? 0 : 2;
}

static int t_fetch_e2e(void) {
    char dir[512], p[NODUS_SEG_PATH_MAX], ref[NODUS_SEG_PATH_MAX];
    uint8_t *ans = malloc(NODUS_STFETCH_MSG_MAX);
    uint8_t *ans2 = malloc(NODUS_STFETCH_MSG_MAX);
    CHECK(ans && ans2, "alloc");
    CHECK(mk_sub("fetch", dir, sizeof(dir)) == 0, "dir");

    /* the store and the file answer the same bytes */
    {
        static const nodus_stfetch_req_t rs[6] = {
            { 1, 1007, 1, NODUS_STFETCH_CONT_FIRST },
            { 1, 1007, 0, NODUS_STFETCH_CONT_HAVE_HDR },
            { 1, P_LEN, NODUS_SEG_PART_COMMIT, NODUS_STFETCH_CONT_FIRST },
            { 1, P_LEN, NODUS_SEG_PART_COMMIT, NODUS_STFETCH_CONT_HAVE_HDR },
            { 1, P_LEN, NODUS_SEG_PART_VALSET, NODUS_STFETCH_CONT_FIRST },
            { 1, P_LEN, NODUS_SEG_PART_VALSET, NODUS_STFETCH_CONT_HAVE_HDR } };
        for (int i = 0; i < 6; i++) {
            size_t l1 = 0, l2 = 0;
            CHECK(nodus_stfetch_answer_build(&G.store, NULL, &rs[i], ans,
                                             NODUS_STFETCH_MSG_MAX, &l1) ==
                  NODUS_STFETCH_OK, "from the store");
            CHECK(nodus_stfetch_answer_build(NULL, G.export_dir, &rs[i], ans2,
                                             NODUS_STFETCH_MSG_MAX, &l2) ==
                  NODUS_STFETCH_OK, "from the file");
            CHECK(l1 == l2 && memcmp(ans, ans2, l1) == 0,
                  "store and file give the same answer");
        }
        nodus_stfetch_req_t past = { 1, 5, 1, NODUS_STFETCH_CONT_FIRST };
        size_t l = 0;
        CHECK(nodus_stfetch_answer_build(&G.store, G.export_dir, &past, ans,
                                         NODUS_STFETCH_MSG_MAX, &l) ==
              NODUS_STFETCH_REF_NOT_HELD && l == 0,
              "a part past the block's count is not held");
        CHECK(nodus_stfetch_answer_build(NULL, dir, &past, ans,
                                         NODUS_STFETCH_MSG_MAX, &l) ==
              NODUS_STFETCH_REF_NOT_HELD, "nothing held in an empty dir");
        /* the set piece: its body is exactly the set record */
        {
            nodus_stfetch_ans_view_t a;
            CHECK(nodus_stfetch_answer_build(NULL, G.export_dir, &rs[5], ans,
                                             NODUS_STFETCH_MSG_MAX, &l) ==
                      NODUS_STFETCH_OK &&
                  nodus_stfetch_ans_decode(ans, l, &a) == 0 &&
                  nodus_stfetch_ans_shape_ok(&rs[5], &a) &&
                  a.body_len == G.valset_len &&
                  memcmp(a.body, G.valset, G.valset_len) == 0 &&
                  a.proof_len == 0, "the set piece from the file");
        }
        /* a state store without validators(17280): the store does not
         * answer the set, the file still does */
        CHECK(vs_state(false) == 0, "prune validatorsKey:17280");
        CHECK(nodus_stfetch_answer_build(&G.store, NULL, &rs[5], ans,
                                         NODUS_STFETCH_MSG_MAX, &l) ==
              NODUS_STFETCH_REF_NOT_HELD,
              "a pruned state store does not have the set");
        CHECK(nodus_stfetch_answer_build(&G.store, G.export_dir, &rs[5], ans2,
                                         NODUS_STFETCH_MSG_MAX, &l) ==
              NODUS_STFETCH_OK, "the held file answers it instead");
        CHECK(vs_state(true) == 0, "restore validatorsKey:17280");
    }

    nodus_seg_build_t *b = NULL;
    CHECK(nodus_seg_build_open(dir, 1, G.db, &b) == 0 &&
          nodus_seg_build_resume_step(b, 1) == 1, "open");
    /* corrupted answers are refused and nothing is written */
    CHECK(fetch_one(b, G.export_dir, NULL, ans, 1) == 2,
          "a corrupted proof byte (height 1) is refused");
    CHECK(fetch_one(b, G.export_dir, NULL, ans, 0) == 0, "then the honest one");
    int n = 1, rc;
    for (;;) {
        uint64_t h = 0;
        uint32_t part = 0;
        bool nh = false;
        if (nodus_seg_build_next(b, &h, &part, &nh) == 0 &&
            part == NODUS_SEG_PART_VALSET) {
            CHECK(fetch_one(b, G.export_dir, NULL, ans, 2) == 2,
                  "a set answer with a flipped key byte is refused");
            CHECK(nodus_seg_build_next(b, &h, &part, &nh) == 0 &&
                  part == NODUS_SEG_PART_VALSET, "the set is still needed");
        }
        if ((rc = fetch_one(b, G.export_dir, NULL, ans, 0)) != 0) break;
        n++;
    }
    CHECK(rc == -1 && nodus_seg_build_next(b, &(uint64_t){0},
                                           &(uint32_t){0},
                                           &(bool){false}) == 1,
          "every piece fetched");
    CHECK(n == 17280 + 18 + 2,
          "one request per part, one for the set, one for the commit");
    CHECK(nodus_seg_build_finish(b) == 0, "published");
    CHECK(nodus_seg_path(dir, 1, NODUS_SEG_F_DAT, p, sizeof(p)) == 0 &&
          nodus_seg_path(G.export_dir, 1, NODUS_SEG_F_DAT, ref, sizeof(ref))
              == 0 && files_equal(p, ref),
          "the fetched data file is byte-identical to the export");
    CHECK(nodus_seg_path(dir, 1, NODUS_SEG_F_IDX, p, sizeof(p)) == 0 &&
          nodus_seg_path(G.export_dir, 1, NODUS_SEG_F_IDX, ref, sizeof(ref))
              == 0 && files_equal(p, ref), "and its index");
    free(ans2);
    free(ans);
    return 0;
}

/* ══ resume ════════════════════════════════════════════════════════════ */

static int t_resume(void) {
    char dir[512], p[NODUS_SEG_PATH_MAX], ref[NODUS_SEG_PATH_MAX];
    uint8_t *ans = malloc(NODUS_STFETCH_MSG_MAX);
    CHECK(ans != NULL, "alloc");
    CHECK(mk_sub("resume", dir, sizeof(dir)) == 0, "dir");
    CHECK(nodus_seg_path(dir, 1, NODUS_SEG_F_DAT_TMP, p, sizeof(p)) == 0,
          "path");

    /* download up to the middle of block 1007 (2 parts): header + part 0 */
    nodus_seg_build_t *b = NULL;
    CHECK(nodus_seg_build_open(dir, 1, G.db, &b) == 0 &&
          nodus_seg_build_resume_step(b, 1) == 1, "open");
    for (;;) {
        uint64_t h = 0;
        uint32_t part = 0;
        bool nh = false;
        CHECK(nodus_seg_build_next(b, &h, &part, &nh) == 0, "next");
        if (h == 1007 && part == 1) break;
        CHECK(fetch_one(b, G.export_dir, NULL, ans, 0) == 0, "fetch");
    }
    nodus_seg_build_free(b);                     /* the "crash" */
    {
        /* a torn tail: half a length prefix */
        FILE *f = fopen(p, "ab");
        CHECK(f && fwrite("\x00\x01", 1, 2, f) == 2, "tear");
        fclose(f);
    }
    CHECK(nodus_seg_build_open(dir, 1, G.db, &b) == 0, "reopen");
    int rc;
    while ((rc = nodus_seg_build_resume_step(b, 64)) == 0) { }
    CHECK(rc == 1, "scan over");
    {
        uint64_t h = 0;
        uint32_t part = 0;
        bool nh = false;
        CHECK(nodus_seg_build_next(b, &h, &part, &nh) == 0 && h == 1007 &&
              part == 0 && nh,
              "cut to the last complete record: block 1007 again, header "
              "needed");
    }
    while ((rc = fetch_one(b, G.export_dir, NULL, ans, 0)) == 0) { }
    CHECK(nodus_seg_build_finish(b) == 0, "finished after the restart");
    CHECK(nodus_seg_path(dir, 1, NODUS_SEG_F_DAT, p, sizeof(p)) == 0 &&
          nodus_seg_path(G.export_dir, 1, NODUS_SEG_F_DAT, ref, sizeof(ref))
              == 0 && files_equal(p, ref),
          "byte-identical to the export");

    /* a partial file with a record tampered ON DISK is cut at it */
    char dir2[512];
    CHECK(mk_sub("resume2", dir2, sizeof(dir2)) == 0, "dir2");
    CHECK(nodus_seg_build_open(dir2, 1, G.db, &b) == 0 &&
          nodus_seg_build_resume_step(b, 1) == 1, "open");
    CHECK(nodus_seg_export_step(b, &G.store, 100, NULL) == 0, "100 heights");
    nodus_seg_build_free(b);
    CHECK(nodus_seg_path(dir2, 1, NODUS_SEG_F_DAT_TMP, p, sizeof(p)) == 0,
          "path");
    {
        /* flip the last byte of the file: inside record 100's last part */
        size_t l = 0;
        uint8_t *x = slurp(p, &l);
        CHECK(x && l > 100, "partial");
        x[l - 1] ^= 0x01;
        FILE *f = fopen(p, "wb");
        CHECK(f && fwrite(x, 1, l, f) == l, "rewrite");
        fclose(f);
        free(x);
    }
    CHECK(nodus_seg_build_open(dir2, 1, G.db, &b) == 0, "reopen");
    while ((rc = nodus_seg_build_resume_step(b, 7)) == 0) { }
    {
        uint64_t h = 0;
        uint32_t part = 0;
        bool nh = false;
        CHECK(rc == 1 && nodus_seg_build_next(b, &h, &part, &nh) == 0 &&
              h == 100 && part == 0 && nh,
              "the tampered record 100 is cut, 1 … 99 kept");
    }
    nodus_seg_build_discard(b);

    /* K8a: a torn VALIDATOR-SET record — an export that wrote every
     * record, "crashed" before the publish and lost the tail of the set
     * record — is cut at the START of the commit record (the two are one
     * unit); both are added again */
    char dir3[512];
    CHECK(mk_sub("resume3", dir3, sizeof(dir3)) == 0, "dir3");
    CHECK(nodus_seg_build_open(dir3, 1, G.db, &b) == 0 &&
          nodus_seg_build_resume_step(b, 1) == 1, "open");
    while ((rc = nodus_seg_export_step(b, &G.store, 4096, NULL)) == 0) { }
    CHECK(rc == 1, "every record written");
    nodus_seg_build_free(b);                     /* the "crash" */
    CHECK(nodus_seg_path(dir3, 1, NODUS_SEG_F_DAT_TMP, p, sizeof(p)) == 0,
          "path");
    struct stat st;
    CHECK(stat(p, &st) == 0, "stat");
    const off_t full = st.st_size;
    const off_t commit_at = full - (off_t)(8u + G.commit_len + G.valset_len);
    CHECK(truncate(p, full - 10) == 0, "tear the set record");
    CHECK(nodus_seg_build_open(dir3, 1, G.db, &b) == 0, "reopen");
    while ((rc = nodus_seg_build_resume_step(b, 4096)) == 0) { }
    {
        uint64_t h = 0;
        uint32_t part = 0;
        bool nh = true;
        CHECK(rc == 1 && nodus_seg_build_next(b, &h, &part, &nh) == 0 &&
              h == P_LEN && part == NODUS_SEG_PART_VALSET && !nh,
              "a torn set record: the set is needed again");
    }
    CHECK(stat(p, &st) == 0 && st.st_size == commit_at,
          "cut at the start of the commit record (commit and set go "
          "together)");
    while ((rc = nodus_seg_export_step(b, &G.store, 4096, NULL)) == 0) { }
    CHECK(rc == 1 && nodus_seg_build_finish(b) == 0, "re-added, published");
    CHECK(nodus_seg_path(dir3, 1, NODUS_SEG_F_DAT, p, sizeof(p)) == 0 &&
          nodus_seg_path(G.export_dir, 1, NODUS_SEG_F_DAT, ref, sizeof(ref))
              == 0 && files_equal(p, ref), "byte-identical to the export");

    /* a set record tampered ON DISK (a key byte): cut the same way */
    CHECK(nodus_seg_delete(dir3, 1) == 0, "start over");
    CHECK(nodus_seg_build_open(dir3, 1, G.db, &b) == 0 &&
          nodus_seg_build_resume_step(b, 1) == 1, "open");
    while ((rc = nodus_seg_export_step(b, &G.store, 4096, NULL)) == 0) { }
    CHECK(rc == 1, "every record written");
    nodus_seg_build_free(b);
    CHECK(nodus_seg_path(dir3, 1, NODUS_SEG_F_DAT_TMP, p, sizeof(p)) == 0,
          "path");
    {
        size_t l = 0;
        uint8_t *x = slurp(p, &l);
        CHECK(x && l == (size_t)full, "partial");
        x[l - G.valset_len + 100] ^= 0x01;      /* validators[0]'s key */
        FILE *f = fopen(p, "wb");
        CHECK(f && fwrite(x, 1, l, f) == l, "rewrite");
        fclose(f);
        free(x);
    }
    CHECK(nodus_seg_build_open(dir3, 1, G.db, &b) == 0, "reopen");
    while ((rc = nodus_seg_build_resume_step(b, 4096)) == 0) { }
    CHECK(rc == 1 && stat(p, &st) == 0 && st.st_size == commit_at &&
          nodus_seg_build_next(b, &(uint64_t){0}, &(uint32_t){0},
                               &(bool){true}) == 0,
          "a tampered set record: cut at the commit record");

    /* a state store WITHOUT validators(17280) cannot finish the export
     * (K8a rule 4); the set is fetched from a holder, then the commit */
    CHECK(vs_state(false) == 0, "prune validatorsKey:17280");
    {
        nodus_seg_v_t why = NODUS_SEG_V_FAULT;
        CHECK(nodus_seg_export_step(b, &G.store, 4096, &why) == -1 &&
              why == NODUS_SEG_V_OK,
              "the export stops at the set (a missing piece, not a fault)");
        uint64_t h = 0;
        uint32_t part = 0;
        bool nh = true;
        CHECK(nodus_seg_build_next(b, &h, &part, &nh) == 0 &&
              part == NODUS_SEG_PART_VALSET, "the set is still needed");
    }
    CHECK(fetch_one(b, G.export_dir, NULL, ans, 0) == 0,
          "the set fetched (0x73 selector 0xFFFFFFFE) from the held file");
    CHECK(fetch_one(b, G.export_dir, NULL, ans, 0) == 0,
          "then the commit, verified against it");
    CHECK(vs_state(true) == 0, "restore validatorsKey:17280");
    CHECK(nodus_seg_build_finish(b) == 0, "published without the state row");
    CHECK(nodus_seg_path(dir3, 1, NODUS_SEG_F_DAT, p, sizeof(p)) == 0 &&
          files_equal(p, ref), "byte-identical to the export");

    /* bytes after a good commit + set pair are cut, the pair kept */
    CHECK(nodus_seg_delete(dir3, 1) == 0, "start over");
    CHECK(nodus_seg_build_open(dir3, 1, G.db, &b) == 0 &&
          nodus_seg_build_resume_step(b, 1) == 1, "open");
    while ((rc = nodus_seg_export_step(b, &G.store, 4096, NULL)) == 0) { }
    nodus_seg_build_free(b);
    CHECK(nodus_seg_path(dir3, 1, NODUS_SEG_F_DAT_TMP, p, sizeof(p)) == 0,
          "path");
    {
        FILE *f = fopen(p, "ab");
        CHECK(f && fwrite("\x00\x00\x00\x07xyz", 1, 7, f) == 7, "append");
        fclose(f);
    }
    CHECK(nodus_seg_build_open(dir3, 1, G.db, &b) == 0, "reopen");
    while ((rc = nodus_seg_build_resume_step(b, 4096)) == 0) { }
    CHECK(rc == 1 && stat(p, &st) == 0 && st.st_size == full &&
          nodus_seg_build_next(b, &(uint64_t){0}, &(uint32_t){0},
                               &(bool){false}) == 1,
          "trailing bytes cut, the verified pair kept: complete");
    CHECK(nodus_seg_build_finish(b) == 0, "published");
    free(ans);
    return 0;
}

/* ══ hash_src ══════════════════════════════════════════════════════════ */

/* A hash source that is not the ledger: the fixture's G.v2 array (the
 * same hashes the fixture wrote to v2_blocks). One height may be
 * answered wrong (first byte flipped), absent (1) or as a fault (-1);
 * 0 = no such height. */
typedef struct {
    uint8_t (*v2)[64];
    uint64_t top;                       /* the highest height it knows    */
    uint64_t wrong_at, absent_at, fault_at;
    uint64_t calls;
} arr_src_t;

static int arr_hash_at(void *ctx, uint64_t h, uint8_t out[64]) {
    arr_src_t *s = ctx;
    if (!s) return -1;
    s->calls++;
    if (h == s->fault_at) return -1;
    if (h == 0 || h > s->top || h == s->absent_at) return 1;
    memcpy(out, s->v2[h], 64);
    if (h == s->wrong_at) out[0] ^= 0x01;
    return 0;
}

static arr_src_t arr_honest(void) {
    arr_src_t a = { G.v2, P_LEN + 1, 0, 0, 0, 0 };
    return a;
}

/* Export segment 1 into `dir` through nodus_seg_build_open_src, finish. */
static int export_all_src(const char *dir, const nodus_seg_hash_src_t *src) {
    nodus_seg_build_t *b = NULL;
    if (nodus_seg_build_open_src(dir, 1, src, &b) != 0) return -1;
    while (nodus_seg_build_resume_step(b, 4096) == 0) { }
    for (;;) {
        int rc = nodus_seg_export_step(b, &G.store, 4096, NULL);
        if (rc == 1) break;
        if (rc < 0) { nodus_seg_build_free(b); return -1; }
    }
    return nodus_seg_build_finish(b);
}

/* The three published files of segment 1 in `dir` equal the export's. */
static int same_as_export(const char *dir) {
    static const nodus_seg_file_t f[3] = {
        NODUS_SEG_F_DAT, NODUS_SEG_F_IDX, NODUS_SEG_F_OK };
    char a[NODUS_SEG_PATH_MAX], e[NODUS_SEG_PATH_MAX];
    for (int i = 0; i < 3; i++) {
        if (nodus_seg_path(dir, 1, f[i], a, sizeof(a)) != 0 ||
            nodus_seg_path(G.export_dir, 1, f[i], e, sizeof(e)) != 0 ||
            !files_equal(a, e))
            return 0;
    }
    return 1;
}

/* A fresh build of segment 1 in `dir` (through `src`, or through the
 * ledger `G.db` when src is NULL) offered header(2) for height 1: the
 * verdict and the .dat.tmp size after it. The build is discarded. */
static int first_header(const char *dir, const nodus_seg_hash_src_t *src,
                        const uint8_t *hb, size_t hl, nodus_seg_v_t *v,
                        uint64_t *size) {
    char p[NODUS_SEG_PATH_MAX];
    struct stat st;
    nodus_seg_build_t *b = NULL;
    int rc = src ? nodus_seg_build_open_src(dir, 1, src, &b)
                 : nodus_seg_build_open(dir, 1, G.db, &b);
    if (rc != 0) return -1;
    if (nodus_seg_build_resume_step(b, 1) != 1) {
        nodus_seg_build_discard(b);
        return -1;
    }
    *v = nodus_seg_build_put_header(b, 1, hb, hl);
    rc = nodus_seg_path(dir, 1, NODUS_SEG_F_DAT_TMP, p, sizeof(p)) == 0 &&
         stat(p, &st) == 0 ? 0 : -1;
    *size = rc == 0 ? (uint64_t)st.st_size : 0;
    nodus_seg_build_discard(b);
    return rc;
}

/* The ledger row v2_blocks[h]: replaced by `id`, or deleted (id NULL). */
static int ledger_row(uint64_t h, const uint8_t *id) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(G.db, "DELETE FROM v2_blocks WHERE "
                           "global_height = ?1", -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)h);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) return -1;
    return id ? v2_put(G.db, h, id) : 0;
}

/* The ledger read fault: v2_blocks renamed away (on) and back (off). */
static int ledger_fault(bool on) {
    return sqlite3_exec(G.db, on ? "ALTER TABLE v2_blocks RENAME TO "
                                   "v2_blocks_off"
                                 : "ALTER TABLE v2_blocks_off RENAME TO "
                                   "v2_blocks", NULL, NULL, NULL)
               == SQLITE_OK ? 0 : -1;
}

static int t_hash_src(void) {
    char d1[512], d2[512], d3[512], d4[512];
    nodus_seg_build_t *b = NULL;
    CHECK(mk_sub("src_array", d1, sizeof(d1)) == 0 &&
          mk_sub("src_ledger", d2, sizeof(d2)) == 0 &&
          mk_sub("src_refuse", d3, sizeof(d3)) == 0 &&
          mk_sub("src_resume", d4, sizeof(d4)) == 0, "dirs");

    /* NULL sources are refused before anything is touched */
    nodus_seg_hash_src_t none = { NULL, NULL };
    CHECK(nodus_seg_build_open_src(d3, 1, NULL, &b) == -1 && b == NULL,
          "NULL source");
    CHECK(nodus_seg_build_open_src(d3, 1, &none, &b) == -1 && b == NULL,
          "NULL hash_at");
    CHECK(nodus_seg_build_open(d3, 1, NULL, &b) == -1 && b == NULL,
          "NULL ledger");

    /* (1) the array source and the explicit ledger source build files
     * byte-identical to the export through nodus_seg_build_open */
    arr_src_t a = arr_honest();
    nodus_seg_hash_src_t sa = { &a, arr_hash_at };
    CHECK(export_all_src(d1, &sa) == 0, "export through the array source");
    CHECK(a.calls > 0, "the array source was asked");
    CHECK(nodus_seg_held(d1, 1) == 1 && same_as_export(d1),
          "array source: .dat / .idx / .ok byte-identical to the ledger "
          "build");
    nodus_seg_hash_src_t sl = nodus_seg_hash_src_ledger(G.db);
    CHECK(sl.ctx == (void *)G.db && sl.hash_at != NULL, "ledger source");
    CHECK(export_all_src(d2, &sl) == 0 && nodus_seg_held(d2, 1) == 1 &&
          same_as_export(d2),
          "explicit ledger source: byte-identical to the ledger build");

    /* (2) a wrong hash refuses the honest header exactly as a wrong
     * ledger row does; nothing is written */
    uint8_t hb[NODUS_SEG_HEADER_MAX], bad[64];
    size_t hl = 0;
    nodus_seg_v_t v = NODUS_SEG_V_OK, vl = NODUS_SEG_V_OK;
    uint64_t sz = 0, szl = 0;
    CHECK(piece(1, 0, hb, &hl, NULL, NULL) == 0, "header(2)");
    a = arr_honest();
    CHECK(first_header(d3, &sa, hb, hl, &v, &sz) == 0 &&
          v == NODUS_SEG_V_OK && sz == NODUS_SEG_DATA_HDR_LEN + 16u + hl,
          "control: the honest source accepts header(2) and writes it");
    for (uint64_t wh = 1; wh <= 2; wh++) {
        /* wh = 2: cmt_header_hash(header(2)) != the hash at 2;
         * wh = 1: header(2).last_block_id != the hash at 1 */
        const nodus_seg_v_t want = wh == 2 ? NODUS_SEG_V_HEADER_HASH
                                           : NODUS_SEG_V_BLOCK_ID;
        a = arr_honest();
        a.wrong_at = wh;
        int r = first_header(d3, &sa, hb, hl, &v, &sz);
        CHECK(r == 0 && v == want && sz == NODUS_SEG_DATA_HDR_LEN,
              "a wrong hash refuses the header, nothing written");
        memcpy(bad, G.v2[wh], 64);
        bad[0] ^= 0x01;
        int t = ledger_row(wh, bad);
        r = t == 0 ? first_header(d3, NULL, hb, hl, &vl, &szl) : -1;
        int u = ledger_row(wh, G.v2[wh]);             /* restore first */
        CHECK(t == 0 && u == 0, "ledger row tamper + restore");
        CHECK(r == 0 && vl == v && szl == sz,
              "a wrong ledger row: the same verdict, nothing written");
    }

    /* (3) absent (1) and fault (-1): the ledger's no-row and read-fault
     * paths — on a put, and on the resume scan */
    for (uint64_t wh = 1; wh <= 2; wh++) {
        a = arr_honest();
        a.absent_at = wh;
        CHECK(first_header(d3, &sa, hb, hl, &v, &sz) == 0 &&
              v == NODUS_SEG_V_NO_LEDGER && sz == NODUS_SEG_DATA_HDR_LEN,
              "absent: V_NO_LEDGER, nothing written");
        int t = ledger_row(wh, NULL);
        int r = t == 0 ? first_header(d3, NULL, hb, hl, &vl, &szl) : -1;
        int u = ledger_row(wh, G.v2[wh]);
        CHECK(t == 0 && u == 0, "ledger row delete + restore");
        CHECK(r == 0 && vl == v && szl == sz,
              "no ledger row: the same verdict");

        a = arr_honest();
        a.fault_at = wh;
        CHECK(first_header(d3, &sa, hb, hl, &v, &sz) == 0 &&
              v == NODUS_SEG_V_FAULT && sz == NODUS_SEG_DATA_HDR_LEN,
              "fault: V_FAULT, nothing written");
    }
    {
        int t = ledger_fault(true);
        int r = t == 0 ? first_header(d3, NULL, hb, hl, &vl, &szl) : -1;
        int u = t == 0 ? ledger_fault(false) : 0;
        CHECK(t == 0 && u == 0, "ledger table off + back");
        CHECK(r == 0 && vl == NODUS_SEG_V_FAULT &&
              szl == NODUS_SEG_DATA_HDR_LEN,
              "a ledger read fault: the same verdict");
        /* the ledger source over no database answers -1 everywhere */
        nodus_seg_hash_src_t s0 = nodus_seg_hash_src_ledger(NULL);
        CHECK(first_header(d3, &s0, hb, hl, &v, &sz) == 0 &&
              v == NODUS_SEG_V_FAULT && sz == NODUS_SEG_DATA_HDR_LEN,
              "ledger source over NULL: V_FAULT, nothing written");
    }

    /* the resume scan: a partial file (heights 1 … 3) is the node's
     * problem, not the file's, when the source is absent or faults —
     * -1, the file is not cut */
    uint8_t *ans = malloc(NODUS_STFETCH_MSG_MAX);
    CHECK(ans != NULL, "alloc");
    a = arr_honest();
    CHECK(nodus_seg_build_open_src(d4, 1, &sa, &b) == 0 &&
          nodus_seg_build_resume_step(b, 1) == 1, "open");
    for (;;) {
        uint64_t h = 0;
        uint32_t part = 0;
        bool nh = false;
        CHECK(nodus_seg_build_next(b, &h, &part, &nh) == 0, "next");
        if (h == 4) break;
        CHECK(fetch_one(b, G.export_dir, NULL, ans, 0) == 0, "fetch");
    }
    nodus_seg_build_free(b);
    free(ans);
    char p[NODUS_SEG_PATH_MAX];
    struct stat st;
    CHECK(nodus_seg_path(d4, 1, NODUS_SEG_F_DAT_TMP, p, sizeof(p)) == 0 &&
          stat(p, &st) == 0, "partial file");
    const off_t partial = st.st_size;
    for (int mode = 0; mode < 4; mode++) {
        /* 0 array absent, 1 array fault, 2 ledger no row, 3 ledger fault */
        int t = 0, rc = 0;
        a = arr_honest();
        if (mode == 0) a.absent_at = 2;
        if (mode == 1) a.fault_at = 2;
        if (mode == 2) t = ledger_row(2, NULL);
        if (mode == 3) t = ledger_fault(true);
        b = NULL;
        int o = t == 0 ? (mode < 2 ? nodus_seg_build_open_src(d4, 1, &sa, &b)
                                   : nodus_seg_build_open(d4, 1, G.db, &b))
                       : -1;
        if (o == 0) rc = nodus_seg_build_resume_step(b, 4096);
        nodus_seg_build_free(b);
        int u = 0;
        if (mode == 2) u = ledger_row(2, G.v2[2]);
        if (mode == 3 && t == 0) u = ledger_fault(false);
        CHECK(t == 0 && u == 0, "ledger change + restore");
        CHECK(o == 0 && rc == -1, "the resume scan returns -1");
        CHECK(stat(p, &st) == 0 && st.st_size == partial,
              "the partial file is not cut");
    }
    a = arr_honest();
    CHECK(nodus_seg_build_open_src(d4, 1, &sa, &b) == 0, "reopen");
    int rc;
    while ((rc = nodus_seg_build_resume_step(b, 4096)) == 0) { }
    uint64_t nh_h = 0;
    CHECK(rc == 1 && nodus_seg_build_next(b, &nh_h, &(uint32_t){0},
                                          &(bool){false}) == 0 &&
          nh_h == 4, "the honest source resumes at height 4");
    nodus_seg_build_discard(b);
    return 0;
}

/* ══ hashlist_build, file_check (storage package 5) ═════════════════════
 * The portable fetch client (storage/nodus_seg_fetch.h) over a REAL, whole
 * segment: the hash list from ONE table-6 answer as the build's hash source
 * (plan 5.4 "The hashes", T8: "right one builds a file"), and a file that is
 * already on disk (5.4 last paragraph, T7: "a copied-in or damaged file on
 * disk is not used"). The peer is the serving side's own answer builder over
 * the fixture store — exactly the bytes a full node sends. */

typedef struct {
    nodus_cmt_store_t *store;
    uint8_t  reply[NODUS_STFETCH_MSG_MAX];
    size_t   reply_len;
    int      have_reply;
    unsigned sends;
    uint64_t min_h;
} fh_t;

static fh_t FH;
static const char FH_ID[65] =
    "abababababababababababababababababababababababababababababababab";

static int fh_holders(void *c, uint64_t k, int prev, uint8_t (*fp)[64],
                      size_t cap, size_t *n) {
    (void)c; (void)k; (void)prev; (void)fp; (void)cap;
    *n = 0;
    return 0;
}
static int fh_peer_count(void *c) { (void)c; return 1; }
static int fh_peer_id(void *c, int i, char out[NODUS_SEG_FETCH_PEER_ID_CAP]) {
    (void)c;
    if (i != 0) return 0;
    memcpy(out, FH_ID, NODUS_SEG_FETCH_PEER_ID_CAP);
    return 1;
}
static int fh_connected(void *c, const char *id) {
    (void)c;
    return strcmp(id, FH_ID) == 0;
}
static int fh_send(void *c, const char *id, const uint8_t *msg, size_t len) {
    nodus_stfetch_req_t r;
    (void)c;
    if (strcmp(id, FH_ID) != 0 || nodus_stfetch_req_decode(msg, len, &r) != 0)
        return 0;
    FH.sends++;
    if (FH.min_h == 0 || r.h < FH.min_h) FH.min_h = r.h;
    FH.have_reply = nodus_stfetch_answer_build(FH.store, NULL, &r, FH.reply,
                                               sizeof(FH.reply), &FH.reply_len)
                        == NODUS_STFETCH_OK;
    return 1;
}

/* Fetch the rest of `b` from the fixture store through the client, bounded.
 * @return 0 COMPLETE / 1 not complete within the bound / -1 fault. */
static int fh_run(nodus_seg_build_t *b, int bound) {
    nodus_seg_fetch_host_t host;
    uint8_t me[64];
    nodus_seg_fetch_t *f;
    int64_t now = 100000;
    int rc = 1;
    memset(&host, 0, sizeof(host));
    host.holders = fh_holders;
    host.peer_count = fh_peer_count;
    host.peer_id = fh_peer_id;
    host.connected = fh_connected;
    host.send = fh_send;
    memset(me, 0x55, sizeof(me));
    FH.store = &G.store;
    FH.have_reply = 0;
    FH.sends = 0;
    FH.min_h = 0;
    f = nodus_seg_fetch_new(&host, me);
    if (!f) return -1;
    nodus_seg_fetch_bind(f, b);
    for (int i = 0; i < bound && rc == 1; i++) {
        nodus_seg_fetch_ev_t ev = nodus_seg_fetch_tick(f, now);
        if (ev == NODUS_SEG_FETCH_EV_NONE && FH.have_reply) {
            FH.have_reply = 0;
            (void)nodus_seg_fetch_on_message(f, FH_ID, FH.reply, FH.reply_len,
                                             now, &ev);
        }
        if (ev == NODUS_SEG_FETCH_EV_COMPLETE) rc = 0;
        else if (ev == NODUS_SEG_FETCH_EV_FAULT) rc = -1;
        now += 1;
    }
    nodus_seg_fetch_unbind(f);
    nodus_seg_fetch_free(f);
    return rc;
}

/* a complete segment 1 from the fixture: the P hashes, Root(1), the hash of
 * height P + 1 */
static int t_hashlist_build(void) {
    char dir[512];
    uint8_t root[64];
    nodus_seg_hashlist_t *l = NULL;
    nodus_seg_build_t *b = NULL;
    nodus_seg_hash_src_t src;
    unsigned parts2 = 0;

    CHECK(dna_v2_segment_root(1, (const uint8_t (*)[64])G.v2[1], root) == 0,
          "Root(1) over the fixture's block ids");
    CHECK(nodus_seg_hashlist_new(1, G.v2[1], (size_t)P_LEN * 64u, root,
                                 G.v2[P_LEN + 1], NODUS_HL_NEXT_DOWNLOADER, &l)
              == NODUS_HL_OK && l, "the list from ONE answer is accepted");
    /* the same list with one hash changed does not build a file */
    {
        uint8_t *bad = malloc((size_t)P_LEN * 64u);
        nodus_seg_hashlist_t *x = NULL;
        CHECK(bad != NULL, "alloc");
        memcpy(bad, G.v2[1], (size_t)P_LEN * 64u);
        bad[(size_t)(P_LEN / 2) * 64u] ^= 1;
        CHECK(nodus_seg_hashlist_new(1, bad, (size_t)P_LEN * 64u, root,
                                     G.v2[P_LEN + 1], NODUS_HL_NEXT_DOWNLOADER, &x)
                  == NODUS_HL_ROOT && !x, "a changed list is refused (Root)");
        free(bad);
    }
    CHECK(mk_sub("hl_build", dir, sizeof(dir)) == 0, "dir");
    src = nodus_seg_hashlist_src(l);
    CHECK(nodus_seg_build_open_src(dir, 1, &src, &b) == 0 && b &&
          nodus_seg_build_resume_step(b, 1) == 1, "open over the list");
    CHECK(fh_run(b, 100000) == 0, "every piece fetched and verified against the list");
    for (uint64_t h = 7; h <= P_LEN; h += 1000) parts2++;
    CHECK(FH.sends == (unsigned)P_LEN + parts2 + 2u,
          "one request per part, the set and the commit");
    CHECK(nodus_seg_build_finish(b) == 0, "published");
    CHECK(same_as_export(dir), ".dat / .idx / .ok equal the full node's export");
    nodus_seg_hashlist_free(l);
    return 0;
}

static int copy_file(const char *from, const char *to) {
    size_t n = 0;
    uint8_t *b = slurp(from, &n);
    FILE *f;
    int ok;
    if (!b) return -1;
    f = fopen(to, "wb");
    ok = f && fwrite(b, 1, n, f) == n;
    if (f && fclose(f) != 0) ok = 0;
    free(b);
    return ok ? 0 : -1;
}

/* segment 1 as the export published it, copied into `dir` */
static int copy_published(const char *dir) {
    static const nodus_seg_file_t f[3] = {
        NODUS_SEG_F_DAT, NODUS_SEG_F_IDX, NODUS_SEG_F_OK };
    char a[NODUS_SEG_PATH_MAX], e[NODUS_SEG_PATH_MAX];
    for (int i = 0; i < 3; i++)
        if (nodus_seg_path(G.export_dir, 1, f[i], e, sizeof(e)) != 0 ||
            nodus_seg_path(dir, 1, f[i], a, sizeof(a)) != 0 ||
            copy_file(e, a) != 0)
            return -1;
    return 0;
}

/* the crash seam: the n-th unlink or rename of the file layer fails without
 * doing anything (the process died before it) */
static int g_crash_at, g_ops;
int __real_nodus_fs_unlink_if_exists(const char *path);
int __wrap_nodus_fs_unlink_if_exists(const char *path);
int __wrap_nodus_fs_unlink_if_exists(const char *path) {
    g_ops++;
    if (g_crash_at && g_ops == g_crash_at) { errno = EIO; return -1; }
    return __real_nodus_fs_unlink_if_exists(path);
}
int __real_nodus_fs_rename(const char *from, const char *to);
int __wrap_nodus_fs_rename(const char *from, const char *to);
int __wrap_nodus_fs_rename(const char *from, const char *to) {
    g_ops++;
    if (g_crash_at && g_ops == g_crash_at) { errno = EIO; return -1; }
    return __real_nodus_fs_rename(from, to);
}

/* open the segment of `dir` as a checked build and finish it from the file
 * alone (no peer): 0 published / -1 */
static int recover_and_publish(const char *dir) {
    nodus_seg_hash_src_t src = nodus_seg_hash_src_ledger(G.db);
    nodus_seg_build_t *b = NULL;
    uint64_t h = 0;
    uint32_t part = 0;
    bool nh = false;
    if (nodus_seg_open_checked(dir, 1, &src, &b) != 0 || !b) return -1;
    while (nodus_seg_build_resume_step(b, 4096) == 0) { }
    if (nodus_seg_build_next(b, &h, &part, &nh) != 1) {
        nodus_seg_build_free(b);
        return -1;
    }
    return nodus_seg_build_finish(b);
}

static int t_file_check(void) {
    char dir[512], path[NODUS_SEG_PATH_MAX];
    uint8_t root[64];
    nodus_seg_hash_src_t src = nodus_seg_hash_src_ledger(G.db);
    nodus_seg_build_t *b = NULL;
    uint64_t h = 0;
    uint32_t part = 0;
    bool nh = false;

    CHECK(dna_v2_segment_root(1, (const uint8_t (*)[64])G.v2[1], root) == 0, "Root(1)");

    /* the decision: held and recorded with THIS root is used as it is, any
     * other held file is checked */
    CHECK(nodus_seg_file_use(nodus_seg_held(G.export_dir, 1), 1, root, root) ==
          NODUS_SEG_FILE_USE, "completed by this program with this Root(k): used");
    CHECK(nodus_seg_file_use(1, 0, NULL, root) == NODUS_SEG_FILE_CHECK,
          "copied in / database lost: checked");

    /* (1) a good copied file becomes held WITHOUT ONE REQUEST */
    CHECK(mk_sub("fc_good", dir, sizeof(dir)) == 0, "dir");
    CHECK(copy_published(dir) == 0 && nodus_seg_held(dir, 1) == 1, "a copy, held");
    CHECK(nodus_seg_open_checked(dir, 1, &src, &b) == 0 && b, "opened as a build");
    CHECK(nodus_seg_held(dir, 1) == 0, "during the check the segment is not held");
    while (nodus_seg_build_resume_step(b, 4096) == 0) { }
    CHECK(nodus_seg_build_next(b, &h, &part, &nh) == 1,
          "the resume scan verified every record: nothing is missing");
    {
        nodus_seg_fetch_host_t host;
        uint8_t me[64];
        nodus_seg_fetch_t *f;
        nodus_seg_fetch_ev_t ev;
        memset(&host, 0, sizeof(host));
        host.holders = fh_holders;
        host.peer_count = fh_peer_count;
        host.peer_id = fh_peer_id;
        host.connected = fh_connected;
        host.send = fh_send;
        memset(me, 0x55, sizeof(me));
        FH.store = &G.store;
        FH.sends = 0;
        f = nodus_seg_fetch_new(&host, me);
        CHECK(f != NULL, "client");
        nodus_seg_fetch_bind(f, b);
        ev = nodus_seg_fetch_tick(f, 1000);
        CHECK(ev == NODUS_SEG_FETCH_EV_COMPLETE && FH.sends == 0,
              "COMPLETE at once, not one request was sent");
        nodus_seg_fetch_unbind(f);
        nodus_seg_fetch_free(f);
    }
    CHECK(nodus_seg_build_finish(b) == 0 && nodus_seg_held(dir, 1) == 1 &&
          same_as_export(dir), "held again, the bytes of the published file");

    /* (2) a file damaged near its end: cut THERE, only the rest is fetched */
    {
        const uint64_t hd = P_LEN - 10u;
        uint8_t idx[28 + 12 + 1];
        char idxp[NODUS_SEG_PATH_MAX];
        uint64_t off = 0;
        int fd;
        uint64_t sz = 0;
        CHECK(mk_sub("fc_bad", dir, sizeof(dir)) == 0, "dir");
        CHECK(copy_published(dir) == 0, "a copy");
        CHECK(nodus_seg_path(dir, 1, NODUS_SEG_F_IDX, idxp, sizeof(idxp)) == 0 &&
              (fd = nodus_fs_open_read(idxp)) >= 0 &&
              nodus_fs_pread_all(fd, idx, 12, 28u + (hd - 1u) * 12u) == 0,
              "the index entry of height P - 10");
        nodus_fs_close(fd);
        for (int i = 0; i < 8; i++) off = (off << 8) | idx[i];
        CHECK(nodus_seg_path(dir, 1, NODUS_SEG_F_DAT, path, sizeof(path)) == 0 &&
              (fd = nodus_fs_open_rw_create(path)) >= 0, "the data file");
        {
            uint8_t byte = 0;
            CHECK(nodus_fs_pread_all(fd, &byte, 1, off + 20u) == 0, "read a byte");
            byte ^= 0x5a;
            CHECK(nodus_fs_pwrite_all(fd, &byte, 1, off + 20u) == 0, "damage it");
        }
        nodus_fs_close(fd);
        CHECK(nodus_seg_held(dir, 1) == 1, "the marker still says held (a damaged file)");
        CHECK(nodus_seg_open_checked(dir, 1, &src, &b) == 0 && b, "opened as a build");
        while (nodus_seg_build_resume_step(b, 4096) == 0) { }
        CHECK(nodus_seg_build_next(b, &h, &part, &nh) == 0 && h == hd && part == 0 && nh,
              "the scan stopped AT the damaged height, everything before it kept");
        CHECK(nodus_seg_path(dir, 1, NODUS_SEG_F_DAT_TMP, path, sizeof(path)) == 0 &&
              (fd = nodus_fs_open_read(path)) >= 0 && nodus_fs_size(fd, &sz) == 0,
              "the partial file");
        nodus_fs_close(fd);
        CHECK(sz == off, "cut exactly at the damaged record");
        CHECK(fh_run(b, 5000) == 0, "the rest is fetched");
        CHECK(FH.min_h == hd, "no request below the damaged height");
        CHECK(FH.sends == (unsigned)(P_LEN - hd + 1u) + 2u,
              "one request per height from there (no extra parts in this range), the set and the commit");
        CHECK(nodus_seg_build_finish(b) == 0 && same_as_export(dir),
              "published, byte for byte the original file");
    }

    /* (3) a crash at each step of taking the file out of the published state */
    {
        int n_ops;
        CHECK(mk_sub("fc_count", dir, sizeof(dir)) == 0 && copy_published(dir) == 0, "dir");
        g_ops = 0;
        g_crash_at = 0;
        CHECK(nodus_seg_open_checked(dir, 1, &src, &b) == 0 && b, "count the steps");
        n_ops = g_ops;
        nodus_seg_build_free(b);               /* a crash after the move back */
        CHECK(n_ops >= 5 && n_ops < 40, "the steps are counted");
        CHECK(nodus_seg_held(dir, 1) == 0, "the file is not held");
        CHECK(recover_and_publish(dir) == 0 && nodus_seg_held(dir, 1) == 1 &&
              same_as_export(dir),
              "after a crash AFTER the move back the file is checked again and published");
        for (int n = 1; n <= n_ops; n++) {
            char nm[24];
            int held;
            snprintf(nm, sizeof(nm), "fc_crash%d", n);
            CHECK(mk_sub(nm, dir, sizeof(dir)) == 0 && copy_published(dir) == 0, "dir");
            g_ops = 0;
            g_crash_at = n;
            CHECK(nodus_seg_open_checked(dir, 1, &src, &b) == -1 && !b,
                  "the step that crashed refused the open");
            g_crash_at = 0;
            held = nodus_seg_held(dir, 1);
            CHECK(held == 0 || held == 1, "either still published or not held (never a half state)");
            if (held == 1) CHECK(same_as_export(dir), "still published: the files untouched");
            CHECK(recover_and_publish(dir) == 0 && nodus_seg_held(dir, 1) == 1 &&
                  same_as_export(dir),
                  "a restart ends with the published file, the same bytes");
        }
    }
    return 0;
}

/* ══ the witness fixture (serve_refusals, overlap_delete) ══════════════ */

static int w_open(nodus_witness_t **out) {
    nodus_witness_t *w = calloc(1, sizeof(*w));
    if (!w) return -1;
    if (sqlite3_open(":memory:", &w->db) != SQLITE_OK ||
        sqlite3_exec(w->db, NODUS_V2_STSETS_DDL, NULL, NULL, NULL) != SQLITE_OK ||
        sqlite3_exec(w->db, NODUS_V2_STMEMB_DDL, NULL, NULL, NULL) != SQLITE_OK ||
        sqlite3_exec(w->db, NODUS_V2_STSEGS_DDL, NULL, NULL, NULL) != SQLITE_OK ||
        sqlite3_exec(w->db, NODUS_V2_STORAGE_DDL, NULL, NULL, NULL) != SQLITE_OK ||
        sqlite3_exec(w->db, "CREATE TABLE v2_blocks (global_height INTEGER "
                     "PRIMARY KEY, block_id BLOB NOT NULL)", NULL, NULL,
                     NULL) != SQLITE_OK) {
        sqlite3_close(w->db);
        free(w);
        return -1;
    }
    *out = w;
    return 0;
}

static void w_close(nodus_witness_t *w) {
    if (!w) return;
    sqlite3_close(w->db);
    free(w);
}

static int w_exec(nodus_witness_t *w, const char *sql, uint64_t a,
                  const uint8_t *blob, int blen, uint64_t b) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)a);
    if (blob) sqlite3_bind_blob(st, 2, blob, blen, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 3, (sqlite3_int64)b);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    return rc == SQLITE_DONE ? 0 : -1;
}

/* storage_set(H) of n members (sorted here) with their frozen streaks. */
static int w_set(nodus_witness_t *w, uint64_t H, uint8_t (*fps)[64],
                 uint32_t *streak, size_t n) {
    for (size_t i = 1; i < n; i++)
        for (size_t j = i; j > 0 && memcmp(fps[j - 1], fps[j], 64) > 0; j--) {
            uint8_t t[64];
            uint32_t s = streak[j];
            memcpy(t, fps[j], 64);
            memcpy(fps[j], fps[j - 1], 64);
            memcpy(fps[j - 1], t, 64);
            streak[j] = streak[j - 1];
            streak[j - 1] = s;
        }
    uint8_t sh[64];
    if (dna_v2_storage_set_hash(H, (const uint8_t (*)[64])fps, n, sh) != 0 ||
        w_exec(w, "INSERT INTO v2_storage_sets VALUES (?1, ?2, ?3)", H, sh,
               64, n) != 0)
        return -1;
    for (size_t i = 0; i < n; i++)
        if (w_exec(w, "INSERT INTO v2_storage_set_members VALUES (?1, ?2, ?3, "
                   "0)", H, fps[i], 64, streak[i]) != 0)
            return -1;
    return 0;
}

static int w_registry(nodus_witness_t *w, const uint8_t fp[64], int status) {
    uint8_t *pk = calloc(1, 2592);
    sqlite3_stmt *st = NULL;
    int ret = -1;
    if (!pk) return -1;
    if (sqlite3_prepare_v2(w->db, "INSERT OR REPLACE INTO v2_storage_nodes "
                           "VALUES (?1, ?2, ?1, 1000000, ?3, 1, 0, 0, 0)", -1,
                           &st, NULL) == SQLITE_OK) {
        sqlite3_bind_blob(st, 1, fp, 64, SQLITE_TRANSIENT);
        sqlite3_bind_blob(st, 2, pk, 2592, SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 3, status);
        ret = sqlite3_step(st) == SQLITE_DONE ? 0 : -1;
    }
    sqlite3_finalize(st);
    free(pk);
    return ret;
}

/* ══ serve_refusals ════════════════════════════════════════════════════ */

static int t_serve_refusals(void) {
    nodus_witness_t *w = NULL;
    CHECK(w_open(&w) == 0, "witness database");
    uint8_t me[64], other[64], root[64];
    fill(me, 64, 0x11);
    fill(other, 64, 0x99);
    fill(root, 64, 0x5E);
    uint8_t *out = malloc(NODUS_STFETCH_MSG_MAX);
    size_t len = 0;
    CHECK(out != NULL, "alloc");
    nodus_stfetch_req_t r = { 1, 1007, 1, NODUS_STFETCH_CONT_FIRST };
    const uint64_t H = 30 * E_LEN;
#define SERVE(dir) nodus_witness_stfetch_serve(w, NULL, (dir), me, &r, E_LEN, \
                                               out, NODUS_STFETCH_MSG_MAX,   \
                                               &len)
    CHECK(SERVE(G.export_dir) == NODUS_STFETCH_REF_UNKNOWN_SET,
          "no block yet: no epoch");
    {
        sqlite3_stmt *st = NULL;
        CHECK(sqlite3_prepare_v2(w->db, "INSERT INTO v2_blocks VALUES (?1, ?2)",
                                 -1, &st, NULL) == SQLITE_OK, "prepare");
        sqlite3_bind_int64(st, 1, (sqlite3_int64)(H + 5));
        sqlite3_bind_blob(st, 2, root, 64, SQLITE_TRANSIENT);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "tip H + 5");
        sqlite3_finalize(st);
    }
    CHECK(SERVE(G.export_dir) == NODUS_STFETCH_REF_UNKNOWN_SET,
          "no frozen set at H");
    {
        uint8_t m[1][64];
        uint32_t s[1] = { 0 };
        memcpy(m[0], other, 64);
        CHECK(w_set(w, H, m, s, 1) == 0, "set(H) without the requester");
    }
    CHECK(SERVE(G.export_dir) == NODUS_STFETCH_REF_NOT_MEMBER,
          "not in the frozen set");
    CHECK(w_exec(w, "DELETE FROM v2_storage_set_members WHERE epoch_start = ?1",
                 H, NULL, 0, 0) == 0 &&
          w_exec(w, "DELETE FROM v2_storage_sets WHERE epoch_start = ?1", H,
                 NULL, 0, 0) == 0, "drop set(H)");
    {
        uint8_t m[2][64];
        uint32_t s[2] = { 0, 0 };
        memcpy(m[0], other, 64);
        memcpy(m[1], me, 64);
        CHECK(w_set(w, H, m, s, 2) == 0, "set(H) with the requester");
    }
    CHECK(SERVE(G.export_dir) == NODUS_STFETCH_REF_NOT_MEMBER,
          "a member with no registry row");
    CHECK(w_registry(w, me, 2) == 0, "EXITING");
    CHECK(SERVE(G.export_dir) == NODUS_STFETCH_REF_NOT_MEMBER,
          "an EXITING member is not served");
    {
        /* a malformed committed row (status not an INTEGER) is a FAULT,
         * never NOT_MEMBER; the CHECK constraint is lifted only to plant
         * the corruption (w_exec always binds ?1 and ?3: both 0 here) */
        CHECK(sqlite3_exec(w->db, "PRAGMA ignore_check_constraints = ON",
                           NULL, NULL, NULL) == SQLITE_OK, "lift CHECKs");
        CHECK(w_exec(w, "UPDATE v2_storage_nodes SET status = 'ACTIVE' "
                     "WHERE node_fp = ?2 AND ?1 = ?3", 0, me, 64, 0) == 0 &&
              sqlite3_changes(w->db) == 1, "status as TEXT");
        CHECK(SERVE(G.export_dir) == NODUS_STFETCH_REF_FAULT,
              "a TEXT status is a FAULT");
        CHECK(w_exec(w, "UPDATE v2_storage_nodes SET status = X'01' "
                     "WHERE node_fp = ?2 AND ?1 = ?3", 0, me, 64, 0) == 0 &&
              sqlite3_changes(w->db) == 1, "status as BLOB");
        CHECK(SERVE(G.export_dir) == NODUS_STFETCH_REF_FAULT,
              "a BLOB status is a FAULT");
        CHECK(sqlite3_exec(w->db, "PRAGMA ignore_check_constraints = OFF",
                           NULL, NULL, NULL) == SQLITE_OK, "restore CHECKs");
    }
    CHECK(w_registry(w, me, 1) == 0, "ACTIVE");
    CHECK(SERVE(G.export_dir) == NODUS_STFETCH_REF_NOT_PUBLISHED,
          "segment 1 not published");
    CHECK(w_exec(w, "INSERT INTO v2_storage_segments VALUES (?1, ?2, ?3)", 1,
                 root, 64, 2 * E_LEN) == 0, "publish segment 1");
    CHECK(SERVE(NULL) == NODUS_STFETCH_REF_NOT_HELD, "nothing held");
    CHECK(len == 0, "a refusal writes no length");
    /* the file is of this chain only when the ledger has the block it names
     * at its last height: no row there, the question is a fault (-1) */
    CHECK(SERVE(G.export_dir) == NODUS_STFETCH_REF_FAULT && len == 0,
          "no ledger row at the last height: the file's chain is not known");
    CHECK(w_exec(w, "INSERT INTO v2_blocks VALUES (?1, ?2)", P_LEN, G.v2[P_LEN],
                 64, 0) == 0, "the ledger's row of the last height");
    CHECK(SERVE(G.export_dir) == NODUS_STFETCH_OK && len > 0,
          "served from the held file");
    /* another block at that height: the file is complete in itself and of
     * another chain, so it is not held here */
    CHECK(sqlite3_exec(w->db, "UPDATE v2_blocks SET block_id = zeroblob(64)",
                       NULL, NULL, NULL) == SQLITE_OK, "another chain's block");
    CHECK(SERVE(G.export_dir) == NODUS_STFETCH_REF_NOT_HELD && len == 0,
          "a file of another chain is answered not held");
    /* the piece the block store has is served without asking about the file:
     * with the other chain's row and with no row at the last height (there a
     * question would be a fault, above); the tip's row stays, the epoch of the
     * admission is read from it */
    CHECK(nodus_witness_stfetch_serve(w, &G.store, G.export_dir, me, &r, E_LEN,
                                      out, NODUS_STFETCH_MSG_MAX, &len) ==
          NODUS_STFETCH_OK && len > 0, "from the store, the other chain's row");
    CHECK(w_exec(w, "DELETE FROM v2_blocks WHERE global_height = ?1", P_LEN,
                 NULL, 0, 0) == 0 && sqlite3_changes(w->db) == 1,
          "no ledger row at the last height");
    CHECK(SERVE(G.export_dir) == NODUS_STFETCH_REF_FAULT,
          "the question alone is a fault again");
    len = 0;
    CHECK(nodus_witness_stfetch_serve(w, &G.store, G.export_dir, me, &r, E_LEN,
                                      out, NODUS_STFETCH_MSG_MAX, &len) ==
          NODUS_STFETCH_OK && len > 0, "from the store, no ledger row: no question");
    {
        uint8_t *x = malloc(NODUS_STFETCH_MSG_MAX);
        size_t l2 = 0;
        CHECK(x && nodus_stfetch_answer_build(NULL, G.export_dir, &r, x,
                                              NODUS_STFETCH_MSG_MAX, &l2) ==
                       NODUS_STFETCH_OK && l2 == len &&
              memcmp(x, out, len) == 0, "the same bytes as the piece alone");
        free(x);
    }
#undef SERVE
    free(out);
    w_close(w);
    return 0;
}

/* ══ overlap_delete ════════════════════════════════════════════════════ */

static int touch(const char *dir, const char *name) {
    char p[1024];
    snprintf(p, sizeof(p), "%s/%s", dir, name);
    FILE *f = fopen(p, "wb");
    if (!f) return -1;
    fputc('x', f);
    fclose(f);
    return 0;
}

static int has(const char *dir, const char *name) {
    char p[1024];
    snprintf(p, sizeof(p), "%s/%s", dir, name);
    return file_exists(p);
}

static int t_overlap_delete(void) {
    nodus_witness_t *w = NULL;
    CHECK(w_open(&w) == 0, "witness database");
    char dir[512];
    CHECK(mk_sub("gc", dir, sizeof(dir)) == 0, "dir");

    /* four members; segment 1 published at E; its holders over a set of
     * all four are the 3 nearest — pick `me` among them */
    uint8_t m[4][64], root[64];
    for (int i = 0; i < 4; i++) fill(m[i], 64, (uint8_t)(0x20 + 0x11 * i));
    fill(root, 64, 0x3C);
    CHECK(w_exec(w, "INSERT INTO v2_storage_segments VALUES (?1, ?2, ?3)", 1,
                 root, 64, E_LEN) == 0, "segment 1 published at E");

    const uint64_t H = 4 * E_LEN;
    uint8_t s0[4][64];
    uint32_t z[4] = { 0, 0, 0, 0 };
    memcpy(s0, m, sizeof(m));
    CHECK(w_set(w, H - E_LEN, s0, z, 4) == 0, "set(H-E)");
    memcpy(s0, m, sizeof(m));
    uint32_t z2[4] = { 0, 0, 0, 0 };
    CHECK(w_set(w, H, s0, z2, 4) == 0, "set(H)");

    nodus_storage_set_t *set = calloc(1, sizeof(*set));
    uint8_t hf[3][64];
    size_t nh = 0;
    CHECK(set && nodus_witness_storage_set_get(w, H, set) == 0 &&
          nodus_witness_storage_holders(set, root, hf, &nh) == 0 && nh == 3,
          "three holders at H");
    uint8_t me[64];
    memcpy(me, hf[0], 64);

    uint64_t ks[8];
    size_t n = 0;
    CHECK(nodus_witness_sthold_must_hold(w, H, me, ks, 8, &n) == 0 && n == 1 &&
          ks[0] == 1, "at H: a holder must hold segment 1");

    /* files of segment 1, of an unpublished segment 99, and another file */
    CHECK(touch(dir, "seg-1.dat") == 0 && touch(dir, "seg-1.idx") == 0 &&
          touch(dir, "seg-1.ok") == 0 && touch(dir, "seg-99.dat.tmp") == 0 &&
          touch(dir, "notes.txt") == 0, "files");
    CHECK(nodus_witness_sthold_gc(w, dir, H, me) == 0 && has(dir, "seg-1.ok"),
          "at H nothing is deleted");

    /* at H+E: `me` is skipped (fail_streak 3 frozen) → not a holder of
     * set(H+E), but it held segment 1 over set(H) and segment 1 was
     * published <= H: the overlap epoch */
    {
        uint8_t s1[4][64];
        uint32_t st[4];
        memcpy(s1, m, sizeof(m));
        for (int i = 0; i < 4; i++)
            st[i] = memcmp(s1[i], me, 64) == 0 ? 3u : 0u;
        CHECK(w_set(w, H + E_LEN, s1, st, 4) == 0, "set(H+E), me skipped");
    }
    CHECK(nodus_witness_sthold_must_hold(w, H + E_LEN, me, ks, 8, &n) == 0 &&
          n == 1 && ks[0] == 1, "at H+E: still held (the overlap epoch)");
    CHECK(nodus_witness_sthold_gc(w, dir, H + E_LEN, me) == 0 &&
          has(dir, "seg-1.dat") && has(dir, "seg-1.ok"),
          "at H+E nothing is deleted");
    {
        /* the other members still hold it at H+E: they are holders */
        uint8_t other[64];
        memcpy(other, hf[1], 64);
        CHECK(nodus_witness_sthold_must_hold(w, H + E_LEN, other, ks, 8, &n)
                  == 0 && n == 1, "a continuing holder holds it");
    }

    /* no storage_set(H+2E) yet: nothing may be deleted */
    CHECK(nodus_witness_sthold_must_hold(w, H + 2 * E_LEN, me, ks, 8, &n) == 1,
          "no set(H+2E): must-hold not computed");
    CHECK(nodus_witness_sthold_gc(w, dir, H + 2 * E_LEN, me) == -1 &&
          has(dir, "seg-1.ok"), "and nothing is deleted");

    /* at H+2E: me still skipped, and not a holder over set(H+E) */
    {
        uint8_t s2[4][64];
        uint32_t st[4];
        memcpy(s2, m, sizeof(m));
        for (int i = 0; i < 4; i++)
            st[i] = memcmp(s2[i], me, 64) == 0 ? 4u : 0u;
        CHECK(w_set(w, H + 2 * E_LEN, s2, st, 4) == 0, "set(H+2E)");
    }
    CHECK(nodus_witness_sthold_must_hold(w, H + 2 * E_LEN, me, ks, 8, &n) == 0 &&
          n == 0, "at H+2E: the overlap has passed");
    CHECK(nodus_witness_sthold_gc(w, dir, H + 2 * E_LEN, me) == 1,
          "segment 1 deleted");
    CHECK(!has(dir, "seg-1.dat") && !has(dir, "seg-1.idx") &&
          !has(dir, "seg-1.ok"), "every file of segment 1 gone");
    CHECK(has(dir, "seg-99.dat.tmp") && has(dir, "notes.txt"),
          "an unpublished segment and other files stay");

    /* the directory rule */
    {
        char d[NODUS_SEG_PATH_MAX];
        w->data_path[0] = '\0';
        CHECK(nodus_witness_sthold_dir(w, d, sizeof(d)) != 0,
              "no data path: no directory");
        snprintf(w->data_path, sizeof(w->data_path), "/var/x");
        CHECK(nodus_witness_sthold_dir(w, d, sizeof(d)) == 0 &&
              strcmp(d, "/var/x/segments") == 0, "the default name");
        snprintf(w->config.segment_dir, sizeof(w->config.segment_dir),
                 "archive");
        CHECK(nodus_witness_sthold_dir(w, d, sizeof(d)) == 0 &&
              strcmp(d, "/var/x/archive") == 0, "the configured name");
        snprintf(w->config.segment_dir, sizeof(w->config.segment_dir), "..");
        CHECK(nodus_witness_sthold_dir(w, d, sizeof(d)) != 0, "\"..\" refused");
        snprintf(w->config.segment_dir, sizeof(w->config.segment_dir), "a/b");
        CHECK(nodus_witness_sthold_dir(w, d, sizeof(d)) != 0, "'/' refused");
    }
    {
        uint64_t k = 0;
        CHECK(nodus_seg_name_parse("seg-12.dat", &k) == 0 && k == 12, "name");
        CHECK(nodus_seg_name_parse("seg-12.ok.tmp", &k) == 0, "name");
        CHECK(nodus_seg_name_parse("seg-012.dat", &k) != 0 &&
              nodus_seg_name_parse("seg-0.dat", &k) != 0 &&
              nodus_seg_name_parse("seg-12.bak", &k) != 0 &&
              nodus_seg_name_parse("seg-.dat", &k) != 0, "other names");
    }
    free(set);
    w_close(w);
    return 0;
}

/* ══ probe_serve_file ══════════════════════════════════════════════════ */

/* snapshot(H) of two seats written through nodus_witness_vset_insert (the
 * table is made here: the witness database of w_open has no such table). Seat
 * 0's key is `pk0`, seat 1's another one. */
static int w_snapshot(nodus_witness_t *w, uint64_t H, const uint8_t *pk0) {
    if (sqlite3_exec(w->db, "CREATE TABLE IF NOT EXISTS validator_set_snapshots "
                     "(epoch_start INTEGER PRIMARY KEY, active_count INTEGER "
                     "NOT NULL, snapshot_hash BLOB NOT NULL, snapshot_blob BLOB "
                     "NOT NULL, created_at_height INTEGER NOT NULL)", NULL,
                     NULL, NULL) != SQLITE_OK)
        return -1;
    dna_vset_snapshot_t *snap = dna_vset_alloc(2);
    if (!snap) return -1;
    snap->epoch = H;
    snap->selection_ruleset = DNA_VSET_RULESET_TOPN_V1;
    memset(snap->sortition_seed, 0, DNA_VSET_SEED_LEN);
    for (int i = 0; i < 2; i++) {
        dna_vset_entry_t *e = &snap->entries[i];
        memset(e->voter_id, 0, sizeof(e->voter_id));
        e->voter_id[0] = (uint8_t)(0x70 + i);
        if (i == 0) memcpy(e->pubkey, pk0, sizeof(e->pubkey));
        else fill(e->pubkey, sizeof(e->pubkey), 0x6D);
        e->total_stake = 0;
        e->self_bond = 0;
        e->commission_bps = 0;
    }
    uint8_t hash[DNA_VSET_HASH_LEN];
    size_t need = dna_vset_encoded_len(snap), written = 0;
    uint8_t *blob = need ? malloc(need) : NULL;
    int rc = -1;
    if (blob && dna_vset_encode(snap, blob, need, &written) == 0 &&
        dna_vset_hash_bytes(blob, written, hash) == 0)
        rc = nodus_witness_vset_insert(w, H, blob, written, hash, H);
    free(blob);
    dna_vset_free(&snap);
    return rc;
}

static int t_probe_serve_file(void) {
    nodus_witness_t *w = NULL;
    CHECK(w_open(&w) == 0, "witness database");
    const uint64_t H = 3 * E_LEN;
    nodus_identity_t *id = calloc(1, sizeof(*id));
    nodus_witness_host_t *host = calloc(1, sizeof(*host));
    nodus_storage_set_t *set = calloc(1, sizeof(*set));
    uint8_t *out = malloc(NODUS_STPROBE_MSG_MAX);
    CHECK(id && host && set && out, "alloc");
    uint8_t me[64], other[64], req_pk[DNAC_PUBKEY_SIZE], req_fp[64], root[64];
    fill(id->pk.bytes, sizeof(id->pk.bytes), 0x31);
    CHECK(qgp_sha3_512(id->pk.bytes, sizeof(id->pk.bytes), me) == 0, "own fp");
    fill(other, 64, 0x99);
    fill(root, 64, 0x5E);
    fill(req_pk, sizeof(req_pk), 0x52);
    CHECK(qgp_sha3_512(req_pk, DNAC_PUBKEY_SIZE, req_fp) == 0, "requester fp");
    host->identity = id;
    w->host = host;
    memcpy(w->v2_chain32, CHAIN, 32);
    w->v2_chain32_valid = true;

    /* the directory the serving side looks in: <data_path>/<segment_dir> */
    {
        const char *slash = strrchr(G.export_dir, '/');
        CHECK(slash != NULL && (size_t)(slash - G.export_dir) <
                  sizeof(w->data_path) &&
              strlen(slash + 1) < sizeof(w->config.segment_dir),
              "the export directory fits the witness's path fields");
        memcpy(w->data_path, G.export_dir, (size_t)(slash - G.export_dir));
        w->data_path[slash - G.export_dir] = '\0';
        snprintf(w->config.segment_dir, sizeof(w->config.segment_dir), "%s",
                 slash + 1);
        char d[NODUS_SEG_PATH_MAX];
        CHECK(nodus_witness_sthold_dir(w, d, sizeof(d)) == 0 &&
              strcmp(d, G.export_dir) == 0, "found through the witness paths");
    }
    /* storage_set(H) = {this node, another}, segment 1 published (then both
     * are its holders), the requester seated in snapshot(H) */
    {
        uint8_t m[2][64];
        uint32_t s[2] = { 0, 0 };
        memcpy(m[0], other, 64);
        memcpy(m[1], me, 64);
        CHECK(w_set(w, H, m, s, 2) == 0, "set(H) with this node");
    }
    CHECK(nodus_witness_storage_set_get(w, H, set) == 0 && set->count == 2,
          "set(H) read back");
    CHECK(w_exec(w, "INSERT INTO v2_storage_segments VALUES (?1, ?2, ?3)", 1,
                 root, 64, 1) == 0, "segment 1 published");
    CHECK(w_snapshot(w, H, req_pk) == 0, "snapshot(H)");

    uint64_t *ks = NULL;
    size_t nks = 0;
    CHECK(nodus_witness_stprobe_eligible_alloc(w, H, me, &ks, &nks) == 0 &&
          nks == 1 && ks && ks[0] == 1, "segment 1 is assigned to this node at H");

    nodus_stprobe_req_t r;
    memset(&r, 0, sizeof(r));
    memcpy(r.chain_id, CHAIN, 32);
    r.epoch_start = H;
    memcpy(r.set_hash, set->set_hash, 64);
    memcpy(r.target_fp, me, 64);
    memcpy(r.reporter_fp, req_fp, 64);
    fill(r.nonce, sizeof(r.nonce), 0x40);
    r.deadline_ms = 1000;
#define SERVE() nodus_witness_stprobe_serve(w, NULL, req_fp, &r, E_LEN, 1000, \
                                            out, NODUS_STPROBE_MSG_MAX, &len)
    size_t len = 0;

    /* 1. the ledger's row of the file's last height is this chain's block */
    CHECK(w_exec(w, "INSERT INTO v2_blocks VALUES (?1, ?2)", P_LEN,
                 G.v2[P_LEN], 64, 0) == 0, "the ledger's row of the last height");
    CHECK(SERVE() == NODUS_STPROBE_OK && len > 0,
          "no store, a file of this chain: answered from the file");
    {
        uint8_t x[3][64], hh[3][64], hh1[3][64], rq[64];
        uint64_t h[3];
        CHECK(nodus_stprobe_samples(r.nonce, me, ks, 1, x, h) == 0 &&
              nodus_stprobe_req_id(&r, rq) == 0, "samples and request id");
        for (int i = 0; i < 3; i++) {
            memcpy(hh[i], G.v2[h[i]], 64);
            memcpy(hh1[i], G.v2[h[i] + 1], 64);
        }
        nodus_stprobe_ans_view_t av;
        CHECK(nodus_stprobe_ans_decode(out, len, &av) == 0, "decodes");
        CHECK(nodus_stprobe_answer_ok(&av, rq, (const uint8_t (*)[64])x, P_LEN,
                                      h, (const uint8_t (*)[64])hh,
                                      (const uint8_t (*)[64])hh1, 0, 10),
              "the reporter's chain accepts the answer from the file against "
              "v2_blocks");
    }
    /* 2. the row names another block: the file is of another chain */
    CHECK(sqlite3_exec(w->db, "UPDATE v2_blocks SET block_id = zeroblob(64)",
                       NULL, NULL, NULL) == SQLITE_OK, "another chain's block");
    len = 77;
    CHECK(SERVE() == NODUS_STPROBE_REF_NOT_HELD && len == 0,
          "a file of another chain is not held, no length");
    /* 3. no row at the last height: the file's chain is not known */
    CHECK(w_exec(w, "DELETE FROM v2_blocks WHERE global_height = ?1", P_LEN,
                 NULL, 0, 0) == 0 && sqlite3_changes(w->db) == 1,
          "no ledger row at the last height");
    len = 77;
    CHECK(SERVE() == NODUS_STPROBE_REF_FAULT && len == 0,
          "no ledger row: a fault, no length");
#undef SERVE
    free(ks);
    free(out);
    free(set);
    w->host = NULL;
    free(host);
    free(id);
    w_close(w);
    return 0;
}

/* ══ probe_from_file (LAST: prunes the fixture) ════════════════════════ */

static int t_probe_from_file(void) {
    uint8_t nonce[32], target[64], rq[64];
    fill(nonce, 32, 0xA1);
    fill(target, 64, 0xB2);
    fill(rq, 64, 0xC3);
    const uint64_t ks[1] = { 1 };
    const uint64_t B = P_LEN;
    uint8_t x[3][64], hh[3][64], hh1[3][64];
    uint64_t h[3];
    CHECK(nodus_stprobe_samples(nonce, target, ks, 1, x, h) == 0, "samples");
    for (int i = 0; i < 3; i++) {
        memcpy(hh[i], G.v2[h[i]], 64);
        memcpy(hh1[i], G.v2[h[i] + 1], 64);
    }
    uint8_t *a1 = malloc(NODUS_STPROBE_MSG_MAX);
    uint8_t *a2 = malloc(NODUS_STPROBE_MSG_MAX);
    size_t l1 = 0, l2 = 0;
    CHECK(a1 && a2, "alloc");
    CHECK(nodus_stprobe_answer_build(&G.store, rq, (const uint8_t (*)[64])x,
                                     h, B, a1, NODUS_STPROBE_MSG_MAX, &l1) ==
          NODUS_STPROBE_OK, "the answer from the block store");

    /* prune: the sampled blocks' parts and their successor metas go */
    for (int i = 0; i < 3; i++) {
        char key[NODUS_CMT_STORE_KEY_MAX];
        snprintf(key, sizeof(key), "H:%" PRId64, (int64_t)(h[i] + 1));
        CHECK(nodus_cmt_store_delete(&G.store, false, key) == CMT_OK, "meta");
        for (int j = 0; j < 2; j++) {
            snprintf(key, sizeof(key), "P:%" PRId64 ":%d", (int64_t)h[i], j);
            CHECK(nodus_cmt_store_delete(&G.store, false, key) == CMT_OK,
                  "part");
        }
    }
    CHECK(nodus_stprobe_answer_build(&G.store, rq, (const uint8_t (*)[64])x,
                                     h, B, a2, NODUS_STPROBE_MSG_MAX, &l2) ==
          NODUS_STPROBE_REF_NOT_HELD, "the pruned store no longer answers");

    /* the serving side's per-sample rule: store, else the file */
    size_t off = 0;
    CHECK(nodus_stprobe_answer_begin(rq, a2, NODUS_STPROBE_MSG_MAX, &off) == 0,
          "begin");
    for (int i = 0; i < 3; i++) {
        nodus_stprobe_code_t c = nodus_stprobe_sample_from_store(
            &G.store, x[i], B, h[i], a2, NODUS_STPROBE_MSG_MAX, &off);
        CHECK(c == NODUS_STPROBE_REF_NOT_HELD, "not in the store");
        c = nodus_seg_probe_sample(G.export_dir, x[i], B, h[i], a2,
                                   NODUS_STPROBE_MSG_MAX, &off);
        CHECK(c == NODUS_STPROBE_OK, "from the segment file");
    }
    CHECK(off == l1 && memcmp(a1, a2, l1) == 0,
          "the file answers with the same bytes as the store did");
    nodus_stprobe_ans_view_t av;
    CHECK(nodus_stprobe_ans_decode(a2, off, &av) == 0, "decodes");
    CHECK(nodus_stprobe_answer_ok(&av, rq, (const uint8_t (*)[64])x, B, h,
                                  (const uint8_t (*)[64])hh,
                                  (const uint8_t (*)[64])hh1, 0, 10),
          "the reporter's chain accepts it against v2_blocks");
    {
        char empty[512];
        size_t o2 = 0;
        CHECK(mk_sub("probe-empty", empty, sizeof(empty)) == 0 &&
              nodus_stprobe_answer_begin(rq, a2, NODUS_STPROBE_MSG_MAX, &o2)
                  == 0 &&
              nodus_seg_probe_sample(empty, x[0], B, h[0], a2,
                                     NODUS_STPROBE_MSG_MAX, &o2) ==
                  NODUS_STPROBE_REF_NOT_HELD,
              "no file held: NOT_HELD");
    }
    free(a2);
    free(a1);
    return 0;
}

int main(void) {
    static const struct {
        const char *name;
        int (*fn)(void);
    } cases[] = {
        { "roundtrip",       t_roundtrip },
        { "win_fixture",     t_win_fixture },
        { "hash_src",        t_hash_src },
        { "hashlist_build",  t_hashlist_build },
        { "file_check",      t_file_check },
        { "completeness",    t_completeness },
        { "reader_io_fault", t_reader_io_fault },
        { "build_open_fault", t_build_open_fault },
        { "fetch_wire",     t_fetch_wire },
        { "fetch_e2e",       t_fetch_e2e },
        { "resume",          t_resume },
        { "serve_refusals",  t_serve_refusals },
        { "overlap_delete",  t_overlap_delete },
        { "probe_serve_file", t_probe_serve_file },
        { "probe_from_file", t_probe_from_file },
    };
    const char *tmp = getenv("TMPDIR");
    snprintf(g_root, sizeof(g_root), "%s/test_storage_segment.XXXXXX",
             (tmp && tmp[0]) ? tmp : "/tmp");
    if (!mkdtemp(g_root)) {
        fprintf(stderr, "test_storage_segment: mkdtemp failed\n");
        return 1;
    }
    if (fx_build() != 0) {
        fprintf(stderr, "test_storage_segment: fixture build failed\n");
        rm_tree(g_root);
        return 1;
    }
    size_t failed = 0, n = sizeof(cases) / sizeof(cases[0]);
    for (size_t i = 0; i < n; i++) {
        int rc = cases[i].fn();
        fprintf(stderr, "%-18s %s\n", cases[i].name, rc == 0 ? "ok" : "FAIL");
        if (rc != 0) failed++;
    }
    fprintf(stderr, "test_storage_segment: %zu/%zu cases passed, %d checks\n",
            n - failed, n, g_checks);
    nodus_cmt_store_release(&G.store);
    sqlite3_close(G.db);
    free(G.v2);
    free(G.commit);
    free(G.commit_r1);
    free(G.valset);
    free(G.vinfo);
    rm_tree(g_root);
    return failed ? 1 : 0;
}
