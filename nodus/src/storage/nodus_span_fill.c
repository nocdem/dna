/**
 * @file nodus_span_fill.c
 * @brief The downloader of fresh blocks of the light storage node — contract
 *        in nodus_span_fill.h.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "storage/nodus_span_fill.h"
#include "storage/nodus_fs.h"
#include "storage/nodus_storage_pure.h"   /* NODUS_STORAGE_RULE_LIMIT_MIN / _MAX */

#include "dnac/cmt_block.h"
#include "dnac/cmt_bsync_msgs.h"
#include "dnac/cmt_light_verifier.h"
#include "dnac/cmt_part_set.h"
#include "dnac/cmt_pb.h"
#include "dnac/cmt_pb_store.h"
#include "dnac/cmt_validator_set.h"
#include "dnac/cmt_vote_set.h"          /* CMT_MAX_VOTES_COUNT             */
#include "dnac/env_wire.h"              /* DNA_ENV_FIXED_HEAD, _LEG_HDR_LEN */
#include "crypto/utils/qgp_log.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <windows.h>
  #include <wchar.h>
#else
  #include <dirent.h>
#endif

#define LOG_TAG "NODUS_SPAN"

#define SPAN_P            ((uint64_t)DNA_V2_SEGMENT_BLOCKS)
#define SPAN_RECORD_HDR   12u            /* height u64 ‖ length u32         */
#define SPAN_MAX_RECORDS  ((uint64_t)1 << 20)

/* The smallest transaction this chain admits: an envelope of at least
 * DNA_ENV_FIXED_HEAD + DNA_ENV_LEG_HDR_LEN bytes inside its proto framing
 * (a tag and a one-byte length). The application refuses a block with more
 * transactions than MaxDataBytes / this (nodus_witness_cmt_node.c:1650-1673,
 * the executor bound), so a block that fills the decoder's transaction array
 * this way cannot be an honest one. */
#define SPAN_MIN_TX_PROTO ((size_t)(DNA_ENV_FIXED_HEAD + DNA_ENV_LEG_HDR_LEN + 2))

#define SPAN_STATUS_RETRY_NS  (10 * 1000000000LL)

/* The largest valid 0x40 message is a BlockResponse: the block limit plus the
 * reference's prefix 4 and field key 1 (cmt_bsync_msgs.h CMT_BSYNC_BLOCK_
 * RESPONSE_MESSAGE_PREFIX_SIZE + _FIELD_KEY_SIZE); plan section 8:
 * 22 020 096 + 5 = 22 020 101. */
#define NODUS_SPAN_MSG_EXTRA  ((size_t)(CMT_BSYNC_BLOCK_RESPONSE_MESSAGE_PREFIX_SIZE + \
                                        CMT_BSYNC_BLOCK_RESPONSE_MESSAGE_FIELD_KEY_SIZE))

/* ── bytes ───────────────────────────────────────────────────────────── */

static void put_be64(uint8_t *p, uint64_t v) {
    for (int i = 7; i >= 0; i--) { p[i] = (uint8_t)v; v >>= 8; }
}
static void put_be32(uint8_t *p, uint32_t v) {
    for (int i = 3; i >= 0; i--) { p[i] = (uint8_t)v; v >>= 8; }
}
static uint64_t get_be64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}
static uint32_t get_be32(const uint8_t *p) {
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) v = (v << 8) | p[i];
    return v;
}

/* A protobuf varint. 0 / -1; *used is the byte count. */
static int uv_read(const uint8_t *p, size_t n, uint64_t *v, size_t *used) {
    uint64_t r = 0;
    for (size_t i = 0; i < n && i < 10; i++) {
        r |= (uint64_t)(p[i] & 0x7f) << (7 * i);
        if (!(p[i] & 0x80)) { *v = r; *used = i + 1; return 0; }
    }
    return -1;
}

/* The height inside the Header that is field 1 of a Block, without decoding
 * the rest: a response is matched to its request by this height before its
 * block is decoded (it may have to wait for its hash). 0 / -1. */
static int block_peek_height(const uint8_t *b, size_t n, uint64_t *height) {
    size_t i = 0;
    while (i < n) {
        uint64_t tag, l;
        size_t u;
        if (uv_read(b + i, n - i, &tag, &u) != 0) return -1;
        i += u;
        if (tag >> 3 == 0) return -1;
        switch (tag & 7) {
        case 0:
            if (uv_read(b + i, n - i, &l, &u) != 0) return -1;
            i += u;
            break;
        case 1:
            if (n - i < 8) return -1;
            i += 8;
            break;
        case 5:
            if (n - i < 4) return -1;
            i += 4;
            break;
        case 2: {
            if (uv_read(b + i, n - i, &l, &u) != 0) return -1;
            i += u;
            if (l > n - i) return -1;
            if (tag >> 3 == 1) {
                cmt_pb_header_t hd;
                if (cmt_pb_header_unmarshal(b + i, (size_t)l, &hd) != CMT_OK ||
                    hd.height <= 0)
                    return -1;
                *height = (uint64_t)hd.height;
                return 0;
            }
            i += (size_t)l;
            break;
        }
        default:
            return -1;
        }
    }
    return -1;
}

/* ── span file names and the directory ───────────────────────────────── */

static int span_path(const char *dir, uint64_t low, uint64_t high, char *out,
                     size_t cap) {
    int n = snprintf(out, cap, "%s/span-%" PRIu64 "-%" PRIu64 ".tmp", dir, low,
                     high);
    return (n < 0 || (size_t)n >= cap) ? -1 : 0;
}

/* "span-<low>-<high>.tmp", nothing before or after, no leading zeros. */
static int span_name_parse(const char *name, uint64_t *low, uint64_t *high) {
    uint64_t v[2];
    const char *p;
    if (strncmp(name, "span-", 5) != 0) return -1;
    p = name + 5;
    for (int part = 0; part < 2; part++) {
        uint64_t x = 0;
        size_t nd = 0;
        if (p[0] == '0' && p[1] >= '0' && p[1] <= '9') return -1;
        while (*p >= '0' && *p <= '9') {
            if (nd >= 19) return -1;
            x = x * 10u + (uint64_t)(*p - '0');
            p++;
            nd++;
        }
        if (nd == 0) return -1;
        v[part] = x;
        if (part == 0) {
            if (*p != '-') return -1;
            p++;
        }
    }
    if (strcmp(p, ".tmp") != 0) return -1;
    *low = v[0];
    *high = v[1];
    return 0;
}

typedef struct { uint64_t low, high; } span_name_t;

static int name_cmp(const void *a, const void *b) {
    const span_name_t *x = a, *y = b;
    if (x->high != y->high) return x->high < y->high ? -1 : 1;
    if (x->low != y->low) return x->low < y->low ? -1 : 1;
    return 0;
}

static int names_add(span_name_t **a, size_t *n, size_t *cap, const char *name) {
    span_name_t e;
    if (span_name_parse(name, &e.low, &e.high) != 0) return 0;   /* not ours */
    if (e.low >= e.high) return 0;
    if (*n == *cap) {
        size_t nc;
        span_name_t *g;
        if (*cap > SIZE_MAX / 2 / sizeof(**a)) return -1;   /* cap * 2 and its bytes */
        nc = *cap ? *cap * 2 : 16;
        g = realloc(*a, nc * sizeof(**a));
        if (!g) return -1;
        *a = g;
        *cap = nc;
    }
    (*a)[(*n)++] = e;
    return 0;
}

/* The span files of `dir`, sorted by high. A directory that does not exist
 * has none. The directory listing is the one operation the portable file
 * layer (nodus_fs.h) has no call for; it is done here, once, for both
 * platforms. @return 0 / -1. */
static int names_list(const char *dir, span_name_t **out, size_t *n_out) {
    span_name_t *a = NULL;
    size_t n = 0, cap = 0;
    *out = NULL;
    *n_out = 0;
#ifdef _WIN32
    {
        wchar_t pat[1100];
        wchar_t wdir[1024];
        WIN32_FIND_DATAW fd;
        HANDLE h;
        int wn = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, dir, -1,
                                     wdir, 1024);
        if (wn <= 0) return -1;
        if (wcslen(wdir) + 12 >= sizeof(pat) / sizeof(pat[0])) return -1;
        wcscpy(pat, wdir);
        wcscat(pat, L"\\span-*.tmp");
        h = FindFirstFileW(pat, &fd);
        if (h == INVALID_HANDLE_VALUE) {
            DWORD e = GetLastError();
            return (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) ? 0
                                                                           : -1;
        }
        do {
            char name[128];
            size_t i = 0;
            int ascii = 1;
            for (; fd.cFileName[i] && i + 1 < sizeof(name); i++) {
                if (fd.cFileName[i] > 127) { ascii = 0; break; }
                name[i] = (char)fd.cFileName[i];
            }
            if (!ascii || fd.cFileName[i]) continue;
            name[i] = '\0';
            if (names_add(&a, &n, &cap, name) != 0) {
                FindClose(h);
                free(a);
                return -1;
            }
        } while (FindNextFileW(h, &fd));
        /* the end of a listing is ERROR_NO_MORE_FILES; anything else is an
         * error in the middle of it, and a short list would hide files */
        if (GetLastError() != ERROR_NO_MORE_FILES) {
            FindClose(h);
            free(a);
            return -1;
        }
        FindClose(h);
    }
#else
    {
        DIR *d = opendir(dir);
        struct dirent *e;
        if (!d) return errno == ENOENT ? 0 : -1;
        for (;;) {
            errno = 0;
            e = readdir(d);
            if (!e) break;
            if (names_add(&a, &n, &cap, e->d_name) != 0) {
                closedir(d);
                free(a);
                return -1;
            }
        }
        if (errno != 0) {              /* readdir failed: not the end */
            closedir(d);
            free(a);
            return -1;
        }
        closedir(d);
    }
#endif
    if (n > 1) qsort(a, n, sizeof(*a), name_cmp);
    *out = a;
    *n_out = n;
    return 0;
}

/* ── the index of one span file ──────────────────────────────────────── */

typedef struct {
    uint64_t  low, high;
    int       fd;
    uint64_t  size;
    uint64_t  n;                 /* whole records, heights high, high-1, … */
    uint64_t *off;               /* offset of record i (its 12-byte prefix) */
    uint32_t *len;               /* its block length                        */
} span_file_t;

static void file_free(span_file_t *f) {
    if (f->fd >= 0) nodus_fs_close(f->fd);
    free(f->off);
    free(f->len);
    memset(f, 0, sizeof(*f));
    f->fd = -1;
}

/* Index the whole records of an open file: record i must be height high - i
 * with a length in 1 … NODUS_SPAN_MAX_BLOCK_BYTES that fits in the file.
 * The first record that is not is the end of the usable part. */
static int file_index(span_file_t *f) {
    uint64_t pos = 0, cap = 0;
    f->n = 0;
    for (;;) {
        uint8_t pre[SPAN_RECORD_HDR];
        uint32_t l;
        /* a span holds the heights low + 1 … high: more records than that
         * are a torn tail */
        if (f->n >= SPAN_MAX_RECORDS || f->n >= f->high - f->low) break;
        if (pos + SPAN_RECORD_HDR > f->size) break;
        if (nodus_fs_pread_all(f->fd, pre, sizeof(pre), pos) != 0)
            return -1;               /* inside the file: a fault, no tail    */
        l = get_be32(pre + 8);
        if (get_be64(pre) != f->high - f->n || l == 0 ||
            l > NODUS_SPAN_MAX_BLOCK_BYTES ||
            pos + SPAN_RECORD_HDR + l > f->size)
            break;
        if (f->n == cap) {
            uint64_t nc;
            uint64_t *go;
            uint32_t *gl;
            /* cap < SPAN_MAX_RECORDS here: cap * 2 and the byte sizes fit */
            if (cap >= SPAN_MAX_RECORDS) return -1;
            nc = cap ? cap * 2 : 256;
            go = realloc(f->off, (size_t)nc * sizeof(*go));
            if (go) f->off = go;
            gl = realloc(f->len, (size_t)nc * sizeof(*gl));
            if (gl) f->len = gl;
            if (!go || !gl) return -1;
            cap = nc;
        }
        f->off[f->n] = pos;
        f->len[f->n] = l;
        f->n++;
        pos += SPAN_RECORD_HDR + l;
    }
    return 0;
}

static int file_open_index(const char *dir, uint64_t low, uint64_t high,
                           span_file_t *f) {
    char path[NODUS_SEG_PATH_MAX];
    memset(f, 0, sizeof(*f));
    f->fd = -1;
    f->low = low;
    f->high = high;
    if (span_path(dir, low, high, path, sizeof(path)) != 0) return -1;
    f->fd = nodus_fs_open_read(path);
    if (f->fd < 0) return -1;
    if (nodus_fs_size(f->fd, &f->size) != 0 || file_index(f) != 0) {
        file_free(f);
        return -1;
    }
    return 0;
}

/* ── the spool as a whole ────────────────────────────────────────────── */

struct nodus_spool {
    span_file_t *f;
    size_t       nf;
};

int nodus_spool_open(const char *dir, nodus_spool_t **out) {
    span_name_t *names = NULL;
    size_t nn = 0;
    nodus_spool_t *sp;
    if (!dir || !out) return -1;
    *out = NULL;
    if (names_list(dir, &names, &nn) != 0) return -1;
    sp = calloc(1, sizeof(*sp));
    if (!sp) { free(names); return -1; }
    if (nn) {
        sp->f = calloc(nn, sizeof(*sp->f));
        if (!sp->f) { free(sp); free(names); return -1; }
    }
    for (size_t i = 0; i < nn; i++) {
        span_file_t *f = &sp->f[sp->nf];
        if (file_open_index(dir, names[i].low, names[i].high, f) != 0) {
            QGP_LOG_WARN(LOG_TAG, "span file %" PRIu64 "-%" PRIu64
                         " cannot be read; left out", names[i].low,
                         names[i].high);
            continue;
        }
        sp->nf++;
    }
    free(names);
    *out = sp;
    return 0;
}

void nodus_spool_close(nodus_spool_t *sp) {
    if (!sp) return;
    for (size_t i = 0; i < sp->nf; i++) file_free(&sp->f[i]);
    free(sp->f);
    free(sp);
}

size_t nodus_spool_files(const nodus_spool_t *sp, nodus_span_info_t *out,
                         size_t cap) {
    if (!sp) return 0;
    for (size_t i = 0; out && i < sp->nf && i < cap; i++) {
        out[i].low = sp->f[i].low;
        out[i].high = sp->f[i].high;
        out[i].lowest = sp->f[i].high + 1 - sp->f[i].n;
        out[i].bytes = sp->f[i].size;
    }
    return sp->nf;
}

/* The file and record that hold height h. */
static int spool_find(const nodus_spool_t *sp, uint64_t h, const span_file_t **f,
                      uint64_t *idx) {
    if (!sp) return -1;
    for (size_t i = 0; i < sp->nf; i++) {
        const span_file_t *e = &sp->f[i];
        if (h <= e->high && e->high - h < e->n) {
            *f = e;
            *idx = e->high - h;
            return 0;
        }
    }
    return -1;
}

int nodus_spool_have(const nodus_spool_t *sp, uint64_t h) {
    const span_file_t *f;
    uint64_t i;
    return spool_find(sp, h, &f, &i) == 0;
}

uint64_t nodus_spool_complete_to(const nodus_spool_t *sp, uint64_t from) {
    uint64_t g = from;
    while (g < UINT64_MAX && nodus_spool_have(sp, g + 1)) g++;
    return g;
}

/* `n` bytes of the block of height h from byte `skip`. 0 / 1 short / -1. */
static int spool_read(const nodus_spool_t *sp, uint64_t h, uint64_t skip,
                      uint8_t *out, size_t n) {
    const span_file_t *f;
    uint64_t i;
    if (spool_find(sp, h, &f, &i) != 0) return -1;
    if (skip + n > f->len[i]) return 1;
    return nodus_fs_pread_all(f->fd, out, n, f->off[i] + SPAN_RECORD_HDR + skip);
}

int nodus_spool_get(const nodus_spool_t *sp, uint64_t h, uint8_t **bytes,
                    size_t *len) {
    const span_file_t *f;
    uint64_t i;
    uint8_t *b;
    if (!bytes || !len) return -1;
    *bytes = NULL;
    *len = 0;
    if (spool_find(sp, h, &f, &i) != 0) return 1;
    b = malloc(f->len[i]);
    if (!b) return -1;
    if (nodus_fs_pread_all(f->fd, b, f->len[i], f->off[i] + SPAN_RECORD_HDR) != 0) {
        free(b);
        return -1;
    }
    *bytes = b;
    *len = f->len[i];
    return 0;
}

int nodus_span_discard(const char *dir, uint64_t low, uint64_t high) {
    char path[NODUS_SEG_PATH_MAX];
    if (!dir || span_path(dir, low, high, path, sizeof(path)) != 0) return -1;
    return nodus_fs_unlink_if_exists(path);
}

int nodus_span_gc(const char *dir, uint64_t first_needed) {
    span_name_t *names = NULL;
    size_t nn = 0;
    int deleted = 0, rc = 0;
    if (!dir) return -1;
    if (names_list(dir, &names, &nn) != 0) return -1;
    for (size_t i = 0; i < nn; i++) {
        if (names[i].high >= first_needed) continue;
        if (nodus_span_discard(dir, names[i].low, names[i].high) != 0) rc = -1;
        else deleted++;
    }
    free(names);
    return rc != 0 ? -1 : deleted;
}

/* ── decoding one block ──────────────────────────────────────────────── */

typedef struct {
    cmt_block_t        block;
    cmt_commit_t       last_commit;
    cmt_commit_sig_t  *sigs;
    cmt_pb_bytes_t    *txs;
    cmt_pb_evidence_t *evidence;
    uint8_t           *arena;
} span_dec_t;

static void dec_free(span_dec_t *d) {
    free(d->sigs);
    free(d->txs);
    free(d->evidence);
    free(d->arena);
    memset(d, 0, sizeof(*d));
}

static size_t min_sz(size_t a, size_t b) { return a < b ? a : b; }

/* proto.Unmarshal into a view, then types.BlockFromProto, which ends in
 * Block.ValidateBasic (types/block.go:246-277) — the sequence of the
 * reactor's decode_block_response (cmt_bsync_reactor.c), which is private to
 * that file. @return CMT_OK / CMT_REJECT / CMT_FAULT. */
static int dec_decode(span_dec_t *d, size_t max_evidence, const uint8_t *bytes,
                      size_t len) {
    cmt_block_t        view;
    cmt_commit_t       view_commit;
    cmt_commit_sig_t  *view_sigs;
    cmt_pb_evidence_t *view_ev;
    cmt_pb_arena_t     arena;
    size_t             txs_cap, ev_cap;
    int                rc;

    memset(d, 0, sizeof(*d));
    txs_cap = min_sz(len / 2u + 1u, len / SPAN_MIN_TX_PROTO + 1u);
    ev_cap  = min_sz(len / 2u + 1u, max_evidence);
    d->txs      = calloc(txs_cap, sizeof(*d->txs));
    d->arena    = malloc(len + 1u);
    d->evidence = calloc(ev_cap ? ev_cap : 1u, sizeof(*d->evidence));
    d->sigs     = calloc((size_t)CMT_VALSET_MAX, sizeof(*d->sigs));
    view_ev     = calloc(ev_cap ? ev_cap : 1u, sizeof(*view_ev));
    view_sigs   = calloc((size_t)CMT_VALSET_MAX, sizeof(*view_sigs));
    if (!d->txs || !d->arena || !d->evidence || !d->sigs || !view_ev ||
        !view_sigs) {
        rc = CMT_FAULT;
        goto done;
    }
    arena.buf  = d->arena;
    arena.cap  = len + 1u;
    arena.used = 0;

    memset(&view, 0, sizeof(view));
    view.data.txs              = d->txs;
    view.data.txs_cap          = txs_cap;
    view.evidence.evidence     = view_ev;
    view.evidence.evidence_cap = ev_cap;
    memset(&view_commit, 0, sizeof(view_commit));
    view_commit.signatures     = view_sigs;
    view_commit.signatures_cap = (size_t)CMT_VALSET_MAX;
    rc = cmt_pb_block_unmarshal(bytes, len, &view, &view_commit, &arena);
    if (rc != CMT_OK) goto done;

    memset(&d->last_commit, 0, sizeof(d->last_commit));
    d->last_commit.signatures     = d->sigs;
    d->last_commit.signatures_cap = (size_t)CMT_VALSET_MAX;
    rc = cmt_block_from_proto(&view, CMT_BLOCK_PROTOCOL, d->sigs,
                              (size_t)CMT_VALSET_MAX, d->evidence, ev_cap,
                              &d->last_commit, &d->block);
done:
    free(view_sigs);
    free(view_ev);
    if (rc != CMT_OK) dec_free(d);
    return rc;
}

/* ── the machine ─────────────────────────────────────────────────────── */

typedef struct {
    uint32_t id;
    int64_t  base, height;
    int      have_status;
    int64_t  status_asked_ns;
    uint32_t n_pend;
    uint64_t pend[NODUS_SPAN_PER_PEER];
    uint64_t nobl[8];                    /* heights it answered "no block" */
    uint32_t n_nobl;
    uint32_t late;                       /* blocks it may still send for
                                          * requests this machine took back
                                          * (peer_requests_reset)           */
} span_peer_t;

typedef enum { SL_FREE = 0, SL_REQ, SL_WAIT } slot_state_t;

typedef struct {
    uint64_t     h;
    slot_state_t state;
    uint32_t     peer;                   /* REQ: asked; WAIT: who sent it  */
    int64_t      deadline;
    uint8_t     *buf;                    /* WAIT                           */
    size_t       len;
} span_slot_t;

struct nodus_span {
    nodus_span_cfg_t   cfg;
    char               dir[NODUS_SEG_PATH_MAX];
    nodus_span_top_t   top;
    uint64_t           low;
    uint8_t            low_hash[64];
    int                have_low_hash;

    uint64_t           cursor;           /* next height to accept; low when
                                          * the span is complete            */
    cmt_header_t       above;            /* the accepted header at cursor+1 */
    uint8_t          (*hashes)[64];      /* low … high                      */
    size_t             n_hashes;

    int                fd;
    uint64_t           file_end;
    nodus_span_state_t state;

    span_slot_t        slot[NODUS_SPAN_AHEAD];
    span_peer_t       *peers;
    size_t             n_peers, cap_peers;

    nodus_span_out_t  *q;
    size_t             q_head, q_n, q_cap;
    size_t             q_answers;        /* undrained answers in the queue  */

    /* the re-check of an existing file, in slices (nodus_span_open_begin) */
    uint64_t          *rp_off;           /* the framing index of the file   */
    uint32_t          *rp_len;
    uint64_t           rp_n, rp_i;       /* records, the next one to check  */
    uint64_t           rp_size;          /* the file's size when indexed    */
    uint64_t           rp_good_end;      /* end of the records that held    */

    uint64_t           accepted;
    uint64_t           wait_bytes, wait_peak, dropped;
    int                mem_full;         /* an early block was dropped: no
                                          * request beyond the cursor until
                                          * a waiting block is consumed     */
    nodus_span_v_t     last_refusal;
    int                no_peer_said;
};

static void cfg_defaults(nodus_span_cfg_t *c, const nodus_span_cfg_t *in) {
    memset(c, 0, sizeof(*c));
    if (in) *c = *in;
    if (!c->wait_bytes) c->wait_bytes = NODUS_SPAN_WAIT_BYTES;
    if (!c->max_block_bytes) c->max_block_bytes = NODUS_SPAN_MAX_BLOCK_BYTES;
    if (c->max_block_bytes > NODUS_SPAN_MAX_BLOCK_BYTES)
        c->max_block_bytes = NODUS_SPAN_MAX_BLOCK_BYTES;
    if (!c->max_evidence) c->max_evidence = NODUS_SPAN_MAX_EVIDENCE;
}

int nodus_span_top_from_signed(const cmt_signed_header_t *sh,
                               nodus_span_top_t *out) {
    uint8_t hh[CMT_TMHASH_SIZE];
    const cmt_block_id_t *bid;
    if (!sh || !sh->header || !sh->commit || !out) return -1;
    if (sh->header->height <= 0 || sh->commit->height != sh->header->height)
        return -1;
    if (cmt_header_hash(sh->header, hh) != CMT_OK) return -1;
    bid = &sh->commit->block_id;
    if (bid->hash_len != 64 || memcmp(bid->hash, hh, 64) != 0) return -1;
    if (bid->part_set_header.hash_len != 64 || bid->part_set_header.total == 0 ||
        bid->part_set_header.total > CMT_PART_SET_MAX_PARTS)
        return -1;
    memset(out, 0, sizeof(*out));
    out->height = (uint64_t)sh->header->height;
    memcpy(out->hash, hh, 64);
    out->parts_total = bid->part_set_header.total;
    memcpy(out->parts_hash, bid->part_set_header.hash, 64);
    return 0;
}

/* ── the output queue ────────────────────────────────────────────────── */

/* Requests, closes and events are never dropped: their number is bounded by
 * the window (16 requests, a status question per peer every 10 s, one close
 * per peer, a few events). Answers to a peer's own questions are not: a peer
 * that asks without end gets no more than NODUS_SPAN_ANSWER_QUEUE_MAX of
 * them waiting; the rest is dropped (it is an answer, not a promise). */
static void out_push(nodus_span_t *s, const nodus_span_out_t *o) {
    if (s->q_head == s->q_n) s->q_head = s->q_n = s->q_answers = 0;  /* drained */
    if (o->answer && s->q_answers >= NODUS_SPAN_ANSWER_QUEUE_MAX) return;
    if (s->q_n == s->q_cap) {
        size_t nc;
        nodus_span_out_t *g = NULL;
        if (s->q_cap <= SIZE_MAX / 2 / sizeof(*g)) {       /* cap * 2 and bytes */
            nc = s->q_cap ? s->q_cap * 2 : 32;
            g = realloc(s->q, nc * sizeof(*g));
        }
        if (!g) {
            QGP_LOG_ERROR(LOG_TAG, "output queue: out of memory");
            s->state = NODUS_SPAN_STOPPED;
            return;
        }
        s->q = g;
        s->q_cap = nc;
    }
    s->q[s->q_n++] = *o;
    if (o->answer) s->q_answers++;
}

int nodus_span_take(nodus_span_t *s, nodus_span_out_t *o) {
    if (!s || !o || s->q_head >= s->q_n) return 0;
    *o = s->q[s->q_head++];
    if (o->answer && s->q_answers) s->q_answers--;
    return 1;
}

static void emit_event(nodus_span_t *s, int code, uint64_t height) {
    nodus_span_out_t o;
    memset(&o, 0, sizeof(o));
    o.kind = NODUS_SPAN_OUT_EVENT;
    o.code = code;
    o.height = height;
    out_push(s, &o);
}

static void emit_send(nodus_span_t *s, uint32_t peer, cmt_bsync_msg_kind_t kind,
                      int64_t height, int answer) {
    nodus_span_out_t o;
    cmt_bsync_msg_t m;
    memset(&o, 0, sizeof(o));
    cmt_bsync_msg_init(&m);
    m.kind = kind;
    m.height = height;
    o.kind = NODUS_SPAN_OUT_SEND;
    o.peer = peer;
    o.answer = answer;
    o.height = height > 0 ? (uint64_t)height : 0;
    if (cmt_bsync_msg_marshal(&m, o.msg, sizeof(o.msg), &o.msg_len) != CMT_OK)
        return;
    out_push(s, &o);
}

/* ── peers ───────────────────────────────────────────────────────────── */

static span_peer_t *peer_find(nodus_span_t *s, uint32_t id) {
    for (size_t i = 0; i < s->n_peers; i++)
        if (s->peers[i].id == id) return &s->peers[i];
    return NULL;
}

static int pend_remove(span_peer_t *p, uint64_t h) {
    for (uint32_t i = 0; i < p->n_pend; i++) {
        if (p->pend[i] == h) {
            p->pend[i] = p->pend[--p->n_pend];
            return 1;
        }
    }
    return 0;
}

static int nobl_has(const span_peer_t *p, uint64_t h) {
    uint32_t n = p->n_nobl < 8 ? p->n_nobl : 8;
    for (uint32_t i = 0; i < n; i++)
        if (p->nobl[i] == h) return 1;
    return 0;
}

static span_slot_t *slot_of(nodus_span_t *s, uint64_t h) {
    span_slot_t *sl = &s->slot[h % NODUS_SPAN_AHEAD];
    return (sl->state != SL_FREE && sl->h == h) ? sl : NULL;
}

static void slot_clear(nodus_span_t *s, span_slot_t *sl) {
    if (sl->state == SL_WAIT) {
        s->wait_bytes -= sl->len;
        free(sl->buf);
    }
    memset(sl, 0, sizeof(*sl));
}

/* Remove a peer: the requests it had go back to "not asked". Blocks it sent
 * that wait stay (they are checked when their turn comes). */
static void peer_remove(nodus_span_t *s, uint32_t id) {
    for (size_t i = 0; i < s->n_peers; i++) {
        if (s->peers[i].id != id) continue;
        for (size_t j = 0; j < NODUS_SPAN_AHEAD; j++) {
            span_slot_t *sl = &s->slot[j];
            if (sl->state == SL_REQ && sl->peer == id) slot_clear(s, sl);
        }
        s->peers[i] = s->peers[--s->n_peers];
        return;
    }
}

/* This machine failed while it read a peer's message (memory): whatever the
 * peer had asked for or answered is unknown, and it is not the peer's fault.
 * Its open requests go back to "not asked" (the slots are free, the peer owes
 * nothing), so that no time-out closes it for a message it did send. Their
 * answers may be on the way: as many blocks as were open are dropped without
 * a word instead of closing the peer for a block nobody asked for. */
static void peer_requests_reset(nodus_span_t *s, span_peer_t *p) {
    for (size_t j = 0; j < NODUS_SPAN_AHEAD; j++) {
        span_slot_t *sl = &s->slot[j];
        if (sl->state == SL_REQ && sl->peer == p->id) slot_clear(s, sl);
    }
    p->late = p->n_pend;
    p->n_pend = 0;
    QGP_LOG_WARN(LOG_TAG, "peer %u: a message could not be read here "
                 "(memory); its open requests are asked again", p->id);
}

/* Tell the caller to close a peer, and forget it. A peer that is already
 * gone is not announced twice. */
static void peer_close(nodus_span_t *s, uint32_t id, nodus_span_close_t why,
                       nodus_span_v_t detail, uint64_t height) {
    nodus_span_out_t o;
    if (!peer_find(s, id)) return;
    memset(&o, 0, sizeof(o));
    o.kind = NODUS_SPAN_OUT_CLOSE;
    o.peer = id;
    o.code = (int)why;
    o.detail = (int)detail;
    o.height = height;
    out_push(s, &o);
    peer_remove(s, id);
}

int nodus_span_peer_add(nodus_span_t *s, uint32_t peer, int64_t now_ns) {
    span_peer_t *p;
    if (!s || s->state == NODUS_SPAN_REPLAYING) return -1;
    if (peer_find(s, peer)) return 0;
    if (s->n_peers >= NODUS_SPAN_MAX_PEERS) return -1;
    if (s->n_peers == s->cap_peers) {
        size_t nc;
        span_peer_t *g;
        if (s->cap_peers > SIZE_MAX / 2 / sizeof(*g)) return -1;  /* cap * 2, bytes */
        nc = s->cap_peers ? s->cap_peers * 2 : 16;
        g = realloc(s->peers, nc * sizeof(*g));
        if (!g) return -1;
        s->peers = g;
        s->cap_peers = nc;
    }
    p = &s->peers[s->n_peers++];
    memset(p, 0, sizeof(*p));
    p->id = peer;
    p->status_asked_ns = now_ns;
    emit_send(s, peer, CMT_BSYNC_MSG_STATUS_REQUEST, 0, 0);
    return 0;
}

void nodus_span_peer_gone(nodus_span_t *s, uint32_t peer) {
    if (s) peer_remove(s, peer);
}

/* ── accepting a block ───────────────────────────────────────────────── */

typedef struct {
    cmt_header_t hdr;
    uint8_t      hash[64];
    uint8_t     *canon;          /* the re-marshalled block, heap */
    size_t       canon_len;
} span_acc_t;

/* All the checks of the header's "THE BINDING" for the block at the cursor.
 * On OK the result is in *a (a->canon is the caller's to free). */
static nodus_span_v_t verify_block(nodus_span_t *s, const uint8_t *raw,
                                   size_t len, span_acc_t *a) {
    const uint64_t h = s->cursor;
    span_dec_t d;
    cmt_light_error_t lerr;
    cmt_part_set_header_t exp;
    cmt_part_set_t ps;
    cmt_part_t *parts = NULL;
    uint8_t *canon = NULL;
    size_t cap, n = 0, total;
    nodus_span_v_t v;
    int rc;

    memset(a, 0, sizeof(*a));
    rc = dec_decode(&d, s->cfg.max_evidence, raw, len);
    if (rc == CMT_FAULT) return NODUS_SPAN_V_FAULT;
    if (rc != CMT_OK) return NODUS_SPAN_V_DECODE;

    if (d.block.header.height <= 0 || (uint64_t)d.block.header.height != h) {
        v = NODUS_SPAN_V_HEIGHT;
        goto out;
    }
    rc = cmt_header_hash(&d.block.header, a->hash);
    if (rc != CMT_OK) {
        v = rc == CMT_FAULT ? NODUS_SPAN_V_FAULT : NODUS_SPAN_V_DECODE;
        goto out;
    }
    if (d.block.header.last_block_id.hash_len != 64 ||
        d.block.header.last_block_id.part_set_header.hash_len != 64) {
        v = NODUS_SPAN_V_CHAIN;      /* it must name the block below it */
        goto out;
    }

    memset(&exp, 0, sizeof(exp));
    if (h == s->top.height) {
        if (memcmp(a->hash, s->top.hash, 64) != 0) {
            v = NODUS_SPAN_V_TOP_HASH;
            goto out;
        }
        exp.total = s->top.parts_total;
        memcpy(exp.hash, s->top.parts_hash, 64);
        exp.hash_len = 64;
    } else {
        rc = cmt_light_verify_backwards(&d.block.header, &s->above,
                                        CMT_BLOCK_PROTOCOL, &lerr);
        if (rc == CMT_FAULT) { v = NODUS_SPAN_V_FAULT; goto out; }
        if (rc != CMT_OK ||
            s->above.last_block_id.hash_len != 64 ||
            memcmp(a->hash, s->above.last_block_id.hash, 64) != 0) {
            v = NODUS_SPAN_V_CHAIN;
            goto out;
        }
        exp = s->above.last_block_id.part_set_header;
    }
    if (h == s->low + 1 && s->have_low_hash &&
        memcmp(d.block.header.last_block_id.hash, s->low_hash, 64) != 0) {
        v = NODUS_SPAN_V_LOW;
        goto out;
    }

    /* the bytes that will be written, and the part set of THOSE bytes */
    cap = len + len / 8u + 4096u;
    if (cap > s->cfg.max_block_bytes + 4096u) cap = (size_t)s->cfg.max_block_bytes + 4096u;
    canon = malloc(cap);
    if (!canon) { v = NODUS_SPAN_V_FAULT; goto out; }
    rc = cmt_block_marshal(&d.block, canon, cap, &n);
    if (rc == CMT_REJECT && cap < (size_t)s->cfg.max_block_bytes + 4096u) {
        uint8_t *g;
        cap = (size_t)s->cfg.max_block_bytes + 4096u;
        g = realloc(canon, cap);
        if (!g) { v = NODUS_SPAN_V_FAULT; goto out; }
        canon = g;
        rc = cmt_block_marshal(&d.block, canon, cap, &n);
    }
    if (rc == CMT_FAULT) { v = NODUS_SPAN_V_FAULT; goto out; }
    if (rc != CMT_OK || n == 0 || n > s->cfg.max_block_bytes) {
        v = NODUS_SPAN_V_SIZE;
        goto out;
    }
    total = (n + CMT_BLOCK_PART_SIZE_BYTES - 1u) / CMT_BLOCK_PART_SIZE_BYTES;
    if (total == 0 || total > CMT_PART_SET_MAX_PARTS) {
        v = NODUS_SPAN_V_PARTS;
        goto out;
    }
    parts = calloc(total, sizeof(*parts));
    if (!parts) { v = NODUS_SPAN_V_FAULT; goto out; }
    rc = cmt_new_part_set_from_data(canon, n, CMT_BLOCK_PART_SIZE_BYTES, parts,
                                    total, &ps);
    if (rc == CMT_FAULT) { v = NODUS_SPAN_V_FAULT; goto out; }
    if (rc != CMT_OK || ps.total != exp.total ||
        !cmt_part_set_hashes_to(&ps, exp.hash, 64)) {
        v = NODUS_SPAN_V_PARTS;
        goto out;
    }

    a->hdr = d.block.header;
    a->canon = canon;
    a->canon_len = n;
    canon = NULL;
    v = NODUS_SPAN_V_OK;
out:
    free(canon);
    free(parts);
    dec_free(&d);
    return v;
}

/* Take an accepted block into the state: its hash and the hash below it, the
 * header the next block is checked against, the cursor. */
static void take_accepted(nodus_span_t *s, const span_acc_t *a) {
    const uint64_t h = s->cursor;
    memcpy(s->hashes[h - s->low], a->hash, 64);
    memcpy(s->hashes[h - 1 - s->low], a->hdr.last_block_id.hash, 64);
    s->above = a->hdr;
    s->cursor = h - 1;
    s->accepted++;
}

static void span_complete(nodus_span_t *s) {
    if (nodus_fs_fsync(s->fd) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "fsync of the span file failed");
        s->state = NODUS_SPAN_STOPPED;
        emit_event(s, NODUS_SPAN_EV_STOPPED_IO, s->cursor);
        return;
    }
    s->state = NODUS_SPAN_COMPLETE;
    for (size_t j = 0; j < NODUS_SPAN_AHEAD; j++) slot_clear(s, &s->slot[j]);
    emit_event(s, NODUS_SPAN_EV_COMPLETE, s->low);
}

/* Verify the block at the cursor and write it. Sender is blamed on failure.
 * @return 1 accepted, 0 refused (peer closed, nothing written), -1 stopped. */
static int accept_at_cursor(nodus_span_t *s, uint32_t sender, const uint8_t *raw,
                            size_t len) {
    const uint64_t h = s->cursor;
    span_acc_t a;
    nodus_span_v_t v = verify_block(s, raw, len, &a);
    uint8_t pre[SPAN_RECORD_HDR];

    if (v == NODUS_SPAN_V_FAULT) {
        /* this machine's memory or digest, not the peer's block: it is asked
         * for again */
        s->last_refusal = v;
        QGP_LOG_WARN(LOG_TAG, "block %" PRIu64 " could not be checked here "
                     "(memory); asked again", h);
        return 0;
    }
    if (v != NODUS_SPAN_V_OK) {
        s->last_refusal = v;
        QGP_LOG_WARN(LOG_TAG, "block %" PRIu64 " from peer %u refused (%d)", h,
                     sender, (int)v);
        peer_close(s, sender, NODUS_SPAN_CLOSE_BAD_BLOCK, v, h);
        return 0;
    }
    put_be64(pre, h);
    put_be32(pre + 8, (uint32_t)a.canon_len);
    if (nodus_fs_pwrite_all(s->fd, pre, sizeof(pre), s->file_end) != 0 ||
        nodus_fs_pwrite_all(s->fd, a.canon, a.canon_len,
                            s->file_end + SPAN_RECORD_HDR) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "write of block %" PRIu64 " to the span file failed",
                      h);
        free(a.canon);
        s->state = NODUS_SPAN_STOPPED;
        emit_event(s, NODUS_SPAN_EV_STOPPED_IO, h);
        return -1;
    }
    s->file_end += SPAN_RECORD_HDR + a.canon_len;
    free(a.canon);
    take_accepted(s, &a);
    if (s->cursor == s->low) span_complete(s);
    return s->state == NODUS_SPAN_STOPPED ? -1 : 1;
}

/* Blocks that arrived early and whose turn has come. */
static void drain(nodus_span_t *s) {
    while (s->state == NODUS_SPAN_ACTIVE) {
        span_slot_t *sl = slot_of(s, s->cursor);
        uint8_t *buf;
        size_t len;
        uint32_t sender;
        if (!sl || sl->state != SL_WAIT) return;
        buf = sl->buf;
        len = sl->len;
        sender = sl->peer;
        sl->buf = NULL;                  /* ours now; slot_clear frees none */
        s->wait_bytes -= len;
        s->mem_full = 0;                 /* room again: ask beyond the cursor */
        sl->state = SL_FREE;
        memset(sl, 0, sizeof(*sl));
        (void)accept_at_cursor(s, sender, buf, len);
        free(buf);
    }
}

/* ── messages ────────────────────────────────────────────────────────── */

static void on_block_response(nodus_span_t *s, span_peer_t *p,
                              const cmt_bsync_msg_t *m) {
    const uint32_t id = p->id;
    uint64_t h;
    span_slot_t *sl;

    if (!m->has_block || m->block_len == 0 ||
        block_peek_height(m->block, m->block_len, &h) != 0) {
        peer_close(s, id, NODUS_SPAN_CLOSE_MALFORMED, NODUS_SPAN_V_OK, 0);
        return;
    }
    if (m->block_len > s->cfg.max_block_bytes) {
        peer_close(s, id, NODUS_SPAN_CLOSE_TOO_BIG, NODUS_SPAN_V_OK, h);
        return;
    }
    sl = slot_of(s, h);
    if (!pend_remove(p, h) || !sl || sl->state != SL_REQ || sl->peer != id) {
        if (p->late) { p->late--; return; }
        peer_close(s, id, NODUS_SPAN_CLOSE_UNSOLICITED, NODUS_SPAN_V_OK, h);
        return;
    }
    if (h == s->cursor) {
        memset(sl, 0, sizeof(*sl));
        if (accept_at_cursor(s, id, m->block, m->block_len) > 0) drain(s);
        return;
    }
    /* early: it waits for the hash of the block above it */
    if (s->wait_bytes + m->block_len > s->cfg.wait_bytes) {
        memset(sl, 0, sizeof(*sl));          /* asked again later, see poll */
        s->dropped++;
        s->mem_full = 1;
        return;
    }
    {
        uint8_t *copy = malloc(m->block_len);
        if (!copy) {
            memset(sl, 0, sizeof(*sl));
            return;
        }
        memcpy(copy, m->block, m->block_len);
        sl->state = SL_WAIT;
        sl->buf = copy;
        sl->len = m->block_len;
        sl->deadline = 0;
        s->wait_bytes += m->block_len;
        if (s->wait_bytes > s->wait_peak) s->wait_peak = s->wait_bytes;
    }
}

void nodus_span_on_message(nodus_span_t *s, uint32_t peer, const uint8_t *msg,
                           size_t len, int64_t now_ns) {
    span_peer_t *p;
    cmt_bsync_msg_t m;
    cmt_bsync_msg_err_t merr;
    bool is_br = false;
    size_t cs = 0, es = 0;
    int rc;
    (void)now_ns;
    if (!s || s->state == NODUS_SPAN_STOPPED ||
        s->state == NODUS_SPAN_REPLAYING)
        return;
    p = peer_find(s, peer);
    if (!p) return;
    if (!msg || len == 0) {
        peer_close(s, peer, NODUS_SPAN_CLOSE_MALFORMED, NODUS_SPAN_V_OK, 0);
        return;
    }
    /* the largest valid message is a block response: the block limit + 5
     * (plan section 8). Longer is refused before anything is decoded. */
    if (len > (size_t)s->cfg.max_block_bytes + NODUS_SPAN_MSG_EXTRA) {
        peer_close(s, peer, NODUS_SPAN_CLOSE_TOO_BIG, NODUS_SPAN_V_OK, 0);
        return;
    }
    /* the allocation-free stub first: the reference's FilterMsgBytes */
    rc = cmt_bsync_msg_sig_count(msg, len, &is_br, &cs, &es);
    if (rc != CMT_OK && rc != CMT_REJECT) {        /* CMT_FAULT: ours */
        peer_requests_reset(s, p);
        return;
    }
    if (rc != CMT_OK || (is_br && (cs > (size_t)CMT_MAX_VOTES_COUNT ||
                                   es > (size_t)CMT_MAX_VOTES_COUNT))) {
        peer_close(s, peer, NODUS_SPAN_CLOSE_MALFORMED, NODUS_SPAN_V_OK, 0);
        return;
    }
    cmt_bsync_msg_init(&m);
    rc = cmt_bsync_msg_unmarshal(msg, len, &m);
    if (rc != CMT_OK && rc != CMT_REJECT) {        /* CMT_FAULT: ours */
        cmt_bsync_msg_release(&m);
        peer_requests_reset(s, p);
        return;
    }
    if (rc == CMT_OK) {
        int vr = cmt_bsync_validate_msg(&m, &merr);
        if (vr != CMT_OK && vr != CMT_REJECT) {    /* CMT_FAULT: ours */
            cmt_bsync_msg_release(&m);
            peer_requests_reset(s, p);
            return;
        }
        if (vr != CMT_OK) rc = CMT_REJECT;
    }
    if (rc != CMT_OK) {
        cmt_bsync_msg_release(&m);
        peer_close(s, peer, NODUS_SPAN_CLOSE_MALFORMED, NODUS_SPAN_V_OK, 0);
        return;
    }
    switch (m.kind) {
    case CMT_BSYNC_MSG_STATUS_REQUEST:
        emit_send(s, peer, CMT_BSYNC_MSG_STATUS_RESPONSE, 0, 1);   /* 0, 0 */
        break;
    case CMT_BSYNC_MSG_BLOCK_REQUEST:
        emit_send(s, peer, CMT_BSYNC_MSG_NO_BLOCK_RESPONSE, m.height, 1);
        break;
    case CMT_BSYNC_MSG_STATUS_RESPONSE:
        p->base = m.base;
        p->height = m.height;
        p->have_status = 1;
        break;
    case CMT_BSYNC_MSG_NO_BLOCK_RESPONSE: {
        span_slot_t *sl = m.height > 0 ? slot_of(s, (uint64_t)m.height) : NULL;
        if (m.height > 0 && pend_remove(p, (uint64_t)m.height)) {
            if (sl && sl->state == SL_REQ && sl->peer == peer) slot_clear(s, sl);
            p->nobl[p->n_nobl++ % 8] = (uint64_t)m.height;
        }
        break;
    }
    case CMT_BSYNC_MSG_BLOCK_RESPONSE:
        on_block_response(s, p, &m);
        break;
    default:
        peer_close(s, peer, NODUS_SPAN_CLOSE_MALFORMED, NODUS_SPAN_V_OK, 0);
        break;
    }
    cmt_bsync_msg_release(&m);
}

/* ── time ────────────────────────────────────────────────────────────── */

static span_peer_t *pick_peer(nodus_span_t *s, uint64_t h) {
    span_peer_t *best = NULL;
    for (size_t i = 0; i < s->n_peers; i++) {
        span_peer_t *p = &s->peers[i];
        if (!p->have_status || p->n_pend >= NODUS_SPAN_PER_PEER) continue;
        if (p->base < 0 || p->height < 0) continue;
        if ((uint64_t)p->base > h || (uint64_t)p->height < h) continue;
        if (nobl_has(p, h)) continue;
        if (!best || p->n_pend < best->n_pend) best = p;
    }
    return best;
}

void nodus_span_poll(nodus_span_t *s, int64_t now_ns) {
    if (!s || s->state != NODUS_SPAN_ACTIVE) return;

    /* 1. requests that ran out: the peer is closed */
    for (size_t j = 0; j < NODUS_SPAN_AHEAD; j++) {
        span_slot_t *sl = &s->slot[j];
        if (sl->state == SL_REQ && now_ns >= sl->deadline)
            peer_close(s, sl->peer, NODUS_SPAN_CLOSE_TIMEOUT, NODUS_SPAN_V_OK,
                       sl->h);
    }

    /* 2. a peer whose status does not reach the cursor is asked again */
    for (size_t i = 0; i < s->n_peers; i++) {
        span_peer_t *p = &s->peers[i];
        int reaches = p->have_status && p->height >= 0 &&
                      (uint64_t)p->height >= s->cursor;
        if (!reaches && now_ns - p->status_asked_ns >= SPAN_STATUS_RETRY_NS) {
            p->status_asked_ns = now_ns;
            emit_send(s, p->id, CMT_BSYNC_MSG_STATUS_REQUEST, 0, 0);
        }
    }

    /* 3. the window: the cursor and the 15 below it. Beyond the cursor
     *    nothing is asked while the early blocks fill their memory. */
    for (uint64_t d = 0; d < NODUS_SPAN_AHEAD; d++) {
        uint64_t h;
        span_slot_t *sl;
        span_peer_t *p;
        if (s->cursor < d || s->cursor - d <= s->low) break;
        h = s->cursor - d;
        if (d > 0 && (s->mem_full || s->wait_bytes >= s->cfg.wait_bytes)) break;
        sl = &s->slot[h % NODUS_SPAN_AHEAD];
        if (sl->state != SL_FREE) continue;
        p = pick_peer(s, h);
        if (!p) {
            if (d == 0 && !s->no_peer_said) {
                s->no_peer_said = 1;
                emit_event(s, NODUS_SPAN_EV_NO_PEER, h);
            }
            continue;
        }
        if (d == 0) s->no_peer_said = 0;
        sl->h = h;
        sl->state = SL_REQ;
        sl->peer = p->id;
        sl->deadline = now_ns + NODUS_SPAN_TIMEOUT_NS;
        p->pend[p->n_pend++] = h;
        emit_send(s, p->id, CMT_BSYNC_MSG_BLOCK_REQUEST, (int64_t)h, 0);
    }
}

/* ── open, close, replay ─────────────────────────────────────────────── */

nodus_span_state_t nodus_span_state(const nodus_span_t *s) {
    return s ? s->state : NODUS_SPAN_STOPPED;
}

void nodus_span_stats(const nodus_span_t *s, nodus_span_stats_t *o) {
    if (!s || !o) return;
    memset(o, 0, sizeof(*o));
    o->next_height = s->cursor;
    o->accepted = s->accepted;
    o->waiting_bytes = s->wait_bytes;
    o->waiting_peak = s->wait_peak;
    o->dropped_for_memory = s->dropped;
    for (size_t j = 0; j < NODUS_SPAN_AHEAD; j++)
        if (s->slot[j].state == SL_REQ) o->in_flight++;
    o->peers = (uint32_t)s->n_peers;
    o->last_refusal = s->last_refusal;
}

const uint8_t (*nodus_span_hashes(const nodus_span_t *s, uint64_t *first,
                                  size_t *n))[64] {
    if (!s || s->state != NODUS_SPAN_COMPLETE) return NULL;
    if (first) *first = s->low;
    if (n) *n = s->n_hashes;
    return (const uint8_t (*)[64])s->hashes;
}

int nodus_span_sync(nodus_span_t *s) {
    return (s && s->fd >= 0 && nodus_fs_fsync(s->fd) == 0) ? 0 : -1;
}

void nodus_span_free(nodus_span_t *s) {
    if (!s) return;
    for (size_t j = 0; j < NODUS_SPAN_AHEAD; j++) slot_clear(s, &s->slot[j]);
    if (s->fd >= 0) nodus_fs_close(s->fd);
    free(s->rp_off);
    free(s->rp_len);
    free(s->peers);
    free(s->q);
    free(s->hashes);
    free(s);
}

/* Re-check the records of an existing file from its top block, `max_blocks`
 * of them or `max_bytes` bytes at most per call (the slice of
 * nodus_span_open_step). Every record is verified as when it arrived; the
 * file is cut at the first one that is torn, out of order or refused, and
 * after the last block the span needs. *done is set when the re-check has
 * ended (the cut is made). @return 0 / -1 (the span is freed by the caller;
 * the file is as it was). */
static int replay_slice(nodus_span_t *s, uint32_t max_blocks, uint64_t max_bytes,
                        int *done) {
    uint32_t blocks = 0;
    uint64_t bytes = 0;
    *done = 0;
    while (s->rp_i < s->rp_n && s->cursor > s->low) {
        const uint64_t i = s->rp_i;
        const uint32_t blen = s->rp_len[i];
        uint8_t *buf;
        span_acc_t a;
        nodus_span_v_t v;
        if (blocks > 0 && (blocks >= max_blocks || bytes >= max_bytes))
            return 0;                /* the slice is used up; more to do */
        buf = malloc(blen);
        if (!buf) return -1;
        if (nodus_fs_pread_all(s->fd, buf, blen,
                               s->rp_off[i] + SPAN_RECORD_HDR) != 0) {
            free(buf);
            return -1;               /* a read fault says nothing about the
                                      * record: the file is not cut         */
        }
        v = verify_block(s, buf, blen, &a);
        if (v == NODUS_SPAN_V_FAULT) { free(buf); return -1; }  /* ours: the file stays */
        if (v == NODUS_SPAN_V_OK &&
            (a.canon_len != blen || memcmp(a.canon, buf, a.canon_len) != 0)) {
            /* The bytes on disk are not the bytes the check compared (the
             * decoder skipped something, an unknown field): what was
             * verified is not what the writer would read. Changed. */
            free(a.canon);
            QGP_LOG_WARN(LOG_TAG, "span file: block %" PRIu64 " is not the "
                         "marshalled form of itself; the file is cut there",
                         s->cursor);
            free(buf);
            break;
        }
        free(buf);
        if (v != NODUS_SPAN_V_OK) {
            QGP_LOG_WARN(LOG_TAG, "span file: block %" PRIu64
                         " does not verify (%d); the file is cut there",
                         s->cursor, (int)v);
            s->last_refusal = v;
            break;
        }
        free(a.canon);
        take_accepted(s, &a);
        s->rp_good_end = s->rp_off[i] + SPAN_RECORD_HDR + blen;
        s->rp_i++;
        blocks++;
        bytes += blen;
    }
    s->file_end = s->rp_good_end;
    if (s->rp_good_end != s->rp_size) {
        if (nodus_fs_truncate(s->fd, s->rp_good_end) != 0) return -1;
        if (nodus_fs_fsync(s->fd) != 0) return -1;
    }
    free(s->rp_off);
    free(s->rp_len);
    s->rp_off = NULL;
    s->rp_len = NULL;
    s->rp_n = s->rp_i = 0;
    *done = 1;
    return 0;
}

/* The end of the re-check (or of an open with nothing to re-check): the
 * span is complete when the cursor reached `low`. */
static nodus_span_rc_t open_finish(nodus_span_t *s) {
    s->state = NODUS_SPAN_ACTIVE;
    if (s->cursor == s->low) span_complete(s);
    return s->state == NODUS_SPAN_STOPPED ? NODUS_SPAN_ERR_IO : NODUS_SPAN_OK;
}

nodus_span_rc_t nodus_span_open_step(nodus_span_t *s, uint32_t max_blocks,
                                     uint64_t max_bytes, int *done) {
    int d = 0;
    if (done) *done = 0;
    if (!s) return NODUS_SPAN_ERR_ARGUMENT;
    if (s->state != NODUS_SPAN_REPLAYING) {
        if (done) *done = 1;
        return NODUS_SPAN_OK;
    }
    if (replay_slice(s, max_blocks ? max_blocks : 1u, max_bytes ? max_bytes : 1u,
                     &d) != 0)
        return NODUS_SPAN_ERR_IO;
    if (!d) return NODUS_SPAN_OK;
    if (done) *done = 1;
    return open_finish(s);
}

nodus_span_rc_t nodus_span_open(const nodus_span_cfg_t *cfg, const char *dir,
                                const nodus_span_top_t *top, uint64_t low,
                                const uint8_t low_hash[64], nodus_span_t **out) {
    nodus_span_t *s = NULL;
    nodus_span_rc_t rc;
    if (!out) return NODUS_SPAN_ERR_ARGUMENT;
    rc = nodus_span_open_begin(cfg, dir, top, low, low_hash, &s);
    if (rc != NODUS_SPAN_OK) {
        *out = NULL;
        return rc;
    }
    while (s->state == NODUS_SPAN_REPLAYING) {
        int done = 0;
        rc = nodus_span_open_step(s, UINT32_MAX, UINT64_MAX, &done);
        if (rc != NODUS_SPAN_OK) {
            nodus_span_free(s);
            *out = NULL;
            return rc;
        }
    }
    *out = s;
    return NODUS_SPAN_OK;
}

nodus_span_rc_t nodus_span_open_begin(const nodus_span_cfg_t *cfg,
                                      const char *dir,
                                      const nodus_span_top_t *top, uint64_t low,
                                      const uint8_t low_hash[64],
                                      nodus_span_t **out) {
    char path[NODUS_SEG_PATH_MAX];
    span_name_t *names = NULL;
    size_t nn = 0;
    nodus_span_t *s;
    if (!dir || !top || !out) return NODUS_SPAN_ERR_ARGUMENT;
    *out = NULL;
    if (top->height == 0 || top->height <= low ||
        top->height - low > NODUS_SPAN_MAX_BLOCKS || top->parts_total == 0 ||
        top->parts_total > CMT_PART_SET_MAX_PARTS ||
        span_path(dir, low, top->height, path, sizeof(path)) != 0)
        return NODUS_SPAN_ERR_ARGUMENT;

    if (names_list(dir, &names, &nn) != 0) return NODUS_SPAN_ERR_IO;
    for (size_t i = 0; i < nn; i++) {
        if (names[i].low == low && names[i].high == top->height) continue;
        if (names[i].low < top->height && low < names[i].high) {
            free(names);                       /* the heights overlap */
            return NODUS_SPAN_ERR_OVERLAP;
        }
    }
    free(names);

    s = calloc(1, sizeof(*s));
    if (!s) return NODUS_SPAN_ERR_NOMEM;
    s->fd = -1;
    cfg_defaults(&s->cfg, cfg);
    snprintf(s->dir, sizeof(s->dir), "%s", dir);
    s->top = *top;
    s->low = low;
    if (low_hash) {
        memcpy(s->low_hash, low_hash, 64);
        s->have_low_hash = 1;
    }
    s->cursor = top->height;
    s->n_hashes = (size_t)(top->height - low) + 1u;
    s->hashes = calloc(s->n_hashes, 64);
    if (!s->hashes) { free(s); return NODUS_SPAN_ERR_NOMEM; }
    memcpy(s->hashes[top->height - low], top->hash, 64);

    s->fd = nodus_fs_open_rw_create(path);
    if (s->fd < 0) { nodus_span_free(s); return NODUS_SPAN_ERR_IO; }
    {
        span_file_t idx;
        memset(&idx, 0, sizeof(idx));
        idx.fd = s->fd;
        idx.low = low;
        idx.high = top->height;
        if (nodus_fs_size(s->fd, &idx.size) != 0 || file_index(&idx) != 0) {
            free(idx.off);
            free(idx.len);
            nodus_span_free(s);
            return NODUS_SPAN_ERR_IO;
        }
        if (idx.size > 0) {
            /* records to re-check: the slices of nodus_span_open_step; the
             * index moves into the span */
            s->rp_off = idx.off;
            s->rp_len = idx.len;
            s->rp_n = idx.n;
            s->rp_i = 0;
            s->rp_size = idx.size;
            s->rp_good_end = 0;
            s->state = NODUS_SPAN_REPLAYING;
        } else {
            free(idx.off);
            free(idx.len);
            s->file_end = 0;
        }
    }
    if (s->state != NODUS_SPAN_REPLAYING) {
        if (open_finish(s) != NODUS_SPAN_OK) {
            nodus_span_free(s);
            return NODUS_SPAN_ERR_IO;
        }
    }
    *out = s;
    return NODUS_SPAN_OK;
}

/* ── the period writer ───────────────────────────────────────────────── */

struct nodus_spanw {
    const nodus_spool_t *sp;
    uint64_t             k;
    nodus_seg_hash_src_t hs;
    nodus_seg_build_t   *b;
    int                  scanned;
    uint64_t             cache_h;          /* height the cached part set is of */
    uint8_t             *cache_buf;
    cmt_part_t          *cache_parts;
    uint32_t             cache_total;
    uint8_t             *proto;            /* NODUS_SEG_PART_PROTO_MAX         */
    uint8_t             *hdr;              /* NODUS_SEG_HEADER_MAX             */
    uint8_t             *commit;           /* NODUS_SEG_COMMIT_MAX             */
};

static void cache_drop(nodus_spanw_t *w) {
    free(w->cache_buf);
    free(w->cache_parts);
    w->cache_buf = NULL;
    w->cache_parts = NULL;
    w->cache_total = 0;
    w->cache_h = 0;
}

nodus_spanw_open_t nodus_spanw_open(const nodus_spool_t *sp, const char *seg_dir,
                                    uint64_t k, const nodus_seg_hash_src_t *hs,
                                    nodus_spanw_t **out) {
    nodus_spanw_t *w;
    uint64_t first, last;
    int held;
    if (!sp || !seg_dir || !hs || !hs->hash_at || !out || k == 0 ||
        k > UINT64_MAX / SPAN_P - 1)
        return NODUS_SPANW_OPEN_FAULT;
    *out = NULL;
    first = (k - 1) * SPAN_P + 1;
    last = k * SPAN_P;
    held = nodus_seg_held(seg_dir, k);
    if (held < 0) return NODUS_SPANW_OPEN_FAULT;
    if (held == 1) return NODUS_SPANW_OPEN_HELD;
    for (uint64_t h = first; h <= last + 1; h++)
        if (!nodus_spool_have(sp, h)) return NODUS_SPANW_OPEN_NOT_READY;
    w = calloc(1, sizeof(*w));
    if (!w) return NODUS_SPANW_OPEN_FAULT;
    w->sp = sp;
    w->k = k;
    w->hs = *hs;
    w->proto = malloc(NODUS_SEG_PART_PROTO_MAX);
    w->hdr = malloc(NODUS_SEG_HEADER_MAX);
    w->commit = malloc(NODUS_SEG_COMMIT_MAX);
    if (!w->proto || !w->hdr || !w->commit ||
        nodus_seg_build_open_src(seg_dir, k, &w->hs, &w->b) != 0) {
        nodus_spanw_free(w);
        return NODUS_SPANW_OPEN_FAULT;
    }
    *out = w;
    return NODUS_SPANW_OPEN_OK;
}

void nodus_spanw_free(nodus_spanw_t *w) {
    if (!w) return;
    nodus_seg_build_free(w->b);
    cache_drop(w);
    free(w->proto);
    free(w->hdr);
    free(w->commit);
    free(w);
}

void nodus_spanw_discard(nodus_spanw_t *w) {
    if (!w) return;
    nodus_seg_build_discard(w->b);
    w->b = NULL;
    nodus_spanw_free(w);
}

/* header(h+1) as the canonical Header proto, from the first bytes of the
 * block h+1 (a Block's field 1). */
static nodus_seg_v_t header_of(nodus_spanw_t *w, uint64_t h1, size_t *hl) {
    uint8_t pre[16 + NODUS_SEG_HEADER_MAX];
    const span_file_t *f;
    uint64_t idx;
    size_t n, i = 0;
    uint64_t tag, l;
    size_t u;
    cmt_pb_header_t hd;
    if (spool_find(w->sp, h1, &f, &idx) != 0) return NODUS_SEG_V_FAULT;
    n = f->len[idx] < sizeof(pre) ? f->len[idx] : sizeof(pre);
    if (spool_read(w->sp, h1, 0, pre, n) != 0) return NODUS_SEG_V_IO;
    if (uv_read(pre, n, &tag, &u) != 0 || tag != 0x0a) return NODUS_SEG_V_HEADER_DECODE;
    i = u;
    if (uv_read(pre + i, n - i, &l, &u) != 0) return NODUS_SEG_V_HEADER_DECODE;
    i += u;
    if (l > NODUS_SEG_HEADER_MAX || l > n - i) return NODUS_SEG_V_HEADER_DECODE;
    if (cmt_pb_header_unmarshal(pre + i, (size_t)l, &hd) != CMT_OK ||
        cmt_pb_header_marshal(&hd, w->hdr, NODUS_SEG_HEADER_MAX, hl) != CMT_OK)
        return NODUS_SEG_V_HEADER_DECODE;
    return NODUS_SEG_V_OK;
}

/* The part set of block h, cached while the build stays on the height. */
static nodus_seg_v_t parts_of(nodus_spanw_t *w, uint64_t h) {
    uint8_t *buf = NULL;
    size_t len = 0, total;
    cmt_part_set_t ps;
    cmt_part_t *parts;
    int rc;
    if (w->cache_buf && w->cache_h == h) return NODUS_SEG_V_OK;
    cache_drop(w);
    rc = nodus_spool_get(w->sp, h, &buf, &len);
    if (rc != 0) return NODUS_SEG_V_IO;
    total = (len + CMT_BLOCK_PART_SIZE_BYTES - 1u) / CMT_BLOCK_PART_SIZE_BYTES;
    if (total == 0 || total > CMT_PART_SET_MAX_PARTS) { free(buf); return NODUS_SEG_V_PART_TOTAL; }
    parts = calloc(total, sizeof(*parts));
    if (!parts) { free(buf); return NODUS_SEG_V_FAULT; }
    rc = cmt_new_part_set_from_data(buf, len, CMT_BLOCK_PART_SIZE_BYTES, parts,
                                    total, &ps);
    if (rc != CMT_OK) {
        free(buf);
        free(parts);
        return rc == CMT_FAULT ? NODUS_SEG_V_FAULT : NODUS_SEG_V_PART_DECODE;
    }
    w->cache_buf = buf;
    w->cache_parts = parts;
    w->cache_total = (uint32_t)total;
    w->cache_h = h;
    return NODUS_SEG_V_OK;
}

nodus_spanw_status_t nodus_spanw_step(nodus_spanw_t *w, uint32_t max_heights,
                                      nodus_seg_v_t *why, uint64_t *at_height) {
    uint32_t budget = max_heights ? max_heights : 1u;
    if (why) *why = NODUS_SEG_V_OK;
    if (!w || !w->b) return NODUS_SPANW_FAULT;
    if (!w->scanned) {
        int rc = nodus_seg_build_resume_step(w->b, budget);
        if (rc < 0) return NODUS_SPANW_FAULT;
        if (rc == 0) return NODUS_SPANW_MORE;
        w->scanned = 1;
    }
    while (budget--) {
        uint64_t h;
        uint32_t part;
        bool need_header;
        nodus_seg_v_t v = NODUS_SEG_V_OK;
        int rc = nodus_seg_build_next(w->b, &h, &part, &need_header);
        if (rc == 1) return NODUS_SPANW_READY;
        if (rc < 0) return NODUS_SPANW_FAULT;
        if (at_height) *at_height = h;

        if (part == NODUS_SEG_PART_VALSET) return NODUS_SPANW_NEED_VALSET;
        if (part == NODUS_SEG_PART_COMMIT) {
            /* the commit of k·P is the last_commit of block k·P + 1 */
            uint8_t *buf = NULL;
            size_t len = 0, cl = 0;
            span_dec_t d;
            if (nodus_spool_get(w->sp, h + 1, &buf, &len) != 0)
                return NODUS_SPANW_FAULT;
            rc = dec_decode(&d, NODUS_SPAN_MAX_EVIDENCE, buf, len);
            if (rc != CMT_OK) {
                free(buf);
                if (rc == CMT_FAULT) return NODUS_SPANW_FAULT;
                if (why) *why = NODUS_SEG_V_COMMIT_DECODE;
                return NODUS_SPANW_REFUSED;
            }
            free(buf);
            if (!d.block.last_commit ||
                cmt_pb_commit_marshal(d.block.last_commit, w->commit,
                                      NODUS_SEG_COMMIT_MAX, &cl) != CMT_OK)
                v = NODUS_SEG_V_COMMIT_DECODE;
            dec_free(&d);
            if (v == NODUS_SEG_V_OK)
                v = nodus_seg_build_put_commit(w->b, w->commit, cl);
        } else if (need_header) {
            size_t hl = 0;
            v = header_of(w, h + 1, &hl);
            if (v == NODUS_SEG_V_OK)
                v = nodus_seg_build_put_header(w->b, h, w->hdr, hl);
        } else {
            size_t pl = 0;
            v = parts_of(w, h);
            if (v == NODUS_SEG_V_OK && part >= w->cache_total)
                v = NODUS_SEG_V_PART_TOTAL;
            if (v == NODUS_SEG_V_OK &&
                cmt_pb_part_marshal(&w->cache_parts[part], w->proto,
                                    NODUS_SEG_PART_PROTO_MAX, &pl) != CMT_OK)
                v = NODUS_SEG_V_PART_DECODE;
            if (v == NODUS_SEG_V_OK)
                v = nodus_seg_build_put_part_proto(w->b, h, part, w->proto, pl);
        }
        if (v != NODUS_SEG_V_OK) {
            if (why) *why = v;
            return (v == NODUS_SEG_V_IO || v == NODUS_SEG_V_FAULT)
                       ? NODUS_SPANW_FAULT : NODUS_SPANW_REFUSED;
        }
    }
    return NODUS_SPANW_MORE;
}

nodus_seg_v_t nodus_spanw_put_valset(nodus_spanw_t *w, const uint8_t *vs,
                                     size_t len) {
    if (!w || !w->b) return NODUS_SEG_V_FAULT;
    return nodus_seg_build_put_valset(w->b, vs, len);
}

int nodus_spanw_finish(nodus_spanw_t *w, uint8_t root[64]) {
    uint8_t (*hashes)[64];
    const uint64_t first = (w && w->k) ? (w->k - 1) * SPAN_P + 1 : 0;
    int ok = 0;
    if (!w || !w->b || !root) return -1;
    /* Root(k) first: after the publish there is nothing to undo */
    hashes = malloc((size_t)SPAN_P * 64u);
    if (!hashes) return -1;
    for (uint64_t i = 0; i < SPAN_P; i++)
        if (w->hs.hash_at(w->hs.ctx, first + i, hashes[i]) != 0) goto done;
    if (dna_v2_segment_root(w->k, (const uint8_t (*)[64])hashes, root) != 0)
        goto done;
    if (nodus_seg_build_finish(w->b) != 0) goto done;
    w->b = NULL;                          /* published and freed by finish */
    ok = 1;
done:
    free(hashes);
    if (ok) nodus_spanw_free(w);
    return ok ? 0 : -1;
}

/* ── retention ───────────────────────────────────────────────────────── */

static int ascending(const uint64_t *a, size_t n) {
    for (size_t i = 1; i < n; i++)
        if (a[i - 1] >= a[i]) return 0;
    return 1;
}

static int contains(const uint64_t *a, size_t n, uint64_t v) {
    for (size_t i = 0; i < n; i++)
        if (a[i] == v) return 1;
    return 0;
}

nodus_retain_why_t nodus_retain_next_delete(const nodus_retain_in_t *in,
                                            uint64_t *k_out) {
    size_t first_window;
    if (!in || !k_out || (in->n_hold && !in->hold) ||
        (in->n_disk && !in->on_disk) || (in->n_busy && !in->busy) ||
        !ascending(in->hold, in->n_hold) || !ascending(in->on_disk, in->n_disk))
        return NODUS_RETAIN_BAD_INPUT;
    /* the limit is the caller's (chain setting 28, or 3 under the old rule):
     * a limit nobody could have read from the chain is no input at all, so
     * an uninitialised struct deletes nothing */
    if (in->own_fail_limit < NODUS_STORAGE_RULE_LIMIT_MIN ||
        in->own_fail_limit > NODUS_STORAGE_RULE_LIMIT_MAX)
        return NODUS_RETAIN_BAD_INPUT;
    if (!in->refresh_verified) return NODUS_RETAIN_NOT_VERIFIED;
    if (!in->height_unchanged) return NODUS_RETAIN_HEIGHT_MOVED;
    if (!in->assigned) return NODUS_RETAIN_NO_ASSIGNMENT;
    if (!in->own_in_set) return NODUS_RETAIN_NOT_IN_SET;
    if (in->own_fail_streak >= in->own_fail_limit) return NODUS_RETAIN_SKIPPED;

    /* the newest NODUS_SPAN_RETAIN_PERIODS complete files stay */
    first_window = in->n_disk > NODUS_SPAN_RETAIN_PERIODS
                       ? in->n_disk - NODUS_SPAN_RETAIN_PERIODS : 0;
    for (size_t i = 0; i < first_window; i++) {
        const uint64_t k = in->on_disk[i];
        if (k == 0 || k > in->newest_published) continue;  /* not published */
        if (contains(in->hold, in->n_hold, k)) continue;
        if (contains(in->busy, in->n_busy, k)) continue;
        *k_out = k;
        return NODUS_RETAIN_DELETE;
    }
    return NODUS_RETAIN_NOTHING;
}

size_t nodus_retain_count(const uint64_t *on_disk, size_t n_disk,
                          uint64_t newest_published, size_t *of) {
    uint64_t top = newest_published, lo;
    size_t c = 0;
    if (of) *of = NODUS_SPAN_RETAIN_PERIODS;
    if (n_disk && on_disk && on_disk[n_disk - 1] > top) top = on_disk[n_disk - 1];
    if (top == 0) return 0;
    lo = top >= NODUS_SPAN_RETAIN_PERIODS ? top - (NODUS_SPAN_RETAIN_PERIODS - 1) : 1;
    for (size_t i = 0; i < n_disk; i++)
        if (on_disk[i] >= lo && on_disk[i] <= top) c++;
    return c;
}
