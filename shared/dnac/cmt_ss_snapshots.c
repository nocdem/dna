/**
 * @file shared/dnac/cmt_ss_snapshots.c
 * @brief cometbft @v0.38.27 statesync snapshot pool in C — see
 *        cmt_ss_snapshots.h for the deviations DV-1, DV-8, SS2-D1, SS2-D2.
 *
 * NOTHING HERE READS A CLOCK, DRAWS RANDOMNESS OR ITERATES A MAP.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "dnac/cmt_ss_snapshots.h"

#include <stdlib.h>
#include <string.h>

#define NOT_FOUND ((size_t)-1)

/* ══ snapshot ═════════════════════════════════════════════════════════ */

void cmt_ss_snapshot_init(cmt_ss_snapshot_t *s)
{
    if (s != NULL) {
        memset(s, 0, sizeof(*s));
    }
}

void cmt_ss_snapshot_release(cmt_ss_snapshot_t *s)
{
    if (s == NULL) {
        return;
    }
    free(s->owned);
    cmt_ss_snapshot_init(s);
}

int cmt_ss_snapshot_copy(cmt_ss_snapshot_t *dst, const cmt_ss_snapshot_t *src)
{
    uint8_t *buf = NULL;
    size_t   total;

    if (dst == NULL || src == NULL || dst == src ||
        (src->hash == NULL && src->hash_len != 0) ||
        (src->metadata == NULL && src->metadata_len != 0) ||
        src->hash_len > SIZE_MAX - src->metadata_len - 1u) {
        return CMT_FAULT;
    }
    total = src->hash_len + src->metadata_len;
    buf = (uint8_t *)malloc(total + 1u);
    if (buf == NULL) {
        return CMT_FAULT;
    }
    if (src->hash_len != 0) {
        memcpy(buf, src->hash, src->hash_len);
    }
    if (src->metadata_len != 0) {
        memcpy(buf + src->hash_len, src->metadata, src->metadata_len);
    }
    *dst          = *src;
    dst->owned    = buf;
    dst->hash     = buf;
    dst->metadata = buf + src->hash_len;
    return CMT_OK;
}

static bool bytes_eq(const uint8_t *a, size_t al, const uint8_t *b, size_t bl)
{
    return al == bl && (al == 0 || memcmp(a, b, al) == 0);
}

bool cmt_ss_snapshot_same(const cmt_ss_snapshot_t *a, const cmt_ss_snapshot_t *b)
{
    return a != NULL && b != NULL && a->height == b->height &&
           a->format == b->format && a->chunks == b->chunks &&
           bytes_eq(a->hash, a->hash_len, b->hash, b->hash_len) &&
           bytes_eq(a->metadata, a->metadata_len, b->metadata, b->metadata_len);
}

/* ══ pool ═════════════════════════════════════════════════════════════ */

int cmt_ss_pool_init(cmt_ss_pool_t *p)
{
    if (p == NULL) {
        return CMT_FAULT;
    }
    memset(p, 0, sizeof(*p));
    p->peer_bl = (char (*)[CMT_P2P_ID_CAP])calloc(CMT_SS_BLACKLIST_PEERS,
                                                  CMT_P2P_ID_CAP);
    p->snap_bl = (uint8_t (*)[CMT_TMHASH_SIZE])calloc(CMT_SS_BLACKLIST_SNAPSHOTS,
                                                      CMT_TMHASH_SIZE);
    if (p->peer_bl == NULL || p->snap_bl == NULL) {
        free(p->peer_bl);
        free(p->snap_bl);
        memset(p, 0, sizeof(*p));
        return CMT_FAULT;
    }
    return CMT_OK;
}

static void entry_free(cmt_ss_pool_entry_t *e)
{
    cmt_ss_snapshot_release(&e->snap);
    free(e->peers);
    memset(e, 0, sizeof(*e));
}

void cmt_ss_pool_free(cmt_ss_pool_t *p)
{
    size_t i;

    if (p == NULL) {
        return;
    }
    for (i = 0; i < p->n; i++) {
        entry_free(&p->entries[i]);
    }
    free(p->entries);
    free(p->snap_bl);
    free(p->peer_bl);
    memset(p, 0, sizeof(*p));
}

static size_t find_entry(const cmt_ss_pool_t *p, const cmt_ss_snapshot_t *s)
{
    size_t i;

    for (i = 0; i < p->n; i++) {
        if (cmt_ss_snapshot_same(&p->entries[i].snap, s)) {
            return i;
        }
    }
    return NOT_FOUND;
}

/* Index of `id` in the sorted peer list of `e`, or NOT_FOUND. */
static size_t peer_index(const cmt_ss_pool_entry_t *e, const char *id)
{
    size_t i;

    for (i = 0; i < e->npeers; i++) {
        if (strcmp(e->peers[i], id) == 0) {
            return i;
        }
    }
    return NOT_FOUND;
}

/* `len(p.peerIndex[peer.ID()])` (:93): how many snapshots list `id`. */
static size_t peer_adverts(const cmt_ss_pool_t *p, const char *id)
{
    size_t i, n = 0;

    for (i = 0; i < p->n; i++) {
        if (peer_index(&p->entries[i], id) != NOT_FOUND) {
            n++;
        }
    }
    return n;
}

static bool format_blacklisted(const cmt_ss_pool_t *p, uint32_t f)
{
    size_t i;

    for (i = 0; i < p->n_format_bl; i++) {
        if (p->format_bl[i] == f) {
            return true;
        }
    }
    return false;
}

static bool peer_blacklisted(const cmt_ss_pool_t *p, const char *id)
{
    size_t i;

    for (i = 0; i < p->n_peer_bl; i++) {
        if (strcmp(p->peer_bl[i], id) == 0) {
            return true;
        }
    }
    return false;
}

/* SS2-D1: the blacklist key — SHA3-512 over the length-prefixed tuple
 * (height, format, chunks, hash, metadata), so two different tuples cannot
 * share a preimage. @return CMT_OK; CMT_FAULT when the hash backend fails. */
static int snapshot_digest(const cmt_ss_snapshot_t *s, uint8_t out[CMT_TMHASH_SIZE])
{
    uint8_t            head[8 + 4 + 4 + 8];
    uint8_t            mid[8];
    cmt_tmhash_part_t  parts[4];
    int                i;

    for (i = 0; i < 8; i++) {
        head[i] = (uint8_t)(s->height >> (56 - 8 * i));
    }
    for (i = 0; i < 4; i++) {
        head[8 + i]  = (uint8_t)(s->format >> (24 - 8 * i));
        head[12 + i] = (uint8_t)(s->chunks >> (24 - 8 * i));
    }
    for (i = 0; i < 8; i++) {
        head[16 + i] = (uint8_t)((uint64_t)s->hash_len >> (56 - 8 * i));
        mid[i]       = (uint8_t)((uint64_t)s->metadata_len >> (56 - 8 * i));
    }
    parts[0].data = head;         parts[0].len = sizeof(head);
    parts[1].data = s->hash;      parts[1].len = s->hash_len;
    parts[2].data = mid;          parts[2].len = sizeof(mid);
    parts[3].data = s->metadata;  parts[3].len = s->metadata_len;
    return cmt_tmhash_sum_many(parts, 4, out);
}

static bool snap_blacklisted(const cmt_ss_pool_t *p, const cmt_ss_snapshot_t *s)
{
    uint8_t d[CMT_TMHASH_SIZE];
    size_t  i;

    if (p->n_snap_bl == 0 || snapshot_digest(s, d) != CMT_OK) {
        return false;
    }
    for (i = 0; i < p->n_snap_bl; i++) {
        if (memcmp(p->snap_bl[i], d, sizeof(d)) == 0) {
            return true;
        }
    }
    return false;
}

/* Insert `id` into the sorted peer list of `e`. */
static int entry_add_peer(cmt_ss_pool_entry_t *e, const char *id)
{
    size_t pos;

    if (peer_index(e, id) != NOT_FOUND) {
        return CMT_OK;
    }
    if (e->npeers == e->peers_cap) {
        size_t nc = e->peers_cap == 0 ? 4u : e->peers_cap * 2u;
        char (*np)[CMT_P2P_ID_CAP] =
            (char (*)[CMT_P2P_ID_CAP])realloc(e->peers, nc * CMT_P2P_ID_CAP);

        if (np == NULL) {
            return CMT_FAULT;
        }
        e->peers     = np;
        e->peers_cap = nc;
    }
    for (pos = 0; pos < e->npeers && strcmp(e->peers[pos], id) < 0; pos++) {
    }
    memmove(e->peers[pos + 1], e->peers[pos],
            (e->npeers - pos) * CMT_P2P_ID_CAP);
    memcpy(e->peers[pos], id, strlen(id) + 1u);
    e->npeers++;
    return CMT_OK;
}

/* snapshots.go:242-255 — `removeSnapshot`. */
static void remove_entry(cmt_ss_pool_t *p, size_t idx)
{
    entry_free(&p->entries[idx]);
    memmove(&p->entries[idx], &p->entries[idx + 1u],
            (p->n - idx - 1u) * sizeof(p->entries[0]));
    p->n--;
    memset(&p->entries[p->n], 0, sizeof(p->entries[0]));
}

static bool ranks_before(const cmt_ss_pool_entry_t *a, const cmt_ss_pool_entry_t *b);

/* SS2-D1: the pool is full. A newcomer from a peer holding FEWER adverts
 * than the heaviest advertiser takes the place of the lowest-ranked
 * unpinned snapshot that heaviest advertiser alone advertises. The heaviest is the peer with the most adverts, ties to the
 * smallest ID, so the choice is deterministic. @return true when a slot was
 * freed. */
static bool evict_for_newcomer(cmt_ss_pool_t *p, const char *newcomer)
{
    const char *heavy = NULL;
    size_t      heavy_n = 0;
    size_t      i, k, victim = NOT_FOUND;

    for (i = 0; i < p->n; i++) {
        for (k = 0; k < p->entries[i].npeers; k++) {
            const char *id = p->entries[i].peers[k];
            size_t      n = peer_adverts(p, id);

            if (n > heavy_n || (n == heavy_n && heavy != NULL && strcmp(id, heavy) < 0)) {
                heavy   = id;
                heavy_n = n;
            }
        }
    }
    if (heavy == NULL || peer_adverts(p, newcomer) >= heavy_n) {
        return false;
    }
    /* Only an entry the heaviest advertiser holds ALONE can go: removing its
     * advert leaves no advertiser, so no other peer loses a snapshot. */
    for (i = 0; i < p->n; i++) {
        const cmt_ss_pool_entry_t *e = &p->entries[i];
        uint8_t                    d[CMT_TMHASH_SIZE];

        if (e->npeers != 1 || strcmp(e->peers[0], heavy) != 0) {
            continue;
        }
        if (p->has_pin && snapshot_digest(&e->snap, d) == CMT_OK &&
            memcmp(d, p->pinned, sizeof(d)) == 0) {
            continue;                         /* the snapshot being restored */
        }
        if (victim == NOT_FOUND || ranks_before(&p->entries[victim], e)) {
            victim = i;                       /* `i` ranks after the current victim */
        }
    }
    if (victim == NOT_FOUND) {
        return false;
    }
    remove_entry(p, victim);
    return true;
}

int cmt_ss_pool_add(cmt_ss_pool_t *p, const char *peer_id,
                    const cmt_ss_snapshot_t *s, bool *added)
{
    size_t idx;

    if (added != NULL) {
        *added = false;
    }
    if (p == NULL || peer_id == NULL || s == NULL || p->peer_bl == NULL) {
        return CMT_FAULT;
    }
    if (strlen(peer_id) >= (size_t)CMT_P2P_ID_CAP) {
        return CMT_REJECT;
    }
    if (format_blacklisted(p, s->format) ||                       /* :82-83 */
        peer_blacklisted(p, peer_id) ||                           /* :84-85 */
        snap_blacklisted(p, s) ||                                 /* :86-87 */
        peer_adverts(p, peer_id) >= (size_t)CMT_SS_RECENT_SNAPSHOTS) { /* :88-89 */
        return CMT_OK;
    }
    idx = find_entry(p, s);
    if (idx == NOT_FOUND) {
        cmt_ss_pool_entry_t *e;

        if (p->n >= CMT_SS_POOL_MAX_SNAPSHOTS &&
            !evict_for_newcomer(p, peer_id)) {                    /* SS2-D1 */
            return CMT_OK;
        }
        if (p->n == p->cap) {
            size_t nc = p->cap == 0 ? 8u : p->cap * 2u;
            cmt_ss_pool_entry_t *ne = (cmt_ss_pool_entry_t *)realloc(
                p->entries, nc * sizeof(*ne));

            if (ne == NULL) {
                return CMT_FAULT;
            }
            memset(ne + p->cap, 0, (nc - p->cap) * sizeof(*ne));
            p->entries = ne;
            p->cap     = nc;
        }
        e = &p->entries[p->n];
        if (cmt_ss_snapshot_copy(&e->snap, s) != CMT_OK) {
            return CMT_FAULT;
        }
        e->snap.trusted_app_hash_len = 0;     /* "populated by light client" */
        memset(e->snap.trusted_app_hash, 0, sizeof(e->snap.trusted_app_hash));
        if (entry_add_peer(e, peer_id) != CMT_OK) {
            entry_free(e);
            return CMT_FAULT;
        }
        p->n++;
        if (added != NULL) {
            *added = true;                                        /* :117 */
        }
        return CMT_OK;
    }
    /* :92-102 the peer is recorded even when the snapshot is known (:103). */
    return entry_add_peer(&p->entries[idx], peer_id);
}

/* SS2-D2 — `a` ranks before `b`. */
static bool ranks_before(const cmt_ss_pool_entry_t *a, const cmt_ss_pool_entry_t *b)
{
    int c;
    size_t n;

    if (a->snap.height != b->snap.height) {
        return a->snap.height > b->snap.height;                   /* :172-175 */
    }
    if (a->snap.format != b->snap.format) {
        return a->snap.format > b->snap.format;                   /* :176-179 */
    }
    if (a->npeers != b->npeers) {
        return a->npeers > b->npeers;                             /* :180-181 */
    }
    n = a->snap.hash_len < b->snap.hash_len ? a->snap.hash_len : b->snap.hash_len;
    c = n == 0 ? 0 : memcmp(a->snap.hash, b->snap.hash, n);
    if (c != 0) {
        return c < 0;
    }
    if (a->snap.hash_len != b->snap.hash_len) {
        return a->snap.hash_len < b->snap.hash_len;
    }
    n = a->snap.metadata_len < b->snap.metadata_len ? a->snap.metadata_len
                                                    : b->snap.metadata_len;
    c = n == 0 ? 0 : memcmp(a->snap.metadata, b->snap.metadata, n);
    if (c != 0) {
        return c < 0;
    }
    if (a->snap.metadata_len != b->snap.metadata_len) {
        return a->snap.metadata_len < b->snap.metadata_len;
    }
    return a->snap.chunks < b->snap.chunks;
}

bool cmt_ss_pool_ranked(cmt_ss_pool_t *p, size_t rank, cmt_ss_snapshot_t *out_view)
{
    size_t i, j, better;

    if (p == NULL || out_view == NULL || rank >= p->n) {
        return false;
    }
    /* The element with exactly `rank` entries ranked before it: counting is
     * O(n^2) at n <= CMT_SS_POOL_MAX_SNAPSHOTS and allocates nothing. The
     * order is total (SS2-D2), so exactly one element has each count. */
    for (i = 0; i < p->n; i++) {
        better = 0;
        for (j = 0; j < p->n; j++) {
            if (j != i && ranks_before(&p->entries[j], &p->entries[i])) {
                better++;
            }
        }
        if (better == rank) {
            *out_view = p->entries[i].snap;
            return true;
        }
    }
    return false;
}

bool cmt_ss_pool_best(cmt_ss_pool_t *p, cmt_ss_snapshot_t *out_copy)
{
    cmt_ss_snapshot_t view;

    if (out_copy == NULL || !cmt_ss_pool_ranked(p, 0, &view)) {
        return false;
    }
    return cmt_ss_snapshot_copy(out_copy, &view) == CMT_OK;
}

size_t cmt_ss_pool_count(const cmt_ss_pool_t *p)
{
    return p == NULL ? 0u : p->n;
}

size_t cmt_ss_pool_peer_count(const cmt_ss_pool_t *p, const cmt_ss_snapshot_t *s)
{
    size_t idx;

    if (p == NULL || s == NULL || (idx = find_entry(p, s)) == NOT_FOUND) {
        return 0;
    }
    return p->entries[idx].npeers;
}

bool cmt_ss_pool_peer_at(const cmt_ss_pool_t *p, const cmt_ss_snapshot_t *s,
                         size_t i, char out[CMT_P2P_ID_CAP])
{
    size_t idx;

    if (p == NULL || s == NULL || out == NULL ||
        (idx = find_entry(p, s)) == NOT_FOUND || i >= p->entries[idx].npeers) {
        return false;
    }
    memcpy(out, p->entries[idx].peers[i], CMT_P2P_ID_CAP);
    return true;
}

bool cmt_ss_pool_next_peer(cmt_ss_pool_t *p, const cmt_ss_snapshot_t *s,
                           char out[CMT_P2P_ID_CAP])
{
    size_t idx;

    if (p == NULL || s == NULL || out == NULL ||
        (idx = find_entry(p, s)) == NOT_FOUND || p->entries[idx].npeers == 0) {
        return false;
    }
    memcpy(out, p->entries[idx].peers[p->rr % p->entries[idx].npeers],
           CMT_P2P_ID_CAP);
    p->rr++;
    return true;
}

/* ══ blacklists (SS2-D1: newest kept) ═════════════════════════════════ */

static void bl_add_snapshot(cmt_ss_pool_t *p, const cmt_ss_snapshot_t *s)
{
    uint8_t d[CMT_TMHASH_SIZE];
    size_t  i;

    if (snapshot_digest(s, d) != CMT_OK) {
        return;      /* hash backend failed: the snapshot is still removed by the caller */
    }
    for (i = 0; i < p->n_snap_bl; i++) {
        if (memcmp(p->snap_bl[i], d, sizeof(d)) == 0) {
            return;
        }
    }
    if (p->n_snap_bl == CMT_SS_BLACKLIST_SNAPSHOTS) {
        memmove(p->snap_bl[0], p->snap_bl[1],
                (p->n_snap_bl - 1u) * CMT_TMHASH_SIZE);
        p->n_snap_bl--;
    }
    memcpy(p->snap_bl[p->n_snap_bl++], d, sizeof(d));
}

void cmt_ss_pool_reject(cmt_ss_pool_t *p, const cmt_ss_snapshot_t *s)
{
    size_t idx;

    if (p == NULL || s == NULL || p->snap_bl == NULL) {
        return;
    }
    bl_add_snapshot(p, s);                                         /* :196 */
    idx = find_entry(p, s);
    if (idx != NOT_FOUND) {
        remove_entry(p, idx);                                      /* :197 */
    }
}

void cmt_ss_pool_reject_format(cmt_ss_pool_t *p, uint32_t format)
{
    size_t i;

    if (p == NULL) {
        return;
    }
    if (!format_blacklisted(p, format)) {
        if (p->n_format_bl == CMT_SS_BLACKLIST_FORMATS) {
            memmove(&p->format_bl[0], &p->format_bl[1],
                    (p->n_format_bl - 1u) * sizeof(p->format_bl[0]));
            p->n_format_bl--;
        }
        p->format_bl[p->n_format_bl++] = format;                   /* :205 */
    }
    for (i = p->n; i > 0; i--) {                                   /* :206-208 */
        if (p->entries[i - 1u].snap.format == format) {
            remove_entry(p, i - 1u);
        }
    }
}

/* snapshots.go:231-239 — `removePeer`. */
static void remove_peer_locked(cmt_ss_pool_t *p, const char *id)
{
    size_t i;

    for (i = p->n; i > 0; i--) {
        cmt_ss_pool_entry_t *e = &p->entries[i - 1u];
        size_t               pi = peer_index(e, id);

        if (pi == NOT_FOUND) {
            continue;
        }
        memmove(e->peers[pi], e->peers[pi + 1u],
                (e->npeers - pi - 1u) * CMT_P2P_ID_CAP);
        e->npeers--;
        if (e->npeers == 0) {
            remove_entry(p, i - 1u);                               /* :234-235 */
        }
    }
}

void cmt_ss_pool_pin(cmt_ss_pool_t *p, const cmt_ss_snapshot_t *s)
{
    if (p == NULL) {
        return;
    }
    p->has_pin = (s != NULL && snapshot_digest(s, p->pinned) == CMT_OK);
}

void cmt_ss_pool_remove_peer(cmt_ss_pool_t *p, const char *peer_id)
{
    if (p == NULL || peer_id == NULL) {
        return;
    }
    remove_peer_locked(p, peer_id);
}

void cmt_ss_pool_reject_peer(cmt_ss_pool_t *p, const char *peer_id)
{
    if (p == NULL || peer_id == NULL || peer_id[0] == '\0' ||      /* :213-214 */
        strlen(peer_id) >= (size_t)CMT_P2P_ID_CAP || p->peer_bl == NULL) {
        return;
    }
    remove_peer_locked(p, peer_id);                                /* :219 */
    /* :220 — the blacklist entry, newest kept (SS2-D1). */
    if (!peer_blacklisted(p, peer_id)) {
        if (p->n_peer_bl == CMT_SS_BLACKLIST_PEERS) {
            memmove(p->peer_bl[0], p->peer_bl[1],
                    (p->n_peer_bl - 1u) * CMT_P2P_ID_CAP);
            p->n_peer_bl--;
        }
        memcpy(p->peer_bl[p->n_peer_bl++], peer_id, strlen(peer_id) + 1u);
    }
}
