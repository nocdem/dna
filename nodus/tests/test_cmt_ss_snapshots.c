/**
 * Nodus — cometbft C port (pin v0.38.27), state sync: the snapshot pool of
 * `shared/dnac/cmt_ss_snapshots.c` (statesync/snapshots.go).
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 * The port of statesync/snapshots_test.go (13-300), row for row:
 *   · Key: a different height / format / chunk count / hash / metadata is
 *     a different snapshot (DV-1: full-tuple equality, no hash);
 *   · Add: new -> true, the same again from another peer -> false (and the
 *     peer is recorded, :99-110), the 11th advert of one peer -> false
 *     (recentSnapshots);
 *   · GetPeers: sorted by ID; GetPeer (DV-8): round robin visits every peer
 *     and draws no randomness, nil (false) for an unknown snapshot;
 *   · Ranked / Best: height, then format, then peer count, in the
 *     reference's own five-snapshot fixture, added in reverse order; Best
 *     walks the whole list as each is rejected, then nothing;
 *   · Reject: gone from Ranked, cannot be added back, others can;
 *   · RejectFormat: the format's snapshots go, a new one of that format is
 *     refused, another format is fine;
 *   · RejectPeer: its snapshots lose it, it cannot come back; RemovePeer:
 *     it can come back; a snapshot that loses its last peer disappears;
 *   · SS2-D1: the pool holds at most CMT_SS_POOL_MAX_SNAPSHOTS snapshots,
 *     and the snapshot blacklist is bounded (the OLDEST rejection is
 *     forgotten);
 *   · SS2-D2: equal-ranked snapshots come out in a fixed byte order.
 *
 * ── WHAT IT REQUIRES ───────────────────────────────────────────────────
 * COMPILE FLAGS: none. ENVIRONMENT: nothing (no files, network or clock).
 * Safe under `ctest -j`.
 *
 * ── WHAT IT LEAVES BEHIND ──────────────────────────────────────────────
 * Nothing: every pool is freed.
 *
 * ── HOW IT CAN LIE ─────────────────────────────────────────────────────
 *  1. Peer IDs here are short strings ("a", "b"); real IDs are 64 hex
 *     digits. The pool only compares and copies them with strcmp / strcpy
 *     bounded by CMT_P2P_ID_CAP, which one long-ID case checks.
 *  2. The SS2-D1 bounds are tested at their constants; a constant changed
 *     together with this file would pass.
 *
 * @file test_cmt_ss_snapshots.c
 */

#include "dnac/cmt_ss_snapshots.h"

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        return 1; \
    } \
} while (0)

static int g_checks = 0;
#define OK() do { g_checks++; } while (0)

static cmt_ss_snapshot_t mk(uint64_t h, uint32_t f, uint32_t c, const uint8_t *hash,
                            size_t hl)
{
    cmt_ss_snapshot_t s;

    cmt_ss_snapshot_init(&s);
    s.height   = h;
    s.format   = f;
    s.chunks   = c;
    s.hash     = hash;
    s.hash_len = hl;
    return s;
}

static bool add(cmt_ss_pool_t *p, const char *peer, const cmt_ss_snapshot_t *s)
{
    bool added = false;

    if (cmt_ss_pool_add(p, peer, s, &added) != CMT_OK) {
        return false;
    }
    return added;
}

static const uint8_t H1[] = { 1 };
static const uint8_t H2[] = { 2 };
static const uint8_t H12[] = { 1, 2 };
static const uint8_t H13[] = { 1, 3 };
static const uint8_t H123[] = { 1, 2, 3 };
static const uint8_t H9[] = { 9 };
static const uint8_t M255[] = { 255 };

static int t_key(void)
{
    cmt_ss_snapshot_t base = mk(3, 1, 7, H123, 3);
    cmt_ss_snapshot_t m;

    base.metadata     = M255;
    base.metadata_len = 1;
    CHECK(cmt_ss_snapshot_same(&base, &base), "same"); OK();

    m = base; m.height = 9;
    CHECK(!cmt_ss_snapshot_same(&base, &m), "new height"); OK();
    m = base; m.format = 9;
    CHECK(!cmt_ss_snapshot_same(&base, &m), "new format"); OK();
    m = base; m.chunks = 9;
    CHECK(!cmt_ss_snapshot_same(&base, &m), "new chunk count"); OK();
    m = base; m.hash = H9; m.hash_len = 1;
    CHECK(!cmt_ss_snapshot_same(&base, &m), "new hash"); OK();
    m = base; m.metadata = NULL; m.metadata_len = 0;
    CHECK(!cmt_ss_snapshot_same(&base, &m), "no metadata"); OK();
    /* the trusted app hash is NOT part of the key */
    m = base; m.trusted_app_hash[0] = 7; m.trusted_app_hash_len = 1;
    CHECK(cmt_ss_snapshot_same(&base, &m), "trusted hash ignored"); OK();
    return 0;
}

static int t_add(void)
{
    cmt_ss_pool_t     p;
    cmt_ss_snapshot_t s = mk(1, 1, 1, H1, 1);
    cmt_ss_snapshot_t best;
    size_t            i;

    CHECK(cmt_ss_pool_init(&p) == CMT_OK, "init"); OK();
    CHECK(add(&p, "id", &s), "new snapshot"); OK();
    CHECK(!add(&p, "other", &s), "same snapshot, other peer"); OK();
    CHECK(cmt_ss_pool_peer_count(&p, &s) == 2, "both peers recorded"); OK();
    CHECK(cmt_ss_pool_best(&p, &best), "best exists"); OK();
    CHECK(best.owned != NULL && best.height == 1, "best is a deep copy"); OK();
    cmt_ss_snapshot_release(&best);

    /* recentSnapshots: a peer holds at most 10 adverts (:93-94). */
    for (i = 0; i < CMT_SS_RECENT_SNAPSHOTS; i++) {
        cmt_ss_snapshot_t x = mk(100 + i, 1, 1, H1, 1);

        CHECK(add(&p, "busy", &x), "advert within the limit"); OK();
    }
    {
        cmt_ss_snapshot_t x = mk(500, 1, 1, H1, 1);

        CHECK(!add(&p, "busy", &x), "11th advert refused"); OK();
        CHECK(cmt_ss_pool_peer_count(&p, &x) == 0, "and not recorded"); OK();
        CHECK(add(&p, "calm", &x), "another peer may add it"); OK();
    }

    /* a peer id that does not fit is refused, nothing is overrun */
    {
        char longid[CMT_P2P_ID_CAP + 8];
        bool added = true;

        memset(longid, 'f', sizeof(longid) - 1u);
        longid[sizeof(longid) - 1u] = '\0';
        CHECK(cmt_ss_pool_add(&p, longid, &s, &added) == CMT_REJECT && !added,
              "oversize peer id"); OK();
    }
    cmt_ss_pool_free(&p);
    return 0;
}

static int t_peers(void)
{
    cmt_ss_pool_t     p;
    cmt_ss_snapshot_t s = mk(1, 1, 1, H1, 1);
    cmt_ss_snapshot_t s2 = mk(2, 1, 1, H2, 1);
    cmt_ss_snapshot_t unknown = mk(9, 9, 0, NULL, 0);
    char              id[CMT_P2P_ID_CAP];
    bool              seen_a = false, seen_b = false;
    int               i;

    CHECK(cmt_ss_pool_init(&p) == CMT_OK, "init"); OK();
    /* b is added BEFORE a: GetPeers must still return a, b (:148-153). */
    CHECK(add(&p, "b", &s) && !add(&p, "a", &s) && add(&p, "a", &s2), "adds"); OK();
    CHECK(cmt_ss_pool_peer_count(&p, &s) == 2, "two peers"); OK();
    CHECK(cmt_ss_pool_peer_at(&p, &s, 0, id) && strcmp(id, "a") == 0, "first is a"); OK();
    CHECK(cmt_ss_pool_peer_at(&p, &s, 1, id) && strcmp(id, "b") == 0, "second is b"); OK();
    CHECK(!cmt_ss_pool_peer_at(&p, &s, 2, id), "past the end"); OK();

    /* DV-8: round robin reaches both within two calls, and alternates. */
    for (i = 0; i < 6; i++) {
        CHECK(cmt_ss_pool_next_peer(&p, &s, id), "next peer"); OK();
        if (strcmp(id, "a") == 0) seen_a = true;
        if (strcmp(id, "b") == 0) seen_b = true;
        if (i == 1) {
            CHECK(seen_a && seen_b, "both seen within two calls"); OK();
        }
    }
    {
        char first[CMT_P2P_ID_CAP], second[CMT_P2P_ID_CAP];

        CHECK(cmt_ss_pool_next_peer(&p, &s, first) &&
              cmt_ss_pool_next_peer(&p, &s, second) && strcmp(first, second) != 0,
              "a retry reaches a different peer"); OK();
    }
    CHECK(!cmt_ss_pool_next_peer(&p, &unknown, id), "unknown snapshot has no peer"); OK();
    CHECK(cmt_ss_pool_peer_count(&p, &unknown) == 0, "no peers"); OK();
    cmt_ss_pool_free(&p);
    return 0;
}

static int t_ranked(void)
{
    cmt_ss_pool_t     p;
    cmt_ss_snapshot_t exp[5];
    const char *peers[5][3] = {
        { "a", "b", "c" }, { "a", NULL, NULL }, { "a", "b", NULL },
        { "a", "b", NULL }, { "a", "b", "c" }
    };
    int               i, j;
    cmt_ss_snapshot_t got;

    /* snapshots_test.go:129-170: best to worst. */
    exp[0] = mk(2, 2, 4, H13, 2);
    exp[1] = mk(2, 2, 5, H12, 2);
    exp[2] = mk(2, 1, 3, H12, 2);
    exp[3] = mk(1, 2, 5, H12, 2);
    exp[4] = mk(1, 1, 4, H12, 2);
    CHECK(cmt_ss_pool_init(&p) == CMT_OK, "init"); OK();
    for (i = 4; i >= 0; i--) {
        for (j = 0; j < 3 && peers[i][j] != NULL; j++) {
            CHECK(cmt_ss_pool_add(&p, peers[i][j], &exp[i], NULL) == CMT_OK, "add"); OK();
        }
    }
    CHECK(cmt_ss_pool_count(&p) == 5, "five snapshots"); OK();
    for (i = 0; i < 5; i++) {
        CHECK(cmt_ss_pool_ranked(&p, (size_t)i, &got), "ranked");
        CHECK(cmt_ss_snapshot_same(&got, &exp[i]), "ranked order"); OK();
    }
    CHECK(!cmt_ss_pool_ranked(&p, 5, &got), "past the end"); OK();
    for (i = 0; i < 5; i++) {
        cmt_ss_snapshot_t best;

        CHECK(cmt_ss_pool_best(&p, &best), "best");
        CHECK(cmt_ss_snapshot_same(&best, &exp[i]), "best order"); OK();
        cmt_ss_snapshot_release(&best);
        cmt_ss_pool_reject(&p, &exp[i]);
    }
    {
        cmt_ss_snapshot_t none;

        CHECK(!cmt_ss_pool_best(&p, &none), "nothing left"); OK();
    }
    cmt_ss_pool_free(&p);

    /* SS2-D2: equal height, format and peer count -> a fixed byte order,
     * whatever the insertion order. */
    {
        cmt_ss_snapshot_t lo = mk(5, 1, 1, H1, 1);
        cmt_ss_snapshot_t hi = mk(5, 1, 1, H2, 1);

        CHECK(cmt_ss_pool_init(&p) == CMT_OK, "init"); OK();
        CHECK(add(&p, "a", &hi) && add(&p, "a", &lo), "adds"); OK();
        CHECK(cmt_ss_pool_ranked(&p, 0, &got) && cmt_ss_snapshot_same(&got, &lo),
              "lower hash first"); OK();
        cmt_ss_pool_free(&p);
        CHECK(cmt_ss_pool_init(&p) == CMT_OK, "init"); OK();
        CHECK(add(&p, "a", &lo) && add(&p, "a", &hi), "adds"); OK();
        CHECK(cmt_ss_pool_ranked(&p, 0, &got) && cmt_ss_snapshot_same(&got, &lo),
              "same order, other insertion"); OK();
        cmt_ss_pool_free(&p);
    }
    return 0;
}

static int t_reject(void)
{
    cmt_ss_pool_t     p;
    cmt_ss_snapshot_t s[4];
    cmt_ss_snapshot_t extra = mk(3, 3, 1, H1, 1);
    cmt_ss_snapshot_t got;
    int               i;

    s[0] = mk(2, 2, 1, H12, 2);
    s[1] = mk(2, 1, 1, H12, 2);
    s[2] = mk(1, 2, 1, H12, 2);
    s[3] = mk(1, 1, 1, H12, 2);

    /* Reject (:172-198) */
    CHECK(cmt_ss_pool_init(&p) == CMT_OK, "init"); OK();
    for (i = 0; i < 4; i++) {
        CHECK(add(&p, "id", &s[i]), "add"); OK();
    }
    cmt_ss_pool_reject(&p, &s[0]);
    CHECK(cmt_ss_pool_count(&p) == 3, "three left"); OK();
    for (i = 0; i < 3; i++) {
        CHECK(cmt_ss_pool_ranked(&p, (size_t)i, &got) &&
              cmt_ss_snapshot_same(&got, &s[i + 1]), "ranked after reject"); OK();
    }
    CHECK(!add(&p, "id", &s[0]), "a rejected snapshot cannot return"); OK();
    CHECK(add(&p, "id2", &extra), "a new one can"); OK();
    cmt_ss_pool_free(&p);

    /* RejectFormat (:200-227) */
    CHECK(cmt_ss_pool_init(&p) == CMT_OK, "init"); OK();
    for (i = 0; i < 4; i++) {
        CHECK(add(&p, "id", &s[i]), "add"); OK();
    }
    cmt_ss_pool_reject_format(&p, 1);
    CHECK(cmt_ss_pool_count(&p) == 2, "format 1 gone"); OK();
    CHECK(cmt_ss_pool_ranked(&p, 0, &got) && cmt_ss_snapshot_same(&got, &s[0]) &&
          cmt_ss_pool_ranked(&p, 1, &got) && cmt_ss_snapshot_same(&got, &s[2]),
          "format 2 remain"); OK();
    {
        cmt_ss_snapshot_t f1 = mk(3, 1, 1, H1, 1);

        CHECK(!add(&p, "id", &f1), "format 1 refused"); OK();
        CHECK(cmt_ss_pool_count(&p) == 2, "still two"); OK();
        CHECK(add(&p, "id", &extra), "another format is fine"); OK();
    }
    cmt_ss_pool_free(&p);
    return 0;
}

static int t_peer_removal(void)
{
    cmt_ss_pool_t     p;
    cmt_ss_snapshot_t s1 = mk(1, 1, 1, H1, 1);
    cmt_ss_snapshot_t s2 = mk(2, 1, 1, H2, 1);
    cmt_ss_snapshot_t s3 = mk(3, 1, 1, H2, 1);
    char              id[CMT_P2P_ID_CAP];

    /* RejectPeer (:229-267) */
    CHECK(cmt_ss_pool_init(&p) == CMT_OK, "init"); OK();
    CHECK(add(&p, "a", &s1) && add(&p, "a", &s2) && !add(&p, "b", &s2) &&
          add(&p, "b", &s3), "adds"); OK();
    cmt_ss_pool_reject_peer(&p, "a");
    CHECK(cmt_ss_pool_peer_count(&p, &s1) == 0, "s1 lost its only peer"); OK();
    CHECK(cmt_ss_pool_count(&p) == 2, "and disappeared"); OK();
    CHECK(cmt_ss_pool_peer_count(&p, &s2) == 1 &&
          cmt_ss_pool_peer_at(&p, &s2, 0, id) && strcmp(id, "b") == 0, "s2 keeps b"); OK();
    CHECK(!add(&p, "a", &s1), "a rejected peer cannot be added back"); OK();
    CHECK(cmt_ss_pool_peer_count(&p, &s1) == 0, "still empty"); OK();
    cmt_ss_pool_reject_peer(&p, "");              /* "" is a no-op (:213-215) */
    CHECK(cmt_ss_pool_count(&p) == 2, "empty id changes nothing"); OK();
    cmt_ss_pool_free(&p);

    /* RemovePeer (:269-300) */
    CHECK(cmt_ss_pool_init(&p) == CMT_OK, "init"); OK();
    CHECK(add(&p, "a", &s1) && add(&p, "a", &s2) && !add(&p, "b", &s1), "adds"); OK();
    cmt_ss_pool_remove_peer(&p, "a");
    CHECK(cmt_ss_pool_peer_count(&p, &s1) == 1 &&
          cmt_ss_pool_peer_at(&p, &s1, 0, id) && strcmp(id, "b") == 0, "s1 keeps b"); OK();
    CHECK(cmt_ss_pool_peer_count(&p, &s2) == 0, "s2 gone"); OK();
    CHECK(!add(&p, "a", &s1), "a may come back (snapshot already known)"); OK();
    CHECK(cmt_ss_pool_peer_count(&p, &s1) == 2, "two peers again"); OK();
    cmt_ss_pool_free(&p);
    return 0;
}

static int t_bounds(void)
{
    cmt_ss_pool_t     p;
    size_t            i;
    char              peer[CMT_P2P_ID_CAP];
    uint8_t           h[2];
    cmt_ss_snapshot_t first;

    CHECK(cmt_ss_pool_init(&p) == CMT_OK, "init"); OK();
    /* One distinct snapshot per peer (each peer holds 1), until the pool is
     * full. A peer that already holds as many adverts as the heaviest is
     * refused (p0 adding a second one); a newcomer with fewer takes a slot
     * (SS2-D1). */
    for (i = 0; i < CMT_SS_POOL_MAX_SNAPSHOTS; i++) {
        cmt_ss_snapshot_t s;
        bool              added = false;

        h[0] = (uint8_t)(i & 0xff);
        h[1] = (uint8_t)(i >> 8);
        snprintf(peer, sizeof(peer), "p%zu", i);
        s = mk(10, 1, 1, h, 2);
        CHECK(cmt_ss_pool_add(&p, peer, &s, &added) == CMT_OK && added, "add up to the cap"); OK();
    }
    CHECK(cmt_ss_pool_count(&p) == CMT_SS_POOL_MAX_SNAPSHOTS, "pool full"); OK();
    {
        cmt_ss_snapshot_t extra = mk(11, 1, 1, H1, 1);
        bool              added = true;

        CHECK(cmt_ss_pool_add(&p, "p0", &extra, &added) == CMT_OK && !added,
              "a peer as heavy as the heaviest is refused"); OK();
        CHECK(cmt_ss_pool_count(&p) == CMT_SS_POOL_MAX_SNAPSHOTS, "still bounded"); OK();
        CHECK(add(&p, "newcomer", &extra), "a lighter peer takes a slot"); OK();
        CHECK(cmt_ss_pool_count(&p) == CMT_SS_POOL_MAX_SNAPSHOTS, "still bounded"); OK();
    }
    cmt_ss_pool_free(&p);

    /* A flood of distinct adverts from 26 peers at their 10-advert limit
     * (260 > 256) must not keep an honest snapshot out. */
    CHECK(cmt_ss_pool_init(&p) == CMT_OK, "init"); OK();
    for (i = 0; i < 260; i++) {
        cmt_ss_snapshot_t s;

        h[0] = (uint8_t)(i & 0xff);
        h[1] = (uint8_t)(i >> 8);
        snprintf(peer, sizeof(peer), "evil%zu", i / 10);
        s = mk(1000 + i, 1, 1, h, 2);                 /* ranks above an honest one */
        CHECK(cmt_ss_pool_add(&p, peer, &s, NULL) == CMT_OK, "flood add"); OK();
    }
    CHECK(cmt_ss_pool_count(&p) == CMT_SS_POOL_MAX_SNAPSHOTS, "flood bounded"); OK();
    {
        cmt_ss_snapshot_t honest = mk(5, 1, 1, H2, 1);

        CHECK(add(&p, "honest", &honest), "the honest snapshot enters a flooded pool"); OK();
        CHECK(cmt_ss_pool_peer_count(&p, &honest) == 1, "and is held"); OK();
        CHECK(cmt_ss_pool_count(&p) == CMT_SS_POOL_MAX_SNAPSHOTS, "bounded"); OK();
        /* the flood cannot push it back out: every flooder is heavier than
         * `honest`, and a newcomer lighter than the heaviest evicts only the
         * heaviest's entries */
        for (i = 0; i < 10; i++) {
            cmt_ss_snapshot_t s;

            h[0] = (uint8_t)(i & 0xff);
            h[1] = 0xee;
            s = mk(2000 + i, 1, 1, h, 2);
            (void)cmt_ss_pool_add(&p, "evil25", &s, NULL);
        }
        CHECK(cmt_ss_pool_peer_count(&p, &honest) == 1, "still held after more flooding"); OK();
    }
    cmt_ss_pool_free(&p);

    /* The blacklist holds digests, not copies: a 4 000 000-byte metadata is
     * remembered, a one-byte difference is a different snapshot, and the
     * hash / metadata boundary is part of the key. */
    CHECK(cmt_ss_pool_init(&p) == CMT_OK, "init"); OK();
    {
        static const uint8_t HA[] = { 1, 2 }, MA[] = { 3 }, HB[] = { 1 }, MB[] = { 2, 3 };
        cmt_ss_snapshot_t    big = mk(7, 1, 1, H1, 1);
        cmt_ss_snapshot_t    a = mk(8, 1, 1, HA, 2);
        cmt_ss_snapshot_t    b = mk(8, 1, 1, HB, 1);
        uint8_t             *meta = (uint8_t *)calloc(4000000u, 1);

        CHECK(meta != NULL, "alloc"); OK();
        big.metadata     = meta;
        big.metadata_len = 4000000u;
        CHECK(add(&p, "a", &big), "add big"); OK();
        cmt_ss_pool_reject(&p, &big);
        CHECK(sizeof(p) < 4096u, "the pool struct holds no copy"); OK();
        CHECK(!add(&p, "a", &big), "the big snapshot stays rejected"); OK();
        meta[3999999] = 1;
        CHECK(add(&p, "a", &big), "one changed byte is another snapshot"); OK();
        free(meta);

        a.metadata = MA; a.metadata_len = 1;
        b.metadata = MB; b.metadata_len = 2;
        CHECK(add(&p, "a", &a), "add A"); OK();
        cmt_ss_pool_reject(&p, &a);
        CHECK(add(&p, "a", &b), "same concatenation, other boundary, is not rejected"); OK();
    }
    cmt_ss_pool_free(&p);

    /* The snapshot blacklist keeps the newest CMT_SS_BLACKLIST_SNAPSHOTS:
     * after cap + 1 rejections the FIRST one may be added again, the last
     * may not. */
    CHECK(cmt_ss_pool_init(&p) == CMT_OK, "init"); OK();
    /* `first` has its OWN hash bytes: `h` is rewritten by the loop below */
    {
        static const uint8_t FIRST_HASH[2] = { 0, 0 };

        first = mk(10, 1, 1, FIRST_HASH, 2);
    }
    CHECK(add(&p, "a", &first), "first"); OK();
    cmt_ss_pool_reject(&p, &first);
    CHECK(!add(&p, "a", &first), "blacklisted"); OK();
    for (i = 1; i <= CMT_SS_BLACKLIST_SNAPSHOTS; i++) {
        cmt_ss_snapshot_t s;

        h[0] = (uint8_t)(i & 0xff);
        h[1] = (uint8_t)(i >> 8);
        s = mk(10, 1, 1, h, 2);
        CHECK(add(&p, "a", &s), "fresh"); OK();
        cmt_ss_pool_reject(&p, &s);
        /* "a" is within its 10 adverts: each fresh one is rejected and
         * removed at once, so it never holds more than one */
    }
    CHECK(add(&p, "a", &first), "the oldest rejection was forgotten (SS2-D1)"); OK();
    {
        cmt_ss_snapshot_t last;

        h[0] = (uint8_t)(CMT_SS_BLACKLIST_SNAPSHOTS & 0xff);
        h[1] = (uint8_t)(CMT_SS_BLACKLIST_SNAPSHOTS >> 8);
        last = mk(10, 1, 1, h, 2);
        CHECK(!add(&p, "a", &last), "the newest rejection stands"); OK();
    }
    cmt_ss_pool_free(&p);
    return 0;
}

/* One single-advert snapshot per call: hash {tag, k}. */
static bool add_single(cmt_ss_pool_t *p, const char *peer, uint8_t tag, uint8_t k, uint64_t height)
{
    uint8_t           h[2];
    cmt_ss_snapshot_t s;

    h[0] = tag;
    h[1] = k;
    s = mk(height, 1, 1, h, 2);
    return add(p, peer, &s);
}

/* The pool is full: 255 single-advert snapshots, 'big' holding 10 adverts
 * (`first_big` = how many of them are singles; the rest are given by the
 * caller before). Returns the number of singles added. */
static void fill_with_singles(cmt_ss_pool_t *p, size_t big_singles)
{
    size_t i, e, count = 0;
    char   peer[CMT_P2P_ID_CAP];

    for (i = 0; i < big_singles; i++) {
        (void)add_single(p, "big", 0xB0, (uint8_t)i, 60 + i);
    }
    for (e = 0; cmt_ss_pool_count(p) < CMT_SS_POOL_MAX_SNAPSHOTS; e++) {
        snprintf(peer, sizeof(peer), "e%zu", e);
        for (i = 0; i < 10 && cmt_ss_pool_count(p) < CMT_SS_POOL_MAX_SNAPSHOTS; i++) {
            (void)add_single(p, peer, (uint8_t)(0xE0 + (e & 0x0f)), (uint8_t)(i + 16 * (e >> 4)), 70 + count++);
        }
    }
}

static void flood(cmt_ss_pool_t *p, size_t n)
{
    size_t  i;
    char    peer[CMT_P2P_ID_CAP];
    uint8_t h[3];

    for (i = 0; i < n; i++) {
        cmt_ss_snapshot_t s;

        snprintf(peer, sizeof(peer), "z%03zu", i);
        h[0] = 0xFA; h[1] = (uint8_t)(i & 0xff); h[2] = (uint8_t)(i >> 8);
        s = mk(9000 + i, 1, 1, h, 3);
        (void)cmt_ss_pool_add(p, peer, &s, NULL);
    }
}

/* Fresh peer IDs cannot replace a snapshot another peer also advertises,
 * nor the snapshot being restored (review finding on cedda7aff). */
static int t_eviction_safety(void)
{
    cmt_ss_pool_t     p;
    static const uint8_t HX[] = { 0x58, 0x58 };
    cmt_ss_snapshot_t x = mk(50, 1, 1, HX, 2);      /* ranks BELOW the singles */
    cmt_ss_snapshot_t s;
    static const uint8_t HS[] = { 0xB0, 0 };

    /* (1) X is advertised by 'big' (the heaviest, 10 adverts) and by h2 */
    CHECK(cmt_ss_pool_init(&p) == CMT_OK, "init"); OK();
    CHECK(add(&p, "big", &x) && !add(&p, "h2", &x), "X from two peers"); OK();
    fill_with_singles(&p, 9);
    CHECK(cmt_ss_pool_count(&p) == CMT_SS_POOL_MAX_SNAPSHOTS, "full"); OK();
    flood(&p, 400);
    CHECK(cmt_ss_pool_count(&p) <= CMT_SS_POOL_MAX_SNAPSHOTS, "bounded"); OK();
    CHECK(cmt_ss_pool_peer_count(&p, &x) == 2, "a snapshot with two advertisers survives 400 fresh peers"); OK();
    cmt_ss_pool_free(&p);

    /* (2) S is the snapshot in restore: sole advert of 'big', lowest rank */
    s = mk(1, 1, 1, HS, 2);
    CHECK(cmt_ss_pool_init(&p) == CMT_OK, "init"); OK();
    CHECK(add(&p, "big", &s), "S"); OK();
    fill_with_singles(&p, 9);
    CHECK(cmt_ss_pool_count(&p) == CMT_SS_POOL_MAX_SNAPSHOTS, "full"); OK();
    cmt_ss_pool_pin(&p, &s);
    flood(&p, 400);
    CHECK(cmt_ss_pool_peer_count(&p, &s) == 1, "the pinned snapshot survives the flood"); OK();
    CHECK(cmt_ss_pool_count(&p) == CMT_SS_POOL_MAX_SNAPSHOTS, "still full"); OK();
    cmt_ss_pool_free(&p);

    /* the same without the pin loses S: the pin is what protects it */
    CHECK(cmt_ss_pool_init(&p) == CMT_OK, "init"); OK();
    CHECK(add(&p, "big", &s), "S"); OK();
    fill_with_singles(&p, 9);
    flood(&p, 400);
    CHECK(cmt_ss_pool_peer_count(&p, &s) == 0, "unpinned, a lone lowest-ranked snapshot is replaced"); OK();
    cmt_ss_pool_free(&p);
    return 0;
}

typedef struct {
    const char *name;
    int (*fn)(void);
} s_case_t;

int main(void)
{
    static const s_case_t cases[] = {
        { "Key (snapshots_test.go:13-39, DV-1)",         t_key },
        { "Add (snapshots_test.go:41-71)",               t_add },
        { "GetPeers / GetPeer (:73-127, DV-8)",          t_peers },
        { "Ranked / Best (:129-170, SS2-D2)",            t_ranked },
        { "Reject / RejectFormat (:172-227)",            t_reject },
        { "RejectPeer / RemovePeer (:229-300)",          t_peer_removal },
        { "resource bounds (SS2-D1)",                    t_bounds },
        { "eviction never drops a shared / pinned snapshot", t_eviction_safety },
    };
    size_t i;
    size_t failed = 0u;

    for (i = 0u; i < sizeof(cases) / sizeof(cases[0]); i++) {
        if (cases[i].fn() != 0) {
            fprintf(stderr, "FAIL %s\n", cases[i].name);
            failed++;
        } else {
            printf("ok   %s\n", cases[i].name);
        }
    }
    printf("%d checks, %zu case(s) failed\n", g_checks, failed);
    return failed == 0u ? 0 : 1;
}
