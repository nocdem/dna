/**
 * Nodus — cometbft C port (pin v0.38.27), state sync: the channel 0x60 /
 * 0x61 messages of `shared/dnac/cmt_ss_messages.c` (statesync/messages.go
 * and the generated proto/tendermint/statesync/types.pb.go).
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 *   · the four messages encode to the bytes the reference's own test pins
 *     (statesync/messages_test.go:91-108, TestStateSyncVectors — REAL Go
 *     output: `0a00`, the 39-byte SnapshotsResponse, `1a06080110021803`,
 *     the 22-byte ChunkResponse), and decode back to the same fields;
 *   · `cmt_ss_msg_size` equals the marshalled length;
 *   · the decoder rules of the generated code: the last sum occurrence
 *     wins, the last occurrence of a bytes field wins, a uint32 above 32
 *     bits is TRUNCATED (types.pb.go:1151-1188), an absent chunk is nil and
 *     a present-empty chunk is non-nil (:1500-1503), unknown fields are
 *     skipped, a wrong wire type / wire type 4 / truncated length are
 *     refused, an empty Message decodes to NONE;
 *   · validateMsg (messages.go:24-61): every row of the reference's
 *     TestValidateMsg (messages_test.go:15-89) at its own cap 100 000, plus
 *     this port's cap 4 096: height 0, no hash, zero chunks, a chunk count
 *     one above the cap (REJECT with EXCEEDS_MAX_CHUNKS) and AT the cap
 *     (accepted), a missing chunk with contents, a nil chunk, NONE;
 *   · SS2-D4: a SnapshotsResponse at the 4 096-chunk cap, built with a
 *     64-byte hash and 4 + 64·4096 bytes of metadata, MARSHALS into a
 *     buffer of exactly the 4 000 000-byte channel cap and decodes back;
 *     the reference default 100 000 does NOT fit (cmt_ss_max_chunks_fit),
 *     and neither does 62 500 (4 + 64·n = 4 000 004 > 4e6).
 *
 * ── WHAT IT REQUIRES ───────────────────────────────────────────────────
 * COMPILE FLAGS: none beyond the nodus defaults. ENVIRONMENT: nothing — no
 * network, no files, no clock, no randomness. Safe under `ctest -j`.
 *
 * ── WHAT IT LEAVES BEHIND ──────────────────────────────────────────────
 * Nothing (one 4 MB heap buffer, freed).
 *
 * ── HOW IT CAN LIE ─────────────────────────────────────────────────────
 *  1. The decoder-rule vectors (truncation, last wins, nil vs empty) are
 *     hand-derived from types.pb.go by the author of the decoder; only the
 *     four vectors of TestStateSyncVectors are real reference output. Each
 *     derived byte is traced to a types.pb.go line in the comment beside it.
 *  2. The size test shows the response FITS, not that a peer would send
 *     it; the metadata bytes are filler.
 *
 * @file test_cmt_ss_messages.c
 */

#include "dnac/cmt_ss_messages.h"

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

static size_t unhex(const char *hex, uint8_t *out)
{
    size_t n = strlen(hex) / 2u;
    size_t i;

    for (i = 0; i < n; i++) {
        unsigned v;

        if (sscanf(hex + 2u * i, "%2x", &v) != 1) {
            return 0;
        }
        out[i] = (uint8_t)v;
    }
    return n;
}

/* Encode `m`, compare with the hex vector, decode it back. The decoded
 * message borrows its bytes fields from the input (cmt_ss_msg_unmarshal), and
 * the callers check `back` after this returns: the input therefore outlives
 * the call (static), valid until the next vector(). */
static int vector(const cmt_ss_msg_t *m, const char *hex, cmt_ss_msg_t *back)
{
    static uint8_t want[128];
    uint8_t buf[128];
    size_t  wl = unhex(hex, want);
    size_t  n = 0;

    CHECK(wl != 0, "hex"); OK();
    CHECK(cmt_ss_msg_size(m) == wl, "Size() matches the vector"); OK();
    CHECK(cmt_ss_msg_marshal(m, buf, sizeof(buf), &n) == CMT_OK, "marshal"); OK();
    CHECK(n == wl && memcmp(buf, want, n) == 0, "bytes match the vector"); OK();
    CHECK(cmt_ss_msg_unmarshal(want, wl, back) == CMT_OK, "unmarshal"); OK();
    CHECK(back->kind == m->kind, "kind survives"); OK();
    return 0;
}

static int t_vectors(void)
{
    cmt_ss_msg_t m, b;

    /* statesync/messages_test.go:96 SnapshotsRequest -> "0a00". */
    cmt_ss_msg_init(&m);
    m.kind = CMT_SS_MSG_SNAPSHOTS_REQUEST;
    if (vector(&m, "0a00", &b) != 0) return 1;

    /* :97 SnapshotsResponse{1,2,3,"chuck hash","snapshot metadata"}. */
    cmt_ss_msg_init(&m);
    m.kind         = CMT_SS_MSG_SNAPSHOTS_RESPONSE;
    m.height       = 1;
    m.format       = 2;
    m.chunks       = 3;
    m.hash         = (const uint8_t *)"chuck hash";
    m.hash_len     = 10;
    m.metadata     = (const uint8_t *)"snapshot metadata";
    m.metadata_len = 17;
    if (vector(&m, "1225080110021803220a636875636b20686173682a11736e617073686f74206d65746164617461",
               &b) != 0) return 1;
    CHECK(b.height == 1 && b.format == 2 && b.chunks == 3, "scalars"); OK();
    CHECK(b.hash_len == 10 && memcmp(b.hash, "chuck hash", 10) == 0, "hash"); OK();
    CHECK(b.metadata_len == 17 && memcmp(b.metadata, "snapshot metadata", 17) == 0,
          "metadata"); OK();

    /* :98 ChunkRequest{1,2,3} -> "1a06080110021803". */
    cmt_ss_msg_init(&m);
    m.kind   = CMT_SS_MSG_CHUNK_REQUEST;
    m.height = 1;
    m.format = 2;
    m.index  = 3;
    if (vector(&m, "1a06080110021803", &b) != 0) return 1;
    CHECK(b.height == 1 && b.format == 2 && b.index == 3, "scalars"); OK();

    /* :99 ChunkResponse{1,2,3,"it's a chunk"}. */
    cmt_ss_msg_init(&m);
    m.kind      = CMT_SS_MSG_CHUNK_RESPONSE;
    m.height    = 1;
    m.format    = 2;
    m.index     = 3;
    m.chunk     = (const uint8_t *)"it's a chunk";
    m.chunk_len = 12;
    m.has_chunk = true;
    if (vector(&m, "2214080110021803220c697427732061206368756e6b", &b) != 0) return 1;
    CHECK(b.has_chunk && b.chunk_len == 12 && !b.missing, "chunk"); OK();

    /* types.pb.go:673-676 — Missing is `28 01`; a zero height/format is
     * omitted, so {h=7, i=2, missing} is `22 06 08 07 18 02 28 01`. */
    cmt_ss_msg_init(&m);
    m.kind    = CMT_SS_MSG_CHUNK_RESPONSE;
    m.height  = 7;
    m.index   = 2;
    m.missing = true;
    if (vector(&m, "22060807180228" "01", &b) != 0) return 1;
    CHECK(b.missing && !b.has_chunk, "missing, chunk nil"); OK();
    return 0;
}

static int t_decoder_rules(void)
{
    cmt_ss_msg_t m;
    uint8_t      in[64];
    size_t       n;

    /* The last sum occurrence wins and builds a fresh member
     * (types.pb.go:892-1052): SnapshotsRequest then ChunkRequest{7,0,2}. */
    n = unhex("0a00" "1a04080718" "02", in);
    CHECK(cmt_ss_msg_unmarshal(in, n, &m) == CMT_OK, "two sum fields"); OK();
    CHECK(m.kind == CMT_SS_MSG_CHUNK_REQUEST && m.height == 7 && m.index == 2,
          "the later member"); OK();

    /* A repeated bytes field is REPLACED (:1218, `append(m.Hash[:0], …)`):
     * SnapshotsResponse{h=5, hash=AA, hash=BB CC}. */
    n = unhex("1209" "0805" "2201aa" "2202bbcc", in);
    CHECK(cmt_ss_msg_unmarshal(in, n, &m) == CMT_OK, "repeated hash"); OK();
    CHECK(m.hash_len == 2 && m.hash[0] == 0xbb && m.hash[1] == 0xcc, "last wins"); OK();

    /* uint32 truncation (:1151-1188): format = 2^32 + 1 decodes as 1.
     * varint of 4294967297 = 81 80 80 80 10. */
    n = unhex("1208" "0805" "10" "8180808010", in);
    CHECK(cmt_ss_msg_unmarshal(in, n, &m) == CMT_OK, "wide format"); OK();
    CHECK(m.kind == CMT_SS_MSG_SNAPSHOTS_RESPONSE && m.format == 1, "truncated, not refused"); OK();

    /* nil vs empty chunk (:1500-1503): no field 4 is nil, `22 00` is empty. */
    n = unhex("22020807", in);
    CHECK(cmt_ss_msg_unmarshal(in, n, &m) == CMT_OK && !m.has_chunk, "absent chunk is nil"); OK();
    n = unhex("2204080722" "00", in);
    CHECK(cmt_ss_msg_unmarshal(in, n, &m) == CMT_OK && m.has_chunk && m.chunk_len == 0,
          "present-empty chunk is non-nil"); OK();

    /* Unknown fields are skipped, at the Message level and inside a body
     * (:1535-1544): field 9 varint, field 6 bytes. */
    n = unhex("4801" "1a06080718" "02" "3000", in);
    CHECK(cmt_ss_msg_unmarshal(in, n, &m) == CMT_OK && m.kind == CMT_SS_MSG_CHUNK_REQUEST &&
          m.index == 2, "unknown fields skipped"); OK();

    /* Refusals. A sum field with wire type 0 (:896-898 style check). */
    n = unhex("1005", in);
    CHECK(cmt_ss_msg_unmarshal(in, n, &m) == CMT_REJECT, "sum field wire type 0"); OK();
    /* An int field with wire type 2 (:1136-1139): ChunkRequest{field1 = bytes}. */
    n = unhex("1a040a020000", in);
    CHECK(cmt_ss_msg_unmarshal(in, n, &m) == CMT_REJECT, "height with wire type 2"); OK();
    /* Wire type 4 and a field number of zero. */
    n = unhex("0c", in);
    CHECK(cmt_ss_msg_unmarshal(in, n, &m) == CMT_REJECT, "wire type 4"); OK();
    n = unhex("00", in);
    CHECK(cmt_ss_msg_unmarshal(in, n, &m) == CMT_REJECT, "field number 0"); OK();
    /* A length beyond the buffer. */
    n = unhex("1a09", in);
    CHECK(cmt_ss_msg_unmarshal(in, n, &m) == CMT_REJECT, "truncated length"); OK();
    n = unhex("1a0408", in);
    CHECK(cmt_ss_msg_unmarshal(in, n, &m) == CMT_REJECT, "length past the end"); OK();

    /* An empty Message is a nil Sum. */
    CHECK(cmt_ss_msg_unmarshal(in, 0, &m) == CMT_OK && m.kind == CMT_SS_MSG_NONE,
          "empty message is NONE"); OK();
    CHECK(cmt_ss_msg_size(&m) == 0, "NONE has no size"); OK();

    /* Marshal refuses a buffer one byte short. */
    {
        cmt_ss_msg_t q;
        uint8_t      small[8];
        size_t       l;

        /* `1a 06 08 01 10 02 18 03` is 8 bytes. */
        cmt_ss_msg_init(&q);
        q.kind   = CMT_SS_MSG_CHUNK_REQUEST;
        q.height = 1;
        q.format = 2;
        q.index  = 3;
        CHECK(cmt_ss_msg_marshal(&q, small, sizeof(small) - 1u, &l) == CMT_REJECT,
              "short buffer"); OK();
        CHECK(cmt_ss_msg_marshal(&q, small, sizeof(small), &l) == CMT_OK && l == 8u,
              "exact buffer"); OK();
    }
    return 0;
}

static cmt_ss_msg_t snap(uint64_t h, uint32_t f, uint32_t c, const uint8_t *hash, size_t hl)
{
    cmt_ss_msg_t m;

    cmt_ss_msg_init(&m);
    m.kind     = CMT_SS_MSG_SNAPSHOTS_RESPONSE;
    m.height   = h;
    m.format   = f;
    m.chunks   = c;
    m.hash     = hash;
    m.hash_len = hl;
    return m;
}

static cmt_ss_msg_t chunk_resp(uint64_t h, const uint8_t *c, size_t cl, bool has, bool missing)
{
    cmt_ss_msg_t m;

    cmt_ss_msg_init(&m);
    m.kind      = CMT_SS_MSG_CHUNK_RESPONSE;
    m.height    = h;
    m.format    = 1;
    m.index     = 1;
    m.chunk     = c;
    m.chunk_len = cl;
    m.has_chunk = has;
    m.missing   = missing;
    return m;
}

#define V(m, cap, want_ok, want_err)                                           \
    do {                                                                       \
        cmt_ss_msg_err_t e_ = CMT_SS_MSG_ERR_NONE;                             \
        int              r_ = cmt_ss_msg_validate(&(m), (cap), &e_);           \
        CHECK((r_ == CMT_OK) == (want_ok), #m);                                \
        CHECK(e_ == (want_err), #m " reason");                                 \
        OK();                                                                  \
    } while (0)

static int t_validate(void)
{
    static const uint8_t one[1] = { 1 };
    cmt_ss_msg_t         m;
    cmt_ss_msg_err_t     e;

    /* messages_test.go:15-89 at the reference's own cap 100 000. */
    m = snap(1, 1, 2, one, 1);                  V(m, 100000, true,  CMT_SS_MSG_ERR_NONE);
    m = snap(0, 1, 2, one, 1);                  V(m, 100000, false, CMT_SS_MSG_ERR_HEIGHT_ZERO);
    m = snap(1, 0, 2, one, 1);                  V(m, 100000, true,  CMT_SS_MSG_ERR_NONE);
    m = snap(1, 1, 0, one, 1);                  V(m, 100000, false, CMT_SS_MSG_ERR_NO_CHUNKS);
    m = snap(1, 1, 2, NULL, 0);                 V(m, 100000, false, CMT_SS_MSG_ERR_NO_HASH);
    m = snap(1, 1, 100001, one, 1);             V(m, 100000, false, CMT_SS_MSG_ERR_EXCEEDS_MAX_CHUNKS);
    m = snap(1, 1, 100000, one, 1);             V(m, 100000, true,  CMT_SS_MSG_ERR_NONE);

    /* This port's cap: 4 096 (SS2-D4). */
    m = snap(1, 1, 4096, one, 1);               V(m, 4096, true,  CMT_SS_MSG_ERR_NONE);
    m = snap(1, 1, 4097, one, 1);               V(m, 4096, false, CMT_SS_MSG_ERR_EXCEEDS_MAX_CHUNKS);
    /* a node setting may lower it */
    m = snap(1, 1, 101, one, 1);                V(m, 100, false, CMT_SS_MSG_ERR_EXCEEDS_MAX_CHUNKS);

    m = chunk_resp(1, one, 1, true, false);     V(m, 100000, true,  CMT_SS_MSG_ERR_NONE);
    m = chunk_resp(0, one, 1, true, false);     V(m, 100000, false, CMT_SS_MSG_ERR_HEIGHT_ZERO);
    m = chunk_resp(1, NULL, 0, true, false);    V(m, 100000, true,  CMT_SS_MSG_ERR_NONE);   /* empty body */
    m = chunk_resp(1, NULL, 0, false, false);   V(m, 100000, false, CMT_SS_MSG_ERR_CHUNK_NIL);
    m = chunk_resp(1, NULL, 0, false, true);    V(m, 100000, true,  CMT_SS_MSG_ERR_NONE);   /* missing */
    m = chunk_resp(1, NULL, 0, true, true);     V(m, 100000, true,  CMT_SS_MSG_ERR_NONE);   /* missing with empty */
    m = chunk_resp(1, one, 1, true, true);      V(m, 100000, false, CMT_SS_MSG_ERR_MISSING_HAS_CONTENT);

    cmt_ss_msg_init(&m);
    m.kind = CMT_SS_MSG_CHUNK_REQUEST; m.height = 1; m.format = 1; m.index = 1;
    V(m, 100000, true, CMT_SS_MSG_ERR_NONE);
    m.format = 0; m.index = 0;                  V(m, 100000, true,  CMT_SS_MSG_ERR_NONE);
    m.height = 0;                               V(m, 100000, false, CMT_SS_MSG_ERR_HEIGHT_ZERO);

    cmt_ss_msg_init(&m);
    m.kind = CMT_SS_MSG_SNAPSHOTS_REQUEST;      V(m, 100000, true,  CMT_SS_MSG_ERR_NONE);
    cmt_ss_msg_init(&m);                        V(m, 100000, false, CMT_SS_MSG_ERR_UNKNOWN_TYPE);

    /* "nil" (messages_test.go:21): a NULL message is refused. */
    e = CMT_SS_MSG_ERR_NONE;
    CHECK(cmt_ss_msg_validate(NULL, 100000, &e) == CMT_FAULT &&
          e == CMT_SS_MSG_ERR_NIL_MESSAGE, "nil message"); OK();
    return 0;
}

static int t_sizes(void)
{
    /* 4 + 64·n bytes of metadata, a 64-byte hash, a 10-byte height varint
     * and the framing leave room for n = 62 498 and not for 62 499. */
    static const size_t caps[] = { 4096u, 62498u, 62499u, 62500u, 100000u };
    uint8_t             *buf;
    uint8_t             *meta;
    uint8_t              hash[CMT_SS_HASH_SIZE];
    cmt_ss_msg_t         m, back;
    size_t               n = 0;
    size_t               i;

    CHECK(CMT_SS_SNAPSHOT_MSG_SIZE == 4000000u && CMT_SS_CHUNK_MSG_SIZE == 16000000u,
          "messages.go:12-17"); OK();
    CHECK(CMT_SS_SNAPSHOT_CHANNEL == 0x60 && CMT_SS_CHUNK_CHANNEL == 0x61,
          "reactor.go:19-22"); OK();

    /* A real marshalled response at the cap, in a buffer of exactly the
     * channel cap. */
    buf  = (uint8_t *)malloc(CMT_SS_SNAPSHOT_MSG_SIZE);
    meta = (uint8_t *)malloc(4u + 64u * CMT_SS_DEFAULT_MAX_SNAPSHOT_CHUNKS);
    CHECK(buf != NULL && meta != NULL, "alloc"); OK();
    memset(meta, 0x5a, 4u + 64u * CMT_SS_DEFAULT_MAX_SNAPSHOT_CHUNKS);
    memset(hash, 0xa5, sizeof(hash));
    cmt_ss_msg_init(&m);
    m.kind         = CMT_SS_MSG_SNAPSHOTS_RESPONSE;
    m.height       = UINT64_MAX;
    m.format       = UINT32_MAX;
    m.chunks       = CMT_SS_DEFAULT_MAX_SNAPSHOT_CHUNKS;
    m.hash         = hash;
    m.hash_len     = sizeof(hash);
    m.metadata     = meta;
    m.metadata_len = 4u + 64u * CMT_SS_DEFAULT_MAX_SNAPSHOT_CHUNKS;
    CHECK(cmt_ss_msg_marshal(&m, buf, CMT_SS_SNAPSHOT_MSG_SIZE, &n) == CMT_OK,
          "the 4096-chunk response fits the 4 000 000-byte cap"); OK();
    CHECK(n == cmt_ss_msg_size(&m) && n < CMT_SS_SNAPSHOT_MSG_SIZE, "size"); OK();
    CHECK(n <= cmt_ss_snapshots_response_max_size(CMT_SS_DEFAULT_MAX_SNAPSHOT_CHUNKS),
          "the worst-case size bounds a real one"); OK();
    CHECK(cmt_ss_msg_unmarshal(buf, n, &back) == CMT_OK &&
          back.chunks == 4096u && back.metadata_len == m.metadata_len &&
          memcmp(back.metadata, meta, back.metadata_len) == 0, "decodes back"); OK();
    CHECK(cmt_ss_msg_validate(&back, CMT_SS_DEFAULT_MAX_SNAPSHOT_CHUNKS, NULL) == CMT_OK,
          "and validates at the cap"); OK();
    free(buf);
    free(meta);

    CHECK(cmt_ss_max_chunks_fit(0) == false, "zero cap refused"); OK();
    for (i = 0; i < sizeof(caps) / sizeof(caps[0]); i++) {
        bool fit = cmt_ss_max_chunks_fit(caps[i]);
        bool want = caps[i] <= 62498u;

        CHECK(fit == want, "cmt_ss_max_chunks_fit boundary"); OK();
    }
    CHECK(cmt_ss_max_chunks_fit(CMT_SS_DEFAULT_MAX_SNAPSHOT_CHUNKS), "4096 fits"); OK();
    CHECK(!cmt_ss_max_chunks_fit(100000u), "the reference default 100 000 cannot"); OK();
    CHECK(cmt_ss_snapshots_response_max_size(100000u) > CMT_SS_SNAPSHOT_MSG_SIZE,
          "6 400 004 bytes of metadata alone"); OK();
    return 0;
}

typedef struct {
    const char *name;
    int (*fn)(void);
} s_case_t;

int main(void)
{
    static const s_case_t cases[] = {
        { "vectors (messages_test.go:91-108, types.pb.go:439-718)", t_vectors },
        { "decoder rules (types.pb.go:863-1545)",                  t_decoder_rules },
        { "validateMsg (messages.go:24-61, messages_test.go:15-89)", t_validate },
        { "caps and the 4096-chunk response (SS2-D4)",             t_sizes },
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
