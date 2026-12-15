/**
 * Nodus — cometbft C port (pin v0.38.27), state sync: the chunk queue of
 * `shared/dnac/cmt_ss_chunks.c` (statesync/chunks.go), driven without
 * goroutines.
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 * The port of statesync/chunks_test.go, row for row, with `Next` answering
 * CMT_SS_WAIT where the reference blocks:
 *   · Add (:56-117): first and last chunk, duplicates return false, the
 *     rest in reverse, then `Next` returns 0..4 in order with their bytes
 *     and the sender, then DONE; Add after completion is false; Add after
 *     Close is false; Close twice is fine;
 *   · Add errors (:119-138): no data, wrong height, wrong format, index
 *     beyond the chunk count are REJECT; a present EMPTY chunk is stored
 *     (only nil is refused);
 *   · Allocate (:140-178): lowest unallocated first, DONE when all are
 *     allocated, DONE after Close;
 *   · Discard (:180-269): a discarded chunk re-added is returned by `Next`
 *     before the later ones; discard of an absent index and after Close do
 *     nothing; discarded chunks are allocated again lowest first;
 *   · DiscardSender (:271-311): only the sender's UNRETURNED chunks go;
 *   · GetSender (:313-332), Retry / RetryAll (:416-479), Size (:481-490);
 *   · on disk: chunk files are mode 0600 inside a mode 0700 directory under
 *     the given temporary directory, and Close removes the directory;
 *   · Next on a missing file is CMT_FAULT, not a hang or a wrong chunk.
 *
 * ── WHAT IT REQUIRES ───────────────────────────────────────────────────
 * COMPILE FLAGS: none. ENVIRONMENT: a writable $TMPDIR (default /tmp). No
 * network, no clock. Safe under `ctest -j` (every queue gets its own
 * mkdtemp directory).
 *
 * ── WHAT IT LEAVES BEHIND ──────────────────────────────────────────────
 * Nothing on success: the test's own temporary directory is removed. A
 * failing check returns early and may leave `<tmp>/ss-chunks-test-*`.
 *
 * ── HOW IT CAN LIE ─────────────────────────────────────────────────────
 *  1. The reference's TestChunkQueue_Next blocks on a goroutine and its
 *     timeout (chunks_test.go:334-400); here "wait" is a return code, so
 *     the 2-minute chunk timeout is NOT tested here — it is the syncer's
 *     (test_cmt_ss_syncer.c, driven on the monotonic clock row).
 *  2. Chunk bytes are tiny; the 8 MiB chunk size is not exercised.
 *
 * @file test_cmt_ss_chunks.c
 */

#include "dnac/cmt_ss_chunks.h"

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        return 1; \
    } \
} while (0)

static int g_checks = 0;
#define OK() do { g_checks++; } while (0)

static char g_tmp[256];

static int setup(cmt_ss_chunkq_t *q, uint32_t nchunks)
{
    static const uint8_t H[] = { 1 };
    cmt_ss_snapshot_t s;

    cmt_ss_snapshot_init(&s);
    s.height   = 3;
    s.format   = 1;
    s.chunks   = nchunks;
    s.hash     = H;
    s.hash_len = 1;
    CHECK(cmt_ss_chunkq_init(q, &s, g_tmp) == CMT_OK, "init"); OK();
    return 0;
}

static int add(cmt_ss_chunkq_t *q, uint32_t idx, uint8_t tag, const char *sender,
               bool *added)
{
    uint8_t b[3] = { 3, 1, tag };

    return cmt_ss_chunkq_add(q, 3, 1, idx, b, sizeof(b), true, sender, added);
}

static int t_basic(void)
{
    cmt_ss_chunkq_t q;
    bool            added;
    uint8_t        *d;
    size_t          dl;
    uint32_t        idx;
    char            snd[CMT_P2P_ID_CAP];
    int             i;
    struct stat     st;
    char            dir[CMT_SS_PATH_CAP];

    if (setup(&q, 5) != 0) return 1;
    snprintf(dir, sizeof(dir), "%s", q.dir);
    CHECK(stat(dir, &st) == 0 && S_ISDIR(st.st_mode) && (st.st_mode & 0777) == 0700,
          "a 0700 directory under the temporary directory"); OK();
    CHECK(strncmp(dir, g_tmp, strlen(g_tmp)) == 0, "inside the given directory"); OK();

    CHECK(add(&q, 0, 0, "A", &added) == CMT_OK && added, "first"); OK();
    CHECK(add(&q, 4, 4, "A", &added) == CMT_OK && added, "last"); OK();
    CHECK(add(&q, 0, 0, "A", &added) == CMT_OK && !added, "first again"); OK();
    CHECK(add(&q, 4, 4, "B", &added) == CMT_OK && !added, "last again, other sender"); OK();
    CHECK(strcmp(cmt_ss_chunkq_get_sender(&q, 4), "A") == 0, "first sender stays"); OK();
    CHECK(add(&q, 3, 3, "B", &added) == CMT_OK && added, "3"); OK();
    CHECK(add(&q, 2, 2, "B", &added) == CMT_OK && added, "2"); OK();
    CHECK(add(&q, 1, 1, "B", &added) == CMT_OK && added, "1"); OK();
    {
        char path[CMT_SS_PATH_CAP + 8];

        snprintf(path, sizeof(path), "%s/2", dir);
        CHECK(stat(path, &st) == 0 && (st.st_mode & 0777) == 0600, "chunk file is 0600"); OK();
    }
    for (i = 0; i < 5; i++) {
        CHECK(cmt_ss_chunkq_next(&q, &d, &dl, &idx, snd) == CMT_OK, "next");
        CHECK(idx == (uint32_t)i && dl == 3 && d[0] == 3 && d[1] == 1 && d[2] == (uint8_t)i,
              "chunk bytes and order"); OK();
        CHECK(strcmp(snd, i == 0 || i == 4 ? "A" : "B") == 0, "sender"); OK();
        free(d);
    }
    CHECK(cmt_ss_chunkq_next(&q, &d, &dl, &idx, snd) == CMT_SS_DONE, "done"); OK();
    CHECK(add(&q, 0, 0, "A", &added) == CMT_OK && !added, "add after completion"); OK();
    CHECK(cmt_ss_chunkq_close(&q) == CMT_OK, "close"); OK();
    CHECK(stat(dir, &st) != 0, "directory removed"); OK();
    CHECK(add(&q, 0, 0, "A", &added) == CMT_OK && !added, "add after close"); OK();
    CHECK(cmt_ss_chunkq_close(&q) == CMT_OK, "close twice"); OK();
    CHECK(cmt_ss_chunkq_size(&q) == 0, "size 0 when closed"); OK();
    return 0;
}

static int t_add_errors(void)
{
    cmt_ss_chunkq_t q;
    bool            added = true;
    uint8_t         b[3] = { 3, 1, 0 };
    uint8_t        *d;
    size_t          dl;
    uint32_t        idx;

    if (setup(&q, 5) != 0) return 1;
    CHECK(cmt_ss_chunkq_add(&q, 3, 1, 0, NULL, 0, false, "A", &added) == CMT_REJECT && !added,
          "nil body (the Missing case)"); OK();
    CHECK(cmt_ss_chunkq_add(&q, 9, 1, 0, b, 3, true, "A", &added) == CMT_REJECT, "height"); OK();
    CHECK(cmt_ss_chunkq_add(&q, 3, 9, 0, b, 3, true, "A", &added) == CMT_REJECT, "format"); OK();
    CHECK(cmt_ss_chunkq_add(&q, 3, 1, 5, b, 3, true, "A", &added) == CMT_REJECT, "index"); OK();
    CHECK(cmt_ss_chunkq_add(&q, 3, 1, 0xffffffffu, b, 3, true, "A", &added) == CMT_REJECT,
          "index 2^32-1"); OK();
    /* an EMPTY chunk is not nil (messages_test.go "ChunkResponse empty body") */
    CHECK(cmt_ss_chunkq_add(&q, 3, 1, 0, NULL, 0, true, "A", &added) == CMT_OK && added,
          "empty chunk stored"); OK();
    CHECK(cmt_ss_chunkq_next(&q, &d, &dl, &idx, NULL) == CMT_OK && idx == 0 && dl == 0,
          "and returned empty"); OK();
    free(d);
    CHECK(cmt_ss_chunkq_add(&q, 3, 1, 1, b, 3, true, "A", NULL) == CMT_OK, "added may be NULL"); OK();
    {
        cmt_ss_chunkq_t   q2;
        cmt_ss_snapshot_t none;

        cmt_ss_snapshot_init(&none);
        none.height = 3;
        CHECK(cmt_ss_chunkq_init(&q2, &none, g_tmp) == CMT_REJECT, "no chunks (:48-50)"); OK();
    }
    CHECK(cmt_ss_chunkq_close(&q) == CMT_OK, "close"); OK();
    return 0;
}

static int t_next_wait_allocate(void)
{
    cmt_ss_chunkq_t q;
    bool            added;
    uint8_t        *d;
    size_t          dl;
    uint32_t        idx = 99;
    uint32_t        i;

    if (setup(&q, 3) != 0) return 1;
    /* nothing yet: Next waits for chunk 0 */
    CHECK(cmt_ss_chunkq_next(&q, &d, &dl, &idx, NULL) == CMT_SS_WAIT && idx == 0, "wait 0"); OK();
    CHECK(!cmt_ss_chunkq_has(&q, 0), "not here"); OK();
    CHECK(add(&q, 1, 1, "A", &added) == CMT_OK && added, "1 arrives first"); OK();
    CHECK(cmt_ss_chunkq_next(&q, &d, &dl, &idx, NULL) == CMT_SS_WAIT && idx == 0,
          "still waiting for 0"); OK();
    CHECK(cmt_ss_chunkq_has(&q, 1), "has 1"); OK();
    CHECK(add(&q, 0, 0, "A", &added) == CMT_OK && added, "0 arrives"); OK();
    CHECK(cmt_ss_chunkq_next(&q, &d, &dl, &idx, NULL) == CMT_OK && idx == 0, "0"); OK();
    free(d);
    CHECK(cmt_ss_chunkq_next(&q, &d, &dl, &idx, NULL) == CMT_OK && idx == 1, "1"); OK();
    free(d);
    CHECK(cmt_ss_chunkq_next(&q, &d, &dl, &idx, NULL) == CMT_SS_WAIT && idx == 2, "wait 2"); OK();

    /* Allocate (chunks_test.go:140-178) */
    for (i = 0; i < 3; i++) {
        CHECK(cmt_ss_chunkq_allocate(&q, &idx) == CMT_OK && idx == i, "allocate in order"); OK();
    }
    CHECK(cmt_ss_chunkq_allocate(&q, &idx) == CMT_SS_DONE, "all allocated"); OK();
    CHECK(cmt_ss_chunkq_close(&q) == CMT_OK, "close"); OK();
    CHECK(cmt_ss_chunkq_allocate(&q, &idx) == CMT_SS_DONE, "allocate after close"); OK();
    CHECK(cmt_ss_chunkq_next(&q, &d, &dl, &idx, NULL) == CMT_SS_DONE, "next after close"); OK();
    return 0;
}

static int t_discard(void)
{
    cmt_ss_chunkq_t q;
    bool            added;
    uint8_t        *d;
    size_t          dl;
    uint32_t        idx;
    uint32_t        i;

    if (setup(&q, 5) != 0) return 1;
    for (i = 0; i < 3; i++) {
        CHECK(add(&q, i, (uint8_t)i, "A", &added) == CMT_OK && added, "add"); OK();
    }
    CHECK(cmt_ss_chunkq_next(&q, &d, &dl, &idx, NULL) == CMT_OK && idx == 0, "0"); OK();
    free(d);
    CHECK(cmt_ss_chunkq_next(&q, &d, &dl, &idx, NULL) == CMT_OK && idx == 1, "1"); OK();
    free(d);
    /* discarded and re-added: returned before chunk 2 (:196-215) */
    CHECK(cmt_ss_chunkq_discard(&q, 0) == CMT_OK, "discard 0"); OK();
    CHECK(!cmt_ss_chunkq_has(&q, 0), "gone"); OK();
    CHECK(add(&q, 0, 0, "A", &added) == CMT_OK && added, "re-add"); OK();
    CHECK(cmt_ss_chunkq_next(&q, &d, &dl, &idx, NULL) == CMT_OK && idx == 0, "0 again"); OK();
    free(d);
    CHECK(cmt_ss_chunkq_next(&q, &d, &dl, &idx, NULL) == CMT_OK && idx == 2, "then 2"); OK();
    free(d);
    /* discard everything, allocate / add / fetch each (:217-229) */
    for (i = 0; i < 3; i++) {
        CHECK(cmt_ss_chunkq_discard(&q, i) == CMT_OK, "discard"); OK();
    }
    for (i = 0; i < 3; i++) {
        uint32_t a;

        CHECK(cmt_ss_chunkq_allocate(&q, &a) == CMT_OK, "allocate"); OK();
        CHECK(add(&q, i, (uint8_t)i, "A", &added) == CMT_OK && added, "add"); OK();
        CHECK(cmt_ss_chunkq_next(&q, &d, &dl, &idx, NULL) == CMT_OK && idx == i, "next"); OK();
        free(d);
    }
    /* discarding an absent chunk does nothing (:231) */
    CHECK(cmt_ss_chunkq_discard(&q, 99) == CMT_OK, "discard 99"); OK();
    CHECK(cmt_ss_chunkq_discard(&q, 4) == CMT_OK, "discard a chunk never added"); OK();
    /* discarded chunks are allocated again, lowest first (:233-261) */
    {
        uint32_t a;

        CHECK(cmt_ss_chunkq_discard(&q, 2) == CMT_OK && cmt_ss_chunkq_discard(&q, 1) == CMT_OK,
              "discard 2 and 1"); OK();
        CHECK(cmt_ss_chunkq_allocate(&q, &a) == CMT_OK && a == 1, "allocate 1"); OK();
        CHECK(cmt_ss_chunkq_allocate(&q, &a) == CMT_OK && a == 2, "allocate 2"); OK();
        CHECK(add(&q, 2, 2, "A", &added) == CMT_OK && added, "add 2"); OK();
        CHECK(add(&q, 1, 1, "A", &added) == CMT_OK && added, "add 1"); OK();
        CHECK(cmt_ss_chunkq_next(&q, &d, &dl, &idx, NULL) == CMT_OK && idx == 1, "1"); OK();
        free(d);
        CHECK(cmt_ss_chunkq_next(&q, &d, &dl, &idx, NULL) == CMT_OK && idx == 2, "2"); OK();
        free(d);
    }
    CHECK(cmt_ss_chunkq_close(&q) == CMT_OK, "close"); OK();
    CHECK(cmt_ss_chunkq_discard(&q, 2) == CMT_OK, "discard after close"); OK();
    return 0;
}

static int t_discard_sender(void)
{
    cmt_ss_chunkq_t q;
    bool            added;
    uint8_t        *d;
    size_t          dl;
    uint32_t        idx;

    if (setup(&q, 4) != 0) return 1;
    CHECK(add(&q, 0, 0, "A", &added) == CMT_OK && add(&q, 1, 1, "B", &added) == CMT_OK &&
          add(&q, 2, 2, "A", &added) == CMT_OK && add(&q, 3, 3, "B", &added) == CMT_OK, "adds"); OK();
    CHECK(cmt_ss_chunkq_next(&q, &d, &dl, &idx, NULL) == CMT_OK && idx == 0, "0 (A) returned"); OK();
    free(d);
    /* A's chunk 0 was returned: stays; A's chunk 2 was not: goes. */
    CHECK(cmt_ss_chunkq_discard_sender(&q, "A") == CMT_OK, "discard sender"); OK();
    CHECK(cmt_ss_chunkq_has(&q, 0), "returned chunk stays"); OK();
    CHECK(!cmt_ss_chunkq_has(&q, 2), "unreturned chunk of A gone"); OK();
    CHECK(cmt_ss_chunkq_has(&q, 1) && cmt_ss_chunkq_has(&q, 3), "B untouched"); OK();
    CHECK(strcmp(cmt_ss_chunkq_get_sender(&q, 2), "") == 0, "its sender cleared"); OK();
    CHECK(strcmp(cmt_ss_chunkq_get_sender(&q, 1), "B") == 0, "GetSender"); OK();
    CHECK(strcmp(cmt_ss_chunkq_get_sender(&q, 99), "") == 0, "GetSender unknown"); OK();
    {
        uint32_t a;

        /* 2 is allocatable again */
        CHECK(cmt_ss_chunkq_allocate(&q, &a) == CMT_OK && a == 0, "alloc 0"); OK();
        CHECK(cmt_ss_chunkq_allocate(&q, &a) == CMT_OK && a == 1, "alloc 1"); OK();
        CHECK(cmt_ss_chunkq_allocate(&q, &a) == CMT_OK && a == 2, "alloc 2"); OK();
        CHECK(cmt_ss_chunkq_allocate(&q, &a) == CMT_OK && a == 3, "alloc 3"); OK();
        CHECK(cmt_ss_chunkq_allocate(&q, &a) == CMT_SS_DONE, "no fifth"); OK();
    }
    (void)cmt_ss_chunkq_close(&q);
    return 0;
}

static int t_retry(void)
{
    cmt_ss_chunkq_t q;
    bool            added;
    uint8_t        *d;
    size_t          dl;
    uint32_t        idx;
    uint32_t        i;

    if (setup(&q, 3) != 0) return 1;
    for (i = 0; i < 3; i++) {
        CHECK(add(&q, i, (uint8_t)i, "A", &added) == CMT_OK, "add"); OK();
    }
    for (i = 0; i < 3; i++) {
        CHECK(cmt_ss_chunkq_next(&q, &d, &dl, &idx, NULL) == CMT_OK && idx == i, "next"); OK();
        free(d);
    }
    CHECK(cmt_ss_chunkq_next(&q, &d, &dl, &idx, NULL) == CMT_SS_DONE, "done"); OK();
    /* Retry(1): the same bytes come back, no refetch (:416-447) */
    cmt_ss_chunkq_retry(&q, 1);
    CHECK(cmt_ss_chunkq_next(&q, &d, &dl, &idx, NULL) == CMT_OK && idx == 1 && d[2] == 1,
          "retry 1"); OK();
    free(d);
    CHECK(cmt_ss_chunkq_next(&q, &d, &dl, &idx, NULL) == CMT_SS_DONE, "done again"); OK();
    /* RetryAll (:449-479) */
    cmt_ss_chunkq_retry_all(&q);
    for (i = 0; i < 3; i++) {
        CHECK(cmt_ss_chunkq_next(&q, &d, &dl, &idx, NULL) == CMT_OK && idx == i, "again"); OK();
        free(d);
    }
    CHECK(cmt_ss_chunkq_size(&q) == 3, "size"); OK();

    /* a chunk file removed behind the queue's back is a FAULT, not a wrong chunk */
    cmt_ss_chunkq_retry(&q, 2);
    {
        char path[CMT_SS_PATH_CAP + 8];

        snprintf(path, sizeof(path), "%s/2", q.dir);
        CHECK(unlink(path) == 0, "remove the file"); OK();
    }
    CHECK(cmt_ss_chunkq_next(&q, &d, &dl, &idx, NULL) == CMT_FAULT, "failed to load chunk"); OK();
    (void)cmt_ss_chunkq_close(&q);
    return 0;
}

typedef struct {
    const char *name;
    int (*fn)(void);
} s_case_t;

int main(void)
{
    static const s_case_t cases[] = {
        { "queue (chunks_test.go:56-117)",               t_basic },
        { "Add errors (:119-138)",                       t_add_errors },
        { "Next waits, Allocate (:140-178, :334-414)",   t_next_wait_allocate },
        { "Discard (:180-269)",                          t_discard },
        { "DiscardSender / GetSender (:271-332)",        t_discard_sender },
        { "Retry / RetryAll / Size (:416-490)",          t_retry },
    };
    size_t i;
    size_t failed = 0u;
    const char *base = getenv("TMPDIR");
    char tmpl[200];

    snprintf(tmpl, sizeof(tmpl), "%s/ss-chunks-test-XXXXXX",
             (base != NULL && base[0] != '\0') ? base : "/tmp");
    if (mkdtemp(tmpl) == NULL) {
        fprintf(stderr, "mkdtemp failed\n");
        return 1;
    }
    snprintf(g_tmp, sizeof(g_tmp), "%s", tmpl);

    for (i = 0u; i < sizeof(cases) / sizeof(cases[0]); i++) {
        if (cases[i].fn() != 0) {
            fprintf(stderr, "FAIL %s\n", cases[i].name);
            failed++;
        } else {
            printf("ok   %s\n", cases[i].name);
        }
    }
    if (rmdir(g_tmp) != 0) {
        fprintf(stderr, "temporary directory not empty: a queue was not closed\n");
        failed++;
    }
    printf("%d checks, %zu case(s) failed\n", g_checks, failed);
    return failed == 0u ? 0 : 1;
}
