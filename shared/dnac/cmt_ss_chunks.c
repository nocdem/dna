/**
 * @file shared/dnac/cmt_ss_chunks.c
 * @brief cometbft @v0.38.27 statesync chunk queue in C — see
 *        cmt_ss_chunks.h for the tick form and the on-disk layout.
 *
 * NOTHING HERE READS A CLOCK, DRAWS RANDOMNESS OR ITERATES A MAP.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "dnac/cmt_ss_chunks.h"

#include "crypto/utils/qgp_log.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef _WIN32
#include <direct.h>
#include <io.h>
#include <process.h>
#endif

#define LOG_TAG "CMT_SS"

/* The two calls the chunk files need that Windows lacks. POSIX: O_CLOEXEC
 * and mkdtemp, unchanged. Windows: _O_NOINHERIT is the close-on-exec flag
 * of open(), and a chunk is bytes, so the descriptor is also BINARY — text
 * mode would rewrite 0x0A and stop at 0x1A. mkdtemp has no counterpart:
 * the six X are filled from the process id and an attempt counter, and
 * _mkdir (which fails with EEXIST on a taken name) decides, so two queues
 * never share a directory. */
#ifdef _WIN32
#define CHUNK_OFLAGS_EXTRA (_O_BINARY | _O_NOINHERIT)

static char *chunk_mkdtemp(char *tmpl)
{
    static const char al[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    size_t            len  = strlen(tmpl);
    unsigned          attempt;

    if (len < 6u || strcmp(tmpl + len - 6u, "XXXXXX") != 0) {
        errno = EINVAL;
        return NULL;
    }
    for (attempt = 0; attempt < 4096u; attempt++) {
        unsigned v = (unsigned)_getpid() * 2654435761u + attempt * 2246822519u;
        int      i;

        for (i = 0; i < 6; i++) {
            tmpl[len - 6u + (size_t)i] = al[v % 36u];
            v /= 36u;
        }
        if (_mkdir(tmpl) == 0) {
            return tmpl;
        }
        if (errno != EEXIST) {
            return NULL;
        }
    }
    errno = EEXIST;
    return NULL;
}
#else
#define CHUNK_OFLAGS_EXTRA O_CLOEXEC
#define chunk_mkdtemp      mkdtemp
#endif

/* The path of chunk `index` inside the queue's directory. */
static bool chunk_path(const cmt_ss_chunkq_t *q, uint32_t index, char *out, size_t cap)
{
    int n = snprintf(out, cap, "%s/%u", q->dir, (unsigned)index);

    return n > 0 && (size_t)n < cap;
}

int cmt_ss_chunkq_init(cmt_ss_chunkq_t *q, const cmt_ss_snapshot_t *snap,
                       const char *temp_dir)
{
    const char *base;
    int         n;

    if (q == NULL || snap == NULL) {
        return CMT_FAULT;
    }
    memset(q, 0, sizeof(*q));
    if (snap->chunks == 0) {
        return CMT_REJECT;                                       /* :48-50 */
    }
    base = (temp_dir != NULL && temp_dir[0] != '\0') ? temp_dir : getenv("TMPDIR");
#ifdef _WIN32
    if (base == NULL || base[0] == '\0') {
        base = getenv("TEMP");
    }
    if (base == NULL || base[0] == '\0') {
        base = getenv("TMP");
    }
#endif
    if (base == NULL || base[0] == '\0') {
        base = "/tmp";
    }
    n = snprintf(q->dir, sizeof(q->dir), "%s/tm-statesync-XXXXXX", base);
    if (n <= 0 || (size_t)n >= sizeof(q->dir) || chunk_mkdtemp(q->dir) == NULL) {
        QGP_LOG_ERROR(LOG_TAG, "unable to create temp dir for state sync chunks");
        memset(q, 0, sizeof(*q));                                /* :44-47 */
        return CMT_FAULT;
    }
    q->has       = (uint8_t *)calloc(snap->chunks, 1);
    q->allocated = (uint8_t *)calloc(snap->chunks, 1);
    q->returned  = (uint8_t *)calloc(snap->chunks, 1);
    q->sender    = (char (*)[CMT_P2P_ID_CAP])calloc(snap->chunks, CMT_P2P_ID_CAP);
    if (q->has == NULL || q->allocated == NULL || q->returned == NULL ||
        q->sender == NULL) {
        free(q->has);
        free(q->allocated);
        free(q->returned);
        free(q->sender);
        (void)rmdir(q->dir);
        memset(q, 0, sizeof(*q));
        return CMT_FAULT;
    }
    q->height = snap->height;
    q->format = snap->format;
    q->chunks = snap->chunks;
    q->open   = true;
    return CMT_OK;
}

/* A read-write write of the whole buffer, mode 0600 (:86). */
static int write_file(const char *path, const uint8_t *data, size_t len)
{
    int     fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | CHUNK_OFLAGS_EXTRA, 0600);
    size_t  done = 0;

    if (fd < 0) {
        return -1;
    }
    while (done < len) {
        ssize_t w = write(fd, data + done, len - done);

        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            (void)close(fd);
            (void)unlink(path);
            return -1;
        }
        done += (size_t)w;
    }
    if (close(fd) != 0) {
        (void)unlink(path);
        return -1;
    }
    return 0;
}

int cmt_ss_chunkq_add(cmt_ss_chunkq_t *q, uint64_t height, uint32_t format,
                      uint32_t index, const uint8_t *data, size_t len,
                      bool has_data, const char *sender, bool *added)
{
    char path[CMT_SS_PATH_CAP + 16];

    if (added != NULL) {
        *added = false;
    }
    if (q == NULL || sender == NULL || (data == NULL && len != 0) ||
        strlen(sender) >= (size_t)CMT_P2P_ID_CAP) {
        return CMT_FAULT;
    }
    if (!has_data) {
        return CMT_REJECT;                  /* :64-66 "cannot add nil chunk" */
    }
    if (!q->open) {
        return CMT_OK;                      /* :69-71 queue is closed */
    }
    if (height != q->height || format != q->format || index >= q->chunks) {
        return CMT_REJECT;                  /* :72-80 */
    }
    if (q->has[index]) {
        return CMT_OK;                      /* :81-83 */
    }
    if (!chunk_path(q, index, path, sizeof(path)) ||
        write_file(path, data, len) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "failed to save chunk %u", (unsigned)index);
        return CMT_FAULT;                   /* :87-89 */
    }
    q->has[index] = 1;
    memcpy(q->sender[index], sender, strlen(sender) + 1u);   /* :90-91 */
    if (added != NULL) {
        *added = true;
    }
    return CMT_OK;
}

int cmt_ss_chunkq_allocate(cmt_ss_chunkq_t *q, uint32_t *index)
{
    uint32_t i;

    if (q == NULL || index == NULL) {
        return CMT_FAULT;
    }
    if (!q->open) {
        return CMT_SS_DONE;                                      /* :108-110 */
    }
    for (i = 0; i < q->chunks; i++) {                            /* :110-119 */
        if (!q->allocated[i]) {
            q->allocated[i] = 1;
            *index = i;
            return CMT_OK;
        }
    }
    return CMT_SS_DONE;
}

int cmt_ss_chunkq_close(cmt_ss_chunkq_t *q)
{
    uint32_t i;
    int      rc = CMT_OK;

    if (q == NULL) {
        return CMT_FAULT;
    }
    if (!q->open) {
        return CMT_OK;                                           /* :127-129 */
    }
    for (i = 0; i < q->chunks; i++) {
        if (q->has[i]) {
            char path[CMT_SS_PATH_CAP + 16];

            if (!chunk_path(q, i, path, sizeof(path)) ||
                (unlink(path) != 0 && errno != ENOENT)) {
                rc = CMT_FAULT;
            }
        }
    }
    if (rmdir(q->dir) != 0 && errno != ENOENT) {                 /* :137-140 */
        QGP_LOG_ERROR(LOG_TAG, "failed to clean up state sync tempdir");
        rc = CMT_FAULT;
    }
    free(q->has);
    free(q->allocated);
    free(q->returned);
    free(q->sender);
    q->has = q->allocated = q->returned = NULL;
    q->sender = NULL;
    q->open   = false;
    q->chunks = 0;
    return rc;
}

/* chunks.go:154-172 — `discard`: the file, then the three flags. */
static int discard_locked(cmt_ss_chunkq_t *q, uint32_t index)
{
    char path[CMT_SS_PATH_CAP + 16];

    if (!q->open || index >= q->chunks || !q->has[index]) {
        return CMT_OK;                                           /* :155-161 */
    }
    if (!chunk_path(q, index, path, sizeof(path)) ||
        (unlink(path) != 0 && errno != ENOENT)) {
        QGP_LOG_ERROR(LOG_TAG, "failed to remove chunk %u", (unsigned)index);
        return CMT_FAULT;                                        /* :162-165 */
    }
    q->has[index]       = 0;
    q->returned[index]  = 0;
    q->allocated[index] = 0;
    return CMT_OK;
}

int cmt_ss_chunkq_discard(cmt_ss_chunkq_t *q, uint32_t index)
{
    if (q == NULL) {
        return CMT_FAULT;
    }
    return discard_locked(q, index);
}

int cmt_ss_chunkq_discard_sender(cmt_ss_chunkq_t *q, const char *sender)
{
    uint32_t i;

    if (q == NULL || sender == NULL) {
        return CMT_FAULT;
    }
    if (!q->open) {
        return CMT_OK;
    }
    for (i = 0; i < q->chunks; i++) {                            /* :178-186 */
        if (q->sender[i][0] != '\0' && strcmp(q->sender[i], sender) == 0 &&
            !q->returned[i]) {
            if (discard_locked(q, i) != CMT_OK) {
                return CMT_FAULT;
            }
            q->sender[i][0] = '\0';
        }
    }
    return CMT_OK;
}

const char *cmt_ss_chunkq_get_sender(const cmt_ss_chunkq_t *q, uint32_t index)
{
    if (q == NULL || !q->open || index >= q->chunks) {
        return "";
    }
    return q->sender[index];
}

bool cmt_ss_chunkq_has(const cmt_ss_chunkq_t *q, uint32_t index)
{
    return q != NULL && q->open && index < q->chunks && q->has[index] != 0;
}

/* chunks.go:206-224 — `load`: the whole file into a fresh buffer. */
static int load_file(const cmt_ss_chunkq_t *q, uint32_t index, uint8_t **data,
                     size_t *len)
{
    char        path[CMT_SS_PATH_CAP + 16];
    int         fd;
    struct stat st;
    uint8_t    *buf;
    size_t      done = 0;

    if (!chunk_path(q, index, path, sizeof(path))) {
        return -1;
    }
    fd = open(path, O_RDONLY | CHUNK_OFLAGS_EXTRA);
    if (fd < 0) {
        return -1;
    }
    if (fstat(fd, &st) != 0 || st.st_size < 0) {
        (void)close(fd);
        return -1;
    }
    buf = (uint8_t *)malloc((size_t)st.st_size + 1u);
    if (buf == NULL) {
        (void)close(fd);
        return -1;
    }
    while (done < (size_t)st.st_size) {
        ssize_t r = read(fd, buf + done, (size_t)st.st_size - done);

        if (r < 0 && errno == EINTR) {
            continue;
        }
        if (r <= 0) {
            free(buf);
            (void)close(fd);
            return -1;
        }
        done += (size_t)r;
    }
    (void)close(fd);
    if (done == 0) {
        free(buf);
        buf = NULL;
    }
    *data = buf;
    *len  = done;
    return 0;
}

int cmt_ss_chunkq_next(cmt_ss_chunkq_t *q, uint8_t **data, size_t *len,
                       uint32_t *index, char sender[CMT_P2P_ID_CAP])
{
    uint32_t i;

    if (q == NULL || data == NULL || len == NULL || index == NULL) {
        return CMT_FAULT;
    }
    if (!q->open) {
        return CMT_SS_DONE;                                      /* :263-265 */
    }
    for (i = 0; i < q->chunks && q->returned[i]; i++) {          /* :266-270 */
    }
    if (i == q->chunks) {
        return CMT_SS_DONE;                                      /* :271 */
    }
    *index = i;
    if (!q->has[i]) {
        return CMT_SS_WAIT;                                      /* :241-248 blocks */
    }
    if (load_file(q, i, data, len) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "failed to load chunk %u", (unsigned)i);
        return CMT_FAULT;                                        /* :211-214 */
    }
    q->returned[i] = 1;
    if (sender != NULL) {
        memcpy(sender, q->sender[i], CMT_P2P_ID_CAP);
    }
    return CMT_OK;
}

void cmt_ss_chunkq_retry(cmt_ss_chunkq_t *q, uint32_t index)
{
    if (q != NULL && q->open && index < q->chunks) {
        q->returned[index] = 0;                                  /* :277 */
    }
}

void cmt_ss_chunkq_retry_all(cmt_ss_chunkq_t *q)
{
    if (q != NULL && q->open) {
        memset(q->returned, 0, q->chunks);                       /* :284 */
    }
}

uint32_t cmt_ss_chunkq_size(const cmt_ss_chunkq_t *q)
{
    return (q == NULL || !q->open) ? 0u : q->chunks;
}
