/**
 * @file nodus_witness_ss_producer.c
 * @brief State sync SS-1: snapshot files (produce, list, load, prune).
 *        Contract: nodus_witness_ss_producer.h.
 */

#include "witness/nodus_witness_ss_producer.h"

#include "storage/nodus_fs.h"   /* nodus_fs_fsync, nodus_fs_mkdir */
#include "crypto/utils/qgp_log.h"
#include "dnac/cmt_ss_messages.h"

#include <dirent.h>
#include <errno.h>
#include <inttypes.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define LOG_TAG "W_SS_PROD"

typedef struct {
    char     dir[600];
    uint64_t S;
    int      fail;
} prod_ctx_t;

static void be64w(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * (7 - i)));
}
static void be32w(uint8_t *p, uint32_t v) {
    for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * (3 - i)));
}

static int write_file(const char *path, const uint8_t *d, size_t n) {
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    int ok = (n == 0 || fwrite(d, 1, n, f) == n) && fflush(f) == 0 &&
             nodus_fs_fsync(fileno(f)) == 0;
    ok = (fclose(f) == 0) && ok;
    return ok ? 0 : -1;
}

static int chunk_cb(void *ud, uint32_t index, const uint8_t *data, size_t len,
                    const uint8_t hash[NSS_HASH_LEN]) {
    prod_ctx_t *c = ud;
    char p[700];
    (void)hash;
    /* A joiner stops a peer that advertises more chunks than its cap
     * (CMT_SS_DEFAULT_MAX_SNAPSHOT_CHUNKS, cmt_ss_messages.c validate), so a
     * snapshot above the cap could never be fetched: stop at the first chunk
     * past it instead of writing the rest of the stream to disk. */
    if (index >= CMT_SS_DEFAULT_MAX_SNAPSHOT_CHUNKS) {
        QGP_LOG_WARN(LOG_TAG, "snapshot %" PRIu64 " has more than %u chunks "
                     "(chunk %u reached; the chunk size %zu is too small for "
                     "this state): not produced, a joiner would refuse it",
                     c->S, (unsigned)CMT_SS_DEFAULT_MAX_SNAPSHOT_CHUNKS,
                     (unsigned)index + 1u, len);
        c->fail = 1;
        return -1;
    }
    snprintf(p, sizeof(p), "%s/chunk.%u", c->dir, (unsigned)index);
    if (write_file(p, data, len) != 0) { c->fail = 1; return -1; }
    return 0;
}

static void rm_snapshot_dir(const char *d) {
    DIR *dh = opendir(d);
    if (dh) {
        struct dirent *e;
        while ((e = readdir(dh)) != NULL) {
            if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
                continue;
            char p[800];
            snprintf(p, sizeof(p), "%s/%s", d, e->d_name);
            (void)unlink(p);
        }
        closedir(dh);
    }
    (void)rmdir(d);
}

/* The production proper, on a connection whose read transaction the CALLER
 * opened (and pinned with a first read): it ends that transaction (COMMIT of
 * a read-only transaction) once the stream is encoded and never closes the
 * connection. A snapshot of S is a pure function of the state that
 * transaction sees, so the caller decides which state that is. */
int nodus_ss_produce_pinned(sqlite3 *db, const char *dir, uint64_t S,
                            size_t chunk_size, const nss_enc_params_t *params,
                            const nss_enc_host_t *host,
                            nodus_ss_snap_info_t *info) {
    if (!db || !dir || !params || chunk_size == 0) return -1;
    if (sqlite3_get_autocommit(db)) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "no open read transaction to produce "
                      "from (a snapshot is read inside ONE transaction)");
        return -1;
    }
    (void)nodus_fs_mkdir(dir);
    prod_ctx_t c;
    memset(&c, 0, sizeof(c));
    c.S = S;
    snprintf(c.dir, sizeof(c.dir), "%s/%" PRIu64, dir, S);
    rm_snapshot_dir(c.dir);                     /* an earlier unfinished try */
    if (nodus_fs_mkdir(c.dir) != 0) {
        sqlite3_exec(db, "COMMIT", NULL, NULL, NULL);
        return -1;
    }

    nss_chunker_t *ch = NULL;
    uint8_t *meta = NULL;
    size_t mlen = 0;
    int ret = -1;
    ch = nss_chunker_new(chunk_size, chunk_cb, &c);
    if (!ch) {
        sqlite3_exec(db, "COMMIT", NULL, NULL, NULL);
        goto out;
    }
    int er = nodus_ss_encode(db, params, host, nss_chunker_write, ch);
    sqlite3_exec(db, "COMMIT", NULL, NULL, NULL);
    if (er != 0 || c.fail || nss_chunker_finish(ch) != 0 || c.fail) goto out;
    if (nss_chunker_metadata(ch, &meta, &mlen) != 0) goto out;
    uint8_t hash[NSS_HASH_LEN];
    if (nss_chunker_snapshot_hash(ch, hash) != 0) goto out;

    size_t tot = 8 + 4 + 4 + NSS_HASH_LEN + mlen;
    uint8_t *m = malloc(tot);
    if (!m) goto out;
    be64w(m, S);
    be32w(m + 8, NSS_SNAPSHOT_FORMAT);
    be32w(m + 12, nss_chunker_count(ch));
    memcpy(m + 16, hash, NSS_HASH_LEN);
    memcpy(m + 16 + NSS_HASH_LEN, meta, mlen);
    char tmp[700], fin[700];
    snprintf(tmp, sizeof(tmp), "%s/meta.tmp", c.dir);
    snprintf(fin, sizeof(fin), "%s/meta", c.dir);
    int wr = write_file(tmp, m, tot) == 0 && rename(tmp, fin) == 0 ? 0 : -1;
    free(m);
    if (wr != 0) goto out;
    if (info) {
        info->S = S;
        info->format = NSS_SNAPSHOT_FORMAT;
        info->chunks = nss_chunker_count(ch);
        memcpy(info->hash, hash, NSS_HASH_LEN);
        info->metadata = meta;
        info->metadata_len = mlen;
        meta = NULL;
    }
    ret = 0;
out:
    free(meta);
    if (ch) nss_chunker_free(ch);
    if (ret != 0) {
        QGP_LOG_ERROR(LOG_TAG, "snapshot %" PRIu64 " not produced", S);
        rm_snapshot_dir(c.dir);
    }
    return ret;
}

int nodus_ss_produce(const char *db_path, const char *dir, uint64_t S,
                     size_t chunk_size, const nss_enc_params_t *params,
                     const nss_enc_host_t *host, nodus_ss_snap_info_t *info) {
    if (!db_path || !dir || !params || chunk_size == 0) return -1;
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(db_path, &db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        QGP_LOG_ERROR(LOG_TAG, "snapshot %" PRIu64 " not produced", S);
        return -1;
    }
    sqlite3_busy_timeout(db, 5000);
    int ret = -1;
    if (sqlite3_exec(db, "BEGIN", NULL, NULL, NULL) == SQLITE_OK)
        ret = nodus_ss_produce_pinned(db, dir, S, chunk_size, params, host,
                                      info);
    sqlite3_close(db);
    return ret;
}

static int read_all(const char *path, uint8_t **d, size_t *n) {
    FILE *f = fopen(path, "rb");
    if (!f) return errno == ENOENT ? 1 : -1;
    struct stat st;
    if (fstat(fileno(f), &st) != 0 || st.st_size < 0) { fclose(f); return -1; }
    uint8_t *b = malloc((size_t)st.st_size ? (size_t)st.st_size : 1);
    if (!b || fread(b, 1, (size_t)st.st_size, f) != (size_t)st.st_size) {
        free(b); fclose(f); return -1;
    }
    fclose(f);
    *d = b; *n = (size_t)st.st_size;
    return 0;
}

static int cmp_desc(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? 1 : x > y ? -1 : 0;
}

/* the heights of every directory under `dir`; finished = has a meta file */
static size_t scan(const char *dir, uint64_t *out, size_t cap, int finished) {
    DIR *dh = opendir(dir);
    size_t n = 0;
    if (!dh) return 0;
    struct dirent *e;
    while ((e = readdir(dh)) != NULL && n < cap) {
        char *end = NULL;
        unsigned long long v = strtoull(e->d_name, &end, 10);
        if (e->d_name[0] < '0' || e->d_name[0] > '9' || *end) continue;
        char p[800];
        snprintf(p, sizeof(p), "%s/%s/meta", dir, e->d_name);
        int has = access(p, F_OK) == 0;
        if (finished == has || finished < 0) out[n++] = v;
    }
    closedir(dh);
    qsort(out, n, sizeof(*out), cmp_desc);
    return n;
}

int nodus_ss_list(const char *dir, nodus_ss_snap_info_t *out, size_t max) {
    uint64_t hs[256];
    size_t n = scan(dir, hs, 256, 1), k = 0;
    for (size_t i = 0; i < n && k < max; i++) {
        char p[800];
        uint8_t *m = NULL;
        size_t ml = 0;
        snprintf(p, sizeof(p), "%s/%" PRIu64 "/meta", dir, hs[i]);
        if (read_all(p, &m, &ml) != 0) continue;
        if (ml < 16 + NSS_HASH_LEN + 4) { free(m); continue; }
        nodus_ss_snap_info_t *o = &out[k];
        memset(o, 0, sizeof(*o));
        o->S = hs[i];
        o->format = ((uint32_t)m[8] << 24) | ((uint32_t)m[9] << 16) |
                    ((uint32_t)m[10] << 8) | m[11];
        o->chunks = ((uint32_t)m[12] << 24) | ((uint32_t)m[13] << 16) |
                    ((uint32_t)m[14] << 8) | m[15];
        memcpy(o->hash, m + 16, NSS_HASH_LEN);
        o->metadata_len = ml - 16 - NSS_HASH_LEN;
        o->metadata = malloc(o->metadata_len);
        if (!o->metadata) { free(m); return -1; }
        memcpy(o->metadata, m + 16 + NSS_HASH_LEN, o->metadata_len);
        free(m);
        k++;
    }
    return (int)k;
}

int nodus_ss_load_chunk(const char *dir, uint64_t S, uint32_t index,
                        uint8_t **data, size_t *len) {
    char p[800];
    snprintf(p, sizeof(p), "%s/%" PRIu64 "/meta", dir, S);
    if (access(p, F_OK) != 0) return 1;        /* unfinished or absent */
    snprintf(p, sizeof(p), "%s/%" PRIu64 "/chunk.%u", dir, S,
             (unsigned)index);
    return read_all(p, data, len);
}

int nodus_ss_prune(const char *dir, size_t keep) {
    uint64_t hs[256];
    size_t n = scan(dir, hs, 256, -1);
    size_t kept = 0;
    for (size_t i = 0; i < n; i++) {
        char p[800];
        snprintf(p, sizeof(p), "%s/%" PRIu64 "/meta", dir, hs[i]);
        int fin = access(p, F_OK) == 0;
        snprintf(p, sizeof(p), "%s/%" PRIu64, dir, hs[i]);
        if (fin && kept < keep) { kept++; continue; }
        rm_snapshot_dir(p);
    }
    return 0;
}
