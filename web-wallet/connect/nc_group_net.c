/*
 * Nodus Connect — the own group day bucket: read, unite, store
 * (nc_group_net.h).
 */
#include "nc_group_net.h"

#include <stdlib.h>
#include <string.h>

typedef struct {
    const uint8_t *p[NC_GROUP_BUCKET_ITEMS_MAX];
    size_t         len[NC_GROUP_BUCKET_ITEMS_MAX];
    uint8_t        id[NC_GROUP_BUCKET_ITEMS_MAX][NC_GROUP_MSG_ID_LEN];
    size_t         n;
} items_t;

static bool has_id(const items_t *l, const uint8_t id[NC_GROUP_MSG_ID_LEN]) {
    for (size_t i = 0; i < l->n; i++)
        if (memcmp(l->id[i], id, NC_GROUP_MSG_ID_LEN) == 0) return true;
    return false;
}

static void item_add(items_t *l, const uint8_t *p, size_t len,
                     const uint8_t id[NC_GROUP_MSG_ID_LEN]) {
    l->p[l->n] = p;
    l->len[l->n] = len;
    memcpy(l->id[l->n], id, NC_GROUP_MSG_ID_LEN);
    l->n++;
}

/* One pass: read the own entry, unite, store. `beaten` != 0: the pass after a
 * STALE; the entry read must be the version that beat the store numbered
 * `beaten`, never an older one. */
static int add_once(const nc_ctx_t *ctx, const nc_addr_t *addr,
                    const uint8_t gid[NC_GROUP_ID_LEN], uint32_t v, uint32_t day,
                    const items_t *page, uint64_t beaten, nc_bucket_result_t *res) {
    const uint8_t *own = ctx->keys->id.node_id.bytes;
    int rc = NC_OK;
    nc_group_msg_t *base = NULL;
    size_t bn = 0, added = 0;
    uint8_t *bucket = NULL;
    size_t bl = 0;
    uint64_t base_seq = 0, end = ctx->now + NC_GROUP_BUCKET_TTL;
    items_t *all = calloc(1, sizeof(*all));
    if (!all) return NC_ERR_INTERNAL;

    nc_read_t raw;
    nc_read_one(ctx, addr, &raw);
    res->outcome = raw.outcome;
    res->why = raw.why;
    if (raw.outcome == NC_UNREADABLE) { res->status = NC_BUCKET_WAIT; goto done; }
    if (raw.outcome == NC_FOUND && raw.value) {
        base_seq = raw.value->seq;
        /* a replacement never ends before the version it replaces (4.7) */
        if (raw.value->end == 0 || raw.value->end > end) end = raw.value->end;
        int d = nc_group_bucket_decode(raw.value->data, raw.value->data_len, gid, v, day,
                                       &base, &bn);
        if (d == NC_GROUP_FAULT) { rc = NC_ERR_INTERNAL; goto done; }
        if (d != NC_GROUP_OK || (bn > 0 && memcmp(base[0].sender_fp, own, NC_GROUP_FP_LEN) != 0)) {
            res->status = NC_BUCKET_REFUSED;
            goto done;
        }
    }

    if (beaten != 0 && base_seq < beaten) { res->status = NC_BUCKET_FAILED; goto done; }

    /* the union: the entry's items, then this device's new ones */
    for (size_t i = 0; i < bn && all->n < NC_GROUP_BUCKET_ITEMS_MAX; i++)
        item_add(all, base[i].h, base[i].item_len, base[i].message_id);
    for (size_t j = 0; j < page->n; j++) {
        if (has_id(all, page->id[j])) continue;
        if (all->n == NC_GROUP_BUCKET_ITEMS_MAX) { res->status = NC_BUCKET_FULL; goto done; }
        item_add(all, page->p[j], page->len[j], page->id[j]);
        added++;
    }
    if (added == 0) {
        res->status = NC_BUCKET_UNCHANGED;
    } else {
        int e = nc_group_bucket_encode(all->p, all->len, all->n, &bucket, &bl);
        if (e == NC_GROUP_FAULT) { rc = NC_ERR_INTERNAL; goto done; }
        if (e != NC_GROUP_OK) { res->status = NC_BUCKET_FULL; goto done; }   /* over 1 MiB */
        int p = nc_put(ctx, addr, bucket, bl, end, base_seq, &res->put);
        if (p != 0 || res->put.outcome != NODUS_DPUT_STORED) {
            res->status = NC_BUCKET_FAILED;
            goto done;
        }
        res->status = NC_BUCKET_PUBLISHED;
    }
    res->count = all->n;
    memcpy(res->ids, all->id, all->n * NC_GROUP_MSG_ID_LEN);

done:
    free(bucket);                                  /* ciphertexts and signatures */
    free(base);                                    /* pointers into raw.value    */
    nc_read_clear(&raw);
    free(all);
    return rc;
}

int nc_group_bucket_add(const nc_ctx_t *ctx, const nc_addr_t *addr,
                        const uint8_t gid[NC_GROUP_ID_LEN], uint32_t v, uint32_t day,
                        const uint8_t *items, size_t items_len,
                        nc_bucket_result_t *res) {
    if (!res) return NC_ERR_ARG;
    memset(res, 0, sizeof(*res));
    if (!ctx || !ctx->keys || !addr || !gid || (!items && items_len > 0)) return NC_ERR_ARG;
    items_t *page = calloc(1, sizeof(*page));
    if (!page) return NC_ERR_INTERNAL;
    size_t seen = 0;
    for (size_t off = 0; off < items_len; seen++) {
        nc_group_msg_t m;
        if (seen == NC_GROUP_BUCKET_ITEMS_MAX ||
            nc_group_msg_parse(items + off, items_len - off, false, &m) != NC_GROUP_OK ||
            memcmp(m.group_id, gid, NC_GROUP_ID_LEN) != 0 || m.v != v || m.day != day ||
            memcmp(m.sender_fp, ctx->keys->id.node_id.bytes, NC_GROUP_FP_LEN) != 0) {
            free(page);
            return NC_ERR_ARG;
        }
        if (!has_id(page, m.message_id)) item_add(page, items + off, m.item_len, m.message_id);
        off += m.item_len;
    }
    int rc = add_once(ctx, addr, gid, v, day, page, 0, res);
    if (rc == NC_OK && res->status == NC_BUCKET_FAILED && res->put.rc == 0 &&
        res->put.outcome == NODUS_DPUT_STALE) {
        const nc_put_t first = res->put;
        memset(&res->put, 0, sizeof(res->put));
        rc = add_once(ctx, addr, gid, v, day, page, first.seq, res);
        if (res->put.seq == 0) res->put = first;     /* nothing was sent again */
        else res->put.retried = true;
    }
    free(page);
    return rc;
}
