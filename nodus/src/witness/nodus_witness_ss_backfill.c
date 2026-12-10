/**
 * @file nodus_witness_ss_backfill.c
 * @brief State sync SS-3 core - the backfill verifier. See the header for
 *        the governing records, the rules and the reasons.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "witness/nodus_witness_ss_backfill.h"

#include <stdlib.h>
#include <string.h>

#include "crypto/utils/qgp_log.h"

#include "dnac/cmt_light_verifier.h"
#include "dnac/cmt_merkle.h"
#include "dnac/cmt_validator_set.h"

#define LOG_TAG "WITNESS-SS-BF"

/* verify_one() results besides the NODUS_SS_BF_REASON_* codes. */
#define VERIFY_OK        0
#define VERIFY_FAULT   (-1)
#define VERIFY_SEGMENT (-2)

typedef struct {
    bool     usable;      /* false once rejected, exhausted or spent */
    uint64_t blocks;      /* light blocks received from this peer    */
    uint64_t requests;
} peer_state_t;

/* ══ the range ════════════════════════════════════════════════════════ */

int64_t nodus_ss_bf_low_height(int64_t initial_height, int64_t snapshot_height,
                               int64_t evidence_window_n)
{
    int64_t first = initial_height == 0 ? 1 : initial_height;

    if (first < 1 || snapshot_height < first || evidence_window_n < 0) {
        return -1;
    }
    /* S - N, computed so that it cannot go below the initial height: when
     * N >= S - first the clamp wins and no subtraction below it happens. */
    if (evidence_window_n >= snapshot_height - first) {
        return first;
    }
    return snapshot_height - evidence_window_n;
}

/* ══ one height ═══════════════════════════════════════════════════════ */

static bool bytes_eq(const uint8_t *a, size_t alen,
                     const uint8_t *b, size_t blen)
{
    return alen == blen && (alen == 0u || memcmp(a, b, alen) == 0);
}

/* ValidatorSet.Hash() with heap scratch. CMT_OK, CMT_REJECT, CMT_FAULT. */
static int vset_hash(const cmt_validator_set_t *vs,
                     uint8_t out[CMT_TMHASH_SIZE])
{
    size_t             cap;
    uint8_t           *scratch;
    cmt_merkle_item_t *items;
    int                rc;

    if (vs->validators_len > (size_t)CMT_VALSET_MAX) {
        return CMT_REJECT;
    }
    cap     = vs->validators_len * (size_t)CMT_VALIDATOR_BYTES_MAX;
    scratch = (uint8_t *)malloc(cap != 0u ? cap : 1u);
    items   = (cmt_merkle_item_t *)malloc(
                  (vs->validators_len != 0u ? vs->validators_len : 1u) *
                  sizeof(*items));
    if (scratch == NULL || items == NULL) {
        free(scratch);
        free(items);
        return CMT_FAULT;
    }
    rc = cmt_validator_set_hash(vs, scratch, cap, items,
                                vs->validators_len, out);
    free(scratch);
    free(items);
    return rc;
}

/* The rules of the header file for ONE block against the verified header
 * above it. `hhash` receives hash(header h). Returns VERIFY_OK, a
 * NODUS_SS_BF_REASON_*, VERIFY_FAULT or VERIFY_SEGMENT. */
static int verify_one(const nodus_ss_bf_config_t *cfg,
                      const nodus_ss_bf_host_t *host,
                      const cmt_light_block_buf_t *b, int64_t h,
                      const cmt_header_t *next, uint8_t hhash[CMT_TMHASH_SIZE])
{
    const cmt_light_block_t *lb = &b->lb;
    const cmt_header_t      *hdr;
    const cmt_commit_t      *commit;
    const cmt_validator_set_t *set;
    uint8_t                  digest[CMT_TMHASH_SIZE];
    int                      rc;

    if (lb->signed_header == NULL || lb->signed_header->header == NULL ||
        lb->signed_header->commit == NULL || lb->validator_set == NULL) {
        return NODUS_SS_BF_REASON_BAD_SHAPE;
    }
    hdr    = lb->signed_header->header;
    commit = lb->signed_header->commit;
    set    = lb->validator_set;
    if (hdr->height != h || commit->height != h) {
        return NODUS_SS_BF_REASON_BAD_SHAPE;
    }

    /* header h: hash(header h) = header(h+1).LastBlockID.Hash */
    rc = cmt_header_hash(hdr, hhash);
    if (rc == CMT_FAULT) {
        return VERIFY_FAULT;
    }
    if (rc != CMT_OK ||
        !bytes_eq(next->last_block_id.hash, next->last_block_id.hash_len,
                  hhash, CMT_TMHASH_SIZE)) {
        return NODUS_SS_BF_REASON_BAD_HEADER;
    }

    /* commit h: hash(commit h) = header(h+1).LastCommitHash, and the
     * BlockID the hash does not cover (header file). */
    rc = cmt_commit_hash(commit, digest);
    if (rc == CMT_FAULT) {
        return VERIFY_FAULT;
    }
    if (rc != CMT_OK ||
        !bytes_eq(next->last_commit_hash, next->last_commit_hash_len,
                  digest, CMT_TMHASH_SIZE) ||
        !cmt_block_id_equals(&commit->block_id, &next->last_block_id)) {
        return NODUS_SS_BF_REASON_BAD_COMMIT;
    }

    /* set h: hash(set h) = header(h).ValidatorsHash */
    rc = vset_hash(set, digest);
    if (rc == CMT_FAULT) {
        return VERIFY_FAULT;
    }
    if (rc != CMT_OK ||
        !bytes_eq(hdr->validators_hash, hdr->validators_hash_len,
                  digest, CMT_TMHASH_SIZE)) {
        return NODUS_SS_BF_REASON_BAD_SET;
    }

    /* G1 - the structure no hash above covers: chain id, protocol, the
     * header and commit basics, the commit's block id = this header, and
     * a set whose addresses derive from its keys and whose proposer is a
     * member (ValidatorSet.ValidateBasic). */
    rc = cmt_signed_header_validate_basic(lb->signed_header, cfg->chain_id,
                                          cfg->chain_id_len,
                                          cfg->block_protocol);
    if (rc == CMT_FAULT) {
        return VERIFY_FAULT;
    }
    if (rc != CMT_OK) {
        return NODUS_SS_BF_REASON_BAD_SHAPE;
    }
    rc = cmt_validator_set_validate_basic(set);
    if (rc == CMT_FAULT) {
        return VERIFY_FAULT;
    }
    if (rc != CMT_OK) {
        return NODUS_SS_BF_REASON_BAD_SET;
    }

    /* AD-9: a published segment's rooted id must be this header's hash. */
    if (host->rooted_block_id != NULL) {
        bool    found = false;
        uint8_t rooted[CMT_TMHASH_SIZE];

        if (host->rooted_block_id(host->ctx, h, rooted, &found) != CMT_OK) {
            return VERIFY_FAULT;
        }
        if (found && memcmp(rooted, hhash, CMT_TMHASH_SIZE) != 0) {
            return VERIFY_SEGMENT;
        }
    }
    return VERIFY_OK;
}

/* ══ the walk ═════════════════════════════════════════════════════════ */

static void reject(const nodus_ss_bf_host_t *host, peer_state_t *ps,
                   size_t peer, int reason, int64_t height,
                   nodus_ss_bf_result_t *res)
{
    ps[peer].usable = false;
    res->peers_rejected++;
    QGP_LOG_WARN(LOG_TAG, "peer %zu rejected at height %lld (reason %d)",
                 peer, (long long)height, reason);
    host->reject_peer(host->ctx, peer, reason, height);
}

static bool advertised_covers(const nodus_ss_bf_host_t *host, size_t peer,
                              int64_t h, bool *has_advert)
{
    int64_t lo = 0, hi = 0;

    *has_advert = false;
    if (host->peer_range == NULL ||
        host->peer_range(host->ctx, peer, &lo, &hi) != CMT_OK) {
        return false;
    }
    *has_advert = true;
    return lo <= h && h <= hi;
}

/* The first peer, in index order, that may be asked for height `h`. */
static bool pick_peer(const nodus_ss_bf_config_t *cfg,
                      const nodus_ss_bf_host_t *host, peer_state_t *ps,
                      int64_t h, size_t *out)
{
    size_t i;

    for (i = 0; i < host->peer_count; i++) {
        bool has_advert;

        if (!ps[i].usable) {
            continue;
        }
        if (ps[i].requests >= cfg->limits.per_peer_max_requests ||
            ps[i].blocks   >= cfg->limits.per_peer_max_blocks) {
            ps[i].usable = false;            /* spent, not misbehaving */
            continue;
        }
        if (host->peer_range != NULL) {
            bool covers = advertised_covers(host, i, h, &has_advert);

            if (has_advert && !covers) {
                continue;                    /* may serve a lower height */
            }
        }
        *out = i;
        return true;
    }
    return false;
}

static uint64_t u64_min(uint64_t a, uint64_t b)
{
    return a < b ? a : b;
}

int nodus_ss_bf_run(const nodus_ss_bf_config_t *cfg,
                    const nodus_ss_bf_host_t *host,
                    const cmt_header_t *anchor, int64_t low,
                    nodus_ss_bf_result_t *res)
{
    cmt_light_block_buf_t **bufs  = NULL;
    peer_state_t           *ps    = NULL;
    cmt_header_t           *next  = NULL;
    size_t                  cap, i;
    int64_t                 h, snapshot;
    int                     ret   = CMT_FAULT;

    if (cfg == NULL || host == NULL || anchor == NULL || res == NULL) {
        return CMT_FAULT;
    }
    memset(res, 0, sizeof(*res));
    res->low = low;
    res->code = NODUS_SS_BF_ERR_CONFIG;
    if (host->fetch == NULL || host->reject_peer == NULL ||
        host->emit_row == NULL) {
        return CMT_FAULT;
    }
    if (cfg->chain_id == NULL || cfg->chain_id_len == 0u ||
        cfg->block_protocol == 0u || host->peer_count == 0u ||
        cfg->limits.window == 0u || cfg->limits.per_peer_max_blocks == 0u ||
        cfg->limits.per_peer_max_requests == 0u ||
        cfg->limits.total_max_blocks == 0u ||
        cfg->limits.total_max_requests == 0u ||
        anchor->height < 2 || low < 1 || low > anchor->height - 1) {
        return CMT_REJECT;
    }
    snapshot = anchor->height - 1;

    cap = cfg->limits.window;       /* the host's M: one buffer per height */
    bufs = (cmt_light_block_buf_t **)calloc(cap, sizeof(*bufs));
    ps   = (peer_state_t *)calloc(host->peer_count, sizeof(*ps));
    next = (cmt_header_t *)malloc(sizeof(*next));
    if (bufs == NULL || ps == NULL || next == NULL) {
        goto out;
    }
    for (i = 0; i < cap; i++) {
        bufs[i] = cmt_light_block_buf_new();
        if (bufs[i] == NULL) {
            goto out;
        }
    }
    for (i = 0; i < host->peer_count; i++) {
        ps[i].usable = true;
    }
    *next = *anchor;
    h     = snapshot;

    while (h >= low) {
        size_t   peer, n = 0, k;
        bool     more = false, has_advert;
        int64_t  from, cur;
        uint64_t want;
        int      rc;
        bool     bad = false;

        if (res->requests >= cfg->limits.total_max_requests ||
            res->blocks_received >= cfg->limits.total_max_blocks) {
            res->code        = NODUS_SS_BF_ERR_BOUND;
            res->next_height = h;
            ret = CMT_REJECT;
            goto out;
        }
        if (!pick_peer(cfg, host, ps, h, &peer)) {
            res->code        = NODUS_SS_BF_ERR_NO_PEERS;
            res->next_height = h;
            ret = CMT_REJECT;
            goto out;
        }
        want = (uint64_t)(h - low + 1);
        want = u64_min(want, (uint64_t)cap);
        want = u64_min(want, cfg->limits.per_peer_max_blocks - ps[peer].blocks);
        want = u64_min(want, cfg->limits.total_max_blocks - res->blocks_received);
        from = h - (int64_t)want + 1;

        res->requests++;
        ps[peer].requests++;
        rc = host->fetch(host->ctx, peer, from, h, (size_t)want, bufs, cap,
                         &n, &more);
        if (rc == CMT_FAULT) {
            goto out;
        }
        if (rc != CMT_OK) {
            ps[peer].usable = false;         /* no answer: not asked again */
            continue;
        }
        (void)more;

        /* The AD-5 response rules: at most the count, every height in the
         * range, strictly ascending. Anything else rejects the peer. */
        if (n > (size_t)want || n > cap) {
            reject(host, ps, peer, NODUS_SS_BF_REASON_BAD_ANSWER, h, res);
            continue;
        }
        res->blocks_received += n;
        ps[peer].blocks      += n;
        for (k = 0; k < n && !bad; k++) {
            const cmt_light_block_t *lb = &bufs[k]->lb;
            int64_t hk;

            if (lb->signed_header == NULL || lb->signed_header->header == NULL) {
                reject(host, ps, peer, NODUS_SS_BF_REASON_BAD_SHAPE, h, res);
                bad = true;
                break;
            }
            hk = lb->signed_header->header->height;
            if (hk < from || hk > h ||
                (k > 0 &&
                 hk <= bufs[k - 1]->lb.signed_header->header->height)) {
                reject(host, ps, peer, NODUS_SS_BF_REASON_BAD_ANSWER, h, res);
                bad = true;
            }
        }
        if (bad) {
            continue;
        }

        /* Top down over the contiguous run the peer delivered. */
        cur = h;
        while (cur >= from) {
            uint8_t          hhash[CMT_TMHASH_SIZE];
            nodus_ss_bf_row_t row;
            const cmt_light_block_t *lb;
            int              v;

            if (n == 0u ||
                bufs[n - 1]->lb.signed_header->header->height != cur) {
                bool covers = advertised_covers(host, peer, cur, &has_advert);

                if (has_advert && covers) {
                    reject(host, ps, peer, NODUS_SS_BF_REASON_NOT_HELD, cur,
                           res);
                } else {
                    ps[peer].usable = false;     /* holds nothing more */
                }
                break;
            }
            lb = &bufs[n - 1]->lb;
            v  = verify_one(cfg, host, bufs[n - 1], cur, next, hhash);
            if (v == VERIFY_FAULT) {
                goto out;
            }
            if (v == VERIFY_SEGMENT) {
                res->code          = NODUS_SS_BF_ERR_SEGMENT_MISMATCH;
                res->failed_height = cur;
                res->next_height   = cur;
                QGP_LOG_ERROR(LOG_TAG, "%s", "the header chain disagrees with "
                              "a rooted segment id");
                ret = CMT_REJECT;
                goto out;
            }
            if (v != VERIFY_OK) {
                reject(host, ps, peer, v, cur, res);
                break;
            }
            memset(&row, 0, sizeof(row));
            row.height             = cur;
            row.header             = lb->signed_header->header;
            row.commit             = lb->signed_header->commit;
            row.set                = lb->validator_set;
            memcpy(row.block_hash, hhash, CMT_TMHASH_SIZE);
            row.peer               = peer;
            row.priorities_unbound = true;
            if (host->emit_row(host->ctx, &row) != CMT_OK) {
                goto out;
            }
            *next = *lb->signed_header->header;
            n--;
            cur--;
        }
        h = cur;
    }

    res->code        = NODUS_SS_BF_OK;
    res->next_height = low - 1;
    ret = CMT_OK;

out:
    if (bufs != NULL) {
        for (i = 0; i < cap; i++) {
            cmt_light_block_buf_free(bufs[i]);
        }
    }
    free(bufs);
    free(ps);
    free(next);
    return ret;
}
