/* Nodus Connect thin core — R3, the per-contact salt agreement: read, the
 * reconcile choice, and the gated publish (design rev 5 §1.4 R3, §4 D5,
 * §6.4 F5; thin-core decision S3/S5 and Q1; the format: docs/plans/approved/
 * 2026-12-23-contact-request-privacy.md sections 4.8 and 5.6).
 *
 * The body of a record is 3,248 bytes: the tag "NDS.CSAL.v3" and two HPKE
 * seals (nc_hpke.h) of the 32-byte salt, one for the writer and one for the
 * other party (the table is in nc_core.h). Each seal's `info` names the tag,
 * the writer, the other party and the party the seal is for, so a seal copied
 * out of the record of one pair into the record of another does not open
 * (the copy attack of plan 4.8). The writer is the record's checked writer;
 * the pair is the reader's own account and the contact. The record's own
 * signature covers label, writer and body, so the body carries no signature
 * and no fingerprint.
 *
 * The old packet (messenger/codec/salt_agreement_codec.c, versions 1 and 2:
 * its wrap has no associated data and does not name the pair) is not in this
 * unit's build; it stays unchanged for the old app. Here it is only
 * recognised, by its first two bytes and its data size, and never opened:
 * opening it would keep the copy attack alive for every old wrap.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "nc_core.h"
#include "nc_hpke.h"

#include "crypto/hash/qgp_sha3.h"
#include "crypto/utils/qgp_log.h"

#include <stdlib.h>
#include <string.h>

#define LOG_TAG "NC_SALT"

extern void qgp_secure_memzero(void *ptr, size_t len);

/* the native collection loop's bound ("Max 16 valid values") */
#define NC_SALT_MAX_VALID 16

/* The key of the pair is the OPEN key nc_addr_salt (plan 7.3, Errata: the
 * label is SHA3-512 of "<min fp>:<max fp>:salt_agreement", taken once from
 * the string). */

void nc_salt_read_clear(nc_salt_read_t *r) {
    if (!r) return;
    nc_read_clear(&r->read);
    qgp_secure_memzero(r->salt, sizeof(r->salt));
}

static bool all_zero(const uint8_t *s) {
    for (size_t i = 0; i < NC_SALT_LEN; i++) if (s[i]) return false;
    return true;
}

/* Errata E6: the first two bytes name version 1 or 2 and the body is at least
 * that version's data size (3,386 / 3,388). */
static bool is_old_packet(const uint8_t *d, size_t n) {
    if (n < 2 || d[0] != 0x00) return false;
    if (d[1] == 0x01) return n >= NC_SALT_OLD_DATA_V1;
    if (d[1] == 0x02) return n >= NC_SALT_OLD_DATA_V2;
    return false;
}

nc_salt_pkt_t nc_salt_packet_check(const nc_keys_t *keys, const nc_peer_t *peer,
                                   const nodus_key_t *writer,
                                   const uint8_t *data, size_t data_len,
                                   uint8_t salt_out[NC_SALT_LEN]) {
    memset(salt_out, 0, NC_SALT_LEN);
    if (!keys || !peer || !writer || !data) return NC_SALT_PKT_BAD_SIZE;
    if (is_old_packet(data, data_len)) return NC_SALT_PKT_OLD;
    if (data_len != NC_SALT_BODY_LEN ||
        memcmp(data, NC_HPKE_TAG_CSAL, NC_HPKE_TAG_BYTES) != 0)
        return NC_SALT_PKT_BAD_SIZE;

    nodus_key_t own, other_key;
    if (nc_fp_parse(keys->fp, &own) != 0 || nc_fp_parse(peer->fp, &other_key) != 0)
        return NC_SALT_PKT_LOCAL;
    bool by_own = memcmp(writer->bytes, own.bytes, NC_HPKE_FP_LEN) == 0;
    bool by_peer = memcmp(writer->bytes, other_key.bytes, NC_HPKE_FP_LEN) == 0;
    /* a writer that is neither of the two: not openable, before any
     * decapsulation */
    if (!by_own && !by_peer) return NC_SALT_PKT_REFUSED;

    const uint8_t *other = by_own ? other_key.bytes : own.bytes;
    uint8_t info[NC_HPKE_INFO_MAX];
    size_t info_len = nc_hpke_make_info(NC_HPKE_TAG_CSAL, writer->bytes, other, own.bytes, info);
    const uint8_t *seal = data + NC_HPKE_TAG_BYTES + (by_own ? 0 : NC_SALT_SEAL_LEN);
    nc_hpke_result_t r = nc_hpke_open(keys->mlkem_sk, seal, NC_SALT_SEAL_LEN, info, info_len,
                                      salt_out, NC_SALT_LEN);
    if (r == NC_HPKE_LOCAL) { qgp_secure_memzero(salt_out, NC_SALT_LEN); return NC_SALT_PKT_LOCAL; }
    if (r != NC_HPKE_OPENED || all_zero(salt_out)) {
        qgp_secure_memzero(salt_out, NC_SALT_LEN);
        return NC_SALT_PKT_REFUSED;
    }
    return NC_SALT_PKT_OK;
}

int nc_salt_read(const nc_ctx_t *ctx, const nc_peer_t *peer,
                 nc_salt_read_t *out) {
    if (!out) return NC_ERR_ARG;
    memset(out, 0, sizeof(*out));
    if (!ctx || !ctx->keys || !peer) return NC_ERR_ARG;
    const nc_keys_t *keys = ctx->keys;

    /* G10: only the two parties may write this key. Their two entries are
     * asked for by writer, in one frame; nothing else on the key is read. */
    nc_addr_t addrs[2];
    nc_read_t got[2];
    if (nc_addr_salt(keys->fp, peer->fp, keys->fp, &addrs[0]) != 0 ||
        nc_addr_salt(keys->fp, peer->fp, peer->fp, &addrs[1]) != 0)
        return NC_ERR_ARG;
    int rrc = nc_read_owner_many(ctx, addrs, 2, got);
    if (rrc != NC_OK) return rrc;
    if (got[0].outcome == NC_UNREADABLE || got[1].outcome == NC_UNREADABLE) {
        /* one of the two could not be read: never "no agreement" */
        out->read.outcome = NC_UNREADABLE;
        out->read.why = got[0].outcome == NC_UNREADABLE ? got[0].why : got[1].why;
        out->read.node_rc = got[0].outcome == NC_UNREADABLE ? got[0].node_rc
                                                            : got[1].node_rc;
        nc_read_clear(&got[0]);
        nc_read_clear(&got[1]);
        return NC_OK;
    }
    if (got[0].outcome == NC_EMPTY && got[1].outcome == NC_EMPTY) {
        out->read.outcome = NC_EMPTY;
        return NC_OK;
    }
    out->read.outcome = NC_FOUND;

    /* The native collection loop, salt_agreement_fetch_internal, with the
     * pair-bound seals. An empty body is a withdrawn entry and counts as
     * nothing. */
    uint8_t valid[NC_SALT_MAX_VALID][NC_SALT_LEN];
    size_t n_valid = 0;
    for (size_t i = 0; i < 2 && n_valid < NC_SALT_MAX_VALID; i++) {
        const nc_row_t *v = got[i].outcome == NC_FOUND ? got[i].value : NULL;
        if (!v || v->data_len == 0) continue;
        uint8_t salt[NC_SALT_LEN];
        /* the writer is the record's checked one, never read from the body */
        nc_salt_pkt_t pk = nc_salt_packet_check(keys, peer, &v->owner_fp, v->data,
                                                v->data_len, salt);
        switch (pk) {
        case NC_SALT_PKT_OK:
            out->authenticated++;
            memcpy(valid[n_valid++], salt, NC_SALT_LEN);
            break;
        case NC_SALT_PKT_OLD:   out->old_packets++; break;
        case NC_SALT_PKT_LOCAL: out->local_failure = true; break;
        default:                out->wrong_pair++; break;
        }
        qgp_secure_memzero(salt, sizeof(salt));
    }
    if (out->wrong_pair > 0)
        QGP_LOG_WARN(LOG_TAG, "%zu salt entr(y/ies) did not open for this pair, "
                     "dropped", out->wrong_pair);
    nc_read_clear(&got[0]);
    nc_read_clear(&got[1]);
    out->old_only = out->old_packets > 0 && n_valid == 0 && out->wrong_pair == 0 &&
                    !out->local_failure;

    if (n_valid == 0) return NC_OK;      /* `valid` was never written */

    /* Identical salts collapse; distinct salts: lowest SHA3-512 wins
     * (dht_salt_agreement.c :299-342, design §4 D5). */
    size_t winner = 0;
    uint8_t winner_hash[64];
    qgp_sha3_512(valid[0], NC_SALT_LEN, winner_hash);
    for (size_t i = 1; i < n_valid; i++) {
        uint8_t h[64];
        qgp_sha3_512(valid[i], NC_SALT_LEN, h);
        if (memcmp(h, winner_hash, 64) < 0) {
            winner = i;
            memcpy(winner_hash, h, 64);
        }
    }
    memcpy(out->salt, valid[winner], NC_SALT_LEN);
    out->found = true;
    qgp_secure_memzero(valid, sizeof(valid));
    return NC_OK;
}

nc_salt_choice_t nc_salt_choose(const uint8_t *local_or_null,
                                const uint8_t *dht_or_null,
                                uint8_t chosen[NC_SALT_LEN],
                                bool *republish_wanted) {
    if (republish_wanted) *republish_wanted = false;
    memset(chosen, 0, NC_SALT_LEN);
    /* salt_agreement_verify: an all-zero local salt counts as unset. */
    const uint8_t *local = (local_or_null && !all_zero(local_or_null))
                               ? local_or_null : NULL;
    const uint8_t *dht = dht_or_null;

    if (local && dht) {
        if (memcmp(local, dht, NC_SALT_LEN) == 0) {
            memcpy(chosen, local, NC_SALT_LEN);
            return NC_SALT_KEEP_LOCAL;
        }
        uint8_t hl[64], hd[64];
        qgp_sha3_512(local, NC_SALT_LEN, hl);
        qgp_sha3_512(dht, NC_SALT_LEN, hd);
        if (republish_wanted) *republish_wanted = true;
        if (memcmp(hl, hd, 64) <= 0) {
            memcpy(chosen, local, NC_SALT_LEN);
            return NC_SALT_KEEP_LOCAL;
        }
        memcpy(chosen, dht, NC_SALT_LEN);
        return NC_SALT_TAKE_DHT;
    }
    if (dht) {
        memcpy(chosen, dht, NC_SALT_LEN);
        return NC_SALT_TAKE_DHT;
    }
    if (local) {
        /* native: "Migration — publish local salt to DHT" */
        if (republish_wanted) *republish_wanted = true;
        memcpy(chosen, local, NC_SALT_LEN);
        return NC_SALT_KEEP_LOCAL;
    }
    return NC_SALT_NONE;
}

int nc_salt_build(const nc_keys_t *keys, const nc_peer_t *peer,
                  const uint8_t salt[NC_SALT_LEN],
                  uint8_t **out, size_t *out_len) {
    if (!keys || !peer || !salt || !out || !out_len) return NC_ERR_ARG;
    *out = NULL;
    *out_len = 0;
    nodus_key_t own, other;
    if (nc_fp_parse(keys->fp, &own) != 0 || nc_fp_parse(peer->fp, &other) != 0) return NC_ERR_ARG;
    /* without the contact's ML-KEM key nothing can be written for it */
    if (!peer->has_mlkem || all_zero(salt)) return NC_ERR_ARG;

    uint8_t *body = malloc(NC_SALT_BODY_LEN);
    if (!body) return NC_ERR_INTERNAL;
    memcpy(body, NC_HPKE_TAG_CSAL, NC_HPKE_TAG_BYTES);
    uint8_t info[NC_HPKE_INFO_MAX];
    /* the seal for the writer, then the seal for the other party */
    size_t il = nc_hpke_make_info(NC_HPKE_TAG_CSAL, own.bytes, other.bytes, own.bytes, info);
    int ok = nc_hpke_seal(keys->mlkem_pk, info, il, salt, NC_SALT_LEN, body + NC_HPKE_TAG_BYTES) == 0;
    il = nc_hpke_make_info(NC_HPKE_TAG_CSAL, own.bytes, other.bytes, other.bytes, info);
    ok = ok && nc_hpke_seal(peer->mlkem_pk, info, il, salt, NC_SALT_LEN,
                            body + NC_HPKE_TAG_BYTES + NC_SALT_SEAL_LEN) == 0;

    /* the reader's own steps on the bytes that would be published: the own
     * seal opens to the same salt */
    nc_peer_t *self = NULL;
    uint8_t back[NC_SALT_LEN];
    if (ok) {
        self = calloc(1, sizeof(*self));
        if (self) {
            memcpy(self->fp, peer->fp, sizeof(self->fp));
            ok = nc_salt_packet_check(keys, self, &own, body, NC_SALT_BODY_LEN, back) == NC_SALT_PKT_OK &&
                 memcmp(back, salt, NC_SALT_LEN) == 0;
        } else ok = 0;
    }
    qgp_secure_memzero(back, sizeof(back));
    free(self);
    if (!ok) {
        QGP_LOG_ERROR(LOG_TAG, "built salt record does not read back — not published");
        free(body);
        return NC_ERR_INTERNAL;
    }
    *out = body;
    *out_len = NC_SALT_BODY_LEN;
    return NC_OK;
}

void nc_salt_sync_clear(nc_salt_sync_t *s) {
    if (!s) return;
    nc_salt_read_clear(&s->read);
    qgp_secure_memzero(s->chosen, sizeof(s->chosen));
}

int nc_salt_sync(const nc_ctx_t *ctx, const nc_peer_t *peer,
                 const uint8_t *local_or_null, nc_salt_sync_t *res) {
    if (!res) return NC_ERR_ARG;
    memset(res, 0, sizeof(*res));
    res->choice = NC_SALT_NONE;
    if (!ctx || !ctx->keys || !peer) return NC_ERR_ARG;

    /* The base of any write is a read made in this same call. */
    int rc = nc_salt_read(ctx, peer, &res->read);
    if (rc != NC_OK) return rc;
    bool no_record = false;      /* treated like "nothing there" (plan 4.8) */
    if (res->read.read.outcome == NC_UNREADABLE || res->read.local_failure) {
        /* Could not read, or a local failure: no write (S3, S5). The caller
         * keeps its local salt and retries later. */
        res->status = NC_SALT_SYNC_WAIT;
        return NC_OK;
    }
    if (res->read.read.outcome == NC_FOUND && !res->read.found) {
        /* Entries exist but none opened. Only when every entry with a body is
         * an old packet and this device has a salt, the record counts as
         * absent and the own salt is written in the new format; any other
         * entry that does not open keeps the wait (plan 4.8, Errata E6). */
        bool local_set = local_or_null && !all_zero(local_or_null);
        if (!(res->read.old_only && local_set)) {
            res->status = NC_SALT_SYNC_WAIT;
            return NC_OK;
        }
        no_record = true;
    }

    const uint8_t *dht = (!no_record && res->read.found) ? res->read.salt : NULL;
    bool republish = false;
    res->choice = nc_salt_choose(local_or_null, dht, res->chosen, &republish);
    if (!republish) {
        res->status = NC_SALT_SYNC_NOTHING_TO_WRITE;
        return NC_OK;
    }
    if (!dht && !ctx->fresh) {
        /* EMPTY (not proof of absence, design §2.1) for a restored
         * identity: Q1 forbids creating the record. */
        res->status = NC_SALT_SYNC_WAIT;
        return NC_OK;
    }
    if (!peer->has_mlkem) {
        /* nothing can be written for a contact without an ML-KEM key */
        res->status = NC_SALT_SYNC_WAIT;
        return NC_OK;
    }

    /* Publish the winner, as salt_agreement_verify does on a mismatch and
     * on its migration path: the own entry of the OPEN key, ending 30 days
     * minus 1 hour from now (L9). */
    uint8_t *packet = NULL;
    size_t len = 0;
    rc = nc_salt_build(ctx->keys, peer, res->chosen, &packet, &len);
    if (rc != NC_OK) return rc;
    nc_addr_t addr;
    if (nc_addr_salt(ctx->keys->fp, peer->fp, NULL, &addr) != 0) {
        free(packet);
        return NC_ERR_ARG;
    }
    rc = nc_put_blind(ctx, &addr, packet, len, ctx->now + NC_LIFE_LIMIT_SEC,
                      &res->put);
    free(packet);
    if (rc == NC_ERR_CANCELLED) return rc;
    res->status = rc == 0 && res->put.outcome == NODUS_DPUT_STORED
                      ? NC_SALT_SYNC_PUBLISHED : NC_SALT_SYNC_FAILED;
    return NC_OK;
}
