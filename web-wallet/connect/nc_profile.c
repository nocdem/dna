/* Nodus Connect thin core — R1, the own profile (Anchor record, the OWNED
 * record nc_addr_profile of the new DHT), design rev 5 §1.4 R1. The key is
 * bound to the owner (plan 4.7), so nobody can hold a profile address
 * another identity wrote to: the old "profile address taken" state does not
 * exist any more.
 *
 * The record bytes come from messenger/dht/client/dna_profile.c compiled
 * as-is (dna_identity_to_json / _unsigned / _from_json). The signature is
 * over json-c's re-serialisation, so the json-c version matters (design
 * §1.2) — see the NC-2 report.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "nc_core.h"
#include "nc_memory.h"

#include "crypto/hash/qgp_sha3.h"
#include "crypto/utils/qgp_log.h"
#include "crypto/nodus_identity.h"

#include <json-c/json.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LOG_TAG "NC_PROFILE"

static void mark_bad_record(nc_read_t *raw) {
    nc_read_clear(raw);
    raw->outcome = NC_UNREADABLE;
    raw->why = NC_WHY_BAD_RECORD;
}

void nc_profile_read(const nc_ctx_t *ctx, const char *fp, nc_read_t *raw,
                     dna_unified_identity_t **identity_out,
                     nc_peer_t *peer_out) {
    if (identity_out) *identity_out = NULL;
    nc_addr_t addr;
    if (!raw) return;
    if (!fp || nc_addr_profile(fp, &addr) != 0) {
        memset(raw, 0, sizeof(*raw));
        raw->outcome = NC_UNREADABLE;
        raw->why = NC_WHY_BAD_RECORD;
        return;
    }
    nc_read_one(ctx, &addr, raw);
    if (raw->outcome != NC_FOUND) return;
    /* The own profile older than the one this device has seen or signed is
     * not shown and not a base (4.10, item 2). */
    if (ctx->keys && strcmp(fp, ctx->keys->fp) == 0 && ctx->profile_floor != 0 &&
        raw->value->seq < ctx->profile_floor) {
        nc_read_clear(raw);
        raw->outcome = NC_UNREADABLE;
        raw->why = NC_WHY_STALE_COPY;
        QGP_LOG_INFO(LOG_TAG, "own profile read is older than the one this "
                     "device has seen — not used");
        return;
    }
    int rc = nc_profile_check(fp, raw->value->data, raw->value->data_len,
                              identity_out, peer_out);
    if (rc != 0) mark_bad_record(raw);
    /* out of memory here is not a statement about the record: the caller keeps
     * a copy it checked earlier (messages.js ensureProfile) */
    if (rc == NC_ERR_INTERNAL) raw->why = NC_WHY_LOCAL;
}

const nc_peer_t *nc_peers_find(const nc_peers_t *m, const char *fp) {
    if (!fp) return NULL;
    for (int i = 0; i < m->n; i++)
        if (strcmp(m->p[i].fp, fp) == 0) return &m->p[i];
    return NULL;
}

void nc_peers_store(nc_peers_t *m, const nc_peer_t *p) {
    for (int i = 0; i < m->n; i++)
        if (strcmp(m->p[i].fp, p->fp) == 0) { m->p[i] = *p; return; }
    if (m->n < NC_PEERS_MAX) { m->p[m->n++] = *p; return; }
    m->p[m->next] = *p;                      /* oldest place, round robin  */
    m->next = (m->next + 1) % NC_PEERS_MAX;
}

int nc_profile_check(const char *fp, const uint8_t *data, size_t len,
                     dna_unified_identity_t **identity_out,
                     nc_peer_t *peer_out) {
    if (identity_out) *identity_out = NULL;
    nodus_key_t owner;
    if (!fp || nc_fp_parse(fp, &owner) != 0 || !data || len == 0) return -1;

    /* The frozen app's record checks, keyserver_lookup.c:95-150. A "no" of the
     * decoder or of a check is one about the record only if no memory was lost
     * meanwhile (nc_memory.h). */
    const unsigned long since = nc_memory_failures();
    char *json = malloc(len + 1);
    if (!json) return NC_ERR_INTERNAL;
    memcpy(json, data, len);
    json[len] = '\0';

    dna_unified_identity_t *id = NULL;
    int ok = dna_identity_from_json(json, &id) == 0 && id;
    free(json);
    if (ok) {
        char *unsigned_json = dna_identity_to_json_unsigned(id);
        if (!unsigned_json) {              /* out of memory */
            dna_identity_free(id);
            return NC_ERR_INTERNAL;
        }
        ok = qgp_dsa87_verify(id->signature, sizeof(id->signature),
                              (const uint8_t *)unsigned_json,
                              strlen(unsigned_json),
                              id->dilithium_pubkey) == 0;
        free(unsigned_json);
    }
    if (ok) {
        char computed[NC_FP_HEX_LEN + 1];
        ok = qgp_sha3_512_fingerprint(id->dilithium_pubkey,
                                      sizeof(id->dilithium_pubkey),
                                      computed) == 0 &&
             strcmp(computed, fp) == 0;
    }
    if (!ok) {
        dna_identity_free(id);
        if (nc_memory_failures() != since) return NC_ERR_INTERNAL;
        QGP_LOG_WARN(LOG_TAG, "profile %.16s... failed the record checks", fp);
        return -1;
    }
    if (peer_out) {
        memset(peer_out, 0, sizeof(*peer_out));
        memcpy(peer_out->fp, fp, NC_FP_HEX_LEN);
        memcpy(peer_out->dsa_pk, id->dilithium_pubkey, sizeof(peer_out->dsa_pk));
        /* id->kyber_pubkey (a record written by an older version may carry a
         * round-3 key there) is checked as part of the signed record and never
         * used: Nodus Connect has no round-3 path. */
        if (id->has_mlkem_pubkey) {
            memcpy(peer_out->mlkem_pk, id->mlkem_pubkey,
                   sizeof(peer_out->mlkem_pk));
            peer_out->has_mlkem = true;
        }
    }
    if (identity_out) *identity_out = id;
    else dna_identity_free(id);
    return 0;
}

/* ── the edit ─────────────────────────────────────────────────────── */

typedef struct {
    const char *name;
    size_t      offset;
    size_t      size;
} field_t;

#define F(member) { #member, offsetof(dna_unified_identity_t, member), \
                    sizeof(((dna_unified_identity_t *)0)->member) }
static const field_t TOP_FIELDS[] = {
    F(bio), F(location), F(website), F(avatar_base64),
};
#undef F
#define W(member) { #member, offsetof(dna_unified_identity_t, wallets) + \
                    offsetof(dna_wallets_t, member), \
                    sizeof(((dna_wallets_t *)0)->member) }
static const field_t WALLET_FIELDS[] = {
    W(backbone), W(eth), W(sol), W(trx), W(bsc),
};
#undef W
#define S(member) { #member, offsetof(dna_unified_identity_t, socials) + \
                    offsetof(dna_socials_t, member), \
                    sizeof(((dna_socials_t *)0)->member) }
static const field_t SOCIAL_FIELDS[] = {
    S(telegram), S(x), S(github), S(facebook), S(instagram), S(linkedin),
    S(google),
};
#undef S

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

static const field_t *find_field(const field_t *list, size_t n,
                                 const char *name) {
    for (size_t i = 0; i < n; i++)
        if (strcmp(list[i].name, name) == 0) return &list[i];
    return NULL;
}

/* Validate (apply == false) or apply (apply == true) one object level. */
static int patch_level(json_object *obj, const field_t *list, size_t n,
                       dna_unified_identity_t *id, bool apply) {
    json_object_object_foreach(obj, k, v) {
        const field_t *f = find_field(list, n, k);
        if (!f || !json_object_is_type(v, json_type_string)) return -1;
        const char *s = json_object_get_string(v);
        size_t len = (size_t)json_object_get_string_len(v);
        if (!s || len >= f->size || memchr(s, '\0', len)) return -1;
        if (apply) {
            char *dst = (char *)id + f->offset;
            memset(dst, 0, f->size);
            memcpy(dst, s, len);
        }
    }
    return 0;
}

static int patch_apply(json_object *patch, dna_unified_identity_t *id,
                       bool apply) {
    json_object_object_foreach(patch, k, v) {
        if (strcmp(k, "wallets") == 0 || strcmp(k, "socials") == 0) {
            if (!json_object_is_type(v, json_type_object)) return -1;
            bool w = k[0] == 'w';
            if (patch_level(v, w ? WALLET_FIELDS : SOCIAL_FIELDS,
                            w ? COUNT(WALLET_FIELDS) : COUNT(SOCIAL_FIELDS),
                            id, apply) != 0)
                return -1;
            continue;
        }
        const field_t *f = find_field(TOP_FIELDS, COUNT(TOP_FIELDS), k);
        if (!f || !json_object_is_type(v, json_type_string)) return -1;
        const char *s = json_object_get_string(v);
        size_t len = (size_t)json_object_get_string_len(v);
        if (!s || len >= f->size || memchr(s, '\0', len)) return -1;
        if (apply) {
            char *dst = (char *)id + f->offset;
            memset(dst, 0, f->size);
            memcpy(dst, s, len);
        }
    }
    return 0;
}

int nc_profile_publish(const nc_ctx_t *ctx, const char *patch_json,
                       nc_profile_result_t *res) {
    if (!res) return NC_ERR_ARG;
    memset(res, 0, sizeof(*res));
    if (!ctx || !ctx->keys || !patch_json || ctx->now == 0) return NC_ERR_ARG;

    json_object *patch = json_tokener_parse(patch_json);
    if (!patch || !json_object_is_type(patch, json_type_object) ||
        patch_apply(patch, NULL, false) != 0) {
        if (patch) json_object_put(patch);
        res->status = NC_PROFILE_BAD_PATCH;
        return NC_OK;
    }

    const nc_keys_t *keys = ctx->keys;
    nc_addr_t addr;
    if (nc_addr_profile(keys->fp, &addr) != 0) {
        json_object_put(patch);
        return NC_ERR_ARG;
    }

    /* The base of every write is a FOUND read made in this same call —
     * never a cached copy (design §6.4 F4). On STALE the whole flow runs once
     * more from the read: the change is applied to the newer version and
     * signed above its number (plan 4.10, PROPOSAL); the number in the STALE
     * answer is never used. */
    for (int attempt = 0; attempt < 2; attempt++) {
        dna_unified_identity_t *id = NULL;
        uint64_t base_seq = 0, base_end = 0;
        nc_read_clear(&res->read);
        nc_profile_read(ctx, keys->fp, &res->read, &id, NULL);
        res->created = false;
        res->read_seq = 0;

        if (res->read.outcome == NC_EMPTY && ctx->fresh) {
            /* First-time record, keyserver_profiles.c:43-75 without a name. */
            id = dna_identity_create();
            if (!id) { json_object_put(patch); return NC_ERR_INTERNAL; }
            memcpy(id->fingerprint, keys->fp, NC_FP_HEX_LEN);
            memcpy(id->dilithium_pubkey, keys->id.pk.bytes,
                   sizeof(id->dilithium_pubkey));
            res->created = true;
        } else if (res->read.outcome != NC_FOUND) {
            /* EMPTY for a restored identity, or UNREADABLE: no write (Q1, S3). */
            nc_read_clear(&res->read);
            json_object_put(patch);
            res->status = NC_PROFILE_WAIT;
            return NC_OK;
        } else {
            base_seq = res->read.value->seq;
            base_end = res->read.value->end;
            res->read_seq = base_seq;
        }
        /* the read after a STALE must show the version that beat ours; an
         * older one is not a base (4.10: the change goes on the newer one) */
        if (attempt > 0 && base_seq < res->put.seq) {
            dna_identity_free(id);
            nc_read_clear(&res->read);
            json_object_put(patch);
            res->status = NC_PROFILE_FAILED;
            return NC_OK;
        }
        /* A replacement never ends before the version it replaces: a record
         * with "no end" is not replaced by a call that has no name. */
        if (base_seq != 0 && base_end == 0 && !ctx->named) {
            dna_identity_free(id);
            nc_read_clear(&res->read);
            json_object_put(patch);
            res->status = NC_PROFILE_WAIT;
            return NC_OK;
        }
        uint64_t end = ctx->named ? 0 : ctx->now + NC_LIFE_LIMIT_SEC;
        if (end != 0 && end < base_end) end = base_end;
        nc_read_clear(&res->read);
        res->read.outcome = res->created ? NC_EMPTY : NC_FOUND;

        /* kyber_pubkey is written as zero bytes, first record and later ones
         * alike: no round-3 key is published. The field stays in the JSON
         * (identity_to_json_internal always writes it), inside the signed
         * part, so 0.1.184 to 0.1.186 and the older apps, which verify by
         * writing the JSON again, still verify the record. A real old key
         * read from the record being replaced is dropped here. */
        memset(id->kyber_pubkey, 0, sizeof(id->kyber_pubkey));
        /* mlkem_pubkey sits outside the signed part (dna_profile.c
         * identity_to_json_internal; keyserver_profiles.c:121-124). */
        memcpy(id->mlkem_pubkey, keys->mlkem_pk, sizeof(id->mlkem_pubkey));
        id->has_mlkem_pubkey = true;
        patch_apply(patch, id, true);

        /* keyserver_profiles.c:156-184 */
        id->timestamp = ctx->now;                 /* the caller's clock (nc_ctx_t now) */
        id->version++;
        char *unsigned_json = dna_identity_to_json_unsigned(id);
        size_t siglen = sizeof(id->signature);
        if (!unsigned_json ||
            qgp_dsa87_sign(id->signature, &siglen, (const uint8_t *)unsigned_json,
                           strlen(unsigned_json), keys->id.sk.bytes) != 0) {
            free(unsigned_json);
            dna_identity_free(id);
            json_object_put(patch);
            return NC_ERR_INTERNAL;
        }
        free(unsigned_json);
        char *json = dna_identity_to_json(id);
        res->version = id->version;
        dna_identity_free(id);
        if (!json) { json_object_put(patch); return NC_ERR_INTERNAL; }

        int rc = nc_put(ctx, &addr, (const uint8_t *)json, strlen(json), end,
                        base_seq, &res->put);
        free(json);
        if (rc == NC_ERR_CANCELLED) { json_object_put(patch); return rc; }
        if (rc == 0 && res->put.outcome == NODUS_DPUT_STALE && attempt == 0) {
            QGP_LOG_INFO(LOG_TAG, "profile store was STALE: reading it again");
            continue;
        }
        res->put.retried = attempt > 0;
        res->status = rc == 0 && res->put.outcome == NODUS_DPUT_STORED
                          ? NC_PROFILE_PUBLISHED : NC_PROFILE_FAILED;
        break;
    }
    json_object_put(patch);
    return NC_OK;
}
