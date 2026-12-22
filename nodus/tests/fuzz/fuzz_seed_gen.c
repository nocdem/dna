/**
 * @file fuzz_seed_gen.c
 * @brief Writes the seed corpora for the nodus fuzz targets.
 *
 * Every seed is produced by the REAL encoders — nothing here spells out a
 * wire byte by hand:
 *   t2_decode/  nodus_t2_error / _pong / _challenge / _auth_ok, plus one of
 *               them wrapped by nodus_frame_encode
 *   cbor/       the same tier-2 payloads (the CBOR decoder is fed exactly
 *               what nodus puts on the wire)
 *
 *   kad/        the DHT's requests and answers, client to node
 *               (kad_cw_*_encode) and node to node (kad_wire_*), with a record
 *               signed by a fixed identity (nodus_identity_from_seed). The
 *               signature is randomized, so a re-run writes different, equally
 *               valid bytes.
 *
 * Usage: fuzz_seed_gen <corpus-dir>
 *   <corpus-dir>/{t2_decode,cbor,kad}/ are created if missing.
 * Exit status 0 = every seed written.
 */

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <sys/stat.h>
#include <errno.h>

#include "crypto/nodus_identity.h"
#include "crypto/utils/qgp_log.h"
#include "kad/kad_client_wire.h"
#include "kad/kad_wire.h"
#include "protocol/nodus_tier2.h"
#include "protocol/nodus_wire.h"

#define LOG_TAG "FUZZ_SEED_GEN"

#define SEED_BUF_CAP (64u * 1024u)

static const char *g_root;
static int g_failures;

static int ensure_dir(const char *path) {
    if (mkdir(path, 0755) == 0 || errno == EEXIST) {
        return 0;
    }
    QGP_LOG_ERROR(LOG_TAG, "mkdir %s failed", path);
    return -1;
}

static void write_seed(const char *sub, const char *name, const uint8_t *data, size_t len) {
    char path[4096];
    snprintf(path, sizeof(path), "%s/%s/%s", g_root, sub, name);
    FILE *f = fopen(path, "wb");
    bool ok = f && (len == 0 || fwrite(data, 1, len, f) == len);
    if (f && fclose(f) != 0) {      /* the buffered bytes are written here */
        ok = false;
    }
    if (!ok) {
        QGP_LOG_ERROR(LOG_TAG, "write %s failed", path);
        g_failures++;
    } else {
        QGP_LOG_INFO(LOG_TAG, "wrote %s (%zu bytes)", path, len);
    }
}

/* Encoder result check: an encoder that fails is a generator failure */
static void write_encoded(const char *sub, const char *name, int rc,
                          const uint8_t *buf, size_t len) {
    if (rc != 0 || len == 0) {
        QGP_LOG_ERROR(LOG_TAG, "encoder for %s/%s failed", sub, name);
        g_failures++;
        return;
    }
    write_seed(sub, name, buf, len);
}

/* kad/: every message of the DHT once, the answers that carry records too. */
static void write_kad(uint8_t *buf, size_t cap) {
    static const uint8_t body[] = "a body";
    uint8_t seed[32], token[NODUS_SESSION_TOKEN_LEN];
    nodus_identity_t *id = calloc(1, sizeof(*id));
    kad_record_t *rec = calloc(1, sizeof(*rec));
    kad_cw_get_t get = { .kind = KAD_KIND_OWNED };
    kad_cw_put_ans_t put = { .txn = 1, .code = KAD_PUT_STORED, .ack = 8, .asked = 8 };
    kad_want_t want = { .kind = KAD_KIND_OPEN, .has_after = true, .budget = 65536 };
    kad_offer_t offer = { .seq = 7, .end = 1800000000 };
    kad_contact_t node;
    const uint8_t have = KAD_OFFER_HAVE;
    size_t len = 0;
    int rc;

    memset(seed, 7, sizeof(seed));
    memset(token, 9, sizeof(token));
    memset(&node, 3, sizeof(node));
    if (!id || !rec || nodus_identity_from_seed(seed, id) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "no identity");
        g_failures++;
        goto done;
    }
    rec->kind = KAD_KIND_OPEN;
    memset(rec->label, 5, sizeof(rec->label));
    rec->pk = id->pk;
    rec->seq = 7;
    rec->end = 1800000000;
    rec->body = body;
    rec->body_len = sizeof(body);
    if (kad_record_sign(rec, &id->sk) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "record not signed");
        g_failures++;
        goto done;
    }
    const kad_record_t *one = rec;
    get.key = want.key = rec->key;
    want.after = offer.writer = rec->writer;

    rc = kad_cw_put_req_encode(1, token, rec, buf, cap, &len);
    write_encoded("kad", "dput.request", rc, buf, len);
    rc = kad_cw_get_req_encode(2, token, &get, 1, buf, cap, &len);
    write_encoded("kad", "dget.request", rc, buf, len);
    rc = kad_cw_put_ans_encode(&put, buf, cap, &len);
    write_encoded("kad", "dput.answer", rc, buf, len);
    rc = kad_cw_get_ans_encode(2, 0, KAD_GET_FOUND, 8, 8, 0, rec, 1, true,
                               &rec->writer, buf, cap, &len);
    write_encoded("kad", "dget.answer", rc, buf, len);
    rc = kad_cw_error_encode(3, 21, "not available", buf, cap, &len);
    write_encoded("kad", "client.error", rc, buf, len);

    len = kad_wire_find(buf, cap, 1, &rec->key, 4002);
    write_encoded("kad", "find.request", 0, buf, len);
    len = kad_wire_find_answer(buf, cap, 1, &node, 1);
    write_encoded("kad", "find.answer", 0, buf, len);
    len = kad_wire_store(buf, cap, 2, rec, 4002);
    write_encoded("kad", "store.request", 0, buf, len);
    len = kad_wire_store_answer(buf, cap, 2, KAD_STORE_NEWER, 0, rec);
    write_encoded("kad", "store.answer", 0, buf, len);
    len = kad_wire_get(buf, cap, 3, &want, 4002);
    write_encoded("kad", "get.request", 0, buf, len);
    len = kad_wire_get_answer(buf, cap, 3, KAD_HOLDER_RECORDS, &one, 1, true, 9000);
    write_encoded("kad", "get.answer", 0, buf, len);
    len = kad_wire_offer(buf, cap, 4, KAD_KIND_OPEN, &rec->key, &offer, 1, 4002);
    write_encoded("kad", "offer.request", 0, buf, len);
    len = kad_wire_offer_answer(buf, cap, 4, &have, 1);
    write_encoded("kad", "offer.answer", 0, buf, len);
    len = kad_wire_error(buf, cap, 5, KAD_FIND, KAD_WIRE_ERR_BUSY, "busy");
    write_encoded("kad", "node.error", 0, buf, len);

done:
    free(rec);
    free(id);
}

int main(int argc, char **argv) {
    if (argc != 2) {
        QGP_LOG_ERROR(LOG_TAG, "usage: %s <corpus-dir>", argv[0]);
        return 1;
    }
    g_root = argv[1];

    char path[4096];
    const char *subs[] = { "t2_decode", "cbor", "kad" };
    if (ensure_dir(g_root) != 0) {
        return 1;
    }
    for (size_t i = 0; i < sizeof(subs) / sizeof(subs[0]); i++) {
        snprintf(path, sizeof(path), "%s/%s", g_root, subs[i]);
        if (ensure_dir(path) != 0) {
            return 1;
        }
    }

    uint8_t *buf = malloc(SEED_BUF_CAP);
    uint8_t *frame = malloc(SEED_BUF_CAP + NODUS_FRAME_HEADER_SIZE);
    if (!buf || !frame) {
        QGP_LOG_ERROR(LOG_TAG, "out of memory");
        g_failures++;
        goto done;
    }
    size_t len = 0;
    int rc;

    /* t2_decode/ + cbor/: node -> client replies */
    rc = nodus_t2_error(13, NODUS_ERR_NOT_FOUND, "key not found", buf, SEED_BUF_CAP, &len);
    write_encoded("t2_decode", "error.cbor", rc, buf, len);
    write_encoded("cbor", "error.cbor", rc, buf, len);
    if (rc == 0) {
        size_t flen = nodus_frame_encode(frame, SEED_BUF_CAP + NODUS_FRAME_HEADER_SIZE,
                                         buf, (uint32_t)len);
        write_encoded("t2_decode", "error.frame", flen ? 0 : -1, frame, flen);
    }

    rc = nodus_t2_pong(14, buf, SEED_BUF_CAP, &len);
    write_encoded("t2_decode", "pong.cbor", rc, buf, len);
    write_encoded("cbor", "pong.cbor", rc, buf, len);

    uint8_t nonce[NODUS_NONCE_LEN];
    for (size_t i = 0; i < sizeof(nonce); i++) {
        nonce[i] = (uint8_t)i;
    }
    rc = nodus_t2_challenge(1, nonce, buf, SEED_BUF_CAP, &len);
    write_encoded("t2_decode", "challenge.cbor", rc, buf, len);

    uint8_t token[NODUS_SESSION_TOKEN_LEN];
    for (size_t i = 0; i < sizeof(token); i++) {
        token[i] = (uint8_t)(0xF0 ^ i);
    }
    rc = nodus_t2_auth_ok(2, token, buf, SEED_BUF_CAP, &len);
    write_encoded("t2_decode", "auth_ok.cbor", rc, buf, len);

    write_kad(buf, SEED_BUF_CAP);

done:
    free(buf);
    free(frame);

    if (g_failures) {
        QGP_LOG_ERROR(LOG_TAG, "%d seed(s) failed", g_failures);
        return 1;
    }
    return 0;
}
