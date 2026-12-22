/**
 * @file fuzz_kad.c
 * @brief libFuzzer harness: every decoder of the DHT that reads bytes another
 *        machine produced.
 *
 * One input goes to all of them, as a decrypted payload:
 *   client <- node   kad_cw_put_ans_decode, kad_cw_get_ans_decode with
 *                    kad_cw_recs_next, kad_cw_error_decode, kad_cw_peek
 *   node <- client   kad_cw_put_req_decode, kad_cw_get_req_decode
 *   node <- node     kad_wire_classify, kad_wire_decode
 * The decoded records and texts are borrowed from the input: every byte of
 * them is read here, so a length that points outside the input is a finding
 * of the address sanitizer. A record is also run through kad_record_authentic
 * (what a reader does next with it).
 *
 * One property is asserted: a store request this side accepts encodes again,
 * and that encoding is accepted with the same record digest. Lack of memory in
 * the harness ends the run of that input without a verdict.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "kad/kad_client_wire.h"
#include "kad/kad_wire.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static volatile uint8_t g_sink;

static void read_all(const void *p, size_t n) {
    const uint8_t *b = p;
    uint8_t x = 0;
    for (size_t i = 0; i < n; i++)
        x ^= b[i];
    g_sink ^= x;
}

static void use_record(const kad_record_t *rec) {
    kad_verdict_t v;
    uint8_t reason = 0;
    read_all(rec->body, rec->body_len);
    v = kad_record_authentic(rec, &reason);
    g_sink ^= (uint8_t)v ^ reason;
}

static void put_request(const uint8_t *data, size_t size) {
    kad_cw_put_req_t *a = malloc(sizeof(*a)), *b = malloc(sizeof(*b));
    if (a && b && kad_cw_put_req_decode(data, size, a) == KAD_OK) {
        size_t cap = a->rec.body_len + KAD_RECORD_CBOR_OVERHEAD + 256, len = 0;
        uint8_t *buf = malloc(cap);
        nodus_key_t before, after;
        use_record(&a->rec);
        if (buf &&
            (kad_cw_put_req_encode(a->head.txn,
                                  a->head.has_token ? a->head.token : NULL,
                                  &a->rec, buf, cap, &len) != 0 ||
            kad_cw_put_req_decode(buf, len, b) != KAD_OK ||
            kad_record_digest(&a->rec, &before) != 0 ||
            kad_record_digest(&b->rec, &after) != 0 ||
            memcmp(&before, &after, sizeof(before)) != 0))
            abort();
        free(buf);
    }
    free(a);
    free(b);
}

static void get_answer(const uint8_t *data, size_t size) {
    kad_cw_get_ans_t ans;
    kad_record_t *rec = malloc(sizeof(*rec));
    size_t n = 0;
    if (rec && kad_cw_get_ans_decode(data, size, &ans) == KAD_OK) {
        int rc;
        while ((rc = kad_cw_recs_next(&ans.recs, rec)) == 1) {
            use_record(rec);
            n++;
        }
        if (rc == 0 && n != ans.rec_count)      /* -1: no memory for the hash */
            abort();
    }
    free(rec);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    kad_cw_put_ans_t put_ans;
    kad_cw_get_req_t get_req;
    kad_cw_peek_t peek;
    uint32_t txn = 0, code = 0;
    const char *msg = NULL;
    size_t msg_len = 0;

    (void)kad_cw_peek(data, size, &peek);
    (void)kad_cw_put_ans_decode(data, size, &put_ans);
    (void)kad_cw_get_req_decode(data, size, &get_req);
    if (kad_cw_error_decode(data, size, &txn, &code, &msg, &msg_len) == KAD_OK)
        read_all(msg, msg_len);
    get_answer(data, size);
    put_request(data, size);

    (void)kad_wire_classify(data, size);
    kad_msg_t *m = malloc(sizeof(*m));
    if (m && kad_wire_decode(data, size, m) == KAD_OK) {
        for (size_t i = 0; i < m->rec_count; i++)
            use_record(&m->recs[i]);
        kad_msg_free(m);
    }
    free(m);
    return 0;
}
