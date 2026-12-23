/**
 * @file nodus/src/net/nodus_p2p_reach_wire.c
 * @brief The bytes of channel 0x74 and the asker's verdict. Contract:
 *        nodus_p2p_reach_wire.h.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "net/nodus_p2p_reach_wire.h"

#include <string.h>

/* "NDS.REACH.v1" padded with zeros to 16 (6.3). */
static const uint8_t TAG16[16] = { 'N', 'D', 'S', '.', 'R', 'E', 'A', 'C',
                                   'H', '.', 'v', '1', 0, 0, 0, 0 };

static void put16(uint8_t *o, uint16_t v)
{
    o[0] = (uint8_t)(v >> 8);
    o[1] = (uint8_t)v;
}

static void put32(uint8_t *o, uint32_t v)
{
    o[0] = (uint8_t)(v >> 24);
    o[1] = (uint8_t)(v >> 16);
    o[2] = (uint8_t)(v >> 8);
    o[3] = (uint8_t)v;
}

static uint16_t get16(const uint8_t *b)
{
    return (uint16_t)(((uint16_t)b[0] << 8) | b[1]);
}

static uint32_t get32(const uint8_t *b)
{
    return ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) |
           ((uint32_t)b[2] << 8) | b[3];
}

int nodus_reach_decode(const uint8_t *b, size_t n, nodus_reach_msg_t *m)
{
    if (b == NULL || m == NULL || n == 0) {
        return -1;
    }
    memset(m, 0, sizeof(*m));
    m->kind = b[0];
    switch (b[0]) {
    case NODUS_REACH_K_REQUEST:
        if (n != NODUS_REACH_LEN_REQUEST || memcmp(b + 1, TAG16, 16) != 0) {
            return -1;
        }
        memcpy(m->id, b + 17, NODUS_REACH_ID_LEN);
        m->mode = b[33];
        m->port = get16(b + 34);
        if (m->mode > NODUS_REACH_MODE_RECORD ||
            (m->mode == NODUS_REACH_MODE_RECORD && m->port != 0) ||
            (m->mode == NODUS_REACH_MODE_OBSERVED && m->port == 0)) {
            return -1;
        }
        return 0;
    case NODUS_REACH_K_ANSWER:
        if (n != NODUS_REACH_LEN_ANSWER) {
            return -1;
        }
        memcpy(m->id, b + 1, NODUS_REACH_ID_LEN);
        m->code = b[17];
        memcpy(m->ip, b + 18, NODUS_REACH_IP_LEN);
        m->port = get16(b + 34);
        return m->code <= NODUS_REACH_CODE_MAX ? 0 : -1;
    case NODUS_REACH_K_NOTICE:
    case NODUS_REACH_K_READY:
        if (n != NODUS_REACH_LEN_NOTICE) {
            return -1;
        }
        memcpy(m->id, b + 1, NODUS_REACH_ID_LEN);
        return 0;
    case NODUS_REACH_K_DATA_REQUEST:
        if (n != NODUS_REACH_LEN_DATA_REQUEST) {
            return -1;
        }
        memcpy(m->id, b + 1, NODUS_REACH_ID_LEN);
        m->nbytes = get32(b + 17);
        memcpy(m->ip, b + 21, NODUS_REACH_IP_LEN);
        return 0;
    case NODUS_REACH_K_DATA:
        if (n < NODUS_REACH_LEN_DATA_MIN || n > NODUS_REACH_LEN_DATA_MAX) {
            return -1;
        }
        memcpy(m->id, b + 1, NODUS_REACH_ID_LEN);
        m->data = b + 17;
        m->data_len = n - 17;
        return 0;
    case NODUS_REACH_K_RECORD_REQUEST:
        if (n != NODUS_REACH_LEN_RECORD_REQUEST) {
            return -1;
        }
        memcpy(m->fp, b + 1, NODUS_REACH_FP_LEN);
        return 0;
    case NODUS_REACH_K_RECORD_ANSWER:
        if (n != NODUS_REACH_LEN_RECORD_ANSWER_NONE &&
            n != NODUS_REACH_LEN_RECORD_ANSWER_FOUND) {
            return -1;
        }
        memcpy(m->fp, b + 1, NODUS_REACH_FP_LEN);
        if (b[65] > 1 || (b[65] == 1) != (n == NODUS_REACH_LEN_RECORD_ANSWER_FOUND)) {
            return -1;
        }
        m->found = b[65] == 1;
        m->rec = m->found ? b + 66 : NULL;
        return 0;
    default:
        return -1;
    }
}

size_t nodus_reach_enc_request(uint8_t *out, const uint8_t id[NODUS_REACH_ID_LEN],
                               uint8_t mode, uint16_t port)
{
    out[0] = NODUS_REACH_K_REQUEST;
    memcpy(out + 1, TAG16, 16);
    memcpy(out + 17, id, NODUS_REACH_ID_LEN);
    out[33] = mode;
    put16(out + 34, port);
    return NODUS_REACH_LEN_REQUEST;
}

size_t nodus_reach_enc_answer(uint8_t *out, const uint8_t id[NODUS_REACH_ID_LEN],
                              uint8_t code, const uint8_t ip[NODUS_REACH_IP_LEN],
                              uint16_t port)
{
    out[0] = NODUS_REACH_K_ANSWER;
    memcpy(out + 1, id, NODUS_REACH_ID_LEN);
    out[17] = code;
    memcpy(out + 18, ip, NODUS_REACH_IP_LEN);
    put16(out + 34, port);
    return NODUS_REACH_LEN_ANSWER;
}

size_t nodus_reach_enc_id_only(uint8_t *out, uint8_t kind,
                               const uint8_t id[NODUS_REACH_ID_LEN])
{
    out[0] = kind;
    memcpy(out + 1, id, NODUS_REACH_ID_LEN);
    return NODUS_REACH_LEN_NOTICE;
}

size_t nodus_reach_enc_data_request(uint8_t *out,
                                    const uint8_t id[NODUS_REACH_ID_LEN],
                                    uint32_t nbytes,
                                    const uint8_t ip[NODUS_REACH_IP_LEN])
{
    out[0] = NODUS_REACH_K_DATA_REQUEST;
    memcpy(out + 1, id, NODUS_REACH_ID_LEN);
    put32(out + 17, nbytes);
    memcpy(out + 21, ip, NODUS_REACH_IP_LEN);
    return NODUS_REACH_LEN_DATA_REQUEST;
}

size_t nodus_reach_enc_data(uint8_t *out, const uint8_t id[NODUS_REACH_ID_LEN],
                            const uint8_t *data, size_t len)
{
    if (len == 0 || len > NODUS_REACH_DATA_CHUNK_MAX) {
        return 0;
    }
    out[0] = NODUS_REACH_K_DATA;
    memcpy(out + 1, id, NODUS_REACH_ID_LEN);
    memcpy(out + 17, data, len);
    return 17 + len;
}

size_t nodus_reach_enc_record_request(uint8_t *out,
                                      const uint8_t fp[NODUS_REACH_FP_LEN])
{
    out[0] = NODUS_REACH_K_RECORD_REQUEST;
    memcpy(out + 1, fp, NODUS_REACH_FP_LEN);
    return NODUS_REACH_LEN_RECORD_REQUEST;
}

size_t nodus_reach_enc_record_answer(uint8_t *out,
                                     const uint8_t fp[NODUS_REACH_FP_LEN],
                                     const uint8_t *rec)
{
    out[0] = NODUS_REACH_K_RECORD_ANSWER;
    memcpy(out + 1, fp, NODUS_REACH_FP_LEN);
    out[65] = rec != NULL ? 1 : 0;
    if (rec == NULL) {
        return NODUS_REACH_LEN_RECORD_ANSWER_NONE;
    }
    memcpy(out + 66, rec, NODUS_REACH_RECORD_LEN);
    return NODUS_REACH_LEN_RECORD_ANSWER_FOUND;
}

void nodus_reach_dialback(uint8_t out[NODUS_REACH_DIALBACK_LEN],
                          const uint8_t id[NODUS_REACH_ID_LEN])
{
    memcpy(out, TAG16, 16);
    memcpy(out + 16, id, NODUS_REACH_ID_LEN);
}

nodus_reach_verdict_t nodus_reach_verdict(const nodus_reach_answer_t *a, int n,
                                          const uint8_t ip[NODUS_REACH_IP_LEN],
                                          uint16_t port)
{
    int i, j, reached = 0, failed = 0;

    if (a == NULL || ip == NULL || n <= 0) {
        return NODUS_REACH_VERDICT_UNKNOWN;
    }
    for (i = 0; i < n; i++) {
        bool last = true;

        if (!a[i].eligible || a[i].port != port ||
            memcmp(a[i].ip, ip, NODUS_REACH_IP_LEN) != 0) {
            continue;
        }
        /* the last answer of one checker for this address wins */
        for (j = i + 1; j < n; j++) {
            if (strcmp(a[j].checker, a[i].checker) == 0 && a[j].eligible &&
                a[j].port == port && memcmp(a[j].ip, ip, NODUS_REACH_IP_LEN) == 0) {
                last = false;
                break;
            }
        }
        if (!last) {
            continue;
        }
        if (a[i].code == NODUS_REACH_CODE_REACHED && a[i].confirmed) {
            reached++;
        } else if (a[i].code == NODUS_REACH_CODE_NO_CONN ||
                   a[i].code == NODUS_REACH_CODE_OTHER_ID) {
            failed++;
        }
    }
    if (reached >= NODUS_REACH_VERDICT_MIN && failed < NODUS_REACH_VERDICT_MIN) {
        return NODUS_REACH_VERDICT_REACHABLE;
    }
    if (failed >= NODUS_REACH_VERDICT_MIN && reached < NODUS_REACH_VERDICT_MIN) {
        return NODUS_REACH_VERDICT_UNREACHABLE;
    }
    return NODUS_REACH_VERDICT_UNKNOWN;
}
