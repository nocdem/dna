/**
 * @file nodus/src/net/nodus_p2p_reach_wire.h
 * @brief The bytes of channel 0x74 (light storage node plan 6.3, approved
 *        2026-12-23) and the asker's verdict function (plan 5.8, "The
 *        verdict of the asker"). Pure: no sockets, no clock, no allocation.
 *
 * Integers are big-endian (the choice of the address record's port and
 * sequence number, cmt_p2p_addrbook.h; the plan says only "u16" / "u32").
 * IPv4 travels as ::ffff:a.b.c.d in 16 bytes (the record's form).
 *
 * Messages (6.3), every length exact:
 *   REQUEST 36      0x01 | tag16 | id16 | mode u8 | port u16
 *   ANSWER 36       0x02 | id16 | code u8 | ip16 | port u16
 *   NOTICE 17       0x03 | id16
 *   READY 17        0x04 | id16
 *   DATA_REQUEST 37 0x05 | id16 | nbytes u32 | ip16
 *   DATA 18..4113   0x06 | id16 | 1..4096 bytes
 *   RECORD_REQUEST 65   0x07 | fp64
 *   RECORD_ANSWER 66 / 4834   0x08 | fp64 | found u8 [| record 4768]
 * and on the check connection: DIALBACK 32 = tag16 | id16, ACK 1 = 0x01.
 * tag16 = "NDS.REACH.v1" padded with zeros to 16.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_P2P_REACH_WIRE_H
#define NODUS_P2P_REACH_WIRE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NODUS_REACH_CHANNEL        0x74

#define NODUS_REACH_ID_LEN         16
#define NODUS_REACH_IP_LEN         16
#define NODUS_REACH_FP_LEN         64
#define NODUS_REACH_RECORD_LEN     4768   /* CMT_P2P_ADDR_REC_SIZE */

#define NODUS_REACH_K_REQUEST      0x01
#define NODUS_REACH_K_ANSWER       0x02
#define NODUS_REACH_K_NOTICE       0x03
#define NODUS_REACH_K_READY        0x04
#define NODUS_REACH_K_DATA_REQUEST 0x05
#define NODUS_REACH_K_DATA         0x06
#define NODUS_REACH_K_RECORD_REQUEST 0x07
#define NODUS_REACH_K_RECORD_ANSWER  0x08

#define NODUS_REACH_LEN_REQUEST    36
#define NODUS_REACH_LEN_ANSWER     36
#define NODUS_REACH_LEN_NOTICE     17
#define NODUS_REACH_LEN_READY      17
#define NODUS_REACH_LEN_DATA_REQUEST 37
#define NODUS_REACH_LEN_DATA_MIN   18
#define NODUS_REACH_LEN_DATA_MAX   4113
#define NODUS_REACH_DATA_CHUNK_MAX 4096
#define NODUS_REACH_LEN_RECORD_REQUEST 65
#define NODUS_REACH_LEN_RECORD_ANSWER_NONE 66
#define NODUS_REACH_LEN_RECORD_ANSWER_FOUND 4834
/** The most any message of the channel carries (the channel's receive
 *  capacity). */
#define NODUS_REACH_MSG_MAX        NODUS_REACH_LEN_RECORD_ANSWER_FOUND

#define NODUS_REACH_DIALBACK_LEN   32

/** Request modes: 0 = the address the checker sees for the asker's
 *  connection (port 4004), 1 = the address of the asker's signed record. */
#define NODUS_REACH_MODE_OBSERVED  0
#define NODUS_REACH_MODE_RECORD    1

/** Answer codes (6.3). */
#define NODUS_REACH_CODE_REACHED   0
#define NODUS_REACH_CODE_NO_CONN   1
#define NODUS_REACH_CODE_OTHER_ID  2
#define NODUS_REACH_CODE_BUSY      3
#define NODUS_REACH_CODE_REFUSED   4
#define NODUS_REACH_CODE_FAULT     5
#define NODUS_REACH_CODE_NO_RECORD 6
#define NODUS_REACH_CODE_MAX       6

/** One decoded message; only the fields of its kind are set. `data` and
 *  `rec` point into the buffer given to the decoder. */
typedef struct {
    uint8_t        kind;
    uint8_t        id[NODUS_REACH_ID_LEN];
    uint8_t        mode;
    uint16_t       port;
    uint8_t        code;
    uint8_t        ip[NODUS_REACH_IP_LEN];
    uint32_t       nbytes;
    const uint8_t *data;
    size_t         data_len;
    uint8_t        fp[NODUS_REACH_FP_LEN];
    bool           found;
    const uint8_t *rec;
} nodus_reach_msg_t;

/** Decode one message. @return 0; -1 for any other length or kind, a
 *  wrong tag, a mode above 1, a mode-1 port other than 0, a mode-0 port of
 *  0, a code above 6, a `found` byte above 1, or a length that does not fit
 *  `found`. The caller stops the peer. */
int nodus_reach_decode(const uint8_t *b, size_t n, nodus_reach_msg_t *m);

/** Encoders write at `out` (room >= the message's length, see the macros)
 *  and return its length. */
size_t nodus_reach_enc_request(uint8_t *out, const uint8_t id[NODUS_REACH_ID_LEN],
                               uint8_t mode, uint16_t port);
size_t nodus_reach_enc_answer(uint8_t *out, const uint8_t id[NODUS_REACH_ID_LEN],
                              uint8_t code, const uint8_t ip[NODUS_REACH_IP_LEN],
                              uint16_t port);
/** kind = NODUS_REACH_K_NOTICE or NODUS_REACH_K_READY. */
size_t nodus_reach_enc_id_only(uint8_t *out, uint8_t kind,
                               const uint8_t id[NODUS_REACH_ID_LEN]);
size_t nodus_reach_enc_data_request(uint8_t *out,
                                    const uint8_t id[NODUS_REACH_ID_LEN],
                                    uint32_t nbytes,
                                    const uint8_t ip[NODUS_REACH_IP_LEN]);
/** 1..4096 bytes of `data`; returns 0 for any other length. */
size_t nodus_reach_enc_data(uint8_t *out, const uint8_t id[NODUS_REACH_ID_LEN],
                            const uint8_t *data, size_t len);
size_t nodus_reach_enc_record_request(uint8_t *out,
                                      const uint8_t fp[NODUS_REACH_FP_LEN]);
/** `rec` NULL = not found (66 bytes); else exactly 4768 bytes (4834). */
size_t nodus_reach_enc_record_answer(uint8_t *out,
                                     const uint8_t fp[NODUS_REACH_FP_LEN],
                                     const uint8_t *rec);

/** DIALBACK = tag16 | id16. */
void nodus_reach_dialback(uint8_t out[NODUS_REACH_DIALBACK_LEN],
                          const uint8_t id[NODUS_REACH_ID_LEN]);

/* ── the asker's verdict (5.8) ──────────────────────────────────────── */

/** One checker's answer to one request, as the asker holds it. */
typedef struct {
    bool     eligible;     /* a verified validator or pin (the caller's rule) */
    bool     confirmed;    /* code 0 only counts when the asker's own
                              listener saw the authenticated connection
                              from that checker with the right id          */
    uint8_t  code;
    uint8_t  ip[NODUS_REACH_IP_LEN];   /* the address the checker dialed    */
    uint16_t port;
    char     checker[65];  /* the checker's ID (distinctness)               */
} nodus_reach_answer_t;

typedef enum {
    NODUS_REACH_VERDICT_UNKNOWN = 0,
    NODUS_REACH_VERDICT_REACHABLE = 1,
    NODUS_REACH_VERDICT_UNREACHABLE = 2
} nodus_reach_verdict_t;

/** The plan's number (5.8): at least 4 different checkers. */
#define NODUS_REACH_VERDICT_MIN 4

/**
 * Reachable = at least NODUS_REACH_VERDICT_MIN different eligible checkers
 * reached the same address and port (code 0, confirmed by the asker's own
 * listener). Not reachable = at least that many report an unsuccessful dial
 * (codes 1 and 2) for the same address and port. Every other code is no
 * dial result and counts for neither side. Both, or neither: unknown. The
 * address and port asked about are `ip` / `port`; answers for another
 * address count for nothing. One checker counts once per side (the last
 * answer of a checker wins; its two sides never both count).
 */
nodus_reach_verdict_t nodus_reach_verdict(const nodus_reach_answer_t *a, int n,
                                          const uint8_t ip[NODUS_REACH_IP_LEN],
                                          uint16_t port);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_P2P_REACH_WIRE_H */
