/**
 * @file nodus_witness_ss_bfwire.h
 * @brief State sync AD-5 / AD-6: the range request / response of channel
 *        0x62 (NODUS_P2P_CH_SSBACKFILL) and the sizes derived for it. Plan
 *        docs/plans/approved/2026-12-10-statesync.md §2.4 rows AD-5 and AD-6,
 *        §5.3 item 5. Sans-I/O: pure functions of their arguments.
 *
 * THE WIRE (PROPOSAL, engineering detail inside AD-5 as listed: "request /
 * response pair on a NEW channel id, payload = repeated tendermint.types.
 * LightBlock proto, at most M per message"). Protobuf encoding with the
 * generated-code byte rules of cmt_ss_messages.h (a present oneof member is
 * always framed; a zero scalar is omitted):
 *   Message { oneof sum { Request request = 1; Response response = 2; } }
 *   Request  { uint64 request_id = 1; int64 from_height = 2;
 *              int64 to_height = 3; uint32 max_count = 4; }
 *   Response { uint64 request_id = 1; repeated bytes light_block = 2;
 *              bool more = 3; bool busy = 4; }
 * `light_block` is the tendermint.types.LightBlock proto of
 * cmt_light_block_encode (the codec of dnac_light_block, decision
 * 2026-10-16-dnac-light-block-rpc.md). `more` = "this responder holds more
 * heights above the last one returned inside [from, to]". `busy` (field 4) is
 * this module's addition to the listed envelope: the responder is full or
 * could not read; it carries NO light block and is not a bad answer - the
 * asker goes to another peer. Without it an overload could only be answered
 * by silence (a timeout) or by an empty response, which means "none held".
 * The decoder REFUSES any other field number, a wrong wire type, a second sum
 * member, a response above NSS_BF_M blocks, a busy response with blocks, a
 * heights pair that is not 1 <= from <= to <= INT64_MAX and a max_count of 0
 * or above NSS_BF_M (a request is always for at most M).
 *
 * SIZES (PROPOSAL; derived here, pinned by test_ss_bfwire.c):
 *  Largest legitimate light block, from source (shared/dnac/cmt_light_block.c
 *  LB_* terms, field by field, every scalar at its widest varint):
 *    per CommitSig  LB_PER_SIG = 11 (frame) + 11 (flag) + 34 (address, tag +
 *                   len + 32) + 33 (timestamp: frame 11 + 2 x 11) + 4 630
 *                   (signature 4 627 + tag + 2-byte length) = 4 719
 *    per validator  LB_PER_VAL = 11 (frame) + 34 (address) + 2 606 (PublicKey:
 *                   frame 11 + 3 + 2 592) + 22 (power, priority) = 2 673
 *    fixed          1 080 (LightBlock / SignedHeader / Header 838 / Commit
 *                   fixed 187 / set frame / total power)
 *    at DNA_MAX_ACTIVE_VALIDATORS = 128 (CMT_VALSET_MAX): 1 080 + 128 x 4 719
 *    + 129 x 2 673 (128 validators + the proposer copy) = 949 929 bytes =
 *    cmt_pb_light_block_upper_bound(128, 128) = NSS_BF_LB_BOUND. That is
 *    below NODUS_DNAC_LIGHT_BLOCK_MAX_BYTES (1 MiB), the dnac_light_block
 *    ceiling, with 98 647 bytes to spare.
 *  Tight size (real varints: 5-byte seconds, 5-byte nanos, 2-byte lengths):
 *    CommitSig 4 683 incl. frame, validator 2 652 incl. frame, header 763,
 *    commit fixed ~100: n = 7 -> 763 + 100 + 7 x 4 683 + 8 x 2 652 + ~10 =
 *    54 870 bytes, inside SS-0 item 3's measured 50 214 .. 54 897 (the
 *    maximum has every validator signing); n = 128 -> ~942 400 (0.8 %
 *    below the bound, so the bound is not loose enough to matter).
 *  M = 8 light blocks per message (NSS_BF_M). Reasons: (1) the largest
 *    message is then 8 x (949 929 + 6) + 32 = 7 599 512 bytes, which the
 *    receive cap below holds with 789 096 bytes of margin; (2) at 7
 *    validators a full message is ~439 KB and 8 builds of 2.7 ms (SS-0
 *    item 6) = ~22 ms of reader time, at 128 validators ~7.6 MB; (3) the
 *    joiner holds M x sizeof(cmt_light_block_buf_t) (945 856) = 7.6 MB of
 *    decoded blocks per outstanding request. A larger M raises (1) and (3)
 *    linearly for a gain of requests that the node-wide build budget
 *    bounds anyway (the backfill of N = 59 759 heights is 7 470 requests).
 *  NSS_BF_RECV_CAP = 8 MiB = 8 388 608, the 0x62 channel's receive
 *    capacity: it is the SAME for both directions (a request is ~30 bytes
 *    and is far below it), so a validator accepts a response-sized message
 *    on 0x62. That is why a message is matched by kind and request id
 *    BEFORE any light block is decoded (nodus_witness_ss_bf_client_take).
 *
 * Copyright (c) 2026 nocdem - SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_WITNESS_SS_BFWIRE_H
#define NODUS_WITNESS_SS_BFWIRE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Light blocks per message (PROPOSAL, see the file header). */
#define NSS_BF_M                8u
/** cmt_pb_light_block_upper_bound(128, 128), derived in the header. */
#define NSS_BF_LB_BOUND         949929u
/** tag + length varint of one repeated `light_block` element (the length
 *  of a block below 2^21 needs 3 bytes; 5 is generous). */
#define NSS_BF_BLOCK_FRAME      6u
/** The Message frame, request_id, the flags: generous. */
#define NSS_BF_ENVELOPE_MAX     32u
/** A serving request examines at most max_count x this many heights (each a
 *  store read), however many are absent: the work bound beside the build
 *  budget (PROPOSAL; above the base every height is held, so 4 only matters
 *  for a gap). The heights examined are NOT charged to the token buckets. */
#define NSS_BF_EXAM_FACTOR      4u
/** The channel's receive capacity, both directions. */
#define NSS_BF_RECV_CAP         8388608u

_Static_assert((size_t)NSS_BF_M * (NSS_BF_LB_BOUND + NSS_BF_BLOCK_FRAME) +
                   NSS_BF_ENVELOPE_MAX <= (size_t)NSS_BF_RECV_CAP,
               "a full response of M largest light blocks fits the 0x62 "
               "receive capacity");
_Static_assert(NSS_BF_LB_BOUND <= 1024u * 1024u,
               "a light block fits the dnac_light_block ceiling "
               "(NODUS_DNAC_LIGHT_BLOCK_MAX_BYTES)");

typedef struct {
    uint64_t request_id;
    int64_t  from_height;     /* 1 <= from <= to                        */
    int64_t  to_height;       /* inclusive                              */
    uint32_t max_count;       /* 1 .. NSS_BF_M                          */
} nss_bf_req_t;

typedef struct {
    uint64_t       request_id;
    size_t         n;                         /* 0 .. NSS_BF_M          */
    const uint8_t *lb[NSS_BF_M];              /* views: into the input of
                                               * nss_bf_resp_decode, or
                                               * the caller's buffers for
                                               * nss_bf_resp_encode      */
    size_t         lb_len[NSS_BF_M];
    bool           more;
    bool           busy;
} nss_bf_resp_t;

#define NSS_BF_KIND_NONE      0
#define NSS_BF_KIND_REQUEST   1
#define NSS_BF_KIND_RESPONSE  2

/** The kind and request id of a message WITHOUT decoding any light block
 *  (the unsolicited-response filter). @return 0, or -1 when the message is
 *  not a well-formed envelope up to its request id. */
int nss_bf_peek(const uint8_t *msg, size_t len, int *kind,
                uint64_t *request_id);

/** Largest encoding of a request (a few bytes). */
#define NSS_BF_REQ_MAX 48u
/** @return the length written to `out` (cap NSS_BF_REQ_MAX), 0 on a request
 *  that violates the rules above. */
size_t nss_bf_req_encode(const nss_bf_req_t *r, uint8_t *out, size_t cap);
/** @return 0 or -1 (undecodable or against the rules above). */
int nss_bf_req_decode(const uint8_t *msg, size_t len, nss_bf_req_t *out);

/** Exact size of the encoding of `r`; 0 when `r` breaks the rules. */
size_t nss_bf_resp_encoded_len(const nss_bf_resp_t *r);
/** @return the length written, 0 when `r` breaks the rules or `cap` is
 *  short. */
size_t nss_bf_resp_encode(const nss_bf_resp_t *r, uint8_t *out, size_t cap);
/** Views into `msg`. @return 0 or -1. */
int nss_bf_resp_decode(const uint8_t *msg, size_t len, nss_bf_resp_t *out);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_SS_BFWIRE_H */
