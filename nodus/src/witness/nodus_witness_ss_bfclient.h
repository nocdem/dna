/**
 * @file nodus_witness_ss_bfclient.h
 * @brief State sync AD-6: the joiner's side of channel 0x62 - an outstanding
 *        request table between a WORKER thread (which blocks, bounded) and
 *        the witness LOOP (which owns the 4004 host and is the only thread
 *        that sends or receives on it). Plan docs/plans/approved/2026-12-10-
 *        statesync.md §2.4 AD-5 / AD-6, §5.3 items 4 and 5.
 *
 * WHY A MAILBOX. The light client (cmt_light_provider.h: "a call returns
 * within a bound the IMPLEMENTATION sets") and the backfill walk
 * (nodus_ss_bf_host_t.fetch) call their provider synchronously, but a 0x62
 * answer only arrives when the loop pumps the host. So the joiner's light
 * client, provider rows and backfill run on ONE worker thread (the loop never
 * runs them) and every fetch is `nss_bf_client_request`: the worker parks a
 * request, the loop's pump sends it, the loop's receive stores the answer
 * bytes, the worker wakes - or its own monotonic deadline runs out
 * (NSS_BFC_TIMEOUT: "no response"). The worker never touches the witness or
 * the host; it works on copies.
 *
 * AN UNSOLICITED OR LATE RESPONSE costs one table scan and nothing else: the
 * receive matches kind, peer and request id (`nss_bf_peek`) against the
 * outstanding table BEFORE any light block is decoded; no match = dropped
 * silently (never a stop of the sender: a late honest answer looks the same,
 * as for the 0x70 bundle). The worker decodes the answer it asked for.
 *
 * ONE REQUEST AT A TIME PER SLOT, at most NSS_BFC_SLOTS outstanding in all.
 * A request id is a counter of this client (never reused in a process).
 *
 * Copyright (c) 2026 nocdem - SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_WITNESS_SS_BFCLIENT_H
#define NODUS_WITNESS_SS_BFCLIENT_H

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_ss_bfwire.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* the prefetch engine's NSS_PF_WINDOW_MAX (32) requests in flight, plus the
 * worker's own and the detector's */
#define NSS_BFC_SLOTS     40u
#define NSS_BFC_PEER_CAP   80          /* = NODUS_SS_BF_PEER_ID_CAP */
#define NSS_BFC_PEERS_MAX  64u

typedef enum {
    NSS_BFC_OK = 0,         /* *msg is the response message (caller frees)   */
    NSS_BFC_TIMEOUT,        /* no answer inside the deadline                 */
    NSS_BFC_GONE,           /* the peer left or the send failed              */
    NSS_BFC_FULL,           /* NSS_BFC_SLOTS requests already outstanding    */
    NSS_BFC_STOPPED,        /* the client is being freed                     */
    NSS_BFC_FAULT           /* bad call or allocation failure                */
} nss_bfc_status_t;

typedef struct nss_bf_client nss_bf_client_t;

/** The loop's rows. All are called on the loop thread only. */
typedef struct {
    void *ctx;
    /** Queue `msg` for `peer_id` on 0x62; false = the peer is gone or its
     *  queue is full. */
    bool   (*send)(void *ctx, const char *peer_id, const uint8_t *msg,
                   size_t len);
    /** Whether `peer_id` is connected now. */
    bool   (*has_peer)(void *ctx, const char *peer_id);
    /** The connected peers' ids (at most `cap`); the count. */
    size_t (*peers)(void *ctx, char (*ids)[NSS_BFC_PEER_CAP], size_t cap);
    /** OPTIONAL. The latest height `peer_id` advertised (its block-sync
     *  status the host holds): true with `*hi` >= 1, false = none held.
     *  Published with the peer snapshot, so the R1 detector can compare at
     *  a witness's own latest height (plan 4.4 item 2). */
    bool   (*peer_height)(void *ctx, const char *peer_id, int64_t *hi);
} nss_bf_io_t;

nss_bf_client_t *nss_bf_client_new(void);
/** Wakes every waiting worker with NSS_BFC_STOPPED, then frees. NULL-safe.
 *  The caller joins its worker threads BEFORE freeing. */
void nss_bf_client_stop(nss_bf_client_t *c);
void nss_bf_client_free(nss_bf_client_t *c);

/* ── worker side (any thread) ──────────────────────────────────────────── */

/** Ask `peer_id` for [from, to] (at most `max_count` <= NSS_BF_M) and wait at
 *  most `timeout_ns` (monotonic). On NSS_BFC_OK `*msg` / `*len` is a
 *  malloc'd copy of the response message, NOT yet decoded; the caller
 *  decodes it (nss_bf_resp_decode) and frees it. */
nss_bfc_status_t nss_bf_client_request(nss_bf_client_t *c, const char *peer_id,
                                       int64_t from, int64_t to,
                                       uint32_t max_count, int64_t timeout_ns,
                                       uint8_t **msg, size_t *len);

/** A snapshot of the connected peers the loop last published (the worker
 *  must not ask the host). @return the count written. */
size_t nss_bf_client_peers(nss_bf_client_t *c, char (*ids)[NSS_BFC_PEER_CAP],
                           size_t cap);

/** The same snapshot with each peer's advertised latest height (0 = none
 *  held), parallel to `ids`. @return the count written. */
size_t nss_bf_client_peers_ex(nss_bf_client_t *c,
                              char (*ids)[NSS_BFC_PEER_CAP], int64_t *hi,
                              size_t cap);

/* ── loop side ─────────────────────────────────────────────────────────── */

/** Send what workers parked, fail requests whose peer is gone, publish the
 *  peer snapshot. Call every join tick. */
void nss_bf_client_pump(nss_bf_client_t *c, const nss_bf_io_t *io);

/** A 0x62 RESPONSE from `peer_id`. Matched, it is stored and the waiting
 *  worker woken; unmatched, dropped. Never decodes a light block.
 *  @return 0 (also when dropped), -1 for a message that is not a response
 *  envelope. */
int nss_bf_client_receive(nss_bf_client_t *c, const char *peer_id,
                          const uint8_t *msg, size_t len);

/** Tests: requests parked / sent and waiting / not yet released. */
size_t nss_bf_client_outstanding(nss_bf_client_t *c);

/** The witness binding (the 4004 host): `w->ss_bf_client`. A response with
 *  no client running is dropped. @return as nss_bf_client_receive. */
int nodus_witness_ss_bfclient_receive(nodus_witness_t *w, const char *peer_id,
                                      const uint8_t *msg, size_t len);
/** The p2p rows over `w->p2p` (send, has_peer, peers on channel 0x62). */
void nodus_witness_ss_bfclient_io(nodus_witness_t *w, nss_bf_io_t *io);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_SS_BFCLIENT_H */
