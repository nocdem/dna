/**
 * @file nodus_seg_fetch_p2p.h
 * @brief Light storage node, package 5 step 2 — the rows `dial`, `ask_record`
 *        and `used` of the fetch client (nodus_seg_fetch.h) over ONE 4004 host
 *        (net/nodus_p2p_host.h, net/nodus_p2p_reach.h). One adapter for both
 *        programs: the full node (nodus_witness_p2p.c) uses it now, the light
 *        program (package 7) later. No witness type; builds on Linux and
 *        Windows (common source list).
 *
 * Plan docs/plans/approved/2026-12-23-light-storage-node.md §5.4 ("The
 * pieces"), §5.7 ("Finding one member's address", "The socket budget", "Members
 * without a key yet"), §6.3 (RECORD_REQUEST / RECORD_ANSWER of channel 0x74),
 * §9 D-7, §10 T7.
 *
 * ── dial ─────────────────────────────────────────────────────────────────
 * The holder's ID is the hex of the first 32 bytes of its fingerprint (the
 * p2p ID, cmt_p2p_pubkey_to_id). The address is read from the SIGNED record
 * the host's address book holds for that ID (cmt_p2p_addrbook_record: the
 * book keeps a signed record only after cmt_p2p_addrbook_add_signed passed
 * every check — key, chain, signature, higher sequence number). An unsigned
 * entry of the book is never used, whatever it says. No record: NO_ADDRESS.
 * With a record the host is asked to dial it
 * (nodus_p2p_host_holder_dial): 0 → UNDERWAY; NODUS_P2P_HOLDER_FULL → FULL
 * (the host's places are taken: the ADDRESS is no worse for it); anything else
 * → CANNOT.
 *
 * ── ask_record ───────────────────────────────────────────────────────────
 * Plan 5.7: up to NODUS_SEG_FETCH_P2P_ASK_PEERS (4) connected validators or
 * pins are asked one after the other for the record of this fingerprint (a
 * RECORD_REQUEST on channel 0x74, nodus_p2p_reach_ask_record). Who is a
 * validator or a pin is told by the embedder's row `is_asked`. The next one is
 * asked when
 *   · the answer says "not found", or its record was refused or is not newer
 *     than the one the book holds (the event's found / record_result), or
 *   · NODUS_SEG_FETCH_P2P_ASK_MS passes without an answer.
 * THE BOUND. The fetch client waits NODUS_SEG_FETCH_DIAL_WAIT_MS = 10 000 ms
 * after it asked for a record (the same bound as a dial's: below 3 s before it
 * leaves + 1 s dial + 3 s + 3 s handshakes, cmt_p2p_transport.h:168-172)
 * before it dials again. Four peers one after the
 * other must fit in that wait, so each gets 10 000 / 4 = 2 500 ms
 * (NODUS_SEG_FETCH_P2P_ASK_MS): a record travels over an EXISTING connection,
 * one round trip plus one signature check. The whole lookup ends at the same
 * 10 000 ms (a later answer is still taken into the book by the host itself).
 * WHICH ONE IS ASKED FIRST. The connected eligible peers are in the host's
 * peer-set order; each new lookup starts one place further than the one
 * before (a counter that rises by one per lookup, modulo the number of
 * eligible peers), so a different peer is asked first each time and no
 * validator carries every request. Nothing random, nothing of the holder's
 * bytes: node-local scheduling only.
 * A PEER WHOSE EARLIER REQUEST IS STILL OPEN cannot be asked again
 * (nodus_p2p_reach_ask_record answers -1: one open request per peer): it is
 * passed over, and tried again while the lookup lasts. A peer is not asked
 * twice within NODUS_SEG_FETCH_P2P_ASK_GAP_MS of an earlier question to it: the
 * answering side drops a RECORD_REQUEST that comes less than one second after
 * the one before (NODUS_P2P_REACH_RECORD_INTERVAL_NS), without an answer, and
 * our open slot for it would then never close. The gap is that second plus
 * two flush throttles (100 ms each, one at each end).
 *
 * THE OWNER OF THE HOST drains nodus_p2p_reach_next_event after every pass and
 * hands the RECORD events to nodus_seg_fetch_p2p_on_event, and calls
 * nodus_seg_fetch_p2p_poll once per pass. The adapter has no clock of its own:
 * the time comes with every call.
 *
 * A RECORD THAT IS FOUND. When the book took the record the lookup ends: the
 * fetch client dials again after its own wait. While the book is still checking
 * its signature the lookup stays open and nobody else is asked; when the
 * signature turns out wrong (the book then holds no record) the next peer is
 * asked at once, so that one lying peer costs no whole lookup. A record that arrives before the member's key
 * is known is refused by the book (CMT_P2P_AB_ERR_NOT_BONDED), is not used,
 * and the next lookup, after the key is there, brings it again.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_SEG_FETCH_P2P_H
#define NODUS_SEG_FETCH_P2P_H

#include "net/nodus_p2p_host.h"
#include "net/nodus_p2p_reach.h"
#include "storage/nodus_seg_fetch.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Peers asked for one record, one after the other (plan 5.7: "up to 4"). */
#define NODUS_SEG_FETCH_P2P_ASK_PEERS   4
/** The time one peer has to answer: the fetch client's record wait divided
 *  by the number of peers (header, THE BOUND): 10 000 / 4 = 2 500 ms. */
#define NODUS_SEG_FETCH_P2P_ASK_MS \
    (NODUS_SEG_FETCH_DIAL_WAIT_MS / NODUS_SEG_FETCH_P2P_ASK_PEERS)
/** The least time between two questions to the same peer: the answering
 *  side's one second plus two flush throttles of 100 ms (header). */
#define NODUS_SEG_FETCH_P2P_ASK_GAP_MS  1200
/** Lookups at once, and the peers whose last question time is remembered. */
#define NODUS_SEG_FETCH_P2P_ASKS_CAP    32
#define NODUS_SEG_FETCH_P2P_GAPS_CAP    32

typedef struct nodus_seg_fetch_p2p nodus_seg_fetch_p2p_t;

typedef struct {
    nodus_p2p_host_t *host;            /* borrowed, outlives the adapter      */
    void             *ctx;
    /** Whether the connected peer `peer_id` is a verified validator or a pin
     *  (a peer that is asked for records). NULL: nobody is asked. */
    bool (*is_asked)(void *ctx, const char *peer_id);
} nodus_seg_fetch_p2p_cfg_t;

/** @return the adapter, or NULL (a missing host, memory). */
nodus_seg_fetch_p2p_t *nodus_seg_fetch_p2p_new(const nodus_seg_fetch_p2p_cfg_t *cfg);
void nodus_seg_fetch_p2p_free(nodus_seg_fetch_p2p_t *a);

/** The three rows of nodus_seg_fetch_host_t (`opt_ctx` = the adapter). */
int  nodus_seg_fetch_p2p_dial(void *a, const uint8_t fp[64], int64_t now_ms);
int  nodus_seg_fetch_p2p_ask_record(void *a, const uint8_t fp[64], int64_t now_ms);
void nodus_seg_fetch_p2p_used(void *a, const char *id, int64_t now_ms);

/** Set the three rows of a fetch client (nodus_seg_fetch_set_optional_rows). */
void nodus_seg_fetch_p2p_attach(nodus_seg_fetch_p2p_t *a, nodus_seg_fetch_t *f);
/** Take them away again. */
void nodus_seg_fetch_p2p_detach(nodus_seg_fetch_t *f);

/** One event of nodus_p2p_reach_next_event: a RECORD event moves the lookup it
 *  belongs to on; every other kind is ignored (the caller drops it). */
void nodus_seg_fetch_p2p_on_event(nodus_seg_fetch_p2p_t *a,
                                  const nodus_p2p_reach_event_t *ev, int64_t now_ms);
/** Once per pass: a question without an answer for NODUS_SEG_FETCH_P2P_ASK_MS
 *  moves to the next peer, a lookup past the client's wait ends. */
void nodus_seg_fetch_p2p_poll(nodus_seg_fetch_p2p_t *a, int64_t now_ms);

/** For tests and the status page: lookups open now, questions sent so far,
 *  holder dials the host accepted (answered 0). */
int      nodus_seg_fetch_p2p_lookups(const nodus_seg_fetch_p2p_t *a);
uint64_t nodus_seg_fetch_p2p_questions(const nodus_seg_fetch_p2p_t *a);
uint64_t nodus_seg_fetch_p2p_dials(const nodus_seg_fetch_p2p_t *a);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_SEG_FETCH_P2P_H */
