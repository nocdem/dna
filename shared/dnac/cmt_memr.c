/**
 * @file shared/dnac/cmt_memr.c
 * @brief cometbft @v0.38.26 `mempool/reactor.go` in C — see the header
 *        for the goroutine → tick statement that shapes `cmt_memr_tick`.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "dnac/cmt_memr.h"

#include "crypto/utils/qgp_log.h"

#include <stdlib.h>
#include <string.h>

#define LOG_TAG "CMT_MEMR"

/* ══ helpers ══════════════════════════════════════════════════════════ */

static bool slot_ok(int slot)
{
    return slot >= 0 && slot < (int)CMT_MEM_MAX_PEERS;
}

/* The semaphore a peer's routine goes through (:96-104). */
static cmt_memr_semaphore_t choose_semaphore(const cmt_memr_t *memR,
                                             const cmt_memr_peer_t *p)
{
    if (p->is_unconditional) {                                     /* :97 */
        return CMT_MEMR_SEM_NONE;
    }
    if (p->is_persistent &&
        memR->config->experimental_max_gossip_connections_to_persistent_peers > 0) {
        return CMT_MEMR_SEM_PERSISTENT;                            /* :100-101 */
    }
    if (!p->is_persistent &&
        memR->config->experimental_max_gossip_connections_to_non_persistent_peers > 0) {
        return CMT_MEMR_SEM_NON_PERSISTENT;                        /* :102-103 */
    }
    return CMT_MEMR_SEM_NONE;
}

/* golang.org/x/sync v0.11.0 semaphore.go:52 (Acquire) and :113
 * (TryAcquire) — the `s.waiters.Len() == 0` term: is any PRESENT peer's
 * routine blocked on semaphore `s`? The library's waiter list is here
 * the set of WAITING slots, which the tick serves in ascending slot
 * order (the port's determinization of that FIFO list, deviation
 * R3-M-6). The newcomer itself is not counted: `add_peer` asks before
 * it sets any state. */
static bool semaphore_has_waiters(const cmt_memr_t *memR,
                                  cmt_memr_semaphore_t s)
{
    size_t i;

    for (i = 0; i < CMT_MEM_MAX_PEERS; i++) {
        const cmt_memr_peer_t *p = &memR->peers[i];

        if (p->present && p->state == CMT_MEMR_ROUTINE_WAITING &&
            p->semaphore == s) {
            return true;
        }
    }
    return false;
}

/* The CAPACITY term of semaphore.go:52 / :113 (`s.size-s.cur >= n`,
 * n = 1), taking the slot when it holds — `s.cur += n` (:57, :115). For
 * a routine that is already WAITING this is the whole test: it is the
 * front of the queue in slot order, and `notifyWaiters` (:133-160)
 * grants the front waiter on capacity alone (:141, :156). A NEWCOMER
 * must pass `semaphore_has_waiters` first — see cmt_memr_add_peer. */
static bool semaphore_try_acquire(cmt_memr_t *memR, cmt_memr_semaphore_t s)
{
    switch (s) {
    case CMT_MEMR_SEM_PERSISTENT:
        if (memR->active_persistent_peers <
            memR->config->experimental_max_gossip_connections_to_persistent_peers) {
            memR->active_persistent_peers++;
            return true;
        }
        return false;
    case CMT_MEMR_SEM_NON_PERSISTENT:
        if (memR->active_non_persistent_peers <
            memR->config->experimental_max_gossip_connections_to_non_persistent_peers) {
            memR->active_non_persistent_peers++;
            return true;
        }
        return false;
    default:
        return true;
    }
}

/* semaphore.Release(1) (:121; semaphore.go:122-131 `s.cur -= n`). The
 * library's `notifyWaiters` (:129, :133-160) runs here on the NEXT TICK:
 * the WAITING loop of cmt_memr_tick is that call, over the waiter list
 * in slot order. Nothing is granted at release time — which is why a
 * newcomer arriving between a release and the tick must still queue. */
static void semaphore_release(cmt_memr_t *memR, cmt_memr_semaphore_t s)
{
    switch (s) {
    case CMT_MEMR_SEM_PERSISTENT:
        if (memR->active_persistent_peers > 0) {
            memR->active_persistent_peers--;
        }
        break;
    case CMT_MEMR_SEM_NON_PERSISTENT:
        if (memR->active_non_persistent_peers > 0) {
            memR->active_non_persistent_peers--;
        }
        break;
    default:
        break;
    }
}

/* Move a peer's cursor reference (cmt_clist.h). */
static void peer_set_next(cmt_memr_peer_t *p, cmt_clist_elem_t *e)
{
    cmt_clist_elem_t *old = p->next;

    cmt_clist_elem_ref(e);
    p->next = e;
    cmt_clist_elem_unref(old);
}

/* The routine returns (:202, :215-217, :259-261): cursor released,
 * semaphore given back (the deferred Release of :121). */
static void routine_end(cmt_memr_t *memR, cmt_memr_peer_t *p)
{
    if (p->state == CMT_MEMR_ROUTINE_RUNNING) {
        semaphore_release(memR, p->semaphore);
    }
    peer_set_next(p, NULL);
    p->state         = CMT_MEMR_ROUTINE_NONE;
    p->semaphore     = CMT_MEMR_SEM_NONE;
    p->waiting_next  = false;
    p->sleeping      = false;
    p->not_before_ns = 0;
}

/* :196 — the routine's first line: the peer's mempool id. */
static void routine_start(cmt_memr_t *memR, int slot, cmt_memr_peer_t *p)
{
    p->peer_id       = cmt_mem_ids_get_for_peer(&memR->ids, slot);  /* :196 */
    p->state         = CMT_MEMR_ROUTINE_RUNNING;
    p->waiting_next  = false;
    p->sleeping      = false;
    p->not_before_ns = 0;
    peer_set_next(p, NULL);                                        /* :197 */
}

/* ══ construction (:38-49) ════════════════════════════════════════════ */

int cmt_memr_init(cmt_memr_t *memR, const cmt_mempool_config_t *config,
                  cmt_mem_t *mempool, const cmt_memr_host_t *host)
{
    cmt_memr_channel_descriptor_t d;

    if (memR == NULL || config == NULL || mempool == NULL || host == NULL) {
        return CMT_FAULT;
    }
    if (host->mono == NULL) {        /* the required wait clock (header) */
        return CMT_FAULT;
    }
    if (config->max_tx_bytes < 0) {
        return CMT_FAULT;
    }
    memset(memR, 0, sizeof(*memR));
    memR->config  = config;                                        /* :40 */
    memR->mempool = mempool;                                       /* :41 */
    memR->host    = host;
    if (cmt_mem_ids_init(&memR->ids) != CMT_OK) {                  /* :42 */
        return CMT_FAULT;
    }
    /* :45-46 — the two semaphores' capacities are read from the config
     * at every acquire; the held counts start at zero. */

    /* The decode / send storage of the header, sized from :73-91. */
    if (cmt_memr_get_channels(memR, &d) != CMT_OK) {
        return CMT_FAULT;
    }
    memR->recv_message_capacity = d.recv_message_capacity;
    memR->arena_buf = (uint8_t *)malloc(memR->recv_message_capacity + 1u);
    memR->rx_slots_cap = memR->recv_message_capacity / 2u + 1u;
    memR->rx_slots = (cmt_pb_bytes_t *)calloc(memR->rx_slots_cap,
                                              sizeof(*memR->rx_slots));
    memR->tx_buf_cap = memR->recv_message_capacity + 1u;
    memR->tx_buf = (uint8_t *)malloc(memR->tx_buf_cap);
    if (memR->arena_buf == NULL || memR->rx_slots == NULL ||
        memR->tx_buf == NULL) {
        free(memR->arena_buf);
        free(memR->rx_slots);
        free(memR->tx_buf);
        memset(memR, 0, sizeof(*memR));
        return CMT_FAULT;
    }
    memR->arena.buf  = memR->arena_buf;
    memR->arena.cap  = memR->recv_message_capacity + 1u;
    memR->arena.used = 0;
    return CMT_OK;                                                 /* :48 */
}

void cmt_memr_free(cmt_memr_t *memR)
{
    size_t i;

    if (memR == NULL) {
        return;
    }
    for (i = 0; i < CMT_MEM_MAX_PEERS; i++) {
        routine_end(memR, &memR->peers[i]);
    }
    free(memR->arena_buf);
    free(memR->rx_slots);
    free(memR->tx_buf);
    free(memR->offenders);
    free(memR->addrs);
    memset(memR, 0, sizeof(*memR));
}

/* ══ BUGS.md Z-39 — the refusal accounting ════════════════════════════
 * Plan docs/plans/approved/2026-12-09-hf11.md §6.4. Two tables of rows
 * that exist only for an identity / address with at least one counted
 * offence in the current height, searched in row order (no hash map), never
 * evicted inside the height, cleared wholesale when `mempool->height`
 * changes. No clock is read: the window is the committed height. */

int cmt_memr_set_limits(cmt_memr_t *memR, const cmt_memr_limits_t *limits)
{
    cmt_memr_offender_t *offenders = NULL;
    cmt_memr_addr_row_t *addrs     = NULL;

    if (memR == NULL || limits == NULL) {
        return CMT_FAULT;
    }
    if (limits->offence_budget > 0 && limits->table_cap == 0) {
        return CMT_FAULT;
    }
    if (limits->offence_budget > 0) {
        offenders = (cmt_memr_offender_t *)calloc(limits->table_cap,
                                                  sizeof(*offenders));
        addrs     = (cmt_memr_addr_row_t *)calloc(limits->table_cap,
                                                  sizeof(*addrs));
        if (offenders == NULL || addrs == NULL) {
            free(offenders);
            free(addrs);
            return CMT_FAULT;
        }
    }
    free(memR->offenders);
    free(memR->addrs);
    memR->offenders       = offenders;
    memR->addrs           = addrs;
    memR->offenders_n     = 0;
    memR->addrs_n         = 0;
    memR->acct_height_set = false;
    memR->limits          = *limits;
    if (limits->offence_budget == 0) {
        memset(&memR->limits, 0, sizeof(memR->limits));
    }
    return CMT_OK;
}

static cmt_memr_offender_t *offender_find(const cmt_memr_t *memR,
                                          const uint8_t *id, size_t id_len)
{
    size_t i;

    for (i = 0; i < memR->offenders_n; i++) {
        if (memR->offenders[i].id_len == id_len &&
            memcmp(memR->offenders[i].id, id, id_len) == 0) {
            return &memR->offenders[i];
        }
    }
    return NULL;
}

static cmt_memr_addr_row_t *addr_find(const cmt_memr_t *memR,
                                      const uint8_t *addr, size_t addr_len)
{
    size_t i;

    for (i = 0; i < memR->addrs_n; i++) {
        if (memR->addrs[i].addr_len == addr_len &&
            memcmp(memR->addrs[i].addr, addr, addr_len) == 0) {
            return &memR->addrs[i];
        }
    }
    return NULL;
}

uint32_t cmt_memr_identity_offences(const cmt_memr_t *memR,
                                    const uint8_t *id, size_t id_len)
{
    const cmt_memr_offender_t *row;

    if (memR == NULL || id == NULL || id_len == 0 || id_len > CMT_MEMR_ID_MAX) {
        return 0;
    }
    row = offender_find(memR, id, id_len);
    return row == NULL ? 0 : row->count;
}

uint32_t cmt_memr_addr_offences(const cmt_memr_t *memR,
                                const uint8_t *addr, size_t addr_len)
{
    const cmt_memr_addr_row_t *row;

    if (memR == NULL || addr == NULL || addr_len == 0 ||
        addr_len > CMT_MEMR_ADDR_MAX) {
        return 0;
    }
    row = addr_find(memR, addr, addr_len);
    return row == NULL ? 0 : row->count;
}

/* The rows belong to the mempool's current height: a change clears both
 * tables, so a height's offences never weigh on the next one. */
static void acct_roll(cmt_memr_t *memR)
{
    if (!memR->acct_height_set || memR->acct_height != memR->mempool->height) {
        memR->offenders_n     = 0;
        memR->addrs_n         = 0;
        memR->acct_height     = memR->mempool->height;
        memR->acct_height_set = true;
    }
}

/* One counted offence by identity `id` from address `addr` (`addr_len` 0 =
 * none). @return true when the peer is over budget: its identity's N+1st
 * offence, its address's cap exceeded, or a NEW identity / address found
 * the table full (treated as exhausted, never given a row). Both rows are
 * updated before the verdict so a disconnect does not hide an offence. */
static bool acct_offence(cmt_memr_t *memR, const uint8_t *id, size_t id_len,
                         const uint8_t *addr, size_t addr_len)
{
    cmt_memr_offender_t *orow = offender_find(memR, id, id_len);
    bool                 over = false;

    if (orow == NULL) {
        if (memR->offenders_n >= memR->limits.table_cap) {
            over = true;                       /* full: a NEW offender    */
        } else {
            orow = &memR->offenders[memR->offenders_n++];
            memset(orow, 0, sizeof(*orow));
            memcpy(orow->id, id, id_len);
            orow->id_len = (uint8_t)id_len;
        }
    }
    if (orow != NULL) {
        if (orow->count < UINT32_MAX) {
            orow->count++;
        }
        if (orow->count > memR->limits.offence_budget) {
            over = true;
        }
    }
    if (addr_len > 0 && memR->limits.addr_budget > 0) {
        cmt_memr_addr_row_t *arow = addr_find(memR, addr, addr_len);

        if (arow == NULL) {
            if (memR->addrs_n >= memR->limits.table_cap) {
                over = true;                   /* full: a NEW address     */
            } else {
                arow = &memR->addrs[memR->addrs_n++];
                memset(arow, 0, sizeof(*arow));
                memcpy(arow->addr, addr, addr_len);
                arow->addr_len = (uint8_t)addr_len;
            }
        }
        if (arow != NULL) {
            if (arow->count < UINT32_MAX) {
                arow->count++;
            }
            if (arow->count > memR->limits.addr_budget) {
                over = true;
            }
        }
    }
    return over;
}

/* :52-55 — InitPeer(peer) */
int cmt_memr_init_peer(cmt_memr_t *memR, int peer_slot)
{
    if (memR == NULL) {
        return CMT_FAULT;
    }
    return cmt_mem_ids_reserve_for_peer(&memR->ids, peer_slot);    /* :53 */
}

/* :64-69 — OnStart() */
int cmt_memr_start(cmt_memr_t *memR)
{
    if (memR == NULL) {
        return CMT_FAULT;
    }
    memR->running = true;
    if (!memR->config->broadcast) {                                /* :65 */
        QGP_LOG_INFO(LOG_TAG, "Tx broadcasting is disabled");      /* :66 */
    }
    return CMT_OK;                                                 /* :68 */
}

int cmt_memr_stop(cmt_memr_t *memR)
{
    size_t i;

    if (memR == NULL) {
        return CMT_FAULT;
    }
    memR->running = false;
    for (i = 0; i < CMT_MEM_MAX_PEERS; i++) {                     /* :216-217, :260-261 */
        routine_end(memR, &memR->peers[i]);
    }
    return CMT_OK;
}

/* :73-91 — GetChannels() */
int cmt_memr_get_channels(const cmt_memr_t *memR,
                          cmt_memr_channel_descriptor_t *out)
{
    cmt_pb_bytes_t           largest;
    cmt_pb_mempool_message_t batch;

    if (memR == NULL || out == NULL || memR->config == NULL) {
        return CMT_FAULT;
    }
    /* :74 — make([]byte, MaxTxBytes): only the LENGTH matters to Size(). */
    largest.data = NULL;
    largest.len  = (size_t)memR->config->max_tx_bytes;
    /* :75-79 — Message{Sum: &Message_Txs{Txs: &Txs{Txs: [largestTx]}}}.
     * The slot fields are set BEFORE `_init`, which preserves exactly
     * those two and zeroes the rest (cmt_pb.c:1901-1914). */
    batch.txs.txs     = &largest;
    batch.txs.txs_cap = 1;
    cmt_pb_mempool_message_init(&batch);
    batch.sum         = CMT_PB_MEMPOOL_MSG_TXS;
    batch.txs.txs_len = 1;

    out->id                    = (uint8_t)CMT_MEM_CHANNEL;         /* :83 */
    out->priority              = 5;                                /* :84 */
    out->recv_message_capacity = cmt_pb_mempool_message_size(&batch); /* :85 */
    return CMT_OK;
}

/* ══ peers (:93-138) ══════════════════════════════════════════════════ */

/* :93-132 — AddPeer(peer) */
int cmt_memr_add_peer(cmt_memr_t *memR, int peer_slot, bool is_persistent,
                      bool is_unconditional)
{
    cmt_memr_peer_t *p;

    if (memR == NULL) {
        return CMT_FAULT;
    }
    if (!slot_ok(peer_slot)) {
        return CMT_REJECT;
    }
    p = &memR->peers[peer_slot];
    if (p->present) {
        /* No reference analogue: a Go peer is a distinct object and the
         * switch adds each once. A slot re-added without removal is the
         * host's defect — CMT_FAULT (node-local). */
        return CMT_FAULT;
    }
    memset(p, 0, sizeof(*p));
    p->present          = true;
    p->is_persistent    = is_persistent;
    p->is_unconditional = is_unconditional;

    if (!memR->config->broadcast) {                                /* :94 */
        return CMT_OK;
    }
    /* :95-130 — the goroutine: choose the semaphore, acquire or wait,
     * then broadcastTxRoutine. */
    p->semaphore = choose_semaphore(memR, p);                      /* :96-104 */
    /* :106-123 — `peerSemaphore.Acquire(ctxTimeout, 1)` (:113), which is
     * golang.org/x/sync v0.11.0 semaphore.go:38-107: the caller takes a
     * slot AT ONCE only if capacity is free AND `s.waiters.Len() == 0`
     * (:52); otherwise it is appended to the BACK of the waiter list
     * (:69-71) and is granted by `Release` → `notifyWaiters` from the
     * FRONT (:122-160). So a peer that arrives after a slot was freed but
     * while another peer is still waiting does NOT overtake it. Here the
     * waiter list is the set of WAITING slots and the tick serves it in
     * ascending slot order (R3-M-6); the newcomer joins it. The
     * `for peer.IsRunning()` loop with the 30 s timeout and `continue`
     * (:107-118) has NO counterpart: in Go it only stops a peer that
     * disconnected before acquiring from blocking forever, and here
     * `cmt_memr_remove_peer` clears the WAITING state structurally —
     * DEVIATION, labelled in the header. `&&` keeps the acquire from
     * running (it counts) when a waiter exists. */
    if (p->semaphore == CMT_MEMR_SEM_NONE ||
        (!semaphore_has_waiters(memR, p->semaphore) &&              /* semaphore.go:52 */
         semaphore_try_acquire(memR, p->semaphore))) {             /* :113 */
        routine_start(memR, peer_slot, p);                         /* :129 */
    } else {
        p->state = CMT_MEMR_ROUTINE_WAITING;                       /* :107-123, semaphore.go:69-71 */
    }
    return CMT_OK;
}

/* :135-138 — RemovePeer(peer, _) */
int cmt_memr_remove_peer(cmt_memr_t *memR, int peer_slot)
{
    cmt_memr_peer_t *p;
    int              rc;

    if (memR == NULL) {
        return CMT_FAULT;
    }
    if (!slot_ok(peer_slot)) {
        return CMT_REJECT;
    }
    rc = cmt_mem_ids_reclaim(&memR->ids, peer_slot);               /* :136 */
    if (rc != CMT_OK) {
        return rc;
    }
    p = &memR->peers[peer_slot];
    routine_end(memR, p);                                          /* :137 */
    p->present = false;
    return CMT_OK;
}

/* ══ cometbft@v0.38.26 mempool/reactor.go:140-146 — FilterMsgBytes ═══ */

int cmt_memr_filter_msg_bytes(const cmt_memr_t *memR, uint8_t channel_id,
                              const uint8_t *bytes, size_t len,
                              cmt_pb_mempool_filter_err_t *out_err)
{
    if (out_err != NULL) {
        *out_err = CMT_PB_MEMPOOL_FILTER_OK;
    }
    if (memR == NULL || memR->config == NULL || (bytes == NULL && len != 0)) {
        return CMT_FAULT;
    }
    if (channel_id != (uint8_t)CMT_MEM_CHANNEL || len == 0) {      /* :142 */
        return CMT_OK;                                             /* :143 */
    }
    return cmt_pb_mempool_filter_msg_bytes(bytes, len,
                                           memR->config->max_tx_bytes,
                                           memR->config->max_batch_bytes,
                                           out_err);               /* :145 */
}

/* ══ receive (:150-187) ═══════════════════════════════════════════════ */

int cmt_memr_receive(cmt_memr_t *memR, int peer_slot,
                     const uint8_t *bytes, size_t len,
                     const uint8_t *peer_p2p_id, size_t peer_p2p_id_len)
{
    cmt_pb_mempool_message_t    msg;
    const cmt_pb_mempool_txs_t *txs;
    cmt_mem_tx_info_t           info;
    cmt_pb_mempool_filter_err_t ferr;
    size_t                      k;
    int                         frc;
    bool                        exempt;
    bool                        account;
    uint8_t                     addr[CMT_MEMR_ADDR_MAX];
    size_t                      addr_len = 0;

    if (memR == NULL || (bytes == NULL && len != 0)) {
        return CMT_FAULT;
    }
    if (memR->host == NULL || memR->host->stop_peer_for_error == NULL) {
        return CMT_FAULT;
    }
    if (!slot_ok(peer_slot)) {
        return CMT_REJECT;
    }

    /* The transport's RecvMessageCapacity (header), then p2p/peer.go
     * :415-420 (unmarshal) and :425-430 (Unwrap): a failure stops the
     * peer for error. */
    if (len > memR->recv_message_capacity) {
        QGP_LOG_ERROR(LOG_TAG, "mempool message of %zu bytes exceeds the"
                      " channel capacity %zu; stopping peer %d", len,
                      memR->recv_message_capacity, peer_slot);
        memR->host->stop_peer_for_error(memR->host->ctx, peer_slot);
        return CMT_REJECT;
    }
    /* cometbft@v0.38.26 p2p/peer.go:408-413 (#5946) — "give reactors a
     * chance to reject the raw bytes before unmarshalling": the mempool
     * reactor's MsgBytesFilter (reactor.go:140-146) runs on the raw
     * bytes, and a refusal panics into the connection's recover, which
     * stops the peer. Folded here with the unmarshal and Unwrap that
     * follow it in onReceive (header "RECEIVE"). PEER-REACHABLE →
     * stop_peer_for_error + CMT_REJECT. Since the re-pin a `Txs` with no
     * entry, an EMPTY entry, or an entry above max_tx_bytes disconnects
     * the sender here, before the decode, instead of reaching :155-158 /
     * CheckTx. */
    frc = cmt_memr_filter_msg_bytes(memR, (uint8_t)CMT_MEM_CHANNEL,
                                    bytes, len, &ferr);
    if (frc == CMT_FAULT) {
        return CMT_FAULT;
    }
    if (frc != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "rejected msg on chID %#x from peer %d "
                      "(filter reason %d); stopping peer",
                      (unsigned)CMT_MEM_CHANNEL, peer_slot,
                      (int)ferr);                        /* peer.go:411 */
        memR->host->stop_peer_for_error(memR->host->ctx, peer_slot);
        return CMT_REJECT;
    }
    memR->arena.used = 0;
    msg.txs.txs     = memR->rx_slots;      /* slots first: `_init` keeps them */
    msg.txs.txs_cap = memR->rx_slots_cap;
    cmt_pb_mempool_message_init(&msg);
    if (cmt_pb_mempool_message_unmarshal(bytes, len, &msg,
                                         &memR->arena) != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "unmarshaling mempool message from peer %d"
                      " failed; stopping peer", peer_slot);        /* peer.go:419 */
        memR->host->stop_peer_for_error(memR->host->ctx, peer_slot);
        return CMT_REJECT;
    }
    if (cmt_pb_mempool_message_unwrap(&msg, &txs) != CMT_OK) {
        /* peer.go:428 "unwrapping message", and reactor.go:180-183's
         * default branch: the same host row either way. */
        QGP_LOG_ERROR(LOG_TAG, "unknown message type from peer %d;"
                      " stopping peer", peer_slot);                /* :181 */
        memR->host->stop_peer_for_error(memR->host->ctx, peer_slot); /* :182 */
        return CMT_REJECT;
    }

    /* :151 debug log; :153 — the Txs branch. The empty-Txs test below is
     * kept as the reference keeps it (v0.38.26 :155-158), and it is
     * reachable from the wire: the filter above refuses a message with no
     * entry in ANY of its Txs submessages, but the decode keeps only the
     * LAST one (oneof, types.pb.go:447-451), so a non-empty Txs followed
     * by an empty one arrives here — in the reference too (header
     * "RECEIVE"). One ERROR line, no other effect. */
    if (txs->txs_len == 0) {                                       /* :155 */
        QGP_LOG_ERROR(LOG_TAG, "received empty txs from peer %d",
                      peer_slot);                                  /* :156 */
        return CMT_OK;                                             /* :157 */
    }
    info.sender_id         = cmt_mem_ids_get_for_peer(&memR->ids, peer_slot); /* :159 */
    info.sender_p2p_id     = peer_p2p_id;                          /* :160-162 */
    info.sender_p2p_id_len = (peer_p2p_id == NULL) ? 0 : peer_p2p_id_len;

    /* BUGS.md Z-39 — who is this peer for the accounting? An exempt peer
     * (the host's row) is neither counted nor capped. Accounting needs the
     * authenticated identity and a refusal classifier; without either the
     * peer is capped (work) but not counted. */
    exempt = memR->host->peer_exempt != NULL &&
             memR->host->peer_exempt(memR->host->ctx, peer_slot);
    account = memR->limits.offence_budget > 0 && !exempt &&
              memR->host->refusal_counts != NULL && peer_p2p_id != NULL &&
              peer_p2p_id_len > 0 && peer_p2p_id_len <= CMT_MEMR_ID_MAX;
    if (account) {
        acct_roll(memR);
        if (memR->host->peer_addr != NULL && memR->limits.addr_budget > 0) {
            addr_len = memR->host->peer_addr(memR->host->ctx, peer_slot,
                                             addr);
            if (addr_len > CMT_MEMR_ADDR_MAX) {
                addr_len = 0;
            }
        }
    }

    for (k = 0; k < txs->txs_len; k++) {                           /* :165 */
        cmt_mem_error_t             err;
        cmt_mem_response_check_tx_t res;
        int                         rc;

        /* Z-39 C1 (2): the host's per-height work cap, read BEFORE
         * CheckTx, for non-exempt gossip only. A dropped tx never enters
         * the duplicate cache; it is no offence and no disconnect. */
        if (memR->host->gossip_begin != NULL &&
            !memR->host->gossip_begin(memR->host->ctx, !exempt)) {
            QGP_LOG_DEBUG(LOG_TAG, "work cap reached: tx dropped before"
                          " CheckTx (peer %d, len %zu)", peer_slot,
                          txs->txs[k].len);
            continue;
        }
        rc = cmt_mem_check_tx(memR->mempool, txs->txs[k].data,
                              txs->txs[k].len, &info, &res, &err); /* :167 */
        if (memR->host->gossip_end != NULL) {
            memR->host->gossip_end(memR->host->ctx);
        }
        if (rc == CMT_FAULT) {
            return CMT_FAULT;
        }
        /* Z-39: a served CheckTx (rc OK) that the application refused,
         * with a code the host counts, is one offence. `res` is zero for
         * every refusal that never reached the application (in cache,
         * mempool full, pre-check), so those are never counted. */
        if (account && rc == CMT_OK && res.code != CMT_MEM_CODE_TYPE_OK &&
            memR->host->refusal_counts(memR->host->ctx, res.code)) {
            if (acct_offence(memR, peer_p2p_id, peer_p2p_id_len, addr,
                             addr_len)) {
                /* the height and the identity's count are what the stagef
                 * flood scenario reads (test_cmt_mempool_flood.sh) */
                QGP_LOG_WARN(LOG_TAG, "peer %d is over its refusal budget"
                             " (code %u, height %lld, identity offences %u);"
                             " stopping peer", peer_slot, (unsigned)res.code,
                             (long long)memR->mempool->height,
                             (unsigned)cmt_memr_identity_offences(
                                 memR, peer_p2p_id, peer_p2p_id_len));
                memR->host->stop_peer_for_error(memR->host->ctx, peer_slot);
                return CMT_REJECT;
            }
        }
        if (rc == CMT_REJECT) {                                    /* :168 */
            switch (err.kind) {
            case CMT_MEM_ERR_TX_IN_CACHE:                          /* :170 */
                QGP_LOG_DEBUG(LOG_TAG, "Tx already exists in cache (len %zu)",
                              txs->txs[k].len);                    /* :171 */
                break;
            case CMT_MEM_ERR_MEMPOOL_IS_FULL:                      /* :172 */
                QGP_LOG_DEBUG(LOG_TAG, "mempool is full: number of txs %lld"
                              " (max: %lld), total txs bytes %lld (max:"
                              " %lld)", (long long)err.num_txs,
                              (long long)err.max_txs,
                              (long long)err.txs_bytes,
                              (long long)err.max_txs_bytes);       /* :174 */
                break;
            default:                                               /* :175 */
                QGP_LOG_INFO(LOG_TAG, "Could not check tx (len %zu, err"
                             " kind %d)", txs->txs[k].len,
                             (int)err.kind);                       /* :176 */
                break;
            }
        }
    }
    /* :186 — "broadcasting happens from go routines per peer" */
    return CMT_OK;
}

/* ══ broadcastTxRoutine (:195-264) as a tick ══════════════════════════ */

/* One peer's pass. `now_ns` is the clock read once per tick. Returns
 * CMT_OK; CMT_FAULT on a NULL host row. */
static int routine_pass(cmt_memr_t *memR, int slot, cmt_memr_peer_t *p,
                        int64_t now_ns, int64_t *earliest, bool *has_earliest)
{
    const cmt_memr_host_t *host = memR->host;

    for (;;) {                                                     /* :199 */
        bool                known;
        int64_t             peer_h;
        const cmt_mem_tx_t *mem_tx;

        /* :200-203 — reactor or peer stopped: the routine returns. */
        if (!memR->running || !p->present) {
            routine_end(memR, p);
            return CMT_OK;
        }

        /* Parked in the select of :254-262: resume there. Ready →
         * advance (:257) and go round to :199; not ready → still
         * parked, the pass ends. The element the routine sits on has
         * already been sent (or skipped) and is not looked at again. */
        if (p->waiting_next) {
            if (!cmt_clist_elem_next_wait_ready(p->next)) {        /* :255 */
                return CMT_OK;
            }
            p->waiting_next = false;
            peer_set_next(p, cmt_clist_elem_next(p->next));        /* :257 */
            continue;
        }

        /* R3-M-1 — a sleep still in force ends the pass. */
        if (p->sleeping) {
            if (now_ns < p->not_before_ns) {
                if (!*has_earliest || p->not_before_ns < *earliest) {
                    *earliest     = p->not_before_ns;
                    *has_earliest = true;
                }
                return CMT_OK;
            }
            p->sleeping = false;
        }

        /* :205-219 — no cursor: wait for a tx, start from the front. */
        if (p->next == NULL) {
            cmt_clist_elem_t *front = cmt_mem_txs_front(memR->mempool); /* :211 */

            if (front == NULL) {
                return CMT_OK;   /* :210 — TxsWaitChan: next tick re-reads */
            }
            peer_set_next(p, front);
        }

        /* :221-231 — the peer must have a state. */
        known  = false;
        peer_h = host->peer_height(host->ctx, slot, &known);       /* :222 */
        if (!known) {                                              /* :223 */
            p->sleeping      = true;                               /* :229 */
            p->not_before_ns = now_ns + CMT_MEMR_PEER_CATCHUP_SLEEP_NS;
            continue;                                              /* :230 */
        }

        /* :233-238 — a peer more than one block behind waits. */
        mem_tx = (const cmt_mem_tx_t *)cmt_clist_elem_value(p->next); /* :234 */
        if (mem_tx == NULL) {
            return CMT_FAULT;
        }
        if (peer_h < cmt_mem_tx_height(mem_tx) - 1) {              /* :235 */
            p->sleeping      = true;                               /* :236 */
            p->not_before_ns = now_ns + CMT_MEMR_PEER_CATCHUP_SLEEP_NS;
            continue;                                              /* :237 */
        }

        /* :240-252 — one tx per message; not back to its sender. */
        if (!cmt_mem_tx_is_sender(mem_tx, p->peer_id)) {           /* :243 */
            cmt_pb_bytes_t           one;
            cmt_pb_mempool_message_t env;
            size_t                   n = 0;
            bool                     success = false;

            one.data = mem_tx->tx;
            one.len  = mem_tx->tx_len;
            env.txs.txs     = &one;        /* slots first: `_init` keeps them */
            env.txs.txs_cap = 1;
            cmt_pb_mempool_message_init(&env);
            env.sum         = CMT_PB_MEMPOOL_MSG_TXS;               /* :244-247, peer.go:277-279 Wrap */
            env.txs.txs_len = 1;
            if (cmt_pb_mempool_message_marshal(&env, memR->tx_buf,
                                               memR->tx_buf_cap,
                                               &n) == CMT_OK) {    /* peer.go:280 */
                success = host->send(host->ctx, slot,
                                     (uint8_t)CMT_MEM_CHANNEL,
                                     memR->tx_buf, n);             /* :244, peer.go:285 */
            } else {
                QGP_LOG_ERROR(LOG_TAG, "marshaling message to send");  /* peer.go:282 */
            }
            if (!success) {                                        /* :248 */
                p->sleeping      = true;                           /* :249 */
                p->not_before_ns = now_ns + CMT_MEMR_PEER_CATCHUP_SLEEP_NS;
                continue;                                          /* :250 */
            }
        }

        /* :254-262 — wait for the next element: park in the select when
         * it is not there yet; otherwise advance and go round. */
        if (!cmt_clist_elem_next_wait_ready(p->next)) {            /* :255 */
            p->waiting_next = true;
            return CMT_OK;   /* the pass ends; next tick resumes here */
        }
        peer_set_next(p, cmt_clist_elem_next(p->next));            /* :257 */
    }
}

int cmt_memr_tick(cmt_memr_t *memR, int64_t *out_next_deadline_ns,
                  bool *out_has_deadline)
{
    int64_t    now_ns;
    int64_t    earliest     = 0;
    bool       has_earliest = false;
    size_t     i;

    if (out_has_deadline != NULL) {
        *out_has_deadline = false;
    }
    if (out_next_deadline_ns != NULL) {
        *out_next_deadline_ns = 0;
    }
    if (memR == NULL || memR->host == NULL) {
        return CMT_FAULT;
    }
    if (memR->host->send == NULL || memR->host->peer_height == NULL ||
        memR->host->mono == NULL) {
        return CMT_FAULT;
    }
    /* The three sleeps' clock: monotonic (header, R3-M-1). */
    if (memR->host->mono(memR->host->ctx, &now_ns) != CMT_OK) {
        return CMT_FAULT;
    }

    for (i = 0; i < CMT_MEM_MAX_PEERS; i++) {
        cmt_memr_peer_t *p = &memR->peers[i];
        int              rc;

        if (!p->present) {
            continue;
        }
        /* :106-123 — a routine blocked on the semaphore. This loop IS
         * the library's `notifyWaiters` (semaphore.go:133-160), run at
         * the tick instead of at Release: the waiter list is the set of
         * WAITING slots, walked from the front — ascending slot order,
         * R3-M-6 — and each is granted on capacity alone (:141, :156);
         * with unit weights, the first waiter that finds no capacity
         * means none after it can either (the `break` of :153). */
        if (p->state == CMT_MEMR_ROUTINE_WAITING) {
            if (!memR->running) {                                  /* :107 peer.IsRunning, and the reactor's quit */
                routine_end(memR, p);
                continue;
            }
            if (!semaphore_try_acquire(memR, p->semaphore)) {      /* :113; semaphore.go:141 */
                continue;                                          /* :116-118 */
            }
            routine_start(memR, (int)i, p);                        /* :122, :129; semaphore.go:156-158 */
        }
        if (p->state != CMT_MEMR_ROUTINE_RUNNING) {
            continue;
        }
        rc = routine_pass(memR, (int)i, p, now_ns, &earliest, &has_earliest);
        if (rc != CMT_OK) {
            return rc;
        }
    }
    if (out_has_deadline != NULL) {
        *out_has_deadline = has_earliest;
    }
    if (out_next_deadline_ns != NULL && has_earliest) {
        *out_next_deadline_ns = earliest;
    }
    return CMT_OK;
}

cmt_memr_routine_state_t cmt_memr_peer_routine_state(const cmt_memr_t *memR,
                                                     int peer_slot)
{
    if (memR == NULL || !slot_ok(peer_slot)) {
        return CMT_MEMR_ROUTINE_NONE;
    }
    return memR->peers[peer_slot].state;
}

const cmt_clist_elem_t *cmt_memr_peer_cursor(const cmt_memr_t *memR,
                                             int peer_slot)
{
    if (memR == NULL || !slot_ok(peer_slot)) {
        return NULL;
    }
    return memR->peers[peer_slot].next;
}
