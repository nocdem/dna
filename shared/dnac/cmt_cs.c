/**
 * @file shared/dnac/cmt_cs.c
 * @brief cometbft @v0.38.26 `consensus/state.go` ported to C.
 *
 * The design, the ownership rules, the panic rule and the reference pins
 * are in cmt_cs.h. Every function below carries the Go function and line
 * range it ports; every `panic` site carries its class (REJECT or FAULT)
 * and the reason. Functions appear in the reference's own order.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "dnac/cmt_cs.h"

/* The state machine calls SafeSubInt32 (state.go:1069) and SafeAddInt32
 * (:1092) directly; cmt_cs.h does not pull them in because no type in its
 * interface needs them. */
#include "dnac/cmt_safemath.h"

#include "crypto/utils/qgp_log.h"
#include "crypto/sign/qgp_dilithium.h"

#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <limits.h>

#define LOG_TAG "CMT_CS"

/* ══════════════════════════════════════════════════════════════════════
 * The fail point — libs/fail/fail.go:9-47
 * ══════════════════════════════════════════════════════════════════════ */

#ifdef QGP_FAULT_INJECT

/** libs/fail/fail.go:26 — `var callIndex int`, the process-global counter
 *  that indexes Fail calls. */
static int g_cs_fail_call_index = 0;

/** libs/fail/fail.go:9-23 — `envSet()`. Returns the parsed index, or -1
 *  when the variable is unset (:12-14) or does not parse (:17-20). Go's
 *  `strconv.Atoi` rejects trailing rubbish and overflow, which is why
 *  this uses `strtol` with an end pointer rather than `atoi`. */
static int cs_fail_env_set(void)
{
    const char *s;
    char       *end;
    long        v;

    s = getenv("FAIL_TEST_INDEX");                              /* :10    */
    if (s == NULL || *s == '\0') {
        return -1;                                              /* :12-14 */
    }
    errno = 0;
    end   = NULL;
    v     = strtol(s, &end, 10);
    if (end == s || end == NULL || *end != '\0' || errno != 0 ||
        v > (long)INT_MAX || v < (long)INT_MIN) {
        return -1;                                              /* :17-20 */
    }
    return (int)v;                                              /* :22    */
}

void cmt_cs_fail_point(void)
{
    int to_fail;

    to_fail = cs_fail_env_set();                                /* :29    */
    if (to_fail < 0) {
        return;                       /* :30-32 — note: NO increment here */
    }
    if (g_cs_fail_call_index == to_fail) {                      /* :34    */
        /* fail.go:42-43 — the reference prints to stdout and exits 1. The
         * project forbids printf outside tests, so the same text goes to
         * the log; the EXIT is what the fail point is for. */
        QGP_LOG_ERROR(LOG_TAG, "*** fail-test %d ***", g_cs_fail_call_index);
        exit(1);
    }
    g_cs_fail_call_index++;                                     /* :38    */
}

#endif /* QGP_FAULT_INJECT */

/* ══════════════════════════════════════════════════════════════════════
 * C-only helpers
 * ══════════════════════════════════════════════════════════════════════ */

/* Go `time.Time.After` and `t.Add(d)` were static here as cs_time_after /
 * cs_time_add_ns; they moved, bodies unchanged, to cmt_time.{h,c} as
 * cmt_time_after / cmt_time_add_ns so the light verifier
 * (cmt_light_verifier.c) uses the same two functions. */

/**
 * Go `a.Sub(b)` as a nanosecond count — state.go:558 and :1028.
 *
 * ⚠ STATED LIMIT, not a guess. Go's `time.Time.Sub` is in the Go standard
 * library, which is NOT in the pinned tarball, so its behaviour at the
 * extremes of the range was not read and is not reproduced from memory.
 * What is written here is the wrapping int64 difference of the two
 * UnixNano values (cmt_time.h:152-163 defines that wrap), which is the
 * exact nanosecond difference for every pair of instants where neither
 * UnixNano overflows — roughly [1677-09-21, 2262-04-11]. Both call sites
 * subtract two instants seconds apart, so the difference is exact there.
 * Behaviour outside that window is UNKNOWN and is raised as a QUESTION in
 * this wave's report rather than invented here.
 */
static int64_t cs_time_sub_ns(cmt_time_t a, cmt_time_t b)
{
    uint64_t x;

    x = (uint64_t)cmt_time_unix_nano(a) - (uint64_t)cmt_time_unix_nano(b);
    return (int64_t)x;
}

/** The node's own peer id — the reference's `""` (state.go:479, :839). */
static bool cs_peer_is_self(const cmt_peer_id_t *p)
{
    cmt_peer_id_t self;

    self = cmt_peer_id_self();
    return cmt_peer_id_equals(p, &self);
}

/** `cmt_msg_info_t`'s wire-shaped peer id as the vote sets' peer id.
 *  `peer_id_len == 0` is the reference's `""` (cmt_msgs.h:241-245). */
static int cs_peer_of_msg(const cmt_msg_info_t *mi, cmt_peer_id_t *out)
{
    if (mi == NULL || out == NULL) {
        return CMT_FAULT;
    }
    if (mi->peer_id_len == 0u) {
        *out = cmt_peer_id_self();
        return CMT_OK;
    }
    if (mi->peer_id_len != sizeof(out->id)) {
        /* PEER-REACHABLE → CMT_REJECT. Nothing between 0 and 32 is a peer
         * id (cmt_msgs.h:245); a decoder that produced one gave us a
         * message we cannot attribute, so we refuse the message. */
        return CMT_REJECT;
    }
    memcpy(out->id, mi->peer_id, sizeof(out->id));
    return CMT_OK;
}

/** The reverse: a peer id as a message's id field. */
static void cs_msg_set_peer(cmt_msg_info_t *mi, const cmt_peer_id_t *p)
{
    if (p == NULL || cs_peer_is_self(p)) {
        mi->peer_id_len = 0u;
        memset(mi->peer_id, 0, sizeof(mi->peer_id));
        return;
    }
    memcpy(mi->peer_id, p->id, sizeof(p->id));
    mi->peer_id_len = sizeof(p->id);
}

/* ── the two message rings (state.go:110, :111, :168, :169) ─────────── */

/**
 * PACKAGE C2e (register R3-A-5): the ONE variable-length payload a
 * queued message's kind can carry, named so `cs_q_push` can copy it
 * rather than merely repeat the descriptor it was handed — the arena the
 * bytes were decoded into (`cmt_conr_receive`'s `recv_arena`) is reset on
 * the VERY NEXT call, so nothing may still point into it once this
 * message is queued. NULL for every other kind: nothing to copy.
 */
static const cmt_pb_bytes_t *cs_q_payload_of(const cmt_msg_info_t *mi)
{
    switch (mi->msg.kind) {
    case CMT_PB_CONS_MSG_BLOCK_PART:
        return &mi->msg.u.block_part.part.bytes;             /* :1675     */
    case CMT_PB_CONS_MSG_VOTE:
        if (!mi->msg.u.vote.has_vote) {
            return NULL;                    /* :1701 — nil vote, nothing  */
        }
        return &mi->msg.u.vote.vote.extension;                /* field 9  */
    default:
        return NULL;
    }
}

/** Repoints the SAME field `cs_q_payload_of` read. Kept beside it so the
 *  getter and the setter can never disagree on which field they mean. */
static void cs_q_payload_set(cmt_msg_info_t *mi, const uint8_t *data,
                             size_t len)
{
    switch (mi->msg.kind) {
    case CMT_PB_CONS_MSG_BLOCK_PART:
        mi->msg.u.block_part.part.bytes.data = data;
        mi->msg.u.block_part.part.bytes.len  = len;
        return;
    case CMT_PB_CONS_MSG_VOTE:
        mi->msg.u.vote.vote.extension.data = data;
        mi->msg.u.vote.vote.extension.len  = len;
        return;
    default:
        return;
    }
}

/**
 * PACKAGE C2e (register R3-A-5): THE QUEUE OWNS WHAT IT QUEUES. One
 * allocation, the payload bytes right after the struct — `mem_tx_new`'s
 * own idiom (cmt_mem.c:240-262) — freed together with the element by
 * whichever `cs_q_pop` caller frees it. `extra` is a length the wire
 * already bounded (a BlockPart's `bytes` by CMT_BLOCK_PART_SIZE_BYTES,
 * Part.ValidateBasic's ErrPartTooBig; a Vote's `extension` by the
 * channel's own message cap), never attacker-controlled beyond that.
 * Transient `malloc` failure here is CMT_FAULT, as elsewhere in this
 * file. This is the ONE site every queue push goes through
 * (`cs_input`, `cs_send_internal_message`), so no call site can forget
 * the copy.
 */
static int cs_q_push(cmt_msg_info_t **ring, size_t *head, size_t *len,
                     const cmt_msg_info_t *mi)
{
    cmt_msg_info_t       *copy;
    const cmt_pb_bytes_t *payload;
    size_t                extra;

    if (*len >= (size_t)CMT_CS_MSG_QUEUE_SIZE) {
        return CMT_REJECT;                        /* the caller decides   */
    }
    payload = cs_q_payload_of(mi);
    extra   = (payload != NULL) ? payload->len : 0u;
    copy = (cmt_msg_info_t *)malloc(sizeof(*copy) + extra);
    if (copy == NULL) {
        return CMT_FAULT;             /* allocation failure = FAULT       */
    }
    *copy = *mi;
    if (payload != NULL) {
        if (extra != 0u) {
            uint8_t *dst = (uint8_t *)(copy + 1);

            memcpy(dst, payload->data, extra);
            cs_q_payload_set(copy, dst, extra);
        } else {
            cs_q_payload_set(copy, NULL, 0u);
        }
    }
    ring[(*head + *len) % (size_t)CMT_CS_MSG_QUEUE_SIZE] = copy;
    *len += 1u;
    return CMT_OK;
}

static cmt_msg_info_t *cs_q_pop(cmt_msg_info_t **ring, size_t *head,
                                size_t *len)
{
    cmt_msg_info_t *mi;

    if (*len == 0u) {
        return NULL;
    }
    mi    = ring[*head];
    ring[*head] = NULL;
    *head = (*head + 1u) % (size_t)CMT_CS_MSG_QUEUE_SIZE;
    *len -= 1u;
    return mi;
}

static void cs_q_drain(cmt_msg_info_t **ring, size_t *head, size_t *len)
{
    cmt_msg_info_t *mi;

    while ((mi = cs_q_pop(ring, head, len)) != NULL) {
        free(mi);
    }
}

/* ── the three block slots and three part-set slots (cmt_cs.h) ──────── */

/**
 * Take a block slot no name points at, per "OWNERSHIP" (1). The caller
 * MUST have cleared the name it is about to overwrite first.
 *
 * @return CMT_OK; CMT_FAULT when all three are named — NODE-LOCAL, because
 *         the derivation (three names, therefore at most three live
 *         objects) says it cannot happen and a wrong answer here would
 *         corrupt a block another name still refers to.
 */
static int cs_take_block_slot(cmt_cs_t *cs, cmt_block_t **out)
{
    size_t i;

    for (i = 0; i < (size_t)CMT_CS_BLOCK_SLOTS; i++) {
        cmt_block_t *b = &cs->slots->blocks[i];

        if (b != cs->rs.proposal_block && b != cs->rs.locked_block &&
            b != cs->rs.valid_block) {
            memset(b, 0, sizeof(*b));
            *out = b;
            return CMT_OK;
        }
    }
    QGP_LOG_ERROR(LOG_TAG, "no free block slot: all three are named");
    return CMT_FAULT;
}

/** As `cs_take_block_slot`, for part sets; hands back the INDEX because
 *  the caller needs `slots->parts[i]` and `slots->payload[i]` too. */
static int cs_take_part_slot(cmt_cs_t *cs, size_t *out_idx)
{
    size_t i;

    for (i = 0; i < (size_t)CMT_CS_BLOCK_SLOTS; i++) {
        cmt_part_set_t *ps = &cs->slots->part_sets[i];

        if (ps != cs->rs.proposal_block_parts &&
            ps != cs->rs.locked_block_parts &&
            ps != cs->rs.valid_block_parts) {
            memset(ps, 0, sizeof(*ps));
            *out_idx = i;
            return CMT_OK;
        }
    }
    QGP_LOG_ERROR(LOG_TAG, "no free part-set slot: all three are named");
    return CMT_FAULT;
}

/**
 * `types.NewPartSetFromHeader(header)` (state.go:1548, :1642, :1940,
 * :2292) into a free slot. The caller clears the name first; this sets it.
 */
static int cs_new_part_set_from_header(cmt_cs_t *cs,
                                       const cmt_part_set_header_t *header,
                                       cmt_part_set_t **out)
{
    size_t idx;
    int    rc;

    rc = cs_take_part_slot(cs, &idx);
    if (rc != CMT_OK) {
        return rc;
    }
    if (cs->slots->parts[idx] == NULL) {
        /* NODE-LOCAL: the host promised this array in cmt_cs_slots_t. */
        QGP_LOG_ERROR(LOG_TAG, "part-set slot %zu has no parts array", idx);
        return CMT_FAULT;
    }
    rc = cmt_new_part_set_from_header(header, cs->slots->parts[idx],
                                      cs->slots->parts_cap[idx],
                                      &cs->slots->part_sets[idx]);
    if (rc != CMT_OK) {
        return rc;
    }
    /* PACKAGE C2e, register R3-A-5: bind the slot's payload store when the
     * host provided one (cmt_cs.h's field comment on `part_bytes`);
     * `part_bytes[idx] == NULL` is "no store, old descriptor behaviour",
     * NOT a fault — an off-whitelist caller with its own zeroed
     * `cmt_cs_slots_t` (e.g. a unit test) never sets this and keeps
     * today's contract unchanged. */
    if (cs->slots->part_bytes[idx] != NULL) {
        rc = cmt_part_set_bind_payload_store(&cs->slots->part_sets[idx],
                                             cs->slots->part_bytes[idx],
                                             cs->slots->part_bytes_cap[idx],
                                             (uint32_t)CMT_BLOCK_PART_SIZE_BYTES);
        if (rc != CMT_OK) {
            return rc;
        }
    }
    *out = &cs->slots->part_sets[idx];
    return CMT_OK;
}

/**
 * What the four `NewPartSetFromHeader` sites do when the BOUND refuses
 * the header — `total` above CMT_PART_SET_MAX_PARTS, or above the slot's
 * `parts_cap` (cmt_part_set.c:276-282).
 *
 * The reference has no such path: `types.NewPartSetFromHeader` allocates
 * whatever `Total` asks for and dies on an absurd one. The bound is this
 * port's own, so there is no reference line to port, and the answer is
 * the operator's (atlas-dec-b02c8de1f52854b20dbfd64f6c987b34 item 2,
 * ruling "b"; deviation register R3-AUD-10): log the refusal ONCE at
 * ERROR, leave BOTH names NULL, and COMPLETE the step the reference
 * completes — the round goes on, this node simply has no proposal block
 * for it. Through wave R3 W1 the site returned early with the names half
 * cleared and the REJECT was dropped by the caller's FAULT-only filter,
 * so the node neither precommitted nil nor advanced its step.
 */
static void cs_part_set_bound_refused(const char *site,
                                      const cmt_part_set_header_t *header)
{
    /* The refusal can come from any of cmt_part_set.c:276-291's three
     * tests — Total above CMT_PART_SET_MAX_PARTS, Total above the slot's
     * parts_cap, or a hash longer than CMT_TMHASH_SIZE — and the
     * constructor does not say which, so the log names all three rather
     * than naming one bound that may not be the one that fired
     * (verifier A, 2026-09-15). */
    QGP_LOG_ERROR(LOG_TAG,
                  "%s: refused a part set header (Total %u, hash %u B) — "
                  "above CMT_PART_SET_MAX_PARTS %d, above the slot's "
                  "parts_cap, or a bad hash length; no proposal block "
                  "this round",
                  site, (unsigned)header->total, (unsigned)header->hash_len,
                  (int)CMT_PART_SET_MAX_PARTS);
}

/**
 * The reference's transitions return NOTHING (state.go:1048, :1135,
 * :1314, :1437, :1591 …), so a CMT_REJECT out of one of them is a refusal
 * this port invented — today only `cs_part_set_bound_refused`'s. The
 * caller carries on exactly as the reference does, but the refusal is NOT
 * SWALLOWED: the FAULT-only filters used to drop it without a word.
 */
static void cs_note_transition_refusal(const char *what, int rc)
{
    if (rc != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "%s refused (rc %d); the round continues",
                      what, rc);
    }
}

/** The index of a part-set slot, so its payload buffer can be reached. */
static int cs_part_slot_index(const cmt_cs_t *cs, const cmt_part_set_t *ps,
                              size_t *out)
{
    size_t i;

    for (i = 0; i < (size_t)CMT_CS_BLOCK_SLOTS; i++) {
        if (ps == &cs->slots->part_sets[i]) {
            *out = i;
            return CMT_OK;
        }
    }
    return CMT_FAULT;   /* NODE-LOCAL: a part set that is not in the slots */
}

/* ── the validator-set copy of state.go:1068 ────────────────────────── */

/**
 * `validators = validators.Copy(); validators.IncrementProposerPriority(n)`
 * (state.go:1068-1069), which is `CopyIncrementProposerPriority`
 * (validator_set.go:122-126).
 *
 * The destination alternates between two buffers so that a copy is never
 * its own source; `rs.validators` may already point at one of them from
 * an earlier round of the same height.
 */
static int cs_copy_increment_validators(cmt_cs_t *cs, int32_t times)
{
    size_t dst;
    int    rc;

    dst = cs->vals_next;
    if (cs->rs.validators == &cs->vals_buf[dst]) {
        dst = 1u - dst;
    }
    rc = cmt_validator_set_init(&cs->vals_buf[dst], cs->vals_buf_storage[dst],
                                (size_t)CMT_VALSET_MAX);
    if (rc != CMT_OK) {
        return rc;
    }
    rc = cmt_validator_set_copy_increment_proposer_priority(
            cs->rs.validators, &cs->vals_buf[dst], times);
    if (rc != CMT_OK) {
        return rc;
    }
    cs->rs.validators = &cs->vals_buf[dst];
    cs->vals_next     = 1u - dst;
    return CMT_OK;
}

/* ── the ticker's action, applied to the host's timer ───────────────── */

static int cs_apply_ticker_action(cmt_cs_t *cs,
                                  const cmt_ticker_action_t *action)
{
    int rc;

    if (action->cancel_previous) {
        /* ticker.go:88-90 — stop AND discard an undelivered expiry. */
        rc = cs->host.timer_disarm(cs->host_ctx);
        if (rc != CMT_OK) {
            return CMT_FAULT;   /* NODE-LOCAL: our own timer refused us   */
        }
    }
    if (action->arm) {
        rc = cs->host.timer_arm(cs->host_ctx, action->duration); /* :126  */
        if (rc != CMT_OK) {
            return CMT_FAULT;
        }
    }
    return CMT_OK;
}

/* ── WAL record builders ────────────────────────────────────────────── */

/** wal.Write of an `EventDataRoundState` (state.go:760). */
static int cs_wal_write_round_state(cmt_cs_t *cs)
{
    cmt_wal_message_t *m;
    const char        *step;
    int64_t            height;
    int32_t            round;
    size_t             n;
    int                rc;

    /* Heap: cmt_wal_message_t's MSG_INFO branch carries a whole
     * cmt_msg_t (cmt_wal.h:130-131). */
    m = (cmt_wal_message_t *)calloc(1u, sizeof(*m));
    if (m == NULL) {
        return CMT_FAULT;
    }
    rc = cmt_round_state_event(&cs->rs, &height, &round, &step); /* :759  */
    if (rc != CMT_OK) {
        free(m);
        return rc;
    }
    n = strlen(step);
    if (n > (size_t)CMT_PB_ROUND_STEP_STR_MAX) {
        /* NODE-LOCAL: the eight strings are ours (round_state.go:41-58)
         * and the bound is derived from them (cmt_pb.h:750). */
        free(m);
        return CMT_FAULT;
    }
    m->kind = CMT_PB_WAL_EVENT_DATA_ROUND_STATE;
    m->u.event_data_round_state.height   = height;
    m->u.event_data_round_state.round    = round;
    memcpy(m->u.event_data_round_state.step, step, n);
    m->u.event_data_round_state.step_len = n;

    rc = cs->host.wal_write(cs->host_ctx, m);
    if (rc != CMT_OK) {
        /* :761 — the reference only logs. */
        QGP_LOG_ERROR(LOG_TAG, "failed writing to WAL: round state");
    }
    free(m);
    return CMT_OK;
}

/** wal.Write / wal.WriteSync of a `msgInfo` (state.go:831, :839). */
static int cs_wal_write_msg(cmt_cs_t *cs, const cmt_msg_info_t *mi, bool sync)
{
    cmt_wal_message_t *m;
    int                rc;

    m = (cmt_wal_message_t *)calloc(1u, sizeof(*m));
    if (m == NULL) {
        return CMT_FAULT;
    }
    m->kind        = CMT_PB_WAL_MSG_INFO;
    m->u.msg_info  = *mi;
    if (sync) {
        rc = cs->host.wal_write_sync(cs->host_ctx, m);
    } else {
        rc = cs->host.wal_write(cs->host_ctx, m);
    }
    free(m);
    if (rc != CMT_OK && sync) {
        /* :841-844 — the reference PANICS: "check your file system and
         * restart the node". NODE-LOCAL → CMT_FAULT: the message is this
         * node's own and the failure is its own storage. */
        QGP_LOG_ERROR(LOG_TAG,
                      "failed to write own msg to consensus WAL; "
                      "check your file system and restart the node");
        return CMT_FAULT;
    }
    if (rc != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "failed writing to WAL: peer message"); /* :832 */
    }
    return CMT_OK;
}

/** wal.Write of a `timeoutInfo` (state.go:859). */
static int cs_wal_write_timeout(cmt_cs_t *cs, const cmt_timeout_info_t *ti)
{
    cmt_wal_message_t *m;
    int                rc;

    m = (cmt_wal_message_t *)calloc(1u, sizeof(*m));
    if (m == NULL) {
        return CMT_FAULT;
    }
    m->kind             = CMT_PB_WAL_TIMEOUT_INFO;
    m->u.timeout_info   = *ti;
    rc = cs->host.wal_write(cs->host_ctx, m);
    if (rc != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "failed writing to WAL: timeout");   /* :860 */
    }
    free(m);
    return CMT_OK;
}

/** wal.WriteSync of an `EndHeightMessage` (state.go:1754-1760). */
static int cs_wal_write_end_height(cmt_cs_t *cs, int64_t height)
{
    cmt_wal_message_t *m;
    int                rc;

    m = (cmt_wal_message_t *)calloc(1u, sizeof(*m));
    if (m == NULL) {
        return CMT_FAULT;
    }
    m->kind                = CMT_PB_WAL_END_HEIGHT;
    m->u.end_height.height = height;                              /* :1754 */
    rc = cs->host.wal_write_sync(cs->host_ctx, m);
    free(m);
    if (rc != CMT_OK) {
        /* :1756-1759 — panic. NODE-LOCAL → CMT_FAULT. */
        QGP_LOG_ERROR(LOG_TAG,
                      "failed to write EndHeight msg to consensus WAL; "
                      "check your file system and restart the node");
        return CMT_FAULT;
    }
    return CMT_OK;
}

/* ── the memoized public key's address (crypto.PubKey.Address) ──────── */

/** `cs.privValidatorPubKey.Address()` — :1179, :1301, :2375, :2449,
 *  :2488. `cmt_pubkey_address` is the tree's one truncation
 *  (cmt_tmhash.h:52). */
static int cs_priv_validator_address(const cmt_cs_t *cs,
                                     uint8_t out[CMT_ADDRESS_SIZE])
{
    if (!cs->priv_validator_pub_key_present) {
        return CMT_FAULT;   /* every caller checks the flag first         */
    }
    return cmt_pubkey_address(cs->priv_validator_pub_key.key, out);
}

/* ══════════════════════════════════════════════════════════════════════
 * state.go:240-314 — accessors
 * ══════════════════════════════════════════════════════════════════════ */

/* cometbft@v0.38.26 consensus/state.go:240-244 — GetState() */
int cmt_cs_get_state(const cmt_cs_t *cs, cmt_state_t *out)
{
    if (cs == NULL || out == NULL) {
        return CMT_FAULT;
    }
    return cmt_state_copy(&cs->state, out);                        /* :243 */
}

/* cometbft@v0.38.26 consensus/state.go:248-252 — GetLastHeight() */
int64_t cmt_cs_get_last_height(const cmt_cs_t *cs)
{
    if (cs == NULL) {
        return 0;
    }
    return cs->rs.height - 1;                                      /* :251 */
}

/* cometbft@v0.38.26 consensus/state.go:255-260 — GetRoundState() */
int cmt_cs_get_round_state(const cmt_cs_t *cs, cmt_round_state_t *out)
{
    if (cs == NULL || out == NULL) {
        return CMT_FAULT;
    }
    *out = cs->rs;                            /* :257 — a shallow copy    */
    return CMT_OK;
}

/* cometbft@v0.38.26 consensus/state.go:277-281 — GetValidators() */
int cmt_cs_get_validators(const cmt_cs_t *cs, int64_t *out_height,
                          cmt_validator_set_t *out)
{
    if (cs == NULL || out == NULL) {
        return CMT_FAULT;
    }
    if (out_height != NULL) {
        *out_height = cs->state.last_block_height;                 /* :280 */
    }
    return cmt_validator_set_copy(&cs->state.validators, out);     /* :280 */
}

/* cometbft@v0.38.26 consensus/state.go:285-294 — SetPrivValidator() */
int cmt_cs_set_priv_validator(cmt_cs_t *cs, bool present)
{
    if (cs == NULL) {
        return CMT_FAULT;
    }
    cs->has_priv_validator = present;                              /* :289 */
    if (cmt_cs_update_priv_validator_pub_key(cs) != CMT_OK) {      /* :291 */
        QGP_LOG_ERROR(LOG_TAG, "failed to get private validator pubkey");
    }
    return CMT_OK;
}

/* cometbft@v0.38.26 consensus/state.go:305-314 — LoadCommit() */
int cmt_cs_load_commit(cmt_cs_t *cs, int64_t height, cmt_commit_t *out,
                       bool *out_found)
{
    int64_t store_height;
    int     rc;

    if (cs == NULL || out == NULL || out_found == NULL) {
        return CMT_FAULT;
    }
    rc = cs->host.bs_height(cs->host_ctx, &store_height);          /* :309 */
    if (rc != CMT_OK) {
        return CMT_FAULT;
    }
    if (height == store_height) {
        return cs->host.bs_load_seen_commit(cs->host_ctx, height,
                                            out, out_found);       /* :310 */
    }
    return cs->host.bs_load_block_commit(cs->host_ctx, height,
                                         out, out_found);          /* :313 */
}

/* ══════════════════════════════════════════════════════════════════════
 * state.go:477-532 — the public inputs
 * ══════════════════════════════════════════════════════════════════════ */

/** The shared tail of :477-510: choose the queue by whether the peer id is
 *  the empty one (:478, :490, :502) and push. */
static int cs_input(cmt_cs_t *cs, const cmt_msg_info_t *mi)
{
    if (mi->peer_id_len == 0u) {
        int rc = cs_q_push(cs->internal_q, &cs->internal_q_head,
                           &cs->internal_q_len, mi);
        if (rc == CMT_REJECT) {
            /* An overflow of the INTERNAL queue is CMT_FAULT — see
             * cmt_cs.h. The reference reorders instead (:572-577). */
            QGP_LOG_ERROR(LOG_TAG, "internal msg queue full: stopping "
                                   "rather than reordering our own msgs");
            return CMT_FAULT;
        }
        return rc;
    }
    /* The PEER queue refuses where Go blocks the reactor goroutine. */
    return cs_q_push(cs->peer_q, &cs->peer_q_head, &cs->peer_q_len, mi);
}

/* cometbft@v0.38.26 consensus/state.go:477-486 — AddVote() */
int cmt_cs_add_vote(cmt_cs_t *cs, const cmt_vote_t *vote,
                    const uint8_t *peer_id, size_t peer_id_len)
{
    cmt_msg_info_t *mi;
    int             rc;

    if (cs == NULL || vote == NULL) {
        return CMT_FAULT;
    }
    if (peer_id_len != 0u &&
        (peer_id == NULL || peer_id_len != (size_t)CMT_PB_PEER_ID_MAX)) {
        return CMT_REJECT;   /* explicit bound, INVARIANT atlas-dec-7495d3 */
    }
    mi = (cmt_msg_info_t *)calloc(1u, sizeof(*mi));
    if (mi == NULL) {
        return CMT_FAULT;
    }
    mi->msg.kind             = CMT_PB_CONS_MSG_VOTE;               /* :479 */
    mi->msg.u.vote.has_vote  = true;
    mi->msg.u.vote.vote      = *vote;
    if (peer_id_len != 0u) {
        memcpy(mi->peer_id, peer_id, peer_id_len);
    }
    mi->peer_id_len = peer_id_len;
    rc = cs_input(cs, mi);
    free(mi);
    return rc;                       /* :485 — the reference returns false */
}

/* cometbft@v0.38.26 consensus/state.go:489-498 — SetProposal() */
int cmt_cs_set_proposal_input(cmt_cs_t *cs, const cmt_proposal_t *proposal,
                              const uint8_t *peer_id, size_t peer_id_len)
{
    cmt_msg_info_t *mi;
    int             rc;

    if (cs == NULL || proposal == NULL) {
        return CMT_FAULT;
    }
    if (peer_id_len != 0u &&
        (peer_id == NULL || peer_id_len != (size_t)CMT_PB_PEER_ID_MAX)) {
        return CMT_REJECT;
    }
    mi = (cmt_msg_info_t *)calloc(1u, sizeof(*mi));
    if (mi == NULL) {
        return CMT_FAULT;
    }
    mi->msg.kind                  = CMT_PB_CONS_MSG_PROPOSAL;      /* :491 */
    mi->msg.u.proposal.proposal   = *proposal;
    if (peer_id_len != 0u) {
        memcpy(mi->peer_id, peer_id, peer_id_len);
    }
    mi->peer_id_len = peer_id_len;
    rc = cs_input(cs, mi);
    free(mi);
    return rc;
}

/* cometbft@v0.38.26 consensus/state.go:501-510 — AddProposalBlockPart() */
int cmt_cs_add_proposal_block_part_input(cmt_cs_t *cs, int64_t height,
                                         int32_t round,
                                         const cmt_part_t *part,
                                         const uint8_t *peer_id,
                                         size_t peer_id_len)
{
    cmt_msg_info_t *mi;
    int             rc;

    if (cs == NULL || part == NULL) {
        return CMT_FAULT;
    }
    if (peer_id_len != 0u &&
        (peer_id == NULL || peer_id_len != (size_t)CMT_PB_PEER_ID_MAX)) {
        return CMT_REJECT;
    }
    mi = (cmt_msg_info_t *)calloc(1u, sizeof(*mi));
    if (mi == NULL) {
        return CMT_FAULT;
    }
    mi->msg.kind                    = CMT_PB_CONS_MSG_BLOCK_PART;  /* :503 */
    mi->msg.u.block_part.height     = height;
    mi->msg.u.block_part.round      = round;
    mi->msg.u.block_part.part       = *part;
    if (peer_id_len != 0u) {
        memcpy(mi->peer_id, peer_id, peer_id_len);
    }
    mi->peer_id_len = peer_id_len;
    rc = cs_input(cs, mi);
    free(mi);
    return rc;
}

/* cometbft@v0.38.26 consensus/state.go:513-532 — SetProposalAndBlock() */
int cmt_cs_set_proposal_and_block(cmt_cs_t *cs, const cmt_proposal_t *proposal,
                                  const cmt_part_set_t *parts,
                                  const uint8_t *peer_id, size_t peer_id_len)
{
    uint32_t i;
    uint32_t total;
    int      rc;

    if (cs == NULL || proposal == NULL || parts == NULL) {
        return CMT_FAULT;
    }
    rc = cmt_cs_set_proposal_input(cs, proposal, peer_id, peer_id_len);
    if (rc != CMT_OK) {
        return rc;                                             /* :520-522 */
    }
    total = cmt_part_set_total(parts);
    for (i = 0u; i < total; i++) {                             /* :524     */
        const cmt_part_t *part = cmt_part_set_get_part(parts, i);   /* :525 */

        if (part == NULL) {
            /* Go's `parts.GetPart(i)` returns a nil pointer for a part
             * that has not arrived and :526 dereferences it — a panic
             * NODE-LOCAL to the caller, which is expected to pass a
             * COMPLETE part set. Refusing to dereference is the same
             * stop, without the undefined read. */
            return CMT_FAULT;
        }
        rc = cmt_cs_add_proposal_block_part_input(cs, proposal->height,
                                                  proposal->round, part,
                                                  peer_id, peer_id_len);
        if (rc != CMT_OK) {
            return rc;                                         /* :526-528 */
        }
    }
    return CMT_OK;
}

void cmt_cs_notify_txs_available(cmt_cs_t *cs)
{
    if (cs != NULL) {
        cs->txs_available = true;                                  /* :827 */
    }
}

void cmt_cs_quit(cmt_cs_t *cs)
{
    if (cs != NULL) {
        cs->quit = true;                                           /* :867 */
    }
}

/* ══════════════════════════════════════════════════════════════════════
 * state.go:537-579 — the small internal setters
 * ══════════════════════════════════════════════════════════════════════ */

/* cometbft@v0.38.26 consensus/state.go:537-540 — updateHeight().
 * :538 is a metric and is not ported. */
static void cs_update_height(cmt_cs_t *cs, int64_t height)
{
    cs->rs.height = height;                                        /* :539 */
}

/* cometbft@v0.38.26 consensus/state.go:542-553 — updateRoundStep().
 * :543-550 is the metrics block, entirely `cs.metrics.*`, and is not
 * ported; the two assignments at :551-552 are the whole behaviour. */
static void cs_update_round_step(cmt_cs_t *cs, int32_t round,
                                 cmt_round_step_t step)
{
    cs->rs.round = round;                                          /* :551 */
    cs->rs.step  = step;                                           /* :552 */
}

/* cometbft@v0.38.26 consensus/state.go:556-560 — scheduleRound0() */
int cmt_cs_schedule_round0(cmt_cs_t *cs, const cmt_round_state_t *rs)
{
    cmt_time_t now;
    int64_t    sleep_ns;
    int        rc;

    if (cs == NULL || rs == NULL) {
        return CMT_FAULT;
    }
    rc = cs->host.now(cs->host_ctx, &now);      /* :558 — CLOCK SITE 1/5  */
    if (rc != CMT_OK) {
        return CMT_FAULT;
    }
    sleep_ns = cs_time_sub_ns(rs->start_time, now);                /* :558 */
    return cmt_cs_schedule_timeout(cs, sleep_ns, rs->height, 0,
                                   CMT_ROUND_STEP_NEW_HEIGHT);     /* :559 */
}

/* cometbft@v0.38.26 consensus/state.go:563-565 — scheduleTimeout() */
int cmt_cs_schedule_timeout(cmt_cs_t *cs, int64_t duration_ns, int64_t height,
                            int32_t round, cmt_round_step_t step)
{
    cmt_timeout_info_t  ti;
    cmt_ticker_action_t action;
    int                 rc;

    if (cs == NULL) {
        return CMT_FAULT;
    }
    ti.duration = duration_ns;                                     /* :564 */
    ti.height   = height;
    ti.round    = round;
    ti.step     = step;
    memset(&action, 0, sizeof(action));
    rc = cmt_ticker_schedule_timeout(&cs->ticker, &ti, &action);
    if (rc != CMT_OK) {
        return rc;
    }
    return cs_apply_ticker_action(cs, &action);
}

/* cometbft@v0.38.26 consensus/state.go:568-579 — sendInternalMessage().
 *
 * The reference's `default` branch (:571-578) spawns a goroutine, and its
 * own comment at :572-575 says that lets our votes be processed out of
 * order. This port stops instead; see cmt_cs.h. */
static int cs_send_internal_message(cmt_cs_t *cs, const cmt_msg_info_t *mi)
{
    int rc;

    rc = cs_q_push(cs->internal_q, &cs->internal_q_head,
                   &cs->internal_q_len, mi);                       /* :570 */
    if (rc == CMT_REJECT) {
        QGP_LOG_ERROR(LOG_TAG, "internal msg queue is full");       /* :576 */
        return CMT_FAULT;
    }
    return rc;
}

/* ══════════════════════════════════════════════════════════════════════
 * state.go:585-643 — rebuilding LastCommit from the store
 * ══════════════════════════════════════════════════════════════════════ */

/** Release whatever `rs.last_commit` currently owns. */
static void cs_release_last_commit(cmt_cs_t *cs)
{
    switch (cs->last_commit_owner) {
    case CMT_CS_LC_OWNED:
        cmt_vote_set_free(cs->last_commit_owned);
        cs->last_commit_owned = NULL;
        break;
    case CMT_CS_LC_PREV_HVS:
        cmt_hvs_free(cs->prev_votes);
        cs->prev_votes = NULL;
        break;
    case CMT_CS_LC_NONE:
    default:
        break;
    }
    cs->last_commit_owner = CMT_CS_LC_NONE;
    cs->rs.last_commit    = NULL;
}

/**
 * C ONLY, and it exists because `cmt_state_t` is a VALUE here.
 *
 * A height vote set borrows its validator set (`cmt_hvs_t.val_set`, and
 * one per round vote set), and `updateToState` hands it
 * `&cs->state.validators` at :744/:746. In Go, `cs.state = state` at :752
 * REPLACES A POINTER: the old `*ValidatorSet` object is untouched and the
 * old height vote set keeps referring to it. Here the copy into
 * `cs->state` overwrites those bytes in place, so a height vote set that
 * outlives the rollover — the one `last_commit` points into, which this
 * module keeps as `prev_votes` — would silently start reading the NEXT
 * height's validators.
 *
 * That is not academic: after the rollover the reference still adds late
 * precommits to LastCommit (:2139 `LastCommit.AddVote`, which reaches
 * `valSet.GetByIndex` for the public key and the power) and still asks it
 * `HasAll` (:2156, which sums `TotalVotingPower`). At an epoch boundary,
 * where the validator set actually changes, those would be answered
 * against the wrong set — two nodes disagreeing on a late vote is a
 * chain-split class defect, not a leak.
 *
 * So before the state is overwritten, the OLD validator set is snapshotted
 * and every borrow inside the surviving height vote set is re-pointed at
 * the snapshot. `last_commit_vals` is the snapshot's home: the OWNED case
 * uses the same buffer and the two cases are mutually exclusive.
 *
 * ⚠ This reaches into wave R2-A's public `cmt_hvs_t` / `cmt_vote_set_t`
 * to rewrite `val_set`. A `cmt_hvs_rebind_val_set` belonging to that
 * module would be the right home; raised as a QUESTION for O7.
 */
static int cs_rebind_hvs_val_set(cmt_hvs_t *hvs, cmt_validator_set_t *vs)
{
    size_t i;

    if (hvs == NULL) {
        return CMT_OK;
    }
    hvs->val_set = vs;
    for (i = 0; i < hvs->round_vote_sets_len; i++) {
        if (hvs->round_vote_sets[i].rvs.prevotes != NULL) {
            hvs->round_vote_sets[i].rvs.prevotes->val_set = vs;
        }
        if (hvs->round_vote_sets[i].rvs.precommits != NULL) {
            hvs->round_vote_sets[i].rvs.precommits->val_set = vs;
        }
    }
    return CMT_OK;
}

/** The LastValidators a standalone LastCommit borrows — its own copy; see
 *  `last_commit_vals` in cmt_cs.h. */
static int cs_bind_last_commit_vals(cmt_cs_t *cs, const cmt_state_t *state)
{
    int rc;

    rc = cmt_validator_set_init(&cs->last_commit_vals,
                                cs->last_commit_vals_storage,
                                (size_t)CMT_VALSET_MAX);
    if (rc != CMT_OK) {
        return rc;
    }
    return cmt_validator_set_copy(&state->last_validators,
                                  &cs->last_commit_vals);
}

/* cometbft@v0.38.26 consensus/state.go:610-624 — votesFromExtendedCommit() */
static int cs_votes_from_extended_commit(cmt_cs_t *cs,
                                         const cmt_state_t *state,
                                         cmt_vote_set_t **out)
{
    cmt_extended_commit_t ec;
    bool                  found;
    int                   rc;

    memset(&ec, 0, sizeof(ec));
    found = false;
    rc = cs->host.bs_load_block_extended_commit(cs->host_ctx,
                                                state->last_block_height,
                                                &ec, &found);      /* :611 */
    if (rc != CMT_OK) {
        return CMT_FAULT;
    }
    if (!found) {
        return CMT_REJECT;                                     /* :612-614 */
    }
    if (cmt_extended_commit_get_height(&ec) != state->last_block_height) {
        return CMT_REJECT;                                     /* :615-618 */
    }
    rc = cs_bind_last_commit_vals(cs, state);
    if (rc != CMT_OK) {
        return rc;
    }
    rc = cmt_extended_commit_to_extended_vote_set(&ec, state->chain_id,
                                                  state->chain_id_len,
                                                  &cs->last_commit_vals,
                                                  out);            /* :619 */
    if (rc != CMT_OK) {
        return rc;
    }
    if (!cmt_vote_set_has_two_thirds_majority(*out)) {             /* :620 */
        cmt_vote_set_free(*out);
        *out = NULL;
        return CMT_REJECT;                                         /* :621 */
    }
    return CMT_OK;
}

/* cometbft@v0.38.26 consensus/state.go:626-643 — votesFromSeenCommit() */
static int cs_votes_from_seen_commit(cmt_cs_t *cs, const cmt_state_t *state,
                                     cmt_vote_set_t **out)
{
    cmt_commit_t commit;
    bool         found;
    int          rc;

    memset(&commit, 0, sizeof(commit));
    found = false;
    rc = cs->host.bs_load_seen_commit(cs->host_ctx, state->last_block_height,
                                      &commit, &found);            /* :627 */
    if (rc != CMT_OK) {
        return CMT_FAULT;
    }
    if (!found) {                                                  /* :628 */
        rc = cs->host.bs_load_block_commit(cs->host_ctx,
                                           state->last_block_height,
                                           &commit, &found);       /* :629 */
        if (rc != CMT_OK) {
            return CMT_FAULT;
        }
    }
    if (!found) {
        return CMT_REJECT;                                     /* :631-633 */
    }
    if (commit.height != state->last_block_height) {
        return CMT_REJECT;                                     /* :634-637 */
    }
    rc = cs_bind_last_commit_vals(cs, state);
    if (rc != CMT_OK) {
        return rc;
    }
    rc = cmt_commit_to_vote_set(&commit, state->chain_id, state->chain_id_len,
                                &cs->last_commit_vals, out);       /* :638 */
    if (rc != CMT_OK) {
        return rc;
    }
    if (!cmt_vote_set_has_two_thirds_majority(*out)) {             /* :639 */
        cmt_vote_set_free(*out);
        *out = NULL;
        return CMT_REJECT;                                         /* :640 */
    }
    return CMT_OK;
}

/* cometbft@v0.38.26 consensus/state.go:585-591 — reconstructSeenCommit() */
static int cs_reconstruct_seen_commit(cmt_cs_t *cs, const cmt_state_t *state)
{
    cmt_vote_set_t *votes;
    int             rc;

    votes = NULL;
    rc = cs_votes_from_seen_commit(cs, state, &votes);             /* :586 */
    if (rc != CMT_OK) {
        /* :587-589 — the reference PANICS. NODE-LOCAL → CMT_FAULT: the
         * commit came out of this node's own store and disagrees with
         * this node's own validator set; no peer is involved. */
        QGP_LOG_ERROR(LOG_TAG, "failed to reconstruct last commit");
        return CMT_FAULT;
    }
    cs_release_last_commit(cs);
    cs->rs.last_commit    = votes;                                 /* :590 */
    cs->last_commit_owned = votes;
    cs->last_commit_owner = CMT_CS_LC_OWNED;
    return CMT_OK;
}

/* cometbft@v0.38.26 consensus/state.go:597-608 — reconstructLastCommit() */
static int cs_reconstruct_last_commit(cmt_cs_t *cs, const cmt_state_t *state)
{
    cmt_vote_set_t *votes;
    bool            extensions_enabled;
    int             rc;

    extensions_enabled = false;
    rc = cmt_abci_params_vote_extensions_enabled(state->consensus_params.abci,
                                                 state->last_block_height,
                                                 &extensions_enabled);/* :598 */
    if (rc != CMT_OK) {
        return rc;
    }
    if (!extensions_enabled) {                                     /* :599 */
        return cs_reconstruct_seen_commit(cs, state);              /* :600 */
    }
    votes = NULL;
    rc = cs_votes_from_extended_commit(cs, state, &votes);         /* :603 */
    if (rc != CMT_OK) {
        /* :604-606 — panic. NODE-LOCAL → CMT_FAULT, same reason as :588. */
        QGP_LOG_ERROR(LOG_TAG, "failed to reconstruct last extended commit");
        return CMT_FAULT;
    }
    cs_release_last_commit(cs);
    cs->rs.last_commit    = votes;                                 /* :607 */
    cs->last_commit_owned = votes;
    cs->last_commit_owner = CMT_CS_LC_OWNED;
    return CMT_OK;
}

/* cometbft@v0.38.26 consensus/state.go:597-608 — reconstructLastCommit(),
 * the public entry the reactor's SwitchToConsensus uses (reactor.go:116).
 * A one-line wrapper (R3-A); see cmt_cs.h. */
int cmt_cs_reconstruct_last_commit(cmt_cs_t *cs, const cmt_state_t *state)
{
    if (cs == NULL || state == NULL) {
        return CMT_FAULT;
    }
    return cs_reconstruct_last_commit(cs, state);
}

/* ══════════════════════════════════════════════════════════════════════
 * C ONLY — the vote extension arena's per-height parity (PACKAGE W4-X,
 * register R3-W3-C2e-4; cmt_cs.h "OWNERSHIP" (2))
 * ══════════════════════════════════════════════════════════════════════ */

/** Which of `cs->ext_arena`'s two arenas holds bytes for `height`.
 *  arena[p] holds every height whose `height & 1 == p`; consecutive
 *  heights therefore always land in different arenas, which is what lets
 *  `cmt_cs_update_to_state` reset the arena that held height N-2
 *  immediately after moving to height N without touching the arena that
 *  still holds N-1 (`prev_votes` / the LastCommit `cs_create_proposal_
 *  block` embeds into N+1's proposal) or N's own live votes.
 *
 *  `(uint64_t)height` before the mask: a peer-supplied vote height is not
 *  yet bounded to `> 0` on every path that reaches here (cs_add_vote's own
 *  comment, below), and masking the signed value directly would leave the
 *  low bit's meaning to the platform's representation of negative
 *  integers. The unsigned cast is a value-preserving conversion (modulo
 *  2^64) on every conforming implementation, so the parity it yields is
 *  identical on every node regardless of sign. */
static cmt_pb_arena_t *cs_ext_arena_for(cmt_cs_t *cs, int64_t height)
{
    return cs->ext_arena[(uint64_t)height & 1u];
}

/* ══════════════════════════════════════════════════════════════════════
 * state.go:647-774 — updateToState and newStep
 * ══════════════════════════════════════════════════════════════════════ */

/* cometbft@v0.38.26 consensus/state.go:758-774 — newStep().
 * :768-770 is the event bus, not ported. :772 is the event switch, fired
 * through the listener (R3-A); :767's `cs.eventBus != nil` guard is "no
 * listener installed" here (cmt_cs.h, cmt_cs_listener_t). */
static int cs_new_step(cmt_cs_t *cs)
{
    int rc;

    rc = cs_wal_write_round_state(cs);                         /* :759-762 */
    if (rc != CMT_OK) {
        return rc;
    }
    cs->n_steps++;                                                 /* :764 */
    if (cs->listener.on_new_round_step != NULL) {                  /* :767 */
        cs->listener.on_new_round_step(cs->listener_ctx, &cs->rs); /* :772 */
    }
    return CMT_OK;
}

int cmt_cs_update_to_state(cmt_cs_t *cs, const cmt_state_t *state)
{
    cmt_vote_set_t *new_last_commit;
    cmt_hvs_t      *old_votes;
    bool            take_prev_hvs;
    bool            keep_last_commit;
    bool            ext_enabled;
    int64_t         height;
    int             rc;

    if (cs == NULL || state == NULL) {
        return CMT_FAULT;
    }
    if (state == &cs->state) {
        /* NODE-LOCAL: the reference's `state` is always a COPY the caller
         * made (:1765), never `cs.state` itself, and the copy into
         * `cs->state` below would otherwise read its own destination. */
        QGP_LOG_ERROR(LOG_TAG, "updateToState() called with cs->state itself");
        return CMT_FAULT;
    }

    if (cs->rs.commit_round > -1 && 0 < cs->rs.height &&
        cs->rs.height != state->last_block_height) {
        /* :649-652 — panic. NODE-LOCAL → CMT_FAULT: this compares the
         * state machine's own height against the state its own caller
         * handed it; a peer cannot reach either number. */
        QGP_LOG_ERROR(LOG_TAG,
                      "updateToState() expected state height of %lld "
                      "but found %lld",
                      (long long)cs->rs.height,
                      (long long)state->last_block_height);
        return CMT_FAULT;
    }

    if (!cmt_state_is_empty(&cs->state)) {                         /* :655 */
        if (cs->state.last_block_height > 0 &&
            cs->state.last_block_height + 1 != cs->rs.height) {
            /* :659-662 — panic, and the reference's own comment says why:
             * "Someone forgot to pass in state.Copy() somewhere?!".
             * NODE-LOCAL → CMT_FAULT. */
            QGP_LOG_ERROR(LOG_TAG,
                          "inconsistent cs.state.LastBlockHeight+1 %lld "
                          "vs cs.Height %lld",
                          (long long)(cs->state.last_block_height + 1),
                          (long long)cs->rs.height);
            return CMT_FAULT;
        }
        if (cs->state.last_block_height > 0 &&
            cs->rs.height == cs->state.initial_height) {
            /* :665-668 — panic. NODE-LOCAL → CMT_FAULT, same reason. */
            QGP_LOG_ERROR(LOG_TAG,
                          "inconsistent cs.state.LastBlockHeight %lld, "
                          "expected 0 for initial height %lld",
                          (long long)cs->state.last_block_height,
                          (long long)cs->state.initial_height);
            return CMT_FAULT;
        }
        if (state->last_block_height <= cs->state.last_block_height) {
            /* :676-684 — the state is not further out than ours; signal
             * the step and do nothing else. */
            return cs_new_step(cs);                                /* :682 */
        }
    }

    /* :690-710 — decide what LastCommit becomes. `keep_last_commit` is the
     * reference's "no case matched", which leaves cs.LastCommit alone. */
    new_last_commit  = NULL;
    take_prev_hvs    = false;
    keep_last_commit = false;

    if (state->last_block_height == 0) {                           /* :691 */
        new_last_commit = NULL;                                    /* :692 */
    } else if (cs->rs.commit_round > -1 && cs->rs.votes != NULL) { /* :693 */
        cmt_vote_set_t *pc = cmt_hvs_precommits(cs->rs.votes,
                                                cs->rs.commit_round);

        if (!cmt_vote_set_has_two_thirds_majority(pc)) {           /* :694 */
            /* :695-698 — panic. NODE-LOCAL → CMT_FAULT: the state machine
             * is about to form a commit out of its own precommit set and
             * that set does not have the majority its own transition
             * guaranteed. */
            QGP_LOG_ERROR(LOG_TAG,
                          "wanted to form a commit, but precommits "
                          "(H/R: %lld/%d) didn't have 2/3+",
                          (long long)state->last_block_height,
                          (int)cs->rs.commit_round);
            return CMT_FAULT;
        }
        new_last_commit = pc;                                      /* :701 */
        take_prev_hvs   = true;
    } else if (cs->rs.last_commit == NULL) {                       /* :703 */
        /* :706-709 — panic. NODE-LOCAL → CMT_FAULT: reconstructLastCommit
         * is supposed to have run before this point (:704-705). */
        QGP_LOG_ERROR(LOG_TAG,
                      "last commit cannot be empty after initial block "
                      "(H:%lld)", (long long)(state->last_block_height + 1));
        return CMT_FAULT;
    } else {
        keep_last_commit = true;
    }

    /* Release the OLD LastCommit's owner, unless we are keeping it. This
     * is where the previous height's vote set finally dies; Go simply
     * drops the reference and lets the collector do it. */
    if (!keep_last_commit) {
        cs_release_last_commit(cs);
    }

    old_votes = cs->rs.votes;
    if (take_prev_hvs) {
        /* `new_last_commit` points INTO `old_votes`, so `old_votes` must
         * outlive it: it becomes prev_votes and is freed one height on. */
        cs->prev_votes        = old_votes;
        cs->last_commit_owner = CMT_CS_LC_PREV_HVS;

        /* And its borrowed validator set must outlive the state copy
         * below — see cs_rebind_hvs_val_set for why this is a chain-split
         * hazard and not a leak. Snapshot the OLD set first. */
        rc = cmt_validator_set_init(&cs->last_commit_vals,
                                    cs->last_commit_vals_storage,
                                    (size_t)CMT_VALSET_MAX);
        if (rc != CMT_OK) {
            return rc;
        }
        rc = cmt_validator_set_copy(&cs->state.validators,
                                    &cs->last_commit_vals);
        if (rc != CMT_OK) {
            return rc;
        }
        rc = cs_rebind_hvs_val_set(cs->prev_votes, &cs->last_commit_vals);
        if (rc != CMT_OK) {
            return rc;
        }
    } else if (old_votes != NULL && old_votes != cs->prev_votes) {
        cmt_hvs_free(old_votes);
    }
    cs->rs.votes       = NULL;
    cs->rs.last_commit = keep_last_commit ? cs->rs.last_commit
                                          : new_last_commit;
    if (!keep_last_commit && new_last_commit == NULL) {
        cs->last_commit_owner = CMT_CS_LC_NONE;
    }

    /* THE STATE COPY MOVES HERE, and this is the one reordering in this
     * function. In Go `cs.state = state` at :752 stores a struct whose
     * `Validators` and `LastValidators` are POINTERS the new
     * HeightVoteSet at :744/:746 already shares. Here `cmt_state_t` is a
     * value, so the height vote set must borrow `&cs->state.validators`
     * — which means the copy has to happen before :743-746 rather than
     * after. Nothing between :685 and :752 reads the OLD `cs.state`:
     * :713-716 read `state`, :743-746 read `state`, :749 reads `state`.
     * Verified line by line before moving it. */
    rc = cmt_state_copy(state, &cs->state);                        /* :752 */
    if (rc != CMT_OK) {
        return rc;
    }

    height = cs->state.last_block_height + 1;                      /* :713 */
    if (height == 1) {                                             /* :714 */
        height = cs->state.initial_height;                         /* :715 */
    }

    cs_update_height(cs, height);                                  /* :719 */

    /* PACKAGE W4-X (register R3-W3-C2e-4), C ONLY: arena[p] holds every
     * height of parity p; we have just entered `height` (call it N), so
     * the arena that now shares N's parity is the one that held N-2's
     * bytes. N-2 is referenced by nothing at this point: whatever vote
     * set `prev_votes` pointed at going INTO this call (N-2's, since it
     * was set one transition ago when the machine moved from N-2 to
     * N-1) was already freed above by `cs_release_last_commit` before
     * `prev_votes` was reassigned to N-1's set a few lines up. N-1's
     * bytes (prev_votes / the LastCommit `cs_create_proposal_block` will
     * embed into N+1's proposal) live in the OTHER arena — N and N-1
     * always differ in parity — and are untouched here. No
     * `cmt_pb_arena_reset` exists in this tree (cmt_pb.h documents the
     * convention as "reset by setting `used` to 0"; every other arena in
     * this file and its host uses the same direct assignment), so this
     * follows house style rather than adding a one-line wrapper.
     *
     * NULL-checked: `ext_arena` (both halves) is NULL on a chain that
     * never enables vote extensions (cmt_cs_init's own contract). */
    if (cs_ext_arena_for(cs, height) != NULL) {
        cs_ext_arena_for(cs, height)->used = 0u;
    }

    cs_update_round_step(cs, 0, CMT_ROUND_STEP_NEW_HEIGHT);        /* :720 */

    if (cmt_time_is_zero(cs->rs.commit_time)) {                    /* :722 */
        cmt_time_t now;

        rc = cs->host.now(cs->host_ctx, &now);  /* :728 — CLOCK SITE 2/5  */
        if (rc != CMT_OK) {
            return CMT_FAULT;
        }
        rc = cmt_config_commit(cs->config, now, &cs->rs.start_time);/* :728 */
    } else {
        rc = cmt_config_commit(cs->config, cs->rs.commit_time,
                               &cs->rs.start_time);                /* :730 */
    }
    if (rc != CMT_OK) {
        return rc;
    }

    cs->rs.validators           = &cs->state.validators;           /* :733 */
    cs->rs.proposal             = NULL;                            /* :734 */
    cs->rs.proposal_block       = NULL;                            /* :735 */
    cs->rs.proposal_block_parts = NULL;                            /* :736 */
    cs->rs.locked_round         = -1;                              /* :737 */
    cs->rs.locked_block         = NULL;                            /* :738 */
    cs->rs.locked_block_parts   = NULL;                            /* :739 */
    cs->rs.valid_round          = -1;                              /* :740 */
    cs->rs.valid_block          = NULL;                            /* :741 */
    cs->rs.valid_block_parts    = NULL;                            /* :742 */

    ext_enabled = false;
    rc = cmt_abci_params_vote_extensions_enabled(
            cs->state.consensus_params.abci, height, &ext_enabled);/* :743 */
    if (rc != CMT_OK) {
        return rc;
    }
    if (ext_enabled) {
        rc = cmt_new_extended_height_vote_set(cs->state.chain_id,
                                              cs->state.chain_id_len, height,
                                              &cs->state.validators,
                                              &cs->rs.votes);      /* :744 */
    } else {
        rc = cmt_new_height_vote_set(cs->state.chain_id,
                                     cs->state.chain_id_len, height,
                                     &cs->state.validators,
                                     &cs->rs.votes);               /* :746 */
    }
    if (rc != CMT_OK) {
        return rc;
    }
    cs->rs.commit_round                = -1;                       /* :748 */
    cs->rs.last_validators             = &cs->state.last_validators;/* :749 */
    cs->rs.triggered_timeout_precommit = false;                    /* :750 */

    return cs_new_step(cs);                                        /* :755 */
}

/* ══════════════════════════════════════════════════════════════════════
 * state.go:784-872 — the event loop, one iteration
 * ══════════════════════════════════════════════════════════════════════ */

bool cmt_cs_has_work(const cmt_cs_t *cs)
{
    if (cs == NULL) {
        return false;
    }
    return cs->txs_available || cs->peer_q_len > 0u ||
           cs->internal_q_len > 0u || cs->tock_q_len > 0u || cs->quit;
}

int cmt_cs_on_timer_expired(cmt_cs_t *cs)
{
    cmt_timeout_info_t ti;
    int                rc;

    if (cs == NULL) {
        return CMT_FAULT;
    }
    if (cs->tock_q_len >= (size_t)CMT_CS_TOCK_QUEUE_SIZE) {
        /* NODE-LOCAL: `tockChan` is tickTockBufferSize = 10 deep
         * (ticker.go:11, :48) and the reference's eleventh send parks the
         * goroutine it was made in (:137) until receiveRoutine catches up.
         * A single-threaded port cannot park, so an eleventh undelivered
         * tock means the host is firing timers faster than the loop is
         * stepped — the internal-queue rule. */
        QGP_LOG_ERROR(LOG_TAG, "timer fired with %d tocks already undelivered",
                      (int)CMT_CS_TOCK_QUEUE_SIZE);
        return CMT_FAULT;
    }
    rc = cmt_ticker_fire(&cs->ticker, &ti);              /* ticker.go:130-137 */
    if (rc != CMT_OK) {
        return rc;
    }
    /* :137 `go func(toi timeoutInfo) { t.tockChan <- toi }(ti)` — the send
     * onto the buffered channel, in arrival order. */
    cs->tock_q[(cs->tock_q_head + cs->tock_q_len) %
               (size_t)CMT_CS_TOCK_QUEUE_SIZE] = ti;
    cs->tock_q_len++;
    return CMT_OK;
}

int cmt_cs_step(cmt_cs_t *cs, bool *out_worked)
{
    cmt_round_state_t  rs;
    cmt_msg_info_t    *mi;
    unsigned           k;
    int                rc;

    if (cs == NULL) {
        return CMT_FAULT;
    }
    if (out_worked != NULL) {
        *out_worked = false;
    }

    if (cs->max_steps > 0 && cs->n_steps >= cs->max_steps) {    /* :815-821 */
        cs->n_steps = 0;                                           /* :818 */
        return CMT_OK;
    }

    /* :823 — the round state as it is BEFORE the poll. handleTimeout
     * compares against THIS, not against the live one (:865). */
    rs = cs->rs;

    /* :826-865 — the `select`. Go picks one of the READY cases uniformly
     * at random (the language specification's "Select statements" clause
     * — NOT in the pinned tarball, cited as atlas-dec-efa4d29c… quotes
     * it; the same stated limit as cs_time_sub_ns's above), so no source
     * that is ready on every iteration can starve another. This walk is
     * the deterministic form of that: the four sources are visited in
     * the reference's listed order from a ROTATING start, the first ready
     * one is served with exactly the body its case has, and the start
     * moves to the one after it — the source just served goes to the
     * back. A source that is ready on every call is therefore served at
     * least once in any four consecutive working calls: each call that
     * serves some other source shortens the cyclic distance from the
     * start to it by at least one, and that distance is never more than
     * three. AT MOST ONE event per call, because one iteration of the
     * reference's `for` handles exactly one case. Through wave R2 the
     * walk began at source 0 on every call, and a peer that kept the peer
     * queue non-empty starved this node's own internal queue and its
     * timeouts (deviation register R2C-12; umbrella rev 5
     * atlas-dec-d5e766de…, rule atlas-dec-efa4d29c… rev 2). */
    for (k = 0u; k < 4u; k++) {
        const unsigned src = ((unsigned)cs->poll_start + k) % 4u;

        switch (src) {
        case 0u:                                                /* :827-828 */
            if (!cs->txs_available) {
                break;
            }
            cs->poll_start    = (uint8_t)((src + 1u) % 4u);
            cs->txs_available = false;
            if (out_worked != NULL) {
                *out_worked = true;
            }
            return cmt_cs_handle_txs_available(cs);                /* :828 */

        case 1u:                                                /* :830-836 */
            mi = cs_q_pop(cs->peer_q, &cs->peer_q_head, &cs->peer_q_len);
            if (mi == NULL) {
                break;
            }
            cs->poll_start = (uint8_t)((src + 1u) % 4u);
            if (out_worked != NULL) {
                *out_worked = true;
            }
            rc = cs_wal_write_msg(cs, mi, false);                  /* :831 */
            if (rc != CMT_OK) {
                free(mi);
                return rc;
            }
            rc = cmt_cs_handle_msg(cs, mi);                        /* :836 */
            free(mi);
            return rc;

        case 2u: {                                              /* :838-856 */
            bool is_vote;

            mi = cs_q_pop(cs->internal_q, &cs->internal_q_head,
                          &cs->internal_q_len);
            if (mi == NULL) {
                break;
            }
            cs->poll_start = (uint8_t)((src + 1u) % 4u);
            if (out_worked != NULL) {
                *out_worked = true;
            }
            rc = cs_wal_write_msg(cs, mi, true);                   /* :839 */
            if (rc != CMT_OK) {
                free(mi);
                return rc;                /* :841-844 panic → CMT_FAULT   */
            }
            is_vote = (mi->msg.kind == CMT_PB_CONS_MSG_VOTE);      /* :847 */
            if (is_vote) {
                CMT_FAIL_POINT();                                  /* :852 */
            }
            rc = cmt_cs_handle_msg(cs, mi);                        /* :856 */
            free(mi);
            return rc;
        }

        case 3u: {                                              /* :858-865 */
            cmt_timeout_info_t ti;

            if (cs->tock_q_len == 0u) {
                break;
            }
            /* The oldest undelivered tock: `case ti := <-cs.timeoutTicker
             * .Chan()` (:858) off a FIFO channel. */
            ti             = cs->tock_q[cs->tock_q_head];
            cs->tock_q_head = (cs->tock_q_head + 1u) %
                              (size_t)CMT_CS_TOCK_QUEUE_SIZE;
            cs->tock_q_len--;
            cs->poll_start = (uint8_t)((src + 1u) % 4u);
            if (out_worked != NULL) {
                *out_worked = true;
            }
            rc = cs_wal_write_timeout(cs, &ti);                    /* :859 */
            if (rc != CMT_OK) {
                return rc;
            }
            return cmt_cs_handle_timeout(cs, &ti, &rs);            /* :865 */
        }

        default:
            /* `src` is a residue mod 4; there is no fifth value. */
            break;
        }
    }

    /* :867-869 — onExit, LAST and only when none of the four was ready.
     * The start does not move: nothing was served. The WAL is the host's
     * and is stopped there; `close(cs.done)` has no counterpart in a
     * single-threaded port. */
    if (cs->quit) {
        if (out_worked != NULL) {
            *out_worked = true;
        }
        return CMT_OK;
    }
    return CMT_OK;
}

/* ══════════════════════════════════════════════════════════════════════
 * state.go:875-1034 — handleMsg, handleTimeout, handleTxsAvailable
 * ══════════════════════════════════════════════════════════════════════ */

int cmt_cs_handle_msg(cmt_cs_t *cs, const cmt_msg_info_t *mi)
{
    cmt_peer_id_t peer;
    bool          added;
    int           err;
    int           rc;

    if (cs == NULL || mi == NULL) {
        return CMT_FAULT;
    }
    rc = cs_peer_of_msg(mi, &peer);                                /* :883 */
    if (rc != CMT_OK) {
        if (rc == CMT_FAULT) {
            return CMT_FAULT;
        }
        /* An unattributable peer id. The reference's `handleMsg` returns
         * NOTHING — every message error it meets ends in the log line at
         * :950-957 — so a refusal here is logged the same way rather than
         * propagated out of the event loop. */
        QGP_LOG_ERROR(LOG_TAG, "failed to process message: peer id is "
                               "neither empty nor 32 bytes");
        return CMT_OK;
    }
    added = false;
    err   = CMT_OK;

    switch (mi->msg.kind) {                                        /* :885 */
    case CMT_PB_CONS_MSG_PROPOSAL:                                 /* :886 */
        err = cs->set_proposal(cs, &mi->msg.u.proposal.proposal);  /* :889 */
        if (err == CMT_FAULT) {
            return CMT_FAULT;
        }
        break;

    case CMT_PB_CONS_MSG_BLOCK_PART:                               /* :891 */
        err = cmt_cs_add_proposal_block_part(cs, &mi->msg.u.block_part,
                                             &peer, &added);       /* :893 */
        if (err == CMT_FAULT) {
            return CMT_FAULT;
        }
        /* :901-903 — the reference drops and retakes the mutex here so
         * that the reactor can read the round state. One thread has
         * nothing to yield to, and the reference's own comment says the
         * purpose is reactor visibility, not ordering. */
        if (added && cmt_part_set_is_complete(cs->rs.proposal_block_parts)) {
            rc = cmt_cs_handle_complete_proposal(cs,
                                                 mi->msg.u.block_part.height);
            if (rc == CMT_FAULT) {
                return CMT_FAULT;                              /* :904-906 */
            }
        }
        /* :912-914 (709fd12b; at v0.38.26: gone — :943-947 makes ONE
         * statsMsgQueue send after the switch, with cs.mtx released around
         * it, #5813: a full queue blocked GetRoundState). statsMsgQueue
         * feeds the reactor's statistics only and is NOT ported here
         * (cmt_conr.h "peerStatsRoutine"); one thread holds no mutex to
         * release. */
        if (err != CMT_OK && mi->msg.u.block_part.round != cs->rs.round) {
            /* :908-916 — a block part from a round we have left is not an
             * error at all. */
            err = CMT_OK;                                          /* :915 */
        }
        break;

    case CMT_PB_CONS_MSG_VOTE:                                     /* :918 */
        if (!mi->msg.u.vote.has_vote) {
            /* Go carries a `*types.Vote` here and :921 passes it straight
             * to tryAddVote, which dereferences it at :2116. A nil is a
             * panic there. PEER-REACHABLE → CMT_REJECT: msgs.go:187 can
             * produce a VoteMessage from a wire message with no vote
             * field, so a peer's bytes reach it. */
            err = CMT_REJECT;
            break;
        }
        err = cmt_cs_try_add_vote(cs, &mi->msg.u.vote.vote, &peer, &added);
        if (err == CMT_FAULT) {
            return CMT_FAULT;                                      /* :921 */
        }
        /* :930-932 (709fd12b; at v0.38.26: gone — the one send is at
         * :943-947, see the BlockPart case). statsMsgQueue is not ported. */
        break;

    default:                                                       /* :938 */
        QGP_LOG_ERROR(LOG_TAG, "unknown msg type %d", (int)mi->msg.kind);
        return CMT_OK;                                             /* :940 */
    }

    if (err != CMT_OK) {                                           /* :949 */
        /* :950-957 — the reference LOGS every message error and returns
         * normally; nothing propagates out of handleMsg. */
        QGP_LOG_ERROR(LOG_TAG,
                      "failed to process message: height %lld round %d "
                      "kind %d rc %d",
                      (long long)cs->rs.height, (int)cs->rs.round,
                      (int)mi->msg.kind, err);
    }
    return CMT_OK;
}

int cmt_cs_handle_timeout(cmt_cs_t *cs, const cmt_timeout_info_t *ti,
                          const cmt_round_state_t *rs)
{
    int rc;

    if (cs == NULL || ti == NULL || rs == NULL) {
        return CMT_FAULT;
    }
    /* :965 — the acceptance rule. A timeout for another height, an older
     * round, or an earlier step of the same round is dropped. */
    if (ti->height != rs->height || ti->round < rs->round ||
        (ti->round == rs->round && ti->step < rs->step)) {
        return CMT_OK;                                         /* :966-967 */
    }

    switch (ti->step) {                                            /* :974 */
    case CMT_ROUND_STEP_NEW_HEIGHT:                                /* :975 */
        return cmt_cs_enter_new_round(cs, ti->height, 0);           /* :978 */

    case CMT_ROUND_STEP_NEW_ROUND:                                 /* :980 */
        return cmt_cs_enter_propose(cs, ti->height, ti->round);     /* :981 */

    case CMT_ROUND_STEP_PROPOSE:                                   /* :983 */
        /* :984-986 — PublishEventTimeoutPropose, not ported. */
        return cmt_cs_enter_prevote(cs, ti->height, ti->round);      /* :988 */

    case CMT_ROUND_STEP_PREVOTE_WAIT:                              /* :990 */
        /* :991-993 — PublishEventTimeoutWait, not ported. */
        return cmt_cs_enter_precommit(cs, ti->height, ti->round);   /* :995 */

    case CMT_ROUND_STEP_PRECOMMIT_WAIT:                           /* :997 */
        /* :998-1000 — PublishEventTimeoutWait; :1002
         * emitPrecommitTimeoutMetrics — neither is ported. */
        rc = cmt_cs_enter_precommit(cs, ti->height, ti->round);    /* :1003 */
        if (rc == CMT_FAULT) {
            return rc;
        }
        cs_note_transition_refusal("enterPrecommit", rc);
        return cmt_cs_enter_new_round(cs, ti->height, ti->round + 1);/* :1004 */

    default:                                                      /* :1006 */
        /* :1007 — panic("invalid timeout step"). NODE-LOCAL → CMT_FAULT:
         * every timeout in the queue was put there by this module's own
         * scheduleTimeout with a literal step, and the ticker only ever
         * hands back what it was given (ticker.go:125, :137). */
        QGP_LOG_ERROR(LOG_TAG, "invalid timeout step: %u",
                      (unsigned)ti->step);
        return CMT_FAULT;
    }
}

int cmt_cs_handle_txs_available(cmt_cs_t *cs)
{
    if (cs == NULL) {
        return CMT_FAULT;
    }
    if (cs->rs.round != 0) {                                      /* :1016 */
        return CMT_OK;                                            /* :1017 */
    }

    switch (cs->rs.step) {                                        /* :1020 */
    case CMT_ROUND_STEP_NEW_HEIGHT: {                             /* :1021 */
        bool       need;
        cmt_time_t now;
        int64_t    timeout_commit;
        int        rc;

        need = false;
        rc = cmt_cs_need_proof_block(cs, cs->rs.height, &need);    /* :1022 */
        if (rc != CMT_OK) {
            return rc;
        }
        if (need) {
            return CMT_OK;               /* :1023-1025 — enterNewRound will */
        }
        rc = cs->host.now(cs->host_ctx, &now); /* :1028 — CLOCK SITE 3/5   */
        if (rc != CMT_OK) {
            return CMT_FAULT;
        }
        /* :1027-1028 — "+1ms to ensure RoundStepNewRound timeout always
         * happens after RoundStepNewHeight". */
        timeout_commit = cs_time_sub_ns(cs->rs.start_time, now) +
                         CMT_CS_TIME_IOTA_NS;
        return cmt_cs_schedule_timeout(cs, timeout_commit, cs->rs.height, 0,
                                       CMT_ROUND_STEP_NEW_ROUND); /* :1029 */
    }

    case CMT_ROUND_STEP_NEW_ROUND:                                /* :1031 */
        return cmt_cs_enter_propose(cs, cs->rs.height, 0);        /* :1032 */

    default:
        return CMT_OK;      /* the reference's switch has no other case   */
    }
}

/* ══════════════════════════════════════════════════════════════════════
 * state.go:1048-1127 — enterNewRound, needProofBlock
 * ══════════════════════════════════════════════════════════════════════ */

int cmt_cs_enter_new_round(cmt_cs_t *cs, int64_t height, int32_t round)
{
    cmt_validator_t proposer;
    int32_t         times;
    int32_t         next_round;
    bool            need_proof;
    bool            wait_for_txs;
    int             rc;

    if (cs == NULL) {
        return CMT_FAULT;
    }
    if (cs->rs.height != height || round < cs->rs.round ||
        (cs->rs.round == round && cs->rs.step != CMT_ROUND_STEP_NEW_HEIGHT)) {
        return CMT_OK;                                       /* :1051-1057 */
    }
    /* :1059-1061 is a log line about StartTime being in the future; it
     * reads the clock only to print it (cmt_cs.h's clock note). */

    if (cs->rs.round < round) {                                   /* :1067 */
        rc = cmt_safe_sub_int32(round, cs->rs.round, &times);     /* :1069 */
        if (rc != CMT_OK) {
            /* SafeSubInt32 panics on overflow (safemath.go:25-32).
             * NODE-LOCAL → CMT_FAULT: both rounds are this module's own
             * counters. */
            QGP_LOG_ERROR(LOG_TAG, "round arithmetic overflowed");
            return CMT_FAULT;
        }
        rc = cs_copy_increment_validators(cs, times);        /* :1068-1069 */
        if (rc != CMT_OK) {
            /* :1068-1069 `cs.Validators.CopyIncrementProposerPriority` —
             * every refusal reachable inside it is a Go PANIC on an empty
             * or impossible set (types/validator_set.go:81-83, :132-134,
             * :135-137, :159-161, :197, :207-208, :213-215, :242-244),
             * and the set is THIS NODE'S OWN state, never a peer's bytes.
             * The R1 layer mapped those nine panics to CMT_REJECT before
             * umbrella rev 4 settled the classes (cmt_validator_set.c
             * :457, :693, :703, :719, :751, :835, :860, :896, :899;
             * deviation register R3-AUD-16), so the class is corrected
             * HERE, where the caller is known — the same correction
             * :1751-1758 and :2908-2912 already make for GetProposer.
             * NODE-LOCAL → CMT_FAULT. */
            QGP_LOG_ERROR(LOG_TAG, "CopyIncrementProposerPriority failed "
                                   "(rc %d) on our own validator set", rc);
            return CMT_FAULT;
        }
    }

    /* :1075-1076 — the round step first, then the validators. The copy
     * above has already installed them into rs.validators, which is what
     * :1076 does; the order of the two assignments is not observable
     * because nothing between them reads either. */
    cs_update_round_step(cs, round, CMT_ROUND_STEP_NEW_ROUND);    /* :1075 */

    rc = cmt_validator_set_get_proposer(cs->rs.validators, &proposer);/* :1079 */
    if (rc != CMT_OK) {
        /* GetProposer REJECTs on an empty set, where the reference returns
         * nil and :1079 nil-dereferences. NODE-LOCAL → CMT_FAULT: the
         * validator set is this node's own state. */
        QGP_LOG_ERROR(LOG_TAG, "no proposer for height %lld round %d",
                      (long long)height, (int)round);
        return CMT_FAULT;
    }
    if (round != 0) {                                             /* :1080 */
        cs->rs.proposal             = NULL;                       /* :1082 */
        cs->rs.proposal_block       = NULL;                       /* :1083 */
        cs->rs.proposal_block_parts = NULL;                       /* :1084 */
    }

    rc = cmt_safe_add_int32(round, 1, &next_round);               /* :1092 */
    if (rc != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "round+1 overflowed");   /* NODE-LOCAL     */
        return CMT_FAULT;
    }
    /* :1092 — also track round+1 so a round-skip has somewhere to land. */
    rc = cmt_hvs_set_round(cs->rs.votes, next_round);
    if (rc != CMT_OK) {
        return rc;
    }
    cs->rs.triggered_timeout_precommit = false;                   /* :1093 */
    /* :1095-1097 — PublishEventNewRound, not ported. */

    need_proof = false;
    rc = cmt_cs_need_proof_block(cs, height, &need_proof);        /* :1101 */
    if (rc != CMT_OK) {
        return rc;
    }
    wait_for_txs = cmt_config_wait_for_txs(cs->config) && round == 0 &&
                   !need_proof;                                   /* :1101 */
    if (wait_for_txs) {                                           /* :1102 */
        if (cs->config->create_empty_blocks_interval > 0) {       /* :1103 */
            return cmt_cs_schedule_timeout(
                    cs, cs->config->create_empty_blocks_interval, height,
                    round, CMT_ROUND_STEP_NEW_ROUND);        /* :1104-1105 */
        }
        return CMT_OK;
    }
    return cmt_cs_enter_propose(cs, height, round);               /* :1108 */
}

int cmt_cs_need_proof_block(cmt_cs_t *cs, int64_t height, bool *out)
{
    cmt_header_t *meta;
    bool          found;
    int           rc;

    if (cs == NULL || out == NULL) {
        return CMT_FAULT;
    }
    *out = false;
    if (height == cs->state.initial_height) {                     /* :1115 */
        *out = true;                                              /* :1116 */
        return CMT_OK;
    }
    /* Heap: a cmt_header_t carries fourteen fields, several of them
     * 64-byte hashes, and this is called from a deep call chain. */
    meta = (cmt_header_t *)calloc(1u, sizeof(*meta));
    if (meta == NULL) {
        return CMT_FAULT;
    }
    found = false;
    rc = cs->host.bs_load_block_meta(cs->host_ctx, height - 1, meta, &found);
    if (rc != CMT_OK) {                                           /* :1119 */
        free(meta);
        return CMT_FAULT;
    }
    if (!found) {
        /* :1120-1124 — "short-circuited needProofBlock", the reference's
         * own workaround for cometbft issue 370. */
        free(meta);
        *out = true;                                              /* :1123 */
        return CMT_OK;
    }
    /* :1126 — !bytes.Equal(cs.state.AppHash, lastBlockMeta.Header.AppHash) */
    *out = !(cs->state.app_hash_len == meta->app_hash_len &&
             memcmp(cs->state.app_hash, meta->app_hash,
                    cs->state.app_hash_len) == 0);
    free(meta);
    return CMT_OK;
}

/* ══════════════════════════════════════════════════════════════════════
 * state.go:1135-1308 — enterPropose and the proposal it makes
 * ══════════════════════════════════════════════════════════════════════ */

/** The `defer` of :1148-1159, which runs on EVERY return from
 *  enterPropose. Written out because C has no defer. */
static int cs_enter_propose_done(cmt_cs_t *cs, int64_t height, int32_t round)
{
    bool complete;
    int  rc;

    cs_update_round_step(cs, round, CMT_ROUND_STEP_PROPOSE);      /* :1150 */
    rc = cs_new_step(cs);                                         /* :1151 */
    if (rc != CMT_OK) {
        return rc;
    }
    complete = false;
    rc = cmt_cs_is_proposal_complete(cs, &complete);              /* :1156 */
    if (rc != CMT_OK) {
        return rc;
    }
    if (complete) {
        return cmt_cs_enter_prevote(cs, height, cs->rs.round);    /* :1157 */
    }
    return CMT_OK;
}

/* cometbft@v0.38.26 consensus/state.go:1195-1197 — isProposer() */
static bool cs_is_proposer(cmt_cs_t *cs, const uint8_t *address,
                           size_t address_len)
{
    cmt_validator_t proposer;

    if (cmt_validator_set_get_proposer(cs->rs.validators, &proposer) !=
        CMT_OK) {
        return false;
    }
    return proposer.address_len == address_len &&
           memcmp(proposer.address, address, address_len) == 0;   /* :1196 */
}

int cmt_cs_enter_propose(cmt_cs_t *cs, int64_t height, int32_t round)
{
    uint8_t address[CMT_ADDRESS_SIZE];
    int     rc;

    if (cs == NULL) {
        return CMT_FAULT;
    }
    if (cs->rs.height != height || round < cs->rs.round ||
        (cs->rs.round == round && CMT_ROUND_STEP_PROPOSE <= cs->rs.step)) {
        return CMT_OK;                                       /* :1138-1144 */
    }

    /* :1162 — if the proposal does not arrive in time, prevote anyway. */
    rc = cmt_cs_schedule_timeout(cs, cmt_config_propose(cs->config, round),
                                 height, round, CMT_ROUND_STEP_PROPOSE);
    if (rc != CMT_OK) {
        return rc;
    }

    if (!cs->has_priv_validator) {                                /* :1165 */
        return cs_enter_propose_done(cs, height, round);          /* :1167 */
    }
    if (!cs->priv_validator_pub_key_present) {                    /* :1172 */
        QGP_LOG_ERROR(LOG_TAG, "propose step; empty priv validator "
                               "public key");                     /* :1175 */
        return cs_enter_propose_done(cs, height, round);          /* :1176 */
    }
    rc = cs_priv_validator_address(cs, address);                  /* :1179 */
    if (rc != CMT_OK) {
        return CMT_FAULT;
    }
    if (!cmt_validator_set_has_address(cs->rs.validators, address,
                                       sizeof(address))) {        /* :1182 */
        return cs_enter_propose_done(cs, height, round);          /* :1184 */
    }
    if (cs_is_proposer(cs, address, sizeof(address))) {           /* :1187 */
        rc = cs->decide_proposal(cs, height, round);              /* :1189 */
        if (rc == CMT_FAULT) {
            return rc;
        }
    }
    return cs_enter_propose_done(cs, height, round);
}

/* cometbft@v0.38.26 consensus/state.go:1274-1308 — createProposalBlock() */
static int cs_create_proposal_block(cmt_cs_t *cs, cmt_block_t **out)
{
    cmt_extended_commit_t     *last_ext_commit;
    cmt_extended_commit_sig_t *sigs;
    uint8_t                    proposer_addr[CMT_ADDRESS_SIZE];
    cmt_block_t               *slot;
    size_t                     n_sigs;
    int                        rc;

    if (!cs->has_priv_validator) {
        return CMT_REJECT;                                   /* :1275-1277 */
    }

    n_sigs = (size_t)cmt_vote_set_size(cs->rs.last_commit);
    if (n_sigs > (size_t)CMT_VALSET_MAX) {
        return CMT_FAULT;    /* NODE-LOCAL: our own set exceeds its bound */
    }
    last_ext_commit = (cmt_extended_commit_t *)calloc(1u,
                                                      sizeof(*last_ext_commit));
    sigs = (cmt_extended_commit_sig_t *)calloc(n_sigs == 0u ? 1u : n_sigs,
                                               sizeof(*sigs));
    if (last_ext_commit == NULL || sigs == NULL) {
        free(last_ext_commit);
        free(sigs);
        return CMT_FAULT;
    }

    if (cs->rs.height == cs->state.initial_height) {              /* :1282 */
        /* :1285 — `&types.ExtendedCommit{}`: empty, but not nil. */
        last_ext_commit->extended_signatures     = sigs;
        last_ext_commit->extended_signatures_cap = n_sigs;
        last_ext_commit->extended_signatures_len = 0u;
    } else if (cmt_vote_set_has_two_thirds_majority(cs->rs.last_commit)) {
        rc = cmt_vote_set_make_extended_commit(cs->rs.last_commit,
                                               cs->state.consensus_params.abci,
                                               sigs, n_sigs,
                                               last_ext_commit);  /* :1289 */
        if (rc != CMT_OK) {
            free(last_ext_commit);
            free(sigs);
            return rc;
        }
    } else {
        free(last_ext_commit);
        free(sigs);
        return CMT_REJECT;                                   /* :1291-1292 */
    }

    if (!cs->priv_validator_pub_key_present) {                    /* :1295 */
        free(last_ext_commit);
        free(sigs);
        return CMT_REJECT;                                   /* :1298      */
    }
    rc = cs_priv_validator_address(cs, proposer_addr);            /* :1301 */
    if (rc != CMT_OK) {
        free(last_ext_commit);
        free(sigs);
        return CMT_FAULT;
    }

    slot = NULL;
    rc = cs_take_block_slot(cs, &slot);
    if (rc != CMT_OK) {
        free(last_ext_commit);
        free(sigs);
        return rc;
    }
    rc = cs->host.create_proposal_block(cs->host_ctx, cs->rs.height,
                                        &cs->state, last_ext_commit,
                                        proposer_addr, sizeof(proposer_addr),
                                        slot);                    /* :1303 */
    free(last_ext_commit);
    free(sigs);
    if (rc != CMT_OK) {
        /* :1304-1306 — the reference PANICS on this error. NODE-LOCAL →
         * CMT_FAULT: the block executor is this node's own application
         * and no peer input reaches it here. */
        QGP_LOG_ERROR(LOG_TAG, "CreateProposalBlock failed: rc %d", rc);
        return CMT_FAULT;
    }
    *out = slot;
    return CMT_OK;
}

int cmt_cs_default_decide_proposal(cmt_cs_t *cs, int64_t height, int32_t round)
{
    cmt_block_t          *block;
    cmt_part_set_t       *block_parts;
    cmt_part_set_header_t psh;
    cmt_block_id_t        prop_block_id;
    cmt_proposal_t       *proposal;
    cmt_msg_info_t       *mi;
    uint8_t               block_hash[CMT_TMHASH_SIZE];
    uint32_t              i;
    uint32_t              total;
    int                   rc;

    if (cs == NULL) {
        return CMT_FAULT;
    }
    block       = NULL;
    block_parts = NULL;

    if (cs->rs.valid_block != NULL) {                             /* :1204 */
        block       = cs->rs.valid_block;                         /* :1206 */
        block_parts = cs->rs.valid_block_parts;
    } else {
        rc = cs_create_proposal_block(cs, &block);                /* :1210 */
        if (rc == CMT_FAULT) {
            return rc;
        }
        if (rc != CMT_OK) {
            /* :1211-1213 — the reference logs and returns. */
            QGP_LOG_ERROR(LOG_TAG, "unable to create proposal block");
            return CMT_OK;
        }
        if (block == NULL) {
            /* :1214-1216 — panic("createProposalBlock should not provide a
             * nil block without errors"). NODE-LOCAL → CMT_FAULT. */
            QGP_LOG_ERROR(LOG_TAG, "createProposalBlock gave a nil block "
                                   "without an error");
            return CMT_FAULT;
        }
        /* :1217 is a metric. :1218 — MakePartSet into the PROPOSER'S OWN
         * buffer, never into one of the three slots: the parts queued at
         * :1241-1244 point into it and `defaultSetProposal` would
         * otherwise be free to take that slot on the very next step. The
         * reasoning and the host's obligation are in cmt_cs.h. */
        if (cs->slots->marshal_parts == NULL ||
            cs->slots->marshal_scratch == NULL) {
            QGP_LOG_ERROR(LOG_TAG, "proposer marshal buffer is not backed");
            return CMT_FAULT;                          /* NODE-LOCAL      */
        }
        memset(&cs->slots->marshal_part_set, 0,
               sizeof(cs->slots->marshal_part_set));
        rc = cmt_block_make_part_set(block, (uint32_t)CMT_BLOCK_PART_SIZE_BYTES,
                                     cs->slots->marshal_scratch,
                                     cs->slots->marshal_scratch_cap,
                                     cs->slots->marshal_parts,
                                     cs->slots->marshal_parts_cap,
                                     &cs->slots->marshal_part_set);
        if (rc != CMT_OK) {
            /* :1219-1222 — the reference logs and returns. */
            QGP_LOG_ERROR(LOG_TAG, "unable to create proposal block part set");
            return CMT_OK;
        }
        block_parts = &cs->slots->marshal_part_set;
    }

    /* :1227 — flush the WAL, or the privValidator may refuse to sign. */
    if (cs->host.wal_flush_and_sync(cs->host_ctx) != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "failed flushing WAL to disk");    /* :1228 */
    }

    rc = cmt_block_hash(block, block_hash);                       /* :1232 */
    if (rc != CMT_OK) {
        return CMT_FAULT;         /* NODE-LOCAL: our own block will not hash */
    }
    rc = cmt_part_set_header(block_parts, &psh);                  /* :1232 */
    if (rc != CMT_OK) {
        return CMT_FAULT;
    }
    memset(&prop_block_id, 0, sizeof(prop_block_id));
    memcpy(prop_block_id.hash, block_hash, sizeof(block_hash));
    prop_block_id.hash_len       = sizeof(block_hash);
    prop_block_id.part_set_header = psh;

    proposal = (cmt_proposal_t *)calloc(1u, sizeof(*proposal));
    mi       = (cmt_msg_info_t *)calloc(1u, sizeof(*mi));
    if (proposal == NULL || mi == NULL) {
        free(proposal);
        free(mi);
        return CMT_FAULT;
    }
    {
        cmt_time_t now;

        /* proposal.go:44 reads the clock inside NewProposal; this tree's
         * cmt_new_proposal takes it as an argument (cmt_proposal.h:98-101)
         * so that every clock read is at a call site. It is the same
         * instant the reference stamps. */
        if (cs->host.now(cs->host_ctx, &now) != CMT_OK) {
            free(proposal);
            free(mi);
            return CMT_FAULT;
        }
        rc = cmt_new_proposal(height, round, cs->rs.valid_round,
                              &prop_block_id, now, proposal);     /* :1233 */
    }
    if (rc != CMT_OK) {
        free(proposal);
        free(mi);
        return rc;
    }

    rc = cs->host.sign_proposal(cs->host_ctx, cs->state.chain_id,
                                cs->state.chain_id_len, proposal);/* :1235 */
    if (rc != CMT_OK) {
        /* :1247-1249 — a signing failure is logged (unless replaying) and
         * nothing is sent. */
        if (!cs->replay_mode) {
            QGP_LOG_ERROR(LOG_TAG, "propose step; failed signing proposal: "
                                   "height %lld round %d",
                          (long long)height, (int)round);
        }
        free(proposal);
        free(mi);
        return CMT_OK;
    }

    /* :1239 — our own proposal goes onto the internal queue like any
     * other message and is handled on a LATER step. */
    mi->msg.kind                = CMT_PB_CONS_MSG_PROPOSAL;
    mi->msg.u.proposal.proposal = *proposal;
    cs_msg_set_peer(mi, NULL);
    rc = cs_send_internal_message(cs, mi);
    if (rc != CMT_OK) {
        free(proposal);
        free(mi);
        return rc;
    }

    total = cmt_part_set_total(block_parts);                      /* :1241 */
    for (i = 0u; i < total; i++) {
        const cmt_part_t *part = cmt_part_set_get_part(block_parts, i);

        if (part == NULL) {
            /* Go indexes its own freshly built part set at :1242 and a
             * nil there is a panic at :1243. NODE-LOCAL → CMT_FAULT. */
            free(proposal);
            free(mi);
            return CMT_FAULT;
        }
        memset(mi, 0, sizeof(*mi));
        mi->msg.kind                = CMT_PB_CONS_MSG_BLOCK_PART;
        mi->msg.u.block_part.height = cs->rs.height;              /* :1243 */
        mi->msg.u.block_part.round  = cs->rs.round;
        mi->msg.u.block_part.part   = *part;
        cs_msg_set_peer(mi, NULL);
        rc = cs_send_internal_message(cs, mi);
        if (rc != CMT_OK) {
            free(proposal);
            free(mi);
            return rc;
        }
    }
    free(proposal);
    free(mi);
    return CMT_OK;
}

int cmt_cs_is_proposal_complete(cmt_cs_t *cs, bool *out)
{
    cmt_vote_set_t *prevotes;

    if (cs == NULL || out == NULL) {
        return CMT_FAULT;
    }
    *out = false;
    if (cs->rs.proposal == NULL || cs->rs.proposal_block == NULL) {
        return CMT_OK;                                       /* :1255-1257 */
    }
    if (cs->rs.proposal->pol_round < 0) {                         /* :1260 */
        *out = true;                                              /* :1261 */
        return CMT_OK;
    }
    prevotes = cmt_hvs_prevotes(cs->rs.votes, cs->rs.proposal->pol_round);
    *out = cmt_vote_set_has_two_thirds_majority(prevotes);        /* :1264 */
    return CMT_OK;
}

/* ══════════════════════════════════════════════════════════════════════
 * state.go:1314-1429 — enterPrevote, defaultDoPrevote, enterPrevoteWait
 * ══════════════════════════════════════════════════════════════════════ */

int cmt_cs_enter_prevote(cmt_cs_t *cs, int64_t height, int32_t round)
{
    int rc;

    if (cs == NULL) {
        return CMT_FAULT;
    }
    if (cs->rs.height != height || round < cs->rs.round ||
        (cs->rs.round == round && CMT_ROUND_STEP_PREVOTE <= cs->rs.step)) {
        return CMT_OK;                                       /* :1317-1323 */
    }
    rc = cs->do_prevote(cs, height, round);                       /* :1334 */
    if (rc == CMT_FAULT) {
        return rc;
    }
    /* The defer of :1325-1329, which runs after doPrevote. */
    cs_update_round_step(cs, round, CMT_ROUND_STEP_PREVOTE);      /* :1327 */
    return cs_new_step(cs);                                       /* :1328 */
}

int cmt_cs_default_do_prevote(cmt_cs_t *cs, int64_t height, int32_t round)
{
    cmt_part_set_header_t psh;
    uint8_t               hash[CMT_TMHASH_SIZE];
    bool                  accept;
    int                   rc;

    if (cs == NULL) {
        return CMT_FAULT;
    }
    (void)height;
    (void)round;

    if (cs->rs.locked_block != NULL) {                            /* :1344 */
        rc = cmt_block_hash(cs->rs.locked_block, hash);           /* :1346 */
        if (rc != CMT_OK) {
            return CMT_FAULT;      /* NODE-LOCAL: our own locked block     */
        }
        rc = cmt_part_set_header(cs->rs.locked_block_parts, &psh);
        if (rc != CMT_OK) {
            return CMT_FAULT;
        }
        return cmt_cs_sign_add_vote(cs, CMT_PB_MSG_TYPE_PREVOTE, hash,
                                    sizeof(hash), &psh, NULL);    /* :1346 */
    }

    memset(&psh, 0, sizeof(psh));   /* the reference's PartSetHeader{}     */

    if (cs->rs.proposal_block == NULL) {                          /* :1351 */
        return cmt_cs_sign_add_vote(cs, CMT_PB_MSG_TYPE_PREVOTE, NULL, 0u,
                                    &psh, NULL);                  /* :1353 */
    }

    rc = cs->host.validate_block(cs->host_ctx, &cs->state,
                                 cs->rs.proposal_block);          /* :1358 */
    if (rc == CMT_FAULT) {
        /* NODE-LOCAL (W1.7): the validation could not be carried out on
         * THIS node — a clock read for the block-time tolerance
         * (state/validation.go:124-129), a store or allocation failure.
         * That says nothing about the block, so it is not a nil vote; the
         * reference's ValidateBlock has no such class (every error it
         * returns is a verdict on the block), and this port stops instead,
         * as it does at the precommit and finalize sites. */
        QGP_LOG_ERROR(LOG_TAG, "prevote step: CMT_FAULT validating the "
                               "proposal block — stopping");
        return CMT_FAULT;
    }
    if (rc != CMT_OK) {
        /* :1359-1365 — an invalid proposal block (CMT_REJECT) is a
         * PREVOTE FOR NIL, not an error. This is the one ValidateBlock
         * site of the three that simply votes nil. */
        QGP_LOG_ERROR(LOG_TAG, "prevote step: consensus deems this block "
                               "invalid; prevoting nil");
        return cmt_cs_sign_add_vote(cs, CMT_PB_MSG_TYPE_PREVOTE, NULL, 0u,
                                    &psh, NULL);                  /* :1363 */
    }

    accept = false;
    rc = cs->host.process_proposal(cs->host_ctx, cs->rs.proposal_block,
                                   &cs->state, &accept);          /* :1377 */
    if (rc != CMT_OK) {
        /* :1378-1382 — panic("state machine returned an error when calling
         * ProcessProposal"). NODE-LOCAL → CMT_FAULT: the error is the
         * local application's, not the proposal's; a REJECTED proposal is
         * `accept == false` below and is a different thing entirely. */
        QGP_LOG_ERROR(LOG_TAG, "state machine returned an error when "
                               "calling ProcessProposal");
        return CMT_FAULT;
    }
    /* :1383 is a metric. */
    if (!accept) {                                                /* :1386 */
        QGP_LOG_ERROR(LOG_TAG, "prevote step: state machine rejected a "
                               "proposed block; prevoting nil");
        return cmt_cs_sign_add_vote(cs, CMT_PB_MSG_TYPE_PREVOTE, NULL, 0u,
                                    &psh, NULL);                  /* :1389 */
    }

    rc = cmt_block_hash(cs->rs.proposal_block, hash);             /* :1397 */
    if (rc != CMT_OK) {
        return CMT_FAULT;
    }
    rc = cmt_part_set_header(cs->rs.proposal_block_parts, &psh);
    if (rc != CMT_OK) {
        return CMT_FAULT;
    }
    return cmt_cs_sign_add_vote(cs, CMT_PB_MSG_TYPE_PREVOTE, hash,
                                sizeof(hash), &psh, NULL);        /* :1397 */
}

int cmt_cs_enter_prevote_wait(cmt_cs_t *cs, int64_t height, int32_t round)
{
    bool has_any;
    int  rc;

    if (cs == NULL) {
        return CMT_FAULT;
    }
    if (cs->rs.height != height || round < cs->rs.round ||
        (cs->rs.round == round &&
         CMT_ROUND_STEP_PREVOTE_WAIT <= cs->rs.step)) {
        return CMT_OK;                                       /* :1404-1410 */
    }
    has_any = false;
    rc = cmt_vote_set_has_two_thirds_any(cmt_hvs_prevotes(cs->rs.votes, round),
                                         &has_any);               /* :1412 */
    if (rc != CMT_OK) {
        return rc;
    }
    if (!has_any) {
        /* :1413-1416 — panic. NODE-LOCAL → CMT_FAULT: every caller of
         * enterPrevoteWait has just established +2/3-any on this very set
         * (:2312-2313), so reaching here means this module contradicted
         * itself. */
        QGP_LOG_ERROR(LOG_TAG,
                      "entering prevote wait step (%lld/%d), but prevotes "
                      "does not have any +2/3 votes",
                      (long long)height, (int)round);
        return CMT_FAULT;
    }
    /* :1428 — wait for more prevotes, then enterPrecommit. */
    rc = cmt_cs_schedule_timeout(cs, cmt_config_prevote(cs->config, round),
                                 height, round,
                                 CMT_ROUND_STEP_PREVOTE_WAIT);
    if (rc != CMT_OK) {
        return rc;
    }
    /* The defer of :1421-1425. */
    cs_update_round_step(cs, round, CMT_ROUND_STEP_PREVOTE_WAIT); /* :1423 */
    return cs_new_step(cs);                                       /* :1424 */
}

/* ══════════════════════════════════════════════════════════════════════
 * state.go:1437-1588 — enterPrecommit, enterPrecommitWait
 * ══════════════════════════════════════════════════════════════════════ */

/** The `defer` of :1450-1454. */
static int cs_enter_precommit_done(cmt_cs_t *cs, int32_t round)
{
    cs_update_round_step(cs, round, CMT_ROUND_STEP_PRECOMMIT);   /* :1452 */
    return cs_new_step(cs);                                      /* :1453 */
}

int cmt_cs_enter_precommit(cmt_cs_t *cs, int64_t height, int32_t round)
{
    cmt_part_set_header_t psh_nil;
    cmt_block_id_t        block_id;
    cmt_block_id_t        pol_block_id_unused;
    int32_t               pol_round;
    bool                  ok;
    int                   rc;

    if (cs == NULL) {
        return CMT_FAULT;
    }
    if (cs->rs.height != height || round < cs->rs.round ||
        (cs->rs.round == round && CMT_ROUND_STEP_PRECOMMIT <= cs->rs.step)) {
        return CMT_OK;                                      /* :1440-1446 */
    }
    memset(&psh_nil, 0, sizeof(psh_nil));   /* types.PartSetHeader{}      */

    ok = false;
    rc = cmt_vote_set_two_thirds_majority(
            cmt_hvs_prevotes(cs->rs.votes, round), &block_id, &ok); /* :1457 */
    if (rc != CMT_OK) {
        return rc;
    }

    if (!ok) {                                                   /* :1460 */
        /* :1461-1465 are two log lines. :1467 — no polka, precommit nil. */
        rc = cmt_cs_sign_add_vote(cs, CMT_PB_MSG_TYPE_PRECOMMIT, NULL, 0u,
                                  &psh_nil, NULL);
        if (rc == CMT_FAULT) {
            return rc;
        }
        return cs_enter_precommit_done(cs, round);               /* :1468 */
    }
    /* :1472-1474 — PublishEventPolka, not ported. */

    /* :1477 — `polRound, _ := cs.Votes.POLInfo()`. Go discards the second
     * return; `cmt_hvs_pol_info` does NOT accept NULL for it (cmt_hvs.h:
     * "Always written", and its loop uses the buffer as working storage),
     * so the discard is spelled with a real one. */
    rc = cmt_hvs_pol_info(cs->rs.votes, &pol_round, &pol_block_id_unused);
    if (rc != CMT_OK) {
        return rc;
    }
    if (pol_round < round) {
        /* :1479 — panic("this POLRound should be %v but got %v").
         * NODE-LOCAL → CMT_FAULT: TwoThirdsMajority on THIS round's
         * prevotes just said yes at :1457, so POLInfo — which walks the
         * same height vote set downward from the current round
         * (height_vote_set.go:170-183) — cannot answer with a lower round
         * unless the two disagree with each other. */
        QGP_LOG_ERROR(LOG_TAG, "this POLRound should be %d but got %d",
                      (int)round, (int)pol_round);
        return CMT_FAULT;
    }

    if (block_id.hash_len == 0u) {                              /* :1483 */
        /* +2/3 prevoted nil: unlock and precommit nil. */
        if (cs->rs.locked_block != NULL) {                      /* :1484 */
            cs->rs.locked_round       = -1;                     /* :1488 */
            cs->rs.locked_block       = NULL;                   /* :1489 */
            cs->rs.locked_block_parts = NULL;                   /* :1490 */
            /* :1492-1494 — PublishEventUnlock, not ported. */
        }
        rc = cmt_cs_sign_add_vote(cs, CMT_PB_MSG_TYPE_PRECOMMIT, NULL, 0u,
                                  &psh_nil, NULL);              /* :1497 */
        if (rc == CMT_FAULT) {
            return rc;
        }
        return cs_enter_precommit_done(cs, round);              /* :1498 */
    }

    /* At this point +2/3 prevoted for a particular block. */

    if (cmt_block_hashes_to(cs->rs.locked_block, block_id.hash,
                            block_id.hash_len)) {               /* :1504 */
        cs->rs.locked_round = round;                            /* :1506 */
        /* :1508-1510 — PublishEventRelock, not ported. */
        rc = cmt_cs_sign_add_vote(cs, CMT_PB_MSG_TYPE_PRECOMMIT,
                                  block_id.hash, block_id.hash_len,
                                  &block_id.part_set_header,
                                  cs->rs.locked_block);         /* :1512 */
        if (rc == CMT_FAULT) {
            return rc;
        }
        return cs_enter_precommit_done(cs, round);              /* :1513 */
    }

    if (cmt_block_hashes_to(cs->rs.proposal_block, block_id.hash,
                            block_id.hash_len)) {               /* :1517 */
        rc = cs->host.validate_block(cs->host_ctx, &cs->state,
                                     cs->rs.proposal_block);    /* :1521 */
        if (rc != CMT_OK) {
            /* :1522 — panic("precommit step; +2/3 prevoted for an invalid
             * block"). CLASS: CMT_FAULT, and it is ARGUABLE — a byzantine
             * two thirds of the validator set can drive the node here with
             * a block this node itself considers invalid, so a peer's
             * input DOES reach it. The reference nevertheless halts
             * deliberately: at that point the chain has committed to a
             * block this node cannot validate, and continuing would mean
             * voting on state it disagrees with. Umbrella rev 4 requires an
             * arguable class to go to the operator rather than be chosen
             * silently; it was put to the operator on 2026-09-10 with the
             * causal chain (a byzantine +2/3, or this node's validation
             * diverging from everyone else's through a bug or a version
             * skew, in which case every node on the old build stops at the
             * same moment) and the answer was: THE NODE MAY STOP. FAULT
             * stands. */
            QGP_LOG_ERROR(LOG_TAG, "precommit step; +2/3 prevoted for an "
                                   "invalid block");
            return CMT_FAULT;
        }
        /* :1525-1527 — LOCK. Two names now point at one block and one part
         * set, exactly as Go's two assignments alias one object. */
        cs->rs.locked_round       = round;                      /* :1525 */
        cs->rs.locked_block       = cs->rs.proposal_block;      /* :1526 */
        cs->rs.locked_block_parts = cs->rs.proposal_block_parts;/* :1527 */
        /* :1529-1531 — PublishEventLock, not ported. */
        rc = cmt_cs_sign_add_vote(cs, CMT_PB_MSG_TYPE_PRECOMMIT,
                                  block_id.hash, block_id.hash_len,
                                  &block_id.part_set_header,
                                  cs->rs.proposal_block);       /* :1533 */
        if (rc == CMT_FAULT) {
            return rc;
        }
        return cs_enter_precommit_done(cs, round);              /* :1534 */
    }

    /* :1537-1539 — a polka for a block we do not have: unlock, arrange to
     * fetch it, precommit nil. */
    cs->rs.locked_round       = -1;                             /* :1542 */
    cs->rs.locked_block       = NULL;                           /* :1543 */
    cs->rs.locked_block_parts = NULL;                           /* :1544 */

    if (!cmt_part_set_has_header(cs->rs.proposal_block_parts,
                                 &block_id.part_set_header)) {  /* :1546 */
        cs->rs.proposal_block       = NULL;                     /* :1547 */
        cs->rs.proposal_block_parts = NULL;   /* clear the name first     */
        rc = cs_new_part_set_from_header(cs, &block_id.part_set_header,
                                         &cs->rs.proposal_block_parts);
        if (rc == CMT_FAULT) {                                  /* :1548 */
            return rc;
        }
        if (rc != CMT_OK) {
            /* The bound refused it. Both names stay NULL and the step
             * runs to its end — the nil precommit of :1555 below is
             * exactly what the reference signs here. */
            cs_part_set_bound_refused("enterPrecommit",
                                      &block_id.part_set_header);
            cs->rs.proposal_block_parts = NULL;
        }
    }
    /* :1551-1553 — PublishEventUnlock, not ported. */
    rc = cmt_cs_sign_add_vote(cs, CMT_PB_MSG_TYPE_PRECOMMIT, NULL, 0u,
                              &psh_nil, NULL);                  /* :1555 */
    if (rc == CMT_FAULT) {
        return rc;
    }
    return cs_enter_precommit_done(cs, round);
}

int cmt_cs_enter_precommit_wait(cmt_cs_t *cs, int64_t height, int32_t round)
{
    bool has_any;
    int  rc;

    if (cs == NULL) {
        return CMT_FAULT;
    }
    if (cs->rs.height != height || round < cs->rs.round ||
        (cs->rs.round == round && cs->rs.triggered_timeout_precommit)) {
        return CMT_OK;                                      /* :1562-1569 */
    }
    has_any = false;
    rc = cmt_vote_set_has_two_thirds_any(
            cmt_hvs_precommits(cs->rs.votes, round), &has_any);  /* :1571 */
    if (rc != CMT_OK) {
        return rc;
    }
    if (!has_any) {
        /* :1572-1575 — panic. NODE-LOCAL → CMT_FAULT, for the same reason
         * as :1413: every caller (:2344, :2348) has just established
         * +2/3-any on this same precommit set. */
        QGP_LOG_ERROR(LOG_TAG,
                      "entering precommit wait step (%lld/%d), but "
                      "precommits does not have any +2/3 votes",
                      (long long)height, (int)round);
        return CMT_FAULT;
    }
    /* :1587 — wait for more precommits, then enterNewRound. */
    rc = cmt_cs_schedule_timeout(cs, cmt_config_precommit(cs->config, round),
                                 height, round,
                                 CMT_ROUND_STEP_PRECOMMIT_WAIT);
    if (rc != CMT_OK) {
        return rc;
    }
    /* The defer of :1580-1584. Note it does NOT call updateRoundStep. */
    cs->rs.triggered_timeout_precommit = true;                  /* :1582 */
    return cs_new_step(cs);                                     /* :1583 */
}

/* ══════════════════════════════════════════════════════════════════════
 * state.go:1591-1805 — enterCommit, tryFinalizeCommit, finalizeCommit
 * ══════════════════════════════════════════════════════════════════════ */

/** The `defer` of :1604-1614, which ends in tryFinalizeCommit. */
static int cs_enter_commit_done(cmt_cs_t *cs, int64_t height,
                                int32_t commit_round)
{
    cmt_time_t now;
    int        rc;

    /* :1606-1607 — cs.Round is deliberately unchanged; commitRound names
     * the precommit set that carried the decision. */
    cs_update_round_step(cs, cs->rs.round, CMT_ROUND_STEP_COMMIT);/* :1607 */
    cs->rs.commit_round = commit_round;                          /* :1608 */
    rc = cs->host.now(cs->host_ctx, &now);   /* :1609 — CLOCK SITE 4/5    */
    if (rc != CMT_OK) {
        return CMT_FAULT;
    }
    cs->rs.commit_time = now;                                    /* :1609 */
    rc = cs_new_step(cs);                                        /* :1610 */
    if (rc != CMT_OK) {
        return rc;
    }
    return cmt_cs_try_finalize_commit(cs, height);               /* :1613 */
}

int cmt_cs_enter_commit(cmt_cs_t *cs, int64_t height, int32_t commit_round)
{
    cmt_block_id_t block_id;
    bool           ok;
    int            rc;

    if (cs == NULL) {
        return CMT_FAULT;
    }
    if (cs->rs.height != height || CMT_ROUND_STEP_COMMIT <= cs->rs.step) {
        return CMT_OK;                                      /* :1594-1600 */
    }

    ok = false;
    rc = cmt_vote_set_two_thirds_majority(
            cmt_hvs_precommits(cs->rs.votes, commit_round), &block_id, &ok);
    if (rc != CMT_OK) {                                          /* :1616 */
        return rc;
    }
    if (!ok) {
        /* :1618 — panic("RunActionCommit() expects +2/3 precommits").
         * NODE-LOCAL → CMT_FAULT: the only caller (:2339) enters here
         * having just read the same majority off the same set. */
        QGP_LOG_ERROR(LOG_TAG, "enterCommit expects +2/3 precommits");
        return CMT_FAULT;
    }

    /* :1621-1628 — the Locked* names no longer matter; if they name the
     * committed block, move them onto ProposalBlock. This is the alias at
     * :1626-1627: two names, one slot. */
    if (cmt_block_hashes_to(cs->rs.locked_block, block_id.hash,
                            block_id.hash_len)) {                /* :1624 */
        cs->rs.proposal_block       = cs->rs.locked_block;       /* :1626 */
        cs->rs.proposal_block_parts = cs->rs.locked_block_parts; /* :1627 */
    }

    if (!cmt_block_hashes_to(cs->rs.proposal_block, block_id.hash,
                             block_id.hash_len)) {               /* :1631 */
        if (!cmt_part_set_has_header(cs->rs.proposal_block_parts,
                                     &block_id.part_set_header)) {/* :1632 */
            cs->rs.proposal_block       = NULL;                  /* :1641 */
            cs->rs.proposal_block_parts = NULL;   /* clear before taking  */
            rc = cs_new_part_set_from_header(cs, &block_id.part_set_header,
                                             &cs->rs.proposal_block_parts);
            if (rc == CMT_FAULT) {                               /* :1642 */
                return rc;
            }
            if (rc != CMT_OK) {
                /* The bound refused it. Both names stay NULL and the
                 * `defer` below still runs: step Commit, commit_round
                 * set, tryFinalizeCommit — which will decline at :1667
                 * because we have no block, exactly as it declines for a
                 * commit whose block has not arrived. */
                cs_part_set_bound_refused("enterCommit",
                                          &block_id.part_set_header);
                cs->rs.proposal_block_parts = NULL;
            }
            /* :1644-1646 — PublishEventValidBlock, not ported. */
            if (cs->listener.on_valid_block != NULL) {
                cs->listener.on_valid_block(cs->listener_ctx,
                                            &cs->rs);            /* :1648 */
            }
        }
    }
    return cs_enter_commit_done(cs, height, commit_round);
}

int cmt_cs_try_finalize_commit(cmt_cs_t *cs, int64_t height)
{
    cmt_block_id_t block_id;
    bool           ok;
    int            rc;

    if (cs == NULL) {
        return CMT_FAULT;
    }
    if (cs->rs.height != height) {
        /* :1658 — panic("tryFinalizeCommit() cs.Height vs height").
         * NODE-LOCAL → CMT_FAULT: both callers (:1613, :2059) pass a
         * height they read out of this same state machine. */
        QGP_LOG_ERROR(LOG_TAG, "tryFinalizeCommit() cs.Height %lld vs "
                               "height %lld",
                      (long long)cs->rs.height, (long long)height);
        return CMT_FAULT;
    }

    ok = false;
    rc = cmt_vote_set_two_thirds_majority(
            cmt_hvs_precommits(cs->rs.votes, cs->rs.commit_round),
            &block_id, &ok);                                     /* :1661 */
    if (rc != CMT_OK) {
        return rc;
    }
    if (!ok || block_id.hash_len == 0u) {                        /* :1662 */
        QGP_LOG_ERROR(LOG_TAG, "failed attempt to finalize commit; there "
                               "was no +2/3 majority or +2/3 was for nil");
        return CMT_OK;                                           /* :1664 */
    }
    if (!cmt_block_hashes_to(cs->rs.proposal_block, block_id.hash,
                             block_id.hash_len)) {               /* :1667 */
        /* :1670-1675 — we do not have the block yet; wait for it. */
        return CMT_OK;
    }
    return cmt_cs_finalize_commit(cs, height);                   /* :1678 */
}

int cmt_cs_finalize_commit(cmt_cs_t *cs, int64_t height)
{
    cmt_block_id_t             block_id;
    cmt_block_t               *block;
    cmt_part_set_t            *block_parts;
    cmt_extended_commit_t     *seen_ext_commit;
    cmt_extended_commit_sig_t *sigs;
    cmt_commit_t              *plain_commit;
    cmt_commit_sig_t          *plain_sigs;
    uint8_t                    block_hash[CMT_TMHASH_SIZE];
    cmt_part_set_header_t      psh;
    cmt_block_id_t             apply_block_id;
    int64_t                    store_height;
    size_t                     n_sigs;
    bool                       ok;
    bool                       ext_enabled;
    int                        rc;

    if (cs == NULL) {
        return CMT_FAULT;
    }
    if (cs->rs.height != height || cs->rs.step != CMT_ROUND_STEP_COMMIT) {
        return CMT_OK;                                      /* :1685-1691 */
    }
    /* :1693 — calculatePrevoteMessageDelayMetrics, not ported. */

    ok = false;
    rc = cmt_vote_set_two_thirds_majority(
            cmt_hvs_precommits(cs->rs.votes, cs->rs.commit_round),
            &block_id, &ok);                                     /* :1695 */
    if (rc != CMT_OK) {
        return rc;
    }
    block       = cs->rs.proposal_block;                         /* :1696 */
    block_parts = cs->rs.proposal_block_parts;

    if (!ok) {
        /* :1699 — panic. NODE-LOCAL → CMT_FAULT: tryFinalizeCommit read
         * the same majority off the same set two calls ago (:1661). */
        QGP_LOG_ERROR(LOG_TAG, "cannot finalize commit; commit does not "
                               "have 2/3 majority");
        return CMT_FAULT;
    }
    if (!cmt_part_set_has_header(block_parts, &block_id.part_set_header)) {
        /* :1702 — panic("expected ProposalBlockParts header to be commit
         * header"). CMT_FAULT, IDENTICAL TO THE REFERENCE, and classed
         * with R2C-3 ("the node may stop"), not as node-local.
         *
         * IT IS PEER-REACHABLE, and the earlier claim here — "enterCommit
         * installed these parts against this same header" — is FALSE on
         * the alias path (deviation register R3-AUD-13). The trigger:
         * SAME BLOCK HASH, TWO PART SETS. This node locks alone on
         * (H, psh1) in some round; in a later round a byzantine proposer
         * re-proposes the SAME block X with a different byte layout, so
         * its PartSetHeader is psh2 while its header hash is unchanged
         * (the header hashes FIELDS, the part set hashes BYTES, and the
         * proto3 decoder accepts either field order — cmt_pb_store.c
         * :2234-2237). The unlocked honest nodes prevote (H, psh2); this
         * node relocks at :1504-1513, which sets LockedRound but does NOT
         * refresh LockedBlockParts, so it still holds psh1's parts and
         * precommits (H, psh2). On +2/3, enterCommit ALIASES those psh1
         * parts onto ProposalBlockParts (:1624-1627) and its :1631 test
         * is false, so :1632-1642 never replaces them — and this line
         * fires. One byzantine proposer plus one node locked alone is
         * enough; the others commit and this node stops. The reference
         * halts here for the same input, which is why the class is the
         * reference's and not a port decision. */
        QGP_LOG_ERROR(LOG_TAG, "expected ProposalBlockParts header to be "
                               "commit header");
        return CMT_FAULT;
    }
    if (!cmt_block_hashes_to(block, block_id.hash, block_id.hash_len)) {
        /* :1705 — panic. NODE-LOCAL → CMT_FAULT: tryFinalizeCommit
         * checked exactly this at :1667 before calling. */
        QGP_LOG_ERROR(LOG_TAG, "cannot finalize commit; proposal block does "
                               "not hash to commit hash");
        return CMT_FAULT;
    }

    rc = cs->host.validate_block(cs->host_ctx, &cs->state, block);/* :1708 */
    if (rc != CMT_OK) {
        /* :1709 — panic("+2/3 committed an invalid block"). CLASS:
         * CMT_FAULT, ARGUABLE for the same reason as :1522 — a byzantine
         * +2/3 is peer input that reaches it. The reference halts because
         * the alternative is applying a block this node judges invalid.
         * Settled with the operator on 2026-09-10 together with :1522: the
         * node may stop. FAULT stands. */
        QGP_LOG_ERROR(LOG_TAG, "+2/3 committed an invalid block");
        return CMT_FAULT;
    }
    /* :1712 — calculatePrecommitMessageDelayMetrics, not ported. */

    CMT_FAIL_POINT();                                            /* :1722 */

    rc = cs->host.bs_height(cs->host_ctx, &store_height);        /* :1725 */
    if (rc != CMT_OK) {
        return CMT_FAULT;
    }

    n_sigs = (size_t)cmt_vote_set_size(
            cmt_hvs_precommits(cs->rs.votes, cs->rs.commit_round));
    if (n_sigs > (size_t)CMT_VALSET_MAX) {
        return CMT_FAULT;         /* NODE-LOCAL: our own set past its bound */
    }
    seen_ext_commit = NULL;
    sigs            = NULL;
    plain_commit    = NULL;
    plain_sigs      = NULL;

    if (store_height < block->header.height) {                   /* :1725 */
        seen_ext_commit = (cmt_extended_commit_t *)calloc(
                1u, sizeof(*seen_ext_commit));
        sigs = (cmt_extended_commit_sig_t *)calloc(
                n_sigs == 0u ? 1u : n_sigs, sizeof(*sigs));
        if (seen_ext_commit == NULL || sigs == NULL) {
            free(seen_ext_commit);
            free(sigs);
            return CMT_FAULT;
        }
        rc = cmt_vote_set_make_extended_commit(
                cmt_hvs_precommits(cs->rs.votes, cs->rs.commit_round),
                cs->state.consensus_params.abci, sigs, n_sigs,
                seen_ext_commit);                                /* :1728 */
        if (rc != CMT_OK) {
            free(seen_ext_commit);
            free(sigs);
            return rc;
        }
        ext_enabled = false;
        rc = cmt_abci_params_vote_extensions_enabled(
                cs->state.consensus_params.abci, block->header.height,
                &ext_enabled);                                   /* :1729 */
        if (rc != CMT_OK) {
            free(seen_ext_commit);
            free(sigs);
            return rc;
        }
        if (ext_enabled) {
            rc = cs->host.bs_save_block_with_extended_commit(
                    cs->host_ctx, block, block_parts, seen_ext_commit);
        } else {                                                 /* :1730 */
            plain_commit = (cmt_commit_t *)calloc(1u, sizeof(*plain_commit));
            plain_sigs   = (cmt_commit_sig_t *)calloc(
                    n_sigs == 0u ? 1u : n_sigs, sizeof(*plain_sigs));
            if (plain_commit == NULL || plain_sigs == NULL) {
                free(seen_ext_commit);
                free(sigs);
                free(plain_commit);
                free(plain_sigs);
                return CMT_FAULT;
            }
            rc = cmt_extended_commit_to_commit(seen_ext_commit, plain_sigs,
                                               n_sigs, plain_commit);/* :1732 */
            if (rc == CMT_OK) {
                rc = cs->host.bs_save_block(cs->host_ctx, block, block_parts,
                                            plain_commit);       /* :1732 */
            }
        }
        free(seen_ext_commit);
        free(sigs);
        free(plain_commit);
        free(plain_sigs);
        if (rc != CMT_OK) {
            /* The reference's SaveBlock family panics on every internal
             * failure (store/store.go). NODE-LOCAL → CMT_FAULT: this is
             * the node's own block store refusing its own block. */
            QGP_LOG_ERROR(LOG_TAG, "failed to save block at height %lld",
                          (long long)block->header.height);
            return CMT_FAULT;
        }
    }
    /* :1734-1737 — already stored; this is the replay path. */

    CMT_FAIL_POINT();                                            /* :1739 */

    /* :1741-1760 — EndHeight, and the reference's long comment on why it
     * comes AFTER the block is stored. */
    rc = cs_wal_write_end_height(cs, height);                    /* :1755 */
    if (rc != CMT_OK) {
        return rc;
    }

    CMT_FAIL_POINT();                                            /* :1762 */

    rc = cmt_state_copy(&cs->state, &cs->state_scratch);         /* :1765 */
    if (rc != CMT_OK) {
        return rc;
    }

    rc = cmt_block_hash(block, block_hash);                      /* :1773 */
    if (rc != CMT_OK) {
        return CMT_FAULT;
    }
    rc = cmt_part_set_header(block_parts, &psh);                 /* :1774 */
    if (rc != CMT_OK) {
        return CMT_FAULT;
    }
    memset(&apply_block_id, 0, sizeof(apply_block_id));
    memcpy(apply_block_id.hash, block_hash, sizeof(block_hash));
    apply_block_id.hash_len        = sizeof(block_hash);
    apply_block_id.part_set_header = psh;

    rc = cs->host.apply_verified_block(cs->host_ctx, &apply_block_id, block,
                                       &cs->state_scratch);      /* :1770 */
    if (rc != CMT_OK) {
        /* :1778-1780 — panic("failed to apply block"). NODE-LOCAL →
         * CMT_FAULT: the block was validated at :1708 and the failure is
         * the local application's. */
        QGP_LOG_ERROR(LOG_TAG, "failed to apply block at height %lld",
                      (long long)height);
        return CMT_FAULT;
    }

    CMT_FAIL_POINT();                                            /* :1782 */

    /* :1785 — recordMetrics, not ported (see cmt_cs.h). */

    rc = cmt_cs_update_to_state(cs, &cs->state_scratch);         /* :1788 */
    if (rc != CMT_OK) {
        return rc;
    }

    CMT_FAIL_POINT();                                            /* :1790 */

    if (cmt_cs_update_priv_validator_pub_key(cs) != CMT_OK) {    /* :1793 */
        QGP_LOG_ERROR(LOG_TAG, "failed to get private validator pubkey");
    }
    /* :1797-1799 — cs.StartTime is already set; schedule round 0. */
    return cmt_cs_schedule_round0(cs, &cs->rs);                  /* :1799 */
}

/* ══════════════════════════════════════════════════════════════════════
 * state.go:1898-2061 — the proposal and its block parts
 * ══════════════════════════════════════════════════════════════════════ */

int cmt_cs_default_set_proposal(cmt_cs_t *cs, const cmt_proposal_t *proposal)
{
    cmt_validator_t proposer;
    uint8_t        *sign_bytes;
    size_t          sb_len;
    int64_t         max_bytes;
    int64_t         max_parts;
    int             rc;

    if (cs == NULL || proposal == NULL) {
        return CMT_FAULT;
    }
    if (cs->rs.proposal != NULL) {                               /* :1901 */
        return CMT_OK;                                           /* :1902 */
    }
    if (proposal->height != cs->rs.height ||
        proposal->round != cs->rs.round) {                       /* :1906 */
        return CMT_OK;                                           /* :1907 */
    }
    if (proposal->pol_round < -1 ||
        (proposal->pol_round >= 0 &&
         proposal->pol_round >= proposal->round)) {              /* :1911 */
        return CMT_REJECT;               /* :1913 ErrInvalidProposalPOLRound */
    }

    /* :1916 `p := proposal.ToProto()` is the identity here: this tree's
     * cmt_proposal_t IS cmt_pb_proposal_t (cmt_proposal.h:78), so :1934's
     * `proposal.Signature = p.Signature` is a no-op round trip. */
    rc = cmt_validator_set_get_proposer(cs->rs.validators, &proposer);/* :1918 */
    if (rc != CMT_OK) {
        /* GetProposer REJECTs an empty set where :1918 nil-dereferences.
         * NODE-LOCAL → CMT_FAULT: the validator set is our own state. */
        return CMT_FAULT;
    }
    if (!proposer.pub_key.present) {
        return CMT_FAULT;   /* NODE-LOCAL: a member of our own set has no key */
    }
    sign_bytes = (uint8_t *)malloc((size_t)CMT_PROPOSAL_SIGN_BYTES_MAX);
    if (sign_bytes == NULL) {
        return CMT_FAULT;
    }
    sb_len = 0u;
    rc = cmt_proposal_sign_bytes(cs->state.chain_id, cs->state.chain_id_len,
                                 proposal, sign_bytes,
                                 (size_t)CMT_PROPOSAL_SIGN_BYTES_MAX,
                                 &sb_len);                       /* :1920 */
    if (rc != CMT_OK) {
        free(sign_bytes);
        return rc;
    }
    /* INVARIANT atlas-dec-7495d337…: Go's Signature is a slice carrying its
     * own bound; here the array does not, so the length is checked before
     * the verifier reads it. */
    if (proposal->signature_len == 0u ||
        proposal->signature_len > (size_t)CMT_PB_SIG_MAX) {
        free(sign_bytes);
        return CMT_REJECT;              /* :1922 ErrInvalidProposalSignature */
    }
    if (qgp_dsa87_verify(proposal->signature, proposal->signature_len,
                         sign_bytes, sb_len,
                         proposer.pub_key.key) != 0) {           /* :1919 */
        free(sign_bytes);
        return CMT_REJECT;              /* :1922 ErrInvalidProposalSignature */
    }
    free(sign_bytes);

    max_bytes = cs->state.consensus_params.block.max_bytes;      /* :1926 */
    if (max_bytes == -1) {                                       /* :1927 */
        max_bytes = (int64_t)CMT_MAX_BLOCK_SIZE_BYTES;           /* :1928 */
    }
    /* :1930 — (maxBytes-1)/BlockPartSizeBytes + 1 */
    max_parts = (max_bytes - 1) / (int64_t)CMT_BLOCK_PART_SIZE_BYTES + 1;
    if ((int64_t)proposal->block_id.part_set_header.total > max_parts) {
        return CMT_REJECT;                  /* :1931 ErrProposalTooManyParts */
    }

    /* :1934-1935 — `proposal.Signature = p.Signature; cs.Proposal =
     * proposal`. The first is the identity here (see above); the second
     * stores a POINTER in Go to an object the garbage collector keeps.
     * The message this proposal arrived in is freed as soon as handleMsg
     * returns, so it is COPIED into storage `cs` owns and the round state
     * names that (cmt_cs.h, `proposal_storage`). */
    cs->proposal_storage = *proposal;
    cs->rs.proposal      = &cs->proposal_storage;                /* :1935 */
    if (cs->rs.proposal_block_parts == NULL) {                   /* :1939 */
        rc = cs_new_part_set_from_header(cs,
                                         &proposal->block_id.part_set_header,
                                         &cs->rs.proposal_block_parts);
        if (rc != CMT_OK) {                                      /* :1940 */
            if (rc != CMT_FAULT) {
                /* The bound refused the header. This site is the only one
                 * of the four that can answer the sender: a proposal is a
                 * peer's message, so the REJECT goes back as the refusal
                 * of THAT PROPOSAL, and nothing of it stays REACHABLE —
                 * the copy in `proposal_storage` (above) is reached only
                 * through `rs.proposal`, which is cleared below. */
                cs_part_set_bound_refused("setProposal",
                                          &proposal->block_id.part_set_header);
            }
            cs->rs.proposal             = NULL;
            cs->rs.proposal_block_parts = NULL;
            return rc;
        }
    }
    return CMT_OK;
}

int cmt_cs_add_proposal_block_part(cmt_cs_t *cs,
                                   const cmt_block_part_msg_t *msg,
                                   const cmt_peer_id_t *peer,
                                   bool *out_added)
{
    cmt_part_set_reader_t reader;
    cmt_block_t          *slot;
    uint8_t              *buf;
    size_t                buf_cap;
    size_t                slot_idx;
    size_t                total_read;
    int64_t               max_bytes;
    bool                  added;
    int                   rc;

    if (cs == NULL || msg == NULL) {
        return CMT_FAULT;
    }
    (void)peer;
    added = false;
    if (out_added != NULL) {
        *out_added = false;
    }

    if (cs->rs.height != msg->height) {                          /* :1954 */
        return CMT_OK;                                           /* :1957 */
    }
    if (cs->rs.proposal_block_parts == NULL) {                   /* :1961 */
        /* :1963-1964 — a part from a round we have left; not a bad peer. */
        return CMT_OK;                                           /* :1972 */
    }

    rc = cmt_part_set_add_part(cs->rs.proposal_block_parts, &msg->part,
                               &added);                          /* :1975 */
    if (out_added != NULL) {
        *out_added = added;
    }
    if (rc != CMT_OK) {
        return rc;                                           /* :1976-1981 */
    }
    if (!added) {
        /* :1984-1988 — a duplicate part; a metric and nothing else. */
        return CMT_OK;
    }

    max_bytes = cs->state.consensus_params.block.max_bytes;      /* :1990 */
    if (max_bytes == -1) {                                       /* :1991 */
        max_bytes = (int64_t)CMT_MAX_BLOCK_SIZE_BYTES;           /* :1992 */
    }
    if (cmt_part_set_byte_size(cs->rs.proposal_block_parts) > max_bytes) {
        return CMT_REJECT;                                   /* :1994-1998 */
    }

    if (!cmt_part_set_is_complete(cs->rs.proposal_block_parts)) {/* :1999 */
        return CMT_OK;
    }

    /* :2000-2014 — the complete block. Go reads the parts out, unmarshals
     * the proto and runs BlockFromProto; this tree has no wire decoder for
     * a Block (cmt_pb.h:1043), so the three steps are the host's
     * `decode_block` row (cmt_cs.h). */
    rc = cs_part_slot_index(cs, cs->rs.proposal_block_parts, &slot_idx);
    if (rc != CMT_OK) {
        /* NODE-LOCAL: the part set being filled is always one of ours. */
        QGP_LOG_ERROR(LOG_TAG, "proposal block parts are not in a slot");
        return CMT_FAULT;
    }
    buf     = cs->slots->payload[slot_idx];
    buf_cap = cs->slots->payload_cap[slot_idx];
    if (buf == NULL) {
        QGP_LOG_ERROR(LOG_TAG, "part-set slot %zu has no payload buffer",
                      slot_idx);
        return CMT_FAULT;                                /* NODE-LOCAL   */
    }
    rc = cmt_part_set_get_reader(cs->rs.proposal_block_parts, &reader);
    if (rc != CMT_OK) {
        return rc;                                           /* :2000    */
    }
    total_read = 0u;
    for (;;) {
        size_t  n = 0u;
        uint8_t probe;

        if (total_read == buf_cap) {
            /* The host's buffer is FULL. That is not yet a refusal:
             * :1994-1998 refuses a block whose ByteSize is `> maxBytes`,
             * so a block of EXACTLY maxBytes is accepted, and a host that
             * sizes the buffer at MaxBytes (cmt_cs.h) must accept the same
             * one. Probe ONE byte past the end to tell the two apart —
             * `cmt_part_set_reader_read` reports CMT_PART_SET_EOF only for
             * a read that delivered nothing (cmt_part_set.c:565-567), and
             * a zero-length read cannot report it (:536-540).
             *
             * Through wave R3 W1 this test was `total_read >= buf_cap` at
             * the TOP of the loop, before any read, so a block of exactly
             * payload_cap bytes was refused where the reference accepts it
             * (deviation register R3-AUD-9). */
            rc = cmt_part_set_reader_read(&reader, &probe, 1u, &n);
            if (rc == CMT_PART_SET_EOF) {
                break;                      /* ended on the boundary */
            }
            if (rc != CMT_OK) {
                return rc;                                   /* :2001-2003 */
            }
            if (n == 0u) {
                break;
            }
            /* There really is more block than the host sized for.
             * PEER-REACHABLE → CMT_REJECT: the parts came from the wire,
             * and :1994-1998 refuses the same excess one layer up. */
            return CMT_REJECT;
        }
        rc = cmt_part_set_reader_read(&reader, buf + total_read,
                                      buf_cap - total_read, &n);
        if (rc == CMT_PART_SET_EOF) {
            total_read += n;
            break;
        }
        if (rc != CMT_OK) {
            return rc;                                       /* :2001-2003 */
        }
        if (n == 0u) {
            break;
        }
        total_read += n;
    }

    /* The block is decoded into a FREE slot; the name is cleared first so
     * that the slot the old proposal block occupied can be reused. */
    cs->rs.proposal_block = NULL;
    slot = NULL;
    rc = cs_take_block_slot(cs, &slot);
    if (rc != CMT_OK) {
        return rc;
    }
    rc = cs->host.decode_block(cs->host_ctx, buf, total_read, slot);
    if (rc != CMT_OK) {
        /* :2006-2014 — proto.Unmarshal and BlockFromProto both return
         * their error to the caller; neither panics. PEER-REACHABLE. */
        return rc;
    }
    cs->rs.proposal_block = slot;                                /* :2016 */
    /* :2021-2023 — PublishEventCompleteProposal, not ported. */
    return CMT_OK;
}

int cmt_cs_handle_complete_proposal(cmt_cs_t *cs, int64_t block_height)
{
    cmt_vote_set_t *prevotes;
    cmt_block_id_t  block_id;
    bool            has_two_thirds;
    bool            complete;
    int             rc;

    if (cs == NULL) {
        return CMT_FAULT;
    }
    prevotes       = cmt_hvs_prevotes(cs->rs.votes, cs->rs.round);/* :2030 */
    has_two_thirds = false;
    rc = cmt_vote_set_two_thirds_majority(prevotes, &block_id,
                                          &has_two_thirds);       /* :2031 */
    if (rc != CMT_OK) {
        return rc;
    }
    if (has_two_thirds && !cmt_block_id_is_zero(&block_id) &&
        cs->rs.valid_round < cs->rs.round) {                      /* :2032 */
        if (cmt_block_hashes_to(cs->rs.proposal_block, block_id.hash,
                                block_id.hash_len)) {             /* :2033 */
            /* :2040-2042 — Valid* takes the proposal's block and parts;
             * two names, one slot, exactly as Go aliases the objects. */
            cs->rs.valid_round       = cs->rs.round;              /* :2040 */
            cs->rs.valid_block       = cs->rs.proposal_block;     /* :2041 */
            cs->rs.valid_block_parts = cs->rs.proposal_block_parts;/* :2042 */
        }
        /* :2044-2048 — the reference's TODO on accountability. */
    }

    if (cs->rs.step <= CMT_ROUND_STEP_PROPOSE) {                  /* :2051 */
        complete = false;
        rc = cmt_cs_is_proposal_complete(cs, &complete);          /* :2051 */
        if (rc != CMT_OK) {
            return rc;
        }
        if (complete) {
            rc = cmt_cs_enter_prevote(cs, block_height, cs->rs.round);/* :2053 */
            if (rc == CMT_FAULT) {
                return rc;
            }
            cs_note_transition_refusal("enterPrevote", rc);
            if (has_two_thirds) {                                 /* :2054 */
                return cmt_cs_enter_precommit(cs, block_height,
                                              cs->rs.round);      /* :2055 */
            }
            return CMT_OK;
        }
    }
    if (cs->rs.step == CMT_ROUND_STEP_COMMIT) {                   /* :2057 */
        return cmt_cs_try_finalize_commit(cs, block_height);      /* :2059 */
    }
    return CMT_OK;
}

/* ══════════════════════════════════════════════════════════════════════
 * state.go:2064-2356 — tryAddVote and addVote
 * ══════════════════════════════════════════════════════════════════════ */

/** The conflicting-vote pair `addVote` produced, if any. `addVote` reports
 *  it through this rather than through an error object, because the port
 *  has no error values (cmt_vote.h's note). */
typedef struct {
    bool       present;
    cmt_vote_t vote_a;   /* the vote already in the set (:236's VoteA) */
    cmt_vote_t vote_b;   /* the caller's own vote (VoteB)              */
} cs_conflict_t;

static int cs_add_vote(cmt_cs_t *cs, const cmt_vote_t *vote,
                       const cmt_peer_id_t *peer, bool *out_added,
                       cs_conflict_t *conflict);

int cmt_cs_try_add_vote(cmt_cs_t *cs, const cmt_vote_t *vote,
                        const cmt_peer_id_t *peer, bool *out_added)
{
    cs_conflict_t  *conflict;
    cmt_vote_t     *ext_vote;
    cmt_pb_arena_t *arena;
    uint8_t         my_addr[CMT_ADDRESS_SIZE];
    bool            added;
    int             rc;

    if (cs == NULL || vote == NULL || peer == NULL) {
        return CMT_FAULT;
    }

    /* PACKAGE C2e (register R3-A-5), OWNERSHIP (2): `cmt_vote_copy`
     * shares a vote's extension DESCRIPTOR, never its bytes
     * (cmt_vote.h:241) — whatever this function hands to `cs_add_vote`
     * eventually reaches `cmt_hvs_add_vote` / `cmt_vote_set_add_vote` and
     * leaves a pointer inside a vote set that OUTLIVES this call. `vote`
     * here points into a dequeued queue element (freed by the caller once
     * this step returns — cs_q_push's own C2e fix) or into the WAL
     * replay's reused scratch (`cmt_cs_read_replay_message`, overwritten
     * by the NEXT `wal_read_next`); neither is a height-scoped owner.
     * Copy the extension into `cs->ext_arena` — the arena OWNERSHIP (2)
     * already names as the destination "whatever decodes a peer's vote"
     * writes to, alongside `extend_vote`'s own writes for this node's own
     * votes — and use the repointed copy for everything below. Heap, not
     * stack, matching this file's own ~9.5 KB single-vote convention
     * (immediately below: `conflict` holds two of them). An empty
     * extension (this chain: VoteExtensionsEnableHeight unset, so always
     * true today) costs nothing beyond the struct copy.
     *
     * PACKAGE W4-X (register R3-W3-C2e-4): the arena is picked by
     * `vote->height`, NEVER `cs->rs.height`. This copy runs BEFORE
     * `cs_add_vote` (below) branches on height (:2132's `vote->height ==
     * cs->rs.height - 1` — the LastCommit path), so a height-H vote
     * arriving while the machine is already at H+1 must still land in
     * arena[H&1] here, not arena[(H+1)&1]: picking by `cs->rs.height`
     * would put an H-vote's bytes in the arena that H+2's entry resets,
     * freeing them while H's LastCommit still needs them. */
    ext_vote = (cmt_vote_t *)calloc(1u, sizeof(*ext_vote));
    if (ext_vote == NULL) {
        return CMT_FAULT;
    }
    *ext_vote = *vote;
    if (vote->extension.len != 0u) {
        arena = cs_ext_arena_for(cs, vote->height);
        if (arena == NULL || arena->buf == NULL ||
            arena->used > arena->cap) {
            /* A broken arena (unallocated, or `used` past `cap`) is this
             * node's own invariant, not the peer's doing. */
            free(ext_vote);
            return CMT_FAULT;
        }
        if (vote->extension.len > arena->cap - arena->used) {
            /* CAPACITY — a refusal the PORT invented: the reference
             * heap-allocates every vote's extension and bounds it only
             * by the reactor's message size (`Vote.ValidateBasic`,
             * types/vote.go:322-354, bounds `ExtensionSignature` at
             * MaxSignatureSize and never `len(Extension)`). The check
             * runs on every queued vote — a peer's, or this node's own
             * re-entering through the internal queue (:4239-4243; the
             * host's `extend_vote` bounds the OWN extension itself and
             * keeps its FAULT) — BEFORE signature verification,
             * before the extensions-disabled refusal (:2211-2219,
             * below) and before the height discard — so on the
             * umbrella's rule (rev 4) it is PEER-REACHABLE → CMT_REJECT.
             * Before ORCHESTRATOR correction W4-X ORC-2 (the independent
             * verifier's finding A) this was CMT_FAULT, and one 65 KiB
             * precommit from any authenticated cluster peer stopped the
             * node. An HONEST overflow — a committee whose extended
             * precommits together exceed the arena — is refused the
             * same way; sizing the arena for that is the obligation of
             * the season that sets VoteExtensionsEnableHeight (today
             * unset, so every non-empty extension is refused at
             * :2211-2219 anyway). */
            QGP_LOG_ERROR(LOG_TAG,
                          "vote extension of %zu bytes does not fit the "
                          "height-%lld arena (%zu of %zu used); refusing "
                          "the vote",
                          vote->extension.len, (long long)vote->height,
                          arena->used, arena->cap);
            free(ext_vote);
            return CMT_REJECT;
        }
        memcpy(arena->buf + arena->used, vote->extension.data,
              vote->extension.len);
        ext_vote->extension.data = arena->buf + arena->used;
        arena->used += vote->extension.len;
    }
    vote = ext_vote;

    /* Heap: two whole votes, ~19 KB of Dilithium signatures. */
    conflict = (cs_conflict_t *)calloc(1u, sizeof(*conflict));
    if (conflict == NULL) {
        free(ext_vote);
        return CMT_FAULT;
    }
    added = false;
    rc = cs_add_vote(cs, vote, peer, &added, conflict);           /* :2065 */
    if (out_added != NULL) {
        *out_added = added;
    }
    if (rc == CMT_FAULT) {
        free(conflict);
        free(ext_vote);
        return CMT_FAULT;
    }

    /* :2067 `if err != nil` — tested FIRST, and REGARDLESS of `added`.
     * vote_set.go:326 returns `(true, conflicting)` on the peer-maj23
     * path: when a peer has claimed +2/3 for the block the conflicting
     * vote names, the vote IS added, the transition at :2243-2352 IS run,
     * and the conflict IS STILL reported to the evidence pool at :2089.
     * The first version of this function returned on `rc == CMT_OK`
     * before looking at the conflict, and so dropped the evidence report
     * on exactly that path — an equivocating validator whose second vote
     * arrived after a VoteSetMaj23 went unreported. Found by the
     * multi-node byzantine partition test (nodus/tests/
     * test_cmt_byzantine.c), not by reading. The `added` half of Go's
     * `(added, err)` is already in `*out_added`; the `err` half is the
     * CMT_REJECT below, which the caller logs exactly as :949-957 does. */
    if (conflict->present) {                                     /* :2072 */
        if (!cs->priv_validator_pub_key_present) {               /* :2073 */
            free(conflict);
            free(ext_vote);
            return CMT_REJECT;                       /* :2074 errPubKeyIsNotSet */
        }
        if (cs_priv_validator_address(cs, my_addr) != CMT_OK) {
            free(conflict);
            free(ext_vote);
            return CMT_FAULT;
        }
        if (vote->validator_address_len == sizeof(my_addr) &&
            memcmp(vote->validator_address, my_addr,
                   sizeof(my_addr)) == 0) {                      /* :2077 */
            /* :2078-2085 — a conflicting vote from OURSELVES. The
             * reference logs "did you unsafe_reset a validator?" and
             * returns the error; it does NOT report itself to the
             * evidence pool. */
            QGP_LOG_ERROR(LOG_TAG, "found conflicting vote from ourselves; "
                                   "height %lld round %d",
                          (long long)vote->height, (int)vote->round);
            free(conflict);
            free(ext_vote);
            return CMT_REJECT;                                   /* :2085 */
        }
        rc = cs->host.report_conflicting_votes(cs->host_ctx,
                                               &conflict->vote_a,
                                               &conflict->vote_b);/* :2089 */
        free(conflict);
        free(ext_vote);
        if (rc != CMT_OK) {
            /* The reference's ReportConflictingVotes returns nothing and
             * cannot fail. A C host that failed here has an evidence pool
             * that did not record equivocation it was handed. NODE-LOCAL →
             * CMT_FAULT. */
            QGP_LOG_ERROR(LOG_TAG, "evidence pool refused conflicting votes");
            return CMT_FAULT;
        }
        return CMT_REJECT;                                       /* :2096 */
    }
    free(conflict);
    free(ext_vote);
    if (rc == CMT_OK) {
        return CMT_OK;                                           /* :2112 */
    }
    /* :2097-2109 — every other error is swallowed into a log line and
     * either nil (:2098, :2100) or ErrAddingVote (:2108). Both leave the
     * caller in the same place; this port reports the refusal. */
    return CMT_REJECT;
}

/**
 * The precommit-for-the-previous-height branch, :2132-2163.
 *
 * `conflict` is the SAME sink the same-height branch fills at the bottom
 * of `cs_add_vote`, and it is filled here the same way. The reference
 * gives this branch no special treatment: `cs.LastCommit.AddVote(vote)`
 * (:2139) returns the same `(added, err)` pair, the branch returns it
 * (:2145, :2162), and `tryAddVote` runs the WHOLE of :2067-2089 on it —
 * including `evpool.ReportConflictingVotes` at :2089. Through wave R3 W1
 * this parameter did not exist and the error died in a local, so an
 * equivocation on the PREVIOUS height was never reported to the evidence
 * pool (deviation register R3-AUD-1).
 */
static int cs_add_vote_last_commit(cmt_cs_t *cs, const cmt_vote_t *vote,
                                   bool *out_added, cs_conflict_t *conflict)
{
    cmt_vote_set_err_t err;
    cmt_vote_t        *conflicting;
    bool               added;
    bool               has_all;
    int                rc;

    if (cs->rs.step != CMT_ROUND_STEP_NEW_HEIGHT) {              /* :2133 */
        /* :2135-2136 — a late precommit for the prior height. */
        return CMT_OK;
    }
    if (cs->rs.last_commit == NULL) {
        /* types/vote_set.go:158-160 — `AddVote()` on a nil VoteSet
         * PANICS, and :2139 calls it without a nil check.
         * PEER-REACHABLE → CMT_REJECT: at the initial height LastCommit
         * is nil (:692), and a peer precommit whose height is
         * `cs.Height - 1` reaches this line while the step is still
         * RoundStepNewHeight. With an InitialHeight above 1 that vote's
         * height is positive and passes ValidateBasic, so a peer really
         * can produce it; refusing the vote is the message-boundary
         * equivalent of the reference's crash. */
        return CMT_REJECT;
    }
    /* Heap: a conflicting vote is ~9.5 KB (the same reason as :2222's). */
    conflicting = (cmt_vote_t *)calloc(1u, sizeof(*conflicting));
    if (conflicting == NULL) {
        return CMT_FAULT;
    }
    added = false;
    err   = CMT_VOTE_SET_ERR_NONE;
    rc = cmt_vote_set_add_vote(cs->rs.last_commit, vote, &added, &err,
                               conflicting);
    *out_added = added;                                          /* :2139 */
    if (err == CMT_VOTE_SET_ERR_CONFLICTING_VOTES && conflict != NULL) {
        /* vote_set.go:236 — NewConflictingVoteError(conflicting, vote):
         * VoteA is the one already in the set, VoteB the caller's. Filled
         * BEFORE the `added` test, because vote_set.go:326 returns
         * `(true, conflicting)` on the peer-maj23 path — the same reason
         * `cmt_cs_try_add_vote` tests the conflict regardless of `added`. */
        conflict->present = true;
        conflict->vote_a  = *conflicting;
        conflict->vote_b  = *vote;
    }
    free(conflicting);
    if (!added) {
        /* :2140-2146 — not added; a duplicate when there is no error. */
        return rc;
    }
    if (rc == CMT_FAULT) {
        return rc;
    }
    /* :2149-2151 — PublishEventVote, not ported. */
    if (cs->listener.on_vote != NULL) {
        cs->listener.on_vote(cs->listener_ctx, vote);            /* :2153 */
    }

    if (cs->config->skip_timeout_commit) {                       /* :2156 */
        has_all = false;
        if (cmt_vote_set_has_all(cs->rs.last_commit, &has_all) != CMT_OK) {
            return CMT_FAULT;
        }
        if (has_all) {
            /* :2159 — every vote is in; go straight to the new round. */
            return cmt_cs_enter_new_round(cs, cs->rs.height, 0);
        }
    }
    return rc;                                                   /* :2162 */
}

/** The vote-extension checks of :2172-2219. */
static int cs_add_vote_check_extension(cmt_cs_t *cs, const cmt_vote_t *vote,
                                       bool ext_enabled)
{
    cmt_validator_t val;
    uint8_t         my_addr[CMT_ADDRESS_SIZE];
    uint8_t        *scratch;
    size_t          scratch_cap;
    bool            is_mine;
    int             rc;

    if (!ext_enabled) {                                          /* :2211 */
        /* :2211-2219 — extensions are off, so a vote carrying one is
         * malformed. PEER-REACHABLE → CMT_REJECT (the reference returns
         * an error here, it does not panic). The reference tests it in
         * the `else if` of :2211; this early return has the same
         * shape. */
        if (vote->extension.len > 0u || vote->extension_signature_len > 0u) {
            return CMT_REJECT;
        }
        return CMT_OK;
    }

    is_mine = false;
    if (cs->priv_validator_pub_key_present) {                    /* :2180 */
        if (cs_priv_validator_address(cs, my_addr) != CMT_OK) {
            return CMT_FAULT;
        }
        is_mine = vote->validator_address_len == sizeof(my_addr) &&
                  memcmp(vote->validator_address, my_addr,
                         sizeof(my_addr)) == 0;                  /* :2186 */
    }
    /* :2185-2186 — only a NON-NIL PRECOMMIT from SOMEONE ELSE is checked. */
    if (vote->type != CMT_PB_MSG_TYPE_PRECOMMIT ||
        cmt_block_id_is_zero(&vote->block_id) || is_mine) {
        return CMT_OK;
    }

    rc = cmt_validator_set_get_by_index(&cs->state.validators,
                                        vote->validator_index, &val);/* :2192 */
    if (rc != CMT_OK) {
        /* :2193-2200 — "Peer sent us vote with invalid ValidatorIndex".
         * PEER-REACHABLE → CMT_REJECT, which is what the reference does
         * (ErrInvalidVote), and its own TODO says to disconnect. */
        return CMT_REJECT;
    }
    if (!val.pub_key.present) {
        return CMT_FAULT;   /* NODE-LOCAL: a member of our set has no key */
    }
    /* cmt_vote_verify_extension needs a buffer for the extension sign
     * bytes: 64 (chain id room) + 11 + the extension's own length
     * (cmt_vote.h:288-296). Heap, because the extension is unbounded. */
    scratch_cap = 64u + 11u + vote->extension.len + 64u;
    scratch     = (uint8_t *)malloc(scratch_cap);
    if (scratch == NULL) {
        return CMT_FAULT;
    }
    rc = cmt_vote_verify_extension(cs->state.chain_id, cs->state.chain_id_len,
                                   vote, val.pub_key.key, scratch,
                                   scratch_cap);                 /* :2201 */
    free(scratch);
    if (rc != CMT_OK) {
        return rc;                                               /* :2202 */
    }
    rc = cs->host.verify_vote_extension(cs->host_ctx, vote);     /* :2205 */
    /* :2206 is a metric. */
    if (rc != CMT_OK) {
        return CMT_REJECT;                                       /* :2208 */
    }
    return CMT_OK;
}

/** The prevote arm of the switch at :2243-2321. */
static int cs_add_vote_prevote(cmt_cs_t *cs, const cmt_vote_t *vote,
                               int64_t height)
{
    cmt_vote_set_t *prevotes;
    cmt_block_id_t  block_id;
    bool            ok;
    bool            has_any;
    bool            complete;
    int             rc;

    prevotes = cmt_hvs_prevotes(cs->rs.votes, vote->round);      /* :2245 */

    ok = false;
    rc = cmt_vote_set_two_thirds_majority(prevotes, &block_id, &ok);/* :2249 */
    if (rc != CMT_OK) {
        return rc;
    }
    if (ok) {
        /* :2256-2259 — unlock if `LockedRound < vote.Round <= cs.Round`
         * and the polka is for a different block. */
        if (cs->rs.locked_block != NULL &&
            cs->rs.locked_round < vote->round &&
            vote->round <= cs->rs.round &&
            !cmt_block_hashes_to(cs->rs.locked_block, block_id.hash,
                                 block_id.hash_len)) {
            cs->rs.locked_round       = -1;                      /* :2263 */
            cs->rs.locked_block       = NULL;                    /* :2264 */
            cs->rs.locked_block_parts = NULL;                    /* :2265 */
            /* :2267-2269 — PublishEventUnlock, not ported. */
        }

        if (block_id.hash_len != 0u && cs->rs.valid_round < vote->round &&
            vote->round == cs->rs.round) {                       /* :2274 */
            if (cmt_block_hashes_to(cs->rs.proposal_block, block_id.hash,
                                    block_id.hash_len)) {        /* :2275 */
                /* :2277-2279 — Valid* takes the proposal's block and parts. */
                cs->rs.valid_round       = vote->round;          /* :2277 */
                cs->rs.valid_block       = cs->rs.proposal_block;/* :2278 */
                cs->rs.valid_block_parts = cs->rs.proposal_block_parts;/* :2279 */
            } else {
                /* :2281-2288 — a valid block we do not have. */
                cs->rs.proposal_block = NULL;                    /* :2288 */
            }
            if (!cmt_part_set_has_header(cs->rs.proposal_block_parts,
                                         &block_id.part_set_header)) {
                cs->rs.proposal_block_parts = NULL;   /* clear, then take */
                rc = cs_new_part_set_from_header(
                        cs, &block_id.part_set_header,
                        &cs->rs.proposal_block_parts);           /* :2292 */
                if (rc == CMT_FAULT) {
                    return rc;
                }
                if (rc != CMT_OK) {
                    /* The bound refused it. Both names stay NULL and the
                     * arm runs on to the :2303-2321 transitions, which is
                     * where this node's round actually moves. */
                    cs_part_set_bound_refused("addVote/prevote",
                                              &block_id.part_set_header);
                    cs->rs.proposal_block_parts = NULL;
                }
            }
            if (cs->listener.on_valid_block != NULL) {
                cs->listener.on_valid_block(cs->listener_ctx,
                                            &cs->rs);            /* :2295 */
            }
            /* :2296-2298 — PublishEventValidBlock, not ported. */
        }
    }

    /* :2303-2321 — the three-way switch on where the prevote sits. */
    has_any = false;
    rc = cmt_vote_set_has_two_thirds_any(prevotes, &has_any);
    if (rc != CMT_OK) {
        return rc;
    }
    if (cs->rs.round < vote->round && has_any) {                 /* :2304 */
        return cmt_cs_enter_new_round(cs, height, vote->round);  /* :2306 */
    }
    if (cs->rs.round == vote->round &&
        CMT_ROUND_STEP_PREVOTE <= cs->rs.step) {                 /* :2308 */
        ok = false;
        rc = cmt_vote_set_two_thirds_majority(prevotes, &block_id, &ok);
        if (rc != CMT_OK) {                                      /* :2309 */
            return rc;
        }
        complete = false;
        rc = cmt_cs_is_proposal_complete(cs, &complete);         /* :2310 */
        if (rc != CMT_OK) {
            return rc;
        }
        if (ok && (complete || block_id.hash_len == 0u)) {
            return cmt_cs_enter_precommit(cs, height, vote->round);/* :2311 */
        }
        if (has_any) {                                           /* :2312 */
            return cmt_cs_enter_prevote_wait(cs, height, vote->round);/* :2313 */
        }
        return CMT_OK;
    }
    if (cs->rs.proposal != NULL && 0 <= cs->rs.proposal->pol_round &&
        cs->rs.proposal->pol_round == vote->round) {             /* :2316 */
        complete = false;
        rc = cmt_cs_is_proposal_complete(cs, &complete);         /* :2318 */
        if (rc != CMT_OK) {
            return rc;
        }
        if (complete) {
            return cmt_cs_enter_prevote(cs, height, cs->rs.round);/* :2319 */
        }
    }
    return CMT_OK;
}

/** The precommit arm of the switch at :2323-2349. */
static int cs_add_vote_precommit(cmt_cs_t *cs, const cmt_vote_t *vote,
                                 int64_t height)
{
    cmt_vote_set_t *precommits;
    cmt_block_id_t  block_id;
    bool            ok;
    bool            has_any;
    bool            has_all;
    int             rc;

    precommits = cmt_hvs_precommits(cs->rs.votes, vote->round);  /* :2324 */

    ok = false;
    rc = cmt_vote_set_two_thirds_majority(precommits, &block_id, &ok);/* :2332 */
    if (rc != CMT_OK) {
        return rc;
    }
    if (ok) {                                                    /* :2333 */
        /* :2335-2336 — the majority may be from a HIGHER round, so catch
         * up to it before precommitting. */
        rc = cmt_cs_enter_new_round(cs, height, vote->round);    /* :2335 */
        if (rc == CMT_FAULT) {
            return rc;
        }
        cs_note_transition_refusal("enterNewRound", rc);
        rc = cmt_cs_enter_precommit(cs, height, vote->round);    /* :2336 */
        if (rc == CMT_FAULT) {
            return rc;
        }
        cs_note_transition_refusal("enterPrecommit", rc);
        if (block_id.hash_len != 0u) {                           /* :2338 */
            rc = cmt_cs_enter_commit(cs, height, vote->round);   /* :2339 */
            if (rc == CMT_FAULT) {
                return rc;
            }
            cs_note_transition_refusal("enterCommit", rc);
            if (cs->config->skip_timeout_commit) {               /* :2340 */
                has_all = false;
                if (cmt_vote_set_has_all(precommits, &has_all) != CMT_OK) {
                    return CMT_FAULT;
                }
                if (has_all) {
                    return cmt_cs_enter_new_round(cs, cs->rs.height, 0);/* :2341 */
                }
            }
            return CMT_OK;
        }
        return cmt_cs_enter_precommit_wait(cs, height, vote->round);/* :2344 */
    }

    has_any = false;
    rc = cmt_vote_set_has_two_thirds_any(precommits, &has_any);  /* :2346 */
    if (rc != CMT_OK) {
        return rc;
    }
    if (cs->rs.round <= vote->round && has_any) {                /* :2346 */
        rc = cmt_cs_enter_new_round(cs, height, vote->round);    /* :2347 */
        if (rc == CMT_FAULT) {
            return rc;
        }
        cs_note_transition_refusal("enterNewRound", rc);
        return cmt_cs_enter_precommit_wait(cs, height, vote->round);/* :2348 */
    }
    return CMT_OK;
}

static int cs_add_vote(cmt_cs_t *cs, const cmt_vote_t *vote,
                       const cmt_peer_id_t *peer, bool *out_added,
                       cs_conflict_t *conflict)
{
    cmt_vote_set_err_t err;
    cmt_vote_t        *conflicting;
    int64_t            height;
    bool               added;
    bool               ext_enabled;
    int                rc;

    *out_added = false;
    /* :2126-2128 is MarkLateVote, a metric. */

    /* :2132 — `vote.Height+1 == cs.Height`. FORMED THE OTHER WAY ROUND ON
     * PURPOSE. `vote->height` is a PEER'S number and nothing on the path to
     * here bounds it: this port stops before the reference's ValidateBasic
     * (cmt_msgs.h:28-35, deferred to R3), which is where `Height <= 0` is
     * refused (types/vote.go:287-289). Go's `vote.Height+1` at INT64_MAX
     * merely WRAPS and the comparison is false; in C that addition is
     * UNDEFINED. Subtracting from our OWN height cannot overflow —
     * `cs->rs.height` is set only by `updateToState` from
     * `last_block_height + 1` or `initial_height` (:713-715) — and the
     * `> 0` guard makes the rewrite total, so no input reaches an
     * undefined operation. Same predicate on every input the reference
     * itself answers without wrapping. INVARIANT
     * atlas-dec-7495d3372e004b24b4f6cc7bff5caf07. */
    if (cs->rs.height > 0 && vote->height == cs->rs.height - 1 &&
        vote->type == CMT_PB_MSG_TYPE_PRECOMMIT) {               /* :2132 */
        return cs_add_vote_last_commit(cs, vote, out_added, conflict);
    }
    if (vote->height != cs->rs.height) {                         /* :2167 */
        /* :2168-2169 — a height mismatch is ignored, not an error. */
        return CMT_OK;
    }

    ext_enabled = false;
    rc = cmt_abci_params_vote_extensions_enabled(
            cs->state.consensus_params.abci, vote->height, &ext_enabled);
    if (rc != CMT_OK) {                                          /* :2173 */
        return rc;
    }
    rc = cs_add_vote_check_extension(cs, vote, ext_enabled);/* :2174-2219 */
    if (rc != CMT_OK) {
        return rc;
    }

    height = cs->rs.height;                                      /* :2221 */

    /* Heap: a conflicting vote is ~9.5 KB. */
    conflicting = (cmt_vote_t *)calloc(1u, sizeof(*conflicting));
    if (conflicting == NULL) {
        return CMT_FAULT;
    }
    added = false;
    err   = CMT_VOTE_SET_ERR_NONE;
    rc = cmt_hvs_add_vote(cs->rs.votes, vote, *peer, ext_enabled, &added,
                          &err, conflicting);                    /* :2222 */
    *out_added = added;
    if (err == CMT_VOTE_SET_ERR_CONFLICTING_VOTES && conflict != NULL) {
        /* vote_set.go:236 — NewConflictingVoteError(conflicting, vote):
         * VoteA is the one already in the set, VoteB the caller's. */
        conflict->present = true;
        conflict->vote_a  = *conflicting;
        conflict->vote_b  = *vote;
    }
    free(conflicting);
    if (rc == CMT_FAULT) {
        return rc;
    }
    if (!added) {
        /* :2223-2231 — either a duplicate (no error) or a refusal. */
        return rc;
    }
    /* :2232-2236 is MarkVoteReceived, a metric; :2238-2240 the event bus.
     * :2241 is the event switch, fired through the listener (R3-A). */
    if (cs->listener.on_vote != NULL) {
        cs->listener.on_vote(cs->listener_ctx, vote);            /* :2241 */
    }

    switch (vote->type) {                                        /* :2243 */
    case CMT_PB_MSG_TYPE_PREVOTE:
        return cs_add_vote_prevote(cs, vote, height);       /* :2244-2321 */
    case CMT_PB_MSG_TYPE_PRECOMMIT:
        return cs_add_vote_precommit(cs, vote, height);     /* :2323-2349 */
    default:
        /* :2352 — panic("unexpected vote type"). NODE-LOCAL → CMT_FAULT,
         * and the reason is a filter one layer up rather than a claim
         * about this function: HeightVoteSet.AddVote drops a vote whose
         * type is neither prevote nor precommit with a naked `return`
         * (height_vote_set.go:139-141), so `added` is false for it and
         * :2223 has already returned. Reaching this line means our own
         * vote set reported that it stored a vote it cannot have
         * stored. */
        QGP_LOG_ERROR(LOG_TAG, "unexpected vote type %d", (int)vote->type);
        return CMT_FAULT;
    }
}

/* ══════════════════════════════════════════════════════════════════════
 * state.go:2359-2467 — signing a vote
 * ══════════════════════════════════════════════════════════════════════ */

int cmt_cs_vote_time(cmt_cs_t *cs, cmt_time_t *out)
{
    cmt_time_t now;
    cmt_time_t min_vote_time;
    int        rc;

    if (cs == NULL || out == NULL) {
        return CMT_FAULT;
    }
    rc = cs->host.now(cs->host_ctx, &now);      /* :2410 — CLOCK SITE 5/5 */
    if (rc != CMT_OK) {
        return CMT_FAULT;
    }
    min_vote_time = now;                                         /* :2411 */

    /* :2413 — `const timeIota = time.Millisecond`, the minimum increment
     * between blocks. :2414-2415 carries the reference's own TODO. */
    if (cs->rs.locked_block != NULL) {                           /* :2416 */
        min_vote_time = cmt_time_add_ns(cs->rs.locked_block->header.time,
                                        CMT_CS_TIME_IOTA_NS);    /* :2419 */
    } else if (cs->rs.proposal_block != NULL) {                  /* :2420 */
        min_vote_time = cmt_time_add_ns(cs->rs.proposal_block->header.time,
                                        CMT_CS_TIME_IOTA_NS);    /* :2421 */
    }

    if (cmt_time_after(now, min_vote_time)) {                    /* :2424 */
        *out = now;                                              /* :2425 */
        return CMT_OK;
    }
    *out = min_vote_time;                                        /* :2427 */
    return CMT_OK;
}

/* cometbft@v0.38.26 consensus/state.go:2359-2407 — signVote().
 * CONTRACT (:2358): the caller has checked that a priv validator exists. */
static int cs_sign_vote(cmt_cs_t *cs, int32_t msg_type, const uint8_t *hash,
                        size_t hash_len, const cmt_part_set_header_t *header,
                        cmt_block_t *block, cmt_vote_t *out, bool *recoverable)
{
    uint8_t  addr[CMT_ADDRESS_SIZE];
    int32_t  val_idx;
    bool     ext_enabled;
    int      rc;

    /* :2367 — flush the WAL, or we may not recompute the same vote and the
     * privValidator will refuse to sign. */
    rc = cs->host.wal_flush_and_sync(cs->host_ctx);
    if (rc != CMT_OK) {
        return CMT_REJECT;                                       /* :2368 */
    }
    if (!cs->priv_validator_pub_key_present) {                   /* :2371 */
        return CMT_REJECT;                       /* :2372 errPubKeyIsNotSet */
    }
    rc = cs_priv_validator_address(cs, addr);                    /* :2375 */
    if (rc != CMT_OK) {
        return CMT_FAULT;
    }
    val_idx = -1;
    rc = cmt_validator_set_get_by_address(cs->rs.validators, addr,
                                          sizeof(addr), &val_idx, NULL);
    if (rc != CMT_OK) {                                          /* :2376 */
        return CMT_FAULT;   /* NODE-LOCAL: our own validator set          */
    }

    memset(out, 0, sizeof(*out));                            /* :2378-2386 */
    memcpy(out->validator_address, addr, sizeof(addr));          /* :2379 */
    out->validator_address_len = sizeof(addr);
    out->validator_index       = val_idx;                        /* :2380 */
    out->height                = cs->rs.height;                  /* :2381 */
    out->round                 = cs->rs.round;                   /* :2382 */
    rc = cmt_cs_vote_time(cs, &out->timestamp);                  /* :2383 */
    if (rc != CMT_OK) {
        return rc;
    }
    out->type = msg_type;                                        /* :2384 */
    if (hash != NULL && hash_len > 0u) {                         /* :2385 */
        if (hash_len > sizeof(out->block_id.hash)) {
            return CMT_FAULT;   /* NODE-LOCAL: our own block's hash       */
        }
        memcpy(out->block_id.hash, hash, hash_len);
        out->block_id.hash_len = hash_len;
    }
    if (header != NULL) {
        out->block_id.part_set_header = *header;
    }

    ext_enabled = false;
    rc = cmt_abci_params_vote_extensions_enabled(
            cs->state.consensus_params.abci, out->height, &ext_enabled);
    if (rc != CMT_OK) {                                          /* :2388 */
        return rc;
    }
    if (msg_type == CMT_PB_MSG_TYPE_PRECOMMIT &&
        !cmt_block_id_is_zero(&out->block_id)) {                 /* :2389 */
        if (ext_enabled) {                                       /* :2392 */
            /* :2393 — the extension bytes come from the host and MUST live
             * in the per-height arena; cmt_vote_copy shares them into
             * every vote set this vote is added to (cmt_cs.h). */
            rc = cs->host.extend_vote(cs->host_ctx, out, block, &cs->state,
                                      &out->extension);
            if (rc != CMT_OK) {
                return CMT_REJECT;                               /* :2395 */
            }
        }
    }

    rc = cmt_sign_and_check_vote(out, cs->host.sign_vote, cs->host_ctx,
                                 cs->state.chain_id, cs->state.chain_id_len,
                                 ext_enabled &&
                                 (msg_type == CMT_PB_MSG_TYPE_PRECOMMIT),
                                 recoverable);                   /* :2401 */
    if (rc != CMT_OK && !(*recoverable)) {
        /* :2402-2404 — panic("non-recoverable error when signing vote").
         * NODE-LOCAL → CMT_FAULT: SignAndCheckVote's non-recoverable cases
         * (vote.go:432, :441, :449) are all "the signer returned a vote
         * that does not match the one we handed it", which is this node's
         * own signer contradicting itself. */
        QGP_LOG_ERROR(LOG_TAG, "non-recoverable error when signing vote");
        return CMT_FAULT;
    }
    return rc;                                                   /* :2406 */
}

#ifdef QGP_FAULT_INJECT
/**
 * TEST-ONLY double-sign hook (HF-10 plan T-11), compiled only under
 * QGP_FAULT_INJECT. Not in the reference.
 *
 * `NODUS_FAULT_DOUBLE_SIGN_HEIGHT=<h>` (a positive decimal) selects the
 * height; the process that carries it is the one equivocating node. The
 * first time that node signs its own PREVOTE at height h (any round, once
 * per height) it signs a SECOND prevote at the same height, round, type
 * and timestamp for a different BlockID — nil if the honest vote names a
 * block, a fixed non-nil BlockID if the honest vote is nil — with the same
 * consensus key, through the host's UNPROTECTED signer (the last-sign state
 * would refuse it, and records nothing of it). Both votes are handed to
 * the listener's `on_fault_double_sign`, which sends them to the peers; the
 * injected vote is never queued to this node's own vote set. Every other
 * path, and every other height, is untouched.
 *
 * Returns CMT_OK always: a hook failure is logged and skipped, it never
 * faults the consensus state machine.
 */
static int cs_fault_double_sign(cmt_cs_t *cs, const cmt_vote_t *honest)
{
    const char *s;
    char       *end;
    long long   want;
    cmt_vote_t *inj;
    int         rc;

    s = getenv("NODUS_FAULT_DOUBLE_SIGN_HEIGHT");
    if (s == NULL || *s == '\0') {
        return CMT_OK;
    }
    errno = 0;
    end   = NULL;
    want  = strtoll(s, &end, 10);
    if (end == s || end == NULL || *end != '\0' || errno != 0 || want <= 0) {
        return CMT_OK;
    }
    if (honest->type != (int32_t)CMT_PB_MSG_TYPE_PREVOTE ||
        honest->height != (int64_t)want ||
        cs->fault_ds_done_height == honest->height) {
        return CMT_OK;
    }
    cs->fault_ds_done_height = honest->height;
    if (cs->host.sign_vote_unprotected == NULL) {
        QGP_LOG_ERROR(LOG_TAG, "double-sign hook: the host has no unprotected "
                               "signer; nothing injected at height %lld",
                      (long long)honest->height);
        return CMT_OK;
    }
    inj = (cmt_vote_t *)calloc(1u, sizeof(*inj));
    if (inj == NULL) {
        return CMT_OK;
    }
    /* Same address, index, height, round, type and timestamp; only the
     * BlockID differs, and the signatures are re-made. */
    memcpy(inj->validator_address, honest->validator_address,
           sizeof(inj->validator_address));
    inj->validator_address_len = honest->validator_address_len;
    inj->validator_index       = honest->validator_index;
    inj->height                = honest->height;
    inj->round                 = honest->round;
    inj->type                  = honest->type;
    inj->timestamp             = honest->timestamp;
    if (cmt_block_id_is_zero(&honest->block_id)) {
        memset(inj->block_id.hash, 0xDD, CMT_TMHASH_SIZE);
        inj->block_id.hash_len = CMT_TMHASH_SIZE;
        inj->block_id.part_set_header.total = 1u;
        memset(inj->block_id.part_set_header.hash, 0xEE, CMT_TMHASH_SIZE);
        inj->block_id.part_set_header.hash_len = CMT_TMHASH_SIZE;
    }                         /* else: the zero BlockID of the calloc = nil */
    rc = cs->host.sign_vote_unprotected(cs->host_ctx, cs->state.chain_id,
                                        cs->state.chain_id_len, inj);
    if (rc != CMT_OK || inj->signature_len == 0u) {
        QGP_LOG_ERROR(LOG_TAG, "double-sign hook: signing the conflicting "
                               "prevote failed (%d); nothing injected at "
                               "height %lld", rc, (long long)honest->height);
        free(inj);
        return CMT_OK;
    }
    QGP_LOG_WARN(LOG_TAG, "FAULT INJECT: double-signing prevote at height "
                          "%lld round %d (second BlockID %s)",
                 (long long)honest->height, (int)honest->round,
                 cmt_block_id_is_zero(&inj->block_id) ? "nil" : "fake");
    if (cs->listener.on_fault_double_sign != NULL) {
        cs->listener.on_fault_double_sign(cs->listener_ctx, honest, inj);
    }
    free(inj);
    return CMT_OK;
}
#endif /* QGP_FAULT_INJECT */

int cmt_cs_sign_add_vote(cmt_cs_t *cs, int32_t msg_type,
                         const uint8_t *hash, size_t hash_len,
                         const cmt_part_set_header_t *header,
                         cmt_block_t *block)
{
    cmt_vote_t     *vote;
    cmt_msg_info_t *mi;
    uint8_t         addr[CMT_ADDRESS_SIZE];
    bool            recoverable;
    bool            has_ext;
    bool            ext_enabled;
    int             rc;

    if (cs == NULL) {
        return CMT_FAULT;
    }
    if (!cs->has_priv_validator) {                               /* :2438 */
        return CMT_OK;                                           /* :2439 */
    }
    if (!cs->priv_validator_pub_key_present) {                   /* :2442 */
        QGP_LOG_ERROR(LOG_TAG, "signAddVote: pubkey is not set");/* :2444 */
        return CMT_OK;                                           /* :2445 */
    }
    rc = cs_priv_validator_address(cs, addr);                    /* :2449 */
    if (rc != CMT_OK) {
        return CMT_FAULT;
    }
    if (!cmt_validator_set_has_address(cs->rs.validators, addr,
                                       sizeof(addr))) {          /* :2449 */
        return CMT_OK;                                           /* :2450 */
    }

    /* Heap: a vote carries two 4627-byte signatures, and this sits inside
     * the enter* call chain. */
    vote = (cmt_vote_t *)calloc(1u, sizeof(*vote));
    mi   = (cmt_msg_info_t *)calloc(1u, sizeof(*mi));
    if (vote == NULL || mi == NULL) {
        free(vote);
        free(mi);
        return CMT_FAULT;
    }
    recoverable = false;
    rc = cs_sign_vote(cs, msg_type, hash, hash_len, header, block, vote,
                      &recoverable);                             /* :2454 */
    if (rc == CMT_FAULT) {
        free(vote);
        free(mi);
        return CMT_FAULT;
    }
    if (rc != CMT_OK) {
        /* :2455-2458 — a signing failure is logged and nothing is sent. */
        QGP_LOG_ERROR(LOG_TAG, "failed signing vote: height %lld round %d",
                      (long long)cs->rs.height, (int)cs->rs.round);
        free(vote);
        free(mi);
        return CMT_OK;
    }

    has_ext     = vote->extension_signature_len > 0u;            /* :2459 */
    ext_enabled = false;
    rc = cmt_abci_params_vote_extensions_enabled(
            cs->state.consensus_params.abci, vote->height, &ext_enabled);
    if (rc != CMT_OK) {                                          /* :2460 */
        free(vote);
        free(mi);
        return rc;
    }
    if (vote->type == CMT_PB_MSG_TYPE_PRECOMMIT &&
        !cmt_block_id_is_zero(&vote->block_id) &&
        has_ext != ext_enabled) {                                /* :2461 */
        /* :2462-2463 — panic. NODE-LOCAL → CMT_FAULT: the vote was built
         * and signed by this node a dozen lines ago, and the extension's
         * presence was decided from the same `ext_enabled` at :2392. */
        QGP_LOG_ERROR(LOG_TAG,
                      "vote extension absence/presence does not match "
                      "extensions enabled %d != %d, height %lld",
                      (int)has_ext, (int)ext_enabled,
                      (long long)vote->height);
        free(vote);
        free(mi);
        return CMT_FAULT;
    }

#ifdef QGP_FAULT_INJECT
    (void)cs_fault_double_sign(cs, vote);
#endif

    /* :2465 — our own vote goes onto the internal queue. It is handled on
     * a LATER step, after the WriteSync at :839; this function never
     * transitions. */
    mi->msg.kind            = CMT_PB_CONS_MSG_VOTE;
    mi->msg.u.vote.has_vote = true;
    mi->msg.u.vote.vote     = *vote;
    cs_msg_set_peer(mi, NULL);
    rc = cs_send_internal_message(cs, mi);
    free(vote);
    free(mi);
    return rc;
}

/* cometbft@v0.38.26 consensus/state.go:2472-2483 —
 * updatePrivValidatorPubKey() */
int cmt_cs_update_priv_validator_pub_key(cmt_cs_t *cs)
{
    cmt_pb_public_key_t pk;
    int                 rc;

    if (cs == NULL) {
        return CMT_FAULT;
    }
    if (!cs->has_priv_validator) {                               /* :2473 */
        return CMT_OK;                                           /* :2474 */
    }
    memset(&pk, 0, sizeof(pk));
    rc = cs->host.get_pub_key(cs->host_ctx, &pk);                /* :2477 */
    if (rc != CMT_OK) {
        /* :2478-2480 — the error is returned and the memo is LEFT
         * UNCHANGED; :2481 is not reached. */
        return rc;
    }
    cs->priv_validator_pub_key         = pk;                     /* :2481 */
    cs->priv_validator_pub_key_present = pk.present;
    return CMT_OK;
}

/* cometbft@v0.38.26 consensus/state.go:2486-2508 —
 * checkDoubleSigningRisk() (#5668). The 709fd12b body (:2493-2515)
 * clamped the depth to `height` and looped `i < depth`, so it checked
 * one height FEWER than `double_sign_check_height` asked for (a depth of
 * 1 checked nothing). v0.38.26 clamps to `height - 1` and loops
 * `i <= depth`: exactly `depth` heights, `height-1` down to
 * `height-depth`, and never height 0 — at height 1 nothing is loaded.
 * Node-local startup check (cmt_cs_start); no block, vote or state reads
 * it. Every line below cites the v0.38.26 numbering. */
int cmt_cs_check_double_signing_risk(cmt_cs_t *cs, int64_t height)
{
    cmt_commit_t *last_commit;
    uint8_t       val_addr[CMT_ADDRESS_SIZE];
    int64_t       check_height;
    int64_t       i;
    int           rc;

    if (cs == NULL) {
        return CMT_FAULT;
    }
    if (!(cs->has_priv_validator && cs->priv_validator_pub_key_present &&
          cs->config->double_sign_check_height > 0 && height > 0)) {
        return CMT_OK;                                           /* :2487 */
    }
    rc = cs_priv_validator_address(cs, val_addr);                /* :2488 */
    if (rc != CMT_OK) {
        return CMT_FAULT;
    }
    check_height = cs->config->double_sign_check_height;         /* :2489 */
    if (check_height >= height) {                                /* :2490 */
        check_height = height - 1;                               /* :2491 */
    }

    last_commit = (cmt_commit_t *)calloc(1u, sizeof(*last_commit));
    if (last_commit == NULL) {
        return CMT_FAULT;
    }
    for (i = 1; i <= check_height; i++) {                        /* :2494 */
        bool   found = false;
        size_t s;

        memset(last_commit, 0, sizeof(*last_commit));
        rc = cs->host.bs_load_seen_commit(cs->host_ctx, height - i,
                                          last_commit, &found);  /* :2495 */
        if (rc != CMT_OK) {
            free(last_commit);
            return CMT_FAULT;
        }
        if (!found) {                                            /* :2496 */
            continue;
        }
        for (s = 0u; s < last_commit->signatures_len; s++) {     /* :2497 */
            const cmt_commit_sig_t *sig = &last_commit->signatures[s];

            if (sig->block_id_flag == CMT_BLOCK_ID_FLAG_COMMIT &&
                sig->validator_address_len == sizeof(val_addr) &&
                memcmp(sig->validator_address, val_addr,
                       sizeof(val_addr)) == 0) {                 /* :2498 */
                QGP_LOG_ERROR(LOG_TAG,
                              "found signature from the same key at "
                              "height %lld", (long long)(height - i)); /* :2499 */
                free(last_commit);
                return CMT_REJECT;      /* :2500 ErrSignatureFoundInPastBlocks */
            }
        }
    }
    free(last_commit);
    return CMT_OK;                                               /* :2507 */
}

/* cometbft@v0.38.26 consensus/state.go:2593-2610 — CompareHRS(), a free
 * function: no receiver, so no `cs` in the C name. */
int cmt_compare_hrs(int64_t h1, int32_t r1, cmt_round_step_t s1,
                    int64_t h2, int32_t r2, cmt_round_step_t s2)
{
    if (h1 < h2) {
        return -1;                                               /* :2595 */
    }
    if (h1 > h2) {
        return 1;                                                /* :2597 */
    }
    if (r1 < r2) {
        return -1;                                               /* :2600 */
    }
    if (r1 > r2) {
        return 1;                                                /* :2602 */
    }
    if (s1 < s2) {
        return -1;                                               /* :2605 */
    }
    if (s1 > s2) {
        return 1;                                                /* :2607 */
    }
    return 0;                                                    /* :2609 */
}

/* ══════════════════════════════════════════════════════════════════════
 * replay.go:39-167 — replaying the WAL
 * ══════════════════════════════════════════════════════════════════════ */

int cmt_cs_read_replay_message(cmt_cs_t *cs,
                               const cmt_timed_wal_message_t *msg)
{
    if (cs == NULL || msg == NULL) {
        return CMT_FAULT;
    }
    switch (msg->msg.kind) {
    case CMT_PB_WAL_END_HEIGHT:
        return CMT_OK;                                    /* replay.go:41-43 */

    case CMT_PB_WAL_EVENT_DATA_ROUND_STATE:
        /* replay.go:47-63 — the reference LOGS the step and, when a
         * `newStepSub` subscription was supplied, waits for the live
         * EventDataRoundState and compares the three fields (:55).
         * `catchupReplay` passes nil (:161), so on this path the
         * comparison never runs and there is nothing to port. */
        return CMT_OK;

    case CMT_PB_WAL_MSG_INFO: {
        int rc;

        /* THE GATE cmt_msgs.h DEMANDS OF EVERY CALLER. In the reference
         * the record cannot get this far unvalidated: replay.go:147
         * `dec.Decode()` → wal.go:410 `WALFromProto` → msgs.go:316
         * `MsgFromProto`, whose last act is `pb.ValidateBasic()`
         * (msgs.go:232-234); a failure becomes a DataCorruptionError at
         * wal.go:411-413. This port's `cmt_msg_from_proto` stops short of
         * that line, so the gate runs here, as its own step.
         *
         * A FAILURE IS WAL CORRUPTION, NOT A PEER'S MESSAGE: every record
         * on this file was written by this node, and every message it
         * accepted from a peer passed this same gate at cmt_conr.c (:243)
         * before it was queued. So the class is CMT_FAULT and not
         * CMT_REJECT — the "corruption = stop, no skip" rule of D-15
         * rev 5 point (3) (atlas-dec-c0bfc5344204b9282ceaaa5e06042350),
         * which names a digest mismatch and an out-of-range kind; a
         * ValidateBasic failure is the same class by EXTENSION, recorded
         * as such in atlas-dec-b02c8de1f52854b20dbfd64f6c987b34 item 4,
         * not quoted from D-15.
         *
         * SINCE THE FILE WAL (decision 2026-09-26-cmt-wal-file-group.md
         * item 4b) the reference's repair path IS ported (cmt_cs_start,
         * the `wal_repair` row), and the nodus host's decoder runs this
         * same gate inside its `Decode` (nodus_witness_cmt_wal.c), so a
         * failing record arrives there as `wal_read_next`'s CMT_REJECT —
         * the DataCorruptionError the reference repairs on — and never
         * reaches this line. This gate stays as a second line for a host
         * whose decoder does not run it; reaching it is that host's
         * defect, so it stays CMT_FAULT. Deviation register R3-AUD-5. */
        rc = cmt_msg_validate_basic(&msg->msg.u.msg_info.msg);
        if (rc != CMT_OK) {
            QGP_LOG_ERROR(LOG_TAG, "replay: WAL MsgInfo failed ValidateBasic "
                                   "(kind %d, rc %d) — the WAL is corrupt",
                          (int)msg->msg.u.msg_info.msg.kind, rc);
            return CMT_FAULT;
        }
        return cmt_cs_handle_msg(cs, &msg->msg.u.msg_info);   /* replay.go:82 */
    }

    case CMT_PB_WAL_TIMEOUT_INFO:
        /* replay.go:85 — against the LIVE round state, not a snapshot. */
        return cmt_cs_handle_timeout(cs, &msg->msg.u.timeout_info, &cs->rs);

    case CMT_PB_WAL_NONE:
    default:
        /* replay.go:86-88 — "Unknown TimedWALMessage type". The record
         * came off this node's own WAL, but the kind is a stored value
         * the decoder read back, so a corrupted-but-verifying row is
         * DATA. CMT_REJECT, and the caller stops the replay with it. */
        QGP_LOG_ERROR(LOG_TAG, "replay: unknown WAL message kind %d",
                      (int)msg->msg.kind);
        return CMT_REJECT;
    }
}

/* `catchupReplay` with the corruption class carried out: `*out_corrupted`
 * is set exactly when the replay ended on `wal_read_next`'s CMT_REJECT —
 * the reference's DataCorruptionError from `dec.Decode()` (replay.go:151-
 * 153), the only error `OnStart` repairs on (state.go:348,
 * `IsDataCorruptionError`). Every other REJECT this function returns (the
 * END_HEIGHT rule, a refused record) leaves it false, as the reference's
 * plain `fmt.Errorf`s would fail `IsDataCorruptionError`. */
static int cs_catchup_replay(cmt_cs_t *cs, int64_t cs_height,
                             bool *out_corrupted)
{
    cmt_timed_wal_message_t *msg;
    int64_t                  end_height;
    bool                     found;
    int                      rc;

    *out_corrupted = false;
    if (cs == NULL) {
        return CMT_FAULT;
    }
    cs->replay_mode = true;                              /* replay.go:97 */

    /* :100-117 — #ENDHEIGHT for THIS height must not exist. */
    found = false;
    rc = cs->host.wal_search_end_height(cs->host_ctx, cs_height, &found);
    if (rc != CMT_OK) {                                          /* :106 */
        cs->replay_mode = false;
        return rc;                                               /* :107-109 */
    }
    if (found) {
        cs->replay_mode = false;
        QGP_LOG_ERROR(LOG_TAG, "wal should not contain #ENDHEIGHT %lld",
                      (long long)cs_height);
        return CMT_REJECT;                                       /* :116 */
    }

    if (cs_height < cs->state.initial_height) {                  /* :122 */
        cs->replay_mode = false;
        QGP_LOG_ERROR(LOG_TAG,
                      "cannot replay height %lld, below initial height %lld",
                      (long long)cs_height,
                      (long long)cs->state.initial_height);
        return CMT_REJECT;                                       /* :123 */
    }
    end_height = cs_height - 1;                                  /* :125 */
    if (cs_height == cs->state.initial_height) {                 /* :126 */
        end_height = 0;                                          /* :127 */
    }
    found = false;
    rc = cs->host.wal_search_end_height(cs->host_ctx, end_height, &found);
    if (rc != CMT_OK) {                                          /* :129 */
        cs->replay_mode = false;
        return rc;                                               /* :132-134 */
    }
    if (!found) {                                                /* :135 */
        cs->replay_mode = false;
        QGP_LOG_ERROR(LOG_TAG,
                      "cannot replay height %lld: WAL does not contain "
                      "#ENDHEIGHT for %lld",
                      (long long)cs_height, (long long)end_height);
        return CMT_REJECT;                                       /* :136 */
    }

    /* Heap: a TimedWALMessage's MsgInfo branch carries a whole message. */
    msg = (cmt_timed_wal_message_t *)calloc(1u, sizeof(*msg));
    if (msg == NULL) {
        cs->replay_mode = false;
        return CMT_FAULT;
    }
    for (;;) {                                                   /* :145-164 */
        bool eof = false;

        memset(msg, 0, sizeof(*msg));
        rc = cs->host.wal_read_next(cs->host_ctx, msg, &eof);     /* :147 */
        if (rc != CMT_OK) {
            /* :151-156 — a corruption error and any other error both end
             * the replay with that error; the row's CMT_REJECT is the
             * corruption class (cmt_cs.h, `wal_read_next`). */
            *out_corrupted = (rc == CMT_REJECT);
            free(msg);
            cs->replay_mode = false;
            return rc;
        }
        if (eof) {
            break;                                               /* :149-150 */
        }
        /* :158-160 — the reference's own note: the priv key is already
         * set, so replaying our own votes may look like double signing;
         * that is prevented by the privval last-sign state, not here. */
        rc = cmt_cs_read_replay_message(cs, msg);                /* :161 */
        if (rc != CMT_OK) {
            free(msg);
            cs->replay_mode = false;
            return rc;                                           /* :162 */
        }
    }
    free(msg);
    cs->replay_mode = false;                                     /* :98 */
    return CMT_OK;                                               /* :166 */
}

int cmt_cs_catchup_replay(cmt_cs_t *cs, int64_t cs_height)
{
    bool corrupted = false;

    return cs_catchup_replay(cs, cs_height, &corrupted);
}

/* ══════════════════════════════════════════════════════════════════════
 * state.go:154-208, :318-441 — construction and lifecycle
 * ══════════════════════════════════════════════════════════════════════ */

int cmt_cs_init(cmt_cs_t *cs,
                const cmt_config_t *config,
                const cmt_state_t *state,
                const cmt_cs_host_t *host, void *host_ctx,
                cmt_cs_slots_t *slots,
                cmt_state_storage_t *state_storage,
                cmt_state_storage_t *scratch_storage,
                cmt_pb_arena_t *ext_arena[2],
                int64_t offline_state_sync_height)
{
    int rc;

    if (cs == NULL || config == NULL || state == NULL || host == NULL ||
        slots == NULL || state_storage == NULL || scratch_storage == NULL) {
        return CMT_FAULT;
    }
    /* EVERY ROW OF cmt_cs_host_t IS MANDATORY (cmt_cs.h, "THE HOST").
     * The reference has no nil rows to check: `blockExec`, `blockStore`,
     * `evpool` and `privValidator` are interfaces the constructor is
     * handed (state.go:154-172), and the one field that DOES have a
     * default is `wal`, which is `nilWAL{}` at :174 — a no-op
     * implementation (wal.go:426-434), not a nil pointer. A C host that
     * leaves a row NULL therefore has no reference counterpart at all,
     * and the sites that call it do not test it (:427, :449, :451, :481,
     * :501 …): the process would segfault mid-round instead of failing at
     * construction. NODE-LOCAL → CMT_FAULT here, where the caller can
     * still do something about it. Deviation register R3-AUD-7. */
    if (host->create_proposal_block == NULL ||
        host->process_proposal == NULL ||
        host->validate_block == NULL ||
        host->apply_verified_block == NULL ||
        host->extend_vote == NULL ||
        host->verify_vote_extension == NULL ||
        host->bs_height == NULL ||
        host->bs_load_block_commit == NULL ||
        host->bs_load_block_extended_commit == NULL ||
        host->bs_load_block_meta == NULL ||
        host->bs_load_seen_commit == NULL ||
        host->bs_save_block == NULL ||
        host->bs_save_block_with_extended_commit == NULL ||
        host->report_conflicting_votes == NULL ||
        host->sign_vote == NULL ||
        host->sign_proposal == NULL ||
        host->get_pub_key == NULL ||
        host->wal_write == NULL ||
        host->wal_write_sync == NULL ||
        host->wal_flush_and_sync == NULL ||
        host->wal_search_end_height == NULL ||
        host->wal_read_next == NULL ||
        host->wal_repair == NULL ||
        host->decode_block == NULL ||
        host->now == NULL ||
        host->timer_arm == NULL ||
        host->timer_disarm == NULL) {
        QGP_LOG_ERROR(LOG_TAG, "cmt_cs_init: the host left a mandatory row "
                               "NULL (all 27 of cmt_cs_host_t are required)");
        return CMT_FAULT;
    }
    if (state_storage == scratch_storage) {
        /* cmt_state_copy refuses a copy that shares its source's storage
         * (cmt_state.c:65-68); catching it here names the reason. */
        return CMT_FAULT;
    }

    memset(cs, 0, sizeof(*cs));
    cs->config                    = config;                       /* :164 */
    cs->host                      = *host;
    cs->host_ctx                  = host_ctx;
    cs->slots                     = slots;
    /* PACKAGE W4-X (register R3-W3-C2e-4): `ext_arena` (both halves) is
     * NULL only on a chain that never enables vote extensions — a plain
     * NULL for the whole pair, not a pair of NULLs the caller built,
     * matching the single-arena contract this replaces. */
    if (ext_arena != NULL) {
        cs->ext_arena[0] = ext_arena[0];
        cs->ext_arena[1] = ext_arena[1];
    } else {
        cs->ext_arena[0] = NULL;
        cs->ext_arena[1] = NULL;
    }
    cs->do_wal_catchup            = true;                         /* :173 */
    cs->offline_state_sync_height = offline_state_sync_height;    /* :230 */
    cs->last_commit_owner         = CMT_CS_LC_NONE;

    /* :183-185 — the three function defaults, which a caller may replace
     * before the first step exactly as the reference's tests do. */
    cs->decide_proposal = cmt_cs_default_decide_proposal;         /* :183 */
    cs->do_prevote      = cmt_cs_default_do_prevote;              /* :184 */
    cs->set_proposal    = cmt_cs_default_set_proposal;            /* :185 */

    cmt_round_state_init(&cs->rs);
    rc = cmt_ticker_init(&cs->ticker);                            /* :170 */
    if (rc != CMT_OK) {
        return rc;
    }

    /* cs->state must be EMPTY while updateToState runs its :655-685
     * checks; the incoming state is staged in the scratch instead. */
    rc = cmt_state_init(&cs->state, state_storage);
    if (rc != CMT_OK) {
        return rc;
    }
    rc = cmt_state_init(&cs->state_scratch, scratch_storage);
    if (rc != CMT_OK) {
        return rc;
    }
    rc = cmt_state_copy(state, &cs->state_scratch);
    if (rc != CMT_OK) {
        return rc;
    }

    cs->vals_buf_storage[0] = (cmt_validator_t *)calloc(
            (size_t)CMT_VALSET_MAX, sizeof(cmt_validator_t));
    cs->vals_buf_storage[1] = (cmt_validator_t *)calloc(
            (size_t)CMT_VALSET_MAX, sizeof(cmt_validator_t));
    cs->last_commit_vals_storage = (cmt_validator_t *)calloc(
            (size_t)CMT_VALSET_MAX, sizeof(cmt_validator_t));
    if (cs->vals_buf_storage[0] == NULL || cs->vals_buf_storage[1] == NULL ||
        cs->last_commit_vals_storage == NULL) {
        cmt_cs_free(cs);
        return CMT_FAULT;
    }
    cs->vals_next = 0u;

    /* :188-199 — no votes yet, so LastCommit is rebuilt from the store. */
    if (cs->state_scratch.last_block_height > 0) {                /* :188 */
        if (cs->offline_state_sync_height != 0) {                 /* :194 */
            rc = cs_reconstruct_seen_commit(cs, &cs->state_scratch);/* :195 */
        } else {
            rc = cs_reconstruct_last_commit(cs, &cs->state_scratch);/* :197 */
        }
        if (rc != CMT_OK) {
            cmt_cs_free(cs);
            return rc;
        }
    }

    rc = cmt_cs_update_to_state(cs, &cs->state_scratch);          /* :201 */
    if (rc != CMT_OK) {
        cmt_cs_free(cs);
        return rc;
    }
    /* :203 — scheduleRound0 is deliberately NOT called here; it is
     * cmt_cs_start's. */
    return CMT_OK;
}

void cmt_cs_free(cmt_cs_t *cs)
{
    if (cs == NULL) {
        return;
    }
    cs_q_drain(cs->peer_q, &cs->peer_q_head, &cs->peer_q_len);
    cs_q_drain(cs->internal_q, &cs->internal_q_head, &cs->internal_q_len);

    if (cs->rs.votes != NULL && cs->rs.votes != cs->prev_votes) {
        cmt_hvs_free(cs->rs.votes);
    }
    cs->rs.votes = NULL;
    cs_release_last_commit(cs);   /* frees prev_votes or the owned set    */

    free(cs->vals_buf_storage[0]);
    free(cs->vals_buf_storage[1]);
    free(cs->last_commit_vals_storage);
    cs->vals_buf_storage[0]      = NULL;
    cs->vals_buf_storage[1]      = NULL;
    cs->last_commit_vals_storage = NULL;
}

/* ══════════════════════════════════════════════════════════════════════
 * libs/events/events.go — the event switch, reduced to one listener (R3-A)
 * ══════════════════════════════════════════════════════════════════════ */

/* cometbft@v0.38.26 libs/events/events.go:77-99 — AddListenerForEvent(),
 * three events for the id "consensus-reactor" (reactor.go:420-442). */
int cmt_cs_add_listener(cmt_cs_t *cs, const cmt_cs_listener_t *l, void *ctx)
{
    if (cs == NULL || l == NULL) {
        return CMT_FAULT;
    }
    cs->listener     = *l;                                     /* :175-178 */
    cs->listener_ctx = ctx;
    return CMT_OK;
}

/* cometbft@v0.38.26 libs/events/events.go:101-119 — RemoveListener(),
 * reached from reactor.go:444-447. */
void cmt_cs_remove_listener(cmt_cs_t *cs)
{
    if (cs == NULL) {
        return;
    }
    memset(&cs->listener, 0, sizeof(cs->listener));            /* :111, :117 */
    cs->listener_ctx = NULL;
}

int cmt_cs_start(cmt_cs_t *cs)
{
    cmt_round_state_t rs;
    int               rc;

    if (cs == NULL) {
        return CMT_FAULT;
    }
    /* :319-325 (loadWalFile) and :332-334 (ticker.Start) have no
     * counterpart: the WAL is the host's and the ticker is a value that
     * cmt_cs_init already initialised, disarmed (ticker.go:41-53). */

    if (cs->do_wal_catchup) {                                     /* :338 */
        bool repair_attempted = false;                            /* :339 */

        for (;;) {                                                /* :341 LOOP */
            bool corrupted = false;

            rc = cs_catchup_replay(cs, cs->rs.height, &corrupted); /* :343 */
            if (rc == CMT_OK) {
                break;                                            /* :345-346 */
            }
            if (rc == CMT_FAULT) {
                /* port-local: a host failure, not a reference error */
                return rc;
            }
            if (!corrupted) {                                     /* :348-350 */
                QGP_LOG_ERROR(LOG_TAG, "error on catchup replay; proceeding "
                                       "to start state anyway (rc %d)", rc);
                break;
            }
            if (repair_attempted) {                               /* :352-353 */
                QGP_LOG_ERROR(LOG_TAG, "%s", "the WAL is still corrupted "
                              "after one repair; not starting");
                return rc;
            }
            QGP_LOG_ERROR(LOG_TAG, "%s", "the WAL file is corrupted; "
                          "attempting repair");                   /* :356 */
            /* :358-384 — Stop, back up, repairWalFile, loadWalFile: the
             * WAL is the host's, so the four steps are one host row that
             * returns at the first failure, as the reference does. */
            repair_attempted = true;                              /* :363 */
            rc = cs->host.wal_repair(cs->host_ctx);
            if (rc != CMT_OK) {
                QGP_LOG_ERROR(LOG_TAG, "the WAL repair failed (rc %d)", rc);
                return rc;                     /* :360, :367, :376, :383 */
            }
            QGP_LOG_INFO(LOG_TAG, "%s", "successful WAL repair"); /* :379 */
        }
    }
    /* :388-390 — evsw.Start, not ported. */

    rc = cmt_cs_check_double_signing_risk(cs, cs->rs.height);      /* :393 */
    if (rc != CMT_OK) {
        return rc;                                               /* :394 */
    }
    /* :398 — `go cs.receiveRoutine(0)`: the caller drives cmt_cs_step. */

    /* :402 — the reference passes GetRoundState() so it does not race the
     * receive routine; there is no race here, and the copy is kept
     * because scheduleRound0 reads only StartTime and Height. */
    rc = cmt_cs_get_round_state(cs, &rs);
    if (rc != CMT_OK) {
        return rc;
    }
    return cmt_cs_schedule_round0(cs, &rs);                       /* :402 */
}

int cmt_cs_stop(cmt_cs_t *cs)
{
    cmt_ticker_action_t action;
    bool                cancel;
    int                 rc;

    if (cs == NULL) {
        return CMT_FAULT;
    }
    /* :433-435 — evsw.Stop, not ported. */
    cancel = false;
    rc = cmt_ticker_stop(&cs->ticker, &cancel);                   /* :437 */
    if (rc != CMT_OK) {
        return rc;
    }
    memset(&action, 0, sizeof(action));
    action.cancel_previous = cancel;
    /* :440 — "WAL is stopped in receiveRoutine"; the WAL is the host's. */
    return cs_apply_ticker_action(cs, &action);
}
