/**
 * @file nodus_client_gov.h
 * @brief HF-11 governance reads — the client side of `dnac_gov_proposals`
 *        and `dnac_upgrade_gauge` (plan docs/plans/approved/2026-12-09-
 *        hf11.md §2.5 steps 9, 10; operator Q-11 (a): the gauge is display
 *        only).
 *
 * Wire: the comment blocks above handle_dnac_gov_proposals and
 * handle_dnac_upgrade_gauge in src/witness/nodus_witness_handlers.c. Both
 * answers are node-local, read-only displays of the node's committed tip:
 * nothing here is a proof, a vote or a gate. The decoders refuse a reply
 * that repeats a key, omits one, carries a value out of its stated range or
 * is truncated (the v3d_* walker of nodus_client.c), and are exported so a
 * test can feed them the node's real bytes without a session.
 */

#ifndef NODUS_CLIENT_GOV_H
#define NODUS_CLIENT_GOV_H

#include "nodus/nodus.h"

#ifdef __cplusplus
extern "C" {
#endif

/** The newest proposals one reply carries (the node's cap). */
#define NODUS_GOV_PROPOSALS_MAX 32u
/** Longest announced version text, with its NUL (the node's cap). */
#define NODUS_GAUGE_VER_CAP     48u
/** Seats one gauge reply carries (DNAC_MAX_ACTIVE_VALIDATORS). */
#define NODUS_GAUGE_SEATS_MAX   128u

typedef struct {
    uint32_t param_id;          /* "pid"                                   */
    uint64_t effective;         /* "eff"                                   */
    uint64_t new_value;         /* "nv"                                    */
    uint64_t proposal_height;   /* "ph"                                    */
    uint64_t tally_height;      /* "t"  = ph + the voting window           */
    uint64_t nonce;             /* "nc"                                    */
    uint8_t  proposer[64];      /* "pr" the proposing seat's fingerprint   */
    uint8_t  status;            /* "st" DNAC_GOV_STATUS_* (2..5)           */
    uint32_t votes;             /* "nvt" vote rows                         */
    uint8_t  weighed;           /* "src" 0 none, 1 set at tip, 2 set at T  */
    uint64_t yes, no, abstain, veto;   /* "y" "n" "a" "v" counted power   */
    uint64_t total_power;       /* "tot" the weighing set's total power    */
} nodus_gov_proposal_t;

typedef struct {
    uint64_t tip;               /* "tip"                                   */
    uint8_t  tables;            /* "tb"  1 = the S22 tables exist          */
    uint64_t total_power;       /* "tp"  the set governing tip + 1         */
    uint8_t  more;              /* "more" a further proposal past the cap  */
    uint32_t count;             /* entries of props[]                      */
    nodus_gov_proposal_t props[NODUS_GOV_PROPOSALS_MAX];
} nodus_gov_proposals_t;

/** Ask the node for its proposals. `status` (2..5) / `param_id` (0..255)
 *  filter; a negative value means no filter. @return 0; a NODUS_ERR_* the
 *  node answered (an older node: "unknown DNAC method");
 *  NODUS_ERR_PROTOCOL_ERROR for a reply the decoder refuses;
 *  NODUS_ERR_TIMEOUT; -1 on invalid args / transport failure. */
int nodus_client_dnac_gov_proposals(nodus_client_t *client, int status,
                                    int param_id,
                                    nodus_gov_proposals_t *out);
/** The raw-reply decoder (no network). `out` is zeroed on -1. */
int nodus_gov_proposals_decode(const uint8_t *raw, size_t raw_len,
                               nodus_gov_proposals_t *out);

/** nodus_gauge_seat_t.state values. */
#define NODUS_GAUGE_SEAT_PEER     0u   /* a connected 4004 peer            */
#define NODUS_GAUGE_SEAT_SELF     1u   /* this node's own NodeInfo         */
#define NODUS_GAUGE_SEAT_UNKNOWN  2u   /* no connected peer                */

typedef struct {
    uint8_t  fingerprint[64];   /* "fp"                                    */
    uint64_t power;             /* "pw"                                    */
    uint8_t  state;             /* "st" NODUS_GAUGE_SEAT_*                 */
    char     version[NODUS_GAUGE_VER_CAP];   /* "ver" ("" when unknown)    */
    uint64_t app;               /* "app" protocol_version.app              */
} nodus_gauge_seat_t;

typedef struct {
    char     version[NODUS_GAUGE_VER_CAP];   /* "ver"                      */
    uint64_t app;               /* "app"                                   */
    uint64_t power;             /* "pw" summed over the seats              */
    uint32_t seats;             /* "n"                                     */
} nodus_gauge_build_t;

typedef struct {
    uint64_t tip;               /* "tip"                                   */
    uint64_t total_power;       /* "tp"                                    */
    uint32_t n_seats;
    nodus_gauge_seat_t seats[NODUS_GAUGE_SEATS_MAX];
    uint32_t n_builds;
    nodus_gauge_build_t builds[NODUS_GAUGE_SEATS_MAX];
    uint64_t unknown_power;     /* "unk"."pw"                              */
    uint32_t unknown_seats;     /* "unk"."n"                               */
} nodus_upgrade_gauge_t;        /* ~ 28 KB: heap, not the stack            */

/** Ask the node for the upgrade gauge (no arguments). Same returns as
 *  nodus_client_dnac_gov_proposals. */
int nodus_client_dnac_upgrade_gauge(nodus_client_t *client,
                                    nodus_upgrade_gauge_t *out);
/** The raw-reply decoder (no network). `out` is zeroed on -1. Also refuses
 *  a reply whose per-build rows do not add up to the seat rows. */
int nodus_upgrade_gauge_decode(const uint8_t *raw, size_t raw_len,
                               nodus_upgrade_gauge_t *out);

/* ── the call bytes of the three SYSTEM governance items ─────────────────
 * ONE encoder for what nodus-cli puts in a leg's call and what the chain's
 * hooks parse (nodus_witness_rt_native.c rtn_cc_parse, rtn_govprop_parse,
 * rtn_govvote_parse). nodus-cli builds its envelopes from these and a test
 * feeds the same bytes to the chain's own hooks. All integers big-endian. */
#define NODUS_CC_CALL_LEN        41u   /* CHAIN_CONFIG call v2               */
#define NODUS_GOV_PROPOSE_CALL_LEN 45u /* the CHAIN_CONFIG call ‖ seat u32   */
#define NODUS_GOV_VOTE_CALL_LEN  17u   /* param_id u32 ‖ effective u64 ‖
                                        * option u8 ‖ seat u32               */

/** param_id u8 ‖ new_value u64 ‖ effective u64 ‖ nonce u64 ‖ signed_at u64
 *  ‖ valid_before u64. */
void nodus_cc_call_encode(uint8_t out[NODUS_CC_CALL_LEN], uint8_t param_id,
                          uint64_t new_value, uint64_t effective,
                          uint64_t nonce, uint64_t signed_at,
                          uint64_t valid_before);
/** GOV_PROPOSE: the CHAIN_CONFIG call v2 ‖ the proposing seat u32. */
void nodus_gov_propose_call(uint8_t out[NODUS_GOV_PROPOSE_CALL_LEN],
                            uint8_t param_id, uint64_t new_value,
                            uint64_t effective, uint64_t nonce,
                            uint64_t signed_at, uint64_t valid_before,
                            uint32_t seat);
/** GOV_VOTE: the proposal key (param_id u32 ‖ effective u64) ‖ option ‖
 *  seat u32. */
void nodus_gov_vote_call(uint8_t out[NODUS_GOV_VOTE_CALL_LEN],
                         uint32_t param_id, uint64_t effective,
                         uint8_t option, uint32_t seat);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_CLIENT_GOV_H */
