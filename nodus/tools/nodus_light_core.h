/**
 * @file nodus_light_core.h
 * @brief The INTERNAL header between nodus-light.c (the light client as a
 *        program) and nodus_light_storage_cmd.c (`nodus-light storage`): the
 *        types the two share and the functions of nodus-light.c that both
 *        roles use. Not an API for anything else.
 *
 * What is here: the node table, the arguments, the 4001 sessions, the light
 * store, and ONE object (light_core_t) that holds a running light client:
 * the directory lock, the store, the sessions, the trust root, the client,
 * the node-list refresh and its rebuild. `nodus-light run` and the storage
 * role both drive that object; neither has a copy of its steps.
 *
 * Threads: light_core_t belongs to ONE thread (the chain thread of the
 * storage role, the only thread of `run`). Nothing here locks.
 *
 * Output: the functions of nodus-light.c write their lines to stdout / stderr
 * as they always did. light_set_quiet(1) sends every one of those lines to
 * the log instead (QGP_LOG_INFO), for the storage role, which prints only
 * what it chooses to print.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_LIGHT_CORE_H
#define NODUS_LIGHT_CORE_H

#include "nodus/nodus.h"
#include "nodus/nodus_types.h"
#include "crypto/nodus_identity.h"
#include "client/nodus_light_provider.h"
#include "dnac/cmt_block.h"
#include "dnac/cmt_light_block.h"
#include "dnac/cmt_light_client.h"
#include "dnac/cmt_light_store.h"

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NODUS_LIGHT_MAX_NODES           16u
#define NODUS_LIGHT_HOST_MAX            64u   /* nodus_server_endpoint_t.ip */
#define NODUS_LIGHT_CHAIN_ID_LEN        32u

typedef struct {
    char        label[16];
    char        host[NODUS_LIGHT_HOST_MAX];
    uint16_t    port;
    nodus_key_t pin;     /* pinned_server_fps points here: must outlive
                            the client (nodus.h, not copied)            */
} light_node_t;

typedef struct {
    const char  *data_dir;
    bool         have_trust_height;
    uint64_t     trust_height;
    const char  *trust_hash_hex;
    bool         no_auto_root;     /* the root was the operator's: never take
                                      one from the network instead (K25-12)  */
    const char  *chain_id_hex;     /* --chain-id, else the compiled testnet id */
    light_node_t nodes[NODUS_LIGHT_MAX_NODES];
    size_t       n_nodes;
    uint64_t     interval_s;
} light_args_t;

/* The update-required warning's last judged state. */
typedef struct {
    bool     seen;              /* a state has been judged               */
    int      outcome;           /* nodus_ruleset_compat: 0 / 1 / 2       */
    uint32_t generation;
    uint32_t next_generation;
    uint64_t next_height;
} light_compat_state_t;

/* Every array is allocated at NODUS_LIGHT_MAX_NODES slots once and never
 * moved: a started client's read thread points into `clients`, and each
 * provider table the light client copied points at `providers[i]` as its
 * ctx, so a node added by the refresh takes the next free slot instead of
 * a reallocation. `nodes` is the args' fixed table of the same size, so
 * the pin each client config points at never moves either. */
typedef struct {
    size_t                   n;         /* slots in use                  */
    light_node_t            *nodes;     /* borrowed: the args' table     */
    nodus_client_t          *clients;
    bool                    *inited;
    bool                    *started;   /* a read thread is running      */
    nodus_light_provider_t  *providers;
    cmt_light_provider_t    *tables;
    cmt_light_client_peer_t *witnesses; /* every node but the primary   */
    cmt_light_client_peer_t  primary;
    size_t                   primary_idx;
    size_t                   n_witnesses; /* used entries of `witnesses` */
    uint64_t                 last_retry_ms;
    nodus_identity_t        *id;        /* the session key               */
    bool                     id_is_given; /* a caller's key (copied), not a
                                           * throw-away one              */
    uint8_t                  chain_id[NODUS_LIGHT_CHAIN_ID_LEN];
    /* K25-11: slots added by a refresh that are not yet in the light
     * client object (its rebuild was postponed or failed). */
    bool                    *pending;
    size_t                   roster_next; /* rotation over the slots    */
    light_compat_state_t     compat;
} light_net_t;

typedef struct {
    char                 *path;
    cmt_light_store_db_t *db;
    cmt_light_store_t     store;
} light_store_t;

/* ── the stop flag and the console (nodus-light.c) ───────────────────── */

/** The flag the signal handlers set (a C11 atomic: both threads of the
 *  storage role read it). */
_Atomic int *light_stop_flag(void);
void light_install_stop_handlers(void);
/** Windows: tell the close handler that the program has freed everything. */
void light_mark_done(void);
/** 1: every line of the shared functions goes to the log, not the console. */
void light_set_quiet(int quiet);

/* ── arguments ───────────────────────────────────────────────────────── */

/** The parser of `run`, `status` and `clear-attack` (usage text on stderr is
 *  NOT printed here). */
int light_parse_args(int argc, char **argv, int first, bool allow_trust,
                     bool allow_nodes, bool allow_interval, light_args_t *a);
int light_hex_decode_exact(const char *hex, uint8_t *out, size_t want);

/* ── one running light client ────────────────────────────────────────── */

#define LIGHT_CORE_OK       0    /* started                                  */
#define LIGHT_CORE_STOPPED  1    /* the stop flag was set while starting     */
#define LIGHT_CORE_FAIL    (-1)  /* could not start (the reason is printed)  */
#define LIGHT_CORE_NO_NETWORK (-2) /* could not start because no node answered:
                                  * the same call can succeed later          */

typedef struct {
    const light_args_t     *a;          /* borrowed                          */
    uint8_t                 chain_id[NODUS_LIGHT_CHAIN_ID_LEN];
    int                     print_start; /* the "nodus-light: chain ..." lines
                                          * (`run` prints them)             */
    uint64_t                refresh_first_ms; /* first node-list refresh    */
    uint64_t                refresh_every_ms;
    /* what the caller owns when it gave it */
    intptr_t                lk;          /* directory lock                    */
    bool                    lk_given;
    light_store_t           st;
    bool                    st_open;
    light_net_t             net;
    bool                    net_up;
    cmt_light_client_options_t opts;
    cmt_light_client_t     *c;
    cmt_light_block_buf_t  *out;
    cmt_light_block_buf_t  *vbuf;
    int64_t                 stored_last;
    bool                    is_auto;
    cmt_light_trust_options_t trust;
    uint8_t                 trust_hash[CMT_TMHASH_SIZE];
    size_t                  n_pinned;
    /** Called ONCE when a start has to wait for the network (not enough
     *  nodes answered); NULL = none. */
    void                  (*on_no_network)(void *ctx);
    void                   *on_no_network_ctx;
    /* Called on the thread that runs the core, NULL = none, all with
     * `hook_ctx`: the set of started sessions (net.started) may have changed
     * and is stable until the next call; the clients are about to be freed;
     * a slice of a wait inside the core has passed. A stop flag set before
     * on_sessions returns is seen by the core before its next request. */
    void                  (*on_sessions)(void *ctx);
    void                  (*on_close)(void *ctx);
    void                  (*on_wait)(void *ctx);
    void                   *hook_ctx;
    /* loop state of the update pass */
    int                     last_rc;
    int                     last_code;
    size_t                  last_wc;
    const char             *last_primary;
    uint64_t                next_refresh_ms;
    bool                    rebuild_due;
    bool                    told_postponed;
    /* the result of the last update pass */
    int                     rc;
    cmt_light_client_error_t err;
    bool                    advanced;
    bool                    expired;     /* the trusted header is past 48 h  */
    bool                    locked;      /* an attack record locks the client */
    bool                    fatal;       /* the pass says: stop the program  */
} light_core_t;

/** Start a light client: directory lock (unless `lk_given`), store, trust
 *  root, sessions (with `session_id` when not NULL, else a throw-away key),
 *  client. `quiet` as light_set_quiet. The caller sets `a`, `chain_id`,
 *  `refresh_*` and optionally `lk`/`lk_given`; the rest is zeroed here. */
int light_core_open(light_core_t *core, const nodus_identity_t *session_id,
                    int quiet);
/** One update of the light client (and its report). Sets rc, err, advanced,
 *  expired, locked. Without a client (a re-root that failed has freed the old
 *  one) it reports `expired`, so that the caller tries the re-root again.
 *  @return 0, or -1 when the program must stop (`fatal` = a new start of the
 *  core can help: no witness is left, or no client could be built). */
int light_core_update(light_core_t *core);
/** The node-list refresh and the rebuild that follow it, when due.
 *  @return 0, or -1 when the program must stop. */
int light_core_maintain(light_core_t *core);
/** The trusted header is too old: take a NEW starting point from the pinned
 *  nodes (K25-12) over the same store, as the first start does. Needs the
 *  client not locked. After a failure there is NO client until a later call
 *  succeeds. @return LIGHT_CORE_*. */
int light_core_reroot(light_core_t *core);
/** Frees everything the core holds, the lock included unless it was given. */
void light_core_close(light_core_t *core);

bool net_slot_ready(const light_net_t *net, size_t i);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_LIGHT_CORE_H */
