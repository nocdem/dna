/**
 * Nodus — Witness IPC (the nodus-witness process's local socket)
 *
 * Component split S3: the listener side of <data_path>/witness.sock. The
 * frame formats and connection kinds are documented in nodus_witness_ipc.h;
 * the core side is server/nodus_chain_backend_ipc.c.
 *
 * Its own nodus_tcp_t (never the client or the inter-node pool), one
 * connection kind per slot of that pool, decided by the connection's first
 * frame. A session connection carries the client session's identity from
 * its preface onto the connection itself (peer_pk / peer_id /
 * peer_id_set), because the witness's dnac handlers read the requester
 * from `conn` exactly as they do on a client connection in the combined
 * binary (nodus_auth.c sets the same three fields there).
 *
 * Bound: a connection whose own queue toward core has reached
 * NODUS_WITNESS_IPC_REPLY_QUEUE_MAX is closed on its next frame instead of
 * dispatching it (ipc_on_frame) — the witness's memory per connection
 * stays bounded when core stops reading, and nothing here ever waits.
 *
 * @file nodus_witness_ipc.c
 */

#include "witness/nodus_witness_ipc.h"
#include "witness/nodus_witness.h"
#include "witness/nodus_witness_host.h"        /* host->identity (own key of a tool) */
#include "witness/nodus_witness_db.h"          /* nodus_witness_block_height */
#include "witness/nodus_witness_p2p.h"         /* nodus_witness_p2p_listen_port */
#include "witness/nodus_witness_handlers.h"    /* nodus_witness_key_is_member (ipc_member) */
#include "witness/nodus_witness_v2_apply.h"    /* nodus_witness_v2_committed_global_root (W4-H) */
#include "transport/nodus_tcp.h"
#include "protocol/nodus_cbor.h"
#include "protocol/nodus_tier2.h"
#include "crypto/nodus_sign.h"                 /* nodus_fingerprint */
#include "crypto/utils/qgp_log.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

#define LOG_TAG "WITNESS_IPC"

/* Frames one IPC connection may hand the witness per poll pass (the
 * transport's read_budget_frames): one session socket cannot take a whole
 * pass. A count only — no clock on the witness side. */
#define NODUS_WITNESS_IPC_READ_BUDGET_FRAMES  8

_Static_assert(NODUS_WITNESS_IPC_ROLES_FRAME_MAX >=
    39u + (128u + 1024u) * 66u, "role-list frame must fit both full arrays");
_Static_assert(NODUS_WITNESS_IPC_ROLES_FRAME_MAX < NODUS_MAX_FRAME_TCP,
               "role-list frame must fit the Unix transport");

/* ── Status (shared with the in-process backend) ─────────────────── */

void nodus_witness_status_fill(nodus_witness_t *w,
                               nodus_t2_status_info_t *info) {
    /* The id 4004 uses as its network, both arms as 4004 picks them
     * (nodus_witness.c: `network`): the version-3 chain id of a successor,
     * else the active joiner's pin, else none. */
    if (w->v2_successor) {
        memcpy(info->chain_id_v3, w->v2_chain32, sizeof(info->chain_id_v3));
        info->chain_id_v3_valid = true;
    } else if (w->v2_join.active) {
        memcpy(info->chain_id_v3, w->v2_join.pin, sizeof(info->chain_id_v3));
        info->chain_id_v3_valid = true;
    }
    if (!w->db) return;
    info->block_height = nodus_witness_block_height(w);
    if (w->v2_successor) {
        /* R3 W4 package H: on a version-3 chain the legacy cached
         * state root is never written (the Comet apply lane keeps
         * no `blocks` row), so the column was EMPTY while HEIGHT
         * already reported the `v2_blocks` tip. Report the committed
         * GLOBAL ROOT of that tip instead — the row the engine wrote
         * (`nodus_witness_v2_committed_global_root`: the authority is
         * the stored `v2_blocks.global_root`, never a recompute), the
         * same quantity `stagef_cmt_diff_at_floor` compares across
         * nodes. A chain with no committed row yet leaves it zero. */
        if (nodus_witness_v2_committed_global_root(w,
                                                   info->state_root) != 0) {
            memset(info->state_root, 0, sizeof(info->state_root));
        }
    }
    /* Root-layout round (K3): the legacy `else` branch that copied
     * `cached_state_root` is deleted with that field (it had no
     * writer); a non-successor witness reports the zeroed
     * state_root from the caller's memset, as it already did. */
    memcpy(info->chain_id, w->chain_id, 32);
}

/* Approved build plan 4.1 c: ACTIVE/ELIGIBLE/RETIRING validators and
 * ACTIVE/EXITING storage nodes. No result is published on a partial scan. */
static int role_fp_cmp(const void *a, const void *b) {
    return nodus_key_cmp(a,b);
}

int nodus_witness_roles_build(nodus_witness_t *w, nodus_inter_role_list_t *out) {
    if (!out) return -1;
    memset(out,0,sizeof(*out));
    if (!w || !w->db || nodus_witness_block_height_checked(w,&out->height)!=0) return -1;
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(w->db,
        "SELECT pubkey FROM validators WHERE status IN (0,4,1)",
        -1, &s, NULL) != SQLITE_OK) goto fail;
    int rc;
    while ((rc = sqlite3_step(s)) == SQLITE_ROW) {
        if (out->validator_count>=DNAC_MAX_VALIDATORS ||
            sqlite3_column_bytes(s, 0) != NODUS_PK_BYTES ||
            !sqlite3_column_blob(s, 0)) goto fail;
        nodus_pubkey_t pk;
        memcpy(pk.bytes, sqlite3_column_blob(s, 0), NODUS_PK_BYTES);
        if (nodus_fingerprint(&pk,&out->validators[out->validator_count]) != 0) goto fail;
        out->validator_count++;
    }
    int fin = sqlite3_finalize(s); s=NULL;
    if (rc != SQLITE_DONE || fin != SQLITE_OK) goto fail;
    if (sqlite3_prepare_v2(w->db,
        "SELECT node_fp FROM v2_storage_nodes WHERE status IN (1,2)",
        -1, &s, NULL) != SQLITE_OK) goto fail;
    while ((rc = sqlite3_step(s)) == SQLITE_ROW) {
        if (out->storage_count>=DNA_V2_STORAGE_SET_CAP ||
            sqlite3_column_bytes(s,0)!=NODUS_KEY_BYTES || !sqlite3_column_blob(s,0)) goto fail;
        memcpy(out->storage[out->storage_count++].bytes,sqlite3_column_blob(s,0),NODUS_KEY_BYTES);
    }
    fin = sqlite3_finalize(s); s=NULL;
    if (rc != SQLITE_DONE || fin != SQLITE_OK) goto fail;
    qsort(out->validators,out->validator_count,sizeof(out->validators[0]),role_fp_cmp);
    qsort(out->storage,out->storage_count,sizeof(out->storage[0]),role_fp_cmp);
    return 1;
fail:
    sqlite3_finalize(s);
    memset(out,0,sizeof(*out));
    return -1;
}

static int witness_h_roles(void *ctx, nodus_inter_role_list_t *out) {
    return nodus_witness_roles_build(ctx, out);
}

/* The read of dnac_name_of (nodus_witness_handlers.c handle_dnac_name_of), the
 * same row and the same shape check, without a client to answer. */
kad_name_t nodus_witness_name_known(nodus_witness_t *w, const nodus_key_t *fp) {
    sqlite3_stmt *s = NULL;
    kad_name_t known = KAD_NAME_UNREADABLE;

    if (!w || !w->db || !fp) return KAD_NAME_UNREADABLE;
    if (sqlite3_prepare_v2(w->db, "SELECT name FROM v2_names WHERE owner = ?1",
                           -1, &s, NULL) == SQLITE_OK &&
        sqlite3_bind_blob(s, 1, fp->bytes, NODUS_KEY_BYTES,
                          SQLITE_TRANSIENT) == SQLITE_OK) {
        int rc = sqlite3_step(s);
        if (rc == SQLITE_DONE) {
            known = KAD_NAME_NONE;
        } else if (rc == SQLITE_ROW) {
            const uint8_t *name = sqlite3_column_blob(s, 0);
            int len = sqlite3_column_bytes(s, 0);
            if (name && dnac_name_bytes_ok(name, (size_t)len))
                known = KAD_NAME_HAS;
        }
    }
    sqlite3_finalize(s);
    return known;
}

static kad_name_t witness_h_name(void *ctx, const nodus_key_t *fp) {
    return nodus_witness_name_known(ctx, fp);
}

/* Is this key in set(H) or set(H-E)? The committed rows, through the same
 * admission state the 4001 methods use (nodus_witness_handlers.h). The loop's
 * monotonic clock only paces the one-read-a-second refresh. */
int nodus_witness_member_known(nodus_witness_t *w, const nodus_key_t *fp) {
    struct timespec ts;
    if (!w || !w->db || !fp) return -1;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return -1;
    const int64_t now_ns = (int64_t)ts.tv_sec * 1000000000LL +
                           (int64_t)ts.tv_nsec;
    /* nodus_witness_key_is_member refreshes first; an unreadable refresh
     * keeps the last members, which is what a "cannot be read" would only
     * make worse for a member */
    return nodus_witness_key_is_member(w, fp->bytes, now_ns) ? 1 : 0;
}

static int witness_h_member(void *ctx, const nodus_key_t *fp) {
    return nodus_witness_member_known(ctx, fp);
}

/* ── Handlers bound to a witness ─────────────────────────────────── */

static void witness_h_dispatch_dnac(void *ctx, nodus_tcp_conn_t *conn,
                                    const uint8_t *payload, size_t len,
                                    const char *method, uint32_t txn_id) {
    nodus_witness_dispatch_dnac((nodus_witness_t *)ctx, conn, payload, len,
                                method, txn_id);
}

static void witness_h_cc_collect(void *ctx, nodus_tcp_conn_t *conn,
                                 const uint8_t client_pk[NODUS_PK_BYTES],
                                 const uint8_t token[NODUS_SESSION_TOKEN_LEN],
                                 const uint8_t *payload, size_t len,
                                 uint32_t txn_id) {
    nodus_witness_handle_cc_collect((nodus_witness_t *)ctx, conn, client_pk,
                                    token, payload, len, txn_id);
}

static void witness_h_status(void *ctx, nodus_witness_ipc_status_t *out) {
    nodus_witness_t *w = (nodus_witness_t *)ctx;
    nodus_t2_status_info_t info;

    memset(&info, 0, sizeof(info));
    nodus_witness_status_fill(w, &info);
    memset(out, 0, sizeof(*out));
    out->chain_open = w->db != NULL;
    out->height = info.block_height;
    memcpy(out->state_root, info.state_root, sizeof(out->state_root));
    memcpy(out->chain_id, info.chain_id, sizeof(out->chain_id));
    memcpy(out->chain_id_v3, info.chain_id_v3, sizeof(out->chain_id_v3));
    out->chain_id_v3_valid = info.chain_id_v3_valid;
    out->p2p_opened = w->p2p != NULL;
    out->listen_port = nodus_witness_p2p_listen_port(w->p2p);
}

static const nodus_pubkey_t *witness_h_own_pk(void *ctx) {
    nodus_witness_t *w = (nodus_witness_t *)ctx;
    return (w && w->host && w->host->identity) ? &w->host->identity->pk : NULL;
}

void nodus_witness_ipc_handlers_for(nodus_witness_t *w,
                                    nodus_witness_ipc_handlers_t *out) {
    memset(out, 0, sizeof(*out));
    out->dispatch_dnac = witness_h_dispatch_dnac;
    out->cc_collect    = witness_h_cc_collect;
    out->status        = witness_h_status;
    out->roles         = witness_h_roles;
    out->name          = witness_h_name;
    out->own_pk        = witness_h_own_pk;
    out->member        = witness_h_member;
    out->ctx           = w;
}

/* ── The listener ────────────────────────────────────────────────── */

typedef enum {
    IPC_KIND_NONE = 0,      /* accepted, first frame not seen yet */
    IPC_KIND_SESSION,       /* ipc_hello: one core client session */
    IPC_KIND_CTL,           /* ipc_ctl: core's control connection */
    IPC_KIND_TOOL           /* ipc_tool: the node's own tool, as the node key */
} ipc_kind_t;

typedef struct {
    ipc_kind_t  kind;
    uint8_t     token[NODUS_SESSION_TOKEN_LEN];
    uint8_t     pk[NODUS_PK_BYTES];
} ipc_slot_t;

struct nodus_witness_ipc {
    nodus_tcp_t                   tcp;
    nodus_witness_ipc_handlers_t  h;
    bool                          tool_only;   /* the combined process's socket */
    /* Indexed by conn->slot of `tcp` (its pool index). */
    ipc_slot_t                    slots[NODUS_TCP_MAX_CONNS];
    /* HF-9 WP6: a serial stamped into conn->user_data (unused by the
     * transport) at accept, never reused. The IPC transport is not in
     * session mode, so conn->generation stays 0 and cannot tell a connection
     * from its replacement in the same slot; a completion that outlives its
     * connection (nodus_witness_state_proof.h) compares this serial. */
    uint64_t                      next_serial;
};

static ipc_slot_t *ipc_slot(nodus_witness_ipc_t *ipc, nodus_tcp_conn_t *conn) {
    if (!conn || conn->slot < 0 || conn->slot >= NODUS_TCP_MAX_CONNS)
        return NULL;
    return &ipc->slots[conn->slot];
}

static void ipc_slot_reset(ipc_slot_t *s) {
    memset(s, 0, sizeof(*s));
}

/* Parse a control-plane frame: a CBOR map of at most four entries with
 * "q" (text) and, for ipc_hello, "pk" and "tk" (byte strings of exactly
 * their sizes) and optionally "ip" (text, NUL-free, under 64 bytes: the
 * client's address). Any other key, a repeated key, a wrong type or size, or
 * trailing bytes refuse the frame.
 * @return 0 and `q` (NUL-terminated) set; -1 refused. */
static int ipc_parse_ctl(const uint8_t *p, size_t len,
                         char q[32], bool *has_pk, uint8_t pk[NODUS_PK_BYTES],
                         bool *has_tk,
                         uint8_t tk[NODUS_SESSION_TOKEN_LEN],
                         bool *has_ip, char ip[64]) {
    cbor_decoder_t dec;
    cbor_decoder_init(&dec, p, len);

    cbor_item_t m = cbor_decode_next(&dec);
    if (m.type != CBOR_ITEM_MAP || m.count == 0 || m.count > 4) return -1;

    bool has_q = false;
    *has_pk = false;
    *has_tk = false;
    *has_ip = false;
    for (size_t i = 0; i < m.count; i++) {
        cbor_item_t k = cbor_decode_next(&dec);
        if (k.type != CBOR_ITEM_TSTR) return -1;
        cbor_item_t v = cbor_decode_next(&dec);
        if (k.tstr.len == 1 && memcmp(k.tstr.ptr, "q", 1) == 0) {
            if (has_q || v.type != CBOR_ITEM_TSTR || v.tstr.len >= 32)
                return -1;
            if (memchr(v.tstr.ptr,'\0',v.tstr.len)) return -1;
            memcpy(q, v.tstr.ptr, v.tstr.len);
            q[v.tstr.len] = '\0';
            has_q = true;
        } else if (k.tstr.len == 2 && memcmp(k.tstr.ptr, "pk", 2) == 0) {
            if (*has_pk || v.type != CBOR_ITEM_BSTR ||
                v.bstr.len != NODUS_PK_BYTES)
                return -1;
            memcpy(pk, v.bstr.ptr, NODUS_PK_BYTES);
            *has_pk = true;
        } else if (k.tstr.len == 2 && memcmp(k.tstr.ptr, "tk", 2) == 0) {
            if (*has_tk || v.type != CBOR_ITEM_BSTR ||
                v.bstr.len != NODUS_SESSION_TOKEN_LEN)
                return -1;
            memcpy(tk, v.bstr.ptr, NODUS_SESSION_TOKEN_LEN);
            *has_tk = true;
        } else if (k.tstr.len == 2 && memcmp(k.tstr.ptr, "ip", 2) == 0) {
            if (*has_ip || v.type != CBOR_ITEM_TSTR || v.tstr.len == 0 ||
                v.tstr.len >= 64 || memchr(v.tstr.ptr, '\0', v.tstr.len))
                return -1;
            memcpy(ip, v.tstr.ptr, v.tstr.len);
            ip[v.tstr.len] = '\0';
            *has_ip = true;
        } else {
            return -1;
        }
    }
    if (dec.error || dec.pos != len || !has_q) return -1;
    return 0;
}

static void ipc_refuse(nodus_witness_ipc_t *ipc, nodus_tcp_conn_t *conn,
                       const char *why) {
    QGP_LOG_WARN(LOG_TAG, "closing IPC connection slot=%d: %s",
                 conn->slot, why);
    nodus_tcp_disconnect(&ipc->tcp, conn);
}

static void ipc_on_first_frame(nodus_witness_ipc_t *ipc, ipc_slot_t *s,
                               nodus_tcp_conn_t *conn,
                               const uint8_t *payload, size_t len) {
    char q[32];
    bool has_pk = false, has_tk = false;
    uint8_t pk[NODUS_PK_BYTES];
    uint8_t tk[NODUS_SESSION_TOKEN_LEN];
    bool has_ip = false;
    char ip[64];

    if (ipc_parse_ctl(payload, len, q, &has_pk, pk, &has_tk, tk,
                      &has_ip, ip) != 0) {
        ipc_refuse(ipc, conn, "first frame is not an IPC preface");
        return;
    }
    /* "ip" belongs to ipc_hello only. */
    if (has_ip && strcmp(q, NODUS_WITNESS_IPC_Q_HELLO) != 0) {
        ipc_refuse(ipc, conn, "only ipc_hello carries an address");
        return;
    }
    if (strcmp(q, NODUS_WITNESS_IPC_Q_TOOL) == 0 && !has_pk && !has_tk) {
        /* The node's own tool. The socket admits only this uid; the request
         * is served as the node's own key, with a handle only this witness
         * knows (never on a wire), so find_session_conn can reach the
         * connection for a delayed reply. */
        const nodus_pubkey_t *own = ipc->h.own_pk ? ipc->h.own_pk(ipc->h.ctx) : NULL;
        nodus_key_t fp;
        if (!own || nodus_fingerprint(own, &fp) != 0) {
            ipc_refuse(ipc, conn, "no own identity to serve a tool as");
            return;
        }
        if (nodus_random(s->token, NODUS_SESSION_TOKEN_LEN) != 0) {
            ipc_refuse(ipc, conn, "no handle for the tool connection");
            return;
        }
        s->kind = IPC_KIND_TOOL;
        memcpy(s->pk, own->bytes, NODUS_PK_BYTES);
        conn->peer_pk = *own;
        conn->peer_id = fp;
        conn->peer_id_set = true;
        return;
    }
    if (ipc->tool_only) {
        ipc_refuse(ipc, conn, "this socket serves tool connections only");
        return;
    }
    if (strcmp(q, NODUS_WITNESS_IPC_Q_HELLO) == 0 && has_pk && has_tk) {
        nodus_pubkey_t pub;
        nodus_key_t fp;

        memcpy(pub.bytes, pk, NODUS_PK_BYTES);
        if (nodus_fingerprint(&pub, &fp) != 0) {
            ipc_refuse(ipc, conn, "preface key has no fingerprint");
            return;
        }
        /* The client's address, as core's transport saw it: the unit the
         * witness shares its EVM read work by (BUGS.md Z-37). */
        if (has_ip) {
            if (nodus_ws_ip_bucket(ip, &conn->client_bucket) != 0) {
                ipc_refuse(ipc, conn, "preface address does not parse");
                return;
            }
            conn->client_bucket_set = true;
        }
        s->kind = IPC_KIND_SESSION;
        memcpy(s->pk, pk, NODUS_PK_BYTES);
        memcpy(s->token, tk, NODUS_SESSION_TOKEN_LEN);
        /* The requester, on the connection, as nodus_auth.c records it
         * on a client connection after AUTH. */
        conn->peer_pk = pub;
        conn->peer_id = fp;
        conn->peer_id_set = true;
        return;
    }
    if (strcmp(q, NODUS_WITNESS_IPC_Q_CTL) == 0 && !has_pk && !has_tk) {
        s->kind = IPC_KIND_CTL;
        return;
    }
    ipc_refuse(ipc, conn, "first frame is neither ipc_hello nor ipc_ctl");
}

static void ipc_on_session_frame(nodus_witness_ipc_t *ipc, ipc_slot_t *s,
                                 nodus_tcp_conn_t *conn,
                                 const uint8_t *payload, size_t len) {
    nodus_tier2_msg_t msg;
    memset(&msg, 0, sizeof(msg));

    /* The decoder the server's dispatch_t2 uses. Core forwards only
     * frames that decoded there. A6: no per-frame token check — the
     * requester's identity is the one this connection's preface named
     * (core took it from the authenticated secret-connection key); the
     * preface token stays only as the session's lookup handle
     * (nodus_witness_ipc_find_session_conn). */
    if (nodus_t2_decode(payload, len, &msg) != 0) {
        nodus_t2_msg_free(&msg);
        ipc_refuse(ipc, conn, "session frame does not decode");
        return;
    }
    if (strcmp(msg.method, "dnac_cc_collect") == 0) {
        ipc->h.cc_collect(ipc->h.ctx, conn, s->pk, s->token,
                          payload, len, msg.txn_id);
    } else if (nodus_chain_method_routed(msg.method)) {
        /* dnac_* and the Nodus EVM evm_* read RPC (nodus_witness_ipc.h) */
        ipc->h.dispatch_dnac(ipc->h.ctx, conn, payload, len,
                             msg.method, msg.txn_id);
    } else {
        nodus_t2_msg_free(&msg);
        ipc_refuse(ipc, conn, "session frame is not a dnac_* / evm_* "
                   "method");
        return;
    }
    nodus_t2_msg_free(&msg);
}

/* Exactly {"q":<qname>,"t":uint,"fp":bstr 64}, in any order: the question
 * shape of ipc_name and ipc_member. */
static bool ipc_parse_name(const uint8_t *p, size_t len, const char *qname,
                           uint64_t *ask, nodus_key_t *fp) {
    enum { K_Q = 1, K_T = 2, K_FP = 4 };
    unsigned seen = 0;
    cbor_decoder_t dec;
    cbor_decoder_init(&dec, p, len);
    cbor_item_t m = cbor_decode_next(&dec);
    if (m.type != CBOR_ITEM_MAP || m.count != 3) return false;
    for (size_t i = 0; i < 3; i++) {
        cbor_item_t k = cbor_decode_next(&dec);
        if (k.type != CBOR_ITEM_TSTR) return false;
        cbor_item_t v = cbor_decode_next(&dec);
        if (k.tstr.len == 1 && k.tstr.ptr[0] == 'q') {
            if (v.type != CBOR_ITEM_TSTR ||
                v.tstr.len != strlen(qname) ||
                memcmp(v.tstr.ptr, qname, v.tstr.len) != 0)
                return false;
            seen |= K_Q;
        } else if (k.tstr.len == 1 && k.tstr.ptr[0] == 't') {
            if (v.type != CBOR_ITEM_UINT) return false;
            *ask = v.uint_val;
            seen |= K_T;
        } else if (k.tstr.len == 2 && memcmp(k.tstr.ptr, "fp", 2) == 0) {
            if (v.type != CBOR_ITEM_BSTR || v.bstr.len != NODUS_KEY_BYTES)
                return false;
            memcpy(fp->bytes, v.bstr.ptr, NODUS_KEY_BYTES);
            seen |= K_FP;
        }
    }
    return !dec.error && dec.pos == len && seen == (K_Q | K_T | K_FP);
}

static void ipc_answer_name(nodus_witness_ipc_t *ipc, nodus_tcp_conn_t *conn,
                            uint64_t ask, const nodus_key_t *fp) {
    kad_name_t name = ipc->h.name ? ipc->h.name(ipc->h.ctx, fp)
                                  : KAD_NAME_UNREADABLE;
    uint8_t buf[64];
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, sizeof(buf));
    cbor_encode_map(&enc, 3);
    cbor_encode_cstr(&enc, "q"); cbor_encode_cstr(&enc, NODUS_WITNESS_IPC_Q_NAME);
    cbor_encode_cstr(&enc, "t"); cbor_encode_uint(&enc, ask);
    cbor_encode_cstr(&enc, "n"); cbor_encode_uint(&enc, (uint64_t)name);
    nodus_tcp_send(conn, buf, cbor_encoder_len(&enc));
}

/* {"q":"ipc_member","t":uint,"n":0|1|2}: the answer to the core server's
 * question whether a key is in set(H) or set(H-E). */
static void ipc_answer_member(nodus_witness_ipc_t *ipc, nodus_tcp_conn_t *conn,
                              uint64_t ask, const nodus_key_t *fp) {
    int v = ipc->h.member ? ipc->h.member(ipc->h.ctx, fp) : -1;
    uint64_t n = v == 1 ? NODUS_WITNESS_IPC_MEMBER_YES
               : v == 0 ? NODUS_WITNESS_IPC_MEMBER_NO
                        : NODUS_WITNESS_IPC_MEMBER_UNREADABLE;
    uint8_t buf[64];
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, sizeof(buf));
    cbor_encode_map(&enc, 3);
    cbor_encode_cstr(&enc, "q");
    cbor_encode_cstr(&enc, NODUS_WITNESS_IPC_Q_MEMBER);
    cbor_encode_cstr(&enc, "t"); cbor_encode_uint(&enc, ask);
    cbor_encode_cstr(&enc, "n"); cbor_encode_uint(&enc, n);
    nodus_tcp_send(conn, buf, cbor_encoder_len(&enc));
}

static void ipc_on_ctl_frame(nodus_witness_ipc_t *ipc, nodus_tcp_conn_t *conn,
                             const uint8_t *payload, size_t len) {
    uint64_t ask = 0;
    nodus_key_t fp;
    if (ipc_parse_name(payload, len, NODUS_WITNESS_IPC_Q_NAME, &ask, &fp)) {
        ipc_answer_name(ipc, conn, ask, &fp);
        return;
    }
    if (ipc_parse_name(payload, len, NODUS_WITNESS_IPC_Q_MEMBER, &ask, &fp)) {
        ipc_answer_member(ipc, conn, ask, &fp);
        return;
    }

    char q[32];
    bool has_pk = false, has_tk = false;
    uint8_t pk[NODUS_PK_BYTES];
    uint8_t tk[NODUS_SESSION_TOKEN_LEN];
    bool has_ip = false;
    char ip[64];

    if (ipc_parse_ctl(payload, len, q, &has_pk, pk, &has_tk, tk,
                      &has_ip, ip) != 0 ||
        (strcmp(q, NODUS_WITNESS_IPC_Q_STATUS) != 0 &&
         strcmp(q, NODUS_WITNESS_IPC_Q_ROLES) != 0) ||
        has_pk || has_tk || has_ip) {
        ipc_refuse(ipc, conn, "control frame is not ipc_status, ipc_roles or ipc_name");
        return;
    }

    if (!strcmp(q,NODUS_WITNESS_IPC_Q_ROLES)) {
        nodus_inter_role_list_t list={0};
        int rc=ipc->h.roles ? ipc->h.roles(ipc->h.ctx,&list) : -1;
        bool ok=rc==1 && list.validator_count<=DNAC_MAX_VALIDATORS &&
                        list.storage_count<=DNA_V2_STORAGE_SET_CAP;
        if (!ok) QGP_LOG_ERROR(LOG_TAG,"%s","ipc_roles database read failed or list exceeds bound");
        uint8_t buf[NODUS_WITNESS_IPC_ROLES_FRAME_MAX];
        size_t n=nodus_inter_roles_encode(q,&list,ok,buf,sizeof(buf));
        if (n) nodus_tcp_send(conn,buf,n);
        return;
    }

    nodus_witness_ipc_status_t st;
    memset(&st, 0, sizeof(st));
    ipc->h.status(ipc->h.ctx, &st);

    uint8_t buf[NODUS_WITNESS_IPC_CTL_FRAME_MAX];
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, sizeof(buf));
    cbor_encode_map(&enc, st.chain_id_v3_valid ? 8 : 7);
    cbor_encode_cstr(&enc, "q");  cbor_encode_cstr(&enc, NODUS_WITNESS_IPC_Q_STATUS);
    cbor_encode_cstr(&enc, "co"); cbor_encode_bool(&enc, st.chain_open);
    cbor_encode_cstr(&enc, "h");  cbor_encode_uint(&enc, st.height);
    cbor_encode_cstr(&enc, "sr"); cbor_encode_bstr(&enc, st.state_root,
                                                   sizeof(st.state_root));
    cbor_encode_cstr(&enc, "ci"); cbor_encode_bstr(&enc, st.chain_id,
                                                   sizeof(st.chain_id));
    cbor_encode_cstr(&enc, "po"); cbor_encode_bool(&enc, st.p2p_opened);
    cbor_encode_cstr(&enc, "lp"); cbor_encode_uint(&enc, st.listen_port);
    if (st.chain_id_v3_valid) {
        cbor_encode_cstr(&enc, "c3"); cbor_encode_bstr(&enc, st.chain_id_v3,
                                                       sizeof(st.chain_id_v3));
    }
    size_t n = cbor_encoder_len(&enc);
    if (n == 0) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "ipc_status answer does not fit its "
                      "buffer");
        return;
    }
    nodus_tcp_send(conn, buf, n);
}

static void ipc_on_accept(nodus_tcp_conn_t *conn, void *ctx) {
    nodus_witness_ipc_t *ipc = (nodus_witness_ipc_t *)ctx;
    ipc_slot_t *s = ipc_slot(ipc, conn);
    if (s) ipc_slot_reset(s);
    if (ipc && conn) {
        /* The serial travels through a pointer-sized field: pin the width so
         * it can never be truncated into a repeat. At the end of the 64-bit
         * space NO serial is issued (0 = no identity: the state proof
         * service refuses such a connection, nodus_witness_state_proof.c);
         * the counter never wraps. */
        _Static_assert(sizeof(uintptr_t) >= sizeof(uint64_t),
                       "conn->user_data must hold a 64-bit serial untruncated");
        if (ipc->next_serial < UINT64_MAX)
            conn->user_data = (void *)(uintptr_t)(++ipc->next_serial);
        else
            conn->user_data = NULL;
    }
}

static void ipc_on_disconnect(nodus_tcp_conn_t *conn, void *ctx) {
    ipc_slot_t *s = ipc_slot((nodus_witness_ipc_t *)ctx, conn);
    if (s) ipc_slot_reset(s);
}

/* Bytes this connection has queued toward core and the kernel has not yet
 * taken (the write buffer's unsent part plus the pending FIFO). */
static size_t ipc_queued_bytes(const nodus_tcp_conn_t *conn) {
    return (conn->wlen - conn->wpos) + conn->pending_bytes;
}

static void ipc_on_frame(nodus_tcp_conn_t *conn, const uint8_t *payload,
                         size_t len, void *ctx) {
    nodus_witness_ipc_t *ipc = (nodus_witness_ipc_t *)ctx;
    ipc_slot_t *s = ipc_slot(ipc, conn);
    if (!s) return;

    /* Bound (NODUS_WITNESS_IPC_REPLY_QUEUE_MAX): core is not reading this
     * connection's replies. Close it rather than dispatch more work that
     * would only grow the queue. Closing is the choice that cannot hold
     * up consensus: it runs here, on this loop, and never waits; the
     * transport has no "stop reading this connection" switch, and leaving
     * frames unread would not shrink the queue either. Core sees the
     * close, forgets the session socket, and its next `dnac_*` dials a
     * new one; what it had forwarded on this one gets no answer (the
     * client times out), as when the witness goes away. */
    if (s->kind != IPC_KIND_NONE &&
        ipc_queued_bytes(conn) >= NODUS_WITNESS_IPC_REPLY_QUEUE_MAX) {
        ipc_refuse(ipc, conn, "its queue to core is over "
                   "NODUS_WITNESS_IPC_REPLY_QUEUE_MAX — core is not "
                   "reading it");
        return;
    }

    switch (s->kind) {
    case IPC_KIND_NONE:
        ipc_on_first_frame(ipc, s, conn, payload, len);
        break;
    case IPC_KIND_SESSION:
    case IPC_KIND_TOOL:
        ipc_on_session_frame(ipc, s, conn, payload, len);
        break;
    case IPC_KIND_CTL:
        ipc_on_ctl_frame(ipc, conn, payload, len);
        break;
    }
}

nodus_witness_ipc_t *nodus_witness_ipc_new_tools(const nodus_witness_ipc_handlers_t *h) {
    if (!h || !h->own_pk) return NULL;
    nodus_witness_ipc_t *ipc = nodus_witness_ipc_new(h);
    if (ipc) ipc->tool_only = true;
    return ipc;
}

nodus_witness_ipc_t *nodus_witness_ipc_new(const nodus_witness_ipc_handlers_t *h) {
    if (!h || !h->dispatch_dnac || !h->cc_collect || !h->status) return NULL;

    nodus_witness_ipc_t *ipc = calloc(1, sizeof(*ipc));
    if (!ipc) return NULL;
    if (nodus_tcp_init(&ipc->tcp, -1) != 0) {
        free(ipc);
        return NULL;
    }
    ipc->h = *h;
    ipc->tcp.on_accept     = ipc_on_accept;
    ipc->tcp.on_frame      = ipc_on_frame;
    ipc->tcp.on_disconnect = ipc_on_disconnect;
    ipc->tcp.cb_ctx        = ipc;
    ipc->tcp.read_budget_frames = NODUS_WITNESS_IPC_READ_BUDGET_FRAMES;
    return ipc;
}

int nodus_witness_ipc_listen_uid(nodus_witness_ipc_t *ipc, const char *path,
                                 uint32_t allowed_uid) {
    if (!ipc || !path) return -1;
    return nodus_tcp_unix_listen(&ipc->tcp, path, allowed_uid);
}

int nodus_witness_ipc_listen(nodus_witness_ipc_t *ipc, const char *path) {
    return nodus_witness_ipc_listen_uid(ipc, path, NODUS_TCP_UNIX_UID_SELF);
}

void nodus_witness_ipc_poll(nodus_witness_ipc_t *ipc, int timeout_ms) {
    if (!ipc) return;
    nodus_tcp_poll(&ipc->tcp, timeout_ms);
}

nodus_tcp_conn_t *nodus_witness_ipc_find_session_conn(
        void *ctx,
        const uint8_t pk[NODUS_PK_BYTES],
        const uint8_t token[NODUS_SESSION_TOKEN_LEN]) {
    nodus_witness_ipc_t *ipc = (nodus_witness_ipc_t *)ctx;
    if (!ipc || !pk || !token) return NULL;
    for (int i = 0; i < NODUS_TCP_MAX_CONNS; i++) {
        const ipc_slot_t *s = &ipc->slots[i];
        nodus_tcp_conn_t *c = ipc->tcp.pool[i];
        if ((s->kind == IPC_KIND_SESSION || s->kind == IPC_KIND_TOOL) &&
            c != NULL && !c->close_pending &&
            memcmp(s->token, token, NODUS_SESSION_TOKEN_LEN) == 0 &&
            memcmp(s->pk, pk, NODUS_PK_BYTES) == 0) {
            return c;
        }
    }
    return NULL;
}

void nodus_witness_ipc_free(nodus_witness_ipc_t *ipc) {
    if (!ipc) return;
    nodus_tcp_close(&ipc->tcp);
    free(ipc);
}
