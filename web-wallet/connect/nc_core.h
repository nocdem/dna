/**
 * @file web-wallet/connect/nc_core.h
 * @brief Nodus Connect thin core — the read/write orchestration (R0-R5) of
 *        docs/plans/2026-09-24-web-connect-design.md rev 5 §1.4, package NC-2.
 *
 * Governing records (docs/plans/decisions/):
 *   2026-09-30-nodus-connect-thin-core.md — one single-threaded core shared
 *     with the wallet; only crypto / codecs / derivations come from the
 *     desktop code, the "which record, when" logic is rewritten here; every
 *     read has THREE outcomes and "could not read" never leads to a write
 *     (S3, S5); profile first publish AND every update EXCLUSIVE, a -2
 *     (NODUS_ERR_KEY_OWNED) = "profile address taken", never retried as an
 *     overwrite; Q1: only words generated in this session may CREATE a
 *     record; Q2 = a: the codecs are compiled verbatim from messenger/codec/.
 *   2026-09-25-web-wallet-nodus-send-transport.md — C->WASM, one thread,
 *     Asyncify, pinned server keys, ML-KEM only when pinned, one op queue.
 *   2026-12-22-new-dht-plan-approval.md (items 2, 3, 4), 2026-12-22-new-dht-
 *     clean-start.md, 2026-12-22-connect-not-on-testnet.md and the approved
 *     plan docs/plans/approved/2026-12-22-new-dht-kademlia.md — since package
 *     P6b every record is a signed record of the new DHT (nodus/src/kad/
 *     kad_record.h): kind OWNED or OPEN, a 64-byte label (table K2, section
 *     7.3), a signed end time, written with nodus_client_dput and read with
 *     nodus_client_dget. Nothing here builds a record a second time: the
 *     bytes, the signature and the three checks of a read are kad_record's.
 *     The old put / get / get_all / batch calls and nodus_value_t are not
 *     used by Connect any more.
 *
 * THIS IS A LIBRARY. It owns no session and no global state: every call
 * takes an nc_ctx_t the caller fills (the tier-2 client, the identity keys,
 * the cancel flag). web-wallet/connect/nc_wasm.c is the browser entry; it is
 * linked into the wallet's shared module and takes that module's session
 * (one session per identity, design §1.1; package NC-4b — see "Host" at the
 * end of this header).
 *
 * WHAT IS COMPILED VERBATIM (no copy of any wire format lives here):
 *   messenger/codec/ (all units) contact request codec + verify + signing
 *                                preimage, offline blob, outbox key, ACK key
 *                                + ACK value, 2-recipient Seal, KEM-wrap,
 *                                salt-packet build + parse helpers,
 *                                contact-list JSON + CLST blob
 *   messenger/dna_api.c          Seal encode/decode, authorship check
 *   messenger/dht/client/dna_profile.c  Anchor (profile) JSON codec
 *   nodus value / client / tier-2, shared/crypto
 * No byte layout is reproduced here: the four sequences NC-1 left inline in
 * the app's I/O functions (ACK value, contact-request signing preimage,
 * salt packet build, CLST blob build/parse) were moved into
 * messenger/codec/ by NC-1b, and the app calls the same functions.
 */

#ifndef NC_CORE_H
#define NC_CORE_H

#include "nodus/nodus.h"
#include "kad/kad_record.h"
#include "kad/kad_client_wire.h"
#include "crypto/sign/qgp_dilithium.h"
#include "crypto/enc/qgp_mlkem.h"
#include "dht/client/dna_profile.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NC_FP_HEX_LEN     128
#define NC_SALT_LEN       32

/* The literal the frozen app sends as the message of a reciprocal request
 * and auto-approves on (messenger/src/api/engine/dna_engine_contacts.c
 * CONTACT_ACCEPTED_MSG, :27; approve path :690-751, the send :743-751;
 * auto-approve :555-581). */
#define NC_CONTACT_ACCEPTED_MSG "Contact request accepted"

/* ── Identity (design §1.5) ─────────────────────────────────────────── */

typedef struct {
    nodus_identity_t id;                          /* ML-DSA-87 = messaging
                                                   * identity = session key */
    char     fp[NC_FP_HEX_LEN + 1];               /* SHA3-512(pk), hex     */
    uint8_t  mlkem_pk[QGP_MLKEM1024_PUBLICKEYBYTES];
    uint8_t  mlkem_sk[QGP_MLKEM1024_SECRETKEYBYTES];
} nc_keys_t;

/**
 * 24 (or 12..24) BIP39 words -> the keys Nodus Connect uses, byte for byte
 * the same as the frozen app derives them: qgp_derive_seeds_with_master(words,
 * "") (passphrase "" as messenger/messenger/init.c:122 and
 * cli_commands.c:382), then nodus_identity_from_seed(signing seed)
 * (init.c:120-134 -> nodus_identity.c:195), qgp_derive_mlkem1024_coins(master)
 * + qgp_mlkem1024_keypair_derand (keygen.c:288-289). The round-3 Kyber1024
 * key of the app (from the encryption seed) is not derived: Nodus Connect has
 * no round-3 path (decision 2026-12-31-connect-mlkem-only.md). Every
 * intermediate seed is wiped. 0 / -1.
 */
int  nc_keys_from_words(const char *words, nc_keys_t *out);
void nc_keys_wipe(nc_keys_t *k);

/* ── Context ───────────────────────────────────────────────────────── */

/* The highest sequence number this library signed per record key, kept by
 * the caller so that two writes of one record in the same second get two
 * numbers (plan 4.10, PROPOSAL: "sign with the greater of the clock and that
 * record's number plus one"; section 16, N7). The library owns no global
 * state, so the table lives in the caller. A small ring: only writes of the
 * same second can tie. */
#define NC_SEQMEM_SLOTS 64
typedef struct {
    nodus_key_t key[NC_SEQMEM_SLOTS];
    uint64_t    seq[NC_SEQMEM_SLOTS];
    size_t      used;
    size_t      next;
} nc_seqmem_t;

typedef struct {
    nodus_client_t     *client;     /* READY tier-2 session (caller owns)   */
    const nc_keys_t    *keys;
    /* true: an EMPTY read may create the FIRST record of a gated kind
     * (profile, contact list, salt agreement) in this call. Q1 (thin-core
     * decision, 2026-09-30) set it only for words the session generated;
     * since web 0.1.88 (W-04, Q1 addendum 2026-10-09) the browser entry
     * sets it per call (nc_wasm.c first_begin) from the page's device
     * memory, because a strict EMPTY now means a replica answered. */
    bool                fresh;
    /* true: this identity has a chain name (the page looked it up: its three
     * outcomes stay in the page, src/connect/ui/messages.js chainNameOf). Only
     * then may the own profile and contact list be signed with "no end"
     * (R11, plan 7.3); without it they end 30 days minus 1 hour from now. */
    bool                named;
    /* A replacement never ends before the version it replaces (plan 4.7,
     * "Which version wins"): the own profile and contact list read in the
     * same call carry the end they were signed with; one that has "no end"
     * is not replaced by a call without a name (NC_PROFILE_WAIT /
     * NC_LIST_WAIT), and a replacement never ends before the one it replaces. */
    /* The highest sequence number of the own profile this device has seen or
     * signed (plan 4.10, item 2). A fetched own profile with a lower number
     * is neither shown nor used as the base of a change: UNREADABLE(STALE_COPY).
     * 0 = nothing remembered. */
    uint64_t            profile_floor;
    /* Renewal of the own contact list (plan 7.3, L10): the page sets it when
     * the list it read has less than 10 days left; nc_contactlist_add then
     * stores the union again even when it holds nothing new. */
    bool                renew_list;
    /* The own list is stored again whatever it holds and whenever it ends: a
     * first list that two other nodes did not find is stored once more through
     * the next main session before it is read back (wallet node list plan 6.8). */
    bool                store_again;
    /* Optional, see nc_seqmem_t; NULL = the clock and the base record only. */
    nc_seqmem_t        *seqmem;
    /* Checked before every network call; set by the caller's cancel/lock
     * (a synchronous export). A set flag makes the call return NC_ERR_CANCELLED
     * without touching the network. The browser entry points it at the
     * wallet's cancel flag while Messages is open and, from nc_lock on, at a
     * flag that is always set (nc_wasm.c nc_lock): either stop reaches a
     * suspended gated write before its PUT. */
    volatile const int *cancel;
    /* The time, unix seconds, of this call — the library reads no clock
     * (Kurultay #17 item 5, docs/plans/decisions/2026-10-12-kurultay-17-
     * summary.md): every signed timestamp it writes (a contact request, a
     * profile, a contact list) and every PUT's seq come from here, so a test
     * or a native caller can pin them. The browser entry sets it from the
     * page's clock at the start of every export (nc_wasm.c nc_begin). 0 is
     * refused (NC_ERR_ARG) wherever a time is written: never a 0 stamp. */
    uint64_t            now;
    /* nc_memory_failures() at the start of this call (nc_memory.h). nc_put
     * stores nothing when it has grown since: what was built meanwhile may be
     * short. 0 where no failure is reported. */
    unsigned long       mem_failures;
} nc_ctx_t;

/* Library return codes (negative) — distinct from the node's NODUS_ERR_*. */
#define NC_OK              0
#define NC_ERR_ARG        -1   /* bad input                                  */
#define NC_ERR_CANCELLED  -2   /* the cancel flag was set                    */
#define NC_ERR_INTERNAL   -3   /* allocation / crypto primitive failure       */

/* ── R0: the read primitive (design §1.4 R0, §2.1, §6.4 F1/F5) ──────── */

typedef enum {
    NC_FOUND      = 0,   /* a record that passed the three checks of 4.7      */
    NC_EMPTY      = 1,   /* at least 5 of the 8 holders answered "nothing" —
     * NOT proof of absence (4.7, "What FOUND and EMPTY do not prove")        */
    NC_UNREADABLE = 2    /* anything else: never leads to a write              */
} nc_outcome_t;

typedef enum {
    NC_WHY_NONE = 0,
    NC_WHY_CANCELLED,     /* the cancel flag was set before the request       */
    NC_WHY_NOT_CONNECTED, /* the client is not READY (-1 before any request)  */
    NC_WHY_TIMEOUT,       /* NODUS_ERR_TIMEOUT                                 */
    NC_WHY_NODE_ERROR,    /* an error reply (node_rc holds the code)           */
    NC_WHY_UNDECODABLE,   /* the answer did not decode, or a record in it was
                           * not authentic / not the one asked for (the
                           * client library says only "could not")            */
    NC_WHY_BAD_RECORD,    /* the record checked but its content did not
                           * (record decode / record signature / binding)     */
    NC_WHY_TOO_LARGE,     /* an OPEN key still had pages left after
                           * NC_READ_MAX_PAGES: the read was cut short, never
                           * "absent" (9.3a)                                  */
    NC_WHY_UNAVAILABLE,   /* the node could not look: fewer than 5 holders
                           * gave a usable answer (UNAVAILABLE)               */
    NC_WHY_BUSY,          /* UNAVAILABLE with the reason busy                  */
    NC_WHY_LOOKUP_CUT,    /* UNAVAILABLE with the reason lookup cut            */
    NC_WHY_EXPIRED_HERE,  /* every record of the answer had expired by THIS
                           * device's clock: neither EMPTY nor "absent"        */
    NC_WHY_STALE_COPY,    /* the own profile came back with a sequence number
                           * lower than the one this device has seen (4.10)   */
    NC_WHY_LOCAL          /* this device ran out of memory while checking the
                           * content: says nothing about the record            */
} nc_why_t;

const char *nc_why_str(nc_why_t why);
const char *nc_outcome_str(nc_outcome_t o);

/* ── Records of the new DHT (plan 4.7, 7.1 to 7.3) ──────────────────── */

/**
 * One record as the callers see it: who wrote it, its two numbers and its
 * body. A row in an nc_read_t is one allocation (this struct, then the body;
 * `data` points just behind it) and is freed with nc_row_free. A row handed
 * to a page callback (nc_read_open) is BORROWED: it is valid inside the
 * callback only.
 */
typedef struct {
    nodus_key_t    owner_fp;    /* the writer's fingerprint                  */
    uint64_t       seq;         /* the record's sequence number              */
    uint64_t       end;         /* signed end time, 0 = no end               */
    const uint8_t *data;
    size_t         data_len;
} nc_row_t;

void nc_row_free(nc_row_t *row);

/**
 * Where a record lives: its kind and its 64-byte label (table K2). `who`:
 * OWNED, the owner (it enters the key; required); OPEN, the one writer a read
 * is limited to ("only this writer"; optional, not in the key).
 */
typedef struct {
    uint8_t     kind;                      /* KAD_KIND_OWNED / _OPEN          */
    uint8_t     label[KAD_LABEL_BYTES];
    nodus_key_t who;
    bool        has_who;
} nc_addr_t;

/** The key of an address (kad_key_derive). 0, or -1 (OWNED without an owner,
 *  unknown kind). */
int nc_addr_key(const nc_addr_t *a, nodus_key_t *key_out);

/* The labels of table K2 (plan 7.3, with its Errata). Each fills `a` and
 * returns 0, or -1 for an argument that does not parse (a fingerprint is 128
 * lowercase hex characters). A label is SHA3-512 of the string shown; the
 * kind and the owner enter the key, not the label (C1). */
/** Profile: OWNED by `fp`, label SHA3-512("profile"). */
int nc_addr_profile(const char *fp, nc_addr_t *a);
/** Contact list: OWNED by `fp`, label SHA3-512("contactlist"). */
int nc_addr_contactlist(const char *fp, nc_addr_t *a);
/** Contact request box of `recipient_fp`: OPEN, label
 *  SHA3-512("<recipient fp>:requests"); `writer_fp` (nullable) limits a read
 *  to that writer's entry. */
int nc_addr_requests(const char *recipient_fp, const char *writer_fp,
                     nc_addr_t *a);
/** Salt agreement of a pair: OPEN, label SHA3-512("<smaller fp>:<greater
 *  fp>:salt_agreement"), the two fingerprints ordered as strings;
 *  `writer_fp` (nullable) as above. */
int nc_addr_salt(const char *fp_a, const char *fp_b, const char *writer_fp,
                 nc_addr_t *a);
/** Direct-message outbox: OWNED by `sender_fp`, label SHA3-512("outbox:
 *  <recipient fp>:<day>:<salt as 64 lowercase hex>"). */
int nc_addr_outbox(const char *sender_fp, const char *recipient_fp,
                   uint64_t day, const uint8_t salt[NC_SALT_LEN],
                   nc_addr_t *a);
/** Acknowledgement: OWNED by `recipient_fp`, label SHA3-512("ack:<sender
 *  fp>:<salt as 64 lowercase hex>"). */
int nc_addr_ack(const char *recipient_fp, const char *sender_fp,
                const uint8_t salt[NC_SALT_LEN], nc_addr_t *a);
/** Group head, key packet or record: OWNED by `owner`, the label is the 64
 *  bytes nc_group_addr returned, unchanged. */
int nc_addr_group_owned(const uint8_t label[KAD_LABEL_BYTES],
                        const nodus_key_t *owner, nc_addr_t *a);
/** Group bucket of a day: OPEN, the label is the 64 bytes nc_group_addr
 *  returned for the outbox purpose; `writer` (nullable) limits a read. */
int nc_addr_group_bucket(const uint8_t label[KAD_LABEL_BYTES],
                         const nodus_key_t *writer, nc_addr_t *a);

/** What a record signed by Connect lasts (plan 7.3, L8, L9): 30 days minus 1
 *  hour for what Connect signs at the limit (profile and contact list of an
 *  identity without a chain name, salt agreement, acknowledgement), 7 days
 *  for the contact request box, the outbox and the group bucket. */
#define NC_LIFE_LIMIT_SEC  (KAD_LIFE_MAX_SEC - 3600u)
#define NC_LIFE_WEEK_SEC   (7u * 24u * 3600u)

typedef struct {
    nc_outcome_t   outcome;
    nc_why_t       why;
    int            node_rc;     /* the client's return code, kept for logs   */
    nc_row_t      *value;       /* FOUND only; freed by nc_read_clear        */
    uint8_t        usable;      /* the node's counts of the answer ("ok",    */
    uint8_t        asked;       /* "n"); 0 when there was none               */
} nc_read_t;

void nc_read_clear(nc_read_t *r);

/**
 * Classify the answer to ONE get. PURE: a function of (rc, the library's
 * result) only — no clock, no I/O. `rc` is what nodus_client_dget returned
 * for the call this get was part of; `r` the result of this get (it is read,
 * not freed). The best record by the selection rule becomes out->value.
 *   FOUND with a record that passed the three checks        -> FOUND
 *   FOUND with no record (all expired by this clock)         -> UNREADABLE
 *                                                              (EXPIRED_HERE)
 *   EMPTY                                                    -> EMPTY
 *   UNAVAILABLE                                              -> UNREADABLE
 *                               (BUSY / LOOKUP_CUT / UNAVAILABLE by "rs")
 *   COULD NOT                                                -> UNREADABLE
 *                               (TIMEOUT, NOT_CONNECTED, NODE_ERROR from rc /
 *                               the node's error frame, else UNDECODABLE)
 * Everything but EMPTY and FOUND never opens a write.
 */
void nc_classify_get(int rc, const nodus_dget_result_t *r, nc_read_t *out);

/**
 * One record at `a`: one dget. OWNED: the owner's record (the key is bound to
 * the owner, so nobody else's can come back). OPEN: the entry of `a->who`
 * only (has_who required); an OPEN key read as a whole is nc_read_open.
 */
void nc_read_one(const nc_ctx_t *ctx, const nc_addr_t *a, nc_read_t *out);

/* Keys one nc_read_owner_many call reads at most: the gets of one frame (L18). */
#define NC_READ_MANY_MAX  KAD_CW_MAX_GETS

/**
 * nc_read_one(ctx, &addrs[i], &outs[i]) for i < n (n <= NC_READ_MANY_MAX) in
 * ONE dget frame. outs[i] is what nc_read_one would return for that address;
 * free each with nc_read_clear.
 * @return NC_OK, or NC_ERR_ARG (NULL arrays, n == 0, n > NC_READ_MANY_MAX)
 *         with nothing read.
 */
int nc_read_owner_many(const nc_ctx_t *ctx, const nc_addr_t *addrs, size_t n,
                       nc_read_t *outs);

/* Pages ONE nc_read_open call reads at most: the size of one step, not the
 * size of a key. A group's day bucket can hold one entry of up to 1 MiB for
 * each of 64 members (nc_group.h): 64 MiB, 32 pages of 2 MiB; the bound is 64
 * pages (128 MiB) so such a bucket is read to its end in one call. A key can
 * hold more than that, because anybody who knows the label of an OPEN key
 * can write an entry under it (the contact request box of any identity, the
 * day bucket for a holder of the group's secret). A key is therefore read in
 * steps: after the bound the call ends UNREADABLE(TOO_LARGE), never "absent",
 * and names the writer to continue after (nc_open_t.next); the caller's next
 * check starts there, so no entry stays behind a page it never reaches (9.3a,
 * "continues such a read from the returned cursor"). Memory is one page at a
 * time. */
#define NC_READ_MAX_PAGES 64

/** One page of an OPEN read: `n` rows in writer order, strictly increasing,
 *  borrowed for the call. Return 0 to read on, anything else to stop (the
 *  read ends UNREADABLE(CANCELLED) with `stopped` set; no later page is
 *  asked). */
typedef int (*nc_page_fn)(void *user, const nc_row_t *rows, size_t n);

typedef struct {
    nc_outcome_t outcome;   /* FOUND: >= 1 row was handed to the callback and
                             * the last page said "no more"; EMPTY: the first
                             * answer was EMPTY; UNREADABLE: any page could
                             * not be read — the read was cut short, and what
                             * the callback got so far is NOT the whole key  */
    nc_why_t     why;
    int          node_rc;
    size_t       pages;     /* pages that were read                         */
    size_t       rows;      /* rows handed to the callback                  */
    size_t       expired;   /* rows left out: expired by this clock         */
    bool         stopped;   /* the callback asked to stop                   */
    bool         more;      /* the END OF THE KEY WAS NOT REACHED: after the
                             * page bound, a page that could not be read, a
                             * cancel or a stop. false = the end was reached
                             * (FOUND, EMPTY, or an end with every row
                             * expired here)                                */
    bool         has_next;  /* `next` is set (more only)                    */
    nodus_key_t  next;      /* the writer the next call continues AFTER: the
                             * last writer of the last page this call handed
                             * to the callback whole (a page the callback
                             * stopped on is not one), or the writer the call
                             * was given when it completed no page.
                             * has_next false with more set: no page was
                             * read and none was given — continue from the
                             * beginning                                    */
} nc_open_t;

/**
 * Read an OPEN key: one dget per page, each continued from the cursor the
 * node returned ("more", "next"), until "more" is false (9.3a), at most
 * NC_READ_MAX_PAGES pages. Every returned record passed the three checks
 * (kad_record_check_read through the client library). A page that cannot be
 * read ends the read UNREADABLE; a read that was cut short is never EMPTY.
 * `a->who` limits the read to one writer (then one page at most). The cancel
 * flag is checked before every page.
 *
 * `after`: the writer to continue after (NULL = from the beginning). A call
 * that continues reads the entries of writers sorting after `after`; an EMPTY
 * FIRST ANSWER of such a call therefore means "nothing after `after`", the
 * end of the key, NOT an empty key (out->outcome is EMPTY, out->more false).
 * out->more / has_next / next tell whether the end was reached and, when it
 * was not, where the next call goes on (nc_open_t); a page that was handed
 * to the callback is never read again by that continuation.
 */
void nc_read_open(const nc_ctx_t *ctx, const nc_addr_t *a, nc_page_fn fn,
                  void *user, const nodus_key_t *after, nc_open_t *out);

/** The result of one store (M5). The zero value is COULD NOT. */
typedef struct {
    nodus_dput_outcome_t outcome;   /* STORED / STALE / NOT_STORED / REFUSED;
                                     * COULD_NOT when rc != 0                 */
    int      rc;            /* nodus_client_dput's return: 0 = an answer;
                             * else a node error code, NODUS_ERR_TIMEOUT, -1
                             * (nothing sent) or NC_ERR_*                     */
    uint8_t  stored_by;     /* nodes that answered STORED ("ack")            */
    uint8_t  asked;         /* nodes asked ("n")                              */
    uint8_t  reason;        /* KAD_REASON_*, NOT STORED and REFUSED           */
    uint64_t seq;           /* the sequence number that was signed            */
    uint64_t end;           /* the end time that was signed, 0 = no end       */
    bool     retried;       /* a STALE was answered by one read and one more
                             * signed record (4.10, PROPOSAL)                 */
} nc_put_t;

/**
 * One signed store of `body` under the own identity at `a` (OWNED: the owner
 * must be this identity; OPEN: its own entry). The sequence number is the
 * greater of ctx->now, `base_seq` + 1 when `base_seq` is not 0 (the sequence
 * number of the checked record this change was made on), and the highest
 * number this library signed for the key + 1 (ctx->seqmem). `end` is signed
 * as given. No STALE handling: that is nc_put_blind's, or the caller's when
 * it must apply its change to the newer version. Returns res->rc;
 * NC_ERR_INTERNAL, with nothing sent, when memory was lost since the call
 * began (ctx->mem_failures): `body` may then be short.
 */
int nc_put(const nc_ctx_t *ctx, const nc_addr_t *a, const uint8_t *body,
           size_t body_len, uint64_t end, uint64_t base_seq, nc_put_t *res);

/**
 * nc_put for a body that does not depend on what the key holds (outbox,
 * acknowledgement, salt agreement, request, group record): on STALE it reads
 * the own record at `a` once, and when that read is FOUND it signs the same
 * body again with `base_seq` = that record's number (the number in the STALE
 * answer is never used) and an end no earlier than that record's. At most one
 * retry. NOT for a body made from what the key holds (profile, contact list,
 * group day bucket): those read again and apply their change to the newer
 * version. Returns res->rc.
 */
int nc_put_blind(const nc_ctx_t *ctx, const nc_addr_t *a, const uint8_t *body,
                 size_t body_len, uint64_t end, nc_put_t *res);

/**
 * Withdraw the own entry at an OPEN `a`: an empty body signed with the same
 * end time as the record it withdraws (4.7, "Which version wins"), numbered
 * above it. The record is read first, in this call. res->rc is 0 and
 * `*nothing` is set when there was nothing to withdraw (EMPTY); an
 * UNREADABLE read writes nothing and returns NC_ERR_UNREADABLE. Returns
 * res->rc.
 */
#define NC_ERR_UNREADABLE  -4   /* the read a write is based on could not be made */
int nc_withdraw(const nc_ctx_t *ctx, const nc_addr_t *a, bool *nothing,
                nc_put_t *res);

/** 128 lowercase hex -> nodus_key_t. 0 / -1. */
int nc_fp_parse(const char *hex, nodus_key_t *out);

/* ── Peer keys (from a verified profile) ───────────────────────────── */

typedef struct {
    char    fp[NC_FP_HEX_LEN + 1];
    uint8_t dsa_pk[QGP_DSA87_PUBLICKEYBYTES];
    uint8_t mlkem_pk[QGP_MLKEM1024_PUBLICKEYBYTES];
    bool    has_mlkem;
} nc_peer_t;

/* The verified profiles a session holds in memory: 64 people. One more pushes
 * out the oldest place (round robin); a person pushed out is not found, and a
 * call that needs the keys reads the profile again (nc_request_send,
 * nc_request_accept). All zero is an empty memory. */
#define NC_PEERS_MAX 64
typedef struct {
    nc_peer_t p[NC_PEERS_MAX];
    int       n;                       /* places in use                       */
    int       next;                    /* the place the next new person takes
                                        * once all are in use                 */
} nc_peers_t;

/** The held person `fp`, or NULL. Valid until the next store. */
const nc_peer_t *nc_peers_find(const nc_peers_t *m, const char *fp);
/** Keeps `p`; a person already held is replaced in place. */
void nc_peers_store(nc_peers_t *m, const nc_peer_t *p);

/* ── R1: profile (Anchor record "<fp>:profile") ────────────────────── */

/**
 * Read and verify a profile (own AND peer): one dget of the OWNED record
 * (nc_addr_profile) — the key is bound to the owner, so no other writer's
 * record can answer for it (4.7). The body then passes the record checks
 * (keyserver_lookup.c:95-150): dna_identity_from_json, ML-DSA-87 signature
 * over dna_identity_to_json_unsigned, and SHA3-512(dilithium_pubkey) == fp.
 * A record that passes R0 but fails a record check is UNREADABLE(BAD_RECORD).
 * For the OWN profile (fp == ctx->keys->fp) a record whose sequence number is
 * below ctx->profile_floor is UNREADABLE(STALE_COPY): not shown, not a base
 * (4.10, item 2). On FOUND *identity_out is the decoded record
 * (dna_identity_free), `peer_out` (nullable) is filled, and raw->value
 * carries the record's sequence number and end time.
 */
void nc_profile_read(const nc_ctx_t *ctx, const char *fp, nc_read_t *raw,
                     dna_unified_identity_t **identity_out,
                     nc_peer_t *peer_out);

/**
 * The record checks of nc_profile_read alone, on bytes already in hand
 * (the value of a profile row, e.g. one the page kept from an earlier
 * FOUND read — the app's profile cache, profile_cache.h:40): decode,
 * ML-DSA-87 signature, SHA3-512(dilithium_pubkey) == fp. 0 = passed
 * (*identity_out set when non-NULL, `peer_out` filled when non-NULL),
 * -1 = refused, NC_ERR_INTERNAL = out of memory on this device, which says
 * nothing about the record. Nothing is set on either. No network.
 */
int nc_profile_check(const char *fp, const uint8_t *data, size_t len,
                     dna_unified_identity_t **identity_out,
                     nc_peer_t *peer_out);

typedef enum {
    NC_PROFILE_PUBLISHED = 0,  /* STORED: at least one node holds it           */
    NC_PROFILE_WAIT      = 1,  /* read EMPTY for a restored identity, or
                                * UNREADABLE, or the remembered end is "no
                                * end" and this call has no name: nothing
                                * written, retry later                         */
    NC_PROFILE_FAILED    = 2,  /* the store itself did not end STORED (NOT
                                * STORED, REFUSED, STALE twice, no answer):
                                * res->put says which — the next attempt
                                * re-reads first                               */
    NC_PROFILE_BAD_PATCH = 3   /* the edit was refused before any I/O         */
} nc_profile_status_t;

typedef struct {
    nc_profile_status_t status;
    nc_read_t           read;         /* the read that decided (value freed) */
    nc_put_t            put;          /* the store, if one was made          */
    bool                created;      /* first publish (Q1 path)             */
    uint32_t            version;      /* record version written              */
    uint64_t            read_seq;     /* sequence number of the record read
                                       * (FOUND), else 0                     */
} nc_profile_result_t;

/**
 * Update (or, under Q1, create) the own profile.
 * `patch_json`: a JSON object with any of: "bio", "location", "website",
 * "avatar_base64", "wallets": {backbone, eth, sol, trx, bsc},
 * "socials": {telegram, x, github, facebook, instagram, linkedin, google}.
 * Only the keys present change; every other field of the record read in the
 * SAME call (never a cached copy) is kept, including registered_name,
 * name_* fields, wallets.alvin and display_name (design §1.4 R1: the native
 * update wipes alvin, messenger/BUGS.md:36 — not carried).
 *   FOUND -> copy, apply patch, attach own mlkem_pubkey (outside the signed
 *            part, keyserver_profiles.c:121-124), timestamp, version++, sign
 *            dna_identity_to_json_unsigned, store the JSON as the body of the
 *            OWNED record: end = "no end" with ctx->named, else 30 days minus
 *            1 hour (NC_LIFE_LIMIT_SEC); sequence number = the greater of the
 *            clock and the read record's number + 1.
 *   STALE -> the whole flow once more: read again, check, apply the change
 *            to that version, sign above it (4.10, PROPOSAL).
 *   EMPTY and ctx->fresh -> the first-time record of keyserver_profiles.c
 *            :43-75 without a name, then as above (created = true).
 *   EMPTY and !fresh, or UNREADABLE -> NC_PROFILE_WAIT, nothing written.
 */
int nc_profile_publish(const nc_ctx_t *ctx, const char *patch_json,
                       nc_profile_result_t *res);

/* ── R2: contact requests ("<fp>:requests") ────────────────────────── */

/* The body of an entry in a request box (plan 5.2, 5.3): HPKE (nc_hpke.h) of
 * a constant 329-byte plaintext, 1,929 bytes in all.
 *   0    16    tag "NDS.CREQ.v3"
 *   16   1568  enc: the ML-KEM-1024 ciphertext
 *   1584 329   encrypted plaintext
 *   1913 16    GCM tag
 * info = tag || sender_fp || recipient_fp (the 64 raw bytes of each), 144
 * bytes; sender_fp is the checked writer of the record, never read from the
 * body. The plaintext:
 *   0    1     kind: 0x01 request, 0x02 acceptance, nothing else
 *   1    8     time, Unix seconds, big-endian, not 0
 *   9    32    salt, not all zero (request: the offered salt; acceptance:
 *              the salt the pair will use)
 *   41   32    answered salt: kind 1 all zero; kind 2 the salt offered in
 *              the request that is answered, not all zero
 *   73   1     note length n, 0..255; kind 2: 0
 *   74   255   note: bytes 0..n-1 valid UTF-8 without a zero byte, every
 *              byte from n on is 0 */
#define NC_REQ_KIND_REQUEST   0x01
#define NC_REQ_KIND_ACCEPT    0x02
#define NC_REQ_BODY_LEN       1929
#define NC_REQ_PLAIN_LEN      329
#define NC_NOTE_MAX           255
/* The old format's lengths (version 1 without salt, version 2 with salt),
 * first bytes "DNAR" (plan 5.5). */
#define NC_REQ_OLD_LEN_V1     7691
#define NC_REQ_OLD_LEN_V2     7723

/**
 * Build one request body (kind NC_REQ_KIND_REQUEST: `answers` NULL) or
 * acceptance body (NC_REQ_KIND_ACCEPT: `note` NULL, `answers` = the salt
 * of the request answered) from the own keys to `recipient_fp`, sealed to
 * `recipient_mlkem_pk`. `note` is a C string: valid UTF-8, at most 255 bytes
 * (NULL = empty). `now` is the caller's clock, 0 -> NC_ERR_ARG. The salt (and
 * the answered salt) must not be all zero. *out is malloc'd, 1,929 bytes.
 * NC_OK, NC_ERR_ARG or NC_ERR_INTERNAL.
 */
int nc_request_build(const nc_keys_t *keys, const char *recipient_fp,
                     const uint8_t recipient_mlkem_pk[QGP_MLKEM1024_PUBLICKEYBYTES],
                     uint8_t kind, const char *note, const uint8_t salt[NC_SALT_LEN],
                     const uint8_t *answers, uint64_t now,
                     uint8_t **out, size_t *out_len);

#ifdef NC_HPKE_TEST
/* Test builds only: seal a plaintext of the caller's (it may break a rule of
 * 5.3) with the real framing, tag and info. 0 / -1. */
int nc_request_test_seal_plain(const nc_keys_t *keys, const char *recipient_fp,
                               const uint8_t recipient_mlkem_pk[QGP_MLKEM1024_PUBLICKEYBYTES],
                               const uint8_t plain[NC_REQ_PLAIN_LEN], uint8_t **out);
#endif

/* The return of every write below (request, accept, cancel, outbox,
 * acknowledgement, salt, group): NC_OK when the store ended STORED (for a
 * withdrawal also when there was nothing to withdraw); NC_ERR_NOT_STORED when
 * the node answered but not STORED (NOT STORED, REFUSED, STALE after its one
 * retry); else the client's return (a node error code, NODUS_ERR_TIMEOUT, -1
 * nothing sent) or NC_ERR_*. `put` (nullable) always says what happened.
 * The three request calls below return NC_OK for every decided status and
 * say what happened in nc_req_result_t. */
#define NC_ERR_NOT_STORED  -5

/* nc_outbox_build / nc_outbox_publish: the person has no usable ML-KEM-1024
 * key in the verified profile held for them. Nothing is built or sent;
 * Nodus Connect has no round-3 Kyber path (decision
 * 2026-12-31-connect-mlkem-only.md). */
#define NC_ERR_NO_KEY      -6

/* What a request call did (plan 4.2, 4.4). */
typedef enum {
    NC_REQ_SENT = 0,       /* the store ended STORED (a withdrawal: done or nothing to do) */
    NC_REQ_NO_KEY,         /* no usable ML-KEM key for the person; nothing written          */
    NC_REQ_BUSY,           /* the network is busy (key read or store); nothing is known to be stored */
    NC_REQ_UNREADABLE,     /* the key (or the box) could not be read; nothing written       */
    NC_REQ_CLOCK,          /* refused: the end time is too far ahead (clock of this device)  */
    NC_REQ_NOT_SENT,       /* nothing left this device                                       */
    NC_REQ_NOT_CONFIRMED   /* the network did not confirm; it may or may not have arrived   */
} nc_req_status_t;

const char *nc_req_status_str(nc_req_status_t s);   /* "sent", "no_key", ... */

typedef struct {
    nc_req_status_t status;
    bool            looked_up;   /* the profile was read in this call (the key was not held) */
    nc_outcome_t    key_outcome; /* that read: FOUND / EMPTY / UNREADABLE (looked_up only)  */
    nc_why_t        key_why;     /* ... and why, when UNREADABLE                            */
    bool            peer_valid;  /* `peer` holds a verified profile read in this call       */
    nc_peer_t       peer;        /* the caller may keep it for the next call                */
    bool            nothing;     /* a withdrawal found nothing to withdraw                  */
    bool            store_tried; /* a write was attempted: busy then means "uncertain", not "nothing sent" */
    nc_put_t        put;         /* the store, if one was made                              */
} nc_req_result_t;

/**
 * The recipient's ML-KEM key: a held peer with a key is enough (it is derived
 * from the person's words and verified when it was read); otherwise the
 * profile is read once, in this call (plan 4.2 step 2, table). Fills
 * res->status NC_REQ_NO_KEY / NC_REQ_BUSY / NC_REQ_UNREADABLE and the read
 * fields when no key results; returns true when `*pk_out` points at a key.
 */
bool nc_request_key(const nc_ctx_t *ctx, const char *fp, const nc_peer_t *held_or_null,
                    nc_req_result_t *res, const uint8_t **pk_out);

/** SEND (plan 4.2): validate, find the recipient's key, build, store into the
 *  OPEN request box of `recipient_fp` (the entry ends 7 days from now).
 *  NC_ERR_ARG for bad input (fingerprint, note, salt): nothing read, nothing
 *  written. */
int nc_request_send(const nc_ctx_t *ctx, const char *recipient_fp, const char *note,
                    const uint8_t salt[NC_SALT_LEN], const nc_peer_t *held_or_null,
                    nc_req_result_t *res);

/** ACCEPT (plan 4.4): the acceptance for the request of `requester_fp`:
 *  `salt` is the salt the pair will use, `answers` the salt the request
 *  offered. Both mandatory and not all zero. */
int nc_request_accept(const nc_ctx_t *ctx, const char *requester_fp,
                      const uint8_t salt[NC_SALT_LEN], const uint8_t answers[NC_SALT_LEN],
                      const nc_peer_t *held_or_null, nc_req_result_t *res);

/** WITHDRAW the own request in `recipient_fp`'s box: an empty body with the
 *  same end time as the entry it withdraws (plan 4.6); the entry is read
 *  first. Nothing there (EMPTY) is success with res->nothing; an unreadable
 *  box writes nothing (status NC_REQ_UNREADABLE). */
int nc_request_cancel(const nc_ctx_t *ctx, const char *recipient_fp, nc_req_result_t *res);

typedef struct {
    nc_read_t read;          /* the read of the own entry in that box            */
    bool      present;       /* an entry with a body is there                    */
    bool      old_format;    /* ... and it has the old format (plan 4.7)         */
} nc_req_own_t;

/** The own entry in `recipient_fp`'s box, one read (the read a withdrawal
 *  makes): whether it has the old format. Clear with nc_req_own_clear. */
int nc_request_own_read(const nc_ctx_t *ctx, const char *recipient_fp, nc_req_own_t *out);
void nc_req_own_clear(nc_req_own_t *o);

typedef struct {
    char     sender_fp[NC_FP_HEX_LEN + 1];   /* the record's checked writer      */
    char     sender_name[64];   /* always empty: the web sends no name (G9)       */
    char     message[256];      /* the note; NC_CONTACT_ACCEPTED_MSG for kind 2   */
    uint64_t timestamp;
    uint64_t expiry;            /* the record's end time                          */
    bool     has_salt;          /* always true for an opened body                 */
    uint8_t  salt[NC_SALT_LEN];
    bool     has_answers;       /* kind 2                                         */
    uint8_t  answers[NC_SALT_LEN];
    bool     is_acceptance;     /* kind 2. An acceptance completes a pending
                                 * request only when `answers` equals the salt
                                 * saved with it (plan 4.4, rule 1)              */
} nc_request_t;

/* How one box entry reads (plan 4.3, 5.4). */
typedef enum {
    NC_REQ_OPEN_OK = 0,
    NC_REQ_OPEN_WITHDRAWN,   /* empty body                                       */
    NC_REQ_OPEN_OLD,         /* old format: counted, never opened                */
    NC_REQ_OPEN_REFUSED,     /* wrong length or tag, or the integrity check failed */
    NC_REQ_OPEN_BAD_RULE,    /* it opened; a rule of 5.3 is broken               */
    NC_REQ_OPEN_LOCAL        /* local failure: never "a bad request"             */
} nc_req_open_t;

/** One entry of the own box, `writer` = the record's checked writer. */
nc_req_open_t nc_request_open(const nc_keys_t *keys, const nodus_key_t *writer,
                              const uint8_t *body, size_t len, nc_request_t *out);

typedef struct { char fp[NC_FP_HEX_LEN + 1]; } nc_old_sender_t;

typedef struct {
    nc_open_t      read;         /* how the paged read of the box ended      */
    nc_request_t  *items;
    size_t         count;
    size_t         bad_request;  /* dropped: wrong length or tag, integrity
                                  * check failed, or a rule of 5.3 broken
                                  * (the reader does not say which)          */
    size_t         cancelled;    /* withdrawn entries (empty body) skipped   */
    size_t         old_format;   /* entries in the old format, not opened    */
    nc_old_sender_t *old_senders;/* their writers, each once; every one of the
                                  * step (at most NC_READ_MAX_PAGES pages)  */
    size_t         n_old_senders;
} nc_requests_t;

void nc_requests_clear(nc_requests_t *r);
/** The own request box read from the beginning, one nc_read_open step (at
 *  most NC_READ_MAX_PAGES pages). A read that was cut short is UNREADABLE
 *  (never "no requests"); `items` then holds the requests of the pages that
 *  were read: each passed its checks, there may be more. out->read.more /
 *  next say where to go on (nc_requests_fetch_from). */
int  nc_requests_fetch(const nc_ctx_t *ctx, nc_requests_t *out);
/** The same step continued after the writer `after` (NULL = from the
 *  beginning): the box read in steps (9.3a) by a caller that keeps
 *  out->read.next between its checks and passes it back, until out->read.more
 *  is false. An EMPTY answer of a continuing step is the end of the box, not
 *  an empty box. `items` holds the requests of THIS step only. */
int  nc_requests_fetch_from(const nc_ctx_t *ctx, const nodus_key_t *after,
                            nc_requests_t *out);

/* ── R3: per-contact salt agreement (read, reconcile, gated publish) ── */

/* The body of the salt agreement record (plan 4.8, 5.6): always 3,248 bytes,
 * two independent HPKE seals (nc_hpke.h) of the 32-byte salt, one for the
 * writer, one for the other party.
 *   0     16    tag "NDS.CSAL.v3"
 *   16    1568  enc of the seal for the writer
 *   1584  32    encrypted salt, for the writer
 *   1616  16    GCM tag
 *   1632  1568  enc of the seal for the other party
 *   3200  32    encrypted salt, for the other party
 *   3232  16    GCM tag
 * info = tag || writer_fp || other_fp || for_fp, 208 bytes (the 64 raw bytes
 * of each; for_fp is the party the seal is for). The writer is the record's
 * checked writer; the pair is the reader's own account and the contact; the
 * body names nobody. The record's own signature covers label, writer and body.
 * The old packet (version 1 or 2, first bytes 00 01 / 00 02, data sizes 3,386
 * and 3,388 plus a signature) is recognised, never opened. */
#define NC_SALT_BODY_LEN     3248
#define NC_SALT_SEAL_LEN     1616    /* enc + 32 + tag */
#define NC_SALT_OLD_DATA_V1  3386
#define NC_SALT_OLD_DATA_V2  3388

typedef struct {
    nc_read_t     read;          /* the outcome of both parties' entries     */
    bool          found;         /* >= 1 entry opened                        */
    uint8_t       salt[NC_SALT_LEN];
    size_t        authenticated; /* entries that opened (not all zero)       */
    size_t        wrong_pair;    /* entries that were there but did not open
                                  * for this pair (the seal was refused, or
                                  * the length or tag is wrong): dropped. A
                                  * wrap copied from another pair's record
                                  * lands here                               */
    size_t        old_packets;   /* entries in the old format, not opened    */
    bool          old_only;      /* nothing opened and every entry with a body
                                  * is an old packet                         */
    bool          local_failure; /* memory, crypto library or the own key's
                                  * check: the read decides nothing           */
} nc_salt_read_t;

typedef enum {
    NC_SALT_PKT_OK       = 0,  /* salt_out holds this party's salt          */
    NC_SALT_PKT_BAD_SIZE = 1,  /* neither the new format nor an old packet  */
    NC_SALT_PKT_REFUSED  = 2,  /* did not open for this pair: the integrity
                                * check failed, the salt is all zero, or the
                                * writer is neither of the two              */
    NC_SALT_PKT_OLD      = 3,  /* an old packet: recognised, never opened   */
    NC_SALT_PKT_LOCAL    = 4   /* local failure                             */
} nc_salt_pkt_t;

/**
 * One agreement body written by `writer` (the record's checked writer: this
 * identity or the contact, anyone else is REFUSED before any decapsulation),
 * read by `keys` about the contact `peer`. PURE, no I/O. Order: old packet
 * (E6: the version bytes and at least that version's data size) -> the new
 * format (length and tag) -> the own seal (the first if the writer is the
 * reader, else the second) opened with info (tag, writer, other, own) -> a
 * salt that is not all zero.
 */
nc_salt_pkt_t nc_salt_packet_check(const nc_keys_t *keys, const nc_peer_t *peer,
                                   const nodus_key_t *writer,
                                   const uint8_t *data, size_t data_len,
                                   uint8_t salt_out[NC_SALT_LEN]);

/**
 * The OPEN key of the pair (nc_addr_salt), read for the two parties' entries
 * only — "only this writer" for me and for the peer, in one dget frame (the
 * present filter that keeps only the two parties' entries stays, plan
 * Errata 7.3) — then per entry nc_salt_packet_check and the native choice
 * (dht_salt_agreement.c salt_agreement_fetch_internal :217-349): identical
 * salts collapse, else the lowest SHA3-512 wins. read.outcome: UNREADABLE
 * when either read could not be made; EMPTY when both said "nothing"; FOUND
 * otherwise. `found` false is NOT "no agreement exists" (F5): no publish
 * follows, except when `old_only` is set and this device has a salt of its
 * own (nc_salt_sync; plan 4.8, Errata E6).
 */
int nc_salt_read(const nc_ctx_t *ctx, const nc_peer_t *peer,
                 nc_salt_read_t *out);
void nc_salt_read_clear(nc_salt_read_t *r);

typedef enum {
    NC_SALT_KEEP_LOCAL   = 0,   /* local only, or local == DHT, or local won */
    NC_SALT_TAKE_DHT     = 1,   /* no local, or the DHT salt won            */
    NC_SALT_NONE         = 2    /* neither                                  */
} nc_salt_choice_t;

/** The native reconcile rule (salt_agreement_verify) without its
 *  publishes: both present and different -> the salt whose SHA3-512 is
 *  lower wins, local on a tie. PURE. `republish_wanted` is set where the
 *  native path would publish (mismatch, or local only); nc_salt_sync does
 *  the publish under the fail-closed rules. */
nc_salt_choice_t nc_salt_choose(const uint8_t *local_or_null,
                                const uint8_t *dht_or_null,
                                uint8_t chosen[NC_SALT_LEN],
                                bool *republish_wanted);

/**
 * The agreement body of this identity for (peer, salt), 3,248 bytes (see the
 * table above): two seals, the first for this identity, the second for the
 * peer's ML-KEM-1024 key (peer->has_mlkem required, else NC_ERR_ARG). Before
 * it is returned the first seal is opened with the reader's own steps and
 * must give `salt`. *out malloc'd.
 */
int nc_salt_build(const nc_keys_t *keys, const nc_peer_t *peer,
                  const uint8_t salt[NC_SALT_LEN],
                  uint8_t **out, size_t *out_len);

typedef enum {
    NC_SALT_SYNC_NOTHING_TO_WRITE = 0, /* read decided, no publish wanted     */
    NC_SALT_SYNC_PUBLISHED        = 1, /* the winner was published           */
    NC_SALT_SYNC_WAIT             = 2, /* UNREADABLE or a local failure; FOUND
                                        * without a usable salt, unless only
                                        * old packets are there and the own salt
                                        * is set; nothing there for a restored
                                        * identity (Q1); or a write is wanted
                                        * and the contact has no ML-KEM key:
                                        * nothing written                     */
    NC_SALT_SYNC_FAILED           = 3  /* the store did not end STORED (put)  */
} nc_salt_sync_status_t;

typedef struct {
    nc_salt_sync_status_t status;
    nc_salt_read_t        read;        /* the read that decided               */
    nc_salt_choice_t      choice;      /* what nc_salt_choose said; NONE when
                                        * the read ended the call before it.
                                        * WAIT with a choice: the winner is
                                        * known and could not be written      */
    uint8_t               chosen[NC_SALT_LEN]; /* the salt to keep locally    */
    nc_put_t              put;         /* the store, if one was made          */
} nc_salt_sync_t;

void nc_salt_sync_clear(nc_salt_sync_t *s);

/**
 * R3 with its write: nc_salt_read in the same call, then
 *   UNREADABLE, or a local failure while opening       -> WAIT, no write;
 *   (any other local failure, memory lost while the read or the new entry is
 *    built included: the call answers its error, nothing is written)
 *   FOUND, every entry with a body an old packet, and
 *     `local` set                                      -> as EMPTY below;
 *   FOUND without a usable salt otherwise              -> WAIT, no write;
 *   nc_salt_choose(local, dht) wants no publish        -> NOTHING_TO_WRITE;
 *   publish wanted with a DHT salt (mismatch)          -> publish the winner;
 *   publish wanted, EMPTY (local only): ctx->fresh     -> publish local,
 *                                       restored       -> WAIT (Q1);
 *   publish wanted, the contact has no ML-KEM key      -> WAIT, no write.
 * Publish = nc_salt_build + one store of the own OPEN entry (nc_put_blind),
 * ending 30 days minus 1 hour from now (L9). `local_or_null` all-zero
 * counts as unset (salt_agreement_verify). The caller stores `chosen`
 * unless the status is WAIT. Read + write in one call (design §6.4 F4).
 */
int nc_salt_sync(const nc_ctx_t *ctx, const nc_peer_t *peer,
                 const uint8_t *local_or_null, nc_salt_sync_t *res);

/* ── R4: own contact list ("<fp>:contactlist") ─────────────────────── */

typedef struct {
    char    fp[NC_FP_HEX_LEN + 1];
    bool    has_salt;
    uint8_t salt[NC_SALT_LEN];
} nc_contact_t;

typedef struct {
    nc_read_t     read;        /* value freed                               */
    nc_contact_t *items;       /* FOUND only, in stored order               */
    size_t        count;
    size_t        invalid;     /* stored entries that are not a 128-char
                                * lowercase-hex fingerprint (not in items)  */
    uint64_t      timestamp;   /* the list's JSON timestamp                 */
    uint64_t      seq;         /* the record's sequence number (FOUND)      */
    uint64_t      end;         /* the record's end time (FOUND), 0 = none   */
    bool          old_format;  /* FOUND: the record is valid and its Seal says
                                * method 2 (round-3 Kyber). Recognised, never
                                * opened: no items, count 0. nc_contactlist_add
                                * then writes the contacts it is given in the
                                * new format                                 */
} nc_contactlist_t;

void nc_contactlist_clear(nc_contactlist_t *l);

/**
 * Read the own list: one dget of the OWNED record (nc_addr_contactlist), then
 * what dht_contactlist_fetch does: dht_contactlist_blob_parse,
 * dna_decrypt_message_raw_alg with the own ML-KEM-1024 key (method 3 only),
 * sender fingerprint 64 bytes + dna_verify_seal_authorship under the own
 * ML-DSA key, dht_contactlist_deserialize_from_json. A value that passes R0
 * but fails any of these is UNREADABLE(BAD_RECORD). A record whose blob
 * parses and whose Seal header says method 2 is FOUND with `old_format` set,
 * no items, and is never opened (the rule nc_salt.c applies to its old
 * packet). `seq` and `end` are the record's (FOUND only).
 */
void nc_contactlist_read(const nc_ctx_t *ctx, nc_contactlist_t *out);

/**
 * The value the app publishes for `items` (dht_contactlist_publish):
 * dht_contactlist_serialize_to_json(own fp, ...), ML-DSA-87 over the JSON,
 * dna_encrypt_message_raw_alg, method 3, to the own ML-KEM-1024 key
 * (self-seal, Seal timestamp = `timestamp`), dht_contactlist_blob_encode with expiry =
 * timestamp + DHT_CONTACTLIST_DEFAULT_TTL (the app passes ttl 0). The bytes
 * are decoded back with the read path before they are returned. *out
 * malloc'd.
 */
int nc_contactlist_build(const nc_keys_t *keys, const nc_contact_t *items,
                         size_t count, uint64_t timestamp,
                         uint8_t **out, size_t *out_len);

typedef enum {
    NC_LIST_PUBLISHED = 0,  /* STORED: at least one node holds it            */
    NC_LIST_UNCHANGED = 1,  /* FOUND list already holds every entry: no PUT  */
    NC_LIST_WAIT      = 2,  /* UNREADABLE, or EMPTY for a restored identity,
                             * or the remembered end is "no end" and this
                             * call has no name: nothing written            */
    NC_LIST_FAILED    = 3,  /* the store did not end STORED (put says why);
                             * the next attempt re-reads                     */
    NC_LIST_REFUSED   = 4   /* bad input, or the stored list has entries this
                             * core would not carry over (invalid > 0):
                             * nothing written                              */
} nc_list_status_t;

typedef struct {
    nc_list_status_t status;
    nc_outcome_t     read_outcome;
    nc_why_t         read_why;
    nc_put_t         put;             /* the store, if one was made         */
    uint64_t         read_seq;        /* sequence number of the list read
                                       * (FOUND), else 0                    */
    bool             created;         /* first list (Q1 path)               */
    size_t           count_before;    /* entries in the list read           */
    size_t           count_after;     /* entries written (>= count_before)  */
    size_t           salt_kept;       /* entries present on both sides with
                                       * different salts: the stored salt
                                       * was kept                           */
} nc_list_result_t;

/**
 * Add contacts to the own list — MERGE ONLY, never fewer entries (design
 * R4; messenger/BUGS.md:38). The list read in the SAME call is the base:
 *   FOUND   -> stored entries in stored order, then each new fingerprint
 *              appended in `add` order; for a fingerprint already stored,
 *              a missing salt is filled from `add`, a present salt is kept
 *              (a different one counts in salt_kept);
 *   EMPTY   -> ctx->fresh: `add` becomes the first list (created = true);
 *              restored identity: WAIT (Q1);
 *   UNREADABLE -> WAIT.
 * Nothing new -> UNCHANGED (no store). Otherwise the list is the UNION of
 * the list read and `add` (plan 4.10, item 1), stored as the OWNED record
 * (nc_addr_contactlist): end = "no end" with ctx->named, else 30 days minus 1
 * hour; sequence number above the read record's. STALE: the flow is run once
 * more from the read (4.10, PROPOSAL); a second read that shows no version
 * above the refused one is not built on: FAILED. Every `add` fingerprint must
 * be 128 lowercase hex, no duplicates within `add`; n_add >= 1, or 0 with
 * ctx->renew_list (a device without contacts renews the list as it is).
 * ctx->store_again: stored also when nothing is new.
 * A list read with `old_format` counts as a change: the union (the contacts
 * given; the old list is not opened) is written in the new format, numbered
 * above the record read, even when nothing else changed. n_add == 0 without
 * ctx->renew_list still writes nothing.
 */
int nc_contactlist_add(const nc_ctx_t *ctx, const nc_contact_t *add,
                       size_t n_add, nc_list_result_t *res);

/* ── R5: 1:1 outbox (daily bucket) and ACK ─────────────────────────── */

typedef struct {
    uint64_t    seq;          /* the web's local id (design §1.4 R5)       */
    uint64_t    timestamp;    /* ORIGINAL send time, unix seconds          */
    const char *text;         /* UTF-8 plaintext (NUL-terminated)          */
} nc_outmsg_t;

#define NC_OUTBOX_MAX_MESSAGES 1000   /* the codec's reader cap,
                                       * offline_queue_codec.c:24,:225     */

/**
 * The whole day blob for one recipient, as messenger_flush_recipient_outbox
 * (messages.c:334-570) builds it: each message re-sealed with the
 * 2-recipient Seal (sender entry first, recipient second) and its original
 * timestamp; ML-KEM-1024 (method 3) only. A peer whose verified record has no
 * ML-KEM key (peer->has_mlkem false): NC_ERR_NO_KEY, nothing is built (there
 * is no round-3 path; decision 2026-12-31-connect-mlkem-only.md);
 * seq = local id, expiry = timestamp + DNA_DM_OUTBOX_TTL;
 * dht_serialize_messages. `alg_out` (nullable) = 3.
 */
int nc_outbox_build(const nc_keys_t *keys, const nc_peer_t *peer,
                    const nc_outmsg_t *msgs, size_t n,
                    uint8_t **blob, size_t *blob_len, uint8_t *alg_out);

/** Build + store as the OWNED record nc_addr_outbox(me, peer, day, salt),
 *  ending 7 days from now (nc_put_blind). `day` =
 *  dht_dm_outbox_get_day_bucket() at the caller. */
int nc_outbox_publish(const nc_ctx_t *ctx, const nc_peer_t *peer,
                      const uint8_t salt[NC_SALT_LEN], uint64_t day,
                      const nc_outmsg_t *msgs, size_t n, uint8_t *alg_out,
                      nc_put_t *put);

/* The kinds of an authentic 1:1 plaintext the page handles
 * (nc_plaintext_kind). Web 0.1.89 returns reactions and delete notices
 * too (message actions); every other class stays counted in `other`. */
#define NC_MSG_CHAT      1
#define NC_MSG_REACTION  2
#define NC_MSG_DELETE    3
#define NC_MSG_TRANSFER  4   /* the app's "token_transfer" card (web 0.1.90) */

typedef struct {
    uint64_t seq;
    uint64_t sender_timestamp;  /* the Seal's timestamp = sender's clock   */
    uint8_t *plaintext;         /* not NUL-terminated                       */
    size_t   plaintext_len;
    int      kind;              /* NC_MSG_CHAT / _REACTION / _DELETE        */
} nc_inmsg_t;

typedef struct {
    nc_read_t   read;           /* value freed                              */
    nc_inmsg_t *items;          /* chat text, reactions and delete notices
                                 * (nc_plaintext_kind), each with its kind  */
    size_t      count;
    size_t      dropped;        /* not decryptable / not authored by peer   */
    size_t      other;          /* authentic, but none of the kinds above:
                                 * call signal, group invite and the
                                 * payloads the app's chat screen draws as
                                 * cards; never returned, never shown        */
    uint8_t     blob[32];       /* SHA3-256 of the bucket value (FOUND)     */
    bool        unchanged;      /* blob == skip_blob: nothing was decoded   */
} nc_inbox_t;

void nc_inbox_clear(nc_inbox_t *in);

/**
 * Whether a decrypted, authentic 1:1 plaintext is chat text — the classes
 * the app's receiver tells apart (messenger/messenger_transport.c):
 *   - default CHAT (:604);
 *   - reaction {"target":"<64 hex>",...,"op":"add|remove"} (:733-749, the
 *     substring sniff of messenger/src/reaction/reaction_json.c, mirrored
 *     here because that file is not in this build);
 *   - a JSON object whose "type" (json_object_get_string) is "call_signal"
 *     (:757-771), "group_invite" / "groupinvite" (:773-775) or "delete"
 *     (:808-903);
 *   - and, as the app's chat screen draws them as cards instead of text
 *     (dna_messenger_flutter/lib/screens/chat/chat_screen.dart:2012-2046:
 *     jsonDecode as a Map, "type" == a string), "token_transfer",
 *     "media_ref", "image_attachment".
 * Everything but the default is NOT chat. The text is read up to its first
 * NUL, as the app's NUL-terminated copy is (:727-732).
 * Returns 1 chat, 0 not chat, -1 could not classify (empty input or no
 * memory): the caller counts -1 as dropped, never as "other" — "other"
 * does not hold the ACK back, so an unclassified chat message would be
 * acknowledged without being shown (Connect RT2 L2 F3).
 */
int nc_plaintext_is_chat(const uint8_t *pt, size_t len);

/**
 * The same classification, naming the non-chat classes the page now
 * handles: NC_MSG_CHAT, NC_MSG_REACTION (the reaction sniff above),
 * NC_MSG_DELETE (a JSON object with "type" "delete"), NC_MSG_TRANSFER (an
 * object whose "type" is exactly the string "token_transfer"); 0 for every
 * other non-chat class; -1 could not classify (as nc_plaintext_is_chat).
 * nc_plaintext_is_chat(pt, len) == (kind == NC_MSG_CHAT ? 1 : kind < 0 ? -1 : 0).
 */
int nc_plaintext_kind(const uint8_t *pt, size_t len);

/**
 * ONE day bucket of `peer`'s outbox to this identity (dht_dm_outbox_sync_day
 * :414-474): one dget of the peer's OWNED record. On FOUND out->blob is SHA3-256 of
 * the value; when `skip_blob` (nullable, 32 bytes) equals it the bucket is
 * the one the caller already processed and stored, so it is NOT decoded
 * (out->unchanged, no items) — the app's blob hash cache,
 * dht_dm_outbox.c:30-80, except that the CALLER keeps the hash and passes
 * it only after storing that bucket's messages. Otherwise codec
 * deserialize, then per message dna_decrypt_message_raw_alg (own ML-KEM
 * secret only: a message of method 2 does not open and is dropped) and the authorship gate of messenger_transport.c:645-716:
 * the Seal's claimed sender must be the peer and dna_verify_seal_authorship
 * must pass under the peer's verified ML-DSA key; anything else is dropped.
 * An authentic message that is not chat text (nc_plaintext_is_chat) is
 * counted in `other` and not returned.
 */
int nc_outbox_fetch_day(const nc_ctx_t *ctx, const nc_peer_t *peer,
                        const uint8_t salt[NC_SALT_LEN], uint64_t day,
                        const uint8_t *skip_blob, nc_inbox_t *out);

/** One day of nc_outbox_fetch_days: nc_outbox_fetch_day's `day` and
 *  `skip_blob` (nullable, 32 bytes). */
typedef struct {
    uint64_t       day;
    const uint8_t *skip_blob;
} nc_outbox_day_req_t;

/**
 * nc_outbox_fetch_day for up to NC_READ_MANY_MAX days of ONE peer's outbox
 * (same peer, same salt). The bucket reads go through nc_read_owner_many
 * (one dget frame; each key read exactly as nc_read_one reads it); every
 * day's answer is then processed by the
 * SAME code as nc_outbox_fetch_day's (blob hash, skip_blob, codec,
 * decrypt, authorship gate, chat / other / dropped). outs[i] / rcs[i] are
 * what nc_outbox_fetch_day(ctx, peer, salt, days[i].day,
 * days[i].skip_blob, &outs[i]) would return (NC_ERR_ARG for a day whose key
 * does not derive, NC_ERR_INTERNAL on allocation failure). Free each
 * outs[i] with nc_inbox_clear.
 * @return NC_OK, or NC_ERR_ARG (bad arguments, n == 0,
 *         n > NC_READ_MANY_MAX; every rcs[i] NC_ERR_ARG when rcs is given)
 *         or NC_ERR_INTERNAL with nothing read.
 */
int nc_outbox_fetch_days(const nc_ctx_t *ctx, const nc_peer_t *peer,
                         const uint8_t salt[NC_SALT_LEN],
                         const nc_outbox_day_req_t *days, size_t n,
                         nc_inbox_t *outs, int *rcs);

/** ACK that this identity has STORED `peer`'s messages (G11: the caller
 *  calls this only after its store transaction completed). The OWNED record
 *  nc_addr_ack(me, peer, salt), value = dht_ack_value_encode(ack_ts) (8 bytes
 *  BE unix seconds — the app's wire value, dht_offline_queue.c
 *  dht_publish_ack), ending 30 days minus 1 hour from now. `ack_ts` is NOT
 *  this device's clock (the app's :148): it is the newest SENDER timestamp
 *  this identity has durably stored from `peer`, so the ACK never covers a
 *  message that was not received. 0 is refused (nothing stored, nothing to
 *  acknowledge). */
int nc_ack_publish(const nc_ctx_t *ctx, const char *peer_fp,
                   const uint8_t salt[NC_SALT_LEN], uint64_t ack_ts,
                   nc_put_t *put);

/** Read `peer`'s ACK for messages this identity sent (the peer's OWNED
 *  record, value exactly 8 bytes, dht_ack_value_decode — dht_offline_queue.c
 *  ack_listen_callback). On FOUND *ack_ts is the ACK value: the app writes
 *  its own clock there, the web the newest of OUR timestamps it stored. It
 *  is a watermark, not a list: the caller treats a message as delivered
 *  only if it was in a blob published BEFORE this read and its timestamp
 *  is < *ack_ts (strictly: src/connect/ui/text.js markDelivered). */
void nc_ack_read(const nc_ctx_t *ctx, const char *peer_fp,
                 const uint8_t salt[NC_SALT_LEN], nc_read_t *raw,
                 uint64_t *ack_ts);

/* Contacts one nc_contact_reads_many call reads at most, and the most keys
 * it reads (per contact the ACK and up to NC_READ_MANY_MAX day buckets). */
#define NC_CONTACT_READS_MAX  4
#define NC_CONTACT_READS_KEYS (NC_CONTACT_READS_MAX * (1 + NC_READ_MANY_MAX))

/** One contact of nc_contact_reads_many: nc_ack_read's and
 *  nc_outbox_fetch_days' arguments (in) and their answers (out). */
typedef struct {
    /* in */
    const nc_peer_t           *peer;     /* verified profile keys           */
    const uint8_t             *salt;     /* NC_SALT_LEN                      */
    const nc_outbox_day_req_t *days;
    size_t                     n_days;   /* 1..NC_READ_MANY_MAX              */
    nc_inbox_t                *outs;     /* n_days, caller-allocated         */
    int                       *rcs;      /* n_days, caller-allocated         */
    /* out */
    int                        rc;       /* NC_OK, or NC_ERR_ARG (peer or
                                          * salt NULL: nothing read, as
                                          * nc_outbox_fetch_days)            */
    nc_read_t                  ack;      /* nc_ack_read's raw (value freed) */
    uint64_t                   ack_ts;   /* nc_ack_read's *ack_ts            */
} nc_contact_reads_t;

/**
 * The read phase of up to NC_CONTACT_READS_MAX contacts' message checks in
 * one call (web 0.1.74): for each contact c[i], exactly
 *   nc_ack_read(ctx, c[i].peer->fp, c[i].salt, &c[i].ack, &c[i].ack_ts) and
 *   nc_outbox_fetch_days(ctx, c[i].peer, c[i].salt, c[i].days, c[i].n_days,
 *                        c[i].outs, c[i].rcs)
 * would answer — the same addresses and per-key read (nc_read_one on the
 * peer's OWNED record), and after it the same code (the ACK's 8-byte value;
 * a day's blob hash, skip_blob, codec, decrypt, authorship gate). Only the
 * scheduling differs: the addresses of ALL the contacts go through
 * nc_read_owner_many, NC_READ_MANY_MAX (the 8 gets of one frame) per call,
 * each call's answers finished before the next call. At most
 * NC_CONTACT_READS_KEYS keys. No write.
 * Free every c[i].outs[d] with nc_inbox_clear (on every return) and
 * c[i].ack with nc_read_clear.
 * @return NC_OK; NC_ERR_ARG (c NULL, n == 0, n > NC_CONTACT_READS_MAX, a
 *         contact without days / outs / rcs or with n_days out of
 *         1..NC_READ_MANY_MAX — nothing read) or NC_ERR_INTERNAL.
 */
int nc_contact_reads_many(const nc_ctx_t *ctx, nc_contact_reads_t *c,
                          size_t n);

/* ── Embedded server list (design §1.6 S9) ─────────────────────────── */

#define NC_SERVERS_FORMAT   "nodus-connect-servers"
#define NC_SERVERS_VERSION  1
#define NC_KIND_VALIDATOR   "validator-checkpoint"
#define NC_MAX_PINS         64

typedef struct {
    nodus_server_endpoint_t endpoints[NODUS_CLIENT_MAX_SERVERS];
    int                     n_endpoints;
    nodus_key_t             pins[NC_MAX_PINS];
    int                     n_pins;
    int                     skipped_kinds;   /* entries of a kind this build
                                              * does not know (not used)    */
} nc_servers_t;

/**
 * Parse the embedded list:
 *   {"format":"nodus-connect-servers","version":1,
 *    "entries":[{"kind":"validator-checkpoint","pin":"<128 hex>",
 *                "host":"<IPv4>","port":443}, ...]}
 * Every entry has a "kind". Today only "validator-checkpoint" is read: its
 * "pin" is required (SHA3-512 of the node's ML-DSA-87 key); "host"/"port"
 * are optional (a pinned validator without a WebSocket entry). An entry of
 * another kind is skipped and counted — a later build adds the second kind
 * (design §8 NC-F2) without changing how validator entries are read.
 * Endpoints keep list order (design §4 D8). Refused: another format or
 * version, a malformed validator entry, a duplicate pin, more than
 * NODUS_CLIENT_MAX_SERVERS endpoints or NC_MAX_PINS pins, and a list with
 * no endpoint or no pin (an empty list connects nowhere). 0 / -1 (+ why).
 */
int nc_servers_parse(const char *json, nc_servers_t *out,
                     char *why, size_t why_len);

/* ── Host of the browser entry (package NC-4b) ─────────────────────────
 *
 * nc_wasm.c (the JSON exports) owns no session. It is linked into the
 * wallet's ONE module (scripts/build-nodus-send-wasm.sh), whose file
 * crypto/nodus-send-wasm.c owns the tier-2 session, the op bracket and the
 * cancel flag, and implements the functions below — one session per
 * identity (design §1.1, nodus_auth.c:95-116), one bracket for every async
 * export of the module, one cancel flag for every wait. Not used natively.
 */

/** Enter the module's op bracket: 0, or -1 with the reason in
 *  nc_host_error() (locked, cancelled, another export running). */
int nc_host_begin(void);
/** Leave it: 0, or 1 when lock / cancel ran meanwhile. */
int nc_host_end(void);
const char *nc_host_error(void);
/** The session's client once the wallet is CONNECTED (nsw_connect /
 *  nsw_unlock: the pinned session is open and the node's chain id was
 *  checked), else NULL. */
nodus_client_t *nc_host_client(void);
/** The session identity (ML-DSA-87) once the wallet is IDENTIFIED
 *  (nsw_identify / nsw_unlock — no session needed: the Messages keys, the
 *  history key and kept-profile checks run before the network), else NULL
 *  (also after lock / cancel). */
const nodus_identity_t *nc_host_identity(void);
/** The wallet's own session check for an export about to SEND
 *  (nsw_session_ok): connected, the client ready, and after a reconnect to
 *  another pinned server that server's chain id checked again. Inside the
 *  op bracket; may wait on the network. 0, or -1 with the reason in
 *  nc_host_error(). */
int nc_host_session_ok(void);
/** The module's cancel flag (set by its cancel and lock). */
volatile const int *nc_host_cancel(void);
/** Provided by nc_wasm.c; the host's lock calls it: wipes every Messages
 *  secret and cache (keys, peer keys, history key, last result). */
void nc_session_wipe(void);

#ifdef __cplusplus
}
#endif

#endif /* NC_CORE_H */
