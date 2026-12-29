/**
 * @file nodus/tests/test_state_check.c
 * @brief Wallet node-list plan (docs/plans/approved/2026-12-29-wallet-node-
 *        list.md 5.1, 5.2, 9.1, 9.3, 12.1 rows "L1"), package L1: the pure
 *        checks of one received state proof, src/client/nodus_state_check.
 *
 * ── WHERE THE VECTORS COME FROM ─────────────────────────────────────────
 *  Legs 1 (coins) and 4 (names): nodus/tests/vectors/hf9_kat.json,
 *  "composition_chains" — one complete chain per leg made by an independent
 *  program (nodus/tests/vectors/hf9_kat_oracle.py, Python hashlib / pinned
 *  execution-specs trie): the wire answer (leg root, trie nodes, per-key
 *  results, the four composition steps), the header's AppHash, and the
 *  records of the present keys. The file is read at run time with json-c
 *  (HF9_KAT_PATH from CMake) and its sha256 is checked, as test_hf9_kat
 *  does. This test turns the JSON answer into the CBOR reply frame a node
 *  sends (its own small encoder, below) and hands THAT to the module: the
 *  module sees bytes "as received".
 *  The coin leaf is also checked against the oracle's own inner digest
 *  ("inner_digest_D") before anything else, so the client copy of the leaf
 *  is pinned to the independent program, not to the module under test.
 *  Leg 5 (registry, storage members, set headers, chain settings): a
 *  generation-8 state built here in memory from public functions only (the
 *  technique of test_storage_assign_verify): 12 registered nodes, three
 *  frozen sets, a leg-5 proof (trie nodes + the composition through
 *  "NDS.STOR.v3" and "NDS.SYS.v9" from dna_v2_state_proof_cp_build). Two
 *  parts of it are NOT made by this code: one registry row and its leaf are
 *  the oracle's (hf9_kat.json "leg_vectors", leg 5: fields and value), and
 *  the chain's settings are the testnet's own 17 rows with the root its
 *  trie leg 13 committed (read from a Foundation node's database on
 *  2026-12-23; the same constants test_storage_assign_verify keeps in its
 *  group L). The member list, the set headers and their roots are the
 *  library's (dna_v2_stmem_root, dna_v2_storage_sets_root).
 *
 * ── WHAT IT PROVES (12.1, rows L1) ──────────────────────────────────────
 *  A. coins, with ALL fields: the honest chain: present coins PRESENT, the
 *     absent key absent; then one field of the claim changed at a time —
 *     amount, transaction id, output number, unlock height, token, owner —
 *     each gives DIFFERENT for that coin and leaves the others PRESENT; the
 *     right id with another coin's leaf is DIFFERENT; a wrong id or an
 *     owner that is not a NUL-terminated text is CALLER (separately, so a
 *     refusal for the id cannot hide behind the leaf).
 *  B. names and owner: OWNED for the oracle's owner and registration
 *     height, FREE for the absent name, OTHER for another owner / another
 *     height, CALLER for a name that is not the key (also the key's name in
 *     another case) and an owner that is not 128 lowercase hex.
 *  C. the proof itself, one bit at a time: the node bundle, the leg root,
 *     each composition step, the header's app hash, the per-key results of
 *     the body: each is BAD_NODE with the reason it must have (checked, so
 *     a refusal for another cause fails); a header of another height is
 *     CALLER; a proof of another leg (leg 1 answered for names and for the
 *     registry) fails the composition.
 *  D. the generation (plan 5.2): a node that names generation 7 or 9 gives
 *     UNKNOWN_GENERATION before anything is read, also for bytes that are
 *     not a proof; generation 8 with unreadable bytes, with a step of a new
 *     shape, with a flipped bit: BAD_NODE; generation not given: the same
 *     bytes are NOT_READABLE; a true proof from a node that gave no
 *     generation is RIGHT.
 *  E. age (9.3): exactly 30 blocks below the newest verified height is
 *     accepted, 31 is TOO_OLD (and the coin states stay not judged); a bad
 *     proof that is also old is BAD_NODE (verification first); "gone" counts
 *     only above the height the coin was proven present at: below -> GONE,
 *     at it and above it -> not after, never proven -> never seen.
 *  F. registry rows with the owner: PROVEN with the oracle's payee, the
 *     proven-absent stranger NOT_REGISTERED, a row left out UNKNOWN (never
 *     absent); one bit of an owner row changed (payee, bond, status): at the
 *     proof's height BAD_NODE, at another height ASK_AGAIN; a row for the
 *     proven-absent key, out of order, of a key not asked, a short list, a
 *     status of 0: refused for that reason.
 *  G. members and set headers: the newest set (the highest epoch) is
 *     returned; the newest set EMPTY while an older one has members: no
 *     member enters; no header at all: no set; a node in two sets appears
 *     once (in the newest); rows of another height that changed the list:
 *     ASK_AGAIN, the same rows labelled with the proof's height: BAD_NODE,
 *     an unchanged list labelled with another height: accepted (hashes to
 *     the proven root, so it IS the rows of the proof's height); members
 *     with no header and a set hash that does not re-derive: NOT_READABLE
 *     (the chain's own lists disagree: nobody marked); four headers, rows
 *     out of order, an epoch of 0, a short list: BAD_NODE for the reason.
 *  H. settings as a whole: the testnet's 17 rows hash to the root the
 *     chain committed; the price (parameter 5) read from them; one bit in
 *     any row, a row dropped, two rows swapped: refused (never a partial
 *     list); the same rows labelled with another height are accepted; a
 *     list longer than one page of an answer is judged by its root, one
 *     above NODUS_SC_LIST_MAX_BYTES is refused for its size.
 *  I. no memory: every allocation of the module and of the library under it
 *     (malloc, calloc and realloc, wrapped at link time) fails once, one after the
 *     other, while an honest answer is read, verified and asked for its
 *     registry rows, members and settings: always CALLER / NO_MEMORY, never
 *     a class that marks the node.
 *
 * ── HOW IT CAN PASS FALSELY ─────────────────────────────────────────────
 *  - The leg-5 composition, the member and set roots are the library's own
 *    (the fixture is built and checked by the same functions): they pin the
 *    module to the library, not to the chain. The chain's side is pinned
 *    for legs 1 and 4 by the oracle chains, for one registry row by the
 *    oracle, and for the settings by the testnet's committed root.
 *  - The frame is built by this file's encoder, not by a node's: the shape
 *    follows nodus_dnac_state_proof_decode's contract (nodus.h), which a
 *    node's answer (test_hf9_proof_service) is separately held to.
 *  - Every refusal is asserted by class AND reason: a case refused earlier
 *    for another cause fails on the reason. A mutation that does not reach
 *    the checked byte would be accepted and fail the same way.
 *
 * Compile flags: none. Needs json-c and the EVM build (the trie module); no
 * environment. No port, no thread. Leaves behind: nothing (no file written).
 */

#ifndef HF9_KAT_PATH
#error "test_state_check needs HF9_KAT_PATH (CMake) and json-c"
#endif

#include "client/nodus_state_check.h"
#include "storage/nodus_storage_assign.h"
#include "protocol/nodus_cbor.h"

#include "crypto/hash/qgp_sha3.h"
#include "dnac/dnac.h"
#include "dnac/domain_wire.h"
#include "dnac/ledger.h"
#include "dnac/ledger_ids.h"
#include "dnac/ledger_roots_v2.h"
#include "evm/trie/evm_trie.h"
#include "evm/trie/evm_trie_full.h"
#include "evm/trie/evm_trie_proof.h"

#include <json-c/json.h>
#include <openssl/evp.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define KAT_SHA256 \
    "5cdd9c46372cc0c79a30eb4edc6aec25e23e4830d256a4a69afd2a85bb7e12fa"

static int  g_checks = 0;
static char g_ctx[160] = "(setup)";

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s [%s]\n", __FILE__, \
                __LINE__, (msg), g_ctx); \
        return 1; \
    } \
    g_checks++; \
} while (0)

/* ── hex and JSON helpers ───────────────────────────────────────────── */

static int nib(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

static uint8_t *unhex(const char *h, size_t *len) {
    if (!h) return NULL;
    size_t n = strlen(h);
    if (n % 2) return NULL;
    uint8_t *o = malloc(n / 2 ? n / 2 : 1);
    if (!o) return NULL;
    for (size_t i = 0; i < n / 2; i++) {
        int a = nib(h[2 * i]), b = nib(h[2 * i + 1]);
        if (a < 0 || b < 0) { free(o); return NULL; }
        o[i] = (uint8_t)(a << 4 | b);
    }
    *len = n / 2;
    return o;
}

static json_object *jget(json_object *o, const char *k) {
    json_object *r = NULL;
    if (!o || !json_object_object_get_ex(o, k, &r)) return NULL;
    return r;
}

static const char *jstr(json_object *o, const char *k) {
    json_object *v = jget(o, k);
    return (v && json_object_is_type(v, json_type_string))
               ? json_object_get_string(v) : NULL;
}

static int jint(json_object *o, const char *k, int64_t *out) {
    json_object *v = jget(o, k);
    if (!v || !json_object_is_type(v, json_type_int)) return -1;
    *out = json_object_get_int64(v);
    return 0;
}

/* a record integer: a decimal string (the oracle's convention) */
static int jnum(json_object *o, const char *k, uint64_t *out) {
    const char *s = jstr(o, k);
    if (!s || !*s) return -1;
    char *e = NULL;
    *out = strtoull(s, &e, 10);
    return (e && !*e) ? 0 : -1;
}

static int jhex(json_object *o, const char *k, uint8_t *buf, size_t n) {
    size_t l = 0;
    uint8_t *b = unhex(jstr(o, k), &l);
    int ok = b && l == n;
    if (ok) memcpy(buf, b, n);
    free(b);
    return ok ? 0 : -1;
}

/* an array element of hex strings: exactly n bytes each */
static int jhex_at(json_object *arr, size_t i, uint8_t *buf, size_t n) {
    json_object *e = json_object_array_get_idx(arr, (size_t)i);
    size_t l = 0;
    uint8_t *b;
    if (!e || !json_object_is_type(e, json_type_string)) return -1;
    b = unhex(json_object_get_string(e), &l);
    int ok = b && l == n;
    if (ok) memcpy(buf, b, n);
    free(b);
    return ok ? 0 : -1;
}

static void put_be64(uint64_t v, uint8_t *o) {
    for (int i = 7; i >= 0; i--) { o[i] = (uint8_t)v; v >>= 8; }
}
static void put_be32(uint32_t v, uint8_t *o) {
    o[0] = (uint8_t)(v >> 24); o[1] = (uint8_t)(v >> 16);
    o[2] = (uint8_t)(v >> 8);  o[3] = (uint8_t)v;
}

static int file_sha256_hex(const char *path, char out[65]) {
    FILE *f = fopen(path, "rb");
    uint8_t buf[8192], md[32];
    unsigned ml = 0;
    size_t n;
    if (!f) return -1;
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    if (!c || EVP_DigestInit_ex(c, EVP_sha256(), NULL) != 1) {
        fclose(f);
        if (c) EVP_MD_CTX_free(c);
        return -1;
    }
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
        if (EVP_DigestUpdate(c, buf, n) != 1) {
            fclose(f);
            EVP_MD_CTX_free(c);
            return -1;
        }
    int bad = ferror(f);
    fclose(f);
    int ok = !bad && EVP_DigestFinal_ex(c, md, &ml) == 1 && ml == 32;
    EVP_MD_CTX_free(c);
    if (!ok) return -1;
    for (int i = 0; i < 32; i++) snprintf(out + 2 * i, 3, "%02x", md[i]);
    return 0;
}

/* ── the reply frame (what a node sends, the shape nodus.h documents) ──── */

typedef struct {
    uint64_t        h;
    uint8_t         lr[64];
    const uint8_t **nodes;
    const size_t   *node_lens;
    size_t          n_nodes;
    size_t          n_res;
    uint8_t         found[NODUS_DNAC_STATE_PROOF_MAX_KEYS];
    uint8_t         val[NODUS_DNAC_STATE_PROOF_MAX_KEYS][64];
    dna_v2_proof_step_t steps[DNA_V2_PROOF_STEPS_MAX + 1];
    size_t          n_steps;
} frame_in_t;

/* @return 0 and a malloc'd frame / -1 */
static int frame_encode(const frame_in_t *f, uint8_t **out, size_t *len) {
    const size_t cap = (size_t)1 << 20;
    uint8_t *buf = malloc(cap);
    cbor_encoder_t e;
    if (!buf) return -1;
    cbor_encoder_init(&e, buf, cap);
    cbor_encode_map(&e, 3);
    cbor_encode_cstr(&e, "t");  cbor_encode_uint(&e, 7);
    cbor_encode_cstr(&e, "y");  cbor_encode_cstr(&e, "r");
    cbor_encode_cstr(&e, "r");  cbor_encode_map(&e, 5);
    cbor_encode_cstr(&e, "h");  cbor_encode_uint(&e, f->h);
    cbor_encode_cstr(&e, "lr"); cbor_encode_bstr(&e, f->lr, 64);
    cbor_encode_cstr(&e, "nodes"); cbor_encode_array(&e, f->n_nodes);
    for (size_t i = 0; i < f->n_nodes; i++)
        cbor_encode_bstr(&e, f->nodes[i], f->node_lens[i]);
    cbor_encode_cstr(&e, "res"); cbor_encode_array(&e, f->n_res);
    for (size_t i = 0; i < f->n_res; i++) {
        if (f->found[i]) {
            cbor_encode_map(&e, 2);
            cbor_encode_cstr(&e, "f"); cbor_encode_bool(&e, true);
            cbor_encode_cstr(&e, "v"); cbor_encode_bstr(&e, f->val[i], 64);
        } else {
            cbor_encode_map(&e, 1);
            cbor_encode_cstr(&e, "f"); cbor_encode_bool(&e, false);
        }
    }
    cbor_encode_cstr(&e, "cp"); cbor_encode_array(&e, f->n_steps);
    for (size_t i = 0; i < f->n_steps; i++) {
        const dna_v2_proof_step_t *s = &f->steps[i];
        if (s->t == DNA_V2_PROOF_STEP_COMPOSE) {
            cbor_encode_map(&e, 4);
            cbor_encode_cstr(&e, "t");   cbor_encode_uint(&e, s->t);
            cbor_encode_cstr(&e, "tag"); cbor_encode_bstr(&e, s->tag, 16);
            cbor_encode_cstr(&e, "legs"); cbor_encode_array(&e, s->n_legs);
            for (uint32_t l = 0; l < s->n_legs; l++)
                cbor_encode_bstr(&e, s->legs[l], 64);
            cbor_encode_cstr(&e, "i");   cbor_encode_uint(&e, s->i);
        } else if (s->t == DNA_V2_PROOF_STEP_HEAD) {
            cbor_encode_map(&e, 3);
            cbor_encode_cstr(&e, "t");   cbor_encode_uint(&e, s->t);
            cbor_encode_cstr(&e, "head");
            cbor_encode_bstr(&e, s->head, DNA_V2_DOMHEAD_ENC_LEN);
            cbor_encode_cstr(&e, "luh"); cbor_encode_bstr(&e, s->luh, 64);
        } else if (s->t == DNA_V2_PROOF_STEP_MERKLE) {
            cbor_encode_map(&e, 5);
            cbor_encode_cstr(&e, "t");   cbor_encode_uint(&e, s->t);
            cbor_encode_cstr(&e, "tag"); cbor_encode_bstr(&e, s->tag, 16);
            cbor_encode_cstr(&e, "n");   cbor_encode_uint(&e, s->n);
            cbor_encode_cstr(&e, "i");   cbor_encode_uint(&e, s->i);
            cbor_encode_cstr(&e, "sib"); cbor_encode_array(&e, s->n_sib);
            for (uint32_t l = 0; l < s->n_sib; l++)
                cbor_encode_bstr(&e, s->sib[l], 64);
        } else {                          /* a step of a SHAPE not known */
            cbor_encode_map(&e, 1);
            cbor_encode_cstr(&e, "t");   cbor_encode_uint(&e, s->t);
        }
    }
    *len = cbor_encoder_len(&e);
    if (*len == 0) { free(buf); return -1; }
    *out = buf;
    return 0;
}

/* ── one run: encode, read, verify ───────────────────────────────────── */

typedef struct {
    uint8_t          *raw;
    size_t            raw_len;
    nodus_sc_proof_t *p;
    nodus_sc_class_t  read_cls, verify_cls;
    nodus_sc_why_t    read_why, verify_why;
} run_t;

static void run_free(run_t *r) {
    nodus_sc_proof_free(r->p);
    free(r->raw);
    memset(r, 0, sizeof(*r));
}

/* node_gen: the node's word; keys as the request held them */
static int run_do(run_t *r, const frame_in_t *fi, int leg, int node_gen,
                  const uint8_t *const *keys, const size_t *key_lens,
                  size_t n_keys, const nodus_sc_anchor_t *an) {
    memset(r, 0, sizeof(*r));
    if (frame_encode(fi, &r->raw, &r->raw_len) != 0) return -1;
    r->read_cls = nodus_sc_proof_read(r->raw, r->raw_len, n_keys, node_gen,
                                      &r->p, &r->read_why);
    r->verify_cls = NODUS_SC_CALLER;
    r->verify_why = NODUS_SC_WHY_NONE;
    if (r->read_cls == NODUS_SC_RIGHT)
        r->verify_cls = nodus_sc_proof_verify(r->p, leg, keys, key_lens, an,
                                              &r->verify_why);
    return 0;
}

static void say(const char *what, nodus_sc_class_t c, nodus_sc_why_t w) {
    fprintf(stderr, "  %s: got %s / %s\n", what, nodus_sc_class_name(c),
            nodus_sc_why_name(w));
}

#define EXPECT_VERIFY(r, cls, why_) do { \
    if ((r)->read_cls != NODUS_SC_RIGHT || (r)->verify_cls != (cls) || \
        (r)->verify_why != (why_)) { \
        fprintf(stderr, "CHECK failed at %s:%d [%s]: expected verify " \
                "%s / %s\n", __FILE__, __LINE__, g_ctx, \
                nodus_sc_class_name(cls), nodus_sc_why_name(why_)); \
        say("read", (r)->read_cls, (r)->read_why); \
        say("verify", (r)->verify_cls, (r)->verify_why); \
        run_free(r); \
        return 1; \
    } \
    g_checks++; \
} while (0)

/* ── an oracle chain of hf9_kat.json (leg 1 or leg 4) ──────────────────── */

#define CH_MAX_KEYS   8
#define CH_MAX_NODES  64

typedef struct {
    int       leg;
    uint64_t  header_height;
    uint8_t   app_hash[64];
    size_t    n_keys;
    uint8_t   keys[CH_MAX_KEYS][64];
    size_t    key_lens[CH_MAX_KEYS];
    const uint8_t *key_ptr[CH_MAX_KEYS];
    frame_in_t fi;
    uint8_t  *node_mem[CH_MAX_NODES];
    const uint8_t *np[CH_MAX_NODES];
    size_t    nl[CH_MAX_NODES];
    json_object *rec;            /* "present_records" */
} chain_t;

static int read_step(json_object *j, dna_v2_proof_step_t *st) {
    int64_t t = 0, v = 0;
    memset(st, 0, sizeof(*st));
    if (jint(j, "t", &t) != 0 || t < 1 || t > 3) return -1;
    st->t = (uint32_t)t;
    if (t == DNA_V2_PROOF_STEP_COMPOSE) {
        json_object *legs = jget(j, "legs");
        size_t n = legs ? json_object_array_length(legs) : 0;
        if (jhex(j, "tag", st->tag, 16) != 0 || jint(j, "i", &v) != 0 ||
            v < 0 || n < 1 || n > DNA_V2_PROOF_LEGS_MAX) return -1;
        for (size_t i = 0; i < n; i++)
            if (jhex_at(legs, i, st->legs[i], 64) != 0) return -1;
        st->i = (uint64_t)v;
        st->n_legs = (uint32_t)n;
    } else if (t == DNA_V2_PROOF_STEP_HEAD) {
        if (jhex(j, "head", st->head, DNA_V2_DOMHEAD_ENC_LEN) != 0 ||
            jhex(j, "luh", st->luh, 64) != 0) return -1;
    } else {
        json_object *sib = jget(j, "sib");
        size_t n = sib ? json_object_array_length(sib) : 0;
        int64_t nn = 0;
        if (jhex(j, "tag", st->tag, 16) != 0 || jint(j, "i", &v) != 0 ||
            v < 0 || jint(j, "n", &nn) != 0 || nn < 0 ||
            n > DNA_V2_PROOF_SIB_MAX) return -1;
        for (size_t i = 0; i < n; i++)
            if (jhex_at(sib, i, st->sib[i], 64) != 0) return -1;
        st->i = (uint64_t)v;
        st->n = (uint64_t)nn;
        st->n_sib = (uint32_t)n;
    }
    return 0;
}

static void chain_free(chain_t *c) {
    for (size_t i = 0; i < CH_MAX_NODES; i++) free(c->node_mem[i]);
    memset(c, 0, sizeof(*c));
}

static int chain_load(json_object *cj, chain_t *c) {
    json_object *req = jget(cj, "request"), *rsp = jget(cj, "response");
    json_object *keys = jget(req, "keys"), *nodes = jget(rsp, "nodes");
    json_object *res = jget(rsp, "res"), *cp = jget(rsp, "cp");
    int64_t v = 0;

    memset(c, 0, sizeof(*c));
    if (!req || !rsp || !keys || !nodes || !res || !cp) return -1;
    if (jint(req, "leg", &v) != 0) return -1;
    c->leg = (int)v;
    if (jint(cj, "header_height", &v) != 0 || v < 1) return -1;
    c->header_height = (uint64_t)v;
    if (jhex(cj, "app_hash", c->app_hash, 64) != 0) return -1;
    c->rec = jget(cj, "present_records");
    c->n_keys = json_object_array_length(keys);
    if (c->n_keys < 1 || c->n_keys > CH_MAX_KEYS) return -1;
    for (size_t i = 0; i < c->n_keys; i++) {
        json_object *e = json_object_array_get_idx(keys, i);
        size_t l = 0;
        uint8_t *b = unhex(e ? json_object_get_string(e) : NULL, &l);
        if (!b || l == 0 || l > 64) { free(b); return -1; }
        memcpy(c->keys[i], b, l);
        c->key_lens[i] = l;
        c->key_ptr[i] = c->keys[i];
        free(b);
    }
    if (jint(rsp, "h", &v) != 0 || v < 0) return -1;
    c->fi.h = (uint64_t)v;
    if (jhex(rsp, "lr", c->fi.lr, 64) != 0) return -1;
    c->fi.n_nodes = json_object_array_length(nodes);
    if (c->fi.n_nodes < 1 || c->fi.n_nodes > CH_MAX_NODES) return -1;
    for (size_t i = 0; i < c->fi.n_nodes; i++) {
        json_object *e = json_object_array_get_idx(nodes, i);
        size_t l = 0;
        c->node_mem[i] = unhex(e ? json_object_get_string(e) : NULL, &l);
        if (!c->node_mem[i] || l == 0 || l > NODUS_DNAC_STATE_PROOF_NODE_MAX)
            return -1;
        c->np[i] = c->node_mem[i];
        c->nl[i] = l;
    }
    c->fi.nodes = c->np;
    c->fi.node_lens = c->nl;
    c->fi.n_res = json_object_array_length(res);
    if (c->fi.n_res != c->n_keys) return -1;
    for (size_t i = 0; i < c->fi.n_res; i++) {
        json_object *e = json_object_array_get_idx(res, i);
        json_object *f = jget(e, "f");
        if (!f) return -1;
        c->fi.found[i] = json_object_get_boolean(f) ? 1 : 0;
        if (c->fi.found[i] && jhex(e, "v", c->fi.val[i], 64) != 0) return -1;
    }
    c->fi.n_steps = json_object_array_length(cp);
    if (c->fi.n_steps < 1 || c->fi.n_steps > DNA_V2_PROOF_STEPS_MAX) return -1;
    for (size_t i = 0; i < c->fi.n_steps; i++)
        if (read_step(json_object_array_get_idx(cp, i), &c->fi.steps[i]) != 0)
            return -1;
    return 0;
}

static nodus_sc_anchor_t chain_anchor(const chain_t *c, uint64_t extra) {
    nodus_sc_anchor_t a;
    memset(&a, 0, sizeof(a));
    a.header_height = c->header_height;
    memcpy(a.app_hash, c->app_hash, 64);
    a.newest_verified = c->header_height + extra;
    return a;
}

static int chain_run(const chain_t *c, const frame_in_t *fi, int leg,
                     int node_gen, const nodus_sc_anchor_t *an, run_t *r) {
    return run_do(r, fi, leg, node_gen, c->key_ptr, c->key_lens, c->n_keys,
                  an);
}

/* ── claims from the oracle's records ─────────────────────────────────── */

static int coin_from(json_object *rec, nodus_sc_coin_t *c) {
    const char *o = jstr(rec, "owner");
    memset(c, 0, sizeof(*c));
    if (!o || strlen(o) != 128) return -1;
    memcpy(c->owner, o, 129);
    uint64_t ob = 0, ub = 0;
    if (jhex(rec, "nullifier", c->id, 64) != 0 ||
        jhex(rec, "token_id", c->token_id, 64) != 0 ||
        jhex(rec, "tx_hash", c->tx_hash, 64) != 0 ||
        jnum(rec, "amount", &c->amount) != 0 ||
        jnum(rec, "output_index", &ob) != 0 ||
        jnum(rec, "unlock_block", &ub) != 0 || ob > 0xFFFFFFFFull) return -1;
    c->output_index = (uint32_t)ob;
    c->unlock_block = ub;
    return 0;
}

/* ═══════════════ A. coins (leg 1), with all fields of the leaf ═══════════ */

static int group_coins(chain_t *ch) {
    nodus_sc_coin_t coin[3];
    nodus_sc_coin_state_t st[3];
    nodus_sc_anchor_t an = chain_anchor(ch, 0);
    run_t r;
    nodus_sc_why_t why;

    snprintf(g_ctx, sizeof(g_ctx), "A.coins");
    CHECK(ch->leg == 1 && ch->n_keys == 3 && ch->rec &&
          json_object_array_length(ch->rec) == 2, "the leg-1 oracle chain");
    CHECK(coin_from(json_object_array_get_idx(ch->rec, 0), &coin[0]) == 0 &&
          coin_from(json_object_array_get_idx(ch->rec, 1), &coin[2]) == 0,
          "the two present records");

    /* the client copy of the leaf against the oracle's own inner digest */
    for (int i = 0; i < 2; i++) {
        const nodus_sc_coin_t *c = &coin[i * 2];
        uint8_t d[64], want[64];
        CHECK(dnac_utxo_compute_leaf_hash(c->id, c->owner, c->amount,
                  c->token_id, c->tx_hash, c->output_index, d,
                  c->unlock_block) == 0, "leaf function");
        CHECK(jhex(json_object_array_get_idx(ch->rec, (size_t)i),
                   "inner_digest_D", want, 64) == 0, "oracle digest");
        CHECK(memcmp(d, want, 64) == 0,
              "dnac_utxo_compute_leaf_hash equals the oracle's inner digest");
    }
    CHECK(memcmp(coin[0].id, ch->keys[0], 64) == 0 &&
          memcmp(coin[2].id, ch->keys[2], 64) == 0,
          "the records are the first and the third key");

    /* the middle key: not in the trie; its claim is any coin with that id */
    memcpy(&coin[1], &coin[0], sizeof(coin[1]));
    memcpy(coin[1].id, ch->keys[1], 64);

    CHECK(chain_run(ch, &ch->fi, 1, 8, &an, &r) == 0, "run");
    EXPECT_VERIFY(&r, NODUS_SC_RIGHT, NODUS_SC_WHY_NONE);

    CHECK(nodus_sc_proof_coins(r.p, coin, 3, st, &why) == NODUS_SC_RIGHT,
          "honest coins");
    CHECK(st[0] == NODUS_SC_COIN_PRESENT && st[2] == NODUS_SC_COIN_PRESENT,
          "both present coins are PRESENT with all fields");
    CHECK(st[1] == NODUS_SC_COIN_ABSENT_NEVER_SEEN,
          "the absent key, never proven present: no conclusion");

    /* one field of the claim at a time */
    for (int field = 0; field < 6; field++) {
        nodus_sc_coin_t m[3];
        memcpy(m, coin, sizeof(m));
        switch (field) {
        case 0: m[0].amount += 1; break;
        case 1: m[0].tx_hash[17] ^= 0x04; break;
        case 2: m[0].output_index += 1; break;
        case 3: m[0].unlock_block += 1; break;
        case 4: m[0].token_id[63] ^= 0x80; break;
        default: m[0].owner[5] = (m[0].owner[5] == 'a') ? 'b' : 'a'; break;
        }
        snprintf(g_ctx, sizeof(g_ctx), "A.coins field %d changed", field);
        CHECK(nodus_sc_proof_coins(r.p, m, 3, st, &why) == NODUS_SC_RIGHT,
              "the proof is right, the claim is another coin");
        CHECK(st[0] == NODUS_SC_COIN_DIFFERENT,
              "a changed field: the leaf is not the proven one");
        CHECK(st[2] == NODUS_SC_COIN_PRESENT, "the other coin is unaffected");
    }
    /* the right id with another coin's whole leaf */
    {
        nodus_sc_coin_t m[3];
        memcpy(m, coin, sizeof(m));
        memcpy(m[0].owner, coin[2].owner, sizeof(m[0].owner));
        m[0].amount = coin[2].amount;
        memcpy(m[0].token_id, coin[2].token_id, 64);
        memcpy(m[0].tx_hash, coin[2].tx_hash, 64);
        m[0].output_index = coin[2].output_index;
        m[0].unlock_block = coin[2].unlock_block;
        snprintf(g_ctx, sizeof(g_ctx), "A.coins right id, another leaf");
        CHECK(nodus_sc_proof_coins(r.p, m, 3, st, &why) == NODUS_SC_RIGHT &&
              st[0] == NODUS_SC_COIN_DIFFERENT && st[2] == NODUS_SC_COIN_PRESENT,
              "the right id with another coin's leaf says nothing");
    }
    /* the id wrong, checked apart from the leaf */
    {
        nodus_sc_coin_t m[3];
        memcpy(m, coin, sizeof(m));
        m[0].id[0] ^= 0x01;
        snprintf(g_ctx, sizeof(g_ctx), "A.coins wrong id");
        CHECK(nodus_sc_proof_coins(r.p, m, 3, st, &why) == NODUS_SC_CALLER &&
              why == NODUS_SC_WHY_ARGUMENT, "an id that was not asked: CALLER");
        CHECK(st[0] == NODUS_SC_COIN_NOT_JUDGED &&
              st[1] == NODUS_SC_COIN_NOT_JUDGED &&
              st[2] == NODUS_SC_COIN_NOT_JUDGED, "nothing judged");
        memcpy(m, coin, sizeof(m));
        memset(m[2].owner, 'a', sizeof(m[2].owner));      /* no NUL */
        CHECK(nodus_sc_proof_coins(r.p, m, 3, st, &why) == NODUS_SC_CALLER &&
              why == NODUS_SC_WHY_ARGUMENT,
              "an owner that is not NUL-terminated: CALLER, never hashed");
        CHECK(nodus_sc_proof_coins(r.p, coin, 2, st, &why) == NODUS_SC_CALLER,
              "a count that is not the number of keys asked");
        CHECK(nodus_sc_proof_coins(NULL, coin, 3, st, &why) == NODUS_SC_CALLER,
              "NULL proof");
    }
    run_free(&r);

    /* "gone" counts only above the height the coin was proven present at */
    {
        const struct { uint64_t pph; nodus_sc_coin_state_t want; } g[] = {
            { 0,    NODUS_SC_COIN_ABSENT_NEVER_SEEN },
            { 1,    NODUS_SC_COIN_GONE },
            { 999,  NODUS_SC_COIN_GONE },
            { 1000, NODUS_SC_COIN_ABSENT_NOT_AFTER },     /* h == pph       */
            { 1001, NODUS_SC_COIN_ABSENT_NOT_AFTER },
            { 5000, NODUS_SC_COIN_ABSENT_NOT_AFTER },
        };
        CHECK(chain_run(ch, &ch->fi, 1, 8, &an, &r) == 0, "run");
        EXPECT_VERIFY(&r, NODUS_SC_RIGHT, NODUS_SC_WHY_NONE);
        CHECK(nodus_sc_proof_height(r.p) == 1000, "the proof's height is 1000");
        for (size_t i = 0; i < sizeof(g) / sizeof(g[0]); i++) {
            nodus_sc_coin_t m[3];
            memcpy(m, coin, sizeof(m));
            m[1].proven_present_height = g[i].pph;
            snprintf(g_ctx, sizeof(g_ctx), "A.gone pph %llu",
                     (unsigned long long)g[i].pph);
            CHECK(nodus_sc_proof_coins(r.p, m, 3, st, &why) == NODUS_SC_RIGHT &&
                  st[1] == g[i].want, "the state of an absent coin");
        }
        run_free(&r);
    }
    printf("  A. coins, all fields of the leaf  OK\n");
    return 0;
}

/* ═══════════════ B. names and their owner (leg 4) ═══════════════════════ */

static int group_names(chain_t *ch) {
    nodus_sc_anchor_t an = chain_anchor(ch, 0);
    run_t r;
    nodus_sc_name_state_t s;
    nodus_sc_why_t why;
    json_object *r0, *r1;
    char name0[40], name1[40], own0[129], own1[129];
    uint64_t rh0 = 0, rh1 = 0;

    snprintf(g_ctx, sizeof(g_ctx), "B.names");
    CHECK(ch->leg == 4 && ch->n_keys == 3 && ch->rec &&
          json_object_array_length(ch->rec) == 2, "the leg-4 oracle chain");
    r0 = json_object_array_get_idx(ch->rec, 0);
    r1 = json_object_array_get_idx(ch->rec, 1);
    snprintf(name0, sizeof(name0), "%s", jstr(r0, "name"));
    snprintf(name1, sizeof(name1), "%s", jstr(r1, "name"));
    snprintf(own0, sizeof(own0), "%s", jstr(r0, "owner"));
    snprintf(own1, sizeof(own1), "%s", jstr(r1, "owner"));
    CHECK(jnum(r0, "registered_height", &rh0) == 0 &&
          jnum(r1, "registered_height", &rh1) == 0 && strlen(own0) == 128,
          "records");
    CHECK(ch->key_lens[0] == strlen(name0) && ch->key_lens[2] == strlen(name1) &&
          memcmp(ch->keys[0], name0, ch->key_lens[0]) == 0 &&
          memcmp(ch->keys[2], name1, ch->key_lens[2]) == 0,
          "the records are the first and the third key");

    CHECK(chain_run(ch, &ch->fi, 4, 8, &an, &r) == 0, "run");
    EXPECT_VERIFY(&r, NODUS_SC_RIGHT, NODUS_SC_WHY_NONE);

    CHECK(nodus_sc_proof_name(r.p, 0, name0, own0, rh0, &s, &why) ==
              NODUS_SC_RIGHT && s == NODUS_SC_NAME_OWNED,
          "name 0 is owned by the oracle's owner since its height");
    CHECK(nodus_sc_proof_name(r.p, 2, name1, own1, rh1, &s, &why) ==
              NODUS_SC_RIGHT && s == NODUS_SC_NAME_OWNED, "name 2 likewise");
    {
        char absent[40];
        memcpy(absent, ch->keys[1], ch->key_lens[1]);
        absent[ch->key_lens[1]] = '\0';
        CHECK(nodus_sc_proof_name(r.p, 1, absent, own0, rh0, &s, &why) ==
                  NODUS_SC_RIGHT && s == NODUS_SC_NAME_FREE,
              "the absent name is FREE");
    }
    /* each part of the claim changed */
    {
        char own[129];
        snprintf(own, sizeof(own), "%s", own0);
        own[7] = own[7] == '0' ? '1' : '0';
        CHECK(nodus_sc_proof_name(r.p, 0, name0, own, rh0, &s, &why) ==
                  NODUS_SC_RIGHT && s == NODUS_SC_NAME_OTHER,
              "another owner");
        CHECK(nodus_sc_proof_name(r.p, 0, name0, own1, rh0, &s, &why) ==
                  NODUS_SC_RIGHT && s == NODUS_SC_NAME_OTHER,
              "the owner of the other name");
        CHECK(nodus_sc_proof_name(r.p, 0, name0, own0, rh0 + 1, &s, &why) ==
                  NODUS_SC_RIGHT && s == NODUS_SC_NAME_OTHER,
              "another registration height");
        CHECK(nodus_sc_proof_name(r.p, 0, name0, own0, rh0 - 1, &s, &why) ==
                  NODUS_SC_RIGHT && s == NODUS_SC_NAME_OTHER,
              "a registration height one lower");
    }
    /* what is not a claim about this key */
    {
        char other[40];
        snprintf(other, sizeof(other), "%s", name0);
        other[0] = other[0] == 'x' ? 'y' : 'x';
        CHECK(nodus_sc_proof_name(r.p, 0, other, own0, rh0, &s, &why) ==
                  NODUS_SC_CALLER && why == NODUS_SC_WHY_ARGUMENT &&
              s == NODUS_SC_NAME_NOT_JUDGED, "a name that is not the key");
        char upper[40];
        snprintf(upper, sizeof(upper), "%s", name0);
        upper[0] = 'X';
        CHECK(nodus_sc_proof_name(r.p, 0, upper, own0, rh0, &s, &why) ==
                  NODUS_SC_CALLER, "a name of another case is not the key");
        char badhex[129];
        snprintf(badhex, sizeof(badhex), "%s", own0);
        badhex[3] = 'G';
        CHECK(nodus_sc_proof_name(r.p, 0, name0, badhex, rh0, &s, &why) ==
                  NODUS_SC_CALLER, "an owner that is not hex");
        snprintf(badhex, sizeof(badhex), "%s", own0);
        badhex[3] = 'A';
        CHECK(nodus_sc_proof_name(r.p, 0, name0, badhex, rh0, &s, &why) ==
                  NODUS_SC_CALLER, "an owner in capitals");
        CHECK(nodus_sc_proof_name(r.p, 0, name0, "abcd", rh0, &s, &why) ==
                  NODUS_SC_CALLER, "an owner that is short");
        CHECK(nodus_sc_proof_name(r.p, 3, name0, own0, rh0, &s, &why) ==
                  NODUS_SC_CALLER, "an index past the keys");
        CHECK(nodus_sc_proof_name(r.p, 0, NULL, own0, rh0, &s, &why) ==
                  NODUS_SC_CALLER, "NULL name");
    }
    /* a leg-4 proof is not a coin proof */
    {
        nodus_sc_coin_t coin[3];
        nodus_sc_coin_state_t st[3];
        memset(coin, 0, sizeof(coin));
        CHECK(nodus_sc_proof_coins(r.p, coin, 3, st, &why) == NODUS_SC_CALLER &&
              why == NODUS_SC_WHY_LEG, "the coin check refuses a name proof");
    }
    run_free(&r);
    printf("  B. names and their owner  OK\n");
    return 0;
}

/* ═══════════════ C. the proof, one bit at a time ════════════════════════ */

static int group_bits(chain_t *ch) {
    nodus_sc_anchor_t an = chain_anchor(ch, 0);
    frame_in_t *fi = &ch->fi;
    run_t r;

    snprintf(g_ctx, sizeof(g_ctx), "C.bits");
    CHECK(ch->leg == 1, "the leg-1 chain");

    /* control: the same frame, unmodified, is right */
    CHECK(chain_run(ch, fi, 1, 8, &an, &r) == 0, "run");
    EXPECT_VERIFY(&r, NODUS_SC_RIGHT, NODUS_SC_WHY_NONE);
    run_free(&r);

    /* a trie node (the bundle): the walk refuses */
    for (size_t k = 0; k < fi->n_nodes; k++) {
        uint8_t *n = (uint8_t *)fi->nodes[k];
        n[fi->node_lens[k] / 2] ^= 0x10;
        snprintf(g_ctx, sizeof(g_ctx), "C.node %zu", k);
        CHECK(chain_run(ch, fi, 1, 8, &an, &r) == 0, "run");
        EXPECT_VERIFY(&r, NODUS_SC_BAD_NODE, NODUS_SC_WHY_TRIE_PROOF);
        run_free(&r);
        n[fi->node_lens[k] / 2] ^= 0x10;
    }
    /* the leg root */
    fi->lr[0] ^= 0x01;
    snprintf(g_ctx, sizeof(g_ctx), "C.lr");
    CHECK(chain_run(ch, fi, 1, 8, &an, &r) == 0, "run");
    EXPECT_VERIFY(&r, NODUS_SC_BAD_NODE, NODUS_SC_WHY_COMPOSITION);
    run_free(&r);
    fi->lr[0] ^= 0x01;
    /* every composition step: a leg root, the head, the last-update hash, a
     * sibling, the global leg */
    {
        struct { size_t step; int what; } m[] = {
            { 0, 1 }, { 0, 2 }, { 1, 3 }, { 1, 4 }, { 2, 5 }, { 3, 1 },
        };
        for (size_t i = 0; i < sizeof(m) / sizeof(m[0]); i++) {
            dna_v2_proof_step_t *s = &fi->steps[m[i].step];
            uint8_t *p;
            switch (m[i].what) {
            case 1: p = s->legs[1]; break;
            case 2: p = s->legs[5]; break;
            case 3: p = s->head + 20; break;
            case 4: p = s->luh; break;
            default: p = s->sib[0]; break;
            }
            p[3] ^= 0x20;
            snprintf(g_ctx, sizeof(g_ctx), "C.step %zu/%d", m[i].step,
                     m[i].what);
            CHECK(chain_run(ch, fi, 1, 8, &an, &r) == 0, "run");
            EXPECT_VERIFY(&r, NODUS_SC_BAD_NODE, NODUS_SC_WHY_COMPOSITION);
            run_free(&r);
            p[3] ^= 0x20;
        }
    }
    /* the header's app hash */
    {
        nodus_sc_anchor_t bad = an;
        bad.app_hash[63] ^= 0x01;
        snprintf(g_ctx, sizeof(g_ctx), "C.app hash");
        CHECK(chain_run(ch, fi, 1, 8, &bad, &r) == 0, "run");
        EXPECT_VERIFY(&r, NODUS_SC_BAD_NODE, NODUS_SC_WHY_COMPOSITION);
        run_free(&r);
    }
    /* the body's own claims about the keys: a true proof with a lying "res" */
    {
        snprintf(g_ctx, sizeof(g_ctx), "C.res value");
        fi->val[0][9] ^= 0x01;
        CHECK(chain_run(ch, fi, 1, 8, &an, &r) == 0, "run");
        EXPECT_VERIFY(&r, NODUS_SC_BAD_NODE, NODUS_SC_WHY_RESULT_MISMATCH);
        run_free(&r);
        fi->val[0][9] ^= 0x01;
        snprintf(g_ctx, sizeof(g_ctx), "C.res found (absent claimed present)");
        fi->found[1] = 1;
        memset(fi->val[1], 0x5C, 64);
        CHECK(chain_run(ch, fi, 1, 8, &an, &r) == 0, "run");
        EXPECT_VERIFY(&r, NODUS_SC_BAD_NODE, NODUS_SC_WHY_RESULT_MISMATCH);
        run_free(&r);
        fi->found[1] = 0;
        memset(fi->val[1], 0, 64);
        snprintf(g_ctx, sizeof(g_ctx), "C.res found (present claimed absent)");
        fi->found[0] = 0;
        CHECK(chain_run(ch, fi, 1, 8, &an, &r) == 0, "run");
        EXPECT_VERIFY(&r, NODUS_SC_BAD_NODE, NODUS_SC_WHY_RESULT_MISMATCH);
        run_free(&r);
        fi->found[0] = 1;
    }
    /* a header of another height than h + 1 */
    {
        nodus_sc_anchor_t a2 = an;
        snprintf(g_ctx, sizeof(g_ctx), "C.header height");
        a2.header_height = an.header_height + 1;
        a2.newest_verified = a2.header_height;
        CHECK(chain_run(ch, fi, 1, 8, &a2, &r) == 0, "run");
        EXPECT_VERIFY(&r, NODUS_SC_CALLER, NODUS_SC_WHY_HEADER_HEIGHT);
        run_free(&r);
        a2.header_height = an.header_height - 1;
        a2.newest_verified = an.header_height;
        CHECK(chain_run(ch, fi, 1, 8, &a2, &r) == 0, "run");
        EXPECT_VERIFY(&r, NODUS_SC_CALLER, NODUS_SC_WHY_HEADER_HEIGHT);
        run_free(&r);
    }
    /* newest_verified is any value; too old only when more than 30 above h
     * (h = 1000): below h, equal, h + 1, h + 30 accepted; h + 31 too old */
    {
        const struct { uint64_t nv; nodus_sc_class_t c; nodus_sc_why_t w; } t[] = {
            { 0,    NODUS_SC_RIGHT, NODUS_SC_WHY_NONE },
            { 900,  NODUS_SC_RIGHT, NODUS_SC_WHY_NONE },
            { 999,  NODUS_SC_RIGHT, NODUS_SC_WHY_NONE },
            { 1000, NODUS_SC_RIGHT, NODUS_SC_WHY_NONE },
            { 1001, NODUS_SC_RIGHT, NODUS_SC_WHY_NONE },
            { 1030, NODUS_SC_RIGHT, NODUS_SC_WHY_NONE },
            { 1031, NODUS_SC_TOO_OLD, NODUS_SC_WHY_AGE },
        };
        for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
            nodus_sc_anchor_t a2 = an;
            a2.newest_verified = t[i].nv;
            snprintf(g_ctx, sizeof(g_ctx), "C.newest_verified %llu",
                     (unsigned long long)t[i].nv);
            CHECK(chain_run(ch, fi, 1, 8, &a2, &r) == 0, "run");
            EXPECT_VERIFY(&r, t[i].c, t[i].w);
            run_free(&r);
        }
    }
    /* a proof of another leg: this answer is leg 1's */
    {
        const uint8_t *nk[3];
        size_t nl[3] = { 3, 3, 3 };
        static const uint8_t n3[3][3] = { {'a','b','c'}, {'d','e','f'},
                                          {'g','h','i'} };
        for (int i = 0; i < 3; i++) nk[i] = n3[i];
        snprintf(g_ctx, sizeof(g_ctx), "C.leg 1 answered as leg 4");
        CHECK(run_do(&r, fi, 4, 8, nk, nl, 3, &an) == 0, "run");
        EXPECT_VERIFY(&r, NODUS_SC_BAD_NODE, NODUS_SC_WHY_COMPOSITION);
        run_free(&r);
        snprintf(g_ctx, sizeof(g_ctx), "C.leg 1 answered as leg 5");
        CHECK(chain_run(ch, fi, 5, 8, &an, &r) == 0, "run");
        EXPECT_VERIFY(&r, NODUS_SC_BAD_NODE, NODUS_SC_WHY_COMPOSITION);
        run_free(&r);
    }
    /* what is not allowed at all */
    {
        run_t q;
        nodus_sc_why_t why;
        snprintf(g_ctx, sizeof(g_ctx), "C.arguments");
        /* read only: a proof that was verified already refuses every further
         * call, so the three refusals below would be the wrong ones */
        memset(&q, 0, sizeof(q));
        CHECK(frame_encode(fi, &q.raw, &q.raw_len) == 0 &&
              nodus_sc_proof_read(q.raw, q.raw_len, 3, 8, &q.p, &why) ==
                  NODUS_SC_RIGHT, "read");
        CHECK(nodus_sc_proof_verify(q.p, 2, ch->key_ptr, ch->key_lens, &an,
                                    &why) == NODUS_SC_CALLER &&
              why == NODUS_SC_WHY_ARGUMENT, "leg 2 is not judged here");
        {
            size_t kl[3] = { 64, 64, 63 };
            CHECK(nodus_sc_proof_verify(q.p, 1, ch->key_ptr, kl, &an, &why) ==
                      NODUS_SC_CALLER && why == NODUS_SC_WHY_ARGUMENT,
                  "a key of the wrong length for the leg");
        }
        {
            const uint8_t *dup[3] = { ch->keys[0], ch->keys[1], ch->keys[0] };
            CHECK(nodus_sc_proof_verify(q.p, 1, dup, ch->key_lens, &an,
                                        &why) == NODUS_SC_CALLER &&
                  why == NODUS_SC_WHY_ARGUMENT, "a repeated key");
        }
        CHECK(nodus_sc_proof_verify(q.p, 1, ch->key_ptr, ch->key_lens, &an,
                                    &why) == NODUS_SC_RIGHT, "then the right call");
        CHECK(nodus_sc_proof_verify(q.p, 1, ch->key_ptr, ch->key_lens, &an,
                                    &why) == NODUS_SC_CALLER,
              "a proof is verified once");
        run_free(&q);
    }
    printf("  C. one bit in each input  OK\n");
    return 0;
}

/* ═══════════════ D. the generation ═════════════════════════════════════ */

static int group_generation(chain_t *ch) {
    nodus_sc_anchor_t an = chain_anchor(ch, 0);
    frame_in_t *fi = &ch->fi;
    nodus_sc_proof_t *p = NULL;
    nodus_sc_why_t why;
    run_t r;
    uint8_t junk[64];

    snprintf(g_ctx, sizeof(g_ctx), "D.generation");
    memset(junk, 0xAB, sizeof(junk));

    /* a generation this build does not know: nothing is read */
    CHECK(nodus_sc_proof_read(junk, sizeof(junk), 3, 9, &p, &why) ==
              NODUS_SC_UNKNOWN_GENERATION && p == NULL &&
          why == NODUS_SC_WHY_GENERATION,
          "an unreadable proof from a node of generation 9");
    CHECK(nodus_sc_proof_read(junk, sizeof(junk), 3, 7, &p, &why) ==
              NODUS_SC_UNKNOWN_GENERATION && p == NULL,
          "and of generation 7 (an older one is not known either)");
    CHECK(nodus_sc_proof_read(junk, sizeof(junk), 3, -1, &p, &why) ==
              NODUS_SC_UNKNOWN_GENERATION, "a negative generation");
    /* a true proof from such a node is still not judged */
    CHECK(run_do(&r, fi, 1, 9, ch->key_ptr, ch->key_lens, ch->n_keys, &an) == 0,
          "run");
    CHECK(r.read_cls == NODUS_SC_UNKNOWN_GENERATION && r.p == NULL,
          "a proof that would verify, from a node of generation 9: not judged");
    run_free(&r);

    /* the known generation and bytes that are not a proof: the node's fault */
    CHECK(nodus_sc_proof_read(junk, sizeof(junk), 3, 8, &p, &why) ==
              NODUS_SC_BAD_NODE && p == NULL && why == NODUS_SC_WHY_DECODE,
          "unreadable bytes from a node of the known generation: BAD_NODE");
    /* the generation not given: could be a newer rule set's shape */
    CHECK(nodus_sc_proof_read(junk, sizeof(junk), 3, 0, &p, &why) ==
              NODUS_SC_NOT_READABLE && p == NULL && why == NODUS_SC_WHY_DECODE,
          "the same bytes, generation not given: NOT_READABLE");
    CHECK(nodus_sc_proof_read(NULL, 0, 3, 8, &p, &why) == NODUS_SC_CALLER,
          "NULL bytes");
    CHECK(nodus_sc_proof_read(junk, sizeof(junk), 0, 8, &p, &why) ==
              NODUS_SC_CALLER, "no keys");
    CHECK(nodus_sc_proof_read(junk, sizeof(junk), 129, 8, &p, &why) ==
              NODUS_SC_CALLER, "129 keys");

    /* a proof of a NEW SHAPE (a step this build cannot read) */
    fi->steps[1].t = 9;
    CHECK(run_do(&r, fi, 1, 9, ch->key_ptr, ch->key_lens, ch->n_keys, &an) == 0,
          "run");
    CHECK(r.read_cls == NODUS_SC_UNKNOWN_GENERATION,
          "a new shape from a node that names the newer generation");
    run_free(&r);
    CHECK(run_do(&r, fi, 1, 8, ch->key_ptr, ch->key_lens, ch->n_keys, &an) == 0,
          "run");
    CHECK(r.read_cls == NODUS_SC_BAD_NODE && r.read_why == NODUS_SC_WHY_DECODE,
          "the same shape from a node that names the known one: BAD_NODE");
    run_free(&r);
    CHECK(run_do(&r, fi, 1, 0, ch->key_ptr, ch->key_lens, ch->n_keys, &an) == 0,
          "run");
    CHECK(r.read_cls == NODUS_SC_NOT_READABLE &&
          r.read_why == NODUS_SC_WHY_DECODE,
          "and from a node that did not say: NOT_READABLE, nobody marked");
    run_free(&r);
    fi->steps[1].t = DNA_V2_PROOF_STEP_HEAD;

    /* a bad proof of the known generation, and the same without it */
    fi->lr[5] ^= 0x01;
    CHECK(run_do(&r, fi, 1, 8, ch->key_ptr, ch->key_lens, ch->n_keys, &an) == 0,
          "run");
    EXPECT_VERIFY(&r, NODUS_SC_BAD_NODE, NODUS_SC_WHY_COMPOSITION);
    run_free(&r);
    CHECK(run_do(&r, fi, 1, 0, ch->key_ptr, ch->key_lens, ch->n_keys, &an) == 0,
          "run");
    EXPECT_VERIFY(&r, NODUS_SC_NOT_READABLE, NODUS_SC_WHY_COMPOSITION);
    run_free(&r);
    fi->lr[5] ^= 0x01;

    /* a TRUE proof from a node that gave no generation is right */
    CHECK(run_do(&r, fi, 1, 0, ch->key_ptr, ch->key_lens, ch->n_keys, &an) == 0,
          "run");
    EXPECT_VERIFY(&r, NODUS_SC_RIGHT, NODUS_SC_WHY_NONE);
    run_free(&r);
    printf("  D. generation before readability  OK\n");
    return 0;
}

/* ═══════════════ E. age (9.3) ══════════════════════════════════════════ */

static int group_age(chain_t *ch) {
    frame_in_t *fi = &ch->fi;
    nodus_sc_coin_t coin[3];
    nodus_sc_coin_state_t st[3];
    nodus_sc_why_t why;
    run_t r;

    snprintf(g_ctx, sizeof(g_ctx), "E.age");
    CHECK(coin_from(json_object_array_get_idx(ch->rec, 0), &coin[0]) == 0 &&
          coin_from(json_object_array_get_idx(ch->rec, 1), &coin[2]) == 0,
          "records");
    memcpy(&coin[1], &coin[0], sizeof(coin[1]));
    memcpy(coin[1].id, ch->keys[1], 64);

    /* h = 1000; the newest verified height 1030 is exactly 30 above it */
    {
        nodus_sc_anchor_t an = chain_anchor(ch, 29);          /* 1001 + 29 */
        CHECK(an.newest_verified == 1030, "the base");
        CHECK(chain_run(ch, fi, 1, 8, &an, &r) == 0, "run");
        EXPECT_VERIFY(&r, NODUS_SC_RIGHT, NODUS_SC_WHY_NONE);
        CHECK(nodus_sc_proof_coins(r.p, coin, 3, st, &why) == NODUS_SC_RIGHT &&
              st[0] == NODUS_SC_COIN_PRESENT, "30 blocks below: accepted");
        run_free(&r);
    }
    {
        nodus_sc_anchor_t an = chain_anchor(ch, 30);          /* 1031      */
        snprintf(g_ctx, sizeof(g_ctx), "E.age 31");
        CHECK(chain_run(ch, fi, 1, 8, &an, &r) == 0, "run");
        EXPECT_VERIFY(&r, NODUS_SC_TOO_OLD, NODUS_SC_WHY_AGE);
        memset(st, 0x7F, sizeof(st));
        CHECK(nodus_sc_proof_coins(r.p, coin, 3, st, &why) == NODUS_SC_TOO_OLD &&
              why == NODUS_SC_WHY_AGE && st[0] == NODUS_SC_COIN_NOT_JUDGED &&
              st[1] == NODUS_SC_COIN_NOT_JUDGED &&
              st[2] == NODUS_SC_COIN_NOT_JUDGED,
              "31 blocks below: TOO_OLD, nothing judged");
        run_free(&r);
        /* far older */
        an = chain_anchor(ch, 100000);
        CHECK(chain_run(ch, fi, 1, 8, &an, &r) == 0, "run");
        EXPECT_VERIFY(&r, NODUS_SC_TOO_OLD, NODUS_SC_WHY_AGE);
        run_free(&r);
        /* a BAD proof that is also old is still bad: verification first */
        fi->lr[0] ^= 0x01;
        CHECK(chain_run(ch, fi, 1, 8, &an, &r) == 0, "run");
        EXPECT_VERIFY(&r, NODUS_SC_BAD_NODE, NODUS_SC_WHY_COMPOSITION);
        run_free(&r);
        fi->lr[0] ^= 0x01;
    }
    printf("  E. the 30-block age rule  OK\n");
    return 0;
}

/* ═══════════════ the generation-8 state (leg 5) ═════════════════════════ */

#define NMX 16u
#define LEG5_H 5000u

static uint8_t g_fp[NMX][64];
static uint8_t g_stranger[64];

/* the oracle's registry record (hf9_kat.json leg_vectors, leg 5) */
static dna_v2_storage_node_row_t g_oracle_row;
static uint8_t g_oracle_value[64];

typedef struct { uint8_t param; uint64_t v, eff, cb, nonce; } ccs_t;

/* the testnet's own chain-config rows and the root its trie leg 13
 * committed (read from a Foundation node's database on 2026-12-23: rows at
 * height 1,413,975, root at 1,413,978) — the constants of
 * test_storage_assign_verify group L */
static const ccs_t LIVE[] = {
    {   5, 121ull, 0, 0, 0 },
    {   6, 100000000000ull, 0, 0, 0 },
    {   7, 1ull, 1500, 724, 1980771494588068932ull },
    {   8, 1ull, 2926, 2206, 7973353520363966141ull },
    {   9, 4962894749133920991ull, 3151, 2431, 3286722164864720367ull },
    {  14, 188948158701949959ull, 79757, 62425, 3248667106952082860ull },
    {  17, 1ull, 300722, 299994, 2471212193228800031ull },
    {  18, 7217855907516077065ull, 176100, 175307, 6674656421458699480ull },
    {  21, 10000000000000ull, 308573, 307845, 5140527955530368721ull },
    {  22, 8019891019285098644ull, 282684, 281957, 1321356526131392975ull },
    {  23, 7607927450973511004ull, 306911, 306182, 8159776332426964013ull },
    {  24, 2239036617079959109ull, 639200, 621821, 5665031622164076501ull },
    {  26, 8205476130458692126ull, 1190000, 1163263, 1568974446859298842ull },
    {  27, 2046839542645648332ull, 1208000, 1190570, 6653742726583764085ull },
    { 200, 6307200ull, 0, 0, 0 },
    { 201, 100000000ull, 0, 0, 0 },
    { 202, 720ull, 0, 0, 0 },
};
#define N_LIVE (sizeof(LIVE) / sizeof(LIVE[0]))
static const uint8_t LIVE_ROOT[64] = {
    0xb2,0x92,0x11,0x7f,0xf9,0xf0,0x25,0x90,0x7e,0x8f,0x2d,0x00,0x3f,0xa0,0x98,0x45,
    0x08,0x16,0x59,0x49,0x6d,0x6d,0x4c,0x96,0x13,0x1e,0xf3,0xf4,0xf7,0x24,0x39,0xf5,
    0xde,0xae,0xe4,0xf8,0x68,0xe7,0x78,0xb8,0xf2,0x35,0x31,0x52,0x81,0x51,0x43,0xf9,
    0x2b,0xbe,0x1f,0xb4,0xf6,0x46,0x60,0x58,0x46,0x87,0xdc,0x43,0x9c,0xb6,0x36,0x2a,
};

/* the in-memory node store of the registry trie */
typedef struct { uint8_t d[64]; uint8_t *rlp; size_t n; } mnode_t;
typedef struct { mnode_t *v; size_t n, cap; } mstore_t;

static int ms_get(void *ctx, const uint8_t dg[64], uint8_t **rlp, size_t *len) {
    mstore_t *s = ctx;
    for (size_t i = 0; i < s->n; i++)
        if (memcmp(s->v[i].d, dg, 64) == 0) {
            uint8_t *c = malloc(s->v[i].n);
            if (!c) return -2;
            memcpy(c, s->v[i].rlp, s->v[i].n);
            *rlp = c;
            *len = s->v[i].n;
            return 0;
        }
    return 1;
}

static int ms_put(void *ctx, const uint8_t dg[64], const uint8_t *rlp,
                  size_t len) {
    mstore_t *s = ctx;
    for (size_t i = 0; i < s->n; i++)
        if (memcmp(s->v[i].d, dg, 64) == 0) return 0;
    if (s->n == s->cap) {
        size_t nc = s->cap ? s->cap * 2 : 64;
        mnode_t *nv = realloc(s->v, nc * sizeof(*nv));
        if (!nv) return -2;
        s->v = nv;
        s->cap = nc;
    }
    s->v[s->n].rlp = malloc(len);
    if (!s->v[s->n].rlp) return -2;
    memcpy(s->v[s->n].rlp, rlp, len);
    memcpy(s->v[s->n].d, dg, 64);
    s->v[s->n].n = len;
    s->n++;
    return 0;
}

static void ms_free(mstore_t *s) {
    for (size_t i = 0; i < s->n; i++) free(s->v[i].rlp);
    free(s->v);
    memset(s, 0, sizeof(*s));
}

static void row_to_bytes(const dna_v2_storage_node_row_t *r, uint8_t *p) {
    memcpy(p, r->node_fp, 64);
    memcpy(p + 64, r->payee_fp, 64);
    put_be64(r->bond, p + 128);
    p[136] = r->status;
    put_be64(r->registered_height, p + 137);
    put_be64(r->exit_height, p + 145);
    put_be32(r->fail_streak, p + 153);
    put_be64(r->grace_until, p + 157);
}

static const uint8_t *node_fp_of(unsigned i) {
    return i == 0 ? g_oracle_row.node_fp : g_fp[i];
}

static void node_row(unsigned i, dna_v2_storage_node_row_t *r) {
    if (i == 0) { *r = g_oracle_row; return; }
    memset(r, 0, sizeof(*r));
    memcpy(r->node_fp, g_fp[i], 64);
    memset(r->payee_fp, (int)(0x50 + (i & 0x0f)), 64);
    r->bond = 1000u + i;
    r->status = DNA_V2_STORAGE_ACTIVE;
    r->registered_height = 1u + i;
    r->fail_streak = i % 3u;
    r->grace_until = i % 4u;
}

/* a set of the state */
typedef struct {
    uint64_t epoch;
    unsigned first, count;
    int      no_header;       /* members of this epoch have no header row    */
    int      bad_hash;        /* the header's S(H) is corrupted              */
} setspec_t;

typedef struct {
    setspec_t set[5];
    size_t    nset;
    int       omit_row;       /* -1, or the index (0..2) of an asked key whose
                               * registry row the node leaves out            */
    unsigned  asked_member;   /* the second asked key: node index            */
} spec5_t;

typedef struct {
    uint8_t *members, *sets, *cc, *reg;
    size_t   members_len, sets_len, cc_len, reg_len;
    frame_in_t *fi;
    uint8_t **node_own;
    const uint8_t **np;
    size_t  *nl;
    size_t   n_nodes;
    uint8_t  asked[3][64];
    uint8_t *asked_p[3];
    size_t   asked_l[3];
    unsigned asked_idx[3];    /* node index or NMX for the stranger          */
    nodus_sc_anchor_t an;
    /* what the newest set must give */
    size_t   exp_n;
    uint8_t  exp_fp[NMX][64];
    uint32_t exp_fs[NMX];
    uint64_t exp_epoch;
} fx5_t;

static void fx5_free(fx5_t *f) {
    free(f->members); free(f->sets); free(f->cc); free(f->reg);
    for (size_t i = 0; i < f->n_nodes; i++) free(f->node_own[i]);
    free(f->node_own); free(f->np); free(f->nl); free(f->fi);
    memset(f, 0, sizeof(*f));
}

static uint32_t fs_of(unsigned idx) { return idx % 5u == 2u ? 3u : 0u; }

/* insertion sort of node indices by key hash */
static void sort_by_fp(unsigned *idx, size_t n) {
    for (size_t i = 1; i < n; i++)
        for (size_t j = i; j > 0 &&
             memcmp(node_fp_of(idx[j - 1]), node_fp_of(idx[j]), 64) > 0; j--) {
            unsigned t = idx[j]; idx[j] = idx[j - 1]; idx[j - 1] = t;
        }
}

static int fx5_make(fx5_t *f, const spec5_t *sp) {
    const uint64_t h = LEG5_H;
    size_t total = 0, nhdr = 0;
    memset(f, 0, sizeof(*f));
    f->fi = calloc(1, sizeof(*f->fi));
    if (!f->fi) return -1;

    for (size_t i = 0; i < sp->nset; i++) {
        total += sp->set[i].count;
        if (!sp->set[i].no_header) nhdr++;
    }
    f->members = malloc((total ? total : 1) * NODUS_SA_MEMBER_ROW_LEN);
    f->sets = malloc((nhdr ? nhdr : 1) * NODUS_SA_SETHDR_ROW_LEN);
    dna_v2_stmem_row_t *mr = malloc((total ? total : 1) * sizeof(*mr));
    uint64_t *he = malloc((nhdr ? nhdr : 1) * sizeof(*he));
    uint8_t (*hh)[64] = malloc((nhdr ? nhdr : 1) * 64);
    if (!f->members || !f->sets || !mr || !he || !hh) return -1;
    size_t mi = 0, hi = 0;
    for (size_t s = 0; s < sp->nset; s++) {
        const setspec_t *ss = &sp->set[s];
        unsigned order[NMX];
        uint8_t (*fps)[64] = malloc((ss->count ? ss->count : 1) * 64);
        if (!fps) return -1;
        for (unsigned i = 0; i < ss->count; i++) order[i] = ss->first + i;
        sort_by_fp(order, ss->count);
        for (unsigned i = 0; i < ss->count; i++) {
            uint8_t *p = f->members + mi * NODUS_SA_MEMBER_ROW_LEN;
            put_be64(ss->epoch, p);
            memcpy(p + 8, node_fp_of(order[i]), 64);
            put_be32(fs_of(order[i]), p + 72);
            put_be64(0, p + 76);
            mr[mi].epoch_start = ss->epoch;
            memcpy(mr[mi].node_fp, node_fp_of(order[i]), 64);
            mr[mi].fail_streak = fs_of(order[i]);
            mr[mi].grace_until = 0;
            memcpy(fps[i], node_fp_of(order[i]), 64);
            mi++;
        }
        if (!ss->no_header) {
            uint8_t sh[64];
            if (dna_v2_storage_set_hash_lim(ss->epoch,
                    (const uint8_t (*)[64])fps, ss->count,
                    DNA_V2_STORAGE_SET_LIMIT_GEN6, sh) != 0) return -1;
            if (ss->bad_hash) sh[0] ^= 0x01;
            he[hi] = ss->epoch;
            memcpy(hh[hi], sh, 64);
            put_be64(ss->epoch, f->sets + hi * NODUS_SA_SETHDR_ROW_LEN);
            memcpy(f->sets + hi * NODUS_SA_SETHDR_ROW_LEN + 8, sh, 64);
            hi++;
        }
        if (s + 1 == sp->nset) {         /* the newest set (last in order) */
            f->exp_epoch = ss->epoch;
            f->exp_n = ss->count;
            for (unsigned i = 0; i < ss->count; i++) {
                memcpy(f->exp_fp[i], node_fp_of(order[i]), 64);
                f->exp_fs[i] = fs_of(order[i]);
            }
        }
        free(fps);
    }
    f->members_len = total * NODUS_SA_MEMBER_ROW_LEN;
    f->sets_len = nhdr * NODUS_SA_SETHDR_ROW_LEN;
    uint8_t stmem_root[64], sets_root[64];
    if (dna_v2_stmem_root(mr, total, stmem_root) != 0 ||
        dna_v2_storage_sets_root(he, (const uint8_t (*)[64])hh, nhdr,
                                 sets_root) != 0)
        return -1;
    free(mr); free(he); free(hh);

    /* the chain's settings: the testnet's rows, its committed root */
    f->cc = malloc(N_LIVE * NODUS_SA_CHAINCFG_ROW_LEN);
    if (!f->cc) return -1;
    for (size_t i = 0; i < N_LIVE; i++) {
        uint8_t *p = f->cc + i * NODUS_SA_CHAINCFG_ROW_LEN;
        p[0] = LIVE[i].param;
        put_be64(LIVE[i].v, p + 1);
        put_be64(LIVE[i].eff, p + 9);
        put_be64(LIVE[i].cb, p + 17);
        put_be64(LIVE[i].nonce, p + 25);
    }
    f->cc_len = N_LIVE * NODUS_SA_CHAINCFG_ROW_LEN;

    /* the registry: 12 nodes (node 0 is the oracle's row) */
    mstore_t ms;
    uint8_t reg_root[64];
    {
        evm_trie_store_t st;
        uint8_t empty[64];
        evm_trie_t *t = NULL;
        memset(&ms, 0, sizeof(ms));
        st.ctx = &ms; st.get = ms_get; st.put = ms_put;
        if (evm_trie_empty_root(empty) != 0 ||
            evm_trie_open(&st, empty, &t) != 0) return -1;
        for (unsigned i = 0; i < 12; i++) {
            dna_v2_storage_node_row_t r;
            uint8_t leaf[64];
            node_row(i, &r);
            if (i == 0) memcpy(leaf, g_oracle_value, 64);
            else if (dna_v2_storage_node_leaf_hash(&r, leaf) != 0) return -1;
            if (evm_trie_set(t, r.node_fp, 64, leaf, 64) != 0) return -1;
        }
        if (evm_trie_commit(t, reg_root) != 0) return -1;
        evm_trie_close(t);
    }
    /* the asked keys, ascending: node 0 (the oracle's), the member, a stranger */
    {
        const uint8_t *a[3] = { node_fp_of(0), node_fp_of(sp->asked_member),
                                g_stranger };
        unsigned id[3] = { 0, sp->asked_member, NMX };
        for (int i = 1; i < 3; i++)
            for (int j = i; j > 0 && memcmp(a[j - 1], a[j], 64) > 0; j--) {
                const uint8_t *tp = a[j]; a[j] = a[j - 1]; a[j - 1] = tp;
                unsigned tu = id[j]; id[j] = id[j - 1]; id[j - 1] = tu;
            }
        evm_trie_store_t st;
        evm_trie_proof_set_t set = {0};
        st.ctx = &ms; st.get = ms_get; st.put = ms_put;
        f->reg = malloc(3 * NODUS_SA_REGISTRY_ROW_LEN);
        if (!f->reg) return -1;
        for (int i = 0; i < 3; i++) {
            uint8_t path[64];
            memcpy(f->asked[i], a[i], 64);
            f->asked_p[i] = f->asked[i];
            f->asked_l[i] = 64;
            f->asked_idx[i] = id[i];
            if (evm_trie_proof_path_of_key(a[i], 64, path) != 0 ||
                evm_trie_prove_path(&st, reg_root, path, &set) != 0) return -1;
            if (id[i] < 12 && sp->omit_row != i) {
                dna_v2_storage_node_row_t r;
                node_row(id[i], &r);
                row_to_bytes(&r, f->reg + f->reg_len);
                f->reg_len += NODUS_SA_REGISTRY_ROW_LEN;
            }
        }
        if (evm_trie_proof_set_finish(&set) != 0) return -1;
        f->n_nodes = set.n;
        f->node_own = calloc(set.n + 1, sizeof(*f->node_own));
        f->np = calloc(set.n + 1, sizeof(*f->np));
        f->nl = calloc(set.n + 1, sizeof(*f->nl));
        if (!f->node_own || !f->np || !f->nl) return -1;
        for (size_t i = 0; i < set.n; i++) {
            f->node_own[i] = malloc(set.v[i].len);
            if (!f->node_own[i]) return -1;
            memcpy(f->node_own[i], set.v[i].rlp, set.v[i].len);
            f->np[i] = f->node_own[i];
            f->nl[i] = set.v[i].len;
        }
        evm_trie_proof_set_free(&set);
        ms_free(&ms);
    }

    /* the composition: legs, a synthetic SYSTEM head, the leg-5 chain */
    {
        uint8_t core[7][64], stor[4][64], sys[16][64], luh[1][64];
        dna_v2_domain_head_t head;
        dna_v2_proof_legs_t in;
        uint8_t lr[64], app[64];
        size_t n_steps = 0;

        for (int i = 0; i < 7; i++) memset(core[i], 0x10 + i, 64);
        for (int i = 0; i < 16; i++) memset(sys[i], 0x40 + i, 64);
        memcpy(stor[0], reg_root, 64);
        memcpy(stor[1], sets_root, 64);
        memset(stor[2], 0xA5, 64);
        memset(stor[3], 0xB3, 64);
        memcpy(sys[2], LIVE_ROOT, 64);               /* the chain's settings */
        memcpy(sys[11], stmem_root, 64);
        if (dna_v2_storage_root_v3(stor[0], stor[1], stor[2], stor[3],
                                   sys[8]) != 0) return -1;
        memset(&head, 0, sizeof(head));
        head.domain_id = DNA_DOMAIN_SYSTEM;
        head.domain_height = h;
        head.last_updated_global_height = h;
        head.ruleset_version = 14;
        head.status = (uint8_t)DNA_DOMST_ACTIVE;
        if (dna_v2_system_root_v9(sys[0], sys[1], sys[2], sys[3], sys[4],
                sys[5], sys[6], sys[7], sys[8], sys[9], sys[10], sys[11],
                sys[12], sys[13], sys[14], sys[15],
                head.domain_state_root) != 0) return -1;
        memset(luh[0], 0x77, 64);
        memset(&in, 0, sizeof(in));
        in.core = (const uint8_t (*)[64])core;
        in.stor = (const uint8_t (*)[64])stor;
        in.sys = (const uint8_t (*)[64])sys;
        in.heads = &head;
        in.luh = (const uint8_t (*)[64])luh;
        in.n_heads = 1;
        memset(in.replay, 0x88, 64);
        in.sys_v8 = 1;
        in.sys_v9 = 1;
        if (dna_v2_state_proof_cp_build(5, &in, f->fi->steps, &n_steps, lr,
                                        app) != 0 ||
            memcmp(lr, reg_root, 64) != 0) return -1;
        f->fi->n_steps = n_steps;
        memcpy(f->fi->lr, lr, 64);
        f->an.header_height = h + 1;
        memcpy(f->an.app_hash, app, 64);
        f->an.newest_verified = h + 1;
    }
    f->fi->h = h;
    f->fi->nodes = f->np;
    f->fi->node_lens = f->nl;
    f->fi->n_nodes = f->n_nodes;
    f->fi->n_res = 3;
    /* the per-key results of the body: what the walk proves, which is what
     * an honest node says: present for the two registered keys */
    for (int i = 0; i < 3; i++) {
        f->fi->found[i] = f->asked_idx[i] < 12;
        if (f->fi->found[i]) {
            dna_v2_storage_node_row_t r;
            node_row(f->asked_idx[i], &r);
            if (f->asked_idx[i] == 0) memcpy(f->fi->val[i], g_oracle_value, 64);
            else if (dna_v2_storage_node_leaf_hash(&r, f->fi->val[i]) != 0)
                return -1;
        }
    }
    return 0;
}

static void spec5_default(spec5_t *s) {
    memset(s, 0, sizeof(*s));
    s->omit_row = -1;
    s->asked_member = 3;
    /* three frozen sets: members 0..7, 0..9 (node 6 is in all of them), and
     * 2..12 (the newest, eleven members) */
    s->set[0] = (setspec_t){ 3000, 0, 8, 0, 0 };
    s->set[1] = (setspec_t){ 4000, 0, 10, 0, 0 };
    s->set[2] = (setspec_t){ 5000, 2, 10, 0, 0 };
    s->nset = 3;
}

/* verify the leg-5 proof of a fixture; the proof stays for the caller */
static int fx5_verify(const fx5_t *f, run_t *r, int node_gen) {
    return run_do(r, f->fi, 5, node_gen, (const uint8_t *const *)f->asked_p,
                  f->asked_l, 3, &f->an);
}

/* ═══════════════ F. registry rows with the owner ════════════════════════ */

static int group_registry(void) {
    spec5_t sp;
    fx5_t f;
    run_t r;
    nodus_sc_reg_t out[3];
    nodus_sc_why_t why;
    nodus_sc_rows_t rows;

    snprintf(g_ctx, sizeof(g_ctx), "F.registry");
    spec5_default(&sp);
    CHECK(fx5_make(&f, &sp) == 0, "fixture builds");
    CHECK(fx5_verify(&f, &r, 8) == 0, "run");
    EXPECT_VERIFY(&r, NODUS_SC_RIGHT, NODUS_SC_WHY_NONE);

    rows = (nodus_sc_rows_t){ f.reg, f.reg_len, LEG5_H };
    CHECK(nodus_sc_proof_registry(r.p, &rows, out, 3, &why) == NODUS_SC_RIGHT,
          "honest registry rows");
    for (int i = 0; i < 3; i++) {
        CHECK(memcmp(out[i].fp, f.asked[i], 64) == 0, "the key asked");
        if (f.asked_idx[i] == NMX) {
            CHECK(out[i].state == NODUS_SC_REG_NOT_REGISTERED,
                  "the stranger is proven absent");
        } else {
            dna_v2_storage_node_row_t want;
            node_row(f.asked_idx[i], &want);
            CHECK(out[i].state == NODUS_SC_REG_PROVEN, "a registered node");
            CHECK(memcmp(out[i].row.payee_fp, want.payee_fp, 64) == 0 &&
                  out[i].row.bond == want.bond &&
                  out[i].row.status == want.status &&
                  out[i].row.registered_height == want.registered_height,
                  "its row, with the owner");
        }
    }
    /* the oracle's row: the owner is the oracle's payee */
    for (int i = 0; i < 3; i++)
        if (f.asked_idx[i] == 0)
            CHECK(memcmp(out[i].row.payee_fp, g_oracle_row.payee_fp, 64) == 0 &&
                  out[i].state == NODUS_SC_REG_PROVEN,
                  "the oracle's registry leaf matches this build's leaf");

    /* a row changed by one bit, at the proof's height and at another one */
    {
        struct { size_t off; const char *what; } bits[] = {
            { 64 + 5, "owner (payee)" }, { 128 + 3, "bond" },
            { 136, "status (to another valid one)" },
            { 137 + 2, "registered height" }, { 153 + 1, "fail streak" },
        };
        size_t r0 = 0;                       /* the first row in the list */
        for (size_t i = 0; i < sizeof(bits) / sizeof(bits[0]); i++) {
            uint8_t *row = f.reg + r0 * NODUS_SA_REGISTRY_ROW_LEN;
            uint8_t save = row[bits[i].off];
            row[bits[i].off] = bits[i].off == 136 ? (uint8_t)(save == 1 ? 3 : 1)
                                                  : (uint8_t)(save ^ 0x01);
            snprintf(g_ctx, sizeof(g_ctx), "F.row bit %s", bits[i].what);
            rows = (nodus_sc_rows_t){ f.reg, f.reg_len, LEG5_H };
            CHECK(nodus_sc_proof_registry(r.p, &rows, out, 3, &why) ==
                      NODUS_SC_BAD_NODE &&
                  why == NODUS_SC_WHY_REGISTRY_ROW,
                  "a changed row at the proof's height: BAD_NODE");
            rows.h = LEG5_H + 1;
            CHECK(nodus_sc_proof_registry(r.p, &rows, out, 3, &why) ==
                      NODUS_SC_ASK_AGAIN && why == NODUS_SC_WHY_REGISTRY_ROW,
                  "the same row of another height: ASK_AGAIN, nobody marked");
            CHECK(out[0].state == 0 && out[1].state == 0 && out[2].state == 0,
                  "a refusal leaves no result behind");
            row[bits[i].off] = save;
        }
    }
    /* the other shapes */
    snprintf(g_ctx, sizeof(g_ctx), "F.shapes");
    rows = (nodus_sc_rows_t){ f.reg, f.reg_len - 1, LEG5_H };
    CHECK(nodus_sc_proof_registry(r.p, &rows, out, 3, &why) ==
              NODUS_SC_BAD_NODE && why == NODUS_SC_WHY_ROWS_SHAPE,
          "a list that is not a whole number of rows");
    {
        uint8_t *sw = malloc(f.reg_len);
        CHECK(sw != NULL, "alloc");
        memcpy(sw, f.reg + NODUS_SA_REGISTRY_ROW_LEN, NODUS_SA_REGISTRY_ROW_LEN);
        memcpy(sw + NODUS_SA_REGISTRY_ROW_LEN, f.reg, NODUS_SA_REGISTRY_ROW_LEN);
        rows = (nodus_sc_rows_t){ sw, 2 * NODUS_SA_REGISTRY_ROW_LEN, LEG5_H };
        CHECK(nodus_sc_proof_registry(r.p, &rows, out, 3, &why) ==
                  NODUS_SC_BAD_NODE && why == NODUS_SC_WHY_ROWS_ORDER,
              "two rows swapped");
        free(sw);
    }
    {
        /* one row alone, so no ordering rule can be the cause */
        uint8_t row[NODUS_SA_REGISTRY_ROW_LEN];
        dna_v2_storage_node_row_t x;
        node_row(7, &x);                       /* registered, not asked */
        row_to_bytes(&x, row);
        rows = (nodus_sc_rows_t){ row, sizeof(row), LEG5_H };
        CHECK(nodus_sc_proof_registry(r.p, &rows, out, 3, &why) ==
                  NODUS_SC_BAD_NODE && why == NODUS_SC_WHY_ROWS_ORDER,
              "a row of a key that was not asked");
    }
    {
        uint8_t *rr = malloc(f.reg_len);
        CHECK(rr != NULL, "alloc");
        memcpy(rr, f.reg, f.reg_len);
        rr[136] = 0;                            /* status 0 is invalid */
        rows = (nodus_sc_rows_t){ rr, f.reg_len, LEG5_H };
        CHECK(nodus_sc_proof_registry(r.p, &rows, out, 3, &why) ==
                  NODUS_SC_BAD_NODE && why == NODUS_SC_WHY_ROWS_RANGE,
              "a status of 0");
        free(rr);
    }
    {   /* a row for the proven-absent key */
        uint8_t *rr = malloc(f.reg_len + NODUS_SA_REGISTRY_ROW_LEN);
        dna_v2_storage_node_row_t x;
        CHECK(rr != NULL, "alloc");
        node_row(5, &x);
        memcpy(x.node_fp, g_stranger, 64);
        /* put it in ascending position among the rows */
        size_t n = f.reg_len / NODUS_SA_REGISTRY_ROW_LEN, w = 0, placed = 0;
        for (size_t i = 0; i < n; i++) {
            const uint8_t *src = f.reg + i * NODUS_SA_REGISTRY_ROW_LEN;
            if (!placed && memcmp(g_stranger, src, 64) < 0) {
                row_to_bytes(&x, rr + w); w += NODUS_SA_REGISTRY_ROW_LEN;
                placed = 1;
            }
            memcpy(rr + w, src, NODUS_SA_REGISTRY_ROW_LEN);
            w += NODUS_SA_REGISTRY_ROW_LEN;
        }
        if (!placed) { row_to_bytes(&x, rr + w); w += NODUS_SA_REGISTRY_ROW_LEN; }
        rows = (nodus_sc_rows_t){ rr, w, LEG5_H };
        CHECK(nodus_sc_proof_registry(r.p, &rows, out, 3, &why) ==
                  NODUS_SC_BAD_NODE && why == NODUS_SC_WHY_REGISTRY_ROW,
              "a row for a key the proof says is absent");
        free(rr);
    }
    CHECK(nodus_sc_proof_registry(r.p, &rows, out, 2, &why) == NODUS_SC_CALLER,
          "an output list that is not the keys' count");
    CHECK(nodus_sc_proof_registry(r.p, NULL, out, 3, &why) == NODUS_SC_CALLER,
          "NULL rows");
    run_free(&r);
    fx5_free(&f);

    /* a row left out: UNKNOWN, never absent */
    for (int om = 0; om < 3; om++) {
        spec5_default(&sp);
        sp.omit_row = om;
        CHECK(fx5_make(&f, &sp) == 0, "fixture builds");
        CHECK(fx5_verify(&f, &r, 8) == 0, "run");
        EXPECT_VERIFY(&r, NODUS_SC_RIGHT, NODUS_SC_WHY_NONE);
        rows = (nodus_sc_rows_t){ f.reg, f.reg_len, LEG5_H };
        snprintf(g_ctx, sizeof(g_ctx), "F.omit %d", om);
        CHECK(nodus_sc_proof_registry(r.p, &rows, out, 3, &why) ==
              NODUS_SC_RIGHT, "rows with one left out");
        for (int i = 0; i < 3; i++) {
            if (f.asked_idx[i] == NMX)
                CHECK(out[i].state == NODUS_SC_REG_NOT_REGISTERED, "stranger");
            else if (i == om)
                CHECK(out[i].state == NODUS_SC_REG_UNKNOWN,
                      "present but its row left out: UNKNOWN, not absent");
            else
                CHECK(out[i].state == NODUS_SC_REG_PROVEN, "the others");
        }
        run_free(&r);
        fx5_free(&f);
    }
    printf("  F. registry rows with the owner  OK\n");
    return 0;
}

/* ═══════════════ G. storage members and set headers ═════════════════════ */

static int members_expect(const fx5_t *f, const nodus_sc_members_t *m) {
    if (!m->have_set || m->epoch_start != f->exp_epoch || m->n != f->exp_n)
        return 0;
    for (size_t i = 0; i < m->n; i++)
        if (memcmp(m->fp[i], f->exp_fp[i], 64) != 0 ||
            m->fail_streak[i] != f->exp_fs[i]) return 0;
    return 1;
}

/* build a fixture from `sp`, verify it and ask for the members; the proof
 * and the rows stay with the caller */
static int g_case(const char *name, const spec5_t *sp, uint64_t members_h,
                  uint64_t sets_h, nodus_sc_class_t want,
                  nodus_sc_why_t want_why, int expect_members) {
    fx5_t f;
    run_t r;
    nodus_sc_members_t m;
    nodus_sc_rows_t mr, sr;
    nodus_sc_why_t why = NODUS_SC_WHY_NONE;
    nodus_sc_class_t c;

    snprintf(g_ctx, sizeof(g_ctx), "G.%s", name);
    CHECK(fx5_make(&f, sp) == 0, "fixture builds");
    CHECK(fx5_verify(&f, &r, 8) == 0, "run");
    EXPECT_VERIFY(&r, NODUS_SC_RIGHT, NODUS_SC_WHY_NONE);
    mr = (nodus_sc_rows_t){ f.members, f.members_len, members_h };
    sr = (nodus_sc_rows_t){ f.sets, f.sets_len, sets_h };
    c = nodus_sc_proof_members(r.p, &mr, &sr, &m, &why);
    if (c != want || why != want_why) {
        say("members", c, why);
        fprintf(stderr, "  expected %s / %s [%s]\n", nodus_sc_class_name(want),
                nodus_sc_why_name(want_why), g_ctx);
        run_free(&r);
        fx5_free(&f);
        return 1;
    }
    g_checks++;
    if (want == NODUS_SC_RIGHT && expect_members) {
        CHECK(members_expect(&f, &m), "the newest set's members, in order");
    }
    if (want != NODUS_SC_RIGHT) {
        CHECK(!m.have_set && m.n == 0 && m.fp == NULL,
              "a refusal leaves nothing behind");
    }
    nodus_sc_members_free(&m);
    run_free(&r);
    fx5_free(&f);
    return 0;
}

static int group_members(void) {
    spec5_t sp;

    spec5_default(&sp);
    if (g_case("honest", &sp, LEG5_H, LEG5_H, NODUS_SC_RIGHT,
               NODUS_SC_WHY_NONE, 1)) return 1;
    /* an unchanged list labelled with another height hashes to the proven
     * root: it IS the rows of the proof's height */
    if (g_case("unchanged rows, another height", &sp, LEG5_H + 7, LEG5_H + 9,
               NODUS_SC_RIGHT, NODUS_SC_WHY_NONE, 1)) return 1;

    /* the newest set is EMPTY while an older one has members: nobody enters */
    spec5_default(&sp);
    sp.set[2] = (setspec_t){ 5000, 0, 0, 0, 0 };
    if (g_case("newest set empty", &sp, LEG5_H, LEG5_H, NODUS_SC_RIGHT,
               NODUS_SC_WHY_NONE, 1)) return 1;
    {
        fx5_t f;
        run_t r;
        nodus_sc_members_t m;
        nodus_sc_rows_t mr, sr;
        nodus_sc_why_t why;
        snprintf(g_ctx, sizeof(g_ctx), "G.newest set empty (detail)");
        CHECK(fx5_make(&f, &sp) == 0, "fixture builds");
        CHECK(fx5_verify(&f, &r, 8) == 0, "run");
        mr = (nodus_sc_rows_t){ f.members, f.members_len, LEG5_H };
        sr = (nodus_sc_rows_t){ f.sets, f.sets_len, LEG5_H };
        CHECK(nodus_sc_proof_members(r.p, &mr, &sr, &m, &why) ==
              NODUS_SC_RIGHT, "members");
        CHECK(m.have_set && m.epoch_start == 5000 && m.n == 0 &&
              m.fp == NULL,
              "the highest epoch has a header and no members: no node enters, "
              "the older sets' members are not used");
        nodus_sc_members_free(&m);
        run_free(&r);
        fx5_free(&f);
    }
    /* no header and no member at all */
    spec5_default(&sp);
    sp.nset = 0;
    {
        fx5_t f;
        run_t r;
        nodus_sc_members_t m;
        nodus_sc_rows_t mr, sr;
        nodus_sc_why_t why;
        snprintf(g_ctx, sizeof(g_ctx), "G.no set at all");
        CHECK(fx5_make(&f, &sp) == 0, "fixture builds");
        CHECK(fx5_verify(&f, &r, 8) == 0, "run");
        mr = (nodus_sc_rows_t){ f.members, f.members_len, LEG5_H };
        sr = (nodus_sc_rows_t){ f.sets, f.sets_len, LEG5_H };
        CHECK(f.members_len == 0 && f.sets_len == 0, "empty lists");
        CHECK(nodus_sc_proof_members(r.p, &mr, &sr, &m, &why) ==
              NODUS_SC_RIGHT && !m.have_set && m.n == 0,
              "no set header: no set, nothing enters");
        nodus_sc_members_free(&m);
        run_free(&r);
        fx5_free(&f);
    }
    /* a node in two sets appears once, in the newest */
    spec5_default(&sp);                           /* node 6 is in all three */
    {
        fx5_t f;
        run_t r;
        nodus_sc_members_t m;
        nodus_sc_rows_t mr, sr;
        nodus_sc_why_t why;
        size_t seen = 0;
        snprintf(g_ctx, sizeof(g_ctx), "G.a node in two sets");
        CHECK(fx5_make(&f, &sp) == 0, "fixture builds");
        CHECK(fx5_verify(&f, &r, 8) == 0, "run");
        mr = (nodus_sc_rows_t){ f.members, f.members_len, LEG5_H };
        sr = (nodus_sc_rows_t){ f.sets, f.sets_len, LEG5_H };
        CHECK(nodus_sc_proof_members(r.p, &mr, &sr, &m, &why) ==
              NODUS_SC_RIGHT, "members");
        for (size_t i = 0; i < m.n; i++)
            if (memcmp(m.fp[i], node_fp_of(6), 64) == 0) seen++;
        CHECK(seen == 1 && m.n == 10, "node 6 is in three sets and listed once");
        for (size_t i = 1; i < m.n; i++)
            CHECK(memcmp(m.fp[i - 1], m.fp[i], 64) < 0, "ascending, no repeat");
        nodus_sc_members_free(&m);
        run_free(&r);
        fx5_free(&f);
    }

    /* rows of another height that changed the list: ask again; the same
     * rows labelled with the proof's height: the node is bad */
    {
        fx5_t f;
        run_t r;
        nodus_sc_members_t m;
        nodus_sc_rows_t mr, sr;
        nodus_sc_why_t why;
        spec5_default(&sp);
        snprintf(g_ctx, sizeof(g_ctx), "G.rows of two heights");
        CHECK(fx5_make(&f, &sp) == 0, "fixture builds");
        CHECK(fx5_verify(&f, &r, 8) == 0, "run");
        /* the member list loses a row: it no longer hashes to the root */
        mr = (nodus_sc_rows_t){ f.members,
                                f.members_len - NODUS_SA_MEMBER_ROW_LEN,
                                LEG5_H + 1 };
        sr = (nodus_sc_rows_t){ f.sets, f.sets_len, LEG5_H };
        CHECK(nodus_sc_proof_members(r.p, &mr, &sr, &m, &why) ==
                  NODUS_SC_ASK_AGAIN && why == NODUS_SC_WHY_ROOT_MEMBERS,
              "members of another height, changed: ASK_AGAIN");
        mr.h = LEG5_H;
        CHECK(nodus_sc_proof_members(r.p, &mr, &sr, &m, &why) ==
                  NODUS_SC_BAD_NODE && why == NODUS_SC_WHY_ROOT_MEMBERS,
              "the same rows labelled with the proof's height: BAD_NODE");
        /* members of one height, set headers of another that changed */
        mr = (nodus_sc_rows_t){ f.members, f.members_len, LEG5_H };
        sr = (nodus_sc_rows_t){ f.sets, f.sets_len - NODUS_SA_SETHDR_ROW_LEN,
                                LEG5_H + 2 };
        CHECK(nodus_sc_proof_members(r.p, &mr, &sr, &m, &why) ==
                  NODUS_SC_ASK_AGAIN && why == NODUS_SC_WHY_ROOT_SETS,
              "set headers of another height, changed: ASK_AGAIN");
        sr.h = LEG5_H;
        CHECK(nodus_sc_proof_members(r.p, &mr, &sr, &m, &why) ==
                  NODUS_SC_BAD_NODE && why == NODUS_SC_WHY_ROOT_SETS,
              "and with the proof's height: BAD_NODE");
        run_free(&r);
        fx5_free(&f);
    }
    /* one bit of a member row and of a header row */
    {
        fx5_t f;
        run_t r;
        nodus_sc_members_t m;
        nodus_sc_rows_t mr, sr;
        nodus_sc_why_t why;
        spec5_default(&sp);
        snprintf(g_ctx, sizeof(g_ctx), "G.one bit");
        CHECK(fx5_make(&f, &sp) == 0, "fixture builds");
        CHECK(fx5_verify(&f, &r, 8) == 0, "run");
        mr = (nodus_sc_rows_t){ f.members, f.members_len, LEG5_H };
        sr = (nodus_sc_rows_t){ f.sets, f.sets_len, LEG5_H };
        /* the fail streak of the last member row */
        f.members[f.members_len - 5] ^= 0x01;
        CHECK(nodus_sc_proof_members(r.p, &mr, &sr, &m, &why) ==
                  NODUS_SC_BAD_NODE && why == NODUS_SC_WHY_ROOT_MEMBERS,
              "a member row with one bit changed");
        f.members[f.members_len - 5] ^= 0x01;
        /* the set hash of the newest header */
        f.sets[f.sets_len - 3] ^= 0x01;
        CHECK(nodus_sc_proof_members(r.p, &mr, &sr, &m, &why) ==
                  NODUS_SC_BAD_NODE && why == NODUS_SC_WHY_ROOT_SETS,
              "a header row with one bit changed");
        f.sets[f.sets_len - 3] ^= 0x01;
        CHECK(nodus_sc_proof_members(r.p, &mr, &sr, &m, &why) ==
                  NODUS_SC_RIGHT, "and back: right");
        nodus_sc_members_free(&m);
        /* shapes */
        mr.len -= 1;
        CHECK(nodus_sc_proof_members(r.p, &mr, &sr, &m, &why) ==
                  NODUS_SC_BAD_NODE && why == NODUS_SC_WHY_ROWS_SHAPE,
              "member list short by one byte");
        mr.len += 1;
        sr.len -= 1;
        CHECK(nodus_sc_proof_members(r.p, &mr, &sr, &m, &why) ==
                  NODUS_SC_BAD_NODE && why == NODUS_SC_WHY_ROWS_SHAPE,
              "header list short by one byte");
        sr.len += 1;
        {   /* two member rows swapped: not ascending */
            uint8_t tmp[NODUS_SA_MEMBER_ROW_LEN];
            uint8_t *a = f.members, *b = f.members + NODUS_SA_MEMBER_ROW_LEN;
            memcpy(tmp, a, sizeof(tmp)); memcpy(a, b, sizeof(tmp));
            memcpy(b, tmp, sizeof(tmp));
            CHECK(nodus_sc_proof_members(r.p, &mr, &sr, &m, &why) ==
                      NODUS_SC_BAD_NODE && why == NODUS_SC_WHY_ROWS_ORDER,
                  "two member rows swapped");
        }
        CHECK(nodus_sc_proof_members(r.p, NULL, &sr, &m, &why) ==
                  NODUS_SC_CALLER, "NULL members");
        run_free(&r);
        fx5_free(&f);
    }
    /* the chain's own lists disagree: not a node's fault */
    spec5_default(&sp);
    sp.set[2].bad_hash = 1;
    if (g_case("a set hash that does not re-derive", &sp, LEG5_H, LEG5_H,
               NODUS_SC_NOT_READABLE, NODUS_SC_WHY_SET_HASH, 0)) return 1;
    spec5_default(&sp);
    sp.set[1].no_header = 1;
    if (g_case("members of an epoch with no header", &sp, LEG5_H, LEG5_H,
               NODUS_SC_NOT_READABLE, NODUS_SC_WHY_SET_ORPHAN, 0)) return 1;
    spec5_default(&sp);
    sp.set[2].no_header = 1;                  /* the last members, no header */
    if (g_case("members after the last header", &sp, LEG5_H, LEG5_H,
               NODUS_SC_NOT_READABLE, NODUS_SC_WHY_SET_ORPHAN, 0)) return 1;
    /* four headers: more than the chain keeps */
    spec5_default(&sp);
    sp.set[3] = (setspec_t){ 6000, 1, 4, 0, 0 };
    sp.nset = 4;
    if (g_case("four set headers", &sp, LEG5_H, LEG5_H, NODUS_SC_BAD_NODE,
               NODUS_SC_WHY_SET_COUNT, 0)) return 1;
    /* an epoch of 0: the shared functions cannot build such a list, so an
     * honest fixture is built and the RECEIVED bytes are changed; the check
     * must refuse for the range before it hashes anything */
    {
        fx5_t f;
        run_t r;
        nodus_sc_members_t m;
        nodus_sc_rows_t mr, sr;
        nodus_sc_why_t why;
        spec5_default(&sp);
        snprintf(g_ctx, sizeof(g_ctx), "G.an epoch of 0");
        CHECK(fx5_make(&f, &sp) == 0, "fixture builds");
        CHECK(fx5_verify(&f, &r, 8) == 0, "run");
        mr = (nodus_sc_rows_t){ f.members, f.members_len, LEG5_H };
        sr = (nodus_sc_rows_t){ f.sets, f.sets_len, LEG5_H };
        memset(f.members, 0, 8);                   /* first member row */
        CHECK(nodus_sc_proof_members(r.p, &mr, &sr, &m, &why) ==
                  NODUS_SC_BAD_NODE && why == NODUS_SC_WHY_ROWS_RANGE,
              "a member row of epoch 0");
        put_be64(3000, f.members);        /* restore: the first epoch */
        memset(f.sets, 0, 8);                      /* first header */
        CHECK(nodus_sc_proof_members(r.p, &mr, &sr, &m, &why) ==
                  NODUS_SC_BAD_NODE && why == NODUS_SC_WHY_ROWS_RANGE,
              "a set header of epoch 0");
        put_be64(3000, f.sets);
        CHECK(nodus_sc_proof_members(r.p, &mr, &sr, &m, &why) ==
                  NODUS_SC_RIGHT, "and back: right");
        nodus_sc_members_free(&m);
        run_free(&r);
        fx5_free(&f);
    }
    printf("  G. members and set headers  OK\n");
    return 0;
}

/* ═══════════════ H. the chain's settings as a whole ═════════════════════ */

static int group_settings(void) {
    spec5_t sp;
    fx5_t f;
    run_t r;
    nodus_sc_settings_t s;
    nodus_sc_rows_t rows;
    nodus_sc_why_t why;
    uint64_t v = 0;

    snprintf(g_ctx, sizeof(g_ctx), "H.settings");
    spec5_default(&sp);
    CHECK(fx5_make(&f, &sp) == 0, "fixture builds");
    CHECK(fx5_verify(&f, &r, 8) == 0, "run");
    EXPECT_VERIFY(&r, NODUS_SC_RIGHT, NODUS_SC_WHY_NONE);

    rows = (nodus_sc_rows_t){ f.cc, f.cc_len, LEG5_H };
    CHECK(nodus_sc_proof_settings(r.p, &rows, &s, &why) == NODUS_SC_RIGHT,
          "the testnet's 17 rows hash to the root the chain committed");
    CHECK(s.n == N_LIVE && s.h == LEG5_H, "all rows, the proof's height");
    CHECK(nodus_sc_settings_at(&s, 5, 12345, &v) == 1 && v == 121,
          "the gas price (parameter 5) is 121");
    CHECK(nodus_sc_settings_at(&s, 7, 1499, &v) == 0,
          "a row that takes effect later is not in force yet");
    CHECK(nodus_sc_settings_at(&s, 7, 1500, &v) == 1 && v == 1,
          "and at its effective block it is");
    CHECK(nodus_sc_settings_at(&s, 202, 0, &v) == 1 && v == 720,
          "the epoch length row");
    CHECK(nodus_sc_settings_at(&s, 99, 100000000, &v) == 0,
          "no row of an unknown parameter");
    CHECK(nodus_sc_settings_at(NULL, 5, 0, &v) == 0, "NULL settings");
    nodus_sc_settings_free(&s);

    /* unchanged rows labelled with another height: they hash to the root */
    rows.h = LEG5_H + 3;
    CHECK(nodus_sc_proof_settings(r.p, &rows, &s, &why) == NODUS_SC_RIGHT,
          "the same rows labelled with another height");
    nodus_sc_settings_free(&s);
    rows.h = LEG5_H;

    /* one bit in every row: never a partial list */
    for (size_t i = 0; i < N_LIVE; i++) {
        uint8_t *p = f.cc + i * NODUS_SA_CHAINCFG_ROW_LEN;
        snprintf(g_ctx, sizeof(g_ctx), "H.row %zu one bit", i);
        p[12] ^= 0x01;                       /* inside the effective block */
        /* the changed block number may also break the ascending order */
        CHECK(nodus_sc_proof_settings(r.p, &rows, &s, &why) ==
                  NODUS_SC_BAD_NODE &&
              (why == NODUS_SC_WHY_ROOT_SETTINGS ||
               why == NODUS_SC_WHY_ROWS_ORDER),
              "a row with one bit changed is refused");
        CHECK(s.rows == NULL && s.n == 0, "and nothing is left behind");
        p[12] ^= 0x01;
        p[2] ^= 0x01;                        /* inside the value           */
        CHECK(nodus_sc_proof_settings(r.p, &rows, &s, &why) ==
                  NODUS_SC_BAD_NODE && why == NODUS_SC_WHY_ROOT_SETTINGS,
              "a value with one bit changed is refused");
        p[2] ^= 0x01;
    }
    snprintf(g_ctx, sizeof(g_ctx), "H.classes");
    f.cc[2] ^= 0x01;
    CHECK(nodus_sc_proof_settings(r.p, &rows, &s, &why) == NODUS_SC_BAD_NODE &&
          why == NODUS_SC_WHY_ROOT_SETTINGS, "same height: BAD_NODE");
    rows.h = LEG5_H + 1;
    CHECK(nodus_sc_proof_settings(r.p, &rows, &s, &why) ==
              NODUS_SC_ASK_AGAIN && why == NODUS_SC_WHY_ROOT_SETTINGS,
          "another height: ASK_AGAIN");
    f.cc[2] ^= 0x01;
    rows.h = LEG5_H;
    /* a row dropped (the last, and the first) */
    rows.len = f.cc_len - NODUS_SA_CHAINCFG_ROW_LEN;
    CHECK(nodus_sc_proof_settings(r.p, &rows, &s, &why) == NODUS_SC_BAD_NODE &&
          why == NODUS_SC_WHY_ROOT_SETTINGS, "the last row dropped");
    rows.p = f.cc + NODUS_SA_CHAINCFG_ROW_LEN;
    CHECK(nodus_sc_proof_settings(r.p, &rows, &s, &why) == NODUS_SC_BAD_NODE &&
          why == NODUS_SC_WHY_ROOT_SETTINGS, "the first row dropped");
    rows.p = f.cc;
    rows.len = f.cc_len;
    /* two rows swapped */
    {
        uint8_t tmp[NODUS_SA_CHAINCFG_ROW_LEN];
        uint8_t *a = f.cc + 3 * NODUS_SA_CHAINCFG_ROW_LEN;
        uint8_t *b = f.cc + 4 * NODUS_SA_CHAINCFG_ROW_LEN;
        memcpy(tmp, a, sizeof(tmp)); memcpy(a, b, sizeof(tmp));
        memcpy(b, tmp, sizeof(tmp));
        CHECK(nodus_sc_proof_settings(r.p, &rows, &s, &why) ==
                  NODUS_SC_BAD_NODE && why == NODUS_SC_WHY_ROWS_ORDER,
              "two rows swapped");
        memcpy(tmp, a, sizeof(tmp)); memcpy(a, b, sizeof(tmp));
        memcpy(b, tmp, sizeof(tmp));
    }
    /* a field out of its range: the effective block above 2^63 - 1 */
    f.cc[9] = 0x80;
    CHECK(nodus_sc_proof_settings(r.p, &rows, &s, &why) == NODUS_SC_BAD_NODE &&
          why == NODUS_SC_WHY_ROWS_RANGE, "a block number above 2^63 - 1");
    f.cc[9] = 0;
    /* a short list, an empty list */
    rows.len = f.cc_len - 1;
    CHECK(nodus_sc_proof_settings(r.p, &rows, &s, &why) == NODUS_SC_BAD_NODE &&
          why == NODUS_SC_WHY_ROWS_SHAPE, "short by one byte");
    rows.len = 0;
    CHECK(nodus_sc_proof_settings(r.p, &rows, &s, &why) == NODUS_SC_BAD_NODE &&
          why == NODUS_SC_WHY_ROOT_SETTINGS, "an empty list is not the chain's");
    rows.len = f.cc_len;
    CHECK(nodus_sc_proof_settings(r.p, &rows, &s, &why) == NODUS_SC_RIGHT,
          "and back: right");
    nodus_sc_settings_free(&s);
    CHECK(nodus_sc_proof_settings(r.p, NULL, &s, &why) == NODUS_SC_CALLER,
          "NULL rows");
    {   /* a list of more than one page: judged by its root, not by its size;
         * and one above the module's own bound, refused before it is read */
        const size_t L = NODUS_SA_CHAINCFG_ROW_LEN;
        const size_t n2 = NODUS_DNAC_STORAGE_ROWS_MAX_BYTES / L + 1;
        const size_t n3 = NODUS_SC_LIST_MAX_BYTES / L + 1;
        uint8_t *big = calloc(n3, L);
        CHECK(big != NULL, "alloc");
        for (size_t i = 0; i < n3; i++) {
            big[i * L] = 5;                              /* the parameter   */
            put_be64(1, big + i * L + 1);                /* its value       */
            put_be64((uint64_t)i + 1, big + i * L + 9);  /* ascending       */
        }
        rows = (nodus_sc_rows_t){ big, n2 * L, LEG5_H };
        CHECK(nodus_sc_proof_settings(r.p, &rows, &s, &why) ==
                  NODUS_SC_BAD_NODE && why == NODUS_SC_WHY_ROOT_SETTINGS,
              "a list longer than one page is judged by its root");
        rows.len = n3 * L;
        CHECK(nodus_sc_proof_settings(r.p, &rows, &s, &why) ==
                  NODUS_SC_BAD_NODE && why == NODUS_SC_WHY_ROWS_SHAPE,
              "a list above the bound is refused for its size");
        free(big);
    }
    run_free(&r);

    /* the registry proof of leg 5 gives no verdict when the proof is leg 1's */
    fx5_free(&f);
    printf("  H. the chain's settings as a whole  OK\n");
    return 0;
}

/* ═══════════════ main ═══════════════════════════════════════════════════ */

/* ═══════════════ I. no memory ═══════════════════════════════════════════ */

/* The link wraps malloc, calloc and realloc of every object of this program and of the
 * static libraries under it (CMakeLists.txt): allocation number g_fail_at
 * fails, once. -1 = none fails. */
void *__real_malloc(size_t n);
void *__real_calloc(size_t n, size_t s);
void *__real_realloc(void *p, size_t n);
void *__wrap_malloc(size_t n);
void *__wrap_calloc(size_t n, size_t s);
void *__wrap_realloc(void *p, size_t n);
static long g_fail_at = -1, g_allocs = 0;

static int fails_now(void) {
    return g_fail_at >= 0 && g_allocs++ == g_fail_at;
}
void *__wrap_malloc(size_t n) { return fails_now() ? NULL : __real_malloc(n); }
void *__wrap_calloc(size_t n, size_t s) {
    return fails_now() ? NULL : __real_calloc(n, s);
}
void *__wrap_realloc(void *p, size_t n) {
    return fails_now() ? NULL : __real_realloc(p, n);
}

static int group_memory(void) {
    spec5_t sp;
    fx5_t f;
    run_t r;
    long k, failed = 0;

    snprintf(g_ctx, sizeof(g_ctx), "I.no memory");
    spec5_default(&sp);
    CHECK(fx5_make(&f, &sp) == 0, "fixture builds");
    CHECK(fx5_verify(&f, &r, 8) == 0, "run");
    EXPECT_VERIFY(&r, NODUS_SC_RIGHT, NODUS_SC_WHY_NONE);
    for (k = 0; k < 10000; k++) {
        nodus_sc_proof_t *p = NULL;
        nodus_sc_reg_t reg[3];
        nodus_sc_members_t m;
        nodus_sc_settings_t s;
        nodus_sc_why_t why = NODUS_SC_WHY_NONE;
        const nodus_sc_rows_t rr = { f.reg, f.reg_len, LEG5_H };
        const nodus_sc_rows_t mr = { f.members, f.members_len, LEG5_H };
        const nodus_sc_rows_t sr = { f.sets, f.sets_len, LEG5_H };
        const nodus_sc_rows_t cr = { f.cc, f.cc_len, LEG5_H };
        nodus_sc_class_t c;
        long used;

        memset(&m, 0, sizeof(m));
        memset(&s, 0, sizeof(s));
        g_allocs = 0;
        g_fail_at = k;
        c = nodus_sc_proof_read(r.raw, r.raw_len, 3, 8, &p, &why);
        if (c == NODUS_SC_RIGHT)
            c = nodus_sc_proof_verify(p, 5, (const uint8_t *const *)f.asked_p,
                                      f.asked_l, &f.an, &why);
        if (c == NODUS_SC_RIGHT)
            c = nodus_sc_proof_registry(p, &rr, reg, 3, &why);
        if (c == NODUS_SC_RIGHT)
            c = nodus_sc_proof_members(p, &mr, &sr, &m, &why);
        if (c == NODUS_SC_RIGHT)
            c = nodus_sc_proof_settings(p, &cr, &s, &why);
        g_fail_at = -1;
        used = g_allocs;
        nodus_sc_members_free(&m);
        nodus_sc_settings_free(&s);
        nodus_sc_proof_free(p);
        if (used <= k) {                    /* number k was never reached   */
            CHECK(c == NODUS_SC_RIGHT, "with every allocation: right");
            break;
        }
        snprintf(g_ctx, sizeof(g_ctx), "I.allocation %ld fails", k);
        if (c != NODUS_SC_CALLER || why != NODUS_SC_WHY_NO_MEMORY)
            say("no memory", c, why);
        CHECK(c == NODUS_SC_CALLER && why == NODUS_SC_WHY_NO_MEMORY,
              "a failed allocation is ours, never the node's");
        failed++;
    }
    /* the ones that can be counted in the source: the proof object, the two
     * lists of the decoder, the steps, the paths, the results, the digests;
     * the members' and the settings' lists */
    CHECK(failed >= 12, "the wrapped allocator was really in use");
    run_free(&r);
    fx5_free(&f);
    printf("  I. no memory (%ld allocations, each failed once)  OK\n", failed);
    return 0;
}

int main(void) {
    char hex[65];
    json_object *root, *vec, *chains, *legs;
    chain_t c1, c4;

    if (file_sha256_hex(HF9_KAT_PATH, hex) != 0) {
        fprintf(stderr, "KAT: cannot read %s\n", HF9_KAT_PATH);
        return 1;
    }
    if (strcmp(hex, KAT_SHA256) != 0) {
        fprintf(stderr, "KAT: %s has sha256 %s, expected %s\n", HF9_KAT_PATH,
                hex, KAT_SHA256);
        return 1;
    }
    root = json_object_from_file(HF9_KAT_PATH);
    vec = jget(root, "vectors");
    chains = jget(vec, "composition_chains");
    legs = jget(vec, "leg_vectors");
    if (!chains || !legs) { fprintf(stderr, "KAT: groups missing\n"); return 1; }

    printf("=== nodus_state_check: one received proof against one header ===\n");

    /* the nodes of this test */
    for (unsigned i = 0; i < NMX; i++) {
        uint8_t pk[64];
        memset(pk, (int)(i * 17u + 3u), sizeof(pk));
        pk[0] = (uint8_t)i;
        if (qgp_sha3_512(pk, sizeof(pk), g_fp[i]) != 0) return 1;
    }
    {
        const uint8_t s[] = "t-l1-stranger";
        if (qgp_sha3_512(s, sizeof(s), g_stranger) != 0) return 1;
    }
    /* the oracle's registry record: the first leg-5 entry of leg_vectors */
    {
        json_object *rec = NULL;
        for (size_t i = 0; i < json_object_array_length(legs); i++) {
            json_object *e = json_object_array_get_idx(legs, i);
            int64_t lg = 0;
            if (jint(e, "leg", &lg) == 0 && lg == 5) { rec = jget(e, "record"); break; }
        }
        uint64_t st = 0, fsk = 0;
        if (!rec ||
            jhex(rec, "node_fp", g_oracle_row.node_fp, 64) != 0 ||
            jhex(rec, "payee_fp", g_oracle_row.payee_fp, 64) != 0 ||
            jnum(rec, "bond", &g_oracle_row.bond) != 0 ||
            jnum(rec, "status", &st) != 0 ||
            jnum(rec, "registered_height", &g_oracle_row.registered_height) != 0 ||
            jnum(rec, "exit_height", &g_oracle_row.exit_height) != 0 ||
            jnum(rec, "fail_streak", &fsk) != 0 ||
            jnum(rec, "grace_until", &g_oracle_row.grace_until) != 0) {
            fprintf(stderr, "KAT: no usable leg-5 record\n");
            return 1;
        }
        g_oracle_row.status = (uint8_t)st;
        g_oracle_row.fail_streak = (uint32_t)fsk;
        {
            json_object *e = NULL;
            for (size_t i = 0; i < json_object_array_length(legs); i++) {
                int64_t lg = 0;
                e = json_object_array_get_idx(legs, i);
                if (jint(e, "leg", &lg) == 0 && lg == 5) break;
            }
            if (jhex(e, "value", g_oracle_value, 64) != 0) {
                fprintf(stderr, "KAT: no leg-5 value\n");
                return 1;
            }
        }
    }

    {
        int found1 = -1, found4 = -1;
        for (size_t i = 0; i < json_object_array_length(chains); i++) {
            int64_t lg = 0;
            json_object *e = json_object_array_get_idx(chains, i);
            if (jint(e, "leg", &lg) != 0) continue;
            if (lg == 1) found1 = (int)i;
            if (lg == 4) found4 = (int)i;
        }
        if (found1 < 0 || found4 < 0 ||
            chain_load(json_object_array_get_idx(chains, (size_t)found1),
                       &c1) != 0 ||
            chain_load(json_object_array_get_idx(chains, (size_t)found4),
                       &c4) != 0) {
            fprintf(stderr, "KAT: the leg-1 / leg-4 chains cannot be read\n");
            return 1;
        }
    }

    int rc = 0;
    rc = rc ? rc : group_coins(&c1);
    rc = rc ? rc : group_names(&c4);
    rc = rc ? rc : group_bits(&c1);
    rc = rc ? rc : group_generation(&c1);
    rc = rc ? rc : group_age(&c1);
    rc = rc ? rc : group_registry();
    rc = rc ? rc : group_members();
    rc = rc ? rc : group_settings();
    rc = rc ? rc : group_memory();
    chain_free(&c1);
    chain_free(&c4);
    json_object_put(root);
    if (rc != 0) return 1;
    printf("=== test_state_check: %d checks passed ===\n", g_checks);
    return 0;
}
