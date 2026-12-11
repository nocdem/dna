/**
 * @file nodus/tools/nodus_v2_gen_config.c
 * @brief O16A / D2 — the genesis config text parser.
 *
 * Format, ownership contract and the reason the three forced constants
 * are not settable: the header. This file is the determinism argument
 * (design invariant D-I5) expressed as code, so every rule below states
 * the divergence it prevents rather than what it does.
 *
 * ── OUTPUT CONVENTION ───────────────────────────────────────────────
 * fprintf(stderr), NOT QGP_LOG_*. This is the tools/ CLI surface, the
 * same one nodus-server.c's own option errors use (:209-211, :299-300)
 * and the same one nodus_witness_bootstrap.c uses for its operator
 * lines. Every message here is read by a human standing at a terminal
 * during a ceremony, must appear whatever the log level is set to, and
 * must not be prefixed with a module tag that means nothing to them.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "nodus_v2_gen_config.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ── bounds ──────────────────────────────────────────────────────────
 * The longest legal line is a validator pubkey: 26 characters of key
 * name, spaces around '=', and 2 * DNAC_PUBKEY_SIZE = 5184 hex
 * characters. 8192 leaves room for generous alignment padding and a
 * trailing comment while still being a bound, and an over-long line is
 * a REFUSAL, never a silent truncation — a truncated 5184-char pubkey
 * that still parsed would be a different validator, hence a different
 * chain, reported as success. */
#define NV2GC_MAX_LINE   8192u

/* Longest key name we accept, plus room to echo an unknown one back to
 * the operator without truncating the thing they typed. */
#define NV2GC_MAX_KEY    64u

/* Allocation array growth. The ceiling is the builder's
 * NODUS_V2_GEN_MAX_ALLOCS; this is only the doubling step. */
#define NV2GC_ALLOC_STEP 64u

/* ── the open scope ───────────────────────────────────────────────── */

typedef enum {
    NV2GC_SCOPE_TOP = 0,
    NV2GC_SCOPE_VALIDATOR,
    NV2GC_SCOPE_ALLOCATION,
    /* Final pre-testnet wipe, W-A (config_version 4): one [treasury]
     * block per keyless treasury pool, EXACTLY NODUS_V2_GEN_TREASURY_POOLS
     * of them, in pool_id order 1..9 (decision 2026-09-28-treasury-pools-
     * and-exact-self-stake.md answer 11). */
    NV2GC_SCOPE_TREASURY,
    /* General multisig (config_version 5, decision 2026-09-29-general-
     * multisig.md ONAY 2): one [genesis_output] block per genesis coin,
     * 0 .. NODUS_V2_GEN_MAX_GENOUTS of them, in FILE ORDER — the order is
     * each coin's index in its identity, never sorted. */
    NV2GC_SCOPE_GENOUT,
    /* Mainnet genesis (config_version 7, plan D1): one [param] block per
     * GOVERNED parameter value the operator names (V7-8). Optional; an id
     * the operator does not name takes the builder's compiled default
     * (nodus_witness_v2_gen_v7_fill_closure). The switch rows are never
     * the file's — the builder writes them from its compiled tables. */
    NV2GC_SCOPE_PARAM
} nv2gc_scope_t;

/* Every key of the open scope, as a bit in a "seen" mask. The mask is
 * how BOTH the duplicate-key refusal and the missing-key refusal are
 * expressed: one bit set twice is a duplicate, a bit still clear when
 * the scope closes is an absent required key. Neither is a precedence
 * rule, because there is no precedence rule to have — see the header.
 *
 * The three groups DELIBERATELY reuse the same bit values: only one
 * scope is ever open, `seen` is cleared on every scope change, and each
 * group is only ever tested against its own REQUIRED mask. Do not
 * "fix" them into 13 distinct bits — that would suggest the masks are
 * comparable across scopes, which they are not. */
enum {
    /* NV2GC_SCOPE_TOP */
    NV2GC_K_TOTAL_SUPPLY   = 1u << 0,
    NV2GC_K_EPOCH_LENGTH   = 1u << 1,
    NV2GC_K_BLOCKS_YEAR    = 1u << 2,
    NV2GC_K_DECIMAL_UNIT   = 1u << 3,
    NV2GC_K_INFL_START     = 1u << 4,
    NV2GC_TOP_REQUIRED     = NV2GC_K_TOTAL_SUPPLY | NV2GC_K_EPOCH_LENGTH |
                             NV2GC_K_BLOCKS_YEAR  | NV2GC_K_DECIMAL_UNIT |
                             NV2GC_K_INFL_START,

    /* ── the version-3 top-level keys (D-18 rev 4) ─────────────────────
     * `config_version` names the document the file expresses. Since
     * tokenomics-v3 P4 it is REQUIRED (version 2 is deleted, OBLIGATION
     * atlas-dec-71525f3b; before P4 it was optional and absent meant 2);
     * since the final pre-testnet wipe W-A it was 4 — the version-3
     * document plus the nine [treasury] blocks — and since general
     * multisig its only legal value is 5 (plus the [genesis_output]
     * blocks).
     *
     * Of the other version-3 keys only two are REQUIRED, and for the same
     * reason the five above are: no defensible default exists.
     *   genesis_time_ms  the producer's choice of when the chain starts;
     *   initial_height   0 and 1 both produce a document whose height is
     *                    1 (types/genesis.go:79-81) but DIFFERENT chain
     *                    ids, because the config carries what was
     *                    written. The operator must say which.
     * The rest default to the builder's own defaults — the consensus
     * parameters to cmt_default_consensus_params (the reference's
     * params.go:86-94) and the three tokenomics fields to the APPROVED
     * tokenomics-v2 values — through
     * nodus_witness_v2_gen_v3_defaults, so this file states no value of
     * its own. */
    NV2GC_K_CONFIG_VERSION = 1u << 5,
    NV2GC_K_CONSENSUS_PROTO= 1u << 6,
    NV2GC_K_GENESIS_TIME   = 1u << 7,
    NV2GC_K_INITIAL_HEIGHT = 1u << 8,
    NV2GC_K_BLK_MAX_BYTES  = 1u << 9,
    NV2GC_K_BLK_MAX_GAS    = 1u << 10,
    NV2GC_K_EV_MAX_AGE_NB  = 1u << 11,
    NV2GC_K_EV_MAX_AGE_NS  = 1u << 12,
    NV2GC_K_EV_MAX_BYTES   = 1u << 13,
    NV2GC_K_VERSION_APP    = 1u << 14,
    NV2GC_K_ABCI_VE_HEIGHT = 1u << 15,
    NV2GC_K_REWARD_POOL    = 1u << 16,
    NV2GC_K_REWARD_DIV     = 1u << 17,
    NV2GC_K_PAYOUT_EPOCHS  = 1u << 18,
    /* W-C (final pre-testnet wipe): the genesis values of the two
     * governed fee parameters (chain_config params 5 and 6). OPTIONAL,
     * defaulted from nodus_witness_v2_gen_v3_defaults like the
     * tokenomics fields above — the builder holds the operator-approved
     * values (121 raw/unit; 10^11 raw), this file states none. */
    NV2GC_K_GAS_PRICE      = 1u << 19,
    NV2GC_K_TC_FEE         = 1u << 20,
    /* config_version 7 only, REQUIRED there: the rule-set generation the
     * chain is born at. Never defaulted from the build's newest
     * generation — one document must derive one chain on every build. */
    NV2GC_K_BIRTH_GEN      = 1u << 21,
    NV2GC_V3_REQUIRED      = NV2GC_K_GENESIS_TIME | NV2GC_K_INITIAL_HEIGHT,

    /* NV2GC_SCOPE_VALIDATOR */
    NV2GC_K_PUBKEY         = 1u << 0,
    NV2GC_K_UNSTAKE_PK     = 1u << 1,
    NV2GC_K_UNSTAKE_FP     = 1u << 2,
    NV2GC_K_SELF_STAKE     = 1u << 3,
    NV2GC_K_COMMISSION     = 1u << 4,
    /* version 3 only, OPTIONAL: the Comet row's display name. Absent is
     * the empty name, which the reference allows (types/genesis.go:34 is
     * a plain string and ValidateAndComplete never looks at it). */
    NV2GC_K_NAME           = 1u << 5,
    /* config_version 7 only, REQUIRED there (V7-2): the 64-byte owner of
     * the validator's self-delegation — the Foundation key layout input.
     * Not in NV2GC_VAL_REQUIRED (that mask is version-independent);
     * nv2gc_close_scope adds it when the file says version 7. */
    NV2GC_K_OWNER          = 1u << 6,
    NV2GC_VAL_REQUIRED     = NV2GC_K_PUBKEY     | NV2GC_K_UNSTAKE_PK |
                             NV2GC_K_UNSTAKE_FP | NV2GC_K_SELF_STAKE |
                             NV2GC_K_COMMISSION,

    /* NV2GC_SCOPE_ALLOCATION */
    NV2GC_K_SOURCE_ID      = 1u << 0,
    NV2GC_K_DEST_BINDING   = 1u << 1,
    NV2GC_K_AMOUNT         = 1u << 2,
    NV2GC_ALLOC_REQUIRED   = NV2GC_K_SOURCE_ID | NV2GC_K_DEST_BINDING |
                             NV2GC_K_AMOUNT,

    /* NV2GC_SCOPE_TREASURY (W-A) */
    NV2GC_K_POOL_ID        = 1u << 0,
    NV2GC_K_BALANCE        = 1u << 1,
    NV2GC_TREAS_REQUIRED   = NV2GC_K_POOL_ID | NV2GC_K_BALANCE,

    /* NV2GC_SCOPE_GENOUT (general multisig) */
    NV2GC_K_GO_OWNER       = 1u << 0,
    NV2GC_K_GO_AMOUNT      = 1u << 1,
    /* HF-10 (config_version 6 only), OPTIONAL: the vesting lock. Absent
     * is 0 (never locked). Not in NV2GC_GENOUT_REQUIRED. */
    NV2GC_K_GO_UNLOCK      = 1u << 2,
    NV2GC_GENOUT_REQUIRED  = NV2GC_K_GO_OWNER | NV2GC_K_GO_AMOUNT,

    /* NV2GC_SCOPE_PARAM (config_version 7) */
    NV2GC_K_PARAM_ID       = 1u << 0,
    NV2GC_K_PARAM_VALUE    = 1u << 1,
    NV2GC_PARAM_REQUIRED   = NV2GC_K_PARAM_ID | NV2GC_K_PARAM_VALUE
};

/* ── byte classification: EXPLICIT, never <ctype.h> ──────────────────
 * isspace()/isdigit()/isxdigit() are LOCALE-SENSITIVE by definition
 * (C11 7.4p1: their behaviour depends on the current LC_CTYPE). Two
 * operators whose machines differ in LANG could then split one file
 * into two structs, which is one chain each. Nothing on this path is
 * allowed to consult a locale, so the classification is written out. */

static int nv2gc_is_hspace(char c) { return c == ' ' || c == '\t'; }
static int nv2gc_is_digit(char c)  { return c >= '0' && c <= '9'; }
static int nv2gc_is_lhex(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}
/* Key names in this format are lowercase ASCII words. Validating the
 * charset means an unknown-key message can be printed back verbatim
 * without the possibility of emitting control bytes at a terminal. */
static int nv2gc_is_keychar(char c) {
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
}

static uint8_t nv2gc_hexval(char c) {
    return (uint8_t)((c <= '9') ? (c - '0') : (c - 'a' + 10));
}

/* Echo an arbitrary line back to the operator with every byte outside
 * printable ASCII replaced by '?'.
 *
 * WHY THIS EXISTS, given the note above about key charsets. That note is
 * true for KEY names and false for two other messages: the unknown block
 * header and the "not 'key = value'" line both print `s` verbatim, and
 * `s` has only been screened for CR and NUL. An ESC byte survives, so a
 * malformed line could emit a terminal control sequence into an
 * operator's session. It is not an attack — a hostile config file means
 * a hostile operator, which is out of scope — but the file claimed the
 * possibility away, and a claim that does not hold is worse than no
 * claim. Truncation is explicit rather than silent: the operator gets a
 * bounded prefix and is told it is one.
 *
 * Diagnostic only. It never touches a byte that reaches the struct. */
#define NV2GC_ECHO_MAX 96
static void nv2gc_echo(const char *s, char out[NV2GC_ECHO_MAX + 4]) {
    size_t i = 0;
    for (; s[i] && i < NV2GC_ECHO_MAX; i++) {
        unsigned char c = (unsigned char)s[i];
        out[i] = (c >= 0x20 && c <= 0x7E) ? (char)c : '?';
    }
    if (s[i]) { out[i++] = '.'; out[i++] = '.'; out[i++] = '.'; }
    out[i] = 0;
}

/* Does this line begin with a UTF-8 byte-order mark?
 *
 * A Windows or macOS editor writes EF BB BF at byte 0 and shows nothing.
 * Without this the file still refuses — correctly — but with a message
 * about an unparseable line or a bad key character, and the operator
 * looks at a line that appears perfectly fine. The ceremony is performed
 * once, under time pressure, by someone who cannot see the bytes; a
 * refusal that does not name the cause costs an hour. */
static int nv2gc_has_bom(const char *s) {
    const unsigned char *u = (const unsigned char *)s;
    return u[0] == 0xEF && u[1] == 0xBB && u[2] == 0xBF;
}

/* ── strict scalar parsers ───────────────────────────────────────────
 * NO strtoull, NO atoi, at any strength of "careful". strtoull accepts
 * a leading sign, leading whitespace whose definition is locale-bound,
 * and 0x/0 prefixes; atoi cannot report overflow at all and clamps or
 * wraps depending on the implementation. A clamp is the worst outcome
 * available here: it turns "the operator typed one digit too many" into
 * a DIFFERENT, silently derivable supply. */

/* Base-10 uint64. Requires: at least one digit, digits only, no sign,
 * no whitespace, no prefix, no trailing byte, no overflow. 0 / -1. */
static int nv2gc_u64(const char *s, uint64_t *out) {
    if (!s || !s[0]) return -1;
    uint64_t v = 0;
    for (const char *p = s; *p; p++) {
        if (!nv2gc_is_digit(*p)) return -1;
        uint64_t d = (uint64_t)(*p - '0');
        if (v > UINT64_MAX / 10u) return -1;
        v *= 10u;
        if (v > UINT64_MAX - d) return -1;
        v += d;
    }
    *out = v;
    return 0;
}

/* Base-10 int64, with an optional leading '-'. Everything the unsigned
 * parser refuses is refused here too; the sign is the ONLY addition.
 *
 * It exists because two consensus parameters are legitimately negative
 * or bounded below by -1 on the reference's own wire: Block.MaxGas is
 * "-1 or positive" (proto/tendermint/types/params.proto:28,
 * types/params.go:159-162), and every params scalar is an int64. Parsing
 * them as unsigned and casting would turn a typo'd "-2" into
 * 18446744073709551614 — a number the operator never typed, in a field
 * that reaches the chain id. 0 / -1. */
static int nv2gc_i64(const char *s, int64_t *out) {
    if (!s || !s[0]) return -1;
    int neg = (s[0] == '-');
    const char *p = neg ? s + 1 : s;
    if (!p[0]) return -1;                       /* a bare '-'            */
    uint64_t v = 0;
    for (; *p; p++) {
        if (!nv2gc_is_digit(*p)) return -1;
        uint64_t d = (uint64_t)(*p - '0');
        if (v > UINT64_MAX / 10u) return -1;
        v *= 10u;
        if (v > UINT64_MAX - d) return -1;
        v += d;
    }
    /* The bound is asymmetric, as two's complement is: INT64_MIN has no
     * positive counterpart, and clamping either end would store a value
     * the operator did not write. */
    if (neg) {
        if (v > (uint64_t)INT64_MAX + 1u) return -1;
        *out = (v == (uint64_t)INT64_MAX + 1u)
                   ? INT64_MIN : -(int64_t)v;
    } else {
        if (v > (uint64_t)INT64_MAX) return -1;
        *out = (int64_t)v;
    }
    return 0;
}

/* A Comet validator's display name: 1..63 bytes of [A-Za-z0-9._-].
 *
 * The charset is narrow ON PURPOSE. The name is operator text that ends
 * up inside a document every node hashes and inside log lines a human
 * reads; a space would survive the line trim ambiguously, a '#' would
 * have been eaten as a comment, and a control byte would reach a
 * terminal. The reference's own field is an unbounded display string, so
 * nothing here is a protocol rule — it is this parser refusing to be the
 * place a byte nobody can see enters the chain id. 0 / -1. */
static int nv2gc_name(const char *s, char *out, size_t out_cap,
                      uint8_t *out_len) {
    if (!s || !out || !out_len) return -1;
    size_t n = strlen(s);
    if (n < 1 || n > NODUS_V2_GEN_CMT_NAME_LEN_MAX || n >= out_cap) return -1;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-')
            continue;
        return -1;
    }
    memcpy(out, s, n);
    out[n] = 0;
    *out_len = (uint8_t)n;
    return 0;
}

/* Exactly `want` bytes of LOWERCASE hex, decoded. Uppercase REFUSES:
 * accepting it here would let one file produce two byte strings
 * depending on how the operator's editor cased it. 0 / -1. */
static int nv2gc_hex(const char *s, size_t want, uint8_t *out) {
    if (!s) return -1;
    size_t n = strlen(s);
    if (n != want * 2u) return -1;
    for (size_t i = 0; i < want; i++) {
        char hi = s[2 * i], lo = s[2 * i + 1];
        if (!nv2gc_is_lhex(hi) || !nv2gc_is_lhex(lo)) return -1;
        out[i] = (uint8_t)((nv2gc_hexval(hi) << 4) | nv2gc_hexval(lo));
    }
    return 0;
}

/* The fingerprint field is NOT decoded: `unstake_destination_fp` stores
 * the 128 hex CHARACTERS themselves plus a NUL at index 128, which is
 * the shape the graduation predicate demands (v2ep_fp_ok,
 * nodus_witness_v2_epoch.c:93-99, reached through
 * nodus_witness_v2_epoch_val_rec_ok at nodus_witness_v2_gen.c:602).
 *
 * That predicate accepts LOWERCASE ONLY. Accepting an uppercase digit
 * here would build a config that derives a complete chain and then
 * HALTS it at the first RETIRING graduation, with no recovery — so the
 * case rule is enforced at the first point that can see it. 0 / -1. */
static int nv2gc_fp(const char *s, uint8_t out[DNAC_FINGERPRINT_SIZE]) {
    if (!s) return -1;
    if (strlen(s) != 128u) return -1;
    for (size_t i = 0; i < 128u; i++) {
        if (!nv2gc_is_lhex(s[i])) return -1;
        out[i] = (uint8_t)s[i];
    }
    out[128] = 0;
    return 0;
}

/* ── the line reader ─────────────────────────────────────────────────
 * Byte-oriented on purpose. fgets() cannot distinguish "the line was
 * longer than the buffer" from "the last line has no newline" without a
 * second read, and it happily stores an embedded NUL that would then
 * truncate every strlen() downstream — a file with a stray 0x00 would
 * parse as a PREFIX of itself and derive a chain nobody meant.
 *
 * @return 1 a line was read, 0 clean EOF with no bytes, -1 refused
 *         (over-long, embedded NUL, CR, or a read fault). */
static int nv2gc_readline(FILE *fp, char *buf, size_t cap, size_t lineno) {
    size_t n = 0;
    int c;
    while ((c = fgetc(fp)) != EOF) {
        if (c == '\n') { buf[n] = 0; return 1; }
        if (c == '\r') {
            /* A CRLF file is NOT normalised silently. Normalisation is a
             * transformation of the operator's bytes, and this parser's
             * whole contract is that it performs none: it says what is
             * wrong and stops. */
            fprintf(stderr,
                    "genesis config line %zu: carriage return (0x0D) in the "
                    "file — this parser reads LF-terminated ASCII and will "
                    "not silently rewrite your bytes. Convert the file to "
                    "Unix line endings and re-run.\n", lineno);
            return -1;
        }
        if (c == 0) {
            fprintf(stderr,
                    "genesis config line %zu: embedded NUL byte — this is "
                    "not a text config file.\n", lineno);
            return -1;
        }
        if (n + 1u >= cap) {
            fprintf(stderr,
                    "genesis config line %zu: longer than the %u-byte limit "
                    "— REFUSED rather than truncated. A truncated hex field "
                    "would still parse and would derive a different chain.\n",
                    lineno, (unsigned)(cap - 1u));
            return -1;
        }
        buf[n++] = (char)c;
    }
    if (ferror(fp)) {
        fprintf(stderr, "genesis config line %zu: read error.\n", lineno);
        return -1;
    }
    if (n == 0) return 0;              /* clean EOF, nothing pending    */
    buf[n] = 0;                        /* final line without a newline  */
    return 1;
}

/* ── the parse state ─────────────────────────────────────────────── */

typedef struct {
    nodus_v2_gen_config_t *cfg;
    nodus_v2_gen_alloc_t  *allocs;   /* grown; handed to cfg at the end */
    uint32_t               allocs_cap;
    uint32_t               n_allocs;
    uint32_t               n_treasury; /* [treasury] blocks opened (W-A) */
    nv2gc_scope_t          scope;
    unsigned               seen;     /* key bits of the OPEN scope      */
    /* The top-level keys seen ANYWHERE in the file. `seen` is cleared on
     * every scope change, so it cannot answer "was this key present?"
     * after the first block header — and that is exactly the question
     * the version-3 defaults depend on: a field that was NOT named takes
     * the builder's default, and a field that was named must not be
     * overwritten by it. */
    unsigned               top_seen;
    size_t                 scope_line; /* where the open scope started  */
} nv2gc_state_t;

/* Close the open scope: every one of its keys must have been seen
 * exactly once. The "exactly once" half is the duplicate check at the
 * assignment site; this is the "at least once" half. */
static int nv2gc_close_scope(nv2gc_state_t *st, size_t lineno) {
    unsigned need;
    const char *what;
    switch (st->scope) {
        case NV2GC_SCOPE_VALIDATOR:  need = NV2GC_VAL_REQUIRED;
                                     /* V7-2: version 7 requires the owner */
                                     if (st->cfg->config_version ==
                                         NODUS_V2_GEN_CONFIG_VERSION_V7)
                                         need |= NV2GC_K_OWNER;
                                     what = "a [validator] block";  break;
        case NV2GC_SCOPE_PARAM:      need = NV2GC_PARAM_REQUIRED;
                                     what = "a [param] block";      break;
        case NV2GC_SCOPE_ALLOCATION: need = NV2GC_ALLOC_REQUIRED;
                                     what = "an [allocation] block"; break;
        case NV2GC_SCOPE_TREASURY:   need = NV2GC_TREAS_REQUIRED;
                                     what = "a [treasury] block";    break;
        case NV2GC_SCOPE_GENOUT:     need = NV2GC_GENOUT_REQUIRED;
                                     what = "a [genesis_output] block"; break;
        default:                    need = NV2GC_TOP_REQUIRED;
                                     what = "the top-level section";  break;
    }
    if ((st->seen & need) == need) return 0;

    /* Name the block by the line it OPENED on: in a seven-validator
     * ceremony file "a [validator] block is incomplete" without a
     * position is not actionable. The top-level section has no opening
     * line, so it is named rather than located. */
    if (st->scope == NV2GC_SCOPE_TOP) {
        fprintf(stderr,
                "genesis config line %zu: %s is missing a required key. It "
                "must carry all of total_supply_raw, epoch_length, "
                "blocks_per_year, decimal_unit and inflation_start_block, "
                "before the first block header. An absent key is REFUSED, "
                "never defaulted — a default would silently decide a value "
                "that reaches the chain id.\n", lineno, what);
    } else {
        fprintf(stderr,
                "genesis config line %zu: %s opened at line %zu is missing a "
                "required key. Every key of a block must appear exactly once "
                "before the next block header or EOF; an absent key is "
                "REFUSED, never defaulted.\n", lineno, what, st->scope_line);
    }
    return -1;
}

/* Reserve room for one more allocation. */
static int nv2gc_alloc_grow(nv2gc_state_t *st, size_t lineno) {
    if (st->n_allocs < st->allocs_cap) return 0;
    if (st->allocs_cap >= NODUS_V2_GEN_MAX_ALLOCS) {
        fprintf(stderr,
                "genesis config line %zu: more than %u [allocation] blocks "
                "— the builder's ceiling.\n",
                lineno, (unsigned)NODUS_V2_GEN_MAX_ALLOCS);
        return -1;
    }
    uint32_t cap = st->allocs_cap ? st->allocs_cap * 2u : NV2GC_ALLOC_STEP;
    if (cap > NODUS_V2_GEN_MAX_ALLOCS) cap = NODUS_V2_GEN_MAX_ALLOCS;
    nodus_v2_gen_alloc_t *p =
        realloc(st->allocs, (size_t)cap * sizeof(*p));
    if (!p) {
        fprintf(stderr, "genesis config line %zu: out of memory.\n", lineno);
        return -1;
    }
    memset(p + st->allocs_cap, 0,
           (size_t)(cap - st->allocs_cap) * sizeof(*p));
    st->allocs = p;
    st->allocs_cap = cap;
    return 0;
}

/* Open a new block. Closes the current one first, so a header is also
 * the point at which the previous block's completeness is decided. */
static int nv2gc_open_scope(nv2gc_state_t *st, nv2gc_scope_t s,
                            size_t lineno) {
    if (nv2gc_close_scope(st, lineno) != 0) return -1;

    if (s == NV2GC_SCOPE_VALIDATOR) {
        if (st->cfg->n_validators >= NODUS_V2_GEN_MAX_VALIDATORS) {
            /* The parser owns the ARRAY BOUND only. The exact-count rule
             * (n_validators == DNAC_COMMITTEE_SIZE, Rule P.1) belongs to
             * gen_plan_build (nodus_witness_v2_gen.c:559-564) and is
             * deliberately NOT restated here: two copies of a genesis
             * rule are two rules that can drift. */
            fprintf(stderr,
                    "genesis config line %zu: more than %u [validator] "
                    "blocks — the config array bound.\n",
                    lineno, (unsigned)NODUS_V2_GEN_MAX_VALIDATORS);
            return -1;
        }
        st->cfg->n_validators = (uint16_t)(st->cfg->n_validators + 1u);
    } else if (s == NV2GC_SCOPE_ALLOCATION) {
        if (nv2gc_alloc_grow(st, lineno) != 0) return -1;
        st->n_allocs++;
    } else if (s == NV2GC_SCOPE_TREASURY) {
        /* The ARRAY BOUND only, like [validator]. The pool-set rule
         * (entry i carries pool_id i + 1) belongs to gen_plan_build —
         * one authority per rule. */
        if (st->n_treasury >= NODUS_V2_GEN_TREASURY_POOLS) {
            fprintf(stderr,
                    "genesis config line %zu: more than %u [treasury] "
                    "blocks — the pool set is exactly pools 1..%u.\n",
                    lineno, (unsigned)NODUS_V2_GEN_TREASURY_POOLS,
                    (unsigned)NODUS_V2_GEN_TREASURY_POOLS);
            return -1;
        }
        st->n_treasury++;
    } else if (s == NV2GC_SCOPE_GENOUT) {
        /* The ARRAY BOUND only; owner / amount rules are gen_plan_build's. */
        if (st->cfg->n_genesis_outputs >= NODUS_V2_GEN_MAX_GENOUTS) {
            fprintf(stderr,
                    "genesis config line %zu: more than %u [genesis_output] "
                    "blocks — the builder's ceiling.\n",
                    lineno, (unsigned)NODUS_V2_GEN_MAX_GENOUTS);
            return -1;
        }
        st->cfg->n_genesis_outputs++;
    } else if (s == NV2GC_SCOPE_PARAM) {
        /* The file's governed values exist only in a version-7 document
         * (the top-level section, config_version included, is complete
         * before the first block header). Repeats and unknown ids are
         * judged by nodus_witness_v2_gen_v7_fill_closure — one authority
         * per rule; here only the array bound. */
        if (st->cfg->config_version != NODUS_V2_GEN_CONFIG_VERSION_V7) {
            fprintf(stderr,
                    "genesis config line %zu: a [param] block exists only "
                    "under config_version = 7; a version-5 or version-6 "
                    "document has no field for it and would drop it "
                    "silently.\n", lineno);
            return -1;
        }
        if (st->cfg->param_row_count >= NODUS_V2_GEN_MAX_PARAM_ROWS) {
            fprintf(stderr,
                    "genesis config line %zu: more than %u [param] blocks "
                    "— the config array bound.\n",
                    lineno, (unsigned)NODUS_V2_GEN_MAX_PARAM_ROWS);
            return -1;
        }
        st->cfg->param_row_count++;
    }

    st->scope = s;
    st->seen = 0;
    st->scope_line = lineno;
    return 0;
}

/* Mark a key seen, refusing a repeat. The refusal is the point: a
 * duplicate has two defensible resolutions (first-wins, last-wins) and
 * a parser that silently picks one is a parser another build could
 * disagree with. */
static int nv2gc_mark(nv2gc_state_t *st, unsigned bit, const char *key,
                      size_t lineno) {
    if (st->seen & bit) {
        fprintf(stderr,
                "genesis config line %zu: duplicate key '%s' in the block "
                "opened at line %zu — REFUSED. There is no first-wins or "
                "last-wins rule here; two rules would be two chains.\n",
                lineno, key, st->scope_line);
        return -1;
    }
    st->seen |= bit;
    return 0;
}

/* ── key dispatch ────────────────────────────────────────────────── */

static void nv2gc_bad_value(size_t lineno, const char *key,
                            const char *expected) {
    fprintf(stderr, "genesis config line %zu: key '%s' — %s\n",
            lineno, key, expected);
}

static int nv2gc_assign_top(nv2gc_state_t *st, const char *key,
                            const char *val, size_t lineno) {
    struct { const char *name; unsigned bit; uint64_t *dst; } tbl[] = {
        { "total_supply_raw",      NV2GC_K_TOTAL_SUPPLY,
          &st->cfg->total_supply_raw },
        { "epoch_length",          NV2GC_K_EPOCH_LENGTH,
          &st->cfg->epoch_length },
        { "blocks_per_year",       NV2GC_K_BLOCKS_YEAR,
          &st->cfg->blocks_per_year },
        { "decimal_unit",          NV2GC_K_DECIMAL_UNIT,
          &st->cfg->decimal_unit },
        { "inflation_start_block", NV2GC_K_INFL_START,
          &st->cfg->inflation_start_block },
    };
    for (size_t i = 0; i < sizeof(tbl) / sizeof(tbl[0]); i++) {
        if (strcmp(key, tbl[i].name) != 0) continue;
        if (nv2gc_mark(st, tbl[i].bit, key, lineno) != 0) return -1;
        if (nv2gc_u64(val, tbl[i].dst) != 0) {
            nv2gc_bad_value(lineno, key,
                "expected a base-10 unsigned 64-bit integer with no sign, "
                "no spaces inside the value and no trailing characters. "
                "An out-of-range value is REFUSED, never clamped.");
            return -1;
        }
        st->top_seen |= tbl[i].bit;
        return 0;
    }

    /* ── the version-3 top-level keys ─────────────────────────────────
     * Same three-part shape as the table above: mark (which refuses a
     * duplicate), parse strictly, record. (Before tokenomics-v3 P4 a
     * version-2 file that named one was refused at EOF; there is no
     * version-2 file any more.) */
    {
        struct { const char *name; unsigned bit; uint64_t *dst; } u3[] = {
            { "genesis_time_ms",     NV2GC_K_GENESIS_TIME,
              &st->cfg->genesis_time_ms },
            { "initial_height",      NV2GC_K_INITIAL_HEIGHT,
              &st->cfg->initial_height },
            { "reward_pool_initial", NV2GC_K_REWARD_POOL,
              &st->cfg->reward_pool_initial },
            { "reward_divisor_log2", NV2GC_K_REWARD_DIV,
              &st->cfg->reward_divisor_log2 },
            { "payout_interval_epochs", NV2GC_K_PAYOUT_EPOCHS,
              &st->cfg->payout_interval_epochs },
            { "gas_price_raw_per_unit", NV2GC_K_GAS_PRICE,
              &st->cfg->gas_price_raw_per_unit },
            { "token_create_fee_raw", NV2GC_K_TC_FEE,
              &st->cfg->token_create_fee_raw },
            { "version_app",         NV2GC_K_VERSION_APP,
              &st->cfg->consensus_params.version.app },
        };
        for (size_t i = 0; i < sizeof(u3) / sizeof(u3[0]); i++) {
            if (strcmp(key, u3[i].name) != 0) continue;
            if (nv2gc_mark(st, u3[i].bit, key, lineno) != 0) return -1;
            if (nv2gc_u64(val, u3[i].dst) != 0) {
                nv2gc_bad_value(lineno, key,
                    "expected a base-10 unsigned 64-bit integer.");
                return -1;
            }
            st->top_seen |= u3[i].bit;
            return 0;
        }
    }
    {
        struct { const char *name; unsigned bit; int64_t *dst; } i3[] = {
            { "block_max_bytes",     NV2GC_K_BLK_MAX_BYTES,
              &st->cfg->consensus_params.block.max_bytes },
            { "block_max_gas",       NV2GC_K_BLK_MAX_GAS,
              &st->cfg->consensus_params.block.max_gas },
            { "evidence_max_age_num_blocks", NV2GC_K_EV_MAX_AGE_NB,
              &st->cfg->consensus_params.evidence.max_age_num_blocks },
            { "evidence_max_age_duration_ns", NV2GC_K_EV_MAX_AGE_NS,
              &st->cfg->consensus_params.evidence.max_age_duration_ns },
            { "evidence_max_bytes",  NV2GC_K_EV_MAX_BYTES,
              &st->cfg->consensus_params.evidence.max_bytes },
            { "abci_vote_extensions_enable_height", NV2GC_K_ABCI_VE_HEIGHT,
              &st->cfg->consensus_params.abci.vote_extensions_enable_height },
        };
        for (size_t i = 0; i < sizeof(i3) / sizeof(i3[0]); i++) {
            if (strcmp(key, i3[i].name) != 0) continue;
            if (nv2gc_mark(st, i3[i].bit, key, lineno) != 0) return -1;
            if (nv2gc_i64(val, i3[i].dst) != 0) {
                nv2gc_bad_value(lineno, key,
                    "expected a base-10 signed 64-bit integer (a leading "
                    "'-' is the only sign; -1 is the reference's "
                    "'unlimited' for block_max_gas).");
                return -1;
            }
            st->top_seen |= i3[i].bit;
            return 0;
        }
    }
    if (strcmp(key, "config_version") == 0) {
        if (nv2gc_mark(st, NV2GC_K_CONFIG_VERSION, key, lineno) != 0)
            return -1;
        uint64_t v = 0;
        /* tokenomics-v3 P4 (OBLIGATION atlas-dec-71525f3b): version 2 —
         * the pure-V2 chain with a height-0 genesis block — is DELETED
         * with its derivation. Final pre-testnet wipe W-A: version 3 is
         * RETIRED too (no treasury pools). General multisig: version 4 is
         * RETIRED as well (no genesis outputs); 5 is the only schema this
         * build derives. */
        if (nv2gc_u64(val, &v) != 0 ||
            (v != (uint64_t)NODUS_V2_GEN_CONFIG_VERSION_V5 &&
             v != (uint64_t)NODUS_V2_GEN_CONFIG_VERSION_V6 &&
             v != (uint64_t)NODUS_V2_GEN_CONFIG_VERSION_V7)) {
            nv2gc_bad_value(lineno, key,
                "expected 5, 6 or 7 (the cometbft genesis document with the "
                "nine [treasury] pools and the [genesis_output] blocks; 6 "
                "adds the optional per-output `unlock_block`; 7, the "
                "mainnet document of a chain born at a rule-set "
                "generation, adds `birth_generation`, a per-validator "
                "`owner` and the optional [param] blocks). Version "
                "4 (no genesis outputs), 3 (no treasury) and 2 (the pure-V2 "
                "chain) are not schemas this build derives.");
            return -1;
        }
        st->cfg->config_version = (uint32_t)v;
        st->top_seen |= NV2GC_K_CONFIG_VERSION;
        return 0;
    }
    if (strcmp(key, "birth_generation") == 0) {
        /* V7-4. Whether the file's version is 7 is judged at EOF (the
         * top-level keys come in any order), where a version-5 or
         * version-6 file naming it is refused rather than dropped. */
        if (nv2gc_mark(st, NV2GC_K_BIRTH_GEN, key, lineno) != 0) return -1;
        uint64_t v = 0;
        if (nv2gc_u64(val, &v) != 0 || v > (uint64_t)UINT32_MAX) {
            nv2gc_bad_value(lineno, key,
                "expected a base-10 integer — the rule-set generation the "
                "chain is born at (this build accepts 8). The field is a "
                "uint32_t and an out-of-range value is refused, not "
                "truncated.");
            return -1;
        }
        st->cfg->birth_generation = (uint32_t)v;
        st->top_seen |= NV2GC_K_BIRTH_GEN;
        return 0;
    }
    if (strcmp(key, "consensus_protocol") == 0) {
        if (nv2gc_mark(st, NV2GC_K_CONSENSUS_PROTO, key, lineno) != 0)
            return -1;
        uint64_t v = 0;
        if (nv2gc_u64(val, &v) ||
            v != (uint64_t)NODUS_V2_GEN_CONSENSUS_COMETBFT) {
            nv2gc_bad_value(lineno, key,
                "expected 1 — cometbft @709fd12b, the only consensus this "
                "build implements. 0 is not 'unset': a genesis that does "
                "not name its consensus has no validity rules.");
            return -1;
        }
        st->cfg->consensus_protocol = (uint32_t)v;
        st->top_seen |= NV2GC_K_CONSENSUS_PROTO;
        return 0;
    }
    return 1;                                     /* not a top-level key */
}

static int nv2gc_assign_validator(nv2gc_state_t *st, const char *key,
                                  const char *val, size_t lineno) {
    /* n_validators >= 1 here by construction: the ONLY way this scope
     * becomes open is nv2gc_open_scope(VALIDATOR), which increments the
     * count — after its bound check — before it sets the scope. */
    nodus_v2_gen_validator_t *v =
        &st->cfg->validators[st->cfg->n_validators - 1u];

    if (strcmp(key, "pubkey") == 0) {
        if (nv2gc_mark(st, NV2GC_K_PUBKEY, key, lineno) != 0) return -1;
        if (nv2gc_hex(val, DNAC_PUBKEY_SIZE, v->pubkey) != 0) {
            nv2gc_bad_value(lineno, key,
                "expected exactly 5184 LOWERCASE hex characters "
                "(DNAC_PUBKEY_SIZE = 2592 bytes).");
            return -1;
        }
        return 0;
    }
    if (strcmp(key, "unstake_destination_pubkey") == 0) {
        if (nv2gc_mark(st, NV2GC_K_UNSTAKE_PK, key, lineno) != 0) return -1;
        if (nv2gc_hex(val, DNAC_PUBKEY_SIZE,
                      v->unstake_destination_pubkey) != 0) {
            nv2gc_bad_value(lineno, key,
                "expected exactly 5184 LOWERCASE hex characters "
                "(DNAC_PUBKEY_SIZE = 2592 bytes).");
            return -1;
        }
        return 0;
    }
    if (strcmp(key, "unstake_destination_fp") == 0) {
        if (nv2gc_mark(st, NV2GC_K_UNSTAKE_FP, key, lineno) != 0) return -1;
        if (nv2gc_fp(val, v->unstake_destination_fp) != 0) {
            nv2gc_bad_value(lineno, key,
                "expected exactly 128 LOWERCASE hex characters — the "
                "destination ADDRESS (a single-key SHA3-512(pubkey) or "
                "an M-of-N multisig address; the genesis seats use the "
                "Foundation multisig address). Uppercase is "
                "refused: the graduation predicate that later reads this "
                "field accepts lowercase only, so an uppercase digit "
                "would derive a chain that HALTS at its first retirement.");
            return -1;
        }
        return 0;
    }
    if (strcmp(key, "self_stake") == 0) {
        if (nv2gc_mark(st, NV2GC_K_SELF_STAKE, key, lineno) != 0) return -1;
        if (nv2gc_u64(val, &v->self_stake) != 0) {
            nv2gc_bad_value(lineno, key,
                "expected a base-10 unsigned 64-bit integer (raw units).");
            return -1;
        }
        return 0;
    }
    if (strcmp(key, "commission_bps") == 0) {
        if (nv2gc_mark(st, NV2GC_K_COMMISSION, key, lineno) != 0) return -1;
        uint64_t tmp = 0;
        /* Two separate obligations, and only the first is the parser's:
         * the field is a uint16_t, so a value above 65535 is not
         * REPRESENTABLE and truncating it would store a number the
         * operator never typed. The POLICY ceiling
         * (DNAC_COMMISSION_BPS_MAX) stays with gen_plan_build
         * (nodus_witness_v2_gen.c:584-589) — one authority per rule. */
        if (nv2gc_u64(val, &tmp) != 0 || tmp > (uint64_t)UINT16_MAX) {
            nv2gc_bad_value(lineno, key,
                "expected a base-10 integer in [0, 65535] — the field is a "
                "uint16_t and an out-of-range value is refused, not "
                "truncated.");
            return -1;
        }
        v->commission_bps = (uint16_t)tmp;
        return 0;
    }
    /* V7-2 (config_version 7 only): the validator's owner address, 128
     * lowercase hex characters = 64 raw bytes. The version is known here —
     * the top-level section is complete before the first block header. */
    if (strcmp(key, "owner") == 0) {
        if (st->cfg->config_version != NODUS_V2_GEN_CONFIG_VERSION_V7) {
            nv2gc_bad_value(lineno, key,
                "`owner` exists only under config_version = 7; a version-5 "
                "or version-6 document has no field for it and would drop "
                "it silently.");
            return -1;
        }
        if (nv2gc_mark(st, NV2GC_K_OWNER, key, lineno) != 0) return -1;
        if (nv2gc_hex(val, sizeof(v->owner), v->owner) != 0) {
            nv2gc_bad_value(lineno, key,
                "expected exactly 128 LOWERCASE hex characters — the owner "
                "ADDRESS of the validator's self-delegation (the "
                "Foundation key layout input; all-zero is refused by the "
                "builder).");
            return -1;
        }
        return 0;
    }
    /* The Comet row's display name (a version-3 field). It is stored at the
     * validator's FILE position; nodus_witness_v2_gen_v3_fill_comet_rows
     * re-keys it by public key when it puts the rows into the canonical
     * order, so the name follows its validator rather than its line. */
    if (strcmp(key, "name") == 0) {
        if (nv2gc_mark(st, NV2GC_K_NAME, key, lineno) != 0) return -1;
        nodus_v2_gen_cmt_validator_t *row =
            &st->cfg->comet_validators[st->cfg->n_validators - 1u];
        if (nv2gc_name(val, row->name, NODUS_V2_GEN_CMT_NAME_MAX,
                       &row->name_len) != 0) {
            nv2gc_bad_value(lineno, key,
                "expected 1 to 63 characters of [A-Za-z0-9._-]. The name "
                "is carried inside the genesis document every node "
                "hashes, so no byte a reader cannot see may enter it; "
                "omit the key entirely for an empty name.");
            return -1;
        }
        return 0;
    }
    return 1;                                     /* not a validator key */
}

static int nv2gc_assign_alloc(nv2gc_state_t *st, const char *key,
                              const char *val, size_t lineno) {
    /* n_allocs >= 1 and the slot exists here by construction: this scope
     * is only opened by nv2gc_open_scope(ALLOCATION), which grows the
     * array and then increments the count before setting the scope. */
    nodus_v2_gen_alloc_t *a = &st->allocs[st->n_allocs - 1u];

    if (strcmp(key, "source_id") == 0) {
        if (nv2gc_mark(st, NV2GC_K_SOURCE_ID, key, lineno) != 0) return -1;
        if (nv2gc_hex(val, NODUS_V2_GEN_SRCID_LEN, a->source_id) != 0) {
            nv2gc_bad_value(lineno, key,
                "expected exactly 128 LOWERCASE hex characters (64 bytes).");
            return -1;
        }
        return 0;
    }
    if (strcmp(key, "dest_binding") == 0) {
        if (nv2gc_mark(st, NV2GC_K_DEST_BINDING, key, lineno) != 0) return -1;
        if (nv2gc_hex(val, 64u, a->dest_binding) != 0) {
            nv2gc_bad_value(lineno, key,
                "expected exactly 128 LOWERCASE hex characters = "
                "SHA3-512(claimant pubkey) — the claim pipeline compares "
                "this field byte-for-byte.");
            return -1;
        }
        return 0;
    }
    if (strcmp(key, "amount") == 0) {
        if (nv2gc_mark(st, NV2GC_K_AMOUNT, key, lineno) != 0) return -1;
        if (nv2gc_u64(val, &a->amount) != 0) {
            nv2gc_bad_value(lineno, key,
                "expected a base-10 unsigned 64-bit integer (raw units).");
            return -1;
        }
        return 0;
    }
    return 1;                                    /* not an allocation key */
}

/* W-A — one keyless treasury pool. The block is stored at its FILE
 * position (the n-th [treasury] block fills treasury[n-1]); the builder
 * then requires treasury[i].pool_id == i + 1, so the blocks must appear
 * in pool order 1..9. Parsing only proves REPRESENTABILITY here — the
 * pool-set rule and the INT64_MAX storage bound on a balance are
 * gen_plan_build's (one authority per rule). */
static int nv2gc_assign_treasury(nv2gc_state_t *st, const char *key,
                                 const char *val, size_t lineno) {
    /* n_treasury >= 1 here by construction: this scope is only opened by
     * nv2gc_open_scope(TREASURY), which bounds and increments it first. */
    nodus_v2_gen_treasury_t *t = &st->cfg->treasury[st->n_treasury - 1u];

    if (strcmp(key, "pool_id") == 0) {
        if (nv2gc_mark(st, NV2GC_K_POOL_ID, key, lineno) != 0) return -1;
        uint64_t tmp = 0;
        if (nv2gc_u64(val, &tmp) != 0 || tmp > (uint64_t)UINT32_MAX) {
            nv2gc_bad_value(lineno, key,
                "expected a base-10 integer (the pool number, 1..9 in "
                "block order) — the field is a uint32_t and an "
                "out-of-range value is refused, not truncated.");
            return -1;
        }
        t->pool_id = (uint32_t)tmp;
        return 0;
    }
    if (strcmp(key, "balance") == 0) {
        if (nv2gc_mark(st, NV2GC_K_BALANCE, key, lineno) != 0) return -1;
        if (nv2gc_u64(val, &t->balance) != 0) {
            nv2gc_bad_value(lineno, key,
                "expected a base-10 unsigned 64-bit integer (raw units; "
                "0 is a legal balance).");
            return -1;
        }
        return 0;
    }
    return 1;                                      /* not a treasury key */
}

/* General multisig — one genesis output, stored at its FILE position
 * (the n-th [genesis_output] block fills genesis_outputs[n-1]; that
 * position is the coin's identity index). Parsing proves
 * REPRESENTABILITY only: the all-zero-owner refusal and the 1..INT64_MAX
 * amount bound are gen_plan_build's (one authority per rule). */
static int nv2gc_assign_genout(nv2gc_state_t *st, const char *key,
                               const char *val, size_t lineno) {
    nodus_v2_gen_output_t *o =
        &st->cfg->genesis_outputs[st->cfg->n_genesis_outputs - 1u];

    if (strcmp(key, "owner") == 0) {
        if (nv2gc_mark(st, NV2GC_K_GO_OWNER, key, lineno) != 0) return -1;
        if (nv2gc_hex(val, 64, o->owner) != 0) {
            nv2gc_bad_value(lineno, key,
                "expected exactly 128 LOWERCASE hex characters — the owner "
                "ADDRESS (a single-key SHA3-512(pubkey) or an M-of-N "
                "multisig address, `nodus-cli msig address`).");
            return -1;
        }
        return 0;
    }
    if (strcmp(key, "amount") == 0) {
        if (nv2gc_mark(st, NV2GC_K_GO_AMOUNT, key, lineno) != 0) return -1;
        if (nv2gc_u64(val, &o->amount) != 0) {
            nv2gc_bad_value(lineno, key,
                "expected a base-10 unsigned 64-bit integer (raw units).");
            return -1;
        }
        return 0;
    }
    if (strcmp(key, "unlock_block") == 0) {
        /* HF-10 vesting lock. The top-level section (config_version
         * included) is complete before the first block header, so the
         * version is known here. Versions 6 AND 7 carry the field (plan
         * §13 C-2: the gate is "version >= 6"; an absent version reads
         * 0 and is refused too). */
        if (st->cfg->config_version < NODUS_V2_GEN_CONFIG_VERSION_V6) {
            nv2gc_bad_value(lineno, key,
                "`unlock_block` exists only under config_version = 6 or 7; "
                "a version-5 document has no field for it and would drop "
                "it silently.");
            return -1;
        }
        if (nv2gc_mark(st, NV2GC_K_GO_UNLOCK, key, lineno) != 0) return -1;
        uint64_t ub = 0;
        if (nv2gc_u64(val, &ub) != 0 || ub > (uint64_t)INT64_MAX) {
            nv2gc_bad_value(lineno, key,
                "expected a base-10 unsigned integer 0 .. 9223372036854775807 "
                "(the block height up to which the coin is locked; it is "
                "spendable from unlock_block + 1).");
            return -1;
        }
        o->unlock_block = ub;
        return 0;
    }
    return 1;                                /* not a genesis-output key */
}

/* Mainnet genesis (config_version 7) — one GOVERNED parameter value, stored
 * at its FILE position in cfg->param_rows (the n-th [param] block fills
 * param_rows[n-1]). Parsing proves REPRESENTABILITY only: that the id is a
 * governed one, appears once, and its value is in the scalar rules' range
 * are the builder's (nodus_witness_v2_gen_v7_fill_closure, then
 * gen_plan_build) — one authority per rule. */
static int nv2gc_assign_param(nv2gc_state_t *st, const char *key,
                              const char *val, size_t lineno) {
    nodus_v2_gen_param_row_t *r =
        &st->cfg->param_rows[st->cfg->param_row_count - 1u];

    if (strcmp(key, "param_id") == 0) {
        if (nv2gc_mark(st, NV2GC_K_PARAM_ID, key, lineno) != 0) return -1;
        uint64_t tmp = 0;
        if (nv2gc_u64(val, &tmp) != 0 || tmp > (uint64_t)UINT8_MAX) {
            nv2gc_bad_value(lineno, key,
                "expected a base-10 integer 0 .. 255 — the chain-config "
                "parameter id (the field is a uint8_t; an out-of-range "
                "value is refused, not truncated).");
            return -1;
        }
        r->param_id = (uint8_t)tmp;
        return 0;
    }
    if (strcmp(key, "value") == 0) {
        if (nv2gc_mark(st, NV2GC_K_PARAM_VALUE, key, lineno) != 0) return -1;
        if (nv2gc_u64(val, &r->value) != 0) {
            nv2gc_bad_value(lineno, key,
                "expected a base-10 unsigned 64-bit integer (the "
                "parameter's raw value).");
            return -1;
        }
        return 0;
    }
    return 1;                                       /* not a param key */
}

/* ── the parse ───────────────────────────────────────────────────── */

void nodus_v2_gen_config_free(nodus_v2_gen_config_t *cfg) {
    if (!cfg) return;
    /* `allocs` is const in the struct because the BUILDER never writes
     * through it (nodus_witness_v2_gen.h:279). This module allocated the
     * storage, so discarding that qualifier here is discarding a
     * statement about mutation, not one about ownership. */
    void *owned = (void *)(uintptr_t)cfg->allocs;
    free(owned);
    free(cfg);
}

int nodus_v2_gen_config_parse_file(const char *path,
                                   nodus_v2_gen_config_t **out_cfg) {
    if (!out_cfg) return -1;
    *out_cfg = NULL;
    if (!path || !path[0]) {
        fprintf(stderr, "genesis config: no path given.\n");
        return -1;
    }

    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "genesis config: cannot open %s\n", path);
        return -1;
    }

    nv2gc_state_t st;
    memset(&st, 0, sizeof(st));
    st.scope = NV2GC_SCOPE_TOP;
    st.scope_line = 0;

    /* ⚠ ROUGHLY 240 KB since the version-3 fields arrived (it was ~160
     * KB). calloc, never a stack instance — the type says so in
     * nodus_witness_v2_gen.h and a stack copy overflows the default
     * thread stack the same way nodus_witness_t does. calloc also means
     * every byte this parser does not write is zero, which matters both
     * for the pad the config encoder walks and for the OUTPUT fields
     * (app_hash, chain_id) no file may name. */
    st.cfg = calloc(1, sizeof(*st.cfg));
    char *line = malloc(NV2GC_MAX_LINE);
    if (!st.cfg || !line) {
        fprintf(stderr, "genesis config: out of memory.\n");
        free(st.cfg);
        free(line);
        fclose(fp);
        return -1;
    }

    int rc = -1;
    size_t lineno = 0;
    for (;;) {
        lineno++;
        int lr = nv2gc_readline(fp, line, NV2GC_MAX_LINE, lineno);
        if (lr < 0) goto out;
        if (lr == 0) break;                                    /* EOF   */

        /* A '#' begins a comment wherever it appears. No value in this
         * format may legally contain one — every value is decimal digits
         * or lowercase hex — so there is no quoting rule to get wrong
         * and no way for a comment to eat a byte that mattered. */
        char *hash = strchr(line, '#');
        if (hash) *hash = 0;

        /* Trim horizontal whitespace at both ends. Note what is NOT
         * trimmed: whitespace INSIDE a value. The value parsers reject
         * any non-digit / non-hex byte, so "1 000" and " 12" (after the
         * '=' had its own padding removed) are refusals, not 1000 and
         * 12. That is the "no leading whitespace inside the value" rule
         * — it is enforced by the charset, so it cannot be forgotten at
         * one call site and kept at another. */
        char *s = line;
        while (*s && nv2gc_is_hspace(*s)) s++;
        size_t slen = strlen(s);
        while (slen > 0 && nv2gc_is_hspace(s[slen - 1])) s[--slen] = 0;
        if (slen == 0) continue;                        /* blank/comment */

        /* Block header. */
        if (s[0] == '[') {
            if (strcmp(s, "[validator]") == 0) {
                if (nv2gc_open_scope(&st, NV2GC_SCOPE_VALIDATOR,
                                     lineno) != 0) goto out;
            } else if (strcmp(s, "[allocation]") == 0) {
                if (nv2gc_open_scope(&st, NV2GC_SCOPE_ALLOCATION,
                                     lineno) != 0) goto out;
            } else if (strcmp(s, "[treasury]") == 0) {
                if (nv2gc_open_scope(&st, NV2GC_SCOPE_TREASURY,
                                     lineno) != 0) goto out;
            } else if (strcmp(s, "[genesis_output]") == 0) {
                if (nv2gc_open_scope(&st, NV2GC_SCOPE_GENOUT,
                                     lineno) != 0) goto out;
            } else if (strcmp(s, "[param]") == 0) {
                if (nv2gc_open_scope(&st, NV2GC_SCOPE_PARAM,
                                     lineno) != 0) goto out;
            } else {
                char echo[NV2GC_ECHO_MAX + 4];
                nv2gc_echo(s, echo);
                fprintf(stderr,
                        "genesis config line %zu: unknown block header '%s' "
                        "— only [validator], [allocation], [treasury], "
                        "[genesis_output] and (version 7) [param] exist.\n",
                        lineno, echo);
                goto out;
            }
            continue;
        }

        /* key = value */
        char *eq = strchr(s, '=');
        if (!eq) {
            char echo[NV2GC_ECHO_MAX + 4];
            nv2gc_echo(s, echo);
            if (nv2gc_has_bom(s)) {
                fprintf(stderr,
                        "genesis config line %zu: the file begins with a "
                        "UTF-8 byte-order mark (EF BB BF). The line looks "
                        "correct in an editor because the BOM is invisible. "
                        "Save the file as UTF-8 WITHOUT a BOM, or strip the "
                        "first three bytes.\n", lineno);
            } else {
                fprintf(stderr,
                        "genesis config line %zu: not 'key = value' and not "
                        "a block header: '%s'\n", lineno, echo);
            }
            goto out;
        }
        *eq = 0;
        char *key = s;
        char *val = eq + 1;

        size_t klen = strlen(key);
        while (klen > 0 && nv2gc_is_hspace(key[klen - 1])) key[--klen] = 0;
        while (*val && nv2gc_is_hspace(*val)) val++;
        size_t vlen = strlen(val);
        while (vlen > 0 && nv2gc_is_hspace(val[vlen - 1])) val[--vlen] = 0;

        if (klen == 0 || klen >= NV2GC_MAX_KEY) {
            fprintf(stderr,
                    "genesis config line %zu: empty or over-long key name.\n",
                    lineno);
            goto out;
        }
        for (size_t i = 0; i < klen; i++) {
            if (nv2gc_is_keychar(key[i])) continue;
            /* The BOM lands here when line 1 is a key rather than a
             * comment, and "a byte that is not [a-z0-9_]" is true but
             * useless: the operator sees a key that looks perfect. */
            if (i == 0 && nv2gc_has_bom(key)) {
                fprintf(stderr,
                        "genesis config line %zu: the file begins with a "
                        "UTF-8 byte-order mark (EF BB BF) glued to the key "
                        "name. It is invisible in an editor. Save as UTF-8 "
                        "WITHOUT a BOM, or strip the first three bytes.\n",
                        lineno);
            } else {
                fprintf(stderr,
                        "genesis config line %zu: key name contains a byte "
                        "that is not [a-z0-9_].\n", lineno);
            }
            goto out;
        }
        if (vlen == 0) {
            fprintf(stderr,
                    "genesis config line %zu: key '%s' has an empty value. "
                    "An empty value is REFUSED, not read as zero.\n",
                    lineno, key);
            goto out;
        }

        int ar;
        switch (st.scope) {
            case NV2GC_SCOPE_VALIDATOR:
                ar = nv2gc_assign_validator(&st, key, val, lineno); break;
            case NV2GC_SCOPE_ALLOCATION:
                ar = nv2gc_assign_alloc(&st, key, val, lineno); break;
            case NV2GC_SCOPE_TREASURY:
                ar = nv2gc_assign_treasury(&st, key, val, lineno); break;
            case NV2GC_SCOPE_GENOUT:
                ar = nv2gc_assign_genout(&st, key, val, lineno); break;
            case NV2GC_SCOPE_PARAM:
                ar = nv2gc_assign_param(&st, key, val, lineno); break;
            default:
                ar = nv2gc_assign_top(&st, key, val, lineno); break;
        }
        if (ar < 0) goto out;
        if (ar > 0) {
            /* Not a key of the OPEN scope. This is where a top-level key
             * typed after a [validator] header lands, and it is treated
             * as exactly what it is — a key that does not belong here.
             * The alternative (silently reopening the top-level scope)
             * would let a config be written whose meaning depends on
             * where the reader thinks a block ends. */
            fprintf(stderr,
                    "genesis config line %zu: unknown key '%s' in %s. An "
                    "unrecognised key is REFUSED — a typo must not leave a "
                    "structural default sitting in the slot you meant to "
                    "fill, because that default would reach the chain id.\n",
                    lineno, key,
                    st.scope == NV2GC_SCOPE_VALIDATOR  ? "a [validator] block"
                    : st.scope == NV2GC_SCOPE_ALLOCATION ? "an [allocation] block"
                    : st.scope == NV2GC_SCOPE_TREASURY ? "a [treasury] block"
                    : st.scope == NV2GC_SCOPE_GENOUT ? "a [genesis_output] block"
                    : st.scope == NV2GC_SCOPE_PARAM ? "a [param] block"
                    : "the top-level section");
            goto out;
        }
    }

    /* EOF closes the LAST open scope, whichever it is.
     *
     * The top-level section is covered even when the file ends inside a
     * block: nv2gc_open_scope calls nv2gc_close_scope BEFORE it
     * overwrites `seen`, so the FIRST block header is exactly where the
     * top-level section's completeness was decided. A file that opens a
     * [validator] block without having named all five economic keys
     * therefore refuses at that header, and a file that names no keys at
     * all and opens no blocks refuses right here. Both paths run through
     * the one mask, so there is no second place for the rule to drift. */
    if (nv2gc_close_scope(&st, lineno) != 0) goto out;

    /* ── the two forced constants ─────────────────────────────────────
     * Set here and NOT settable from the file. Each has exactly one
     * legal value and the builder refuses every other one — the claim
     * window at nodus_witness_v2_gen.c:553-575 — so this is not a hidden
     * default: there is no second value a default could be masking.
     * Naming either of them in the file is an unknown key, which is how
     * the operator learns they are not knobs.
     *
     * `config_version` is NOT one of them: it is REQUIRED in the file.
     * It left this list when the version-3 document arrived, and "absent
     * means 2" stood until tokenomics-v3 P4 deleted version 2
     * (OBLIGATION atlas-dec-71525f3b). An absent version is now REFUSED
     * rather than defaulted to 3: a file written for the deleted schema
     * must not be read as the new one because it said nothing — the
     * format's own rule is that absent is never a value.
     */
    if (!(st.top_seen & NV2GC_K_CONFIG_VERSION)) {
        fprintf(stderr,
                "genesis config: no 'config_version' key. It is required "
                "and must be 5 (the cometbft genesis document with the "
                "treasury pools and genesis outputs) — versions 2 to 4 are "
                "not derived by "
                "this build, and an absent version is refused rather than "
                "guessed.\n");
        goto out;
    }
    /* V7-4: `birth_generation` is REQUIRED under version 7 and exists only
     * there. Absent is never a value (never defaulted from this build's
     * newest generation — one document must derive one chain on every
     * build), and a version-5 or version-6 file naming it would have it
     * silently dropped by the encoding. */
    if (st.cfg->config_version == NODUS_V2_GEN_CONFIG_VERSION_V7) {
        if (!(st.top_seen & NV2GC_K_BIRTH_GEN)) {
            fprintf(stderr,
                    "genesis config: a version-7 document must name "
                    "`birth_generation` (the rule-set generation the chain "
                    "is born at). It is never defaulted.\n");
            goto out;
        }
    } else if (st.top_seen & NV2GC_K_BIRTH_GEN) {
        fprintf(stderr,
                "genesis config: `birth_generation` exists only under "
                "config_version = 7; a version-5 or version-6 document has "
                "no field for it and would drop it silently.\n");
        goto out;
    }
    /* W-A: EXACTLY the nine [treasury] blocks — refused HERE with a
     * sentence about the file, not left to the builder's "treasury[i]
     * pool_id 0" (the allocation-count precedent below). A missing pool
     * is never read as a zero balance: absent is never a value. */
    if (st.n_treasury != NODUS_V2_GEN_TREASURY_POOLS) {
        fprintf(stderr,
                "genesis config: %u [treasury] blocks — a version-5 "
                "document carries EXACTLY %u, one per pool 1..%u in that "
                "order (write balance = 0 for an empty pool).\n",
                (unsigned)st.n_treasury,
                (unsigned)NODUS_V2_GEN_TREASURY_POOLS,
                (unsigned)NODUS_V2_GEN_TREASURY_POOLS);
        goto out;
    }
    st.cfg->claim_start_height = 0;
    st.cfg->claim_end_height   = UINT64_MAX;

    /* AT LEAST ONE [allocation] — refused HERE, not left to the builder.
     *
     * gen_plan_build does reject n_allocs == 0, so nothing unsafe could
     * reach a chain either way. But the two refusals are not equally
     * useful to the person who has to fix the file: this one can say
     * "your config file has no [allocation] block", while the builder's
     * arrives after the derivation has begun and names a struct field.
     * A gap found by a coverage review of the test file, not by a
     * failure — the parser accepted it and nothing downstream cared,
     * which is exactly the shape that survives review. */
    if (st.n_allocs == 0) {
        fprintf(stderr,
                "genesis config: not one [allocation] block in the whole "
                "file. A chain with no distribution has nothing claimable "
                "and is refused — add at least one, or this is the wrong "
                "config file.\n");
        goto out;
    }

    /* The allocation array is LENT to the config here, before the
     * version-3 step below, because deriving the Comet rows runs the
     * builder's shared rules and those read the allocations. OWNERSHIP
     * does not move until the very end, so the `out:` label still frees
     * the array exactly once on every failure path. */
    st.cfg->n_allocs = st.n_allocs;
    st.cfg->allocs   = st.allocs;

    /* ── version 5: the required keys, the defaults, the Comet rows ───
     * The condition always holds here — the key is required above and
     * nv2gc_assign_top refuses any value but 5 — and is kept as the
     * explicit statement of which document this block completes. (The
     * "version-2 file carrying a version-3 key" refusal that stood before
     * this block is gone with version 2, tokenomics-v3 P4.) */
    if (st.cfg->config_version == NODUS_V2_GEN_CONFIG_VERSION_V5 ||
        st.cfg->config_version == NODUS_V2_GEN_CONFIG_VERSION_V6 ||
        st.cfg->config_version == NODUS_V2_GEN_CONFIG_VERSION_V7) {
        if ((st.top_seen & NV2GC_V3_REQUIRED) != NV2GC_V3_REQUIRED) {
            fprintf(stderr,
                    "genesis config: a version-3 document must name BOTH "
                    "genesis_time_ms (UTC milliseconds — the producer "
                    "supplies it; a derivation never reads a clock) and "
                    "initial_height (0 and 1 both start the chain at "
                    "height 1 but are DIFFERENT chain ids, so the choice "
                    "is yours to write down).\n");
            goto out;
        }

        /* The defaults come from the BUILDER, never from a value typed
         * here: nodus_witness_v2_gen_v3_defaults installs
         * cmt_default_consensus_params (the reference's params.go:86-94)
         * and the approved tokenomics-v2 numbers. Only the fields the
         * file did NOT name are taken from it. */
        nodus_v2_gen_config_t *dflt = calloc(1, sizeof(*dflt));
        if (!dflt || nodus_witness_v2_gen_v3_defaults(dflt) != 0) {
            fprintf(stderr, "genesis config: out of memory.\n");
            free(dflt);
            goto out;
        }
        if (!(st.top_seen & NV2GC_K_CONSENSUS_PROTO))
            st.cfg->consensus_protocol = dflt->consensus_protocol;
        if (!(st.top_seen & NV2GC_K_BLK_MAX_BYTES))
            st.cfg->consensus_params.block.max_bytes =
                dflt->consensus_params.block.max_bytes;
        if (!(st.top_seen & NV2GC_K_BLK_MAX_GAS))
            st.cfg->consensus_params.block.max_gas =
                dflt->consensus_params.block.max_gas;
        if (!(st.top_seen & NV2GC_K_EV_MAX_AGE_NB))
            st.cfg->consensus_params.evidence.max_age_num_blocks =
                dflt->consensus_params.evidence.max_age_num_blocks;
        if (!(st.top_seen & NV2GC_K_EV_MAX_AGE_NS))
            st.cfg->consensus_params.evidence.max_age_duration_ns =
                dflt->consensus_params.evidence.max_age_duration_ns;
        if (!(st.top_seen & NV2GC_K_EV_MAX_BYTES))
            st.cfg->consensus_params.evidence.max_bytes =
                dflt->consensus_params.evidence.max_bytes;
        if (!(st.top_seen & NV2GC_K_VERSION_APP))
            st.cfg->consensus_params.version.app =
                dflt->consensus_params.version.app;
        if (!(st.top_seen & NV2GC_K_ABCI_VE_HEIGHT))
            st.cfg->consensus_params.abci.vote_extensions_enable_height =
                dflt->consensus_params.abci.vote_extensions_enable_height;
        /* The key-type list is NOT settable: this chain has exactly one
         * signature scheme, and a second entry would be a key type no
         * validator could present. It is the builder's every time. */
        st.cfg->consensus_params.validator =
            dflt->consensus_params.validator;
        if (!(st.top_seen & NV2GC_K_REWARD_POOL))
            st.cfg->reward_pool_initial = dflt->reward_pool_initial;
        if (!(st.top_seen & NV2GC_K_REWARD_DIV))
            st.cfg->reward_divisor_log2 = dflt->reward_divisor_log2;
        if (!(st.top_seen & NV2GC_K_PAYOUT_EPOCHS))
            st.cfg->payout_interval_epochs = dflt->payout_interval_epochs;
        /* W-C: the governed fee parameters' genesis values. Their ranges
         * are the derivation's (nodus_witness_v2_gen_v3_validate). */
        if (!(st.top_seen & NV2GC_K_GAS_PRICE))
            st.cfg->gas_price_raw_per_unit = dflt->gas_price_raw_per_unit;
        if (!(st.top_seen & NV2GC_K_TC_FEE))
            st.cfg->token_create_fee_raw = dflt->token_create_fee_raw;
        /* W-A: config_version and the treasury POOL IDS are the two
         * structural fields _v3_defaults writes. Neither is copied: the
         * version is REQUIRED in the file (and already proven to be the
         * builder's by nv2gc_assign_top), and every pool id comes from
         * its own [treasury] block — gen_plan_build then refuses any id
         * that is not the default's (index + 1). The two are ASSERTED
         * equal to the builder's instead of overwritten, so a file can
         * never be silently "corrected" into a different chain. */
        if (st.cfg->config_version != dflt->config_version &&
            st.cfg->config_version != NODUS_V2_GEN_CONFIG_VERSION_V6 &&
            st.cfg->config_version != NODUS_V2_GEN_CONFIG_VERSION_V7) {
            fprintf(stderr, "genesis config: internal — config_version %u "
                    "is not the builder's %u.\n",
                    (unsigned)st.cfg->config_version,
                    (unsigned)dflt->config_version);
            free(dflt);
            goto out;
        }
        for (size_t t = 0; t < NODUS_V2_GEN_TREASURY_POOLS; t++) {
            if (st.cfg->treasury[t].pool_id != dflt->treasury[t].pool_id) {
                fprintf(stderr,
                        "genesis config: [treasury] block %zu names pool_id "
                        "%u — the blocks must list pools 1..%u in order, "
                        "so block %zu is pool %u.\n", t + 1,
                        (unsigned)st.cfg->treasury[t].pool_id,
                        (unsigned)NODUS_V2_GEN_TREASURY_POOLS, t + 1,
                        (unsigned)dflt->treasury[t].pool_id);
                free(dflt);
                goto out;
            }
        }
        free(dflt);

        /* app_hash and chain_id stay ZERO: they are OUTPUTS of the
         * derivation (the ledger's global root, then the hash of the
         * completed document) and no file may supply them. */

        /* ── version 7: the build-filled fields (plan D1, D6) ─────────
         * BEFORE the Comet rows below: _v3_fill_comet_rows runs
         * gen_plan_build, which is where the version-7 rules live, so
         * the owners (parsed above), the evidence parameters, the pins
         * and the parameter rows must all be in place first.
         *   · evidence: a late-born chain has no generation-7 edge to
         *     install N and D, so the document carries the vote-bound
         *     values — written here only where the file named none (a
         *     named value that differs is refused by gen_plan_build);
         *   · pins and rows: this build's compiled tuples and literals,
         *     with the file's [param] blocks kept as the governed values
         *     and every unnamed governed id at its compiled default. */
        if (st.cfg->config_version == NODUS_V2_GEN_CONFIG_VERSION_V7) {
            if (!(st.top_seen & NV2GC_K_EV_MAX_AGE_NB))
                st.cfg->consensus_params.evidence.max_age_num_blocks =
                    (int64_t)DNAC_HF10_MAX_AGE_BLOCKS;
            if (!(st.top_seen & NV2GC_K_EV_MAX_AGE_NS))
                st.cfg->consensus_params.evidence.max_age_duration_ns =
                    (int64_t)DNAC_HF10_MAX_AGE_DURATION_NS;
            if (nodus_witness_v2_gen_v7_fill_closure(st.cfg) != 0) {
                fprintf(stderr,
                        "genesis config: the version-7 pins and parameter "
                        "rows could not be filled for birth_generation %u "
                        "(an unaccepted generation, a [param] block for an "
                        "id that is not a governed parameter, or a repeated "
                        "id) — the builder's reason is logged above.\n",
                        (unsigned)st.cfg->birth_generation);
                goto out;
            }
        }

        /* The Comet rows. Each [validator] block's name was stored at
         * its FILE position; the public key is copied to the same
         * position here, and the builder then puts the rows into the
         * canonical pubkey order, keeping each name with its key. */
        for (uint16_t i = 0; i < st.cfg->n_validators; i++)
            memcpy(st.cfg->comet_validators[i].pub_key,
                   st.cfg->validators[i].pubkey, DNAC_PUBKEY_SIZE);
        st.cfg->n_comet_validators = st.cfg->n_validators;
        if (nodus_witness_v2_gen_v3_fill_comet_rows(st.cfg) != 0) {
            /* NOTE, because it widens this parser's contract: deriving
             * the rows runs the builder's shared config rules, so a
             * well-formed version-3 file that is not DERIVABLE is
             * refused here rather than later. The builder has already
             * logged which rule; this line says where the operator is. */
            fprintf(stderr,
                    "genesis config: the committee rows could not be "
                    "derived from the [validator] blocks. The file parsed, "
                    "but the configuration it expresses is not derivable — "
                    "the builder's reason is logged above.\n");
            goto out;
        }
    }

    st.allocs = NULL;                  /* ownership moves to the config */

    *out_cfg = st.cfg;
    st.cfg = NULL;
    rc = 0;

out:
    free(line);
    free(st.allocs);
    free(st.cfg);
    fclose(fp);
    return rc;
}
