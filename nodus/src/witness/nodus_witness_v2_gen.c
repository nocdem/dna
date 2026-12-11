/**
 * @file nodus_witness_v2_gen.c
 * @brief Ledger V2 O15J Faz 1 — the pure-V2 genesis builder.
 *
 * Contract, determinism argument, threat model and the six red-team
 * defects this module closes: the header. Every byte written here is a
 * pure function of the operator config; the derived-chain-id identity
 * (chain id = genesis BlockID = f(manifest, roots)) makes two nodes with
 * byte-identical configs structurally unable to derive different chains.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "witness/nodus_witness_v2_gen.h"

#include "witness/nodus_witness_db.h"
#include "witness/nodus_witness_domreg.h"
#include "witness/nodus_witness_emission.h"  /* DNAC_BLOCKS_PER_YEAR,
                                              * DNAC_DECIMAL_UNIT — the
                                              * committed schedule (2C)  */
#include "witness/nodus_witness_runtime.h"   /* version 7: the compiled
                                              * identity tuples (pins)    */
#include "witness/nodus_witness_validator.h"
#include "witness/nodus_witness_vset.h"
#include "witness/nodus_witness_v2_apply.h"
#include "witness/nodus_witness_v2_bundle.h"
#include "witness/nodus_witness_cmt_store.h" /* W2: the genesisDoc row   */
#include "witness/nodus_witness_v2_claims.h"
#include "witness/nodus_witness_v2_econ.h"   /* the committed econ band
                                              * read-back (Block 2C)     */
#include "witness/nodus_witness_v2_epoch.h"
#include "witness/nodus_witness_v2_schema.h"
#ifdef NODUS_EVM_ENABLED                     /* the trie is EVM-only (CMake) */
#include "witness/nodus_witness_v2_trie.h"   /* version 7: the tries and the
                                              * capture gates at birth    */
#endif
#include "nodus/nodus_chain_config.h"

#include "dnac/domain_wire.h"
#include "dnac/ledger_ids.h"
#include "dnac/manifest_wire.h"
#include "dnac/power_cap.h"                  /* version 7: the Comet rows'
                                              * power is the capped one   */
#include "dnac/validator.h"
#include "dnac/valbind_wire.h"               /* version 7: the genesis
                                              * validator_id formula      */
#include "dnac/vset_wire.h"

#include "crypto/hash/qgp_sha3.h"
#include "crypto/utils/qgp_fingerprint.h"    /* qgp_fp_raw_to_hex — the
                                              * SAME converter the legacy
                                              * staking path uses
                                              * (nodus_witness_bft.c)   */
#include "crypto/utils/qgp_log.h"

/* O16A / D3 — for NODUS_PARTIAL_WIPE_GENESIS_MARKER only. This is a
 * MACRO, not a handle: the module still takes no host and no
 * nodus_witness_t from a caller, so the G1/G2 argument that nothing
 * network-supplied can reach a derived byte
 * (nodus_witness_v2_gen.h:362-364) is untouched. */
#include "witness/nodus_witness_host.h"

#include <sqlite3.h>
#include <dirent.h>
#include <errno.h>
#include <stdint.h>     /* INT64_MAX — the signed storage bound (R2-F8) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define LOG_TAG "W_V2GEN"

/* Compile-time agreement with the codecs this module feeds. A drift in
 * any of these would surface as a runtime reject; catching it here means
 * it cannot ship at all. */
_Static_assert(DNAC_COMMITTEE_SIZE <= NODUS_V2_GEN_MAX_VALIDATORS,
               "the exact-count genesis rule must fit the config array");
_Static_assert(NODUS_V2_GEN_MAX_VALIDATORS <= NODUS_V2_ACTIVE_SET_MAX,
               "a config set larger than the active-set maximum is "
               "inexpressible on the V2 lane");
_Static_assert(NODUS_V2_GEN_SOURCE_TAG_LEN >= 1 &&
                   NODUS_V2_GEN_SOURCE_TAG_LEN <= DNA_GMAN_SRCTAG_MAX,
               "source_tag must satisfy the manifest codec bound");
_Static_assert(NODUS_V2_GEN_SRCCOMMIT_LEN <= DNA_GMAN_SRCCOMMIT_MAX,
               "source_commit must fit the manifest codec bound");
_Static_assert(NODUS_V2_GEN_SRCID_LEN >= 1 &&
                   NODUS_V2_GEN_SRCID_LEN <= DNA_DIST_SRCID_MAX,
               "source_id must satisfy the distribution-leaf bound");
_Static_assert((uint64_t)NODUS_V2_GEN_MAX_ALLOCS <= DNA_DIST_MAX_LEAVES,
               "the allocation bound must fit the snapshot-tree bound");
_Static_assert(NODUS_V2_GEN_SRCCOMMIT_LEN == NODUS_T3_TX_HASH_LEN,
               "source_commit doubles as supply_tracking.last_tx_hash");
/* Block 2C — the reserved econ band must stay OUTSIDE the governance
 * param space, or a committee vote could rewrite an economic parameter
 * that this builder committed once and for all. This is the compile-time
 * half of the guarantee; the runtime half is
 * nodus_chain_config_scalar_rules' allowlist. */
_Static_assert(NODUS_CC_ECON_PARAM_MIN > DNAC_CFG_PARAM_MAX_ID,
               "the reserved economic band overlaps the governance param "
               "space — a vote could rewrite a genesis economic parameter");
_Static_assert(NODUS_CC_ECON_PARAM_MAX <= 255u,
               "a param_id must fit the uint8_t the chain_config merkle "
               "leaf preimage stores");
/* source_commit is bound into chain_config_history.tx_hash, which the
 * schema declares NOT NULL and 64 bytes wide everywhere else. */
_Static_assert(NODUS_V2_GEN_SRCCOMMIT_LEN == 64,
               "the seeded econ rows bind source_commit as a 64-byte "
               "tx_hash");

/* ── little helpers ──────────────────────────────────────────────────── */

static void put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v;
}
static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}
static void put_be64(uint8_t *p, uint64_t v) {
    for (int i = 7; i >= 0; i--) { p[i] = (uint8_t)(v & 0xff); v >>= 8; }
}

/* Checked add. 0 on success, -1 on overflow. */
static int add_u64(uint64_t a, uint64_t b, uint64_t *out) {
    if (a > UINT64_MAX - b) return -1;
    *out = a + b;
    return 0;
}

static int gen_exec(sqlite3 *db, const char *sql) {
    char *err = NULL;
    if (sqlite3_exec(db, sql, NULL, NULL, &err) != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "exec failed: %s", err ? err : "(null)");
        if (err) sqlite3_free(err);
        return -1;
    }
    return 0;
}

/* Single-integer query. 0 with *out set, -1 on any fault — a DB failure
 * is never reported as a value. */
static int gen_count(sqlite3 *db, const char *sql, sqlite3_int64 *out) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    int rc = sqlite3_step(st);
    sqlite3_int64 v = (rc == SQLITE_ROW) ? sqlite3_column_int64(st, 0) : -1;
    sqlite3_finalize(st);
    if (rc != SQLITE_ROW || v < 0) return -1;
    *out = v;
    return 0;
}

/* Remove every regular file in `dir` and the directory itself. The
 * scratch dir only ever holds sqlite files this module created; readdir
 * order is irrelevant because every entry is removed. */
/* O15J review R2-F6 — the directory really is removed now.
 * nodus_witness_create_chain_db unconditionally mkdir()s
 * "<data_path>/archive" before it inspects anything
 * (nodus_witness.c:684-691), and on this path data_path IS the scratch
 * dir. unlink() fails with EISDIR on that subdirectory and the trailing
 * rmdir() then fails with ENOTEMPTY, both return values discarded — so
 * every derivation left <real_data_path>/v2gen.tmp/archive/ behind and
 * the header's "the directory itself" post-condition was false.
 *
 * Deliberately NOT a general recursive delete: exactly one nested
 * directory is known to exist here, it is named, and it is cleared one
 * level deep. A recursive rm rooted at a path we computed is the shape
 * that turns a truncation bug into data loss (see R2-F3 above). */
static void gen_scratch_clear_files(const char *dir) {
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;
        char p[600];
        int n = snprintf(p, sizeof(p), "%s/%s", dir, e->d_name);
        if (n < 0 || (size_t)n >= sizeof(p)) continue;
        (void)unlink(p);
    }
    closedir(d);
}

/* Exported (nodus_witness_v2_gen.h) for the joiner's adoption scratch
 * directory, which holds the same thing: create_chain_db's files and its
 * one nested "archive" directory. */
void nodus_witness_v2_scratch_clear(const char *dir) {
    if (!dir || !dir[0]) return;
    gen_scratch_clear_files(dir);

    /* The one nested directory create_chain_db is known to create. */
    char arch[600];
    int n = snprintf(arch, sizeof(arch), "%s/archive", dir);
    if (n > 0 && (size_t)n < sizeof(arch)) {
        gen_scratch_clear_files(arch);
        (void)rmdir(arch);
    }

    if (rmdir(dir) != 0 && errno != ENOENT) {
        /* Not fatal — the caller's outcome does not depend on cleanup —
         * but it must not be silent: a scratch dir that survives is how
         * a later run inherits state it did not create. */
        QGP_LOG_WARN(LOG_TAG, "scratch directory %s not removed: %s",
                     dir, strerror(errno));
    }
}

/* ── the pure-V2 probe ───────────────────────────────────────────────── */

/* The probe body. `nodus_witness_v2_gen_is_pure` is the public,
 * verdict-only face of this; the derivation additionally needs the
 * SOURCE COMMIT of a chain it found (D4), and reading it a second time
 * would mean opening the database twice and — worse — deciding the
 * verdict against one read and the identity against another.
 *
 * The three-valued contract is unchanged (1 pure / 0 not ours /
 * -1 could not tell). `out_commit` is optional and is written ONLY on a
 * 1; every other return leaves it untouched, so a caller cannot mistake
 * an unwritten buffer for a chain's identity. It is exactly
 * NODUS_V2_GEN_SRCCOMMIT_LEN wide because a manifest carrying any other
 * length is refused below rather than copied out. */
static int gen_probe_pure(const char *db_path,
                          uint8_t out_commit[NODUS_V2_GEN_SRCCOMMIT_LEN]) {
    if (!db_path) return -1;
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(db_path, &db, SQLITE_OPEN_READONLY, NULL)
        != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return -1;
    }
    /* O15J review R2-F4 — a PROBE FAILURE IS NOT AN ANSWER.
     * This used to initialise `ret = 0` and leave it there on a prepare
     * error, a mid-step SQLITE_IOERR/SQLITE_CORRUPT, or a manifest that
     * failed to decode — all reported as "this is not a pure chain",
     * indistinguishable from a clean no. `nodus/CLAUDE.md` bans exactly
     * that shape ("one error code meaning both absent and failed"), and
     * here it had teeth: gen_pure_exists would report "no chain here",
     * the idempotency short-circuit would not fire, and derive would
     * build a SECOND chain beside a damaged first one — a silent
     * two-chain state reached by one transient read error.
     *
     * A row that is absent, or present and decodes to a different
     * source tag, is a genuine 0. Everything else is -1. */
    int ret = -1;
    sqlite3_stmt *st = NULL;

    /* A TRANSIENT lock must not become a permanent verdict.
     *
     * This probe's -1 REFUSES the database at witness_post_open_gate —
     * deliberately stricter than the seam probe beside it, because a
     * chain whose role cannot be determined must not be opened as though
     * it had none. That strictness makes a momentary SQLITE_BUSY/LOCKED
     * indistinguishable from real corruption, and a node that cannot
     * open its chain does not come back on its own. nodus/BUGS.md
     * records the v0.18.19 near-miss of exactly this class: a new hard
     * -1 that would have bricked every joining node during its bootstrap
     * window.
     *
     * A busy handler is the honest fix: SQLite retries internally, so
     * BUSY can only reach us after the timeout has elapsed — by which
     * point it is a real, persistent lock and refusing IS correct. The
     * database is opened WAL before this runs (nodus_witness.c:317), so
     * readers do not block writers and this should never fire; the
     * timeout exists for the cases WAL does not cover (recovery,
     * checkpoint lock contention), not for the common path. */
    sqlite3_busy_timeout(db, 5000);

    /* Table existence is probed EXPLICITLY, not inferred from a prepare
     * failure: a legacy database simply has no v2_manifests table, and
     * that is a definitive "not a pure chain" (0), not a fault. Only a
     * genuine catalogue read failure is -1. Same three-valued shape as
     * table_exists() in nodus_witness_v2_claims.c:38. */
    {
        sqlite3_stmt *tq = NULL;
        if (sqlite3_prepare_v2(db,
                "SELECT 1 FROM sqlite_master WHERE type='table' "
                "AND name='v2_manifests'", -1, &tq, NULL) != SQLITE_OK) {
            sqlite3_close(db);
            return -1;
        }
        int trc = sqlite3_step(tq);
        sqlite3_finalize(tq);
        if (trc == SQLITE_DONE) { sqlite3_close(db); return 0; }
        if (trc != SQLITE_ROW)  {
            QGP_LOG_ERROR(LOG_TAG,
                "chain-role probe could not read the catalogue of %s "
                "after the busy timeout (sqlite rc=%d) — this is a "
                "persistent fault, not contention", db_path, trc);
            sqlite3_close(db);
            return -1;
        }
    }

    if (sqlite3_prepare_v2(db,
            "SELECT manifest FROM v2_manifests WHERE committed_height = 0 "
            "ORDER BY manifest_seq ASC LIMIT 1", -1, &st, NULL)
        == SQLITE_OK) {
        int rc = sqlite3_step(st);
        if (rc == SQLITE_DONE) {
            ret = 0;                    /* no genesis manifest: not ours */
        } else if (rc == SQLITE_ROW) {
            const void *mb = sqlite3_column_blob(st, 0);
            int ml = sqlite3_column_bytes(st, 0);
            dna_gman_t m;
            if (!mb || ml <= 0) {
                ret = -1;               /* NULL/empty blob: unreadable   */
            } else if (dna_gman_decode((const uint8_t *)mb, (size_t)ml, &m)
                       != 0) {
                ret = -1;               /* undecodable: cannot classify  */
            } else {
                ret = (m.dist_present == 1 &&
                       m.source_tag_len == NODUS_V2_GEN_SOURCE_TAG_LEN &&
                       memcmp(m.source_tag, NODUS_V2_GEN_SOURCE_TAG,
                              NODUS_V2_GEN_SOURCE_TAG_LEN) == 0) ? 1 : 0;
                /* D4 — carry the identity out with the verdict, from the
                 * SAME decoded manifest that produced it. A chain this
                 * builder made always carries a 64-byte source_commit
                 * (written at the derivation's manifest step); a
                 * shorter or absent one is a manifest this builder did
                 * not write, and answering "yes, pure" while being
                 * unable to say WHICH chain would hand D4 an empty
                 * comparison that trivially passes. Fail closed. */
                if (ret == 1 && out_commit) {
                    if (m.source_commit_len != NODUS_V2_GEN_SRCCOMMIT_LEN) {
                        QGP_LOG_ERROR(LOG_TAG,
                            "%s carries a pure-V2 genesis manifest whose "
                            "source_commit is %u bytes, not %u — its "
                            "identity cannot be compared",
                            db_path, (unsigned)m.source_commit_len,
                            (unsigned)NODUS_V2_GEN_SRCCOMMIT_LEN);
                        ret = -1;
                    } else {
                        memcpy(out_commit, m.source_commit,
                               NODUS_V2_GEN_SRCCOMMIT_LEN);
                    }
                }
            }
        }
        /* rc is anything else (SQLITE_IOERR, SQLITE_CORRUPT, ...):
         * ret stays -1. */
        sqlite3_finalize(st);
    }
    /* prepare failed on a table we just proved exists: a real fault —
     * ret stays -1. */
    sqlite3_close(db);
    return ret;
}

int nodus_witness_v2_gen_is_pure(const char *db_path) {
    /* The verdict-only face. Passing NULL skips the identity extraction
     * entirely, so this function behaves exactly as it did before D4.
     *
     * ⚠ CORRECTED — an earlier version of this comment named
     * nodus_witness_v2_gate.c as a second caller. It is not one: that
     * file only MENTIONS this function in prose, and its own predicate
     * is v2_authority_present. The single production caller is the
     * post-open chain-role gate at nodus_witness.c:775. The tests call it
     * directly (test_v2_gate_pure.c, test_v2_gen.c) and are likewise
     * unaffected. Verified by grep, not by memory — the wrong version of
     * this sentence survived a review because it read plausibly. */
    return gen_probe_pure(db_path, NULL);
}

/* Classify what `data_path` already holds:
 *   0  nothing — no witness_*.db at all
 *   1  a pure-V2 chain this builder produced (idempotent re-derive)
 *   2  a FOREIGN chain database (legacy V1, a seam successor, anything
 *      this builder did not make)
 *  -1  could not tell (probe fault, or a truncated path)
 *
 * O15J review R2-F1 — this used to ask only "is there a PURE chain
 * here?" and SKIP everything else, so `derive` would happily place a
 * second chain beside a legacy V1 database and return 0. Startup then
 * selects the lexicographically smallest filename
 * (nodus_witness.c:597-600), so on a 7-node fleet each node would
 * independently coin-flip which chain it booted — a silent split.
 *
 * The operating rule is that moving to V2 DELETES the V1 chain. That
 * rule now lives in the code: a foreign database makes the derivation
 * REFUSE, loudly, instead of creating the ambiguity. A forgotten
 * deletion is an error message, not a fork.
 *
 * readdir order does not reach the answer: FOREIGN dominates PURE
 * (both refuse the caller), and a probe fault dominates both, so the
 * result is order-independent — every entry is classified before the
 * function returns.
 *
 * O16A / D4 — `out_commit` receives the found chain's source_commit and
 * is written ONLY on a 1. Two properties keep that order-independent
 * too:
 *   - the identity comes from the same decoded manifest as the verdict
 *     (gen_probe_pure), so there is no second read to disagree with;
 *   - MORE THAN ONE pure chain in the directory is a FAULT (-1), not a
 *     1: with two pure databases present, "which
 *     chain is here" has no answer, and returning the one readdir
 *     happened to hand over first would let filesystem order decide
 *     whether the derivation refuses. Same class as the R2-F1 coin-flip
 *     this function was written to close, so it gets the same verdict —
 *     the caller cannot tell, therefore it must not proceed.
 *
 * ⚠ THE EXTENSION MOVES THE EXISTING MEANINGS IN **TWO** PLACES, NOT ONE.
 * An earlier version of this comment claimed the multi-chain fault above
 * was the only one. It is not. The second:
 *
 *   - a SINGLE pure-tagged database whose genesis manifest carries a
 *     source_commit of any length other than 64 now returns -1 where it
 *     previously returned 1. gen_probe_pure refuses the length before it
 *     will hand an identity out, and this scan turns that into a fault.
 *     The input is constructible — source_commit_len is a wire field the
 *     codec bounds only by DNA_GMAN_SRCCOMMIT_MAX
 *     (shared/dnac/manifest_wire.c) — so the check is load-bearing, not
 *     decorative.
 *
 * Both new outcomes fail CLOSED, which is why the practical risk is low.
 * The point of recording them is that a future reader must not take "one
 * addition" on trust, as the previous sentence invited. */
static int gen_chain_db_scan(const char *data_path,
                             uint8_t out_commit[NODUS_V2_GEN_SRCCOMMIT_LEN]) {
    DIR *dir = opendir(data_path);
    if (!dir) return -1;
    struct dirent *e;
    int n_pure = 0, saw_foreign = 0, saw_fault = 0;
    uint8_t found_commit[NODUS_V2_GEN_SRCCOMMIT_LEN];
    memset(found_commit, 0, sizeof(found_commit));
    while ((e = readdir(dir)) != NULL) {
        if (strncmp(e->d_name, "witness_", 8) != 0) continue;
        size_t len = strlen(e->d_name);
        if (len < 4 || strcmp(e->d_name + len - 3, ".db") != 0) continue;
        char path[600];
        int n = snprintf(path, sizeof(path), "%s/%s", data_path, e->d_name);
        if (n < 0 || (size_t)n >= sizeof(path)) { saw_fault = 1; continue; }
        uint8_t commit[NODUS_V2_GEN_SRCCOMMIT_LEN];
        memset(commit, 0, sizeof(commit));
        switch (gen_probe_pure(path, commit)) {
            case 1:
                n_pure++;
                /* Keep the FIRST one only so the buffer is written once;
                 * n_pure > 1 turns the whole call into a fault below, so
                 * which one it was never reaches a caller. */
                if (n_pure == 1)
                    memcpy(found_commit, commit, sizeof(found_commit));
                break;
            case 0:  saw_foreign = 1; break;
            default: saw_fault   = 1; break;
        }
    }
    closedir(dir);
    if (saw_fault)   return -1;
    if (saw_foreign) return 2;
    if (n_pure > 1) {
        QGP_LOG_ERROR(LOG_TAG, "%d pure-V2 chain databases are present in "
                      "the data path — which chain is here has no answer, "
                      "so this cannot be an idempotent re-derive. Remove "
                      "all but the intended one.", n_pure);
        return -1;
    }
    if (n_pure == 1) {
        if (out_commit)
            memcpy(out_commit, found_commit, NODUS_V2_GEN_SRCCOMMIT_LEN);
        return 1;
    }
    return 0;
}

/* ── the validated, sorted derivation plan ───────────────────────────── */

/* Everything the derivation needs, computed ONCE from the config and
 * fully validated. Building this IS the config validation: a plan exists
 * only for a derivable config. */
typedef struct {
    uint16_t         val_idx[NODUS_V2_GEN_MAX_VALIDATORS]; /* pubkey ASC */
    dna_dist_leaf_t *leaves;         /* source_id ASC, n_leaves entries  */
    size_t           n_leaves;
    uint64_t         stake_total;    /* Σ self_stake                      */
    uint64_t         alloc_total;    /* Σ allocation amounts              */
    uint64_t         treasury_total; /* Σ treasury balances (W-A)         */
    uint64_t         genout_total;   /* Σ genesis outputs (multisig, v5)  */
    uint64_t         total_claimable;/* total_supply_raw − stake_total
                                      * − reward pool − treasury_total
                                      * − genout_total                    */
} gen_plan_t;

static void gen_plan_free(gen_plan_t *p) {
    if (!p) return;
    free(p->leaves);
    p->leaves = NULL;
    p->n_leaves = 0;
}

/* qsort comparator over dna_dist_leaf_t. The key (source_id) is a strict
 * total order once duplicates are rejected, so qsort's instability
 * cannot influence the result. */
static int gen_leaf_qcmp(const void *a, const void *b) {
    return dna_dist_leaf_cmp((const dna_dist_leaf_t *)a,
                             (const dna_dist_leaf_t *)b);
}

/* tokenomics-v3 P2 (P2-1): the genesis reward reserve a config commits.
 * Every config gen_plan_build admits is a version-3 config (below), so
 * this is the field as written; it stays a function so the three sites
 * that read the reserve name it the same way. */
static uint64_t gen_reward_pool(const nodus_v2_gen_config_t *cfg) {
    return cfg->reward_pool_initial;
}

/* The document versions this build encodes, decodes and validates: 5, 6
 * (HF-10 — the version-5 document whose genesis-output entries carry
 * unlock_block) and 7 (mainnet genesis — see the version-7 block below).
 * Whether a version-7 document is DERIVED is a separate question: no path
 * of this build derives one yet (nodus_witness_v2_gen_seed_from_doc). */
static int gen_version_ok(uint32_t v) {
    return v == NODUS_V2_GEN_CONFIG_VERSION_V5 ||
           v == NODUS_V2_GEN_CONFIG_VERSION_V6 ||
           v == NODUS_V2_GEN_CONFIG_VERSION_V7;
}

/* Width of one genesis-output entry in the document: owner[64] ‖ amount
 * u64 (72 bytes) under version 5; plus unlock_block u64 (80) under 6 and
 * 7 (plan §13 C-2: every unlock_block gate reads "version >= 6"). */
static size_t gen_genout_enc_len(uint32_t config_version) {
    return (config_version >= NODUS_V2_GEN_CONFIG_VERSION_V6)
               ? (64 + 8 + 8) : (64 + 8);
}

/* ══ VERSION 7 — the late-born document (plan D1) ═══════════════════════
 *
 * Wire widths (the table in nodus_witness_v2_gen.h):
 *   pin   77 B = domain_id u32 ‖ runtime_kind u8 ‖ runtime_abi u32 ‖
 *                ruleset_version u32 ‖ ruleset_hash 64
 *   row    9 B = param_id u8 ‖ value u64
 *   ext = birth_generation u32 ‖ pin_count u8 ‖ pins ‖ param_row_count
 *         u16 ‖ rows       (the part after the genesis outputs)
 * and 64 B of owner at the end of every body validator entry. */
#define GEN_V7_PIN_ENC_LEN   (4 + 1 + 4 + 4 + DNA_DOM_HASH_LEN)
#define GEN_V7_ROW_ENC_LEN   (1 + 8)
#define GEN_V7_OWNER_LEN     64u

_Static_assert(GEN_V7_PIN_ENC_LEN == 77,
               "D1 V7-6: a pin is 77 bytes on the wire");
_Static_assert(DNA_DOM_HASH_LEN == 64 &&
               sizeof(((nodus_v2_gen_pin_t *)0)->ruleset_hash) ==
                   DNA_DOM_HASH_LEN,
               "the pin carries a 64-byte ruleset_hash");
_Static_assert(sizeof(((nodus_v2_gen_validator_t *)0)->owner) ==
                   GEN_V7_OWNER_LEN, "D1 V7-2: the owner is 64 bytes");

static size_t gen_v7_ext_len(const nodus_v2_gen_config_t *cfg) {
    return 4 + 1 + (size_t)cfg->pin_count * GEN_V7_PIN_ENC_LEN + 2 +
           (size_t)cfg->param_row_count * GEN_V7_ROW_ENC_LEN;
}

/* The compiled tables, KEYED BY THE DOCUMENT'S birth_generation and never
 * by NODUS_RT_GEN_MAX: the stored reader runs at every open, so a later
 * binary with generation 9 must still accept its own stored birth-8
 * document (a generation's compiled tuple is never changed in place — a
 * change adds a generation, GEN_SLICES). A future generation adds its
 * table here, its switch row and, if it adds a domain, its pin. */
typedef struct { uint8_t id; uint64_t value; } gen_v7_row_t;

/* Birth generation 8: the switch ids and the compiled literal of each
 * (dnac.h) — D2 (9), E7 (14), D4 (18), D5 (22), M2 (23), D6 (24), D7 (26),
 * D8 (27) and the three constant-1 one-way switches (7, 8, 17). A literal
 * the build has no value for (D7 / D8 are 0 for an epoch length / window
 * without one) is refused at use: such a binary refuses to start too. */
static const gen_v7_row_t GEN_V7_SWITCH_B8[] = {
    { (uint8_t)DNAC_CFG_HF2_ACTIVE,              DNAC_CFG_HF2_ACTIVE_ON },
    { (uint8_t)DNAC_CFG_HF3_ACTIVE,              DNAC_CFG_HF3_ACTIVE_ON },
    { (uint8_t)DNAC_CFG_RULESET_GEN2,            DNAC_CFG_RULESET_GEN2_D2 },
    { (uint8_t)DNAC_CFG_EVM_ACTIVE,              DNAC_CFG_EVM_ACTIVE_D },
    { (uint8_t)DNAC_CFG_DELEGATE_NAME_REQUIRED,
      DNAC_CFG_DELEGATE_NAME_REQUIRED_ON },
    { (uint8_t)DNAC_CFG_RULESET_GEN_ROLES,       DNAC_CFG_RULESET_GEN_ROLES_D },
    { (uint8_t)DNAC_CFG_RULESET_GEN_ROOTS,       DNAC_CFG_RULESET_GEN_ROOTS_D },
    { (uint8_t)DNAC_CFG_MLDSA_ACTIVE,            DNAC_CFG_MLDSA_ACTIVE_D },
    { (uint8_t)DNAC_CFG_RULESET_GEN_TRIE,        DNAC_CFG_RULESET_GEN_TRIE_D },
    { (uint8_t)DNAC_CFG_RULESET_GEN_SLASH,       DNAC_CFG_RULESET_GEN_SLASH_D },
    { (uint8_t)DNAC_CFG_RULESET_GEN_GOV,         DNAC_CFG_RULESET_GEN_GOV_D },
};

/* The governed ids (their values are the operator's, judged by the
 * existing scalar rules) and the compiled default the config tool writes
 * where the operator names none. Birth-generation independent for now. */
static const gen_v7_row_t GEN_V7_GOVERNED[] = {
    { (uint8_t)DNAC_CFG_TARGET_ACTIVE_COUNT, DNAC_TARGET_ACTIVE_DEFAULT },
    { (uint8_t)DNAC_CFG_NAME_PRICE_3P,       DNAC_NAME_PRICE_3P_DEFAULT },
    { (uint8_t)DNAC_CFG_NAME_PRICE_4P,       DNAC_NAME_PRICE_4P_DEFAULT },
    { (uint8_t)DNAC_CFG_NAME_PRICE_5P,       DNAC_NAME_PRICE_5P_DEFAULT },
    { (uint8_t)DNAC_CFG_NAME_PRICE_6P,       DNAC_NAME_PRICE_6P_DEFAULT },
    { (uint8_t)DNAC_CFG_EVM_BLOCK_GAS_LIMIT,
      DNAC_EVM_BLOCK_GAS_LIMIT_DEFAULT },
    { (uint8_t)DNAC_CFG_STAKE_MIN,           DNAC_HF6_STAKE_MIN_DEFAULT },
    { (uint8_t)DNAC_CFG_POWER_CAP_BPS,       DNAC_HF6_POWER_CAP_BPS_DEFAULT },
    { (uint8_t)DNAC_CFG_STORAGE_BOND,        DNAC_HF6_STORAGE_BOND_DEFAULT },
    { (uint8_t)DNAC_CFG_STORAGE_COPIES,      DNAC_STORAGE_COPIES_DEFAULT },
};
#define GEN_V7_N_SWITCH_B8 (sizeof(GEN_V7_SWITCH_B8) / sizeof(GEN_V7_SWITCH_B8[0]))
#define GEN_V7_N_GOVERNED  (sizeof(GEN_V7_GOVERNED) / sizeof(GEN_V7_GOVERNED[0]))

_Static_assert(GEN_V7_N_SWITCH_B8 + GEN_V7_N_GOVERNED ==
                   21 && 21 <= NODUS_V2_GEN_MAX_PARAM_ROWS,
               "D1 V7-8: birth 8 carries 11 switch + 10 governed rows");

/* The switch table of a birth generation; NULL when this binary has none
 * (an unaccepted birth generation). */
static const gen_v7_row_t *gen_v7_switch_table(uint32_t birth, size_t *n) {
    if (birth == (uint32_t)NODUS_RT_GEN_GOV) {
        *n = GEN_V7_N_SWITCH_B8;
        return GEN_V7_SWITCH_B8;
    }
    *n = 0;
    return NULL;
}

/* The accepted birth generations of this build: a generation with a
 * compiled table, and not above the newest generation compiled in (a
 * non-EVM build has NODUS_RT_GEN_MAX = 2 and so accepts none). */
static int gen_v7_birth_ok(uint32_t birth) {
    size_t n = 0;
    if (!gen_v7_switch_table(birth, &n) || birth > (uint32_t)NODUS_RT_GEN_MAX) {
        QGP_LOG_ERROR(LOG_TAG, "birth_generation %u is not a generation "
                      "this build can be born at (accepted: %u, and not "
                      "above the compiled maximum %u)", (unsigned)birth,
                      (unsigned)NODUS_RT_GEN_GOV,
                      (unsigned)NODUS_RT_GEN_MAX);
        return 0;
    }
    return 1;
}

/* The registry records a birth-generation derivation writes, as pins.
 * SYSTEM and CORE: the birth generation's own entries. EVM: the newest
 * generation <= birth whose table slice HAS an EVM entry (generations 4-8
 * have no EVM slot; generation 3's is the one the activation digest uses)
 * — walked DOWN FROM THE BIRTH GENERATION, never from NODUS_RT_GEN_MAX.
 * @return the pin count (2 or 3) / -1 (a missing SYSTEM or CORE entry). */
static int gen_v7_compiled_pins(uint32_t birth, nodus_v2_gen_pin_t *out,
                                size_t cap) {
    static const uint32_t DOMAINS[] = { DNA_DOMAIN_SYSTEM, DNA_DOMAIN_CORE,
                                        DNA_DOMAIN_EVM };
    size_t n = 0;
    for (size_t d = 0; d < sizeof(DOMAINS) / sizeof(DOMAINS[0]); d++) {
        const nodus_domain_runtime_t *rt = NULL;
        if (DOMAINS[d] == DNA_DOMAIN_EVM) {
            for (uint32_t g = birth; g >= 1 && !rt; g--)
                rt = nodus_runtime_for_generation(g, DOMAINS[d]);
        } else {
            rt = nodus_runtime_for_generation(birth, DOMAINS[d]);
            if (!rt) return -1;
        }
        if (!rt) continue;                     /* no EVM slot up to birth */
        if (n >= cap) return -1;
        nodus_v2_gen_pin_t *p = &out[n++];
        memset(p, 0, sizeof(*p));
        p->domain_id       = rt->domain_id;
        p->runtime_kind    = rt->runtime_kind;
        p->runtime_abi     = rt->runtime_abi;
        p->ruleset_version = rt->ruleset_version;
        memcpy(p->ruleset_hash, rt->ruleset_hash, DNA_DOM_HASH_LEN);
    }
    return (int)n;
}

/* Is `id` one of the governed ids? (index into GEN_V7_GOVERNED or -1) */
static int gen_v7_governed_idx(uint8_t id) {
    for (size_t i = 0; i < GEN_V7_N_GOVERNED; i++)
        if (GEN_V7_GOVERNED[i].id == id) return (int)i;
    return -1;
}

/* Under versions 5 and 6 every version-7 field is ZERO: the encodings
 * have no place for them, and a nonzero value silently dropped would be
 * a document that lies (the unlock_block precedent). */
static int gen_v7_ext_is_zero(const nodus_v2_gen_config_t *cfg) {
    if (cfg->birth_generation != 0 || cfg->pin_count != 0 ||
        cfg->param_row_count != 0) {
        QGP_LOG_ERROR(LOG_TAG, "version %u has no place for the version-7 "
                      "extension (birth_generation %u, %u pins, %u param "
                      "rows) — refusing rather than dropping it",
                      (unsigned)cfg->config_version,
                      (unsigned)cfg->birth_generation,
                      (unsigned)cfg->pin_count,
                      (unsigned)cfg->param_row_count);
        return 0;
    }
    for (uint16_t i = 0; i < cfg->n_validators &&
                         i < NODUS_V2_GEN_MAX_VALIDATORS; i++)
        for (size_t b = 0; b < GEN_V7_OWNER_LEN; b++)
            if (cfg->validators[i].owner[b] != 0) {
                QGP_LOG_ERROR(LOG_TAG, "validator[%u] carries an owner but "
                              "version %u has no field for it", (unsigned)i,
                              (unsigned)cfg->config_version);
                return 0;
            }
    return 1;
}

/* The value of one parameter row of a version-7 document. @return 0 found
 * / -1 absent (the rules require every governed and switch id, so absent
 * means "the rules have not run yet"). */
static int gen_v7_param(const nodus_v2_gen_config_t *cfg, uint8_t id,
                        uint64_t *out) {
    for (uint16_t i = 0; i < cfg->param_row_count &&
                         i < NODUS_V2_GEN_MAX_PARAM_ROWS; i++)
        if (cfg->param_rows[i].param_id == id) {
            *out = cfg->param_rows[i].value;
            return 0;
        }
    return -1;
}

int nodus_witness_v2_gen_v7_cap_powers(const uint64_t *total_stake, uint32_t n,
                                       uint64_t decimal_unit,
                                       uint32_t cap_bps, int64_t *out) {
    if (!total_stake || !out || n == 0 || n > NODUS_V2_GEN_MAX_VALIDATORS ||
        decimal_unit == 0)
        return -1;
    /* The cap's OUTPUT does not depend on the ids (power_cap.h: equal p
     * give equal counted, the id only fixes the walk), and a document's
     * Comet rows sit inside the chain-id preimage, so no validator id
     * exists when they are computed: the ids handed in are the row
     * positions, distinct and fixed. */
    uint64_t p[NODUS_V2_GEN_MAX_VALIDATORS];
    uint64_t counted[NODUS_V2_GEN_MAX_VALIDATORS];
    uint8_t  ids[NODUS_V2_GEN_MAX_VALIDATORS][64];
    memset(ids, 0, sizeof(ids));
    for (uint32_t i = 0; i < n; i++) {
        p[i] = total_stake[i] / decimal_unit;
        if (p[i] == 0) return -1;               /* the cap refuses p = 0 */
        put_be32(ids[i], i);
    }
    if (dna_power_cap_counted(p, (const uint8_t (*)[64])ids, n, cap_bps,
                              counted) != 0)
        return -1;
    for (uint32_t i = 0; i < n; i++) {
        if (counted[i] > (uint64_t)INT64_MAX) return -1;
        out[i] = (int64_t)counted[i];
    }
    return 0;
}

/* THE VERSION-7 RULES (plan D1, D6; run by gen_plan_build, so by every
 * encoder caller — the derivation, the chain-id computation, the joiner's
 * pin precheck and the stored reader at every open):
 *   · the birth generation is one this build accepts;
 *   · every validator's owner is not all-zero;
 *   · the pins EQUAL the compiled identity tuples of the records the
 *     derivation registers for that generation (the closure of the build
 *     identity, bound into the chain id by value);
 *   · the parameter rows are strictly ascending, are EXACTLY the switch
 *     ids of the birth generation with their compiled literals plus the
 *     governed ids each once with a value the existing scalar rules
 *     accept; any other id (0, 5, 6, retired 1 2 3 16, the economic band)
 *     is refused;
 *   · from generation 7 the evidence parameters are the vote-bound ones
 *     (a late-born chain has no generation-7 edge to install them).
 * A list that is out of order or has a duplicate is REFUSED, never
 * sorted: one document, one encoding. */
static int gen_v7_rules(const nodus_v2_gen_config_t *cfg) {
    if (!gen_v7_birth_ok(cfg->birth_generation)) return -1;
    const uint32_t birth = cfg->birth_generation;

    for (uint16_t i = 0; i < cfg->n_validators &&
                         i < NODUS_V2_GEN_MAX_VALIDATORS; i++) {
        int allz = 1;
        for (size_t b = 0; b < GEN_V7_OWNER_LEN && allz; b++)
            if (cfg->validators[i].owner[b] != 0) allz = 0;
        if (allz) {
            QGP_LOG_ERROR(LOG_TAG, "validator[%u]: all-zero owner — the "
                          "owner of the self-delegation is the operator's "
                          "Foundation key layout input (V7-2)", (unsigned)i);
            return -1;
        }
    }

    /* ── closure: the pins ─────────────────────────────────────────── */
    nodus_v2_gen_pin_t want[NODUS_V2_GEN_MAX_PINS];
    int n_want = gen_v7_compiled_pins(birth, want, NODUS_V2_GEN_MAX_PINS);
    if (n_want < 0) {
        QGP_LOG_ERROR(LOG_TAG, "no compiled identity tuple for generation "
                      "%u — cannot close the build identity", (unsigned)birth);
        return -1;
    }
    if (cfg->pin_count != (uint8_t)n_want) {
        QGP_LOG_ERROR(LOG_TAG, "pin_count %u != the %d registry records a "
                      "generation-%u derivation writes (V7-5)",
                      (unsigned)cfg->pin_count, n_want, (unsigned)birth);
        return -1;
    }
    for (int i = 0; i < n_want; i++) {
        const nodus_v2_gen_pin_t *g = &cfg->pins[i], *w = &want[i];
        if (g->domain_id != w->domain_id ||
            g->runtime_kind != w->runtime_kind ||
            g->runtime_abi != w->runtime_abi ||
            g->ruleset_version != w->ruleset_version ||
            memcmp(g->ruleset_hash, w->ruleset_hash,
                   DNA_DOM_HASH_LEN) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "pin[%d] (domain %u, ruleset_version %u) "
                          "is not this build's compiled identity tuple for "
                          "generation %u — the document was written for a "
                          "different rule set (V7-6)", i,
                          (unsigned)g->domain_id,
                          (unsigned)g->ruleset_version, (unsigned)birth);
            return -1;
        }
    }

    /* ── closure: the parameter rows ───────────────────────────────── */
    size_t n_sw = 0;
    const gen_v7_row_t *sw = gen_v7_switch_table(birth, &n_sw);
    if (cfg->param_row_count != n_sw + GEN_V7_N_GOVERNED ||
        cfg->param_row_count > NODUS_V2_GEN_MAX_PARAM_ROWS) {
        QGP_LOG_ERROR(LOG_TAG, "param_row_count %u != the %zu rows a "
                      "generation-%u document carries (%zu switch + %zu "
                      "governed, V7-7)", (unsigned)cfg->param_row_count,
                      n_sw + GEN_V7_N_GOVERNED, (unsigned)birth, n_sw,
                      GEN_V7_N_GOVERNED);
        return -1;
    }
    for (uint16_t i = 0; i < cfg->param_row_count; i++) {
        const nodus_v2_gen_param_row_t *r = &cfg->param_rows[i];
        if (i > 0 && r->param_id <= cfg->param_rows[i - 1].param_id) {
            QGP_LOG_ERROR(LOG_TAG, "param row %u: id %u is not strictly "
                          "above the previous id %u — a duplicate or "
                          "out-of-order row is refused, never sorted "
                          "(V7-8)", (unsigned)i, (unsigned)r->param_id,
                          (unsigned)cfg->param_rows[i - 1].param_id);
            return -1;
        }
        const gen_v7_row_t *s = NULL;
        for (size_t k = 0; k < n_sw && !s; k++)
            if (sw[k].id == r->param_id) s = &sw[k];
        if (s) {
            if (s->value == 0 || r->value != s->value) {
                QGP_LOG_ERROR(LOG_TAG, "param row %u: switch id %u carries "
                              "0x%016llx, this build's compiled literal is "
                              "0x%016llx — the document was written for a "
                              "different build (V7-8)", (unsigned)i,
                              (unsigned)r->param_id,
                              (unsigned long long)r->value,
                              (unsigned long long)s->value);
                return -1;
            }
        } else if (gen_v7_governed_idx(r->param_id) >= 0) {
            /* The existing scalar rules, through their one authority,
             * with a fixed LEGAL window (signed 1, valid_before 2,
             * effective 0, nonce 0) so only the value's bounds can fail. */
            if (nodus_chain_config_scalar_rules(r->param_id, r->value, 1, 2,
                                                0, 0) != 0) {
                QGP_LOG_ERROR(LOG_TAG, "param row %u: governed id %u value "
                              "%llu is refused by the scalar rules (V7-8)",
                              (unsigned)i, (unsigned)r->param_id,
                              (unsigned long long)r->value);
                return -1;
            }
        } else {
            QGP_LOG_ERROR(LOG_TAG, "param row %u: id %u is neither a "
                          "generation-%u switch id nor a governed id — "
                          "refused (V7-8)", (unsigned)i,
                          (unsigned)r->param_id, (unsigned)birth);
            return -1;
        }
    }
    /* Ascending + every row a member + the exact count == the exact set
     * (a missing member would force a duplicate or foreign row above). */

    /* ── C-7 (plan §13): the bond of the owner-keyed self-delegation. The
     * generation-4 rule split of a genesis validator is bond =
     * STAKE_MIN in force at block 1 (the governed param-19 row, judged
     * above by the scalar rules) and self-delegation = DNAC_SELF_STAKE_
     * AMOUNT - bond. A bond that leaves no self-delegation has no row to
     * write: refused here, at derive and at every open, never written as
     * an amount-0 delegation. (The upper scalar bound is the rules'.) */
    {
        uint64_t bond = 0;
        if (gen_v7_param(cfg, (uint8_t)DNAC_CFG_STAKE_MIN, &bond) != 0 ||
            bond >= (uint64_t)DNAC_SELF_STAKE_AMOUNT) {
            QGP_LOG_ERROR(LOG_TAG, "param 19 (STAKE_MIN) %llu leaves no "
                          "self-delegation out of the exact genesis stake "
                          "%llu (C-7)", (unsigned long long)bond,
                          (unsigned long long)DNAC_SELF_STAKE_AMOUNT);
            return -1;
        }
    }

    /* ── D6: the evidence parameters from generation 7 on ─────────── */
    if (birth >= (uint32_t)NODUS_RT_GEN_SLASH &&
        (cfg->consensus_params.evidence.max_age_num_blocks !=
             (int64_t)DNAC_HF10_MAX_AGE_BLOCKS ||
         cfg->consensus_params.evidence.max_age_duration_ns !=
             (int64_t)DNAC_HF10_MAX_AGE_DURATION_NS)) {
        QGP_LOG_ERROR(LOG_TAG, "evidence max_age_num_blocks %lld / "
                      "max_age_duration_ns %lld != the generation-7 "
                      "vote-bound %lld / %lld (D6)",
                      (long long)cfg->consensus_params.evidence.max_age_num_blocks,
                      (long long)cfg->consensus_params.evidence.max_age_duration_ns,
                      (long long)DNAC_HF10_MAX_AGE_BLOCKS,
                      (long long)DNAC_HF10_MAX_AGE_DURATION_NS);
        return -1;
    }
    return 0;
}

int nodus_witness_v2_gen_v7_fill_closure(nodus_v2_gen_config_t *cfg) {
    if (!cfg) return -1;
    if (cfg->config_version != NODUS_V2_GEN_CONFIG_VERSION_V7) {
        QGP_LOG_ERROR(LOG_TAG, "version-7 closure requested for version %u",
                      (unsigned)cfg->config_version);
        return -1;
    }
    if (!gen_v7_birth_ok(cfg->birth_generation)) return -1;
    const uint32_t birth = cfg->birth_generation;

    /* pins */
    nodus_v2_gen_pin_t pins[NODUS_V2_GEN_MAX_PINS];
    int np = gen_v7_compiled_pins(birth, pins, NODUS_V2_GEN_MAX_PINS);
    if (np < 0) return -1;

    /* rows: the switch rows from the table, the governed rows from what
     * the caller already named or the compiled default. Merged ascending
     * (the ids are distinct by construction). */
    size_t n_sw = 0;
    const gen_v7_row_t *sw = gen_v7_switch_table(birth, &n_sw);
    if (cfg->param_row_count > NODUS_V2_GEN_MAX_PARAM_ROWS) return -1;

    nodus_v2_gen_param_row_t out[NODUS_V2_GEN_MAX_PARAM_ROWS];
    size_t nout = 0;
    uint8_t seen_gov[sizeof(GEN_V7_GOVERNED) / sizeof(GEN_V7_GOVERNED[0])];
    memset(seen_gov, 0, sizeof(seen_gov));

    for (uint16_t i = 0; i < cfg->param_row_count; i++) {
        const nodus_v2_gen_param_row_t *r = &cfg->param_rows[i];
        int gi = gen_v7_governed_idx(r->param_id);
        /* The caller names GOVERNED values only; a switch row is this
         * build's, and a repeat of any id is two values for one
         * parameter — both refused, never dropped or last-wins. */
        if (gi < 0 || seen_gov[gi]) {
            QGP_LOG_ERROR(LOG_TAG, "param row id %u (value %llu) is not a "
                          "governed id the caller may name, or is repeated",
                          (unsigned)r->param_id,
                          (unsigned long long)r->value);
            return -1;
        }
        seen_gov[gi] = 1;
        out[nout].param_id = r->param_id;
        out[nout].value    = r->value;
        nout++;
    }
    for (size_t g = 0; g < GEN_V7_N_GOVERNED; g++) {
        if (seen_gov[g]) continue;
        out[nout].param_id = GEN_V7_GOVERNED[g].id;
        out[nout].value    = GEN_V7_GOVERNED[g].value;
        nout++;
    }
    for (size_t k = 0; k < n_sw; k++) {
        if (sw[k].value == 0) {
            QGP_LOG_ERROR(LOG_TAG, "this build has no compiled literal for "
                          "switch id %u (a D7 / D8 literal exists only for "
                          "the epoch lengths and governance windows listed "
                          "in dnac.h)", (unsigned)sw[k].id);
            return -1;
        }
        out[nout].param_id = sw[k].id;
        out[nout].value    = sw[k].value;
        nout++;
    }
    if (nout != n_sw + GEN_V7_N_GOVERNED) return -1;   /* internal */
    /* ascending by id: insertion sort over distinct ids */
    for (size_t i = 1; i < nout; i++) {
        nodus_v2_gen_param_row_t key = out[i];
        size_t j = i;
        while (j > 0 && out[j - 1].param_id > key.param_id) {
            out[j] = out[j - 1];
            j--;
        }
        out[j] = key;
    }

    cfg->pin_count = (uint8_t)np;
    memset(cfg->pins, 0, sizeof(cfg->pins));
    for (int i = 0; i < np; i++) cfg->pins[i] = pins[i];
    memset(cfg->param_rows, 0, sizeof(cfg->param_rows));
    for (size_t i = 0; i < nout; i++) cfg->param_rows[i] = out[i];
    cfg->param_row_count = (uint16_t)nout;
    return 0;
}

static int gen_plan_build(const nodus_v2_gen_config_t *cfg, gen_plan_t *p) {
    if (!cfg || !p) return -1;
    memset(p, 0, sizeof(*p));

    /* tokenomics-v3 P4 (OBLIGATION atlas-dec-71525f3b, "the version-2
     * genesis path" is DELETED): the cometbft genesis document is the
     * only config this build derives. A version-2 config used to be
     * accepted here and derived by nodus_witness_v2_gen_derive, which no
     * longer exists. W-A (final pre-testnet wipe): the document is
     * version 4 — the version-3 layout plus the treasury pools — and a
     * version-3 config is refused like any other. General multisig
     * (decision 2026-09-29-general-multisig.md ONAY 2): version 5 — the
     * version-4 layout plus the genesis outputs — and version 4 is
     * refused the same way. */
    if (!gen_version_ok(cfg->config_version)) {
        QGP_LOG_ERROR(LOG_TAG, "config_version %u is not 5, 6 or 7 — the "
                      "version-5/6/7 (cometbft + treasury pools + genesis "
                      "outputs) genesis document is the only config this "
                      "build understands; refusing",
                      (unsigned)cfg->config_version);
        return -1;
    }

    /* ── mainnet genesis (plan D1): the version-7 rules, and the
     * zero-extension rule of versions 5 and 6. Both run BEFORE anything
     * is allocated, so every refusal here is a plain return. They sit in
     * gen_plan_build — the one gate every encoder caller passes — so the
     * derivation, the chain-id computation, the joiner's pin precheck and
     * the stored reader at every open all refuse a document whose closure
     * values differ from this binary's compiled ones. */
    if (cfg->config_version == NODUS_V2_GEN_CONFIG_VERSION_V7) {
        if (gen_v7_rules(cfg) != 0) return -1;
    } else if (!gen_v7_ext_is_zero(cfg)) {
        return -1;
    }

    /* ── build identity: ALL THREE SCHEDULE CONSTANTS ─────────────────
     * DNAC_EPOCH_LENGTH, DNAC_BLOCKS_PER_YEAR and DNAC_DECIMAL_UNIT are
     * -D-overridable and every one of them reaches the state root —
     * epoch_length through the epoch-keyed vset snapshots
     * (nodus_witness_vset.c:720-721), the other two through the amount
     * emission mints at every height. The config commits the values it
     * was written for; a build that disagrees refuses to DERIVE.
     *
     * Block 2C — this is one of TWO guards, and they cover different
     * cases. This one stops a mismatched build from producing a chain it
     * would then mis-run. It does NOT protect a node that JOINED a chain
     * it never derived; that case is caught at the first block by
     * nodus_witness_v2_econ_params_load reading the committed rows
     * gen_seed_state writes below. Neither guard subsumes the other, so
     * both exist. (A single mutant removing either one therefore leaves
     * the other standing — the tests use a COMPOUND mutant and say so.) */
    if (cfg->epoch_length != (uint64_t)DNAC_EPOCH_LENGTH) {
        QGP_LOG_ERROR(LOG_TAG, "config epoch_length %llu != the compiled "
                      "DNAC_EPOCH_LENGTH %llu — this build cannot derive "
                      "this config's chain (fail closed)",
                      (unsigned long long)cfg->epoch_length,
                      (unsigned long long)DNAC_EPOCH_LENGTH);
        return -1;
    }
    if (cfg->blocks_per_year != (uint64_t)DNAC_BLOCKS_PER_YEAR) {
        QGP_LOG_ERROR(LOG_TAG, "config blocks_per_year %llu != the compiled "
                      "DNAC_BLOCKS_PER_YEAR %llu — this build cannot derive "
                      "this config's chain (fail closed)",
                      (unsigned long long)cfg->blocks_per_year,
                      (unsigned long long)DNAC_BLOCKS_PER_YEAR);
        return -1;
    }
    if (cfg->decimal_unit != (uint64_t)DNAC_DECIMAL_UNIT) {
        QGP_LOG_ERROR(LOG_TAG, "config decimal_unit %llu != the compiled "
                      "DNAC_DECIMAL_UNIT %llu — this build cannot derive "
                      "this config's chain (fail closed)",
                      (unsigned long long)cfg->decimal_unit,
                      (unsigned long long)DNAC_DECIMAL_UNIT);
        return -1;
    }

    /* ── the inflation start is RETIRED: it MUST be 0 ─────────────────
     * tokenomics-v3 P2 (P2-4; decision file §1 "Yeni token
     * basılmayacak", §3 S-4 "blok başı basım kodu SİLİNİR,
     * INFLATION_START parametresi (id 3) emekli"). There is no per-block
     * mint left for a start height to switch on, so the field has ONE
     * legal value — the claim window's rule below. It stays in the
     * config and in the version-3 document's encoding (the document
     * layout is unchanged by P2) but is no longer committed as a
     * chain_config_history row, and a nonzero value is REFUSED: a
     * document that says "emission starts at block K" on a chain that
     * cannot mint would be a document that lies. */
    if (cfg->inflation_start_block != 0) {
        QGP_LOG_ERROR(LOG_TAG, "config inflation_start_block %llu — the "
                      "per-block mint is retired (tokenomics-v3 P2), the "
                      "only legal value is 0",
                      (unsigned long long)cfg->inflation_start_block);
        return -1;
    }

    /* ── L2-F3: the claim window ──────────────────────────────────────
     * The manifest codec bounds the window only by start <= end
     * (shared/dnac/manifest_wire.c:152). The claim gate admits a claim
     * iff start <= h <= end (nodus_witness_v2_claims.c:478-480), and
     * genesis is height 0 and carries no claims — so [0,0] admits
     * NOTHING and strands the entire distribution forever while the
     * supply equation still balances (the stranded value is counted as
     * unclaimed distribution). Under DNA_POSTDL_RETAIN any window that
     * expires does the same, so the general "end >= 1" satisfiability
     * rule is not enough. So this builder pins [0, UINT64_MAX] — the
     * same window the (now removed) activation seam pinned: the fields
     * are carried in the config (they are committed into source_commit —
     * no hidden defaults) but exactly one pair of values is accepted. */
    if (cfg->claim_start_height != 0 ||
        cfg->claim_end_height != UINT64_MAX) {
        QGP_LOG_ERROR(LOG_TAG, "claim window [%llu, %llu] is not the "
                      "pinned [0, UINT64_MAX] — a narrower window strands "
                      "the distribution while the supply equation still "
                      "balances (fail closed)",
                      (unsigned long long)cfg->claim_start_height,
                      (unsigned long long)cfg->claim_end_height);
        return -1;
    }

    /* ── L2-F6 Rule P.1 — EXACT initial validator count ───────────────
     * dnac/src/transaction/genesis.c:112-118 owns this on the legacy
     * path, which a version-3 chain never executes; the engine genesis
     * (nodus_witness_v2_genesis_cmt) has no equivalent. */
    if (cfg->n_validators != (uint16_t)DNAC_COMMITTEE_SIZE) {
        QGP_LOG_ERROR(LOG_TAG, "n_validators=%u != %u (Rule P.1)",
                      (unsigned)cfg->n_validators,
                      (unsigned)DNAC_COMMITTEE_SIZE);
        return -1;
    }

    /* ── per-validator shape, and the L2-F4 graduation predicate ──────
     * An empty or short unstake_destination_fp passes genesis — the
     * validator merkle leaf legally hashes 128 zero bytes
     * (nodus_witness_merkle.c:1050-1066) — and then FAULTS -2 at the
     * first RETIRING graduation (nodus_witness_v2_epoch.c:347-352),
     * which is a deterministic chain halt with no recovery. The check
     * runs against the graduation's OWN exported predicate, not a copy
     * of it, so the two cannot drift apart. */
    for (uint16_t i = 0; i < cfg->n_validators; i++) {
        const nodus_v2_gen_validator_t *v = &cfg->validators[i];

        if (v->self_stake != DNAC_SELF_STAKE_AMOUNT) {
            QGP_LOG_ERROR(LOG_TAG, "validator[%u] self_stake %llu != the "
                          "exact genesis self-bond %llu", (unsigned)i,
                          (unsigned long long)v->self_stake,
                          (unsigned long long)DNAC_SELF_STAKE_AMOUNT);
            return -1;
        }
        if (v->commission_bps > DNAC_COMMISSION_BPS_MAX) {
            QGP_LOG_ERROR(LOG_TAG, "validator[%u] commission_bps %u > %u",
                          (unsigned)i, (unsigned)v->commission_bps,
                          (unsigned)DNAC_COMMISSION_BPS_MAX);
            return -1;
        }

        dnac_validator_record_t rec;
        memset(&rec, 0, sizeof(rec));
        memcpy(rec.pubkey, v->pubkey, DNAC_PUBKEY_SIZE);
        memcpy(rec.unstake_destination_pubkey, v->unstake_destination_pubkey,
               DNAC_PUBKEY_SIZE);
        memcpy(rec.unstake_destination_fp, v->unstake_destination_fp,
               DNAC_FINGERPRINT_SIZE);
        rec.self_stake         = v->self_stake;
        rec.commission_bps     = v->commission_bps;
        rec.status             = DNAC_VALIDATOR_ACTIVE;
        rec.active_since_block = 1ULL;
        if (!nodus_witness_v2_epoch_val_rec_ok(&rec)) {
            QGP_LOG_ERROR(LOG_TAG, "validator[%u] is not writable-shaped: "
                          "it would pass genesis and then HALT the chain "
                          "at the first graduation boundary (L2-F4)",
                          (unsigned)i);
            return -1;
        }

        /* ── THE DESTINATION IS AN ADDRESS, CHECKED BY SHAPE ONLY ─────
         * General multisig (decision 2026-09-29-general-multisig.md,
         * operator answer: the seven genesis validators' self-stake
         * returns to the FOUNDATION MULTISIG ADDRESS; design F4.4)
         * REPLACES the former D7 / G7 rule "unstake_destination_fp ==
         * SHA3-512(unstake_destination_pubkey)". A multisig address is
         * SHA3-512 of a descriptor, not of one key, so no single pubkey
         * can derive it and that rule would refuse exactly the
         * destination the decision requires. For a genesis row the
         * destination is therefore an ADDRESS — a single-key
         * fingerprint or an M-of-N address alike — and consensus checks
         * its SHAPE only: nodus_witness_v2_epoch_val_rec_ok above (128
         * lowercase hex + NUL, the graduation's own predicate), which is
         * all the release needs (v2ep_release_utxo reads the fingerprint
         * alone). Its MEANING — that it is the Foundation address the
         * known keys and threshold produce — is the ceremony's check
         * (nodus/tools/genesis/check_genesis_conf.sh recomputes the
         * multisig address from the listed pubkeys + M and compares), not
         * a rule a node can evaluate without the descriptor.
         *
         * `unstake_destination_pubkey` MUST BE ALL ZERO on a genesis row
         * (decision ONAY 2, item 2): a genesis seat's destination is an
         * address no single key opens, so the field has exactly one
         * canonical value — no free bytes inside the chain-id preimage,
         * and the STAKE rule's own convention for a destination that is
         * not the staker's key (rtn_stake_exec writes zeros there). A
         * later STAKE's refund is unaffected (its call's dest_fp). */
        {
            int allz = 1;
            for (size_t b = 0; b < DNAC_PUBKEY_SIZE && allz; b++)
                if (v->unstake_destination_pubkey[b] != 0) allz = 0;
            if (!allz) {
                QGP_LOG_ERROR(LOG_TAG, "validator[%u] "
                              "unstake_destination_pubkey is not all zero "
                              "— a genesis seat's destination is an "
                              "address (the Foundation multisig), never a "
                              "single payout key; refusing", (unsigned)i);
                return -1;
            }
        }

        if (add_u64(p->stake_total, v->self_stake, &p->stake_total) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "self-stake sum overflow");
            return -1;
        }
    }

    /* ── L2-F6 Rule P.3 — pairwise-distinct validator pubkeys ─────────
     * genesis.c:157-165's O(N²/2) loop. The validators table would
     * reject the second insert on its pubkey_hash primary key, but that
     * is an implementation accident of the storage layer; the RULE is
     * stated here, before anything is written. */
    for (uint16_t i = 0; i < cfg->n_validators; i++)
        for (uint16_t j = (uint16_t)(i + 1); j < cfg->n_validators; j++)
            if (memcmp(cfg->validators[i].pubkey,
                       cfg->validators[j].pubkey, DNAC_PUBKEY_SIZE) == 0) {
                QGP_LOG_ERROR(LOG_TAG, "duplicate validator pubkey at "
                              "%u/%u (Rule P.3)", (unsigned)i, (unsigned)j);
                return -1;
            }

    /* ── canonical validator order: pubkey bytes ASC ──────────────────
     * A strict total order (P.3 above proved the keys distinct).
     * Insertion sort over an index array: N <= NODUS_V2_GEN_MAX_VALIDATORS
     * (32 since tokenomics-v3 P3-7), no library
     * comparator state, identical on every platform.
     *
     * This order fixes the ENCODING order and the INSERT order (hence
     * the rowid order a whole-database digest sees). It does NOT and
     * cannot fix the committed validator_set_hash — that snapshot is
     * ordered stake DESC with a SHA3-512 tiebreak
     * (nodus_witness_validator.c:320, nodus_witness_committee.c:46-63),
     * and with the equal-stake composition enforced above all
     * validators form ONE tied group. */
    for (uint16_t i = 0; i < cfg->n_validators; i++) p->val_idx[i] = i;
    for (uint16_t i = 1; i < cfg->n_validators; i++) {
        uint16_t key = p->val_idx[i];
        int j = (int)i - 1;
        while (j >= 0 &&
               memcmp(cfg->validators[p->val_idx[j]].pubkey,
                      cfg->validators[key].pubkey, DNAC_PUBKEY_SIZE) > 0) {
            p->val_idx[j + 1] = p->val_idx[j];
            j--;
        }
        p->val_idx[j + 1] = key;
    }

    /* ── allocations ──────────────────────────────────────────────────*/
    if (cfg->n_allocs < 1 || cfg->n_allocs > NODUS_V2_GEN_MAX_ALLOCS ||
        !cfg->allocs) {
        QGP_LOG_ERROR(LOG_TAG, "allocation count %u out of range [1, %u]",
                      (unsigned)cfg->n_allocs,
                      (unsigned)NODUS_V2_GEN_MAX_ALLOCS);
        return -1;
    }

    p->leaves = calloc((size_t)cfg->n_allocs, sizeof(*p->leaves));
    if (!p->leaves) return -1;
    p->n_leaves = (size_t)cfg->n_allocs;
    for (size_t i = 0; i < p->n_leaves; i++) {
        dna_dist_leaf_t *L = &p->leaves[i];
        L->leaf_version  = DNA_DIST_VERSION;
        L->source_id_len = (uint16_t)NODUS_V2_GEN_SRCID_LEN;
        memcpy(L->source_id, cfg->allocs[i].source_id,
               NODUS_V2_GEN_SRCID_LEN);
        /* O15J review R1-F4 — the header has always said `amount` MUST
         * be >= 1 (nodus_witness_v2_gen.h) and nothing enforced it. A
         * zero-amount leaf passes the P.2 supply sum (it contributes
         * nothing) and passes the duplicate check (dna_dist_leaf_cmp
         * compares source_id ONLY, shared/dnac/manifest_wire.c:331-339),
         * so nodus_witness_v2_gen_config_validate answered YES for a
         * config the derivation then refused downstream in
         * dna_dist_leaf_hash. An oracle that disagrees with the thing it
         * is an oracle for is worse than no oracle. */
        if (cfg->allocs[i].amount < 1) {
            QGP_LOG_ERROR(LOG_TAG,
                          "allocation[%zu] amount is 0 — a distribution "
                          "leaf must carry at least 1 raw unit", i);
            gen_plan_free(p);
            return -1;
        }
        L->source_amount = cfg->allocs[i].amount;
        memcpy(L->dest_binding, cfg->allocs[i].dest_binding, 64);
        if (add_u64(p->alloc_total, L->source_amount,
                    &p->alloc_total) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "allocation sum overflow");
            gen_plan_free(p);
            return -1;
        }
    }

    /* Canonical leaf order: source_id ASC — the SAME order
     * dna_dist_snapshot_root accepts, and the only one it accepts, so
     * caller insertion order can never reach the snapshot root. */
    qsort(p->leaves, p->n_leaves, sizeof(*p->leaves), gen_leaf_qcmp);
    for (size_t i = 1; i < p->n_leaves; i++)
        if (dna_dist_leaf_cmp(&p->leaves[i - 1], &p->leaves[i]) >= 0) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "duplicate allocation source_id "
                          "— the distribution identity would collide");
            gen_plan_free(p);
            return -1;
        }

    /* ── W-A: the treasury pool set ───────────────────────────────────
     * Decision 2026-09-28-treasury-pools-and-exact-self-stake.md answer
     * 11: pool ids 1..9 in the tokenomics §1 table order. The array IS
     * the pool set: entry i must carry pool_id i + 1, so the set is
     * complete, duplicate-free and strictly ascending by construction —
     * the same order the seeded table, treasury_root and the bundle read
     * it in. A balance is bounded to what SQLite stores SIGNED (the
     * R2-F8 rule for total_supply_raw below); 0 is legal. */
    for (size_t i = 0; i < NODUS_V2_GEN_TREASURY_POOLS; i++) {
        const nodus_v2_gen_treasury_t *t = &cfg->treasury[i];
        if (t->pool_id != (uint32_t)(i + 1)) {
            QGP_LOG_ERROR(LOG_TAG, "treasury[%zu] pool_id %u — entry %zu "
                          "must carry pool_id %zu (the fixed pool set "
                          "1..%u, ascending)", i, (unsigned)t->pool_id, i,
                          i + 1, (unsigned)NODUS_V2_GEN_TREASURY_POOLS);
            gen_plan_free(p);
            return -1;
        }
        if (t->balance > (uint64_t)INT64_MAX) {
            QGP_LOG_ERROR(LOG_TAG, "treasury pool %u balance %llu exceeds "
                          "INT64_MAX — it cannot be stored without becoming "
                          "negative", (unsigned)t->pool_id,
                          (unsigned long long)t->balance);
            gen_plan_free(p);
            return -1;
        }
        if (add_u64(p->treasury_total, t->balance,
                    &p->treasury_total) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "treasury sum overflow");
            gen_plan_free(p);
            return -1;
        }
    }

    /* ── General multisig — the genesis outputs (config_version 5,
     * decision 2026-09-29-general-multisig.md ONAY 2) ────────────────
     * Coins that exist from height 0, owned by an ADDRESS (the
     * Foundation's M-of-N multisig address is the reason they exist).
     * Kept in DOCUMENT ORDER — the position is the coin's index in its
     * identity — so NOT sorted and NOT deduplicated by owner (two outputs
     * to one address are two coins with two indices). An all-zero owner
     * is refused (no key or descriptor hashes to it — the value would be
     * burned by a transcription slip); an amount is 1 .. INT64_MAX (the
     * signed storage bound, R2-F8). Counted by Rule P.2 and NOT
     * claimable (below). */
    if (cfg->n_genesis_outputs > NODUS_V2_GEN_MAX_GENOUTS) {
        QGP_LOG_ERROR(LOG_TAG, "%u genesis outputs exceeds %u",
                      (unsigned)cfg->n_genesis_outputs,
                      (unsigned)NODUS_V2_GEN_MAX_GENOUTS);
        gen_plan_free(p);
        return -1;
    }
    for (uint32_t i = 0; i < cfg->n_genesis_outputs; i++) {
        const nodus_v2_gen_output_t *o = &cfg->genesis_outputs[i];
        int allz = 1;
        for (int b = 0; b < 64 && allz; b++)
            if (o->owner[b] != 0) allz = 0;
        if (allz) {
            QGP_LOG_ERROR(LOG_TAG, "genesis output %u: all-zero owner — "
                          "no key or descriptor hashes to it", (unsigned)i);
            gen_plan_free(p);
            return -1;
        }
        if (o->amount < 1 || o->amount > (uint64_t)INT64_MAX) {
            QGP_LOG_ERROR(LOG_TAG, "genesis output %u: amount %llu outside "
                          "1 .. INT64_MAX", (unsigned)i,
                          (unsigned long long)o->amount);
            gen_plan_free(p);
            return -1;
        }
        /* HF-10 vesting lock: 0 .. INT64_MAX (the utxo_set INTEGER
         * column), and only a version-6 or version-7 document has a
         * place to carry it — a nonzero lock under version 5 would be
         * silently dropped by the encoding, so it is refused here
         * instead (plan §13 C-2: the gate is "version >= 6"). */
        if (o->unlock_block > (uint64_t)INT64_MAX) {
            QGP_LOG_ERROR(LOG_TAG, "genesis output %u: unlock_block %llu "
                          "above INT64_MAX", (unsigned)i,
                          (unsigned long long)o->unlock_block);
            gen_plan_free(p);
            return -1;
        }
        if (o->unlock_block != 0 &&
            cfg->config_version < NODUS_V2_GEN_CONFIG_VERSION_V6) {
            QGP_LOG_ERROR(LOG_TAG, "genesis output %u: unlock_block %llu "
                          "needs config_version 6 or 7 (version %u has no "
                          "field for it)", (unsigned)i,
                          (unsigned long long)o->unlock_block,
                          (unsigned)cfg->config_version);
            gen_plan_free(p);
            return -1;
        }
        if (add_u64(p->genout_total, o->amount, &p->genout_total) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "genesis output sum overflow");
            gen_plan_free(p);
            return -1;
        }
    }

    /* ── L2-F6 Rule P.2 — the supply sum ──────────────────────────────
     * genesis.c:120-152: Σ outputs + Σ self-bond == the chain's
     * committed initial supply. Under- AND over-allocation both reject.
     *
     * tokenomics-v3 P2 (P2-1): the reward reserve is part of the fixed
     * total supply (decision §1: 200M of the 1B "Konsensüs / validator
     * ödülleri", no minting), and W-A carves the nine keyless treasury
     * pools out of it the same way, and general multisig (v5) the
     * genesis outputs, so the rule becomes
     *   Σ allocations + Σ self-stake + reward_pool_initial + Σ treasury
     *     + Σ genesis outputs == total_supply_raw. */
    const uint64_t pool_init = gen_reward_pool(cfg);
    if (cfg->total_supply_raw < 1) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "total_supply_raw must be >= 1");
        gen_plan_free(p);
        return -1;
    }
    /* O15J review R2-F8 — bound it to what SQLite can store SIGNED.
     * nodus_witness_supply_init binds with sqlite3_bind_int64((int64_t)),
     * so a value above INT64_MAX is stored NEGATIVE, and the derivation's
     * own read-back comparison round-trips through the same signed cast
     * and therefore agrees with itself. The derivation does die further
     * downstream on the SUM(remaining) post-condition, but that is
     * fail-closed BY ACCIDENT of a later check rather than by the stated
     * overflow rule (G4). State the rule where it belongs. */
    if (cfg->total_supply_raw > (uint64_t)INT64_MAX) {
        QGP_LOG_ERROR(LOG_TAG,
                      "total_supply_raw %llu exceeds INT64_MAX — it "
                      "cannot be stored without becoming negative",
                      (unsigned long long)cfg->total_supply_raw);
        gen_plan_free(p);
        return -1;
    }
    {
        uint64_t locked = 0;
        if (add_u64(p->stake_total, pool_init, &locked) != 0 ||
            add_u64(locked, p->treasury_total, &locked) != 0 ||
            add_u64(locked, p->genout_total, &locked) != 0 ||
            locked > cfg->total_supply_raw) {
            QGP_LOG_ERROR(LOG_TAG, "stake-lock %llu + reward pool %llu "
                          "+ treasury %llu + genesis outputs %llu exceeds "
                          "total_supply_raw %llu (Rule P.2)",
                          (unsigned long long)p->stake_total,
                          (unsigned long long)pool_init,
                          (unsigned long long)p->treasury_total,
                          (unsigned long long)p->genout_total,
                          (unsigned long long)cfg->total_supply_raw);
            gen_plan_free(p);
            return -1;
        }
        /* total_claimable is derived from the SUPPLY side, never from
         * the leaf sum — that is what makes the check_totals call below
         * a real cross-check rather than a restatement of its own input.
         * The reserve is not claimable: it is the pool the distribution
         * pays from (supply_tracking.reward_pool). Neither are the
         * treasury pools (W-A): nobody holds a key to them. Nor the
         * genesis outputs (v5): they are coins from height 0, not
         * claims. */
        p->total_claimable = cfg->total_supply_raw - locked;
    }

    {
        uint64_t sum = 0;
        if (add_u64(p->alloc_total, p->stake_total, &sum) != 0 ||
            add_u64(sum, pool_init, &sum) != 0 ||
            add_u64(sum, p->treasury_total, &sum) != 0 ||
            add_u64(sum, p->genout_total, &sum) != 0 ||
            sum != cfg->total_supply_raw) {
            QGP_LOG_ERROR(LOG_TAG, "Σ allocations %llu + Σ self-stake %llu "
                          "+ reward_pool_initial %llu + Σ treasury %llu + "
                          "Σ genesis outputs %llu != total_supply_raw %llu "
                          "(Rule P.2)",
                          (unsigned long long)p->alloc_total,
                          (unsigned long long)p->stake_total,
                          (unsigned long long)pool_init,
                          (unsigned long long)p->treasury_total,
                          (unsigned long long)p->genout_total,
                          (unsigned long long)cfg->total_supply_raw);
            gen_plan_free(p);
            return -1;
        }
    }

    /* ── L2-F2: total_claimable vs the leaves ─────────────────────────
     * dna_dist_check_totals had exactly ONE production caller, and it was
     * the activation seam's claim-leaf step — the step this builder
     * replaces, and which no longer exists — so nothing on the new path
     * tied the manifest's total_claimable to the leaf set. It is tied
     * here, over the SAME conversion parameters the manifest commits
     * (1:1, FLOOR), so the committed field cannot lie about the leaves.
     * A zero-amount or unconvertible leaf dies inside dna_dist_converted
     * before any sum is compared. */
    if (dna_dist_check_totals(p->leaves, p->n_leaves, 1, 1,
                              DNA_DISTROUND_FLOOR,
                              p->total_claimable) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "the distribution leaves do not total the "
                      "claimable amount %llu (L2-F2)",
                      (unsigned long long)p->total_claimable);
        gen_plan_free(p);
        return -1;
    }

    return 0;
}

int nodus_witness_v2_gen_config_validate(const nodus_v2_gen_config_t *cfg) {
    gen_plan_t plan;
    int rc = gen_plan_build(cfg, &plan);
    gen_plan_free(&plan);
    return rc;
}

/* ── the canonical config body ───────────────────────────────────────── */

/* Layout: the header's table, verbatim. This is the BODY of the version-3
 * genesis document; gen_v3_encode_planned appends the version-3 tail to
 * exactly these bytes. */
#define GEN_VAL_ENC_LEN  (DNAC_PUBKEY_SIZE + DNAC_PUBKEY_SIZE + \
                          DNAC_FINGERPRINT_SIZE + 8 + 2)
/* tag + config_version(4) + total_supply_raw(8) + epoch_length(8) +
 * blocks_per_year(8) + decimal_unit(8) + inflation_start_block(8) +
 * claim_start_height(8) + claim_end_height(8) + validator_count(2).
 * The three middle u64s are Block 2C's economic parameters. */
#define GEN_CFG_HEAD_LEN (NODUS_V2_GEN_CFG_TAG_LEN + 4 + 8 + 8 + 8 + 8 + \
                          8 + 8 + 8 + 2)

static int gen_encode_planned(const nodus_v2_gen_config_t *cfg,
                              const gen_plan_t *plan,
                              uint8_t **out, size_t *out_len) {
    if (!cfg || !plan || !out || !out_len) return -1;

    const size_t alloc_enc_len = 2 + NODUS_V2_GEN_SRCID_LEN + 8 + 64;
    /* Version 7 (V7-2): every validator entry ends with its 64-byte
     * owner; versions 5 and 6 keep the entry width they always had. */
    const size_t val_enc_len =
        GEN_VAL_ENC_LEN +
        (cfg->config_version == NODUS_V2_GEN_CONFIG_VERSION_V7
             ? GEN_V7_OWNER_LEN : 0);
    size_t need = GEN_CFG_HEAD_LEN +
                  (size_t)cfg->n_validators * val_enc_len + 4 +
                  plan->n_leaves * alloc_enc_len;

    uint8_t *buf = calloc(1, need);
    if (!buf) return -1;
    uint8_t *p = buf;

    /* The tag is zero-padded to exactly NODUS_V2_GEN_CFG_TAG_LEN; the
     * buffer is calloc'd, so the pad bytes are zero by construction and
     * no uninitialised byte can reach the digest. */
    memcpy(p, NODUS_V2_GEN_CFG_TAG, sizeof(NODUS_V2_GEN_CFG_TAG) - 1);
    p += NODUS_V2_GEN_CFG_TAG_LEN;

    put_be32(p, cfg->config_version);      p += 4;
    put_be64(p, cfg->total_supply_raw);    p += 8;
    /* ── the economic parameters (Block 2C) ───────────────────────────
     * Written UNCONDITIONALLY and fixed-width, like every other field:
     * no presence byte, no default. Their presence here is what makes
     * source_commit — and therefore the genesis BlockID and the chain id
     * — a function of the economics the chain was built for. */
    put_be64(p, cfg->epoch_length);           p += 8;
    put_be64(p, cfg->blocks_per_year);        p += 8;
    put_be64(p, cfg->decimal_unit);           p += 8;
    put_be64(p, cfg->inflation_start_block);  p += 8;
    put_be64(p, cfg->claim_start_height);  p += 8;
    put_be64(p, cfg->claim_end_height);    p += 8;
    put_be16(p, cfg->n_validators);        p += 2;

    for (uint16_t i = 0; i < cfg->n_validators; i++) {
        const nodus_v2_gen_validator_t *v =
            &cfg->validators[plan->val_idx[i]];
        memcpy(p, v->pubkey, DNAC_PUBKEY_SIZE);
        p += DNAC_PUBKEY_SIZE;
        memcpy(p, v->unstake_destination_pubkey, DNAC_PUBKEY_SIZE);
        p += DNAC_PUBKEY_SIZE;
        memcpy(p, v->unstake_destination_fp, DNAC_FINGERPRINT_SIZE);
        p += DNAC_FINGERPRINT_SIZE;
        put_be64(p, v->self_stake);        p += 8;
        put_be16(p, v->commission_bps);    p += 2;
        if (cfg->config_version == NODUS_V2_GEN_CONFIG_VERSION_V7) {
            /* V7-2: the owner, appended at the END of the entry (the
             * unlock_block precedent: a new field never moves an old
             * one). gen_plan_build has proved it is not all-zero. */
            memcpy(p, v->owner, GEN_V7_OWNER_LEN);
            p += GEN_V7_OWNER_LEN;
        }
    }

    put_be32(p, (uint32_t)plan->n_leaves); p += 4;
    for (size_t i = 0; i < plan->n_leaves; i++) {
        const dna_dist_leaf_t *L = &plan->leaves[i];
        put_be16(p, L->source_id_len);     p += 2;
        memcpy(p, L->source_id, NODUS_V2_GEN_SRCID_LEN);
        p += NODUS_V2_GEN_SRCID_LEN;
        put_be64(p, L->source_amount);     p += 8;
        memcpy(p, L->dest_binding, 64);    p += 64;
    }

    if ((size_t)(p - buf) != need) {       /* internal invariant */
        free(buf);
        return -1;
    }
    *out = buf;
    *out_len = need;
    return 0;
}

/* tokenomics-v3 P4 (OBLIGATION atlas-dec-71525f3b): the version-2 public
 * entries that stood here — nodus_witness_v2_gen_config_encode,
 * nodus_witness_v2_gen_source_commit and their shared static
 * gen_source_commit_planned — are DELETED with the version-2 derivation
 * they served. gen_encode_planned above is NOT theirs alone: it writes
 * the body of the version-3 document (gen_v3_encode_planned). */

/* ── mainnet genesis: the late-born validator state (plan D3-D5) ───────── */

uint32_t nodus_witness_v2_gen_birth_generation(
        const nodus_v2_gen_config_t *cfg) {
    if (!cfg) return 0;
    return cfg->config_version == NODUS_V2_GEN_CONFIG_VERSION_V7
               ? cfg->birth_generation : (uint32_t)NODUS_RT_GEN_1;
}

/* The tables a version-7 derivation writes or must find EMPTY before it
 * writes anything (plan D8 step 4, the "extended must-be-empty list"):
 * the staking side the generation-4 migration fills at the testnet's edge
 * (roles, consensus keys, delegations), the slash / evidence / governance
 * records, the replay set, the accrual and the balance copy (written by
 * the genesis apply), and the trie store (written by the trie build). All
 * exist from the S22 rung the derivation climbs to. */
static const char *const GEN_V7_EMPTY_TABLES[] = {
    "delegations", "v2_reward_accrual", "v2_balance_copy",
    "v2_validator_roles", "v2_consensus_keys", "v2_replay",
    "v2_slash_record", "v2_evidence_committed", "v2_gov_proposals",
    "v2_gov_votes", "v2_trie_nodes", "v2_trie_roots", "v2_trie_dirty",
    "v2_trie_dirty2"
};

static int gen_assert_empty(nodus_witness_t *w2, const char *const *tables,
                            size_t n_tables) {
    for (size_t i = 0; i < n_tables; i++) {
        char sql[96];
        sqlite3_int64 n = -1;
        snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM %s", tables[i]);
        if (gen_count(w2->db, sql, &n) != 0) return -1;
        if (n != 0) {
            QGP_LOG_ERROR(LOG_TAG, "%s holds %lld rows before a late-born "
                          "genesis — refusing", tables[i], (long long)n);
            return -1;
        }
    }
    return 0;
}

/* The generation-4 shape of one genesis validator (plan D5), written
 * exactly as the migration's roles_migrate writes the testnet's rows:
 *   validators           pubkey_hash = validator_id =
 *                        dna_validator_id_migrated(chain32, pk) (the
 *                        document's chain id, Q-1b), self_stake = the bond
 *                        (param 19), total_delegated = external_delegated
 *                        = DNAC_SELF_STAKE_AMOUNT - bond;
 *   v2_validator_roles   (validator_id, owner, 2592 x 0x00, 0);
 *   v2_consensus_keys    one role-1 row (SHA3-512(pk), validator_id), in
 *                        SHA3-512(pk) ASC;
 *   delegations          the self-delegation (owner, validator_id) of
 *                        DNAC_SELF_STAKE_AMOUNT - bond at the document's
 *                        initial height, both pubkey columns FULL LENGTH
 *                        (nodus_witness_v2_migrate.c:710-735: delegator_
 *                        pubkey is the node key when the owner IS
 *                        SHA3-512(key), else 2592 x 0x00), so the v1
 *                        SYSTEM payload loader keeps computing (U-3).
 * Rows go in the canonical pubkey ASC order (the rowid order a
 * whole-database digest sees); the delegations in their primary-key order
 * (validator_id ASC; owner ties cannot occur, one row per validator).
 * One transaction; @return 0 / -1. */
static int gen_seed_validators_v7(nodus_witness_t *w2,
                                  const nodus_v2_gen_config_t *cfg,
                                  const gen_plan_t *plan,
                                  const uint8_t chain32[32]) {
    uint64_t bond = 0;
    if (gen_v7_param(cfg, (uint8_t)DNAC_CFG_STAKE_MIN, &bond) != 0 ||
        bond == 0 || bond >= (uint64_t)DNAC_SELF_STAKE_AMOUNT) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "the param-19 bond leaves no "
                      "self-delegation (C-7)");
        return -1;
    }
    /* the first height the chain applies: the document's initial_height,
     * where 0 means 1 (the reference completes it, genesis.go:79-81, and
     * the document tests pin that). It is the delegated_at_block of the
     * self-delegations, as the migration's H is the testnet's. */
    if (cfg->initial_height > (uint64_t)INT64_MAX) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "initial_height does not fit the "
                      "delegated_at_block column");
        return -1;
    }
    const uint64_t first_height =
        cfg->initial_height == 0 ? 1ULL : cfg->initial_height;
    const uint64_t deleg = (uint64_t)DNAC_SELF_STAKE_AMOUNT - bond;
    const uint16_t n = cfg->n_validators;
    if (n == 0 || n > NODUS_V2_GEN_MAX_VALIDATORS) return -1;

    uint8_t vid[NODUS_V2_GEN_MAX_VALIDATORS][64];
    uint8_t fp[NODUS_V2_GEN_MAX_VALIDATORS][64];
    for (uint16_t i = 0; i < n; i++) {
        const nodus_v2_gen_validator_t *v = &cfg->validators[plan->val_idx[i]];
        if (dna_validator_id_migrated(vid[i], chain32, v->pubkey) != 0 ||
            qgp_sha3_512(v->pubkey, DNAC_PUBKEY_SIZE, fp[i]) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "hash backend failure deriving a "
                          "genesis validator's id");
            return -1;
        }
    }
    for (uint16_t i = 0; i < n; i++)
        for (uint16_t j = (uint16_t)(i + 1); j < n; j++)
            if (memcmp(vid[i], vid[j], 64) == 0 ||
                memcmp(fp[i], fp[j], 64) == 0) {
                QGP_LOG_ERROR(LOG_TAG, "%s", "two genesis validators share "
                              "an id or a key hash");
                return -1;
            }

    if (gen_exec(w2->db, "BEGIN IMMEDIATE") != 0) return -1;
    int ok = 0;
    sqlite3_stmt *st = NULL;
    do {
        /* validators, canonical order */
        if (sqlite3_prepare_v2(w2->db,
                "INSERT INTO validators (pubkey_hash, pubkey, self_stake, "
                "total_delegated, external_delegated, commission_bps, "
                "pending_commission_bps, pending_effective_block, status, "
                "active_since_block, unstake_commit_block, "
                "unstake_destination_fp, unstake_destination_pubkey, "
                "last_validator_update_block, consecutive_missed_epochs) "
                "VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 0, ?7, 1, 0, ?8, ?9, "
                "0, 0)", -1, &st, NULL) != SQLITE_OK)
            break;
        int bad = 0;
        for (uint16_t i = 0; i < n && !bad; i++) {
            const nodus_v2_gen_validator_t *v =
                &cfg->validators[plan->val_idx[i]];
            sqlite3_reset(st);
            sqlite3_clear_bindings(st);
            if (sqlite3_bind_blob(st, 1, vid[i], 64, SQLITE_STATIC)
                    != SQLITE_OK ||
                sqlite3_bind_blob(st, 2, v->pubkey, DNAC_PUBKEY_SIZE,
                                  SQLITE_STATIC) != SQLITE_OK ||
                sqlite3_bind_int64(st, 3, (sqlite3_int64)bond) != SQLITE_OK ||
                sqlite3_bind_int64(st, 4, (sqlite3_int64)deleg) != SQLITE_OK ||
                sqlite3_bind_int64(st, 5, (sqlite3_int64)deleg) != SQLITE_OK ||
                sqlite3_bind_int(st, 6, (int)v->commission_bps) != SQLITE_OK ||
                sqlite3_bind_int(st, 7, (int)DNAC_VALIDATOR_ACTIVE)
                    != SQLITE_OK ||
                sqlite3_bind_text(st, 8, (const char *)v->unstake_destination_fp,
                                  -1, SQLITE_STATIC) != SQLITE_OK ||
                sqlite3_bind_blob(st, 9, v->unstake_destination_pubkey,
                                  DNAC_PUBKEY_SIZE, SQLITE_STATIC)
                    != SQLITE_OK ||
                sqlite3_step(st) != SQLITE_DONE) {
                QGP_LOG_ERROR(LOG_TAG, "genesis validator [%u] insert "
                              "failed: %s", (unsigned)i,
                              sqlite3_errmsg(w2->db));
                bad = 1;
            }
        }
        sqlite3_finalize(st);
        st = NULL;
        if (bad) break;

        /* roles, canonical order */
        if (sqlite3_prepare_v2(w2->db,
                "INSERT INTO v2_validator_roles (validator_id, owner_fp, "
                "pending_consensus_pubkey, consensus_key_effective_epoch) "
                "VALUES (?1, ?2, ?3, 0)", -1, &st, NULL) != SQLITE_OK)
            break;
        for (uint16_t i = 0; i < n && !bad; i++) {
            const nodus_v2_gen_validator_t *v =
                &cfg->validators[plan->val_idx[i]];
            sqlite3_reset(st);
            sqlite3_clear_bindings(st);
            if (sqlite3_bind_blob(st, 1, vid[i], 64, SQLITE_STATIC)
                    != SQLITE_OK ||
                sqlite3_bind_blob(st, 2, v->owner, 64, SQLITE_STATIC)
                    != SQLITE_OK ||
                sqlite3_bind_zeroblob(st, 3, DNAC_PUBKEY_SIZE) != SQLITE_OK ||
                sqlite3_step(st) != SQLITE_DONE) {
                QGP_LOG_ERROR(LOG_TAG, "genesis role [%u] insert failed: %s",
                              (unsigned)i, sqlite3_errmsg(w2->db));
                bad = 1;
            }
        }
        sqlite3_finalize(st);
        st = NULL;
        if (bad) break;

        /* the consensus-key reservations, SHA3-512(pk) ASC */
        uint16_t ord[NODUS_V2_GEN_MAX_VALIDATORS];
        for (uint16_t i = 0; i < n; i++) ord[i] = i;
        for (uint16_t i = 1; i < n; i++) {
            uint16_t key = ord[i];
            int j = (int)i - 1;
            while (j >= 0 && memcmp(fp[ord[j]], fp[key], 64) > 0) {
                ord[j + 1] = ord[j];
                j--;
            }
            ord[j + 1] = key;
        }
        for (uint16_t k = 0; k < n && !bad; k++)
            if (nodus_validator_v2_key_insert(
                    w2, fp[ord[k]], vid[ord[k]],
                    (uint8_t)NODUS_V2_KEY_ROLE_ACTIVE) != 0) {
                QGP_LOG_ERROR(LOG_TAG, "%s", "genesis consensus-key "
                              "reservation failed");
                bad = 1;
            }
        if (bad) break;

        /* the self-delegations, validator_id ASC */
        for (uint16_t i = 0; i < n; i++) ord[i] = i;
        for (uint16_t i = 1; i < n; i++) {
            uint16_t key = ord[i];
            int j = (int)i - 1;
            while (j >= 0 && memcmp(vid[ord[j]], vid[key], 64) > 0) {
                ord[j + 1] = ord[j];
                j--;
            }
            ord[j + 1] = key;
        }
        if (sqlite3_prepare_v2(w2->db,
                "INSERT INTO delegations (delegator_hash, validator_hash, "
                "delegator_pubkey, validator_pubkey, amount, "
                "delegated_at_block) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                -1, &st, NULL) != SQLITE_OK)
            break;
        static const uint8_t ZERO_PK[DNAC_PUBKEY_SIZE] = { 0 };
        for (uint16_t k = 0; k < n && !bad; k++) {
            const uint16_t i = ord[k];
            const nodus_v2_gen_validator_t *v =
                &cfg->validators[plan->val_idx[i]];
            const uint8_t *dpk =
                memcmp(v->owner, fp[i], 64) == 0 ? v->pubkey : ZERO_PK;
            sqlite3_reset(st);
            sqlite3_clear_bindings(st);
            if (sqlite3_bind_blob(st, 1, v->owner, 64, SQLITE_STATIC)
                    != SQLITE_OK ||
                sqlite3_bind_blob(st, 2, vid[i], 64, SQLITE_STATIC)
                    != SQLITE_OK ||
                sqlite3_bind_blob(st, 3, dpk, DNAC_PUBKEY_SIZE,
                                  SQLITE_STATIC) != SQLITE_OK ||
                sqlite3_bind_blob(st, 4, v->pubkey, DNAC_PUBKEY_SIZE,
                                  SQLITE_STATIC) != SQLITE_OK ||
                sqlite3_bind_int64(st, 5, (sqlite3_int64)deleg) != SQLITE_OK ||
                sqlite3_bind_int64(st, 6, (sqlite3_int64)first_height)
                    != SQLITE_OK ||
                sqlite3_step(st) != SQLITE_DONE) {
                QGP_LOG_ERROR(LOG_TAG, "genesis self-delegation [%u] insert "
                              "failed: %s", (unsigned)i,
                              sqlite3_errmsg(w2->db));
                bad = 1;
            }
        }
        sqlite3_finalize(st);
        st = NULL;
        if (bad) break;
        ok = 1;
    } while (0);
    if (st) sqlite3_finalize(st);
    if (!ok) {
        (void)gen_exec(w2->db, "ROLLBACK");
        return -1;
    }
    if (gen_exec(w2->db, "COMMIT") != 0) {
        (void)gen_exec(w2->db, "ROLLBACK");
        return -1;
    }
    return 0;
}

/* The two genesis validator-set snapshots of a chain born at `birth`
 * (epochs 0 and E, plan D5): ruleset 2, built by the one builder every
 * later boundary uses (nodus_witness_vset_build_for_epoch at the birth key
 * generation, the committee bootstrap arm of
 * nodus_committee_compute_for_epoch) and stored by the one writer
 * (nodus_witness_vset_insert), created_at_height 1 as the generation-1
 * seed (nodus_witness_vset_commit_genesis) writes it. The target size is
 * the rule vset_target_for_epoch / committee_target_for_epoch apply —
 * param 4 at the epoch start (the compiled default with no row), clamped
 * to [1, DNA_MAX_ACTIVE_VALIDATORS] and, on a Ledger V2 handle, to
 * NODUS_V2_ACTIVE_SET_MAX — restated here because nodus_witness_vset.h
 * exports no genesis entry that takes a key generation (reported to the
 * orchestrator; gen_seed_vset_target is the one copy). */
static int gen_seed_vset_target(nodus_witness_t *w2, uint64_t e_start,
                                int *target_out) {
    uint64_t target = 0;
    if (nodus_chain_config_get_u64(w2, (uint8_t)DNAC_CFG_TARGET_ACTIVE_COUNT,
                                   e_start,
                                   (uint64_t)DNAC_TARGET_ACTIVE_DEFAULT,
                                   &target) < 0) {
        QGP_LOG_ERROR(LOG_TAG, "epoch %llu: TARGET_ACTIVE_COUNT is "
                      "unreadable — refusing to size a genesis snapshot "
                      "from a guess", (unsigned long long)e_start);
        return -1;
    }
    if (target < 1) target = 1;
    if (target > (uint64_t)DNA_MAX_ACTIVE_VALIDATORS)
        target = (uint64_t)DNA_MAX_ACTIVE_VALIDATORS;
    if (w2->v2_successor && target > (uint64_t)NODUS_V2_ACTIVE_SET_MAX)
        target = (uint64_t)NODUS_V2_ACTIVE_SET_MAX;
    *target_out = (int)target;
    return 0;
}

static int gen_seed_vset_v7(nodus_witness_t *w2, uint32_t birth) {
    const uint64_t starts[2] = { 0ULL, (uint64_t)DNAC_EPOCH_LENGTH };
    for (int k = 0; k < 2; k++) {
        int target = 0;
        uint8_t *blob = NULL;
        size_t blob_len = 0;
        uint8_t hash[DNA_VSET_HASH_LEN];
        if (gen_seed_vset_target(w2, starts[k], &target) != 0) return -1;
        if (nodus_witness_vset_build_for_epoch(w2, starts[k], target, birth,
                                               NULL, &blob, &blob_len,
                                               hash) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "genesis snapshot of epoch %llu failed "
                          "to build", (unsigned long long)starts[k]);
            return -1;
        }
        int rc = nodus_witness_vset_insert(w2, starts[k], blob, blob_len,
                                           hash, 1ULL);
        free(blob);
        if (rc != 0) {
            QGP_LOG_ERROR(LOG_TAG, "genesis snapshot of epoch %llu failed "
                          "to store (rc=%d)", (unsigned long long)starts[k],
                          rc);
            return -1;
        }
    }
    return 0;
}

/* C-5 (plan §13, D5): the document's Comet rows against the snapshot the
 * chain now holds. InitChain compares them as a multiset of (pubkey,
 * power) with nodus_witness_vset_powers(snapshot 0); the derivation runs
 * the same comparison at ceremony time, before any root is taken, so a
 * governed value that changes the seating (a param-4 target below the
 * seven seats, a ratio the rows were not built with) refuses here and is
 * never committed. @return 0 / -1. */
static int gen_check_powers_v7(nodus_witness_t *w2,
                               const nodus_v2_gen_config_t *cfg) {
    dna_vset_snapshot_t *s0 = NULL;
    uint32_t sn = 0, sq = 0;
    if (nodus_witness_v2_epoch_authority_for_height(w2, 0, &s0, &sn, &sq)
            != 0 || !s0)
        return -1;
    int ret = -1;
    uint64_t pw[DNA_MAX_ACTIVE_VALIDATORS];
    uint8_t used[NODUS_V2_GEN_MAX_VALIDATORS];
    memset(used, 0, sizeof(used));
    do {
        if (s0->active_count != cfg->n_comet_validators ||
            cfg->n_comet_validators > NODUS_V2_GEN_MAX_VALIDATORS) {
            QGP_LOG_ERROR(LOG_TAG, "snapshot 0 seats %u validators, the "
                          "document carries %u Comet rows (a governed "
                          "target below the validator count?)",
                          (unsigned)s0->active_count,
                          (unsigned)cfg->n_comet_validators);
            break;
        }
        if (nodus_witness_vset_powers(w2, s0, pw) != 0) break;
        int bad = 0;
        for (uint16_t i = 0; i < s0->active_count && !bad; i++) {
            int found = 0;
            for (uint16_t k = 0; k < cfg->n_comet_validators; k++) {
                if (used[k] ||
                    memcmp(cfg->comet_validators[k].pub_key,
                           s0->entries[i].pubkey, DNAC_PUBKEY_SIZE) != 0)
                    continue;
                if (cfg->comet_validators[k].power < 0 ||
                    (uint64_t)cfg->comet_validators[k].power != pw[i]) {
                    QGP_LOG_ERROR(LOG_TAG, "Comet row power %lld != the "
                                  "snapshot's %llu for the same key",
                                  (long long)cfg->comet_validators[k].power,
                                  (unsigned long long)pw[i]);
                    bad = 1;
                }
                used[k] = 1;
                found = 1;
                break;
            }
            if (!found && !bad) {
                QGP_LOG_ERROR(LOG_TAG, "%s", "a snapshot member has no "
                              "Comet row");
                bad = 1;
            }
        }
        if (bad) break;
        ret = 0;
    } while (0);
    dna_vset_free(&s0);
    return ret;
}

/* ── step 5: seed the SYSTEM state from the config ───────────────────── */

static int gen_seed_state(nodus_witness_t *w2,
                          const nodus_v2_gen_config_t *cfg,
                          const gen_plan_t *plan,
                          const uint8_t source_commit[64],
                          const uint8_t *chain32_v7) {
    /* Version 7 (plan D5): the staking side is written in the generation-4
     * shape. The tables it fills are asserted EMPTY first, before anything
     * is written (a future create_chain_db that seeded one must fail
     * loudly, never be overwritten). */
    const int v7 = cfg->config_version == NODUS_V2_GEN_CONFIG_VERSION_V7;
    if (v7) {
        if (!chain32_v7) return -1;
        if (gen_assert_empty(w2, GEN_V7_EMPTY_TABLES,
                             sizeof(GEN_V7_EMPTY_TABLES) /
                             sizeof(GEN_V7_EMPTY_TABLES[0])) != 0)
            return -1;
        if (gen_seed_validators_v7(w2, cfg, plan, chain32_v7) != 0)
            return -1;
    }

    /* Validators, in the canonical pubkey ASC order. Written through the
     * production insert (nodus_validator_insert) — one writer, never a
     * parallel SQL shape. Every field is explicit: no schema default
     * decides a committed value.
     *
     * active_since_block = 1: the genesis validators are active from the
     * first block (height 1 — blocks.height starts there); the attendance
     * watermarks are
     * 0 because a chain born at height 0 has no attendance history. (The
     * removed activation seam had to RESET these on the rows it
     * transplanted, for the same reason; here there is nothing to reset,
     * they are simply written as 0.) Versions 5 and 6 only: a version-7
     * document wrote its validators above (the loop condition is false). */
    for (uint16_t i = 0; !v7 && i < cfg->n_validators; i++) {
        const nodus_v2_gen_validator_t *v =
            &cfg->validators[plan->val_idx[i]];
        dnac_validator_record_t rec;
        memset(&rec, 0, sizeof(rec));
        memcpy(rec.pubkey, v->pubkey, DNAC_PUBKEY_SIZE);
        memcpy(rec.unstake_destination_pubkey, v->unstake_destination_pubkey,
               DNAC_PUBKEY_SIZE);
        memcpy(rec.unstake_destination_fp, v->unstake_destination_fp,
               DNAC_FINGERPRINT_SIZE);
        rec.self_stake                  = v->self_stake;
        rec.total_delegated             = 0;
        rec.external_delegated          = 0;
        rec.commission_bps              = v->commission_bps;
        rec.pending_commission_bps      = 0;
        rec.pending_effective_block     = 0;
        rec.status                      = DNAC_VALIDATOR_ACTIVE;
        rec.active_since_block          = 1ULL;
        rec.unstake_commit_block        = 0;
        rec.last_validator_update_block = 0;
        rec.consecutive_missed_epochs   = 0;
        /* tokenomics-v3 P1: last_signed_block / signed_blocks_this_epoch
         * are REMOVED from this record — attendance lives out-of-root in
         * v2_attendance (already zeroed by the memset above). */
        if (nodus_validator_insert(w2, &rec) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "validator insert [%u] failed",
                          (unsigned)i);
            return -1;
        }
    }

    /* validator_stats.active_count — the row exists from
     * create_chain_db (nodus_witness.c:285, seeded 0) and is UPDATEd
     * here to the genesis validator count. Carried in the genesis
     * bundle since O15J L1-F1. */
    {
        char sql[160];
        snprintf(sql, sizeof(sql),
                 "UPDATE validator_stats SET value = %u "
                 "WHERE key = 'active_count'",
                 (unsigned)cfg->n_validators);
        if (gen_exec(w2->db, sql) != 0) return -1;
        if (sqlite3_changes(w2->db) != 1) {
            QGP_LOG_ERROR(LOG_TAG, "%s",
                          "validator_stats active_count row missing");
            return -1;
        }
    }

    /* supply_tracking — L2-F1's PRODUCER half. Written BEFORE genesis so
     * the conservation invariant has a row to evaluate from the very
     * first block, and so the manifest's genesis-supply cross-check
     * (nodus_witness_v2_claims.c manifest_commit) compares two real
     * values instead of 0 against 0.
     *
     * last_tx_hash is provenance-only (it reaches no consensus value)
     * but it must still be DETERMINISTIC: source_commit is the one
     * 64-byte value that identifies this genesis, so it is used rather
     * than an invented constant.
     *
     * tokenomics-v3 P2 (P2-1): the row is seeded with the reward reserve
     * (supply_tracking.reward_pool = reward_pool_initial) — carved OUT of
     * total_supply_raw, which stays the genesis supply; Rule P.2 above
     * proved the pool fits. */
    {
        int rc = nodus_witness_supply_init(w2, cfg->total_supply_raw,
                                           gen_reward_pool(cfg),
                                           source_commit);
        if (rc != 0) {
            QGP_LOG_ERROR(LOG_TAG, "supply_init failed (rc=%d)", rc);
            return -1;
        }
    }

    /* ── THE ECONOMIC PARAMETERS, COMMITTED (Block 2C) ────────────────
     * The chain_config_history table used to be ASSERTED EMPTY here, on
     * the reasoning that "no governance change can precede genesis". The
     * assertion was right about GOVERNANCE and wrong about the table: it
     * is the only store in this tree that is committed into a state root
     * (chain_config_root is a SYSTEM leg, nodus_witness_roots_v2.c:266,
     * :285), replicated to joiners (nodus_witness_v2_bundle.c:47) AND
     * readable by the runtime. So the economic parameters live here.
     *
     * Consequence, and it was the mirror-image defect: because the table
     * had to be empty, the emission gate's
     * nodus_chain_config_get_u64(..., 1ULL) fell to its default forever
     * and EVERY chain this builder produced minted from height 1, with no
     * way to configure that at genesis — only to repeal it by a later
     * governance vote. The inflation start is now expressible AT GENESIS.
     *
     * GOVERNANCE STILL CANNOT REACH THE BAND. Ids 200-202 are outside
     * 1..CC_PARAM_MAX_ID and have no case in the allowlist switch
     * (nodus_witness_chain_config.c), so no CHAIN_CONFIG tx can ever
     * insert or replace one.
     *
     * tokenomics-v3 P2 (P2-4): the inflation start (id 3) is NO LONGER
     * seeded. It was the fourth row here while a per-block mint existed;
     * the mint is deleted and id 3 is RETIRED (the scalar rules refuse
     * it), so a genesis row for it would be a committed value nothing
     * reads. gen_plan_build refuses a nonzero config value.
     *
     * EVERY COLUMN IS EXPLICIT AND DETERMINISTIC. `tx_hash` is NOT NULL
     * and carries source_commit — the one 64-byte value that identifies
     * this genesis, the same choice supply_init makes above and for the
     * same reason. `created_at_unix` is pinned to 0: a time(NULL) here
     * would differ per node, and although it reaches no merkle leaf
     * (nodus_witness_chain_config.c:386-391) it IS carried in the genesis
     * bundle and IS seen by a whole-database digest, so it would break
     * the determinism twin. commit_block and proposal_nonce are 0 — no
     * block committed these and no proposal produced them.
     *
     * W-C (final pre-testnet wipe): the SAME statement also commits the
     * genesis values of the two GOVERNED fee parameters — param 5
     * GAS_PRICE_RAW_PER_UNIT (decision 2026-09-25-gas-price.md "Son wipe
     * paketi": 121, effective at height 0 so the gas rule is ON from the
     * first block) and param 6 TOKEN_CREATE_FEE_RAW (decision
     * 2026-09-28-token-create-fee-governance.md: 10^11). Unlike the band,
     * these ids ARE governance ids: a later CHAIN_CONFIG vote adds a row
     * at a higher effective_block (the grace floor keeps it > 0, so it
     * can never collide with this row's (param_id, 0) key), and
     * nodus_chain_config_get_u64 answers the latest row at or below the
     * height. The values come from the document, which is hashed into
     * the chain id. */
    {
        static const struct { unsigned param; const char *name; } econ[] = {
            { NODUS_CC_ECON_BLOCKS_PER_YEAR,  "blocks_per_year"       },
            { NODUS_CC_ECON_DECIMAL_UNIT,     "decimal_unit"          },
            { NODUS_CC_ECON_EPOCH_LENGTH,     "epoch_length"          },
            { DNAC_CFG_GAS_PRICE_RAW_PER_UNIT, "gas_price_raw_per_unit" },
            { DNAC_CFG_TOKEN_CREATE_FEE_RAW,  "token_create_fee_raw"  },
        };
        const uint64_t val[] = {
            cfg->blocks_per_year,
            cfg->decimal_unit,
            cfg->epoch_length,
            cfg->gas_price_raw_per_unit,
            cfg->token_create_fee_raw,
        };
        _Static_assert(sizeof(econ) / sizeof(econ[0]) ==
                           sizeof(val) / sizeof(val[0]),
                       "every seeded chain_config row needs its value");
        const size_t n_econ = sizeof(econ) / sizeof(econ[0]);

        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(w2->db,
                "INSERT INTO chain_config_history (param_id, new_value, "
                "effective_block, commit_block, tx_hash, proposal_nonce, "
                "created_at_unix) VALUES (?1, ?2, ?3, 0, ?4, 0, 0)",
                -1, &st, NULL) != SQLITE_OK) {
            QGP_LOG_ERROR(LOG_TAG, "%s",
                          "econ parameter insert could not be prepared");
            return -1;
        }
        /* Insertion order is the array order — a fixed literal, not a
         * query result — and the row SET is what every reader sorts
         * (compute_root ORDER BY, the bundle's param_id ASC), so this
         * loop cannot make two nodes disagree. */
        for (size_t i = 0; i < n_econ; i++) {
            sqlite3_reset(st);
            sqlite3_clear_bindings(st);
            sqlite3_bind_int64(st, 1, (sqlite3_int64)econ[i].param);
            sqlite3_bind_int64(st, 2, (sqlite3_int64)val[i]);
            sqlite3_bind_int64(st, 3,
                               (sqlite3_int64)NODUS_CC_ECON_EFFECTIVE_BLOCK);
            sqlite3_bind_blob(st, 4, source_commit,
                              NODUS_V2_GEN_SRCCOMMIT_LEN, SQLITE_TRANSIENT);
            if (sqlite3_step(st) != SQLITE_DONE) {
                QGP_LOG_ERROR(LOG_TAG, "econ parameter %s (id %u) could not "
                              "be committed: %s", econ[i].name,
                              econ[i].param, sqlite3_errmsg(w2->db));
                sqlite3_finalize(st);
                return -1;
            }
        }
        /* Version 7 (plan D3): the document's parameter rows — the switch
         * literals and the governed values — are READ FROM THE DOCUMENT
         * (gen_plan_build already refused a set or a value that is not
         * this build's) and written in the same shape, effective at 0:
         * every fork is in force from the first block, and the readers
         * that ask "which fork judges height h" never see an edge. They
         * are in the document, hence in the chain id. The document order
         * is strictly ascending by id (a rule of gen_v7_rules). */
        for (uint16_t i = 0; v7 && i < cfg->param_row_count; i++) {
            sqlite3_reset(st);
            sqlite3_clear_bindings(st);
            sqlite3_bind_int64(st, 1,
                               (sqlite3_int64)cfg->param_rows[i].param_id);
            sqlite3_bind_int64(st, 2,
                               (sqlite3_int64)cfg->param_rows[i].value);
            sqlite3_bind_int64(st, 3,
                               (sqlite3_int64)NODUS_CC_ECON_EFFECTIVE_BLOCK);
            sqlite3_bind_blob(st, 4, source_commit,
                              NODUS_V2_GEN_SRCCOMMIT_LEN, SQLITE_TRANSIENT);
            if (sqlite3_step(st) != SQLITE_DONE) {
                QGP_LOG_ERROR(LOG_TAG, "parameter row %u (id %u) could not "
                              "be committed: %s", (unsigned)i,
                              (unsigned)cfg->param_rows[i].param_id,
                              sqlite3_errmsg(w2->db));
                sqlite3_finalize(st);
                return -1;
            }
        }
        sqlite3_finalize(st);

        /* The warm chain-config cache is invalidated explicitly: this
         * INSERT bypasses the mutate path that would do it
         * (nodus_witness_rt_native.c), and a cache warmed before the
         * INSERT must not outlive it. */
        w2->chain_config_cache_warm = false;

        /* POST-CONDITION: exactly these rows, and NOTHING else. An
         * exact-count assertion in place of the old emptiness one — a
         * future create_chain_db that seeded a row of its own must still
         * fail loudly here rather than ride along into the state root. */
        {
            sqlite3_int64 n = -1;
            if (gen_count(w2->db, "SELECT COUNT(*) FROM chain_config_history",
                          &n) != 0) return -1;
            const size_t want_rows =
                n_econ + (v7 ? (size_t)cfg->param_row_count : 0);
            if (n != (sqlite3_int64)want_rows) {
                QGP_LOG_ERROR(LOG_TAG, "chain_config_history holds %lld rows "
                              "after seeding %zu genesis parameters (3 "
                              "economic + 2 governed fee%s) — refusing",
                              (long long)n, want_rows,
                              v7 ? " + the document's parameter rows" : "");
                return -1;
            }
        }
        /* Version 7: every parameter row reads back through the RUNTIME's
         * own accessor at height 1 as the document says — the default is
         * the bit-complement of the value, so an absent row cannot read
         * back as the configured one. */
        for (uint16_t i = 0; v7 && i < cfg->param_row_count; i++) {
            uint64_t got = 0;
            const uint64_t want = cfg->param_rows[i].value;
            if (nodus_chain_config_get_u64(
                    w2, cfg->param_rows[i].param_id, 1ULL, ~want, &got) != 0 ||
                got != want) {
                QGP_LOG_ERROR(LOG_TAG, "committed parameter row id %u does "
                              "not read back as the document — ABORT",
                              (unsigned)cfg->param_rows[i].param_id);
                return -1;
            }
        }
        /* And they must READ BACK as what the config said. The committed
         * row is the thing the runtime will obey, so the derivation is
         * not allowed to ship a chain whose committed economics differ
         * from the config that was hashed into its identity. */
        {
            nodus_v2_econ_params_t chk;
            if (nodus_witness_v2_econ_params_load(w2, &chk) != 0 ||
                !chk.present ||
                chk.blocks_per_year != cfg->blocks_per_year ||
                chk.decimal_unit    != cfg->decimal_unit ||
                chk.epoch_length    != cfg->epoch_length) {
                QGP_LOG_ERROR(LOG_TAG, "%s", "the committed economic band "
                              "does not read back as the config — ABORT");
                return -1;
            }
        }
        /* W-C: the two governed rows read back through the RUNTIME's own
         * accessor, at height 1 (the first block that obeys them) — the
         * default passed is an impossible value for each, so an absent
         * row cannot read back as the configured one. */
        {
            uint64_t gp = UINT64_MAX, tf = 0;
            if (nodus_chain_config_get_u64(
                    w2, (uint8_t)DNAC_CFG_GAS_PRICE_RAW_PER_UNIT, 1ULL,
                    UINT64_MAX, &gp) != 0 ||
                gp != cfg->gas_price_raw_per_unit ||
                nodus_chain_config_get_u64(
                    w2, (uint8_t)DNAC_CFG_TOKEN_CREATE_FEE_RAW, 1ULL,
                    0ULL, &tf) != 0 ||
                tf != cfg->token_create_fee_raw) {
                QGP_LOG_ERROR(LOG_TAG, "%s", "the committed fee parameters "
                              "do not read back as the config — ABORT");
                return -1;
            }
        }
    }

    /* ── THE TREASURY POOLS (final pre-testnet wipe, W-A) ─────────────
     * Decision 2026-09-28-treasury-pools-and-exact-self-stake.md: the
     * nine pools are keyless and locked, seeded HERE from the document
     * and nowhere else. Before the ledger genesis runs, so the SYSTEM
     * payload root the manifest commits (nodus_witness_system_payload_
     * root_v2, "NDS.SYSPAYL.v3") sees them, and before the supply
     * post-condition, whose equation counts them.
     *
     * The same three-step discipline as the econ band above: the table
     * is ASSERTED empty first (a future create_chain_db that seeded a
     * pool row must fail loudly, never be overwritten), exactly
     * NODUS_V2_GEN_TREASURY_POOLS rows are written in pool_id ASC (the
     * array order gen_plan_build proved), and the table must then hold
     * EXACTLY those rows and read back as the config. */
    {
        sqlite3_int64 n = -1;
        if (gen_count(w2->db, "SELECT COUNT(*) FROM v2_treasury", &n) != 0)
            return -1;
        if (n != 0) {
            QGP_LOG_ERROR(LOG_TAG, "v2_treasury holds %lld rows before a "
                          "pure-V2 genesis — refusing", (long long)n);
            return -1;
        }

        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(w2->db,
                "INSERT INTO v2_treasury (pool_id, balance) VALUES (?1, ?2)",
                -1, &st, NULL) != SQLITE_OK) {
            QGP_LOG_ERROR(LOG_TAG, "%s",
                          "treasury insert could not be prepared");
            return -1;
        }
        for (size_t i = 0; i < NODUS_V2_GEN_TREASURY_POOLS; i++) {
            sqlite3_reset(st);
            sqlite3_clear_bindings(st);
            sqlite3_bind_int64(st, 1, (sqlite3_int64)cfg->treasury[i].pool_id);
            sqlite3_bind_int64(st, 2, (sqlite3_int64)cfg->treasury[i].balance);
            if (sqlite3_step(st) != SQLITE_DONE) {
                QGP_LOG_ERROR(LOG_TAG, "treasury pool %u could not be "
                              "seeded: %s",
                              (unsigned)cfg->treasury[i].pool_id,
                              sqlite3_errmsg(w2->db));
                sqlite3_finalize(st);
                return -1;
            }
        }
        sqlite3_finalize(st);

        /* POST-CONDITION: exactly the pool set (Fable F4's exact-count
         * discipline, applied to the new table). */
        n = -1;
        if (gen_count(w2->db, "SELECT COUNT(*) FROM v2_treasury", &n) != 0)
            return -1;
        if (n != (sqlite3_int64)NODUS_V2_GEN_TREASURY_POOLS) {
            QGP_LOG_ERROR(LOG_TAG, "v2_treasury holds %lld rows after "
                          "seeding %u pools — refusing", (long long)n,
                          (unsigned)NODUS_V2_GEN_TREASURY_POOLS);
            return -1;
        }
        /* READ-BACK through the consensus loader's own total: the value
         * the supply equation will use must be the config's. */
        uint64_t total = 0;
        if (nodus_witness_treasury_total(w2, &total) != 0 ||
            total != plan->treasury_total) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "the seeded treasury does not read "
                          "back as the config — ABORT");
            return -1;
        }
    }

    /* delegations is EMPTY at a pure-V2 genesis, and that emptiness is
     * ASSERTED rather than produced by a DELETE — a future
     * create_chain_db that seeded a row must fail loudly here, not be
     * silently erased.
     *
     *   delegations           nothing has delegated yet.
     *
     * chain_config_history is NO LONGER on this list — Block 2C commits
     * the economic parameters into it above, with its own exact-row
     * post-condition.
     *
     * tokenomics-v3 P2: two tables join the list: `v2_reward_accrual`
     * (nothing has been earned before the first boundary) and
     * `v2_balance_copy` (the engine genesis writes copy(0) itself,
     * nodus_witness_v2_apply.c, AFTER this seeder — a row here would
     * collide with it).
     *
     * Root-layout round (K2, 2026-09-25): `epoch_state` is OFF this list
     * because the table no longer exists — the schema stopped creating
     * it (nodus_witness.c), so a COUNT over it would fail the prepare
     * and abort every derivation.
     *
     * HF-6 sub-slice 3a: `v2_validator_roles` joins the list — its only
     * writer is the HF-6 activation edge (3b), never a genesis; a row
     * here would be a validator role no committed rule produced.
     *
     * HF-7 P1b: `v2_replay` joins the list — its only writer is the
     * applied item of a block at or after the HF-7 activation height
     * (P1c), never a genesis; a row here would be a replay entry no
     * applied envelope produced. */
    {
        static const char *const must_be_empty[] = {
            "delegations", "v2_reward_accrual", "v2_balance_copy",
            "v2_validator_roles", "v2_replay",
            /* HF-9 WP2 (plan §5.1): the keyed-trie node store, the leg
             * roots and the dirty keys are written only by the trie
             * build / flush (a generation >= 6 genesis builds them
             * after this list); v2_trie_state holds its one row (0) and
             * v2_trie_shadow_state none, so neither is listed */
            "v2_trie_nodes", "v2_trie_roots", "v2_trie_dirty"
        };
        /* Version 7 asserted its (longer) list at the top, before it wrote
         * the staking rows this list names; the loop condition is false. */
        for (size_t i = 0; !v7 && i < sizeof(must_be_empty) /
                                      sizeof(must_be_empty[0]); i++) {
            char sql[96];
            sqlite3_int64 n = -1;
            snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM %s",
                     must_be_empty[i]);
            if (gen_count(w2->db, sql, &n) != 0) return -1;
            if (n != 0) {
                QGP_LOG_ERROR(LOG_TAG, "%s holds %lld rows before a pure-V2 "
                              "genesis — refusing", must_be_empty[i],
                              (long long)n);
                return -1;
            }
        }
    }

    /* General multisig (config_version 5, decision ONAY 2): the genesis
     * outputs, BEFORE the genesis root is taken (the caller runs
     * nodus_witness_v2_genesis_cmt after this seeder), through the ONE
     * writer a joiner's bundle adopt also calls — so the committed
     * utxo_set, and therefore app_hash, is the same on both paths. The
     * identity uses source_commit, which exists already (document →
     * source_commit → outputs → app_hash → chain_id). */
    if (nodus_witness_v2_gen_seed_outputs(w2, cfg, source_commit) != 0)
        return -1;
    return 0;
}

/* ── General multisig: the genesis outputs (decision ONAY 2) ──────────── */

/** "NDS.GENOUT.v1" (13 chars) + 3 zero bytes — collision-scanned against
 *  the tree's "NDS.*" tags at introduction (no other tag spells it). */
static const uint8_t GEN_TAG_GENOUT[16] = {
    'N','D','S','.','G','E','N','O','U','T','.','v','1', 0, 0, 0
};

int nodus_witness_v2_gen_output_nullifier(
        const uint8_t source_commit[NODUS_V2_GEN_SRCCOMMIT_LEN],
        uint32_t index, uint8_t out[64]) {
    if (!source_commit || !out) return -1;
    uint8_t pre[16 + NODUS_V2_GEN_SRCCOMMIT_LEN + 4];
    size_t off = 0;
    memcpy(pre + off, GEN_TAG_GENOUT, 16);                    off += 16;
    memcpy(pre + off, source_commit, NODUS_V2_GEN_SRCCOMMIT_LEN);
    off += NODUS_V2_GEN_SRCCOMMIT_LEN;
    put_be32(pre + off, index);                               off += 4;
    if (off != sizeof(pre)) return -1;        /* 84-byte preimage proof */
    return qgp_sha3_512(pre, off, out) == 0 ? 0 : -1;
}

int nodus_witness_v2_gen_seed_outputs(
        nodus_witness_t *w, const nodus_v2_gen_config_t *cfg,
        const uint8_t source_commit[NODUS_V2_GEN_SRCCOMMIT_LEN]) {
    if (!w || !w->db || !cfg || !source_commit) return -1;
    if (cfg->n_genesis_outputs > NODUS_V2_GEN_MAX_GENOUTS) return -1;

    /* The genesis coins are the FIRST rows of utxo_set: anything already
     * there is a broken derivation (or a replanted table), never merged. */
    sqlite3_int64 n0 = -1;
    if (gen_count(w->db, "SELECT COUNT(*) FROM utxo_set", &n0) != 0)
        return -1;
    if (n0 != 0) {
        QGP_LOG_ERROR(LOG_TAG, "utxo_set holds %lld rows before the genesis "
                      "outputs are seeded — refusing", (long long)n0);
        return -1;
    }

    uint64_t want_sum = 0;
    for (uint32_t i = 0; i < cfg->n_genesis_outputs; i++) {
        const nodus_v2_gen_output_t *o = &cfg->genesis_outputs[i];
        if (o->amount < 1 || o->amount > (uint64_t)INT64_MAX ||
            add_u64(want_sum, o->amount, &want_sum) != 0)
            return -1;
        /* Same two lock rules gen_plan_build enforces on the document. */
        if (o->unlock_block > (uint64_t)INT64_MAX ||
            (o->unlock_block != 0 &&
             cfg->config_version < NODUS_V2_GEN_CONFIG_VERSION_V6))
            return -1;
        uint8_t nul[64];
        char owner_hex[QGP_FP_HEX_BUFFER];
        if (nodus_witness_v2_gen_output_nullifier(source_commit, i,
                                                  nul) != 0)
            return -1;
        qgp_fp_raw_to_hex(o->owner, owner_hex);
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(w->db,
                "INSERT INTO utxo_set (nullifier, owner, amount, token_id, "
                "tx_hash, output_index, block_height, created_at, "
                "unlock_block, domain_id) VALUES "
                "(?1, ?2, ?3, zeroblob(64), ?1, 0, 0, 0, ?5, ?4)",
                -1, &st, NULL) != SQLITE_OK) {
            QGP_LOG_ERROR(LOG_TAG, "genesis output insert prepare failed: %s",
                          sqlite3_errmsg(w->db));
            return -1;
        }
        sqlite3_bind_blob(st, 1, nul, 64, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 2, owner_hex, 128, SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 3, (sqlite3_int64)o->amount);
        sqlite3_bind_int64(st, 4, (sqlite3_int64)DNA_DOMAIN_CORE);
        sqlite3_bind_int64(st, 5, (sqlite3_int64)o->unlock_block);
        int rc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (rc != SQLITE_DONE || sqlite3_changes(w->db) != 1) {
            QGP_LOG_ERROR(LOG_TAG, "genesis output %u could not be written "
                          "(rc=%d): %s", (unsigned)i, rc,
                          sqlite3_errmsg(w->db));
            return -1;
        }
    }

    /* The EXACT post-condition (the "no UTXO at genesis" invariant,
     * restated): exactly the document's outputs, summing to exactly the
     * document's total. */
    sqlite3_int64 n1 = -1, s1 = -1;
    if (gen_count(w->db, "SELECT COUNT(*) FROM utxo_set", &n1) != 0 ||
        gen_count(w->db, "SELECT COALESCE(SUM(amount),0) FROM utxo_set",
                  &s1) != 0)
        return -1;
    if (n1 != (sqlite3_int64)cfg->n_genesis_outputs || s1 < 0 ||
        (uint64_t)s1 != want_sum) {
        QGP_LOG_ERROR(LOG_TAG, "utxo_set holds %lld rows / %lld raw after "
                      "seeding; the document has %u outputs / %llu raw",
                      (long long)n1, (long long)s1,
                      (unsigned)cfg->n_genesis_outputs,
                      (unsigned long long)want_sum);
        return -1;
    }
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════
 * VERSION 3 — THE COMETBFT GENESIS DOCUMENT (D-18 rev 4, W2 / R3-C1b)
 *
 * The byte table, the two hash preimages and the reason they zero
 * different fields: the header. What is worth stating HERE is the one
 * structural property a reviewer should not have to take on trust:
 *
 *   THE BODY IS PRODUCED BY THE ONE BODY ENCODER. This layer calls
 *   `gen_encode_planned` — over the same plan the rules were checked
 *   against — and APPENDS the version-3 tail to what it returns, so the
 *   body cannot drift from the fields gen_plan_build validated.
 *
 * ── WHAT A PRODUCTION BINARY REACHES ──────────────────────────────────
 * The ceremony (nodus-server.c run_derive_v2_genesis) parses the config
 * file (nodus_v2_gen_config.c, which calls `_v3_defaults` and
 * `_v3_fill_comet_rows`) and derives with
 * `nodus_witness_v2_gen_derive_v3`; a running node reads its identity
 * through `nodus_witness_v2_gen_stored_chain_id` (the post-open gate,
 * nodus_witness.c) and its document through `_stored_doc`
 * (nodus_witness_cmt_node.c). The version-2 derivation that used to sit
 * above this banner — nodus_witness_v2_gen_derive, closed by R3 W3
 * (D-17 rev 10 (9)) — is DELETED by tokenomics-v3 P4 (OBLIGATION
 * atlas-dec-71525f3b); its steps live on in `_derive_v3` below.
 * ════════════════════════════════════════════════════════════════════ */

/* Compile-time agreement with the port's own types. Deliberately at the
 * END of this file: the assertion block at the top is line-cited, and a
 * new line there would move every citation into this module. */
_Static_assert(DNAC_PUBKEY_SIZE == CMT_PB_PUBKEY_LEN,
               "the container carries the RAW ML-DSA-87 key the port's "
               "PublicKey message carries");
_Static_assert(NODUS_V2_GEN_CHAIN_ID_LEN == CMT_PB_ADDRESS_MAX,
               "a Comet row's address is the port's 32-byte address");
_Static_assert(NODUS_V2_GEN_CHAIN_ID_LEN == CMT_PB_CHAINID_MAX,
               "the derived chain id must fit the port's chain-id field");
_Static_assert(NODUS_V2_GEN_APP_HASH_LEN == CMT_PB_HASH_MAX,
               "app_hash is the ledger's 64-byte global root and must fit "
               "the port's hash field");
_Static_assert(NODUS_V2_GEN_CMT_NAME_MAX == CMT_GENESIS_NAME_MAX,
               "name storage must match the port's genesis validator");
_Static_assert(NODUS_V2_GEN_CMT_NAME_LEN_MAX < NODUS_V2_GEN_CMT_NAME_MAX,
               "the longest carried name must leave room for the NUL");
_Static_assert(NODUS_V2_GEN_SRCCOMMIT_LEN == 64,
               "the version-3 source_commit is a bare SHA3-512 digest too");

/* Tokenomics v2 (atlas-dec-93ff0761d40f5bc16fbae607ab54f458, APPROVED):
 * a 200 000 000 NODUS reserve of the fixed 1 000 000 000 supply, paying
 * pool >> 16 at every epoch boundary, settled every 24 epochs. These are
 * the values `_v3_defaults` writes; they are COMMITTED GENESIS DATA, not
 * compiled policy — the chain obeys the number in its own document.
 * tokenomics-v3 P2: the divisor has ONE legal value
 * (NODUS_V2_GEN_REWARD_DIVISOR_LOG2, nodus_witness_v2_gen.h — refused
 * otherwise by nodus_witness_v2_gen_v3_validate); the interval default
 * is the header's, so the reader of a document-less chain
 * (nodus_witness_v2_payout_interval) and this default cannot drift. */
#define GEN_V3_REWARD_POOL_INITIAL     (200000000ULL * 100000000ULL)
#define GEN_V3_REWARD_DIVISOR_LOG2     \
        ((uint64_t)NODUS_V2_GEN_REWARD_DIVISOR_LOG2)
#define GEN_V3_PAYOUT_INTERVAL_EPOCHS  \
        ((uint64_t)NODUS_V2_GEN_PAYOUT_INTERVAL_EPOCHS_DEFAULT)

/* W-C (final pre-testnet wipe) — the genesis values of the two governed
 * fee parameters, written by `_v3_defaults` and committed as height-0
 * chain_config_history rows:
 *   gas price 121 raw/unit — decision 2026-09-25-gas-price.md, "Son wipe
 *     paketi" (operator 2026-09-28: "Gas ve kurallar 121 good");
 *   token-creation fee 10^11 raw = 1 000 NODUS — decision
 *     2026-09-28-token-create-fee-governance.md, operator "Tamam yap".
 * Like the tokenomics numbers above they are COMMITTED GENESIS DATA: a
 * config may name other values inside the governance range. */
#define GEN_V3_GAS_PRICE_RAW_PER_UNIT  121ULL
#define GEN_V3_TOKEN_CREATE_FEE_RAW    (1000ULL * 100000000ULL)
_Static_assert(GEN_V3_GAS_PRICE_RAW_PER_UNIT <= DNAC_CFG_MAX_GAS_PRICE,
               "the default genesis gas price is outside the governed "
               "range");
_Static_assert(GEN_V3_TOKEN_CREATE_FEE_RAW >= DNAC_CFG_MIN_TOKEN_CREATE_FEE &&
                   GEN_V3_TOKEN_CREATE_FEE_RAW <= DNAC_CFG_MAX_TOKEN_CREATE_FEE,
               "the default genesis token-creation fee is outside the "
               "governed range");

/* ── big-endian readers (the decoder's half of put_be*) ──────────────── */

static uint16_t get_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}
static uint32_t get_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}
static uint64_t get_be64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | (uint64_t)p[i];
    return v;
}

/* A bounded cursor. Every read goes through v3_take, so a truncated
 * document can never be read as a short one: the first read past the end
 * latches `err` and every later read returns NULL. */
typedef struct {
    const uint8_t *p;
    size_t         len;
    size_t         off;
    int            err;
} v3rd_t;

static const uint8_t *v3_take(v3rd_t *r, size_t n) {
    if (r->err) return NULL;
    if (n > r->len - r->off) { r->err = 1; return NULL; }
    const uint8_t *q = r->p + r->off;
    r->off += n;
    return q;
}
static uint16_t v3_u16(v3rd_t *r) {
    const uint8_t *q = v3_take(r, 2);
    return q ? get_be16(q) : 0;
}
static uint32_t v3_u32(v3rd_t *r) {
    const uint8_t *q = v3_take(r, 4);
    return q ? get_be32(q) : 0;
}
static uint64_t v3_u64(v3rd_t *r) {
    const uint8_t *q = v3_take(r, 8);
    return q ? get_be64(q) : 0;
}

/* ── the appended tail ───────────────────────────────────────────────── */

/* WRITABILITY, not validity. A field whose VALUE is wrong (a consensus
 * protocol this build does not implement, a zero genesis time, a Comet
 * row that disagrees with its stake entry) still has an encoding, and a
 * test that proves such a field reaches the chain id must be able to
 * produce it. Those are `nodus_witness_v2_gen_v3_validate`'s, and the
 * derivation runs that. What this refuses is a config whose bytes cannot
 * be written at all, or could be written two ways. */
static int gen_v3_shape_ok(const nodus_v2_gen_config_t *cfg) {
    if (!cfg) return -1;
    if (!gen_version_ok(cfg->config_version)) {
        QGP_LOG_ERROR(LOG_TAG, "config_version %u is not the version-5/6/7 "
                      "document's", (unsigned)cfg->config_version);
        return -1;
    }
    /* The version-7 lists are read below by count: a count above the
     * array capacity is not WRITABLE (it would read past the array). */
    if (cfg->pin_count > NODUS_V2_GEN_MAX_PINS ||
        cfg->param_row_count > NODUS_V2_GEN_MAX_PARAM_ROWS) {
        QGP_LOG_ERROR(LOG_TAG, "pin_count %u / param_row_count %u exceeds "
                      "the array bounds %u / %u", (unsigned)cfg->pin_count,
                      (unsigned)cfg->param_row_count,
                      (unsigned)NODUS_V2_GEN_MAX_PINS,
                      (unsigned)NODUS_V2_GEN_MAX_PARAM_ROWS);
        return -1;
    }
    if (cfg->n_genesis_outputs > NODUS_V2_GEN_MAX_GENOUTS) {
        QGP_LOG_ERROR(LOG_TAG, "%u genesis outputs exceeds the array bound "
                      "%u", (unsigned)cfg->n_genesis_outputs,
                      (unsigned)NODUS_V2_GEN_MAX_GENOUTS);
        return -1;
    }
    if (cfg->n_comet_validators > NODUS_V2_GEN_MAX_VALIDATORS) {
        QGP_LOG_ERROR(LOG_TAG, "%u comet validator rows exceeds the array "
                      "bound %u", (unsigned)cfg->n_comet_validators,
                      (unsigned)NODUS_V2_GEN_MAX_VALIDATORS);
        return -1;
    }
    for (uint16_t i = 0; i < cfg->n_comet_validators; i++) {
        const nodus_v2_gen_cmt_validator_t *r = &cfg->comet_validators[i];
        if (r->name_len > NODUS_V2_GEN_CMT_NAME_LEN_MAX) {
            QGP_LOG_ERROR(LOG_TAG, "comet row %u name_len %u > %u",
                          (unsigned)i, (unsigned)r->name_len,
                          (unsigned)NODUS_V2_GEN_CMT_NAME_LEN_MAX);
            return -1;
        }
    }
    const cmt_validator_params_t *vp = &cfg->consensus_params.validator;
    if (vp->pub_key_types_len > CMT_PARAMS_MAX_PUBKEY_TYPES) {
        QGP_LOG_ERROR(LOG_TAG, "%zu public key types exceeds the bound %u",
                      vp->pub_key_types_len,
                      (unsigned)CMT_PARAMS_MAX_PUBKEY_TYPES);
        return -1;
    }
    for (size_t i = 0; i < vp->pub_key_types_len; i++) {
        size_t l = strnlen(vp->pub_key_types[i],
                           CMT_PARAMS_PUBKEY_TYPE_MAX);
        if (l >= CMT_PARAMS_PUBKEY_TYPE_MAX) {
            QGP_LOG_ERROR(LOG_TAG, "public key type %zu is not "
                          "NUL-terminated within its storage", i);
            return -1;
        }
    }
    return 0;
}

/* The exact length of the appended tail, computed from the same fields
 * the writer walks — one formula, used by both, so the buffer cannot be
 * one byte short of what is written. */
static int gen_v3_tail_len(const nodus_v2_gen_config_t *cfg, size_t *out) {
    if (!cfg || !out) return -1;
    size_t n = 4 + 8 + 8;                    /* protocol, time, height   */
    n += 8 + 8;                              /* block params             */
    n += 8 + 8 + 8;                          /* evidence params          */
    n += 2;                                  /* key type count           */
    const cmt_validator_params_t *vp = &cfg->consensus_params.validator;
    for (size_t i = 0; i < vp->pub_key_types_len; i++)
        n += 2 + strnlen(vp->pub_key_types[i],
                         CMT_PARAMS_PUBKEY_TYPE_MAX - 1);
    n += 8;                                  /* version.app              */
    n += 8;                                  /* abci enable height       */
    n += 2;                                  /* comet validator count    */
    for (uint16_t i = 0; i < cfg->n_comet_validators; i++)
        n += NODUS_V2_GEN_CHAIN_ID_LEN + DNAC_PUBKEY_SIZE + 8 + 1 +
             (size_t)cfg->comet_validators[i].name_len;
    n += NODUS_V2_GEN_APP_HASH_LEN;
    n += NODUS_V2_GEN_CHAIN_ID_LEN;
    n += 8 + 8 + 8;                          /* the tokenomics fields    */
    n += (size_t)NODUS_V2_GEN_TREASURY_POOLS * (4 + 8); /* W-A treasury  */
    n += 8 + 8;                              /* W-C gas price, TC fee    */
    n += 4 + (size_t)cfg->n_genesis_outputs *
             gen_genout_enc_len(cfg->config_version);  /* v5/v6/v7 outputs */
    if (cfg->config_version == NODUS_V2_GEN_CONFIG_VERSION_V7)
        n += gen_v7_ext_len(cfg);            /* V7-4 .. V7-8             */
    *out = n;
    return 0;
}

/*
 * The whole version-3 encoding over an already-built plan.
 *
 * `zero_chain_id` / `zero_app_hash` write 32 / 64 ZERO bytes in place of
 * the field instead of its value — that IS the hash preimage rule, and
 * expressing it as a flag on the one encoder is what makes "the chain id
 * is the hash of the document with its own id blanked" impossible to get
 * wrong in one place and right in another. The buffer is calloc'd, so a
 * zeroed field is simply not written.
 */
static int gen_v3_encode_planned(const nodus_v2_gen_config_t *cfg,
                                 const gen_plan_t *plan,
                                 int zero_chain_id, int zero_app_hash,
                                 uint8_t **out, size_t *out_len) {
    if (!cfg || !plan || !out || !out_len) return -1;
    if (gen_v3_shape_ok(cfg) != 0) return -1;

    /* THE BODY is gen_encode_planned's output. It writes
     * cfg->config_version, which reads 5, 6 or 7 here (gen_v3_shape_ok
     * above refuses any other) — D-18 rev 4's version-2 body differed
     * only in that field (the version-2 encoder itself is deleted, P4). */
    uint8_t *body = NULL;
    size_t   body_len = 0;
    if (gen_encode_planned(cfg, plan, &body, &body_len) != 0) return -1;

    size_t tail_len = 0;
    if (gen_v3_tail_len(cfg, &tail_len) != 0) { free(body); return -1; }

    uint8_t *buf = calloc(1, body_len + tail_len);
    if (!buf) { free(body); return -1; }
    memcpy(buf, body, body_len);
    free(body);

    uint8_t *p = buf + body_len;

    put_be32(p, cfg->consensus_protocol);                        p += 4;
    put_be64(p, cfg->genesis_time_ms);                           p += 8;
    put_be64(p, cfg->initial_height);                            p += 8;

    /* Four of the five parameters below ARE `int64` on the reference's
     * wire (proto/tendermint/types/params.proto:25, :28, :39, :52). The
     * fifth is NOT, and the distinction is worth the line: MaxAgeDuration
     * is a `google.protobuf.Duration` carrying
     * `(gogoproto.stdduration) = true` (params.proto:46-47), so the WIRE
     * form is a {seconds, nanos} message while the GO value gogoproto
     * generates is a `time.Duration`, i.e. an int64 count of
     * NANOSECONDS. What this container writes is that Go value — the
     * same int64 `cmt_evidence_params_t.max_age_duration_ns` holds
     * (shared/dnac/cmt_params.h:116-126) — never the proto encoding.
     * All five are written as 8-byte two's complement, so MaxGas -1 and
     * the 48-hour duration round-trip exactly. */
    const cmt_consensus_params_t *cp = &cfg->consensus_params;
    put_be64(p, (uint64_t)cp->block.max_bytes);                  p += 8;
    put_be64(p, (uint64_t)cp->block.max_gas);                    p += 8;
    put_be64(p, (uint64_t)cp->evidence.max_age_num_blocks);      p += 8;
    put_be64(p, (uint64_t)cp->evidence.max_age_duration_ns);     p += 8;
    put_be64(p, (uint64_t)cp->evidence.max_bytes);               p += 8;

    put_be16(p, (uint16_t)cp->validator.pub_key_types_len);      p += 2;
    for (size_t i = 0; i < cp->validator.pub_key_types_len; i++) {
        size_t l = strnlen(cp->validator.pub_key_types[i],
                           CMT_PARAMS_PUBKEY_TYPE_MAX - 1);
        put_be16(p, (uint16_t)l);                                p += 2;
        memcpy(p, cp->validator.pub_key_types[i], l);            p += l;
    }

    put_be64(p, cp->version.app);                                p += 8;
    put_be64(p, (uint64_t)cp->abci.vote_extensions_enable_height); p += 8;

    put_be16(p, cfg->n_comet_validators);                        p += 2;
    for (uint16_t i = 0; i < cfg->n_comet_validators; i++) {
        const nodus_v2_gen_cmt_validator_t *r = &cfg->comet_validators[i];
        memcpy(p, r->address, NODUS_V2_GEN_CHAIN_ID_LEN);
        p += NODUS_V2_GEN_CHAIN_ID_LEN;
        memcpy(p, r->pub_key, DNAC_PUBKEY_SIZE);
        p += DNAC_PUBKEY_SIZE;
        put_be64(p, (uint64_t)r->power);                         p += 8;
        *p++ = r->name_len;
        memcpy(p, r->name, r->name_len);
        p += r->name_len;
    }

    if (!zero_app_hash)
        memcpy(p, cfg->app_hash, NODUS_V2_GEN_APP_HASH_LEN);
    p += NODUS_V2_GEN_APP_HASH_LEN;
    if (!zero_chain_id)
        memcpy(p, cfg->chain_id, NODUS_V2_GEN_CHAIN_ID_LEN);
    p += NODUS_V2_GEN_CHAIN_ID_LEN;

    put_be64(p, cfg->reward_pool_initial);                       p += 8;
    put_be64(p, cfg->reward_divisor_log2);                       p += 8;
    put_be64(p, cfg->payout_interval_epochs);                    p += 8;

    /* W-A (config_version 4): the nine treasury pools, index order —
     * which gen_plan_build (run by every caller of this function) has
     * proved to be pool_id 1..9 ascending. No count field: the pool set
     * is fixed (header layout table). */
    for (size_t i = 0; i < NODUS_V2_GEN_TREASURY_POOLS; i++) {
        put_be32(p, cfg->treasury[i].pool_id);                   p += 4;
        put_be64(p, cfg->treasury[i].balance);                   p += 8;
    }

    /* W-C (config_version 4): the governed fee parameters' genesis
     * values, last — header layout table. */
    put_be64(p, cfg->gas_price_raw_per_unit);                    p += 8;
    put_be64(p, cfg->token_create_fee_raw);                      p += 8;

    /* General multisig (config_version 5, decision ONAY 2): the genesis
     * outputs, count then DOCUMENT order — never sorted: the position is
     * each coin's index in its identity. gen_plan_build proved every
     * entry (owner not all-zero, 1 <= amount <= INT64_MAX). */
    put_be32(p, cfg->n_genesis_outputs);                         p += 4;
    for (uint32_t i = 0; i < cfg->n_genesis_outputs; i++) {
        memcpy(p, cfg->genesis_outputs[i].owner, 64);            p += 64;
        put_be64(p, cfg->genesis_outputs[i].amount);             p += 8;
        /* HF-10 (config_version 6 and 7): the vesting lock, appended at
         * the end of the entry. Under version 5 nothing is written, so a
         * version-5 document keeps its exact bytes. */
        if (cfg->config_version >= NODUS_V2_GEN_CONFIG_VERSION_V6) {
            put_be64(p, cfg->genesis_outputs[i].unlock_block);   p += 8;
        }
    }

    /* Mainnet genesis (config_version 7, plan D1): V7-4 .. V7-8, after the
     * last genesis output — birth generation, the pins and the parameter
     * rows, each list in the order the caller holds it (gen_plan_build
     * has proved ascending, so there is nothing for the encoder to
     * sort). Versions 5 and 6 write nothing here. */
    if (cfg->config_version == NODUS_V2_GEN_CONFIG_VERSION_V7) {
        put_be32(p, cfg->birth_generation);                      p += 4;
        *p++ = cfg->pin_count;
        for (uint8_t i = 0; i < cfg->pin_count; i++) {
            const nodus_v2_gen_pin_t *pn = &cfg->pins[i];
            put_be32(p, pn->domain_id);                          p += 4;
            *p++ = pn->runtime_kind;
            put_be32(p, pn->runtime_abi);                        p += 4;
            put_be32(p, pn->ruleset_version);                    p += 4;
            memcpy(p, pn->ruleset_hash, DNA_DOM_HASH_LEN);
            p += DNA_DOM_HASH_LEN;
        }
        put_be16(p, cfg->param_row_count);                       p += 2;
        for (uint16_t i = 0; i < cfg->param_row_count; i++) {
            *p++ = cfg->param_rows[i].param_id;
            put_be64(p, cfg->param_rows[i].value);               p += 8;
        }
    }

    if ((size_t)(p - buf) != body_len + tail_len) {  /* the invariant */
        free(buf);
        return -1;
    }
    *out = buf;
    *out_len = body_len + tail_len;
    return 0;
}

/* One entry for all three preimages: the document, the chain-id preimage
 * and the source-commit preimage differ ONLY by the two flags. */
static int gen_v3_encode_flags(const nodus_v2_gen_config_t *cfg,
                               int zero_chain_id, int zero_app_hash,
                               uint8_t **out, size_t *out_len) {
    if (!out || !out_len) return -1;
    *out = NULL;
    *out_len = 0;
    if (!cfg || !gen_version_ok(cfg->config_version))
        return -1;
    gen_plan_t plan;
    if (gen_plan_build(cfg, &plan) != 0) return -1;
    int rc = gen_v3_encode_planned(cfg, &plan, zero_chain_id, zero_app_hash,
                                   out, out_len);
    gen_plan_free(&plan);
    return rc;
}

int nodus_witness_v2_gen_v3_encode(const nodus_v2_gen_config_t *cfg,
                                   uint8_t **out, size_t *out_len) {
    return gen_v3_encode_flags(cfg, 0, 0, out, out_len);
}

int nodus_witness_v2_gen_chain_id(const nodus_v2_gen_config_t *cfg,
                                  uint8_t out32[NODUS_V2_GEN_CHAIN_ID_LEN]) {
    if (!out32 || !cfg) return -1;
    /* THE ONE VERSION BRANCH of the chain-id rule (plan D1, operator
     * 2026-12-11 "1 a+ kapatma"). Versions 5 and 6: the preimage keeps
     * app_hash ("ORDER IS THE SPEC" — the testnet's chain ids). Version 7:
     * app_hash is blanked as well, so the id is known BEFORE the ledger
     * genesis (the genesis state holds validator ids derived from it) and
     * equals source_commit[0..31]. Every recomputation — the stored
     * reader's check 4, the producer, the read-back and the joiner's pin
     * precheck — goes through this function. */
    const int zero_app_hash =
        (cfg->config_version == NODUS_V2_GEN_CONFIG_VERSION_V7) ? 1 : 0;
    uint8_t *buf = NULL;
    size_t   len = 0;
    if (gen_v3_encode_flags(cfg, /*zero_chain_id=*/1, zero_app_hash,
                            &buf, &len) != 0)
        return -1;
    uint8_t full[64];
    int rc = qgp_sha3_512(buf, len, full);
    free(buf);
    if (rc != 0) return -1;
    memcpy(out32, full, NODUS_V2_GEN_CHAIN_ID_LEN);
    return 0;
}

int nodus_witness_v2_gen_v3_source_commit(
        const nodus_v2_gen_config_t *cfg,
        uint8_t out[NODUS_V2_GEN_SRCCOMMIT_LEN]) {
    if (!out) return -1;
    uint8_t *buf = NULL;
    size_t   len = 0;
    if (gen_v3_encode_flags(cfg, /*zero_chain_id=*/1, /*zero_app_hash=*/1,
                            &buf, &len) != 0)
        return -1;
    int rc = qgp_sha3_512(buf, len, out);
    free(buf);
    return rc == 0 ? 0 : -1;
}

/* ── the strict decoder ──────────────────────────────────────────────── */

/*
 * STRICTER THAN THE ENCODER, deliberately. The encoder writes what is
 * writable; this reads what is a DOCUMENT. Everything the encoder can
 * emit but a genesis document may not contain — a consensus protocol
 * that is not cometbft, a zero genesis time, an empty key-type list — is
 * refused HERE, so a document that decodes is one whose fields a caller
 * may act on. The asymmetry is the point and is stated in the header.
 */
int nodus_witness_v2_gen_v3_decode(const uint8_t *buf, size_t len,
                                   nodus_v2_gen_config_t *cfg_out,
                                   nodus_v2_gen_alloc_t **allocs_out) {
    if (!buf || !cfg_out || !allocs_out) return -1;
    *allocs_out = NULL;
    memset(cfg_out, 0, sizeof(*cfg_out));

    v3rd_t r = { buf, len, 0, 0 };

    /* the 16-byte zero-padded domain tag */
    {
        const uint8_t *t = v3_take(&r, NODUS_V2_GEN_CFG_TAG_LEN);
        uint8_t want[NODUS_V2_GEN_CFG_TAG_LEN];
        memset(want, 0, sizeof(want));
        memcpy(want, NODUS_V2_GEN_CFG_TAG, sizeof(NODUS_V2_GEN_CFG_TAG) - 1);
        if (!t || memcmp(t, want, NODUS_V2_GEN_CFG_TAG_LEN) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "genesis document: wrong domain tag");
            return -1;
        }
    }

    cfg_out->config_version = v3_u32(&r);
    if (r.err) return -1;
    if (!gen_version_ok(cfg_out->config_version)) {
        QGP_LOG_ERROR(LOG_TAG, "genesis document: config_version %u is not "
                      "5, 6 or 7 — a version-4 (or older) encoding is not "
                      "a prefix of this document",
                      (unsigned)cfg_out->config_version);
        return -1;
    }

    cfg_out->total_supply_raw      = v3_u64(&r);
    cfg_out->epoch_length          = v3_u64(&r);
    cfg_out->blocks_per_year       = v3_u64(&r);
    cfg_out->decimal_unit          = v3_u64(&r);
    cfg_out->inflation_start_block = v3_u64(&r);
    cfg_out->claim_start_height    = v3_u64(&r);
    cfg_out->claim_end_height      = v3_u64(&r);
    cfg_out->n_validators          = v3_u16(&r);
    if (r.err) return -1;
    if (cfg_out->n_validators == 0 ||
        cfg_out->n_validators > NODUS_V2_GEN_MAX_VALIDATORS) {
        QGP_LOG_ERROR(LOG_TAG, "genesis document: validator count %u out of "
                      "[1, %u]", (unsigned)cfg_out->n_validators,
                      (unsigned)NODUS_V2_GEN_MAX_VALIDATORS);
        return -1;
    }
    for (uint16_t i = 0; i < cfg_out->n_validators; i++) {
        nodus_v2_gen_validator_t *v = &cfg_out->validators[i];
        const uint8_t *pk  = v3_take(&r, DNAC_PUBKEY_SIZE);
        const uint8_t *upk = v3_take(&r, DNAC_PUBKEY_SIZE);
        const uint8_t *fp  = v3_take(&r, DNAC_FINGERPRINT_SIZE);
        uint64_t stake = v3_u64(&r);
        uint16_t comm  = v3_u16(&r);
        /* V7-2: the owner closes each version-7 entry. */
        const uint8_t *own =
            (cfg_out->config_version == NODUS_V2_GEN_CONFIG_VERSION_V7)
                ? v3_take(&r, GEN_V7_OWNER_LEN) : NULL;
        if (r.err) return -1;
        memcpy(v->pubkey, pk, DNAC_PUBKEY_SIZE);
        memcpy(v->unstake_destination_pubkey, upk, DNAC_PUBKEY_SIZE);
        memcpy(v->unstake_destination_fp, fp, DNAC_FINGERPRINT_SIZE);
        v->self_stake     = stake;
        v->commission_bps = comm;
        if (own) memcpy(v->owner, own, GEN_V7_OWNER_LEN);
    }

    cfg_out->n_allocs = v3_u32(&r);
    if (r.err) return -1;
    if (cfg_out->n_allocs < 1 || cfg_out->n_allocs > NODUS_V2_GEN_MAX_ALLOCS) {
        QGP_LOG_ERROR(LOG_TAG, "genesis document: allocation count %u out of "
                      "[1, %u]", (unsigned)cfg_out->n_allocs,
                      (unsigned)NODUS_V2_GEN_MAX_ALLOCS);
        return -1;
    }
    nodus_v2_gen_alloc_t *allocs =
        calloc((size_t)cfg_out->n_allocs, sizeof(*allocs));
    if (!allocs) return -1;
    for (uint32_t i = 0; i < cfg_out->n_allocs; i++) {
        uint16_t sid_len = v3_u16(&r);
        if (!r.err && sid_len != (uint16_t)NODUS_V2_GEN_SRCID_LEN) {
            QGP_LOG_ERROR(LOG_TAG, "genesis document: allocation %u carries "
                          "source_id_len %u, not %u", (unsigned)i,
                          (unsigned)sid_len,
                          (unsigned)NODUS_V2_GEN_SRCID_LEN);
            free(allocs);
            return -1;
        }
        const uint8_t *sid = v3_take(&r, NODUS_V2_GEN_SRCID_LEN);
        uint64_t amount = v3_u64(&r);
        const uint8_t *db = v3_take(&r, 64);
        if (r.err) { free(allocs); return -1; }
        memcpy(allocs[i].source_id, sid, NODUS_V2_GEN_SRCID_LEN);
        allocs[i].amount = amount;
        memcpy(allocs[i].dest_binding, db, 64);
    }

    /* ── the appended version-3 tail ─────────────────────────────────── */
    cfg_out->consensus_protocol = v3_u32(&r);
    cfg_out->genesis_time_ms    = v3_u64(&r);
    cfg_out->initial_height     = v3_u64(&r);
    if (r.err) { free(allocs); return -1; }
    if (cfg_out->consensus_protocol != NODUS_V2_GEN_CONSENSUS_COMETBFT) {
        QGP_LOG_ERROR(LOG_TAG, "genesis document: consensus_protocol %u is "
                      "not cometbft (%u) — a genesis that does not name its "
                      "consensus has no validity rules",
                      (unsigned)cfg_out->consensus_protocol,
                      (unsigned)NODUS_V2_GEN_CONSENSUS_COMETBFT);
        free(allocs);
        return -1;
    }
    if (cfg_out->genesis_time_ms == 0) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "genesis document: genesis_time is 0 — "
                      "the reference would fill it from a clock "
                      "(types/genesis.go:101-103), which a derivation may "
                      "not do");
        free(allocs);
        return -1;
    }
    if (cfg_out->initial_height > (uint64_t)INT64_MAX) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "genesis document: initial_height does "
                      "not fit the document's int64 field");
        free(allocs);
        return -1;
    }

    cmt_consensus_params_t *cp = &cfg_out->consensus_params;
    cp->block.max_bytes              = (int64_t)v3_u64(&r);
    cp->block.max_gas                = (int64_t)v3_u64(&r);
    cp->evidence.max_age_num_blocks  = (int64_t)v3_u64(&r);
    cp->evidence.max_age_duration_ns = (int64_t)v3_u64(&r);
    cp->evidence.max_bytes           = (int64_t)v3_u64(&r);
    uint16_t n_types = v3_u16(&r);
    if (r.err) { free(allocs); return -1; }
    if (n_types < 1 || n_types > CMT_PARAMS_MAX_PUBKEY_TYPES) {
        QGP_LOG_ERROR(LOG_TAG, "genesis document: %u public key types out of "
                      "[1, %u]", (unsigned)n_types,
                      (unsigned)CMT_PARAMS_MAX_PUBKEY_TYPES);
        free(allocs);
        return -1;
    }
    cp->validator.pub_key_types_len = n_types;
    for (uint16_t i = 0; i < n_types; i++) {
        uint16_t l = v3_u16(&r);
        if (r.err) { free(allocs); return -1; }
        if (l < 1 || l > CMT_PARAMS_PUBKEY_TYPE_MAX - 1) {
            QGP_LOG_ERROR(LOG_TAG, "genesis document: key type %u length %u "
                          "out of [1, %u]", (unsigned)i, (unsigned)l,
                          (unsigned)(CMT_PARAMS_PUBKEY_TYPE_MAX - 1));
            free(allocs);
            return -1;
        }
        const uint8_t *s = v3_take(&r, l);
        if (r.err) { free(allocs); return -1; }
        for (uint16_t k = 0; k < l; k++) {
            /* PRINTABLE ASCII. The layout says ASCII; a control byte in a
             * type name would travel into a log line and into a
             * membership comparison, and the reference's own names are
             * lowercase words (types/params.go:24-25). */
            if (s[k] < 0x20 || s[k] > 0x7E) {
                QGP_LOG_ERROR(LOG_TAG, "genesis document: key type %u "
                              "contains a non-printable byte", (unsigned)i);
                free(allocs);
                return -1;
            }
        }
        memcpy(cp->validator.pub_key_types[i], s, l);
        cp->validator.pub_key_types[i][l] = '\0';
    }
    cp->version.app                      = v3_u64(&r);
    cp->abci.vote_extensions_enable_height = (int64_t)v3_u64(&r);

    uint16_t n_rows = v3_u16(&r);
    if (r.err) { free(allocs); return -1; }
    if (n_rows != cfg_out->n_validators) {
        QGP_LOG_ERROR(LOG_TAG, "genesis document: %u comet validator rows "
                      "for %u validators — the committee IS the validator "
                      "set", (unsigned)n_rows,
                      (unsigned)cfg_out->n_validators);
        free(allocs);
        return -1;
    }
    cfg_out->n_comet_validators = n_rows;
    for (uint16_t i = 0; i < n_rows; i++) {
        nodus_v2_gen_cmt_validator_t *row = &cfg_out->comet_validators[i];
        const uint8_t *addr = v3_take(&r, NODUS_V2_GEN_CHAIN_ID_LEN);
        const uint8_t *pk   = v3_take(&r, DNAC_PUBKEY_SIZE);
        uint64_t power = v3_u64(&r);
        const uint8_t *nl = v3_take(&r, 1);
        if (r.err) { free(allocs); return -1; }
        if (*nl > NODUS_V2_GEN_CMT_NAME_LEN_MAX) {
            QGP_LOG_ERROR(LOG_TAG, "genesis document: comet row %u name_len "
                          "%u > %u", (unsigned)i, (unsigned)*nl,
                          (unsigned)NODUS_V2_GEN_CMT_NAME_LEN_MAX);
            free(allocs);
            return -1;
        }
        const uint8_t *nm = v3_take(&r, *nl);
        if (r.err) { free(allocs); return -1; }
        memcpy(row->address, addr, NODUS_V2_GEN_CHAIN_ID_LEN);
        memcpy(row->pub_key, pk, DNAC_PUBKEY_SIZE);
        row->power    = (int64_t)power;   /* two's complement, as written */
        row->name_len = *nl;
        memcpy(row->name, nm, *nl);
        row->name[*nl] = '\0';
    }

    {
        const uint8_t *ah = v3_take(&r, NODUS_V2_GEN_APP_HASH_LEN);
        const uint8_t *ci = v3_take(&r, NODUS_V2_GEN_CHAIN_ID_LEN);
        if (r.err) { free(allocs); return -1; }
        memcpy(cfg_out->app_hash, ah, NODUS_V2_GEN_APP_HASH_LEN);
        memcpy(cfg_out->chain_id, ci, NODUS_V2_GEN_CHAIN_ID_LEN);
    }
    cfg_out->reward_pool_initial    = v3_u64(&r);
    cfg_out->reward_divisor_log2    = v3_u64(&r);
    cfg_out->payout_interval_epochs = v3_u64(&r);
    if (r.err) { free(allocs); return -1; }

    /* W-A (config_version 4): EXACTLY the nine treasury pools, entry i
     * reading pool_id i + 1 — the document rule, refused HERE (the
     * decoder reads what is a document, not what is writable). A balance
     * above INT64_MAX is left to the shared rules (gen_plan_build), the
     * same authority that bounds total_supply_raw. */
    for (size_t i = 0; i < NODUS_V2_GEN_TREASURY_POOLS; i++) {
        uint32_t pid = v3_u32(&r);
        uint64_t bal = v3_u64(&r);
        if (r.err) { free(allocs); return -1; }
        if (pid != (uint32_t)(i + 1)) {
            QGP_LOG_ERROR(LOG_TAG, "genesis document: treasury entry %zu "
                          "carries pool_id %u, not %zu", i, (unsigned)pid,
                          i + 1);
            free(allocs);
            return -1;
        }
        cfg_out->treasury[i].pool_id = pid;
        cfg_out->treasury[i].balance = bal;
    }

    /* W-C (config_version 4): the two governed fee parameters. Their
     * RANGES are the document verdict's (nodus_witness_v2_gen_v3_
     * validate), not the decoder's — the treasury-balance precedent. */
    cfg_out->gas_price_raw_per_unit = v3_u64(&r);
    cfg_out->token_create_fee_raw   = v3_u64(&r);
    if (r.err) { free(allocs); return -1; }

    /* General multisig (config_version 5): the genesis outputs. The
     * count bound is the decoder's (it sizes a fixed array); owner and
     * amount RULES are the shared rules' (gen_plan_build), the
     * treasury-balance precedent. */
    {
        uint32_t ng = v3_u32(&r);
        if (r.err) { free(allocs); return -1; }
        if (ng > NODUS_V2_GEN_MAX_GENOUTS) {
            QGP_LOG_ERROR(LOG_TAG, "genesis document: %u genesis outputs "
                          "exceeds %u", (unsigned)ng,
                          (unsigned)NODUS_V2_GEN_MAX_GENOUTS);
            free(allocs);
            return -1;
        }
        cfg_out->n_genesis_outputs = ng;
        for (uint32_t i = 0; i < ng; i++) {
            const uint8_t *ow = v3_take(&r, 64);
            uint64_t amt = v3_u64(&r);
            if (r.err || !ow) { free(allocs); return -1; }
            memcpy(cfg_out->genesis_outputs[i].owner, ow, 64);
            cfg_out->genesis_outputs[i].amount = amt;
            /* HF-10: the version-6 and version-7 entry carries its lock
             * (RANGE is gen_plan_build's); a version-5 entry has none. */
            if (cfg_out->config_version >= NODUS_V2_GEN_CONFIG_VERSION_V6) {
                uint64_t ub = v3_u64(&r);
                if (r.err) { free(allocs); return -1; }
                cfg_out->genesis_outputs[i].unlock_block = ub;
            }
        }
    }

    /* Mainnet genesis (config_version 7): V7-4 .. V7-8. The two COUNTS
     * size fixed arrays, so they are bounded against the config's own
     * capacity BEFORE any element is read into it (plan §13 C-3, the
     * genesis-output count above is the precedent). Everything else —
     * the birth generation, the pins, the parameter rows — is the shared
     * rules' (gen_plan_build, gen_v7_rules): the decoder reads what is a
     * document, the rules decide what is derivable. */
    if (cfg_out->config_version == NODUS_V2_GEN_CONFIG_VERSION_V7) {
        cfg_out->birth_generation = v3_u32(&r);
        const uint8_t *pc = v3_take(&r, 1);
        if (r.err || !pc) { free(allocs); return -1; }
        if (*pc > NODUS_V2_GEN_MAX_PINS) {
            QGP_LOG_ERROR(LOG_TAG, "genesis document: %u pins exceeds %u",
                          (unsigned)*pc, (unsigned)NODUS_V2_GEN_MAX_PINS);
            free(allocs);
            return -1;
        }
        cfg_out->pin_count = *pc;
        for (uint8_t i = 0; i < cfg_out->pin_count; i++) {
            nodus_v2_gen_pin_t *pn = &cfg_out->pins[i];
            pn->domain_id       = v3_u32(&r);
            const uint8_t *rk   = v3_take(&r, 1);
            pn->runtime_abi     = v3_u32(&r);
            pn->ruleset_version = v3_u32(&r);
            const uint8_t *rh   = v3_take(&r, DNA_DOM_HASH_LEN);
            if (r.err || !rk || !rh) { free(allocs); return -1; }
            pn->runtime_kind = *rk;
            memcpy(pn->ruleset_hash, rh, DNA_DOM_HASH_LEN);
        }
        uint16_t nrows = v3_u16(&r);
        if (r.err) { free(allocs); return -1; }
        if (nrows > NODUS_V2_GEN_MAX_PARAM_ROWS) {
            QGP_LOG_ERROR(LOG_TAG, "genesis document: %u parameter rows "
                          "exceeds %u", (unsigned)nrows,
                          (unsigned)NODUS_V2_GEN_MAX_PARAM_ROWS);
            free(allocs);
            return -1;
        }
        cfg_out->param_row_count = nrows;
        for (uint16_t i = 0; i < nrows; i++) {
            const uint8_t *id = v3_take(&r, 1);
            uint64_t val = v3_u64(&r);
            if (r.err || !id) { free(allocs); return -1; }
            cfg_out->param_rows[i].param_id = *id;
            cfg_out->param_rows[i].value    = val;
        }
    }

    /* NO TRAILING BYTE. Two encodings of one document would be two chain
     * ids for one chain; a decoder that ignored a suffix would accept the
     * second of them. */
    if (r.off != r.len) {
        QGP_LOG_ERROR(LOG_TAG, "genesis document: %zu trailing byte(s)",
                      r.len - r.off);
        free(allocs);
        return -1;
    }

    cfg_out->allocs = allocs;
    *allocs_out = allocs;
    return 0;
}

/* ── the version-3 rules ─────────────────────────────────────────────── */

int nodus_witness_v2_gen_v3_defaults(nodus_v2_gen_config_t *cfg) {
    if (!cfg) return -1;
    cfg->config_version     = NODUS_V2_GEN_CONFIG_VERSION_V5;
    cfg->consensus_protocol = NODUS_V2_GEN_CONSENSUS_COMETBFT;
    /* W-A: the pool IDS are structural (the fixed pool set 1..9, like
     * config_version); the BALANCES are the config's and are NOT
     * touched — they have no defensible default, exactly like the
     * allocation amounts (header). */
    for (size_t i = 0; i < NODUS_V2_GEN_TREASURY_POOLS; i++)
        cfg->treasury[i].pool_id = (uint32_t)(i + 1);
    /* The PORT's own constructor, not a copy of its values: the test that
     * compares the encoded parameters with cmt_default_consensus_params
     * then proves the ENCODING, not a transcription that could agree with
     * itself while both are wrong (params.go:86-94). */
    cmt_default_consensus_params(&cfg->consensus_params);
    cfg->reward_pool_initial    = GEN_V3_REWARD_POOL_INITIAL;
    cfg->reward_divisor_log2    = GEN_V3_REWARD_DIVISOR_LOG2;
    cfg->payout_interval_epochs = GEN_V3_PAYOUT_INTERVAL_EPOCHS;
    cfg->gas_price_raw_per_unit = GEN_V3_GAS_PRICE_RAW_PER_UNIT;
    cfg->token_create_fee_raw   = GEN_V3_TOKEN_CREATE_FEE_RAW;
    return 0;
}

/* address = SHA3-512(pubkey)[0..31], power = stake / decimal_unit.
 * ONE computation, used by the filler and by the equality rule, so the
 * rows a config carries and the rows it is checked against can never be
 * produced by two different formulas. */
static int gen_v3_row_derive(const nodus_v2_gen_config_t *cfg,
                             const nodus_v2_gen_validator_t *v,
                             uint8_t out_addr[NODUS_V2_GEN_CHAIN_ID_LEN],
                             int64_t *out_power) {
    if (!cfg || !v || !out_addr || !out_power) return -1;
    if (cfg->decimal_unit == 0) return -1;
    /* cmt_address_hash IS nodus_chain_config_derive_witness_id's
     * computation — SHA3-512 truncated to 32 bytes (cmt_tmhash.h:240-259
     * states the equality and why shared/ reproduces it rather than
     * calling into nodus/). */
    if (cmt_address_hash(v->pubkey, (size_t)DNAC_PUBKEY_SIZE,
                         out_addr) != CMT_OK)
        return -1;
    /* delegated is 0 at genesis — see the header for why that is a read
     * fact and not an assumption. */
    uint64_t whole = v->self_stake / cfg->decimal_unit;
    if (whole > (uint64_t)INT64_MAX) return -1;
    *out_power = (int64_t)whole;
    return 0;
}

/* The Comet power of every validator, in the canonical (pubkey ASC) order
 * the rows are written in. Versions 5 and 6: gen_v3_row_derive's, per
 * validator (self_stake / decimal_unit, uncapped — unchanged). Version 7
 * (plan D5): the chain's voting power is the WATER-FILLED power of each
 * validator's total stake (bond + owner-keyed self-delegation = its
 * self_stake, delegated is otherwise 0 at genesis) at the param-20 ratio
 * of the document, which is what nodus_witness_vset_powers(snapshot 0)
 * derives for a ruleset-2 snapshot and InitChain compares the rows with.
 * @return 0 / -1. */
static int gen_v3_row_powers(const nodus_v2_gen_config_t *cfg,
                             const gen_plan_t *plan,
                             int64_t out[NODUS_V2_GEN_MAX_VALIDATORS]) {
    if (cfg->config_version != NODUS_V2_GEN_CONFIG_VERSION_V7) {
        for (uint16_t i = 0; i < cfg->n_validators; i++) {
            uint8_t addr[NODUS_V2_GEN_CHAIN_ID_LEN];
            if (gen_v3_row_derive(cfg, &cfg->validators[plan->val_idx[i]],
                                  addr, &out[i]) != 0)
                return -1;
        }
        return 0;
    }
    uint64_t total[NODUS_V2_GEN_MAX_VALIDATORS];
    uint64_t ratio = 0;
    if (cfg->n_validators == 0 ||
        cfg->n_validators > NODUS_V2_GEN_MAX_VALIDATORS ||
        gen_v7_param(cfg, (uint8_t)DNAC_CFG_POWER_CAP_BPS, &ratio) != 0 ||
        ratio > UINT32_MAX)
        return -1;
    for (uint16_t i = 0; i < cfg->n_validators; i++)
        total[i] = cfg->validators[plan->val_idx[i]].self_stake;
    return nodus_witness_v2_gen_v7_cap_powers(total, cfg->n_validators,
                                              cfg->decimal_unit,
                                              (uint32_t)ratio, out);
}

int nodus_witness_v2_gen_v3_fill_comet_rows(nodus_v2_gen_config_t *cfg) {
    if (!cfg) return -1;
    gen_plan_t plan;
    if (gen_plan_build(cfg, &plan) != 0) return -1;

    nodus_v2_gen_cmt_validator_t *rows =
        calloc(NODUS_V2_GEN_MAX_VALIDATORS, sizeof(*rows));
    if (!rows) { gen_plan_free(&plan); return -1; }

    int64_t powers[NODUS_V2_GEN_MAX_VALIDATORS];
    if (gen_v3_row_powers(cfg, &plan, powers) != 0) {
        free(rows);
        gen_plan_free(&plan);
        return -1;
    }

    int rc = 0;
    for (uint16_t i = 0; i < cfg->n_validators; i++) {
        const nodus_v2_gen_validator_t *v =
            &cfg->validators[plan.val_idx[i]];
        nodus_v2_gen_cmt_validator_t *row = &rows[i];
        memcpy(row->pub_key, v->pubkey, DNAC_PUBKEY_SIZE);
        int64_t unused_power = 0;
        if (gen_v3_row_derive(cfg, v, row->address, &unused_power) != 0) {
            rc = -1;
            break;
        }
        row->power = powers[i];
        /* Keep a name the caller already attached to THIS key. The scan
         * is over the existing rows in array order and takes the first
         * match, so it cannot depend on anything but the config. */
        for (uint16_t k = 0; k < cfg->n_comet_validators &&
                             k < NODUS_V2_GEN_MAX_VALIDATORS; k++) {
            if (memcmp(cfg->comet_validators[k].pub_key, v->pubkey,
                       DNAC_PUBKEY_SIZE) != 0)
                continue;
            if (cfg->comet_validators[k].name_len >
                NODUS_V2_GEN_CMT_NAME_LEN_MAX) {
                rc = -1;
                break;
            }
            row->name_len = cfg->comet_validators[k].name_len;
            memcpy(row->name, cfg->comet_validators[k].name, row->name_len);
            row->name[row->name_len] = '\0';
            break;
        }
        if (rc != 0) break;
    }
    if (rc == 0) {
        memcpy(cfg->comet_validators, rows,
               NODUS_V2_GEN_MAX_VALIDATORS * sizeof(*rows));
        cfg->n_comet_validators = cfg->n_validators;
    }
    free(rows);
    gen_plan_free(&plan);
    return rc;
}

int nodus_witness_v2_gen_v3_validate(const nodus_v2_gen_config_t *cfg) {
    if (!cfg) return -1;
    if (!gen_version_ok(cfg->config_version)) {
        QGP_LOG_ERROR(LOG_TAG, "config_version %u is not 5, 6 or 7 — this is "
                      "not a version-5/6/7 config",
                      (unsigned)cfg->config_version);
        return -1;
    }
    /* THE SHARED RULES FIRST, through their one authority. */
    gen_plan_t plan;
    if (gen_plan_build(cfg, &plan) != 0) return -1;

    int rc = -1;
    do {
        if (gen_v3_shape_ok(cfg) != 0) break;

        if (cfg->consensus_protocol != NODUS_V2_GEN_CONSENSUS_COMETBFT) {
            QGP_LOG_ERROR(LOG_TAG, "consensus_protocol %u is not cometbft "
                          "(%u)", (unsigned)cfg->consensus_protocol,
                          (unsigned)NODUS_V2_GEN_CONSENSUS_COMETBFT);
            break;
        }
        if (cfg->genesis_time_ms == 0) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "genesis_time is 0 — the producer "
                          "supplies it; a derivation never reads a clock "
                          "(D-18 rev 4)");
            break;
        }
        if (cfg->initial_height > (uint64_t)INT64_MAX) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "initial_height does not fit the "
                          "document's int64 field");
            break;
        }
        /* tokenomics-v3 P2 — the two reward parameters the chain now
         * OBEYS (nodus_witness_v2_econ.c). Before P2 nothing read them
         * and nothing bounded them.
         *   reward_divisor_log2: the decision fixes the per-epoch payout
         *     at floor(pool / 65 536) (decision file §1 "Her epoch ödülü:
         *     floor(mevcut ödül havuzu / 65.536)"), so the field has ONE
         *     legal value — the claim window's rule. A document naming
         *     another divisor would describe a payout the chain does not
         *     make.
         *   payout_interval_epochs: the payday rule divides by it
         *     ((H / E) % interval); 0 has no meaning. Any positive value
         *     is a genuine config choice (the decision's 24 is the
         *     default; the harness uses a small one to reach a payday). */
        if (cfg->reward_divisor_log2 !=
            (uint64_t)NODUS_V2_GEN_REWARD_DIVISOR_LOG2) {
            QGP_LOG_ERROR(LOG_TAG, "reward_divisor_log2 %llu — the only "
                          "legal value is %u (payout = pool / 65 536)",
                          (unsigned long long)cfg->reward_divisor_log2,
                          (unsigned)NODUS_V2_GEN_REWARD_DIVISOR_LOG2);
            break;
        }
        if (cfg->payout_interval_epochs == 0) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "payout_interval_epochs is 0 — "
                          "the payday needs at least one epoch");
            break;
        }
        /* W-C — the two governed fee parameters' genesis values, bounded
         * by the SAME ranges the governance scalar rules apply
         * (nodus_witness_chain_config.c, pinned to these dnac.h macros),
         * so a genesis can never commit a value no vote could set. */
        if (cfg->gas_price_raw_per_unit > DNAC_CFG_MAX_GAS_PRICE) {
            QGP_LOG_ERROR(LOG_TAG, "gas_price_raw_per_unit %llu is above "
                          "the governed ceiling %llu",
                          (unsigned long long)cfg->gas_price_raw_per_unit,
                          (unsigned long long)DNAC_CFG_MAX_GAS_PRICE);
            break;
        }
        if (cfg->token_create_fee_raw < DNAC_CFG_MIN_TOKEN_CREATE_FEE ||
            cfg->token_create_fee_raw > DNAC_CFG_MAX_TOKEN_CREATE_FEE) {
            QGP_LOG_ERROR(LOG_TAG, "token_create_fee_raw %llu is outside "
                          "the governed range [%llu, %llu]",
                          (unsigned long long)cfg->token_create_fee_raw,
                          (unsigned long long)DNAC_CFG_MIN_TOKEN_CREATE_FEE,
                          (unsigned long long)DNAC_CFG_MAX_TOKEN_CREATE_FEE);
            break;
        }
        /* The reference's own parameter rules (types/params.go:145-206),
         * through the port, so there is one implementation of them. */
        if (cmt_consensus_params_validate_basic(&cfg->consensus_params)
            != CMT_OK) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "the consensus parameters fail the "
                          "reference's ValidateBasic");
            break;
        }
        if (cfg->n_comet_validators != cfg->n_validators) {
            QGP_LOG_ERROR(LOG_TAG, "%u comet rows for %u validators",
                          (unsigned)cfg->n_comet_validators,
                          (unsigned)cfg->n_validators);
            break;
        }

        /* ROW EQUALITY, in the CANONICAL validator order (pubkey ASC —
         * the order the encoding writes the validators in). Carrying the
         * rows lets a transmitted document be read by eye; requiring them
         * to equal the derived ones is what stops the document claiming a
         * committee the stake entries do not produce. */
        int bad = 0;
        int64_t powers[NODUS_V2_GEN_MAX_VALIDATORS];
        if (gen_v3_row_powers(cfg, &plan, powers) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "the Comet row powers cannot be "
                          "derived from the stakes");
            break;
        }
        for (uint16_t i = 0; i < cfg->n_validators && !bad; i++) {
            const nodus_v2_gen_validator_t *v =
                &cfg->validators[plan.val_idx[i]];
            const nodus_v2_gen_cmt_validator_t *row =
                &cfg->comet_validators[i];
            uint8_t want_addr[NODUS_V2_GEN_CHAIN_ID_LEN];
            int64_t want_power = 0;
            if (gen_v3_row_derive(cfg, v, want_addr, &want_power) != 0) {
                bad = 1;
                break;
            }
            want_power = powers[i];
            if (memcmp(row->pub_key, v->pubkey, DNAC_PUBKEY_SIZE) != 0) {
                QGP_LOG_ERROR(LOG_TAG, "comet row %u carries a key that is "
                              "not the validator at that position — the rows "
                              "must be in the canonical pubkey order",
                              (unsigned)i);
                bad = 1;
                break;
            }
            if (memcmp(row->address, want_addr,
                       NODUS_V2_GEN_CHAIN_ID_LEN) != 0) {
                QGP_LOG_ERROR(LOG_TAG, "comet row %u address is not the "
                              "witness id of its key", (unsigned)i);
                bad = 1;
                break;
            }
            if (row->power != want_power) {
                QGP_LOG_ERROR(LOG_TAG, "comet row %u power %lld != the "
                              "derived %lld", (unsigned)i,
                              (long long)row->power, (long long)want_power);
                bad = 1;
                break;
            }
        }
        if (bad) break;
        rc = 0;
    } while (0);

    gen_plan_free(&plan);
    return rc;
}

/* ── the port's genesis document ─────────────────────────────────────── */

int nodus_witness_v2_gen_to_cmt_doc(const nodus_v2_gen_config_t *cfg,
                                    cmt_genesis_doc_t *out,
                                    cmt_genesis_validator_t *vals,
                                    size_t cap) {
    if (!cfg || !out || !vals) return -1;
    /* THE SHAPE GUARD EVERY SIBLING RUNS, and this one needs it most:
     * below, `row->name_len` bytes are copied into a char[64]. name_len
     * is a uint8_t, so a config built by hand — this is a PUBLIC
     * function, and nothing forces a caller to have gone through the
     * decoder or the validator — can carry 255 and overflow the
     * destination. gen_v3_shape_ok is the one authority on what is
     * WRITABLE (version 3, n_comet_validators <= the array bound, every
     * name_len <= NODUS_V2_GEN_CMT_NAME_LEN_MAX, key-type storage
     * NUL-terminated), so it is called here rather than restated.
     *
     * The reachable paths were already safe — the decoder refuses
     * name_len > 63 and n_comet_validators != n_validators, and
     * _v3_validate refuses more — but "no current caller can do it" is
     * not a bound, it is a coincidence, and this function is exported. */
    if (gen_v3_shape_ok(cfg) != 0) return -1;
    if ((size_t)cfg->n_comet_validators > cap) {
        QGP_LOG_ERROR(LOG_TAG, "%u comet rows do not fit %zu slots",
                      (unsigned)cfg->n_comet_validators, cap);
        return -1;
    }
    if (cfg->genesis_time_ms == 0) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "a zero genesis time would take the "
                      "reference's clock branch (types/genesis.go:101-103) "
                      "— refused here instead");
        return -1;
    }
    if (cfg->initial_height > (uint64_t)INT64_MAX) return -1;

    /* Milliseconds → {seconds, nanos}, then the RANGE CHECK. The
     * reference's ValidateAndComplete tests a time only for Go's zero
     * (:101), so an out-of-range instant would pass it and fail later
     * inside the codec; cmt_time_validate is the same predicate the
     * decoder applies (gogoproto validateTimestamp, cmt_time.h:144-150). */
    cmt_time_t t;
    t.seconds = (int64_t)(cfg->genesis_time_ms / 1000ULL);
    t.nanos   = (int32_t)((cfg->genesis_time_ms % 1000ULL) * 1000000ULL);
    if (cmt_time_validate(t) != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "genesis_time %llu ms is outside the "
                      "representable range",
                      (unsigned long long)cfg->genesis_time_ms);
        return -1;
    }

    memset(out, 0, sizeof(*out));
    out->genesis_time = t;
    memcpy(out->chain_id, cfg->chain_id, NODUS_V2_GEN_CHAIN_ID_LEN);
    out->chain_id_len = NODUS_V2_GEN_CHAIN_ID_LEN;
    out->initial_height = (int64_t)cfg->initial_height;
    out->has_consensus_params = true;
    out->consensus_params = cfg->consensus_params;
    out->validators = vals;
    out->validators_cap = cap;
    out->validators_len = cfg->n_comet_validators;
    for (uint16_t i = 0; i < cfg->n_comet_validators; i++) {
        const nodus_v2_gen_cmt_validator_t *row = &cfg->comet_validators[i];
        cmt_genesis_validator_t *g = &vals[i];
        memset(g, 0, sizeof(*g));
        memcpy(g->address, row->address, NODUS_V2_GEN_CHAIN_ID_LEN);
        g->address_len = NODUS_V2_GEN_CHAIN_ID_LEN;
        g->pub_key.present = true;
        memcpy(g->pub_key.key, row->pub_key, CMT_PB_PUBKEY_LEN);
        g->power = row->power;
        memcpy(g->name, row->name, row->name_len);
        g->name[row->name_len] = '\0';
    }
    memcpy(out->app_hash, cfg->app_hash, NODUS_V2_GEN_APP_HASH_LEN);
    out->app_hash_len = NODUS_V2_GEN_APP_HASH_LEN;

    /* types/genesis.go:69-106 — the reference's own validation and
     * completion, ported. `now` is NULL on purpose: the zero-time branch
     * is unreachable (refused above) and a NULL callback makes it a FAULT
     * rather than an invented time (cmt_genesis.h:191-194). */
    int rc = cmt_genesis_doc_validate_and_complete(out, NULL, NULL);
    if (rc != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "the port refused the genesis document "
                      "(rc=%d)", rc);
        return -1;
    }
    return 0;
}

/* ── the stored document ─────────────────────────────────────────────── */

/* Does `needle` occur in `hay`? Used ONLY by the derivation's
 * provisional-id post-condition; no consensus value depends on it. */
static int gen_v3_contains(const uint8_t *hay, size_t hn,
                           const uint8_t *needle, size_t nn) {
    if (!hay || !needle || nn == 0 || hn < nn) return 0;
    for (size_t i = 0; i + nn <= hn; i++)
        if (memcmp(hay + i, needle, nn) == 0) return 1;
    return 0;
}

/* Read the genesisDoc row into a caller-freed buffer. The store hands
 * back a pointer into a live statement, so the bytes are COPIED before
 * the statements are finalized. @return 0 found / -1 absent or fault. */
static int gen_v3_load_doc(nodus_witness_t *w, uint8_t **out, size_t *out_len) {
    if (!w || !w->db || !out || !out_len) return -1;
    *out = NULL;
    *out_len = 0;
    nodus_cmt_store_t s;
    if (nodus_cmt_store_init(&s, w->db, false) != CMT_OK) return -1;
    const uint8_t *val = NULL;
    size_t vlen = 0;
    int rc = -1;
    if (nodus_cmt_store_get(&s, /*state_table=*/true,
                            NODUS_V2_GEN_GENESIS_DOC_KEY, &val, &vlen)
        == CMT_OK && val && vlen > 0) {
        uint8_t *copy = malloc(vlen);
        if (copy) {
            memcpy(copy, val, vlen);
            *out = copy;
            *out_len = vlen;
            rc = 0;
        }
    }
    nodus_cmt_store_release(&s);
    return rc;
}

/* tokenomics-v3 P2 — the three-valued presence probe (contract:
 * nodus_witness_v2_gen.h). The claims invariant's own genesis probe
 * (nodus_witness_v2_claims.c, nodus_rt_core_invariant) is the shape:
 * table first, then the store; a probe fault is never "absent". */
int nodus_witness_v2_gen_stored_doc_present(nodus_witness_t *w) {
    if (!w || !w->db) return -1;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='cmt_state'", -1, &st, NULL) != SQLITE_OK)
        return -1;
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc == SQLITE_DONE) return 0;          /* below S14: no store     */
    if (rc != SQLITE_ROW) return -1;

    nodus_cmt_store_t s;
    if (nodus_cmt_store_init(&s, w->db, false) != CMT_OK) return -1;
    const uint8_t *val = NULL;
    size_t vlen = 0;
    int grc = nodus_cmt_store_get(&s, /*state_table=*/true,
                                  NODUS_V2_GEN_GENESIS_DOC_KEY, &val, &vlen);
    /* Evaluated BEFORE the release: `val` points into the store's own
     * copy buffer (nodus_witness_cmt_store.h). */
    int present = (grc == CMT_OK && val != NULL && vlen > 0);
    nodus_cmt_store_release(&s);
    if (grc != CMT_OK) return -1;
    return present ? 1 : 0;
}

int nodus_witness_v2_gen_stored_doc(nodus_witness_t *w,
                                    nodus_v2_gen_config_t *cfg_out,
                                    nodus_v2_gen_alloc_t **allocs_out) {
    if (!w || !cfg_out || !allocs_out) return -1;
    *allocs_out = NULL;
    uint8_t *doc = NULL;
    size_t   dlen = 0;
    if (gen_v3_load_doc(w, &doc, &dlen) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "no genesisDoc row — this chain has no "
                      "stored genesis document to take an identity from");
        return -1;
    }
    /* `cfg` is the CALLER's storage now; zeroing it here is what the
     * calloc of the pre-refactor body did, so the four checks below run
     * on exactly the same bytes they ran on before. */
    nodus_v2_gen_config_t *cfg = cfg_out;
    nodus_v2_gen_alloc_t  *allocs = NULL;
    int rc = -1;
    memset(cfg, 0, sizeof(*cfg));
    do {
        /* 1. STRICT DECODE — every bound, no trailing byte. */
        if (nodus_witness_v2_gen_v3_decode(doc, dlen, cfg, &allocs) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "the stored genesis document does "
                          "not decode — this chain has no readable "
                          "identity");
            break;
        }
        /* 2. THE DOCUMENT'S CONTENT RULES MUST HOLD. The decoder checks
         * what the bytes ARE; this checks what they MEAN — the Comet
         * rows equal the rows the stake entries produce, the supply
         * equation balances, the claim window is the pinned one, every
         * validator is writable-shaped and its payout fingerprint
         * derives from its payout key.
         *
         * ⚠ IT DOES NOT CHECK ORDER, and believing it did is what let a
         * swapped-validator document through an earlier cut of this
         * function: gen_plan_build SORTS rather than refuses, so both
         * sides of the row comparison are normalised before they meet.
         * Order is check 3's, and check 3 exists because of that. It is
         * kept ahead of check 3 because it names the precise rule that
         * failed, which a byte comparison cannot. */
        if (nodus_witness_v2_gen_v3_validate(cfg) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "the stored genesis document "
                          "decodes but breaks a genesis rule — refusing to "
                          "take an identity from it");
            break;
        }
        /* 3. THE STORED BYTES MUST BE THE CANONICAL FORM — re-encode the
         * decoded config and require the result to be IDENTICAL.
         *
         * WITHOUT THIS THE ACCESSOR IS NOT CANONICAL-STRICT, and the
         * reason is worth writing down because it defeated check 2:
         * gen_plan_build does not REFUSE an unsorted validator array, it
         * SORTS it (the insertion sort at gen.c:723-735 builds val_idx,
         * the pubkey-ASC permutation). The encoder writes through
         * val_idx (:919-921) and check 2 compares the Comet rows against
         * validators[val_idx[i]] (:2451) — so a document whose validator
         * entries are SWAPPED in the body decodes into a swapped array,
         * is normalised by the plan on both sides, passes check 2, and
         * re-hashes to the same id in check 4. It was accepted. The same
         * normalisation applies to the allocation list (the qsort at
         * :783), so the hole was not limited to validators.
         *
         * Comparing the BYTES is the exact statement D-18 rev 4 needs —
         * one document, one encoding, one id — and it subsumes every
         * normalisation the plan performs, including any added later. */
        {
            uint8_t *again = NULL;
            size_t   alen = 0;
            if (nodus_witness_v2_gen_v3_encode(cfg, &again, &alen) != 0) {
                QGP_LOG_ERROR(LOG_TAG, "%s", "the stored genesis document "
                              "could not be re-encoded — refusing");
                break;
            }
            int same = (alen == dlen && memcmp(again, doc, dlen) == 0);
            free(again);
            if (!same) {
                QGP_LOG_ERROR(LOG_TAG,
                    "the stored genesis document is NOT IN CANONICAL FORM "
                    "(stored %zu bytes, canonical %zu) — its fields decode "
                    "but its bytes are not the ones this builder would "
                    "write for them, so it is not a document this chain "
                    "could have produced", dlen, alen);
                break;
            }
        }

        /* 4. AND THE STORED FIELD MUST BE THE DOCUMENT'S OWN HASH.
         * Returning the field as read would make the identity a value
         * anyone who can write the row chooses; recomputing it makes the
         * row's 32 bytes a CHECKSUM of the other ~56 KB rather than an
         * assertion. A one-byte edit anywhere — including in the field
         * itself — is a refusal, not a different chain id.
         *
         * VERSION 7 (plan D12 item 2): the sentence above holds for every
         * byte EXCEPT the app_hash field. nodus_witness_v2_gen_chain_id
         * blanks app_hash in a version-7 preimage (the id must exist
         * before the genesis state does), so this check proves the
         * chain_id field and every other field of a stored version-7
         * document and no longer detects an altered app_hash field. That
         * field is compared with the ledger's committed root by
         * preflight check 5 (nodus_witness_v2_preflight.c: a mismatch
         * adds NODUS_V2_PF_GENESIS_APP_HASH_MISMATCH) and by InitChain at
         * height 0 (nodus_witness_cmt_app.c, deviation R3-C1a-1), and for
         * a joiner by the derive-and-compare of the bundle adopt
         * (nodus_witness_v2_bundle.c: app_hash == the root genesis_cmt
         * just computed). The precondition for the
         * edit is write access to this node's own database, which already
         * permits equal or greater harm — a contract change, not a new
         * attack. */
        uint8_t recomputed[NODUS_V2_GEN_CHAIN_ID_LEN];
        if (nodus_witness_v2_gen_chain_id(cfg, recomputed) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "the stored genesis document's "
                          "chain id could not be recomputed");
            break;
        }
        if (memcmp(recomputed, cfg->chain_id,
                   NODUS_V2_GEN_CHAIN_ID_LEN) != 0) {
            char have[QGP_FP_HEX_BUFFER], want[QGP_FP_HEX_BUFFER];
            uint8_t h64[64], w64[64];
            memset(h64, 0, sizeof(h64));
            memset(w64, 0, sizeof(w64));
            memcpy(h64, cfg->chain_id, NODUS_V2_GEN_CHAIN_ID_LEN);
            memcpy(w64, recomputed, NODUS_V2_GEN_CHAIN_ID_LEN);
            qgp_fp_raw_to_hex(h64, have);
            qgp_fp_raw_to_hex(w64, want);
            QGP_LOG_ERROR(LOG_TAG,
                "the stored genesis document's chain_id field does NOT "
                "hash to the document — the row has been altered. "
                "stored=%.64s recomputed=%.64s", have, want);
            break;
        }
        /* The document carries the recomputed id, which the comparison
         * above has just proved equal to the stored field; the wrapper
         * below returns these very bytes, so the value it yields is
         * byte-for-byte the one this function used to return. */
        memcpy(cfg->chain_id, recomputed, NODUS_V2_GEN_CHAIN_ID_LEN);
        rc = 0;
    } while (0);
    *allocs_out = allocs;     /* the caller frees it, success or not */
    free(doc);
    return rc;
}

int nodus_witness_v2_gen_stored_chain_id(
        nodus_witness_t *w, uint8_t out32[NODUS_V2_GEN_CHAIN_ID_LEN]) {
    if (!w || !out32) return -1;
    nodus_v2_gen_config_t *cfg = calloc(1, sizeof(*cfg));   /* ~240 KB */
    nodus_v2_gen_alloc_t  *allocs = NULL;
    int rc;
    if (!cfg) return -1;
    rc = nodus_witness_v2_gen_stored_doc(w, cfg, &allocs);
    if (rc == 0) {
        memcpy(out32, cfg->chain_id, NODUS_V2_GEN_CHAIN_ID_LEN);
    }
    free(allocs);
    free(cfg);
    return rc;
}

/* ── the shared seeder: document → tables + manifest ────────────────── */

_Static_assert(DNA_VSET_HASH_LEN == 64,
               "nodus_witness_v2_gen_seed_from_doc's vsh_out is 64 bytes");

int nodus_witness_v2_gen_seed_from_doc(nodus_witness_t *w2,
                                       const nodus_v2_gen_config_t *cfg,
                                       uint8_t *manifest_out,
                                       size_t manifest_cap,
                                       size_t *manifest_len,
                                       uint8_t vsh_out[64]) {
    if (!w2 || !w2->db || !cfg || !manifest_out || !manifest_len || !vsh_out)
        return -1;
    *manifest_len = 0;

    /* The document's own rules, whoever built it: a joiner decodes a
     * carried document and a decode accepts any well-formed bytes. */
    if (nodus_witness_v2_gen_v3_validate(cfg) != 0) return -1;

    gen_plan_t plan;
    if (gen_plan_build(cfg, &plan) != 0) return -1;

    /* MAINNET GENESIS (plan D2, D8): a version-7 document is born at the
     * generation it names — the late-born state is written DIRECTLY (the
     * InitChainer pattern: a new chain starts at the latest versions and
     * runs no migration), never by replaying the edges. Versions 5 and 6
     * take every branch below that existed before, byte for byte.
     * D8 step 2: the chain id is a function of the document alone (the
     * version-7 rule blanks app_hash), so it is computed HERE from `cfg`
     * and PASSED to the one step that needs it (the validator ids). The
     * handle's chain-id cache is not written and no handle-level reader
     * is called: a scratch handle holds no stored document yet. */
    const int      v7    = cfg->config_version == NODUS_V2_GEN_CONFIG_VERSION_V7;
    const uint32_t birth = nodus_witness_v2_gen_birth_generation(cfg);
    uint8_t chain32[NODUS_V2_GEN_CHAIN_ID_LEN];
    memset(chain32, 0, sizeof(chain32));
    if (v7 && nodus_witness_v2_gen_chain_id(cfg, chain32) != 0) {
        gen_plan_free(&plan);
        return -1;
    }

    uint8_t source_commit[NODUS_V2_GEN_SRCCOMMIT_LEN];
    uint8_t snap_root[64];
    int rc = -1;
    do {
        /* The source binding blanks chain_id AND app_hash, so a completed
         * document (a joiner's) and an unfinished one (the producer's)
         * give the same value. */
        if (nodus_witness_v2_gen_v3_source_commit(cfg, source_commit) != 0)
            break;

        /* The distribution snapshot root (re-proves the leaf order). */
        if (dna_dist_snapshot_root(plan.leaves, plan.n_leaves,
                                   snap_root) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "distribution snapshot root failed");
            break;
        }

        /* Mark the handle a Ledger V2 chain BEFORE any validator-set
         * seeding: the writer guard that clamps an active set to
         * NODUS_V2_ACTIVE_SET_MAX is gated on v2_successor
         * (nodus_witness_vset.c) and vset_commit_genesis seeds the
         * epoch-0/E snapshots through it. */
        w2->v2_successor = 1;

        /* The live schema rung first, then the chain-config table — each
         * a cascading, re-runnable migration (the rung history is in
         * derive_v3's comment above its former call site and in
         * nodus_witness_v2_schema.c). */
        /* A late-born chain is born at the live rung: S22 (the version-7
         * derivation climbs through S20 and S21 on its own), so the
         * keyed-trie tables, the slash / evidence / governance tables and
         * the three capture gates exist before a row is written. */
        /* The S21 rung creates a dirty-capture trigger ON
         * chain_config_history (leg 13) and the table is created by
         * nodus_chain_config_db_migrate, so a late-born derivation makes
         * the table FIRST (idempotent: CREATE ... IF NOT EXISTS; versions
         * 5 and 6 stop at S20, which has no trigger on it, and keep
         * their order). */
        if (v7 && nodus_chain_config_db_migrate(w2) != 0) break;
        if (v7 ? nodus_witness_db_migrate_v2s22(w2) != 0
               : nodus_witness_db_migrate_v2s20(w2) != 0) break;
        if (nodus_chain_config_db_migrate(w2) != 0) break;

        /* ── 5. SYSTEM state, from the config — the SAME seeder. ────── */
        if (gen_seed_state(w2, cfg, &plan, source_commit,
                           v7 ? chain32 : NULL) != 0) break;

        /* ── 6. Authority + registry + manifest ─────────────────────── */
        {
            sqlite3_int64 n_snap = -1;
            if (gen_count(w2->db,
                    "SELECT COUNT(*) FROM validator_set_snapshots",
                    &n_snap) != 0) break;
            if (n_snap != 0) {
                QGP_LOG_ERROR(LOG_TAG, "%s", "a fresh database already "
                              "holds validator snapshots — refusing");
                break;
            }
            if (v7) {
                /* ruleset-2 snapshots of epochs 0 and E (D5), then C-5:
                 * the document's Comet powers must be what InitChain will
                 * derive from snapshot 0 */
                if (gen_seed_vset_v7(w2, birth) != 0) break;
                if (gen_check_powers_v7(w2, cfg) != 0) break;
            } else {
                if (nodus_witness_vset_commit_genesis(w2, 1) != 0) break;
            }
        }

        /* D8 step 7: the keyed tries and the capture gates, AFTER every
         * leg table is final (validators, roles, delegations, chain
         * config, snapshots, treasury, outputs) and BEFORE any root that
         * reads a trie. Step 6 (the runtimes' state_init hooks) is not a
         * separate call: the registry seed below runs them first, each
         * idempotent, and none writes a leg table — the helper's own
         * zero-dirty-key assertions and genesis_cmt's prove it. */
        if (v7 && birth >= NODUS_RT_GEN_TRIE) {
#ifdef NODUS_EVM_ENABLED
            if (gen_exec(w2->db, "BEGIN IMMEDIATE") != 0) break;
            if (nodus_witness_v2_trie_build_for_generation(w2, birth) != 0) {
                (void)gen_exec(w2->db, "ROLLBACK");
                break;
            }
            if (gen_exec(w2->db, "COMMIT") != 0) {
                (void)gen_exec(w2->db, "ROLLBACK");
                break;
            }
#else
            /* unreachable: gen_v7_birth_ok refuses every birth generation
             * above the compiled maximum (2) in a build without the EVM */
            QGP_LOG_ERROR(LOG_TAG, "%s", "the keyed tries are not part of "
                          "this build");
            break;
#endif
        }

        /* D8 step 8: the registry of the birth generation. */
        if (nodus_witness_domreg_init_genesis_gen(w2, birth) != 0) break;

        /* the global manifest names every registered domain, domain_id
         * ASC: SYSTEM and CORE, and from the EVM generation on the EVM
         * domain (the registry seed wrote it) */
        dna_domain_manifest_t dm;
        uint8_t dom_h[3][64];
        const uint32_t dom_ids[3] = { DNA_DOMAIN_SYSTEM, DNA_DOMAIN_CORE,
                                      DNA_DOMAIN_EVM };
        const size_t n_dom = (v7 && birth >= NODUS_RT_GEN_EVM) ? 3 : 2;
        {
            int dom_ok = 1;
            for (size_t d = 0; d < n_dom && dom_ok; d++)
                if (nodus_witness_domreg_get(w2, dom_ids[d], NULL, &dm,
                                             NULL) != 0 ||
                    dna_domman_hash(&dm, dom_h[d]) != 0)
                    dom_ok = 0;
            if (!dom_ok) break;
        }

        uint64_t gsupply = 0;
        {
            nodus_witness_supply_t sup;
            memset(&sup, 0, sizeof(sup));
            int src = nodus_witness_supply_get(w2, &sup);
            if (src != 0) {
                QGP_LOG_ERROR(LOG_TAG, "supply row unreadable after seeding "
                              "(rc=%d) — ABORT", src);
                break;
            }
            gsupply = sup.genesis_supply;
            if (gsupply != cfg->total_supply_raw) break;
            /* tokenomics-v3 P2 (P2-1): and the reserve reads back as the
             * config's — the committed pool is the one the distribution
             * will pay from. */
            if (sup.reward_pool != gen_reward_pool(cfg)) {
                QGP_LOG_ERROR(LOG_TAG, "%s", "the committed reward pool does "
                              "not read back as the config — ABORT");
                break;
            }
        }

        dna_gman_t m;
        memset(&m, 0, sizeof(m));
        m.manifest_version = DNA_GMAN_VERSION;
        m.genesis_supply_raw = gsupply;
        m.domain_count = (uint16_t)n_dom;
        for (size_t d = 0; d < n_dom; d++) {
            m.domains[d].domain_id = dom_ids[d];
            memcpy(m.domains[d].manifest_hash, dom_h[d], 64);
        }
        m.dist_present = 1;
        m.dist_version = DNA_DIST_VERSION;
        m.target_domain_id = DNA_DOMAIN_CORE;
        m.target_asset_len = 64;               /* native token id: zeros */
        m.source_tag_len = (uint16_t)NODUS_V2_GEN_SOURCE_TAG_LEN;
        memcpy(m.source_tag, NODUS_V2_GEN_SOURCE_TAG,
               NODUS_V2_GEN_SOURCE_TAG_LEN);
        m.source_commit_len = (uint16_t)NODUS_V2_GEN_SRCCOMMIT_LEN;
        memcpy(m.source_commit, source_commit, NODUS_V2_GEN_SRCCOMMIT_LEN);
        memcpy(m.snapshot_root, snap_root, 64);
        m.leaf_count = (uint64_t)plan.n_leaves;
        m.conv_numerator = 1;
        m.conv_denominator = 1;
        m.rounding_mode = DNA_DISTROUND_FLOOR;
        m.excluded_amount = 0;
        m.total_claimable = plan.total_claimable;
        m.claim_start_height = 0;
        m.claim_end_height = UINT64_MAX;
        m.auth_mode = DNA_CLAIMAUTH_DNA_NATIVE;
        m.fee_mode = DNA_CLAIMFEE_NONE;
        m.post_deadline_mode = DNA_POSTDL_RETAIN;

        size_t mlen = 0;
        if (dna_gman_encode(&m, manifest_out, manifest_cap, &mlen) != 0)
            break;

        uint8_t vsh[DNA_VSET_HASH_LEN];
        {
            dna_vset_snapshot_t *s0 = NULL;
            uint32_t sn = 0, sq = 0;
            if (nodus_witness_v2_epoch_authority_for_height(w2, 0, &s0,
                                                            &sn, &sq) != 0 ||
                !s0) {
                dna_vset_free(&s0);
                break;
            }
            /* versions 5 and 6 keep the call they always made; a
             * late-born chain committed a ruleset-2 snapshot, which only
             * the ruleset-explicit hash accepts */
            int hrc = v7 ? dna_vset_hash_ex(s0, DNA_VSET_RULESET_TOPN_V2, vsh)
                         : dna_vset_hash(s0, vsh);
            dna_vset_free(&s0);
            if (hrc != 0) break;
        }
        memcpy(vsh_out, vsh, DNA_VSET_HASH_LEN);
        *manifest_len = mlen;
        rc = 0;
    } while (0);
    gen_plan_free(&plan);
    return rc;
}

/* ── the version-3 derivation ────────────────────────────────────────── */

int nodus_witness_v2_gen_derive_v3(const char *data_path,
                                   const nodus_v2_gen_config_t *cfg,
                                   uint8_t out_chain32[NODUS_V2_GEN_CHAIN_ID_LEN]) {
    if (!data_path || !data_path[0] || !cfg) return -1;

    /* ── 1. The version-3 verdict — every shared rule AND every
     * version-3 rule, before any filesystem or database work. ───────── */
    if (nodus_witness_v2_gen_v3_validate(cfg) != 0) return -1;

    gen_plan_t plan;
    if (gen_plan_build(cfg, &plan) != 0) return -1;

    uint8_t present_commit[NODUS_V2_GEN_SRCCOMMIT_LEN];
    memset(present_commit, 0, sizeof(present_commit));
    int pe = gen_chain_db_scan(data_path, present_commit);
    if (pe < 0) {
        QGP_LOG_ERROR(LOG_TAG, "%s",
            "could not classify the chain databases already in the data "
            "path — refusing to derive (fail closed)");
        gen_plan_free(&plan);
        return -1;
    }
    if (pe == 2) {
        QGP_LOG_ERROR(LOG_TAG, "%s",
            "a FOREIGN chain database is already present in the data path "
            "— refusing to derive. Deriving beside it would leave two "
            "chains and let each node boot a different one.");
        gen_plan_free(&plan);
        return -1;
    }

    /* ── 2. The source binding: the document with chain_id AND app_hash
     * blanked — the genesis apply's INPUT. Computed before the
     * idempotency branch, because "a chain already exists" is a success
     * only if it is THIS config's chain (D4). ──────────────────────── */
    uint8_t source_commit[NODUS_V2_GEN_SRCCOMMIT_LEN];
    if (nodus_witness_v2_gen_v3_source_commit(cfg, source_commit) != 0) {
        gen_plan_free(&plan);
        return -1;
    }

    if (pe == 1) {
        if (memcmp(present_commit, source_commit,
                   NODUS_V2_GEN_SRCCOMMIT_LEN) == 0) {
            QGP_LOG_INFO(LOG_TAG, "%s",
                         "a chain derived from THIS config already exists — "
                         "nothing to derive");
            gen_plan_free(&plan);
            return 0;
        }
        {
            char have[QGP_FP_HEX_BUFFER], want[QGP_FP_HEX_BUFFER];
            qgp_fp_raw_to_hex(present_commit, have);
            qgp_fp_raw_to_hex(source_commit, want);
            QGP_LOG_ERROR(LOG_TAG,
                "the data path already holds a chain built from a DIFFERENT "
                "config — refusing to report success. present "
                "source_commit=%s config source_commit=%s", have, want);
        }
        gen_plan_free(&plan);
        return -1;
    }

    /* ── 3. The distribution snapshot root is computed (and the leaf order
     * re-proved) inside nodus_witness_v2_gen_seed_from_doc, step 6. ──── */

    QGP_LOG_INFO(LOG_TAG, "deriving a cometbft (document version 5) chain: "
                 "%u validators, %zu allocations, %llu raw claimable, %llu "
                 "raw in the treasury pools, %u genesis outputs (%llu raw), "
                 "of %llu total",
                 (unsigned)cfg->n_validators, plan.n_leaves,
                 (unsigned long long)plan.total_claimable,
                 (unsigned long long)plan.treasury_total,
                 (unsigned)cfg->n_genesis_outputs,
                 (unsigned long long)plan.genout_total,
                 (unsigned long long)cfg->total_supply_raw);

    /* ── 4. Provisional database name. The chain id does not exist yet —
     * it is a hash of a document that does not exist until the apply has
     * produced app_hash — so the scratch database is named from the
     * source commit and RENAMED once the id is known. The provisional
     * value never reaches a stored byte; the post-conditions check it. */
    uint8_t prov_full[64], prov16[16];
    if (qgp_sha3_512(source_commit, sizeof(source_commit), prov_full) != 0) {
        gen_plan_free(&plan);
        return -1;
    }
    memcpy(prov16, prov_full, 16);

    /* A MUTABLE copy: app_hash and chain_id are OUTPUTS of this
     * derivation and the caller's config is const. The allocation array
     * is shared by pointer and is never written through. */
    nodus_v2_gen_config_t *work = calloc(1, sizeof(*work));
    nodus_witness_t *w2 = calloc(1, sizeof(*w2));
    if (!work || !w2) {
        free(work);
        free(w2);
        gen_plan_free(&plan);
        return -1;
    }
    memcpy(work, cfg, sizeof(*work));
    w2->cached_committee_epoch_start = UINT64_MAX;

    int pn = snprintf(w2->data_path, sizeof(w2->data_path), "%s/v2gen.tmp",
                      data_path);
    if (pn < 0 || (size_t)pn >= sizeof(w2->data_path)) {
        QGP_LOG_ERROR(LOG_TAG,
            "data path too long (%zu bytes) to form a scratch directory "
            "within %zu — refusing to derive rather than clearing a "
            "truncated path", strlen(data_path), sizeof(w2->data_path));
        free(work);
        free(w2);
        gen_plan_free(&plan);
        return -1;
    }
    nodus_witness_v2_scratch_clear(w2->data_path);   /* crashed prior attempt */
    if (mkdir(w2->data_path, 0700) != 0 && errno != EEXIST) {
        free(work);
        free(w2);
        gen_plan_free(&plan);
        return -1;
    }

    char prov_path[600];
    {
        char hex[33];
        for (int i = 0; i < 16; i++)
            snprintf(hex + i * 2, 3, "%02x", prov16[i]);
        snprintf(prov_path, sizeof(prov_path), "%s/witness_%s.db",
                 w2->data_path, hex);
    }

    uint8_t  chain32[NODUS_V2_GEN_CHAIN_ID_LEN];
    uint8_t *doc = NULL;
    size_t   doc_len = 0;
    int ok = -1;
    do {
        if (nodus_witness_create_chain_db(w2, prov16) != 0) break;
        /* Mark the handle a Ledger V2 chain BEFORE any validator-set
         * seeding. THE ORDER IS THE POINT: the writer guard that clamps
         * an active set to NODUS_V2_ACTIVE_SET_MAX is gated on
         * v2_successor (nodus_witness_vset.c), and
         * nodus_witness_vset_commit_genesis seeds the epoch-0/E snapshots
         * through that guard. Set the flag after seeding and the genesis
         * snapshots seed UNCAPPED — committed, and wrong. (This rule was
         * stated at step 4 of the deleted version-2 derivation; it is
         * this function's own now.) */
        w2->v2_successor = 1;
        /* R3 W3 (D-17 rev 10 (8)) — S14 FIRST, THEN THE LEDGER GENESIS.
         *
         * W2 built the ledger at S12 and climbed to S14 only afterwards,
         * because the ledger's genesis runs every registered runtime's
         * `state_init` hook (nodus_witness_domreg.c:326-340, generic
         * dispatch, no domain branch), and the CORE hook —
         * `nodus_rt_core_state_init`, nodus_witness_v2_pools.c — gated
         * itself on an equality list of schema versions that stopped at
         * S12: at S14 it returned -1 with no diagnosis, and that gate
         * belonged to the LIVE legacy lane, so W2 could not widen it
         * (D-17 rev 7 (7)). W3 widens it in the SAME commit
         * (nodus_witness_v2_pools.c, `nodus_rt_core_state_init` and
         * `nodus_witness_v2_pools_startup_check`) and narrows
         * `nodus_witness_v2_genesis_cmt`'s own gate back to S14 alone
         * (nodus_witness_v2_apply.c) — the three edits are one change.
         * With the pool gate now accepting S15 (tokenomics-v3 P1 moved
         * it from S14), there is no longer a reason to defer the climb:
         * the database migrates to S15 HERE, before
         * `nodus_chain_config_db_migrate`, the seeder or any genesis
         * step runs, exactly the order every other schema rung in this
         * derivation uses (migrate first, then act on it).
         * `nodus_witness_db_migrate_v2s15` cascades through S14, S13 and
         * S12 on its own (nodus_witness_v2_schema.c), so a freshly
         * created database reaches S15 in this one call.
         * tokenomics-v3 P2 moves the live rung S15 -> S16 (the reward
         * pool column and the two reward tables);
         * `nodus_witness_db_migrate_v2s16` cascades through S15 the same
         * way. Nodus EVM moves it S16 -> S17 (the EVM tables, empty, and the
         * CORE EVM reserve row at 0 — nothing a generation-1 genesis
         * root reads, so the genesis is byte-identical); the S17 rung
         * cascades through S16. HF-6 3a moves it S17 -> S18 (the empty
         * v2_validator_roles; no genesis step writes or reads it — it is
         * on the must_be_empty list of gen_seed_state); the S18 rung
         * cascades through S17. HF-7 P1b moves it S18 -> S19 (the empty
         * v2_replay, its index and the NULL v2_domain_heads.last_upd_hash;
         * no genesis step writes or reads them — v2_replay is on the
         * must_be_empty list of gen_seed_state); the S19 rung cascades
         * through S18. HF-9 moves it S19 -> S20 (the supply running
         * totals, seeded from the then-empty utxo_set and registry; the
         * supply check this derivation runs reads them); the S20 rung
         * cascades through S19. */
        /* Z-07 (HF-11 P1): steps 4b-6 — the schema ladder, the chain
         * config table, the SYSTEM seed, the authority snapshots, the
         * registry, the supply read-back and the genesis manifest — are
         * ONE function, nodus_witness_v2_gen_seed_from_doc, which a
         * joiner's bundle adopt calls on the document it carries. */
        uint8_t mbytes[NODUS_V2_GEN_MANIFEST_MAX];
        size_t  mlen = 0;
        uint8_t vsh[DNA_VSET_HASH_LEN];
        if (nodus_witness_v2_gen_seed_from_doc(w2, cfg, mbytes, sizeof(mbytes),
                                               &mlen, vsh) != 0) break;

        /* ── 7. THE COMET GENESIS APPLY. No height-0 block row; the
         * ledger's global root comes back as the document's app_hash. */
        uint8_t global_root[64];
        if (nodus_witness_v2_genesis_cmt_gen(
                w2, nodus_witness_v2_gen_birth_generation(cfg), vsh, mbytes,
                mlen, global_root) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "cometbft genesis FAILED");
            break;
        }

        /* ── 8. Complete the document: app_hash, then the chain id over
         * the completed document with its own id blanked. ORDER IS THE
         * SPEC for versions 5 and 6 — app_hash is inside their chain-id
         * preimage and outside the source-commit one. A version-7
         * document's chain id leaves app_hash OUT (plan D1, D8 step 10):
         * it was fixed before the derivation (the validator ids hang on
         * it), and recomputing it over the completed document must give
         * the same bytes — checked below, never assumed. */
        memcpy(work->app_hash, global_root, NODUS_V2_GEN_APP_HASH_LEN);
        memset(work->chain_id, 0, NODUS_V2_GEN_CHAIN_ID_LEN);
        if (nodus_witness_v2_gen_chain_id(work, chain32) != 0) break;
        if (cfg->config_version == NODUS_V2_GEN_CONFIG_VERSION_V7) {
            uint8_t before[NODUS_V2_GEN_CHAIN_ID_LEN];
            if (nodus_witness_v2_gen_chain_id(cfg, before) != 0 ||
                memcmp(before, chain32, sizeof(before)) != 0) {
                QGP_LOG_ERROR(LOG_TAG, "%s", "the version-7 chain id changed "
                              "between the derivation's start and the "
                              "completed document — ABORT");
                break;
            }
        }
        memcpy(work->chain_id, chain32, NODUS_V2_GEN_CHAIN_ID_LEN);

        if (nodus_witness_v2_gen_v3_encode(work, &doc, &doc_len) != 0) break;

        /* R3 W3 (D-17 rev 10 (8)) — the separate "climb to S14 after the
         * genesis" step that used to live here is GONE: the database is
         * already at S14 (migrated before step 4), so `cmt_state` has
         * been a valid table since before the ledger genesis ran, and
         * the document is stored directly below. What the S14 rung
         * demands of the database and why the three dropped v2_blocks
         * columns lose nothing (nodus_witness_v2_schema.c:1412-1590) is
         * unchanged by moving the call earlier — a migration's
         * post-conditions do not depend on how many other statements ran
         * before it in the same transaction sequence. */

        /* ── 9. Store the COMPLETED document under the reference's own
         * key (node/setup.go:551, saveGenesisDoc :606-611). `stateKey` is
         * NOT written: the State is made on the node's first start
         * (:581 LoadFromDBOrGenesisDoc), which is package C1c's. */
        {
            nodus_cmt_store_t s;
            if (nodus_cmt_store_init(&s, w2->db, false) != CMT_OK) break;
            int srv = nodus_cmt_store_set(&s, /*state_table=*/true,
                                          NODUS_V2_GEN_GENESIS_DOC_KEY,
                                          doc, doc_len);
            nodus_cmt_store_release(&s);
            if (srv != CMT_OK) {
                QGP_LOG_ERROR(LOG_TAG, "%s", "the genesis document could not "
                              "be stored — ABORT");
                break;
            }
        }

        /* ── 10. Post-conditions ─────────────────────────────────────
         *
         * ALL OF THEM RUN AT THE LIVE RUNG (S19 since HF-7 P1b; S16 from
         * tokenomics-v3 P2, S17 from the Nodus EVM, S18 from HF-6
         * sub-slice 3a), and that is
         * checked, not assumed. A grep for
         * `nodus_witness_db_schema_version(` over nodus/src/witness finds
         * every schema-version GATE in the tree (re-derived for
         * tokenomics-v3 P4; the W3 list that stood here named the
         * old-lane sync2 block server, deleted by R3 W4). The migration
         * ladder inside nodus_witness_v2_schema.c reads its own starting
         * version at every rung and gates nothing else; excluding it,
         * the gates are, by function (tokenomics-v3 P4 deleted the
         * version-2 engine genesis and the legacy-lane block apply, the
         * two S9-S12 gates this list used to carry):
         *   v2_apply_block_body                 (Comet-lane block apply,
         *                                        S16, S17, S18 or S19)
         *   nodus_witness_v2_genesis_cmt        (this lane's genesis, S16,
         *                                        S17, S18 or S19)
         *   nodus_witness_v2_pools_startup_check
         *   nodus_rt_core_state_init            (nodus_witness_v2_pools.c)
         *   nodus_witness_v2_preflight          (the equality gate)
         * None of them is on the path of anything below:
         * nodus_witness_v2_supply_check dispatches nodus_rt_core_invariant
         * (nodus_witness_v2_claims.c:868), nodus_validator_get
         * (nodus_witness_validator.c:197) and
         * nodus_witness_v2_bundle_persist
         * (nodus_witness_v2_bundle.c:313) are all plain queries with no
         * version gate. */

        /* (a) NO genesis block row — of any height. This is also what
         * makes the three columns the S14 rung dropped above carry no
         * committed value. */
        {
            sqlite3_int64 n_blk = -1;
            if (gen_count(w2->db, "SELECT COUNT(*) FROM v2_blocks",
                          &n_blk) != 0 || n_blk != 0) {
                QGP_LOG_ERROR(LOG_TAG, "v2_blocks holds %lld rows after a "
                              "cometbft genesis — ABORT", (long long)n_blk);
                break;
            }
        }

        /* (b) The stored row IS the document, it decodes STRICTLY, its
         * chain_id recomputes to itself, and its Comet rows still equal
         * the derived ones (v3_validate re-run on the DECODED config —
         * so a storage layer that mangled a byte cannot pass). */
        {
            uint8_t *back = NULL;
            size_t   blen = 0;
            if (gen_v3_load_doc(w2, &back, &blen) != 0) {
                QGP_LOG_ERROR(LOG_TAG, "%s", "the genesis document does not "
                              "read back — ABORT");
                break;
            }
            int same = (blen == doc_len && memcmp(back, doc, doc_len) == 0);
            nodus_v2_gen_config_t *dec = calloc(1, sizeof(*dec));
            nodus_v2_gen_alloc_t  *dec_allocs = NULL;
            int good = 0;
            if (same && dec &&
                nodus_witness_v2_gen_v3_decode(back, blen, dec,
                                               &dec_allocs) == 0) {
                uint8_t again[NODUS_V2_GEN_CHAIN_ID_LEN];
                good = (nodus_witness_v2_gen_chain_id(dec, again) == 0 &&
                        memcmp(again, chain32,
                               NODUS_V2_GEN_CHAIN_ID_LEN) == 0 &&
                        memcmp(dec->chain_id, chain32,
                               NODUS_V2_GEN_CHAIN_ID_LEN) == 0 &&
                        memcmp(dec->app_hash, global_root,
                               NODUS_V2_GEN_APP_HASH_LEN) == 0 &&
                        nodus_witness_v2_gen_v3_validate(dec) == 0);
            }
            free(dec_allocs);
            free(dec);
            /* (c) The provisional id must not have leaked into the stored
             * document. It is a name for a file, never an identity. */
            if (good && gen_v3_contains(back, blen, prov16, sizeof(prov16))) {
                QGP_LOG_ERROR(LOG_TAG, "%s", "the provisional database id "
                              "appears inside the stored genesis document — "
                              "ABORT");
                good = 0;
            }
            free(back);
            if (!good) {
                QGP_LOG_ERROR(LOG_TAG, "%s", "the stored genesis document is "
                              "not the one this derivation produced — ABORT");
                break;
            }
        }
        if (gen_v3_contains(mbytes, mlen, prov16, sizeof(prov16))) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "the provisional database id "
                          "appears inside the committed manifest — ABORT");
            break;
        }

        /* (d) The ledger post-conditions (carried over unchanged from
         * the deleted version-2 derivation): spendable value EXACTLY the
         * document's genesis outputs (general multisig, v5 — the former
         * "no UTXO at genesis" rule, restated as an exact count AND an
         * exact sum, after the genesis apply too), the whole reserve
         * claimable, exactly the configured bond, every committed
         * validator row writable-shaped (L2-F4 at the committed-row
         * level), and the conservation equation balancing (L2-F1, the
         * producer half). */
        sqlite3_int64 n_utxo = -1, s_utxo = -1;
        if (gen_count(w2->db, "SELECT COUNT(*) FROM utxo_set",
                      &n_utxo) != 0 ||
            gen_count(w2->db, "SELECT COALESCE(SUM(amount),0) FROM utxo_set",
                      &s_utxo) != 0 ||
            n_utxo != (sqlite3_int64)cfg->n_genesis_outputs ||
            s_utxo < 0 || (uint64_t)s_utxo != plan.genout_total) {
            QGP_LOG_ERROR(LOG_TAG, "a genesis holds %lld UTXOs / %lld raw, "
                          "the document %u genesis outputs / %llu raw — "
                          "ABORT", (long long)n_utxo, (long long)s_utxo,
                          (unsigned)cfg->n_genesis_outputs,
                          (unsigned long long)plan.genout_total);
            break;
        }
        {
            sqlite3_stmt *st = NULL;
            sqlite3_int64 remaining = -1;
            if (sqlite3_prepare_v2(w2->db,
                    "SELECT COALESCE(SUM(remaining), -1) FROM v2_dist_state",
                    -1, &st, NULL) != SQLITE_OK)
                break;
            int rc = sqlite3_step(st);
            if (rc == SQLITE_ROW) remaining = sqlite3_column_int64(st, 0);
            sqlite3_finalize(st);
            if (rc != SQLITE_ROW || remaining < 0 ||
                (uint64_t)remaining != plan.total_claimable) {
                QGP_LOG_ERROR(LOG_TAG, "claim reserve %lld != claimable "
                              "%llu — ABORT", (long long)remaining,
                              (unsigned long long)plan.total_claimable);
                break;
            }
        }
        if (cfg->config_version != NODUS_V2_GEN_CONFIG_VERSION_V7) {
            sqlite3_int64 bonded = -1;
            if (gen_count(w2->db,
                    "SELECT COALESCE(SUM(self_stake),0) FROM validators",
                    &bonded) != 0) break;
            if ((uint64_t)bonded != plan.stake_total) {
                QGP_LOG_ERROR(LOG_TAG, "committed self-stake %lld != %llu "
                              "— ABORT", (long long)bonded,
                              (unsigned long long)plan.stake_total);
                break;
            }
        } else {
            /* C-6 (plan §13): the version-7 rows are id-keyed and split
             * the stake — bond (self_stake) plus the self-delegation
             * (total_delegated, and the delegations table) must add up to
             * the document's stake, and each validator is looked up by its
             * validator_id, never by SHA3-512(0x02 || pubkey). */
            sqlite3_int64 own = -1, deleg_col = -1, deleg_rows = -1;
            if (gen_count(w2->db,
                    "SELECT COALESCE(SUM(self_stake),0) FROM validators",
                    &own) != 0 ||
                gen_count(w2->db,
                    "SELECT COALESCE(SUM(total_delegated),0) FROM validators",
                    &deleg_col) != 0 ||
                gen_count(w2->db,
                    "SELECT COALESCE(SUM(amount),0) FROM delegations",
                    &deleg_rows) != 0) break;
            if (deleg_col != deleg_rows ||
                (uint64_t)own + (uint64_t)deleg_col != plan.stake_total) {
                QGP_LOG_ERROR(LOG_TAG, "committed bond %lld + self-delegation "
                              "%lld (delegation rows %lld) != the document's "
                              "stake %llu — ABORT", (long long)own,
                              (long long)deleg_col, (long long)deleg_rows,
                              (unsigned long long)plan.stake_total);
                break;
            }
        }
        {
            int bad = 0;
            for (uint16_t i = 0; i < cfg->n_validators && !bad; i++) {
                if (cfg->config_version == NODUS_V2_GEN_CONFIG_VERSION_V7) {
                    uint8_t vid[NODUS_V2_VALIDATOR_ID_LEN];
                    nodus_v2_validator_row_t *row = calloc(1, sizeof(*row));
                    if (!row ||
                        dna_validator_id_migrated(vid, chain32,
                                cfg->validators[i].pubkey) != 0 ||
                        nodus_validator_v2_get(w2, vid, row) != 0 ||
                        !nodus_witness_v2_epoch_val_rec_ok(&row->rec) ||
                        memcmp(row->owner_fp, cfg->validators[i].owner,
                               NODUS_V2_OWNER_FP_LEN) != 0 ||
                        memcmp(row->rec.pubkey, cfg->validators[i].pubkey,
                               DNAC_PUBKEY_SIZE) != 0)
                        bad = 1;
                    free(row);
                } else {
                    dnac_validator_record_t got;
                    if (nodus_validator_get(w2, cfg->validators[i].pubkey,
                                            &got) != 0 ||
                        !nodus_witness_v2_epoch_val_rec_ok(&got))
                        bad = 1;
                }
            }
            if (bad) {
                QGP_LOG_ERROR(LOG_TAG, "%s", "a COMMITTED validator row is "
                              "not writable-shaped — ABORT (L2-F4)");
                break;
            }
        }
        if (nodus_witness_v2_supply_check(w2) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "the supply equation does not "
                          "balance on the derived chain — ABORT");
            break;
        }

        /* ── 12. The genesis bundle, persisted while the base tables
         * still hold their exact genesis-time bytes. The PRODUCER side
         * reads the committed manifest and the five base tables
         * (six before the root-layout round dropped epoch_state) — never
         * the height-0 block row — so it is carried unchanged here.
         *
         * Since R3 W3, `nodus_witness_v2_bundle_apply`
         * (nodus_witness_v2_bundle.c) runs `nodus_witness_v2_
         * genesis_cmt` on a version-3 chain — never the version-2
         * engine genesis this comment used to warn about — and requires
         * BOTH the stored document's `chain_id` to
         * equal the joiner's pin AND its `app_hash` to equal the root
         * that call just computed from the tables the joiner DERIVED
         * (nodus_witness_v2_bundle_apply, via
         * nodus_witness_v2_gen_seed_from_doc since Z-07), and its own
         * serialization to equal the received frame byte for byte: a
         * bundle whose tables were tampered but whose document still
         * hashes to the pin is refused there, not silently adopted. The
         * obligation this
         * comment used to name (C1c/W3 routing the Comet lane's bundle
         * apply through the version-3 genesis) is CLOSED.
         */
        if (nodus_witness_v2_bundle_persist(w2) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "%s",
                          "genesis bundle persistence FAILED — ABORT");
            break;
        }

        /* ── 13. Land the real name — rename only after a COMPLETE
         * derivation. The FILE NAME is a selection convention; the
         * identity is the document's chain_id (D-18 rev 4). */
        sqlite3_close(w2->db);
        w2->db = NULL;
        char real_path[600];
        {
            char hex[33];
            for (int i = 0; i < 16; i++)
                snprintf(hex + i * 2, 3, "%02x", chain32[i]);
            snprintf(real_path, sizeof(real_path), "%s/witness_%s.db",
                     data_path, hex);
        }
        if (rename(prov_path, real_path) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "rename to %s failed: %s", real_path,
                          strerror(errno));
            break;
        }

        /* ── O16A — THE PARTIAL-WIPE MARKER IS NOT WRITTEN HERE. It means
         * "this node completed a normal boot with a chain", and this
         * builder creates only ONE of the three databases the gate
         * (nodus_server_check_partial_wipe) requires all-present; a
         * marker written here fails the next start of a freshly
         * provisioned host, whose printed remedy deletes the chain just
         * derived. The write lives in nodus_server_init
         * (nodus/docs/BOOTSTRAP.md, "Who writes .witness_db_seen"). This
         * note moved here from the deleted version-2 derivation, where
         * the original defect was found. */

        if (out_chain32)
            memcpy(out_chain32, chain32, NODUS_V2_GEN_CHAIN_ID_LEN);
        QGP_LOG_INFO(LOG_TAG, "cometbft (document version 5) chain "
                     "derived: %s "
                     "(reserve=%llu raw across %zu claim leaves, "
                     "bonded=%llu)", real_path,
                     (unsigned long long)plan.total_claimable,
                     plan.n_leaves,
                     (unsigned long long)plan.stake_total);
        ok = 0;
    } while (0);

    free(doc);
    if (w2->db) { sqlite3_close(w2->db); w2->db = NULL; }
    nodus_witness_v2_scratch_clear(w2->data_path);   /* nothing partial */
    free(w2);
    free(work);
    gen_plan_free(&plan);
    return ok;
}
