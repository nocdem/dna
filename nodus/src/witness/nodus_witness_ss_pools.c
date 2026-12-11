/**
 * @file nodus_witness_ss_pools.c
 * @brief State sync SS-4: pool note-tree rebuild and nullifier-log check.
 *        Contract: nodus_witness_ss_pools.h.
 */

#include "witness/nodus_witness_ss_pools.h"
#include "witness/nodus_witness_v2_pools.h"
#include "witness/nodus_witness_v2_schema.h"

#include "crypto/utils/qgp_log.h"
#include "crypto/zk/field_goldilocks.h"
#include "crypto/zk/shielded_tree.h"

#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LOG_TAG "W_SS_POOLS"

#define DEPTH SHIELDED_TREE_DEPTH
#define LANES SHIELDED_TREE_LANES

static void lanes_to_be(const uint64_t lanes[LANES],
                        uint8_t out[DNA_POOL_NOTE_LEN]) {
    for (int l = 0; l < LANES; l++) {
        uint64_t v = lanes[l];
        for (int i = 7; i >= 0; i--) {
            out[l * 8 + i] = (uint8_t)(v & 0xff);
            v >>= 8;
        }
    }
}

/* @return 0 canonical, -1 a lane >= the field modulus */
static int be_to_lanes(const uint8_t in[DNA_POOL_NOTE_LEN],
                       uint64_t lanes[LANES]) {
    for (int l = 0; l < LANES; l++) {
        uint64_t v = 0;
        for (int i = 0; i < 8; i++) v = (v << 8) | in[l * 8 + i];
        if (v >= GOLDILOCKS_P) return -1;
        lanes[l] = v;
    }
    return 0;
}

static void set_detail(char *d, size_t cap, const char *fmt, unsigned dom,
                       unsigned pool, const char *what) {
    if (d && cap) snprintf(d, cap, fmt, dom, pool, what);
}

/* one pool: rebuild its note tree from the rows */
static int verify_pool(nodus_witness_t *R, uint32_t dom, uint32_t pool,
                       char *detail, size_t cap) {
    nodus_v2_pool_state_t st;
    memset(&st, 0, sizeof(st));
    if (nodus_witness_v2_pool_load(R, dom, pool, &st) != 0) {
        set_detail(detail, cap, "pool (%u,%u): %s", dom, pool,
                   "load / frontier / root / counters do not verify");
        return 1;
    }
    shielded_tree_t *t = calloc(1, sizeof(*t));
    if (!t) return -1;
    if (shielded_tree_init(t) != SHIELDED_TREE_OK) { free(t); return -1; }
    sqlite3_stmt *q = NULL;
    int ret = -1;
    if (sqlite3_prepare_v2(R->db, "SELECT position, commitment FROM "
            "v2_pool_notes WHERE domain_id = ?1 AND pool_id = ?2 ORDER BY "
            "position ASC", -1, &q, NULL) != SQLITE_OK) goto out;
    sqlite3_bind_int64(q, 1, (sqlite3_int64)dom);
    sqlite3_bind_int64(q, 2, (sqlite3_int64)pool);
    uint64_t expect = 0;
    int rc;
    while ((rc = sqlite3_step(q)) == SQLITE_ROW) {
        uint64_t lanes[LANES];
        if ((uint64_t)sqlite3_column_int64(q, 0) != expect ||
            sqlite3_column_type(q, 1) != SQLITE_BLOB ||
            sqlite3_column_bytes(q, 1) != DNA_POOL_NOTE_LEN ||
            be_to_lanes(sqlite3_column_blob(q, 1), lanes) != 0) {
            set_detail(detail, cap, "pool (%u,%u): %s", dom, pool,
                       "a note row is out of position or non-canonical");
            ret = 1;
            goto out;
        }
        if (shielded_tree_append(t, lanes, NULL) != SHIELDED_TREE_OK) {
            set_detail(detail, cap, "pool (%u,%u): %s", dom, pool,
                       "the note tree refused an append");
            ret = 1;
            goto out;
        }
        expect++;
    }
    if (rc != SQLITE_DONE) goto out;
    if (expect != st.note_count) {
        set_detail(detail, cap, "pool (%u,%u): %s", dom, pool,
                   "the note rows are fewer or more than note_count");
        ret = 1;
        goto out;
    }
    uint64_t root[LANES];
    uint8_t root_be[DNA_POOL_NOTE_LEN];
    if (shielded_tree_root(t, root) != SHIELDED_TREE_OK) goto out;
    lanes_to_be(root, root_be);
    if (memcmp(root_be, st.note_root, DNA_POOL_NOTE_LEN) != 0) {
        set_detail(detail, cap, "pool (%u,%u): %s", dom, pool,
                   "the note tree rebuilt from the rows has another root "
                   "than the stored note_root");
        ret = 1;
        goto out;
    }
    /* the persisted frontier = the rebuilt filled-subtree digests (level i
     * holds filled[i] iff bit i of the count is set, zero otherwise) */
    uint8_t want[DEPTH][DNA_POOL_NOTE_LEN];
    memset(want, 0, sizeof(want));
    for (unsigned i = 0; i < DEPTH; i++)
        if ((t->next_index >> i) & 1u) lanes_to_be(t->filled[i], want[i]);
    if (memcmp(want, st.frontier, sizeof(want)) != 0) {
        set_detail(detail, cap, "pool (%u,%u): %s", dom, pool,
                   "the stored frontier differs from the rebuilt one");
        ret = 1;
        goto out;
    }
    ret = 0;
out:
    if (q) sqlite3_finalize(q);
    shielded_tree_free(t);
    free(t);
    return ret;
}

int nodus_ss_pools_verify(nodus_witness_t *R, char *detail, size_t detail_cap) {
    if (!R || !R->db) return -1;
    /* nodus_witness_v2_pools_startup_check returns 0 WITHOUT checking when
     * the schema version is not in its own accepted list; a restore must not
     * pass on that silence. Restore databases are S22 (a version in the
     * list); any other version is refused here until this check is
     * re-derived for it. */
    uint32_t ver = 0;
    if (nodus_witness_db_schema_version(R, &ver) != 0 ||
        ver != NODUS_V2_SCHEMA_VERSION_S22) {
        if (detail && detail_cap)
            snprintf(detail, detail_cap, "schema version %u: the nullifier "
                     "replay is verified only on S22", (unsigned)ver);
        return -1;
    }
    sqlite3_stmt *st = NULL;
    uint32_t doms[64], pools[64];
    size_t n = 0;
    if (sqlite3_prepare_v2(R->db, "SELECT domain_id, pool_id FROM v2_pools "
            "ORDER BY domain_id ASC, pool_id ASC", -1, &st, NULL) != SQLITE_OK)
        return -1;
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        if (n >= 64) {
            sqlite3_finalize(st);
            if (detail && detail_cap)
                snprintf(detail, detail_cap, "more than 64 pools");
            return 1;
        }
        doms[n] = (uint32_t)sqlite3_column_int64(st, 0);
        pools[n] = (uint32_t)sqlite3_column_int64(st, 1);
        n++;
    }
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) return -1;
    for (size_t i = 0; i < n; i++) {
        int r = verify_pool(R, doms[i], pools[i], detail, detail_cap);
        if (r != 0) return r;
    }
    /* the nullifier logs: every NDS.PNUL.v1 step replayed in order */
    if (nodus_witness_v2_pools_startup_check(R) != 0) {
        if (detail && detail_cap)
            snprintf(detail, detail_cap, "the pool nullifier log or note-table "
                     "shape does not verify against the stored roots");
        return 1;
    }
    return 0;
}
