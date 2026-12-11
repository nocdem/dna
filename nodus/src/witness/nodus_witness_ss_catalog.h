/**
 * @file nodus_witness_ss_catalog.h
 * @brief State sync SS-1 (catalog part) — the frozen table / column catalog
 *        of the witness ledger database, compiled into the binary.
 *
 * Governing plan: docs/plans/approved/2026-12-10-statesync.md §3.1 (classes),
 * §3.2 (catalog), §3.4 (the residual-column check, obligation U-1) and §5.1
 * item 1 (storage class, nullability and a length bound for every streamed
 * column — revision 1, blue team rows A-3 / B-4).
 *
 * WHAT THIS IS. Pure constant data plus lookups: no SQLite, no allocation,
 * no clock. Nothing in the node reads it yet (the producer, the stream
 * encoder and the restore path are later packages); its tests are
 * tests/test_ss_catalog.c (T-CAT) and tests/test_ss_residual.c (T-RES).
 *
 * CLASSES (§3.1)
 *   A   covered by a state root and shipped; restore recomputes the root.
 *   A*  shipped, bound by a committed digest rather than a root leg
 *       (v2_attendance only).
 *   B   read by execution, covered by no root, not derivable — a hard
 *       fork. NONE is catalogued: a B table would be listed here with its
 *       own operator decision.
 *   C   rebuilt at restore from rooted rows or light-verified headers;
 *       never taken from the wire.
 *   D   not read by block execution or block validity; excluded.
 *
 * COLUMN ROLES (the residual-column rule of §3.4 (c): DDL columns minus the
 * columns a root reads = residual; each residual is unread, constant or
 * derivable)
 *   LEAF        read by the table's root / leaf computation and by the
 *               table's execution readers; streamed.
 *   BOUND       streamed; not hashed into the leaf itself but bound to a
 *               leaf column that is (node_pk by node_fp, snapshot_blob by
 *               snapshot_hash, manifest by manifest_hash).
 *   CONST       not streamed; restore writes the catalogued constant.
 *   DCOL        D-column (K24 list, plan §5.1.2): not streamed; restore
 *               writes a canonical filler. Whether a reader makes it more
 *               than D is decided by T-RES before any filler is chosen.
 *   DERIVED     not streamed; a function of streamed rows or of a streamed
 *               column of the same row.
 *   OPEN        residual column the plan does NOT settle: not streamed
 *               here, not proven unread. Each is a §3.4 (c) item that SS-1
 *               must close or report (the catalog never calls it D).
 *   UNSTREAMED  a column of a class C / D table: the table's class decides.
 *
 * LENGTHS. For a streamed BLOB / TEXT column the catalog states one of:
 *   EXACT    the reader or writer fixes the length (source cited in the
 *            .c file);
 *   MAX      a bound derived from the legitimate writer's own ceiling;
 *   PENDING  not yet fixed. NO catalog column is PENDING any more: every
 *            bound is taken from the code that writes the column (see the
 *            .c file), and test_ss_catalog pins the pending set as EMPTY.
 *            The kind and its sentinel NSS_LEN_PENDING_SS0 (UINT32_MAX,
 *            never a usable limit) stay in the type only because
 *            nodus/tools/ss0_measure.c (outside the state sync whitelist
 *            of the change that emptied the set) still sets the decoder's
 *            `pending_len_cap`; a column that were ever PENDING again is
 *            refused by the decoder unless the host sets that cap.
 * A sanity cap that is not a legitimate-writer bound (for example
 * DNA_V2_TOKEN_STR_MAX = 1024) is NOT promoted to a bound.
 *
 * Copyright (c) 2026 nocdem — SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_WITNESS_SS_CATALOG_H
#define NODUS_WITNESS_SS_CATALOG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Table class (plan §3.1). */
typedef enum {
    NSS_CLASS_A = 1,
    NSS_CLASS_ASTAR,
    NSS_CLASS_B,        /* none catalogued — a B table is a hard-fork item */
    NSS_CLASS_C,
    NSS_CLASS_D
} nodus_ss_class_t;

/** Column role (see the header comment). */
typedef enum {
    NSS_ROLE_LEAF = 1,
    NSS_ROLE_BOUND,
    NSS_ROLE_CONST,
    NSS_ROLE_DCOL,
    NSS_ROLE_DERIVED,
    NSS_ROLE_OPEN,
    NSS_ROLE_UNSTREAMED
} nodus_ss_role_t;

/** The AD-1 type byte a streamed column may carry (INTEGER, BLOB, TEXT). */
typedef enum {
    NSS_ST_NONE = 0,    /* not a streamed column                           */
    NSS_ST_INTEGER,
    NSS_ST_BLOB,
    NSS_ST_TEXT
} nodus_ss_storage_t;

typedef enum {
    NSS_LEN_NONE = 0,   /* INTEGER, or not streamed                        */
    NSS_LEN_EXACT,
    NSS_LEN_MAX,
    NSS_LEN_PENDING     /* placeholder, SS-0 items (7) / (8)               */
} nodus_ss_len_kind_t;

/** The placeholder carried by every NSS_LEN_PENDING column. */
#define NSS_LEN_PENDING_SS0  UINT32_MAX

/** Where the table lives (T-CAT's "vice versa" direction depends on it). */
typedef enum {
    NSS_PRESENT_FRESH = 1,  /* on every freshly derived version-3 chain at
                             * schema S22                                  */
    NSS_PRESENT_LAZY,       /* created lazily by a feature path; may or may
                             * not be on a fresh chain                     */
    NSS_PRESENT_TRANSIENT,  /* a migration's scratch table; must be gone   */
    NSS_PRESENT_OTHER_DB    /* another module's database (DHT / channel /
                             * media / light store); columns not listed    */
} nodus_ss_presence_t;

typedef struct {
    const char          *name;
    nodus_ss_role_t      role;
    nodus_ss_storage_t   storage;      /* streamed columns only            */
    bool                 nullable;     /* streamed columns only            */
    nodus_ss_len_kind_t  len_kind;     /* BLOB / TEXT streamed columns     */
    uint32_t             len;          /* EXACT / MAX; PENDING_SS0 else    */
    const char          *note;         /* mandatory unless role is LEAF /
                                        * UNSTREAMED                       */
} nodus_ss_col_t;

typedef struct {
    const char            *name;
    nodus_ss_class_t       cls;
    nodus_ss_presence_t    presence;
    const char            *reason;     /* one line, mandatory               */
    const nodus_ss_col_t  *cols;       /* NULL for NSS_PRESENT_OTHER_DB     */
    size_t                 ncols;
} nodus_ss_table_t;

/** Number of catalogued tables. */
size_t nodus_ss_catalog_table_count(void);

/** The i-th table (catalog order), NULL out of range. */
const nodus_ss_table_t *nodus_ss_catalog_table_at(size_t i);

/** Table by exact name, NULL if absent from the catalog. */
const nodus_ss_table_t *nodus_ss_catalog_find(const char *name);

/** Column by exact name within `t`, NULL if absent. */
const nodus_ss_col_t *nodus_ss_catalog_find_col(const nodus_ss_table_t *t,
                                                const char *name);

/** True for the roles whose values are written into the stream (LEAF and
 *  BOUND) — the columns that need a storage class, nullability and a
 *  length bound. */
bool nodus_ss_role_is_streamed(nodus_ss_role_t role);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_SS_CATALOG_H */
