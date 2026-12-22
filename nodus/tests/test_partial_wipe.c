/**
 * Nodus — the start-up check on a lost chain database, and its marker
 *
 * server/nodus_partial_wipe.c; governing record docs/plans/approved/
 * 2026-12-22-new-dht-kademlia.md 9.2 (R23). Replaces the test of the former
 * rule "nodus.db, channels.db and the chain database all present or all
 * absent": of the three only the chain database is looked at now.
 *
 * Proves
 *   1  the verdict for every state of the data directory: no marker (any
 *      files); marker and chain database (the witness's own name rule: 32
 *      lowercase hex digits); marker without one, with and without
 *      the old DHT's files and dht.db; the interrupted first download; only the
 *      -wal / -shm files of a chain database; a missing dht.db is no reason to
 *      refuse;
 *   2  "the marker could not be read" and "the directory could not be read"
 *      refuse, and are told apart from "no marker";
 *   3  the refusal is ONE line on standard error that names what is missing,
 *      that the node will not start, and the two ways out;
 *   4  nodus_server_write_genesis_marker answers 0 only when the file is there;
 *   5  core refuses before it opens or creates anything, and so does the
 *      storage program (nodus_dht_ipc_open);
 *   6  core writes the marker when its chain is open although nodus.db and
 *      channels.db do not exist, does not write it without a chain, records
 *      "armed" only when it was written, and writes it from its loop when the
 *      first write failed.
 * The witness program's own caller (tools/nodus-witness.c) is not run here: the
 * scenario stagef/tests/test_v2_partial_wipe.sh runs it.
 *
 * Flags, environment: none. Fixed ports 15600 to 15604 on 127.0.0.1 (this
 * test's own). Leaves nothing: one mkdtemp directory under /tmp, removed.
 *
 * How it could pass falsely: as root the permission case of 2 cannot be made
 * and prints SKIP; the other unreadable case (a marker that is a symbolic link
 * to itself) does not depend on the user. In 5 and 6 a server that failed to
 * start for another reason would look like a refusal: the same configuration
 * starts in the case beside it.
 */

#define _DEFAULT_SOURCE 1   /* mkdtemp, symlink under -std=c11 */

#include "server/nodus_server.h"
#include "server/nodus_partial_wipe.h"
#include "dht/nodus_dht_ipc.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, \
                                          __LINE__, #c); exit(1); } } while (0)

#define CHAIN_DB "witness_aabbccddeeff00112233445566778899.db"
#define MARKER   NODUS_PARTIAL_WIPE_GENESIS_MARKER

static char g_root[64];
static int  g_dirs;

/* ── Directories ─────────────────────────────────────────────────── */

static void new_dir(char out[128]) {
    snprintf(out, 128, "%s/%d", g_root, g_dirs++);
    CHECK(mkdir(out, 0700) == 0);
}

static void path_of(char out[256], const char *dir, const char *name) {
    snprintf(out, 256, "%s/%s", dir, name);
}

static void put(const char *dir, const char *name) {
    char p[256];
    path_of(p, dir, name);
    int fd = open(p, O_CREAT | O_WRONLY, 0600);
    CHECK(fd >= 0 && close(fd) == 0);
}

static bool is_there(const char *dir, const char *name) {
    char p[256];
    struct stat st;
    path_of(p, dir, name);
    return lstat(p, &st) == 0;
}

/* ── What a call writes to standard error ────────────────────────── */

static char g_said[4096];

static int check_heard(const char *dir) {
    char p[256];
    path_of(p, g_root, "said");
    int fd = open(p, O_CREAT | O_TRUNC | O_RDWR, 0600);
    CHECK(fd >= 0);
    fflush(stderr);
    int keep = dup(2);
    CHECK(keep >= 0 && dup2(fd, 2) == 2);
    int rc = nodus_server_check_partial_wipe(dir);
    fflush(stderr);
    CHECK(dup2(keep, 2) == 2 && close(keep) == 0);
    CHECK(lseek(fd, 0, SEEK_SET) == 0);
    ssize_t n = read(fd, g_said, sizeof(g_said) - 1);
    CHECK(n >= 0 && close(fd) == 0);
    g_said[n] = '\0';
    return rc;
}

static int lines(const char *s) {
    int n = 0;
    for (; *s; s++)
        n += *s == '\n';
    return n;
}

/* ── 1 to 3: the check ───────────────────────────────────────────── */

static void expect(int rc, bool marker, const char *const *files, const char *what) {
    char dir[128];
    new_dir(dir);
    if (marker)
        put(dir, MARKER);
    for (; *files; files++)
        put(dir, *files);
    int got = check_heard(dir);
    if (got != rc) {
        fprintf(stderr, "%s: %d, expected %d\n", what, got, rc);
        exit(1);
    }
    CHECK(rc == 0 ? g_said[0] == '\0' : lines(g_said) == 1);
}

#define FILES(...) (const char *const[]){ __VA_ARGS__, NULL }
#define NO_FILES   (const char *const[]){ NULL }

static void test_verdicts(void) {
    CHECK(nodus_server_check_partial_wipe(NULL) == -1);

    expect(0, false, NO_FILES, "a new node");
    expect(0, false, FILES("dht.db"), "before genesis, with a DHT");
    expect(0, false, FILES("nodus.db", "channels.db"), "before genesis, old files");
    expect(0, false, FILES(CHAIN_DB), "a chain, the marker not written yet");

    expect(0, true, FILES(CHAIN_DB), "a node installed after this release");
    expect(0, true, FILES(CHAIN_DB, "dht.db"), "a running node");
    expect(0, true, FILES(CHAIN_DB, "nodus.db"), "one of the old files is gone");
    expect(0, true, FILES(CHAIN_DB, "nodus.db", "channels.db"), "an updated node");

    expect(-1, true, NO_FILES, "everything but the marker is gone");
    expect(-1, true, FILES("dht.db"), "the chain database is gone");
    expect(-1, true, FILES("nodus.db", "channels.db", "dht.db"),
           "the chain database is gone, old files are there");
    expect(-1, true, FILES(CHAIN_DB "-wal", CHAIN_DB "-shm"),
           "only the side files are left");
    expect(-1, true, FILES("witness_.db", "witness_x.dbx", "xwitness_a.db",
                           "witness_backup.db",
                           "witness_AABBCCDDEEFF00112233445566778899.db",
                           "witness_aabbccddeeff0011223344556677889.db",
                           "witness_aabbccddeeff001122334455667788990.db",
                           CHAIN_DB ".bak"),
           "names under which the witness finds no chain database");
    expect(0, true, FILES(".bootstrap_in_progress"),
           "the first download was interrupted");
}

static void test_unreadable(void) {
    char dir[128], p[256];

    new_dir(dir);
    path_of(p, dir, MARKER);
    CHECK(symlink(MARKER, p) == 0);         /* to itself: stat gives ELOOP */
    put(dir, CHAIN_DB);
    CHECK(check_heard(dir) == -1);
    CHECK(lines(g_said) == 1 && strstr(g_said, "could not be read") &&
          strstr(g_said, "will not start"));

    if (geteuid() == 0) {
        puts("SKIP: a directory that cannot be listed cannot be made as root");
        return;
    }
    new_dir(dir);
    put(dir, MARKER);
    put(dir, CHAIN_DB);
    CHECK(chmod(dir, 0300) == 0);           /* files can be reached, not listed */
    int rc = check_heard(dir);
    CHECK(chmod(dir, 0700) == 0);
    CHECK(rc == -1 && lines(g_said) == 1 && strstr(g_said, "could not be read"));
}

static void test_the_line(void) {
    char dir[128], p[256];
    new_dir(dir);
    put(dir, MARKER);
    CHECK(check_heard(dir) == -1);
    path_of(p, dir, MARKER);
    CHECK(lines(g_said) == 1);
    CHECK(strstr(g_said, "chain database"));
    CHECK(strstr(g_said, "missing in ") && strstr(g_said, dir));
    CHECK(strstr(g_said, "The node will not start"));
    CHECK(strstr(g_said, "restore the chain database from a backup"));
    CHECK(strstr(g_said, "or delete ") && strstr(g_said, p));
    CHECK(strstr(g_said, "PARTIAL WIPE DETECTED"));     /* the harness reads it */
}

/* ── 4: the marker ───────────────────────────────────────────────── */

static void test_marker(void) {
    char dir[128], p[256];
    new_dir(dir);
    CHECK(nodus_server_write_genesis_marker(dir) == 0 && is_there(dir, MARKER));
    CHECK(nodus_server_write_genesis_marker(dir) == 0);

    new_dir(dir);
    path_of(p, dir, MARKER);
    CHECK(mkdir(p, 0700) == 0);             /* a file cannot be written here */
    CHECK(nodus_server_write_genesis_marker(dir) == -1);
    path_of(p, dir, "not/there");
    CHECK(nodus_server_write_genesis_marker(p) == -1);
    CHECK(nodus_server_write_genesis_marker(NULL) == -1);
}

/* ── 5, 6: core and the storage program ──────────────────────────── */

/* A chain backend that only says whether a chain is open. */
static bool g_chain_open;
static void c_tick(nodus_chain_backend_t *b) { (void)b; }
static bool c_pending(nodus_chain_backend_t *b) { (void)b; return false; }
static void c_status(nodus_chain_backend_t *b, nodus_t2_status_info_t *i) {
    (void)b; (void)i;
}
static bool c_open(nodus_chain_backend_t *b) { (void)b; return g_chain_open; }
static int c_roles(nodus_chain_backend_t *b, nodus_inter_role_list_t *l) {
    (void)b; (void)l; return 0;
}
static int c_port(nodus_chain_backend_t *b, bool *opened) {
    (void)b; *opened = false; return 0;
}
static void c_gone(nodus_chain_backend_t *b, nodus_tcp_conn_t *c) {
    (void)b; (void)c;
}
static void c_close(nodus_chain_backend_t *b) { free(b); }
static const nodus_chain_backend_ops_t chain_ops = {
    .tick = c_tick, .read_pending = c_pending, .status = c_status,
    .chain_open = c_open, .roles = c_roles, .listen_port = c_port,
    .session_closed = c_gone, .close = c_close
};
static int c_new(const nodus_witness_host_t *host,
                 const nodus_witness_config_t *cfg, nodus_chain_backend_t **out) {
    (void)host; (void)cfg;
    *out = calloc(1, sizeof(**out));
    if (!*out) return -2;
    (*out)->ops = &chain_ops;
    return 0;
}

static int start(nodus_server_t *srv, const char *dir) {
    nodus_server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.bind_ip, sizeof(cfg.bind_ip), "127.0.0.1");
    snprintf(cfg.data_path, sizeof(cfg.data_path), "%s", dir);
    cfg.udp_port = 15600; cfg.tcp_port = 15601; cfg.peer_port = 15602;
    cfg.ch_port = 15603;  cfg.witness_port = 15604;
    cfg.require_peer_auth = true;
    nodus_server_backends_t be = nodus_server_backends_inproc;
    be.chain_open = c_new;
    return nodus_server_init_ex(srv, &cfg, &be);
}

static void *run(void *srv) {
    nodus_server_run(srv);
    return NULL;
}

static void test_core(void) {
    char dir[128], p[256];
    nodus_server_t *srv = calloc(1, sizeof(*srv));
    CHECK(srv);

    /* Refused, and nothing was made. */
    new_dir(dir);
    put(dir, MARKER);
    g_chain_open = true;
    CHECK(start(srv, dir) == -1);
    CHECK(!is_there(dir, "dht.db"));

    /* No chain: no marker. */
    new_dir(dir);
    g_chain_open = false;
    CHECK(start(srv, dir) == 0);
    CHECK(!srv->genesis_marker_armed && !is_there(dir, MARKER));
    CHECK(is_there(dir, "dht.db"));
    nodus_server_close(srv);

    /* A chain, and neither nodus.db nor channels.db. */
    new_dir(dir);
    put(dir, CHAIN_DB);
    g_chain_open = true;
    CHECK(start(srv, dir) == 0);
    CHECK(srv->genesis_marker_armed && is_there(dir, MARKER));
    CHECK(!is_there(dir, "nodus.db") && !is_there(dir, "channels.db"));
    nodus_server_close(srv);

    /* It cannot be written at first: not "armed"; the loop writes it. */
    new_dir(dir);
    put(dir, CHAIN_DB);
    path_of(p, dir, MARKER);
    CHECK(mkdir(p, 0700) == 0);
    CHECK(start(srv, dir) == 0);
    CHECK(!srv->genesis_marker_armed);
    CHECK(rmdir(p) == 0);
    pthread_t t;
    CHECK(pthread_create(&t, NULL, run, srv) == 0);
    struct timespec nap = { 0, 20 * 1000 * 1000 };
    for (int i = 0; i < 1000 && !is_there(dir, MARKER); i++)
        nanosleep(&nap, NULL);
    nodus_server_stop(srv);
    CHECK(pthread_join(t, NULL) == 0);
    CHECK(is_there(dir, MARKER) && srv->genesis_marker_armed);
    nodus_server_close(srv);
    free(srv);
}

static void test_storage_program(void) {
    char dir[128];
    nodus_identity_t id;
    CHECK(nodus_identity_generate(&id) == 0);
    for (int with_chain = 0; with_chain < 2; with_chain++) {
        new_dir(dir);
        put(dir, MARKER);
        if (with_chain)
            put(dir, CHAIN_DB);
        nodus_dht_open_t open_with = { .data_path = dir, .peer_port = 4002 };
        nodus_dht_ipc_t *ipc = nodus_dht_ipc_new(&id);
        CHECK(ipc);
        CHECK(nodus_dht_ipc_open(ipc, &open_with) == (with_chain ? 0 : -2));
        CHECK(is_there(dir, "dht.db") == (with_chain != 0));
        nodus_dht_ipc_free(ipc);
    }
    nodus_identity_clear(&id);
}

int main(void) {
    snprintf(g_root, sizeof(g_root), "/tmp/nodus_partial_wipe_XXXXXX");
    CHECK(mkdtemp(g_root));

    test_verdicts();
    puts("ok: verdicts");
    test_unreadable();
    puts("ok: unreadable");
    test_the_line();
    puts("ok: the line");
    test_marker();
    puts("ok: the marker");
    test_core();
    puts("ok: core");
    test_storage_program();
    puts("ok: the storage program");

    char cmd[128];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g_root);
    CHECK(system(cmd) == 0);
    return 0;
}
