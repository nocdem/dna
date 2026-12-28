/**
 * @file nodus/tests/test_light_storage_cmd.c
 * @brief Light storage node, package 7, third step: the actions and the two
 *        threads of `nodus-light storage` (tools/nodus_light_storage_cmd.c and
 *        the shared light-client functions of tools/nodus-light.c), plan
 *        docs/plans/approved/2026-12-23-light-storage-node.md 5.1, 5.8, 5.10,
 *        5.11, section 10 (T10, T12, T13, T14 run A: what the harness needs).
 *        nodus-light.c is INCLUDED (NODUS_LIGHT_NO_MAIN), as in test_nodus_light.
 *
 * ── THE CASES ───────────────────────────────────────────────────────────
 *  say       the console-or-log lines of nodus-light.c: in the normal setting
 *            a line reaches stdout byte for byte as printf wrote it; with
 *            light_set_quiet(1) nothing reaches stdout (the lines go to the log),
 *            a line longer than the log line's buffer included.
 *  init      a first init makes the key folder, storage.db, the segment folder
 *            and its marker; a second init changes nothing and says so (every
 *            byte of every key file is compared); half a key folder is refused
 *            and not one byte of it changes, and nothing else is created; a
 *            folder of another chain is refused with the key files unchanged;
 *            a folder `identity` without a key but with anything else in it (a
 *            copy of a key under another name, a folder) is refused and stays,
 *            an empty one is used;
 *            a marker of another chain is refused and no key is made.
 *  consent   nlcmd_consent_judge, one case per refusal (closed port, not
 *            enough answers, wrong chain, expired, too far, already
 *            registered, registration not known, a witness code, a bad code)
 *            and the window edges (tip + 1 and tip + 1 + 720 pass, one beyond
 *            does not); nlcmd_consent_sign: the signature verifies under the
 *            message of the text, the text equals the text of the old inline
 *            path in every line but `sig`, an old plan and a changed chain are
 *            refused, an expiry the newest verified block has passed is refused,
 *            a key folder replaced after the check is refused.
 *  args      --trust-height / --trust-hash are taken by check, consent and run
 *            (only together, 128 hex), and by init and status not; a check and
 *            a consent that were stopped end with 1, not with the 0 of "open"
 *            and "signed".
 *  texts     every result code has the three texts; no user text holds an
 *            internal word; the three results of `check` have three exit codes.
 *            The two closed-port texts name the firewall of the system the
 *            program was built for: Windows only in the Windows build.
 *  status    the file round trip; never started; a file that is fresh while the
 *            folder is not locked (a crash) is "not running"; a locked folder
 *            with a fresh file is "running"; an old file is "not running"; the
 *            replacement of the file while a reader reads it in a loop never
 *            shows a half file; status never opens storage.db (it works with
 *            storage.db made a directory) and a thread that works on a real
 *            storage.db meanwhile sees no error.
 *  pace      (decision 2026-12-25) the chain's pace from samples; after a long
 *            sleep a height cut at the cap of two epochs is no sample
 *            (nlcmd_pace_height), so the pace is measured from real heights.
 *  maintain  the upkeep of the nodes and pins is called by the loop after the
 *            look at the own row, once per interval, and its fault and
 *            no_network are obeyed (the call after a published refresh is not
 *            covered: no scripted client can publish a context).
 *  run       the real object with a SCRIPTED light client (no network):
 *            start and stop 20 times with the longest stop measured; a stop
 *            while a refresh blocks inside a request to a silent node (the host
 *            thread cuts it); the trusted header expires while it runs: the
 *            state says so, the table of 5.10 serves and deletes nothing in it,
 *            ONE new start is taken without a restart, and the state leaves it;
 *            the status file is written while it runs (also before the network
 *            is open: the file of the run before says "ended") and is "not running"
 *            after it, also while another program holds the folder's lock; a
 *            start that fails after storage.db was opened (the port is taken)
 *            is a failure, not a success.
 *  nooutput  every action through the function interface with a callback:
 *            init, status, consent (judge, prepare with a wrong chain, sign),
 *            run start/stop, and check against nodes that do not answer
 *            (stopped after 3 s) write NOTHING to stdout or stderr (the two are
 *            redirected to files and found empty); the events arrive.
 *  log       the once-a-minute look at storage.log (nlcmd_test_log_look): a log
 *            above the limit is moved to storage.log.old and the next line is
 *            the first of the new storage.log; when the rename fails
 *            (storage.log.old is a folder that is not empty) the next line is
 *            still written to storage.log; after a first look another process
 *            moves storage.log to storage.log.old and makes a new small
 *            storage.log: the next line after a second look is in the new file,
 *            not in storage.log.old; storage.log missing at a look: it exists
 *            afterwards and has the next line. Every line is read back before
 *            anything flushes the stream: it is in the file at once, so a
 *            program that ends hard keeps its last lines. The case saves the process's
 *            stderr and gives it back before it checks anything.
 *  logwin    the two functions of the window, nlcmd_log_open and nlcmd_log_look
 *            (Linux): after the open the process's stderr goes to a new
 *            storage.log (a big one of an earlier run is storage.log.old); a
 *            log that has grown too large meanwhile is moved aside by the look
 *            and stderr is opened on the new storage.log by its name. Runs LAST:
 *            nlcmd_log_open leaves the module's message stream on the null
 *            device for good, so a case after it would print nothing.
 *  closed    the status file carries closed_since and grace_until (round trip;
 *            a file of an older program reads 0 for both); the rule of
 *            closed_since (nlcmd_port_times, one state after the other, new runs
 *            through the status file: the first closed starts it, counted from
 *            the last time the port was seen open, only open ends it, not known
 *            keeps it, a short run without a proof loses nothing, a node that is
 *            not registered has none); the failed epochs from before the grace
 *            (nlcmd_grace_fails, a table over H);
 *            a new run starts from the time and the last number of files in the
 *            last status file (no verdict yet: they stay), and the sign-off file
 *            carries the time. In "init": a new key drops the status file.
 *
 * ── PARAMETERS ──────────────────────────────────────────────────────────
 *  Chain id 32 x 0xC1 (another 32 x 0xD2). The epoch length of the build
 *  (DNAC_EPOCH_LENGTH). Hosts on 127.0.0.1, ports chosen by the kernel
 *  (--local-test: addr_book_strict off), PEX period default, production
 *  filters otherwise. Waits are by condition and by the clock (10 s limits),
 *  never by a count of passes. No environment variable.
 *
 * ── WHAT IT LEAVES BEHIND ───────────────────────────────────────────────
 *  mkdtemp directories under $TMPDIR (removed at the end), two temporary files
 *  for the redirected output (removed). A crash can leave them. The case
 *  `logwin` leaves the message stream of tools/nodus_light_storage_cmd.c on the
 *  null device (nlcmd_log_open has no counterpart); it is the last case and the
 *  process ends after it.
 *
 * ── HOW A CASE CAN PASS FALSELY ─────────────────────────────────────────
 *  - The light client is SCRIPTED in `run`: the real source (the sessions, the
 *    proofs and rows over 4001, the light-block cache, the verified-validator
 *    list) is NOT driven here; only `nonet` and `nooutput`/check reach it,
 *    against nodes that never answer. The harness (package 8) drives the real
 *    one. `nonet` starts from an EMPTY folder: the start from a stored header
 *    while no node answers (LIGHT_CORE_NO_NETWORK) is the harness's too.
 *  - `init`'s "no byte changes" compares the files read before and after; a
 *    program that rewrote identical bytes would pass. The key is random, so a
 *    new key can not equal the old one.
 *  - The expiry case proves the sequence (state, table, one reroot, state back)
 *    with a scripted reroot; K25-12's own selection of the root is
 *    test_nodus_light's.
 *  - "status never opens storage.db" is shown by the folder trick (a directory
 *    named storage.db makes any open fail); a loop of empty transactions does
 *    not reproduce the busy time-out of 0 reliably.
 *  - Loopback hides NAT; the host's own cases are test_light_storage_host's.
 *
 * ── THE SINGLE LINE THAT BREAKS EACH CASE ───────────────────────────────
 *  say      light_vfprintf: drop the `atomic_load(&g_light_quiet)` test; or
 *           `(size_t)n >= cap - len` to `0` (the length runs past the buffer);
 *           or `if (!end)` to `if (0)` (every piece is its own log entry).
 *  init     nlcmd_init: `if (ks == 0)` to `if (ks != 1)` (a half key is made new);
 *           or drop the nodus_fs_rmdir line (a stray copy is not refused).
 *  consent  nlcmd_consent_judge: drop the `in->registered == 1` line; or
 *           nlcmd_consent_sign: drop the `age > NLCMD_PLAN_MAX_S` test, or
 *           the comparison with plan->node_fp_hex.
 *  args     tx_cfg_make: `need_nodes != 0` to `false` for allow_trust;
 *           nlcmd_command_exit_code: drop its first `return 1`.
 *           (Not covered: that nlcmd_text_main calls it. A stopped `check`
 *           needs the network; it was run by hand, STORAGE_NODE.md.)
 *  status   nlcmd_status_read: drop the `age_s <= NLCMD_STATUS_STALE_S` test;
 *           write_replace: write straight into the final name.
 *  run      chain_main: free the host before joining it (crash under ASan or
 *           TSan); host_main: drop the `interrupted` block (the blocked refresh
 *           takes its 30 s); chain_loop: drop the `NLS_ST_TRUST_EXPIRED` call.
 *           chain_loop: drop `!r->trust_expired` at the refresh (the loop spins).
 *           chain_main: drop the last nlcmd_status_write (another program's lock
 *           reads as "running"); chain_main: drop the run_pump before the
 *           open (a program that waits for the network reads as "not running");
 *           run_create: drop `rc = NLCMD_E_START;` after
 *           the database (a start that failed is reported as done).
 *  nonet    core_take_auto_root: drop the on_wait call (the status file never
 *           says "no network"); start_real's clearing of the stop flag moved
 *           into rs_open (a stop that comes at once is lost).
 *  nooutput nlcmd_check's quiet: light_set_quiet(1) in light_core_open removed.
 *  log      tx_log_look: the reopen `freopen(p, "a", stderr)` made only when
 *           tx_log_aside returned 1 (the look without the unconditional
 *           reopen). The look does not reopen the SMALL log then, so stderr
 *           stays the test's own stream: the second half fails (after a failed
 *           rename the line is not written to storage.log), and so do the two
 *           looks that follow a move by another process and a missing file (the
 *           line never reaches the storage.log of that moment; the file is
 *           missing or empty).
 *  log      tx_log_to: the setvbuf removed (the line waits in the stream's
 *           buffer: the last line of storage.log is not the one written).
 *  logwin   nlcmd_log_open: drop the `freopen(p, "a", stderr)` (the line of the
 *           first part is not in storage.log); nlcmd_log_look: drop the
 *           tx_log_aside call (the second part: storage.log is not moved aside
 *           and the line is not its only one).
 *  closed   run_create: drop the read of the last status file (the new run's
 *           file has closed_since 0); nlcmd_port_times: closed_since from
 *           written_unix instead of open_unix, or open_unix set while the
 *           registration is not known (two rows of the table fail);
 *           nlcmd_grace_fails: return fail_streak alone (three rows fail).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#define NODUS_LIGHT_NO_MAIN
#include "nodus-light.c"

#include "nodus_light_storage_cmd.h"
#include "nodus_storage_consent.h"

#include "crypto/utils/qgp_platform.h"
#include "dnac/dnac.h"
#include "dnac/valbind_wire.h"
#include "storage/nodus_fs.h"

#include <fcntl.h>
#include <pthread.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_checks = 0;
static char g_ctx[96] = "(setup)";

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s [%s]\n", __FILE__, \
                __LINE__, (msg), g_ctx); \
        return 1; \
    } \
    g_checks++; \
} while (0)

static uint8_t g_chain_a[32], g_chain_b[32];
static char    g_root[256];

static int64_t now_ns(void) { return nodus_p2p_mono_ns(NULL); }

static int64_t wall_unix(void)
{
    struct timespec ts;

    return timespec_get(&ts, TIME_UTC) == TIME_UTC ? (int64_t)ts.tv_sec : 0;
}

static uint64_t wall_ms_now(void)
{
    struct timespec ts;

    if (timespec_get(&ts, TIME_UTC) != TIME_UTC) return 0;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

/* A fresh directory under the test root. */
static void new_dir(char *out, size_t cap, const char *name)
{
    snprintf(out, cap, "%s/%s", g_root, name);
    (void)qgp_platform_mkdir(out);
}

static void cfg_for(nlcmd_cfg_t *cfg, const char *dir, const uint8_t chain[32])
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->data_dir = dir;
    memcpy(cfg->chain_id, chain, 32);
}

/* Every byte of a file; NULL when it does not exist. */
static uint8_t *slurp(const char *path, size_t *n)
{
    int      fd = nodus_fs_open_read(path);
    uint8_t *b;
    uint64_t sz = 0;

    if (fd < 0) return NULL;
    if (nodus_fs_size(fd, &sz) != 0) { nodus_fs_close(fd); return NULL; }
    b = malloc(sz ? (size_t)sz : 1);
    if (b != NULL && sz > 0 && nodus_fs_pread_all(fd, b, (size_t)sz, 0) != 0) {
        free(b);
        b = NULL;
    }
    nodus_fs_close(fd);
    *n = (size_t)sz;
    return b;
}

static const char *const k_keys[] = {
    "nodus.pk", "nodus.sk", "nodus.fp", "nodus.kyber_pk", "nodus.kyber_sk",
    "nodus.mlkem_pk", "nodus.mlkem_sk"
};
#define NKEYS_F (sizeof(k_keys) / sizeof(k_keys[0]))

typedef struct {
    uint8_t *b[NKEYS_F];
    size_t   n[NKEYS_F];
} keysnap_t;

static void keysnap_take(keysnap_t *s, const char *dir)
{
    char p[600];

    for (size_t i = 0; i < NKEYS_F; i++) {
        snprintf(p, sizeof(p), "%s/identity/%s", dir, k_keys[i]);
        s->b[i] = slurp(p, &s->n[i]);
    }
}

static int keysnap_same(const keysnap_t *a, const keysnap_t *b)
{
    for (size_t i = 0; i < NKEYS_F; i++) {
        if ((a->b[i] == NULL) != (b->b[i] == NULL)) return 0;
        if (a->b[i] != NULL &&
            (a->n[i] != b->n[i] || memcmp(a->b[i], b->b[i], a->n[i]) != 0))
            return 0;
    }
    return 1;
}

static void keysnap_free(keysnap_t *s)
{
    for (size_t i = 0; i < NKEYS_F; i++) free(s->b[i]);
}

/* ── the console or log ──────────────────────────────────────────────── */

static int capture_start(const char *path, int fd_target, int *saved)
{
    int fd;

    fflush(NULL);
    *saved = dup(fd_target);
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (*saved < 0 || fd < 0) return -1;
    dup2(fd, fd_target);
    close(fd);
    return 0;
}

static void capture_stop(int fd_target, int saved)
{
    fflush(NULL);
    dup2(saved, fd_target);
    close(saved);
}

static int t_say(void)
{
    char    path[300];
    int     saved;
    size_t  n = 0;
    uint8_t *b;

    snprintf(g_ctx, sizeof(g_ctx), "say");
    snprintf(path, sizeof(path), "%s/say.out", g_root);
    light_set_quiet(0);
    CHECK(capture_start(path, 1, &saved) == 0, "capture");
    (void)light_printf("hello %d\n", 5);
    capture_stop(1, saved);
    b = slurp(path, &n);
    CHECK(b != NULL && n == 8 && memcmp(b, "hello 5\n", 8) == 0,
          "a line reaches stdout as printf wrote it");
    free(b);

    light_set_quiet(1);
    CHECK(capture_start(path, 1, &saved) == 0, "capture 2");
    (void)light_printf("hidden %d\n", 6);
    capture_stop(1, saved);
    light_set_quiet(0);
    b = slurp(path, &n);
    CHECK(b != NULL && n == 0, "quiet: nothing reaches stdout");
    free(b);
    {   /* longer than the buffer of a log line: cut, not read past its end */
        char big[2001];

        memset(big, 'x', sizeof(big) - 1);
        big[sizeof(big) - 1] = '\0';
        light_set_quiet(1);
        CHECK(light_printf("%s\n", big) > 0, "a long line goes to the log");
        CHECK(g_light_line.len == 0, "nothing of it stays for the next line");
        /* a line printed in pieces (print_hex) is ONE log entry */
        (void)light_printf("hash ");
        (void)light_printf("%02x", 0x7c);
        (void)light_printf("%02x", 0x8b);
        CHECK(g_light_line.len == 9 &&
              strcmp(g_light_line.text, "hash 7c8b") == 0,
              "the pieces of a line are collected");
        (void)light_printf("\n");
        CHECK(g_light_line.len == 0 &&
              strcmp(g_light_line.text, "hash 7c8b") == 0,
              "the end of the line sends it as one entry");
        light_set_quiet(0);
    }
    return 0;
}

/* ── init ────────────────────────────────────────────────────────────── */

static nlcmd_state_t sample_state(uint32_t held);

static int t_init(void)
{
    char          dir[300], p[600];
    nlcmd_cfg_t   cfg;
    nlcmd_init_t  in, in2;
    keysnap_t     s1, s2;
    nlcmd_rc_t    rc;
    size_t        n = 0;
    uint8_t      *b;

    snprintf(g_ctx, sizeof(g_ctx), "init");
    new_dir(dir, sizeof(dir), "init1");
    cfg_for(&cfg, dir, g_chain_a);
    rc = nlcmd_init(&cfg, &in);
    CHECK(rc == NLCMD_OK && in.key_created && in.db_created, "first init");
    CHECK(strlen(in.fingerprint) == 128, "fingerprint printed");
    snprintf(p, sizeof(p), "%s/segments/chain", dir);
    b = slurp(p, &n);
    CHECK(b != NULL && n == 32 && memcmp(b, g_chain_a, 32) == 0,
          "the marker holds the chain id");
    free(b);
    snprintf(p, sizeof(p), "%s/storage.db", dir);
    CHECK(nodus_fs_exists(p), "storage.db exists");
    snprintf(p, sizeof(p), "%s/identity", dir);
    CHECK(nlcmd_key_folder_state(p) == 1, "the key folder is whole");

    memset(&s1, 0, sizeof(s1));
    memset(&s2, 0, sizeof(s2));
    keysnap_take(&s1, dir);
    rc = nlcmd_init(&cfg, &in2);
    keysnap_take(&s2, dir);
    CHECK(rc == NLCMD_ALREADY_SET_UP, "a second init says so");
    CHECK(keysnap_same(&s1, &s2), "a second init changes no byte of a key");
    CHECK(strcmp(in.fingerprint, in2.fingerprint) == 0,
          "the same fingerprint");
    keysnap_free(&s2);

    /* another chain over the same folder */
    {
        nlcmd_cfg_t other;

        cfg_for(&other, dir, g_chain_b);
        rc = nlcmd_init(&other, &in2);
        CHECK(rc == NLCMD_E_OTHER_CHAIN, "a folder of another chain is refused");
        memset(&s2, 0, sizeof(s2));
        keysnap_take(&s2, dir);
        CHECK(keysnap_same(&s1, &s2), "and its keys are untouched");
        keysnap_free(&s2);
    }
    keysnap_free(&s1);

    /* no key, and something else: refused, and it stays. Empty: used. */
    for (int what = 0; what < 3; what++) {
        char name[32], stray[700];
        int  fd;

        snprintf(name, sizeof(name), "init-stray%d", what);
        new_dir(dir, sizeof(dir), name);
        snprintf(p, sizeof(p), "%s/identity", dir);
        CHECK(qgp_platform_mkdir(p) == 0, "mkdir identity");
        snprintf(stray, sizeof(stray), what == 1 ? "%s/backup" : "%s/nodus.sk.bak", p);
        if (what == 1) CHECK(qgp_platform_mkdir(stray) == 0, "a folder in it");
        if (what == 2) {
            fd = nodus_fs_open_write_trunc(stray);
            CHECK(fd >= 0, "a copy under another name");
            nodus_fs_close(fd);
        }
        cfg_for(&cfg, dir, g_chain_a);
        {
            nlcmd_state_t old = sample_state(3);

            CHECK(nlcmd_status_write(dir, &old) == 0, "the status file of an earlier node");
        }
        rc = nlcmd_init(&cfg, &in);
        snprintf(p, sizeof(p), "%s/storage.status", dir);
        if (what == 0) {
            CHECK(rc == NLCMD_OK && in.key_created, "an empty folder is used");
            CHECK(!nodus_fs_exists(p), "a new key does not inherit the old node's status");
            {
                nlcmd_state_t mine = sample_state(3);

                CHECK(nlcmd_status_write(dir, &mine) == 0 &&
                      nlcmd_init(&cfg, &in2) == NLCMD_ALREADY_SET_UP && nodus_fs_exists(p),
                      "the same key keeps it");
            }
        } else {
            CHECK(nodus_fs_exists(p), "refused: the status file stays too");
            CHECK(rc == NLCMD_E_KEY_INCOMPLETE && nodus_fs_exists(stray),
                  "refused, and what lay there still lies there");
            snprintf(p, sizeof(p), "%s/storage.db", dir);
            CHECK(!nodus_fs_exists(p), "nothing was created");
        }
    }

    /* half a key folder */
    new_dir(dir, sizeof(dir), "init2");
    snprintf(p, sizeof(p), "%s/identity", dir);
    CHECK(qgp_platform_mkdir(p) == 0, "mkdir identity");
    snprintf(p, sizeof(p), "%s/identity/nodus.pk", dir);
    {
        int fd = nodus_fs_open_write_trunc(p);
        uint8_t junk[64];

        CHECK(fd >= 0, "make a half key");
        memset(junk, 0x77, sizeof(junk));
        CHECK(nodus_fs_pwrite_all(fd, junk, sizeof(junk), 0) == 0, "write");
        nodus_fs_close(fd);
    }
    memset(&s1, 0, sizeof(s1));
    memset(&s2, 0, sizeof(s2));
    keysnap_take(&s1, dir);
    cfg_for(&cfg, dir, g_chain_a);
    rc = nlcmd_init(&cfg, &in);
    keysnap_take(&s2, dir);
    CHECK(rc == NLCMD_E_KEY_INCOMPLETE, "half a key is refused");
    CHECK(keysnap_same(&s1, &s2), "and not one byte of it changes");
    snprintf(p, sizeof(p), "%s/storage.db", dir);
    CHECK(!nodus_fs_exists(p), "nothing else was created");
    snprintf(p, sizeof(p), "%s/segments", dir);
    CHECK(!nodus_fs_exists(p), "no segment folder either");
    keysnap_free(&s1);
    keysnap_free(&s2);

    /* a marker of another chain: no key is made */
    new_dir(dir, sizeof(dir), "init3");
    snprintf(p, sizeof(p), "%s/segments", dir);
    CHECK(qgp_platform_mkdir(p) == 0, "mkdir segments");
    snprintf(p, sizeof(p), "%s/segments/chain", dir);
    {
        int fd = nodus_fs_open_write_trunc(p);

        CHECK(fd >= 0, "marker");
        CHECK(nodus_fs_pwrite_all(fd, g_chain_b, 32, 0) == 0, "marker write");
        nodus_fs_close(fd);
    }
    cfg_for(&cfg, dir, g_chain_a);
    rc = nlcmd_init(&cfg, &in);
    CHECK(rc == NLCMD_E_OTHER_CHAIN, "a marker of another chain is refused");
    snprintf(p, sizeof(p), "%s/identity", dir);
    CHECK(!nodus_fs_exists(p), "no key was made");
    return 0;
}

/* ── consent ─────────────────────────────────────────────────────────── */

static nlcmd_consent_in_t good_in(void)
{
    nlcmd_consent_in_t in;

    memset(&in, 0, sizeof(in));
    in.code_ok = 1;
    in.chain_equal = 1;
    in.tip = 1000;
    in.expiry = 1500;
    in.verdict = NLCMD_REACHABLE;
    in.registered = 0;
    return in;
}

static int t_consent(void)
{
    nlcmd_consent_in_t in;
    char               dir[300];
    nlcmd_cfg_t        cfg;
    nlcmd_init_t       init;
    nlcmd_consent_plan_t plan;
    nodus_identity_t   id;
    char              *text = NULL, *want = NULL, *p1, *p2;
    size_t             tl = 0, wl = 0;
    nodus_v2_consent_t c, c2, parsed;
    uint8_t            msg[DNA_VALBIND_MSG_LEN];
    size_t             sl = 0;

    snprintf(g_ctx, sizeof(g_ctx), "consent judge");
    in = good_in();
    CHECK(nlcmd_consent_judge(&in) == NLCMD_OK, "all good signs");
    in = good_in(); in.verdict = NLCMD_NOT_REACHABLE;
    CHECK(nlcmd_consent_judge(&in) == NLCMD_NOT_REACHABLE, "closed port");
    in = good_in(); in.verdict = NLCMD_NOT_ENOUGH_ANSWERS;
    CHECK(nlcmd_consent_judge(&in) == NLCMD_NOT_ENOUGH_ANSWERS, "unknown");
    in = good_in(); in.chain_equal = 0;
    CHECK(nlcmd_consent_judge(&in) == NLCMD_E_CODE_CHAIN, "wrong chain");
    in = good_in(); in.expiry = 1000;
    CHECK(nlcmd_consent_judge(&in) == NLCMD_E_EXPIRED, "expired");
    in = good_in(); in.expiry = in.tip + 1;
    CHECK(nlcmd_consent_judge(&in) == NLCMD_OK, "the lower edge passes");
    in = good_in(); in.expiry = in.tip + 1 + 720;
    CHECK(nlcmd_consent_judge(&in) == NLCMD_OK, "the upper edge passes");
    in = good_in(); in.expiry = in.tip + 1 + 721;
    CHECK(nlcmd_consent_judge(&in) == NLCMD_E_TOO_FAR, "too far");
    CHECK(nlcmd_registered_of(NLS_ST_NOT_REGISTERED) == 0 &&
          nlcmd_registered_of(NLS_ST_RELEASED_OUT) == 0,
          "never registered, or left for good: may register");
    CHECK(nlcmd_registered_of(NLS_ST_WAITING) == 1 &&
          nlcmd_registered_of(NLS_ST_ACTIVE) == 1 &&
          nlcmd_registered_of(NLS_ST_EXITING) == 1 &&
          nlcmd_registered_of(NLS_ST_RELEASED_PREV) == 1 &&
          nlcmd_registered_of(NLS_ST_SKIPPED) == 1, "registered");
    CHECK(nlcmd_registered_of(NLS_ST_STARTING) == 2 &&
          nlcmd_registered_of(NLS_ST_NO_PROOF) == 2 &&
          nlcmd_registered_of(NLS_ST_STATUS_UNKNOWN) == 2 &&
          nlcmd_registered_of(NLS_ST_LOCKED) == 2, "not known");
    in = good_in(); in.registered = 1;
    CHECK(nlcmd_consent_judge(&in) == NLCMD_E_ALREADY_REGISTERED, "registered");
    in = good_in(); in.registered = 2;
    CHECK(nlcmd_consent_judge(&in) == NLCMD_E_REG_UNKNOWN, "not known");
    in = good_in(); in.code_witness = 1;
    CHECK(nlcmd_consent_judge(&in) == NLCMD_E_CODE_WITNESS, "a witness code");
    in = good_in(); in.code_ok = 0;
    CHECK(nlcmd_consent_judge(&in) == NLCMD_E_CODE, "a bad code");
    in = good_in(); in.tip = 0;
    CHECK(nlcmd_consent_judge(&in) == NLCMD_E_NETWORK, "no verified block");

    snprintf(g_ctx, sizeof(g_ctx), "consent sign");
    new_dir(dir, sizeof(dir), "consent1");
    cfg_for(&cfg, dir, g_chain_a);
    CHECK(nlcmd_init(&cfg, &init) == NLCMD_OK, "init");
    memset(&plan, 0, sizeof(plan));
    memcpy(plan.chain32, g_chain_a, 32);
    memset(plan.owner_fp, 0x42, 64);
    plan.expiry = 1500;
    plan.tip = 1000;
    plan.prepared_unix = wall_unix();
    memset(plan.node_fp_hex, 'a', 128);
    CHECK(nlcmd_consent_sign(&cfg, &plan, &text, &tl) == NLCMD_E_KEY_CHANGED &&
          text == NULL, "another key than the one that was checked: not signed");
    snprintf(plan.node_fp_hex, sizeof(plan.node_fp_hex), "%s", init.fingerprint);
    CHECK(nlcmd_consent_sign(&cfg, &plan, &text, &tl) == NLCMD_OK, "signed");
    CHECK(text != NULL && tl > 0, "a text");

    memset(&id, 0, sizeof(id));
    {
        char idir[400];

        snprintf(idir, sizeof(idir), "%s/identity", dir);
        CHECK(nodus_identity_load_readonly(idir, &id) == 0, "load the key");
    }
    CHECK(nodus_v2_consent_text_parse(text, tl, &parsed) == NODUS_V2_SPEND_OK,
          "the text parses");
    CHECK(parsed.op == DNA_VALBIND_OP_STORAGE_REGISTER, "op 3");
    CHECK(memcmp(parsed.chain32, g_chain_a, 32) == 0, "chain");
    CHECK(memcmp(parsed.owner_fp, plan.owner_fp, 64) == 0, "owner");
    CHECK(memcmp(parsed.consensus_pk, id.pk.bytes, DNA_VALBIND_PUBKEY_LEN) == 0,
          "the node key signs");
    CHECK(parsed.expiry == 1500, "expiry");
    CHECK(dna_valbind_consent_msg(msg, parsed.chain32, parsed.op,
                                  parsed.subject, parsed.owner_fp,
                                  parsed.consensus_pk, parsed.expiry) == 0,
          "message");
    CHECK(dna_valbind_consent_verify(parsed.sig, DNA_VALBIND_SIG_LEN, msg) == 0,
          "the signature verifies");

    /* the old inline path of nodus-cli, with its own (random) signature */
    memset(&c, 0, sizeof(c));
    c.op = DNA_VALBIND_OP_STORAGE_REGISTER;
    memcpy(c.chain32, g_chain_a, 32);
    memcpy(c.owner_fp, plan.owner_fp, 64);
    memcpy(c.consensus_pk, id.pk.bytes, DNA_VALBIND_PUBKEY_LEN);
    c.expiry = 1500;
    c2 = c;
    CHECK(dna_valbind_consent_msg(msg, c.chain32, c.op, c.subject, c.owner_fp,
                                  c.consensus_pk, c.expiry) == 0, "msg 2");
    CHECK(dna_valbind_consent_sign(c2.sig, &sl, msg, id.sk.bytes) == 0 &&
          sl == DNA_VALBIND_SIG_LEN, "old path signs");
    CHECK(nodus_v2_consent_text_encode(&c2, &want, &wl) == NODUS_V2_SPEND_OK,
          "old text");
    p1 = strstr(text, "\nsig ");
    p2 = strstr(want, "\nsig ");
    CHECK(p1 != NULL && p2 != NULL && (p1 - text) == (p2 - want) &&
          memcmp(text, want, (size_t)(p1 - text)) == 0 && tl == wl,
          "the text equals nodus-cli's in every line but sig");
    free(want);
    free(text);
    text = NULL;

    /* the second look */
    plan.prepared_unix = wall_unix() - (int64_t)NLCMD_PLAN_MAX_S - 5;
    CHECK(nlcmd_consent_sign(&cfg, &plan, &text, &tl) == NLCMD_E_PLAN_OLD &&
          text == NULL, "an old plan is not signed");
    plan.prepared_unix = wall_unix();
    memcpy(plan.chain32, g_chain_b, 32);
    CHECK(nlcmd_consent_sign(&cfg, &plan, &text, &tl) == NLCMD_E_CODE_CHAIN,
          "another chain is not signed");
    memcpy(plan.chain32, g_chain_a, 32);
    plan.tip = 1600;                      /* the newest block passed the expiry */
    CHECK(nlcmd_consent_sign(&cfg, &plan, &text, &tl) == NLCMD_E_EXPIRED,
          "an expiry the chain has passed is not signed");
    plan.tip = 1000;
    plan.expiry = 1000 + 1 + 721;
    CHECK(nlcmd_consent_sign(&cfg, &plan, &text, &tl) == NLCMD_E_TOO_FAR,
          "an expiry too far is not signed");
    nodus_identity_clear(&id);

    /* a witness code and a wrong-chain code stop before any network */
    {
        char code[400];
        char hex[129], ch[65];

        memset(hex, 'a', 128); hex[128] = '\0';
        memset(ch, 'd', 64); ch[64] = '\0';       /* 0xdd... : not chain A */
        snprintf(code, sizeof(code), "nodus-consent-v1:witness:%s:100:%s", hex,
                 ch);
        CHECK(nlcmd_consent_prepare(&cfg, code, &plan) == NLCMD_E_CODE_WITNESS,
              "a code for a validator");
        snprintf(code, sizeof(code), "nodus-consent-v1:storage:%s:100:%s", hex,
                 ch);
        CHECK(nlcmd_consent_prepare(&cfg, code, &plan) == NLCMD_E_CODE_CHAIN,
              "a code of another chain");
        CHECK(nlcmd_consent_prepare(&cfg, "garbage", &plan) == NLCMD_E_CODE,
              "no code");
    }
    return 0;
}

/* ── the arguments ───────────────────────────────────────────────────── */

/* `storage <sub> --data <dir> ...`: the exit code, and what it said. */
static int args_run(const char *sub, const char *dir, const char *o1,
                    const char *v1, const char *o2, const char *v2, char *said,
                    size_t cap)
{
    char  *av[10];
    char   path[300];
    int    ac = 0, saved, rc;
    size_t n = 0;
    uint8_t *b;

    av[ac++] = (char *)"nodus-light";
    av[ac++] = (char *)"storage";
    av[ac++] = (char *)sub;
    av[ac++] = (char *)"--data";
    av[ac++] = (char *)dir;
    if (o1) { av[ac++] = (char *)o1; av[ac++] = (char *)v1; }
    if (o2) { av[ac++] = (char *)o2; av[ac++] = (char *)v2; }
    av[ac] = NULL;
    snprintf(path, sizeof(path), "%s/args.err", g_root);
    if (capture_start(path, 2, &saved) != 0) return -1;
    rc = nlcmd_text_main(ac, av, NULL);
    fflush(stderr);
    capture_stop(2, saved);
    b = slurp(path, &n);
    if (n >= cap) n = cap - 1;
    if (b != NULL) memcpy(said, b, n);
    said[b != NULL ? n : 0] = '\0';
    free(b);
    return rc;
}

static int t_args(void)
{
    static const char *const with[3] = { "check", "consent", "run" };
    char dir[300], said[4096];

    snprintf(g_ctx, sizeof(g_ctx), "args");
    /* a folder that does not exist: no log file of its own, nothing started */
    snprintf(dir, sizeof(dir), "%s/args-none", g_root);
    for (size_t i = 0; i < 3; i++) {
        CHECK(args_run(with[i], dir, "--trust-height", "5", NULL, NULL, said,
                       sizeof(said)) == 2 &&
              strstr(said, "go together") != NULL, "one without the other");
        CHECK(args_run(with[i], dir, "--trust-height", "5", "--trust-hash", "zz",
                       said, sizeof(said)) == 2 &&
              strstr(said, "128 hex") != NULL, "a hash that is none");
    }
    CHECK(args_run("status", dir, "--trust-height", "5", NULL, NULL, said,
                   sizeof(said)) == 2 &&
          strstr(said, "unknown or incomplete option") != NULL,
          "status takes no starting block");

    /* stopped before there was an answer: not the exit code of "open" and of
     * "signed" */
    CHECK(nlcmd_command_exit_code("check", NLCMD_STOPPED) == 1 &&
          nlcmd_command_exit_code("consent", NLCMD_STOPPED) == 1 &&
          nlcmd_command_exit_code("run", NLCMD_STOPPED) == 0,
          "a stopped check and a stopped consent end with 1, a stopped run with 0");
    CHECK(nlcmd_command_exit_code("check", NLCMD_REACHABLE) == 0 &&
          nlcmd_command_exit_code("check", NLCMD_NOT_REACHABLE) == 3 &&
          nlcmd_command_exit_code("consent", NLCMD_OK) == 0 &&
          nlcmd_command_exit_code("consent", NLCMD_E_EXPIRED) == 5,
          "every other result as before");
    return 0;
}

/* ── the texts ───────────────────────────────────────────────────────── */

static int t_texts(void)
{
    static const char *const bad[] = {
        "epoch", "seat", "context", "mode 0", "hub", ".c:", "errno", "rc=",
        "nls_", "nlsc", "NLCMD", "segment 0", "sdb"
    };
    char s[256];

    snprintf(g_ctx, sizeof(g_ctx), "texts");
    for (int rc = 0; rc < NLCMD_RC_COUNT; rc++) {
        const nlcmd_text_t *t = nlcmd_text((nlcmd_rc_t)rc);

        CHECK(t->happened[0] && t->meaning[0] && t->next[0],
              "all three texts exist");
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            CHECK(strstr(t->happened, bad[i]) == NULL &&
                  strstr(t->meaning, bad[i]) == NULL &&
                  strstr(t->next, bad[i]) == NULL, "no internal word");
        }
    }
    for (int st = 0; st <= NLS_ST_TRUST_EXPIRED; st++) {
        nlcmd_state_t x;

        memset(&x, 0, sizeof(x));
        x.valid = 1;
        x.state = st;
        nlcmd_state_sentence(&x, s, sizeof(s));
        CHECK(s[0], "a sentence for every state");
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
            CHECK(strstr(s, bad[i]) == NULL, "no internal word in a sentence");
        /* a closed port: named for a node that is (or can be) paid, not for one
         * that has left the network */
        x.port = 2;
        nlcmd_state_sentence(&x, s, sizeof(s));
        if (st == NLS_ST_RELEASED_PREV || st == NLS_ST_RELEASED_OUT)
            CHECK(strncmp(s, "Released.", 9) == 0,
                  "a node that has left: no word about its closed port");
        else if (st == NLS_ST_ACTIVE || st == NLS_ST_EXITING || st == NLS_ST_WAITING)
            CHECK(strncmp(s, "Port closed", 11) == 0,
                  "a closed port is named while the node is registered");
    }
    {
#ifdef _WIN32
        static const char fw[] = "the Windows firewall";
#else
        static const char fw[] = "this computer's firewall";
#endif
        nlcmd_state_t x;

        memset(&x, 0, sizeof(x));
        x.valid = 1;
        x.state = NLS_ST_ACTIVE;
        x.port = 2;
        nlcmd_state_sentence(&x, s, sizeof(s));
        CHECK(strstr(s, fw) != NULL &&
              strstr(nlcmd_text(NLCMD_NOT_REACHABLE)->next, fw) != NULL,
              "a closed port: the firewall of this system is named");
    }
    {   /* the skipped sentence: today's words before the storage-offline rule,
         * the new words from it (a row of 3 is the new rule too) */
        nlcmd_state_t x;
        char          old_s[400], new_s[400], new3[400];

        memset(&x, 0, sizeof(x));
        x.valid = 1;
        x.state = NLS_ST_SKIPPED;
        nlcmd_state_sentence(&x, old_s, sizeof(old_s));
        CHECK(strcmp(old_s,
                     "Skipped: this node failed the network's checks several "
                     "times in a row, so it gets no files and no pay for now. "
                     "The usual reason is a closed port or a computer that was "
                     "off. Keep the port open and wait; your files stay.") == 0,
              "the old rule: today's skipped sentence, word for word");
        x.fail_limit = 24;
        x.rule_new = 1;
        nlcmd_state_sentence(&x, new_s, sizeof(new_s));
        CHECK(strstr(new_s, "Keep the port open and the computer on; it gets "
                            "its place back by itself. Your files stay.") != NULL &&
              strstr(new_s, "and wait") == NULL,
              "the new rule: its place comes back by itself");
        x.fail_limit = 3;
        nlcmd_state_sentence(&x, new3, sizeof(new3));
        CHECK(strcmp(new3, new_s) == 0,
              "a row of 3 is the new rule: the same words as at 24");
        x.fail_limit = 24;
        x.rule_new = 0;
        nlcmd_state_sentence(&x, new3, sizeof(new3));
        CHECK(strcmp(new3, old_s) == 0, "a limit without the flag is the old rule");
    }
    CHECK(nlcmd_exit_code(NLCMD_REACHABLE) == 0 &&
          nlcmd_exit_code(NLCMD_NOT_REACHABLE) == 3 &&
          nlcmd_exit_code(NLCMD_NOT_ENOUGH_ANSWERS) == 4,
          "three results, three exit codes");
    CHECK(nlcmd_exit_code(NLCMD_E_ARGS) == 2 && nlcmd_exit_code(NLCMD_E_DIR) == 1,
          "usage 2, failure 1");
    return 0;
}

/* ── the chain's pace (decision 2026-12-25) ─────────────────────────── */

#define PSEC(x) ((int64_t)(x) * 1000000000LL)

/* Proves: the pace is measured from (announced height, monotonic time) samples
 * and is known only when the oldest and the newest are 300 s and one block apart;
 * 4.7 s and 64.6 s a block come out as 4700 and 64600 ms; a height that goes down
 * by NLCMD_PACE_FALL_BLOCKS or less is left out, one that goes down by more
 * starts the measurement again; the base and the middle sample rotate every 30
 * minutes so the window stays between 30 and 60 minutes; the consent's hours and
 * the WAITING sentence follow the pace and say nothing of time without it; after
 * a long sleep (8 hours at 4.7 s, the verified height standing still) the
 * announced height is above the cap of nlsh_reach_height_of, so no sample is
 * given (nlcmd_pace_height) and the pace is measured from real heights only,
 * about 4700 ms (the negative control feeds the capped height and gets a pace far
 * above it); more blocks than one per 4 s since the last sample (a clock that
 * stood still during a sleep) start the measurement again. Pure functions; no flags; leaves nothing behind.
 * Falsely passes only if the arithmetic of the test and of the function are
 * wrong the same way. */
static int t_pace(void)
{
    nlcmd_pace_t   p;
    nlcmd_state_t  x;
    char           s[256];

    snprintf(g_ctx, sizeof(g_ctx), "pace");
    nlcmd_pace_init(&p);
    CHECK(nlcmd_pace_block_ms(&p) == 0, "no sample: not known");
    nlcmd_pace_note(&p, 0, PSEC(1));
    CHECK(nlcmd_pace_block_ms(&p) == 0 && !p.have_base, "a height of 0 is no sample");
    nlcmd_pace_note(&p, 1000, PSEC(10));
    CHECK(nlcmd_pace_block_ms(&p) == 0, "one sample: not known");
    nlcmd_pace_note(&p, 1100, PSEC(10 + 299));
    CHECK(nlcmd_pace_block_ms(&p) == 0, "299 s apart: not known");
    nlcmd_pace_note(&p, 1100, PSEC(10 + 301));
    CHECK(nlcmd_pace_block_ms(&p) == 3010, "301 s and 100 blocks: known, 3010 ms");
    nlcmd_pace_init(&p);
    nlcmd_pace_note(&p, 1000, PSEC(1));
    nlcmd_pace_note(&p, 1000, PSEC(400));
    CHECK(nlcmd_pace_block_ms(&p) == 0, "399 s but no block: not known");
    nlcmd_pace_note(&p, 1001, PSEC(401));
    CHECK(nlcmd_pace_block_ms(&p) == 400000, "one block in 400 s: 400 000 ms");

    nlcmd_pace_init(&p);
    nlcmd_pace_note(&p, 1000, PSEC(100));
    nlcmd_pace_note(&p, 2000, PSEC(100) + PSEC(4700));
    CHECK(nlcmd_pace_block_ms(&p) == 4700, "1000 blocks in 4700 s: 4.7 s a block");
    nlcmd_pace_init(&p);
    nlcmd_pace_note(&p, 1000, PSEC(100));
    nlcmd_pace_note(&p, 1100, PSEC(100) + PSEC(6460));
    CHECK(nlcmd_pace_block_ms(&p) == 64600, "100 blocks in 6460 s: 64.6 s a block");

    nlcmd_pace_init(&p);
    nlcmd_pace_note(&p, 5000, PSEC(100));
    nlcmd_pace_note(&p, 6000, PSEC(100) + PSEC(4700));
    CHECK(nlcmd_pace_block_ms(&p) == 4700, "known");
    nlcmd_pace_note(&p, 6000 - NLCMD_PACE_FALL_BLOCKS, PSEC(5000));
    CHECK(nlcmd_pace_block_ms(&p) == 4700 && p.last_h == 6000,
          "a small fall (a validator came or went): the sample is left out");
    nlcmd_pace_note(&p, 6000 - NLCMD_PACE_FALL_BLOCKS - 1, PSEC(5100));
    CHECK(nlcmd_pace_block_ms(&p) == 0 &&
              p.base_h == 6000 - NLCMD_PACE_FALL_BLOCKS - 1,
          "one block more: the samples so far were wrong, it starts again");
    nlcmd_pace_note(&p, 100, PSEC(6000));
    CHECK(nlcmd_pace_block_ms(&p) == 0 && p.base_h == 100,
          "a height far below starts it again from that sample");
    nlcmd_pace_note(&p, 200, PSEC(6400));
    CHECK(nlcmd_pace_block_ms(&p) == 4000, "100 blocks in 400 s");
    nlcmd_pace_note(&p, 200, PSEC(6300));
    CHECK(nlcmd_pace_block_ms(&p) == 4000, "a time that does not rise is ignored");

    /* the window: a sample a minute for three hours at 4.7 s a block */
    nlcmd_pace_init(&p);
    {
        int ok = 1, known = 0;
        for (int t = 0; t <= 3 * 3600; t += 60) {
            nlcmd_pace_note(&p, 1000 + (uint64_t)((int64_t)t * 1000 / 4700),
                            PSEC(1000) + PSEC(t));
            if (t >= 3600) {
                const int64_t w = p.last_ns - p.base_ns;
                if (w < PSEC(1800) || w > PSEC(3600) + PSEC(60)) ok = 0;
            }
            if (t >= 3600) {
                const uint32_t ms = nlcmd_pace_block_ms(&p);
                known++;
                if (ms < 4690 || ms > 4710) ok = 0;
            }
        }
        CHECK(ok && known > 100, "rotated every 30 minutes: a window of 30 to 60 "
              "minutes, and the pace stays 4.7 s");
    }

    snprintf(g_ctx, sizeof(g_ctx), "pace: after a long sleep, no capped sample");
    {
        const uint64_t E = (uint64_t)DNAC_EPOCH_LENGTH, X = 1000000;
        const uint64_t after = X + 6128;        /* 8 hours at 4.7 s above X      */
        nlcmd_pace_t   old;
        uint64_t       shown = 0, latest = X;
        int            fed = 0;
        int64_t        t = PSEC(100000);

        nlcmd_pace_init(&p);
        nlcmd_pace_init(&old);
        CHECK(!nlcmd_pace_height(X, after, E, &shown) &&
                  shown == X + 2 * E,
              "above the cap: no sample, and the shown height is the capped one");
        CHECK(nlcmd_pace_height(X, X + 2 * E, E, &shown) && shown == X + 2 * E &&
                  nlcmd_pace_height(X, X + 5, E, &shown) && shown == X + 5 &&
                  nlcmd_pace_height(X, X - 3, E, &shown) && shown == X,
              "on the cap, inside it and below the verified height: a sample");
        /* an hour with the verified header standing still: the validators already
         * announce what the chain has reached */
        for (int s = 0; s <= 3600; s += 60) {
            const uint64_t ann = after + (uint64_t)((int64_t)s * 1000 / 4700);
            if (nlcmd_pace_height(latest, ann, E, &shown)) {
                nlcmd_pace_note(&p, shown, t + PSEC(s));
                fed++;
            }
        }
        CHECK(fed == 0 && nlcmd_pace_block_ms(&p) == 0 && !p.have_base,
              "no sample while capped: the pace is not known, not measured wrongly");
        /* a header look reaches the announced height (and goes on doing so):
         * from now on real samples */
        t += PSEC(3600);
        for (int s = 0; s <= 1800; s += 60) {
            const uint64_t ann = after + (uint64_t)((int64_t)(3600 + s) * 1000 / 4700);
            latest = ann;
            if (nlcmd_pace_height(latest, ann, E, &shown)) {
                nlcmd_pace_note(&p, shown, t + PSEC(s));
                fed++;
            }
        }
        CHECK(fed == 31 && nlcmd_pace_block_ms(&p) >= 4680 &&
                  nlcmd_pace_block_ms(&p) <= 4720,
              "real heights only: about 4700 ms");
        /* the clock counted the 8 hours: the cut height as a sample */
        nlcmd_pace_note(&old, X, t - PSEC(8 * 3600));
        (void)nlcmd_pace_height(X, after, E, &shown);
        nlcmd_pace_note(&old, shown, t);
        CHECK(nlcmd_pace_block_ms(&old) > 9000,
              "negative control: the capped height fed as a sample gives a pace "
              "that is far too slow");
    }

    /* a computer that slept while its monotonic clock stood still: the samples
     * from before the sleep must not be one end of the window */
    snprintf(g_ctx, sizeof(g_ctx), "pace: the clock stood still while the chain ran on");
    {
        uint64_t h = 1000000;
        int64_t  t = PSEC(100000);

        nlcmd_pace_init(&p);
        for (int i = 0; i <= 20; i++, h += 13, t += PSEC(61))
            nlcmd_pace_note(&p, h, t);
        CHECK(nlcmd_pace_block_ms(&p) >= 4650 && nlcmd_pace_block_ms(&p) <= 4750,
              "before the sleep: 13 blocks in 61 s");
        h += 766;                                /* an hour of blocks             */
        nlcmd_pace_note(&p, h, t);
        CHECK(nlcmd_pace_block_ms(&p) == 0 && p.base_h == h,
              "766 blocks in a minute of this clock: the measurement starts again");
        for (int i = 0; i <= 6; i++) {
            h += 13;
            t += PSEC(61);
            nlcmd_pace_note(&p, h, t);
        }
        CHECK(nlcmd_pace_block_ms(&p) >= 4650 && nlcmd_pace_block_ms(&p) <= 4750,
              "and is right again after five minutes");
        h += 70;                                 /* 15 blocks a minute + 60      */
        nlcmd_pace_note(&p, h, t + PSEC(61));
        CHECK(nlcmd_pace_block_ms(&p) != 0,
              "a rise the age of the answers explains is a sample");
    }

    snprintf(g_ctx, sizeof(g_ctx), "pace: hours and sentences");
    CHECK(nlcmd_valid_hours(1000, 4700) == 1 && nlcmd_valid_hours(500, 4700) == 0 &&
              nlcmd_valid_hours(10000, 64600) == 179 &&
              nlcmd_valid_hours(1000, 0) == -1,
          "valid for about N hours: whole hours from the pace, 0 = under an hour, "
          "-1 = not known (no clamp to 1 hour any more)");
    memset(&x, 0, sizeof(x));
    x.valid = 1;
    x.state = NLS_ST_WAITING;
    nlcmd_state_sentence(&x, s, sizeof(s));
    CHECK(strstr(s, "next period. Nothing to do.") != NULL &&
              strstr(s, "hour") == NULL && strstr(s, "(") == NULL,
          "no pace: the period is named without a time");
    x.block_ms = 4700;
    nlcmd_state_sentence(&x, s, sizeof(s));
    CHECK(strstr(s, "next period (about ") != NULL && strstr(s, "an hour") == NULL,
          "the pace known: the length of a period, computed");
    x.block_ms = 64600;
    {
        char s2[256];
        nlcmd_state_sentence(&x, s2, sizeof(s2));
        CHECK(strstr(s2, "next period (about ") != NULL && strcmp(s, s2) != 0,
              "another pace: another time");
    }
    return 0;
}

/* ── status ──────────────────────────────────────────────────────────── */

static nlcmd_state_t sample_state(uint32_t held)
{
    nlcmd_state_t s;

    memset(&s, 0, sizeof(s));
    s.valid = 1;
    s.written_unix = wall_unix();
    s.pid = 1234;
    s.state = NLS_ST_ACTIVE;
    s.port = 1;
    s.port_since_unix = s.written_unix;
    snprintf(s.address, sizeof(s.address), "203.0.113.7:4004");
    s.files_held = held;
    s.files_assigned = 7;
    s.downloading = 3;
    s.periods_held = 3;
    s.periods_of = 7;
    s.last_block = 99;
    s.last_block_unix = s.written_unix;
    s.block_ms = 64600;                         /* the measured pace (decision 2026-12-25) */
    s.newest_block = 120;                       /* the announced height, newer than 99 */
    s.newest_block_unix = s.written_unix - 3;
    s.closed_since_unix = s.written_unix - 500;
    s.grace_until = 1500;
    s.grace_fails = 2;
    s.fail_limit = 24;                          /* the storage-offline rule, L = 24 */
    s.rule_new = 1;
    s.files_last = 54;
    s.open_unix = s.written_unix - 520;
    return s;
}

typedef struct {
    const char    *dir;
    _Atomic int    stop;
    int            writes;
} wr_t;

static void *writer_main(void *a)
{
    wr_t *w = a;

    for (uint32_t i = 1; !atomic_load(&w->stop); i++) {
        nlcmd_state_t s = sample_state(i % 1000);

        if (nlcmd_status_write(w->dir, &s) == 0) w->writes++;
    }
    return NULL;
}

typedef struct {
    nodus_sdb_t *db;
    _Atomic int  stop;
    _Atomic int          ok, bad;
} dbw_t;

static void *db_main(void *a)
{
    dbw_t *w = a;

    while (!atomic_load(&w->stop)) {
        if (nodus_sdb_begin(w->db) == NODUS_SDB_OK &&
            nodus_sdb_commit(w->db) == NODUS_SDB_OK) w->ok++;
        else w->bad++;
        qgp_platform_sleep_ms(1);
    }
    return NULL;
}

static int t_status(void)
{
    char          dir[300], p[600];
    nlcmd_cfg_t   cfg;
    nlcmd_state_t s, r;
    char          text[2048];
    intptr_t      lk;
    nlcmd_init_t  init;

    snprintf(g_ctx, sizeof(g_ctx), "status");
    new_dir(dir, sizeof(dir), "status1");
    cfg_for(&cfg, dir, g_chain_a);
    CHECK(nlcmd_init(&cfg, &init) == NLCMD_OK, "init");

    CHECK(nlcmd_status_read(&cfg, &r) == NLCMD_E_NO_STATUS,
          "never started: there is no file");

    s = sample_state(2);
    CHECK(nlcmd_status_write(dir, &s) == 0, "write");
    snprintf(p, sizeof(p), "%s/storage.status", dir);
    {
        size_t n = 0;
        uint8_t *b = slurp(p, &n);

        CHECK(b != NULL && n < sizeof(text), "the file is small");
        memcpy(text, b, n);
        text[n] = '\0';
        free(b);
    }
    CHECK(nlcmd_status_parse(text, &r) == 0 && r.files_held == 2 &&
          r.files_assigned == 7 && r.periods_of == 7 && r.last_block == 99 &&
          strcmp(r.address, "203.0.113.7:4004") == 0 && r.state == NLS_ST_ACTIVE &&
          r.closed_since_unix == s.closed_since_unix && r.grace_until == 1500 &&
          r.grace_fails == 2 &&
          r.files_last == 54 &&
          r.open_unix == s.open_unix && s.open_unix != 0,
          "the file round trip (closed_since, open_last and grace_until included)");
    CHECK(r.block_ms == 64600 && r.newest_block == 120 &&
          r.newest_block_unix == s.newest_block_unix,
          "the pace and the newest block heard of go through the file");
    CHECK(r.fail_limit == 24 && r.rule_new == 1 &&
          nlcmd_limit_of(&r) == 24 && nlcmd_rule_new_of(&r) == 1,
          "the limit of the storage rule and the new-rule flag go through the file");
    CHECK(nlcmd_status_parse("storage-status 1\nwritten=5\nstate=0\n", &r) == 0 &&
          r.fail_limit == 0 && r.rule_new == 0 &&
          nlcmd_limit_of(&r) == NODUS_STORAGE_RULE_OLD_LIMIT &&
          nlcmd_rule_new_of(&r) == 0,
          "a file of an older program carries no rule: the old rule, limit 3");
    CHECK(nlcmd_status_parse("storage-status 1\nwritten=5\nstate=0\n"
                             "fail_limit=3\nrule_new=1\n", &r) == 0 &&
          nlcmd_rule_new_of(&r) == 1 && nlcmd_limit_of(&r) == 3,
          "a row of 3 IS the new rule: the flag, not the number, decides");
    CHECK(nlcmd_status_parse("storage-status 1\nwritten=5\nstate=0\n"
                             "fail_limit=2\nrule_new=1\n", &r) == 0 &&
          nlcmd_rule_new_of(&r) == 0 &&
          nlcmd_limit_of(&r) == NODUS_STORAGE_RULE_OLD_LIMIT,
          "a limit outside 3..72 is no new rule");
    CHECK(nlcmd_status_parse("storage-status 1\nwritten=5\nstate=0\n"
                             "fail_limit=24\nrule_new=0\n", &r) == 0 &&
          nlcmd_rule_new_of(&r) == 0,
          "no flag, no new rule");
    CHECK(nlcmd_status_parse("storage-status 1\nwritten=5\nstate=0\n", &r) == 0 &&
          r.closed_since_unix == 0 && r.grace_until == 0 && r.files_last == 0 &&
          r.grace_fails == 0 &&
          r.open_unix == 0 && r.block_ms == 0 && r.newest_block == 0 &&
          r.newest_block_unix == 0,
          "a file of an older program has none of these fields: they are 0 "
          "(the pace: not known)");

    /* the failed epochs from before the grace, from the row of set(H): it counts
     * the epochs up to H - 2E. Grace [7200, 7920), E = 720; two epochs had failed
     * before it and the port stays closed */
    {
        static const struct { uint64_t H, E; uint32_t fs; uint64_t g; uint32_t want; } gf[] = {
            { 7200, 720, 1, 7920, 2 },   /* 6480 is not settled yet: counted as failed */
            { 7920, 720, 2, 7920, 2 },   /* all before the grace, 7200 is in it        */
            { 8640, 720, 2, 7920, 2 },   /* 7200 settled: the chain left the counter   */
            { 9360, 720, 3, 7920, 2 },   /* 7920 settled, failed: taken off again      */
            { 10080, 720, 4, 7920, 2 },
            { 9360, 720, 0, 7920, 0 },   /* 7920 was good: the counter is 0            */
            { 9360, 720, 3, 0, 0 },      /* no grace                                   */
            { 9360, 0, 3, 7920, 0 },
        };

        for (size_t i = 0; i < sizeof(gf) / sizeof(gf[0]); i++) {
            snprintf(g_ctx, sizeof(g_ctx), "grace_fails %zu", i);
            CHECK(nlcmd_grace_fails(gf[i].H, gf[i].E, gf[i].fs, gf[i].g, 0) == gf[i].want,
                  "failed epochs from before the grace");
        }
        snprintf(g_ctx, sizeof(g_ctx), "status");
    }

    /* the NEW rule (build conditions §2: in grace a counter of 0 stays 0, a
     * counter above 0 goes on): the counter at the end of the grace if every
     * epoch the row has not settled failed. Same grace [7200, 7920), E = 720.
     * The expectations are written from the derivation in the header of
     * nlcmd_grace_fails (epochs that START at or before H - 2E are in the row;
     * the ones starting in [H - E, g) are not and are assumed failed, only for
     * a counter above 0). */
    {
        static const struct { uint64_t H, E; uint32_t fs; uint64_t g; uint32_t want;
                              const char *what; } gn[] = {
            { 7200, 720, 0, 7920, 0, "in grace, counter 0: stays 0 (the old rule says 1)" },
            { 7200, 720, 2, 7920, 4, "in grace, counter 2: 7200 and 6480 may still fail" },
            { 7920, 720, 0, 7920, 0, "just over the end of the grace, counter 0" },
            { 7920, 720, 2, 7920, 3, "the last grace epoch (7200) is not in the row yet" },
            { 8640, 720, 3, 7920, 3, "every grace epoch is in the row: the counter itself" },
            { 9360, 720, 4, 7920, 3, "7920 settled and failed: taken off again" },
            { 10080, 720, 5, 7920, 3, "two epochs after the grace" },
            { 9360, 720, 0, 7920, 0, "counter 0" },
            { 9360, 720, 1, 7920, 0, "only the epoch after the grace failed: 0 at its end" },
            { 9360, 720, 3, 0, 0, "no grace" },
            { 9360, 0, 3, 7920, 0, "no epoch length" },
        };

        for (size_t i = 0; i < sizeof(gn) / sizeof(gn[0]); i++) {
            snprintf(g_ctx, sizeof(g_ctx), "grace_fails new rule %zu: %s", i, gn[i].what);
            CHECK(nlcmd_grace_fails(gn[i].H, gn[i].E, gn[i].fs, gn[i].g, 1) == gn[i].want,
                  "the counter at the end of the grace, new rule");
        }
        /* the old branch is the old function: the same row, rule 0 and 1, differ */
        snprintf(g_ctx, sizeof(g_ctx), "grace_fails old vs new");
        CHECK(nlcmd_grace_fails(7200, 720, 0, 7920, 0) == 1 &&
              nlcmd_grace_fails(7200, 720, 0, 7920, 1) == 0,
              "a counter of 0 in grace: 1 under the old rule, 0 under the new");
        snprintf(g_ctx, sizeof(g_ctx), "status");
    }

    /* what a node remembers over its runs (nlcmd_port_times), one state after the
     * other; `file` 1: a new run, the state before goes through the status file */
    {
        static const struct {
            int      file, state, port; uint32_t given; int64_t t;
            int64_t  closed, open; uint32_t last; const char *what;
        } q[] = {
            { 0, NLS_ST_STARTING, 0, 0, 100, 0, 0, 0, "nothing known yet" },
            { 0, NLS_ST_ACTIVE, 2, 7, 110, 110, 0, 7, "never seen open, closed: now" },
            { 0, NLS_ST_ACTIVE, 0, 7, 120, 110, 0, 7, "not known in between: kept" },
            { 0, NLS_ST_ACTIVE, 1, 7, 130, 0, 130, 7, "open ends it" },
            { 0, NLS_ST_ACTIVE, 1, 54, 140, 0, 140, 54, "still open, more files" },
            { 0, NLS_ST_ACTIVE, 2, 54, 141, 140, 140, 54, "closed: since it was last seen open" },
            { 0, NLS_ST_ACTIVE, 2, 54, 150, 140, 140, 54, "closed again: the old time" },
            { 1, NLS_ST_STARTING, 0, 0, 200, 140, 140, 54, "a new run: kept, before any proof" },
            { 0, NLS_ST_SKIPPED, 2, 0, 210, 140, 140, 54, "the files are gone: the last number stays" },
            { 0, NLS_ST_SKIPPED, 1, 0, 220, 0, 220, 54, "open again" },
            { 1, NLS_ST_STARTING, 0, 0, 900, 0, 220, 54, "off for long, a short run without a proof" },
            { 1, NLS_ST_STARTING, 0, 0, 990, 0, 220, 54, "off again" },
            { 0, NLS_ST_STATUS_UNKNOWN, 1, 0, 991, 0, 220, 54, "open, the registration not known" },
            { 0, NLS_ST_ACTIVE, 2, 0, 995, 220, 220, 54, "closed: since the last time it was seen open" },
            { 0, NLS_ST_NOT_REGISTERED, 2, 0, 999, 0, 0, 54, "not registered: nothing is lost" },
            { 0, NLS_ST_ACTIVE, 2, 5, 1010, 1010, 0, 5, "registered again, closed: now" },
        };
        nlcmd_state_t last, st;
        char          sp[600], text[2048];

        memset(&last, 0, sizeof(last));
        snprintf(sp, sizeof(sp), "%s/storage.status", dir);
        for (size_t i = 0; i < sizeof(q) / sizeof(q[0]); i++) {
            if (q[i].file) {
                size_t   n = 0;
                uint8_t *b;

                CHECK(nlcmd_status_write(dir, &last) == 0, "the file of the run before");
                b = slurp(sp, &n);
                CHECK(b != NULL && n < sizeof(text), "read back");
                memcpy(text, b, n);
                text[n] = '\0';
                free(b);
                memset(&last, 0xee, sizeof(last));
                CHECK(nlcmd_status_parse(text, &last) == 0, "parsed");
            }
            st = sample_state(3);
            st.state = q[i].state;
            st.port = q[i].port;
            st.files_assigned = q[i].given;
            st.written_unix = q[i].t;
            st.closed_since_unix = st.open_unix = 77;       /* what it sets, it sets */
            st.files_last = 77;
            nlcmd_port_times(&st, &last);
            CHECK(st.closed_since_unix == q[i].closed && st.open_unix == q[i].open &&
                  st.files_last == q[i].last, q[i].what);
            last = st;
        }
        CHECK(nlcmd_status_write(dir, &s) == 0, "the file of this case again");
    }

    CHECK(nlcmd_status_read(&cfg, &r) == NLCMD_E_NOT_RUNNING && !r.running,
          "a fresh file and a free folder: the program crashed, not running");

    lk = qgp_platform_acquire_identity_lock(dir);
    CHECK(lk >= 0, "take the folder's lock as `run` does");
    CHECK(nlcmd_status_read(&cfg, &r) == NLCMD_OK && r.running &&
          r.age_s >= 0 && r.age_s < 30, "a fresh file and a locked folder");
    s = sample_state(2);
    s.written_unix = wall_unix() - (int64_t)NLCMD_STATUS_STALE_S - 30;
    CHECK(nlcmd_status_write(dir, &s) == 0, "write an old one");
    CHECK(nlcmd_status_read(&cfg, &r) == NLCMD_E_NOT_RUNNING && !r.running,
          "an old file is not running even with the lock held");
    qgp_platform_release_identity_lock(lk);

    /* the replacement under a reader: never a half file */
    {
        wr_t       w;
        pthread_t  th;
        int        bad = 0, reads = 0;
        int64_t    until = now_ns() + 1500000000LL;

        memset(&w, 0, sizeof(w));
        w.dir = dir;
        CHECK(pthread_create(&th, NULL, writer_main, &w) == 0, "writer");
        while (now_ns() < until) {
            size_t n = 0;
            uint8_t *b = slurp(p, &n);

            if (b != NULL) {
                if (n >= sizeof(text)) bad++;
                else {
                    memcpy(text, b, n);
                    text[n] = '\0';
                    if (nlcmd_status_parse(text, &r) != 0 ||
                        r.files_assigned != 7 || r.periods_of != 7) bad++;
                }
                free(b);
                reads++;
            }
        }
        atomic_store(&w.stop, 1);
        pthread_join(th, NULL);
        CHECK(reads > 50 && w.writes > 50, "both ran");
        CHECK(bad == 0, "a reader never sees a half file");
    }

    /* status never opens storage.db */
    {
        char dbp[600];

        snprintf(dbp, sizeof(dbp), "%s/storage.db", dir);
        CHECK(nodus_fs_unlink_if_exists(dbp) == 0, "remove the database");
        CHECK(qgp_platform_mkdir(dbp) == 0, "a folder named storage.db");
        s = sample_state(1);
        CHECK(nlcmd_status_write(dir, &s) == 0, "write");
        for (int i = 0; i < 20; i++)
            CHECK(nlcmd_status_read(&cfg, &r) == NLCMD_E_NOT_RUNNING &&
                  r.files_assigned == 7, "status works without storage.db");
        CHECK(nodus_fs_is_dir(dbp) == 1, "it left the folder as it was");
        qgp_platform_rmdir_recursive(dbp);
    }

    /* a real storage.db in use while status is called in a loop */
    {
        char         dbp[600];
        nodus_sdb_t *db = NULL;
        dbw_t        w;
        pthread_t    th;

        snprintf(dbp, sizeof(dbp), "%s/storage.db", dir);
        CHECK(nlsc_db_open(dbp, g_chain_a, &db) == NLSC_DB_CREATED || db != NULL,
              "open storage.db as `run` does");
        CHECK(db != NULL, "a handle");
        memset(&w, 0, sizeof(w));
        w.db = db;
        CHECK(pthread_create(&th, NULL, db_main, &w) == 0, "db thread");
        {   /* until the running program has used its database often enough
             * while `status` was called: a condition, not a count of calls */
            const int64_t until = now_ns() + 30LL * 1000000000LL;

            for (int i = 0; (i < 20 || atomic_load(&w.ok) <= 5) &&
                            now_ns() < until; i++) {
                s = sample_state((uint32_t)i);
                (void)nlcmd_status_write(dir, &s);
                (void)nlcmd_status_read(&cfg, &r);
            }
        }
        atomic_store(&w.stop, 1);
        pthread_join(th, NULL);
        CHECK(w.ok > 5 && w.bad == 0, "the running program saw no disk error");
        nodus_sdb_close(db);
    }
    return 0;
}

/* ── a scripted light client for `run` ───────────────────────────────── */

typedef struct {
    _Atomic int opens, closes, updates, reroots, interrupts, sessions_calls;
    _Atomic int in_proof, release_proof, state_proofs;
    _Atomic int expire_next;      /* update reports "expired" while this is 1 */
    _Atomic int allow_reroot;
    _Atomic int fail_reroot;      /* the next reroots fail at once            */
    _Atomic int passes;           /* passes of the chain loop                 */
    _Atomic int block_proof;
    _Atomic int stopping;         /* set by interrupt(): the waits end        */
    _Atomic int maintains;        /* calls of maintain                        */
    _Atomic int maintain_fatal;   /* maintain reports a fault of the program  */
    _Atomic int maintain_no_net;  /* maintain reports that no session is ready */
    _Atomic int maintain_look;    /* maintain asks for a look for a header    */
    _Atomic int maintain_locked;  /* maintain reports a locked light client   */
    _Atomic int give_ctx;         /* the next pass of the loop makes the chain
                                   * object believe it has a context          */
    _Atomic int hold_open;        /* open waits while this is 1 (10 s at most) */
    nlsc_t     *chain;            /* read only after give_ctx was set         */
    int         have_latest;
    size_t      nodes;
} script_t;

static int sc_open(void *u, nls_t *hub, void (*pump)(void *), void *pu)
{
    script_t *s = u;
    int64_t   until = now_ns() + 10LL * 1000000000LL;

    (void)hub; (void)pump; (void)pu;
    atomic_fetch_add(&s->opens, 1);
    while (atomic_load(&s->hold_open) && now_ns() < until)
        qgp_platform_sleep_ms(5);
    return LIGHT_CORE_OK;
}

static int sc_update(void *u, nlcmd_upd_t *o)
{
    script_t *s = u;

    memset(o, 0, sizeof(*o));
    atomic_fetch_add(&s->updates, 1);
    if (atomic_load(&s->expire_next)) o->expired = 1;
    return 0;
}

static int sc_reroot(void *u)
{
    script_t *s = u;
    int64_t   until = now_ns() + 10LL * 1000000000LL;

    atomic_fetch_add(&s->reroots, 1);
    if (atomic_load(&s->fail_reroot)) return LIGHT_CORE_FAIL;
    while (!atomic_load(&s->allow_reroot) && now_ns() < until)
        qgp_platform_sleep_ms(10);
    atomic_store(&s->expire_next, 0);
    return LIGHT_CORE_OK;
}

static void sc_sessions(void *u, int open) { (void)open;
    atomic_fetch_add(&((script_t *)u)->sessions_calls, 1); }

static void sc_interrupt(void *u)
{
    script_t *s = u;

    atomic_fetch_add(&s->interrupts, 1);
    atomic_store(&s->release_proof, 1);
    atomic_store(&s->stopping, 1);
}

static void sc_close(void *u) { atomic_fetch_add(&((script_t *)u)->closes, 1); }
/* every pass of the loop calls this once here (serve = 1 when work is due,
 * else 0, which answers "nothing waits"): a count of the passes */
static int  sc_wishes(void *u, int serve)
{
    script_t *s = u;

    (void)serve;
    atomic_fetch_add(&s->passes, 1);
    /* runs on the chain thread: the only one that may touch the chain object */
    if (atomic_exchange(&s->give_ctx, 0)) nlsc_test_set_context(s->chain, 5);
    return 0;
}

static int sc_maintain(void *u, nlcmd_upd_t *o)
{
    script_t *s = u;

    memset(o, 0, sizeof(*o));
    atomic_fetch_add(&s->maintains, 1);
    if (atomic_load(&s->maintain_fatal)) o->fatal = 1;
    if (atomic_load(&s->maintain_no_net)) o->no_network = 1;
    if (atomic_load(&s->maintain_look)) o->look_wanted = 1;
    if (atomic_load(&s->maintain_locked)) o->locked = 1;
    return 0;
}
static int  sc_valcount(void *u) { (void)u; return 0; }
static int64_t sc_mono(void *u) { (void)u; return now_ns(); }
static uint64_t sc_wall(void *u) { (void)u; return wall_ms_now(); }
static uint64_t sc_pgen(void *u) { (void)u; return 1; }
static int sc_pget(void *u, nlsh_pinned_t **o, size_t *n)
{ (void)u; *o = NULL; *n = 0; return 0; }
static int sc_lb(void *u, uint64_t h, uint8_t **b, size_t *l)
{ (void)u; (void)h; (void)b; (void)l; return NLSB_LB_NONE; }

static int sc_wait(void *u, int64_t ns, nlsc_wait_t why)
{
    script_t *s = u;
    int64_t until = now_ns() + ns;

    (void)why;
    while (now_ns() < until) {
        if (atomic_load(&s->stopping)) return 1;
        qgp_platform_sleep_ms(10);
    }
    return 0;
}

static int sc_latest(void *u, nlsc_header_t *o)
{
    script_t *s = u;

    if (!s->have_latest) return -1;
    memset(o, 0, sizeof(*o));
    o->height = 100;
    return 0;
}

static nlsc_h_t sc_header_at(void *u, uint64_t h, nlsc_header_t *o)
{ (void)u; (void)h; (void)o; return NLSC_H_FAIL; }
static int sc_valsets(void *u, uint64_t h, nlsc_valset_t *o)
{ (void)u; (void)h; memset(o, 0, sizeof(*o)); return -1; }

static nlsc_reply_t sc_state_proof(void *u, size_t node,
                                   const uint8_t (*k)[64], size_t nk,
                                   nlsc_proof_t *o)
{
    script_t *s = u;
    int64_t   until = now_ns() + 30LL * 1000000000LL;

    (void)node; (void)k; (void)nk;
    memset(o, 0, sizeof(*o));
    atomic_fetch_add(&s->state_proofs, 1);
    if (atomic_load(&s->block_proof)) {
        atomic_store(&s->in_proof, 1);
        while (!atomic_load(&s->release_proof) && now_ns() < until)
            qgp_platform_sleep_ms(5);
        atomic_store(&s->in_proof, 0);
    }
    return NLSC_R_SILENT;
}

static nlsc_reply_t sc_rows(void *u, size_t n, unsigned t, const uint8_t *a,
                            size_t al, const uint8_t (*f)[64], size_t nf,
                            nlsc_rows_t *o)
{ (void)u; (void)n; (void)t; (void)a; (void)al; (void)f; (void)nf;
  memset(o, 0, sizeof(*o)); return NLSC_R_SILENT; }
static nlsc_reply_t sc_lbk(void *u, size_t n, uint64_t h, uint8_t **b, size_t *l)
{ (void)u; (void)n; (void)h; *b = NULL; *l = 0; return NLSC_R_SILENT; }
static void sc_release(void *u, void *o) { (void)u; (void)o; }
static size_t sc_nodes(void *u) { return ((script_t *)u)->nodes; }

static void src_make(nlcmd_src_t *src, script_t *s, int blocking)
{
    memset(src, 0, sizeof(*src));
    src->user = s;
    src->io.user = s;
    src->io.now_ns = sc_mono;
    src->io.wait_ns = sc_wait;
    src->io.node_count = sc_nodes;
    src->io.latest = sc_latest;
    src->io.header_at = sc_header_at;
    src->io.validators_at = sc_valsets;
    src->io.state_proof = sc_state_proof;
    src->io.rows = sc_rows;
    src->io.light_block = sc_lbk;
    src->io.release = sc_release;
    src->open = sc_open;
    src->update = sc_update;
    src->maintain = sc_maintain;
    src->reroot = sc_reroot;
    src->sessions = sc_sessions;
    src->interrupt = sc_interrupt;
    src->serve_wishes = sc_wishes;
    src->validator_count = sc_valcount;
    src->mono_ns = sc_mono;
    src->wall_ms = sc_wall;
    src->close = sc_close;
    src->embed.user = s;
    src->embed.mono_ns = sc_mono;
    src->embed.wall_ms = sc_wall;
    src->embed.pinned_gen = sc_pgen;
    src->embed.pinned_get = sc_pget;
    src->embed.light_block = sc_lb;
    s->have_latest = blocking;     /* a header lets a refresh reach the proof */
    s->nodes = blocking ? 1 : 0;   /* no node: a refresh ends at once         */
    atomic_store(&s->block_proof, blocking);
}

static int wait_for(_Atomic int *flag, int want, int64_t limit_ns)
{
    int64_t until = now_ns() + limit_ns;

    while (atomic_load(flag) != want) {
        if (now_ns() > until) return 0;
        qgp_platform_sleep_ms(5);
    }
    return 1;
}

static void cfg_local(nlcmd_cfg_t *cfg, const char *dir)
{
    cfg_for(cfg, dir, g_chain_a);
    cfg->local_test = 1;           /* a port the system picks, loopback ok */
    cfg->bind_ip = "127.0.0.1";
}

/* Proves: the newest block of the state follows what the validators announce,
 * up and down, and is never more than two epochs above the verified block (100
 * here), so that a first validator that names a height far too high neither
 * stays on the screen nor makes a consent look expired. */
static int t_newest(void)
{
    const uint64_t E = (uint64_t)DNAC_EPOCH_LENGTH;
    const uint64_t say[4] = { (uint64_t)1 << 60, 110, 120, 119 };
    const uint64_t show[4] = { 100 + 2 * E, 110, 120, 119 };
    char          dir[300];
    nlcmd_cfg_t   cfg;
    nlcmd_init_t  init;
    script_t      sc;
    nlcmd_src_t   src;
    nlcmd_rc_t    rc;
    nlcmd_run_t  *r;
    nlcmd_state_t s;

    snprintf(g_ctx, sizeof(g_ctx), "the newest block");
    new_dir(dir, sizeof(dir), "newest");
    cfg_local(&cfg, dir);
    CHECK(nlcmd_init(&cfg, &init) == NLCMD_OK, "init");
    memset(&sc, 0, sizeof(sc));
    src_make(&src, &sc, 0);
    sc.have_latest = 1;
    r = nlcmd_run_start_with(&cfg, &src, NULL, &rc);
    CHECK(r != NULL && rc == NLCMD_OK, "started");
    for (int i = 0; i < 4; i++) {
        const int64_t until = now_ns() + 10LL * 1000000000LL;

        /* the verified block first: the bound is counted from it */
        do {
            nlcmd_run_state(r, &s);
            if (s.last_block == 100) break;
            qgp_platform_sleep_ms(5);
        } while (now_ns() < until);
        CHECK(s.last_block == 100, "the verified block");
        nls_note_announced(nlcmd_run_hub(r), say[i], now_ns());
        do {
            nlcmd_run_state(r, &s);
            if (s.newest_block == show[i]) break;
            qgp_platform_sleep_ms(5);
        } while (now_ns() < until);
        CHECK(s.newest_block == show[i] && s.newest_block_unix > 0,
              "what the validators say, bounded");
    }
    nlcmd_run_stop(r);
    CHECK(nlcmd_run_wait(r) == NLCMD_STOPPED, "stopped");
    nlcmd_run_free(r);
    return 0;
}

/* Proves: what a failed fetch of a header means for the proof that waits for it
 * (nlcmd_header_result): "not yet" when the last node said so, and also when the
 * last node was silent but another said so (one node of the list switched off);
 * silence of all of them, a bad block and every other error are a failure; a
 * locked client is that, whatever the nodes said. Pure; no flags; leaves nothing.
 * The other half (which nodes said "too high" to this very height) is
 * test_light_block_rpc for one node and stagef test_light_storage.sh step 7 (one of
 * seven nodes switched off) for the whole path. */
static int t_header_result(void)
{
    static const struct {
        int client, provider, too_high;
        nlsc_h_t want;
    } v[] = {
        { CMT_LIGHT_CLIENT_ERR_PROVIDER, CMT_LIGHT_PROVIDER_ERR_HEIGHT_TOO_HIGH, 1,
          NLSC_H_NOT_YET },
        { CMT_LIGHT_CLIENT_ERR_PROVIDER, CMT_LIGHT_PROVIDER_ERR_HEIGHT_TOO_HIGH, 0,
          NLSC_H_NOT_YET },
        { CMT_LIGHT_CLIENT_ERR_PROVIDER, CMT_LIGHT_PROVIDER_ERR_NO_RESPONSE, 1,
          NLSC_H_NOT_YET },
        { CMT_LIGHT_CLIENT_ERR_PROVIDER, CMT_LIGHT_PROVIDER_ERR_NO_RESPONSE, 0,
          NLSC_H_FAIL },
        { CMT_LIGHT_CLIENT_ERR_PROVIDER, CMT_LIGHT_PROVIDER_ERR_BAD_LIGHT_BLOCK, 1,
          NLSC_H_FAIL },
        { CMT_LIGHT_CLIENT_ERR_NO_WITNESSES, CMT_LIGHT_PROVIDER_ERR_NONE, 1,
          NLSC_H_FAIL },
        { CMT_LIGHT_CLIENT_ERR_ATTACK_LOCKED, CMT_LIGHT_PROVIDER_ERR_NO_RESPONSE, 1,
          NLSC_H_LOCKED },
        { CMT_LIGHT_CLIENT_ERR_LIGHT_CLIENT_ATTACK, CMT_LIGHT_PROVIDER_ERR_NONE, 0,
          NLSC_H_LOCKED },
    };

    for (size_t i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
        snprintf(g_ctx, sizeof(g_ctx), "header result, row %zu", i);
        CHECK(nlcmd_header_result(v[i].client, v[i].provider, v[i].too_high) ==
                  v[i].want, "the class of the failure");
    }
    return 0;
}

/* Proves: the upkeep of the nodes and pins (nlcmd_src_t.maintain) is called by
 * the loop right after the look at this node's own row, once per interval and
 * not at every pass, without a look for a header (the scripted update is not
 * called by it); what it reports is obeyed: no_network is shown (and told), a
 * fault of the program ends the run, look_wanted makes the loop look for a header
 * once, a locked light client sets the hub's state that closes the host. The context the look needs is given to the
 * chain object by the scripted source's own callback on the chain thread
 * (nlsc_test_set_context), because a context is published only by a refresh that
 * verified real proofs, which this scripted client cannot give. NOT covered here:
 * the second call, after a PUBLISHED refresh, for the same reason; it is the same
 * helper (run_maintain), one line after the refresh. Flags: none; leaves a
 * mkdtemp directory per case under g_root (removed with it). About 4 s. Falsely
 * passes if another call of the loop ran maintain: the count is exact (1). */
static int t_maintain(void)
{
    static const char *names[5] = { "maintain_once", "maintain_nonet",
                                    "maintain_fatal", "maintain_look",
                                    "maintain_locked" };

    for (int k = 0; k < 5; k++) {
        int           updates;
        char          dir[300];
        nlcmd_cfg_t   cfg;
        nlcmd_init_t  init;
        script_t      sc;
        nlcmd_src_t   src;
        nlcmd_rc_t    rc;
        nlcmd_run_t  *r;
        nlcmd_state_t s;
        int64_t       until;

        snprintf(g_ctx, sizeof(g_ctx), "maintain: %s", names[k]);
        new_dir(dir, sizeof(dir), names[k]);
        cfg_local(&cfg, dir);
        CHECK(nlcmd_init(&cfg, &init) == NLCMD_OK, "init");
        memset(&sc, 0, sizeof(sc));
        src_make(&src, &sc, 0);
        sc.have_latest = 1;
        if (k == 1) atomic_store(&sc.maintain_no_net, 1);
        if (k == 2) atomic_store(&sc.maintain_fatal, 1);
        if (k == 3) atomic_store(&sc.maintain_look, 1);
        if (k == 4) atomic_store(&sc.maintain_locked, 1);
        r = nlcmd_run_start_with(&cfg, &src, NULL, &rc);
        CHECK(r != NULL && rc == NLCMD_OK, "started");
        memset(&s, 0, sizeof(s));
        until = now_ns() + 10LL * 1000000000LL;
        while (atomic_load(&sc.passes) < 5 && now_ns() < until)
            qgp_platform_sleep_ms(5);
        CHECK(atomic_load(&sc.passes) >= 5, "the loop runs");
        CHECK(atomic_load(&sc.maintains) == 0,
              "no context, no look at the own row: no upkeep");
        sc.chain = nlcmd_run_chain(r);
        CHECK(sc.chain != NULL, "the chain object");
        updates = atomic_load(&sc.updates);
        atomic_store(&sc.give_ctx, 1);
        until = now_ns() + 10LL * 1000000000LL;
        while (atomic_load(&sc.maintains) < 1 && !nlcmd_run_ended(r) &&
               now_ns() < until)
            qgp_platform_sleep_ms(5);
        if (k == 2) {
            while (!nlcmd_run_ended(r) && now_ns() < until)
                qgp_platform_sleep_ms(5);
            CHECK(atomic_load(&sc.maintains) == 1 && nlcmd_run_ended(r),
                  "maintain called once after the look, and its fault ended the run");
            CHECK(nlcmd_run_wait(r) == NLCMD_E_LIGHT, "the result of a fault");
            nlcmd_run_free(r);
            continue;
        }
        CHECK(atomic_load(&sc.maintains) == 1, "called right after the look");
        if (k == 1) {
            do {
                nlcmd_run_state(r, &s);
                if (s.no_network) break;
                qgp_platform_sleep_ms(5);
            } while (now_ns() < until);
            CHECK(s.no_network, "no_network from maintain is shown");
        }
        if (k == 4) {
            nls_status_t hs;
            do {
                nlcmd_run_state(r, &s);
                if (s.locked) break;
                qgp_platform_sleep_ms(5);
            } while (now_ns() < until);
            nls_status_get(nlcmd_run_hub(r), &hs);
            CHECK(s.locked && hs.state == NLS_ST_LOCKED,
                  "a locked light client: the hub's state closes the host at once");
        }
        qgp_platform_sleep_ms(1500);
        CHECK(atomic_load(&sc.maintains) == 1,
              "once per interval: not at every pass of the loop");
        CHECK(atomic_load(&sc.updates) == updates + (k == 3),
              "a look for a header only when the upkeep asks for one, and one");
        nlcmd_run_stop(r);
        CHECK(nlcmd_run_wait(r) == NLCMD_STOPPED, "stopped");
        nlcmd_run_free(r);
    }
    return 0;
}

static int t_run(void)
{
    char         dir[300];
    nlcmd_cfg_t  cfg;
    nlcmd_init_t init;
    script_t     sc;
    nlcmd_src_t  src;
    nlcmd_rc_t   rc;
    nlcmd_run_t *r;
    int64_t      longest = 0;

    snprintf(g_ctx, sizeof(g_ctx), "run");
    new_dir(dir, sizeof(dir), "run1");
    cfg_local(&cfg, dir);
    CHECK(nlcmd_init(&cfg, &init) == NLCMD_OK, "init");

    /* start and stop 20 times */
    for (int i = 0; i < 20; i++) {
        int64_t t0, el;

        snprintf(g_ctx, sizeof(g_ctx), "run start/stop %d", i);
        memset(&sc, 0, sizeof(sc));
        src_make(&src, &sc, 0);
        r = nlcmd_run_start_with(&cfg, &src, NULL, &rc);
        CHECK(r != NULL && rc == NLCMD_OK, "started");
        {
            int64_t until = now_ns() + 10LL * 1000000000LL;

            while ((nlcmd_run_polls(r) < 3 || atomic_load(&sc.updates) < 1) &&
                   now_ns() < until) qgp_platform_sleep_ms(5);
            CHECK(nlcmd_run_polls(r) >= 3 && atomic_load(&sc.updates) >= 1,
                  "both threads worked");
        }
        t0 = now_ns();
        nlcmd_run_stop(r);
        rc = nlcmd_run_wait(r);
        el = now_ns() - t0;
        CHECK(rc == NLCMD_STOPPED, "stopped");
        CHECK(el < (int64_t)NLCMD_STOP_MAX_S * 1000000000LL, "stop is quick");
        if (el > longest) longest = el;
        nlcmd_run_free(r);
        CHECK(atomic_load(&sc.opens) == 1 && atomic_load(&sc.closes) == 1,
              "the source opened and closed once");
    }
    fprintf(stderr, "run: 20 starts and stops, the longest stop %lld ms\n",
            (long long)(longest / 1000000));

    /* a stop while a refresh blocks in a request to a silent node */
    snprintf(g_ctx, sizeof(g_ctx), "run stop while blocked");
    memset(&sc, 0, sizeof(sc));
    src_make(&src, &sc, 1);
    r = nlcmd_run_start_with(&cfg, &src, NULL, &rc);
    CHECK(r != NULL, "started");
    CHECK(wait_for(&sc.in_proof, 1, 10LL * 1000000000LL),
          "the refresh is inside the request");
    {
        int64_t t0 = now_ns(), el;

        nlcmd_run_stop(r);
        rc = nlcmd_run_wait(r);
        el = now_ns() - t0;
        CHECK(rc == NLCMD_STOPPED, "stopped");
        CHECK(atomic_load(&sc.interrupts) == 1, "the host thread cut the call");
        CHECK(el < 5LL * 1000000000LL, "well before the 30 s of the silent node");
    }
    nlcmd_run_free(r);

    /* the trusted header expires while it runs */
    snprintf(g_ctx, sizeof(g_ctx), "run expiry");
    memset(&sc, 0, sizeof(sc));
    src_make(&src, &sc, 0);
    atomic_store(&sc.expire_next, 1);
    r = nlcmd_run_start_with(&cfg, &src, NULL, &rc);
    CHECK(r != NULL, "started");
    {
        int64_t until = now_ns() + 10LL * 1000000000LL;
        nls_status_t st;
        nlsh_decide_in_t din;
        nlsh_caps_t caps;
        int seen = 0;

        while (now_ns() < until) {
            nls_status_get(nlcmd_run_hub(r), &st);
            if (st.state == NLS_ST_TRUST_EXPIRED && atomic_load(&sc.reroots) >= 1) {
                seen = 1;
                break;
            }
            qgp_platform_sleep_ms(5);
        }
        CHECK(seen, "the state says the trusted header expired");
        memset(&din, 0, sizeof(din));
        din.state = st.state;
        din.have_ctx = 1;
        caps = nlsh_decide(&din);
        CHECK(caps.files == 0 && caps.del == 0 && caps.probes == 0 &&
              caps.build == 0 && caps.fresh == 0,
              "nothing is served, built or deleted meanwhile");
        CHECK(atomic_load(&sc.reroots) == 1, "one new start so far");
        atomic_store(&sc.allow_reroot, 1);
        seen = 0;
        until = now_ns() + 10LL * 1000000000LL;
        while (now_ns() < until) {
            nls_status_get(nlcmd_run_hub(r), &st);
            if (st.state != NLS_ST_TRUST_EXPIRED) { seen = 1; break; }
            qgp_platform_sleep_ms(5);
        }
        CHECK(seen, "the state leaves 'expired' after the new start");
        CHECK(atomic_load(&sc.opens) == 1 && atomic_load(&sc.reroots) == 1,
              "no restart, one new start");
    }
    nlcmd_run_stop(r);
    CHECK(nlcmd_run_wait(r) == NLCMD_STOPPED, "stopped");
    nlcmd_run_free(r);

    /* the new start fails (the nodes disagree, say): the state stays, nothing
     * is refreshed, and the loop does not spin while it waits to try again */
    snprintf(g_ctx, sizeof(g_ctx), "run expiry, the new start fails");
    memset(&sc, 0, sizeof(sc));
    src_make(&src, &sc, 0);
    atomic_store(&sc.expire_next, 1);
    atomic_store(&sc.fail_reroot, 1);
    r = nlcmd_run_start_with(&cfg, &src, NULL, &rc);
    CHECK(r != NULL, "started");
    CHECK(wait_for(&sc.reroots, 1, 10LL * 1000000000LL), "one try");
    {
        /* the refresh before the expiry failed (no node): look when its own
         * pause is over and it is due again, else the case proves nothing */
        int n0;
        nls_status_t st;

        qgp_platform_sleep_ms((unsigned)(NLSC_RETRY_NS / 1000000LL) + 1000u);
        n0 = atomic_load(&sc.passes);
        qgp_platform_sleep_ms(2000);
        CHECK(atomic_load(&sc.passes) - n0 <= 25,
              "about ten passes a second, not a busy loop");
        nls_status_get(nlcmd_run_hub(r), &st);
        CHECK(st.state == NLS_ST_TRUST_EXPIRED && atomic_load(&sc.reroots) == 1,
              "still expired; the next try comes later");
    }
    nlcmd_run_stop(r);
    CHECK(nlcmd_run_wait(r) == NLCMD_STOPPED, "stopped");
    nlcmd_run_free(r);

    /* the status file while it runs and after it */
    snprintf(g_ctx, sizeof(g_ctx), "run status");
    {
        nlcmd_state_t st;
        int64_t until = now_ns() + 10LL * 1000000000LL;
        char p[400];

        snprintf(p, sizeof(p), "%s/storage.status", dir);
        (void)nodus_fs_unlink_if_exists(p);
        memset(&sc, 0, sizeof(sc));
        src_make(&src, &sc, 0);
        r = nlcmd_run_start_with(&cfg, &src, NULL, &rc);
        CHECK(r != NULL, "started");
        while (!nodus_fs_exists(p) && now_ns() < until)
            qgp_platform_sleep_ms(10);
        CHECK(nodus_fs_exists(p), "the file is written while it runs");
        CHECK(nlcmd_status_read(&cfg, &st) == NLCMD_OK && st.running,
              "status says it runs, and the run did not fail for it");
        nlcmd_run_stop(r);
        (void)nlcmd_run_wait(r);
        nlcmd_run_free(r);
        CHECK(nlcmd_status_read(&cfg, &st) == NLCMD_E_NOT_RUNNING,
              "after the stop: not running");
        {   /* another program (`nodus-light run`) on the same folder */
            intptr_t lk = qgp_platform_acquire_identity_lock(dir);

            CHECK(lk >= 0, "the folder is free");
            CHECK(nlcmd_status_read(&cfg, &st) == NLCMD_E_NOT_RUNNING,
                  "its lock is not this role running");
            qgp_platform_release_identity_lock(lk);
        }
    }

    /* the status while the network is still being opened: the file of the run
     * before says "ended", the running program says it runs all the same */
    snprintf(g_ctx, sizeof(g_ctx), "run status while opening");
    {
        nlcmd_state_t st;
        int64_t       until;
        int           seen = 0;

        CHECK(nlcmd_status_read(&cfg, &st) == NLCMD_E_NOT_RUNNING,
              "the run before has ended");
        memset(&sc, 0, sizeof(sc));
        atomic_store(&sc.hold_open, 1);
        src_make(&src, &sc, 0);
        r = nlcmd_run_start_with(&cfg, &src, NULL, &rc);
        CHECK(r != NULL, "started");
        until = now_ns() + 5LL * 1000000000LL;
        while (!seen && now_ns() < until) {
            seen = nlcmd_status_read(&cfg, &st) == NLCMD_OK && st.running;
            if (!seen) qgp_platform_sleep_ms(10);
        }
        CHECK(seen && atomic_load(&sc.updates) == 0,
              "status says it runs before the network is open");
        CHECK(st.state == NLS_ST_STARTING, "and that it is starting");
        atomic_store(&sc.hold_open, 0);
        nlcmd_run_stop(r);
        CHECK(nlcmd_run_wait(r) == NLCMD_STOPPED, "stopped");
        nlcmd_run_free(r);
    }

    /* the time the port has been closed belongs to the node, not to one run:
     * a new run starts from the last status file, "not known" does not end it,
     * and the sign-off file carries it too */
    snprintf(g_ctx, sizeof(g_ctx), "run closed since");
    {
        nlcmd_state_t seed, st;
        char          p[400], text[2048];
        int64_t       until = now_ns() + 10LL * 1000000000LL;
        int           seen = 0;

        memset(&st, 0, sizeof(st));
        snprintf(p, sizeof(p), "%s/storage.status", dir);
        seed = sample_state(3);
        seed.pid = 0;                        /* signed off, as a stopped run leaves it */
        seed.port = 2;
        seed.closed_since_unix = wall_unix() - 7200;
        seed.files_last = 54;
        CHECK(nlcmd_status_write(dir, &seed) == 0, "the file of the earlier run");
        memset(&sc, 0, sizeof(sc));
        src_make(&src, &sc, 0);
        r = nlcmd_run_start_with(&cfg, &src, NULL, &rc);
        CHECK(r != NULL && rc == NLCMD_OK, "started");
        while (!seen && now_ns() < until) {
            size_t   n = 0;
            uint8_t *b = slurp(p, &n);

            if (b != NULL && n < sizeof(text)) {
                memcpy(text, b, n);
                text[n] = '\0';
                seen = nlcmd_status_parse(text, &st) == 0 && st.pid != 0;
            }
            free(b);
            if (!seen) qgp_platform_sleep_ms(10);
        }
        CHECK(seen, "the new run wrote its own file");
        CHECK(st.files_last == 54, "the new run keeps the last number of files");
        CHECK(st.closed_since_unix == seed.closed_since_unix,
              "the new run keeps the time the port has been closed (no verdict yet)");
        nlcmd_run_stop(r);
        (void)nlcmd_run_wait(r);
        nlcmd_run_free(r);
        {
            size_t   n = 0;
            uint8_t *b = slurp(p, &n);

            CHECK(b != NULL && n < sizeof(text), "the sign-off file is there");
            memcpy(text, b, n);
            text[n] = '\0';
            free(b);
            CHECK(nlcmd_status_parse(text, &st) == 0 && st.pid == 0 &&
                  st.closed_since_unix == seed.closed_since_unix,
                  "the sign-off file carries it too");
        }
    }

    /* the port is taken: a failure, and it says so */
    snprintf(g_ctx, sizeof(g_ctx), "run port taken");
    {
        char        dir2[300];
        nlcmd_cfg_t c1 = cfg, c2;
        script_t    sc2;
        nlcmd_src_t src2;
        nlcmd_run_t *r2;

        c1.listen_port = 24004;
        new_dir(dir2, sizeof(dir2), "run2");
        cfg_local(&c2, dir2);
        c2.listen_port = c1.listen_port;
        CHECK(nlcmd_init(&c2, &init) == NLCMD_OK, "init");
        memset(&sc, 0, sizeof(sc));
        src_make(&src, &sc, 0);
        r = nlcmd_run_start_with(&c1, &src, NULL, &rc);
        CHECK(r != NULL && rc == NLCMD_OK, "the first one has the port");
        memset(&sc2, 0, sizeof(sc2));
        src_make(&src2, &sc2, 0);
        r2 = nlcmd_run_start_with(&c2, &src2, NULL, &rc);
        CHECK(r2 == NULL && rc == NLCMD_E_START && nlcmd_exit_code(rc) != 0,
              "the second one could not be started");
        nlcmd_run_stop(r);
        (void)nlcmd_run_wait(r);
        nlcmd_run_free(r);
    }
    return 0;
}

/* ── the real light client with no network ───────────────────────────── */

/* Two nodes that never answer (a closed port of this computer). */
static void dead_nodes(light_args_t *args, const char *dir)
{
    memset(args, 0, sizeof(*args));
    args->data_dir = dir;
    args->interval_s = 1;
    args->n_nodes = 2;
    for (size_t i = 0; i < 2; i++) {
        snprintf(args->nodes[i].label, sizeof(args->nodes[i].label), "node%zu",
                 i + 1);
        snprintf(args->nodes[i].host, sizeof(args->nodes[i].host), "127.0.0.1");
        args->nodes[i].port = 1;
        memset(args->nodes[i].pin.bytes, (int)(0x10 + i),
               sizeof(args->nodes[i].pin.bytes));
    }
    args->chain_id_hex = NODUS_LIGHT_CHAIN_ID_HEX;
}

/* The first event of `run` comes on the chain thread BEFORE the light client
 * starts: it is held there until the stop has reached the light client's flag,
 * so the order "stop, then start" is certain. */
static void hold_start(void *u, const nlcmd_event_t *ev)
{
    const int64_t until = now_ns() + 10LL * 1000000000LL;

    (void)u;
    if (ev->what != NLCMD_P_STARTING) return;
    while (atomic_load(light_stop_flag()) == 0 && now_ns() < until)
        qgp_platform_sleep_ms(2);
}

static int t_nonet(void)
{
    char          dir[300];
    nlcmd_cfg_t   cfg;
    nlcmd_init_t  init;
    light_args_t  args;
    nlcmd_run_t  *r;
    nlcmd_rc_t    rc;
    nlcmd_state_t st;
    int64_t       t0;

    snprintf(g_ctx, sizeof(g_ctx), "nonet");
    new_dir(dir, sizeof(dir), "nonet1");
    cfg_local(&cfg, dir);
    CHECK(nlcmd_init(&cfg, &init) == NLCMD_OK, "init");
    dead_nodes(&args, dir);
    cfg.args = &args;

    /* `run` keeps trying, and says so in the status file */
    r = nlcmd_run_start(&cfg, &rc);
    CHECK(r != NULL && rc == NLCMD_OK, "started");
    {
        const int64_t until = now_ns() + 20LL * 1000000000LL;
        int           seen = 0;

        while (!seen && now_ns() < until) {
            seen = nlcmd_status_read(&cfg, &st) == NLCMD_OK && st.no_network;
            if (!seen) qgp_platform_sleep_ms(50);
        }
        CHECK(seen, "the status file says: no network");
    }
    qgp_platform_sleep_ms(2500);
    CHECK(!nlcmd_run_ended(r), "it goes on trying");
    t0 = now_ns();
    nlcmd_run_stop(r);
    CHECK(nlcmd_run_wait(r) == NLCMD_STOPPED, "stopped");
    CHECK(now_ns() - t0 < (int64_t)NLCMD_STOP_MAX_S * 1000000000LL,
          "in the time the header promises");
    nlcmd_run_free(r);

    /* a stop that comes before the light client has started is not lost */
    snprintf(g_ctx, sizeof(g_ctx), "nonet stop before the start");
    cfg.on_event = hold_start;
    r = nlcmd_run_start(&cfg, &rc);
    CHECK(r != NULL, "started");
    t0 = now_ns();
    nlcmd_run_stop(r);
    while (!nlcmd_run_ended(r) &&
           now_ns() - t0 < (int64_t)NLCMD_STOP_MAX_S * 1000000000LL)
        qgp_platform_sleep_ms(10);
    {
        const int ended = nlcmd_run_ended(r);

        atomic_store(light_stop_flag(), 1);       /* else the test hangs here */
        rc = nlcmd_run_wait(r);
        nlcmd_run_free(r);
        CHECK(ended && rc == NLCMD_STOPPED, "stopped in the time promised");
    }
    return 0;
}

/* ── nothing is printed by an action ─────────────────────────────────── */

typedef struct { _Atomic int n; } evcount_t;

static void count_event(void *u, const nlcmd_event_t *ev)
{
    (void)ev;
    atomic_fetch_add(&((evcount_t *)u)->n, 1);
}

typedef struct {
    _Atomic int *flag;
    unsigned     after_ms;
} later_t;

static void *later_main(void *a)
{
    later_t *l = a;

    qgp_platform_sleep_ms(l->after_ms);
    atomic_store(l->flag, 1);
    return NULL;
}

static int t_nooutput(void)
{
    char          dir[300], o1[300], o2[300];
    int           s1, s2;
    nlcmd_cfg_t   cfg;
    nlcmd_init_t  init;
    nlcmd_state_t st;
    nlcmd_consent_plan_t plan;
    nlcmd_check_t chk;
    evcount_t     ev;
    script_t      sc;
    nlcmd_src_t   src;
    nlcmd_run_t  *r;
    nlcmd_rc_t    rc;
    size_t        n1 = 1, n2 = 1;
    uint8_t      *b1, *b2;
    _Atomic int   stop;
    light_args_t  args;
    pthread_t     th;
    later_t       later;
    char          hex[129], ch[65], code[400];
    nlcmd_rc_t    signed_rc;

    snprintf(g_ctx, sizeof(g_ctx), "nooutput");
    new_dir(dir, sizeof(dir), "quiet1");
    snprintf(o1, sizeof(o1), "%s/out.txt", g_root);
    snprintf(o2, sizeof(o2), "%s/err.txt", g_root);
    memset(&ev, 0, sizeof(ev));
    cfg_local(&cfg, dir);
    cfg.on_event = count_event;
    cfg.event_user = &ev;
    atomic_store(&stop, 0);
    cfg.stop = &stop;

    CHECK(capture_start(o1, 1, &s1) == 0 && capture_start(o2, 2, &s2) == 0,
          "redirect");

    (void)nlcmd_init(&cfg, &init);
    (void)nlcmd_init(&cfg, &init);
    (void)nlcmd_status_read(&cfg, &st);
    {
        nlcmd_consent_in_t in = good_in();
        (void)nlcmd_consent_judge(&in);
    }
    memset(hex, 'a', 128); hex[128] = '\0';
    memset(ch, 'd', 64); ch[64] = '\0';
    snprintf(code, sizeof(code), "nodus-consent-v1:storage:%s:100:%s", hex, ch);
    (void)nlcmd_consent_prepare(&cfg, code, &plan);
    {
        char  *text = NULL;
        size_t tl = 0;

        memset(&plan, 0, sizeof(plan));
        memcpy(plan.chain32, cfg.chain_id, 32);
        plan.expiry = 1500;
        plan.tip = 1000;
        plan.prepared_unix = wall_unix();
        snprintf(plan.node_fp_hex, sizeof(plan.node_fp_hex), "%s",
                 init.fingerprint);
        signed_rc = nlcmd_consent_sign(&cfg, &plan, &text, &tl);
        free(text);
    }
    memset(&sc, 0, sizeof(sc));
    src_make(&src, &sc, 0);
    r = nlcmd_run_start_with(&cfg, &src, NULL, &rc);
    if (r != NULL) {
        int64_t until = now_ns() + 5LL * 1000000000LL;

        while (nlcmd_run_polls(r) < 3 && now_ns() < until)
            qgp_platform_sleep_ms(5);
        nlcmd_run_stop(r);
        (void)nlcmd_run_wait(r);
        nlcmd_run_free(r);
    }
    /* check, against two nodes that never answer, stopped after 3 s */
    dead_nodes(&args, dir);
    cfg.args = &args;
    atomic_store(&stop, 0);
    later.flag = &stop;
    later.after_ms = 3000;
    (void)pthread_create(&th, NULL, later_main, &later);
    rc = nlcmd_check(&cfg, &chk);
    pthread_join(th, NULL);

    capture_stop(2, s2);
    capture_stop(1, s1);
    b1 = slurp(o1, &n1);
    b2 = slurp(o2, &n2);
    CHECK(b1 != NULL && n1 == 0, "nothing on stdout");
    /* in the nodus build the LOG is stderr (nodus_log_shim.c: "[INF/TAG] text"),
     * so the log lines are set aside: anything else on stderr is a print */
    CHECK(b2 != NULL, "stderr file");
    {
        size_t pos = 0;

        while (pos < n2) {
            size_t e = pos;

            while (e < n2 && b2[e] != '\n') e++;
            CHECK(b2[pos] == '[' || e == pos,
                  "every line on stderr is a log line");
            pos = e + 1;
        }
    }
    free(b1);
    free(b2);
    CHECK(rc == NLCMD_STOPPED, "check stopped by the flag");
    CHECK(signed_rc == NLCMD_OK, "and a consent was signed");
    CHECK(atomic_load(&ev.n) >= 2, "the events arrived");
    return 0;
}

/* NLCMD_LOG_MAX_BYTES of the program (a private constant there) */
#define T_LOG_MAX (5u * 1024u * 1024u)

/* One look at the log of `run` with a log above the limit. The process's own
 * stderr is saved and given back before any check (a failed check prints to it).
 * `old_is_dir` makes <dir>/storage.log.old a folder that is not empty, so the
 * rename of the log onto it fails. *line_last is 1 when the line written after
 * the look is the last one of storage.log. */
static int log_look_case(const char *dir, int old_is_dir, int *line_last,
                         size_t *log_size, size_t *old_size)
{
    static const char line[] = "the line after the look\n";
    char    lp[320], op[330], in[360];
    FILE   *f, *msg;
    int     saved, ok = 0;
    size_t  i, n = 0;
    uint8_t *b;
    char    chunk[1024];

    snprintf(lp, sizeof(lp), "%s/storage.log", dir);
    snprintf(op, sizeof(op), "%s/storage.log.old", dir);
    memset(chunk, 'x', sizeof(chunk));
    chunk[sizeof(chunk) - 1] = '\n';
    f = fopen(lp, "w");
    if (f == NULL) return -1;
    for (i = 0; i < T_LOG_MAX / sizeof(chunk) + 2; i++)
        if (fwrite(chunk, sizeof(chunk), 1, f) != 1) { fclose(f); return -1; }
    fclose(f);
    if (old_is_dir) {
        snprintf(in, sizeof(in), "%s/inside", op);
        if (qgp_platform_mkdir(op) != 0) return -1;
        f = fopen(in, "w");
        if (f == NULL) return -1;
        fclose(f);
    }
    fflush(stderr);
    saved = dup(2);
    msg = saved >= 0 ? fdopen(dup(2), "w") : NULL;
    if (saved < 0 || msg == NULL) return -1;
    nlcmd_test_log_look(dir, msg);
    fprintf(stderr, "%s", line);
    /* read before anything flushes the stream: the line must be there at once */
    b = slurp(lp, &n);
    fflush(stderr);
    dup2(saved, 2);                       /* the process's own stderr again */
    close(saved);
    clearerr(stderr);
    fclose(msg);
    if (b != NULL) {
        *log_size = n;
        *line_last = n >= sizeof(line) - 1 &&
                     memcmp(b + n - (sizeof(line) - 1), line, sizeof(line) - 1) == 0;
        ok = 1;
    }
    free(b);
    *old_size = 0;
    if (!old_is_dir) {
        b = slurp(op, &n);
        if (b != NULL) *old_size = n;
        free(b);
    }
    return ok ? 0 : -1;
}

/* Two looks with the log changed from outside between them. `how` 1: another
 * process moved storage.log to storage.log.old and made a new small storage.log;
 * `how` 2: storage.log is gone. The line written after the second look must be
 * in the storage.log of that moment (which must exist), never in storage.log.old.
 * *in_log is 1 when it is the last line of storage.log, *in_old 1 when it is in
 * storage.log.old. The process's stderr is saved and given back as above. */
static int log_two_looks_case(const char *dir, int how, int *in_log, int *in_old)
{
    static const char first[] = "the line after the first look\n";
    static const char line[]  = "the line after the second look\n";
    char     lp[320], op[330];
    FILE    *f, *msg;
    int      saved;
    size_t   n = 0;
    uint8_t *b;

    snprintf(lp, sizeof(lp), "%s/storage.log", dir);
    snprintf(op, sizeof(op), "%s/storage.log.old", dir);
    *in_log = 0;
    *in_old = 0;
    f = fopen(lp, "w");                   /* a small log: the looks move nothing */
    if (f == NULL) return -1;
    fclose(f);
    fflush(stderr);
    saved = dup(2);
    msg = saved >= 0 ? fdopen(dup(2), "w") : NULL;
    if (saved < 0 || msg == NULL) return -1;
    nlcmd_test_log_look(dir, msg);
    fprintf(stderr, "%s", first);
    fflush(stderr);
    if (how == 1) {
        if (rename(lp, op) != 0) goto fail;
        f = fopen(lp, "w");
        if (f == NULL) goto fail;
        fputs("a new log of another process\n", f);
        fclose(f);
    } else if (remove(lp) != 0) {
        goto fail;
    }
    nlcmd_test_log_look(dir, msg);
    fprintf(stderr, "%s", line);
    b = slurp(lp, &n);                    /* at once, as above               */
    fflush(stderr);
    dup2(saved, 2);
    close(saved);
    clearerr(stderr);
    fclose(msg);
    if (b == NULL) return -1;             /* it must exist: reopened by name */
    *in_log = n >= sizeof(line) - 1 &&
              memcmp(b + n - (sizeof(line) - 1), line, sizeof(line) - 1) == 0;
    free(b);
    if (how == 1) {
        b = slurp(op, &n);
        if (b == NULL) return -1;
        *in_old = n >= sizeof(line) - 1 &&
                  memcmp(b + n - (sizeof(line) - 1), line, sizeof(line) - 1) == 0;
        free(b);
    }
    return 0;
fail:
    dup2(saved, 2);
    close(saved);
    clearerr(stderr);
    fclose(msg);
    return -1;
}

/* The size of a file; (size_t)-1 when it does not exist. */
static size_t file_len(const char *path)
{
    size_t   n = 0;
    uint8_t *b = slurp(path, &n);

    if (b == NULL) return (size_t)-1;
    free(b);
    return n;
}

/* Does the file hold exactly `text`? */
static int file_is(const char *path, const char *text)
{
    size_t   n = 0;
    uint8_t *b = slurp(path, &n);
    int      same = b != NULL && n == strlen(text) && memcmp(b, text, n) == 0;

    free(b);
    return same;
}

/* The two functions of the window (nlcmd_log_open at its start, nlcmd_log_look
 * once a minute), which the text front end's own path (nlcmd_test_log_look)
 * does not call: stderr goes to <dir>/storage.log, a big log of an earlier run
 * is moved aside at the open, and when the log has grown too large while the
 * program runs, the look moves it aside and opens stderr on the new file by its
 * name. The process's stderr is saved and given back BEFORE any check (a failed
 * check prints to it). nlcmd_log_open leaves the module's message stream on the
 * null device for good, so this case runs last. */
static int t_log_window(void)
{
    static const char l1[] = "the line after the open\n";
    static const char l2[] = "the line after the look\n";
    char   d[300], lp[320], op[330], chunk[1024];
    FILE  *f;
    int    saved, a_is_l1, b_is_l2;
    size_t old_a, old_b, i;

    snprintf(g_ctx, sizeof(g_ctx), "log window");
    new_dir(d, sizeof(d), "log_window");
    snprintf(lp, sizeof(lp), "%s/storage.log", d);
    snprintf(op, sizeof(op), "%s/storage.log.old", d);
    memset(chunk, 'x', sizeof(chunk));
    chunk[sizeof(chunk) - 1] = '\n';
    f = fopen(lp, "w");                     /* a big log of an earlier run */
    CHECK(f != NULL, "the log of an earlier run");
    for (i = 0; i < T_LOG_MAX / sizeof(chunk) + 2; i++)
        if (fwrite(chunk, sizeof(chunk), 1, f) != 1) break;
    fclose(f);
    CHECK(file_len(lp) > T_LOG_MAX, "the earlier log is above the limit");

    fflush(stderr);
    saved = dup(2);
    CHECK(saved >= 0, "save stderr");
    nlcmd_log_open(d);
    fprintf(stderr, "%s", l1);
    fflush(stderr);
    a_is_l1 = file_is(lp, l1);
    old_a = file_len(op);

    f = fopen(lp, "a");                     /* the log grows too large meanwhile */
    if (f != NULL) {
        for (i = 0; i < T_LOG_MAX / sizeof(chunk) + 2; i++)
            if (fwrite(chunk, sizeof(chunk), 1, f) != 1) break;
        fclose(f);
    }
    nlcmd_log_look(d);
    fprintf(stderr, "%s", l2);
    fflush(stderr);
    b_is_l2 = file_is(lp, l2);
    old_b = file_len(op);
    dup2(saved, 2);                         /* the process's own stderr again */
    close(saved);
    clearerr(stderr);

    CHECK(a_is_l1, "after the open, stderr goes to a new storage.log (the line is its only one)");
    CHECK(old_a != (size_t)-1 && old_a > T_LOG_MAX,
          "the big log of the earlier run was moved to storage.log.old");
    CHECK(b_is_l2, "after the look, stderr goes to the new storage.log by its name");
    CHECK(old_b != (size_t)-1 && old_b > T_LOG_MAX,
          "the log that had grown too large was moved aside");
    return 0;
}

static int t_log(void)
{
    char   d1[300], d2[300], d3[300], d4[300];
    int    last = 0, in_log = 0, in_old = 0;
    size_t ls = 0, os = 0;

    snprintf(g_ctx, sizeof(g_ctx), "log");
    new_dir(d1, sizeof(d1), "log_moved");
    CHECK(log_look_case(d1, 0, &last, &ls, &os) == 0, "the case ran (moved)");
    CHECK(os > T_LOG_MAX, "the old lines are in storage.log.old");
    CHECK(last && ls == sizeof("the line after the look\n") - 1,
          "the next line is the only one of the new storage.log");

    new_dir(d2, sizeof(d2), "log_kept");
    CHECK(log_look_case(d2, 1, &last, &ls, &os) == 0, "the case ran (rename fails)");
    CHECK(ls > T_LOG_MAX, "a failed rename leaves the log where it is");
    CHECK(last, "and the next line is still written to storage.log");

    new_dir(d3, sizeof(d3), "log_moved_by_other");
    CHECK(log_two_looks_case(d3, 1, &in_log, &in_old) == 0,
          "the case ran (moved by another process)");
    CHECK(in_log, "the next line is in the new storage.log");
    CHECK(!in_old, "and not in storage.log.old");

    new_dir(d4, sizeof(d4), "log_missing");
    CHECK(log_two_looks_case(d4, 2, &in_log, &in_old) == 0,
          "the case ran (storage.log missing): it exists afterwards");
    CHECK(in_log, "and it has the next line");
    return 0;
}

/* The program's functions this test does not call, referenced so the
 * included source builds without unused-function warnings. */
static void keep_program_functions(void)
{
    (void)cmd_run;
    (void)cmd_status;
    (void)cmd_clear_attack;
    (void)light_fprintf;
}

int main(void)
{
    char tmpl[200];
    const char *tmp = getenv("TMPDIR");
    int rc = 1;

    keep_program_functions();
    memset(g_chain_a, 0xC1, sizeof(g_chain_a));
    memset(g_chain_b, 0xD2, sizeof(g_chain_b));
    snprintf(tmpl, sizeof(tmpl), "%s/test_light_storage_cmd.XXXXXX",
             tmp != NULL && tmp[0] ? tmp : "/tmp");
    if (mkdtemp(tmpl) == NULL) {
        fprintf(stderr, "mkdtemp failed\n");
        return 1;
    }
    snprintf(g_root, sizeof(g_root), "%s", tmpl);

    if (t_say() != 0) goto out;
    if (t_init() != 0) goto out;
    if (t_consent() != 0) goto out;
    if (t_args() != 0) goto out;
    if (t_texts() != 0) goto out;
    if (t_pace() != 0) goto out;
    if (t_status() != 0) goto out;
    if (t_newest() != 0) goto out;
    if (t_header_result() != 0) goto out;
    if (t_maintain() != 0) goto out;
    if (t_run() != 0) goto out;
    if (t_nonet() != 0) goto out;
    if (t_nooutput() != 0) goto out;
    if (t_log() != 0) goto out;
    if (t_log_window() != 0) goto out;      /* last: it leaves the module's message
                                             * stream on the null device */

    printf("test_light_storage_cmd: %d checks OK\n", g_checks);
    rc = 0;
out:
    qgp_platform_rmdir_recursive(g_root);
    return rc;
}
