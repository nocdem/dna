/**
 * @file nodus_light_storage_cmd.c
 * @brief See nodus_light_storage_cmd.h.
 *
 * Contents, in order: the user texts and exit codes; small file helpers; the
 * key folder and `init`; the state sentence and the status file; the runtime
 * (the two threads of `run`, generic over a light-client source); the real
 * source made from light_core_t; the actions; the text front end.
 *
 * Governing records: docs/plans/approved/2026-12-23-light-storage-node.md
 * (5.1, 5.7, 5.8, 5.10, 5.11, 6.4, 11 package 7); docs/plans/decisions/
 * 2026-10-14-consent-request-code.md (the code, the prompt, the consent text);
 * 2026-10-16-kurultay-25-summary.md (K25-10 lock, K25-12 new start of an
 * expired root); 2026-12-23-kurultay-61-light-storage-node-summary.md.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "nodus_light_storage_cmd.h"

#include "nodus_storage_consent.h"

#include "client/nodus_consent_req.h"
#include "crypto/hash/qgp_sha3.h"
#include "crypto/nodus_identity.h"
#include "crypto/utils/qgp_log.h"
#include "crypto/utils/qgp_platform.h"
#include "dnac/cmt_light_block.h"
#include "dnac/cmt_p2p_netaddr.h"
#include "dnac/valbind_wire.h"
#include "net/nodus_p2p_host.h"
#include "storage/nodus_fs.h"
#include "storage/nodus_storage_db.h"

#include "dnac/dnac.h"
#include "dnac/ledger_roots_v2.h"

#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#include <io.h>
#include <windows.h>
#else
#include <unistd.h>
#endif

#define LOG_TAG "NODUS_LIGHT_STORAGE"

#define NLCMD_STATUS_FILE   "storage.status"
#define NLCMD_DB_FILE       "storage.db"
#define NLCMD_IDENTITY_DIR  "identity"
#define NLCMD_SEG_DIR       "segments"
#define NLCMD_MARKER_FILE   "chain"

/* ── the user texts ──────────────────────────────────────────────────── */

/* The firewall of the system this program runs on, as its owner knows it. */
#ifdef _WIN32
#define NLCMD_FIREWALL "the Windows firewall"
#else
#define NLCMD_FIREWALL "this computer's firewall"
#endif

static const nlcmd_text_t k_texts[NLCMD_RC_COUNT] = {
    [NLCMD_OK] = {
        "Done.", "Nothing is wrong.", "Nothing more to do." },
    [NLCMD_ALREADY_SET_UP] = {
        "This folder was set up before. Nothing was changed.",
        "Your storage key and your files are as they were.",
        "You can go on: run `check`, or start the node with `run`." },
    [NLCMD_REACHABLE] = {
        "Your computer can be reached from the internet on port 4004.",
        "Other storage computers can fetch files from yours.",
        "You can register this computer as a storage node." },
    [NLCMD_NOT_REACHABLE] = {
        "Your computer cannot be reached from the internet on port 4004.",
        "Other computers cannot fetch files from yours, so it could not "
        "earn anything.",
        "In your router, forward TCP port 4004 to this computer, and allow "
        "this program in " NLCMD_FIREWALL ". Then run `check` again." },
    [NLCMD_NOT_ENOUGH_ANSWERS] = {
        "Too few Nodus computers answered to tell.",
        "This is not an answer about your port; the helpers did not "
        "answer, or answered too soon after your last try.",
        "Wait one minute and run `check` again. If it keeps happening, "
        "check your internet connection." },
    [NLCMD_STOPPED] = {
        "Stopped.", "Nothing was changed by stopping.", "Start it again "
        "when you like." },
    [NLCMD_E_ARGS] = {
        "The command was not understood.",
        "Nothing was done.", "Look at the lines above for how to write it." },
    [NLCMD_E_DIR] = {
        "The folder could not be made or used.",
        "The storage node needs a folder to keep its key and files.",
        "Check that the folder name is right and that you may write there, "
        "or choose another folder with --data." },
    [NLCMD_E_IN_USE] = {
        "This folder is in use by another nodus-light.",
        "Only one program can use a folder at a time.",
        "Close the other nodus-light window first, then try again." },
    [NLCMD_E_NOT_SET_UP] = {
        "This folder has no storage key yet.",
        "The node needs its own key before it can be checked or run.",
        "Run `nodus-light storage init --data <folder>` first." },
    [NLCMD_E_KEY_INCOMPLETE] = {
        "The folder `identity` holds something that is not one whole key.",
        "I did not touch it: replacing a key would lose the node it "
        "belongs to.",
        "If you have a backup of the folder `identity`, put it back. If this "
        "computer was never registered, move the folder `identity` away "
        "yourself and run `init` again." },
    [NLCMD_E_KEY_WRITE] = {
        "The new key could not be written.",
        "No key was made; nothing was changed.",
        "Check free disk space and that you may write in the folder, then "
        "run `init` again." },
    [NLCMD_E_OTHER_CHAIN] = {
        "This folder belongs to another Nodus network.",
        "Using it with this network could mix up two different networks' "
        "data. Nothing was changed.",
        "Use another folder for this network, or the program that belongs to "
        "the other network." },
    [NLCMD_E_NEWER_FOLDER] = {
        "This folder was written by a newer nodus-light.",
        "This older program cannot read it safely. Nothing was changed.",
        "Install the newest nodus-light." },
    [NLCMD_E_DISK] = {
        "The disk is full or cannot be written.",
        "The node cannot keep its files.",
        "Free some disk space, then try again." },
    [NLCMD_E_NETWORK] = {
        "Could not connect to the Nodus network.",
        "Without it the program cannot know what is true on the network.",
        "Check your internet connection and try again." },
    [NLCMD_E_LIGHT] = {
        "The program could not get a safe starting point.",
        "The Nodus computers did not agree, or the data in this folder cannot "
        "be read. Nothing is running.",
        "Try again in a few minutes. If it keeps happening, ask for help and "
        "send the file storage.log from the folder." },
    [NLCMD_E_UPDATE] = {
        "The Nodus network has changed.",
        "This version of the program cannot be used with it any more. Nothing "
        "was signed.",
        "Install the newest nodus-light." },
    [NLCMD_E_ATTACK_LOCK] = {
        "The program found a conflict between Nodus computers and locked "
        "itself.",
        "It will not serve or delete anything until you have looked at it.",
        "Stop the program, then run `nodus-light status --data <folder>` "
        "and, if it is safe, `nodus-light clear-attack --data <folder>`." },
    [NLCMD_E_CODE] = {
        "That is not a request code from Nodus Connect.",
        "Nothing was signed.",
        "Copy the whole line that Nodus Connect shows (it starts with "
        "nodus-consent-v1) and try again." },
    [NLCMD_E_CODE_WITNESS] = {
        "That code is for a validator, not for a storage node.",
        "A storage computer cannot answer it. Nothing was signed.",
        "In Nodus Connect choose \"Become a storage node\" and use that "
        "code." },
    [NLCMD_E_CODE_CHAIN] = {
        "That code belongs to another Nodus network.",
        "Signing it would register this computer on the wrong network. "
        "Nothing was signed.",
        "Make sure Nodus Connect and this program use the same network." },
    [NLCMD_E_EXPIRED] = {
        "That code has run out.",
        "The chain would no longer accept it. Nothing was signed.",
        "Ask Nodus Connect for a new code and try again." },
    [NLCMD_E_TOO_FAR] = {
        "That code is valid for too long.",
        "The chain accepts only codes that end soon. Nothing was signed.",
        "Ask Nodus Connect for a new code and try again." },
    [NLCMD_E_ALREADY_REGISTERED] = {
        "This computer is already registered as a storage node.",
        "Nothing was signed; a second registration is not needed.",
        "Start the node with `nodus-light storage run`." },
    [NLCMD_E_REG_UNKNOWN] = {
        "It could not be found out whether this computer is already "
        "registered.",
        "Nothing was signed, so that no one is registered twice.",
        "Try again in a few minutes." },
    [NLCMD_E_PLAN_OLD] = {
        "The check is too old to sign on.",
        "The port may have closed since. Nothing was signed.",
        "Ask for the consent again." },
    [NLCMD_E_KEY_CHANGED] = {
        "The key in the folder `identity` is not the one that was checked.",
        "Somebody replaced the key while the consent was being asked for. "
        "Nothing was signed.",
        "Ask for the consent again and look at the key it shows." },
    [NLCMD_E_SIGN] = {
        "Signing failed.",
        "Nothing was signed.", "Try again. If it keeps failing, check that "
        "the folder `identity` is whole and was not changed." },
    [NLCMD_E_WRITE_OUT] = {
        "The consent text could not be written to the file.",
        "The signature was made but not saved.",
        "Check the file name and that you may write there, then ask for "
        "the consent again." },
    [NLCMD_E_START] = {
        "The storage node could not be started.",
        "Nothing is running. Most often another program already uses port "
        "4004 on this computer.",
        "Close the other program (or a second copy of this one) and try "
        "again." },
    [NLCMD_E_NOT_RUNNING] = {
        "The storage node is not running.",
        "What is shown is the last thing it wrote before it stopped.",
        "Start it with `nodus-light storage run --data <folder>`." },
    [NLCMD_E_NO_STATUS] = {
        "The storage node has not been started in this folder.",
        "There is nothing to show yet.",
        "Start it with `nodus-light storage run --data <folder>`." },
};

int nlcmd_command_exit_code(const char *sub, nlcmd_rc_t rc)
{
    if (rc == NLCMD_STOPPED &&
        (!strcmp(sub, "check") || !strcmp(sub, "consent"))) return 1;
    return nlcmd_exit_code(rc);
}

const nlcmd_text_t *nlcmd_text(nlcmd_rc_t rc)
{
    static const nlcmd_text_t none = { "Something went wrong.",
                                       "Nothing was done.", "Try again." };
    if ((unsigned)rc >= NLCMD_RC_COUNT || k_texts[rc].happened == NULL)
        return &none;
    return &k_texts[rc];
}

int nlcmd_exit_code(nlcmd_rc_t rc)
{
    switch (rc) {
    case NLCMD_OK:
    case NLCMD_ALREADY_SET_UP:
    case NLCMD_REACHABLE:
    case NLCMD_STOPPED:                  return 0;
    case NLCMD_E_ARGS:                   return 2;
    case NLCMD_NOT_REACHABLE:            return 3;
    case NLCMD_NOT_ENOUGH_ANSWERS:       return 4;
    case NLCMD_E_CODE:
    case NLCMD_E_CODE_WITNESS:
    case NLCMD_E_CODE_CHAIN:
    case NLCMD_E_EXPIRED:
    case NLCMD_E_TOO_FAR:
    case NLCMD_E_ALREADY_REGISTERED:
    case NLCMD_E_REG_UNKNOWN:
    case NLCMD_E_PLAN_OLD:
    case NLCMD_E_KEY_CHANGED:            return 5;
    case NLCMD_E_NOT_RUNNING:
    case NLCMD_E_NO_STATUS:              return 6;
    default:                             return 1;
    }
}

/* ── small helpers ───────────────────────────────────────────────────── */

static int64_t wall_unix(void)
{
    struct timespec ts;
    if (timespec_get(&ts, TIME_UTC) != TIME_UTC) return 0;
    return (int64_t)ts.tv_sec;
}

static uint64_t wall_ms_now(void)
{
    struct timespec ts;
    if (timespec_get(&ts, TIME_UTC) != TIME_UTC) return 0;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static void hex_of(const uint8_t *b, size_t n, char *out)
{
    static const char d[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i]     = d[b[i] >> 4];
        out[2 * i + 1] = d[b[i] & 15];
    }
    out[2 * n] = '\0';
}

static int stopped(const nlcmd_cfg_t *cfg)
{
    return cfg->stop != NULL && atomic_load(cfg->stop) != 0;
}

static void emit(const nlcmd_cfg_t *cfg, nlcmd_prog_t what, uint64_t a,
                 uint64_t b, const char *text)
{
    nlcmd_event_t ev;

    if (cfg->on_event == NULL) return;
    memset(&ev, 0, sizeof(ev));
    ev.what = what;
    ev.a = a;
    ev.b = b;
    if (text != NULL) snprintf(ev.text, sizeof(ev.text), "%s", text);
    cfg->on_event(cfg->event_user, &ev);
}

static char *path_of(const char *dir, const char *name)
{
    return qgp_platform_join_path(dir, name);
}

/* Replace `path` by `bytes` in one step (a temporary name, fsync, rename).
 * @return 0 / -1. */
static int write_replace(const char *path, const void *bytes, size_t n)
{
    char *tmp = NULL;
    int   fd, rc = -1;
    size_t pl = strlen(path);

    tmp = malloc(pl + 8);
    if (tmp == NULL) return -1;
    memcpy(tmp, path, pl);
    memcpy(tmp + pl, ".tmp", 5);
    fd = nodus_fs_open_write_trunc(tmp);
    if (fd < 0) { free(tmp); return -1; }
    if (nodus_fs_pwrite_all(fd, (const uint8_t *)bytes, n, 0) == 0 &&
        nodus_fs_fsync(fd) == 0) {
        rc = 0;
    }
    nodus_fs_close(fd);
    if (rc == 0 && nodus_fs_rename(tmp, path) != 0) rc = -1;
    if (rc != 0) (void)nodus_fs_unlink_if_exists(tmp);
    free(tmp);
    return rc;
}

/* Read a small file (at most cap-1 bytes) into buf, NUL-terminated.
 * @return the length, or -1 when it does not exist or cannot be read. */
static int read_small(const char *path, char *buf, size_t cap)
{
    int     fd = nodus_fs_open_read(path);
    int64_t n;

    if (fd < 0) return -1;
    n = nodus_fs_read_once(fd, (uint8_t *)buf, cap - 1);
    nodus_fs_close(fd);
    if (n < 0) return -1;
    buf[n] = '\0';
    return (int)n;
}

/* ── the key folder and `init` ───────────────────────────────────────── */

static const char *const k_key_files[] = {
    "nodus.pk", "nodus.sk", "nodus.fp", "nodus.kyber_pk", "nodus.kyber_sk",
    "nodus.mlkem_pk", "nodus.mlkem_sk",
    "nodus.sk.tmp", "nodus.kyber_sk.tmp", "nodus.mlkem_sk.tmp",
    "nodus.mlkem_pk.tmp"
};

int nlcmd_key_folder_state(const char *identity_dir)
{
    int any = 0;
    nodus_identity_t id;

    for (size_t i = 0; i < sizeof(k_key_files) / sizeof(k_key_files[0]); i++) {
        char *p = path_of(identity_dir, k_key_files[i]);
        if (p == NULL) return 2;     /* cannot tell: never treat it as empty */
        if (nodus_fs_exists(p)) any = 1;
        free(p);
    }
    if (!any) return 0;
    memset(&id, 0, sizeof(id));
    if (nodus_identity_load_readonly(identity_dir, &id) == 0) {
        nodus_identity_clear(&id);
        return 1;
    }
    nodus_identity_clear(&id);
    return 2;
}

/* The marker `chain` in the segment folder: 0 absent, 1 same chain, -1 another
 * (or unreadable: never taken as the same). */
static int marker_check(const char *data_dir, const uint8_t chain[32])
{
    char    *seg = path_of(data_dir, NLCMD_SEG_DIR);
    char    *mk  = seg ? path_of(seg, NLCMD_MARKER_FILE) : NULL;
    uint8_t  buf[40];
    int      fd, rc = 0;
    int64_t  n;

    free(seg);
    if (mk == NULL) return -1;
    if (nodus_fs_exists(mk)) {
        fd = nodus_fs_open_read(mk);
        if (fd < 0) { free(mk); return -1; }
        n = nodus_fs_read_once(fd, buf, sizeof(buf));
        nodus_fs_close(fd);
        rc = (n == 32 && memcmp(buf, chain, 32) == 0) ? 1 : -1;
    }
    free(mk);
    return rc;
}

static int marker_write(const char *data_dir, const uint8_t chain[32])
{
    char *seg = path_of(data_dir, NLCMD_SEG_DIR);
    char *mk  = seg ? path_of(seg, NLCMD_MARKER_FILE) : NULL;
    int   rc  = -1;

    if (mk != NULL && (nodus_fs_is_dir(seg) == 1 || nodus_fs_mkdir_p(seg) == 0))
        rc = write_replace(mk, chain, 32);
    free(seg);
    free(mk);
    return rc;
}

static nlcmd_rc_t db_action_rc(nlsc_db_action_t a)
{
    switch (a) {
    case NLSC_DB_REFUSE_OTHER_CHAIN: return NLCMD_E_OTHER_CHAIN;
    case NLSC_DB_REFUSE_SCHEMA:      return NLCMD_E_NEWER_FOLDER;
    case NLSC_DB_STOP_IO:            return NLCMD_E_DISK;
    default:                         return NLCMD_OK;
    }
}

nlcmd_rc_t nlcmd_init(const nlcmd_cfg_t *cfg, nlcmd_init_t *out)
{
    nlcmd_rc_t       rc = NLCMD_E_DIR;
    intptr_t         lk = -1;
    char            *idir = NULL, *dbp = NULL, *tmpdir = NULL;
    nodus_identity_t id;
    nodus_sdb_t     *db = NULL;
    int              ks, created_key = 0, created_db = 0, created_dir = 0;
    int              existed;
    nlsc_db_action_t act;

    memset(&id, 0, sizeof(id));
    if (out != NULL) memset(out, 0, sizeof(*out));
    if (cfg == NULL || cfg->data_dir == NULL) return NLCMD_E_ARGS;

    existed = nodus_fs_is_dir(cfg->data_dir) == 1;
    if (!existed) {
        if (nodus_fs_mkdir_p(cfg->data_dir) != 0) return NLCMD_E_DIR;
        created_dir = 1;
    }
    lk = qgp_platform_acquire_identity_lock(cfg->data_dir);
    if (lk < 0) return NLCMD_E_IN_USE;

    idir = path_of(cfg->data_dir, NLCMD_IDENTITY_DIR);
    dbp  = path_of(cfg->data_dir, NLCMD_DB_FILE);
    if (idir == NULL || dbp == NULL) goto out;

    /* every refusal first: nothing is created before they are all passed */
    if (marker_check(cfg->data_dir, cfg->chain_id) < 0) {
        rc = NLCMD_E_OTHER_CHAIN;
        goto out;
    }
    ks = nodus_fs_exists(idir) ? nlcmd_key_folder_state(idir) : 0;
    /* no key file: only an EMPTY folder gives way (the call refuses any other,
     * and a file): what else lies there may be somebody's copy of a key */
    if (ks == 0 && nodus_fs_exists(idir) && nodus_fs_rmdir(idir) != 0) ks = 2;
    if (ks == 2) { rc = NLCMD_E_KEY_INCOMPLETE; goto out; }
    if (nodus_fs_exists(dbp)) {
        act = nlsc_db_open(dbp, cfg->chain_id, &db);
        if (act == NLSC_DB_REFUSE_OTHER_CHAIN || act == NLSC_DB_REFUSE_SCHEMA ||
            act == NLSC_DB_STOP_IO) {
            rc = db_action_rc(act);
            goto out;
        }
        if (act == NLSC_DB_CREATED || act == NLSC_DB_REPLACED) created_db = 1;
        nodus_sdb_close(db);
        db = NULL;
    }

    if (ks == 0) {
        /* generate into a new folder next to `identity` and move it in whole:
         * a crash leaves a stray folder, never half a key in `identity` */
        char suffix[48];

        snprintf(suffix, sizeof(suffix), "identity.new.%llu",
                 (unsigned long long)(wall_ms_now() ^ (uint64_t)(uintptr_t)&id));
        tmpdir = path_of(cfg->data_dir, suffix);
        if (tmpdir == NULL) goto out;
        rc = NLCMD_E_KEY_WRITE;
        if (nodus_identity_generate(&id) != 0) goto out;
        if (nodus_fs_mkdir(tmpdir) != 0) goto out;
        if (nodus_identity_save(&id, tmpdir) != 0 ||
            nlcmd_key_folder_state(tmpdir) != 1) {
            qgp_platform_rmdir_recursive(tmpdir);
            goto out;
        }
        if (nodus_fs_rename(tmpdir, idir) != 0) {
            qgp_platform_rmdir_recursive(tmpdir);
            goto out;
        }
        created_key = 1;
        nodus_identity_clear(&id);
        {   /* what the last status file says belongs to the node of another key */
            char *sp = path_of(cfg->data_dir, NLCMD_STATUS_FILE);

            if (sp != NULL) (void)nodus_fs_unlink_if_exists(sp);
            free(sp);
        }
    }
    memset(&id, 0, sizeof(id));
    if (nodus_identity_load_readonly(idir, &id) != 0) {
        rc = NLCMD_E_KEY_INCOMPLETE;
        goto out;
    }
    if (!created_db && !nodus_fs_exists(dbp)) {
        act = nlsc_db_open(dbp, cfg->chain_id, &db);
        if (act == NLSC_DB_REFUSE_OTHER_CHAIN || act == NLSC_DB_REFUSE_SCHEMA ||
            act == NLSC_DB_STOP_IO) {
            rc = db_action_rc(act);
            goto out;
        }
        created_db = 1;
        nodus_sdb_close(db);
        db = NULL;
    }
    if (marker_check(cfg->data_dir, cfg->chain_id) == 0) {
        if (marker_write(cfg->data_dir, cfg->chain_id) != 0) {
            rc = NLCMD_E_DIR;
            goto out;
        }
        created_dir = 1;
    } else {
        char *seg = path_of(cfg->data_dir, NLCMD_SEG_DIR);
        if (seg != NULL && nodus_fs_is_dir(seg) != 1) (void)nodus_fs_mkdir_p(seg);
        free(seg);
    }

    if (out != NULL) {
        out->key_created = created_key;
        out->db_created  = created_db;
        out->dir_created = created_dir;
        hex_of(id.node_id.bytes, 64, out->fingerprint);
        snprintf(out->identity_dir, sizeof(out->identity_dir), "%s", idir);
    }
    rc = (created_key || created_db || created_dir) ? NLCMD_OK
                                                    : NLCMD_ALREADY_SET_UP;
out:
    nodus_identity_clear(&id);
    free(tmpdir);
    free(idir);
    free(dbp);
    qgp_platform_release_identity_lock(lk);
    return rc;
}

/* ── the state sentence and the status file ──────────────────────────── */

/* "about 56 minutes", "about 13 hours": how long one period (one epoch of
 * blocks) takes at the measured pace. */
static void period_about(uint32_t block_ms, char *out, size_t cap)
{
    const int64_t s = (int64_t)DNAC_EPOCH_LENGTH * (int64_t)block_ms / 1000;

    if (s < 90 * 60) {
        int64_t m = ((s + 150) / 300) * 5;               /* nearest 5 minutes */

        snprintf(out, cap, "about %lld minutes", (long long)(m < 5 ? 5 : m));
    } else if (s < 48 * 3600) {
        snprintf(out, cap, "about %lld hours", (long long)((s + 1800) / 3600));
    } else {
        snprintf(out, cap, "about %lld days", (long long)((s + 43200) / 86400));
    }
}

void nlcmd_state_sentence(const nlcmd_state_t *s, char *buf, size_t cap)
{
    const char *t;
    char        wbuf[160];

    if (s == NULL || !s->valid) {
        snprintf(buf, cap, "Nothing is known yet.");
        return;
    }
    if (s->locked) {
        t = "Locked: the program found a conflict between Nodus computers "
            "and serves nothing. Stop it, look at `nodus-light status`, and "
            "run `clear-attack` only if you are sure it is safe.";
    } else if (s->update_required || s->state == NLS_ST_UPDATE_REQUIRED) {
        t = "Update required: the Nodus network has changed. Install the "
            "newest nodus-light.";
    } else if (s->trust_expired || s->state == NLS_ST_TRUST_EXPIRED) {
        t = "The computer was off for a long time and needs a new starting "
            "point from the network; nothing is served until it has one.";
    } else if (s->disk_trouble || s->state == NLS_ST_DISK) {
        t = "Disk trouble: the disk is full or cannot be written. Free some "
            "space; files that are complete stay.";
    } else if (s->state == NLS_ST_OTHER_CHAIN) {
        t = "This folder belongs to another Nodus network. Use another "
            "folder.";
    } else if (s->state == NLS_ST_NEWER_DIRECTORY) {
        t = "This folder was written by a newer nodus-light. Install the "
            "newest one.";
    } else if (s->state == NLS_ST_EPOCH_DIFFERS ||
               s->state == NLS_ST_ROLE_REFUSED) {
        t = "This network works differently from what this program expects, "
            "so it stopped. Install the newest nodus-light.";
    } else if (s->no_network) {
        t = "No connection to the Nodus network. Check your internet; the "
            "program keeps trying.";
    } else if (s->port == 2 && s->state != NLS_ST_RELEASED_PREV &&
               s->state != NLS_ST_RELEASED_OUT) {
        /* a node that has left is not paid anyway: its own words below */
        t = "Port closed: other computers cannot reach yours. In your router, "
            "forward TCP port 4004 to this computer and allow the program in "
            NLCMD_FIREWALL ".";
    } else if (s->skipped || s->state == NLS_ST_SKIPPED) {
        if (nlcmd_rule_new_of(s))      /* the storage-offline rule (setting 28) */
            t = "Skipped: this node failed the network's checks several "
                "times in a row, so it gets no files and no pay for now. The "
                "usual reason is a closed port or a computer that was off. "
                "Keep the port open and the computer on; it gets its place "
                "back by itself. Your files stay.";
        else
            t = "Skipped: this node failed the network's checks several times in "
                "a row, so it gets no files and no pay for now. The usual reason "
                "is a closed port or a computer that was off. Keep the port open "
                "and wait; your files stay.";
    } else {
        switch ((nls_state_t)s->state) {
        case NLS_ST_STARTING:
            t = "Starting. Nothing to do."; break;
        case NLS_ST_NO_PROOF:
        case NLS_ST_STATUS_UNKNOWN:
            t = "Waiting for a verified answer from the Nodus network. "
                "Nothing to do; it tries again by itself."; break;
        case NLS_ST_NOT_REGISTERED:
            t = "This computer is not registered as a storage node. Get a "
                "code in Nodus Connect and run `nodus-light storage "
                "consent`."; break;
        case NLS_ST_WAITING:
            /* the length of a period from the chain's measured pace; without
             * it the sentence names no time */
            if (s->block_ms != 0) {
                char about[48];

                period_about(s->block_ms, about, sizeof(about));
                snprintf(wbuf, sizeof(wbuf), "Registered. Waiting to be given "
                         "files at the next period (%s). Nothing to do.", about);
                t = wbuf;
            } else {
                t = "Registered. Waiting to be given files at the next "
                    "period. Nothing to do.";
            }
            break;
        case NLS_ST_ACTIVE:
            t = "Working. Keep the computer on and the port open."; break;
        case NLS_ST_EXITING:
            t = "This node is leaving the network; it serves what it holds "
                "until it is released."; break;
        case NLS_ST_RELEASED_PREV:
            t = "Released. It serves the files it still has for one more period, then "
                "stops. You may remove the folder afterwards."; break;
        case NLS_ST_RELEASED_OUT:
            t = "Released. The node does nothing now. You may remove the "
                "folder."; break;
        default:
            t = "Working."; break;
        }
    }
    snprintf(buf, cap, "%s", t);
}

void nlcmd_port_times(nlcmd_state_t *s, const nlcmd_state_t *last)
{
    int reg = nlcmd_registered_of((nls_state_t)s->state);

    s->files_last = s->files_assigned != 0 ? s->files_assigned : last->files_last;
    s->open_unix = last->open_unix > 0 ? last->open_unix : 0;
    s->closed_since_unix = last->closed_since_unix > 0 ? last->closed_since_unix : 0;
    if (reg == 0) {
        s->open_unix = s->closed_since_unix = 0;
    } else if (s->port == 2) {
        if (s->closed_since_unix == 0)
            s->closed_since_unix = s->open_unix > 0 ? s->open_unix : s->written_unix;
    } else if (s->port == 1) {
        s->closed_since_unix = 0;
        if (reg == 1) s->open_unix = s->written_unix;
    }
}

/* ── the chain's pace ────────────────────────────────────────────────── */

void nlcmd_pace_init(nlcmd_pace_t *p)
{
    memset(p, 0, sizeof(*p));
}

void nlcmd_pace_note(nlcmd_pace_t *p, uint64_t height, int64_t now_ns)
{
    if (height == 0) return;
    if (p->have_last && now_ns <= p->last_ns) return;
    if (p->have_last && height < p->last_h) {
        /* the chain itself never goes back. A small fall comes from the middle
         * of the validators' answers when one of them connects or leaves: that
         * sample is left out. A large one means the samples so far were wrong
         * (the only validator connected then named a height too high): start
         * over. */
        if (p->last_h - height <= NLCMD_PACE_FALL_BLOCKS) return;
        nlcmd_pace_init(p);
    }
    /* more blocks than the chain can have made in this time: this clock stood
     * still while the chain ran on (a computer that slept, where the monotonic
     * clock does not count the sleep), or the validators the middle is taken from
     * are others: start over */
    if (p->have_last &&
        height - p->last_h > (uint64_t)((now_ns - p->last_ns) /
                                        NLCMD_PACE_BLOCK_MIN_NS) +
                             NLCMD_PACE_FALL_BLOCKS)
        nlcmd_pace_init(p);
    p->have_last = 1;
    p->last_h = height;
    p->last_ns = now_ns;
    if (!p->have_base) {
        p->have_base = 1;
        p->base_h = height;
        p->base_ns = now_ns;
    } else if (!p->have_mid) {
        if (now_ns - p->base_ns >= NLCMD_PACE_ROTATE_NS) {
            p->have_mid = 1;
            p->mid_h = height;
            p->mid_ns = now_ns;
        }
    } else if (now_ns - p->mid_ns >= NLCMD_PACE_ROTATE_NS) {
        p->base_h = p->mid_h;                        /* the window moves on */
        p->base_ns = p->mid_ns;
        p->mid_h = height;
        p->mid_ns = now_ns;
    }
}

uint32_t nlcmd_pace_block_ms(const nlcmd_pace_t *p)
{
    int64_t  dt, ms;
    uint64_t dh;

    if (!p->have_base || !p->have_last || p->last_h <= p->base_h) return 0;
    dt = p->last_ns - p->base_ns;
    dh = p->last_h - p->base_h;
    if (dt < NLCMD_PACE_MIN_NS) return 0;
    ms = (int64_t)(((uint64_t)(dt / 1000000LL) + dh / 2u) / dh);
    if (ms < 1) ms = 1;
    return ms > (int64_t)UINT32_MAX ? UINT32_MAX : (uint32_t)ms;
}

int nlcmd_pace_height(uint64_t latest_trusted, uint64_t announced,
                      uint64_t epoch_length, uint64_t *shown)
{
    *shown = nlsh_reach_height_of(latest_trusted, announced, epoch_length);
    return announced <= *shown;
}

int64_t nlcmd_valid_hours(uint64_t blocks, uint32_t block_ms)
{
    if (block_ms == 0) return -1;
    return (int64_t)(blocks * (uint64_t)block_ms / 3600000ull);
}

uint32_t nlcmd_grace_fails(uint64_t H, uint64_t E, uint32_t fail_streak,
                           uint64_t grace_until, int rule_new)
{
    uint64_t after, c, u;

    if (grace_until == 0 || E == 0) return 0;
    if (!rule_new) {                   /* the old rule: this function as it was */
        if (H < grace_until) return fail_streak + 1u;
        after = H >= grace_until + 2u * E ? (H - 2u * E - grace_until) / E + 1u : 0;
        return fail_streak > after ? (uint32_t)(fail_streak - after) : 0;
    }
    /* the new rule (derivation: the header): the counter at the end of the
     * grace. `after` = settled epochs that start at or after the end of the
     * grace (0 while H is below it); they are the ones counted after it. */
    after = H >= grace_until + 2u * E ? (H - 2u * E - grace_until) / E + 1u : 0;
    if (fail_streak <= after) return 0;     /* it was 0 at the end: stays 0 */
    c = fail_streak - after;
    /* grace epochs the row has not settled yet, assumed failed */
    if (H < grace_until)
        u = (grace_until - H + E - 1u) / E + 1u;
    else
        u = H < grace_until + E ? 1u : 0u;
    c += u;
    return c > UINT32_MAX ? UINT32_MAX : (uint32_t)c;
}

int nlcmd_status_write(const char *dir, const nlcmd_state_t *s)
{
    char  text[1536];
    char *p = path_of(dir, NLCMD_STATUS_FILE);
    int   n, rc;

    if (p == NULL) return -1;
    n = snprintf(text, sizeof(text),
        "storage-status 1\n"
        "written=%lld\npid=%u\nstate=%d\nport=%d\nport_since=%lld\n"
        "address=%s\nfiles_held=%u\nfiles_assigned=%u\ndownloading=%llu\n"
        "periods_held=%u\nperiods_of=%u\nlast_block=%llu\n"
        "last_block_time=%lld\ndisk=%d\nupdate_required=%d\nskipped=%d\n"
        "locked=%d\ntrust_expired=%d\nno_network=%d\n"
        "closed_since=%lld\ngrace_until=%llu\ngrace_fails=%u\nfiles_last=%u\nopen_last=%lld\n"
        "block_ms=%u\nnewest_block=%llu\nnewest_block_time=%lld\n"
        "fail_limit=%u\nrule_new=%d\n",
        (long long)s->written_unix, (unsigned)s->pid, s->state, s->port,
        (long long)s->port_since_unix, s->address, (unsigned)s->files_held,
        (unsigned)s->files_assigned, (unsigned long long)s->downloading,
        (unsigned)s->periods_held, (unsigned)s->periods_of,
        (unsigned long long)s->last_block, (long long)s->last_block_unix,
        s->disk_trouble, s->update_required, s->skipped, s->locked,
        s->trust_expired, s->no_network, (long long)s->closed_since_unix,
        (unsigned long long)s->grace_until, (unsigned)s->grace_fails,
        (unsigned)s->files_last,
        (long long)s->open_unix, (unsigned)s->block_ms,
        (unsigned long long)s->newest_block, (long long)s->newest_block_unix,
        (unsigned)s->fail_limit, s->rule_new);
    if (n <= 0 || (size_t)n >= sizeof(text)) { free(p); return -1; }
    rc = write_replace(p, text, (size_t)n);
    free(p);
    return rc;
}

static int kv_get(const char *text, const char *key, long long *v,
                  char *sv, size_t cap)
{
    size_t kl = strlen(key);
    const char *p = text;

    while (*p) {
        const char *e = strchr(p, '\n');
        size_t len = e ? (size_t)(e - p) : strlen(p);
        if (len > kl && p[kl] == '=' && strncmp(p, key, kl) == 0) {
            if (sv) {
                size_t vl = len - kl - 1;
                if (vl >= cap) vl = cap - 1;
                memcpy(sv, p + kl + 1, vl);
                sv[vl] = '\0';
            }
            if (v) *v = strtoll(p + kl + 1, NULL, 10);
            return 0;
        }
        if (!e) break;
        p = e + 1;
    }
    return -1;
}

int nlcmd_status_parse(const char *text, nlcmd_state_t *s)
{
    long long v = 0;

    memset(s, 0, sizeof(*s));
    if (strncmp(text, "storage-status 1\n", 17) != 0) return -1;
    if (kv_get(text, "written", &v, NULL, 0) != 0) return -1;
    s->written_unix = v;
#define GETI(KEY, FIELD, T) do { if (kv_get(text, KEY, &v, NULL, 0) == 0) \
                                     s->FIELD = (T)v; } while (0)
    GETI("pid", pid, uint32_t);
    GETI("state", state, int);
    GETI("port", port, int);
    GETI("port_since", port_since_unix, int64_t);
    GETI("files_held", files_held, uint32_t);
    GETI("files_assigned", files_assigned, uint32_t);
    GETI("downloading", downloading, uint64_t);
    GETI("periods_held", periods_held, uint32_t);
    GETI("periods_of", periods_of, uint32_t);
    GETI("last_block", last_block, uint64_t);
    GETI("last_block_time", last_block_unix, int64_t);
    GETI("disk", disk_trouble, int);
    GETI("update_required", update_required, int);
    GETI("skipped", skipped, int);
    GETI("locked", locked, int);
    GETI("trust_expired", trust_expired, int);
    GETI("no_network", no_network, int);
    GETI("closed_since", closed_since_unix, int64_t);
    GETI("grace_until", grace_until, uint64_t);
    GETI("grace_fails", grace_fails, uint32_t);
    GETI("files_last", files_last, uint32_t);
    GETI("open_last", open_unix, int64_t);
    GETI("block_ms", block_ms, uint32_t);        /* absent in an older file: 0 */
    GETI("newest_block", newest_block, uint64_t);
    GETI("newest_block_time", newest_block_unix, int64_t);
    GETI("fail_limit", fail_limit, uint32_t);    /* absent in an older file: 0 =
                                                  * the old rule's sentences */
    GETI("rule_new", rule_new, int);
#undef GETI
    (void)kv_get(text, "address", NULL, s->address, sizeof(s->address));
    s->valid = 1;
    return 0;
}

nlcmd_rc_t nlcmd_status_read(const nlcmd_cfg_t *cfg, nlcmd_state_t *out)
{
    char     text[2048];
    char    *p;
    int      n;
    intptr_t lk;

    memset(out, 0, sizeof(*out));
    if (cfg == NULL || cfg->data_dir == NULL) return NLCMD_E_ARGS;
    p = path_of(cfg->data_dir, NLCMD_STATUS_FILE);
    if (p == NULL) return NLCMD_E_DIR;
    n = read_small(p, text, sizeof(text));
    free(p);
    if (n < 0 || nlcmd_status_parse(text, out) != 0) {
        memset(out, 0, sizeof(*out));
        return NLCMD_E_NO_STATUS;
    }
    out->age_s = wall_unix() - out->written_unix;
    if (out->age_s < 0) out->age_s = 0;
    /* running = not signed off (`run` writes process number 0 when it ends),
     * written lately AND the folder is locked by a program: the lock is taken
     * for an instant to see; the run's own retry covers it */
    out->running = 0;
    if (out->pid != 0 && out->age_s <= (int64_t)NLCMD_STATUS_STALE_S) {
        lk = qgp_platform_acquire_identity_lock(cfg->data_dir);
        if (lk >= 0) {
            qgp_platform_release_identity_lock(lk);   /* free: not running */
        } else {
            out->running = 1;
        }
    }
    return out->running ? NLCMD_OK : NLCMD_E_NOT_RUNNING;
}

/* ── the runtime: the two threads of `run` ───────────────────────────────
 * Generic over a source of the light client (nlcmd_src_t), so that the
 * lifecycle can be driven by a test with no network. The real source is made
 * from light_core_t further down. */

typedef enum { R_RUN = 0, R_CHECK, R_CONSENT } rmode_t;

/** CHOSEN: how often the host thread writes the snapshot `status` shows
 *  (nlsh_stats and the file counts: a directory is read). */
#define NLCMD_SNAP_EVERY_NS   (500LL * 1000000LL)
/** CHOSEN: the file counts (a directory listing) every this often. */
#define NLCMD_FILES_EVERY_NS  (2000LL * 1000000LL)
/** CHOSEN: while the chain thread is busy with the light client, a check
 *  asks for a new header this often. */
#define NLCMD_CHECK_UPDATE_NS (30LL * 1000000000LL)
/** CHOSEN: a new start of an expired root that failed is tried again after
 *  this long. */
#define NLCMD_REROOT_RETRY_NS (60LL * 1000000000LL)
/** CHOSEN: when nothing is offered (nlsc_sched says NONE) the next work is
 *  taken to be this far away for the sessions of a large set (they close when it
 *  is far); the chain thread still looks again every slice, so a request of the
 *  host thread or a new announcement is served at once. */
#define NLCMD_IDLE_DUE_NS     (3600LL * 1000000000LL)
/** CHOSEN: the chain thread sleeps this long between two looks (the host
 *  thread's requests are looked at once per slice). */
#define NLCMD_CHAIN_SLICE_MS  100u
/** CHOSEN: `run` has no network at the start (a computer that has just been
 *  switched on): tried again after this long. */
#define NLCMD_NET_RETRY_NS    (15LL * 1000000000LL)
/** CHOSEN: `run` has lost its light client (every other node was dropped for
 *  bad answers): it is started again after this long, as a restart of the
 *  program would do. */
#define NLCMD_REOPEN_NS       (60LL * 1000000000LL)

typedef struct {
    nlsh_reach_t reach;
    nlsh_stats_t st;
    uint64_t     open_k;
    uint32_t     held, assigned;
    uint64_t     grace_until;   /* own row of set(H); 0 none / not known      */
    uint32_t     grace_fails;   /* nlcmd_grace_fails of the same row          */
    uint32_t     fail_limit;    /* the limit of the storage rule at the
                                 * boundary (nodus_sa_ctx_t.rule_h), 0 = not
                                 * known yet                                  */
    int          rule_new;      /* that rule is the new one (setting 28)      */
    uint64_t     polls;
    int          valid;
} hsnap_t;

struct nlcmd_run {
    nlcmd_cfg_t       cfg;
    nlcmd_src_t       src;
    rmode_t           mode;
    nodus_identity_t  id;
    intptr_t          lk;
    char             *seg_dir, *db_path;
    nls_t            *hub;
    nlsh_db_t        *dbw;
    nlsc_t           *chain;
    nlsh_t           *host;
    nlsc_db_action_t  db_action;
    pthread_t         chain_th, host_th;
    int               chain_started, host_started, joined;
    _Atomic int       stop_req, host_stop, chain_done, src_open, interrupted;
    pthread_mutex_t   mu;           /* hs, state, last_block */
    hsnap_t           hs;
    nlcmd_state_t     state;
    nlcmd_rc_t        result;
    /* chain thread only */
    int64_t           next_write_ns, last_write_ns;
    nlcmd_state_t     last_written;
    char              last_sentence[NLCMD_SENTENCE_MAX];
    int               no_network, trust_expired, locked;
    uint64_t          last_block;
    int64_t           last_block_unix;
    nlcmd_pace_t      pace;           /* samples of the announced height       */
    uint64_t          pace_h;         /* the last sample taken (height, stamp) */
    int64_t           pace_ns;
    uint64_t          newest_block;   /* the announced height; when it last rose */
    int64_t           newest_block_unix;
    int               told_files;
    uint32_t          told_held, told_assigned, told_ph, told_po;
    int               told_port;
    char              told_addr[64];
    int64_t           port_since;
    nlcmd_state_t     before;        /* the state before this one, at the start
                                      * that of the last status file
                                      * (nlcmd_port_times)                     */
    /* a consent / check waits on these (read under mu) */
    int               refresh_seen;
};

static int stop_req(const nlcmd_run_t *r)
{
    return atomic_load(&((nlcmd_run_t *)r)->stop_req) ||
           (r->cfg.stop != NULL && atomic_load(r->cfg.stop) != 0);
}

static void set_hub_state(nls_t *hub, nls_state_t st)
{
    nls_status_t cur, s;

    nls_status_get(hub, &cur);
    memset(&s, 0, sizeof(s));
    s.state = st;
    s.h = cur.h;
    s.header_height = cur.header_height;
    s.boundary = cur.boundary;
    s.n_hold = cur.n_hold;
    s.n_probe = cur.n_probe;
    s.refreshes = cur.refreshes;
    s.refresh_failures = cur.refresh_failures;
    s.last_refresh_ns = cur.last_refresh_ns;
    memcpy(s.last_refusal, cur.last_refusal, sizeof(s.last_refusal));
    nls_status_update(hub, &s);
}

/* ── the host thread ─────────────────────────────────────────────────── */

static void host_snapshot(nlcmd_run_t *r, int64_t now, int64_t *files_at)
{
    hsnap_t       h;
    nlsf_t       *files;
    uint32_t      held = 0, assigned = 0;
    uint32_t      grace_fails = 0;
    uint64_t      grace = 0;
    uint32_t      fail_limit = 0;
    int           rule_new = 0;
    nls_ctx_t    *c = NULL;

    memset(&h, 0, sizeof(h));
    nlsh_reach_get(r->host, &h.reach);
    nlsh_stats(r->host, &h.st);
    files = nlsh_files(r->host);
    h.open_k = files != NULL ? nlsf_open_k(files) : 0;
    pthread_mutex_lock(&r->mu);
    held = r->hs.held;
    assigned = r->hs.assigned;
    grace = r->hs.grace_until;
    grace_fails = r->hs.grace_fails;
    fail_limit = r->hs.fail_limit;
    rule_new = r->hs.rule_new;
    h.polls = r->hs.polls;
    pthread_mutex_unlock(&r->mu);
    if (now - *files_at >= NLCMD_FILES_EVERY_NS && r->dbw != NULL) {
        *files_at = now;
        c = nls_acquire(r->hub);
        if (c != NULL) {
            uint64_t *ks = NULL;
            size_t    n = nlsh_disk_files(r->seg_dir, c, &ks), k = 0;

            held = 0;
            for (size_t i = 0; i < n; i++)
                for (k = 0; c->sa != NULL && k < c->sa->n_hold; k++)
                    if (c->sa->hold[k] == ks[i]) { held++; break; }
            assigned = c->sa != NULL ? (uint32_t)c->sa->n_hold : 0;
            /* the node's own frozen row of set(H) carries the chain's grace
             * (K9: nodus_storage_assign.h nodus_sa_set_t.grace_until); a node
             * that is not in set(H) has none */
            grace = 0;
            grace_fails = 0;
            /* the storage rule at the boundary of set(H): what the context
             * computed once (chain setting 28; the old rule when no row of
             * it is in effect or its value is outside 3..72) */
            fail_limit = 0;
            rule_new = 0;
            if (c->sa != NULL) {
                fail_limit = c->sa->rule_h.fail_limit;
                rule_new = c->sa->rule_h.paid_in_grace != 0;
            }
            if (c->sa != NULL && c->sa->have_set_h &&
                c->sa->set_h.grace_until != NULL)
                for (size_t i = 0; i < c->sa->set_h.n; i++)
                    if (memcmp(c->sa->set_h.fp[i], r->id.node_id.bytes, 64) == 0) {
                        grace = c->sa->set_h.grace_until[i];
                        if (c->sa->set_h.fail_streak != NULL)
                            grace_fails = nlcmd_grace_fails(
                                c->sa->set_h.epoch_start,
                                (uint64_t)DNAC_EPOCH_LENGTH,
                                c->sa->set_h.fail_streak[i], grace, rule_new);
                        break;
                    }
            free(ks);
            nls_ctx_release(c);
        }
    }
    h.held = held;
    h.assigned = assigned;
    h.grace_until = grace;
    h.grace_fails = grace_fails;
    h.fail_limit = fail_limit;
    h.rule_new = rule_new;
    h.valid = 1;
    pthread_mutex_lock(&r->mu);
    h.polls = r->hs.polls;
    r->hs = h;
    pthread_mutex_unlock(&r->mu);
}

static void *host_main(void *arg)
{
    nlcmd_run_t *r = arg;
    int64_t      snap_at = 0, files_at = -NLCMD_FILES_EVERY_NS * 2;
    int64_t      now;

    while (!atomic_load(&r->host_stop)) {
        int64_t t0, t1;

        /* a stop: cut the 4001 sessions so that a request that waits ends
         * at once. Not a 4001 call: no request is sent. */
        if (stop_req(r) && !atomic_exchange(&r->interrupted, 1)) {
            if (r->src.interrupt != NULL) r->src.interrupt(r->src.user);
        }
        t0 = r->src.mono_ns(r->src.user);
        nlsh_poll(r->host, 50);
        now = r->src.mono_ns(r->src.user);
        t1 = now - t0;
        pthread_mutex_lock(&r->mu);
        r->hs.polls++;
        pthread_mutex_unlock(&r->mu);
        if (now - snap_at >= NLCMD_SNAP_EVERY_NS) {
            snap_at = now;
            host_snapshot(r, now, &files_at);
        }
        /* a closed host (locked, role refused) returns at once: do not spin */
        if (t1 < 5000000LL) qgp_platform_sleep_ms(20);
    }
    return NULL;
}

/* ── the chain thread: status, events ────────────────────────────────── */

static void assemble_state(nlcmd_run_t *r, nlcmd_state_t *s)
{
    nls_status_t st;
    hsnap_t      h;

    memset(s, 0, sizeof(*s));
    nls_status_get(r->hub, &st);
    pthread_mutex_lock(&r->mu);
    h = r->hs;
    pthread_mutex_unlock(&r->mu);
    s->valid = 1;
    s->written_unix = wall_unix();
    s->pid = 0;
#ifdef _WIN32
    s->pid = (uint32_t)GetCurrentProcessId();
#else
    s->pid = (uint32_t)getpid();
#endif
    s->state = (int)st.state;
    s->port = h.reach.verdict == NLSH_V_REACHABLE ? 1
            : h.reach.verdict == NLSH_V_CLOSED ? 2 : 0;
    s->port_since_unix = r->port_since;
    s->grace_until = h.grace_until;
    s->grace_fails = h.grace_fails;
    s->fail_limit = h.fail_limit;
    s->rule_new = h.rule_new;
    if (h.reach.have_addr)
        snprintf(s->address, sizeof(s->address), "%s:%u", h.reach.ip,
                 (unsigned)h.reach.port);
    s->files_held = h.held;
    s->files_assigned = h.assigned;
    s->downloading = h.open_k;
    s->periods_held = st.periods_on_disk;
    s->periods_of = st.periods_of;
    s->last_block = r->last_block;
    s->last_block_unix = r->last_block_unix;
    s->block_ms = nlcmd_pace_block_ms(&r->pace);
    s->newest_block = r->newest_block;
    s->newest_block_unix = r->newest_block_unix;
    s->disk_trouble = st.state == NLS_ST_DISK || st.db_failed ||
                      h.st.disk_error;
    s->update_required = st.state == NLS_ST_UPDATE_REQUIRED;
    s->skipped = st.state == NLS_ST_SKIPPED;
    s->locked = r->locked || st.state == NLS_ST_LOCKED;
    s->trust_expired = r->trust_expired;
    s->no_network = r->no_network;
}

static void notify(nlcmd_run_t *r, nlcmd_prog_t what, uint64_t a, uint64_t b,
                   const char *text)
{
    emit(&r->cfg, what, a, b, text);
}

/* The announced height of the validators as a sample of the chain's pace (at
 * the stamp of the answer it came from, not the time this thread looks), and
 * the newest block the node has heard of. Chain thread. */
static void pace_sample(nlcmd_run_t *r)
{
    uint64_t h = 0, shown = 0;
    int64_t  ns = 0;

    if (!nls_announced(r->hub, &h, &ns) || h == 0) return;
    if (h == r->pace_h && ns == r->pace_ns) return;     /* no new answer */
    r->pace_h = h;
    r->pace_ns = ns;
    /* never more than two epochs above what is verified: at the start the first
     * validator to answer speaks alone. A height that was cut is shown, but it is
     * no sample of the pace: after a long sleep it stands for blocks that were
     * counted in one jump (nlcmd_pace_height) */
    if (nlcmd_pace_height(nls_latest_trusted(r->hub), h,
                          (uint64_t)DNAC_EPOCH_LENGTH, &shown))
        nlcmd_pace_note(&r->pace, shown, ns);
    h = shown;
    /* it follows the validators down as well, so that a wrong first answer does
     * not stay; the time is the one at which it last rose */
    if (h > r->newest_block) r->newest_block_unix = wall_unix();
    r->newest_block = h;
}

/* Called on the chain thread, in its loop and in the waits of the source. */
static void run_pump(void *arg)
{
    nlcmd_run_t  *r = arg;
    nlcmd_state_t s;
    char          sentence[NLCMD_SENTENCE_MAX];
    int64_t       now = r->src.mono_ns(r->src.user);
    int           changed;

    pace_sample(r);
    assemble_state(r, &s);
    nlcmd_port_times(&s, &r->before);
    r->before = s;
    if (s.port != r->told_port) {
        r->port_since = s.written_unix;      /* the port changed just now */
        s.port_since_unix = r->port_since;
        r->told_port = s.port;
        if (s.port != 0) notify(r, NLCMD_P_PORT, (uint64_t)s.port, 0, NULL);
    }
    if (strcmp(s.address, r->told_addr) != 0) {
        snprintf(r->told_addr, sizeof(r->told_addr), "%s", s.address);
        if (s.address[0]) notify(r, NLCMD_P_ADDRESS, 0, 0, s.address);
    }
    if (!r->told_files || s.files_held != r->told_held ||
        s.files_assigned != r->told_assigned) {
        r->told_files = 1;
        r->told_held = s.files_held;
        r->told_assigned = s.files_assigned;
        if (s.files_assigned) notify(r, NLCMD_P_FILE, s.files_held,
                                   s.files_assigned, NULL);
    }
    if (s.periods_held != r->told_ph || s.periods_of != r->told_po) {
        r->told_ph = s.periods_held;
        r->told_po = s.periods_of;
        if (s.periods_of) notify(r, NLCMD_P_PERIODS, s.periods_held,
                               s.periods_of, NULL);
    }
    nlcmd_state_sentence(&s, sentence, sizeof(sentence));
    if (strcmp(sentence, r->last_sentence) != 0) {
        snprintf(r->last_sentence, sizeof(r->last_sentence), "%s", sentence);
        notify(r, NLCMD_P_STATE, (uint64_t)s.state, 0, sentence);
    }
    pthread_mutex_lock(&r->mu);
    r->state = s;
    pthread_mutex_unlock(&r->mu);

    if (r->mode != R_RUN) return;
    /* the status file: at a change and at least every NLCMD_STATUS_EVERY_S;
     * a failed replacement (on Windows another program may hold the file open)
     * is tried again a second later and stops nothing */
    changed = r->last_written.valid == 0 ||
              s.state != r->last_written.state ||
              s.port != r->last_written.port ||
              s.closed_since_unix != r->last_written.closed_since_unix ||
              s.grace_until != r->last_written.grace_until ||
              s.grace_fails != r->last_written.grace_fails ||
              s.fail_limit != r->last_written.fail_limit ||
              s.rule_new != r->last_written.rule_new ||
              strcmp(s.address, r->last_written.address) != 0 ||
              s.files_held != r->last_written.files_held ||
              s.files_assigned != r->last_written.files_assigned ||
              s.downloading != r->last_written.downloading ||
              s.periods_held != r->last_written.periods_held ||
              s.last_block != r->last_written.last_block ||
              s.locked != r->last_written.locked ||
              s.no_network != r->last_written.no_network ||
              s.disk_trouble != r->last_written.disk_trouble ||
              s.trust_expired != r->last_written.trust_expired;
    if (now < r->next_write_ns) return;
    if (changed || now - r->last_write_ns >= (int64_t)NLCMD_STATUS_EVERY_S *
                                              1000000000LL) {
        if (nlcmd_status_write(r->cfg.data_dir, &s) == 0) {
            r->last_written = s;
            r->last_write_ns = now;
            r->next_write_ns = 0;
        } else {
            r->next_write_ns = now + 1000000000LL;
            QGP_LOG_WARN(LOG_TAG, "the status file could not be replaced; "
                         "trying again in a second");
        }
    }
}

/* ── the chain thread: the loop ──────────────────────────────────────── */

static void sleep_slice(nlcmd_run_t *r)
{
    (void)r;
    qgp_platform_sleep_ms(NLCMD_CHAIN_SLICE_MS);
}

/* The sessions: open for work and shortly before it is due, closed after it
 * (plan 5.11 "Session places"; nlsc_sessions decides). @return 1 when they
 * were opened just now. */
static int sess_ctl(nlcmd_run_t *r, int *open, int work_running,
                    int64_t due_ns)
{
    int64_t now = r->src.mono_ns(r->src.user);
    nlsc_sess_t a = nlsc_sessions(r->chain ? nlsc_members(r->chain) : 0,
                                  *open, work_running, now, due_ns);

    if (a == NLSC_SESS_OPEN_NOW) {
        if (r->src.sessions != NULL) r->src.sessions(r->src.user, 1);
        *open = 1;
        return 1;
    } else if (a == NLSC_SESS_CLOSE_NOW) {
        if (r->src.sessions != NULL) r->src.sessions(r->src.user, 0);
        *open = 0;
    }
    return 0;
}

static void note_latest(nlcmd_run_t *r, uint64_t *latest_hh)
{
    nlsc_header_t hdr;

    if (r->src.io.latest(r->src.io.user, &hdr) == 0) {
        *latest_hh = hdr.height;
        nls_note_trusted(r->hub, hdr.height);
        r->last_block = hdr.height;
        r->last_block_unix = hdr.time_unix != 0 ? hdr.time_unix : wall_unix();
    }
}

/* What a look for a header (update) or the upkeep of the nodes (maintain) told
 * the loop: a fault of the program itself stops it, the network lost and back
 * are told once each, a light client that locked itself after an attack closes
 * the host, and a newer verified header is taken in (the epoch of
 * the newest verified header and when it became known). Chain thread.
 * @return 1 when the loop must end (r->result is set). */
static int upd_apply(nlcmd_run_t *r, const nlcmd_upd_t *u, uint64_t *latest_hh,
                     uint64_t *seen_b, int64_t *boundary_ns)
{
    const uint64_t E = (uint64_t)DNAC_EPOCH_LENGTH;

    if (u->fatal) {
        r->result = NLCMD_E_LIGHT;
        return 1;
    }
    if (u->no_network != r->no_network) {
        r->no_network = u->no_network;
        notify(r, u->no_network ? NLCMD_P_NETWORK_LOST : NLCMD_P_NETWORK_BACK,
               0, 0, NULL);
    }
    if (u->locked && !r->locked) {
        r->locked = 1;
        set_hub_state(r->hub, NLS_ST_LOCKED);           /* closes the host */
    }
    if (u->advanced) {
        note_latest(r, latest_hh);
        if (*latest_hh && ((*latest_hh - 1) / E) * E > *seen_b) {
            *seen_b = ((*latest_hh - 1) / E) * E;
            *boundary_ns = r->src.mono_ns(r->src.user);
        }
    }
    return 0;
}

/* The upkeep of the nodes and pins of the source (nlcmd_src_t.maintain): right
 * after each look at the own row and after each published refresh, so that it
 * runs once per interval at least and not only with a look for a header.
 * *look_wanted is set when it asks for such a look (the next pass makes it).
 * @return 1 when the loop must end. */
static int run_maintain(nlcmd_run_t *r, uint64_t *latest_hh, uint64_t *seen_b,
                        int64_t *boundary_ns, int *look_wanted)
{
    nlcmd_upd_t u;

    if (r->src.maintain == NULL) return 0;
    memset(&u, 0, sizeof(u));
    (void)r->src.maintain(r->src.user, &u);
    if (u.look_wanted) *look_wanted = 1;
    return upd_apply(r, &u, latest_hh, seen_b, boundary_ns);
}

/* one line of the log for every proof: what asked for it */
static const char *why_text(nlsc_why_t why)
{
    switch (why) {
    case NLSC_WHY_FIRST:    return "the first of this run";
    case NLSC_WHY_PROBE:    return "a validator asks about a new epoch";
    case NLSC_WHY_BOUNDARY: return "a new epoch";
    case NLSC_WHY_ASKER:    return "a node without a status asks for a file";
    case NLSC_WHY_OWN:      return "this node's own registration";
    case NLSC_WHY_INCOMPLETE:
        return "the last proof lacked the seats or member keys";
    default:                return "?";
    }
}

static void chain_loop(nlcmd_run_t *r)
{
    const nlcmd_src_t *src = &r->src;
    const uint64_t     E = (uint64_t)DNAC_EPOCH_LENGTH;
    int64_t  now = src->mono_ns(src->user);
    int64_t  boundary_ns = -1, last_forced = now, reroot_not_before = -1;
    uint64_t seen_b = 0, latest_hh = 0;
    int      sessions_open = 1, look_wanted = 0;
    uint8_t  me[64];
    /* what the schedule knows between two passes: the times of the last look,
     * the last refreshes and the retry floor (nlsc_sched_in_t) */
    nlsc_sched_in_t sin;

    nlsc_sched_init(&sin, now);
    memcpy(me, r->id.node_id.bytes, 64);
    note_latest(r, &latest_hh);
    if (latest_hh) {
        seen_b = ((latest_hh - 1) / E) * E;
        boundary_ns = now;
    }
    while (!stop_req(r)) {
        nlsc_sched_out_t out;
        int              do_update = 0, do_refresh = 0, do_look = 0;
        nlsc_why_t       why = NLSC_WHY_NONE;

        now = src->mono_ns(src->user);
        run_pump(r);
        memset(&out, 0, sizeof(out));

        if (r->mode == R_CHECK) {
            if (sin.last_check_ns < 0 ||
                now - sin.last_check_ns >= NLCMD_CHECK_UPDATE_NS)
                do_update = 1;
        } else {
            uint64_t   ah = 0;
            int64_t    ans = 0;
            nls_status_t hs;

            nlsc_sched_fill(r->chain, &sin);
            sin.latest_header_height = latest_hh;
            sin.boundary_header_ns = boundary_ns;
            sin.probe_epoch = nls_epoch_wanted(r->hub);
            sin.unknown_asker = nls_askers_unserved(r->hub, me) > 0;
            sin.seats = src->validator_count != NULL
                        ? (uint32_t)src->validator_count(src->user) : 0;
            /* the validators' hint (decision 2026-12-25): when a header is
             * looked for hangs on it; a hint that stands still and a lost
             * network bring back the look by interval */
            if (nls_announced(r->hub, &ah, &ans))
                nlsc_note_announced(&sin, ah, ans);
            sin.no_network = r->no_network;
            nls_status_get(r->hub, &hs);
            sin.own_unknown = hs.state == NLS_ST_STATUS_UNKNOWN || hs.db_failed;
            nlsc_sched(&sin, now, &out);
            if ((out.act == NLSC_ACT_CHECK_HEADER && out.at_ns <= now) ||
                look_wanted)
                do_update = 1;
            if (out.act == NLSC_ACT_LOOK_OWN && out.at_ns <= now &&
                !r->trust_expired)
                do_look = 1;
            /* without a trusted header there is nothing to refresh from: only
             * the header check runs (it takes the new start). Else the refresh
             * stays due and the loop would never sleep. */
            if (out.act == NLSC_ACT_REFRESH && out.at_ns <= now &&
                !r->trust_expired) {
                do_refresh = 1;
                why = out.why;
            }
            if (r->trust_expired &&
                (sin.last_check_ns < 0 ||
                 now - sin.last_check_ns >= NLCMD_REROOT_RETRY_NS))
                do_update = 1;
            /* local test only: a header check at the pace the harness asks */
            if (r->cfg.update_every_s != 0 &&
                now - last_forced >= (int64_t)r->cfg.update_every_s *
                                     1000000000LL) {
                do_update = 1;
                last_forced = now;
            }
        }

        if (r->mode != R_CHECK) {
            /* the host thread's requests need the sessions as well */
            const int work = do_update || do_refresh || do_look ||
                             nls_work_pending(r->hub) ||
                             (src->serve_wishes != NULL &&
                              src->serve_wishes(src->user, 0));
            /* nothing offered (inside an epoch with a fresh announcement): the
             * next work is far away, so the sessions of a large set may close */
            const int64_t due = work ? now
                : out.act == NLSC_ACT_NONE ? now + NLCMD_IDLE_DUE_NS : out.at_ns;

            if (sess_ctl(r, &sessions_open, work, due) &&
                work && src->io.wait_ns(src->io.user, NLSC_SESSION_LEAD_NS,
                                        NLSC_WAIT_ROUND) != 0) break;
            if (work && !stop_req(r)) {
                if (src->serve_wishes != NULL)
                    (void)src->serve_wishes(src->user, 1);
                (void)nlsc_serve_requests(r->chain, &src->io, r->hub);
            }
        }
        if (do_update && !stop_req(r)) {
            nlcmd_upd_t u;

            memset(&u, 0, sizeof(u));
            look_wanted = 0;
            (void)src->update(src->user, &u);
            nlsc_note_check(&sin, src->mono_ns(src->user));
            if (r->mode == R_RUN)
                QGP_LOG_INFO(LOG_TAG, "looked for a header: %s",
                             u.no_network ? "no node answers"
                             : u.advanced ? "a newer one is verified"
                                          : "none is newer");
            if (upd_apply(r, &u, &latest_hh, &seen_b, &boundary_ns)) break;
            if (u.expired && !u.locked &&
                (reroot_not_before < 0 ||
                 sin.last_check_ns >= reroot_not_before)) {
                nls_status_t cur;
                int          rr;

                nls_status_get(r->hub, &cur);
                set_hub_state(r->hub, NLS_ST_TRUST_EXPIRED);
                r->trust_expired = 1;
                run_pump(r);
                rr = src->reroot != NULL ? src->reroot(src->user)
                                         : LIGHT_CORE_FAIL;
                if (rr == LIGHT_CORE_OK) {
                    r->trust_expired = 0;
                    set_hub_state(r->hub, cur.state == NLS_ST_TRUST_EXPIRED
                                              ? NLS_ST_STARTING : cur.state);
                    notify(r, NLCMD_P_TRUST_RENEWED, 0, 0, NULL);
                    note_latest(r, &latest_hh);
                    reroot_not_before = -1;
                } else if (rr == LIGHT_CORE_STOPPED) {
                    break;
                } else {
                    reroot_not_before = sin.last_check_ns +
                                        NLCMD_REROOT_RETRY_NS;
                }
            }
        }
        if (do_look && !stop_req(r) && !r->trust_expired) {
            /* one node, this node's own row: only a mark comes of it */
            (void)nlsc_look_own(r->chain, &src->io);
            sin.last_look_ns = src->mono_ns(src->user);
            if (run_maintain(r, &latest_hh, &seen_b, &boundary_ns, &look_wanted))
                break;
        }
        if (do_refresh && !stop_req(r) && !r->trust_expired) {
            nlsc_result_t res;

            memset(&res, 0, sizeof(res));
            (void)nlsc_refresh(r->chain, &src->io, r->hub, &res);
            now = src->mono_ns(src->user);
            nlsc_note_refresh(&sin, why, res.out == NLSC_OUT_PUBLISHED, now);
            if (res.out == NLSC_OUT_PUBLISHED) {
                nls_status_t hs;

                nls_status_get(r->hub, &hs);
                QGP_LOG_INFO(LOG_TAG, "state proof verified: epoch %llu, block "
                             "%llu, because of %s",
                             (unsigned long long)hs.boundary,
                             (unsigned long long)hs.header_height,
                             why_text(why));
            }
            if (res.out == NLSC_OUT_PUBLISHED || res.out == NLSC_OUT_STALE) {
                sin.retry_not_before_ns = -1;
            } else if (res.out == NLSC_OUT_STOPPED) {
                break;
            } else {
                sin.retry_not_before_ns = now + NLSC_RETRY_NS;
            }
            note_latest(r, &latest_hh);
            /* the newest verified block has mostly moved past H + 2, or H + 2
             * itself was verified for the seats: the validators that hold now
             * are pins at once. When it is H + 1 and the validators change with
             * the block after it, the upkeep asks for a look for a header */
            if (res.out == NLSC_OUT_PUBLISHED &&
                run_maintain(r, &latest_hh, &seen_b, &boundary_ns, &look_wanted))
                break;
            pthread_mutex_lock(&r->mu);
            r->refresh_seen++;
            pthread_mutex_unlock(&r->mu);
        }
        if (!do_update && !do_refresh && !do_look) sleep_slice(r);
    }
}

static void *chain_main(void *arg)
{
    nlcmd_run_t *r = arg;
    int          oc;

    notify(r, NLCMD_P_STARTING, 0, 0, NULL);
    /* The status file, before the network is opened (that takes seconds, and
     * without a network until there is one): the last run's file says "ended",
     * and `status` would tell the owner to start a program that is running. */
    if (r->mode == R_RUN) run_pump(r);
    oc = r->src.open != NULL
         ? r->src.open(r->src.user, r->hub, run_pump, r) : LIGHT_CORE_OK;
    if (oc == LIGHT_CORE_OK) {
        atomic_store(&r->src_open, 1);
        r->result = NLCMD_OK;
        chain_loop(r);
        if (r->result == NLCMD_OK) r->result = NLCMD_STOPPED;
    } else {
        r->result = oc == LIGHT_CORE_STOPPED    ? NLCMD_STOPPED
                  : oc == LIGHT_CORE_NO_NETWORK ? NLCMD_E_NETWORK
                                                : NLCMD_E_LIGHT;
    }
    /* stop order: the host thread first, joined; then what it used */
    atomic_store(&r->host_stop, 1);
    if (r->host_started) pthread_join(r->host_th, NULL);
    r->host_started = 0;
    nlsh_free(r->host);
    r->host = NULL;
    nlsc_free(r->chain);
    r->chain = NULL;
    if (r->src.close != NULL) r->src.close(r->src.user);
    if (r->mode == R_RUN && r->last_written.valid) {      /* signed off */
        nlcmd_state_t s = r->last_written;

        s.written_unix = wall_unix();
        s.pid = 0;
        (void)nlcmd_status_write(r->cfg.data_dir, &s);
    }
    atomic_store(&r->chain_done, 1);
    return NULL;
}

/* ── start / stop ────────────────────────────────────────────────────── */

static void run_destroy(nlcmd_run_t *r)
{
    if (r == NULL) return;
    nlsh_free(r->host);
    nlsc_free(r->chain);
    nls_free(r->hub);
    nlsh_db_free(r->dbw);
    if (r->lk >= 0) qgp_platform_release_identity_lock(r->lk);
    nodus_identity_clear(&r->id);
    pthread_mutex_destroy(&r->mu);
    free(r->seg_dir);
    free(r->db_path);
    free(r);
}

static nlcmd_run_t *run_create(const nlcmd_cfg_t *cfg, const nlcmd_src_t *src,
                               const nodus_identity_t *given_id, rmode_t mode,
                               nlcmd_rc_t *rc_out)
{
    nlcmd_run_t     *r;
    nlcmd_rc_t       rc = NLCMD_E_START;
    char            *idir = NULL;
    nlsh_params_t    p;
    nlsc_cfg_t       cc;
    nodus_sdb_rc_t   drc;
    int              ks;

    *rc_out = NLCMD_E_ARGS;
    if (cfg == NULL || cfg->data_dir == NULL || src == NULL) return NULL;
    r = calloc(1, sizeof(*r));
    if (r == NULL) { *rc_out = NLCMD_E_START; return NULL; }
    r->cfg = *cfg;
    r->src = *src;
    r->mode = mode;
    r->lk = -1;
    r->result = NLCMD_OK;
    r->last_sentence[0] = '\0';
    r->told_port = -1;
    pthread_mutex_init(&r->mu, NULL);

    if (nodus_fs_is_dir(cfg->data_dir) != 1) { rc = NLCMD_E_NOT_SET_UP; goto fail; }
    r->lk = qgp_platform_acquire_identity_lock(cfg->data_dir);
    if (r->lk < 0) { rc = NLCMD_E_IN_USE; goto fail; }
    if (marker_check(cfg->data_dir, cfg->chain_id) < 0) {
        rc = NLCMD_E_OTHER_CHAIN;
        goto fail;
    }
    {   /* the time the port has been closed and the last number of files are the
         * node's, not this run's: they start from the last status file (a
         * restart of the program, or a computer that was off, does not start
         * the count again) */
        char          text[2048];
        char         *sp = path_of(cfg->data_dir, NLCMD_STATUS_FILE);
        nlcmd_state_t before;

        if (sp != NULL && read_small(sp, text, sizeof(text)) >= 0 &&
            nlcmd_status_parse(text, &before) == 0)
            r->before = before;
        free(sp);
    }
    idir = path_of(cfg->data_dir, NLCMD_IDENTITY_DIR);
    if (idir == NULL) goto fail;
    ks = nodus_fs_exists(idir) ? nlcmd_key_folder_state(idir) : 0;
    if (ks == 0) { rc = NLCMD_E_NOT_SET_UP; goto fail; }
    if (ks == 2) { rc = NLCMD_E_KEY_INCOMPLETE; goto fail; }
    if (given_id != NULL) {
        r->id = *given_id;
    } else if (nodus_identity_load_readonly(idir, &r->id) != 0) {
        rc = NLCMD_E_KEY_INCOMPLETE;
        goto fail;
    }
    r->seg_dir = path_of(cfg->data_dir, NLCMD_SEG_DIR);
    r->db_path = path_of(cfg->data_dir, NLCMD_DB_FILE);
    if (r->seg_dir == NULL || r->db_path == NULL) goto fail;
    if (nodus_fs_is_dir(r->seg_dir) != 1) (void)nodus_fs_mkdir_p(r->seg_dir);

    r->hub = nls_new();
    if (r->hub == NULL) goto fail;
    if (mode != R_CHECK) {
        nodus_sdb_t *db = NULL;

        r->db_action = nlsc_db_open(r->db_path, cfg->chain_id, &db);
        rc = db_action_rc(r->db_action);
        if (rc != NLCMD_OK) goto fail;
        rc = NLCMD_E_START;               /* what follows failed, if it did */
        r->dbw = nlsh_db_new(db, 1);
        if (r->dbw == NULL) { nodus_sdb_close(db); goto fail; }
        set_hub_state(r->hub, nlsc_db_state(r->db_action));
        memset(&cc, 0, sizeof(cc));
        memcpy(cc.me, r->id.node_id.bytes, 64);
        cc.db = db;
        cc.seats = 0;
        cc.db_lock = nlsh_db_lock;
        cc.db_unlock = nlsh_db_unlock;
        cc.db_ctx = r->dbw;
        r->chain = nlsc_new(&cc);
        if (r->chain == NULL) goto fail;
        drc = NODUS_SDB_OK;
        if (nlsc_load(r->chain, &drc) != 0 || drc != NODUS_SDB_OK) {
            QGP_LOG_WARN(LOG_TAG, "storage.db could not be read (%s); the "
                         "state is rebuilt from proofs",
                         nodus_sdb_rc_name(drc));
        }
    }

    memset(&p, 0, sizeof(p));
    p.identity = &r->id;
    p.chain_id = r->cfg.chain_id;
    p.listen_ip = cfg->bind_ip != NULL ? cfg->bind_ip : "0.0.0.0";
    /* production: 4004 only. A local test cluster names its port, or leaves
     * it to the system (0) */
    p.listen_port = cfg->local_test ? cfg->listen_port : 4004;
    p.external_ip = "";
    p.data_path = cfg->data_dir;
    p.seq_dir = cfg->data_dir;
    p.seg_dir = r->seg_dir;
    p.epoch_length = (uint64_t)DNAC_EPOCH_LENGTH;
    p.hub = r->hub;
    p.db = r->dbw;
    p.embed = r->src.embed;
    p.embed.mono_ns = src->mono_ns;
    p.embed.wall_ms = src->wall_ms;
    if (mode == R_CHECK) p.embed.light_block = NULL;
    p.test_lax = cfg->local_test && !cfg->local_strict;
    p.test_dial_src = cfg->dial_source;
    r->host = nlsh_new(&p);
    if (r->host == NULL) goto fail;
    if (nlsh_start(r->host) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "the 4004 host could not start (port %u in use "
                      "by another program?)", (unsigned)p.listen_port);
        goto fail;
    }
    free(idir);
    *rc_out = NLCMD_OK;
    return r;
fail:
    free(idir);
    *rc_out = rc;
    run_destroy(r);
    return NULL;
}

static int run_threads(nlcmd_run_t *r)
{
    if (pthread_create(&r->host_th, NULL, host_main, r) != 0) return -1;
    r->host_started = 1;
    if (pthread_create(&r->chain_th, NULL, chain_main, r) != 0) {
        atomic_store(&r->host_stop, 1);
        pthread_join(r->host_th, NULL);
        r->host_started = 0;
        return -1;
    }
    r->chain_started = 1;
    return 0;
}

nlcmd_run_t *nlcmd_run_start_with(const nlcmd_cfg_t *cfg,
                                  const nlcmd_src_t *src,
                                  const nodus_identity_t *id, nlcmd_rc_t *rc)
{
    nlcmd_run_t *r = run_create(cfg, src, id, R_RUN, rc);

    if (r == NULL) return NULL;
    if (run_threads(r) != 0) {
        *rc = NLCMD_E_START;
        run_destroy(r);
        return NULL;
    }
    return r;
}

void nlcmd_run_stop(nlcmd_run_t *r)
{
    if (r != NULL) atomic_store(&r->stop_req, 1);
}

void nlcmd_run_state(nlcmd_run_t *r, nlcmd_state_t *out)
{
    pthread_mutex_lock(&r->mu);
    *out = r->state;
    pthread_mutex_unlock(&r->mu);
}

int nlcmd_run_ended(nlcmd_run_t *r)
{
    return r != NULL && atomic_load(&r->chain_done);
}

nlcmd_rc_t nlcmd_run_wait(nlcmd_run_t *r)
{
    if (r->chain_started && !r->joined) {
        pthread_join(r->chain_th, NULL);
        r->joined = 1;
    }
    return r->result;
}

void nlcmd_run_free(nlcmd_run_t *r)
{
    if (r == NULL) return;
    (void)nlcmd_run_wait(r);
    run_destroy(r);
}

nls_t *nlcmd_run_hub(nlcmd_run_t *r)
{
    return r != NULL ? r->hub : NULL;
}

nlsc_t *nlcmd_run_chain(nlcmd_run_t *r)
{
    return r != NULL ? r->chain : NULL;
}

uint64_t nlcmd_run_polls(nlcmd_run_t *r)
{
    uint64_t n;

    pthread_mutex_lock(&r->mu);
    n = r->hs.polls;
    pthread_mutex_unlock(&r->mu);
    return n;
}

/* ── the real source: the light client of nodus-light.c ──────────────────
 * Everything the chain thread gets from the network goes through here. The
 * light client, its store and the 4001 sessions belong to the chain thread.
 * The host thread reaches this object in exactly three places, each under
 * a mutex and answered from memory: the verified validators (pinned_*), a
 * verified light block (a small cache the chain thread fills; a miss puts the
 * height on a list the chain thread works off), and interrupt() (which only
 * cuts the sessions). */

#define LBC_N          24u
#define LBC_BYTES_MAX  (16u * 1024u * 1024u)
/** Heights the host thread asked for that are not in the cache. */
#define LOOK_N         16u
/** CHOSEN: the chain thread looks up at most this many of them in one look
 *  (each may verify over the network). */
#define LOOK_PER_PASS  2u
/** CHOSEN: a height that could not be verified is tried again after this
 *  long, and is "not there" after this many tries with a node connected. A
 *  try without the network counts for nothing: "not there" makes the host
 *  thread throw a file of downloaded blocks away. */
#define LOOK_RETRY_NS  (10LL * 1000000000LL)
#define LOOK_TRIES     6u
/** CHOSEN: "not there" is answered this long, then the height is looked up
 *  afresh. */
#define LOOK_NONE_NS   (60LL * 1000000000LL)

typedef struct {
    uint64_t h;
    uint8_t *b;
    size_t   n;
    uint64_t used;
} lbc_t;

typedef struct {
    uint64_t h;                       /* 0 = a free place                     */
    int      none;                    /* looked for, not there                */
    unsigned tries;
    int64_t  next_ns;                 /* none: until; else: not tried before  */
} look_t;

typedef struct {
    light_core_t      core;
    int               core_up;        /* chain thread only                    */
    int               keep_trying;    /* `run`: no network is no reason to end */
    /* what interrupt() may touch, under `cut`: the clients whose session was
     * started (a bit per slot). Empty before they exist and before they are
     * freed. */
    pthread_mutex_t   cut;
    uint32_t          live;
    nodus_identity_t  id;
    nlcmd_cfg_t       cfg;
    light_args_t      args;           /* the core's: a copy of cfg.args       */
    int               own_root;       /* the operator gave the starting block */
    nls_t            *hub;
    void            (*pump)(void *);
    void             *pump_user;
    cmt_light_block_buf_t *tmp;
    pthread_mutex_t   mu;
    lbc_t             lbc[LBC_N];
    size_t            lbc_bytes;
    uint64_t          tick;
    look_t            look[LOOK_N];
    nlsh_pinned_t    *pins;
    size_t            n_pins;
    uint64_t          pin_gen;
    int               n_val;
    _Atomic size_t    net_n;
} rsrc_t;

static int cmt_now(cmt_time_t *out)
{
    struct timespec ts;

    if (timespec_get(&ts, TIME_UTC) != TIME_UTC) return -1;
    out->seconds = (int64_t)ts.tv_sec;
    out->nanos   = (int32_t)ts.tv_nsec;
    return 0;
}

static int ipv4_ok(const char *s)
{
    unsigned a, b, c, d;
    char     tail;

    return sscanf(s, "%3u.%3u.%3u.%3u%c", &a, &b, &c, &d, &tail) == 4 &&
           a < 256 && b < 256 && c < 256 && d < 256;
}

static void lbc_put(rsrc_t *s, uint64_t h, const cmt_light_block_buf_t *b)
{
    uint8_t *bytes = NULL;
    size_t   n = 0, victim = 0;

    if (cmt_light_block_encode(&b->lb, &bytes, &n) != CMT_OK || bytes == NULL)
        return;
    pthread_mutex_lock(&s->mu);
    for (size_t i = 0; i < LBC_N; i++) {       /* the same height: replace   */
        if (s->lbc[i].b != NULL && s->lbc[i].h == h) {
            s->lbc_bytes -= s->lbc[i].n;
            free(s->lbc[i].b);
            s->lbc[i].b = NULL;
        }
    }
    while (s->lbc_bytes + n > LBC_BYTES_MAX) {  /* least recently used out    */
        int found = 0;
        for (size_t i = 0; i < LBC_N; i++)
            if (s->lbc[i].b != NULL &&
                (!found || s->lbc[i].used < s->lbc[victim].used)) {
                victim = i;
                found = 1;
            }
        if (!found) break;
        s->lbc_bytes -= s->lbc[victim].n;
        free(s->lbc[victim].b);
        s->lbc[victim].b = NULL;
    }
    for (size_t i = 0; i < LBC_N; i++) {
        if (s->lbc[i].b == NULL) { victim = i; goto place; }
    }
    for (size_t i = 0; i < LBC_N; i++)
        if (s->lbc[i].used < s->lbc[victim].used) victim = i;
    s->lbc_bytes -= s->lbc[victim].n;
    free(s->lbc[victim].b);
place:
    s->lbc[victim].h = h;
    s->lbc[victim].b = bytes;
    s->lbc[victim].n = n;
    s->lbc[victim].used = ++s->tick;
    s->lbc_bytes += n;
    pthread_mutex_unlock(&s->mu);
}

_Static_assert(NODUS_LIGHT_MAX_NODES <= 32u, "one bit of `live` per node");

static look_t *look_of(rsrc_t *s, uint64_t h)
{
    for (size_t i = 0; i < LOOK_N; i++)
        if (s->look[i].h == h) return &s->look[i];
    return NULL;
}

/* host thread: the light block of a verified height, from memory: NLSB_LB_*. */
static int rs_light_block(void *u, uint64_t height, uint8_t **bytes, size_t *len)
{
    rsrc_t  *s = u;
    int      rc = NLSB_LB_LATER;
    int64_t  now = nodus_p2p_mono_ns(NULL);
    look_t  *e;

    if (height == 0) return NLSB_LB_NONE;

    pthread_mutex_lock(&s->mu);
    for (size_t i = 0; i < LBC_N; i++) {
        if (s->lbc[i].b != NULL && s->lbc[i].h == height) {
            uint8_t *copy = malloc(s->lbc[i].n);
            if (copy != NULL) {
                memcpy(copy, s->lbc[i].b, s->lbc[i].n);
                *bytes = copy;
                *len = s->lbc[i].n;
                s->lbc[i].used = ++s->tick;
                rc = NLSB_LB_FOUND;
            }
            goto out;
        }
    }
    /* a miss: the chain thread looks it up. "Not there" is its answer alone;
     * after a restart the cache is empty and says nothing. */
    e = look_of(s, height);
    if (e != NULL && e->none) {
        if (now < e->next_ns) { rc = NLSB_LB_NONE; goto out; }
        memset(e, 0, sizeof(*e));
        e = NULL;
    }
    if (e == NULL) {
        e = look_of(s, 0);
        for (size_t i = 0; e == NULL && i < LOOK_N; i++)
            if (s->look[i].none) e = &s->look[i];
        if (e != NULL) {                       /* else: asked again later    */
            memset(e, 0, sizeof(*e));
            e->h = height;
        }
    }
out:
    pthread_mutex_unlock(&s->mu);
    return rc;
}

static uint64_t rs_pinned_gen(void *u)
{
    rsrc_t *s = u;
    uint64_t g;

    pthread_mutex_lock(&s->mu);
    g = s->pin_gen;
    pthread_mutex_unlock(&s->mu);
    return g;
}

static int rs_pinned_get(void *u, nlsh_pinned_t **out, size_t *n)
{
    rsrc_t *s = u;
    nlsh_pinned_t *copy = NULL;

    pthread_mutex_lock(&s->mu);
    if (s->n_pins > 0) {
        copy = malloc(s->n_pins * sizeof(*copy));
        if (copy == NULL) { pthread_mutex_unlock(&s->mu); return -1; }
        memcpy(copy, s->pins, s->n_pins * sizeof(*copy));
    }
    *out = copy;
    *n = s->n_pins;
    pthread_mutex_unlock(&s->mu);
    return 0;
}

/* "<id>@<ip>:<4004 port>" of a node of the table whose key is `pk` (4004 = the
 * 4001 port plus the default offset); left as it is when there is none. */
static void pin_addr(nlsh_pinned_t *p, const light_node_t *nd,
                     const uint8_t pk[NODUS_PK_BYTES])
{
    char id[CMT_P2P_ID_CAP];
    char line[CMT_P2P_ID_CAP + NODUS_LIGHT_HOST_MAX + 16];

    if (!ipv4_ok(nd->host) || cmt_p2p_pubkey_to_id(pk, id) != CMT_OK) return;
    snprintf(line, sizeof(line), "%s@%s:%u", id, nd->host,
             (unsigned)(nd->port + (NODUS_DEFAULT_WITNESS_PORT -
                                    NODUS_DEFAULT_TCP_PORT)));
    if (strlen(line) < sizeof(p->addr)) memcpy(p->addr, line, strlen(line) + 1);
}

static int hdr_fill(const cmt_light_block_buf_t *b, nlsc_header_t *out)
{
    const cmt_header_t *h;

    if (b == NULL || b->lb.signed_header == NULL ||
        b->lb.signed_header->header == NULL) return -1;
    h = b->lb.signed_header->header;
    if (h->app_hash_len != 64 || h->validators_hash_len != 64 ||
        h->next_validators_hash_len != 64 || h->height <= 0) return -1;
    memset(out, 0, sizeof(*out));
    out->height = (uint64_t)h->height;
    memcpy(out->app_hash, h->app_hash, 64);
    memcpy(out->validators_hash, h->validators_hash, 64);
    memcpy(out->next_validators_hash, h->next_validators_hash, 64);
    out->time_unix = h->time.seconds;
    return 0;
}

/* Chain thread: the verified validators of the newest trusted block, each with
 * the address of the node of the table that has its pin, and the nodes the
 * user's list names (the compiled one or --node) that are no validators now: a
 * full node outside the validator set has the blocks and checks a port as
 * well. The key of such a node is the one its 4001 session proved, and only
 * when it is the key the pin names; before its first session it is left out. */
/* @return 1 when the newest verified block says that the validators change with
 * the block after it: its own set, taken here, is then already the old one (a
 * proof at a boundary H verifies H + 1, and the new set holds from H + 2). */
static int rs_pinned_refresh(rsrc_t *s)
{
    cmt_light_client_error_t err;
    const cmt_validator_set_t *vs;
    nlsh_pinned_t *np;
    nlsc_header_t  hd;
    size_t         m = 0;
    int            changes = 0;

    memset(&err, 0, sizeof(err));
    if (cmt_light_client_trusted_light_block(s->core.c, 0, s->tmp, &err) !=
            CMT_OK || s->tmp->lb.validator_set == NULL) return 0;
    if (hdr_fill(s->tmp, &hd) == 0)
        changes = memcmp(hd.validators_hash, hd.next_validators_hash, 64) != 0;
    vs = s->tmp->lb.validator_set;
    np = calloc(vs->validators_len + s->core.n_pinned + 1u, sizeof(*np));
    if (np == NULL) return changes;
    for (size_t j = 0; j < vs->validators_len; j++) {
        const cmt_pb_public_key_t *k = &vs->validators[j].pub_key;
        uint8_t fp[64];

        if (!k->present || qgp_sha3_512(k->key, NODUS_PK_BYTES, fp) != 0)
            continue;
        memcpy(np[m].fp, fp, 64);
        memcpy(np[m].pk, k->key, NODUS_PK_BYTES);
        for (size_t i = 0; i < s->core.net.n; i++) {
            const light_node_t *nd = &s->core.net.nodes[i];

            if (memcmp(nd->pin.bytes, fp, 64) != 0 || !ipv4_ok(nd->host))
                continue;
            pin_addr(&np[m], nd, k->key);
            break;
        }
        m++;
    }
    for (size_t i = 0; i < s->core.n_pinned && i < s->core.net.n; i++) {
        const light_node_t *nd = &s->core.net.nodes[i];
        nodus_pubkey_t      pk;
        uint8_t             fp[64];
        size_t              j = 0;

        while (j < m && memcmp(np[j].fp, nd->pin.bytes, 64) != 0) j++;
        if (j < m || !s->core.net.inited[i] ||
            nodus_client_server_pubkey(&s->core.net.clients[i], &pk) != 0 ||
            qgp_sha3_512(pk.bytes, NODUS_PK_BYTES, fp) != 0 ||
            memcmp(fp, nd->pin.bytes, 64) != 0)
            continue;                /* a validator, or not known (yet)       */
        memcpy(np[m].fp, fp, 64);
        memcpy(np[m].pk, pk.bytes, NODUS_PK_BYTES);
        pin_addr(&np[m], nd, pk.bytes);
        m++;
    }
    pthread_mutex_lock(&s->mu);
    s->n_val = (int)vs->validators_len;
    if (m != s->n_pins ||
        (m > 0 && memcmp(np, s->pins, m * sizeof(*np)) != 0)) {
        free(s->pins);
        s->pins = np;
        s->n_pins = m;
        s->pin_gen++;
        np = NULL;
    }
    pthread_mutex_unlock(&s->mu);
    free(np);
    return changes;
}

static int64_t rs_mono(void *u)   { (void)u; return nodus_p2p_mono_ns(NULL); }
static uint64_t rs_wall(void *u)  { (void)u; return wall_ms_now(); }

static size_t rio_node_count(void *u)
{
    return atomic_load(&((rsrc_t *)u)->net_n);
}

static int rio_wait(void *u, int64_t ns, nlsc_wait_t why)
{
    rsrc_t  *s = u;
    int64_t  until = rs_mono(s) + ns;

    (void)why;
    while (rs_mono(s) < until) {
        if (atomic_load(light_stop_flag()) != 0 ||
            (s->cfg.stop != NULL && atomic_load(s->cfg.stop) != 0)) return 1;
        if (s->pump != NULL) s->pump(s->pump_user);
        qgp_platform_sleep_ms(NLCMD_CHAIN_SLICE_MS);
    }
    return 0;
}

static int rio_latest(void *u, nlsc_header_t *out)
{
    rsrc_t *s = u;
    cmt_light_client_error_t err;

    memset(&err, 0, sizeof(err));
    if (!s->core_up || cmt_light_client_trusted_light_block(s->core.c, 0, s->tmp,
                                                           &err) != CMT_OK)
        return -1;
    return hdr_fill(s->tmp, out);
}

nlsc_h_t nlcmd_header_result(int client_code, int provider_code, int too_high)
{
    if (client_code == CMT_LIGHT_CLIENT_ERR_ATTACK_LOCKED ||
        client_code == CMT_LIGHT_CLIENT_ERR_LIGHT_CLIENT_ATTACK)
        return NLSC_H_LOCKED;
    if (client_code == CMT_LIGHT_CLIENT_ERR_PROVIDER &&
        (provider_code == CMT_LIGHT_PROVIDER_ERR_HEIGHT_TOO_HIGH ||
         (provider_code == CMT_LIGHT_PROVIDER_ERR_NO_RESPONSE && too_high)))
        return NLSC_H_NOT_YET;
    return NLSC_H_FAIL;
}

static nlsc_h_t rio_header_at(void *u, uint64_t height, nlsc_header_t *out)
{
    rsrc_t *s = u;
    cmt_light_client_error_t err;
    cmt_time_t now;
    int rc;
    int64_t last = 0;

    memset(&err, 0, sizeof(err));
    if (!s->core_up) return NLSC_H_FAIL;
    if (cmt_now(&now) != 0) return NLSC_H_FAIL;
    for (size_t i = 0; i < s->core.net.n; i++)
        s->core.net.providers[i].too_high = 0;
    rc = cmt_light_client_verify_light_block_at_height(s->core.c,
                                                       (int64_t)height, now,
                                                       s->tmp, &err);
    if (rc == CMT_OK) {
        if (hdr_fill(s->tmp, out) != 0) return NLSC_H_FAIL;
        lbc_put(s, height, s->tmp);
        if (cmt_light_client_last_trusted_height(s->core.c, &last) == CMT_OK &&
            last > 0 && s->hub != NULL)
            nls_note_trusted(s->hub, (uint64_t)last);
        return NLSC_H_OK;
    }
    if (rc == CMT_REJECT) {
        int too_high = 0;

        for (size_t i = 0; i < s->core.net.n; i++)
            if (s->core.net.providers[i].too_high == (int64_t)height) too_high = 1;
        return nlcmd_header_result((int)err.code, (int)err.provider.code, too_high);
    }
    return NLSC_H_FAIL;
}

static int rio_validators_at(void *u, uint64_t height, nlsc_valset_t *out)
{
    rsrc_t *s = u;
    cmt_light_client_error_t err;
    const cmt_validator_set_t *vs;
    nlsc_header_t hdr;

    memset(&err, 0, sizeof(err));
    memset(out, 0, sizeof(*out));
    if (!s->core_up ||
        cmt_light_client_trusted_light_block(s->core.c, (int64_t)height,
                                             s->tmp, &err) != CMT_OK ||
        s->tmp->lb.validator_set == NULL || hdr_fill(s->tmp, &hdr) != 0)
        return -1;
    vs = s->tmp->lb.validator_set;
    out->fp = calloc(vs->validators_len ? vs->validators_len : 1, 64);
    if (out->fp == NULL) return -1;
    memcpy(out->hash, hdr.validators_hash, 64);
    for (size_t j = 0; j < vs->validators_len; j++) {
        const cmt_pb_public_key_t *k = &vs->validators[j].pub_key;

        if (!k->present || qgp_sha3_512(k->key, NODUS_PK_BYTES,
                                         out->fp[out->n]) != 0) continue;
        out->n++;
    }
    return 0;
}

static nlsc_reply_t map_rc(int rc, int serr, int not_found_bad)
{
    int e = serr != 0 ? serr : rc;

    if (rc == 0) return NLSC_R_OK;
    if (e == NODUS_ERR_RATE_LIMITED) return NLSC_R_RATE_LIMITED;
    /* the client returns the node's code without its text, so an older node's
     * "unknown DNAC method" cannot be told from a node's own protocol error:
     * both are PROTOCOL_ERROR, which the module counts as the node's content
     * fault (nodus_light_storage_chain.h NLSC_R_BAD) */
    if (e == NODUS_ERR_PROTOCOL_ERROR) return NLSC_R_BAD;
    if (e == NODUS_ERR_NOT_FOUND && not_found_bad) return NLSC_R_BAD;
    return NLSC_R_SILENT;
}

/* What io->release gets back: a proof (kind 1) holds the decoded proof, its
 * raw reply and the converted steps; a page of rows (kind 2) the raw reply. */
typedef struct {
    int                      kind;
    uint8_t                 *raw;
    dna_v2_proof_step_t     *steps;
    nodus_dnac_state_proof_t sp;
} proof_owner_t;

static nodus_client_t *rio_client(rsrc_t *s, size_t node)
{
    if (!s->core_up || node >= s->core.net.n ||
        !net_slot_ready(&s->core.net, node)) return NULL;
    return &s->core.net.clients[node];
}

static nlsc_reply_t rio_state_proof(void *u, size_t node,
                                    const uint8_t (*keys)[64], size_t n_keys,
                                    nlsc_proof_t *out)
{
    rsrc_t *s = u;
    nodus_client_t *cl = rio_client(s, node);
    const uint8_t *kp[NODUS_DNAC_STORAGE_ROWS_MAX_FPS];
    size_t         kl[NODUS_DNAC_STORAGE_ROWS_MAX_FPS];
    nodus_dnac_ruleset_info_t ri;
    proof_owner_t *ow;
    int            serr = 0, rc;

    memset(out, 0, sizeof(*out));
    if (cl == NULL || n_keys == 0 || n_keys > NODUS_DNAC_STORAGE_ROWS_MAX_FPS)
        return NLSC_R_SILENT;
    /* the proof carries no generation: it is the node's word from its
     * ruleset answer; the roots composed from it decide whether it is true */
    if (nodus_client_dnac_ruleset_info(cl, &ri) != 0) return NLSC_R_SILENT;
    for (size_t i = 0; i < n_keys; i++) { kp[i] = keys[i]; kl[i] = 64; }
    ow = calloc(1, sizeof(*ow));
    if (ow == NULL) return NLSC_R_SILENT;
    rc = nodus_client_dnac_state_proof(cl, 5, kp, kl, n_keys, &ow->sp,
                                       &ow->raw, &serr);
    if (rc != 0) { free(ow); return map_rc(rc, serr, 0); }
    ow->kind = 1;
    ow->steps = calloc(ow->sp.n_cp ? ow->sp.n_cp : 1, sizeof(*ow->steps));
    if (ow->steps == NULL) goto bad;
    for (size_t i = 0; i < ow->sp.n_cp; i++) {
        const nodus_dnac_state_proof_step_t *a = &ow->sp.cp[i];
        dna_v2_proof_step_t *b = &ow->steps[i];

        if (a->n_legs > DNA_V2_PROOF_LEGS_MAX || a->n_sib > DNA_V2_PROOF_SIB_MAX)
            goto bad;
        b->t = a->t;
        memcpy(b->tag, a->tag, sizeof(b->tag));
        for (uint32_t l = 0; l < a->n_legs; l++) memcpy(b->legs[l], a->legs[l], 64);
        b->n_legs = a->n_legs;
        b->i = a->i;
        memcpy(b->head, a->head, sizeof(b->head));
        memcpy(b->luh, a->luh, sizeof(b->luh));
        b->n = a->n;
        b->n_sib = a->n_sib;
        for (uint32_t l = 0; l < a->n_sib; l++) memcpy(b->sib[l], a->sib[l], 64);
    }
    out->h = ow->sp.height;
    out->generation = (int)ri.generation;
    memcpy(out->lr, ow->sp.lr, 64);
    out->steps = ow->steps;
    out->n_steps = ow->sp.n_cp;
    out->nodes = ow->sp.nodes;
    out->node_lens = ow->sp.node_lens;
    out->n_nodes = ow->sp.n_nodes;
    out->owner = ow;
    return NLSC_R_OK;
bad:
    nodus_dnac_state_proof_free(&ow->sp);
    free(ow->raw);
    free(ow->steps);
    free(ow);
    memset(out, 0, sizeof(*out));
    return NLSC_R_BAD;
}

static nlsc_reply_t rio_rows(void *u, size_t node, unsigned t,
                             const uint8_t *after, size_t after_len,
                             const uint8_t (*fps)[64], size_t n_fps,
                             nlsc_rows_t *out)
{
    rsrc_t *s = u;
    nodus_client_t *cl = rio_client(s, node);
    nodus_dnac_storage_rows_t rows;
    proof_owner_t *ow;
    uint8_t *raw = NULL;
    int      serr = 0, rc;

    memset(out, 0, sizeof(*out));
    if (cl == NULL) return NLSC_R_SILENT;
    rc = nodus_client_dnac_storage_rows(cl, t, after, after_len, fps, n_fps, 0,
                                        DNA_V2_SEGMENT_BLOCKS, &rows, &raw,
                                        &serr);
    if (rc != 0) return map_rc(rc, serr, 1);
    ow = calloc(1, sizeof(*ow));
    if (ow == NULL) { free(raw); return NLSC_R_SILENT; }
    ow->kind = 2;
    ow->raw = raw;
    out->height = rows.height;
    out->rows = rows.rows;
    out->len = rows.rows_len;
    out->more = rows.more;
    out->owner = ow;
    return NLSC_R_OK;
}

static nlsc_reply_t rio_light_block(void *u, size_t node, uint64_t height,
                                    uint8_t **bytes, size_t *len)
{
    rsrc_t *s = u;
    nodus_client_t *cl = rio_client(s, node);
    uint64_t hout = 0;
    int      serr = 0, rc;

    *bytes = NULL;
    *len = 0;
    if (cl == NULL) return NLSC_R_SILENT;
    rc = nodus_client_dnac_light_block(cl, height, &hout, bytes, len, &serr);
    if (rc != 0) { *bytes = NULL; *len = 0; return map_rc(rc, serr, 0); }
    return NLSC_R_OK;
}

static nlsc_reply_t rio_hash_list(void *u, size_t node, uint64_t k,
                                  uint8_t **bytes, size_t *len)
{
    rsrc_t *s = u;
    nodus_client_t *cl = rio_client(s, node);
    nodus_dnac_storage_rows_t rows;
    uint8_t *raw = NULL;
    int      serr = 0, rc;

    *bytes = NULL;
    *len = 0;
    if (cl == NULL) return NLSC_R_SILENT;
    rc = nodus_client_dnac_storage_rows(cl, NODUS_DNAC_STORAGE_ROWS_T_HASHES,
                                        NULL, 0, NULL, 0, k,
                                        DNA_V2_SEGMENT_BLOCKS, &rows, &raw,
                                        &serr);
    if (rc != 0) return map_rc(rc, serr, 1);
    *bytes = malloc(rows.rows_len ? rows.rows_len : 1);
    if (*bytes == NULL) { free(raw); return NLSC_R_SILENT; }
    memcpy(*bytes, rows.rows, rows.rows_len);
    *len = rows.rows_len;
    free(raw);
    return NLSC_R_OK;
}

static void rio_release(void *u, void *owner)
{
    proof_owner_t *ow = owner;

    (void)u;
    if (ow == NULL) return;
    if (ow->kind == 1) nodus_dnac_state_proof_free(&ow->sp);
    free(ow->raw);
    free(ow->steps);
    free(ow);
}

static void rs_close(void *u);

/* The start had to wait for the network: said once, as an event. `ctx` is the
 * runtime (rs_open's pump_user, which is the runtime in the real source). */
static void rs_no_network(void *ctx)
{
    nlcmd_run_t *r = ctx;

    r->no_network = 1;
    notify(r, NLCMD_P_NETWORK_LOST, 0, 0, NULL);
}

/* The hooks of the core (chain thread). */
static void rs_on_sessions(void *u)
{
    rsrc_t  *s = u;
    uint32_t live = 0;

    for (size_t i = 0; i < s->core.net.n; i++)
        if (s->core.net.inited[i] && s->core.net.started[i])
            live |= (uint32_t)1u << i;
    pthread_mutex_lock(&s->cut);
    s->live = live;
    pthread_mutex_unlock(&s->cut);
}

static void rs_on_close(void *u)
{
    rsrc_t *s = u;

    pthread_mutex_lock(&s->cut);     /* an interrupt() that runs ends first */
    s->live = 0;
    pthread_mutex_unlock(&s->cut);
}

static void rs_on_wait(void *u)
{
    rsrc_t *s = u;

    if (s->pump != NULL) s->pump(s->pump_user);
}

/* One start of the light client. LIGHT_CORE_*. */
static int rs_start(rsrc_t *s)
{
    int rc;

    memset(&s->core, 0, sizeof(s->core));
    s->core.a = &s->args;
    memcpy(s->core.chain_id, s->cfg.chain_id, 32);
    s->core.print_start = 0;
    s->core.refresh_first_ms = 0;
    s->core.refresh_every_ms = 600u * 1000u;   /* K25-11: every 10 minutes */
    s->core.lk = -1;
    s->core.lk_given = true;       /* the runtime holds the folder's lock */
    s->core.on_no_network = rs_no_network;
    s->core.on_no_network_ctx = s->pump_user;
    s->core.on_sessions = rs_on_sessions;
    s->core.on_close = rs_on_close;
    s->core.on_wait = rs_on_wait;
    s->core.hook_ctx = s;
    rc = light_core_open(&s->core, &s->id, 1);
    if (rc != LIGHT_CORE_OK) return rc;
    s->core_up = 1;
    /* the store goes on from the operator's block: a later start of the same
     * run must not go back to it (it may be past its 48 hours by then) */
    s->args.have_trust_height = false;
    s->args.trust_hash_hex = NULL;
    atomic_store(&s->net_n, s->core.net.n);
    rs_on_sessions(s);
    (void)rs_pinned_refresh(s);
    if (cmt_light_client_trusted_light_block(s->core.c, 0, s->tmp,
                                             &s->core.err) == CMT_OK) {
        nlsc_header_t h;
        if (hdr_fill(s->tmp, &h) == 0) {
            lbc_put(s, h.height, s->tmp);
            nls_note_trusted(s->hub, h.height);
        }
    }
    return LIGHT_CORE_OK;
}

/* rs_start, and for `run` again and again while no node answers. */
static int rs_start_wait(rsrc_t *s)
{
    int told = 0;

    for (;;) {
        int rc = rs_start(s);

        if (rc != LIGHT_CORE_NO_NETWORK || !s->keep_trying) return rc;
        if (!told) {
            rs_no_network(s->pump_user);
            told = 1;
        }
        if (rio_wait(s, NLCMD_NET_RETRY_NS, NLSC_WAIT_ROUND) != 0)
            return LIGHT_CORE_STOPPED;
    }
}

static int rs_open(void *u, nls_t *hub, void (*pump)(void *), void *pump_user)
{
    rsrc_t *s = u;

    s->hub = hub;
    s->pump = pump;
    s->pump_user = pump_user;
    s->tmp = cmt_light_block_buf_new();
    if (s->tmp == NULL) return LIGHT_CORE_FAIL;
    return rs_start_wait(s);
}

/* The light client stopped for a reason a restart of the program would mend:
 * `run` starts it again here (nobody sits at the computer); the others end.
 * Used by rs_update and rs_maintain, one path. */
static int rs_lost(rsrc_t *s, nlcmd_upd_t *out)
{
    int rc;

    if (!s->core.fatal || !s->keep_trying) {
        out->fatal = 1;
        return -1;
    }
    /* no other node is left, or no client could be built: what a restart
     * of the program would mend, done here (nobody sits at the computer) */
    QGP_LOG_WARN(LOG_TAG, "the light client is lost; it is started again "
                 "in %d s", (int)(NLCMD_REOPEN_NS / 1000000000LL));
    light_core_close(&s->core);
    s->core_up = 0;
    atomic_store(&s->net_n, 0);
    if (rio_wait(s, NLCMD_REOPEN_NS, NLSC_WAIT_ROUND) != 0) return 0;
    rc = rs_start_wait(s);
    if (rc == LIGHT_CORE_STOPPED) return 0;
    if (rc != LIGHT_CORE_OK) { out->fatal = 1; return -1; }
    out->advanced = 1;
    out->locked = s->core.locked;
    return 0;
}

/* The nodes of the table and what hangs on them after the core's own work: the
 * count, the sessions, the pins of the newest verified block, and whether any
 * session is ready. */
static void rs_nodes_changed(rsrc_t *s, nlcmd_upd_t *out)
{
    int any = 0;

    atomic_store(&s->net_n, s->core.net.n);
    rs_on_sessions(s);               /* the refresh may have added nodes */
    for (size_t i = 0; i < s->core.net.n; i++)
        if (net_slot_ready(&s->core.net, i)) { any = 1; break; }
    out->no_network = !any;
    /* a look for a header is what brings the pins of the set that has just
     * begun, and what lets a rebuild go on that waits for the end of a
     * "witness behind" (light_core_maintain: only an Update ends it) */
    out->look_wanted = rs_pinned_refresh(s) || s->core.rebuild_due;
}

static int rs_update(void *u, nlcmd_upd_t *out)
{
    rsrc_t *s = u;

    memset(out, 0, sizeof(*out));
    if (light_core_update(&s->core) != 0 || light_core_maintain(&s->core) != 0)
        return rs_lost(s, out);
    out->advanced = s->core.advanced;
    out->expired = s->core.expired;
    out->locked = s->core.locked;
    if (s->core.advanced) lbc_put(s, (uint64_t)s->core.out->lb.signed_header->
                                  header->height, s->core.out);
    rs_nodes_changed(s, out);
    return 0;
}

/* The upkeep of update without the look for a header: the nodes that never
 * connected (tried again once a minute) and the node list (every 10 minutes),
 * both in light_core_maintain; the count and sessions of the nodes, the pins of
 * the validators of the newest verified block, no_network from the ready
 * sessions, and whether the client has locked itself (an attack can also be
 * found by the fetch of a single block, which no loop pass looks at). When it
 * needs a look for a header it says so (look_wanted).
 * The loop calls it once per interval at least, so that a new validator is a pin
 * and a lost session is noticed within the interval and not only at a header
 * look, which an epoch with the validators' hint may leave for hours. */
static int rs_maintain(void *u, nlcmd_upd_t *out)
{
    rsrc_t *s = u;

    memset(out, 0, sizeof(*out));
    if (!s->core_up) return 0;
    if (light_core_maintain(&s->core) != 0) return rs_lost(s, out);
    rs_nodes_changed(s, out);
    out->locked = s->core.c != NULL && cmt_light_client_attack_locked(s->core.c);
    return 0;
}

static int rs_reroot(void *u)
{
    rsrc_t *s = u;
    int rc;

    if (s->own_root) {         /* K25-12: an own root is never replaced by the
                                * nodes' word; the operator gives a new one   */
        QGP_LOG_WARN(LOG_TAG, "the trusted block is older than 48 hours; it "
                     "was given with --trust-height: start again with a new "
                     "one");
        return LIGHT_CORE_FAIL;
    }
    rc = light_core_reroot(&s->core);
    if (rc == LIGHT_CORE_OK) (void)rs_pinned_refresh(s);
    return rc;
}

static void rs_sessions(void *u, int open)
{
    rsrc_t *s = u;

    for (size_t i = 0; i < s->core.net.n; i++) {
        if (!s->core.net.started[i]) continue;
        if (open) nodus_client_resume(&s->core.net.clients[i]);
        else      nodus_client_suspend(&s->core.net.clients[i]);
    }
}

/* host thread, once, after the stop flag was set */
static void rs_interrupt(void *u)
{
    rsrc_t *s = u;

    atomic_store(light_stop_flag(), 1);      /* first: see on_sessions      */
    pthread_mutex_lock(&s->cut);
    for (size_t i = 0; i < NODUS_LIGHT_MAX_NODES; i++)
        if (s->live & ((uint32_t)1u << i))
            nodus_client_suspend(&s->core.net.clients[i]);
    pthread_mutex_unlock(&s->cut);
}

/* chain thread: what the host thread did not find in the cache */
static int rs_serve_wishes(void *u, int serve)
{
    rsrc_t *s = u;
    int     waits = 0;

    for (unsigned done = 0; serve && s->core_up && done < LOOK_PER_PASS; done++) {
        cmt_light_client_error_t err;
        nlsc_header_t h;
        nlsc_h_t      got;
        int64_t       now = rs_mono(s);
        uint64_t      height = 0;
        look_t       *e;
        int           ready = 0;

        pthread_mutex_lock(&s->mu);
        for (size_t i = 0; i < LOOK_N && height == 0; i++)
            if (s->look[i].h != 0 && !s->look[i].none && s->look[i].next_ns <= now)
                height = s->look[i].h;
        pthread_mutex_unlock(&s->mu);
        if (height == 0) break;

        memset(&err, 0, sizeof(err));
        if (cmt_light_client_trusted_light_block(s->core.c, (int64_t)height,
                                                 s->tmp, &err) == CMT_OK) {
            lbc_put(s, height, s->tmp);
            got = NLSC_H_OK;
        } else {
            got = rio_header_at(s, height, &h);        /* verifies and caches */
        }
        for (size_t i = 0; i < s->core.net.n; i++)
            if (net_slot_ready(&s->core.net, i)) ready = 1;
        now = rs_mono(s);
        pthread_mutex_lock(&s->mu);
        e = look_of(s, height);
        if (e != NULL && got == NLSC_H_OK) {
            memset(e, 0, sizeof(*e));
        } else if (e != NULL) {
            /* an expired root is renewed by the loop, a locked client serves
             * nothing: neither says anything about this height */
            if (ready && got != NLSC_H_LOCKED && !s->core.expired) e->tries++;
            /* a height at or below the verified one exists: a node that says
             * "not yet" to it is behind, which is one more try */
            e->none = (got == NLSC_H_NOT_YET &&
                       height > nls_latest_trusted(s->hub)) ||
                      e->tries >= LOOK_TRIES;
            e->next_ns = now + (e->none ? LOOK_NONE_NS : LOOK_RETRY_NS);
        }
        pthread_mutex_unlock(&s->mu);
    }
    {
        const int64_t now = rs_mono(s);

        pthread_mutex_lock(&s->mu);
        for (size_t i = 0; i < LOOK_N; i++)
            if (s->look[i].h != 0 && !s->look[i].none &&
                s->look[i].next_ns <= now + NLSC_SESSION_LEAD_NS) waits = 1;
        pthread_mutex_unlock(&s->mu);
    }
    return waits;
}

static int rs_validator_count(void *u)
{
    rsrc_t *s = u;
    int n;

    pthread_mutex_lock(&s->mu);
    n = s->n_val;
    pthread_mutex_unlock(&s->mu);
    return n;
}

static void rs_close(void *u)
{
    rsrc_t *s = u;

    if (s == NULL) return;
    if (s->core_up) light_core_close(&s->core);
    s->core_up = 0;
    cmt_light_block_buf_free(s->tmp);
    for (size_t i = 0; i < LBC_N; i++) free(s->lbc[i].b);
    free(s->pins);
    pthread_mutex_destroy(&s->mu);
    pthread_mutex_destroy(&s->cut);
    nodus_identity_clear(&s->id);
    free(s);
}

static rsrc_t *rsrc_make(const nlcmd_cfg_t *cfg, nlcmd_src_t *src)
{
    rsrc_t *s = calloc(1, sizeof(*s));

    if (s == NULL) return NULL;
    s->cfg = *cfg;
    if (cfg->args != NULL) s->args = *cfg->args;
    s->own_root = s->args.have_trust_height;
    s->args.no_auto_root = s->own_root;    /* also when the client is started
                                            * again later in this run         */
    pthread_mutex_init(&s->mu, NULL);
    pthread_mutex_init(&s->cut, NULL);
    memset(src, 0, sizeof(*src));
    src->user = s;
    src->io.user = s;
    src->io.now_ns = rs_mono;
    src->io.wait_ns = rio_wait;
    src->io.node_count = rio_node_count;
    src->io.latest = rio_latest;
    src->io.header_at = rio_header_at;
    src->io.validators_at = rio_validators_at;
    src->io.state_proof = rio_state_proof;
    src->io.rows = rio_rows;
    src->io.light_block = rio_light_block;
    src->io.hash_list = rio_hash_list;
    src->io.release = rio_release;
    src->open = rs_open;
    src->update = rs_update;
    src->maintain = rs_maintain;
    src->reroot = rs_reroot;
    src->sessions = rs_sessions;
    src->interrupt = rs_interrupt;
    src->serve_wishes = rs_serve_wishes;
    src->validator_count = rs_validator_count;
    src->mono_ns = rs_mono;
    src->wall_ms = rs_wall;
    src->close = rs_close;
    src->embed.user = s;
    src->embed.mono_ns = rs_mono;
    src->embed.wall_ms = rs_wall;
    src->embed.pinned_gen = rs_pinned_gen;
    src->embed.pinned_get = rs_pinned_get;
    src->embed.light_block = rs_light_block;
    return s;
}

/* ── the actions that use the network ────────────────────────────────── */

static nlcmd_rc_t load_node_key(const nlcmd_cfg_t *cfg, nodus_identity_t *id)
{
    char      *idir = path_of(cfg->data_dir, NLCMD_IDENTITY_DIR);
    int        ks;
    nlcmd_rc_t rc = NLCMD_OK;

    if (idir == NULL) return NLCMD_E_DIR;
    ks = nodus_fs_exists(idir) ? nlcmd_key_folder_state(idir) : 0;
    if (ks == 0) rc = NLCMD_E_NOT_SET_UP;
    else if (ks == 2 || nodus_identity_load_readonly(idir, id) != 0)
        rc = NLCMD_E_KEY_INCOMPLETE;
    free(idir);
    return rc;
}

/* The real source, made and handed to the runtime. */
static nlcmd_run_t *start_real(const nlcmd_cfg_t *cfg, rmode_t mode,
                               nlcmd_rc_t *rc)
{
    nodus_identity_t id;
    nlcmd_src_t      src;
    rsrc_t          *s;
    nlcmd_run_t     *r;

    memset(&id, 0, sizeof(id));
    if (cfg == NULL || cfg->data_dir == NULL || cfg->args == NULL) {
        *rc = NLCMD_E_ARGS;
        return NULL;
    }
    *rc = load_node_key(cfg, &id);
    if (*rc != NLCMD_OK) { nodus_identity_clear(&id); return NULL; }
    s = rsrc_make(cfg, &src);
    if (s == NULL) { nodus_identity_clear(&id); *rc = NLCMD_E_START; return NULL; }
    s->id = id;
    s->keep_trying = mode == R_RUN;
    /* The stop flag of an action before this one is cleared HERE, before any
     * thread of this one exists: a stop that comes right after the start must
     * not be cleared again. */
    if (!stopped(cfg)) atomic_store(light_stop_flag(), 0);
    r = run_create(cfg, &src, &id, mode, rc);
    if (r == NULL) {
        rs_close(s);
        nodus_identity_clear(&id);
        return NULL;
    }
    if (run_threads(r) != 0) {
        *rc = NLCMD_E_START;
        run_destroy(r);
        rs_close(s);
        nodus_identity_clear(&id);
        return NULL;
    }
    nodus_identity_clear(&id);
    return r;
}

nlcmd_run_t *nlcmd_run_start(const nlcmd_cfg_t *cfg, nlcmd_rc_t *rc)
{
    return start_real(cfg, R_RUN, rc);
}

static int64_t mono_now(void) { return nodus_p2p_mono_ns(NULL); }

static void run_hsnap(nlcmd_run_t *r, hsnap_t *h)
{
    pthread_mutex_lock(&r->mu);
    *h = r->hs;
    pthread_mutex_unlock(&r->mu);
}

static void fill_check(const hsnap_t *h, nlcmd_check_t *out)
{
    memset(out, 0, sizeof(*out));
    out->answers = (unsigned)h->reach.checkers;
    out->n_reached = h->reach.code_n[0];
    out->n_no_conn = h->reach.code_n[1];
    out->n_other_id = h->reach.code_n[2];
    out->n_busy = h->reach.code_n[3];
    out->n_refused = h->reach.code_n[4];
    out->n_fault = h->reach.code_n[5];
    out->n_no_record = h->reach.code_n[6];
    out->too_soon = out->n_busy > 0;
    if (h->reach.have_addr)
        snprintf(out->address, sizeof(out->address), "%s:%u", h->reach.ip,
                 (unsigned)h->reach.port);
    out->verdict = h->reach.verdict == NLSH_V_REACHABLE ? NLCMD_REACHABLE
                 : h->reach.verdict == NLSH_V_CLOSED ? NLCMD_NOT_REACHABLE
                                                     : NLCMD_NOT_ENOUGH_ANSWERS;
}

/* Wait for the check of mode 0 to decide. @return the result code. */
static nlcmd_rc_t wait_verdict(nlcmd_run_t *r, const nlcmd_cfg_t *cfg,
                               unsigned max_s, nlcmd_check_t *out)
{
    int64_t  t0 = mono_now(), told_at = t0;
    int      told_minute = 0;
    hsnap_t  h;
    nlcmd_state_t cs;

    for (;;) {
        int64_t el = mono_now() - t0;

        run_hsnap(r, &h);
        if (h.valid && h.reach.verdict != NLSH_V_UNKNOWN) break;
        if (stop_req(r) || stopped(cfg)) {
            fill_check(&h, out);
            return NLCMD_STOPPED;
        }
        if (nlcmd_run_ended(r)) {
            fill_check(&h, out);
            return r->result == NLCMD_OK || r->result == NLCMD_STOPPED
                   ? NLCMD_NOT_ENOUGH_ANSWERS : r->result;
        }
        nlcmd_run_state(r, &cs);
        if (cs.locked || cs.update_required) {
            fill_check(&h, out);
            return cs.locked ? NLCMD_E_ATTACK_LOCK : NLCMD_E_UPDATE;
        }
        if (el >= (int64_t)max_s * 1000000000LL) {
            if (!cs.no_network) break;
            fill_check(&h, out);
            return NLCMD_E_NETWORK;
        }
        if (h.valid && h.reach.code_n[3] > 0 && !told_minute) {
            told_minute = 1;
            emit(cfg, NLCMD_P_WAIT_MINUTE, 0, 0, NULL);
        }
        if (mono_now() - told_at >= 10LL * 1000000000LL) {
            told_at = mono_now();
            emit(cfg, NLCMD_P_WAITING, (uint64_t)(el / 1000000000LL), 0, NULL);
        }
        qgp_platform_sleep_ms(200);
    }
    fill_check(&h, out);
    return out->verdict;
}

nlcmd_rc_t nlcmd_check(const nlcmd_cfg_t *cfg, nlcmd_check_t *out)
{
    nlcmd_run_t *r;
    nlcmd_rc_t   rc;
    nlcmd_check_t c;

    if (out == NULL) out = &c;
    memset(out, 0, sizeof(*out));
    r = start_real(cfg, R_CHECK, &rc);
    if (r == NULL) return rc;
    rc = wait_verdict(r, cfg, NLCMD_CHECK_MAX_S, out);
    nlcmd_run_stop(r);
    (void)nlcmd_run_wait(r);
    nlcmd_run_free(r);
    return rc;
}

/* ── consent ─────────────────────────────────────────────────────────── */

nlcmd_rc_t nlcmd_consent_judge(const nlcmd_consent_in_t *in)
{
    if (!in->code_ok) return NLCMD_E_CODE;
    if (in->code_witness) return NLCMD_E_CODE_WITNESS;
    if (!in->chain_equal) return NLCMD_E_CODE_CHAIN;
    if (in->tip == 0) return NLCMD_E_NETWORK;
    if (!dna_valbind_expiry_ok(in->tip + 1u, in->expiry))
        return in->expiry < in->tip + 1u ? NLCMD_E_EXPIRED : NLCMD_E_TOO_FAR;
    if (in->registered == 1) return NLCMD_E_ALREADY_REGISTERED;
    if (in->registered != 0) return NLCMD_E_REG_UNKNOWN;
    if (in->verdict == NLCMD_NOT_REACHABLE) return NLCMD_NOT_REACHABLE;
    if (in->verdict != NLCMD_REACHABLE) return NLCMD_NOT_ENOUGH_ANSWERS;
    return NLCMD_OK;
}

int nlcmd_registered_of(nls_state_t s)
{
    switch (s) {
    /* a node that left and is in neither set any more may register again
     * (the chain takes it from two epochs after its exit on) */
    case NLS_ST_NOT_REGISTERED: case NLS_ST_RELEASED_OUT:
                                  return 0;
    case NLS_ST_WAITING: case NLS_ST_ACTIVE: case NLS_ST_EXITING:
    case NLS_ST_RELEASED_PREV: case NLS_ST_SKIPPED:
                                  return 1;
    default:                      return 2;
    }
}

nlcmd_rc_t nlcmd_consent_prepare(const nlcmd_cfg_t *cfg, const char *code,
                                 nlcmd_consent_plan_t *plan)
{
    nodus_consent_req_t req;
    nlcmd_consent_in_t  in;
    nlcmd_check_t       chk;
    nlcmd_run_t        *r;
    nlcmd_rc_t          rc;
    nls_status_t        st;
    char                err[256];
    uint8_t             want_chain[32];
    int64_t             t0;
    uint32_t            block_ms = 0;       /* 0: the pace is not known yet   */

    if (plan == NULL || cfg == NULL || code == NULL) return NLCMD_E_ARGS;
    memset(plan, 0, sizeof(*plan));
    memset(&in, 0, sizeof(in));
    if (nodus_consent_req_parse(code, &req, err, sizeof(err)) != 0)
        return NLCMD_E_CODE;
    if (!req.storage) return NLCMD_E_CODE_WITNESS;
    if (light_hex_decode_exact(req.chain_hex, want_chain, 32) != 0)
        return NLCMD_E_CODE;
    if (memcmp(want_chain, cfg->chain_id, 32) != 0) return NLCMD_E_CODE_CHAIN;

    r = start_real(cfg, R_CONSENT, &rc);
    if (r == NULL) return rc;
    in.code_ok = 1;
    in.chain_equal = 1;
    in.expiry = req.expiry;
    rc = wait_verdict(r, cfg, NLCMD_CONSENT_MAX_S, &chk);
    if (rc != NLCMD_REACHABLE && rc != NLCMD_NOT_REACHABLE &&
        rc != NLCMD_NOT_ENOUGH_ANSWERS) goto stop;
    in.verdict = rc;
    emit(cfg, NLCMD_P_CHECKING_REG, 0, 0, NULL);
    /* the registration: proven by a refresh (not registered = proven absent) */
    t0 = mono_now();
    for (;;) {
        nls_status_get(nlcmd_run_hub(r), &st);
        in.registered = nlcmd_registered_of(st.state);
        if (in.registered != 2) break;
        if (stop_req(r) || stopped(cfg)) { rc = NLCMD_STOPPED; goto stop; }
        if (st.state == NLS_ST_LOCKED) { rc = NLCMD_E_ATTACK_LOCK; goto stop; }
        if (st.state == NLS_ST_UPDATE_REQUIRED) { rc = NLCMD_E_UPDATE; goto stop; }
        if (nlcmd_run_ended(r)) break;
        if (mono_now() - t0 >= 90LL * 1000000000LL) break;
        qgp_platform_sleep_ms(200);
    }
    {
        nlcmd_state_t cs;
        nlcmd_run_state(r, &cs);
        /* with one proof per epoch the last verified block can be an epoch
         * old; the newest block the validators announced (never more than two
         * epochs above the verified one) is what the chain is at. It is a
         * hint, and it decides the expiry verdict here; the signing checks
         * against the larger of this tip and the newest block the light store
         * has verified (below), so the verified store can only make the
         * verdict stricter, never looser */
        in.tip = cs.newest_block > cs.last_block ? cs.newest_block
                                                 : cs.last_block;
        block_ms = cs.block_ms;
    }
    rc = nlcmd_consent_judge(&in);
    if (rc == NLCMD_OK) {
        nodus_identity_t id;

        memset(&id, 0, sizeof(id));
        memcpy(plan->chain32, cfg->chain_id, 32);
        (void)light_hex_decode_exact(req.owner_hex, plan->owner_fp, 64);
        snprintf(plan->owner_hex, sizeof(plan->owner_hex), "%s", req.owner_hex);
        plan->expiry = req.expiry;
        plan->tip = in.tip;
        plan->valid_hours = nlcmd_valid_hours(req.expiry - in.tip, block_ms);
        snprintf(plan->address, sizeof(plan->address), "%s", chk.address);
        /* the key that was checked is the one the runtime holds */
        rc = load_node_key(cfg, &id);
        if (rc == NLCMD_OK && memcmp(id.node_id.bytes, r->id.node_id.bytes,
                                     64) != 0) rc = NLCMD_E_KEY_CHANGED;
        if (rc == NLCMD_OK) hex_of(id.node_id.bytes, 64, plan->node_fp_hex);
        nodus_identity_clear(&id);
        plan->prepared_unix = wall_unix();
    }
stop:
    nlcmd_run_stop(r);
    (void)nlcmd_run_wait(r);
    nlcmd_run_free(r);
    return rc;
}

nlcmd_rc_t nlcmd_consent_sign(const nlcmd_cfg_t *cfg,
                              const nlcmd_consent_plan_t *plan, char **text,
                              size_t *len)
{
    nodus_identity_t     id;
    nodus_v2_consent_t   c;
    nlcmd_rc_t           rc;
    intptr_t             lk;
    cmt_light_store_db_t *db = NULL;
    char                *lp;
    int64_t              last = 0, age;

    if (cfg == NULL || cfg->data_dir == NULL || plan == NULL || text == NULL ||
        len == NULL) return NLCMD_E_ARGS;
    *text = NULL;
    *len = 0;
    age = wall_unix() - plan->prepared_unix;
    /* checked again: the plan's age, the chain, the key folder, the newest
     * verified block against the expiry */
    if (age < 0 || age > (int64_t)NLCMD_PLAN_MAX_S) return NLCMD_E_PLAN_OLD;
    if (memcmp(plan->chain32, cfg->chain_id, 32) != 0) return NLCMD_E_CODE_CHAIN;
    lk = qgp_platform_acquire_identity_lock(cfg->data_dir);
    if (lk < 0) return NLCMD_E_IN_USE;
    memset(&id, 0, sizeof(id));
    if (marker_check(cfg->data_dir, cfg->chain_id) < 0) {
        rc = NLCMD_E_OTHER_CHAIN;
        goto out;
    }
    rc = load_node_key(cfg, &id);
    if (rc != NLCMD_OK) goto out;
    {   /* the folder was not locked while the user was asked: the key must be
         * the one that was checked and shown */
        char fp[129];

        hex_of(id.node_id.bytes, 64, fp);
        if (strcmp(fp, plan->node_fp_hex) != 0) {
            rc = NLCMD_E_KEY_CHANGED;
            goto out;
        }
    }
    last = (int64_t)plan->tip;
    lp = path_of(cfg->data_dir, "light.db");
    if (lp != NULL && nodus_fs_exists(lp) &&
        cmt_light_store_db_open(lp, cfg->chain_id, 32, CMT_BLOCK_PROTOCOL,
                                &db) == CMT_OK) {
        int64_t newest = 0;
        if (cmt_light_store_db_last_light_block_height(db, &newest) == CMT_OK &&
            newest > last) last = newest;
        cmt_light_store_db_close(db);
    }
    free(lp);
    if (!dna_valbind_expiry_ok((uint64_t)last + 1u, plan->expiry)) {
        rc = plan->expiry < (uint64_t)last + 1u ? NLCMD_E_EXPIRED
                                                 : NLCMD_E_TOO_FAR;
        goto out;
    }
    memset(&c, 0, sizeof(c));
    c.op = DNA_VALBIND_OP_STORAGE_REGISTER;     /* the subject stays zero */
    memcpy(c.chain32, plan->chain32, 32);
    memcpy(c.owner_fp, plan->owner_fp, 64);
    memcpy(c.consensus_pk, id.pk.bytes, DNA_VALBIND_PUBKEY_LEN);
    c.expiry = plan->expiry;
    rc = nodus_storage_consent_sign(&c, id.sk.bytes, text, len) == NODUS_SC_OK
         ? NLCMD_OK : NLCMD_E_SIGN;
out:
    nodus_identity_clear(&id);
    qgp_platform_release_identity_lock(lk);
    return rc;
}

/* ── 3. the text front end ───────────────────────────────────────────── */

/* THE LOG. In the nodus build the log (QGP_LOG_*, nodus_log_shim.c) writes
 * every line of INFO and above to STDERR, and the shared code of the light
 * client and the host logs a lot. A user must see a line only when something
 * changes, so the front end sends the log to <data>/storage.log: stderr is
 * pointed at that file and the front end speaks to the user through g_msg, a
 * copy of the original stderr. From here to the end of the file `stderr`
 * therefore means g_msg (redefined below on purpose: the messages of this
 * section are the user's, never the log's). */
static FILE *g_msg;
#define NLCMD_LOG_FILE      "storage.log"
/** CHOSEN: the log file is moved aside (replacing the one before) when it is
 *  larger than this, at the start and once a minute while `run` runs. What
 *  bounds the two files: this size plus what is written in one minute, for
 *  storage.log, and the same for storage.log.old, which is the storage.log of
 *  the move before. While the move keeps failing (for example storage.log.old
 *  is a folder that is not empty) nothing bounds storage.log: it goes on
 *  growing at its end until the move works. */
#define NLCMD_LOG_MAX_BYTES (5u * 1024u * 1024u)
#define NLCMD_LOG_LOOK_NS   (60LL * 1000000000LL)
#ifdef _WIN32
#define NLCMD_LOG_NOWHERE   "NUL"
#else
#define NLCMD_LOG_NOWHERE   "/dev/null"
#endif

/* `p` moved aside to `p`.old when it is too large. `let_go` (may be NULL) is
 * called just before the rename, so that the caller's stream is not open on
 * `p` (Windows renames no file that is open). It does not point the stream
 * back: the caller opens `p` by its name afterwards (tx_log_look), whether the
 * file was moved or not.
 * @return 1 moved. */
static int tx_log_aside(const char *p, int (*let_go)(void))
{
    uint64_t sz = 0;
    char    *old;
    int      fd = nodus_fs_open_read(p), moved = 0;

    if (fd < 0) return 0;
    if (nodus_fs_size(fd, &sz) != 0) sz = 0;
    nodus_fs_close(fd);
    if (sz <= NLCMD_LOG_MAX_BYTES) return 0;
    old = malloc(strlen(p) + 5);
    if (old == NULL) return 0;
    memcpy(old, p, strlen(p));
    memcpy(old + strlen(p), ".old", 5);
    if (let_go == NULL || let_go() == 0)
        moved = nodus_fs_rename(p, old) == 0;
    free(old);
    return moved;
}

/* stderr pointed at the log file `p`, every line written at once. freopen gives
 * the stream a buffer of its own when it is a file, and the lines would wait in
 * it until it is full or the next look: a program that ends hard would lose its
 * last lines, which are the ones that tell why. */
static int tx_log_to(const char *p)
{
    if (freopen(p, "a", stderr) == NULL) return -1;
    (void)setvbuf(stderr, NULL, _IONBF, 0);
    return 0;
}

/* stderr away from the log file: Windows renames no file that is open */
static int tx_log_let_go(void)
{
    return freopen(NLCMD_LOG_NOWHERE, "a", stderr) != NULL ? 0 : -1;
}

/* While `run` runs, once a minute: the log file that is too large is moved
 * aside, then stderr is opened on the file that has the name storage.log AT
 * THIS MOMENT, always. So `run` comes back to the file by its name whatever
 * happened before: moved by this process, moved by another one (a `status`
 * started meanwhile), the rename failed (the lines go on at its end), the file
 * is missing (it is created) or an earlier reopen failed. Only when this
 * reopen itself fails does stderr stay on the null device, until the next look
 * tries again. The lines the other threads write between the two reopens (each
 * one locks the stream) are lost, nothing else. */
static void tx_log_look(const char *data_dir)
{
    char *p = path_of(data_dir, NLCMD_LOG_FILE);

    if (p == NULL || g_msg == NULL || g_msg == stderr) { free(p); return; }
    (void)tx_log_aside(p, tx_log_let_go);
    if (tx_log_to(p) != 0)
        (void)freopen(NLCMD_LOG_NOWHERE, "a", stderr);
    free(p);
}

void nlcmd_test_log_look(const char *data_dir, FILE *msg)
{
    FILE *before = g_msg;

    g_msg = msg;
    tx_log_look(data_dir);
    g_msg = before;
}

static void tx_log_redirect(const char *data_dir)
{
    char    *p;
    int      copy;
    FILE    *f;

    g_msg = stderr;
    if (nodus_fs_is_dir(data_dir) != 1) return;
    p = path_of(data_dir, NLCMD_LOG_FILE);
    if (p == NULL) return;
    (void)tx_log_aside(p, NULL);
    fflush(stderr);
    copy = dup(fileno(stderr));
    f = copy >= 0 ? fdopen(copy, "w") : NULL;
    if (f != NULL && tx_log_to(p) == 0) {
        setvbuf(f, NULL, _IONBF, 0);
        g_msg = f;                    /* the user's stderr, as it was */
    } else if (f != NULL) {
        fclose(f);
    }
    free(p);
}

/* The window (a program without a console): its stderr is no usable stream, so
 * tx_log_redirect, which copies it first, would do nothing. Here the log file is
 * opened on stderr by its name (a too large one is moved aside first), and the
 * "user's copy" of stderr that tx_log_look needs is the null device: the window
 * has no text to print. The same file, the same move-aside rule and the same
 * look as the text front end use. */
void nlcmd_log_open(const char *data_dir)
{
    char *p;
    FILE *nowhere;

    if (data_dir == NULL || nodus_fs_is_dir(data_dir) != 1) return;
    p = path_of(data_dir, NLCMD_LOG_FILE);
    if (p == NULL) return;
    (void)tx_log_aside(p, NULL);
    if (tx_log_to(p) != 0)
        (void)freopen(NLCMD_LOG_NOWHERE, "a", stderr);
    nowhere = fopen(NLCMD_LOG_NOWHERE, "w");
    if (nowhere != NULL) g_msg = nowhere;
    free(p);
}

void nlcmd_log_look(const char *data_dir)
{
    tx_log_look(data_dir);
}

static void tx_msg_init(void)
{
    if (g_msg == NULL) g_msg = stderr;
}

#undef stderr
#define stderr (g_msg)

typedef struct {
    FILE *out;
} tx_t;

static void tx_event(void *user, const nlcmd_event_t *ev)
{
    FILE *f = ((tx_t *)user)->out;

    switch (ev->what) {
    case NLCMD_P_STARTING:
        fprintf(f, "Connecting to the Nodus network...\n"); break;
    case NLCMD_P_WAITING:
        fprintf(f, "Still waiting for answers (%llu seconds so far)...\n",
                (unsigned long long)ev->a); break;
    case NLCMD_P_WAIT_MINUTE:
        fprintf(f, "The helper computers answer a new visitor only once a "
                "minute. Waiting up to a minute for the next answers...\n");
        break;
    case NLCMD_P_CHECKING_REG:
        fprintf(f, "Looking whether this computer is already registered...\n");
        break;
    case NLCMD_P_ADDRESS:
        fprintf(f, "Your public address, as the others see it: %s\n", ev->text);
        break;
    case NLCMD_P_PORT:
        fprintf(f, ev->a == 1 ? "Port 4004 is open: others can reach you.\n"
                              : "Port 4004 is closed: others cannot reach "
                                "you.\n");
        break;
    case NLCMD_P_STATE:
        fprintf(f, "%s\n", ev->text); break;
    case NLCMD_P_FILE:
        fprintf(f, "Files held: %llu of %llu.\n", (unsigned long long)ev->a,
                (unsigned long long)ev->b); break;
    case NLCMD_P_PERIODS:
        fprintf(f, "Recent periods held: %llu of %llu.\n",
                (unsigned long long)ev->a, (unsigned long long)ev->b); break;
    case NLCMD_P_NETWORK_LOST:
        fprintf(f, "No connection to the Nodus network. I keep trying and "
                "will tell you when it is back.\n"); break;
    case NLCMD_P_NETWORK_BACK:
        fprintf(f, "Connected to the Nodus network again.\n"); break;
    case NLCMD_P_TRUST_RENEWED:
        fprintf(f, "The computer was off for a long time: a new starting point "
                "was taken from the network.\n"); break;
    }
    fflush(f);
}

static void tx_result(FILE *f, nlcmd_rc_t rc)
{
    const nlcmd_text_t *t = nlcmd_text(rc);

    fprintf(f, "%s\n  %s\n  What to do: %s\n", t->happened, t->meaning, t->next);
}

static void tx_usage(void)
{
    fprintf(stderr,
        "Usage:\n"
        "  nodus-light storage init    --data <folder>\n"
        "  nodus-light storage check   --data <folder>\n"
        "  nodus-light storage consent --data <folder> <code> [--yes] "
        "[--out <file>]\n"
        "  nodus-light storage run     --data <folder>\n"
        "  nodus-light storage status  --data <folder>\n"
        "\n"
        "  init     make the folder and this computer's storage key\n"
        "  check    find out whether other computers can reach port 4004\n"
        "  consent  sign the registration text for the code Nodus Connect "
        "shows\n"
        "  run      keep and serve files (Ctrl-C stops it)\n"
        "  status   show how the running node is doing\n"
        "Every command also takes --chain-id <64 hex> and, except init and "
        "status, --node host:port:pinfp (repeat).\n"
        "For an operator who wants a starting block of their own instead of "
        "the one the nodes agree on: --trust-height <n> --trust-hash <128 "
        "hex> (check, consent, run).\n"
        "For a local test cluster only: --local-test, --listen <port>, "
        "--bind <ip>, --dial-source <ip>, --update-every <seconds>, "
        "--strict-addresses.\n");
}

static int tx_ask_yes(void)
{
    char line[64];

    fprintf(stderr, "Sign this consent? [y/N] ");
    fflush(stderr);
    if (fgets(line, sizeof(line), stdin) == NULL) return 0;
    return nodus_consent_req_answer_yes(line);
}

static int tx_show_check(const nlcmd_check_t *c)
{
    if (c->address[0])
        printf("Your public address, as the others saw it: %s\n", c->address);
    if (c->verdict == NLCMD_NOT_REACHABLE) {
        if (c->n_other_id > 0)
            printf("Something else answers on that port: your router sends "
                   "port 4004 to another computer. In the router, make the "
                   "forward point to THIS computer.\n");
        else
            printf("Nobody could connect to port 4004. In your router, "
                   "forward TCP port 4004 to this computer, and allow this "
                   "program in " NLCMD_FIREWALL ".\n");
        printf("If your internet provider shares one public address among "
               "many customers (common on mobile internet), the port cannot "
               "be forwarded: ask the provider for an own public address.\n");
    }
    return 0;
}

static int tx_cfg_make(int argc, char **argv, nlcmd_cfg_t *cfg,
                       light_args_t **args_out, const char **code,
                       const char **out_file, int *yes, int need_nodes)
{
    char       **av = calloc((size_t)argc + 1, sizeof(char *));
    int          n = 0;
    light_args_t *a = calloc(1, sizeof(*a));

    *code = NULL;
    *out_file = NULL;
    *yes = 0;
    if (av == NULL || a == NULL) { free(av); free(a); return -1; }
    memset(cfg, 0, sizeof(*cfg));
    for (int i = 3; i < argc; i++) {
        const char *o = argv[i];
        const char *v = i + 1 < argc ? argv[i + 1] : NULL;

        if (!strcmp(o, "--yes")) *yes = 1;
        else if (!strcmp(o, "--local-test")) cfg->local_test = 1;
        else if (!strcmp(o, "--strict-addresses")) cfg->local_strict = 1;
        else if (!strcmp(o, "--out") && v) { *out_file = v; i++; }
        else if (!strcmp(o, "--listen") && v) {
            cfg->listen_port = (uint16_t)strtoul(v, NULL, 10); i++;
        } else if (!strcmp(o, "--bind") && v) { cfg->bind_ip = v; i++; }
        else if (!strcmp(o, "--dial-source") && v) { cfg->dial_source = v; i++; }
        else if (!strcmp(o, "--update-every") && v) {
            cfg->update_every_s = (unsigned)strtoul(v, NULL, 10); i++;
        } else if (o[0] != '-' && *code == NULL) *code = o;
        else {
            av[n++] = (char *)o;
            if ((!strcmp(o, "--data") || !strcmp(o, "--chain-id") ||
                 !strcmp(o, "--node") || !strcmp(o, "--trust-height") ||
                 !strcmp(o, "--trust-hash")) && v) av[n++] = (char *)v, i++;
        }
    }
    if (!cfg->local_test && (cfg->listen_port || cfg->bind_ip ||
                             cfg->dial_source || cfg->update_every_s ||
                             cfg->local_strict)) {
        fprintf(stderr, "--listen, --bind, --dial-source, --update-every and "
                "--strict-addresses are for a local test cluster and need "
                "--local-test.\n");
        free(av); free(a);
        return -1;
    }
    if (light_parse_args(n, av, 0, need_nodes != 0, need_nodes != 0, false,
                         a) != 0) {
        free(av); free(a);
        return -1;
    }
    free(av);
    cfg->data_dir = a->data_dir;
    cfg->args = a;
    if (light_hex_decode_exact(a->chain_id_hex, cfg->chain_id, 32) != 0) {
        fprintf(stderr, "--chain-id: 64 hex characters (32 bytes) required\n");
        free(a);
        return -1;
    }
    {
        uint8_t th[64];

        if (a->trust_hash_hex != NULL &&
            light_hex_decode_exact(a->trust_hash_hex, th, sizeof(th)) != 0) {
            fprintf(stderr, "--trust-hash: 128 hex characters (64 bytes) "
                    "required\n");
            free(a);
            return -1;
        }
    }
    *args_out = a;
    return 0;
}

int nlcmd_text_main(int argc, char **argv, _Atomic int *stop)
{
    nlcmd_cfg_t   cfg;
    light_args_t *args = NULL;
    const char   *code = NULL, *out_file = NULL, *sub;
    int           yes = 0, rc_exit = 2;
    nlcmd_rc_t    rc;
    tx_t          tx;

    tx_msg_init();
    if (argc < 3) { tx_usage(); return 2; }
    sub = argv[2];
    if (!strcmp(sub, "help") || !strcmp(sub, "-h") || !strcmp(sub, "--help")) {
        tx_usage();
        return 0;
    }
    if (strcmp(sub, "init") && strcmp(sub, "check") && strcmp(sub, "consent") &&
        strcmp(sub, "run") && strcmp(sub, "status")) {
        tx_usage();
        return 2;
    }
    if (tx_cfg_make(argc, argv, &cfg, &args, &code, &out_file, &yes,
                    strcmp(sub, "init") && strcmp(sub, "status")) != 0) {
        tx_usage();
        return 2;
    }
    if (code != NULL && strcmp(sub, "consent") != 0) {
        fprintf(stderr, "Not understood: %s\n", code);
        free(args);
        return 2;
    }
    cfg.stop = stop;
    /* the folder first: the log of `init` belongs into it as well */
    if (!strcmp(sub, "init") && nodus_fs_is_dir(cfg.data_dir) != 1)
        (void)nodus_fs_mkdir_p(cfg.data_dir);
    tx_log_redirect(cfg.data_dir);
    tx.out = !strcmp(sub, "consent") ? stderr : stdout;
    cfg.on_event = tx_event;
    cfg.event_user = &tx;

    if (!strcmp(sub, "init")) {
        nlcmd_init_t in;

        rc = nlcmd_init(&cfg, &in);
        if (rc == NLCMD_OK || rc == NLCMD_ALREADY_SET_UP) {
            printf("%s\n", rc == NLCMD_OK ? "This computer is set up as a "
                   "storage node." : nlcmd_text(rc)->happened);
            printf("Its key fingerprint: %s\n", in.fingerprint);
            printf("IMPORTANT: back up the folder `identity` (%s) now. "
                   "Without it the node you register cannot be run again. "
                   "Your bond is not in it: the bond belongs to your wallet.\n",
                   in.identity_dir);
        } else {
            tx_result(stderr, rc);
        }
    } else if (!strcmp(sub, "check")) {
        nlcmd_check_t c;

        rc = nlcmd_check(&cfg, &c);
        tx_result(rc == NLCMD_REACHABLE ? stdout : stderr, rc);
        tx_show_check(&c);
    } else if (!strcmp(sub, "consent")) {
        nlcmd_consent_plan_t plan;

        if (code == NULL) { tx_usage(); free(args); return 2; }
        rc = nlcmd_consent_prepare(&cfg, code, &plan);
        if (rc == NLCMD_OK) {
            char net_hex[65], hours[64];

            hex_of(plan.chain32, 32, net_hex);
            /* the time comes from the chain's measured pace; without it the
             * block is named alone */
            if (plan.valid_hours < 0) hours[0] = '\0';
            else if (plan.valid_hours == 0)
                snprintf(hours, sizeof(hours), " (less than an hour from now)");
            else
                snprintf(hours, sizeof(hours), " (about %lld hours from now)",
                         (long long)plan.valid_hours);
            fprintf(stderr,
                "Registration of this computer as a storage node\n"
                "  owner:               %s\n"
                "  network:             %s\n"
                "  this computer's key: %s\n"
                "  valid until:         block %llu%s\n"
                "Sign only if you asked Nodus Connect for this code yourself: "
                "the owner above will own this storage node.\n",
                plan.owner_hex, net_hex, plan.node_fp_hex,
                (unsigned long long)plan.expiry, hours);
            if (!yes && !tx_ask_yes()) {
                fprintf(stderr, "Nothing was signed.\n");
                free(args);
                return 5;
            } else {
                char *text = NULL;
                size_t tl = 0;

                rc = nlcmd_consent_sign(&cfg, &plan, &text, &tl);
                if (rc == NLCMD_OK) {
                    if (out_file != NULL) {
                        if (write_replace(out_file, text, tl) != 0)
                            rc = NLCMD_E_WRITE_OUT;
                        else fprintf(stderr, "The consent text was written to "
                                     "%s. Paste it into Nodus Connect.\n",
                                     out_file);
                    } else if (fwrite(text, 1, tl, stdout) != tl) {
                        rc = NLCMD_E_WRITE_OUT;
                    } else {
                        fflush(stdout);
                        fprintf(stderr, "\nThe consent text is above. Paste "
                                "it into Nodus Connect.\n");
                    }
                }
                free(text);
            }
        }
        if (rc != NLCMD_OK && rc != NLCMD_STOPPED) tx_result(stderr, rc);
    } else if (!strcmp(sub, "run")) {
        nlcmd_run_t *run = nlcmd_run_start(&cfg, &rc);

        if (run == NULL) {
            tx_result(stderr, rc);
        } else {
            int64_t look = mono_now() + NLCMD_LOG_LOOK_NS;

            while (!(stop != NULL && atomic_load(stop)) && !nlcmd_run_ended(run)) {
                qgp_platform_sleep_ms(100);
                if (mono_now() < look) continue;
                look = mono_now() + NLCMD_LOG_LOOK_NS;
                tx_log_look(cfg.data_dir);
            }
            nlcmd_run_stop(run);
            rc = nlcmd_run_wait(run);
            nlcmd_run_free(run);
            printf("Stopped.\n");
            if (rc == NLCMD_STOPPED) rc = NLCMD_OK;
            else tx_result(stderr, rc);
        }
    } else {
        nlcmd_state_t s;
        char          sentence[NLCMD_SENTENCE_MAX];

        rc = nlcmd_status_read(&cfg, &s);
        if (rc == NLCMD_E_NO_STATUS) {
            tx_result(stderr, rc);
        } else {
            nlcmd_state_sentence(&s, sentence, sizeof(sentence));
            if (rc == NLCMD_E_NOT_RUNNING) tx_result(stderr, rc);
            printf("%s\n", sentence);
            printf("Port 4004: %s\n", s.port == 1 ? "open"
                   : s.port == 2 ? "closed" : "not known yet");
            if (s.address[0]) printf("Public address: %s\n", s.address);
            printf("Files held: %u of %u assigned\n", (unsigned)s.files_held,
                   (unsigned)s.files_assigned);
            if (s.downloading)
                printf("Downloading: file %llu\n",
                       (unsigned long long)s.downloading);
            if (s.periods_of)
                printf("Recent periods held: %u of %u\n",
                       (unsigned)s.periods_held, (unsigned)s.periods_of);
            if (s.newest_block > s.last_block)
                printf("Last block: %llu, %lld seconds ago\n",
                       (unsigned long long)s.newest_block,
                       (long long)(wall_unix() - s.newest_block_unix));
            else if (s.last_block)
                printf("Last verified block: %llu, %lld seconds ago\n",
                       (unsigned long long)s.last_block,
                       (long long)(wall_unix() - s.last_block_unix));
            printf("Written %lld seconds ago\n", (long long)s.age_s);
        }
    }
    rc_exit = nlcmd_command_exit_code(sub, rc);
    free(args);
    return rc_exit;
}
