/**
 * Nodus — the start-up check on a lost chain database, and its marker.
 * Contracts: nodus_partial_wipe.h.
 *
 * @file nodus_partial_wipe.c
 */

#include "server/nodus_partial_wipe.h"
#include "witness/nodus_witness_host.h"   /* NODUS_PARTIAL_WIPE_GENESIS_MARKER */

#include <dirent.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#include "crypto/utils/qgp_safe_string.h"   /* Phase 03: unsafe-string poison guard */

#define LOG_TAG "NODUS_SRV"

/* witness_<32 lowercase hex digits>.db: the only names under which the witness
 * finds a chain database (nodus_witness.c witness_chain_id_from_name). Any other
 * file, a copy named witness_backup.db for one, is no chain database to it. */
static bool is_chain_db(const char *name) {
    return strncmp(name, "witness_", 8) == 0 &&
           strspn(name + 8, "0123456789abcdef") == 32 &&
           strcmp(name + 40, ".db") == 0;
}

/* 1: a chain database is there, 0: none, -1: the directory could not be read
 * (errno). The -wal / -shm files beside it do not count, they vanish on a clean
 * shutdown. */
static int chain_db_present(const char *data_path) {
    DIR *dir = opendir(data_path);
    struct dirent *e;
    int found = 0;

    if (!dir)
        return -1;
    errno = 0;
    while (!found && (e = readdir(dir)) != NULL)
        found = is_chain_db(e->d_name);
    int err = found ? 0 : errno;
    closedir(dir);
    errno = err;
    return err ? -1 : found;
}

int nodus_server_check_partial_wipe(const char *data_path) {
    char sentinel[640], marker[640];
    struct stat st;

    if (!data_path)
        return -1;

    /* If the orphan-bootstrap sentinel is present, the previous bootstrap's
     * genesis download crashed mid-write. The witness then archives any partial
     * database, clears the sentinel and starts again
     * (nodus_witness_check_orphan_bootstrap_sentinel); refusing here would keep
     * it from doing so. */
    int ns = snprintf(sentinel, sizeof(sentinel), "%s/.bootstrap_in_progress",
                      data_path);
    if (ns > 0 && (size_t)ns < sizeof(sentinel) && stat(sentinel, &st) == 0)
        return 0;

    int nm = snprintf(marker, sizeof(marker), "%s/%s", data_path,
                      NODUS_PARTIAL_WIPE_GENESIS_MARKER);
    if (nm < 0 || (size_t)nm >= sizeof(marker)) {
        fprintf(stderr, "%s: REFUSING START: the data path %s is too long to "
                "look for %s in it. The node will not start.\n", LOG_TAG,
                data_path, NODUS_PARTIAL_WIPE_GENESIS_MARKER);
        return -1;
    }
    if (stat(marker, &st) != 0) {
        if (errno == ENOENT)
            return 0;           /* never had a chain, or starts over        */
        fprintf(stderr, "%s: REFUSING START: %s could not be read (%s), so it "
                "is not known whether this node has had a chain. The node will "
                "not start. Make the data directory readable for this program, "
                "then start it again.\n", LOG_TAG, marker, strerror(errno));
        return -1;
    }

    switch (chain_db_present(data_path)) {
    case 1:
        return 0;
    case 0:
        fprintf(stderr, "%s: PARTIAL WIPE DETECTED, REFUSING START: the chain "
                "database (witness_<chain id>.db) is missing in %s, but %s says "
                "that this node has had a chain. The node will not start. Two "
                "ways out: restore the chain database from a backup; or delete "
                "%s to let the node join the network again from zero.\n",
                LOG_TAG, data_path, NODUS_PARTIAL_WIPE_GENESIS_MARKER, marker);
        return -1;
    default:
        fprintf(stderr, "%s: REFUSING START: the data directory %s could not "
                "be read (%s), so it is not known whether the chain database is "
                "there. The node will not start. Make the directory readable "
                "for this program, then start it again.\n", LOG_TAG, data_path,
                strerror(errno));
        return -1;
    }
}

int nodus_server_write_genesis_marker(const char *data_path) {
    char marker[640];

    if (!data_path)
        return -1;
    int n = snprintf(marker, sizeof(marker), "%s/%s",
                     data_path[0] ? data_path : "/tmp",
                     NODUS_PARTIAL_WIPE_GENESIS_MARKER);
    if (n < 0 || (size_t)n >= sizeof(marker)) {
        fprintf(stderr, "%s: WARNING data path too long to form %s — a lost "
                "chain database will not be noticed at the next start\n",
                LOG_TAG, NODUS_PARTIAL_WIPE_GENESIS_MARKER);
        return -1;
    }
    FILE *f = fopen(marker, "w");
    if (f && fclose(f) == 0)
        return 0;
    fprintf(stderr, "%s: WARNING failed to write %s: %s — a lost chain "
            "database will not be noticed at the next start\n", LOG_TAG, marker,
            strerror(errno));
    return -1;
}
