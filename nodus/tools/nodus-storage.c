/**
 * Nodus — Storage process entry point (component split S5b)
 *
 * The DHT (docs/plans/approved/2026-12-22-new-dht-kademlia.md; src/kad/) as
 * its own process, decision docs/plans/decisions/2026-10-01-nodus-component-
 * split.md:
 *   - core (nodus-server with "storage_external", or nodus-core) reaches it
 *     over <data_path>/storage.sock (items 7, 19; dht/nodus_dht_ipc.h) and
 *     keeps 4000 / 4001 / 4002, sessions, cluster and presence (items 3, 4);
 *   - this process dials other nodes' 4002 itself, on its own pool, every dial
 *     pinned (item 16); it listens on no network port;
 *   - identity files are only READ here and a missing one refuses the
 *     start (item 10); the 4002 handshake signs with the identity's key;
 *   - the start-up check on a lost chain database (server/nodus_partial_wipe.h)
 *     runs in core, in nodus-witness and here, before dht.db is opened
 *     (nodus_dht_ipc_open).
 *
 * Same command line and same config file as nodus-server
 * (nodus_node_config.c, item 18 — nodus_node_config_load_storage: of the 4004
 * p2p keys only persistent_peers and allow_duplicate_ip are read,
 * --derive-v2-genesis is refused). Read here:
 * data_path, identity_path, peer_port (this node's own 4002 port, which its
 * requests to other nodes state), and the DHT's first contacts:
 * `persistent_peers` of the config file, the seeds written with an id, and
 * `persistent_peers` of the network file
 * ("network_file" / --network-file), loaded with the reader the witness uses.
 * A network file that reader refuses refuses the start, as it does there; its
 * pin is not looked at. Everything else is read and not used.
 *
 * storage_external is REQUIRED ("storage_external": true or
 * --storage-external): without it the same config would make a
 * nodus-server beside this process open dht.db itself — two DHTs with one
 * identity on one data_path. The process refuses to start (exit 1) unless the
 * loaded config has it, and holds an exclusive lock on
 * <data_path>/NODUS_STORAGE_LOCK_NAME for its lifetime, so a second
 * nodus-storage on one data_path refuses too.
 *
 * Loop: the IPC socket and the DHT's sessions (nodus_dht_ipc_poll, up to
 * 50 ms while idle), then the periodic work (nodus_dht_ipc_tick).
 *
 * Usage:
 *   nodus-storage -c <config.json> --storage-external [-i <identity_dir>]
 *                 [-d <data_dir>] [-p <peer_port>] [-s <id@ip:udp_port>]
 *                 [--network-file <path>] [-h]
 */

#include "nodus_node_config.h"
#include "server/nodus_server.h"          /* nodus_server_config_t (type) */
#include "dht/nodus_dht_ipc.h"
#include "witness/nodus_witness_network_file.h"
#include "crypto/nodus_identity.h"
#include "crypto/utils/qgp_log.h"
#include "client/nodus_node_status.h"   /* the startup clock-sync warning */

#include <sys/file.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define LOG_TAG "NODUS_STORAGE"

/* The lock file under data_path ("/tmp" when empty, as the IPC socket).
 * Its name matches no pattern the data directory's scans look for
 * (witness_<hex>.db*). */
#define NODUS_STORAGE_LOCK_NAME  "nodus-storage.lock"

static volatile sig_atomic_t g_stop = 0;

static void sighandler(int sig) {
    (void)sig;
    g_stop = 1;
}

/* An exclusive lock on <data_path>/NODUS_STORAGE_LOCK_NAME, held until the
 * process exits (the fd is never closed; the kernel releases the lock with
 * the process). @return the fd, or -1 (logged). */
static int take_data_lock(const char *data_path) {
    char path[640];
    int n = snprintf(path, sizeof(path), "%s/%s",
                     data_path[0] ? data_path : "/tmp",
                     NODUS_STORAGE_LOCK_NAME);
    if (n < 0 || (size_t)n >= sizeof(path)) {
        QGP_LOG_ERROR(LOG_TAG, "data path too long to form %s — not "
                      "starting", NODUS_STORAGE_LOCK_NAME);
        return -1;
    }
    int fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) {
        QGP_LOG_ERROR(LOG_TAG, "cannot open %s: %s — not starting",
                      path, strerror(errno));
        return -1;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        if (errno == EWOULDBLOCK)
            QGP_LOG_ERROR(LOG_TAG, "%s is held by another nodus-storage on "
                          "this data directory — not starting a second "
                          "DHT on the same store", path);
        else
            QGP_LOG_ERROR(LOG_TAG, "cannot lock %s: %s — not starting",
                          path, strerror(errno));
        close(fd);
        return -1;
    }
    return fd;
}

/* The network file's persistent peers, added to the config file's own and the
 * seeds with an id, which the parse put into p2p.persistent_peers. @return 0, or -1 refused (logged). */
static int add_network_file_peers(nodus_server_config_t *config) {
    if (!config->network_file[0])
        return 0;
#ifdef NODUS_HAS_JSONC
    nodus_p2p_config_t *p2p = &config->p2p;
    nodus_network_file_t *nf = malloc(sizeof(*nf));
    if (!nf || nodus_network_file_load(config->network_file, nf) != 0) {
        fprintf(stderr, "NODUS_STORAGE: network file %s was REFUSED (the lines "
                "above say why) — not starting\n", config->network_file);
        free(nf);
        return -1;
    }
    for (int i = 0; i < nf->n_peers; i++) {
        bool known = false;
        for (int j = 0; j < p2p->n_persistent_peers && !known; j++)
            known = strcmp(p2p->persistent_peers[j], nf->peers[i]) == 0;
        if (known)
            continue;
        if (p2p->n_persistent_peers == NODUS_P2P_MAX_PEER_LIST) {
            QGP_LOG_WARN(LOG_TAG, "more than %d first contacts — the rest of "
                         "%s is not used", NODUS_P2P_MAX_PEER_LIST,
                         config->network_file);
            break;
        }
        memcpy(p2p->persistent_peers[p2p->n_persistent_peers++], nf->peers[i],
               sizeof(nf->peers[i]));
    }
    free(nf);
    return 0;
#else
    fprintf(stderr, "NODUS_STORAGE: a network file is configured but this "
            "build has no json-c — not starting\n");
    return -1;
#endif
}

int main(int argc, char **argv) {
    nodus_server_config_t config;
    memset(&config, 0, sizeof(config));

    /* The parse without the witness-side parts (no 4004 p2p section, no
     * derivation one-shot): this binary links no witness entry point
     * (tests/storage_linked.cmake). */
    int exit_code = nodus_node_config_load_storage(argc, argv, "Nodus Storage",
                                                   &config);
    if (exit_code >= 0)
        return exit_code;

    /* The misconfiguration guard: a config without storage_external is one
     * a nodus-server would read as "run the DHT in-process" — a second DHT
     * with this identity on this store. */
    if (!config.storage_external) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "the loaded config does not set "
                      "storage_external (\"storage_external\": true or "
                      "--storage-external). nodus-storage runs only beside a "
                      "nodus-server that has it too — otherwise that server "
                      "opens dht.db itself. Not starting.");
        return 1;
    }

    if (add_network_file_peers(&config) != 0)
        return 1;

    signal(SIGINT, sighandler);
    signal(SIGTERM, sighandler);
    signal(SIGPIPE, SIG_IGN);

    /* Decision item 10: only core creates identity files. */
    if (!config.identity_path[0]) {
        fprintf(stderr, "NODUS_STORAGE: no identity directory (-i / "
                "\"identity_path\") — this process never creates one; start "
                "the core (nodus-core or nodus-server) first. Not starting.\n");
        return 1;
    }

    /* One nodus-storage per data directory, for the process lifetime —
     * taken before anything in the data directory is opened. Held, never
     * closed: the kernel releases it with the process. */
    if (take_data_lock(config.data_path) < 0)
        return 1;

    char sock_path[NODUS_TCP_UNIX_PATH_MAX];
    if (nodus_dht_ipc_sock_path(config.data_path, sock_path,
                                sizeof(sock_path)) != 0) {
        fprintf(stderr, "NODUS_STORAGE: the IPC socket path under \"%s\" "
                "does not fit %d bytes — not starting\n", config.data_path,
                NODUS_TCP_UNIX_PATH_MAX - 1);
        return 1;
    }

    nodus_identity_t identity;
    if (nodus_identity_load_readonly(config.identity_path, &identity) != 0) {
        fprintf(stderr, "NODUS_STORAGE: identity at %s is missing or "
                "incomplete — this process only reads it (the core creates "
                "it: start nodus-core or nodus-server first). Not starting.\n",
                config.identity_path);
        return 1;
    }

    int code = 1;
    nodus_dht_ipc_t *ipc = nodus_dht_ipc_new(&identity);
    if (!ipc) {
        fprintf(stderr, "NODUS_STORAGE: failed to allocate the storage "
                "runtime\n");
        goto out;
    }

    nodus_dht_open_t open_with = {
        .data_path = config.data_path,
        .peer_port = config.peer_port ? config.peer_port
                                      : NODUS_DEFAULT_PEER_PORT,
        .first = config.p2p.persistent_peers,
        .first_count = config.p2p.n_persistent_peers
    };
    int orc = nodus_dht_ipc_open(ipc, &open_with);
    if (orc != 0) {
        fprintf(stderr, orc == -2
                ? "NODUS_STORAGE: not starting (the line above says why); "
                  "nothing was opened or created\n"
                : "NODUS_STORAGE: the DHT did not open (the lines above say "
                  "why) — exiting\n");
        goto out;
    }
    if (nodus_dht_ipc_listen(ipc, sock_path) != 0) {
        fprintf(stderr, "NODUS_STORAGE: cannot listen on %s (the lines above "
                "say why) — exiting\n", sock_path);
        goto out;
    }

    fprintf(stderr, "Nodus storage v%s running\n", NODUS_VERSION_STRING);
    fprintf(stderr, "  Identity: %s\n", identity.fingerprint);
    fprintf(stderr, "  Data: %s\n", config.data_path[0] ? config.data_path
                                                         : "(memory only)");
    fprintf(stderr, "  IPC socket: %s\n", sock_path);
    fprintf(stderr, "  First contacts: %d\n", config.p2p.n_persistent_peers);
    fprintf(stderr, "  4002 dials: authenticated encrypted sessions, role required\n");
    nodus_node_status_warn_clock("nodus-storage");

    while (!g_stop) {
        nodus_dht_ipc_poll(ipc, 50);
        nodus_dht_ipc_tick(ipc);
    }

    fprintf(stderr, "Nodus storage: stopping\n");
    code = 0;
out:
    nodus_dht_ipc_free(ipc);
    nodus_identity_clear(&identity);
    return code;
}
