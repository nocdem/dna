/**
 * Nodus — Convenience Operations Layer Implementation
 *
 * Direct wrapper around nodus_singleton: presence and channels. The old
 * DHT operations of nodus_ops.h report failure at once.
 *
 * The nodus client supports concurrent requests internally —
 * no external serialization needed.
 *
 * @file nodus_ops.c
 */

#include "nodus_ops.h"
#include "client/nodus_singleton.h"
#include "crypto/nodus_sign.h"
#include "crypto/nodus_identity.h"
#include "crypto/utils/qgp_log.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <time.h>
#include <inttypes.h>

/* ── Internal helpers ──────────────────────────────────────────── */

/** Hash raw key bytes to nodus_key_t (SHA3-512). */
static void hash_key(const uint8_t *key, size_t key_len, nodus_key_t *out) {
    nodus_hash(key, key_len, out);
}

/** Hash string key to nodus_key_t. */
static void hash_str(const char *str, nodus_key_t *out) {
    nodus_hash((const uint8_t *)str, strlen(str), out);
}

/** The old DHT client calls (put, get, get_all, batch, listen, media) are
 *  removed from the client library; this library is end of life
 *  and its functions that needed them report failure at once. Returns -1. */
static int ops_removed(const char *fn) {
    QGP_LOG_ERROR("NODUS_OPS", "%s: the old DHT calls are removed from the "
                  "client library; use nodus_client_dput / nodus_client_dget", fn);
    return -1;
}

/** Internal PUT: the old DHT put is removed, so it fails at once. */
static int do_put(const nodus_key_t *k,
                  const uint8_t *data, size_t data_len,
                  nodus_value_type_t type, uint32_t ttl,
                  uint64_t vid, int timeout_ms) {
    (void)k; (void)data; (void)data_len; (void)type; (void)ttl;
    (void)vid; (void)timeout_ms;
    return ops_removed("nodus_ops_put");
}

/* ── PUT operations ────────────────────────────────────────────── */

int nodus_ops_put(const uint8_t *key, size_t key_len,
                  const uint8_t *data, size_t data_len,
                  uint32_t ttl, uint64_t vid) {
    nodus_key_t k;
    hash_key(key, key_len, &k);

    nodus_value_type_t type = (ttl == 0)
        ? NODUS_VALUE_PERMANENT : NODUS_VALUE_EPHEMERAL;

    return do_put(&k, data, data_len, type, ttl, vid, 0);
}

int nodus_ops_put_with_timeout(const uint8_t *key, size_t key_len,
                               const uint8_t *data, size_t data_len,
                               uint32_t ttl, uint64_t vid,
                               int timeout_ms) {
    nodus_key_t k;
    hash_key(key, key_len, &k);

    nodus_value_type_t type = (ttl == 0)
        ? NODUS_VALUE_PERMANENT : NODUS_VALUE_EPHEMERAL;

    return do_put(&k, data, data_len, type, ttl, vid, timeout_ms);
}

int nodus_ops_put_str(const char *str_key,
                      const uint8_t *data, size_t data_len,
                      uint32_t ttl, uint64_t vid) {
    if (!str_key) return -1;

    nodus_key_t k;
    hash_str(str_key, &k);

    nodus_value_type_t type = (ttl == 0)
        ? NODUS_VALUE_PERMANENT : NODUS_VALUE_EPHEMERAL;

    return do_put(&k, data, data_len, type, ttl, vid, 0);
}

int nodus_ops_put_permanent(const uint8_t *key, size_t key_len,
                            const uint8_t *data, size_t data_len,
                            uint64_t vid) {
    nodus_key_t k;
    hash_key(key, key_len, &k);
    return do_put(&k, data, data_len, NODUS_VALUE_PERMANENT, 0, vid, 0);
}

int nodus_ops_put_exclusive(const uint8_t *key, size_t key_len,
                            const uint8_t *data, size_t data_len,
                            uint64_t vid) {
    nodus_key_t k;
    hash_key(key, key_len, &k);
    return do_put(&k, data, data_len, NODUS_VALUE_EXCLUSIVE, 0, vid, 0);
}

int nodus_ops_put_str_exclusive(const char *str_key,
                                const uint8_t *data, size_t data_len,
                                uint64_t vid) {
    if (!str_key) return -1;

    nodus_key_t k;
    hash_str(str_key, &k);

    return do_put(&k, data, data_len, NODUS_VALUE_EXCLUSIVE, 0, vid, 0);
}

/* ── GET operations ────────────────────────────────────────────── */

int nodus_ops_get(const uint8_t *key, size_t key_len,
                  uint8_t **data_out, size_t *len_out) {
    (void)key; (void)key_len;
    if (!data_out || !len_out) return -1;
    *data_out = NULL;
    *len_out = 0;
    return ops_removed("nodus_ops_get");
}

int nodus_ops_get_str(const char *str_key,
                      uint8_t **data_out, size_t *len_out) {
    if (!str_key || !data_out || !len_out) return -1;
    *data_out = NULL;
    *len_out = 0;
    return ops_removed("nodus_ops_get_str");
}

int nodus_ops_get_all(const uint8_t *key, size_t key_len,
                      uint8_t ***values_out, size_t **lens_out,
                      size_t *count_out) {
    (void)key; (void)key_len;
    if (!values_out || !lens_out || !count_out) return -1;
    *values_out = NULL;
    *lens_out = NULL;
    *count_out = 0;
    return ops_removed("nodus_ops_get_all");
}

int nodus_ops_get_all_with_ids(const uint8_t *key, size_t key_len,
                               uint8_t ***values_out, size_t **lens_out,
                               uint64_t **vids_out, size_t *count_out) {
    (void)key; (void)key_len;
    if (!values_out || !lens_out || !vids_out || !count_out) return -1;
    *values_out = NULL;
    *lens_out = NULL;
    *vids_out = NULL;
    *count_out = 0;
    return ops_removed("nodus_ops_get_all_with_ids");
}

int nodus_ops_get_all_str(const char *str_key,
                          uint8_t ***values_out, size_t **lens_out,
                          size_t *count_out) {
    if (!str_key) return -1;
    return nodus_ops_get_all((const uint8_t *)str_key, strlen(str_key),
                              values_out, lens_out, count_out);
}

int nodus_ops_get_all_str_with_ids(const char *str_key,
                                    uint8_t ***values_out, size_t **lens_out,
                                    uint64_t **vids_out, size_t *count_out) {
    if (!str_key) return -1;
    return nodus_ops_get_all_with_ids((const uint8_t *)str_key, strlen(str_key),
                                      values_out, lens_out, vids_out, count_out);
}

/* ── Batch operations ─────────────────────────────────────────── */

int nodus_ops_get_batch_str(const char **str_keys, int key_count,
                             nodus_ops_batch_result_t **results_out,
                             int *count_out) {
    if (!str_keys || !results_out || !count_out) return -1;
    if (key_count < 1 || key_count > NODUS_MAX_BATCH_KEYS) return -1;
    *results_out = NULL;
    *count_out = 0;
    return ops_removed("nodus_ops_get_batch_str");
}

int nodus_ops_count_batch_str(const char **str_keys, int key_count,
                               nodus_ops_count_result_t **results_out,
                               int *count_out) {
    if (!str_keys || !results_out || !count_out) return -1;
    if (key_count < 1 || key_count > NODUS_MAX_BATCH_KEYS) return -1;
    *results_out = NULL;
    *count_out = 0;
    return ops_removed("nodus_ops_count_batch_str");
}

void nodus_ops_free_batch_result(nodus_ops_batch_result_t *results, int count) {
    if (!results) return;
    for (int i = 0; i < count; i++) {
        if (results[i].values) {
            for (size_t j = 0; j < results[i].count; j++)
                free(results[i].values[j]);
            free(results[i].values);
        }
        free(results[i].lens);
    }
    free(results);
}

void nodus_ops_free_count_result(nodus_ops_count_result_t *results, int count) {
    (void)count;
    free(results);
}

/* ── LISTEN operations ─────────────────────────────────────────── */

size_t nodus_ops_listen(const uint8_t *key, size_t key_len,
                        nodus_ops_listen_cb_t callback,
                        void *user_data,
                        nodus_ops_listen_cleanup_t cleanup) {
    (void)key; (void)key_len; (void)callback; (void)user_data; (void)cleanup;
    ops_removed("nodus_ops_listen");
    return 0;
}

size_t nodus_ops_listen_v2(const uint8_t *key, size_t key_len,
                           nodus_ops_listen_cb_v2_t callback,
                           void *user_data,
                           nodus_ops_listen_cleanup_t cleanup) {
    (void)key; (void)key_len; (void)callback; (void)user_data; (void)cleanup;
    ops_removed("nodus_ops_listen_v2");
    return 0;
}

/* No listener can be registered any more, so there is none to cancel. */
void nodus_ops_cancel_listen(size_t token) { (void)token; }

void nodus_ops_cancel_all(void) { }

size_t nodus_ops_listen_count(void) { return 0; }

bool nodus_ops_is_listener_active(size_t token) { (void)token; return false; }

/* ── Presence ──────────────────────────────────────────────────── */

int nodus_ops_presence_query(const char **fingerprints, int count,
                               bool *online_out, uint64_t *last_seen_out) {
    if (!fingerprints || !online_out || count <= 0)
        return -1;

    /* Initialize all to offline */
    for (int i = 0; i < count; i++) {
        online_out[i] = false;
        if (last_seen_out) last_seen_out[i] = 0;
    }

    nodus_client_t *client = nodus_singleton_get();
    if (!client || !nodus_client_is_ready(client)) {
        if (client) nodus_singleton_release();
        return -1;
    }

    /* Cap to max query size */
    if (count > NODUS_PRESENCE_MAX_QUERY)
        count = NODUS_PRESENCE_MAX_QUERY;

    /* Convert hex fingerprints to binary keys */
    nodus_key_t *fps = calloc((size_t)count, sizeof(nodus_key_t));
    if (!fps) {
        nodus_singleton_release();
        return -1;
    }

    for (int i = 0; i < count; i++) {
        if (!fingerprints[i] || strlen(fingerprints[i]) != 128) {
            free(fps);
            nodus_singleton_release();
            return -1;
        }
        for (int j = 0; j < 64; j++) {
            unsigned int byte;
            if (sscanf(fingerprints[i] + (j * 2), "%02x", &byte) != 1) {
                free(fps);
                nodus_singleton_release();
                return -1;
            }
            fps[i].bytes[j] = (uint8_t)byte;
        }
    }

    /* Query server */
    nodus_presence_result_t result;
    int rc = nodus_client_presence_query(client, fps, count, &result);

    nodus_singleton_release();

    if (rc != 0) {
        free(fps);
        return -1;
    }

    /* Map online results back: match by fingerprint */
    for (int i = 0; i < result.online_count; i++) {
        for (int j = 0; j < count; j++) {
            if (nodus_key_cmp(&result.entries[i].fp, &fps[j]) == 0) {
                online_out[j] = true;
                if (last_seen_out)
                    last_seen_out[j] = result.entries[i].last_seen;
                break;
            }
        }
    }

    /* Map offline-seen results back */
    if (last_seen_out) {
        for (int i = 0; i < result.offline_seen_count; i++) {
            for (int j = 0; j < count; j++) {
                if (nodus_key_cmp(&result.offline_seen[i].fp, &fps[j]) == 0) {
                    last_seen_out[j] = result.offline_seen[i].last_seen;
                    break;
                }
            }
        }
    }

    int online_count = result.online_count;
    nodus_client_free_presence_result(&result);
    free(fps);
    return online_count;
}

/* ── Utility ───────────────────────────────────────────────────── */

bool nodus_ops_is_ready(void) {
    return nodus_singleton_is_ready();
}

uint64_t nodus_ops_value_id(void) {
    const nodus_identity_t *id = nodus_singleton_identity();
    if (!id) return 0;
    return nodus_identity_value_id(id);
}

const char *nodus_ops_fingerprint(void) {
    const nodus_identity_t *id = nodus_singleton_identity();
    if (!id) return NULL;
    return id->fingerprint;
}

/* ── Channel connection pool (TCP 4003) ────────────────────────── */

#include "protocol/nodus_cbor.h"
#include "crypto/hash/qgp_sha3.h"

#define LOG_TAG_CH "NODUS_OPS_CH"
#define NODUS_OPS_CH_MAX_CONNS   32

typedef struct {
    uint8_t           channel_uuid[NODUS_UUID_BYTES];
    nodus_ch_conn_t  *conn;
    bool              active;
    uint64_t          last_received_at;  /* For catch-up on reconnect */
} nodus_ops_ch_entry_t;

static nodus_ops_ch_entry_t g_ch_pool[NODUS_OPS_CH_MAX_CONNS];
static nodus_ops_ch_post_cb_t g_ch_post_cb = NULL;
static void *g_ch_post_cb_data = NULL;
static bool g_ch_pool_initialized = false;



#ifdef _WIN32
  static CRITICAL_SECTION g_ch_pool_cs;
  static int g_ch_pool_cs_init = 0;
  static void ch_pool_lock(void) {
      if (!g_ch_pool_cs_init) { InitializeCriticalSection(&g_ch_pool_cs); g_ch_pool_cs_init = 1; }
      EnterCriticalSection(&g_ch_pool_cs);
  }
  static void ch_pool_unlock(void) { LeaveCriticalSection(&g_ch_pool_cs); }
#else
  static pthread_mutex_t g_ch_pool_mutex = PTHREAD_MUTEX_INITIALIZER;
  static void ch_pool_lock(void)   { pthread_mutex_lock(&g_ch_pool_mutex); }
  static void ch_pool_unlock(void) { pthread_mutex_unlock(&g_ch_pool_mutex); }
#endif

/** Find pool entry for a channel (caller must hold lock). Returns index or -1. */
static int ch_pool_find_locked(const uint8_t channel_uuid[NODUS_UUID_BYTES]) {
    for (int i = 0; i < NODUS_OPS_CH_MAX_CONNS; i++) {
        if (g_ch_pool[i].active &&
            memcmp(g_ch_pool[i].channel_uuid, channel_uuid, NODUS_UUID_BYTES) == 0)
            return i;
    }
    return -1;
}

/** Route push post notifications from individual connections to global callback */
static void ch_pool_on_post(const uint8_t channel_uuid[NODUS_UUID_BYTES],
                              const nodus_channel_post_t *post, void *user_data) {
    (void)user_data;

    /* Track received_at for catch-up on reconnect */
    ch_pool_lock();
    int idx = ch_pool_find_locked(channel_uuid);
    if (idx >= 0 && post->received_at > g_ch_pool[idx].last_received_at)
        g_ch_pool[idx].last_received_at = post->received_at;
    ch_pool_unlock();

    if (g_ch_post_cb)
        g_ch_post_cb(channel_uuid, post, g_ch_post_cb_data);
}

/** Handle ch_ring_changed push from server. Disconnect — next op will reconnect to new PRIMARY. */
static void ch_pool_on_ring_changed(const uint8_t channel_uuid[NODUS_UUID_BYTES],
                                      uint32_t new_version, void *user_data) {
    (void)user_data;
    (void)new_version;
    ch_pool_lock();
    int idx = ch_pool_find_locked(channel_uuid);
    if (idx >= 0 && g_ch_pool[idx].active && g_ch_pool[idx].conn) {
        QGP_LOG_INFO(LOG_TAG_CH, "Ring changed for channel — disconnecting (new version %u)", new_version);
        nodus_channel_close(g_ch_pool[idx].conn);
        free(g_ch_pool[idx].conn);
        g_ch_pool[idx].conn = NULL;
        g_ch_pool[idx].active = false;
        /* Keep last_received_at — will be used for catch-up on reconnect */
    }
    ch_pool_unlock();
}

/** Find empty slot (caller must hold lock). Returns index or -1. */
static int ch_pool_find_empty_locked(void) {
    for (int i = 0; i < NODUS_OPS_CH_MAX_CONNS; i++) {
        if (!g_ch_pool[i].active) return i;
    }
    return -1;
}

/**
 * Connect to a node that serves the channel. This looked the channel's nodes
 * up in the old DHT (nodus_client_get), which is removed: the
 * old messenger library cannot find a channel node any more, so it reports
 * failure at once. Nothing is repaired here.
 * Returns NULL. Caller must NOT hold pool lock.
 */
static nodus_ch_conn_t *ch_pool_connect(const uint8_t channel_uuid[NODUS_UUID_BYTES]) {
    (void)channel_uuid;
    ops_removed("ch_pool_connect (channel node lookup)");
    return NULL;
}

/**
 * Get or create a connection for a channel.
 * Thread-safe. Returns the connection or NULL.
 */
static nodus_ch_conn_t *ch_pool_get_or_connect(const uint8_t channel_uuid[NODUS_UUID_BYTES]) {
    /* Check existing */
    ch_pool_lock();
    int idx = ch_pool_find_locked(channel_uuid);
    if (idx >= 0 && g_ch_pool[idx].conn && nodus_channel_is_ready(g_ch_pool[idx].conn)) {
        nodus_ch_conn_t *conn = g_ch_pool[idx].conn;
        ch_pool_unlock();
        return conn;
    }

    /* If entry exists but connection is dead, clean it up.
     * Preserve last_received_at for catch-up after reconnect. */
    uint64_t last_received_at = 0;
    if (idx >= 0) {
        last_received_at = g_ch_pool[idx].last_received_at;
        if (g_ch_pool[idx].conn) {
            nodus_channel_close(g_ch_pool[idx].conn);
            free(g_ch_pool[idx].conn);
        }
        g_ch_pool[idx].active = false;
        g_ch_pool[idx].conn = NULL;
    }
    ch_pool_unlock();

    /* Connect outside lock (may take time) */
    nodus_ch_conn_t *conn = ch_pool_connect(channel_uuid);
    if (!conn) return NULL;

    /* Store in pool */
    ch_pool_lock();
    int slot = ch_pool_find_empty_locked();
    if (slot < 0) {
        ch_pool_unlock();
        QGP_LOG_ERROR(LOG_TAG_CH, "Channel pool full (%d connections)", NODUS_OPS_CH_MAX_CONNS);
        nodus_channel_close(conn);
        free(conn);
        return NULL;
    }
    memcpy(g_ch_pool[slot].channel_uuid, channel_uuid, NODUS_UUID_BYTES);
    g_ch_pool[slot].conn = conn;
    g_ch_pool[slot].active = true;
    g_ch_pool[slot].last_received_at = last_received_at;
    ch_pool_unlock();

    /* Catch-up: if this is a reconnect, get missed posts */
    if (last_received_at > 0) {
        QGP_LOG_INFO(LOG_TAG_CH, "Reconnect catch-up: getting posts since %" PRIu64, last_received_at);
        nodus_channel_post_t *posts = NULL;
        size_t count = 0;
        int rc = nodus_ch_conn_get_posts(conn, channel_uuid, last_received_at, 100, &posts, &count);
        if (rc == 0 && count > 0) {
            QGP_LOG_INFO(LOG_TAG_CH, "Catch-up: got %zu missed posts", count);
            for (size_t i = 0; i < count; i++) {
                if (g_ch_post_cb)
                    g_ch_post_cb(channel_uuid, &posts[i], g_ch_post_cb_data);
            }
            nodus_client_free_posts(posts, count);
        }
    }

    return conn;
}

int nodus_ops_ch_init(nodus_ops_ch_post_cb_t on_post, void *user_data) {
    ch_pool_lock();
    memset(g_ch_pool, 0, sizeof(g_ch_pool));
    g_ch_post_cb = on_post;
    g_ch_post_cb_data = user_data;
    g_ch_pool_initialized = true;
    ch_pool_unlock();
    QGP_LOG_INFO(LOG_TAG_CH, "Channel connection pool initialized");
    return 0;
}

void nodus_ops_ch_set_post_callback(nodus_ops_ch_post_cb_t on_post, void *user_data) {
    ch_pool_lock();
    g_ch_post_cb = on_post;
    g_ch_post_cb_data = user_data;
    ch_pool_unlock();
    QGP_LOG_INFO(LOG_TAG_CH, "Channel push callback %s",
                  on_post ? "registered" : "cleared");
}

void nodus_ops_ch_shutdown(void) {
    ch_pool_lock();
    for (int i = 0; i < NODUS_OPS_CH_MAX_CONNS; i++) {
        if (g_ch_pool[i].active && g_ch_pool[i].conn) {
            nodus_channel_close(g_ch_pool[i].conn);
            free(g_ch_pool[i].conn);
            g_ch_pool[i].conn = NULL;
        }
        g_ch_pool[i].active = false;
    }
    g_ch_post_cb = NULL;
    g_ch_post_cb_data = NULL;
    g_ch_pool_initialized = false;
    ch_pool_unlock();
    QGP_LOG_INFO(LOG_TAG_CH, "Channel connection pool shut down");
}

void nodus_ops_ch_tick(void) {
    if (!g_ch_pool_initialized) return;

    ch_pool_lock();
    for (int i = 0; i < NODUS_OPS_CH_MAX_CONNS; i++) {
        if (!g_ch_pool[i].active || !g_ch_pool[i].conn)
            continue;

        nodus_ch_conn_t *conn = g_ch_pool[i].conn;
        if (nodus_channel_is_ready(conn))
            continue;

        /* Connection is dead — clean up and let next usage reconnect */
        uint8_t uuid[NODUS_UUID_BYTES];
        memcpy(uuid, g_ch_pool[i].channel_uuid, NODUS_UUID_BYTES);
        uint64_t last_ra = g_ch_pool[i].last_received_at;

        QGP_LOG_WARN(LOG_TAG_CH, "Tick: dead channel connection detected, cleaning up for reconnect");
        nodus_channel_close(conn);
        free(conn);
        g_ch_pool[i].conn = NULL;
        g_ch_pool[i].active = false;
        /* Preserve last_received_at for catch-up */
        ch_pool_unlock();

        /* Reconnect outside lock (may take time) */
        nodus_ch_conn_t *new_conn = ch_pool_connect(uuid);
        if (new_conn) {
            ch_pool_lock();
            int slot = ch_pool_find_empty_locked();
            if (slot >= 0) {
                memcpy(g_ch_pool[slot].channel_uuid, uuid, NODUS_UUID_BYTES);
                g_ch_pool[slot].conn = new_conn;
                g_ch_pool[slot].active = true;
                g_ch_pool[slot].last_received_at = last_ra;
                ch_pool_unlock();

                /* Catch-up missed posts */
                if (last_ra > 0) {
                    QGP_LOG_INFO(LOG_TAG_CH, "Tick: catch-up posts since %" PRIu64, last_ra);
                    nodus_channel_post_t *posts = NULL;
                    size_t count = 0;
                    int rc = nodus_ch_conn_get_posts(new_conn, uuid, last_ra, 100, &posts, &count);
                    if (rc == 0 && count > 0) {
                        QGP_LOG_INFO(LOG_TAG_CH, "Tick: caught up %zu missed posts", count);
                        for (size_t j = 0; j < count; j++) {
                            if (g_ch_post_cb)
                                g_ch_post_cb(uuid, &posts[j], g_ch_post_cb_data);
                        }
                        nodus_client_free_posts(posts, count);
                    }
                }
            } else {
                ch_pool_unlock();
                QGP_LOG_ERROR(LOG_TAG_CH, "Tick: no free pool slot after reconnect");
                nodus_channel_close(new_conn);
                free(new_conn);
            }
        }

        /* Restart iteration — pool may have shifted */
        ch_pool_lock();
        i = -1; /* Will be incremented to 0 */
    }
    ch_pool_unlock();
}

int nodus_ops_ch_create(const uint8_t channel_uuid[16]) {
    if (!g_ch_pool_initialized) return -1;

    /* For channel creation, connect to any available server on 4003 */
    const nodus_identity_t *id = nodus_singleton_identity();
    if (!id) return -1;

    nodus_client_t *c = nodus_singleton_get();
    if (!c || !nodus_client_is_ready(c)) {
        if (c) nodus_singleton_release();
        return -1;
    }

    /* Use current connected server with ch_port */
    char ip[64];
    int idx = c->server_idx;
    if (idx >= 0 && idx < c->config.server_count) {
        memcpy(ip, c->config.servers[idx].ip, sizeof(ip));
    } else {
        memcpy(ip, c->config.servers[0].ip, sizeof(ip));
    }
    nodus_singleton_release();

    /* Create a temporary connection for channel creation */
    nodus_ch_conn_t *conn = calloc(1, sizeof(nodus_ch_conn_t));
    if (!conn) return -1;

    int rc = nodus_channel_init(conn, ip, NODUS_DEFAULT_CH_PORT,
                                  id, ch_pool_on_post, NULL);
    if (rc != 0) { free(conn); return -1; }

    conn->on_ring_changed = ch_pool_on_ring_changed;
    conn->ring_changed_data = NULL;

    rc = nodus_channel_connect(conn);
    if (rc != 0) {
        nodus_channel_close(conn);
        free(conn);
        QGP_LOG_ERROR(LOG_TAG_CH, "Failed to connect for channel create");
        return -1;
    }

    rc = nodus_ch_conn_create(conn, channel_uuid);

    /* Store connection in pool for future use */
    if (rc == 0) {
        ch_pool_lock();
        int slot = ch_pool_find_empty_locked();
        if (slot >= 0) {
            memcpy(g_ch_pool[slot].channel_uuid, channel_uuid, NODUS_UUID_BYTES);
            g_ch_pool[slot].conn = conn;
            g_ch_pool[slot].active = true;
            conn = NULL;  /* Ownership transferred to pool */
        }
        ch_pool_unlock();
    }

    if (conn) {
        nodus_channel_close(conn);
        free(conn);
    }

    return rc;
}

int nodus_ops_ch_get(const uint8_t channel_uuid[16],
                      nodus_channel_meta_t *meta_out) {
    if (!channel_uuid || !meta_out) return -1;

    nodus_client_t *c = nodus_singleton_get();
    if (!c || !nodus_client_is_ready(c)) {
        if (c) nodus_singleton_release();
        return -1;
    }

    int rc = nodus_client_ch_get(c, channel_uuid, meta_out);
    nodus_singleton_release();
    return rc;
}

int nodus_ops_ch_list(int offset, int limit,
                       nodus_channel_meta_t **metas_out,
                       size_t *count_out) {
    if (!metas_out || !count_out) return -1;
    *metas_out = NULL;
    *count_out = 0;

    nodus_client_t *c = nodus_singleton_get();
    if (!c || !nodus_client_is_ready(c)) {
        if (c) nodus_singleton_release();
        return -1;
    }

    int rc = nodus_client_ch_list(c, offset, limit, metas_out, count_out);
    nodus_singleton_release();
    return rc;
}

int nodus_ops_ch_search(const char *query, int offset, int limit,
                         nodus_channel_meta_t **metas_out,
                         size_t *count_out) {
    if (!query || !metas_out || !count_out) return -1;
    *metas_out = NULL;
    *count_out = 0;

    nodus_client_t *c = nodus_singleton_get();
    if (!c || !nodus_client_is_ready(c)) {
        if (c) nodus_singleton_release();
        return -1;
    }

    int rc = nodus_client_ch_search(c, query, offset, limit, metas_out, count_out);
    nodus_singleton_release();
    return rc;
}

int nodus_ops_ch_post(const uint8_t channel_uuid[16],
                      const uint8_t post_uuid[16],
                      const uint8_t *body, size_t body_len,
                      uint64_t timestamp, const nodus_sig_t *sig,
                      uint64_t *received_at_out) {
    if (!g_ch_pool_initialized) return -1;

    nodus_ch_conn_t *conn = ch_pool_get_or_connect(channel_uuid);
    if (!conn) return -1;

    int rc = nodus_ch_conn_post(conn, channel_uuid, post_uuid,
                               body, body_len, timestamp, sig,
                               received_at_out);
    return rc;
}

int nodus_ops_ch_get_posts(const uint8_t channel_uuid[16],
                            uint64_t since_received_at, int max_count,
                            nodus_channel_post_t **posts_out,
                            size_t *count_out) {
    if (!g_ch_pool_initialized) return -1;

    nodus_ch_conn_t *conn = ch_pool_get_or_connect(channel_uuid);
    if (!conn) return -1;

    return nodus_ch_conn_get_posts(conn, channel_uuid,
                                    since_received_at, max_count,
                                    posts_out, count_out);
}

int nodus_ops_ch_subscribe(const uint8_t channel_uuid[16]) {
    if (!g_ch_pool_initialized) return -1;

    nodus_ch_conn_t *conn = ch_pool_get_or_connect(channel_uuid);
    if (!conn) return -1;

    return nodus_ch_conn_subscribe(conn, channel_uuid);
}

int nodus_ops_ch_unsubscribe(const uint8_t channel_uuid[16]) {
    if (!g_ch_pool_initialized) return -1;

    ch_pool_lock();
    int idx = ch_pool_find_locked(channel_uuid);
    if (idx < 0 || !g_ch_pool[idx].conn) {
        ch_pool_unlock();
        return -1;
    }
    nodus_ch_conn_t *conn = g_ch_pool[idx].conn;
    ch_pool_unlock();

    return nodus_ch_conn_unsubscribe(conn, channel_uuid);
}

void nodus_ops_ch_disconnect(const uint8_t channel_uuid[16]) {
    ch_pool_lock();
    int idx = ch_pool_find_locked(channel_uuid);
    if (idx >= 0) {
        if (g_ch_pool[idx].conn) {
            nodus_channel_close(g_ch_pool[idx].conn);
            free(g_ch_pool[idx].conn);
            g_ch_pool[idx].conn = NULL;
        }
        g_ch_pool[idx].active = false;
        QGP_LOG_INFO(LOG_TAG_CH, "Disconnected channel connection");
    }
    ch_pool_unlock();
}

/* ── Media Operations ─────────────────────────────────────────────── */

int nodus_ops_media_put(const uint8_t content_hash[64],
                        const uint8_t *data, size_t data_len,
                        uint8_t media_type, bool encrypted, uint32_t ttl,
                        uint32_t start_chunk,
                        nodus_ops_media_progress_cb progress_cb,
                        void *progress_user_data) {
    (void)content_hash; (void)data; (void)data_len; (void)media_type;
    (void)encrypted; (void)ttl; (void)start_chunk; (void)progress_cb;
    (void)progress_user_data;
    return ops_removed("nodus_ops_media_put");
}

int nodus_ops_media_get(const uint8_t content_hash[64],
                        uint8_t **data_out, size_t *data_len_out) {
    (void)content_hash;
    if (data_out) *data_out = NULL;
    if (data_len_out) *data_len_out = 0;
    return ops_removed("nodus_ops_media_get");
}

int nodus_ops_media_exists(const uint8_t content_hash[64], bool *exists) {
    (void)content_hash;
    if (exists) *exists = false;
    return ops_removed("nodus_ops_media_exists");
}
