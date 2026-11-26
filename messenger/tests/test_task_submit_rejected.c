/*
 * test_task_submit_rejected.c — a task the full queue rejects must not leak
 * or double-free the heap parameters its submitter handed over.
 *
 * What it proves:
 *   - dna_submit_task returns DNA_REQUEST_ID_INVALID once the task queue
 *     holds DNA_TASK_QUEUE_SIZE - 1 tasks, and frees the rejected task's
 *     heap parameters (a TASK_LOAD_IDENTITY password copy here).
 *   - dna_engine_debug_log_send on a full queue returns INVALID and its
 *     log body is freed exactly once (the wrapper no longer frees it a
 *     second time after dna_submit_task did).
 *   - The same holds for the two batch requests whose UUID arrays are
 *     heap copies (wall engagement, channel get-batch), which the cleanup
 *     function previously did not know about.
 *   - Accepted tasks keep their parameters until a worker-style pop frees
 *     them, and dna_stop_workers frees the parameters of tasks still
 *     queued when the workers leave.
 *
 * How it detects the defect: the test is built with AddressSanitizer
 * (tests/CMakeLists.txt). Before the fix the rejected password copy leaks
 * and LeakSanitizer fails the run at exit; a second free of the debug-log
 * body is reported as a double free. Under a build without ASan the leak
 * would go unseen and only the return values are checked — that is the
 * way this test can falsely pass.
 *
 * Setup: a zeroed engine with only its task mutex, condition and queue
 * initialised. No worker threads, identity, database, network or files.
 * The engine structure layout depends on NDEBUG; tests/CMakeLists.txt
 * defines NDEBUG for this target when the library build is a release
 * type, so the layout matches libdna. Leaves nothing behind.
 * Compile flags: none beyond the test build defaults. Environment: none.
 */
#include "dna/dna_engine.h"
#include "src/api/dna_engine_internal.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { fprintf(stderr, "FAIL: %s\n", msg); failures++; } \
    else { printf("PASS: %s\n", msg); } \
} while (0)

static void unused_cb(dna_request_id_t id, int error, void *user_data) {
    (void)id; (void)error; (void)user_data;
}

static void unused_engagement_cb(dna_request_id_t id, int error,
                                 dna_wall_engagement_t *e, int n, void *u) {
    (void)id; (void)error; (void)e; (void)n; (void)u;
}

static void unused_channels_cb(dna_request_id_t id, int error,
                               dna_channel_info_t *c, int n, void *u) {
    (void)id; (void)error; (void)c; (void)n; (void)u;
}

static dna_request_id_t submit_load(dna_engine_t *engine) {
    dna_task_params_t params;
    memset(&params, 0, sizeof(params));
    strncpy(params.load_identity.fingerprint, "00", 128);
    params.load_identity.password = strdup("test-only-password");
    if (!params.load_identity.password) return DNA_REQUEST_ID_INVALID;
    dna_task_callback_t cb = { .completion = unused_cb };
    return dna_submit_task(engine, TASK_LOAD_IDENTITY, &params, cb, NULL);
}

int main(void) {
    dna_engine_t *engine = calloc(1, sizeof(*engine));
    if (!engine) { fprintf(stderr, "FAIL: calloc engine\n"); return 1; }
    pthread_mutex_init(&engine->task_mutex, NULL);
    pthread_cond_init(&engine->task_cond, NULL);
    dna_task_queue_init(&engine->task_queue);

    /* Fill the queue: a ring of DNA_TASK_QUEUE_SIZE holds SIZE - 1 tasks. */
    int accepted = 0;
    for (int i = 0; i < DNA_TASK_QUEUE_SIZE - 1; i++) {
        if (submit_load(engine) != DNA_REQUEST_ID_INVALID) accepted++;
    }
    CHECK(accepted == DNA_TASK_QUEUE_SIZE - 1, "queue accepts SIZE - 1 tasks");

    CHECK(submit_load(engine) == DNA_REQUEST_ID_INVALID,
          "full queue rejects a load-identity task (its password copy is freed)");

    char receiver[129];
    memset(receiver, 'a', 128);
    receiver[128] = '\0';
    const uint8_t body[16] = { 1, 2, 3 };
    CHECK(dna_engine_debug_log_send(engine, receiver, body, sizeof(body), NULL,
                                    unused_cb, NULL) == DNA_REQUEST_ID_INVALID,
          "full queue rejects a debug-log task (its body is freed once)");

    const char *uuids[2] = { "11111111-1111-1111-1111-111111111111",
                             "22222222-2222-2222-2222-222222222222" };
    CHECK(dna_engine_wall_get_engagement(engine, uuids, 2, unused_engagement_cb,
                                         NULL) == DNA_REQUEST_ID_INVALID,
          "full queue rejects a wall-engagement task (its UUID copies are freed)");
    CHECK(dna_engine_channel_get_batch(engine, uuids, 2, unused_channels_cb,
                                       NULL) == DNA_REQUEST_ID_INVALID,
          "full queue rejects a channel-batch task (its UUID copies are freed)");

    /* Drain like a worker: every accepted task still owns its password. */
    int drained = 0;
    dna_task_t task;
    pthread_mutex_lock(&engine->task_mutex);
    while (dna_task_queue_pop(&engine->task_queue, &task)) {
        if (task.type == TASK_LOAD_IDENTITY && task.params.load_identity.password &&
            strcmp(task.params.load_identity.password, "test-only-password") == 0)
            drained++;
        dna_free_task_params(&task);
    }
    pthread_mutex_unlock(&engine->task_mutex);
    CHECK(drained == DNA_TASK_QUEUE_SIZE - 1, "accepted tasks keep their parameters");

    /* Tasks still queued when the workers leave: dna_stop_workers frees them.
     * No real threads: an empty worker array makes it skip the joins. */
    int requeued = 0;
    for (int i = 0; i < 10; i++)
        if (submit_load(engine) != DNA_REQUEST_ID_INVALID) requeued++;
    if (dna_engine_wall_get_engagement(engine, uuids, 2, unused_engagement_cb,
                                       NULL) != DNA_REQUEST_ID_INVALID) requeued++;
    CHECK(requeued == 11, "queue accepts tasks again after draining");
    engine->worker_threads = calloc(1, sizeof(pthread_t));
    engine->worker_count = 0;
    dna_stop_workers(engine);
    CHECK(dna_task_queue_empty(&engine->task_queue),
          "dna_stop_workers empties the queue (queued parameters are freed)");

    pthread_cond_destroy(&engine->task_cond);
    pthread_mutex_destroy(&engine->task_mutex);
    free(engine);

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    printf("All task-submit rejection checks passed\n");
    return 0;
}
