/**
 * Exercise the real engine task queue through the public asynchronous API.
 * Eight producers submit 64 requests to the actual worker pool. With no
 * identity loaded, get_contacts completes with NO_IDENTITY before any contact
 * database or network work. Each accepted request must complete exactly once,
 * with its own request ID and user data, including across a second batch.
 *
 * This checks request delivery through the mutex-protected queue. It does not
 * claim that the debug last-submitter assertion proves mutex ownership.
 */
#define _XOPEN_SOURCE 700

#include "dna/dna_engine.h"

#include <errno.h>
#include <ftw.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define PRODUCERS 8
#define REQUESTS_PER_PRODUCER 8
#define REQUESTS (PRODUCERS * REQUESTS_PER_PRODUCER)

typedef struct batch batch_t;

typedef struct {
    batch_t *batch;
    dna_request_id_t submitted_id;
    dna_request_id_t callback_id;
    unsigned calls;
    bool valid_result;
} request_t;

struct batch {
    dna_engine_t *engine;
    pthread_mutex_t mutex;
    pthread_cond_t condition;
    bool start;
    unsigned completed;
    request_t requests[REQUESTS];
};

typedef struct {
    batch_t *batch;
    unsigned first;
} producer_t;

static void contacts_done(dna_request_id_t id, int error,
                          dna_contact_t *contacts, int count, void *user_data) {
    request_t *request = user_data;
    batch_t *batch = request->batch;
    pthread_mutex_lock(&batch->mutex);
    request->calls++;
    request->callback_id = id;
    request->valid_result = error == DNA_ENGINE_ERROR_NO_IDENTITY &&
                            contacts == NULL && count == 0;
    if (request->calls == 1) batch->completed++;
    pthread_cond_broadcast(&batch->condition);
    pthread_mutex_unlock(&batch->mutex);
    dna_free_contacts(contacts, count);
}

static void *produce(void *arg) {
    producer_t *producer = arg;
    batch_t *batch = producer->batch;
    pthread_mutex_lock(&batch->mutex);
    while (!batch->start)
        pthread_cond_wait(&batch->condition, &batch->mutex);
    pthread_mutex_unlock(&batch->mutex);

    for (unsigned i = producer->first;
         i < producer->first + REQUESTS_PER_PRODUCER; i++) {
        request_t *request = &batch->requests[i];
        request->submitted_id = dna_engine_get_contacts(
            batch->engine, contacts_done, request);
    }
    return NULL;
}

static int run_batch(batch_t *batch, dna_request_id_t *previous_max) {
    pthread_t threads[PRODUCERS];
    producer_t producers[PRODUCERS];
    unsigned started = 0;
    int failed = 0;

    for (unsigned i = 0; i < REQUESTS; i++)
        batch->requests[i].batch = batch;
    for (unsigned i = 0; i < PRODUCERS; i++) {
        producers[i] = (producer_t){ .batch = batch,
                                    .first = i * REQUESTS_PER_PRODUCER };
        if (pthread_create(&threads[i], NULL, produce, &producers[i]) != 0) {
            fprintf(stderr, "Cannot start producer %u\n", i);
            failed = 1;
            break;
        }
        started++;
    }
    pthread_mutex_lock(&batch->mutex);
    batch->start = true;
    pthread_cond_broadcast(&batch->condition);
    pthread_mutex_unlock(&batch->mutex);
    for (unsigned i = 0; i < started; i++) pthread_join(threads[i], NULL);

    unsigned accepted = 0;
    dna_request_id_t maximum = *previous_max;
    for (unsigned i = 0; i < REQUESTS; i++) {
        dna_request_id_t id = batch->requests[i].submitted_id;
        if (id != 0) accepted++;
        if (id == 0 || id <= *previous_max) failed = 1;
        if (id > maximum) maximum = id;
        for (unsigned j = 0; j < i; j++)
            if (id == batch->requests[j].submitted_id) failed = 1;
    }

    struct timespec deadline;
    clock_gettime(CLOCK_MONOTONIC, &deadline);
    deadline.tv_sec += 10;
    pthread_mutex_lock(&batch->mutex);
    int wait_rc = 0;
    while (batch->completed < accepted && wait_rc == 0)
        wait_rc = pthread_cond_timedwait(&batch->condition, &batch->mutex,
                                         &deadline);
    for (unsigned i = 0; i < REQUESTS; i++) {
        request_t *request = &batch->requests[i];
        if (request->calls != 1 || !request->valid_result ||
            request->callback_id != request->submitted_id) {
            fprintf(stderr, "Request %u: calls=%u, ID match=%d, result valid=%d\n",
                    i, request->calls,
                    request->callback_id == request->submitted_id,
                    request->valid_result);
            failed = 1;
        }
    }
    fprintf(stderr, "Queue batch: %u/%u accepted, %u unique callbacks%s\n",
            accepted, REQUESTS, batch->completed,
            wait_rc == ETIMEDOUT ? " (deadline exceeded)" : "");
    if (wait_rc != 0) failed = 1;
    pthread_mutex_unlock(&batch->mutex);
    *previous_max = maximum;
    return failed;
}

static int remove_entry(const char *path, const struct stat *st,
                         int type, struct FTW *info) {
    (void)st;
    (void)type;
    (void)info;
    return remove(path);
}

int main(void) {
    char directory[] = "/tmp/dna-queue-contract-XXXXXX";
    if (!mkdtemp(directory)) return 1;
    dna_engine_t *engine = dna_engine_create(directory);
    if (!engine) {
        nftw(directory, remove_entry, 16, FTW_DEPTH | FTW_PHYS);
        return 1;
    }

    batch_t batches[2] = {0};
    unsigned initialized = 0;
    int failed = 0;
    dna_request_id_t previous_max = 0;
    for (unsigned i = 0; i < 2; i++) {
        batch_t *batch = &batches[i];
        batch->engine = engine;
        pthread_condattr_t attr;
        if (pthread_mutex_init(&batch->mutex, NULL) != 0) { failed = 1; break; }
        if (pthread_condattr_init(&attr) != 0) {
            pthread_mutex_destroy(&batch->mutex);
            failed = 1;
            break;
        }
        int rc = pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
        if (rc == 0) rc = pthread_cond_init(&batch->condition, &attr);
        pthread_condattr_destroy(&attr);
        if (rc != 0) {
            pthread_mutex_destroy(&batch->mutex);
            failed = 1;
            break;
        }
        initialized++;
        if (run_batch(batch, &previous_max) != 0) { failed = 1; break; }
    }

    /* Keep callback storage alive until all actual workers have joined. */
    dna_engine_destroy(engine);
    for (unsigned i = 0; i < initialized; i++) {
        for (unsigned j = 0; j < REQUESTS; j++)
            if (batches[i].requests[j].calls != 1) failed = 1;
        pthread_cond_destroy(&batches[i].condition);
        pthread_mutex_destroy(&batches[i].mutex);
    }
    if (nftw(directory, remove_entry, 16, FTW_DEPTH | FTW_PHYS) != 0) failed = 1;
    fprintf(stderr, "%s: real concurrent task submissions and callbacks\n",
            failed ? "FAIL" : "PASS");
    return failed ? 1 : 0;
}
