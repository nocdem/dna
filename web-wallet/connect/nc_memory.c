/** Nodus Connect — see nc_memory.h. */
#include "nc_memory.h"

static unsigned long g_failures;

unsigned long nc_memory_failures(void) { return g_failures; }
void nc_memory_failed(void) { g_failures++; }

#ifdef __EMSCRIPTEN__
#include <emscripten/heap.h>
#include <stddef.h>

#ifdef NODUS_SEND_TEST_FIXED_RANDOM
/* TEST ONLY (the parity build's test module, test/connect-memory-wasm.test.js):
 * the request after `n` more ones fails, once; negative = none. */
static int g_fail_in = -1;
void nc_test_fail_malloc(int n);
void nc_test_fail_malloc(int n) { g_fail_in = n; }
int nc_test_memory_failures(void);
int nc_test_memory_failures(void) { return (int)g_failures; }
static int fail_now(void) {
    if (g_fail_in < 0 || g_fail_in-- > 0) return 0;
    nc_memory_failed();
    return 1;
}
#else
static int fail_now(void) { return 0; }
#endif

/* A request for 0 bytes that answers NULL is no failure. */
void *malloc(size_t n) {
    if (fail_now()) return NULL;
    void *p = emscripten_builtin_malloc(n);
    if (!p && n) nc_memory_failed();
    return p;
}

void *calloc(size_t n, size_t size) {
    if (fail_now()) return NULL;
    void *p = emscripten_builtin_calloc(n, size);
    if (!p && n && size) nc_memory_failed();
    return p;
}

void *realloc(void *old, size_t n) {
    if (fail_now()) return NULL;
    void *p = emscripten_builtin_realloc(old, n);
    if (!p && n) nc_memory_failed();
    return p;
}

void free(void *p) { emscripten_builtin_free(p); }
#endif
