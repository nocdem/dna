/**
 * Nodus Connect — lost memory is seen in one place.
 *
 * json-c drops a value or the end of a text without a word when an allocation
 * fails, and so may other code under the messages core. A shortened list or
 * text must reach neither the network (a stored contact list with people
 * missing) nor the page (a request box with entries missing). So every failed
 * request for memory is counted, and the two places where something leaves a
 * call compare the count with the one at the call's start:
 *   nc_put (nc_read.c)          stores nothing, NC_ERR_INTERNAL;
 *   set_result (nc_wasm.c)      "Out of memory." instead of a result (the
 *                               answer of a request write counts from where the
 *                               write is decided: nc_wasm.c req_answer);
 * and nc_profile_check tells a refused record from a check that had no memory.
 *
 * In the browser module nc_memory.c defines malloc, calloc and realloc over
 * Emscripten's own (emscripten/heap.h: an application may replace them), so
 * the wallet's calls, json-c, OpenSSL and the page's _malloc all count. A
 * native build keeps its C library's; the count then stays 0 unless the
 * program reports failures itself (tests/test_nc_memory.c does).
 */
#ifndef NC_MEMORY_H
#define NC_MEMORY_H

/** The failed requests for memory since the program started (it only grows). */
unsigned long nc_memory_failures(void);

/** One more. For a program that has its own allocator, and for code that got
 *  "no" from a library which allocates. */
void nc_memory_failed(void);

#endif /* NC_MEMORY_H */
