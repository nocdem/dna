#!/usr/bin/env python3
"""Offline reference-balance regression for the actual presence-query body.

The client and allocator are fakes; this does not exercise networking, singleton
concurrency, cryptographic verification, or the full Messenger build.
"""
import os
from pathlib import Path
import subprocess
import tempfile


SOURCE = Path(__file__).resolve().parents[1] / "dht/shared/nodus_ops.c"
PRELUDE = r"""
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef struct { uint8_t bytes[64]; } nodus_key_t;
typedef struct { int unused; } nodus_client_t;
typedef struct { nodus_key_t fp; uint64_t last_seen; } entry_t;
typedef struct {
    int online_count, offline_seen_count;
    entry_t entries[1], offline_seen[1];
} nodus_presence_result_t;
#define NODUS_PRESENCE_MAX_QUERY 128
static nodus_client_t client;
static int refs, queries, scenario;
static nodus_client_t *nodus_singleton_get(void) {
    if (scenario == 0) return NULL;
    refs++;
    return &client;
}
static void nodus_singleton_release(void) { refs--; }
static bool nodus_client_is_ready(nodus_client_t *c) {
    (void)c; return scenario != 1;
}
static void *fake_calloc(size_t n, size_t s) {
    return scenario == 2 ? NULL : calloc(n, s);
}
static int nodus_key_cmp(const nodus_key_t *a, const nodus_key_t *b) {
    return memcmp(a, b, sizeof(*a));
}
static int nodus_client_presence_query(nodus_client_t *c,
        const nodus_key_t *fps, int count, nodus_presence_result_t *r) {
    (void)c; (void)count; queries++;
    memset(r, 0, sizeof(*r));
    if (scenario == 6) return -1;
    r->online_count = 1;
    r->entries[0].fp = fps[0];
    r->entries[0].last_seen = 123;
    return 0;
}
static void nodus_client_free_presence_result(nodus_presence_result_t *r) {
    (void)r;
}
#define calloc fake_calloc
"""
MAIN = r"""
#undef calloc
int main(void) {
    char valid[129], invalid[129];
    memset(valid, 'a', 128); valid[128] = 0;
    memcpy(invalid, valid, sizeof(valid)); invalid[0] = 'z';
    const char *names[] = {"no-client", "not-ready", "allocation-failure",
        "null-fingerprint", "short-fingerprint", "invalid-hex",
        "rpc-failure", "success", "optional-last-seen", "invalid-count"};
    int failures = 0;
    for (scenario = 0; scenario < 10; scenario++) {
        refs = queries = 0;
        const char *fp = scenario == 3 ? NULL :
            scenario == 4 ? "short" : scenario == 5 ? invalid : valid;
        bool online = false;
        uint64_t seen = 0;
        int rc = nodus_ops_presence_query(&fp, scenario == 9 ? 0 : 1,
                                         &online, scenario == 8 ? NULL : &seen);
        bool success = scenario == 7 || scenario == 8;
        bool ok = refs == 0 && rc == (success ? 1 : -1) &&
            queries == (scenario >= 6 && scenario <= 8 ? 1 : 0) &&
            (!success || online) && (scenario != 7 || seen == 123);
        printf("%s %s refs=%d rc=%d queries=%d\n", ok ? "PASS" : "FAIL",
               names[scenario], refs, rc, queries);
        failures += !ok;
    }
    return failures ? 1 : 0;
}
"""


def main():
    source = SOURCE.read_text()
    start = source.index("int nodus_ops_presence_query(")
    end = source.index("\n/* ── Utility", start)
    body = source[start:end]
    with tempfile.TemporaryDirectory(prefix="dna-presence-reference-") as tmp:
        path = Path(tmp)
        cfile = path / "test.c"
        binary = path / "test"
        cfile.write_text(PRELUDE + body + MAIN)
        subprocess.run([os.environ.get("CC", "cc"), "-std=c11", "-Wall",
                        "-Wextra", "-Werror", str(cfile), "-o", str(binary)],
                       check=True)
        return subprocess.run([str(binary)], check=False).returncode


if __name__ == "__main__":
    raise SystemExit(main())
