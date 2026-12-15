/**
 * `nodus-cli evm code`: strict arguments and checked node-reported output.
 *
 * Requires the EVM build and its nodus-cli (CMake pins NODUS_CLI_PATH and
 * builds it first). No node, keys, shell, wallet or external fixture. Query
 * cases compile the production helper against stubs of the existing C SDK
 * calls. CLI refusal cases fork/exec the real executable. All temporary
 * streams are anonymous tmpfile() streams, closed on completion; no files,
 * processes or node state should remain. See README-evm-code.md before use.
 *
 * Proves exact JSON/text, full-width addresses/u64s, query order/arguments,
 * fail-closed chain/height/code checks, no report on failure, and reply frees
 * (link-time free interposition). The real executable must reject malformed
 * arguments with the specific parser error on stderr and empty stdout.
 *
 * False-pass limits: the SDK calls are stubbed, so this does NOT prove wire
 * decoding, node honesty, transport pinning, a multi-call snapshot, finality,
 * code/root cryptographic binding or HTLC security. The executable cases do
 * not test a successful live connection. A manually substituted stale CLI
 * would test stale dispatch. The free wrapper observes tracked SDK replies,
 * not arbitrary leaks in libraries or the child; use a sanitizer separately.
 */
#define _POSIX_C_SOURCE 200809L

#include "evm/evm_code_query.h"
#include "evm/evm.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef NODUS_CLI_PATH
#error "NODUS_CLI_PATH must name the built nodus-cli"
#endif

static int checks, failures;
#define CHECK(cond) do { \
    checks++; \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #cond); \
        failures++; \
    } \
} while (0)

static const char address[] =
    "1122334455667788" "99aabbccddeeff00"
    "1122334455667788" "99aabbccddeeffaa";
static const char chain[] =
    "3333333333333333333333333333333333333333333333333333333333333333";
static const char zero[] =
    "0000000000000000000000000000000000000000000000000000000000000000";
static const char id_hex[] =
    "0x1111111111111111111111111111111111111111111111111111111111111111"
    "1111111111111111111111111111111111111111111111111111111111111111";
static const char root_hex[] =
    "0x2222222222222222222222222222222222222222222222222222222222222222"
    "2222222222222222222222222222222222222222222222222222222222222222";

static struct {
    int chain_rc[2], code_rc, block_rc;
    bool has_chain[2];
    uint8_t chain_id[2][32];
    size_t code_len;
    bool null_code, allocate_empty;
    uint64_t code_height, block_height, tip, time_ms;
} reply;
static nodus_client_t client;
static nodus_evm_code_opts_t opts;
static int chain_calls, code_calls, block_calls, block_cleanup_calls;
static int code_frees, block_frees;
static void *tracked_code, *tracked_items;
static char trace[16];

void __real_free(void *p);
void __wrap_free(void *p) {
    if (p && p == tracked_code) { code_frees++; tracked_code = NULL; }
    if (p && p == tracked_items) { block_frees++; tracked_items = NULL; }
    __real_free(p);
}

static void note(char c) {
    size_t n = strlen(trace);
    CHECK(n + 1 < sizeof(trace));
    if (n + 1 < sizeof(trace)) { trace[n] = c; trace[n + 1] = '\0'; }
}

int nodus_client_dnac_chain_id32(nodus_client_t *c, bool *has,
                                 uint8_t out[32]) {
    CHECK(c == &client);
    CHECK(chain_calls < 2);
    note('C');
    if (chain_calls >= 2) return -90;
    int index = chain_calls++;
    *has = reply.has_chain[index];
    memcpy(out, reply.chain_id[index], 32);
    return reply.chain_rc[index];
}

int nodus_client_evm_code(nodus_client_t *c, const uint8_t addr[32],
                          uint8_t **code, size_t *len, uint64_t *height) {
    CHECK(c == &client);
    CHECK(!memcmp(addr, opts.address, 32));
    note('E');
    code_calls++;
    *len = reply.code_len;
    *height = reply.code_height;
    *code = NULL;
    if (!reply.null_code && (reply.code_len || reply.allocate_empty)) {
        size_t allocated = reply.code_len <= EVM_MAX_CODE_SIZE && reply.code_len
                         ? reply.code_len : 1;
        *code = malloc(allocated);
        CHECK(*code != NULL);
        if (*code) {
            static const uint8_t bytes[] = {0x60, 0x00, 0xff, 0x01};
            for (size_t i = 0; i < allocated; i++) (*code)[i] = bytes[i % 4];
            tracked_code = *code;
        }
    }
    return reply.code_rc;
}

int nodus_client_dnac_v3_block(nodus_client_t *c, uint64_t height,
                              uint32_t from_index, uint32_t budget,
                              nodus_dnac_v3_block_result_t *out) {
    CHECK(c == &client);
    CHECK(height == reply.code_height);
    CHECK(from_index == 0);
    CHECK(budget == NODUS_DNAC_V3_BLOCK_BUDGET_MIN);
    note('B');
    block_calls++;
    memset(out, 0, sizeof(*out));
    out->height = reply.block_height;
    out->tip = reply.tip;
    out->time_ms = reply.time_ms;
    memset(out->block_id, 0x11, 64);
    memset(out->global_root, 0x22, 64);
    /* Even errors may own partial replies. Pagination is irrelevant to
     * the block header; the helper must release this unused item page. */
    out->items = calloc(1, sizeof(*out->items));
    CHECK(out->items != NULL);
    tracked_items = out->items;
    out->count = 1;
    out->has_next = true;
    out->next_index = 1;
    return reply.block_rc;
}

void nodus_client_free_v3_block_result(nodus_dnac_v3_block_result_t *block) {
    block_cleanup_calls++;
    if (block) {
        free(block->items);
        memset(block, 0, sizeof(*block));
    }
}

static void reset(void) {
    CHECK(tracked_code == NULL);
    CHECK(tracked_items == NULL);
    memset(&reply, 0, sizeof(reply));
    memset(&client, 0, sizeof(client));
    reply.has_chain[0] = reply.has_chain[1] = true;
    memset(reply.chain_id, 0x33, sizeof(reply.chain_id));
    reply.code_len = 4;
    reply.code_height = reply.block_height = UINT64_C(9007199254740993);
    reply.tip = reply.code_height + 1;
    reply.time_ms = UINT64_MAX;
    chain_calls = code_calls = block_calls = block_cleanup_calls = 0;
    code_frees = block_frees = 0;
    trace[0] = '\0';
    const char *args[] = {address, "--json", "--chain-id", chain,
                          "--at-height", "9007199254740993"};
    char err[256];
    CHECK(nodus_evm_code_parse(6, args, &opts, err, sizeof(err)) == 0);
}

static char *query(bool success, const char *expected_trace, const char *error) {
    char *report = (char *)1;
    char err[256] = "uncleared";
    int rc = nodus_evm_code_query(&client, &opts, &report, err, sizeof(err));
    CHECK((rc == 0) == success);
    CHECK(!strcmp(trace, expected_trace));
    CHECK(block_cleanup_calls == 1);
    CHECK(tracked_code == NULL);
    CHECK(tracked_items == NULL);
    CHECK(code_frees == (code_calls && !reply.null_code &&
                         (reply.code_len || reply.allocate_empty) ? 1 : 0));
    CHECK(block_frees == (block_calls ? 1 : 0));
    if (success) {
        CHECK(report != NULL);
        CHECK(err[0] == '\0');
    } else {
        CHECK(report == NULL);
        CHECK(error && strstr(err, error) != NULL);
    }
    return report;
}

static void parser_tests(void) {
    struct bad_case { const char *args[8]; int argc; const char *error; } cases[] = {
        {{NULL}, 0, "address"},
        {{"--json"}, 1, "address"},
        {{"0x1111111111111111111111111111111111111111"}, 1, "32-byte"},
        {{"gg2233445566778899aabbccddeeff00112233445566778899aabbccddeeff00aa"}, 1, "32-byte"},
        {{address, address}, 2, "exactly one"},
        {{address, "--json", "--json"}, 3, "duplicate --json"},
        {{address, "--chain-id", chain, "--chain-id", chain}, 5, "duplicate --chain-id"},
        {{address, "--at-height", "1", "--at-height", "1"}, 5, "duplicate --at-height"},
        {{address, "--chain-id"}, 2, "needs"},
        {{address, "--chain-id", zero}, 3, "nonzero"},
        {{address, "--chain-id", "0123"}, 3, "32-byte"},
        {{address, "--chain-id", "--json"}, 3, "32-byte"},
        {{address, "--at-height"}, 2, "positive"},
        {{address, "--at-height", "0"}, 3, "positive"},
        {{address, "--at-height", "-1"}, 3, "positive"},
        {{address, "--at-height", "+1"}, 3, "positive"},
        {{address, "--at-height", " 1"}, 3, "positive"},
        {{address, "--at-height", "1x"}, 3, "positive"},
        {{address, "--at-height", "1.0"}, 3, "positive"},
        {{address, "--at-height", "18446744073709551616"}, 3, "positive"},
        {{address, "--at-height", ""}, 3, "positive"},
        {{address, "--keys", "/not/a/key"}, 3, "unsupported code option"},
        {{address, "--submit", "127.0.0.1:1"}, 3, "unsupported code option"},
        {{address, "--dry-run"}, 2, "unsupported code option"},
        {{address, "--value", "1"}, 3, "unsupported code option"},
        {{address, "--gas", "1"}, 3, "unsupported code option"},
        {{address, "--from-height", "1"}, 3, "unsupported code option"},
        {{address, "--json=true"}, 2, "unsupported code option"},
        {{address, "--"}, 2, "unsupported code option"}
    };
    char err[256];
    nodus_evm_code_opts_t parsed;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        CHECK(nodus_evm_code_parse(cases[i].argc, cases[i].args, &parsed,
                                   err, sizeof(err)) != 0);
        CHECK(strstr(err, cases[i].error) != NULL);
    }
    const char *valid[] = {"--json", address, "--at-height",
                           "18446744073709551615", "--chain-id", chain};
    CHECK(nodus_evm_code_parse(6, valid, &parsed, err, sizeof(err)) == 0);
    CHECK(parsed.json && parsed.has_height && parsed.has_chain_id);
    CHECK(parsed.at_height == UINT64_MAX);
    CHECK(parsed.address[0] == 0x11 && parsed.address[31] == 0xaa);
    const char *plain[] = {address};
    CHECK(nodus_evm_code_parse(1, plain, &parsed, err, sizeof(err)) == 0);
    CHECK(!parsed.json && !parsed.has_height && !parsed.has_chain_id);
    char prefixed[67];
    snprintf(prefixed, sizeof(prefixed), "0x%s", address);
    const char *prefix[] = {prefixed, "--chain-id",
        "0xAaBbCcDdAaBbCcDdAaBbCcDdAaBbCcDd"
        "AaBbCcDdAaBbCcDdAaBbCcDdAaBbCcDd"};
    CHECK(nodus_evm_code_parse(3, prefix, &parsed, err, sizeof(err)) == 0);
    CHECK(parsed.chain_id[0] == 0xaa && parsed.chain_id[31] == 0xdd);
    CHECK(parsed.address[0] == 0x11 && parsed.address[31] == 0xaa);
    CHECK(nodus_evm_code_parse(1, NULL, &parsed, err, sizeof(err)) != 0);
}

static void query_tests(void) {
    reset();
    char *report = query(true, "CEBC", NULL);
    char expected[2048];
    snprintf(expected, sizeof(expected),
        "{\"schema\":\"nodus/evm-code/v1\",\"address\":\"0x%s\","
        "\"chainId\":\"0x%s\",\"code\":\"0x6000ff01\",\"codeSize\":4,"
        "\"block\":{\"height\":\"9007199254740993\",\"id\":\"%s\","
        "\"globalRoot\":\"%s\",\"timeMs\":\"18446744073709551615\"},"
        "\"trust\":\"connected-node\",\"independentVerification\":false}\n",
        address, chain, id_hex, root_hex);
    CHECK(report && !strcmp(report, expected));
    free(report);

    reset(); opts.json = false;
    report = query(true, "CEBC", NULL);
    snprintf(expected, sizeof(expected),
        "schema: nodus/evm-code/v1\naddress: 0x%s\nchainId: 0x%s\n"
        "code: 0x6000ff01\ncodeSize: 4\nblock.height: 9007199254740993\n"
        "block.id: %s\nblock.globalRoot: %s\nblock.timeMs: 18446744073709551615\n"
        "trust: connected-node\nindependentVerification: false\n"
        "Code and block metadata are reported by the connected node; "
        "no independent verification or atomic snapshot.\n"
        "globalRoot is the post-block state root, not this header's AppHash.\n",
        address, chain, id_hex, root_hex);
    CHECK(report && !strcmp(report, expected)); free(report);

    for (int allocated = 0; allocated < 2; allocated++) {
        reset(); reply.code_len = 0; reply.allocate_empty = allocated != 0;
        report = query(true, "CEBC", NULL);
        CHECK(report && strstr(report, "\"code\":\"0x\",\"codeSize\":0,"));
        free(report);
    }
    reset(); reply.code_len = EVM_MAX_CODE_SIZE;
    report = query(true, "CEBC", NULL);
    const char *code = report ? strstr(report, "\"code\":\"0x") : NULL;
    CHECK(code != NULL);
    if (code) {
        code += strlen("\"code\":\"0x");
        const char *end = strchr(code, '"');
        CHECK(end && (size_t)(end - code) == 2 * EVM_MAX_CODE_SIZE);
        CHECK(!memcmp(code, "6000ff01", 8));
        CHECK(end && !memcmp(end - 8, "6000ff01", 8));
        CHECK(end && strstr(end, "\"codeSize\":24576,") != NULL);
    }
    free(report);
    reset(); opts.has_chain_id = opts.has_height = false;
    reply.code_height = reply.block_height = reply.tip = UINT64_MAX;
    report = query(true, "CEBC", NULL);
    CHECK(report && strstr(report, "\"height\":\"18446744073709551615\""));
    free(report);

    reset(); reply.chain_rc[0] = -7;
    free(query(false, "C", "initial chain identity query failed (-7)"));
    reset(); reply.has_chain[0] = false;
    free(query(false, "C", "nonzero chain identity"));
    reset(); memset(reply.chain_id[0], 0, 32);
    free(query(false, "C", "nonzero chain identity"));
    reset(); opts.chain_id[31] ^= 1;
    free(query(false, "C", "differs from --chain-id"));
    reset(); reply.code_rc = -8;
    free(query(false, "CE", "evm_code query failed (-8)"));
    reset(); reply.code_rc = -8; reply.code_len = 0;
    free(query(false, "CE", "evm_code query failed (-8)"));
    reset(); reply.null_code = true;
    free(query(false, "CE", "malformed or oversized"));
    reset(); reply.code_len = EVM_MAX_CODE_SIZE + 1;
    free(query(false, "CE", "malformed or oversized"));
    reset(); reply.code_len = SIZE_MAX;
    free(query(false, "CE", "malformed or oversized"));
    reset(); reply.code_height = 0; opts.has_height = false;
    free(query(false, "CE", "code height is zero"));
    reset(); opts.at_height++;
    free(query(false, "CE", "current-height assertion"));
    reset(); reply.block_rc = -9;
    free(query(false, "CEB", "block metadata query failed (-9)"));
    reset(); reply.block_height++;
    free(query(false, "CEB", "does not match"));
    reset(); reply.tip = reply.code_height - 1;
    free(query(false, "CEB", "does not match"));
    reset(); reply.chain_rc[1] = -10;
    free(query(false, "CEBC", "final chain identity query failed (-10)"));
    reset(); reply.has_chain[1] = false;
    free(query(false, "CEBC", "missing, zero or changed"));
    reset(); memset(reply.chain_id[1], 0, 32);
    free(query(false, "CEBC", "missing, zero or changed"));
    reset(); reply.chain_id[1][31] ^= 1;
    free(query(false, "CEBC", "missing, zero or changed"));
    reset(); opts.has_chain_id = false; reply.chain_id[1][0] ^= 1;
    free(query(false, "CEBC", "missing, zero or changed"));
}

/* Specific parser diagnostics distinguish the intended refusal from an
 * unrelated connection/identity failure. Output goes to anonymous files to
 * avoid pipe deadlocks; CTest's timeout also bounds a broken child dispatch. */
static void cli_refusal(const char *arg1, const char *arg2, const char *arg3,
                        const char *expected_error) {
    FILE *out = tmpfile(), *err = tmpfile();
    CHECK(out && err);
    if (!out || !err) {
        if (out) fclose(out);
        if (err) fclose(err);
        return;
    }
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        if (dup2(fileno(out), STDOUT_FILENO) < 0 ||
            dup2(fileno(err), STDERR_FILENO) < 0) _exit(126);
        fclose(out); fclose(err);
        char *const args[] = {(char *)NODUS_CLI_PATH, "-s", "127.0.0.1",
            "-p", "1", "evm", "code", (char *)arg1,
            (char *)arg2, (char *)arg3, NULL};
        execv(NODUS_CLI_PATH, args);
        _exit(127);
    }
    if (pid > 0) {
        int status = 0;
        pid_t waited;
        do { waited = waitpid(pid, &status, 0); } while (waited < 0 && errno == EINTR);
        CHECK(waited == pid);
        CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 1);
        CHECK(fseek(out, 0, SEEK_END) == 0 && ftell(out) == 0);
        rewind(err);
        char diagnostics[8192];
        size_t n = fread(diagnostics, 1, sizeof(diagnostics) - 1, err);
        diagnostics[n] = '\0';
        CHECK(strstr(diagnostics, expected_error) != NULL);
        CHECK(strstr(diagnostics, "client connect") == NULL);
    }
    fclose(out); fclose(err);
}

int main(void) {
    parser_tests();
    query_tests();
    cli_refusal(NULL, NULL, NULL, "evm code: code needs a 32-byte EVM address");
    cli_refusal("1111111111111111111111111111111111111111", NULL, NULL,
                "evm code: code needs a valid 32-byte EVM address");
    cli_refusal(address, "--json", "--json", "evm code: duplicate --json");
    cli_refusal(address, "--submit", "127.0.0.1:1",
                "evm code: unsupported code option: --submit");
    cli_refusal(address, "--chain-id", "1234",
                "evm code: --chain-id needs a nonzero 32-byte hex value");
    cli_refusal(address, "--at-height", "18446744073709551616",
                "evm code: --at-height needs a positive decimal uint64");
    printf("evm code: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
