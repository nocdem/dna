#include "evm_code_query.h"
#include "client/nodus_evm_abi.h"
#include "evm/evm.h"

#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int refuse(char *err, size_t size, const char *fmt, ...) {
    if (err && size) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(err, size, fmt, ap);
        va_end(ap);
    }
    return -1;
}

static bool nonzero(const uint8_t *p, size_t size) {
    uint8_t any = 0;
    for (size_t i = 0; i < size; i++) any |= p[i];
    return any != 0;
}

static int positive_u64(const char *s, uint64_t *out) {
    uint64_t n = 0;
    if (!s || !*s) return -1;
    for (; *s; s++) {
        if (*s < '0' || *s > '9') return -1;
        unsigned digit = (unsigned)(*s - '0');
        if (n > (UINT64_MAX - digit) / 10) return -1;
        n = n * 10 + digit;
    }
    if (!n) return -1;
    *out = n;
    return 0;
}

int nodus_evm_code_parse(int argc, const char *const *argv,
                         nodus_evm_code_opts_t *opts,
                         char *err, size_t err_size) {
    if (err && err_size) err[0] = '\0';
    if (!opts || argc < 0 || (argc && !argv))
        return refuse(err, err_size, "invalid code arguments");
    memset(opts, 0, sizeof(*opts));
    bool has_address = false;
    for (int i = 0; i < argc; i++) {
        const char *arg = argv[i];
        if (!arg) return refuse(err, err_size, "invalid code argument");
        if (!strcmp(arg, "--json")) {
            if (opts->json) return refuse(err, err_size, "duplicate --json");
            opts->json = true;
        } else if (!strcmp(arg, "--chain-id")) {
            if (opts->has_chain_id)
                return refuse(err, err_size, "duplicate --chain-id");
            if (++i == argc || !argv[i])
                return refuse(err, err_size, "--chain-id needs 64 hex digits");
            size_t len = 0;
            if (nodus_evm_hex_bytes(argv[i], opts->chain_id, 32, &len) != 0 ||
                len != 32 || !nonzero(opts->chain_id, 32))
                return refuse(err, err_size,
                              "--chain-id needs a nonzero 32-byte hex value");
            opts->has_chain_id = true;
        } else if (!strcmp(arg, "--at-height")) {
            if (opts->has_height)
                return refuse(err, err_size, "duplicate --at-height");
            if (++i == argc || positive_u64(argv[i], &opts->at_height) != 0)
                return refuse(err, err_size,
                              "--at-height needs a positive decimal uint64");
            opts->has_height = true;
        } else if (arg[0] == '-') {
            return refuse(err, err_size, "unsupported code option: %s", arg);
        } else {
            if (has_address)
                return refuse(err, err_size, "code takes exactly one address");
            if (nodus_evm_addr_parse(arg, opts->address) != 0)
                return refuse(err, err_size, "code needs a valid 32-byte EVM address");
            has_address = true;
        }
    }
    if (!has_address)
        return refuse(err, err_size, "code needs a 32-byte EVM address");
    return 0;
}

/* out needs 2 * size + 3 bytes, including the 0x prefix and terminator. */
static void hex_string(const uint8_t *p, size_t size, char *out) {
    static const char digits[] = "0123456789abcdef";
    out[0] = '0'; out[1] = 'x';
    for (size_t i = 0; i < size; i++) {
        out[2 + 2 * i] = digits[p[i] >> 4];
        out[3 + 2 * i] = digits[p[i] & 15];
    }
    out[2 + 2 * size] = '\0';
}

int nodus_evm_code_query(nodus_client_t *client,
                         const nodus_evm_code_opts_t *opts,
                         char **report_out, char *err, size_t err_size) {
    if (err && err_size) err[0] = '\0';
    if (report_out) *report_out = NULL;
    if (!client || !opts || !report_out)
        return refuse(err, err_size, "invalid code query arguments");

    uint8_t chain_before[32] = {0}, chain_after[32] = {0};
    bool has_chain = false;
    uint8_t *code = NULL;
    size_t code_len = 0;
    uint64_t code_height = 0;
    nodus_dnac_v3_block_result_t block = {0};
    char *code_hex = NULL, *report = NULL;
    int result = -1;
    int rc = nodus_client_dnac_chain_id32(client, &has_chain, chain_before);
    if (rc != 0) {
        refuse(err, err_size, "initial chain identity query failed (%d)", rc);
        goto done;
    }
    if (!has_chain || !nonzero(chain_before, 32)) {
        refuse(err, err_size, "node did not report a nonzero chain identity");
        goto done;
    }
    if (opts->has_chain_id && memcmp(opts->chain_id, chain_before, 32)) {
        refuse(err, err_size, "node chain identity differs from --chain-id");
        goto done;
    }
    rc = nodus_client_evm_code(client, opts->address, &code, &code_len,
                               &code_height);
    if (rc != 0) {
        refuse(err, err_size, "evm_code query failed (%d)", rc);
        goto done;
    }
    if (code_len > EVM_MAX_CODE_SIZE || (code_len && !code)) {
        refuse(err, err_size, "node returned malformed or oversized runtime code");
        goto done;
    }
    if (!code_height || (opts->has_height && code_height != opts->at_height)) {
        refuse(err, err_size, "code height is zero or differs from --at-height "
                "(current-height assertion, not a historical read)");
        goto done;
    }
    rc = nodus_client_dnac_v3_block(client, code_height, 0,
                                    NODUS_DNAC_V3_BLOCK_BUDGET_MIN, &block);
    if (rc != 0) {
        refuse(err, err_size, "block metadata query failed (%d)", rc);
        goto done;
    }
    if (block.height != code_height || block.tip < code_height) {
        refuse(err, err_size, "block metadata does not match the code height");
        goto done;
    }
    has_chain = false;
    rc = nodus_client_dnac_chain_id32(client, &has_chain, chain_after);
    if (rc != 0) {
        refuse(err, err_size, "final chain identity query failed (%d)", rc);
        goto done;
    }
    if (!has_chain || !nonzero(chain_after, 32) ||
        memcmp(chain_before, chain_after, 32)) {
        refuse(err, err_size, "node chain identity missing, zero or changed during read");
        goto done;
    }

    char address_hex[67], chain_hex[67], block_hex[131], root_hex[131];
    hex_string(opts->address, 32, address_hex);
    hex_string(chain_before, 32, chain_hex);
    hex_string(block.block_id, 64, block_hex);
    hex_string(block.global_root, 64, root_hex);
    code_hex = malloc(2 * code_len + 3);
    /* The runtime code bound above also bounds both output allocations. */
    size_t capacity = 2 * code_len + 1536;
    report = malloc(capacity);
    if (!code_hex || !report) {
        refuse(err, err_size, "out of memory building code report");
        goto done;
    }
    hex_string(code, code_len, code_hex);
    int n;
    if (opts->json) {
        n = snprintf(report, capacity,
            "{\"schema\":\"nodus/evm-code/v1\",\"address\":\"%s\","
            "\"chainId\":\"%s\",\"code\":\"%s\",\"codeSize\":%zu,"
            "\"block\":{\"height\":\"%" PRIu64 "\",\"id\":\"%s\","
            "\"globalRoot\":\"%s\",\"timeMs\":\"%" PRIu64 "\"},"
            "\"trust\":\"connected-node\",\"independentVerification\":false}\n",
            address_hex, chain_hex, code_hex, code_len, block.height,
            block_hex, root_hex, block.time_ms);
    } else {
        n = snprintf(report, capacity,
            "schema: nodus/evm-code/v1\naddress: %s\nchainId: %s\n"
            "code: %s\ncodeSize: %zu\nblock.height: %" PRIu64 "\n"
            "block.id: %s\nblock.globalRoot: %s\nblock.timeMs: %" PRIu64 "\n"
            "trust: connected-node\nindependentVerification: false\n"
            "Code and block metadata are reported by the connected node; "
            "no independent verification or atomic snapshot.\n"
            "globalRoot is the post-block state root, not this header's AppHash.\n",
            address_hex, chain_hex, code_hex, code_len, block.height,
            block_hex, root_hex, block.time_ms);
    }
    if (n < 0 || (size_t)n >= capacity) {
        refuse(err, err_size, "could not format complete code report");
        goto done;
    }
    *report_out = report;
    report = NULL;
    result = 0;
done:
    free(code);
    nodus_client_free_v3_block_result(&block);
    free(code_hex);
    free(report);
    return result;
}
