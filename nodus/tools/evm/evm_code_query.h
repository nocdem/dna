/**
 * `nodus-cli evm code`: strict arguments and one connected node's code report.
 * This is a CLI helper, not a new RPC or independent state verifier.
 */
#ifndef NODUS_EVM_CODE_QUERY_H
#define NODUS_EVM_CODE_QUERY_H

#include "nodus/nodus.h"

typedef struct {
    uint8_t address[32];
    uint8_t chain_id[32];
    uint64_t at_height;
    bool has_chain_id;
    bool has_height;
    bool json;
} nodus_evm_code_opts_t;

/* argv contains only the arguments AFTER `evm code`. No I/O. */
int nodus_evm_code_parse(int argc, const char *const *argv,
                         nodus_evm_code_opts_t *opts,
                         char *err, size_t err_size);

/* Uses an already connected client; does not open/close it. On success,
 * *report_out is the complete allocated report (caller free()). On failure,
 * *report_out is NULL. All SDK replies are freed on either path. No printing.
 * Code and block metadata remain assertions by the connected node. */
int nodus_evm_code_query(nodus_client_t *client,
                         const nodus_evm_code_opts_t *opts,
                         char **report_out, char *err, size_t err_size);

#endif
