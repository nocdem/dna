/**
 * @file nodus/src/client/nodus_consent_req.h
 * @brief The consent REQUEST CODE Nodus Connect shows, and the node config
 *        lookup `nodus-cli consent <code>` needs — parse and read, no I/O
 *        beyond the one config file, no signing.
 *
 * Governing record: docs/plans/decisions/2026-10-14-consent-request-code.md.
 * Connect shows one line,
 *
 *     nodus-consent-v1:<role>:<owner hex128>:<expiry decimal>:<chain hex64>
 *
 * and the node operator runs `sudo nodus-cli consent <code>`. This module
 * turns the code into the four values the EXISTING consent path
 * (nodus-cli cmd_validator_consent → dna_valbind_consent_msg / _sign,
 * shared/dnac/valbind_wire.c) already takes as --owner / --expiry /
 * --chain-id and the storage-or-validator choice. The code is unsigned and
 * never reaches the chain: it only carries parameters to the node owner,
 * who confirms them before anything is signed. The signed consent message,
 * its ctx and the consent text format are NOT touched here.
 *
 * Strict form — anything else is refused with a message:
 *   - the prefix `nodus-consent-v1:` exactly;
 *   - role `storage` (op 3 STORAGE_REGISTER) or `witness` (op 1 STAKE);
 *   - owner exactly 128 lowercase hex chars;
 *   - expiry digits only, no leading zero, not 0, fits uint64;
 *   - chain id exactly 64 lowercase hex chars;
 *   - exactly five ':'-separated fields, no whitespace, nothing after.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_CONSENT_REQ_H
#define NODUS_CONSENT_REQ_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NODUS_CONSENT_REQ_PREFIX     "nodus-consent-v1:"
#define NODUS_CONSENT_REQ_OWNER_HEX  128u   /* 64-byte owner fingerprint  */
#define NODUS_CONSENT_REQ_CHAIN_HEX  64u    /* 32-byte chain id           */
#define NODUS_CONSENT_REQ_EXPIRY_MAX 20u    /* digits of UINT64_MAX       */

/* Bound on the node config file nodus_consent_req_read_config reads. */
#define NODUS_CONSENT_REQ_CONFIG_MAX (1024u * 1024u)

typedef struct {
    int      storage;      /* 1: `storage` (op 3); 0: `witness` (op 1) */
    char     owner_hex[NODUS_CONSENT_REQ_OWNER_HEX + 1];
    uint64_t expiry;
    char     expiry_dec[NODUS_CONSENT_REQ_EXPIRY_MAX + 1];
    char     chain_hex[NODUS_CONSENT_REQ_CHAIN_HEX + 1];
} nodus_consent_req_t;

/**
 * Parse a request code.
 *
 * @param code    the code as pasted (NUL-terminated)
 * @param out     filled on success; zeroed on failure
 * @param err     a human-readable refusal on failure (may be NULL)
 * @param errcap  size of err
 * @return 0 on success, -1 on refusal
 */
int nodus_consent_req_parse(const char *code, nodus_consent_req_t *out,
                            char *err, size_t errcap);

/**
 * Read the node's JSON config (the file nodus-core / nodus-storage /
 * nodus-witness start from, default /etc/nodus.conf), at most
 * NODUS_CONSENT_REQ_CONFIG_MAX bytes.
 *
 * "identity_path": a non-empty string, required; refused (not truncated)
 *                  when it does not fit cap.
 * "tcp_port":      an integer 1..65535, optional; when absent *tcp_port is
 *                  left unchanged.
 *
 * Without json-c in the build this always returns -1 ("give -i").
 *
 * @return 0 on success, -1 with a message in err
 */
int nodus_consent_req_read_config(const char *path, char *identity_path,
                                  size_t cap, uint16_t *tcp_port,
                                  char *err, size_t errcap);

/* What the node's own loader uses when its config has no "data_path". */
#define NODUS_CONSENT_REQ_DEFAULT_DATA_PATH "/var/lib/nodus"

/**
 * As nodus_consent_req_read_config, and also the node's "data_path" (the
 * directory of witness.sock) into data_path/data_cap, read from the same key
 * the node's loader reads, with the loader's default when the key is absent.
 * data_path NULL = not wanted (then this is the function above). Outputs are
 * written only on success. Approved 4001 plan 3.6.
 */
int nodus_consent_req_read_config_ex(const char *path, char *identity_path,
                                     size_t cap, uint16_t *tcp_port,
                                     char *data_path, size_t data_cap,
                                     char *err, size_t errcap);

/**
 * The confirmation answer: 1 when the line (trailing "\r\n" ignored) is
 * "y" or "yes" in any case, 0 for anything else, including NULL.
 */
int nodus_consent_req_answer_yes(const char *line);

/**
 * The witness readiness check `nodus-cli consent <code>` runs before a
 * `witness` consent is signed (operator 2026-12-01: the people running
 * nodes are not experts; a stake whose node is not running locks the
 * owner's stake for the unbond wait when the chain retires it, so the
 * check refuses before anything is signed). Pure: the caller gathers the
 * facts, this only judges them. A fact that could not be read refuses —
 * never a pass.
 */
typedef enum {
    NODUS_CONSENT_GATE_OK = 0,
    /* this node's key is already the consensus key of a validator row
     * (any status): the chain refuses a second STAKE with it */
    NODUS_CONSENT_GATE_KEY_USED,
    /* this node did not answer its own height */
    NODUS_CONSENT_GATE_NODE_UNKNOWN,
    /* the validator list could not be read in full */
    NODUS_CONSENT_GATE_LIST_UNKNOWN,
    /* no other node of the network file answered on the same chain */
    NODUS_CONSENT_GATE_NETWORK_UNKNOWN,
    /* this node is more than NODUS_NODE_STATUS_BEHIND_OK blocks below
     * the highest answer of the network */
    NODUS_CONSENT_GATE_BEHIND
} nodus_consent_gate_t;

/**
 * @param list_ok     1 when every validator row was read
 * @param key_used    1 when one of them carries this node's key (read only
 *                    when list_ok)
 * @param local_ok    1 when this node answered its height
 * @param local_tip   that height
 * @param net_answers how many other nodes answered on this node's chain
 * @param net_best    the highest of their heights
 */
nodus_consent_gate_t nodus_consent_req_witness_gate(int list_ok, int key_used,
                                                    int local_ok,
                                                    uint64_t local_tip,
                                                    int net_answers,
                                                    uint64_t net_best);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_CONSENT_REQ_H */
