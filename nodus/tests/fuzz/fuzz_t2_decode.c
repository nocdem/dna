/**
 * @file fuzz_t2_decode.c
 * @brief libFuzzer harness: tier-2 reply decode (what a client runs on
 *        every frame a node sends it).
 *
 * Entry points (all exported, none modified):
 *   nodus_frame_decode      src/protocol/nodus_wire.c:41
 *   nodus_frame_validate    src/protocol/nodus_wire.c  (after decode)
 *   nodus_t2_decode         src/protocol/nodus_tier2.c
 *   nodus_t2_msg_free       src/protocol/nodus_tier2.c
 *
 * Input: if the bytes parse as one complete, valid TCP frame (magic 0x4E44,
 * 7-byte header), the frame payload is decoded; otherwise the whole input is
 * treated as a decrypted tier-2 payload. After the channel handshake the
 * payload a client decodes is the plaintext of an AES-256-GCM frame the NODE
 * produced, so a malicious or buggy node (web Connect design §5 A4) controls
 * every byte that reaches nodus_t2_decode — the channel layer authenticates
 * the node, not the content.
 *
 * The record answers of the new DHT (dput / dget) are not decoded here; the
 * client reads them with the decoders of kad_client_wire.h.
 */

#include <stdint.h>
#include <stddef.h>

#include "protocol/nodus_wire.h"
#include "protocol/nodus_tier2.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    const uint8_t *payload = data;
    size_t payload_len = size;

    nodus_frame_t frame;
    int consumed = nodus_frame_decode(data, size, &frame);
    if (consumed > 0 && nodus_frame_validate(&frame, false)) {
        payload = frame.payload;
        payload_len = frame.payload_len;
    }

    nodus_tier2_msg_t msg;
    if (nodus_t2_decode(payload, payload_len, &msg) != 0) {
        /* nodus_t2_decode frees and zeroes msg on failure */
        return 0;
    }

    nodus_t2_msg_free(&msg);
    return 0;
}
