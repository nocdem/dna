#include "dna_api.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "line %d: %s\n", __LINE__, #condition); \
        return 1; \
    } \
} while (0)

int main(void) {
    uint8_t fingerprint[32];
    struct { unsigned char before; char text[65]; unsigned char after; } output;
    memset(&output, 0xa5, sizeof(output));
    for (size_t i = 0; i < sizeof(fingerprint); ++i) fingerprint[i] = (uint8_t)i;
    CHECK(dna_fingerprint_to_hex(fingerprint, output.text) == DNA_OK);
    CHECK(memcmp(output.text, "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", 65) == 0);
    CHECK(output.before == 0xa5 && output.after == 0xa5);

    memset(fingerprint, 0xff, sizeof(fingerprint));
    CHECK(dna_fingerprint_to_hex(fingerprint, output.text) == DNA_OK);
    CHECK(memcmp(output.text, "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", 65) == 0);
    CHECK(output.before == 0xa5 && output.after == 0xa5);

    CHECK(dna_fingerprint_to_hex(NULL, output.text) == DNA_ERROR_INVALID_ARG);
    CHECK(dna_fingerprint_to_hex(fingerprint, NULL) == DNA_ERROR_INVALID_ARG);
    CHECK(memcmp(output.text, "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", 65) == 0);

    /* Legacy API contract: the first 32 bytes of the standard SHA3-512 abc vector. */
    CHECK(dna_key_fingerprint((const uint8_t *)"abc", 3, fingerprint) == DNA_OK);
    CHECK(dna_fingerprint_to_hex(fingerprint, output.text) == DNA_OK);
    CHECK(memcmp(output.text, "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e", 65) == 0);
    CHECK(output.before == 0xa5 && output.after == 0xa5);
    puts("dna_api fingerprint contract: PASS");
    return 0;
}
