/* Test: the DNAC version numbers and string agree with the release.
 *
 * What it proves: DNAC_VERSION_MAJOR / MINOR / PATCH in dnac/version.h are
 * the released numbers below, and DNAC_VERSION_STRING spells exactly those
 * numbers with no suffix. It locks the version: every DNAC release bump
 * updates the expected numbers here in the same commit.
 * Compile flags: none. Environment: none. Leaves nothing behind.
 * False pass: none beyond a bump that edits this file to match a wrong
 * header; it does not check dnac_get_version() at run time.
 */
#include "dnac/version.h"
#include <stdio.h>
#include <string.h>

#define CHECK_EQ_INT(actual, expected) do {                               \
    if ((int)(actual) != (int)(expected)) {                               \
        fprintf(stderr,                                                   \
                "test_version_bump: FAIL - %s == %d, expected %d\n",      \
                #actual, (int)(actual), (int)(expected));                 \
        return 1;                                                         \
    }                                                                     \
} while (0)

int main(void) {
    CHECK_EQ_INT(DNAC_VERSION_MAJOR, 0);
    CHECK_EQ_INT(DNAC_VERSION_MINOR, 22);
    CHECK_EQ_INT(DNAC_VERSION_PATCH, 3);

    char expect[32];
    snprintf(expect, sizeof expect, "%d.%d.%d", DNAC_VERSION_MAJOR,
             DNAC_VERSION_MINOR, DNAC_VERSION_PATCH);
    if (strcmp(DNAC_VERSION_STRING, expect) != 0) {
        fprintf(stderr, "test_version_bump: FAIL - VERSION_STRING '%s' != '%s'\n",
                DNAC_VERSION_STRING, expect);
        return 1;
    }

    printf("test_version_bump: PASS (version = %s)\n", DNAC_VERSION_STRING);
    return 0;
}
