/* Exercise the real CLI load command and wait/callback helpers. Engine
 * requests are deterministic fixtures: no identity, keys or network run. */
#define _POSIX_C_SOURCE 200809L
#include "cli/cli_commands.h"
#include "dna_api.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int calls, first_result, retry_result, reject_request, bad_request;
static const char *expected_password;

dna_request_id_t dna_engine_load_identity(dna_engine_t *engine,
        const char *fingerprint, const char *password,
        dna_completion_cb callback, void *user_data) {
    (void)engine;
    calls++;
    if (!fingerprint || fingerprint[0] != '\0') bad_request++;
    if (calls == 1 ? password != NULL :
        (!password || !expected_password || strcmp(password, expected_password) != 0))
        bad_request++;
    if (calls == reject_request) return 0;
    callback((dna_request_id_t)calls, calls == 1 ? first_result : retry_result, user_data);
    return (dna_request_id_t)calls;
}

const char *dna_engine_get_fingerprint(dna_engine_t *engine) {
    (void)engine;
    return "test-only-fingerprint";
}

static int run_case(const char *name, const char *input, int first, int retry,
                     int reject, int expected_calls, int expected_result) {
    FILE *stream = tmpfile();
    if (!stream) return 1;
    if (input) fputs(input, stream);
    rewind(stream);
    int saved_stdin = dup(STDIN_FILENO);
    if (saved_stdin < 0 || dup2(fileno(stream), STDIN_FILENO) < 0) {
        if (saved_stdin >= 0) close(saved_stdin);
        fclose(stream);
        return 1;
    }
    clearerr(stdin);
    calls = bad_request = 0;
    first_result = first;
    retry_result = retry;
    reject_request = reject;
    expected_password = "test-only-password";
    int rc = cmd_load((dna_engine_t *)&calls, NULL);
    int restore_rc = dup2(saved_stdin, STDIN_FILENO);
    close(saved_stdin);
    fclose(stream);
    clearerr(stdin);
    bool ok = restore_rc >= 0 && calls == expected_calls &&
              rc == expected_result && bad_request == 0;
    fprintf(stderr, "%s %s: requests=%d, result=%d\n",
            ok ? "PASS" : "FAIL", name, calls, rc);
    return ok ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--terminal") == 0) {
        first_result = DNA_ENGINE_ERROR_PASSWORD_REQUIRED;
        retry_result = DNA_OK;
        expected_password = "test-only-password";
        int result = cmd_load((dna_engine_t *)&calls, NULL);
        return result == DNA_OK && calls == 2 && !bad_request ? 0 : 1;
    }
    /* Baseline omits rejection cases because the old command waits forever
     * on request ID0. The CTest timeout still bounds the corrected tests. */
    bool baseline = argc > 1 && strcmp(argv[1], "--baseline") == 0;
    setvbuf(stdin, NULL, _IONBF, 0);
    int failures = 0;
    failures += run_case("plain identity needs no password", NULL,
                          DNA_OK, DNA_OK, 0, 1, DNA_OK);
    failures += run_case("encrypted identity retries with password", "test-only-password\n",
                          DNA_ENGINE_ERROR_PASSWORD_REQUIRED, DNA_OK, 0, 2, DNA_OK);
    failures += run_case("wrong password propagated", "test-only-password\n",
                          DNA_ENGINE_ERROR_PASSWORD_REQUIRED, DNA_ENGINE_ERROR_WRONG_PASSWORD,
                          0, 2, DNA_ENGINE_ERROR_WRONG_PASSWORD);
    failures += run_case("EOF does not retry", NULL,
                          DNA_ENGINE_ERROR_PASSWORD_REQUIRED, DNA_OK,
                          0, 1, DNA_ENGINE_ERROR_PASSWORD_REQUIRED);
    failures += run_case("empty password does not retry", "\n",
                          DNA_ENGINE_ERROR_PASSWORD_REQUIRED, DNA_OK,
                          0, 1, DNA_ENGINE_ERROR_PASSWORD_REQUIRED);
    char overlong[302];
    memset(overlong, 'x', sizeof(overlong) - 2);
    overlong[sizeof(overlong) - 2] = '\n';
    overlong[sizeof(overlong) - 1] = '\0';
    failures += run_case("overlong password is not truncated", overlong,
                          DNA_ENGINE_ERROR_PASSWORD_REQUIRED, DNA_OK,
                          0, 1, DNA_ENGINE_ERROR_PASSWORD_REQUIRED);
    if (!baseline) {
        failures += run_case("rejected initial request returns", NULL,
                              DNA_OK, DNA_OK, 1, 1, DNA_ERROR_INTERNAL);
        failures += run_case("rejected retry returns", "test-only-password\n",
                              DNA_ENGINE_ERROR_PASSWORD_REQUIRED, DNA_OK,
                              2, 2, DNA_ERROR_INTERNAL);
    }
    return failures ? 1 : 0;
}
