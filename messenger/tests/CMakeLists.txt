# =============================================================================
# DNA Connect Test Suite
# =============================================================================
# Standalone CMake build for test executables.
#
# Usage:
#   cd tests && mkdir -p build && cd build
#   cmake ..
#   make -j$(nproc)
#
# Prerequisites:
#   - Main project must be built first (../build)
# =============================================================================

cmake_minimum_required(VERSION 3.10)
project(dna_tests C)

# =============================================================================
# Find the main project build
# =============================================================================
set(DNA_ROOT "${CMAKE_SOURCE_DIR}/..")
# DNA_BUILD defaults to ../build but can be overridden from the command line
# via -DDNA_BUILD=... (Phase 02-04: used to point tests at build-tsan/ when
# running the concurrency suite under ThreadSanitizer).
if(NOT DEFINED DNA_BUILD OR DNA_BUILD STREQUAL "")
    set(DNA_BUILD "${DNA_ROOT}/build")
endif()
set(SHARED_DIR "${DNA_ROOT}/../shared")

# Verify main project is built (shared lib)
if(NOT EXISTS "${DNA_BUILD}/libdna.so")
    message(FATAL_ERROR
        "Main project not built. Run:\n"
        "  cd ${DNA_ROOT}/build && cmake .. && make -j$(nproc)\n"
        "Then try again."
    )
endif()

message(STATUS "DNA root: ${DNA_ROOT}")
message(STATUS "DNA build: ${DNA_BUILD}")
message(STATUS "Shared dir: ${SHARED_DIR}")

# =============================================================================
# Include paths
# =============================================================================
include_directories(
    ${DNA_ROOT}
    ${DNA_ROOT}/include
    ${DNA_ROOT}/dht/client  # dna_profile.h (transitively included by dht_keyserver.h)
    ${DNA_ROOT}/../nodus/include  # nodus/nodus_types.h (THR-02 test_nodus_init_concurrent)
    ${DNA_ROOT}/../nodus/src      # nodus/nodus.h transitively needs core/nodus_media_storage.h (Phase 6 wave 0)
    ${SHARED_DIR}          # shared/crypto/utils/*.h, shared/crypto/bip39/*.h
)

# =============================================================================
# Find required system libraries
# =============================================================================
find_package(PkgConfig REQUIRED)
find_package(OpenSSL REQUIRED)
pkg_check_modules(SQLCIPHER REQUIRED sqlcipher)

# =============================================================================
# Link against the shared library (carries all internal deps)
# =============================================================================
set(TEST_LIBS
    ${DNA_BUILD}/libdna.so
    ${SQLCIPHER_LIBRARIES}
    ${OPENSSL_LIBRARIES}
    pthread
    m
)

# SQLCipher include dirs (provides sqlite3.h with encryption support)
include_directories(${SQLCIPHER_INCLUDE_DIRS})

# =============================================================================
# Compiler flags
# =============================================================================
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wall -Wextra -Wno-unused-parameter")

# Debug build by default for tests
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Debug)
endif()

# Phase 02-04 THR-03/SEC-04/SEC-05/THR-02 concurrency tests: opt-in
# ThreadSanitizer via -DENABLE_TSAN=ON. Mutually exclusive with AddressSanitizer.
# See messenger/docs/CONCURRENCY.md for usage.
option(ENABLE_TSAN "Build with ThreadSanitizer (conflicts with ASan)" OFF)

if(ENABLE_TSAN)
    message(STATUS "ENABLE_TSAN=ON — building tests with -fsanitize=thread (ASan disabled)")
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -g -O1 -fsanitize=thread -fno-omit-frame-pointer")
    set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -fsanitize=thread")
elseif(CMAKE_BUILD_TYPE STREQUAL "Debug")
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -g -O0 -fsanitize=address -fno-omit-frame-pointer")
    set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -fsanitize=address")
endif()

# Set RPATH so test binaries find libdna.so at runtime
set(CMAKE_BUILD_RPATH "${DNA_BUILD}")
set(CMAKE_INSTALL_RPATH "${DNA_BUILD}")

# =============================================================================
# Build info
# =============================================================================
message(STATUS "")
message(STATUS "DNA Connect Test Suite")
message(STATUS "========================")
message(STATUS "Build type: ${CMAKE_BUILD_TYPE}")
message(STATUS "")
message(STATUS "Test executables:")
message(STATUS "  - test_aes256_gcm      : AES-256-GCM encryption/decryption")
message(STATUS "  - test_key_encryption  : Key encryption (PBKDF2 + AES-256-GCM)")
message(STATUS "  - test_kyber1024       : Kyber1024 round-3 (LEGACY) KAT")
message(STATUS "  - test_mlkem1024       : ML-KEM-1024 (FIPS 203) known-answer tests")
message(STATUS "  - test_bip39_bip32     : BIP39/BIP32 mnemonic and HD key derivation")
message(STATUS "  - test_mlkem_rollout   : KEM Faz 1 (M1) dual-key ML-KEM-1024 rollout")
message(STATUS "  - test_mnemonic_password_repair : mnemonic.enc password-wrap repair")
message(STATUS "  - test_db_encryption   : Database encryption (SQLCipher)")
message(STATUS "")

# =============================================================================
# Test: AES-256-GCM Encryption/Decryption
# =============================================================================
add_executable(test_aes256_gcm test_aes256_gcm.c)
target_link_libraries(test_aes256_gcm ${TEST_LIBS})
add_test(NAME test_aes256_gcm COMMAND test_aes256_gcm)

# =============================================================================
# Test: Keccak-256 known answers (libdna's keccak256: "", "abc" and the
# 135/136/137/272/1000-byte oracle pattern inputs — the XKCP Keccak-f[1600])
# =============================================================================
add_executable(test_keccak256 test_keccak256.c)
target_link_libraries(test_keccak256 ${TEST_LIBS})
add_test(NAME test_keccak256 COMMAND test_keccak256)

# =============================================================================
# Test: Seal sender authentication (dna_verify_seal_authorship, C2/C3 Phase 1)
# =============================================================================
add_executable(test_seal_authorship test_seal_authorship.c)
target_link_libraries(test_seal_authorship ${TEST_LIBS})
add_test(NAME test_seal_authorship COMMAND test_seal_authorship)

# =============================================================================
# Test: O15B §7 — locked-UTXO coin selection
# =============================================================================
# Consensus rejects a spend whose input is still inside its post-UNSTAKE
# cooldown (Rule D, nodus_witness_verify.c:730). The wallet had no column,
# no wire field and no query for that height, so it built transactions all
# seven validators were guaranteed to reject — and the submitter saw only
# "Operation timed out", on every retry. This pins the schema, the storage
# round trip, the re-sync refresh and the observed-height accessors.
add_executable(test_wallet_locked_utxo test_wallet_locked_utxo.c)
# dnac headers: the wallet compiles into libdna, but dnac/include is not on
# the suite-wide include path (no other test reaches into it).
target_include_directories(test_wallet_locked_utxo PRIVATE
                           ${DNA_ROOT}/../dnac/include)
target_link_libraries(test_wallet_locked_utxo ${TEST_LIBS})
add_test(NAME test_wallet_locked_utxo COMMAND test_wallet_locked_utxo)

# =============================================================================
# Test: Key Encryption (PBKDF2 + AES-256-GCM)
# =============================================================================
add_executable(test_key_encryption test_key_encryption.c)
target_link_libraries(test_key_encryption ${TEST_LIBS})
add_test(NAME test_key_encryption COMMAND test_key_encryption)

# =============================================================================
# Test: Kyber1024 round-3 (LEGACY) KAT — kyber_r3_legacy_kat.h fixture
# =============================================================================
add_executable(test_kyber1024 test_kyber1024.c)
target_link_libraries(test_kyber1024 ${TEST_LIBS})
add_test(NAME test_kyber1024 COMMAND test_kyber1024)

# =============================================================================
# Test: ML-KEM-1024 (FIPS 203) known-answer tests
# =============================================================================
# fixtures/mlkem/modulus-ML-KEM-1024.txt.gz and acvp-ML-KEM-1024.txt.gz are
# kept gzipped in the repo (fixtures/mlkem/PIN.md) and decompressed once,
# here, at configure time.
set(MLKEM_MODULUS_GZ "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/mlkem/modulus-ML-KEM-1024.txt.gz")
set(MLKEM_MODULUS_TXT "${CMAKE_BINARY_DIR}/fixtures/modulus-ML-KEM-1024.txt")
set(MLKEM_ACVP_GZ "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/mlkem/acvp-ML-KEM-1024.txt.gz")
set(MLKEM_ACVP_TXT "${CMAKE_BINARY_DIR}/fixtures/acvp-ML-KEM-1024.txt")
file(MAKE_DIRECTORY "${CMAKE_BINARY_DIR}/fixtures")
execute_process(
    COMMAND gzip -dc "${MLKEM_MODULUS_GZ}"
    OUTPUT_FILE "${MLKEM_MODULUS_TXT}"
    RESULT_VARIABLE MLKEM_GUNZIP_RESULT
)
if(NOT MLKEM_GUNZIP_RESULT EQUAL 0)
    message(FATAL_ERROR "Failed to gunzip ${MLKEM_MODULUS_GZ} (exit ${MLKEM_GUNZIP_RESULT})")
endif()
execute_process(
    COMMAND gzip -dc "${MLKEM_ACVP_GZ}"
    OUTPUT_FILE "${MLKEM_ACVP_TXT}"
    RESULT_VARIABLE MLKEM_ACVP_GUNZIP_RESULT
)
if(NOT MLKEM_ACVP_GUNZIP_RESULT EQUAL 0)
    message(FATAL_ERROR "Failed to gunzip ${MLKEM_ACVP_GZ} (exit ${MLKEM_ACVP_GUNZIP_RESULT})")
endif()

add_executable(test_mlkem1024 test_mlkem1024.c)
target_link_libraries(test_mlkem1024 ${TEST_LIBS})
target_compile_definitions(test_mlkem1024 PRIVATE
    "MLKEM_FIXTURES_DIR=\"${CMAKE_CURRENT_SOURCE_DIR}/fixtures/mlkem\""
    "MLKEM_MODULUS_VECTORS=\"${MLKEM_MODULUS_TXT}\""
    "MLKEM_ACVP_VECTORS=\"${MLKEM_ACVP_TXT}\""
)
add_test(NAME test_mlkem1024 COMMAND test_mlkem1024)

# =============================================================================
# Test: SEC-02 — qgp_key file size validation (exact-bounds rejection)
# =============================================================================
add_executable(test_qgp_key_size_validation test_qgp_key_size_validation.c)
target_link_libraries(test_qgp_key_size_validation ${TEST_LIBS})
add_test(NAME qgp_key_size_validation COMMAND test_qgp_key_size_validation)

# =============================================================================
# Test: SEC-01 — Contact request wire-level validation regression guard
# =============================================================================
add_executable(test_contact_request_validation test_contact_request_validation.c)
target_link_libraries(test_contact_request_validation ${TEST_LIBS})
add_test(NAME contact_request_validation COMMAND test_contact_request_validation)

# =============================================================================
# Test: BIP39/BIP32 Mnemonic and HD Key Derivation
# =============================================================================
add_executable(test_bip39_bip32 test_bip39_bip32.c)
target_link_libraries(test_bip39_bip32 ${TEST_LIBS})
add_test(NAME test_bip39_bip32 COMMAND test_bip39_bip32)

# =============================================================================
# Test: GEK v2 HKDF Ratchet Chain
# =============================================================================
add_executable(test_gek_ratchet test_gek_ratchet.c)
target_link_libraries(test_gek_ratchet ${TEST_LIBS})
add_test(NAME test_gek_ratchet COMMAND test_gek_ratchet)

# =============================================================================
# Test: SEC-04 — concurrent GEK KEM-key rwlock race regression (Phase 02-01)
# =============================================================================
add_executable(test_gek_concurrent test_gek_concurrent.c)
target_link_libraries(test_gek_concurrent ${TEST_LIBS})
add_test(NAME gek_concurrent COMMAND test_gek_concurrent)

# =============================================================================
# Test: SEC-05 — engine destroy during backup regression (Phase 02-02)
# =============================================================================
add_executable(test_engine_destroy_during_backup test_engine_destroy_during_backup.c)
target_link_libraries(test_engine_destroy_during_backup ${TEST_LIBS})
add_test(NAME engine_destroy_during_backup COMMAND test_engine_destroy_during_backup)

# =============================================================================
# Test: THR-02 — concurrent nodus init mutex + pthread_once regression (Phase 02-03)
# =============================================================================
add_executable(test_nodus_init_concurrent test_nodus_init_concurrent.c)
target_link_libraries(test_nodus_init_concurrent ${TEST_LIBS} pthread)
add_test(NAME nodus_init_concurrent COMMAND test_nodus_init_concurrent)
set_tests_properties(nodus_init_concurrent PROPERTIES TIMEOUT 30)

# =============================================================================
# Test: task queue delivery through multiple producers and workers
# =============================================================================
# Real asynchronous requests check exact-once callbacks, IDs and results.
# This does not claim that the debug last-submitter field proves lock ownership.
add_executable(test_concurrency_task_queue_contract test_concurrency_task_queue_contract.c)
target_link_libraries(test_concurrency_task_queue_contract ${TEST_LIBS} pthread)
add_test(NAME concurrency_task_queue_contract COMMAND test_concurrency_task_queue_contract)
set_tests_properties(concurrency_task_queue_contract PROPERTIES TIMEOUT 30)

# The real shared-library outbox flush with deterministic external fixtures.
add_executable(test_outbox_flush test_outbox_flush.c)
target_link_libraries(test_outbox_flush ${TEST_LIBS})
add_test(NAME outbox_flush COMMAND test_outbox_flush)
set_tests_properties(outbox_flush PROPERTIES TIMEOUT 30)

# Real database selection across publication, second send and recipient ACK.
add_executable(test_outbox_retention test_outbox_retention.c)
target_link_libraries(test_outbox_retention ${TEST_LIBS})
add_test(NAME outbox_retention COMMAND test_outbox_retention)
set_tests_properties(outbox_retention PROPERTIES TIMEOUT 30)

# Actual CLI load and callback helpers; discard unrelated CLI commands.
add_executable(test_cli_identity_load test_cli_identity_load.c ../cli/cli_commands.c)
target_include_directories(test_cli_identity_load PRIVATE
    ${DNA_ROOT}/transport ${DNA_ROOT}/dht/shared)
target_compile_options(test_cli_identity_load PRIVATE -ffunction-sections -fdata-sections)
set_property(TARGET test_cli_identity_load APPEND_STRING PROPERTY LINK_FLAGS " -Wl,--gc-sections")
target_link_libraries(test_cli_identity_load ${TEST_LIBS})
add_test(NAME cli_identity_load COMMAND test_cli_identity_load)
set_tests_properties(cli_identity_load PROPERTIES TIMEOUT 15)

add_executable(test_identity_autofingerprint test_identity_autofingerprint.c)
target_link_libraries(test_identity_autofingerprint ${TEST_LIBS})
add_test(NAME identity_autofingerprint COMMAND test_identity_autofingerprint)
set_tests_properties(identity_autofingerprint PROPERTIES TIMEOUT 30)

# Rejected task submission frees the submitter's heap parameters once.
# The test allocates dna_engine_t itself, whose task-queue layout depends on
# NDEBUG, so it uses the library build's NDEBUG setting (read from its cache).
add_executable(test_task_submit_rejected test_task_submit_rejected.c)
target_include_directories(test_task_submit_rejected PRIVATE
    ${DNA_ROOT}/blockchain/cellframe ${DNA_ROOT}/transport ${DNA_ROOT}/dht/shared)
target_link_libraries(test_task_submit_rejected ${TEST_LIBS})
file(STRINGS "${DNA_BUILD}/CMakeCache.txt" DNA_LIB_BUILD_TYPE_LINE
     REGEX "^CMAKE_BUILD_TYPE:")
string(REGEX REPLACE "^CMAKE_BUILD_TYPE:[^=]*=" "" DNA_LIB_BUILD_TYPE "${DNA_LIB_BUILD_TYPE_LINE}")
if(DNA_LIB_BUILD_TYPE MATCHES "^(Release|RelWithDebInfo|MinSizeRel)$")
    target_compile_definitions(test_task_submit_rejected PRIVATE NDEBUG)
endif()
add_test(NAME task_submit_rejected COMMAND test_task_submit_rejected)
set_tests_properties(task_submit_rejected PROPERTIES TIMEOUT 15)

# =============================================================================
# TSan suppression wiring (Phase 02-04 THR-03/SEC-04/SEC-05/THR-02)
# =============================================================================
# When built with -DENABLE_TSAN=ON, run the concurrency tests with
# TSAN_OPTIONS pointing at the (empty, comment-only) tsan.supp scaffold.
if(ENABLE_TSAN)
    set_tests_properties(
        gek_concurrent
        engine_destroy_during_backup
        nodus_init_concurrent
        concurrency_task_queue_contract
        PROPERTIES
        ENVIRONMENT "TSAN_OPTIONS=suppressions=${CMAKE_CURRENT_SOURCE_DIR}/tsan.supp:halt_on_error=1"
    )
endif()

# =============================================================================
# Test: Salt Agreement Protocol (Kyber dual-encrypted, authenticated)
# =============================================================================
add_executable(test_salt_agreement test_salt_agreement.c)
target_link_libraries(test_salt_agreement ${TEST_LIBS})
add_test(NAME test_salt_agreement COMMAND test_salt_agreement)

# =============================================================================
# Test: NC-1 codec extraction vectors (Web Connect design rev 5 §1.3)
# Prints fixed-input vectors for every codec moved into messenger/codec/;
# built once against the pre-move and once against the post-move libdna,
# the two outputs must be byte-identical. Also checks round-trips.
# =============================================================================
add_executable(test_codec_extract_vectors test_codec_extract_vectors.c)
target_link_libraries(test_codec_extract_vectors ${TEST_LIBS})
add_test(NAME test_codec_extract_vectors COMMAND test_codec_extract_vectors)

# =============================================================================
# Test: Group Channel (Phase 2) — UUID mapping, crypto, connector lifecycle
# =============================================================================
add_executable(test_group_channel test_group_channel.c)
target_link_libraries(test_group_channel ${TEST_LIBS})
add_test(NAME test_group_channel COMMAND test_group_channel)

# =============================================================================
# Test: Database Encryption (SQLCipher key derivation + encrypted open)
# =============================================================================
add_executable(test_db_encryption test_db_encryption.c)
target_link_libraries(test_db_encryption ${TEST_LIBS})
add_test(NAME test_db_encryption COMMAND test_db_encryption)

# =============================================================================
# Test: Debug Log Wire Format (encode/decode)
# =============================================================================
add_executable(test_debug_log_wire
    test_debug_log_wire.c
    ${DNA_ROOT}/src/api/engine/dna_debug_log_wire.c)
target_include_directories(test_debug_log_wire PRIVATE ${DNA_ROOT}/src/api/engine)
target_link_libraries(test_debug_log_wire ${TEST_LIBS})
add_test(NAME test_debug_log_wire COMMAND test_debug_log_wire)

# =============================================================================
# Test: Call Crypto (PQ VoIP Faz A — per-call K_call agreement)
# =============================================================================
add_executable(test_call_crypto
    test_call_crypto.c
    ${DNA_ROOT}/src/api/engine/dna_call_crypto.c)
target_include_directories(test_call_crypto PRIVATE ${DNA_ROOT}/src/api/engine)
target_link_libraries(test_call_crypto ${TEST_LIBS})
add_test(NAME test_call_crypto COMMAND test_call_crypto)

# Call-signal canonical signer/verifier (F-SIG / F-JSON)
add_executable(test_call_sign
    test_call_sign.c
    ${DNA_ROOT}/src/api/engine/dna_call_crypto.c)
target_include_directories(test_call_sign PRIVATE ${DNA_ROOT}/src/api/engine)
target_link_libraries(test_call_sign ${TEST_LIBS})
add_test(NAME test_call_sign COMMAND test_call_sign)

# Call state machine (determinism-critical pure FSM)
add_executable(test_call_fsm
    test_call_fsm.c
    ${DNA_ROOT}/src/api/engine/dna_call_fsm.c)
target_include_directories(test_call_fsm PRIVATE ${DNA_ROOT}/src/api/engine)
target_link_libraries(test_call_fsm ${TEST_LIBS})
add_test(NAME test_call_fsm COMMAND test_call_fsm)

# Call signal builder (canonical per-kind JSON body)
add_executable(test_call_signal
    test_call_signal.c
    ${DNA_ROOT}/src/api/engine/dna_call_crypto.c)
target_include_directories(test_call_signal PRIVATE ${DNA_ROOT}/src/api/engine)
target_link_libraries(test_call_signal ${TEST_LIBS})
add_test(NAME test_call_signal COMMAND test_call_signal)

# Call signal parser (received-body field extraction, fuzz-safe)
add_executable(test_call_parse
    test_call_parse.c
    ${DNA_ROOT}/src/api/engine/dna_call_crypto.c)
target_include_directories(test_call_parse PRIVATE ${DNA_ROOT}/src/api/engine)
target_link_libraries(test_call_parse ${TEST_LIBS})
add_test(NAME test_call_parse COMMAND test_call_parse)

# Call orchestrator registry (dedup + consent gate + ended-ring + windows)
add_executable(test_call_orch
    test_call_orch.c
    ${DNA_ROOT}/src/api/engine/dna_call_orch.c
    ${DNA_ROOT}/src/api/engine/dna_call_fsm.c
    ${DNA_ROOT}/src/api/engine/dna_call_crypto.c)
target_include_directories(test_call_orch PRIVATE ${DNA_ROOT}/src/api/engine)
target_link_libraries(test_call_orch ${TEST_LIBS})
add_test(NAME test_call_orch COMMAND test_call_orch)

# Call orchestrator signal->FSM driver + glare tie-break
add_executable(test_call_driver
    test_call_driver.c
    ${DNA_ROOT}/src/api/engine/dna_call_orch.c
    ${DNA_ROOT}/src/api/engine/dna_call_fsm.c
    ${DNA_ROOT}/src/api/engine/dna_call_crypto.c)
target_include_directories(test_call_driver PRIVATE ${DNA_ROOT}/src/api/engine)
target_link_libraries(test_call_driver ${TEST_LIBS})
add_test(NAME test_call_driver COMMAND test_call_driver)

# =============================================================================
# Test: Platform Keystore (TEE noop backend on desktop)
# =============================================================================
add_executable(test_platform_keystore test_platform_keystore.c)
target_link_libraries(test_platform_keystore ${TEST_LIBS})
add_test(NAME test_platform_keystore COMMAND test_platform_keystore)

# =============================================================================
# Test: Registered name validator (regression for reverse_lookup bug)
# =============================================================================
add_executable(test_registered_name_validation test_registered_name_validation.c)
target_link_libraries(test_registered_name_validation ${TEST_LIBS})
add_test(NAME test_registered_name_validation COMMAND test_registered_name_validation)

# =============================================================================
# Phase 6 Wave 0 — RED test scaffolding for CORE-04 / CORE-05
# =============================================================================
# These five tests are intentionally RED until their respective fixing plans
# (02..05) land. They MUST compile, link, and be discoverable via `ctest -N`
# from day one so later plans can drive them GREEN one at a time.
# See: .planning/phases/06-c-engine-core-flow-fixes/6-01-wave0-test-scaffolding-PLAN.md

# CORE-05: register-name failure must not delete on-disk identity material
add_executable(test_register_name_failure_preserves_keys test_register_name_failure_preserves_keys.c)
target_link_libraries(test_register_name_failure_preserves_keys ${TEST_LIBS})
add_test(NAME test_register_name_failure_preserves_keys COMMAND test_register_name_failure_preserves_keys)

# CORE-05: register-name idempotency regression guard (nodus-dependent: SKIP=77)
add_executable(test_register_name_idempotent test_register_name_idempotent.c)
target_link_libraries(test_register_name_idempotent ${TEST_LIBS})
add_test(NAME test_register_name_idempotent COMMAND test_register_name_idempotent)
set_tests_properties(test_register_name_idempotent PROPERTIES SKIP_RETURN_CODE 77)

# CORE-04: group outbox key derivation must accept and embed a per-group salt
add_executable(test_group_outbox_make_key_salted test_group_outbox_make_key_salted.c)
target_link_libraries(test_group_outbox_make_key_salted ${TEST_LIBS})
add_test(NAME test_group_outbox_make_key_salted COMMAND test_group_outbox_make_key_salted)

# CORE-04: DM outbox helper must reject NULL salt (close legacy fallback)
add_executable(test_dm_outbox_requires_salt test_dm_outbox_requires_salt.c)
target_link_libraries(test_dm_outbox_requires_salt ${TEST_LIBS})
add_test(NAME test_dm_outbox_requires_salt COMMAND test_dm_outbox_requires_salt)

# CORE-04: groups.db schema v2 -> v3 migration adds dht_salt + has_dht_salt
add_executable(test_group_database_migration_v3 test_group_database_migration_v3.c)
target_link_libraries(test_group_database_migration_v3 ${TEST_LIBS})
add_test(NAME test_group_database_migration_v3 COMMAND test_group_database_migration_v3)

# =============================================================================
# Test: Reaction JSON build/parse helpers
# =============================================================================
add_executable(test_reactions test_reactions.c)
target_link_libraries(test_reactions ${TEST_LIBS})
add_test(NAME test_reactions COMMAND test_reactions)

# =============================================================================
# Test: Portable u128 round-trip (DNAC reward accumulator)
# =============================================================================
# Phase 2 Task 5 of witness stake v1. Full KAT suite lands in Task 6.
add_executable(test_u128_roundtrip test_u128_roundtrip.c)
target_link_libraries(test_u128_roundtrip ${TEST_LIBS})
add_test(NAME test_u128_roundtrip COMMAND test_u128_roundtrip)

# =============================================================================
# Test: Portable u128 KAT (Known Answer Tests)
# =============================================================================
# Phase 2 Task 6 of witness stake v1. Cross-compiler determinism lands in Task 7.
add_executable(test_u128_kat test_u128_kat.c)
target_link_libraries(test_u128_kat ${TEST_LIBS})
add_test(NAME test_u128_kat COMMAND test_u128_kat)

# =============================================================================
# Test: Fingerprint hex<->raw converters
# =============================================================================
# Round-trip + error-path coverage for shared/crypto/utils/qgp_fingerprint.{h,c}
add_executable(test_fp_converter test_fp_converter.c)
target_link_libraries(test_fp_converter ${TEST_LIBS})
add_test(NAME test_fp_converter COMMAND test_fp_converter)

# Legacy public API uses a 32-byte fingerprint and a 65-byte hex buffer.
add_executable(test_dna_api_fingerprint test_dna_api_fingerprint.c)
target_link_libraries(test_dna_api_fingerprint ${TEST_LIBS})
add_test(NAME test_dna_api_fingerprint COMMAND test_dna_api_fingerprint)

# =============================================================================
# Phase 0 (dna-bench prereq): `dna send --bench` JSON output contract.
# Subprocess-based test (forks dna-connect-cli). No library link needed.
# Skips (exit 77) if the CLI binary isn't built yet — set
# DNA_CONNECT_CLI env var to override the default path.
# =============================================================================
add_executable(test_cli_send_bench test_cli_send_bench.c)
add_test(NAME test_cli_send_bench COMMAND test_cli_send_bench)
set_tests_properties(test_cli_send_bench PROPERTIES SKIP_RETURN_CODE 77)

# =============================================================================
# Test: KEM Faz 1 (M1) — dual-key ML-KEM-1024 rollout
# =============================================================================
# Seal alg 2/3 matrix, identity record mlkem_pubkey (signature preimage
# exclusion + old-client compat), keyserver_cache migration, IKP v2/v3/mixed,
# salt agreement (partial, DHT-dependent — see the comment in the test file),
# call INVITE "alg" field, mnemonic.v2.enc round-trip.
# dna_call_crypto.c is compiled directly (same pattern as test_call_signal.c
# etc.) so dna_call_build_body/dna_call_parse_body's "alg" field additions
# are exercised even though the header is also resolved via TEST_LIBS.
add_executable(test_mlkem_rollout
    test_mlkem_rollout.c
    ${DNA_ROOT}/src/api/engine/dna_call_crypto.c)
target_include_directories(test_mlkem_rollout PRIVATE ${DNA_ROOT}/src/api/engine)
target_link_libraries(test_mlkem_rollout ${TEST_LIBS})
add_test(NAME test_mlkem_rollout COMMAND test_mlkem_rollout)

# =============================================================================
# Test: mnemonic.enc password-wrap repair (pre-0.11.22 password-change defect)
# =============================================================================
# Reproduces the wrap with key_change_password, asserts mnemonic_storage_load
# fails on it, and that mnemonic_storage_repair_password_wrap restores the raw
# blob byte-for-byte. Default build only; /tmp/test_mnemonic_pw_repair_<pid>.
add_executable(test_mnemonic_password_repair test_mnemonic_password_repair.c)
target_link_libraries(test_mnemonic_password_repair ${TEST_LIBS})
add_test(NAME test_mnemonic_password_repair COMMAND test_mnemonic_password_repair)

# =============================================================================
# Test: 32-bit length-wrap regression (NC-5 fuzz findings, 2026-09-30)
# =============================================================================
# Seal decode (dna_api.c) and contact-list blob parse (dht_contactlist.c) with
# declared lengths that wrap a 32-bit size_t; must be rejected. On 64-bit the
# old code passes too (it pins unchanged accept/reject); the header of the
# test names what fails under -m32 / wasm32. dht_contactlist.c is compiled in
# with the fuzz nodus_ops stub so fetch/publish run against memory, no DHT.
pkg_check_modules(JSONC REQUIRED json-c)
add_executable(test_len_wrap_32
    test_len_wrap_32.c
    ${DNA_ROOT}/dht/client/dht_contactlist.c
    ${CMAKE_SOURCE_DIR}/fuzz/fuzz_dht_stub.c)
target_include_directories(test_len_wrap_32 PRIVATE
    ${CMAKE_SOURCE_DIR}/fuzz
    ${DNA_ROOT}/dht
    ${DNA_ROOT}/dht/shared
    ${JSONC_INCLUDE_DIRS})
target_link_libraries(test_len_wrap_32 ${TEST_LIBS} ${JSONC_LIBRARIES})
add_test(NAME test_len_wrap_32 COMMAND test_len_wrap_32)

# =============================================================================
# CTest integration
# =============================================================================
enable_testing()

# =============================================================================
# Fuzzing Configuration (libFuzzer)
# =============================================================================
# Enable with: CC=clang CXX=clang++ cmake -DENABLE_FUZZING=ON ..
option(ENABLE_FUZZING "Enable libFuzzer fuzz testing (requires Clang)" OFF)

if(ENABLE_FUZZING)
    if(NOT CMAKE_C_COMPILER_ID STREQUAL "Clang")
        message(FATAL_ERROR
            "libFuzzer requires Clang compiler.\n"
            "Usage: CC=clang CXX=clang++ cmake -DENABLE_FUZZING=ON .."
        )
    endif()

    include_directories(${CMAKE_SOURCE_DIR}/fuzz)

    set(FUZZ_COMMON_SOURCES ${CMAKE_SOURCE_DIR}/fuzz/fuzz_common.c)
    set(FUZZ_COMPILE_FLAGS "-fsanitize=fuzzer,address -fno-omit-frame-pointer -g")
    set(FUZZ_LINK_FLAGS "-fsanitize=fuzzer,address")

    macro(add_fuzz_target TARGET_NAME SOURCE_FILE)
        add_executable(${TARGET_NAME} ${SOURCE_FILE} ${FUZZ_COMMON_SOURCES})
        set_target_properties(${TARGET_NAME} PROPERTIES
            COMPILE_FLAGS "${FUZZ_COMPILE_FLAGS}"
            LINK_FLAGS "${FUZZ_LINK_FLAGS}"
        )
        target_link_libraries(${TARGET_NAME} ${TEST_LIBS})
    endmacro()

    add_fuzz_target(fuzz_offline_queue fuzz/fuzz_offline_queue.c)
    add_fuzz_target(fuzz_contact_request fuzz/fuzz_contact_request.c)
    add_fuzz_target(fuzz_message_decrypt fuzz/fuzz_message_decrypt.c)
    add_fuzz_target(fuzz_profile_json fuzz/fuzz_profile_json.c)
    add_fuzz_target(fuzz_base58 fuzz/fuzz_base58.c)

    message(STATUS "Fuzzing targets enabled (libFuzzer)")
endif()

# =============================================================================
# Test: K-01 — PBKDF2 / bip39_mnemonic_to_seed allocation failure is reported
# bip39_pbkdf2.c is compiled into the test and malloc is wrapped by the linker
# (test-only seam, no production hook); qgp_secure_memzero comes from libdna.
# =============================================================================
add_executable(test_bip39_pbkdf2_oom
    test_bip39_pbkdf2_oom.c
    ${SHARED_DIR}/crypto/key/bip39/bip39_pbkdf2.c)
target_link_libraries(test_bip39_pbkdf2_oom ${TEST_LIBS})
target_link_options(test_bip39_pbkdf2_oom PRIVATE -Wl,--wrap=malloc)
add_test(NAME bip39_pbkdf2_oom COMMAND test_bip39_pbkdf2_oom)
