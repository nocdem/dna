cmake_minimum_required(VERSION 3.16)
project(nodus VERSION 0.5.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# ── Paths ────────────────────────────────────────────────────────────
# Nodus lives at /opt/dna/nodus/, shared crypto at /opt/dna/shared/
get_filename_component(NODUS_DIR "${CMAKE_CURRENT_LIST_DIR}" ABSOLUTE)
get_filename_component(MONOREPO_ROOT "${NODUS_DIR}/.." ABSOLUTE)
set(SHARED_DIR "${MONOREPO_ROOT}/shared")

# ── cometbft port: the software version a State stores ───────────────
# State.Version.Software carries THIS node's Nodus version, not cometbft's
# "0.38.19" (operator 2026-09-10, atlas-dec-157739c22040e385e1096932fc7d3a63).
# shared/dnac must not include a nodus header, so the value is read out of
# nodus_types.h here and handed to every translation unit as a definition;
# cmt_state.h refuses to compile without it (#error), so it can never fall
# back to the reference's literal. The single source of truth stays the
# header that already governs the four NODUS_VERSION_* macros.
# The value is read at configure time only, so an incremental build after a
# version bump must re-run configure (B-01): without this dependency the old
# CMT_SOFTWARE_VERSION stays compiled in and the ABCI software-version a node
# reports lags the version header.
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
             "${NODUS_DIR}/include/nodus/nodus_types.h")
file(STRINGS "${NODUS_DIR}/include/nodus/nodus_types.h" _nodus_version_line
     REGEX "^#define NODUS_VERSION_STRING \"[0-9]+\\.[0-9]+\\.[0-9]+\"")
string(REGEX REPLACE "^#define NODUS_VERSION_STRING \"([0-9]+\\.[0-9]+\\.[0-9]+)\".*$"
       "\\1" NODUS_VERSION_STRING "${_nodus_version_line}")
if(NOT NODUS_VERSION_STRING MATCHES "^[0-9]+\\.[0-9]+\\.[0-9]+$")
    message(FATAL_ERROR "NODUS_VERSION_STRING not found in nodus_types.h: '${_nodus_version_line}'")
endif()
add_compile_definitions(CMT_SOFTWARE_VERSION="${NODUS_VERSION_STRING}")
message(STATUS "CMT_SOFTWARE_VERSION = \"${NODUS_VERSION_STRING}\" (from nodus_types.h)")

# ── Dependencies ─────────────────────────────────────────────────────
# When built within the messenger tree (NODUS_STANDALONE=OFF), the parent
# CMakeLists.txt already found these packages. Only search when standalone.
if(NODUS_STANDALONE OR NOT DEFINED NODUS_STANDALONE)
    find_package(OpenSSL REQUIRED)
    find_package(SQLite3 REQUIRED)

    # json-c (for server config)
    find_package(PkgConfig QUIET)
    if(PKG_CONFIG_FOUND)
        pkg_check_modules(JSONC json-c)
    endif()
endif()

# ── Crypto sub-libraries (shared/) ───────────────────────────────────
# These are already built by the main messenger CMakeLists.txt.
# When built standalone, we add them ourselves.
if(NOT TARGET dsa)
    add_subdirectory(${SHARED_DIR}/crypto/sign/dsa ${CMAKE_BINARY_DIR}/dsa)
endif()
if(NOT TARGET kem)
    add_subdirectory(${SHARED_DIR}/crypto/enc/kem ${CMAKE_BINARY_DIR}/kem)
endif()

# ── Standalone mode ──────────────────────────────────────────────────
# When built within the messenger tree, shared crypto and the log shim
# are already provided by dht_lib. Set NODUS_STANDALONE=OFF to skip them.
option(NODUS_STANDALONE "Include shared crypto sources and log shim" ON)

# ── QGP bench instrumentation (perf harness, 2026-04-24) ───────────
# When ON, hot paths record per-op timing into atomic counters via
# QGP_BENCH_START/END macros. Default OFF: macros expand to ((void)0)
# and no instrumentation runs. See:
#   shared/crypto/utils/qgp_bench.h
#   nodus/docs/plans/2026-04-24-perf-harness-design.md
option(QGP_BENCH "Enable perf bench instrumentation" OFF)

# O15J Faz 3 — the NODUS_V2_ACTIVATION option (which defined the compile
# macro NODUS_V2_ACTIVATION_AUTHORITY, producing a "rehearsal" binary with
# type-15/16 admission, the boundary state machine, terminal refusal,
# state_root v4 and the successor-derivation seam) is REMOVED with the
# activation ceremony itself. There is no second build variant of this
# tree any more: a Ledger V2 chain is born V2, so there is nothing to
# activate and nothing to gate at compile time.
if(QGP_BENCH)
    add_compile_definitions(QGP_BENCH)
endif()

# HF-9 review T-3 (docs/plans/approved/2026-11-04-hf9.md §12): QGP_FAULT_INJECT
# compiles the test-only fault hooks in: the six CMT_FAIL_POINT()s of
# shared/dnac/cmt_cs.c (their existing meaning), the consensus-build log
# line of nodus_witness.c, and the trie-store bind-failure hook of
# nodus_witness_rt_evm.c (test_evm_trie_store_fault). Default OFF. The
# option was removed with the closed PBFT lane (R3 W4, e72d8cb5c); this is
# the same option, with the same Release guard, re-added for the hooks
# above only.
option(QGP_FAULT_INJECT "Enable test-only fault-injection hooks (test builds only)" OFF)
# A generator with several configurations (Ninja Multi-Config, Visual Studio)
# does not read CMAKE_BUILD_TYPE and could still build Release from it.
get_property(NODUS_MULTI_CONFIG GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)
if(QGP_FAULT_INJECT AND (CMAKE_BUILD_TYPE STREQUAL "Release" OR NODUS_MULTI_CONFIG))
    message(FATAL_ERROR
        "QGP_FAULT_INJECT must not be set in Release builds, nor with a "
        "multi-configuration generator — "
        "the fault hooks would be live in the shipped binary")
endif()
if(QGP_FAULT_INJECT)
    add_compile_definitions(QGP_FAULT_INJECT)
endif()

# ── ML-KEM-1024 (Kyber) ────────────────────────────────────────────
if(NOT TARGET kem)
    add_subdirectory(${SHARED_DIR}/crypto/enc/kem ${CMAKE_BINARY_DIR}/crypto/kem)
endif()

# ── Shared crypto utility sources (standalone only) ──────────────────
set(SHARED_CRYPTO_SOURCES "")
if(NODUS_STANDALONE)
    list(APPEND SHARED_CRYPTO_SOURCES
        ${SHARED_DIR}/crypto/hash/qgp_sha3.c
        ${SHARED_DIR}/crypto/hash/hkdf_sha3.c
        ${SHARED_DIR}/crypto/enc/qgp_aes.c
        ${SHARED_DIR}/crypto/enc/qgp_kyber.c
        ${SHARED_DIR}/crypto/enc/kyber_r3_legacy.c
        ${SHARED_DIR}/crypto/enc/qgp_mlkem.c
        ${SHARED_DIR}/crypto/sign/qgp_dilithium.c
        ${SHARED_DIR}/crypto/utils/qgp_random.c
        ${SHARED_DIR}/crypto/utils/qgp_u128.c
        ${SHARED_DIR}/crypto/utils/qgp_fingerprint.c
        ${SHARED_DIR}/crypto/utils/qgp_bench.c
        # qgp_log.c depends on dna_config.h — use nodus_log_shim.c instead
    )

    # Platform-specific source
    if(WIN32)
        list(APPEND SHARED_CRYPTO_SOURCES ${SHARED_DIR}/crypto/utils/qgp_platform_windows.c)
    elseif(ANDROID)
        list(APPEND SHARED_CRYPTO_SOURCES ${SHARED_DIR}/crypto/utils/qgp_platform_android.c)
    else()
        list(APPEND SHARED_CRYPTO_SOURCES ${SHARED_DIR}/crypto/utils/qgp_platform_linux.c)
    endif()
endif()

# ── Nodus library sources ───────────────────────────────────────────
# Client SDK + protocol + crypto: all platforms (TCP is cross-platform)
set(NODUS_SOURCES
    # DHT record core: pure functions, all platforms and the browser module
    src/kad/kad_record.c
    # DHT client wire (M5 dput, M6 dget): pure functions, all platforms and
    # the browser module
    src/kad/kad_client_wire.c
    # DHT record store: one SQLite file (dht.db)
    src/kad/kad_store.c
    # DHT routing table and node lookup: transport and clock are passed in
    src/kad/kad_routing.c
    src/kad/kad_lookup.c
    # DHT messages between nodes, and the node logic on top of the four above
    src/kad/kad_wire.c
    src/kad/kad_node.c
    src/kad/kad_node_client.c
    src/kad/kad_node_keep.c

    # Circuit (VPN mesh)
    src/circuit/nodus_circuit.c
    src/circuit/nodus_inter_circuit.c

    # Protocol
    src/protocol/nodus_cbor.c
    src/protocol/nodus_wire.c
    src/protocol/nodus_tier1.c
    src/protocol/nodus_tier2.c
    src/protocol/nodus_tier3.c

    # Transport — TCP is cross-platform (epoll on Linux, select on Windows)
    src/transport/nodus_tcp.c
    # Shared 4002 session machine host and worker (no server wiring).
    src/server/nodus_inter_session.c
    # Socket readiness + socket shims for the ports 4000-4004 (net-layer
    # design 2026-10-19, package N1): epoll on Linux/Android, select on
    # Windows. Today's user: the 4004 host (nodus_p2p_host.c below).
    src/net/nodus_net_poll.c
    # The witness-free 4004 p2p host (net-layer design 2026-10-19 §11,
    # package N3): sockets, handshake / ADDR-verify worker threads,
    # NodeInfo, transport, switch, address book, PEX, own ADDR record —
    # moved out of nodus_witness_p2p.c (Linux-only list below), which
    # embeds it. In the common list so it compiles on Windows (K25-5).
    src/net/nodus_p2p_host.c
    # The reachability check (plan 5.8), which nodus_p2p_host.c calls: in the
    # common list so that a program that links the host links the pool on every
    # platform. It was added further down, below the point where a Windows
    # configure stops ("A Windows configure stops here"), so the Windows
    # library held the host without the pool.
    src/net/nodus_p2p_reach.c
    src/net/nodus_p2p_reach_wire.c

    # Portable file layer (windows-light-storage design 2026-10-19 §3 B4):
    # positional 64-bit I/O, fsync, atomic rename-replace, unlink, mkdir,
    # UTF-8 paths. POSIX: the segment file's own calls, unchanged; Windows:
    # CreateFileW / ReadFile / WriteFile / MoveFileExW over wide paths.
    src/storage/nodus_fs.c
    # The storage functions a program without a witness database needs,
    # moved unchanged out of nodus_witness_v2_storage.c and
    # nodus_witness_storage_segment_export.c (both Linux-only): the
    # position → height map and the 0x72 sample read from a segment file.
    src/storage/nodus_storage_pure.c

    # Crypto
    src/crypto/nodus_sign.c
    src/crypto/nodus_identity.c
    src/crypto/nodus_channel_crypto.c

    # Client SDK
    src/client/nodus_client.c
    # The light client's PINNED provider over dnac_light_block (decision
    # 2026-10-16-dnac-light-block-rpc.md; Kurultay #25 item 8). No caller
    # yet; in the common list so it compiles on Windows.
    src/client/nodus_light_provider.c
    # The three pure decisions of the light client's trust root (where the
    # root comes from, do the answers agree, is a key in the set and what is
    # its pin), moved out of tools/nodus-light.c (wallet node-list plan 6.2,
    # package L1); the browser module compiles the same file.
    src/client/nodus_light_root.c
    src/client/nodus_singleton.c
    src/client/nodus_republish.c
    # Web wallet package (c2): the shared version-3 CORE SPEND builder —
    # plan + build, no I/O; nodus-cli `v2-envelope spend` and the browser
    # module compile the same file (design 2026-09-25-web-wallet-nodus-
    # send-design.md §0a.3). Reads the ruleset identity from the caller or
    # from the generated include/nodus/nodus_ruleset_pins.h.
    src/client/nodus_v2_spend.c
    # The shared staking envelope builder (STAKE / DELEGATE / UNDELEGATE,
    # two legs: SYSTEM record + CORE SYSFUND funding) — nodus-cli
    # `v2-envelope stake|delegate|undelegate`'s body, moved out I/O-free
    # like the SPEND builder above. Its ruleset identity comes from the
    # caller: the compiled table (nodus-cli) or the generated pins header
    # (the browser, nodus_v2_stake_ruleset_from_pins).
    src/client/nodus_v2_stake.c
    # The shared on-chain name registration builder (HF-4, one CORE
    # NAME_REGISTER leg) — nodus-cli `name register`'s body, moved out
    # I/O-free like the two builders above; the web wallet's WASM module
    # compiles the same file (decision 2026-10-02-onchain-names.md).
    src/client/nodus_v2_name.c
    # Nodus EVM Faz 4 — the shared EVM envelope builder ([CORE EVMFUND] + [EVM
    # op]: units, funding, signature, read-back) — the web wallet's
    # nsw_evm_core moved out I/O-free; nodus-cli `evm`, the wallet's WASM
    # module and the node's evm_estimate (the reference-shape units)
    # compile the same file.
    src/client/nodus_v2_evm.c
    # The shared general-multisig client library (decision
    # 2026-09-29-general-multisig.md) — nodus-cli `msig address`,
    # `v2-envelope spend --msig`, `msig sign` and `msig combine` moved out
    # I/O-free like the builders above; the web wallet's WASM module
    # compiles the same file (its vaults).
    src/client/nodus_v2_msig.c
    # The consent request code (decision 2026-10-14-consent-request-
    # code.md): `nodus-cli consent <code>` parses the line Nodus Connect
    # shows and reads identity_path / tcp_port from the node config.
    # Parsing only — the signing stays cmd_validator_consent's.
    src/client/nodus_consent_req.c
    # nodus_cc_client.c (the CLI's short-lived 4004 p2p peer) is DELETED:
    # governance approvals are collected by the proposer's own node
    # (decision docs/plans/decisions/2026-09-26-cc-approval-via-own-node.md,
    # the dnac_cc_collect call in nodus_client.c).

    # Shared dnac wire format (Hard-Fork v1 — single source of truth for
    # the CHAIN_CONFIG TX extension block encoder/decoder shared with dnac)
    ${SHARED_DIR}/dnac/chain_config_wire.c

    # Ledger V2 S1 — shared TX codec: ExecutionContext + Wire V3 (inactive
    # until the V2 devnet reset) + the ONE legacy tx-hash implementation
    # (dnac_txw_legacy_tx_hash) both libdna and the witness call.
    ${SHARED_DIR}/dnac/tx_wire.c

    # Ledger V2 K1 — INACTIVE generic transaction ENVELOPE codec + the four
    # commitment helpers (call_commit / auth_context_commit / auth_digest /
    # tx_id). A separate wire family from V3; nothing calls it yet.
    ${SHARED_DIR}/dnac/env_wire.c

    # General multisig (decision 2026-09-29-general-multisig.md) — the
    # M-of-N DESCRIPTOR codec and the multisig ADDRESS = SHA3-512(
    # descriptor). Pure SHA3, no nodus dependency; consumed by the CORE
    # auth_kind 3 parser (nodus_witness_rt_native.c) and nodus-cli.
    ${SHARED_DIR}/dnac/msig_wire.c

    # Nodus EVM Faz 4 — the ONE EVM call / CORE EVMFUND codec (+ the §7 receipt
    # decoder): the node's call-head decoder, the EVM runtime's full
    # decode and the CORE EVMFUND parse all go through it, and the web
    # wallet's WASM module and nodus-cli build with the same file. Pure
    # (no allocation, clock or nodus header); always compiled — the head
    # decoder is consensus code in every witness build.
    ${SHARED_DIR}/dnac/evm_call_wire.c

    # Ledger V2 — INACTIVE generic TYPED-EFFECT RESULT codec: the canonical,
    # bounded representation of the state mutations one leg proposes
    # (CREATE/SET/DELETE over opaque keys/values namespaced by a compiled
    # adapter op id). Carries no domain id and no commitment; nothing calls
    # it yet.
    ${SHARED_DIR}/dnac/effect_wire.c

    # Ledger V2 — INACTIVE deterministic envelope PREFLIGHT: the frozen
    # order in which the four commitments above are derived, plus the
    # expiry and contextual-ruleset gates. Adds no preimage of its own and
    # holds no state; the DERIVED tx_id is the only transaction identity
    # it knows.
    ${SHARED_DIR}/dnac/env_preflight.c

    # Ledger V2 — INACTIVE deterministic resource METERING + RESERVATION:
    # checked u64 arithmetic, the sealed engine-supplied policy snapshot,
    # the pure reservation-plan calculation, and the per-transaction meter
    # lifecycle over global + per-domain block budgets. Prices come from
    # the policy only — no caller-supplied cost value exists. No live
    # consensus caller.
    ${SHARED_DIR}/dnac/res_meter.c

    # Ledger V2 S2 — INACTIVE tagged root hierarchy + BlockHeader V2 codec
    # (shared canonical hashing) and the witness-side V2 root loaders
    # (tests/harness only; no consensus path calls them).
    ${SHARED_DIR}/dnac/ledger_roots_v2.c
    ${SHARED_DIR}/dnac/block_v2.c
    src/witness/nodus_witness_roots_v2.c

    # Ledger V2 S4 — INACTIVE compiled NATIVE_BUILTIN runtime table
    # (exact-tuple lookup, fail-closed; SYSTEM + DNA_CORE only) + the
    # domain registry (persistence, staged activation scheduler,
    # readiness accounting, registry root).
    src/witness/nodus_witness_runtime.c
    src/witness/nodus_witness_rt_native.c
    src/witness/nodus_witness_domreg.c

    # State sync SS-1 (docs/plans/approved/2026-12-10-statesync.md §3.2,
    # §5.1.1): the frozen table / column catalog — constant data, read by
    # nothing in the node yet (tests T-CAT / T-RES below).
    src/witness/nodus_witness_ss_catalog.c
    # State sync SS-1 / SS-4: the canonical snapshot stream — encoder,
    # chunker and streaming decoder over the catalog (plan §5.1.2, §5.4.2).
    src/witness/nodus_witness_ss_stream.c
    # State sync SS-4: the restore verifier and rebuilders (plan §5.4.3).
    src/witness/nodus_witness_ss_restore.c
    # State sync SS-4: the durable unit, the backfill rows' v2_blocks writer
    # and the adoption rename (plan §5.4 items 4, 5, 7).
    src/witness/nodus_witness_ss_unit.c
    # State sync SS-1: the snapshot files (produce / list / load / prune).
    src/witness/nodus_witness_ss_producer.c
    # State sync SS-1: the producer trigger (block-saved hook), the worker
    # thread and the evidence host (plan §5.1 items 3, 4, 6).
    src/witness/nodus_witness_ss_worker.c
    # State sync SS-4 / SS-1: the ABCI snapshot application over the
    # syncer's host rows (plan §5.4 items 1-3, DV-16; serving rows §5.1.7).
    src/witness/nodus_witness_ss_app.c
    # State sync SS-4: pool note tree rebuilt from the rows and the nullifier
    # log replay (plan §3.2, §5.4 item 3 d / f).
    src/witness/nodus_witness_ss_pools.c
    # State sync SS-4: EVM flat-table rebuild with root recomputation, over
    # the engine's own encoders (plan §3.2, §5.4 item 3 d / f, U-13).
    src/witness/nodus_witness_ss_evm.c
    # State sync SS-4: the joiner's driver (syncer + ABCI application +
    # hand-off), sans-I/O (plan §5.4, DV-16, §5.5).
    src/witness/nodus_witness_ss_joiner.c
    # State sync: the witness-side wiring of the 0x60 / 0x61 reactor and the
    # pinned joiner's attempt, both behind node settings (default OFF).
    src/witness/nodus_witness_ss_wire.c
    # State sync SS-3 / SS-4: the backfill walk's emit_row / rooted id written
    # onto the restore database (plan §5.3 item 4, §5.4 item 4).
    src/witness/nodus_witness_ss_join.c
    # State sync AD-5 / AD-6: the 0x62 range request / response codec and the
    # joiner's request table (the serving pool is in nodus_witness_read_svc.c).
    src/witness/nodus_witness_ss_bfwire.c
    src/witness/nodus_witness_ss_bfclient.c
    # State sync AD-6 / SS-3: the worker's synchronous fetches (one light block,
    # one backfill window) over the request table.
    src/witness/nodus_witness_ss_bffetch.c
    # State sync SS-R: the automatic root R1 (genesis-anchored walk over the
    # validator-set change heights, the detector over unfiltered witnesses)
    # and its in-memory pair store (plan §4.3, §4.4, DV-12, DV-14, DV-15).
    src/witness/nodus_witness_ss_r1.c
    src/witness/nodus_witness_ss_r1mem.c
    # State sync SS-R retention: the node-local retained change-height table,
    # the loop's retention tick and the R1 rows over a database (plan §4.3.3).
    src/witness/nodus_witness_ss_r1store.c
    # State sync SS-R: the root sources of the state provider (R1 adapter,
    # manual root, stored root; plan §4.3 items 5 and 6).
    src/witness/nodus_witness_ss_root.c
    # State sync: the genesis facts of the verified genesis-only database
    # (R1 anchor, DV-2 parameters) and the joiner's run (worker thread,
    # provider rows, finishing hand-off; plan §5.3, §5.4).
    src/witness/nodus_witness_ss_gdoc.c
    src/witness/nodus_witness_ss_jrun.c
    # State sync SS-R: the one-time fill of the retained change pairs.
    src/witness/nodus_witness_ss_fill.c

    # Node-local address history index + the dnac_addr_history answer
    # (decision 2026-10-01-node-address-history-index.md) — out of every
    # root; written only with the node flag addr_history_index on.
    src/witness/nodus_witness_addr_index.c

    # Ledger V2 S5 — INACTIVE versioned schema/migration + atomic
    # global-block apply engine + V2 supply gate.
    src/witness/nodus_witness_v2_schema.c
    src/witness/nodus_witness_v2_apply.c

    # cometbft @709fd12b → C port, wave R3-B (FLEET-TM-R3): the HOST behind
    # cmt_cs_host_t — state/execution.go's BlockExecutor and
    # state/validation.go, the Comet key-value stores (store/store.go +
    # state/store.go over SQLite, schema S14, D-17 rev 5), the consensus WAL
    # (consensus/wal.go over libs/autofile's file group, decision
    # 2026-09-26-cmt-wal-file-group.md) and the privval last-sign-state
    # file (privval/file.go + libs/tempfile, plus a directory fsync).
    # Production-dormant: the live V2 lane still runs at S12 and the engine
    # binding is R3-C1's.
    src/witness/nodus_witness_cmt_store.c
    src/witness/nodus_witness_cmt_autofile.c
    src/witness/nodus_witness_cmt_wal.c
    src/witness/nodus_witness_cmt_privval.c
    src/witness/nodus_witness_cmt_host.c
    # FLEET-TM-R3 W3 (C2b) — the transport glue nodus_witness_cmt_net.c
    # is DELETED (P2P-PORT F5): its successor is the 4004 p2p host
    # nodus_witness_p2p.c (Linux-only list below).

    # FLEET-TM-R3 W2 (R3-C1a) — the APPLICATION behind cometbft's
    # AppConnConsensus/AppConnMempool, over the Ledger V2 engine
    # (D-23 rev 5). Production-dormant: nothing constructs it yet, and its
    # FinalizeBlock row is fail-closed until the Comet apply entry exists.
    src/witness/nodus_witness_cmt_app.c

    # FLEET-TM-R3 W2 (R3-C1c) — THE STARTUP TABLE: cometbft's node
    # construction and start over the ledger (node/node.go:285-422,
    # node/setup.go:551-611), the Handshaker with its replay branches and
    # the mock application (consensus/replay.go:201-565,
    # consensus/replay_stubs.go:60-79), and OnStart (consensus/state.go:
    # 318-405). The FIRST PRODUCTION CALLER of cmt_cs_init (D-23 rev 5
    # (8)). Production-dormant: nodus-server still starts the legacy BFT
    # lane, and the consensus reactor and the tick are W3's.
    src/witness/nodus_witness_cmt_node.c

    # Ledger V2 O12 S2 — the engine-mandatory epoch-boundary transition
    # (pending-commission activation, RETIRING -> UNSTAKED graduation
    # with its canonical per-record release identity, then the S3
    # boundary flips + next-epoch snapshot). Mirrored the legacy
    # apply_epoch_boundary_transitions (lane deleted in R3 W4-D); the
    # apply engine calls it at every boundary block
    # (nodus_witness_v2_apply.c, nodus_witness_v2_epoch_boundary_apply).
    src/witness/nodus_witness_v2_epoch.c

    # HF-10 WP3 (plan docs/plans/approved/2026-12-04-hf10.md §5.3, §5.5,
    # §6): the penalty state machine — phase 6d' (slash records and
    # committed-evidence rows) and boundary step 1d (the cut). Both gated
    # on generation 7 by their callers (nodus_witness_v2_apply.c,
    # nodus_witness_v2_epoch.c).
    src/witness/nodus_witness_v2_slash.c

    # Ledger V2 O15J Faz 2 — V1's economics on the V2 lane: the per-block
    # inflation mint (engine phase 6f) and the epoch settlement that
    # drains each epoch's pool into CORE payout UTXOs and burn (boundary
    # step 2b). Without these a pure-V2 chain mints nothing and — both
    # lanes already burning every fee — pays validators exactly zero
    # (the O15J red-team's L2-F5). The spec is the shipped V1
    # implementation, cited line by line in the source.
    src/witness/nodus_witness_v2_econ.c
    # HF-6 sub-slice 3b — the one-shot generation-4 validator migration
    # (validator_id re-key, owner roles, 2M bond + 8M self-delegation,
    # balance-copy re-key, Foundation accrual merge), called only by the
    # engine's generation-4 edge phase (nodus_witness_v2_apply.c).
    src/witness/nodus_witness_v2_migrate.c
    # Storage reward v1 rev 4 (the archive reward), package B2a — frozen
    # storage sets, segment roots + publication, assignment, the storage
    # boundary (settlement, fail_streak, exit release), the storage leg's
    # archive-era loaders (decision docs/plans/decisions/2026-10-05-
    # archive-reward-bytes-approved.md).
    src/witness/nodus_witness_v2_storage.c
    # State sync PO-1 (plan docs/plans/approved/2026-12-10-statesync.md
    # §3.3): the storage-assignment family rebuilt from rooted inputs.
    src/witness/nodus_witness_ss_storage_rebuild.c
    # Archive reward, package B2b-1 — the transport-independent half of the
    # archive probe: the channel 0x72 wire, the serving side's checks and
    # answer builder, the reporter's verification chain against its own
    # v2_blocks, the STORAGE_REPORT builder (design docs/plans/2026-10-05-
    # archive-reward-design.md rev 4 §4; bytes doc §6). Off-chain: nothing
    # here is a consensus input.
    src/witness/nodus_witness_storage_probe.c
    # Archive reward, package B2b-2 — the segment FILE: its layout, the
    # build from verified pieces (a hash source, P-B1), the atomic publish,
    # the resume scan, the reader, the deletion. All file I/O through
    # src/storage/nodus_fs.c, so it compiles on Windows (windows-light-
    # storage design 2026-10-19 §3 B4). The store-backed export is
    # nodus_witness_storage_segment_export.c (Linux-only list below).
    src/witness/nodus_witness_storage_segment.c
    # The channel 0x73 WIRE alone (request / answer encode + decode, the
    # request id, the shape rule), moved out of the Linux-only
    # nodus_witness_storage_fetch.c (the serving side) by storage package
    # P-B2 so the light node's header pass compiles on Windows.
    src/witness/nodus_witness_storage_fetch_wire.c
    # Light storage node, package 5 (plan docs/plans/approved/2026-12-23-
    # light-storage-node.md §5.4, §11): the fetch client of the published
    # files as a portable module (the full node's holder and the light node
    # use it), the hash list from one table-6 answer, a file already on disk.
    # No socket, thread, clock, database or witness type; both platforms.
    src/storage/nodus_seg_fetch.c
    # Package 5, step 2: the client's dial / record / used rows over one 4004
    # host (net/nodus_p2p_host.c and nodus_p2p_reach.c, both in the library on
    # both platforms), for the full node now and the light program later.
    src/storage/nodus_seg_fetch_p2p.c
    # Light storage node, package 6 (plan docs/plans/approved/2026-12-23-
    # light-storage-node.md §5.6, §6.4): the downloader of fresh blocks —
    # the span state machine, its spool file, the period writer over the
    # segment build, retention — and storage.db. No socket, thread or clock;
    # files through nodus_fs.c; so both build on Windows.
    src/storage/nodus_span_fill.c
    src/storage/nodus_storage_db.c
    src/witness/nodus_witness_v2_preflight.c
    # R3 W4 — nodus_witness_v2_qc.c and nodus_witness_v2_finalize.c are
    # DELETED with the closed consensus lane: QC assembly and the legacy
    # per-round finalize entry they provided served only the pre-Comet
    # production/commit path, itself deleted (nodus_witness_v2_produce.c).
    # Ledger V2 O15B — the ONE production activation gate, the ingress
    # adapter it guards, and bounded sync.
    #
    # O15J Faz 3: these are NO LONGER production-dormant. The gate's
    # authority is now the chain's OWN committed genesis manifest, so on a
    # pure-V2 database a DEFAULT build can and should open it, arm ingress
    # and dispatch V2 frames — that is the whole point of a chain born V2.
    # On any other database the gate reports NO_AUTHORITY and nothing is
    # dispatched. See nodus_witness_v2_gate.h.
    #
    # Still true and still load-bearing: NODUS_V2_TEST_AUTHORITY — the
    # test-only fixture that can grant SYNTHETIC authority — is
    # deliberately NOT defined on this target; see test_v2_gate_linked,
    # which proves with `nm` that the fixture symbols are absent from
    # libnodus and nodus-server.
    src/witness/nodus_witness_v2_gate.c
    # R3 W4 — nodus_witness_v2_ingress.c is DELETED with the closed
    # consensus lane: its ingress adapter (nodus_witness_v2_ingress_block)
    # and blkframe codec were the old-lane range-apply path's only
    # consumers, itself deleted (nodus_witness_v2_sync2.c's old-lane
    # driver).
    src/witness/nodus_witness_v2_sync2.c

    # Ledger V2 — successor-chain block production, the genesis bundle
    # codec that carries a chain's committed base tables, and the joiner
    # that re-derives a V2 database from that bundle against a local pin.
    #
    # O15J Faz 3 removed the activation ceremony that used to head this
    # block (the shared record/schedule/readiness codec, the witness-side
    # activation record and root, the type-15/16 apply lanes, the boundary
    # state machine, terminal refusal and the successor-derivation seam).
    # These three survive because none of them was ever about the V1→V2
    # transition — they serve any Ledger V2 chain, however it was born.
    src/witness/nodus_witness_v2_produce.c
    src/witness/nodus_witness_v2_bundle.c
    src/witness/nodus_witness_v2_join.c

    # Ledger V2 O15J Faz 1 — the PURE-V2 genesis builder: a complete
    # Ledger V2 chain derived from a local operator config, with no legacy
    # ancestor. Depends on NO activation symbol, which is why it survived
    # the removal of the ceremony — and is now the ONLY way a V2 chain
    # comes into being.
    src/witness/nodus_witness_v2_gen.c

    # Ledger V2 S6 — INACTIVE generic genesis/distribution manifest +
    # claim codec (shared) and the witness-side manifest/claims module
    # (real manifest_root/claims_root legs, distribution accounting,
    # claim pipeline). No consensus caller.
    ${SHARED_DIR}/dnac/manifest_wire.c
    src/witness/nodus_witness_v2_claims.c

    # Ledger V2 — INACTIVE witness-side envelope preflight SEAM: candidate
    # envelope bytes + the DERIVED chain id (never the legacy 16-byte one)
    # + the contextual ruleset table -> derived transaction identities.
    # Read-only; the apply engine still takes caller-supplied tx_ids (the
    # six later switch sites are enumerated in the header).
    src/witness/nodus_witness_v2_env.c

    # Ledger V2 — INACTIVE typed-effect / compiled STORAGE-ADAPTER
    # boundary: op resolution, adapter self-check, the one precondition
    # decision table and the validate/apply walks. No consensus caller;
    # the production runtime table registers no adapter.
    src/witness/nodus_witness_v2_adapter.c

    # Ledger V2 S7 — INACTIVE shielded-pool state: canonical pool
    # commitments (shared codec) and the witness-side pool module
    # (D=24 frontier persistence, finalized-root history + anchors,
    # nullifier set, pool balance, real per-domain pools_root, the
    # CORE runtime's pool policy). No consensus caller; Type 11 stays
    # REJECT. The D=24 tree primitive itself (shielded_tree.c +
    # note_commit.c) joins the zk block below (Poseidon2 dependency).
    ${SHARED_DIR}/dnac/pool_wire.c
    src/witness/nodus_witness_v2_pools.c

    # Ledger V2 S3 — INACTIVE validator-set snapshot codec + QC V2
    # (certificate codec and historical verification). No consensus path
    # calls either. R3 W4 deleted nodus_witness_cert.c — the compact
    # 144-byte quorum-cert path this comment used to contrast against —
    # with the closed consensus lane; block finality now runs on the
    # cometbft per-vote signature model instead of a compact cert.
    # Same ownership pattern as ledger_roots_v2.c.
    ${SHARED_DIR}/dnac/vset_wire.c
    # HF-6 slice 1 — INERT validator consent message / ctx signature /
    # validator_id codec (design 2026-10-03-hf5-validator-owner-stake §6.1,
    # §6.2). No consensus path calls it.
    ${SHARED_DIR}/dnac/valbind_wire.c
    # HF-6 slice 5a — INERT water-fill power cap, one pure function
    # (design 2026-10-03-hf5-validator-owner-stake §5). No caller yet.
    ${SHARED_DIR}/dnac/power_cap.c
    ${SHARED_DIR}/dnac/qc_v2.c

    # (The T3 wave-1 codecs tm_vote.c / tm_commit.c and the T1 core under
    # src/bft/ were deleted in R2 — atlas-dec-a309a65984f1709149b40db9cb5b38a7
    # — as a second, dead implementation of what the cometbft port below
    # provides. shared/dnac/tm_bounds.h and the wave-1 tier-3 verbs 28-34
    # were retired in R3 W3 (C2b, D-16 rev 5): the reactor's own marshalled
    # messages ride the envelope verbs 35-39.)

    # cometbft @709fd12b → C port, wave R1-A (FLEET-TM-R1) — INACTIVE
    # encoding/hashing foundation: proto3 wire codec (K-1 rev 2 / K-2),
    # RFC 6962 Merkle over SHA3-512, BitArray, safemath, BFT-time helpers.
    # Zero runtime consumers; no consensus path calls any of it yet. Same
    # ownership pattern as qc_v2.c above.
    ${SHARED_DIR}/dnac/cmt_merkle.c
    ${SHARED_DIR}/dnac/cmt_bits.c
    ${SHARED_DIR}/dnac/cmt_safemath.c
    ${SHARED_DIR}/dnac/cmt_time.c
    ${SHARED_DIR}/dnac/cmt_pb.c
    # wave R1-B — block / vote / proposal / canonical / part-set domain
    # types (types/block.go, vote.go, proposal.go, canonical.go,
    # part_set.go). Pure functions over cmt_pb; still zero consumers.
    ${SHARED_DIR}/dnac/cmt_canonical.c
    ${SHARED_DIR}/dnac/cmt_vote.c
    ${SHARED_DIR}/dnac/cmt_proposal.c
    ${SHARED_DIR}/dnac/cmt_part_set.c
    ${SHARED_DIR}/dnac/cmt_block.c

    # cometbft @709fd12b → C port, wave R1-C (FLEET-TM-R1) — INACTIVE
    # validator / validator set (proposer priority, change sets, hash),
    # ABCI results, consensus params, genesis document. Zero runtime
    # consumers; the T1 tm_proposer.c it superseded was deleted in R2.
    ${SHARED_DIR}/dnac/cmt_validator_set.c
    ${SHARED_DIR}/dnac/cmt_results.c
    ${SHARED_DIR}/dnac/cmt_params.c
    ${SHARED_DIR}/dnac/cmt_genesis.c
    # cometbft @709fd12b → C port, wave R1-D (types/validation.go,
    # types/evidence.go, state/state.go helpers). Still zero consumers.
    ${SHARED_DIR}/dnac/cmt_validation.c
    # light/verifier.go + types/light.go SignedHeader (2026-10-16, the
    # bandwidth / storage light clients). No node caller yet; in the
    # common list so it compiles on Windows.
    ${SHARED_DIR}/dnac/cmt_light_verifier.c
    # types/light.go LightBlock + its proto codec, and light/store (the
    # Store interface + db.go over SQLite) — light client package 1
    # (2026-10-16, Kurultay #25). No node caller yet; in the common list
    # so it compiles on Windows.
    ${SHARED_DIR}/dnac/cmt_light_block.c
    ${SHARED_DIR}/dnac/cmt_light_store.c
    # light/client.go + light/trust_options.go — light client package 2
    # (2026-10-16, Kurultay #25), and light/detector.go — package 3. No
    # node caller yet. In the common list so they compile on Windows.
    ${SHARED_DIR}/dnac/cmt_light_client.c
    ${SHARED_DIR}/dnac/cmt_light_detector.c
    ${SHARED_DIR}/dnac/cmt_evidence.c
    # HF-10 WP2 — evidence/pool.go + verify.go (inert below generation 7)
    ${SHARED_DIR}/dnac/cmt_evpool.c
    ${SHARED_DIR}/dnac/cmt_evr.c
    ${SHARED_DIR}/dnac/cmt_state.c
    # cometbft @709fd12b → C port, wave R2-A (FLEET-TM-R2): types/vote_set.go,
    # consensus/types/height_vote_set.go (+ block.go ToVoteSet family;
    # round_state.go is header-only). Zero runtime consumers.
    ${SHARED_DIR}/dnac/cmt_vote_set.c
    ${SHARED_DIR}/dnac/cmt_hvs.c

    # cometbft @709fd12b → C port, wave R2-B (FLEET-TM-R2): consensus/msgs.go
    # codecs, wal.go record types, ticker.go, privval/file.go signing logic,
    # replay.go handshake classifier (config.go is header-only). Zero
    # runtime consumers.
    ${SHARED_DIR}/dnac/cmt_msgs.c
    ${SHARED_DIR}/dnac/cmt_wal.c
    ${SHARED_DIR}/dnac/cmt_ticker.c
    ${SHARED_DIR}/dnac/cmt_privval.c
    ${SHARED_DIR}/dnac/cmt_replay.c

    # cometbft @709fd12b → C port, wave R2-C (FLEET-TM-R2): consensus/state.go
    # itself — the consensus state machine, its single-threaded event loop and
    # its host callback table, plus replay.go's readReplayMessage and
    # catchupReplay. Zero runtime consumers: the reactor that would drive it is
    # R3.
    ${SHARED_DIR}/dnac/cmt_cs.c

    # cometbft @709fd12b → C port, wave R3-B — the STORED-VALUE codecs:
    # BlockMeta, BlockStoreState, State/Version/ValidatorsInfo/
    # ConsensusParamsInfo/ABCIResponsesInfo, ConsensusParams and the ABCI
    # ResponseFinalizeBlock family, proto3 per K-1 rev 2, plus the block
    # decoder the store needs to read a stored block.
    ${SHARED_DIR}/dnac/cmt_pb_store.c

    # cometbft @709fd12b → C port, wave R3-A (FLEET-TM-R3): consensus/reactor.go
    # — the consensus reactor (gossip data/votes/maj23 as per-peer tick passes,
    # Receive with the nine ValidateBasic gates, the three broadcast listeners
    # on cmt_cs) and its PeerState/PeerRoundState. The first live consumer of
    # cmt_cs; bound to tier3 and the server tick by R3-C2.
    ${SHARED_DIR}/dnac/cmt_ps.c
    ${SHARED_DIR}/dnac/cmt_conr.c

    # cometbft @709fd12b → C port, wave R3-M (FLEET-TM-R3): the Flood
    # mempool — libs/clist (the CList), mempool/clist_mempool.go + cache.go +
    # ids.go (the CList mempool, LRU tx cache, peer ids), mempool/reactor.go
    # (the Txs gossip reactor as per-peer tick passes) and the mempool proto
    # (Txs / Message). Synchronous CheckTx (R3-M-1). Bound to the ledger's
    # admission check and the tier3 verb by R3-C1/C2.
    ${SHARED_DIR}/dnac/cmt_clist.c
    ${SHARED_DIR}/dnac/cmt_pb_mempool.c
    ${SHARED_DIR}/dnac/cmt_mem.c
    ${SHARED_DIR}/dnac/cmt_memr.c

    # cometbft @709fd12b → C port, fleet P2P-PORT phase F1:
    # p2p/conn/secret_connection.go — the 4004 secret connection as a
    # byte-fed handshake state machine (ML-KEM-1024 + ML-DSA-87, R-P2P-9)
    # and 1024-byte AES-256-GCM sealed frames (R-P2P-1). Zero runtime
    # consumers: the transport that drives it is phase F3.
    ${SHARED_DIR}/dnac/cmt_p2p_secret.c

    # cometbft @709fd12b → C port, fleet P2P-PORT phase F2:
    # p2p/conn/connection.go — the MConnection (prioritized channels, packet
    # split/reassembly, ping/pong, throttled flush) as per-tick steps on one
    # event loop, with libs/timer's ThrottleTimer inline; libs/flowrate (the
    # send/recv rate Monitor); libs/protoio's delimited reader, byte-fed.
    # Zero runtime consumers: the peer that drives it is phase F3.
    ${SHARED_DIR}/dnac/cmt_flowrate.c
    ${SHARED_DIR}/dnac/cmt_p2p_protoio.c
    ${SHARED_DIR}/dnac/cmt_p2p_mconn.c

    # cometbft @709fd12b → C port, fleet P2P-PORT phase F3:
    # p2p/netaddress.go + key.go + errors.go (id@ip:port, the ID),
    # p2p/node_info.go (DefaultNodeInfo + its protobuf codec),
    # p2p/peer.go + peer_set.go + conn_set.go, p2p/transport.go (bounded
    # accept, filters, the upgrade, dial), p2p/switch.go (reactors, limits,
    # reconnect) — socket-free and clock-free, driven by a host. Zero
    # runtime consumers: the nodus glue that owns the 4004 sockets is F5.
    ${SHARED_DIR}/dnac/cmt_p2p_netaddr.c
    ${SHARED_DIR}/dnac/cmt_p2p_nodeinfo.c
    ${SHARED_DIR}/dnac/cmt_p2p_peer.c
    ${SHARED_DIR}/dnac/cmt_p2p_transport.c
    ${SHARED_DIR}/dnac/cmt_p2p_switch.c

    # cometbft @709fd12b → C port, fleet P2P-PORT phase F4:
    # p2p/pex/addrbook.go + known_address.go + params.go + file.go (the
    # address book: new/old buckets, PickAddress, GetSelection, ban,
    # persisted through host callbacks) and p2p/pex/pex_reactor.go (PEX on
    # channel 0x00: request / addrs, rate limit, unsolicited-list ban,
    # ensurePeers, dialSeeds), with the operator-approved signed ADDR
    # records (R-P2P-4, purpose 0x0B, verified by the host). Socket-free,
    # driven by a host. Zero runtime consumers: the nodus glue is F5.
    ${SHARED_DIR}/dnac/cmt_p2p_addrbook.c
    ${SHARED_DIR}/dnac/cmt_p2p_pex.c

    # cometbft @709fd12b → C port — blocksync/ (decision
    # 2026-09-29-blocksync-before-testnet.md): msgs.go + errors.go + the
    # channel-0x40 proto codec, pool.go (requesters, peers by p2p ID, ban,
    # timeouts as tick deadlines) and reactor.go (serve, verify with
    # VerifyCommitLight, apply, SwitchToConsensus). Driven by the witness
    # p2p host's third reactor shim.
    ${SHARED_DIR}/dnac/cmt_bsync_msgs.c
    ${SHARED_DIR}/dnac/cmt_bsync_pool.c
    ${SHARED_DIR}/dnac/cmt_bsync_reactor.c

    # cometbft @v0.38.27 → C port — statesync/ (approved plan
    # 2026-12-10-statesync.md, package SS-2): messages.go + the channel
    # 0x60/0x61 proto codec, snapshots.go (the snapshot pool), chunks.go
    # (the chunk queue on disk), syncer.go (the restore state machine) and
    # reactor.go (serve + feed the syncer). Tick-driven, host callbacks for
    # the ABCI snapshot calls and the state provider. NOT yet registered on
    # the witness p2p host (channels 0x60/0x61 wait for the HF-11 merge).
    ${SHARED_DIR}/dnac/cmt_ss_messages.c
    ${SHARED_DIR}/dnac/cmt_ss_snapshots.c
    ${SHARED_DIR}/dnac/cmt_ss_chunks.c
    ${SHARED_DIR}/dnac/cmt_ss_syncer.c
    ${SHARED_DIR}/dnac/cmt_ss_reactor.c

    # Ledger V2 O15B — canonical BlockMessage v1 wire codec. Structure and
    # bounds ONLY: it computes no consensus value and touches no committed
    # state, so it can never become a second engine. Production-dormant with
    # the rest of the V2 network surface (nodus_witness_v2_gate.c).
    ${SHARED_DIR}/dnac/blockmsg_v2.c

    # Ledger V2 S4 — INACTIVE domain manifest / registry / readiness codec
    # (canonical encodings + tagged hashes). No consensus path calls it;
    # same ownership pattern as ledger_roots_v2.c.
    ${SHARED_DIR}/dnac/domain_wire.c

    # Shared crypto (standalone only — messenger tree provides these via dht_lib)
    ${SHARED_CRYPTO_SOURCES}
)

# Server-only sources: Linux only (UDP uses epoll, server/witness are Linux-only)
if(NOT WIN32)
    list(APPEND NODUS_SOURCES
        # `nodus-cli status`: the network-free half — the node config
        # fields it shows, the network file's peer hosts, /proc parsing,
        # the chain database and segment directory sizes, the disk, a
        # fixed-argv runner. Read-only; the RPCs stay in nodus-cli.c.
        # POSIX only (fork/exec, statvfs, /proc) — the messenger tree's
        # Windows build compiles this source list too, so it sits here.
        src/client/nodus_node_status.c
        # `nodus-cli package list|add|remove` (decision 2026-10-22-nodus-
        # packages-add-remove.md): the pure verdict, the systemctl adapter,
        # the host lock, the registration read. POSIX only (fork, flock).
        src/client/nodus_node_package.c
        src/transport/nodus_udp.c
        # Per-source answer limit of UDP 4000 (D-08).
        src/transport/nodus_udp_limit.c
        # WebSocket entry of the client port (RFC 6455 handshake + frame
        # codec; pure, no sockets). Server-side only, like the listener
        # that uses it (nodus_tcp.c ws_listen_fd).
        src/transport/nodus_ws.c
        src/channel/nodus_hashring.c
        src/channel/nodus_channel_store.c
        src/channel/nodus_channel_server.c
        src/channel/nodus_channel_primary.c
        src/channel/nodus_channel_replication.c
        src/channel/nodus_channel_ring.c
        src/consensus/nodus_cluster.c
        src/server/nodus_server.c
        # Split S6 — nodus_server_init_ex's constructor tables. The
        # in-process table (with nodus_server_init) is the only server TU
        # that names the in-process DHT / witness constructors; nodus-core
        # links the IPC-only table and so neither of those objects
        # (tests/core_linked.cmake).
        src/server/nodus_server_backends_inproc.c
        src/server/nodus_server_backends_ipc.c
        # The owner of the DHT node (src/kad/ above): store file, clock, its
        # own 4002 sessions, the clients' dput and dget. Run by nodus-storage
        # and by the combined nodus-server, reached by core only through
        # server/nodus_dht_backend.h. No core-only symbol (auth, presence,
        # cluster, sessions) is referenced from it (test_dht_linked).
        src/kad/kad_host.c
        src/server/nodus_auth.c
        src/server/nodus_presence.c
        # Split S5a (decision item 28): the DIALER side of the 4002
        # handshake (challenge / auth_ok with the CRIT-1 pin / key_ack), one
        # module core links now and the S5 storage process will link too.
        # Knows no server, session or transport type.
        src/server/nodus_inter_dial.c
        # Split S4 (decision 2026-10-01-nodus-component-split.md): the
        # server's one door to the DHT, in-process implementation
        # (server/nodus_dht_backend.h).
        src/server/nodus_dht_backend_inproc.c
        # Split S5b — the IPC implementation of the same door (core side of
        # <data_path>/storage.sock, "storage_external"), the storage side's
        # runtime (listener, origins, control connection — the nodus-storage
        # process) and the frame codec both ends link. The two dht/ TUs
        # reference no server object (tests/storage_linked.cmake).
        src/server/nodus_dht_backend_ipc.c
        src/dht/nodus_dht_ipc.c
        # The start-up check on a lost chain database and its marker, in an
        # object of their own: core, nodus-storage and nodus-witness run them.
        src/server/nodus_partial_wipe.c
        src/dht/nodus_dht_ipc_wire.c
        # Split S1 (decision 2026-10-01-nodus-component-split.md): the
        # server's one door to the witness, in-process implementation.
        src/server/nodus_chain_backend_inproc.c
        # Split S3 — the IPC implementation of the same door (core side of
        # <data_path>/witness.sock, "witness_external") and the witness
        # side's listener (nodus-witness process). The witness TU includes
        # no server header (test_split_linked).
        src/server/nodus_chain_backend_ipc.c
        src/witness/nodus_witness_ipc.c
        src/witness/nodus_witness.c
        # Split S1 — the published network file + the chain-pin start
        # check, moved out of nodus_server.c (witness-side, no server).
        src/witness/nodus_witness_network_file.c
        # R3 W4 — nodus_witness_fault.c (the QGP_FAULT_INJECT drop-predicate
        # installer), nodus_witness_o15h_diag.c, nodus_witness_bft.c,
        # nodus_witness_sync.c, nodus_witness_mempool.c, nodus_witness_cert.c
        # and nodus_witness_bootstrap.c are DELETED with the closed
        # consensus lane: the legacy PBFT round, its sync/mempool/bootstrap
        # support and its own fault-injection hook. The QGP_FAULT_INJECT
        # option itself is deleted too (Delta B).
        src/witness/nodus_witness_db.c
        src/witness/nodus_witness_merkle.c
        src/witness/nodus_witness_verify.c
        # P2P-PORT F5 — nodus_witness_peer.c (the 4004 IDENT / roster /
        # reconnect mesh) is DELETED; the witness port is the ported
        # cometbft p2p layer driven by its host:
        src/witness/nodus_witness_p2p.c
        src/witness/nodus_witness_handlers.c
        # HF-11 P4 (Z-34): the client read service - the read-only dnac_*
        # methods on reader threads, off the consensus loop. Not EVM-only.
        src/witness/nodus_witness_read_svc.c
        # State sync SS-3 core (plan docs/plans/approved/2026-12-10-statesync.md
        # section 5.3): the state provider and the backfill verifier. No
        # caller yet - the AD-5 channel and the store writes wait.
        src/witness/nodus_witness_ss_provider.c
        src/witness/nodus_witness_ss_backfill.c
        src/witness/nodus_witness_spend_preimage.c
        src/witness/nodus_witness_validator.c
        src/witness/nodus_witness_delegation.c
        # tokenomics-v3 P2 — nodus_witness_epoch.c (the epoch_state CRUD
        # and the epoch-start snapshot blob) and nodus_witness_emission.c
        # (the per-block halving curve) are DELETED with the per-block
        # mint they served; no production caller survived (decision file
        # 2026-09-22-nodus-tokenomics-v3-operator.md §3 S-4). The
        # epoch_state TABLE and its SYSTEM-root leg went in the separate
        # root-layout round (decisions/2026-09-25-root-layout-round.md K2:
        # "NDS.SYS.v3", "NDS.SYSPAYL.v2", "NDS.GBUNDLE.v4").
        # The emission HEADER (nodus_witness_emission.h) stays: it carries
        # the two committed unit constants, nothing that mints.
        src/witness/nodus_witness_committee.c
        # Ledger V2 S3 — validator-set snapshot persistence + builder
        # (INACTIVE). Placed here, not in the common list, because it
        # calls nodus_committee_compute_for_epoch directly.
        src/witness/nodus_witness_vset.c
        src/witness/nodus_witness_chain_config.c
        # Archive reward, package B2b-1 — the archive probe's runtime: the
        # reporter (a seated validator probes every other storage member
        # once per epoch over channel 0x72 and submits its STORAGE_REPORT)
        # and the serving side (a storage member answers from its block
        # store). Here, beside nodus_witness_p2p.c, because it sends on
        # the 4004 host.
        src/witness/nodus_witness_storage_reporter.c
        # Archive reward, package B2b-2 — the segment FILE (one file per
        # payday segment k with its index and completeness marker, built
        # from verified pieces only, published atomically, resumable) and
        # the holder's runtime (assignment, export from the block store,
        # the channel 0x73 fetch, deletion after the overlap epoch).
        # Node-local, never a consensus input (design rev 4 §3, §7 D4).
        # The file format, build and reader (nodus_witness_storage_
        # segment.c) are in the common list since P-B4; here: the export
        # from this node's block / state store.
        src/witness/nodus_witness_storage_segment_export.c
        src/witness/nodus_witness_storage_fetch.c
        src/witness/nodus_witness_storage_holder.c
        # Role-based block retention (decision 2026-10-14-role-based-
        # pruning.md): the Commit's retain height from the setting, this
        # node's roles and — for a storage member — its segment files
        # (reads the holder's must-hold list). Node-local.
        src/witness/nodus_witness_role_prune.c
    )

    # ── Phase-C C1 (2026-07-21): shielded-pool ZK verify stack ─────────
    # Everything the consensus verify entry links: the DZKF wire codec, the
    # FRI verifier, the Poseidon2 DuplexChallenger transcript + Poseidon2
    # MMCS, and the Goldilocks field. LINKAGE ONLY — no consensus behavior
    # change; the witness starts CALLING it at C3 (S6 roadmap).
    #
    # M5 gate (restated at d4.d, 2026-07-26 — the previous wording described a
    # world that no longer exists): the two unpinned/params-trusting v3 entries
    # dnac_fri_verify_wire and dnac_fri_verify_wire_shielded are no longer
    # "compiled out here" — they are DELETED FROM THE TREE, so no build of any
    # kind can define them. What DNAC_ZK_ENABLE_TEST_WIRE still gates (and this
    # build still does NOT define) are the KAT-only prover exports in
    # stark_prover_agg.c / batch_prover.c, none of which is in NODUS_SOURCES
    # anyway. The ONLY verify entry reachable from libnodus is the pinned
    # dnac_shielded_verify_statement in the C2.1 block below, and the ONLY wire
    # fri_proof_codec.c still speaks is DZKF v4 — the v3 decoder went with the
    # rest of the v3 surface, so no version-3 buffer can be parsed at all.
    #
    # Prover-side sources (stark_prover*.c, zk_entropy.c) are deliberately
    # NOT here — proving is client-side (wallet, S7) and zk_entropy.c is
    # Linux-only; the verify stack below is portable C.
    # P1c (2026-07-22): proof-internal hash cutover SHA3→Poseidon2 — the
    # transcript is the DuplexChallenger (duplex_challenger.c over
    # poseidon2_goldilocks.c, appended in the C2.1 block below) and the MMCS
    # is poseidon2_mmcs.c; merkle_smt/sponge_sha3_512/keccak_p3 are RETIRED
    # from the proof path (keccak_ref stays: conf_txbind consumer).
    list(APPEND NODUS_SOURCES
        ${SHARED_DIR}/crypto/zk/fri_proof_codec.c
        ${SHARED_DIR}/crypto/zk/shielded_fri_params.c
        ${SHARED_DIR}/crypto/zk/fri_verifier.c
        ${SHARED_DIR}/crypto/zk/fri_fold.c
        ${SHARED_DIR}/crypto/zk/poseidon2_mmcs.c
        ${SHARED_DIR}/crypto/zk/duplex_challenger.c
        ${SHARED_DIR}/crypto/zk/zk_field_helpers.c
        ${SHARED_DIR}/crypto/zk/field_goldilocks.c
        ${SHARED_DIR}/crypto/zk/transcript.c
        ${SHARED_DIR}/crypto/zk/keccak_ref.c
    )
    # ── Phase-C C2.1 (2026-07-22): consensus shielded-statement verify ──
    # dnac_shielded_verify_statement (shielded_verify.c) = wire-recomputed
    # publics + fresh-primed transcript (SAMPLED zeta, H2/H3 closed) + pinned
    # FRI verify AND the N-chunk AIR constraint check (CRIT-1 — FRI alone is
    # soundness-vacuous). Pulls: priming, constraint glue, the aggregate fold
    # AIR (constraint-EVAL only, no prover), and the tx_binding map chain.
    # dnac_tx_shielded_sighash stays in dnac/src/transaction/serialize.c —
    # consumers (test_zk_link now, the witness at C2.2) compile it alongside,
    # exactly the nodus-cli DNAC_TX_WIRE_SOURCES precedent (single source,
    # design v2 G-DET-2). Still NOT called by consensus: witness admission
    # REJECTS type-11 unconditionally through all of C2 (accept-flip = C3).
    # d4.c-3 (2026-07-26): shielded_verify.c re-based onto the DZKF v4 BATCHED
    # wire + dnac_batch_verify (verify_batch mirror) — the v3 single-instance
    # uni-stark path retired. dnac_batch_wire_decode lives in fri_proof_codec.c
    # (already in the C1 block); dnac_batch_verify + its batched priming + the
    # LogUp gadget/bus (vacuous here — the agg AIR has no lookups) are pulled in
    # below. Consensus-inert (type-11 still REJECT-unconditional through C2).
    # d4.d (2026-07-26): stark_priming.c DROPPED from this list — the v3
    # uni-stark priming module is deleted; nothing in the nodus source set ever
    # called it (the batched path primes inside batch_priming.c).
    # ── Ledger V2 S9 Gate 2 W3 (2026-08-06): the NATIVE stateless V3
    # verifier. native_verify_v3.c sits ABOVE shielded_verify.c — it decodes a
    # whole Transaction Wire V3 transaction (header ‖ optional transparent leg ‖
    # shielded section), applies the per-type count/boundary rules the
    # policy-neutral shared codec deliberately does not own, recomputes the
    # transparent-leg commitment + sighash_v5 + tx_binding, runs the type-12
    # signature check through a CALLER-SUPPLIED verifier (so this library links
    # no signature source of its own) and exports the deferred S10 state
    # expectations. It needs nothing beyond what shielded_verify.c already
    # pulls: shared/dnac/tx_wire.c is in NODUS_SOURCES above and dnac/include is
    # on the target's include path.
    #
    # CONSENSUS-INERT, and structurally so: NOTHING calls
    # dnac_v3_native_verify_stateless from any admission, mempool, BFT or apply
    # path — the six independent stops that keep types 11/12/13 unadmittable are
    # enumerated with file:line in native_verify_v3.h. Compiling it here is the
    # same linkage-without-consumption seam that already carries
    # dnac_shielded_verify_statement (C2.1 above): a missing source shows up as
    # a LINK error in the gate below, not as a surprise at activation.
    list(APPEND NODUS_SOURCES
        ${SHARED_DIR}/crypto/zk/native_verify_v3.c
        ${SHARED_DIR}/crypto/zk/shielded_verify.c
        ${SHARED_DIR}/crypto/zk/batch_verify.c
        ${SHARED_DIR}/crypto/zk/batch_priming.c
        ${SHARED_DIR}/crypto/zk/logup_bus.c
        ${SHARED_DIR}/crypto/zk/logup.c
        ${SHARED_DIR}/crypto/zk/stark_constraints.c
        ${SHARED_DIR}/crypto/zk/conf_action_agg_fold.c
        ${SHARED_DIR}/crypto/zk/conf_action_fold.c
        ${SHARED_DIR}/crypto/zk/poseidon2_fold.c
        ${SHARED_DIR}/crypto/zk/conf_txbind.c
        ${SHARED_DIR}/crypto/zk/conf_root_air.c
        ${SHARED_DIR}/crypto/zk/conf_commit_air.c
        ${SHARED_DIR}/crypto/zk/conf_balance_air.c
        ${SHARED_DIR}/crypto/zk/poseidon2_air.c
        ${SHARED_DIR}/crypto/zk/poseidon2_air_trace.c
        ${SHARED_DIR}/crypto/zk/poseidon2_air_cols.c
        ${SHARED_DIR}/crypto/zk/poseidon2_goldilocks.c
        # Ledger V2 S7: the consensus-side D=24 note-commitment tree
        # (F1b/F1c) + its Poseidon2 sponge/compress — the authoritative
        # pool tree primitive nodus_witness_v2_pools.c appends through.
        ${SHARED_DIR}/crypto/zk/note_commit.c
        ${SHARED_DIR}/crypto/zk/shielded_tree.c
    )
endif()

# Log shim — only needed standalone (messenger tree has the real qgp_log.c)
if(NODUS_STANDALONE)
    list(APPEND NODUS_SOURCES src/nodus_log_shim.c)
endif()

# ── Nodus EVM package 1 — the EVM domain runtime (design docs/plans/2026-10-04-
# nodus-evm-chain-integration-design.md rev 3; decisions 2026-10-04-nodus-evm-
# domain.md, -kurultay-k1.md #5, -kurultay-k2-summary.md). The production
# runtime table carries the EVM generation's entries (nodus_witness_runtime.c,
# the ABI-2 EVM entry under NODUS_EVM_ENABLED), but the domain is INERT until
# the height-activated EVM_ACTIVE vote (chain_config param 14) registers it:
# before that edge no chain resolves it.
#
# BUILD SCOPE: the standalone nodus build on non-Windows hosts ONLY. The
# messenger tree (NODUS_STANDALONE=OFF, messenger/CMakeLists.txt adds this
# directory) does NOT compile the runtime or the engine, so libdna.so gains
# no C++ (mcl), gmp or secp256k1 dependency. The generic engine
# (nodus_witness_v2_apply.c) names no EVM symbol — it reaches the runtime
# only through the runtime table's function pointers — so it links in both
# builds. The production table entry in nodus_witness_runtime.c names
# nodus_rt_evm_* (under NODUS_EVM_ENABLED), so every standalone witness
# build links the engine and its C++ dependency (mcl).
set(NODUS_EVM_ENABLED OFF)
if(NODUS_STANDALONE AND NOT WIN32)
    set(NODUS_EVM_ENABLED ON)
    list(APPEND NODUS_SOURCES src/witness/nodus_witness_rt_evm.c)
    # HF-9 WP2 (docs/plans/approved/2026-11-04-hf9.md §5): the eight keyed
    # Patricia tries over SQLite. It calls evm_trie_* and evm_trie_full_root,
    # which live in nodus_evm (below), so it is EVM-only like rt_evm.c. The
    # schema, triggers and totals (nodus_witness_v2_schema.c) stay in every
    # build; the generic engine reaches nothing of this file before
    # generation 6.
    list(APPEND NODUS_SOURCES src/witness/nodus_witness_v2_trie.c)
    # HF-9 WP5 (plan §11): the node-local shadow run over the same tries
    # (nodus_witness_v2_shadow.c); EVM-only for the same reason.
    list(APPEND NODUS_SOURCES src/witness/nodus_witness_v2_shadow.c)
    # HF-9 WP6 (plan §10.4): the `dnac_state_proof` service on reader
    # threads; it calls evm_trie_proof_* (nodus_evm), so EVM-only too.
    list(APPEND NODUS_SOURCES src/witness/nodus_witness_state_proof.c)
    # The EVM contract-ABI text layer (types, signatures, selectors, the
    # argument encoder) and the ML-DSA-87 companion library's attested
    # message + signature — `nodus-cli evm encode|send|call|deploy|attest`'s
    # bodies, moved out I/O-free like the builders above. They call
    # keccak256, which only the EVM build links (nodus_evm_keccak), so they
    # join the library only here.
    list(APPEND NODUS_SOURCES
        src/client/nodus_evm_abi.c
        src/client/nodus_evm_attest.c)
endif()

# Windows: five witness-server sources in the common list use POSIX-only
# file calls (O_CLOEXEC / O_DIRECTORY / O_SYNC, fsync, pread, fstatat,
# dirfd, the 2-argument mkdir) — the consensus WAL and its file group, the
# privval last-sign-state file, the genesis derivation and the join
# scratch. A Windows build (the nodus-light light client) never runs a
# witness, so they leave the Windows list only; Linux is unchanged.
if(WIN32)
    list(REMOVE_ITEM NODUS_SOURCES
        src/witness/nodus_witness_cmt_autofile.c
        src/witness/nodus_witness_cmt_wal.c
        src/witness/nodus_witness_cmt_privval.c
        src/witness/nodus_witness_v2_gen.c
        src/witness/nodus_witness_v2_join.c)

    # The light storage node verifies trie proofs and rebuilds a trie from
    # rows (docs/plans/approved/2026-12-23-light-storage-node.md §5). On
    # Linux these five files are the EVM library's (nodus_evm, below, built
    # only where the EVM runtime is); here they are pure C and join the
    # common list. keccak256.c is the Keccak the full rebuild's reference
    # mode and the Ethereum root checks use. Standalone only: the messenger
    # tree (NODUS_STANDALONE=OFF) neither verifies trie proofs nor wants a
    # second definition of keccak256.c, which its own library carries.
    if(NODUS_STANDALONE)
        list(APPEND NODUS_SOURCES
            ${SHARED_DIR}/evm/trie/evm_trie.c
            ${SHARED_DIR}/evm/trie/evm_trie_rlp.c
            ${SHARED_DIR}/evm/trie/evm_trie_proof.c
            ${SHARED_DIR}/evm/trie/evm_trie_full.c
            ${SHARED_DIR}/crypto/hash/keccak256.c
            src/storage/nodus_storage_assign.c
            # The wallet's checks of one received state proof (plan
            # docs/plans/approved/2026-12-29-wallet-node-list.md 6.2); they
            # call the trie walk and nodus_sa_roots_from_composition above,
            # and the client's own copy of the coin leaf (merkle_verify.c).
            src/client/nodus_state_check.c
            ${MONOREPO_ROOT}/dnac/src/ledger/merkle_verify.c)
    endif()
endif()

add_library(nodus STATIC ${NODUS_SOURCES})
if(WIN32 AND NODUS_STANDALONE)
    target_include_directories(nodus PUBLIC ${SHARED_DIR}/evm/trie)
endif()

if(NODUS_EVM_ENABLED)
    enable_language(CXX)
    enable_language(ASM)
    set(EVM_DIR  ${SHARED_DIR}/evm)
    set(EVM_BLST ${EVM_DIR}/third_party/blst)
    set(EVM_CKZG ${EVM_DIR}/third_party/c-kzg-4844)
    set(EVM_MCL  ${EVM_DIR}/third_party/mcl)
    set(EVM_SECP ${EVM_DIR}/third_party/secp256k1)
    set(EVM_GMP  ${EVM_DIR}/third_party/gmp)
    set(EVM_RMD  ${EVM_DIR}/third_party/ripemd160)

    # The vendored precompile libraries (third_party/*/PINNED.md) receive
    # shared/evm/Makefile's per-source options below. CMake's language and
    # configuration flags and directory definitions still apply.
    # mcl is the ONE C++ dependency (decision k1 #5).
    find_program(NODUS_XXD xxd)
    if(NOT NODUS_XXD)
        message(FATAL_ERROR "xxd is required to embed the KZG trusted "
                            "setup (shared/evm/Makefile does the same)")
    endif()
    set(EVM_KZG_SETUP_C ${CMAKE_CURRENT_BINARY_DIR}/evm_deps/kzg_trusted_setup.c)
    add_custom_command(
        OUTPUT ${EVM_KZG_SETUP_C}
        COMMAND ${CMAKE_COMMAND} -E make_directory
                ${CMAKE_CURRENT_BINARY_DIR}/evm_deps
        COMMAND ${NODUS_XXD} -i -n evm_kzg_trusted_setup_txt
                ${EVM_CKZG}/src/trusted_setup.txt ${EVM_KZG_SETUP_C}
        DEPENDS ${EVM_CKZG}/src/trusted_setup.txt
        COMMENT "Embedding the mainnet KZG trusted setup"
        VERBATIM)
    add_library(nodus_evm_deps STATIC
        ${EVM_BLST}/src/server.c
        ${EVM_BLST}/build/assembly.S
        ${EVM_CKZG}/src/ckzg.c
        ${EVM_MCL}/src/fp.cpp
        ${EVM_MCL}/src/bn_c256.cpp
        ${EVM_SECP}/src/secp256k1.c
        ${EVM_SECP}/src/precomputed_ecmult.c
        ${EVM_SECP}/src/precomputed_ecmult_gen.c
        ${EVM_RMD}/ripemd160.c
        ${EVM_RMD}/memzero.c
        ${EVM_KZG_SETUP_C})
    set_source_files_properties(
        ${EVM_BLST}/src/server.c ${EVM_BLST}/build/assembly.S
        PROPERTIES COMPILE_OPTIONS
        "-O2;-fno-builtin;-fPIC;-Wall;-Wextra;-D__BLST_PORTABLE__")
    set_source_files_properties(${EVM_CKZG}/src/ckzg.c
        PROPERTIES COMPILE_OPTIONS
        "-O2;-fPIC;-Wall;-Wextra;-I${EVM_CKZG}/src;-I${EVM_BLST}/bindings")
    set_source_files_properties(
        ${EVM_MCL}/src/fp.cpp ${EVM_MCL}/src/bn_c256.cpp
        PROPERTIES COMPILE_OPTIONS
        "-O3;-fPIC;-DNDEBUG;-Wall;-Wextra;-I${EVM_MCL}/include;-DMCL_FP_BIT=256;-DMCL_FR_BIT=256;-DMCL_DONT_USE_XBYAK;-DMCL_BINT_ASM=0;-DMCL_MSM=0")
    set_source_files_properties(${EVM_KZG_SETUP_C}
        PROPERTIES COMPILE_OPTIONS "-O0;-fPIC")
    # libsecp256k1 v0.8.0 (third_party/secp256k1/PINNED.md, operator
    # decision D2 2026-10-05): the Makefile's SECP_CFLAGS exactly.
    set_source_files_properties(
        ${EVM_SECP}/src/secp256k1.c
        ${EVM_SECP}/src/precomputed_ecmult.c
        ${EVM_SECP}/src/precomputed_ecmult_gen.c
        PROPERTIES COMPILE_OPTIONS
        "-O2;-fPIC;-Wall;-Wextra;-Wno-unused-function;-I${EVM_SECP}/include;-I${EVM_SECP}/src;-DENABLE_MODULE_RECOVERY=1;-DECMULT_WINDOW_SIZE=15;-DCOMB_BLOCKS=43;-DCOMB_TEETH=6;-DSECP256K1_NO_API_VISIBILITY_ATTRIBUTES")
    # RIPEMD-160 from trezor-crypto (third_party/ripemd160/PINNED.md,
    # precompile 0x03, operator decision 2026-10-05 extending D2): the
    # Makefile's RMD_CFLAGS exactly.
    set_source_files_properties(${EVM_RMD}/ripemd160.c ${EVM_RMD}/memzero.c
        PROPERTIES COMPILE_OPTIONS
        "-O2;-fPIC;-std=gnu11;-Wall;-Wextra;-I${EVM_RMD}")
    # the Makefile passes no -std to these: unset the C_STANDARD this
    # project's CMAKE_C_STANDARD 11 gave the target (no -std flag at all)
    set_property(TARGET nodus_evm_deps PROPERTY C_STANDARD)
    set_property(TARGET nodus_evm_deps PROPERTY C_STANDARD_REQUIRED)

    # GMP 6.3.0 (third_party/gmp/PINNED.md, operator decision D2
    # 2026-10-05): the signed upstream release tarball, sha256-checked by
    # ExternalProject before extraction, configured exactly as
    # shared/evm/Makefile does (generic triple; x86-64 --enable-fat, else
    # --disable-assembly), installed inside this build tree. Replaces the
    # unversioned find_library(gmp) / find_library(secp256k1).
    include(ExternalProject)
    set(EVM_GMP_VERSION 6.3.0)
    set(EVM_GMP_SHA256
        a3c2b80201b89e68616f4ad30bc66aee4927c3ce50e33929ca819d5c43538898)
    set(EVM_GMP_PREFIX ${CMAKE_CURRENT_BINARY_DIR}/evm_gmp/install)
    set(EVM_GMP_LIB ${EVM_GMP_PREFIX}/lib/libgmp.a)
    if(CMAKE_SYSTEM_PROCESSOR STREQUAL "x86_64")
        set(EVM_GMP_CPU_OPT --enable-fat)
    else()
        set(EVM_GMP_CPU_OPT --disable-assembly)
    endif()
    set(EVM_GMP_TRIPLE ${CMAKE_SYSTEM_PROCESSOR}-unknown-linux-gnu)
    # Extracted files KEEP the tarball's timestamps. With CMP0135 NEW they
    # all get the extraction time and their order becomes arbitrary, so
    # GMP's make may judge doc/gmp.info older than gmp.texi and call
    # makeinfo (absent on build hosts) — a build that passes or fails by
    # extraction order (measured 2026-10-05: Error 127 on doc/gmp.info).
    # A changed tarball still rebuilds: its URL_HASH is a different line.
    # Before 3.24 archive timestamps are the only behaviour.
    set(EVM_GMP_EXTRACT_TS)
    if(CMAKE_VERSION VERSION_GREATER_EQUAL 3.24)
        set(EVM_GMP_EXTRACT_TS DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
    endif()
    # `$(MAKE)` expands only inside a Makefile generator's rules (and joins
    # its jobserver); any other generator (Ninja, ...) would run the
    # literal text. There GMP's own Makefiles are driven by a make found
    # on the host.
    if(CMAKE_GENERATOR MATCHES "Make")
        set(EVM_GMP_MAKE "$(MAKE)")
    else()
        find_program(EVM_GMP_MAKE NAMES gmake make)
        if(NOT EVM_GMP_MAKE)
            message(FATAL_ERROR "GMP is built with its own Makefiles: no "
                                "gmake or make found for the "
                                "${CMAKE_GENERATOR} generator")
        endif()
    endif()
    ExternalProject_Add(nodus_evm_gmp_build
        ${EVM_GMP_EXTRACT_TS}
        URL ${EVM_GMP}/gmp-${EVM_GMP_VERSION}.tar.xz
        URL_HASH SHA256=${EVM_GMP_SHA256}
        PREFIX ${CMAKE_CURRENT_BINARY_DIR}/evm_gmp
        INSTALL_DIR ${EVM_GMP_PREFIX}
        CONFIGURE_COMMAND <SOURCE_DIR>/configure --prefix=<INSTALL_DIR>
            CC=${CMAKE_C_COMPILER}
            --build=${EVM_GMP_TRIPLE} --host=${EVM_GMP_TRIPLE}
            --enable-static --disable-shared --with-pic --disable-cxx
            ${EVM_GMP_CPU_OPT}
        BUILD_COMMAND ${EVM_GMP_MAKE}
        INSTALL_COMMAND ${EVM_GMP_MAKE} install
        BUILD_BYPRODUCTS ${EVM_GMP_LIB})
    # the include dir must exist at configure time for an IMPORTED target
    file(MAKE_DIRECTORY ${EVM_GMP_PREFIX}/include)
    add_library(nodus_evm_gmp STATIC IMPORTED GLOBAL)
    set_target_properties(nodus_evm_gmp PROPERTIES
        IMPORTED_LOCATION ${EVM_GMP_LIB}
        INTERFACE_INCLUDE_DIRECTORIES ${EVM_GMP_PREFIX}/include)
    add_dependencies(nodus_evm_gmp nodus_evm_gmp_build)

    # The engine (shared/evm) + its state trie, with the Makefile's
    # CFLAGS: -std=c11 -Wall -Wextra -Wpedantic -O2 -I. -I.. + the vendored
    # public headers. keccak256.c is shared code that uses GNU
    # `##__VA_ARGS__` in its log macros, so it is built apart with GNU C
    # (the Makefile's KECCAK_CFLAGS: -std=gnu11 -Wall -Wextra -O2 -I..).
    add_library(nodus_evm_keccak OBJECT ${SHARED_DIR}/crypto/hash/keccak256.c)
    target_compile_options(nodus_evm_keccak PRIVATE -Wall -Wextra -O2)
    target_include_directories(nodus_evm_keccak PRIVATE ${SHARED_DIR})
    set_target_properties(nodus_evm_keccak PROPERTIES
        C_STANDARD 11 C_EXTENSIONS ON POSITION_INDEPENDENT_CODE ON)

    add_library(nodus_evm STATIC
        ${EVM_DIR}/evm_u256.c
        ${EVM_DIR}/evm_state.c
        ${EVM_DIR}/evm_interp.c
        ${EVM_DIR}/evm_tx.c
        ${EVM_DIR}/evm_precompile.c
        ${EVM_DIR}/trie/evm_trie.c
        ${EVM_DIR}/trie/evm_trie_rlp.c
        # HF-9 WP6: trie proofs (prove / verify), plan §10.1 / §10.2
        ${EVM_DIR}/trie/evm_trie_proof.c
        # HF-9 WP2: the full-rebuild root (edge cross-check, per-leg
        # build-from-rows, plan §7.2 step 4) is linked into the node
        # library; its keccak mode needs the keccak object above, which is
        # why it lives here and not in the base library
        ${EVM_DIR}/trie/evm_trie_full.c
        $<TARGET_OBJECTS:nodus_evm_keccak>)
    target_compile_options(nodus_evm PRIVATE -Wall -Wextra -Wpedantic -O2)
    set_target_properties(nodus_evm PROPERTIES
        C_STANDARD 11 C_EXTENSIONS OFF POSITION_INDEPENDENT_CODE ON)
    # The vendored secp256k1.h / gmp.h are found before the system
    # /usr/include copies of a different version (CMake emits the GMP dir
    # as -isystem because the IMPORTED target also carries it; -isystem
    # dirs are still searched before the standard system directories).
    target_include_directories(nodus_evm PRIVATE
        ${EVM_DIR} ${SHARED_DIR}
        ${EVM_BLST}/bindings ${EVM_CKZG}/src ${EVM_MCL}/include
        ${EVM_SECP}/include ${EVM_RMD} ${EVM_GMP_PREFIX}/include)
    add_dependencies(nodus_evm nodus_evm_gmp_build)
    # The 0x02 / 0x03 digests come from blst's blst_sha256 and the vendored
    # RIPEMD-160, not from OpenSSL (operator decision 2026-10-05, extending
    # D2), so the EVM no longer needs OpenSSL >= 3.0.7. OpenSSL stays linked
    # for the shared SHA3-512 (crypto/hash/qgp_sha3.c).
    # libevm.a's consumer link order (shared/evm/Makefile): libevm.a
    # libevm_deps.a (blst, c-kzg, mcl, secp256k1, ripemd160) libgmp.a -lcrypto
    # -lstdc++ -lpthread. The engine's SHA3-512 / log / platform symbols
    # come from libnodus itself (a static-library cycle CMake repeats on
    # the link line).
    target_link_libraries(nodus_evm PUBLIC
        nodus_evm_deps nodus_evm_gmp
        OpenSSL::Crypto stdc++ Threads::Threads)
    target_link_libraries(nodus_evm PRIVATE nodus)
    target_link_libraries(nodus PUBLIC nodus_evm)
    # Nodus EVM activation package: the switch that adds the EVM GENERATION to
    # the compiled runtime table (nodus_witness_runtime.{h,c}
    # NODUS_RT_GEN_MAX, the generation-3 slots, the EVM_ACTIVE selfcheck).
    # PUBLIC so every target linking libnodus sees the same
    # NODUS_RT_GEN_MAX the library was built with. The messenger tree and
    # a Windows nodus never define it: their libnodus carries generations
    # 1 and 2 only, with no C++ (mcl), gmp or secp256k1 dependency — a
    # witness built there fails closed at the EVM edge (unknown tuple).
    target_compile_definitions(nodus PUBLIC NODUS_EVM_ENABLED=1)
endif()

# HF-4 (design docs/plans/2026-10-02-onchain-names-design.md rev 4 §1.5):
# the witness prints the git commit it was built from at startup, next to
# the generation-2 vote literal D2, so the runbook can compare both on all
# seven nodes before the vote. Recorded at BUILD time, not configure time:
# nodes build with `git pull` + `make` (DEPLOY_RUNBOOK.md), which does not
# re-run cmake, so a configure-time value would go stale. The helper script
# is written into the build tree (no checked-in script); the header is
# replaced only when the text changes (copy_if_different), so an unchanged
# commit does not recompile nodus_witness.c. No git / not a work tree →
# "unknown"; tracked changes on top of the commit → "<sha>-dirty".
find_package(Git QUIET)
set(NODUS_BUILD_COMMIT_HDR ${CMAKE_CURRENT_BINARY_DIR}/generated/nodus_build_commit.h)
set(NODUS_BUILD_COMMIT_SCRIPT ${CMAKE_CURRENT_BINARY_DIR}/nodus_build_commit.cmake)
file(WRITE ${NODUS_BUILD_COMMIT_SCRIPT} [=[
set(commit "unknown")
if(NOT "${GIT}" STREQUAL "")
  execute_process(COMMAND "${GIT}" rev-parse HEAD
                  WORKING_DIRECTORY "${SRC}"
                  OUTPUT_VARIABLE out RESULT_VARIABLE rc
                  OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
  if(rc EQUAL 0 AND out MATCHES "^[0-9a-f]+$")
    set(commit "${out}")
    execute_process(COMMAND "${GIT}" status --porcelain --untracked-files=no
                    WORKING_DIRECTORY "${SRC}"
                    OUTPUT_VARIABLE st RESULT_VARIABLE rc2 ERROR_QUIET)
    if(NOT rc2 EQUAL 0)
      set(commit "${commit}-status-unknown")
    elseif(NOT "${st}" STREQUAL "")
      set(commit "${commit}-dirty")
    endif()
  endif()
endif()
file(WRITE "${OUT}.tmp" "#define NODUS_BUILD_GIT_COMMIT \"${commit}\"\n")
execute_process(COMMAND "${CMAKE_COMMAND}" -E copy_if_different "${OUT}.tmp" "${OUT}")
file(REMOVE "${OUT}.tmp")
]=])
add_custom_target(nodus_build_commit
    COMMAND ${CMAKE_COMMAND} -DGIT=${GIT_EXECUTABLE}
            -DSRC=${CMAKE_CURRENT_SOURCE_DIR}
            -DOUT=${NODUS_BUILD_COMMIT_HDR}
            -P ${NODUS_BUILD_COMMIT_SCRIPT}
    BYPRODUCTS ${NODUS_BUILD_COMMIT_HDR}
    COMMENT "Recording the git commit of this nodus build"
    VERBATIM)
add_dependencies(nodus nodus_build_commit)
target_include_directories(nodus PRIVATE ${CMAKE_CURRENT_BINARY_DIR}/generated)

# Channel system disabled — heap corruption in ring/replication causes SIGABRT
target_compile_definitions(nodus PUBLIC NODUS_CHANNELS_DISABLED)

target_include_directories(nodus PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${SHARED_DIR}
    ${SHARED_DIR}/crypto
    ${MONOREPO_ROOT}/dnac/include
)
# Phase-C C1: zk headers use flat same-dir includes ("fri_verifier.h") — keep
# the dir PRIVATE so generic names (transcript.h, ...) cannot shadow anything
# for nodus consumers; witness sources include them explicitly at C2.
if(NOT WIN32)
    target_include_directories(nodus PRIVATE ${SHARED_DIR}/crypto/zk)
endif()
# OpenSSL and SQLite3 include dirs — needed regardless of standalone mode.
# When standalone, find_package above sets these. When within messenger tree,
# the parent CMakeLists.txt already called find_package and vars propagate.
if(OPENSSL_INCLUDE_DIR)
    target_include_directories(nodus PUBLIC ${OPENSSL_INCLUDE_DIR})
endif()
if(SQLite3_INCLUDE_DIRS)
    target_include_directories(nodus PUBLIC ${SQLite3_INCLUDE_DIRS})
endif()

if(NODUS_STANDALONE OR NOT DEFINED NODUS_STANDALONE)
    target_link_libraries(nodus PUBLIC
        dsa
        kem
        OpenSSL::Crypto
        ${SQLite3_LIBRARIES}
    )
else()
    # Within messenger tree — messenger handles linking OpenSSL and SQLite3
    target_link_libraries(nodus PUBLIC dsa)
endif()
# libm: cmt_flowrate.c (P2P-PORT F2) ports libs/flowrate's float64 EMA
# (`math.Exp`, flowrate.go:239) and util.go's round (`math.Modf/Ceil/Floor`).
if(NOT WIN32)
    target_link_libraries(nodus PUBLIC m)
    # P2P-PORT F5: the 4004 p2p host's handshake / ADDR-verify worker
    # threads (net/nodus_p2p_host.c since N3, R-P2P-8 / R-P2P-43). Threads::Threads,
    # not a literal `pthread`: Android's bionic has no separate libpthread
    # (messenger/CMakeLists.txt links `pthread` for Linux only for the same
    # reason), and FindThreads resolves to nothing there.
    find_package(Threads REQUIRED)
    target_link_libraries(nodus PUBLIC Threads::Threads)
else()
    # Windows: the system libraries the common sources call — Winsock
    # (nodus_tcp.c: socket, WSAStartup, …), BCryptGenRandom
    # (qgp_platform_windows.c qgp_platform_random) and winpthreads (the
    # client SDK's read thread and mutexes, nodus_client.c / nodus.h; the
    # 4004 host's worker threads, net/nodus_p2p_host.c).
    find_package(Threads REQUIRED)
    target_link_libraries(nodus PUBLIC ws2_32 bcrypt Threads::Threads)
endif()
# P2P-PORT F6: the published network file (nodus_witness_network_file.c
# nodus_network_file_*) is parsed with json-c, as nodus-server's own
# config is. Compiled in only when json-c is found (standalone: the
# pkg_check_modules above; in the messenger tree: the parent's).
if(JSONC_FOUND)
    target_compile_definitions(nodus PUBLIC NODUS_HAS_JSONC)
    target_include_directories(nodus PUBLIC ${JSONC_INCLUDE_DIRS})
    target_link_libraries(nodus PUBLIC ${JSONC_LIBRARIES})
endif()

# Security flags
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(nodus PRIVATE
        -Wall -Wextra -Werror
        -Wno-unused-parameter
        -Wno-unused-but-set-variable
        -fstack-protector-strong
        -D_FORTIFY_SOURCE=2
    )
    # -Wno-format-truncation is GCC-only (Clang doesn't recognize it)
    if(CMAKE_C_COMPILER_ID STREQUAL "GNU")
        target_compile_options(nodus PRIVATE -Wno-format-truncation)
    endif()
endif()

# ── Tests & Tools (standalone only) ──────────────────────────────────
# When built within the messenger tree, tests/tools use the standalone
# build in /opt/dna/nodus/build instead.
if(NOT NODUS_STANDALONE)
    return()
endif()

# nodus-light — the light client as a program (light client package L5):
# follows the chain over pinned 4001 sessions with the cometbft light
# client port, executing no block. Built on Linux AND Windows; it needs
# only the common source list (client SDK, light client, light store,
# pinned provider). Governing: docs/plans/decisions/2026-10-16-kurultay-25-
# summary.md (K25-1, K25-2, K25-10, items 8 and 9).
#
# `nodus-light storage` (light storage node, package 7, docs/plans/approved/
# 2026-12-23-light-storage-node.md 5.1, 11 "Packages"): the commands
# (nodus_light_storage_cmd.c, the internal header nodus_light_core.h between it
# and nodus-light.c) and the objects of the two threads (the hub, the chain
# side, the 4004 host object, the assigned files, the fresh blocks). They are
# part of the program, not of libnodus. Windows: the same list (winpthreads).
add_executable(nodus-light tools/nodus-light.c
               tools/nodus_light_storage.c
               tools/nodus_light_storage_chain.c
               tools/nodus_light_storage_files.c
               tools/nodus_light_storage_fresh.c
               tools/nodus_light_storage_host.c
               tools/nodus_light_storage_cmd.c
               tools/nodus_storage_consent.c)
target_link_libraries(nodus-light nodus dsa kem nodus)
target_compile_options(nodus-light PRIVATE -Wall -Wextra)
if(WIN32)
    # One self-contained .exe: winpthreads and the toolchain runtime are
    # linked in, so only Windows system DLLs are imported. They are loaded from
    # the system folder only: DependentLoadFlags = 0x800
    # (LOAD_LIBRARY_SEARCH_SYSTEM32) in the load configuration of the program, so
    # a DLL of the same name in the program's folder or the current folder is
    # never taken for a load-time import.
    target_link_options(nodus-light PRIVATE -static -Wl,--dependent-load-flag=0x800)
endif()

# Net-layer package N1 — the nodus_net_poll readiness backend on WINDOWS
# (select): startup reference counting, add / mod / del refusals, level IN,
# fair rotation (design §10, R7 amended), the wake from another thread,
# the connect probe, WSAENOTSOCK eviction, the empty set. Windows-only: a
# Linux configure does not see it. Not a ctest (a Windows configure stops
# before enable_testing()); run by hand, natively or under Wine — the file
# header says what Wine cannot prove and how it can lie. Linked like
# nodus-light: one self-contained .exe.
if(WIN32)
    add_executable(test_net_poll_win tests/test_net_poll_win.c)
    target_link_libraries(test_net_poll_win nodus dsa nodus ws2_32)
    target_compile_options(test_net_poll_win PRIVATE -Wall -Wextra)
    target_link_options(test_net_poll_win PRIVATE -static)
endif()

# Storage package P-B4 — the portable file layer (src/storage/nodus_fs.c)
# and the segment file on WINDOWS: 64-bit positional I/O, rename-replace
# (also of an open file), unlink, mkdir -p, UTF-8 names; with a fixture
# directory made on Linux (test_storage_segment's win_fixture case) the
# segment reader and an interrupted build + republish, byte-identical.
# Windows-only, not a ctest (as test_net_poll_win); exit 2 = fixture
# absent, which is NOT a pass. The file header says what Wine cannot prove.
if(WIN32)
    add_executable(test_seg_file_win tests/test_seg_file_win.c)
    target_link_libraries(test_seg_file_win nodus dsa nodus ws2_32)
    target_compile_options(test_seg_file_win PRIVATE -Wall -Wextra)
    target_link_options(test_seg_file_win PRIVATE -static)
endif()

# Storage package 1 — the pure storage functions (src/storage/
# nodus_storage_pure.c), the trie proof verification and full rebuild, and
# the segment reader, linked into ONE program, so the Windows source list
# is proven by linking and not only by compiling. Built where those
# sources are in the library: Windows (the common list above) and the
# standalone Linux build (nodus_evm); not in the messenger tree. Linux runs
# it as a ctest (below); on Windows it is run natively or under Wine
# (static .exe, no ctest entry, as test_seg_file_win).
if(NODUS_STANDALONE AND (WIN32 OR NODUS_EVM_ENABLED))
    add_executable(test_storage_pure tests/test_storage_pure.c)
    target_include_directories(test_storage_pure PRIVATE ${SHARED_DIR}/evm/trie)
    target_link_libraries(test_storage_pure nodus dsa nodus)
    target_compile_options(test_storage_pure PRIVATE -Wall -Wextra)
    if(WIN32)
        target_link_libraries(test_storage_pure ws2_32)
        target_link_options(test_storage_pure PRIVATE -static)
    endif()
endif()

# The window of the Windows light storage node ("Nodus Storage"): the
# words and the choice of screen (tools/nodus_storage_view.c, pure), the link
# to and from Nodus Connect (tools/nodus_storage_link.c, pure), and the Win32
# program that draws and acts (tools/nodus-storage-window.c). Contract:
# tasks/ls/gui/connect-contract.md; plan docs/plans/approved/2026-12-23-light-
# storage-node.md, operator clarifications of 2026-12-24 and 2026-12-25.
# The two tests are declared here, before the Windows return below, so that
# they are built on Windows too (a static .exe, run natively or under Wine, no
# ctest entry there); the Linux ctest entries are added after enable_testing().
# The program is Windows-only. nodus-light.exe is not changed: the window
# includes nodus-light.c (NODUS_LIGHT_NO_MAIN) as test_light_storage_cmd does
# and carries its own copy of the light storage sources.
add_executable(test_storage_link tests/test_storage_link.c
               tools/nodus_storage_link.c)
add_executable(test_storage_view tests/test_storage_view.c
               tools/nodus_storage_view.c)
foreach(_t test_storage_link test_storage_view)
    target_include_directories(${_t} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tools)
    target_compile_options(${_t} PRIVATE -Wall -Wextra)
    if(WIN32)
        target_link_libraries(${_t} nodus dsa kem nodus ws2_32)
        target_link_options(${_t} PRIVATE -static)
    else()
        target_link_libraries(${_t} nodus dsa kem nodus crypto pthread)
    endif()
endforeach()

if(WIN32)
    enable_language(RC)
    file(STRINGS include/nodus/nodus_types.h _nsw_ver
         REGEX "^#define NODUS_VERSION_(MAJOR|MINOR|PATCH)[ ]+[0-9]+")
    foreach(_l ${_nsw_ver})
        if(_l MATCHES "NODUS_VERSION_MAJOR[ ]+([0-9]+)")
            set(_nsw_v1 ${CMAKE_MATCH_1})
        elseif(_l MATCHES "NODUS_VERSION_MINOR[ ]+([0-9]+)")
            set(_nsw_v2 ${CMAKE_MATCH_1})
        elseif(_l MATCHES "NODUS_VERSION_PATCH[ ]+([0-9]+)")
            set(_nsw_v3 ${CMAKE_MATCH_1})
        endif()
    endforeach()
    set_source_files_properties(tools/nodus-storage.rc PROPERTIES
        COMPILE_DEFINITIONS "NSW_V1=${_nsw_v1};NSW_V2=${_nsw_v2};NSW_V3=${_nsw_v3}"
        OBJECT_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/tools/nodus-storage.manifest;${CMAKE_CURRENT_SOURCE_DIR}/tools/nodus-storage.ico")
    add_executable(nodus-storage WIN32 tools/nodus-storage-window.c
                   tools/nodus_storage_view.c
                   tools/nodus_storage_link.c
                   tools/nodus_light_storage.c
                   tools/nodus_light_storage_chain.c
                   tools/nodus_light_storage_files.c
                   tools/nodus_light_storage_fresh.c
                   tools/nodus_light_storage_host.c
                   tools/nodus_light_storage_cmd.c
                   tools/nodus_storage_consent.c
                   tools/nodus-storage.rc)
    target_include_directories(nodus-storage PRIVATE
                               ${CMAKE_CURRENT_SOURCE_DIR}/tools)
    target_link_libraries(nodus-storage nodus dsa kem nodus
                          user32 gdi32 shell32 comctl32 advapi32 ole32 uxtheme
                          iphlpapi ws2_32 shlwapi)
    target_compile_options(nodus-storage PRIVATE -Wall -Wextra)
    # system DLLs from the system folder only (as nodus-light above)
    target_link_options(nodus-storage PRIVATE -static -Wl,--dependent-load-flag=0x800)
endif()

# Everything below — the ctest suite, benches, the Genesis Protocol
# harness tools, the server / witness / storage / core binaries, nodus-cli
# and the fuzz targets — is Linux-only: it links the Linux-only source
# list (epoll, UDP, the witness). A Windows configure
# stops here, so it generates the library, nodus-light and the Windows-only
# test executables declared above (test_net_poll_win, test_seg_file_win,
# test_storage_pure — run natively or under Wine, no ctest entry there);
# a Linux configure is unchanged.
if(WIN32)
    return()
endif()

enable_testing()

# ── Multi-TX block refactor: register_witness_test macro ─────────────
# Convenience helper for tests created by Phases 1-15 that need access
# to internal witness primitives via NODUS_WITNESS_INTERNAL_API. Existing
# tests continue using the explicit add_executable/add_test pattern below.
#
# Usage:
#     register_witness_test(test_apply_tx_to_state)
#
# The macro:
#   - Compiles tests/${name}.c and links against nodus + dsa
#   - Defines NODUS_WITNESS_INTERNAL_API so internal headers are visible
#   - Registers the test with ctest
#
# Guarded against accidental Release builds: NODUS_WITNESS_INTERNAL_API
# would otherwise compile internal headers into the production library
# if a Release CI job ran the test target by mistake. Mirrors the
# NODUS_WITNESS_TEST_HOOKS guard from Task 4.4.
if(CMAKE_BUILD_TYPE STREQUAL "Release" AND NODUS_WITNESS_INTERNAL_API)
    message(FATAL_ERROR
        "NODUS_WITNESS_INTERNAL_API must not be set in Release builds — "
        "internal headers would leak into the production binary")
endif()

# Test hook guard (Phase 4 / Task 4.4): NODUS_WITNESS_TEST_HOOKS lets
# tests bypass production checks (e.g. propose_batch's layer-2 chained
# UTXO defense). The flag must never be set in a Release build because
# the bypass would be compiled into the shipped library.
if(CMAKE_BUILD_TYPE STREQUAL "Release" AND NODUS_WITNESS_TEST_HOOKS)
    message(FATAL_ERROR
        "NODUS_WITNESS_TEST_HOOKS must not be set in Release builds — "
        "production checks would be bypassable in the shipped binary")
endif()

function(register_witness_test name)
    add_executable(${name} tests/${name}.c)
    target_link_libraries(${name} nodus dsa nodus)
    target_compile_definitions(${name} PRIVATE NODUS_WITNESS_INTERNAL_API)
    add_test(NAME ${name} COMMAND ${name})
endfunction()

# O15J — engine-level tests that drive SYNTHETIC envelopes creating value
# from nothing (env_core_utxo_create). They cover the apply engine's
# effect plumbing, not economics, and no genesis seeding can balance
# conjured value: that is precisely what the CORE conservation equation
# forbids. Before L2-F1 they passed only because an ABSENT
# supply_tracking row skipped the equation outright — the same hole that
# let a production chain run unchecked for its whole life, now a hard
# refusal.
#
# NODUS_V2_TEST_SUPPLY is defined HERE AND NOWHERE ELSE among the targets
# this project ships. The claims TU is compiled INTO each of these test
# binaries with the macro rather than into libnodus; libnodus is STATIC,
# so the linker resolves those symbols from this object and never
# extracts the archive member — one definition, no duplicates, and the
# bypass exists in no shipped artefact. Same arrangement and same
# reasoning as the NODUS_V2_TEST_AUTHORITY gate fixture below.
#
# The absence is NOT argued from this comment: test_v2_supply_linked
# proves it with `nm` against libnodus and nodus-server, so a future edit
# that leaks the macro onto a library target fails a test.
function(register_witness_test_supply_bypass name)
    add_executable(${name} tests/${name}.c
                   src/witness/nodus_witness_v2_claims.c)
    target_link_libraries(${name} nodus dsa nodus crypto)
    target_compile_definitions(${name} PRIVATE
                               NODUS_WITNESS_INTERNAL_API
                               NODUS_V2_TEST_SUPPLY=1)
    add_test(NAME ${name} COMMAND ${name})
endfunction()

# CBOR test
add_executable(test_cbor tests/test_cbor.c)
target_link_libraries(test_cbor nodus)
add_test(NAME test_cbor COMMAND test_cbor)

# The consent request code + node config reader behind `nodus-cli consent
# <code>` (src/client/nodus_consent_req.c, decision 2026-10-14-consent-
# request-code.md): valid codes, every refusal, the config keys. Temp
# files under /tmp only; no network.
add_executable(test_consent_req tests/test_consent_req.c)
target_link_libraries(test_consent_req nodus)
add_test(NAME test_consent_req COMMAND test_consent_req)

# The network-free helpers behind `nodus-cli status`
# (src/client/nodus_node_status.c): the config reader, network-file peer
# hosts, /proc parsers on fixture files, the segment directory and chain
# database sizes, the fixed-argv runner. Fixtures under a mkdtemp
# directory in /tmp only; no network.
add_executable(test_node_status tests/test_node_status.c)
target_link_libraries(test_node_status nodus)
add_test(NAME test_node_status COMMAND test_node_status)

# `nodus-cli package` (src/client/nodus_node_package.c): the verdict matrix
# (layout x action x preflight reply), the systemd adapter against a fake
# systemctl script, the host lock, the addr_seq rule. Fixtures under a
# mkdtemp directory in /tmp only; no network, no real systemctl.
add_executable(test_node_package tests/test_node_package.c)
target_link_libraries(test_node_package nodus)
add_test(NAME test_node_package COMMAND test_node_package)

# deploy/install.sh --dry-run against a fake package and a fake systemctl:
# preserve-choice on a split host, the combined-layout refusal, core alone.
# Exit 77 = skipped (the host has nodus drop-ins or /etc/nodus.conf that the
# dry run would read) — reported as skipped, never as passed.
add_test(NAME test_install_layout
         COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/scripts/test_install_layout.sh
                 ${CMAKE_CURRENT_SOURCE_DIR}/deploy/install.sh)
set_tests_properties(test_install_layout PROPERTIES SKIP_RETURN_CODE 77)

# The two package builders, deploy/make-dist.sh and deploy/make-light-dist.sh,
# on a temporary git repository with fake programs. The help texts of THIS
# build's CMakeCache.txt go into the test's cache: an option text that names
# -fsanitize must not make a clean build unpackageable.
add_test(NAME test_make_dist
         COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/scripts/test_make_dist.sh
                 ${CMAKE_CURRENT_SOURCE_DIR}/deploy
                 ${CMAKE_BINARY_DIR}/CMakeCache.txt)

# The Linux install of the light storage node: deploy/install-light.sh (real
# runs under a temporary root), the helper deploy/nodus-light-storage, the
# service unit and website/install-light.sh, all against fake system commands
# (no root, no network, no systemd, no build). Reads NSV_NEED_FREE_GB from the
# Windows window's header and compares it with the website script's NEED_FREE_GB.
add_test(NAME test_install_light
         COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/scripts/test_install_light.sh
                 ${CMAKE_CURRENT_SOURCE_DIR}/deploy/install-light.sh
                 ${CMAKE_CURRENT_SOURCE_DIR}/deploy/nodus-light-storage
                 ${CMAKE_CURRENT_SOURCE_DIR}/deploy/nodus-light-storage.service
                 ${CMAKE_CURRENT_SOURCE_DIR}/../website/install-light.sh
                 ${CMAKE_CURRENT_SOURCE_DIR}/tools/nodus_storage_view.h)

# Phase-C C1 — shielded ZK verify stack linkage gate (pulls the whole
# consensus verify chain out of libnodus.a; a missing zk source in
# NODUS_SOURCES is a LINK error here, not a C2/C3 surprise).
# C2.1: the chain is rooted at dnac_shielded_verify_statement + the linked
# libdna sighash (serialize.c compiled alongside, nodus-cli precedent).
# d4.d: the test's three v3 cases were re-anchored onto that same entry when
# dnac_fri_verify_wire_shielded was deleted, so the gate now exercises the
# DZKF v4 decode + dnac_batch_verify chain it is meant to protect.
add_executable(test_zk_link tests/test_zk_link.c
    ${MONOREPO_ROOT}/dnac/src/transaction/serialize.c
    ${MONOREPO_ROOT}/dnac/src/ledger/chain_def_codec.c
    ${MONOREPO_ROOT}/shared/dnac/chain_config_wire.c)
target_link_libraries(test_zk_link nodus dsa nodus)
target_include_directories(test_zk_link PRIVATE ${SHARED_DIR}/crypto/zk)
add_test(NAME test_zk_link COMMAND test_zk_link)

# Ledger V2 S9 W3 — the NATIVE stateless V3 verifier gate.
# The test source lives beside the module it exercises
# (shared/crypto/zk/tests/), the same place the standalone zk suite runs it
# from, so ONE test file serves both builds and the two cannot drift.
# It links only `nodus`: shared/dnac/tx_wire.c (the V3 codec + sighash_v5 + the
# transparent-leg commitment) and native_verify_v3.c are both in NODUS_SOURCES,
# and the type-12 signature verifier is a caller-supplied function pointer the
# test fills with its own deterministic stub — so no dnac source and no
# signature source is compiled alongside. `dsa` is repeated after `nodus` for
# the same circular dependency the neighbouring gates carry.
add_executable(test_native_verify_v3
    ${SHARED_DIR}/crypto/zk/tests/test_native_verify_v3.c)
target_link_libraries(test_native_verify_v3 nodus dsa nodus)
target_include_directories(test_native_verify_v3 PRIVATE ${SHARED_DIR}/crypto/zk)
add_test(NAME test_native_verify_v3 COMMAND test_native_verify_v3)

# C2 domain separation test (needs extra nodus for dsa -> qgp_randombytes -> nodus circular dep)
add_executable(test_sign_domain_separation tests/test_sign_domain_separation.c)
target_link_libraries(test_sign_domain_separation nodus dsa nodus)
add_test(NAME test_sign_domain_separation COMMAND test_sign_domain_separation)

# Wire frame test
add_executable(test_wire tests/test_wire.c)
target_link_libraries(test_wire nodus)
add_test(NAME test_wire COMMAND test_wire)

# DHT record core (src/kad/kad_record.c): byte vectors, signature context,
# CBOR strictness, lifetime rule, reader's check, selection rule, distance.
# No network, no files, no clock.
add_executable(test_kad_record tests/test_kad_record.c)
target_link_libraries(test_kad_record nodus dsa nodus)
target_compile_options(test_kad_record PRIVATE -Wall -Wextra)
target_link_options(test_kad_record PRIVATE -Wl,--wrap=malloc)
add_test(NAME test_kad_record COMMAND test_kad_record)

# DHT record store (src/kad/kad_store.c): admission, limits, selection,
# pages, the two times, iteration, offers, hand-off removal, sweep, counters.
# One temporary SQLite file in a fresh directory under /tmp; no network.
add_executable(test_kad_store tests/test_kad_store.c)
target_link_libraries(test_kad_store nodus dsa nodus)
target_compile_options(test_kad_store PRIVATE -Wall -Wextra)
add_test(NAME test_kad_store COMMAND test_kad_store)

# DHT routing table (src/kad/kad_routing.c) against a recording transport.
# No network, no files, no clock.
add_executable(test_kad_routing tests/test_kad_routing.c)
target_link_libraries(test_kad_routing nodus dsa nodus)
target_compile_options(test_kad_routing PRIVATE -Wall -Wextra)
add_test(NAME test_kad_routing COMMAND test_kad_routing)

# DHT node lookup (src/kad/kad_lookup.c) on the simulated network
# (tests/kad_sim.c): simulated clock, no sockets, no files.
add_executable(test_kad_lookup tests/test_kad_lookup.c tests/kad_sim.c)
target_link_libraries(test_kad_lookup nodus dsa nodus)
target_compile_options(test_kad_lookup PRIVATE -Wall -Wextra)
add_test(NAME test_kad_lookup COMMAND test_kad_lookup)

# DHT client (src/kad/kad_client_wire.c, nodus_client_dput / nodus_client_dget)
# against a scripted peer on a kernel-chosen loopback port: no fixed port.
add_executable(test_kad_client tests/test_kad_client.c)
target_link_libraries(test_kad_client nodus dsa kem nodus pthread)
target_compile_options(test_kad_client PRIVATE -Wall -Wextra)
add_test(NAME test_kad_client COMMAND test_kad_client)

# DHT messages between nodes (src/kad/kad_wire.c): every field of M1 to M4.
# No network, no files, no clock.
add_executable(test_kad_wire tests/test_kad_wire.c)
target_link_libraries(test_kad_wire nodus dsa nodus)
target_compile_options(test_kad_wire PRIVATE -Wall -Wextra)
add_test(NAME test_kad_wire COMMAND test_kad_wire)

# DHT node logic (src/kad/kad_node*.c): whole nodes on the simulated network
# (tests/kad_net.c on tests/kad_sim.c), simulated clock, no sockets. The stores
# are SQLite files in a fresh directory under /tmp. The measurements T9 and T13
# read their sizes from the environment, see the headers of the tests.
foreach(kad_test node replication faults)
    add_executable(test_kad_${kad_test} tests/test_kad_${kad_test}.c
                   tests/kad_net.c tests/kad_sim.c)
    target_link_libraries(test_kad_${kad_test} nodus dsa nodus)
    target_compile_options(test_kad_${kad_test} PRIVATE -Wall -Wextra)
    add_test(NAME test_kad_${kad_test} COMMAND test_kad_${kad_test})
endforeach()

# Identity test
add_executable(test_identity tests/test_identity.c)
target_link_libraries(test_identity nodus dsa nodus)
add_test(NAME test_identity COMMAND test_identity)

# N-01: nodus_identity_save creates the secret key files 0600 (umask 0 in the
# test); mkdtemp dir under /tmp, removed at the end.
add_executable(test_identity_secret_perms tests/test_identity_secret_perms.c)
target_link_libraries(test_identity_secret_perms nodus dsa kem nodus)
# fwrite is interposed at link time to see the descriptor mode at write time.
target_link_options(test_identity_secret_perms PRIVATE -Wl,--wrap=fwrite)
add_test(NAME test_identity_secret_perms COMMAND test_identity_secret_perms)

# C-14: nodus_client_init / nodus_channel_init return -1 when the transport
# cannot be opened (epoll_create1 interposed to fail).
add_executable(test_client_init_tcp_fail tests/test_client_init_tcp_fail.c)
target_link_libraries(test_client_init_tcp_fail nodus dsa kem nodus pthread)
# epoll_create1 is interposed at link time so only the transport's epoll fails.
target_link_options(test_client_init_tcp_fail PRIVATE -Wl,--wrap=epoll_create1)
add_test(NAME test_client_init_tcp_fail COMMAND test_client_init_tcp_fail)

# Server identity start-up rule (nodus_server_identity_load_or_create;
# decision 2026-10-01-nodus-component-split item 10): create only when
# neither nodus.pk nor nodus.sk exists; an unloadable existing identity or a
# first-start save failure is refused with nothing overwritten. mkdtemp
# dirs under /tmp; the permission cases print SKIP under root.
add_executable(test_identity_load_or_create tests/test_identity_load_or_create.c)
target_link_libraries(test_identity_load_or_create nodus dsa kem nodus)
add_test(NAME test_identity_load_or_create COMMAND test_identity_load_or_create)

# Hash ring test
add_executable(test_hashring tests/test_hashring.c)
target_link_libraries(test_hashring nodus dsa nodus)
add_test(NAME test_hashring COMMAND test_hashring)

# TCP transport test
add_executable(test_tcp tests/test_tcp.c)
target_link_libraries(test_tcp nodus dsa nodus)
add_test(NAME test_tcp COMMAND test_tcp)

# Phase 3: Pending queue / backpressure test
add_executable(test_pending_queue tests/test_pending_queue.c)
target_link_libraries(test_pending_queue nodus dsa nodus)
add_test(NAME test_pending_queue COMMAND test_pending_queue)

# Inter-node auth state machine test
add_executable(test_inter_auth tests/test_inter_auth.c)
target_link_libraries(test_inter_auth nodus dsa nodus)
add_test(NAME test_inter_auth COMMAND test_inter_auth)

# Tier 1 protocol test
add_executable(test_tier1 tests/test_tier1.c)
target_link_libraries(test_tier1 nodus dsa nodus)
add_test(NAME test_tier1 COMMAND test_tier1)

# Tier 2 protocol test
add_executable(test_tier2 tests/test_tier2.c)
target_link_libraries(test_tier2 nodus dsa nodus)
add_test(NAME test_tier2 COMMAND test_tier2)

# Split item 29: an answer of the DHT reaches only the session generation
# that asked (DHT guard, core guard, both). In-process, no sockets, no file.
add_executable(test_origin_gen tests/test_origin_gen.c)
target_link_libraries(test_origin_gen nodus dsa kem nodus)
add_test(NAME test_origin_gen COMMAND test_origin_gen)

# Per-identity client session limit (NODUS_MAX_SESSIONS_PER_IDENTITY = 4):
# the 5th authentication evicts the oldest; circuit target = newest; the
# presence guard. In-process, no sockets.
add_executable(test_session_limit tests/test_session_limit.c)
target_link_libraries(test_session_limit nodus dsa kem nodus)
add_test(NAME test_session_limit COMMAND test_session_limit)

# Split S5a item 30: core's outbound 4002 dials (presence p_sync, circuits)
# pin the expected peer identity; the routing
# snapshot carries node_id. One loopback listener, no event loop run.
# Split S5a item 28: the shared 4002 dialer handshake module against an
# in-memory peer (correct pin, wrong / missing pin, bad kpk_sig, downgrade).
add_executable(test_inter_dial tests/test_inter_dial.c)
target_link_libraries(test_inter_dial nodus dsa kem nodus)
add_test(NAME test_inter_dial COMMAND test_inter_dial)

add_executable(test_presence_dial_pin tests/test_presence_dial_pin.c)
target_link_libraries(test_presence_dial_pin nodus dsa kem nodus)
add_test(NAME test_presence_dial_pin COMMAND test_presence_dial_pin)

add_executable(test_inter_circuit_uaf tests/test_inter_circuit_uaf.c)
target_link_libraries(test_inter_circuit_uaf nodus dsa kem nodus)
add_test(NAME test_inter_circuit_uaf COMMAND test_inter_circuit_uaf)

add_executable(test_inter_preauth_gate tests/test_inter_preauth_gate.c)
target_link_libraries(test_inter_preauth_gate nodus dsa kem nodus)
add_test(NAME test_inter_preauth_gate COMMAND test_inter_preauth_gate)

# The 4002 handshake role split. In-process, no sockets.
add_executable(test_inter_role_split tests/test_inter_role_split.c)
target_link_libraries(test_inter_role_split nodus dsa kem nodus)
add_test(NAME test_inter_role_split COMMAND test_inter_role_split)

# P0-A (2026-09-28): tier-1 / tier-2 / value decoders refuse a repeated map
# key and a heap field written from two maps; value types outside {1,2,3}.
add_executable(test_decode_dupkey tests/test_decode_dupkey.c)
target_link_libraries(test_decode_dupkey nodus dsa nodus)
add_test(NAME test_decode_dupkey COMMAND test_decode_dupkey)

# P0-B (2026-09-28): the client's DNAC response decoders refuse a repeated
# array key and never let a declared "count" exceed the decoded array.
# The decoders are static in nodus_client.c, so — the arrangement
# register_witness_test_supply_bypass uses for NODUS_V2_TEST_SUPPLY — this
# target compiles nodus_client.c ITSELF with NODUS_CLIENT_TEST_SEAM=1, which
# adds decode-only wrappers. libnodus is STATIC: the test's own object
# satisfies every nodus_client.c symbol, the archive member is never pulled,
# and the macro is defined on no shipped target.
add_executable(test_client_dup_array tests/test_client_dup_array.c
               src/client/nodus_client.c)
target_link_libraries(test_client_dup_array nodus dsa nodus)
target_compile_definitions(test_client_dup_array PRIVATE
                           NODUS_CLIENT_TEST_SEAM=1)
add_test(NAME test_client_dup_array COMMAND test_client_dup_array)

# dnac_token_info decoder (every field once, name <= 32 / sym <= 8 without a
# NUL, decimals <= 18 before the narrowing, tid = the one asked) and the
# dnac_msig_utxo decoder's required per-entry "tid". Same seam as
# test_client_dup_array. Default build, no environment.
add_executable(test_token_info_decode tests/test_token_info_decode.c
               src/client/nodus_client.c)
target_link_libraries(test_token_info_decode nodus dsa nodus)
target_compile_definitions(test_token_info_decode PRIVATE
                           NODUS_CLIENT_TEST_SEAM=1)
add_test(NAME test_token_info_decode COMMAND test_token_info_decode)

# dnac_validator_list_query reply decoder: the optional per-entry "dlg"
# (delegator count) — present = known count, absent = unknown (older node),
# malformed / repeated = refused. Same seam as test_client_dup_array
# (nodus_client.c compiled into the test with NODUS_CLIENT_TEST_SEAM=1;
# in-process, no sockets). Default build, no environment.
add_executable(test_client_validator_list tests/test_client_validator_list.c
               src/client/nodus_client.c)
target_link_libraries(test_client_validator_list nodus dsa nodus)
target_compile_definitions(test_client_validator_list PRIVATE
                           NODUS_CLIENT_TEST_SEAM=1)
add_test(NAME test_client_validator_list COMMAND test_client_validator_list)

# C-07 / C-08: the pending-slot allocators (an allocation failure must not
# publish the slot) and the channel client's duplicate-reply guard. Same seam
# as test_client_dup_array (nodus_client.c compiled into the test with
# NODUS_CLIENT_TEST_SEAM=1), plus -Wl,--wrap=calloc for the failure injection.
# Default build, no environment, no sockets.
add_executable(test_client_alloc_dup tests/test_client_alloc_dup.c
               src/client/nodus_client.c)
target_link_libraries(test_client_alloc_dup nodus dsa nodus pthread)
target_compile_definitions(test_client_alloc_dup PRIVATE
                           NODUS_CLIENT_TEST_SEAM=1)
target_link_options(test_client_alloc_dup PRIVATE -Wl,--wrap=calloc)
add_test(NAME test_client_alloc_dup COMMAND test_client_alloc_dup)

# C-10 (b) / C-07 end to end: the real client against a fake node on
# 127.0.0.1:0 — an error reply without a valid code is a protocol error, and a
# pending slot whose reply buffer cannot be allocated sends no request.
# -Wl,--wrap=calloc is the failure seam. Default build, no environment.
add_executable(test_client_error_wire tests/test_client_error_wire.c)
target_link_libraries(test_client_error_wire nodus dsa kem nodus pthread)
target_link_options(test_client_error_wire PRIVATE -Wl,--wrap=calloc)
add_test(NAME test_client_error_wire COMMAND test_client_error_wire)

# Circuit wire protocol test (VPN mesh Faz 1)
add_executable(test_circuit_wire tests/test_circuit_wire.c)
target_link_libraries(test_circuit_wire nodus dsa nodus)
add_test(NAME test_circuit_wire COMMAND test_circuit_wire)

add_executable(test_circuit_ri_wire tests/test_circuit_ri_wire.c)
target_link_libraries(test_circuit_ri_wire nodus dsa nodus)
add_test(NAME test_circuit_ri_wire COMMAND test_circuit_ri_wire)

add_executable(test_circuit_table tests/test_circuit_table.c)
target_link_libraries(test_circuit_table nodus dsa nodus)
add_test(NAME test_circuit_table COMMAND test_circuit_table)

# Circuit live integration test (same-nodus bridge, VPN mesh Faz 1)
add_executable(test_circuit_live tests/test_circuit_live.c)
target_link_libraries(test_circuit_live nodus dsa nodus)
add_test(NAME test_circuit_live COMMAND test_circuit_live)

# Cross-nodus circuit live integration test (VPN mesh Faz 1)
add_executable(test_circuit_cross_live tests/test_circuit_cross_live.c)
target_link_libraries(test_circuit_cross_live nodus dsa nodus pthread)
add_test(NAME test_circuit_cross_live COMMAND test_circuit_cross_live)
set_tests_properties(test_circuit_cross_live PROPERTIES RUN_SERIAL TRUE)

# Circuit latency probe — PQ-VoIP Faz 0 netem characterization (manual, NOT a
# ctest: run inside a netns with netem via tests/run_circuit_netem.sh).
add_executable(circuit_latency_probe tests/circuit_latency_probe.c)
target_link_libraries(circuit_latency_probe nodus dsa nodus pthread)

# Tier 3 protocol test (BFT CBOR)
add_executable(test_tier3 tests/test_tier3.c)
target_link_libraries(test_tier3 nodus dsa nodus)
add_test(NAME test_tier3 COMMAND test_tier3)

# Channel storage test
add_executable(test_channel_store tests/test_channel_store.c)
target_link_libraries(test_channel_store nodus dsa nodus)
add_test(NAME test_channel_store COMMAND test_channel_store)

# Server integration test
add_executable(test_server tests/test_server.c)
target_link_libraries(test_server nodus dsa nodus pthread)
add_test(NAME test_server COMMAND test_server)

# Client SDK test
add_executable(test_client tests/test_client.c)
target_link_libraries(test_client nodus dsa nodus pthread)
add_test(NAME test_client COMMAND test_client)

# Client server-key pin (nodus_client_config_t.pinned_server_fps; web wallet
# NODUS send design package (c1)): a pinned client refuses every weak
# handshake path (no kpk / cached key / unsigned kpk / bad or missing
# mpk_sig / key not in the list) and an unpinned one behaves as before;
# client timeouts run on the monotonic clock. Real server on 15400-15404 (15409 stays free)
# (test-unique), fake server on 127.0.0.1:0.
add_executable(test_client_pin tests/test_client_pin.c)
target_link_libraries(test_client_pin nodus dsa kem nodus pthread)
add_test(NAME test_client_pin COMMAND test_client_pin)

# nodus_client_dnac_spend (680f9475): a success reply without a uint
# "status" is NODUS_ERR_PROTOCOL_ERROR, never status 0 = APPROVED; an
# error reply returns its code. Real client vs a fake server on
# 127.0.0.1:0 (test_client_pin.c's fake pattern).
add_executable(test_client_spend_status tests/test_client_spend_status.c)
target_link_libraries(test_client_spend_status nodus dsa kem nodus pthread)
add_test(NAME test_client_spend_status COMMAND test_client_spend_status)

# O15C-D — request/result correlation: a response never reaches the
# wrong request, and a reply to an abandoned request is not captured.
# This is what makes the late "unknown txn" warning an attribution gap
# rather than a delivery defect.
add_executable(test_client_request_correlation
    tests/test_client_request_correlation.c)
target_link_libraries(test_client_request_correlation nodus dsa nodus pthread)
add_test(NAME test_client_request_correlation
         COMMAND test_client_request_correlation)

# WebSocket entry (RFC 6455) — the pure codec: frame parser and opening
# handshake, no socket. Links libcrypto directly for the EVP SHA-1 the
# accept value uses.
add_executable(test_ws_frame tests/test_ws_frame.c)
target_link_libraries(test_ws_frame nodus dsa nodus OpenSSL::Crypto)
add_test(NAME test_ws_frame COMMAND test_ws_frame)

add_executable(test_ws_upgrade tests/test_ws_upgrade.c)
target_link_libraries(test_ws_upgrade nodus dsa nodus OpenSSL::Crypto)
add_test(NAME test_ws_upgrade COMMAND test_ws_upgrade)

# WebSocket entry end to end: a real nodus_server with ws_port, driven from
# the test thread (no server thread), a loopback C client doing the Upgrade
# and the first tier-2 step, the per-real-IP cap and the handshake timeout.
# Ports 153xx are unique to this test (see the parallel-safety note below).
add_executable(test_ws_server tests/test_ws_server.c)
target_link_libraries(test_ws_server nodus dsa nodus OpenSSL::Crypto)
add_test(NAME test_ws_server COMMAND test_ws_server)

# Deferred connection close: nodus_tcp_disconnect called from a frame
# callback — on another connection with an event in the same epoll batch,
# and on the callback's own connection — must never touch freed memory and
# must run on_disconnect exactly once. Listens on 127.0.0.1:0 (kernel-chosen
# port), so it shares no port with any other test. Meaningful as a
# use-after-free check when built with -fsanitize=address (see its header).
add_executable(test_tcp_deferred_close tests/test_tcp_deferred_close.c)
target_link_libraries(test_tcp_deferred_close nodus dsa nodus)
add_test(NAME test_tcp_deferred_close COMMAND test_tcp_deferred_close)

# Opt-in 4002 sealed streams, both roles, owner gate and worker generations.
# Kernel-chosen loopback ports; no environment or files. Orchestrator also
# runs this target under AddressSanitizer/UndefinedBehaviorSanitizer.
add_executable(test_inter_session tests/test_inter_session.c)
target_link_libraries(test_inter_session nodus dsa kem nodus crypto)
add_test(NAME test_inter_session COMMAND test_inter_session)

# 4001 session glue, transport level (approved plan 2026-11-02-4001-ws-session-
# build-plan 4.1): trusted list, initiator without ML-KEM, write-lock owner,
# and the WebSocket entry. Kernel-chosen loopback ports; no environment.
add_executable(test_client_session tests/test_client_session.c)
target_link_libraries(test_client_session nodus dsa kem nodus crypto pthread)
add_test(NAME test_client_session COMMAND test_client_session)

add_executable(test_ws_session tests/test_ws_session.c)
target_link_libraries(test_ws_session nodus dsa kem nodus crypto)
add_test(NAME test_ws_session COMMAND test_ws_session)

# Load measurement of the 4001 key-exchange line (plan 4.5). A DRIVER, not a
# test: no add_test, run by hand and alone (see the file header).
add_executable(bench_4001_session_load tests/bench_4001_session_load.c)
target_link_libraries(bench_4001_session_load nodus dsa kem nodus crypto pthread)

add_executable(test_inter_admission tests/test_inter_role_split.c)
target_compile_definitions(test_inter_admission PRIVATE NODUS_TEST_ADMISSION=1)
target_link_libraries(test_inter_admission nodus dsa kem nodus crypto)
add_test(NAME test_inter_admission COMMAND test_inter_admission)

add_executable(test_inter_layout tests/test_circuit_cross_live.c)
target_compile_definitions(test_inter_layout PRIVATE NODUS_TEST_INTER_LAYOUT=1)
target_link_libraries(test_inter_layout nodus dsa kem nodus crypto)
add_test(NAME test_inter_layout COMMAND test_inter_layout)
set_tests_properties(test_inter_layout PROPERTIES RUN_SERIAL TRUE)

add_executable(test_inter_config tests/test_presence_dial_pin.c tools/nodus_node_config.c)
target_compile_definitions(test_inter_config PRIVATE NODUS_TEST_INTER_CONFIG=1)
target_include_directories(test_inter_config PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tools)
target_link_libraries(test_inter_config nodus dsa kem nodus crypto)
add_test(NAME test_inter_config COMMAND test_inter_config)

add_executable(test_inter_witness_role tests/test_inter_preauth_gate.c)
target_compile_definitions(test_inter_witness_role PRIVATE NODUS_TEST_WITNESS_ROLE=1)
target_link_libraries(test_inter_witness_role nodus dsa kem nodus crypto)
add_test(NAME test_inter_witness_role COMMAND test_inter_witness_role)

# Read budget: one nodus_tcp_poll call reads at most
# NODUS_TCP_READ_BUDGET_FRAMES frames of one connection, the rest is still
# delivered (in order) by later calls under EPOLLET, and a connection on the
# pending-read list that gets closed is dropped from it. Listens on
# 127.0.0.1:0 (kernel-chosen port). Build with -fsanitize=address for the
# use-after-free checks to be hard failures (see its header).
add_executable(test_tcp_read_budget tests/test_tcp_read_budget.c)
target_link_libraries(test_tcp_read_budget nodus dsa nodus)
add_test(NAME test_tcp_read_budget COMMAND test_tcp_read_budget)

# Client-port output limits (BUGS.md D-17): a peer that does not read its
# answers is paused, then closed at the ceiling; plain and sealed-session
# transports, limits-off controls, nodus_tcp_request_close. Kernel-chosen
# loopback ports, no files, no fixed port. See its header.
add_executable(test_tcp_out_limit tests/test_tcp_out_limit.c)
target_link_libraries(test_tcp_out_limit nodus dsa kem nodus crypto pthread)
add_test(NAME test_tcp_out_limit COMMAND test_tcp_out_limit)

# Portable TCP listener (bandwidth role, Windows light node): listen on
# 127.0.0.1:0 with the bound port read back, accept, one frame each way,
# close; and the plain listener's per-IP limit (NODUS_MAX_CONNS_PER_IP)
# refusing the connection past it. Public API only, so the same source
# also compiles with mingw against the Windows select() loop. Kernel-chosen
# port, no environment, no files.
add_executable(test_tcp_listen_portable tests/test_tcp_listen_portable.c)
target_link_libraries(test_tcp_listen_portable nodus dsa nodus)
add_test(NAME test_tcp_listen_portable COMMAND test_tcp_listen_portable)

# D-19 — a full pool closes one connection of the newcomer's own class
# instead of refusing the newcomer (nodus_tcp_t.evict_when_full): the pure
# choice function (hand-computed cases) and real loopback sockets, source
# addresses 127.a.b.c by bind(). Listens on 127.0.0.1:0 and a WebSocket
# listener on port 0 (kernel-chosen), no environment. Holds ~2100
# descriptors; raises RLIMIT_NOFILE and FAILS if that is impossible.
add_executable(test_tcp_evict tests/test_tcp_evict.c)
target_link_libraries(test_tcp_evict nodus dsa nodus)
add_test(NAME test_tcp_evict COMMAND test_tcp_evict)

# Client-port front door (operator's simple version, 2026-10-14): the
# dnac_spend cost formula and the per-session chain budget with an injected
# monotonic time; conn->max_payload closing a connection at an over-cap
# header; nodus_tcp_t.read_budget_frames honoured. Listens on 127.0.0.1:0
# (kernel-chosen port), no environment.
add_executable(test_rpc_front_door tests/test_rpc_front_door.c)
target_link_libraries(test_rpc_front_door nodus dsa kem nodus)
add_test(NAME test_rpc_front_door COMMAND test_rpc_front_door)

# Component split S2: the transport's Unix domain socket entry (decision
# 2026-10-01-nodus-component-split item 7) — socket file mode 0600, frame
# round-trip both ways, SO_PEERCRED refusal of a wrong uid (real accept
# path, listener configured for geteuid()+1, plus the decision function
# with injected credentials), stale/live/regular-file handling at the
# path, unlink on close. Uses its own mkdtemp dir under /tmp; no ports.
add_executable(test_tcp_unix tests/test_tcp_unix.c)
target_link_libraries(test_tcp_unix nodus dsa nodus)
add_test(NAME test_tcp_unix COMMAND test_tcp_unix)

# B-01: nodus_types.h is a configure dependency (CMT_SOFTWARE_VERSION is read
# from it at configure time). Checks the generated build files, no rebuild.
add_test(NAME test_version_reconfigure
         COMMAND ${CMAKE_COMMAND} -DBUILD_DIR=${CMAKE_BINARY_DIR}
                 -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_version_reconfigure.cmake)

# B-08: the Stage F state-root helper compares all 64 bytes of global_root and
# block_id in every mode (synthetic chain databases, no node, no port).
add_test(NAME test_stagef_diff_selftest
         COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_stagef_diff_selftest.sh)

# K-02: nodus-cli checks the result of every nodus_random call (source-shape
# check; the governance proposal nonce used to be drawn as a bare statement).
add_test(NAME test_cli_random_checked
         COMMAND ${CMAKE_COMMAND}
                 -DCLI_SOURCE=${CMAKE_CURRENT_SOURCE_DIR}/tools/nodus-cli.c
                 -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_cli_random_checked.cmake)

# D-22: transport diagnostics go through QGP_LOG, never straight to stderr.
add_executable(test_tcp_no_stderr tests/test_tcp_no_stderr.c)
target_link_libraries(test_tcp_no_stderr nodus dsa nodus)
add_test(NAME test_tcp_no_stderr COMMAND test_tcp_no_stderr)

# Component split S3: the witness IPC (witness/nodus_witness_ipc.c) against
# the core's IPC chain backend (server/nodus_chain_backend_ipc.c) over a
# real socket in a mkdtemp dir — preface + dnac_* request reach the witness
# handler with the session's key/token and the reply reaches the client
# unchanged; session_closed makes find_session_conn NULL; no witness →
# the decision-20 error; a non-preface first frame is closed; the status
# snapshot round-trips. Test handlers stand in for the witness; no ports.
add_executable(test_witness_ipc tests/test_witness_ipc.c)
target_link_libraries(test_witness_ipc nodus dsa nodus)
add_test(NAME test_witness_ipc COMMAND test_witness_ipc)

# The DHT behind the storage program's boundary: dht/nodus_dht_ipc.c (the
# nodus-storage runtime with a real DHT in a mkdtemp dir) against core's IPC
# DHT backend (server/nodus_dht_backend_ipc.c) over a real storage.sock, and
# other nodes played over real 4002 sessions on kernel-chosen loopback ports.
# What it proves and how it can lie: its header.
add_executable(test_kad_ipc tests/test_kad_ipc.c)
target_link_libraries(test_kad_ipc nodus dsa kem nodus crypto)
target_compile_options(test_kad_ipc PRIVATE -Wall -Wextra)
add_test(NAME test_kad_ipc COMMAND test_kad_ipc)

# Split S5b fix round F2: frames queued in a 4002 dial's auth queue are
# re-sent ENCRYPTED, in order, when the channel key is set
# (nodus_inter_dial_conn_open) — two loopback transports, ephemeral port.
add_executable(test_inter_pending_replay tests/test_inter_pending_replay.c)
target_link_libraries(test_inter_pending_replay nodus dsa nodus)
add_test(NAME test_inter_pending_replay COMMAND test_inter_pending_replay)

# 2026-07-21 parallel-safety: every server-spawning test now uses a FULLY
# explicit, test-unique port set (test_server 140xx, test_circuit_live
# 150xx, test_client 151xx, test_server_init_fail_closes 152xx,
# test_ws_server 153xx, test_client_pin 154xx, test_client_session 15500-15505
# and bench_4001_session_load 15510-15515 (both fixed-port: not in parallel),
# test_circuit_cross_live 16xxx/17xxx) — an unset peer/witness port made
# nodus_server_init bind the production defaults 4002/4004, which collided
# under `ctest -j`. No shared ports remain, so no RESOURCE_LOCK is needed.

# Regression: nodus_server_init partial-failure must release everything it
# acquired (fd-leak fix; a leaked LISTEN socket held ports hostage).
add_executable(test_server_init_fail_closes tests/test_server_init_fail_closes.c)
target_link_libraries(test_server_init_fail_closes nodus dsa nodus)
add_test(NAME test_server_init_fail_closes COMMAND test_server_init_fail_closes)

# Presence table + protocol test
add_executable(test_presence tests/test_presence.c)
target_link_libraries(test_presence nodus dsa nodus)
add_test(NAME test_presence COMMAND test_presence)

# Witness transaction verification test
add_executable(test_witness_verify tests/test_witness_verify.c)
target_link_libraries(test_witness_verify nodus dsa nodus)
add_test(NAME test_witness_verify COMMAND test_witness_verify)

# Witness ↔ DNAC tx_hash parity test (F-CRYPTO-10 chain_id binding +
# per-type appended fields). Ensures nodus_witness_recompute_tx_hash
# matches dnac_tx_compute_hash() byte-for-byte for every TX type.
add_executable(test_witness_tx_hash_parity tests/test_witness_tx_hash_parity.c)
target_link_libraries(test_witness_tx_hash_parity nodus dsa nodus crypto)
add_test(NAME test_witness_tx_hash_parity COMMAND test_witness_tx_hash_parity)

# Ledger V2 S1 — legacy tx-hash KAT: links the REAL client implementation
# (dnac transaction.c/serialize.c, nodus-cli precedent) alongside the witness
# recompute and the shared codec; pins fixed hash literals captured from the
# pre-S1 struct-walk algorithm.
# NOTE: sources listed explicitly — the DNAC_TX_WIRE_SOURCES variable is
# set() further down this file (nodus-cli section) and would expand EMPTY
# here (CMake evaluates top-to-bottom).
add_executable(test_tx_hash_kat tests/test_tx_hash_kat.c
    ${MONOREPO_ROOT}/dnac/src/transaction/transaction.c
    ${MONOREPO_ROOT}/dnac/src/transaction/serialize.c
    ${MONOREPO_ROOT}/dnac/src/ledger/chain_def_codec.c)
target_link_libraries(test_tx_hash_kat nodus dsa nodus crypto)
add_test(NAME test_tx_hash_kat COMMAND test_tx_hash_kat)

# Ledger V2 S1 — Wire V3 + ExecutionContext codec tests (byte-literal KATs,
# mutation sweep, truncation/trailing/version negatives).
add_executable(test_tx_wire_v3 tests/test_tx_wire_v3.c)
target_link_libraries(test_tx_wire_v3 nodus dsa nodus)
add_test(NAME test_tx_wire_v3 COMMAND test_tx_wire_v3)

# Ledger V2 S1 — per-chain parameter boundary: chain_def-committed supply
# drives genesis Rule P.2 and the chain identity (genesis block hash).
add_executable(test_chain_params tests/test_chain_params.c
    ${MONOREPO_ROOT}/dnac/src/transaction/block.c
    ${MONOREPO_ROOT}/dnac/src/ledger/chain_def_codec.c)
target_link_libraries(test_chain_params nodus dsa nodus crypto)
add_test(NAME test_chain_params COMMAND test_chain_params)

# Ledger V2 S2 — inactive tagged root hierarchy: oracle-pinned KATs,
# witness loaders over real sqlite state, 7/7 determinism.
add_executable(test_roots_v2 tests/test_roots_v2.c)
target_link_libraries(test_roots_v2 nodus dsa nodus crypto)
# Storage reward v1: the independent oracle's vectors, read at run time
# with json-c (linked through nodus PUBLIC when found). Without json-c the
# test FAILS (it does not skip) — see test_storage_kat.
if(JSONC_FOUND)
    target_compile_definitions(test_roots_v2 PRIVATE
        STORAGE_REWARD_KAT_PATH="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/storage_reward_kat.json")
endif()
add_test(NAME test_roots_v2 COMMAND test_roots_v2)

# HF-7 P1a — the snapshot design §8.9 S1-S8 root functions against the
# independent oracle's KAT (nodus/tests/vectors/hf7_root_coverage_kat.json),
# literals compiled in: no json-c, no env, no file read at run time.
add_executable(test_roots_hf7 tests/test_roots_hf7.c)
target_link_libraries(test_roots_hf7 nodus dsa nodus crypto)
add_test(NAME test_roots_hf7 COMMAND test_roots_hf7)

# Light storage node, package 2 (plan docs/plans/approved/2026-12-23-light-
# storage-node.md §5.2, §5.3, §10 T2, T3, T10): the pure verification of a
# state proof and its rows into the hold and probe lists
# (src/storage/nodus_storage_assign.c). It calls evm_trie_full_root and
# evm_trie_proof_verify_batch (nodus_evm), so it joins the library only
# where the EVM runtime is; the Windows list above carries it with the trie
# sources. test_storage_assign
# drives the witness's real generation-6 boundary path and compares the lists
# with the witness's own assignment table; test_storage_assign_verify
# refuses each wrong input once. In-memory trie stores; test_storage_assign
# writes a mkdtemp directory under /tmp (removed at the end). No environment.
if(NODUS_EVM_ENABLED)
    target_sources(nodus PRIVATE src/storage/nodus_storage_assign.c)
    register_witness_test(test_storage_assign)
    register_witness_test(test_storage_assign_verify)

    # The wallet's checks of one received state proof (plan docs/plans/
    # approved/2026-12-29-wallet-node-list.md 5.1, 5.2, 6.2, 9.1, 9.3;
    # package L1): src/client/nodus_state_check.c joins the library with the
    # file it leans on (above); the coin leaf of leg 1 is the client's own
    # copy, dnac/src/ledger/merkle_verify.c (OpenSSL EVP, already linked).
    target_sources(nodus PRIVATE
        src/client/nodus_state_check.c
        ${MONOREPO_ROOT}/dnac/src/ledger/merkle_verify.c)
endif()

# Light storage node, package 7, step 1 (plan docs/plans/approved/2026-12-23-
# light-storage-node.md 5.1, 5.2, 5.10, 5.11, section 10 T3, T10, T13): the
# chain side of `nodus-light storage`. tools/nodus_light_storage.c (what the
# two threads share) and tools/nodus_light_storage_chain.c (the refresh, when
# it runs, the sessions) are compiled INTO the test, as test_nodus_light does
# with nodus-light.c: they are not part of libnodus. The test drives the
# refresh with scripted nodes over a generation-8 state built in the file,
# the hub with threads, the schedule as a table, and the deletion decision one
# condition at a time. Needs the EVM runtime (the trie), like test_storage_
# assign. Run: ctest -R 'test_light_storage_chain|test_storage_consent'.
# NODUS_LS_TSAN=ON builds ONLY this test with -fsanitize=thread (it cannot
# share a build with -fsanitize=address); the thread cases are written for it.
# Writes a mkdtemp directory under $TMPDIR (removed); no environment.
# test_storage_consent: the consent signer that left nodus-cli.c
# (tools/nodus_storage_consent.c), text equal to the old text but for the
# randomized signature line; no file, no network.
if(NODUS_EVM_ENABLED)
    add_executable(test_light_storage_chain tests/test_light_storage_chain.c
                   tools/nodus_light_storage.c
                   tools/nodus_light_storage_chain.c)
    target_include_directories(test_light_storage_chain PRIVATE
                               ${CMAKE_CURRENT_SOURCE_DIR}/tools)
    target_link_libraries(test_light_storage_chain nodus dsa nodus crypto pthread)
    target_compile_definitions(test_light_storage_chain PRIVATE
                               NODUS_WITNESS_INTERNAL_API)
    target_compile_options(test_light_storage_chain PRIVATE -Wall -Wextra)
    option(NODUS_LS_TSAN "test_light_storage_chain with -fsanitize=thread" OFF)
    if(NODUS_LS_TSAN)
        target_compile_options(test_light_storage_chain PRIVATE
                               -fsanitize=thread -g -O1)
        target_link_options(test_light_storage_chain PRIVATE -fsanitize=thread)
    endif()
    add_test(NAME test_light_storage_chain COMMAND test_light_storage_chain)

    # Light storage node, package 7, second step, point 6 (plan 5.6, 6.4,
    # section 10 T9): the host thread's driver of the downloader,
    # tools/nodus_light_storage_fresh.c, compiled INTO the test like the chain
    # side above (it is not part of libnodus), over the chain fixture of
    # tests/test_span_fixture.h and fake 0x40 peers; no socket, thread or
    # clock. The wrap is its one fault seam: the next writes of a span file or
    # a segment build fail (nodus_fs_pwrite_all). Run: ctest -R
    # test_light_storage_fresh. NODUS_LS_TSAN builds it with ThreadSanitizer
    # too (the object is one thread's, so it finds nothing of its own; the hub
    # it uses is the one the chain test runs with threads). Writes a mkdtemp
    # directory under $TMPDIR (removed); no environment.
    add_executable(test_light_storage_fresh tests/test_light_storage_fresh.c
                   tools/nodus_light_storage.c
                   tools/nodus_light_storage_fresh.c)
    target_include_directories(test_light_storage_fresh PRIVATE
                               ${CMAKE_CURRENT_SOURCE_DIR}/tools)
    target_link_libraries(test_light_storage_fresh nodus dsa nodus crypto pthread)
    target_compile_definitions(test_light_storage_fresh PRIVATE
                               NODUS_WITNESS_INTERNAL_API)
    target_compile_options(test_light_storage_fresh PRIVATE -Wall -Wextra)
    target_link_options(test_light_storage_fresh PRIVATE
                        -Wl,--wrap=nodus_fs_pwrite_all)
    if(NODUS_LS_TSAN)
        target_compile_options(test_light_storage_fresh PRIVATE
                               -fsanitize=thread -g -O1)
        target_link_options(test_light_storage_fresh PRIVATE -fsanitize=thread)
    endif()
    add_test(NAME test_light_storage_fresh COMMAND test_light_storage_fresh)
endif()
# Light storage node, package 7, step 2 (plan 5.1, 5.7 to 5.10, T9, T11 to
# T13): the HOST THREAD's object, tools/nodus_light_storage_host.c, compiled
# INTO the test with the hub and the chain side (none is in libnodus). Real 4004
# hosts on loopback, each on its own 127.0.0.x with the production filters
# (allow_duplicate_ip off), a hand-built context, the test as the chain thread.
# Kernel-chosen ports; a mkdtemp directory under $TMPDIR (removed); no
# environment. Run: ctest -R test_light_storage_host. NODUS_LS_TSAN=ON builds
# this test with -fsanitize=thread too (the two threads on storage.db).
if(NODUS_EVM_ENABLED)
    add_executable(test_light_storage_host tests/test_light_storage_host.c
                   tools/nodus_light_storage.c
                   tools/nodus_light_storage_chain.c
                   tools/nodus_light_storage_files.c
                   tools/nodus_light_storage_fresh.c
                   tools/nodus_light_storage_host.c)
    target_include_directories(test_light_storage_host PRIVATE
                               ${CMAKE_CURRENT_SOURCE_DIR}/tools)
    target_link_libraries(test_light_storage_host nodus dsa kem nodus crypto pthread)
    target_compile_definitions(test_light_storage_host PRIVATE
                               NODUS_WITNESS_INTERNAL_API)
    target_compile_options(test_light_storage_host PRIVATE -Wall -Wextra)
    if(NODUS_LS_TSAN)
        target_compile_options(test_light_storage_host PRIVATE
                               -fsanitize=thread -g -O1)
        target_link_options(test_light_storage_host PRIVATE -fsanitize=thread)
    endif()
    add_test(NAME test_light_storage_host COMMAND test_light_storage_host)
endif()
# Light storage node, package 7, step 2, part 2a (plan 5.4, 5.10 "Deletion",
# T7, T8, T13): the fetch of the ASSIGNED FILES, tools/nodus_light_storage_files.c,
# compiled INTO the test with the hub, the chain side and the host object, on real
# 4004 hosts over loopback and REAL segment files (a generated chain of whole
# segments, exported by the full node's own export). The hash-list service of the
# chain side is covered in test_light_storage_chain. Run: ctest -R
# test_light_storage_files (minutes: every piece costs the 100 ms flush
# throttle). NODUS_LS_TSAN=ON builds it with -fsanitize=thread. mkdtemp under
# $TMPDIR (removed); no environment.
if(NODUS_EVM_ENABLED)
    add_executable(test_light_storage_files tests/test_light_storage_files.c
                   tools/nodus_light_storage.c
                   tools/nodus_light_storage_chain.c
                   tools/nodus_light_storage_files.c
                   tools/nodus_light_storage_fresh.c
                   tools/nodus_light_storage_host.c)
    target_include_directories(test_light_storage_files PRIVATE
                               ${CMAKE_CURRENT_SOURCE_DIR}/tools)
    target_link_libraries(test_light_storage_files nodus dsa kem nodus crypto pthread)
    target_compile_definitions(test_light_storage_files PRIVATE
                               NODUS_WITNESS_INTERNAL_API)
    target_compile_options(test_light_storage_files PRIVATE -Wall -Wextra)
    if(NODUS_LS_TSAN)
        target_compile_options(test_light_storage_files PRIVATE
                               -fsanitize=thread -g -O1)
        target_link_options(test_light_storage_files PRIVATE -fsanitize=thread)
    endif()
    add_test(NAME test_light_storage_files COMMAND test_light_storage_files)
endif()
# The fresh blocks and the assigned files JOINED in the host object, on real
# 4004 hosts over loopback: test_light_storage_join. At the production epoch
# length only the first of its three cases runs (a whole period has 17280
# blocks). NODUS_LS_TSAN as above. mkdtemp under $TMPDIR (removed); no
# environment.
if(NODUS_EVM_ENABLED)
    add_executable(test_light_storage_join tests/test_light_storage_join.c
                   tools/nodus_light_storage.c
                   tools/nodus_light_storage_files.c
                   tools/nodus_light_storage_fresh.c
                   tools/nodus_light_storage_host.c)
    target_include_directories(test_light_storage_join PRIVATE
                               ${CMAKE_CURRENT_SOURCE_DIR}/tools)
    target_link_libraries(test_light_storage_join nodus dsa kem nodus crypto pthread)
    target_compile_definitions(test_light_storage_join PRIVATE
                               NODUS_WITNESS_INTERNAL_API)
    target_compile_options(test_light_storage_join PRIVATE -Wall -Wextra)
    if(NODUS_LS_TSAN)
        target_compile_options(test_light_storage_join PRIVATE
                               -fsanitize=thread -g -O1)
        target_link_options(test_light_storage_join PRIVATE -fsanitize=thread)
    endif()
    add_test(NAME test_light_storage_join COMMAND test_light_storage_join)
endif()
add_executable(test_storage_consent tests/test_storage_consent.c
               tools/nodus_storage_consent.c)
target_include_directories(test_storage_consent PRIVATE
                           ${CMAKE_CURRENT_SOURCE_DIR}/tools)
target_link_libraries(test_storage_consent nodus dsa nodus crypto)
target_compile_options(test_storage_consent PRIVATE -Wall -Wextra)
add_test(NAME test_storage_consent COMMAND test_storage_consent)

# Ledger V2 S2 — BlockHeader V2 codec: oracle-pinned KATs, mutation sweep,
# strict negatives, deterministic fuzz.
add_executable(test_block_v2 tests/test_block_v2.c)
target_link_libraries(test_block_v2 nodus dsa nodus crypto)
add_test(NAME test_block_v2 COMMAND test_block_v2)

# Ledger V2 S3 — validator-set snapshot codec: oracle-pinned KATs,
# round-trip byte identity, bounds/duplicate/ruleset/seed negatives.
add_executable(test_vset_wire tests/test_vset_wire.c)
target_link_libraries(test_vset_wire nodus dsa nodus crypto)
add_test(NAME test_vset_wire COMMAND test_vset_wire)

# HF-6 slice 1 — validator consent message layout, expiry rule, FIPS 204
# ctx signatures (cross-ctx / plain-verify negatives), validator_id.
add_executable(test_valbind_wire tests/test_valbind_wire.c)
target_link_libraries(test_valbind_wire nodus dsa nodus crypto)
add_test(NAME test_valbind_wire COMMAND test_valbind_wire)

# HF-6 slice 5a — water-fill power cap: the independent oracle's vectors
# (shared/dnac/tests/power_cap_oracle.py), fail-closed cases, input-order
# preservation, permutation determinism, "no share exceeds r′".
add_executable(test_power_cap tests/test_power_cap.c)
target_link_libraries(test_power_cap nodus dsa nodus crypto)
add_test(NAME test_power_cap COMMAND test_power_cap)

# Ledger V2 S3 — QC V2: preimage KAT, quorum table, and a REAL-KEY
# adversarial suite (non-member, duplicate, unsorted, wrong-context,
# key-rotation) plus an informational N=30 verify benchmark.
add_executable(test_qc_v2 tests/test_qc_v2.c)
target_link_libraries(test_qc_v2 nodus dsa nodus crypto)
add_test(NAME test_qc_v2 COMMAND test_qc_v2)

# cometbft @709fd12b → C port, wave R1-A — the five foundation tests. Each
# file's header states what it proves, what it requires (a default build,
# nothing else), what it leaves behind (nothing) and how it can lie (the
# SHA3-512 vectors are self-consistent freezes derived by python, not an
# oracle from cometbft's own output).
add_executable(test_cmt_merkle tests/test_cmt_merkle.c)
target_link_libraries(test_cmt_merkle nodus dsa nodus crypto)
add_test(NAME test_cmt_merkle COMMAND test_cmt_merkle)

add_executable(test_cmt_bits tests/test_cmt_bits.c)
target_link_libraries(test_cmt_bits nodus dsa nodus crypto)
add_test(NAME test_cmt_bits COMMAND test_cmt_bits)

add_executable(test_cmt_safemath tests/test_cmt_safemath.c)
target_link_libraries(test_cmt_safemath nodus dsa nodus crypto)
add_test(NAME test_cmt_safemath COMMAND test_cmt_safemath)

add_executable(test_cmt_time tests/test_cmt_time.c)
target_link_libraries(test_cmt_time nodus dsa nodus crypto)
add_test(NAME test_cmt_time COMMAND test_cmt_time)

add_executable(test_cmt_pb tests/test_cmt_pb.c)
target_link_libraries(test_cmt_pb nodus dsa nodus crypto)
add_test(NAME test_cmt_pb COMMAND test_cmt_pb)

add_executable(test_cmt_block tests/test_cmt_block.c)
target_link_libraries(test_cmt_block nodus dsa nodus crypto)
add_test(NAME test_cmt_block COMMAND test_cmt_block)

add_executable(test_cmt_vote tests/test_cmt_vote.c)
target_link_libraries(test_cmt_vote nodus dsa nodus crypto)
add_test(NAME test_cmt_vote COMMAND test_cmt_vote)

add_executable(test_cmt_part_set tests/test_cmt_part_set.c)
target_link_libraries(test_cmt_part_set nodus dsa nodus crypto)
add_test(NAME test_cmt_part_set COMMAND test_cmt_part_set)

# cometbft @709fd12b → C port, wave R1-C — validator set (cometbft's own
# ProposerSelection1/2 vectors), results, params, genesis. Each file's
# header states what it proves / requires / leaves behind / how it can lie.
add_executable(test_cmt_validator_set tests/test_cmt_validator_set.c)
target_link_libraries(test_cmt_validator_set nodus dsa nodus crypto)
add_test(NAME test_cmt_validator_set COMMAND test_cmt_validator_set)

add_executable(test_cmt_results tests/test_cmt_results.c)
target_link_libraries(test_cmt_results nodus dsa nodus crypto)
add_test(NAME test_cmt_results COMMAND test_cmt_results)

add_executable(test_cmt_params tests/test_cmt_params.c)
target_link_libraries(test_cmt_params nodus dsa nodus crypto)
add_test(NAME test_cmt_params COMMAND test_cmt_params)

add_executable(test_cmt_genesis tests/test_cmt_genesis.c)
target_link_libraries(test_cmt_genesis nodus dsa nodus crypto)
add_test(NAME test_cmt_genesis COMMAND test_cmt_genesis)

# cometbft @709fd12b → C port, wave R1-D — VerifyCommit (real ML-DSA-87
# signatures), duplicate-vote evidence + EvidenceList, state helpers
# (MedianTime, MakeGenesisState, MakeBlock, Copy). Each file's header
# states what it proves / requires / leaves behind / how it can lie.
add_executable(test_cmt_validation tests/test_cmt_validation.c)
target_link_libraries(test_cmt_validation nodus dsa nodus crypto)
add_test(NAME test_cmt_validation COMMAND test_cmt_validation)

# light/verifier.go + the VerifyCommitLightTrusting family (2026-10-16).
# The file header states what it proves / requires / leaves behind / how
# it can lie.
add_executable(test_cmt_light_verifier tests/test_cmt_light_verifier.c)
target_link_libraries(test_cmt_light_verifier nodus dsa nodus crypto)
add_test(NAME test_cmt_light_verifier COMMAND test_cmt_light_verifier)

# types/light.go LightBlock (ValidateBasic, proto round trip) and the
# light/provider mock; light/store/db over SQLite (makes and removes a
# temporary database in the working directory). Light client package 1
# (2026-10-16). Each file header states what it proves / requires /
# leaves behind / how it can lie.
add_executable(test_cmt_light_block tests/test_cmt_light_block.c)
target_link_libraries(test_cmt_light_block nodus dsa nodus crypto)
add_test(NAME test_cmt_light_block COMMAND test_cmt_light_block)

add_executable(test_cmt_light_store tests/test_cmt_light_store.c)
target_link_libraries(test_cmt_light_store nodus dsa nodus crypto)
add_test(NAME test_cmt_light_store COMMAND test_cmt_light_store)

# light/client.go + light/trust_options.go — light client packages 2-3
# (2026-10-16): the client_test.go cases without goroutines or the
# network, the detector-dependent ones included, plus the Kurultay #25
# item-9 agreement and cap rows (makes and removes temporary databases in
# the working directory). The file header states what it proves /
# requires / leaves behind / how it can lie.
add_executable(test_cmt_light_client tests/test_cmt_light_client.c)
target_link_libraries(test_cmt_light_client nodus dsa nodus crypto)
add_test(NAME test_cmt_light_client COMMAND test_cmt_light_client)

# light/detector.go — light client package 3 (2026-10-16): the
# detector_test.go cases without goroutines or evidence delivery, and the
# project rows (K25-3 priority-only divergence, attack → local record,
# witness behind, bounds). Same temporary databases; same file-header
# contract.
add_executable(test_cmt_light_detector tests/test_cmt_light_detector.c)
target_link_libraries(test_cmt_light_detector nodus dsa nodus crypto)
# BUGS.md Z-47: -Wl,--wrap=calloc is the attack-record allocation seam
# (t_attack_record_alloc_fails); unarmed, every call is the real calloc.
target_link_options(test_cmt_light_detector PRIVATE -Wl,--wrap=calloc)
add_test(NAME test_cmt_light_detector COMMAND test_cmt_light_detector)

# nodus-light's start-up / trust-root paths — light client package L9
# (2026-10-19, K25-12 / K25-10 / K25-2 / K25-11): the test INCLUDES
# tools/nodus-light.c (NODUS_LIGHT_NO_MAIN) and drives root_pick_at,
# root_auto and the construction over mock pinned nodes serving real
# signed light blocks, with the program's light store in a temporary
# directory (removed). Same warnings as nodus-light. The file header
# states what it proves / requires / leaves behind / how it can lie.
add_executable(test_nodus_light tests/test_nodus_light.c)
target_include_directories(test_nodus_light PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tools)
target_link_libraries(test_nodus_light nodus dsa nodus crypto)
target_compile_options(test_nodus_light PRIVATE -Wall -Wextra)
# The provider-memory case (plan D4, package L1) runs the real
# nodus_light_provider.c over three wrapped client calls; unarmed, each
# wrapper calls the real function, so every other case runs as before.
target_link_options(test_nodus_light PRIVATE
    -Wl,--wrap=nodus_client_dnac_light_block
    -Wl,--wrap=nodus_client_conn_generation
    -Wl,--wrap=nodus_client_server_fp)
add_test(NAME test_nodus_light COMMAND test_nodus_light)

# `nodus-light storage` (light storage node, package 7, third step; plan
# docs/plans/approved/2026-12-23-light-storage-node.md 5.1, 5.8, 5.10, 5.11,
# section 10): the actions and the two threads, tools/nodus_light_storage_cmd.c
# compiled INTO the test together with the objects of the two threads, and
# nodus-light.c included (NODUS_LIGHT_NO_MAIN) as test_nodus_light does. The
# light client of `run` is scripted; nothing needs the network. NODUS_LS_TSAN
# builds this test with ThreadSanitizer. mkdtemp under $TMPDIR (removed);
# about 90 s (20 starts and stops, the silent-node stop, a check stopped
# after 3 s, the 1 s lock probes of `status`). Run: ctest -R test_light_storage_cmd.
if(NODUS_EVM_ENABLED)
    add_executable(test_light_storage_cmd tests/test_light_storage_cmd.c
                   tools/nodus_light_storage.c
                   tools/nodus_light_storage_chain.c
                   tools/nodus_light_storage_files.c
                   tools/nodus_light_storage_fresh.c
                   tools/nodus_light_storage_host.c
                   tools/nodus_light_storage_cmd.c
                   tools/nodus_storage_consent.c)
    target_include_directories(test_light_storage_cmd PRIVATE
                               ${CMAKE_CURRENT_SOURCE_DIR}/tools)
    target_link_libraries(test_light_storage_cmd nodus dsa kem nodus crypto pthread)
    target_compile_options(test_light_storage_cmd PRIVATE -Wall -Wextra)
    if(NODUS_LS_TSAN)
        target_compile_options(test_light_storage_cmd PRIVATE
                               -fsanitize=thread -g -O1)
        target_link_options(test_light_storage_cmd PRIVATE -fsanitize=thread)
    endif()
    add_test(NAME test_light_storage_cmd COMMAND test_light_storage_cmd)
endif()

add_executable(test_cmt_evidence tests/test_cmt_evidence.c)
target_link_libraries(test_cmt_evidence nodus dsa nodus crypto)
add_test(NAME test_cmt_evidence COMMAND test_cmt_evidence)

# HF-10 WP2 — the evidence pool and verification against an in-memory chain
# and pending store. Default build, no environment, `ctest -j` safe.
add_executable(test_cmt_evpool tests/test_cmt_evpool.c)
target_link_libraries(test_cmt_evpool nodus dsa kem nodus crypto pthread)
add_test(NAME test_cmt_evpool COMMAND test_cmt_evpool)

add_executable(test_cmt_state tests/test_cmt_state.c)
target_link_libraries(test_cmt_state nodus dsa nodus crypto)
add_test(NAME test_cmt_state COMMAND test_cmt_state)

# cometbft @709fd12b → C port, wave R2-A — vote sets: the seven vote_set_test.go
# scenarios plus weight-vs-count and the C-only capacity bounds; the two
# height_vote_set_test.go scenarios plus SetRound's round -1, POLInfo and the
# peer catch-up bound. Default build, `ctest -j` safe; see each file's header.
add_executable(test_cmt_vote_set tests/test_cmt_vote_set.c)
target_link_libraries(test_cmt_vote_set nodus dsa nodus crypto)
add_test(NAME test_cmt_vote_set COMMAND test_cmt_vote_set)

add_executable(test_cmt_hvs tests/test_cmt_hvs.c)
target_link_libraries(test_cmt_hvs nodus dsa nodus crypto)
add_test(NAME test_cmt_hvs COMMAND test_cmt_hvs)

# cometbft @709fd12b → C port, wave R2-B — the consensus-package codecs
# (msgs.go, WAL record types), the timeout ticker's rule, the private
# validator's signing logic, the handshake classifier. Default build,
# `ctest -j` safe; see each file's header for the four items.
add_executable(test_cmt_msgs tests/test_cmt_msgs.c)
target_link_libraries(test_cmt_msgs nodus dsa nodus crypto)
add_test(NAME test_cmt_msgs COMMAND test_cmt_msgs)

add_executable(test_cmt_wal tests/test_cmt_wal.c)
target_link_libraries(test_cmt_wal nodus dsa nodus crypto)
add_test(NAME test_cmt_wal COMMAND test_cmt_wal)

add_executable(test_cmt_ticker tests/test_cmt_ticker.c)
target_link_libraries(test_cmt_ticker nodus dsa nodus crypto)
add_test(NAME test_cmt_ticker COMMAND test_cmt_ticker)

add_executable(test_cmt_privval tests/test_cmt_privval.c)
target_link_libraries(test_cmt_privval nodus dsa nodus crypto)
add_test(NAME test_cmt_privval COMMAND test_cmt_privval)

add_executable(test_cmt_replay tests/test_cmt_replay.c)
target_link_libraries(test_cmt_replay nodus dsa nodus crypto)
add_test(NAME test_cmt_replay COMMAND test_cmt_replay)

# cometbft @709fd12b → C port, wave R2-C — the state machine's host-free
# parts: the round-step walk of a non-validator, the seven entry guards as
# predicates, the timeout acceptance rule, the internal queue's order and its
# overflow fault, proposer selection, voteTime's clamp, the config-derived
# durations and the replay END_HEIGHT rule. It does NOT reach the slot
# allocator, any block, any signature or finalizeCommit — the file's own
# "how it can lie" section says which and why, and the scenario suite that
# drives a whole height is wave R2-T's test_cmt_cs.c.
# Default build, `ctest -j` safe; see the file's header for the four items.
add_executable(test_cmt_cs_unit tests/test_cmt_cs_unit.c)
target_link_libraries(test_cmt_cs_unit nodus dsa nodus crypto)
add_test(NAME test_cmt_cs_unit COMMAND test_cmt_cs_unit)

# cometbft @709fd12b → C port, wave R2-T — the scenario suite: whole heights
# driven through cmt_cs's public surface against a deterministic host
# fixture (tests/test_cmt_common.h, the C stand-in for the reference's
# consensus/common_test.go). Ported from state_test.go, byzantine_test.go and
# mempool_test.go; each scenario names the Go func it comes from. Slow — it
# makes a few hundred real ML-DSA-87 signatures. Default build, `ctest -j`
# safe; the file's header lists what it proves and, at length, what it
# cannot reach.
add_executable(test_cmt_cs tests/test_cmt_cs.c)
target_link_libraries(test_cmt_cs nodus dsa nodus crypto)
add_test(NAME test_cmt_cs COMMAND test_cmt_cs)

# cometbft @709fd12b → C port, wave R2-BYZ — the multi-node byzantine
# partition test: four independent state machines behind a deterministic
# router (tests/test_cmt_multinode.h, the reactor stand-in) with a
# connectivity matrix that starts partitioned and heals. Ported from
# byzantine_test.go's TestByzantineConflictingProposalsWithPartition, plus
# two C-only scenarios the driver makes cheap. The one test in the suite that
# asks "do N nodes fork" rather than "does one node react correctly". Slow —
# real ML-DSA-87 signatures across four nodes. Default build, `ctest -j` safe;
# both files' headers list what they cannot reach.
add_executable(test_cmt_byzantine tests/test_cmt_byzantine.c)
target_link_libraries(test_cmt_byzantine nodus dsa nodus crypto)
add_test(NAME test_cmt_byzantine COMMAND test_cmt_byzantine)

# HF-10 plan T-11 — the test-only double-sign hook of cmt_cs.c
# (cs_fault_double_sign, NODUS_FAULT_DOUBLE_SIGN_HEIGHT). The hook exists
# only in a -DQGP_FAULT_INJECT=ON build, so the test is registered only
# there (the file refuses to compile without the macro). Single validator,
# a few dozen real ML-DSA-87 signatures; `ctest -j` safe, no files, no ports.
if(QGP_FAULT_INJECT)
    add_executable(test_cmt_double_sign tests/test_cmt_double_sign.c)
    target_link_libraries(test_cmt_double_sign nodus dsa nodus crypto)
    add_test(NAME test_cmt_double_sign COMMAND test_cmt_double_sign)
endif()

# cometbft @709fd12b → C port, wave R3-A — consensus/reactor_test.go: the
# ten message ValidateBasic tables, the two Receive-before-InitPeer/AddPeer
# cases, and the multi-node reactor scenarios over an in-memory switch (real
# cmt_conr reactors per node, per-link queues with the reference's send-queue
# capacities). Real ML-DSA-87 signatures; default build, `ctest -j` safe;
# the file header lists the BLOCKED reference tests and how it can lie.
add_executable(test_cmt_conr tests/test_cmt_conr.c)
target_link_libraries(test_cmt_conr nodus dsa nodus crypto)
add_test(NAME test_cmt_conr COMMAND test_cmt_conr)

# cometbft @709fd12b → C port, wave R3-M — the Flood mempool's tests:
# libs/clist/clist_test.go (the CList, plus the C-only refcount cases),
# mempool/clist_mempool_test.go + cache_test.go + ids_test.go + the
# TestMempoolVectors codec rows (the CList mempool), and mempool/
# reactor_test.go over an in-memory switch (the Txs gossip reactor). No
# clock, no files; each header lists the concurrency tests NOT PORTED.
add_executable(test_cmt_clist tests/test_cmt_clist.c)
target_link_libraries(test_cmt_clist nodus dsa nodus crypto)
add_test(NAME test_cmt_clist COMMAND test_cmt_clist)

add_executable(test_cmt_mem tests/test_cmt_mem.c)
target_link_libraries(test_cmt_mem nodus dsa nodus crypto)
add_test(NAME test_cmt_mem COMMAND test_cmt_mem)

add_executable(test_cmt_memr tests/test_cmt_memr.c)
target_link_libraries(test_cmt_memr nodus dsa nodus crypto)
add_test(NAME test_cmt_memr COMMAND test_cmt_memr)

# cometbft @709fd12b → C port — blocksync (decision
# 2026-09-29-blocksync-before-testnet.md): the channel-0x40 message codec
# against hand-derived types.pb.go vectors, the block pool under a fake
# clock (peerConnWait, requests, second peer, timeouts, ban, redo,
# IsCaughtUp), and the reactor over an in-memory switch with a real signed
# chain (serve, two-store sync, bad commit → stop + ban + redo, switch to
# consensus). No network, no files; default build, `ctest -j` safe; each
# header says how it can lie.
add_executable(test_cmt_bsync_msgs tests/test_cmt_bsync_msgs.c)
target_link_libraries(test_cmt_bsync_msgs nodus dsa nodus crypto)
add_test(NAME test_cmt_bsync_msgs COMMAND test_cmt_bsync_msgs)

add_executable(test_cmt_bsync_pool tests/test_cmt_bsync_pool.c)
target_link_libraries(test_cmt_bsync_pool nodus dsa nodus crypto)
add_test(NAME test_cmt_bsync_pool COMMAND test_cmt_bsync_pool)

add_executable(test_cmt_bsync_reactor tests/test_cmt_bsync_reactor.c)
target_link_libraries(test_cmt_bsync_reactor nodus dsa nodus crypto)
add_test(NAME test_cmt_bsync_reactor COMMAND test_cmt_bsync_reactor)

# State sync SS-4 hand-off (plan §5.4 item 7, DV-10): the reactor's offline
# state-sync height (cmt_bsync_reactor_init_ex); inert stub hosts.
add_executable(test_cmt_ss_handoff tests/test_cmt_ss_handoff.c)
target_link_libraries(test_cmt_ss_handoff nodus dsa nodus crypto)
add_test(NAME test_cmt_ss_handoff COMMAND test_cmt_ss_handoff)

# cometbft @v0.38.27 → C port, statesync (package SS-2): one test binary per
# module, each documents what it proves, what it needs and how it can lie.
add_executable(test_cmt_ss_messages tests/test_cmt_ss_messages.c)
target_link_libraries(test_cmt_ss_messages nodus dsa nodus crypto)
add_test(NAME test_cmt_ss_messages COMMAND test_cmt_ss_messages)

add_executable(test_cmt_ss_snapshots tests/test_cmt_ss_snapshots.c)
target_link_libraries(test_cmt_ss_snapshots nodus dsa nodus crypto)
add_test(NAME test_cmt_ss_snapshots COMMAND test_cmt_ss_snapshots)

add_executable(test_cmt_ss_chunks tests/test_cmt_ss_chunks.c)
target_link_libraries(test_cmt_ss_chunks nodus dsa nodus crypto)
add_test(NAME test_cmt_ss_chunks COMMAND test_cmt_ss_chunks)

add_executable(test_cmt_ss_syncer tests/test_cmt_ss_syncer.c)
target_link_libraries(test_cmt_ss_syncer nodus dsa nodus crypto)
add_test(NAME test_cmt_ss_syncer COMMAND test_cmt_ss_syncer)

add_executable(test_cmt_ss_reactor tests/test_cmt_ss_reactor.c)
target_link_libraries(test_cmt_ss_reactor nodus dsa nodus crypto)
add_test(NAME test_cmt_ss_reactor COMMAND test_cmt_ss_reactor)

# cometbft @709fd12b → C port, fleet P2P-PORT phase F1 —
# p2p/conn/secret_connection_test.go: the handshake over an in-memory pipe
# with REAL ML-KEM-1024 + ML-DSA-87 keys, the ReadWrite chunking case,
# and the session design's negative cases (tampered transcript inputs,
# version / chain mismatch before KEM, KEYX twice, round-3 ciphertext and
# public key, counter replay / gap / reflection / overflow, AUTHSIG verify
# failure, 0x0A strictness). No clock, no sockets, no files; default
# build, `ctest -j` safe; the file header says how it can lie.
add_executable(test_p2p_secret tests/test_p2p_secret.c)
target_link_libraries(test_p2p_secret nodus dsa kem nodus crypto)
add_test(NAME test_p2p_secret COMMAND test_p2p_secret)

# DHT v2 sub-package 3a step 1 — byte pins of today's 4004 SecretConnection
# (handshake framing, T / key / challenge, sealed-frame nonce, purpose 0x0A),
# literal bytes + one python3-computed vector. Must pass on the UNCHANGED
# base commit; default build, no environment, `ctest -j` safe.
add_executable(test_p2p_secret_kat tests/test_p2p_secret_kat.c)
target_link_libraries(test_p2p_secret_kat nodus dsa kem nodus crypto)
add_test(NAME test_p2p_secret_kat COMMAND test_p2p_secret_kat)

# cometbft @709fd12b → C port, fleet P2P-PORT phase F2 —
# p2p/conn/connection_test.go's single-threaded cases (send/receive over a
# loopback pair, TrySend on a full queue, unknown channel, long message,
# pong timeout, multiple pings/pongs, bad encoding, unknown message type,
# channel overflow, ConnVectors) + split/reassembly, priority selection,
# flowrate and flush-throttle timing on a FAKE clock, FlushStop, and one
# end-to-end run over two real F1 SecretConnections. No real clock, no
# sockets, no files; default build, `ctest -j` safe.
add_executable(test_p2p_mconn tests/test_p2p_mconn.c)
target_link_libraries(test_p2p_mconn nodus dsa kem nodus crypto)
add_test(NAME test_p2p_mconn COMMAND test_p2p_mconn)

# cometbft @709fd12b → C port, fleet P2P-PORT phase F3 —
# p2p/netaddress.go, key.go, node_info.go (codec vectors, Validate,
# CompatibleWith) and, over in-memory pipes with REAL ML-DSA-87 /
# ML-KEM-1024 keys, transport.go + switch.go: connect and exchange,
# wrong chain / network / P2P version, the dial pin before Encaps,
# duplicate ID / IP, the listener limit and the bonded exemption (K2),
# the 3 s handshake deadline, a stale-generation job result, StopPeerForError,
# persistent redial with backoff, the cross-dial tie-break. Fake clock and
# fixed rand; no sockets, no files, no threads; default build, `ctest -j`
# safe; the file header says how it can lie.
add_executable(test_p2p_switch tests/test_p2p_switch.c)
target_link_libraries(test_p2p_switch nodus dsa kem nodus crypto)
add_test(NAME test_p2p_switch COMMAND test_p2p_switch)

# Net-layer package N1 — the nodus_net_poll readiness backend on Linux
# (epoll): add / mod / del, level vs edge, RDHUP / HUP / ERR kept apart,
# the wake from another thread + its drain, the connect probe (refused and
# succeeded), the wait cap. Loopback sockets only; the file header says
# how it can lie.
add_executable(test_net_poll tests/test_net_poll.c)
target_link_libraries(test_net_poll nodus)
add_test(NAME test_net_poll COMMAND test_net_poll)
# Hang guard only (the wake case waits without a time limit; only the
# wake ends it) — no assertion depends on this bound.
set_tests_properties(test_net_poll PROPERTIES TIMEOUT 120)

# cometbft @709fd12b → C port, fleet P2P-PORT phase F4 —
# p2p/pex/addrbook_test.go + pex_reactor_test.go's single-threaded cases:
# the NetAddress proto conversions; the address book (add / pick / mark
# good / bad / reinstate, bucket placement with a fixed key, selection
# sizes, save / load round trip with signed records re-verified and a
# tampered one dropped); the signed ADDR record (R-P2P-4: chain id, key,
# ip / port, 0x0B, seq — each refusal); and, over in-memory pipes with
# REAL ML-DSA-87 / ML-KEM-1024 keys, the PEX reactor: request → addrs,
# the unsolicited-list ban, the request-rate stop, private IDs never
# gossiped, the own-record push, ensurePeers up to the outbound limit and
# a split response. Fake clock, seeded PRNG; no sockets, no files, no
# threads; default build, `ctest -j` safe; the file header says how it
# can lie.
add_executable(test_p2p_pex tests/test_p2p_pex.c)
target_link_libraries(test_p2p_pex nodus dsa kem nodus crypto)
add_test(NAME test_p2p_pex COMMAND test_p2p_pex)

# P2P-PORT F5 — test_cmt_net (the deleted nodus_witness_cmt_net glue) is
# DELETED with its subject; its successor is test_witness_p2p below.
# test_cmt_live is PORTED onto the 4004 host (fix round 1): the genesis-
# time gate with a real p2p peer admitted at go-live, CheckTx through the
# live mempool, a restart reopening the same role.
# P2P-PORT F6 — the published network file + the pin-at-start check
# (nodus_witness_network_file.c). Only with json-c, which the subject needs.
if(JSONC_FOUND)
    register_witness_test(test_network_file)
endif()

add_executable(test_cmt_live tests/test_cmt_live.c)
target_link_libraries(test_cmt_live nodus dsa kem nodus crypto)
add_test(NAME test_cmt_live COMMAND test_cmt_live)

# cometbft @709fd12b → C port, fleet P2P-PORT phase F5 — the 4004 p2p
# host (nodus_witness_p2p): two in-process nodes on 127.0.0.1 with REAL
# keys over REAL sockets and the REAL worker threads — consensus reactor
# messages on 0x20-0x23, mempool on 0x30, a 0x71 approval round trip
# collected by a node for its own identity (dnac_cc_collect: request on
# 0x71 to a seat, the seat's refusal back, the reply read off the
# requesting 4001 session's socket), a 0x70 bundle request/response, the
# unbonded inbound cap with a bonded peer admitted, a wrong-chain peer
# refused, a restart re-dialing its persistent peers. Needs loopback TCP;
# the file header says how it can lie.
add_executable(test_witness_p2p tests/test_witness_p2p.c)
target_link_libraries(test_witness_p2p nodus dsa kem nodus crypto pthread)
add_test(NAME test_witness_p2p COMMAND test_witness_p2p)

# Net-layer package N3 — the witness-free 4004 host (net/nodus_p2p_host):
# two hosts with no witness on 127.0.0.1 (REAL keys, sockets, worker
# threads, PEX off, all-NULL policy), one dialing the other as its
# persistent peer; a payload (37 B one way, 1500 B — split and
# reassembled — the other) plus a sentinel each way through a caller's
# test reactor on channel 0x7E, each received exactly once; one host freed
# and rebuilt with the same identity, data dir and port, redialed by the
# other, and the exchange repeated; a second _start, _start after a failed
# init and _poll after free refused; inits refused before anything is
# built (no ML-KEM key) and after the listener exists (external_ip "x")
# each freed twice; the temp directory's removal checked. Needs loopback
# TCP (kernel-chosen ports); the file header says how it can lie.
add_executable(test_p2p_host tests/test_p2p_host.c)
target_link_libraries(test_p2p_host nodus dsa kem nodus crypto pthread)
add_test(NAME test_p2p_host COMMAND test_p2p_host)

# Light storage node plan 5.8, package 4 first step — the check connection
# (net/nodus_p2p_reach): a separate authenticated 4004 connection between two
# hosts already connected, outside the host's connection set, under the
# PRODUCTION filters (allow_duplicate_ip off, each host on its own loopback
# address 127.0.0.x with a test-only dial source). Kernel-chosen ports; the
# file header says how it can lie. nodus_p2p_reach.c is in the common source
# list beside nodus_p2p_host.c, which calls it.
add_executable(test_p2p_reach tests/test_p2p_reach.c)
target_link_libraries(test_p2p_reach nodus dsa kem nodus crypto pthread)
add_test(NAME test_p2p_reach COMMAND test_p2p_reach)
# The bytes of channel 0x74 and the asker's verdict (pure; no sockets).
add_executable(test_p2p_reach_wire tests/test_p2p_reach_wire.c)
target_link_libraries(test_p2p_reach_wire nodus dsa kem nodus crypto)
add_test(NAME test_p2p_reach_wire COMMAND test_p2p_reach_wire)
# Light storage node plan 5.7 (package 4, third step): who may stay connected,
# members without a key, the replaceable dial list, the socket and memory
# budget, the own address at run time. Kernel-chosen ports on 127.0.0.x.
add_executable(test_p2p_admission tests/test_p2p_admission.c)
target_link_libraries(test_p2p_admission nodus dsa kem nodus crypto pthread)
add_test(NAME test_p2p_admission COMMAND test_p2p_admission)

# Ledger V2 O15A — obligation 1: an allocation failure in or beneath the
# QC path is a NODE FAULT, never a consensus verdict. malloc/calloc are
# interposed at LINK time (--wrap) so the code under test is the
# PRODUCTION code, unmodified: no test-only allocation hook is compiled
# into the shipped library. The interposer is armed around the exact call
# under test and fails the Nth allocation inside that window, and the
# sweep covers every site the path actually reaches. Each fault assertion
# is paired with its converse (malformed bytes must still be a VERDICT) so
# the suite cannot pass by turning everything into a fault.
add_executable(test_v2_qc_alloc_fault tests/test_v2_qc_alloc_fault.c)
target_link_libraries(test_v2_qc_alloc_fault nodus dsa nodus crypto)
target_link_options(test_v2_qc_alloc_fault PRIVATE
                    -Wl,--wrap=malloc -Wl,--wrap=calloc)
# --wrap sees only real calls: at -O2 (a Release build) GCC removes the test's
# own malloc/free pair in its interposer self-check (section 8), the
# interposer never sees it and the check fails although nothing is wrong
# (read in the disassembly, 2026-10-14). The allocation built-ins are off
# for this test's own translation unit only; the library is unchanged.
target_compile_options(test_v2_qc_alloc_fault PRIVATE
                       -fno-builtin-malloc -fno-builtin-calloc -fno-builtin-free)
add_test(NAME test_v2_qc_alloc_fault COMMAND test_v2_qc_alloc_fault)

# Ledger V2 O15A — obligation 5: the state validated for migration must be
# the state migrated. Uses a SECOND sqlite3 connection to the same file
# (not a second handle) to write at the migration seam, because the v8->v9
# migration DROPs and rebuilds v2_blocks and its safety rests entirely on
# the table being empty. O14 rated this LOW on the grounds that no second
# writer exists today — a deployment property, not a code property — so
# the invariant is tested directly instead of assumed.
add_executable(test_v2_migration_toctou tests/test_v2_migration_toctou.c)
target_link_libraries(test_v2_migration_toctou nodus dsa nodus crypto)
add_test(NAME test_v2_migration_toctou COMMAND test_v2_migration_toctou)

# Ledger V2 O15B — the activation gate, ingress reachability and the
# network result algebra.
#
# NODUS_V2_TEST_AUTHORITY is defined ONLY on test targets that deliberately
# compile the gate TU in, and on NO library or server target. It compiles in
# the test-only fixture that can grant synthetic activation authority, which
# is the only way the ARMED ingress/sync paths can be exercised without
# deriving a real chain.
#
# O15J Faz 3 corrected the older wording here, which claimed "HERE AND
# NOWHERE ELSE": test_v2_sync_claims used to carry the macro alongside this
# target too, so the sentence was false where it mattered most at the time.
# R3 W4 deleted test_v2_sync_claims.c with the closed consensus lane
# (nodus_witness_v2_sync_serve_block, its last live dependency, is gone) —
# this target is once again the only one carrying the macro, but the
# sentence stays corrected rather than reverting to the disproven claim.
# What is true — and what test_v2_gate_linked actually proves — is the
# absence from every SHIPPED artefact, which is the claim the gate exists to
# defend.
#
# The symbol's ABSENCE from libnodus and nodus-server is not argued from
# this line; test_v2_gate_linked proves it with `nm` against the linked
# binaries, so a future edit that leaks the macro onto a library target
# fails a test rather than passing review.
#
# The gate TU is compiled INTO THIS TEST BINARY, with the macro, rather than
# into libnodus. That is what makes the absence proof airtight instead of
# merely configured: the fixture's DEFINITION exists nowhere else, so no
# combination of link flags can pull it into a shipped artefact. libnodus is
# STATIC, so the linker resolves the gate symbols from this object and never
# extracts the archive member — one definition, no duplicates.
#
# The first attempt defined the macro only for the test's own translation
# unit, which compiled but did not link: the declaration was visible and the
# definition was (correctly) absent from libnodus. That failure is the same
# fact this arrangement now relies on.
add_executable(test_v2_gate
               tests/test_v2_gate.c
               src/witness/nodus_witness_v2_gate.c)
target_compile_definitions(test_v2_gate PRIVATE NODUS_V2_TEST_AUTHORITY=1)
target_link_libraries(test_v2_gate nodus dsa nodus crypto)
add_test(NAME test_v2_gate COMMAND test_v2_gate)

# Ledger V2 O15B — canonical BlockMessage v1 codec: round trips, byte-exact
# offsets, truncation at every boundary, trailing bytes, non-canonical
# forms, over-cap fields and overflowed lengths.
add_executable(test_blockmsg_v2 tests/test_blockmsg_v2.c)
target_link_libraries(test_blockmsg_v2 nodus dsa nodus crypto)
add_test(NAME test_blockmsg_v2 COMMAND test_blockmsg_v2)

# O15B §8 — the transport must never kill its host process on a peer
# disconnect, and must never count a partial write as complete.
#
# This test deliberately leaves SIGPIPE at its DEFAULT disposition: with a
# handler installed it would pass even with the MSG_NOSIGNAL fix reverted,
# which is exactly the wrong test. If the transport ever raises SIGPIPE
# again, this dies by signal rather than printing a failure.
add_executable(test_tcp_sigpipe tests/test_tcp_sigpipe.c)
target_link_libraries(test_tcp_sigpipe nodus dsa nodus crypto)
add_test(NAME test_tcp_sigpipe COMMAND test_tcp_sigpipe)

# Ledger V2 O15B — LINK GATE. A source-level test cannot prove what is in a
# shipped binary: this test binary compiles the fixture in on purpose, so
# its own symbol table says nothing about production. This gate inspects
# the LINKED libnodus and nodus-server with `nm` and asserts the test-only
# authority fixture is absent from both, and that the gate itself IS
# present (so the check cannot pass by looking at the wrong file).
add_test(NAME test_v2_gate_linked
         COMMAND ${CMAKE_COMMAND}
                 -DNODUS_LIB=$<TARGET_FILE:nodus>
                 -DNODUS_SERVER=$<TARGET_FILE:nodus-server>
                 -DGATE_PURE=$<TARGET_FILE:test_v2_gate_pure>
                 -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/v2_gate_linked.cmake)

# Ledger V2 O15J — the same absence proof for the test-only CONSERVATION
# bypass. Red-team L2-F1 (CRITICAL) found that an absent supply_tracking
# row SKIPPED the CORE supply equation for the life of the chain; that is
# now a hard refusal, and the two engine-level tests that relied on it
# use an explicit bypass instead. The whole point is that the replacement
# cannot exist in a shipped artefact where the original could — which
# only `nm` against the LINKED binaries can show, since those two test
# binaries compile the bypass in on purpose.
add_test(NAME test_v2_supply_linked
         COMMAND ${CMAKE_COMMAND}
                 -DNODUS_LIB=$<TARGET_FILE:nodus>
                 -DNODUS_SERVER=$<TARGET_FILE:nodus-server>
                 -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/v2_supply_linked.cmake)

# Ledger V2 O15A — obligation 6: the RESTART path runs the same post-open
# integrity gate as creation. It previously ran neither check, so a
# database that would have been refused at creation was accepted on every
# subsequent boot — and restarts vastly outnumber creations. Also pins the
# two companion defects in the same scanner: the filename chain-id parse
# now fails closed, and selection follows a stable total order over names
# rather than readdir order (first-match-wins once activated the wrong
# chain in production — see witness_archive_stale_chain_dbs).
#
# O15L Faz 5 — NODUS_WITNESS_INTERNAL_API was added so this executable
# could see witness_chain_quorum_observe's declaration; P2P-PORT F5
# deleted that gate with nodus_witness_peer.{c,h} (the chain-quorum
# quarantine, session design §2R4 P1) and the section of this test that
# drove it, so the define is removed (no header gates on it any more).
# NOT migrated to the register_witness_test
# macro: that macro links `nodus dsa nodus` and this target additionally
# needs `crypto`, so the migration would drop a library.
add_executable(test_v2_restart_gate tests/test_v2_restart_gate.c)
target_link_libraries(test_v2_restart_gate nodus dsa nodus crypto)
add_test(NAME test_v2_restart_gate COMMAND test_v2_restart_gate)

# Ledger V2 O15A — obligation 7 (and obligation 8's fail-closed gate): the
# activation-readiness preflight. The properties under test are that it
# does not WRITE (proven by whole-database digest, not by reading the
# code), that it is deterministic across runs, that it reports every issue
# in canonical order instead of stopping at the first, and that it can
# never report ready while Rule N has no attendance source.
add_executable(test_v2_preflight tests/test_v2_preflight.c)
target_link_libraries(test_v2_preflight nodus dsa nodus crypto)
add_test(NAME test_v2_preflight COMMAND test_v2_preflight)

# State sync SS-3 core: the state provider (A5 mapping, DV-2, DV-11) and the
# backfill verifier (DV-9, G1-G3), both over mock hosts. Each file header
# states what it proves / requires / leaves behind / how it can lie.
add_executable(test_ss_provider tests/test_ss_provider.c)
target_link_libraries(test_ss_provider nodus dsa nodus crypto)
add_test(NAME test_ss_provider COMMAND test_ss_provider)

add_executable(test_ss_r1 tests/test_ss_r1.c)
target_link_libraries(test_ss_r1 nodus dsa nodus crypto)
add_test(NAME test_ss_r1 COMMAND test_ss_r1)

# State sync: the genesis facts of the pin-verified genesis-only database
# (R1 anchor inputs, DV-2 consensus parameters).
add_executable(test_ss_gdoc tests/test_ss_gdoc.c)
target_link_libraries(test_ss_gdoc nodus dsa nodus crypto)
target_compile_definitions(test_ss_gdoc PRIVATE NODUS_WITNESS_INTERNAL_API)
add_test(NAME test_ss_gdoc COMMAND test_ss_gdoc)

# State sync SS-R: the loop's side of the one-time fill (batched drain, the
# marker last).
add_executable(test_ss_fill tests/test_ss_fill.c)
target_link_libraries(test_ss_fill nodus dsa nodus crypto)
add_test(NAME test_ss_fill COMMAND test_ss_fill)

# State sync SS-R: the root sources (R1 adapter, manual root, stored root).
add_executable(test_ss_root tests/test_ss_root.c)
target_link_libraries(test_ss_root nodus dsa nodus crypto)
add_test(NAME test_ss_root COMMAND test_ss_root)

add_executable(test_ss_backfill tests/test_ss_backfill.c)
target_link_libraries(test_ss_backfill nodus dsa nodus crypto)
add_test(NAME test_ss_backfill COMMAND test_ss_backfill)

# State sync fix package: the retention tick on every node (F1), the
# retention gap marker (F2), the evidence body cache prune (F3).
add_executable(test_ss_retention tests/test_ss_retention.c)
target_link_libraries(test_ss_retention nodus dsa nodus crypto)
target_compile_definitions(test_ss_retention PRIVATE NODUS_WITNESS_INTERNAL_API)
add_test(NAME test_ss_retention COMMAND test_ss_retention)

# State sync fix package (F6): the bounded parallel light-block prefetch, the
# R1 walk and the backwards walk over N mock peers (includes test_ss_r1.c).
add_executable(test_ss_prefetch tests/test_ss_prefetch.c)
target_link_libraries(test_ss_prefetch nodus dsa nodus crypto pthread)
add_test(NAME test_ss_prefetch COMMAND test_ss_prefetch)

# State sync fix package (F4): the AD-9 segment linkage of the restore.
# EVM-only (the restore code is built with it): registered in the block below.

# Ledger V2 S4 — domain manifest/registry/readiness codec: oracle-pinned
# KATs, round-trip byte identity, unknown-enum / ordering / coherence
# negatives, empty-registry root == frozen S2 placeholder.
add_executable(test_domain_wire tests/test_domain_wire.c)
target_link_libraries(test_domain_wire nodus dsa nodus crypto)
add_test(NAME test_domain_wire COMMAND test_domain_wire)

# Ledger V2 S4 — NATIVE_BUILTIN runtime table: self-check (pinned digest ==
# fresh recomputation), per-axis lookup refusal, admission incl. the C3
# type-11 stop, cost declarations, test-only third runtime extensibility.
add_executable(test_domain_runtime tests/test_domain_runtime.c)
target_link_libraries(test_domain_runtime nodus dsa nodus crypto)
add_test(NAME test_domain_runtime COMMAND test_domain_runtime)

# Ledger V2 S4 — domain registry + staged activation scheduler: real
# witness DB, real Dilithium5 readiness signals, every replay axis, N=7/9
# quorum arithmetic, Stage C exclusions + floor guard, Stage D/E boundary
# (postpone / separation / activate), restart identity.
register_witness_test(test_domreg)

# Ledger V2 S5 — versioned schema + atomic migration: fresh/S4/legacy
# paths, per-stage failure rollback, idempotency, restart, UTXO domain
# ownership backfill, unknown-version fail-close, no CPUNK.
register_witness_test(test_v2_schema)

# HF-6 sub-slice 3a — the v2 validator / delegation row access over the
# S18 side table v2_validator_roles (INERT, no production caller yet):
# v2 get / get_by_pubkey / update round trip, absent (1) vs fault (-1)
# (half-migrated rows, duplicate consensus pubkey, missing table), the
# gen-4 bonded_tenured arm returning pubkey_hash as validator_id, and the
# (delegator_fp, validator_id)-keyed delegation get / delete / count /
# list. Real temp witness DB, default build, no environment.
register_witness_test(test_v2_valrow)

# HF-6 sub-slice 3b — the generation-4 edge + the validator migration
# (design 2026-10-03-hf5-validator-owner-stake rev 6 §7/§8; plan
# tasks/hf6-slice3-plan.md §2 "3b"): the migration called directly on a
# hand-built DB (expected rows, supply, three copy epochs, K4 merge, both
# self-delegation owner cases, every fault with the DB unchanged) and the
# edge through the engine on the seeded fixture (param 16 dev trigger,
# registry at generation 4 after H-1, the migration committed, a twin
# replay byte-identical). Generation 4 is compiled only with the EVM
# runtime, so built only with NODUS_EVM_ENABLED. No environment.
if(NODUS_EVM_ENABLED)
register_witness_test(test_hf6_migrate)
endif()

# HF-7 P1c-1 — the HF-7 roots wired into the witness (snapshot design
# docs/plans/2026-09-11-nodus-ledger-snapshot-design.md §8.9, §10.2-§10.3;
# Kurultay #27 summary items 7-8): the SYSTEM v6 legs / segment leaf v2 /
# replay leg loaders against the pure functions over hand-written rows,
# then the engine on test_hf6_migrate's seeded fixture — generation 4
# byte-identical at E-1, the last_upd_hash seed, the mirror FAULT, block E
# under a scripted ROOTS-generation table (SYSTEM v6, DomainHead v2 head
# lifecycle, GLOBAL v2 over an empty and a non-empty replay relation).
# Generation 4 is compiled only with the EVM runtime, so built only with
# NODUS_EVM_ENABLED. Runs E+1 idle blocks. No environment.
if(NODUS_EVM_ENABLED)
register_witness_test(test_hf7_wiring)
endif()

# HF-7 P1d — the generation-5 activation (snapshot design docs/plans/
# 2026-09-11-nodus-ledger-snapshot-design.md §10.2 items 1-3, §10.3, §10.9,
# §10.11; Kurultay #27 summary items 1, 2, 7). test_hf7_activation (pure):
# the compiled generation 5 against the independent oracle's R1 / R2 / C1
# (shared/dnac/tests/hf7_vote_oracle_out.txt), the vote literal D5 and the
# quantities its selfcheck row compares, the param-22 scalar / grace /
# stateful rules, a generation-4-signed EVM envelope refused at A through
# its CORE leg's version. test_hf7_edge (engine): the edge at the end of
# block A-1 on a seeded S19 chain (registry 4 -> 5, every head seeded,
# SYSTEM + CORE touched, SYSTEM v6, GLOBAL v2 over the empty replay root),
# block A (D2 FAULT, a v2_replay row), block A+1 (REPLAY), and the two edge
# FAULTs. Generations 3-5 are compiled only with the EVM runtime, so both
# are built only with NODUS_EVM_ENABLED. No environment.
if(NODUS_EVM_ENABLED)
register_witness_test(test_hf7_activation)
register_witness_test(test_hf7_edge)
endif()

# HF-9 WP3 (plan docs/plans/approved/2026-11-04-hf9.md §7.1, §7.2, §12 T-6 /
# T-12) — the generation-6 activation. test_hf9_activation (pure): the
# compiled generation 6 against the independent oracle's hashes and C1
# (shared/dnac/tests/hf9_vote_oracle.py), the vote literal D6 and the
# quantities its selfcheck row compares, the param-24 scalar / grace
# (SAFETY) / stateful rules, the param-25 range / one-epoch grace /
# generation-6 gate and its default-4 reader, a generation-5-signed EVM
# envelope refused at A. test_hf9_edge (engine): the edge at the end of
# block A-1 on a seeded S20 chain (registry 5 -> 6, the eight tries built
# and checked against the full rebuild, capture on, SYSTEM + CORE touched,
# NDS.SYS.v7 / NDS.CORE.v4), the wrong-registry / wrong-value / missing-
# trigger FAULTs, the shadow-row and replay invariances; its mismatch case
# is compiled only with -DQGP_FAULT_INJECT=ON (the hook nodus_witness_v2_
# trie_test_corrupt_full). Generations 3-6 and the tries exist only with the
# EVM runtime, so both are built only with NODUS_EVM_ENABLED. No
# environment; the edge test assumes no epoch boundary among its heights.
if(NODUS_EVM_ENABLED)
register_witness_test(test_hf9_activation)
register_witness_test(test_hf9_edge)
endif()

# HF-9 WP4 (plan §8, §12 T-7) - the rendezvous storage assignment over a
# scratch S20 chain database: the edge's storage transition E-s1..E-s3 and
# the generation-6 freeze boundary by boundary, every case against a model
# computed from the relations (see the test header). No block is applied; no
# environment; epoch-length agnostic.
if(NODUS_EVM_ENABLED)
register_witness_test(test_storage_hrw)
# HF-9 WP4 (plan §12 T-16) - the probe's eligible list, the holder
# runtime's must-hold list and the fetch client's candidate holders over the
# same assignment (see the test header); same scratch-chain fixture.
register_witness_test(test_storage_hrw_runtime)
# Storage-offline rule (chain setting 28 STORAGE_FAIL_LIMIT; plan docs/plans/
# approved/2026-12-25-storage-offline.md §8.1 tests A, B, C; build conditions
# §2): the rule from a row, the counter step against a frozen copy of the
# old step and against the settlement table, the weight / W and eligible-
# list gates, the selector with the limit as an argument. Pure: no database,
# no environment; epoch-length agnostic.
register_witness_test(test_storage_offline)
# Storage-offline rule, plan §8.1 tests C and D on a REAL database: the
# settlement table (in grace and OK / failed, no evidence, all in grace and
# failed, a skipped member and its presence bit) through nodus_witness_
# storage_boundary_apply on a chain BORN at generation 8 (the fixture of
# test_genesis_born), L = 4 and 24; and the height (a row of 28 effective at
# A with A mod E = 2 and E - 1, counters 0, 2, 3, 13, 14, the epochs settled
# at B1 and B1 + E by the old rule, the placement at B1 by the new one and
# the grace of the members that got older files). Exit 77 = this build's
# constants have no D7 / D8 literal: a skip, reported, never a pass.
register_witness_test(test_storage_offline_db)
set_tests_properties(test_storage_offline_db PROPERTIES SKIP_RETURN_CODE 77)
# HF-9 WP4 (plan §12 T-9, the storage-assignment part) - deterministic work
# counters of the generation-6 freeze constant while the history grows.
register_witness_test(test_hf9_growth)
# State sync plan row T-SA (§6, PO-1): the rebuilt storage-assignment family
# equals the replayed one over a scratch S20 chain (see the test header).
register_witness_test(test_ss_storage_rebuild)
endif()

# HF-6 sub-slice 3c — owner authority and the generation-4 call layouts of
# the SYSTEM validator-record ops 2..5, STAKE refused under generation 4
# (design 2026-10-03-hf5-validator-owner-stake rev 6 §1.3/§2; plan
# tasks/hf6-slice3-plan.md §2 "3c"): the hook matrix (each op × kind 1 /
# kind 3, kind-3 wrong address / unsatisfied / foreign signer / two
# descriptors, kind 2 refused, exact length ± 1, the legacy calls refused
# by generation 4 and planned by 3, the CORE SYSFUND pairing, the HF-8
# gate's generation-4 refusal, the describer), the D6 verdict bit through
# the real auth hook, and the generation 3 → 4 path through the engine
# (legacy calls applied at 3 and refused at 4 with the ledger tables
# byte-identical; kind-1 and kind-3 generation-4 calls applied). Generation
# 4 is compiled only with the EVM runtime. No environment.
if(NODUS_EVM_ENABLED)
register_witness_test(test_hf6_calls)
endif()
# HF-6 slice 4 — STAKE under generation 4 (design 2026-10-03-hf5-
# validator-owner-stake rev 6 §1.3, §1.5, §2, §4, §6.1-§6.3; K7, K9): the
# hook matrix (plan ops 7 / 13 / 17 with the validator_id independently
# recomputed, kind 1 / kind 3 owners, real ML-DSA-87 node-consent
# negatives — ctx, op 2 / op 3, chain, owner, key, expiry h-1 / h+721 —
# the STAKE_MIN .. INT64_MAX bond window, a reserved key, Rule M, length
# ± 1, the CORE pairing, the describer) and twin seeded chains through the
# generation-4 edge: the migration's reservations, kind-1 and kind-3
# STAKEs applied with the supply conserved, reserved keys refused, a
# RETIRING row's key released at its graduation and STAKEd again under a
# new validator_id. Generation 4 is compiled only with the EVM runtime.
# No environment.
if(NODUS_EVM_ENABLED)
register_witness_test(test_hf6_stake)
endif()
# HF-6 D1 — NO key rotation; the consensus-key index is permanent (khan
# decision docs/plans/decisions/2026-10-13-kurultay-18-summary.md items 1
# and 4; until then this target tested the ROTATE exec, the freeze's
# rotation pass, the swap and the sweep, all deleted): op 10 owned and
# priced by no generation (the id stays reserved), generation-4 SYSTEM
# rules {1..9}; every SYSTEM hook of generations 0..4 refuses op 10 (-1)
# and CORE SYSFUND does not pair with it; twin seeded chains (an UNSTAKED
# pre-HF-6 row seeded): op 10 refused at ADMISSION under generations 3 and
# 4; the edge reserves every row's key, UNSTAKED included; a STAKE under
# that key, and under a key whose validator UNSTAKEd and graduated, is
# refused with the ledger byte-identical; a fresh key applies; the
# key-reservation self-check core: 0 differences on the healthy chain,
# exactly one per single-row corruption (missing, extra, other validator,
# role 2, TEXT key / id), no comparison on a non-zero pending field.
# ⚠ Its selfcheck / D4 assertion (and every engine case, which opens a
# chain through the same selfcheck) is RED until the next package re-pins
# the generation-4 hashes. Generation 4 is compiled only with the EVM
# runtime. No environment.
if(NODUS_EVM_ENABLED)
register_witness_test(test_hf6_rotate)
endif()
# HF-6 slice 5b — THE ONE voting-power helper of a validator-set snapshot
# (design 2026-10-03-hf5-validator-owner-stake rev 6 §5, §8; Kurultay #14
# K1 / K2 / K5; plan tasks/hf6-slice5-plan.md §2 "5b"): the POWER_CAP_BPS
# seam answers the compiled default 3000; the design's twin vectors
# through nodus_witness_vset_powers on hand-built ruleset-2 snapshots
# ([88,2×6] → [5,2×6], [45,45,10] → [10,10,10], [10]×7 unchanged; output
# in the snapshot's order; sub-coin remainders floored); a ruleset-1
# snapshot is the identity total / 10^8 (uncapped, zero allowed); a
# ruleset-2 zero power, an unknown ruleset and NULL arguments refuse with
# the output untouched. Registered with the other HF-6 tests; the helper
# itself needs no EVM runtime. No environment.
if(NODUS_EVM_ENABLED)
register_witness_test(test_hf6_power)
endif()
# HF-6 sub-slice 3d — the boundary and root readers under the generation-4
# keys (design 2026-10-03-hf5-validator-owner-stake rev 6 §1.6, §6.3/§6.4,
# §7.2, §7.5; plan tasks/hf6-slice3-plan.md §2 "3d"): the §6.3 / §6.4 leaf
# bytes and roots on a hand-built migrated DB, twin seeded chains through
# the gen-4 edge and four boundaries (the gate holding on the pre-H and the
# first post-H copy, base + commission and the 8M self-delegation share to
# owner_fp, the RETIRING graduation to owner_fp, the same seven
# re-selected, a byte-identical twin), an own-owner (active_since 2) chain,
# and a source-scan inventory of every SQL reader of validators /
# delegations in the boundary / root files (it reads the witness sources
# through NODUS_HF6_READERS_SRC_DIR). EVM builds only (generation 4).
# No environment.
if(NODUS_EVM_ENABLED)
register_witness_test(test_hf6_readers)
target_compile_definitions(test_hf6_readers PRIVATE
    NODUS_HF6_READERS_SRC_DIR="${CMAKE_CURRENT_SOURCE_DIR}/src/witness")
endif()

# cometbft @709fd12b → C port, wave R3-B — the host, the stores, the
# consensus WAL storage, the privval last-sign-state file and the stored
# value codecs: schema S14, the ported store/state-store/execution/
# validation tests, the WAL write classes and the JSON document. Uses a
# real temporary SQLite database (created and removed by the test) and
# real ML-DSA-87 keys; default build, no environment.
add_executable(test_cmt_host tests/test_cmt_host.c)
target_link_libraries(test_cmt_host nodus dsa nodus crypto)
target_compile_definitions(test_cmt_host PRIVATE NODUS_WITNESS_INTERNAL_API)
add_test(NAME test_cmt_host COMMAND test_cmt_host)

# The consensus WAL's file group (libs/autofile: AutoFile, Group,
# GroupReader) and the crc32c its records carry — rotation at the head
# limit, the total limit removing the oldest file and never the head,
# FlushAndSync, reopen, crc32c KATs. Makes and removes a
# `test_cmt_autofile.XXXXXX` directory in the cwd; default build, no
# environment.
add_executable(test_cmt_autofile tests/test_cmt_autofile.c)
target_link_libraries(test_cmt_autofile nodus dsa nodus crypto)
add_test(NAME test_cmt_autofile COMMAND test_cmt_autofile)

# FLEET-TM-R3 W2 (R3-C1a) — the Comet application over the Ledger V2
# engine, the engine's COMETBFT APPLY LANE and the host's
# ledger-transaction bracket: InitChain as a genesis check, FinalizeBlock
# applying a decided block with PER-ITEM SAVEPOINT isolation, the Comet
# v2_blocks row shape, both crash windows, Commit as the COMMIT, plus
# CheckTx/PrepareProposal/ProcessProposal. Two fixtures: a REAL version-3
# chain from nodus_witness_v2_gen_derive_v3 for the apply lane, and a
# version-2 successor chain at S14 for the seam-backed rows (which cannot
# run on a version-3 chain — see the file header). Real ML-DSA-87 keys;
# default build, no environment. A green does NOT cover claims or
# validator updates — the file's "HOW IT CAN LIE" says why.
add_executable(test_cmt_app tests/test_cmt_app.c)
target_link_libraries(test_cmt_app nodus dsa nodus crypto)
target_compile_definitions(test_cmt_app PRIVATE NODUS_WITNESS_INTERNAL_API)
add_test(NAME test_cmt_app COMMAND test_cmt_app)
if(NODUS_EVM_ENABLED)
# HF-9 WP4 (Sol re-verify row 1): the registry's fail_streak / grace_until
# writers by 29 E + 1 real blocks - a LONG case that test_cmt_app skips
# unless named (tests/test_cmt_app.c main), so it is its own test
add_test(NAME test_cmt_app_storage_writers
         COMMAND test_cmt_app hybrid_storage_writers_probe)
endif()

# HF-7 P1c-2 — the rooted replay relation (v2_replay: a row per applied
# item inside its savepoint, the phase-12d prune, the guard swap at all
# four callers) and the D2 whole-block expiry rule (the seam's
# PrepareProposal / ProcessProposal refusal, FinalizeBlock's phase-0d
# FAULT, CheckTx's window), at the roots generation and at generation 4.
# The roots generation is reached through a scripted runtime table whose
# `generation` is patched BEFORE a seeded genesis (no edge — P1d); see the
# file's "HOW IT CAN LIE". Default build, no environment; every created
# row has amount 0, so no supply bypass is needed.
add_executable(test_hf7_replay tests/test_hf7_replay.c)
target_link_libraries(test_hf7_replay nodus dsa nodus crypto)
target_compile_definitions(test_hf7_replay PRIVATE NODUS_WITNESS_INTERNAL_API)
add_test(NAME test_hf7_replay COMMAND test_hf7_replay)

# D-16 rev 7 (W4-CC) — the SYSTEM-governance approval-collection
# responder's verdict (nodus_witness_cc_appr_answer — the channel-0x71
# responder without its send) over a REAL derived version-3 chain with 7
# REAL ML-DSA-87 committee keys: happy path from every seat through
# nodus_witness_v2_env_dry_run (CHECKTX-P1; was
# nodus_witness_v2_env_authorize, deleted in 0.19.78) AND the Comet apply
# lane (the chain_config_history row committed), an independent digest
# recomputation, a refusal matrix (a requester that is not a seat —
# decision 2026-09-26-cc-approval-via-own-node.md (5) — non-member,
# wrong auth_kind, nonzero fee, TARGET above the V2 ceiling, effective
# below the grace floor, the retired INFLATION_START, the gas-price
# ceiling, the per-proposer rate limit) and a legal gas price signed.
# Default build, no environment. See the file's own "HOW IT CAN LIE" for
# what is NOT covered (two legs; valid_before-past, unreachable at
# tip == 0; the 0x71 transport, which is test_witness_p2p's).
add_executable(test_cc_appr tests/test_cc_appr.c)
target_link_libraries(test_cc_appr nodus dsa nodus crypto)
target_compile_definitions(test_cc_appr PRIVATE NODUS_WITNESS_INTERNAL_API)
add_test(NAME test_cc_appr COMMAND test_cc_appr)

# scan-v3 (decision docs/plans/decisions/2026-09-28-scan-v3-query.md) —
# the dnac_v3_block client query (nodus_witness_v3_block_build) over a
# REAL version-3 chain committed through the host pipeline (a claim, a
# native SPEND, a double spend refused, a chain_config, an undecodable
# item): header = v2_blocks row, codes = the stored FinalizeBlock
# response, created coins = the utxo_set rows the apply wrote, paging,
# byte-identical answers; and the client decoder over hostile replies
# (duplicate key, truncation, oversize arrays, bad paging). Links kem
# for the client SDK (test_cc_collect's line). Default build, no
# environment. See the file's own "HOW IT CAN LIE".
add_executable(test_v3_block_query tests/test_v3_block_query.c)
target_link_libraries(test_v3_block_query nodus dsa kem nodus crypto pthread)
target_compile_definitions(test_v3_block_query PRIVATE NODUS_WITNESS_INTERNAL_API)
add_test(NAME test_v3_block_query COMMAND test_v3_block_query)

# dnac_light_block (decision 2026-10-16-dnac-light-block-rpc.md): the node's
# answer over a REAL derived chain, the client's request encoder / reply
# decoder, and the pinned light provider (refusal of an unpinned client,
# error mapping). Default build, no environment, no network, no port.
add_executable(test_light_block_rpc tests/test_light_block_rpc.c)
target_link_libraries(test_light_block_rpc nodus dsa kem nodus crypto pthread)
target_compile_definitions(test_light_block_rpc PRIVATE NODUS_WITNESS_INTERNAL_API)
add_test(NAME test_light_block_rpc COMMAND test_light_block_rpc)

# HF-10 WP8 (plan §5.4, row T-15 provider part): nodus-light's provider —
# the strict parser of the dnac_light_evidence reply and "a send that cannot
# happen changes no result". The detector part of T-15 is in
# test_cmt_light_detector. No environment, no compile flag.
add_executable(test_hf10_client_evidence tests/test_hf10_client_evidence.c)
target_link_libraries(test_hf10_client_evidence nodus dsa kem nodus crypto pthread)
add_test(NAME test_hf10_client_evidence COMMAND test_hf10_client_evidence)

# Node-local address history index (decision 2026-10-01-node-address-
# history-index.md): rows per applied item / claim over a REAL derived
# version-3 chain, refused items and a faulted block leave none, flag off
# writes nothing, the dnac_addr_history builder's C11 refusal and paging.
add_executable(test_addr_index tests/test_addr_index.c)
target_link_libraries(test_addr_index nodus dsa kem nodus crypto pthread)
target_compile_definitions(test_addr_index PRIVATE NODUS_WITNESS_INTERNAL_API)
add_test(NAME test_addr_index COMMAND test_addr_index)

# Vault-member queries dnac_msig_utxo / dnac_msig_addr_history (design
# 2026-09-29-general-multisig-design.md §8.6 rev 2, Kurultay #15): the
# member gate (session first, strict args, descriptor → address → session
# key) through the REAL dispatcher over a socketpair, "trunc", the store
# fault, dnac_utxo unchanged, and the client decoders / "node too old"
# mapping. Compiles nodus_client.c itself with NODUS_CLIENT_TEST_SEAM=1
# (the test_client_dup_array arrangement). Default build, no environment.
# See the file's own "HOW IT CAN LIE".
add_executable(test_msig_query tests/test_msig_query.c
               src/client/nodus_client.c)
target_link_libraries(test_msig_query nodus dsa kem nodus crypto pthread)
target_compile_definitions(test_msig_query PRIVATE
                           NODUS_WITNESS_INTERNAL_API
                           NODUS_CLIENT_TEST_SEAM=1)
add_test(NAME test_msig_query COMMAND test_msig_query)

# N2 of the wallet node-list plan (docs/plans/approved/2026-12-29-wallet-
# node-list.md 7.1, 12.1): dnac_node_addrs - the request decoder and the
# handler through the real dispatcher (a chain database, no 4004 host), the
# answer's size at 64 rows, the client's strict decoder and "node too old"
# mapping. Compiles nodus_client.c itself with NODUS_CLIENT_TEST_SEAM=1 (the
# test_msig_query arrangement). Default build, no environment, no port. The
# look-up of a signed address and the announcement are test_witness_p2p.c
# part 4 and test_p2p_host.c part (8). See the file's "HOW IT CAN PASS FALSELY".
add_executable(test_node_addrs_rpc tests/test_node_addrs_rpc.c
               src/client/nodus_client.c)
target_link_libraries(test_node_addrs_rpc nodus dsa kem nodus crypto pthread)
target_compile_definitions(test_node_addrs_rpc PRIVATE
                           NODUS_WITNESS_INTERNAL_API
                           NODUS_CLIENT_TEST_SEAM=1)
add_test(NAME test_node_addrs_rpc COMMAND test_node_addrs_rpc)

# FLEET-TM-R3 W2 (R3-C1c) — THE STARTUP TABLE over a REAL version-3
# chain: the genesis document loader (stored row, provider, refusals),
# InitChain called exactly once and never again, the Handshaker's height
# case analysis, and BOTH crash windows healed through the REAL
# Handshaker — the pre-COMMIT one replayed with the real application and
# the post-COMMIT one with the mock application over the stored
# FinalizeBlock response, with the ledger tables proven untouched.
# Real ML-DSA-87 keys, a real privval file, a real temporary SQLite
# database; default build, no environment. A green does NOT cover a
# signing node (raw_sign is the test's own, R3-C2 binds the production
# one) — the file's "HOW IT CAN LIE" lists the rest.
add_executable(test_cmt_node tests/test_cmt_node.c)
target_link_libraries(test_cmt_node nodus dsa nodus crypto)
target_compile_definitions(test_cmt_node PRIVATE NODUS_WITNESS_INTERNAL_API)
add_test(NAME test_cmt_node COMMAND test_cmt_node)

# Ledger V2 S5 — atomic apply engine: genesis-root cycle proof, heads/
# updates, replay matrix, cross-domain atomicity, 15-point fault-injection
# with full-DB digest rollback proof, resource limits, official 1B/70M
# supply conservation. Execution season: blocks carry ENVELOPES through
# the typed runtime path (v2_exec_fixture.h scripted runtimes).
register_witness_test_supply_bypass(test_v2_apply)

# Ledger V2 execution season — the engine-level adversarial matrix of
# the typed execution path: block-count epoch gates, fail-closed local
# index, frozen-snapshot resolution (per-axis mismatch, stale ruleset,
# READ legs, op ownership), metering authority (SYSTEM-committed policy
# only; decoy/mutated policies; inert tx_cost; exact-fit budgets),
# engine-mediated reads (canonical order, same-block observation),
# hostile runtime results (verdict -1 vs node fault -2), determinism
# twins + restart.
register_witness_test_supply_bypass(test_v2_exec)
register_witness_test(test_v2_native)

# Ledger V2 capacity season — legacy 64 KiB vs derived 1 MiB V2 ceiling:
# constant separation, independent worst-case arithmetic, wire-family
# classification in both directions, ceiling-boundary encode/decode.
register_witness_test(test_v2_capacity)

# General multisig (decision 2026-09-29-general-multisig.md) — the M-of-N
# descriptor codec + address: tag bytes, the validation matrix, and the
# address vectors of the independent oracle
# (shared/dnac/tests/multisig_oracle.py; KAT constants are ORCHESTRATOR-
# pasted placeholders until then — the test fails by design).
register_witness_test(test_msig_wire)

# Nodus EVM Faz 4 — the ONE EVM call / EVMFUND codec (shared/dnac/
# evm_call_wire.c) decoded by the node path: fixed per-op vectors through
# nodus_rt_evm_call_head + the full decode, the refusals, head-vs-full on
# a malformed tail, EVMFUND roles 1/2/3 through the pairing rule, 16/17
# change outputs, the per-role read count and the block gas share. Needs
# no EVM engine (pure codec + the always-compiled runtime module).
register_witness_test(test_evm_call_wire)

# Ledger V2 S6 — generic manifest/snapshot/claim codec: round-trips,
# per-field root sensitivity, strict-decode negatives, deterministic
# mutant fuzz, snapshot ordering/duplicates, shape-derived inclusion
# proofs, checked conversion arithmetic, frozen empty-root identity.
add_executable(test_manifest_wire tests/test_manifest_wire.c)
target_link_libraries(test_manifest_wire nodus dsa nodus crypto)
add_test(NAME test_manifest_wire COMMAND test_manifest_wire)

# Ledger V2 S6 — witness manifest/claims integration: v6 migration,
# genesis fixtures (absent/present distribution), claim lifecycle +
# adversarial matrix (substitution / replay / early / late / duplicate /
# spent-after-restart), fault-injection digest rollback, one-owner
# supply conservation, insertion-order-independent claims_root.
# O15J review R2-F5 (secondary): test_v2_claims does NOT need the bypass.
# It is compiled without NODUS_V2_TEST_SUPPLY, so no fixture can arm it
# (tokenomics-v3 P4: the fixture that armed it for the bypass targets is
# now v2x_chain_open / v2x_seed_genesis, v2_genesis_fixture.h), and all
# nine of its supply_check assertions run against the LIVE invariant over
# genuinely seeded rows. What it actually needed was the supply_init seeding at
# test_v2_claims.c:1066+. Enabling a compile-time conservation off-switch
# on a target that does not use it only widens the surface the link gate
# has to defend.
register_witness_test(test_v2_claims)
register_witness_test(test_v2_pools)

# Nodus EVM package 1 — the EVM domain (runtime ABI 2) through the cometbft lane:
# deploy/call, applied failures (REVERT, OOG, over-ceiling, BUDGET), the
# bridge ops and tickets, the storage trie against the independent full
# rebuild (shared/evm/trie/evm_trie_full.c — since HF-9 WP2 part of the
# nodus_evm library, so this target no longer compiles it itself),
# restart, a determinism twin and the inertness twin. Built only where the
# EVM runtime is (NODUS_EVM_ENABLED). Live invariant (no supply bypass).
if(NODUS_EVM_ENABLED)
    add_executable(test_v2_evm tests/test_v2_evm.c)
    target_include_directories(test_v2_evm PRIVATE ${SHARED_DIR}/evm/trie)
    target_link_libraries(test_v2_evm nodus dsa nodus)
    target_compile_definitions(test_v2_evm PRIVATE NODUS_WITNESS_INTERNAL_API)
    # -Wall -Wextra on this test's own code; the shared fixture headers
    # define helpers this test does not call (unused static functions)
    target_compile_options(test_v2_evm PRIVATE -Wall -Wextra
                           -Wno-unused-function)
    add_test(NAME test_v2_evm COMMAND test_v2_evm)

    # HF-9 review T-3 (Z-51): a failed bind in ts_put / ts_get is -2 before
    # the statement is stepped. Needs the bind-failure hook, which exists
    # only in a -DQGP_FAULT_INJECT=ON build, so the test is registered only
    # there (the header of the test says what a build without it does).
    if(QGP_FAULT_INJECT)
        add_executable(test_evm_trie_store_fault
                       tests/test_evm_trie_store_fault.c)
        target_include_directories(test_evm_trie_store_fault PRIVATE
                                   ${SHARED_DIR}/evm/trie)
        target_link_libraries(test_evm_trie_store_fault nodus dsa nodus)
        target_compile_options(test_evm_trie_store_fault PRIVATE -Wall -Wextra)
        add_test(NAME test_evm_trie_store_fault COMMAND test_evm_trie_store_fault)
    endif()

    # Keccak-256 known answers against the keccak object libnodus links
    # (nodus_evm_keccak, the XKCP Keccak-f[1600] of red-team 1): "", "abc"
    # and the 135/136/137/272/1000-byte oracle pattern inputs
    # (shared/evm/tests/addr32_oracle.py). Built only where that object is.
    add_executable(test_keccak256 tests/test_keccak256.c)
    target_link_libraries(test_keccak256 nodus)
    target_compile_options(test_keccak256 PRIVATE -Wall -Wextra)
    add_test(NAME test_keccak256 COMMAND test_keccak256)

    # The EVM contract-ABI text layer (src/client/nodus_evm_abi.c, moved out
    # of nodus-cli): the canonical-parser regressions refused (Kurultay #40
    # finding A1), canonicalisation kept, pinned selectors and encodings.
    # No environment, no network.
    add_executable(test_evm_abi tests/test_evm_abi.c)
    target_link_libraries(test_evm_abi nodus dsa nodus)
    target_compile_options(test_evm_abi PRIVATE -Wall -Wextra)
    add_test(NAME test_evm_abi COMMAND test_evm_abi)

    # The ML-DSA-87 companion library's attested message and signature
    # (src/client/nodus_evm_attest.c): both fixture cases byte for byte
    # (tools/evm/contracts/test/fixtures/attest_v1.txt, read through the
    # compiled-in path), the refusals, the signature under the context.
    add_executable(test_evm_attest tests/test_evm_attest.c)
    target_link_libraries(test_evm_attest nodus dsa nodus)
    target_compile_options(test_evm_attest PRIVATE -Wall -Wextra)
    target_compile_definitions(test_evm_attest PRIVATE
        NODUS_ATTEST_FIXTURE="${CMAKE_CURRENT_SOURCE_DIR}/tools/evm/contracts/test/fixtures/attest_v1.txt")
    add_test(NAME test_evm_attest COMMAND test_evm_attest)

    # The executable `nodus-cli evm attest`, offline (--chain-id, no node):
    # the printed fields, the signature under the context, the refusals'
    # exit status and stream. Runs the BUILT nodus-cli as a child process
    # (fork/execv, no shell); the path is the target's file, so the test
    # depends on nodus-cli. No environment, no network.
    add_executable(test_evm_attest_cli tests/test_evm_attest_cli.c)
    target_link_libraries(test_evm_attest_cli nodus dsa nodus)
    target_compile_options(test_evm_attest_cli PRIVATE -Wall -Wextra)
    target_compile_definitions(test_evm_attest_cli PRIVATE
        NODUS_ATTEST_FIXTURE="${CMAKE_CURRENT_SOURCE_DIR}/tools/evm/contracts/test/fixtures/attest_v1.txt"
        NODUS_CLI_PATH="$<TARGET_FILE:nodus-cli>")
    add_dependencies(test_evm_attest_cli nodus-cli)
    add_test(NAME test_evm_attest_cli COMMAND test_evm_attest_cli)

    # `evm code`: real parser/report helper with deterministic SDK stubs;
    # malformed arguments also exercise the built CLI before any session.
    add_executable(test_evm_code_cli tests/test_evm_code_cli.c
        tools/evm/evm_code_query.c)
    target_include_directories(test_evm_code_cli PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/tools)
    target_link_libraries(test_evm_code_cli nodus dsa nodus)
    target_compile_options(test_evm_code_cli PRIVATE -Wall -Wextra
        -fno-builtin-free)
    target_link_options(test_evm_code_cli PRIVATE -Wl,--wrap=free)
    target_compile_definitions(test_evm_code_cli PRIVATE
        NODUS_CLI_PATH="$<TARGET_FILE:nodus-cli>")
    add_dependencies(test_evm_code_cli nodus-cli)
    add_test(NAME test_evm_code_cli COMMAND test_evm_code_cli)
    set_tests_properties(test_evm_code_cli PROPERTIES TIMEOUT 30)
endif()

# Ledger V2 O12 S2 — the engine-mandatory epoch boundary: the derivation
# matrix (fires exactly at H % E == 0, H > 0), RETIRING graduation
# (actual-bond release UTXO, independently re-derived grad_id, bond
# zeroing, exact active_count decrement, supply invariant), no double
# graduation across replay and later boundaries, multi-graduate
# insertion-order independence, the zero-envelope boundary block,
# pending-commission timing, the flip predicate (no resurrection),
# commit_next rebuild identity + conflict, fault points F39-F45 with
# full-DB-digest rollback and clean-retry twin identity, restart
# persistence, and the malformed-row refusal.
register_witness_test(test_v2_epoch)

# O15J Faz 2 — V1's economics on the V2 lane, driven through the real
# apply engine against a LIVE conservation invariant (no supply bypass:
# every value this test moves is minted or burned by the code under
# test, never conjured). Covers the emission gate and its
# INFLATION_START_BLOCK boundary from both sides, the epoch-start
# committee snapshot, the flat and delegated settlement splits, EACH of
# the three burn legs, the whole-pool leg-completeness identity, the
# supply equation recomputed term by term, and a two-fixture determinism
# twin seeded in opposite validator order.
register_witness_test(test_v2_econ)

# tokenomics-v3 P3-6 — the 2048-delegator cap, MEASURED: one epoch
# boundary with 32 validators × 2048 delegators plus a graduating
# validator's 2048-delegation auto-release, and a payday over 65 568
# accrual rows. Prints wall-clock numbers (never asserted) and asserts
# correctness only; the operator judges feasibility against the 4 s
# timeout_commit (design §8 P3-6). Labelled `bench` — it takes tens of
# seconds (`ctest -LE bench` skips it).
register_witness_test(test_v2_deleg_cap_bench)
set_tests_properties(test_v2_deleg_cap_bench PROPERTIES LABELS "bench")

# O15J Faz 2 Block 2C — the economic parameters are COMMITTED GENESIS
# STATE. DNAC_BLOCKS_PER_YEAR / DNAC_DECIMAL_UNIT / DNAC_EPOCH_LENGTH are
# -D-overridable and decide how much is minted and where epoch boundaries
# fall; before 2C they appeared in no committed field, so a differently
# built node derived the SAME chain id and then diverged silently. This
# test pins BOTH bindings INDEPENDENTLY — the canonical config encoding
# into source_commit, and the committed chain_config_history rows into
# chain_config_root — because a single mutant of either one survives an
# end-to-end chain-id assertion. It also covers the mirror-image half:
# the inflation start is expressible AT GENESIS instead of only
# repealable by a later governance vote.
register_witness_test(test_v2_econ_params)


# Ledger V2 O15E Faz A — the successor committee seed source (activation
# obligation 2): committed v2_blocks BlockID at the lookback height,
# fail-closed integrity matrix, legacy-table immunity on successors,
# byte-identical legacy behavior.
register_witness_test(test_v2_committee_seed)

# Ledger V2 O15E Faz D — the genesis bundle codec + pinned joiner adopt:
# persist/get/apply round-trip, byte-identical base tables + genesis id
# vs source, wrong-pin/malformed rejection with zero trace.
register_witness_test(test_v2_bundle)

# Final pre-testnet wipe, W-A — the keyless, locked treasury pools
# (decision 2026-09-28-treasury-pools-and-exact-self-stake.md): the
# genesis rules (pool set 1..9, Rule P.2 counting Σ treasury), the
# derivation seeding `v2_treasury`, the supply equation's treasury term,
# and the genesis-validator graduation refund helper (pool 8).
register_witness_test(test_v2_treasury)

# The version-3 genesis builder (the version-2 derivation was deleted in
# tokenomics-v3 P4): the composition (allocations + 7 × 10M self-stake +
# the reward reserve == total supply, Rule P.2) derived from a config,
# determinism twins (byte-identical chain id / whole-database digest from
# independent derivations), config sensitivity, the version-3-only gate,
# and one explicit REJECT per red-team defect (L2-F1 absent supply row,
# L2-F2 total_claimable vs leaves, L2-F3 claim window, L2-F4
# graduation-malformed validator, L2-F6 rules P.1/P.2/P.3).
register_witness_test(test_v2_gen)

# Mainnet genesis (plan docs/plans/approved/2026-12-11-mainnet-genesis.md,
# WP-2 / WP-4): a chain BORN at generation 8 from a version-7 document —
# determinism twins (producer + joiner, every table), the committed rows,
# registry, snapshots, tries and gates, the engine across three epoch
# boundaries, the version-7 row power against the engine's, the refusals.
# EVM-only: the keyed tries and generation 8 exist only in the EVM build.
# -Wl,--wrap=nodus_witness_v2_chain_id lets the test COUNT the chain-id
# reads of the derivation (plan C-9); the wrap sees cross-translation-unit
# calls only (the test's header comment states the limit). Exit 77 = this
# build's constants have no D7 / D8 literal: reported as skipped, never as
# passed.
if(NODUS_EVM_ENABLED)
    register_witness_test(test_genesis_born)
    target_link_options(test_genesis_born PRIVATE
                        -Wl,--wrap=nodus_witness_v2_chain_id)
    set_tests_properties(test_genesis_born PROPERTIES SKIP_RETURN_CODE 77)
    # Plan row T-5b: the differential between a generation-1 genesis climbed
    # through every edge by the engine's block lane and a chain born at
    # generation 8 (same validators, same blocks, compared table by table;
    # every expected difference listed in the test, an unlisted one fails).
    # No link option is needed (no chain-id wrap). Exit 77 as above.
    register_witness_test(test_genesis_t5b)
    set_tests_properties(test_genesis_t5b PROPERTIES SKIP_RETURN_CODE 77)
    # Plan row T-5c: the genesis trie helper (nodus_witness_v2_trie_build_
    # for_generation) against the state-sync restore's trie step
    # (nodus_ss_restore_build_tries) on the same genesis rows: equal leg
    # sets, roots and capture gates, zero dirty keys. Overlap generations 7
    # and 8. No link option. Exit 77 as above.
    register_witness_test(test_genesis_t5c)
    set_tests_properties(test_genesis_t5c PROPERTIES SKIP_RETURN_CODE 77)
endif()

# O16A — the genesis config TEXT form and the three wiring corrections
# that ride with it: D-I5 (the parser is a pure function of the file's
# bytes), D7/G7 (the payout fingerprint must derive from the payout
# key), D4/G4 (idempotency compares source_commit, not just the source
# tag) and D3/G6 (the partial-wipe marker lands in the REAL data
# directory).
#
# Written out rather than register_witness_test'd for two reasons the
# helper cannot express: it compiles the PARSER ITSELF as a second
# source (tools/nodus_v2_gen_config.c — there is no library target for
# tools/, and duplicating the parser in the test would test the copy),
# and it needs tools/ on the include path so the test can say
# #include "nodus_v2_gen_config.h" without a relative path, which this
# tree forbids. `crypto` is linked for the same reason test_v2_gate_pure
# links it: this test builds real V2 chains.
add_executable(test_v2_gen_config
    tests/test_v2_gen_config.c
    tools/nodus_v2_gen_config.c
    tools/nodus_node_config.c)      # §8: the nodus.json gossip settings (Z-39)
target_compile_definitions(test_v2_gen_config PRIVATE
                           NODUS_WITNESS_INTERNAL_API)
target_include_directories(test_v2_gen_config PRIVATE
                           ${CMAKE_CURRENT_SOURCE_DIR}/tools)
target_link_libraries(test_v2_gen_config nodus dsa nodus crypto)
add_test(NAME test_v2_gen_config COMMAND test_v2_gen_config)

# State sync SS-1: the nodus.json snapshot_interval_epochs / snapshot_keep
# keys through the real loader (plan §5.1 items 3, 7). Same link as
# test_v2_gen_config; no environment, no compile flag.
add_executable(test_ss_config
    tests/test_ss_config.c
    tools/nodus_v2_gen_config.c
    tools/nodus_node_config.c)
target_compile_definitions(test_ss_config PRIVATE NODUS_WITNESS_INTERNAL_API)
target_include_directories(test_ss_config PRIVATE
                           ${CMAKE_CURRENT_SOURCE_DIR}/tools)
target_link_libraries(test_ss_config nodus dsa nodus crypto)
add_test(NAME test_ss_config COMMAND test_ss_config)

# State sync: the channel-id collision check of the AD-5 row (0x62); header
# macros only, no environment, no compile flag.
register_witness_test(test_ss_channels)

# State sync: the reactor registration behind node settings (real loopback
# p2p hosts: NodeInfo channel list off / serve / join) and the pinned
# joiner's decision table (plan §5.2, §5.4.5, U-17).
register_witness_test(test_ss_wire)

# State sync AD-5 / AD-6: the 0x62 codec and the derived sizes, the joiner's
# request table (parked / sent / answered / late / unsolicited), the serving
# pool's rows, bounds and round robin, and U-19 (a flood plus a backfill
# against a node whose writer keeps committing). In-process; no port, no
# environment, no compile flag.
register_witness_test(test_ss_bfwire)
register_witness_test(test_ss_serve)

# O15J Faz 3 — test_v2_activation and test_v2_seam are GONE with the
# activation ceremony they covered (the committed activation record and
# its codecs, the type-15/16 apply matrices, the boundary state machine,
# terminal-height refusal, Stage C exclusions, the state_root v4
# combiner, and the successor-derivation seam). Every module under test
# has been deleted, so the tests are not "disabled" — there is nothing
# left for them to assert.
#
# Ledger V2 O15J Faz 3 — THE GATE ON A DEFAULT BUILD.
#
# test_v2_gate (above) compiles the gate TU with NODUS_V2_TEST_AUTHORITY
# so it can exercise the ARMED paths through the synthetic fixture. That
# is exactly why it cannot prove the property this one exists for: that a
# PRODUCTION binary, with no fixture and no build flag, opens the gate on
# a real pure-V2 chain and refuses everything else.
#
# So this target defines NEITHER NODUS_V2_TEST_AUTHORITY NOR any
# activation macro — it is a default build, and the authority it reads is
# the chain's own committed genesis manifest. It mirrors
# register_witness_test (nodus, dsa, nodus + NODUS_WITNESS_INTERNAL_API)
# and adds `crypto`, which the helper does not link and which building a
# real V2 chain needs. Written out rather than changed in the helper:
# editing register_witness_test would silently relink every other witness
# test.
add_executable(test_v2_gate_pure tests/test_v2_gate_pure.c)
target_compile_definitions(test_v2_gate_pure PRIVATE
               NODUS_WITNESS_INTERNAL_API)
target_link_libraries(test_v2_gate_pure nodus dsa nodus crypto)
add_test(NAME test_v2_gate_pure COMMAND test_v2_gate_pure)

# Ledger V2 O15F Task 1 — the successor active-set maximum (30): target
# clamp, insert/resolve reject, live serve, and the seam terminal-set +
# carried-chain_config reconciliation, all fail-closed on a successor and
# byte-identical (128 ceiling) on legacy.
register_witness_test(test_v2_active_max)

# R3 W4 — LINK GATE for the closed lane's ABSENCE. The O14 seam
# (nodus_witness_v2_finalize_block → nodus_witness_v2_qc_verify) was the
# pre-Comet acceptance path and is deleted with the closed consensus lane;
# the gate that used to prove its PRESENCE now proves that no symbol of
# the old lane is linked into the production server. The version-3
# acceptance path is cometbft's own (nodus_witness_cmt_app.c FinalizeBlock),
# whose presence test_cmt_live drives end to end.
# tokenomics-v3 P4 (OBLIGATION atlas-dec-71525f3b): the version-2 genesis
# DERIVATION is deleted too — nodus_witness_v2_gen_derive and its two public
# encoders, nodus_witness_v2_gen_config_encode and
# nodus_witness_v2_gen_source_commit. The first and last are anchored with
# `$` because live symbols share their prefix
# (nodus_witness_v2_gen_derive_v3; nodus_witness_v2_gen_v3_source_commit
# differs earlier but is anchored alike for symmetry).
# tokenomics-v3 P4, second half: the version-2 ENGINE genesis is deleted
# as well — nodus_witness_v2_genesis_ex and its wrapper
# nodus_witness_v2_genesis — together with the legacy block lane of
# nodus_witness_v2_apply_block. Both are anchored with `$`: the live
# cometbft genesis nodus_witness_v2_genesis_cmt shares their prefix.
add_test(NAME test_v2_seam_linked
         COMMAND sh -c
         "! nm '$<TARGET_FILE:nodus-server>' | grep -qE ' T (nodus_witness_bft_|nodus_witness_sync_|nodus_witness_bootstrap_|nodus_witness_mempool_|nodus_witness_cert_store|nodus_witness_v2_finalize_|nodus_witness_v2_qc_|nodus_witness_v2_produce_commit|nodus_witness_v2_sync_tick|nodus_witness_v2_ingress_block|nodus_witness_v2_gen_derive$|nodus_witness_v2_gen_config_encode$|nodus_witness_v2_gen_source_commit$|nodus_witness_v2_genesis_ex$|nodus_witness_v2_genesis$)'")

# Ledger V2 — generic typed-effect + compiled storage-adapter boundary
# (INACTIVE): adapter registration through the five-axis runtime lookup,
# probe/eval/mutate precondition truth, fault-vs-missing distinction,
# domain authority, and the impossibility of SQL/table selection through
# the public surface.
register_witness_test(test_v2_effects)

# Ledger V2 S3 — snapshot persistence: insert/get round-trip, conflict
# detection, corruption fail-close, oracle-pinned validator_set_root,
# insertion-order independence, reopen, and the committee builder.
add_executable(test_vset_persist tests/test_vset_persist.c)
target_link_libraries(test_vset_persist nodus dsa nodus crypto)
add_test(NAME test_vset_persist COMMAND test_vset_persist)

# Ledger V2 S3 wave 2 — epoch-boundary validator-set lifecycle:
# commit_next (freeze + idempotence + conflict), boundary flips
# (ACTIVE↔ELIGIBLE, bonds/active_count untouched, idempotence, missing
# snapshot no-op, audit cross-check fail-close), TARGET_ACTIVE_COUNT
# grow/shrink, PENDING exclusion, extra self-bond ranking, one-validator-
# one-vote, insertion-order independence, and DB-fault fail-close.
# Uses NODUS_WITNESS_INTERNAL_API (chain_config cache flag + internal
# witness headers), so it goes through register_witness_test.
register_witness_test(test_vset_boundary)
target_link_libraries(test_vset_boundary crypto)

# Witness chain DB archive test (Fix 1 — orphan DB prevention)
add_executable(test_witness_chain_archive tests/test_witness_chain_archive.c)
target_link_libraries(test_witness_chain_archive nodus dsa nodus)
add_test(NAME test_witness_chain_archive COMMAND test_witness_chain_archive)

# Witness DB savepoint wrapper test (Phase 0 / Task 0.15)
add_executable(test_db_savepoint tests/test_db_savepoint.c)
target_link_libraries(test_db_savepoint nodus dsa nodus)
add_test(NAME test_db_savepoint COMMAND test_db_savepoint)

# Tier 2 cluster-status wire round-trip test (Phase 0 / Task 0.2)
add_executable(test_t2_status_wire tests/test_t2_status_wire.c)
target_link_libraries(test_t2_status_wire nodus dsa nodus)
add_test(NAME test_t2_status_wire COMMAND test_t2_status_wire)

# Witness DB schema v12 migration test (Phase 1 / Task 1.1)
add_executable(test_schema_migration tests/test_schema_migration.c)
target_link_libraries(test_schema_migration nodus dsa nodus)
add_test(NAME test_schema_migration COMMAND test_schema_migration)

# O15B.1 — the seed placeholder node_id must identify an ENDPOINT.
# Deriving it from the IP alone deduplicated every co-located seed down
# to one cluster peer, which collapsed the Kademlia routing table and the
# DHT replication fan-out to one node and stranded a joining witness in
# bootstrap DISCOVER. See nodus/BUGS.md.
add_executable(test_cluster_seed_identity
                tests/test_cluster_seed_identity.c)
target_link_libraries(test_cluster_seed_identity nodus dsa nodus)
add_test(NAME test_cluster_seed_identity
         COMMAND test_cluster_seed_identity)

# D-08 — UDP 4000: a pong counts only from the peer's address and port with
# the number of our own ping; a ping changes nothing; dead peers are pinged;
# ping answers are limited per source address. Real loopback UDP sockets on
# 127.0.0.1-127.0.0.5, kernel-chosen ports, no environment.
add_executable(test_cluster_pong tests/test_cluster_pong.c)
target_link_libraries(test_cluster_pong nodus dsa nodus)
add_test(NAME test_cluster_pong COMMAND test_cluster_pong)

# O15B.1 — a SIGTERM delivered during nodus_server_init() must not be
# overwritten by nodus_server_run()'s `running = true`. When it was, the
# process ignored the signal forever and hung stagef_up.sh in `wait`.
add_executable(test_server_stop_latch
                tests/test_server_stop_latch.c)
target_link_libraries(test_server_stop_latch nodus dsa nodus)
add_test(NAME test_server_stop_latch
         COMMAND test_server_stop_latch)

# PR 3 / E0 — Orphan bootstrap sentinel cleanup at startup.
# RED until the GREEN commit replaces the no-op stub in nodus_witness.c.
add_executable(test_witness_bootstrap_orphan_sentinel
                tests/test_witness_bootstrap_orphan_sentinel.c)
target_link_libraries(test_witness_bootstrap_orphan_sentinel nodus dsa nodus)
add_test(NAME test_witness_bootstrap_orphan_sentinel
         COMMAND test_witness_bootstrap_orphan_sentinel)

# The start-up check on a lost chain database and the genesis marker
# (server/nodus_partial_wipe.c): every state of the data directory, the refusal
# line, the marker written and not written, and the server's own use of both.
add_executable(test_partial_wipe tests/test_partial_wipe.c)
target_link_libraries(test_partial_wipe nodus dsa kem nodus)
target_compile_options(test_partial_wipe PRIVATE -Wall -Wextra)
add_test(NAME test_partial_wipe COMMAND test_partial_wipe)

# RFC 6962 Merkle domain tag tests (Phase 2 / Tasks 2.1, 2.2, 2.4)
add_executable(test_merkle_domain_tags tests/test_merkle_domain_tags.c)
target_link_libraries(test_merkle_domain_tags nodus dsa nodus crypto)
add_test(NAME test_merkle_domain_tags COMMAND test_merkle_domain_tags)

# Merkle tree-tag domain separator constants (witness stake v1 / Phase 3 Task 8)
add_executable(test_merkle_tree_tags tests/test_merkle_tree_tags.c)
target_link_libraries(test_merkle_tree_tags nodus dsa nodus)
add_test(NAME test_merkle_tree_tags COMMAND test_merkle_tree_tags)

# Merkle leaf key / value hash / empty-root helpers (witness stake v1 / Phase 3 Task 9)
add_executable(test_merkle_leaf_helpers tests/test_merkle_leaf_helpers.c)
target_link_libraries(test_merkle_leaf_helpers nodus dsa nodus)
add_test(NAME test_merkle_leaf_helpers COMMAND test_merkle_leaf_helpers)

# 4-subtree composite state_root KAT (witness stake v1 / Phase 3 Task 10)
add_executable(test_state_root_4subtree tests/test_state_root_4subtree.c)
target_link_libraries(test_state_root_4subtree nodus dsa nodus)
add_test(NAME test_state_root_4subtree COMMAND test_state_root_4subtree)

# Hard-Fork v1 — witness-side chain_config lookup + merkle + 5-input combiner
add_executable(test_chain_config_witness tests/test_chain_config_witness.c)
target_link_libraries(test_chain_config_witness nodus dsa nodus)
add_test(NAME test_chain_config_witness COMMAND test_chain_config_witness)

# "Update required" (U4) — unknown chain_config param: predicate, startup
# scan of chain_config_history, and the once-per-id warning at the scalar
# refusal point (verdict unchanged)
add_executable(test_cc_unknown_param tests/test_cc_unknown_param.c)
target_link_libraries(test_cc_unknown_param nodus dsa nodus)
add_test(NAME test_cc_unknown_param COMMAND test_cc_unknown_param)

# Hard-Fork v1 Stage C — vote primitives (digest + sign + verify + derive)
add_executable(test_chain_config_votes tests/test_chain_config_votes.c)
target_link_libraries(test_chain_config_votes nodus dsa nodus)
add_test(NAME test_chain_config_votes COMMAND test_chain_config_votes)

# Hard-Fork v1 Stage E — shared CHAIN_CONFIG TX extension wire format
add_executable(test_cc_wire ${SHARED_DIR}/dnac/tests/test_cc_wire.c)
target_link_libraries(test_cc_wire nodus)
add_test(NAME test_cc_wire COMMAND test_cc_wire)

# Ledger V2 K1 — generic ENVELOPE codec + commitment helpers (INACTIVE).
# KATs are pinned from an independent python3 hashlib.sha3_512 oracle.
add_executable(test_env_wire ${SHARED_DIR}/dnac/tests/test_env_wire.c)
target_link_libraries(test_env_wire nodus)
add_test(NAME test_env_wire COMMAND test_env_wire)

# Ledger V2 — generic typed-effect RESULT codec (INACTIVE): canonicality,
# the kind/precondition legality biconditional, reserved-field discipline,
# the total order + cross-kind logical-key uniqueness, the 65536-byte cap
# from both sides, and seeded property batteries.
# KATs are pinned from an independent python3 hashlib.sha3_512 oracle,
# effect_wire_oracle.py.
add_executable(test_effect_wire ${SHARED_DIR}/dnac/tests/test_effect_wire.c)
target_link_libraries(test_effect_wire nodus)
add_test(NAME test_effect_wire COMMAND test_effect_wire)

# Ledger V2 — deterministic envelope PREFLIGHT (INACTIVE): the locked
# expiry comparison against the CANDIDATE height, full 32-byte chain-id
# binding (bytes 16 and 31 are the truncation-regression detectors),
# contextual-ruleset gates, fail-closed zeroing, and seeded property
# batteries. KATs are pinned from env_preflight_oracle.py.
add_executable(test_env_preflight ${SHARED_DIR}/dnac/tests/test_env_preflight.c)
target_link_libraries(test_env_preflight nodus)
add_test(NAME test_env_preflight COMMAND test_env_preflight)

# Ledger V2 — the witness-side envelope preflight SEAM (INACTIVE): derived
# chain-id authority, cross-chain / cross-ruleset identity separation,
# forged-duplicate impossibility, and batch-failure non-publication.
add_executable(test_v2_env_preflight tests/test_v2_env_preflight.c)
target_link_libraries(test_v2_env_preflight nodus dsa nodus)
add_test(NAME test_v2_env_preflight COMMAND test_v2_env_preflight)

# Ledger V2 — deterministic resource METERING + RESERVATION (INACTIVE):
# checked-arithmetic boundaries, the sealed policy snapshot (KAT pinned
# from res_meter_oracle.py), the locked static-units formula from both
# sides of every bound, meter lifecycle + budget isolation, actual-vs-
# declared effect charging, and seeded property batteries against an
# independent hi/lo-u64 wide-arithmetic model.
add_executable(test_res_meter ${SHARED_DIR}/dnac/tests/test_res_meter.c)
target_link_libraries(test_res_meter nodus)
add_test(NAME test_res_meter COMMAND test_res_meter)

# Ledger V2 — the metered seam entry (INACTIVE): base-preflight
# equivalence, sequential batch reservation, budget restore + full-batch
# zeroing on any failure, policy-authority (envelope ceilings cannot
# reprice), and the no-live-caller guarantee.
add_executable(test_v2_env_meter tests/test_v2_env_meter.c)
target_link_libraries(test_v2_env_meter nodus dsa nodus)
add_test(NAME test_v2_env_meter COMMAND test_v2_env_meter)

# nodus 0.19.79 — the chain-id cache of nodus_witness_v2_chain_id: armed
# only by the post-open gate, answered without the document while armed,
# never keyed on v2_successor (joiner / derivation scratch handles still
# derive). Capacity measurements 2026-09-25 §5 A.
register_witness_test(test_v2_chain_id_cache)

# nodus 0.19.80 — HF-1: the gas price as chain_config param id 5
# (GAS_PRICE_RAW_PER_UNIT) and the engine's fee rule (item code 9): the
# scalar rule matrix, get_u64 cache == DB for id 5, the CheckTx dry run
# and the Comet apply lane on a real derived version-3 chain (scripted
# runtime), and the rule-off inertness twin (design D3's unit half).
# Decision docs/plans/decisions/2026-09-25-gas-price.md.
register_witness_test(test_v2_gas_price)

# HF-4 part A1 (design docs/plans/2026-10-02-onchain-names-design.md rev 4;
# decision docs/plans/decisions/2026-10-02-onchain-names.md) — the rule-set
# upgrade mechanism. test_hf4_table: the generation table, its selfcheck,
# the D2 digest, CORE rule 8 refused outside generation 2. test_hf4_params:
# chain_config params 9-13 (scalar, grace, the stateful authority, the
# exec hook, cache slots). test_hf4_switch: engine phase 6b' (the switch
# at H-1, the not-generation-1 FAULT), the registry-transform KAT, the
# per-item single-use fact and the refused-leg gas invariance.
# test_hf4_genesis: generation-1 genesis invariance against literals
# captured from the pre-HF-4 build (derivation + bundle join). The
# HF4-ORACLE literals are filled (commit 89f9da09): runtime.c G1-G3 and
# dnac.h D2 from hf4_oracle.py, the switch KAT K1-K3 from
# hf4_switch_oracle.py, the genesis capture from base build 30010235.
register_witness_test(test_hf4_table)
register_witness_test(test_hf4_params)
register_witness_test(test_hf4_switch)
register_witness_test(test_hf4_genesis)

# HF-10 WP6, plan row T-10 (docs/plans/approved/2026-12-04-hf10.md §10,
# §15): the vesting lock mechanism - genesis config_version 6, optional
# `unlock_block` on genesis OUTPUTS only. Document layout (v5 unchanged, v6
# entry +8 bytes), the refusals, and a real derivation whose utxo_set rows
# carry the lock. No compile flag, no environment; holds at production and
# short-epoch parameters. The five executors are not driven (test header).
register_witness_test(test_hf10_vesting)

# HF-4 part A2 — CORE rule 8 NAME_REGISTER. test_hf4_names: the name byte
# rule and price fold, the name_root KATs, the read plan / exec / describer
# / CheckTx owner key over fabricated engine facts, the pins generation
# tuples, the client decoders of the new queries and v3-block keys.
# test_hf4_names_engine: the v2_names per-open DDL check, and a
# registration applied end to end on a generation-2 chain (state, pool,
# name_root, twin determinism, refusals, dry-run owner key, address index).
register_witness_test(test_hf4_names)
register_witness_test(test_hf4_names_engine)
# HF-8 rev 3 (decision docs/plans/decisions/2026-10-21-hf8-activation.md
# amendment): a NAME_REGISTER authorised by a 2-of-3 vault through the
# engine at generation 2 — refused before the param-17 height, admitted by
# the CheckTx dry run at it (owner key = the vault, never a fault), stored
# with the vault as owner, one name per vault, vault-only funding.
register_witness_test(test_hf8_msig_name)

# Storage reward v1, package B1 (decision docs/plans/decisions/2026-10-04-
# storage-reward-approved.md; design docs/plans/2026-10-04-storage-reward-
# v1-design.md rev 2.2 §1, §6) — STORAGE_REGISTER / STORAGE_EXIT; since
# HF-6 slice 6b-1 (design 2026-10-03-hf5-validator-owner-stake rev 6 §11,
# Kurultay #16) the generation-4 owner/node split: the hook-level rule
# matrix (read plans, kind-1 / kind-3 owners, every refusal incl. the
# consent and bond variants, the re-registration rule and a different
# owner's revive, exit by the row's owner, third-party funding) and twin
# GEN_STORAGE chains with seven real-key validators through register,
# exit, release to the owner, the old owner's last settlement and a
# re-registration under a new owner. A new file: no
# existing test owns a chain that crosses both rule-set edges with real
# 2-leg storage envelopes. The generation switch GEN_EVM -> GEN_STORAGE and
# the v4 -> v5 root edge live in test_hf4_switch (cases F / F2 / F3); the
# generation-4 vote (param 18, param 16 retired — HF-6 slice 8c) in
# test_hf4_params; the GEN_STORAGE table in test_hf4_table. The engine
# halves seed genesis through the runtime selfcheck, which needs the
# STORAGE-ORACLE pins (shared/dnac/tests/storage_oracle.py, filled in
# nodus_witness_runtime.c) and the D4 literal (dnac.h
# DNAC_CFG_RULESET_GEN_ROLES_D, shared/dnac/tests/hf6_vote_oracle.py).
# GEN_STORAGE is generation 4, built on the EVM generation and compiled only
# where the EVM runtime is (decision 2026-10-05-storage-reward-is-for-
# archive.md K10), so the GEN_STORAGE tests (test_storage_reg / _b2 / _cli)
# are built only with NODUS_EVM_ENABLED, like test_v2_evm.
if(NODUS_EVM_ENABLED)
register_witness_test(test_storage_reg)
endif()

# Storage reward v1 rev 4 (the archive reward), package B2a (decisions
# docs/plans/decisions/2026-10-05-storage-reward-is-for-archive.md,
# 2026-10-05-archive-reward-bytes-approved.md): the C byte layouts against
# the independent oracle's nodus/tests/vectors/archive_reward_kat.json
# (items 1-5 and the §6 sample derivation, json-c at run time — without
# json-c the KAT case FAILS, it does not skip), segment publication and
# backfill over synthetic v2_blocks rows, and twin GEN_STORAGE chains
# through freeze / report / settlement / fail_streak / handoff / exit
# release. The engine cases seed genesis through the runtime selfcheck
# over the filled STORAGE-ORACLE pins (the test_storage_reg note above).
if(NODUS_EVM_ENABLED)
register_witness_test(test_storage_b2)
# HF-9 WP4 (plan :447): the generation <= 5 settlement replay vector, written
# once at the parent commit (HF9_GEN5_WRITE, see tests/hf9_gen5_replay.h)
target_compile_definitions(test_storage_b2 PRIVATE
    HF9_GEN5_SETTLEMENT_PATH_E720="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/hf9_gen5_settlement.json"
    HF9_GEN5_SETTLEMENT_PATH_E15="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/hf9_gen5_settlement_e15.json")
if(JSONC_FOUND)
    target_compile_definitions(test_storage_b2 PRIVATE
        ARCHIVE_REWARD_KAT_PATH="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/archive_reward_kat.json")
endif()
endif()

# Archive reward — the behaviours no other test drives, gating the param 16
# vote (decision docs/plans/decisions/2026-10-08-kurultay-14-hf6-summary.md
# K10): twin GEN_STORAGE chains with ZERO storage members across 25 boundaries
# (empty frozen sets, a report against the empty set, settlement over it, a
# payday), the first registration after empty boundaries on both K9a branches
# (a segment the chain publishes at the entry boundary counts 0; pre-existing
# segments count 1 each), a payday with one member holding storage credit,
# and the 0x73 serving side's code 6 (FAULT) over a corrupted database. Same
# fixture as test_storage_b2 (the runtime selfcheck over the filled
# STORAGE-ORACLE pins), so built only with NODUS_EVM_ENABLED. No environment.
if(NODUS_EVM_ENABLED)
register_witness_test(test_storage_empty)
endif()

# Archive reward, package B2b-1 — the archive probe's node side
# (src/witness/nodus_witness_storage_probe.c / _reporter.c): the channel
# 0x72 request (the approved bytes doc §6 layout) and answer codecs, the
# serving side's refusals, the answer built from a fixture block store,
# every link of the reporter's verification chain (wrong header, wrong
# block, wrong part index / total, tampered part, late), the
# STORAGE_REPORT call and envelope, the epoch / window arithmetic. In-memory
# databases only; no environment.
register_witness_test(test_storage_probe)

# Light storage node, package 9 (plan docs/plans/approved/2026-12-23-light-
# storage-node.md 5.8, §10 T16): a positive bit only after an acknowledged
# dial of the validator in the same epoch — the evidence (nodus_stpay_*) and
# the bit table, the codes, the epoch borders, a restart, a new record, the
# queue by the module's own numbers, and the settlement with 8 equal
# validators (2 that cannot dial: OK, 3: not OK). Pure: no database, no
# socket, no file, no wait. Run with `ctest -R test_storage_payday_port`; the
# real hosts' side is test_p2p_reach (S10, S12, S23).
register_witness_test(test_storage_payday_port)
target_compile_options(test_storage_payday_port PRIVATE -Wall -Wextra)

# Storage package 1 — the moved pure storage functions, the trie proof
# verification and full rebuild, the segment reader (test_storage_pure.c;
# target defined before the Windows return above). No environment, no
# files left behind.
if(NODUS_EVM_ENABLED)
    add_test(NAME test_storage_pure COMMAND test_storage_pure)
endif()

# The window of the Windows light storage node: its words and screens, and its
# link with Nodus Connect (targets defined before the Windows return above).
# Pure functions: no file, no socket, no clock; nothing left behind.
add_test(NAME test_storage_link COMMAND test_storage_link)
add_test(NAME test_storage_view COMMAND test_storage_view)

# Light storage node, package 3 (plan docs/plans/approved/2026-12-23-light-
# storage-node.md §10 T4, T5, T6): the rows method and its client decoder
# (test_storage_rows_rpc), the reporter's H + 2 and the lists without a cap
# (test_storage_reporter_h2), fair admission with the session key on both
# entry paths, the readers a stranger never takes and the session places of
# the split node (test_fair_admission - unix sockets under /tmp, NO TCP
# port, so it may run in parallel with the others), and the T5 measurement
# program (bench_storage_limits: a program, not a ctest entry). Only where the
# EVM runtime is (the proof service lives there). Run the three tests with
# `ctest -R 'test_storage_rows_rpc|test_storage_reporter_h2|test_fair_admission'`;
# test_storage_rows_rpc and test_storage_reporter_h2 also at
# -DDNAC_EPOCH_LENGTH=15 in a short-epoch build.
if(NODUS_EVM_ENABLED)
    register_witness_test(test_storage_rows_rpc)
    register_witness_test(test_storage_reporter_h2)
    register_witness_test(test_fair_admission)
    add_executable(bench_storage_limits tests/bench_storage_limits.c)
    target_link_libraries(bench_storage_limits nodus dsa nodus pthread)
    target_compile_definitions(bench_storage_limits PRIVATE NODUS_WITNESS_INTERNAL_API)
    target_compile_options(test_storage_rows_rpc PRIVATE -Wall -Wextra)
    target_compile_options(test_storage_reporter_h2 PRIVATE -Wall -Wextra)
    target_compile_options(test_fair_admission PRIVATE -Wall -Wextra)
    target_compile_options(bench_storage_limits PRIVATE -Wall -Wextra)
endif()

# M0 of the wallet node-list plan (docs/plans/2026-12-29-wallet-node-list-
# plan.md 12): writes a file of signed light blocks for the trial module
# web-wallet/crypto/nodus-light-wasm.c and runs the native light client on it
# (the step count the module is compared with). A program, not a ctest entry.
add_executable(gen_light_chain tests/gen_light_chain.c)
target_link_libraries(gen_light_chain nodus dsa nodus crypto)
target_compile_options(gen_light_chain PRIVATE -Wall -Wextra -Werror)

# Storage reward v1, package B2b-2 — the archive segment FILE and the
# channel 0x73 FETCH (src/witness/nodus_witness_storage_segment.c,
# _fetch.c, _holder.c): export from a fixture block store holding a real
# 17 280-block chain → publish → read back (layout, index, marker); every
# piece refused before it is written (tampered part / header / commit,
# order); the 0x73 request / answer bytes, every malformed message, the
# shape rule, the per-requester budget; a whole segment fetched piece by
# piece byte-identical to the export; resume after a torn partial file
# and cut at a tampered record; the serving side's refusals; must-hold and
# deletion over the one-epoch overlap; the 0x72 probe answered from the
# file after the store is pruned; storage package 5's hash list from one
# table-6 answer (src/storage/nodus_seg_fetch.c) and a file already on
# disk checked, cut at damage and re-published after a crash at every
# step, and a segment over the list byte-identical to the export. Writes under a
# mkdtemp directory in $TMPDIR (removed at the end); in-memory databases;
# no environment.
register_witness_test(test_storage_segment)
# Its cases reader_io_fault and build_open_fault make the file layer's size,
# read and truncate calls fail.
target_link_options(test_storage_segment PRIVATE
    -Wl,--wrap=nodus_fs_size -Wl,--wrap=nodus_fs_pread_all
    -Wl,--wrap=nodus_fs_read_once -Wl,--wrap=nodus_fs_truncate
    -Wl,--wrap=nodus_fs_unlink_if_exists -Wl,--wrap=nodus_fs_rename)

# Light storage node, package 6 (plan docs/plans/approved/2026-12-23-light-
# storage-node.md §10 T9): the downloader of fresh blocks
# (src/storage/nodus_span_fill.c) over a REAL chain of blocks — decoded,
# part sets, signed terminal commits — with fake 0x40 peers: the top block,
# spans of 1, MAX - 1 and MAX blocks, reversed / missing / doubled / late
# answers, a wrong block at the top, middle and end, a restart in the
# middle and at a period's end, the validator set of the period's last
# height, the 64 MB wait, retention, and a segment file byte-identical to a
# full node's export. test_storage_db: storage.db (src/storage/
# nodus_storage_db.c) — every table written and read back, a restart, a
# damaged file, another chain id, a transaction cut in the middle (fork).
# Both write under a mkdtemp directory in $TMPDIR (removed at the end); no
# environment. The wraps are the fault seams of the cases "fault" and
# "msgfault" (a disk read, a digest and a message decode that fail on THIS
# machine) and "listing" (readdir failing in the middle of a listing).
# Run: ctest -R 'test_span_fill|test_storage_db'.
register_witness_test(test_span_fill)
target_link_options(test_span_fill PRIVATE -Wl,--wrap=nodus_fs_pread_all
                    -Wl,--wrap=cmt_new_part_set_from_data
                    -Wl,--wrap=cmt_bsync_msg_sig_count
                    -Wl,--wrap=cmt_bsync_msg_unmarshal
                    -Wl,--wrap=cmt_bsync_validate_msg
                    -Wl,--wrap=readdir)
register_witness_test(test_storage_db)

# Light storage node, package 5 (plan docs/plans/approved/2026-12-23-light-
# storage-node.md §11 package 5, §10 T7): test_holder_trace drives the full
# node's holder (nodus_witness_storage_holder.c) tick and message entry
# against fake peers and prints the TRACE of every request (peer, fields,
# fake time) and of the segment file; main runs it on the old and on the new
# holder and compares. The wraps are its fake peers (the p2p calls of the
# holder, the monotonic clock, the tip, the sync flag) and one write failure.
# No environment (HOLDER_TRACE_OUT=<path> optionally writes the trace).
register_witness_test(test_holder_trace)
target_link_options(test_holder_trace PRIVATE
    -Wl,--wrap=nodus_p2p_mono_ns
    -Wl,--wrap=nodus_witness_p2p_peer_count
    -Wl,--wrap=nodus_witness_p2p_peer_id_at
    -Wl,--wrap=nodus_witness_p2p_has_peer
    -Wl,--wrap=nodus_witness_p2p_send
    -Wl,--wrap=nodus_witness_v2_tip_height
    -Wl,--wrap=cmt_conr_wait_sync
    -Wl,--wrap=nodus_fs_pwrite_all)

# Package 5, T7 and T8 (plan §10) as far as they need no host:
# test_seg_fetch — the module's candidate order, dialling of unconnected
# holders, a record asked for by name, a dial that never ends, more than 8
# dials, an idle connection, the split of faults, the hash list from one
# answer (P = 17280 and the short-epoch P), a file already on disk (used
# without a request, cut where it is bad, a crash at each step of taking
# it out of the published state). Real records from a generated segment
# (parts, proofs, headers that hash to the ledger). No environment; a
# mkdtemp directory in $TMPDIR, removed at the end.
# Run: ctest -R 'test_seg_fetch|test_holder_trace|test_storage_segment'.
register_witness_test(test_seg_fetch)
target_link_options(test_seg_fetch PRIVATE -Wl,--wrap=nodus_fs_pwrite_all)

# Package 5, step 2, T7 on REAL 4004 hosts (loopback, each host on its own
# 127.0.0.x, allow_duplicate_ip off, production filters except
# addr_book_strict): the fetch client with the real adapter
# (src/storage/nodus_seg_fetch_p2p.c) dials a holder from its signed record,
# asks validators for a missing record over channel 0x74, keeps at most 8
# connections, has the host close an idle one, and uses a connection again
# for the next segment. Kernel-chosen ports; no environment; a mkdtemp
# directory under /tmp, removed at the end. Run: ctest -R test_fetch_dial.
add_executable(test_fetch_dial tests/test_fetch_dial.c)
target_link_libraries(test_fetch_dial nodus dsa kem nodus crypto pthread)
target_compile_definitions(test_fetch_dial PRIVATE NODUS_WITNESS_INTERNAL_API)
# one test per case (the table in the test's main): most of a case is waiting,
# so side by side they take as long as the longest one
foreach(_case dial prev notfound silent none dead nokey wrongkey badsig badsigold
              unsigned idle eight places nextseg)
    add_test(NAME test_fetch_dial_${_case} COMMAND test_fetch_dial ${_case})
endforeach()

# Role-based block retention (src/witness/nodus_witness_role_prune.c;
# decision 2026-10-14-role-based-pruning.md) — the PURE decision only:
# every row of the table (ARCHIVE / AUTO by role / explicit N), the
# storage guard below / above the retain height, none, the unpublished-
# period clamp, a fault → 0, AUTO below the evidence-window floor. No
# database, no files, no network, no environment.
register_witness_test(test_role_prune)

# Storage reward v1, package B2b-CLI — `nodus-cli storage register | exit
# | status`: the shared builder's STORAGE_REGISTER / STORAGE_EXIT envelopes
# (src/client/nodus_v2_stake.c ops 7 / 8 — since HF-6 slice 6b-1 the
# owner-signed generation-4 layouts with the node's op-3 consent;
# decision 2026-09-25-web-wallet-
# nodus-send-transport.md "İşlem kurucu") fed to the GEN_STORAGE SYSTEM and
# CORE hooks over fabricated engine facts (read plans, the CREATE / SET
# records, the funding equation with lock = bond / fee only), the builder
# and decoder refusals, and the dnac_storage_status reply decoder's strict
# rules. No database, no network, no environment.
if(NODUS_EVM_ENABLED)
register_witness_test(test_storage_cli)
endif()

# HF-6 slice 7a — dnac_storage_by_owner (the storage nodes one OWNER
# registered): the REAL dispatcher over a socketpair against planted
# v2_storage_nodes rows — empty owner = empty list, every status listed
# node_fp ascending, other owners excluded, the 256 cap with "total",
# argument refusals, a registry fault = an error reply, each entry equal to
# the dnac_storage_status answer (shared encoder; status regression) — and
# the client decoder's refusals over crafted replies. Default build, no
# environment; one /tmp chain dir per case. See the file's "HOW IT CAN LIE".
register_witness_test(test_storage_by_owner)

# dnac_node_duties (packages design 2026-10-22 §3): the REAL dispatcher over a
# socketpair against a planted version-3 schema — a foreign session refused,
# CLEAR, each blocker code, a read fault = state UNKNOWN, the DB's
# total_changes unchanged — and the client decoder's refusals over crafted
# replies. Default build, no environment; one /tmp chain dir per case. See the
# file's "HOW IT CAN LIE".
register_witness_test(test_node_duties_rpc)

# HF-6 6f-1 — the client path of a generation-4 STAKE and a ROTATE (design
# 2026-10-03-hf5-validator-owner-stake rev 6 §2, §6.1, §6.2; K7): the node
# consent formed with the codec calls nodus-cli `validator consent` makes
# (message == an independent §6.1 restatement, ctx "nodus.valbind.v1"),
# the consent container round trip and refusals, the shared builder's
# 7301-byte STAKE and 7291-byte ROTATE (== the test_hf6_stake /
# test_hf6_rotate layouts, restated) fed to the GEN_STORAGE SYSTEM and CORE
# hooks over fabricated engine facts — the exec verifies the REAL consent
# and applies; the read plan names the validator_id nodus-cli prints — the
# legacy STAKE unchanged at generations 0 and 3, the generation refusals;
# HF-6 slice 6b: the op-3 storage consent and the 7299 / 64-byte
# STORAGE_REGISTER / STORAGE_EXIT encoders through the same hooks.
# Generation 4 is compiled only with the EVM runtime. No database, no
# network, no environment.
if(NODUS_EVM_ENABLED)
register_witness_test(test_v2_stake_client)
endif()

# HF-6 — a multisig (auth_kind 3) OWNER for the generation-4 owner
# operations (decision 2026-09-29-general-multisig.md, addendum "çok
# bacaklı ortak imza dosyası v2"; design rev 6 §1.3): the shared builder's
# UNSIGNED two-leg envelope for a 2-of-3 address (STAKE v2, ROTATE,
# STORAGE_REGISTER), the v2 export / signature texts, review2, combine2,
# then the chain's OWN auth hook on each leg and the GEN_STORAGE exec hooks
# over fabricated reads — applied; one signer below M and a foreign signer
# (assembled by hand) refused; all-or-nothing signatures; the kind-1 path
# and the v1 / v2 format separation. Generation 4 is compiled only with
# the EVM runtime. No database, no network, no environment.
if(NODUS_EVM_ENABLED)
register_witness_test(test_hf6_msig_owner)
endif()

# HF-6 — the payer binding of the CORE SYSFUND leg under generation 4
# (CORE v9; design 2026-10-03-hf5-validator-owner-stake §2 "ÖDEYİCİ
# BAĞLAMA — han kararı 2026-10-13"): for each of the seven owner
# operations a kind-3 payer equal to the call's signed owner applies, a
# different vault is refused, a kind-1 third-party payer applies; two
# descriptors are refused; generation 3 has no rule. Hook level over
# fabricated verdicts and reads. No database, no network, no environment.
if(NODUS_EVM_ENABLED)
register_witness_test(test_hf6_payer)
endif()

# Web wallet package (c2) — the shared CORE SPEND builder
# (src/client/nodus_v2_spend.c): the pins ruleset == the compiled table,
# a pins-built envelope admitted by the CheckTx dry run on a seeded
# version-3 chain (production runtime), read-back == request, the
# nodus-cli layout restated, the gas-price fixed point, refusals.
register_witness_test(test_v2_spend_build)

# The shared staking envelope builder (src/client/nodus_v2_stake.c):
# STAKE / DELEGATE / UNDELEGATE built with the compiled-table ruleset,
# admitted by the CheckTx dry run on a seeded version-3 chain (production
# runtime; the DELEGATE applied in a block so the UNDELEGATE has a row),
# read-back == request, the pre-refactor nodus-cli layout restated, the
# twin build identical outside the two auth blobs, refusals.
register_witness_test(test_v2_stake_build)

# The shared name registration builder (src/client/nodus_v2_name.c, HF-4):
# the helpers, the call against a literal fixture of the pre-move nodus-cli
# bytes, the pre-move algorithm restated (gas 0 and a two-pass gas price),
# refusals, and a library-built registration admitted by the CheckTx dry
# run and applied on a seeded generation-2 chain.
register_witness_test(test_v2_name_build)

# The shared general-multisig client library (src/client/nodus_v2_msig.c,
# decision 2026-09-29-general-multisig.md): the Foundation 2-of-3
# descriptor and address as literal fixtures, the pre-move nodus-cli
# unsigned build and export text restated and compared byte for byte, the
# co-signer read-back and its refusals of every tampered field, the
# signature text, the combine admitted by the chain's own auth hook.
register_witness_test(test_v2_msig)

# test_cc_client (nodus_client_cc_appr_send's guard paths) is DELETED with
# the client it tested (decision docs/plans/decisions/2026-09-26-cc-
# approval-via-own-node.md (7)). Its successor is test_cc_collect: the
# node-side approval collection (dnac_cc_collect) — the own-identity gate,
# "busy", per-seat results, a seat with no connection, the deadline, a
# response from a peer that was not asked, a reply dropped when the
# requesting session is gone — over REAL loopback p2p hosts and a real
# derived version-3 chain. Needs loopback TCP and socketpair(2); the file
# header says how it can lie.
add_executable(test_cc_collect tests/test_cc_collect.c)
target_link_libraries(test_cc_collect nodus dsa kem nodus crypto pthread)
target_compile_definitions(test_cc_collect PRIVATE NODUS_WITNESS_INTERNAL_API)
add_test(NAME test_cc_collect COMMAND test_cc_collect)

# Hard-Fork v1 Stage C.3 — per-proposer rate-limit pure-function tests
add_executable(test_chain_config_rate_limit
    tests/test_chain_config_rate_limit.c)
target_link_libraries(test_chain_config_rate_limit nodus dsa nodus)
add_test(NAME test_chain_config_rate_limit
         COMMAND test_chain_config_rate_limit)

# UTXO state_root determinism tests (Phase 2 / Task 2.5) + the root-layout
# round's 340-byte leaf KAT, unlock_block-moves-the-root and the
# negative-unlock_block fail-close (K1)
add_executable(test_merkle_utxo_root tests/test_merkle_utxo_root.c)
target_link_libraries(test_merkle_utxo_root nodus dsa nodus)
add_test(NAME test_merkle_utxo_root COMMAND test_merkle_utxo_root)

# Root-layout round (K3, 2026-09-25): test_merkle_state_root_golden (the
# five-subtree legacy state_root golden vector) is DELETED with
# nodus_witness_merkle_compute_state_root, its only subject.

# state_root leaf-scan fail-close tests (K3 / K3b — mid-scan step error
# and malformed row must fail the load, never truncate the leaf set)
add_executable(test_merkle_scan_fail_close tests/test_merkle_scan_fail_close.c)
target_link_libraries(test_merkle_scan_fail_close nodus dsa nodus)
add_test(NAME test_merkle_scan_fail_close COMMAND test_merkle_scan_fail_close)

# Root-layout round (K3): test_merkle_proof (the UTXO-set build_proof
# round-trip) is DELETED with nodus_witness_merkle_build_proof, its only
# subject. test_merkle_tx_proof (the tx_root inclusion-proof round-trip)
# is DELETED with nodus_witness_merkle_build_tx_proof and the dnac_history
# RPC (2026-10-15); nodus_witness_merkle_verify_proof has no test left.

# P2P-PORT F5 — test_witness_peer_dedup (the deleted 4004 peer table) is
# DELETED; one connection per identity is the switch's (test_p2p_switch).

# "My Delegations" query — DB layer test backing dnac_delegations T3 RPC
register_witness_test(test_witness_delegations_query)

# Phase 12 / Task 12.6 — spend_result preimage layout tests
add_executable(test_spend_preimage tests/test_spend_preimage.c)
target_link_libraries(test_spend_preimage nodus dsa nodus crypto)
add_test(NAME test_spend_preimage COMMAND test_spend_preimage)

# P2P-PORT F5 — test_strict_decoder (the tier-3 envelope's top-level key
# set) is DELETED with the envelope; the surviving bodies' strictness is
# test_tier3's.

# Phase 12 follow-up — spend_result sign/verify roundtrip
add_executable(test_spend_signed_roundtrip tests/test_spend_signed_roundtrip.c)
target_link_libraries(test_spend_signed_roundtrip nodus dsa nodus crypto)
add_test(NAME test_spend_signed_roundtrip COMMAND test_spend_signed_roundtrip)

# Witness Merkle state_root test
add_executable(test_witness_merkle tests/test_witness_merkle.c)
target_link_libraries(test_witness_merkle nodus dsa nodus)
add_test(NAME test_witness_merkle COMMAND test_witness_merkle)

# Task 11 — stake/delegation schema migration test
register_witness_test(test_stake_schema)

# K4 — supply_tracking must exist (and be empty) at chain-DB open time,
# not only after nodus_witness_supply_init runs at genesis commit
register_witness_test(test_supply_tracking_schema)

# Round-3 item 6 — chain_config cache must stay COLD after a mid-scan
# step error instead of serving a partial override set as authoritative
add_executable(test_chain_config_cache_failclose
    tests/test_chain_config_cache_failclose.c)
target_link_libraries(test_chain_config_cache_failclose nodus dsa nodus)
add_test(NAME test_chain_config_cache_failclose
         COMMAND test_chain_config_cache_failclose)

# O15J Block 2 / A2 — nodus_chain_config_get_u64 is three-valued: a
# governance row that is genuinely ABSENT still yields the default (which
# is what keeps a pre-genesis or freshly-bootstrapped node starting),
# while a row that cannot be READ is -1 and every consensus consumer —
# committee selection, the validator-set snapshot builder, the emission
# gate — fails closed instead of proceeding on the default. The fault is
# injected structurally (chain_config_history as a VIEW whose flagged row
# raises "integer overflow" at step time), so the code under test is the
# production code and nothing about the test is timing-dependent.
# Links `crypto` for the same reason test_vset_boundary does: it drives
# nodus_witness_vset_commit_genesis.
add_executable(test_chain_config_failclose
    tests/test_chain_config_failclose.c)
target_link_libraries(test_chain_config_failclose nodus dsa nodus crypto)
target_compile_definitions(test_chain_config_failclose PRIVATE
                           NODUS_WITNESS_INTERNAL_API)
add_test(NAME test_chain_config_failclose
         COMMAND test_chain_config_failclose)

# Z-16: the shared scratch-directory removal (files, the nested archive
# directory, the directory) the joiner's adoption now uses. No ports, no
# environment; its own mkdtemp base under /tmp.
add_executable(test_v2_scratch_clear tests/test_v2_scratch_clear.c)
target_link_libraries(test_v2_scratch_clear nodus dsa nodus crypto)
target_compile_definitions(test_v2_scratch_clear PRIVATE
                           NODUS_WITNESS_INTERNAL_API)
add_test(NAME test_v2_scratch_clear COMMAND test_v2_scratch_clear)

# Z-50: a failed sqlite3_bind_* in a shared reader (get_u64, vset_get,
# storage_set_get, stprobe_report_committed) is a fault (-1), never an absent
# row / a default. The bind failure is injected by statement text through
# -Wl,--wrap=sqlite3_bind_int / _int64 (a natural one needs SQLITE_RANGE or
# SQLITE_NOMEM); the readers are the production code. Links `crypto` like
# test_chain_config_failclose. Default build, no environment.
add_executable(test_witness_bind_faults tests/test_witness_bind_faults.c)
target_link_libraries(test_witness_bind_faults nodus dsa nodus crypto)
target_compile_definitions(test_witness_bind_faults PRIVATE
                           NODUS_WITNESS_INTERNAL_API)
target_link_options(test_witness_bind_faults PRIVATE
                    -Wl,--wrap=sqlite3_bind_int -Wl,--wrap=sqlite3_bind_int64)
add_test(NAME test_witness_bind_faults COMMAND test_witness_bind_faults)

# Replication phase tests
# Channel rewrite protocol test
add_executable(test_channel_protocol tests/test_channel_protocol.c)
target_link_libraries(test_channel_protocol nodus dsa nodus)
add_test(NAME test_channel_protocol COMMAND test_channel_protocol)

# Channel server session management test
add_executable(test_channel_server tests/test_channel_server.c)
target_link_libraries(test_channel_server nodus dsa nodus)
add_test(NAME test_channel_server COMMAND test_channel_server)

# Channel primary role test
add_executable(test_channel_primary tests/test_channel_primary.c)
target_link_libraries(test_channel_primary nodus dsa nodus)
add_test(NAME test_channel_primary COMMAND test_channel_primary)

# Channel replication test
add_executable(test_channel_replication tests/test_channel_replication.c)
target_link_libraries(test_channel_replication nodus dsa nodus)
add_test(NAME test_channel_replication COMMAND test_channel_replication)

# Channel ring management test
add_executable(test_channel_ring tests/test_channel_ring.c)
target_link_libraries(test_channel_ring nodus dsa nodus)
add_test(NAME test_channel_ring COMMAND test_channel_ring)

# Encrypted channel test
add_executable(test_channel_encrypted tests/test_channel_encrypted.c)
target_link_libraries(test_channel_encrypted nodus dsa nodus)
add_test(NAME test_channel_encrypted COMMAND test_channel_encrypted)

add_executable(test_channel_crypto tests/test_channel_crypto.c)
target_link_libraries(test_channel_crypto nodus dsa kem nodus OpenSSL::Crypto)
add_test(NAME test_channel_crypto COMMAND test_channel_crypto)

# Faz 1 KEM migration (docs/plans/decisions/2026-09-23-kem-mlkem-migration.md)
# — three real-handler drives: new<->new (ML-KEM), legacy-wire<->new server
# (round-3), new client<->server-without-mlkem (Kyber fallback).
add_executable(test_mlkem_handshake tests/test_mlkem_handshake.c)
target_link_libraries(test_mlkem_handshake nodus dsa kem nodus)
add_test(NAME test_mlkem_handshake COMMAND test_mlkem_handshake)

# Concurrent sends on one client vs its read thread's write drain: every
# request reaches the node exactly once (transport write lock,
# nodus_tcp_set_write_lock). Fake node on loopback; default build, no env.
add_executable(test_client_concurrent_send tests/test_client_concurrent_send.c)
target_link_libraries(test_client_concurrent_send nodus dsa kem nodus)
add_test(NAME test_client_concurrent_send COMMAND test_client_concurrent_send)

# C-02: senders racing a connection teardown (node-side close and
# nodus_client_suspend / resume): client->conn is written and read under
# send_mutex. Fake node on loopback; ASan is the useful run, see the header.
add_executable(test_client_disconnect_send tests/test_client_disconnect_send.c)
target_link_libraries(test_client_disconnect_send nodus dsa kem nodus)
add_test(NAME test_client_disconnect_send COMMAND test_client_disconnect_send)

# poll_mutex hand-over: nodus_client_suspend / resume on an idle connection
# return within a few read-thread poll intervals. Fake node on loopback.
add_executable(test_client_suspend_latency tests/test_client_suspend_latency.c)
target_link_libraries(test_client_suspend_latency nodus dsa kem nodus)
add_test(NAME test_client_suspend_latency COMMAND test_client_suspend_latency)

# CRIT-3 — AEAD completeness boundary regression test.
# Pins '>= NODUS_CHANNEL_OVERHEAD -> decrypt' / '< OVERHEAD -> fail-closed drop':
# a 28-byte empty AEAD frame is legitimate and MUST decrypt (so "drop <=28" is
# wrong), while anything shorter MUST be rejected. Guards the fix that stops
# short frames from being dispatched raw/unauthenticated on an established
# channel (nodus_tcp.c on_frame, nodus_client.c circ_data).
add_executable(test_channel_crypto_aead_complete tests/test_channel_crypto_aead_complete.c)
target_link_libraries(test_channel_crypto_aead_complete nodus dsa kem nodus)
add_test(NAME test_channel_crypto_aead_complete COMMAND test_channel_crypto_aead_complete)

# B3 fix — per-conn channel_crypto isolation regression test.
# Asserts that two nodus_tcp_conn_t structs have separate inline
# channel_crypto storage (no pointer aliasing), independent counters,
# and clean recycle after conn_free + zero-init.
add_executable(test_inter_conn_crypto_isolation tests/test_inter_conn_crypto_isolation.c)
target_link_libraries(test_inter_conn_crypto_isolation nodus dsa kem nodus)
add_test(NAME test_inter_conn_crypto_isolation COMMAND test_inter_conn_crypto_isolation)

# ── Tools ────────────────────────────────────────────────────────────
#
# Hard-Fork v1 Stage E.3 `chain-config propose` verb needs pure DNAC TX
# wire functions (tx_create / add_input / add_output / compute_hash /
# serialize).  We link the minimal set of dnac source files directly into
# the nodus-cli target instead of the whole libdna.so — keeps nodus's
# "pure C, no libdna" rule: no engine, no DHT, no database in the binary.
#
# Note: these sources live under dnac/src/ and intentionally dependency-free
# on libdna (only pull in dnac headers + crypto primitives already provided
# by libnodus / dsa).  When the tx wire layout changes, `test_cc_wire` and
# the dnac ctest suite catch byte drift on both link sites.
set(DNAC_TX_WIRE_SOURCES
    ${MONOREPO_ROOT}/dnac/src/transaction/transaction.c
    ${MONOREPO_ROOT}/dnac/src/transaction/serialize.c
    ${MONOREPO_ROOT}/dnac/src/ledger/chain_def_codec.c)

add_executable(nodus-cli
    tools/nodus-cli.c
    # O16A — `v2-claim --config` rebuilds the distribution leaves from the
    # genesis config, which is where a PURE V2 chain's leaves come from.
    # Same parser the derivation itself uses, so the two cannot drift.
    tools/nodus_v2_gen_config.c
    # the consent signer, shared with nodus-light (light storage package 7)
    tools/nodus_storage_consent.c
    ${DNAC_TX_WIRE_SOURCES})
if(NODUS_EVM_ENABLED)
    target_sources(nodus-cli PRIVATE tools/evm/evm_code_query.c)
endif()
target_link_libraries(nodus-cli nodus dsa nodus)
target_compile_options(nodus-cli PRIVATE -Wall -Wextra -Wno-unused-parameter)
target_include_directories(nodus-cli PRIVATE
    ${MONOREPO_ROOT}/dnac/include
    ${MONOREPO_ROOT}/messenger/include)
target_compile_definitions(nodus-cli PRIVATE
    NODUS_CLI_HAS_DNAC=1
    DNAC_TX_BUILDER_ONLY=1)

# nodus-faucet — the testnet faucet service (NODUS + tUSDT). Linux only (it
# sits below the WIN32 return above). Governing records: docs/plans/decisions/
# 2026-10-22-testnet-test-tokens-faucet-dex.md, docs/plans/2026-10-22-testnet-
# faucet-design.md section 6; operation: docs/FAUCET.md.
#   FAUCET_CORE_SOURCES  every module except main and the SDK-backed node
#                        adapter (decision rule, journal, state machine,
#                        HTTP); compiled into the service AND into each test
#                        (the DNAC_TX_WIRE_SOURCES precedent above — no extra
#                        library target); the tests run it against a stub node.
#   nodus-faucet         core + faucet_main.c + faucet_node_real.c (the pinned
#                        client session).
set(FAUCET_CORE_SOURCES
    tools/faucet/faucet_cfg.c
    tools/faucet/faucet_journal.c
    tools/faucet/faucet_core.c
    tools/faucet/faucet_http.c)

add_executable(nodus-faucet
    tools/faucet/faucet_main.c
    tools/faucet/faucet_node_real.c
    ${FAUCET_CORE_SOURCES})
target_link_libraries(nodus-faucet nodus dsa nodus Threads::Threads)
target_compile_options(nodus-faucet PRIVATE -Wall -Wextra -Wno-unused-parameter)
target_include_directories(nodus-faucet PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/tools/faucet
    ${MONOREPO_ROOT}/dnac/include
    ${MONOREPO_ROOT}/messenger/include)
target_compile_definitions(nodus-faucet PRIVATE DNAC_TX_BUILDER_ONLY=1)

# Faucet tests (decision rule, claim state machine, journal, config, HTTP).
# All use a stub node behind faucet_node_t; no network beyond a loopback
# listener on a kernel-chosen port (test_faucet_http); journals live in a
# per-test mkdtemp directory removed at the end.
foreach(faucet_test test_faucet_cfg test_faucet_decision test_faucet_journal
                    test_faucet_state test_faucet_http)
    add_executable(${faucet_test} tests/${faucet_test}.c ${FAUCET_CORE_SOURCES})
    target_link_libraries(${faucet_test} nodus dsa nodus Threads::Threads)
    target_compile_options(${faucet_test} PRIVATE -Wall -Wextra -Wno-unused-parameter)
    target_include_directories(${faucet_test} PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/tools/faucet
        ${MONOREPO_ROOT}/dnac/include
        ${MONOREPO_ROOT}/messenger/include)
    target_compile_definitions(${faucet_test} PRIVATE DNAC_TX_BUILDER_ONLY=1)
    add_test(NAME ${faucet_test} COMMAND ${faucet_test})
endforeach()

# nodus-amm — the swap bot (USDT on Ethereum <-> NODUS). Plan:
# docs/plans/2026-11-08-swap-bot-plan.nodus1.md (revision 4), sections 3, 4,
# 19. FIRST PACKAGE, non-signing: ledger math, settings, journal, the Nodus
# and Ethereum seam tables and the Ethereum watcher. SECOND PACKAGE (the
# Nodus side): the Nodus observation (amm_nodus_watch) and the NODUS payout
# (amm_nodus_pay, signs an ordinary CORE SPEND with the bot's own key through
# nodus_v2_spend_build, as the faucet does), tested against stub seam tables.
# The service executable amm_main (nodus-amm) is built in the libcurl block
# below with amm_engine, amm_http and amm_price. amm_req
# (parse and verify the user's signed requests, plan section 6) is built since
# the operator agreed the signed texts (givens item 71, "1 ok"). The faucet's pattern (FAUCET_CORE_SOURCES
# above): the core sources are compiled into each test; nothing links a
# transport.
# THIRD PACKAGE (the Ethereum side's transport and payout): amm_eth_tx
# (EIP-1559 encoding and signing: the in-tree RLP and Keccak-256 and the pinned
# libsecp256k1 v0.8.0 through libnodus -> nodus_evm, whose include directory is
# PRIVATE there, so the vendored header directory is added here),
# amm_eth_pay (the USDT payout) and amm_eth_rpc (JSON-RPC over HTTPS). The
# HTTPS library is system libcurl found with pkg-config (plan section 3,
# givens item 40: the orchestrator's decision, tasks/orchestration.md); it is
# linked ONLY into test_amm_eth_rpc (and, later, the service executable), so no
# other target and no other part of the build needs it. Where libcurl's
# development files are absent the transport test is skipped with a status
# message, and nothing else in the build changes.
set(AMM_SECP_INCLUDE ${SHARED_DIR}/evm/third_party/secp256k1/include)
set(AMM_CORE_SOURCES
    tools/amm/amm_ledger.c
    tools/amm/amm_cfg.c
    tools/amm/amm_journal.c
    tools/amm/amm_eth_fanout.c
    tools/amm/amm_eth_watch.c
    tools/amm/amm_eth_tx.c
    tools/amm/amm_eth_pay.c
    tools/amm/amm_nodus_watch.c
    tools/amm/amm_nodus_pay.c
    tools/amm/amm_req.c
    tools/amm/amm_engine.c
    tools/amm/amm_http.c)

foreach(amm_test test_amm_ledger test_amm_cfg test_amm_journal
                 test_amm_eth_watch test_amm_eth_tx test_amm_eth_pay
                 test_amm_nodus_watch test_amm_nodus_pay test_amm_req
                 test_amm_engine test_amm_http test_amm_eth_fanout)
    add_executable(${amm_test} tests/${amm_test}.c ${AMM_CORE_SOURCES})
    target_link_libraries(${amm_test} nodus dsa nodus Threads::Threads)
    target_compile_options(${amm_test} PRIVATE -Wall -Wextra -Wno-unused-parameter)
    target_include_directories(${amm_test} PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/tools/amm
        ${AMM_SECP_INCLUDE}
        ${MONOREPO_ROOT}/dnac/include
        ${MONOREPO_ROOT}/messenger/include)
    target_compile_definitions(${amm_test} PRIVATE DNAC_TX_BUILDER_ONLY=1)
    add_test(NAME ${amm_test} COMMAND ${amm_test})
endforeach()

# test_nodus_log_shim — the opt-in log file of src/nodus_log_shim.c (the swap
# bot's log file). `ctest -R log_shim` or `ctest -R amm` (named test_amm_log_shim
# in ctest) selects it. No network, one /tmp directory.
add_executable(test_nodus_log_shim tests/test_nodus_log_shim.c)
target_link_libraries(test_nodus_log_shim nodus dsa nodus Threads::Threads)
target_compile_options(test_nodus_log_shim PRIVATE -Wall -Wextra -Wno-unused-parameter)
add_test(NAME test_amm_log_shim COMMAND test_nodus_log_shim)

# amm_eth_rpc — the real Ethereum provider (plan sections 3, 4, 9, 10):
# test_amm_eth_rpc parses canned answers through the injected HTTP post and
# needs no network. libcurl: pkg-config, one library, this block only.
find_package(PkgConfig QUIET)
if(PKG_CONFIG_FOUND)
    pkg_check_modules(AMM_CURL QUIET IMPORTED_TARGET libcurl)
endif()
if(AMM_CURL_FOUND)
    add_executable(test_amm_eth_rpc tests/test_amm_eth_rpc.c
        tools/amm/amm_eth_rpc.c)
    target_link_libraries(test_amm_eth_rpc PRIVATE nodus dsa nodus
        Threads::Threads PkgConfig::AMM_CURL)
    target_compile_options(test_amm_eth_rpc PRIVATE -Wall -Wextra -Wno-unused-parameter)
    target_include_directories(test_amm_eth_rpc PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/tools/amm
        ${MONOREPO_ROOT}/dnac/include
        ${MONOREPO_ROOT}/messenger/include)
    target_compile_definitions(test_amm_eth_rpc PRIVATE DNAC_TX_BUILDER_ONLY=1)
    add_test(NAME test_amm_eth_rpc COMMAND test_amm_eth_rpc)
    # amm_price — the ETH price adapter (plan section 10): the HTTPS GET of
    # the public tickers is libcurl, so the adapter and its test are built
    # only where libcurl is. test_amm_price injects stub sources and needs no
    # network.
    add_executable(test_amm_price tests/test_amm_price.c tools/amm/amm_price.c)
    # nodus: the adapter writes QGP_LOG_* lines (the logger shim lives there)
    target_link_libraries(test_amm_price PRIVATE nodus dsa nodus Threads::Threads
        PkgConfig::AMM_CURL)
    target_compile_options(test_amm_price PRIVATE -Wall -Wextra -Wno-unused-parameter)
    target_include_directories(test_amm_price PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/tools/amm)
    add_test(NAME test_amm_price COMMAND test_amm_price)

    # amm_main — the swap bot service executable (nodus-amm): every module of
    # the bot with the REAL seams (the Nodus client session, Ethereum JSON-RPC
    # and the ticker GET over libcurl). It needs a live node and keys, so no
    # test runs it; it is built so that it is compiled with the same warning
    # flags as every AMM target.
    add_executable(amm_main tools/amm/amm_main.c ${AMM_CORE_SOURCES}
        tools/amm/amm_price.c tools/amm/amm_eth_rpc.c tools/amm/amm_node_real.c)
    set_target_properties(amm_main PROPERTIES OUTPUT_NAME nodus-amm)
    target_link_libraries(amm_main PRIVATE nodus dsa nodus Threads::Threads
        PkgConfig::AMM_CURL)
    target_compile_options(amm_main PRIVATE -Wall -Wextra -Wno-unused-parameter)
    target_include_directories(amm_main PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/tools/amm
        ${AMM_SECP_INCLUDE}
        ${MONOREPO_ROOT}/dnac/include
        ${MONOREPO_ROOT}/messenger/include)
    target_compile_definitions(amm_main PRIVATE DNAC_TX_BUILDER_ONLY=1)
else()
    message(STATUS "nodus-amm: libcurl (pkg-config) not found; "
                   "test_amm_eth_rpc, amm_eth_rpc, amm_price and amm_main are "
                   "not built")
endif()

# amm_node_real — the production adapter of the Nodus seam (amm_node_t) over
# the pinned client session (faucet_node_real.c pattern). It needs a live node,
# so no test runs it; it is built as an OBJECT library so that it is compiled,
# with the same warning flags as every AMM target, under `all`, and linked by
# no executable (amm_main is a later package).
add_library(amm_node_real OBJECT tools/amm/amm_node_real.c)
target_link_libraries(amm_node_real PRIVATE nodus dsa)
target_compile_options(amm_node_real PRIVATE -Wall -Wextra -Wno-unused-parameter)
target_include_directories(amm_node_real PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/tools/amm
    ${MONOREPO_ROOT}/dnac/include
    ${MONOREPO_ROOT}/messenger/include)
target_compile_definitions(amm_node_real PRIVATE DNAC_TX_BUILDER_ONLY=1)

# stagef_rpc_flood — TEST-ONLY localhost load tool for the Genesis
# Protocol harness (nodus/tests/integration/stagef). NOT installed, NOT a
# ctest: a measurement driver the operator/ORCHESTRATOR runs by hand
# through bench_rpc_flood.sh, never part of genesis_protocol_v2.sh. It
# links libnodus exactly as nodus-cli does — the shared CORE SPEND builder
# (nodus_v2_spend_*) and the compiled ruleset table live there — plus the
# DNAC build-only includes/defs so dnac/dnac.h (fee/size constants) and
# dnac/env_wire.h resolve the same way. It does NOT compile the DNAC tx
# wire sources: it builds no legacy DNAC transaction, only version-3 CORE
# envelopes (through libnodus).
add_executable(stagef_rpc_flood
    tests/integration/stagef/tools/rpc_flood.c)
target_link_libraries(stagef_rpc_flood nodus dsa nodus Threads::Threads)
target_compile_options(stagef_rpc_flood PRIVATE -Wall -Wextra -Wno-unused-parameter)
target_include_directories(stagef_rpc_flood PRIVATE
    ${MONOREPO_ROOT}/dnac/include
    ${MONOREPO_ROOT}/messenger/include)
target_compile_definitions(stagef_rpc_flood PRIVATE
    NODUS_CLI_HAS_DNAC=1
    DNAC_TX_BUILDER_ONLY=1)

# stagef_p2p_flood — TEST-ONLY localhost 4004 mempool-gossip flood client
# (BUGS.md Z-39, WP-P0). NOT installed, NOT a ctest: the 4001 bench above
# never reaches the victim's `mem_receive`; this tool is a 4004 PEER built on
# the same nodus_p2p_host the node embeds, plus the shared CORE SPEND
# builder. The file header documents its modes and the ways a run can prove
# nothing (identity not bonded, identity exempt, ...). It links libnodus
# like stagef_rpc_flood and test_p2p_host do.
add_executable(stagef_p2p_flood
    tests/integration/stagef/tools/p2p_flood.c)
target_link_libraries(stagef_p2p_flood nodus dsa kem nodus crypto Threads::Threads)
target_compile_options(stagef_p2p_flood PRIVATE -Wall -Wextra -Wno-unused-parameter)
target_include_directories(stagef_p2p_flood PRIVATE
    ${MONOREPO_ROOT}/dnac/include
    ${MONOREPO_ROOT}/messenger/include)
target_compile_definitions(stagef_p2p_flood PRIVATE
    NODUS_CLI_HAS_DNAC=1
    DNAC_TX_BUILDER_ONLY=1)

# stagef_bundle_check — TEST-ONLY offline run of the joiner's bundle check
# (nodus_witness_v2_bundle_apply) on given bundle bytes and pin (BUGS.md Z-07,
# HF-11 plan §3.4 pre-ship evidence). NOT installed, NOT a ctest; the file
# header documents input, output and what it proves.
add_executable(stagef_bundle_check
    tests/integration/stagef/tools/bundle_check.c)
target_link_libraries(stagef_bundle_check nodus dsa nodus)
target_compile_options(stagef_bundle_check PRIVATE -Wall -Wextra)
target_compile_definitions(stagef_bundle_check PRIVATE NODUS_WITNESS_INTERNAL_API)

# Yol 2 (decision 2026-09-25-web-wallet-nodus-send-transport.md, addendum
# 2026-09-29): the browser wallet reads the CORE ruleset identity and the
# SYSTEM metering policy from a header GENERATED from this node's compiled
# runtime table. `regen_ruleset_pins` rewrites the checked-in header (run
# it after any ruleset / policy change); test_ruleset_pins fails whenever
# the checked-in file differs from a fresh generation by one byte.
add_executable(gen_ruleset_pins tools/gen_ruleset_pins.c)
target_link_libraries(gen_ruleset_pins nodus dsa nodus)
target_compile_options(gen_ruleset_pins PRIVATE -Wall -Wextra)
add_custom_target(regen_ruleset_pins
    COMMAND gen_ruleset_pins ${CMAKE_CURRENT_SOURCE_DIR}/include/nodus/nodus_ruleset_pins.h
    DEPENDS gen_ruleset_pins
    COMMENT "Regenerating include/nodus/nodus_ruleset_pins.h from the runtime table"
    VERBATIM)

add_executable(test_ruleset_pins tests/test_ruleset_pins.c tools/gen_ruleset_pins.c)
target_link_libraries(test_ruleset_pins nodus dsa nodus)
target_compile_options(test_ruleset_pins PRIVATE -Wall -Wextra)
target_compile_definitions(test_ruleset_pins PRIVATE
    GEN_RULESET_PINS_NO_MAIN=1
    NODUS_RULESET_PINS_HEADER_PATH="${CMAKE_CURRENT_SOURCE_DIR}/include/nodus/nodus_ruleset_pins.h")
add_test(NAME test_ruleset_pins COMMAND test_ruleset_pins)

add_executable(nodus-circ tools/nodus-circ.c)
target_link_libraries(nodus-circ nodus dsa nodus)
target_compile_options(nodus-circ PRIVATE -Wall -Wextra -Wno-unused-parameter)

# O16A / D1+D2 — the genesis config parser is compiled INTO the server
# binary, because --derive-v2-genesis is a mode of this binary rather
# than a separate tool. That is deliberate: the derivation must run with
# the SAME compiled DNAC_EPOCH_LENGTH / DNAC_BLOCKS_PER_YEAR /
# DNAC_DECIMAL_UNIT as the node that will later run the chain, and a
# second executable is a second place those can differ.
#
# Split S3: the command line, the JSON config and the derivation one-shot
# live in tools/nodus_node_config.c, shared with nodus-witness — one
# config file, one option set (decision 2026-10-01-nodus-component-split
# item 18). Split S5b: the witness-side parts of that loader (the 4004 p2p
# section, the network file, the derivation one-shot) are
# tools/nodus_node_config_witness.c, linked by nodus-server and
# nodus-witness only, so nodus-storage links no witness object.
add_executable(nodus-server
    tools/nodus-server.c
    tools/nodus_node_config.c
    tools/nodus_node_config_witness.c
    tools/nodus_v2_gen_config.c)
target_link_libraries(nodus-server nodus dsa nodus)
target_compile_options(nodus-server PRIVATE -Wall -Wextra -Wno-unused-parameter)
target_include_directories(nodus-server PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/tools)
if(JSONC_FOUND)
    target_compile_definitions(nodus-server PRIVATE NODUS_HAS_JSONC)
    target_include_directories(nodus-server PRIVATE ${JSONC_INCLUDE_DIRS})
    target_link_libraries(nodus-server ${JSONC_LIBRARIES})
endif()

# Split S3 — the witness as its own process (decision
# 2026-10-01-nodus-component-split items 5, 10, 11, 19, 22). Same command
# line and config file as nodus-server; --derive-v2-genesis works here too,
# compiled with the same chain constants (the reason given above). It must
# not link the server: test_split_linked checks the symbol table.
add_executable(nodus-witness
    tools/nodus-witness.c
    tools/nodus_node_config.c
    tools/nodus_node_config_witness.c
    tools/nodus_v2_gen_config.c)
target_link_libraries(nodus-witness nodus dsa nodus)
target_compile_options(nodus-witness PRIVATE -Wall -Wextra -Wno-unused-parameter)
target_include_directories(nodus-witness PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/tools)
if(JSONC_FOUND)
    target_compile_definitions(nodus-witness PRIVATE NODUS_HAS_JSONC)
    target_include_directories(nodus-witness PRIVATE ${JSONC_INCLUDE_DIRS})
    target_link_libraries(nodus-witness ${JSONC_LIBRARIES})
endif()

# Split S5b — the DHT / storage half as its own process (decision
# 2026-10-01-nodus-component-split items 7, 10, 16, 19). Same command line
# and config file as nodus-server (tools/nodus_node_config.c, item 18 —
# WITHOUT nodus_node_config_witness.c and nodus_v2_gen_config.c: no 4004
# p2p section, no derivation one-shot). It must not link the server, auth,
# cluster, presence or witness: test_storage_linked checks the symbol table.
# The network file's reader (the DHT's first contacts) shares its source file
# with the witness's chain-pin check, which reaches into the witness: that file
# is compiled here once more, one section per function, and what the reader does
# not use is left out by the linker.
add_executable(nodus-storage
    tools/nodus-storage.c
    tools/nodus_node_config.c
    src/witness/nodus_witness_network_file.c)
target_link_libraries(nodus-storage nodus dsa nodus)
target_link_options(nodus-storage PRIVATE -Wl,--gc-sections)
target_compile_options(nodus-storage PRIVATE -Wall -Wextra
    -Wno-unused-parameter -ffunction-sections)
target_include_directories(nodus-storage PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/tools)
if(JSONC_FOUND)
    target_compile_definitions(nodus-storage PRIVATE NODUS_HAS_JSONC)
    target_include_directories(nodus-storage PRIVATE ${JSONC_INCLUDE_DIRS})
    target_link_libraries(nodus-storage ${JSONC_LIBRARIES})
endif()

# Split S6 — the core roles as their own process (decision
# 2026-10-01-nodus-component-split items 2, 3, 4, 6, 9, 10, 12): UDP 4000,
# TCP 4001 sessions, the 4002 listener, cluster, presence, circuits, the
# partial-wipe gate, identity creation. Same command line and config file
# as nodus-server WITHOUT the witness-side parts (like nodus-storage: no
# nodus_node_config_witness.c, no nodus_v2_gen_config.c). It calls
# nodus_server_init_ex with the IPC-only constructor table and refuses
# unless both storage_external and witness_external are set; it must link
# no in-process DHT or witness object: test_core_linked checks the symbol
# table.
add_executable(nodus-core
    tools/nodus-core.c
    tools/nodus_node_config.c)
target_link_libraries(nodus-core nodus dsa nodus)
target_compile_options(nodus-core PRIVATE -Wall -Wextra -Wno-unused-parameter)
target_include_directories(nodus-core PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/tools)
if(JSONC_FOUND)
    target_compile_definitions(nodus-core PRIVATE NODUS_HAS_JSONC)
    target_include_directories(nodus-core PRIVATE ${JSONC_INCLUDE_DIRS})
    target_link_libraries(nodus-core ${JSONC_LIBRARIES})
endif()

# Split S5b — LINK GATE for the storage binary (tests/storage_linked.cmake):
# `nm` on the linked nodus-storage must find no server / auth / cluster /
# presence / witness entry point and must find the DHT's own, the IPC
# runtime's and the shared 4002 dialer's.
add_test(NAME test_storage_linked
         COMMAND ${CMAKE_COMMAND}
                 -DNODUS_STORAGE=$<TARGET_FILE:nodus-storage>
                 -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/storage_linked.cmake)

# Split S3 — LINK GATE for the witness binary: `nm` on the linked
# nodus-witness must find no server/cluster/storage/presence entry point
# and must find the witness's own (tests/split_linked.cmake).
add_test(NAME test_split_linked
         COMMAND ${CMAKE_COMMAND}
                 -DNODUS_WITNESS=$<TARGET_FILE:nodus-witness>
                 -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/split_linked.cmake)

# Split S6 — LINK GATE for the core binary: `nm` on the linked nodus-core
# must find no in-process DHT / storage / witness entry point and must find
# core's own and the two IPC backends' (tests/core_linked.cmake).
add_test(NAME test_core_linked
         COMMAND ${CMAKE_COMMAND}
                 -DNODUS_CORE=$<TARGET_FILE:nodus-core>
                 -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/core_linked.cmake)

# Split S4 — LINK GATE for the DHT / storage half: a never-run probe that
# references only the core -> DHT entry points (kad/kad_host.h), so its
# linked symbol table is the closure of the DHT objects; `nm` must find no
# server / auth / presence / cluster entry point in it and must find the
# DHT's own (tests/dht_linked.cmake).
add_executable(dht_link_probe tests/dht_link_probe.c)
target_link_libraries(dht_link_probe nodus dsa nodus crypto)
add_test(NAME test_dht_linked
         COMMAND ${CMAKE_COMMAND}
                 -DDHT_PROBE=$<TARGET_FILE:dht_link_probe>
                 -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/dht_linked.cmake)

# Stake & delegation v1 — stake/committee/timing constants pin
register_witness_test(test_stake_constants)

# Task 12 — validator tree DB CRUD (witness stake v1 / Phase 4)
register_witness_test(test_validator_db)

# tokenomics-v3 P2 — test_epoch_state (the epoch_state CRUD),
# test_emission_boundaries (the halving curve KAT), test_epoch_snapshot and
# test_epoch_snapshot_failclose (the epoch-start snapshot blob) are DELETED
# with the source files they tested (nodus_witness_epoch.c,
# nodus_witness_emission.c — both deleted; no production caller survived
# the mint's removal). The reward distribution that replaced them is
# covered by test_v2_econ.

# Task 62 — dnac_committee_query RPC shape (Phase 14)
register_witness_test(test_committee_query_rpc)

# Task 63 — dnac_validator_list_query paged helper (Phase 14)
register_witness_test(test_validator_list_query_rpc)

# Task 29 — SPEND rejects locked UTXO inputs (Rule D)
register_witness_test(test_locked_utxo)

# Task 30 — MIN_TENURE (Rule R) committee eligibility boundary
register_witness_test(test_min_tenure_boundary)

# Task 31 (test_fee_routing) retired in v0.16 stage A.5 — block_fee_pool
# field is gone; Stage C.3's route_tx_fee test will replace coverage.

# Tasks 40-48 apply_* tests retired in v0.16 stage A.3 — the old
# reward-state-touching unit tests are superseded by the Stage E/F
# push-settlement test suite.

# D1-D4 (2026-07-31) — witness fail-close: every state_root subtree fault
# returns -1 instead of a substituted tagged-empty sentinel, and
# supply_get's three-valued contract keeps a DB error from masquerading as
# pre-genesis. Deterministic fault injection (DROP TABLE on a temp DB).
# See nodus/docs/plans/2026-07-31-witness-failclose-state-root-design.md
# Root-layout round (K3): retargeted from the deleted legacy
# compute_state_root to the SYSTEM / CORE roots the chain commits.
register_witness_test(test_witness_state_root_failclose)

# Task 51 — committee election (post-commit lookback + state_seed tiebreak)
register_witness_test(test_committee_election)

# Task 53 — per-epoch committee cache. HF-6 slice 5b: every member's
# `power` is equal on a cache hit and a miss, on the recompute arm
# (total / 10^8) and on the snapshot-served arm (nodus_witness_vset_powers);
# under NODUS_EVM_ENABLED, a row-less epoch at key generation 4 FAULTS
# (ORCHESTRATOR decision D5) while a snapshot-served epoch still answers.
register_witness_test(test_committee_cache)

# Tasks 55 + 57 integration/genesis-seed tests retired in v0.16 stage A.3
# (exercised the old reward-table seeding + auto-claim paths).

# P2P-PORT F5 — test_witness_protocol_version_gate (the tier-3 header's
# NODUS_T3_BFT_PROTOCOL_VER gate) is DELETED with the envelope; a peer on
# another P2P protocol version is refused at the secret connection's
# HELLO (test_p2p_secret, test_p2p_switch).

# ── O15O Faz 1 — a DB failure is never a height ──────────────────────
# Bug ref: nodus/BUGS.md O15N-L2. nodus_witness_block_height answered 0
# both for an empty chain and for a failed query, and that 0 reached the
# round anchor, committee resolution, leader election and the signed
# VIEW_OK preimage. Pins the checked accessor's two-valued contract on
# BOTH chain branches (legacy `blocks`, successor `v2_blocks`), that *out
# is untouched on a fault, that the fail-open wrapper still answers 0 and
# logs, and the O15L DG-1 split of a NULL w->db — genuine pre-genesis is
# success at 0 (the arm a fresh cluster needs to reach genesis at all),
# a held-but-unreadable chain is a fault. Needs no compile flag and no
# environment; the fault is a real DROP TABLE, not a mock.
register_witness_test(test_witness_block_height_checked)

# ── O15O Faz 7 — the delegation LIMIT truncates against a TOTAL ORDER ─
# delegation_list_by_hash (nodus_witness_delegation.c) caps its result
# with a LIMIT. The query carried NO `ORDER BY`, so when the filtered set
# exceeded the bound the rows that SURVIVED were whichever ones SQLite's
# scan reached first — index-scan order, i.e. the order the rows were
# WRITTEN; two witnesses holding the same rows in a different physical
# layout kept different subsets. The fix orders by the pubkey column the
# WHERE clause does NOT pin, which is a stable TOTAL order because
# (delegator_pubkey, validator_pubkey) is unique.
# tokenomics-v3 P2: the by-validator read the O15J epoch snapshot made
# (nodus_delegation_list_by_validator, nodus_witness_epoch.c) is DELETED
# with the snapshot, and its section with it. The remaining caller is
# nodus_delegation_list_by_delegator, whose live consumer is the witness
# delegations query (nodus_witness_handlers.c) — it passes the request's
# own max_results, so the truncation is reachable there. This file
# inserts rows DIRECTLY through the CRUD writer to reach the LIMIT; a leg
# that did not reach it would pass with or without the fix, so every leg
# asserts BOTH that more rows exist than the bound and that the read
# came back AT it. One section (filter on the delegator), run twice with
# the SAME rows in DIFFERENT insertion orders; each leg is checked
# against an independently sorted expectation, and each asserts its
# result is NOT the first rows it inserted — that last one is what
# proves the ORDER BY changed the answer.
# Needs no compile flag and no environment; nothing here reads
# DNAC_EPOCH_LENGTH, so it holds at production and harness parameters
# alike. Leaves nothing behind — every fixture is an `:memory:` database.
register_witness_test(test_delegation_list_order)

# ── Faz 1C — CRITICAL (audit C-1..C-5) ────────────────────────────────
# P2P-PORT F5 — test_heartbeat_signed_checksum (the IDENT heartbeat
# signature field) is DELETED with IDENT.

register_witness_test(test_replay_block_historical_committee)
register_witness_test(test_wire_protocol_version_reject)

# (The T1 core tests test_tm_core / test_tm_proposer / test_tm_sim and the
# T3 wave-1 test_tm_wal were deleted in R2 with the modules they tested —
# atlas-dec-a309a65984f1709149b40db9cb5b38a7. Their subjects live on as the
# cometbft port's test_cmt_* binaries registered above.)

# Task 81 — supply invariance property test (Phase 17).
# Pure-C simulated state machine — does NOT need the witness internal
# API, only DNAC public enum + constants. Linked without NODUS_WITNESS_INTERNAL_API.
add_executable(test_supply_invariant tests/test_supply_invariant.c)
target_link_libraries(test_supply_invariant nodus dsa nodus)
add_test(NAME test_supply_invariant COMMAND test_supply_invariant)

# HF-9 T-8 (plan §9.1): the supply running totals kept by the S20
# triggers, their re-seed on open and the CORE invariant reading them
# (fail closed). A real derived chain (v2_genesis_fixture.h); no
# environment, no compile flag.
register_witness_test(test_supply_totals)

# BUGS.md Z-36: the owner read indexes of utxo_set (idx_utxo_owner_tok,
# idx_utxo_owner_amt) — schema at open, captured production plans with no
# sort, answers equal to NOT INDEXED oracles, the LIMITed listing flat in
# the coin count. A real derived chain; no environment, no compile flag.
register_witness_test(test_utxo_owner_index)

# State sync SS-1 (plan docs/plans/approved/2026-12-10-statesync.md §6):
# T-CAT — the frozen table / column catalog against a freshly derived S22
# chain, the plan's class table and the stored data; the domain_readiness
# source scan reads the sources under NODUS_SRC_DIR. T-RES — the residual
# columns mutated on a copy, 28 E blocks on copy and original across
# boundaries, payday, a delayed segment publication and a settlement at
# generation 8; exit 77 (ctest SKIPPED) when columns remain unexercised.
# Both need the chain fixture, which is EVM-only. No environment; T-RES
# is long (about 20 000 blocks per chain at E = 720, minutes).
if(NODUS_EVM_ENABLED)
    register_witness_test(test_ss_catalog)
    target_compile_definitions(test_ss_catalog PRIVATE
        NODUS_SRC_DIR="${CMAKE_CURRENT_SOURCE_DIR}/src")
    register_witness_test(test_ss_residual)
    set_tests_properties(test_ss_residual PROPERTIES SKIP_RETURN_CODE 77)
    # State sync SS-1 / SS-4 codec (plan §6 T-Z1, T-ATT, T-NEG decoder half):
    # two twin chains to the boundary S = 4E on the T-RES fixture (included
    # from test_ss_residual.c as a library), the K24 attendance capture, the
    # byte-identical stream, the decoder round trip and its reason codes.
    register_witness_test(test_ss_stream)
    # State sync SS-4 T-RT / T-Z1 (restored vs replaying) / T-NEG restore
    # half: restore at S = 22 E, then the same blocks to 28 E on both chains.
    # Long (about 28 E blocks on the original; minutes at E = 720).
    register_witness_test(test_ss_roundtrip)
    # State sync SS-4 durable unit, backfill rows and their prune, adoption,
    # snapshot-origin preflight (plan §5.4 items 4-7, T-CR crash half).
    register_witness_test(test_ss_unit)
    # State sync SS-5 T-CR: the process is killed at named points of the
    # restore, backfill, unit and adoption path (nodus_witness_ss_fault.h,
    # compiled only with QGP_FAULT_INJECT). The target exists only with
    # -DQGP_FAULT_INJECT=ON (a Debug build: cmake -B build-fi
    # -DQGP_FAULT_INJECT=ON); same fixture and cost as test_ss_unit.
    if(QGP_FAULT_INJECT)
        register_witness_test(test_ss_crash)
    endif()
    # State sync SS-1 producer worker: schedule rule, off by default, the
    # block-saved entry pinning state S for the worker, keep-N, the evidence
    # host's refusal of a stream with a hole (plan §5.1 items 3, 4, 6, 7).
    register_witness_test(test_ss_worker)
    # State sync fix package F4 / F9: the AD-9 segment linkage of the restore
    # (in-memory database); the store-dependent half of T-BF (evidence below S
    # validates after a restore; the evidence body cache across a restart).
    register_witness_test(test_ss_restore_link)
    add_executable(test_ss_bfstore tests/test_ss_bfstore.c)
    target_link_libraries(test_ss_bfstore nodus dsa kem nodus crypto pthread)
    target_compile_definitions(test_ss_bfstore PRIVATE NODUS_WITNESS_INTERNAL_API)
    add_test(NAME test_ss_bfstore COMMAND test_ss_bfstore)
    # State sync SS-4 ABCI application: offer / apply chunk / info over the
    # decoder and the restore verifier, DV-16 peer rejection, the failed-work
    # bound, the serving rows. Part 2 builds the T-RES chain to S = 22 E
    # (minutes at E = 720).
    register_witness_test(test_ss_app)
    # State sync SS-4 EVM rebuild: flat rows -> tries / code refs, roots
    # compared with the independent full-rebuild oracle, one negative per
    # table (plan §3.2, §5.4 item 3 d / f).
    register_witness_test(test_ss_evm)
    # State sync SS-4 joiner driver with mock p2p / provider rows: DV-16
    # through the joiner, the failed-work bound (plan §5.4, §2.3 DV-16).
    register_witness_test(test_ss_joiner)
    target_include_directories(test_ss_evm PRIVATE ${SHARED_DIR}/evm)
    # State sync SS-0 measurement tool (plan §5.0 items 1-8): run by hand on a
    # disposable copy of a witness database, never by ctest (no add_test).
    add_executable(ss0_measure tools/ss0_measure.c)
    target_link_libraries(ss0_measure nodus dsa nodus)
    target_compile_definitions(ss0_measure PRIVATE NODUS_WITNESS_INTERNAL_API)
endif()

# HF-9 T-5, WP2 part (plan §5, §12): the eight keyed Patricia tries — S20
# triggers, node store, flush, build from rows, capture checks, the
# factored vset leaf. The trie is EVM-only (nodus_witness_v2_trie.c), so
# the target is built only with NODUS_EVM_ENABLED. No environment, no
# compile flag; the generation >= 6 rows are deferred to WP3 (test header).
if(NODUS_EVM_ENABLED)
    register_witness_test(test_hf9_trie_legs)
    # HF-10 WP1 (plan docs/plans/approved/2026-12-04-hf10.md §4.3, §7.2,
    # §7.4, §15 T-5 / T-16 module part): schema S21, the five generation-7
    # trie legs (L9-L13), the second capture gate, v2_trie_dirty2, the
    # generation-aware flush, the edge's trie part, the validator running
    # totals, "NDS.SYS.v8". The trie is EVM-only; no environment, no
    # compile flag; the engine-level rows (A-1 .. A through the real phases)
    # are HF-10 WP7's (test header).
    register_witness_test(test_hf10_trie_legs)
    # HF-10 WP4 (plan §8.2, T-7 node side): Z-22 - the chain id in the
    # CORE wire output identity and in the settlement tx_hash (preimage
    # KATs, the CORE exec hook under a generation-6 and a generation-7
    # runtime, the scan describer's _ex entry) and the classes of
    # nodus_witness_v2_runtime_for. No environment, no compile flag beyond
    # NODUS_EVM_ENABLED (the generation-6 runtimes).
    register_witness_test(test_hf10_z22)
    # HF-11 (plan docs/plans/approved/2026-12-09-hf11.md §2.6, bullets 1-4):
    # the on-chain governance vote — tally decision, class table, admission
    # rules (A3 bounds, A4 epoch arithmetic, single use), the transition
    # gate (A5), param 27, the generation-8 runtime table, the GOV_PROPOSE /
    # GOV_VOTE hooks, the CHAIN_CONFIG exec under generations 7 and 8 and a
    # real database (S22, the third gate, legs L14 / L15, the tally access
    # functions, the lagging-binary row read). No environment. Compile
    # flag: DNAC_EPOCH_LENGTH (15 short-epoch / 720 production — the
    # orchestrator builds both); the second target below adds the TEST-ONLY
    # DNAC_TEST_KNOWS_ID_29 (a binary whose id space ends at 29: id 28 is
    # the storage-offline setting STORAGE_FAIL_LIMIT, known to the ordinary
    # build, so the "next fork's id" the lagging binary lacks is 29) with
    # the chain-config TU compiled into the test (the NODUS_V2_TEST_SUPPLY
    # arrangement: the archive member is never extracted, one definition),
    # and the "id29:" verdict lines of the two binaries must be identical.
    register_witness_test(test_gov_vote)
    add_executable(test_gov_vote_id29 tests/test_gov_vote.c
                   src/witness/nodus_witness_chain_config.c)
    target_link_libraries(test_gov_vote_id29 nodus dsa nodus)
    target_compile_definitions(test_gov_vote_id29 PRIVATE
                               NODUS_WITNESS_INTERNAL_API
                               DNAC_TEST_KNOWS_ID_29=1)
    add_test(NAME test_gov_vote_id29 COMMAND test_gov_vote_id29)
    # HF-11 part 2 (plan §2.5 steps 9, 10; §2.6): the read RPCs
    # dnac_gov_proposals and dnac_upgrade_gauge through the real dispatcher
    # against a real S22 database (sets, order, filters, cap, no write), the
    # client decoders over the node's bytes and crafted refusals, and the
    # call bytes nodus-cli builds fed to the chain's own GOV_PROPOSE /
    # GOV_VOTE hooks (the hook half needs the generation-8 runtime table, so
    # the whole target sits in the EVM-only block). No environment; compile
    # flag DNAC_EPOCH_LENGTH (15 / 720 — read from the build).
    register_witness_test(test_gov_rpc)
    # HF-11 engine phases and the responder gate the unit tests above do not
    # drive (verifier gap list, orchestrator decision 2026-12-09): the
    # generation-8 edge and its FAULTs, the tally phase on a real S22 chain
    # (only in a -DDNAC_GOV_WINDOW_BLOCKS=45 short-epoch build; SKIPPED
    # otherwise, printed), the 0x71 responder's transition gate, the
    # lagging-binary stop and the S21 -> S22 migration's row preservation.
    # The second target is the TEST-ONLY id-29 arrangement of
    # test_gov_vote_id29 (chain-config compiled in, DNAC_TEST_KNOWS_ID_29):
    # the lagging-binary stop must NOT fire for a known id. No environment.
    register_witness_test(test_gov_phases)
    add_executable(test_gov_phases_id29 tests/test_gov_phases.c
                   src/witness/nodus_witness_chain_config.c)
    target_link_libraries(test_gov_phases_id29 nodus dsa nodus)
    target_compile_definitions(test_gov_phases_id29 PRIVATE
                               NODUS_WITNESS_INTERNAL_API
                               DNAC_TEST_KNOWS_ID_29=1)
    add_test(NAME test_gov_phases_id29 COMMAND test_gov_phases_id29)
    # HF-11 harness binary (plan §2.6, test_cmt_hf11.sh): a nodus-server
    # whose id space ends at 29 (DNAC_TEST_KNOWS_ID_29, the test_gov_vote_id29
    # arrangement) — a fleet node that KNOWS the next fork's test id 29; the
    # ordinary nodus-server is the node that does not. TEST-ONLY: the flag is
    # defined on this target alone, chain-config.c is compiled into it (the
    # archive member of libnodus is then never pulled), nothing else differs,
    # so D8, the ruleset hashes and the generation-8 table are the ordinary
    # build's (test_cmt_hf11.sh checks each node's ruleset-info tuple against
    # the CLI's compiled generations and the generation-8 edge line's D8; it
    # reads no startup line for this binary). Never deployed.
    add_executable(nodus-server-id29
        tools/nodus-server.c
        tools/nodus_node_config.c
        tools/nodus_node_config_witness.c
        tools/nodus_v2_gen_config.c
        src/witness/nodus_witness_chain_config.c)
    target_link_libraries(nodus-server-id29 nodus dsa nodus)
    target_compile_options(nodus-server-id29 PRIVATE -Wall -Wextra
                           -Wno-unused-parameter)
    target_include_directories(nodus-server-id29 PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/tools)
    target_compile_definitions(nodus-server-id29 PRIVATE
                               NODUS_WITNESS_INTERNAL_API
                               DNAC_TEST_KNOWS_ID_29=1)
    if(JSONC_FOUND)
        target_compile_definitions(nodus-server-id29 PRIVATE NODUS_HAS_JSONC)
        target_include_directories(nodus-server-id29 PRIVATE ${JSONC_INCLUDE_DIRS})
        target_link_libraries(nodus-server-id29 ${JSONC_LIBRARIES})
    endif()
    # HF-10 WP4 (plan §8.1, T-6): Z-32 - the multisig descriptor bound into
    # what a kind-3 signer signs ("NDS.MSIGAUTH.v1"): the digest KATs, the
    # generation-6 control (the R11 descriptor swap is accepted), and the
    # generation-7 hook refusing the swap, a dropped / extra / reordered
    # descriptor and old-digest signatures, per operation. No environment.
    register_witness_test(test_hf10_z32)
    # HF-10 WP4 (plan §8.3, T-8 / T-16 node side): Z-04 - the shared fee
    # predicate P_fee, the charge's canonical effect list, and the
    # authorization-binding no-charge class of every exec refusal that
    # reads a verdict (U-16), hook level over fabricated verdicts and
    # reads. The engine-level rows need a chain judging under generation
    # 7 (the HF-10 edge, WP7); the test header lists them. No environment.
    register_witness_test(test_hf10_z04)
    # HF-10 WP8 (plan §12, row T-17): the wallet's first-native-input
    # selection in every shared builder (spend planner + builder, name,
    # stake, EVM, vault) at generation 7 against generation 6 as the control,
    # judged by the node's own nodus_rt_core_fee_coin where the node's parser
    # can take the envelope. No environment, no compile flag beyond
    # NODUS_EVM_ENABLED (the EVM runtime's ruleset hash).
    register_witness_test(test_hf10_client_fee_coin)
    # HF-10 WP8 (plan §8.1 / §8.2, rows T-6 / T-7 client part): the client's
    # Z-22 output id and Z-32 kind-3 digest against the node's functions,
    # the builders' ids against the node's describer, a vault SPEND's
    # exported digest accepted by the node's generation-7 auth hook.
    register_witness_test(test_hf10_client_ids)
    # HF-10 WP3, plan row T-3 (docs/plans/approved/2026-12-04-hf10.md §5.3,
    # §5.5, §6): the penalty — phase 6d' records, boundary step 1d cut, the
    # formula KATs, the window, the UNSTAKED bond-coin cut at both extremes,
    # and the generation <= 6 gate on a real chain. Written in terms of the
    # compiled DNAC_EPOCH_LENGTH (default 720); the short-epoch run is the
    # whole-build flag -DDNAC_EPOCH_LENGTH=15 (no per-target define).
    register_witness_test(test_v2_slash)
    # HF-10 WP3, plan row T-3 (the rows test_v2_slash cannot reach): step 1d
    # inside the REAL epoch boundary of a generation-6 ladder chain with the
    # generation handed in (generation 7 has no registry entry before WP4 /
    # WP7): the cut, the snapshot built for the next epoch, the supply
    # equation, all members slashed -> the boundary fails, and the same
    # record under the production entry (generation 6) untouched. Epoch
    # length: the compiled DNAC_EPOCH_LENGTH (720, or the whole-build
    # -DDNAC_EPOCH_LENGTH=15).
    register_witness_test(test_v2_slash_chain)
    # HF-10 WP7, plan rows T-9 / T-5 (docs/plans/approved/2026-12-04-
    # hf10.md §4.1-§4.3, §15, §16): generation 7 compiled (SYSTEM v13 /
    # CORE v12), the vote literal D7, the param-26 scalar / grace /
    # stateful rules, the edge at the end of block A-1 on a seeded S21
    # ladder chain (registry 6 -> 7, legs 9-13 built, the second gate, the
    # L1-L8 keys of A-1 kept and flushed, SYS v8), its FAULT branches, and
    # phase 6d' on generation 7 (and not in the edge block). The chain
    # sections need E > A7 + 3 (production; SKIPped at E = 15, printed).
    # No environment, no compile flag beyond NODUS_EVM_ENABLED.
    register_witness_test(test_hf10_activation)
    # HF-10 WP9, plan row T-5 (§4.2 step 4): the edge MEASURED at 524 288
    # delegation rows plus a 50 000-row UNSTAKED validator history, through
    # the engine's production lane; prints the times (none asserted) and
    # asserts correctness (legs 9 and 10 stored == incremental == full).
    # Slow and ~3 GB of /tmp: labelled `bench` like test_v2_deleg_cap_bench
    # (`ctest -LE bench` skips it; `ctest -L bench -R hf10_edge_cost` runs
    # it). SKIPs (prints, exits 77 = CTest "Skipped") at E <= A7 + 3 (the
    # short-epoch build): a skip is missing coverage, never a pass.
    register_witness_test(test_hf10_edge_cost)
    set_tests_properties(test_hf10_edge_cost PROPERTIES
                         LABELS "bench" TIMEOUT 7200 SKIP_RETURN_CODE 77)
    # HF-10 WP7, plan row T-4 (C side): D7 with D6 as control, the
    # generation-7 hashes and the one-source constants, as typed literals.
    # The independent oracle of the literals is written by another author
    # after WP7 (shared/dnac/tests/hf10_vote_oracle.py). No environment.
    register_witness_test(test_hf10_kat)
endif()

# HF-9 WP5, plan row T-10 (docs/plans/approved/2026-11-04-hf9.md §11, §12):
# the shadow run - the leg roots of the row comparison against the roots of
# the trigger capture, isolation, the stop at activation, catch-up, restart,
# the injected faults (compiled only with -DQGP_FAULT_INJECT=ON, absent
# otherwise = missing coverage). EVM-only like the trie module it exercises.
if(NODUS_EVM_ENABLED)
    register_witness_test(test_hf9_shadow)
endif()

# HF-9 WP6, plan row T-11 (docs/plans/approved/2026-11-04-hf9.md §10, §12,
# §17): the `dnac_state_proof` service - request decoding, the batch and
# composition proofs verified from the outside on a populated generation-6
# chain, the reader threads and the node-wide admission, and the per-leg
# worst-case cost measurement (the "COST " lines it prints are input for the
# operator's limits; the grown fixture takes minutes). EVM-only (the trie
# module and the service). No environment, no compile flag.
if(NODUS_EVM_ENABLED)
    register_witness_test(test_hf9_proof_service)
endif()

# HF-11 P4 (Z-34, docs/plans/approved/2026-12-09-hf11.md §5): the client read
# service - per moved method the reply bytes from a reader thread equal the
# inline handler's on a fixed database, one committed snapshot per answer, a
# full table answers RATE_LIMITED, a disconnect while a job is queued or
# running, shutdown with jobs in flight. Not EVM-only. No environment, no
# compile flag; run under TSan and ASan/UBSan by the orchestrator.
register_witness_test(test_read_service)

# HF-9 T-4, C side for WP2 (plan §12): this build's leaf functions, row
# readers, build path and trie against the independent oracle's groups
# "leg_vectors" and "leg_row_sets" of tests/vectors/hf9_kat.json (json-c at
# run time, the file's sha256 checked; the other groups belong to WP3 /
# WP4 / WP6 and are named in the test header). EVM-only (the trie module)
# and only with json-c: without either the target does not exist, which is
# missing coverage, not a pass.
if(NODUS_EVM_ENABLED AND JSONC_FOUND)
    register_witness_test(test_hf9_kat)
    target_compile_definitions(test_hf9_kat PRIVATE
        HF9_KAT_PATH="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/hf9_kat.json")

    # Wallet node-list plan 12.1 (package L1): the checks of one received
    # state proof (src/client/nodus_state_check.c). Legs 1 and 4 run on the
    # independent oracle's "composition_chains" of the same file (json-c at
    # run time, sha256 checked); leg 5 on a generation-8 state built in
    # memory plus the oracle's registry record and the testnet's committed
    # settings root. No environment, no port, no compile flag; the header of
    # the test says what it proves and how it can pass falsely.
    register_witness_test(test_state_check)
    target_compile_definitions(test_state_check PRIVATE
        HF9_KAT_PATH="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/hf9_kat.json")
    target_compile_options(test_state_check PRIVATE -Wall -Wextra)
    # group I: every allocation fails once
    target_link_options(test_state_check PRIVATE
        -Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=realloc)
endif()

# Wallet node-list plan 12.1 (package L1): the three pure decisions of the
# light client's trust root (src/client/nodus_light_root.c): the table of
# the root's four steps, the agreement of the answers, the key-in-the-set
# and pin decision. Pure: no environment, no port, no file, no thread. The
# program's own wiring of them is test_nodus_light, which runs unchanged.
add_executable(test_light_root tests/test_light_root.c)
target_link_libraries(test_light_root nodus dsa nodus crypto OpenSSL::Crypto)
target_compile_options(test_light_root PRIVATE -Wall -Wextra)
add_test(NAME test_light_root COMMAND test_light_root)

# Performance benchmark harness (Phase 1 — micro-benchmarks).
# See nodus/docs/plans/2026-04-24-perf-harness-design.md.
# Run with: ctest -L bench
add_subdirectory(tests/bench)

# ── Fuzz targets (libFuzzer, opt-in, default OFF) ────────────────────
# Web Connect package NC-5: the tier-2 reply decode and the CBOR decoder a
# browser client runs on bytes a node sends; fuzz_kad: the DHT's messages and
# signed records, from a node and from a client.
# Needs clang and its OWN build directory — the whole `nodus` library is
# compiled with -fsanitize=fuzzer-no-link,address so libFuzzer sees
# coverage inside the decoders, not only in the harness:
#   mkdir build-fuzz && cd build-fuzz
#   CC=clang CXX=clang++ cmake -DNODUS_FUZZ=ON .. && make fuzz_t2_decode fuzz_cbor fuzz_kad fuzz_seed_gen
# Nothing here is registered with ctest. Usage, seeds, the wasm32 build and
# what these targets cannot find: tests/fuzz/README.md.
option(NODUS_FUZZ "Build libFuzzer fuzz targets (requires clang)" OFF)
if(NODUS_FUZZ)
    if(NOT CMAKE_C_COMPILER_ID STREQUAL "Clang")
        message(FATAL_ERROR "NODUS_FUZZ requires clang: CC=clang CXX=clang++ cmake -DNODUS_FUZZ=ON ..")
    endif()
    set(NODUS_FUZZ_FLAGS -fsanitize=fuzzer-no-link,address -fno-omit-frame-pointer -g -O1)
    target_compile_options(nodus PRIVATE ${NODUS_FUZZ_FLAGS})

    foreach(_fuzz_target fuzz_t2_decode fuzz_cbor fuzz_kad)
        add_executable(${_fuzz_target} tests/fuzz/${_fuzz_target}.c)
        target_compile_options(${_fuzz_target} PRIVATE
            -fsanitize=fuzzer,address -fno-omit-frame-pointer -g -O1 -Wall -Wextra)
        target_link_options(${_fuzz_target} PRIVATE -fsanitize=fuzzer,address)
        target_link_libraries(${_fuzz_target} nodus dsa nodus)
    endforeach()

    # Seed generator: an ordinary program (ASan only, no libFuzzer main)
    add_executable(fuzz_seed_gen tests/fuzz/fuzz_seed_gen.c)
    target_compile_options(fuzz_seed_gen PRIVATE
        -fsanitize=address -fno-omit-frame-pointer -g -O1 -Wall -Wextra)
    target_link_options(fuzz_seed_gen PRIVATE -fsanitize=address)
    target_link_libraries(fuzz_seed_gen nodus dsa nodus)

    message(STATUS "NODUS_FUZZ=ON: fuzz_t2_decode fuzz_cbor fuzz_kad fuzz_seed_gen")
endif()
