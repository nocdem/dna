# EVM code CLI tests

`test_evm_code_cli` covers `nodus-cli evm code` and the production CLI helper
in `tools/evm/evm_code_query.{c,h}`. Read this file and the test's header before
running it.

## Requirements and commands

A default standalone Linux Nodus build enables the EVM and is sufficient.
The target uses the existing native prerequisites, the linker `--wrap=free`
facility, and POSIX `fork`/`execv` and anonymous temporary streams. No fault
injection or reduced consensus constants are needed. No environment variables,
keys, node process, deployed contracts, network fixture or shell are required.
CMake embeds the built CLI's absolute path and makes the test depend on it.

From the repository root:

```bash
cmake -S nodus -B nodus/build
cmake --build nodus/build --target test_evm_code_cli -j
ctest --test-dir nodus/build -R '^test_evm_code_cli$' --output-on-failure
```

The test is registered only when `NODUS_EVM_ENABLED` is on (the standalone,
non-Windows build). A build where the test is absent provides no coverage.
CTest applies a 30-second timeout to catch broken executable dispatch. This
is a test hang guard, not a product retry or a chain progress rule. No other
suite needs to run first; there are no persistent fixture dependencies.

## What it proves

The production parser and query/report helper are compiled against deterministic
stubs of the existing client reads. The stubs assert that the same client and
full 32-byte address are used; successful reads call chain identity, code,
block metadata at the code height with index zero and the existing minimum
page budget, then chain identity again. There is no retry. Cases cover:

- Exact JSON and text output, the schema, lowercase `0x` hex, full bytecode,
  code size, 64-byte block ID/root, and explicit connected-node trust.
- Heights above JavaScript's exact-number range and `UINT64_MAX` timestamps
  and heights remain decimal strings in JSON.
- Empty code with either a NULL or an allocated zero-length buffer succeeds;
  a failed code query never becomes an empty successful result.
- The runtime size boundary succeeds. A NULL pointer with nonzero length,
  an oversized length, and `SIZE_MAX` fail before formatting or metadata reads.
- Missing/zero/wrong initial chain identity, missing/zero/changed final chain,
  both chain query failures, code/block query failures, zero height, expected
  height mismatch, block height mismatch and block tip below the code height.
- Reply allocations are freed on success and every covered error, including
  partial error replies and unused block item pages. A link-time `free`
  wrapper observes those reply pointers without product-only test hooks.
- Full 32-byte address parsing, optional hex prefixes, chain hex independent
  of address checksum case, missing/extra arguments, duplicate flags, malformed
  positive uint64 heights, and irrelevant signing/write options are refused.
- The real CLI rejects six malformed argument cases with the expected parser
  diagnostic on stderr, exit 1 and empty stdout. They must fail before opening
  a client session. The loopback endpoint is merely a syntactic `-s` value;
  these cases require no listener and must not contact it.

## Leaves behind

Nothing persistent. Stub code buffers, block item pages and reports are freed.
Executable checks close their anonymous `tmpfile()` streams and reap each
child. No wallet keys or named fixture directories are created. The CLI's
existing ephemeral transport identity is generated in memory before argument
dispatch and cleared by its normal lifecycle. The tests do not mutate a chain.

## Evidence limits and false passes

These stubs exercise the production validation and serializer, not the actual
SDK wire decoders or a running node. Passing does not establish transport
identity/pinning, node honesty, independent finality, a cross-call atomic
snapshot, code-to-root cryptographic binding, HTLC correctness, or wallet
integration. The CLI success path still needs separate real-node evidence.
No test asserts that `globalRoot` is the header's AppHash; the command and docs
explicitly identify it as the post-block global state root.

The executable cases check the specific parser diagnostic, not just any
nonzero exit, so a missing binary, failed identity generation or refused
connection cannot substitute for the intended refusal. They do not prove
successful session handling. A stale manually supplied `NODUS_CLI_PATH` tests
stale code; CMake's target dependency prevents that in the documented build.
The allocation wrapper proves frees of tracked stub replies, not absence of
every possible leak in libraries or the child process; a separate sanitizer
run can add evidence. Query failures return no report at all; an OS output
failure after validation can still leave a partially written stream, as with
other CLI output, and is reported as a nonzero exit.
