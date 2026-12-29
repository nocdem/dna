# Extension packaging

The approved plan is `/opt/dna/docs/plans/approved/2026-10-28-nodus-extension.md`,
section 9. The extension uses the installed Vite 7.3.7 and the wallet config's
version definition and third-party license helpers. No package script or
runtime dependency is added. Windows builds use the pinned `sharp` development
dependency to render the same SVG icons; Linux retains `rsvg-convert`, and an
explicit `RSVG_CONVERT` takes precedence on either platform. Packaging requires existing Python 3 and its standard-library
`zipfile`; system `zip` and `unzip` are unnecessary.

The orchestrator first builds and verifies the WASM inputs using the wallet's
existing scripts and parity gates. The table lists the original Nodus/legacy
inputs; the additional required PQ inputs are listed below:

| Input | Existing builder |
| --- | --- |
| `src/nodus/send.js` and `src/nodus/send.wasm` | `scripts/build-nodus-send-wasm.sh` |
| `src/nodus/light-module.js` and `src/nodus/light.wasm` (the light client that checks the chain; loaded only after the wallet is connected, and in the extension only from the package) | `scripts/build-nodus-light-wasm.sh` |
| `src/nodus/mldsa87.wasm` | `scripts/build-nodus-wasm.sh` |
| `src/cpunk/legacy-dilithium.wasm` | `scripts/build-cpunk-wasm.sh` |

Then, from `web-wallet/`:

```sh
bash scripts/build-extension.sh
CHROMIUM_PATH=/usr/bin/chromium node --test extension/test/package-smoke.test.js
node --test extension/test/manifest.test.js
```

On Windows, use an LF checkout (`git config core.autocrlf false` before checkout),
run `node scripts/build-extension-isolated.mjs`, then use Python's
`scripts/extension-archive.py create` command below. Set `CHROMIUM_PATH` to the
test Chromium executable. Keep test browser profiles separate from user profiles.

The build writes `dist-extension/unpacked/` and one
`dist-extension/nodus-connect-<manifest version>.zip`. It prints **every archived
file and its uncompressed byte size**, sorted by path. The smoke test also prints
every extracted file's size. `scripts/extension-archive.py` creates sorted ZIP
entries with fixed timestamps and regular-file permissions, validates the CRCs,
and exposes `create <directory> <zip>`, `list <zip>` (JSON path/size inventory),
and `extract <zip> <new-directory>`. It rejects symlinks, special files, unsafe
or duplicate paths, conflicting file/directory paths, encrypted entries and
packages exceeding 10,000 files or 1 GiB uncompressed. Extraction requires a new
directory and validates all paths before writing. The smoke file includes an
independent synthetic archive safety/determinism test. Neither an actual archive inventory nor a successful
Chromium load is established until these commands run; syntax checking alone
does not verify packaging. The packaging script does not rebuild WASM.

The source manifest retains its SVG source paths. The emitted manifest rewrites
both icon maps to PNGs rendered from that exact source by `/usr/bin/rsvg-convert`
at every declared size: 16, 19, 32, 38, 48, 64, 128 and 512 pixels. The current
[Chrome icon documentation](https://developer.chrome.com/docs/extensions/reference/manifest/icons)
allows supported raster formats and excludes SVG. No pinned copy was found in
`/home/nocdem/refs` by filename and Chrome URL/SVG-icon text searches; the config
labels the conclusion relative to that pinned set as inference.

The manifest's `content_scripts[].js`, `run_at: document_start`, `all_frames`
and `world: MAIN` entries are retained. Chrome's
[content-script manifest schema](https://developer.chrome.com/docs/extensions/reference/manifest/content-scripts) (web page, not pinned; inference)
provides file, timing and execution-world fields without a module type. Each
entry therefore gets a separate IIFE with dynamic imports inlined and no shared
imports. The worker also remains classic: its source lazy import is inlined,
because Chrome's [worker documentation](https://developer.chrome.com/docs/extensions/develop/concepts/service-workers/basics#import-scripts) (web page, not pinned; pinned support: refs/metamask-extension-v13.54.0/development/webpack/README.md:237)
excludes dynamic `import()`. `process.env.IN_TEST` is replaced with constant
`false` in all builds. The stream dependencies use the installed browser
implementations of buffer, events and process; the stream 3 process import is
module-local, following the pinned MetaMask config's `ProvidePlugin` at
`development/webpack/webpack.config.ts:220-225`.

The `wasm` map in `vite.extension.config.js` lists twelve distinct binary
inputs, emitted unchanged under `wasm/` (one copy per source). Besides the
three Nodus/legacy inputs above, it requires:

- `src/pq/receive-keygen.wasm`
- `src/pq/mldsa65-sign.wasm`
- `src/pq/tidecoin-sign.wasm`
- `src/pq/qtc-mldsa44-sign.wasm`
- `src/pq/ckb-slh-sign.wasm`
- `src/pq/mldsa44-sign.wasm`
- `src/pq/algorand-sign.wasm`
- `src/pq/mldsa87-sign.wasm`
- `src/pq/ixios/mldsa87-verify.wasm`

Their loaders receive `chrome.runtime.getURL()` paths during bundling. Vite copies
`public/` (the existing logo, two Inter font files and font license) and emits
the coin images and shared page code/styles reached by the three HTML entries.
The extension source tree, tests and `site-sdk/` are not copied. The license
collector includes modules with `renderedLength > 0` across all four builds,
using the same native notices and appendix texts as the wallet build.

The smoke test skips only when the versioned zip is absent, with a message
naming the build command. A present but invalid zip, unavailable Chromium,
startup failure or missing UI/provider fails. Chromium launches with its sandbox
explicitly enabled (`chromiumSandbox: true`). It checks PNG signatures and
dimensions, classic-script syntax, copied bytes, worker execution, fresh-profile
create/import UI, and EIP-6963 name `Nodus Wallet` / reverse domain
`io.nodusnetwork.wallet`. A local `eth_chainId` read checks the content bridge.
The local server also acts as a rejecting proxy and Playwright aborts external
requests. No wallet is unlocked and no chain is called. Temporary extraction,
profile and server are cleaned up in `finally`.

Coverage limit: the smoke test checks loading and local discovery, not WASM
instantiation, signing, sending or browser-family interoperability. An old zip
can contain stale bundled JavaScript, so rebuild immediately before the test.
The smoke test's byte-comparison loop covers six WASM inputs (`send`,
`mldsa87`, `legacy-dilithium`, `receive-keygen`, `ckb-slh-sign`,
`qtc-mldsa44-sign`) and the listed public assets. That loop does not establish
byte equality for the other six binaries, nor source-to-WASM build parity.
