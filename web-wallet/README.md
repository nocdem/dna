# Nodus Web Wallet — first-stage browser implementation

A standalone, accountless browser client alongside the existing DNA applications. No Connect installation, extension, identity registration, email, phone, or account backend is required. This is a development preview; it is not an audited custody product.

The web wallet is Nodus Wallet. The existing browser extension is Nodus Connect.
CPUNK is the temporary CF-20 integration until the airdrop; it is not a permanent chain module or the wallet identity. Airdrop eligibility and claims are outside this release.

## Unreleased PQ integration candidate (2026-11-02)

This working-tree checkpoint is **not a release or deployment**. Older receive-only descriptions below describe the baseline; the current surface-specific candidate status is:

| Network | Trusted extension Wallet | Standalone Web Wallet |
|---|---|---|
| ALGO | Mainnet candidate | Mainnet candidate |
| SOQ | Mainnet candidate | Mainnet candidate |
| SPLD | Mainnet candidate | Send disabled: observed REST CORS restriction; the page says "Send SPLD from the extension." (operator 2026-11-03) |
| CKB | Mainnet candidate; full-format recipients, quantum empty-data/non-cellbase inputs | Mainnet candidate; same controller, limits and review rows as the extension; saved wallet required; same-transaction recovery from Activity |
| ASE | Testnet candidate only | Testnet candidate only |
| QTC | Mainnet structured-UTXO gateway candidate; eight-input/body bounds and provider-reported state | Send disabled; the page says "Send QTC from the extension." (operator 2026-11-03) |
| Verona XION | Mainnet candidate; explicit non-quoted fee/gas and signed timeout, unknown outcome retained on expiry | Send disabled; the page says "Send XION from the extension." (operator 2026-11-03) |
| IXIOS | Mainnet and test network code candidate, both selectable in the network selector (the test network is chain id 3); native 1,000-gas ML-DSA-87, explicit cap and fail-closed fresh checks; live availability qualified; the test network accepted and confirmed signed sends from the deployed web wallet (2026-11-14) | Both networks are selectable, the balance is read and native IXIOS can be sent on both, the same as in the extension (operator 2026-11-14, `docs/plans/decisions/2026-09-23-ixios-send-mainnet-first.md` "Değişiklik 3"; `src/pq/ixios-transfer.js`, shared gate `src/pq/send-gates.js`): explicit maximum gas price, review, signed bytes written durably before the one post, same-transaction recovery. A saved wallet is required so an uncertain send survives a reload. Activity lists this wallet's own sends with their confirmation count ("N of 60 confirmations") and the account history read from the network's explorer indexer (`src/pq/ixios/indexer-history.js`; saved encrypted with a saved wallet). The maximum gas price field starts with the Ixios protocol minimum for the current block (`readIxiosGasCap`, the price both networks quote), on every surface. The "Send IXIOS from the extension." note is gone |
| TDC | Send disabled: usable public balance/history/UTXO provider unavailable | Send disabled |

Candidates require durable encrypted activity before exposing signed bytes, guarded one-use confirmation, and network/account checks. Where implemented, recovery is explicitly reviewed **same signed transaction**, never an automatic retry or new signature. History coverage is labelled per reader (local submissions or bounded provider-reported native net flow); unavailable/stale market data remains unavailable. No external dApp/PQSwap signing permissions are added.

Synthetic/native/VM/regtest and mocked-controller tests are not live funded acceptance. A minified extension checkpoint builds and passes static package checks; browser/device installation QA remains unrun due environment restrictions. See [the detailed evidence matrix](../engineering-evidence/NETWORK-COMPLETION.md), [SOQ scope](docs/soqucoin-candidate-send.md), and [XION account evidence](docs/xion-account-acceptance.md). IXIOS is a post-handoff addition with pinned native admission evidence; see [its candidate status and availability limits](docs/ixios-candidate-status.md). It is distinct from Verona XION.

## Nodus Connect browser extension

**Running version in the corner (0.1.163, 2026-11-10).** Every extension page (toolbar popup, full page,
approval window) shows the running manifest version, small, in the bottom-right corner
(`extension/src/ui/running-version.js`; operator: "sayfanın en altına köşeye o anki çalışan versiyonu",
"minnak olarak en alta sağ veya sol köşeye"). It sits above the bottom bar and takes no clicks.

**Toolbar badge, system notifications and the approval window in front (2026-11-12).** Operator:
"Ekrana pop-up veya yukarıdan uyarı vermek zorundasın", "extansionun usuntde rakam yazicak kac tane
mesaj var ise. yada odeme var ise yada imiza var ise ona gore bir kirmizi unlem isareti gelicek",
"Kırmızı ünlem öne geçsin". Approved plan `docs/plans/approved/2026-11-12-extension-notifications.md`.
- Badge (`extension/src/background/attention.js`): a red "!" while any approval waits (connect,
  signature, transaction, swap payment, network switch); otherwise the unread message total of the
  open Connect session (contacts and groups, "99+" above 99) on blue; empty when there is neither.
  The total is the same number Connect's Chats badge shows (`unreadTotal` in
  `src/connect/ui/messages.js`); while the wallet is locked no count is shown.
- System notifications: one "Approval requests are waiting / Open Nodus Connect to review them."
  notification when an approval starts waiting while none was waiting before; further requests do
  not show it again until every waiting approval is answered. It names no site, request type or
  request data (the approval window shows them). A message notification "Nodus Connect — new
  message / Open Nodus Connect to read it." when the unread total grows after the first message
  check, at most one per 2 s, with no sender or text. No notification while the toolbar popup is
  open.
- Clicks: the approval notification opens or focuses the approval window; the message notification
  switches an open full-page tab to Connect (controller notification `showConnect`) or opens
  `home.html?view=connect`, which shows the unlock form first when the wallet is locked and then
  Connect. A click that wakes a stopped extension worker is buffered by the worker's lazy listener
  and delivered.
- Approval window: created with `focused: true`; after it is recorded, and after an existing window
  is focused (a minimised one is restored), the extension asks the browser for attention
  (`drawAttention`); a failure there is logged as `approvals draw-attention-failed` and never stops
  the window. When the last-focused-window lookup fails in the worker (no `window` global), the
  window opens without a position instead of failing.
- Known: a site can end its own waiting requests (`wallet_revokePermissions`) and ask again, which
  starts a new notification each round; today the same loop opens and closes the approval window.
  No limit is added (it would narrow the approved rule).

A bottom bar with three buttons, Connect, Wallet and Settings, switches the views in
the same Nodus Connect extension window; the current view is marked, and Connect
carries an unread-message count while another view is shown (UI pack 2026-11-03,
`extension/src/ui/connect.js`). Contacts, contact requests, direct chats, groups and profile
editing use the shared Connect session and screens. Wallet and chat drafts stay
in their views while switching. The lock icon on the wallet home locks the wallet and
clears both views; there is no separate "Lock wallet" button and no Settings gear in the
extension's side menu. Leaving Settings removes recovery words shown there.

The extension worker owns the single Nodus client, Connect core and encrypted
message history for every open wallet window. Trusted views receive public
snapshots and send bounded actions; opening Connect does not export recovery
words or messaging keys. Shared vaults use the existing message bridge for
member sharing, payment requests and approvals.

Message history belongs to this browser origin and the saved wallet's vault
identifier. Restoring recovery words does not copy history from the Connect
website or another vault identifier. Deleting message history keeps its
encryption counter; deleting the saved wallet removes its history and counter
after the database closes. A history-open failure leaves the wallet usable and
offers retry in Connect.

For site compatibility, provider discovery retains the legacy
`name: "Nodus Wallet"` and `rdns: "io.nodusnetwork.wallet"` from
`extension/src/inpage.js`. The site connector in `extension/site-sdk/index.mjs`
matches both values exactly. The browser extension's product name is Nodus
Connect; these provider identifiers stay unchanged.

## PQ receive — recovery contract v1 (2026-10-31)

Wallet/extension package version: **0.1.145**. This does not change the Nodus
node or protocol version.

Network badges, individual network filters and network selectors in the web
wallet, Nodus Connect and browser extension group the supported wallet profiles
under **Post-quantum (PQ)** and **Legacy**. Nodus, Cellframe, Ixios and the eight
receive-only additions are grouped as post-quantum; Ethereum, BNB Smart Chain,
Solana and TRON are grouped as legacy. This describes the wallet's supported
key profile, not a chain-wide security assertion. Unclassified entries remain
under **Other networks**. Address-book selectors group only their existing
supported chains; the single **All networks** filter retains its behavior.

Grouping coverage for 0.1.143 is in `test/browser-network-groups.js`, called by
`test/browser-pq-receive.js` and `extension/test/ui-layout.test.js`. It asserts
actual native optgroups, badge/filter/address-book membership and labels, and
a single **All networks** filter. The packaged receive gate also checks
Legacy/PQ switching and the keyboard boundary, exact addresses, decoded QR
codes and recovery, plus badge focus and scroll preservation on redraw.
The existing test prerequisites apply, including web and extension builds;
run `CHROMIUM_PATH=/usr/bin/chromium node test/browser-pq-receive.js` from
`web-wallet/`. These checks use public fixtures and make no external chain
transactions.

The web wallet, Nodus Connect and browser extension share the eight official
project logos bundled in `src/assets/coins/`. The original files are preserved
without modification; `src/assets/coins/pq-sources.json` records their official
source pages, download URLs, retrieval dates and SHA-256 hashes. The Verona
mark represents Verona / XION. These marks belong to their respective owners.
The shared portfolio displays them without circular clipping or stretching.

The web wallet and browser extension derive receive addresses for the eight
chains below from the existing encrypted vault v1 phrase. Sending, prices and
provider transaction methods for these additions remain unavailable. Algorand
has read-only native balance and payment history adapters. The other seven
additions, including CKB, remain address-only. These readers do not write chain
state.
Native-chain 24-word mnemonic import compatibility is **not** claimed, except
as stated for Soqucoin, XION, Splendor and Tidecoin in "Native wallet
derivations" below.

The extension's wallet identity and these receive addresses derive locally
from the unlocked vault. Its Nodus network connection is a separate operation;
these PQ receive derivations do not require that connection. Showing a local
identity or address does not establish a chain balance, account activation,
funding, or transaction capability. The eight additions do not enable PQ sending
through extension providers.
Algorand can additionally read native balances and payment history.

| Chain | Symbol / decimals | Available networks | Receive key/profile |
| --- | --- | --- | --- |
| Algorand | ALGO / 6 | Mainnet, testnet | Algorand deterministic Falcon-1024 |
| Tidecoin | TDC / 8 | Mainnet | Legacy Falcon-512 |
| Nervos CKB | CKB / 8 | Mainnet, testnet | SLH-DSA-SHA2-256s, fixed CKB ID 53 |
| Soqucoin | SOQ / 8 | Mainnet | ML-DSA-44 |
| QTC | QTC / 8 | Mainnet, testnet | ML-DSA-44 primary and SLH-DSA-SHAKE-128s backup |
| Verona / XION | XION / 6 | Mainnet, testnet | ML-DSA-65 |
| Splendor | SPLD / 18 | Mainnet, testnet | ML-DSA-65 |
| Asentum | ASE / 18 | Testnet, chain ID 1423 | ML-DSA-65 |

Public Tidecoin and Soqucoin testnets were not verified. The primitive bridge
supports all twelve SLH-DSA parameter sets; the wallet's CKB receive profile
uses only SHA2-256s, with no parameter selector. Splendor's SLH-DSA support is
for SQVL instruction purposes, not this account receive address.

### Release 0.1.145

Wallet, Connect and the browser extension share network-aware navigation with
separate Send and Receive screens. Portfolio groups holdings by network;
Hide zero balances hides zero and unavailable holdings, and networks without a
displayable nonzero holding. Unsupported actions stay unavailable for the selected network.

Algorand adds read-only native ALGO balances and up to 50 top-level native
payment transactions on mainnet and testnet through fixed Algonode providers.
Reads validate the provider's genesis hash and response values. Switching
networks cancels pending reads and clears retained Algorand balances/history.
History excludes inner transfers, assets, fees and rewards. Provider-reported
data is not a cryptographic inclusion proof. Algorand signing and sending
remain unavailable; CKB and the other six additions remain receive-only.

Validation sources include `test/capabilities.test.js`, `test/algorand.test.js`,
`test/browser-capabilities.js`, `test/browser-algorand.js` and
`extension/test/pq-readers.test.js`. Browser reader tests use mocked providers
and isolated profiles; they do not establish live provider availability.

### Stable Nodus recovery policy

The phrase is normalized and validated by `src/recovery.js`. As in the existing
Nodus/Ixios derivations, `ethers.Mnemonic.fromPhrase(normalized).computeSeed()`
produces the BIP39 master64. For Algorand, CKB, QTC and Asentum each root is
`SHAKE256(master64 || ASCII(label), outputLength)`, without a NUL terminator
(`ROOTS` and `pqChainSeed` in `src/pq/receive.js`):

| Chain | Exact label | Root bytes |
| --- | --- | --- |
| Algorand | `algorand-falcon1024-v1` | 32 |
| CKB | `ckb-slh-dsa-sha2-256s-v1` | 96 |
| QTC | `qtc-pq-v1` | 32 |
| Asentum | `asentum-mldsa65-v1` | 32 |

These labels and the following paths/profile choices for those four chains are
Nodus recovery v1 policy. Upgrades must never silently change existing address
derivation for them. Soqucoin, XION, Splendor and Tidecoin no longer use a
Nodus label for their receive addresses; see "Native wallet derivations" below.
The label `tidecoin-falcon512-v1` remains in `ROOTS` only for the legacy
Tidecoin send stack (`src/pq/tidecoin-wallet-sign.js`, per the comment at
`src/pq/receive.js:16-17`). Vault encryption and existing chain derivations
remain unchanged.

- **Algorand:** keygen seed32 is
  `SHA512_256("PQK" || "f1" || root32)`. The `PQK/f1` domain is the native
  scheme seed step applied to the Nodus root, not a claim about native mnemonic
  entropy. Address candidate32 is
  `SHA512_256("PQA" || "f1" || saltByte || pk1793)`; choose the lowest salt
  0..255 whose candidate cannot decode as an Edwards25519 point. Decoding
  accepts noncanonical and small-order points (Noble ZIP215 parsing), without a
  subgroup restriction. Encode uppercase unpadded Base32 of
  `candidate32 || SHA512_256(candidate32)[28..32]`. Raw public header must be
  `0x0a`. Mainnet and testnet addresses are identical.
- **CKB:** root96 is the SHA2-256s keygen seed. Hash config
  `80 01 01 01 6a || pk64` with BLAKE2b-256, personalization exactly the
  16 bytes `ckb-sphincs+-sct`, to obtain args32. ID 53 uses script prefix
  `6a`; witness prefix `6b` is not used here. Full-address Bech32m payload
  is `00 || codeHash32 || hashTypeByte || args32`, with encoding limit 1023.
  Mainnet HRP `ckb` uses type hash
  `302d35982f865ebcbedb9a9360e40530ed32adb8e10b42fbbe70d8312ff7cedf`
  and hash type 1; testnet HRP `ckt` uses data hash
  `147ecbb5c5127d982ee1362d2c2bb4267803da2eb006d150e88af6caaa0a7eaf`
  and hash type 2 (`data1`).
- **QTC:** derive both alternative spend paths for each network: coin 0 on
  mainnet, 1 on testnet, account/change/index all 0; algo byte 0 for ML-DSA-44
  and 1 for SLH-DSA-SHAKE-128s. HKDF-SHA256 extract is
  `HMAC-SHA256("QTC-PQ-BIP87-HKDF-V1", root32)`; the one-block expand is
  HMAC under that PRK of `"m/87h" || BE32(87h) || BE32(coinh) ||
  BE32(0h) || BE32(0) || BE32(0) || algoByte || 01`.
  Concatenate `SHA256(seedMaterial32 || LE32(counter))` for counters 0..3;
  keygen consumes the first 32 bytes for ML or 48 for SLH.
  Primary script is `4d 20 05 || pk1312 || bb`; backup script is
  `20 || pk32 || bc`. Tagged SHA256 `P2MRLeaf` hashes
  `c2 || CompactSize(scriptLength) || script` (length prefixes `fd 24 05`
  and `22`). Tagged SHA256 `P2MRBranch` hashes the two leaf digests in
  lexicographic byte order. No digest byte reversal is applied. Encode
  Bech32m with HRP `qtc`/`tqtc`, witness-version word 2 followed by
  the root32's five-bit words. This is a two-leaf tree, not a single-key address.
- **Asentum:** root32 generates ML-DSA-65; address is Bech32 HRP `ase`
  of `BLAKE3(pk1952)[0..20]`, not Bech32m or an EVM address.

### Native wallet derivations (Soqucoin, XION, Splendor, Tidecoin)

For these four chains the web wallet and the extension derive the receive
address the chain's own wallet derives from the same recovery phrase (operator
2026-11-03: "adam kendi walletinda hangi adresi uretiyorsa burda da aynisniini
uretmesi lazim"; plan `docs/plans/approved/2026-11-03-pq-native.md` section 1,
decision `docs/plans/decisions/2026-11-03-pq-native-derivation.md`). Code:
`src/pq/receive.js`. Only the key derivation differs; the address encodings
below were not changed by this work except Tidecoin's.

- **Soqucoin:** master64 is the BIP39 seed. `salt = SHA256(master64)`,
  `prk = HMAC-SHA256(salt, master64)`, seed32 =
  `HMAC-SHA256(prk, info || 01)` with `info` =
  `"soqucoin-pqwallet-v1" || BE32(44h) || BE32(21329h) || BE32(0h) ||
  BE32(0) || BE32(0)` plus one retry byte when the retry number is above 0
  (`soqucoinKeySeed`, `receive.js:116-126`). ML-DSA-44 keygen runs for retry
  0..8; the first public key whose first byte is not `ff` is selected, and nine
  failures are an error (`soqucoinSelect`). The witness program is single
  `SHA256(pk1312)`; encode Bech32m HRP `sq` with witness-version word 1
  followed by the program's five-bit words, matching native `getnewaddress`
  and `EncodeDilithiumAddress`. Legacy Base58 prefix fields do not define
  this receive format. `pqChainSeed` refuses Soqucoin; the SOQ payment path
  signs with the same retry-selected seed through `soqucoinSigningSeed`
  (`src/pq/soqu-transfer.js:29`).
- **XION:** master64 is the BIP39 seed; the private key is the result of the
  Cosmos SDK `crypto/hd/hdpath.go` derivation (v0.55.0, `64fd208a`) of
  `m/44'/118'/0'/0/0` from HMAC-SHA512 key `"Bitcoin seed"` (`xionKey`,
  `xionHdChild`). A parent scalar of zero gives the compressed point
  `02 || 32 zero bytes`, decided in code before `@noble/curves` is called
  (`xionCompressedPublicKey`). That 32-byte key is the ML-DSA-65 seed. The
  address is Bech32 HRP `xion` of `SHA256(pk1952)[0..20]`. Main/test addresses
  are identical.
- **Splendor:** the seed is the BIP39 entropy itself, with no PBKDF2
  (`sqc-wallet` `cmd/wallet/seed.go` at `38ac3ded`, per the comment at
  `receive.js:132`); a phrase whose entropy is not 32 bytes is refused. The
  seed generates ML-DSA-65; address is `SQ:` followed by lowercase hex
  `SHA3_256(pk1952)`. Main/test addresses are identical.
- **Tidecoin:** Tidecoin Wallet 0.3.1 default restore. Every PBKDF2 is
  HMAC-SHA512 with 10 iterations (`tidecoinKdf`). `seed64` is PBKDF2 of the
  normalized phrase with salt `"mnemonic"`; the node is PBKDF2 of
  `"Tidecoin seed"` with salt `seed64`, 96 bytes: the first 48 bytes are the
  Falcon-512 keygen seed, the last 48 the chain code. Path
  `m/84'/0'/0'/0`: for a hardened step the next node is PBKDF2 of
  `00 || secret1281 || BE32(index)` with the chain code as salt; for the
  non-hardened step it is `07 || pk897 || BE32(index)`. The secret key comes
  from the receive module's restricted export (below) and is requested only
  where the next step is hardened. A keygen failure is an error, never a
  retry. The address is the leaf public key (raw header `09` required) as
  serialized `07 || pk897`, `HASH160` of it, Bech32 HRP `tbc`, witness version
  0 (P2WPKH). The earlier Nodus-label Tidecoin Base58 address is kept only as
  `legacyTidecoin` in `test/fixtures/pq-receive.json`.

The receive-page note `#pq-recovery-note` ("Recover this address with your
Nodus recovery phrase. Native chain wallets may derive different addresses.")
is hidden when the selected chain is in `PQ_NATIVE_WORD_CHAINS`
(`src/pq/networks.js:35`: `tidecoin`, `soqucoin`, `xion`, `splendor`); the hide
sites are `src/app.js:1079` and `extension/src/ui/wallet-screen.js:164`. The
note stays for the other PQ chains.

### Source pins and execution boundary

Primary sources are pinned, not followed at their latest revision. The
Tidecoin entry below was the pin for the former Nodus-label derivation; the
native Tidecoin, Soqucoin, XION and Splendor oracle pins are in
`test/receive-reference/build_oracles.py`:

- [Algorand go-algorand 66fdf4ad](https://github.com/algorand/go-algorand/tree/66fdf4ad60479aa41e66cc39b65e7ed118834616):
  `cmd/algokey/pq_scheme.go`, `data/basics/pq_address.go`,
  `crypto/curve25519.go`.
- [Tidecoin 7d653be5](https://github.com/tidecoin/tidecoin/tree/7d653be5d24e73b49d101578afb33d8d7a889c1d):
  `src/pq/pqhd_kdf.cpp`, `pqhd_params.h`, `pqhd_keygen.cpp`,
  `pq_scheme.h`, `src/pubkey.h`, `src/kernel/chainparams.cpp`.
- [CKB lock 082c0a19](https://github.com/nervosnetwork/quantum-resistant-lock-script/tree/082c0a19ce4e0b2c0b00f7b46f423f59a30afc71):
  `docs/simple.md`, `README.md` deployment table and contracts;
  [address RFC 0021 at 0c945451](https://github.com/nervosnetwork/rfcs/blob/0c945451c24194f4d34d81195c0159df0a67581a/rfcs/0021-ckb-address-format/0021-ckb-address-format.md).
- [Soqucoin 28222c38](https://github.com/soqucoin/soqucoin/tree/28222c3810701c05eb27e8feb09f032bb75fc097):
  `src/key.cpp`, `src/pubkey.h`, `src/chainparams.cpp`,
  `src/wallet/rpcwallet.cpp` (`getnewaddress`) and `src/utiladdress.cpp`
  (`EncodeDestination`, `EncodeDilithiumAddress` and decoder).
- [QTC 5adbc7d5](https://github.com/qtcchain/qtc/tree/5adbc7d5c2ac252804fd3c61fce3b9bbc3ad9c24):
  `src/pq/pq_keyderivation.cpp`, `src/pqkey.cpp`,
  `src/crypto/hkdf_sha256_32.cpp`, `src/script/pqm.cpp`,
  `src/script/script.h`, `src/wallet/walletutil.cpp`.
- [XION v32.0.0](https://github.com/burnt-labs/xion/tree/9b0acaffc126cf10e270bb12a7123a4168882870),
  Cosmos SDK `64fd208a11fb54f7ffdca1a1290c2cfbbc254e49`,
  `crypto/keys/mldsa65/key.go`, and
  [CometBFT 0880b4d3](https://github.com/cometbft/cometbft/blob/0880b4d378f347ab16e54ec677ff50d803f37d62/crypto/mldsa65/key.go).
- [Splendor 38ac3ded](https://github.com/Splendor-Protocol/splendor-quantum-blockchain/blob/38ac3ded57d6fa931dba3036d490c5d66b0fbcbc/core/crypto/mldsa.go):
  `DeriveAddress` and `String`. The observed v1.2.2
  [5ba28193](https://github.com/Splendor-Protocol/splendor-quantum-blockchain/tree/5ba2819316a85ba357aca02f68a922c409f659ba)
  has byte-identical `core/crypto/mldsa.go`.
- [Asentum SDK 0.2.0 tarball](https://registry.npmjs.org/@asentum/sdk/-/sdk-0.2.0.tgz):
  `package/dist/index.js`. Exact tarball integrity and primitive pins are
  recorded in [PQ_PORTS.md](../shared/crypto/sign/PQ_PORTS.md).

`src/pq/receive.js` fetches the trusted local `receive-keygen.wasm` once before
deriving secrets, with a 15-second timeout, omitted credentials and refused
redirects. Each keygen uses a fresh instance; its full linear memory, including
stacks, is wiped in `finally`. Public-key bytes are copied out; the one exception is the Tidecoin
Falcon-512 secret key (1281 bytes), which `crypto/pq-receive-wasm.c` exports
through `pq_receive_secret` / `pq_receive_secret_size` for kind 2 / parameter 512
only. After a successful derivation of that selector it stays in the module's
storage until `pq_receive_clear` or the next derive call; an error and every
other selector wipe it. `src/pq/receive.js` copies it before the module cleanup
and wipes its copy after the hardened child step. Mutable
master/root/KDF/seed buffers and hash instances are cleared; this does not
promise erasure of immutable JavaScript phrase/hex strings. Abort checks and
macrotask yields let locking stop derivation before further address publication.
Per-chain failures use fixed safe errors and leave other chains derivable.
There is no cryptographic fallback or silent seed retry outside Soqucoin's
specified native retry rule (retry 0..8, `0xFF` public-key marker).

### Verification status and reproducibility

This remains development work, not an audit or production-readiness claim.
For version 0.1.141, the parent recorded 695 web tests: 597 passed, zero failed,
98 preexisting optional native-parity skips (`web-full-0141-2.log`). Those
skips are missing coverage, not passes. The extension suite passed 324 tests
with zero failures or skips (`extension-full-0141-2.log`). Final packaged
browser gates passed for both web and extension: all 13 receive variants,
decoded QR, send refusal, encrypted recovery, network persistence and reload,
with external transport blocked (`browser-pq-0141.log`, exit 0). Existing
Connect smoke also passed, including 390/320 px layouts
(`connect-smoke-0141.log`, exit 0).
The parent's final candidate review found no additional unresolved confirmed
finding within this scope. Four development findings were corrected and
verified: Soqucoin format, offline unlock, selector failure and pre-ready
tracker behavior. These checks are not a full custody audit.
Fixtures `test/fixtures/pq-receive.json` and `pq-receive-algorand.json` cover
three public phrases/39 addresses, 110 Edwards decode cases including
noncanonical and small-order encodings, and five direct-seed Algorand cases
matching committed Go address KATs. Independent oracles include pristine
native keygens, Go Algorand/CIRCL/filippo Edwards, Tidecoin PQHD, native QTC
HKDF/HashWriter/P2MR, native Soqucoin EncodeDilithiumAddress/DecodeDestination,
Asentum SDK 0.2.0, Python hashlib BIP39/SHAKE/CKB args,
pinned QTC BIP173/350 reference and independent Base58 encoding.

The fixtures and oracle list in this section are the 0.1.141 state. On
2026-11-03 `test/fixtures/pq-receive.json` was regenerated so that Soqucoin,
Tidecoin, XION and Splendor carry the addresses each chain's own wallet derives
(`prepare_fixtures.py` checks both Tidecoin Wallet extension answers and the
SoquShield known answers in `test/fixtures/soqu-derivation-kat.json` before the
Go oracles run); `test/pq-native-derivation.test.js` consumes them.

Final pristine-oracle reproduction completed with exit 0
(`oracle-reproduce-final.log`): both committed JSON fixtures regenerated
byte-for-byte unchanged, including Algorand fixture regeneration anchored to
three committed Go addresses. Their SHA256 values are:

- `pq-receive.json`: `bbe764a3…c90e` at 0.1.141; regenerated 2026-11-03 from
  the native wallets' own code (`test/receive-reference/prepare_fixtures.py`),
  current file:
  `3e1cba3f23efbc370549c20483dc5cdb50f1a10771fc6dab18a68a8488e08f58`
- `pq-receive-algorand.json`:
  `987749c380f653b1ea1a6050d28213acc7460b25f3e4d043511096947f1eb01f`

Runtime tests consume committed fixtures. Maintenance sources are in
`test/receive-reference/`: `build_oracles.py`, `prepare_fixtures.py`,
`go.mod`, `go.sum`, and `asentum/package*.json`. With pinned upstream
clones and their submodules present, regenerate independently with:

```sh
GO_BIN=/usr/local/go/bin/go GOTOOLCHAIN=go1.26.10 python3 test/receive-reference/build_oracles.py UPSTREAM_ROOT OUT_DIR
GO_BIN=/usr/local/go/bin/go GOTOOLCHAIN=go1.26.10 python3 test/receive-reference/prepare_fixtures.py UPSTREAM_ROOT OUT_DIR
```

The tooling checks upstream HEAD pins, builds C/C++ tools sequentially, and
uses the SDK's lock-pinned `npm ci --ignore-scripts` installation. Parent
receive tests passed 42/42 after the Soqucoin address correction. The native
Soqucoin oracle compiler emitted a GCC 12 `std::vector`
`stringop-overread` warning; oracle builds are not claimed warning-free.

All three final production builds completed without warnings:
`web-build-0141.log`, `extension-build-0141.log` and
`connect-build-0141.log`. Packaging uses `scripts/vendor-chunks.mjs` to
create per-package vendor chunks only for included modules, preserving package
boundaries. `scripts/browser-fetch-plugin.mjs` selects the existing browser
branch of exact micro-ftch 0.3.1, requiring source SHA256
`d39770ece2d303961800bdc942ef878d98d67981d2be185dfe994be2467d07a1`
and the expected AST shape. It removes `fetchNode` and selects
`IS_NODE = false`; `fetchBrowser`, `fetchUrl` and error classes remain
byte-for-byte unchanged. A dependency change requires review and a new pin.
Build warnings are not suppressed.

From `web-wallet`, with Node 22.23.4 and Emscripten 4.0.16 used by the parent:

```sh
npm ci --ignore-scripts
# Or use emcmake from PATH by omitting EMCMAKE_BIN.
EMCMAKE_BIN=/opt/emsdk/upstream/emscripten/emcmake bash scripts/build-pq-receive-wasm.sh
node --test test/pq-receive-wasm.test.js test/pq-receive.test.js
CHROMIUM_PATH=/usr/bin/chromium node --test extension/test/pq-receive.test.js
CHROMIUM_PATH=/usr/bin/chromium node --test test/pq-receive-redteam.test.js test/browser-fetch-plugin.test.js
npm test
CHROMIUM_PATH=/usr/bin/chromium node --test extension/test/*.test.js
npm run build
npm run build:connect
bash scripts/build-extension.sh
# Run against the production packages built above:
CHROMIUM_PATH=/usr/bin/chromium node test/browser-pq-receive.js
CHROMIUM_PATH=/usr/bin/chromium npm run test:connect
```

The required artifact is `src/pq/receive-keygen.wasm`; absence fails the receive
tests rather than skipping them. Browser regression traffic is intercepted;
these checks do not establish an on-chain transfer.

Parent read-only probes on **2026-10-31 UTC** reached Algorand main/test
Algonode status, XION main/test RPC/REST, Splendor main/test status, QTC
main/test chain APIs, Asentum testnet chain/metadata (1423), and Tidecoin/Soqucoin
explorer APIs. CKB published main/test deployment cells were live; independently
computed main type hash and test data hash matched the code hashes above.

Researched endpoints below are observations from saved `rpc-initial.json`,
`rpc-second.json` and corresponding `*rpc-response` evidence. HTTP 200 at
probe time is not a future availability guarantee or a product integration.

| Chain | Mainnet endpoint checked | Testnet endpoint checked | Read-only evidence |
| --- | --- | --- | --- |
| Algorand | `https://mainnet-api.algonode.cloud/v2/status` | `https://testnet-api.algonode.cloud/v2/status` | Status HTTP 200 |
| Tidecoin | `https://explorer.tidecoin.org/ext/summary` | Not verified | Explorer summary HTTP 200 |
| CKB | `https://mainnet.ckb.dev/rpc` | `https://testnet.ckb.dev` | JSON-RPC chain info, live deployment cell and genesis header HTTP 200 |
| Soqucoin | `https://explorer.soqu.org/api/blocks/tip` | Not verified | Explorer tip HTTP 200 |
| QTC | `https://qtc.events/api/v1/chain` | `https://testnet.qtc.events/api/v1/chain` | Chain API HTTP 200 |
| XION | `https://rpc.xion-mainnet-1.burnt.com/status` | `https://rpc.xion-testnet-2.burnt.com/status` | RPC status HTTP 200 |
| XION REST | `https://api.xion-mainnet-1.burnt.com/cosmos/base/tendermint/v1beta1/node_info` | `https://api.xion-testnet-2.burnt.com/cosmos/base/tendermint/v1beta1/node_info` | Node info HTTP 200; mainnet auth params also checked |
| Splendor | `https://quantum-rpc.splendor.org/status` | `https://quantum-rpc-testnet.splendor.org/status` | Status HTTP 200 |
| Asentum | Not in scope | `https://testnet.asentum.com/chain`, `https://testnet.asentum.com/metadata` | HTTP 200, chain ID 1423; initial `/status` probe did not succeed |

The corrected Soqucoin `sq1p...` address matched the native encoder/decoder
oracle and the live explorer returned `isvalid: true`, `isdilithium: true`,
and witness version 1 (parent evidence: `soqu-address-corrected.json`).
The main deployment's data hash
`49417a0ed39196e8d90d0088ca98bf6b881966ba1c2ea12160ca42141787565e`
is distinct from its address type hash. These observations are not network
constants or verification of every live node binary. Soqucoin's explorer build
identifier is not a verified node commit. These APIs were research evidence,
not product balance integrations: QTC/Tidecoin/Splendor probes lacked an
Access-Control-Allow-Origin header; the other five returned CORS `*`.
No faucet funding or end-to-end on-chain spending was executed. Faucet access
may require authentication; Asentum documents development/faucet access as
disabled by default with dashboard authentication required. No new Windows or
physical ARM wallet validation is claimed.

## Run

Requires Node.js 22.12+ and a modern browser with Web Crypto and BigInt. Saved-wallet operations also require the Web Locks API to serialize storage changes across tabs.

Since 0.1.23 the lockfile holds a single `utf-8-validate` record (6.0.6, the
optional `ws` peer of `ethers` and `@solana/kit`; `ws` is not in the browser
bundle). The separate 5.0.10 record that Jayson needed left with
`@solana/web3.js`; `npm ci` from the 0.1.23 lockfile was verified clean with
npm 10.9.9 on Node.js 22.23.3.

```sh
cd web-wallet
npm ci
npm run dev
```

Open the localhost URL printed by Vite. For a production bundle, run `npm run build`; `npm run preview` serves `dist` locally. Production hosting must use HTTPS and a restrictive `frame-ancestors 'none'` response header (it cannot be enforced by a CSP meta tag). Dependencies are bundled locally; no third-party script CDN is used.

## Dependency maintenance — 2026-10-25

TronWeb 6.5.1 pins Axios 1.18.0, which matches published security advisories.
The wallet therefore uses a scoped npm override beneath `tronweb@6.5.1` for
Axios **1.20.0**, plus a root override for **follow-redirects 1.16.1**. Axios is
the only consumer of follow-redirects in this dependency graph. Exact versions
and integrity hashes are retained in `package-lock.json`; TronWeb stays
unchanged. These versions include the
[Axios form-serialization fix](https://github.com/axios/axios/security/advisories/GHSA-x97p-jq2g-jp4f)
and the [follow-redirects sensitive-header fix](https://github.com/follow-redirects/follow-redirects/security/advisories/GHSA-q3jh-wrc6-jgq8).

`src/adapters/tron.js` replaces the SDK provider's `request` method with the
wallet's bounded JSON transport. That narrows exposure in the existing transfer
path; it does not establish that every advisory condition is unreachable.
Updating dependencies and passing tests are not an independent security audit.
Remove these overrides only after the ordinary TronWeb/Axios dependency
resolution selects patched versions itself and the resulting installed graph
and regressions have been checked. Do not use an automatic TronWeb downgrade
to clear audit output.

Development dependencies are checked too: Vite moves from **7.3.6 to 7.3.7**,
and a scoped PostCSS override selects **source-map-js 1.2.2** instead of 1.2.1.
These address the published [Vite development-server advisories](https://github.com/vitejs/vite/security/advisories/GHSA-9jrq-w75r-8gcw)
and [source-map-js advisory](https://github.com/advisories/GHSA-68fv-2mgg-jv7q).
Their runtime exposure depends on tooling use, platform and configuration;
they are not evidence that the deployed static wallet was compromised. Remove
the PostCSS override after its ordinary dependency resolution selects a patched
source-map-js version and clean-install/build checks pass. Other direct pins
and the wallet component version remain unchanged.

From `web-wallet`, verify a clean installation and both browser builds:

```sh
npm ci --ignore-scripts
npm ls tronweb axios follow-redirects vite postcss source-map-js
npm audit --omit=dev
npm audit
npm test
npm run build
npm run build:connect
CHROMIUM_PATH=/usr/bin/chromium npm run test:browser
CHROMIUM_PATH=/usr/bin/chromium npm run test:security
```

`build:connect` builds Nodus Connect's browser site from the same dependency
manifest. Existing unit tests exercise TRX/TRC20 signing, transaction validation,
bounded SDK requests and lock checks before broadcast. Browser suites intercept
external chain traffic; no real transfer is established by these checks. Test
prerequisites and optional native/WASM coverage are described under Verification
and Security regression checks. Dated audit results elsewhere in this document
remain historical results for their respective revisions.

## Publish

Run `npm ci`, `npm test` and `npm run build`, then serve only `web-wallet/dist` from `https://wallet.nodusnetwork.io` using the existing HTTPS web server. Node.js is needed for building and local verification, not as a production application service. All blockchain requests go directly from the browser to their HTTPS RPC endpoints.

For Caddy, `deploy/Caddyfile` serves the static files and supplies the response headers: set `WALLET_HOST` to your domain and `WALLET_DIST` to the absolute `dist` directory. Use equivalent settings with an existing web server. Do not serve production through Vite preview. After publication, verify HTTPS, response headers and direct RPC access in a browser on the actual wallet domain. No service is deployed by these files.

## Connect on the new DHT (2026-12-22)

The Connect core (`connect/nc_*.c`, linked into `send.wasm`) reads and writes through the node's two client messages `dput` and `dget` (the record, its kinds and its end times are described in `nodus/docs/DHT.md`). The old calls (`nodus_client_put`, `get`, `get_all`, `get_batch`, `listen`) and the earlier entries in "Implemented" below that describe them (the paged owner-filtered reads, the pipelined day buckets, the `nodus_value` rows) are history of the old DHT.

- **Addresses.** Profile and contact list are OWNED records (labels `profile`, `contactlist`); the request box, the salt agreement and the group day bucket are OPEN records; the outbox day, the acknowledgement and the group head, packet and record are OWNED (strings in `nodus/docs/DHT.md`, section 15; code `connect/nc_read.c`, `nc_addr_*`).
- **End times.** Profile and contact list: no end when the account has a chain name, otherwise 30 days minus 1 hour. Request box, outbox day and group day bucket: 7 days. Acknowledgement and salt: 30 days minus 1 hour. The page renews the own profile and list when fewer than 10 days remain (`ui/text.js`). A withdrawal is an empty body with the same end.
- **Groups.** A group owner without a chain name gets the status `no_name` and nothing is written (`nc_wasm.c`, `group_end_ok`).
- **Core calls.** `nc_read_one`, `nc_read_owner_many`, `nc_read_open`, `nc_put`, `nc_put_blind`, `nc_withdraw`, `nc_classify_get`, `nc_addr_*`. The new export `nc_own_set(named, floor, renew_list)` tells the core whether the account has a chain name and the lowest sequence number for the own profile (no network, outside the operation bracket).
- **Browser state.** The key `own` holds `gen`, `profileSeq`, `profileEnd` and `listEnd` (`store.js`). `NETWORK_GENERATION` (`'1'`, `ui/text.js`) makes a device forget once, per saved state, what it had seen of the old network (own-record memory, each contact's "listed" flag, cached profiles); contacts, history and keys stay.
- **One version.** The wallet site, the extension and Connect carry the same release number.

## Connect to this computer: the Nodus Storage program answers without copying (unreleased)

On a Windows desktop "Become a storage node" of the Connect site opens with a choice: "Connect to this computer" and "My node is on another computer". The second one is the screen as before (the node's command and the pasted consent); every other system gets that screen at once. The screen exists on the Connect site only (`src/connect-main.js`), so the wallet site and the extension do not change.

- **The button** opens the link `nodus-storage:connect?v=1&from=connect&t=<32 hex>&code=<request code>` in the click. The request code is the one of `docs/plans/decisions/2026-10-14-consent-request-code.md`; `t` is a random number for this one request. The page then says "Waiting for Nodus Storage…" with the wallet in the form `2f0d…a91c`, as the program shows it. After 3 seconds without the page losing focus it adds that the program is not on this computer.
- **The answer** comes back in a new tab, in the part of the address after `#` (`#storage-answer=<t>.<base64url of the consent>`), which a browser does not send to a server. That tab takes it out of the address at once and hands it over a `BroadcastChannel` of the site to the tab that asked. Its own wallet stays locked. If no tab takes it within 3 seconds, it shows the text with Copy.
- **What is accepted.** Only an answer with the number of the open request, once, within 30 minutes (the program takes a link for 15 and may check for 5 more), at most 64 KB encoded and 32 KB of text. Leaving the screen, Cancel or locking ends the request. The consent goes into the same field as a pasted one and through the same checks; Review and Confirm stay the user's steps. Nothing is stored on the device.
- **Files.** `src/storage-link.js` (link, answer, open request, the new tab), `src/nodus-roles.js` (choice, waiting, taking the answer), `src/connect-main.js`.
- **Tests.** `node --test test/storage-link.test.js`; `CHROMIUM_PATH=… node test/browser-nodus-roles.js` plays the program's page with a small local server written from the contract. Not covered there: the browser's own question before it opens a program, and whether every browser takes the focus away from the page for it; that needs a Windows computer.

## Contact requests only the recipient can read (0.1.185, 2026-12-23)

Decisions: `docs/plans/decisions/2026-12-23-kurultay-60-contact-request-privacy-summary.md`; formats and byte tables: `connect/nc_core.h`; the records on the network: `nodus/docs/DHT.md`, section 15. Until 0.1.184 a contact request lay on the network in the open: the note and the salt of the pair could be read by anyone.

- **The format.** A request, an acceptance and the salt agreement record are sealed with HPKE (RFC 9180; ML-KEM-1024, HKDF-SHA384, AES-256-GCM) in `connect/nc_hpke.c`. The sender is the writer of the record, which the client has checked; there is no fallback to an open request and none to round-3 Kyber.
- **Both people need this version.** A request between this version and 0.1.184 is not opened, in either direction. A recipient with this version sees one sentence under the request list when a request of an older version is there; a recipient with 0.1.184 sees nothing, while the sender reads "Request sent". The sender's own waiting request that was sent with an older version says so and offers "Send again".
- **What it does not repair.** A salt that was public once stays public: an existing pair keeps its salt. Who wrote into whose request box, and when, stays visible.
- **An acceptance names the request it answers** (`answers`: the salt offered in that request; rule `responseAnswers`, `ui/text.js` and `connect/nc_rules.c`). Time is no longer used to match them: an acceptance from a device whose clock is behind is not lost, and one that answers a withdrawn request does not complete a newer one.
- **An acceptance is known by its kind, not by its text.** A request whose note is "Contact request accepted" stays a request.
- **The salt of an acceptance** is the acceptance's own, else the one offered (`acceptedSalt`; page and core now have the same rule).
- **Send, accept and withdraw say what happened:** the module answers with a status (`sent`, `no_key`, `unreadable`, `busy`, `clock`, `not_sent`, `not_confirmed`), `core.js` turns each into its own text (`REQUEST_STATUS_TEXT`), and the typed ID and note stay in the form. A withdrawal has no status `unreadable`: when the request box cannot be read, the call itself fails and nothing is written. When nothing left the device, an acceptance is not marked as "may have been sent".
- **The salt agreement record is bound to its pair.** Before, a contact could copy a wrapped salt out of the record of two other people into a record of their own and so learn that pair's salt. This was reproduced on 0.1.184 with the module's own code (`connect/tests/test_nc_fault_matrix.c`, the copy attack) and is refused now.
- **The ML-KEM code clears its secret intermediate values** (`shared/crypto/enc/kem/CMakeLists.txt`, third deviation). No result byte changes.
- **When the device has no memory left** a call fails with "Out of memory." instead of giving a shortened result, and nothing is stored on the network: every failed request for memory is counted in one place (`connect/nc_memory.h`), and the store and the result compare the count with the one at the call's start. A kept profile is not taken for a refused one then. Tests: `connect/tests/test_nc_memory.c`, `test/connect-memory-wasm.test.js`.
- **Tests.** `connect/tests/test_nc_seal.c` (the outside vector A.2 of draft-ietf-hpke-pq-03; the vectors of `test/fixtures/connect_seal_oracle.py`, written without sight of the C code), `test_nc_seal_nobind` and `test_nc_fault_matrix_nobind` (controls: without the binding the copies open again), `test_kem_wipe.c`, `test/connect-seal-wasm.test.js` (the same in the browser build; needs `NODUS_SEND_PARITY_OUT`), `test/connect-requests.test.js`, `test/browser-contact-recovery.js`. Against a running local cluster: `test/browser-connect-node.js` (module), `test/browser-connect-page-node.js` (Messages page), `test/browser-extension-requests-node.js` (packaged extension).

## ML-KEM-1024 only (0.1.187)

Decision: `docs/plans/decisions/2026-12-31-connect-mlkem-only.md` (it replaces the "round-3 fallback stays" rule of `2026-09-23-kem-mlkem-migration.md`, K1 rev 2, for Nodus Connect only). Nodus Connect, in the web wallet, the extension and the Connect site, no longer has any round-3 Kyber code. Nodes and the old messenger library are not part of this change.

- **The contact list** is written with the Seal method 3 (ML-KEM-1024) to the account's own ML-KEM key and read with method 3 only. A list on the network that is valid but was written with method 2 (round-3 Kyber) is recognised and never opened: the read answers "found" with no contacts and `old_format` true. The page then offers every contact of this device to the store, which writes the list again in the new format, numbered above the record it read. Nothing is lost: the lists written with method 2 were test accounts. Anyone who opens the same account in an older version of the extension cannot read the list from the network until that version is updated.
- **Private messages** are sealed with method 3 only. A person whose profile has no ML-KEM key gets nothing: the module builds and sends nothing and the composer says "This person has to open Nodus Connect once with a current version before they can get your messages. Nothing was sent. The message stays on this device." The message stays unsent on this device, as any message that could not be sent, and is tried again on every round while it is offered at all (7 days, `pendingOutbox`); the round reads the profile again, so a person who publishes a key later gets what was waiting. What this person writes still arrives. A reaction or a deletion says the same in the composer line, a vault item says it on the vault screen (`sendPayload` answers the reason, or an empty text), a group control message in the log. A received entry whose Seal says method 2 is dropped and counted like any entry that does not open.
- **The profile** is published with `kyber_pubkey` as zero bytes, the first record and every later one (a real old key in the record being replaced is dropped). The field stays in the record because it is inside the signed part, and Connect 0.1.184 to 0.1.186 and the older apps verify a record by writing it again with that field. Reading still accepts a record that carries a real old key there.
- **No round-3 code in the modules.** `dna_api.c`, `seal_multi_codec.c`, `nodus_client.c` and `nodus_identity.c` are compiled with one switch, `-DQGP_NO_KYBER_R3`, in `scripts/build-nodus-send-wasm.sh`, `scripts/build-nodus-light-wasm.sh`, `scripts/check-nodus-client-wasm.sh` and `connect/tests/CMakeLists.txt`. With it no reference to `qgp_kem1024_*` or `kyber_r3_*` is left, method 2 is refused with an error in both directions, a circuit with algorithm 0 is refused, and `nodus_identity.c` makes, loads and saves no round-3 key (`has_kyber` false, the bytes zero). Without the switch the files behave as before. `qgp_kyber.c` and `kyber_r3_legacy.c` are not in the source lists of the two modules, and both module scripts stop when a symbol `qgp_kem1024_*` or `kyber_r3_*` is defined or referenced in the shipped objects (`no_round3_symbols`, run the same way as the test-entry check). The native tests link the legacy code only where they must make a real old value (`nc_legacy_kyber`, used by `test_nc_seal`); `test_kem_wipe` tests the shared legacy file and stays.
- **Keys.** `nc_keys_t` no longer holds a round-3 key pair and `nc_peer_t` no longer holds the peer's round-3 key.
- **Tests.** `connect/tests/test_nc_wire.c` (L8: the list Seal is method 3; O2: a person without an ML-KEM key is refused with no blob; P1 to P3: the `kyber_pubkey` field), `test_nc_fault_matrix.c` (L10 to L13: a list in the old format is recognised, never opened and written again in the new format, and a list with another method byte or a damaged list is not overwritten; W10: the profile written has zero bytes there; O4 and O5: no key, and a received method 2 entry dropped), `test/connect-session.test.js` (the page stores the contacts of this device again for an old-format list, and says why a message to a person without a key was not sent), `test/connect-ui.test.js` (the module's text and the page's text are one text). The shipped modules are checked by the symbol check of the two build scripts.

## The wallet's node list (unreleased; plan `docs/plans/approved/2026-12-29-wallet-node-list.md`)

Records: `docs/plans/decisions/2026-12-29-wallet-node-list-answers.md`, `2026-12-29-kurultay-63-wallet-node-list-summary.md`, `2026-09-25-web-wallet-nodus-send-transport.md`, `2026-10-16-kurultay-25-summary.md`, `2026-10-02-device-cache-only-when-saved.md`. Node side and function contracts: `nodus/docs/ARCHITECTURE.md` §22, `messenger/docs/functions/ledger.md` §37, `messenger/docs/PROTOCOL.md` "Node addresses request". The web wallet, Nodus Connect and the extension share all of the code below (one release number on each).

- **What changed for the user.** The wallet no longer talks only to the six addresses written into it. It learns the other nodes from the chain, checks that each one belongs to the chain, and connects to any of them. A wallet saved on the device goes on with learned nodes when the built-in ones do not answer, as long as its newest checked block is less than 48 hours old (the time is the block's, not the device's). A wallet that is not saved keeps all of it in memory and begins from the built-in nodes at every opening. A stranger's node now sees the user's internet address together with the wallet address; in Connect two more nodes, drawn at random, see the internet address and which record is asked for. (The texts that say so are the privacy pages and cards, kept apart from this file.)
- **The built-in network is one file.** `shared/networks/nodus-testnet.json` holds the chain id, `clearNumber`, `examinedHeight`, `ownerAddresses` (our owner addresses, so that a learned node of ours counts as ours) and the entries (label, IPv4 `host`, `pin` = the SHA3-512 hash of the node's key, `web` = whether it has a browser entry). `node scripts/gen-networks.mjs` writes from it the generated block of `src/nodus/send-module.js` (`NODUS_SEND_NETWORK`, which the SDK keeps reading, and `NODUS_BUILT_IN`), the chain id and node table of `nodus/tools/nodus_light_checkpoint.h`, and `GENESIS_PIN` / `PERSISTENT_PEERS` of `website/install-node.sh`; `node scripts/gen-networks.mjs --check` changes nothing and exits 1 naming each file that differs. `test/networks-generated.test.js` runs the same functions, so a hand edit of one copy fails. The file needs at least two entries with a browser entry (the light client asks two nodes to agree).
- **One key per address.** Every dial of the main session, the light module and the second session passes exactly one key, the one of that address (`nodus_client_config_t.server_pins` in `crypto/nodus-send-wasm.c` and `crypto/nodus-light-wasm.c`; `nodus/docs/ARCHITECTURE.md` §22.6), so an address named by a stranger cannot be answered by a node whose key belongs to another address. Connect and handshake each wait 4 seconds (`NSW_CONNECT_TIMEOUT_MS`, `NL_NODE_CONNECT_MS`). Without a node list an attempt is made of three built-in browser entries at random (`builtInAddresses`, `src/nodus/send-module.js`).
- **The node book** (`src/nodus/node-book.js`). The entry nodes are never removed. An attempt takes three addresses: two at random out of all good nodes and entry nodes, not from the same /16 network, then one entry node; during the attack lock only entry nodes. Learned nodes come from the chain: validators (a key is added only when it is a key of the validator set the light client verified: `nodus_light_root_valset_pin`), storage nodes (proven member rows and set headers, the newest set only) and their owners (proven registry rows), with addresses from `dnac_node_addrs` asked at two nodes. Only public IPv4 addresses are kept (`isPublicIPv4`). At most 3 untested nodes are tested per opening until 12 learned nodes are known good (`GOOD_TARGET`); a learned node is in an attempt only after it was tested (right key, right chain, tip near ours). At most 64 learned nodes are kept; an entry is deleted 14 days after the block that last proved it; a node proven wrong, and an address that failed, are left for 7 days; the list is refreshed once in 24 hours of use and when fewer than 4 good learned nodes are left. Every time in the book is the time of a block the light client verified; nothing reads the device's clock. Opening is not slower: an attempt answers from memory and the light module is not even loaded before the wallet is connected.
- **The light module.** `crypto/nodus-light-wasm.c`, built by `scripts/build-nodus-light-wasm.sh` into `src/nodus/light-module.js` and `src/nodus/light.wasm` (Emscripten 6.0.10, Asyncify, memory 16 MiB to 256 MiB), separate from `send.wasm` so that code that reads strangers' data shares no memory with the wallet's key. It holds no key of the wallet: its sessions use one throw-away identity made inside it. It compiles the light client of the C tree (`shared/dnac/cmt_light_*`, unchanged), `nodus_light_provider.c`, `nodus_light_root.c` and `nodus_state_check.c`. `build-nodus-light-wasm.sh` makes the shipped module; `build-nodus-light-wasm.sh test <folder>` (a folder outside `web-wallet/`) makes the test module with a scripted provider, which cannot be linked into the shipped one (a build check looks for every test symbol). The extension loads it only from the package (`extension/PACKAGING.md`).
- **The store.** `src/nodus/light-store.js`: the IndexedDB database `nodus-light-v1-<chain id>` (stores `blocks`, `records`, `meta`, `lists`), the same on all three surfaces; each surface (wallet site, Connect site, extension) is a separate storage with its own list, its own 48 hours and its own lock. A write is reported done only when the transaction is complete. Not encrypted (public chain data and the list). A wallet that is not saved uses the same functions over memory; deleting the saved wallet deletes the store. One light client per store: a Web Lock named `nodus.light.<chain id>` is held while the module lives; a second tab reads the stored list and the newest trusted block and runs no light client. `readStoredLock` reads the attack lock without the module, before every dial of a learned node, a reconnect included.
- **What the light client keeps and asks.** 8 blocks; the newest height is the primary's word and the block asked is the one two below it; providers in a fixed order (an entry node as primary, a second entry node and, when one is known, a learned node as witnesses); while a witness's wait (30 seconds) is open the same height is asked again and the module is not freed. The starting block is asked of entry nodes (the module opens several instances side by side for it); at least two different nodes must answer, all with the same hash (`nodus_light_root_tally_*`), and its time must be less than 48 hours old and less than 10 seconds ahead of the device's clock. A node proves its newest height, and that state stands in the header of the block after it, so a fresh proof can be checked only when the next block is made (seconds later, up to a minute on a quiet chain): the list refresh asks everything at once (member rows, set headers, settings, and for each group of up to 128 members a proof with its registry rows, so a set of 1024 needs eight), keeps the answers in the module and waits up to 75 seconds for that one block (`nextBlockMade`, `nl_refresh_list`; 20 seconds while a payment is being built), and a new coin's proof waits as long (`COIN_WAIT_MS`).
- **Notices.** `src/nodus/update-notice.js`: a box "Nodus nodes" in Device & settings (node in use with "came with the wallet" or "learned from the chain", nodes known, last checked block and its time) and the notices for no starting block (sending waits), starting blocks that disagree, two signed histories (locked), a wrong device clock, "The network could not be checked right now." and "Update your wallet." (shown only when an entry node names newer rules; a learned node alone cannot cause it). The extension uses the same file.
- **What is proven now** (`src/nodus/coin-proofs.js`, `proven-names.js`, `src/adapters/nodus.js`, `src/activity*.js`): the height that releases a held coin and "expired" come only from a verified height and a proof; a sent payment is final ("Payment made: checked.") only when a coin it created is proven with all fields of its leaf; it is called "Not carried out" only when, at or after its expiry, the very coin it was built with is proven to be still there (the record keeps the first 128 bits of the id of the transaction that made each input that was proven before the payment left the wallet, `origins`, `inputState`: the chain lets the id of a spent coin come back, so an id alone says nothing); anything else ends as "could not be checked", and then every input whose id is there can be used again; it is sent again to another validator over the second session when all its coins are still there; a chain name and an address's name are proven (leg 4) before they are shown as a name; a new incoming coin is proven before it counts as received and the balance shows unproven coins apart as "being checked"; the gas price is the proven one, or an entry node's marked "reported by one node"; the expiry of a new payment is built from a verified height, or an entry node's marked "reported by one node" (such a payment is not sent again by itself). Signed bytes are kept in `send.wasm` under the payment's intent id (at most 64) and are never handed back to the page. **The module lives as long as the wallet is open:** a client that lost its connection, or that leaves a node which gave a false answer, closes its session and connects again itself (`connectAgain` in `src/app.js` and `extension/src/background/nodus.js`, `client.disconnect()`, event `nodusLeaving`), so a payment that was swallowed or lost with its node can still be sent again; Messages stays open meanwhile. Only a client that locked itself (a call that never returned, a node of another chain) is replaced by a new one, and then a payment not yet carried out ends at its expiry with its coins free. A node that names another height or fee price than the proven one is left, and nothing is built. A proof counts only when its height is at most 30 blocks below the newest height verified before the question (`PROOF_WINDOW_BLOCKS`).
- **Connect's second opinion** (`src/connect/second-nodes.js`). Before Connect creates a first profile, contact list or group record, and after it stored one, two nodes other than the connected one, drawn at random with different owners, are asked over one-key sessions with a throw-away key. Both say "empty": create; one has the record: create nothing. A node that does not answer within 8 seconds is replaced; after 6 nodes that gave no answer, or 30 seconds, or when none is left, two of ours take the missing places. "Saved" is shown only when both drawn nodes return the record; "not found" three times within 60 seconds at one node means it is not drawn again in that opening, the connected node is left, and the record is stored again through the next one before it is read back at a new draw, also when that node shows it (`storeDue` in `src/connect/ui/messages.js`; `nc_own_set` 2 and `nc_group_put` `first` 3 in `connect/nc_wasm.c`); after two such rounds two of ours read it back.
- **The release instruction: clear number and examined height.** When the light client finds two signed histories it locks (K25-10) and only a new wallet version ends the lock, and only if the case was examined. `clearNumber` is 0 until a first examination; `examinedHeight` is the highest block for which we have looked into such cases. On start, while the wallet holds the Web Lock and before it asks any node, `light.js` compares the number of the build with the one the store has seen: if the build's number is higher and every uncleared record's conflicting block is at or below `examinedHeight`, the library's clear runs and the number is written in the same IndexedDB transaction (`nl_try_clear`); otherwise nothing is cleared and the wallet stays locked, so a release that is not the one made after the examination never lifts a lock. After a clear the list of learned nodes is emptied and learned again. **To release after an examination:** raise `clearNumber` by one and set `examinedHeight` to the highest conflicting block that was examined, both in `shared/networks/nodus-testnet.json`, run `node scripts/gen-networks.mjs`, and build all three surfaces from that commit. **For every other release leave both values as they are.** A new store begins with the number of its build, and a store that is not locked has its number raised to the build's, so an attack that an older version records afterwards stays locked until the next release.
- **Tests.** `node --test test/*.test.js` runs `node-book.test.js`, `node-book-draw.test.js`, `networks-generated.test.js`, `nodus-light-*.test.js` (module, codes, store, lock, open, proof, next block, slots, attack, close, corrections, reader), `nodus-coin-proofs.test.js`, `nodus-false-proof.test.js`, `nodus-proven-names.test.js`, `nodus-send-dial.test.js`, `nodus-w2-*.test.js`, `connect-second-nodes.test.js`, `connect-first-record.test.js`, `connect-groups-first.test.js` and `connect-cards-proven.test.js`; some need the test module of `build-nodus-light-wasm.sh test <folder>`. Browser: `test/browser-nodus-light.js` (the store and the Web Lock in Chromium, a killed browser) and `test/browser-node-list.js` (the three surfaces against a real seven-node network with an eighth node outside the validators, brought up by `nodus/tests/integration/stagef/tests/test_wallet_node_list.sh`; each part prints PASS, FAIL or NOT COVERED).

## Implemented

- **MM-Dex BUGS fix round (0.1.132, 2026-10-23; wallet site and Nodus Connect).** Operator answers: "İkinci tur: hepsini düzelt", "\"Listede yok\" kuralını kaldır", "Şimdi merge et". (1) *W-24, quarantined Activity records:* a quarantined record keeps its well-formed hash and expiry height; its coin lock is released ONLY when the chain tip is past the record's own validated expiry (or when the user discards the unreadable history) — absence from a coin listing never releases (a lagging node does not list a coin created after its tip); a record without a valid expiry stays locked; records are released one by one (an expired record no longer unlocks the coins of a later record with the same inputs); `coinView` returns only a strict positive `{ tip }`; the reconcile read has its own timer paced with `performance.now()` and a never-read sentinel, so a wall-clock change cannot stall it. (2) *W-25:* `isClaimRow` also requires the NODUS symbol, no `tokenId` and a payment to the wallet's own address, so a token or forged row no longer escapes the coin lock. (3) *W-26:* the faucet poll uses `performance.now()`, clips each sleep to the time left and ends it at once on abort or stop. (4) The module carries the client library's strict utxo-listing decoder (nodus 0.26.26, C-11): a node reply without `tid` or `count` is refused. Module: `src/nodus/send.wasm` sha256 `fe1eaf5414ade27e104b15946474b566701e30241368328c8cd4cd1707a13b65` (rebuilt by the orchestrator from the merged tree), `send.js` `ae94c830…` unchanged. Tests: `test/nodus-bugs-w24-w26.test.js`; ORCHESTRATOR: `npm test` 608 = 607 pass / 0 fail / 1 skip (the 0.1.111 compatibility build) with the parity and native-vector builds, 0 build warnings. Independent read by GPT-6.1-Sol (3 rounds). Open: BUGS W-27, W-28, W-29 (quarantine edge cases the wallet itself would have to write). Not covered: the DOM wiring of the reconcile timer in `src/app.js`; the module against a live node.
- **Connect shows and sends the test token tUSDT, and "Get testnet coins" (0.1.131, 2026-10-22, MM-Dex package B; wallet site and Nodus Connect; testnet only).** Module rebuilt by the orchestrator from the merged tree (packages B + C — C's `dnac_fee_info` decoder is compiled into it): `src/nodus/send.wasm` sha256 `5f7793d490c2bf7a0ddd166aefa60fad07d4f27840e70dd4dee66630dc1b4454` (package B's own build without C was `c3826014…`), `send.js` `ae94c830…` unchanged; `npm test` 596 pass / 0 fail / 1 skip (the 0.1.111 compatibility build) with the parity and native-vector builds of that tree. Operator answers of 2026-10-22 (decision `docs/plans/decisions/2026-10-22-testnet-test-tokens-faucet-dex.md`): which tokens the wallet shows — **"Yalnız tUSDT"** (only tUSDT; chain symbols are not unique, only the token id is); its decimals — **"6"**; metadata unreadable or not equal to the pin — **"tUSDT'yi kapat"** (tUSDT shows "unavailable right now" and cannot be sent); where the faucet lives — **"Cüzdanın içinde"** (a "Get testnet coins" action inside the wallet, no separate site); vault names in the first faucet screen — **"İlk sürümde yok"**; tUSDT was created in block 305991 (token id `7142460f…7b7c3b50`, name "Test USDT", symbol "tUSDT", 6 decimals, supply 10^12 raw). Spec: `docs/plans/2026-10-22-connect-native-tokens-design.md` §6 (rev 3, which overrides §1; fixes the Kurultay #39 findings) and `docs/plans/2026-10-22-testnet-faucet-design.md` §6 item 11. Builds on package A (the node's `dnac_utxo` token filter, `nodus_client_dnac_utxo_token`; the shared builder's pre-sign check and token / two-asset shapes). **What changed.** (1) *Asset identity at every hop:* the send form's asset is `{ chain: 'nodus', tokenId }` (128 hex, all zero = NODUS; the NODUS `<option>`'s VALUE is the token id, never the symbol) and it is REQUIRED through `src/app.js` → `src/wallet.js` `prepareTransfer` (which used to drop the asset) → `src/adapters/nodus.js` `prepare()` → `src/nodus/send-module.js` → the C module → the decoded result → Review → Activity; no hop defaults to native, a missing or malformed id refuses before any module call, and `prepare()` refuses when the decoded token differs from the requested one. (2) *The pins live in ONE place, the C module* (`crypto/nodus-send-wasm.c` `NSW_PINS`, exported as `nsw_pin_*`; `client.tokenPins()` in JS); `src/nodus/network.js` carries no token — the NODUS network's `tokens` are the module's pins while the connection is ready (`nodusNetworkFor(ready, { tokens })`). (3) *Coin kinds come from the module's own listing:* `nsw_list` keeps the native coins (since the verifier round below: the strict token-filtered call with the all-zero id) and adds each verified pin's coins through one `nodus_client_dnac_utxo_token` call per token (the node's 100-coin cap is per token); `nsw_req_add_coin` takes a coin's kind from the LAST listing — JS never names one; token coins are kept in a separate table, so staking, names, HF-6 and the EVM funding (which read only the native table) can never see one, and the NODUS build and the EVM funding refuse a request that names a token coin. A node that ignores the filter (client rc -3) leaves that token "coin list unavailable"; a mixed list is never built. `list()` keeps `coins` = the NATIVE coins exactly as before and adds `tokenCoins` / `tokens`. (4) *Token build:* new `nsw_token_build_and_sign` — the shared builder's token-only shape; the read-back requires out[0] = (recipient, amount, the pinned token), every other output owned by this wallet and at most one token change and one native change, Σ token inputs = amount + token change, Σ native inputs = fee + native change; two shortfall texts: "Not enough tUSDT." and "Not enough NODUS for the network fee."; the NODUS build is the same function with the pin set to native and signs byte-identical envelopes (the existing parity vectors are unchanged). (5) *Metadata check at every connection:* the module reads `dnac_token_info` for each pin at connect (and again after a reconnect to another pinned node, and inside every token build); an unreadable answer, or any of id / name / symbol / decimals different, an all-zero id or decimals above 18, makes that token unavailable for the session — it never fails the connection. (6) *Balance:* `nsw_balance` reports one row per pinned token (`balance()` keeps `total` / `spendable` and adds `tokens`); a node that refuses the answer (more than 256 token kinds on the address) is "balance unavailable", never zero; the portfolio shows a tUSDT row under the NODUS network (an unavailable token reads "Unavailable right now"). (7) *Activity:* a token send's record carries `tokenId` through record / save / reload; a row without one is a native row; a row whose tokenId is not pinned any more is KEPT with its locked inputs and shown "unknown token"; one token row never costs the file; a native row's saved format is unchanged. (8) *Display:* incoming history shows pinned tokens with symbol + 6 decimals (fees stay NODUS); the Review rows are amount (tUSDT), network fee (NODUS, decoded), tUSDT change back to you, NODUS change back to you; a token send does NOT raise the chat payment card (`nodusSent`) in v1. (9) *"Get testnet coins":* a button under the NODUS asset, shown only while the module reports the testnet chain (`client.chainId` equals the testnet's `a48d1a78…6114`; never on another chain) for the connected identity; it sends this wallet's own personal address — `POST /faucet/claim {"address": <128 hex>}` on the page's own origin (EU-6 forwards `/faucet/` to the faucet host; the HTTP API is the one of the MM-Dex build plan, package C), shows the returned state and message, polls `GET /faucet/claim/<claim_id>` up to 20 times 3 s apart until a final state (confirmed / expired / refused / unknown / paused) and reads the balance again after a confirmed claim; a claim not final by then reads "Pending — check again later", never "failed". The portfolio's per-network action is now one per id (NODUS has "Claim your allocation" and "Get testnet coins"). **Module:** `src/nodus/send.wasm` sha256 `c3826014c4b889fdb1a2a624dbc6ad15e9bd20dd5997dbda5a5179ce2fc00eb4` (after the verifier round below), `src/nodus/send.js` sha256 `ae94c8305e60b74f1677bc328f28d8de8ea1825847bfbc13eff36d8a3dd063df` (rebuilt by `scripts/build-nodus-send-wasm.sh`; new exports `nsw_pin_*`, `nsw_token_build_and_sign`, `nsw_built_token`, `nsw_built_token_change`, `nsw_list_tok_*`, `nsw_list_pin_*`, `nsw_bal_pin_*`; parity-only `nsw_test_req_add_token_coin`, `nsw_test_token_offline_build`, `nsw_test_set_listing`, `nsw_test_pin_info`; the native vector `crypto/nodus-send-native-vector.c` gains a `token` mode). **Tests (written, not run by the builder; the orchestrator runs them):** `test/nodus-send-wasm.test.js` — the shipped exports, the pin table, TEST wasm == native vector byte for byte for a token send (parity, skipped without `NODUS_SEND_PARITY_OUT` and `NODUS_SEND_VECTOR_BIN`), the module's refusals (a token that is not pinned, too little token, too little NODUS for the fee, a token coin on the NODUS build, a duplicate coin, the -3 node, a busy node, an unknown coin, a coin of a foreign token) and the metadata comparison; `test/nodus-tokens.test.js` — the application path through `prepareTransfer` for tUSDT and NODUS, the missing / foreign identity, unavailable / unpinned tokens, the decoded-token mismatch, shortfalls, balances, the network's token list, Activity save / reload with legacy and unknown-token rows, history formatting, and the faucet button flow with a fake `fetch`; `test/nodus-mock-module.js` models the token group. The existing tests that call `prepareTransfer` / `prepare` for NODUS now pass the asset identity. **Not covered:** the real module against a node (no node here; the token read-back's mismatch branches cannot be driven because the shared builder never emits a wrong envelope — the shared builder's own pre-sign check covers them, package A); the DOM wiring in `src/app.js` (asset `<option>` values, the faucet button, the `nodusSent` gate, the "unknown token" Activity text) — no unit seam, the browser suites were not updated or run; the faucet service itself (package C) and the EU-6 forwarding (package D). **How it can lie:** the mock models the module's rules, it does not run them; a parity pass proves the two builds agree, not that a node accepts the envelope; one node's balance, coin list and token metadata are trusted for DISPLAY (the signature is guarded by the read-back); a faucet answer is shown as the service says it; a wallet saved after a token send cannot be read by an older build (its Activity validation refuses a NODUS row with another symbol). **Known limit:** `nsw_stake_core` / `nsw_hf6_core` / `nsw_name_core` have no explicit token-coin refusal of their own (the named builders belong to another session); they cannot receive one only because token coins live in a separate table. Mainnet has no tUSDT ("hiçbir zaman mainnet'te USDT gibi bir şeyimiz olmayacak"): the pin table is compiled in unconditionally — nothing selects a table per chain; against a chain without this token the metadata check marks tUSDT unavailable (a row "Unavailable right now", a disabled option, not sendable), and only the faucet button is gated by the chain id. Dropping the pin for a mainnet build is NOT done here. Also: `nsw_session_ok` (used by the staking, HF-6, vault and Messages paths) now re-reads the pinned tokens' metadata — one extra round trip — on its reconnect-to-another-node branch.
- **MM-Dex package B, verifier round (0.1.131; operator 2026-10-22: "Hepsini düzelt").** Nine findings of the independent read of the tUSDT / faucet change, all fixed: (1) *the NODUS coin list can no longer take a token coin as native:* `nsw_list` reads the native coins with the STRICT token-filtered call (`nodus_client_dnac_utxo_token`, all-zero id — every coin must carry a 64-byte `tid`, a coin of another token or a node that ignores `tok` gives "coin list unavailable", never a fallback to the unfiltered call), and the vault listing's decoder (`dnac_msig_utxo`, `nodus/src/client/nodus_client.c`) requires a present 64-byte `tid` on every entry; (2) *token metadata is decoded strictly* (`nodus_client_dnac_token_info`: every field once, name ≤ 32 / symbol ≤ 8 bytes without an embedded NUL, decimals ≤ 18 before the narrowing, the returned id equal to the asked one; wire decimals 262 used to become 6); (3) *metadata lifecycle:* the pins are re-read on EVERY new connection (a fresh session token, also a reconnect to the same server), a failure is latched for that connection (a later build never turns it back), and the Send panel's asset options follow the module's current answer (`src/app.js` `syncNodusPins`, after every balance read and every prepare); (4) an unavailable token's portfolio row offers Receive only (`holdingActions`), and a Send started from a row whose asset cannot be selected stops with "unavailable right now" instead of silently selecting NODUS; (5) *faucet:* every request has an AbortController with a per-request (10 s, body included) and a total (90 s) deadline, a 4096-byte body limit checked before parsing, an abort when the wallet closes, and a POST whose answer is lost shows "Pending — check again later", never "failed"; (6) *Activity:* a malformed NODUS row is quarantined (left out of the list, recorded, its coin reservation kept held and written back on every save, "discard" frees it) instead of rejecting every row; a row whose reservation cannot be recovered still rejects the file as before; (7) faucet requests are `mode: 'same-origin'`, `redirect: 'error'`; (8) the NODUS hop carries the explicit all-zero token id (`buildAndSign({ tokenId })` is required, the module's `nsw_token_build_and_sign` reads it as the unchanged native build — no envelope byte changes); (9) the test-only `nsw_test_pin_info` refuses NULL pointers. Module: `src/nodus/send.wasm` sha256 `c3826014c4b889fdb1a2a624dbc6ad15e9bd20dd5997dbda5a5179ce2fc00eb4`, `src/nodus/send.js` sha256 `ae94c8305e60b74f1677bc328f28d8de8ea1825847bfbc13eff36d8a3dd063df` (unchanged; the parity-only export `nsw_test_pin_latched` is new). Tests (written, not run by the builder): `test/nodus-package-b-fixes.test.js` (findings 4-8 and the mock hop), additions in `test/nodus-send-wasm.test.js` (findings 3, 8, 9), updated `test/nodus-tokens.test.js` / `test/nodus-send.test.js`, and `nodus/tests/test_token_info_decode.c` (findings 1 and 2, the C decoders). **Not covered:** the reconnect re-check and the strict native listing run inside the C module over a live session (no node here; the decoders are covered by the nodus test); the DOM wiring of `syncNodusPins` and the Send-stop message in `src/app.js` have no unit seam. **Regressions of that round, fixed (operator 2026-10-22: "Kritikleri düzelt, gerisi BUGS"):** an unavailable selected token stays selected with Review off and "tUSDT is unavailable right now — choose another asset" (never switched to NODUS); "discard" removes only the quarantined records (`serializeWithoutQuarantined`), valid rows and their reservations stay; a pin-availability update no longer aborts the balance read that triggered it (`setNetwork` `keepRead`) and Send follows the current pins (`holdingActions`).
- **HF-8: a delegation or a witness bond without a chain name is refused before anything is signed (0.1.130, 2026-10-22; wallet site and Nodus Connect).** Decision `docs/plans/decisions/2026-10-21-hf8-activation.md` and its rev 3 amendment (the same chain_config param 17, DELEGATE_NAME_REQUIRED, also requires the STAKER's name for a generation-4 STAKE); exemption rule decision `2026-10-09-kurultay-16-hf6-storage-summary.md` D3. HF-8 is active on the testnet since block 300722. Until now the page built and signed such a transaction and the chain refused it. Now `nsw_stake_build` (DELEGATE) and `nsw_hf6_build` (STAKE, "Become a witness") in `crypto/nodus-send-wasm.c` run one shared check, `nsw_name_precheck`, after the network-fee read and before the build — the rule of nodus-cli's "HF-8 pre-check" (`nodus/tools/nodus-cli.c`). The module asks the node whether the rule is in force at tip + 1 (`nodus_client_dnac_delegate_name_rule`, dnac_fee_info "delegate_name_required"); three states: **on** — the check below runs; **off** — nothing is checked; **unknown** (an older node that does not report the key) — nothing is checked and the node decides (never read as off, never as a refusal). A failed query refuses ("Could not check whether delegating / becoming a witness needs a chain name (rc=N). Nothing was built."; a busy node gives the busy text). With the rule on, a DELEGATE is exempt when this wallet owns the chosen witness — generation 4: this wallet's fingerprint equals the witness row's owner (D3); below generation 4: this wallet's key equals the witness's key; a generation-4 STAKE has no exemption (the staker is this wallet, never the node's key). Not exempt → the module asks the node for this wallet's committed chain name (`nodus_client_dnac_name_of`); a failed read refuses ("Could not check whether this wallet has a chain name (rc=N). Nothing was built."); no name → the user sees "Delegating needs a chain name for this wallet. Register a name first, wait until it is in a block, then delegate again. Nothing was built." or "Becoming a witness needs a chain name for this wallet. Register a name first, wait until it is in a block, then try again. Nothing was built." **Not checked:** UNDELEGATE, a STAKE below generation 4, storage register / exit, stop being a witness, and the offline builds (`nsw_stake_offline_build`, `nsw_hf6_offline_build` — no node to ask). One node's committed name index is trusted for the answer (decision `2026-10-02-onchain-names.md` item 9, accepted risk); a name registered but not yet in a block reads as no name. **Tests:** none written — both inputs are node answers read inside the C module over its session, and no test here reaches that path: the `.wasm` tests drive the offline builds only and `test/nodus-mock-module.js` replaces the whole C module; a test-only export would need the build script. Nothing run by the builder. The shipped `src/nodus/send.wasm` / `send.js` are rebuilt from this source by `npm run build:nodus-send`. Module: `src/nodus/send.wasm` sha256 `f01eef298ce525292f282f89163c453a517043b7c9441caa7ed6e1cd5e71a12a` (`send.js` unchanged, `c59f274f…`). Evidence (orchestrator, 2026-10-22): `npm test` 551 pass / 0 fail / 1 skip (the 0.1.111 compatibility build) with the parity and native-vector builds of this tree; the ten browser suites (`test:browser`, `test:security`, `test:roles`, `test:portfolio`, `test:ixios`, `test:vaults`, `test:messages`, `test:requests`, `test:queue`, `test:state`) pass; independent read-only verification of the change by GPT-6.1-Sol, 7/7 claims confirmed. Live testnet trial (tip 305764): a freshly generated wallet with no chain name asked this module for a DELEGATE to a Foundation witness; `stakeBuild` was refused with the "Delegating needs a chain name …" text and nothing was built, signed or sent. **Not tried live:** the generation-4 STAKE refusal ("Become a witness") and the exempt path (a witness owner delegating to its own witness).

- **Update notice: the page says when it is out of date (0.1.129, 2026-10-20; wallet site and Nodus Connect).** Operator 2026-10-20: an app that needs an update must say so from inside the app; design `docs/plans/2026-10-20-update-required-warning-design.md` §1 B (package U3; needs nodus with U1, whose `dnac_ruleset_info` adds `ng` / `nh` — the generation a committed, not yet effective switch moves to and its height). Until 0.1.128 the page said "This page is out of date … Reload the page" only when a transaction was BUILT, and nothing before a switch. Now, after every successful connection (the first and each reconnect, `src/app.js` `connectNodus` → `refreshUpdateNotice`), the module reports its compatibility with the node's answer and a banner at the top of the page follows (`src/nodus/update-notice.js`; both sites run `src/app.js`): **out of date** (the network already runs a generation above the newest this module carries) — "This page is out of date: the Nodus network now uses newer rules (generation N). Reload the page to get the current version." with a Reload button, not dismissible; **upgrade ahead** (a switch to such a generation is committed above the tip) — "A Nodus network upgrade happens at block H (in about B blocks). This page will need to be reloaded after the update is published.", dismissible (a dismissed switch, same generation and height, is not shown again in this page's life), no Reload button. A details line under each gives the generations, the block and the newest generation this page supports. The decision is the C client library's `nodus_ruleset_compat` (the rule the CLI and nodus-light use) with `nodus_v2_pins_generation_count()` as the maximum, not a JavaScript copy: `nsw_select_generation` (`crypto/nodus-send-wasm.c`) keeps it from every answer it reads, BEFORE the tuple match, so it stays readable when `nsw_ruleset_info` refuses because no pinned generation matches, and `nsw_ruleset_info` clears it first, so a call refused before the query (locked, busy, no session) never reads an earlier answer; the new synchronous export `nsw_ri_compat_json` reads it (`{"outcome","gen","ng","nh","tip","max"}`), `rulesetCompat()` (`src/nodus/send-module.js`, optional in `src/nodus/client.js`) hands it over and `parseRulesetCompat` (`src/adapters/nodus.js`) checks it. The build-time refusal and the generation choice are unchanged: the notice never changes what is built or signed. A failed check changes nothing shown and goes to the session log. English only, like the rest of the page (the web wallet has no translations; the design's "11 languages" is the Flutter app's). Module: `src/nodus/send.wasm` sha256 `a9c20d9b7e6009359a16215fb62e91166576686aeddbdd05313dfe1ab395fe28`, `src/nodus/send.js` sha256 `c59f274ff7dd44558e99fdfe58640ba8448fc02247196239c7781295a9365d5b` (the export list changed; `scripts/build-nodus-send-wasm.sh` adds `nsw_ri_compat_json` and the parity-only `nsw_test_ri_compat`). Tests (written; run by the orchestrator): `test/update-notice.test.js` — the parse (accepted / refused shapes), the notice decision and texts for 0 / 1 / 2, the banner on a fake document (Reload only when out of date, Dismiss only before a switch, a dismissed switch stays hidden, another one shows, out of date is never hidden), the client with and without `rulesetCompat`, and with `NODUS_SEND_PARITY_OUT` the module's C rule for the boundary cases (2 checked first; a switch at or below the tip, or to a generation the module carries, is 0); `test/nodus-send-wasm.test.js` lists `nsw_ri_compat_json` among the shipped exports. **Not covered:** the banner inside the two real pages — the browser suites load the real module and no fake-module hook reaches `src/app.js`; the real module's network path (no node). **How it can lie:** the answer is one node's (design §3) — a dishonest node can show a false notice or hide a true one; a hidden one costs what today costs (the build is refused after the switch). A reconnect the module makes by itself inside its keepalive (same client, no new `connectNodus`) does not re-check; the next connection does.
- **HF-7: the NODUS module knows rule-set generation 5 (0.1.128, 2026-10-20; wallet site and Nodus Connect).** The chain switched to generation 5 at block 282684 (HF-7, nodus 0.26.17). The module picks the generation whose (SYSTEM, CORE) tuple equals the node's (`nsw_gen_match`, `crypto/nodus-send-wasm.c`) from the pins compiled in; 0.1.127's module carried generations 1-4 only, so from 282684 it matched none and could not build a NODUS send, stake or name transaction. The module is rebuilt from main (`nodus/include/nodus/nodus_ruleset_pins.h` regenerated in nodus 0.26.17: generation 5 = SYSTEM v11 `bbd0a18d…` / CORE v10 `ff06f682…`, equal to the independent oracle `shared/dnac/tests/hf7_vote_oracle.py`). No JavaScript change: every generation test in the wallet is `>=`, and the module's transaction expiry (tip + 90) lies inside HF-7's 720-block window and the nodes' 100-block mempool window. Module: `src/nodus/send.wasm` sha256 `fca26f5d587ec59aff2b47b0047336416a693a0e64a588cb0c63794c9688e6bc` (`send.js` unchanged). Evidence: `npm test` 546 pass / 0 fail / 1 skip (the 0.1.111 compatibility build) with the parity and native-vector builds of this tree; the parity module's pinned tuple for generation 5 is SYSTEM v11 `bbd0a18d…` / CORE v10.
- **Nodus page: "My registered nodes" (0.1.127, 2026-10-15).** Operator: the third row of the Nodus page becomes "My registered nodes" and shows every node this wallet owns. The row (`data-role="nodes"`, screen `nodes` — was "Your witnesses" / `witnesses`) opens one screen with the "Your witnesses" card (Stop being a witness) and the "Your storage nodes" card (Leave), which until 0.1.126 sat above the consent flow on "Become a storage node"; that screen now shows the consent flow only and reads no list. `SCREEN_LISTS` (`src/nodus-roles.js`) says which lists each screen reads (witness: the witness list for the node-key check; nodes: both; home / storage: none). On the combined screen only one Review is open at a time: while the Leave Review is open the witnesses card is hidden, and the other way round (each card returns `[]` while the other kind's Review is prepared, the rule `consentFlow` already followed). After a submission the screen stays "My registered nodes" (`confirmPrepared` → `goto(screen, …)`). The consent request-code flow is unchanged. Tests: `test/nodus-roles.test.js` pins `SCREEN_LISTS`; `test/browser-nodus-roles.js` checks the three home rows and the new row's text, no list on "Become a storage node", both cards on the new screen, Leave and Stop with their Reviews and records from it, and that the screen survives a submission (card titles are compared with `allTextContents`, since the CSS upper-cases them). **How it can lie:** the browser test's "no list on Become a storage node" is a timing check after the check lines render — the `SCREEN_LISTS` unit test is the deterministic pin; the client is an in-memory fake.

- **Groups: a group change and the message it sends are kept in ONE save (0.1.126, 2026-10-14; Nodus Connect only).** BUGS W-16, remaining half; P7 design `docs/plans/2026-10-13-connect-core-p7-state-design.md` §2.6 "one commit per transition". Until 0.1.125 Join saved the group as "accepting" and THEN kept the accept message in a second save; a tab closed (or a crash) between the two left "Joining… waiting for the owner" for good, with nothing ever sent. The same save-then-send shape was in invite, leave and the owner's welcome. Now each of the four keeps the group record AND its 1:1 control message in the same `store.save` (`src/connect/groups/engine.js` `commit` `direct`): Messages prepares the message without keeping it (`prepareControl`, `src/connect/ui/messages.js`; it throws — and nothing is saved — when Messages is closed, the page is offline or the contact's messaging is not ready), the group's save keeps both, and only then is the message handed to the 1:1 outbox (`controlKept`), which publishes it now and again after a reload until delivered (`openLocal` `hasUndelivered`). An accept that cannot be prepared commits nothing: the invitation stays and Join works again ("Could not send — try again."); 0.1.125's put-the-invitation-back step is removed. An invite that cannot be prepared records no pending invite; a leave that cannot be prepared changes nothing; a welcome that cannot be prepared stays queued for the next check. Not done: the incoming half of §2.6 (a received control message and the group change it causes are still two saves, `messages.js` group `onDirect` then `persist`); a crash between them makes the next check deliver the message again, and every handler ignores a repeat (`onInvite` same id, `onAccept` consumed invite, `onWelcome` only while accepting, `onLeave` deduplicated). Tests (run by the orchestrator): `test/connect-groups.test.js` — accept / invite / leave / welcome each make exactly one save holding the group record and the control message; a crash after that save leaves the message kept and undelivered for the outbox, and the reloaded member is still "accepting" until the republished accept brings the welcome; a message that cannot be prepared saves nothing.
- **Groups: a failed Join no longer sticks at "Joining…"; left records are deleted from the device (0.1.125, 2026-10-14; Nodus Connect only).** Two LOW records of `BUGS.md`, both device-local.
  - **W-16 — an accept that could not be sent.** Join (`src/connect/groups/engine.js` `acceptInvite`) saves the group as "accepting" and then hands the accept to Messages (`sendControl`, `src/connect/ui/messages.js`), which keeps it on the device and publishes it. When it could NOT be kept — offline, the inviting contact's messaging not ready yet, or the device save failing — nothing was ever sent, nothing resent it, and the member saw "Joining… waiting for the owner" for good. Now the record goes back to the same invitation in one save (same record shape, same invite) and the screen says "Could not send — try again."; Join is offered again. An accept that WAS kept is unchanged: the 1:1 outbox publishes and republishes it. A newer invitation that arrived meanwhile is not overwritten. Not done: the P7 design's §2.6 form (the transition and its control message in ONE commit), which would also cover a tab closed between the two steps.
  - **W-18 — reachability deletes** (P7 design `docs/plans/2026-10-13-connect-core-p7-state-design.md` §2.3 item 2, deferred to this stage by rev 2.2 item 4). A saved wallet's history kept the records of a forgotten profile (`p…`), a dropped vault (`v…`), a forgotten group (`g…`) with its key versions (`k…`), and the packet pieces of a finished key change (`x…`) for ever. Now every save (`src/connect/store.js` `save`, the same transaction that already deletes known-ID records) also deletes the held records nothing reachable from the CURRENT index points to (`unreachableRecords`): a profile when no `profileCache` entry names it, a vault when the vault list no longer has it, a group record when the group index no longer has it; a key version or packet piece when no indexed group record lists it (`keyIds`, and while a change is staged its key and pieces). Every key version a group lists is kept — groups keep every old key (decision 14) — so a key rotation deletes only its pieces. Never deleted: anything in the one-time v1 → v2 migration commit (§2.2 item 5 — leftovers go with the first save after it); anything in a session whose open could not read every held record; any key version or piece while an indexed group record cannot be read or checked (fail safe = keep); a record the same save writes. A group the member LEFT stays indexed (it keeps the owner pin for a later invitation), so its record and keys stay. Decision 14 (a saved wallet keeps ALL old key versions): a group's key version record is deleted only once the group's id itself has left the index — a key version a rebuilt group record no longer lists is kept while the group is indexed — and a new invitation to a group this device already knows (left, removed, a refused join) carries the old record's key version list forward (`engine.js` `onInvite`). Those earlier versions are inert: every use of a key is of the newest held version, of the buckets read (never below the version this membership joined at), or of the catch-up walk above it; an earlier membership's unsent message is not published under its old key (`publishPending` skips versions below `first`, as it did when that key was not held).
  - Test (written; run by the orchestrator): `test/connect-groups.test.js` — a failed send puts the invitation back (saved), Join then works and the accept goes out; a newer invitation that arrived meanwhile stands. `test/connect-store.test.js` — forgetting a profile / dropping a vault deletes exactly its record; a staged rotation keeps its pieces, the finished one deletes exactly them and keeps both key versions; forgetting a group deletes its record and keys and not another group's; a group record rebuilt for the same group without its old key versions keeps them until the group leaves the index; leave → re-invite → re-join keeps every earlier key version record and publishes nothing under it after a reload (`test/connect-groups.test.js`); a migration commit deletes nothing and the next save deletes the orphans; a record that did not open at the open stops every delete of that session; the pure rule's fail-safe cases.
- **A NODUS payment answered "network busy" at Confirm is sent again as the same signed bytes (0.1.124, 2026-10-14; wallet site and Nodus Connect).** Since 0.1.119 a node's RATE_LIMITED answer reads "The network is busy right now. Try again in a few seconds." (`isNodusBusy`, `src/nodus/client.js`); the node forwarded nothing. At Confirm the envelope is already signed and its Activity record — whose inputs hold the coins (`src/adapters/nodus.js lockedInputs`) — is already saved, so until 0.1.123 the record turned "unknown" and its coins stayed held until the expiry block (tip + 90), while a new payment could not use them. Now the adapter's one submit step (`submitSigned`, used by the send, the Earn delegation / undelegation / witness bond, the chain-name registration and the HF-6 role transactions) puts the SAME signed bytes and their intent id on the busy error; the Confirm handler (`src/app.js`) keeps them on the record in memory (`src/nodus/resubmit.js keepBusyEnvelope`), the record stays pending and the status line says "The network is busy. Your payment is ready — press Try again to send it." ("Your transaction is ready" for the other actions) with a **Try again** button; the Activity row shows the same text and button while the record is not final. Try again (`resubmitKept`) sends exactly those bytes through the current connection — no new signing (the ML-DSA-87 signature is hedged; new bytes would also not match the held coins), same intent id and wire id: accepted → tracked to confirmed as any submitted send (and, for a plain transfer, Messages' payment card as after a normal Confirm); busy again → the same state; any other answer → today's handling ("Broadcast outcome uncertain", coins held until the expiry block passes); once the record is final (included, or expired — the scan saw the chain pass the expiry block and its coins are free again, as before) the bytes are dropped and nothing is sent. The bytes are never saved: the saved Activity writes its fixed field list (`src/activity-storage.js serializeActivity`; decision `2026-10-02-device-cache-only-when-saved`), and locking empties the record list; after a reload the record stays pending until its expiry block, as before. Screens: Send (NODUS), Earn (delegate, add more, withdraw), Register a name — on both sites (shared `src/app.js`). Not on this path: the genesis claim (`claimSubmit`), the smart-contract panel (`src/evm/contract.js`) and the HF-6 "Nodus" page (`src/nodus-roles.js` receives only success / failure) — they behave as before. Tests (written; run by the orchestrator): `test/nodus-resubmit.test.js` — busy keeps the bytes, busy again keeps the same bytes, accepted clears them, expiry releases them without sending and frees the coins, any non-busy answer releases them with today's handling, the bytes never reach the saved Activity, and with the mock module signing different bytes per build, busy → busy → accepted submits byte-identical bytes three times with one signing; `test/nodus-mock-module.js` gains `submissions` and `hedged`. No browser suite drives the NODUS send against a fake node, so the button wiring has no automated check.

- **Create wallet: an optional "skip typing the words again" choice (0.1.123, 2026-10-14; wallet site and Nodus Connect).** Operator: someone who already saved the 24 words, for example as a screenshot, should be able to go on without typing them a second time; warn first ("are you sure, you did not verify"), continue on Yes. Both sites run the same create flow (`src/app.js`, loaded by `src/main.js` and `src/connect-main.js`), so the choice appears on both. **Words screen:** under "I have a private backup of this phrase." a second, unticked box, shown only on the create flow's words screen (never on restore or on the re-typing step): "I saved my 24 recovery words (for example on paper or as a screenshot). Skip typing them again." Ticked, the continue button reads "I saved it — open wallet". **Warning:** pressing it opens a dialog (`#skip-verify-dialog`): "Skip checking your recovery words?" — "You have not checked your saved copy of the 24 words. If that copy has a mistake or a missing word, or if you lose it, this wallet and its funds cannot be restored. Nobody, including Nodus, can recover them for you." — buttons "Go back" (focused first; Escape does the same) and "Yes, skip checking". Go back: the same words stay on screen, the box stays ticked. Yes: the wallet of the words shown on screen opens through the same open path as typed words (`openPhraseWallet`: other-site check, single-tab session lock, derivation, open) — there is no second open path; the words are generated in this tab, so the wallet counts as freshly created for Messages exactly as after the re-typing (decision `2026-09-30-nodus-connect-thin-core` Q1: "words generated in this session"). Unticked: today's flow, unchanged. The choice keeps, sends and logs nothing; the words stay in this browser as before. Locking (also the automatic one and leaving the page) closes the dialog and clears the box. The wording names a screenshot only as the user's own choice; the care text ("keep a private offline backup") is unchanged. Test (written; run by the orchestrator): `test/browser-smoke.js` — unticked, the re-typing step appears and the choice is gone there; ticked, the dialog appears, Go back keeps the words and the tick and makes no request, Yes opens the wallet without the re-typing step and its Ethereum address equals the one ethers derives from the shown words (`m/44'/60'/0'/0/0`), and after locking nothing is in `localStorage` / `sessionStorage` and the words reached no request.

- **New messages: a count in the tab title and a sound (0.1.122, 2026-10-14; Nodus Connect only).** Operator: "yeni msg falan geldiğinde uyarı gelmiyor" — the only sign of a new message was the Chats badge; the operator chose a count in the tab title and a sound, not system notifications. `src/connect/ui/alert.js`, fed by the host's `onUnread` (`src/connect-main.js`). **Title:** while the unread total (the Chats badge's number: unread messages of contacts and groups; contact requests are not added) is above 0 the tab reads "(N) Nodus Connect", at 0 "Nodus Connect" again; the page's own title is read once, and locking or Messages closing brings it back. **Sound:** a short, quiet chime (Web Audio API: one oscillator, 880 → 660 Hz, a 0.05 gain envelope, ~0.2 s — no audio file, no request, nothing the page's Content-Security-Policy governs) when the unread total grows — only after Messages' first message check of this session has finished: `messages.js` now hands `onUnread(n, caughtUp)`, `caughtUp` set at the end of the first completed check round and cleared on every close / lock, so the messages that arrived while away show in the title without a chime. At most one chime per 2 s (a check delivering ten messages = one chime). Read marks, own messages, deletions and reactions do not raise the total and do not chime; a message arriving in the conversation that is open is read at once and does not chime either — **but only while the page is seen**: on a hidden page (another browser tab, a minimised window) the open conversation (1:1 in `messages.js` render, group in `groups/ui.js`) is not marked read, so its new message counts in the title and chimes, and showing the page again (`visibilitychange` → render) marks it read (orchestrator review of the builder's diff: without this the most common case — Connect left open on a conversation in a background tab — never alerted). A browser allows sound only after the page was used: a sound context that is not running is skipped silently. **Switch:** "Sound for new messages" in Device & settings (More → Device & settings, next to the automatic lock and the zero-balance choice — the per-browser choices of this device), on by default, kept in this browser's `localStorage` (`nodus.connect.sound.v1`, '1' / '0'; a missing value or a browser that refuses storage gives on). It holds no user data and is not tied to a wallet, like `nodus.autoLockMinutes` and `nodus.showZeroBalances`; the saved-wallet-only rule for device data (decision `2026-10-02-device-cache-only-when-saved`) is about caches of wallet data. Test (written; run by the orchestrator): `test/browser-messages.js` with a stub sound context — the first check's messages show in the title and do not chime, three new messages in one check chime once and show "(3) …", switched off one more raises the title without a chime, reading brings the title back; the module with a fake clock (first value after caught up, growth, a second growth within 2 s, falling, off, after reset); the switch survives a reload both ways. The wallet site has no Messages and is unchanged.

- **Opening someone's profile reads it again (0.1.121, 2026-10-14).** Operator: "profile basıldığında karşı tarafın refresh etmesi lazım" — the profile dialog (the picture and name in a conversation's head, `src/connect/ui/messages.js` `showPeer`) used to show only the copy this session already held, so a changed picture, name or bio was not seen. Now the dialog is drawn at once from that copy with a "Checking for changes…" line, and the profile is read again from the network (`refreshPeer`: `reloadProfile` — the same owner-filtered read the message check uses after a key eviction — which now also keeps the fresh copy for a contact of a saved wallet, `keepProfile`, as the first read of the session does; then the chain name is asked again by the rules of an opened conversation, `ensureChainName(fp, …, opened)`). Answered and changed: the dialog is drawn again and the conversation head and the Chats / Contacts rows show the new name and picture (`render`); answered and unchanged: the line is removed. A failed read, no profile found, or a busy node (web 0.1.119) keeps the copy shown and says "Could not check for changes right now." — the shown copy is never cleared, and unlike the check round a profile whose network record fails its checks is not forgotten here. The dialog is drawn again only while it is still open on the SAME ID and this is its latest open (an open counter): a late answer never reopens a closed dialog or draws into the dialog of someone else. Nothing is sent. Your own ID is not read again this way. Test (written; run by the orchestrator): `test/browser-messages.js` gains a second contact and a held / failing / busy profile read in the fake — one read per open, a changed profile drawn in the dialog, head and Chats row, busy and failed reads keep the copy, a closed dialog is not reopened or redrawn, B's late answer is not drawn into C's dialog. The fake wallet is memory-only and has no chain names, so the keep and the name recheck are not exercised there.

- **Release 0.1.120 (2026-10-14): the consent request code on the Nodus page, together with 0.1.119.** Main had the Nodus page's consent request code (BUGS W-22, decision `docs/plans/decisions/2026-10-14-consent-request-code.md`; entry "Become a witness / a storage node" below) without a version or a release, while the live site ran 0.1.119 from branch `web-busy`; this release merges both. The page now gives one command, `sudo nodus-cli consent nodus-consent-v1:<role>:<owner>:<expiry>:<chain>`, which the node runs with its own key from its configuration (nodus-cli 0.26.2) — before, it printed `nodus-cli -i ~/.nodus …`, which on a normal install is not the node's key. The send module is unchanged (the merged tree rebuilds it byte for byte, sha256 d4626c99…).

- **"The network is busy" instead of "rc=4" (0.1.119, 2026-10-14).** nodus 0.26.1 gives every client session a chain budget on the client port (a 10-second window of 300 units; a spend costs one unit per 4,627 payload bytes, every other chain request one); over it the node answers `NODUS_ERR_RATE_LIMITED` (4) and forwards nothing (`nodus/docs/ARCHITECTURE.md` §5 "Client port front door"). The DHT side answers its own older limit with the same code. Governing record: Kurultay #20 (`docs/plans/decisions/2026-10-14-kurultay-20-summary.md` item 4 — RATE_LIMITED with retry, never a fabricated empty answer). Until now a user saw e.g. "The network fee is unknown (rc=4). Nothing was built."
  - **Module.** `crypto/nodus-send-wasm.c` `nsw_fail_rc(rc, fmt, …)`: at every site that reports a NODE request's answer code (33 sites: balance, coins, fee, tip, chain id, rule set, block scan, witness list, delegations, bond amounts, allocation state, name lookup / reverse lookup / prices, vault balance and vault reads, account history, storage nodes, smart-contract queries, the three submissions) rc 4 gives "The network is busy right now. Try again in a few seconds." and sets a busy mark read by the new export `nsw_error_busy()`; every other rc keeps its text exactly. The three places that already had their own "The Nodus node is busy; try again in a moment." (vault reads, smart-contract queries, account history) now use the same text and mark. Builder / codec rcs (`NODUS_V2_*_ERR_*`, all negative) are a different code space and keep their text. Messages (`connect/nc_wasm.c`): the five sends whose rc is `nc_put`'s (contact request, accept, withdraw, messages, delivery confirmation) use the same mapping (`fail_rc`), the host's reason is copied with its mark (`fail_host`), new export `nc_error_busy()`. JavaScript reads the mark, never the text: `src/nodus/send-module.js` and `src/connect/core.js` set `error.busy`; `src/nodus/client.js` `isNodusBusy` / `NODUS_BUSY_TEXT`. No wire byte, signature or refusal rule changed.
  - **One outcome changed: a genesis claim submission answered "busy"** is now the retryable failure (-1, the busy error), as a transfer's already was — it used to be reported as a refusal ("could not accept this claim (code 4)"). Nothing was forwarded, so it was never a refusal.
  - **How the user sees it.** A user action (Review a send, delegation, claim, name registration, vault payment; the Nodus page; a Messages request / accept / withdraw) shows the busy text where its error shows today; the form keeps what was typed, so pressing again repeats it. Background reads: the portfolio's automatic balance read already keeps the last balance on any failure (`src/portfolio-view.js`); the account history read nobody pressed for keeps its page and shows no note (`src/app.js` `loadNodusHistory`); the Messages check round does not count a busy contact as "could not be checked" — the line says those contacts are checked again on the next round, and a round stopped by a busy node says "The network is busy right now. Checking again automatically." (`src/connect/ui/messages.js`); Messages name lookups already treated any failure as "not asked yet". No retry loop or timer was added: the existing rounds ask again.
  - **Not changed (known).** A busy answer at Confirm (the submission itself) behaves as any failed submission: the record is tracked as uncertain and its coins stay held until it is included or its expiry block passes — the same-envelope re-submit that would let Confirm simply be pressed again changes the confirm contract and is left for its own package. The Activity tracker (`src/activity.js`, not in this change) shows "Status unavailable: The network is busy …" on a row until its next 12-second check.
  - Tests (written; run by the orchestrator): `test/nodus-send-wasm.test.js` — the shipped module exports `nsw_error_busy` / `nc_error_busy`; "busy:" (parity build, `NODUS_SEND_PARITY_OUT`; SKIP without it) runs the new TEST-only export `nsw_test_fail_rc` — rc 4 gives the busy text, no "rc=", mark 1; rcs -1, 1, 2, 5, 6, 7, 8 give "Balance unavailable (rc=N).", mark 0; a later plain failure clears the mark. `test/nodus-busy.test.js` — `isNodusBusy` reads only the mark (the English text alone is not busy); `send-module.js` marks from `nsw_error_busy` (stub glue) and leaves another failure unmarked; a Messages send marks from `nc_error_busy`; through the client's queue a busy balance read is marked, the session stays ready and the next read succeeds; a Review build that meets a busy coin list shows the busy text, builds nothing, and the same request succeeds when pressed again. `test/nodus-mock-module.js` gains `state.busy` (operation names answered busy) and `busyError`.
  - How the tests can lie: no node — the rc 4 path is driven through `nsw_test_fail_rc` and fake modules, not a real RATE_LIMITED answer; the DOM wiring (the Messages round note, the history read that keeps its page) has no unit test.
  - Module: `src/nodus/send.wasm` sha256 `d4626c999609e3500631012ee449b116b1edb9259b12ab6560cb2f56a870dddd`.

- **HF-6 Connect red-team follow-up (0.1.118, 2026-10-14): Earn checks and shows the signed witness ID, the Nodus page uses the chain's bond values, three page pre-checks fail closed, two Messages fixes.** BUGS W-19, W-20, W-21 (all but its last item) and two P7 follow-ups.
  - **Earn — the signed witness ID (BUGS W-19; design `2026-10-03-hf5-validator-owner-stake-design.md` rev 6 §9, "Cüzdan Earn validator_id'yi hedefler").** Under generation 4 a delegate / undelegate names its witness only by `validator_id`. `src/nodus/send-module.js` `stakeBuild` now returns the module's `nsw_built_validator_id` as `decoded.validatorId` ('' below generation 4 and for a stake — the legacy result is unchanged). `src/adapters/nodus.js` `prepareStake` refuses ("The signed transaction does not match your request. Nothing was sent.") unless, at generation ≥ 4, it equals the `validatorId` of the list row the user chose, and, below it, is empty (with no `hf6Rules` on the module the generation is unknown: an id must still be the row's). The Review gains a "Witness ID" row (the full 128-hex signed id) right after "Witness" for delegate and undelegate. Not added: a check that the row's id belongs to the row's key (`dna_validator_id_migrated`) — a separate design decision; a node that lists one witness's key with another's id in ONE row still passes the equality check, and the shown id is what lets the user notice.
  - **The Nodus page — the chain's bond values (BUGS W-20; Kurultay #16 "governable bond").** The witness minimum and the storage bond are chain parameters 19 / 21 (`nodus_witness_rt_native.c` `rtn_stake_min_at`, `rtn_storage_bond_at`). `crypto/nodus-send-wasm.c` `nsw_hf6_build` takes `fi.stake_min` / `fi.storage_bond` from the SAME `dnac_fee_info` answer as its gas price and checks the STAKE bond ≥ stake_min and the STORAGE_REGISTER bond == storage_bond with them (`nsw_hf6_core`, two new arguments). The rule, `nsw_hf6_bonds_of`: 0 (a node older than the keys) = the compiled default, exactly as `nodus-cli` `cmd_v2_stake` does; otherwise the value must lie in the range the node's handler itself answers with — stake_min in [`DNAC_HF6_STAKE_MIN_MIN` (100,000 NODUS), INT64_MAX raw], storage_bond in [`DNAC_HF6_STORAGE_BOND_MIN` (100,000), `DNAC_HF6_STORAGE_BOND_MAX` (1,000,000 NODUS)] (`nodus_witness_handlers.c` `handle_dnac_fee_info`) — else nothing is built. The refusal texts print a bond with its decimals (a voted value need not be whole NODUS). New export `nsw_hf6_bonds` (+ getters `nsw_hb_stake_min`, `nsw_hb_storage_bond`) applies the same rule for the page: `send-module.js` `hf6Bonds()`, the client's `hf6Bonds` (now part of `HF6_OPS`: a module without it offers no HF-6 screens), `src/adapters/nodus.js` `parseHf6Bonds` / `hf6Bonds`. The Nodus page reads them on every refresh (`src/nodus-roles.js` `readFacts`) and shows those figures; `prepareHf6` reads them again and uses them for the stake floor and the storage amount (the module reads them a third time and refuses if they moved). If they cannot be read the page says the amounts are unknown ("Read again") and becoming a witness or a storage node offers no Review. Removed: the compiled-constant exports `nsw_const_hf6_stake_min` / `nsw_const_hf6_storage_bond` and `hf6Rules.stakeMin` / `.storageBond` — nothing can show a compiled bond any more. The Leave-storage Review names the node's own registered bond, or no number when the list lacks it (it used to fall back to the compiled bond). `nsw_hf6_offline_build` takes the two reported values (`"0"` = not reported); the native vector's `hf6` mode has `--stake-min` / `--storage-bond`.
  - **The Nodus page — pre-checks that fail closed (BUGS W-21).** Leave storage: `prepareHf6('storageExit')` re-reads this wallet's storage nodes and refuses, before any build, a node that is not listed (also one beyond the 256 the node lists) or not storing — the chain's own `rtn_storage_exit_exec` rules (owner, ACTIVE). Consent expiry: a consent whose expiry is before the transaction's last valid block (tip + 90) is now a failed check line on the page ("This consent expires before this transaction could be included; make a new consent on the node.", `consentMarginLine`) and refused by `prepareHf6` (`consentEndsBefore`) — it was only a warning on the Review (removed). Node key already a witness's: the line is taken / free / unknown (`keyCheckLine`); "free" only against the COMPLETE witness list; while the list is being read, failed, or partial the line says the check could not be completed and Review stays off. Not in this release (W-21's last item): the ~90 blocks before 176100 — moot once the chain is past that block.
  - **Messages (P7 follow-ups).** `src/connect/store.js` `stateSnapshot`: a projection refused for core.js's 8 MiB state input bound ("The message state is too large for this version.") now reads "Your message history is too large to save on this device." (`HISTORY_TOO_LARGE_TEXT`), not "could not be prepared"; any other projection error is as before. The undo of `dropVault` and `keepProfile` (`src/connect/ui/messages.js`) and of the groups engine's `commit` and `forget` (`src/connect/groups/engine.js`) now take back only their own change, like `keepVault`: an entry is restored only while the current one is still the one this call set (for a delete: only while the key is still absent), so a second change made while the failed save waited stands.
  - Tests (written; run by the orchestrator): `test/nodus-send.test.js` — generation 4: "Witness ID" right after "Witness" for delegate and undelegate with the row's id; a signed id of another witness, an unknown one or none is refused, an all-zero / uppercase one is an invalid read-back; below generation 4 an id is refused and none gives the legacy Review. `test/hf6-connect-wasm.test.js` (parity; SKIP without `NODUS_SEND_PARITY_OUT` / `NODUS_SEND_VECTOR_BIN`) — a reported 500,000 NODUS storage bond is what is built (TEST wasm == native vector byte for byte), the compiled 1,000,000 is then refused; a 150,000.5 NODUS stake minimum refuses below and builds at it; "0" is the default; values outside both ranges refuse, the lower edges build; the shipped module exports `nsw_hf6_bonds` and no longer the two constants; `hf6Rules` has no bond keys. `test/nodus-roles.test.js` — `consentMarginLine` / `consentEndsBefore`, `keyCheckLine` (taken / free / unknown for pending, failed, partial), `prepareHf6` refusing an early-ending consent before any build, building the node-reported bonds and nothing when their read fails, `parseHf6Bonds` shapes, `storageExit` only for a listed storing node. `test/browser-nodus-roles.js` — the rows show the node's 1,500,000 / 500,000 NODUS, the bond field starts at it, the margin line blocks Review, a passing paste's Review locks 1,500,000 NODUS and has no expiry warning, a partial witness list blocks Review with "could not be checked", unreadable bonds show the unknown note and block both Reviews. `test/connect-store.test.js` — the 8 MiB refusal maps to the too-large text, other errors do not. `test/connect-groups.test.js` — two changes of one group, the first save fails after the second ran: the second's index entry stands.
  - How the tests can lie: the bonds' node side (`dnac_fee_info` over the network, `nsw_hf6_bonds`, the networked `nsw_hf6_build`) is not exercised — no node; the offline build proves the rule on values passed in. The page and adapter tests use fake clients. The groups test models the store's undo order with a fake `saveAll`.
  - Module: `src/nodus/send.wasm` sha256 `444d4826580e5e0fb431b14fdcecad6d70b4987b644b09947f604b30c43d0c13`.

- **HF-6 release (0.1.117, 2026-10-13): Earn in the generation-4 layout and the Nodus page, out before the fork activates at block 176100.** The three `connect-hf6` entries below, merged with web 0.1.116 (P7) and main's HF-6 chain code (nodus 0.26.0).
  - **Why now.** From 176100 the chain accepts delegate / undelegate only in the generation-4 layout (`nodus/src/witness/nodus_witness_rt_native.c` `rtn_deleg_parse_v2`, `rtn_sys_call_identity`); 0.1.116 always built the legacy layout, so its Earn could no longer delegate or undelegate. 0.1.117 picks the layout from the generation the node runs, so it works on both sides of the switch. The Nodus page sends nothing until the node runs generation 4.
  - **Code red-team (round 1, 2026-10-13: 2 lenses + Astra).** Fixed in this release:
    - *A pasted consent over 16,384 bytes is refused in JS* (`src/nodus/send-module.js` `consentText`), before the ccall copies it onto the module's 1 MiB C stack — the module refused it only inside C, after the copy (Astra; the class of BUGS W-15). Test: `test/hf6-connect-wasm.test.js` (a 2 MiB paste and an over-limit UTF-8 paste are refused; the module works after).
    - *The Nodus page's Review shows the signed change* ("Change back to you", read back from the signed bytes; `src/nodus-roles.js`), which it left out.
  - Confirmed at source by the ORCHESTRATOR and NOT fixed in this release (follow-up):
    - *Fixed in 0.1.118 (BUGS W-19, entry above).* *Earn, the witness shown is not the witness signed (medium).* Under generation 4 the signed delegate / undelegate names its witness only by `validator_id`; the Review's "Witness" line is the key fingerprint of the same validator-list row (`crypto/nodus-send-wasm.c` ≈:1040; `src/nodus/send-module.js` `stakeBuild` does not return `nsw_built_validator_id`). Needs an RPC node that pairs one witness's key with another's id; an honest node does no harm.
    - *Fixed in 0.1.118 (BUGS W-20, entry above).* *Nodus page, bond amounts from compiled values (medium, latent).* Witness minimum and storage bond come from `DNAC_HF6_STAKE_MIN_DEFAULT` / `DNAC_HF6_STORAGE_BOND_DEFAULT` (`nodus-send-wasm.c` ≈:1571-1579), while the chain reads params 19 / 21, votable after HF-6 (`nodus/docs/DEPLOY_RUNBOOK.md` §2.2). Equal today; after a vote that changes them the page shows and signs the old value and the chain refuses it (never over-pays: storage is exact, stake a floor).
    - *Low (BUGS W-21; the first three fixed in 0.1.118, entry above — the last, the ~90 blocks before 176100, not):* Leave storage does not re-read the row before building; a consent expiring a few blocks after the tip passes the page's check; the "key already used" line sees only listed rows and is skipped while the list is unavailable or truncated (the chain refuses a used key; the fee may be charged); a delegate signed in the last ~90 blocks before 176100 in the legacy layout is refused if it lands after the switch (its coins stay held until its expiry).

- **Kurultay #18 on the Nodus page: no key change, the owner in "stop being a witness" / "leave storage", the new generation-4 pins (unreleased; branch `connect-hf6`).** Decision `docs/plans/decisions/2026-10-13-kurultay-18-summary.md` (khan's option D + C2); the shared builder after hf6 `2221659c1` (`nodus/src/client/nodus_v2_stake.h` / `.c`).
  - *Removed — "Change your node's key" (ROTATE, op 10, consent op 2)*: the khan removed key rotation from HF-6. Why (decision item 1, verbatim): it "closes F1, the ROTATE owner-substitution (key takeover) path, C1's churn-starvation cost and the A1-A8 machinery by deletion"; under D a consensus key that ever appeared in a witness row is never usable again, and a witness moves to a new key by stopping (UNSTAKE) and becoming a witness again from the new node: a new witness ID, and its delegators delegate again. Gone with it: the home row (the page has three rows: Become a witness, Become a storage node, Your witnesses), its screen and Review, `rotationHeights`, the rotate consent command, the `rotate` kind in `HF6_KINDS` / `checkConsent` / `prepareHf6`, `HF6_OPS.rotate` / `HF6_CONSENT_OPS.rotate`, the module's op-10 path and consent op 2 (`nsw_hf6_core`, `nsw_hf6_op_ok`, `nsw_hf6_consent_op`), the native vector's `rotate` modes and its `--subject`, and the radio-list CSS only that screen used. `nsw_hf6_consent_check` lost its `subject` argument (now `op, text, chain, owner, tip, window`): both remaining consent ops carry 64 zero bytes, and the container (`nodus_v2_consent_text_parse`) refuses any other subject and op 2. "Your witnesses → Stop being a witness" Review now says: "To move a witness to a new key, stop it here and become a witness again from the new node (a new witness ID; delegators delegate again)."
  - *Owner in the call (decision item 2, "C2")*: UNSTAKE = validator_id ‖ owner_fp and STORAGE_EXIT = node_fp ‖ owner_fp (128 bytes each); the chain refuses one whose owner_fp is not the row's owner. owner_fp is not a request field: the shared builder writes SHA3-512 of the signing key (`nodus_v2_stake.c` `signer_raw`) and its decoder refuses any other value; `nsw_hf6_core` checks the read-back again — the call's owner_fp = this wallet's fingerprint for every op, the one signer is this key with auth kind 1 (new), the validator_id / node_fp, amount 0. DELEGATE / UNDELEGATE (136 bytes) are unchanged by `2221659c1`.
  - *Pins*: `src/nodus/send.{js,wasm}` are rebuilt from the merged `nodus/include/nodus/nodus_ruleset_pins.h` — generation 4 is SYSTEM ruleset v10 / CORE v8 (op list 1..9, op 10 gone); its hashes and policy digest are read from that header at build time, none is restated in the web wallet. No web-wallet test pinned a generation-4 tuple (`test/hf4-client.test.js` reads each tuple from the module).
  - Tests (written; run by the orchestrator): `test/hf6-connect-wasm.test.js` — parity for the four remaining ops; UNSTAKE / STORAGE_EXIT: the whole 128-byte call (target ‖ the wallet's fingerprint) is in the envelope; consent op 2 and a non-zero subject do not parse (every check fails); op 2 is no consent action; op 10 builds nothing in the module and the native vector; the native vector has no `hf6-consent --op rotate`; the oracle pins ops 1 and 3 only. `test/nodus-roles.test.js` — no `rotate` kind, no `rotationHeights`, a rotate consent check / build refused before the client is asked. `test/browser-nodus-roles.js` — three rows, no rotate row, the new line on the Stop being a witness Review. How they can lie: the parity tests prove the module and the native vector agree and that the call carries the wallet's own fingerprint (computed by the same C code), not that a node accepts the envelope; the chain's owner == row check is not exercised (no node).
  - Not changed here (outside this change's files): `connect-site/index.html` still says "… or change your node's key." under Device & settings, and a comment in `src/connect-main.js` names the screen.

- **Earn under the HF-6 generation: delegate / undelegate in the generation-4 layout, Earn's own STAKE refused, delegations joined by validator_id (unreleased; branch `connect-hf6`).** Design `docs/plans/2026-10-12-connect-hf6-screens-design.md` rev 1 §3 (an envelope is built only for the pinned generation the node runs); `docs/plans/2026-10-03-hf5-validator-owner-stake-design.md` rev 6 §2 (the generation-4 layouts); the shared builder's contract `nodus/src/client/nodus_v2_stake.h` (HF-6 slice 7b, merged as 2a35f42a).
  - *The defect*: `crypto/nodus-send-wasm.c` `nsw_stake_core` signed the legs under the node's generation's rule-set tuple but never set the request's `generation`, so the builder always made the LEGACY call (delegator_pk ‖ validator_pk ‖ amount, 5192 bytes). Under generation 4 the chain reads DELEGATE / UNDELEGATE only as delegator_fp ‖ validator_id ‖ amount (136 bytes) and would have refused Earn's envelopes by length.
  - *Now*: `nsw_stake_core` sets `req.generation` to the generation the node runs (`nsw_select_generation`). At generation ≥ `NODUS_RT_GEN_STORAGE` (4) a delegate / undelegate passes the validator's `validator_id`; `nsw_stake_build` takes it from the SAME validator-list row it finds the key in (`g_vals.vid_hex`, the row the page chose by fingerprint) — key and id never come from two places; a row without one (`has_v2` 0: a list read before the switch) builds nothing and says to refresh the witness list. The read-back is as strict as before: the layout's generation, the op, the signer, the `validator_id` and delegator_fp = SHA3-512(this key) (generation 4) or the validator key (below), the amount, every input, inputs = lock + fee + change, the change to this wallet. What the page reads back is unchanged: `recipient` is still the validator's key fingerprint (generation 4: hashed from the list row's key, the call carries none), so `stakeBuild` and `decodeStake` are unchanged. Below generation 4 the request is exactly what it was.
  - *Earn's own STAKE*: the generation-4 STAKE needs the node's consent and is built only on the Nodus page (`nsw_hf6_build`). At generation 4 the module refuses Earn's STAKE ("Becoming a witness now needs your node's consent. Open Nodus Connect → More → Nodus. Nothing was built.", `NSW_STAKE_NEEDS_CONSENT`) and `src/adapters/nodus.js` `prepareStake` refuses it before any build with the same text (`HF6_STAKE_CONSENT_TEXT`, when the module carries `hf6Rules`). The Earn page itself has no "become a witness" button since its removal (operator 2026-10-03, `src/app.js` comment above `startStake`; `startStake` is called only for delegate / undelegate), so `app.js` is unchanged; the refusal reaches whoever calls `prepareStake('stake')` through the usual error line.
  - *Delegations*: under generation 4 the node's `dnac_delegations` reply names each delegation's validator by its `validator_id` — the key `"validator"` is kept, its value is the id, plus `"vid"` / `"owner"` the client decoder skips (`nodus/src/witness/nodus_witness_handlers.c` `dlg_v2_reply`; `nodus/src/client/nodus_client.c` entry loop). `stakingOverview` now joins a delegation to its list row by `validatorId` first, then by fingerprint, and names a joined row by the row's fingerprint (`listedAs` keeps the node's value), so "Your delegation", Add more and Withdraw work in both generations without touching the page; an id and a fingerprint naming the same witness refuse the list.
  - *Parity*: `nsw_stake_offline_build(gen, op, chain, tip, gas, validator, validatorId, amount, commission, expiry)` (two new arguments) and the native vector's `stake` mode (`--gen`, `--validator-id`; prints `gen4` and `validator_id`). Generation-4 builds set `nsw_built_gen4` / `nsw_built_validator_id`.
  - Tests (written; run by the orchestrator): `test/nodus-send-wasm.test.js` — generation-4 DELEGATE and UNDELEGATE: TEST wasm == native vector byte for byte; the envelope holds SHA3-512(own key) ‖ validator_id ‖ amount (136 bytes; the own fingerprint from the vector's `hf6-consent --owner-seed`) and no validator key; recipient = the key's fingerprint; the shipped wasm has the same intent_id. Generation 3 DELEGATE: the legacy key layout, no validator_id, the same decoded fields as generation 1. Refusals at generation 4: STAKE (the exact text), no / all-zero validator_id; an id below generation 4 or for STAKE. The existing staking parity and refusal tests now pass `gen` 1 and an empty id. `test/nodus-send.test.js` — the join (id, fingerprint, unlisted, the ambiguous pair refused, an undelegate requested by fingerprint) and `prepareStake('stake')` at generation 4 refused before any build while a delegation still builds.
  - How the tests can lie / not covered: the parity tests prove the two builds agree and the call bytes match the design's layout; no expected envelope or intent_id is pinned — hf6's own test (`nodus/tests/test_v2_stake_client.c` W1 / W2) restates the 136 bytes with fabricated keys and pins none (its :153), and pinning one needs a run. "Generation 3 unchanged" is shown as the legacy layout and agreement between builds, not as byte identity with a build made before this change. The networked path (`nsw_stake_build`'s row lookup and `has_v2` refusal) is not exercised by any test (no node); it is read in the source. A wallet that owns a generation-4 witness through `ownerFp` is not recognised as "already a witness" by Earn (`ownValidator` matches the key fingerprint) — Earn no longer builds a STAKE at generation 4, so this only affects that label.

- **Nodus Connect "Nodus" page: become a witness, become a storage node, stop being a witness (HF-6 screens, unreleased; branch `connect-hf6`; "change your node's key" was removed by Kurultay #18 — entry above).** Design `docs/plans/2026-10-12-connect-hf6-screens-design.md` rev 1; `docs/plans/2026-10-03-hf5-validator-owner-stake-design.md` rev 6 §6.1, §9, §11; Kurultay #16. Operator 2026-10-12: the screens are shown BEFORE HF-6 is in force and cannot send until the node runs the HF-6 rule-set generation. Connect only (the wallet site has no such page and never imports the module).
  - *Where*: More → **Nodus** (before Device & settings) opens the wallet page `#nodus-roles` (`connect-site/index.html` `#page-nodus-roles`, opened through its link in Device & settings — the design's "Settings → Nodus" — the way More → Logs opens through the Logs link there). The logic is `src/nodus-roles.js` (`mountNodusRoles`, `nodusRolesExtension`), mounted by `src/connect-main.js`.
  - *Page*: three rows — Become a witness (bond at least `hf6Rules.stakeMin`), Become a storage node (bond exactly `hf6Rules.storageBond`), Your witnesses (stop being a witness, fee only); the amounts are read from the module, never written in JS. Below `hf6Rules.generation` (the node's `rulesetInfo().generation`), or when the node does not say, an amber note ("Before the network upgrade that opens these roles, these screens show what they will do but cannot send.") shows and no Review / Confirm is enabled; the consent checks still run.
  - *Become a witness / a storage node*: (1) one command for the node, built from a one-line request code (decision `docs/plans/decisions/2026-10-14-consent-request-code.md`, BUGS W-22): `sudo nodus-cli consent nodus-consent-v1:<role>:<owner>:<expiry>:<chain>` — role `witness` (stake) or `storage` (storage registration), owner this wallet's ID (128 lowercase hex), expiry = tip + consent window − 10 (the margin: the build re-checks the window against the coin listing's tip, which may come from another node), chain the 32-byte chain id the client's module took with the wallet's identity (`client.chainId`, 64 lowercase hex); with Copy (the whole command line). Until the tip or the chain id is read the page shows a hint and no command; a code with an unknown kind or a malformed owner, expiry or chain id is never made (`consentRequestCode` throws). On the node the command finds the node's own key in the node's configuration (no `-i` to get wrong — before, the page printed `nodus-cli -i ~/.nodus …`, which on a normal install is not where the node's key is, so a consent could be signed with the wrong key while the fingerprint check agreed), shows what it is about to sign and the node's fingerprint, asks to confirm and prints the consent; the page says to paste it below, and that a node answering "unknown command" needs its software updated (the `consent <code>` command is new in `nodus-cli` 0.26.2, `nodus/tools/nodus-cli.c`); (2) a paste box: on every change the module's consent check (`consentCheck`) runs and shows one ✓ / ✗ line per check with its reason, plus — where the witness list was read — "this node key is not a witness's key yet" (stake), the check design §2 item 7 leaves to the chain; Review only when every line passed; (3) witness: a commission in percent (sent as basis points, at most the chain's maximum) and a bond field (default and floor `stakeMin`); storage: the fixed bond. A bond above the spendable NODUS disables Review and says the shortfall.
  - *Review* (only what `hf6Build` read back from the signed bytes, `src/adapters/nodus.js` `prepareHf6`): the bond; the node key fingerprint, prominent, with "Check that this matches the fingerprint your node printed: the node fingerprint the consent command showed on your node before it signed. If it does not, cancel: someone else's node would get this role." (design G2; step 1 says the same before the paste); rewards to this wallet; the fee; the balance after; when the consent expires before the transaction's validity ends, the warning of `nodus-cli`'s `cmd_v2_stake`. Times are block heights only, the earliest: a witness joins at the first epoch start at or after (inclusion + `DNAC_MIN_TENURE_BLOCKS`); without the constant the line names no number.
  - *Change your node's key*: removed (Kurultay #18 item 1 — no ROTATE in HF-6; see the entry above). A witness moves to a new key by Stop being a witness and Become a witness from the new node.
  - *Your storage nodes* (in Become a storage node): `storageByOwner()` rows (node, status, bond, since block); "N more are not shown" when the node's list stops at 256; an active row has **Leave** → Review (STORAGE_EXIT, fee only): the node stops being paid, the bond comes back as one coin released at B_rel (the boundary at or after inclusion) and locked until B_rel + `DNAC_STORAGE_EXIT_LOCK_EPOCHS` × E, registering again only after two epoch boundaries (from B_rel + E + 1), turning the node off is NOT leaving.
  - *Your witnesses → Stop being a witness* (operator 2026-10-13 "Ekle"; the generation-4 UNSTAKE, runtime_op 3, call = `validator_id ‖ owner_fp` (128 bytes since Kurultay #18 item 2, "C2"; 64 bytes, `validator_id` alone, before it), no consent, fee only — `nodus/src/client/nodus_v2_stake.h` HF-6 slice 7b, hf5 design rev 6 §2): the list is this wallet's generation-4 witnesses (`ownWitnesses`); an **active** or **waiting-for-a-seat** row has "Stop being a witness" (`canStopWitness` / `UNSTAKE_STATUSES`), a leaving one has none — the chain accepts the UNSTAKE only when its owner_fp is the row's owner and only for an ACTIVE / ELIGIBLE row (`nodus_witness_rt_native.c` `rtn_unstake2_exec`), and `prepareHf6('unstake')` re-reads the validator list and refuses another owner's, a leaving, an unknown or an all-zero witness before anything is built. The module (`nsw_hf6_core` op 3) builds it only at generation ≥ 4, refuses an all-zero id with its own message, and checks the read-back: generation-4 layout, op 3, the signer = this key = `owner_fp`, the `validator_id`, amount 0, inputs = fee + change, change to this wallet; `node_fp` is "" (the call carries no key). Review: "Stop being a witness", the witness id, the fee, the balance after (no node key block, no bond line), how a witness moves to a new key now (stop, become a witness again from the new node — Kurultay #18); the witness leaves the set at an epoch boundary, usually after one or two (design "Timing facts"; no date); the bond comes back to this wallet as one coin locked for `DNAC_VALIDATOR_UNBOND_EPOCHS` × E blocks after it leaves (new export `nsw_const_validator_unbond_epochs` → `hf6Timing.validatorUnbondEpochs`; no number without it); delegations to the witness are returned to their delegators at the same boundary, each locked `DNAC_UNDELEGATE_LOCK_EPOCHS` × E blocks (`nodus_witness_v2_epoch.c` `v2ep_graduate` / `v2ep_release_delegations`) — the delegators do nothing; it cannot be undone (a new bond and consent to come back). The bond amount shown is the list row's `selfStake` (one node's answer, like the storage bond on Leave). The Activity title is "Leaving the witnesses".
  - *Confirm* signs, records and submits like staking: the host's `roleRecorder` (`src/app.js` `recordRoleActivity`, given in `nodusReady`) writes the Activity row (a NODUS row: its coins are held by `lockedInputs`, the tracker resolves it) and makes it durable BEFORE the envelope leaves the browser, then follows it on the status line. The row's title (`kind` 'role') is kept in this tab only, like a staking row (`src/activity-storage.js` does not store it).
  - *Module calls added* (`crypto/nodus-send-wasm.c`, `src/nodus/send-module.js`, `src/nodus/client.js`): `validators()` rows carry `hasV2`, `validatorId`, `ownerFp` (exports `nsw_val_has_v2`, `nsw_val_vid`, `nsw_val_owner`; a generation-4 row with an all-zero id or a repeated validator id refuses the list); `storageByOwner()` (exports `nsw_storage_by_owner`, `nsw_storage_by_owner_json`; dnac_storage_by_owner for THIS session's own fingerprint only); a new `hf6Timing` on the module — `minTenureBlocks`, `storageExitLockEpochs` and `validatorUnbondEpochs` (exports `nsw_const_min_tenure_blocks`, `nsw_const_storage_exit_lock_epochs`, `nsw_const_validator_unbond_epochs`; the third is checked on its own, so a module without it keeps the other two), added by the client to its `hf6Rules`; `hf6Build({ op: 'unstake', validatorId })` (op 3, no consent) (the module's own `hf6Rules` keeps its four keys). The client offers `consentCheck` (synchronous, outside the queue, once identified), `hf6Build` and `storageByOwner` as the group `HF6_OPS` (`client.hf6able`, `client.hf6Rules`). Earn under generation 4: superseded by the Earn entry above (HF-6 slice 7b — the builder no longer refuses a generation-4 delegate / undelegate; Earn builds them in the generation-4 layout).
  - Tests (written; run by the orchestrator): `test/nodus-roles.test.js` (node --test: the expiry suggestion, percent → basis points, the generation gate, owner filtering, the expiry warning, the node commands, the timing heights, the validator v2 fields, the storage list shape, `prepareHf6` refusing below the generation and refusing a signed node key that is not the consent's; unstake: `canStopWitness` (active / eligible only) and the lock block counts, `prepareHf6('unstake')` building with no consent and no bond for an own active / eligible witness with the review rows above, refusing a leaving / another owner's / unknown / all-zero witness and a module without the witness list before any build, and refusing a signed witness id or a node key that is not the request's); `test/hf6-connect-wasm.test.js` (parity, needs `NODUS_SEND_PARITY_OUT` and `NODUS_SEND_VECTOR_BIN`, else SKIP): UNSTAKE at generation 4 — TEST wasm == native vector (`hf6 --op unstake --target <validator_id>`) byte for byte, the shipped wasm has the same intent_id and decoded fields, the 128-byte call (validator_id ‖ owner_fp) is in the envelope, amount 0, node_fp "", fee only; refused at generation 3, with a consent, without / with an all-zero id (wasm and native vector), with an amount; `nsw_const_validator_unbond_epochs` is exported and is 84; `test/browser-nodus-roles.js` (`npm run test:roles`; needs `npm ci` and a Chromium, `CHROMIUM_PATH` if Playwright's own is not installed; leaves nothing behind): the page and its three rows, the amber note and disabled Review at generation 3, a failed check line and a passing paste, the Review with the node fp and the expiry warning, the record before the submission, the storage list with Leave, Your witnesses with "Stop being a witness" on the active and eligible own rows only (disabled with the amber note at generation 3), its Review texts (epoch boundary, no date, 60,480 / 720 blocks at the fixture's E = 720, cannot be undone, no node key, no bond line) and the record before the submission, no sideways scroll at 390 / 320 px. How it can lie: the client is an in-memory fake — the module's own checks, signature verification and envelope bytes are not exercised there; the harness holds the panel alone; the chain's own UNSTAKE refusals (owner, status) are restated in the adapter, not exercised against a node.
  - Not done here: a release (the wasm is built from the `hf6` pins — generation 4 = SYSTEM v10 / CORE v8 since Kurultay #18 — interim until slice 8, design §3 "Release"). Not stated on the Review: whether a leaving witness's delegations keep earning until the boundary (the reward path was not read for this change).

- **Messages history kept as schema version 2 (stage 2 of P7, 0.1.116, 2026-10-13).** Design `docs/plans/2026-10-13-connect-core-p7-state-design.md` rev 2 (§2.2, §2.3, §2.5) and rev 2.1; Kurultay #19 (items 5-7, 10, 13).
  - **What changes for a saved wallet.** `src/connect/store.js` now keeps the Messages state as the stage-1 records: a header (`state`) and one sealed record per known ID (`c` + 20 digits). The page still works on the old in-memory shape; the core turns it into records on every save and back on every open.
  - **The one-time update.** The first open of a history kept before 0.1.116 reads it as before (bounded, 15 s), then projects the old state, seals the header and every known-ID record and writes them in ONE transaction; nothing is deleted, and kept profiles, vaults, groups and messages stay as they are. Meanwhile Messages says "Updating your message history…" (`onMigrate`). A tab closed before the transaction completes leaves the old state, which updates on the next open.
  - **Nothing a user kept is refused any more (rev 2.1).** A stored field no code reads is left out; a known field whose value cannot be kept takes its default (a pending request without a time keeps the request and its salt, time "0" — no page code reads that time). Each is listed as a path, never a value, in the session log ("Message history: N stored field(s) could not be kept: …"). Only what `checkState` itself refuses keeps Messages closed, as before. Loading the new records stays strict: a header that does not open, or a listed known-ID record that is missing, does not open, or is not exactly what the core would write, keeps Messages closed with the damaged-history message. A MISSING header is not refused: the history opens as a new, empty one, as it did before P7. Only deleting that record directly in the browser storage leads there, which the at-rest decision puts out of scope (`decisions/2026-09-30-connect-history-at-rest.md`; design rev 2.2 item 5).
  - **Every save is one commit.** At the call, the state is turned into its record texts at once (a later change cannot slip into it) and the new local sequence is handed back to the page. At its turn, only the records whose text changed are sealed and written, known IDs no longer present are deleted, and the counter copy is advanced by every seal BEFORE the first one (a failed save burns those numbers, never reuses them). Puts, deletes and the counter record go in one transaction; one that fails while being queued is aborted, so nothing of it commits. A failed save leaves the last committed records as the base, so the next save writes what it missed. Saves still run one at a time. Moving one contact's check time now seals ~1 KB instead of the whole state.
  - **A failed save no longer leaves the device out of step (rev 2.2 item 1, after the code red-team).** Before, a save took its record texts at the call and a save queued behind it wrote them even after the earlier one failed; the page then took its own change back, so the device could hold a group or vault in the index that the page had removed, or lose one (for good if the tab reloaded first). Now the caller hands its take-back to the save (`undo`): when a save fails — at the call or at its turn — the store runs it once, inside the save queue, before the next save starts and before the caller sees the error. Every save already waiting behind a failed one takes its record texts again from the page's state at its turn instead of using the ones from its call. The group create/change/forget, the shared-vault keep/drop and the kept-profile writes use this. Known and accepted: a rebuilt save may carry a later change whose own save is still waiting; if that one then fails, the device holds the change until the next save (the behaviour before P7, only after a failure).
  - **A save never writes a history this version cannot open (rev 2.2 item 2).** Each save first checks, the same way the one-time update does, that the records it is about to write could be loaded again. A history over the module's 8 MiB load input (measured: about 38,000 contacts with nothing but an ID) is refused with "Your message history is too large to save on this device." — nothing is sealed or written, and the device keeps the last saved history (before, such a save went through and Messages would never open again).
  - **The cut of the removed-contacts list is no longer silent (rev 2.2 item 3).** The list of contacts removed on this device keeps its last 1,000 entries. When a save cuts it, the cut shows once in the session log (`dropped`: `removed`) and the page's own list is cut the same way. An ID cut from the list that is still on the account's network contact list comes back at the next list merge.
  - **Not in this version (rev 2.2 item 4).** Deleting kept profile, vault and group records nobody points to any more waits for the groups stage (BUGS W-18): they stay on the device as before. (Built in 0.1.125, entry above.)
  - **The module side.** The state calls take their input from their own heap buffer (`nc_state_in_alloc`, up to 8 MiB, wiped on every path and refused after lock) — no ccall string, so no 1 MiB cap applies to the state as a whole (each sealed record stays ≤ 1 MiB); `nc_state_project` takes `{"state":"<text>","map":"<text>"}`.
  - **Own result.** The state calls answer in their own result (`nc_state_result`), never the shared `nc_result` an asynchronous call may still have to be read from: a save runs between another call's return and its read (builder report R13; `test/connect-state-wasm.test.js` checks the shared result is untouched).
  - **Rollback.** A site rolled back below 0.1.116 cannot read the new header and keeps Messages closed until the site is deployed forward; nothing is lost (khan decision 1, design rev 2).
  - **Tests.**
    - `test/connect-store.test.js` (new, fake core and a fake IndexedDB at the transaction level): the diff, the abort on a throwing put, snapshot at the call, the reservation before the first seal, the budget on the reserved value, a failed commit keeping its reservation and baseline, the migration's single commit (counter + N+1), fail-closed opens; since rev 2.2 also: the take-back of a failed save runs before the save queued behind it, which writes the taken-back state (and is the only one rebuilt — a save called after the failure keeps its own texts); a take-back that throws neither stops the queue nor hides the save's error; a save whose records would not load is refused and nothing is sealed; a cut `removed` list is reported and cut in the page's state.
    - `test/browser-connect-state.js` (new, `npm run test:state`): on the real module and Chromium's IndexedDB, a v1 database with groups, vaults, a kept profile, two contacts, a pending request, ACK values, a map-only ID, `listTaken` and a message migrates (counter + 5), reopens unchanged, a check-time save rewrites one record, a tampered record keeps Messages closed; since rev 2.2 also: a save of 38,000 contacts holding only an ID (load input over 8 MiB, checked in the test) is refused with the too-large text and leaves the database as it was.
    - The stage-1 vectors: the former "unrepresentable" cases are now ok-with-`dropped`; `test/connect-state-wasm.test.js` and `test_nc_state` read the new result shape and the wrapped input.
    - `test/browser-connect-queue.js`: its fake module answers the state calls with a reversible fake.

- **Messages checks again as soon as the page is shown (0.1.115, 2026-10-13).** Operator: "Connect açıldıktan sonra … arka planda mesajların, kontakların, kontak request'lerin check edilmesi için o sayfalara girilmesi gerekiyor … Mina'nın bana gönderdiği kontaktı görmedim … Node'un network'e connect olduktan sonra bunların yapılması lazım".
  - **What the code already does.** Once the Nodus connection is ready, the check round (requests, contacts, messages) runs every 30 seconds whatever tab is shown (`goOnline`). A reconnect starts one at once (`nodusReady` → `goOnline`). A new request updates the More badge at once (`syncRequests` → `render` → `onRequests`).
  - **What was missing.** A phone or browser pauses a hidden page's timers. After coming back, the next round could wait for the 30-second timer. The progress line shows only on Chats, so the check looked as if it started when Chats was opened.
  - **The fix.** A `visibilitychange` to shown starts a round at once (`sync` keeps its own guards). The exact cause of the reported case is not confirmed: the session log of such a case would show the round times.
  - **Test.** `test/browser-connect-queue.js`, with the clock frozen so the timer cannot fire: a shown page starts a requests read at once. Without the handler the test fails (checked).

- **The Messages state schema version 2, in C (stage 1 of P7, 2026-10-13; used by the pages since stage 2, above).** Design `docs/plans/2026-10-13-connect-core-p7-state-design.md` rev 2 (§2.0, §2.1, §2.2, §2.5, D1, D2), Kurultay #19.
  - **What it is.** `connect/nc_state.{c,h}`: a pure codec (no I/O, no clock, no keys) between today's one `state` record (v1) and the v2 records — one header (`state`: `nextSeq`, the known-ID ids, `removed`, `declined`, `vaults`, `groups`, and a `net` section with its own version for the DHT-protocol fields `seenOwn` / `listTaken`) and one record per known ID (`c` + 20 digits: contact, pending request, kept profile, chain name, "no name" time, and `net` with the salts, `listed`, ACK values and check time). PROJECTION turns the page's v1 object and the previous fp → id map into the canonical header and record texts; LOAD turns them back into the v1 object and the map, or answers "damaged" (fail closed). The migration is a projection with an empty map.
  - **Rules it keeps.** The v1 gate is `store.js` `checkState` exactly (its defaults, and `String()` of a non-string). Fields `checkState` does not check but v2 must type (a contact's fp / salt / listed, a pending request's time, the keys of `acks` / `ackSent` / `profileCache` / `dmSync`, extra keys) were refused as "unrepresentable" in stage 1; since stage 2 (rev 2.1) they are left out or defaulted and listed as `dropped`. Duplicates: the first contact entry of an ID wins, the pending requests keep the last entry at the first position (as the page reads them today). Ids stay stable across saves; new ones come from `nextSeq` — contacts, then pending-only IDs, then the rest ascending. `removed` keeps its last 1,000 entries. Canonical bytes: no whitespace, fixed field order, absent fields left out, every number a decimal string. LOAD re-projects what it read and refuses anything that does not come back byte for byte.
  - **Exports.** `nc_state_project` / `nc_state_load` in `connect/nc_wasm.c` (synchronous, no session, input through the heap buffer); `core.stateProject` / `core.stateLoad` in `src/connect/core.js`. `connect/nc_jsjson.c` is now in the shipped module (it was in the test build only).
  - **Tests (written; the pages do not call these yet).** `test/vectors/connect-state/*.json` (hand-specified: projection, round trip, load failures), run natively by `connect/tests/test_nc_state.c` (ASan + UBSan) and through the module by `test/connect-state-wasm.test.js`, which also checks every vector against the real `checkState`.
  - **Limits (stage 1).** One state input through the heap buffer was at most 1 MiB, and the fp → id map at most 256 KiB; since stage 2 both go through the state buffer (8 MiB). No version bump: nothing a user saw changed.

- **Network connection settings only where there is a choice (0.1.114, 2026-10-13).** Operator: "settings'te cpunk endpoint ne … Kaldır CPUNK'ınkini … Tek seçenekli ağlarda gizle".
  - **The problem.** Device & settings showed "Network connection settings" for whichever network was selected, even when it had a single provider (Cellframe "CPUNK network", TRON, Solana, Ixios). There was nothing to choose, and it was a technical setting.
  - **The fix.** `src/config.js` `rpcChoiceOffered` (two or more providers) now decides whether `src/app.js` shows the block, populates the choice, and accepts Apply. Ethereum and BNB Smart Chain keep it; the providers themselves are unchanged.
  - **Tests.**
    - `test/mainnet-config.test.js`: which networks are offered.
    - `test/browser-smoke.js`: the block is hidden for TRON, Solana and Cellframe and shown for BNB and Ethereum. The zero-balance check now waits until SOL has been READ as 0; a check before the read raced it, because an unread row always stays.

- **Assets you do not hold are left out of the list (0.1.113, 2026-10-13).** Operator: "sıfır olan bakiyeleri göstermenin bir anlamı yok … settings olması lazım, bir tane sıfır bakiyeleri gizli gibi … Hiç olmayan … Kaç dolar olduğu değil, bir şey olup olmadığı önemli".
  - **The rule.** `src/portfolio.js` `zeroRow` / `groupAssets(…, { hideZero })` hides a row whose amount was read as exactly 0. It goes by the amount, never by the dollar value: an unpriced asset that is held, like CPUNK, stays.
  - **What always stays.** A row whose amount is not known (reading, failed, not read) stays, because it may hold something. NODUS always stays: it is the wallet's own asset, and Send / Receive start there.
  - **Several networks.** An asset held on some networks shows only those networks.
  - **Empty list.** When a network filter leaves nothing, the list says so ("Nothing held here yet …").
  - **The setting.** Device & settings → "Show assets with a zero balance" (both sites; `src/zero-balances.js`, key `nodus.showZeroBalances`), off by default. It is a per-device convenience kept in localStorage, like the automatic lock.
  - **Tests.**
    - `test/portfolio.test.js`: held / zero / unread / unpriced / NODUS / per network / empty filter.
    - `test/browser-smoke.js`: unchecking the box removes SOL, which is read as 0; NODUS stays; checking brings SOL back.
    - The smoke and Ixios suites run with zero balances shown, because they work with every row. Their "nothing stored" checks ignore only this test-set key.

- **A saved wallet with many contacts keeps saving (0.1.112, 2026-10-13; BUGS W-15).**
  - **The defect.** Nodus Connect keeps its whole state of a saved wallet in ONE sealed record (`src/connect/store.js` `STATE_ID`): contacts, ACK times, kept profiles' index, check times, chain names, groups and vaults. A record's plaintext was capped at 64 KiB (`PLAINTEXT_MAX`; `connect/nc_wasm.c` `NC_HIST_PT_MAX`). The cap existed because the record crossed into the module as a hex string, which Emscripten copies onto the 1 MiB C stack.
  - **The measurement.** About 1 KB per contact. The cap was crossed at about 60 contacts: 20 contacts take 20.9 KB, 50 take 52.0 KB, 80 take 83.1 KB. From then on every save failed with "This is too large to save on this device." Received messages were not kept, a check round failed every time, and sending failed too.
  - **The fix.** `nc_hist_encrypt(store, id, counter)` and `nc_hist_decrypt(store, id, nonce, tag)` now take the record's bytes from the heap input buffer the group calls already use (`nc_group_in_alloc`, filled in the same queue slot by `src/connect/core.js` `putHistory`). The cap is now that buffer's, 1 MiB: about 1,000 contacts.
  - **Stored records are unchanged.** Key, AAD and layout are the same, so every record already kept on a device opens.
  - **Since 0.1.116.** The state is split into one record per known ID (P7 stage 2, above).
  - **Tests.**
    - `test/connect-history-wasm.test.js` (new) runs on the real module (parity build, `NODUS_SEND_PARITY_OUT`):
      - a 200 KB record seals and opens byte for byte;
      - one flipped bit, or another record id, does not open;
      - 1 MiB + 1 byte is refused;
      - with `NODUS_CONNECT_OLD_OUT` (the 0.1.111 parity build), a record sealed by the old module opens with the new one.
    - `test/connect-ui.test.js`: 200 contacts with every map filled fit one record.
    - `test/browser-connect-queue.js`: its fake module serves the heap buffer.

- **Contacts checked by the last message time (0.1.111, 2026-10-13).** Operator: "en son mesajlaştığımız kişilerden başlayarak çekmek lazım … hiç mesajlaşmadıklarımı falan çekmeyi de unutmamak lazım". Each check round (`text.js` `checkOrder`) now takes first the contacts with a message on this device — in or out — the one we last wrote with first, by the message's time as the chat shows it (`shownAt`: the sender's time, never later than its arrival; our own send time); equal times go by the local sequence, later first. Every other contact follows in list order and is still checked every round. The last-check times (`dmSync`) no longer take part: before, contacts never checked came first and "newest" was the local sequence alone, so an old history read late counted as new. Only a message whose `at` is a safe-integer Number counts (|at| ≤ 2^53 − 1; every stored message's `at` is `Date.now()`); any other `at` is ignored, never converted, so every compared time is an exact integer. The C rule moved with it (`connect/nc_rules.c` `nc_check_order`: no `dmSync` argument, times held exactly in 64-bit integers, the sender-time bound `s × 1000 ≤ 2^53 − 1` checked as integers; `nc_rules_json.c` reads `at`), and the shared vectors were regenerated from the JS (`test/tools/gen-connect-rule-vectors.mjs`: `rules.json` 441 → 496 vectors, `checkOrder` 14 → 69 — the `at` forms that count and those that are ignored, ±(2^53 − 1), 2^53, the `senderTs` cases and the safe-integer edge of `senderTs × 1000`).
- **Earn shows the network's total stake (0.1.110, 2026-10-12).** Operator: "Total network'taki stack durumunu görebiliyor muyuz?" → "Ekle".
  - Above the witness list, a card "Staked on the network" shows the total, then how much of it is witness bonds and how much is delegated, and across how many witnesses.
  - It is summed in the wallet from the same witness list Earn already reads (`src/adapters/nodus.js` `networkStake`, returned by `stakingOverview` as `network`). No new request is made.
  - It uses Scan's rule (`explorer/src/exp_http.c`, "Staking"): only BONDED witnesses count, i.e. active or eligible. Their bonds (`selfStake`) and the NODUS delegated to them (`delegated`, self-delegations included) are added up exactly, in BigInt.
  - Leaving, stopped and auto-retired witnesses are left out.
  - When the node lists only the first witnesses (`truncated`), the total reads "at least …".
  - Code: `index.html`, `connect-site/index.html` (`#stake-network`), `src/app.js` (`renderNetworkStake`, cleared by `hideStaking`), `src/style.css` (`.stake-network`).
  - Tests: `test/nodus-send.test.js` covers the sum (statuses, exact amounts, the truncated flag, an empty list) and `stakingOverview`'s `network`.
  - Not covered by any browser test: the card being drawn. No browser suite has a staking-ready client, the same as for the rest of Earn. Its layout was checked once by a screenshot at 390 and 320 px: no horizontal scroll.
- **The Connect core reads no clock (0.1.109, 2026-10-12).** Kurultay #17 item 5 (`docs/plans/decisions/2026-10-12-kurultay-17-summary.md`, APPROVED), the first step of the next core package: every time the library writes — a contact request's timestamp and expiry, a profile's timestamp, a contact list's timestamp, every PUT's seq — now comes from the caller (`nc_ctx_t` `now`, unix seconds; `nc_request_build` takes `now`), so a test or a native client (the CLI) can pin it; 0 is refused (`NC_ERR_ARG`), never written as a stamp. The four `time(NULL)` calls (`nc_requests.c`, `nc_profile.c`, `nc_contactlist.c`, `nc_read.c` `nc_put`) are gone. The browser entry sets `now` from the page's clock at the start of every export (`nc_wasm.c` `nc_begin`) — what those calls read before — so the site behaves as before; the shipped module `src/nodus/send.wasm` is rebuilt. Tests: `connect/tests/test_nc_wire.c` (a request carries exactly the given time and expiry; 0 refused), `test_nc_fault_matrix.c` (a fixed `now`); native ctest 6/6; node --test with the rebuilt parity builds (the parity release build byte-identical to the shipped module) and all nine browser suites.
- **A network badge changes only the TRANSFER NETWORK box, whose buttons follow the network; less on the home screen (0.1.108, 2026-10-12).** Operator, correcting 0.1.107: "bastığımız zaman sen direkt send receive aşağı QR kodunu oraya gönderiyorsun … istemiyorum … network nodus yazıyor. Onun değişmesini istiyorum … Cellframe'e geldi. Send kapalı. Sadece receive var … Swap yok … Earn yok … Ethereum'a geldi … send receive açık … ileride earn … swap koyarız".
  - A badge now chooses the network with a new action, `choose` (`app.js` `selectAsset`): the network changes, the TRANSFER NETWORK box below names it, and nothing scrolls or opens — 0.1.107 used the holding row's `select`, which on a single-column screen scrolled to the Send / Receive panel and its QR.
  - The box's buttons follow what the chosen network can do (`app.js` `showTransferActions`, from `selectChain`): Send is disabled on a receive-only network (Cellframe, Ixios; Nodus until its send module is ready) with that network's reason as its title; Earn and Swap appear only for Nodus (Earn disabled until staking can be read, Swap not yet usable). A new action on another network later is one line there.
  - *Less on the home screen* (operator: "bir dolu bilgi yazıyor … Gerek yok onlar artık … bastıkları zaman o network'te ne yaptıklarını görüyorlar"; "refresh networks … Ona da gerek yok. Otomatik refresh ediyoruz zaten"; "yeşili kaldıralım. Sadece sarı ve kırmızı"): the portfolio's scope paragraph ("Supported assets on … count toward the estimated total") is removed with its code (`app.js` `showPortfolioScope`); both Refresh buttons ("Refresh all networks", "Refresh all") are hidden while balances update automatically — the default — and come back when automatic updates are set to Off, the only way left to read again then (`portfolio-view.js` `setAutoRefresh`); a badge shows a light only for a problem — amber (shown as last read) or red (the last read failed); a current or not-yet-read network has none.
  - Tests: `test/browser-portfolio.js` (at 1440 and 390 px: a badge press does not scroll; the box says Ethereum / Cellframe / Nodus; buttons: Ethereum Send + Receive, Cellframe Receive with Send disabled and titled, Nodus Earn and Swap present, Swap disabled; lights shown only for amber / red; the light's position measured with every badge set amber for the check), `test/browser-smoke.js` (no scope paragraph; both Refresh buttons hidden by default, back with automatic updates Off; Send disabled with its reason on receive-only NODUS, leading to the send block on Ethereum), `test/browser-ixios.js` (no scope paragraph). The tests press the hidden Refresh buttons through the page once enabled (a read in flight disables them — a first version clicked without waiting and the press was ignored). node --test with parity builds and all nine browser suites.
- **A network badge chooses the network for Send / Receive; Earn always there; Swap shown, not yet usable (0.1.107, 2026-10-12).**
  - *Badges* (operator: "clickable yap … Ethereum'a bastı … send receive … network seçebilirsin"): each badge above the holdings is now a button (`portfolio-view.js`): pressing it switches the Send / Receive panel to that network, exactly as a click on a holding row does (`selectAsset(chain, symbol, 'select')`: on a single-column dashboard it also scrolls the panel into view). The chosen network's badge is marked (`aria-pressed`, a lime edge) and follows any other way of choosing (`setSelected`). The global button look is undone for badges (`button.network-health`). The light and its words (title / accessible name, now "… Use Ethereum for Send / Receive") are as in 0.1.106.
  - *Swap* (operator: "send receive ve earn … yanına bir de swap getir. Ama swap disabled yap şu anda"): a Swap button next to Send / Receive / Earn in both sites (`#quick-swap`), disabled, with a "Soon" mark and a not-allowed cursor. It does nothing yet.
  - *Earn always there* (operator: "bizde earn olması lazım"): the Earn button beside Send / Receive was hidden until the wallet was connected and staking could be read; it is now always shown, disabled with the reason as its title ("Earn opens once the wallet is connected to the Nodus network.") until then (`app.js` `setEarnAvailable` sets `disabled`, no longer `hidden`; the Earn link in the navigation and the staking page still appear only when staking is available).
  - Tests: `test/browser-portfolio.js` (Ethereum badge → `#chain` ethereum, one badge marked, the receive heading says Ethereum; Solana by keyboard → solana, marks move), `test/browser-smoke.js` (Swap visible, disabled, "⇄ Swap SOON"; Earn visible and disabled with its reason when not connected); node --test with parity builds and all nine browser suites. Not tested in a browser: Earn turning enabled (no test has a staking-ready client).
- **Badge lights on the right, centred; counterparties' names kept with a saved wallet (0.1.106, 2026-10-12).**
  - *Lights* (operator: "tam ortalamak lazım … sağa dayalı olması lazım"): each network badge's light is now its last item, pushed to the badge's right edge (`margin-left: auto`; on narrow screens the badges are wide boxes) and centred top to bottom (`align-self: center` — narrow screens align the badge's text to the top, which had pulled the light up).
  - *Names* (operator: "kişi adlarını cüzdanda saklamayı da yapabilirsin"): the chain names of the NODUS account history's counterparties were asked again every session and kept only in memory, so Activity showed short IDs until the answers came. A saved wallet now keeps them in its encrypted identity record (`activity-storage.js` `peers`, fingerprint → name, the last `IDENTITY_PEERS_MAX` = 200 learned; the record's limit raised to 60,000 bytes so 200 names and the largest picture fit) and shows them at once on the next unlock (`app.js` `keptPeerNames`); this session's answer replaces a kept one, and "no name" removes it. Typed words keep nothing (decision 2026-10-02-device-cache-only-when-saved). Messages' own contact names are unchanged: they live in Messages' history and appear when Messages opens.
  - Tests: `test/browser-portfolio.js` (every badge: the light is the last item, right of the name, at the right edge within 1 px, centred within 1 px — at 1440 and 360 px), `test/activity-storage.test.js` (`peers` round trip with 200 names and the largest picture; more than 200, bad fingerprints, names or types refused); node --test with parity builds and all nine browser suites. Not tested end to end: a saved wallet's Activity showing a kept name before this session's lookup (the unit test covers the record, the code path is the map in `renderNodusHistory`).
- **Own reactions and messages appear at once (0.1.105, 2026-10-12).** Operator: "mesajların altına el işareti falan koyuyorsun. Onlar adam gibi çalışmıyor … bazen gözüküyor, bazen gözükmüyor … ben gönderdiğim halde benim ekranıma bile geç düşüyor". Cause (read in the source, then reproduced): with a saved wallet, keeping a message seals each record in the module, and that call goes through the wallet's ONE operation queue (`src/connect/core.js` `historyEncrypt` is a queued "local" call; `src/nodus/client.js`); `messages.js` drew a reaction or a message only after keeping it, so it waited behind whatever network read held the queue — a contact read can take several request timeouts — and that twice per message (the record and the state). Now `send` and `sendAction` (reactions, delete notices, payment cards) draw it at once, clear the composer at once, keep it right after, and publish only once kept; if keeping fails it leaves the conversation again (`unshow`), the typed text comes back and the error is said. Unsaved wallets never waited (their history is memory only). Still as before: what the OTHER side sends arrives with the next check (every 30 s, `SYNC_MS`), not instantly — the web has no push from the nodes yet. Test: `test/browser-connect-queue.js` (`npm run test:queue`; a saved wallet's history on IndexedDB with the module's history calls faked, and the fake client's connect / connectLocal in ONE serial queue like the real one: while a contact read is held, a 👍 and a typed message are drawn within 2 s, the composer is empty, nothing is published; released, both are published; on 0.1.104's `messages.js` it fails at "the reaction is drawn while the read is held"); node --test with parity builds and all nine browser suites.
- **Messages show when they were sent; someone's profile opens from the chat; the lock line says the chosen time (0.1.104, 2026-10-12).** Operator reports the same day.
  - *Message time* ("attığın mesajların tarihi chat'i açtığın tarihmiş"): an incoming bubble, its day separator and the chat-list time showed `at` — when this device first read the message — so everything that waited while Messages was closed showed the time it was opened. Now they show when the sender sent it (`senderTs`, Unix seconds — a moment, not a time zone; each viewer sees it in their own zone), as the app does (`messenger_transport.c` `msg_timestamp`). The sender's clock is checked by no one, so the shown time is never later than the arrival (`text.js` `shownAt`): a message cannot have been sent after it arrived. Own messages show when they were written. The order stays local (`compareLocal`); the menu's details still give both times.
  - *Their profile* ("ismine veya … resmine basınca profilini göstermesi lazım … Profil sayfası güzel olsun"): the picture and name at the top of a conversation open a profile card (`messages.js` `showPeer`, a button-role area that the keyboard opens too): the picture, the name (a chain name with its check mark, else the profile's own name marked as such, else the short ID), whether they are a contact or a request is pending, About (the bio), Location and Website (an https link only), and the full ID with Copy. Read-only, from the signature-checked profile this session already holds — nothing is read for it; every text of theirs is shown as someone else's text (`dom.js` `untrusted`).
  - *Auto-lock line* ("auto lock … 10 minutes yazıyor … settings'ten okuması lazım"): the open wallet's bar said a fixed "Auto-lock after 10 minutes of inactivity" in both sites' HTML since before the time became a setting (0.1.89, default 15). Now it shows the chosen time and follows a change (`auto-lock.js` `autoLockBarText`, "Auto-lock off" for Never).
  - Tests: `test/connect-ui.test.js` (`shownAt`: earlier sender time, a "future" sender clock, unusable values, own messages), `test/auto-lock.test.js` (the bar text; both HTML files), `test/browser-messages.js` (the reply bubble's time is B's sent time; the profile card: standing, About, Location / Website, the ID, Esc, Enter), `test/browser-smoke.js` (15 → 5 → off in the bar); node --test with parity builds and all eight browser suites.
- **Network badges show a light instead of words (0.1.103, 2026-10-12).** Operator: "balansız thread diyor … onun yerine … yeşil bir ışık … stale olanlar … sarı … bağlanamayanlar kırmızı". Each badge above the holdings is now a coloured light, the network's icon and its name (`portfolio-view.js` render, `style.css` `.health-light`): **green** — every balance of that network read and current; **amber** — shown as last read (out of date, or the network has no balance source yet but a kept value); **red** — the last read failed (a kept value may still be shown, marked "Read failed · last read"); **grey** — not read yet. The light pulses while a read runs and keeps its colour meanwhile (still while `prefers-reduced-motion`). The former words ("Ethereum · Balances read") stay as the badge's title and accessible name (`role="img"`); `data-health` (`current` / `old` / `failed` / `none`) and `data-reading` carry the state for tests. Tests: `test/browser-portfolio.js` (pulsing and green during a Refresh, amber 7 minutes later), `test/browser-ixios.js` (green when read, red after the wrong-genesis read, green again), `test/browser-smoke.js` (grey Nodus with no balance source); node --test with parity builds and all eight browser suites.
- **The holdings list no longer blanks on Refresh, icons no longer blink, a confirmed send updates the balance at once, a new list order, the QR centred (0.1.102, 2026-10-12).** Operator reports the same day.
  - *Icons blinked out on every redraw* ("ikonlar gidiyor, sonra geri geliyorlar"): since the nginx cache rules of 2026-10-12 only content-hashed files are cached and everything else is `no-store`; the coin icons were served from `public/assets/coins/` under fixed names, and `render()` rebuilds the list on every answer, so each icon was fetched again and showed empty until loaded. The icons now live in `src/assets/coins/` and are named one by one in `portfolio-view.js` (`new URL(…, import.meta.url)`): small ones are inlined as `data:` URLs, the others get content-hashed names the sites cache for a year. Ixios's icon is only in a build with Ixios on. `data-icon` on each icon names its file (tests).
  - *Refresh emptied every row and the total* ("refresh ettiği anda hepsi boş oluyor"): Refresh set every balance to "Reading…" and dropped the prices first. Now it keeps what is shown until each answer replaces it — only a row with no balance yet says "Reading…", the network badges say "Reading" while their read runs — and a failed price read keeps the prices, which still expire by their own age, as after an automatic read.
  - *The balance stayed old after a send* ("14 milyon … 3 milyon götürmüşüm, hala 14 milyon"): when a transaction of this wallet is confirmed, its network's balance is now read again at once in the background (`portfolio-view.js` `reread`, called from `app.js` `checkRow`); before, only a NODUS claim did so, and other sends waited for the next automatic read or a Refresh.
  - *Order* (operator: "En üstte Nodus … tüm stable coin'ler … Ondan sonra networkler … chain name'ine göre"): NODUS, then USDT, USDC, DAI, USDD, then every other coin by its network's name — BNB Smart Chain, Cellframe, Ethereum, Ixios, Solana, TRON (`portfolio.js` `groupAssets`, compared case-insensitively code unit by code unit, the same on every device).
  - *QR* centred in the receive panel.
  - *Card text lower case* (operator: "uygun öyle yap"): `parseTransfer` / `ownReactionOn` lower only A–Z (`actions.js` `asciiLower`), as the shared C core does. Nothing on screen changes: a card's chain text is never shown (`messages.js` `KNOWN_CHAINS` names it from a fixed list, else "another network"). (Corrected 2026-10-12: this entry first said the shown chain name of another network's card could differ — it cannot.)
  - *Ixios-off builds* named Ixios again since 0.1.97 (the saved-identity record listed the network keys by name): the keys are now checked by form (`activity-storage.js`), so a build without Ixios carries no mention of it and still reads a record a build with it wrote.
  - Tests: `test/portfolio.test.js` (the order with and without network names), `test/activity-storage.test.js` (keys by form), `test/connect-actions.test.js` (A–Z lower case), `test/browser-portfolio.js` (during a gated Refresh the amount and total stay and the badge says "Reading"; a failed price read keeps the prices, prices that arrive out of date are dropped; icons cacheable; the balance expiry check moved from 5 to 7 minutes — with the 5-minute automatic read of 0.1.93 a balance counts until 2 minutes past the next read, a change this test was never updated for), `test/browser-smoke.js` (QR centred: equal margins; the old style measured 0 / 246 px), `test/browser-ixios.js` (passes again). node --test 442/442 with parity builds; test:connect / browser / security / portfolio / ixios / vaults / messages / requests. Note: test:portfolio and test:ixios had not been run since 0.1.93 / 0.1.97; on 0.1.101 test:portfolio fails at its failed-price check (cause not investigated; that check is rewritten here for the new rule).
- **The reaction kept over the outbox limit is the one the receiver sees last; a card name never splits an emoji (0.1.101, 2026-10-12).** Both from the review of moving the messaging rules into the C core (`docs/plans/2026-10-12-connect-core-p1-rules-design.md` rev 2); the operator approved both ("Tamam, önerilerine devam edelim"). The C port copies this behaviour, so it changed in JS first.
  - *BUGS W-12:* over 50 waiting messages, `text.js` `pendingOutbox` drops a reaction that a later one of the same target and emoji overrides. "Later" was the local order; the receiver replays reactions by the sender's time, then seq (`actions.js` `reactionSummary`). With the clock stepped back between an add (ts 100) and its remove (ts 99), the add was dropped although the receiver's replay keeps it — the sender saw the reaction on, a new receiver off. Now the overridden one is chosen in the replay order.
  - *Card name:* `buildTransfer` cut the recipient name at 64 UTF-16 units (`.slice(0, 64)`), which could cut an emoji in half and send the first half as a lone `\udXXX`. Now a cut that would leave half a pair drops it (`cardName`); the name is one character shorter in that case. The app does not cut at all (`chat_screen.dart:2622-2631`); cards from the app still read the same.
  - Tests: `test/connect-ui.test.js` (Astra's case: add ts 100 + remove ts 99 + 49 messages — the add is kept, the remove dropped; fails on 0.1.100's `text.js`), `test/connect-actions.test.js` (70 letters → 64; 63 letters + emoji → 63 letters; 62 + emoji → kept whole; no `\ud` in the card; fails on 0.1.100's `actions.js`); node --test with parity builds, test:connect / browser / security / vaults / messages / requests.
- **A contact is not lost to the module's key cache; no delivery confirmation across an unread day (0.1.100, 2026-10-12).** Both found in Kurultay #17 (the review of moving the messaging rules into the C core) and fixed now at the operator's word ("O bug'ı da düzelt arada").
  - *Key cache (BUGS W-10):* the module keeps the verified keys of at most 64 people (`connect/nc_wasm.c` `NC_PEERS_MAX`) and overwrites the oldest when full, while the page's own map still had that contact, so it never loaded it again: with more than 64 different people seen in one session (contacts, requests, group members), one contact's messages stopped being read and sending to them failed ("Load this contact's profile first.") until Messages was reopened. Now `messages.js` `withPeer` reads the profile again and retries once on that answer — salt reconcile and outbox publish — and the check round re-reads, in one more call, the buckets of every contact whose read gave that answer; the groups already did this (`groups/engine.js` `withPeers`, whose `needsProfile` is now exported and shared).
  - *Delivery confirmation (BUGS W-11):* the ACK (the "I have your messages up to time T" record the sender reads to mark messages delivered) was published even when one of the contact's day buckets could not be read; its value is the newest stored sender time, so it could cover older messages that unread bucket held, and a sender with more than 50 waiting messages (`text.js` `OUTBOX_MAX`) — or sending from another session — could stop republishing them. Now `text.js` `ackAllowed` requires a saved store, every message verified AND every bucket read; the next check reads the 8 buckets again (`complete` keeps the check time back) and the ACK follows then. Cost: "Delivered" can show one check later.
  - Tests: `test/connect-ui.test.js` (`ackAllowed`: saved / unsaved, a message that did not verify, an unread bucket); `test/browser-messages.js` (the first bucket read answers "profile first" until B's profile is read again: the same round recovers, one failed read, no "could not be checked"; on 0.1.99's `messages.js` it times out waiting for the messages); node --test with parity builds, test:connect / browser / security / vaults / messages / requests. How the tests can lie: the browser test's module is a fake; no browser test runs a SAVED wallet (the persistent store needs the history exports), so the ACK gate is proven by the unit test of `ackAllowed` and by reading its one call site, not end to end.
- **A sent contact request is a chat you can write in (0.1.99, 2026-10-12).** Operator: "birine friend request gönderdiğimiz zaman onu bizim direkt kontak listemize eklese. Pending olarak kalsa ama … chat şeyine bassak"; of the two ways put to him (write only after acceptance, or write now and deliver on acceptance) he chose the second ("birinci yoldan devam edelim"). The person a request was sent to (`state.outgoing`) is shown in Chats with a "Request sent" mark until they answer (`messages.js` `pendingOf` / `chatPeerOf`, `renderChats`); opening it shows "Waiting for … to accept your contact request" and the composer works. A message written there goes to our outbox under the salt offered in the request (`publishOutbox`), the same salt the contact uses once they accept (`completeOutgoing` takes our offered salt; the receiver's Accept takes the request's salt), and the receiver's first check of a new contact reads the full 8 day buckets (`text.js` `contactNeedsFullSync`), so what was written in the last 7 days (`OUTBOX_LIFETIME_SECONDS`) reaches them. A publish that failed is tried again by the next check round, and on open, as for contacts. It is NOT a contact: the contacts screen, the contact list on the network, the request rules (HIGH-7 auto-approval only with our pending request) and the message checks still see only `state.contacts`; Shared vaults still offer only contacts. Withdrawing the request removes the chat from the list; the messages stay on this device. The add-contact result now says "They are in your chats now: you can write to them, and they read it once they accept." Tests: `test/browser-connect-requests.js` (the pending row and its mark, not a contact, the note, a message published with the offered salt to their ID, after acceptance the same conversation with no mark; it fails on 0.1.98's `messages.js` at the "Request sent" row); node --test 441/441 with parity builds, test:connect / browser / security / vaults / messages / requests. How the test can lie: the network is an in-memory fake; nothing proves the receiver's real check returns a message written before acceptance — that path is the same outbox read a contact's message takes.
- **Contact requests: one press, one request, and the result is plain (0.1.98, 2026-10-12).** Operator: "send request dedim … herhangi bir şey söylemedi. Bir daha bastım … sonra iki tane request gönderdi … tuşa bastıktan sonra belli olsun"; "trader'a iki tane connection request'im gözüküyor". Causes (`messages.js` addContact): the add button stayed pressable while a name was looked up or a request was sent, and the only feedback was the small grey hint line above the buttons; the "already requested" check reads `state.outgoing`, which was updated only after the send finished, so a second press sent again and `state.outgoing.push` kept two pending entries for one ID. Now one add runs at a time (`adding`; a redraw never unlocks it), the button says what runs ("Looking up…", "Sending…"), the result is a highlighted line ("✓ Request sent to trader1976. They appear in your contacts once they accept.", errors in amber, `.add-status`), a send replaces any pending entry for that ID, and pending entries already doubled are made one when Messages opens. Typing a new ID clears the last result. Tests: `test/browser-connect-requests.js` (two submits in a row: one `nc_request_new`, the highlighted result, the button back to "Send request"); node --test 441/441 with parity builds, test:connect / browser / security / vaults / messages / requests.
- **A saved wallet keeps its own identity; an unasked "accepted" says so; the two unrun paths tested (0.1.97, 2026-10-12).** Operator: "4'ü düzelt … 6 test … 7 id saklanabilir … başka saklanabilecek bir şey varsa o da saklanabilir". **Own identity** (decision 2026-10-02-device-cache-only-when-saved, addendum): a saved wallet keeps, encrypted under its own HKDF info (`activity-storage.js` `serializeIdentity` / `parseIdentity` / `checkIdentity`, storage key `nodus.identity.v1`), the receive-only addresses derived after unlock (NODUS = Nodus Connect's own ID, Cellframe, Ixios — `app.js` `noteIdentity` at each derivation) and the own chain name and picture the page last showed (`connect-main.js` reports them through `wallet-extensions.js` `reportOwnIdentity`). On unlock they are shown at once (`showKeptIdentity`: the `ownIdentityKept` event to the shell; the portfolio rows of those addresses, deferred until the wallet view is drawn) while the addresses are derived again; a derived address always wins and is the only one used to sign, receive or connect; a kept name is shown like any unconfirmed name until a lookup answers; typed words keep nothing; deleting the saved wallet deletes it. The saved-wallet unlock now also derives the NODUS address first (0.1.96 did so only for typed words: `deriveOwnAddresses`). Measured, Connect build, CPU 6×, no node, 3 runs each, unlock click → own ID: 1.40–1.56 s before, now with the wallet view itself (0.90–0.94 s; the view 0.86–0.91 s before). **Unasked acceptance (BUGS W-09)**: an acceptance with no pending request of ours on this device (shown since 0.1.95) reads "Says they accepted a contact request from you. This device has no record of sending one — accept only if you know them." instead of their system-looking note. **Tests for the paths 0.1.96 could not run in a browser**: the "Sent from here" decision is now a pure function (`activity-storage.js` `sentRowsToShow`) and the payment-card copy rule too (`actions.js` `copyCards`); unit tests cover a confirmed send leaving only once the chain list shows it (hex without case, NODUS by wire, no page = nothing leaves) and the earliest confirmed card being the payment whatever order the cards were confirmed in. Tests: `test/activity-storage.test.js` (sentRowsToShow; identity record round trip, wrong key / wallet refused, bad shapes refused), `test/connect-actions.test.js` (copyCards), `test/browser-connect-requests.js` (the unasked-acceptance line), `test/browser-smoke.js` (a saved wallet writes its identity record; deleting the wallet leaves the storage empty); node --test 441/441 with parity builds (0 skipped), test:connect / browser / security / vaults / messages / requests.
- **Review fixes for 0.1.91–0.1.95; the last balance stays while reconnecting; the NODUS address first (0.1.96, 2026-10-12).** A defensive review of 0.1.91–0.1.95 (three read-only lenses, every claim re-read at source; BUGS.md W-05…W-08) found no HIGH and three MEDIUM, fixed here with the LOWs. Operator: "Başta yap, evet"; "disconnect olduktan sonra reconnect olana kadar en son balansları yüklese"; startup speed: "risksiz". **Activity (W-05, W-08)**: since 0.1.91 a confirmed send left "Sent from here" (and the saved Activity) at confirmation, before the account history was read again — on Ethereum finality is ~15 min and the history is read at most every 30 min — so it could be in neither list while the page said "listed below". Now a confirmed send leaves only once the chain's list SHOWS it — its wire or block (NODUS, `localRowsToShow`) or its hash (`renderActivity` marks it `listed`; `activity-storage.js` `confirmedOnChainList` needs `listed` and the LIVE status, so a row saved confirmed and not re-checked yet stays visible and abandonable); until then it is shown and saved. A confirmation on a network with account history triggers one history read (at most every 30 s) while that network is shown, and every history read re-draws Activity. **Payment cards (W-06)**: "a copy" is decided over all confirmed cards of one direction and wire — the earliest is the payment, whatever order they were confirmed in (a later card confirmed first and kept no longer stays a second "Received"); saving a verdict is out of the history-read block, with its own log line ("a verdict could not be saved"), so a failed save no longer turns this check's verdicts into "could not be found"; verdicts are set on the CURRENT record before saving, and `saveUpdated` carries a newer verdict over an older copy (delivery / publish marks); "Check now" pressed during a check runs one more check right after it. The 0.1.94 note that "Check now" opens no message menu proved nothing (a card's bubble has no menu) — the comment and the test now say so. **Contact requests (W-07)**: declined senders are `{ fp, at }`, one entry each, forgotten after 7 days as in the app (`messenger/src/api/engine/dna_engine_contacts.c:785-786`) and at most 200 (`text.js` `declinedNow` / `addDeclined`; `store.js` checks every entry; a bare ID saved before counts from now) — a stranger's flood of requests, declined, can no longer fill the one 64 KiB state record and stop every save. **Own name**: Messages passes whether its own lookup answered (`onIdentity` 5th argument), so its confirmed "no name" clears a kept name in the shell as the wallet's does. **Balances (W-08)**: Refresh pressed during an automatic read cancels it and reads at once (it was refused without a word); "Last refresh" moves only when a read brought something; a successful price read replaces every quote (a quote the source no longer vouches for is dropped); the page-shown check runs after the page's own handlers (an idle page is locked first, then nothing is read); changing an endpoint no longer triggers an automatic read 30 s later; a long card amount wraps. **Last balance while reconnecting** (new): a network with no balance source for the moment — NODUS while its connection is made or made again — shows the balance last read for its address, as "Last read HH:MM" (never priced, never in the total); `setNetwork` keeps the address, and the NODUS address reaches the portfolio as soon as it is derived, so a saved wallet's kept NODUS balance shows before the connection. **Startup**: the NODUS address (Connect's own ID) is derived first, Cellframe and Ixios after it (`nodusAddressFirst`); measured on the Connect build, CPU slowed 6×, no node, 3 runs each: ID 1.85–2.01 s → 1.66–1.73 s after the click, wallet open unchanged (~1 s). Tests: `test/activity-storage.test.js` (kept until listed; live status decides), `test/connect-ui.test.js` (declined: once, 7 days, capped at 200, < 40 KB), `test/balance-refresh.test.js` (an unavailable network shows its last balance), `test/browser-smoke.js` (a confirmed Ethereum send the account history does not list stays, also after a reload from the saved copy); node --test 438/438 with parity builds (0 skipped), test:connect / browser / security / vaults / messages / requests. How it can lie: the path where the history DOES list the send (and it leaves) and the copy rule's out-of-order case are read in the source, not run in a browser test; the Samsung bubble fix and the connection-lost display need a phone / a live node.
- **Contact requests: an acceptance is never dropped when this device lost its own pending request (0.1.95, 2026-10-12).** Operator: "A, B'ye istek gönderiyor … kabul ediyor … ekranında yok hala"; "Nodus Connect lazım … patlamasın iki kontaktın zımbırtısı". Cause: `messages.js` syncRequests skipped every acceptance (`request.acceptance === true`) that had no pending outgoing request on this device, citing the app's HIGH-7 rule. A memory-only session (typed words) or another device does not keep that record, so A sent the request, B accepted, and A silently dropped the acceptance — B had A, A never had B. HIGH-7 in the app (`messenger/src/api/engine/dna_engine_contacts.c:555-591`) forbids only the AUTOMATIC approval without our pending request; such an acceptance is stored there as an ordinary incoming request. Now the page does the same: it is shown under Contact requests with Accept / Decline (no automatic approval; a decline is kept and nothing is written). The change came as commit 1975b658 (2026-10-09, pushed to the GitHub mirror only), merged here; its test `test/browser-connect-requests.js` never passed as committed because its page loaded messenger.css without style.css (the hidden profile screen covered the buttons) — fixed, documented, and wired as `npm run test:requests`: it fails on 0.1.94 at "the acceptance must remain visible" and passes now. node --test 436/436 with parity builds (0 skipped), test:connect / browser / security / vaults / messages / requests.
- **Payment cards: a settled verdict is kept; "Check now" (0.1.94, 2026-10-12).** Operator: "payment gönderdikten sonra chatten waiting for chain diye kalıyor"; "bir kere validate edildikten sonra her seferinde check etmesine gerek yok … üstüne bastığın zaman check etse yeterli"; "denied ise denied olarak göstermeli ve o şekilde kalmalı … valid ise … o şekilde kalması önemli". Until now a card's verdict lived only in this session (`transferVerdicts`), so every unlock checked every card again. Now a verdict that is final on the chain's evidence — "Sent / Received · block H", "Not confirmed by your account history" (the wire is there with other values), "a copy" — is stored on the card's own message record (`verdict`, `messages.js` keptVerdict / cardVerdict, saved with `saveUpdated`; a saved wallet keeps it across unlocks, typed words only for the session) and is never read again. "Waiting for the chain" and "Could not be found …" are not kept: they are checked after the message rounds as before, and at once with the card's new "Check now" button (which, like a link, opens no message menu). The stuck "Waiting for the chain" itself is NOT explained yet: the card's id and the node's history id are the same preflight wire_id on both sides (`adapters/nodus.js` builtWire ↔ `nodus_witness_addr_index.c:498`), and the history is owner-gated so it could not be read from here; each check now writes one session-log line ("Payment cards: N checked against M history rows …; not found yet: <first 8 hex of each wire>") so the next stuck card can be traced. Tests: `test/browser-messages.js` ("Check now" settles a waiting card to "Sent · block 950" once the history holds it; a settled card offers no button; the menu stays closed). How it can lie: the harness wallet keeps memory only, so keeping the verdict across an unlock is read in the source, not run.
- **Balances update by themselves; message bubbles no longer squeezed on Samsung Internet (0.1.93, 2026-10-12).** Operator: "bir süre sonra kaç para değerimiz olduğu siliniyor … silinmeden önce refresh etse … settings'e koyabilirsin, 5 dakikada bir 10 dakikada bir … herhangi bir chain'i klikleyip bir şey göndermek istediğimiz zaman o chain'i de arka planda güncellesin", and a phone screenshot (Samsung Internet, connect.nodusnetwork.io) where "Yes" stood one letter wide and every bubble was about 48 px narrower than its text. **Balances**: until now balances and prices were read only when the wallet opened and on Refresh (`portfolio-view.js` refresh); after 5 minutes a balance was "out of date" and left the total, prices after 15 (`portfolio.js` BALANCE_MAX_AGE / PRICE_MAX_AGE). Now Device & settings has "Update balances automatically" — every 2 / **5 (default)** / 10 minutes or Off (`src/balance-refresh.js`, kept in this browser as `nodus.balanceRefreshMinutes`; a missing or unknown value gives 5). While it is on and the page is shown, every network and the prices are read again in the background (`setAutoRefresh` / `autoTick`, checked every 30 s, nothing read while the page is hidden, read at once when it is shown again after the interval); the shown values stay on screen while they are read, a failed automatic read keeps them, and a balance counts until two minutes past its next read (`portfolioSnapshot` `balanceMaxAge` = minutes + 2, never shorter than the 5-minute default) — so nothing is crossed out between reads, and a balance that could not be read goes out of date as before. Choosing a network (Send / Receive) reads that network's balance and the prices again in the background when they are older than a minute (`freshen`, from `setSelected`). **Bubbles**: since 0.1.89 the 48 px gap beside a bubble was padding on its row (`.message-row`, sized by its content) and the bubble's width a percentage of that row; the screenshot's widths are each bubble's text minus about 48 px, i.e. a row sized WITHOUT its own padding. Now the gap is the row's own max-width (`calc(100% - 48px)` of the message line, whose width is the list's) and the bubble's limit is a plain 560 px — no padding and no percentage of a content-sized box (`messenger.css`). Not reproduced here: Chromium and WebKit (WebKitGTK 2.50) drew the old rules correctly at 320–390 px; the change keeps their drawing the same (checked in both) and is to be confirmed on the phone. Tests: `test/balance-refresh.test.js` (choices, storage, the longer count while reading automatically), `test/connect-smoke.js` (the control, its default and storage), `test/browser-messages.js` (at 360 px every short text stays on one line in its bubble); node --test 436/436 with parity builds (0 skipped), test:connect / browser / security / vaults / messages.
- **Nodus Connect: the own ID shows as soon as the wallet knows it and stays through a lost connection; the bottom bar comes back after "Send NODUS" (0.1.92, 2026-10-12).** Operator reports: "ilk açılışta … your chain ID, your name falan diyor … sanki önce connect olmaya çalışıyor"; "connect olmadığı sürece ve connection koptuğu sürece ID gidiyor"; "chat ekranındayım, send dedim … alt taraftaki menü kayboluyor". Causes, read in the source: the Home / More identity came ONLY from Messages (`messages.js` onIdentity), which reports it after its own local open — after the wallet derived the NODUS address (`app.js` showNodusAddress), the 3.4 MB module identified the same keys again (`startNodusSend` client.identify) and Messages derived them a third time (`core.unlock`); and a connection lost after it was ready closes Messages (`nodusClosing` → closeMessages → wipe), which took the ID with it until the reconnect had reopened Messages; the wallet's name answer is reset on the same loss (`app.js` hideName). Measured on the Connect build with no node reachable (Chromium, CPU slowed 6×, 390 px): wallet open 1.1 s, ID shown 3.1 s before, 2.1 s now (= the moment the address is derived); unthrottled 0.7 s → 0.4 s. Now `app.js` raises `nodusAddress { address }` once the address is derived on this device (`wallet-extensions.js` documents it) and the shell (`connect-main.js` identity) shows that address as the own ID before Messages has opened and while it is closed or reconnecting, with the last name and picture shown in this unlock (a chain name is permanent); a confirmed name lookup or Messages' own values replace them; the lock clears all. The bottom bar is hidden for a conversation / Contacts / Your ID & profile only while Chats is the tab shown (`syncPushed`): "Send NODUS" opens the Wallet tab with the conversation still open behind it, and the bar used to stay hidden there. The message check's status line names the contact being checked — "Checking messages: cenk · 2 of 13…" (its chain name, else its short ID: `messages.js` displayName, never a profile's claimed name; `text.js` checkingContactsText; operator: "hangi ID'yi kontrol ettiğini de yazsa"). Not changed: the key is still derived three times before Messages opens (one shared derivation is a larger change across the wallet, the send module and Messages), and names are kept on the device only for a saved wallet (decision 2026-10-02 device-cache-only-when-saved) — a wallet opened from typed words shows names once the network answers. How the tests can lie: the connection-lost path (ready, then lost) and the bar after "Send NODUS" need a live node or a conversation, which the offline smoke test does not have; both were read in the source, the first-open timing measured.
- **Activity: a confirmed send is listed once — under Account history (0.1.91, 2026-10-12).** Operator: "İkisi de aynı şeyi gösteriyor … bir tanesi cihazdan, bir tanesi chain'den. Cihazdan gösterenin bir anlamı yok" — the first option (keep only what the chain list does not show). Cause found: a saved Activity row did not keep the ids that match it to the chain list (`activity-storage.js` serializeActivity writes no `wire` / `block`), so after a reload a NODUS send could not be matched (`nodus/history.js` localRowsToShow) and showed in both lists; and every saved row, confirmed ones included, was reset to "pending" and verified on the network again at every unlock (parseActivity, by design). Now, on a network whose account history is read from the chain (NODUS, Ethereum, TRON, Solana, Cellframe — `activity-storage.js` `chainListsHistory`), a CONFIRMED send is neither shown under "Sent from here" (`app.js` renderActivity) nor saved (keptActivity drops it, live or saved earlier: `confirmedOnChainList`), so it is not verified again at every unlock. A send still waiting, and one that never made it (failed / expired / replaced / abandoned), is not in the chain list and stays, tracked as before; what holds coins (`lockedInputs`, the smart-contract one-pending reservation) reads unresolved rows only, unchanged. BNB Smart Chain (no account history read) keeps every row. The "Sent from here" hint says where a confirmed send goes. Tests: `test/activity-storage.test.js` (retention now shown with failed / expired rows; a confirmed NODUS row live or saved earlier is dropped, BNB keeps it), `test/security.test.js` / `test/vault.test.js` sample rows `failed` instead of `confirmed` (their subject is encryption and bounds), `test/browser-smoke.js` (the confirmed Ethereum send leaves "Sent from here", also after a reload from the saved copy; the abandoned one stays); node --test 433/433 with parity builds (0 skipped), test:connect / browser / security / vaults / messages.
- **Messages: send NODUS from a chat; payment cards checked against this device's own history (0.1.90, 2026-10-12).** Operator: "1 2 3, yapabiliriz" — the third package. Design: local `docs/plans/2026-10-09-connect-nodus-in-chat-design.md` (G1-G4). **Sending**: the conversation header has "Send NODUS"; it opens the WALLET's own Send form (Wallet tab, NODUS, the contact's ID as recipient — `connect-main.js` `host.payContact`), so the amount, the review dialog and the signing stay the wallet's existing path; the chat starts no signing (G3). Messages remembers that chat for 10 minutes; when the wallet's send of a plain NODUS transfer was accepted (`app.js` confirm-send raises `nodusSent { to, amount, wire, intentId }`), ONE card is posted in that conversation only (G4) in the app's own form `{"type":"token_transfer","amount":"<NODUS>","token":"NODUS","network":"Nodus","chain":"nodus","txHash":"<wire>","recipientAddress":"<fp>","recipientName":"<name>"}` (`actions.js` `buildTransfer`, `chat_screen.dart:2623-2631`). **A card is a claim, never proof**: its words come from THIS device's own owner-gated address history (`actions.js` `transferVerdict`: same wire, kind `spend_in` / `spend_out`, peer, native token, amount summed over the coins of that wire) — "Received · block H" / "Sent · block H", "Not confirmed by your account history — do not rely on this card" (the wire is there with another peer, amount or token — neutral words, since a payment from a shared vault carries the vault as payer), "Not on the chain yet — not received until this says so" / "Waiting for the chain" (re-checked at most every 60 s), "A copy of a payment card shown above — not a second payment", "Could not be found in what this Nodus node keeps — not confirmed" (history disabled, the wire cut at the last page read, or still missing an hour after the card arrived — polling stops), and for another chain "A payment on <name from a fixed list | another network> — it cannot be checked here" without an amount. Verdicts are kept per card record (`fp|seq`), never per wire, so a forged card naming someone else's real payment never inherits its "Received". A "nodus" card that is not well-formed (`validNodusCard`) is neither drawn nor polled. The thin core returns payment cards as `kind: 'transfer'` (`nc_plaintext_kind` `NC_MSG_TRANSFER`, native K13). Accepted: one node's history answer is trusted, as the wallet's balance is. Red-team: round 1 (payment cards, 8 findings) and a verifier round 2 (3 refuted claims + 1 new) — all read at source and fixed. Review of the 0.1.89 message actions (same round), fixed here: the automatic-lock choice read `localStorage` outside a try, so a browser that blocks site data stopped the whole wallet page (`app.js` `autoLockStorage`; every other storage use was already guarded); "Never" no longer holds a session this tab took over without opening a wallet (10 minutes, as before 0.1.89); a reaction emoji longer than 7 bytes is dropped, as the app's `char[8]` drops it (`message_backup.c:771-773`), so a reaction cannot carry text under a bubble; a right click or Enter on a link inside a bubble keeps the link's own behaviour; a held touch that outlives a redraw no longer opens a menu for a bubble no longer shown, and the menu scrolls inside a short conversation; the core classifies in the app's order — a payload carrying both reaction fields and `"type":"delete"` / `call_signal` / `group_invite` is that type, as in `messenger_transport.c:741-809` (native K14); a rejected payload's plaintext is wiped before it is freed; when the 50-message outbox is full, reactions give way before messages (a reaction a later one of the same target and emoji overrides first, then the oldest reactions — the app drops the oldest whatever it is, `dht_dm_outbox.c:312`); a second tap on the same reaction before the first is stored waits; links ending in a ")" that closes a "(" inside keep it; the "cannot show yet" note no longer names payments. Tests: `test/connect-actions.test.js` (verdicts, copies, forged cards, `validNodusCard`, the 7-byte emoji rule), `test/connect-ui.test.js` (outbox priority, link parentheses), `test/browser-messages.js` (cards incl. forged and copy, Send NODUS from the chat, a right click on a link opens no menu); node --test 432/432 with parity builds (0 skipped), native connect ctest 5/5 Default + Release 0 warnings, wasm 0 warnings, test:connect / browser / security / vaults / messages.
- **Messages: message actions, a polished conversation, and an automatic-lock setting (0.1.89, 2026-10-09).** Operator: "1 2 3, yapabiliriz" (actions, visuals, NODUS in chat — the last in a later release) and "settings'te auto log off … default 15 min". **Message actions** (1:1 conversations): a long press (a touch held 450 ms — iOS sends no `contextmenu`, hence the timer), a right click, Enter / the menu key on a focused bubble, or the "…" button (hover / focus) opens a menu: a strip of the app's 8 reactions, then Reply, Copy, "Delete for everyone" (own messages) and "Delete on this device"; Esc or a tap outside closes it. Everything is written and read in the DNA Connect app's OWN plaintext forms (`src/connect/ui/actions.js`, sources cited there), so the app and Jarvis's tool show the same: a reaction `{"target":"<content hash>","emoji":"…","op":"add|remove"}` (toggles replayed in sender-time order, chips under the bubble, own ones outlined), a delete notice `{"type":"delete","action":0,"hashes":[…]}` (drawn as "This message was deleted by the sender." / "You deleted this message."; applied ONLY to messages its author sent — stricter than the app, which marks by hash alone), a reply `↩ Re: <name>\n> <one-line quote, ≤100 characters>\n<text>` (drawn as a quote block; the quote is kept on one line so the app's reader splits it right). "Delete on this device" is a local record (`kind: 'hide'`, never sent). The content hash is SHA3-256(sender ‖ recipient ‖ text ‖ sender timestamp) — `messageHash` equals the app library's own stored hash (`test/connect-actions.test.js`, values produced by `message_backup_save` in a scratch database). Caveat from the app's code: its sender hashes with the QUEUED time while its Seal carries the SEND time, so a reaction to an app-sent message whose send was delayed may not find its target — in the app too; page ↔ page always matches. The thin core now returns reactions and delete notices with their `kind` instead of counting them as "other" (`nc_core.h` `nc_plaintext_kind`, `NC_MSG_*`; `nc_wasm.c` adds `kind`; native `test_nc_classify` K1-K12). **Conversation**: bubbles of one side within 3 minutes form a run (no tail, the time on hover / focus), delivery shown as ○ / ✓ / ✓✓ with the words in the title, the sender's clock moved from under every bubble to the bubble's title and the menu's details, the date stays at the top while its day scrolls (sticky), https links are clickable (`text.js` `linkSegments`: https only, no user:pass, trailing punctuation outside, the parsed href — an international host shows as punycode; nothing is fetched, no preview), a "jump to the newest" button with the count that arrived meanwhile, new bubbles slide in once (never with reduced motion), the chat list shows "Message deleted" for a deleted last message. **Automatic lock** (Device & settings, `src/auto-lock.js`): 5 / 10 / **15 (default)** / 30 / 60 minutes or Never, kept in this browser (`nodus.autoLockMinutes`; a missing, malformed or unknown value gives the default, never "never"); "Never" shows a warning; the recovery words on screen or a typed password still clear after a fixed 10 minutes whatever is chosen (until 0.1.89 everything used a fixed 10 minutes). Tests: `test/connect-actions.test.js`, `test/auto-lock.test.js`, `linkSegments` and kind mapping in `test/connect-ui.test.js` / `test/connect-core.test.js`; new `test/browser-messages.js` (`npm run test:messages`: the real Messages module on a fake client — link, quote, deleted-by-sender, reaction chips, menu by right click and by a held touch, Esc, and the exact reaction / reply / delete-notice texts published); `test/connect-smoke.js` checks the automatic-lock control; node --test 430/430 (parity, 0 skipped), test:connect / browser / security / vaults / messages, native connect ctest 5/5 Default + Release 0 warnings.
- **Messages: an account with no profile on the network gets its first one — first records (0.1.88, 2026-10-09, BUGS W-04).** Operator report: requests between `nocdem` and `ivam` never arrived either way. Evidence: `ivam`'s own profile was EMPTY on three nodes (read-only probe), and `ivam`'s session log (0.1.87) showed every check round stopping at "stage account" with "Your account could not be read from the network right now…" and 30+ "A contact request was not sent". Cause: Messages goes online only after its own profile is read (`messages.js` `sync` → `checkOwnAccount`), and the first profile, contact list and salt record were written only for words generated in this tab (decision thin-core Q1, 2026-09-30: then a node answered "could not look" as "empty"). An account whose words came from elsewhere and that never had a profile stayed offline for good — it could not send requests, and its request inbox was never read. Since DHT package A (`0c814d70`) a strict EMPTY means a replica answered (`nodus_dht_server.c` `nodus_dht_read_outcome`) and "could not look" is UNREADABLE, so Q1's own stated end state applies. Now: an EMPTY own profile or own contact list is created for ANY account (`nc_wasm.c` `first_begin`: the page passes `first_ok` per call to `nc_profile_update` / `nc_contacts_add`; `core.js` `profileUpdate(patch, { firstOk })`, `contactsAdd(entries, { firstOk })`) — unless THIS device has already seen that record on the network: `state.seenOwn` (`store.js`, `{ profile?, list? }` unix seconds, written on a FOUND read or a successful write; older states count a kept own profile / a listed contact as seen) and `text.js` `firstRecordAllowed`. Seen + EMPTY is treated as a wrong answer to wait out, never a reason to overwrite. Profile edits never create (they run only online, after the profile was seen or made). The salt agreement record (own EPHEMERAL row, 30-day TTL) is republished on EMPTY for every account, as the app does (`nc_salt_reconcile`). The C core is unchanged (`ctx->fresh` keeps meaning "a first record may be written in this call"). Also: the add-contact button is disabled while Messages is not yet online, under "Messages is still connecting to the network…", instead of refusing every press. Residual case: an existing account opened on a NEW device while every node holding its profile is silent and one node without it answers — today every node holds every key (7 nodes, `NODUS_R` 8). Tests: `test/connect-ui.test.js` (device memory, saved state), `test/connect-core.test.js` (firstOk crosses as 0/1), `test/connect-smoke.js` (button disabled offline, Enter does not submit); node --test 421/421 with parity builds, native connect ctest 5/5, browser smoke/security/vaults. Same release, zero warnings at -O2 (the native connect tests built with `CMAKE_BUILD_TYPE=Release` stopped on three -Werror sites): `messenger/codec/contact_request_codec.c` writes its fixed text fields with memset + memcpy of `strnlen` bytes instead of `strncpy` (the same bytes: `test_codec_extract_vectors` output identical before/after, 193 lines); `qgp_platform_{linux,android,windows}.c` refuse a data directory too long for `<dir>/cache` instead of cutting the path short in `snprintf`; `test_nc_group.c` never passes a NULL `%s` (`jlabel`).
- **Shared vaults: a dropped connection no longer throws the user out of the open vault (0.1.87, 2026-10-09).** Operator report: a vault was open, the node the page was connected to restarted (rolling deploy), the client went ready → error and the wallet raised `nodusClosing` with a reason ("The connection to the Nodus network was lost. Reconnecting by itself…", `src/app.js`); the panel's `reset()` cleared everything and set the vault list, and when the client reconnected 7 s later (`nodusReady`) the user was on the list, the vault and what it had read gone. Now (`src/vaults/ui.js`, `resume`): a `nodusClosing` WITH a reason remembers only which screen was open — the wallet identity (its fingerprint), the view, the vault address and what was typed in that vault's payment form — and the panel stays shown with one line, "Reconnecting to the Nodus network…", instead of the list. The next `nodusReady` for the SAME identity (`detail.client.fingerprint` equal to the remembered one) loads the vaults as before and then opens the remembered vault again exactly as its Open button does (balance, coins, history, then the requests reviewed), if it is still listed, and puts the typed "Pay to" / amount back. Nothing else is carried: every coin, balance, review, approval and card note is dropped as before and read again from the node and the module. A different identity drops the remembered screen (nothing crosses identities). The wallet's reconnect itself first raises a closing WITHOUT a reason for the failed client it still holds (`src/app.js` `startNodusSend` → `stopNodusSend`), so a reasonless closing keeps a pending remembered screen; with none pending it is a lock or a wallet change and resets as before. `locked`, `vaultDeleting` and `nodusUnavailable` always drop it (a lock raises the reasonless closing, then `locked`). The background read (0.1.86) still stops on every closing and starts again through the redraw after the vault is reopened. Test: `test/browser-vaults.js` drives closing with a reason → closing without one → `nodusReady` with the same fake client and checks the same vault is open with the typed fields; a reasonless closing with nothing remembered, and a reconnect as another identity, give the list.
- **Shared vaults: an open vault keeps its payment requests current; action outcomes on the card (0.1.86, 2026-10-09).** Operator report (web 0.1.84 / 0.1.85): two members approved a vault payment and one of them sent it; on the other member's screen the card kept "Approve" / "Send payment" until the vault was opened again. A card's state comes from the vault's coins, its history page and the last review — read only by Open / Refresh — plus `sent` (this session's own sends); nothing read them again while the vault stayed on screen (pressing Send on such a card was refused by the network, harmless but confusing). Now: (1) while a vault is on screen and has at least one OPEN request (not reviewed, waiting, ready, sent, not checked), the page reads it again every 30 s (`VAULT_POLL_MS`, the same 30 s as Messages' check, `src/connect/ui/messages.js` `SYNC_MS`) with the same three module calls Open makes (balance, coins, newest history page; a problem goes to the session log, the status line is left alone), and — only when that read got the coins — reviews again the requests still open after it (not reviewed, waiting, ready, not checked; at most 16, newest first, one module call at a time). This background read NEVER holds the panel's busy flag, so no button is greyed by it: it reads first and applies an answer only while nothing moved under it — the same session, the vault still on screen, the same vault record it read from and no action running — otherwise the answer is dropped and the pass ends; an action pressed meanwhile works as before (it builds on the coins as they were at the press). It waits while the Open pass is still reviewing. Open / Refresh themselves are unchanged. A request whose coins left the vault then reads "Coins spent" and moves to Finished; one this wallet sent reads "Paid" once the history page carries its wire id ('sent' and finished requests are not reviewed again: their coins are gone and the module would call them not valid). One timer per panel; a pass never overlaps another or an action (a tick that finds an action running is put off by 5 s); nothing is armed for a watched vault, a node without the vault member query, a vault not on screen or one with no open request — every redraw (`render` → `syncPoll`) stops the timer when that becomes true, and lock / close (`reset`) stops it. The background read saves the vault record only when its coins changed. (2) New vault messages (Messages' `onChange`) bring one pass at most 5 s later for the vault on screen (a burst gives one pass). (3) After this wallet's own send is accepted, one more read 15 s later, so "Sent" turns "Paid" sooner. (4) The outcome of Approve and Send payment is written inside that request's card (neutral when it went through, red-tinted for a refusal — e.g. "Sent to the network — it shows as paid once it is in a block.", or the network's refusal text); the status line at the top carries progress only ("Approving…", "Sending the payment…"). What a member is shown is still only the node's answer and the module's read-back (design `docs/plans/2026-09-29-general-multisig-design.md` §7-§8.6: no block reading, no fallback); the 0.1.85 rules (verdict vs not checked, Finished section, arrived line) are unchanged. If a node's history index lags its coin set, this wallet's own send can show "Coins spent" for one read before "Paid". (5) BUGS W-06: the address is a hash of the vault code, so the same members with the same approvals give the same address — "Create a shared vault" used to replace the listed vault with that address in silence (its name, created block and coins reset). Now Create, Watch a vault and a share message's "Add this vault" never replace a listed vault: Create shows "This vault is already in your list as “<its name>”." with "Open it" instead of "Create vault"; Watch shows the same on its screen; a share card shows "This vault is in your list.". Making a second vault with the same members and approvals is not possible (that would need a salt in the vault code — a chain rule change, asked of the operator). (6) BUGS W-05: a saved vault that fails to load is no longer dropped in silence — one session-log line per reason names its address prefix (no key, no code) and why (damaged record, another address, not a member, address or members not matching what its code gives, or its code could not be read right now). A record that fails its checks stays unlisted as before (a mismatched record must never be shown); one whose code could not be read (a module or node error) is tried again at the next load. The Foundation preset is now asked until one check has ANSWERED in the session (a failed first attempt is tried again at the next load, logged once per session), one check at a time. Code: `src/vaults/ui.js`, `src/style.css`. Test: `test/browser-vaults.js` (written, not run by the author) — "Send payment" on the ready request is refused by the fake network and the text appears on that card with the status line empty; the fake's coins then drop that request's coin, one pass is driven with the test hook `pollVaultNow()` (the panel's own timer held with `holdVaultPoll(true)`; nothing in the product calls either), and the card moves to Finished as "Coins spent" with no Approve / Send payment; while that pass waits on its coin read (held open by the fake) no panel button is disabled and the status line is empty; a create whose members and approvals give the family vault's address shows "This vault is already in your list as “Family savings”." with "Open it" and no "Create vault", and the list keeps the name. Not covered by that test: the timer's own start / stop, the 5 s pass after messages, the 15 s read after an accepted send, the pass dropping its answer when an action starts or the record changes, Watch / share cards finding a listed vault, the W-05 log lines.
- **Groups: a new invitation from the same owner reopens a group whose earlier join was never completed (0.1.86, 2026-10-09).** Operator report: a member accepted a group invitation and stayed on "Joining… waiting for the owner"; the owner's client had refused the join (the member's profile had no ML-KEM-1024 key, design §4 — the member limit refuses the same way), which sends nothing to the member, and the owner's new invitation was silently ignored because the member's record was 'accepting', not 'invited' / 'left' / 'removed'. Each side then waited for the other. Now a member-side record in 'accepting' (accepted, never welcomed) takes a new invitation from the SAME pinned owner when its `invite_id` differs from the one accepted: the record becomes a fresh invitation (status 'invited', the new invite_id, owner kept), it leaves the Chats list and shows under the invitations with "Join". A late welcome for the old invite is not honoured (the welcome must carry the held invite_id, one-use invite_id — bytes rev 2 R2-7). Unchanged: an invite whose sender is not the pinned owner, or not a contact, is ignored (decision 8, design §2); a member already welcomed ('joining', 'active') keeps its group as it is; the same invite delivered twice changes nothing. Code: `src/connect/groups/engine.js` (`onInvite`). Test: `test/connect-groups.test.js` "a refused joiner is reopened by the same owner's new invite…" (written, not run by the author) — the owner refuses the keyless joiner, invites again once the key is there; the member is invited with the new invite_id, a welcome for the old one and invites from other senders are ignored, and the member then joins.
- **Shared vaults: payment requests are read on open, a refusal shows on its own card, finished requests are set apart (0.1.85, 2026-10-09).** Operator report: on a co-signer's phone two "Payment request from nocdem" cards showed only "Review", and pressing it on one "did nothing". The module refused that request — it spends coins the vault no longer holds, an older request already paid (`crypto/nodus-send-wasm.c` `NSW_MS_NOT_OWNED`) — and the page wrote the refusal into the status line at the top of the panel, out of view, while the card did not change. Now: (1) a refusal is kept per request (vault, digest) and shown inside that request's card as it is — the module's own text — with only "Check again" (no Approve / Send); the status line carries progress only. Only the module's DEFINITE verdicts about the request's own bytes make it "Not valid" and Finished — `REQUEST_VERDICTS` in `src/vaults/ui.js`, matched by exact text prefix, each citing its `crypto/nodus-send-wasm.c` line: damaged, for another network (the exact `nsw_msig_prop_in` text), not for this vault, does not match its own contents, never expires, not a vault payment this page can read, spends from a different vault, spends coins this vault does not hold (`NSW_MS_NOT_OWNED`), moves a token this page cannot show, stays valid longer than any wallet makes one; the request's earlier read-back is then dropped. Any other failure (block height unknown, connection not ready, out of memory, transaction rules this page does not know, the mixed "another network, has expired, or uses transaction rules this page does not know" preflight text) is not a verdict: the card stays among the OPEN requests, pill "Not checked", "This request could not be checked right now: <message>", "Check again"; it is forgotten at the next Open, whose pass tries it again. (2) Open reads the requests: once THAT Open read the vault's coins (not for a watched vault, a node without the member query, or a failed coin read — the module would refuse against coins not read), every request with no review and no verdict (and every one that could not be checked last time) is reviewed, newest first, one module call at a time through the same Review path, `busy` held for one call only and the page given a turn between calls; it stops when the vault leaves the screen, the session changes or another action holds `busy`; at most 16 per Open (the rest keep "Review", one session-log line). Refresh does not start it. (3) Open requests (not reviewed / waiting / ready / sent) are on top, newest first; paid, coins spent, expired and not valid go into a collapsed "Finished requests (N)" section below them (it stays as the user left it across redraws). (4) Each card says when its message arrived ("Received <local date and time>", this device's clock), or "Prepared here" for this wallet's own draft. What a member is shown is still only the module's read-back of the request bytes (design `docs/plans/2026-09-29-general-multisig-design.md` §7-§8.6, F1 / F2); no module, record or message change. A verdict text changed in the C code without `REQUEST_VERDICTS` following it would show that request as "Not checked" (open) — the safe side. Code: `src/vaults/ui.js`, `src/style.css`. Test: `test/browser-vaults.js` (written, not run by the author) — the fake client refuses one request with `NSW_MS_NOT_OWNED`'s text and fails another with "The current Nodus block height is unknown (rc=-1)."; the requests are read on Open with no Review pressed; the refused card sits in the Finished section with that text, "Not valid" and only "Check again"; the other stays open as "Not checked" with the neutral notice and only "Check again"; the status line stays empty.
- **An own profile without the ML-KEM key is republished with it on open (0.1.84, 2026-10-09).** A profile published by the older DNA Connect app carries the Dilithium and round-3 Kyber keys but no ML-KEM key; groups refuse such a member and 1:1 messages to it fall back to round-3 Kyber. Nodus Connect added the key only when the profile was saved. Now, when Messages opens and the own profile reads as found without the key (`has_mlkem` not true), it calls `core.profileUpdate({})` once: an empty patch keeps every field, and the core re-reads the profile inside the same call and writes only on a found read (decision `2026-09-30-nodus-connect-thin-core.md` S3 / Q1 — an empty or unreadable read still writes nothing). The key sits outside the signed part (decision `2026-09-23-kem-mlkem-migration.md`, K1 rev 2 / K4). A published republish is read back and that row is kept; a `wait`, `failed` or `taken` answer or an error is one session-log line, never closes Messages or blocks sending, and is tried again on a later open (at most once per open). Unit test: `profileNeedsMlkem` in `test/connect-ui.test.js`.
- **Shared vaults page redesigned; an accepted contact request leaves the screen at once (0.1.83, 2026-10-08).** Shared vaults (operator: "shared vaults sayfasını güzelleştir"; look only — no data flow, module call, gate, record or message change): the list is one tile per vault (name — the Foundation keeps its fixed name, a name someone else chose still shows who shared it —, an "M of N approvals" chip, a "Watching only" chip, the balance in large tabular numbers once read, Open); with no vault, a short explanation of what a shared vault is with Create / Watch. A vault opens on a header card: name, chips, balance large and "spendable now" below, the vault address in a monospace box with a Copy button (its result said beside it), and Refresh / Share with members / Remove from this list together; the existing notices (watching only, node not updated, more coins than the page holds) are styled notices. Members are rows with a round mark (the first letters of the CONFIRMED chain name, else of the ID), the confirmed name or short ID (the "entered as …, name not confirmed" wording unchanged) and a "you" badge. Each payment request is a card: a status pill (Waiting for approvals / Ready to send / Sent / Paid / Coins spent / Expired — the states the page already computed), "N of M approvals checked" with a bar (a `<progress>` element: the sites' CSP refuses inline styles), and the read-back as label / value rows (Pay to, Amount, Change back to this vault, Network fee, Valid until, Coins checked). History rows are the wallet's Activity rows (title and counterparty, signed amount, block). Create / Watch / Propose: labelled fields, contacts as tick boxes, primary action first. Mobile: one column below 760 px, long IDs wrap, no horizontal scroll at 390 and 320 px. Messages: when the other side accepts our contact request, the "Sent by you" row went away only at the end of the whole check round (after every contact's messages, 20-60 s or more); the requests step now redraws at once when it completed an outgoing request or the incoming list changed (`syncRequests`). No unit test drives that step (Messages' check round has no mock-core test). Code: `src/vaults/ui.js` (rendering only), `src/style.css` (vault section), `src/connect/ui/messages.js`. Test: `test/browser-vaults.js` (new, `npm run test:vaults`; written, not run by the author) — the real panel on a dev-server page with a fake NODUS client and Messages host, screenshots at 1280 / 390 px into `SCREENSHOT_DIR`, no horizontal scroll at 390 / 320 px, no CSP refusal.
- **Shared vaults: coins and history from the node's member query; the block reading is removed (0.1.82, 2026-10-08).** BUGS.md W-04: a vault's coins were found by reading every block since the vault was made (hours for the Foundation vault, from block 1) and node pruning breaks that reading. The node now answers a vault MEMBER its vault's coins and history (`dnac_msig_utxo` / `dnac_msig_addr_history`, node commit `6e41ddb4`: the session sends the vault's descriptor; the node checks it hashes to the address and that the session's key is one of its keys) — design `docs/plans/2026-09-29-general-multisig-design.md` §8 + §8.6 rev 2, Kurultay #15 (ORCHESTRATOR, Fable, Astra: no fallback to block reading, history included), operator approval 2026-10-08 ("evet"). The page: Open / Refresh = balance, then coins, then the newest history page, one module call each; no reading steps, no cursor, no reading line. A node without the query: "This Nodus node is not updated yet for shared vaults. Try again later." and nothing else is read. More coins than the page holds: "payments can use only part of them". History rows in the words of the wallet's own NODUS history; "History from block N" / "This Nodus node does not keep address history" from the node's index state. The Foundation preset's 5 genesis coins (data) are removed: the node's answer includes them. Records kept by 0.1.80 / 0.1.81 still load (same shape; `cursor` / `events` / `genesis` accepted, the last two dropped on load). Request state: "Paid" now by the wire id this wallet sent the request under (history rows carry wire ids), plus a new "Its coins are spent" when a coin it spends left the vault. Watched (non-member) vaults show their balance only. Deleted: `nsw_msig_scan`, `nsw_msig_scan_next` / `_scan_tip`, `nsw_msig_event_*`, `nsw_ms_apply_item`, `nsw_ms_event`, `NSW_MS_SCAN_*`, `NSW_MS_MAX_EVENTS`, TEST `nsw_test_msig_consume`; JS `vaultScan`, `applyScan`, `foundTotal`, `readHistory`, `FOUNDATION_VAULT.genesisCoins`; the Watch form's "Read its history from block". Added: `nsw_msig_coins`, `nsw_msig_history` / `_history_json` (sharing `nsw_addr_history`'s page builder), `vaultCoins`, `vaultHistory`, `vaultSubmit`'s `wireId`, core `applyCoins`. Code: `crypto/nodus-send-wasm.c` "VAULTS" + "ACCOUNT HISTORY", `scripts/build-nodus-send-wasm.sh`, `src/nodus/send.wasm` + `send.js`, `src/nodus/send-module.js`, `src/nodus/client.js`, `src/vaults/core.js`, `src/vaults/ui.js`, `src/vaults/foundation.js`. Tests (written, not run by the author): `test/vaults.test.js` — 0.1.81 record compatibility, the coin answer, the new request states, the shipped exports (member query in, block reading out), parity refusals of the member-query exports before the network.
- **Shared vaults: the background reader stays on its own screen (0.1.81, 2026-10-08).** Three edge cases an independent review of 0.1.80 found, all reachable only because the history reader no longer holds the panel's buttons: (1) a vault removed while a reading step was being saved could come back after the next unlock if that save failed — `keepVault` (`src/connect/ui/messages.js`) now rolls back only the pointer it set itself, never one a `dropVault` changed meanwhile; (2) a step finishing while the user typed in "Create a shared vault" or "Watch a vault" redrew that screen and wiped the form — the reader now redraws only while its own vault is on screen (and its first redraw is inside its `try`, so a throw cannot leave it marked as running); (3) a background step's failed save no longer writes its message on another screen. Code: `src/vaults/ui.js`, `src/connect/ui/messages.js`.
- **Shared vaults: balance at once, history in small steps (0.1.80, 2026-10-08).** BUGS.md W-04, operator's session log of 2026-10-08 (nocdem, Foundation vault): the page fetched the vault balance but drew it only after the first history step, and one step (`nsw_msig_scan`, 200 blocks, ≈ 20 s, one network read per block) held the NODUS client's one queue long enough for the 30-second connection check behind it to lock the client — Messages closed, the vault panel was reset and, since progress was saved only at the end of a Refresh, the next Open started again from block 1 (Foundation: ~93 000 blocks). Now the balance is drawn as soon as it arrives; one module call reads at most 20 blocks (`NSW_MS_SCAN_BLOCKS`, `crypto/nodus-send-wasm.c`); steps follow each other while the vault is on screen and each is saved (`keep`) before the next; the reading has its own line and does not disable the panel's buttons (Back, Share, Propose stay usable); actions build from the latest record. The 5 Foundation genesis coins are in the record from the start, so a payment can be proposed before the reading finishes. This is the interim fix; the full reading still takes hours on a vault that starts at block 1 — a member-only coin-list query on the node is the planned fix. Code: `src/vaults/ui.js`, `crypto/nodus-send-wasm.c`, `src/nodus/send.wasm`, `src/nodus/send-module.js` (comment).
- **Random start node (0.1.79, 2026-10-08).** The Nodus connection no longer always starts at the first node of the built-in list. Each time the Nodus module is created (page load / unlock) it picks a start node uniformly at random (`Math.random` — load spreading only, nothing depends on it being unpredictable) and tries the list round-robin from there: `rotateNodusEndpoints` / `randomNodusEndpointStart` in `src/nodus/send-module.js` rotate the list before it is handed to the module (`nsw_net_add_endpoint`), so the C client, which always starts at its index 0, needs no change. The pins and the chain check are unchanged. Why: with a fixed order every page landed on the same node, and two devices of one account (phone + PC) then evicted each other there (the node kept one session per identity through 0.25.4). Code: `src/nodus/send-module.js`; test `test/nodus-endpoint-rotation.test.js` (new).
- **Smart-contract deposits in Account history (0.1.79, 2026-10-08).** A node from 0.25.5 writes an `evm_deposit` row for an EVM deposit (payer, amount = what it locks into the smart-contract reserve, the fee on the same row); Activity shows it as "Moved to smart contracts" with a − amount. The module's decoder (`nodus_client.c` AHD_KINDS, compiled into `src/nodus/send.wasm`) and `src/nodus/history.js` accept the kind — this web release must be live before any node runs 0.25.5, because an older wallet refuses a history page with an unknown kind. A deposit a node indexed before 0.25.5 still reads as "Fee" only (the index is not rewritten). Code: `src/nodus/history.js`, `src/nodus/send.{js,wasm}`; test `test/nodus-history.test.js`.
- **NODUS Activity from the node's address history (0.1.78, 2026-10-08).** Decision `2026-10-01-node-address-history-index.md` item 6. On Nodus, Activity's "Account history" now lists what ONE Nodus node's address index holds for this wallet (`dnac_addr_history`, owner-only: the module always asks for its own session's address): sends from other devices, coins received, claims, staking (staked / delegated / undelegated / unstaked / witness update), reward payouts, stake releases, chain-name registrations, burns, token creations and fees — newest 50, each with amount, counterparty (chain name beside the short address when the node knows one), fee, block and block time. The node indexes only from the block its index was switched on: the page says "History from block N" when that is above 1, says so when the node is not recording, and on a failed read shows a plain note while "Sent from here" lists every record of this tab. Honest limits, from the index's own rules (`nodus/src/witness/nodus_witness_addr_index.c`): a smart-contract deposit or a value-less contract call appears as "Fee" only (the index writes no amount row for it), a smart-contract withdraw / redeem as "Moved back from smart contracts", a shared-vault spend is not in a member's history (it is written on the vault's address), and a non-native token shows raw units and a short token id (the wallet has no token list). A record of this tab that the node lists is shown once, under Account history: matched by the signed envelope's wire id (kept for this tab only — the saved Activity format is unchanged) or, for a reloaded record, by the block its confirmation found. Node rows are never saved; they are read again when the connection opens, when the Activity page opens, after a transaction is confirmed, on "Refresh history", and on selecting Nodus. Module: new export `nsw_addr_history` / `nsw_addr_history_json` (`crypto/nodus-send-wasm.c` "ACCOUNT HISTORY"); client `addrHistory` (optional group — an older module still unlocks). Code: `crypto/nodus-send-wasm.c`, `scripts/build-nodus-send-wasm.sh`, `src/nodus/send.{js,wasm}`, `src/nodus/send-module.js`, `src/nodus/client.js`, `src/nodus/history.js` (new), `src/adapters/nodus.js`, `src/activity.js`, `src/app.js`; tests `test/nodus-history.test.js` (new), `test/nodus-mock-module.js`, `test/nodus-send-wasm.test.js`.
- **Coloured log lines; Smart contracts rows in Activity say what moved (0.1.77, 2026-10-08).** Logs (both sites): `#session-log-text` is a line viewer (`role="log"`, polite, keyboard-scrollable) instead of a text box — each line shows its time, a coloured category chip and its text, built with `textContent` only; a failed line or a stuck step is red AND carries a "! error" / "! stuck" marker; long lines wrap; finished lines are appended (only new lines are read out), running steps update in place every second, and the view follows the newest line only when it was already at the bottom. Filter, empty state and scrubbing unchanged; Copy / Download export the same plain text as before (`exportText`; the view reads `entries()` + the new `running()`, of which `runningLines()` is now the text form). Activity: a smart-contract row shows the NODUS it moved and the network fee separately, in plain words ("100 NODUS · Smart contracts · Moved to smart contracts · fee 0.01939388 NODUS"; a move back shows the amount returned, not only its fee; a call or deployment without a value says "network fee only") — `src/activity.js evmActivityText`, from fields `src/evm/ui.js` passes with the record. These fields, like `kind`, are not kept in the saved Activity: after a reload a smart-contract row still reads as a NODUS transfer to this wallet's own address (unchanged). Smart contracts page: the intro no longer repeats the header subtitle; it keeps only the fee sentence. Code: `index.html`, `connect-site/index.html`, `src/session-log.js`, `src/style.css`, `src/activity.js`, `src/app.js`, `src/evm/ui.js`.
- **Wallet view and wallet pages redesigned (0.1.76, 2026-10-08).** Look only — no behaviour, id, route or data change. Every page (Earn, Shared vaults, Smart contracts, Activity, Address book, Device & settings, Logs; both sites) has the same header: "← Back to wallet", an icon, the title, a one-line plain-language subtitle, a network chip and the page's own action (Refresh, Open account explorer); each block of a page is a card; status chips carry a coloured dot AND their text; empty states are short sentences in a dashed box. Smart contracts: an overview card (address with Copy, balance, Refresh), the two transfer directions side by side, ticket, function and receipt rows with chips (`src/evm/ui.js`: classes and wrapping elements only). Logs: the filter, Copy and Download in a toolbar that stays at the top while the monospace log scrolls (the log stays a plain text box, so lines carry no colour marks). Device & settings: collapsible cards, and deleting the saved wallet set apart in red. Wallet view: the section links are tiles (icon, name, one-line hint from `data-hint`, so each link's text is still its name) below the transfer actions; summary, network strip and Send / Receive tidied. Nodus Connect's Wallet tab uses the same tiles and headers (its chip-row override in `src/connect/ui/messenger.css` removed). At ≤ 760 px small buttons are 44 px tall; transitions are off under `prefers-reduced-motion`. Code: `index.html`, `connect-site/index.html`, `src/style.css`, `src/connect/ui/messenger.css`, `src/evm/ui.js`, `src/vaults/ui.js`.
- **Every wallet section but Portfolio and Send / Receive is its own page (0.1.75, 2026-10-08).** The open wallet showed everything on one long page; now its view (`#wallet-home`) holds only Portfolio and Send / Receive, and Earn, Shared vaults, Smart contracts, Activity, Address book, Device & settings and Logs (moved out of Device & settings, which links to it) are each a page of their own (`.wallet-page`, `data-page`) shown IN PLACE of the wallet view in the same document — the open wallet, its keys and its NODUS client stay as they are, no second unlock. The URL hash names the page (`#earn`, `#vaults`, `#contracts`, `#wallet-activity`, `#address-book`, `#settings`, `#logs`): the wallet's links push it as a history entry, the browser's Back and Forward follow it, each page has a "← Back to wallet" control (it steps back when the entry before is this document's wallet view, otherwise opens the wallet view as a new entry), the page title takes focus on open and the link that opened it on the way back, and the wallet view returns to its scroll position. A reload keeps the hash (the pagehide lock leaves it) and the page opens again after the unlock; every other lock closes the page and clears the hash. A panel's own `hidden` still says whether it is available (NODUS selected and the node's generation for Smart contracts, staking for Earn, vaults for Shared vaults): an unavailable page is not shown — the wallet view is — and opens once its panel becomes available unless the user has done anything in the wallet meanwhile; a shown page whose panel goes away gives way to the wallet view. Earn no longer swaps out Send / Receive. Nodus Connect: the same pages inside the Wallet tab; a page opening while another tab is shown brings the Wallet tab forward; More → Address book, Device & settings and Logs open their pages, and a new More → Smart contracts row is listed only while the wallet's Smart contracts link is. Code: `index.html`, `connect-site/index.html`, `src/app.js`, `src/connect-main.js`, `src/style.css` (`src/evm/ui.js`: comment only); tests: `test/wallet-pages.test.js` (new), `test/connect-evm.test.js`, `test/browser-smoke.js`, `test/browser-security.js`, `test/browser-ixios.js`, `test/connect-smoke.js`.
- **Four contacts' reads in one pipelined call; a contact's "no name" kept for a day (0.1.74, 2026-10-07).** On a phone the first check spent 17.9 s asking every contact's chain name (contacts without one were asked again every session) and then ~4.5–5 s per contact, one contact after another, mostly in separate ACK and day-bucket calls. Now the message check takes the contacts in groups of up to 4 (in the existing check order): per contact, as before and one at a time, the profile and the salt step (the salt read, its reconcile and its gated write stay ONE call — design §6.4 F4); then ONE call (`core.contactReads`, WASM export `nc_contact_reads`, library `nc_contact_reads_many`) reads the ACK and the 3 or 8 day buckets of every contact of the group with the same strict owner-filtered read per key (`nc_read_owner_many`, first pages pipelined 4 at a time and never more in flight — worst case 36 keys in 9 waves), each answer finished by the single calls' own code (`ack_finish`, `outbox_day_finish`); then each contact's answers are handled in order exactly as before (delivery marks, publish, messages stored, ACK publish). A per-contact failure (no profile loaded, a day not processed) stays that contact's; the session log's "ack" and "outbox days N" step lines become "contact <id>: reads (group of N)". Chain names: a contact's ANSWERED "no name" is kept with its time (`state.chainNoName`, saved wallets only, memory only otherwise; a separate map so an older version does not read the state as damaged) and the sync round does not ask that contact again for 24 h (`CHAIN_NO_NAME_RECHECK_SECONDS`); a failed lookup is never kept, the own ID is still asked once per session, and opening a conversation still asks at once. Code: `connect/nc_outbox.c`, `connect/nc_core.h`, `connect/nc_wasm.c`, `scripts/build-nodus-send-wasm.sh`, `src/nodus/send.{js,wasm}`, `src/connect/core.js`, `src/connect/store.js`, `src/connect/ui/messages.js`, `src/connect/ui/chain-names.js`, `src/connect/ui/text.js`; tests: `test/connect-core.test.js`, `test/connect-ui.test.js`.
- **A contact's day buckets read in one pipelined call (0.1.73, 2026-10-07).** Each contact's message check read its 3 or 8 outbox day buckets one strict request at a time (~1 s each on a phone; the first round of 17 contacts took 676 s). The node's batch read is weaker than the strict single read (it forwards only keys with no local row, to one peer, and its client decoder drops undecodable values silently), so it is not used: instead the SAME strict owner-filtered paged read per day is sent pipelined — the first page of every day goes out before the first reply is awaited, 4 at a time (`nodus_client_get_all_page_strict_many`, replies matched by transaction id; `nc_read_owner_many`; `nc_outbox_fetch_days`), and a day with more pages continues on its own as before. Every per-day check is the single read's own code (owner filter, undecodable / bad signature / wrong key → unreadable, NC_READ_MAX_PAGES → too large; blob hash, skip, decode, authorship gate). The page makes one call per contact (`core.outboxFetchDays`, WASM export `nc_outbox_get_days`) and handles the answers in day order exactly as before; the session log's per-day step lines become one "contact <id>: outbox days N". The nodes' shared forwarded-lookup slots go from 4 to 16 (`NODUS_BF_MAX_BATCHES`, nodus side, ships with the next nodus release). Code: `connect/nc_read.c`, `connect/nc_outbox.c`, `connect/nc_core.h`, `connect/nc_wasm.c`, `scripts/build-nodus-send-wasm.sh`, `src/connect/core.js`, `src/connect/ui/messages.js`, `src/connect/ui/text.js`, `src/nodus/send.{js,wasm}`, `../nodus/src/client/nodus_client.c`; tests: `test/connect-core.test.js`, `test/connect-ui.test.js`, `../nodus/tests/test_client_pipeline.c`.
- **Message check order, per-contact days, and a dead connection noticed after the screen was off (0.1.72, 2026-10-07).** Operator's phone log: 17 contacts were checked in list order with 8 day buckets each (~12 s per contact), so the contact that had sent a new message was reached at minute 11; with the screen off one read held the connection's queue 5.5 minutes, afterwards every read failed while the bar still said connected, and nothing reconnected. Now each round checks contacts never checked first, then those with the newest message on this device (by local order), then the rest (`checkOrder`; the contact list itself keeps its order); each contact reads the 8 buckets only when its OWN last check is missing or over 3 days old, else the 3 recent ones (`contactNeedsFullSync`, `contactDays`), and the round's log line says how many of each ("31 contacts, 2 full (8 days), 29 recent (3 days)"). The module reconnects inside its keepalive and its keepalive succeeds while it is still reconnecting, so the wallet never saw the drop: a ready client that the module answers "Nodus connection is not ready. Try again shortly." (its "session not open" refusal) now goes to 'error', and when the page is shown again (`visibilitychange`, `pageshow`) or the browser is back online, a ready client runs its keepalive at once under the 30 s connection watchdog (`checkLiveness`) — a failure or a timeout ends in the existing reconnect (Messages closes and opens again on the new connection). The session log (Network) gets every client state change ("client state ready → error"), why a ready client failed ("keepalive failed (…)", "resume check failed (…)", "connection lost (…)"), and "page visible again: checking the connection" with the check's step line. No timeout added or changed. Code: `src/connect/ui/text.js`, `src/connect/ui/messages.js`, `src/nodus/client.js`, `src/app.js`; tests: `test/connect-ui.test.js`, `test/nodus-send.test.js`.
- **Messages check progress in the status line and the session log (0.1.71, 2026-10-07).** Operator: on a phone Nodus Connect connected, but the Chats status line said "Updating…" for many minutes and a message never appeared, with nothing to show which step was running. The status line now names the step of the first check round before the contacts are checked ("Updating: your account…", "Updating: contact list…", "Updating: contact requests…", "Updating: names…"), and counts the contacts in every round ("Checking messages: 5 of 31 contacts…"); a later round leaves "Last checked HH:MM…" in place until its contacts are checked, then shows the count, then its usual end text. The session log (category Messages; memory only, scrubbed, never sent) gets: each first-round step when it starts and its duration ("check round 1 stage names started", "check round 1 stage account: 812 ms" — account, contact list, requests, publish contacts, names); the round ("check round 3 started (regular): 31 contacts, 3 days", logged once the day count is known, so after the first round's step lines; "check round 3 done in 12 s: 2 new messages, 0 failed"); each contact when its check starts, before each of its network steps ("contact ID 1a2b3c4d…9f0e: outbox day 20368" — profile, salt, ack, outbox publish, outbox day N, ack publish) and when it ends ("contact ID 1a2b3c4d…9f0e checked in 1834 ms: 2 new, profile ok, salt ok (earlier), 2/3", flagged as an error with ", check failed" when the check failed). A check that never ends therefore leaves its last step as the last line of the log. Short IDs only, no message text. Nothing else changed: the same calls in the same order, no timeouts, nothing new stored. Text builders: `src/connect/ui/text.js` (`updatingStageText`, `checkingContactsText`, `roundStartLine`, `stageStartLine`, `stageLine`, `contactStartLine`, `contactStepLine`, `contactLine`, `roundDoneLine`); tests: `test/connect-ui.test.js`.
- **Connection watchdog and session Logs (0.1.70, 2026-10-07).** Operator: "sometimes when I open Connect it stays in 'connecting'". A connection attempt was retried only once it failed; a step that never answered left it in 'connecting' with nothing to retry it. Now each attempt of the NODUS client — identify / unlock (module load + identity) and connectNetwork (session + rule-set check) — must settle within 30 s (`src/nodus/client.js` `NODUS_CONNECT_BOUND_MS`, the operator's choice; the module's own steps have a 5 s connect timeout). Past it the client locks itself (the only way to abandon a call the module's one queue is holding), the attempt fails as `timedOut`, and the wallet makes a NEW client after its usual reconnect wait (`src/app.js` `connectNodus`; the bar stays amber); a late answer of the abandoned call is discarded. On `/preview/` a timeout ends the page as a lost connection does (it keeps no words to make a new client). New general session log (`src/session-log.js`): memory only, the last 500 lines, cleared on lock and gone with the page, never sent anywhere — every connection step with its duration and outcome ("attempt 2 · connect 5 012 ms failed (…)", "running 34 s — stuck"), the retries and their wait, network-status changes, every status text the wallet shows, Messages' failures, the vault and smart-contract panels' outcomes, uncaught page errors (message only). Every line is scrubbed (no hex run of 16+, no base58 address, no quoted name, no amount; short ID prefixes only). Shown under Device & settings → Logs on both sites (filter All / Network / Messages / Wallet / Errors; Copy logs; Download logs as `nodus-<connect|wallet>-log-YYYYMMDD-HHMM.txt` with a header: version, page, browser, session start), and in Nodus Connect's More menu as "Logs". Tests: `test/nodus-send.test.js` (watchdog), `test/session-log.test.js`.
- **"Witness", not "validator", on screen (0.1.69, 2026-10-07).** Operator: the Nodus chain's block producers are called witnesses, everywhere. Every text the wallet and Nodus Connect show for the Earn panel now says witness: the panel intro, the "Witnesses" heading and its hint, "Your delegations to witnesses not listed above" (`index.html`, `connect-site/index.html`); the status lines, row labels, hints and the "No witnesses listed." line (`src/app.js` `refreshStaking` / `renderStaking`); the Activity descriptions "→ witness …", "back from witness …" and "Witness bond", and the "Review witness bond" title; the review rows "Witness" / "Witness commission" and the notes about the witness set (`src/adapters/nodus.js` `prepareStake`); and the adapter's refusals ("Choose a witness.", "This witness is not in the current witness list.", "This wallet is already a witness.", "The Nodus module returned an invalid witness list / witness stake.", and the rest). Only text changed: element ids (`validator-list`, `validators-title`), `data-validator`, the module's `validator` fields and `nsw_validators` calls keep their names, and nothing stored changes (saved activity records carry no staking label — `src/activity-storage.js`). The send module's C error texts (`crypto/nodus-send-wasm.c`, e.g. "The validator list could not be read") still say validator; they are compiled into `send.wasm` and were not part of this change. `test/nodus-send.test.js` asserts the new texts.
- **Nodus network status in the open-wallet bar (0.1.68, 2026-10-07).** Next to "Wallet open in this browser" the wallet page now shows its connection to the Nodus network as a dot and one line (`#net-status` in `index.html`, styles `.session-network` in `src/style.css`): green "Connected to the Nodus network" while the wallet's NODUS client is `ready`; amber "Connecting to the Nodus network…" while it identifies or connects and while a failed or lost connection waits to be tried again by itself (the existing RECONNECT retry in `src/app.js`); red "Not connected to the Nodus network. Lock and reopen your wallet to retry." only where the wallet does not retry by itself (the node serves another chain, or the Nodus address could not be derived) — the same way back the receive panel already names. A build without the NODUS module shows no line. The mapping is pure (`src/net-status.js` `netLevelFor` client state → level, `netStatusView` level → text; unknown states show red, never green) and `src/app.js` `setNetStatus` is its only writer: driven by the client's `onState` (identifying / identified / connecting / ready) and by the retry / final decisions in `startNodusSend` / `connectNodus`; lock resets it. The text is in a polite live region and stays the same across retries (no countdown read out); the dot is hidden from screen readers. Below 760 px the line takes its own row. The node the wallet is connected to is not shown — the client does not expose it. Nodus Connect loads the same `src/app.js` but its page has no such line (the writer skips a missing element), so Connect is unchanged. `test/net-status.test.js` covers the mapping.
- **Add a contact by chain name in Nodus Connect (0.1.67, 2026-10-07).** The Messages "Add a contact" box now takes an ID (128 hex, unchanged) or a chain name, read with the wallet's own name rule (`src/nodus/names.js` `chainName`: 3 to 36 letters a–z and digits, typed capitals lowered, ID-like all-hex names of 8+ refused; `src/connect/ui/text.js` `parseContactInput`). A name is resolved to its owner's Nodus ID by the same lookup the NODUS send uses (`src/adapters/nodus.js` `resolveChainName` on the wallet's client — one node's committed state, decision `2026-10-02-onchain-names.md` item 9; `src/connect/ui/chain-names.js` `resolveContactName`). The first press of "Send request" only looks the name up and shows "<name> belongs to ID 1a2b…9f0e", the full ID and the wallet's look-alike caution (`NAME_CHECK_ROW`); the button then reads "Send request to <name>" and only the next press sends. Editing the box drops the shown result. An owner that is this wallet, already a contact or already requested gets the same refusal as a typed ID (`requestRefusal`). Plain errors: "No one has registered that name.", the network not ready, or the lookup failed — never a fallback. The empty-contacts hints mention chain names. The found name is not stored in `state.chainNames` by this step; names shown for contacts still come only from the usual reverse lookup. `test/connect-ui.test.js` covers the parsing, the lookup (a stub client) and the refusals; the dialog itself has not been looked at in a browser.
- **Offline smart-contract build in the shipped module (0.1.65, 2026-10-07).** `send.wasm` now exports `nsw_evm_offline_build`: one EVM envelope (CALL, CREATE, DEPOSIT, WITHDRAW, REDEEM) built and signed with NO node — the shape of `nsw_stake_offline_build` / `nsw_name_offline_build`: the identity from `nsw_seed_buf` (wiped on every path), the coins from `nsw_req_*`, the call data / access list / effect ceilings / estimate from the existing `nsw_evm_*` request buffers, and every network fact given (rule-set generation ≥ the EVM generation, chain id, tip, gas price, the EVM leg's ruleset version + hash — which must equal the compiled EVM generation's, the same check as `nsw_evm_net_set`; expiry exactly tip + 90). It calls `nsw_evm_core` — the shared builder `nodus/src/client/nodus_v2_evm.c` the networked builds and nodus-cli `evm` use; no new encoder, no envelope change, the networked builds unchanged. Each op takes only its own fields; a field it does not carry must be absent (`""` / `"0"`) or the build refuses. `send-module.js` exposes it as `evmBuildOffline({ seed, generation, chainId, tip, gasPrice, ...the evmBuild fields })` (same result shape as `evmBuild`; removed with `evmBuild` when the smart-contract settings are refused); `client.js` does not pass it through — no wallet screen calls it (the staking / name offline builders are not exposed in `send-module.js` at all; this one is, because the SDK's `NodusEvm.buildOffline` needs it). The EVM build part of `crypto/nodus-send-wasm.c` (request, `nsw_evm_core`, read-back, offline build) is now compiled into the native vector too (`scripts/build-nodus-send-native-vector.sh` links `nodus_v2_evm.c`, `evm_call_wire.c`, `keccak256.c`; new `evm` mode in `crypto/nodus-send-native-vector.c`). Tests: `test/evm-call-wire-wasm.test.js` (see "Smart contracts" below); `nsw_test_evm_build` (generation 2 + test op weights, synthetic EVM identity) is unchanged.
- **Smart contracts in Nodus Connect too (0.1.63, 2026-10-06).** Nodus Connect's Wallet tab now has the same "Smart contracts · NODUS · Testnet" panel as the wallet page, mounted and registered as a wallet extension the way the shared vaults are (`src/connect-main.js`, before `src/app.js` loads; markup `#evm-panel`, `#evm-root` and the "Smart contracts" link `#nav-evm` in `connect-site/index.html`). Nothing about when it shows changed: it stays hidden exactly as on the wallet page until the connected node reports the EVM generation (`src/evm/ui.js` `showPanel`: `client.evmBuildable` / `evmReadable`, NODUS selected) — HF-5, `EVM_ACTIVE` voted to switch on at block 79,757 (decision `2026-10-06-hf5-evm-activation.md`). No new network request, polling or `src/evm/` change; both pages already had the same Content-Security-Policy. `test/connect-evm.test.js` checks the wiring and markup statically (source text, not a running page); the panel's placement in the Connect Wallet tab has not been looked at in a browser.
- **Chain-name discovery and password controls (0.1.57, 2026-10-05).** Connect Home now puts **Register a chain name** directly below the identity, with an explanation of what the name is for. It stays visible but disabled until the wallet's existing name registration entry is ready, showing the name lookup's status or an availability note. Once ready, it opens Wallet and forwards to the existing registration shortcut, which selects NODUS and focuses the form. The entry disappears when the existing own-name display knows a name, and resets on lock/reopen. No new registration transaction path, name cache or polling was added.
  - Both sites show **Save current wallet** only without a saved copy. After saving or unlocking that copy, the section reads **Change saved password**, with current-password and new-password fields. A phrase-only session with a saved copy instead explains how to lock and unlock it; neither action nor password fields are offered. The result remains visible below the controls.
  - Saving and changing a password both require entering the new password twice. Missing or different confirmation shows an error and focuses confirmation before encryption or storage work, preserving the entries for correction. Confirmation clears with the other password inputs on an operation or lock and participates in the existing inactivity guard. The current-password, authenticated-session, consent and saved-history protections remain in place; encryption and storage formats are unchanged.
  - Existing browser regressions now cover these state transitions, missing/mismatched confirmation, phrase-only restore with a saved copy, and the offline Home entry. Wallet smoke/security suites also intercept IXIOS reads and close node WebSockets so release builds cannot reach a chain. These suites do not register a real name or verify registration with a live node; the Connect smoke covers the disabled entry and reset, not the connected navigation path.
- **Operator feedback round (2026-10-03, wallet and Nodus Connect).**
  - **Earn: delegation inside each validator row.** The separate delegation form with a validator drop-down is gone. Each validator row shows its figures, its delegator places as "N/2048" ("?" when the node's answer carries no count — an older node; never 0) and, when you have one, "Your delegation: X NODUS". The row header is one button (`aria-expanded`); clicking it opens the row's own controls (`src/app.js` `renderStaking`, `expandedValidator`): with a delegation — "Add more" (any amount) and "Withdraw" (pre-filled with the full amount, with the lock note); without — an amount and "Review delegation" (with the 100-NODUS minimum note); a validator that takes no delegations or whose places are all taken says so. Every action goes through the same `prepareStake` checks and review dialog as before. A delegation whose validator is not in the list (it cannot be withdrawn here: the module needs the validator's key from the list) is listed under "Your delegations to validators not listed above", shown only when there is one.
  - **Delegator places through the module.** `crypto/nodus-send-wasm.c` keeps the validator list reply's optional `dlg` per row (`nsw_val_delegators`, -1 = unknown) and exposes the chain cap `NODUS_MAX_DELEGATORS_PER_VALIDATOR` (`nsw_const_max_delegators`, defined in `nodus/include/nodus/nodus_types.h` since this round); `send-module.js` passes them as `validators()[i].delegators` and `stakingRules.maxDelegators`; `src/adapters/nodus.js` `parseValidators` turns -1 / absent into `null`. `prepareStake` refuses, before building, a NEW delegation to a validator whose reported count is at the cap — the chain's own condition (`nodus_witness_rt_native.c` `rtn_delegate_exec`: a top-up is exempt; an unknown count is left to the chain).
  - **"Preparing…" on action buttons.** Send's "Review transfer", "Review registration", the Earn row actions and the "Claim your allocation" action show "Preparing…" and stay disabled from the press until the review or the result is shown or the preparation fails (`src/app.js` `showPreparing`; the portfolio row action hands its button to `run(button)`). Saving shows "Saving…". The shared-vault panel already disabled every button while busy; the pressed one now also reads "Preparing…" (`src/vaults/ui.js` `pressed`), and a vault card's "Add this vault" shows "Adding the vault…". Each action's `busy` flag stays the real guard against a second press.
  - **Earn refreshes after a delegation.** Before, after confirming a delegate / add more / withdraw the row stayed open with its amount and the list was read once at submission, before the chain had included anything. Now a submitted action (or one whose broadcast outcome is uncertain) closes its row at once and drops the amount typed there (`src/app.js` `closeStakeRow`), and the list is read again then and once more when the transaction's Activity record becomes final (included or expired — `checkNodusActivity` answers `confirmed` / `expired` — through the existing tracker, `checkRow`; no new polling), so "Your delegation", the totals and "N/2048" follow without a reload. If nothing was broadcast (the review expired, signing failed) the row and its amount stay for another try. A background re-read no longer wipes a row you are typing in for another validator: the amounts you edited, the keyboard focus and the cursor position survive the redraw (`renderStaking` `drafts`; the withdraw box's untouched pre-filled amount follows the new figures). The final re-read waits while another network is selected: Activity checks only the selected network's records. Not covered by the browser suites (no staking-capable module there).
  - **Saving the wallet says what it does and whether it worked.** "Save wallet on this device" opens with a plain explanation (kept in this browser on this device, unlocked with your password; without saving you type your 24 words each time; the three steps). The result — saved, password changed, not saved and why — is written right under the buttons (`#vault-save-status`, `saveResult`) as well as in `#vault-status`; before, it went only to `#vault-status`, far above the button on the wallet page and, in Nodus Connect, on the start screen that is hidden while the wallet is open. The unsaved storage line points to the save section.
  - **NODUS connection is tried again by itself.** Before, NODUS left receive-only mode only if the first connection succeeded; a failed first connection (no pinned node answered in time, the module file did not load, the chain check failed) or a later lost one stayed down until lock / reopen or a reload — no balance, no Earn, and the send note. Now `startNodusSend` schedules a new client after 5, 10, 20, 40, then every 60 seconds (fixed, no randomness) while the same wallet is open (`src/app.js` RECONNECT, `scheduleNodusRetry`); success restores the sendable network, balance, Earn, the name and the extensions. With a send module in the build the not-yet-connected note reads "Connecting to the Nodus network… Sending NODUS becomes available as soon as the connection is ready." (`src/nodus/network.js` `nodusNetworkFor(ready, { module })`).
  - **Nodus Connect header shows your chain name.** Home's identity title shows the wallet's own chain name as the reverse lookup (`ownChainName`, `dnac_name_of` for this address) answered it on open, else "Your ID" (`src/app.js` `refreshName` raises the new `ownName` extension event; `src/connect-main.js` `nameExtension`). The wallet page has no "Your ID" label, so nothing changed there.
  - **Nodus Connect shows names from this device's saved copy, without the 7-day limit.** A chain name is permanent (decision `2026-10-02-onchain-names.md` item 4), so a name found for this wallet or a contact and kept in the saved wallet's encrypted Messages history (`state.chainNames`, `src/connect/store.js`) no longer expires after 7 days (`src/connect/ui/chain-names.js` `keptChainName`). A contact's kept name is shown as soon as Messages opens and is not asked again; an ID without a kept name is asked once per session. This wallet's own kept name is shown at once on Home (title and identity line), in More (the entry reads "<name> — ID & profile", `#more-name`; "Your ID & profile" when no name is known) and on "Your ID & profile" (marked "saved on this device" until confirmed), and is asked again once per session: a confirmed other name replaces it, a confirmed "no name" removes it. The wallet's own lookup now says when it answered (`ownName({ name, confirmed: true })`, `src/app.js` `refreshName`); once it has answered, Home and More show its answer (`chain-names.js` `shownOwnName`). The name lookups now run before the message check of each round instead of after it, so names appear on the first check. An unsaved wallet keeps the names in memory only, as before. **Limit:** the saved copy can be read only after the Nodus connection is made — its key comes from the Messages core, which runs on the wallet's Nodus client, and that client connects as part of its unlock (`crypto/nodus-send-wasm.c` `nsw_unlock`); before the connection, Home shows "Your ID" as before. (Lifted by the local-first open, 2026-10-04: the key needs only the identity — `nsw_identify` — so the saved copy is read before the connection; "Nodus Connect site" below.)
  - **Nodus Connect asks a contact's chain name again when you open the conversation.** Before, an ID was looked up at most once per session and a failed lookup counted as asked, so a contact who registered a name after the session began — or whose first lookup failed — stayed an ID until the next session. Now opening a conversation with a contact that has no known chain name looks the name up again right then (`src/connect/ui/messages.js` `recheckChainNameOnOpen`, from `selectContact`); a found name is shown in the conversation header and the lists at once and kept through the usual save (a saved wallet's encrypted Messages history, as before). A failed lookup no longer counts as asked: the next sync round tries again. No ID is looked up twice within 60 seconds, whichever path asks (`chain-names.js` `CHAIN_LOOKUP_SPACING_MS`, `chainLookupSpaced`; the times are held in memory only, never saved). Unchanged: a contact's kept name is not asked again, the own name is asked once per session (after a successful answer), a confirmed "no name" still counts as asked for the sync round, and names come only from the confirmed reverse lookup.
  - **One contact's failed check no longer stops the others; a conversation shows its last check under "Details".** Before, the message check walked the contact list with no per-contact error handling (`src/connect/ui/messages.js` `sync`): an exception from any step of one contact's check (profile read, salt step, delivery read, publish, a day read, saving) jumped to the round's single catch, which showed only "The network could not be reached…" — and every contact after it in the list was never checked, round after round, with no note in their conversations. Now each contact's check is caught on its own: the next contact is still checked, the status line adds "N contact(s) could not be checked (see Details in the conversation)", and the error is kept with that contact. Each conversation has a collapsed "Details" line (`src/connect/ui/diag.js` `diagText`) with the last check of that contact: its time, whether the profile was read, the salt step's status (and whether the salt changed — never the salt), and for each day read its outcome, how many messages it returned, how many could not be checked and how many were other items (empty days are folded into one count); a failed check adds "Last check failed: <message>" (bounded, any long hex run cut out). The diagnostics live in memory only, are never written to the encrypted history store (`src/connect/store.js`, decision `2026-09-30-connect-history-at-rest.md`), and are dropped with the rest of the session on lock (`messages.js` `wipe`).
- **Claim a genesis allocation on the Nodus testnet (0.1.26).** When the open wallet's Nodus address holds an allocation in the chain's genesis distribution, a "Claim your allocation (… NODUS)" action appears under the NODUS asset; it opens a review (amount, paid to your own address, chain id, "can be claimed only once"), then submits and tracks the claim in Activity. The C side is nodus-cli `v2-claim` (`nodus/tools/nodus-cli.c` `cmd_v2_claim`) compiled into `send.wasm` (`crypto/nodus-send-wasm.c` "GENESIS CLAIM", over the shared codec `shared/dnac/manifest_wire.c`, now in both build scripts together with `ledger_roots_v2.c`).
  - **Data:** no node RPC serves a manifest, a leaf list or a proof, so `src/nodus/send-module.js` `NODUS_CLAIM_DATA` embeds the testnet's genesis manifest (431 bytes, as stored in `v2_manifests`), its hash (`1807f972…31b4b8`) and its single allocation leaf (the Founder, 50,000,000 NODUS), next to the pinned chain id. `validateNodusClaimData` checks the shape; the module refuses to claim unless the manifest decodes strictly and re-hashes to the embedded hash, targets the native coin, and the leaves rebuild the manifest's committed allocation root and total (`nsw_claim_set_manifest` / `nsw_claim_seal`). A key bound by more than one leaf is refused (the CLI claims every match; the wallet claims one).
  - **Module API** (`send-module.js`, passed through the `client.js` queue; optional — a module without them still connects and every claim call answers "not available"): `claimStatus()` → `{ found: false }` or `{ found, amount, tip, startHeight, endHeight, window: 'open'|'not-open'|'closed', claimed: 'yes'|'no-evidence'|'unknown', outputId }`; `claimBuild()` → `{ bytes, claimId, decoded: { recipient, amount, chainId, nullifier, outputId, leafIndex } }` read back from the signed bytes (decode, proof and signature re-verified in C); `claimSubmit({ bytes })` → `{ accepted, message? }`, only the bytes of the last build. Adapter: `src/adapters/nodus.js` `claimStatus`, `prepareClaim`, `isClaimRow`.
  - **"Already claimed"** is an inference, not a lookup: `dnac_supply`'s `unclaimed` bucket below this allocation's amount proves it was claimed (only this key can claim it); otherwise "no evidence" and the node's admission decides. The `dnac_nullifier` RPC is not used — it reads the legacy `nullifiers` table, not the claim spent-set. The claim window is checked against the node's tip + 1, as admission does.
  - **Tracking:** the Activity record's id is the coin the claim creates (`dna_claim_utxo_id` of its nullifier — the same for every signature variant); the block scan matches an applied claim that created that coin. The record lists that id as its single "input", which marks it as a claim after a reload and locks no coin. A claim has no expiry: past the 90-block scan window the claim state decides (claimed → confirmed; otherwise the record closes with a note that the allocation can be claimed again, never paid twice).
  - **Also in 0.1.26:** the portfolio note says the NODUS balance is shown (testnet, not counted in the total) once the send module is connected, and still "not shown yet" before that; the network label reads "Testnet" for Nodus instead of "Mainnet" (transfer panel, send block, review dialog).
  - **Not verified in this build:** a claim against the live testnet (the operator runs it); the Asyncify stack bound was not re-measured for the claim exports (`scripts/build-nodus-send-wasm.sh` comment).
- **Earn (0.1.31).** The staking panel below is reached from an "Earn" button beside Send / Receive, an "Earn" link in the wallet navigation and an "Earn" button on the NODUS portfolio row (`src/app.js` `setEarnAvailable`, `src/portfolio-view.js` `setEarn`); all three appear only while staking is available. The right-hand column shows either the Send / Receive panel or the Earn panel, never both (0.1.32, `showEarn`): Earn swaps Send / Receive out; Send, Receive, the "Send / Receive" link or selecting an asset row swaps it back. Its heading reads "Earn · Delegate NODUS · Testnet". Earn selects NODUS as the network so Activity shows where a delegation is tracked. Not covered by the browser suites (they do not bring up a staking-capable module).
- **Activity and Earn styling.** Activity rows, the validator list and "Your delegations" use the portfolio's row style (one bordered group, amount/identity on the left, a status pill on the right, the row's link or buttons right-aligned below; Activity rows also show the network and the send's local time); the Earn panel's blocks are separated like the Send block (`src/style.css` `.activity-row`, `.stake-row`, `.status-badge`, `.stake-block`).
- **Delegate, undelegate and become a validator on the Nodus testnet (0.1.29).** A "Delegate NODUS · Testnet" panel appears while the NODUS send module is connected: the validator list (shortened key, status, own stake, delegated, commission), a delegation form (a new delegation is at least 100 NODUS; adding to an existing one can be any amount), "Your delegations" with an undelegate amount per row (both moved into the validator rows on 2026-10-03, see "Operator feedback round" above), and "Become a validator" (removed from the page on 2026-10-03) (exactly 10,000,000 NODUS bond, commission 0–50%, bond returns to the wallet's own address) behind an extra "I understand" checkbox. Every action opens the usual review dialog; its values are read back by the module from the signed envelope and compared with the request before anything is shown, and the transaction is tracked in Activity like a send (its coins held until it is included or expires).
  - **Same C code as nodus-cli.** The envelopes are built by the shared builder `nodus/src/client/nodus_v2_stake.c` (nodus-cli `v2-envelope stake | delegate | undelegate` uses it too; `undelegate` is new in both), compiled into `send.wasm` (`crypto/nodus-send-wasm.c` "STAKING": `nsw_validators`, `nsw_delegations`, `nsw_stake_build`, `nsw_stake_offline_build`, the `nsw_const_*` chain constants). The SYSTEM ruleset identity the record leg is signed against now comes from the generated `nodus/include/nodus/nodus_ruleset_pins.h` (the "Yol 2" mechanism, extended; `test_ruleset_pins` byte-compares it with the node's table).
  - **What the wallet checks before building** (the builder cannot see chain state): the target is listed and Active or Waiting for a seat; the 100-NODUS minimum for a new delegation; an undelegation is not above the delegation and leaves 0 or at least 100 NODUS; a wallet already listed as a validator (any status but Stopped) cannot bond again. The module itself resolves a validator's public key from its own last listing (it derives each fingerprint from the key) and refuses a target not in it.
  - **Undelegating** returns the NODUS as a separate coin locked for 12 epochs (12 × 720 = 8,640 blocks) after the validator set next changes; it keeps earning until then. The network fee is paid from spendable NODUS. There is no unstake action for a validator in this wallet.
  - **Known limits:** Activity shows "Delegation / Undelegation / Validator bond" only in the tab that made it — the saved activity format (`src/activity-storage.js`) has no field for the action, so after a reload such a row reads as a NODUS transfer to the validator's address. The validator list shows at most 256 validators. A delegation whose validator is not in the list cannot be undelegated from here.
  - **Clearer submit refusal wording.** A node answers a CheckTx refusal with error code 7, and the client also returns code 7 when a reply cannot be read or carries no status (`nodus/src/client/nodus_client.c` `nodus_client_dnac_spend`), so the module cannot tell the two apart. A code-7 claim now reads "refused this claim, or its answer could not be read (code 7) … check the balance before trying again" (previously "refused … may already have been claimed"); another error code reads "could not accept this claim (code N)"; a readable non-approved status reads "refused this claim". A code-7 transfer reads "refused this transfer, or its answer could not be read" instead of "did not answer". Outcomes are unchanged.
  - **Not verified in this build:** nothing was run against the testnet (the operator runs it); the Asyncify stack bound was not re-measured for the staking exports (`scripts/build-nodus-send-wasm.sh` comment).
- **Readable balances (0.1.28).** Balances show thousands separators and at most 6 fractional digits, truncated (never rounded up), trailing zeros removed, on one line; a positive amount under 0.000001 reads `<0.000001`; the exact value is in the tooltip. Display only — sending and review use the exact amounts. 18-decimal balances (CPUNK, ETH) used to wrap mid-number and look like a separate label. A failed "is an allocation waiting?" check now shows a retry action with the reason instead of hiding the claim offer silently.
- **Six NODUS endpoints (0.1.27).** The module now tries EU-5, US-1, EU-1, EU-2, EU-3 and EU-4 in that order (each Caddy TLS on 443 → the node's WebSocket entry, installed 2026-09-30); if one is down the next is used. EU-6 has no entry: its 443 serves the websites and this wallet. The wallet server's CSP header lists exactly those six `wss://` addresses.
- **NODUS balance and send on the Nodus testnet (0.1.25).** `src/nodus/send-module.js` `NODUS_SEND_NETWORK` now holds the testnet: chain id `a48d1a78…6114` (read from the live genesis document), scheme `wss`, one endpoint (EU-5, `164.68.116.180:443`, Caddy TLS → the node's WebSocket entry), and all seven validator keys pinned (each node's `identity/nodus.fp`, re-derived as SHA3-512 of its public key). Opening the wallet connects the NODUS send module (`send.wasm`, package (c3)) to that node; the module refuses a server whose key is not pinned and a node that reports another chain id. Only EU-5 serves the browser today — if it is down, NODUS shows as unavailable (no fallback yet). The wallet server's `Content-Security-Policy` header must allow `wss://164.68.116.180` (the page's own meta CSP already allows `wss:`). `dist/THIRD-PARTY-LICENSES.txt` now also carries OpenSSL 3.0.15 (Apache-2.0), musl (MIT) and Emscripten 6.0.10 (MIT OR NCSA), compiled into `send.wasm` (provenance in `licenses/SOURCES.txt`). Claim, delegate and stake are not in this release.
- Create a 24-word BIP39 recovery phrase, verify the entire backup, or restore a valid 24-word English BIP39 Nodus phrase. Recovery phrases and keys stay local and are never sent to RPCs. Optional device persistence stores only an authenticated encrypted phrase; temporary wallets do not persist secrets. Lock and page exit discard the wallet. Inactivity locks the open wallet according to Device & settings (15 minutes by default; 5, 10, 15, 30, 60 minutes or Never). Recovery-word entry and typed-password screens retain the fixed 10-minute idle limit. Focus/visibility checks also enforce the deadline after tab suspension. There is no account service or automatic recovery; an optional local password unlocks the encrypted device copy. JavaScript cannot guarantee erasure of immutable strings or garbage-collected copies.
- First-account addresses and local signing matching Connect: ETH/BSC `m/44'/60'/0'/0/0`, Solana SLIP-10 `m/44'/501'/0'/0'`, TRON `m/44'/195'/0'/0/0`. Empty BIP39 passphrase matches Connect. Other account indices, hardware wallets and BIP39 passphrases are not included.
- Receive/copy address, automatic balance reads on opening the wallet, manual refresh, native and preset token transfers on Ethereum, BSC, Solana and TRON mainnets. Preset token contracts/decimals are based on the C headers, with DAI corrected against the issuer's documentation: ETH USDT/USDC/DAI; BSC USDT/USDC; SOL USDT/USDC; TRON USDT/USDC/USDD. Token listing is not an endorsement or statement of current issuer support.
- Exact integer amount handling, address validation by chain libraries, EVM chain-ID and Solana genesis checks, explicit review of network/sender/recipient/asset/amount/fee before local signing and broadcast, expiring single-use reviews, and transaction explorer links. Broadcast submission is shown as pending, never as confirmed. Ambiguous failures are not automatically retried.
- EVM gas estimation with a 20% gas-limit margin. The network fee is chosen by one shared function (`networkFee` in `src/adapters/evm.js`), used by the web wallet and Connect send (`prepare`) and by the extension's site transaction, swap USDT payment and test-network send (`prepareSiteTransaction` in `extension/src/background/evm.js`). When the latest block reports a base fee above zero, the wallet signs a type 2 transaction whose tip is the endpoint's `eth_maxPriorityFeePerGas` and whose maximum fee is twice that base fee plus the tip; a network whose latest block has no base fee or reports 0 (BNB Smart Chain) keeps a type 0 transaction at `eth_gasPrice`. A quote that cannot be read, or whose shape is invalid, stops the transfer with its own message, "Network fee could not be read from the RPC endpoint.", which is different from the balance message. The review shows the network fee as "Up to" the most the transaction can cost (gas limit times the maximum fee per gas), and the balance check uses the same maximum. At signing, a type 2 transaction whose approved maximum fee is below the latest block's base fee is refused before anything is signed (`assertFeeCovered`, "Network fee rose above the approved maximum. Prepare the transfer again."); the approved fields are never raised. A site's own fee fields (`gasPrice`, `maxFeePerGas`, `maxPriorityFeePerGas`, `type`) are not read: the wallet's own quote is used for every site transaction; Solana fee/rent estimation and idempotent recipient token account creation, spending only from the sender’s locally derived associated token account; TRON native/TRC-20 transaction intent and protobuf consistency validation. TRON token energy has a 100 TRX limit; bandwidth/activation charges are network dependent and not falsely presented as an exact fee estimate. Solana balances can include other token accounts, but those accounts cannot be spent here. TRON reads and sends require the configured default mainnet provider and matching genesis; there is no testnet fallback.
- Temporary **CPUNK-only, read-only** Cellframe/Backbone integration (0.1.13): CPUNK sits inside the wallet's own asset list like any other network, no separate panel. Its address is derived automatically as soon as the wallet opens, from the same recovery phrase, the same way as the Nodus address; there is no manual derive step. Cellframe signing, sending, trading and claiming are unavailable, and the send form is disabled with a plain-language note when Cellframe is selected. Its balance is not proof of ownership, a snapshot, or airdrop eligibility. Since 0.1.14, CPUNK (asset row) and the Cellframe network (badge and holding row) each carry their own icon (`cpunk.png`, `cellframe.svg`) instead of sharing one, since both previously keyed off the same `CPUNK` symbol.

## Multichain portfolio (0.1.12)

Create, restore and saved-wallet unlock automatically read balances across all
four supported external networks. Like Connect, the dashboard shows an estimated
USD total and groups preset assets such as USDT across networks. Expand a token
to see its network amounts and choose Send or Receive on that exact network
(since 0.1.22, clicking the network row itself also selects that network in the
Send / Receive panel).
Network filters affect the asset list; the hero total always spans all four
networks. Hide balances masks the portfolio amounts until shown again or locked.

The keyless [DefiLlama prices API](https://github.com/DefiLlama/api-docs/blob/main/llms.txt)
provides indicative USD prices, requested directly by the browser for fixed
native-coin IDs and exact chain/token contracts. Metadata, timestamps and
confidence are validated. Stablecoins use their returned price, not an assumed
$1 peg. There is no Bitcointry dependency, API key, gateway, analytics or remote
script. The price request contains asset identifiers but no wallet address;
RPC balance requests contain public addresses. Both providers see connection
information such as the browser's IP. No seed, private key or password is sent.

The estimate's USD total covers only the 14 configured native/token balances.
**NODUS and CPUNK are excluded from the total**: Nodus's balance (testnet, unpriced) is read
through the Nodus connection, and CPUNK's balance is shown alongside the other assets
but has no price display or USD value, so it never affects the total or the
"all balances included" completeness message. Custom tokens, other accounts
and unsupported networks are not discovered.
Amounts and aggregation use integers; display rounds only the USD value. This
is not an executable sale quote or proof that a provider reported honest data.

Failed, missing or wrong-network balance reads are unavailable, never zero.
Missing/invalid prices leave token quantities visible but omit their USD value.
Partial totals are explicitly marked incomplete; no known positive value means
an unavailable total rather than a misleading $0. A verified all-zero portfolio
can display $0 without prices. A balance counts as current for five minutes and
a quote for fifteen; a 30-second display check moves older values out of the
total. Refresh all requests new data; Device & settings also has "Update balances
automatically" (every 2, 5 (default) or 10 minutes, or Off), which reads again by itself
while the page is shown; a read balance then counts in the total until it is two
minutes older than the chosen interval (`src/portfolio-view.js` `setAutoRefresh`,
`portfolioSnapshot` `balanceMaxAge`). A failed read is not retried by itself.
Lock cancels in-flight reads, clears the portfolio and rejects late replies.
Endpoint changes invalidate the old snapshot and require Refresh all.

**Last balances (0.1.41).** Like the app's wallet cache
(`messenger/database/wallet_cache.h`, stale-while-revalidate), the last
balance read per asset stays on screen when it is no longer current (older
than five minutes, being read again, or the new read failed): the amount
with "Last read HH:MM" (or "Read failed · last read HH:MM"), the network
badge "Last read HH:MM". Such a value is never priced, never part of the
total and still counts as a missing balance. Only a value read for the
address shown now is used. Where it is kept follows the operator rule of
2026-10-02 (decision `2026-10-02-device-cache-only-when-saved.md`): an
unsaved wallet keeps it in memory only, gone on lock; a SAVED wallet also
writes it to `localStorage['nodus.balances.v1']`, encrypted like the saved
activity (AES-256-GCM, random 12-byte IV, header as additional data) under
its own key — HKDF-SHA-256 of the phrase with the vault id as salt and info
`nodus.wallet.balances.v1` instead of the activity's `nodus.wallet.activity.v2`
(`src/activity-storage.js` balancesKeyFor / serializeBalances /
parseBalances). It is shown at once on unlock until fresh reads replace it;
one that does not authenticate is not shown. Deleting the saved wallet
deletes it.

`npm run test:portfolio` exercises the production bundle with all external
traffic intercepted: automatic reads, grouped holdings and totals, filters,
network-specific actions, hiding, partial errors, wrong networks, missing/stale
prices, balance expiry, locking/reopening and 320–1440px layouts. Set
`SCREENSHOT_DIR` to capture public-fixture screenshots. These are regression
tests, not a new independent security audit; no real transfers are made.

## Planned Earn and Trade areas

Earn is specifically for delegating native NODUS to witnesses and managing those
delegations, using DNA Connect's witness selection/delegation flow as a reference.
Trade is the separate future DEX/swap area. Earn is built and appears once the wallet is connected to the Nodus network;
Trade is only a disabled "Swap" button marked "Soon". The web wallet reads the native
NODUS balance and sends NODUS through the Nodus send module.

## Wallet loading (0.1.11)

Create, Restore and Unlock stay disabled until the application module has
initialized. A loading message is shown while waiting; a module load failure
shows a reload instruction and leaves the controls disabled. Browser checks
hold or fail the module request to verify both outcomes without blockchain
requests or recovery words.

## Open-wallet sections and storage consent (0.1.10)

The open wallet separates the portfolio, the asset list (02), one Send / Receive
panel (03), activity (04) and device settings (05). (Until 0.1.21 the native Nodus
address also had its own panel beside the portfolio; since 0.1.21 NODUS is the
first entry of the asset list and network selector instead — see "NODUS in the
asset list (0.1.21)". Until 0.1.22 the receive address sat at the bottom of the
asset list and sending had its own panel; since 0.1.22 both are one panel — see
"Send and receive in one panel, QR codes, third-party licenses (0.1.22)".) The
Send and Receive shortcuts bring the send or receive block of that panel into
view without submitting a transfer. The selected network appears beside both flows; unrequested or failed balance reads are not
presented as zero. The layout keeps the Nodus website's fonts and colors and uses
the DNA Connect wallet's identity/actions/assets hierarchy as a reference.

Creation and restore still default to temporary memory-only use. Saving a new
encrypted copy or changing its password requires an unchecked-by-default risk
acknowledgement alongside the storage warnings and a valid password of at least
16 characters, entered twice with an exact match (0.1.57).
Length alone is not a strength guarantee. Consent is rechecked before writing
and cleared after saving or locking. Existing saved wallets can still unlock
without a new save acknowledgement. No consent record or new secret is stored.

## Recovery phrase warning (0.1.8)

The page precautions and the top of the create/restore word form explicitly state
that nobody from Nodus will ask for recovery words. They explain that verification,
activation, syncing and repair do not require sharing a phrase: this wallet restores
locally in the browser. Before any word entry, users are directed to check the exact
`https://wallet.nodusnetwork.io` address themselves and never send words to anyone,
including a person claiming to represent Nodus. The warning is visible above the
fields; it does not introduce a new acceptance checkbox or send any data. In
0.1.9, opening create/restore focuses and scrolls to the warning first. Focusing
the first word had scrolled its heading off screen at 320px; browser regression
checks cover initial warning visibility at 320px, 390px and desktop widths.

## Recovery storage explanations (0.1.7)

The landing page and optional save controls explain temporary memory use versus
an encrypted copy in this origin’s browser-profile `localStorage`. No automatic
save, app-provided cloud sync or password reset is implied. The encryption facts
are read from `src/vault.js` and the save/lock paths in `src/app.js`: AES-256-GCM,
PBKDF2-HMAC-SHA-256 with 600,000 iterations, a fresh random salt and nonce per save,
and no password persistence by the app. Existing encrypted activity storage is
also described next to the save control.

The copy states the limits: offline password guessing against stolen ciphertext,
exposure during use to malicious code/extensions/device compromise, best-effort
memory cleanup, loss of browser data, and old encrypted copies remaining usable
with their original passwords. Users are directed to keep a private offline
24-word backup and choose a unique long password. These explanations do not
change encryption, storage formats, idle locking or signing behavior, and do not
claim security certification.

Browser-storage facts were checked against [MDN localStorage](https://developer.mozilla.org/en-US/docs/Web/API/Window/localStorage)
and the [OWASP storage guidance](https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html#storage-apis).
These references explain browser boundaries; they are not an endorsement or audit
of this wallet.

## Native Nodus address (0.1.2)

New wallets create **24 BIP39 words** and automatically show the **Nodus address**
as the primary address. Restore and encrypted unlock reproduce it from the same
phrase. The native coin is **NODUS**. Switching to another network never changes
the native address. Copy is available only after derivation succeeds;
lock clears the address and cancels pending work. This release displays the
address only: no native balance, sending, registration or claim is implied.
Since 0.1.21 the address is shown in the receive block (since 0.1.22 part of the
Send / Receive panel, with a QR code) when Nodus (the first, default-selected
network) is selected, and copied with the shared Copy button, instead of in a
separate panel.

Creation and restore accept only the 24-word Nodus base phrase. Other mnemonic
lengths and BIP39 passphrases are unsupported. This is the project’s existing
BIP39/SHAKE256 derivation, not a new phrase encoding. CF-20 is not involved.
The application cannot infer which product originally generated a valid BIP39
phrase; it validates 24 words and checksum, then derives the Nodus identity.

Create, restore and backup verification use 24 individually numbered word boxes.
Generated words are read-only until backup verification. Pasting a full 24-word
phrase into any box fills the entire grid in order; shorter pastes fill from the
selected box, and excess words are rejected without truncation. Empty boxes and
invalid checksums cannot open a wallet. Local BIP39 suggestions complete only the
selected word and move focus to the next box. Lock, cancel, idle expiry and a
successful open clear every input and suggestion. No recovery text is persisted
by the input component or sent over the network.

The wallet uses the main site's Nodus SVG mark, self-hosted Inter variable fonts,
and shared colors/typography. Assets were byte-matched to nodusnetwork.io on
2026-09-20; the font license is included under `public/assets/fonts/OFL.txt`.
No external font/CDN requests or additional CSP permissions are needed. The
wallet layout includes a privacy summary and precautions: verify the exact wallet
domain in the browser address bar, keep recovery words private/offline, and use a
trusted device. It distinguishes local secret processing from the public address
and connection information visible to network and hosting providers. These are
user instructions, not an origin-verification badge or anonymity guarantee.

### Determinism and native references

The implementation uses the unchanged repository C key generator, compiled as a
small standalone WASM with Emscripten 4.0.16. The native sources below are pinned
at `b9a1a813a46223cf5ff0226d461721f35bbfae17` and are also unchanged in this release:

1. `shared/crypto/key/bip39/{bip39_pbkdf2,seed_derivation}.c`: BIP39 PBKDF2-HMAC-SHA512
   (2048 iterations, empty passphrase) gives 64 bytes; SHAKE256 of that seed followed
   by the exact UTF-8 bytes `qgp-signing-v1` gives the 32-byte signing seed.
2. `shared/crypto/sign/qgp_dilithium.c::qgp_dsa87_keypair_derand`: native ML-DSA-87
   public key, 2592 bytes. Primitive reference: [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final).
3. `messenger/messenger/keygen.c` and `messenger/dht/keyserver/keyserver_helpers.c`:
   SHA3-512 of that public key, rendered as 128 lowercase hexadecimal characters.
   `dnac/src/wallet/wallet.c::dnac_init` uses this fingerprint as ledger owner.

The compatibility domain `qgp-signing-v1` is unchanged by the Nodus product name.
No random key generation, signing, Cellframe encoding, prefix or checksum is
invented for the native address.

### Threat model and security boundaries

Only a same-origin static WASM file is fetched; phrase, seeds and keys never enter
an HTTP request. Each derivation owns a fresh WASM instance with no imports. The
bridge exposes only input/public-key pointers and derivation; the private key is
wiped internally. The JS caller wipes its mutable seed buffers and the entire
WASM memory in `finally`, including cancellation. Lock and wallet replacement
reject late results. Public address display does not prove network connectivity
or airdrop eligibility. Immutable JS strings and library internals still have the
existing best-effort erasure limitation; hostile same-origin code/extensions are
outside this protection.

### Verification and independent review

`test/fixtures/nodus-addresses.json` contains only public test phrases. Its four 24-word
addresses were generated by native C BIP39/SHAKE256/key-generation functions and
OpenSSL SHA3-512, then compared with the browser derivation. Tests cover 24-word
native vectors, rejection of other lengths, normalization, invalid phrases, zeroed WASM memory, cancellation,
create/restore/copy/lock/unlock/reload, stale results after reopening a different
wallet, external-network switching, and explicit module-loading errors. External
blockchain calls stay intercepted in automated browser suites.

Two independent read-only reviews checked native compatibility and UI/secret
lifecycle. They found no blocking bridge defect; their CF-20 removal-documentation
finding is corrected here. This is a scoped compatibility/security review, not
a new audit of the underlying primitives.

```sh
EMCC_BIN=/path/to/emcc bash scripts/build-nodus-wasm.sh
bash scripts/build-nodus-native-vector.sh
# Public test mnemonic on stdin only; never use personal recovery phrases:
# /tmp/nodus-wallet-native-vector < public-test-phrase.txt
npm test
npm run build
npm run test:browser
npm run test:security
npm run test:portfolio
```

## CPUNK connection

The default is `https://rpc.cellframe.net/connect`. On 2026-09-19 a read-only POST using the repository's public DNA registration address returned HTTP 200, `Access-Control-Allow-Origin: *`, POST/OPTIONS allowed, and the full CellframeNode 5.7-44 JSON response. CPUNK was `0.00000000000000001` coins / `10` datoshi; the response also contained CELL. This is an observation, not a current balance guarantee. An earlier 12-second HTTPS probe received headers but timed out before the body; HTTP also timed out. These observations do not establish a network outage. Browser preflight and live access from the final deployment origin still require verification.

The native query contract is `messenger/blockchain/cellframe/cellframe_rpc.c`: `wallet`, `info`, `{net:'Backbone', addr, token:'CPUNK'}`. The live response uses `result[0][0].tokens[]`, `token.ticker`, `coins` and `datoshi`. The parser selects exactly one CPUNK entry, checks Backbone and matching returned address, and verifies coins against integer datoshi with 18 decimal places. The older native `result[0][0].balance` format is also supported. Missing tokens, malformed data, mismatched amounts and connectivity failures are errors, never inferred zero balances. The address is always the one derived locally from the open wallet's phrase (0.1.13: there is no manual address-entry field); derivation itself verifies the Backbone network, signature type and SHA3 checksum before the address is ever queried. Neither establishes ownership to a server. The Cellframe row shows the last read outcome for its balance and updates automatically on refresh, like every other network.

A custom trusted HTTPS endpoint for Cellframe may be chosen through the same per-network provider select used for the other chains (select Cellframe, expand Device & settings, pick "Custom HTTPS endpoint…"; 0.1.16), not a dedicated CPUNK field. The default and custom endpoints are contacted directly by the browser and must allow browser access (CORS). Read-only command-line verification uses the public address from `cellframe_rpc.h`:

```sh
npm run cpunk:verify
# Optional direct HTTPS RPC endpoint
npm run cpunk:verify -- https://rpc.cellframe.net/connect
```

**Content type (0.1.40).** The request is sent as `Content-Type: text/plain;charset=UTF-8`, which keeps it a CORS "simple" request with no preflight. On 2026-10-01 `rpc.cellframe.net` answered the `OPTIONS` preflight that `application/json` needs with HTTP 405 and no CORS headers, so browsers dropped every balance read (the Cellframe badge showed "Incomplete" and no CPUNK balance); the same POST with `text/plain` gets HTTP 200, `Access-Control-Allow-Origin: *` and the same JSON (checked with curl and in Chromium from `wallet.nodusnetwork.io`). The body is unchanged JSON.

The command fails on connection errors or malformed responses; it does not test browser CORS. After deployment, use the page's public-address read to verify access from the actual wallet origin. Only the public address and fixed CPUNK query fields are sent to the RPC. Responses are capped at 64 KiB and browser operations at 15 seconds; redirects are refused. The last balance read is kept like every other network's ("Last balances" under Multichain portfolio: in memory, and encrypted only with a saved wallet). No claim system, snapshot rule or ownership proof is implemented.

## Permanent chain RPC limitations

Ethereum uses keyless PublicNode and Solana uses the keyless Solana Vibe Station public HTTPS endpoint; BSC and TRON retain the native repository providers. Actual production availability, quotas and CORS access must be verified from the deployment origin. Ethereum/BSC and Solana endpoints may be changed for this tab; network identities are checked before reads and sends. A user-selected RPC sees public addresses and signed transactions. No seed or private key is transmitted. There is no backend relay or API-key service, and no silent endpoint fallback.

Chain SDKs, not the existing native C binaries, implement browser signing; existing Connect/Nodus code is unchanged. Real mainnet transfers have not been executed during development. The wallet derives the native Nodus address locally and, through the Nodus send module, reads the NODUS balance and sends NODUS (see the 0.1.25 and later entries). Global transaction history indexing, custom-token discovery, ZK, claims, DEX/swap and tokenomics changes are outside this release.

## Remove temporary Cellframe support

```sh
VITE_ENABLE_CPUNK=false npm run build
```

The Cellframe network option, its automatic address derivation and its CPUNK asset row disappear from the network list, the network selector and the portfolio; the lazy-loaded adapter and derivation module (and their WASM) are excluded from the bundle, verified by inspecting `dist/assets` after a disabled build. The reusable `src/wallet.js`, permanent adapters and key derivation do not import CPUNK. `src/config.js`'s `CELLFRAME` export and `src/portfolio.js`'s `CPUNK_ASSET` export remain defined either way (plain data, no import of the adapter/derivation/WASM), but nothing renders or uses them when the flag is off.

For final source removal, delete `src/adapters/cpunk.js`, `src/cpunk-protocol.js`, `scripts/verify-cpunk.js`, `src/cpunk/` (including WASM), `crypto/cpunk-wasm.c`, `crypto/native-vector.c`, `scripts/build-cpunk-wasm.sh`, `scripts/build-native-vector.sh`, and the corresponding CPUNK-specific tests. Also remove: `CELLFRAME` from `src/config.js`; `CPUNK_ASSET` from `src/portfolio.js`; the `cellframe`-specific branches in `src/portfolio-view.js` (the `cellframe` constructor option, `networks`/`assets` merge, `setAddress`, the receive-only Send-button omission); and, in `src/app.js`, `showCellframeAddress`/`doShowCellframeAddress`, `cellframeDerivation`/`cellframeReader`, the top-level `if (import.meta.env.VITE_ENABLE_CPUNK...)` block, the `cellframe` branches in `selectChain()`/`readBalances`/`lock()`/the send-form guard, and the `#cellframe-address-status`/`#send-fields`/`#send-disabled-note` wiring (the `#send-fields` wrapper and its compensating `#send-fields > button` CSS rule may stay or be flattened back, since no other network currently needs the split). Keep `src/nodus/`, `crypto/nodus-*.c` and `scripts/build-nodus-*.sh`: native Nodus address derivation is permanent and independent of CF-20. No permanent-chain changes are needed.

## Verification

```sh
npm test
npm run build
npx playwright install chromium
npm run test:browser
npm run test:security
npm run test:portfolio
```

The browser test starts its own preview server and intercepts **all external HTTPS requests**, so it never broadcasts to a real chain. Set `CHROMIUM_PATH` to use an existing Chromium binary or `WALLET_URL` to test an already running preview. Offline tests cover deterministic recovery addresses, exact amounts, malformed responses, CPUNK public-only requests, review lifecycle, ETH/SOL signatures and TRON transaction tampering. Browser smoke covers create/backup/restore, chain selection (including Cellframe), mocked ETH/ERC-20 send review/finality/scoped activity, network mismatch, automatic Cellframe address derivation and CPUNK balance display/error, send disabled on Cellframe, lock, temporary no-storage mode, encrypted save/unlock/password change/delete, reload/history recovery, KDF-lock cancellation and mobile overflow. Browser portfolio checks additionally cover the CPUNK row's grouping, its exclusion from the USD total and completeness, and its receive-only actions.

`npm audit --json` on 2026-09-19 reports **0 vulnerabilities** across all severities; the recorded result is `test/fixtures/dependency-audit.json`. Since 0.1.23 the Solana path runs on `@solana/kit` 8.3.0 with the generated `@solana-program/system` 0.14.1 and `@solana-program/token` 0.16.1 instruction clients (all exact pins); `@solana/web3.js` and its scoped Jayson 5.0.0 override are gone — see "Solana on @solana/kit, no LGPL dependency (0.1.23)". Legacy `@solana/spl-token` and its vulnerable `bigint-buffer` tree were removed earlier in favor of `@solana-program/token`; golden prior-SPL instruction bytes/account roles, ATA derivation, rejection of substituted source accounts and signed native/SPL RPC flows are regression-tested. `npm audit` on the 0.1.23 lockfile (2026-09-25) reports 0 vulnerabilities; the recorded 2026-09-19 fixture above predates it. No advisory is suppressed and `npm audit fix --force` was not used. A zero-advisory result is not a security audit or assurance against unknown vulnerabilities. The large chain-library bundle warning remains (app chunk ~1.26 MB before gzip in 0.1.23, ~1.42 MB in 0.1.22).

## Source layout

- `src/config.js`: permanent mainnet/token registry, browser RPC defaults, full Solana genesis hash, and the temporary read-only `CELLFRAME` network definition (name/symbol/decimals/endpoint, `icon`, `receiveOnly: true`; kept out of the sendable `CHAINS` registry). Every `CHAINS` entry and `CELLFRAME` carry an explicit `icon` file name (0.1.14) so `src/portfolio-view.js` never guesses one from the symbol.
- `src/keys.js`: local 24-word generation, recovery and external-chain derivation.
- `src/nodus/`, `crypto/nodus-*.c`, `scripts/build-nodus-*.sh`: permanent native Nodus address derivation and native compatibility verifier; `src/nodus/network.js` (0.1.21) is the receive-only Nodus network entry listed first in the wallet (no endpoint, `balanceUnavailable`).
- `src/core.js`, `src/rpc-transport.js`: exact units, bounded JSON/stream parsing and shared timeout-limited transport for direct RPC plus Ethers, Solana and TRON SDK calls.
- `src/wallet.js`: common adapter routing and single-use transfer review.
- `src/adapters/{evm,solana,tron}.js`: permanent balance and send adapters.
- `src/adapters/cpunk.js`, `src/cpunk-protocol.js`: isolated temporary public balance adapter and bounded protocol parser, called from `src/app.js`'s portfolio wiring like the permanent chain adapters (0.1.13: no longer a separate manual-entry panel).
- `src/cpunk/`, `crypto/cpunk-wasm.c`, `crypto/native-vector.c`, `scripts/build-native-vector.sh`, `scripts/build-cpunk-wasm.sh`: temporary legacy Cellframe address derivation, native reference bridge and reproducible build.
- `src/activity.js`, `src/activity-storage.js`: public confirmation tracking and bounded, authenticated encrypted activity storage.
- `src/vault.js`: optional authenticated local encryption.
- `src/app.js`, `index.html`, `src/style.css`: accountless responsive UI.
- `src/wallet-extensions.js`, `src/site-lock.js`, `src/connect-main.js`, `connect-site/index.html`, `vite.connect.config.js`, `src/connect/ui/`: the Nodus Connect site build and the cross-site rule (section "Nodus Connect site" below).
- `src/evm/` (unreleased): smart contracts on the Nodus EVM domain — `address.js`, `abi.js`, `units.js`, `rpc.js`, `contract.js`, `ui.js`; the C side is `crypto/nodus-send-wasm.c` "SMART CONTRACTS" over `../shared/dnac/evm_call_wire.c` (section "Smart contracts" at the end). The panel (`ui.js`) is registered as a wallet extension by `src/main.js` and, since 0.1.63, `src/connect-main.js`.
- `../sdk/js/` (not part of this package): the Nodus EVM SDK for Node.js scripts — imports `src/evm/`, `src/nodus/` and a node-environment build of the same send module (`scripts/build-nodus-send-wasm.sh parity`); see `sdk/js/README.md`.
- `src/nodus/{node-book,light,light-store,coin-proofs,proven-names,update-notice}.js`, `src/nodus/light-module.js`, `src/nodus/light.wasm`, `src/connect/second-nodes.js`, `crypto/nodus-light-wasm.c`, `scripts/build-nodus-light-wasm.sh`, `scripts/gen-networks.mjs`, `../shared/networks/nodus-testnet.json` (unreleased): the node list, the light client in the browser, its store and the proofs the wallet decides from; see "The wallet's node list".
- `src/qr.js` (0.1.22): draws the receive-address QR code as SVG DOM nodes with `qrcode-generator`; `src/app.js` `setReceiveAddress()` is the only writer of the address text and its QR.
- `scripts/third-party-licenses.mjs`, `vite.config.js` (0.1.22): collect the license notice of every npm package rendered into the bundle and write `dist/THIRD-PARTY-LICENSES.txt`; the build fails for a bundled package with no license field and no license file.
- `test/`: offline and fully intercepted browser verification.

## Connect-compatible Cellframe address derivation

Open or restore your Nodus wallet: the Cellframe (CPUNK) address derives automatically in the browser, right alongside the Nodus address, with no separate panel or button (0.1.13). Select **Cellframe** from the network list (or click its row in the asset list) to see it, with its QR code, in the receive block of the Send / Receive panel; reading the derived public balance for the portfolio's CPUNK row is a separate, automatic step that starts once the address is ready. This mode accepts the same normalized, checksum-valid English BIP39 phrase as the multichain wallet. Arbitrary non-BIP39 Cellframe strings are not supported; there is no field to paste one. No recovery phrase is sent to the RPC.

The temporary `src/cpunk/` module compiles the repository's unchanged legacy Cellframe Dilithium MODE_1 C, not modern ML-DSA. It matches native `EVP_sha3_256(mnemonic)` (not Keccak), the key generator’s subsequent SHA3, 1196-byte serialized public key and 77-byte Backbone address/checksum. A fresh WASM instance is used per derivation and its memory is overwritten afterward; JavaScript string erasure cannot be guaranteed. The open wallet retains its phrase in RAM until lock to support derivation.

Rebuild with Zig 0.13.0: `ZIG_BIN=/path/to/zig bash scripts/build-cpunk-wasm.sh`. Native reference verification (GCC/OpenSSL development headers): `bash scripts/build-native-vector.sh`, then `CPUNK_NATIVE_CHECK=/tmp/nodus-cpunk-native-vector npm test`. Three public BIP39 vectors crosscheck the actual native wallet/address functions against the browser module. The committed WASM allows normal builds without installing a compiler. `VITE_ENABLE_CPUNK=false` excludes this module and WASM from the production bundle.

## Live read verification

Run `CHROMIUM_PATH=/path/to/chromium npm run verify:networks` to open a minimal localhost page and execute standard public network-identity/native-balance reads against every provider in each network's `rpcOptions` list (0.1.16; EVM entries also read the `finalized` block and gas price). The script does not create keys, sign or broadcast; all addresses are public repository test vectors. It exits unsuccessfully when any connection is blocked. `python3 scripts/verify-rpc-transport.py` separately probes permanent-chain identity and public native balances using curl; it is not a browser CORS test.

The final recorded 2026-09-19 browser results are in `test/fixtures/network-verification.json`: with the configured environment proxy, all five providers were blocked by Chromium’s `net::ERR_CERT_AUTHORITY_INVALID` before CORS could be established. The local probe page loaded successfully. TLS validation was kept enabled; no certificate checks were bypassed. This is an environment observation, not evidence that the providers are offline. `test/fixtures/rpc-transport-verification.json` records independent curl results. CPUNK HTTPS curl previously returned a valid live balance as detailed above. Ethereum/BSC adapters compare chain IDs and Solana compares its mainnet genesis; TRON uses the pinned mainnet provider, and the verification report records an observed genesis when available without claiming an independent genesis match. Final deployment-origin CORS and actual funded mainnet transfers remain unverified. Offline signing/serialization and intercepted browser sends do not substitute for real-transfer validation.

Curl results in that run: BSC returned chain ID `0x38` and native balance `0x0`; TRON returned genesis `00000000000000001ebf88508a03865c71d452e25f4d51194196a1d22b6653dc` and an account response without a native balance field. Ethereum requests timed out at 25 seconds; Solana returned HTTP/RPC 403 `Access forbidden`. No automatic provider substitution was made.

## Confirmation and activity

Sends initiated here appear under **Sent from here** (scoped to the current chain and sender) and are tracked until final. Since 0.1.42 the incoming and outgoing transfers of the account are listed below them under **Account history** (next section).

## Account history (0.1.42)

Like the DNA Connect app (`messenger/src/api/engine/dna_engine_wallet.c dna_handle_get_transactions`), the Activity panel lists the newest 50 transfers of the selected network's address, in and out, read from the same kind of public source (`src/history.js`):

| Network | Source | Requests per read |
|---|---|---|
| Ethereum | Blockscout API v2 `eth.blockscout.com/api/v2/addresses/<a>/transactions` + `/token-transfers?type=ERC-20&token=<contract>` per listed token, first page of 50 (the app reads the v1 `txlist` + `tokentx`, `eth_rpc.c:363-395`, `:650-660`; v1 allows 10 anonymous requests per ~40 minutes, v2 180 per minute, measured 2026-12-04); a transient HTTP 500/502/503/504 is retried after a fixed 2 s within the 3-retry, 2-minute bound; these GET responses may be up to 1 MiB (a busy page measured 514 057 B); each request may take up to 25 s (or the time left in the 2-minute read), not the general 15 s — a token query took 9-15 s on an active address (measured 2026-12-04), and 25 s stays under Chrome's rule that stops an extension service worker whose `fetch()` answer takes more than 30 s | 4 |
| TRON | TronGrid `/v1/accounts/<a>/transactions` + `/transactions/trc20` (the app: `trx_rpc.c:351`) | 2 |
| Solana | the selected Solana RPC: `getSignaturesForAddress` (newest 20) + `getTransaction` for each signature not read before (the app skips known ones too, `dna_engine_wallet.c:942-963`) | 1 + new ones, paced 1.2 s |
| Cellframe | `tx_history` on the CPUNK RPC, CPUNK rows only (the app: `cellframe_rpc.c:371-387`), text/plain like the balance read | 1 |
| BNB Smart Chain | none — the app has it switched off too (`dna_engine_wallet.c:887`) | 0 |
| Ixios | the selected network's explorer indexer (`ixios-api.ixoflow.io` main, `nx-api.ixoflow.io` test; `src/pq/ixios/indexer-history.js`): `GET /v1/address/<address>`, first page; `success` shown as confirmed, `failed` as failed, pending and unknown rows left out; the saved record keeps its network id. Web wallet, Connect and extension (the extension keeps it per network, encrypted, as its other networks) | 1 |
| Soqucoin, QTC, Algorand, XION, Splendor | the selected network's own index or indexer (`src/pq/{soqu-history,qtc,algorand,xion-history,splendor-history}.js`; what each lists is in `HISTORY_SOURCES`, `src/history.js`); read per selected network. Kept like the others (see **Kept**), the record names its network | per reader |
| Nervos CKB | extension only: the configured node's indexer (`src/pq/ckb-history.js`), net capacity flow of up to 20 transactions; kept per network, encrypted | per reader |
| NODUS | one Nodus node's address history (`src/nodus/history.js`, newest 50 entries); kept as the node's own page | 1 |

**Untrusted data.** Every field from a provider is checked: hash format per network, integer amounts, addresses of the network's form, only transfers that involve this address; the symbol and decimals always come from the wallet's own asset list (`src/config.js`), never from the provider (an unlisted token is dropped). Rows are drawn with `textContent`; the explorer link is built from the checked hash. The status line names the provider ("as reported by Blockscout"): the list is what that provider reported, not a proof. An unfiltered token list of a busy Ethereum address passed the 256 KiB default response bound (measured 2026-10-02), so tokens are asked per contract, as the app does.

**Request limits.** Public providers limit requests (operator 2026-10-02; measured that day: Blockscout without a key answered `x-ratelimit-limit: 10` with a reset of about 20 minutes). So history is read only for the network shown in Send / Receive, when it is selected, at most once per 30 minutes for Ethereum and once per 5 minutes for the others; "Refresh history" reads again at most once per 30 seconds. Selecting another network cancels the read in flight. A refused request is reported ("The history provider is limiting requests right now…" for HTTP 429). Only Ethereum (Blockscout) retries, within one 2-minute read and at most 3 times: after HTTP 429 it waits the provider's `x-ratelimit-reset` when that fits the 2 minutes, and after a transient HTTP 500/502/503/504 it waits 2 s; every other provider's refusal is not retried. Since 2026-12-04 Ethereum history uses Blockscout API v2 (180 requests per minute measured that day) instead of the v1 API whose 10-request allowance ran out after two reads.

**Kept.** In memory for the session; with a SAVED wallet also encrypted in `localStorage['nodus.history.v1']` (decision `2026-10-02-device-cache-only-when-saved.md`): the same envelope as the saved balances under its own key (HKDF info `nodus.wallet.history.v1`, `src/activity-storage.js` serializeHistory / parseHistory). A wallet opened from typed words keeps nothing after lock. Every history the wallet reads is kept this way, on all three surfaces (the web wallet and Nodus Connect share `src/app.js`; the extension keeps the same envelope per network under `nodus.history.v1.<chain>.<network>`, and the main bucket `nodus.history.v1` for Ethereum, Solana, TRON, Cellframe and NODUS): Ethereum, TRON, Solana, Cellframe, Ixios, Soqucoin, QTC, Algorand, XION, Splendor, CKB (extension) and NODUS. BNB Smart Chain, Tidecoin and Asentum list no account history, so there is nothing to keep. A chain read per network (Ixios and the PQ chains) keeps one record on the web with its network id, the network last read; a record of another network or address is never shown. A kept page is shown at once when the wallet opens (the web wallet and Nodus Connect also show its read time) and is replaced by the next read under the limits below (no extra read). Saved rows are checked again when loaded (`checkHistoryRows`: each PQ chain accepts only the fields, formats and values its reader writes (a zero amount only for Algorand and a CKB self row), and the row is rebuilt from those fields; the NODUS page runs through `parseAddrHistory` again) and merged with each fresh read except Soqucoin's, whose fresh page replaces the kept one (one row per transfer, fresh wins, newest 50 kept — the app's cache merge, `dna_engine_wallet.c:1282-1300`). A record that does not check out is not shown (the whole saved history record is then dropped, as before). A failed read leaves the kept page in place and shows the failure (the extension shows it with the failure named; on the web wallet NODUS a failed read shows the note and your own sends as before, and the kept page returns with the next successful read). Deleting the saved wallet deletes it.

Use the account explorer for anything older than the newest 50.

**Version on the page (0.1.42).** Both builds show the release from `package.json` ("Version x.y.z"): the wallet in its footer, Nodus Connect on the start screen and in More. `vite.config.js` and `vite.connect.config.js` define `__APP_VERSION__`; `src/main.js` / `src/connect-main.js` write it into every `.app-version` element.

**Browser tests start and stop their own server (0.1.42).** `test/preview-server.js` startPreview: a port that already answers is refused before anything starts (a `vite preview` left over from an earlier run was answering and the tests checked that old build — two such servers, from 2026-09-30 and 2026-10-01, made test:browser / test:security check an old dist), the server must accept a TCP connection while still running (not fetch(): Node refuses port 4190, a Fetch "bad port"), and it is stopped with SIGKILL in `finally` and on process exit (servers with ppid 1 were left after normal runs).

### Sends made here

By default records stay in tab memory and are cleared on lock. Opting into a saved wallet also saves up to 100 activity records encrypted for reload recovery; keys are not kept by history.

The app computes the transaction ID locally before broadcast and records it even if the response is ambiguous. It never retries a broadcast automatically. Polling checks only public status and stops on lock or chain changes. Ethereum/BSC require a canonical receipt and the provider’s finalized block before reporting confirmed/failed. Solana requires finalized signature status; missing history after the finalized validity window remains unknown, with continued polling and an explorer verification reminder. TRON uses the solidified transaction execution result and checks the observed mainnet genesis; absence is pending, not an invented failure. Providers lacking finality/status APIs may leave activity unresolved with a read error. Transient read failures do not overwrite prior status. Pending and included are never labeled confirmed. Tracking starts with the endpoint that prepared the send. Changing RPC settings cancels current reads and updates visible records to the selected provider; reloaded records use chain defaults until changed.

## Optional encrypted device wallet

**Save wallet on this device** encrypts the open wallet’s full recovery phrase using browser Web Crypto: AES-256-GCM, a new random 128-bit salt and 96-bit IV, and PBKDF2-HMAC-SHA256 with 600,000 iterations. New passwords must be 16–1024 characters; obvious repetitions, sequences and common-password patterns are rejected locally. These checks do not guarantee entropy: use a unique password generated by a password manager. Existing version-1 vaults using the previous 12-character minimum still unlock so they can be migrated without losing access. The strict versioned format authenticates its header (including KDF parameters and wallet ID) and rejects malformed/oversized records. Passwords are never persisted or transmitted. Wrong passwords and altered ciphertext fail authentication. This is not a security audit or protection against malicious scripts/extensions executing in an unlocked browser.

Lock/reload requires either the saved local password or the recovery phrase. The recovery phrase remains the backup if storage is cleared or the password is forgotten. Save/unlock/password-change operations are invalidated by lock or wallet replacement; changes in another tab lock this tab. Change password requires the current password and matching open saved wallet. Explicitly deleting the device copy also deletes its saved activity, without moving funds. Temporary wallets remain available. JavaScript strings and garbage-collected copies cannot be reliably erased.

Saving also stores **authenticated encrypted activity** (chain, sender/recipient, amount, symbol, transaction ID and timestamps), capped at 100 rows. The version-2 activity envelope uses AES-256-GCM with fresh 96-bit IVs; a non-extractable key is derived from the high-entropy recovery phrase using HKDF-SHA256, the vault ID as salt and the separate `nodus.wallet.activity.v2` context. The envelope header is authenticated as AAD. It contains no recovery phrase, private key, password or custom provider URL/API credentials. Password changes preserve the vault ID and activity access. Activity is bound to the wallet but is not a proof that an RPC provider is honest.

Since 0.1.41 saving also stores the **last balances** (per asset: amount in base units, read time, the address read) in `nodus.balances.v1`: the same envelope shape (version 1) under a separate non-extractable key from the same HKDF with the `nodus.wallet.balances.v1` context, so neither key opens the other record. They are written only while a saved wallet is open; an unsaved wallet writes nothing (operator rule 2026-10-02). See "Last balances" under Multichain portfolio.

Writes are serialized across tabs using Web Locks and scoped to the active wallet/vault. Each write authenticates and merges the latest stored history before encryption. Vault changes, deletion and explicit history discard use the same lock. A phrase-only restore must lock and unlock the saved wallet before changing its password; it cannot overwrite unread or damaged history. A saved wallet's signed transaction ID is encrypted and stored before the first broadcast; storage failure or a lock/vault change during this operation stops submission. The adapters recheck the lock after this asynchronous step. Old unauthenticated version-1 history and damaged activity are not imported or automatically overwritten: the wallet can still unlock, but sending remains blocked until the user checks the explorer and explicitly discards the unreadable local history. This does not delete the saved wallet or move funds. Previously completed statuses are rechecked after unlock; custom RPC settings remain in memory and restored activity uses chain defaults.

Solana uses an application-owned mutable 64-byte `secretKey` buffer (seed ‖ public key, `src/keys.js`), which is overwritten on lock. Signing reads its first 32 bytes in place with `@noble/curves` Ed25519 (`src/adapters/solana.js`); the SDK's own WebCrypto key-pair signers, whose keys cannot be overwritten, are not used. JavaScript, cryptographic-library temporaries and immutable strings still cannot provide guaranteed physical-memory erasure.

## Security regression checks

`npm test` includes the original vectors and protocol checks plus red-team regressions for real Solana buffer erasure, weak-password rejection with legacy unlock, activity tampering/cross-wallet replay/forged plaintext history, stream/JSON/numeric bounds, stalled-body cancellation and the real SDK transport paths. It exercises mocked TRX and TRC-20 signatures and verifies that Solana/TRON do not broadcast if locked while awaiting activity persistence.

`npm run test:security` exercises the production bundle in Chromium with all external requests intercepted: timeouts during create/verify/restore, suspended-tab expiry, weak password feedback, encrypted history, hash persistence before broadcast, tampered/legacy history handling, and lock/delete during pending encryption. Use `CHROMIUM_PATH` as with the browser smoke test. No real blockchain transaction is submitted.

Permanent-chain transport limits are 256 KiB per response by default, 2 MiB for EVM block reads and 4 MiB for Solana token-account lists, with 4,096 entries per object/array, 65,536 characters per string and depth/node limits. Numeric balances are bounded before BigInt conversion. Streams are counted independently of Content-Length, redirects are refused and the 15-second timeout covers body reads (Ethereum history requests to Blockscout: up to 1 MiB and 25 s, see Account history). Very large legitimate account lists can therefore produce an explicit error instead of a partial balance.

The five findings from the 2026-09-19 local review are covered by these regressions. Of the eight 2026-09-22 red-team findings fixed in 0.1.15, six are covered by these regressions: review-dialog focus/timing (E-2), the same-network EVM double-send lock and its abandon escape hatch (B-1), the TRON expiration bound (B-2), the local password rules (A-1), the lower-case-address review warning (E-3) and paste-disabled backup verification (E-4). The remaining two, the broadcast-uncertain message wording (E-1) and the ethers RNG/KDF lock (D-2), are verified by code review only, not by an automated test. This is not an independent security certification. See [security follow-up](SECURITY-FOLLOWUP.md) for scope and remaining deployment checks.

## Deployment corrections (0.1.1, 2026-09-20)

The initial production-origin read checks found browser access failures at
`eth.llamarpc.com` (CORS) and `api.mainnet-beta.solana.com` (HTTP 403).
Version 0.1.1 selected the endpoints published by [PublicNode Ethereum](https://ethereum.publicnode.com/)
and [PublicNode Solana](https://solana.publicnode.com/), with no API key or gateway.
These defaults remain user-changeable and no silent fallback is introduced.

Solana's `getGenesisHash` returns the full genesis hash
`5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d`, not the truncated
[CAIP-2 reference](https://namespaces.chainagnostic.org/solana/caip2).
Balance, send and activity paths use the same full expected hash; regression
tests accept the full mainnet value and reject its truncated prefix and other networks.

The malformed DAI preset is corrected to
`0x6B175474E89094C44Da98b954EedeAC495271d0F` with 18 decimals, as documented in
the [issuer's Dai guide](https://github.com/sky-ecosystem/developerguides/blob/master/dai/dai-token/dai-token.md).
The native C header is unchanged. The historical September 19 probe fixtures above
remain evidence of that earlier environment, not results for this release.

## Public Solana RPC and wallet layout (0.1.3, 2026-09-20)

PublicNode accepted SOL reads but refused indexed USDT/USDC queries with HTTP
403 requiring a personal token. Solana now defaults to the provider-published
[Solana Vibe Station public endpoint](https://solanavibestation.com/)
`https://public.rpc.solanavibestation.com`. Production-origin Chromium reads
verified the full mainnet genesis, SOL, USDT and USDC without an API key.
A burst hit HTTP 429; reads to this exact default URL are spaced by 1.2 seconds
per tab, including SDK and activity reads. Waiting is included in the existing
15-second timeout, cancellation prevents a queued fetch, and failed reads remain
errors. Other RPC URLs and broadcasts are not queued; nothing is automatically
retried. Shared public capacity and access policies can still change.

The landing page is solely the Nodus wallet. The separate CPUNK card and its
Cellframe/airdrop promotion are removed. Existing CPUNK read-only support
(0.1.13) is one row in the wallet's own asset list, next to ETH/BNB/SOL/TRX,
not a separate collapsed panel. Lock aborts its pending address derivation and
balance read and clears its displayed address. No CELL balance or transfer
support is claimed. The CF-20 code remains isolated and removable with the
existing flag.

## Red-team fixes (0.1.15)

Eight findings from the 2026-09-22 red-team review (`docs/plans/2026-09-22-web-wallet-redteam.md`,
resolved per the writer spec `docs/plans/2026-09-23-wallet-0.1.15-spec.md`):

- **Review dialog focus and timing (E-2).** The transfer review dialog now places
  Cancel first in the DOM so `showModal()` focuses it by default, and Confirm
  starts disabled for 600 ms after the dialog opens. A keydown handler on the
  dialog suppresses Enter while Confirm is disabled, so a key held down while
  filling the send form cannot reach a signing action before the reviewer has
  had a moment to read the details. The recipient and amount fields clear after
  a successful broadcast.
- **Same-network EVM double-send lock (B-1, operator decision
  `docs/plans/decisions/2026-09-23-web-wallet-double-send-and-password.md`,
  option 1a).** Ethereum/BSC transfers now carry their signed nonce into the
  review and into the saved activity record. While a previous send on the same
  network has no final result yet, opening a new review is blocked with a
  plain-language message naming the pending transaction. Resolution is
  automatic: the existing 12-second activity tracker also reads the account's
  current transaction count when a receipt is absent, and marks the record
  `replaced` (terminal) once that count has passed the saved nonce. A record can
  also be marked `abandoned` (permanent, requires two clicks) from the Activity
  panel; records saved before this release (no `nonce` field) keep today's
  behavior unchanged, with no extra network read.
- **TRON expiration bound (B-2).** `validateTransaction` now rejects a TRON
  transaction whose `raw_data.expiration` is not a safe integer or is more than
  10 minutes in the future, before it reaches the encoding-consistency check.
- **Local password rules (A-1, operator decision option 2b, no added
  dependency).** `validateNewPassword` closes the previous anchored-regex bypass
  (a single trailing non-digit character defeated `^(word)[0-9]*$`) by removing
  every occurrence of an expanded common-word list from the folded password
  wherever it appears; what remains must still carry at least 8 characters.
  Repeated-pattern and sequential-run checks now scan every 8+ character window
  of the folded password, not only the password as a whole. A password under 24
  characters must also mix at least two character classes (letter/digit/other).
  Existing 12-character v1 vaults still unlock unchanged.
- **Lower-case EVM address warning (E-3).** The review's `To` line always shows
  the checksummed address; if the recipient was typed as an all-lower-case hex
  address, an additional highlighted "Address check" line asks the sender to
  compare it character by character. Sending is not blocked.
- **Backup verification blocks paste (E-4).** During the "re-enter your saved
  phrase" verification step only, pasting into a recovery word box is rejected
  with a visible note; restoring an existing wallet is unaffected.
- **Broadcast-uncertain wording (E-1).** When a send fails before a signed
  transaction exists, the status message is just the error; the "broadcast
  failure can have an uncertain outcome" sentence now only appears when a
  transaction was actually signed and recorded.
- **RNG/KDF hardening (D-2).** `main.js` locks ethers' `randomBytes` and
  `pbkdf2` backends (`.lock()`) before the wallet module loads, so nothing later
  in the page can register a replacement implementation. The saved-wallet KDF
  uses WebCrypto directly (`src/vault.js`) and does not depend on ethers'
  `pbkdf2`, so this changes no existing behavior.

## RPC provider list, Ixios address and ML-DSA-87 signing module (0.1.16)

Spec `docs/plans/2026-09-23-wallet-0.1.16-ixios-spec.md`; decisions
`docs/plans/decisions/2026-09-23-ixios-separate-mldsa-key.md`,
`2026-09-23-web-wallet-mldsa-hedged-signing.md`, `2026-09-23-ixios-send-mainnet-first.md`.

- **RPC provider list.** Every network in `src/config.js` carries
  `rpcOptions: [{ url, label, note? }]`; `rpcOptions[0]` is the unchanged default
  `endpoint`. **Device & settings → Network connection settings** is now a
  provider select plus a "Custom HTTPS endpoint…" choice (not offered for TRON,
  which keeps its single pinned provider; Apply still re-checks it). Listed on
  2026-09-23 after identity, CORS, balance, `finalized` block and gas-price reads:
  Ethereum — PublicNode, dRPC, MEV Blocker (shown with a
  private-submission note); BSC — Binance dataseed and dataseed1–4, Defibit,
  Ninicoin, PublicNode; Solana, TRON, Cellframe — the existing single provider.
  Not listed, with the observed reason: cloudflare-eth (`finalized` and
  `eth_gasPrice` rejected, activity tracking would break), 1rpc.io (finalized
  block behind), Ankr (API key), LlamaRPC (525), BlockPI (521), BSC dRPC (rate
  limit), Solana mainnet-beta (403), Solana PublicNode (token reads need a key),
  Solana dRPC (paid), Flashbots Protect (`eth_getBalance` HTTP 504 after 10.5 s,
  3/3; browser "Failed to fetch"). A listed provider is not more trustworthy than
  a custom one: an RPC can still misreport balances and nonces.
  `npm run verify:networks` probes every listed URL from Chromium; the 2026-09-23
  run returned READ_OK for all 15.
- **Ixios address, build flag `VITE_ENABLE_IXIOS=true` (historical: the flag
  is removed; Ixios is always built, see "Ixios moves to `src/pq/ixios`"
  below; default off in the
  source; the published 0.1.16 build turns it on — operator decision
  2026-09-23: show it, remove later if needed; the panel was replaced in 0.1.17,
  see below).** When enabled, a panel shows the
  wallet's Ixios Q-address: seed `SHAKE256(BIP39 master seed ‖ "ixios-mldsa87-v1", 32)`,
  key generation through the existing keygen-only `src/nodus/mldsa87.wasm`,
  address `SHA3-512(pk)[16..63]` shown with Ixios' Keccak-512 mixed-case
  checksum. It is a separate key from the Nodus identity. Ixios is not in the
  network selector, portfolio or send form. **Not usable yet:** on 2026-09-23 the
  Ixios mainnet validators ran ixiosSpark 1.0.3 and the public RPC 1.0.5; those
  versions use 32-byte addresses and have no ML-DSA support (Q-addresses arrive
  with v1.1.0, which the network had not adopted). A Q-address cannot receive
  on that network, so the panel is labelled "not active yet" and tells users
  not to send IXIOS to it. A disabled build contains no Ixios JavaScript (the
  panel's hidden markup and CSS remain).
- **ML-DSA-87 signing module (in the tree, not in any build).**
  `src/pq/mldsa87-sign.wasm` (`crypto/mldsa87-sign-wasm.c`,
  `scripts/build-mldsa87-sign-wasm.sh`, Emscripten 4.0.16, zero imports): one
  call takes seed, 32-byte hash and 32-byte `rnd`, runs pq-crystals
  `qgp_dsa87_keypair_derand` + `crypto_sign_signature_internal` with the
  empty-context prefix, and returns only the public key and signature; the
  secret key never leaves WASM and `src/pq/sign.js` zeroes the whole instance
  after every call. Production signing is hedged (`rnd` from
  `crypto.getRandomValues`). Nothing imports it yet; it is for Ixios (and later
  Nodus) sending.
- **Cross-implementation evidence.** `bash scripts/build-ixios-native-vector.sh`
  builds a native generator; its output for the public phrases is committed as
  `test/fixtures/ixios-vectors.json` and must reproduce byte for byte. The same
  keys, signatures and addresses were checked against Cloudflare circl v1.6.3
  (independent ML-DSA-87: identical public keys from the same seed, signatures
  verify, tampered ones fail) and ixiosSpark v1.1.0 (`874f6d6c`) address and
  checksum code; `test/fixtures/ixios-checksum.json` is ixiosSpark
  `common.Address.Hex()` output. The Go oracles live outside this tree
  (`~/releases/nodus-web-wallet/ixios-interop/`) because ixiosSpark is LGPL;
  no Ixios code is copied here.
- **Tests.** `test/mldsa87-sign.test.js` and `test/ixios-address.test.js` run in
  `npm test`; `npm run test:ixios` builds flag-on and flag-off bundles and checks
  the panel, the lock behaviour and that no build ships the signing module.
  **How these can lie:** C ↔ WASM equality proves the two builds of the same
  pq-crystals code agree, not that the code is correct — the circl comparison
  is the independent check, and it is run by hand, not in CI. No Ixios
  transaction has been sent on any network.

> **Historical release notes:** The September 2026 Ixios activation status
> described below is superseded by the 2026-11-02 update immediately after
> the 0.1.17 section. Wallet IXIOS sending remains disabled pending a
> separately implemented and verified transaction path.

## Ixios listed like the other coins (0.1.17)

The 0.1.16 top-of-page Ixios panel is gone (operator, 2026-09-23: Ixios belongs
where the other coins are). With `VITE_ENABLE_IXIOS=true` (the published build;
the flag no longer exists, the same set is now always built):

- Ixios is a receive-only network in the same places as Cellframe/CPUNK: the
  network selector, the portfolio filters and health badges, and the asset list
  (an IXIOS row with its own icon `public/assets/coins/ixios.png`, the Ixios
  mark, and only a Receive action). Selecting it shows the checksummed Q-address
  in the receive panel, hides the send fields and shows an Ixios-specific note:
  "Do not send IXIOS to this address yet…". Cellframe keeps its own note.
- The network is marked `notActive`: its balance is **never read** (no request
  to any Ixios host), because the public RPC (v1.0.5) answers 0 for any 48-byte
  address. The row and badge say "Not active yet" and the amount is "—", never
  a false zero. IXIOS is unpriced and outside the USD total.
- The definition lives in `src/pq/ixios/network.js` (moved from `src/ixios/`),
  formerly pulled in only by the flag-on
  build; `createPortfolio` takes an ordered `extraNetworks` list
  (Cellframe, then Ixios) instead of the single `cellframe` option.
- `npm run test:ixios` checks the placement, the zero Ixios requests, the lock
  behaviour and the flag-off build (no Ixios option, row, badge, markup or JS).

> **Current status, 2026-11-02:** The 2026-09-23 observations in this
> historical section are superseded. Official ixiosSpark v1.1.1
> [`params/config.go`](https://github.com/ixios-io/ixiosSpark/blob/v1.1.1/params/config.go)
> sets mainnet Aegis activation at block 32,400,000 and identifies it as the
> canonical 48-byte address / ML-DSA-87 transition. The configured public RPC
> reported a matching mainnet genesis and head 32,419,996 at 08:53 UTC on
> 2026-11-02, with client `ixiosSpark/v1.1.1-ccd1345e-20261004`. Its
> block 32,400,000 (`0x06aa0618744edc50cbfc957c1df263f5dc87b8df44f0d36298b85bbb6fc09a6a`)
> timestamp was reported as 2026-11-01 17:06:33.345 UTC. The
> [release](https://github.com/ixios-io/ixiosSpark/releases/tag/v1.1.1),
> [address validation](https://github.com/ixios-io/ixiosSpark/blob/v1.1.1/core/address_format.go)
> and [ML-DSA-87 transaction implementation](https://github.com/ixios-io/ixiosSpark/blob/v1.1.1/core/types/mldsa87.go)
> are published in the same upstream repository.
> Those are provider-reported chain data, not a proof of inclusion. The network
> transition is therefore no longer described as pending. **Wallet IXIOS send
> remains disabled:** this Wallet has not implemented and independently
> verified the post-activation transaction path. The old notes below describe
> the state observed in September 2026, not current network capabilities.

## Ixios handled exactly like Cellframe (0.1.18)

Operator, 2026-09-23: no special treatment for Ixios. The 0.1.17 `notActive`
behaviour is removed:

- The IXIOS balance is read like CPUNK's, from the selected Ixios RPC
  (`src/pq/ixios/balance.js`): network identity first — block 1's `parentHash`
  must equal Ixios mainnet genesis `0xa19acef5…2f2f` (ixiosSpark
  `params/config.go:27`; never `eth_chainId`, which is 1 on both Ixios and
  Ethereum) — then `eth_getBalance`. **0.1.19 fix:** 0.1.18 read block 0, whose
  ~215 KB `extraData` string exceeds the transport's 65 536-character cap, so
  every live read failed ("Balance unavailable"); block 1 is ~1.6 KB. Verified
  2026-09-23 against the live Ixios RPC (balance read) and an Ethereum RPC
  (rejected as the wrong network). A wrong network or a failed read shows the shared
  "Balance unavailable" state. IXIOS stays unpriced and outside the USD total.
- The send note matches Cellframe's style: "Sending IXIOS is not available in
  this release. The Ixios network does not accept this address type yet."
- Note: on 2026-09-23 the Ixios mainnet (validators on ixiosSpark 1.0.3, RPC
  1.0.5) has no Q-address support, so the balance shown is 0.
- Tests mock the Ixios RPC (`test/portfolio-routes.js` `ixiosRead`,
  `test/ixios-balance.test.js`); `browser-nodus.js` now routes Ixios reads to
  that mock instead of counting them as unexpected requests.
- Live note (2026-09-23): browsers cannot read `ixios-rpc.innova.limited` yet —
  its POST responses carry `Access-Control-Allow-Origin: *` twice, which Chromium
  rejects ("multiple values '*, *'"); the row shows "Balance unavailable" until
  Ixios fixes the header. No client-side workaround (a relay would break the
  no-backend design).

## One open wallet per browser (0.1.20)

Operator decision `docs/plans/decisions/2026-09-23-web-wallet-single-tab.md`
closes the cross-tab record-loss issue (`SECURITY-FOLLOWUP.md`). Opening a wallet
(restore, create after verification, unlock) first takes the exclusive Web Lock
`nodus.wallet.session` (`ifAvailable`); no key is derived and no password KDF runs
before the lock is granted. The tab holds it until Lock, idle timeout or page
exit; the browser releases it if the tab closes or crashes (no timers or storage
flags). A second tab is refused with "Wallet is open in another tab." and
"Use it here instead", which takes the lock with `steal`; the first tab locks
itself and says "Wallet was opened in another tab. This tab was locked." The
activity write lock `nodus.wallet.storage` is unchanged. Covered by
`test/browser-security.js` (refuse / take over / reopen after close) and
`test/browser-smoke.js` (hold, release, failed unlock gives the lock back).

## NODUS in the asset list (0.1.21)

The separate Nodus address panel above the assets is gone (operator,
2026-09-25: NODUS belongs where the other coins are, first in every list; the
deferred first request in `docs/plans/decisions/2026-09-25-web-wallet-nodus-send-transport.md`).
The portfolio card now stands on its own.

- NODUS is a receive-only network (`src/nodus/network.js`), listed **first** in
  the network selector, the portfolio health badges and filters, and the asset
  list (a NODUS row with the Nodus mark, `public/assets/coins/nodus.svg`, and
  only a Receive action). Because it is the first option, **Nodus is the network
  selected when the page loads**. Selecting it shows the locally derived Nodus
  address in the receive panel with its own status line ("Calculating your Nodus
  address locally…" / "Derived locally from this wallet’s recovery phrase." /
  "Nodus address unavailable. Lock and reopen your wallet to retry."), hides the
  send fields with the note "Sending NODUS is not available in this release.",
  and hides the account-explorer link and the network connection settings (Nodus
  has no RPC to choose). Nodus activity is empty. The shared Copy button says
  "Address not available yet." until derivation succeeds; lock clears the
  address and its status and cancels the derivation.
- **The NODUS balance is not shown yet.** No balance is read for it (no request
  to any host), and none is implied: the row says "Balance not shown yet", the
  badge "Nodus · Balance not shown yet", the amount "—" — never a read state, an
  error or a zero. NODUS is unpriced, outside the USD total and outside the
  "X of N" and "all balances included" counts; its row does not change the
  portfolio's idle/updating/complete state or the Refresh buttons.
- **No sending.** Nothing in this release sends NODUS, registers or claims
  anything. Balance and sending need the separate browser↔chain path described
  in the decision above; none of it is built here.
- `CHAINS` and the 14 priced `ASSETS` are unchanged. `createPortfolio` takes a
  `leadingNetworks` list (placed before `CHAINS`) next to `extraNetworks`; a
  network with `balanceUnavailable` is never read and its rows are reported
  `'unsupported'` by `portfolioSnapshot`.
- Tests: `test/portfolio.test.js` (an unsupported row keeps the state idle and
  stays out of totals and completeness; NODUS sorts first);
  `test/browser-smoke.js`, `test/browser-nodus.js`, `test/browser-ixios.js`,
  `test/browser-security.js` read the address through the receive panel with
  Nodus selected. **How these can lie:** the checks run against intercepted
  traffic and a fixture phrase; they prove no NODUS balance request is made by
  the portfolio code paths exercised, not that a future balance source is correct.

## Send and receive in one panel, QR codes, third-party licenses (0.1.22)

Operator, 2026-09-25: send and receive belong in one place, and the bundle must
carry the license notices of the packages it contains.

- **One Send / Receive panel.** The former "03 / Send assets" panel is now
  "03 / Send / Receive · <network>" (the heading follows the selected network
  through the existing `.selected-network-name` labels). The network selector
  `#chain` stays at the top for keyboard use. Below it, the **receive block**
  (moved out of the asset list, element ids unchanged: `#receive-panel`,
  `#receive-title`, `#receive-address`, `#copy-address`, the per-network status
  lines) now shows a QR code above the address; below that, the **send block**
  (`#send-block`, "Send on <network> · Mainnet") holds the send fields, or the
  receive-only note for Nodus, Cellframe and Ixios exactly as before. The Copy
  button stays `type="button"`, so it never submits the send form. The
  navigation link reads "Send / Receive"; the Send and Receive shortcuts focus
  the send or receive block of that panel.
- **Clicking a network row selects it.** In the expanded asset list, clicking a
  network row (outside its Send/Receive buttons) switches the panel to that
  network without moving focus; the network name is a button, so Enter/Space do
  the same from the keyboard. The selected network's rows are marked
  (`aria-current="true"`, class `selected`) and stay marked across the periodic
  re-render. On screens up to 900px wide, where the panel sits below the asset
  list, selecting a row scrolls the panel into view. The per-row Send/Receive
  buttons still select the network and focus the matching block.
- **QR = exactly the displayed address.** `src/qr.js` encodes the text of
  `#receive-address` itself — no URI scheme, no amount, no prefix — with
  qrcode-generator (error correction M, smallest version that fits) and draws it
  as SVG DOM nodes: a white background and one `<path>` of dark modules, 4-module
  quiet zone, `shape-rendering="crispEdges"`, `role="img"`,
  `aria-label="QR code for the receive address"`, 168px wide. No markup string,
  data URL, `innerHTML` or inline style is produced (the page CSP is
  `style-src 'self'`). `setReceiveAddress()` in `src/app.js` is the only writer
  of the address text, so the QR changes with it everywhere: network selection,
  the late Nodus / Cellframe / Ixios derivations, and lock (empty address ⇒ empty
  QR). Text that is not printable ASCII draws no QR, because the library's
  default byte encoder keeps only the low 8 bits of each character; every
  address this wallet shows is ASCII.
- **How QR correctness is tested.** `test/browser-smoke.js` serializes the drawn
  `<svg>`, renders it through an image onto a white canvas at 4 px per module,
  and decodes the pixels with jsQR (a dev dependency, run in Node because the
  page CSP blocks an injected inline script). The decoded text must equal the
  `#receive-address` text for Nodus, Ethereum, BNB Smart Chain, Solana and TRON;
  `test/browser-ixios.js` does the same for the checksummed Ixios address. The
  smoke test also checks that the QR is empty after lock and that the dashboard
  has no horizontal overflow at 320px and 390px with the QR visible. **How these
  can lie:** jsQR is a second implementation of the QR standard, not a phone
  camera; a code that jsQR reads could still be hard to scan on a low-quality
  screen, and the checks run only in headless Chromium.
- **Third-party licenses.** The 0.1.21 bundle carried no license notices although
  it bundles MIT, ISC, BSD and Apache-2.0 packages. A small build plugin in
  `vite.config.js` now passes every module rendered into the output (`modules` of
  each output chunk with `renderedLength > 0`) to
  `scripts/third-party-licenses.mjs`, which finds each module's owning npm
  package (nearest `package.json` with a name and version, nested `node_modules`
  and scoped packages included), deduplicates by name and version, and writes
  `dist/THIRD-PARTY-LICENSES.txt`: a header, the pointer to the font license
  `assets/fonts/OFL.txt`, then per package "name@version — license" and the full
  text of its LICENSE / LICENCE / COPYING files, sorted by name. The footer links
  it as "Licenses". **The build fails, naming the package, if a bundled package
  has neither a license field nor a license file.** A package with a license field
  but no license file is listed with "(no license file in package; license field
  only)"; in 0.1.22 that applies to `@solana-program/token`, `bs58` and
  `qrcode-generator`. Only npm packages are covered: Vite's own small runtime
  helpers (virtual modules `\0vite/preload-helper.js`,
  `\0vite/modulepreload-polyfill.js`), the @rollup/plugin-commonjs helpers
  (`\0commonjsHelpers.js`, applied through Vite's bundled copy) and the WASM modules built from this repository's C
  code are not listed. `test/licenses.test.js` runs the resolver on real
  `node_modules` files and on synthetic packages (nested copy; no license at all
  ⇒ error). Reviewing the licenses in the list is a separate step.
- **Full license texts (appendix).** Some packages only refer to a license text
  they do not ship. When a bundled package's license expression contains
  `LGPL-3.0`, the file ends with an "Appendix: full license texts" section holding
  the full LGPL-3.0 text and the GPL-3.0 text (LGPL-3.0 incorporates GPL-3.0 by
  reference); when it contains `Apache-2.0` and none of the package's own license
  files contains the Apache terms, the Apache-2.0 text is appended too. Each text
  appears once however many packages need it, and every entry that relies on one
  ends with "full text: see Appendix — <license>". In 0.1.22: `rpc-websockets`
  (LGPL-3.0-only; its own LICENSE, a copyright line and a pointer to gnu.org, is
  kept above the reference) and `@solana-program/token` (Apache-2.0, no license
  file). The texts live in `licenses/` (`LGPL-3.0.txt`, `GPL-3.0.txt`,
  `Apache-2.0.txt`): byte-for-byte copies of this machine's Debian
  `/usr/share/common-licenses/{LGPL-3,GPL-3,Apache-2.0}` (package `base-files`
  12.4+deb12u15); `licenses/SOURCES.txt` records each source path, the owning
  Debian package and version, and the SHA-256. `test/licenses.test.js` checks the
  copies against the Debian originals when those files exist and says so when it
  skips.
- **Copyright lines for packages without a license file.** For a package with a
  license field but no license file, the generator takes the Copyright line(s)
  of the first comment block containing "Copyright", searching the package's
  `module` and `main` entry files first and then every other file in the package
  (sorted, binary files skipped), and prints each line verbatim followed by
  "(copyright line from <file>:<line>)". For such an MIT package it then adds the
  MIT permission paragraphs verbatim from the LICENSE file of the bundled
  top-level `@noble/hashes` (Debian ships no MIT text); the build fails if that
  package is not in the bundle. If no copyright line is found, the entry says
  "(no copyright line found in package files)" and the build prints a warning
  naming the package (not an error). In 0.1.22: `qrcode-generator` →
  `// Copyright (c) 2009 Kazuhiko Arase` (`dist/qrcode.mjs:5`); `bs58` 4.0.1 and
  `@solana-program/token` 0.16.1 have no copyright line in any of their files,
  so both are warned about.
- **Dependency pins.** `qrcode-generator` 2.0.4 (runtime, MIT;
  `sha512-mZSiP6RnbHl4xL2Ap5HfkjLnmxfKcPWpWe/c+5XxCuetEenqmNFf1FH/ftXPCtFG5/TDobjsjz6sSNL0Sr8Z9g==`)
  and `jsqr` 1.4.0 (dev only, Apache-2.0;
  `sha512-dxLob7q65Xg2DvstYkRpkYtmKm2sPJ9oFhrhmudT1dZvNFFTlroai3AWSpLey/w5vMcLBXRgOJsbXpdN9HzU/A==`),
  both exact versions. No other dependency changed.

## Solana on @solana/kit, no LGPL dependency (0.1.23)

Decision: `docs/plans/decisions/2026-09-25-web-wallet-solana-kit.md` (operator,
2026-09-25).

- **Why.** The 0.1.22 license list showed one LGPL package in the bundle:
  `rpc-websockets` 9.3.9 (LGPL-3.0-only), pulled in by `@solana/web3.js` 1.99.0
  (a static import; the wallet never opened a socket). LGPL-3.0 §4d (the user
  can relink a modified library) is not met by a single minified bundle. The
  Solana path now uses `@solana/kit` 8.3.0 (MIT), `@solana-program/system`
  0.14.1 and `@solana-program/token` 0.16.1 (Apache-2.0), all exact pins, plus
  `@solana/rpc-spec-types` 8.3.0 (MIT, already in kit's tree) pinned directly for
  its bigint-preserving JSON helpers. `@solana/web3.js` and its Jayson 5.0.0
  override are removed.
- **What changed.** `src/keys.js:37` stores the Solana address as a base58 string
  (kit `Address`) instead of a web3.js `PublicKey`; the 64-byte `secretKey`
  buffer and its wipe on lock (`src/keys.js:35-38, 47`) are unchanged.
  `src/adapters/solana.js` builds a legacy (non-versioned) transaction message
  with kit (`createTransactionMessage({ version: 'legacy' })`, fee payer, blockhash
  lifetime, instructions), compiles it once, sends those message bytes to
  `getFeeForMessage`, and signs the same bytes at send time. The native transfer
  comes from `@solana-program/system` `getTransferSolInstruction`; the token
  instructions from `@solana-program/token` as before, now used directly without
  a conversion to web3.js objects (`src/adapters/solana-token.js`). Every guard
  of the send path stays: address check (`Invalid Solana address.` — web3.js
  said `Invalid public key input`), genesis check, u64 amount bound, only the
  wallet's own associated token account as source, token account owner / mint /
  state / decimals checks, balance ≥ amount + fee + rent, expiry against block
  height, lock checks before signing and after the activity write, one broadcast
  with `maxRetries: 0` and preflight on, returned-ID match. kit returns RPC
  integers as `bigint`; the adapter rejects any fee, balance, rent, block height
  or `lastValidBlockHeight` that is not a non-negative bigint, and the blockhash
  must have a 32-byte base58 shape (`src/adapters/solana.js:69-71`). The
  recipient token account lookup (`getAccountInfo`) counts as "absent" only for a
  well-formed `{ value: null }` and as "present" only for a well-formed account
  object; any other reply stops the send with `RPC returned an invalid recipient
  token account.` (`src/adapters/solana.js:60-67, 123-124`) — web3.js's
  response validation rejected such replies too.
  `lastValidBlockHeight` is handed to activity tracking as a Number, as before.
  kit's production error texts ("Solana error #…; Decode this error by running
  npx …") never reach the UI: RPC errors become `RPC rejected …` text
  (`src/adapters/solana.js:35-41`), and errors from building, compiling, signing
  or encoding the transaction become `Invalid Solana transaction …` text
  (`src/adapters/solana.js:45-57`); a recipient that is a program address (for
  example SOL sent to the System Program address) reads `Invalid Solana
  transaction: the recipient is a program address and cannot receive this
  transfer.`
- **Behaviour changes beyond the SDK swap.**
  - The signature check and the 1232-byte size check (web3.js did both inside
    `serialize()`, i.e. just before broadcast, after the activity record was
    written) now run at signing time, before `onBroadcast` writes the activity
    record (`src/adapters/solana.js:75-88, 150-152`). A transaction that fails either
    check is therefore never recorded.
  - New guard `Unexpected Solana transaction signers.`: the compiled transaction
    must require exactly one signature, the wallet's (`src/adapters/solana.js:77`).
  - web3.js checked the JSON-RPC reply shape: `jsonrpc` must be `'2.0'` and `id`
    must be a string, with `result` or `error` (`createRpcResult`,
    `@solana/web3.js/lib/index.browser.esm.js:3967-3977` in 1.99.0). kit reads
    `error`/`result` and checks neither `jsonrpc` nor `id`. Jayson never matched
    the reply id to the request either. The adapter's transport only rejects a reply that is
    not a JSON object (`src/adapters/solana.js:29`).
  - If `getMinimumBalanceForRentExemption` returns an RPC error, the send stops;
    web3.js returned 0 rent and continued.
- **Signing stays noble over the raw buffer.** kit's key-pair signers hold the
  Ed25519 key as a non-extractable WebCrypto key that lock cannot overwrite, so
  they are not used. `src/adapters/solana.js:75-88` signs the compiled message
  with `ed25519.sign(message, secretKey.subarray(0, 32))` — the call web3.js
  1.99.0 made (`ed25519.sign(message, secretKey.slice(0, 32))`). The wallet no
  longer makes web3.js's `.slice(0, 32)` copy of the seed; `@noble/curves` still
  copies the key internally while signing (`Uint8Array.from` in its
  `ensureBytes`, `node_modules/@noble/curves/esm/utils.js:86`), and those
  temporaries are not wiped. It then, like web3.js `serialize()`, verifies the
  signature against the fee payer's key and refuses a transaction over the
  1232-byte limit. The recipient on-curve check keeps web3.js's exact test,
  `ed25519.ExtendedPoint.fromHex` on the 32 address bytes
  (`src/adapters/solana-token.js:9`).
- **Transport keeps the rpc-transport.js protections.** kit's default HTTP
  transport calls the global `fetch` and accepts no custom one. The adapter
  builds kit's RPC from its own transport (`createSolanaRpcFromTransport`,
  `src/adapters/solana.js:24-32`) that posts through `rpcFetch`, so the response
  size limit, stream bound, JSON shape check, 15 s timeout, no-redirect /
  no-credentials request and the public endpoint's read pacing all still apply;
  bodies are serialized and parsed with kit's bigint-preserving JSON helpers.
  kit adds `commitment: 'confirmed'` (`preflightCommitment` for
  `sendTransaction`) by default, which is what web3.js sent.
- **Parity proof.** Before any source change, `scripts/make-solana-parity-fixture.mjs`
  ran once against the 0.1.22 web3.js code with every RPC response stubbed to a
  fixed value (no network) and wrote `test/fixtures/solana-kit-parity.json` for
  three sends by the public test phrase: a SOL transfer, a USDC transfer to an
  existing associated account, and a USDC transfer that creates it. For each it
  recorded the JSON-RPC method and params of every request in order, the fee
  estimate message, the broadcast wire bytes, the message bytes, the signature,
  the fee text and the broadcast details. `test/solana-kit-parity.test.js`
  replays the same responses into the kit code and requires identical request
  sequences and params, byte-identical wire transactions, messages and
  signatures (Ed25519 is deterministic), the same fee text and the same
  broadcast details; it also checks the fixture on its own (fee message = sent
  message, signature verifies under the wallet key). **Provenance:** the
  fixture's `source` field is a constant the generator always writes, so it
  proves nothing about which code produced the file. Provenance was proven
  separately (orchestrator, 2026-09-25): the generator was re-run on the
  pre-migration tree (`git archive 84f331f3` with `@solana/web3.js` 1.99.0 in
  `node_modules`) and its output compared byte-for-byte (`cmp`) with the
  committed fixture — identical. **How it can lie:** re-running the generator on
  the kit code rewrites the reference from the code under test, and the test
  then compares the code with itself. Both paths run in Node with stubbed
  replies; a real RPC's reply shapes and a funded mainnet transfer are not
  covered.
- **Removed from the bundle** (`dist/THIRD-PARTY-LICENSES.txt`, 0.1.22 → 0.1.23):
  `rpc-websockets` 9.3.9 (LGPL-3.0-only), `@solana/web3.js` 1.99.0,
  `@solana/buffer-layout` 4.0.1, `@solana/codecs-core` / `codecs-numbers` /
  `errors` 5.5.1 (web3.js's older copies), `base-x` 3.0.11, `bn.js` 5.2.5,
  `borsh` 0.7.0, `bs58` 4.0.1, `eventemitter3` 5.0.4, `jayson` 5.0.0,
  `safe-buffer` 5.2.1, `superstruct` 2.0.2, `text-encoding-utf-8` 1.0.2.
  **Added:** `@solana-program/system` 0.14.1 (Apache-2.0) and the kit 8.3.0
  packages `@solana/functional`, `promises`, `rpc`, `rpc-api`, `rpc-spec`,
  `rpc-spec-types`, `rpc-transformers`, `rpc-types`, `subscribable`,
  `transaction-messages`, `transactions` (MIT). No package in the list declares
  an LGPL or GPL license, so the file carries no LGPL/GPL text (the appendix
  keeps Apache-2.0 for the two `@solana-program` packages, which ship no license
  file and no copyright line; the build warns about both). `npm ls` finds no
  `rpc-websockets`, `@solana/web3.js` or `jayson`.
- **Size.** 0.1.22 release build vs the 0.1.23 `VITE_ENABLE_IXIOS=true` build
  (the variant with the same chunk set): app chunk 1,417,995 → 1,256,428 bytes,
  all JavaScript chunks 1,477,466 → 1,315,743 bytes. The default build's app
  chunk is 1,254,356 bytes.

## Status line follows the submission (unreleased)

Operator 2026-10-03: after a send, delegation, undelegation, claim or chain
name registration the status line said "confirmation is pending" and never
changed, even once the transaction was in a block. It now follows the
Activity record that the existing tracker already polls (`src/activity.js`
`watchActivity`, 12 s; no second poller): `src/app.js` `followSubmission`
rewrites the line with `submissionStatus()` each time the tracker stores a
new answer on the record —

- NODUS: "… confirmed at block N (reported by one Nodus node)" once the
  block scan found the transaction (`src/adapters/nodus.js`
  `checkNodusActivity` now also returns the height as `block`; the saved
  activity format does not keep it), or "… expired. Not included before
  block X …" once the tip passes its expiry block (a claim: the claim state
  decides, as before).
- Other networks: "seen on the network, not final yet", then "confirmed" /
  "failed" / "was replaced" from the same checks Activity shows; the
  explorer link stays.

While the record is unresolved the submission text stays; "confirmed" is
written only after a check reported the transaction included. The line stops
following once the answer is final, or as soon as any other message replaces
it (another action, lock); the record itself is still tracked in Activity.
The tracker checks only the selected network's records, so while another
network is selected the line does not change. It is rewritten only when its text changes, so the
Nodus Connect toast (`src/connect-main.js`) re-appears once with the final
answer rather than on every check. Tests: `test/activity.test.js`
(submission status line), `test/nodus-send.test.js` (pending → confirmed at
block N / expired through `watchActivity` and the mock module).

## Live notice at the bottom after a role or staking transaction (unreleased)

Operator 2026-10-30 (BUGS.md W-36): the line after a delegation stayed
"confirmation is pending" although Activity showed it confirmed — "Yazı canlı
güncellensin: ama asagida pop up olarak. pending confirmed denied vs diye."
`src/tx-notice.js` is a small pop-up at the bottom of the screen
(`role="status"`, `aria-live="polite"`, a Dismiss button; `.tx-notice` in
`src/style.css`; above the Nodus Connect toast, `src/connect/ui/messenger.css`).
It shows the state of ONE Activity record in plain words — "Delegation: waiting
for confirmation…", "seen on the network, not final yet", "confirmed", or
"failed / expired / was replaced / was marked abandoned" with the record's own
note, "the outcome is not known yet. Check Activity." — and takes it from the
record the existing tracker already updates; there is no second check.

- Opened for a delegation, undelegation, witness bond, chain-name registration,
  claim and the roles page's transactions (web wallet site and Nodus Connect:
  `src/app.js` where the status line says "submitted", `src/nodus-roles.js`
  through its Activity recorder). Refreshed in the tracker's change callback
  (`trackActivity`). Plain sends keep the status line only.
- Extension popup (`extension/src/ui/wallet-screen.js`): the tracker runs in the
  background, so the popup asks it for the record's state every 4 s while the
  notice is open (`getNodusActivityStatus`, `extension/src/background/nodus.js`
  `getActivityStatus`). No new permission: the notice lives inside the wallet
  page and is shown only while it is open; closing the popup ends it.
- A confirmed notice hides after 10 s; a failure, an expiry or an unknown
  outcome stays until dismissed. A new submission replaces the notice; locking
  the wallet closes it. As with the status line, the web tracker follows only
  the selected network's records.
- `src/nodus-roles.js` no longer writes "confirmation is pending" on its page:
  that line is written once and never changed.

Tests: `test/tx-notice.test.js` (status to text, update by hash, dismiss and
auto-hide, background follower) and `extension/test/staking.test.js`
(`getActivityStatus`). Where it sits and how it looks is checked in a browser.

## "Become a validator" removed from the page (unreleased)

Operator 2026-10-03: the "Become a validator" block of the Earn panel
(0.1.29) is gone from the wallet and Nodus Connect pages (`index.html`,
`connect-site/index.html`, its handlers in `src/app.js`). Delegate and
undelegate stay. The STAKE builder behind it is kept unchanged
(`src/adapters/nodus.js` `prepareStake` kind `'stake'`, the module's
`stakeBuild` op `'stake'`, `crypto/nodus-send-wasm.c` STAKING, and its test
in `test/nodus-send.test.js`); nothing on the page calls it now.

## Shared vaults — general multisig (unreleased)

Decision `docs/plans/decisions/2026-09-29-general-multisig.md` (M-of-N
address, at most 7 keys per address, auth_kind 3, a payment valid until
tip + 90 blocks; the Foundation 2-of-3) with design
`docs/plans/2026-09-29-general-multisig-design.md` §7 rev 2, decision
`2026-09-25-web-wallet-nodus-send-transport.md` (the wallet builds with the
same C code as nodus-cli), and the operator's product note of 2026-10-03
(create a vault in Connect by member names, the address computed by
Connect, members told by message and adding it with one tap, the
Foundation vault ready-made, anyone may open their own; a vault is listed
only for its members — watching any other vault is the user's own choice).

- **Where.** A "Shared vaults · NODUS" panel in the NODUS account area of
  both pages (`index.html`, `connect-site/index.html`; shown while NODUS is
  the selected network and the module is ready; nav link "Shared vaults").
  Code: `src/vaults/ui.js` (panel + Messages cards, registered as a wallet
  extension by `src/main.js` and `src/connect-main.js`), `src/vaults/core.js`
  (message kinds, kept record, states — no DOM, no module),
  `src/vaults/foundation.js` (the preset).
- **Create.** Members by chain name, by ID (128 hex) or — in Connect — from
  the contacts; this wallet is always a member; 2..7 members; approvals
  needed 1..N. "Check members" reads each member's SIGNED profile in the
  module (`nsw_msig_member_add` → `connect/nc_profile.c` `nc_profile_read`:
  signature and SHA3-512(key) == ID checked) and computes the vault code
  and address (`nodus_v2_msig_desc_from_keys`); the page shows the members
  and the address before "Create vault". A member's key never passes
  through JS.
- **Members told by message (Connect).** "Share with members" sends each
  member who is a contact an encrypted 1:1 Messages item (JSON, `"type":
  "nodus_vault"`, kind `share`: the vault code, a name, the block its
  history starts at). The receiver's chat shows a card; "Add vault" makes
  the module derive the address and the member IDs FROM THE CODE (nothing
  in the message names them), shows them with M of N, and a second tap
  adds it — only if this wallet is a member. The DNA Connect app (frozen)
  shows such items as raw text.
- **The Foundation vault** (`src/vaults/foundation.js`): the 7794-byte
  descriptor of `docs/plans/genesis-testnet/foundation_2of3.desc` (a local
  file) as hex, beside the decision's address `9885…30c6`; the module
  re-derives the address and the preset is listed only when it matches AND
  this wallet's key is one of the three. Members are shown by the chain
  name / short ID resolved for each key, never by a name written in this
  file (operator note 2026-10-03: one key is not the person its directory
  name suggests).
- **Balance and history (0.1.82).** Open / Refresh asks the node three
  things, one module call each (one slot of the NODUS queue, so the
  connection check gets its turn between them), the balance drawn as soon
  as it arrives: the balance (`dnac_balance` of the vault address, public),
  the coins and the newest history page. Coins and history are the node's
  MEMBER query (design `docs/plans/2026-09-29-general-multisig-design.md`
  §8 + §8.6 rev 2, Kurultay #15, operator approval 2026-10-08):
  `dnac_msig_utxo` / `dnac_msig_addr_history` carry the vault's descriptor;
  the node checks that it hashes to the address and that the session's own
  key is one of its keys, then answers exactly what `dnac_utxo` /
  `dnac_addr_history` answer for an address's owner. Coins
  (`nsw_msig_coins`): the native ones, largest first, at most 64; the node
  sends at most 100 and says when more exist — then the page says
  "payments can use only part of them". Genesis outputs are in the coin
  set, so the Foundation vault's 5 genesis coins come in the same answer
  (the preset carries no coin data any more). The coins REPLACE the
  record's (a coin the node no longer lists was spent) and are handed back
  to the module before every build / review / approve / send (F1).
  History (`nsw_msig_history`): one page of the vault address, in the
  words of the wallet's own NODUS history (`src/nodus/history.js`
  `parseAddrHistory`, `nodusHistoryRow`); it is ONE node's local index —
  "History from block N" when the node keeps nothing older, "This Nodus
  node does not keep address history" when its index is off. A vault
  payment is written on the vault's address (the payer), so it shows here,
  not in a member's own history. **Older node:** a node without the member
  query answers "unknown DNAC method"; the page says "This Nodus node is
  not updated yet for shared vaults. Try again later." and reads nothing
  else — there is NO fallback to reading blocks (the block reading of
  0.1.80 / 0.1.81 is deleted: it took hours from block 1 and node pruning
  breaks it). **Watching:** a vault this wallet is not a member of shows
  its balance only — the node answers coins and history to members alone.
  The `dnac_utxo` owner gate (C11) is unchanged.
- **Propose (Connect).** Pay to (address or chain name) + amount → the
  module builds nodus-cli's UNSIGNED vault spend (`nodus_v2_msig_build`:
  the vault's coins largest first, the fewest that cover amount + fee; change to
  the vault; K = M; expiry tip + 90 via `nsw_expiry_for`; the generation the
  node runs) and reads it back. "Approve and send to members" signs and
  sends two items to every member contact: kind `request` (nodus-cli's
  export minus the unsigned auth blob — K zero slots + the descriptor,
  which the receiver rebuilds from its OWN copy of the vault code, so a
  7-key request fits one stored Messages record; the export bytes are
  nodus-cli's again on arrival) and kind `approval` (nodus-cli's signature
  text).
- **Approve.** A member opens the request: the module's read-back of the
  bytes at the node's current tip (`nodus_v2_msig_review`: shape,
  membership, the digest re-derived and EQUAL, call lengths, expiry not 0
  and not past the export's tip + 90; then **every coin it spends must be
  one of this vault's own coins** — the record's coins (the node's last
  answer), handed to the module before every review, approve and send; otherwise it
  is REFUSED, "this request spends coins this vault does not hold" (F1:
  the descriptor a request carries is rebuilt from the receiver's own
  vault code, so the coins are what binds it to the vault) —, every output
  native NODUS, expiry not past the node's tip + 90, expired = tip + 1 >
  last valid block) — recipient, amount, change back to the vault, network
  fee, last valid block. The message carries no description of the
  payment to show. "Approve" signs only if the request is still the digest
  that was shown, re-checking the coins on the bytes it signs. Reviews are
  kept per (vault, digest); so is a refusal, shown on that request's own
  card in the module's words — "Not valid" (Finished) only for the module's
  verdicts about the request bytes (`REQUEST_VERDICTS`), "Not checked"
  (still open, retried at the next Open) for anything else —, and Open
  reviews up to 16 unreviewed requests once the coins are read (0.1.85). nodus-cli `msig sign` also prints the last
  valid block and refuses an expiry of 0 or past the export's tip + 90.
- **Approvals count only when verified (F2).** Each approval is checked in
  the module against the reviewed request (digest, member,
  ML-DSA-87 signature) and only if the Messages item came from its own
  signer (sender ID == SHA3-512 of its key); only verified approvals are
  kept, one per key (a forged one cannot shadow a valid one), and the page
  shows and acts on that verified count. Items (requests, approvals,
  shares) from someone who is not a member of the named vault are ignored.
  At most 8 approval texts per member (newest first) are checked per
  review. Names beside IDs appear only when the chain's reverse lookup
  confirms them (F5); vault names refuse direction / invisible characters
  and mixed alphabets, and "Foundation vault" is reserved for the preset
  (F4).
- **Send.** With M verified approvals: "Send payment" — the first K
  verified combined
  (`nodus_v2_msig_combine`, ascending keys, pass-2 self-check) and sent with
  `dnac_spend`. The chain's own auth hook is witness code the browser
  cannot link (nodus-cli runs it locally); the node judges the
  authorization on arrival. **Expired:** after the last valid block the
  request shows "Expired — propose again"; nothing can sign or send it.
  **Paid / spent (0.1.82):** history rows carry the envelope's full-wire id,
  not the intent id, and a member who did not send a payment cannot know
  its wire id (the approvals' signatures are in it). So "Paid" is shown
  when the history page holds the wire id THIS wallet sent the request
  under; and "Its coins are spent — it was paid, or another payment used
  them" when a coin the request spends is no longer among the vault's coins
  in the node's complete answer (the request can never be sent then). Until
  0.1.81 "Paid" came from the block reading's intent ids.
- **Kept.** In Connect with a saved wallet, one encrypted record per vault
  in the Messages history (`src/connect/store.js` `state.vaults` →
  record id `v` + 20 digits); otherwise for the session only. The wallet
  page has no Messages: vaults there live for the session and proposing /
  approving says to use Nodus Connect. **Record shape (0.1.82):** unchanged,
  so every record kept by 0.1.80 / 0.1.81 loads: `cursor` is still written
  (= `created`) and never read; `events` (the block reading's history) is
  still accepted up to 32 and dropped on load; the Foundation's `genesis`
  flag is accepted and dropped; `coins` is the node's last answer, replaced
  at every Open.
- **Same C code as nodus-cli.** `nodus/src/client/nodus_v2_msig.{c,h}` is
  the body of `msig address`, `v2-envelope spend --msig`, `msig sign` and
  `msig combine`, moved out (nodus-cli calls it); `send.wasm` links it with
  `shared/dnac/msig_wire.c` (`crypto/nodus-send-wasm.c` "VAULTS", the
  `nsw_msig_*` exports; TEST-only `nsw_test_msig_*`). Module contract: the
  optional `vault*` group (`src/nodus/client.js` `vaultable`).

Tests (written, not run by the change author): nodus ctest
`test_v2_msig` (the library vs the pre-move nodus-cli code byte for byte,
refusals, the read-back refusing changed fields, the combine through the
chain's auth hook) and `test/vaults.test.js` (message kinds and refusals,
the Foundation bytes against the documented address, kept record and its
0.1.81 compatibility, the coin answer, states, expiry, exports; with
`NODUS_SEND_PARITY_OUT`: address / member parity with the C, the read-back
refusals and the member-query exports' refusals before the network — else
SKIP); the node side of the member query: nodus ctest `test_msig_query`.
**How they can lie:** the inputs are synthetic; no test talks to a node,
so the page's handling of a real member-query answer (coins, page, "not
updated yet") is untested here, and nothing drives the browser UI
(`src/vaults/ui.js` wiring is untested); nothing proves a node accepts a
combined vault payment except `test_v2_msig`'s auth-hook check.

## Register a chain name (unreleased)

Decision `docs/plans/decisions/2026-10-02-onchain-names.md` (items 2–6, 10,
11, 16: first come wins, one name per ID, permanent; 3–36 of a–z0–9, an
all-hex name of 8+ characters refused; the price by length is the chain's,
votable) and design `docs/plans/2026-10-02-onchain-names-design.md` rev 4 §2.
The wallet and Nodus Connect (the same `src/app.js` and markup in
`connect-site/index.html`) can now register this wallet's chain name.

- **Where.** No panel of its own: a "Register a name" button beside Send /
  Receive / Earn, and a "Chain name" block in the NODUS receive part of the
  Send / Receive panel (shown while NODUS is the selected network). It
  shows this wallet's chain name if it has one (`dnac_name_of`); otherwise
  the prices by length and a name field.
- **Steps.** Type a name → "Check name": taken / this wallet already has a
  name / available with the price for its length (`nameQuote`,
  `src/adapters/nodus.js`; uppercase is lower-cased ASCII-only) → "Review
  registration": the module builds and signs, the usual review dialog shows
  the name, the owner (this wallet's Nodus ID), the price, the network fee,
  the total, the change, the rules (first come; a refused registration never
  pays the price — design §2; one name per ID; no expiry), a "Price change"
  row when a scheduled price change takes effect before the registration's
  last valid block, and the expiry → "Confirm & register" → the
  registration is tracked in Activity ("Chain name registration") like a
  send, its coins held until it is included or expires. When it is
  included the block re-reads and shows the new name.
- **Prices come from the node, never from this code.** The module reads
  `dnac_fee_info`'s name prices on the build call itself
  (`nodus_client_dnac_name_prices`; no answer → nothing is built) and the
  wallet never hands it a price; the price on the review is the one decoded
  from the signed envelope, and if it differs from the price shown at
  "Check name" nothing is shown ("the price of this name changed").
- **Same C code as nodus-cli.** The envelope is built by the shared builder
  `nodus/src/client/nodus_v2_name.c` (nodus-cli `name register` now calls it
  too), compiled into `send.wasm` (`crypto/nodus-send-wasm.c` "CHAIN NAME
  REGISTRATION": `nsw_name_prices`, `nsw_name_build`,
  `nsw_name_offline_build`, the `nsw_np_*` and `nsw_built_name` /
  `nsw_built_price` getters). Before building, the module repeats the CLI's
  checks on the same session: rule-set generation 2 or later (generation 1
  → "Chain names open at block H"), the name is free, this ID holds no
  name. The chain judges all of them again. Module contract: the optional
  pair `namePrices()` / `nameBuild()` (`src/nodus/client.js` `registrable`;
  a module without them still resolves names).
- **Not in the native vector.** The name section is compiled into the two
  emcc modules only (`scripts/build-nodus-send-native-vector.sh` does not
  link `nodus_v2_name.c`); its parity is TEST wasm vs the shipped wasm plus
  the call layout pinned against the nodus ctest `test_v2_name_build`
  fixture.

Tests (written, not run by the change author): `test/name-register.test.js`
(client gating, price list and tier, the quote, every refusal before a
build, every read-back field, a price change between quote and build, the
scheduled-change row, record-before-submit), the mock module's
`namePrices` / `nameBuild` (`test/nodus-mock-module.js`), and in
`test/nodus-send-wasm.test.js` the export list plus "name parity" (needs
`NODUS_SEND_PARITY_OUT`, else SKIP). **How they can lie:** the mock models
the module's rules with canned data; the parity tests use synthetic coins
and a made-up chain id and never talk to a node; nothing drives the browser
UI (`src/app.js` wiring is untested).

## Ixios moves to `src/pq/ixios`; the build switch is removed

The Ixios modules moved from `src/ixios/` to `src/pq/ixios/`
(`src/app.js:34` imports `./pq/ixios/network.js`; `vite.extension.config.js:33-34`
names `src/pq/ixios/verify.js` and `derive.js`). The `VITE_ENABLE_IXIOS`
environment switch is removed: `package.json` scripts `build` and
`build:connect` are plain `vite build` (with `--config vite.connect.config.js`
for Connect), and `src/app.js:768-771` registers the Ixios network
unconditionally. Web Ixios send stays off (rows above and the table at the top
of this file). The dated sections below describe the flag as it was.

## Release build always includes Ixios (0.1.44)

The 0.1.43 release was built without `VITE_ENABLE_IXIOS=true`, so neither the
wallet nor Connect shipped any Ixios code (the flag is read only at
`src/app.js` — `import.meta.env.VITE_ENABLE_IXIOS === 'true'` — and nothing in
the tree set it; it depended on the builder's shell). Decision
`2026-09-23-ixios-send-mainnet-first.md` keeps Ixios visible in the live build.
0.1.44 pins the flag in `package.json`: `npm run build` and
`npm run build:connect` now always build with `VITE_ENABLE_IXIOS=true`.
No code change. The Ixios row still shows "Balance unavailable" until the
Ixios RPC stops sending `Access-Control-Allow-Origin` twice (their server).

## HF-4 client: rule-set generation, expiry cap, chain names (0.1.43)

Design `docs/plans/2026-10-02-onchain-names-design.md` rev 4 §1.6, §2
"Queries"/"Clients", §4 (R2, R3, R6, R12); decisions
`2026-10-02-onchain-names.md` (item 9: one node's answer is trusted —
accepted risk) and `2026-10-02-device-cache-only-when-saved.md`. Must ship
before the RULESET_GEN2 vote (design §1.5).

- **Which rules the node runs.** Before any NODUS envelope is built (send,
  stake, delegate, undelegate) the module asks the node `dnac_ruleset_info`
  and builds for the pinned generation (`nodus/include/nodus/nodus_ruleset_pins.h`,
  every generation) whose SYSTEM and CORE (version, hash) EQUAL the answer —
  never chosen by height; nodus-cli `cli_select_runtimes` is the reference
  (`crypto/nodus-send-wasm.c` `nsw_select_generation` / `nsw_gen_match`).
  An older node ("unknown DNAC method") or an unreadable answer: nothing is
  built. No matching generation: "This page is out of date … Reload the
  page." Each build asks again on its own call; `rulesetInfo()` (new,
  required in the module contract, `src/nodus/client.js`) only feeds the
  expiry the wallet requests. `unlock` checks every pinned generation's
  policy digest.
- **Expiry cap.** `tip + 90`, and for a generation-1 envelope while a switch
  height H is committed never past H−1, judged against the larger of the
  listing tip and the ruleset answer's tip; with H−1 not above it nothing is
  built ("try again after block H"). Same rule in JS (`src/adapters/nodus.js`
  `expiryHeightFor`) and C (`nsw_expiry_for`, which refuses any other value);
  nodus-cli `cli_env_expiry` is the reference. A capped expiry adds a
  "Rule change" row to the review, and a "Timing" row when at most 15 blocks
  remain (60 s review / 4 s minimum block gap, `nodus_witness_cmt_node.c`
  `timeout_commit`): it may expire before the user confirms; then nothing is
  spent and its coins are free after that block. The genesis claim is not an
  envelope and is unchanged.
- **Send to a chain name.** The recipient field takes an address or a chain
  name (`src/nodus/names.js`: 3–36 of a–z0–9, an all-hex name of 8+ refused —
  the JS mirror of `dnac_name_bytes_ok`; A–Z is lower-cased with an
  ASCII-only table; shared vectors `test/chain-name-vectors.js`, also run
  against the module's `nsw_name_ok`). An address of the selected network
  always wins, and address-SHAPED text is never a name: TRON text of 34
  characters starting with T/t or `41` + 40 hex, and EVM text starting with
  `0x`/`0X`, is refused as "Invalid … address" when it is not a valid
  address — never looked up (`looksLikeAddress` in `src/adapters/tron.js` /
  `evm.js`, used by `src/wallet.js`; a case-mangled TRON address lower-cases
  to a legal name). NODUS: `dnac_name_lookup` → the owner's fingerprint → the
  normal send. Ethereum / BNB Smart Chain / Solana / TRON: the owner's
  `eth` / `bsc` / `sol` / `trx` address from the owner's profile, read and
  signature-checked by the module with the Messages profile reader
  (`nsw_profile_address` → `connect/nc_profile.c` `nc_profile_read`); no
  field is used for another network. The review shows the name, the source
  ("looked up on one Nodus node", the block of that state), the owner's
  Nodus ID (other coins), the address, and a look-alike note in place of the
  address-check note. An unregistered name, an unreadable or unsigned
  profile, or a missing field is an error — never a fallback.
- **History.** The wallet reads no NODUS account history (table above:
  "NODUS — not yet"); its only `dnac_v3_block` reader is the module's
  confirmation scan, whose decoder (`nodus_client.c`) accepts the new
  `"nm"`/`"pr"` keys. A name registration therefore has no wallet row to
  render yet; Nodus Scan shows it.
- **Nodus Connect.** Contacts, requests, the conversation head, the home
  identity and "Your ID & profile" show the CHAIN name (`dnac_name_of`, at
  most one read per ID per session; a found name of this wallet or an own
  contact kept in the saved wallet's encrypted state `chainNames` — since
  2026-10-03 without expiry, a name being permanent; nothing kept for an
  unsaved wallet) as the title, with a check mark, a "chain
  name" label and the short ID beside it. The profile (network directory)
  name is shown only as "profile name …"; it is no longer the title. An
  older node or a failed read: no chain name, nothing kept.

Tests (written, not run by the change author): `test/hf4-client.test.js`,
`test/chain-name-vectors.js`, the mock module's new operations
(`test/nodus-mock-module.js`), the export list in
`test/nodus-send-wasm.test.js`. **How they can lie:** the mock echoes canned
answers; the C generation choice and name rule are checked only with the
parity build (`NODUS_SEND_PARITY_OUT`, else SKIP); nothing here talks to a
node or drives the browser UI.

## NODUS send skeleton — wallet side only, inert until the module exists (unreleased)

Design: `docs/plans/2026-09-25-web-wallet-nodus-send-design.md` (package (d),
§1.4, §1.5); decisions `2026-09-25-web-wallet-nodus-send-transport.md`,
`2026-09-23-web-wallet-mldsa-hedged-signing.md` (its İSTİSNA 1/2),
`2026-09-23-web-wallet-single-tab.md`; binding note
`docs/plans/2026-09-26-note-to-web-wallet-session-expiry.md`. This is
everything on the wallet side that can be built and tested before the browser
module (package (c3): nodus tier-2 client + SPEND builder compiled C→WASM)
exists. **Nothing about NODUS changes on the live site with this code**: the
module's registration point `src/nodus/send-module.js` exports `null`, and with
`null` no client is created, NODUS stays receive-only with "Balance not shown
yet", and the "Sending NODUS is not available in this release." note stays
(everything in "NODUS in the asset list (0.1.21)" above still holds).

What is in place:

- **CSP** (`index.html`): `connect-src 'self' https: wss:` — `https:` does not
  cover `wss:`, so without this the page could never open the module's
  WebSocket. The generic `wss:` scheme (any host) is the design's open
  question §5 item 15 (narrow it to the build's validator IPs or not); today it
  permits a connection nothing in the page makes.
- **Module loader** (`src/nodus/client.js`). The JS contract (c3)'s glue must
  implement is written at the top of that file: asynchronous `unlock`,
  `balance`, `list`, `buildAndSign`, `submit`, `scanConfirm`, `tick`;
  synchronous `cancel`, `lock`, `release`; `memory`. Amounts and heights cross
  the boundary as decimal integer strings of raw units (1 NODUS = 10^8) and are
  `BigInt` in JS. Rules it enforces:
  - **One operation queue.** Asyncify has a single global `currData`, so a
    second export entered while the first is suspended would corrupt it. Every
    call waits until the previous module call has actually returned (a running
    call is never interrupted); a caller that aborts before its call started
    leaves the queue; keepalives never pile up (at most one queued or running,
    whether the 60 s timer or the resume check queued it).
    - **Two classes.** Every queued call has a class, fixed when it is queued
      and never taken from an options object. *User*: a call made through a
      flow view (below), the keepalive tick and `siteSignMessage`. *Other*:
      everything else (Messages, the connection steps, the pollers). The next
      call is the oldest waiting user call; only when none waits and no user
      flow is open, the oldest waiting other call. Within a class the order is
      the order of queuing.
    - **`userFlow(work)`** opens a lease, calls `work(view)` and closes the
      lease when `work` settles, before its own promise settles. While a lease
      is open no other-class call starts, so the steps of one user action (a
      send preparation, a swap hold, a held payment) run with no background
      call between them. The view carries the client's operations (each one user
      class), `userFlow`, `lock` and the getters, not `unlock`, `identify`,
      `connectNetwork` or `checkLiveness`; a call through a view whose flow
      has ended (a prepared review's later submission) is still user class.
      Every queue call inside a flow must go through its view: an other-class
      call made inside the lease never starts while it is open. `lock()` clears
      every lease. The wallet's send preparation (`prepareTransfer`) and, in the
      extension, the swap hold, the hold check, the held payment's send, the
      popup's send preparation and the tip read of a popup confirmation run
      as flows.
    - **Debug lines.** Each entry that starts writes
      `nodus-queue start op=… class=… waited=… flows=…` (milliseconds since it
      was queued; open leases) and, when its module call has settled,
      `nodus-queue end op=… class=… ms=… outcome=…` (`ok`, or `error` with code
      and name); never an argument.
  - **Lock order:** stop the queue (queued and in-flight callers get "Wallet is
    locked.") → `cancel()` (C cancel flag) → `lock()` (WebSocket closed) → the
    whole linear memory zeroed (`derive.js` pattern) → `release()` (must make any
    pending Asyncify wake-up a no-op). Each step runs even if an earlier one
    throws. Locking while the module is still loading wipes and drops it.
  - **Identity check:** `unlock` gets the signing seed (`nodusSigningSeed` in
    `src/nodus/derive.js`, now shared with the address derivation, unchanged
    bytes); the JS copy is zeroed afterwards. The fingerprint the module reports
    must equal the address this wallet derived, and the chain id must be 32
    bytes of hex, or the module is wiped and never becomes ready.
  - **Keepalive:** a `tick()` through the queue every 60 s (the server closes
    an idle tier-2 session at 180 s); a failed tick takes the client out of
    `ready`.
- **NODUS adapter** (`src/adapters/nodus.js`, `adapters.nodus` in
  `src/wallet.js`):
  - Recipient: a 128-hex fingerprint (upper case accepted, shown lower case),
    or — HF-4 — a chain name resolved to its owner (section above).
    There is no checksum, so the review shows all 128 characters with a
    compare-every-character note. Amount: 8 decimals, `BigInt`, at most
    2^64 − 1 raw units.
  - Balance: the **spendable** native balance from `balance()` (the contract
    also carries `total`; `spendable > total` is rejected). Any failure is
    "Balance unavailable", never 0. Unpriced, outside the USD total.
  - Building: `balance()` then `list()`. Tip 0 or missing → **no send** ("The
    current Nodus block height is unknown"); otherwise `expiry_height = tip + 90`
    (`nodus-cli.c` `CLI_ENV_EXPIRY_AHEAD` = 100 − 10), capped at H−1 before a
    committed rule-set switch (HF-4, section above). An empty coin list with a
    positive spendable balance is reported as "coin list could not be read",
    never "insufficient". Coins held by pending sends are removed from the
    candidate list given to the builder.
  - **Review = the signed envelope (G1).** Recipient, amount, fee, change,
    expiry block and chain id on the review screen come from the module's
    decoding of the envelope it signed; if recipient, amount, expiry or chain id
    differ from the request, or an input is not a candidate coin, nothing is
    shown or sent. The review also says the fee may be charged even if the
    transfer fails.
  - **Pending send:** the activity record (encrypted activity, like the other
    networks) stores the intent_id (as the record's transaction ID), the
    expiry block, the first block to scan, and the input nullifiers; it is
    written before the envelope leaves the browser. Status comes from
    `scanConfirm` (blocks first-to-expiry for the intent_id): included →
    `confirmed`; chain past the expiry block and not found → `expired`;
    otherwise `pending`. The answer comes from one node (design §5 item 16).
    NODUS rows have no explorer link and no "Mark as abandoned" button.
  - **Resend rule** (note item 3): a send's coins stay locked in every status
    except `expired` (which only a scan sets); a resend before that must use the
    same coins (`resendInputs`), so at most one of the two can ever be applied.
- **Portfolio**: `createPortfolio` gained `setNetwork(chain, network)` so NODUS
  can switch between the receive-only and sendable definitions
  (`nodusNetworkFor` in `src/nodus/network.js`) without a reload.

Tests: `test/nodus-send.test.js` against the TEST-ONLY mock module
`test/nodus-mock-module.js` — no-module gating, unlock identity check and seed
wipe, 60 s tick, queue serialization (the mock flags any overlapping call),
exact lock order with the memory zero at `release()`, expiry and tip-0 refusal,
input rules, review-from-envelope with seven tamper cases, the pending record
written before submit and surviving the encrypted activity round trip, the
resend/lock rule, the scan mapping and the balance rules. **How these can lie:**
the mock returns canned data and echoes the request as its "decoded" envelope;
they prove the wallet-side discipline only — not the (c3) module, its envelope
decoding, the chain, or the browser wiring in `src/app.js` (no browser test
covers a ready module, because none exists).

Still missing before anyone can send NODUS from the web wallet:

- The network settings of the module (next section): chain id, validator key
  pins, WebSocket endpoints.
- Package (f) — WebSocket entry (Caddy + IP certificate) on the nodes; server
  discovery from the roster and the pinned validator key list.
- `test/browser-nodus.js` for the sendable mode, and a localhost end-to-end
  send (design §0a.3 step 6).
- Pending sends of a **temporary** (unsaved) wallet live only in the tab: after
  lock, their coins are no longer known to be held, so a different-coin send
  before the first one's expiry block can pay twice. Saved wallets keep them in
  the encrypted activity.
- A resend button (the rule and `resendInputs` exist; no UI calls them), the
  portfolio scope text for a readable NODUS balance, and the version bump.

## NODUS send module — C→WASM, built, not enabled (unreleased)

Design: `docs/plans/2026-09-25-web-wallet-nodus-send-design.md` package (c3)
(§0a.3, §1.3–§1.5, §2 test plan item 2). Decisions:
`2026-09-25-web-wallet-nodus-send-transport.md` (same C builder as nodus-cli,
session open until lock, one thread, generated ruleset pins "Yol 2", pinned
client ML-KEM-1024 only), `2026-09-23-web-wallet-mldsa-hedged-signing.md`
İSTİSNA 1/2, `2026-09-25-mempool-policy.md`, `2026-09-25-gas-price.md`.

Files: `crypto/nodus-send-wasm.c` (entry points), `scripts/build-nodus-send-wasm.sh`
→ `src/nodus/send.wasm` + `src/nodus/send.js` (Emscripten glue, generated),
`src/nodus/send-module.js` (the `src/nodus/client.js` contract on top of the
glue), `crypto/nodus-send-native-vector.c` + `scripts/build-nodus-send-native-vector.sh`
(parity vector), `test/nodus-send-wasm.test.js`.

**Settings (at this section's date: not enabled, `NODUS_SEND_NETWORK` was `null`; it is
now an object, `src/nodus/send-module.js:90`, so `nodusSendModuleFactory` is set):** it
takes the testnet chain id (64 hex), the accepted validators' key fingerprints
(128 hex each, SHA3-512 of the ML-DSA-87 public key) and their WebSocket
endpoints (IPv4 + port; `wss`, or `ws` only for `127.0.0.1`).

What the module does (every chain rule is the shared C code, not this wallet):

- **unlock** — ML-DSA-87 identity from the 32-byte signing seed
  (`nodus_identity_from_seed`; the module's copy of the seed is wiped), the
  generated ruleset pins rebuilt and checked against their digest, a tier-2
  session to the first endpoint that passes the server-key pin (fail-closed,
  ML-KEM-1024 only — `nodus_client_config_t.pinned_server_fps`), and the
  node's chain id (`dnac_supply` `chain_id32`) compared with the configured
  one. Another chain = no session.
- **balance** — `dnac_balance` for the wallet's own fingerprint, native token
  row only; a read error is an error, never 0.
- **list** — `dnac_utxo`: native, non-zero, `unlock_block <= tip` coins (the
  nodus-cli filter); the tip is passed through (the wallet refuses 0); a row of
  another owner or a repeated coin rejects the whole answer.
- **buildAndSign** — only coins of the last listing; the rule-set generation
  is chosen from the node's `dnac_ruleset_info` answer on this call, and
  `expiryHeight` must be exactly the expiry rule's value (listing tip + 90,
  capped at H−1 for generation 1 — see "HF-4 client" above); the chain id is
  re-read on the session;
  `gas_price` from `dnac_fee_info` (a failed read refuses); then nodus-cli's
  request for one native spend (fee floor `max(DNAC_MIN_FEE_RAW,
  NODUS_W_BASE_TX_FEE)`, largest-first, no shard) through
  `nodus_v2_spend_plan` / `nodus_v2_spend_build`. The review fields come from
  the builder's read-back of the envelope bytes and are checked again here:
  output 0 = recipient/amount/native, every other output = the sender (their
  sum = change), inputs from the candidates, inputs = amount + fee + change.
  The chain id is not a field of the envelope; it is the one the preflight bound
  into the envelope's ids (self-consistent, design §1.4).
- **evmBuildOffline** (0.1.65) — one EVM envelope with no session: the
  identity from the `seed` handed in (the module's copy wiped), every
  network fact given (generation, chain id, tip, gas price), the EVM leg's
  ruleset identity = the module's accepted smart-contract setting (checked
  in C against the compiled one); `nsw_evm_offline_build` → `nsw_evm_core`
  (see "Smart contracts" below). Not passed through `client.js`.
- **submit** — only the envelope built last, byte for byte; `dnac_spend` with
  `wire_id` signed as nodus-cli does (`t6_submit_on`). The answer is mempool
  CheckTx only.
- **scanConfirm** — `dnac_v3_block` pages from `fromHeight` to min(tip,
  `toHeight`) (span ≤ 100) for an applied envelope with the intent_id; any
  unread height is an error, not "not found". Heights already read fully are
  remembered per intent for the session (committed blocks are final).
- **tick** — `nodus_client_tick` (60 s keepalive and the pinned reconnect);
  operations refuse while reconnecting and re-check the chain id after a
  reconnect to another server.
- **cancel / lock** — synchronous: a terminal flag; the socket is closed
  (`nodus_client_force_disconnect` if an operation is suspended, else
  `nodus_client_close`); identity, seed, built envelope and listing wiped.
  **release** aborts the instance (Emscripten `ABORT`) so no suspended wait
  resumes.

Randomness: one function, `qgp_platform_random` in `crypto/nodus-send-wasm.c`,
serves every draw (`nodus_random`, `qgp_randombytes` → hedged ML-DSA `rnd`,
ML-KEM coins, output seeds). In the shipped build it is `getentropy()`, which
Emscripten 6.0.10 routes to `crypto.getRandomValues` (musl
`src/misc/getentropy.c` → `__wasi_random_get` → `libwasi.js` `random_get`).
`-DNODUS_SEND_TEST_FIXED_RANDOM` replaces it with caller-loaded bytes; it
exists only in the native vector and the `parity` wasm builds, and cannot be
compiled together with `-DNODUS_SEND_RELEASE` (`#error`).

Build (Emscripten **6.0.10** exactly — the version the linked OpenSSL
3.0.15 `libcrypto.a` is built with; the script refuses any other):

```bash
scripts/build-openssl-wasm.sh              # once: ~/wasm-deps/openssl-3.0.15-wasm
scripts/build-nodus-send-wasm.sh           # -> src/nodus/send.wasm + send.js
scripts/build-nodus-send-native-vector.sh  # -> /tmp/nodus-send-native-vector
NODUS_SEND_PARITY_OUT=/tmp/nodus-send-parity scripts/build-nodus-send-wasm.sh parity
NODUS_SEND_PARITY_OUT=/tmp/nodus-send-parity NODUS_SEND_VECTOR_BIN=/tmp/nodus-send-native-vector \
  node --test test/nodus-send-wasm.test.js
```

`ASYNCIFY_STACK_SIZE` is 16384: a static bound (not a run-time measurement)
from the disassembly of the same link with names kept — the heaviest chain
from an export to `emscripten_sleep` is 380 bytes counting every local; the
derivation is in the build script.

Tests (`test/nodus-send-wasm.test.js`): always — the shipped `send.wasm` has
every entry point and no test-only one, draws randomness through WASI
`random_get`, the factory stays `null` without network settings, and the
settings validator's accept/refuse matrix. With the parity builds — the TEST
wasm and the native vector produce the same envelope byte for byte, and the
shipped-flags wasm (hedged signature) the same intent_id with a different
wire_id. **How these can lie:** the parity inputs are synthetic (made-up coins
and chain id), so they prove the builds agree with each other, not that a node
accepts the envelope; the hedged-signature test loads the shipped `send.wasm`
bytes (checked equal to the parity build's `send-node.wasm`) through node glue,
not the shipped web glue; without the two environment variables the parity
tests are skipped, and a skip is not a pass. Nothing here opens a session: unlock / balance / list / submit / scan /
tick are exercised only by a localhost harness run (design §0a.3 step 6).

Known gaps: the third-party notice (`dist/THIRD-PARTY-LICENSES.txt`) lists npm
packages only; `send.wasm` carries OpenSSL 3.0.15 (Apache-2.0) and the
Emscripten runtime/libc, which need their own entry before the module is
released. The Asyncify single-thread spike (design §1.3) ran on Emscripten
4.0.16; this module is built with 6.0.10 and has not been run in a browser.

## Nodus Connect thin core — NC-2 (unreleased, no UI, not wired)

Messaging core for the web (design `docs/plans/2026-09-24-web-connect-design.md`
rev 5, package NC-2; decision `2026-09-30-nodus-connect-thin-core.md`). Nothing
here is loaded by the wallet; the Messages UI and the shared module are NC-4.

- `connect/` — C library (`nc_core.h` documents every rule): the three-outcome
  read (found / empty / unreadable; "unreadable" never leads to a write), own
  profile read + update (EXCLUSIVE, "address taken" on `KEY_OWNED`; a record is
  created only for words generated in this session), contact requests (send,
  the app's ACCEPT round trip, cancel, fetch), per-contact salt read + the
  native reconcile choice + the gated publish (NC-1b: packet v1, the app's own
  builder), the own contact list (NC-1b, R4: read, and merge-only add — never
  fewer entries; the first list only for words generated in this session),
  the 1:1 daily outbox (send whole-day blob, fetch one day with the
  authorship gate) and delivery ACKs, and the embedded server list
  (`nodus-connect-servers` v1, entries carry a `kind`). Wire bytes come from
  `messenger/codec/`, `messenger/dna_api.c` and
  `messenger/dht/client/dna_profile.c`, compiled verbatim — no byte layout is
  reproduced in the core (NC-1b moved the last four inline sequences — ACK
  value, contact-request signing preimage, salt packet build, contact-list
  `CLST` blob — into `messenger/codec/`, and the app calls the same
  functions).
- `connect/nc_wasm.c` — the JSON exports. Since NC-4b (below) they are
  linked into `send.wasm`; the standalone test build of NC-2 is retired.
- `src/connect/core.js` — JS glue: `(generation, requestId)` on every
  result; since NC-4b it runs in the wallet's queue (below). API listed at
  the top of the file.
- `connect/tests/` — native tests (CMake, same compile set): classifier
  matrix, wire bytes vs the codecs' own verify (requests signed over the
  codec's preimage, salt packet v1, contact-list blob read the way the app's
  fetch does), R0 fault matrix against a fake node (timeout, empty, bad
  signature, wrong owner, undecodable → no PUT) including the contact-list
  and salt write gates.

RT1 fixes (unreleased). Profiles (own and a contact's) are read with get-all
filtered to the profile's owner, not with a single GET: a node's single GET
returns the newest row of ANY writer unless an EXCLUSIVE row exists, so a
stranger's newer row at `<fp>:profile` used to hide the real profile and the
web waited forever. The owner's row is chosen (EXCLUSIVE first, then newest);
rows of other writers are never used and are counted (`foreign` in
`nc_profile_get` / `nc_profile_update`) so the page can say someone is
interfering; a stranger's row alone is still "unreadable" (no write), and an
item that does not decode next to the owner's row makes the read
"unreadable" too. Salt packets are bound to the pair: a packet is used only
if its two entries are exactly this identity and the contact
(`nc_salt_packet_check`); a packet this identity signed for someone else and
replayed at this pair's key is dropped and counted (`wrong_pair`).

Paged owner-filtered reads (unreleased; needs nodus 0.23.6 — DHT Package A).
Every get-all of the core is now paged (`nodus_client_get_all_page_strict`):
the profile, the contact list, the outbox day bucket and the ACK are read
with the node's owner filter (`own` = the record's owner), the salt with one
paging loop per party, the request inbox with one loop over every writer.
A stranger's large rows at someone's key therefore no longer make the
node's whole-key answer too big to send (`nodus/BUGS.md` "DHT get_all"
F1). The read rule is unchanged: rows of another owner or key, bad
signatures and items that do not decode are still counted and still make
the read "unreadable" where they did before (the client does not trust the
node to have filtered). New: a loop reads at most `NC_READ_MAX_PAGES` (8)
pages of ≤ 2 MiB; an owner-filtered read with pages left is "unreadable"
with why `too_large` (no write); the request inbox keeps what it read and
reports `truncated` (`nc_requests_get`); a node that predates paging and
answers empty is "unreadable" (`node_error`), never "empty"; a node that
could not look (error 21) is `node_error`.

An OPEN key read in steps (new DHT; fixes the contact request box and a
group's day bucket that stopped after `NC_READ_MAX_PAGES` = 64 pages and
started from the beginning the next time, so entries behind page 64 were
never read; red-team records `final-red-records.md` and `final-red-records-2.md`,
Finding 1 each; plan 9.3a and 4.7). The bound is now the size of ONE step,
not of a key: `nc_read_open` takes the writer to continue after (none = the
beginning) and `nc_open_t` returns `more` and `next` — the writer the next
call continues after, set after the page bound and also when a later page
could not be read or the read was cancelled (with nothing read in the call it
is the writer the call was given). An EMPTY first answer of a continuing call
is the end of the key, not an empty key. `nc_requests_get(after)` and
`nc_group_bucket_fetch(…, after)` take `after` (`""` = from the beginning, else
128 lowercase hex characters, anything else is refused) and answer `next`
(hex, `""` when no page was read and none was given, `null` when the end was
reached); `core.requestsFetch({ after })` and `core.groupBucketFetch({ …,
after })` pass it and return `next`; without `after` they read from the
beginning as before. The page keeps the place between checks in
`src/connect/open-scan.js` (memory only; dropped when Messages closes, the
vault or identity changes, a group is left or a day is no longer read):
`ui/messages.js` `syncRequests` shows the known requests plus those read so
far while a scan is not complete, and exactly what the WHOLE scan found when it
completes; `groups/engine.js` `readBuckets` continues each (group, version,
day) bucket where the last check stopped, repeats the same step after a
profile reload, and counts an unfinished bucket as unreadable for the note.
Tests (written; run by the orchestrator): `connect/tests/test_nc_fault_matrix.c`
R2c2/R2c3, R2g-R2p (70 junk writers and one real request behind page 64: step
one names the 64th writer, step two reads the rest and finds the request,
every entry once; a page that fails in the middle, a cancel, a continuing
call whose first answer is EMPTY); `test/connect-open-scan.test.js` (the
bookkeeping of places and collected items); `test/connect-groups.test.js` (a
member's entry behind the first step arrives in the next check, the reload
case, a day no longer read).

Not in NC-2/NC-1b: removing a contact from the list (add is merge-only);
at-rest storage (Q4, NC-4). The json-c version of the frozen app build is not
established (host 0.16, wasm 0.17); the profile signature is over json-c's
output, so this is checked before release (NC-3).

## Nodus Connect groups codec — G1 + G2 exports (unreleased, no UI)

Byte layer of Connect groups (design `docs/plans/2026-10-04-connect-groups-design.md`
rev 1; bytes `docs/plans/2026-10-05-connect-groups-bytes.md` items 1-7 + REV 2,
approved 2026-10-05; decisions `2026-10-04-connect-groups.md` items 1-11).
Pure C, no network, no clock, no storage; no page calls it yet.

- `connect/nc_group.h` / `nc_group.c` — tags, `salt_v`, DHT addresses
  (`"ncg:"` + hex, purposes HEAD / KEY PACKET / RECORD / OUTBOX), the key
  packet (fresh ML-KEM-1024 encapsulation per member after `ek_check`, KEK by
  HKDF-SHA3-256, RFC 3394 wrap, entries by `kem_ct`, owner ML-DSA-87
  signature; reader: structure, signature FIRST, group / version / owner,
  `prev_digest` conflict / unavailable, trial unwrap), the encrypted member
  record, HEAD, the signed group message and its accept rule, the per-sender
  day bucket (≤ 100 items, ≤ 1 MiB, text ≤ 4,000 B) and the invite / accept /
  welcome JSON (exact field set, `invite_id`). Every parser checks lengths
  before allocating, consumes exactly and refuses duplicates; secrets are
  wiped. `nc_group.h` documents every layout and rule.
- `connect/tests/test_nc_group.c` — every preimage, digest, address, KEK,
  wrapped key, record and bucket of the independent oracle's
  `test/fixtures/groups_kat.json` byte-compared; signatures verified (never
  byte-compared, ML-DSA signing is randomized); the oracle's `kem_ct` are
  not ML-KEM ciphertexts, so the packet vectors inject its shared secrets and
  the real ML-KEM path is a round trip; every reject case refused.
- `connect/nc_wasm.c` "groups codec" (G2) — the module's exports, linked into
  the wallet's one module by `scripts/build-nodus-send-wasm.sh` (source
  `connect/nc_group.c`): `nc_group_addr_str`, `nc_group_salt`,
  `nc_group_kp_new` / `_kp_read`, `nc_group_record_new` / `_record_read`,
  `nc_group_head_new` / `_head_read`, `nc_group_msg_new`,
  `nc_group_bucket_read`, `nc_group_invite`, `nc_group_accept`,
  `nc_group_welcome`, `nc_group_json_read`. All synchronous and pure (no
  network); results are one JSON object (`nc_result()`), bytes as lowercase
  hex, numbers as decimal strings; readers answer a `status`. Signing,
  decapsulation and the own fingerprint use the session's Messages keys;
  every other member's / owner's / sender's key comes from the verified
  profile cache (`nc_profile_get` / `nc_profile_load`), never from the page.
  The committed `src/nodus/send.wasm` is not rebuilt with them yet.

Group message text is at least 1 byte (decision 11, operator 2026-10-05):
seal, parse, bucket encode / decode and open all refuse an empty text. The
oracle's vectors predate the decision (reading 13 calls an empty text
valid); the test asserts that item, and the 2-item bucket that carries it,
as refused, and compares only their layout.

Not in G2: a bucket encoder export (sending a day bucket), group key /
group id / `addr_secret` generation, and the membership accept rule as an
export (the page applies it). `nc_group_bucket_read` reads buckets up to
256 KiB (the hex argument is copied onto the 1 MiB C stack); a full 1 MiB
bucket needs a heap input buffer export. (G3 below adds it, the
bucket send with its read, the secret generator and the network reads /
writes.)

## Nodus Connect groups — G3 page side (unreleased)

Groups in the Connect site: create a group, invite contacts, accept, send and
read group messages, members (the owner adds / removes), leave. Design
`docs/plans/2026-10-04-connect-groups-design.md` rev 1; bytes
`docs/plans/2026-10-05-connect-groups-bytes.md` items 1-7 + REV 2; decisions
`2026-10-04-connect-groups.md` items 1-18 (17 + 18: chain names, below),
`2026-10-02-onchain-names.md` item 4, `2026-09-30-nodus-connect-thin-core.md`
(S3: a read that could not be made never leads to a write; Q3 one device =
warning only; Q4 history at rest), `2026-10-04-connect-local-first.md`.
The committed `src/nodus/send.wasm` is NOT rebuilt here: the release build
regenerates it with the new exports.

**Module (C).** `connect/nc_group.c` / `.h`: `nc_group_kp_open_pinned` — the
welcomed member opens packet N against the welcome's `kp_digest` (it holds no
packet N-1; a different digest is a conflict), a reader rule, no new bytes;
the leave of decision 13 (`{"type":"nodus_group_leave","v":1,"group_id":…}`,
`nc_group_leave_encode`, parsed by `nc_group_json_parse`). `connect/nc_wasm.c`
"groups (package G3)":

| export | network | what |
|---|---|---|
| `nc_group_in_alloc(len)` | no | heap input buffer (≤ 1 MiB), filled by the page and consumed by the next export in the same queue slot |
| `nc_group_random()` | no | `{ group_id, group_key, addr_secret }` from the module's one random source |
| `nc_group_leave(gid)` | no | the leave JSON |
| `nc_group_get(purpose, gid, secret, x, owner)` | one read | HEAD / packet / record read with the pinned owner (owner-filtered paged read) |
| `nc_group_put(purpose, gid, secret, x)` | read + ≤ 1 write | the owner's HEAD (EXCLUSIVE) / packet / record (PERMANENT); the own row is read first in the same call: `wait` (unreadable), `unchanged`, `stale` (a newer HEAD), `conflict` (other bytes for that version), `taken`, `published`, `failed` |
| `nc_group_bucket_send(gid, salt, v, day)` | read + ≤ 1 write | the sender's day bucket: own row read in the same call, merged with EVERY own item the page keeps for it (heap buffer), EPHEMERAL 7 days; `wait` / `refused` (own row not a bucket) / `full` (> 100 items or 1 MiB) |
| `nc_group_bucket_fetch(gid, salt, v, day, key, after)` | one read (one step) | the rows of one step of the key (owner-less read, at most 64 pages), the row's owner must be its sender, every item verified and opened; `after` = the writer to continue after (`""` = the beginning), `next` in the answer = where the next step goes on (`null` = the end of the key) |

`nc_group_kp_read` gains `pinned_digest_hex`; `nc_group_bucket_read` reads a
bucket from the heap buffer when its hex argument is empty (full 1 MiB). A
read that returned only OTHER owners' rows counts as "no own row" for the
two writes (a removed member still knows the packet addresses, bytes §1, and
could otherwise stop the owner from publishing); every other unreadable read
is `wait`.

**Page.** `src/connect/core.js` exposes every group export (`group*`).
`src/connect/groups/model.js` holds the pure rules (accept rule of decision 6,
next member list, 30-day rotation / "key is old", bucket versions, order,
caps, stored-record checks); `groups/engine.js` the state machine:

- member: `invited` → (Join) `accepting` → welcome from the pinned owner →
  `joining` → packet N + record N read → `active`; a HEAD-announced packet
  without our entry → `removed`; Leave → `left` (hidden, the owner told);
  Ignore forgets the invitation (decline = no reply).
- owner: `active` from creation; joins (accepts), leave requests, removals and
  the key reaching 30 days stage the next version (record + key packet +
  HEAD, kept on the device first — the packet in pieces), published record →
  packet → HEAD LAST; only then is the version applied (members added or
  removed in the view) and the welcomes sent. A joiner whose profile has no
  ML-KEM-1024 key is refused by name; an existing member's key that cannot be
  read makes the change wait.
- each check (the 30-second Messages check, after the contacts): owner
  change; member catch-up (HEAD → walk v+1 … HEAD.v, each packet bound to the
  held digest); own unsent messages; today's and yesterday's buckets of the
  newest version and the one before it (never below the version that added
  this device — no pre-join history), the membership rule applied, messages
  deduplicated by (group, sender, message id).
- send: one at a time (the 0.1.55 rule); kept on the device first, then
  published; the composer empties once it is kept.

Invites, accepts, welcomes and leaves travel as 1:1 messages:
`nc_plaintext_is_chat` returns `nodus_group_*` texts as chat (it drops only
the old app's `group_invite`), so `ui/messages.js` takes every text that
claims one of the four types off the chat, hands it to the engine with the
authenticated 1:1 sender, and keeps it as a 1:1 record flagged `control`
(published, acknowledged and deduplicated like any message, never shown).
Invites only from a contact naming itself the owner; welcomes only from the
pinned owner for the invite accepted; accepts only for a pending invite of
that contact (consumed once); leaves only from a current member.

**Only people with a chain name (0.1.61; decisions items 17 + 18).** Group
membership is kept by the clients (not on the chain), so the clients enforce
it; no byte or wire format changed. The engine reads a name state per ID
through two page functions (`ui/messages.js` `groupNameStatus` /
`groupNameLookup`, over the same lookup as the rest of Messages,
`ensureChainName` → `nameOf` → `parseNameOf`): `found` = a chain name is
known (kept in `state.chainNames` or found this session — a name is
permanent, so one confirmed name is enough and is never asked again);
`none` = a lookup ANSWERED "no name" (never final: asked again on the next
check); `unknown` = no answer yet (never asked, or the lookup failed — a
failed lookup changes nothing). A name found by a group lookup is kept in
`state.chainNames` whoever it belongs to (a group member need not be a
contact), so a group's history shows at the next local open.
- create: refused without this ID's own confirmed name (`New group` says
  why; the dialog does not open); invite and join need it too.
- invite: only contacts whose name is confirmed; the New group list and the
  owner's Invite list show the others greyed out with the reason.
- join: an invitation whose owner has no confirmed name is not accepted (no
  accept is sent); the invitation says so when the answer was "no name".
- each check (`engine.js` `syncAll` → `checkNames`): every member, joiner,
  invitee and inviting owner without a confirmed name is looked up — at most
  once per ID per check, whatever the number of groups; the page also spaces
  lookups of one ID by `CHAIN_LOOKUP_SPACING_MS` (60 s). Opening a group or
  New group does one such round for the people shown.
- owner: a MEMBER answered "no name" is removed automatically, with no
  prompt, through `removeMember` — the same call as the owner's Remove — so
  the next version (record, packet, HEAD last) leaves it out. Done once: it
  is skipped while it is in `removals` or left out of a staged change, and
  once the version is out it is no longer a member. A joiner answered "no
  name" is not added (it stays listed as a joiner; the owner may withdraw
  it); one not answered yet waits.
- every member: messages of a sender without a confirmed name are kept on the
  device but not shown and not counted as new — hidden when the answer was
  "no name", waiting when there is no answer yet (shown once confirmed); the
  member list marks such a person ("no chain name" / "checking chain name");
  the group keeps working until the owner's change removes them.

**Storage.** `state.groups` (gid → its `g` record); key versions in `k`
records (all kept, decision 14), a staged packet in `x` pieces; group
messages in the `messages` store with a `group` field, loaded apart from the
1:1 list. Everything is sealed per record like the rest of the history;
memory only for an unsaved wallet. Records left behind by a finished stage
stay in the database (opened, not used).

**Screens** (`src/connect/groups/ui.js`): the Groups part of Chats
(invitations with Join / Ignore, group rows with unread counts, New group);
the group conversation (sender names, a banner for "the owner has not been
online for over 30 days", changes waiting, or "you are no longer in this
group"); Members (owner: Invite a contact, Remove with a confirmation; a
member: Leave). The Chats chip shows one-to-one conversations without groups.

**Tests (written, not run in this package):** `test/connect-groups.test.js`
(the state machine against a mocked core — what it proves and how it can lie
are in its header), `test/connect-groups-names.test.js` (the chain-name rule
of decisions 17 + 18 against a mocked lookup: create / invite / join refused
without a name, one lookup per ID per check, a failed lookup changes nothing,
the owner's removal happens once through `removeMember`, hidden and waiting
messages), `connect/tests/test_nc_group.c` (pinned open, leave
JSON), `test/connect-smoke.js` (the offline Groups part of Chats only).

## Nodus Connect Messages preview — NC-4c (unreleased, separate build)

The Messages page under `/preview/` (design `docs/plans/2026-09-24-web-connect-design.md`
rev 5 §1.7-§1.10, package NC-4; decisions `2026-09-30-nodus-connect-thin-core.md`
incl. Ek / Ek 2 and `2026-09-30-connect-history-at-rest.md` rev 2). First stage
only: contact list, send / accept / decline / withdraw contact requests, 1:1
text messages, editing the own profile (about, location, https website; no
name, no avatar). No groups, media or calls. The live `/` build is unchanged.

- Build: `npm run build:preview` (`vite.preview.config.js`, root `preview/`,
  base `/preview/`, output `dist-preview/`, its own `THIRD-PARTY-LICENSES.txt`);
  `npm run preview:preview` serves it locally. `publicDir` is off and the page
  uses the system font stack and a `data:` icon, so it requests nothing outside
  `/preview/` except the node WebSockets. Response headers (CSP header,
  `frame-ancestors 'none'`) are the deploy package's job.
- `preview/index.html` + `src/connect/ui/` — `main.js` (entry; freezes ethers'
  RNG/KDF as `src/main.js` does), `standalone.js` (this page's unlock screens
  and lifecycle) and `messages.js` (Messages: views, sync; host-driven since
  the Nodus Connect site, see "Nodus Connect site" below), `messenger.css`,
  `dom.js` (every text through `textContent`; someone else's text in a `<bdi>`
  with an "unusual characters" marker), `text.js` (pure helpers), `style.css`.
- Opening: unlock the saved wallet (same vault, same password), type the 24
  words, or create a new account (words shown, typed back). Since 0.1.88 (W-04)
  any account whose own profile or contact list is EMPTY on the network gets
  its first one, unless this device has already seen that record there
  (`state.seenOwn`, `text.js` `firstRecordAllowed`); if its own profile cannot
  be read Messages stays closed with a retry. The page takes the wallet's single-tab lock `nodus.wallet.session`;
  it locks after 10 minutes without input, on Lock, on `pagehide`, and when the
  saved wallet changes in another tab.
- `src/connect/store.js` — history in IndexedDB, database named by the vault id
  (32 lowercase hex), stores `messages` / `state` / `meta`; every record is
  `{ id, nonce, ct, tag }` (bytes kept separately, sealed by the core's
  `historyEncrypt`), one decimal-string counter record per vault, refused at
  2^32. Record ids are opaque (`m` + local sequence, `state`), so contacts and
  salts are only inside the ciphertext. All bytes are ready before a
  transaction opens; the transaction only puts; `oncomplete` resolves and
  `onerror` / `onabort` are shown. A typed-words or new account keeps nothing
  (memory only) and never sends delivery confirmations — a confirmation is sent
  only after the messages are stored (G11). "Delete message history on this
  device" takes the `nodus.wallet.storage` lock.
- Messages: sent as the whole pending set (undelivered, last 7 days); received
  for yesterday / today / tomorrow, de-duplicated, ordered by the local receive
  sequence, the sender's time labelled "sender's clock". Requests are labelled
  "Not a contact"; claimed names are shown only as "says their name is …".
- Tests: `test/connect-ui.test.js` (record / counter encoding, UI helpers,
  the conversation "Details" text of `src/connect/ui/diag.js`,
  the saved-wallet history delete against a stub of `deleteDatabase`). The
  IndexedDB read / write transactions have NO automated test
  (`fake-indexeddb` is not a dependency and no browser test opens this page).

One page = one module = one session (NC-4b): the page derives the Nodus
address locally (`src/nodus/derive.js`), creates and unlocks the wallet's own
NODUS client (`src/nodus/client.js` with `nodusSendModuleFactory`, the same
`send.wasm` that carries the Messages exports), and builds the Messages core
on it (`createNodusConnectCore({ nodus })`). Lock: Messages core, then the
client, then the store, then the single-tab lock. History records are sealed
as UTF-8 JSON of at most 1,048,576 bytes (`nc_wasm.c` `NC_HIST_PT_MAX`; 65,536 until 0.1.112).

**Contact recovery (0.1.144; browser sources).** A fresh ordinary request
from an existing contact appears as **Reconnect / Decline**. Reconnect keeps
the contact, its established salt and local conversation history; the reply
carries that salt. In this approval flow the sender uses the authenticated
acceptance's salt before its pending offer, preserving an existing local
contact salt. Polling sends no acceptance. Known-contact acceptance responses
produce no reconnect prompt or reciprocal reply. Removal during approval
cancels a reply that has not started; a reply already sent keeps its receipt
without restoring the removed contact. An unknown acceptance still
requires explicit consent; accepting it withdraws our original request.

Saved wallets keep handled request timestamps and acceptance intents in the
optional encrypted `request-recovery-v1` state-store record, through the
existing save queue, encryption counter reservation and transaction. A damaged
record blocks history opening. Old builds ignore and preserve this record;
they do not enforce its replay protection. Unsaved sessions lose this metadata
on lock. Successful approvals suppress identical/older ordinary requests.
Failed or uncertain attempts offer **Retry**, with no polling resend. A
same-session completion-save retry sends no second reply. A crash after a
successful send but before its completion is saved leaves an uncertain intent;
an explicit retry can resend. A pending request is completed only
by the acceptance that names the salt offered in it (since 0.1.185); the time
of the acceptance is not used.

Own-list failures and empty answers are shown and retried by polling or manual
sync. Reads merge only, keeping local contacts, salts, removal markers and
history. First-list creation on an empty answer retains the existing
`firstRecordAllowed` policy for every account, including saved/reopened
wallets: a device that has already seen its own list does not create it again.
Unreadable or failed reads permit no list publication. This repair
uses shared browser sources: the receiving Web Connect site and sending
extension package both need the update. It changes no core protocol and
establishes neither the cause of the original network-list miss nor verified
live recovery. Deployment and extension publication are separate actions.

Recovery regressions (run from `web-wallet/`):

```sh
node --test test/connect-store.test.js test/connect-approval-undo.test.js
node test/browser-contact-recovery.js
CONTACT_RECOVERY_REMOTE=1 node test/browser-contact-recovery.js
```

Use Node.js 22.12 or newer and installed npm dependencies. Browser runs also
require the shipped `src/nodus/send.js` / `src/nodus/send.wasm`, Chromium at
`/usr/bin/chromium` (override with `CHROMIUM_PATH`), and free loopback port 4194.
Run the browser variants serially; each starts and stops its own Vite server
and temporary browser. No special compilation flags or live node are needed.

The four recovery cases in `test/connect-store.test.js` use a fake core and
fake IndexedDB to check separate receipt snapshots and unchanged state/history,
counter reservations and queued rollback after a failed commit, failed opening
of malformed/unauthenticated metadata with legacy absence allowed, and strict
timestamp-map validation. These cases establish storage ordering, not real
encryption or browser behavior.

The two cases in `test/connect-approval-undo.test.js` execute the actual
extracted production approval/undo functions with real local removal helpers
to check preservation of this peer's and other peers' removal markers; they
make no browser, network or storage assertion.

`test/browser-contact-recovery.js` uses `test/contact-recovery-fixture.js` with
the real shipped WebAssembly history codec/encryption and Chromium IndexedDB.
It checks explicit reconnect, concurrent accepts and removal during approval;
ordinary/acceptance distinction; salt selection; replay suppression across reopen; older versus
same-second pending responses; unsolicited acceptance consent; storage-before-
reply refusal; uncertain-send and completion-save retries; polling/manual list
recovery preserving salts/removals; unchanged message ciphertext; and closed
history after receipt ciphertext tampering. The default renders Web Connect;
`CONTACT_RECOVERY_REMOTE=1` renders the extension's public snapshot view, not a
packaged extension or its background lifecycle. Network exports are explicitly
synthetic and identities use public test fixtures. External requests and all
WebSockets are refused; no test message is sent. These tests establish no
signature/wire correctness, real network availability, actual incident cause,
or exactly-once delivery across the documented crash boundary.

**NC-RT2 fixes (preview, unreleased).**
- Delivery confirmation (ACK). The wire value is unchanged (8 bytes BE unix
  seconds, `dht_ack_value_encode`), but the web no longer writes its clock
  there: the value is the NEWEST sender timestamp of that contact's messages
  it has durably stored (`text.js` `ackToSend` → `core.ackPublish(fp, salt,
  ackTs)` → `nc_ack_send` → `nc_ack_publish`). No ACK when a message of that
  check failed verification, and none unless something newer was stored than
  the value last published (`state.ackSent`, kept across sessions). As
  sender, an own message counts as delivered only if it was in a blob that
  was successfully published BEFORE the ACK read was issued and its time is
  <= the ACK value (`published` / `delivered` flags in the message record,
  `markPublished` / `markDelivered`); a never-published message stays
  pending whatever the ACK says. Shown as "waiting to send" / "sent" /
  "delivered".
- Non-text payloads: the core classifies each authentic plaintext as the app
  does (`nc_plaintext_is_chat`: reaction, `call_signal`, `group_invite`,
  `delete`, and the chat screen's `token_transfer` / `media_ref` /
  `image_attachment` cards) and returns only chat text; the rest is counted
  as `other` and the conversation says such items were not shown.
- Opening: the form is hidden while Messages opens; a superseded open locks
  the core and client it built (core, then client).
- Closing Messages (`nc_lock`) points the core's cancel flag at an
  always-set flag, so a suspended read-then-write stops before its PUT.
- Counter: kept also in localStorage (`nodus.connect.counter.v1.<database>`),
  the larger value is used on open, written before every database write; a
  history delete keeps it (the key K does not change), deleting the saved
  wallet removes it.
- Deleting the saved wallet (main page) also deletes its Messages database
  in the same storage-lock section, and says so — or says that it is still
  open in another tab, or could not be found / deleted.
- Names: more invisible characters are removed and marked (tag characters,
  variation selectors, U+206A-206F, U+034F, U+2028/2029); a claimed name with
  no Latin letter, or with fullwidth Latin, is marked "check carefully".

### NC-RT3 — red-team round 2 fixes (LOW)

- Invisible characters are now Unicode's whole `Default_Ignorable_Code_Point`
  set plus U+2028/2029 (the hand list missed U+E0100-E01EF, U+180B-180F,
  U+FFF0-FFF8, U+1D173-1D17A, …). Direction controls and every range are
  written as escapes in `text.js`, no literal invisible character remains.
- A NAME that holds Latin letters and any letter of another script (Armenian,
  Cherokee, Han, …) is marked unusual; message text keeps the Latin /
  Cyrillic / Greek rule so mixed-language chat is not marked.
- "sender's clock": a peer-signed value past the Date range (8.64e15 ms)
  shows "unknown" instead of throwing and breaking the conversation view.
- `nc_plaintext_is_chat` returns 1 / 0 / -1; -1 (no memory) counts as
  dropped, never as `other`, so an unclassified message can no longer be
  covered by the next ACK without being shown.
- The history store closes for good on `versionchange` (another tab deleting
  the saved wallet), and a save that finishes sealing after that writes
  nothing — not even the localStorage counter copy.
- OPEN (operator decision): the delivery watermark (`markDelivered`,
  `ts <= ack`, seconds) can mark a published-but-not-fetched message
  delivered and drop it from the next blob (same second, a clock step back,
  an app receiver whose ACK is its own clock).

## Nodus Connect in the wallet's one module — NC-4b (unreleased, no UI)

Design rev 5 §1.1: one WebAssembly module, one tier-2 session per unlocked
wallet. A second module would open a second session of the same identity,
and a node closes the other one (`nodus_auth.c:95-116`), so Messages and
NODUS send would knock each other off.

- `scripts/build-nodus-send-wasm.sh` links the thin core (`connect/nc_*.c`
  incl. `nc_history.c` and `nc_contactlist.c`, the `messenger/codec/` units,
  `messenger/dna_api.c`, `messenger/dht/client/dna_profile.c`, BIP39,
  `qgp_aes`) and json-c 0.17 (wasm) into `src/nodus/send.wasm`, in the
  release AND parity builds (the parity test compares their bytes).
  `scripts/build-connect-wasm.sh` / `npm run build:connect-core` now run
  that script (and so write `src/nodus/send.*`).
- Session and bracket: `crypto/nodus-send-wasm.c` "Messages host" hands the
  Messages exports its client, its op bracket (one export of the module at a
  time), its identity and its cancel flag (`nc_core.h` "Host"). No Messages
  export creates a client or opens a connection.
- Keys: `nc_unlock` (after the wallet's `nsw_identify` or `nsw_unlock` — it
  needs the identity only, not the connection) takes the words once,
  derives the Messages KEM keys (`nc_keys_from_words`: Kyber round-3 from the
  encryption seed, ML-KEM-1024 from the master seed — the signing seed the
  send module holds cannot give them) and refuses unless the derived ML-DSA
  public key is the session's. `nc_keys_t` keeps its own copy of the ML-DSA
  key (the library signs with it). The wallet's lock (`nsw_lock`) wipes every
  Messages secret (`nc_session_wipe`); `nc_lock` closes Messages alone.
- History key (decision `2026-09-30-connect-history-at-rest.md` rev 2):
  `nc_hist_key` derives K from the session's ML-DSA secret key and the
  vault id; K never leaves module memory. `nc_hist_encrypt` /
  `nc_hist_decrypt` return / take nonce, ciphertext and tag separately and
  the invocation counter as a decimal string (refused at 2^32). A record's
  plaintext is capped at 1 MiB (`NC_HIST_PT_MAX`, passed through the heap input
  buffer; the cap was 64 KiB until 0.1.112, when the hex crossed `ccall` on the 1 MiB C
  stack).
- JS: `src/nodus/send-module.js` offers `connect(run)` (queued) and
  `connectSync(run)` (never suspends), limited to `nc_*` names;
  `src/nodus/client.js` runs `connect` in its ONE queue (optional ops, like
  claim and staking). `src/connect/core.js` takes the wallet's client
  (`createNodusConnectCore({ nodus })`) and never loads or instantiates a
  module; API at the top of that file. Since the local-first open
  (2026-10-04) the client may be only IDENTIFIED: `connectLocal(run)` (same
  queue) runs the identity-only exports (`nc_unlock`, `nc_profile_load`,
  `nc_hist_*`), `connect(run)` the rest once 'ready'; on the C side every
  sending export binds the client per call and runs the wallet's own
  session check (`nc_host_session_ok` = `nsw_session_ok`, which also checks
  the chain id again after a reconnect to another pinned server).
- Asyncify: there is no explicit function list; `ASYNCIFY=1` instruments
  every function that can reach `emscripten_sleep`. The waiting `nc_*`
  exports are called with `ccall { async: true }`. The 16 KiB unwind bound
  is measured for the send chains only; for the Messages chains it is
  expected to hold, not measured.

Not verified: nothing here has been run in a browser or against a node.

## Nodus Connect site (connect.nodusnetwork.io) — unreleased

Decision `docs/plans/decisions/2026-10-01-connect-own-origin.md` (operator,
2026-10-01): `wallet.nodusnetwork.io` stays the wallet only;
`connect.nodusnetwork.io` is ONE app holding the wallet AND Messages, built
from this same directory; the two sites must not be open (unlocked) at the
same time in one browser.

**Two builds from one tree.**

| | Wallet site | Nodus Connect site |
|---|---|---|
| Command | `npm run build` (`vite.config.js`) | `npm run build:connect` (`vite.connect.config.js`) |
| Entry | `index.html` → `src/main.js` | `connect-site/index.html` → `src/connect-main.js` |
| Output | `dist/` | `dist-connect/` (own `THIRD-PARTY-LICENSES.txt`) |
| Contains | the wallet (portfolio, send / receive, earn, activity, device & settings) | an app in the shape of the DNA Connect app: Home, Chats (Messages), Wallet (the same wallet sections), More |

`connect-site/index.html` holds the wallet's markup (every id `src/app.js`
reads) inside an app shell; see "App layout" below. Keep the two files in
step when the wallet markup changes: every id `src/app.js` reads must exist
in both, and so must the two selectors it uses, `.wallet-card` and
`.wallet-navigation a[href="#send-form"]`. `npm run preview:connect` serves
`dist-connect/` locally. The wallet build carries no Messages or shell code:
only `src/connect-main.js` imports `src/connect/ui/`, and the shell's styles
live in `src/connect/ui/messenger.css`; `test/connect-smoke.js` checks
`dist/` for the shell, the Messages navigation and UI strings. (The
string "Message history" in the wallet's `app.js` chunk is the saved-wallet
delete text of 0.1.37, not Messages UI.) Ixios is built into both
unconditionally: `npm run build:connect` builds the same network set as the wallet
site (the former `VITE_ENABLE_IXIOS` build flag is removed).

**Wallet extensions in Connect.** `src/connect-main.js` registers, before
`src/app.js` loads: Messages, the own-name display, the shared vaults
(`#vault-panel`) and — since 0.1.63 — the smart contracts (`src/evm/ui.js`,
`#evm-panel` / `#evm-root`, nav link `#nav-evm`), mounted the same way as on
the wallet page. The smart-contracts panel and its link stay hidden until
the connected node reports the EVM generation (HF-5, switching on at block
79,757), as on the wallet page.

**One unlock, one session, one lock.** `src/wallet-extensions.js` is the only
seam: `src/app.js` raises `attach`, `nodusReady`, `nodusConnectFailed`,
`nodusClosing`, `nodusUnavailable`, `ownName` (2026-10-03: the own chain
name from the reverse lookup, '' for none; `confirmed: true` only when the
lookup answered), `vaultDeleting` and `locked`, and asks (gather)
`nodusIdentified` (answered with promises it waits for) and `recipients`;
the wallet page
registers only the shared vaults. `src/connect-main.js` names the site (`configureSite
('connect')`), mounts Messages and registers `walletExtension` BEFORE it
imports `src/app.js`.
- Open, LOCAL FIRST (operator 2026-10-04: "everything once cached must show
  first, the network work runs in the background"): `startNodusSend` first
  IDENTIFIES the wallet's NODUS client (`client.identify` →
  `nsw_identify`: the identity from the seed, no session, nothing sent),
  then asks the extensions `gather('nodusIdentified', …)`; Messages answers
  with the promise of its local open on THAT client (`openMessages({ client,
  phrase, vaultId, fresh })` → `openLocal`: history store, contacts,
  conversations, kept profiles and pictures — the own one included — kept
  chain names, own ID; shown at once). Only after that settles does the
  wallet connect (`connectNodus` → `client.connectNetwork` → `nsw_connect`:
  pinned session + chain check): the client runs one operation at a time, so
  a connection queued first would hold the local steps. Then `nodusReady`
  starts Messages' network phase in the background (`goOnline` → `sync`:
  own profile read, or a fresh account's publish; the contact-list merge;
  the usual check) with a status line ("Connecting…", "Updating…", or the
  failure); nothing is sent before the own account was checked (`online`:
  composer Send, add contact, accept / withdraw, profile and picture save,
  vault items). A failed connection attempt keeps the client and the view
  (`nodusConnectFailed`) and is tried again on the SAME client after the
  RECONNECT wait, and so is a connection that was lost later (`nodusLeaving`,
  then `nodusReady` for the same client: one check round starts at once); a
  node of another chain is final (the client locks itself,
  `nodusClosing` with a reason). Same words, same send.wasm module, same
  tier-2 session — no second unlock screen and no second session. `vaultId` is the saved wallet's id when the
  wallet was opened by unlocking its saved copy (or saved here before
  Messages opened): message history is then kept in IndexedDB (S8);
  otherwise memory only and no delivery confirmations (saving the wallet
  later takes effect at the next unlock). `fresh` is true only for words created and
  verified in this tab; since 0.1.88 it no longer decides the first records
  (the device memory does — see "first records" in Implemented).
- Close: `stopNodusSend` raises `nodusClosing` BEFORE `client.lock()`, so the
  order of design §1.8 holds (Messages core, then the client). Lock, idle lock
  (10 min; typing in Messages counts as activity), `pagehide`, the single-tab
  takeover, a saved-wallet change in another tab and the cross-site rule all
  go through the wallet's `lock()`. The Lock entry in More IS the wallet's
  `#lock` button. A lost connection closes Messages with a reason; it reopens
  after the wallet is locked and opened again (`core.lock()` is terminal for
  the module instance). Deleting the saved wallet closes its open history
  first, so the delete is not blocked by this tab.
- Messages itself (`src/connect/ui/messages.js`) has no unlock, no Web Lock and
  no idle timer of its own; the sync, delivery, ACK, outbox and history rules
  are unchanged (`text.js`, `store.js`, `core.js`, the `nc_*` C code are not
  touched).

**Caches like the app's (0.1.41).** Operator rule 2026-10-02 (decision
`2026-10-02-device-cache-only-when-saved.md`): something is kept on the
device only for a SAVED wallet; an unsaved one keeps nothing after lock.
- Profiles (the app's profile cache, `profile_cache.h:40`, and
  `profile_manager.c:58-130`): a contact's profile row as read
  (`core.profileGet` now returns it as `record`) is kept in the encrypted
  history — one record per contact in the `state` store, id `p` + 20
  digits, indexed by `state.profileCache` (fp -> id, read time, verified
  name). For 7 days it is used instead of a network read: the core checks
  it again before its keys are used (`nc_profile_load` ->
  `nc_profile_check`: decode, ML-DSA-87 signature, SHA3-512(key) == fp; no
  network) and keeps the verified name only if it is still the row's
  registered name. Older: read again and replaced; if the network gives
  nothing, the older row is used (the app's stale fallback); if the
  network row fails its checks (`bad_record` / `bad_signature`) the kept
  row is dropped. Kept rows are loaded before the first screen, so names
  and pictures show at once. Strangers' requests are not kept.
- Smart sync (the app's, `transport_offline.c:37`, `:228-260`): the
  per-contact time of the last complete check is in `state.dmSync`; when
  any contact was never checked or the oldest check is over 3 days old the
  check reads 8 day buckets (today-6 .. today+1, `dht_dm_outbox_sync_full`),
  else 3. This closes a gap: messages sent 4-7 days before were never read.
  Stricter than the app: a contact counts as checked only when none of its
  buckets was unreadable. The time is saved when it moved by an hour or
  more. An unsaved wallet starts every session with the 8-bucket check.
- Day buckets (the app's blob cache, `dht_dm_outbox.c:30-80`; this session
  only, both kinds of wallet): `core.outboxFetchDay` returns the bucket's
  SHA3-256 (`blob`); passed back once that bucket's messages are stored, an
  equal bucket is not decoded (`unchanged`; `nc_outbox_fetch_day`
  `skip_blob`). A bucket with a message that did not verify is never
  skipped.
- Measured live 2026-10-02 (test identity B, saved wallet, one contact with
  a picture): first open 23 node requests, picture after 22.6 s; reopen 16
  requests, picture after 4.8 s.

**App layout.** The SHAPE follows the DNA Connect app
(`messenger/dna_messenger_flutter/lib`); the COLOURS are only the wallet's
(`src/style.css` tokens and the tints already used by the wallet and
`messenger.css`: lime accent, dark surfaces; no colour of the Flutter app).
One breakpoint, 900 px (the wallet's `SINGLE_COLUMN_DASHBOARD`).
- Before unlock: a start screen (`#start-screen`, centred): the mark,
  "nodus Connect", the address-bar check, then the wallet's own welcome /
  restore / create / unlock / session-conflict flows (same ids, same logic),
  "Delete saved wallet from this device", and links to Privacy & safety and
  the licences.
- After unlock (`#wallet-open`, shown and hidden by `src/app.js` as before)
  the app (`screens/home_screen.dart`): four entries Home, Chats (unread
  count), Wallet, More (count of contact requests waiting). Below 900 px one
  screen at a time with a 64 px bottom bar (`dna_bottom_bar.dart`: icon over
  label, active line, badge at the icon); from 900 px a centred app window
  (max 1200 px) with the same four entries as a left rail. Each screen has a
  sticky top bar (`dna_app_bar.dart`).
- Home: your ID (your profile picture or initials, verified name, short ID,
  Copy — available once Messages is open), "Wallet open in this browser", the wallet's estimated value and
  NODUS balance shown again read-only from the Wallet screen, an "Open
  wallet" button, and New chat / Send / Receive (Send and Receive open the
  Wallet screen and press the wallet's own `#quick-send` / `#quick-receive`).
- Chats: Messages (below). A screen opened from it (a conversation,
  Contacts, Your ID & profile) covers the bottom bar below 900 px, as a
  pushed screen does in the app.
- Wallet: the wallet's sections unchanged in ids, forms and behaviour
  (section links as chips, portfolio, network actions, assets | send /
  receive or earn, activity, device & settings); only the outer frame
  differs. While the wallet is open, "Delete saved wallet from this device"
  is moved into Device & settings (the same element, moved back on lock).
- More (`screens/more/more_screen.dart`): Your ID & profile, Contacts,
  Contact requests (count), Address book (opens the Wallet screen at the
  wallet's `#address-book-panel`), Device & settings, Privacy & safety,
  Licenses, and Lock (the wallet's `#lock`).
- Privacy & safety (`#about-screen`): the wallet page's privacy, storage
  and care texts as one screen with Back, reachable before and after unlock;
  in-page links to them (`#privacy`, `#storage-guide`) open it.
- The wallet's status line (`#wallet-status`) is a bar above the bottom bar
  while it has text, with a Dismiss button (shown again on the next message).
- `src/connect-main.js` drives the shell: it watches `#wallet-open`'s
  `hidden` to switch to Home on unlock, shows the screen holding the target
  of an in-page link before the link's own handlers run, mirrors the two
  wallet numbers on Home, and hosts Messages' navigation callbacks. It never
  writes into the wallet's state.

**Messages layout** (`src/connect/ui/messages.js`, also used by `/preview/`).
- Chats (`screens/messages/messages_screen.dart`): a top bar "Chats" with
  Contact requests (count) and Your ID & profile; filter chips All / Unread
  (count) / Chats (count) — Chats shows the same list as All, as in the app
  without groups; an entry "N contact requests are waiting for you" while
  some are; the conversations, most recent first — the avatar (40 px, see
  "Profile pictures" below; never from a claimed name), the verified name or
  else the short ID in bold, a claimed name only as "claims the name …", the last message, on the right
  its time and an unread count, a chevron (unread counts are kept in memory
  for this session only); an add-contact button at the bottom right. While
  Messages is not open, Chats shows its status (waiting / opening / closed,
  with Try again where it applies) instead of the chips and list.
- Conversation (`screens/chat/chat_screen.dart`): its own screen with Back,
  the 32 px avatar, the verified name or short ID and a claimed name; bubbles with 16 px corners, the
  sender's bottom corner 4 px, 12 x 8 padding, 48 px kept free on the other
  side; own messages right on the lime accent, received left on a neutral
  surface; time and status (own: "waiting to send" / "sent" / "delivered";
  received: the "sender's clock") small at the bubble's foot; day separators.
  The composer is pinned at the bottom: a rounded field (grows to 5 lines,
  Enter sends, Shift+Enter is a new line, not while an input method composes,
  4000 characters) and a round send button. From 900 px Chats stays on the
  left and the conversation opens on the right (no Back there).
- Contacts (`screens/contacts/contacts_hub_screen.dart`): Back, Add contact,
  tabs Contacts / Requests (count); each contact has "Remove contact" (asks
  to confirm; see "Remove a contact and the address book" below); Requests
  lists incoming (Accept / Decline) and sent (Withdraw) requests.
- Your ID & profile: your ID (Copy), your picture (Change picture / Remove
  picture), the profile form, the not-saved note and "Delete message history
  on this device".
- Profile pictures (0.1.40). The avatar everywhere (Chats, Contacts,
  requests, the conversation bar, Home, More, Your ID & profile) is the
  profile's `avatar_base64` — the field the app writes (128x128 JPEG,
  quality 80, plain base64; `profile_editor_screen.dart:507-516`,
  `dna_engine.h:377`) in the signature-checked profile — else two letters of
  the verified name, else of the ID. `text.js avatarSource` shows it only when
  it is canonical base64 of at most 20480 characters whose bytes start like a
  JPEG or a PNG; the `data:` type comes from those bytes (CSP `img-src` allows
  `data:`), and the image is set as a property (`dom.js fillAvatar`), with the
  initials back if the browser cannot decode it. Change picture takes a JPEG,
  PNG or WebP (at most 20 MB), crops its centre square, scales it to 128x128 on
  a canvas (transparent parts white) and encodes JPEG at quality 0.8, stepping
  down to 0.4 until the base64 fits the app's own 18000-character limit
  (`profile_editor_screen.dart:516`); it is saved as a patch of
  `avatar_base64` alone (`core.profileUpdate`: the core applies it to a fresh
  read of the profile, `nc_profile.c nc_profile_publish`), Remove picture
  writes `''`. Everyone can read it, as in the app.
- Add contact (`screens/contacts/add_contact_dialog.dart`): a modal dialog
  (their ID, an optional note, Send request / Close).
- Host callbacks (`mountMessages(root, host)`): `onUnread`, `onRequests`,
  `onIdentity`, `onScreen`, `onBack`, all optional; `messagesNavigate()`
  opens Chats, Contacts, Requests, Your ID & profile or the dialog.
All text goes through `textContent` (`dom.js`), other people's text in
`<bdi>` with the unusual-character marker, websites only as checked https
links, icons built with `createElementNS`; no innerHTML, no inline styles
(CSP `style-src 'self'`). Styles: `src/connect/ui/messenger.css`.

**Cross-site rule — `src/site-lock.js` (both builds).** Web Locks and storage
are per origin, so the single-tab lock cannot see the other site; a cookie
can. While a wallet is unlocked its page writes, at once and every 5 s,
`nodus_open=<site>.<ms>; Path=/; Max-Age=15; Secure; SameSite=Strict`, with
`Domain=nodusnetwork.io` only when the host name ends in `.nodusnetwork.io`
(none on localhost / in tests). `<site>` is `wallet` or `connect`; the cookie
holds no identity data. Before any open (restore, create, unlock, "Use it here
instead") a fresh (< 15 s) mark of the OTHER site refuses with "Your wallet is
open on wallet.nodusnetwork.io. Lock it there first." (or the Nodus Connect
equivalent) — before any key derivation or password check. While open, the
other site's fresh mark locks this page with a plain message. On lock and
`pagehide` the cookie is cleared if the mark is ours. Limits: per browser
profile only (two browsers or two devices can both be open; then only the
node's same-node session eviction applies); a background tab whose timers the
browser throttles below one tick per 15 s lets its mark expire, so the other
site may open — the throttled tab then locks itself at its next tick; a
browser that refuses the cookie is not blocked (fails open). Tests:
`test/site-lock.test.js` (`npm test`).

**/preview/ (until it is removed from the wallet site).** `preview/index.html`
keeps its own unlock screens, now in `src/connect/ui/standalone.js` (single-tab
Web Lock, 10-minute idle lock, client creation, lock order: Messages, client,
Web Lock); the Messages part is the same `messages.js` mounted into `#nc-root`
(`npm run build:preview` still builds it). The old "Messages could not open"
screen and the Contacts / My profile tabs are replaced by the Messages layout
above; with no host callbacks, the Chats bar's Contact requests and Your ID &
profile buttons are the way to those screens there. The app shell's rules in
`messenger.css` are scoped to `body.connect-app` and do not apply to it.

**Tests.** `npm run test:connect` (`test/connect-smoke.js`, after `npm run
build` and `npm run build:connect`): the wallet `dist/` has no app shell,
Messages navigation or UI strings; one unlock opens the app on Home (no
second unlock screen) with Home / Chats / Wallet / More as a left rail at
1280 px and a bottom bar at 390 and 320 px; the Wallet screen shows the
wallet's sections and holds "Delete saved wallet" while open (back on the
start screen after lock); Chats is Messages opened LOCALLY with no node
(2026-10-04, local first: the own ID, the empty list and the add button at
once; the status line "Connecting…" or the failed-attempt text; sending a
contact request and saving the profile are refused offline); a fresh
`wallet` mark refuses the unlock; no horizontal scroll at 390 and 320 px on
any screen; the Lock in More locks the wallet and Messages. The Home name entry
stays visible and disabled offline, resets on lock/reopen, and the real save /
delete flows show only their appropriate password controls with confirmation.
NOT covered: every node WebSocket is closed by the test, so Messages opens
only locally, initially for an unsaved wallet with no history (the save/delete
checks follow) — no contact, no conversation, no request: the composer's and the requests' offline
refusals, kept history and Contacts are not reached; whether the failed
attempt was already reported is not asserted; sending, receiving, requests
and profile editing need a live node.
Not verified: nothing in this section has been run in a browser yet.

## Remove a contact and the address book (unreleased)

Operator 2026-10-03: contacts can be added and removed in Contacts; when
sending, an address book like the DNA Connect app's — for every network the
wallet sends on, not only NODUS.

**Remove a contact (Nodus Connect, Contacts tab).** Each contact has "Remove
contact"; the first press asks ("Remove this contact from this device? …"),
"Confirm: remove this contact" removes it, "Keep" cancels. What happens
(`src/connect/ui/messages.js` removeContactAction, `text.js` removeContact):
- The contact leaves the list on THIS device; its conversation is no longer
  shown and its messages are no longer checked.
- **Messages are kept** on this device (hidden), and so are the ACK values
  (no second delivery confirmation for messages already confirmed). If the
  person becomes a contact again (a request accepted either way) the history
  is there again. The kept profile row index, the chain name and the
  message-check time of that contact are dropped (the app drops its key cache
  on removal too, `dna_engine_contacts.c:253`).
- **The own contact list on the network is NOT changed.** The core only adds
  to it — `nc_contactlist_add` is merge-only by design (`connect/nc_core.h`,
  "MERGE ONLY, never fewer entries") and there is no export that writes a
  shorter list. So other devices and the DNA Connect app keep listing the
  person, and this device must not take them back from that list: the removed
  IDs are kept in the history state (`state.removed`, `src/connect/store.js`;
  saved wallet only — an unsaved wallet forgets the removal on lock, and the
  network list brings the contact back at the next open). Publishing a
  removal needs a C change in `web-wallet/connect/` (an export that reads the
  list in the same call, drops exactly the named IDs and writes it with
  `nc_contactlist_build`, like the app's `messenger_sync_contacts_to_dht`) —
  not made here.
- The removed person can send a new request; it shows under Requests.
Adding a contact is unchanged: Add contact in the Contacts bar (and on Chats).

**Address book (wallet page and Nodus Connect, Wallet screen).** A panel
"Address book" (section link and, in Nodus Connect, More → Address book)
lists saved recipients `{ label, network, address }` — one entry per network
and address (the same address on two networks is two entries) — with Edit and
Delete (asks to confirm), and a form Name / Network / Address. Rules
(`src/address-book.js`, pure; `test/address-book.test.js`):
- Name: required, trimmed, at most 48 characters, no line breaks, no
  invisible or direction-changing characters, no mixed alphabets — the vault
  name rule (`src/vaults/core.js vaultLabel`, `connect/ui/text.js
  inspectUntrusted`). It is the user's own text, shown through `textContent`.
- Address: checked by that network's own check, the ones the send path uses
  (`src/app.js` ADDRESS_CHECKS): Ethereum and BNB Smart Chain
  `isRecipientAddress` + `getAddress` (a wrong mixed-case checksum is refused;
  the checksummed form is saved), Solana and TRON `isRecipientAddress`, NODUS
  `nodusRecipient` (128 hex, saved lower-case), Cellframe
  `validateCellframeAddress` (structural only — Base58, 100–110 characters; no
  checksum check exists in this tree). Cellframe entries can be saved, but
  Cellframe sending is not available, so they are never offered. Ixios is not
  in the list.
- At most 200 entries; shown by name (letter case ignored), then network,
  then address.
- **Send form:** under the recipient field, "Or choose a saved recipient"
  lists the entries of the selected network only (on Nodus Connect, also the
  contacts for NODUS: a contact's ID is its NODUS address — `core.js` refuses
  an identity whose fingerprint differs from the NODUS client's — labelled by
  chain name or short ID, never a profile name). A choice only fills the
  recipient field; the send is checked and reviewed exactly as if the address
  had been typed. The wallet's own address is not offered.
- **After a plain send** (not staking, a name registration or a claim), if
  the recipient is not saved: "… is not in your address book" with "Save this
  address", which fills the form (network and address fixed by the send; a
  chain name the send went to is the suggested name).
- **Storage** (decision `2026-10-02-device-cache-only-when-saved.md`): with
  a SAVED wallet, encrypted in `localStorage['nodus.addressbook.v1']` — the
  same envelope as the saved balances (AES-256-GCM, random 12-byte IV, header
  as additional data) under its own key (HKDF info
  `nodus.wallet.addressbook.v1`, `src/activity-storage.js`
  serializeAddressBook / parseAddressBook); read back and checked again at
  unlock. An unsaved wallet keeps it in memory until lock (the panel says so);
  saving the wallet saves it. A saved book that does not authenticate is not
  shown ("could not be read; saving an address replaces it") and is left as it
  is until an address is saved. A failed write is reported, not hidden.
  Deleting the saved wallet deletes it. Per origin: the wallet site and the
  Nodus Connect site have separate address books (decision
  `2026-10-01-connect-own-origin.md`). Not synced to other devices, and not
  shared with the DNA Connect app's address book.
- Extension question `recipients({ network })` (`src/wallet-extensions.js`
  `gather`): how Messages offers contacts; every address is checked by the
  wallet again before it is shown.

Tests: `test/address-book.test.js` (`npm test`) — names, per-network
address checks, add / edit / delete / duplicates / limit / order, the stored
list re-check, the encrypted record (own key, vault id bound, tamper
refused), and contact removal (not merged back from the network list, cleared
when added again, the saved state's `removed` field). Not verified: nothing
in this section has been run in a browser yet; `test/connect-smoke.js` does
not reach Contacts (Messages opens there only locally, with no contact).

## Validator delegator count (node side only, unreleased)

The node's validator list reply now carries each validator's delegator count
(`dlg`, of the chain's 2048-per-validator cap) and the shared client decodes
it (`nodus_dnac_validator_list_entry_t.has_delegator_count` /
`delegator_count`); at this section's date the wallet did not show it; it now does
(`nsw_val_delegators` in `crypto/nodus-send-wasm.c`, read by `src/nodus/send-module.js`
and shown as slots/maximum in `src/app.js`).

## Smart contracts — the Nodus EVM domain (unreleased, wired, not run in a browser)

Design: `docs/plans/2026-10-04-nodus-evm-chain-integration-design.md` rev 3 §2
(envelope = `[CORE EVMFUND leg, op 9]` + `[EVM leg, domain 2, ops 1 CALL /
2 CREATE / 3 DEPOSIT / 4 WITHDRAW / 5 REDEEM]`; the EVM sender is
SHA3-512(ML-DSA-87 public key)[0..32]; the fee is a CORE-funded DECLARED
ceiling), §5 (1 raw unit = 10^10 wei; withdrawal tickets), §7 (receipt
encoding), §16 (wallet), §18 (the read RPC). Decisions
`2026-10-04-nodus-evm-kurultay-k1.md` (operator 1, 3, 4) and
`2026-10-04-nodus-evm-kurultay-k2-summary.md` (operator 2: one pending EVM
transaction per sender — the SDK waits for inclusion before it builds the
next).

**The panel is wired:** `NODUS_EVM_NETWORK` in `src/nodus/send-module.js`
carries the EVM ruleset identity, the module exports `evmBuild` and
`evmQuery`, and the nodus client has the §18 requests
(`nodus/src/client/nodus_client.c` `nodus_client_evm_*`). The panel is shown
when the connected node's `dnac_ruleset_info` names the EVM generation (the
`EVM_ACTIVE` vote) — on a chain without it, it stays hidden. **It has not
been run in a browser** — every statement below is from the code and the
Node tests, not from a page.

What exists:

- **Call bytes** — `../shared/dnac/evm_call_wire.{h,c}`: encode + strict
  decode of the five EVM ops (big-endian, exact length, trailing bytes
  refused, CREATE initcode ≤ 49 152) — the same byte strings the node's
  `nodus_witness_rt_evm.c rtevm_decode` accepts — and of the CORE EVMFUND
  call `ver ‖ role ‖ in_count ‖ nullifiers ascending ‖ out_count ‖ 232-byte
  change`. The node decodes CORE op 9 with this same codec
  (`nodus/src/witness/nodus_witness_rt_native.c` `rtn_evmfund_parse` →
  `dna_evmfund_decode`); roles FEE 1, DEPOSIT 2, RELEASE 3.
- **Build + sign** — `crypto/nodus-send-wasm.c` "SMART CONTRACTS":
  `nsw_evm_call / _create / _deposit / _withdraw / _redeem` on the staking
  builder's path (listed coins, ascending by nullifier until lock + fee,
  deterministic change seed, one key signs both legs with
  `nodus_v2_env_sign_one_key`, read-back of both legs before anything is
  kept) — since Nodus EVM Faz 4 through the shared builder
  `nodus/src/client/nodus_v2_evm.c` (nodus-cli `evm` uses the same).
  Units (`nodus_v2_evm.h` "UNITS"): the static units of both legs
  (`dna_meter_plan_build_ex`, the EVM leg streamed) + the funding leg's
  reads (in_count + 1 for FEE, + 2 for DEPOSIT / RELEASE) + for CALL/CREATE
  `gas_limit × w_gas + FAIL_RESERVE`, for a bridge op its two reads; `0` =
  that minimum plus, for CALL/CREATE, the read units the node's
  `evm_estimate` implies (`ue − ref`, checked below); an explicit ceiling
  below the minimum is refused. Fee = max(floor, units × gas price). The
  leg declarations: the funding leg EXACT from its shape
  (`nodus_v2_evm_fund_decl`), a CALL/CREATE leg 256 / 65 536 by default,
  a bridge leg EXACT (`nodus_v2_evm_bridge_decl`: 2 effects, 468 or 352
  bytes).
  The node's `evm_estimate` answer (one node's) is REFUSED, never clamped,
  when malformed (red-team 1 F9): `ue` below the reference shape's units,
  or read units `ue − ref` above `(EVM_READS_BASE + 2 × access-list keys) ×
  w_read` (`nsw_evm_core`); `gu > ge` or `ge` above the 30 000 000 cap
  (`src/evm/contract.js`). A built fee above the local bound
  `EVM_MAX_FEE_RAW` (50 NODUS — a placeholder; ≈ 36 NODUS is a full-cap call
  at the genesis price of 121 raw / unit) is refused before review, because
  both the units and the gas price come from the node.
  **Offline** (0.1.65): `nsw_evm_offline_build(gen, op, chain, tip,
  gas_price, evm_ver, evm_hash, to, value, gas, nonce, amount, dest, ticket,
  units, expiry)` — no node; the identity from `nsw_seed_buf`, every network
  fact given, `gen` ≥ `NODUS_RT_GEN_EVM` (its pinned policy weighs CORE op
  9; no test op weight in the shipped module), the EVM identity equal to the
  compiled one or refused, expiry exactly tip + 90; the same `nsw_evm_core`
  and read-back. Fields per op: CALL to / value / gas / nonce; CREATE value
  / gas / nonce; DEPOSIT amount / nonce; WITHDRAW amount / nonce / dest;
  REDEEM ticket / amount / dest — every other field absent (`""` / `"0"`).
  JS: `send-module.js` `evmBuildOffline`.
  A deployment's address is computed from the SIGNED envelope's sender and
  nonce (`nsw_evm_built_created`, the shared rule
  `nodus/src/client/nodus_v2_evm.c nodus_v2_evm_create_address` = the
  engine's `evm_compute_contract_address` in 32-byte mode) and compared
  with the receipt's `cr`.
- **SDK** — `src/evm/`: `address.js` (32-byte addresses, the 64-digit
  EIP-55 checksum of the Nodus solc, 20-byte addresses refused, the ticket
  system address), `abi.js` (Solidity ABI with `address` = the full word,
  strict decoding, selectors, event topics, revert reasons), `units.js`
  (raw ↔ wei, 18 decimals), `rpc.js` (the §18 reply checks and the §7
  receipt digest re-computed from the fields), `contract.js` (`EvmAccount`:
  nonce from `evm_account`, one pending transaction at a time, receipt
  polling 2 s ×1.5 up to 15 s until the receipt or the expiry block;
  `Contract`: read, estimate, write, deploy, log decoding).
- **Client** — `src/nodus/client.js`: `evmBuild` (group EVM_BUILD_OPS) and
  one method per §18 query over the module's `evmQuery({ method, args })`
  (group EVM_QUERY_OPS) — arguments checked and tagged, replies checked.
- **Panel** — `src/evm/ui.js` (wallet extension, `src/main.js`): the
  smart-contract address and balance, move NODUS in / back (the recipient
  defaults to this wallet's own address), withdrawal tickets + collect,
  open a contract (address + ABI: read and write functions) or deploy one
  (bytecode + ABI), a review dialog filled from the module's read-back
  (destination, value, fee ceiling, resource ceiling, chain id), and each
  transaction's outcome: done / ran but failed (fee charged) / not included
  (nothing charged), the inclusion block (a receipt's `h`, design §18
  rev 5), gas used, events, new contract address — every receipt line is
  labelled as reported by the connected node (its digest matches its
  fields; binding it to the chain's `LastResultsHash` is not implemented).
  The extension receives with `nodusReady` (`src/app.js`):
  `lockedInputs()` (coins of pending NODUS sends are never offered),
  `evmRecord(details, { title, amount })` and `evmPending()`.
- **Activity + the one-pending reservation (red-team 1 F8).** Confirming
  writes the transaction's Activity row — the same NODUS row a send writes
  (intent id, expiry block, first scanned block, input coins), so
  `lockedInputs` holds its coins against every other send — and saves it
  BEFORE the envelope leaves the browser; if it cannot be saved nothing is
  sent. The row is the account's reservation: the next smart-contract
  transaction is refused while an unresolved row may be this account's
  (`evmPending`: marked `evm` in this tab; after a reload — the saved
  Activity does not keep the mark — any unresolved row to this wallet's
  own address, which over-matches self-transfers and name registrations).
  A submission whose outcome is uncertain, and a receipt-polling error, do
  NOT release it: only a receipt, the chain passing the expiry block, or
  the Activity tracker resolving the row does. Restored with the saved
  Activity on unlock, before the panel opens.

Missing before anyone can use it:

- A browser run: nothing here has been run in a browser.

(`src/nodus/send-module.js` reads `nsw_evm_built_created` into
`decoded.created` since `b50b9c9a` — `send-module.js` `evmBuild`, exported by
`scripts/build-nodus-send-wasm.sh`; a deployment's receipt address is then
checked against it (`createdCheck`). "as reported by the node; not checked"
remains only for a receipt `cr` with no locally computed address,
`src/evm/ui.js:430`.)

Tests (written; how they can lie is in each file's header):
`test/evm-units.test.js`, `test/evm-address.test.js` (checksums against the
Nodus solc's own diagnostics), `test/evm-abi.test.js` (selectors / topics
against `solc --hashes` of `test/fixtures/evm-sample.sol`, encodings against
ethers 6 with `address` as `uint256`), `test/evm-client.test.js` (§18
argument tagging, reply checks, §7 digest assembled independently, the
one-pending queue — on the TEST-ONLY mock module),
`test/evm-call-wire-wasm.test.js` (the C codec and an offline DEPOSIT build
through the parity wasm — skipped without `NODUS_SEND_PARITY_OUT`; a skip is
not a pass). Red-team 1 (F8–F11) added: the ABI decode budgets with
aliased-offset bombs and the parse-time type bounds (`evm-abi.test.js`);
the record-before-submit order, the row shape `lockedInputs` holds, the
reservation kept on a refused submission / a polling error / a restored
row, the malformed-estimate and fee-limit refusals, `createdCheck`
(`evm-client.test.js`); the CREATE-address rule against the engine's oracle
vectors read from `shared/evm/tests/addr32_vectors.h`, an offline CREATE's
`nsw_evm_built_created`, and the offline CALL estimate bounds
(`evm-call-wire-wasm.test.js`, parity — skipped without
`NODUS_SEND_PARITY_OUT`). The shipped offline build (0.1.65,
`evm-call-wire-wasm.test.js`, skipped without `NODUS_SEND_PARITY_OUT` and
`NODUS_SEND_VECTOR_BIN`): at the real EVM generation and the compiled EVM
identity, for DEPOSIT, WITHDRAW, CALL (data + an access-list entry), CREATE
and REDEEM the TEST wasm and the native vector build the same envelope and
read-back byte for byte, the shipped wasm the same intent_id with a
different wire_id; `evmBuildOffline` on the shipped build gives the native
intent_id and fields; the refusals (generation, EVM identity, expiry, a
foreign field, unknown op, data on a transfer) build nothing and the seed
buffer is wiped. Inputs synthetic: the builds agree with each other; no
node accepts anything here. Vectors: `test/fixtures/evm-solc-vectors.json` (generator line
inside).
