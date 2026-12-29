// Loader and call discipline for the NODUS send module — package (c3) of
// docs/plans/2026-09-25-web-wallet-nodus-send-design.md (§0a.3 "(d)", §1.5).
// The module itself (C→WASM: nodus tier-2 client + SPEND builder) is NOT built
// yet; src/nodus/send-module.js is its registration point and holds `null`
// until (c3) lands, so nothing in this file runs on the live site today.
//
// MODULE CONTRACT — what (c3)'s JS glue must return from its factory:
//
//   factory() -> Promise<module>, where module has
//
//   Asynchronous operations (may suspend inside the module through Asyncify;
//   this client never has two of them running at once, see "queue" below):
//     unlock({ seed })           seed: Uint8Array(32), the ML-DSA-87 signing
//                                seed (src/nodus/derive.js nodusSigningSeed).
//                                The glue copies it into module memory, builds
//                                the identity, opens the tier-2 session over
//                                wss:// and checks the chain id pinned in its
//                                own build. Resolves { fingerprint: 128 lower-
//                                case hex, chainId: 64 lowercase hex }.
//     identify({ seed }) / connectNetwork()
//                                OPTIONAL (local-first open): the same
//                                unlock in two steps. identify builds the
//                                identity only — no session, nothing sent —
//                                and resolves like unlock; connectNetwork
//                                opens the session and checks the chain id.
//                                A connectNetwork failure may be retried;
//                                one whose error has `final: true` (the node
//                                serves another chain) may not. A module
//                                without both still unlocks (unlock()); this
//                                client then refuses identify().
//     balance()                  Own native-token balance (dnac_balance).
//                                Resolves { total, spendable } — raw-unit
//                                decimal integer strings (1 NODUS = 10^8).
//                                Must reject on any read error, never resolve 0.
//                                OPTIONAL `tokens: [{ tokenId, total,
//                                spendable }]` — one row per pinned token
//                                (TOKEN_OPS below), raw units of that token.
//     list()                   Own coins (dnac_utxo). Resolves { tip, coins:
//                                [{ nullifier: 128 hex, amount }], truncated }
//                                — tip and amounts raw decimal strings; tip is
//                                the block_height the node reported ("0" is
//                                passed through, the wallet refuses it).
//                                `coins` are the NATIVE coins only. OPTIONAL
//                                `tokenCoins: [{ nullifier, amount, tokenId }]`
//                                (pinned tokens' coins) and `tokens: [{
//                                tokenId, listed, truncated }]` (TOKEN_OPS).
//     buildAndSign({ to, tokenId, amount, expiryHeight, coins, expiryBase?, gasPrice? })
//                                (stakeBuild, hf6Build, nameBuild and evmBuild
//                                take `expiryBase` and `gasPrice` too: the
//                                verified height the expiry counts from and
//                                the proven price of a gas unit, decimal
//                                text; a build whose node reports another
//                                price fails with `error.gasMismatch`.)
//                                `tokenId` is REQUIRED: the explicit all-zero
//                                id (128 zeros) = NODUS; anything else is
//                                refused (a pinned token goes through
//                                tokenBuildAndSign). Builds and signs one CORE SPEND envelope from
//                                the candidate `coins` only (the wallet has
//                                already removed coins locked by pending sends).
//                                Resolves { envelope: Uint8Array, intentId: 128
//                                hex, decoded: { recipient, amount, fee, change,
//                                expiryHeight, chainId, inputs: [nullifier] } }
//                                where `decoded` is read back FROM THE ENVELOPE
//                                BYTES, never echoed from the request (G1).
//     submit({ envelope })       dnac_spend. Resolves { accepted: boolean,
//                                message?: string } (mempool CheckTx only).
//     scanConfirm({ intentId, fromHeight, toHeight })
//                                dnac_v3_block scan for an applied element with
//                                this intent_id. Resolves { tip, found,
//                                height? } (raw decimal strings); `found:
//                                false` must mean every block from fromHeight
//                                to min(tip, toHeight) was read and none holds
//                                it (a partial read rejects instead).
//                                The same scan also finds an applied genesis
//                                claim whose created coin has this id (a
//                                claim's tracking id is that coin id).
//     claimStatus() / claimBuild() / claimSubmit({ bytes })
//                                OPTIONAL (0.1.26, genesis claim — shapes in
//                                src/nodus/send-module.js). A module without
//                                all three still unlocks; this client then
//                                answers every claim call "not available".
//     validators() / delegations() / stakeBuild({ ... }) + stakingRules
//                                OPTIONAL (0.1.29, staking — shapes in
//                                src/nodus/send-module.js), same rule.
//     consentCheck({ ... }) / hf6Build({ ... }) / storageByOwner() /
//     hf6Bonds() + hf6Rules (+ hf6Timing, optional)
//                                OPTIONAL (HF-6 screens: become a witness, a
//                                storage node, leave storage, stop being a
//                                witness — shapes in
//                                src/nodus/send-module.js;
//                                design docs/plans/2026-10-12-connect-hf6-
//                                screens-design.md), their own group, same
//                                rule. consentCheck is SYNCHRONOUS and pure
//                                in the module (no network, never reaches
//                                emscripten_sleep): this client runs it at
//                                once, outside the queue, once identified.
//                                hf6Build envelopes are submitted with
//                                submit().
//     connect(run) / connectSync(run)
//                                OPTIONAL (NC-4b, Messages — shapes in
//                                src/nodus/send-module.js), same rule. The
//                                Messages exports live in THIS module and use
//                                its session: connect() is queued like every
//                                other operation; connectSync() never
//                                suspends.
//     rulesetInfo()              HF-4: dnac_ruleset_info. Resolves { tip,
//                                generation, gen2Height } (decimal strings):
//                                the pinned rule-set generation whose tuple
//                                equals the node's answer, the answer's tip
//                                and "H" (0 = no switch committed). Must
//                                reject for an older node or an unknown
//                                generation ("this page is out of date").
//                                REQUIRED: without it nothing is built.
//     rulesetCompat()            OPTIONAL (update notice, design
//                                2026-10-20-update-required-warning §1 B —
//                                shape in src/nodus/send-module.js): the
//                                module's compatibility with the node's
//                                dnac_ruleset_info answer, also when it
//                                carries no matching generation. A module
//                                without it still unlocks; the page then
//                                shows no notice (builds are gated by
//                                rulesetInfo as before).
//     nameLookup({ name }) / nameOf({ owner }) / profileAddress({ owner, field })
//                                OPTIONAL (HF-4, chain names — shapes in
//                                src/nodus/send-module.js), same rule as
//                                the claim operations.
//     namePrices() / nameBuild({ name, expiryHeight, coins })
//                                OPTIONAL (HF-4, chain-name registration —
//                                shapes in src/nodus/send-module.js), its
//                                own group: a module without both still
//                                unlocks and still resolves names; this
//                                client then answers "registering is not
//                                available". The registration envelope is
//                                submitted with submit().
//     vaultCreate / vaultOpen / vaultBalance / vaultCoins / vaultHistory /
//     vaultPropose / vaultReview / vaultApprove / vaultSubmit
//                                OPTIONAL (shared vaults, general multisig —
//                                shapes in src/nodus/send-module.js), its own
//                                group, same rule as the claim operations.
//                                vaultCoins / vaultHistory are the node's
//                                MEMBER query (dnac_msig_utxo /
//                                dnac_msig_addr_history, 0.1.82); a node
//                                without it rejects with an Error whose
//                                `code` is 'unsupported'. This client checks
//                                the history page like addrHistory's
//                                (parseAddrHistory).
//     evmBuild({ op, ... })      OPTIONAL (smart contracts, the EVM domain —
//                                shapes in src/nodus/send-module.js "SMART
//                                CONTRACTS"), its own group: builds and signs
//                                one [CORE EVMFUND] + [EVM op] envelope
//                                (design docs/plans/2026-10-04-nodus-evm-chain-
//                                integration-design.md rev 3 §2), submitted
//                                with submit().
//     evmQuery({ method, args }) OPTIONAL (smart contracts, design §18): one
//                                read RPC on this session. `method` is one of
//                                EVM_QUERY_METHODS; `args` maps each CBOR key
//                                to a tagged value ['b', lowercase hex] (byte
//                                string) or ['u', decimal] (unsigned). Resolves
//                                the node's reply map decoded into plain JS
//                                (uint -> decimal string, bstr -> lowercase
//                                hex, bool, array, map -> object); this client
//                                checks it (src/evm/rpc.js). The module's
//                                nsw_evm_query over the nodus client's
//                                nodus_client_dnac_query_raw (Nodus EVM Faz 4).
//     addrHistory({ before?, limit })
//                                OPTIONAL (0.1.78, account history — shape
//                                in src/nodus/send-module.js), its own group:
//                                one dnac_addr_history page of THIS wallet's
//                                address (the module asks for its own
//                                session's fingerprint; the node answers
//                                nobody else's). This client checks the page
//                                (src/nodus/history.js parseAddrHistory) and
//                                resolves { enabled, fromHeight, entries }.
//                                A module without it still unlocks; Activity
//                                then shows this tab's records only.
//     evmGeneration              number — REQUIRED beside evmBuild /
//                                evmQuery: the rule-set generation that
//                                carries the EVM (nodus_witness_runtime.h
//                                NODUS_RT_GEN_EVM). Once the session is open
//                                (unlock, or connectNetwork's success) this
//                                client asks rulesetInfo(); a node whose generation
//                                is below it has not voted the EVM in, and
//                                neither group is offered (the panel stays
//                                hidden) for this session.
//     serverFingerprint()      OPTIONAL: the key hash (128 hex) of the node the
//                                session is connected to now, '' when none;
//                                the client's serverFingerprint() hands it on
//                                while the client is 'ready'.
//     tick()                   Keepalive ping (the thread-less stand-in for
//                                nodus_client.c's 60 s read-thread ping; the
//                                server drops an idle session at 180 s).
//
//   Synchronous exports (MUST NOT reach emscripten_sleep: they are called while
//   another export may be suspended, and a second suspension would corrupt the
//   single Asyncify currData — emsdk libasync.js `currData`):
//     cancel()                   Sets the C-level cancel flag; a suspended call
//                                returns at its next wake-up.
//     lock()                     Closes the WebSocket / tier-2 session.
//     release()                  Drops the instance so that no pending wake-up
//                                resumes compiled code (Emscripten: set ABORT —
//                                libasync.js handleSleep's wake-up callback
//                                returns early when ABORT is set).
//     memory                     The module's WebAssembly.Memory.
//
// Amounts and heights cross the boundary only as decimal integer strings of raw
// units; the wallet converts them with BigInt (never Number).
//
// LOCK ORDER (§1.5): stop the queue -> cancel() -> lock() (WebSocket closed) ->
// zero the whole linear memory (src/nodus/derive.js deriveNodusAddress pattern)
// -> release(). Each step runs even if an earlier one throws, so a failing
// export can never skip the wipe.
//
// OPERATION QUEUE: one module call runs at a time (a running call is never
// interrupted); every queued call has a class, fixed when it is queued.
//   user   — a call made through a flow view (see userFlow), the keepalive
//            tick and the resume check's tick, and siteSignMessage;
//   other  — everything else (Messages, the connection steps, the pollers).
// The next call is the oldest waiting user call; only when none waits and no
// user flow is open, the oldest waiting other call; otherwise none. Within a
// class the order is the order of queuing. No options object can set a class.
//   userFlow(work)             Opens a lease (a user flow), calls work(view)
//                                synchronously and closes the lease when work
//                                settles, before userFlow's own promise
//                                settles; resolves with work's value, rejects
//                                with work's error. While a lease is open no
//                                other-class call starts, so the steps of one
//                                user action run with no background call
//                                between them. The view has the client's
//                                operations (each one user class) and
//                                userFlow, lock and the getters, but not
//                                unlock, identify, connectNetwork or
//                                checkLiveness. A call through a view whose
//                                flow has ended is still user class. Every
//                                queue call inside a flow must go through its
//                                view: an other-class call made inside the
//                                lease never starts while the lease is open.
//                                lock() clears every lease.
// KEEPALIVE: at most one tick is queued or running, whether the 60 s timer or
// the resume check queued it; it is user class and opens no lease.
// DEBUG LINES: every entry that starts writes `nodus-queue start op= class=
// waited= flows=` (waited: ms since it was queued; flows: open leases) and,
// when its module call has settled, `nodus-queue end op= class= ms= outcome=`
// (outcome ok, or error with code and name); never an argument.
import { debugLog, errorFields, stopwatch } from '../debug-log.js';
import { parseAccount, parseCode, parseStorage, parseCall, parseEstimate, parseReceipt, parseLogs, parseTicket } from '../evm/rpc.js';
import { parseAddrHistory, NODUS_HISTORY_LIMIT, NODUS_HISTORY_MAX_LIMIT } from './history.js';

const HEX128 = /^[0-9a-f]{128}$/, HEX64 = /^[0-9a-f]{64}$/;
export const NODUS_TICK_MS = 60000;
const ASYNC_OPS = ['unlock', 'balance', 'list', 'buildAndSign', 'submit', 'scanConfirm', 'tick', 'rulesetInfo'];
const SYNC_OPS = ['cancel', 'lock', 'release'];
const CLAIM_OPS = ['claimStatus', 'claimBuild', 'claimSubmit'];
// OPTIONAL (0.1.29, staking — shapes in src/nodus/send-module.js): a module
// without all three (and its `stakingRules`) still unlocks; this client then
// answers every staking call "not available". Staking envelopes are
// submitted with submit().
const STAKE_OPS = ['validators', 'delegations', 'stakeBuild'];
// OPTIONAL (HF-6 screens — shapes in src/nodus/send-module.js): a module
// without all four (and a valid `hf6Rules`) still unlocks; this client then
// answers every HF-6 call "not available". consentCheck never waits (see the
// contract above); hf6Build, storageByOwner and hf6Bonds (the two role bonds
// the node reports — chain parameters, BUGS W-20; a module without it would
// show compiled values, so it is part of the group) are queued like every
// other operation.
const HF6_OPS = ['consentCheck', 'hf6Build', 'storageByOwner', 'hf6Bonds'];
// OPTIONAL (NC-4b, Messages — shapes in src/nodus/send-module.js):
// connect(run) is an asynchronous operation of THIS queue (the Messages
// exports share the module, its one session and its one Asyncify state);
// connectSync(run) never reaches emscripten_sleep. A module without both
// still unlocks; this client then answers "Messages is not available".
// src/connect/core.js is the only caller.
const CONNECT_OPS = ['connect', 'connectSync'];
// OPTIONAL (HF-4, chain names — shapes in src/nodus/send-module.js): a
// module without all three still unlocks; this client then answers every
// name call "not available" (a name never resolves to anything).
const NAME_OPS = ['nameLookup', 'nameOf', 'profileAddress'];
// OPTIONAL (HF-4, chain-name registration — shapes in
// src/nodus/send-module.js): a group of its own, so a module that resolves
// names but cannot register keeps send-to-name. Registering also needs the
// name lookups above (the availability check).
const NAME_REG_OPS = ['namePrices', 'nameBuild'];
// OPTIONAL (shared vaults, general multisig — shapes in
// src/nodus/send-module.js "SHARED VAULTS"): a module without all of them
// still unlocks; this client then answers "Shared vaults are not available".
// (0.1.82: vaultScan, the block reading, is gone — vaultCoins and
// vaultHistory read the node's member query instead; a module still
// offering vaultScan and not these is a module without shared vaults.)
const VAULT_OPS = ['vaultCreate', 'vaultOpen', 'vaultBalance', 'vaultCoins', 'vaultHistory', 'vaultPropose', 'vaultReview', 'vaultApprove', 'vaultSubmit'];
// OPTIONAL (smart contracts): building / signing, and the §18 reads, each a
// group of its own — a module that can build but not read (or the reverse)
// offers only what it has.
const EVM_BUILD_OPS = ['evmBuild'];
const EVM_QUERY_OPS = ['evmQuery'];
// OPTIONAL (0.1.78, account history — shape in src/nodus/send-module.js): a
// module without it still unlocks; this client then answers "not available"
// and Activity shows this tab's own records only.
const ADDR_HISTORY_OPS = ['addrHistory'];
// OPTIONAL (update notice — shape in src/nodus/send-module.js): a module
// without it still unlocks; this client then answers "not available" and
// the page shows no update notice (src/nodus/update-notice.js).
const COMPAT_OPS = ['rulesetCompat'];
// OPTIONAL (pinned tokens — design docs/plans/2026-10-22-connect-native-
// tokens-design.md §6; shapes in src/nodus/send-module.js): a module without
// both still unlocks and still sends NODUS; this client then answers "tokens
// are not available" and the wallet shows no token. tokenPins is
// synchronous (it reads statics: never reaches emscripten_sleep),
// tokenBuildAndSign is queued like buildAndSign.
const TOKEN_OPS = ['tokenPins', 'tokenBuildAndSign'];
// OPTIONAL (package W2, plan 6.4 points 5 and 6, 6.8, 9.1 — shapes in src/nodus/send-module.js): a proof carried as
// received, the kept signed bytes of a payment (sent again by intent id only) and the second session. A module
// without all of them still unlocks and sends; this client then answers "not available" and the wallet frees no
// coin and calls no payment expired (src/nodus/coin-proofs.js).
const PROOF_OPS = ['stateProof', 'resend', 'keptHas', 'keptDrop', 'secondOpen', 'secondClose', 'secondUse'];
// QUESTIONS ONLY A NODE THE WALLET CAME WITH MAY ANSWER (docs/plans/approved/2026-12-29-wallet-node-list.md section 9, the rows
// "not changed", and 6.8 use 2): nothing proves these answers, so they are asked at an entry node. While the main session is at a
// learned node, the call goes to an entry node over the second session (atEntry below); the builds that read the same values
// (bonds, name prices, the witness list) go with them. Every other call asks the main session, unless the caller passes
// `{ entry: true }` (a name or a height no proof could be had for).
const ENTRY_OPS = new Set(['claimStatus', 'claimBuild', 'claimSubmit', 'validators', 'delegations', 'stakeBuild', 'storageByOwner', 'hf6Bonds',
  'hf6Build', 'namePrices', 'nameBuild', 'vaultBalance', 'vaultCoins', 'vaultHistory', 'vaultPropose', 'vaultReview', 'vaultApprove', 'vaultSubmit', 'evmQuery']);
// Those that send: never repeated by themselves when the session moved while they ran.
const ENTRY_ONCE = new Set(['claimSubmit', 'vaultSubmit']);
const ENTRY_TRIES = 3;               // how many entry nodes are dialled for one question
export const SECOND_IDLE_MS = 20_000; // the second session stays open this long after a question to an entry node
export const ENTRY_UNREACHABLE_TEXT = 'Only a node this wallet came with may answer this, and none of them answers right now. Try again later.';
const U32_DEC = /^(0|[1-9]\d{0,9})$/;
// A page request, checked: `limit` 1..NODUS_HISTORY_MAX_LIMIT (default
// NODUS_HISTORY_LIMIT); `before` (optional) the cursor { h, i, q } of
// nodus.h — decimal strings, i and q within u32.
function addrHistoryArgs({ before, limit = NODUS_HISTORY_LIMIT } = {}) {
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > NODUS_HISTORY_MAX_LIMIT) throw new Error('Invalid account history request.');
  if (before === undefined) return { limit };
  if (!before || typeof before !== 'object' || typeof before.h !== 'string' || !U64DEC.test(before.h) || BigInt(before.h) >= 2n ** 64n ||
      ![before.i, before.q].every(v => typeof v === 'string' && U32_DEC.test(v) && BigInt(v) < 2n ** 32n)) throw new Error('Invalid account history request.');
  return { before: { h: before.h, i: before.i, q: before.q }, limit };
}
export const EVM_QUERY_METHODS = Object.freeze(['evm_account', 'evm_code', 'evm_storage', 'evm_call', 'evm_estimate', 'evm_receipt', 'evm_logs', 'evm_ticket']);
const HEX32B = /^[0-9a-f]{64}$/, EVEN_HEX = /^([0-9a-f]{2})*$/, U64DEC = /^(0|[1-9]\d{0,19})$/;
function evmArgs(method, args) {
  const a = args || {};
  const bad = what => { throw new Error(`Invalid ${what}.`); };
  const addr = (v, what = 'address') => (typeof v === 'string' && HEX32B.test(v) ? ['b', v] : bad(what));
  const u64 = (v, what) => (typeof v === 'string' && U64DEC.test(v) && BigInt(v) < 2n ** 64n ? ['u', v] : bad(what));
  switch (method) {
    case 'evm_account': case 'evm_code': return { a: addr(a.address) };
    case 'evm_storage': return { a: addr(a.address), k: addr(a.key, 'storage key') };
    case 'evm_call': case 'evm_estimate': {
      const out = { f: addr(a.from, 'sender'), d: typeof a.data === 'string' && EVEN_HEX.test(a.data) ? ['b', a.data] : bad('call data') };
      if (a.to !== undefined) out.t = addr(a.to, 'contract address');
      if (a.value !== undefined) out.v = addr(a.value, 'value');
      if (a.gas !== undefined) out.g = u64(a.gas, 'gas limit');
      return out;
    }
    case 'evm_receipt': return { i: typeof a.intentId === 'string' && HEX128.test(a.intentId) ? ['b', a.intentId] : bad('transaction id') };
    case 'evm_logs': {
      const out = { fh: u64(a.fromHeight, 'block height'), th: u64(a.toHeight, 'block height'), lim: u64(a.limit ?? '1000', 'limit') };
      if (BigInt(out.th[1]) < BigInt(out.fh[1]) || BigInt(out.th[1]) - BigInt(out.fh[1]) >= 10000n) bad('block range (at most 10,000 blocks)');
      if (BigInt(out.lim[1]) < 1n || BigInt(out.lim[1]) > 1000n) bad('limit');
      if (a.address !== undefined) out.a = addr(a.address);
      (a.topics || []).forEach((t, i) => { if (i > 3) bad('topics'); if (t !== null && t !== undefined) out[`t${i}`] = addr(t, 'topic'); });
      // red-team 1 F4: resume where a previous reply's cursor points (send
      // the SAME range / address / topics as that request). As the C SDK
      // (nodus_client.c nodus_client_evm_logs): fh <= height <= th, index /
      // logIndex <= 2^32 (nodus.h NODUS_EVM_LOGS_CURSOR_POS_MAX).
      if (a.cursor !== undefined) {
        const c = a.cursor;
        if (!c || typeof c !== 'object' || Array.isArray(c)) bad('cursor');
        const pos = [c.height, c.index, c.logIndex].map(v => u64(v, 'cursor')[1]);
        if (BigInt(pos[0]) < BigInt(out.fh[1]) || BigInt(pos[0]) > BigInt(out.th[1]) || BigInt(pos[1]) > 2n ** 32n || BigInt(pos[2]) > 2n ** 32n) bad('cursor');
        out.c = ['U', pos];
      }
      return out;
    }
    case 'evm_ticket': return { id: typeof a.id === 'string' && HEX128.test(a.id) ? ['b', a.id] : bad('ticket') };
    default: return bad('smart-contract request');
  }
}
// OPTIONAL (local-first open): the unlock in two steps.
//
// STATES of this client:
//   idle -> 'connecting' (unlock) -> 'ready'
//   idle -> 'identifying' (identify) -> 'identified'
//        -> 'connecting' (connectNetwork) -> 'ready'
//                                         -> 'identified' (failed: retry)
//                                         -> 'error' + locked (final)
//   'ready' -> 'error' (a keepalive or a resume check failed, or the
//              module said its session is gone — NODUS_SESSION_LOST_TEXT
//              below; the caller locks it)
//   'ready' -> 'locked' (a resume check did not settle within
//              NODUS_CONNECT_BOUND_MS — checkLiveness)
//   any -> 'locked' (lock(); a failed unlock / identify locks too)
// Once the identity is known (identified, 'connecting' after it, 'ready')
// connectLocal runs the Messages exports that need only the identity;
// every other operation, connect() included, needs 'ready'. The module
// refuses every network call before its connect succeeded on its own as
// well (nodus-send-wasm.c nsw_session_ok, connect/nc_wasm.c session_ok).
const SPLIT_OPS = ['identify', 'connectNetwork'];
const RAW_RULE = /^[1-9]\d{0,19}$/;
function validRules(rules) {
  return !!rules && ['minDelegation', 'selfStake', 'commissionMaxBps', 'undelegateLockEpochs', 'epochLength', 'maxDelegators'].every(key => typeof rules[key] === 'string' && RAW_RULE.test(rules[key]) && BigInt(rules[key]) < 2n ** 64n);
}
// The HF-6 values (send-module.js hf6Rules): consentWindow raw decimal above
// 0, generation a positive integer. The bonds are not among them: they are
// chain parameters the page reads with hf6Bonds() (BUGS W-20).
const rawRuleOk = value => typeof value === 'string' && RAW_RULE.test(value) && BigInt(value) < 2n ** 64n;
function validHf6Rules(rules) {
  return !!rules && rawRuleOk(rules.consentWindow) && Number.isSafeInteger(rules.generation) && rules.generation > 0;
}
// The module's hf6Timing (minTenureBlocks, storageExitLockEpochs) is
// optional: a module without it (or with a malformed one) makes the screens
// state no height for those lines. Added to this client's hf6Rules.
// validatorUnbondEpochs (the UNSTAKE bond lock) is checked on its own, so a
// module without it keeps the other two: the "Stop being a witness" Review
// then states no block count for the lock.
function hf6TimingOf(timing) {
  if (!timing) return {};
  const out = ['minTenureBlocks', 'storageExitLockEpochs'].every(key => rawRuleOk(timing[key]))
    ? { minTenureBlocks: timing.minTenureBlocks, storageExitLockEpochs: timing.storageExitLockEpochs } : {};
  if (rawRuleOk(timing.validatorUnbondEpochs)) out.validatorUnbondEpochs = timing.validatorUnbondEpochs;
  return out;
}
const lockedError = () => new Error('Wallet is locked.');
// CONNECT WATCHDOG (operator 2026-10-07: "sometimes when I open Connect it
// stays in 'connecting'"). A connection step that never settles left the
// client in 'connecting' with nothing to retry it: the retries in src/app.js
// (RECONNECT) and src/connect/ui/standalone.js (connectLoop) run only once
// an attempt has failed. Now one attempt — identify / unlock (module load
// + identity, unlock also the session and rule-set check), or
// connectNetwork (session + rule-set check) — must settle within this bound.
// 30 s is the operator's choice (2026-10-07). An attempt takes THREE addresses
// (src/nodus/node-book.js) and the module waits at most 4 s for the connection
// and 4 s for the handshake of each (nodus-send-wasm.c NSW_CONNECT_TIMEOUT_MS),
// so three silent addresses use 24 s and a healthy attempt fits; the next
// attempt (connectNetwork again, or a new client) takes three other addresses.
// Past the bound the attempt has TIMED OUT:
// the client locks itself (lock() below: the call in flight is abandoned —
// the module serialises every call through one queue and a hung call holds
// it, so the same client cannot be tried again) and the attempt rejects
// with an error marked `timedOut: true` and `step`. The caller then starts
// a NEW client (src/app.js connectNodus / startNodusSend). Not random, and
// no clock decides anything but this one wait.
export const NODUS_CONNECT_BOUND_MS = 30000;

// SESSION LOST (web 0.1.72; operator's phone log 2026-10-07: after the screen
// was off for minutes every read failed at once, the next round said "Nodus
// connection is not ready", and the wallet never reconnected — the bar
// still said connected). The module reconnects inside its keepalive
// (nodus-send-wasm.c nsw_tick -> nodus_client_tick -> try_reconnect) and
// its tick SUCCEEDS while the session is down and being retried
// (nsw_tick returns 0 for NODUS_CLIENT_RECONNECTING), so a failed keepalive
// never reported it. What the module does report: every network export
// refuses with exactly this text when its session is not open
// (nodus-send-wasm.c nsw_session_ok: unlocked, but nodus_client_is_ready()
// false; the Messages exports through connect/nc_wasm.c session_ok, the
// same check and the same text). A 'ready' client that sees it from the
// module is no longer ready: it goes to 'error' (the caller makes a new
// client, src/app.js RECONNECT). The text WITHOUT " Try again shortly." is
// a different case (never connected, or this client's own ready() guard)
// and is not matched.
export const NODUS_SESSION_LOST_TEXT = 'Nodus connection is not ready. Try again shortly.';

// A module error marked `busy` (web 0.1.119): the node answered
// NODUS_ERR_RATE_LIMITED — nodus 0.26.1's per-session chain budget on the
// client port (nodus/docs/ARCHITECTURE.md §5 "Client port front door"),
// or the DHT's own limit, which answers with the same code. Nothing was
// forwarded, so the same request may simply be made again (Kurultay #20
// item 4: RATE_LIMITED with retry, never a fabricated answer). The flag
// comes from the module (send-module.js failure: nsw_error_busy;
// src/connect/core.js: nc_error_busy), never from the English text, which
// is NODUS_BUSY_TEXT. A user action shows the text and leaves its form as
// it was; a background read treats it as transient (no error shown; its
// next round asks again) — no retry loop or timer is added for it.
export const NODUS_BUSY_TEXT = 'The network is busy right now. Try again in a few seconds.';
export const isNodusBusy = error => error?.busy === true;

// `steps` (optional): { begin(name) -> { end(outcome, error) } } — told when
// each connection step starts and how it ended ('ok' / 'failed' /
// 'timed out'), for the session log (src/session-log.js stepLog). Step
// names: 'load', 'identify', 'unlock', 'connect', 'ruleset', 'first tick',
// 'resume check' (checkLiveness).
// A throwing logger never changes what the client does.
//
// `onState(next, why)`: every state change. `why` is given for a change to
// 'error' out of 'ready': { reason: 'keepalive' | 'resume check' |
// 'session lost', error } — for the session log only.
// `onBeforeLock()` (optional): synchronous host disposal while connectSync
// can still reach the module. Called once, including a watchdog/internal
// lock; reentrant lock calls and a throwing host cannot skip the wipe.
export function createNodusClient({ factory, onState, onBeforeLock, steps, setInterval: every = globalThis.setInterval, clearInterval: stopEvery = globalThis.clearInterval, setTimeout: after = globalThis.setTimeout, clearTimeout: stopAfter = globalThis.clearTimeout } = {}) {
  if (typeof factory !== 'function') throw new Error('The Nodus send module is not available.');
  let module, state = 'idle', stopped = false, started = false, timer, inFlight, tickQueued = false, fingerprint, chainId, claimable = false, stakeable = false, stakingRules, hf6able = false, hf6Rules, connectable = false, nameable = false, registrable = false, vaultable = false, splittable = false, connecting, evmGen = 0, evmBuildable = false, evmReadable = false, historyReadable = false, compatReadable = false, tokenable = false, proofable = false, verifier = null;
  // The connection step running now ({ name, handle }) and whether the first
  // keepalive after 'ready' is still to be logged.
  let currentStep, firstTick = false;
  let publicKey;
  // The keepalive queued or running now (its promise), and the resume check
  // running now (checkLiveness).
  let pendingTick, probing;
  // ONE operation queue: Asyncify keeps a single global currData, so a second
  // export entered while the first is suspended corrupts the first. The next
  // entry starts only after the module call itself has returned, never merely
  // when its caller gave up waiting. Two classes (user, other) and one rule:
  // the oldest waiting user entry; else, when no user flow (lease) is open,
  // the oldest waiting other entry; else none. See OPERATION QUEUE above.
  const userWaiting = [], otherWaiting = [], flows = new Set();
  let running = false, pumpQueued = false;
  // The fixed class marker of the calls that are user class without a flow (the
  // site signature, the keepalive tick). It is never in `flows`, so it opens no lease.
  const SYSTEM_FLOW = Object.freeze({});
  let locking = false, lockNotified = false;
  const waiting = new Set();
  function setState(next, why) { if (state === next) return; state = next; onState?.(next, why); }
  // A 'ready' client that has lost its session (see the callers).
  function failReady(reason, error) { if (!stopped && state === 'ready') setState('error', { reason, error }); }
  // Selection happens in a microtask after an enqueue, after an entry's end and
  // after a lease closes, never inside another entry's settle path; the rule
  // is applied at that moment, so an entry that was aborted meanwhile is gone.
  function pump() {
    if (pumpQueued) return;
    pumpQueued = true;
    queueMicrotask(() => { pumpQueued = false; startNext(); });
  }
  function startNext() {
    if (running || stopped) return;
    const entry = userWaiting.shift() ?? (flows.size === 0 ? otherWaiting.shift() : undefined);
    if (!entry) return;
    running = true;
    entry.run().finally(() => { running = false; pump(); });
  }
  // `second`: the call asks the second session (module.secondUse around this one call; nothing else runs meanwhile).
  // `onlyAt`: a node's key hash: the call runs only while the main session is at that node (the module may have redialled while the
  // call waited in the queue); otherwise it is not made and rejects with `moved: true`.
  // `local`: the call needs no session (connectLocal): disconnect() leaves it in the queue.
  function enqueue(op, args, { signal, assertCurrent, second = false, onlyAt = '', local = false } = {}, flow) {
    if (stopped || !module) return Promise.reject(lockedError());
    if (signal?.aborted) return Promise.reject(new Error('Request cancelled.'));
    const user = flow !== undefined, queue = user ? userWaiting : otherWaiting, queued = stopwatch();
    const entry = { user, local, op };
    const result = new Promise((resolve, reject) => { entry.resolve = resolve; entry.reject = reject; });
    waiting.add(entry);
    // A caller that stops waiting leaves the queue only if its call has not
    // started; a started call keeps the queue until the module returns.
    signal?.addEventListener('abort', () => {
      if (!waiting.delete(entry)) return;
      const at = queue.indexOf(entry);
      if (at >= 0) queue.splice(at, 1);
      entry.reject(new Error('Request cancelled.'));
    }, { once: true });
    entry.run = async () => {
      if (!waiting.delete(entry)) return;
      if (stopped || !module) { entry.reject(lockedError()); return; }
      inFlight = entry;
      const kind = user ? 'user' : 'other';
      let outcome = { outcome: 'ok' }, ran;
      try {
        // Written before the recheck below, so nothing sits between that
        // recheck and the module call.
        debugLog('nodus-queue', 'start', { op, class: kind, waited: queued(), flows: flows.size });
        ran = stopwatch();
        // Site approval may have waited behind a network operation. Recheck
        // its captured origin/account permission immediately before key use.
        assertCurrent?.();
        if (onlyAt !== '' && serverAt() !== onlyAt) throw Object.assign(new Error('The Nodus connection moved to another node.'), { moved: true });
        let value;
        if (second) module.secondUse(true);
        try { value = await module[op](args); }
        finally { if (second && !stopped && module) module.secondUse(false); }
        if (op === 'siteSignMessage' && (stopped || signal?.aborted)) {
          if (value instanceof Uint8Array) value.fill(0);
          throw stopped ? lockedError() : new Error('Request cancelled.');
        }
        if (stopped) throw lockedError();
        entry.resolve(value);
      } catch (error) {
        outcome = errorFields(error);
        // The module's own "session not open" refusal (NODUS_SESSION_LOST_TEXT).
        if (error?.message === NODUS_SESSION_LOST_TEXT) failReady('session lost', error);
        entry.reject(stopped ? lockedError() : error);
      }
      finally {
        if (inFlight === entry) inFlight = undefined;
        debugLog('nodus-queue', 'end', { op, class: kind, ms: ran?.(), ...outcome });
      }
    };
    queue.push(entry);
    pump();
    return result;
  }
  function ready() { if (state !== 'ready') throw new Error('Nodus connection is not ready.'); }
  // The key hash of the node the main session is at now, '' when the client is not ready or the module cannot say.
  const serverAt = () => (!stopped && module && state === 'ready' && typeof module.serverFingerprint === 'function' ? module.serverFingerprint() : '');

  // ── THE SECOND SESSION (plan 6.8) ──
  // The module has one, beside the main one. Its users take turns here: withSecond opens it to ONE node with that node's one
  // key, runs `use` with calls that go to it, and closes it. The calls are user class, whatever the caller's class is: a user
  // flow that waits for its turn would otherwise wait for a call that waits for the flow to end. For the same reason `use`
  // waits for nothing but its own calls (no light client, no other session).
  //   target    { host, port, pin, throwaway }   throwaway: a random identity instead of the wallet's
  //   use       async ({ call, stateProof, resend, connect }) -> value
  //   keep      the session stays open for SECOND_IDLE_MS, for the next question to the same node; a failed `use` closes it
  // A session that could not be opened rejects with `notOpened: true`.
  let secondTail = Promise.resolve(), secondAt = '', secondTimer;
  function endSecondTimer() { if (secondTimer !== undefined) { stopAfter(secondTimer); secondTimer = undefined; } }
  async function closeSecond() {
    endSecondTimer();
    if (secondAt === '') return;
    secondAt = '';
    try { await enqueue('secondClose', undefined, undefined, SYSTEM_FLOW); } catch { /* it ends with the module */ }
  }
  function withSecond({ host, port, pin, throwaway = false } = {}, use, { signal, keep = false } = {}, flow) {
    const as = flow ?? SYSTEM_FLOW, at = `${pin}|${host}|${port}|${throwaway === true}`;
    const run = secondTail.then(async () => {
      if (signal?.aborted) throw new Error('Request cancelled.');
      ready();
      if (!proofable) throw new Error('A second Nodus connection is not available in this wallet version.');
      endSecondTimer();
      if (secondAt !== at) {
        secondAt = '';
        try { await enqueue('secondOpen', { host, port, pin, throwaway: throwaway === true }, undefined, as); }
        catch (error) { throw stopped ? error : Object.assign(new Error(error?.message ?? 'The second Nodus connection could not be opened.'), { notOpened: true }); }
        secondAt = at;
      }
      let done = false;
      try {
        const value = await use({
          pin,
          call: (op, args) => enqueue(op, args, { signal, second: true }, as),
          connect: work => enqueue('connect', work, { signal, second: true }, as),
          stateProof: args => enqueue('stateProof', { ...args, session: 1 }, { signal }, as),
          resend: args => enqueue('resend', { ...args, session: 1 }, { signal }, as)
        });
        done = true;
        return value;
      } finally {
        if (done && keep && !stopped) {
          secondTimer = after(() => { secondTimer = undefined; secondTail = secondTail.then(() => (secondTimer === undefined ? closeSecond() : undefined)); }, SECOND_IDLE_MS);
          secondTimer?.unref?.();
        } else await closeSecond();
      }
    });
    secondTail = run.then(() => {}, () => {});
    return run;
  }

  // One question for a node the wallet came with. The main session answers when it is at one, before and after the question (the
  // module redials by itself); otherwise the second session asks up to ENTRY_TRIES of them, one after the other, until one can be
  // reached. What that node answers, a refusal too, is the answer. Without a node list (verifier.entryNodes) there is no learned
  // node either, and the main session is asked as before. With one, nothing falls back to the learned node's word.
  async function atEntry(op, args, options, flow) {
    const v = verifier, known = typeof v?.isEntry === 'function' && typeof v.entryNodes === 'function';
    if (!known) return enqueue(op, args, options, flow);
    const mine = serverAt();
    if (mine !== '' && v.isEntry(mine)) {
      try {
        const value = await enqueue(op, args, { ...options, onlyAt: mine }, flow);
        if (ENTRY_ONCE.has(op) || serverAt() === mine) return value;
      } catch (error) { if (error?.moved !== true) throw error; }     // not made: asked at an entry node below
    }
    const nodes = v.entryNodes().map(node => ({ node, order: secondAt.startsWith(`${node.pin}|`) ? -1 : Math.random() }))
      .sort((a, b) => a.order - b.order).slice(0, ENTRY_TRIES).map(({ node }) => node);
    for (const node of nodes) {
      try { return await withSecond(node, session => session.call(op, args), { signal: options?.signal, keep: true }, flow); }
      catch (error) { if (error?.notOpened !== true) throw error; }
    }
    throw new Error(ENTRY_UNREACHABLE_TEXT);
  }
  // One keepalive entry, from the timer or from the resume check: registered
  // as the queued one when it is enqueued and released when it settles. The
  // clear hangs off a handled branch, so a rejecting tick raises nothing unhandled.
  function queueTick(first) {
    const op = first ? runStep('first tick', () => enqueue('tick', undefined, undefined, SYSTEM_FLOW)) : enqueue('tick', undefined, undefined, SYSTEM_FLOW);
    tickQueued = true; pendingTick = op;
    op.then(undefined, () => {}).finally(() => { tickQueued = false; if (pendingTick === op) pendingTick = undefined; });
    return op;
  }
  function tick() {
    // One queued keepalive at most, from either path: a slow call must not pile ticks up behind it.
    if (tickQueued || state !== 'ready') return;
    const first = firstTick; firstTick = false;
    // only a client that is still ready has lost its session: a keepalive that disconnect() took out of the queue says nothing
    queueTick(first).catch(error => failReady('keepalive', error));
  }
  // RESUME CHECK (web 0.1.72; the caller runs it when the page is shown
  // again or the browser is back online — src/app.js). While a phone's
  // screen was off one read held the one queue 5.5 minutes (operator's log
  // 2026-10-07), so no keepalive ran either (the tick waits in the same
  // queue) and the server may drop a session idle for 180 s. The check runs the keepalive at once — the one already
  // queued, if any, so there is never a second — under the CONNECT
  // WATCHDOG (NODUS_CONNECT_BOUND_MS, bounded): the module's tick also
  // runs its reconnect when one is due (nsw_tick -> nodus_client_tick).
  //   failed    -> 'error' (the caller makes a new client)
  //   timed out -> the client locked itself (bounded), 'locked'
  //   ok        -> stays 'ready'. NOT a proof that the session is open: the
  //                module's tick succeeds while it is still reconnecting
  //                (NODUS_SESSION_LOST_TEXT above); the next network call
  //                then reports it.
  // Only from 'ready'; called again while one runs, the same promise.
  // Resolves 'ok' | 'failed' | 'timed out' | 'skipped', never rejects.
  function checkLiveness() {
    if (stopped || !module || state !== 'ready') return Promise.resolve('skipped');
    if (probing) return probing;
    const run = bounded(() => runStep('resume check', () => pendingTick || queueTick(false)))
      .then(() => 'ok', error => {
        if (error?.timedOut === true) return 'timed out';
        failReady('resume check', error);
        return 'failed';
      })
      .finally(() => { if (probing === run) probing = undefined; });
    probing = run;
    return run;
  }
  // One connection step, told to `steps`: its start, then its outcome ONCE
  // (a step the watchdog ended 'timed out' is not ended again by the lock's
  // rejection that follows).
  function endStep(step, outcome, error) {
    if (!step || step.done) return;
    step.done = true;
    try { step.handle?.end(outcome, error); } catch { /* the log never changes the connection */ }
  }
  async function runStep(name, work) {
    let handle;
    try { handle = steps?.begin?.(name); } catch { handle = undefined; }
    const mine = { name, handle, done: false };
    currentStep = mine;
    try {
      const value = await work();
      endStep(mine, 'ok');
      return value;
    } catch (error) {
      endStep(mine, 'failed', error);
      throw error;
    } finally { if (currentStep === mine) currentStep = undefined; }
  }
  // One attempt under the CONNECT WATCHDOG (NODUS_CONNECT_BOUND_MS above).
  // Whichever settles first wins; the timer is cleared either way. On
  // expiry the running step is logged 'timed out', the client locks itself
  // (its lock() abandons the call in flight; a late result of it is
  // discarded there — `stopped`), and the attempt rejects with the timeout
  // error — also when the lock's own rejection reaches `work` first.
  function bounded(work) {
    let watchdog, timedOut, settled = false;
    const expired = new Promise((resolve, reject) => {
      watchdog = after(() => {
        watchdog = undefined;
        // A late firing (the attempt already settled) or a locked client: nothing to do.
        if (settled || stopped) return;
        const where = currentStep?.name || 'start';
        timedOut = new Error(`The Nodus network did not answer within ${NODUS_CONNECT_BOUND_MS / 1000} seconds (step: ${where}).`);
        timedOut.timedOut = true; timedOut.step = where;
        endStep(currentStep, 'timed out', timedOut);
        lock();
        reject(timedOut);
      }, NODUS_CONNECT_BOUND_MS);
    });
    expired.catch(() => { /* answered through the race below */ });
    const attempt = (async () => work())().catch(error => { throw timedOut || error; });
    return Promise.race([attempt, expired]).finally(() => {
      settled = true;
      if (watchdog !== undefined) { stopAfter(watchdog); watchdog = undefined; }
    });
  }
  function lock() {
    if (locking) return;
    locking = true;
    try {
      if (!lockNotified) {
        lockNotified = true;
        try { onBeforeLock?.(); } catch { /* host disposal cannot prevent the module wipe */ }
      }
      stopped = true;
      if (timer !== undefined) { stopEvery(timer); timer = undefined; }
      endSecondTimer();
      // 1. Stop the queue: nothing queued will start, and nobody waits on the
      //    call in flight (its late result is discarded).
      for (const entry of waiting) entry.reject(lockedError());
      waiting.clear();
      userWaiting.length = 0; otherWaiting.length = 0; flows.clear();
      inFlight?.reject(lockedError()); inFlight = undefined;
      const current = module; module = undefined; fingerprint = undefined; chainId = undefined;
      if (current) {
        try { current.cancel(); } catch { /* the wipe below must still run */ }
        try { current.lock(); } catch { /* the wipe below must still run */ }
        try { new Uint8Array(current.memory.buffer).fill(0); } catch { /* release below must still run */ }
        try { current.release(); } catch { /* nothing left to do */ }
      }
      setState('locked');
    } finally { locking = false; }
  }
  // Refusals that touch no module: a used client (identified, ready, failed
  // or locked) stays exactly as it is. Returns the checked seed.
  function claimStart(seed, expected) {
    if (started || stopped) { if (seed instanceof Uint8Array) seed.fill(0); throw new Error('This Nodus connection was already used. Lock and reopen your wallet.'); }
    if (!(seed instanceof Uint8Array) || seed.length !== 32) { if (seed instanceof Uint8Array) seed.fill(0); throw new Error('Nodus signing seed must be 32 bytes.'); }
    if (typeof expected !== 'string' || !HEX128.test(expected)) { seed.fill(0); throw new Error('Nodus address is not available yet.'); }
    started = true;
  }
  async function load() {
    const loaded = await factory();
    if (stopped) {
      // Locked while the module was loading: it is wiped and dropped unused.
      module = loaded; lock(); throw lockedError();
    }
    if (!loaded || ![...ASYNC_OPS, ...SYNC_OPS].every(name => typeof loaded[name] === 'function') || !(loaded.memory?.buffer instanceof ArrayBuffer)) {
      module = loaded; throw new Error('The Nodus send module does not match this wallet version.');
    }
    module = loaded;
    claimable = CLAIM_OPS.every(name => typeof loaded[name] === 'function');
    stakeable = STAKE_OPS.every(name => typeof loaded[name] === 'function') && validRules(loaded.stakingRules);
    stakingRules = stakeable ? Object.freeze({ ...loaded.stakingRules }) : undefined;
    hf6able = HF6_OPS.every(name => typeof loaded[name] === 'function') && validHf6Rules(loaded.hf6Rules);
    hf6Rules = hf6able ? Object.freeze({ consentWindow: loaded.hf6Rules.consentWindow, generation: loaded.hf6Rules.generation, ...hf6TimingOf(loaded.hf6Timing) }) : undefined;
    connectable = CONNECT_OPS.every(name => typeof loaded[name] === 'function');
    nameable = NAME_OPS.every(name => typeof loaded[name] === 'function');
    registrable = nameable && NAME_REG_OPS.every(name => typeof loaded[name] === 'function');
    vaultable = VAULT_OPS.every(name => typeof loaded[name] === 'function');
    splittable = SPLIT_OPS.every(name => typeof loaded[name] === 'function');
    evmGen = Number.isSafeInteger(loaded.evmGeneration) && loaded.evmGeneration > 0 ? loaded.evmGeneration : 0;
    evmBuildable = evmGen > 0 && EVM_BUILD_OPS.every(name => typeof loaded[name] === 'function');
    evmReadable = evmGen > 0 && EVM_QUERY_OPS.every(name => typeof loaded[name] === 'function');
    historyReadable = ADDR_HISTORY_OPS.every(name => typeof loaded[name] === 'function');
    compatReadable = COMPAT_OPS.every(name => typeof loaded[name] === 'function');
    tokenable = TOKEN_OPS.every(name => typeof loaded[name] === 'function');
    proofable = PROOF_OPS.every(name => typeof loaded[name] === 'function');
  }
  // Smart contracts only where the node runs the EVM generation: a node
  // that has not voted the EVM in (or does not say) offers neither group
  // for this session — the panel stays hidden. Never fails the connection.
  // Runs once the session is open (unlock, or connectNetwork's success),
  // before the client reports 'ready'.
  async function evmGate() {
    if (!evmBuildable && !evmReadable) return;
    let active = false;
    try {
      const ri = await runStep('ruleset', () => enqueue('rulesetInfo'));
      active = typeof ri?.generation === 'string' && /^[1-9]\d{0,9}$/.test(ri.generation) && Number(ri.generation) >= evmGen;
    } catch { active = false; }
    if (stopped) throw lockedError();
    if (!active) { evmBuildable = false; evmReadable = false; }
  }
  function takeIdentity(info, expected) {
    if (!info || typeof info.fingerprint !== 'string' || !HEX128.test(info.fingerprint) || typeof info.chainId !== 'string' || !HEX64.test(info.chainId)) throw new Error('The Nodus send module returned an invalid identity.');
    // The module derives the identity from the seed on its own; it must be
    // the same address this wallet derived and shows (src/nodus/derive.js).
    if (info.fingerprint !== expected) throw new Error('The Nodus send module derived a different address. Nothing was connected.');
    fingerprint = info.fingerprint; chainId = info.chainId;
    if (info.publicKey !== undefined && (typeof info.publicKey !== 'string' || !/^[0-9a-f]{5184}$/.test(info.publicKey))) throw new Error('The Nodus send module returned an invalid public key.');
    publicKey = info.publicKey;
  }
  async function unlock({ seed, fingerprint: expected } = {}) {
    claimStart(seed, expected);
    try {
      setState('connecting');
      await bounded(async () => {
        await runStep('load', load);
        takeIdentity(await runStep('unlock', () => enqueue('unlock', { seed })), expected);
        await evmGate();
      });
      timer = every(tick, NODUS_TICK_MS);
      firstTick = true;
      setState('ready');
      return { fingerprint, chainId };
    } catch (error) {
      if (!stopped) { lock(); setState('error'); }
      throw error;
    } finally { seed.fill(0); }
  }
  // The local half of unlock: the identity, no session. Afterwards the
  // Messages exports that need only the identity run (connectLocal); the
  // network waits for connectNetwork(). A failure locks, as unlock's does.
  async function identify({ seed, fingerprint: expected } = {}) {
    claimStart(seed, expected);
    try {
      setState('identifying');
      await bounded(async () => {
        await runStep('load', load);
        if (!splittable) throw new Error('The Nodus send module does not match this wallet version.');
        takeIdentity(await runStep('identify', () => enqueue('identify', { seed })), expected);
      });
      setState('identified');
      return { fingerprint, chainId };
    } catch (error) {
      if (!stopped) { lock(); setState('error'); }
      throw error;
    } finally { seed.fill(0); }
  }
  // The network half: one attempt, queued like every operation. A failed
  // attempt returns to 'identified' and may be tried again (nothing is
  // wiped); a `final` one (the node serves another chain) locks the client.
  // Called again while an attempt runs: that attempt's promise. An attempt
  // that does not settle within NODUS_CONNECT_BOUND_MS (session + rule-set
  // check together) locks the client and rejects `timedOut` (bounded).
  function connectNetwork() {
    if (stopped) return Promise.reject(lockedError());
    if (state === 'ready') return Promise.resolve();
    if (connecting) return connecting;
    if (!module || state !== 'identified') return Promise.reject(new Error('Nodus connection is not ready.'));
    setState('connecting');
    connecting = bounded(async () => {
      try {
        await runStep('connect', () => enqueue('connectNetwork'));
      } catch (error) {
        if (stopped) throw lockedError();
        if (error?.final === true) { lock(); setState('error'); }
        else setState('identified');
        throw error;
      }
      if (stopped) throw lockedError();
      await evmGate();
      timer = every(tick, NODUS_TICK_MS);
      firstTick = true;
      setState('ready');
    }).finally(() => { connecting = undefined; });
    return connecting;
  }
  // Leaves the node the session is at: the connection closes, the identity and what was derived from it stay, and the client is
  // 'identified' again, as after a failed attempt; connectNetwork() makes the next one, to addresses the dial source gives then.
  // Also from 'error', when a ready client lost its connection: the signed payments the module keeps for sending again (plan 6.4
  // point 5) live in it, and a new client would not have them. `reusable` says whether this way is open. The state moves first:
  // nothing new is queued. Under the CONNECT WATCHDOG: a call that never returns holds the queue, and the client then locks itself.
  async function disconnect() {
    if (stopped) throw lockedError();
    if (state !== 'ready' && state !== 'error') return;
    if (typeof module.disconnect !== 'function') throw new Error('This wallet version cannot leave a node.');
    if (timer !== undefined) { stopEvery(timer); timer = undefined; }
    setState('identified');
    // what still waits for a session goes: it was meant for this one, not for the node that comes next
    for (const queue of [userWaiting, otherWaiting]) {
      for (const entry of queue.filter(e => !e.local && e.op !== 'secondClose')) {
        queue.splice(queue.indexOf(entry), 1); waiting.delete(entry);
        entry.reject(new Error('Nodus connection is not ready.'));
      }
    }
    await bounded(async () => {
      secondTail = secondTail.then(closeSecond);
      await secondTail;
      await enqueue('disconnect', undefined, undefined, SYSTEM_FLOW);
    });
  }
  const identified = () => !stopped && !!module && fingerprint !== undefined && (state === 'identified' || state === 'connecting' || state === 'ready');
  // The client's operation surface. `flow` is the class of every queued call made through it: undefined for the
  // top-level client (other class), a flow object for a view (user class). The getters are live accessors on each.
  // (The body keeps the indentation it had before it moved into this function, so the diff shows only real changes.)
  function surface(flow) {
  const call = (op, as = flow) => (args, options) => {
    try { ready(); } catch (error) { return Promise.reject(error); }
    return ENTRY_OPS.has(op) || options?.entry === true ? atEntry(op, args, options, as) : enqueue(op, args, options, as);
  };
  const claimCall = op => (args, options) => claimable ? call(op)(args, options) : Promise.reject(new Error('Claiming is not available in this wallet version.'));
  const stakeCall = op => (args, options) => stakeable ? call(op)(args, options) : Promise.reject(new Error('Staking is not available in this wallet version.'));
  const noHf6 = () => new Error('Witness and storage roles are not available in this wallet version.');
  const hf6Call = op => (args, options) => hf6able ? call(op)(args, options) : Promise.reject(noHf6());
  const noMessages = () => new Error('Messages is not available in this wallet version.');
  const proofCall = op => (args, options) => proofable ? call(op)(args, options) : Promise.reject(new Error('Checking a payment by proof is not available in this wallet version.'));
  const nameCall = op => (args, options) => nameable ? call(op)(args, options) : Promise.reject(new Error('Chain names are not available in this wallet version.'));
  const registerCall = op => (args, options) => registrable ? call(op)(args, options) : Promise.reject(new Error('Registering a chain name is not available in this wallet version.'));
  const vaultCall = op => (args, options) => vaultable ? call(op)(args, options) : Promise.reject(new Error('Shared vaults are not available in this wallet version.'));
  const evmBuildCall = op => (args, options) => evmBuildable ? call(op)(args, options) : Promise.reject(new Error('Smart contracts are not available in this wallet version.'));
  // One §18 read: arguments checked and tagged here, the reply checked by
  // `parse` (src/evm/rpc.js) before anyone sees it — against the tagged
  // request it answers (parseLogs needs the range, limit and cursor).
  const evmRead = (method, parse) => async (args, options) => {
    if (!evmReadable) throw new Error('Reading smart contracts from the network is not available in this wallet version.');
    const tagged = evmArgs(method, args);
    return parse(await call('evmQuery')({ method, args: tagged }, options), tagged);
  };
  return {
    get state() { return state; },
    get fingerprint() { return fingerprint; },
    get chainId() { return chainId; },
    get publicKey() { return publicKey; },
    // The key hash (128 hex) of the node the session is connected to NOW, '' when the client is not ready or the
    // module cannot say (OPTIONAL module.serverFingerprint). The page tells an entry node from a learned one by it
    // (src/nodus/node-book.js).
    serverFingerprint: serverAt,
    // Always user class: its only caller runs it after the user approved the window.
    siteSignMessage: ({ origin, message } = {}, options) => {
      if (stopped) return Promise.reject(lockedError());
      return call('siteSignMessage', flow ?? SYSTEM_FLOW)({ origin, message }, options);
    },
    // Whether the loaded module offers the genesis claim (CLAIM_OPS).
    get claimable() { return claimable && state === 'ready'; },
    // The identity is known (identify or unlock finished) and the client is
    // not failed or locked: 'identified', 'connecting' after it, or 'ready'.
    get identified() { return identified(); },
    get reusable() { return !stopped && !!module && fingerprint !== undefined && typeof module.disconnect === 'function'; },
    balance: (options) => call('balance')(undefined, options),
    list: (options) => call('list')(undefined, options),
    buildAndSign: call('buildAndSign'),
    // Pinned tokens (TOKEN_OPS): whether the loaded module offers them; the
    // pinned list as the module reports it right now ([{ tokenId, name,
    // symbol, decimals, available }] — `available` false = the node's
    // metadata for it did not equal the pin, in this session; [] before
    // 'ready' or without the group) and the token send.
    get tokenable() { return tokenable && state === 'ready'; },
    tokenPins() { return tokenable && state === 'ready' && module ? module.tokenPins() : []; },
    tokenBuildAndSign: (args, options) => tokenable ? call('tokenBuildAndSign')(args, options) : Promise.reject(new Error('Tokens are not available in this wallet version.')),
    submit: call('submit'),
    // What the page gives every build that spends coins (src/adapters/nodus.js senderBasis: prepare, prepareStake, prepareHf6,
    // prepareName and the smart-contract builds) to judge the connected node's height, price and the payments waiting for a check:
    // { heights: async () => BigInt | null, gasPrice: async ({ force }) => BigInt | null, entryNode: () => boolean,
    //   isEntry: fp => boolean, entryNodes: () => [{ host, port, pin }], leave: fp => void, isProven: coin => boolean,
    //   unresolved: () => number, proofs }.
    // `entryNodes()`: the nodes the wallet came with that this surface can dial (atEntry). `leave(fp)`: the main session is at a node
    // whose height does not fit the chain; the surface makes a new connection elsewhere.
    // `gasPrice()` is the proven price of a gas unit, the one remembered from the last list refresh when there is one;
    // `gasPrice({ force: true })` proves the settings again. `proofs.book` holds the coins the wallet proved (the height each
    // input was proven at goes into its record when it is made).
    // Set by the surface that owns the node list; null where there is none (the node's own tip is used, marked).
    get verifier() { return verifier; },
    setVerifier(next) { verifier = next && typeof next === 'object' ? next : null; },
    // Proofs, kept signed bytes and the second session (PROOF_OPS): whether the module offers them, and the calls
    // (queued like every other; one operation at a time in the module).
    get proofable() { return proofable && state === 'ready'; },
    stateProof: proofCall('stateProof'),
    resend: proofCall('resend'),
    keptHas: proofCall('keptHas'),
    keptDrop: proofCall('keptDrop'),
    // The second session, one user at a time (withSecond above): the only way to it.
    withSecond: (target, use, options) => proofable ? withSecond(target, use, options, flow) : Promise.reject(new Error('A second Nodus connection is not available in this wallet version.')),
    scanConfirm: call('scanConfirm'),
    rulesetInfo: (options) => call('rulesetInfo')(undefined, options),
    // Update notice (COMPAT_OPS): the module's compatibility with the node's
    // rule-set answer — never an input to a build.
    get compatReadable() { return compatReadable && state === 'ready'; },
    rulesetCompat: (options) => compatReadable ? call('rulesetCompat')(undefined, options) : Promise.reject(new Error('The update check is not available in this wallet version.')),
    // Whether the loaded module resolves chain names (NAME_OPS).
    get nameable() { return nameable && state === 'ready'; },
    nameLookup: nameCall('nameLookup'),
    nameOf: nameCall('nameOf'),
    profileAddress: nameCall('profileAddress'),
    // Whether the loaded module can register a chain name (NAME_REG_OPS).
    get registrable() { return registrable && state === 'ready'; },
    namePrices: (options) => registerCall('namePrices')(undefined, options),
    nameBuild: registerCall('nameBuild'),
    claimStatus: (options) => claimCall('claimStatus')(undefined, options),
    claimBuild: (options) => claimCall('claimBuild')(undefined, options),
    claimSubmit: claimCall('claimSubmit'),
    // Whether the loaded module offers staking (STAKE_OPS), and its chain
    // constants (raw decimal strings, from the module's own build).
    get stakeable() { return stakeable && state === 'ready'; },
    get stakingRules() { return stakeable && state === 'ready' ? stakingRules : undefined; },
    // Shared vaults (VAULT_OPS): whether the loaded module offers them, and
    // the operations (each one queue slot; shapes in send-module.js).
    get vaultable() { return vaultable && state === 'ready'; },
    vaultCreate: vaultCall('vaultCreate'),
    vaultOpen: vaultCall('vaultOpen'),
    vaultBalance: vaultCall('vaultBalance'),
    vaultCoins: vaultCall('vaultCoins'),
    // { descriptor, before?, limit } -> the vault address's page, checked by
    // parseAddrHistory ({ enabled, fromHeight, entries }); ONE node's local
    // index, not consensus (src/nodus/history.js).
    vaultHistory: async ({ descriptor, ...page } = {}, options) => {
      if (!vaultable) throw new Error('Shared vaults are not available in this wallet version.');
      const request = addrHistoryArgs(page);
      return parseAddrHistory(await call('vaultHistory')({ descriptor, ...request }, options), { limit: request.limit });
    },
    vaultPropose: vaultCall('vaultPropose'),
    vaultReview: vaultCall('vaultReview'),
    vaultApprove: vaultCall('vaultApprove'),
    vaultSubmit: vaultCall('vaultSubmit'),
    // Smart contracts (the EVM domain): whether the loaded module builds EVM
    // envelopes (EVM_BUILD_OPS) and whether it reads EVM state (§18,
    // EVM_QUERY_OPS); the build, and one method per §18 query. Every
    // answer is ONE node's committed tip state.
    get evmBuildable() { return evmBuildable && state === 'ready'; },
    get evmReadable() { return evmReadable && state === 'ready'; },
    // Account history (ADDR_HISTORY_OPS): whether the loaded module reads it,
    // and one page of this wallet's address — { before?, limit } -> the page
    // checked by parseAddrHistory ({ enabled, fromHeight, entries }). ONE
    // node's local index, not consensus (src/nodus/history.js).
    get historyReadable() { return historyReadable && state === 'ready'; },
    addrHistory: async (args, options) => {
      if (!historyReadable) throw new Error('Account history is not available in this wallet version.');
      const request = addrHistoryArgs(args);
      return parseAddrHistory(await call('addrHistory')(request, options), { limit: request.limit });
    },
    evmBuild: evmBuildCall('evmBuild'),
    evmAccount: evmRead('evm_account', parseAccount),       // { address }
    evmCode: evmRead('evm_code', parseCode),                // { address }
    evmStorage: evmRead('evm_storage', parseStorage),       // { address, key }
    evmCall: evmRead('evm_call', parseCall),                // { from, to?, value?, data, gas? }
    evmEstimate: evmRead('evm_estimate', parseEstimate),    // same as evmCall
    evmReceipt: evmRead('evm_receipt', parseReceipt),       // { intentId } -> receipt | null
    evmLogs: evmRead('evm_logs', parseLogs),                // { fromHeight, toHeight, address?, topics?, limit?, cursor? } -> { logs, more, cursor }
    evmTicket: evmRead('evm_ticket', parseTicket),          // { id }
    validators: (options) => stakeCall('validators')(undefined, options),
    delegations: (options) => stakeCall('delegations')(undefined, options),
    stakeBuild: stakeCall('stakeBuild'),
    // HF-6 screens (HF6_OPS): whether the loaded module offers them, its
    // values (consentWindow, generation, and — when the module carries its
    // hf6Timing — minTenureBlocks, storageExitLockEpochs and
    // validatorUnbondEpochs; all from the module's own build), the consent
    // check (synchronous: run now, never queued — it needs the identity
    // only), the build, this wallet's storage nodes and the two role bonds
    // the node reports (hf6Bonds -> { stakeMin, storageBond }, raw decimal;
    // src/adapters/nodus.js hf6Bonds checks them) (queued).
    get hf6able() { return hf6able && state === 'ready'; },
    get hf6Rules() { return hf6able && identified() ? hf6Rules : undefined; },
    consentCheck(args) {
      if (stopped || !module) throw lockedError();
      if (!hf6able) throw noHf6();
      if (!identified()) throw new Error('Nodus connection is not ready.');
      return module.consentCheck(args);
    },
    hf6Build: hf6Call('hf6Build'),
    storageByOwner: (options) => hf6Call('storageByOwner')(undefined, options),
    hf6Bonds: (options) => hf6Call('hf6Bonds')(undefined, options),
    // Messages (NC-4b): whether the loaded module carries the Nodus Connect
    // exports; connect(run) runs `run` in this queue on the module's
    // session; connectSync(run) runs it now (non-waiting exports only; also
    // outside 'ready', so Messages can wipe its keys (nc_lock) while the
    // wallet's connection is in 'error').
    get connectable() { return connectable && state === 'ready'; },
    connect: (run, options) => {
      if (!connectable) return Promise.reject(noMessages());
      if (typeof run !== 'function') return Promise.reject(new Error('Invalid Messages operation.'));
      return call('connect')(run, options);
    },
    // connectLocal(run): the same queue slot as connect(run), already once
    // identified — for the Messages exports that need only the identity
    // (keys, history key and records, kept-profile checks; src/connect/
    // core.js). The module refuses any network call made through it before
    // its connect succeeded.
    get localConnectable() { return connectable && identified(); },
    connectLocal: (run, options) => {
      if (stopped) return Promise.reject(lockedError());
      if (!connectable) return Promise.reject(noMessages());
      if (typeof run !== 'function') return Promise.reject(new Error('Invalid Messages operation.'));
      if (!identified()) return Promise.reject(new Error('Nodus connection is not ready.'));
      return enqueue('connect', run, { ...options, local: true }, flow);
    },
    connectSync(run) {
      if (stopped || !module) throw lockedError();
      if (!connectable) throw noMessages();
      if (typeof run !== 'function') throw new Error('Invalid Messages operation.');
      return module.connectSync(run);
    },
    userFlow,
    lock
  };
  }
  // Opens a lease (a user flow): `work` gets a view whose queued calls are user class; the lease closes when `work`
  // settles, before this promise does. It never refuses for the client's state: the calls inside refuse as they do on
  // the client itself.
  function userFlow(work) {
    if (typeof work !== 'function') return Promise.reject(new Error('Invalid Nodus operation.'));
    const flow = {};
    flows.add(flow);
    const close = () => { flows.delete(flow); pump(); };
    let done;
    try { done = Promise.resolve(work(surface(flow))); } catch (error) { close(); return Promise.reject(error); }
    return done.then(value => { close(); return value; }, error => { close(); throw error; });
  }
  // The top-level client: the view's surface plus the five connection operations, added as properties so the getters stay live.
  const client = surface(undefined);
  client.unlock = unlock;
  client.identify = identify;
  client.connectNetwork = connectNetwork;
  client.disconnect = disconnect;
  client.checkLiveness = checkLiveness;
  return client;
}
