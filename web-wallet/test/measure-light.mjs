// Measurements M1 to M5 of the light module trial (package M0 of docs/plans/
// 2026-12-29-wallet-node-list-plan.md 12, numbers of 6.6) — NOT a test: it
// asserts nothing about a limit and prints one JSON object per measurement
// with its parameters. The module is web-wallet/crypto/nodus-light-wasm.c
// (built by scripts/build-nodus-light-wasm.sh); the chain files come from
// nodus/tests/gen_light_chain.c. Nothing here is loaded by the wallet.
//
// USAGE (node 20; --browser needs Playwright and Chromium)
//   node measure-light.mjs M1|M2|M3|M4|M5a|M5b|M5c [--browser]
//        [--build DIR] [--chain-dir DIR] [--validators 7,32,128]
//        [--samples N] [--chromium PATH]
//   --build      the output folder of build-nodus-light-wasm.sh (web/,
//                node/, build-info.json). Default: $NODUS_LIGHT_BUILD.
//   --chain-dir  holds chain-7.bin, chain-32.bin, chain-128.bin, made with
//                gen_light_chain (--count D+1 --distance D); default
//                $NODUS_LIGHT_CHAIN_DIR.
//   Playwright: imported when --browser is given, from the package
//   $NODUS_LIGHT_PLAYWRIGHT_DIR/node_modules (a web-wallet folder with
//   `npm ci` done), else as a bare import. It is not on deus by default.
// EXIT CODE: 0 every requested measurement was made; 3 at least one could
// not be made — its JSON line says made:false and the reason; 2 a usage
// error. A guess is never printed.
//
// WHAT EACH ONE PROVES / NEEDS / HOW IT CAN GIVE A WRONG NUMBER
//   M1 sizes and load time. Sizes: the files of the build (raw, gzip level
//     9, brotli quality 11 by node's zlib; the .wasm and the .js glue). Load
//     time (--browser only): from the start of the import of the glue to the
//     end of the module factory (fetch of the .wasm from localhost,
//     compilation, instantiation) in a FRESH browser context per sample
//     (the engine's code cache is empty), at CPU slowdown 1, 4 and 6 set
//     through the DevTools protocol (Emulation.setCPUThrottlingRate).
//     WRONG IF: the transfer over a real network is not in it (localhost);
//     the throttling slows the page's CPU, not the machine's network or
//     disk; a phone's engine may compile differently; the cold cache of the
//     first sample is the number, a returning visitor's warm cache is
//     faster and is not measured.
//   M2 Asyncify buffer use at a wait inside the provider's answer (case
//     "provider"), inside the detector's comparison (witness answers, case
//     "detector"), and inside a store write (case "store-timer" in node and
//     browser, "store-idb" in the browser: a real IndexedDB transaction),
//     for 7, 32 and 128 validators, in the far update; plus the C stack's
//     deepest use of the same run. HOW: the module wraps the glue's sleep
//     and reads the buffer's position word after each unwind (the file
//     header of nodus-light-wasm.c, "M2"). WRONG IF: a wait that is not
//     taken is not seen (every case prints how many unwinds it counted at
//     each site; a case whose target site counted 0 says made:false); the
//     memory provider path lacks the nodus_client frames of a session (M5a
//     measures the session path's network waits); the buffer of the trial
//     build is not the shipped one. The probe covers the client's start (its
//     first fetches and first store write) and the update, so a "provider"
//     row also counts the start's fetches. One module instance serves the
//     cases of one validator count (nl_reset between). The node run of M2
//     ends with code 3: its "store-idb" row cannot be made without IndexedDB.
//   M3 memory peak of one update at 7, 32 and 128 validators, for a target
//     one block ahead (near) and for a target that needs intermediate steps
//     (far): the allocated bytes, the sbrk high water and the wasm memory
//     size, each idle (providers added, client not built), after the client's
//     start and after the update, with the peak of the start and of the
//     update apart (the counters restart between them) and the peak overall
//     above the idle value. The update's step count (primary fetches) is
//     printed beside the native number from the chain file header. The
//     Asyncify buffer of the trial build (a malloc per sleep) is in the
//     numbers only when a wait is taken, and none is in M3. WRONG IF: see
//     the file header of nodus-light-wasm.c, "M3".
//   M4 time: one ML-DSA-87 signature check (qgp_dsa87_verify, the call the
//     commit verification makes), the start of the client (the root's three
//     providers) and one whole update, near and far, at 7, 32 and 128
//     validators, with no wait at all and with a wait at every provider
//     answer and store write (a macrotask: the way a network or storage
//     wait gives the page its thread back); and the LONGEST STRETCH in which
//     the page's thread was not free during that call (a message-channel
//     ping-pong runs beside it; the largest gap between two of its ticks is
//     the stretch). The browser run repeats it at CPU slowdown 1, 4, 6. One
//     module instance per row: its FIRST sample is cold (the wasm memory
//     grows to its working size during it) and is printed alone; the other
//     samples run on the same instance after nl_reset and are the warm ones.
//     WRONG IF: the stretch is a lower bound of the real block (a tick can
//     only run between tasks, and the timer clamp of a browser adds up to
//     a few ms); with no wait the whole call is one stretch, which is the
//     figure for code that never yields; the memory provider answers from
//     the page's memory instantly, a network answer adds its own time.
//   M5 sessions over real wss through Caddy to localhost nodes
//     (--browser only). Needs a running local network: the nodes' browser
//     entry ports and keys as the existing browser-nodus-caddy.js asks:
//       NODUS_LIGHT_NODES     wsport:pin,wsport:pin,... (the node's ws_port
//                             and the 128-hex key hash of its identity/
//                             nodus.fp, one entry per node, at least 6 for
//                             the 6-session rows)
//       NODUS_LIGHT_CHAIN_ID  the chain id, 64 hex
//     Caddy (on PATH) is started with a Caddyfile written at run time (one
//     site per node on CADDY_TEST_PORT + index, default 4443, `tls
//     internal`; the context accepts its certificate); the page server is
//     on TEST_PAGE_PORT (default 4192).
//     M5a one module, the sessions opened one after the other: per count
//       (1, 3, 6) the time until each is ready and the total; then the
//       automatic root (nl_root_auto: every session asked for one block a
//       little below the tip), a client start and one update over the
//       sessions, with the network wait depth the Asyncify probe saw there.
//     M5b one module per provider, all connecting at once (Promise.all): per
//       count the total and each time, and the memory of all instances.
//     M5c "several sessions in one loop": prints the answer from the source
//       and ends 3: the client library opens a session only inside one
//       blocking call.
//     WRONG IF: localhost is not the internet (no latency, no loss); Caddy's
//     own handshake cost sits in every number; a node at its light block
//     limit answers rate-limited and the update says so.
//
// WHAT IT LEAVES BEHIND: --browser: a Chromium process (closed), a page
// server on TEST_PAGE_PORT and, for M5, Caddy (killed) and a temp folder
// (removed); M2 store-idb: an IndexedDB database inside the throw-away
// browser profile (dropped). Nothing is written under the tree.
// (No static node: import here: the page of --browser loads this same file.)
const IS_NODE = typeof process !== 'undefined' && !!(process.versions && process.versions.node);

// ───────────────────────────── helpers (node and page) ─────────────────────

const SITES = ['network', 'primary', 'witness', 'store'];
const ENC = new TextEncoder();

const median = a => { const s = [...a].sort((x, y) => x - y); const n = s.length; return n % 2 ? s[(n - 1) / 2] : (s[n / 2 - 1] + s[n / 2]) / 2; };
const stats = a => ({ n: a.length, min: Math.min(...a), median: median(a), max: Math.max(...a) });
const round = (x, d = 3) => Math.round(x * 10 ** d) / 10 ** d;
const hex = u8 => Array.from(u8, b => b.toString(16).padStart(2, '0')).join('');
const unhex = h => Uint8Array.from(h.match(/../g) || [], x => parseInt(x, 16));

// The file layout of nodus/tests/gen_light_chain.c (little endian).
export function parseChain(bytes) {
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const magic = String.fromCharCode(...bytes.subarray(0, 8));
  if (magic !== 'NLCHAIN1') throw new Error('not a gen_light_chain file (magic ' + JSON.stringify(magic) + ')');
  const u64 = o => dv.getUint32(o, true) + dv.getUint32(o + 4, true) * 4294967296;
  const idLen = dv.getUint32(28, true);
  return {
    version: dv.getUint32(8, true), validators: dv.getUint32(12, true), count: dv.getUint32(16, true),
    distance: dv.getUint32(20, true), shift: dv.getUint32(24, true), firstHeight: u64(32), lastHeight: u64(40),
    nowSeconds: u64(48), nowNanos: dv.getUint32(56, true),
    nativeNearSteps: dv.getUint32(60, true), nativeFarSteps: dv.getUint32(64, true),
    startHash: bytes.slice(72, 136), chainId: bytes.slice(136, 136 + idLen),
  };
}

// The longest stretch in which the thread did not get to run another task.
function startStretchMonitor() {
  const ch = new MessageChannel();
  let last = performance.now(), max = 0, ticks = 0, stopped = false;
  ch.port1.onmessage = () => {
    const now = performance.now();
    if (now - last > max) max = now - last;
    last = now; ticks++;
    if (!stopped) ch.port2.postMessage(0);
  };
  ch.port2.postMessage(0);
  return {
    stop() {
      stopped = true;
      const now = performance.now();
      if (now - last > max) max = now - last;
      ch.port1.close(); ch.port2.close();
      return { max_gap_ms: round(max), ticks };
    },
  };
}

const sleepMs = ms => new Promise(r => setTimeout(r, ms));

// One module instance and a thin call layer. Every export that can wait is
// called through ccall { async: true }; one call at a time.
async function newModule(env, extra = {}) {
  const factory = await env.factory();
  const M = await factory({ websocket: { url: 'wss://', subprotocol: 'binary' }, print() {}, printErr() {}, ...extra });
  const call = (name, ret, types, args) => M.ccall(name, ret, types, args, { async: true });
  const io = () => M._nl_io();
  return {
    M, call,
    putIo(bytes, off = 0) { M.HEAPU8.set(bytes, io() + off); },
    putIoText(text, off = 0) { const b = ENC.encode(text + '\0'); M.HEAPU8.set(b, io() + off); },
    errName() { return M.UTF8ToString(M._nl_error_name()); },
    counters() {
      return {
        alloc_now: M._nl_counter(4), alloc_peak: M._nl_counter(5), sbrk_now: M._nl_counter(6),
        sbrk_peak: M._nl_counter(7), memory_size: M._nl_counter(8),
      };
    },
    probe() {
      const out = {};
      for (let s = 0; s < 4; s++) out[SITES[s]] = { max_bytes: M._nl_probe_read(s, 0), unwinds: M._nl_probe_read(s, 1) };
      return out;
    },
  };
}

// A memory-provider client at the start block of a gen_light_chain file.
// c: { tip, waits: [primary, witness, store], providers (default 3), paint,
//      idbName, update: true|false, startNow }.
// A module instance with the chain file of N validators in the page's hands.
// A case may reuse an instance (inst.used: nl_reset first): an instance is a
// whole wasm memory, and a loop of fresh ones is not given back in time.
async function newInst(env, N) {
  const bytes = await env.loadChain(N);
  const hdr = parseChain(bytes);
  if (hdr.validators !== N) throw new Error(`chain file for ${N} holds ${hdr.validators} validators`);
  const m = await newModule(env);
  m.M.nlFile = bytes;
  return { m, hdr, used: false };
}

async function memoryCase(env, N, c, inst0) {
  const inst = inst0 || await newInst(env, N);
  const { m, hdr } = inst;
  const { M, call } = m;
  if (inst.used) await call('nl_reset', 'number', [], []);
  inst.used = true;
  M._nl_init();
  if (c.paint) M._nl_stack_paint();
  m.putIo(hdr.chainId);
  if (M._nl_set_chain(hdr.chainId.length) !== 0) throw new Error('nl_set_chain refused');
  const [wp, ww, ws] = c.waits || [0, 0, 0];
  if (ws === 2) m.putIoText(c.idbName);
  const wrc = await call('nl_set_waits', 'number', ['number', 'number', 'number'], [wp, ww, ws]);
  if (wrc !== 0) return { hdr, m, madeFalse: `nl_set_waits(${wp},${ww},${ws}) returned ${wrc}` + (wrc === -2 ? ' (IndexedDB is not available here)' : '') };
  const tip = c.tip === 'last' ? hdr.lastHeight : c.tip;
  for (let i = 0; i < (c.providers || 3); i++) {
    if (M._nl_add_memory(tip) !== i) throw new Error('nl_add_memory refused');
  }
  M._nl_reset_counters();
  const before = m.counters();
  M._nl_probe_reset();
  m.putIo(hdr.startHash);
  const mon0 = startStretchMonitor();
  const t0 = performance.now();
  const src = await call('nl_start', 'number', ['number'], [hdr.firstHeight]);
  const startMs = performance.now() - t0;
  const startStretch = mon0.stop();
  const afterStart = m.counters();            // its alloc_peak / sbrk_peak are the start's own
  const res = { hdr, m, before, afterStart, start: { rc: src, ms: round(startMs), stretch: startStretch } };
  if (src !== 0) { res.madeFalse = `nl_start refused: ${m.errName()}`; return res; }
  if (c.update === false) return res;
  // The counts and the peaks restart here, so the update's step count is the
  // one gen_light_chain's native run counts (its construction's own fetch
  // is not in it) and its peak is the update's.
  M._nl_reset_counters();
  const mon = startStretchMonitor();
  const t1 = performance.now();
  const urc = await call('nl_update', 'number', ['number', 'number'], [hdr.nowSeconds, hdr.nowNanos]);
  res.update = { rc: urc, ms: round(performance.now() - t1), stretch: mon.stop() };
  if (urc < 0) res.madeFalse = `nl_update refused: ${m.errName()}`;
  res.steps = { primary: M._nl_counter(0), witness: M._nl_counter(1), writes: M._nl_counter(2), waits: M._nl_counter(3) };
  res.after = m.counters();
  res.probe = m.probe();
  res.stack = { deepest_bytes: M._nl_counter(9), total_bytes: M._nl_counter(13), depth_at_paint: M._nl_counter(10) };
  res.sizes = { block_buf_bytes: M._nl_counter(11), client_bytes: M._nl_counter(12), stored_rows: M._nl_counter(14), stored_row_bytes: M._nl_counter(15) };
  res.trusted = M._nl_trusted_height();
  return res;
}

const nearTip = 2;
const params = (p, key, dflt) => (p && p[key] !== undefined ? p[key] : dflt);

// ───────────────────────────── the measurements ────────────────────────────

async function m2(env, p, emit) {
  const cases = [
    { name: 'none', waits: [0, 0, 0], site: null },
    { name: 'provider', waits: [1, 0, 0], site: 'primary' },
    { name: 'detector', waits: [0, 1, 0], site: 'witness' },
    { name: 'store-timer', waits: [0, 0, 1], site: 'store' },
    { name: 'store-idb', waits: [0, 0, 2], site: 'store' },
    { name: 'all', waits: [1, 1, env.hasIdb ? 2 : 1], site: null },
  ];
  for (const N of params(p, 'validators', [7, 32, 128])) {
    let inst = null;
    for (const c of cases) {
      const row = { measure: 'M2', env: env.kind, validators: N, case: c.name, update: 'far', waits: c.waits, asyncify_buffer_bytes: env.buildInfo && env.buildInfo.asyncify_stack_bytes };
      let r = null;
      try {
        inst = inst || await newInst(env, N);
        r = await memoryCase(env, N, { tip: 'last', waits: c.waits, paint: true, idbName: `nl-m2-${N}-${Math.random().toString(36).slice(2)}` }, inst);
        if (r.madeFalse && !r.update) { emit({ ...row, made: false, reason: r.madeFalse }); continue; }
        if (r.madeFalse) { emit({ ...row, made: false, reason: r.madeFalse, probe: r.probe }); continue; }
        // the probe covers the client's start (its first fetches and the first store write) and the update
        const used = Math.max(...SITES.map(s => r.probe[s].max_bytes));
        const target = c.site ? r.probe[c.site] : null;
        const made = c.site ? target.unwinds > 0 : true;
        emit({ ...row, made, ...(made ? {} : { reason: `no unwind was counted at the ${c.site} site: the wait was never taken` }),
               probe: r.probe, deepest_unwind_bytes: used,
               asyncify_buffer_fraction: row.asyncify_buffer_bytes ? round(used / row.asyncify_buffer_bytes, 5) : null,
               c_stack: r.stack, steps: r.steps, update_rc: r.update.rc, trusted_height: r.trusted });
      } catch (e) {
        emit({ ...row, made: false, reason: String(e && e.message || e) });
      } finally {
        if (inst && c.waits[2] === 2 && env.hasIdb) await inst.m.call('nl_idb_drop', 'number', [], []).catch(() => {});
      }
    }
  }
}

async function m3(env, p, emit) {
  for (const N of params(p, 'validators', [7, 32, 128])) {
    for (const which of ['near', 'far']) {
      const row = { measure: 'M3', env: env.kind, validators: N, target: which, asyncify_buffer_bytes: env.buildInfo && env.buildInfo.asyncify_stack_bytes,
                    initial_memory_bytes: env.buildInfo && env.buildInfo.initial_memory_bytes, maximum_memory_bytes: env.buildInfo && env.buildInfo.maximum_memory_bytes };
      try {
        const r = await memoryCase(env, N, { tip: which === 'near' ? nearTip : 'last', waits: [0, 0, 0], paint: false });
        if (r.madeFalse) { emit({ ...row, made: false, reason: r.madeFalse }); continue; }
        const nat = which === 'near' ? r.hdr.nativeNearSteps : r.hdr.nativeFarSteps;
        emit({ ...row, made: true, update_rc: r.update.rc, trusted_height: r.trusted,
               idle_before_start: r.before, after_start: r.afterStart, after_update: r.after,
               alloc_peak_during_start_bytes: r.afterStart.alloc_peak,
               alloc_peak_during_update_bytes: r.after.alloc_peak,
               alloc_peak_overall_bytes: Math.max(r.afterStart.alloc_peak, r.after.alloc_peak),
               alloc_peak_overall_above_idle_bytes: Math.max(r.afterStart.alloc_peak, r.after.alloc_peak) - r.before.alloc_now,
               sbrk_peak_overall_bytes: Math.max(r.afterStart.sbrk_peak, r.after.sbrk_peak),
               sbrk_peak_overall_above_idle_bytes: Math.max(r.afterStart.sbrk_peak, r.after.sbrk_peak) - r.before.sbrk_now,
               memory_size_bytes: r.after.memory_size,
               steps_primary_fetches: r.steps.primary, steps_native_file_header: nat, steps_equal: r.steps.primary === nat,
               witness_fetches: r.steps.witness, store_writes: r.steps.writes, sizes: r.sizes });
      } catch (e) {
        emit({ ...row, made: false, reason: String(e && e.message || e) });
      }
    }
  }
}

async function m4(env, p, emit) {
  const samples = params(p, 'samples', 5);
  const slow = params(p, 'cpu_slowdown', 1);
  // one signature check
  try {
    const m = await newModule(env);
    if (m.M._nl_verify_prepare() !== 0) throw new Error('nl_verify_prepare failed');
    const n = 100, ms = [];
    await m.call('nl_verify_run', 'number', ['number'], [5]);   // warm up the code path
    for (let i = 0; i < samples; i++) {
      const t0 = performance.now();
      const ok = await m.call('nl_verify_run', 'number', ['number'], [n]);
      const dt = performance.now() - t0;
      if (ok !== n) throw new Error(`${ok} of ${n} checks passed`);
      ms.push(dt / n);
    }
    emit({ measure: 'M4', env: env.kind, cpu_slowdown: slow, what: 'one_signature_check_ms', checks_per_sample: n, made: true, ...stats(ms.map(x => round(x, 4))) });
  } catch (e) {
    emit({ measure: 'M4', env: env.kind, cpu_slowdown: slow, what: 'one_signature_check_ms', made: false, reason: String(e && e.message || e) });
  }
  // the thread's idle gap (the monitor's own floor)
  {
    const mon = startStretchMonitor();
    await sleepMs(200);
    emit({ measure: 'M4', env: env.kind, cpu_slowdown: slow, what: 'idle_gap_floor', ...mon.stop(), made: true });
  }
  // a start and a whole update
  for (const N of params(p, 'validators', [7, 32, 128])) {
    for (const which of ['near', 'far']) {
      for (const waits of [[0, 0, 0], [1, 1, 1]]) {
        // ONE instance per row: its first sample is the cold one (the wasm
        // memory grows to its size during it), the others run on the same
        // instance after nl_reset (warm); both are printed.
        const startMs = [], updMs = [], startGap = [], updGap = [];
        let failed = null, steps = null, nat = null, inst = null;
        for (let i = 0; i < samples && !failed; i++) {
          try {
            inst = inst || await newInst(env, N);
            const r = await memoryCase(env, N, { tip: which === 'near' ? nearTip : 'last', waits, paint: false }, inst);
            if (r.madeFalse) { failed = r.madeFalse; break; }
            startMs.push(r.start.ms); startGap.push(r.start.stretch.max_gap_ms);
            updMs.push(r.update.ms); updGap.push(r.update.stretch.max_gap_ms);
            steps = r.steps.primary; nat = which === 'near' ? r.hdr.nativeNearSteps : r.hdr.nativeFarSteps;
          } catch (e) { failed = String(e && e.message || e); }
        }
        const row = { measure: 'M4', env: env.kind, cpu_slowdown: slow, validators: N, target: which, waits: waits, samples };
        if (failed) { emit({ ...row, what: 'start_and_update', made: false, reason: failed }); continue; }
        const warm = a => (a.length > 1 ? stats(a.slice(1)) : null);
        emit({ ...row, what: 'start_and_update', made: true, primary_fetches: steps, native_steps: nat,
               cold_first_sample: { start_ms: startMs[0], update_ms: updMs[0], start_longest_stretch_ms: startGap[0], update_longest_stretch_ms: updGap[0] },
               warm_samples: { start_ms: warm(startMs), update_ms: warm(updMs), start_longest_stretch_ms: warm(startGap), update_longest_stretch_ms: warm(updGap) } });
      }
    }
  }
}

const m1load = async (env, p, emit) => {
  // the in-page part: time from the import of the glue to the factory's end
  const t0 = performance.now();
  const factory = await env.factory();
  const M = await factory({ print() {}, printErr() {} });
  const ms = performance.now() - t0;
  return { ms: round(ms), memory_size: M._nl_counter ? M._nl_counter(8) : null };
};

export async function runMeasurement(id, p, env, emit) {
  if (id === 'M2') return m2(env, p, emit);
  if (id === 'M3') return m3(env, p, emit);
  if (id === 'M4') return m4(env, p, emit);
  if (id === 'M1load') { const r = await m1load(env, p, emit); emit({ measure: 'M1', what: 'load_ms', env: env.kind, cpu_slowdown: p.cpu_slowdown, made: true, ...r }); return; }
  if (id === 'M5a') return m5a(env, p, emit);
  if (id === 'M5b') return m5b(env, p, emit);
  throw new Error('unknown measurement ' + id);
}

// M5 (page side): sessions over wss. p: { chainIdHex, nodes: [{port, pin}], counts }.
async function connectTimed(m, i) {
  const t0 = performance.now();
  const rc = await m.call('nl_connect', 'number', ['number'], [i]);
  return { rc, ms: round(performance.now() - t0) };
}

function addSessions(m, chainId, nodes) {
  m.putIo(chainId);
  if (m.M._nl_set_chain(chainId.length) !== 0) throw new Error('nl_set_chain refused');
  const idx = [];
  for (const nd of nodes) {
    m.putIoText('127.0.0.1', 0);
    m.putIoText(nd.pin, 64);
    const i = m.M._nl_add_session(nd.port);
    if (i < 0) throw new Error(`nl_add_session(${nd.port}) refused`);
    idx.push(i);
  }
  return idx;
}

async function m5a(env, p, emit) {
  const chainId = unhex(p.chainIdHex);
  for (const k of p.counts) {
    const row = { measure: 'M5a', env: env.kind, sessions: k, how: 'one module, one after the other', asyncify_buffer_bytes: env.buildInfo && env.buildInfo.asyncify_stack_bytes };
    try {
      if (p.nodes.length < k) { emit({ ...row, made: false, reason: `only ${p.nodes.length} nodes given` }); continue; }
      const m = await newModule(env);
      m.M._nl_init();
      m.M._nl_stack_paint();
      const idx = addSessions(m, chainId, p.nodes.slice(0, k));
      const before = m.counters();
      const times = [];
      const t0 = performance.now();
      for (const i of idx) times.push(await connectTimed(m, i));
      const total = round(performance.now() - t0);
      const ready = times.filter(t => t.rc === 0).length;
      const out = { ...row, made: ready === k, ...(ready === k ? {} : { reason: `${ready} of ${k} sessions became ready` }),
                    each_ms: times, total_ms: total, memory_before: before, memory_after: m.counters() };
      if (ready === k && k >= 2) {
        const t1 = performance.now();
        const rr = await m.call('nl_root_auto', 'number', [], []);
        out.root_auto = { rc: rr, ms: round(performance.now() - t1), height: m.M._nl_root_height() };
        if (rr >= 2) {
          const t2 = performance.now();
          const src = await m.call('nl_start', 'number', ['number'], [m.M._nl_root_height()]);
          out.start = { rc: src, ms: round(performance.now() - t2), error: src === 0 ? null : m.errName() };
          if (src === 0) {
            const t3 = performance.now();
            const urc = await m.call('nl_update', 'number', ['number', 'number'], [Date.now() / 1000, 0]);
            out.update = { rc: urc, ms: round(performance.now() - t3), error: urc < 0 ? m.errName() : null, trusted_height: m.M._nl_trusted_height() };
          }
        }
        out.probe = m.probe();
        out.c_stack = { deepest_bytes: m.M._nl_counter(9), total_bytes: m.M._nl_counter(13) };
        out.memory_end = m.counters();
      }
      emit(out);
    } catch (e) {
      emit({ ...row, made: false, reason: String(e && e.message || e) });
    }
  }
}

async function m5b(env, p, emit) {
  const chainId = unhex(p.chainIdHex);
  for (const k of p.counts) {
    const row = { measure: 'M5b', env: env.kind, sessions: k, how: 'one module per provider, all at once' };
    try {
      if (p.nodes.length < k) { emit({ ...row, made: false, reason: `only ${p.nodes.length} nodes given` }); continue; }
      const mods = [];
      for (let i = 0; i < k; i++) {
        const m = await newModule(env);
        m.M._nl_init();
        addSessions(m, chainId, [p.nodes[i]]);
        mods.push(m);
      }
      const t0 = performance.now();
      const times = await Promise.all(mods.map(m => connectTimed(m, 0)));
      const total = round(performance.now() - t0);
      const ready = times.filter(t => t.rc === 0).length;
      const mem = mods.map(m => m.counters());
      emit({ ...row, made: ready === k, ...(ready === k ? {} : { reason: `${ready} of ${k} sessions became ready` }),
             each_ms: times, total_ms: total, memory_per_instance: mem,
             memory_size_sum_bytes: mem.reduce((a, c) => a + c.memory_size, 0), sbrk_peak_sum_bytes: mem.reduce((a, c) => a + c.sbrk_peak, 0),
             alloc_peak_sum_bytes: mem.reduce((a, c) => a + c.alloc_peak, 0) });
    } catch (e) {
      emit({ ...row, made: false, reason: String(e && e.message || e) });
    }
  }
}

// ───────────────────────────── node: the command line ──────────────────────

async function main() {
  const fs = await import('node:fs');
  const path = await import('node:path');
  const { pathToFileURL, fileURLToPath } = await import('node:url');
  const zlib = await import('node:zlib');
  const args = process.argv.slice(2);
  const id = args[0];
  const opt = {};
  for (let i = 1; i < args.length; i++) {
    const a = args[i];
    if (a === '--browser') opt.browser = true;
    else if (['--build', '--chain-dir', '--validators', '--samples', '--chromium'].includes(a) && args[i + 1] !== undefined) opt[a.slice(2)] = args[++i];
    else { console.error(`unknown argument ${a}`); process.exit(2); }
  }
  if (!['M1', 'M2', 'M3', 'M4', 'M5a', 'M5b', 'M5c'].includes(id)) {
    console.error('usage: node measure-light.mjs M1|M2|M3|M4|M5a|M5b|M5c [--browser] [--build DIR] [--chain-dir DIR] [--validators 7,32,128] [--samples N] [--chromium PATH]');
    process.exit(2);
  }
  let notMade = false;
  const emit = o => { if (o.made === false) notMade = true; console.log(JSON.stringify(o)); };
  const buildDir = opt.build || process.env.NODUS_LIGHT_BUILD;
  const chainDir = opt['chain-dir'] || process.env.NODUS_LIGHT_CHAIN_DIR;
  const validators = opt.validators ? opt.validators.split(',').map(Number) : [7, 32, 128];
  const samples = opt.samples ? Number(opt.samples) : 5;
  if (!Number.isInteger(samples) || samples < 1) { console.error('--samples is a whole number of at least 1'); process.exit(2); }
  const need = (cond, why) => { if (!cond) { emit({ measure: id, made: false, reason: why }); process.exit(3); } };

  if (id === 'M5c') {
    emit({ measure: 'M5c', what: 'several sessions opened in one loop of one module', made: false,
           reason: 'the client library opens a session only inside one blocking call: nodus_client_connect (nodus/src/client/nodus_client.c:1082-1099) tries each server through do_connect_one (:1101), which waits for the TCP connection (:1145-1155) and for the secret-connection handshake (:1182-1189) in loops that give the thread back with client_yield() = emscripten_sleep (:99-100); nodus_client_tick / nodus_client_poll reach the same function for a reconnect (try_reconnect :1263-1275, called at :1299). No call starts a connection and returns, and nodus.h has no connect_async or begin call (grep of include/nodus/nodus.h: only nodus_client_connect, :293). While one such call is suspended the glue holds the module\'s ONE unwind buffer and ONE promise (Asyncify.currData, emsdk 6.0.10 src/lib/libasync.js:199, allocated at :416; asyncPromiseHandlers :258): a second call that waits would replace them; the glue refuses it only in builds with ASSERTIONS ("cannot have multiple async operations in flight at once", libasync.js:258; "We cannot start an async operation when one is already in flight", src/lib/libccall.js:108). So sessions in one module open one after the other (M5a), or side by side with one module instance per provider (M5b).' });
    process.exit(3);
  }
  need(buildDir && fs.existsSync(path.join(buildDir, 'build-info.json')), 'give --build DIR (or NODUS_LIGHT_BUILD): the output folder of scripts/build-nodus-light-wasm.sh');
  const buildInfo = JSON.parse(fs.readFileSync(path.join(buildDir, 'build-info.json'), 'utf8'));
  const loadChain = async N => {
    need(chainDir, 'give --chain-dir (or NODUS_LIGHT_CHAIN_DIR): the folder with chain-<validators>.bin from gen_light_chain');
    const f = path.join(chainDir, `chain-${N}.bin`);
    need(fs.existsSync(f), `${f} is missing (gen_light_chain --validators ${N} --count D+1 --distance D --out ${f})`);
    return new Uint8Array(fs.readFileSync(f));
  };
  const nodeEnv = {
    kind: 'node', hasIdb: false, buildInfo, loadChain,
    factory: async () => (await import(pathToFileURL(path.resolve(buildDir, 'node', 'nodus-light-node.mjs')).href)).default,
  };

  if (id === 'M1') {
    const row = f => {
      const b = fs.readFileSync(f);
      return { file: path.basename(f), raw: b.length, gzip9: zlib.gzipSync(b, { level: 9 }).length,
               brotli11: zlib.brotliCompressSync(b, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 11, [zlib.constants.BROTLI_PARAM_SIZE_HINT]: b.length } }).length };
    };
    const files = ['web/nodus-light.wasm', 'web/nodus-light.js'].map(f => path.join(buildDir, f));
    for (const f of files) need(fs.existsSync(f), `${f} is missing`);
    const sizes = files.map(row);
    emit({ measure: 'M1', what: 'sizes', made: true, build: buildInfo, files: sizes,
           total: { raw: sizes[0].raw + sizes[1].raw, gzip9: sizes[0].gzip9 + sizes[1].gzip9, brotli11: sizes[0].brotli11 + sizes[1].brotli11 } });
    // node: time to compile and instantiate (no network, no browser)
    const ms = [];
    for (let i = 0; i < samples; i++) {
      const t0 = performance.now();
      const factory = await nodeEnv.factory();
      await factory({ print() {}, printErr() {} });
      ms.push(round(performance.now() - t0));
    }
    emit({ measure: 'M1', what: 'load_ms', env: 'node', made: true, ...stats(ms), note: 'node: file read, compile, instantiate; the first sample includes the import of the glue' });
  }

  if (!opt.browser) {
    if (id === 'M5a' || id === 'M5b') need(false, 'M5 runs in the browser only: add --browser');
    if (id !== 'M1') await runMeasurement(id, { validators, samples }, nodeEnv, emit);
    process.exit(notMade ? 3 : 0);
  }

  // ── the browser harness ──
  const http = await import('node:http');
  const os = await import('node:os');
  const net = await import('node:net');
  const cp = await import('node:child_process');
  let pw;
  try {
    const dir = process.env.NODUS_LIGHT_PLAYWRIGHT_DIR;
    const { createRequire } = await import('node:module');
    pw = dir ? createRequire(path.join(dir, 'package.json'))('playwright') : await import('playwright');
  } catch (e) {
    need(false, 'Playwright could not be loaded (' + String(e && e.message || e).split('\n')[0] + '); set NODUS_LIGHT_PLAYWRIGHT_DIR to a web-wallet folder with npm ci done');
  }
  const chromium = pw.chromium || (pw.default && pw.default.chromium);
  const here = path.dirname(fileURLToPath(import.meta.url));
  const pagePort = Number(process.env.TEST_PAGE_PORT || 4192);
  const caddyBase = Number(process.env.CADDY_TEST_PORT || 4443);
  const MIME = { '.js': 'text/javascript', '.mjs': 'text/javascript', '.wasm': 'application/wasm', '.html': 'text/html', '.json': 'application/json' };
  const server = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x').pathname;
    let file = null;
    if (u === '/') { res.writeHead(200, { 'content-type': 'text/html' }); res.end('<!doctype html><meta charset=utf-8><body>nodus light trial'); return; }
    if (u === '/measure-light.mjs') file = path.join(here, 'measure-light.mjs');
    else if (u.startsWith('/web/')) file = path.join(buildDir, 'web', path.basename(u));
    else if (u.startsWith('/chain/')) file = path.join(chainDir || '/nonexistent', path.basename(u));
    else if (u === '/build-info.json') file = path.join(buildDir, 'build-info.json');
    if (!file || !fs.existsSync(file)) { res.writeHead(404); res.end(); return; }
    res.writeHead(200, { 'content-type': MIME[path.extname(file)] || 'application/octet-stream', 'cache-control': 'no-store' });
    res.end(fs.readFileSync(file));
  });
  await new Promise((ok, no) => { server.once('error', no); server.listen(pagePort, '127.0.0.1', ok); });
  let browser = null, caddy = null, tmp = null;
  const cleanup = async () => {
    if (browser) await browser.close().catch(() => {});
    if (caddy) caddy.kill('SIGKILL');
    server.close();
    if (tmp) fs.rmSync(tmp, { recursive: true, force: true });
  };
  try {
    browser = await chromium.launch({ headless: true, executablePath: opt.chromium || process.env.CHROMIUM_PATH || undefined });
    // The page-side env: the same shape as the node one.
    const pageSetup = async (context, extra = {}) => {
      const page = await context.newPage();
      page.setDefaultTimeout(600000);
      await page.goto(`http://127.0.0.1:${pagePort}/`);
      await page.evaluate(async () => {
        window.core = await import('/measure-light.mjs');
        window.buildInfo = await (await fetch('/build-info.json')).json();
      });
      return page;
    };
    const pageRun = (page, mid, prm) => page.evaluate(async ({ mid, prm }) => {
      const out = [];
      const chains = window.nlChains || (window.nlChains = new Map());
      const env = {
        kind: 'chromium', hasIdb: typeof indexedDB !== 'undefined', buildInfo: window.buildInfo,
        factory: async () => (await import('/web/nodus-light.js?' + Math.random())).default,
        loadChain: async N => {
          if (!chains.has(N)) chains.set(N, new Uint8Array(await (await fetch(`/chain/chain-${N}.bin`)).arrayBuffer()));
          return chains.get(N);
        },
      };
      await window.core.runMeasurement(mid, prm, env, o => out.push(o));
      return out;
    }, { mid, prm });
    const emitAll = (rows, extra = {}) => rows.forEach(r => emit({ ...r, ...extra }));
    const rates = [1, 4, 6];

    if (id === 'M1') {
      for (const rate of rates) {
        const ms = [];
        for (let s = 0; s < samples; s++) {
          const context = await browser.newContext({ ignoreHTTPSErrors: true });   // a fresh profile: no code cache
          try {
            const page = await context.newPage();
            await page.goto(`http://127.0.0.1:${pagePort}/`);
            await page.evaluate(async () => { window.core = await import('/measure-light.mjs'); });
            const cdp = await context.newCDPSession(page);
            await cdp.send('Emulation.setCPUThrottlingRate', { rate });
            const rows = await page.evaluate(async () => {
              const out = [];
              const env = { kind: 'chromium', factory: async () => (await import('/web/nodus-light.js?' + Math.random())).default };
              await window.core.runMeasurement('M1load', {}, env, o => out.push(o));
              return out;
            });
            ms.push(rows[0].ms);
          } finally { await context.close(); }
        }
        emit({ measure: 'M1', what: 'load_ms', env: 'chromium', cpu_slowdown: rate, made: true, ...stats(ms), samples: ms,
               note: 'fresh browser context per sample (no code cache), wasm fetched from localhost, import of the glue to the end of the factory' });
      }
    } else if (id === 'M2' || id === 'M3') {
      const context = await browser.newContext({ ignoreHTTPSErrors: true });
      const page = await pageSetup(context);
      emitAll(await pageRun(page, id, { validators }));
      await context.close();
    } else if (id === 'M4') {
      for (const rate of rates) {
        const context = await browser.newContext({ ignoreHTTPSErrors: true });
        const page = await pageSetup(context);
        const cdp = await context.newCDPSession(page);
        await cdp.send('Emulation.setCPUThrottlingRate', { rate });
        emitAll(await pageRun(page, 'M4', { validators, samples, cpu_slowdown: rate }));
        await context.close();
      }
    } else if (id === 'M5a' || id === 'M5b') {
      const spec = process.env.NODUS_LIGHT_NODES || '';
      const chainIdHex = process.env.NODUS_LIGHT_CHAIN_ID || '';
      need(/^([0-9]+:[0-9a-f]{128},?)+$/.test(spec) && /^[0-9a-f]{64}$/.test(chainIdHex),
           'set NODUS_LIGHT_NODES (wsport:pin128hex,...) and NODUS_LIGHT_CHAIN_ID (64 hex) for a running local network');
      const wsNodes = spec.split(',').filter(Boolean).map(x => { const [wsPort, pin] = x.split(':'); return { wsPort: Number(wsPort), pin }; });
      tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'nodus-light-caddy-'));
      const sites = wsNodes.map((n, i) => `https://127.0.0.1:${caddyBase + i} {\n\ttls internal\n\treverse_proxy 127.0.0.1:${n.wsPort}\n}\n`).join('\n');
      fs.writeFileSync(path.join(tmp, 'Caddyfile'), `{\n\tadmin off\n\tauto_https disable_redirects\n}\n\n${sites}`);
      caddy = cp.spawn('caddy', ['run', '--config', path.join(tmp, 'Caddyfile'), '--adapter', 'caddyfile'],
                        { env: { ...process.env, XDG_DATA_HOME: path.join(tmp, 'data'), XDG_CONFIG_HOME: path.join(tmp, 'config') }, stdio: 'pipe' });
      let caddyOut = '';
      caddy.stderr.on('data', d => { caddyOut += d; });
      // Caddy is ready when every site's port accepts a connection (bounded wait).
      const portOpen = port => new Promise(r => { const s = net.connect(port, '127.0.0.1'); s.once('connect', () => { s.destroy(); r(true); }); s.once('error', () => r(false)); });
      const deadline = Date.now() + 30000;
      for (let i = 0; i < wsNodes.length; i++) {
        while (!(await portOpen(caddyBase + i))) {
          if (Date.now() > deadline) need(false, `Caddy did not open port ${caddyBase + i} within 30 s: ${caddyOut.slice(-300)}`);
          await sleepMs(250);
        }
      }
      const nodes = wsNodes.map((n, i) => ({ port: caddyBase + i, pin: n.pin }));
      const context = await browser.newContext({ ignoreHTTPSErrors: true });
      const page = await pageSetup(context);
      emitAll(await pageRun(page, id, { chainIdHex, nodes, counts: [1, 3, 6] }));
      await context.close();
    }
  } catch (e) {
    emit({ measure: id, made: false, reason: String(e && e.stack || e) });
  } finally {
    await cleanup();
  }
  process.exit(notMade ? 3 : 0);
}

if (IS_NODE && process.argv[1]) {
  const { pathToFileURL } = await import('node:url');
  if (import.meta.url === pathToFileURL(process.argv[1]).href) await main();
}
