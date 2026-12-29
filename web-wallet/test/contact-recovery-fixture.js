// Browser-only isolated fixture. Real shipped WASM identity/history/state codec
// and IndexedDB; network exports below are explicit in-memory answers. No live
// node, real account, signature/transport assertion, or production test hook.
import { createNodusSendModule, NODUS_SEND_NETWORK } from '../src/nodus/send-module.js';
import { nodusSigningSeed } from '../src/nodus/derive.js';
import { createNodusConnectCore, CONTACT_ACCEPTED_MSG } from '../src/connect/core.js';
import { createMessagesSession } from '../src/connect/ui/messages.js';
import { openHistoryStore, databaseNameForVault, STORE_MESSAGES } from '../src/connect/store.js';

export async function recoveryFixture(root, remoteMode = false) {
  const vectors = (await (await fetch('/test/fixtures/pq-receive.json')).json()).vectors;
  const LIST_SEQ = '1793000001';
  const SECOND_NODES = [1, 2].map(n => ({ host: `198.51.100.${n}`, port: 443, pin: `f${n}`.repeat(64), owner: `e${n}`.repeat(64) }));
  const OLD = '5a'.repeat(32), OFFER = '6b'.repeat(32), OTHER = '7c'.repeat(64), REMOVED = '8d'.repeat(64);
  // `statuses[export]`: { status, stage, arrived } makes the next call of that
  // request write end with that status instead of 'sent' (once; cleared when
  // used). `arrived` puts the record into the box anyway (the "not confirmed"
  // case: it may or may not have arrived). `ownFormat[fp]`: what nc_request_own
  // answers for a pending request to fp ('new' | 'old' | 'none').
  // `oldFormat[owner]`: the writers nc_requests_get lists as old-format entries
  // of that owner's box. `offered[from + '>' + to]`: the salt the last request
  // from `from` to `to` was written with. `actions`: what the extension window
  // (remote mode only) sent to the worker session, as { name, fields }.
  const net = { inbox: {}, lists: {}, reads: [], writes: [], outcomes: {}, secondReads: [], failAck: false, failSeal: 0, failAfterAck: false, heldAck: null,
    statuses: {}, ownFormat: {}, oldFormat: {}, nextOf: {}, offered: {}, ownReads: [], actions: [] };
  const actors = {};
  const time = () => String(Math.floor(Date.now() / 1000));
  // Every request the fake module writes gets its OWN salt, never zero and
  // never equal to another: a fixture that handed every request the same salt
  // could not tell an acceptance of one request from an acceptance of another.
  let saltCounter = 0;
  const freshSalt = () => { saltCounter += 1; return saltCounter.toString(16).padStart(2, '0').repeat(32); };
  // An acceptance names the salt of the request it answers (`answers`); a
  // request names nothing (null).
  const record = (sender, acceptance = false, salt = OFFER, timestamp = time(), answers = null) => ({
    sender, acceptance, salt, timestamp, expiry: String(BigInt(timestamp) + 604800n),
    message: acceptance ? CONTACT_ACCEPTED_MSG : 'Synthetic reconnect request',
    answers: acceptance ? answers : null,
  });
  // The forced answer of a request write (`net.statuses`), taken once. It is
  // the module's own shape: { status, stage } ('key' = stopped in the key
  // lookup, 'store' = the store ended so); `arrived` is the fixture's own flag
  // and is not part of the answer.
  const takeForced = name => {
    const f = net.statuses[name]; delete net.statuses[name];
    return f ? { status: f.status, stage: f.stage || 'store', arrived: f.arrived === true } : undefined;
  };
  const answerOf = f => ({ status: f.status, stage: f.stage });
  // A write that never left: the key lookup stopped it, or the clock / the
  // send did. The others (busy from the store, not confirmed) were tried.
  const stoppedEarly = f => !!f && !f.arrived && (f.stage === 'key' || f.status === 'clock' || f.status === 'not_sent');
  const put = (to, r) => { net.inbox[to] = [...(net.inbox[to] || []).filter(x => x.sender !== r.sender), structuredClone(r)]; };
  for (const [i, label] of ['a', 'b'].entries()) {
    const phrase = vectors[i].phrase;
    let mod = await createNodusSendModule(NODUS_SEND_NETWORK, {});
    const { fingerprint: fp } = await mod.identify({ seed: nodusSigningSeed(phrase) });
    const vaultId = btoa(String.fromCharCode(...new Uint8Array(16).fill(i + 101)));
    let queue = Promise.resolve();
    const profile = who => ({ outcome: 'found', why: 'none', record: '{}',
      profile: { fingerprint: who, name: '', claimed_name: '', has_mlkem: true } });
    // `second`: the call goes to another node over the second session (plan 6.8): an account that never made a list has none there
    const wrap = (api, second = false) => {
      let fake;
      return {
        ...api,
        num(name, types, args) {
          fake = undefined;
          if (name === 'nc_hist_encrypt' && net.failSeal > 0) { net.failSeal--; throw new Error('Synthetic storage failure'); }
          return api.num(name, types, args);
        },
        str: name => name === 'nc_result' && fake !== undefined ? JSON.stringify(fake) : api.str(name),
        async call(name, types, args = []) {
          fake = undefined;
          switch (name) {
            case 'nc_profile_get': case 'nc_profile_load':
              if (net.heldProfile && args[0] === net.holdProfileFp) { net.profileHeld = true; await net.heldProfile; }
              fake = args[0] === net.unavailableProfile ? { outcome: 'unreadable', why: 'timeout' } : profile(args[0]); break;
            case 'nc_contacts_get': {
              if (!second) net.reads.push({ owner: fp, name }); else net.secondReads.push({ owner: fp, name });
              const outcome = second ? (net.lists[fp]?.length ? 'found' : 'empty') : net.outcomes[fp] || 'found';
              if (outcome === 'throw') throw new Error('Synthetic contact list unavailable');
              fake = { outcome, ...(outcome === 'found' ? { seq: LIST_SEQ } : {}), why: outcome === 'unreadable' ? 'timeout' : 'none', contacts: outcome === 'found' ? structuredClone(net.lists[fp] || []) : [] };
              break;
            }
            // `nextOf[fp]`: the box is read only up to that writer (a step of a longer box).
            case 'nc_requests_get': fake = { outcome: 'found', requests: structuredClone(net.inbox[fp] || []), old_format: [...(net.oldFormat[fp] || [])], next: net.nextOf[fp] ?? null }; break;
            case 'nc_request_new': {
              const forced = takeForced(name);
              if (stoppedEarly(forced)) { fake = answerOf(forced); break; }
              net.writes.push({ owner: fp, name, args });
              const salt = freshSalt();
              if (!forced || forced.arrived) { net.offered[`${fp}>${args[0]}`] = salt; put(args[0], record(fp, false, salt)); }
              fake = forced ? answerOf(forced) : { status: 'sent', salt };
              break;
            }
            case 'nc_request_approve': {
              const forced = takeForced(name);
              if (stoppedEarly(forced)) { fake = answerOf(forced); break; }
              net.writes.push({ owner: fp, name, args });
              if (net.heldAck) await net.heldAck;
              if (net.failAck) throw new Error('Synthetic acknowledgement unavailable');
              if (!forced || forced.arrived) put(args[0], record(fp, true, args[1], time(), args[2]));
              fake = forced ? answerOf(forced) : { status: 'sent' };
              if (net.failAfterAck && !forced) { net.failAfterAck = false; net.failSeal = 1; }
              break;
            }
            case 'nc_request_withdraw':
              net.writes.push({ owner: fp, name, args });
              net.inbox[args[0]] = (net.inbox[args[0]] || []).filter(x => x.sender !== fp); fake = { status: 'sent' }; break;
            case 'nc_request_own':
              net.ownReads.push({ owner: fp, to: args[0] });
              fake = { outcome: 'found', why: 'none', format: net.ownFormat[args[0]] || 'new' }; break;
            case 'nc_contacts_add': {
              // the module creates a FIRST list only with the permission (args[1] = 1, connect/nc_contactlist.c): without it nothing is stored
              const contacts = net.lists[fp] ||= [], created = contacts.length === 0;
              if (created && args[1] !== 1) { fake = { status: 'wait', outcome: 'empty', created: false }; break; }
              net.writes.push({ owner: fp, name, args });
              for (const c of JSON.parse(args[0])) if (!contacts.some(x => x.fp === c.fp)) contacts.push(c);
              fake = { status: 'published', outcome: created ? 'empty' : 'found', created, put: { outcome: 'stored', seq: LIST_SEQ, end: '0' } }; break;
            }
            case 'nc_salt_reconcile':
              net.reads.push({ owner: fp, name, args });
              fake = { status: 'nothing_to_write', outcome: 'found', choice: 'keep_local', salt: args[1] || OLD }; break;
            case 'nc_contact_reads':
              fake = { contacts: JSON.parse(args[0]).map(c => ({ ack: { outcome: 'empty' }, days: c.days.map(d => ({ outcome: 'empty', day: d.day, messages: [] })) })) }; break;
            case 'nc_ack_send': fake = {}; break;
            // A regression must never accidentally exercise a message send.
            case 'nc_outbox_send': throw new Error('This fixture forbids message sending');
            case 'nc_unlock': return api.call(name, types, args);
            default: throw new Error(`Unexpected synthetic network export: ${name}`);
          }
          return 0;
        },
      };
    };
    const serial = run => { const p = queue.then(() => mod.connect(api => run(wrap(api)))); queue = p.catch(() => {}); return p; };
    const client = { state: 'ready', fingerprint: fp, localConnectable: true, nameable: false,
      connect: serial, connectLocal: serial, connectSync: run => mod.connectSync(api => run(wrap(api))),
      // two nodes of different owners say whether a first record exists, and read it back (src/connect/second-nodes.js)
      serverFingerprint: () => 'f0'.repeat(64),
      withSecond: async (target, use) => use({ pin: target.pin, connect: run => { const p = queue.then(() => mod.connect(api => run(wrap(api, true)))); queue = p.catch(() => {}); return p; } }),
      verifier: { listed: async () => ({ learned: true, locked: false }), entryNodes: () => [], ourNodes: () => [], leave() {},
        draw: async ({ skip, chosen }) => SECOND_NODES.find(n => !skip.includes(n.pin) && !chosen.some(c => c.owner === n.owner)) ?? null } };
    actors[label] = { phrase, fp, mod, client, vaultId, session: null,
      async restart() {
        // nc_lock is terminal for a module instance, just like the production
        // wallet lifecycle. Reopen with a new module and the SAME public fixture.
        await queue; mod.lock(); mod = await createNodusSendModule(NODUS_SEND_NETWORK, {});
        const identified = await mod.identify({ seed: nodusSigningSeed(phrase) });
        if (identified.fingerprint !== fp) throw new Error('Synthetic identity changed');
        actors[label].mod = mod;
      },
    };
    net.lists[fp] = [];
  }
  const a = actors.a, b = actors.b;
  net.lists[b.fp] = [{ fp: a.fp, salt: OLD }];
  async function withStore(label, run) {
    const x = actors[label]; await x.restart();
    const core = createNodusConnectCore({ nodus: x.client });
    await core.unlock({ words: new TextEncoder().encode(x.phrase), fresh: false });
    const store = await openHistoryStore({ core, vaultId: x.vaultId });
    try { return await run(store); } finally { store.close(); core.lock(); }
  }
  await withStore('b', async store => {
    store.state.contacts.push({ fp: a.fp, salt: OLD, listed: true });
    store.state.removed.push(REMOVED);
    store.state.nextSeq = '2';
    await store.save(store.state, [{ seq: '1', fp: a.fp, dir: 'in', text: 'KEPT SYNTHETIC HISTORY', remoteSeq: '12', at: Date.now(), senderTs: time() }]);
  });
  let view;
  async function open(label) {
    const x = actors[label]; x.session?.close();
    if (label === 'b') { view?.close(); root.replaceChildren(); }
    await x.restart();
    const session = createMessagesSession({ onChange: () => {
      if (label === 'b' && remoteMode) queueMicrotask(() => view?.applySnapshot(session.snapshot()));
    } });
    x.session = session;
    if (label === 'b') {
      view = remoteMode ? createMessagesSession({ remote: async (name, fields) => {
        // What the extension window sends to the worker, as it sends it.
        net.actions.push({ name, fields: structuredClone(fields) });
        try { return await session.action(name, fields); } finally { view.applySnapshot(session.snapshot()); }
      } }) : session;
      view.mountMessages(root);
    }
    await session.open({ client: x.client, phrase: x.phrase, vaultId: x.vaultId, fresh: false });
    return session.snapshot();
  }
  async function messageBytes(label) {
    const db = await new Promise((resolve, reject) => { const r = indexedDB.open(databaseNameForVault(actors[label].vaultId)); r.onsuccess = () => resolve(r.result); r.onerror = () => reject(r.error); });
    try {
      const values = await new Promise((resolve, reject) => { const r = db.transaction(STORE_MESSAGES).objectStore(STORE_MESSAGES).getAll(); r.onsuccess = () => resolve(r.result); r.onerror = () => reject(r.error); });
      return values.map(r => Object.fromEntries(Object.entries(r).map(([k, v]) => [k, ArrayBuffer.isView(v) ? [...v] : v instanceof ArrayBuffer ? [...new Uint8Array(v)] : v])));
    } finally { db.close(); }
  }
  return { actors, net, OLD, OFFER, OTHER, REMOVED, record, put, freshSalt, open, messageBytes,
    state: label => actors[label].session.snapshot(),
    action: (label, name, input) => actors[label].session.action(name, input),
    // Pressing Accept / Reconnect: the action carries the time of the request the
    // screen shows (plan 4.4 rule 5; a missing time is refused), here the time of
    // the request the session holds for that person.
    press(label, fp) {
      const shown = actors[label].session.snapshot().requests.find(x => x.sender === fp);
      return actors[label].session.action('contactAccept', { fp, timestamp: shown?.timestamp });
    },
    requests: () => view.messagesNavigate('requests'),
    async stored(label) { actors[label].session.close(); return withStore(label, s => structuredClone(s.state)); },
    close() { view?.close(); for (const x of Object.values(actors)) { x.session?.close(); x.mod.lock(); } },
  };
}
