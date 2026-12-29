// The connection of Connect's own page (standalone.js): one identified client that connects, is tried again after a fixed, growing
// wait, and can leave a node. The page keeps no recovery words, so it cannot make a new client as the wallet does (src/app.js
// RECONNECT): the SAME client closes its connection and connects again (src/nodus/client.js disconnect), and Messages keeps what it
// shows meanwhile. No DOM: test/connect-connection.test.js.
//   client    src/nodus/client.js, identified
//   alive()   whether this opening of the page is still the current one; nothing is done once it is not
//   list      the node list (src/nodus/node-book.js): status().locked, isEntry(fp)
//   onReady() after each connection that stays; onFailed(waitSeconds, attempt) after a failed attempt; onAttempt(n) before each
export const RETRY_MS = [5000, 10000, 20000, 40000, 60000];
export function createConnection({ client, alive, list, onReady, onFailed, onAttempt, sleep = ms => new Promise(resolve => { setTimeout(resolve, ms); }) }) {
  // A final refusal locks the client, and the page with it (standalone.js onState).
  async function loop() {
    for (let attempt = 0; alive(); attempt++) {
      onAttempt?.(attempt + 1);
      try {
        await client.connectNetwork();
        if (!alive()) return;
        // two signed histories were found while this attempt ran and it ended at a learned node: not there, again at once (the
        // addresses of the next attempt are entry nodes only)
        if (list()?.status().locked && !list().isEntry(client.serverFingerprint())) { await client.disconnect(); continue; }
        onReady();
        return;
      } catch {
        if (!alive() || !client.identified) return;
        const wait = RETRY_MS[Math.min(attempt, RETRY_MS.length - 1)];
        onFailed?.(wait / 1000, attempt + 1);
        await sleep(wait);
      }
    }
  }
  return {
    loop,
    // The node the session is at gave a false answer, or none where others had one (node-book.js onLeave), or two signed histories
    // were found while it is, or may be redialled, at a learned node (onLocked): the connection is closed and made again to other
    // addresses, with the same identity. Without a session there is nothing to leave: the attempt under way looks at the lock itself.
    async leave() {
      if (!alive() || client.state !== 'ready') return;
      try { await client.disconnect(); } catch { return; /* a client that ended says so itself (onState) */ }
      if (alive()) await loop();
    }
  };
}
