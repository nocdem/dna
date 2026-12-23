// Nodus Connect — the continuation of a read of a SHARED key across checks.
//
// A key anybody who knows its label may write to (the contact request box of
// an identity, the day bucket of a group) can hold more than the module reads
// in one call (nc_core.h NC_READ_MAX_PAGES). The module therefore reads such a
// key in STEPS: a step ends with the writer the next step continues after
// ("next"; null when the end of the key was reached). This file is the page's
// side of that: per key it holds the writer to continue after and what the
// scan has collected so far, so the next check goes on where the last one
// stopped instead of reading the same first pages again.
//
// NO PAGE ACCESS, NO DOM, NO NETWORK, NO CLOCK: plain data in memory. It is
// never saved (a reload starts every scan again from the beginning of its key,
// which is always correct, only slower), and its owner drops it when Messages
// closes, the vault or the identity changes (the owner is created per open
// session) and when a group is left (drop / prune).
//
//   const scans = createOpenScans(item => item.sender);   // how an item is identified
//   const after = scans.after(key);                        // '' = from the beginning
//   ... the module call with `after` returns { next, ... } ...
//   const s = scans.step(key, { next, items, readable });
//   s.complete  -> the end of the key was reached: s.items is what the WHOLE
//                  scan found (this step's items and every earlier step's);
//                  the scan is gone, the next step starts a new one
//   !s.complete -> cut short: s.items is what the scan holds so far; the next
//                  `after(key)` is where this step stopped
//
// A step that is repeated (same `after`, same items) changes nothing: items
// are kept by identity, the later one replaces the earlier. A step that did
// not run (the call threw) is simply not reported; the scan stays as it was.

const HEX128 = /^[0-9a-f]{128}$/;

export function createOpenScans(idOf = item => item.id) {
  if (typeof idOf !== 'function') throw new TypeError('An item identity function is needed.');
  const scans = new Map();                 // key -> { after, found: Map(id -> item) }

  const held = scan => [...scan.found.values()];

  return {
    // The writer the next step of `key` continues after: '' for a key with no
    // scan under way (from the beginning).
    after(key) { return scans.get(key)?.after ?? ''; },

    // Reports one step of `key`.
    //   next      the module's "next": null (the end of the key), '' (cut short
    //             before any page, nothing to continue after) or 128 lowercase
    //             hex characters (the writer to continue after)
    //   items     what this step found (may be empty)
    //   readable  false when the step's outcome was "unreadable" even though
    //             it names no place to go on (every row expired by this clock):
    //             the end is then NOT taken as reached
    step(key, { next, items = [], readable = true } = {}) {
      if (next !== null && next !== '' && !(typeof next === 'string' && HEX128.test(next))) throw new TypeError('Invalid scan continuation.');
      if (!Array.isArray(items)) throw new TypeError('Invalid scan items.');
      let scan = scans.get(key);
      if (!scan) { scan = { after: '', found: new Map() }; scans.set(key, scan); }
      // A step that starts from the beginning reads the whole key anew: what
      // the scan held before it (a cut-short step that named no place) goes.
      if (scan.after === '') scan.found.clear();
      for (const item of items) scan.found.set(idOf(item), item);
      if (next === null && readable) {
        const whole = held(scan);
        scans.delete(key);
        return { complete: true, items: whole };
      }
      // Cut short: go on after `next`. '' names no place (nothing was read
      // and none was given): the scan stays where it is.
      if (typeof next === 'string' && next !== '') scan.after = next;
      return { complete: false, items: held(scan) };
    },

    // The scan of one key is dropped (a group left, a day no longer read).
    drop(key) { scans.delete(key); },
    // Every key that has a scan under way.
    keys() { return [...scans.keys()]; },
    // Everything is dropped (Messages closed, vault or identity changed).
    clear() { scans.clear(); }
  };
}
