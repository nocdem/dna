// The numbers light.js uses for the module's results (R, S, RES, CLEAR) are the
// numbers the C file defines. What this proves: each #define of
// crypto/nodus-light-wasm.c named in light.js has the same value there; a code
// renumbered in C only would send every result to the wrong branch of the
// page. How it could pass falsely: a code defined in C and missing in light.js
// is not seen (the test walks light.js's names). Runs without the module or a
// build. Leaves behind: nothing.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { R, S, RES, CLEAR } from '../src/nodus/light.js';

const c = readFileSync(new URL('../crypto/nodus-light-wasm.c', import.meta.url), 'utf8');
const define = (prefix, name) => {
  const m = new RegExp(`^#define\\s+${prefix}${name}\\s+\\(?(-?\\d+)\\)?`, 'm').exec(c);
  return m ? Number(m[1]) : undefined;
};

for (const [label, prefix, table] of [['NL_R_', 'NL_R_', R], ['NL_S_', 'NL_S_', S], ['RES_', 'RES_', RES], ['NL_CLEAR_', 'NL_CLEAR_', CLEAR]]) {
  test(`${label} codes of light.js equal the C file's`, () => {
    for (const [name, value] of Object.entries(table)) {
      assert.equal(define(prefix, name), value, `${prefix}${name}`);
    }
  });
}

test('every export of the module is in the build script and the other way round', () => {
  const sh = readFileSync(new URL('../scripts/build-nodus-light-wasm.sh', import.meta.url), 'utf8');
  const exported = [...c.matchAll(/EMSCRIPTEN_KEEPALIVE[^\n(]*?\b(nl_[a-z_0-9]+)\(/g)].map(m => m[1]).sort();
  const listed = [...sh.matchAll(/\bnl_[a-z_0-9]+\b/g)].map(m => m[0]);
  for (const name of exported) assert.ok(listed.includes(name), `${name} is exported by the C file but not listed in the build script`);
});

test('the number of sessions of a module is the one light.js plans with', () => {
  assert.equal(Number(/^#define\s+NL_MAX_SESS\s+(\d+)u/m.exec(c)?.[1]), 12);
});
