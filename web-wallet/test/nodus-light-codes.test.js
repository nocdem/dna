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
import { R, S, RES, CLEAR, MODULE_MAX_SESSIONS } from '../src/nodus/light.js';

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

// The two arrays of the build script (exports_common, exports_test), read as the
// script writes them, against the EMSCRIPTEN_KEEPALIVE functions of the C file,
// in BOTH directions; and the test-only ones must lie inside #ifdef
// NODUS_LIGHT_TEST (a test export in the shipped module is what the script's
// symbol check exists to catch, this is the same fact from the source).
function scriptArray(sh, name) {
  const m = new RegExp(`^${name}=\\(([^)]*)\\)`, 'm').exec(sh);
  assert.ok(m, `the array ${name} is not in the build script`);
  return m[1].replace(/#[^\n]*/g, ' ').split(/\s+/).filter(Boolean);
}
const keepalive = text => [...text.matchAll(/EMSCRIPTEN_KEEPALIVE[^\n(]*?\b(nl_[a-z_0-9]+)\(/g)].map(m => m[1]);

test('the export lists of the build script are the C file\'s EMSCRIPTEN_KEEPALIVE functions, both ways', () => {
  const sh = readFileSync(new URL('../scripts/build-nodus-light-wasm.sh', import.meta.url), 'utf8');
  const common = scriptArray(sh, 'exports_common').filter(n => n.startsWith('nl_'));
  const testOnly = scriptArray(sh, 'exports_test');
  const inC = keepalive(c);
  // everything the script lists exists in the C file
  for (const name of [...common, ...testOnly]) assert.ok(inC.includes(name), `${name} is listed by the script but is not an export of the C file`);
  // everything the C file exports is listed
  for (const name of inC) assert.ok(common.includes(name) || testOnly.includes(name), `${name} is exported by the C file but not listed by the script`);
  // the test-only ones are inside the test #ifdef, the shipped ones are not
  const tests = c.slice(c.indexOf('#ifdef NODUS_LIGHT_TEST\n/* nl_test_allow_local'));
  const tail = tests.slice(0, tests.indexOf('#endif'));
  for (const name of testOnly) assert.ok(keepalive(tail).includes(name), `${name} is test-only but outside #ifdef NODUS_LIGHT_TEST`);
  for (const name of common) assert.ok(!keepalive(tail).includes(name), `${name} is shipped but inside the test block`);
});

test('the session limit light.js plans with is the C file\'s', () => {
  const inC = Number(/^#define\s+NL_MAX_SESS\s+(\d+)u/m.exec(c)?.[1]);
  assert.equal(MODULE_MAX_SESSIONS, inC);
});
