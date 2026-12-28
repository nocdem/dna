// The Wiki tells node owners to compare `sha256sum install-node.sh` with a printed value before they run the script.
// Proves: that value, in both languages, on the generated page and in the search index, is the SHA-256 of the
// script in this tree. Fails when the script changes and the Wiki is not rebuilt with the new value.
// Can pass falsely: it reads this tree, not the published sites; both files have to be uploaded together.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

const file = name => readFileSync(new URL(`../${name}`, import.meta.url));
const sum = createHash('sha256').update(file('install-node.sh')).digest('hex');

for (const name of ['wiki/content.mjs', 'wiki/network.html', 'wiki/search-index.json']) {
  test(`${name} prints the checksum of install-node.sh`, () => {
    const text = file(name).toString('utf8');
    const after = text.split('sha256sum install-node.sh').slice(1);
    assert.ok(after.length >= 2, 'the instruction is there in both languages');
    for (const part of after) assert.equal(part.match(/[0-9a-f]{64}/)?.[0], sum);
  });
}
