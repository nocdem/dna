import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

async function listen(server) {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return server.address().port;
}

test('Scan preview forwards current reads and rejects unsupported requests', { timeout: 15000 }, async t => {
  const requests = [];
  const upstream = createServer((request, response) => {
    requests.push({ method: request.method, url: request.url });
    response.writeHead(200, { 'Content-Type': 'application/json' });
    response.end(JSON.stringify({ path: request.url }));
  });
  const upstreamPort = await listen(upstream);
  t.after(() => { upstream.closeAllConnections(); upstream.close(); });

  // Reserve a free port, then let the preview's own listener claim it.
  const reservation = createServer();
  const port = await listen(reservation);
  await new Promise(resolve => reservation.close(resolve));
  const preview = spawn(process.execPath, [fileURLToPath(new URL('../server.mjs', import.meta.url))], {
    env: { ...process.env, HOST: '127.0.0.1', PORT: String(port), SCAN_API_ORIGIN: `http://127.0.0.1:${upstreamPort}` },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  t.after(async () => {
    if (preview.exitCode === null && preview.signalCode === null) {
      const exited = once(preview, 'exit');
      preview.kill();
      await exited;
    }
  });
  let output = '';
  preview.stderr.on('data', bytes => { output += bytes; });
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`Preview did not start: ${output}`)), 5000);
    const fail = code => { clearTimeout(timer); reject(new Error(`Preview exited ${code}: ${output}`)); };
    preview.once('exit', fail);
    preview.once('error', error => { clearTimeout(timer); reject(error); });
    preview.stdout.on('data', bytes => {
      output += bytes;
      if (output.includes('Nodus is running at')) {
        clearTimeout(timer);
        preview.removeListener('exit', fail);
        resolve();
      }
    });
  });
  const read = (path, options = {}) => fetch(`http://127.0.0.1:${port}${path}`, {
    ...options, signal: AbortSignal.timeout(3000),
  });
  const fingerprint = 'ab'.repeat(64);
  const evmAddress = 'cd'.repeat(32);
  for (const path of [
    '/releases/720?limit=100&from=25',
    `/evm/contract/${evmAddress}?limit=25&before=720:0`,
    '/payday/17280?limit=100', '/stats', '/block/720', '/tx/720:0',
    `/address/${fingerprint}?limit=25`, `/rewards/${fingerprint}?release_before=720`,
  ]) {
    await t.test(`forwards ${path}`, async () => {
      const response = await read('/scan/api' + path);
      assert.equal(response.status, 200);
      assert.deepEqual(await response.json(), { path: '/api' + path });
      assert.deepEqual(requests.at(-1), { method: 'GET', url: '/api' + path });
    });
  }
  await t.test('HEAD preserves status without a response body', async () => {
    const response = await read('/scan/api/releases/720?limit=100', { method: 'HEAD' });
    assert.equal(response.status, 200);
    assert.equal(await response.text(), '');
  });
  await t.test('invalid routes and writes never reach the indexer', async () => {
    const before = requests.length;
    for (const path of ['/releases/0', '/releases/-1', '/releases/abc', `/evm/contract/${evmAddress.slice(1)}`, `/evm/contract/${evmAddress}0`, '/admin', '/releases/720/extra']) {
      const response = await read('/scan/api' + path);
      assert.equal(response.status, 404, path);
      await response.text();
    }
    const response = await read('/scan/api/releases/720', { method: 'POST' });
    assert.equal(response.status, 405);
    await response.text();
    assert.equal(requests.length, before);
  });
});
