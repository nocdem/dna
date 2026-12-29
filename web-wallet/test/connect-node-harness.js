// Shared helpers of the two browser tests that run a BUILT page (the packaged
// extension, the Connect site) against a RUNNING LOCAL CLUSTER:
// test/browser-extension-requests-node.js and test/browser-connect-page-node.js.
//
// What it does: reads the node's values from the same environment variables as
// test/browser-connect-node.js; copies a build into a temporary directory and
// replaces the network profile (chain id, endpoints, pins) of the shipped
// module in the COPY (src/nodus/send-module.js NODUS_SEND_NETWORK) by the local
// node's, reached as on the real nodes: wss through Caddy (startCaddy, the set-up
// of browser-nodus-caddy.js; the node refuses a WebSocket that does not come from
// its proxy, nodus_ws.c "X-Forwarded-For missing"); reads
// raw records and writes one old-format entry with nodus-cli. Nothing here is
// used by, or changes, a production source: the build in dist-extension/ and
// dist-connect/ stays as it is.
//
// The replacement fails loudly (it throws) unless the shipped network object is
// found exactly once in every file it is found in, at least once overall, and
// the first pinned production node key is gone from every text file afterwards.
// A change of the object's shape in the source therefore stops the test; it is
// never skipped.
//
// Environment (all required, else exit 2 "NOT RUN": a missing prerequisite is
// missing coverage, never a pass), as browser-connect-node.js:
//   NODUS_TEST_WS_PORT   the node's ws_port (the plain WebSocket entry, 127.0.0.1)
//   NODUS_TEST_NODE_FP   the node's identity/nodus.fp (128 hex), or NODUS_TEST_NODE_FP_FILE
//   NODUS_TEST_CHAIN_ID  the chain id (64 hex), or NODUS_TEST_CHAIN_ID_FILE
// Required by the two page tests (moreNodes below), not by browser-connect-node.js:
//   NODUS_TEST_MORE      two or more further nodes of the same cluster, "<ws_port>=<nodus.fp file>" separated by commas.
//                        Messages asks two nodes beside the connected one before it creates a first record
//                        (src/connect/second-nodes.js): with one node alone no account is ever made.
//                        Their entries behind Caddy take the ports after CADDY_TEST_PORT.
// Optional: CADDY_TEST_PORT (default 4443; a port in use fails). `caddy` must be
// on PATH, else NOT RUN.
// Optional, for the raw-record and old-format steps: NODUS_TEST_CLI,
// NODUS_TEST_CLI_SERVER, NODUS_TEST_CLI_PORT (optional), NODUS_TEST_CLI_IDENTITY
// (see browser-connect-node.js). Their absence is counted by the test and ends it
// NOT RUN after the other steps.
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync, statSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { extname, join, normalize } from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { setTimeout as delay } from 'node:timers/promises';

// The production network the shipped module is built with (src/nodus/
// send-module.js). The first production pin is only a marker: after the
// replacement no text file may still hold it.
const PRODUCTION_CHAIN_ID = 'a48d1a785500a1cdecd739ecd53ef0e95b1dc4a7a300f49176a7fa25ae176114';
const PRODUCTION_MARKER_PIN = '03499d1fae35f9e9aaf60a1c3f18d8c7d1ffa49f2c65bd4b6a531bdf8ef92c21c90bf5e64f29fb0b9f689ac20e7dc9df418784c788ffc43c735c9b38253038e0';
// The object literal in source order (chainId, scheme, endpoints, pins), minified or not.
const NETWORK_OBJECT = new RegExp(
  `chainId\\s*:\\s*(["'\`])${PRODUCTION_CHAIN_ID}\\1\\s*,\\s*scheme\\s*:\\s*(["'\`])wss\\2\\s*,\\s*endpoints\\s*:\\s*\\[[^\\]]*\\]\\s*,\\s*pins\\s*:\\s*\\[[^\\]]*\\]`, 'g');

// The built-in nodes as the node book reads them (src/nodus/send-module.js NODUS_BUILT_IN, generated from
// shared/networks/nodus-testnet.json): every attempt of the shipped page takes its addresses from THIS object, so
// it is replaced as well, by the local node and the further ones (NODUS_TEST_MORE).
const BUILT_IN_OBJECT = new RegExp(
  `chainId\\s*:\\s*(["'\`])${PRODUCTION_CHAIN_ID}\\1\\s*,\\s*clearNumber\\s*:\\s*\\d+\\s*,\\s*examinedHeight\\s*:\\s*\\d+\\s*,\\s*ownerAddresses\\s*:\\s*Object\\.freeze\\(\\[[^\\]]*\\]\\)\\s*,\\s*entries\\s*:\\s*Object\\.freeze\\(\\[[^\\]]*\\]\\)`, 'g');

export function nodeEnvOrExit() {
  const read = (name, file) => process.env[name] || (process.env[file] ? readFileSync(process.env[file], 'utf8').trim() : null);
  const wsPort = Number(process.env.NODUS_TEST_WS_PORT), nodeFp = read('NODUS_TEST_NODE_FP', 'NODUS_TEST_NODE_FP_FILE'), chainId = read('NODUS_TEST_CHAIN_ID', 'NODUS_TEST_CHAIN_ID_FILE');
  if (!Number.isInteger(wsPort) || wsPort < 1 || wsPort > 65535 || !/^[0-9a-f]{128}$/.test(nodeFp || '') || !/^[0-9a-f]{64}$/.test(chainId || '')) {
    console.log('NOT RUN: set NODUS_TEST_WS_PORT, NODUS_TEST_NODE_FP[_FILE] (128 hex) and NODUS_TEST_CHAIN_ID[_FILE] (64 hex) for a running localhost node of a whole seven-node cluster on a version-3 chain.');
    process.exit(2);
  }
  if (spawnSync('caddy', ['version']).status !== 0) { console.log('NOT RUN: caddy is not on PATH.'); process.exit(2); }
  const caddyPort = Number(process.env.CADDY_TEST_PORT || 4443);
  const more = (process.env.NODUS_TEST_MORE || '').split(',').filter(Boolean).map((text, i) => {
    const [port, file] = text.split('='), pin = readFileSync(file, 'utf8').trim();
    if (!/^\d+$/.test(port) || !/^[0-9a-f]{128}$/.test(pin) || pin === nodeFp) throw new Error(`NODUS_TEST_MORE: "${text}" is no "<ws_port>=<nodus.fp file>" of another node.`);
    return { wsPort: Number(port), nodeFp: pin, caddyPort: caddyPort + 1 + i };
  });
  return { wsPort, nodeFp, chainId, caddyPort, more };
}

// For the tests that open Messages on a built page: exit 2 without two further nodes (see NODUS_TEST_MORE).
export function moreNodesOrExit(env) {
  if (env.more.length >= 2) return;
  console.log('NOT RUN: set NODUS_TEST_MORE to two further nodes of the cluster ("<ws_port>=<nodus.fp file>,..."): Messages asks two other nodes before it creates an account.');
  process.exit(2);
}

// The node's WebSocket entry behind Caddy (its own certificate): resolves to
// { stop } once Caddy stays up; throws when it does not (a port in use).
export async function startCaddy(env) {
  const work = mkdtempSync(join(tmpdir(), 'connect-caddy-'));
  const site = node => `\nhttps://127.0.0.1:${node.caddyPort} {\n\ttls internal\n\treverse_proxy 127.0.0.1:${node.wsPort}\n}\n`;
  const config = join(work, 'Caddyfile');
  writeFileSync(config, readFileSync(new URL('nodus-caddy.Caddyfile', import.meta.url), 'utf8') + (env.more ?? []).map(site).join(''));
  const caddy = spawn('caddy', ['run', '--config', config, '--adapter', 'caddyfile'], {
    env: { ...process.env, CADDY_TEST_PORT: String(env.caddyPort), CADDY_TEST_WS_PORT: String(env.wsPort),
      XDG_DATA_HOME: join(work, 'data'), XDG_CONFIG_HOME: join(work, 'config') }, stdio: 'pipe' });
  let said = '';
  caddy.stderr.on('data', data => { said = (said + data).slice(-2000); });
  const stop = () => { caddy.kill('SIGKILL'); rmSync(work, { recursive: true, force: true }); };
  await delay(2500);
  if (caddy.exitCode !== null) { stop(); throw new Error(`caddy did not stay up: ${said.slice(-400)}`); }
  return { stop };
}

function walk(directory) {
  const files = [];
  for (const name of readdirSync(directory)) {
    const path = join(directory, name);
    if (statSync(path).isDirectory()) files.push(...walk(path)); else files.push(path);
  }
  return files;
}

// Replaces the shipped network object in every .js / .mjs file under `directory`.
// Returns the list of patched files.
export function patchNetwork(directory, env) {
  const replacement = `chainId:${JSON.stringify(env.chainId)},scheme:"wss",endpoints:[{host:"127.0.0.1",port:${env.caddyPort}}],pins:[${JSON.stringify(env.nodeFp)}]`;
  const builtIn = `chainId:${JSON.stringify(env.chainId)},clearNumber:0,examinedHeight:0,ownerAddresses:Object.freeze([]),entries:Object.freeze([${[env, ...(env.more ?? [])].map((node, i) => `Object.freeze({label:"LOCAL-${i + 1}",host:"127.0.0.1",port:${node.caddyPort},pin:${JSON.stringify(node.nodeFp)},web:!0})`).join(',')}])`;
  const patched = [];
  for (const path of walk(directory).filter(file => /\.m?js$/.test(file))) {
    const text = readFileSync(path, 'utf8');
    const found = [...text.matchAll(NETWORK_OBJECT)].length;
    const foundBuiltIn = [...text.matchAll(BUILT_IN_OBJECT)].length;
    if (found === 0 && foundBuiltIn === 0) continue;
    if (found > 1) throw new Error(`Network replacement: ${found} network objects in ${path}, expected exactly one.`);
    if (foundBuiltIn > 1) throw new Error(`Network replacement: ${foundBuiltIn} built-in node lists in ${path}, expected exactly one.`);
    writeFileSync(path, text.replace(NETWORK_OBJECT, () => replacement).replace(BUILT_IN_OBJECT, () => builtIn));
    patched.push(path);
  }
  if (patched.length === 0) throw new Error('Network replacement: the shipped network object (chain id, scheme "wss", endpoints, pins) was found in no file; the module source changed or the build is not the shipped one.');
  for (const path of walk(directory).filter(file => /\.(m?js|html|json)$/.test(file))) {
    const text = readFileSync(path, 'utf8');
    if (text.includes(PRODUCTION_MARKER_PIN)) throw new Error(`Network replacement: a production node key is still in ${path}.`);
    if (path.endsWith('.js') && patched.includes(path) && !text.includes(replacement)) throw new Error(`Network replacement: the local network is not in ${path}.`);
  }
  return patched;
}

const MIME = { '.js': 'text/javascript', '.mjs': 'text/javascript', '.css': 'text/css', '.html': 'text/html', '.json': 'application/json', '.svg': 'image/svg+xml',
  '.wasm': 'application/wasm', '.woff2': 'font/woff2', '.png': 'image/png', '.txt': 'text/plain' };
// A static server of one directory on 127.0.0.1 (port 0 = any). Returns { url, close }.
export async function serveDirectory(root, port = 0) {
  const server = createServer((req, res) => {
    const path = new URL(req.url, 'http://x').pathname;
    const file = normalize(join(root, path === '/' ? 'index.html' : path));
    try {
      if (!file.startsWith(root) || !statSync(file).isFile()) throw new Error('not found');
      res.writeHead(200, { 'content-type': MIME[extname(file)] || 'application/octet-stream' });
      res.end(readFileSync(file));
    } catch { res.writeHead(404); res.end(); }
  });
  await new Promise((ok, no) => { server.once('error', no); server.listen(port, '127.0.0.1', ok); });
  return { url: `http://127.0.0.1:${server.address().port}`, close: () => new Promise(done => { server.close(done); server.closeAllConnections(); }) };
}

// nodus-cli: the optional raw-record and old-format steps.
export function cliConfig() {
  const path = process.env.NODUS_TEST_CLI, server = process.env.NODUS_TEST_CLI_SERVER, port = process.env.NODUS_TEST_CLI_PORT, identity = process.env.NODUS_TEST_CLI_IDENTITY;
  return path && server && identity ? { path, server, port, identity } : null;
}
function cliArguments(cli, rest) { return ['-s', cli.server, ...(cli.port ? ['-p', cli.port] : []), '-i', cli.identity, ...rest]; }
// Writes one OPEN entry under `keyText` as the CLI's identity. The value is plain printable text.
export function cliPutOpen(cli, keyText, valueText, ttlSeconds = 3600) {
  const run = spawnSync(cli.path, cliArguments(cli, ['put', '--open', '--ttl', String(ttlSeconds), keyText, valueText]), { encoding: 'latin1' });
  if (run.status !== 0) throw new Error(`nodus-cli put ${keyText}: exit ${run.status}\n${run.stdout}${run.stderr}`);
}

// A body printable-ASCII as it is except the backslash and every other byte as \xNN (nodus-cli cli_print_body).
export function decodeBody(text) {
  const out = [];
  for (let i = 0; i < text.length;) {
    if (text[i] === '\\') {
      if (!/^\\x[0-9a-f]{2}$/.test(text.slice(i, i + 4))) throw new Error(`a body escape at ${i}`);
      out.push(parseInt(text.slice(i + 2, i + 4), 16)); i += 4;
    } else { out.push(text.charCodeAt(i)); i += 1; }
  }
  return Buffer.from(out);
}
