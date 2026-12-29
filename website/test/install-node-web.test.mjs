// install-node.sh, the browser entry (plan docs/plans/approved/2026-12-29-wallet-node-list.md, section 8;
// package I1, rows of section 12.1): Caddy behind the service nodus-web on port 443, set up for a new node,
// and for an existing node only when its owner says yes.
//
// What it proves, with stand-ins for ss, systemctl, apt-get, ufw, gpg, curl, dpkg-query, journalctl, useradd,
// userdel and getent on PATH (the script's functions are loaded by sourcing it without its last line, as in
// install-node-clock.test.mjs; `sleep` is a no-op; every path the functions use points into a scratch folder):
//  - the 8.2 texts are the plan's, by equality: works (two lines), the node does not answer behind the
//    certificate, port 443 / port 4005 in use, a Caddy that is already there (program, folder, package,
//    service, package source), no certificate, the limit with the time the service named;
//  - a new install with everything free: the journal ends "done", the settings of nodus-web are the runbook's
//    plus HTTP/1.1 only, no trusted_proxies (so Caddy writes the last X-Forwarded-For value), the package
//    service is blocked (masked) BEFORE the package is installed, only our own source is refreshed, our
//    own file names are used, the source may deliver the package caddy only;
//  - a key whose fingerprint (or number of keys) is not the expected one stops the step before anything is
//    installed from it; a Caddy older than 2.11.2 takes everything back;
//  - an existing node without an answer, with "no", with --yes, with --no-web: settings and firewall are byte for
//    byte as before and nothing was called but looking; "yes" and --web set the entry up, the settings gain
//    exactly one line, a node that does not start with it gets its old settings back;
//  - a run that is cut off (SIGKILL) at EVERY call of an external program, for a new node and for an existing
//    one, and then started again, ends in the state before the setup (every file, setting, service state, package
//    and firewall rule as before) - or, when it was not cut off at all, in the state with the entry;
//  - what the package's purge deletes (/var/lib/caddy, /var/log/caddy, the user and group caddy; the stand-in of
//    the purge deletes them as the real one does) counts as "a Caddy that is already here": nothing is installed;
//  - "Certificate: received, port 443 is open to the internet." only for a certificate that arrived after nodus-web
//    was started in this run; an older valid one (the folder is kept) gets its own sentence;
//  - temporary files have fixed names and the next run removes them; mv and cp tick like the other stand-ins, so
//    the sweep also cuts between writing a temporary file and moving it;
//  - removal takes away what was added, keeps the certificate folder and leaves foreign files alone;
//  - step 8: nodus-web is restarted only when its program on disk is newer than the running one;
//  - the trial variable NODUS_WEB_ACME_CA switches the certificate service in the settings, is checked, and is
//    never set by the script; option combinations that make no sense are refused before anything happens.
// Compile flags / environment: none (STAGEF_* and NODUS_FAULT_* are not used).
// Leaves behind: nothing (every world is a mkdtemp folder, removed afterwards). No real systemctl, apt-get, ufw,
// ss, curl or gpg can run: PATH holds only the stand-ins and links to a few coreutils.
// How it can falsely pass: the stand-ins answer as this test assumes a real machine answers. That the package
// caddy's service really stays blocked, that Let's Encrypt gives a certificate for an IP address to Caddy 2.11.9
// with these settings, what ss, ufw and journalctl print on a real system, whether `auto_https
// disable_redirects` keeps Caddy off port 80, and the real text of a rate-limit answer can only be seen on a real
// server (package I1's real runs). The cut-off sweep cuts at calls of external programs, not between two lines
// of the script that call none.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import {
  mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, chmodSync, existsSync,
  symlinkSync, readdirSync, readlinkSync, lstatSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

const SCRIPT = fileURLToPath(new URL('../install-node.sh', import.meta.url));
const IP = '203.0.113.10';

// ---- the texts of plan 8.2 (by equality) -------------------------------------------------------------------
const T_CERT = 'Certificate: received, port 443 is open to the internet.';
const T_WORKS = 'Entry: the node answers. Wallets in a browser can now reach it.';
const T_NO_ANSWER = 'Entry: the node does not answer behind the certificate. Wallets in a browser cannot use it yet. The node itself works.';
const T_CADDY = 'Caddy is already installed here, so wallets in a browser cannot reach this node. Everything else works: the node is complete and earns the same. Nothing of Caddy was changed.';
const inUse = (prog, port) => `${prog} is already on this server and uses port ${port}, so wallets in a browser cannot reach this node. Everything else works: the node is complete and earns the same. Nothing of ${prog} was changed.`;
const T_NO_CERT = `There is no certificate for ${IP} yet. The usual reason: port 443 cannot be reached from the internet. The node works; only wallets in a browser cannot reach it yet. If your provider has a firewall page, open TCP 443 there. At home, forward port 443 in the router. Nothing else to do: it is tried again by itself.`;
const T_LIMIT = time => `Let's Encrypt gives no certificate for this address before ${time}. It is tried again by itself.`;
const T_QUESTION = "ASK: Wallets in a browser cannot reach this node. Set that up? It changes the node's settings and needs port 443. [y/N] ";
const T_AS_BEFORE = 'The node itself works. It runs without a browser entry.';
// The script prints its lines with this prefix (say()).
const S = text => `install-node: ${text}`;

const CONF = '{\n  "bind_ip": "0.0.0.0",\n  "external_ip": "203.0.113.10",\n  "identity_path": "/var/lib/nodus/identity",\n  "network_file": "/etc/nodus-network.json"\n}\n';
const CONF_WS = CONF.replace('\n}\n', ',\n  "ws_port": 4005\n}\n');
const EXPECTED_CADDYFILE = `{
    default_sni ${IP}
    admin off
    auto_https disable_redirects
    servers {
        protocols h1
    }
}

https://${IP} {
    tls {
        issuer acme {
            profile shortlived
            disable_http_challenge
        }
    }
    reverse_proxy 127.0.0.1:4005
}
`;
const GPG_OK = [
  'pub:-:4096:1:155B6D79CA56EA34:1459530465:::-:::scSC::::::23::0:',
  'fpr:::::::::65760C51EDEA2017CEA2CA15155B6D79CA56EA34:',
  'uid:-::::1459530465::5DC4EF9D2C43F76F794A3D222C63D6FFA263435E::Caddy Web Server <contact@caddyserver.com>::::::::::0:',
  'sub:e:2048:1:5884A18B779C85D1:1459530465:1711818465:::::e::::::23:',
  'fpr:::::::::15136FB52CCAE0C37FD951B45884A18B779C85D1:',
  '',
].join('\n');
const WS_101 = 'HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n';

// ---- the stand-ins ------------------------------------------------------------------------------------------
// Each one logs its call, then "ticks": when CUT_N is the number of this call (all stand-ins counted together),
// the whole driver process is killed with SIGKILL before the call does anything. State lives in files in $STATE.
const FAKELIB = String.raw`
log() { echo "$*" >> "$STATE/calls"; }
tick() {
  local n
  n=$(( $(cat "$STATE/cutcount" 2>/dev/null || echo 0) + 1 ))
  echo "$n" > "$STATE/cutcount"
  if [ -n "$CUT_N" ] && [ "$n" = "$CUT_N" ]; then
    echo "cut at call $n: $*" >> "$STATE/cutlog"
    kill -9 "$DRIVER_PID"
    exit 137
  fi
}
unit() { echo "$1" | sed 's/[.]service$//'; }
last() { local l; for l in "$@"; do :; done; echo "$l"; }
`;
const HEAD = name => `#!/bin/bash\n. "$FAKELIB"\nlog "${name} $*"; tick ${name} "$@"\n`;
const FAKES = {
  systemctl: HEAD('systemctl') + String.raw`
cmd=$1; shift
case "$cmd" in
  show) cat "$STATE/mainpid"; exit 0 ;;
  is-active)
    u=$(unit "$(last "$@")"); s=$(cat "$STATE/unit.$u" 2>/dev/null || echo inactive)
    case " $* " in *" --quiet "*) ;; *) echo "$s" ;; esac
    [ "$s" = active ] ;;
  is-enabled)
    u=$(unit "$(last "$@")")
    if [ -f "$STATE/enabled.$u" ]; then echo enabled; exit 0; fi
    echo disabled; exit 1 ;;
  list-unit-files)
    u=$(unit "$(last "$@")")
    if [ -f "$STATE/installed.$u" ]; then echo "$u.service disabled enabled"; fi
    exit 0 ;;
  restart)
    u=$(unit "$(last "$@")")
    if [ -f "$STATE/restart_fail.$u" ]; then exit 1; fi
    echo active > "$STATE/unit.$u"
    if [ "$u" = nodus-core ]; then
      if grep -q '"ws_port"' "$CONF" && [ ! -f "$STATE/core_wont_start_with_ws" ]; then
        touch "$STATE/ss_4005"
      else
        rm -f "$STATE/ss_4005"
      fi
    fi
    exit 0 ;;
  mask) touch "$STATE/masked.$(unit "$(last "$@")")"; exit 0 ;;
  unmask) rm -f "$STATE/masked.$(unit "$(last "$@")")"; exit 0 ;;
  enable)
    u=$(unit "$(last "$@")")
    if [ -f "$STATE/start_fail.$u" ]; then exit 1; fi
    touch "$STATE/enabled.$u"; echo active > "$STATE/unit.$u"
    if [ -f "$STATE/die_after_start" ]; then echo failed > "$STATE/unit.$u"; fi
    if [ "$u" = nodus-web ] && [ -f "$STATE/cert_on_start" ]; then
      d="$FAKE_CERT_DIR/certificates/acme-v02.api.letsencrypt.org-directory/$CERT_IP"
      mkdir -p "$d"; echo CERT > "$d/$CERT_IP.crt"
    fi
    exit 0 ;;
  disable)
    u=$(unit "$(last "$@")"); rm -f "$STATE/enabled.$u" "$STATE/unit.$u"; exit 0 ;;
  *) exit 0 ;;
esac
`,
  ss: HEAD('ss') + String.raw`
cat "$STATE/ss_out" 2>/dev/null
if [ -f "$STATE/ss_4005" ]; then echo "LISTEN 0 4096 127.0.0.1:4005 0.0.0.0:*"; fi
exit 0
`,
  'apt-get': HEAD('apt-get') + String.raw`
case "$1" in
  update) if [ -f "$STATE/apt_update_fail" ]; then exit 100; fi; exit 0 ;;
  install)
    if [ "$(last "$@")" = caddy ]; then
      if [ -f "$STATE/apt_install_fail" ]; then exit 100; fi
      touch "$STATE/pkg_caddy" "$STATE/user.caddy" "$STATE/group.caddy"
      mkdir -p "$ROOT/etc/caddy" "$ROOT/var/lib/caddy" "$ROOT/var/log/caddy"
      printf '#!/bin/bash\necho "v%s h1:abc"\n' "$(cat "$STATE/caddy_version")" > "$BIN2/caddy"
      chmod +x "$BIN2/caddy"
    fi
    exit 0 ;;
  purge)
    # what the package's postremove.sh does on purge: userdel -r caddy; rm -rf /var/lib/caddy /var/log/caddy /etc/caddy
    rm -f "$STATE/pkg_caddy" "$BIN2/caddy" "$STATE/user.caddy" "$STATE/group.caddy"
    test -n "$ROOT" && rm -rf "$ROOT/etc/caddy" "$ROOT/var/lib/caddy" "$ROOT/var/log/caddy"
    exit 0 ;;
esac
exit 0
`,
  'dpkg-query': HEAD('dpkg-query') + String.raw`
case "$*" in
  *-f=*) if [ -f "$STATE/pkg_caddy" ]; then echo "install ok installed"; exit 0; fi; exit 1 ;;
  *) [ -f "$STATE/pkg_caddy" ] ;;
esac
`,
  gpg: HEAD('gpg') + String.raw`
case "$*" in
  *--dearmor*)
    out=; in=
    while [ $# -gt 0 ]; do
      case "$1" in
        --output) out=$2; shift ;;
        --homedir) shift ;;
        --batch|--no-tty|--dearmor) ;;
        *) in=$1 ;;
      esac
      shift
    done
    cat "$in" > "$out" ;;
  *--show-keys*) cat "$STATE/gpg_colons" ;;
esac
exit 0
`,
  curl: HEAD('curl') + String.raw`
case "$*" in
  *gpg.key*)
    if [ -f "$STATE/curl_key_fail" ]; then exit 22; fi
    out=
    while [ $# -gt 0 ]; do
      if [ "$1" = -o ]; then out=$2; fi
      shift
    done
    echo "-----FAKE ARMORED KEY-----" > "$out"
    exit 0 ;;
  *127.0.0.1*) cat "$STATE/ws_answer" 2>/dev/null; exit 0 ;;
esac
exit 0
`,
  getent: HEAD('getent') + String.raw`
case "$1" in
  passwd) if [ -f "$STATE/user.$2" ]; then echo "$2:x:998:998::/nonexistent:/usr/sbin/nologin"; exit 0; fi ;;
  group) if [ -f "$STATE/group.$2" ]; then echo "$2:x:998:"; exit 0; fi ;;
esac
exit 2
`,
  useradd: HEAD('useradd') + String.raw`
touch "$STATE/user.$(last "$@")"
exit 0
`,
  userdel: HEAD('userdel') + String.raw`
rm -f "$STATE/user.$(last "$@")"
exit 0
`,
  ufw: HEAD('ufw') + String.raw`
case "$1" in
  status) cat "$STATE/ufw_status" ;;
  allow) echo "$2 ALLOW Anywhere" >> "$STATE/ufw_status" ;;
  --force)
    grep -v "^$4 " "$STATE/ufw_status" > "$STATE/ufw_status.new" || true
    "$REAL_MV" "$STATE/ufw_status.new" "$STATE/ufw_status" ;;
esac
exit 0
`,
  journalctl: HEAD('journalctl') + String.raw`
cat "$STATE/journal" 2>/dev/null
exit 0
`,
  // mv and cp tick too: a run can be cut off between writing a temporary file and moving it into place
  mv: HEAD('mv') + 'exec "$REAL_MV" "$@"\n',
  cp: HEAD('cp') + 'exec "$REAL_CP" "$@"\n',
  openssl: HEAD('openssl') + String.raw`
if [ -f "$STATE/cert_expired" ]; then exit 1; fi
exit 0
`,
};
const realOf = name => spawnSync('/bin/bash', ['-c', `command -v ${name}`], { encoding: 'utf8' }).stdout.trim();
const TOOLS = ['cat', 'grep', 'sed', 'awk', 'tr', 'head', 'tail', 'sort', 'find', 'cmp', 'readlink', 'install',
  'mktemp', 'cp', 'mv', 'rm', 'rmdir', 'chmod', 'mkdir', 'touch', 'cut'];

// The driver's first lines: load the functions (the script without its last line, main "$@"), then point every
// path into the scratch world.
const PREAMBLE = String.raw`
source "$LIB"
ETC_CONF="$ROOT/etc/nodus.conf"
VAR_DIR="$ROOT/var/lib/nodus"
WEB_UNIT_FILE="$ROOT/etc/systemd/system/nodus-web.service"
WEB_ETC_DIR="$ROOT/etc/nodus-web"
WEB_CADDYFILE="$WEB_ETC_DIR/Caddyfile"
WEB_STATE_DIR="$ROOT/var/lib/nodus-web"
WEB_RECORD="$VAR_DIR/web-install.record"
WEB_CONF_BAK="$ETC_CONF.bak-web"
WEB_PROC="$ROOT/proc"
WEB_APT_DIR="$ROOT/etc/apt"
WEB_CADDY_ETC="$ROOT/etc/caddy"
WEB_CADDY_LIB="$ROOT/var/lib/caddy"
WEB_CADDY_LOG="$ROOT/var/log/caddy"
WEB_KEYRING="$ROOT/usr/share/keyrings/nodus-web-caddy-archive-keyring.gpg"
WEB_APT_LIST="$WEB_APT_DIR/sources.list.d/nodus-web-caddy.list"
WEB_APT_PIN="$WEB_APT_DIR/preferences.d/nodus-web-caddy"
WEB_START_WAIT=4
WEB_CERT_WAIT=6
sleep() { :; }
web_unit_text() { if [ -f "$STATE/unit_missing" ]; then return 1; fi; cat "$STATE/unit_text"; }
have_tty() { [ -f "$STATE/tty" ]; }
ask() { echo "ASK: $1" >> "$STATE/asked"; cat "$STATE/answer"; }
export DRIVER_PID=$$
WEB_IP=203.0.113.10
`;

// A scratch world: root/ (what the script may change), state/ (the stand-ins' state), bin/, bin2/ (the program
// caddy appears here once the package is "installed"), tools/, tmp/.
function makeWorld(t, { conf = CONF, state = {} } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'install-node-web-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const w = {
    dir,
    root: join(dir, 'root'),
    state: join(dir, 'state'),
    bin: join(dir, 'bin'),
    bin2: join(dir, 'bin2'),
    tools: join(dir, 'tools'),
    tmp: join(dir, 'tmp'),
  };
  for (const d of [w.root, w.state, w.bin, w.bin2, w.tools, w.tmp,
    join(w.root, 'etc/systemd/system'), join(w.root, 'etc/apt/sources.list.d'), join(w.root, 'etc/apt/preferences.d'),
    join(w.root, 'usr/share/keyrings'), join(w.root, 'var/lib/nodus'), join(w.root, 'var/log'), join(w.root, 'proc')]) {
    mkdirSync(d, { recursive: true });
  }
  // foreign files that must survive every run untouched
  writeFileSync(join(w.root, 'etc/apt/sources.list'), 'deb http://deb.example.org/debian stable main\n');
  writeFileSync(join(w.root, 'etc/apt/sources.list.d/other.list'), 'deb http://other.example.org/ stable main\n');
  writeFileSync(join(w.root, 'etc/apt/preferences.d/other'), 'Package: foo\nPin: release o=Other\nPin-Priority: 100\n');
  writeFileSync(join(w.root, 'usr/share/keyrings/other.gpg'), 'OTHER-KEY');
  writeFileSync(join(w.root, 'etc/nodus.conf'), conf, { mode: 0o600 });
  chmodSync(join(w.root, 'etc/nodus.conf'), 0o600);
  const defaults = {
    // the stand-in writes "active\n" after a restart: the same bytes before and after
    'unit.nodus-core': 'active\n',
    'enabled.nodus-core': '',
    ufw_status: 'Status: active\n\nTo Action From\n-- ------ ----\n22/tcp ALLOW Anywhere\n',
    ss_out: 'LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))\n',
    unit_text: 'UNIT-FILE-TEXT\n',
    gpg_colons: GPG_OK,
    caddy_version: '2.11.9',
    mainpid: '0',
    ws_answer: WS_101,
    journal: '',
  };
  for (const [k, v] of Object.entries({ ...defaults, ...state })) {
    if (v === null) continue;
    writeFileSync(join(w.state, k), v);
  }
  writeFileSync(join(w.dir, 'fakelib.sh'), FAKELIB);
  for (const [name, body] of Object.entries(FAKES)) {
    if (name === 'openssl' && !state.cert_expired_fake) continue;
    writeFileSync(join(w.bin, name), body);
    chmodSync(join(w.bin, name), 0o755);
  }
  for (const tool of TOOLS) {
    const real = spawnSync('/bin/bash', ['-c', `command -v ${tool}`], { encoding: 'utf8' }).stdout.trim();
    assert.ok(real, `${tool} not found`);
    symlinkSync(real, join(w.tools, tool));
  }
  const lines = readFileSync(SCRIPT, 'utf8').trimEnd().split('\n');
  assert.equal(lines[lines.length - 1], 'main "$@"');
  writeFileSync(join(w.dir, 'lib.sh'), lines.slice(0, -1).join('\n') + '\n');
  return w;
}

function run(w, code, { cut = '', env = {} } = {}) {
  const r = spawnSync('/bin/bash', ['-c', PREAMBLE + code], {
    env: {
      PATH: `${w.bin}:${w.bin2}:${w.tools}`,
      HOME: w.dir,
      TMPDIR: w.tmp,
      ROOT: w.root,
      STATE: w.state,
      BIN2: w.bin2,
      LIB: join(w.dir, 'lib.sh'),
      FAKELIB: join(w.dir, 'fakelib.sh'),
      CONF: join(w.root, 'etc/nodus.conf'),
      FAKE_CERT_DIR: join(w.root, 'var/lib/nodus-web'),
      CERT_IP: IP,
      REAL_MV: realOf('mv'),
      REAL_CP: realOf('cp'),
      CUT_N: String(cut),
      ...env,
    },
    encoding: 'utf8',
  });
  const calls = existsSync(join(w.state, 'calls')) ? readFileSync(join(w.state, 'calls'), 'utf8') : '';
  return { status: r.status, signal: r.signal, out: (r.stdout || '') + (r.stderr || ''), calls };
}

const rd = (w, rel) => readFileSync(join(w.root, rel), 'utf8');
const has = (w, rel) => existsSync(join(w.root, rel));
const sf = (w, name) => existsSync(join(w.state, name));
const lines = out => out.split('\n');
const callLines = r => r.calls.split('\n').filter(Boolean);

// Everything the script may have changed: every file and folder under root/ and state/ (not the call logs), as a
// map. The certificate folder var/lib/nodus-web is left out on purpose: it is never deleted, not even by a way
// back (the removal test checks that it stays).
function snapshot(w) {
  const snap = {};
  const skip = new Set(['calls', 'cutcount', 'cutlog', 'asked']);
  const walk = (base, top, dir) => {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      const p = join(dir, e.name);
      const rel = base + ':' + relative(top, p);
      if (base === 'state' && skip.has(e.name)) continue;
      if (rel.startsWith('root:var/lib/nodus-web')) continue;
      if (e.isDirectory()) { snap[rel + '/'] = 'dir'; walk(base, top, p); }
      else if (lstatSync(p).isSymbolicLink()) snap[rel] = 'link:' + readlinkSync(p);
      else snap[rel] = readFileSync(p, 'utf8');
    }
  };
  walk('root', w.root, w.root);
  walk('state', w.state, w.state);
  return snap;
}

const KEYRING = w => join(w.root, 'usr/share/keyrings/nodus-web-caddy-archive-keyring.gpg');

// The steps that stand in for the new-install code of main(): the journal, then (what install.sh does) the
// settings with the line and a restarted core, then the setup.
const NEW_FLOW = String.raw`
web_decide_new ""
echo "MODE=$WEB_MODE"
web_rec_write pending-new; web_rec_add ws_port
conf_add_ws
systemctl restart nodus-core.service
web_setup new
echo "STATE=$(web_rec_state)"
echo COMPLETED
`;
const EXISTING_FLOW = String.raw`
web_decide_existing yes 0
echo "MODE=$WEB_MODE"
web_setup existing
echo "STATE=$(web_rec_state)"
echo COMPLETED
`;

// ---- tests: texts and the new install ---------------------------------------------------------------------
test('new install, everything free: entry set up, the two lines of 8.2, the way the proxy is installed', t => {
  const w = makeWorld(t, { state: { cert_on_start: '' } });
  const r = run(w, 'WEB_FW_OPEN=1\n' + NEW_FLOW);
  assert.equal(r.status, 0, r.out);
  const out = lines(r.out);
  assert.ok(out.includes('MODE=new'), r.out);
  assert.ok(out.includes(S(T_CERT)), r.out);
  assert.ok(out.includes(S(T_WORKS)), r.out);
  assert.ok(out.includes('STATE=done'), r.out);
  // settings: the runbook's, HTTP/1.1 only; nothing that would make Caddy trust a client's X-Forwarded-For
  assert.equal(rd(w, 'etc/nodus-web/Caddyfile'), EXPECTED_CADDYFILE);
  assert.doesNotMatch(rd(w, 'etc/nodus-web/Caddyfile'), /trusted_proxies|X-Forwarded-For|header_up/);
  assert.equal(rd(w, 'etc/systemd/system/nodus-web.service'), 'UNIT-FILE-TEXT\n');
  assert.equal(rd(w, 'etc/nodus.conf'), CONF_WS);
  assert.ok(!has(w, 'etc/nodus.conf.bak-web'));
  // our own source, key and rule
  assert.equal(readFileSync(KEYRING(w), 'utf8'), '-----FAKE ARMORED KEY-----\n');
  assert.equal(rd(w, 'etc/apt/sources.list.d/nodus-web-caddy.list'),
    `# Added by install-node.sh for the browser entry; removed by install-node.sh --remove-web.\ndeb [arch=amd64 signed-by=${KEYRING(w)}] https://dl.cloudsmith.io/public/caddy/stable/deb/debian any-version main\n`);
  const pin = rd(w, 'etc/apt/preferences.d/nodus-web-caddy');
  assert.match(pin, /Package: caddy\nPin: release o=cloudsmith\/caddy\/stable\nPin-Priority: 600\n/);
  assert.match(pin, /Package: \*\nPin: release o=cloudsmith\/caddy\/stable\nPin-Priority: -1\n/);
  // order: our source only is refreshed, the package's service is blocked before the package comes
  const calls = callLines(r);
  const idx = pat => calls.findIndex(c => pat.test(c));
  const upd = idx(/^apt-get update -o Dir::Etc::sourcelist=.*nodus-web-caddy\.list -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0$/);
  const mask = idx(/^systemctl mask caddy\.service$/);
  const inst = idx(/^apt-get install -y --no-install-recommends caddy$/);
  assert.ok(upd >= 0 && mask > upd && inst > mask, `order: update ${upd}, mask ${mask}, install ${inst}`);
  assert.ok(idx(/^ufw allow 443\/tcp$/) >= 0 && idx(/^ufw allow 443\/tcp$/) < inst, 'port 443 is opened before the certificate is asked for');
  assert.ok(idx(/^systemctl enable --now nodus-web\.service$/) > inst);
  assert.equal(idx(/purge|unmask/), -1);
  // foreign files untouched
  assert.equal(rd(w, 'etc/apt/sources.list.d/other.list'), 'deb http://other.example.org/ stable main\n');
  assert.equal(rd(w, 'usr/share/keyrings/other.gpg'), 'OTHER-KEY');
  assert.ok(sf(w, 'user.nodus-web'));
});

test('443 or 4005 in use, or a Caddy that is already there: the 8.2 text, nothing changed, no entry', t => {
  const cases = [
    ['port 443 used by nginx', { ss_out: 'LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=812,fd=6))\n' }, null, inUse('nginx', 443)],
    ['port 443 used on IPv6 only', { ss_out: 'LISTEN 0 511 [::]:443 [::]:* users:(("apache2",pid=7,fd=4))\n' }, null, inUse('apache2', 443)],
    ['port 4005 used', { ss_out: 'LISTEN 0 5 127.0.0.1:4005 0.0.0.0:* users:(("python3",pid=9,fd=3))\n' }, null, inUse('python3', 4005)],
    ['port 443 used, program not nameable', { ss_out: 'LISTEN 0 511 0.0.0.0:443 0.0.0.0:*\n' }, null, inUse('another program', 443)],
    ['caddy program on PATH', {}, w => writeFileSync(join(w.bin2, 'caddy'), '#!/bin/bash\n', { mode: 0o755 }), T_CADDY],
    ['/etc/caddy exists', {}, w => mkdirSync(join(w.root, 'etc/caddy')), T_CADDY],
    // what the package's purge would delete: an owner's leftovers are "a Caddy that is already here"
    ['/var/lib/caddy exists', {}, w => mkdirSync(join(w.root, 'var/lib/caddy'), { recursive: true }), T_CADDY],
    ['/var/log/caddy exists', {}, w => mkdirSync(join(w.root, 'var/log/caddy'), { recursive: true }), T_CADDY],
    ['user caddy exists', { 'user.caddy': '' }, null, T_CADDY],
    ['group caddy exists', { 'group.caddy': '' }, null, T_CADDY],
    ['caddy.service installed', { 'installed.caddy': '' }, null, T_CADDY],
    ['package caddy installed', { pkg_caddy: '' }, null, T_CADDY],
    ['a Caddy package source of the owner', {}, w => writeFileSync(join(w.root, 'etc/apt/sources.list.d/caddy-stable.list'), 'deb [signed-by=/usr/share/keyrings/caddy-stable-archive-keyring.gpg] https://dl.cloudsmith.io/public/caddy/stable/deb/debian any-version main\n'), T_CADDY],
  ];
  for (const [name, state, prep, text] of cases) {
    const w = makeWorld(t, { state });
    if (prep) prep(w);
    const before = snapshot(w);
    const r = run(w, String.raw`
web_decide_new ""
echo "MODE=[$WEB_MODE]"
echo "BLOCK=$WEB_BLOCK_TEXT"
web_finish
`);
    assert.equal(r.status, 0, `${name}: ${r.out}`);
    assert.ok(lines(r.out).includes('MODE=[]'), `${name}: ${r.out}`);
    assert.ok(lines(r.out).includes('BLOCK=' + text), `${name}: ${r.out}`);
    assert.ok(lines(r.out).includes(S(text)), `${name}: printed once at the end by web_finish: ${r.out}`);
    assert.deepEqual(snapshot(w), before, `${name}: nothing changed`);
    assert.doesNotMatch(r.calls, /apt-get|mask|restart|useradd|ufw allow/, name);
  }
});

test('--no-web: a new node is not looked at and gets no entry', t => {
  const w = makeWorld(t);
  const r = run(w, 'web_decide_new no\necho "MODE=[$WEB_MODE] BLOCK=[$WEB_BLOCK_TEXT]"');
  assert.ok(lines(r.out).includes('MODE=[] BLOCK=[]'), r.out);
  assert.equal(r.calls, '');
});

test('private address: no browser entry, said in plain words', t => {
  const w = makeWorld(t, { conf: CONF.replace('203.0.113.10', '10.0.0.5') });
  const before = snapshot(w);
  const r = run(w, 'web_decide_existing yes 0\necho "MODE=[$WEB_MODE]"\necho "BLOCK=$WEB_BLOCK_TEXT"');
  assert.ok(lines(r.out).includes('MODE=[]'), r.out);
  assert.ok(lines(r.out).includes('BLOCK=Wallets in a browser need a public address, and 10.0.0.5 is a private one, so the browser entry was not set up. Everything else works: the node is complete and earns the same.'), r.out);
  assert.deepEqual(snapshot(w), before);
});

test('no certificate within the wait: the text of 8.2; the node keeps its entry (tried again by itself)', t => {
  const w = makeWorld(t);
  const r = run(w, NEW_FLOW);
  assert.equal(r.status, 0, r.out);
  const out = lines(r.out);
  assert.ok(out.includes(S(T_NO_CERT)), r.out);
  assert.ok(!out.includes(S(T_CERT)) && !out.includes(S(T_WORKS)));
  assert.ok(out.includes('STATE=done'));
  assert.equal(rd(w, 'etc/nodus.conf'), CONF_WS);
});

test('the limit: the text of 8.2 with the time from the service\'s answer', t => {
  const answer = '{"level":"error","msg":"obtaining certificate","error":"urn:ietf:params:acme:error:rateLimited: too many certificates (5) already issued for this exact set of identifiers in the last 168h0m0s, retry after 2026-12-30 05:21:07 UTC: see https://letsencrypt.org/docs/rate-limits/"}\n';
  const w = makeWorld(t, { state: { journal: answer } });
  const r = run(w, NEW_FLOW);
  assert.equal(r.status, 0, r.out);
  assert.ok(lines(r.out).includes(S(T_LIMIT('2026-12-30 05:21:07 UTC'))), r.out);
  assert.ok(!lines(r.out).includes(S(T_NO_CERT)));
});

test('a certificate but the node does not answer behind it: the 8.2 text, entry kept', t => {
  const w = makeWorld(t, { state: { cert_on_start: '', ws_answer: 'HTTP/1.1 400 Bad Request\r\n\r\n' } });
  const r = run(w, NEW_FLOW);
  assert.equal(r.status, 0, r.out);
  const out = lines(r.out);
  assert.ok(out.includes(S(T_CERT)), r.out);
  assert.ok(out.includes(S(T_NO_ANSWER)), r.out);
  assert.ok(!out.includes(S(T_WORKS)));
  assert.ok(out.includes('STATE=done'));
});

test('an expired certificate file is not a received certificate', t => {
  const w = makeWorld(t, { state: { cert_on_start: '', cert_expired: '', cert_expired_fake: '1' } });
  const r = run(w, NEW_FLOW);
  assert.ok(!lines(r.out).includes(S(T_CERT)), r.out);
  assert.ok(lines(r.out).includes(S(T_NO_CERT)), r.out);
});

test('the service stops while waiting: everything is taken back, the node runs without an entry', t => {
  const w = makeWorld(t, { state: { die_after_start: '' } });
  const before = snapshot(w);
  const r = run(w, NEW_FLOW);
  assert.equal(r.status, 0, r.out);
  assert.match(r.out, /The browser entry service \(nodus-web\) stopped/);
  assert.ok(lines(r.out).includes(S(T_AS_BEFORE)), r.out);
  assert.equal(rd(w, 'etc/nodus.conf'), CONF);
  assert.deepEqual(snapshot(w), before, 'as before');
});

// ---- the key and the version -------------------------------------------------------------------------------
test('a key with another fingerprint, a second key, or no download: nothing is installed from the source', t => {
  const wrong = GPG_OK.replace('65760C51EDEA2017CEA2CA15155B6D79CA56EA34', '65760C51EDEA2017CEA2CA15155B6D79CA56EA35');
  const two = GPG_OK + GPG_OK;
  // the right fingerprint is there, but only on a subkey: the primary key's own fingerprint is what counts
  const onlyOnSubkey = GPG_OK
    .replace('fpr:::::::::65760C51EDEA2017CEA2CA15155B6D79CA56EA34:', 'fpr:::::::::0000000000000000000000000000000000000000:')
    .replace('fpr:::::::::15136FB52CCAE0C37FD951B45884A18B779C85D1:', 'fpr:::::::::65760C51EDEA2017CEA2CA15155B6D79CA56EA34:');
  for (const [name, state] of [['wrong fingerprint', { gpg_colons: wrong }], ['two keys', { gpg_colons: two }],
    ['right fingerprint only on a subkey', { gpg_colons: onlyOnSubkey }], ['download fails', { curl_key_fail: '' }]]) {
    const w = makeWorld(t, { state });
    const before = snapshot(w);
    const r = run(w, NEW_FLOW);
    assert.equal(r.status, 0, `${name}: ${r.out}`);
    assert.ok(lines(r.out).includes(S(T_AS_BEFORE)), `${name}: ${r.out}`);
    assert.match(r.out, /key of the Caddy package source/, name);
    assert.doesNotMatch(r.calls, /mask|install -y --no-install-recommends caddy|purge/, name);
    assert.ok(!existsSync(KEYRING(w)), name);
    assert.deepEqual(snapshot(w), before, `${name}: as before`);
  }
});

test('a Caddy older than 2.11.2 (or one that prints nothing): everything is taken back, the package purged', t => {
  for (const ver of ['2.6.2', '2.11.1', 'garbage']) {
    const w = makeWorld(t, { state: { caddy_version: ver } });
    const before = snapshot(w);
    const r = run(w, NEW_FLOW);
    assert.equal(r.status, 0, `${ver}: ${r.out}`);
    assert.match(r.out, /is older than 2\.11\.2/, ver);
    assert.match(r.calls, /apt-get purge -y caddy/, ver);
    assert.match(r.calls, /systemctl unmask caddy\.service/, ver);
    assert.deepEqual(snapshot(w), before, `${ver}: as before`);
  }
});

// ---- an existing node ---------------------------------------------------------------------------------------
test('existing node: no answer, "no", --yes, --no-web: settings and firewall byte for byte as before, nothing called but looking', t => {
  const cases = [
    ['no terminal, no option', 'web_decide_existing "" 0', {}],
    ['terminal, answer no', 'web_decide_existing "" 0', { tty: '', answer: 'n' }],
    ['terminal, empty answer', 'web_decide_existing "" 0', { tty: '', answer: '' }],
    ['terminal, --yes', 'web_decide_existing "" 1', { tty: '', answer: 'y' }],
    ['--no-web', 'web_decide_existing no 0', { tty: '', answer: 'y' }],
  ];
  for (const [name, call, state] of cases) {
    const w = makeWorld(t, { state });
    const before = snapshot(w);
    const r = run(w, `${call}\necho "MODE=[$WEB_MODE]"\nweb_finish\necho DONE`);
    assert.equal(r.status, 0, `${name}: ${r.out}`);
    assert.ok(lines(r.out).includes('MODE=[]'), `${name}: ${r.out}`);
    assert.equal(rd(w, 'etc/nodus.conf'), CONF, name);
    assert.doesNotMatch(r.calls, /ufw|apt-get|restart|mask|useradd|enable|curl|gpg/, name);
    assert.deepEqual(snapshot(w), before, `${name}: byte for byte as before`);
    // the question is asked only on a terminal, without --yes and --no-web, and then exactly once
    const asked = sf(w, 'asked') ? readFileSync(join(w.state, 'asked'), 'utf8') : '';
    assert.equal(asked, ['terminal, answer no', 'terminal, empty answer'].includes(name) ? T_QUESTION + '\n' : '', name);
  }
});

test('existing node without a terminal: not asked, and the owner is told how to say yes', t => {
  const w = makeWorld(t, { state: { answer: 'y' } });
  const r = run(w, 'web_decide_existing "" 0\necho "MODE=[$WEB_MODE]"');
  assert.ok(!sf(w, 'asked'), 'no terminal: not asked');
  assert.ok(lines(r.out).includes('MODE=[]'));
  assert.ok(lines(r.out).includes(S('Wallets in a browser cannot reach this node. To set that up, run this script again with --web.')), r.out);
});

test('existing node: a yes (question or --web) sets the entry up; the settings gain exactly one line', t => {
  for (const [name, call, state] of [['answer yes', 'web_decide_existing "" 0', { tty: '', answer: 'y' }],
    ['--web without terminal', 'web_decide_existing yes 0', {}]]) {
    const w = makeWorld(t, { state: { ...state, cert_on_start: '' } });
    const r = run(w, `${call}\necho "MODE=$WEB_MODE"\nweb_setup existing\necho "STATE=$(web_rec_state)"\necho COMPLETED`);
    assert.equal(r.status, 0, `${name}: ${r.out}`);
    const out = lines(r.out);
    assert.ok(out.includes('MODE=existing'), `${name}: ${r.out}`);
    assert.ok(out.includes(S(T_CERT)) && out.includes(S(T_WORKS)) && out.includes('STATE=done'), `${name}: ${r.out}`);
    assert.equal(rd(w, 'etc/nodus.conf'), CONF_WS, name);
    assert.ok(!has(w, 'etc/nodus.conf.bak-web'), name);
    assert.equal(callLines(r).filter(c => c === 'systemctl restart nodus-core.service').length, 1, name);
  }
});

test('existing node that already has a ws_port setting, or an entry set up by this script: not asked', t => {
  const w = makeWorld(t, { conf: CONF_WS, state: { tty: '', answer: 'y' } });
  const r = run(w, 'web_decide_existing "" 0\necho "MODE=[$WEB_MODE]"');
  assert.ok(lines(r.out).includes('MODE=[]') && !sf(w, 'asked'), r.out);
  const w2 = makeWorld(t, { state: { tty: '', answer: 'y' } });
  writeFileSync(join(w2.root, 'var/lib/nodus/web-install.record'), 'state done\nadded ws_port\n');
  const r2 = run(w2, 'web_decide_existing "" 0\necho "MODE=[$WEB_MODE]"');
  assert.ok(lines(r2.out).includes('MODE=[ours]') && !sf(w2, 'asked'), r2.out);
});

test('existing node that does not start with ws_port: the old settings come back, the node runs as before', t => {
  const w = makeWorld(t, { state: { core_wont_start_with_ws: '' } });
  const before = snapshot(w);
  const r = run(w, EXISTING_FLOW);
  assert.equal(r.status, 0, r.out);
  assert.match(r.out, /The node did not start with the browser entry switched on/);
  assert.ok(lines(r.out).includes(S(T_AS_BEFORE)), r.out);
  assert.equal(rd(w, 'etc/nodus.conf'), CONF);
  assert.ok(!has(w, 'etc/nodus.conf.bak-web') && !has(w, 'var/lib/nodus/web-install.record'));
  assert.equal(readFileSync(join(w.state, 'unit.nodus-core'), 'utf8'), 'active\n', 'the core service is started again');
  assert.equal(callLines(r).filter(c => c === 'systemctl restart nodus-core.service').length, 2);
  assert.doesNotMatch(r.calls, /apt-get|useradd|mask/);
  assert.deepEqual(snapshot(w), before);
});

test('existing node, ufw: the question names 443 only; nothing is opened by the question; --open-firewall agrees', t => {
  const asked = 'ASK: The ufw firewall is on. Allow TCP 443 (wallets in a browser)? [y/N] \n';
  let w = makeWorld(t, { state: { tty: '', answer: 'y' } });
  let r = run(w, 'web_fw_decide_existing 0 0\necho "OPEN=$WEB_FW_OPEN"');
  assert.ok(lines(r.out).includes('OPEN=1'), r.out);
  assert.equal(readFileSync(join(w.state, 'asked'), 'utf8'), asked);
  assert.doesNotMatch(r.calls, /ufw allow/);
  w = makeWorld(t, { state: { tty: '', answer: 'n' } });
  r = run(w, 'web_fw_decide_existing 0 0\necho "OPEN=$WEB_FW_OPEN"');
  assert.ok(lines(r.out).includes('OPEN=0'), r.out);
  assert.match(r.out, /sudo ufw allow 443\/tcp/);
  w = makeWorld(t, {});
  r = run(w, 'web_fw_decide_existing 0 0\necho "OPEN=$WEB_FW_OPEN"');
  assert.ok(lines(r.out).includes('OPEN=0') && !sf(w, 'asked'), 'no terminal: not asked, not opened');
  assert.match(r.out, /sudo ufw allow 443\/tcp/);
  w = makeWorld(t, { state: { tty: '', answer: 'n' } });
  r = run(w, 'web_fw_decide_existing 1 0\necho "OPEN=$WEB_FW_OPEN"');
  assert.ok(lines(r.out).includes('OPEN=1') && !sf(w, 'asked'), '--open-firewall: not asked');
  w = makeWorld(t, { state: { ufw_status: 'Status: active\n\n443/tcp ALLOW Anywhere\n', tty: '', answer: 'y' } });
  r = run(w, 'web_fw_decide_existing 0 0\necho "OPEN=$WEB_FW_OPEN"');
  assert.ok(lines(r.out).includes('OPEN=0') && !sf(w, 'asked'), 'already allowed: not asked');
  w = makeWorld(t, { state: { ufw_status: 'Status: inactive\n' } });
  r = run(w, 'web_fw_decide_existing 0 1\necho "OPEN=$WEB_FW_OPEN"');
  assert.ok(lines(r.out).includes('OPEN=0'));
  assert.match(r.out, /TCP 443 must be reachable from the internet for wallets in a browser\. If your provider has a firewall/);
});

// ---- cut off anywhere, started again -------------------------------------------------------------------------
// Every call of a stand-in is a place where the run can be cut off. For each of them: a fresh world, the run
// is killed (SIGKILL) at that call, a second run starts with web_recover (what the real script does first
// after the host lock), and the world must be what it was before the setup, file for file.
function sweep(t, kind) {
  const first = makeWorld(t, { state: { cert_on_start: '' } });
  const before = snapshot(first);
  const flow = kind === 'new' ? NEW_FLOW : EXISTING_FLOW;
  let cutPoints = 0;
  for (let n = 1; n < 600; n++) {
    const w = makeWorld(t, { state: { cert_on_start: '' } });
    const r1 = run(w, 'WEB_FW_OPEN=1\n' + flow, { cut: n });
    if (r1.status === 0 && /COMPLETED/.test(r1.out)) {
      assert.ok(cutPoints > 20, `only ${cutPoints} cut points: the flow ended early?\n${r1.out}`);
      assert.ok(lines(r1.out).includes('STATE=done'), r1.out);
      assert.equal(rd(w, 'etc/nodus.conf'), CONF_WS);
      return cutPoints;
    }
    assert.equal(r1.signal, 'SIGKILL', `cut ${n}: ${r1.out}`);
    cutPoints++;
    const r2 = run(w, 'web_recover\necho RECOVERED');
    assert.equal(r2.status, 0, `cut ${n} (${readFileSync(join(w.state, 'cutlog'), 'utf8').trim()}): ${r2.out}`);
    assert.deepEqual(snapshot(w), before, `cut ${n} (${readFileSync(join(w.state, 'cutlog'), 'utf8').trim()}): not as before after the second run`);
    // and a third run changes nothing more
    const r3 = run(w, 'web_recover\necho RECOVERED');
    assert.equal(r3.status, 0, r3.out);
    assert.deepEqual(snapshot(w), before, `cut ${n}: the way back repeated changed something`);
  }
  assert.fail('the flow never completed');
}
test('cut off at every external call, existing node, run again: the node as before (or, uncut, with the entry)', t => {
  assert.ok(sweep(t, 'existing') > 20);
});
test('cut off at every external call, new node, run again: the node as before the setup (or, uncut, with the entry)', t => {
  assert.ok(sweep(t, 'new') > 20);
});

// ---- removal ------------------------------------------------------------------------------------------------
test('--remove-web takes away what was added, keeps the certificates and the foreign files', t => {
  const w = makeWorld(t, { state: { cert_on_start: '' } });
  const before = snapshot(w);
  let r = run(w, 'WEB_FW_OPEN=1\n' + EXISTING_FLOW);
  assert.ok(lines(r.out).includes('STATE=done'), r.out);
  const cert = join(w.root, 'var/lib/nodus-web/certificates/acme-v02.api.letsencrypt.org-directory', IP, `${IP}.crt`);
  assert.ok(existsSync(cert));
  r = run(w, 'web_remove\necho "RC=$?"');
  assert.equal(r.status, 0, r.out);
  assert.match(r.out, /Removed\. The certificates in .* were kept\./);
  assert.ok(existsSync(cert), 'the certificate folder is never deleted');
  assert.equal(rd(w, 'etc/nodus.conf'), CONF, 'ws_port is taken out, byte for byte');
  for (const rel of ['etc/nodus-web/Caddyfile', 'etc/systemd/system/nodus-web.service', 'etc/apt/sources.list.d/nodus-web-caddy.list',
    'etc/apt/preferences.d/nodus-web-caddy', 'var/lib/nodus/web-install.record']) assert.ok(!has(w, rel), rel);
  assert.ok(!existsSync(KEYRING(w)) && !sf(w, 'pkg_caddy') && !sf(w, 'masked.caddy') && !sf(w, 'user.nodus-web'));
  assert.equal(rd(w, 'etc/apt/sources.list.d/other.list'), 'deb http://other.example.org/ stable main\n');
  assert.equal(rd(w, 'etc/apt/preferences.d/other'), 'Package: foo\nPin: release o=Other\nPin-Priority: 100\n');
  assert.equal(rd(w, 'usr/share/keyrings/other.gpg'), 'OTHER-KEY');
  // the firewall rule the owner agreed to is not closed by a removal: it is named
  assert.match(readFileSync(join(w.state, 'ufw_status'), 'utf8'), /^443\/tcp ALLOW Anywhere$/m);
  assert.match(r.out, /sudo ufw delete allow 443\/tcp/);
  // everything else is as before; what the removal leaves on purpose: the certificate folder (not in the snapshot)
  // and the firewall rule the owner agreed to
  const after = snapshot(w);
  delete after['state:ufw_status'];
  delete before['state:ufw_status'];
  assert.deepEqual(after, before);
});

test('a certificate left by an earlier setup is not a test of port 443; only one that arrives after the start is', t => {
  const OLD = S('Certificate: still valid from an earlier setup. Whether port 443 is open to the internet was not tested this time.');
  const ADVICE = S('If your provider has a firewall page, open TCP 443 there. At home, forward port 443 in the router.');
  // setup, removal (the certificate folder stays), a new setup in which the certificate service gives nothing new
  const w = makeWorld(t, { state: { cert_on_start: '' } });
  let r = run(w, EXISTING_FLOW);
  assert.ok(lines(r.out).includes(S(T_CERT)), r.out);
  r = run(w, 'web_remove');
  assert.equal(r.status, 0, r.out);
  rmSync(join(w.state, 'cert_on_start'));
  r = run(w, EXISTING_FLOW);
  assert.equal(r.status, 0, r.out);
  let out = lines(r.out);
  assert.ok(out.includes(OLD), r.out);
  assert.ok(out.includes(ADVICE), r.out);
  assert.ok(!out.includes(S(T_CERT)), 'the 8.2 sentence must not appear for an old certificate');
  assert.ok(out.includes(S(T_WORKS)), 'the answer of the node is still checked on the machine itself');
  assert.ok(out.includes('STATE=done'));
  assert.ok(!r.out.includes('Waiting up to'), 'nothing to wait for: no new certificate is coming');
  // the same, but the certificate is issued anew after the start (a renewal): now it is a test from outside
  rmSync(join(w.state, 'cert_on_start'), { force: true });
  r = run(w, 'web_remove');
  assert.equal(r.status, 0, r.out);
  writeFileSync(join(w.state, 'cert_on_start'), '');
  r = run(w, EXISTING_FLOW);
  out = lines(r.out);
  assert.ok(out.includes(S(T_CERT)), r.out);
  assert.ok(!out.includes(OLD));
});

test('files left behind by a run that was killed between writing and moving are removed by the next run', t => {
  const w = makeWorld(t);
  const before = snapshot(w);
  writeFileSync(join(w.root, 'etc/nodus.conf.web-tmp'), '{ half');
  writeFileSync(join(w.root, 'etc/nodus.conf.bak-web.tmp'), '{ half');
  writeFileSync(join(w.root, 'var/lib/nodus/web-install.record.tmp'), 'state pending-existing\n');
  const r = run(w, 'web_recover\necho RECOVERED');
  assert.ok(lines(r.out).includes('RECOVERED'), r.out);
  assert.deepEqual(snapshot(w), before);
  assert.equal(rd(w, 'etc/nodus.conf'), CONF);
});

test('--remove-web on a node that has no journal says so and changes nothing', t => {
  const w = makeWorld(t, { conf: CONF_WS });
  const before = snapshot(w);
  const r = run(w, 'web_remove');
  assert.match(r.out, /Nothing to remove: this script did not set up a browser entry on this machine\./);
  assert.deepEqual(snapshot(w), before);
});

test('the ws_port line that was changed by hand is left, and said so', t => {
  const w = makeWorld(t, { state: { cert_on_start: '' } });
  run(w, 'WEB_FW_OPEN=0\n' + EXISTING_FLOW);
  writeFileSync(join(w.root, 'etc/nodus.conf'), rd(w, 'etc/nodus.conf').replace('"ws_port": 4005', '"ws_port": 4005, "x": 1'));
  const r = run(w, 'web_remove');
  assert.match(r.out, /was changed after this script wrote it, so it was left/);
  assert.match(rd(w, 'etc/nodus.conf'), /"ws_port": 4005, "x": 1/);
});

// ---- settings line -----------------------------------------------------------------------------------------
test('conf_add_ws and conf_strip_ws: byte for byte round trip, also for an empty object and a conf without a final newline', t => {
  for (const conf of [CONF, '{\n}\n', '{}', CONF.trimEnd(), '{\n  "a": 1\n}\n']) {
    const w = makeWorld(t, { conf });
    const r = run(w, 'conf_add_ws\ncp "$ETC_CONF" "$ROOT/added"\nconf_strip_ws\necho OK');
    assert.ok(lines(r.out).includes('OK'), `${JSON.stringify(conf)}: ${r.out}`);
    const added = readFileSync(join(w.root, 'added'), 'utf8');
    assert.match(added, /,?\n  "ws_port": 4005\n\}\n$/, JSON.stringify(conf));
    // the original, but with a final newline (the line writer always ends the file with one)
    assert.equal(rd(w, 'etc/nodus.conf'), conf.trimEnd().replace(/\n?\}$/, '\n}') + '\n', JSON.stringify(conf));
  }
  const w = makeWorld(t, { conf: '{ "a": 1 ' });
  const r = run(w, 'conf_add_ws || echo REFUSED');
  assert.ok(lines(r.out).includes('REFUSED'));
  assert.equal(rd(w, 'etc/nodus.conf'), '{ "a": 1 ');
  assert.equal(statModeOf(join(w.root, 'etc/nodus.conf')), 0o600);
});
function statModeOf(p) { return lstatSync(p).mode & 0o777; }

test('the settings file keeps its mode through the edit', t => {
  const w = makeWorld(t);
  run(w, 'conf_add_ws');
  assert.equal(statModeOf(join(w.root, 'etc/nodus.conf')), 0o600);
});

// ---- step 8 -------------------------------------------------------------------------------------------------
test('an update restarts nodus-web only when its program on disk is newer than the running one', t => {
  const mk = (target, active = 'active') => {
    const w = makeWorld(t, { state: { 'unit.nodus-web': active, mainpid: '1234' } });
    mkdirSync(join(w.root, 'proc/1234'));
    symlinkSync(target, join(w.root, 'proc/1234/exe'));
    return w;
  };
  let w = mk('/usr/bin/caddy (deleted)');
  let r = run(w, 'web_update_ours');
  assert.match(r.calls, /systemctl restart nodus-web\.service/);
  assert.match(r.out, /its program was updated on disk; restarting it/);
  w = mk('/usr/bin/caddy');
  r = run(w, 'web_update_ours');
  assert.doesNotMatch(r.calls, /restart/);
  w = mk('/usr/bin/caddy (deleted)', 'inactive');
  r = run(w, 'web_update_ours');
  assert.doesNotMatch(r.calls, /restart/, 'a stopped service is left stopped');
  w = makeWorld(t, { state: { 'unit.nodus-web': 'active', mainpid: '0' } });
  r = run(w, 'web_update_ours');
  assert.doesNotMatch(r.calls, /restart/);
});

test('web_finish: an entry that is ours is only looked after; a left-out entry prints its reason once', t => {
  const w = makeWorld(t, { state: { 'unit.nodus-web': 'active', mainpid: '0' } });
  const before = snapshot(w);
  const r = run(w, 'WEB_MODE=ours\nweb_finish\nWEB_MODE=\nWEB_BLOCK_TEXT="reason text"\nweb_finish');
  assert.equal(lines(r.out).filter(l => l === 'install-node: reason text').length, 1, r.out);
  assert.deepEqual(snapshot(w), before);
  assert.doesNotMatch(r.calls, /apt-get|ufw|mask|enable|restart/);
});

// ---- the trial variable and the options -----------------------------------------------------------------------
test('NODUS_WEB_ACME_CA: the certificate service comes from the owner of the run; the script never sets it', t => {
  const w = makeWorld(t, { state: { cert_on_start: '' } });
  const staging = 'https://acme-staging-v02.api.letsencrypt.org/directory';
  const r = run(w, NEW_FLOW, { env: { NODUS_WEB_ACME_CA: staging } });
  assert.equal(r.status, 0, r.out);
  assert.equal(rd(w, 'etc/nodus-web/Caddyfile'), EXPECTED_CADDYFILE.replace('            profile shortlived\n', `            dir ${staging}\n            profile shortlived\n`));
  assert.match(r.out, /Trial setting: the certificate is asked from https:\/\/acme-staging/);
  // the script only reads the variable: no line outside a comment assigns or exports it
  const script = readFileSync(SCRIPT, 'utf8').split('\n');
  const code = script.filter(l => !/^\s*#/.test(l));
  assert.deepEqual(code.filter(l => /NODUS_WEB_ACME_CA=/.test(l)), [], 'never assigned');
  assert.deepEqual(code.filter(l => /export\s.*NODUS_WEB_ACME_CA/.test(l)), [], 'never exported');
  assert.ok(script.some(l => /^#.*NODUS_WEB_ACME_CA/.test(l)), "documented in the script's comments");
  // without it the settings name no certificate service of their own
  const w2 = makeWorld(t, { state: { cert_on_start: '' } });
  run(w2, NEW_FLOW);
  assert.doesNotMatch(rd(w2, 'etc/nodus-web/Caddyfile'), /\bdir\b/);
});

test('options that make no sense, and a trial variable that is not a plain https address, are refused before anything happens', t => {
  const go = (args, env = {}) => spawnSync('/bin/bash', [SCRIPT, ...args], { encoding: 'utf8', env: { PATH: process.env.PATH, HOME: tmpdir(), ...env } });
  for (const args of [['--web', '--no-web'], ['--no-web', '--web'], ['--remove-web', '--web'], ['--remove-web', '--no-web'],
    ['--remove-web', '--build-only'], ['--web', '--build-only']]) {
    const r = go(args);
    assert.equal(r.status, 2, `${args}: ${r.stdout}${r.stderr}`);
    assert.doesNotMatch(r.stdout, /Checking this machine/, args.join(' '));
  }
  for (const bad of ['http://x.example/dir', 'https://x.example/dir {', 'https://x.example/ dir', 'ftp://x']) {
    const r = go(['--build-only'], { NODUS_WEB_ACME_CA: bad });
    assert.equal(r.status, 1, `${bad}: ${r.stdout}${r.stderr}`);
    assert.match(r.stderr, /NODUS_WEB_ACME_CA must be a plain https:\/\/ address/);
    assert.doesNotMatch(r.stdout, /Checking this machine/);
  }
  t.diagnostic('the real script was started only with arguments it refuses before it does anything');
});

test('the script still has the properties of `curl | sudo bash`: one function called on the last line, questions from /dev/tty', t => {
  const text = readFileSync(SCRIPT, 'utf8');
  const ls = text.trimEnd().split('\n');
  assert.equal(ls[ls.length - 1], 'main "$@"');
  assert.equal(ls.filter(l => /^main "\$@"$/.test(l)).length, 1);
  // the new question and its words
  assert.ok(text.includes('The ufw firewall is on. Allow TCP 4004 (other nodes) and TCP 443 (wallets in a browser)?'));
  assert.ok(text.includes("Wallets in a browser cannot reach this node. Set that up? It changes the node's settings and needs port 443."));
  // the question about an existing node is asked only where a terminal is checked first (an update does not die
  // without one: without a terminal the answer is no)
  const fn = text.slice(text.indexOf('web_decide_existing() {'), text.indexOf('# --- the setup'));
  assert.match(fn, /have_tty/);
  // every command of the browser entry that could read the script's own standard input is given /dev/null
  const web = text.slice(text.indexOf('# Browser entry (header: journal'), text.indexOf('\nmain() {')).replace(/\\\n/g, ' ');
  let checked = 0;
  for (const l of web.split('\n')) {
    if (/^\s*#/.test(l) || /^\s*(say|warn)\b/.test(l) || /WEB_ERR=|web_fail /.test(l)) continue;
    if (/\b(apt-get (update|install|purge)|systemctl (restart|enable|disable|mask|unmask|daemon-reload)|useradd|userdel|ufw (allow|--force))\b/.test(l)) {
      assert.match(l, /<\/dev\/null/, `reads the script's stdin?  ${l}`);
      checked++;
    }
  }
  assert.ok(checked >= 10, `only ${checked} lines were checked`);
});
