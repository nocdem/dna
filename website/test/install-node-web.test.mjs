// install-node.sh, the browser entry (plan docs/plans/approved/2026-12-29-wallet-node-list.md, section 8;
// package I1, rows of section 12.1): Caddy behind the service nodus-web on port 443, set up for a new node,
// and for an existing node only when its owner says yes.
//
// What it proves, with stand-ins for ss, systemctl, apt-get, ufw, gpg, curl, dpkg-query, journalctl, useradd,
// userdel, groupdel and getent on PATH (the script's functions are loaded by sourcing it without its last line, as in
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
//  - the entry tried several times within minutes never leaves nodus-core switched off by systemd's limit on its
//    starts (the stand-in of systemctl refuses the fourth start without a reset-failed, as real systems did on
//    2026-12-30); a node that has not reached the network yet is told so instead of "The node itself works";
//  - a run killed while the package was being unpacked leaves dpkg interrupted, and apt-get then refuses everything
//    (stand-ins as seen on Debian 12 and 13 on 2026-12-30): the way back still removes the package, also one that
//    was cut in the middle of its files, which is finished first (while that fails, the journal, the package's
//    source and the block of its service stay), and the group caddy that a run cut between the package's group and
//    its user leaves; no other package is configured on the way;
//  - an existing node without an answer, with "no", with --yes, with --no-web: settings and firewall are byte for
//    byte as before and nothing was called but looking; "yes" and --web set the entry up, the settings gain
//    exactly one line, a node that does not start with it gets its old settings back;
//  - a run that is cut off (SIGKILL) before EVERY call of a stand-in or of an outside program that changes
//    something (rm, rmdir, install, mkdir, mktemp, chmod, chown, touch, cp, mv, and the stand-ins), for a new node,
//    for an existing one and for --remove-web, and then started again, ends in the state before the setup (every
//    file, setting, service state, package and firewall rule as before; nodus-core running on the settings that are
//    in the file: its stand-in remembers with which settings it was started) - or, when it was not cut off at all,
//    in the state with the entry (removal: the state after an uncut removal). The recovery itself is cut before
//    each of its own calls too, from every distinct state a cut of the setup leaves, and run again. Not cut: reads
//    (cat, grep, sed, awk, find, cmp...) and the shell's own redirections. The "new node" flow of this file
//    (NEW_FLOW) is a REPLACEMENT for that part of main(): it writes the journal and the settings line as main() does
//    before install.sh, restarts nodus-core in place of install.sh, and then calls web_setup;
//  - a restart that is owed (journal item core_restart) is not forgotten, nodus-core that does not come up is
//    said plainly and does not stop later runs; without a journal nothing under /etc is deleted; a file of
//    somebody else under one of our names keeps the entry out and is named; the certificate folder goes to root
//    before the user nodus-web is deleted; a limit answer older than this start is not today's reason; gpg that
//    is missing is installed with a notice; the last line of the script is a brace group;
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
// server (package I1's real runs). The cut-off sweeps cut at calls of external programs, not between two lines
// of the script that call none. The sweeps run their worlds in parallel (about one per CPU).

import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import {
  mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, chmodSync, existsSync,
  symlinkSync, readdirSync, readlinkSync, lstatSync, cpSync,
} from 'node:fs';
import { tmpdir, availableParallelism } from 'node:os';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

const SCRIPT = fileURLToPath(new URL('../install-node.sh', import.meta.url));
const IP = '203.0.113.10';

// ---- the texts of plan 8.2 (by equality) -------------------------------------------------------------------
const T_CERT = 'Certificate: received, port 443 is open to the internet.';
const T_WORKS = 'Entry: the node answers. Wallets in a browser can now reach it.';
const T_NO_ANSWER = 'Entry: the node does not answer behind the certificate. Wallets in a browser cannot use it yet. The node itself works.';
const T_NOT_JOINED = 'Entry: not tested yet. The node has not reached the network yet, and until then it cannot answer wallets. It keeps trying by itself.';
const T_NOT_JOINED_WHY = "If 'sudo nodus-cli status' still shows no height for this node after 10 minutes, there are two usual reasons: another Nodus node already runs behind the same internet address (every node takes only one connection from an address), or this server is not allowed to open connections to TCP 4004.";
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
# The stand-ins themselves use the real tools (the stand-ins of rm, mv ... on PATH tick and are for the script).
rm() { "$REAL_RM" "$@"; }
rmdir() { "$REAL_RMDIR" "$@"; }
mkdir() { "$REAL_MKDIR" "$@"; }
mktemp() { "$REAL_MKTEMP" "$@"; }
chmod() { "$REAL_CHMOD" "$@"; }
touch() { "$REAL_TOUCH" "$@"; }
install() { "$REAL_INSTALL" "$@"; }
cp() { "$REAL_CP" "$@"; }
mv() { "$REAL_MV" "$@"; }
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
  reset-failed) echo 0 > "$STATE/starts.$(unit "$(last "$@")")"; exit 0 ;;
  restart)
    u=$(unit "$(last "$@")")
    if [ "$u" = nodus-core ]; then
      # systemd's limit of nodus-core.service: the fourth start within 5 minutes is refused and the unit stays
      # down, unless reset-failed was called in between (no run of this test takes 5 minutes)
      n=$(( $(cat "$STATE/starts.$u" 2>/dev/null || echo 0) + 1 ))
      echo "$n" > "$STATE/starts.$u"
      if [ "$n" -gt 3 ]; then echo failed > "$STATE/unit.$u"; exit 1; fi
    fi
    if [ -f "$STATE/restart_fail.$u" ]; then exit 1; fi
    echo active > "$STATE/unit.$u"
    if [ "$u" = nodus-core ]; then
      # the stand-in of nodus-core remembers the settings it was started with
      cat "$CONF" > "$STATE/core_conf"
      if grep -q '"ws_port"' "$STATE/core_conf" && [ ! -f "$STATE/core_wont_start_with_ws" ]; then
        touch "$STATE/ss_4005"
      else
        rm -f "$STATE/ss_4005"
      fi
      if [ -f "$STATE/core_wont_start_after_restart" ]; then echo failed > "$STATE/unit.$u"; fi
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
if [ "$1" != update ] && [ -f "$STATE/dpkg_interrupted" ]; then
  echo "E: dpkg was interrupted, you must manually run 'sudo dpkg --configure -a' to correct the problem."
  exit 100
fi
case "$1" in
  update) if [ -f "$STATE/apt_update_fail" ]; then exit 100; fi; exit 0 ;;
  install)
    if [ "$(last "$@")" = caddy ]; then
      if [ -f "$STATE/apt_install_fail" ]; then exit 100; fi
      # --reinstall finishes the files, from the copy that belongs to our source
      case "$*" in
        *--reinstall*)
          if [ ! -f "$ROOT/etc/apt/sources.list.d/nodus-web-caddy.list" ]; then
            echo "E: The package caddy needs to be reinstalled, but I can't find an archive for it."; exit 100
          fi ;;
      esac
      if [ -f "$STATE/dpkg_status" ]; then unlink "$STATE/dpkg_status"; fi
      if [ ! -f "$STATE/masked.caddy" ]; then touch "$STATE/caddy_service_was_started"; fi
      touch "$STATE/pkg_caddy" "$STATE/user.caddy" "$STATE/group.caddy"
      mkdir -p "$ROOT/etc/caddy" "$ROOT/var/lib/caddy" "$ROOT/var/log/caddy"
      printf '#!/bin/bash\necho "v%s h1:abc"\n' "$(cat "$STATE/caddy_version")" > "$BIN2/caddy"
      chmod +x "$BIN2/caddy"
    fi
    if [ "$(last "$@")" = gnupg ]; then
      cp "$GPG_FAKE" "$BIN2/gpg"
      chmod +x "$BIN2/gpg"
    fi
    exit 0 ;;
esac
exit 0
`,
  dpkg: HEAD('dpkg') + String.raw`
case "$1" in
  --purge)
    # a package that was cut in the middle of its files is not removed (dpkg: "you should reinstall it")
    if grep -q reinstreq "$STATE/dpkg_status" 2>/dev/null; then exit 1; fi
    # what the package's postremove.sh does on purge: userdel -r caddy; rm -rf /var/lib/caddy /var/log/caddy /etc/caddy
    # (userdel takes the group along, and only when there is a user)
    if [ -f "$STATE/user.caddy" ]; then rm -f "$STATE/user.caddy" "$STATE/group.caddy"; fi
    rm -f "$STATE/pkg_caddy" "$BIN2/caddy" "$STATE/dpkg_status"
    test -n "$ROOT" && rm -rf "$ROOT/etc/caddy" "$ROOT/var/lib/caddy" "$ROOT/var/log/caddy"
    if [ -f "$STATE/dpkg_interrupted" ]; then unlink "$STATE/dpkg_interrupted"; fi
    exit 0 ;;
  --configure)
    # reads in what a killed dpkg had noted; a package without all its files is refused after that
    if [ -f "$STATE/dpkg_interrupted" ]; then unlink "$STATE/dpkg_interrupted"; fi
    if grep -q reinstreq "$STATE/dpkg_status" 2>/dev/null; then exit 1; fi
    exit 0 ;;
esac
exit 1
`,
  'dpkg-query': HEAD('dpkg-query') + String.raw`
case "$*" in
  *-f=*)
    if [ -f "$STATE/dpkg_status" ]; then cat "$STATE/dpkg_status"; exit 0; fi
    if [ -f "$STATE/pkg_caddy" ]; then echo "install ok installed"; exit 0; fi
    exit 1 ;;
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
  *127.0.0.1*)
    cat "$STATE/ws_answer" 2>/dev/null
    if [ -f "$STATE/chain_comes" ]; then       # the node learns its chain while it is being asked
      n=$(( $(cat "$STATE/chain_comes") - 1 )); echo "$n" > "$STATE/chain_comes"
      if [ "$n" = 0 ]; then touch "$ROOT/var/lib/nodus/data/witness_a48d.db"; cat "$STATE/ws_answer_then" > "$STATE/ws_answer"; fi
    fi
    exit 0 ;;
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
  groupdel: HEAD('groupdel') + String.raw`
rm -f "$STATE/group.$(last "$@")"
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
  // the journal file holds "<epoch seconds> <line>"; --since @N keeps the lines written at N or later
  journalctl: HEAD('journalctl') + String.raw`
since=0
while [ $# -gt 0 ]; do
  if [ "$1" = --since ]; then since=$(echo "$2" | sed 's/^@//'); fi
  shift
done
awk -v s="$since" '$1 + 0 >= s + 0 { sub(/^[0-9]+ /, ""); print }' "$STATE/journal" 2>/dev/null
exit 0
`,
  // chown is only a stand-in (the test is not root): it logs, and fails when the test says so
  chown: HEAD('chown') + String.raw`
if [ -f "$STATE/chown_fail" ]; then exit 1; fi
exit 0
`,
  // The tools that change something tick too (before the real one runs): a run can be cut off between any two
  // of them, for instance between writing a temporary file and moving it into place.
  ...Object.fromEntries(['mv', 'cp', 'rm', 'rmdir', 'mkdir', 'mktemp', 'chmod', 'touch', 'install'].map(n =>
    [n, HEAD(n) + `exec "$REAL_${n.toUpperCase()}" "$@"\n`])),
  openssl: HEAD('openssl') + String.raw`
if [ -f "$STATE/cert_expired" ]; then exit 1; fi
exit 0
`,
};
const realOf = name => spawnSync('/bin/bash', ['-c', `command -v ${name}`], { encoding: 'utf8' }).stdout.trim();
const TOOLS = ['cat', 'grep', 'sed', 'awk', 'tr', 'head', 'tail', 'sort', 'find', 'cmp', 'readlink', 'install',
  'mktemp', 'cp', 'mv', 'rm', 'rmdir', 'chmod', 'mkdir', 'touch', 'cut', 'unlink'];

// The driver's first lines: load the functions (the script without its last line, main "$@"), then point every
// path into the scratch world.
const PREAMBLE = String.raw`
source "$LIB"
ETC_CONF="$ROOT/etc/nodus.conf"
VAR_DIR="$ROOT/var/lib/nodus"
DATA_DIR="$VAR_DIR/data"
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
const worldAt = dir => ({
  dir,
  root: join(dir, 'root'),
  state: join(dir, 'state'),
  bin: join(dir, 'bin'),
  bin2: join(dir, 'bin2'),
  tools: join(dir, 'tools'),
  tmp: join(dir, 'tmp'),
});
// A copy of a world (the sweeps cut a world, look at it, and cut its recovery from several places), made inside
// the folder `box`, which the sweep removes at its end, also when it fails.
function copyWorld(w, box) {
  const dir = mkdtempSync(join(box, 'w-'));
  cpSync(w.dir, dir, { recursive: true, verbatimSymlinks: true });
  return worldAt(dir);
}
const dropWorld = w => rmSync(w.dir, { recursive: true, force: true });

function makeWorld(t, { conf = CONF, state = {}, noGpg = false, chain = true } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'install-node-web-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const w = worldAt(dir);
  for (const d of [w.root, w.state, w.bin, w.bin2, w.tools, w.tmp,
    join(w.root, 'etc/systemd/system'), join(w.root, 'etc/apt/sources.list.d'), join(w.root, 'etc/apt/preferences.d'),
    join(w.root, 'usr/share/keyrings'), join(w.root, 'var/lib/nodus/data'), join(w.root, 'var/log'), join(w.root, 'proc')]) {
    mkdirSync(d, { recursive: true });
  }
  // foreign files that must survive every run untouched
  writeFileSync(join(w.root, 'etc/apt/sources.list'), 'deb http://deb.example.org/debian stable main\n');
  writeFileSync(join(w.root, 'etc/apt/sources.list.d/other.list'), 'deb http://other.example.org/ stable main\n');
  writeFileSync(join(w.root, 'etc/apt/preferences.d/other'), 'Package: foo\nPin: release o=Other\nPin-Priority: 100\n');
  writeFileSync(join(w.root, 'usr/share/keyrings/other.gpg'), 'OTHER-KEY');
  if (chain) writeFileSync(join(w.root, 'var/lib/nodus/data/witness_a48d.db'), 'DB');   // the node knows its chain
  writeFileSync(join(w.root, 'etc/nodus.conf'), conf, { mode: 0o600 });
  chmodSync(join(w.root, 'etc/nodus.conf'), 0o600);
  const defaults = {
    // the stand-in writes "active\n" after a restart: the same bytes before and after
    'unit.nodus-core': 'active\n',
    'enabled.nodus-core': '',
    core_conf: conf,                 // nodus-core was started with the settings that are in the file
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
    if (name === 'gpg' && noGpg) continue;
    writeFileSync(join(w.bin, name), body);
    chmodSync(join(w.bin, name), 0o755);
  }
  // what "apt-get install gnupg" puts on the machine
  writeFileSync(join(w.dir, 'gpg.fake'), FAKES.gpg);
  chmodSync(join(w.dir, 'gpg.fake'), 0o755);
  for (const tool of TOOLS) {
    const real = spawnSync('/bin/bash', ['-c', `command -v ${tool}`], { encoding: 'utf8' }).stdout.trim();
    assert.ok(real, `${tool} not found`);
    symlinkSync(real, join(w.tools, tool));
  }
  const lines = readFileSync(SCRIPT, 'utf8').trimEnd().split('\n');
  assert.equal(lines[lines.length - 1], '{ main "$@"; }');
  writeFileSync(join(w.dir, 'lib.sh'), lines.slice(0, -1).join('\n') + '\n');
  return w;
}

const REAL = Object.fromEntries(['mv', 'cp', 'rm', 'rmdir', 'mkdir', 'mktemp', 'chmod', 'touch', 'install']
  .map(n => [`REAL_${n.toUpperCase()}`, realOf(n)]));
function envFor(w, cut, env) {
  return {
    PATH: `${w.bin}:${w.bin2}:${w.tools}`,
    HOME: w.dir,
    TMPDIR: w.tmp,
    ROOT: w.root,
    STATE: w.state,
    BIN2: w.bin2,
    LIB: join(w.dir, 'lib.sh'),
    FAKELIB: join(w.dir, 'fakelib.sh'),
    GPG_FAKE: join(w.dir, 'gpg.fake'),
    CONF: join(w.root, 'etc/nodus.conf'),
    FAKE_CERT_DIR: join(w.root, 'var/lib/nodus-web'),
    CERT_IP: IP,
    ...REAL,
    CUT_N: String(cut),
    ...env,
  };
}
const callsOf = w => (existsSync(join(w.state, 'calls')) ? readFileSync(join(w.state, 'calls'), 'utf8') : '');

function run(w, code, { cut = '', env = {} } = {}) {
  const r = spawnSync('/bin/bash', ['-c', PREAMBLE + code], { env: envFor(w, cut, env), encoding: 'utf8' });
  return { status: r.status, signal: r.signal, out: (r.stdout || '') + (r.stderr || ''), calls: callsOf(w) };
}
// The same, without blocking: the sweeps run many worlds at once.
function runAsync(w, code, { cut = '', env = {} } = {}) {
  return new Promise(resolve => {
    const p = spawn('/bin/bash', ['-c', PREAMBLE + code], { env: envFor(w, cut, env), stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    p.stdout.on('data', d => { out += d; });
    p.stderr.on('data', d => { out += d; });
    p.on('close', (status, signal) => resolve({ status, signal, out, calls: callsOf(w) }));
  });
}
async function mapPool(items, fn) {
  const limit = Math.max(2, availableParallelism());
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) { const i = next++; await fn(items[i], i); }
  }));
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
  const skip = new Set(['calls', 'cutcount', 'cutlog', 'asked', 'starts.nodus-core']);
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
  // the stand-in's journal holds "<epoch seconds> <line>"; this line was written long after the start of the run
  const answer = '99999999999 {"level":"error","msg":"obtaining certificate","error":"urn:ietf:params:acme:error:rateLimited: too many certificates (5) already issued for this exact set of identifiers in the last 168h0m0s, retry after 2026-12-30 05:21:07 UTC: see https://letsencrypt.org/docs/rate-limits/"}\n';
  const w = makeWorld(t, { state: { journal: answer } });
  const r = run(w, NEW_FLOW);
  assert.equal(r.status, 0, r.out);
  assert.ok(lines(r.out).includes(S(T_LIMIT('2026-12-30 05:21:07 UTC'))), r.out);
  assert.ok(!lines(r.out).includes(S(T_NO_CERT)));
  assert.match(r.calls, /journalctl -u nodus-web\.service --since @\d+ /);
});

test('a limit answer written before this run started the service is not today\'s reason', t => {
  const old = '1700000000 {"level":"error","error":"urn:ietf:params:acme:error:rateLimited: too many certificates, retry after 2023-11-20 05:21:07 UTC: see https://letsencrypt.org/docs/rate-limits/"}\n';
  const w = makeWorld(t, { state: { journal: old } });
  const r = run(w, NEW_FLOW);
  assert.equal(r.status, 0, r.out);
  assert.ok(lines(r.out).includes(S(T_NO_CERT)), r.out);
  assert.doesNotMatch(r.out, /Let's Encrypt gives no certificate/);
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

test('a certificate, but the node has not reached the network yet: said so, not "the node itself works"; asked once more when the chain comes meanwhile', t => {
  const w = makeWorld(t, { chain: false, state: { cert_on_start: '', ws_answer: '' } });
  const r = run(w, NEW_FLOW);
  assert.equal(r.status, 0, r.out);
  const out = lines(r.out);
  assert.ok(out.includes(S(T_CERT)), r.out);
  assert.ok(out.includes(S(T_NOT_JOINED)) && out.includes(S(T_NOT_JOINED_WHY)), r.out);
  assert.doesNotMatch(r.out, /The node itself works|does not answer behind/);
  assert.ok(out.includes('STATE=done'), 'the entry stays: it answers as soon as the node knows its chain');
  // the chain comes with the last of the five tries: that round failed, the next one answers
  const w2 = makeWorld(t, { chain: false, state: { cert_on_start: '', ws_answer: '', chain_comes: '5', ws_answer_then: WS_101 } });
  const r2 = run(w2, NEW_FLOW);
  assert.ok(lines(r2.out).includes(S(T_WORKS)), r2.out);
  assert.doesNotMatch(r2.out, /not tested yet|does not answer behind/);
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
    assert.match(r.calls, /^dpkg --purge caddy$/m, ver);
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

test('the entry tried four times in a row, each time in vain: nodus-core is never left switched off by the limit on its starts', t => {
  const w = makeWorld(t, { state: { die_after_start: '' } });
  const before = snapshot(w);
  for (let i = 1; i <= 4; i++) {
    const r = run(w, EXISTING_FLOW);          // two restarts each: with the entry, and the way back
    assert.equal(r.status, 0, `${i}: ${r.out}`);
    assert.ok(lines(r.out).includes(S(T_AS_BEFORE)), `${i}: ${r.out}`);
    assert.equal(readFileSync(join(w.state, 'unit.nodus-core'), 'utf8'), 'active\n', `${i}`);
    assert.deepEqual(snapshot(w), before, `${i}: as before`);
  }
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
// Every call of a stand-in, and of the tools that change something, is a place where the run can be cut off.
// For each of them: a copy of the base world, the run is killed (SIGKILL) before that call, a second run starts
// with the recovery (web_recover; for the removal: web_remove again), and the world must be what it was before
// the setup (or, for the removal, what an uncut removal leaves), file for file, with nodus-core running on the
// settings that are in the file. Then the recovery itself is cut before each of its own calls, from every
// DISTINCT state the cuts of the setup left, and run again: same end. Worlds are compared with their folder name
// replaced, so equal states count once.
const norm = (w, snap) => JSON.stringify(snap).split(w.dir).join('<W>');
function coreRunsOnTheFile(w, why) {
  assert.equal(readFileSync(join(w.state, 'unit.nodus-core'), 'utf8'), 'active\n', `${why}: nodus-core runs`);
  assert.equal(readFileSync(join(w.state, 'core_conf'), 'utf8'), rd(w, 'etc/nodus.conf'),
    `${why}: nodus-core runs on the settings that are in the file`);
}
const cutLog = w => (sf(w, 'cutlog') ? readFileSync(join(w.state, 'cutlog'), 'utf8').trim().split('\n').join(' | ') : '-');
const same = (w, expected, why) => assert.deepEqual(JSON.parse(norm(w, snapshot(w))), JSON.parse(expected), `${why} (${cutLog(w)})`);

// base: a world; flow: the bash code that does the work; again: the bash code that is run after a cut;
// expected: 'base' (the world must be as the base was) or 'uncut' (as after an uncut run of `flow`).
async function sweepFlow(t, { base, flow, again, expected }) {
  const box = mkdtempSync(join(tmpdir(), 'install-node-web-'));
  t.after(() => rmSync(box, { recursive: true, force: true }));
  const fresh = () => { const w = copyWorld(base, box); rmSync(join(w.state, 'cutcount'), { force: true }); rmSync(join(w.state, 'calls'), { force: true }); return w; };
  const w0 = fresh();
  const r0 = await runAsync(w0, flow + '\necho COMPLETED');
  assert.equal(r0.status, 0, r0.out);
  assert.ok(lines(r0.out).includes('COMPLETED'), r0.out);
  const total = Number(readFileSync(join(w0.state, 'cutcount'), 'utf8'));
  assert.ok(total > 20, `only ${total} calls: the flow ended early?\n${r0.out}`);
  const want = expected === 'base' ? norm(base, snapshot(base)) : norm(w0, snapshot(w0));
  if (expected === 'base') {
    // the uncut run is the one with the entry
    assert.ok(lines(r0.out).includes('STATE=done'), r0.out);
    assert.equal(readFileSync(join(w0.state, 'core_conf'), 'utf8'), CONF_WS);
  }
  coreRunsOnTheFile(w0, 'uncut');
  const unique = new Map();                      // normalised state after a cut -> the world that has it
  const cuts = Array.from({ length: total }, (_, i) => i + 1);
  await mapPool(cuts, async n => {
    const w = fresh();
    const r1 = await runAsync(w, flow, { cut: n });
    assert.equal(r1.signal, 'SIGKILL', `cut ${n}: ${r1.out}`);
    const sig = norm(w, snapshot(w));
    const w2 = copyWorld(w, box);
    const r2 = await runAsync(w2, again + '\necho RECOVERED');
    assert.equal(r2.status, 0, `cut ${n} (${cutLog(w)}): ${r2.out}`);
    same(w2, want, `cut ${n}: not as before after the second run`);
    coreRunsOnTheFile(w2, `cut ${n} (${cutLog(w)})`);
    const r3 = await runAsync(w2, again + '\necho RECOVERED');      // and once more: nothing changes
    assert.equal(r3.status, 0, r3.out);
    same(w2, want, `cut ${n}: the way back repeated changed something`);
    dropWorld(w2);
    if (unique.has(sig)) dropWorld(w); else unique.set(sig, { w, n });
  });
  // the recovery cut before each of its own calls, from each distinct state
  let nested = 0;
  await mapPool([...unique.values()], async ({ w, n }) => {
    for (let m = 1; m < 400; m++) {
      const wc = copyWorld(w, box);
      rmSync(join(wc.state, 'cutcount'), { force: true });
      const r = await runAsync(wc, again + '\necho RECOVERED', { cut: m });
      if (r.status === 0 && lines(r.out).includes('RECOVERED')) {   // no call left to cut
        same(wc, want, `setup cut ${n}, recovery not cut`);
        dropWorld(wc);
        return;
      }
      assert.equal(r.signal, 'SIGKILL', `setup cut ${n}, recovery cut ${m}: ${r.out}`);
      nested++;
      const r2 = await runAsync(wc, again + '\necho RECOVERED');
      assert.equal(r2.status, 0, `setup cut ${n}, recovery cut ${m}: ${r2.out}`);
      same(wc, want, `setup cut ${n}, recovery cut ${m}: not as before after running again`);
      coreRunsOnTheFile(wc, `setup cut ${n}, recovery cut ${m}`);
      dropWorld(wc);
    }
    assert.fail('the recovery never completed');
  });
  for (const { w } of unique.values()) dropWorld(w);
  return { total, states: unique.size, nested };
}
test('cut off before every call, existing node, run again, and the recovery cut too: the node as before (uncut: with the entry)', async t => {
  const base = makeWorld(t, { state: { cert_on_start: '' } });
  const r = await sweepFlow(t, { base, flow: 'WEB_FW_OPEN=1\n' + EXISTING_FLOW, again: 'web_recover', expected: 'base' });
  t.diagnostic(`existing: ${r.total} cut points, ${r.states} distinct states, ${r.nested} recovery cuts`);
  assert.ok(r.nested > 20);
});
test('cut off before every call, new node (NEW_FLOW stands in for that part of main()), and the recovery cut too', async t => {
  const base = makeWorld(t, { state: { cert_on_start: '' } });
  const r = await sweepFlow(t, { base, flow: 'WEB_FW_OPEN=1\n' + NEW_FLOW, again: 'web_recover', expected: 'base' });
  t.diagnostic(`new: ${r.total} cut points, ${r.states} distinct states, ${r.nested} recovery cuts`);
  assert.ok(r.nested > 20);
});
test('--remove-web cut off before every call, run again, and cut again: the state of an uncut removal', async t => {
  const base = makeWorld(t, { state: { cert_on_start: '' } });
  const r0 = run(base, 'WEB_FW_OPEN=1\n' + EXISTING_FLOW);
  assert.ok(lines(r0.out).includes('STATE=done'), r0.out);
  const r = await sweepFlow(t, { base, flow: 'web_remove', again: 'web_remove', expected: 'uncut' });
  t.diagnostic(`remove: ${r.total} cut points, ${r.states} distinct states, ${r.nested} recovery cuts`);
  assert.ok(r.nested > 10);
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
  // these files are written only after the journal has begun (without a journal they are not ours: test below)
  writeFileSync(join(w.root, 'var/lib/nodus/web-install.record'), 'state pending-existing\n');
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
  assert.equal(ls[ls.length - 1], '{ main "$@"; }');
  assert.equal(ls.filter(l => /\bmain "\$@"/.test(l) && !/^\s*#/.test(l)).length, 1);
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
    if (/\b(apt-get (update|install|purge)|dpkg --(purge|configure)|systemctl (restart|enable|disable|mask|unmask|daemon-reload)|useradd|userdel|groupdel|ufw (allow|--force))\b/.test(l)) {
      assert.match(l, /<\/dev\/null/, `reads the script's stdin?  ${l}`);
      checked++;
    }
  }
  assert.ok(checked >= 10, `only ${checked} lines were checked`);
});

// ---- a download cut inside the last line ------------------------------------------------------------------------
test('a download cut anywhere inside the last line runs nothing: every shorter form is a syntax error or empty', () => {
  const text = readFileSync(SCRIPT, 'utf8').trimEnd();
  const last = '{ main "$@"; }';
  assert.ok(text.endsWith('\n' + last));
  const body = text.slice(0, text.length - last.length);
  // main is replaced by a stub that says it was called, so that no form can really install anything here
  assert.match(body, /^main\(\) \{$/m);
  const stubbed = body.replace(/^main\(\) \{$/m, 'main() { echo MAIN_CALLED; return 0; }\n__real_main() {');
  const go = tail => spawnSync('/bin/bash', ['-s'], { input: stubbed + tail, encoding: 'utf8', env: { PATH: process.env.PATH, HOME: tmpdir() } });
  // the control: the whole line calls main
  assert.match(go(last).stdout, /MAIN_CALLED/);
  // why the old form was not enough: cut after the word, it calls main without its options
  assert.match(go('main').stdout, /MAIN_CALLED/);
  for (let k = 0; k < last.length; k++) {
    const r = go(last.slice(0, k));
    assert.doesNotMatch(r.stdout, /MAIN_CALLED/, `cut after ${JSON.stringify(last.slice(0, k))} calls main`);
    if (last.slice(0, k).trim() === '') assert.equal(r.status, 0, `an empty last line does nothing: ${r.stderr}`);
    else {
      assert.notEqual(r.status, 0, `cut after ${JSON.stringify(last.slice(0, k))} is not a syntax error`);
      // bash's words for an unfinished quote and for an unfinished group
      assert.match(r.stderr, /syntax error|unexpected end of file|unexpected EOF/, JSON.stringify(last.slice(0, k)));
    }
  }
});

// ---- the restart that is owed, a node that does not come up ----------------------------------------------------
test('a restart that is owed (journal item core_restart) is carried out by the next run', t => {
  // the settings are back, the run was killed before nodus-core was restarted: it still runs on the entry's settings
  const w = makeWorld(t, { state: { core_conf: CONF_WS, ss_4005: '' } });
  writeFileSync(join(w.root, 'var/lib/nodus/web-install.record'), 'state undo-setup\nadded core_restart\n');
  const r = run(w, 'web_recover\necho RECOVERED');
  assert.equal(r.status, 0, r.out);
  assert.equal(readFileSync(join(w.state, 'core_conf'), 'utf8'), CONF, 'restarted on the settings in the file');
  assert.ok(!sf(w, 'ss_4005'));
  assert.ok(!has(w, 'var/lib/nodus/web-install.record'), 'the duty left the journal when nodus-core ran again');
});

test('a run killed while the package caddy was being installed or removed: the next run takes everything back', t => {
  // the states a killed dpkg leaves: its status, and what of the package's user and group is there then
  const CUTS = [
    ['cut in the middle of its files', 'install reinstreq half-installed', []],
    ['the same, all files there', 'install reinstreq unpacked', []],
    ['unpacked, its own script did not run yet', 'install ok unpacked', []],
    ['its own script made the group, not yet the user', 'install ok half-configured', ['group.caddy']],
    ['its own script made both', 'install ok half-configured', ['group.caddy', 'user.caddy']],
    ['the removal deleted the user, not yet the group', 'purge ok config-files', ['group.caddy']],
    ['the package is gone, the group is not', '', ['group.caddy']],
  ];
  for (const [name, status, there] of CUTS) {
    const w = makeWorld(t);
    const before = snapshot(w);
    // the setup as far as the package, then the state a killed dpkg leaves
    const r1 = run(w, `web_rec_write pending-existing
web_rec_add conf_backup; web_rec_add ws_port; conf_add_ws; web_restart_core
web_install_caddy; echo "INSTALLED=$?"`);
    assert.ok(lines(r1.out).includes('INSTALLED=0'), `${name}: ${r1.out}`);
    for (const f of ['user.caddy', 'group.caddy']) if (!there.includes(f)) rmSync(join(w.state, f));
    writeFileSync(join(w.state, 'dpkg_interrupted'), '');
    writeFileSync(join(w.state, 'dpkg_status'), status || 'purge ok config-files');
    if (!status) assert.equal(run(w, 'dpkg --purge caddy').status, 0);
    if (status.includes('reinstreq')) {
      // The package manager does not work this time: said so, nothing is half removed, and what the next try needs
      // (the journal, the package's source, the block of its service) stays.
      writeFileSync(join(w.state, 'apt_install_fail'), '');
      const r0 = run(w, 'web_recover\necho NOT-REACHED');
      assert.equal(r0.status, 1, r0.out);
      assert.match(r0.out, /run this script again to finish/);
      assert.ok(sf(w, 'pkg_caddy') && has(w, 'var/lib/nodus/web-install.record'), r0.out);
      assert.ok(has(w, 'etc/apt/sources.list.d/nodus-web-caddy.list') && has(w, 'etc/apt/preferences.d/nodus-web-caddy') &&
        existsSync(KEYRING(w)) && sf(w, 'masked.caddy'), `${name}: ${r0.out}`);
      rmSync(join(w.state, 'apt_install_fail'));
    }
    const r = run(w, 'web_recover\necho RECOVERED');
    assert.equal(r.status, 0, `${name}: ${r.out}`);
    assert.ok(lines(r.out).includes('RECOVERED') && lines(r.out).includes(S('Done.')), `${name}: ${r.out}`);
    assert.deepEqual(snapshot(w), before, `${name}: as before, and the package manager works again`);
    assert.doesNotMatch(r.calls, /dpkg --configure (-a|--pending)/, `${name}: no other package is configured`);
  }
});

test('nodus-core that does not come up after the way back: said plainly, the journal keeps only the restart, later runs go on', t => {
  const CORE_DOWN = "The node's service (nodus-core) is not running. Look at: journalctl -u nodus-core -n 50. Running this script again with --force builds the node again and starts its services.";
  // a setup that was cut off after the settings were changed; nodus-core then fails to start
  const mk = () => {
    const w = makeWorld(t, { conf: CONF_WS, state: { core_wont_start_after_restart: '' } });
    writeFileSync(join(w.root, 'etc/nodus.conf.bak-web'), CONF);
    writeFileSync(join(w.root, 'var/lib/nodus/web-install.record'), 'state pending-existing\nadded conf_backup\nadded ws_port\n');
    return w;
  };
  let w = mk();
  let r = run(w, 'web_recover\necho "RC=$?"');
  assert.equal(r.status, 0, 'no die: an update can be what repairs it');
  assert.ok(lines(r.out).includes('RC=0'), r.out);
  assert.ok(lines(r.out).includes(S(CORE_DOWN)), r.out);
  assert.ok(!lines(r.out).includes(S('Done.')));
  assert.equal(rd(w, 'etc/nodus.conf'), CONF);
  assert.equal(rd(w, 'var/lib/nodus/web-install.record'), 'state undo-setup\nadded core_restart\n');
  r = run(w, 'web_recover\necho "RC=$?"');                       // the next run: still not refused
  assert.equal(r.status, 0, r.out);
  assert.ok(lines(r.out).includes(S(CORE_DOWN)), r.out);
  rmSync(join(w.state, 'core_wont_start_after_restart'));          // the owner repaired it
  r = run(w, 'web_recover');
  assert.equal(r.status, 0, r.out);
  assert.ok(lines(r.out).includes(S('Done.')), r.out);
  assert.ok(!has(w, 'var/lib/nodus/web-install.record'));
  coreRunsOnTheFile(w, 'repaired');
  // the same words after a failed setup: never "The node itself works" while nodus-core is down
  w = mk();
  r = run(w, 'web_fail "something failed"');
  assert.ok(lines(r.out).includes(S(CORE_DOWN)), r.out);
  assert.ok(!lines(r.out).includes(S(T_AS_BEFORE)), r.out);
});

// ---- files without a journal, somebody else's files ---------------------------------------------------------------
test('without a journal nothing under /etc is deleted; with one, the temporary files of a killed run go', t => {
  const w = makeWorld(t);
  writeFileSync(join(w.root, 'etc/nodus.conf.web-tmp'), 'mine?');
  writeFileSync(join(w.root, 'etc/nodus.conf.bak-web.tmp'), 'mine?');
  writeFileSync(join(w.root, 'var/lib/nodus/web-install.record.tmp'), 'state pending-new\n');
  const before = snapshot(w);
  const r = run(w, 'web_recover\necho RECOVERED');
  assert.ok(lines(r.out).includes('RECOVERED'), r.out);
  const after = snapshot(w);
  assert.equal(after['root:etc/nodus.conf.web-tmp'], 'mine?');
  assert.equal(after['root:etc/nodus.conf.bak-web.tmp'], 'mine?');
  assert.ok(!('root:var/lib/nodus/web-install.record.tmp' in after), 'the journal\'s own temporary file (in our folder) is removed');
  delete before['root:var/lib/nodus/web-install.record.tmp'];
  assert.deepEqual(after, before);
  // with a journal they are ours
  writeFileSync(join(w.root, 'var/lib/nodus/web-install.record'), 'state pending-existing\nadded conf_backup\n');
  run(w, 'web_recover');
  assert.ok(!has(w, 'etc/nodus.conf.web-tmp') && !has(w, 'etc/nodus.conf.bak-web.tmp'));
});

test('a file of somebody else under one of our names keeps the entry out, and the text names the path', t => {
  const cases = [
    ['etc/nodus-web', w => mkdirSync(join(w.root, 'etc/nodus-web'))],
    ['etc/systemd/system/nodus-web.service', w => writeFileSync(join(w.root, 'etc/systemd/system/nodus-web.service'), 'x')],
    ['usr/share/keyrings/nodus-web-caddy-archive-keyring.gpg', w => writeFileSync(join(w.root, 'usr/share/keyrings/nodus-web-caddy-archive-keyring.gpg'), 'x')],
    ['etc/apt/sources.list.d/nodus-web-caddy.list', w => writeFileSync(join(w.root, 'etc/apt/sources.list.d/nodus-web-caddy.list'), 'x')],
    ['etc/apt/preferences.d/nodus-web-caddy', w => writeFileSync(join(w.root, 'etc/apt/preferences.d/nodus-web-caddy'), 'x')],
    ['etc/nodus.conf.bak-web', w => writeFileSync(join(w.root, 'etc/nodus.conf.bak-web'), 'x')],
  ];
  for (const [rel, prep] of cases) {
    for (const decide of ['web_decide_new ""', 'web_decide_existing yes 0']) {
      const w = makeWorld(t);
      prep(w);
      const before = snapshot(w);
      const path = join(w.root, rel);
      const r = run(w, `${decide}\necho "MODE=[$WEB_MODE]"\necho "BLOCK=$WEB_BLOCK_TEXT"`);
      assert.equal(r.status, 0, `${rel}: ${r.out}`);
      assert.ok(lines(r.out).includes('MODE=[]'), `${rel}: ${r.out}`);
      assert.ok(lines(r.out).includes(`BLOCK=${path} already exists on this server and was not made by this script, so the browser entry was not set up: setting it up would overwrite it. Everything else works: the node is complete and earns the same. Nothing of it was changed.`), `${rel}: ${r.out}`);
      assert.deepEqual(snapshot(w), before, rel);
      assert.doesNotMatch(r.calls, /apt-get|mask|useradd|ufw allow|restart|chown/, rel);
    }
  }
  // a path that the journal lists is ours (an earlier, cut-off setup)
  const w = makeWorld(t);
  writeFileSync(join(w.root, 'usr/share/keyrings/nodus-web-caddy-archive-keyring.gpg'), 'x');
  writeFileSync(join(w.root, 'var/lib/nodus/web-install.record'), 'state done\nadded apt_key\n');
  const r = run(w, 'web_foreign_file || echo NONE');
  assert.ok(lines(r.out).includes('NONE'), r.out);
});

// ---- the certificate folder and the freed user number --------------------------------------------------------------
test('the certificate folder goes to root (recursively, links not followed, mode 0700) before the user nodus-web is deleted', t => {
  const w = makeWorld(t, { state: { cert_on_start: '' } });
  let r = run(w, 'WEB_FW_OPEN=0\n' + EXISTING_FLOW);
  assert.ok(lines(r.out).includes('STATE=done'), r.out);
  const dir = join(w.root, 'var/lib/nodus-web');
  r = run(w, 'web_remove');
  assert.equal(r.status, 0, r.out);
  const calls = callLines(r);
  const iChown = calls.indexOf(`chown -R -h root:root ${dir}`);
  const iChmod = calls.indexOf(`chmod 0700 ${dir}`);
  const iUserdel = calls.indexOf('userdel nodus-web');
  assert.ok(iChown >= 0 && iChmod > iChown && iUserdel > iChmod, `chown ${iChown}, chmod ${iChmod}, userdel ${iUserdel}`);
  assert.ok(existsSync(join(dir, 'certificates')), 'the folder itself is kept');
  // if the folder cannot be given to root, the user stays and the step has failed (journal kept, run again to finish)
  const w2 = makeWorld(t, { state: { cert_on_start: '' } });
  run(w2, 'WEB_FW_OPEN=0\n' + EXISTING_FLOW);
  writeFileSync(join(w2.state, 'chown_fail'), '');
  r = run(w2, 'web_remove || echo "RC=$?"');
  assert.ok(lines(r.out).includes('RC=1'), r.out);
  assert.match(r.out, /could not be given to root, so the user nodus-web was not deleted/);
  assert.doesNotMatch(r.calls, /userdel/);
  assert.ok(sf(w2, 'user.nodus-web'));
  assert.equal(rd(w2, 'var/lib/nodus/web-install.record').split('\n')[0], 'state undo-remove');
  rmSync(join(w2.state, 'chown_fail'));
  r = run(w2, 'web_remove');                                         // run again: finished
  assert.equal(r.status, 0, r.out);
  assert.ok(!sf(w2, 'user.nodus-web') && !has(w2, 'var/lib/nodus/web-install.record'));
});

test('the same in the way back of a failed setup', t => {
  const w = makeWorld(t, { state: { die_after_start: '' } });
  mkdirSync(join(w.root, 'var/lib/nodus-web'));
  const r = run(w, NEW_FLOW);
  assert.equal(r.status, 0, r.out);
  const calls = callLines(r);
  const iChown = calls.findIndex(c => c.startsWith('chown -R -h root:root '));
  assert.ok(iChown >= 0 && calls.indexOf('userdel nodus-web') > iChown, r.calls);
});

// ---- gnupg ---------------------------------------------------------------------------------------------------------
test('gpg missing: it is installed with a notice, before the key is fetched, and stays installed after --remove-web', t => {
  const NOTICE = 'The tool gpg is not on this server. It is being installed (apt package gnupg) to check the key of the Caddy package source, and it stays installed.';
  const w = makeWorld(t, { noGpg: true, state: { cert_on_start: '' } });
  assert.ok(!existsSync(join(w.bin, 'gpg')) && !existsSync(join(w.bin2, 'gpg')));
  let r = run(w, 'WEB_FW_OPEN=0\n' + EXISTING_FLOW);
  assert.ok(lines(r.out).includes(S(NOTICE)), r.out);
  assert.ok(lines(r.out).includes('STATE=done'), r.out);
  const calls = callLines(r);
  const iUpdate = calls.indexOf('apt-get update');
  const iGnupg = calls.indexOf('apt-get install -y --no-install-recommends gnupg');
  const iKey = calls.findIndex(c => c.startsWith('curl ') && c.includes('gpg.key'));
  assert.ok(iUpdate >= 0 && iGnupg > iUpdate && iKey > iGnupg, `update ${iUpdate}, gnupg ${iGnupg}, key ${iKey}`);
  assert.ok(existsSync(join(w.bin2, 'gpg')), 'gnupg is on the machine now');
  const setupCalls = r.calls.length;
  r = run(w, 'web_remove');
  assert.equal(r.status, 0, r.out);
  assert.ok(existsSync(join(w.bin2, 'gpg')), 'it stays installed');
  assert.doesNotMatch(r.calls.slice(setupCalls), /apt-get .*gnupg/, 'the removal does not purge it');
  // with gpg present there is no notice and nothing is installed for it
  const w2 = makeWorld(t, { state: { cert_on_start: '' } });
  r = run(w2, 'WEB_FW_OPEN=0\n' + EXISTING_FLOW);
  assert.ok(!lines(r.out).includes(S(NOTICE)));
  assert.doesNotMatch(r.calls, /apt-get .*gnupg/);
});
