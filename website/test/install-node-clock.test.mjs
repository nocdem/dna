// install-node.sh, step 2b (ensure_clock_sync): a real run makes sure a time
// service (NTP) keeps the clock synchronized before the build, and stops when
// it cannot (operator 2026-12-14).
//
// What it proves: each branch of ensure_clock_sync against fake timedatectl,
// systemctl and apt-get on PATH — already synchronized (nothing changed); a
// running time service is waited for; an installed but stopped chrony is
// started (systemd-timesyncd is NOT installed next to it); with no service,
// systemd-timesyncd is installed when CanNTP is not yes and NTP is turned on;
// a clock that never synchronizes stops the run (exit 1, "build was not
// started"); a missing timedatectl stops the run.
// How: the script's functions are loaded by sourcing it without its last line
// (`{ main "$@"; }`); `sleep` is a no-op shell function and CLOCK_WAIT_SECONDS is
// small. Nothing outside a mkdtemp directory is touched; no real systemctl,
// apt-get or timedatectl can run: PATH holds only the fakes and links to
// cat and grep (which the fakes use).
// How it can falsely pass: the fakes model the commands' answers as this test
// assumes them; a real system that answers differently (e.g. a time service
// whose unit name is not in OTHER_TIME_SERVICES) is not covered.
// Leaves behind: nothing (the temp directory is removed).

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync, rmSync, chmodSync, existsSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

const SCRIPT = fileURLToPath(new URL('../install-node.sh', import.meta.url));

// Fakes read their state from files in $STATE and append every call to $STATE/calls.
const FAKE_TIMEDATECTL = `#!/bin/bash
echo "timedatectl $*" >> "$STATE/calls"
case "$*" in
  "show -p NTPSynchronized --value")
    n=$(cat "$STATE/sync_after" 2>/dev/null || echo never)
    c=$(( $(cat "$STATE/polls" 2>/dev/null || echo 0) + 1 )); echo "$c" > "$STATE/polls"
    if [ "$n" != never ] && [ "$c" -gt "$n" ]; then echo yes; else echo no; fi ;;
  "show -p CanNTP --value") cat "$STATE/canntp" 2>/dev/null || echo yes ;;
  "set-ntp true") [ -f "$STATE/setntp_fail" ] && exit 1; exit 0 ;;
  *) exit 0 ;;
esac
`;
const FAKE_SYSTEMCTL = `#!/bin/bash
echo "systemctl $*" >> "$STATE/calls"
case "$1" in
  is-active) svc=\${3%.service}; grep -qx "$svc" "$STATE/active" 2>/dev/null ;;
  list-unit-files) svc=\${3%.service}; grep -qx "$svc" "$STATE/installed" 2>/dev/null && echo "$svc.service disabled enabled"; exit 0 ;;
  enable) exit 0 ;;
  *) exit 0 ;;
esac
`;
const FAKE_APT = `#!/bin/bash
echo "apt-get $*" >> "$STATE/calls"
exit 0
`;

function run(t, state, { withTimedatectl = true } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'install-node-clock-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const bin = join(dir, 'bin');
  const st = join(dir, 'state');
  spawnSync('mkdir', ['-p', bin, st]);
  const fakes = { systemctl: FAKE_SYSTEMCTL, 'apt-get': FAKE_APT };
  if (withTimedatectl) fakes.timedatectl = FAKE_TIMEDATECTL;
  for (const [name, body] of Object.entries(fakes)) {
    writeFileSync(join(bin, name), body);
    chmodSync(join(bin, name), 0o755);
  }
  for (const [name, body] of Object.entries(state)) writeFileSync(join(st, name), body);
  // PATH holds only the fakes and the two tools the fakes use (cat, grep),
  // so a real timedatectl / systemctl / apt-get can never be reached.
  const tools = join(dir, 'tools');
  spawnSync('mkdir', ['-p', tools]);
  for (const tool of ['cat', 'grep']) {
    const real = spawnSync('/bin/bash', ['-c', `command -v ${tool}`], { encoding: 'utf8' }).stdout.trim();
    assert.ok(real, `${tool} not found`);
    symlinkSync(real, join(tools, tool));
  }
  // Load the functions only: drop the last line ({ main "$@"; }).
  const lines = readFileSync(SCRIPT, 'utf8').trimEnd().split('\n');
  assert.equal(lines[lines.length - 1], '{ main "$@"; }');
  const lib = join(dir, 'lib.sh');
  writeFileSync(lib, lines.slice(0, -1).join('\n') + '\n');
  const driver = `source "${lib}"; CLOCK_WAIT_SECONDS=9; sleep() { :; }; ensure_clock_sync; echo RETURNED`;
  const r = spawnSync('/bin/bash', ['-c', driver], {
    env: { PATH: `${bin}:${tools}`, STATE: st, HOME: dir },
    encoding: 'utf8',
  });
  const calls = existsSync(join(st, 'calls')) ? readFileSync(join(st, 'calls'), 'utf8') : '';
  return { status: r.status, out: r.stdout + r.stderr, calls };
}

test('already synchronized: nothing is changed', t => {
  const r = run(t, { sync_after: '0' });
  assert.equal(r.status, 0, r.out);
  assert.match(r.out, /Clock: synchronized \(NTP\)\./);
  assert.match(r.out, /RETURNED/);
  assert.doesNotMatch(r.calls, /set-ntp|apt-get|enable/);
});

test('a running time service is waited for', t => {
  const r = run(t, { sync_after: '2', active: 'systemd-timesyncd\n' });
  assert.equal(r.status, 0, r.out);
  assert.match(r.out, /the time service systemd-timesyncd is running — waiting/);
  assert.match(r.out, /RETURNED/);
  assert.doesNotMatch(r.calls, /set-ntp|apt-get|enable/);
});

test('an installed but stopped chrony is started, timesyncd is not installed', t => {
  const r = run(t, { sync_after: '1', installed: 'chrony\n', canntp: 'no' });
  assert.equal(r.status, 0, r.out);
  assert.match(r.calls, /systemctl enable --now chrony\.service/);
  assert.doesNotMatch(r.calls, /apt-get|set-ntp/);
  assert.match(r.out, /RETURNED/);
});

test('no time service: systemd-timesyncd installed, NTP turned on', t => {
  const r = run(t, { sync_after: '1', canntp: 'no' });
  assert.equal(r.status, 0, r.out);
  assert.match(r.calls, /apt-get install -y --no-install-recommends systemd-timesyncd/);
  assert.match(r.calls, /timedatectl set-ntp true/);
  assert.match(r.out, /RETURNED/);
});

test('NTP available but off: turned on without apt-get', t => {
  const r = run(t, { sync_after: '1', canntp: 'yes' });
  assert.equal(r.status, 0, r.out);
  assert.match(r.calls, /timedatectl set-ntp true/);
  assert.doesNotMatch(r.calls, /apt-get/);
});

test('a clock that never synchronizes stops the run before the build', t => {
  const r = run(t, { sync_after: 'never', canntp: 'yes' });
  assert.equal(r.status, 1, r.out);
  assert.match(r.out, /still not synchronized after 9 seconds/);
  assert.match(r.out, /The build was not started/);
  assert.doesNotMatch(r.out, /RETURNED/);
});

test('set-ntp failing stops the run', t => {
  const r = run(t, { sync_after: '1', canntp: 'yes', setntp_fail: '' });
  assert.equal(r.status, 1, r.out);
  assert.match(r.out, /set-ntp true failed/);
  assert.doesNotMatch(r.out, /RETURNED/);
});

test('missing timedatectl stops the run', t => {
  const r = run(t, {}, { withTimedatectl: false });
  assert.equal(r.status, 1, r.out);
  assert.match(r.out, /timedatectl not found/);
});
