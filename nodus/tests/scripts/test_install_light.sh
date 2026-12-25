#!/bin/bash
# test_install_light.sh — the Linux install of the light storage node: the
# package installer (nodus/deploy/install-light.sh), the helper command
# (nodus/deploy/nodus-light-storage), the service unit and the one-command
# script (website/install-light.sh).
#
# Usage: test_install_light.sh <install-light.sh> <nodus-light-storage>
#                              <nodus-light-storage.service>
#                              <website/install-light.sh> <nodus_storage_view.h>
#
# What it proves (each case fails when the property is broken):
#   installer — a fresh install makes the user, the folder (0700), the three
#     files (modes 0755 / 0755 / 0644) and the key (`storage init`, as the
#     user nodus-light) and does not start or enable the service; an update
#     while the service runs stops it before the files are replaced and starts
#     it again after; an update while it is stopped neither stops nor starts
#     it, and runs no `init`; an existing key (content and mtime) is never
#     touched and no recursive chown is made, also when only the key was kept
#     (`init` runs then); a run that is cut off (a signal, a failing step)
#     after it stopped the service starts it again, also when its messages
#     cannot be written; a full Nodus node (config file,
#     a unit installed, a unit enabled) -> refused; TCP port 4004 used by
#     another program (or an `ss` that fails) -> refused, but not when it is the node's own running
#     service (update); a damaged, extended or incomplete package, and one for
#     another machine type -> refused; --dry-run changes nothing (file tree
#     snapshot and the list of system calls) and needs no root; a real run
#     without root is refused. Every refusal leaves the file tree unchanged.
#   helper — `check` and `consent` stop the service first and start it again
#     afterwards if it ran, when the program succeeds, when it fails (its exit
#     code is passed on) and when the helper is interrupted; they neither stop
#     nor start it when it did not run; a signed consent enables and starts the
#     service (also when it did not run), a refused or interrupted one does not;
#     `start` enables and starts it; a wrong code runs nothing; a failed stop runs nothing; the program is
#     only ever run through `runuser -u nodus-light`, never directly or as
#     root; `key` prints the fingerprint and the folder and nothing else of
#     the program's output; without root nothing runs.
#   unit — the exact ExecStart, the user, a stop time above 12 s, one writable
#     path, restart on failure, no Conflicts=.
#   website script — NEED_FREE_GB equals NSV_NEED_FREE_GB of the header (and
#     the package README beside install-light.sh names the same number); the
#     last line is `main "$@"`; the script cut short at nine places, and the
#     script without its last line, run nothing (no git, apt-get, cmake,
#     systemctl, ... call); another machine type is refused with "not tested
#     yet" before anything else; a source download that was cut off while the
#     files were written is completed by the next run; files edited by hand,
#     another git repository and a git lock file are refused and left as they
#     are; --help and an unknown option behave.
#
# What it requires: bash, coreutils (sha256sum, stat, timeout, install), flock,
# sed, awk, git, /dev/full; the source-download cases run the real script past
# its machine checks and so need Debian or Ubuntu on x86-64 (elsewhere they are
# left out and the last line says so). No root, no network, no systemd, no build: the system commands
# (systemctl, useradd, chown, id, runuser, ss, apt-get, ...) are fake
# scripts first on PATH; the "program" is a small shell script that logs its
# call. Every system path of install-light.sh is put under a temporary
# directory with NODUS_LIGHT_INSTALL_ROOT. No compile flags, no STAGEF_* /
# NODUS_FAULT_* environment.
#
# What it leaves behind: nothing — one mktemp -d directory, removed on exit.
#
# How it can lie: the fakes answer what the real commands would, but the real
# systemctl, useradd, runuser and ss are never run, so a wrong option name for
# one of them is not caught here (the installer and helper are read against
# their manuals instead). The interrupt case sends SIGTERM to the helper (the
# helper traps INT, TERM and HUP the same way). The run of the real unit under
# systemd and the real build are not covered: they need a manual run (recorded
# in nodus/docs/STORAGE_NODE.md "Light storage node on Linux").
# make-light-dist.sh has its own test, test_make_dist.sh. The truncation cases run nine cut points of the real script, not
# every byte. A fixed fake `nodus-light` stands in for the program: the
# program's own behaviour (sentences, exit codes) is tested by
# test_light_storage_cmd, not here.

set -u

INSTALL_LIGHT=${1:-}
HELPER=${2:-}
UNIT_FILE=${3:-}
WEB_SCRIPT=${4:-}
HEADER=${5:-}
for f in "$INSTALL_LIGHT" "$HELPER" "$UNIT_FILE" "$WEB_SCRIPT" "$HEADER"; do
    [ -n "$f" ] && [ -f "$f" ] || {
        echo "usage: $0 <install-light.sh> <nodus-light-storage> <unit> <website install-light.sh> <nodus_storage_view.h>" >&2
        exit 2
    }
done
INSTALL_LIGHT=$(readlink -f "$INSTALL_LIGHT")
HELPER=$(readlink -f "$HELPER")
UNIT_FILE=$(readlink -f "$UNIT_FILE")
WEB_SCRIPT=$(readlink -f "$WEB_SCRIPT")
HEADER=$(readlink -f "$HEADER")

WORK=$(mktemp -d)
trap 'rm -rf "${WORK:?}"' EXIT
FAKEBIN="$WORK/bin"
ROOT="$WORK/root"
STATE="$WORK/state"
CALLS="$WORK/calls.log"
PKG="$WORK/pkg"
mkdir -p "$FAKEBIN"

# --- the fake system commands --------------------------------------------------
# systemctl keeps "active.<unit>" and "enabled.<unit>" files in $FAKE_STATE and
# logs every changing call (not is-active / is-enabled) to $FAKE_CALLS.
cat > "$FAKEBIN/systemctl" <<'EOF'
#!/bin/sh
u=${2:-}; u=${u%.service}
case "$1" in
    is-active)  [ -e "$FAKE_STATE/active.$u" ] && { echo active; exit 0; }; echo inactive; exit 3 ;;
    is-enabled) [ -e "$FAKE_STATE/enabled.$u" ] && { echo enabled; exit 0; }; echo disabled; exit 1 ;;
esac
bin_sum=$(cksum < "$NODUS_LIGHT_INSTALL_ROOT/usr/local/bin/nodus-light" 2>/dev/null | cut -d' ' -f1)
echo "systemctl $* binary=${bin_sum:-none}" >> "$FAKE_CALLS"
case "$1" in
    stop)   [ "${FAKE_FAIL_STOP:-0}" != 1 ] || exit 1; rm -f "$FAKE_STATE/active.$u"
            # the caller is cut off right after the stop
            [ "${FAKE_HUP_AFTER_STOP:-0}" != 1 ] || kill -HUP "$PPID" ;;
    start)  [ "${FAKE_FAIL_START:-0}" != 1 ] || exit 1; : > "$FAKE_STATE/active.$u" ;;
    enable) : > "$FAKE_STATE/enabled.$u" ;;
    disable) rm -f "$FAKE_STATE/enabled.$u" ;;
    daemon-reload) [ "${FAKE_FAIL_RELOAD:-0}" != 1 ] || exit 1 ;;
    *) echo "fake systemctl: unexpected call: $*" >&2; exit 99 ;;
esac
exit 0
EOF
cat > "$FAKEBIN/ss" <<'EOF'
#!/bin/sh
[ "${FAKE_SS_FAIL:-0}" != 1 ] || exit 1
[ "${FAKE_PORT_TAKEN:-0}" != 1 ] || echo "LISTEN 0 4096 0.0.0.0:4004 0.0.0.0:*"
exit 0
EOF
cat > "$FAKEBIN/id" <<'EOF'
#!/bin/sh
case "$*" in
    -u) echo "${FAKE_UID:-0}" ;;
    "-u nodus-light") [ -e "$FAKE_STATE/user" ] || exit 1; echo 998 ;;
    *) exec /usr/bin/id "$@" ;;
esac
EOF
cat > "$FAKEBIN/useradd" <<'EOF'
#!/bin/sh
echo "useradd $*" >> "$FAKE_CALLS"
: > "$FAKE_STATE/user"
EOF
cat > "$FAKEBIN/chown" <<'EOF'
#!/bin/sh
echo "chown $*" >> "$FAKE_CALLS"
EOF
cat > "$FAKEBIN/runuser" <<'EOF'
#!/bin/sh
echo "runuser $*" >> "$FAKE_CALLS"
[ "$1" = "-u" ] || exit 97
FAKE_VIA_RUNUSER=$2
export FAKE_VIA_RUNUSER
shift 2
[ "$1" = "--" ] && shift
exec "$@"
EOF
# The fake program. Logs who ran it (via=direct when not through runuser) and
# whether the service was active at that moment.
cat > "$WORK/fake-nodus-light.body" <<'EOF'
#!/bin/sh
case "$1" in
    -h) echo "Usage:"; exit 0 ;;
    storage) ;;
    *) exit 2 ;;
esac
sub=$2
act=no
[ -e "$FAKE_STATE/active.nodus-light-storage" ] && act=yes
echo "nodus-light via=${FAKE_VIA_RUNUSER:-direct} svc_active=$act $*" >> "$FAKE_CALLS"
data=""; prev=""
for a in "$@"; do
    [ "$prev" = "--data" ] && data=$a
    prev=$a
done
case "$sub" in
    init)
        mkdir -p "$data"
        if [ -d "$data/identity" ]; then
            echo "This folder was set up before. Nothing was changed."
        else
            mkdir "$data/identity"
            echo "SECRET-BYTES" > "$data/identity/nodus.sk"
            echo "This computer is set up as a storage node."
        fi
        echo "Its key fingerprint: ${FAKE_FP:-ab12cd34}"
        echo "DECOY-LINE-NOT-FOR-THE-OWNER"
        echo "IMPORTANT: back up the folder identity now."
        exit 0 ;;
    check)
        if [ "${FAKE_CHECK_TERM:-0}" = 1 ]; then kill -TERM "$PPID"; fi
        exit "${FAKE_CHECK_RC:-0}" ;;
    consent)
        if [ "${FAKE_CONSENT_TERM:-0}" = 1 ]; then kill -TERM "$PPID"; fi
        [ "${FAKE_CONSENT_RC:-0}" -ne 0 ] || echo "nodus-valbind-consent v1"
        exit "${FAKE_CONSENT_RC:-0}" ;;
    status) echo "Working. Keep the computer on and the port open."; exit "${FAKE_STATUS_RC:-0}" ;;
    *) exit 2 ;;
esac
EOF
chmod 0755 "$FAKEBIN"/*

# --- helpers: assertions ------------------------------------------------------------
FAILS=0
OUT=""
RC=0
CASE=""

fail() {
    echo "FAIL: $CASE: $1" >&2
    echo "---- output (rc=$RC) ----" >&2
    printf '%s\n' "$OUT" >&2
    echo "---- calls ----" >&2
    cat "$CALLS" 2>/dev/null >&2
    echo "-------------------------" >&2
    FAILS=$((FAILS + 1))
}
want_rc()   { [ "$RC" -eq "$1" ] || fail "expected exit $1"; }
want_text() { printf '%s\n' "$OUT" | grep -qF -- "$1" || fail "output lacks: $1"; }
no_text()   { if printf '%s\n' "$OUT" | grep -qF -- "$1"; then fail "output must not contain: $1"; fi; }
want_call() { grep -qE -- "$1" "$CALLS" 2>/dev/null || fail "no call matching: $1"; }
no_call()   { if grep -qE -- "$1" "$CALLS" 2>/dev/null; then fail "unexpected call matching: $1"; fi; }
want_eq()   { [ "$1" = "$2" ] || fail "$3: '$1' != '$2'"; }
want_file() { [ -e "$1" ] || fail "missing: $1"; }
no_file()   { [ ! -e "$1" ] || fail "must not exist: $1"; }

# first_line FILE PATTERN — number of the first line matching PATTERN, or empty.
first_line() { grep -nE -- "$2" "$1" 2>/dev/null | head -n 1 | cut -d: -f1; }
# before_in FILE A B — 0 when both match and A's first line is before B's.
before_in() {
    local a b
    a=$(first_line "$1" "$2"); b=$(first_line "$1" "$3")
    [ -n "$a" ] && [ -n "$b" ] && [ "$a" -lt "$b" ]
}
want_before() { before_in "$CALLS" "$1" "$2" || fail "call order: '$1' must come before '$2'"; }
# every program call went through runuser as nodus-light, and each of them has
# a runuser line
only_via_user() {
    if grep -qE '^nodus-light via=direct ' "$CALLS" 2>/dev/null; then fail "the program was run directly (not through runuser)"; fi
    if grep -E '^nodus-light via=' "$CALLS" 2>/dev/null | grep -qv '^nodus-light via=nodus-light '; then fail "the program ran as another user"; fi
    if grep -E '^runuser ' "$CALLS" 2>/dev/null | grep -qv '^runuser -u nodus-light -- '; then fail "runuser with another user or form"; fi
    local n m
    n=$(grep -cE '^nodus-light via=' "$CALLS" 2>/dev/null || true)
    m=$(grep -cE '^runuser -u nodus-light -- ' "$CALLS" 2>/dev/null || true)
    [ "$n" = "$m" ] || fail "program calls ($n) and runuser calls ($m) differ"
}

# Negative controls: the assertions above must fail on a wrong log.
CASE="selfcheck"
printf 'b\na\n' > "$WORK/synthetic.log"
if before_in "$WORK/synthetic.log" '^a$' '^b$'; then fail "before_in accepted a wrong order"; fi
if ! before_in "$WORK/synthetic.log" '^b$' '^a$'; then fail "before_in rejected the right order"; fi
printf 'nodus-light via=direct svc_active=no storage check\n' > "$CALLS"
FAILS_BEFORE=$FAILS
only_via_user 2>/dev/null
[ "$FAILS" -gt "$FAILS_BEFORE" ] || { echo "FAIL: selfcheck: only_via_user accepted a direct call" >&2; FAILS=$((FAILS + 1)); }
FAILS=$FAILS_BEFORE
: > "$CALLS"

# --- the world --------------------------------------------------------------------------
export FAKE_STATE="$STATE" FAKE_CALLS="$CALLS" NODUS_LIGHT_INSTALL_ROOT="$ROOT"
unset NODUS_ADMIN_LOCK_HELD FAKE_UID FAKE_PORT_TAKEN FAKE_FAIL_STOP FAKE_FAIL_START
reset_world() {
    rm -rf "${ROOT:?}" "${STATE:?}"
    mkdir -p "$ROOT/usr/local/bin" "$ROOT/etc/systemd/system" "$ROOT/var/lib" "$ROOT/run/lock" "$STATE"
    : > "$ROOT/run/lock/nodus-admin.lock"
    chmod 0600 "$ROOT/run/lock/nodus-admin.lock"
    : > "$CALLS"
}
# make_pkg LABEL — the package directory; LABEL makes the program's bytes differ.
make_pkg() {
    rm -rf "${PKG:?}"
    mkdir -p "$PKG"
    { cat "$WORK/fake-nodus-light.body"; echo "# build: $1"; } > "$PKG/nodus-light"
    cp "$HELPER" "$PKG/nodus-light-storage"
    cp "$UNIT_FILE" "$PKG/nodus-light-storage.service"
    cp "$INSTALL_LIGHT" "$PKG/install-light.sh"
    echo "fake package" > "$PKG/README"
    printf 'nodus-light 1.2.3\narch %s\ncommit fake\n' "$(uname -m)" > "$PKG/VERSION"
    chmod 0755 "$PKG/nodus-light" "$PKG/nodus-light-storage" "$PKG/install-light.sh"
    ( cd "$PKG" && sha256sum nodus-light nodus-light-storage nodus-light-storage.service install-light.sh README VERSION > SHA256SUMS )
}
# install ARGS... — the installer on the fake machine; sets OUT and RC.
install_run() {
    OUT=$(env PATH="$FAKEBIN:$PATH" sh "$PKG/install-light.sh" "$@" 2>&1)
    RC=$?
}
snapshot() {
    ( cd "$ROOT" && find . -exec stat -c '%n %a %s %Y %F' {} + | sort && find . -type f -exec cksum {} + | sort )
}
set_active() { : > "$STATE/active.nodus-light-storage"; }
set_enabled() { : > "$STATE/enabled.nodus-light-storage"; }

# -------------------------------------------------------------------------------------
# The unit file.
CASE="unit"
OUT=$(grep -v '^#' "$UNIT_FILE"); RC=0     # the comments name Conflicts= on purpose
want_eq "$(grep -c '^ExecStart=/usr/local/bin/nodus-light storage run --data /var/lib/nodus-light$' "$UNIT_FILE")" 1 "ExecStart line"
want_text "User=nodus-light"
want_text "Restart=on-failure"
want_text "ProtectSystem=strict"
want_text "NoNewPrivileges=true"
want_eq "$(grep '^ReadWritePaths=' "$UNIT_FILE")" "ReadWritePaths=/var/lib/nodus-light" "all ReadWritePaths lines"
no_text "Conflicts="
stop_s=$(sed -n 's/^TimeoutStopSec=\([0-9][0-9]*\)$/\1/p' "$UNIT_FILE")
[ -n "$stop_s" ] && [ "$stop_s" -gt 12 ] || fail "TimeoutStopSec='$stop_s' must be a number above 12 (the program may need 12 s to stop)"

# -------------------------------------------------------------------------------------
# Installer: fresh install.
CASE="installer: fresh install"
reset_world; make_pkg v1
install_run
want_rc 0
want_file "$ROOT/usr/local/bin/nodus-light"
want_file "$ROOT/usr/local/bin/nodus-light-storage"
want_file "$ROOT/etc/systemd/system/nodus-light-storage.service"
want_eq "$(stat -c %a "$ROOT/usr/local/bin/nodus-light")" 755 "mode of nodus-light"
want_eq "$(stat -c %a "$ROOT/usr/local/bin/nodus-light-storage")" 755 "mode of the helper"
want_eq "$(stat -c %a "$ROOT/etc/systemd/system/nodus-light-storage.service")" 644 "mode of the unit"
want_eq "$(stat -c %a "$ROOT/var/lib/nodus-light")" 700 "mode of the folder"
cmp -s "$PKG/nodus-light" "$ROOT/usr/local/bin/nodus-light" || fail "installed program differs from the package"
cmp -s "$UNIT_FILE" "$ROOT/etc/systemd/system/nodus-light-storage.service" || fail "installed unit differs"
want_call '^useradd --system --user-group --home-dir .*/var/lib/nodus-light --no-create-home --shell /usr/sbin/nologin nodus-light$'
want_call '^chown nodus-light:nodus-light .*/var/lib/nodus-light$'
want_call '^systemctl daemon-reload'
want_call '^runuser -u nodus-light -- .*/nodus-light storage init --data .*/var/lib/nodus-light$'
want_call '^nodus-light via=nodus-light svc_active=no storage init '
want_file "$ROOT/var/lib/nodus-light/identity/nodus.sk"
no_call '^systemctl (start|enable|stop)'
only_via_user
[ -z "$(find "$ROOT" -name '*.new' 2>/dev/null)" ] || fail "a .new file was left behind"

# Installer: update while running.
CASE="installer: update while the service runs"
set_active; set_enabled
: > "$CALLS"
old_sum=$(cksum < "$ROOT/usr/local/bin/nodus-light" | cut -d' ' -f1)
make_pkg v2
new_sum=$(cksum < "$PKG/nodus-light" | cut -d' ' -f1)
[ "$old_sum" != "$new_sum" ] || fail "test setup: old and new program are equal"
install_run
want_rc 0
cmp -s "$PKG/nodus-light" "$ROOT/usr/local/bin/nodus-light" || fail "the program was not replaced"
want_before '^systemctl stop ' '^systemctl start '
want_call "^systemctl stop nodus-light-storage.service binary=$old_sum\$"
want_call "^systemctl start nodus-light-storage.service binary=$new_sum\$"
no_call 'storage init'
[ -e "$STATE/active.nodus-light-storage" ] || fail "the service is not running after the update"
no_call '^systemctl (enable|disable)'

# Installer: update while stopped.
CASE="installer: update while the service is stopped"
rm -f "$STATE/active.nodus-light-storage"
: > "$CALLS"
make_pkg v3
install_run
want_rc 0
cmp -s "$PKG/nodus-light" "$ROOT/usr/local/bin/nodus-light" || fail "the program was not replaced"
no_call '^systemctl (stop|start)'
no_call 'storage init'
[ ! -e "$STATE/active.nodus-light-storage" ] || fail "the update started a service that did not run"

# Installer: a run that is cut off after it stopped the service.
CASE="installer: update cut off by a signal after the stop: the service runs again"
reset_world; make_pkg v1
install_run
set_active
: > "$CALLS"
make_pkg v2
FAKE_HUP_AFTER_STOP=1 install_run
want_rc 130
want_before '^systemctl stop ' '^systemctl start '
[ -e "$STATE/active.nodus-light-storage" ] || fail "the service was left stopped"
want_text "is started again"
[ -z "$(find "$ROOT" -name '*.new' 2>/dev/null)" ] || fail "a .new file was left behind"

CASE="installer: a step fails after the stop and no message can be written: the service runs again"
reset_world; make_pkg v1
install_run
set_active
: > "$CALLS"
make_pkg v2
OUT=$(env PATH="$FAKEBIN:$PATH" FAKE_FAIL_RELOAD=1 sh "$PKG/install-light.sh" 2>/dev/full)
RC=$?
[ "$RC" -ne 0 ] || fail "a failed step was reported as a success"
want_before '^systemctl stop ' '^systemctl start '
[ -e "$STATE/active.nodus-light-storage" ] || fail "the service was left stopped"

# Installer: an existing key is never touched.
CASE="installer: existing key untouched"
reset_world; make_pkg v1
mkdir -p "$ROOT/var/lib/nodus-light/identity"
echo "ORIGINAL-KEY" > "$ROOT/var/lib/nodus-light/identity/nodus.sk"
touch -d '2020-01-02 03:04:05' "$ROOT/var/lib/nodus-light/identity/nodus.sk"
key_before=$(cksum < "$ROOT/var/lib/nodus-light/identity/nodus.sk")
mtime_before=$(stat -c %Y "$ROOT/var/lib/nodus-light/identity/nodus.sk")
install_run
want_rc 0
want_text "mode: install"
want_text "a key folder is already there"
want_text "sudo nodus-light-storage start"
want_call '^nodus-light via=nodus-light svc_active=no storage init '
make_pkg v2
install_run
want_rc 0
want_eq "$(cksum < "$ROOT/var/lib/nodus-light/identity/nodus.sk")" "$key_before" "key content"
want_eq "$(stat -c %Y "$ROOT/var/lib/nodus-light/identity/nodus.sk")" "$mtime_before" "key mtime"
no_call '^chown (-R|--recursive)'
no_call '^chown .*identity'

# Installer: an earlier install that stopped before the key was made.
CASE="installer: program files present, no key (an install that stopped half-way)"
reset_world; make_pkg v1
install_run
want_rc 0
rm -rf "${ROOT:?}/var/lib/nodus-light/identity"
: > "$CALLS"
make_pkg v2
install_run
want_rc 0
want_text "mode: install"
want_call '^chown nodus-light:nodus-light .*/var/lib/nodus-light$'
want_call '^nodus-light via=nodus-light svc_active=no storage init '
want_file "$ROOT/var/lib/nodus-light/identity/nodus.sk"
only_via_user

# Installer: a full Nodus node on the machine.
CASE="installer: full node, config file"
reset_world; make_pkg v1
echo '{}' > "$ROOT/etc/nodus.conf"
snap_before=$(snapshot)
install_run
want_rc 1
want_text "runs a full Nodus node"
want_text "Nothing was changed"
want_eq "$(snapshot)" "$snap_before" "file tree"
no_call '^(useradd|chown|runuser|systemctl)'

CASE="installer: full node, a unit enabled"
reset_world; make_pkg v1
: > "$STATE/enabled.nodus-core"
snap_before=$(snapshot)
install_run
want_rc 1
want_text "runs a full Nodus node"
want_eq "$(snapshot)" "$snap_before" "file tree"
no_call '^(useradd|chown|runuser|systemctl)'

CASE="installer: full node, a unit installed"
reset_world; make_pkg v1
echo '[Service]' > "$ROOT/etc/systemd/system/nodus-witness.service"
snap_before=$(snapshot)
install_run
want_rc 1
want_text "runs a full Nodus node"
want_eq "$(snapshot)" "$snap_before" "file tree"

# Installer: port 4004.
CASE="installer: port 4004 used by another program"
reset_world; make_pkg v1
snap_before=$(snapshot)
FAKE_PORT_TAKEN=1 install_run
want_rc 1
want_text "TCP port 4004 is already used by another program"
want_eq "$(snapshot)" "$snap_before" "file tree"
no_call '^(useradd|chown|runuser|systemctl)'

CASE="installer: ss fails, so nobody knows whether the port is free"
reset_world; make_pkg v1
snap_before=$(snapshot)
FAKE_SS_FAIL=1 install_run
want_rc 1
want_text "could not tell whether TCP port 4004 is free"
want_eq "$(snapshot)" "$snap_before" "file tree"
no_call '^(useradd|chown|runuser|systemctl)'

CASE="installer: port 4004 held by the node's own running service is not a refusal"
reset_world; make_pkg v1
install_run
want_rc 0
set_active
: > "$CALLS"
make_pkg v2
FAKE_PORT_TAKEN=1 install_run
want_rc 0
want_call '^systemctl stop '

# Installer: damaged packages.
CASE="installer: damaged package (a changed byte)"
reset_world; make_pkg v1
echo "# tampered" >> "$PKG/nodus-light"
snap_before=$(snapshot)
install_run
want_rc 1
want_text "SHA256SUMS verification FAILED"
want_eq "$(snapshot)" "$snap_before" "file tree"
no_call '^(useradd|chown|runuser|systemctl)'

CASE="installer: package whose SHA256SUMS lists an extra file"
reset_world; make_pkg v1
echo "x" > "$PKG/extra"
( cd "$PKG" && sha256sum extra >> SHA256SUMS )
snap_before=$(snapshot)
install_run
want_rc 1
want_text "unexpected file"
want_eq "$(snapshot)" "$snap_before" "file tree"

CASE="installer: package whose SHA256SUMS lacks a file"
reset_world; make_pkg v1
( cd "$PKG" && grep -v ' README$' SHA256SUMS > S && mv S SHA256SUMS )
snap_before=$(snapshot)
install_run
want_rc 1
want_text "does not list README exactly once"
want_eq "$(snapshot)" "$snap_before" "file tree"

CASE="installer: package for another machine type"
reset_world; make_pkg v1
printf 'nodus-light 1.2.3\narch fake-arch\ncommit fake\n' > "$PKG/VERSION"
( cd "$PKG" && sha256sum nodus-light nodus-light-storage nodus-light-storage.service install-light.sh README VERSION > SHA256SUMS )
snap_before=$(snapshot)
install_run
want_rc 1
want_text "this package is for 'fake-arch'"
want_eq "$(snapshot)" "$snap_before" "file tree"

# Installer: dry run and root.
CASE="installer: dry run changes nothing and needs no root"
reset_world; make_pkg v1
snap_before=$(snapshot)
FAKE_UID=1000 install_run --dry-run
want_rc 0
want_text "DRY RUN"
want_text "[dry-run] useradd"
want_text "[dry-run] install -m 0755"
want_text "[dry-run] runuser -u nodus-light"
want_eq "$(snapshot)" "$snap_before" "file tree"
no_call '^(useradd|chown|runuser)'
no_call '^systemctl (stop|start|enable|disable|daemon-reload)'

CASE="installer: dry run of an update while running changes nothing"
reset_world; make_pkg v1
install_run
set_active
: > "$CALLS"
make_pkg v2
snap_before=$(snapshot)
install_run --dry-run
want_rc 0
want_text "[dry-run] systemctl stop"
want_text "[dry-run] systemctl start"
want_eq "$(snapshot)" "$snap_before" "file tree"
no_call '^systemctl (stop|start|enable|disable|daemon-reload)'
[ -e "$STATE/active.nodus-light-storage" ] || fail "the dry run stopped the service"

CASE="installer: a real run without root is refused"
reset_world; make_pkg v1
snap_before=$(snapshot)
FAKE_UID=1000 install_run
want_rc 1
want_text "must run as root"
want_eq "$(snapshot)" "$snap_before" "file tree"

# -------------------------------------------------------------------------------------
# Helper. The world is a finished fresh install.
helper_world() {
    reset_world; make_pkg v1
    install_run
    [ "$RC" -eq 0 ] || { echo "FAIL: test setup: the install for the helper cases failed" >&2; printf '%s\n' "$OUT" >&2; exit 1; }
    : > "$CALLS"
}
helper() {
    OUT=$(env PATH="$FAKEBIN:$PATH" NODUS_LIGHT_BIN="$ROOT/usr/local/bin/nodus-light" \
          NODUS_LIGHT_DATA="$ROOT/var/lib/nodus-light" sh "$HELPER" "$@" 2>&1)
    RC=$?
}
GOODCODE="nodus-consent-v1:storage:abcdef"

CASE="helper: check, service running, program succeeds"
helper_world; set_active
helper check
want_rc 0
want_before '^systemctl stop ' '^nodus-light via=nodus-light svc_active=no storage check '
want_before '^nodus-light via=nodus-light svc_active=no storage check ' '^systemctl start '
[ -e "$STATE/active.nodus-light-storage" ] || fail "the service was not started again"
only_via_user

CASE="helper: check, service running, program fails (exit code passed on)"
helper_world; set_active
FAKE_CHECK_RC=3 helper check
want_rc 3
want_before '^systemctl stop ' '^nodus-light via=nodus-light svc_active=no storage check '
want_before '^nodus-light via=nodus-light svc_active=no storage check ' '^systemctl start '
[ -e "$STATE/active.nodus-light-storage" ] || fail "the service was not started again after a failure"
only_via_user

CASE="helper: check interrupted, service running"
helper_world; set_active
FAKE_CHECK_TERM=1 helper check
want_rc 130
want_before '^systemctl stop ' '^nodus-light via=nodus-light svc_active=no storage check '
want_before '^nodus-light via=nodus-light svc_active=no storage check ' '^systemctl start '
[ -e "$STATE/active.nodus-light-storage" ] || fail "the service was not started again after the interrupt"
only_via_user

CASE="helper: check, service not running"
helper_world
helper check
want_rc 0
no_call '^systemctl (stop|start)'
want_call '^nodus-light via=nodus-light svc_active=no storage check '
only_via_user

CASE="helper: consent signed, service running"
helper_world; set_active
helper consent "$GOODCODE"
want_rc 0
want_text "nodus-valbind-consent v1"
want_before '^systemctl stop ' '^nodus-light via=nodus-light svc_active=no storage consent '
want_before '^nodus-light via=nodus-light svc_active=no storage consent ' '^systemctl enable '
want_before '^systemctl enable ' '^systemctl start '
want_eq "$(grep -c '^systemctl start ' "$CALLS")" 1 "number of starts"
[ -e "$STATE/active.nodus-light-storage" ] && [ -e "$STATE/enabled.nodus-light-storage" ] || fail "the service is not enabled and running"
want_call "storage consent --data .*/var/lib/nodus-light $GOODCODE\$"
only_via_user

CASE="helper: consent signed, service not running"
helper_world
helper consent "$GOODCODE"
want_rc 0
no_call '^systemctl stop '
want_call '^systemctl enable '
want_call '^systemctl start '
[ -e "$STATE/active.nodus-light-storage" ] && [ -e "$STATE/enabled.nodus-light-storage" ] || fail "the service is not enabled and running after a signed consent"
only_via_user

CASE="helper: consent refused (exit 5), service running"
helper_world; set_active
FAKE_CONSENT_RC=5 helper consent "$GOODCODE"
want_rc 5
no_call '^systemctl enable '
want_before '^nodus-light via=nodus-light svc_active=no storage consent ' '^systemctl start '
[ -e "$STATE/active.nodus-light-storage" ] || fail "the service was not started again"
[ ! -e "$STATE/enabled.nodus-light-storage" ] || fail "a refused consent enabled the service"
only_via_user

CASE="helper: consent refused (exit 5), service not running"
helper_world
FAKE_CONSENT_RC=5 helper consent "$GOODCODE"
want_rc 5
no_call '^systemctl (stop|start|enable)'
only_via_user

CASE="helper: consent, the program alone was stopped (exit 1): not switched on"
helper_world
FAKE_CONSENT_RC=1 helper consent "$GOODCODE"
want_rc 1
no_call '^systemctl (stop|start|enable)'

CASE="helper: consent interrupted, service running"
helper_world; set_active
FAKE_CONSENT_TERM=1 helper consent "$GOODCODE"
want_rc 130
no_call '^systemctl enable '
want_before '^nodus-light via=nodus-light svc_active=no storage consent ' '^systemctl start '
[ -e "$STATE/active.nodus-light-storage" ] || fail "the service was not started again after the interrupt"
only_via_user

CASE="helper: consent with a wrong code runs nothing"
helper_world; set_active
helper consent "nodus-consent-v1:validator:abcdef"
want_rc 1
want_text "Nothing was run"
no_call '^systemctl (stop|start|enable)'
no_call '^(runuser|nodus-light)'
helper consent
want_rc 1
no_call '^(runuser|nodus-light)'

CASE="helper: the stop fails, nothing is run"
helper_world; set_active
FAKE_FAIL_STOP=1 helper check
want_rc 1
want_text "could not stop"
no_call '^(runuser|nodus-light)'

CASE="helper: the program is not run without root"
helper_world
FAKE_UID=1000 helper check
want_rc 1
want_text "needs root"
no_call '^(runuser|nodus-light|systemctl)'

CASE="helper: key prints the fingerprint and the folder, nothing else"
helper_world; set_active
helper key
want_rc 0
want_text "Key fingerprint: ab12cd34"
want_text "var/lib/nodus-light/identity"
no_text "DECOY-LINE-NOT-FOR-THE-OWNER"
no_text "SECRET-BYTES"
want_before '^systemctl stop ' '^nodus-light via=nodus-light svc_active=no storage init '
want_before '^nodus-light via=nodus-light svc_active=no storage init ' '^systemctl start '
only_via_user

CASE="helper: key without a key folder"
helper_world
rm -rf "${ROOT:?}/var/lib/nodus-light/identity"
helper key
want_rc 1
want_text "no node key yet"
no_call '^(runuser|nodus-light)'

CASE="helper: status does not stop the service and passes the exit code on"
helper_world; set_active
FAKE_STATUS_RC=6 helper status
want_rc 6
want_text "Service: active"
want_text "Working."
no_call '^systemctl (stop|start)'
want_call '^nodus-light via=nodus-light svc_active=yes storage status '
want_text "sudo nodus-light-storage consent <code>"
only_via_user

CASE="helper: start and stop"
helper_world
helper start
want_rc 0
want_before '^systemctl enable ' '^systemctl start '
[ -e "$STATE/active.nodus-light-storage" ] && [ -e "$STATE/enabled.nodus-light-storage" ] || fail "start did not switch the node on"
helper stop
want_rc 0
want_call '^systemctl stop '
want_text "not leaving the network"

CASE="helper: help and an unknown command"
helper help
want_rc 0
want_text "consent <code>"
: > "$CALLS"
helper nonsense
want_rc 2
[ ! -s "$CALLS" ] || fail "an unknown command ran something"

# -------------------------------------------------------------------------------------
# The website script.
CASE="website script: NEED_FREE_GB equals NSV_NEED_FREE_GB"
OUT=""; RC=0
web_gb=$(sed -n 's/^NEED_FREE_GB=\([0-9][0-9]*\)$/\1/p' "$WEB_SCRIPT")
hdr_gb=$(sed -n 's/^#define NSV_NEED_FREE_GB[[:space:]][[:space:]]*\([0-9][0-9]*\)u\{0,1\}[[:space:]]*$/\1/p' "$HEADER")
[ -n "$web_gb" ] || fail "no NEED_FREE_GB=<number> line in the website script"
[ -n "$hdr_gb" ] || fail "no NSV_NEED_FREE_GB define in the header"
want_eq "$web_gb" "$hdr_gb" "free disk (website script vs header)"
readme_gb=$(sed -n 's/^- Free disk space: \([0-9][0-9]*\) GB or more\.$/\1/p' "$(dirname "$INSTALL_LIGHT")/README-light-dist.md")
want_eq "$readme_gb" "$hdr_gb" "free disk (package README vs header)"

CASE="website script: one function called on the last line"
want_eq "$(tail -n 1 "$WEB_SCRIPT")" 'main "$@"' "last line"
want_eq "$(grep -c '^main "\$@"$' "$WEB_SCRIPT")" 1 "number of calls of main"

# Fakes for everything the script could call, all logging to $CALLS.
WBIN="$WORK/wbin"
mkdir -p "$WBIN"
for c in git apt-get cmake make timedatectl systemctl curl ufw nproc ss flock tar install mktemp sudo; do
    printf '#!/bin/sh\necho "%s $*" >> "$FAKE_CALLS"\nexit 0\n' "$c" > "$WBIN/$c"
    chmod 0755 "$WBIN/$c"
done
web_run() {   # web_run SCRIPT ARGS... ; sets OUT and RC
    local s=$1; shift
    OUT=$(env PATH="$WBIN:$PATH" timeout 30 bash "$s" "$@" 2>&1 </dev/null)
    RC=$?
}
total=$(wc -l < "$WEB_SCRIPT")
for k in 1 2 3 4 5 6 7 8 9; do
    CASE="website script: cut after $k/10 of its lines runs nothing"
    : > "$CALLS"
    n=$((total * k / 10))
    head -n "$n" "$WEB_SCRIPT" > "$WORK/cut.sh"
    web_run "$WORK/cut.sh" --yes
    [ ! -s "$CALLS" ] || fail "a cut script ran a command"
done
CASE="website script: without its last line runs nothing"
: > "$CALLS"
head -n -1 "$WEB_SCRIPT" > "$WORK/cut.sh"
web_run "$WORK/cut.sh" --yes
want_rc 0
[ ! -s "$CALLS" ] || fail "the script without its last line ran a command"
# Negative control: a script with a command outside the function is caught.
CASE="selfcheck: website truncation test sees a stray command"
: > "$CALLS"
{ head -n -1 "$WEB_SCRIPT"; echo 'git status'; } > "$WORK/stray.sh"
web_run "$WORK/stray.sh" --yes
if [ ! -s "$CALLS" ]; then echo "FAIL: $CASE: the check did not notice a command outside the function" >&2; FAILS=$((FAILS + 1)); fi

CASE="website script: another machine type is refused first"
: > "$CALLS"
printf '#!/bin/sh\necho aarch64\n' > "$WBIN/uname"; chmod 0755 "$WBIN/uname"
web_run "$WEB_SCRIPT" --build-only
want_rc 1
want_text "not tested yet"
[ ! -s "$CALLS" ] || fail "a command ran before the machine type was refused"
rm -f "$WBIN/uname"

# The source download, with a real git and a local repository in place of
# GitHub (--build-only; the build and the package builder are stand-ins).
DOWNLOAD_CASES=yes
if [ "$(uname -m)" != x86_64 ] || ! grep -qE '^ID(_LIKE)?=.*(debian|ubuntu)' /etc/os-release 2>/dev/null; then
    DOWNLOAD_CASES=no
fi
if [ "$DOWNLOAD_CASES" = yes ]; then
WGIT="$WORK/wgit"
mkdir -p "$WGIT/origin/nodus/deploy" "$WGIT/bin"
for c in cmake make gcc g++ pkg-config m4 xz xxd curl ss flock; do
    printf '#!/bin/sh\nexit 0\n' > "$WGIT/bin/$c"
    chmod 0755 "$WGIT/bin/$c"
done
cat > "$WGIT/origin/nodus/deploy/make-light-dist.sh" <<'EOF'
#!/bin/sh
: > "$2/p.tar.gz"
echo "make-light-dist: wrote $2/p.tar.gz"
EOF
git_o() { git -C "$WGIT/origin" -c user.name=t -c user.email=t@localhost -c commit.gpgsign=false "$@"; }
echo one > "$WGIT/origin/nodus/a.c"
git_o init -q . && git_o checkout -q -b main && git_o add -A && git_o commit -q -m 1
sed "s#^NODUS_REPO=.*#NODUS_REPO=\"file://$WGIT/origin\"#" "$WEB_SCRIPT" > "$WGIT/install.sh"
web_src() {   # a --build-only run into $WGIT/src; sets OUT and RC
    OUT=$(env PATH="$WGIT/bin:$PATH" timeout 60 bash "$WGIT/install.sh" --build-only --src-dir "$WGIT/src" 2>&1 </dev/null)
    RC=$?
}
MARK="$WGIT/src/.git/nodus-install-checkout"

CASE="website script: another git repository is not taken over"
git -C "$WORK" init -q "$WGIT/src"
echo keep > "$WGIT/src/mine"
config_before=$(cksum < "$WGIT/src/.git/config")
web_src
want_rc 1
want_text "did not make"
want_eq "$(cat "$WGIT/src/mine")" keep "the other repository's file"
want_eq "$(cksum < "$WGIT/src/.git/config")" "$config_before" "the other repository's settings"
mv "$WGIT/src" "$WGIT/src.other"

CASE="website script: a first download that was cut off while the files were written"
git -C "$WORK" init -q "$WGIT/src"
git -C "$WGIT/src" remote add origin "file://$WGIT/origin"
mkdir -p "$WGIT/src/nodus"
echo half > "$WGIT/src/nodus/a.c"
: > "$MARK"
web_src
want_rc 0
want_eq "$(cat "$WGIT/src/nodus/a.c")" one "the source file"
no_file "$MARK"

CASE="website script: an update that was cut off while the files were written"
echo two > "$WGIT/origin/nodus/a.c"
git_o commit -q -a -m 2
echo half > "$WGIT/src/nodus/a.c"
: > "$MARK"
web_src
want_rc 0
want_eq "$(cat "$WGIT/src/nodus/a.c")" two "the source file"
no_file "$MARK"

CASE="website script: a git lock file is named and left alone"
: > "$WGIT/src/.git/shallow.lock"
web_src
want_rc 1
want_text "rm '$WGIT/src/.git/shallow.lock'"
want_file "$WGIT/src/.git/shallow.lock"
mv "$WGIT/src/.git/shallow.lock" "$WGIT/shallow.lock.away"

CASE="website script: files edited by hand are not discarded"
echo mine > "$WGIT/src/nodus/a.c"
web_src
want_rc 1
want_text "were edited by hand"
want_eq "$(cat "$WGIT/src/nodus/a.c")" mine "the edited file"
fi

CASE="website script: --help and an unknown option"
: > "$CALLS"
web_run "$WEB_SCRIPT" --help
want_rc 0
want_text "--build-only"
web_run "$WEB_SCRIPT" --nonsense
want_rc 2
[ ! -s "$CALLS" ] || fail "--help or an unknown option ran a command"

if [ "$FAILS" -ne 0 ]; then
    echo "test_install_light: $FAILS check(s) FAILED" >&2
    exit 1
fi
if [ "$DOWNLOAD_CASES" = yes ]; then
    echo "test_install_light: all checks passed"
else
    echo "test_install_light: passed; NOT RUN here (needs Debian or Ubuntu on x86-64): the source-download cases"
fi
exit 0
