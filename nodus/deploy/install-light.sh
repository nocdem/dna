#!/bin/sh
# install-light.sh — installs or updates the light storage node on Debian or
# Ubuntu. Shipped inside the tarball nodus/deploy/make-light-dist.sh builds
# (the counterpart of install.sh for the full node); run from the extracted
# directory, as root:
#
#   sudo ./install-light.sh [--dry-run]
#
# Normally website/install-light.sh builds the package and runs this script.
#
# What it does, in this order (nothing on the system is changed until every
# check has passed):
#   1. SHA256SUMS of the payload is verified; VERSION's arch must equal
#      `uname -m`; `nodus-light -h` must run on this machine.
#   2. Checks: root; systemctl, ss and runuser exist; the host lock
#      /run/lock/nodus-admin.lock (the same one every Nodus install uses, taken
#      without waiting); NO full Nodus node on this machine (/etc/nodus.conf or
#      a nodus, nodus-core, nodus-storage or nodus-witness unit installed,
#      enabled or running) — both would need TCP port 4004; TCP port 4004 is not
#      used by another program (the light storage node's own service does not
#      count).
#   3. The system user nodus-light (no login, home /var/lib/nodus-light) and the
#      folder /var/lib/nodus-light are made when missing; the folder itself
#      (never its contents) gets mode 0700 and the owner nodus-light.
#   4. nodus-light, nodus-light-storage and the unit are staged as <name>.new
#      next to their destinations, then — after the service is stopped when it
#      ran — renamed into place (mv, atomic per file); daemon-reload.
#   5. An update (the program or the unit AND the key folder
#      /var/lib/nodus-light/identity are there) is done now; the service is
#      started again only if it ran before. Otherwise (a first install, one
#      that stopped half-way, or a key that was kept or restored)
#      `nodus-light storage init` runs as nodus-light: it makes the node's key
#      when there is none, never changes one that is there, and prints its
#      fingerprint. An install does not start or
#      enable the service: that happens when the owner's consent is signed
#      (`sudo nodus-light-storage consent <code>`).
#
# --dry-run prints every action and changes nothing (root is not required, no
# lock is taken).
#
# Never changed and never deleted: a key that is there (the folder
# /var/lib/nodus-light/identity). Of the folder above it this script sets only
# the mode 0700 and the owner; the other files in it are the program's.
#
# NODUS_LIGHT_INSTALL_ROOT puts every system path under a directory; it exists
# for the test (nodus/tests/scripts/test_install_light.sh) and is empty in a
# real run (sudo removes it from the environment).

set -eu

PROG="nodus-light-install"
ROOT=${NODUS_LIGHT_INSTALL_ROOT:-}
BIN_DIR="$ROOT/usr/local/bin"
UNIT_DIR="$ROOT/etc/systemd/system"
DATA_DIR="$ROOT/var/lib/nodus-light"
ETC_CONF="$ROOT/etc/nodus.conf"
ADMIN_LOCK="$ROOT/run/lock/nodus-admin.lock"
SVC_USER="nodus-light"
UNIT="nodus-light-storage"
FULL_UNITS="nodus nodus-core nodus-storage nodus-witness"
PORT=4004
PAYLOAD="nodus-light nodus-light-storage nodus-light-storage.service install-light.sh README VERSION"
VERSION_TIMEOUT=10

DRY=0
ACTING=0          # set just before the first change
STAGED=""         # <dest>.new files written so far (removed on failure)
STOPPED=0         # the service was stopped by this run
STARTED_AGAIN=0   # ... and started again

say() { echo "$PROG: $*"; }
die() {
    echo "$PROG: $*" >&2
    exit 1
}

usage() {
    echo "Usage: sudo ./install-light.sh [--dry-run]"
    echo "Installs or updates the light storage node (see the README in this folder)."
}

on_exit() {
    rc=$?
    # From here on nothing may end this function early: not a second signal, and
    # not a message that cannot be written because the terminal is gone.
    trap '' INT TERM HUP PIPE
    set +e
    # First of all the node: it ran before this run stopped it.
    restarted=""
    if [ "$rc" -ne 0 ] && [ "$STOPPED" -eq 1 ] && [ "$STARTED_AGAIN" -eq 0 ]; then
        if systemctl start "$UNIT.service" >/dev/null 2>&1; then restarted=yes; else restarted=no; fi
    fi
    for f in $STAGED; do
        rm -f "${f:?}"
    done
    [ "$rc" -ne 0 ] || return 0
    if [ "$DRY" -eq 1 ] || [ "$ACTING" -eq 0 ]; then
        return 0
    fi
    echo "" >&2
    echo "$PROG: FAILED (exit $rc) after the install began. A key that was there before is unchanged." >&2
    case "$restarted" in
        yes) echo "$PROG: the service was stopped by this run and is started again." >&2 ;;
        no)  echo "$PROG: the service was stopped by this run and did not start again: see journalctl -u $UNIT -n 50" >&2 ;;
    esac
    echo "$PROG: the program files may be a mix of old and new; run this install-light.sh again to complete it." >&2
}
trap on_exit EXIT
trap 'trap "" INT TERM HUP PIPE; exit 130' INT TERM HUP PIPE

while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run) DRY=1 ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown argument '$1' (--help for usage)" ;;
    esac
    shift
done

# run CMD... — do it, or in --dry-run print it. Every change goes through here.
run() {
    if [ "$DRY" -eq 1 ]; then
        echo "  [dry-run] $*"
    else
        echo "  + $*"
        "$@"
    fi
}

in_list() {   # in_list WORD LIST...
    w=$1; shift
    for x in "$@"; do [ "$x" = "$w" ] && return 0; done
    return 1
}

if [ "$DRY" -eq 1 ]; then
    say "DRY RUN — nothing on this system is changed"
fi

# --- 1. payload integrity, and does it run here -------------------------------
PKG_DIR=$(cd "$(dirname "$0")" && pwd)
cd "$PKG_DIR"
[ -f SHA256SUMS ] || die "$PKG_DIR/SHA256SUMS not found — not an extracted nodus-light package. Nothing was changed."
LISTED=$(awk '{ n = $2; sub(/^\*/, "", n); print n }' SHA256SUMS)
for f in $LISTED; do
    # shellcheck disable=SC2086
    in_list "$f" $PAYLOAD || die "SHA256SUMS lists an unexpected file '$f' — refusing. Nothing was changed."
done
for f in $PAYLOAD; do
    [ "$(printf '%s\n' "$LISTED" | grep -c -x -F "$f")" = 1 ] ||
        die "SHA256SUMS does not list $f exactly once — refusing. Nothing was changed."
done
sha256sum -c --strict --quiet SHA256SUMS ||
    die "SHA256SUMS verification FAILED — the package is damaged or was changed after it was made. Nothing was changed."
say "package verified (SHA256SUMS, $(printf '%s\n' "$LISTED" | wc -l | tr -d ' ') files)"
PKG_VER=$(sed -n 's/^nodus-light //p' VERSION)
[ "$(printf '%s\n' "$PKG_VER" | grep -c '^[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*$')" = 1 ] ||
    die "VERSION has no 'nodus-light X.Y.Z' line (got '$PKG_VER') — refusing. Nothing was changed."
say "package: nodus-light $PKG_VER ($(sed -n 's/^commit //p' VERSION))"
PKG_ARCH=$(sed -n 's/^arch //p' VERSION)
HOST_ARCH=$(uname -m)
[ "$PKG_ARCH" = "$HOST_ARCH" ] ||
    die "this package is for '$PKG_ARCH', this machine is '$HOST_ARCH'. Nothing was changed."
command -v timeout >/dev/null 2>&1 || die "timeout not found (coreutils) — needed to run the program's -h check. Nothing was changed."
if ! PROBE_OUT=$(timeout "$VERSION_TIMEOUT" "$PKG_DIR/nodus-light" -h 2>&1); then
    die "nodus-light does not run on this machine: $(printf '%s\n' "$PROBE_OUT" | head -n 3 | tr '\n' ' ') — a missing shared library or too old a glibc? Nothing was changed."
fi
[ "$(grep -c '^ExecStart=/usr/local/bin/nodus-light storage run --data /var/lib/nodus-light$' nodus-light-storage.service)" = 1 ] ||
    die "nodus-light-storage.service has no single expected ExecStart= line — refusing. Nothing was changed."
say "nodus-light runs on this machine ($HOST_ARCH)"

# --- 2. checks ------------------------------------------------------------------
if [ "$DRY" -eq 0 ] && [ "$(id -u)" != 0 ]; then
    die "must run as root (or use --dry-run). Nothing was changed."
fi
for c in systemctl ss runuser; do
    command -v "$c" >/dev/null 2>&1 || die "$c not found — the installer needs it. Nothing was changed."
done
id -u "$SVC_USER" >/dev/null 2>&1 || command -v useradd >/dev/null 2>&1 ||
    die "useradd not found — the installer needs it to make the system user $SVC_USER. Nothing was changed."

# take_admin_lock — the host lock every Nodus install holds (the same file as
# nodus/deploy/install.sh), without waiting. The lock file is vetted before it
# is opened: a regular file, not a symlink, mode 600, owned by root (LOCK_UID).
# website/install-light.sh holds the lock itself and hands over its open
# descriptor in NODUS_ADMIN_LOCK_HELD=<fd>; it is used only when that fd is the
# very file ADMIN_LOCK names.
take_admin_lock() {
    lock_busy="another Nodus install, update or package change is running on this machine — nothing was changed"
    command -v flock >/dev/null 2>&1 ||
        die "flock not found (util-linux) — it provides the host lock. Nothing was changed."
    lock_uid=0
    [ -z "$ROOT" ] || lock_uid=$(stat -c '%u' "$ROOT")
    if [ ! -e "$ADMIN_LOCK" ] && [ ! -L "$ADMIN_LOCK" ]; then
        ( umask 077; set -C; : > "$ADMIN_LOCK" ) 2>/dev/null || :
    fi
    if [ -L "$ADMIN_LOCK" ] || [ ! -f "$ADMIN_LOCK" ] ||
       [ "$(stat -c '%u' "$ADMIN_LOCK" 2>/dev/null || :)" != "$lock_uid" ] ||
       [ "$(stat -c '%a' "$ADMIN_LOCK" 2>/dev/null || :)" != "600" ]; then
        die "$ADMIN_LOCK is not a root-owned 0600 regular file; remove it and retry. Nothing was changed."
    fi
    lock_fd=${NODUS_ADMIN_LOCK_HELD:-}
    case "$lock_fd" in
        [3-9])
            lock_want=$(stat -c '%d:%i' "$ADMIN_LOCK" 2>/dev/null || true)
            lock_have=$(stat -L -c '%d:%i' "/proc/self/fd/$lock_fd" 2>/dev/null || true)
            if [ -n "$lock_want" ] && [ "$lock_want" = "$lock_have" ]; then
                flock -n "$lock_fd" || die "$lock_busy"
                return 0
            fi ;;
    esac
    [ -r "$ADMIN_LOCK" ] || die "cannot read $ADMIN_LOCK — nothing was changed."
    exec 9< "$ADMIN_LOCK"
    flock -n 9 || die "$lock_busy"
}
if [ "$DRY" -eq 0 ]; then
    take_admin_lock
fi

unit_enabled() {
    [ "$(systemctl is-enabled "$1" 2>/dev/null || true)" = "enabled" ]
}
unit_busy() {
    case "$(systemctl is-active "$1" 2>/dev/null || true)" in
        active|activating|reloading|deactivating|refreshing) return 0 ;;
    esac
    return 1
}

# A full Nodus node on this machine: refuse.
FULL_FOUND=""
[ ! -e "$ETC_CONF" ] || FULL_FOUND="$FULL_FOUND $ETC_CONF exists;"
for u in $FULL_UNITS; do
    [ ! -e "$UNIT_DIR/$u.service" ] || FULL_FOUND="$FULL_FOUND $u.service is installed;"
    if unit_enabled "$u.service"; then FULL_FOUND="$FULL_FOUND $u.service is enabled;"; fi
    if unit_busy "$u.service"; then FULL_FOUND="$FULL_FOUND $u.service is running;"; fi
done
[ -z "$FULL_FOUND" ] ||
    die "this machine runs a full Nodus node ($FULL_FOUND) — a full node and a light storage node both need TCP port $PORT, so they do not share a machine. Nothing was changed."

# The current state of this install. It is an UPDATE only when the program (or
# the unit) and the node's key are both there. Everything else is an install,
# and `init` below runs: it finishes an earlier install that stopped before the
# key was made, and it never changes a key that is there (kept after a removal,
# or restored from a backup).
INSTALLED=0
if { [ -e "$BIN_DIR/nodus-light" ] || [ -e "$UNIT_DIR/$UNIT.service" ]; } && [ -d "$DATA_DIR/identity" ]; then
    INSTALLED=1
fi
WAS_RUNNING=0
if unit_busy "$UNIT.service"; then WAS_RUNNING=1; fi

# TCP port 4004 must be free, unless it is this node's own service holding it.
if [ "$WAS_RUNNING" -eq 0 ]; then
    PORT_USERS=$(ss -H -ltn "sport = :$PORT") ||
        die "ss could not tell whether TCP port $PORT is free. Nothing was changed."
    [ -z "$PORT_USERS" ] ||
        die "TCP port $PORT is already used by another program on this machine — the light storage node needs it ('sudo ss -ltnp \"sport = :$PORT\"' shows which one). Stop that program first. Nothing was changed."
fi
for d in "$BIN_DIR" "$UNIT_DIR"; do
    [ -d "$d" ] || die "$d does not exist. Nothing was changed."
done

if [ "$INSTALLED" -eq 1 ]; then
    MODE="update"
else
    MODE="install"
fi
if [ "$WAS_RUNNING" -eq 1 ]; then
    say "mode: $MODE (the service runs now: it is stopped for the swap and started again)"
else
    say "mode: $MODE"
fi

# --- the plan ---------------------------------------------------------------------
say "plan:"
say "  system user $SVC_USER (no login, home $DATA_DIR) when missing; folder $DATA_DIR (mode 0700)"
say "  stage nodus-light, nodus-light-storage and the unit as <name>.new in $BIN_DIR and $UNIT_DIR"
if [ "$WAS_RUNNING" -eq 1 ]; then say "  stop $UNIT, rename the staged files over their destinations, daemon-reload, start $UNIT"; else say "  rename the staged files over their destinations; daemon-reload"; fi
if [ "$MODE" = install ]; then say "  nodus-light storage init (as $SVC_USER): makes the key when there is none, prints its fingerprint"; fi

# --- 3-5. do it ----------------------------------------------------------------------
ACTING=1
if ! id -u "$SVC_USER" >/dev/null 2>&1; then
    run useradd --system --user-group --home-dir "$DATA_DIR" --no-create-home --shell /usr/sbin/nologin "$SVC_USER"
fi
# The folder itself only (never -R): mode 0700 and the owner nodus-light, so
# `init` can run as that user even after an earlier run that stopped half-way.
if [ ! -d "$DATA_DIR" ]; then
    run install -d -m 0700 "$DATA_DIR"
fi
run chmod 0700 "$DATA_DIR"
run chown "$SVC_USER:$SVC_USER" "$DATA_DIR"

# stage SRC DEST MODE — install SRC as DEST.new (recorded for cleanup).
stage() {
    if [ "$DRY" -eq 1 ]; then
        echo "  [dry-run] install -m $3 $1 $2.new"
    else
        STAGED="$STAGED $2.new"
        echo "  + install -m $3 $1 $2.new"
        install -m "$3" "$1" "$2.new"
    fi
}
stage "$PKG_DIR/nodus-light" "$BIN_DIR/nodus-light" 0755
stage "$PKG_DIR/nodus-light-storage" "$BIN_DIR/nodus-light-storage" 0755
stage "$PKG_DIR/nodus-light-storage.service" "$UNIT_DIR/$UNIT.service" 0644

if [ "$WAS_RUNNING" -eq 1 ]; then
    [ "$DRY" -eq 1 ] || STOPPED=1
    run systemctl stop "$UNIT.service"
fi
run mv -f "$BIN_DIR/nodus-light.new" "$BIN_DIR/nodus-light"
run mv -f "$BIN_DIR/nodus-light-storage.new" "$BIN_DIR/nodus-light-storage"
run mv -f "$UNIT_DIR/$UNIT.service.new" "$UNIT_DIR/$UNIT.service"
STAGED=""
run systemctl daemon-reload

if [ "$MODE" = install ]; then
    HAD_KEY=0
    [ ! -d "$DATA_DIR/identity" ] || HAD_KEY=1
    if [ "$HAD_KEY" -eq 1 ]; then
        say "a key folder is already there: it is used as it is..."
    else
        say "making the node's key..."
    fi
    if ! run runuser -u "$SVC_USER" -- "$BIN_DIR/nodus-light" storage init --data "$DATA_DIR"; then
        [ "$HAD_KEY" -eq 0 ] ||
            echo "$PROG: if you copied the key folder back from a backup, it must belong to the user $SVC_USER: sudo chown -R $SVC_USER:$SVC_USER $DATA_DIR/identity — then run this again." >&2
        die "nodus-light storage init failed (its message is above)."
    fi
fi
if [ "$WAS_RUNNING" -eq 1 ]; then
    run systemctl start "$UNIT.service"
    [ "$DRY" -eq 1 ] || STARTED_AGAIN=1
fi

if [ "$DRY" -eq 1 ]; then
    say "dry run complete — nothing was changed"
    exit 0
fi
if [ "$WAS_RUNNING" -eq 1 ]; then
    say "$UNIT: $(systemctl is-active "$UNIT.service" 2>/dev/null || true)"
fi
say "installed nodus-light $PKG_VER ($MODE). Helper: sudo nodus-light-storage help"
if [ "$MODE" = install ]; then
    say "the service is not started yet: it starts when your consent is signed (sudo nodus-light-storage consent <code>). See the README."
    [ "$HAD_KEY" -eq 0 ] ||
        say "if the node with this key is registered already, no consent is needed: sudo nodus-light-storage start"
fi
