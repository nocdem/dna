#!/usr/bin/env bash
# install-light.sh — install or update the Nodus light storage node (testnet).
#
# Published at https://nodusnetwork.io/install-light.sh. Run it on a Debian or
# Ubuntu x86-64 computer:
#
#   curl -fsSL https://nodusnetwork.io/install-light.sh | sudo bash
#
# or download it, check its SHA-256, then:
#
#   sudo bash install-light.sh
#
# What it does: checks the machine, installs the build tools, makes sure a
# time service (NTP) keeps the clock synchronized (stops if it cannot),
# downloads the newest Nodus source (`main`), builds only the program
# `nodus-light` (Release), packages it with nodus/deploy/make-light-dist.sh and
# installs it with that package's install-light.sh. On a machine where it
# installed the light storage node before, the same script UPDATES it: it keeps
# the node's key, its data and its settings, and starts the node again only if
# it ran.
#
# A real run (not --build-only) holds the host lock /run/lock/nodus-admin.lock
# (flock -n, never waits) from before it reads the state of the machine until
# it exits; a second install or update on the same machine stops with "nothing
# was changed". install-light.sh receives the open lock in
# NODUS_ADMIN_LOCK_HELD=9.
#
# Afterwards the owner opens the router's port 4004, goes to Nodus Connect ->
# More -> Nodus -> "Become a storage node" and runs
# `sudo nodus-light-storage consent <code>`.
#
# Spec: docs/plans/decisions/2026-10-14-node-install-script.md (local; the
# operator's choices for the full node's installer, which apply here
# unchanged) and nodus/docs/STORAGE_NODE.md "Light storage node on Linux".
#
# The whole script is one function called on the last line, so a download
# cut short runs nothing at all.

set -euo pipefail

# ---------------------------------------------------------------------------
# Source. The script builds whatever `main` is at run time — there is no
# pinned commit (operator decision 2026-10-14: "hep son main"). The commit
# that was built is printed and recorded in /usr/local/share/nodus-light/
# install-commit.
# ---------------------------------------------------------------------------
NODUS_REPO="https://github.com/nocdem/dna.git"
NODUS_BRANCH="main"

PROG="install-light"
# One lock for every Nodus install / update on this host (the same file as
# install-node.sh and install.sh).
ADMIN_LOCK="/run/lock/nodus-admin.lock"
DATA_DIR="/var/lib/nodus-light"
BIN_DIR="/usr/local/bin"
COMMIT_DIR="/usr/local/share/nodus-light"
COMMIT_FILE="$COMMIT_DIR/install-commit"
PORT=4004
# Free disk space (GB) the node needs. Equal to NSV_NEED_FREE_GB in
# nodus/tools/nodus_storage_view.h (the Windows window's number; the derivation
# of the number is there, storage-offline plan section 6); the test
# nodus/tests/scripts/test_install_light.sh compares the two.
NEED_FREE_GB=150
# Machine types this installer accepts. One place: another type is added here
# once the program has been built and run on it.
SUPPORTED_ARCHES="x86_64"
# The CPU: the full node's installer requires AVX, BMI2 and ADX because a node
# runs a self-test of its EVM precompiles at start (nodus/src/witness/
# nodus_witness.c, evm_precompile_selftest_report). nodus-light is not a
# witness and has no EVM precompile library: its Release build links none of
# the mcl or blst code (only the Merkle-trie and client calls of the EVM source
# directory) and holds no AVX, BMI2 or ADX instruction (nm and objdump of the
# built program, 2026-12-25). So no CPU feature beyond the x86-64 baseline is
# required here.
APT_PACKAGES=(git cmake build-essential pkg-config libssl-dev libsqlite3-dev
              libjson-c-dev m4 xz-utils xxd ca-certificates curl iproute2 util-linux)
# Commands the build and the install need (from the packages above).
NEEDED_COMMANDS=(git cmake make gcc g++ pkg-config m4 xz xxd curl tar sha256sum ss flock)
FULL_UNITS=(nodus nodus-core nodus-storage nodus-witness)

say()  { printf '%s: %s\n' "$PROG" "$*"; }
warn() { printf '%s: WARNING: %s\n' "$PROG" "$*" >&2; }
die()  { printf '%s: %s\n' "$PROG" "$*" >&2; exit 1; }

# ---------------------------------------------------------------------------
# Clock. A light storage node needs a clock kept by a time service (NTP): a
# validator's question to it carries a deadline 10 s ahead. A real run (not
# --build-only) makes sure a time service keeps the clock synchronized before
# the long build starts, and stops when it cannot (operator 2026-12-14, for
# the full node's installer; the same choice here).
# "Synchronized" is timedatectl's NTPSynchronized=yes.
# ---------------------------------------------------------------------------
CLOCK_WAIT_SECONDS=120
# Time services other than systemd-timesyncd that a computer may already use.
# One of them installed but stopped is started, never replaced: installing
# systemd-timesyncd next to it would make apt remove it.
OTHER_TIME_SERVICES=(chrony ntpsec ntp openntpd)

clock_synced() {
    [ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null || true)" = "yes" ]
}

# unit_installed NAME — 0 when NAME.service exists on this machine.
unit_installed() {
    [ -n "$(systemctl list-unit-files --no-legend "$1.service" 2>/dev/null || true)" ]
}

# ensure_clock_sync — returns with the clock synchronized, or stops.
#  1. already synchronized: nothing is changed;
#  2. a time service is running (systemd-timesyncd or one of
#     OTHER_TIME_SERVICES): wait for it;
#  3. one of OTHER_TIME_SERVICES is installed but stopped: enable and start it;
#  4. otherwise: install systemd-timesyncd when timedatectl has no NTP
#     service to switch on (CanNTP is not yes), then timedatectl set-ntp true;
# then wait at most CLOCK_WAIT_SECONDS for NTPSynchronized=yes.
ensure_clock_sync() {
    command -v timedatectl >/dev/null 2>&1 ||
        die "timedatectl not found — it is part of systemd and shows whether the clock is synchronized. The build was not started; the light storage node was not installed or changed."
    if clock_synced; then
        say "Clock: synchronized (NTP)."
        return 0
    fi
    local svc running="" stopped=""
    for svc in systemd-timesyncd "${OTHER_TIME_SERVICES[@]}"; do
        if systemctl is-active --quiet "$svc.service" 2>/dev/null; then
            running=$svc
            break
        fi
    done
    if [ -z "$running" ]; then
        for svc in "${OTHER_TIME_SERVICES[@]}"; do
            if unit_installed "$svc"; then
                stopped=$svc
                break
            fi
        done
    fi
    if [ -n "$running" ]; then
        say "Clock: not synchronized yet; the time service $running is running — waiting for it..."
    elif [ -n "$stopped" ]; then
        say "Clock: not synchronized; starting the installed time service $stopped..."
        systemctl enable --now "$stopped.service" </dev/null ||
            die "could not start $stopped.service (see: journalctl -u $stopped -n 50). The build was not started; the light storage node was not installed or changed."
    else
        if [ "$(timedatectl show -p CanNTP --value 2>/dev/null || true)" != "yes" ]; then
            say "Clock: no time service is installed — installing systemd-timesyncd (apt-get)..."
            DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
                systemd-timesyncd </dev/null ||
                die "apt-get install systemd-timesyncd failed. The build was not started; the light storage node was not installed or changed."
        fi
        say "Clock: turning NTP on (timedatectl set-ntp true)..."
        timedatectl set-ntp true </dev/null ||
            die "timedatectl set-ntp true failed — NTP could not be turned on. The build was not started; the light storage node was not installed or changed."
    fi
    local waited=0
    while ! clock_synced; do
        if [ "$waited" -ge "$CLOCK_WAIT_SECONDS" ]; then
            die "the clock is still not synchronized after $CLOCK_WAIT_SECONDS seconds. A storage node needs a clock kept by NTP. Common causes: outgoing UDP port 123 is blocked by a firewall, or (in a container such as LXC or OpenVZ) the clock belongs to the host — ask the provider. 'timedatectl timesync-status' shows what the time service sees. Run this installer again when 'timedatectl' shows 'System clock synchronized: yes'. The build was not started; the light storage node was not installed or changed."
        fi
        sleep 3
        waited=$((waited + 3))
    done
    say "Clock: synchronized (NTP)."
}

usage() {
    cat <<'EOF'
Install or update the Nodus light storage node (testnet) on a Debian/Ubuntu
x86-64 computer.

Usage:
  curl -fsSL https://nodusnetwork.io/install-light.sh | sudo bash
  curl -fsSL https://nodusnetwork.io/install-light.sh | sudo bash -s -- [options]
  sudo bash install-light.sh [options]

Options:
  --yes             do not ask questions; use the suggested answers
                    (the firewall is left unchanged unless --open-firewall)
  --open-firewall   if ufw is active, allow TCP 4004
  --build-only      download, build and package only; install nothing (may run
                    as a normal user, together with --src-dir)
  --src-dir <dir>   where the source is downloaded and built
                    (default /opt/nodus-light-src)
  --force           update even when the node already runs the latest main
  -h, --help        show this help

On a machine where this script installed the node before, it updates it and
keeps its key, its data and its settings; the node is started again only if it
ran.

Before the build it makes sure a time service (NTP) keeps the clock
synchronized: it starts an installed one, or installs systemd-timesyncd and
turns NTP on. It stops, without building, when the clock does not become
synchronized within 2 minutes.

A full Nodus node on the same machine is refused: both need TCP port 4004.
EOF
}

# have_tty — 0 when /dev/tty can be opened (questions are read from it:
# under `curl | bash` the standard input is the script itself).
have_tty() {
    { : </dev/tty; } 2>/dev/null
}

# ask PROMPT — prints the answer read from /dev/tty.
ask() {
    local reply
    printf '%s' "$1" >/dev/tty
    IFS= read -r reply </dev/tty || reply=""
    printf '%s\n' "$reply"
}

# ask_yes_no PROMPT — 0 for y/yes, 1 for anything else (default: no).
ask_yes_no() {
    local reply
    reply=$(ask "$1 [y/N] ")
    case "$reply" in
        y|Y|yes|YES|Yes) return 0 ;;
        *) return 1 ;;
    esac
}

# take_admin_lock — hold the host lock for the rest of this process: an
# exclusive flock on ADMIN_LOCK, taken without waiting. Another Nodus install
# or update holding it → stop at once, nothing changed. Released when this
# script exits. The open, locked descriptor (9) is handed on to
# install-light.sh: NODUS_ADMIN_LOCK_HELD=9, which accepts it only when fd 9
# refers to the lock file.
take_admin_lock() {
    command -v flock >/dev/null 2>&1 ||
        die "flock not found (util-linux) — it provides the host lock that keeps two Nodus installs or updates apart. Nothing was changed."
    # /run/lock is world-writable: create the file root-owned 0600 with
    # noclobber (O_EXCL, never written through a planted symlink) and accept
    # only a regular, non-symlink file owned by uid 0 with mode exactly 600.
    if [ ! -e "$ADMIN_LOCK" ] && [ ! -L "$ADMIN_LOCK" ]; then
        ( umask 077; set -C; : >"$ADMIN_LOCK" ) 2>/dev/null || :
    fi
    if [ -L "$ADMIN_LOCK" ] || [ ! -f "$ADMIN_LOCK" ] ||
       [ "$(stat -c '%u' "$ADMIN_LOCK" 2>/dev/null || :)" != "0" ] ||
       [ "$(stat -c '%a' "$ADMIN_LOCK" 2>/dev/null || :)" != "600" ]; then
        die "$ADMIN_LOCK is not a root-owned 0600 regular file; remove it and retry. Nothing was changed."
    fi
    [ -r "$ADMIN_LOCK" ] || die "cannot read $ADMIN_LOCK. Nothing was changed."
    exec 9<"$ADMIN_LOCK"
    flock -n 9 ||
        die "another Nodus install or update is running on this machine — nothing was changed."
    export NODUS_ADMIN_LOCK_HELD=9
}

unit_enabled() {
    [ "$(systemctl is-enabled "$1" 2>/dev/null || true)" = "enabled" ]
}
unit_busy() {
    case "$(systemctl is-active "$1" 2>/dev/null || true)" in
        active|activating|reloading|deactivating|refreshing) return 0 ;;
    esac
    return 1
}

# next_steps_if_off — what the owner still has to do, while the node is not
# switched on: after a new install, and again after every later run until it is
# (an install that was cut off before this text is completed that way).
next_steps_if_off() {
    if unit_enabled nodus-light-storage.service; then return 0; fi
    cat <<EOF
It is not switched on yet: it starts when you sign the consent (step 4).

The steps now:
  1. Back up the folder $DATA_DIR/identity to a place that is not this
     computer (a USB stick, for example). It is the node's key; a lost key
     cannot be replaced. The key's fingerprint: sudo nodus-light-storage key
  2. In your router, forward TCP port $PORT to this computer. If the firewall
     ufw is on, allow it here too: sudo ufw allow $PORT/tcp. Then check it:
       sudo nodus-light-storage check
  3. Open https://connect.nodusnetwork.io with the wallet that will own the
     node. Go to More -> Nodus -> "Become a storage node" and copy the part of
     the command it shows that begins nodus-consent-v1:storage:
  4. Sign it here:
       sudo nodus-light-storage consent <that part>
     Compare the key it shows with the one on the page. Paste the signed text
     back into the page. The node is then switched on and starts at every boot.

If the node with this key is registered already (you kept the key folder, or
copied it back from a backup), steps 3 and 4 are not needed:
       sudo nodus-light-storage start

Other commands: sudo nodus-light-storage help
Update later with the same command you used to install.

EOF
}

main() {
    local opt_yes=0 opt_open_fw=0 opt_build_only=0 opt_force=0
    local src_dir="/opt/nodus-light-src"

    while [ $# -gt 0 ]; do
        case "$1" in
            --yes) opt_yes=1 ;;
            --open-firewall) opt_open_fw=1 ;;
            --build-only) opt_build_only=1 ;;
            --src-dir)
                [ $# -ge 2 ] || { usage >&2; exit 2; }
                src_dir=$2; shift ;;
            --src-dir=*) src_dir=${1#--src-dir=} ;;
            --force) opt_force=1 ;;
            -h|--help) usage; exit 0 ;;
            *)
                printf '%s: unknown option %s\n\n' "$PROG" "$1" >&2
                usage >&2
                exit 2 ;;
        esac
        shift
    done
    case "$src_dir" in
        /*) ;;
        *) src_dir="$PWD/$src_dir" ;;
    esac
    src_dir=${src_dir%/}
    [ -n "$src_dir" ] || die "--src-dir / is not allowed"

    say "Nodus light storage node installer (testnet)."
    if [ "$opt_build_only" -eq 0 ]; then
        say "Note: if you are connected over SSH, running this inside tmux or screen is safer —"
        say "a dropped connection would otherwise stop the installer half-way."
    fi

    # --- 1. checks -----------------------------------------------------------
    say "Checking this machine..."
    if [ "$opt_build_only" -eq 0 ] && [ "$EUID" -ne 0 ]; then
        die "please run as root: curl -fsSL https://nodusnetwork.io/install-light.sh | sudo bash"
    fi
    local arch
    arch=$(uname -m)
    case " $SUPPORTED_ARCHES " in
        *" $arch "*) ;;
        *) die "this machine is '$arch' — the light storage node is not tested yet on this machine type (tested: $SUPPORTED_ARCHES)." ;;
    esac
    [ -r /etc/os-release ] || die "cannot read /etc/os-release — this installer supports Debian and Ubuntu only."
    local os_id os_like
    os_id=$( (. /etc/os-release && printf '%s' "${ID:-}") )
    os_like=$( (. /etc/os-release && printf '%s' "${ID_LIKE:-}") )
    case " $os_id $os_like " in
        *" debian "*|*" ubuntu "*) ;;
        *) die "this system is '$os_id' — this installer supports Debian and Ubuntu only." ;;
    esac
    say "System: $os_id, $arch."

    # What is on this machine: update, new install, or a full node (refused).
    local mode="install" u
    local -a seen=()
    if [ "$opt_build_only" -eq 0 ]; then
        command -v systemctl >/dev/null 2>&1 || die "systemctl not found — the node runs as a systemd service."
        take_admin_lock
        [ ! -e /etc/nodus.conf ] || seen+=("/etc/nodus.conf exists")
        for u in "${FULL_UNITS[@]}"; do
            if [ -e "/etc/systemd/system/$u.service" ]; then seen+=("$u.service is installed"); fi
            if unit_enabled "$u.service"; then seen+=("$u.service is enabled"); fi
            if unit_busy "$u.service"; then seen+=("$u.service is running"); fi
        done
        if [ "${#seen[@]}" -gt 0 ]; then
            die "this machine runs a full Nodus node ($(IFS=';'; printf '%s' "${seen[*]}")) — a full node and a light storage node both need TCP port $PORT, so they do not share a machine. Nothing was changed."
        fi
        # An update needs the program AND the node's key: an earlier install
        # that stopped before the key was made is finished as a new install.
        if { [ -e "$BIN_DIR/nodus-light" ] || [ -e /etc/systemd/system/nodus-light-storage.service ]; } &&
           [ -d "$DATA_DIR/identity" ]; then
            mode="update"
            say "Found a light storage node on this machine: it will be UPDATED in place (key, data and settings are kept)."
        fi
    fi

    local avail_kib avail_gib
    if avail_kib=$(df -Pk /var/lib 2>/dev/null | awk 'NR == 2 { print $4 }') && [ -n "$avail_kib" ]; then
        avail_gib=$((avail_kib / 1024 / 1024))
        if [ "$avail_gib" -lt "$NEED_FREE_GB" ]; then
            warn "only $avail_gib GB free under /var/lib. A light storage node needs at least $NEED_FREE_GB GB; the files it keeps grow over time."
        else
            say "Free disk under /var/lib: $avail_gib GB."
        fi
    else
        warn "could not read the free disk space under /var/lib."
    fi

    # The firewall question comes from /dev/tty. Find out now, before the long
    # build, whether it can be asked at all.
    local ufw_active=0
    if command -v ufw >/dev/null 2>&1 && LANGUAGE= LC_ALL=C ufw status 2>/dev/null | grep -q '^Status: active'; then
        ufw_active=1
    fi
    if [ "$mode" = "install" ] && [ "$opt_build_only" -eq 0 ] && [ "$ufw_active" -eq 1 ] &&
       [ "$opt_yes" -eq 0 ] && [ "$opt_open_fw" -eq 0 ] && ! have_tty; then
        die "no terminal to ask the firewall question on. Run it again with --yes (the firewall stays unchanged) or --open-firewall (allows TCP $PORT in ufw)."
    fi

    # --- 2. packages ---------------------------------------------------------
    local c
    local -a missing=()
    if [ "$EUID" -eq 0 ] && [ "$opt_build_only" -eq 0 ]; then
        say "Installing the build tools (apt-get)..."
        DEBIAN_FRONTEND=noninteractive apt-get update </dev/null ||
            die "apt-get update failed — check the network and the apt sources."
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
            "${APT_PACKAGES[@]}" </dev/null ||
            die "apt-get install failed."
    else
        say "Skipping apt-get (--build-only changes nothing on the system); checking that the build tools are present..."
    fi
    for c in "${NEEDED_COMMANDS[@]}"; do
        command -v "$c" >/dev/null 2>&1 || missing+=("$c")
    done
    if [ "${#missing[@]}" -gt 0 ]; then
        die "missing commands: ${missing[*]}. Install them with: sudo apt-get install ${APT_PACKAGES[*]}"
    fi
    say "Build tools present."

    # --- 2b. clock (real runs only; before the long build) -------------------
    if [ "$opt_build_only" -eq 0 ]; then
        ensure_clock_sync
    fi

    # --- 3. source -----------------------------------------------------------
    say "Getting the Nodus source ($NODUS_BRANCH of $NODUS_REPO) into $src_dir..."
    local reuse=0 url top lock co_mark="$src_dir/.git/nodus-install-checkout"
    if [ -e "$src_dir" ] && [ ! -d "$src_dir" ]; then
        die "$src_dir exists and is not a directory. Choose another place with --src-dir."
    fi
    if [ -d "$src_dir/.git" ]; then
        # A git checkout must be one this script made: same remote, owned
        # by the user running now, no edits to tracked files.
        [ "$(stat -c %u "$src_dir")" = "$EUID" ] && [ "$(stat -c %u "$src_dir/.git")" = "$EUID" ] ||
            die "$src_dir belongs to another user. Use another --src-dir (or run as the user who created it). Nothing was deleted."
        top=$(git -C "$src_dir" rev-parse --show-toplevel 2>/dev/null) || top=""
        url=$(git -C "$src_dir" remote get-url origin 2>/dev/null) || url=""
        [ "$top" = "$src_dir" ] && [ "$url" = "$NODUS_REPO" ] ||
            die "$src_dir holds something this installer did not make (another git checkout). Choose another place with --src-dir. Nothing was deleted."
        # co_mark is there only while this script writes the source files: a run
        # that was cut off in that moment leaves files that differ, and they are
        # no edits by hand.
        [ -e "$co_mark" ] || [ -z "$(git -C "$src_dir" status --porcelain --untracked-files=no)" ] ||
            die "files in $src_dir were edited by hand. This installer does not discard edits: choose another --src-dir, or undo them. Nothing was deleted."
        # git refuses to work while one of its lock files is there. Only the owner
        # can know whether another run is using the folder now.
        lock=$(find "$src_dir/.git" -type f -name '*.lock' | head -n 1)
        [ -z "$lock" ] ||
            die "a git lock file is in the source folder: another run is working there now, or an earlier one was cut off by a power cut. If no other run is working, delete it and run this again: rm '$lock'"
        reuse=1
    elif [ -d "$src_dir" ]; then
        [ -z "$(ls -A "$src_dir")" ] ||
            die "$src_dir exists and is not empty. Choose another place with --src-dir. Nothing was deleted."
    else
        mkdir -p "$src_dir" ||
            die "cannot create $src_dir. Choose a place you can write to with --src-dir."
    fi
    if [ "$reuse" -eq 0 ]; then
        git -C "$src_dir" init -q </dev/null
        git -C "$src_dir" remote add origin "$NODUS_REPO" </dev/null
    fi
    git -C "$src_dir" fetch -q --depth 1 origin "$NODUS_BRANCH" </dev/null ||
        die "downloading the source from $NODUS_REPO failed — check the network."
    local new_commit old_commit=""
    new_commit=$(git -C "$src_dir" rev-parse FETCH_HEAD)
    [[ $new_commit =~ ^[0-9a-f]{40}$ ]] || die "could not read the downloaded commit ('$new_commit')."

    if [ "$mode" = "update" ] && [ -f "$COMMIT_FILE" ]; then
        old_commit=$(head -n 1 "$COMMIT_FILE")
        [[ $old_commit =~ ^[0-9a-f]{40}$ ]] || old_commit=""
        if [ "$old_commit" = "$new_commit" ] && [ "$opt_force" -eq 0 ]; then
            say "Already up to date ($new_commit). Nothing to do (use --force to rebuild anyway)."
            next_steps_if_off
            exit 0
        fi
    fi

    # -f: files left by a run that was cut off while writing them are replaced.
    : >"$co_mark"
    git -C "$src_dir" checkout -q -f --detach FETCH_HEAD </dev/null
    # The one clean allowed: inside this script's own source directory.
    git -C "$src_dir" clean -q -fdx </dev/null
    rm -f "${co_mark:?}"
    local head
    head=$(git -C "$src_dir" rev-parse HEAD)
    [ "$head" = "$new_commit" ] ||
        die "the checkout is at $head, not the downloaded $new_commit — stopping."
    say "Building commit $new_commit"

    # --- 4. build ------------------------------------------------------------
    local log="$src_dir/nodus-build.log"
    say "Building nodus-light (this takes several minutes). Full log: $log"
    if ! { cmake -S "$src_dir/nodus" -B "$src_dir/nodus/build" -DCMAKE_BUILD_TYPE=Release &&
           cmake --build "$src_dir/nodus/build" -j "$(nproc)" --target nodus-light; \
         } >"$log" 2>&1 </dev/null; then
        printf '%s: the build FAILED. Last 40 lines of %s:\n' "$PROG" "$log" >&2
        tail -n 40 "$log" >&2
        exit 1
    fi
    say "Build finished."

    # --- 5. package ----------------------------------------------------------
    say "Packaging the build (nodus/deploy/make-light-dist.sh)..."
    local dist_dir="$src_dir/dist" dist_out tarball
    mkdir -p "$dist_dir"
    if ! dist_out=$(sh "$src_dir/nodus/deploy/make-light-dist.sh" "$src_dir/nodus/build" "$dist_dir" 2>&1 </dev/null); then
        printf '%s\n' "$dist_out" >>"$log"
        printf '%s\n' "$dist_out" >&2
        die "packaging failed (the message above is from make-light-dist.sh)."
    fi
    printf '%s\n' "$dist_out" >>"$log"
    tarball=$(sed -n 's/^make-light-dist: wrote //p' <<<"$dist_out")
    [ -n "$tarball" ] && [ -f "$tarball" ] || die "make-light-dist.sh did not report the package it wrote (see $log)."
    say "Package: $tarball"
    local dist_ver
    dist_ver=$(sed -n 's/^make-light-dist: \(version .*\)$/\1/p' <<<"$dist_out")
    [ -z "$dist_ver" ] || say "Package $dist_ver"

    if [ "$opt_build_only" -eq 1 ]; then
        say "--build-only: nothing was installed. The package is $tarball"
        exit 0
    fi

    local pkg_name extract_dir pkg_dir
    pkg_name=$(basename "$tarball" .tar.gz)
    extract_dir="$dist_dir/extract"
    mkdir -p "$extract_dir"
    tar -xzf "$tarball" -C "$extract_dir" </dev/null
    pkg_dir="$extract_dir/$pkg_name"
    [ -x "$pkg_dir/install-light.sh" ] || die "$pkg_dir/install-light.sh not found in the package."

    # --- 6. install / update -------------------------------------------------
    say "Installing the node: $pkg_dir/install-light.sh"
    if ! sh "$pkg_dir/install-light.sh" </dev/null; then
        die "install-light.sh stopped (its message is above). Nothing more was done."
    fi

    install -d -m 0755 "$COMMIT_DIR"
    local tmpm
    tmpm=$(mktemp "$COMMIT_FILE.XXXXXX")
    printf '%s\n' "$new_commit" >"$tmpm"
    chmod 0644 "$tmpm"
    mv "$tmpm" "$COMMIT_FILE"

    # --- 7. update: done -----------------------------------------------------
    echo
    if [ "$mode" = "update" ]; then
        say "Update done: ${old_commit:-<not recorded>} -> $new_commit"
        say "The node keeps its key, its data and its settings. It was started again if it ran."
        next_steps_if_off
        say "What it is doing: sudo nodus-light-storage status"
        exit 0
    fi

    # --- 8. firewall (new installs only) -------------------------------------
    if [ "$ufw_active" -eq 1 ]; then
        if [ "$opt_open_fw" -eq 1 ]; then
            say "Firewall: allowing TCP $PORT in ufw..."
            ufw allow "$PORT/tcp" </dev/null
        elif [ "$opt_yes" -eq 0 ] && ask_yes_no "The ufw firewall is on. Allow TCP $PORT (the port the Nodus network uses to reach this node)?"; then
            ufw allow "$PORT/tcp" </dev/null
        else
            say "Firewall: left unchanged. TCP $PORT must be reachable from the internet: sudo ufw allow $PORT/tcp"
        fi
    else
        say "Firewall: ufw is not on. If this machine or your provider has another firewall, open TCP $PORT there."
    fi

    # --- 9. the port check ---------------------------------------------------
    say "Checking whether the Nodus network can reach port $PORT (up to 150 seconds)..."
    local check_rc=0
    "$BIN_DIR/nodus-light-storage" check </dev/null || check_rc=$?
    case "$check_rc" in
        0) say "Port $PORT is open." ;;
        3) say "Port $PORT is closed. That is expected when you have not set up your router yet (step 2 below). Run the check again afterwards: sudo nodus-light-storage check" ;;
        *) say "The check did not finish with a result (exit $check_rc). Run it again after step 2 below: sudo nodus-light-storage check" ;;
    esac

    # --- 10. what next -------------------------------------------------------
    echo
    echo "The Nodus light storage node is installed (commit $new_commit)."
    next_steps_if_off
}

main "$@"
