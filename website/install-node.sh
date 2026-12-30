#!/usr/bin/env bash
# install-node.sh — install or update a Nodus node (testnet).
#
# Published at https://nodusnetwork.io/install-node.sh. Run it on a Debian or
# Ubuntu x86-64 server:
#
#   curl -fsSL https://nodusnetwork.io/install-node.sh | sudo bash
#
# or download it, check its SHA-256, then:
#
#   sudo bash install-node.sh
#
# What it does: checks the machine, installs the build tools, makes sure a
# time service (NTP) keeps the clock synchronized (stops if it cannot), downloads the
# Nodus source, builds it, packages it with nodus/deploy/make-dist.sh and
# installs it with that package's install.sh (three services: nodus-core,
# nodus-storage, nodus-witness). On a machine that already runs a node
# installed this way (/etc/nodus.conf + nodus-core.service enabled) the same
# script UPDATES the node in place: it keeps the node's key, its settings and
# its chain data.
#
# A real run (not --build-only) holds the host lock /run/lock/nodus-admin.lock
# (flock -n, never waits) from before it reads which services are enabled
# until it exits; a second install, update or package change on the same
# machine stops with "nothing was changed". The lock file is root:root 0600
# (created so when missing); one that is not a regular, non-symlink,
# root-owned 0600 file is refused ("remove it and retry"), never adopted.
# install.sh receives the open lock in NODUS_ADMIN_LOCK_HELD=9.
#
# Afterwards the owner goes to Nodus Connect -> More -> Nodus -> "Become a
# storage node" / "Become a witness" and runs the one command shown there
# (sudo nodus-cli consent <code>).
#
# Browser entry (plan docs/plans/approved/2026-12-29-wallet-node-list.md,
# section 8). A new node also gets a browser entry on TCP 443, so that wallets
# in a browser can reach it: the node's own WebSocket entry on 127.0.0.1:4005
# ("ws_port": 4005 in /etc/nodus.conf) behind a Caddy reverse proxy that holds
# a short-lived Let's Encrypt certificate for the node's IP address (service
# nodus-web, settings in /etc/nodus-web/, certificates in /var/lib/nodus-web/).
# A node that already runs gets it ONLY when the owner says yes (the question,
# or --web). Nothing foreign is touched: a Caddy that is already there, any
# program on port 443 or 4005, an apt source other than ours, a firewall rule
# nobody agreed to. Options: --web, --no-web, --remove-web (see --help).
#
# For trials only: the environment variable NODUS_WEB_ACME_CA, set by the one
# who runs the script and never by the script itself, names another ACME
# directory (for example Let's Encrypt's test service,
# https://acme-staging-v02.api.letsencrypt.org/directory) that Caddy then asks
# for the certificate instead of the real one:
#   sudo NODUS_WEB_ACME_CA=https://acme-staging-v02.api.letsencrypt.org/directory bash install-node.sh
# Certificates of a test service are not trusted by any browser.
#
# What the browser entry step adds, and how a run that is cut off at ANY line
# and started again ends in one of two states: the node as before, or the node
# with the entry. A journal, /var/lib/nodus/web-install.record, is written
# BEFORE each thing is added ("added <item>"), and its first line says how far
# the run got: "state pending-new" / "state pending-existing" while the setup
# runs, "state done" as the very last write, "state undo-setup" /
# "state undo-remove" while a way back (a failed setup, --remove-web) runs. The
# node counts as having the entry only with "state done". At the
# start of every real run (before anything else, after the host lock) a record
# that is not "done" is taken back (web_undo): the settings go back (the copy
# /etc/nodus.conf.bak-web of an existing node, or the line this script wrote
# taken out again), the node's core service is restarted (that duty is written
# into the journal as "added core_restart" before the settings change and
# leaves it only when nodus-core runs again; if it does not, the journal stays
# with that one item, the owner is told, and later runs, which may repair the
# node, are not refused), and every recorded
# item is removed, each removal being safe to repeat. So:
#   - cut off before the journal is written: nothing was changed;
#   - cut off anywhere after it, before "done": the next run takes everything
#     back first (the node as before) and then goes on as asked (the entry is
#     tried again only when --web is given or the owner answers yes again);
#   - cut off after "done": the node has the entry.
# The certificate folder /var/lib/nodus-web is never deleted, not by an update,
# not by a way back, not by --remove-web (Let's Encrypt allows only 5 equal
# certificates in 7 days).
#
# Spec: docs/plans/decisions/2026-10-14-node-install-script.md (local) and the
# manual steps it automates, nodus/docs/STORAGE_NODE.md.
#
# The whole script is one function called on the last line, so a download
# cut short runs nothing at all. The call is written `{ main "$@"; }`: a
# download cut inside that line leaves an unfinished brace group, which is a
# syntax error and runs nothing; `main` alone, cut after the word, would run
# the whole script without its options.
#
# The tool gpg checks the key of the Caddy package source. When it is missing
# from the server, the browser entry step installs it (apt package gnupg) and
# says so; it stays installed afterwards, even after --remove-web, because
# somebody may have used it since.

set -euo pipefail

# ---------------------------------------------------------------------------
# Source. The script builds whatever `main` is at run time — there is no
# pinned commit (operator decision 2026-10-14: "hep son main"). The commit
# that was built is printed and recorded in /var/lib/nodus/install-commit.
# ---------------------------------------------------------------------------
NODUS_REPO="https://github.com/nocdem/dna.git"
NODUS_BRANCH="main"

# Testnet chain id and the seven witnesses to connect to — copied verbatim
# from nodus/docs/STORAGE_NODE.md step 3 (the list was read from the chain
# on 2026-10-14).
GENESIS_PIN="a48d1a785500a1cdecd739ecd53ef0e95b1dc4a7a300f49176a7fa25ae176114"
PERSISTENT_PEERS=(
    "fd429639366cbc41d98db7603d51166ed5542d2d161cf69ff1ab6dbe80176197@161.97.85.25:4004"
    "16af3eaa620ab5d239ca63abd01943c7b1a8580a3c0204ec8a093bf7992c79df@156.67.24.125:4004"
    "04cdf00b3c37782b7df02fc0f71ba3b74893a60cbb800369d9ee6e97c46dd3ed@156.67.25.251:4004"
    "681c12a60cae6956d1c7a1b8c75b08594961888e0d8319882fee4c94ce77b55f@164.68.105.227:4004"
    "a7b23e52f02af2d2f526d58c741bb405825af8e31d753dc670b9c94cc01d2401@164.68.116.180:4004"
    "6573f74c177c9d97ba784e9607b487125f973f71026931e522051d9ba6fe713a@75.119.141.51:4004"
    "03499d1fae35f9e9aaf60a1c3f18d8c7d1ffa49f2c65bd4b6a531bdf8ef92c21@154.38.182.161:4004"
)

PROG="install-node"
ETC_CONF="/etc/nodus.conf"
# One lock for every Nodus install / update / package change on this host
# (also install.sh, tools/nodus-update.sh, deploy/build-nodus.sh, nodus-cli
# package). Same path, exclusive flock.
ADMIN_LOCK="/run/lock/nodus-admin.lock"
NETWORK_FILE="/etc/nodus-network.json"
VAR_DIR="/var/lib/nodus"                 # the units' ReadWritePaths=
IDENTITY_DIR="$VAR_DIR/identity"
DATA_DIR="$VAR_DIR/data"
COMMIT_FILE="$VAR_DIR/install-commit"
MIN_FREE_GIB=50
APT_PACKAGES=(git cmake build-essential pkg-config libssl-dev libsqlite3-dev
              libjson-c-dev m4 xz-utils xxd ca-certificates curl)
# Commands the build needs (from the packages above).
NEEDED_COMMANDS=(git cmake make gcc g++ pkg-config m4 xz xxd curl tar sha256sum)
UNITS_ALL=(nodus nodus-core nodus-storage nodus-witness)
SPLIT_UNITS=(nodus-core nodus-storage nodus-witness)

# Browser entry (see the header). Every path is a plain variable so that the
# tests can point it into a scratch folder.
WEB_PORT=4005                              # nodus listens here, 127.0.0.1 only
WEB_USER="nodus-web"
WEB_UNIT_FILE="/etc/systemd/system/nodus-web.service"
WEB_ETC_DIR="/etc/nodus-web"
WEB_CADDYFILE="$WEB_ETC_DIR/Caddyfile"
WEB_STATE_DIR="/var/lib/nodus-web"         # certificates; never deleted
WEB_RECORD="$VAR_DIR/web-install.record"   # the journal described in the header
WEB_CONF_BAK="$ETC_CONF.bak-web"
WEB_PROC="/proc"
WEB_APT_DIR="/etc/apt"
WEB_CADDY_ETC="/etc/caddy"                 # a Caddy that is already here
# The package's purge deletes these as well (Caddy project, dist/scripts/
# postremove.sh, read 2026-12-29: userdel -r caddy; rm -rf /var/lib/caddy
# /var/log/caddy /etc/caddy), and its postinstall makes the user only when
# there is none. So each of them counts as "a Caddy is already here": our way
# back must never delete something the owner left.
WEB_CADDY_LIB="/var/lib/caddy"
WEB_CADDY_LOG="/var/log/caddy"
WEB_CADDY_USER="caddy"
# Our own file names: removal can never delete somebody else's Caddy source.
WEB_KEYRING="/usr/share/keyrings/nodus-web-caddy-archive-keyring.gpg"
WEB_APT_LIST="$WEB_APT_DIR/sources.list.d/nodus-web-caddy.list"
WEB_APT_PIN="$WEB_APT_DIR/preferences.d/nodus-web-caddy"
# The Caddy project's own signed package source for Debian and Ubuntu
# (https://caddyserver.com/docs/install, "Debian, Ubuntu, Raspbian", read
# 2026-12-29). Key: Caddy Web Server <contact@caddyserver.com>, rsa4096; its
# 40-character fingerprint is checked before the key is used.
WEB_KEY_URL="https://dl.cloudsmith.io/public/caddy/stable/gpg.key"
WEB_KEY_FPR="65760C51EDEA2017CEA2CA15155B6D79CA56EA34"
WEB_REPO_URL="https://dl.cloudsmith.io/public/caddy/stable/deb/debian"
# The source's own Release file names Origin "cloudsmith/caddy/stable"; the pin
# uses that, not the host name (the host serves many other projects).
WEB_PIN_RELEASE="o=cloudsmith/caddy/stable"
WEB_CADDY_MIN="2.11.2"                     # first version proven with an IP certificate
WEB_START_WAIT=60                          # seconds: core service up, 127.0.0.1:4005 open
WEB_CERT_WAIT=180                          # seconds: wait for the certificate
# Filled in by main():
WEB_MODE=""          # "" nothing to do | new | existing | ours
WEB_BLOCK_TEXT=""    # why the entry is left out (8.2 text), printed at the end
WEB_FW_OPEN=0        # 1: the owner agreed to open TCP 443 in ufw
WEB_SRC_DIR=""       # the source folder (the unit file is read from it)
WEB_IP=""            # this node's public IPv4 address
WEB_ERR=""           # why a step failed (plain words for the owner)
WEB_CORE_DOWN=0      # 1: after a way back nodus-core did not run again (the restart is still owed)

say()  { printf '%s: %s\n' "$PROG" "$*"; }
warn() { printf '%s: WARNING: %s\n' "$PROG" "$*" >&2; }
die()  { printf '%s: %s\n' "$PROG" "$*" >&2; exit 1; }

# ---------------------------------------------------------------------------
# Clock. A node needs a clock kept by a time service (NTP): a witness's
# question to a storage node carries a deadline 10 s ahead, and a block whose
# time is 60 s or more ahead of the node's clock is refused. A real run (not
# --build-only) makes sure a time service keeps the clock synchronized before
# the long build starts, and stops when it cannot (operator 2026-12-14).
# "Synchronized" is timedatectl's NTPSynchronized=yes.
# ---------------------------------------------------------------------------
CLOCK_WAIT_SECONDS=120
# Time services other than systemd-timesyncd that a server may already use.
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
        die "timedatectl not found — it is part of systemd and shows whether the clock is synchronized. The build was not started; the node was not installed or changed."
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
            die "could not start $stopped.service (see: journalctl -u $stopped -n 50). The build was not started; the node was not installed or changed."
    else
        if [ "$(timedatectl show -p CanNTP --value 2>/dev/null || true)" != "yes" ]; then
            say "Clock: no time service is installed — installing systemd-timesyncd (apt-get)..."
            DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
                systemd-timesyncd </dev/null ||
                die "apt-get install systemd-timesyncd failed. The build was not started; the node was not installed or changed."
        fi
        say "Clock: turning NTP on (timedatectl set-ntp true)..."
        timedatectl set-ntp true </dev/null ||
            die "timedatectl set-ntp true failed — NTP could not be turned on. The build was not started; the node was not installed or changed."
    fi
    local waited=0
    while ! clock_synced; do
        if [ "$waited" -ge "$CLOCK_WAIT_SECONDS" ]; then
            die "the clock is still not synchronized after $CLOCK_WAIT_SECONDS seconds. A node needs a clock kept by NTP. Common causes: outgoing UDP port 123 is blocked by a firewall, or (in a container such as LXC or OpenVZ) the clock belongs to the host — ask the provider. 'timedatectl timesync-status' shows what the time service sees. Run this installer again when 'timedatectl' shows 'System clock synchronized: yes'. The build was not started; the node was not installed or changed."
        fi
        sleep 3
        waited=$((waited + 3))
    done
    say "Clock: synchronized (NTP)."
}

# Host firewall check for the ports the node needs (read-only; used only when
# ufw is not in use). fw_blockers [PORT] (default 4004, the witness port; 443
# for the browser entry) prints one line per firewall that, for a new
# incoming TCP connection to PORT, drops it by a rule or by
# the default policy; it prints nothing when the tools are missing, need more
# rights than this run has, or find nothing. It always returns 0 (set -e safe)
# and never changes a rule.
# The rules of each input chain are read in order; the first rule that matches
# every new TCP packet to 4004 decides: its verdict token (nft accept/drop/
# reject, iptables -j ACCEPT/DROP/REJECT, never comment text) is the answer;
# with no such rule the chain policy decides. A rule can match only with
# "tcp" (or no protocol) and a dport that includes 4004 (or none). Rules the
# parser cannot evaluate are skipped: a jump or goto, a named set, a negated
# match (! or !=), and any interface, address or other condition (so a
# loopback-only accept never counts). A connection-state condition that
# includes "new" (ct state new, --ctstate NEW) matches a new connection and is
# evaluated; one without "new" (established,related) is skipped. Quoted text
# (comments) is blanked before any match. A rule that reaches
# 4004 in a way that is skipped is not followed, so the warning says "does not
# appear to allow".
FW_PORT_AWK='
function covers(s, p,   i, c, tok, n, a, lo, hi, k, toks) {
    # s: port numbers, ranges (4000-4004, 4000:4004), braces and commas.
    tok = ""
    for (i = 1; i <= length(s); i++) {
        c = substr(s, i, 1)
        if (c ~ /[0-9:\-]/) tok = tok c
        else if (c ~ /[ \t,{}]/) tok = tok " "
        else return 0
    }
    n = split(tok, toks, " ")
    for (k = 1; k <= n; k++) {
        if (split(toks[k], a, /[:\-]/) == 2) { lo = a[1] + 0; hi = a[2] + 0 }
        else { lo = toks[k] + 0; hi = lo }
        if (toks[k] != "" && p + 0 >= lo && p + 0 <= hi) return 1
    }
    return 0
}
# One nft rule line -> "accept", "block" or "" (does not decide / not evaluable).
function nft_rule(line, p,   n, t, i, tk, proto, hasport, port, verdict, st) {
    gsub(/"[^"]*"/, "\"\"", line)
    sub(/^[ \t]+/, "", line)
    n = split(line, t, /[ \t]+/)
    proto = ""; hasport = 0; port = ""; verdict = ""
    for (i = 1; i <= n; i++) {
        tk = t[i]
        if (tk == "") continue
        if (tk == "tcp") { proto = "tcp"; continue }
        if (tk == "meta" || tk == "l4proto" || tk == "ip" || tk == "protocol" || tk == "log" || tk == "prefix" || tk == "\"\"") continue
        if (tk == "counter") { if (t[i+1] == "packets") i += 4; continue }
        if (tk == "ct" && t[i+1] == "state") {
            # a state set matches a new connection only if it includes "new"
            i += 2
            if (t[i] ~ /^!/) return ""
            st = t[i]
            if (t[i] ~ /^\{/) { while (t[i] !~ /\}/ && i < n) { i++; st = st " " t[i] } }
            gsub(/[{},]/, " ", st)
            if (" " st " " !~ / new /) return ""
            continue
        }
        if (tk == "dport") {
            hasport = 1
            i++
            if (t[i] ~ /^!/) return ""
            if (t[i] ~ /^\{/) {
                port = t[i]
                while (t[i] !~ /\}/ && i < n) { i++; port = port " " t[i] }
            } else port = t[i]
            continue
        }
        if (tk == "accept" || tk == "drop" || tk == "reject") { verdict = tk; break }
        return ""
    }
    if (verdict == "") return ""
    if (hasport && !covers(port, p)) return ""
    return (verdict == "accept") ? "accept" : "block"
}
# One iptables -S rule line -> "accept", "block" or "".
function ipt_rule(line, p,   n, t, i, tk, proto, hasport, port, verdict) {
    gsub(/"[^"]*"/, "\"\"", line)
    n = split(line, t, /[ \t]+/)
    proto = ""; hasport = 0; port = ""; verdict = ""
    for (i = 3; i <= n; i++) {
        tk = t[i]
        if (tk == "") continue
        if (tk == "-p") { proto = t[++i]; continue }
        if (tk == "-m") { i++; if (t[i] == "tcp" || t[i] == "multiport" || t[i] == "comment" || t[i] == "conntrack" || t[i] == "state") continue; return "" }
        if (tk == "--comment") { i++; continue }
        if (tk == "--ctstate" || tk == "--state") {
            # a state list matches a new connection only if it includes NEW
            if ("," t[++i] "," !~ /,NEW,/) return ""
            continue
        }
        if (tk == "--dport" || tk == "--dports") { hasport = 1; port = t[++i]; continue }
        if (tk == "--reject-with") { i++; continue }
        if (tk == "-j") { verdict = t[++i]; continue }
        return ""
    }
    if (verdict != "ACCEPT" && verdict != "DROP" && verdict != "REJECT") return ""
    if (proto != "" && proto != "tcp" && proto != "all") return ""
    if (hasport && !covers(port, p)) return ""
    return (verdict == "ACCEPT") ? "accept" : "block"
}
'
fw_blockers() {
    local port=${1:-4004} rules=""
    if command -v nft >/dev/null 2>&1; then
        rules=$(nft list ruleset 2>/dev/null || true)
        if [ -n "$rules" ]; then
            printf '%s\n' "$rules" | awk -v p="$port" "$FW_PORT_AWK"'
                { gsub(/"[^"]*"/, "\"\"") }
                /^[ \t]*table / { tbl = $2 " " $3 }
                /^[ \t]*chain / { inch = 1; hook = 0; drop = 0; dec = ""; name = $2; next }
                inch && /hook input/ { hook = 1; if ($0 ~ /policy drop/) drop = 1; next }
                inch && /^[ \t]*}/ {
                    if (hook && (dec == "block" || (dec == "" && drop)))
                        print "nftables (table " tbl ", chain " name ": incoming TCP " p " is dropped by a rule or by the input policy)"
                    inch = 0; next
                }
                inch && hook && dec == "" { dec = nft_rule($0, p) }' || true
        fi
    fi
    if command -v iptables >/dev/null 2>&1; then
        rules=$(iptables -S INPUT 2>/dev/null || true)
        if [ -n "$rules" ]; then
            printf '%s\n' "$rules" | awk -v p="$port" "$FW_PORT_AWK"'
                { gsub(/"[^"]*"/, "\"\"") }
                /^-P INPUT / { pol = $3 }
                /^-A INPUT / && dec == "" { dec = ipt_rule($0, p) }
                END { if (dec == "block" || (dec == "" && pol == "DROP")) print "iptables (INPUT: incoming TCP " p " is dropped by a rule or by the policy)" }' || true
        fi
    fi
    return 0
}

usage() {
    cat <<'EOF'
Install or update a Nodus node (testnet) on a Debian/Ubuntu x86-64 server.

Usage:
  curl -fsSL https://nodusnetwork.io/install-node.sh | sudo bash
  curl -fsSL https://nodusnetwork.io/install-node.sh | sudo bash -s -- [options]
  sudo bash install-node.sh [options]

Options:
  --ip <IPv4>       this server's public IPv4 address (otherwise you are asked)
  --yes             do not ask questions; use the suggested answers
                    (the firewall is left unchanged unless --open-firewall)
  --open-firewall   if ufw is active, allow TCP 4004 (the witness port) and,
                    when the browser entry is set up, TCP 443
  --web             set up the browser entry on a node that already runs
                    (otherwise you are asked); a new node gets it by itself
  --no-web          do not set up the browser entry, and do not ask about it
  --remove-web      take away what this script added for the browser entry
                    (the certificates in /var/lib/nodus-web are kept) and exit
  --build-only      download, build and package only; install nothing and
                    write nothing under /etc (may run as a normal user,
                    together with --src-dir)
  --src-dir <dir>   where the source is downloaded and built
                    (default /opt/nodus-src)
  --force           update even when the node already runs the latest main
  -h, --help        show this help

On a machine that already runs a Nodus node installed with this script
(/etc/nodus.conf and nodus-core.service enabled) it updates that node and
keeps its key, its settings and its chain data. The browser entry (wallets in
a browser reach the node on TCP 443) is added to such a node only when you say
yes; an update changes no setting and no firewall rule by itself.

Before the build it makes sure a time service (NTP) keeps the clock
synchronized: it starts an installed one, or installs systemd-timesyncd and
turns NTP on. It stops, without building, when the clock does not become
synchronized within 2 minutes.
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
# exclusive flock on ADMIN_LOCK, taken without waiting. Another Nodus
# install, update or package change holding it → stop at once, nothing
# changed. Taken before the enabled units are read (the update below keeps
# exactly what is enabled) and released when this script exits, which is
# after install.sh has started the last unit. The open, locked descriptor
# (9) is handed on to install.sh: NODUS_ADMIN_LOCK_HELD=9, which install.sh
# accepts only when fd 9 refers to the lock file.
take_admin_lock() {
    command -v flock >/dev/null 2>&1 ||
        die "flock not found (util-linux) — it provides the host lock that keeps two Nodus installs, updates or package changes apart. Nothing was changed."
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
        die "another Nodus install, update or package change is running on this host — nothing was changed."
    export NODUS_ADMIN_LOCK_HELD=9
}

unit_enabled() {
    [ "$(systemctl is-enabled "$1" 2>/dev/null || true)" = "enabled" ]
}
unit_state() {
    systemctl is-active "$1" 2>/dev/null || true
}
unit_busy() {
    case "$(unit_state "$1")" in
        active|activating|reloading|deactivating|refreshing) return 0 ;;
    esac
    return 1
}

# valid_ipv4 ADDR — dotted quad, each part 0-255, no leading zeros.
valid_ipv4() {
    local ip=$1 part
    local -a parts
    [[ $ip =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]] || return 1
    IFS=. read -r -a parts <<<"$ip"
    for part in "${parts[@]}"; do
        [[ $part =~ ^(0|[1-9][0-9]*)$ ]] || return 1
        [ "$part" -le 255 ] || return 1
    done
    return 0
}

# private_ipv4 ADDR — 0 for 10/8, 172.16/12, 192.168/16, 127/8, 100.64/10.
private_ipv4() {
    local a b
    IFS=. read -r a b _ _ <<<"$1"
    [ "$a" -eq 10 ] && return 0
    [ "$a" -eq 127 ] && return 0
    [ "$a" -eq 172 ] && [ "$b" -ge 16 ] && [ "$b" -le 31 ] && return 0
    [ "$a" -eq 192 ] && [ "$b" -eq 168 ] && return 0
    [ "$a" -eq 100 ] && [ "$b" -ge 64 ] && [ "$b" -le 127 ] && return 0
    return 1
}

# conf_identity_path — the "identity_path" string in /etc/nodus.conf
# (empty when absent).
conf_identity_path() {
    tr '\r\n' '  ' <"$ETC_CONF" |
        sed -n 's/.*"identity_path"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p'
}

# conf_string KEY — the string value of KEY in /etc/nodus.conf (empty when
# absent).
conf_string() {
    tr '\r\n' '  ' <"$ETC_CONF" |
        sed -n 's/.*"'"$1"'"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p'
}

# ---------------------------------------------------------------------------
# Browser entry (header: journal, way back, trial variable)
# ---------------------------------------------------------------------------

# --- the node's settings ----------------------------------------------------
# The line this script adds is always the LAST key of /etc/nodus.conf, in this
# exact form, so that it can be taken out again byte for byte:
#   ...<last key>,\n  "ws_port": 4005\n}
conf_has_ws() {
    grep -q '"ws_port"' "$ETC_CONF" 2>/dev/null
}

# conf_add_ws — adds the ws_port line (the file is rewritten whole and moved
# into place: it is the old file or the new one, never half). Returns 1, and
# changes nothing, when the file does not end in "}".
conf_add_ws() {
    local body tmp comma=","
    body=$(cat "$ETC_CONF") || return 1
    body=${body%"${body##*[![:space:]]}"}
    [ "${body: -1}" = "}" ] || return 1
    body=${body%\}}
    body=${body%"${body##*[![:space:]]}"}
    [ -n "$body" ] || return 1
    case "$body" in
        *"{") comma="" ;;
    esac
    # One fixed name for the temporary file: a run killed before the move
    # leaves it, and web_recover (or the next edit) removes it.
    tmp="$ETC_CONF.web-tmp"
    rm -f "${tmp:?}"
    ( umask 077; printf '%s%s\n  "ws_port": %s\n}\n' "$body" "$comma" "$WEB_PORT" >"$tmp" ) || return 1
    chmod --reference="$ETC_CONF" "$tmp"
    mv -f "$tmp" "$ETC_CONF"
}

# conf_strip_ws — takes the line out again, only in the exact form written
# above. Returns 1, and changes nothing, when the file does not end that way
# (the owner changed it since).
conf_strip_ws() {
    local body tail1 tail2 tmp
    body=$(cat "$ETC_CONF") || return 1
    tail1=$',\n  "ws_port": '"$WEB_PORT"$'\n}'
    tail2=$'{\n  "ws_port": '"$WEB_PORT"$'\n}'
    if [ "$body" = "$tail2" ]; then
        body="{"
    elif [ "${body%"$tail1"}" != "$body" ]; then
        body=${body%"$tail1"}
    else
        return 1
    fi
    tmp="$ETC_CONF.web-tmp"
    rm -f "${tmp:?}"
    ( umask 077; printf '%s\n}\n' "$body" >"$tmp" ) || return 1
    chmod --reference="$ETC_CONF" "$tmp"
    mv -f "$tmp" "$ETC_CONF"
}

# --- the journal -----------------------------------------------------------
# web_rec_state — the first line's value: pending-new, pending-existing,
# done, undo-setup, undo-remove (empty: no journal).
web_rec_state() {
    [ -f "$WEB_RECORD" ] || return 0
    sed -n '/^state /{s/^state //p;q;}' "$WEB_RECORD"
}
web_rec_has() {
    [ -f "$WEB_RECORD" ] && grep -qxF "added $1" "$WEB_RECORD"
}
# web_rec_write STATE — new first line, the "added" lines kept; the file is
# replaced whole by a move, so it is never half written.
web_rec_write() {
    local tmp
    [ -d "$VAR_DIR" ] || install -d -m 0700 "$VAR_DIR"
    tmp="$WEB_RECORD.tmp"          # fixed name, see conf_add_ws
    {
        printf 'state %s\n' "$1"
        if [ -f "$WEB_RECORD" ]; then grep '^added ' "$WEB_RECORD" || true; fi
    } >"$tmp" || return 1
    mv -f "$tmp" "$WEB_RECORD"
}
# web_rec_add ITEM — written BEFORE the item is added.
web_rec_add() {
    web_rec_has "$1" || printf 'added %s\n' "$1" >>"$WEB_RECORD"
}
# web_rec_del ITEM — takes an item out again (replaced whole by a move).
web_rec_del() {
    local tmp="$WEB_RECORD.tmp"
    [ -f "$WEB_RECORD" ] || return 0
    grep -vxF "added $1" "$WEB_RECORD" >"$tmp" || true
    mv -f "$tmp" "$WEB_RECORD"
}

# --- looking before touching ------------------------------------------------
# web_port_user PORT — prints the program that listens on TCP PORT (on any
# address) and returns 0; returns 1 when nothing listens.
web_port_user() {
    local line name
    line=$(ss -ltnpH 2>/dev/null |
        awk -v p="$1" '{ n = split($4, a, ":"); if (a[n] == p && !found) { print; found = 1 } }') || true
    [ -n "$line" ] || return 1
    name=$(printf '%s\n' "$line" | sed -n 's/.*users:(("\([^"]*\)".*/\1/p')
    printf '%s\n' "${name:-another program}"
}

# web_caddy_present — 0 when a Caddy is on this machine: the program, its
# package, its service, its folders /etc/caddy, /var/lib/caddy and
# /var/log/caddy, a user or group caddy, or a package source of the
# Caddy project. That one is somebody else's; the script never gets here for a
# Caddy it installed itself (a journal with "state done" is checked first).
web_caddy_present() {
    command -v caddy >/dev/null 2>&1 && return 0
    [ -e "$WEB_CADDY_ETC" ] && return 0
    [ -e "$WEB_CADDY_LIB" ] && return 0
    [ -e "$WEB_CADDY_LOG" ] && return 0
    getent passwd "$WEB_CADDY_USER" >/dev/null 2>&1 && return 0
    getent group "$WEB_CADDY_USER" >/dev/null 2>&1 && return 0
    unit_installed caddy && return 0
    dpkg-query -W -f='${Status}' caddy 2>/dev/null | grep -q ' installed$' && return 0
    grep -rqs 'dl\.cloudsmith\.io/public/caddy' "$WEB_APT_DIR/sources.list" "$WEB_APT_DIR/sources.list.d" && return 0
    return 1
}

# web_foreign_file — prints the first path this script would write (and later
# delete) that is already there although no journal lists it: somebody else's,
# so it is "in the way" like a program on port 443. The certificate folder is
# not one of them (it is kept on purpose and Caddy fills it).
web_foreign_file() {
    local pair path item
    for pair in "$WEB_ETC_DIR:nodus_web" "$WEB_UNIT_FILE:nodus_web" "$WEB_KEYRING:apt_key" \
                "$WEB_APT_LIST:apt_source" "$WEB_APT_PIN:apt_pin" "$WEB_CONF_BAK:conf_backup"; do
        path=${pair%:*}
        item=${pair##*:}
        if { [ -e "$path" ] || [ -L "$path" ]; } && ! web_rec_has "$item"; then
            printf '%s\n' "$path"
            return 0
        fi
    done
    return 1
}

# web_check_free — step 1 of 8.1: who is on 443 and on 4005, and is there a
# Caddy. Sets WEB_BLOCK_TEXT (the 8.2 text) when something is in the way.
# Changes nothing.
web_check_free() {
    local port prog
    WEB_BLOCK_TEXT=""
    if web_caddy_present; then
        WEB_BLOCK_TEXT="Caddy is already installed here, so wallets in a browser cannot reach this node. Everything else works: the node is complete and earns the same. Nothing of Caddy was changed."
        return 0
    fi
    if prog=$(web_foreign_file); then
        WEB_BLOCK_TEXT="$prog already exists on this server and was not made by this script, so the browser entry was not set up: setting it up would overwrite it. Everything else works: the node is complete and earns the same. Nothing of it was changed."
        return 0
    fi
    if ! command -v ss >/dev/null 2>&1; then
        WEB_BLOCK_TEXT="This server has no tool that shows which programs use port 443 (ss), so the browser entry was not set up. Everything else works: the node is complete and earns the same. Nothing was changed for it."
        return 0
    fi
    for port in 443 "$WEB_PORT"; do
        if prog=$(web_port_user "$port"); then
            WEB_BLOCK_TEXT="$prog is already on this server and uses port $port, so wallets in a browser cannot reach this node. Everything else works: the node is complete and earns the same. Nothing of $prog was changed."
            return 0
        fi
    done
    return 0
}

# web_private_text IP — a certificate for a private address cannot be had.
web_private_text() {
    printf 'Wallets in a browser need a public address, and %s is a private one, so the browser entry was not set up. Everything else works: the node is complete and earns the same.' "$1"
}

# --- ufw ------------------------------------------------------------------
ufw_is_active() {
    command -v ufw >/dev/null 2>&1 && LANGUAGE='' LC_ALL=C ufw status 2>/dev/null | grep -q '^Status: active'
}
# ufw_allows PORT — 0 when ufw already has an allow rule for TCP PORT.
ufw_allows() {
    local out
    out=$(LANGUAGE='' LC_ALL=C ufw status 2>/dev/null || true)
    printf '%s\n' "$out" | grep -Eq "^$1(/tcp)?[[:space:]]+ALLOW"
}

# web_fw_hint_443 — ufw is not in use: say what is needed and look (read-only)
# for another host firewall that drops 443. Changes nothing.
web_fw_hint_443() {
    local fw_found fw_line
    say "Firewall: TCP 443 must be reachable from the internet for wallets in a browser. If your provider has a firewall (a cloud security group, for example), open TCP 443 there."
    fw_found=$(fw_blockers 443)
    if [ -n "$fw_found" ]; then
        while IFS= read -r fw_line; do
            warn "host firewall found: $fw_line. It does not appear to allow TCP 443, the port wallets in a browser use to reach this node. This script does not change nftables or iptables rules. Add an accepting rule yourself, for example for nftables: nft add rule inet filter input tcp dport 443 accept (and make it permanent in /etc/nftables.conf), or for iptables: iptables -I INPUT -p tcp --dport 443 -j ACCEPT."
        done <<<"$fw_found"
    fi
}

# web_fw_decide_existing OPEN_FW YES — an existing node after a yes: the
# question names 443 only. Nothing is opened here; WEB_FW_OPEN says whether the
# owner agreed (the rule is added later, after the settings are changed).
# Without a terminal, or with --yes, nothing is asked and nothing is opened
# unless --open-firewall is given.
web_fw_decide_existing() {
    WEB_FW_OPEN=0
    if ufw_is_active; then
        ufw_allows 443 && return 0
        if [ "$1" -eq 1 ]; then
            WEB_FW_OPEN=1
        elif [ "$2" -eq 0 ] && have_tty &&
             ask_yes_no "The ufw firewall is on. Allow TCP 443 (wallets in a browser)?"; then
            WEB_FW_OPEN=1
        else
            say "Firewall: left unchanged. TCP 443 must be reachable from the internet for wallets in a browser: sudo ufw allow 443/tcp"
        fi
    else
        web_fw_hint_443
    fi
    return 0
}

# --- waiting ----------------------------------------------------------------
# web_wait SECONDS CMD... — runs CMD every 2 s until it succeeds (return 0) or
# SECONDS have passed (return 1). Only used for conditions that arrive by
# themselves (a service starting, a certificate being issued).
web_wait() {
    local max=$1 waited=0
    shift
    while :; do
        if "$@"; then return 0; fi
        [ "$waited" -lt "$max" ] || return 1
        sleep 2
        waited=$((waited + 2))
    done
}
web_core_up() {
    systemctl is-active --quiet nodus-core.service </dev/null
}
# web_listening — 127.0.0.1:WEB_PORT is open.
web_listening() {
    ss -ltnH 2>/dev/null | awk -v a="127.0.0.1:$WEB_PORT" '$4 == a { f = 1 } END { exit !f }'
}
web_entry_open() {
    web_core_up && web_listening
}
# web_restart_core — restarts nodus-core on purpose. systemd counts every start
# of the unit, also those somebody asked for, and refuses the fourth within 5
# minutes (nodus-core.service: StartLimitBurst=3, StartLimitIntervalSec=300,
# meant for a program that keeps crashing). Each setup and each way back is one
# start, so an owner who tries the browser entry twice in a row would end with a
# node that is switched off ("start-limit-hit", seen on real systems on
# 2026-12-30). reset-failed sets that counter back to zero.
web_restart_core() {
    systemctl reset-failed nodus-core.service </dev/null >/dev/null 2>&1 || true
    systemctl restart nodus-core.service </dev/null || true
}
# web_chain_known — the node has the database of its chain. Until then (a new
# node that has not reached the network yet) nodus-core knows no chain id and
# closes every client session at its start, so the browser entry cannot answer
# (nodus/src/server/nodus_inter_session.c, nodus_inter_session_start).
web_chain_known() {
    local dir
    dir=$(conf_string data_path)
    compgen -G "${dir:-$DATA_DIR}/witness_*.db" >/dev/null
}

# --- what the service runs ----------------------------------------------------
# web_unit_text — the unit file at the commit that was downloaded (git show:
# the early "already up to date" stop has fetched but not checked out).
web_unit_text() {
    git -C "$WEB_SRC_DIR" show FETCH_HEAD:nodus/deploy/nodus-web.service
}

# web_caddyfile_text IP — the settings of nodus/docs/DEPLOY_RUNBOOK.md section
# 2.4 (proven on six nodes) plus: HTTP/1.1 only (the browser entry is a
# WebSocket upgrade), no admin listener, and no redirect from port 80 (the
# certificate is asked over 443 only, and a server of somebody else may use
# 80). NO trusted_proxies setting: Caddy then ignores any X-Forwarded-For sent
# by the client and writes the last value itself, which is the one the node
# reads (runbook, "nodus takes the LAST X-Forwarded-For value").
# NODUS_WEB_ACME_CA, when the person who runs the script set it (trials), names
# the certificate service; the script never sets it.
web_caddyfile_text() {
    local ca=${NODUS_WEB_ACME_CA:-} dir_line=""
    if [ -n "$ca" ]; then dir_line="            dir $ca"$'\n'; fi
    cat <<EOF
{
    default_sni $1
    admin off
    auto_https disable_redirects
    servers {
        protocols h1
    }
}

https://$1 {
    tls {
        issuer acme {
${dir_line}            profile shortlived
            disable_http_challenge
        }
    }
    reverse_proxy 127.0.0.1:$WEB_PORT
}
EOF
}

# --- the certificate and the answer ------------------------------------------
# web_cert_ok IP [STAMP] — a certificate for the address that has not expired
# is in the storage folder (Caddy: certificates/<service>/<IP>/<IP>.crt). With
# STAMP (a file made just before nodus-web was started in this run) only a
# certificate file NEWER than the stamp counts: that one was given by the
# certificate service after this start, so port 443 was reached from outside.
# A valid older one (the folder is kept on purpose) proves nothing about 443.
web_cert_ok() {
    local f
    local -a newer=()
    [ -z "${2:-}" ] || newer=(-newer "$2")
    while IFS= read -r f; do
        if command -v openssl >/dev/null 2>&1; then
            openssl x509 -noout -checkend 0 -in "$f" >/dev/null 2>&1 && return 0
        else
            return 0
        fi
    done < <(find "$WEB_STATE_DIR" -type f "${newer[@]}" -path "*/certificates/*/$1/$1.crt" 2>/dev/null)
    return 1
}
# web_cert_step IP STAMP — the wait ends when a new certificate is there, or
# when the service is dead (waiting longer would show nothing).
web_cert_step() {
    web_cert_ok "$1" "$2" && return 0
    case "$(systemctl is-active nodus-web.service 2>/dev/null || true)" in
        failed|inactive) return 0 ;;
    esac
    return 1
}
# web_limit_time — the time the certificate service named when it refused for
# the rate limit ("retry after 2026-12-30 05:21:07 UTC" in its answer, which
# Caddy writes to the journal); empty when it did not. web_limit_time SINCE:
# only lines written since SINCE (epoch seconds, taken just before nodus-web was
# started in this run) count; an older run's answer is not today's reason.
web_limit_time() {
    journalctl -u nodus-web.service --since "@$1" --no-pager -o cat -n 400 2>/dev/null |
        grep -i 'ratelimited\|rate limit' |
        sed -n 's/.*retry after \([0-9][0-9-]* [0-9:]* UTC\).*/\1/p' | tail -n 1 || true
}
# web_local_check IP — a browser-style WebSocket connection to this machine's
# port 443 must be answered by the node (HTTP 101 and the accept key of the
# RFC 6455 example key). It says nothing about the port being open to the
# internet. A few tries: the service may just have taken its certificate.
# curl -k: the certificate names the public address, not 127.0.0.1, and this
# check is about the node's answer, not about the certificate (a certificate
# that does not exist yet would fail the connection itself).
web_local_check() {
    local out try
    for try in 1 2 3 4 5; do
        out=$(curl -sk --http1.1 -i -N --max-time 3 -H "Host: $1" \
            -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
            -H 'Sec-WebSocket-Version: 13' \
            -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' \
            -H 'Origin: https://wallet.nodusnetwork.io' \
            "https://127.0.0.1:443/" </dev/null 2>/dev/null || true)
        if printf '%s\n' "$out" | grep -q '^HTTP/1.1 101' &&
           printf '%s\n' "$out" | grep -qi '^Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo='; then
            return 0
        fi
        [ "$try" -eq 5 ] || sleep 2
    done
    return 1
}

# --- the proxy program -----------------------------------------------------
# web_fetch_key DIR — leaves DIR/key.gpg: the package source's key, as a
# binary keyring that holds exactly ONE key whose 40-character fingerprint is
# WEB_KEY_FPR. The file checked here is the file that is installed.
web_fetch_key() {
    local d=$1 out pubs fpr
    mkdir -m 0700 "$d/gnupg" || { WEB_ERR="A scratch folder for the package source's key could not be made."; return 1; }
    curl -fsSL --max-time 60 "$WEB_KEY_URL" -o "$d/key.asc" </dev/null ||
        { WEB_ERR="The key of the Caddy package source could not be downloaded, so nothing was installed from it."; return 1; }
    gpg --homedir "$d/gnupg" --batch --no-tty --dearmor --output "$d/key.gpg" "$d/key.asc" </dev/null >/dev/null 2>&1 ||
        { WEB_ERR="The key of the Caddy package source could not be read, so nothing was installed from it."; return 1; }
    out=$(gpg --homedir "$d/gnupg" --batch --no-tty --show-keys --with-colons "$d/key.gpg" </dev/null 2>/dev/null) ||
        { WEB_ERR="The key of the Caddy package source could not be read, so nothing was installed from it."; return 1; }
    pubs=$(printf '%s\n' "$out" | grep -c '^pub:' || true)
    fpr=$(printf '%s\n' "$out" | awk -F: '$1 == "pub" { p = 1; next } p && $1 == "fpr" && f == "" { f = $10 } END { print f }')
    if [ "$pubs" != "1" ] || [ "$fpr" != "$WEB_KEY_FPR" ]; then
        WEB_ERR="The key of the Caddy package source is not the expected one (fingerprint $WEB_KEY_FPR), so nothing was installed from it."
        return 1
    fi
    return 0
}

# web_install_caddy — adds our apt source (key, source line, a rule that lets
# this source deliver the package caddy only), blocks the package's own
# service BEFORE the installation (masked: it never starts, so it never opens
# a port), installs the package caddy, reads its version. On failure WEB_ERR
# says why and 1 is returned; the caller takes everything back.
web_install_caddy() {
    local tmp ver
    if ! command -v gpg >/dev/null 2>&1; then
        say "The tool gpg is not on this server. It is being installed (apt package gnupg) to check the key of the Caddy package source, and it stays installed."
        if ! { DEBIAN_FRONTEND=noninteractive apt-get update </dev/null &&
               DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends gnupg </dev/null; }; then
            WEB_ERR="The tool gpg, which checks the key of the Caddy package source, could not be installed."
            return 1
        fi
    fi
    tmp=$(mktemp -d) || { WEB_ERR="A scratch folder could not be made."; return 1; }
    if ! web_fetch_key "$tmp"; then
        rm -rf "${tmp:?}"
        return 1
    fi
    web_rec_add apt_key
    install -D -m 0644 "$tmp/key.gpg" "$WEB_KEYRING" || { rm -rf "${tmp:?}"; WEB_ERR="The key could not be installed."; return 1; }
    rm -rf "${tmp:?}"
    web_rec_add apt_source
    printf '# Added by install-node.sh for the browser entry; removed by install-node.sh --remove-web.\ndeb [arch=amd64 signed-by=%s] %s any-version main\n' \
        "$WEB_KEYRING" "$WEB_REPO_URL" >"$WEB_APT_LIST" ||
        { WEB_ERR="The package source could not be written."; return 1; }
    web_rec_add apt_pin
    printf '# Added by install-node.sh: this source may deliver the package caddy and nothing else.\nPackage: caddy\nPin: release %s\nPin-Priority: 600\n\nPackage: *\nPin: release %s\nPin-Priority: -1\n' \
        "$WEB_PIN_RELEASE" "$WEB_PIN_RELEASE" >"$WEB_APT_PIN" ||
        { WEB_ERR="The package rule could not be written."; return 1; }
    # Only our source is refreshed: a broken source of the owner's cannot stop this.
    DEBIAN_FRONTEND=noninteractive apt-get update \
        -o Dir::Etc::sourcelist="$WEB_APT_LIST" -o Dir::Etc::sourceparts=- \
        -o APT::Get::List-Cleanup=0 </dev/null ||
        { WEB_ERR="The Caddy package source could not be read (apt-get update failed)."; return 1; }
    # The package's postinstall script starts and enables its service caddy
    # (Caddy project, dist/scripts/postinstall.sh: deb-systemd-helper enable,
    # deb-systemd-invoke start, both with "|| true"); a masked unit does
    # neither. We do not use that service: nodus-web runs the program.
    web_rec_add caddy_masked
    systemctl mask caddy.service </dev/null >/dev/null 2>&1 ||
        { WEB_ERR="The service of the Caddy package could not be blocked before the installation."; return 1; }
    web_rec_add caddy_package
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends caddy </dev/null ||
        { WEB_ERR="The package caddy could not be installed."; return 1; }
    if systemctl is-active --quiet caddy.service 2>/dev/null; then
        warn "the service of the Caddy package was running in spite of the block; stopping it."
        systemctl disable --now caddy.service </dev/null >/dev/null 2>&1 || true
    fi
    ver=$(caddy version 2>/dev/null || true)
    ver=${ver%%$'\n'*}
    ver=${ver%% *}
    ver=${ver#v}
    ver=${ver%%[!0-9.]*}
    if [[ ! $ver =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] ||
       [ "$(printf '%s\n%s\n' "$WEB_CADDY_MIN" "$ver" | sort -V | head -n 1)" != "$WEB_CADDY_MIN" ]; then
        WEB_ERR="The Caddy version that was installed (${ver:-unknown}) is older than $WEB_CADDY_MIN, the first one proven to get a certificate for an IP address, so the browser entry was not set up."
        return 1
    fi
    return 0
}

# web_write_service IP UNIT_TEXT — our own service nodus-web: its user, its
# settings folder, the unit file; then enabled and started.
web_write_service() {
    local ip=$1 unit_text=$2
    if ! getent passwd "$WEB_USER" >/dev/null 2>&1; then
        web_rec_add user
        useradd --system --user-group --no-create-home --home-dir /nonexistent \
            --shell /usr/sbin/nologin "$WEB_USER" </dev/null ||
            { WEB_ERR="The user $WEB_USER could not be made."; return 1; }
    fi
    web_rec_add nodus_web
    install -d -m 0755 "$WEB_ETC_DIR" || { WEB_ERR="$WEB_ETC_DIR could not be made."; return 1; }
    web_caddyfile_text "$ip" >"$WEB_CADDYFILE" || { WEB_ERR="The settings of nodus-web could not be written."; return 1; }
    chmod 0644 "$WEB_CADDYFILE"
    printf '%s\n' "$unit_text" >"$WEB_UNIT_FILE" || { WEB_ERR="The service file could not be written."; return 1; }
    chmod 0644 "$WEB_UNIT_FILE"
    systemctl daemon-reload </dev/null || { WEB_ERR="systemctl daemon-reload failed."; return 1; }
    systemctl enable --now nodus-web.service </dev/null >/dev/null 2>&1 ||
        { WEB_ERR="The service nodus-web could not be started."; return 1; }
    return 0
}

# --- the way back --------------------------------------------------------------
# web_purge_caddy — removes the package caddy, whatever state a killed run (a
# power cut) left it in (seen on real systems on 2026-12-30). dpkg does it and
# not apt-get, which refuses everything while dpkg is "interrupted".
# A package that was cut in the middle of its files ("reinstreq") is refused by
# dpkg too: it does not know yet which files are there. That one is installed
# again first, from the copy apt had already downloaded. The dpkg --configure
# before it is meant to fail: it only makes dpkg read in what the killed one had
# noted, which ends the "interrupted" state; it names caddy, so that no other
# package of the owner is touched. Returns 1 when caddy could not be removed.
web_purge_caddy() {
    case "$(dpkg-query -W -f='${Status}' caddy 2>/dev/null || true)" in
        *reinstreq*)
            say "The package caddy was cut off in the middle of its installation. Finishing it, so that it can be removed completely..."
            DEBIAN_FRONTEND=noninteractive dpkg --configure caddy </dev/null >/dev/null 2>&1 || true
            DEBIAN_FRONTEND=noninteractive apt-get install -y --reinstall --no-install-recommends caddy </dev/null || return 1 ;;
    esac
    DEBIAN_FRONTEND=noninteractive dpkg --purge caddy </dev/null
}

# web_undo MODE — takes back every item the journal lists, in the opposite
# order of adding. MODE setup (a setup that failed or was cut off) also closes
# the ufw rule this script opened; MODE remove (--remove-web) leaves it and says
# how to close it. Every step checks what is there first, so a run that is cut
# off here is finished by the next one. The certificate folder is not touched.
# Returns 1, journal kept, when something could not be removed.
web_undo() {
    local mode=$1 failed=0 had_owed=0 caddy_left=0
    WEB_CORE_DOWN=0
    [ -f "$WEB_RECORD" ] || return 0
    web_rec_write "undo-$mode"

    # The node's settings first: the node stops announcing an entry that goes.
    # Once they change, nodus-core still holds the old ones in memory until it
    # is restarted. That restart is written into the journal ("added
    # core_restart") BEFORE the settings change and leaves it only when
    # nodus-core runs again, so a run killed in between is finished by the next.
    if [ -f "$WEB_CONF_BAK" ]; then
        if [ -f "$ETC_CONF" ] && cmp -s "$WEB_CONF_BAK" "$ETC_CONF"; then
            rm -f "${WEB_CONF_BAK:?}"
        else
            web_rec_add core_restart
            mv -f "$WEB_CONF_BAK" "$ETC_CONF" || failed=1
        fi
    elif [ -f "$ETC_CONF" ] && web_rec_has ws_port && conf_has_ws; then
        if web_rec_has core_restart; then had_owed=1; fi
        web_rec_add core_restart
        if ! conf_strip_ws; then
            warn "the ws_port line in $ETC_CONF was changed after this script wrote it, so it was left. If you do not want the browser entry, take the line \"ws_port\" out of $ETC_CONF yourself and restart nodus-core."
            if [ "$had_owed" -eq 0 ]; then web_rec_del core_restart; fi
        fi
    fi
    if web_rec_has core_restart; then
        if unit_enabled nodus-core; then
            web_restart_core
            if web_wait "$WEB_START_WAIT" web_core_up; then
                web_rec_del core_restart
            else
                WEB_CORE_DOWN=1
                warn "nodus-core did not come up again after the settings were put back — see: journalctl -u nodus-core -n 50"
            fi
        else
            web_rec_del core_restart    # no such service on this machine: nothing to restart
        fi
    fi

    if web_rec_has nodus_web; then
        if [ -e "$WEB_UNIT_FILE" ] || unit_installed nodus-web; then
            systemctl disable --now nodus-web.service </dev/null >/dev/null 2>&1 || true
        fi
        if [ -e "$WEB_UNIT_FILE" ]; then
            rm -f "${WEB_UNIT_FILE:?}"
            systemctl daemon-reload </dev/null || true
        fi
        rm -f "${WEB_CADDYFILE:?}"
        rmdir "${WEB_ETC_DIR:?}" 2>/dev/null || true
    fi
    if web_rec_has caddy_package; then
        if dpkg-query -W caddy >/dev/null 2>&1; then
            web_purge_caddy || { failed=1; caddy_left=1; }
        fi
        # The package makes its group first and its user second, and its purge
        # deletes the group only together with the user. A run cut between the
        # two leaves the group alone, and the next setup would take it for
        # somebody else's Caddy. There was none before (web_caddy_present).
        if [ "$caddy_left" -eq 0 ] && getent group "$WEB_CADDY_USER" >/dev/null 2>&1 &&
           ! getent passwd "$WEB_CADDY_USER" >/dev/null 2>&1; then
            groupdel "$WEB_CADDY_USER" </dev/null || failed=1
        fi
    fi
    # A package that could not be removed keeps what the next try needs: the
    # source it is finished from (without it apt-get would also refuse every
    # other installation of the owner) and the block of its service.
    if [ "$caddy_left" -eq 0 ]; then
        if web_rec_has caddy_masked; then
            systemctl unmask caddy.service </dev/null >/dev/null 2>&1 || failed=1
        fi
        if web_rec_has apt_pin; then rm -f "${WEB_APT_PIN:?}"; fi
        if web_rec_has apt_source; then rm -f "${WEB_APT_LIST:?}"; fi
        if web_rec_has apt_key; then rm -f "${WEB_KEYRING:?}"; fi
    fi
    if web_rec_has user && getent passwd "$WEB_USER" >/dev/null 2>&1; then
        # The certificate folder is kept, with the private key of the
        # certificate and of its account. Its files belong to the user that is
        # about to go; a system user made later could get the same number and
        # read them. So the folder goes to root first (recursively, links not
        # followed), mode 0700; if that fails the user stays and the step has
        # failed. systemd gives a StateDirectory back to the service user at
        # its next start.
        if [ -d "$WEB_STATE_DIR" ] && ! { chown -R -h root:root "$WEB_STATE_DIR" && chmod 0700 "$WEB_STATE_DIR"; }; then
            warn "the folder $WEB_STATE_DIR (it holds the certificate's private key) could not be given to root, so the user $WEB_USER was not deleted."
            failed=1
        else
            userdel "$WEB_USER" </dev/null || failed=1
        fi
    fi
    if web_rec_has ufw443; then
        if [ "$mode" = setup ]; then
            ufw --force delete allow 443/tcp </dev/null >/dev/null 2>&1 || failed=1
        else
            say "TCP 443 stays open in ufw. If you do not need it any more: sudo ufw delete allow 443/tcp"
        fi
    fi

    if [ "$failed" -eq 1 ]; then
        warn "not everything could be taken back (see above). The journal $WEB_RECORD was kept; run this script again to finish."
        return 1
    fi
    if [ "$WEB_CORE_DOWN" -eq 1 ]; then
        # Only the restart is still owed: the journal stays with that one item
        # (the next run tries again); this is not a failure that stops runs.
        # Everything else is taken back by now, so it leaves the journal.
        { printf 'state undo-%s\n' "$mode"; printf 'added core_restart\n'; } >"$WEB_RECORD.tmp" || return 1
        mv -f "$WEB_RECORD.tmp" "$WEB_RECORD"
        return 0
    fi
    rm -f "${WEB_RECORD:?}"
    return 0
}

# web_core_down_text — said instead of "the node works" when nodus-core is not
# running after a way back.
web_core_down_text() {
    printf "%s" "The node's service (nodus-core) is not running. Look at: journalctl -u nodus-core -n 50. Running this script again with --force builds the node again and starts its services."
}

# web_fail MESSAGE — a step of the setup failed: say why, take everything
# back, and say how the node is.
web_fail() {
    say "$1"
    web_undo setup || true
    WEB_MODE=""
    if [ "$WEB_CORE_DOWN" -eq 1 ]; then
        say "$(web_core_down_text)"
    else
        say "The node itself works. It runs without a browser entry."
    fi
}

# web_recover — a journal that is not "done" means an earlier run was cut off
# (or failed half way): take it back before anything else.
web_recover() {
    local mode
    # The journal's own temporary file lies in our folder /var/lib/nodus.
    rm -f "${WEB_RECORD:?}.tmp"
    case "$(web_rec_state)" in
        pending-new|pending-existing|undo-setup) mode=setup ;;
        undo-remove) mode=remove ;;
        *) return 0 ;;
    esac
    # Temporary files of a run that was killed between writing and moving. Only
    # with a journal: without one nothing under /etc is ours to delete.
    rm -f "${ETC_CONF:?}.web-tmp" "${WEB_CONF_BAK:?}.tmp"
    if [ "$mode" = remove ]; then
        say "An earlier removal of the browser entry was cut off. Finishing it..."
    else
        say "An earlier run that was setting up the browser entry was cut off. Taking back what it added, so that the node is as it was before..."
    fi
    web_undo "$mode" ||
        die "the earlier browser entry setup could not be taken back completely (see above). Nothing else was done."
    if [ "$WEB_CORE_DOWN" -eq 1 ]; then
        # No die: an update, which starts the node's services, may be what repairs it.
        say "$(web_core_down_text)"
    else
        say "Done."
    fi
}

# web_remove — --remove-web: takes away what the journal lists (setup done),
# keeps the certificates' folder.
web_remove() {
    case "$(web_rec_state)" in
        "") say "Nothing to remove: this script did not set up a browser entry on this machine."; return 0 ;;
        pending-new|pending-existing|undo-setup) web_recover; return 0 ;;
    esac
    say "Removing the browser entry that this script set up..."
    web_undo remove || return 1
    say "Removed. The certificates in $WEB_STATE_DIR were kept."
    if [ "$WEB_CORE_DOWN" -eq 1 ]; then say "$(web_core_down_text)"; fi
}

# --- deciding (before the long build) -----------------------------------------
# web_decide_new OPT_WEB — a new install: the entry comes with it unless
# --no-web, or something is in the way (step 1). Asks nothing.
web_decide_new() {
    WEB_MODE=""
    WEB_BLOCK_TEXT=""
    [ "$1" != "no" ] || return 0
    web_check_free
    [ -n "$WEB_BLOCK_TEXT" ] || WEB_MODE=new
}

# web_decide_existing OPT_WEB YES — an existing node. A node whose entry this
# script set up (journal "done") is only looked after (step 8). A node that
# already has a ws_port setting is not ours: nothing is touched, nothing is
# asked. Otherwise the owner is asked once (step 5): --web means yes, --no-web
# no; without a terminal, or with --yes, the answer is no. Settings and
# firewall are not changed here, whatever the answer.
web_decide_existing() {
    WEB_MODE=""
    WEB_BLOCK_TEXT=""
    if [ "$(web_rec_state)" = "done" ]; then
        WEB_MODE=ours
        return 0
    fi
    if conf_has_ws; then return 0; fi
    case "$1" in
        no) return 0 ;;
        yes) ;;
        *)
            if [ "$2" -eq 0 ] && have_tty; then
                ask_yes_no "Wallets in a browser cannot reach this node. Set that up? It changes the node's settings and needs port 443." || return 0
            else
                say "Wallets in a browser cannot reach this node. To set that up, run this script again with --web."
                return 0
            fi ;;
    esac
    web_check_free
    [ -z "$WEB_BLOCK_TEXT" ] || return 0
    WEB_IP=$(conf_string external_ip)
    if ! valid_ipv4 "$WEB_IP" || private_ipv4 "$WEB_IP"; then
        WEB_BLOCK_TEXT=$(web_private_text "${WEB_IP:-unknown}")
        return 0
    fi
    WEB_MODE=existing
}

# --- the setup ------------------------------------------------------------
# web_setup KIND — KIND new: the node was just installed with the ws_port line
# in its settings (the journal was started before install.sh ran). KIND
# existing: the owner said yes; the settings are changed here, after a copy.
# Always returns 0: the node must not be reported as failed because the
# browser entry did not work.
web_setup() {
    local kind=$1 ip=$WEB_IP unit_text tmp
    WEB_ERR=""
    unit_text=$(web_unit_text 2>/dev/null) || unit_text=""
    if [ -z "$unit_text" ]; then
        web_fail "The file for the browser entry service (nodus-web.service) is not in the downloaded source, so the browser entry was not set up."
        return 0
    fi
    if [ -n "${NODUS_WEB_ACME_CA:-}" ]; then
        say "Trial setting: the certificate is asked from ${NODUS_WEB_ACME_CA}, not from Let's Encrypt. No browser trusts such a certificate."
    fi

    if [ "$kind" = existing ]; then
        # The journal first, then the copy, then the line: a run cut off after
        # any of the three is taken back by web_recover (the copy goes back).
        web_rec_write pending-existing
        web_rec_add conf_backup
        tmp="$WEB_CONF_BAK.tmp"        # fixed name: web_recover removes a leftover
        rm -f "${tmp:?}"
        if ! cp -p "$ETC_CONF" "$tmp" || ! mv -f "$tmp" "$WEB_CONF_BAK"; then
            rm -f "${tmp:?}"
            web_fail "A copy of the node's settings could not be made."
            return 0
        fi
        web_rec_add ws_port
        conf_add_ws || { web_fail "The node's settings could not be changed."; return 0; }
        say "Restarting nodus-core with the browser entry switched on..."
        web_restart_core
    fi
    if ! web_wait "$WEB_START_WAIT" web_entry_open; then
        web_fail "The node did not start with the browser entry switched on (nodus-core must run and 127.0.0.1:$WEB_PORT must be open within $WEB_START_WAIT seconds). Its old settings were put back."
        return 0
    fi
    # The copy is no longer needed once the node runs with the line; from here
    # on the way back takes the line out by itself.
    rm -f "${WEB_CONF_BAK:?}"

    if [ "$WEB_FW_OPEN" -eq 1 ]; then
        web_rec_add ufw443
        if ufw allow 443/tcp </dev/null >/dev/null; then
            say "Firewall: TCP 443 is allowed in ufw."
        else
            web_fail "ufw could not allow TCP 443."
            return 0
        fi
    fi

    say "Installing Caddy from the Caddy project's package source and setting up the service nodus-web..."
    web_install_caddy || { web_fail "$WEB_ERR"; return 0; }
    # A valid certificate from an earlier setup may be in the folder that is
    # kept on purpose. Only a certificate that arrives after nodus-web was
    # started in THIS run (newer than the stamp) shows that port 443 is open
    # to the internet; an older one is reported as such.
    local old_cert=0 fresh_cert=0 known=0 answers=0 stamp started
    if web_cert_ok "$ip"; then old_cert=1; fi
    stamp=$(mktemp) || { web_fail "A scratch file could not be made."; return 0; }
    printf -v started '%(%s)T' -1
    web_write_service "$ip" "$unit_text" || { rm -f "${stamp:?}"; web_fail "$WEB_ERR"; return 0; }

    if [ "$old_cert" -eq 0 ]; then
        say "Waiting up to $((WEB_CERT_WAIT / 60)) minutes for the certificate for $ip (the certificate service connects to port 443 of this address)..."
        web_wait "$WEB_CERT_WAIT" web_cert_step "$ip" "$stamp" || true
    fi
    if web_cert_ok "$ip" "$stamp"; then fresh_cert=1; fi
    rm -f "${stamp:?}"
    if [ "$fresh_cert" -eq 1 ] || [ "$old_cert" -eq 1 ]; then
        if [ "$fresh_cert" -eq 1 ]; then
            say "Certificate: received, port 443 is open to the internet."
        else
            say "Certificate: still valid from an earlier setup. Whether port 443 is open to the internet was not tested this time."
            say "If your provider has a firewall page, open TCP 443 there. At home, forward port 443 in the router."
        fi
        # A new node may learn its chain while the check runs: then it is asked
        # once more. What is said below rests on what was known when it was asked.
        if web_chain_known; then known=1; fi
        if web_local_check "$ip"; then
            answers=1
        elif [ "$known" -eq 0 ] && web_chain_known; then
            known=1
            if web_local_check "$ip"; then answers=1; fi
        fi
        if [ "$answers" -eq 1 ]; then
            say "Entry: the node answers. Wallets in a browser can now reach it."
        elif [ "$known" -eq 0 ]; then
            say "Entry: not tested yet. The node has not reached the network yet, and until then it cannot answer wallets. It keeps trying by itself."
            say "If 'sudo nodus-cli status' still shows no height for this node after 10 minutes, there are two usual reasons: another Nodus node already runs behind the same internet address (every node takes only one connection from an address), or this server is not allowed to open connections to TCP 4004."
        else
            say "Entry: the node does not answer behind the certificate. Wallets in a browser cannot use it yet. The node itself works."
            say "Where to look: journalctl -u nodus-core -n 50 and journalctl -u nodus-web -n 50"
        fi
    else
        case "$(systemctl is-active nodus-web.service 2>/dev/null || true)" in
            failed|inactive)
                web_fail "The browser entry service (nodus-web) stopped (see: journalctl -u nodus-web -n 50), so the browser entry was not set up."
                return 0 ;;
        esac
        tmp=$(web_limit_time "$started")
        if [ -n "$tmp" ]; then
            say "Let's Encrypt gives no certificate for this address before $tmp. It is tried again by itself."
        else
            say "There is no certificate for $ip yet. The usual reason: port 443 cannot be reached from the internet. The node works; only wallets in a browser cannot reach it yet. If your provider has a firewall page, open TCP 443 there. At home, forward port 443 in the router. Nothing else to do: it is tried again by itself."
        fi
    fi
    # "done" is the very last write: only now does the node count as having
    # the entry (a certificate that still comes is not a reason to take it back).
    web_rec_write 'done'
    return 0
}

# web_update_ours — step 8: the entry was set up by this script; an update
# looks at nodus-web and restarts it when its program on disk is newer than the
# running one (a package update replaces the file; the running process then
# points to a deleted file). Nothing else.
web_update_ours() {
    local pid exe
    systemctl is-active --quiet nodus-web.service </dev/null 2>/dev/null || return 0
    pid=$(systemctl show -p MainPID --value nodus-web.service 2>/dev/null || true)
    [[ $pid =~ ^[1-9][0-9]*$ ]] || return 0
    exe=$(readlink "$WEB_PROC/$pid/exe" 2>/dev/null || true)
    case "$exe" in
        *" (deleted)")
            say "nodus-web: its program was updated on disk; restarting it..."
            systemctl restart nodus-web.service </dev/null || warn "nodus-web did not restart — see: journalctl -u nodus-web -n 50" ;;
    esac
    return 0
}

# web_finish — the browser entry part of a run, after the node itself is
# installed or updated (or found up to date): the reason it is left out, or the
# setup, or step 8.
web_finish() {
    if [ -n "$WEB_BLOCK_TEXT" ]; then
        say "$WEB_BLOCK_TEXT"
        return 0
    fi
    case "$WEB_MODE" in
        new|existing) web_setup "$WEB_MODE" ;;
        ours) web_update_ours ;;
    esac
    return 0
}

main() {
    local opt_ip="" opt_yes=0 opt_open_fw=0 opt_build_only=0 opt_force=0
    local opt_web="" opt_remove_web=0   # opt_web: "" (ask / by itself), yes, no
    local src_dir="/opt/nodus-src"

    while [ $# -gt 0 ]; do
        case "$1" in
            --ip)
                [ $# -ge 2 ] || { usage >&2; exit 2; }
                opt_ip=$2; shift ;;
            --ip=*) opt_ip=${1#--ip=} ;;
            --yes) opt_yes=1 ;;
            --open-firewall) opt_open_fw=1 ;;
            --build-only) opt_build_only=1 ;;
            --src-dir)
                [ $# -ge 2 ] || { usage >&2; exit 2; }
                src_dir=$2; shift ;;
            --src-dir=*) src_dir=${1#--src-dir=} ;;
            --force) opt_force=1 ;;
            --web)
                [ "$opt_web" != "no" ] || { printf '%s: --web and --no-web together make no sense.\n' "$PROG" >&2; exit 2; }
                opt_web=yes ;;
            --no-web)
                [ "$opt_web" != "yes" ] || { printf '%s: --web and --no-web together make no sense.\n' "$PROG" >&2; exit 2; }
                opt_web=no ;;
            --remove-web) opt_remove_web=1 ;;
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
    if [ "$opt_remove_web" -eq 1 ] && { [ -n "$opt_web" ] || [ "$opt_build_only" -eq 1 ]; }; then
        printf '%s: --remove-web cannot be combined with --web, --no-web or --build-only.\n' "$PROG" >&2
        exit 2
    fi
    if [ "$opt_web" = "yes" ] && [ "$opt_build_only" -eq 1 ]; then
        printf '%s: --web cannot be combined with --build-only (nothing is installed then).\n' "$PROG" >&2
        exit 2
    fi
    # The trial variable ends up inside the settings of the proxy: only a plain
    # https address is accepted.
    if [ -n "${NODUS_WEB_ACME_CA:-}" ] && [[ ! ${NODUS_WEB_ACME_CA} =~ ^https://[A-Za-z0-9._:/-]+$ ]]; then
        die "NODUS_WEB_ACME_CA must be a plain https:// address (for example https://acme-staging-v02.api.letsencrypt.org/directory). Nothing was changed."
    fi

    say "Nodus node installer (testnet)."
    if [ "$opt_build_only" -eq 0 ]; then
        say "Note: if you are connected over SSH, running this inside tmux or screen is safer —"
        say "a dropped connection would otherwise stop the installer half-way."
    fi

    # --- 1. checks -----------------------------------------------------------
    say "Checking this machine..."
    if [ "$opt_build_only" -eq 0 ] && [ "$EUID" -ne 0 ]; then
        die "please run as root: curl -fsSL https://nodusnetwork.io/install-node.sh | sudo bash"
    fi
    [ -r /etc/os-release ] || die "cannot read /etc/os-release — this installer supports Debian and Ubuntu only."
    local os_id os_like
    os_id=$( (. /etc/os-release && printf '%s' "${ID:-}") )
    os_like=$( (. /etc/os-release && printf '%s' "${ID_LIKE:-}") )
    case " $os_id $os_like " in
        *" debian "*|*" ubuntu "*) ;;
        *) die "this system is '$os_id' — this installer supports Debian and Ubuntu only." ;;
    esac
    local arch
    arch=$(uname -m)
    [ "$arch" = "x86_64" ] || die "this machine is '$arch' — a Nodus node needs an x86-64 (amd64) machine."
    local flags flag
    flags=$(grep -m 1 '^flags' /proc/cpuinfo || true)
    for flag in avx bmi2 adx; do
        grep -qw "$flag" <<<"$flags" ||
            die "the CPU does not have '$flag'. The node runs a self-test of its EVM at start and refuses to start without AVX, BMI2 and ADX."
    done
    say "System: $os_id, $arch, CPU has AVX, BMI2 and ADX."

    # Existing node? UPDATE when it is a three-process node this script
    # (or install.sh --layout split) installed; stop on anything else.
    local mode="install" u
    local -a seen=()
    if [ "$opt_build_only" -eq 0 ]; then
        command -v systemctl >/dev/null 2>&1 || die "systemctl not found — the node runs as systemd services."
        take_admin_lock
        # A browser entry setup that an earlier run left half done is taken
        # back first (header). --remove-web does its work here and ends.
        if [ "$opt_remove_web" -eq 1 ]; then
            web_remove || exit 1
            exit 0
        fi
        web_recover
        [ ! -e "$ETC_CONF" ] || seen+=("$ETC_CONF exists")
        for u in "${UNITS_ALL[@]}"; do
            if unit_enabled "$u"; then seen+=("$u.service is enabled"); fi
            if unit_busy "$u"; then seen+=("$u.service is $(unit_state "$u")"); fi
        done
        if [ "${#seen[@]}" -gt 0 ]; then
            if unit_enabled nodus; then
                die "this machine runs the older single-service Nodus layout (nodus.service is enabled). This installer only updates the three-service layout (nodus-core, nodus-storage, nodus-witness); see nodus/docs/DEPLOY_RUNBOOK.md \"Three-process node\". Nothing was changed."
            fi
            if unit_busy nodus; then
                die "nodus.service (the older single-service layout) is $(unit_state nodus) on this machine — a mixed state this installer does not touch. Nothing was changed."
            fi
            if [ -f "$ETC_CONF" ] && unit_enabled nodus-core; then
                mode="update"
            else
                die "this machine already has parts of a Nodus node, and not in a state this installer can update ($(IFS=';'; printf '%s' "${seen[*]}")). An update needs /etc/nodus.conf and nodus-core.service enabled. Nothing was changed."
            fi
        fi
    fi
    local want_storage=1 want_witness=1
    if [ "$mode" = "update" ]; then
        unit_enabled nodus-storage || want_storage=0
        unit_enabled nodus-witness || want_witness=0
        if [ "$want_storage" -eq 0 ] && [ "$want_witness" -eq 0 ]; then
            die "nodus-core.service is enabled but neither nodus-storage nor nodus-witness is — not a layout this installer can update. Nothing was changed."
        fi
        say "Found a Nodus node on this machine: it will be UPDATED in place (key, settings and chain data are kept)."
    fi

    local avail_kib avail_gib
    if avail_kib=$(df -Pk /var/lib 2>/dev/null | awk 'NR == 2 { print $4 }') && [ -n "$avail_kib" ]; then
        avail_gib=$((avail_kib / 1024 / 1024))
        if [ "$avail_gib" -lt "$MIN_FREE_GIB" ]; then
            warn "only $avail_gib GiB free under /var/lib. A node needs at least $MIN_FREE_GIB GiB; a storage node needs at least 150 GiB (200 GiB recommended)."
        else
            say "Free disk under /var/lib: $avail_gib GiB."
        fi
    else
        warn "could not read the free disk space under /var/lib."
    fi

    # Questions come from /dev/tty. Find out now, before the long build,
    # whether they can be asked at all.
    if [ "$mode" = "install" ] && [ "$opt_build_only" -eq 0 ] && [ "$opt_yes" -eq 0 ] && ! have_tty; then
        die "no terminal to ask questions on. Run it again with the answers as options: --ip <public IPv4> and --yes (add --open-firewall to open TCP 4004, and TCP 443 for the browser entry, in ufw)."
    fi
    if [ -n "$opt_ip" ] && ! valid_ipv4 "$opt_ip"; then
        die "--ip '$opt_ip' is not an IPv4 address like 203.0.113.10."
    fi

    # --- browser entry: decided before the long build -----------------------
    # Looks and asks; changes nothing. A new node gets the entry unless
    # --no-web or something is in the way; an existing node only after a yes
    # (the question, or --web). Whatever is in the way is told at the end
    # (web_finish).
    WEB_SRC_DIR=$src_dir
    if [ "$opt_build_only" -eq 0 ]; then
        if [ "$mode" = "install" ]; then
            web_decide_new "$opt_web"
        else
            web_decide_existing "$opt_web" "$opt_yes"
            if [ "$WEB_MODE" = "existing" ]; then
                web_fw_decide_existing "$opt_open_fw" "$opt_yes"
            fi
        fi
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
            # The browser entry is not part of the source being up to date: the
            # owner's yes (step 5 of 8.1) is honoured here too.
            web_finish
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
    say "Building Nodus (this takes several minutes). Full log: $log"
    if ! { cmake -S "$src_dir/nodus" -B "$src_dir/nodus/build" -DCMAKE_BUILD_TYPE=Release &&
           cmake --build "$src_dir/nodus/build" -j "$(nproc)" \
               --target nodus-server nodus-core nodus-storage nodus-witness nodus-cli; \
         } >"$log" 2>&1 </dev/null; then
        printf '%s: the build FAILED. Last 40 lines of %s:\n' "$PROG" "$log" >&2
        tail -n 40 "$log" >&2
        exit 1
    fi
    say "Build finished."

    # --- 5. package ----------------------------------------------------------
    say "Packaging the build (nodus/deploy/make-dist.sh)..."
    local dist_dir="$src_dir/dist" dist_out tarball
    mkdir -p "$dist_dir"
    if ! dist_out=$(sh "$src_dir/nodus/deploy/make-dist.sh" "$src_dir/nodus/build" "$dist_dir" 2>&1 </dev/null); then
        printf '%s\n' "$dist_out" >>"$log"
        printf '%s\n' "$dist_out" >&2
        die "packaging failed (the message above is from make-dist.sh)."
    fi
    printf '%s\n' "$dist_out" >>"$log"
    tarball=$(sed -n 's/^make-dist: wrote //p' <<<"$dist_out")
    [ -n "$tarball" ] && [ -f "$tarball" ] || die "make-dist.sh did not report the package it wrote (see $log)."
    say "Package: $tarball"
    local dist_ver
    dist_ver=$(sed -n 's/^make-dist: \(version .*\)$/\1/p' <<<"$dist_out")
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
    [ -x "$pkg_dir/install.sh" ] || die "$pkg_dir/install.sh not found in the package."

    local identity_dir="$IDENTITY_DIR" new_conf=""
    if [ "$mode" = "install" ]; then
        # --- 6. public IP ----------------------------------------------------
        local suggested="" ip=""
        if command -v ip >/dev/null 2>&1; then
            suggested=$(ip -4 route get 1.1.1.1 2>/dev/null |
                        sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n 1 || true)
            valid_ipv4 "$suggested" || suggested=""
        fi
        if [ -n "$opt_ip" ]; then
            ip=$opt_ip
        elif [ "$opt_yes" -eq 1 ]; then
            [ -n "$suggested" ] ||
                die "could not find this server's address. Run again with --ip <public IPv4>."
            if private_ipv4 "$suggested"; then
                die "this server's own address is $suggested, a private address; its public address is probably different. Run again with --ip <public IPv4>."
            fi
            ip=$suggested
        else
            while :; do
                ip=$(ask "This server's public IPv4 address${suggested:+ [$suggested]}: ")
                [ -n "$ip" ] || ip=$suggested
                valid_ipv4 "$ip" && break
                printf '%s: "%s" is not an IPv4 address like 203.0.113.10 — try again.\n' "$PROG" "$ip" >/dev/tty
            done
        fi
        if private_ipv4 "$ip"; then
            warn "$ip is a private or local address. The witnesses must reach this node on TCP 4004 from the internet; with a private address they cannot, unless your router forwards it."
            if [ "$opt_yes" -eq 0 ]; then
                ask_yes_no "Continue with $ip anyway?" || die "stopped. Nothing was installed."
            fi
        fi
        say "Public address: $ip"
        # A certificate cannot be had for a private address: no browser entry.
        WEB_IP=$ip
        if [ "$WEB_MODE" = "new" ] && private_ipv4 "$ip"; then
            WEB_MODE=""
            WEB_BLOCK_TEXT=$(web_private_text "$ip")
        fi

        # --- 7. configuration ------------------------------------------------
        if [ -e "$NETWORK_FILE" ]; then
            say "$NETWORK_FILE already exists — keeping it as it is."
        else
            say "Writing $NETWORK_FILE (the testnet chain id and the seven witnesses)..."
            local tmp i
            tmp=$(mktemp "$NETWORK_FILE.XXXXXX")
            {
                printf '{\n'
                printf '  "v2_genesis_pin": "%s",\n' "$GENESIS_PIN"
                printf '  "persistent_peers": [\n'
                for i in "${!PERSISTENT_PEERS[@]}"; do
                    if [ "$i" -lt $((${#PERSISTENT_PEERS[@]} - 1)) ]; then
                        printf '    "%s",\n' "${PERSISTENT_PEERS[$i]}"
                    else
                        printf '    "%s"\n' "${PERSISTENT_PEERS[$i]}"
                    fi
                done
                printf '  ]\n'
                printf '}\n'
            } >"$tmp"
            chmod 0644 "$tmp"
            mv "$tmp" "$NETWORK_FILE"
        fi
        # /etc/nodus.conf was checked absent above (else: update mode or
        # stop). The file is written next to the package and handed to
        # install.sh with --config: install.sh installs it as /etc/nodus.conf
        # (mode 0600) only after all of its own checks have passed, so a
        # refusal there leaves no /etc/nodus.conf behind to block a rerun.
        say "Preparing the node settings (installed as $ETC_CONF, only readable by root)..."
        new_conf="$dist_dir/nodus.conf"
        # The browser entry line is the last key, in the exact form that
        # conf_strip_ws takes out again.
        local ws_tail=""
        if [ "$WEB_MODE" = "new" ]; then
            ws_tail=$',\n  "ws_port": '"$WEB_PORT"
        fi
        ( umask 077 && : >"$new_conf" )
        chmod 0600 "$new_conf"
        cat >"$new_conf" <<EOF
{
  "bind_ip": "0.0.0.0",
  "external_ip": "$ip",
  "udp_port": 4000,
  "tcp_port": 4001,
  "peer_port": 4002,
  "witness_port": 4004,
  "identity_path": "$IDENTITY_DIR",
  "data_path": "$DATA_DIR",
  "network_file": "$NETWORK_FILE"$ws_tail
}
EOF
        if [ ! -d "$VAR_DIR" ]; then
            install -d -m 0700 -o root -g root "$VAR_DIR"
        fi
        # The journal of the browser entry, written BEFORE install.sh can
        # install the settings that contain the line: a run cut off from here
        # on is taken back by the next one (header).
        if [ "$WEB_MODE" = "new" ]; then
            web_rec_write pending-new
            web_rec_add ws_port
        fi
    else
        identity_dir=$(conf_identity_path)
        [ -n "$identity_dir" ] || identity_dir="$IDENTITY_DIR"
    fi

    # --- 8. clock: checked in step 2b, before the build ----------------------

    # --- 9. firewall (new installs only) ---------------------------------------
    if [ "$mode" = "install" ]; then
        local ufw_active=0
        if command -v ufw >/dev/null 2>&1 && LANGUAGE= LC_ALL=C ufw status 2>/dev/null | grep -q '^Status: active'; then
            ufw_active=1
        fi
        if [ "$ufw_active" -eq 1 ]; then
            # One question for both ports when the browser entry comes with
            # the node (and 443 is not allowed yet); otherwise the question
            # about 4004 alone, as before. Port 443 is opened later, by
            # web_setup, before the certificate is asked for.
            local fw_ask_443=0
            if [ "$WEB_MODE" = "new" ] && ! ufw_allows 443; then fw_ask_443=1; fi
            if [ "$opt_open_fw" -eq 1 ]; then
                say "Firewall: allowing TCP 4004 in ufw..."
                ufw allow 4004/tcp </dev/null
                WEB_FW_OPEN=$fw_ask_443
            elif [ "$fw_ask_443" -eq 1 ] && [ "$opt_yes" -eq 0 ] &&
                 ask_yes_no "The ufw firewall is on. Allow TCP 4004 (other nodes) and TCP 443 (wallets in a browser)?"; then
                ufw allow 4004/tcp </dev/null
                WEB_FW_OPEN=1
            elif [ "$fw_ask_443" -eq 0 ] && [ "$opt_yes" -eq 0 ] && ask_yes_no "The ufw firewall is on. Allow TCP 4004 (the port the witnesses use to reach this node)?"; then
                ufw allow 4004/tcp </dev/null
            else
                say "Firewall: left unchanged. TCP 4004 must be reachable from the internet: sudo ufw allow 4004/tcp"
                if [ "$fw_ask_443" -eq 1 ]; then
                    say "Firewall: TCP 443 must be reachable from the internet for wallets in a browser: sudo ufw allow 443/tcp"
                fi
            fi
        else
            say "Firewall: TCP 4004 must be reachable from the internet. If your provider has a firewall (a cloud security group, for example), open TCP 4004 there."
            # ufw is not in use: look (read-only) for another host firewall on
            # this machine that drops incoming traffic. Nothing is changed.
            local fw_found
            fw_found=$(fw_blockers)
            if [ -n "$fw_found" ]; then
                while IFS= read -r fw_line; do
                    warn "host firewall found: $fw_line. It does not appear to allow TCP 4004, the port the witnesses use to reach this node; the node's other ports in its config (UDP 4000, TCP 4001 and 4002) were not checked and may need the same. This script does not change nftables or iptables rules. Add accepting rules yourself, for example for nftables: nft add rule inet filter input tcp dport 4004 accept (and make it permanent in /etc/nftables.conf), or for iptables: iptables -I INPUT -p tcp --dport 4004 -j ACCEPT."
                done <<<"$fw_found"
            fi
            # The same look for 443 when the browser entry comes with the node.
            if [ "$WEB_MODE" = "new" ]; then web_fw_hint_443; fi
        fi
    fi

    # --- 10. install / update ------------------------------------------------
    local -a install_args=(--layout split)
    [ -z "$new_conf" ] || install_args+=(--config "$new_conf")
    [ "$want_storage" -eq 1 ] || install_args+=(--no-storage)
    [ "$want_witness" -eq 1 ] || install_args+=(--no-witness)
    say "Installing the node: $pkg_dir/install.sh ${install_args[*]}"
    if ! "$pkg_dir/install.sh" "${install_args[@]}" </dev/null; then
        die "install.sh stopped (its message is above). Nothing more was done."
    fi

    local tmpm
    tmpm=$(mktemp "$COMMIT_FILE.XXXXXX")
    printf '%s\n' "$new_commit" >"$tmpm"
    chmod 0644 "$tmpm"
    mv "$tmpm" "$COMMIT_FILE"

    # --- 11. the node's identity and state ----------------------------------
    # install.sh already waited for core to write the identity files; this
    # bounded wait only covers a slow file system (progress: the file).
    local n=0
    while [ ! -f "$identity_dir/nodus.pk" ] && [ "$n" -lt 30 ]; do
        sleep 2
        n=$((n + 1))
    done
    if [ -f "$identity_dir/nodus.pk" ]; then
        say "This node's identity:"
        nodus-cli -i "$identity_dir" whoami </dev/null || warn "nodus-cli whoami failed."
    else
        warn "$identity_dir/nodus.pk did not appear — see: journalctl -u nodus-core -n 50"
    fi
    say "Services:"
    for u in "${SPLIT_UNITS[@]}"; do
        if unit_enabled "$u"; then
            say "  $u: $(unit_state "$u")"
        fi
    done

    # --- 11b. browser entry ---------------------------------------------------
    # After the node itself: its setup (new node: Caddy, nodus-web, the
    # certificate; existing node after a yes: the settings too), or the reason
    # it was left out, or a look at nodus-web (step 8). Never fails the run.
    web_finish

    # --- 12. what next -------------------------------------------------------
    echo
    if [ "$mode" = "update" ]; then
        say "Update done: ${old_commit:-<not recorded>} -> $new_commit"
        say "The node keeps its key, its settings and its chain data."
        say "Its state on one screen: sudo nodus-cli status"
        say "Logs: journalctl -u nodus-witness -f"
        exit 0
    fi
    cat <<EOF
The Nodus node is installed (commit $new_commit).

It now downloads the whole chain. This takes a while. To watch it:
  sudo nodus-cli status
It shows the whole node on one screen; under "Chain", "behind by" is how
many blocks it still lacks against the network (OK at 2 or less).

When it says OK there, register the node:
  1. Open https://connect.nodusnetwork.io with the wallet that will own it.
  2. Go to More -> Nodus -> "Become a storage node" (bond 100,000 NODUS)
     or "Become a witness" (bond 2,000,000 NODUS or more).
  3. Run the one command it shows on THIS machine, and paste the answer
     back into the page.

Do not turn on pruning yet:
  https://wiki.nodusnetwork.io/network.html#storage-node

Back up $identity_dir — it is this node's identity; a lost key
cannot be replaced.

Logs: journalctl -u nodus-witness -f
EOF
}

{ main "$@"; }
