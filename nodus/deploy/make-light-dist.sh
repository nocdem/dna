#!/bin/sh
# make-light-dist.sh — build the `nodus-light` installer tarball for the light
# storage node on Linux from an EXISTING build directory (the counterpart of
# make-dist.sh for the full node).
#
# Usage:
#   nodus/deploy/make-light-dist.sh <build-dir> [<out-dir>]
#
# Produces <out-dir>/nodus-light-<NODUS_VERSION_STRING>-linux-<uname -m>.tar.gz
# (out-dir defaults to the current directory) holding one top-level directory
# of the same name with:
#   nodus-light nodus-light-storage nodus-light-storage.service
#   install-light.sh README VERSION SHA256SUMS
#
# Refuses (nothing written) when: nodus-light is missing or not executable
# or does not run (`-h` must exit 0); the version in
# nodus/include/nodus/nodus_types.h is malformed or its MAJOR/MINOR/PATCH
# disagree with NODUS_VERSION_STRING; the build directory was not configured
# from this source tree, was made with a sanitizer, or its CMAKE_BUILD_TYPE is
# not exactly Release; the program is OLDER than a git-tracked source file under
# nodus/ or shared/ (C, C++, assembler, headers, CMake; a stale build — nodus-light prints no version, so its age is the
# only evidence that it was built from this source); the git tree has
# uncommitted or untracked changes under nodus/ or shared/ (both are compiled
# into the program); git cannot be asked at all; the output file exists.
#
# Staged files get explicit modes — 0755 for the directory, the program, the
# helper and install-light.sh, 0644 for everything else — whatever the umask.
# Every payload file is named explicitly: nothing is globbed from
# nodus/deploy/, so no other file there can enter the tarball. The archive is
# deterministic (sorted names, numeric root owner, the last commit's mtime,
# gzip without a timestamp).
#
# The only binary this script executes is nodus-light, with `-h` (it prints its
# usage and exits before any init).

set -eu

PROG="make-light-dist"
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
NODUS_DIR=$(cd "$SCRIPT_DIR/.." && pwd)
TYPES_H="$NODUS_DIR/include/nodus/nodus_types.h"

die() {
    echo "$PROG: $*" >&2
    exit 1
}

if [ $# -lt 1 ] || [ $# -gt 2 ]; then
    echo "Usage: $0 <build-dir> [<out-dir>]" >&2
    exit 1
fi
[ -d "$1" ] || die "build directory $1 does not exist"
BUILD_DIR=$(cd "$1" && pwd)
OUT_DIR=${2:-.}
[ -d "$OUT_DIR" ] || die "output directory $OUT_DIR does not exist"
OUT_DIR=$(cd "$OUT_DIR" && pwd)

# --- version: read from the header, never typed by hand -----------------
[ -f "$TYPES_H" ] || die "$TYPES_H not found"
hdr_define() {
    sed -n "s/^#define $1[[:space:]][[:space:]]*\\(.*[^[:space:]]\\)[[:space:]]*\$/\\1/p" "$TYPES_H"
}
VER=$(hdr_define NODUS_VERSION_STRING | tr -d '"')
V_MAJ=$(hdr_define NODUS_VERSION_MAJOR)
V_MIN=$(hdr_define NODUS_VERSION_MINOR)
V_PAT=$(hdr_define NODUS_VERSION_PATCH)
[ "$(printf '%s\n' "$VER" | grep -c '^[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*$')" = 1 ] ||
    die "NODUS_VERSION_STRING in $TYPES_H is not of the form X.Y.Z: '$VER'"
[ "$V_MAJ.$V_MIN.$V_PAT" = "$VER" ] ||
    die "$TYPES_H disagrees with itself: MAJOR.MINOR.PATCH = $V_MAJ.$V_MIN.$V_PAT, NODUS_VERSION_STRING = $VER"

ARCH=$(uname -m)
NAME="nodus-light-$VER-linux-$ARCH"
TARBALL="$OUT_DIR/$NAME.tar.gz"
[ ! -e "$TARBALL" ] || die "$TARBALL already exists — remove it first (a published artefact is never replaced in place)"

# --- the build: this source tree, no sanitizer, Release -----------------
CACHE="$BUILD_DIR/CMakeCache.txt"
[ -f "$CACHE" ] || die "$CACHE not found — $BUILD_DIR is not a configured CMake build directory"
HOME_DIR=$(sed -n 's/^CMAKE_HOME_DIRECTORY:[A-Z]*=//p' "$CACHE")
[ -n "$HOME_DIR" ] && [ -d "$HOME_DIR" ] &&
    [ "$(cd "$HOME_DIR" && pwd -P)" = "$(cd "$NODUS_DIR" && pwd -P)" ] ||
    die "$CACHE was configured from '$HOME_DIR', not from this source tree ($NODUS_DIR)"
# Only the settings (KEY:TYPE=VALUE) count: the // and # lines are help texts,
# and an option's help text may name -fsanitize in a clean build.
if grep -v -e '^//' -e '^#' "$CACHE" | grep -q -- '-fsanitize'; then
    die "$CACHE carries -fsanitize — a sanitizer (debug) build is not packaged"
fi
BUILD_TYPE=$(sed -n 's/^CMAKE_BUILD_TYPE:[A-Z]*=//p' "$CACHE")
[ "$BUILD_TYPE" = Release ] ||
    die "$CACHE has CMAKE_BUILD_TYPE='$BUILD_TYPE' — only a Release build is packaged (configure with -DCMAKE_BUILD_TYPE=Release)"

# --- the program: present and runs ---------------------------------------
PROGRAM="$BUILD_DIR/nodus-light"
[ -f "$PROGRAM" ] && [ -x "$PROGRAM" ] ||
    die "$PROGRAM is missing or not executable — build it: cmake --build $BUILD_DIR --target nodus-light"
"$PROGRAM" -h >/dev/null 2>&1 ||
    die "$PROGRAM -h did not exit 0 — the program does not run on this machine"

for u in nodus-light-storage nodus-light-storage.service install-light.sh README-light-dist.md; do
    [ -f "$SCRIPT_DIR/$u" ] || die "$SCRIPT_DIR/$u not found"
done

# --- provenance for VERSION ---------------------------------------------
# nodus/ and shared/ are both compiled into the program: a change in either,
# committed or not, must be in the commit VERSION names. When git cannot be
# asked, neither the commit nor a clean tree can be verified: refuse.
NOPROV="— refusing: without the commit and the clean-tree check the tarball's provenance (which source the program was built from) cannot be verified"
REPO=$(git -C "$NODUS_DIR" rev-parse --show-toplevel 2>/dev/null) ||
    die "git cannot be asked about $NODUS_DIR (git missing, or not a git checkout) $NOPROV"
COMMIT=$(git -C "$REPO" rev-parse HEAD 2>/dev/null) ||
    die "git rev-parse HEAD failed in $REPO $NOPROV"
STATUS=$(git -C "$REPO" status --porcelain -- nodus shared 2>/dev/null) ||
    die "git status failed in $REPO $NOPROV"
[ -z "$STATUS" ] ||
    die "uncommitted or untracked changes under nodus/ or shared/ in $REPO — commit or remove them first; VERSION must name the source the program was built from:
$STATUS"
TREE="clean"
MTIME=$(git -C "$REPO" log -1 --format=%ct 2>/dev/null) ||
    die "git log failed in $REPO (the archive's mtime is the last commit's) $NOPROV"

# The program must not be older than the source it names: nodus-light prints no
# version, so its age against the tracked source files (C, C++, assembler,
# headers, CMake) is the only evidence that this build is of this commit.
STAGE_ROOT=$(mktemp -d)
TMP_TAR=""
trap 'rm -rf "${STAGE_ROOT:?}"; [ -z "$TMP_TAR" ] || rm -f "${TMP_TAR:?}"' EXIT
NOAGE="the age of $PROGRAM could not be compared with the source files $NOPROV"
(cd "$REPO" && git ls-files -z -- nodus shared) > "$STAGE_ROOT/tracked" || die "$NOAGE"
[ -s "$STAGE_ROOT/tracked" ] || die "$NOAGE"
NEWER=$(cd "$REPO" && xargs -0 -r sh -c 'prog=$1; shift; find "$@" -maxdepth 0 -newer "$prog"' sh "$PROGRAM" \
        < "$STAGE_ROOT/tracked") || die "$NOAGE"
rm -f "${STAGE_ROOT:?}/tracked"
NEWER=$(printf '%s\n' "$NEWER" | grep -E '\.(c|cc|cpp|h|hpp|inc|macros|s|S|cmake)$|CMakeLists\.txt$' | head -n 3 || true)
[ -z "$NEWER" ] ||
    die "$PROGRAM is older than the source (for example $(printf '%s\n' "$NEWER" | head -n 1)) — rebuild it before packaging"

# --- stage ---------------------------------------------------------------
STAGE="$STAGE_ROOT/$NAME"
mkdir "$STAGE"
chmod 0755 "$STAGE"

install -m 0755 "$PROGRAM" "$STAGE/nodus-light"
install -m 0755 "$SCRIPT_DIR/nodus-light-storage" "$STAGE/nodus-light-storage"
install -m 0644 "$SCRIPT_DIR/nodus-light-storage.service" "$STAGE/nodus-light-storage.service"
install -m 0755 "$SCRIPT_DIR/install-light.sh" "$STAGE/install-light.sh"
install -m 0644 "$SCRIPT_DIR/README-light-dist.md" "$STAGE/README"
{
    echo "nodus-light $VER"
    echo "arch $ARCH"
    echo "commit $COMMIT"
    echo "tree $TREE"
    echo "build_type ${BUILD_TYPE:-<unset>}"
} > "$STAGE/VERSION"
chmod 0644 "$STAGE/VERSION"

PAYLOAD="nodus-light nodus-light-storage nodus-light-storage.service install-light.sh README VERSION"
# shellcheck disable=SC2086
(cd "$STAGE" && sha256sum $PAYLOAD > SHA256SUMS)
chmod 0644 "$STAGE/SHA256SUMS"

# The temporary file is made by mktemp in the output directory (same
# filesystem, so the final mv is a rename); mktemp creates it 0600.
TMP_TAR=$(mktemp "$OUT_DIR/.$NAME.tar.gz.XXXXXX")
tar -C "$STAGE_ROOT" --sort=name --owner=0 --group=0 --numeric-owner \
    --mtime="@$MTIME" -cf - "$NAME" | gzip -n -9 > "$TMP_TAR"
chmod 0644 "$TMP_TAR"
mv -f "$TMP_TAR" "$TARBALL"
TMP_TAR=""

echo "$PROG: wrote $TARBALL"
echo "$PROG: version $VER, commit $COMMIT, tree $TREE"
(cd "$OUT_DIR" && sha256sum "$NAME.tar.gz")
