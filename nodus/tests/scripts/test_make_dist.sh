#!/bin/bash
# test_make_dist.sh — the two package builders, nodus/deploy/make-dist.sh (full
# node) and nodus/deploy/make-light-dist.sh (light storage node).
#
# Usage: test_make_dist.sh <nodus/deploy directory> <CMakeCache.txt of a real build>
#
# What it proves, for both builders:
#   - a Release build without a sanitizer is packaged, also when a HELP TEXT in
#     CMakeCache.txt names -fsanitize. The help texts (the lines that begin with
#     //) are taken from the real cache of the build this test runs in, plus one
#     fixed line, so a new option's wording cannot break the packaging unseen
#     (2026-12-25: the help text of NODUS_LS_TSAN did, for every install and
#     update made with website/install-node.sh);
#   - the archive holds exactly the files listed in this test, SHA256SUMS names
#     and verifies them, and VERSION names the commit;
#   - refused, nothing written: a cache whose compiler flags carry -fsanitize,
#     a build type other than Release, an uncommitted change under nodus/.
#   For the light builder also: a program older than a tracked source file, and
#   a build directory configured from another source tree.
#
# What it requires: bash, git, coreutils, tar, gzip. No root, no network, no
# build: the programs are small shell scripts that print a version banner, in a
# temporary git repository that holds the real deploy files.
# No compile flags, no STAGEF_* / NODUS_FAULT_* environment.
#
# What it leaves behind: nothing — one mktemp -d directory, removed on exit.
#
# How it can lie: the programs are fakes, so whether the real ones run is not
# seen here; that the real cache's settings are clean in a plain Release build
# is shown only by a real packaging run.

set -u

DEPLOY=${1:-}
REAL_CACHE=${2:-}
[ -n "$DEPLOY" ] && [ -f "$DEPLOY/make-dist.sh" ] && [ -f "$DEPLOY/make-light-dist.sh" ] &&
    [ -n "$REAL_CACHE" ] && [ -f "$REAL_CACHE" ] || {
    echo "usage: $0 <nodus/deploy directory> <CMakeCache.txt>" >&2
    exit 2
}
DEPLOY=$(readlink -f "$DEPLOY")
REAL_CACHE=$(readlink -f "$REAL_CACHE")

WORK=$(mktemp -d)
trap 'rm -rf "${WORK:?}"' EXIT
FAILS=0
OUT=""
fail() {
    echo "FAIL: $CASE: $*" >&2
    printf '%s\n' "$OUT" | sed 's/^/    /' >&2
    FAILS=$((FAILS + 1))
}

REPO="$WORK/repo"
BUILD="$REPO/nodus/build"
mkdir -p "$REPO/nodus/deploy" "$REPO/nodus/include/nodus" "$REPO/shared" "$BUILD"
cp "$DEPLOY"/* "$REPO/nodus/deploy/" || exit 2
cat > "$REPO/nodus/include/nodus/nodus_types.h" <<'H'
#define NODUS_VERSION_MAJOR 9
#define NODUS_VERSION_MINOR 8
#define NODUS_VERSION_PATCH 7
#define NODUS_VERSION_STRING "9.8.7"
H
echo 'int shared_source;' > "$REPO/shared/a.c"
echo '/nodus/build/' > "$REPO/.gitignore"
git_t() {
    git -C "$REPO" -c user.name=test -c user.email=test@localhost -c commit.gpgsign=false "$@"
}
git_t init -q . && git_t add -A && git_t commit -q -m test || {
    echo "cannot make the test repository" >&2
    exit 2
}
COMMIT=$(git_t rev-parse HEAD)

FULL_BINARIES=$(sed -n 's/^BINARIES="\(.*\)"$/\1/p' "$DEPLOY/make-dist.sh")
[ -n "$FULL_BINARIES" ] || { echo "make-dist.sh names no BINARIES" >&2; exit 2; }
for b in $FULL_BINARIES nodus-light; do
    printf '#!/bin/sh\necho "Test %s v9.8.7" >&2\nexit 0\n' "$b" > "$BUILD/$b"
    chmod 0755 "$BUILD/$b"
done

# cache BUILD_TYPE C_FLAGS [HOME_DIRECTORY] — the help texts of the real cache
# with settings of our own.
cache() {
    {
        echo '# This is the CMakeCache file.'
        grep '^//' "$REAL_CACHE"
        echo '//an option whose help text names -fsanitize=thread'
        echo "CMAKE_BUILD_TYPE:STRING=$1"
        echo "CMAKE_C_FLAGS:STRING=$2"
        echo "CMAKE_HOME_DIRECTORY:INTERNAL=${3:-$REPO/nodus}"
    } > "$BUILD/CMakeCache.txt"
}

N=0
run() {   # run SCRIPT — a fresh output directory each time; sets OUT, RC, DIST
    N=$((N + 1))
    DIST="$WORK/out$N"
    mkdir "$DIST"
    OUT=$(sh "$REPO/nodus/deploy/$1" "$BUILD" "$DIST" 2>&1)
    RC=$?
}
refused() {   # refused TEXT
    [ "$RC" -ne 0 ] || fail "it was packaged"
    case "$OUT" in *"$1"*) ;; *) fail "the message lacks: $1" ;; esac
    [ -z "$(ls -A "$DIST")" ] || fail "something was written: $(ls -A "$DIST")"
}

for s in make-dist.sh make-light-dist.sh; do
    CASE="$s: a clean Release build is packaged although a help text names -fsanitize"
    cache Release "-O2"
    run "$s"
    tarball=$(printf '%s\n' "$OUT" | sed -n "s/^${s%.sh}: wrote //p")
    if [ "$RC" -ne 0 ]; then
        fail "refused (exit $RC)"
    elif [ ! -f "$tarball" ]; then
        fail "no 'wrote <file>' line"
    else
        mkdir "$DIST/x" && tar -xzf "$tarball" -C "$DIST/x"
        top=$(ls "$DIST/x")
        (cd "$DIST/x/$top" && sha256sum -c --strict --quiet SHA256SUMS) || fail "SHA256SUMS does not verify"
        case "$s" in
            make-dist.sh) want="nodus-server nodus-core nodus-storage nodus-witness nodus-cli nodus.service nodus-core.service nodus-storage.service nodus-witness.service install.sh README VERSION" ;;
            *) want="nodus-light nodus-light-storage nodus-light-storage.service install-light.sh README VERSION" ;;
        esac
        # shellcheck disable=SC2086
        want=$(printf '%s\n' $want | sort)
        listed=$(awk '{ print $2 }' "$DIST/x/$top/SHA256SUMS" | sort)
        found=$(cd "$DIST/x/$top" && ls | grep -v -x SHA256SUMS | sort)
        [ "$found" = "$want" ] || fail "the archive holds: $(printf '%s ' $found)"
        [ "$listed" = "$want" ] || fail "SHA256SUMS names: $(printf '%s ' $listed)"
        grep -q -x "commit $COMMIT" "$DIST/x/$top/VERSION" || fail "VERSION does not name the commit"
    fi

    CASE="$s: a sanitizer build is refused"
    cache Release "-O2 -fsanitize=address"
    run "$s"
    refused "carries -fsanitize"

    CASE="$s: a Debug build is refused"
    cache Debug ""
    run "$s"
    refused "only a Release build is packaged"

    CASE="$s: an uncommitted change under nodus/ is refused"
    cache Release "-O2"
    echo 'x' > "$REPO/nodus/extra"
    run "$s"
    refused "uncommitted or untracked changes"
    git_t clean -q -f nodus/extra
done

CASE="make-light-dist.sh: a program older than a tracked source file is refused"
cache Release "-O2"
touch -d '2001-01-01' "$BUILD/nodus-light"
run make-light-dist.sh
refused "is older than the source"
touch "$BUILD/nodus-light"

CASE="make-light-dist.sh: a program older than an assembler file is refused"
echo '.text' > "$REPO/shared/b.s"
git_t add -A && git_t commit -q -m asm
touch -d '2001-01-02' "$REPO"/shared/a.c "$REPO"/nodus/deploy/* "$REPO"/nodus/include/nodus/*
touch -d '2001-01-03' "$BUILD/nodus-light"
run make-light-dist.sh
refused "shared/b.s"
touch "$BUILD/nodus-light"

CASE="make-light-dist.sh: a build of another source tree is refused"
mkdir "$WORK/other"
cache Release "-O2" "$WORK/other"
run make-light-dist.sh
refused "not from this source tree"

if [ "$FAILS" -ne 0 ]; then
    echo "test_make_dist: $FAILS check(s) FAILED" >&2
    exit 1
fi
echo "test_make_dist: all checks passed"
exit 0
