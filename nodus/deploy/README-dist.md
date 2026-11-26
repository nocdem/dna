# Nodus installer tarball

Built by `nodus/deploy/make-dist.sh` from one build directory. Contents:

| File | What |
|---|---|
| `nodus-server` | combined server (`nodus.service`) — kept for rollback |
| `nodus-core`, `nodus-storage`, `nodus-witness` | the three-process node |
| `nodus-cli` | command-line client |
| `nodus.service`, `nodus-core.service`, `nodus-storage.service`, `nodus-witness.service` | systemd units |
| `install.sh` | the installer |
| `README` | this installer guide |
| `VERSION` | nodus version, arch, source commit, build type |
| `SHA256SUMS` | SHA-256 of every file above |

No config, no identity and no address of any node is in this tarball.
`/etc/nodus.conf` must exist, or be given with `--config <file>`.

## Install

```
sha256sum -c SHA256SUMS            # install.sh checks it again before anything
sudo ./install.sh --layout combined --dry-run     # print the plan
sudo ./install.sh --layout combined               # nodus.service
sudo ./install.sh --layout split                  # first split install: all three; existing split: keep enabled packages
sudo ./install.sh --layout split --no-witness     # core + storage
sudo ./install.sh --layout split --no-storage     # core + witness
```

On a remote host run it inside `tmux` (or `screen`): an SSH drop interrupts it,
and the rollback commands it prints on Ctrl-C / SIGTERM / SIGHUP would go to a
terminal that is gone.

Options: `--prefix DIR` (default `/usr/local/bin`; the units' `ExecStart=` follows
it; not under `/home`, `/root`, `/tmp`, `/var/tmp` or `/run/user` — the units run
with `ProtectHome=true` and `PrivateTmp=true`), `--config FILE` (installed as
`/etc/nodus.conf` only when that file does not exist), `--allow-downgrade` (see
below), `--dry-run` (no change; root is not required, but the config must be
readable — `/etc/nodus.conf` as this installer writes it is mode 0600, so use `sudo`).

`deploy/build-nodus.sh` and `tools/nodus-update.sh` install to `/usr/local/bin`
only. A host installed with another `--prefix` must keep using `install.sh` for
every update — those two would put the new binaries where the units do not look.

Before staging binaries/configuration or changing units, the installer checks the
conditions below. A real run first checks arguments, payload and host binary
compatibility, then root/systemctl availability, and acquires the exclusive
`/run/lock/nodus-admin.lock` before reading configuration and unit state. It may
create that root-owned 0600 lock file even if a later check refuses installation;
the held lock is released on process exit. `--dry-run` skips lock acquisition,
so its state observations do not reserve the host for a later install.

The installer refuses when:
- the arguments are wrong: no `--layout`, `--no-storage` / `--no-witness` with
  `--layout combined`, both of them together, a `--config` that is not a file;
- `readlink -m` does not work on this host (GNU coreutils needed — the symlink
  check below depends on it);
- `--prefix` is not a plain absolute path, or lies under `/home`, `/root`,
  `/run/user`, `/tmp` or `/var/tmp` (as typed or with symlinks resolved);
- the payload checksum fails, or `SHA256SUMS` lists an unexpected file or misses one;
- the package is malformed: `VERSION` has no `nodus X.Y.Z` line (checked with the
  payload), or the four units do not carry one shared `ReadWritePaths=` line (checked
  with the config);
- `VERSION`'s arch is not this host's `uname -m`, `timeout` (coreutils) is missing, or
  any packaged binary does not run here (`<binary> -h` must exit 0 and print this
  package's version — a missing shared library or too old a glibc stops it before any
  unit is touched);
- it is not run as root (except `--dry-run`), or `systemctl` is missing;
- `/etc/nodus.conf` does not exist and no `--config` is given, or `--config`
  differs from an existing `/etc/nodus.conf`, or the config cannot be read;
- the config has `identity_path` or `data_path` twice or not as a non-empty string,
  or either path is not a plain absolute path or lies under `/home`, `/root`,
  `/run/user`, `/tmp`, `/var/tmp`; or the config sets `"witness_external": true` /
  `"storage_external": true`; or either path lies outside the units'
  `ReadWritePaths=/var/lib/nodus` (a line break between a key, its colon and its
  value hides neither the key nor a second copy of it);
- `--layout split` and the config has no `identity_path`;
- `nodus-debug.service` (a `build-nodus.sh --debug` build on the same config and
  data directory) is enabled or running;
- a systemd drop-in exists that applies to a nodus unit: `*.conf` in
  `<unit>.service.d/`, `nodus-.service.d/` (shared by `nodus-core`, `nodus-storage`,
  `nodus-witness`) or `service.d/` (every service), under `/etc/systemd/system`,
  `/run/systemd/system`, `/lib/systemd/system` or `/usr/lib/systemd/system`;
- the installed nodus (in the prefix, or named by an installed unit's
  `ExecStart=`) is NEWER than this package, or its version cannot be read —
  unless `--allow-downgrade` is given;
- both layouts are enabled (`nodus` and a split unit), or `nodus-storage` /
  `nodus-witness` is enabled without `nodus-core`;
- an existing split host has only core enabled, with no explicit package choice;
- combined is requested on a split host with storage or witness removed: add the
  missing package first with `nodus-cli package add storage` and/or
  `nodus-cli package add witness` as the refusal message directs;
- a split service is enabled but not asked for (it never removes one);
- `nodus.addr_seq` exists both in the identity and the data directory.

It copies every binary and unit next to its destination as `<name>.new` while the
node still runs, then stops the units and renames all of them into place. It
starts `nodus-core` first, waits (bounded) for its identity files, then storage,
then witness, and prints each unit's final state.

One package check runs later, while staging: each unit must have exactly one
`ExecStart=/usr/local/bin/` line (the `--prefix` rewrite needs it). If it fails before
any unit is stopped (that check, or a full disk while copying, say), the
running node is untouched: the `.new` files are removed and the message names only
what the run created (an installed `/etc/nodus.conf`, new directories) — no
rollback is needed. After a unit was stopped it prints the commands below. If the
rename itself is interrupted, the binaries in the prefix may be a mix of old and new:
run the same `install.sh` again with the same arguments to complete the swap.

**Going back to an older release.** Hard forks are height-activated
(`nodus/docs/DEPLOY_RUNBOOK.md` §2.2): once this chain has voted a hard fork, a
release older than the binary that introduced it stops following the chain.
`--allow-downgrade` exists for going back to a release that still carries every
hard fork voted on the chain — check §2.2's "Live hard forks" table first.

## Back to the combined server

Use `install.sh --layout combined` so the installer checks the enabled package
set before switching units. The combined server runs both storage and witness.
If either package was removed from a split host, first restore it through
`nodus-cli package add storage` and/or `nodus-cli package add witness`, as the
installer directs. Do not bypass that package check by directly disabling the
split units and enabling `nodus.service`.

`install.sh` installs the binaries from its package. For a layout-only switch,
use the same release currently installed. To install an older release, run that
release's `install.sh --layout combined --allow-downgrade`, under the hard-fork
rule above and the same package precondition. Full procedure:
`nodus/docs/DEPLOY_RUNBOOK.md`, "tar.gz installer".
