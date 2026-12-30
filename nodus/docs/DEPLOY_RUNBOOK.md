# Nodus Deploy Runbook

Operational procedures for deploying, verifying and rolling back Nodus nodes.

> **2026-07-28 — this file was rewritten after an audit.** The previous Appendix B
> described a `.deb` / APT / multi-operator process that **has never existed in this
> repository**: there is no `debian/` directory, nothing produces a `.deb`, the path
> `/var/cache/nodus/` appeared nowhere else in the tree, nothing ever created
> `/var/lib/nodus/snapshots/`, the cross-referenced "multi-tx block refactor design
> doc §6.5 (15-trigger list)" does not exist, and this is a single-operator project —
> there is no Signal bridge, no coordinator, no phone tree. `nodus-server --version`
> was also instructed but that flag does not exist. All of it was invented prose,
> committed 2026-04-14 (`b5a07213`), never executed, and therefore never caught.
> What survived the audit is kept below and marked; everything else is rewritten
> against what the code and the deploy method actually do. **Where a value cannot be
> determined from this repository it is written as a step to VERIFY on the node, not
> as an assumed value.**

---

## 0. How Nodus is actually deployed

Deployment is **`git pull` + `make` on each node**. There is no package and no artifact
registry; a tar.gz installer can be BUILT (component split S7, "tar.gz installer" below)
but it is not the deploy method of the live cluster, and where a tarball is published and
how it is signed is not decided. Consequently **rollback is also a git operation** — check out
the previous commit and rebuild. Record the commit you are rolling back *to* before
you start; after the fact it is guesswork.

**Host CPU requirement (EVM-capable builds, Nodus EVM red-team 1 F2):** an x86-64 witness host
must have **AVX + BMI2 + ADX** (Intel Broadwell 2014+, AMD Zen 2017+; check
`grep -wo -e avx -e bmi2 -e adx /proc/cpuinfo | sort -u` shows all three) — the bn254
library mcl refuses to initialise without them (`shared/evm/third_party/mcl/PINNED.md`), and
`nodus_witness_init` runs the EVM precompile self-test on every start and REFUSES TO START,
naming the missing capability, before any vote. Verify it on every host BEFORE rolling out a
binary built with `NODUS_EVM_ENABLED`. (No OpenSSL version requirement comes from the EVM: the
SHA-256 / RIPEMD-160 precompiles use vendored, pinned code — blst and trezor-crypto,
`shared/evm/third_party/{blst,ripemd160}/PINNED.md` — not the host's libcrypto.)

**Host build requirement (EVM-capable builds, Nodus EVM red-team 1 D2):** GMP 6.3.0 is vendored
as its signed upstream tarball and built from it on the host, so every host that builds
nodus with `NODUS_EVM_ENABLED` needs **`m4`** (GMP's configure stops with "No usable m4 in
$PATH" without it — `gmp-6.3.0/configure:25644`) and **`xz`** (`tar -xJf`,
`shared/evm/Makefile:321`), plus `sha256sum` (the tarball hash is checked before
extraction, `:320`) and **`xxd`** (it embeds the KZG trusted setup into the build;
`nodus/CMakeLists.txt` stops with "xxd is required to embed the KZG trusted setup"
without it, as `shared/evm/Makefile:282` needs it too). Install them before the first
`git pull && make` of such a build: `apt install m4 xz-utils xxd`.

Deploy is **ORCHESTRATOR/operator-only and always requires explicit permission.**
One node at a time for a rolling deploy; all nodes at once for a stop-all.

### Choosing rolling vs stop-all

**Current chain policy:** the final pre-testnet wipe was September 30, 2026;
there are no further testnet wipes. Consensus changes use height-activated
hard forks: ship the rule inert, upgrade every node in the observed deployment,
then vote the activation height (§2.2). See
[Kurultay #27 item 9](../../docs/plans/decisions/2026-10-20-kurultay-27-summary.md)
and the [superseded September 26 wipe clause](../../docs/plans/decisions/2026-09-26-keyless-service-pools-and-no-wipe.md).
A supported schema migration preserves the chain; a schema number alone does
not select a wipe or stop-all. Use stop-all only for a specifically documented
cutover, preserving chain data. Old chain-birth/wipe recipes below are historical.
Node counts in dated hard-fork rows describe those recorded rollouts; a new
rollout must cover every node in the observed current deployment.

| Change | Deploy mode |
|---|---|
| A consensus validity change (verify/admission rules, fee gates, consensus checks) | Height-activated hard fork under §2.2; deploy the inert rule everywhere before activation. No fresh chain. |
| `state_root` / consensus wire change, or a supported DB schema migration | Consensus changes follow the height-activated upgrade procedure; supported schema migrations use the documented backup/upgrade path (§4.1). No chain wipe. |
| A specifically documented transport/process cutover requiring all nodes stopped | Follow that cutover’s stop-all procedure without replacing the chain (for example §2.3). A new genesis/fresh chain is not an ordinary upgrade. |
| A **height-activated** rule that is inert until a chain-config vote turns it on (HF-1 gas price, nodus 0.19.80; HF-2 param 7; HF-3 param 8; HF-4 param 9 — the rule-set generation switch, nodus 0.23.10) | **Rolling** binary upgrade (the rule is byte-identical to the old binary while no row exists) — then the vote, ONLY after 7/7 run the new binary. §2.2 |
| HF-5 Nodus EVM (nodus 0.24.1 — 0.24.0 was never deployed and votes a different D; param 14 `EVM_ACTIVE`, rule-set generation 3) — a release that also migrates the witness DB to schema **S17** at its first open | **Rolling**, one node at a time, but every node through **§4.1** (stop it, copy its data directory, only then start the new binary — the previous binary cannot open an S17 database). The `EVM_ACTIVE` vote is a §2.2 procedure, ONLY after 7/7 run the new binary |
| HF-6 validator owner/node roles + storage (nodus 0.26.0; param 18 `RULESET_GEN_ROLES`, rule-set generation 4 — in force since 176100) — a binary that carries witness schema **S18** (the `v2_validator_roles` table the generation-4 edge requires) | **Rolling**, one node at a time, every node through **§4.1** as for HF-5 (S18 is a schema migration). The `RULESET_GEN_ROLES` vote is a §2.2 procedure, ONLY after 7/7 run the new binary, their startup D4 lines are identical and `chain_config_history` on 7/7 holds no param-16 row; **param 16 is never proposed** (an old binary accepts it, a new one refuses it — a split; a committed one blocks HF-6 for good) |
| HF-7 the roots generation (nodus 0.26.17; param 22 `RULESET_GEN_ROOTS`, rule-set generation 5 — **in force since 282684**, voted in 281957) — a binary that carries witness schema **S19** (`v2_replay` + `v2_domain_heads.last_upd_hash`; the generation-5 edge refuses any other schema) | Expected: **Rolling**, one node at a time, every node through **§4.1** as for HF-5 / HF-6 (S19 is a schema migration). The `RULESET_GEN_ROOTS` vote is a §2.2 procedure, ONLY after 7/7 run the new binary and their D5 startup lines are identical: `HF-7 rule-set generation 5 vote D5 0x6f4c60640dd57094 (param 22 RULESET_GEN_ROOTS, switch spec v1), built from git commit …` (printed after the HF-6 D4 line by `nodus_witness.c`; an EVM-enabled build re-derives D5 at start and refuses to start on a mismatch) |
| HF-9 the keyed-trie generation (rule-set generation 6; param 24 `RULESET_GEN_TRIE`, param 25 `STORAGE_COPIES`) — nodus 0.26.35 (operator 2026-11-08: "versiyonu güncelle") — **VOTED in 621821, IN FORCE from 639200** (edge at the end of 639199, 2026-11-10 10:59:48Z; edge line, roots 639198-639202 and the 639360 boundary line identical 8/8, read 2026-11-10 11:28Z) (operator 2026-11-09: "2 epoc sonra oylama yapip alalim canliya hf9 u", then "gönder onaylıyorum.") — a binary that carries witness schema **S20** (supply running totals, the keyed-trie tables, the 24 dirty-capture triggers, the retained-assignment tables; `nodus_witness_v2_schema.h`) | Expected: **Rolling**, one node at a time, every node through **§4.1** as for HF-5 / HF-6 / HF-7 (S20 is a schema migration: the previous binary does not open an S20 database, so each node needs its pre-S20 data-directory copy before the new binary starts). The `RULESET_GEN_TRIE` vote is a §2.2 procedure ("HF-9" below), ONLY after every node runs the new binary and their D6 startup lines are identical: `HF-9 rule-set generation 6 vote D6 0x1f12a7f0b824ae45 (param 24 RULESET_GEN_TRIE, switch spec v1), built from git commit …` (printed after the HF-7 D5 line by `nodus_witness.c`; an EVM-enabled build re-derives D6 at start and refuses to start on a mismatch), and after the shadow window below |
| HF-10 the slash generation (rule-set generation 7; param 26 `RULESET_GEN_SLASH`) — a binary that carries witness schema **S21** (`v2_slash_record`, `v2_evidence_committed`, `v2_evidence_pending`, the second capture gate `v2_trie_state_g7`, `v2_trie_dirty2`, 18 further dirty-capture triggers, `v2_validator_totals`; `nodus_witness_v2_schema.h`). Release: nodus 0.26.37 / DNAC 0.22.4 (operator 2026-12-08: "hardfork bitirelim once"). **VOTED in 1163263, IN FORCE from 1190000** ("Live hard forks" below). | Expected: **Rolling**, one node at a time, every node through **§4.1** as for HF-9 (S21 is a schema migration: the previous binary does not open an S21 database, so each node needs its pre-S21 data-directory copy before the new binary starts). The `RULESET_GEN_SLASH` vote is a §2.2 procedure ("HF-10" below), ONLY after every node runs the new binary and their D7 startup lines are identical: `HF-10 rule-set generation 7 vote D7 0x<16 hex> (param 26 RULESET_GEN_SLASH, switch spec v1, epoch length <E>), built from git commit …` (printed after the HF-9 D6 line by `nodus_witness.c`; an EVM-enabled build re-derives D7 at start and refuses to start on a mismatch). Before the vote the new binary decides every block as the previous one (the second gate is 0, the evidence pool is inert, phase 6d' and step 1d do not run) |
| HF-11 the governance generation (rule-set generation 8; param 27 `RULESET_GEN_GOV`, value D8) — nodus 0.26.38 / DNAC 0.22.5, a binary that carries witness schema **S22** (governance tables; the previous binary refuses an S22 database, `nodus_witness_v2_schema.c` "unknown schema version"). **VOTED in 1190570, IN FORCE from 1208000** ("Live hard forks" below). | Expected: **Rolling**, one node at a time, every node through **§4.1** (pre-S22 data-directory copy before the new binary starts). The param-27 vote ONLY after every node runs 0.26.38 (the last `Nodus v0.26.38 running` line on every node, same commit); this binary prints no D8 startup line (D4-D7 lines only), so the pre-vote comparison is the version line and commit. Procedure: "Procedure from rule-set generation 8 (HF-11)" below. |
| Logging, metrics, non-consensus tooling | Rolling, one node at a time |

**Why activation coordination matters:** during a rolling window the cluster runs mixed
versions. If the new binary accepts a block the old one rejects (or vice versa), the
disagreement *is* a chain split. This is not hypothetical — it is the failure mode the
v0.18.17 fee-gate fix was written to remove. The current hard-fork procedure
avoids changing validity during that window: activation follows the complete
binary rollout; a historical stop-all rule does not authorize a wipe.

⚠ **The code will NOT stop you from getting this wrong.** The old mixed-version
fail-fast lived in `nodus_witness_bootstrap.c`, which was deleted with the legacy lane
(W4-D, `e72d8cb5`, v0.19.62). Since 0.20.0 the `PEER SCHEMA MISMATCH` log is gone too
(the IDENT message that carried the version was deleted with the old 4004 transport,
P2P-PORT F5). What the 4004 p2p port checks is the p2p protocol version and the chain id
in NodeInfo (`CompatibleWith`) — so a 0.19.x node cannot join a 0.20.x mesh — but two
0.20.x builds that differ in a consensus rule connect without complaint. Restarting
nodes on mixed versions is therefore **silently permitted**. The discipline is yours,
not the binary's.

### Three-process node (`nodus-core` + `nodus-storage` + `nodus-witness`) — the LIVE layout since 2026-10-09

Component split S6 (decision `2026-10-01-nodus-component-split.md`; `docs/ARCHITECTURE.md`
§10 "Component split", S6) ships the pieces of a three-process node: the binaries
`nodus-core`, `nodus-storage`, `nodus-witness` (beside the combined `nodus-server`, which
stays — item 8) and three systemd units in `nodus/deploy/`. **All seven live nodes run
this layout since 2026-10-09 (nodus 0.25.8; EU-5 since 2026-10-03, the other six switched
one at a time with the steps below; operator "evet", 2026-10-08).** `nodus.service` is
disabled on every live node: an update stops the three units together, installs the
five binaries and starts the three together (the DECIDED restart rule below) — a
`systemctl restart nodus` on such a host would start the COMBINED server instead.
**Upgrade `nodus-core` and `nodus-witness` together (BUGS.md Z-37):** the core's
`ipc_hello` carries the client address in a fourth map entry (`"ip"`), and a witness
older than that change refuses the hello (its parser accepts at most three entries), so a
new core against an old witness gets no answers for client sessions. The restart rule
above (all three units, same release) already guarantees it; never leave one of the two
on the old binary. The new witness accepts a hello without `"ip"`. The two
OPEN items at the end of this section stayed open; the operator chose to switch with them
open. The rollback to the combined unit stays available per host.

**What runs.** `nodus-core.service` (`nodus-core -c /etc/nodus.conf --storage-external
--witness-external`): UDP 4000, TCP 4001 (+ the WebSocket entry), the 4002 listener,
cluster, presence, circuits, the partial-wipe gate, and the identity — it is the only
process that creates or writes `identity/`. `nodus-storage.service` (`--storage-external`):
the DHT (`dht.db`, routing table, lookups, keeping copies — see `DHT.md`), its own outbound 4002 dials; no port of
its own, `<data_path>/storage.sock`. `nodus-witness.service` (`--witness-external`): 4004
and consensus, the chain database, `<data_path>/witness.sock`. Same `/etc/nodus.conf`, same
`/var/lib/nodus`. The `--*-external` flags are on the units' command lines, NOT in the
config file — keep `witness_external` / `storage_external` false (or absent) in
`/etc/nodus.conf`, so the same file still starts `nodus.service`.

**Installed by** `deploy/build-nodus.sh` (Release): all five binaries (`nodus-server`,
`nodus-core`, `nodus-storage`, `nodus-witness`, `nodus-cli`) to `/usr/local/bin`, the
three units to `/etc/systemd/system/` — copied, **not enabled**. `tools/nodus-update.sh`
installs the same five binaries and re-copies the three unit files from `nodus/deploy/`
(then `systemctl daemon-reload`), so a unit fix reaches hosts kept current with it.

**Which layout an update touches — decided by `systemctl is-enabled`, never by
`is-active`** (both scripts, before they pull or install anything):
- `nodus.service` enabled → the combined server is stopped, updated, started.
- `nodus-core` enabled → the split units that are enabled are stopped, updated, started
  (core is in every layout; storage and witness are each optional — decision item 12).
- Both enabled, neither enabled, or `nodus-storage` / `nodus-witness` enabled without
  `nodus-core` → the script **refuses** with a message and changes nothing (no pull, no
  install). It never guesses, and never starts `nodus.service` on a host whose split
  units are enabled. A layout that is down at the moment is still the host's layout —
  that is why `is-active` is not used.
- Binaries are installed **atomically**: `install -m 0755 src dest.new && mv -f dest.new
  dest`, after the layout's units are stopped — a running binary is never written in
  place.
- `build-nodus.sh --debug` refuses on a host where any split unit is enabled or active
  (`nodus-debug` would be a second server on the same data directory); a first install
  (no `nodus.service` file yet) refuses the same way rather than enable and start
  `nodus.service` beside split units.

**First install from a fresh clone needs `/etc/nodus.conf` written by hand.**
`deploy/nodus.conf.example` is gitignored, so a fresh clone does not have it;
`build-nodus.sh` then skips the config copy with a message and goes on to install and
start `nodus.service`, which cannot start without a config (and stops after 3 failed
starts in 300 s, `StartLimitBurst=3`). Write `/etc/nodus.conf` first — or after, then
`systemctl reset-failed nodus && systemctl restart nodus`.

**Start order and dependencies.** Storage and witness carry `After=` + `Wants=
nodus-core.service` — never `Requires=` / `BindsTo=`. So `systemctl start nodus-witness`
pulls core in and starts core first; **stopping core does NOT stop the witness** (item 5:
consensus runs on; this node's clients drop until core is back). `After=` orders STARTS only (`Type=simple`, no readiness signal): on a
FIRST boot storage and witness may start before core has written the identity, exit 1
("identity … missing"), and are retried every 5 s within `StartLimitBurst=10` /
`StartLimitIntervalSec=300` (core: 3 / 300, as `nodus.service`). If either unit hits the
limit: `systemctl reset-failed <unit> && systemctl start <unit>` once core is up.

**Never both layouts.** All three units carry `Conflicts=nodus.service` AND
`After=nodus.service`: starting the combined unit stops the split units and vice versa,
and the `After=` makes systemd finish the stop before the start (`Conflicts=` alone
implies no ordering — systemd.unit(5); a stop job is always ordered before a start job
whichever direction the order names). Not exercised on a host in S6 — do not rely on it
as the switch procedure; the steps below stop one layout explicitly. Two layouts at once
on one data directory would mean two DHTs on one `dht.db` and two signers with one
validator key.

**Switch a host to three processes** (test host; consensus bytes, `app_hash` and the 4004
wire are unchanged, so no hard fork is involved):
1. `systemctl disable --now nodus` (the combined unit), and check `systemctl is-active
   nodus` prints `inactive` before step 3.
2. `nodus.addr_seq`: the witness writes it under `data/`, never `identity/` (item 10); an
   existing host's file in `identity/` is moved only by the S7 installer (item 21,
   "tar.gz installer" below) — switching by hand, move it yourself while every unit is
   stopped: `mv <identity_path>/nodus.addr_seq <data_path>/nodus.addr_seq`, only if the
   data copy does not exist. nodus-witness only WARNs once at start when it sees the old
   file and no new one.
3. `systemctl enable --now nodus-core nodus-storage nodus-witness`.
4. Verify: `journalctl -u nodus-core` shows `STORAGE: external` and `WITNESS: external`;
   `journalctl -u nodus-witness` shows `chain role: COMETBFT` and `cometbft lane LIVE`;
   `<data_path>/storage.sock` and `witness.sock` exist; then §3 as for any node.

**Rollback = the combined unit:** `systemctl disable --now nodus-core nodus-storage
nodus-witness && systemctl enable --now nodus`. Same config, same data directory; no
data migration in either direction (the `addr_seq` caveat above aside). The combined
server always runs both the storage and the witness part: on a host where a package was
removed (below), this by-hand rollback turns it back on — add the package first
(`install.sh --layout combined` refuses that case).

**Adding or removing a package on a running node** (decisions
`2026-10-22-nodus-packages-add-remove.md`, `2026-10-22-kurultay-36-summary.md`, local
files; branch `dna95`, not versioned). On a three-service host:
```
sudo nodus-cli package list
sudo nodus-cli package add witness      # or: add storage
sudo nodus-cli package remove witness
```
`add` = `systemctl enable --now` of the package's unit, `remove` = `systemctl disable
--now`; `witness` is `nodus-witness` (the chain program — the storage-NODE role runs in
it too), `storage` is `nodus-storage` (the DHT store). `nodus-core` is never changed. What
it never does: download or delete a program (all five stay installed), delete a
package's data (it stays on disk, so adding the package back does not resync from
scratch; the partial-wipe gate is not touched), or touch the identity (the key is only
loaded read-only, for the registration read). Refused, nothing changed: `remove storage`
in this version (defect D-23, a DHT defect recorded as out of scope: a node whose storage is off keeps being chosen as a DHT
replica — it ships after that is fixed and proven on a multi-node test); the combined
layout (`nodus.service` enabled); both layouts or a package without `nodus-core`
enabled; `nodus.service` running beside enabled split units; a unit state that cannot
be read; a removal that would leave `nodus-core` alone (decision item 12). `remove
witness` asks this node's own witness (`dnac_node_duties`, `docs/ARCHITECTURE.md` §19)
and goes ahead only when the node is not registered as a witness or a storage node,
owes no post-leave duty and is caught up; otherwise the message names the owner who
must leave in Nodus Connect, or the block after which to try again. A witness that is
down, or a reply that cannot be read, refuses too — there is no override. Full command
reference: `nodus/README.md` (`package`).

**The host lock.** One install, update or package change at a time on a host:
`nodus-cli package add|remove`, `deploy/install.sh` (a real run; `--dry-run` takes no
lock), `website/install-node.sh` (not with `--build-only`), `tools/nodus-update.sh` and
`deploy/build-nodus.sh` all take an exclusive `flock` on `/run/lock/nodus-admin.lock`,
without waiting, before they read which units are enabled, and hold it until they exit
(the scripts: after the last unit start). The file is `root:root` mode `0600`, created so
when missing (`O_EXCL` / noclobber — never written through a planted symlink).
- Held by another of them → refused at once. `nodus-cli package`: `another Nodus install,
  update or package change is running on this host — nothing was changed`; `install.sh`
  and `install-node.sh`: the same sentence; `nodus-update.sh`: `❌ Refusing: another Nodus
  install, update or package change is running on this host — nothing was changed.`;
  `build-nodus.sh`: `Refusing: another Nodus install, update or package change is running
  on this host (or sudo / flock could not take the lock) — nothing was changed.`
- `/run/lock` is world-writable, so the file itself is checked: a symlink, anything that
  is not a regular file, a file not owned by uid 0, or a mode other than exactly 600 (the
  scripts; `nodus-cli package` refuses any group/other permission bit) is
  refused with `/run/lock/nodus-admin.lock is not a root-owned 0600 regular file; remove
  it and retry. Nothing was changed.` (never reported as "busy", never adopted). If you
  see it: make sure no install, update or package change is running, `sudo rm
  /run/lock/nodus-admin.lock`, run the command again (it creates a correct file).
- `flock` missing (util-linux) → refused in every script.
- `install-node.sh` takes the lock itself and hands the open descriptor to `install.sh`
  as `NODUS_ADMIN_LOCK_HELD=9`; `install.sh` uses an inherited descriptor (3-9) only when
  it refers to the lock file itself (device:inode), else it takes the lock on fd 9.
- `nodus-update.sh` now refuses to run without root (`❌ Refusing: must run as root (the
  host lock /run/lock/nodus-admin.lock is root-owned). Nothing was changed.`).
  `build-nodus.sh` runs as a normal user with `sudo` per command, so it holds the lock in
  a root child — a coproc running `sudo flock -n -E 75 <file> sh -c 'echo held; exec cat
  >/dev/null'` that ends when the script's end of the pipe closes; run as root it locks
  fd 9 directly.

**DECIDED (operator 2026-10-08, "1 a 2 a" — decision `2026-10-01-nodus-component-split.md`):**
- **nodus-witness runs the partial-wipe gate.** Like core and nodus-storage it refuses a
  half-wiped data directory (fail closed): right after its data-directory lock and before
  the network-file pin check, the identity load or any database open, it runs
  `nodus_server_check_partial_wipe` and exits 1 with `PARTIAL WIPE DETECTED` on a half-wiped
  directory (`nodus/tools/nodus-witness.c`, `main`). Under systemd all three units then sit
  in their restart loops; none votes alone on the surviving chain database. Recovery is the
  §-partial-wipe procedure for the whole node.
- **Restart order on a live validator: the three units stop together and start together**
  — what `nodus-update.sh` and `build-nodus.sh` already do; the same outage as a combined
  node, nothing new. The units order only starts (`After=`). Decision item 22 is the rollout
  order of the SPLIT itself (witness seam before storage), not a restart rule.

**OPEN:**
- `ReadOnlyPaths=/var/lib/nodus/identity` for storage / witness (item 10 enforced by the
  OS) is NOT in the units: only the witness's `addr_seq` / lock / marker writes were
  checked, not every write (`cs.wal`, address book, `priv_validator_state`); a blocked
  write would be a restart loop.
- The harness proves the three-process layout on localhost only (`STAGEF_MODE=split` /
  `mixed`, stagef README "Harness modes"); OLD/NEW upgrade runs of split nodes are
  deferred (decision item 23).

### tar.gz installer (`deploy/make-dist.sh` + `install.sh`) — component split S7

Decision `2026-10-01-nodus-component-split.md` item 26: the installer artefact is a
**tar.gz** (binaries + install script); a `.deb` is later work. **OPEN (decision file,
"Açık kalanlar"): where the tarball is downloaded from and how it is signed.** Until that
is decided the tarball is carried by hand, and its only integrity check is the SHA-256
you compare yourself. Everything in "Three-process node" above still holds — the
installer automates those steps, it does not make the split layout deployable.

**1. Build the tarball** (on a build machine, from an existing build directory):
```
cmake -S nodus -B nodus/build -DCMAKE_BUILD_TYPE=Release
cmake --build nodus/build -j$(nproc)
nodus/deploy/make-dist.sh nodus/build /tmp/out
```
Output: `/tmp/out/nodus-<NODUS_VERSION_STRING>-linux-<uname -m>.tar.gz`, and its SHA-256
printed on the last line — record it. The version comes from
`include/nodus/nodus_types.h`. make-dist.sh refuses when any of the five binaries
(`nodus-server`, `nodus-core`, `nodus-storage`, `nodus-witness`, `nodus-cli`) is missing,
when a binary's `-h` banner reports a version other than the header's (a stale build
directory), when the header's MAJOR.MINOR.PATCH disagree with its version string, when
the build carries `-fsanitize`, when the build directory's `CMAKE_BUILD_TYPE` is not
exactly `Release` (an empty build type is an unoptimized build and refuses too), when the
git tree has uncommitted or untracked changes under `nodus/` or `shared/` (both are
compiled into the binaries — commit first), when git cannot be asked at all (git
missing, not a checkout — the commit and the clean tree cannot be verified, so the
tarball's provenance cannot be either), or when the output file already exists.
The payload is an explicit list — the five binaries, the four units, `install.sh`,
`README` (`deploy/README-dist.md`), `VERSION` (version, arch, commit, tree, build type)
and `SHA256SUMS`. Tree is always `clean` (anything else refuses). No config (`deploy/nodus.conf.example` is never packaged), no
identity, no addresses. Staged modes are set explicitly (directory, binaries and
`install.sh` 0755, the rest 0644 — not the umask); archive entries are sorted, owned 0:0
and stamped with the last commit's time; the archive is written to a `mktemp` file in
the output directory and renamed into place. The binaries link the system's `libcrypto.so.3`,
`libsqlite3.so.0`, `libjson-c.so.5` (`readelf -d`; nodus-cli has no json-c) — the target
host needs those packages and a glibc no older than the build machine's.

**2. Copy and verify** on the target: copy the tarball, `sha256sum` it and compare with
the value from step 1, `tar -xzf` it, `cd` into the directory. `install.sh` verifies
`SHA256SUMS` itself before anything else (an unexpected or unlisted file also refuses) —
that proves the files match each other, not where they came from. It then checks that
the package runs on this host: `VERSION`'s arch must equal `uname -m`, and each of the
five binaries is run with `-h` (it prints its banner and exits before any init —
`tools/nodus_node_config.c` / `tools/nodus-cli.c` `usage()`), bounded by `timeout 10`;
a non-zero exit (missing shared library, too old a glibc) or a banner version other than
`VERSION`'s refuses, with the binary's error in the message, before any unit is touched.

**3. Install.** `/etc/nodus.conf` must exist, or pass `--config <file>` (installed as
`/etc/nodus.conf` with mode 0600 only when no such file exists — an existing one is never
overwritten; a `--config` that differs from it refuses). Always print the plan first:
```
sudo ./install.sh --layout split --dry-run      # prints every action, changes nothing
sudo ./install.sh --layout split                # core + storage + witness
sudo ./install.sh --layout split --no-witness   # core + storage   (decision item 12)
sudo ./install.sh --layout split --no-storage   # core + witness
sudo ./install.sh --layout combined             # nodus.service
```
**An existing split host keeps its packages** (branch `dna95`, not versioned; Kurultay
#36 agreed item 5). On a host where `nodus-core` is enabled, `--layout split` WITHOUT
`--no-storage` / `--no-witness` installs and restarts exactly the split units that are
enabled now — a package turned off with `nodus-cli package remove` stays off (the plan
prints `split host: keeping the enabled split units as they are (…); a package turned off
stays off`). A first install (no split unit enabled) still turns all three on. A host
with ONLY `nodus-core` enabled has nothing to keep and is refused (`only nodus-core is
enabled on this host — core alone is not an install of decision item 12 …`): enable the
package(s) the node should run, or name them with `--no-*`. `--layout combined` on a split
host where `nodus-storage` or `nodus-witness` is not enabled is refused (`packages
removed: <names>; add them first (sudo nodus-cli package add <name>) — the combined
server always runs both. Nothing was changed.`). A real run takes the host lock (the
"host lock" paragraph in "Three-process node" above) right after the root and
`systemctl` checks, before any unit state is read, and holds it until it exits;
`--dry-run` takes no lock. Run from `website/install-node.sh`, it inherits that
script's lock (`NODUS_ADMIN_LOCK_HELD=9`).
**Run it inside `tmux` (or `screen`) on a remote host.** The installer traps Ctrl-C,
SIGTERM and SIGHUP and exits through the same path as a failure, so the rollback
commands are printed — but after an SSH drop they go to a terminal that no longer
exists; under tmux the run is not interrupted at all.

`--prefix DIR` (default `/usr/local/bin`) moves the binaries and rewrites the units'
`ExecStart=` to match. A prefix under `/home`, `/root`, `/run/user` (the units'
`ProtectHome=true` hides them) or `/tmp`, `/var/tmp` (`PrivateTmp=true` gives the service
an empty private one) refuses — checked as typed and with symlinks resolved. The same
check is applied to `data_path` / `identity_path`, which must in any case lie under the
units' `ReadWritePaths=/var/lib/nodus`. **`deploy/build-nodus.sh` and
`tools/nodus-update.sh` install to `/usr/local/bin` only:** on a host installed with
another `--prefix` they would put the new binaries where the units do not look — keep
updating that host with `install.sh`. `--dry-run` does not require root but must read
the config — an `/etc/nodus.conf` this installer wrote is 0600, so run it under `sudo`
there; a real run refuses without root.

`--allow-downgrade`: the installer reads the installed version — `-h` of every nodus
binary in the prefix and of every binary an installed nodus unit's `ExecStart=` names —
and refuses when that version is NEWER than the package's, or when an installed binary's
version cannot be read (its `-h` fails or prints no version, so a downgrade cannot be
ruled out). An equal version (reinstall) proceeds. **Going back to an older release
after this chain has voted a hard fork that release lacks makes this node stop following
the chain:** hard forks are height-activated, and a binary older than the one that
introduced a voted fork stops participating (§2.2 — "Why the order matters", and the
"Live hard forks" table for which binary introduced each fork). Pass `--allow-downgrade`
only for a release at or above every introducing binary in that table.

What a run checks, in the script's order — any failure refuses and changes nothing:
1. arguments: `--layout` and the `--no-*` flags; `readlink -m` must work (GNU coreutils —
   without it the symlink half of the next check would be skipped, so it refuses);
   `--prefix` a plain absolute path, not under the protected directories above (as typed
   and resolved); `--config` a file;
2. the payload (step 2 above): `SHA256SUMS`, `VERSION`, arch, each binary's `-h`;
3. root (not for `--dry-run`); `systemctl` present; then (a real run only) the host
   lock `/run/lock/nodus-admin.lock` — `flock` present, the file a root-owned 0600
   regular file, not held by another install, update or package change;
4. the config: `/etc/nodus.conf`, or `--config` when it does not exist (a `--config` that
   differs from an existing file refuses); readable;
5. `identity_path` / `data_path`: present twice, or not a non-empty string → refuse; then
   each must be a plain absolute path, not under the protected directories (checked like
   `--prefix`). The key count and the value are read from the config flattened to one
   line, so a line break between a key, its colon and its value neither hides the key nor
   a second copy of it;
6. `"witness_external": true` or `"storage_external": true` in the file (same flattened
   read) → refuse; then each packaged unit must carry one `ReadWritePaths=` and all four
   the same, and `data_path` / `identity_path` must lie under it (`/var/lib/nodus`);
   then `--layout split` without `identity_path` → refuse;
7. `nodus-debug.service` (written by `build-nodus.sh --debug`: same `/etc/nodus.conf`,
   same data directory, no `Conflicts=` with these units, not in the installer's stop
   list) enabled or running → refuse — `systemctl disable --now nodus-debug` first;
8. a systemd drop-in that applies to `nodus`, `nodus-core`, `nodus-storage` or
   `nodus-witness` → refuse: `*.conf` in `<unit>.service.d/`, in `nodus-.service.d/` (the
   dash-prefix drop-in systemd applies to all three split units, `man 5 systemd.unit`) or
   in the top-level `service.d/` (every service), under `/etc/systemd/system`,
   `/run/systemd/system`, `/lib/systemd/system` or `/usr/lib/systemd/system`. Every
   check here reads the PACKAGED unit, not what a drop-in turns it into;
9. the installed version (the `--allow-downgrade` paragraph above);
10. the current layout, by `systemctl is-enabled` (exactly `enabled`), the same rule as
   `build-nodus.sh` / `nodus-update.sh`: both layouts enabled, or storage / witness
   enabled without core → refuse; on a split host `--layout split` without `--no-*`
   asks for exactly the enabled split units (only `nodus-core` enabled → refuse);
   `--layout combined` while `nodus-storage` or `nodus-witness` is not enabled → refuse;
   then a split unit that is enabled but not asked for → refuse (it never removes a split
   service — disable it yourself first);
11. `nodus.addr_seq` in both the identity and the data directory → refuse (below).

Then it prints the plan and, in order:
- installs `--config` as `/etc/nodus.conf` when that file did not exist, and creates the
  missing ones of `data_path`, `identity_path` and the prefix;
- copies the five binaries and the four units next to their destinations as
  `<dest>.new` while the node still runs (each packaged unit must have exactly one
  `ExecStart=/usr/local/bin/` line — the `--prefix` rewrite needs it — checked here). A
  failure up to here — that check, or a full disk while copying — stops nothing: the `.new` files are removed, and the message says the running
  node was not touched and names only what this run created (`/etc/nodus.conf` if it
  installed it, directories it made); it prints no layout-switch commands, because none
  are needed;
- stops every nodus unit that is running and the current layout's units; disables the
  old layout's units the new one does not use;
- renames every staged `.new` over its destination (`mv -f`; binaries, then units), then
  `systemctl daemon-reload` — a failed copy can no longer leave old and new binaries
  mixed. If the rename itself is interrupted midway (a signal, a failing `mv`), the
  message says the prefix may hold a mix of old and new binaries (or `/etc/systemd/system`
  a mix of units) and that running the same `install.sh` again with the same arguments
  stages everything again and completes the swap;
- **`nodus.addr_seq` (item 21):** when the split witness is about to run on this host for
  the first time (witness wanted, `nodus-witness` not enabled before), moves
  `<identity_path>/nodus.addr_seq` to `<data_path>/nodus.addr_seq` if the data copy does
  not exist; if BOTH exist it refuses before changing anything and prints both paths
  (keep the current one, remove the other). No other identity file is touched; nothing
  is wiped;
- enables and starts the wanted units: `nodus-core` first, then waits — at most 60 × 1 s,
  stopping early if core fails — until the six identity files core writes (`nodus.pk`,
  `nodus.sk`, `nodus.kyber_pk`, `nodus.kyber_sk`, `nodus.mlkem_pk`, `nodus.mlkem_sk`) exist
  in `identity_path`, then `nodus-storage`, then `nodus-witness`;
- after a fixed 5 s prints `systemctl is-active` of each wanted unit and exits 1 if any
  is not `active`. That is a snapshot, not a health check — run §3 afterwards.

**4. Switch layout** = run `install.sh` with the other `--layout`. combined → split: stop +
disable `nodus`, the `addr_seq` move, enable + start core → storage → witness. split →
combined (refused while a package is off — add it first): stop + disable the split
units, enable + start `nodus`; the `addr_seq` file is
NOT moved back (item 21 names only the forward move) — the plan prints a note, and the
combined server's own sequence lives in `<identity_path>/nodus.addr_seq`; move it back by
hand while `nodus` is stopped if you want to keep the sequence. Never both layouts
enabled at any step.

**5. Rollback.** The signal traps are installed before the first check (harmless until
something changes: an interrupt then only says nothing was changed). A failure or
signal before any unit is stopped needs no rollback (see the staging item above). On
any failure once the stop / disable step has begun — and on Ctrl-C, SIGTERM or SIGHUP
then — the installer prints: `systemctl disable --now nodus-core nodus-storage
nodus-witness && systemctl enable --now nodus`, plus the `addr_seq` move-back when it had
moved the file, and says whether the binaries were replaced. When they were, the prefix
holds the NEW version: to return to the previous version run the previous tarball's
`install.sh --layout combined --allow-downgrade` (or the git rollback in §4). **That is
safe only while the chain has voted no hard fork the previous release lacks** — after
such a vote the older binary stops following the chain (§2.2); the printed hint says so.

What the installer does NOT do: pick a restart order on a live validator beyond core →
storage → witness at start (the DECIDED restart rule above: the three units stop
together and start together), publish or sign anything, or touch any node it is not
run on. The partial-wipe gate of the witness is in `nodus-witness` itself (DECIDED
above), not in the installer.

---

## 1. Archive on-disk witness chain state

**Historical pre-testnet wipe procedure.** This archive-and-clear recipe is
retained for provenance of old chain replacement, not as a current testnet
deployment step. Current upgrades preserve chain data; use §4.1 for the required
per-node pre-migration backup. A node-specific rejoin/recovery is a separate
operation and does not replace the network chain.

**First: find the real data directory. Do not assume it.**

`data_path` defaults to `/var/lib/nodus` (`nodus/tools/nodus_node_config.c:715`) but is
overridden by `data_path` in the node's config (`nodus_node_config.c:370`) or by `-d`
(`:753`, `:827`). (Until 0.19.x a log line in the since-deleted `nodus_witness_peer.c`
pointed at `/var/lib/nodus/data/`; the source no longer names that path.) So:

```bash
grep -E '"?data_path"?' /etc/nodus.conf || echo "not set — default /var/lib/nodus"
DATA_DIR=<the path you just confirmed>
ls -la "$DATA_DIR"/witness_*        # must list the files you intend to archive
```

**Do not proceed until that `ls` shows the witness files.** The previous version of
this runbook hardcoded `/var/lib/nodus` and then "verified" the archive with a command
that prints `archive ok` when it finds nothing — so archiving the *wrong* directory
reported success. That false-pass is the reason for the check above.

**Archive (run on each node):**

```bash
TS=$(date +%s)
mkdir -p "$DATA_DIR/archive/$TS"
mv "$DATA_DIR"/witness_* "$DATA_DIR/archive/$TS/"
```

**Critical — the glob is `witness_*`, NOT `witness_*.db`.** *(This section survived the
audit unchanged; it is correct.)* Witness state lives in three sibling files per chain:

- `witness_<chain_id>.db`     — main SQLite database
- `witness_<chain_id>.db-wal` — write-ahead log
- `witness_<chain_id>.db-shm` — shared memory index

Archiving only `.db` leaves `-wal` and `-shm` behind, which SQLite merges back into a
freshly-created database, producing a corrupted hybrid state.

**Verify — note this checks the archive is populated, not merely that the source is empty:**

```bash
ls "$DATA_DIR"/witness_* 2>/dev/null && echo "SOURCE NOT EMPTY — archive incomplete"
ls -la "$DATA_DIR/archive/$TS/"     # MUST list .db and, if WAL was active, -wal/-shm
```

---

## 1.5 Birth of the Ledger V2 chain — historical one-time ceremony (v0.19.37)

**Historical chain birth, not a current upgrade recipe.** The chain-replacement
steps below do not authorize another testnet wipe. The later subsection
"Joining a node to an existing V2 chain" describes a separate same-chain operation;
it does not require repeating the chain-birth or fleet-wide removal steps.

**This is a HARD CUTOVER.** There is no migration, no coexistence, no V1→V2
path. Every node stops, its V1 chain files are removed, each node derives the V2
chain from one shared config file, and the fleet starts. **You do this once.**
Everything below assumes §1's `DATA_DIR` check has already been done.

### What actually creates the chain

```
nodus-server --derive-v2-genesis <config-file> -d "$DATA_DIR"
```

It parses the config, derives the chain, prints the chain id (`chain-id` and
`v2-genesis-pin` — the same 32 bytes; a version-3 chain has no genesis
block, the document is its genesis), and **exits**. It never opens a socket and never starts a server. That
is deliberate: the genesis validator set comes only from the config file, and
there is no running process for anything on the network to reach.

### Determinism is the verification, not a formality

The same config file produces a byte-identical chain on every host. So the
config file is the ONLY artifact that travels — **never copy a derived database
between machines.** Each node derives its own, and each prints the chain id. If
two nodes print different chain ids, their configs differ; stop and fix the
config before starting anything. A wrong config does not corrupt a chain, it
produces a DIFFERENT chain that cannot join — a loud refusal, not a silent split.

### Order of operations

1. **Stop every node.** This is a chain wipe; rolling is not an option
   (`feedback_consensus_deploy_stop_all`).
2. **Remove the V1 chain on each node.** The derive command REFUSES to run
   beside a foreign chain database — it will tell you to remove it first, by
   name. This is devnet, so archiving is optional; use §1's archive procedure if
   you want the forensics.
   ```bash
   rm "$DATA_DIR"/witness_*.db*
   rm -f "$DATA_DIR"/priv_validator_state.json
   rm -rf "$DATA_DIR"/cs.wal                  # 0.20.0+: the consensus WAL file group
   rm -f "$DATA_DIR"/p2p_addrbook.pb          # 0.20.0+: the old chain's peer addresses
   ```
   **`cs.wal/` must go with the chain (0.20.0+).** The consensus WAL left the
   chain database for the reference's file group `$DATA_DIR/cs.wal/wal`
   (decision `2026-09-26-cmt-wal-file-group.md`). A new chain started beside
   the old chain's `cs.wal` replays the OLD chain's round messages at start.
   The second line matters from the SECOND version-3 wipe on. The
   version-3 signer records the last height it signed in
   `$DATA_DIR/priv_validator_state.json` (`nodus_witness.c:2363`) and
   refuses to sign any lower height (`shared/dnac/cmt_privval.c:117-118`,
   the reference's height-regression rule). A leftover file from the
   previous chain therefore stops the node voting on the new one, and with
   all seven affected the new chain never produces a block. The legacy
   binary (v0.18.x) never writes the file, so the first cutover is
   unaffected. Only chain files go: `nodus.db`, `channels.db`,
   `identity/` and `archive/` stay — they are the DHT/Connect store and
   the node's identity. (History of 2026-12: that ceremony ran before the
   Kademlia DHT; the file of the current DHT is `dht.db`, see §2.10.)
2b. **Check for leftover sentinels.** Two dot-files live beside the chain and
   **survive step 2** — `rm witness_*` does not match a name starting with a
   dot:

   ```bash
   ls -la "$DATA_DIR"/.bootstrap_in_progress "$DATA_DIR"/.recovery_in_progress 2>/dev/null
   ```

   Either one means a node died mid-operation and was never restarted since.
   `--derive-v2-genesis` refuses while either is present and prints the remedy,
   so you cannot walk past this by accident — but knowing why saves the
   guesswork. `.bootstrap_in_progress` is the dangerous one: without that
   refusal, the next start after a successful ceremony would ARCHIVE the chain
   you just derived and come up reporting "no chain DB found — pre-genesis
   state", with no error anywhere. Establish why the node died, then remove the
   file.

3. **Put the SAME config file on every node.** Byte-identical. Verify with a
   checksum, do not eyeball it:
   ```bash
   sha256sum /etc/nodus/genesis.conf     # must match on all 7
   ```
4. **Derive on each node** with the command above. Record each node's printed
   chain id.
5. **Compare the chain ids.** All 7 identical, or stop.
6. **Start the fleet.**

### The config file

Line-oriented text, `#` comments, `key = value`. Every key and fingerprint is
lowercase hex. Deliberately not JSON: the server's JSON support is an optional
build dependency, and a ceremony performed once must not depend on which
libraries a host happened to have.

A complete, commented template with the decision's numbers (1B supply, 200M
reward reserve, 7 × 10M bonds, the Founder allocation, the nine treasury
pools of which the Foundation's five are genesis outputs to the Foundation
multisig address) and a checker live in `nodus/tools/genesis/`
(`testnet_v3.conf.template`, `check_genesis_conf.sh`, `README.md`) — start
from there. The checker needs the Foundation's keys and threshold (it
recomputes the Foundation multisig address through `nodus-cli msig
address`):

```
./check_genesis_conf.sh genesis.conf --cli /path/to/nodus-cli \
    --foundation-m 2 --foundation-pubkey keyA/nodus.pk \
    --foundation-pubkey keyB/nodus.pk --foundation-pubkey keyC/nodus.pk \
    [--derive /path/to/nodus-server]
```

The shape (abridged — the `[treasury]`, W-C fee keys and
`[genesis_output]` blocks are in the template):

```
config_version         = 5          # REQUIRED; 5, 6 or 7 is accepted (this block
                                    # shows version 5, general multisig; 6 adds
                                    # `unlock_block`; 7 = mainnet, §1.6; 4 is retired)
genesis_time_ms        = <UTC ms, written ONCE, the same in every copy>
initial_height         = 1
total_supply_raw       = 100000000000000000
epoch_length           = 720
blocks_per_year        = 6307200
decimal_unit           = 100000000
inflation_start_block  = 0          # MUST be 0: the mint is deleted (P2)
reward_pool_initial    = 20000000000000000
payout_interval_epochs = 24

[validator]                         # exactly 7 of these
pubkey                     = <5184 hex chars>
unstake_destination_pubkey = <5184 '0' characters — MUST be all zero>
unstake_destination_fp     = <128 hex chars — the Foundation multisig address>
self_stake                 = 1000000000000000
commission_bps             = 500

[allocation]                        # 1 or more
source_id    = <128 hex chars>
dest_binding = <128 hex chars — SHA3-512 of the claimant's pubkey>
amount       = 5000000000000

[genesis_output]                    # 0 or more, FILE ORDER = coin index
owner  = <128 hex chars — an address, e.g. the Foundation multisig>
amount = 5000000000000000
```

The parser refuses rather than repairs: a duplicate key, an unknown key, a
missing key, an out-of-range number, uppercase hex, a wrong-length value or an
over-long line each stop the derivation with the line number. It never fills a
default for anything that reaches the chain identity.

`epoch_length`, `blocks_per_year` and `decimal_unit` MUST equal the values the
binary was compiled with, or the derivation refuses — the mismatch would
otherwise produce a node that mints on a schedule its peers do not share.

### Three values you are nailing down permanently

- **`epoch_length`, `blocks_per_year`, `decimal_unit`** — governance cannot
  reach these. Changing them later means a new chain.
- **`inflation_start_block` must be `0`.** Tokenomics-v3 P2 deleted the
  per-block mint and retired its governance parameter (id 3); the builder
  refuses any other value. Rewards come only from `reward_pool_initial`.
- **The validator payout fingerprints.** The builder now verifies that each one
  derives from the payout key beside it, so a copy-paste error is refused rather
  than stranding that validator's 10,000,000 DNAC self-bond at an address no key
  opens. It cannot check that the KEY is the right key.

### The distribution list does not travel on-chain

Only its Merkle root and leaf count are committed. Whoever will claim an
allocation needs the leaf data from you. Publishing it is part of the ceremony,
not something the chain does.

### Re-running the command

Safe and idempotent, but only for the SAME config: it compares the stored
genesis digest against the one your config produces. Same config → "nothing to
derive", exit 0. Different config → refusal, printing both digests. It will
never replace a chain in place.

### After the first successful start

`.witness_db_seen` appears in the data directory — written by the server, not by
the derive command (see `BOOTSTRAP.md`, "Who writes `.witness_db_seen`"). Its
presence is what arms the partial-wipe gate from then on. **It is normal for it
to be absent between the derivation and the first successful start.**

### Joining a node to an existing V2 chain

Not the ceremony — this is for a node added later, or one rebuilt from scratch.
Give it the chain id the ceremony printed (since R3 W3 the pin IS the 32-byte
chain id — a version-3 chain has no genesis block to pin a BlockID to; the
`chain-id` and `v2-genesis-pin` lines the ceremony prints carry the same
64-hex value):

```
nodus-server --v2-genesis-pin <64 hex chars> -d "$DATA_DIR"
```

It pulls the current genesis bundle (format v5, magic `NDS.GBUNDLE.v5\0\0`)
from peers. It carries the manifest, six genesis-time base tables in fixed order
(`validators`, `delegations`, `chain_config_history`, `supply_tracking`,
`validator_stats`, `v2_treasury`), and the canonical genesis document. The
root-layout K2 change removed `epoch_state` (v3 → v4); final pre-testnet W-A
added `v2_treasury` (v4 → v5). Current code refuses the retired v3/v4 magics.
See `nodus_witness_v2_bundle.{c,h}` and
[`2026-09-28-final-wipe-package-design.md` W-A / F1](../../docs/plans/2026-09-28-final-wipe-package-design.md).
This format history is not authorization for another network wipe.

On a scratch database, the joiner runs the current S20 migration ladder and
applies the bundle to replant genesis state. It adopts that state only if it
re-derives to the pinned
chain id AND its document's `app_hash` equals the ledger root the re-derivation
actually produced; a 128-hex value is refused outright. `--derive-v2-genesis` and `--v2-genesis-pin` are
mutually exclusive and the binary refuses both together — deriving and joining
are opposite intents.

### Joining by state sync instead of replaying from block 1 (optional, off by default)

Plan `docs/plans/approved/2026-12-10-statesync.md`; design and tests:
`ARCHITECTURE.md` section 20. A joiner that has the pin above can restore a
snapshot of the chain taken by other nodes at an epoch boundary S, fetch the
evidence window below S, and block-sync only from S + 1. Nothing changes in the
chain rules for a node with both settings off: it registers no state sync
channel, starts no state sync thread, writes no snapshot file, and runs the join
above unchanged. It does keep three node-local tables that no root, vote or
block validity reads: when its database opens it creates `v2_attendance_prereset`
(each epoch boundary copies the attendance counts into it, inside the boundary
transaction) and `v2_evidence_body_cache` (function `nodus_witness_db_ss_node_tables_ensure`, defined in
`nodus_witness_v2_schema.c` and called from `nodus_witness.c` at database open), and on every witness tick, whatever
the two settings say (plan 4.3 item 3), the retention tick keeps the
validator-set change-height light blocks it still holds in the table `cmt_ss_r1`
(`nodus_witness_ss_r1store.c`). This section was written from the source as
built; it has not been run on a live chain.

**Settings** (`nodus.json`, node-local, all default off; a malformed value
refuses the start):

| Key | On whom | Meaning |
|---|---|---|
| `state_sync_serve` | the nodes that serve | registers channels 0x60 / 0x61 / 0x62: serves snapshots and the light-block range, and keeps the retained validator-set change pairs |
| `snapshot_interval_epochs` = I, `snapshot_keep` = K | the nodes that produce | a snapshot at every boundary S with (S / E) % I == 0, K of them kept on disk under `<data dir>/snapshots/<S>/` (`meta`, `chunk.<i>`); 0 = no production |
| `state_sync_join` | the joiner | try a state sync before block sync from genesis |
| `state_sync_trust_height` + `state_sync_trust_hash` | the joiner, optional | the operator's own root (below); both or neither |
| `state_sync_backwards_cap` | the joiner, optional | the longest backwards walk of a manual root above S (default 25 x E) |

A snapshot is produced only at S % E == 0, only for S >= B1 + 2E (B1 = the first
generation-6 boundary) and only at a rule-set generation of 7 or higher (plan
5.1.3). The joiner needs at least two connected peers that list channel 0x62 (a
primary and a witness), and free disk for the restore database, which is built
in `<data dir>/.v2join.restore` and is about the size of the chain state.

**Procedure.**

1. On the serving nodes set `state_sync_serve`, `snapshot_interval_epochs`
   and `snapshot_keep`; restart (a settings change takes effect at the next
   start). A snapshot appears after the next qualifying boundary:
   `ls <data dir>/snapshots/*/meta`.
2. On the joiner: an empty data directory, the pin (`--v2-genesis-pin`, see
   above) and `"state_sync_join": true`. The joiner pulls the genesis bundle as
   before, derives and verifies the genesis-only database against the pin, and
   keeps it in `.v2join.tmp` as the fallback. It then chooses its root (below),
   restores the snapshot, backfills the evidence window, writes the durable
   unit and installs the restored database; block sync continues at S + 1.
   One attempt is made per process start.
3. Read the node log for the outcome (below).

**Where the root comes from.** In this order: the manual root, else the light
block stored by an earlier attempt (`<data dir>/state_sync_light.db`), else the
automatic root: a walk from the pinned genesis document that follows every
validator-set change forward and is checked against every connected peer that
answers (plan 4.3, 4.4). The automatic root needs no setting. A manual root is
the operator's own: `state_sync_trust_height` = a height H, and
`state_sync_trust_hash` = the 128 hex characters of the SHA3-512 header hash of
block H, taken from a node the operator trusts and NOT from the joiner's peers,
for example `sqlite3 <that node's witness db> "SELECT lower(hex(block_id)) FROM
v2_blocks WHERE global_height = <H>"`. A root at or below S must be younger
than the 48-hour trusting period; a root above S is reached backwards, counted
against `state_sync_backwards_cap`. A root the primary does not confirm is
refused ("the manual root was refused by the light client") and the attempt
falls back, below.

**Outcomes and what to do** (log lines of the node; the same path logs a reason
for every one):

| Outcome | Log line | Disk | What the operator does |
|---|---|---|---|
| Restored | `the restored database is adopted: block sync continues at the snapshot height + 1` | the node holds the chain from S (its evidence window below S is backfilled) | nothing; it block-syncs to the tip |
| Fell back | `state sync ended (<reason>): falling back to block sync from genesis` | the genesis-only database is adopted as without state sync | nothing is required; the join continues as it always did. The reason names what failed (no snapshot taken within the 5-minute discovery budget, no peer, a failed fetch, a failed restore check, no answering witness, a stale snapshot, a failed finish). One attempt per start: restart the node to try again |
| ATTACK | `STATE SYNC ATTACK: two chains verify from the pinned genesis ...` | `state_sync_attack.lock` in the data directory; nothing adopted | the node stops joining and refuses to join at every restart. Two validly signed chains exist from the pinned genesis: investigate the peers and the pin before anything else. The way out is the operator's own root: set `state_sync_trust_height` / `_hash` (the lock is then ignored for that root) or, only after the investigation, delete the file. With a manual root, the light client's own store lock is the lock |
| UNRESOLVED | `STATE SYNC UNRESOLVED CONFLICT: a witness holds another header ...` | `state_sync_unresolved.record`; nothing adopted, no lock | a peer holds a conflicting header and could not be examined within the bounded attempts (a silent or pruned peer that conflicts). Restart to try again, or give a manual root. The record names the height and the peer index |

A peer that does not answer the range request is not counted as a witness for
the automatic root; a conflicting peer that cannot be examined is the
UNRESOLVED case. A node that restarts after a killed attempt removes the
leftovers of that attempt (`.v2join.restore`, `.v2join.tmp`) itself; no manual
deletion is needed.

---

## 1.6 Mainnet genesis — a chain born at rule-set generation 8 (genesis document version 7)

Governing records: the approved plan `docs/plans/approved/2026-12-11-mainnet-genesis.md` and the operator's answers
`docs/plans/decisions/2026-12-11-mainnet-genesis-answers.md`. What the derivation does and why:
`ARCHITECTURE.md` section 21. The template, the checker and its test: `nodus/tools/genesis/README.md`.
This is the procedure for a NEW chain whose first block already runs every hard fork up to generation 8; it is not a
hard fork of a running chain and it does not authorize a wipe of the testnet. The testnet documents are versions 5 and
6 (§1.5) and stay as they are. No mainnet amount, key or time is written in this repository: the operator supplies
them (decision `2026-10-23-mainnet-scope-over-date.md`, "Change 2026-11-26": the tokenomics are expected to change).

### What the binary must be

- An EVM-enabled build with the production schedule constants (`epoch_length` 720, `blocks_per_year` 6307200,
  `decimal_unit` 100000000 — the template carries them). The document is refused by a build without the EVM
  (`NODUS_RT_GEN_MAX` is 2 there, so the birth generation 8 is not accepted) and by a build whose epoch length or
  governance window has no compiled generation-7 / generation-8 vote literal (epoch lengths 720, 15 and 30; windows 17280
  and 45 — `dnac.h`, `DNAC_CFG_RULESET_GEN_SLASH_D` and `DNAC_CFG_RULESET_GEN_GOV_D`; the config tool refuses the
  file and its log names "no compiled literal for switch id").
- Every validator and every joining node must run a binary with the SAME compiled ruleset tuples and switch literals:
  the document carries them (three pins and eleven switch rows), and a binary whose own values differ refuses the
  document at the derivation, at a joiner's pin check and at every open of the stored document.

### Preparing the document

1. **Decide the amounts and write the values file.** Copy `nodus/tools/genesis/testnet_v3.values` and change the
   amounts: `total_supply_raw`, `reward_pool_initial`, `gas_price_raw_per_unit`, `token_create_fee_raw`,
   `validator_count`, `self_stake_raw`, `max_commission_bps`, `allocation_<n>`, `treasury_<n>` (1..9) and
   `genesis_output_<n>`. Every key is required, none may repeat or be invented; the checker never falls back to the
   testnet numbers for version 7.
2. **Copy the template:** `cp nodus/tools/genesis/mainnet_v7.conf.template genesis.conf`, then replace every
   `REPLACE_ME_` marker: the birth generation (`8`), the genesis time (UTC milliseconds, written once), the seven
   validator public keys and their `owner` (128 lowercase hex, not all zero: the address that owns that validator's
   genesis self-delegation), the Foundation multisig address, the amounts of the values file and the `[param]` values.
   Keep the number of `[allocation]` and `[genesis_output]` blocks equal to the values file's; the order of the genesis
   outputs is part of the chain. A `[param]` block can be deleted: the config tool then writes that governed
   parameter's compiled default into the document (ids 4, 10-13, 15, 19-21, 25); the three ruleset pins, the eleven
   switch rows and the generation-7 evidence window are always filled by the tool from the binary and are not file keys.
3. **Check the filled file:**
   ```bash
   nodus/tools/genesis/check_genesis_conf.sh genesis.conf --values mainnet.values \
       --cli /path/to/nodus-cli --foundation-m 2 \
       --foundation-pubkey keyA/nodus.pk --foundation-pubkey keyB/nodus.pk \
       --foundation-pubkey keyC/nodus.pk
   ```
   Exit 0 = every check passed; exit 1 = at least one failed (each is printed); exit 2 = usage error. `--values` is
   REQUIRED for a version-7 file. The checker reads the amount and fee tables from that file, recomputes the
   Foundation multisig address through `nodus-cli msig address`, and checks the version-7 keys (birth generation, owner
   per validator, `[param]` blocks naming governed ids only, each once). It does not judge a `[param]` value against its
   range or the pins: the config tool and the derivation do.
4. **Check by derivation, with the real binary:** add `--derive /path/to/nodus-server` to the command above. The checker
   runs `nodus-server --derive-v2-genesis genesis.conf -d <temporary directory>`, prints `chain-id <64 hex>` and removes the
   directory. It prints only the chain id; the app-hash comes from the ceremony in the next section.

### The ceremony

Same file, byte for byte, on every validator (`sha256sum genesis.conf` must match on all of them); same preconditions as
§1.5 (no foreign chain database in the data directory, no leftover `.bootstrap_in_progress` / `.recovery_in_progress`).
On each validator:

```
nodus-server --derive-v2-genesis genesis.conf -d "$DATA_DIR"
```

(`--network-file <path>` additionally writes the derived chain id into an empty pin of that network file.) For a
version-7 document it prints three lines, also when the command is repeated on a data directory that already holds this
chain:

```
chain-id       <64 hex>
v2-genesis-pin <64 hex>
app-hash       <128 hex>
```

**Compare TWO values on every node, `chain-id` and `app-hash`.** A version-7 chain id is the hash of the document with
its `app_hash` blanked, so it does not contain the app-hash: two nodes can print the same chain id and hold different
genesis state. A node whose `app-hash` differs from the others' must not be started. Versions 5 and 6 print no
`app-hash` line (their chain id already contains it). Start the fleet only after both values are identical on all
nodes.

### What each node pins and checks

- **The document pins the binary.** The three ruleset identity tuples and the switch literals are fields of the
  document and therefore of the chain id; a node whose binary computes other values refuses to derive, to join, or to
  open the stored document.
- **A joining node pins the chain id.** `nodus-server --v2-genesis-pin <chain-id> -d "$DATA_DIR"` (§1.5, "Joining a node
  to an existing V2 chain"). The joiner pulls the genesis bundle and (1) recomputes the carried document's chain id and
  refuses before writing anything unless it equals the pin; (2) derives the genesis ledger from the document with the
  same function the ceremony uses; (3) requires the stored `chain_id == pin` AND `app_hash == the root that derivation
  just computed`; (4) requires the derived base tables to equal the carried bundle byte for byte. A bundle with an honest
  body and a wrong `app_hash` passes (1) and is refused after the derivation; the joiner's scratch directory is cleared
  before each attempt and after a failed one (`nodus_witness_v2_join.c:248`, `:345`).
- **A running node checks the `app_hash` at start.** For a version-7 chain the chain id no longer detects an altered
  `app_hash` field of the stored document; preflight check 5 (`GENESIS_APP_HASH_MISMATCH`) and InitChain at height 0
  compare it with the ledger's committed root instead.

### What the wallet's built-in node list needs from the ceremony

The wallet (web wallet, extension, Connect) and `nodus-light` start from a built-in list: the chain id, the entry nodes
(label, IPv4 address, key hash, whether the node has a browser entry), our owner addresses, and the two numbers of the
attack lock (§2.2 "A wallet release before a hard fork that changes the state root"). They are written in ONE file,
`shared/networks/<network>.json`, and `web-wallet/scripts/gen-networks.mjs` writes from it the constants of
`web-wallet/src/nodus/send-module.js`, the chain id and node table of `nodus/tools/nodus_light_checkpoint.h` and
`GENESIS_PIN` / `PERSISTENT_PEERS` of `website/install-node.sh`; `node scripts/gen-networks.mjs --check` (and
`web-wallet/test/networks-generated.test.js`) fails when one of the three differs from the file. The chain id of a version-7
chain exists only after the ceremony, so for a mainnet: (1) the ceremony, with `chain-id` and `app-hash` equal on every node;
(2) the network file with that chain id, the key hash of each entry node (its `identity/nodus.fp`), its address and our owner
addresses; (3) the generator; (4) every entry node must hold a certificate (§2.4) before the wallet release. **What the tree
has today:** only `shared/networks/nodus-testnet.json`, and the generator names that file in its own code (`FILES.json` in
`gen-networks.mjs`); a file for another chain, and a program that connects to every entry with exactly its key over 443 and
4001 and refuses the release when one fails, do not exist yet.

### Testing the tooling

`bash nodus/tools/genesis/test_check_genesis_conf.sh` (no chain binary, fixtures only, nothing left behind) tests the
checker and the template. The derivation and the born-at-8 engine are tested by `test_v2_gen`, `test_genesis_born`,
`test_genesis_t5b` and `test_genesis_t5c` (`cd nodus/build && ctest -R 'test_v2_gen$|test_genesis_born|test_genesis_t5b|test_genesis_t5c'`;
the three genesis tests are registered only in an EVM-enabled build, `nodus/CMakeLists.txt:3868-3888`), and the harness
scenarios `test_up_v2_birth.sh` / `test_cmt_born_gen8.sh` with `STAGEF_BIRTH_GENERATION=8`
(`nodus/tests/integration/stagef/README.md`).

---

## 2. Stop-all deploy

1. **Record the rollback point before touching anything:**
   ```bash
   git -C /opt/dna rev-parse HEAD      # write this down; it is your rollback target
   ```
2. Stop every node. Do not deploy any node until **all** are stopped:
   ```bash
   sudo systemctl stop nodus
   systemctl is-active nodus           # must print "inactive" on every node
   ```
   On a three-process host ("Three-process node" above) the stop set is the three
   units — the witness keeps running if only core is stopped:
   ```bash
   sudo systemctl stop nodus-core nodus-storage nodus-witness
   systemctl is-active nodus-core nodus-storage nodus-witness   # all "inactive"
   ```
3. Preserve the chain data. Take the backups required by §4.1 for a schema migration; §1 is the historical wipe archive recipe.
4. On each node, build the new version:
   ```bash
   cd /opt/dna && git pull && cd nodus/build && cmake .. && make -j$(nproc)
   ```
   The build must be clean. A node that fails to build must not be started.
5. Start every node, then verify per §3.

**One SSH session per node.** Do not write a 7-node `for` loop — a partial failure
inside a loop is very hard to reason about afterwards.

## 2.3 The 4004 p2p port (0.19.x → 0.20.0) — STOP-ALL, NO WIPE

0.20.0 replaces the witness port 4004 with a literal port of cometbft's p2p
layer (secret connection, MConnection, switch, PEX — `docs/ARCHITECTURE.md`
"The 4004 p2p port"). An old node cannot talk to a new one on 4004, so this is
§2's stop-all, **without** §1's archive: the chain continues on the same data
directories (decision `2026-09-26-witness-port-session.md`, "Deploy: zincir
SİLİNMEZ"). Proven on localhost by `test_p2p_stopall_nowipe.sh`.

1. **Publish the network file first** and point every node at it — nodus.json
   key `network_file` (or `--network-file <path>`):
   ```json
   { "v2_genesis_pin": "<the chain id, 64 hex>",
     "persistent_peers": ["<p2p id>@<ip>:4004", "..."] }
   ```
   A node's p2p ID is `nodus-cli -i <identity dir> whoami` → `P2P ID:`. A pin
   that differs from the chain the node holds REFUSES the start. A node with a
   chain and zero connected peers logs `this node holds a chain but has … 0
   connected` at ERROR every 60 s — it is not refused, but it cannot vote.
2. **Stop every node inside an idle window.** The consensus WAL moves from the
   chain database (SQLite `cmt_wal`) to `$DATA_DIR/cs.wal/wal`; 0.20.0 copies
   the old tail over ONCE at its first start (decision
   `2026-09-26-cmt-wal-file-group.md` item 6 AMENDED — log line
   `consensus WAL carry-over: N rows …`). Without that copy, a stop landing
   while ≥ 1/3 of the voting power has already signed at the next height halts
   the chain for good (proven: the scenario's negative control). The copy makes
   the stop safe at any moment; stopping right after a commit (an idle chain
   waits 60 s for the next block) keeps the carried tail small.
3. Build and start as §2 steps 4-5; verify per §3, plus on every node:
   `grep 'consensus WAL carry-over' <log>` (one line per node that held rows)
   and `grep 'persistent peer(s)' <log>`.

**0.20.3 is a consensus-rule change (chain-config param 2 refused) — STOP-ALL.**
A 0.20.2 node would commit a param-2 vote a 0.20.3 node refuses. Stop all,
build, start all (no wipe; the devnet had no param-2 row, checked 2026-09-28).
Then update Nodus Scan (node BEFORE explorer — the explorer needs
`dnac_v3_block` / `dnac_balance`): on the explorer host
`git -C /opt/dna pull && cmake -S /opt/dna/messenger -B /opt/dna/messenger/build
&& make -C /opt/dna/messenger/build -j$(nproc) dna-explorerd && systemctl restart
dna-explorerd`; the index rebuilds from height 1 (schema v2). Then the static
site per `website/deploy/README.md`.

**0.20.0 and 0.20.1 do not mix.** 0.20.1 adds a request digest (`rq`) to the
0x71 governance-approval response; a 0.20.0 node's response without it is
refused. 0.20.0 was never deployed — deploy 0.20.1 (or later) to every node in
the same stop-all.

**Rolling back 0.20.x → 0.19.x (and forward again).** 0.19.x reads only the
SQLite rows, so a node that signed at the next height under 0.20.0 has that
vote only in `cs.wal`. Therefore:
- Roll back only in an idle window, and on every node confirm, before
  starting 0.19.x, that `priv_validator_state.json`'s `height` is ≤ the chain
  tip (a node that has signed past the tip cannot replay that vote on 0.19.x;
  with ≥ 1/3 of the power in that state the chain halts).
- Before rolling FORWARD to 0.20.0 again, move each node's `cs.wal/` aside
  (`mv "$DATA_DIR"/cs.wal "$DATA_DIR/archive/cs.wal-$(date +%s)"`). The copy
  runs only when `cs.wal/wal` is empty; a `cs.wal` left from the first 0.20.0
  run would hide the rows 0.19.x wrote during the rollback.

---

## 2.2 Height-activated parameter (hard fork) — the HF-1 gas price procedure

### A wallet release before a hard fork that changes how the state root is composed

Every hard fork whose rule set changes the composition of the state root (the way the leg roots are joined up to the
`AppHash`, `dna_v2_state_proof_cp_verify_v9` in `shared/dnac/ledger_roots_v2.h`) needs a **wallet release** (web wallet,
Connect and extension, one number on every surface) that knows the new composition BEFORE the fork takes effect. The wallet's
proof check (`nodus/src/client/nodus_state_check.c`, `nodus/src/storage/nodus_storage_assign.c`) knows exactly one rule-set
generation, `NODUS_SA_RULESET_GEN` (8; "NDS.SYS.v9" and "NDS.STOR.v3", `nodus/src/storage/nodus_storage_assign.h`). The node
names its generation, and the wallet asks for it before it judges a proof. A wallet that is behind therefore does not take a
proof of the new shape for a lie: it marks no node, and when an ENTRY node names the newer generation too it shows "Update your
wallet. The network now uses rules this version does not know." (`UPDATE_WALLET_TEXT`, `web-wallet/src/nodus/update-notice.js`;
`updateRequired` is set only by an entry node's word, `node-book.js`). A learned node alone cannot cause the notice. Nothing false is accepted, but the wallet is limited
until it is updated. So the fork procedure below gets one more step:

- **Before the vote is sent**, the wallet release that carries the new composition is out on the three surfaces (the sites at
  their next opening; the extension only after the store's review, so allow for that time), and the extension and
  Connect bundles carry the same number as the web wallet.
- **If the examination of an attack case was finished for this release**, raise `clearNumber` (and `examinedHeight`) in
  `shared/networks/<network>.json` in the same commit; see `web-wallet/README.md` "The wallet's node list". Never raise them
  for an unrelated release.

### Live hard forks — testnet chain `a48d1a785500a1cd…` (genesis 2026-09-30)

The chain's own record is `chain_config_history` (one row per vote; the row is the same
on every node). Read it on any node:
`sqlite3 /var/lib/nodus/data/witness_*.db "SELECT param_id,new_value,effective_block,commit_block,hex(tx_hash) FROM chain_config_history ORDER BY param_id;"`.
**Add a row here in the same push as every new vote**, read back from 7/7.
**And give every fork its own dated roadmap item** (operator 2026-10-05: "bundan sonra da
ekleyelim"): `website/roadmap.html` + its Turkish keys in `website/app.js`
(`history.hf<N>.*`, date = the day the effective block was committed, read from Scan's block
time; text names the vote block and the effective block), plus the Wiki fork list in
`website/wiki/content.mjs`; then rebuild (`npm run build:portals`) and publish the site.

| Fork | Rule from the effective height | Param | Value | Voted in block | Effective block | Binary that introduced it | tx_hash (first 8 bytes) |
|---|---|---|---|---|---|---|---|
| HF-1 | gas price: an envelope with a non-SYSTEM leg pays `max(units × price, floor)` | 5 `GAS_PRICE_RAW_PER_UNIT` | 121 | genesis document (0) | 0 | 0.19.80 | `DE43BDFAD6600BF5` |
| HF-2 | governance approvals weighed by voting power (> 2/3); a touched domain that nets to zero applies | 7 `HF2_ACTIVE` | 1 | 724 | 1500 | 0.23.2 | `477E05BD7C62EE4A` |
| HF-3 | block bounded by cometbft's limits only (no 2 MiB / 2 097 152-unit bound); ProcessProposal checks gas price, committed replay, units ≤ INT64_MAX | 8 `HF3_ACTIVE` | 1 | 2206 | 2926 | 0.23.9 | `4CE838897C4F853B` |
| HF-4 | rule-set generation 2 (SYSTEM v7 / CORE v5): the registry switches at the end of H−1; CORE op 8 NAME_REGISTER (on-chain names) and the name-price params 10-13 are in force from H | 9 `RULESET_GEN2` | 4962894749133920991 (D2 = 0x44dfbe7ad3c75adf) | 2431 | 3151 | 0.23.10 | `BD84A28A3D3EE5B1` |
| HF-5 | rule-set generation 3: SYSTEM v8 / CORE v6 / EVM v2 — the EVM domain (domain 2) registered ACTIVE at the end of H−1; CORE op 9 EVMFUND; id 15 EVM_BLOCK_GAS_LIMIT in force | 14 `EVM_ACTIVE` | 188948158701949959 (D = 0x029f47596864d407) | 62425 | 79757 | 0.24.1 | `1D6A68F08EC42ED0` |
| HF-6 validator owner/node roles + archive storage, after HF-5 | rule-set generation 4 (SYSTEM v10 / CORE v9 — SYSTEM v10 and CORE v8 since HF-6 D2, khan decision `2026-10-13-kurultay-18-summary.md` item 3, the call layouts of UNSTAKE / VALIDATOR_UPDATE / STORAGE_EXIT changed and the ruleset hash does not commit layouts; CORE v9 since the payer binding, design `2026-10-03-hf5-validator-owner-stake` §2 "ÖDEYİCİ BAĞLAMA — han kararı 2026-10-13": a multisig (kind-3) CORE funding leg of an owner operation must be the vault the SYSTEM call's signed owner names — from the EVM generation 3 — only after HF-5 is in force; EVM v2 unchanged): at the end of H−1 the registry switches 3 → 4 AND the validator migration runs (keys re-valued to validator_id, each 10M bond → 2M bond + 8M Foundation-owned self-delegation, the Foundation accrual merge), the SYSTEM root becomes `NDS.SYS.v5` in H−1's own app_hash; from H: SYSTEM ops 7 STORAGE_REGISTER / 8 STORAGE_EXIT / 9 STORAGE_REPORT (no op 10: ROTATE_CONSENSUS_KEY was removed, khan decision `2026-10-13-kurultay-18-summary.md` item 1 — a used consensus key is burned for good, §2.7), the owner/node split for both roles (UNSTAKE / VALIDATOR_UPDATE / STORAGE_EXIT name their owner in the call, "C2", §2.6-§2.7), params 19 `STAKE_MIN` / 20 `POWER_CAP_BPS` / 21 `STORAGE_BOND` votable; the storage boundary gate opens at the first boundary ≥ H | 18 `RULESET_GEN_ROLES` (khan 2026-10-13; param 16 `RULESET_GEN_STORAGE` RETIRED — the new binary refuses it) | 7217855907516077065 (D4 = 0x642af9b4bf735409 since the payer binding / CORE v9 — 0x5922111a3501f58b at HF-6 D2 and 0x4dc61072d5982acd before it, neither ever voted; `DNAC_CFG_RULESET_GEN_ROLES_D`, from `shared/dnac/tests/hf6_vote_oracle.py`, design rev 6 §8.1) | 175307 | 176100 | 0.26.0 | `9C0C9A6B734742A4` |
| HF-8 delegation (and, rev 3, STAKE) requires an on-chain name; a vault may register one (**ACTIVE since block 300722** — voted 2026-10-21 in block 299994; 8/8 on nodus 0.26.19 before the vote; 300721/300722/300723 identical on 8/8) | a DELEGATE whose delegator is not exempt is refused unless the delegator's fingerprint owns a `v2_names` row (new delegations AND top-ups; UNDELEGATE, existing rows and payouts untouched). Under rule-set generation 4 and later (the testnet: generation 5) the rule is the SYSTEM DELEGATE leg's (decision D3, `2026-10-09-kurultay-16-hf6-storage-summary.md`; op 16 NAMEOWN2) and the exempt delegator is the validator row's OWNER (`delegator_fp == owner_fp`) — a node key is not the owner; the funding leg keeps 15 inputs. Under generations 1-3 it was the CORE SYSFUND leg's (exempt = same pubkey, funding leg ≤ 14 inputs). Rev 3 (decision amendment 2026-10-21; branch `hf8-stake-msig`): the same flag also refuses a generation-4/5 STAKE whose STAKER (`owner_fp`) owns no name (no exemption), and admits a NAME_REGISTER by a satisfied multisig (owner = the vault address, every input the vault's). No rule-set generation, no ruleset hash, no D moves | 17 `DELEGATE_NAME_REQUIRED` (number assigned in main merge order after storage's 16) | 1 | 299994 | 300722 | 0.26.19 (rev 3; the DELEGATE rule inert since 0.25.3) | — |
| HF-7 the roots generation (**ACTIVE since block 282684** — nodus 0.26.17, voted in 281957; snapshot design `docs/plans/2026-09-11-nodus-ledger-snapshot-design.md` §10) | rule-set generation 5 (SYSTEM v11 / CORE v10 — generation 4's descriptors with only the version moved, so every pre-A SYSTEM / CORE leg and every pre-A EVM envelope (its CORE EVMFUND leg) fails preflight at A; EVM v2 unchanged), from generation 4 only: at the end of A−1 the registry switches 4 → 5 and every head's `last_upd_hash` is seeded; A−1's own roots are SYSTEM `NDS.SYS.v6` / DomainHead v2 / GLOBAL v2 over the EMPTY replay root; from A: the `v2_replay` relation is the only replay guard and an envelope with expiry 0 or outside [H, H + 720] makes the block INVALID (never a failed item). Grace ERGONOMIC 720 blocks (khan decision B, 2026-10-20). Requires witness schema **S19** at the edge. Harness: `nodus/tests/integration/stagef/tests/test_cmt_hf7.sh` (standalone, ONE short-epoch build — no OLD/NEW rolling upgrade; **PASS 2026-10-20** at E15 on `18d6892fe`; its README row lists what it does not cover) | 22 `RULESET_GEN_ROOTS` | 8019891019285098644 (D5 = 0x6f4c60640dd57094, `DNAC_CFG_RULESET_GEN_ROOTS_D`, from `shared/dnac/tests/hf7_vote_oracle.py`; binds the 720 window only — khan decision C) | 281957 | 282684 | 0.26.17 | — |
| **HF EVM-ML-DSA** — the ML-DSA hard fork (**VOTED in 306182, effective 306911**, row identical 8/8; named by the operator 2026-10-22, "bunun adı da hf evm-ms-dsa olsun" — a name, not a number, so "HF-9" stays the keyed-tree fork; decision `docs/plans/decisions/2026-10-21-mldsa87-evm-precompile.md`) | from H a call to the tag address `0x66e24906…9cce` runs the ML-DSA-87 verification precompile (fixed context `nodus.evm.attest.v1`, 25 000 + 12 gas per 32-byte message word, message ≤ 65 536 B, output = the signer's 32-byte address or empty); below H the address is an ordinary account. Route B: the EVM rule-set tuple stays v2, no generation switch, no edge procedure. Grace ERGONOMIC 720 blocks (operator, 2026-10-21). Binaries on every node BEFORE the vote; the activation height is put to the operator first. Stateful vote rules (`nodus_witness_chain_config.c`, `CC_PARAM_MLDSA_ACTIVE`): (a) single use — any committed param-23 row refuses every further vote; (b) generation 3 (EVM) or later in force; (c) H − 1 not an epoch boundary. Every node logs `ML-DSA-87 precompile vote D 0x6994c9b548381d5c (param 23 MLDSA_ACTIVE)` at start-up after re-deriving D from its compiled precompile constants (it refuses to start on a mismatch) — compare that line 8/8 before the vote. Harness: `nodus/tests/integration/stagef/tests/test_cmt_mldsa.sh` (standalone, ONE short-epoch build; **PASS 2026-10-22** at E15; its README row lists what it does not cover — generation 3 only, no OLD/NEW rolling upgrade) | 23 `MLDSA_ACTIVE` | 7607927450973511004 (0x6994c9b548381d5c, `DNAC_CFG_MLDSA_ACTIVE_D`; tag `NDS.MLDSAACT.v1` and the 115-byte preimage DECIDED by the operator 2026-10-22; the oracle `shared/dnac/tests/nodus_mldsa_activation_oracle.py` is SELF-DERIVED, re-derived independently from the decision text 2026-10-22 — MATCH) | 306182 | 306911 | 0.26.22 | `884DAC93662229BE` |
| **HF-9** — the keyed-trie generation (**VOTED in 621821, IN FORCE from 639200** (edge at the end of 639199, 2026-11-10 10:59:48Z; edge line, roots 639198-639202 and the 639360 boundary line identical 8/8, read 2026-11-10 11:28Z), row identical 8/8, read 2026-11-09 12:34Z; operator 2026-11-09: "gönder onaylıyorum."; shadow-window acceptance record `docs/plans/2026-11-09-hf9-shadow-acceptance.md` (local); plan `docs/plans/approved/2026-11-04-hf9.md`; mechanism `ARCHITECTURE.md` "HF-9"; procedure "HF-9" below) | rule-set generation 6 (SYSTEM v12 / CORE v11 — generation 5's descriptors with only the version moved), from generation 5 only: at the end of A−1 the registry switches 5 → 6, the eight keyed Patricia tries (utxo, tokens, claims, names, registry, segments, validator-set snapshots, attendance) are built from the rows and the dirty capture is switched on; compositions `NDS.CORE.v4` / `NDS.SYS.v7` / `NDS.STOR.v3`; from the first storage boundary at or after A segment holders are chosen by rendezvous (highest SHA3-512 score), R copies from param 25 (default 4, range 4..16), member cap 1024 (256 before). Grace SAFETY (`DNAC_CHAIN_CONFIG_GRACE_SAFETY_BLOCKS`, 17 280 in a production build). Requires witness schema **S20** at the edge. Harness: `nodus/tests/integration/stagef/tests/test_cmt_hf9.sh` (stagef README row states what it ran and what it does not cover). The vote is judged under generation EXACTLY 5, once, with HF-2 active, and neither `H−1` nor `H` an epoch boundary | 24 `RULESET_GEN_TRIE` (then 25 `STORAGE_COPIES`, votable only under generation 6, wait one epoch) | 2239036617079959109 (D6 = 0x1f12a7f0b824ae45, `DNAC_CFG_RULESET_GEN_TRIE_D` in `dnac.h`, from `shared/dnac/tests/hf9_vote_oracle.py`; binds the generation-6 pins, the 5 → 6 spec version 1, the compiled Foundation owner and the constants [1024, 4, 4, 16]) | 621821 | 639200 | 0.26.35 | `849FD420098EB9F6` |
| **HF-10** — the slash generation (**VOTED in 1163263, IN FORCE from 1190000** (edge at the end of 1189999, 2026-12-11 02:47:13Z; every node logged `HF-10: rule-set generation 6 -> 7 … at the end of height 1189999`; global_root and block_id at 1189999, 1190000, 1190001, 1190010 identical 8/8, read 2026-12-11 02:54Z), row identical 8/8; 8/8 (7 Foundation + 62.171.136.77) on nodus 0.26.37 before the vote; operator 2026-12-09: "10. hard fork icin yuksekligi onayliorum", "oylamaya onay veriyorum"; proposed from EU-5, round 1 7/7 approvals; plan `docs/plans/approved/2026-12-04-hf10.md` (local); procedure "HF-10" below) | rule-set generation 7: the double-vote evidence pool and slashing, attack evidence, trie legs 9-13 and the second dirty capture (witness schema **S21**); grace SAFETY (17 280 in a production build); judged under generation EXACTLY 6, once, with HF-2 active, neither `H−1` nor `H` an epoch boundary | 26 `RULESET_GEN_SLASH` | 8205476130458692126 (D7 = 0x71dfb510f0efea1e, `DNAC_CFG_RULESET_GEN_SLASH_D` in `dnac.h`) | 1163263 | 1190000 | 0.26.37 | `731363910D4E587C` |
| **HF-11** — the governance generation (**VOTED in 1190570, IN FORCE from 1208000** (edge at the end of 1207999, block 1208000 at 2026-12-12 10:33:17Z; every Foundation node logged `HF-11: rule-set generation 7 -> 8 … at the end of height 1207999` once, 0 error-priority lines in nodus-witness/nodus-core over the following 5 h; global_root at 1208100 identical 7/7 on the Foundation nodes, read 2026-12-12 11:00Z; 62.171.136.77 not read), row (param 27, value 2046839542645648332, effective 1208000, commit 1190570) identical 8/8 (md5 8468bb51b618), read 2026-12-11 right after its commit; 8/8 (7 Foundation + 62.171.136.77) on nodus 0.26.38 `986030b9a` before the vote, 0 pending chain_config rows at tip 1190568; operator 2026-12-11: "1 uygun 2 evet 3 evet" (height 1208000, pre-vote inventory, main casts the vote); proposed from EU-5, round 1 7/7 approvals; plan `docs/plans/approved/2026-12-09-hf11.md` (local); procedure "Procedure from rule-set generation 8 (HF-11)" below) | rule-set generation 8: the validators' stake-weighted governance (`nodus-cli governance propose|vote|status`, GOV_PROPOSE / GOV_VOTE, tally after 17 280 blocks), the cometbft v0.38.27 block-time median from the activation height, the lagging-binary stop (witness schema **S22**); grace SAFETY (17 280); judged under generation EXACTLY 7, once, with HF-2 active, neither `H−1` nor `H` an epoch boundary | 27 `RULESET_GEN_GOV` | 2046839542645648332 (D8 = 0x1c67d5b82b9debcc, `DNAC_CFG_RULESET_GEN_GOV_D` in `dnac.h`) | 1190570 | 1208000 | 0.26.38 | `78E281F402DB830A` |
| Storage-offline rule (chain setting 28, no rule-set generation; **VOTED in 1522926, IN EFFECT from 1556480**, row identical 8/8 and global_root + block_id at 1522927 identical 8/8, read 2026-12-29 19:08Z at 1522935; operator 2026-12-28: "Onaylıyorum."; section "Setting 28") | after 24 failed storage epochs in a row a storage node is skipped when files are placed (before: 3) | 28 `STORAGE_FAIL_LIMIT` | 24 | 1522926 | 1556480 | 0.27.4 | `CBF67E0559484ED7` |
Read 2026-10-20: HF-7 ACTIVE on 8/8 (the 7 Foundation nodes + the operator's node 62.171.136.77,
all on nodus 0.26.17 `540b9238a`, rolled one at a time before the vote, schema S19 at open, no backups
by the operator's choice) — before the vote the four newly rooted tables were compared read-only on
8/8 (v2_balance_copy 99 rows, active_count 8, v2_storage_set_members 12 rows, v2_storage_segments
16 rows: identical digests; every head's latest update equal to its history row at the head's
height); the param-22 row (`22|8019891019285098644|282684`, commit 281957, proposed from EU-5,
round 1 8/8 approvals) identical on 8/8; every node logged `HF-7: rule-set generation 4 -> 5 and
the head last_upd_hash seed at the end of height 282683 (param 22 RULESET_GEN_ROOTS, D5
0x6f4c60640dd57094); height 282684 is judged under generation 5`; at 282682 / 282683 / 282684 /
282685 global_root and block_id identical on 8/8 (the root changes composition at 282683);
`ruleset-info` generation 5, SYSTEM v11 `bbd0a18d…`; no CMT_FAULT.
Read 2026-10-13: HF-6 ACTIVE on 7/7 — the param-18 row (`18|7217855907516077065|176100`,
proposed in 175307) identical on 7/7, the seven nodes on 0.26.0; at 176099 / 176100 / 176101
block_id, global_root and domains_root identical on 7/7 (176100 committed 2026-10-13 22:14:46 UTC);
every node logged the 3 → 4 switch at the end of height 176099 and the migration (7 validators
re-keyed, 7 consensus keys, 23 delegations — 16 before, +7 the 8M self-delegations — 69 balance
copies, 7 accruals merged). Re-read 2026-10-14 on EU-1: `nodus-cli ruleset-info` → generation 4,
SYSTEM v10 `a012cc08…`, CORE v9 `964f3006…`.
Read 2026-10-07: HF-5 ACTIVE on 7/7 — every node logged "Nodus EVM: rule-set generation
2 -> 3 and the EVM domain registered ACTIVE at the end of height 79756 (D
0x029f47596864d407)", no CMT_FAULT, state_root identical 7/7 at 79771; the seven nodes
on 0.25.4 (rolled from 0.25.2 before H; EVM code unchanged between the two).
Read 2026-10-06: the HF-5 row on 7/7 (identical; proposed from EU-5, 7/7 approvals; the
seven nodes on 0.24.1 — 0.24.0 was never deployed).
Read 2026-10-02: the HF-4 row on 7/7 (identical; proposed from EU-5, 7/7 approvals; the
seven nodes on 0.23.10 with identical D2/commit/consensus-constants startup lines, the web
wallet, Connect, explorer and Scan released before the vote). The HF-3 row on 7/7 (identical; proposed from EU-5, 7/7 approvals); the
HF-1 and HF-2 rows on EU-5 (the HF-2 row was read on 7/7 when it was voted, 2026-09-30). A node that was not on the introducing binary when a vote committed
diverges at that block — recovery at the end of this section. A binary that carries the
"update required" log line (added 2026-10-20 on top of nodus 0.26.17's source; the first release
number that ships it is set at release) says so in its own log when the vote
names a param id it does not know: `UPDATE REQUIRED: a chain_config proposal names param <id> …`
(where and when it is printed: the recovery list at the end of this section). Binaries before
it print nothing of the kind.

The HF-6 row was voted in 175307 and is in force from 176100 (design
`docs/plans/2026-10-03-hf5-validator-owner-stake-design.md` rev 6 §8, §8.1; decisions
`docs/plans/decisions/2026-10-08-kurultay-14-hf6-summary.md` and
`docs/plans/decisions/2026-10-09-kurultay-16-hf6-storage-summary.md`; released in 0.26.0). The
paragraphs below are the procedure as it was run; they stay as the record and as the shape of the
next generation switch. Storage opens INSIDE HF-6's single vote (Kurultay #14 K12 / #16 item 1): ONE rule-set
generation 4 carries the archive storage reward, the validator owner/node split and the storage
owner/node split. **The former "HF-7 storage reward" placeholder row is retired** (khan
2026-10-13): there is no separate storage fork any more; HF-8 keeps its number (decision
`2026-10-05-hf-numbering-evm-hf5.md` "Ek 2026-10-07").

**Param 16 (`RULESET_GEN_STORAGE`) on the LIVE chain.** The storage-only generation 4 of release
0.25.0 (fd89dfbe) made param 16 votable in every node binary from 0.25.0 to 0.25.x; since all seven
nodes run 0.26.0+ the chain refuses it, and no node may ever be rolled back below 0.26.0 to propose
it — **do NOT propose it**. The text below is why, as it stood during the rollout. An HF-6 binary
RETIRES it (scalar rules, client mirror and nodus-cli refuse id 16 — the id-1 treatment), so during
a mixed rollout a param-16 proposal is accepted by the old binaries and refused by the new ones: a
split at the block that commits it. And a param-16 row committed at ANY height makes every param-18
vote refused forever (stateful rule (a') below) — HF-6 unreachable on that chain without a further
fork. Read `chain_config_history` on 7/7 before the param-18 vote (the SQL at the top of this
section): there must be no `param_id = 16` row.

**The vote: param 18 `RULESET_GEN_ROLES`, value exactly D4.** It follows the HF-4 procedure below
with param 18 in place of param 9 (`nodus-cli chain-config propose --param RULESET_GEN_ROLES --value
7217855907516077065 --effective <H>`; the CLI prints D4 in its usage), class ERGONOMIC (H ≥ the
committing block + 720), and the stateful rules (`nodus_witness_chain_config.c`,
`nodus_chain_config_stateful_rules_ex`), each a verdict on every node: (a) single use — no param-18
row at any height; (a′) no param-16 row at any height; (b) HF-2 in force; (c) judged under rule-set
generation EXACTLY 3 — HF-5's EVM_ACTIVE edge must have passed, and the generation-4 edge can never
fall in the EVM edge's block; (d) H−1 not an epoch boundary (H − 1 is the migration block); (e) H
not an epoch boundary either (the first block under the new rules) — so choose H with
`H % 720 ∉ {0, 1}`. EVM-only (decision `2026-10-05-storage-reward-is-for-archive.md` K10): a
binary built without `NODUS_EVM_ENABLED` (the messenger tree, Windows) carries neither generation
3 nor 4 and stops at the EVM edge.

**D4 and the startup line.** D4 = `DNAC_CFG_RULESET_GEN_ROLES_D` = `0x642af9b4bf735409`
(7217855907516077065) in `dnac.h`, from the independent oracle `shared/dnac/tests/hf6_vote_oracle.py`
(design rev 6 §8.1: the generation-4 pins, the 3 → 4 spec version, the K8 Foundation owner and nine
compiled constants). The generation-4 pins are SYSTEM v10 (rules 1..9)
`a012cc08bbf96524…09bb662a`, CORE v9 `964f300629cdbea0…4cb0aac0` and the SYSTEM policy (ops 1..9)
`0aa4c690a05af882…25922766` — byte-equal to the EVM generation's policy, the same op set — all from
`shared/dnac/tests/storage_oracle.py` (S1 / S2 / S3; `nodus_ruleset_pins.h` regenerated). CORE moved
8 → 9 with the payer binding (a kind-3 SYSFUND leg must be the vault the SYSTEM call's signed owner
names — design `2026-10-03-hf5-validator-owner-stake` §2 "ÖDEYİCİ BAĞLAMA — han kararı 2026-10-13").
Earlier values were never voted and no binary carries them: `0x5922111a3501f58b` (HF-6 D2, CORE v8
`db32614f…`) and `0x4dc61072d5982acd` (SYSTEM v9 with op 10, CORE v7). Every EVM-enabled node re-derives it at start (runtime selfcheck) and **refuses
to start** if the compiled literal does not match its own pins, owner and constants. The startup log
carries the line
`HF-6 rule-set generation 4 vote D4 0x642af9b4bf735409 (param 18 RULESET_GEN_ROLES, switch spec v1), built from git commit …`,
compared on 7/7 before the vote exactly as the D2 line is before param 9. At the edge every node logs
`HF-6: rule-set generation 3 -> 4 and the validator migration at the end of height <H−1> (param 18 RULESET_GEN_ROLES, D4 0x642af9b4bf735409); height <H> is judged under generation 4`.
Production builds define neither override. **Test builds only:** a harness build that compiles its
own owner (`-DDNAC_HF6_FOUNDATION_OWNER="{…}"`) must also pass that owner's D4
(`-DDNAC_CFG_RULESET_GEN_ROLES_D=0x…ULL`); a build with one and not the other refuses to start on
every node. `nodus/tests/integration/stagef/stagef_hf6_owner.sh` prints both flags, the D4 taken from
`hf6_vote_oracle.py --owner <fp>` (stagef README row).

**Rollout.** The HF-6 binary carries witness schema S18 (the roles table the edge requires), so every
node goes through §4.1 (stop, copy the data directory, start the new binary) — the HF-5 row's shape —
one node at a time; the vote only after 7/7 run it, their D4 startup lines are identical and the
param-16 read above is empty. A node not on the HF-6 binary when the param-18 vote commits refuses
the proposal (its scalar rules do not know id 18) and diverges at that block (recovery at the end of
this section). Before the vote: the harness scenarios (`test_hf6_edge.sh`, `test_storage_archive.sh`
— both vote param 18 with the CLI's D4), every client that builds generation-4 envelopes, and the
roadmap / Wiki / Scan fork item.

**Historical HF-8 pre-vote record (2026-10-21).** The following paragraphs and
checklist retain the pre-vote state, including then-open client and harness items.
The dated activation row above records the later vote in 299994 and activation
from 300722; this checklist is not a current pending-activation status.

At the time of this record, the HF-8 row was a PLACEHOLDER (design `docs/plans/2026-10-07-delegate-name-required-design.md`
rev 2 §1, Kurultay #11; number: decision `2026-10-05-hf-numbering-evm-hf5.md` "Ek 2026-10-07"):
nothing had been voted; the code was in every node binary since 0.25.3 (135d1b2e) and INERT until a param-17 row exists (the
hooks plan, read and charge exactly as before). Since HF-6 the rule that would switch on is the generation-4 one
(decision D3, `docs/plans/decisions/2026-10-09-kurultay-16-hf6-storage-summary.md`, operator "a"): the SYSTEM DELEGATE
leg reads the delegator's name (`nodus_witness_rt_native.c` `rtn_deleg2_name_gate` / `rtn_delegate2_exec`, op 16
NAMEOWN2) and exempts only the validator's OWNER (`delegator_fp == owner_fp` of the row); the CORE funding leg is not
gated under generation ≥ 4 (`rtn_sysfund_name_gate`'s generation-4 arm) and keeps 15 inputs. On the testnet the
genesis validators are owned by the Foundation vault (HF-6 migration), so a validator's NODE key delegating to its own
validator needs a name too; the Foundation's own self-delegations are exempt. The design doc
(`docs/plans/2026-10-07-delegate-name-required-design.md` §1, still the CORE / 14-input wording) predates D3;
`nodus/docs/ARCHITECTURE.md`'s HF-8 section states the generation split since the HF-8 pre-vote package (branch
`hf8-pkg`). Activation decision: `docs/plans/decisions/2026-10-21-hf8-activation.md` (vote once every test passes,
effective 720 blocks after the vote; its 2026-10-21 AMENDMENT widens the same flag to STAKE — the STAKER's name, the
generation-4 STAKE call's `owner_fp`, never the node key — and to a multisig NAME_REGISTER whose owner is the vault and
whose every input must be the vault's: in nodus 0.26.19 (HF-8 design rev 3, Kurultay #33;
`nodus/docs/ARCHITECTURE.md` "HF-8 rev 3"), so a 0.26.19+ binary switches on all three rules at the one H, an
older binary (0.25.3 … 0.26.18) only the DELEGATE rule — after H an older node computes a different state at the
first block carrying a nameless STAKE or a vault NAME_REGISTER and stays stuck there (the `test_cmt_hf1_gas_upgrade.sh`
N5a shape: a restart does not recover it, wipe + pin rejoin does); older nodes holding ≥ 1/3 of the power stop the
chain. Hence 8/8 on 0.26.19 BEFORE the vote). It is the HF-2 / HF-3 shape — a
one-way flag (value exactly 1, no single-use rule, grace ERGONOMIC), NOT a rule-set generation,
so there is no switch at H−1, no new startup line and no literal to compare; one stateful rule:
the vote is refused unless rule-set generation ≥ 2 judges it (names must exist — on the testnet
chain generation 2 is in force since HF-4). Its vote follows the HF-2 procedure below with
`--param DELEGATE_NAME_REQUIRED --value 1`, ONLY after 7/7 run a binary that carries it (a node
without it would admit, at and after H, a nameless DELEGATE the others refuse — it diverges at
that block; with rev 3 the same holds for a nameless STAKE, and a node without rev 3 refuses a
vault's name registration the others apply — so EVERY node runs the rev-3 binary BEFORE the vote,
not merely before H, since H = vote + 720). Pre-vote checklist (read 2026-10-21 on branch `hf8-prevote`, base 086b64fa2):
- Vote acceptance under generation 5: the stateful rule is `judging_generation >= 2`
  (`nodus_witness_chain_config.c` `CC_PARAM_DELEGATE_NAME_REQUIRED`), so it passes; scalar exactly 1, grace ERGONOMIC.
  `chain-config propose` builds its envelope with the node-selected SYSTEM ruleset version and the shared expiry
  helper (`nodus-cli.c` `cc_appr_build_pass1` → `cli_env_expiry`, tip + 90 — inside generation 5's [H, H + 720]), the
  helper `test_cmt_hf7.sh` proved for a SPEND under generation 5. No chain-config vote under generation 5 has been run
  in the harness (`test_cmt_hf7.sh` casts all its votes before A) — the generation-5 HF-8 scenario below would be the
  first.
- Roadmap / Wiki / Scan fork item: present, marked "later"; its self-delegation sentence corrected to the owner rule
  (commit 0cdb8ead0). DONE.
- nodus-cli `v2-envelope delegate` help: corrected to the generation-4 rule (commit 343c6c4bc). Name pre-check:
  WRITTEN on branch `hf8-pkg` (commit b9aba9e7d) — it prints `delegate_name_required at tip + 1: 0|1|unknown` and,
  when the rule is 1, refuses a nameless non-exempt delegator before signing ("This identity has no chain name. …");
  `--no-name-precheck` sends it to the node regardless. Compiled; NOT run.
- Node RPC field: WRITTEN on branch `hf8-pkg` (commit 93223558d) — `dnac_fee_info` key `delegate_name_required` (uint
  0 / 1) = param 17 as the chain judges it at tip + 1 (the engine's own read, `env_delegate_name_required`, statement
  for statement); client `nodus_client_dnac_delegate_name_rule` answers ON / OFF / UNKNOWN (an older node without the
  key = UNKNOWN, never OFF). Unit test `test_hf4_names` client_decoders written, NOT run. Needs a node release + deploy
  before any client can rely on it (the operator's word, decision `2026-10-21-hf8-activation.md` "Not covered").
- Harness: `test_cmt_hf8_delegate_name.sh` PASSED 2026-10-07 but proves the generation-2 rule only (its header and README
  row say so since commit fd173ac5d). Its `delegate()` now passes `--no-name-precheck` (branch `hf8-stake-msig`), so step
  7 meets the node's CheckTx text again with a CLI carrying the pre-check; NOT re-run. Generation-5 scenario
  `test_cmt_hf8_gen5.sh`: WRITTEN on branch `hf8-pkg` (commit 77e44e12f; the six-vote path of `test_cmt_hf7.sh`, a name,
  the param-17 vote, a nameless non-owner refused at CheckTx with `domain 0 op 2: runtime exec refused (rc -1)` and by
  the CLI pre-check, a node key refused, a named delegator and the TEST owner landing, the field 0 / 1; needs a
  TEST-OWNER build — `stagef_hf6_owner.sh`), extended on `hf8-stake-msig` with rev 3 (steps 7b, 10, 11: the CLI refusing
  a vault name below H; after H a vault's name registered and looked up 7/7, a member's coin refused by the co-signer,
  a nameless STAKE refused by the CLI and at CheckTx with `domain 0 op 1: runtime exec refused (rc -1)`, a named STAKE
  landing; it now also needs the bring-up's genesis 2-of-3 coin files and python3). OPEN: its harness run (not run by
  its author).
- Web wallet / Connect pre-check and its plain-language error ("register a name first, wait for it to be confirmed"):
  OPEN — unblocked by the RPC field above once the node release carrying it is deployed. The validator's owner (for the
  exemption) is in the `dnac_validator_list_query` answer (`"owner"`, `nodus_witness_handlers.c`), the name in
  `dnac_name_of`; an UNKNOWN answer (an older node) must mean "no pre-check", never "rule off". The 14-input cap is NOT a
  client item under generation ≥ 4 (the shared builder `nodus_v2_stake.c` already uses 15 for a generation-4 DELEGATE).
- The decision's 2026-10-21 amendment (STAKE + multisig NAME_REGISTER under param 17): WRITTEN on branch
  `hf8-stake-msig` (design rev 3, Kurultay #33 fixes: the CheckTx owner-key helper derives the vault too — without it
  every multisig registration would FAULT CheckTx; the STAKE read plan [7][13][16][17] with the count checked before any
  read; vault-only funding). Unit tests `test_hf6_stake` A8, `test_hf4_names` 6b, `test_hf8_msig_name`,
  `test_v2_name_build` N5 written and compiled, NOT run; ctest + the harness run OPEN. Client items: nodus-cli `name
  register --msig`, `msig sign` / `msig combine` of a vault name, `v2-envelope stake2` name pre-check — compiled, NOT
  run. NOT covered: the web wallet (its vault UI and stake flow call none of the new functions), the explorer (its
  `item_names.owner` reads the first input's owner — per Kurultay #33 fable-r1, `explorer/src/exp_db.c` :165-169; with
  vault-only funding the first input is the vault's; not re-read here).
- Before the vote: every live node on the rev-3 binary (all three rules switch at the one H; a mixed fleet diverges at
  the first STAKE or vault name after H).
- The vote itself, its effective height and the harness run: the operator's / ORCHESTRATOR's.
Operational notes: CheckTx judges committed state at tip + 1, so a
user registers a name, waits for it to land, then delegates; 2 of the 8 live delegators had no
name on 2026-10-07 (design §0 — not re-read here) — their existing delegations stay, only new
delegations and top-ups need the name.

### Procedure

Decisions: `docs/plans/decisions/2026-09-25-gas-price.md`,
`docs/plans/decisions/2026-09-26-hard-fork-lagging-node.md`. Mechanism:
`ARCHITECTURE.md` "HF-1". Proven on localhost only, at grace 15/15
(`test_cmt_hf1_gas_upgrade.sh`, both modes PASS) — the LOGIC of the cutover, nothing
about the production grace (720 blocks).

**Why the order matters.** A binary older than the rule does not know the parameter
id. When the vote's envelope lands in block R, the old binary refuses that ITEM (item
code 7) but still COMMITS block R — its chain_config state now differs from every new
node's, so on block R+1 it reports `wrong Block.Header.AppHash` and stops participating
(`CMT_FAULT in cmt_cs_step`). It diverges at the VOTE's block, not at the activation
height. If nodes holding more than 1/3 of the voting power are still old, the whole
chain halts.

1. **Rolling binary upgrade, one node at a time** (§0 rules: one SSH session per node,
   record the rollback commit). No wipe — while no row for the new parameter exists the
   new binary produces the same roots as the old one. After each node: it is back at the
   tip, the chain advanced, and 7/7 agree (§3).
2. **Verify 7/7 are on the new binary BEFORE voting.** On every node:
   `journalctl -u nodus | grep 'Nodus v.* running'` (`nodus_server.c` startup line)
   shows the new version as the LAST such line. (Earlier text also told you to look for
   the absence of a `PEER SCHEMA MISMATCH` line; no code emits that line since 0.20.0 —
   see the warning at the top of this file — so its absence proves nothing. The version
   line is the only check.) There is no on-chain "how many upgraded" indicator yet
   (planned: `docs/plans/decisions/2026-09-26-governance-before-testnet.md`), and the code
   does not enforce 7/7: an approval collects as soon as seats holding more than 2/3 of the
   committee power run the new binary — 7/7 first is procedure.
3. **Vote** with the new CLI:
   `nodus-cli chain-config propose --param GAS_PRICE_RAW_PER_UNIT --value <P> --effective <H>`
   (`<P>` ≤ 1 000 000; `<H>` ≥ tip + grace, ERGONOMIC class). The row must appear
   identically on 7/7 (`chain_config_history`: param_id 5, same commit_block and tx_hash).
4. **Before H** nothing changes (the rule is off). **From H** every envelope with a
   non-SYSTEM leg must pay `max(res_max_total_units × P, 0.01)`; underpayers are refused
   at CheckTx and, if carried in a block, refused per item with code 9. Wallets/CLIs must
   read `gas_price` from `dnac_fee_info` (the 0.19.80 CLI does). An old CLI's floor-fee
   transfer still passes while `units × P` stays under the floor.
5. **Turning it off**: vote the same parameter to 0 at a later effective height.
   ⚠ The shipped CLI's approval round 2 re-asks every seat within 5 s and hits the
   per-proposer rate limit, so a vote with ANY non-approving seat fails today — a price
   change needs all seats to approve in round 1 (HF-1 red-team R3-F1; the real fix is the
   on-chain governance package).

**HF-2 — the same procedure for chain-config param 7 `HF2_ACTIVE`** (design
`docs/plans/2026-09-30-gov-weight-netzero-design.md` rev 2; mechanism
`ARCHITECTURE.md` "HF-2"). From H, governance approvals are weighed by voting
power (> 2/3) instead of seats, and a block whose touched domain nets to zero
applies instead of stopping every node.
1. **Rolling binary upgrade to the HF-2 build, one node at a time**, as step 1
   above. Before the vote the HF-2 binary decides every block exactly as 0.23.1
   (the consensus-read envelope bound stays 3 075 — ARCHITECTURE.md "HF-2",
   "Byte-identical while off").
2. **Verify 7/7 are on the HF-2 binary BEFORE voting** (step 2 above). An old
   binary refuses id 7 per item (code 7), commits the vote's block anyway and
   halts on the next header — the same lagging-node rule and recovery as HF-1.
3. **Vote under TODAY's rule — seats**:
   `nodus-cli chain-config propose --param HF2_ACTIVE --value 1 --effective <H>`
   (`<H>` ≥ tip + 1 + 720, the ERGONOMIC grace). The value domain is exactly 1; there is no
   "off" vote. The row must appear identically on 7/7 (`chain_config_history`:
   param_id 7).
4. **Before H** nothing changes. **From H** every CHAIN_CONFIG approval set must
   carry > 2/3 of the governing committee's voting power (`nodus-cli witness`
   prints the threshold). The online `propose` still uses the seat count for its
   own early abort (it cannot read param 7); a proposal it submits is judged by
   the chain's power rule. The offline `v2-envelope chain-config` follows the
   power rule itself.
5. **Every later hard fork is voted under the power rule** (decision
   `2026-09-30-governance-stake-weight-and-power-cap.md` item 1: this is the
   activation path of the others).

**HF-3 — the same procedure for chain-config param 8 `HF3_ACTIVE`** (design
`docs/plans/2026-10-01-hf3-comet-block-bounds-design.md` rev 3; decision
`docs/plans/decisions/2026-10-01-hf3-comet-only-block-bounds.md`; mechanism
`ARCHITECTURE.md` "HF-3"). From H a block is bounded by cometbft's consensus params only
(`Block.MaxBytes` 22 020 096 and the 3 075-envelope bound): the 2 MiB envelope-byte bound
is not checked, the global unit budget and every quota-0 domain's budget are unbounded
(today ≤ 255 one-in/one-out spends per block; afterwards up to ~3 000 envelopes), a
declared `res_max_total_units` above `INT64_MAX` is refused, and ProcessProposal refuses
a block carrying an envelope that underpays the gas price or is already committed. The
decision orders HF-3 BEFORE the nodus component split (answer 8).
1. **Rolling binary upgrade to the HF-3 build, one node at a time**, as step 1 above.
   No wipe: with no param-8 row the HF-3 binary decides every block exactly as the binary
   it replaces (ARCHITECTURE.md "HF-3", "Byte-identical while off") — HF-3 is inert until
   voted.
2. **Before the vote — all of the following, on every validator:**
   - **Per-node version check.** Each node's own log shows the HF-3 build's
     `Nodus v… running` line as the LAST such line (step 2 above). Do NOT rely on the
     absence of a `PEER SCHEMA MISMATCH` line — nothing has emitted it since 0.20.0. An
     old binary does not know id 8: it refuses the vote's item, commits the vote's block
     anyway and diverges there — at the VOTE's block, whatever the grace. Recovery is
     the one below (decision `2026-09-26-hard-fork-lagging-node.md`): wipe +
     genesis-pin rejoin on the HF-3 binary; a restart alone does not recover it.
   - **6 live peers per validator (full mesh on 4004).** A post-H block can reach 22 MB;
     over one link at 5 120 000 B/s that is ≥ 4.3 s, longer than `timeout_propose` in
     rounds 0-2, so a validator fed through a single link may prevote nil (design R4-5).
     ⚠ This runbook has no command that reads it yet: `cluster-status`'s `PEERS` column
     counts the inter-node cluster table's ALIVE entries (`nodus_server.c`
     `handle_t2_status`), not the 4004 p2p mesh, and the only 4004 signal in the log is
     the ERROR `this node holds a chain but has … connected` (`nodus_witness_p2p.c`
     `no_peer_check`), which fires only at 0 connected. The method is an open item —
     settle it before the vote.
   - **Harness measurements** (decision answer 11; design §2), on the HF-3 build: fsync +
     PrepareProposal time at 336 block parts (PrepareProposal runs after the propose timer
     is armed, and each internal part message is WAL-fsync'd before the first is
     gossiped), and FinalizeBlock time on a block of ~3 000 envelopes. Liveness at that
     size is NOT measured anywhere else. `test_cmt_hf3_block_bounds.sh` does NOT perform
     these measurements (stagef README, its row) — they are separate runs.
   - **The effective height `<H>` is asked of the operator** before the vote (decision
     item 4), never chosen by whoever runs the vote.
3. **Vote** with the HF-3 CLI:
   `nodus-cli chain-config propose --param HF3_ACTIVE --value 1 --effective <H>`
   (`<H>` ≥ tip + 1 + 720, the ERGONOMIC grace). The value domain is exactly 1; there is
   no "off" vote. The row must appear identically on 7/7 (`chain_config_history`:
   param_id 8). HF-2's step 3 ("vote under TODAY's rule — seats") described the vote
   BEFORE HF-2's own H; HF-3's vote comes after it on the live chain, so its approval set
   is judged by the power rule (HF-2 step 4) — the design records the live chain's
   param 7 = 1 effective 1500 (read 2026-10-02, EU-1 + EU-2).
4. **Before H** nothing changes. **From H** the bounds above hold. Wallets and CLIs need
   no new release (no wire or pin change); the per-block count is no longer capped by
   the declared unit ceiling, which stays the fee base (`units × gas price`).
5. **Reverting** is another hard fork: there is no off value, and the application sends
   no `consensus_param_updates`, so `Block.MaxBytes` cannot be lowered by governance.
   Accepted by the operator (decision answer 7): any seat on the HF-3 binary can propose
   param 8 at a height the operator did not pick — today all 7 seats are the operator's.

**HF-4 — the same procedure for chain-config param 9 `RULESET_GEN2`, with more pre-vote
checks** (design `docs/plans/2026-10-02-onchain-names-design.md` rev 4; decision
`docs/plans/decisions/2026-10-02-onchain-names.md` items 1-18; mechanism `ARCHITECTURE.md`
"HF-4"). At the end of block H−1 every node rewrites the SYSTEM and CORE registry records from
rule-set generation 1 (SYSTEM v6 / CORE v4) to the compiled generation 2 (SYSTEM v7 / CORE v5);
from H the chain accepts CORE op 8 NAME_REGISTER (on-chain names: first come, one per ID,
permanent, priced by length into the reward pool) and the name-price parameters 10-13 become
votable. Unlike HF-1..HF-3 the vote's VALUE names the target: it must equal the build's compiled
D2, `0x44dfbe7ad3c75adf` = **4962894749133920991** in decimal. The decision orders HF-4 BEFORE
the nodus component split (item 13).
1. **Rolling binary upgrade to the HF-4 build (nodus 0.23.10), one node at a time**, as step 1
   above. No wipe: with no param-9 row the registry stays at generation 1 and the HF-4 binary
   decides every block as the binary it replaces (ARCHITECTURE.md "HF-4", "Byte-identical while
   off"). Do not change any node's binary between the vote and H.
2. **Before the vote — all of the following:**
   - **Per-node version check** (step 2 above): each node's own log shows the HF-4 build's
     `Nodus v0.23.10 running` line as the LAST such line. An old binary does not know id 9
     (its `CC_PARAM_MAX_ID` is 8): it refuses the vote's item, commits the vote's block
     anyway and diverges there.
   - **Same generation 2 and same build on 7/7.** On every node:
     `journalctl -u nodus | grep -E 'rule-set generations|consensus build constants'` — the
     LAST pair of lines (tag `WITNESS`, printed at start after the runtime selfcheck) must be
     identical on all seven:
     `rule-set generations 2, generation-2 vote D2 0x44dfbe7ad3c75adf (switch spec v1), built from git commit <sha>`
     `consensus build constants: epoch_length 720, grace_safety 17280, grace_ergonomic 720, blocks_per_year 6307200, fault_inject off`
     A different D2 means a different generation 2 (that node would refuse the vote at the
     vote block and diverge — the lagging-node case); a different commit, or a `-dirty` /
     `-status-unknown` / `unknown` commit, means the seven are not provably the same source —
     settle it before the vote. Generation-2 details that D2 does not bind (the name alphabet,
     the compiled prices, the name-leaf layout, the ranges of params 10-13) are guarded ONLY by
     this comparison: two builds that differ there agree at the vote and split at the first
     registration after H. Binary SHA-256 is not compared — the build is not reproducible.
     Any other `consensus build constants` value (a short-epoch or fault-injection build) must
     never reach a validator.
   - **HF-2 is active.** Rule (b): the vote is refused unless param 7 is active at the vote
     height. On the testnet chain it is (param 7 effective 1500 — "Live hard forks" above).
     The switch leaves CORE's root unchanged at H−1, which only HF-2 accepts.
   - **6 live peers per validator (full mesh on 4004)** — the HF-3 item above; the method of
     reading it is still the open item recorded there.
   - **Clients released BEFORE the vote** (design §1.6, §1.7): from H the node refuses a
     generation-1 envelope at preflight (`DNA_ENV_PF_ERR_CTX_VERSION` — SYSTEM v6 ≠ v7, CORE
     v4 ≠ v5; CheckTx answers code **100**, "generation not in force", instead of 1), so a
     client that cannot build generation 2 stops working at H. In this tree: the 0.23.10
     `nodus-cli` asks the node (`dnac_ruleset_info`) and builds for the generation it names;
     the web wallet's WASM module still builds generation 1 only
     (`nodus_v2_ruleset_from_pins`, `web-wallet/crypto/nodus-send-wasm.c`); Nodus Connect and
     the explorer are not changed by HF-4. An older CLI reading the address history of an ID
     that registered a name fails closed on that page (new row kind `name`). Settle every
     client before the vote.
   - **Name-root cost** (design §2 "Cost"): FinalizeBlock time with 10^5 and 10^6 `v2_names`
     rows on the slowest validator, against the 4 s commit pace. Not measured anywhere yet;
     the harness scenario does not measure it.
   - **Pick `<H>` — asked of the operator** (never chosen by whoever runs the vote), with
     BOTH constraints, else the chain refuses the vote: `<H>` ≥ (the vote's block) + 720, the
     ERGONOMIC grace (decision item 17); and `(<H> − 1) mod 720 ≠ 0` — H−1 must not be an
     epoch boundary (rule (c), `DNAC_EPOCH_LENGTH` 720). Once committed, H can be neither
     moved nor voted again: param 9 is single use (rule (a)), and a far-future H retires it
     for good (decision item 15).
3. **Vote** with the HF-4 CLI (the value is parsed as DECIMAL — `strtoull(…, 10)` — while the
   log and `ruleset-info` print D2 in hex; `nodus-cli chain-config propose` run without
   `--value` prints the decimal it accepts):
   `nodus-cli chain-config propose --param RULESET_GEN2 --value 4962894749133920991 --effective <H>`
   The row must appear identically on 7/7 (`chain_config_history`: param_id 9, new_value
   4962894749133920991, same commit_block and tx_hash). Each seat's responder checks the
   scalar rule (exactly D2) and the stateful rules (no earlier param-9 row, HF-2 active, H−1
   not an epoch boundary); a refusal reads `stateful rules rejected`. The approval set is
   judged by the power rule (HF-2). Then **add the row to "Live hard forks" above in the same
   push**, read back from 7/7.
4. **Check** on every node with `nodus-cli -s <ip> ruleset-info`: before H it prints
   `generation=1` and `RULESET_GEN2 height H=<H>`; from H, `generation=2` (SYSTEM v7, CORE v5)
   and `this CLI carries it as compiled generation 2`; `node D2` equal to `this CLI D2` (else
   it prints `MISMATCH`). Each node logs once, at the end of H−1:
   `HF-4: rule-set generation 1 -> 2 at the end of height <H-1> (D2 0x44dfbe7ad3c75adf); height <H> is judged under generation 2`
   (tag `W_V2APPLY`).
5. **Between the vote and H** nothing changes on chain, but the HF-4 CLI caps a
   generation-1 envelope's expiry at H−1, and once H−1 is no longer above the tip it refuses
   to build at all ("retry after height H") — expect a short window around H in which
   `nodus-cli` builds nothing. **From H**: `nodus-cli name register <name> --keys <dir>
   --submit ip:port` works; the prices are params 10-13 (compiled defaults 1 000 / 500 / 100 /
   1 NODUS for 3 / 4 / 5 / 6+ characters, `dnac_fee_info` "np"), votable from H only, range
   [1, 10 000 000] NODUS, ERGONOMIC grace.
6. **Reverting** is another hard fork: generation 1 cannot be voted back. Accepted by the
   operator (decision item 15): any seat on the HF-4 binary can propose param 9 at an H the
   operator did not pick — today all 7 seats are the operator's.

**HF-5 — the same procedure for chain-config param 14 `EVM_ACTIVE`** (design
`docs/plans/2026-10-04-nodus-evm-chain-integration-design.md` rev 3 §9; decision
`docs/plans/decisions/2026-10-06-hf5-evm-activation.md`; numbering
`docs/plans/decisions/2026-10-05-hf-numbering-evm-hf5.md`; generation 3 = SYSTEM v8 / CORE v6
/ EVM v2, `ARCHITECTURE.md` "Nodus EVM"). The rules each seat and the block apply
(`nodus_witness_chain_config.c`):
1. **Every node through §4.1 before the vote** (the 0.24.1 rollout row in the table at the top
   of this file): the build migrates the witness DB to S17 at first open, so each node is
   stopped and its data directory copied before the new binary starts. Then the version check
   of step 2 above on 7/7.
2. **Grace is SAFETY: 17 280 blocks** (`nodus_chain_config_grace_for_param`, the
   `CC_PARAM_EVM_ACTIVE` case, `DNAC_CHAIN_CONFIG_GRACE_SAFETY_BLOCKS` in `dnac.h`): `<H>` ≥ tip + 1
   + 17 280.
3. **The value domain is exactly the compiled D** (`nodus_chain_config_scalar_rules`, the
   `CC_PARAM_EVM_ACTIVE` case: `new_value != DNAC_CFG_EVM_ACTIVE_D` is refused):
   `0x029f47596864d407` = **188948158701949959** (`dnac.h` `DNAC_CFG_EVM_ACTIVE_D`). A binary
   whose EVM generation differs refuses the vote at the vote block and diverges there.
4. **Stateful rules** (`nodus_chain_config_stateful_rules_ex`, the `CC_PARAM_EVM_ACTIVE` case,
   rules (a)-(g)): (a) single use — any earlier param-14 row refuses the vote; (b) HF-2 active;
   (c) HF-3 active; (d) a non-zero gas price active (param 5); (e) the judging registry is at
   generation 2 (`NODUS_RT_GEN_EVM_BASE` = `NODUS_RT_GEN_2`, `nodus_witness_runtime.h`); (f) H−1
   is not an epoch boundary (`(H − 1) mod 720 ≠ 0`, `DNAC_EPOCH_LENGTH`); (g) H ≥ the chain's
   initial height + 256 (`NODUS_CC_EVM_BLOCKHASH_WINDOW`, `nodus_chain_config.h`) — the first EVM
   block's BLOCKHASH window must lie on the chain.
5. **Vote** (value parsed as DECIMAL, as for HF-4):
   `nodus-cli chain-config propose --param EVM_ACTIVE --value 188948158701949959 --effective <H>`
   The row must appear identically on 7/7 (`chain_config_history`: param_id 14). Then add the
   row to "Live hard forks" above in the same push, read back from 7/7.
6. **After the vote is committed, a §4.1 restore is no longer a rollback path** (§4.1 step 2;
   decision `2026-10-06-hf5-evm-activation.md` item 4): recovery is forward only — a fixed new
   binary, never a rewind.
7. **Param 15 `EVM_BLOCK_GAS_LIMIT`**: SAFETY grace as well (`nodus_chain_config_grace_for_param`);
   range `[DNAC_CFG_MIN_EVM_BLOCK_GAS, DNAC_CFG_MAX_EVM_BLOCK_GAS]`; no stateful rule. With no
   row the compiled `DNAC_EVM_BLOCK_GAS_LIMIT_DEFAULT` applies (`nodus_witness_v2_apply.c`
   `env_evm_block_gas_limit`).

**HF-9 — the same procedure for chain-config param 24 `RULESET_GEN_TRIE`** (plan
`docs/plans/approved/2026-11-04-hf9.md` §5-§7, §11; amendment `docs/plans/approved/2026-11-05-hf9-amendment-ownership-guard.md`;
scope decisions `docs/plans/decisions/2026-11-04-hf9-scope.md`; mechanism `ARCHITECTURE.md` "HF-9"; the table row above).
**VOTED 2026-11-09: commit block 621821, effective `<H>` = 639200; IN FORCE since the end of 639199 (2026-11-10 10:59:48Z; edge line, full global roots and block ids at 639198-639202, the HF9-BOUNDARY-ROOTS line at 639360 and the param-24 row identical on 8/8; shadow run status STOPPED on 8/8; read 2026-11-10 11:28Z).** The release is nodus 0.26.35 (operator 2026-11-08: "versiyonu güncelle").
The vote block and `<H>` were the operator's (2026-11-09: "2 epoc sonra oylama yapip alalim canliya hf9 u", then "gönder onaylıyorum.");
sent from EU-5 (committee seat 3 of 8), round 1 8/8 approved, tx `849FD420098EB9F6…`, row identical on 8/8. The steps
state what the source does and what the plan requires before the vote.
1. **Binary first, every node through §4.1.** The HF-9 binary migrates the witness database to schema **S20** at its first
   open (`witness_open_migrate_s20`, `nodus_witness.c:1030-1073`; a version-3 chain at S16-S19 is taken to S20 in place, inside one
   transaction, and the log carries `schema S<n> -> S20 (empty tables and the seeded supply totals; no root moves) for <db path>`;
   a failed migration rolls back and refuses the database). The previous binary does not accept version 20, so for each node:
   stop it, copy its data directory (archive name for example `pre-s20-$TS`, otherwise exactly §4.1 step 1), and only then start the new
   binary. One node at a time; after each: back at the tip, the chain advancing, all nodes agreeing (§3). The member list
   (how many nodes) is read from the chain; the plan names the operator's node 62.171.136.77 as part of the shadow run (D12).
   Before the param-24 vote the binary decides every block as the previous one (no param-24 row: capture 0, the triggers write
   nothing, generations 1-5 keep their composition functions) — the supply check does change how it counts (it reads the
   trigger-kept totals), the verdict it gives does not (plan §9.1).
2. **Compare the D6 startup line on every node BEFORE the vote.** `journalctl -u nodus | grep 'HF-9 rule-set generation'` (three-process
   host: the `nodus-witness` unit) — the LAST such line, tag `WITNESS`, must be identical on every node:
   `HF-9 rule-set generation 6 vote D6 0x1f12a7f0b824ae45 (param 24 RULESET_GEN_TRIE, switch spec v1), built from git commit <sha>`
   (`nodus_witness.c:2986-2992`), together with the `consensus build constants:` line printed after it (as for HF-4). A different D6
   means a different generation 6; a different commit, or `-dirty` / `-status-unknown` / `unknown`, means the nodes are not provably the
   same source — settle it before the vote. An EVM-enabled build re-derives D6 at start from the compiled pins, owner and constants and
   refuses to start on a mismatch; a harness build that overrides the owner needs that owner's D6 as well
   (`-DDNAC_CFG_RULESET_GEN_TRIE_D`, `stagef_hf6_owner.sh` prints all four flags). Any short-epoch or fault-injection constants line must
   never reach a validator.
3. **The shadow window (plan D9, D12, §11) — before the vote.** With the node-local configuration key `"hf9_shadow"` in the node's JSON
   configuration (`"on"`, `"full"` or `"off"`; `nodus_node_config.c:465-475`; the parser's default is ON, `:726`, `:803`; anything else refuses the
   start) the candidate binary seeds its own keyed tries from the rows after the node has caught up with the live chain, then after every
   committed block recomputes the eight leg roots and the four compositions into node-local tables (`v2_trie_shadow_*`), never inside a
   block transaction and never into a consensus table. Plan: about 1-2 days (the operator's example), on all nodes including the
   operator's, at least one node in `"full"` (an additional full-rebuild comparison after every block). Compare with
   `nodus/tools/hf9_shadow_diff.sh --expect-nodes N [--from H] [--to H] <host:port> ...` (N = the number of nodes the chain has, read from the
   chain; the script compares all 64 bytes of every leg and composition per height through `nodus-cli hf9-shadow`, and succeeds only if
   the range is identical on every node and every node reports status running; `stagef_diff.sh` compares 8 bytes and is not this gate).
   A node's `HF9-SHADOW FAULT <height> <reason>` log line (status faulted) invalidates its evidence. The plan's acceptance record: candidate
   binary hash, the nodes, first / last compared height, heights compared on all nodes, boundaries crossed, segment publications seen,
   storage events seen, restarts, the full-check node, every fault; missing coverage or an excluded node goes to the operator before the
   gate is called complete. **What the shadow does not cover:** the trigger capture used after activation, the storage assignment
   (HRW effects are unit- and harness-tested), and the proof service. The shadow stops itself when the committed generation reaches 6
   (it never starts again on that database). `hf9_shadow` stays default ON in the release binary (operator 2026-11-08: "açık kalsın"; `docs/plans/decisions/2026-11-04-hf9-scope.md`).
4. **Vote** (only after steps 1-3, `<H>` asked of the operator, never chosen by whoever runs the vote):
   `nodus-cli chain-config propose --param RULESET_GEN_TRIE --value 2239036617079959109 --effective <H>` (decimal, as for HF-4; the hex
   `0x1f12a7f0b824ae45` is what the log prints; the CLI usage text prints the accepted literal). Rules each seat and the block apply
   (`nodus_witness_chain_config.c`, scalar rule and `nodus_chain_config_stateful_rules_ex`): the value is exactly D6; (a) single use — any
   committed param-24 row refuses every further vote, a far-future `<H>` retires the parameter for good; (b) HF-2 active; (c) the vote is
   judged under rule-set generation EXACTLY 5 (HF-7 in force); (d) `H−1` is not an epoch boundary and (e) `H` is not an epoch boundary
   either — choose `<H>` with `H % 720 ∉ {0, 1}` (720 = `DNAC_EPOCH_LENGTH` in a production build). Grace is SAFETY (`nodus_chain_config_grace_for_param`,
   `DNAC_CHAIN_CONFIG_GRACE_SAFETY_BLOCKS`; 17 280 blocks in a production build, operator "4.24."): the check is `effective >= (the vote's block
   height) + grace` (`nodus_witness_chain_config.c:1700-1708`, `nodus_witness_rt_native.c:8735-8742`). The row must appear identically on
   every node (`chain_config_history`: param_id 24). Then add the row to "Live hard forks" above in the same push, read back from every node.
5. **At the edge** every node logs once, at the end of block `H−1`:
   `HF-9: rule-set generation 5 -> 6, the eight keyed tries built and the dirty capture on at the end of height <H-1> (param 24 RULESET_GEN_TRIE, D6 0x1f12a7f0b824ae45); height <H> is judged under generation 6`
   (`nodus_witness_v2_apply.c:6115-6122`, tag `W_V2APPLY` as the HF-4 / HF-7 edge lines). The edge builds the eight tries from the rows and requires the
   incremental root to equal a full rebuild for every leg; a mismatch, a malformed row, an interrupted scan or a missing trigger is a node FAULT at
   block `H−1` (the node stops and does not vote). At each epoch boundary from then on, every node writes a **TEMPORARY** log line (tag `CMT-APP`)
   `HF9-BOUNDARY-ROOTS h=<height> global=<128 hex> leg1=<128 hex> … leg8=<128 hex>` (decision `docs/plans/decisions/2026-11-06-hf9-boundary-leg-root-log.md`;
   the harness compares it node by node; it stays as long as the shadow run's code is in the node and is removed together with it, operator 2026-11-07; when the shadow run is removed is not decided). Compare it, and the
   global root, on every node at the boundaries after `H`.
6. **Param 25 `STORAGE_COPIES`** (R, holders per storage segment) is votable only while generation 6 judges the vote, value in [4, 16] (no row = 4),
   wait ONE EPOCH (`DNAC_EPOCH_LENGTH`, 720 in a production build), no single-use rule: `nodus-cli chain-config propose --param STORAGE_COPIES --value <R> --effective <H2>`.
   It is read at a storage freeze boundary; a value effective mid-epoch changes assignments at the next boundary.
7. **Recovery.** A node that is not on the HF-9 binary when the param-24 vote commits does not know id 24: a binary that carries the "update required" line logs `UPDATE REQUIRED: a chain_config proposal names
   param 24 …`; it refuses the item, commits the block anyway and diverges there — the lagging-node case below (wipe + genesis-pin rejoin on the new binary). By the
   §4.1 step 2 reasoning (inference, not a recorded HF-9 decision), a restore of the pre-S20 copy to the previous binary is usable only while that binary can
   replay every block committed since; the vote's block carries a row it refuses, so after the vote commits recovery is forward (a fixed new binary), never a rewind.
8. **Not in this procedure:** the proof service `dnac_state_proof`. It was compiled off in the HF-9 releases and is switched on since nodus 0.27.2
   (§2.6 "The light storage node and the proof service"); no vote and no configuration key belongs to it.

**HF-10 — the same procedure for chain-config param 26 `RULESET_GEN_SLASH`** (rule-set generation 7: the evidence pool, the
penalty for a verified double vote or light-client attack, the validator / delegation / slash-record / committed-evidence /
chain-config keyed-tree legs, Z-32, Z-22, Z-04 and the genesis vesting lock mechanism; plan
`docs/plans/approved/2026-12-04-hf10.md` §4-§12, operator answers `docs/plans/decisions/2026-12-04-hf10-blueteam-answers.md`;
penalty record `docs/plans/decisions/2026-11-25-z12-double-vote-penalty.md`; mechanism `ARCHITECTURE.md` "HF-10"). **The release is nodus 0.26.37 / DNAC 0.22.4; the vote was cast
in block 1163263 with effective height 1190000 ("Live hard forks" above); the effective height `<H>` was the operator's, chosen at
vote time** — the steps below state what the source does and what the plan requires before the vote, mirroring the HF-9 steps
above. The row for the table "Live hard forks" is added only after the vote, from the chain.
1. **Binary first, every node through §4.1.** The HF-10 binary migrates the witness database to schema **S21** at its first open
   (`witness_open_migrate_s20`, `nodus_witness.c`; a version-3 chain at S16-S20 is taken to S21 in place, inside one transaction,
   and the log carries `schema S<n> -> S21 (empty tables and the seeded supply / validator totals; no root moves) for <db path>`; a
   failed migration rolls back and refuses the database, version 22 and above fails closed). The previous binary does not
   accept version 21, so for each node: stop it, copy its data directory (archive name for example `pre-s21-$TS`, otherwise exactly
   §4.1 step 1), and only then start the new binary. One node at a time; after each: back at the tip, the chain advancing, all
   nodes agreeing (§3). The member list (how many nodes) is read from the chain. Before the param-26 vote the binary decides
   every block as the previous one: the second capture gate is 0 (the 18 new triggers write nothing), the evidence pool is the
   empty binding (pending none, add ignored, any duplicate-vote list accepted, a light-client-attack item refused, nothing
   gossiped on channel 0x38, `dnac_light_evidence` answers without adding), phase 6d' and step 1d do not run, and the
   supply check reads the trigger-kept validator totals instead of summing the table (the verdict it gives does not change).
   There is NO shadow window for HF-10 (nothing in the source corresponds to HF-9's `hf9_shadow`); the migration is the only
   pre-vote difference.
2. **Compare the D7 startup line on every node BEFORE the vote.** `journalctl -u nodus | grep 'HF-10 rule-set generation'`
   (three-process host: the `nodus-witness` unit) — the LAST such line, tag `WITNESS`, must be identical on every node:
   `HF-10 rule-set generation 7 vote D7 0x<16 hex> (param 26 RULESET_GEN_SLASH, switch spec v1, epoch length <E>), built from git commit <sha>`
   (`nodus_witness.c`, printed right after the D6 line), together with the `consensus build constants:` line printed after it.
   **D7 depends on the compiled epoch length** (N = 83 E − 1 is one of the six constants it binds): a production build (E = 720)
   prints 0x71dfb510f0efea1e (decimal 8205476130458692126); the harness builds print 0x103c03900c6d770b (E = 15) and
   0x625ef29093bf70d9 (E = 30); a build with another E prints 0 and refuses to start. A different D7 means a different generation 7;
   a different commit, or `-dirty` / `-status-unknown` / `unknown`, means the nodes are not provably the same source — settle it
   before the vote. An EVM-enabled build re-derives D7 at start from the compiled pins, owner and constants and refuses to start
   on a mismatch; a harness build that overrides the owner needs that owner's D7 as well (`-DDNAC_CFG_RULESET_GEN_SLASH_D`
   together with `DNAC_HF6_FOUNDATION_OWNER`). Any short-epoch or fault-injection constants line must never reach a validator.
3. **Vote** (only after steps 1-2, `<H>` asked of the operator, never chosen by whoever runs the vote):
   `nodus-cli chain-config propose --param RULESET_GEN_SLASH --value <D7 decimal> --effective <H>` (decimal, as for HF-9; the hex is
   what the log prints; the CLI usage text prints the accepted literal). Rules each seat and the block apply
   (`nodus_witness_chain_config.c`, scalar rule and `nodus_chain_config_stateful_rules_ex`): the value is exactly D7; (a) single use —
   any committed param-26 row refuses every further vote, a far-future `<H>` retires the parameter for good; (b) HF-2 active; (c) the
   vote is judged under rule-set generation EXACTLY 6 (HF-9 in force); (d) `H−1` is not an epoch boundary and (e) `H` is not an
   epoch boundary either — choose `<H>` with `H % 720 ∉ {0, 1}` (720 = `DNAC_EPOCH_LENGTH` in a production build). Grace is SAFETY
   (`nodus_chain_config_grace_for_param`, `DNAC_CHAIN_CONFIG_GRACE_SAFETY_BLOCKS`; **17 280 blocks in a production build**): the check is
   `effective >= (the vote's block height) + grace`. The row must appear identically on every node (`chain_config_history`:
   param_id 26). A far-future `<H>` is a permanent lockout of the parameter (rule (a)): ask the operator for `<H>`.
4. **At the edge** (the end of block `H−1`, phase 6b'''''') every node logs once:
   `HF-10: rule-set generation 6 -> 7, legs 9-13 built and the second dirty capture on at the end of height <H-1> (param 26 RULESET_GEN_SLASH, D7 0x…); height <H> is judged under generation 7`
   (`nodus_witness_v2_apply.c`, tag `W_V2APPLY`), and the FinalizeBlock of `H−1` logs
   `FinalizeBlock: HF-10 generation-7 edge at height <H-1> — evidence params N=<N> blocks, D=1 ns, max_bytes=<n> for height <H>`
   (`nodus_witness_cmt_app.c`, N = 83 × 720 − 1 = 59 759 in a production build). The edge switches the SYSTEM and CORE registry
   records 6 → 7, builds legs 9-13 (validators, delegations, slash records, committed evidence, `chain_config_history`) from the
   rows with `root_inc == root_full` for every leg, verifies the 42 dirty-capture triggers and the S21 shape and turns the
   second capture on; a mismatch, a malformed row, an interrupted scan, a missing trigger or a schema that is not S21 is a node
   FAULT at block `H−1` (the node stops and does not vote). The build reads the whole `validators`, `delegations` and
   `chain_config_history` tables once: its duration at the live row counts is NOT measured in any source (plan T-5), so read
   the node's block time around `H−1` and ask the operator before the vote if the live counts are large.
5. **What to compare at `H−1` and `H`, on every node:** the edge line above and the evidence-parameter line (identical on all
   nodes); the block ids and global roots at `H−2` … `H+2` (the SYSTEM root is `NDS.SYS.v8` from `H−1`, the CORE ruleset version
   12 and the SYSTEM ruleset version 13 are in force from `H`); the param-26 row in `chain_config_history`. After `H`: every
   envelope signed under generation 6 is refused (the ruleset hash is in every call commit — multisig co-signing that spans
   `H` must be redone, and wallets must be on the generation-7 module, which switches pins, output ids and the Z-32 digest at the
   generation the node reports). A failed item is charged its fee from `H` (Z-04) and a transaction whose first native input does
   not cover the fee alone is refused at admission. The evidence pool, channel 0x38 gossip and `dnac_light_evidence` become
   active at `H`; the first penalty boundary is the first epoch boundary strictly after a block that carries valid
   evidence. Block `H−1`'s own evidence is recorded by no one (phase 6d' is gated on the generation at the START of the block).
6. **Genesis vesting (config_version 6)** is a genesis-tool feature (`nodus_v2_gen_config`, `check_genesis_conf.sh`: optional
   `unlock_block` on `[genesis_output]` only, spendable from `unlock_block + 1`); it changes no running chain and needs no vote.
   The schedule values are the operator's and are in no tool.
7. **Retention.** After the update returned at the end of `H−1`, the chain's stored evidence window `max_age_num_blocks` is
   N (59 759 in a production build) instead of the genesis document's value (100 000 by default), and the
   `retain_blocks` floor (§2.5) is judged against the stored value (`nodus_cmt_node_check_retain_blocks` over
   `consensus_params.evidence.max_age_num_blocks`, read at start): by that reading (inference — the start-up path after the
   update was not run), a `retain_blocks` value refused as ≤ 100 000 is judged against N at the next start. The evidence
   checks themselves read N from the compiled vote-bound constant, not from the stored value.
8. **Recovery.** A node that is not on the HF-10 binary when the param-26 vote commits does not know id 26: by the same
   mechanism the HF-9 step 7 describes (inference from the shared code path, not a recorded HF-10 test) it logs `UPDATE REQUIRED:
   a chain_config proposal names param 26 …`, refuses the item, commits the block anyway and diverges there — the lagging-node case
   below (wipe + genesis-pin rejoin on the new binary). By the §4.1 step 2 reasoning (inference), a restore of the pre-S21 copy to
   the previous binary is usable only while that binary can replay every block committed since; the vote's block carries a row
   it refuses, so after the vote commits recovery is forward (a fixed new binary), never a rewind.
9. **Not in this procedure:** the evidence-submission limiter values (`NODUS_EVIDENCE_SUBMIT_RATE_PER_SEC`,
   `NODUS_EVIDENCE_CONN_RATE_PER_SEC`) are placeholders in the source until measured; the proof service (compiled
   off until nodus 0.27.2, §2.6); a generation ≥ 7 genesis (a chain born at generation 8) is the mainnet genesis work, §1.6, and not part of this vote; Z-33 is not changed.

**A node that missed the vote (still on the old binary when R committed):**
- **How it shows in the log.** When the vote names a param id beyond the old build's id space
  (a param a newer release added), the old node logs, once per id per process, at ERROR, tag
  `CHAIN_CONFIG`:
  `UPDATE REQUIRED: a chain_config proposal names param <id>, which this build (nodus <ver>) does not know — the network has a newer release; install it (install-node.sh update). Until then this node cannot follow the chain past this block.`
  It is printed where the old build refuses the id (`nodus_chain_config_scalar_rules`), so it can
  appear as early as the 0x71 approval request a committee seat sends before the vote, then at
  CheckTx and in the vote's block. What follows in that block: the item fails on this node
  (`NODUS_V2_TX_ERR_EXEC`, no history row), the fleet commits it, and the next block is refused
  with `wrong Block.Header.AppHash.` — a nil prevote, then a stop at the precommit step once +2/3
  prevote it (`+2/3 prevoted for an invalid block`), or a peer ban in block sync. The same line
  is printed at witness start (`nodus_chain_config_scan_unknown_params`) when the chain database
  already HOLDS such a row (a downgraded binary, a copied data directory). It is NOT printed
  after a restart of the node that refused the row (its database has no such row and the vote's
  block is not re-executed), nor for a build that knows the id but carries a different vote
  literal (the HF-4 D2 case below) — those show only the AppHash line.
- Upgrading its binary and restarting does **NOT** recover it: the ABCI handshake at
  app == store == state height re-executes nothing, so the diverged state carries over
  (measured: stuck at R while the fleet advanced).
- Recovery = **wipe + genesis-pin rejoin on the new binary** (§1.5 "Joining a node to
  an existing V2 chain"): stop it; archive/remove its chain DB files, the markers and
  `archive/` (keep the identity directory); start the NEW binary with
  `--v2-genesis-pin <the fleet's pin>`; it re-derives the chain, including the vote's
  block under the new rules, and must match the fleet's `state_root` at a common height.
- **HF-4:** the same applies to a node on an old binary AND to a node on an HF-4 build whose
  D2 differs from the fleet's (both refuse the vote's item and diverge at the vote's block).
  The rejoining HF-4 binary seeds genesis from generation 1 (byte-identical to the
  pre-HF-4 genesis) and re-executes the generation switch at H−1 itself — its log carries the
  `rule-set generation 1 -> 2 at the end of height <H-1>` line again. Proven on localhost only
  by `test_cmt_hf4_names.sh` step 10, which is written but NOT yet run (stagef README).

### Procedure from rule-set generation 8 (HF-11) — the validators' stake-weighted vote

Governing records: `docs/plans/approved/2026-12-09-hf11.md` (§2.5 and "Operator answers" 2026-12-08 / 2026-12-09),
`docs/plans/decisions/2026-09-26-hard-fork-lagging-node.md` (G6 b), `docs/plans/decisions/2026-09-30-chain-config-int64-bounds.md`.
**What this section is.** The procedure above (HF-1 … HF-10) is the committee-approved vote and stays the way to vote the
HF-11 activation itself (param 27 `RULESET_GEN_GOV`, value D8, judged under generation 7). From the activation height A(HF-11) on,
every later hard fork and every parameter change is voted with `nodus-cli governance …` (the validators' stake-weighted
vote). Nothing below was run on a live chain; the harness scenario that exercises it is `test_cmt_hf11.sh`
(stagef README), written, not yet run. The CLI is **not** the authority — it only keeps a doomed item off the network; the
chain judges every item.

**Terms.** `window` = 17 280 blocks (`DNAC_GOV_WINDOW_BLOCKS`). `P` = the block that carries the proposal; `T = P + 17 280`
is the tally block. `B` = 241 920 blocks (`DNAC_GOV_MAX_AHEAD_BLOCKS`, about 14 days). `<H>` = the proposal's effective height.

0. **Inventory of pending rows, before A(HF-11) and before every later activation vote (evidence only, not a mechanism).**
   A row committed before A can carry an effective height as far ahead as the old scalar rule allowed; the upper bound `B`
   applies only to rows from A on and cancels nothing. Read, on a node, in ONE statement so the tip and the rows come from one
   snapshot (the tip is part of the evidence — a list without it says nothing):
   `sqlite3 /var/lib/nodus/data/witness_*.db "SELECT 'tip=' || MAX(global_height) FROM v2_blocks UNION ALL SELECT * FROM (SELECT 'pending param=' || param_id || ' value=' || new_value || ' effective=' || effective_block || ' commit=' || commit_block FROM chain_config_history WHERE effective_block > (SELECT MAX(global_height) FROM v2_blocks) ORDER BY effective_block, param_id);"`.
   Any row listed is a vote already in flight: record it, and compare it with the plan before proposing another change of
   the same parameter. The first line is always the tip (`tip=<height>`); every further line is one pending row, so a
   run that prints only the tip found none.
1. **Gauge check before proposing (display only, gates nothing — operator Q-11 (a)).** `nodus-cli -s <node ip> -p <port>
   governance status` prints, after the proposals, the upgrade gauge: for each seat of the committee that governs the next
   block the `version` and `protocol_version.app` its 4004 peer announced, the seat's counted voting power, and the power
   summed per announced build; seats with no connected peer are listed as unknown, this node's own seat shows its own values.
   Read it as the operator's own information: a NodeInfo is the peer's own word, never a proof; **this build announces
   `app` = 0 on every seat** (`nodus_p2p_host.c`, `nip.app_version = 0`), so the version string is what distinguishes builds
   today. Before proposing a change that needs new code (a fork id), every seat must be on the binary that implements it:
   a seat that is not stops at the edge (step 6).
2. **Propose** (run on the validator's own node, as its user, with the node identity — like `chain-config propose`):
   `nodus-cli -i <node identity dir> governance propose --param <NAME> | --param-id <N> --value <V> --effective <H>`
   (`--param-id` for a later fork's id the CLI has no name for; `--nonce` optional; `--config` names the node config). One
   open proposal per proposing validator (a second is refused until the first is tallied); one proposal per key
   `(param, effective)`; the proposer must hold a seat of the committee governing the block that lands the proposal, and no
   proposal can land in epoch 0 (no stored snapshot). `<H>` must satisfy `T + 1 + grace(param) ≤ H ≤ T + B` (checked again
   at T, with the facts at T): choose `<H>` with margin over `tip + 1 + 17 280 + 1 + grace` — the CLI refuses a value no
   landing block in its expiry window could satisfy. For an id the generation in force does not define (a later fork's id)
   the chain judges only the id-independent bounds, single use (any committed row of the id refuses) and the epoch rule:
   `<H>` is not 0, `<H>` and `<H> − 1` are not epoch boundaries (`<H> % 720 ∉ {0, 1}` in a production build). Retired ids
   (1, 2, 3, 16), id 0 and the genesis band 200-202 are refused. For a defined id the scalar and stateful rules of the
   committee-approved path apply (the same facts). Every parameter's `value` is the one its record names (a fork id: the vote
   literal printed by the CLI usage and the startup line). Id 28 `STORAGE_FAIL_LIMIT` is the one id that
   becomes "defined" by a fact instead of a generation (below, "Setting 28"): until a row with a value of
   3 to 72 is in effect at the height of the block that is judged, it is judged as an undefined id (above:
   value not judged, single use); from that height on its value is judged against [3, 72] and there is no
   single-use rule.
3. **Vote.** While `P < h ≤ T` each validator seated in the governing committee at the vote's block votes ONCE per proposal:
   `nodus-cli -i <node identity dir> governance vote --param <NAME> | --param-id <N> --effective <H> --option yes|no|abstain|no-with-veto`.
   A vote cannot be changed; delegators do not vote (their validator's power counts). Watch the count with
   `governance status [--param … ] [--status open]`: "counted power so far" is weighed in the set that governs the next block
   (voters that are not seats of it add nothing); the final count is the set of block `T − 1`, which can differ when the window
   crosses an epoch boundary.
4. **Tally at the end of block T.** Participation (yes + no + abstain + veto) of at least 1/3 of the governing committee's
   power; no-with-veto at most 1/3 of the power that voted; then, by class — chain-rule (ids 7, 8, 9, 14, 17, 18, 22, 23, 24,
   26, 27 and every id not listed, including a later fork's): `3 · yes ≥ 2 · (yes + no + veto)`; settings (4, 5, 6, 10-13, 15,
   19-21, 25): `yes > no + veto` (abstain is outside both). Id 28 is chain-rule in the static table
   (`dnac_cfg_gov_class`), which stays so, and is counted as a settings value only at a count block at whose
   height a row of 28 with a value of 3 to 72 is in effect (`nodus_cc_gov_class_at`; "more yes than no" in
   the plan's words is `yes > no + veto` in the code). A passing proposal is re-judged at T (grace floor, bound `B`,
   single use against the rows written earlier in the same phase, the key free) and, if it still holds, its
   `chain_config_history` row is written with `commit_block = T` — identical on every node; otherwise the proposal's status is
   FAILED (`governance status` shows `passed` / `rejected` / `failed`) and history is untouched. A proposal that does not pass
   costs nothing beyond its row — but that row STAYS: proposal rows are never deleted and the key `(param, effective)` is
   created with a "must be absent" precondition, so a REJECTED or FAILED proposal keeps its key for good. A re-proposal of
   the same change must therefore use ANOTHER effective height (the CLI refuses a taken key, `governance propose`).
5. **Effect.** Exactly as for the committee-approved path: from `<H>` the rule is in force; a fork's edge runs at the end of
   `<H> − 1`. The edge's own checks (registry generation, schema) stay the remaining guard: a passed proposal for a later
   fork's id that reaches its edge with the registry on another generation than that fork's base meets the edge's
   registry-generation check, a node FAULT on every node at once (the chain halts rather than diverges; recovery needs a
   corrected binary and operator action — plan A4 residual).
6. **A binary that does not know the id (the lagging-binary stop; plan G6 b).** From generation 8, while applying block `h` a
   node whose binary does not know the id of a committed row with `effective ≤ h + 1` stops with a node fault and does
   **not** commit `h` — this falls on the block `A − 1` in which a knowing binary migrates, so no divergent block is
   committed. Recovery: install the binary that knows the id and **restart — no wipe**: the stored block `A − 1` is
   re-executed (`CMT_REPLAY_LAST_BLOCK_REAL_APP`) and the node rejoins at the fleet's root. (Below generation 8 a binary that
   missed the vote diverged AT the vote's block and needed a wipe — the section above.) A passed proposal for an id NO binary
   implements, or with a wrong vote literal, stops every node at `A − 1`: the guards are the thresholds of step 4, the 1/3
   veto and this runbook's gauge step.
7. **The committee-approved path after A(HF-11).** `chain-config propose` (CHAIN_CONFIG with seat approvals) stays for 241 920
   blocks after A(HF-11), only for ids ≤ 27 (the ids the generation defines — a later fork's id can come only through
   `governance propose`) and with the bound `B` applied; after that the chain refuses it and the 0x71 responder stops signing.
   Id 28 is above the ids generation 8 defines (27): the committee-approved path refuses it at every
   height, whatever row exists.
   `chain-config propose` run against a generation-8 node prints that the vote path is `governance propose`.
8. **What this section does not cover.** A production window is 17 280 blocks; no production build carries another (a
   production-epoch build refuses to compile with one). The harness runs the full cycle in a short-epoch TEST build that
   adds `-DDNAC_GOV_WINDOW_BLOCKS=45` (its own D8 literal, derived by the independent oracle): `test_cmt_hf11.sh`, written,
   not yet run. The production window itself is exercised only by the unit tests and, at E = 15, behind
   `STAGEF_HF11_FULL_WINDOW=1` (at least 19.2 h, computed). An id-29 harness binary (`nodus-server-id29`, TEST-ONLY;
   it was `nodus-server-id28` until the storage-offline setting took id 28) stands in for "a binary that knows the next fork's id".

### Setting 28 `STORAGE_FAIL_LIMIT` — the storage-offline rule (votes and effects; first vote passed on the testnet 2026-12-29)

Governing records: `docs/plans/approved/2026-12-25-storage-offline.md` (with its "Operator
clarifications"), `docs/plans/decisions/2026-12-25-storage-offline-rule.md` (with "Added 2026-12-28"),
`2026-12-25-storage-offline-limit-24.md`, `2026-12-25-kurultay-62-storage-offline-summary.md` and the
build conditions `docs/plans/2026-12-25-storage-offline-build-conditions.md`. Mechanism:
`ARCHITECTURE.md` "Storage-offline rule"; the rule as the node operator sees it: `STORAGE_NODE.md` 7.1.

**State.** The node program carries setting 28 and the rule. **The rule is inert until a row of setting
28 with a value of 3 to 72 is in effect.** On the testnet chain it was voted: value 24, counted in block
1522926, in effect from block 1556480 ("Live hard forks" above; decision
`docs/plans/decisions/2026-12-28-storage-offline-vote.md`). Until that block the old rule applies. On another
chain the value and the height are the operator's decisions, asked before the vote. The operator named **24** as the value to put to the vote (decision
`2026-12-25-storage-offline-limit-24.md`); it is the value of the row and is never compiled into a
program. Without a row, and with a row whose value lies outside 3 to 72, every node behaves exactly as
before this setting existed (the old rule: limit 3, return after 12 epochs, a node in grace not asked).

| | |
|---|---|
| Id and name | 28 `STORAGE_FAIL_LIMIT` (`nodus-cli … --param STORAGE_FAIL_LIMIT` or `--param-id 28`) |
| Value | L, the number of failed storage epochs in a row after which a member is skipped for placement; range 3 to 72, a value outside it has no effect (a row with the value 3 is the new rule with L = 3, not the old rule) |
| Defined by | not by a rule-set generation: generation 8 still defines ids up to 27 (`dnac_cfg_gen_highest_id`), so the first vote is judged as an undefined id; from the height at which a row with a value of 3 to 72 is in effect the id counts as defined (`nodus_cc_id_defined_at`). No new generation, so no wallet, `nodus-cli` or swap bot has to be updated for it |
| Class | **first vote:** chain rule, `3 · yes ≥ 2 · (yes + no + veto)` (two thirds), participation at least 1/3, no-with-veto at most 1/3 of the power that voted. **Later votes:** settings, `yes > no + veto`, same participation and veto limits |
| Wait | 17 280 blocks after the count (`DNAC_CHAIN_CONFIG_GRACE_SAFETY_BLOCKS`), first and later votes alike |
| Single use | the first vote only: any committed row of 28, whatever its value and effective height, refuses every further proposal until a row with a value of 3 to 72 is in effect |
| Row of "Live hard forks" | added from the chain after the vote of 2026-12-29 |

**Preconditions, all before the proposal.**
1. **One node release on EVERY node, first.** The node release that carries this change (setting 28 known,
   the rule and its readers at the settlement, the placement, the state-sync rebuild, the presence
   question of the reporter, the vote facts for "defined at the judged block's height") runs on every
   node, the outside storage nodes of other owners included; the member list is read from the chain, never
   assumed. A node on a release that does not know id 28 stops before it commits block A − 1 (step 6
   above; see "An old program before the height" below). Roll it one node at a time as every other
   release (§0, §4.1) and record the version line and the commit on every node; **this change adds no
   startup vote line for 28** (there is no vote literal and no digest: the value of the row is the number
   itself; searched: the node sources changed against `bb45d4ef1`), so the version line and commit are
   the comparison. The first release that carries it is 0.27.4.
2. **No light storage program, Windows or Linux, without the sentences of this change.** Publish the
   program only together with the release that carries the rule's window sentences, the 150 GB and the
   "update required" stop for an unknown setting (`NODUS_SA_UNKNOWN_SETTING`). An older program does
   not stop on an unknown setting (inference from its source, not a recorded run): it computes file
   lists with limit 3 and answers wrongly while counters of 3 to L − 1 exist.
3. **The operator's two decisions are asked first:** the value L (the operator named 24) and the height A.
   Neither is chosen by whoever runs the vote.
4. **The inventory of step 0** and, in the same statement, the history of 28:
   `sqlite3 /var/lib/nodus/data/witness_*.db "SELECT param_id,new_value,effective_block,commit_block,hex(tx_hash) FROM chain_config_history WHERE param_id=28;"`
   prints no row on any node. A row of any value uses the id up for the first vote (below).

**The first vote.**
1. **Propose** from a seat's own node: `nodus-cli -i <node identity dir> governance propose --param
   STORAGE_FAIL_LIMIT --value <L> --effective <A>`. The CLI refuses a value outside 3 to 72 before it
   sends (`STORAGE_FAIL_LIMIT must be in [3, 72] …`, with the reason: a first value outside the range has
   no effect and no later vote on id 28 would be accepted); the chain does **not** look at the value of
   the first proposal. For id 28 an `--effective` height on an epoch boundary or the block after one is
   only a `NOTE` of the tool, not a refusal (the tool does not read whether a row is already in effect;
   the node decides: it refuses that form for the first vote and accepts it for later ones).
   `chain-config propose` refuses 28 at every height.
2. **Height A.** P is the block that carries the proposal, T = P + 17 280 the count block. Lower bound:
   A ≥ T + 1 + 17 280 = **P + 34 561** (about 45 hours at 56 minutes an epoch, about 26 days when the
   chain is quiet and an epoch takes about 13 hours). Upper bound: A ≤ T + B with B = 241 920 = **P + 259 200**.
   Form: A and A − 1 are not epoch boundaries, **A mod 720 ∉ {0, 1}**. One proposal per `(param, effective)`:
   a rejected or failed proposal keeps its key, so a new proposal names another A. A height is proposed to the
   operator in this shape (a worked example only, not a decision: the first A ≥ P + 35 281 with A mod
   720 = 560, one spare epoch above the lower bound, as for HF-9 and HF-11), together with its lower bound
   and its approximate time, before the vote is cast.
3. **Vote** as step 3 above, `--param STORAGE_FAIL_LIMIT --effective <A> --option yes`. The count is at the end of
   block T (step 4): the first vote needs two thirds.
4. **Read back** the row (the query of precondition 4) on every node: `param_id` 28, the value, effective A,
   `commit_block` T, the same transaction hash on every node.

**An old program before the height, and how it goes on.** A node whose binary does not know id 28 judges
the proposal and the count exactly as a node that knows it (id 28 is an undefined id on both, the class
table answers chain rule on both, the wait is the same). When the row is committed it logs, at the start
of the witness and in the block, `UPDATE REQUIRED …` naming parameter 28; **it stops with a node fault
before it commits block A − 1** (step 6 above, `phase_gov_unknown_stop`; no divergent block is committed),
and after the release is installed and the node is restarted it re-executes A − 1 and rejoins; no wipe.
This includes the outside storage nodes; their owners are told before the proposal.

**What happens at A, and what to compare on every node.** There is no edge procedure, no registry switch
and no tree rebuild: the rule is read from the row at each height. B1 is the first epoch boundary at or
after A.
- Epochs frozen before A are settled at B1 and B1 + E by the old rule (an epoch follows the rule in effect
  at its start); who holds files at B1 follows the rule in effect at B1.
- **Stored counters are not touched.** A counter that meant "skipped" under the old rule (3 to 14) now
  means "that many failures out of L": at B1 every skipped member with a counter below L is placed again,
  takes over files and gets grace (an arrival that visits every published file once in that block, as every
  arrival does), and is asked and paid in its grace.
- Compare on every node: the row of 28; the block ids and global roots at A − 2 … A + 2 and at B1 − 1 … B1 + 2 and
  at the boundaries B1 + E and B1 + 2E; for every member the registry row (`fail_streak`, `grace_until`: `nodus-cli
  storage status --fp <hex128>`), which from A on prints `fail limit  <L> epochs (STORAGE_FAIL_LIMIT)`
  (the answer's optional key `fl` is present only while a row is in effect at the epoch's start); and the
  node's logs for `ERROR` lines. There is no edge log line to compare (searched: the changed
  node sources, none names setting 28 at an edge).

**What cannot be undone.**
- A first value outside 3 to 72 has no effect and **uses the id up**: the chain does not look at the value
  of the first proposal, every later proposal for 28 is then refused as the single use of an undefined
  id, the old rule stays for good, and the cure is another id in a new node release. The CLI refuses such a
  value; another client may not.
- A passed first vote cannot be switched off: rows are never removed. A later vote can change L (3 to 72)
  but cannot go back to the old rule.
- A skipped full node deletes the files it is no longer assigned (its file keeping follows the placement,
  unchanged by this setting); a skipped light node keeps all its files. A later vote changes who is
  placed from the next boundary on.

**Later votes (a raise or a lowering).** Possible only from height A on: a proposal that lands before a
row with a value of 3 to 72 is in effect is judged as the first vote and refused as single use. From A on:
`governance propose --param STORAGE_FAIL_LIMIT --value <L2> --effective <A2>` with L2 in 3 to 72 (the chain
judges the value now); class settings (more yes than no: `yes > no + veto`), participation 1/3, veto 1/3;
wait 17 280 blocks; the bounds of the first vote (A2 ≥ T2 + 1 + 17 280, A2 ≤ T2 + 241 920); the chain asks
no epoch-boundary form of a later vote and no single use. The value and the height are the operator's
decisions as for the first vote. **Effect on stored counters** (they are not changed; they are compared
with the new limit, the placement at a boundary reads the limit in effect at that boundary and the
settlement of an epoch the limit in effect at its start, so for the two boundaries after A2 counters
are still stepped by the old limit while placement already uses the new one): a lowering skips every
member whose counter is at or above the new limit at the first boundary at or after A2; a raise by 12 or
more places a parked member (counter old L + 11) again at that boundary without its having been seen; a raise by
less than 12 leaves a parked member skipped, counting up to the new L + 11, until an epoch in which it was
seen. Details and the table: `STORAGE_NODE.md` 7.1. Compare after A2 on every node as after A.

**The website.** The wiki sentence about the grace in `website/wiki/content.mjs` ("… it earns nothing during that grace —
one epoch per segment", with its Turkish counterpart in the same entry) is true only while no row of 28 is
in effect. **Step of this procedure, after the row is in effect and read back on every node:** change that
sentence (both languages) to say that a node in grace is asked like every other node and an epoch it
answers correctly is paid; rebuild and publish the site by the usual routine (the head of §2.2 above: `npm run
build:portals`); do not change it before, because until then the old sentence is the chain's behaviour.
Add the row to "Live hard forks" in the same push, read back from every node, as the head of that
section requires.

**Not covered by a run.** The production window (17 280 blocks) and the production epoch length of the whole
cycle are exercised only by unit tests; a harness cycle runs at a short epoch and a short window and proves
the logic, not production magnitudes (the stagef README names what each scenario runs and what it does not).

## 2.1 View-authority cutover — DOES NOT APPLY to a version-3 (cometbft) chain

This section used to describe the O15N Faz 2C2 stop-all cutover: quiesce the
fleet, then clear the `pbft_state` row (`current_view` + `last_prepared_blob`)
on every stopped node so that no node wakes on a view counter written under
the old rules. **R3 W4 (2026-09-17) deleted the mechanism the step served**
(OBLIGATION `atlas-dec-71525f3b4918f710b660707ac6bb5a3a`): there is no PBFT
view counter, no `nodus_witness_db_load_pbft_state`, no prepared-value lock
of that kind, and a fresh database no longer creates the `pbft_state` table.
A version-3 chain's round state lives in the cometbft WAL (since 0.20.0 the
file group `$DATA_DIR/cs.wal/wal`; before, the SQLite tables `cmt_wal`,
`cmt_wal_sync`) and its last-sign state file, and it is replayed by the
Handshaker at every start (`nodus_witness_cmt_node.c`, "ABCI replay blocks")
— there is nothing to clear by hand, and clearing anything by hand there
would be the defect, not the fix.

A `pbft_state` table left on disk by an older binary is inert: nothing reads
it. A specifically documented stop-all cutover follows §2 without replacing
the chain. Consensus rule changes follow §2.2's height-activated hard-fork
process; the fresh-chain ceremony in §1.5 is historical. The harness's restart scenario
(`test_v2_restart_convergence.sh`) is the model of what a correct restart
looks like: `chain role: COMETBFT`, `cometbft startup table built`,
`ABCI replay blocks: app H, store H, state H`, `cometbft lane LIVE`, then
the node catches up through the reactor's stored-part gossip.

---

## 2.4 WebSocket entry for browsers (web wallet / Web Connect) — per node, no chain impact

Decision: `docs/plans/decisions/2026-09-25-web-wallet-nodus-send-transport.md`.
Design: `docs/ARCHITECTURE.md` §10 "WebSocket entry". The entry touches no
consensus code; enabling it is a client-port change, so a rolling restart of one
node at a time is enough. **Deploying it, and installing Caddy on a node, needs the
operator's explicit permission like every deploy.**

**What runs where.** nodus listens with plain `ws` on `127.0.0.1:<ws_port>` ONLY
(there is no setting to change the address). Caddy on the same host terminates TLS
on 443 and forwards to it. The decision's port is `4005`; the decision gives
browsers `wss://<validator IP>:443` (no domain name).

**1. nodus config** — add to the node's `nodus.json`:

```json
{
    "ws_port": 4005
}
```

There is no Origin setting: the entry does not read the browser `Origin`, so any
site, the wallet extension or a program can connect. A `"ws_origins"` key left
from an older config is ignored (until 2026-10-27 it was an allow-list that
answered 403 to every other Origin; see `docs/ARCHITECTURE.md` §10).
A malformed `ws_port` (not an integer 0..65535) refuses the start. A `ws_port`
equal to `tcp_port`, `peer_port`, `witness_port` or `ch_port` refuses the start.

**2. Caddy** — reverse proxy only. **Proven on EU-5, 2026-09-30** (Debian 13, Caddy
2.11.2 from `trixie-backports`; the `trixie` main package is 2.6.2 — not tried).
Caddy's default for a bare IP is a self-signed certificate
(caddyserver.com/docs/automatic-https: publicly-trusted certificates apply to
names that "are not an IP address"); a Let's Encrypt IP certificate needs the
`shortlived` ACME profile explicitly. `/etc/caddy/Caddyfile`:

```
{
	default_sni <node public IP>
}

https://<node public IP> {
	tls {
		issuer acme {
			profile shortlived
			disable_http_challenge
		}
	}
	reverse_proxy 127.0.0.1:4005
}
```

- `default_sni`: a client connecting to an IP sends no SNI.
- `disable_http_challenge`: port 80 stays closed; Let's Encrypt validated the IP
  over 443 with `tls-alpn-01` (observed: http-01 timed out behind ufw, tls-alpn-01
  succeeded). Only 443/tcp must be open (`ufw allow 443/tcp`).
- **Try against staging first** (`dir https://acme-staging-v02.api.letsencrypt.org/directory`
  inside `issuer acme`) — Let's Encrypt limits identical certificates to five per
  seven days. When switching to production, delete the staging certificate
  (`/var/lib/caddy/.local/share/caddy/certificates/acme-staging-v02.api.letsencrypt.org-directory`)
  and `systemctl restart caddy`; a reload alone kept serving the staging one.
- Result: issuer `Let's Encrypt YE2`, SAN `IP Address:<ip>`, valid ~6 days; Caddy renews.

nodus takes the LAST `X-Forwarded-For` value as the client's address (only because
the connection comes from 127.0.0.1); Caddy's `reverse_proxy` sets it — observed on
EU-5: `ws: upgrade ok slot=1 ip=<the testing machine's public IP>`. Do NOT put
another proxy in front of Caddy without re-reading this: the last value must be the
one Caddy wrote.

**Browser side — proven 2026-09-30 (web wallet 0.1.25+).** Headless Chromium 131 on
the live wallet opened `wss://164.68.116.180/`, the pinned tier-2 session came up
(server key verified, ML-KEM-1024 channel) and the NODUS balance was read. A plain
`curl` negotiates HTTP/2 and gets 400 (`Upgrade: websocket missing`); use
`curl --http1.1` for the remote check. The wallet server's nginx CSP header must
list every entry: `connect-src 'self' https: wss://<ip> …` (the page meta tag alone
is not enough — both policies apply).

**Where it runs (2026-09-30):** EU-5, US-1, EU-1, EU-2, EU-3, EU-4 — Caddy 2.11.2 from
`trixie-backports`, `ws_port` 4005, each with its own Let's Encrypt IP certificate
(the five later nodes went to production ACME directly; each IP is its own
certificate, so the identical-certificate limit is not shared). `nodus.conf` backup:
`/etc/nodus.conf.bak-pre-ws`. **EU-6 has no entry:** its 443 is nginx (websites and
the wallet); an entry there needs an nginx stream/location design, not Caddy.

**3. Verify on the node** (after restart):

```bash
journalctl -u nodus | grep 'WebSocket entry listening'     # 127.0.0.1:4005
ss -ltn | grep ':4005'                                     # must show 127.0.0.1:4005, never 0.0.0.0
curl -si -N --max-time 3 http://127.0.0.1:4005/ \
  -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
  -H 'Sec-WebSocket-Version: 13' \
  -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' \
  -H 'Origin: https://wallet.nodusnetwork.io' \
  -H 'X-Forwarded-For: 192.0.2.1' | head -5
# expect: HTTP/1.1 101 Switching Protocols
#         Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=   (RFC 6455 §1.3 vector)
```

Same request with `Origin: chrome-extension://<id>` (the wallet extension) or
`Origin: https://example.com` must also answer `101`; without the
`X-Forwarded-For` line it must answer `400`. From another machine, the same request
against `https://<node IP>/` with `curl --http1.1` (without the `X-Forwarded-For`
line — Caddy adds it) must answer `101` (EU-5, 2026-09-30: 101, correct accept key), and the nodus log must show `ws: upgrade ok slot=… ip=<that
machine's public IP>`. If it instead shows `ws: upgrade refused … X-Forwarded-For
missing or malformed`, the header is not reaching nodus — stop and fix the proxy
(nodus refuses a loopback connection without it rather than count every browser
as the proxy's address).

**Capacity.** One node serves at most **256** browser (WebSocket) connections at
once, Upgrades in progress included (`NODUS_WS_MAX_CONNS`, `nodus_ws.h`); the
remaining 768+ of the 1024 client slots stay for app clients on 4001. On the client
port the node does not refuse a newcomer when the 256 (or the 1024) are used: it
closes one open connection of the same kind (`evict_when_full`, `nodus_server.c`;
`nodus_tcp.c` `handle_accept_ws`). The longest-connected half of the open
connections is safe; of the rest, the network group (IPv4 first 16 bits, IPv6 first
32 bits) with the most connections loses its youngest connection
(`nodus_tcp.h` "Full pool: which connection to close"). Only when more than 64
Upgrades are pending, or nothing can be closed, is the newcomer refused, and the log
then shows `ws: <n> WebSocket connections open, <k> new connection(s) refused since
the last line` (once per interval) or `ws: <n> upgrades pending, …` — a node that
prints this steadily is under load, not broken. A wallet treats a closed connection
as an ordinary drop and connects again. Per browser address the limit is 20
connections (`NODUS_WS_MAX_CONNS_PER_IP`); an IPv6 address is counted by its /64
(`ws: per-IP limit 20 reached for <ip>` names the address that hit it). This
connection limit is separate from the share of one internet address in the
admission of light blocks, proofs and rows, which counts every IPv6 address as ONE
address (`ARCHITECTURE.md` §22).

**Announcement to other nodes.** A node whose `nodus.json` has a non-zero `ws_port`
and an `external_ip` that is exactly a dotted IPv4 address writes
`wss://<external_ip>:443` into the field `rpc_address` of its NodeInfo in the 4004
handshake; with no `ws_port`, or an `external_ip` that is not a dotted IPv4 address,
the field stays empty (`nodus_p2p_host_web_entry_text`, `nodus_p2p_host.c`). Nodes
that are connected to it hand this on to wallets as `"web": 1` in the answer of
`dnac_node_addrs` (`messenger/docs/PROTOCOL.md` "Node addresses request"). The text
is the node's own statement: a node whose certificate failed announces it all the
same, and a wallet's test of it then fails. It is read by wallets only to order the
nodes it tests; an older node announces nothing, so "no entry" and "older node"
cannot be told apart. The same setting reaches the split layout: `nodus-witness`
builds its host configuration from the same file (`nodus_server_witness_host_config`,
`nodus/src/server/nodus_server.h`; `nodus/tools/nodus-witness.c`), so the field is
announced by the process that owns port 4004. When this is rolled out, one node at a
time as always, look at its 4004 connections before the next node is restarted.

**Installed by the installer (other people's nodes).** `website/install-node.sh` sets
up this entry itself with the same shape as steps 1 and 2 above, and nothing is typed
by hand. What it adds, all recorded in the journal `/var/lib/nodus/web-install.record`
so that `--remove-web` takes away exactly that:

- `"ws_port": 4005` in `/etc/nodus.conf` (an existing node gets it only when the owner
  says yes or gives `--web`; before the line is written the settings are copied to
  `/etc/nodus.conf.bak-web`, and the copy goes back if the node does not start with it).
- The program Caddy from the Caddy project's own signed package source for Debian and
  Ubuntu (`dl.cloudsmith.io/public/caddy/stable`; key fingerprint
  `65760C51EDEA2017CEA2CA15155B6D79CA56EA34`, checked before the source is added; an apt
  rule lets that source deliver the package `caddy` only). The package's own service
  `caddy` is masked before the installation so that it never opens a port. A version
  older than 2.11.2 (`WEB_CADDY_MIN`) is refused for the entry.
- The service `nodus-web` (`nodus/deploy/nodus-web.service`, user `nodus-web`,
  `/usr/bin/caddy run --config /etc/nodus-web/Caddyfile --adapter caddyfile`), the
  settings `/etc/nodus-web/Caddyfile` and the certificates in `/var/lib/nodus-web`
  (`XDG_DATA_HOME`). The Caddyfile is the one above with `default_sni <ip>`,
  `admin off`, `auto_https disable_redirects`, `protocols h1` (HTTP/1.1 only) and no
  `trusted_proxies`, so Caddy writes the last `X-Forwarded-For` value itself.
- When ufw is active and the owner agrees: `ufw allow 443/tcp`.

An existing Caddy, a `/etc/caddy` folder, a Caddy package or service, or any program on
443 or 4005 makes the script leave the entry out and touch none of it. The certificate
folder `/var/lib/nodus-web` is deleted by neither an update nor `--remove-web` (Let's
Encrypt allows five equal certificates in seven days). `nodus-update.sh` works only on
a source folder in `/opt/dna/nodus` and does not touch `nodus-web`; the installer's own
update restarts `nodus-web` when its program on disk is newer than the running one.
Our own nodes keep the Caddy of step 2 and do not use the script. User-facing
description: `STORAGE_NODE.md` "Browser entry".

**Rollback:** remove `ws_port` (or set it to 0) and restart; the listener is not
opened and nothing else changes. A node set up by the installer: `--remove-web`.

---

## 2.5 Block retention — automatic by role; archive nodes set 0 — per node, no chain impact

Decisions: `docs/plans/decisions/2026-10-03-block-pruning-7-paydays.md` (operator: a
validator keeps the last 7 paydays; two archive nodes keep everything) and
`docs/plans/decisions/2026-10-14-role-based-pruning.md` (pruning follows the node's role;
a storage node prunes only what its segment files already hold; an explicit setting
wins). Design: `docs/ARCHITECTURE.md` "Block retention (pruning) and the SeenCommit
cleanup"; code `src/witness/nodus_witness_role_prune.h`. No consensus byte, block,
app_hash or state root depends on it, so nodes may differ and no hard fork is involved;
a rolling restart of one node at a time is enough. **Deploying the build that carries
it needs the operator's explicit permission like every deploy.**

> **⚠ DEPLOY PREREQUISITE — write `"retain_blocks": 0` into `/etc/nodus.conf` on EU-6 and
> US-1 BEFORE the first build with role-based retention is deployed there.** From that
> build on, a node WITHOUT the key prunes automatically when it is a validator or a
> storage node. EU-6 and US-1 are validators: without the explicit 0 they start pruning at
> their first Commit, and until state sync exists a joining node can no longer block-sync
> from height 1 (decision 2026-10-14 "Deploy önkoşulu"). Check after the restart: the start
> log shows `block retention: ARCHIVE (retain_blocks 0) — every block is kept` and
> `W_PRUNE retain: ARCHIVE (retain_blocks 0)`.

**The setting (`retain_blocks` in nodus.json) has three meanings.**

| `retain_blocks` | Mode | Keeps |
|---|---|---|
| absent | **AUTO** — the role decides (table below) | see below |
| `0` | **ARCHIVE** | every block, every FinalizeBlock response, whatever the roles |
| `N > 0` | explicit | the last N blocks; on a storage node never below an incomplete segment file (below) |

**AUTO (no key) by role** — read from the node's committed chain state at every Commit:

| Role of this node's key | Keeps |
|---|---|
| bonded validator (status ACTIVE or ELIGIBLE) | the last **120 960** blocks (7 paydays × 17 280) |
| storage node (registry status ACTIVE or EXITING), with or without the validator role | the last 120 960 blocks, **guarded**: never a block of an assigned segment whose file is not complete (`seg-<k>.ok`), never a block of the period not yet published as a segment |
| neither (e.g. a node still syncing, before it registers) | every block |

A RETIRING / UNSTAKED / AUTO_RETIRED validator row and a RELEASED storage row are not a
role. **Who runs what (default; the operator may change):** **EU-6 and US-1 =
`"retain_blocks": 0`** (the full archives); every other node has no key (AUTO).

**1. Config** — on an archive node add `"retain_blocks": 0` to `/etc/nodus.conf`
(nodus.json format). On every node make sure both archive nodes are in its witness-port
`persistent_peers` (or in the network file's list) so block sync always has a peer that
holds old blocks:

```json
{
    "persistent_peers": ["<EU-6 p2p id>@<EU-6 ip>:4004", "<US-1 p2p id>@<US-1 ip>:4004", "..."]
}
```

A value that is not an integer ≥ 0 refuses the start at config load — the parser is
`load_config_json` in `tools/nodus_node_config.c` (:303-699; the `retain_blocks` check at :427-436, called at :808), the ONE
file every binary links (`nodus/CMakeLists.txt`: nodus-server, nodus-witness,
nodus-storage, nodus-core), so a malformed value refuses **nodus-core, nodus-storage,
nodus-witness and nodus-server alike**. A valid value is used only by the process that
runs the chain (nodus-server's in-process witness, or nodus-witness); nodus-core and
nodus-storage link no witness object and ignore it. A value from 1 up
to the chain's evidence window `max_age_num_blocks` (100 000 unless the genesis set
another; a chain that passed the HF-10 edge stores N = 83 E − 1 instead — §2.2 "HF-10" step 7) refuses the start too, with `retain_blocks <N> refused: it must be 0 (keep
every block) or greater than this chain's evidence window …`. AUTO is held to the same
floor without refusing the start: when 7 paydays do not exceed the evidence window (only
a short-epoch harness build, where 7 paydays are 7 × 24 × E blocks) AUTO keeps every block
and logs `block retention: AUTO by role is OFF — …`. **Start log, one line per mode:**
explicit N → `block retention: the last <N> blocks are kept (evidence window <M> blocks)`;
no key → `block retention: AUTO by role (retain_blocks not set) — …`; 0 →
`block retention: ARCHIVE (retain_blocks 0) — every block is kept`. **Then, at the first
Commit and whenever the effective mode changes,** one `W_PRUNE` line says what the node
does now, e.g. `W_PRUNE retain: AUTO (validator) 120960`, `W_PRUNE retain: AUTO (storage)
120960, guarded: segment <k> incomplete, keep from height <X> (unpublished period from
<Y>)`, `W_PRUNE retain: AUTO (no role) keeps everything`, `W_PRUNE retain: ARCHIVE
(retain_blocks 0) — every block is kept`. A read that fails (the role or the segment files)
logs `W_PRUNE retain: … — nothing is pruned until it reads` at most once per epoch, and
that Commit prunes nothing.

**2. What happens.** Nothing until the chain is taller than N (AUTO: 120 960). From
then on every Commit prunes the blocks below `tip − N + 1` — on a storage node never
above the first block of its lowest assigned segment without a complete file, nor above
the first block of the period not yet published: their parts, their FinalizeBlock
responses and their seen commits. Block meta and commits stay until the evidence
window has passed. A backlog — the first Commit after enabling it on a node with long
history, a storage node whose segment guard lifts, a restart after a long archive run —
is no longer pruned in one go (BUGS.md N-05 / Z-20): each applied block prunes at most
**1 000** blocks (`NODUS_CMT_PRUNE_STEP_BLOCKS`, the store's own flush batch) and the rest
follows on the next blocks, so the node keeps voting and answering queries meanwhile;
a 241 921-block backlog clears in about 243 blocks (1 000 pruned, one new block, per block). The start and the end of a backlog are
logged at INFO: `pruning a block backlog: base B, retain height R (N blocks), at most
1000 blocks per applied block` and `block backlog pruned: base R`. A prune error is
logged (`failed to prune blocks: retain_height …`) and does not stop the node.

**Exception: block 1's header row (`H:1`) is never pruned** (decision item 5). Every
start runs a check (the V2 preflight) that compares the genesis document with block 1's
header; without that row a pruned node would, after its next restart, refuse every
transaction submitted to it (V2 ingress stays closed). So the node keeps that one row
forever; everything else of block 1 is pruned as usual, and block 1 is not served to
anyone (block sync answers "no block"). This is a deliberate deviation from cometbft's
pruning; the design note is in `docs/ARCHITECTURE.md`.

**Rollout order (decision item 5).** Enable pruning on **EU-5 first**. Let its chain
pass height **120 961** (the first height at which `tip − 120 960 + 1` is above 1, so
the first real prune has run), then **restart EU-5** and check that it still admits
transactions (submit one through EU-5 and see it accepted; the start log must not say
`Ledger V2 NOT ACTIVATED` or `Ledger V2 ingress remains CLOSED`). Only then enable it on
the other pruned nodes, one at a time. With role-based retention "enabling" is deploying
the build to a node that has no `retain_blocks` key (or removing an explicit value from
it); the archive prerequisite at the top of this section comes first.

**3. Consequences — read before choosing which nodes prune.**
- **Joining / catching up needs an archive peer.** Block sync skips a peer whose
  lowest stored block (its base) is above the height the joiner needs; consensus
  catch-up cannot serve a block that is gone. A joiner whose only peers are pruned
  nodes, and who is further behind than N blocks, never catches up. Keep the archive
  nodes in every node's persistent peers, and keep them running.
- **Scan / the explorer must read from an archive node.** A pruned node no longer
  has old blocks or old FinalizeBlock responses (per-transaction results); history
  queries against it for heights below its base find nothing.
- **Disk does not shrink by itself.** SQLite reuses the freed pages for new blocks,
  so the file stops growing at roughly the retained size; it gets SMALLER only after
  `VACUUM` on the chain database with the node stopped (needs free space about the
  size of the file). Whether and when to vacuum is an operator decision.
- **SeenCommit cleanup runs on EVERY node, archive included** (independent of
  `retain_blocks`): each new block deletes the previous height's seen commit. Rows
  written before the build that carries it stay until that height is pruned (never,
  on an archive node).

**Rollback:** set `"retain_blocks": 0` and restart (**removing the key no longer stops
pruning** — absent means AUTO). That only **stops further pruning**; it does **not** restore any row already pruned — the node stays
based at the height it last pruned to. There is no in-place way to restore full history
on that node; history is read from the archive nodes.

**Harness proof (decision item 4, "no hard fork"):** `tests/integration/stagef/tests/test_cmt_prune.sh`
(not in the sweep; its own bring-up with `STAGEF_EVIDENCE_MAX_AGE_BLOCKS` /
`STAGEF_EVIDENCE_MAX_AGE_DURATION_NS`, stagef README) — two pruned and five archive nodes,
7/7 agreement, the start floor, kill -9 of a pruned node, a pin rejoin that block-syncs
from height 1, and that a restarted pruned node still admits transactions. Expected PASS
on f8ecb5ac and later (decision item 5: block 1's meta `H:1` is never pruned, because the
Ledger V2 preflight reads it at every open, `nodus_witness_v2_preflight.c:334-349`); on
605b748b, which pruned it, a restarted pruned node logged `Ledger V2 NOT ACTIVATED …
INSPECTION_FAULT` and refused transactions (measured). ⚠ That scenario's "five archive
nodes" are nodes WITHOUT a `retain_blocks` key; under role-based retention they are AUTO
validators. They prune only once the chain passes 7 paydays (7 × 24 × E blocks) AND that
exceeds the run's evidence window — otherwise they keep everything, as the scenario
assumes. A run that reaches both no longer has five archive nodes; the scenario has not
been re-proven since role-based retention.

## 2.6 Storage node (archive reward) — operator steps — LIVE since HF-6 (block 176100, nodus 0.26.0)

A step-by-step guide for someone setting up a storage node from nothing (build, config, the network
file with the seven witnesses' addresses, joining the chain, consent, registration in the web wallet)
is `docs/STORAGE_NODE.md`. This section is the full mechanism behind it.

Storage reward v1 rev 4 (decision `docs/plans/decisions/2026-10-05-storage-reward-is-for-archive.md`:
the reward pays registered storage nodes for holding the block ARCHIVE). Package B2b-1 (design
`docs/plans/2026-10-05-archive-reward-design.md` rev 4 §4; `docs/ARCHITECTURE.md` "package B2b-1")
makes validators probe storage nodes and storage nodes answer; package B2b-2 (rev 4 §3; "package
B2b-2") keeps the assigned segments as files and fetches missing ones. Nothing here applies before
rule-set generation 4 (§2.2 table, the HF-6 row: param 18 `RULESET_GEN_ROLES`; the storage boundary
gate reads param 18 since HF-6 slice 8c); on the testnet chain it is in force from block 176100.
**On the Foundation's own nodes, any change needs the operator's word like every deploy.**

**What a storage node is.** A node with a chain database (nodus-server with its in-process witness, or
nodus-witness) whose node key is registered in the storage registry (SYSTEM op 7 STORAGE_REGISTER).
**Since HF-6 (rule-set generation 4) a storage node has an OWNER** (design
`docs/plans/2026-10-03-hf5-validator-owner-stake-design.md` rev 6 §11; Kurultay #16, decision
`docs/plans/decisions/2026-10-09-kurultay-16-hf6-storage-summary.md` khan 1 and 3): the owner is a
wallet — any address whose key signs (kind 1), or a multisig address (kind 3; nodus-cli builds it with
`--msig`, co-signed through the v2 export — "Multisig owner" below). The owner signs the
registration, pays a bond of **exactly**
the STORAGE_BOND in force (chain_config param 21 `STORAGE_BOND` at the registration's height; no row =
the compiled default 1 000 000 NODUS = 10^14 raw; votable from generation 4, range 100 000 – 1 000 000
NODUS — HF-6 slice 8a; on the testnet chain the vote of 2026-10-23 set 100 000 NODUS, effective from block
308573, decision `docs/plans/decisions/2026-10-22-storage-bond-100k.md`; a row registered before it keeps the bond it
paid) plus the fee, and receives the storage
reward and, after an exit, the bond. The NODE key never moves coins: it only signs a **consent** — "I
agree to be registered under this owner, on this chain, until height X" (consent op 3). The node's
identity (its key) is still the registry key, what the validators probe on 4004 and what fetches
segments on 0x73; the owner never runs anything. One machine may be a validator and a storage node at
once (a both-roles node; each role's earnings go to that role's owner). **Self-approval rule:** a
validator's report about a storage node does not count when the validator's owner is the storage node's
owner, or when it is the same machine (the same key) — so a storage node registered under the SAME
owner as the validators reporting it gets **no evidence** while no other validators report enough
power: it earns nothing (its fail_streak does not move either). Register storage nodes under a
different owner than the validators that probe them (design §11.6; the operator's own choice for the
Foundation: storage from a personal account, Kurultay #16 khan 2).

**1. The segment files hold the history; the block store keeps only what they do not hold yet.** A
probe is answered from the node's own block store (the header of h+1, the sampled part and its proof)
while the store has the block, and — package B2b-2 (`docs/ARCHITECTURE.md` "package B2b-2") — from the
node's SEGMENT FILE once the store no longer has it. A storage node keeps one file per assigned payday
segment in `<data dir>/segments` (nodus.json `"segment_dir"`: one directory name under the data dir,
default `segments`), exported from its own block store when the segment is published, or fetched over
channel 0x73 from other holders / any node that still has the blocks. A block of a segment whose file
is not complete is answered `NOT_HELD` once the block store no longer has it, and the node is NOT OK for
that epoch — which is why the node's pruning is guarded by its files (1a).

**1a. Pruning on a storage node is automatic and guarded — do not set `retain_blocks`** (§2.5;
decision `2026-10-14-role-based-pruning.md`, which replaces the manual steps of the 2026-10-05 rollout
change of `2026-10-03-block-pruning-7-paydays.md`). With no `retain_blocks` key a node whose key is in
the storage registry (ACTIVE or EXITING) keeps the last 120 960 blocks, and its Commit never prunes:
- a block of the lowest segment this node must hold (`nodus_witness_sthold_must_hold`: assigned now, or
  in the overlap epoch) whose file has no valid `seg-<k>.ok` — it keeps everything from that segment's
  first height `(k − 1) × 17 280 + 1`; the guard moves up as each file completes;
- a block of the period not yet published as a segment (heights above the last published segment);
- anything at all while no storage set is frozen for the current epoch, or while a read of the role,
  the must-hold list or a marker fails (`W_PRUNE retain: … — nothing is pruned until it reads`, at most
  once per epoch).
The node logs the guard whenever it changes: `W_PRUNE retain: AUTO (storage) 120960, guarded: segment
<k> incomplete, keep from height <X> (unpublished period from <Y>)`, then `…, guarded: every assigned
segment complete, keep from height <Y> at the latest (the period not yet published)`. An explicit
`"retain_blocks": N` is guarded the same way; `"retain_blocks": 0` keeps everything. The holder's old
`W_STHOLD retain_blocks=… is set while N assigned segment(s) are not complete` warning is removed: the
guard makes the case it warned about impossible from the moment a segment is assigned. A segment newly
assigned to a node that already pruned its blocks (a holder displaced elsewhere, a new member) is
FETCHED during its grace (1b) — over 0x73 from the other holders or from the full archives (EU-6,
US-1), which keep everything in v1 (`"retain_blocks": 0`, §2.5 prerequisite). **Pruning on EU-6 /
US-1 stays forbidden** (Kurultay #7: no history-replay path for v1). The guard reads the files only
through their markers; a marker found valid is not re-read until the next epoch, so a file that goes
bad mid-epoch is noticed at the next epoch (the holder then re-fetches it).

**1b. The grace — why a node earns nothing for a while after it takes over segments (decisions K9,
K9a).** At every epoch boundary the chain looks at which segments each storage node holds now and which
it held one epoch ago. It counts `n` = the segments the node now holds that **already existed one epoch
ago** (published at or before this boundary − 720) and that it did not hold then — segments it has to
**fetch** from someone else. The chain gives it `n` epochs to do that: it sets the node's `grace_until`
to (this boundary + n × 720 blocks), or keeps the old value if that is later. A segment published
during the last epoch — at this boundary itself included — is **not** counted: every node still has
those blocks in its own block store, so there is nothing to fetch (K9a). While the epoch start is below `grace_until` the node is **in grace**: no validator
probes it, it earns **nothing — on any of its segments, the old ones too**, and a failed epoch is not
counted against it (fail_streak does not move). After the grace every segment it holds counts again.
What starts a grace, in plain terms:
- **Registering.** A node that registers after storage is active takes over every older segment it is
  given, so it waits (number of those segments) epochs — at ≈ 1 h per epoch, e.g. 6 segments ≈ 6 hours
  before it can earn.
- **Another node leaving or being skipped.** When a node exits, or fails 3 epochs in a row and is
  skipped, its segments go to other members; each of them pauses for as many epochs as segments it took
  over (the accepted cost of K9). A node joining does NOT pause the others — it only takes segments
  away from them.
- **A skipped node returning** (after 12 epochs, or at once after a good epoch) gets its segments back
  and has its own grace again.
What does NOT start a grace (K9a):
- **The storage activation itself.** At the first storage boundary there is no earlier set to compare
  with, so nobody gets a grace: every member is probed and paid for the segments it holds from the
  first epoch on. A probe is answered from the node's own block store while it has the block (step 1),
  so **a node registered for the first storage boundary must still have the whole archive then** — not
  pruned (step 1a) — or it is NOT OK for the blocks it lacks from the first epoch on.
- **A new segment.** A segment is published every 17 280 blocks (24 epochs — the segment length is
  defined as 24 × the epoch length, `DNA_V2_SEGMENT_BLOCKS`, 17 280 at the shipped 720 and fixed by a
  compile-time check; only the Genesis Protocol short-epoch build runs 360); its holders (R of them; 3 under
  generations 1-5) have its blocks in their own block store, so they get no grace for it and keep earning on everything.
The node must still fetch and keep its new segments while in grace — the grace is the time to do it.
`storage status` (step 4) shows `grace_until` and says when the node is in grace and how many grace
epochs are left. Note: a node in grace whose fail_streak is already 3 or more keeps that value through
the grace, so a long grace also delays its automatic return.
**Everything in 1b above is the rule while NO row of chain setting 28 is in effect** (which holds today
and on any chain that never votes it). From the first height at which a row of setting 28 with a value
L from 3 to 72 is in effect, a node in grace is asked over its files like every other node: an epoch it
answers correctly is paid and sets its counter to 0; a failed one earns nothing, is not in the pool's
total, leaves a counter of 0 at 0 and steps a counter above 0 as outside grace; the skip limit is L,
and a skipped node returns only after an epoch in which it was seen (its counter waits at L + 11).
The rule, its table and what a later change of L does to stored counters: `STORAGE_NODE.md` 7.1; the
mechanism: `ARCHITECTURE.md` "Storage-offline rule"; the vote: §2.2 "Setting 28 `STORAGE_FAIL_LIMIT`".
**Disk:** one segment is 17280 blocks; the design estimated ≈ 1.7 GB (≈ 100 KB a block), and `STORAGE_NODE.md` records
≈ 0.7 GB measured in mid-October 2026 (it grows with the block size); a node
holds about R / (number of storage members) of all published segments (R = param 25 `STORAGE_COPIES`, default 4 since
generation 6; 3 under generations 1-5), plus up to one overlap
epoch of a segment it is handing off. Files of segments this node no longer holds are deleted one epoch
after the handoff (`W_STHOLD segment k deleted …`).
**Terminal commit signatures:** since decision K8a every segment file carries the validator set that
signed its last commit, and the commit's signatures are always checked against it before the segment is
complete — pruned or not (a marker without that check is not a held segment).

**2. Be connected to the validators on 4004.** Probes travel on channel 0x72 over the EXISTING 4004
connection between a validator and the storage node; no new connection is dialed for a probe. Put the
validators in the storage node's `persistent_peers` (and/or the network file), so each validator has a
live connection to it. A storage node that is not connected to a validator when that validator's
probe slot comes (and through the rest of the epoch) is NOT OK in that validator's report. Both ends
must run a build that lists channel 0x72 (an older peer is never sent to on it). The segment fetch
(channel 0x73, package B2b-2 — approved 2026-10-07, decision K6b) travels on 4004. A storage node
fetches from the holders of a segment (at H, then at H − E), then from any connected peer (keep EU-6 / US-1
in `persistent_peers`). **Since the light storage node work (a node release that carries it) a holder that is not
connected is dialled** from its signed address record when the node has one, and when it has none (or the dial fails)
the record is asked for by name from up to 4 connected validators (channel 0x74, RECORD_REQUEST); at most 8 such
connections at once, each closed after 60 s without a request, each dial after a random wait below 3 s. Before that
change only connected holders were candidates. A holder behind a closed port cannot be dialled. Serving nodes answer only a requester
that is an ACTIVE member of the current frozen storage set. There is no byte limit per requester
(decision K6a): a requester has one request in flight at a time, and the 4004 connection's send / receive
rate limit bounds what it can draw.

**3. Keep the clock in sync (NTP).** A probe carries the validator's wall-clock deadline (10 s ahead);
the storage node refuses a request whose deadline its own clock has passed (`LATE`). Node NTP is
already an operational obligation (the 60 s block-time tolerance of block validation); for probes a
skew of several seconds already starts costing answers. `website/install-node.sh` turns NTP on before
it builds (starts an installed chrony / ntpsec / ntp / openntpd, or installs `systemd-timesyncd` and
runs `timedatectl set-ntp true`) and stops, without building, when `NTPSynchronized` is not `yes`
within 120 s. `nodus-core` (or the combined `nodus-server`), `nodus-witness` and `nodus-storage` each
log one `NODUS_CLOCK` warning at start when the kernel reports the clock as not synchronized
(`adjtimex(2)` read-only, `TIME_ERROR`; `src/client/nodus_node_status.c`) — a warning only, the
process keeps running and nothing in consensus reads it.

**4. Consent / register / exit / status — the node consents, the OWNER acts (HF-6 slice 6b-3;
`nodus-cli storage consent|register|exit|status`).** Everything here runs under rule-set generation
4 (nodus 0.26.0+; on the testnet chain from block 176100). Its harness proof is
`test_storage_archive.sh` (`nodus/tests/integration/stagef/README.md`) — PASS on 2026-10-13 at the
short-epoch parameters (E 15, combined mode), which proves the logic, not production magnitudes.
The web wallet's Nodus page ("Become a storage node") builds the same registration for a kind-1
owner: the node still signs the consent with this CLI, the wallet does the owner's part.
Two places are involved, and they may be one machine: the storage NODE (its identity directory) and the
OWNER's key directory (`nodus.pk` + `nodus.sk` — a wallet identity, kind 1) — or, for a multisig
owner (kind 3), the descriptor file and each co-signer's own key directory ("Multisig owner" below).
The node's secret key never leaves the node; the owner's never leaves the owner.

**The consent from a Nodus Connect request code** (decision
`docs/plans/decisions/2026-10-14-consent-request-code.md`). Nodus Connect's "Become a storage node" /
"Become a witness" screen shows one line,
`nodus-consent-v1:<storage|witness>:<owner hex128>:<expiry>:<chain id hex64>`. On the node run

```bash
sudo nodus-cli consent '<code>'
```

It reads the node key directory from `identity_path` in `/etc/nodus.conf` (`--config <file>` for
another file, `-i <dir>` to name the directory; the key is only read, never written) and asks
`127.0.0.1` on the config's `tcp_port` (default 4001; `-s` / `-p` override). Before signing it prints
on stderr the role, the owner, the valid-until block, the chain id and THIS node's fingerprint, and
asks `Sign this consent? [y/N]` (for a `witness` code only after checking that this node is in step with
the network — at most 2 blocks behind the nodes of its `network_file` — and that its key was never a
validator's; otherwise it says why and what to do, and signs nothing) — check that the owner is the wallet you are registering from; a
pasted code from someone else would register the node under their owner. Then it signs exactly as
`storage consent` (role `storage`) or `validator consent --op stake` (role `witness`) below, with the
code's chain id pinned (a node on another chain signs nothing), and prints the consent text on stdout:
paste it back into Connect. `--yes` skips the question. The commands below are unchanged.

```bash
# on the storage node — its fingerprint (the registry key) and its consent
# (-s names ANOTHER node, one of the tool's built-in list or one given with --pin: a node refuses a session that is
# opened with its own key; `consent <code>` above needs no other node, it asks the node's own witness)
nodus-cli -i /var/lib/nodus/identity whoami
nodus-cli -s <another node> -p 4001 -i /var/lib/nodus/identity storage consent \
    --owner <owner fp, 128 hex> --expiry <height> --out storage-consent.txt
# hand storage-consent.txt to the owner (it carries no secret)

# where the owner's keys are — any node's client port; the node identity is not needed here
nodus-cli -s <node> -p 4001 storage register --keys <owner key dir> \
    --consent storage-consent.txt --dry-run
nodus-cli -s <node> -p 4001 storage register --keys <owner key dir> \
    --consent storage-consent.txt --submit <node>:4001

# what the chain says about a node, asked of the node itself (--pin: it is not in the tool's built-in list;
# no -i /var/lib/nodus/identity: the node refuses its own key)
FP=$(cat /var/lib/nodus/identity/nodus.fp)
nodus-cli -s 127.0.0.1 -p 4001 --pin "$FP" storage status --fp "$FP"

# the owner takes the node out
nodus-cli -s <node> -p 4001 storage exit --keys <owner key dir> --node-fp <node fp> --dry-run
nodus-cli -s <node> -p 4001 storage exit --keys <owner key dir> --node-fp <node fp> --submit <node>:4001
```

**Multisig owner (kind 3).** Decision `docs/plans/decisions/2026-09-29-general-multisig.md`, addendum
"çok bacaklı ortak imza dosyası v2" (operator 2026-10-13). The owner is an M-of-N address (`msig
address --m <M> --pubkey ... --descriptor-out owner.desc`). The envelope has TWO legs signed by the
co-signers — the SYSTEM call (it proves the owner) and the CORE funding (it spends the address's
coins) — so every co-signer signs BOTH; the files are the v2 export / signature (`nodus-msig-export
v2`, `nodus-msig-sig v2`). The address's coins cannot be listed over a session (`dnac_utxo` answers
only the session's own fingerprint), so they are named with `--in <nullifier>:<amount>` (native, at
least bond + fee); the chain checks every input.

```bash
# on the storage node — the consent names the multisig ADDRESS as owner
nodus-cli -s <another node> -p 4001 -i /var/lib/nodus/identity storage consent \
    --msig owner.desc --expiry <height> --out storage-consent.txt

# anyone with the descriptor: the UNSIGNED v2 export (--keys only opens the session, signs nothing;
# K = --signers, default M, is FINAL)
nodus-cli -s <node> -p 4001 storage register --keys <any key dir> --msig owner.desc \
    --consent storage-consent.txt --in <nullifier>:<amount> [--in ...] --export reg.export

# each of K co-signers, against the node HE runs: shows both legs decoded and the chain id, asks
# HIS node (pinned) for exactly the export's inputs as coins of the vault (with his OWN key), checks
# the window from that node's height, then signs both digests.
# --pin = his node's fingerprint: `nodus-cli -i <the node's identity dir> whoami` ("Fingerprint:")
# or the node's identity/nodus.fp
nodus-cli -s <your node> -p 4001 msig sign --pin <your node's fingerprint> \
    --keys <co-signer key dir> --in reg.export --out sig-<name>.txt [--chain-id <hex64>]

# anyone: exactly K signature files; checks every leg with the chain's auth hook, then submits
nodus-cli -s <node> -p 4001 msig combine --in reg.export --sig sig-a.txt --sig sig-b.txt \
    --keys <any key dir> --submit <node>:4001

# exit — the same three steps
nodus-cli -s <node> -p 4001 storage exit --keys <any key dir> --msig owner.desc \
    --node-fp <node fp> --in <nullifier>:<amount> --export exit.export
```

The export is valid until tip + 90 blocks (its expiry); combine after that and the node refuses it —
build a new export. **`msig sign` verifies the inputs and refuses otherwise** (HF-6 D2, khan decision
`docs/plans/decisions/2026-10-13-kurultay-18-summary.md` item 5): the descriptor the export carries
is NOT covered by the signatures, so co-members of two vaults could be shown vault B while the coins
are vault A's. Before signing, `msig sign` opens a **pinned** session to `-s` — the node the
co-signer runs himself; `--pin` is its fingerprint, the node must sign its channel key with exactly
that identity and the session is ML-KEM-1024 only (payer-binding package, design
`2026-10-03-hf5-validator-owner-stake` §2 "ÖDEYİCİ BAĞLAMA — han kararı 2026-10-13") — with the
co-signer's own key (a member of the descriptor), requires the node's chain id to equal the
export's, asks for exactly the export's inputs (`dnac_msig_utxo` with `"nul"`: the named coins that
are unspent coins of the vault, any token, no 100-coin page) and requires EVERY input to be
answered with the vault as owner — it prints each input's amount, token and lock from the node.
It then judges the validity window from **that node's height H**, not the export's tip: expiry ≤
H, expiry > H + 100 (the chain's admission cap from now), or a node more than 90 blocks behind the
export's tip → refused (a node a few blocks behind the builder still signs: the export's expiry is
the builder's tip + 90, within the cap). No `-s`, no
`--pin`, a pin mismatch, a node without the `"nul"` query (not updated), a key outside the
descriptor, another chain, one unverified input or a window refusal → **nothing is signed**; there
is no flag that skips it. `--chain-id <hex64>` additionally pins the chain the co-signer expects. A
change output to any address but the vault's is refused too. The same holds for a v1 (single SPEND
leg) export. Operationally: every co-signer needs a node of his own, updated to this build, and its
fingerprint; asking a node someone else runs gives no guarantee about the coins.

**On chain (generation 4, CORE v9):** for the owner operations the funding is bound too — a
multisig CORE funding leg must be exactly the vault the SYSTEM call names as owner (STAKE /
STORAGE_REGISTER / UNSTAKE / VALIDATOR_UPDATE / STORAGE_EXIT: `owner_fp`; DELEGATE / UNDELEGATE:
`delegator_fp`), else the chain refuses it. A single-key (kind-1) funding leg — including a third
party's key paying for someone else's operation — is unchanged; a vault paying for ANOTHER owner's
operation is no longer possible. The v1 SPEND is outside this rule (a separate, height-activated
fork, not now): there the pinned input check above is the only protection.

**The call carries the owner (HF-6 D2, "C2", item 2).** `STORAGE_EXIT` is `node_fp[64] ‖
owner_fp[64]` (128 B) — the CLI writes `owner_fp` = SHA3-512 of the `--keys` identity, or with
`--msig` the multisig address; the chain refuses (a verdict) an exit whose `owner_fp` is not the
registry row's owner, whoever signs. UNSTAKE (`validator_id ‖ owner_fp`, 128 B) and VALIDATOR_UPDATE
(`validator_id ‖ owner_fp ‖ commission u16`, 130 B) follow the same rule (§2.7).

- **The consent** (`storage consent`, `-i` = the node's own identity, `identity_path` in its config —
  the path above is an example; without `-i` the CLI refuses). The node's key signs "register me under
  this owner, on this chain, until height X" (design §6.1 message, op 3, zero subject). The CLI reads the
  chain id and the tip from the node and refuses an expiry the next height would not accept: the chain
  accepts the registration at height h only when `expiry ≥ h` and `expiry − h ≤ 720`
  (`DNA_VALBIND_MAX_EXPIRY_BLOCKS`, a fixed number). Choose an expiry above the registration envelope's
  own lifetime (tip + 90), e.g. tip + 150. Inside its window the same owner may use one consent again
  (deliberate, design §11.3); at the shipped epoch length every re-registration is more than 720 blocks
  after the exit, so it always needs a fresh consent.
- **The owner pays.** The bond — **exactly** the value of chain setting 21 in force: 10^13 raw = 100 000
  NODUS on the testnet since block 308573 (compiled default, without a row: 1 000 000; the chain refuses any
  other amount) — and the fee (≈ 0.48 NODUS at the current gas price) come from coins the `--keys`
  identity owns. The storage reward accrues to the owner and pays out on paydays; after an exit the bond
  comes back to the owner. There is no separate payee.
- **What the CLI checks before it builds.** The node's rule-set generation (below 4: `storage
  registration exists only from generation 4` — the storage vote has not taken effect; nothing built);
  the consent against the session — op 3, this node's chain, owner = the `--keys` identity (with
  `--msig`: the multisig address) (a consent
  naming another owner is refused: run `register` with the OWNER's keys, not the node's), the signature
  under the node key, the window at the next height; the registry row (`dnac_storage_status`):
  `register` refuses a node already ACTIVE or EXITING, and a RELEASED one before its re-registration
  height (the message names the first accepted height); `exit` refuses a node not registered, not
  ACTIVE, or owned by someone other than the `--keys` identity (the `--msig` address). If the row
  query fails it warns and
  lets the chain decide.
- **Explicit confirmation**, as every `v2-envelope` builder: `--dry-run` builds, self-checks and prints
  everything without sending; only `--submit ip:port` sends. Before the wire id the CLI prints the node
  fingerprint, the owner, the bond and what follows, then the fee, inputs and change. "accepted" on
  submit is mempool admission only; the registration is in when `storage status` shows the row.
- **Exit** (`storage exit`, the owner, fee only). The node leaves the storage set at the first epoch
  boundary at or after the exit's height (B_rel) and earns nothing after it; at B_rel the bond comes back
  as one coin to the OWNER, locked 12 epochs (`DNAC_STORAGE_EXIT_LOCK_EPOCHS`). **Stopping the machine
  is not an exit**: the bond stays locked, the node fails its probes, and at 3 failed epochs it is skipped
  for placement (it returns by itself after 12, decision K2/K5).
- **Registering again** (a RELEASED node — the same owner or a different one, with a new consent; khan
  decision A2 of 2026-10-12): only from the first height after the epoch boundary that FOLLOWS its
  release boundary. With x = the exit height and E = 720: allowed at h ≥ (⌊(x−1)/E⌋ + 2)·E + 1 — a node
  that exits at 720 may register again at 1441 (design §11.4). Why: the node's last epoch in the old life
  is settled at B_rel + E and paid to whoever owns the row at that moment; registering earlier would hand
  that payment (and a reset fail counter) to the new life. The CLI and the chain both refuse earlier.
- **Status** prints the registry row (status, bond, fail_streak, registered / exit height, **owner**,
  grace_until — and, while the epoch start is below it, `IN GRACE this epoch … N grace epoch(s) left`,
  see 1b), the frozen storage set for the current epoch (H, H+E] and whether this node is in it, and
  the segments that count for it this epoch (number and blocks = number × 17280; at most the first 64
  are listed; 0 while in grace). (The node RPC still names the field `payee`; since HF-6 it holds the
  owner.)
  **The last settled outcome is not available**: the settlement records no per-node verdict on chain
  (it writes only fail_streak and the owner's reward accrual, and deletes the epoch's reports), so
  fail_streak is its only trace — 0 after a good epoch with segments, growing after failed ones,
  unchanged after an epoch with no evidence (the self-approval rule above); at 3 or more the node is
  skipped for placement.
- **A machine that is both a validator and a storage node and changes its validator key (§2.7: UNSTAKE
  + a new STAKE under a fresh key — HF-6 has no key rotation, khan decision
  `2026-10-13-kurultay-18-summary.md` item 1).** The storage registration is keyed by the OLD node key
  and there is no storage key rotation either (design §11.1): validators keep probing the old identity.
  Either keep the OLD process running for as long as the old key is to stay a storage node — with its
  own data directory and the archive (item 1), and as a validator until its row graduates (§2.7 step
  1) — or have the owner EXIT the old key and REGISTER the new key (a new consent signed by the new
  node): the new key is a new row, joins the storage set only at the next boundary and takes over its
  segments with a grace (1b), so expect at least one epoch without storage pay.

**5. Validators need nothing.** A node seated in snapshot(H) probes every other storage member once per
epoch (since the light storage node work no probe leaves before H + 2: a validator-set change announced at H takes
effect at H + 2, and a light node can verify the seat set only from there; `nodus_stprobe_probe_due`) and submits its STORAGE_REPORT in the report window (H+E, H+E+⌊E/2⌋] by itself — there is no
config switch (the reporter runs when seated; the serving side answers when the node is a member of
storage_set(H)). Log lines to look for (tag `W_STPROBE`): `probing epoch H=… seat …`,
`probe of … OK` / `NOT OK`, `report for H=… submitted` / `committed`, and the warnings
`… was never reachable on 0x72` and `report window for H=… closed with no committed report`.

**6. Report ordering in full blocks (open decision).** A STORAGE_REPORT pays fee 0 and PrepareProposal
orders by fee per unit (decision `2026-09-25-mempool-policy.md` item 2), so in a run of full blocks it
waits; the reporter resubmits after its expiry and the window is 360 blocks at E = 720. No priority
lane exists for it (only CHAIN_CONFIG has one); adding one is an operator decision.

**7. The light storage node and the proof service** (nodus 0.27.2, the node release that carries the light storage node work — plan `docs/plans/approved/2026-12-23-light-storage-node.md`;
mechanism `ARCHITECTURE.md` "Light storage node"; user guide `STORAGE_NODE.md` "Windows light storage node"; the program for the home computer itself is not published). Every node release,
site upload and push needs its own authorisation; on the Foundation's own nodes the roll-out is one node at a time like every deploy. **No schema change and no hard fork:** the diff changes no root, transaction, parameter,
block rule or vote (the chain-config leaf hash moved into the shared `dna_v2_chain_config_leaf_hash`, byte for byte as before). The full-node side:
- **The proof service is ON since 0.27.2** (decision `docs/plans/decisions/2026-12-25-node-release-proof-service.md`). `NODUS_STATE_PROOF_PRODUCTION_ENABLED` is 1 (`nodus_witness_state_proof.h`; no configuration key), so `nodus_witness_state_proof_ensure` starts it with the
  compiled limits as soon as the chain database is open: `NODUS_STATE_PROOF_PRODUCTION_READERS` 2 reader threads, `_RATE` 2 a second, `_BURST` 3. Above them every request is answered RATE_LIMITED before any read.
  In front of it stands the fair admission on 4001 (light blocks 3 of 4 a second for members, proofs 1.5 of 2, hash lists 1, rows 24 / 8; per key 1, 0.5, 4, 0.1 — `nodus_witness_handlers.h`); the reachability check has 8 dial
  places for members and 2 for others, 30 000 bytes of dial data, the repeat distance ⌊E/4⌋ and 4 checkers (`nodus_p2p_reach.h`). Measured on one build machine, not on a live node (2026-12-24): one proof of 128 keys
  1 to 3 ms with 59 rows in `v2_replay`, 25 ms with 10 000, 0.33 s with 100 000, 3.7 s with 1 000 000 (the table holds the transactions whose expiry has not passed, at most 720 blocks; the live nodes had 76 rows at height 1439928).
  `nodus-light storage run` needs these answers for its assignment, and `check` needs channel 0x74 and at least 4 upgraded validators or pins that can dial the home address back (`NODUS_REACH_VERDICT_MIN` 4).
- **New on every full node of this release:** channel 0x74 is listed in NodeInfo (an older node does not list it and nothing is sent to it): the node answers reachability checks for other nodes and, as a storage
  member, asks each connected validator once per epoch of that validator; the request for one signed address record; the `dnac_storage_rows` method on 4001 (an older node answers PROTOCOL_ERROR "unknown DNAC method");
  fair admission and, on a split node, 64 of the 960 client session places kept for storage members; probes from H + 2; hold and probe lists without the 4096 cap; the fetch client dials a holder that is not connected
  (item 2 above). Nothing here changes what a validator signs: from this release a validator only LOGS the result of the check, per member and epoch — it does not use it (the payment condition "port 4004
  is reachable" is not part of this release; see "The payment release" below).
- **What an operator checks after the release** (one node, then the next): (a) the node starts and logs no `W_P2P_REACH` ERROR "reach enable refused"; (b) `W_P2P_REACH` INFO lines
  `mode-1 check of member <id> epoch <E>: code <c>` appear on a validator, one per FINISHED dial (a failed dial, codes 1 and 2, is repeated after ⌊E/4⌋ blocks, at most 3 dials for one recorded address and 6 for one member
  in an epoch, so a member can have several lines in one epoch); code 0 means the validator dialled the member's recorded address back and was acknowledged, 1 / 2 no connection or
  another identity, 5 a fault (connected with the right key, no acknowledgement); and, once an epoch per member with a good probe and no good dial, `W_STPROBE` "storage member <id>.. probe OK, bit 1 (the dial is only
  measured) in epoch H=…: <reason>": a member that would get no pay after the payment release. A member that is answered without a dial has the line `mode-1 check of member <id> epoch <E>: code <c>, not dialled (<reason>)`, each reason once an epoch (since 0.27.3; before, nothing was logged): code 6, no address record, or none with an address of the open internet (the address book of a node with `addr_book_strict` on takes no other: look at the member's `external_ip`); code 4, it did not send the data asked for before dialling another address than the one it is seen at (a light node never does: its address has just changed), or its dials of this epoch are used up; code 5, the dial could not be started here. **0.27.2 answered every request that had an address to judge with code 4** (it judged it without the asker's ID, `nodus_p2p_reach_routable`): its lines and the `bit 1 (the dial is only measured)` lines of an epoch in which a validator still ran 0.27.2 say nothing about a member's port. **At least one `code 0` line within an epoch of the last node's update is part of the check of a release.** The plan reads these lines as the evidence for a later payment release (a successful dial from every validator to every live storage node that is another identity, for at least one
  whole epoch; a node that fails is reported to the operator); that later release is not part of this one; (c) `W_P2P_REACH` WARN `epoch <E>: this node has no signed record of its own` on a storage member means nothing is there for a checker to dial; (d) the fetch lines of a node that fetches segments now carry the tag
  `SEG_FETCH` (they were `W_STHOLD` before; "fetch from …", "no peer served a …", "piece from … refused") and `W_STHOLD` still has the holder's own lines; a `holder <id>: no request for a while, closed` INFO line is
  an idle fetch connection closed after 60 s; (e) no ERROR `STATE-PROOF` "the proof service could not start", and a `dnac_state_proof` request is answered with a proof (before 0.27.2: RATE_LIMITED); (f) the segment files are still held: a complete file counts as held only if it belongs to the node's own chain, so a data
  directory that served another chain before refetches its segments (`nodus_witness_sthold_held`); (g) the probe pace: no probe leaves before H + 2.
- **The payment release** (a separate, LATER node release with its own authorisation; `ARCHITECTURE.md` "The payment condition"; not versioned, not released). It is this code with `NODUS_STPAY_REQUIRED` set from 0 to 1 in
  `nodus_witness_storage_reporter.h`; with 0 the same evidence is collected and logged and the report carries the probe's result alone. A validator logs once which of the two it is, with its first storage work after block sync (`W_STPROBE` "storage reports: …").
  From the payment release on a validator signs a good bit only for a member it
  dialled back itself in that epoch. No schema change and no hard fork: old and new validators may run side by side, and the condition takes effect as the validators change over. **Before it:** the measurement of (b)
  above, from every validator to every live storage node; a validator that cannot dial out to port 4004, or a storage node whose port is closed or whose signed record names another address, is reported to the operator
  first. **Why this order matters:** the verdict needs 3Y > 2I, so validators with one third of the reporting power that cannot dial stop the pay of EVERY storage node in that epoch, and three such epochs in a row skip
  them all. **After each node:** `W_STPROBE` "storage member <id>.. probe OK but bit 0 in epoch H=…" must not appear for a member whose port is open; the line names the reason, the address dialled and the record number.
  A validator's restart loses the evidence of the running epoch; the members reconnect, ask again and are dialled again.

## 2.7 Changing a validator's consensus key = UNSTAKE + a new STAKE (HF-6: NO key rotation) — LIVE since block 176100

Khan decision `docs/plans/decisions/2026-10-13-kurultay-18-summary.md` items 1 and 4 (operator: "bir
node unstake edildikten sonra tamamen bir daha kullanılmaması", "aynı makinede yapmak istiyorsa silsin
anahtarı, bir daha yapsın, bir yeni anahtar oluştursun"); the design's §3 box "KALDIRILDI — han kararı
2026-10-13". **HF-6 has no ROTATE_CONSENSUS_KEY** (SYSTEM op 10 is owned by no generation — the chain
refuses it at admission; since HF-6 D2 the CLI has no `validator consent --op rotate` /
`v2-envelope rotate` either, and the consent file refuses op 2). Everything here runs only under
rule-set generation 4 (HF-6 — chain_config param 18 `RULESET_GEN_ROLES` = D4, §2.2 HF-6 row; in
force on the testnet chain from block 176100). **Doing any of it on a live node needs the operator's
word like every deploy.**

**The rule.** A validator's consensus key IS its node's identity: the same key runs the consensus
signer (privval), the 4004 p2p ID and the 4002 inter-node auth (design §1.4). A key that has EVER
appeared in a validators row — any status, UNSTAKED included, and every pre-HF-6 row (the
generation-4 edge reserves them all) — is **burned for good**: no STAKE can ever use it again
(`v2_consensus_keys` is permanent; the generation-4 STAKE refuses a reserved key at exec,
`nodus_witness_rt_native.c` `rtn_stake2_exec`). So a new key — whether wanted, or because the old one
leaked — means **a NEW validator**: a new node with a new identity, a new STAKE, a new validator_id.
Nothing carries over: delegators re-delegate to the new validator, its Rule R tenure starts again
(seated no earlier than two epochs after its STAKE, `DNAC_MIN_TENURE_BLOCKS` = 2E), and the old
validator's bond comes back only through the normal graduation below.

**Procedure.**
1. **The owner UNSTAKEs the old validator** (`v2-envelope unstake`, kind 1 or — for a multisig owner —
   the `--msig … --in … --export` form of §2.6 "Multisig owner"; each co-signer's `msig sign` needs
   `-s <the node he runs> --pin <its fingerprint>` to verify the funding inputs, §2.6; the funding
   vault must be the owner itself — the chain refuses a multisig funding leg of another vault,
   CORE v9). The call is `validator_id ‖ owner_fp` (128 B —
   HF-6 D2 "C2": the CLI writes the `--keys` identity's fingerprint or the multisig address; the chain
   refuses an UNSTAKE whose `owner_fp` is not the row's owner, whoever signs — the same for
   `v2-envelope validator-update`, `validator_id ‖ owner_fp ‖ commission`, 130 B). Its row becomes
   RETIRING. It
   graduates at the first epoch boundary where it is no longer an entry of the snapshot taking effect
   (often one epoch later than the UNSTAKE — an exiting validator stays seated and MUST keep signing
   until then, `nodus_witness_v2_epoch.h` GRADUATION); at the graduation its bond is released to the
   owner as a coin locked `DNAC_VALIDATOR_UNBOND_EPOCHS` (84) epochs and every delegation it still
   holds goes back to its delegator locked `DNAC_UNDELEGATE_LOCK_EPOCHS` (12) epochs. **Keep the old
   node running and signing until its row reads UNSTAKED** (`SELECT status FROM validators WHERE
   lower(hex(pubkey_hash)) = '<validator_id>'` → 2). After that the old key is never usable again —
   delete it.
2. **Prepare the new node — new identity, new data directory** (the consensus signer's state lives in
   `<data dir>/priv_validator_state.json`, `nodus_witness.c`). **Never copy the old node's identity or
   data directory**: two processes with one consensus key is double signing — and the old key could
   not be STAKEd anyway. On the same machine: stop the old process after step 1, move its identity and
   data aside (or delete them), let nodus-server generate a fresh identity. Its own 4004 p2p ID:
   `nodus-cli -i <new identity dir> whoami` (`P2P ID:`). It joins as a non-validator and block-syncs
   (§1.5 "Joining a node").
3. **The new node consents and the owner STAKEs** — `validator consent --op stake` signed by the NEW
   key, then `v2-envelope stake2` by the owner with a bond ≥ STAKE_MIN (chain_config param 19; the
   compiled default 2 000 000 NODUS). A STAKE naming a used key is refused at exec (the item leaves no
   `v2_intent_index` row) — that is the rule, not a fault.
4. **The bond.** The new STAKE needs its own bond from the owner (the old bond is locked for 84 epochs
   after the old validator's graduation). Funding the new one from other coins does not wait for the
   old bond.

**A storage node on the same machine** (§2.6 item 1's "both a validator and a storage node"): the
storage registration is keyed by the node key too; changing the key means EXITing the old storage
row and REGISTERing the new key (a new consent by the new node) — expect at least one epoch without
storage pay while the new row joins the storage set.

(Until 2026-10-13 this section described the HF-6 slice-6 key rotation — the freeze's budget, the
switch at U, the release at U + E and khan decisions A1-A8; the feature was removed before any chain
ran it. `git log` keeps the old text.)


---

## 2.8 Testnet faucet (`nodus-faucet`) — TESTNET ONLY, per host, no chain impact

Governing records (local): `docs/plans/decisions/2026-10-22-testnet-test-tokens-faucet-dex.md`
(the operator's rules — host 62.171.136.77, a new dedicated faucet wallet, funded by the operator himself, reached
through the wallet site), `docs/plans/2026-10-22-testnet-faucet-design.md` section 6. What the service is and how
it behaves: `nodus/docs/FAUCET.md`. It is a plain service of its own; it changes no consensus rule and needs no
rolling / stop-all procedure. **Install, funding and the forwarding are the ORCHESTRATOR's steps on the operator's
word (a node host is touched).** The original 2026-10-22 plan put `/faucet/…` forwarding on EU-6. The 2026-11-11 bridge-givens
errata record both cross-host tunnels closed; this audit did not establish a
replacement faucet access path. Do not treat the older forwarding plan as current
authority to restore a tunnel.

**1. Binary and files** (the build produces `nodus/build/nodus-faucet`; it is not part of `make-dist.sh`'s five
binaries; how the file reaches the host is the ORCHESTRATOR's deploy step and is not chosen here):
```
install -m 0755 nodus-faucet /usr/local/bin/nodus-faucet
useradd --system --home-dir /var/lib/nodus-faucet --shell /usr/sbin/nologin nodus-faucet
install -m 0640 -o root -g nodus-faucet nodus-faucet.conf.example /etc/nodus-faucet.conf   # then edit it
install -m 0644 nodus-faucet.service /etc/systemd/system/nodus-faucet.service
```
Edit `/etc/nodus-faucet.conf`: `node_fp` = the local node's `identity/nodus.fp`, `chain_id` = the testnet chain id (the
node's `dnac_supply` `chain_id32`, 64 hex). Leave the amounts, the fee ceiling (10^7 raw) and the storage ceiling at
the operator's defaults unless he says otherwise.

**2. First start creates the key — and prints the address to fund.** The unit's `StateDirectory=nodus-faucet` creates
`/var/lib/nodus-faucet` (0700, the only writable path); the key goes to `keys/` inside it.
```
systemctl daemon-reload
systemctl start nodus-faucet
journalctl -u nodus-faucet -n 20          # "faucet address: <128 hex> — fund this address with NODUS and tUSDT"
```
The address alone: `--print-address` takes the same single-instance lock as the service (before it touches the key), so run it
only while the service is STOPPED (`systemctl stop nodus-faucet` first); with the service running, take the address from
the journal line above:
```
sudo -u nodus-faucet /usr/local/bin/nodus-faucet --config /etc/nodus-faucet.conf --print-address
```
The key is created atomically (temp files, fsync, rename, directory fsync; `nodus.pk` last). If `keys/` holds only SOME of
its six identity files the service REFUSES to start (it never completes or regenerates a key over a partial one) — restore
the files or move `keys/` away; only do that while no funds were ever sent to an address from that key.
A start that does not reach "listening on 127.0.0.1:<port>" has a reason in the journal: a config key refused, the node
not answering, the node's identity not the pinned one, or the node's chain id not the configured one (the service
refuses to run on another chain).

**3. Funding (the operator's own transfer).** He sends NODUS and tUSDT to the address printed above — a few large coins
per token (the faucet reads the 100 LARGEST coins per token; it plans over them, so dust sent to the faucet does not stop
it — only a full list whose coins do not cover a payout pauses the claim as "coin list incomplete").
Capacity is then visible without any claim: `curl -s http://127.0.0.1:<listen_port>/faucet/status` →
`{"open":true,"paused":false,"full_left":…,"start_left":…,…}` (FULL = min(NODUS / (10^13 + ceiling), tUSDT / 10^8); the
NODUS pool is shared by FULL and START).

**4. Verify** (read-only): `/faucet/status` shows `open:true`; a claim for a test address is answered with a claim id and
progresses `planned → signed → submitted → confirmed` (`GET /faucet/claim/<id>`); the payout is ONE envelope with the NODUS
and tUSDT outputs. Do not claim for a real user's address as a test.

**5. Stop / rollback.** `systemctl stop nodus-faucet` is always safe: every claim state is in the journal
(`/var/lib/nodus-faucet/journal.db`) and resumes at the next start, resubmitting the SAME signed bytes. Never run two
instances (the second refuses: `journal.db.lock`). Never delete the journal while claims are open or paid markers exist —
the markers are what keeps a name from being paid twice; deleting it re-opens every name and address.

**6. Honest limits.** A claim in state `unknown` (a required block the local node does not hold, or one it could not serve
completely — a timeout, a malformed page, an internal error) keeps the faucet closed to new claims; a transient node
outage therefore closes it for its duration and it reopens by itself once the block is readable. A block the node never
serves has no force-command in this version (FAUCET.md section 7). A claim paused with "the claim history is full" means
the journal reached `storage_ceiling`: new claims have stopped too; free room by raising the ceiling (restart) — never by
deleting journal rows. The key sits on a witness host: a root compromise reaches both keys
(accepted by the operator, design section 6.10); the faucet process alone does not reach the witness key.

---

## 2.9 Swap bot (`nodus-amm`) — TEST PHASE (Ethereum Sepolia), per host, no chain impact

Governing records (local): `docs/plans/2026-11-08-swap-bot-plan.nodus1.md` (sections 4, 15, 16, 17) and the operator's
answers `docs/plans/2026-11-06-bridge-givens.nodus1.md` (item 75: the bot runs on the operator's node machine
62.171.136.77; items 100–102 and 2026-11-11 errata supersede the EU-6 forwarding/tunnel
reading: the static site remains on EU-6 while browser/extension connect directly
to the bot host's HTTPS address; item 77: Sepolia/test USDT; items 99/102: the
question limit on the bot host's web server). What the service is and how it behaves:
`nodus/docs/SWAP_BOT.md`. It is a plain service of its own; it changes no consensus rule and needs no rolling / stop-all
procedure. **Install, key placement and bot-host HTTPS/site deployment are the ORCHESTRATOR's steps on the operator's word.** The binary exists only when the build found libcurl (`nodus/CMakeLists.txt:4418-4424,4445-4463`).

**1. Binary, user, directories, files** (the build produces `nodus/build/nodus-amm`; how the file reaches the host is the
ORCHESTRATOR's deploy step and is not chosen here):
```
install -m 0755 nodus-amm /usr/local/bin/nodus-amm
useradd --system --home-dir /var/lib/nodus-amm --shell /usr/sbin/nologin nodus-amm
install -d -m 0700 -o nodus-amm -g nodus-amm /var/lib/nodus-amm /var/lib/nodus-amm/keys /var/lib/nodus-amm/keys/nodus
install -m 0640 -o root -g nodus-amm nodus-amm.conf.example /etc/nodus-amm.conf   # then edit it
install -m 0644 nodus-amm.service /etc/systemd/system/nodus-amm.service
```
The directories are created before the first start so that the keys can be placed first; the unit's `StateDirectory=nodus-amm`
keeps `/var/lib/nodus-amm` at 0700 and it is the only writable path.

**2. Key placement (the operator's own step; the bot creates no key and no command prints an address).**
- Ethereum key: a file with exactly 64 hex digits (an optional newline) at `/var/lib/nodus-amm/keys/eth.key`, owner `nodus-amm`,
  mode **0600**. The bot refuses to start when the file is missing, not a regular file, or has any group or other permission bit
  (`nodus/tools/amm/amm_main.c:287-292`).
```
chown nodus-amm:nodus-amm /var/lib/nodus-amm/keys/eth.key && chmod 0600 /var/lib/nodus-amm/keys/eth.key
```
- Nodus identity: the six files `nodus.pk`, `nodus.sk`, `nodus.kyber_pk`, `nodus.kyber_sk`, `nodus.mlkem_pk`, `nodus.mlkem_sk` in
  `/var/lib/nodus-amm/keys/nodus/`, owner `nodus-amm`, mode 0600. They are loaded read-only: a missing, short or mismatched file
  refuses the start and nothing is regenerated (`src/crypto/nodus_identity.c:594-640`). The loader itself does not test the mode;
  0600 is this procedure's choice. Never the witness's identity.
- The operator needs the two Foundation addresses (the Ethereum address of `eth.key`, 40 hex; the Nodus address of the identity,
  128 hex) for the config. **Unknown from source: which command creates these keys or prints these addresses** — `nodus-amm` has
  neither (`amm_main.c` accepts only `--config`), and the plan defers key file handling (plan section 20). The bot refuses to start
  unless each configured address matches its key (`amm_main.c:454`, `:480`).
- No key material goes into this runbook, the config example, Git or a message.

**3. Config.** Edit `/etc/nodus-amm.conf`; every `REPLACE_…` line must be written or the service refuses to start. Test-phase values:
`node_host`/`node_port`/`node_fp` identify the configured pinned Nodus node;
givens 103/104 record EU-6 for the test phase, not necessarily a node local to the bot.
`chain_id` = the intended testnet chain id (the node's `dnac_supply` `chain_id32`, 64 hex);
`eth_chain_id = 11155111` (Sepolia, givens item 77); `usdt_contract` = the test USDT address, **written after the test USDT is
deployed**; `foundation_eth` and `foundation_nodus` from step 2; `eth_providers`, `eth_quorum`, `eth_reorg_window_blocks`,
`payout_final_depth_eth`, the HTTP and timing numbers and `held_keeps_room` are values the plan leaves DEFERRED (plan section
20) — each is set at the install as a stated proposal with its reason, shown to the operator and recorded with the install. Leave every optional key at its default unless the operator says otherwise
(`SWAP_BOT.md` section 5 lists them). The file may hold provider URLs that carry keys: 0640 `root:nodus-amm`, never in Git.

**4. Start.**
```
systemctl daemon-reload
systemctl start nodus-amm
journalctl -u nodus-amm -n 30             # "listening on 127.0.0.1:<port>"
```
A start that does not reach "listening on 127.0.0.1:<port>" has its reason in the journal: a config key refused (the line names
the key), another instance holding `/var/lib/nodus-amm/amm.lock`, a key file missing or readable by others, an address that is not
the key's, the node not answering or not the pinned one, or the node's address history off or starting above `nodus_start_height`.
Enable at boot (`systemctl enable nodus-amm`) only on the operator's word.

**5. Direct HTTPS on the bot host, with the per-address limit (operator's word).**
Givens 100–102 and the 2026-11-11 errata revoke the cross-host tunnel/forwarding.
The site is static on EU-6; the browser and extension call the bot directly at
`https://62.171.136.77`. `website/swap-site/bot.js` supplies that same `BOT_ORIGIN`
for site calls and the address given to the extension.

Use `website/deploy/README.md` ("Swap bot on 62.171.136.77") and the source template
`website/deploy/amm-https.conf` for the bot-host HTTPS/certificate procedure. The
HTTPS server proxies only to its own loopback service (template: 127.0.0.1:4011;
match the actual bot `http_port`); it is not a connection from EU-6 into that host.
The template sets the fixed swap-site CORS origin and handles OPTIONS locally.
`swap-https.conf` allows HTTPS connections from the static page.

The operator's limit is 30 price questions/minute per client address, specifically
one accepted question per 2 s without a burst (givens 99(3),102), shared by
`/amm/quote` and `/amm/liquidity/quote`. The source template declares one
`limit_req` zone at 30r/m and no burst, with a 429 busy response. N is decided;
`quote_open_max` remains the separate cap inside the bot. Installation, certificate
state and effective host configuration must be verified at deployment; none was
observed live by this documentation audit.

**6. Verify** (read-only): `curl -s http://127.0.0.1:<http_port>/amm/status` on the host answers JSON with `"swapsPaused":false`,
`"stopped":false`, the `settings` (with `ethChainId` 11155111, `usdtContract` the test USDT, `liquidityMinNodus`), the two Foundation
addresses and the Nodus chain id. Then check the public bot origin directly:
`curl -s https://62.171.136.77/amm/status`, and the browser's cross-origin call
from the swap site. The static EU-6 site is not the `/amm/` proxy. Until the pool is opened, `reserves` is `null` and every price
question answers `{"approved":false,"reason":"unavailable"}` — by design, not a fault. Do not send a real swap as a test.

**6a. Open the pool once** (operator 2026-11-21, BUGS.md AMM-01). The pool's own addresses never use the liquidity add (refused
with `pool_address`). With the start money already at the two Foundation addresses: `systemctl stop nodus-amm`, then
`sudo -u nodus-amm /usr/local/bin/nodus-amm --config /etc/nodus-amm.conf --open-pool`. It reads both balances, refuses when either is below
`pool_start_usdt` / `pool_start_nodus`, books those amounts as the pool and the Foundation's position, prints the result and
exits; nothing is sent. A second run is refused. Then `systemctl start nodus-amm` and check `reserves` in `/amm/status`.

**7. Stop / rollback.** `systemctl stop nodus-amm` is always safe: every state is in the journal
(`/var/lib/nodus-amm/journal.db`) and resumes at the next start (stored payouts are looked up and resent as the SAME bytes, never
rebuilt). Never run two instances (the second refuses: `amm.lock`). To take the bot out of public service: disable its public `/amm/` route on the
bot host, then stop the service. No cross-host forwarding is part of this flow. To pause without stopping: set `swaps_paused = 1`,
`liquidity_paused = 1` and/or `payouts_paused = 1` in `/etc/nodus-amm.conf` and restart. Never delete the journal while
approvals, payouts or liquidity positions exist — it is the only record of what the bot owes and of the pool ledger. Never delete
or replace `eth.key` or the identity files while funds sit at those addresses.

**8. Honest limits.** The key files sit on a node host: a root compromise reaches them and the witness key. A swap in state
`unknown` stops new approvals (`/amm/status` `"stopped":true`) and there is no operator tool in this version to resolve it
(plan section 20). Not built: stake for later pools, a higher-fee replacement for an expired NODUS payout, commission, key
rotation (`SWAP_BOT.md` section 6). A stuck Ethereum USDT payout is replaced with the same nonce and a failed one is sent again
(`SWAP_BOT.md` section 2, "The Ethereum fee of a USDT payout").

**9. Updating a bot that has a version 8 journal to the version 9 binary** (the Ethereum fee work; ORCHESTRATOR's steps on the
operator's word, the node host is touched). The new binary migrates a version 8 `journal.db` when it opens it
(`amm_journal.c`, `migrate_8_to_9`): `eth_attempts` is rebuilt in one transaction with every row carried over. Before it starts on
the live file:
1. Stop the bot: `systemctl stop nodus-amm`.
2. Copy the live journal file as the backup (`/var/lib/nodus-amm/journal.db`, and its `-wal` / `-shm` files if present, copied
   together while the bot is stopped); keep the copy until the new bot has run.
3. Make a second copy (the `-wal` / `-shm` files with it) and run the new binary's open (`amm_journal_open`, the migration)
   against that copy, not the live file: `nodus-amm --check-journal <copy>`. It reads no config, key or network; it prints
   `version <before> <after>` and one line `<table> <before> <after>` per table, then `OK` or `NOT OK`. It must exit 0 with the
   version `8 9` (or `9 9`) and equal counts on every table, including `eth_attempts`; exit 1 means stop.
4. Only when every count is equal, start the new binary on the live file: `systemctl start nodus-amm`, and read the journal
   lines (`journalctl -u nodus-amm -n 30`): "the journal was migrated from version 8 to 9 (<n> USDT attempts carried over)", then
   "listening on 127.0.0.1:<port>".

A migration that fails is rolled back: the file stays at version 8, the bot does not start, and the log says "the journal could not
be migrated from version 8 to 9: the file is unchanged and the bot does not start". The previous binary can then be started on the
same file again. A version 9 file cannot be opened by the previous binary (it refuses a newer schema), so after a successful start
a rollback to the previous binary needs the backup copy of step 2, which holds nothing that the new binary stored after the
backup was taken: restore it only on the operator's word.

**The bot and the swap site go live within minutes of each other.** The new bot refuses a `nodus_to_usdt` price question that has no
`destination` (HTTP 400, `page_out_of_date`), and the previous bot refuses a three-key question that has one (the previous bot accepts
exactly two keys). The new swap page sends the three-key question. Whichever side goes live first, price questions for NODUS to
USDT are refused until the other is live; `usdt_to_nodus` questions are unaffected; a refused question starts no swap and moves no
money. Install the bot on 62.171.136.77 and deploy the swap site to EU-6 within minutes of each other and record both times. A
browser tab opened before the site deployment still holds the old page script until it is reloaded, and shows
"The bot refused: page_out_of_date." for a NODUS to USDT question.

---

## 2.10 The Kademlia DHT — roll-out procedure, `dht.db`, start-up check, old files

This section is a procedure. It states no release number and does not say that any node runs the new DHT; read the version and the running state from the node. What the DHT does is in `DHT.md`.

**What changes for an operator.**
- The DHT keeps its records in `<data_path>/dht.db` (`nodus-server`, or `nodus-storage` in the split layout). The file is created on the first start, is stamped with the node id and carries `PRAGMA user_version=1`; a file of another version or another node id is not opened, and a combined `nodus-server` refuses to start on it (see `DHT.md`, section 12).
- The new DHT starts empty. The old files `nodus.db` (with `-wal` and `-shm`) and `channels.db` are not read, converted or opened by any program of this version.
- No new setting. A node finds the DHT through the `persistent_peers` of its network file or of its own config file (`/etc/nodus.conf`) and through `seed_nodes` entries written `id@ip:udp_port` (read as `id@ip:udp_port+4`); an entry without an id is not used. A node dials another node's DHT on its chain port minus 2 (`DHT.md`, section 10). At start the node logs a line "role list of height N: X of Y first contacts are on it"; the node itself is never counted in X; X = 0 means no other first contact is a chain-role holder, and Y = 0 means neither file nor a seed named one.
- Only holders of a chain role take part. A node that is not on the role list is neither asked nor answered.
- Core, `nodus-storage` and `nodus-witness` of one node must be of the same release; mixed releases on one node are not supported (the IPC preface is version 2).
- Frames of the old DHT (`fn`, `fn_r`, `sv`, `fv`, `m_sv`, `get_batch`, `sub`, `unsub`, `ntf`) are dropped with at most one log line a minute per session. A node that has not been updated therefore does not take part in the new DHT, and an updated node ignores it.

**The changed start-up check** (`nodus_partial_wipe.c`). The check no longer looks at `nodus.db`, `channels.db` or `dht.db`. If the marker `.witness_db_seen` is present and no chain database `witness_<32 lowercase hex>.db` is, the node refuses to start; the message names what is missing and the two ways out: restore the chain database, or delete the marker to rejoin from zero. An unreadable marker or directory also refuses. The sentinel `.bootstrap_in_progress` skips the check; no marker means start. Check the node's log for this message when a node exits right after its data directory was touched.

**Roll-out, one node at a time.**
1. Record the commit the node runs now (rollback target, §4).
2. Update and build as in §0, on every program of that node (`nodus-core`, `nodus-storage`, `nodus-witness`, or the combined `nodus-server`).
3. Restart the node's programs together (§0 "restart order").
4. Verify on that node: the programs run; the log shows the role-list line above with X greater than 0 once other updated nodes exist; the chain height and `state_root` agree with the others (§3).
5. Next node. A DHT read can only be answered EMPTY when at least 5 holders give a usable answer (`DHT.md`, section 6), so before 5 nodes are updated a read can answer UNAVAILABLE; this is the expected state during roll-out, not a fault.
6. Wallet and Connect releases that use `dput` and `dget` are published only after at least 5 nodes run the new DHT (so that EMPTY and STORED can occur). Browsers that are not updated cannot use a node that has been updated: the old messages `put`, `get` and `listen` are unknown methods there.
7. Check one store and one read through different nodes with `nodus-cli`:
   ```bash
   nodus-cli -s <node A> put rollout-check one
   nodus-cli -s <node B> get rollout-check          # same identity (-i) or --owner <fingerprint>
   ```
   Exit codes of `put`: 0 STORED, 2 STALE, 3 NOT STORED, 4 REFUSED, 5 COULD NOT; of `get`: 0 FOUND, 2 EMPTY, 3 UNAVAILABLE, 5 COULD NOT. The record lives at most 1 day by default (`--ttl`).

**Rollback.** §4 applies unchanged for the binaries. `dht.db` stays on disk; a node rolled back to a release of the old DHT does not read it and starts from its old files, which have to be still present (see below).

**The old DHT files — a separate step, per node, that needs the operator's word.**
`nodus.db`, `nodus.db-wal`, `nodus.db-shm` and `channels.db` in `<data_path>` are not opened by any program of this version, and deleting them is not part of the roll-out. Delete them only on a node that the operator has named, after:
1. a search of the source at the release the node runs shows that no program opens those file names (state the command and its result in the record);
2. the operator has confirmed deletion for that node, once the old data is known to be no longer needed (it is not copied into the new DHT).

Deletion cannot be undone; take a copy first if the data might still be wanted. Use literal absolute paths in the delete command.

---

## 3. Post-deploy verification

```bash
nodus/build/nodus-cli cluster-status <host1:4001> <host2:4001> ...
```

`cluster-status` prints, per node, `STATUS / HEIGHT / PEERS / UPTIME / DF% /
WALL_CLOCK / STATE_ROOT` (`nodus/tools/nodus-cli.c:968-1031`).

**R3 W4 package H — on a version-3 chain `STATE_ROOT` is the committed
GLOBAL ROOT of the tip** (`nodus_server.c` `handle_t2_status`: on a
`v2_successor` chain it reads `nodus_witness_v2_committed_global_root`, the
stored `v2_blocks.global_root` at `MAX(global_height)` — never a recompute;
before W4-H it copied the legacy `cached_state_root`, which a version-3
chain never fills, so the column printed empty). `HEIGHT` is the version-3
tip: `nodus_witness_block_height` reads `MAX(global_height)` from
`v2_blocks` (`nodus_witness_db.c`, the `v2_successor` branch of
`nodus_witness_block_height_checked`). So the table's AGREEMENT check is
now what it was on the legacy lane: every node at the same `HEIGHT` must
print the same `STATE_ROOT` (a node one height behind prints the previous
root — compare at equal heights). The per-node database read the harness
uses (`stagef_cmt_diff_at_floor`) additionally compares `block_id`; use it
when the CLI's table is not enough:

```bash
# on every node, the same three values must agree at the same height
sqlite3 /var/lib/nodus/data/witness_*.db \
  "SELECT global_height, hex(global_root), hex(block_id) FROM v2_blocks \
   ORDER BY global_height DESC LIMIT 1;"
```

**The pass condition is agreement, not liveness:**

- every node `UP`;
- **every node reporting the SAME `global_root` and `block_id` at the same
  height** — a node that is up and advancing while disagreeing is exactly
  the failure a consensus deploy can introduce;
- height advancing over successive samples. The compiled node settings are
  a 4 000 ms commit timeout and a 60 000 ms empty-block interval, not a fixed
  6 s block guarantee. Round 0 waits for transactions/the empty-block timeout
  when no proof block is needed; `needProofBlock` depends on the initial height,
  availability of the preceding header and the app-hash comparison. Observe the
  actual cadence on the deployed chain; this source audit measured none.

Then check logs. A version-3 node that stops participating says so with
`CMT_FAULT` (the W1.7 rule: log + stop, never a peer blame); a decided
block the engine refuses says `FinalizeBlock`; the readiness and
quarantine lines keep their names:

```bash
# Combined layout; use -u nodus-witness for the split layout's consensus log.
journalctl -u nodus -n 200 | grep -i "CMT_FAULT\|FinalizeBlock\|SUPPLY\|QUARANTINED\|REFUSING START"
```

The displayed-prefix agreement check is automated by
`nodus/tests/smoke_post_deploy.sh`, **rewritten 2026-07-28**. It does not
automate the full-root and block-id comparison above (see the script header
for the previous version's failures):

```bash
# Displayed-prefix agreement only — no wallet needed:
./nodus/tests/smoke_post_deploy.sh <host1:4001> <host2:4001> ...

# Historical spend invocation — uses the EOL Messenger CLI;
# not a supported current encrypted-network procedure:
SMOKE_SPEND_TO=<fingerprint> SMOKE_SPEND_AMOUNT=<raw base units> \
    ./nodus/tests/smoke_post_deploy.sh <host1:4001> ...
```

It fails immediately when all reported heights match but the displayed
`state_root` prefixes differ, and retries while heights differ or a node is down.
The CLI displays only the first 8 bytes of the 64-byte root; matching prefixes
are a smoke check, not proof of full-root or block-id equality. Use the database
comparison above for the full values. The 2026-07-28 runbook record reports a
live 7-node harness check: 7/7 agreement passed and a single unreachable node
failed. That historical result was not reproduced in this documentation audit.

---

## 4. Rollback

Rollback is a git checkout plus a rebuild — the same mechanism as deploy.

1. Stop **all** nodes (mixed versions during a rollback are the same split hazard):
   ```bash
   sudo systemctl stop nodus
   systemctl is-active nodus           # "inactive" on every node
   ```
   Three-process host: `sudo systemctl stop nodus-core nodus-storage nodus-witness`
   and check all three are inactive (stopping core alone leaves the witness voting).
2. On each node, return to the commit recorded in §2 step 1:
   ```bash
   cd /opt/dna && git checkout <ROLLBACK_COMMIT>
   cd nodus/build && cmake .. && make -j$(nproc)
   ```
3. **Chain state:** an ordinary code rollback needs **no** DB restore — the on-disk
   chain is unchanged by a binary swap. Only a rollback that crosses a
   `state_root`/schema change needs the archived DB, restored from the `§1`
   `archive/<TS>/` directory that deploy created:
   ```bash
   mv "$DATA_DIR"/witness_* "$DATA_DIR/archive/failed-$(date +%s)/"   # keep the bad state
   cp -a "$DATA_DIR/archive/<TS>"/witness_* "$DATA_DIR/"
   ```
   Confirm ownership/permissions match what the running service expects — **check what
   the existing files use, do not assume a user name**:
   ```bash
   ls -l "$DATA_DIR/archive/<TS>"/witness_*
   ```
4. Start all nodes, then run §3. Every node must return to the same height and
   `state_root` as before the failed deploy.

### 4.1 Rolling out a schema-migrating build (the first Nodus EVM build, S16 → S17)

The first build with the EVM domain migrates the witness database to schema **S17**
at its first open (`nodus_witness_db_migrate_v2s17`, called from
`witness_post_open_gate`). The previous binary does not open an S17 database: its
S16 rung does not take 17 as "already done" — it hands any version other than 16
down the S15 → … chain (`nodus_witness_v2_schema.c` on the previous release,
`migrate_v2s16_ex`), whose rungs refuse a version they do not know
(red-team 1 F7, Kurultay 2026-10-05: Astra's objection accepted). So for THIS rollout
"a binary swap never touches the DB" (§4 step 3) is false, and §1 (which MOVES the
live databases away — it is for wipe deploys) is the wrong procedure. Instead:

1. **Before** the new binary starts on a node, stop that node and take a **copy** of its
   data directory — the node stopped, so the copy is consistent:
   ```bash
   sudo systemctl stop nodus            # three-process host: all three units
   TS=$(date +%s); sudo mkdir -p "$DATA_DIR/archive/pre-s17-$TS"
   sudo cp -a "$DATA_DIR"/witness_* "$DATA_DIR"/cs.wal* "$DATA_DIR/archive/pre-s17-$TS/" 2>/dev/null
   ls -l "$DATA_DIR/archive/pre-s17-$TS"
   ```
   Do NOT copy or touch `priv_validator_state.json` into the archive for later
   restore — see 3.
2. A restore + downgrade to the previous binary is valid **only while the previous
   binary can replay every block the chain has committed since**: no block carrying
   an EVM vote, and no other committed history the previous binary cannot apply.
   After the EVM activation vote is committed there is no way back by restore;
   recovery from then on is **forward** (a fixed new binary), never a rewind.
3. **Never rewind finalized history or the last-sign state.** A restored database
   is behind the node's `priv_validator_state.json`; the signer refuses to sign any
   lower height (`shared/dnac/cmt_privval.c:117-118`) — leave that file as it is,
   so the node catches up and never signs a height twice. Restoring an old copy of
   `priv_validator_state.json` would let a validator double-sign.

**The same procedure covers every later schema-migrating build.** The HF-9 build migrates the witness database to schema **S20** at
its first open (`witness_open_migrate_s20`, S16-S19 → S20 in place, one transaction; `nodus_witness_v2_schema.h`): the previous binary's
gates take 16..19 and its ladder fails closed above 19, so it cannot open an S20 database. Steps 1-3 above apply unchanged (archive name for example `pre-s20-$TS`). Additional facts for S20: the supply running totals are re-seeded from their source tables at EVERY open of an S20
database (a no-op below S20); the open refuses a database whose five keyed-trie tables, `v2_storage_nodes_by_status` index or 24 dirty-capture
triggers are absent or altered (fail closed); the migration also rebuilds `v2_storage_sets` and `v2_storage_reports` to the generation-6
capacity inside its transaction (rows copied aside, DROP, create, copy back). A restore to the previous binary is valid only while that binary
can replay every block committed since (step 2); whether a chain that has committed the param-24 vote can still go back is the HF-9 procedure's
step 7 in §2.2.

**The HF-10 build migrates to schema S21** (`witness_open_migrate_s20` → `nodus_witness_db_migrate_v2s21`, S16-S20 → S21 in place, one
transaction): the previous (S20) binary's gates take 16..20 and its ladder fails closed above 20, so it cannot open an S21 database;
steps 1-3 above apply unchanged (archive name for example `pre-s21-$TS`). Additional facts for S21: the six new tables
(`v2_slash_record`, `v2_evidence_committed`, `v2_evidence_pending`, `v2_trie_state_g7`, `v2_trie_dirty2`, `v2_validator_totals`), the 18
generation-7 dirty-capture triggers and the three running-total triggers are created empty / seeded inside the transaction; the
validator running totals are re-seeded from `validators` at EVERY open of an S21 database; the open refuses a database whose
S21 tables or triggers are absent or altered (fail closed; `nodus_witness_db_s21_shape_ok`); no root moves (the second capture
gate is 0 until the generation-7 edge, so none of the 18 triggers writes a key). A restore to the previous binary is valid only
while that binary can replay every block committed since (step 2); whether a chain that has committed the param-26 vote can
still go back is the HF-10 procedure's step 8 in §2.2.

**Owner read indexes (BUGS.md Z-36), no schema version change.** The build that adds `idx_utxo_owner_tok` and `idx_utxo_owner_amt`
creates them `IF NOT EXISTS` at the first open of an S20 database (`nodus_witness_db_s20_reseed`), inside the open's transaction: that
first start reads the whole `utxo_set` table once per index (two CREATE INDEX statements, two passes) to build them, and the witness
database grows by the two indexes (each entry holds the
128-character owner, the domain, the amount and the 64-byte nullifier; the first also the 64-byte token id and unlock height). No row
and no root changes. The previous binary opens such a database unchanged (it inspects no `utxo_set` index list; SQLite keeps the extra
indexes current on its writes), so this build alone needs no archive step and no coordinated rollout.

If a step fails, stop and diagnose. Do not improvise a partial cluster.

---

## 5. Known gaps (honest list, not a to-do disguised as procedure)

- The pre-2026-07-28 `smoke_post_deploy.sh` was broken and divergence-blind.
  The rewritten agreement phase checks displayed root prefixes (§3); it does
  not compare full roots or block ids. Its opt-in spend phase still calls the
  legacy Messenger CLI, whose approved encrypted-session/EOL incompatibility
  prevents treating it as a verified current-network liveness workflow.
- Schema-migrating deployments require the stopped-node copy in §4.1 before
  the new binary starts. §1's archive-and-clear recipe is historical and is not
  the backup procedure for a current same-chain upgrade.
- No health-check or rollback automation exists; every step here is manual.
- The old `data_path` inconsistency (`nodus_witness_peer.c:558` naming
  `/var/lib/nodus/data/`) left with that file in 0.20.0; §1 still verifies the data
  directory rather than assuming it.
