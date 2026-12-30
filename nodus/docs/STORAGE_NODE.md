# Running a storage node

A **storage node** keeps a copy of the Nodus chain's block archive and is paid for it from
the Storage pool. Anyone can run one. You need a Linux server that stays online (or, with the
program described in [Windows light storage node](#windows-light-storage-node-nodus-light)
below, a Windows computer behind a router that forwards port 4004; or, with the same program
on Debian or Ubuntu, [a Linux computer](#light-storage-node-on-linux)), and a wallet holding the
chain-governed storage bond plus a fee. The exact bond is parameter 21 `STORAGE_BOND` at
registration height; governance can set it from 100 000 to 1 000 000 NODUS. The compiled
default, used where the chain holds no row, is 1 000 000 NODUS
(`dnac/include/dnac/dnac.h` `DNAC_HF6_STORAGE_BOND_DEFAULT`). On the testnet chain the vote
of 2026-10-23 set 100 000 NODUS, effective from block 308573
(`docs/plans/decisions/2026-10-22-storage-bond-100k.md`); the bond is one number for every
storage node, home or server, and a node registered before the vote keeps the bond it paid.
Nodus Connect and `nodus-cli` read the bond in force from the node, so you never type it.
The bond is not spent: you get it back when you leave.

The role has been live on the testnet chain since block **176100** (2026-10-13). This page
takes you from an empty machine to a registered node. The full mechanism — probes, segments,
grace, settlement — is in [`DEPLOY_RUNBOOK.md` §2.6](DEPLOY_RUNBOOK.md); this page links to
it wherever a detail matters.

> **The quick way — steps 2 to 4 in one command.** On a Debian/Ubuntu x86-64 server:
>
> ```bash
> curl -fsSL https://nodusnetwork.io/install-node.sh | sudo bash
> ```
>
> It checks the machine (root, OS, AVX/BMI2/ADX), installs the build tools, downloads the
> latest `main` and builds it, packages it with `deploy/make-dist.sh`, asks for the public IP,
> writes `/etc/nodus-network.json` and `/etc/nodus.conf` exactly as in step 3, offers to open
> TCP 4004 (and, for the browser entry, TCP 443) in ufw, installs with the package's
> `install.sh --layout split`, sets up the [browser entry](#browser-entry-wallets-in-a-browser-reach-your-node)
> of a new node and prints the node's
> fingerprint. Run again on the same machine it **updates** the node (key, settings and chain
> data are kept; the installed commit is in `/var/lib/nodus/install-commit`). Options:
> `--help` (among them `--ip`, `--yes`, `--open-firewall`, `--web`, `--no-web`, `--remove-web`,
> `--build-only`, `--force`). The script is `website/install-node.sh` in this repository; its SHA-256 is on the
> Wiki page. Then continue with step 5. The steps below are what it does, for doing it by hand.

> **Two words that look alike.** The `nodus-storage` *program* is the DHT half of a node. It
> is **not** what makes a storage node. The storage-node role is held by the process that
> keeps the chain (`nodus-witness` in the layout below). You install all three programs
> anyway.

## How it works, in five lines

1. Your node syncs the whole chain. Once registered it keeps the history in its segment files
   (point 3) and deletes old blocks from its chain database by itself — never a block whose
   segment file is not complete yet.
2. You — the **owner** — register the node with your wallet. The wallet pays the bond and
   later receives the rewards. The node itself only signs a *consent*: "I agree to be
   registered under this wallet".
3. The archive is cut into **segments** of 17 280 blocks (one payday period at the production
   epoch length of 720 blocks). Every segment is held by R storage nodes (chain-config param 25
   `STORAGE_COPIES`, default 4, range 4-16; a change takes one epoch), chosen by the chain by
   rendezvous hashing (the highest SHA3-512 score of the segment and the node); the storage set
   may hold up to 1024 nodes. This is the rule of rule-set generation 6 (HF-9, chain-config
   param 24). On the testnet chain it has been in force since block **639200**: the vote
   committed in block 621821 and took effect at 639200 (`docs/plans/decisions/2026-11-04-hf9-scope.md`,
   the entry of 2026-11-09). Before that block, and on a chain that has not voted it, the rule
   of generations 1-5 applies: 3 holders, the nearest by XOR distance. Existing assignments are
   kept and updated only when a node joins, leaves or crosses the failure limit, or R changes
   (`ARCHITECTURE.md` "HF-9").
4. Every epoch (720 blocks) the witnesses ask each storage node for a few random pieces of
   its segments. A node that answers is OK for that epoch.
5. You are paid in proportion to the blocks you hold, from the Storage pool. Rewards accrue to
   the owner wallet and are paid on paydays.

## 1. What you need

| | |
|---|---|
| Machine | Linux, x86-64. The CPU must have **AVX, BMI2 and ADX** — the node runs a self-test of the EVM precompiles at start and refuses to start without them. |
| Disk | The whole chain plus the segment files you are given. The chain database was about **15 GB** in mid-October 2026 (measured: 15.2 GiB at height 201 809) and grows with every block until the node takes a role and prunes to 7 paydays. Required: at least **150 GB** free — 50 GB for the node and 100 GB for segment files; **200 GB recommended** (operator requirement 2026-10-15). One segment file was ≈ 0.7 GB in mid-October 2026 (17 280 blocks; EU-6: 11 files, 7.8 GB). |
| Network | A public IP that stays the same. **TCP 4004** must be reachable from the internet: the witnesses talk to your node on that port. |
| Clock | NTP must be on (`timedatectl` shows `System clock synchronized: yes`). A witness's question carries a deadline 10 s ahead; a node whose clock is off by a few seconds starts missing answers. `install-node.sh` turns NTP on itself and stops before the build when the clock does not become synchronized. Each of `nodus-core` (or the combined `nodus-server`), `nodus-witness` and `nodus-storage` logs a warning at start when the kernel reports the clock as not synchronized (`adjtimex(2)` read-only; the node keeps running). |
| Wallet | A Nodus wallet with **the current `STORAGE_BOND` + the fee** (100 000 NODUS on the testnet chain since block 308573; the compiled default, used where the chain holds no row, is 1 000 000 NODUS). [Nodus Connect](https://connect.nodusnetwork.io) does the registration for you. |

## 2. Build the programs

Install the build tools (Debian / Ubuntu package names):

```bash
sudo apt install git cmake build-essential pkg-config \
    libssl-dev libsqlite3-dev libjson-c-dev m4 xz-utils xxd
```

Get the source and build a **Release** build:

```bash
git clone https://github.com/nocdem/dna.git
cd dna/nodus
mkdir build && cd build
cmake -DCMAKE_BUILD_TYPE=Release ..
make -j$(nproc)
```

The `main` branch carries every hard fork the network has voted. A rule that is not voted yet
stays switched off in the binary until its vote, so a newer build is safe to run.

Package the build and keep the package for the install step:

```bash
cd ..                                   # back in dna/nodus
deploy/make-dist.sh build ~/nodus-dist  # prints the file name and its SHA-256
```

## 3. Write the configuration

Two files. First the **network file** — the chain you join and the seven witnesses you connect
to. Save it as `/etc/nodus-network.json`:

```json
{
  "v2_genesis_pin": "a48d1a785500a1cdecd739ecd53ef0e95b1dc4a7a300f49176a7fa25ae176114",
  "persistent_peers": [
    "fd429639366cbc41d98db7603d51166ed5542d2d161cf69ff1ab6dbe80176197@161.97.85.25:4004",
    "16af3eaa620ab5d239ca63abd01943c7b1a8580a3c0204ec8a093bf7992c79df@156.67.24.125:4004",
    "04cdf00b3c37782b7df02fc0f71ba3b74893a60cbb800369d9ee6e97c46dd3ed@156.67.25.251:4004",
    "681c12a60cae6956d1c7a1b8c75b08594961888e0d8319882fee4c94ce77b55f@164.68.105.227:4004",
    "a7b23e52f02af2d2f526d58c741bb405825af8e31d753dc670b9c94cc01d2401@164.68.116.180:4004",
    "6573f74c177c9d97ba784e9607b487125f973f71026931e522051d9ba6fe713a@75.119.141.51:4004",
    "03499d1fae35f9e9aaf60a1c3f18d8c7d1ffa49f2c65bd4b6a531bdf8ef92c21@154.38.182.161:4004"
  ]
}
```

- `v2_genesis_pin` is the testnet chain id (Scan shows the same value). On the first start your
  node downloads the chain's genesis from the peers and accepts it only if it matches this id.
- Each peer is `<p2p id>@<ip>:4004`. The list was read from the chain on 2026-10-14. To read the
  current list yourself, from any node:
  `nodus-cli -s 161.97.85.25 -p 4001 witness` — it prints each witness's `p2p id` and `address`.

Then the **node configuration**, `/etc/nodus.conf` (replace `203.0.113.10` with your server's
public IP):

```json
{
  "bind_ip": "0.0.0.0",
  "external_ip": "203.0.113.10",
  "udp_port": 4000,
  "tcp_port": 4001,
  "peer_port": 4002,
  "witness_port": 4004,
  "identity_path": "/var/lib/nodus/identity",
  "data_path": "/var/lib/nodus/data",
  "network_file": "/etc/nodus-network.json"
}
```

Do **not** add `retain_blocks`. A storage node prunes by itself: without the key it keeps the last
120 960 blocks (7 paydays), but never deletes a block of a segment it must hold whose file is not
complete yet (`seg-<k>.ok`), nor a block of the current period that is not a segment yet
([runbook §2.5 and §2.6](DEPLOY_RUNBOOK.md) step 1a). The history lives in the segment files under
`/var/lib/nodus/data/segments`; the chain database does not keep a second copy. The log says what it
does, e.g. `W_PRUNE retain: AUTO (storage) 120960, guarded: segment <k> incomplete, keep from height
<X> …` while a file is still being built. `"retain_blocks": 0` would keep every block forever (only the
two full archive nodes run that way); any other number (it must be above the chain's evidence window —
100 000 blocks unless the genesis set another — or the node does not start) works like the automatic value with that number of blocks, still guarded by the files.

## 4. Install and start

```bash
cd ~/nodus-dist
tar -xzf nodus-*-linux-*.tar.gz && cd nodus-*-linux-*/
sudo ./install.sh --layout split --dry-run   # shows the plan, changes nothing
sudo ./install.sh --layout split
```

The installer reads `/etc/nodus.conf` from step 3 and never overwrites it. Run it inside
`tmux` or `screen` if you are connected over SSH, so a dropped connection cannot interrupt it.

The installer checks the package, installs the five programs to `/usr/local/bin` and starts
three services: `nodus-core`, `nodus-storage`, `nodus-witness`. On the first start `nodus-core`
creates the node's key in `/var/lib/nodus/identity`. **Back up that directory** — it is your
node's identity; a lost key cannot be replaced (a new key is a new node that registers again).

Check that it runs:

```bash
systemctl status nodus-core nodus-storage nodus-witness
journalctl -u nodus-witness -n 50     # look for "cometbft lane LIVE"
```

## 5. Wait until the node has caught up

The node now downloads the whole chain from the witnesses. This takes a while. To see how far
it is:

```bash
sudo nodus-cli status
```

It prints the whole node on one screen. Under **Chain**, `this node's height` is your node's
latest block, `network height` the highest block of the first three witnesses in
`/etc/nodus-network.json` that answered, and `behind by` the difference — `[OK]` at 2 blocks or
less. `chain id check` must say `[OK]`. The same screen shows the services, the disk, the clock
(NTP) and the storage role; a value it cannot read is printed as `unknown (<reason>)`.

Or by hand: `nodus-cli -s 127.0.0.1 --pin "$(sudo cat /var/lib/nodus/identity/nodus.fp)" ruleset-info` (first line:
`tip=<height> generation=<n> (governs tip+1)`; without `--pin` the tool talks only to the nodes it has built in and
ends with "client connect failed") and the latest block on [scan.nodusnetwork.io](https://scan.nodusnetwork.io). Register only when
the two are close (a few blocks apart).

## 6. Register the node (Nodus Connect)

1. Open [Nodus Connect](https://connect.nodusnetwork.io) with the wallet that will own the
   node. Go to **More → Nodus → Become a storage node**.
2. The page shows one command with a request code in it. Copy it and run it on the node as is:

   ```bash
   sudo nodus-cli consent nodus-consent-v1:storage:<owner>:<block>:<chain id>
   ```

   The command finds the node's key itself (through `identity_path` in `/etc/nodus.conf`;
   `--config <file>` if yours is elsewhere), shows what it is about to sign — the role, the
   owner, the last valid block, the chain and **this node's fingerprint** — and asks
   `Sign this consent? [y/N]`. Answer `y` only if you asked Nodus Connect for this code
   yourself. It then prints a consent beginning `nodus-valbind-consent v1`. The consent
   contains no secret.
3. Paste the consent into the page. The page checks it and shows the node's fingerprint;
   it must be the fingerprint the command printed on the node. If it is not, cancel.
4. Review and confirm. The wallet locks exactly the current `STORAGE_BOND` (the number the page shows) and pays the fee.

If the node answers that `consent` is an unknown command, its `nodus-cli` is older than this
guide: rebuild from the current source (step 2).

The consent is valid only until the block it names (at most 720 blocks ahead), so do the
steps in one go. If it expires, run the command again for a fresh one.

**Without the web page** (a command line wallet, or a multisig owner): the same three steps
with `nodus-cli storage consent | register` — [runbook §2.6](DEPLOY_RUNBOOK.md) step 4.

## 7. After registration

```bash
sudo nodus-cli status
```

shows your row under **Roles**: status, bond, owner, `fail_streak` (`[WARN]` above 0),
`grace_until`, whether the node is in the storage set this epoch and how many segments it is
eligible for; under **Resources** the number of complete segments (`seg-<k>.ok`) on disk. The
full row, with the eligible segment numbers, is also printed by

```bash
FP=$(sudo cat /var/lib/nodus/identity/nodus.fp)
nodus-cli -s 127.0.0.1 --pin "$FP" storage status --fp "$FP"
```

(Not with `-i /var/lib/nodus/identity`: a node refuses a session that is opened with its own key.)

- **The first epoch boundary.** The node joins the storage set at the next epoch boundary
  (every 720 blocks: about an hour while a block comes every 4.7 s, many hours on a quiet chain).
- **The grace period — no pay for a while.** A new node is given older segments it must fetch
  from other nodes. It gets one epoch per such segment to do that, and earns nothing until the
  grace is over (`storage status` says `IN GRACE` and how many epochs are left). Six segments
  ≈ six hours. Keep the node running: it fetches the files during this time. This is the rule
  while chain setting 28 has no row in effect; from the first height at which it has one, a
  node in grace is asked like every other node and an epoch it answers correctly is paid
  ([7.1](#71-a-node-that-is-switched-off--the-rule-of-chain-setting-28)).
- **Earning.** After the grace, each good epoch counts. Rewards accrue to the owner and are
  paid on paydays (every 17 280 blocks).
- **When something is wrong.** A failed epoch raises `fail_streak`. After 3 failed epochs in a
  row the node is skipped; it comes back by itself after 12 epochs, or at once after a good
  epoch. Usual causes: TCP 4004 not reachable, the node not connected to the witnesses, the
  clock off, or the node behind the chain. The number 3 and the way back are the rule while
  chain setting 28 has no row in effect; [7.1](#71-a-node-that-is-switched-off--the-rule-of-chain-setting-28)
  says what applies from the height at which it has one.

### 7.1 A node that is switched off — the rule of chain setting 28

**Status: voted on the testnet, in force there from block 1556480.** The rule below applies from the
first height at which a row of chain setting 28 (`STORAGE_FAIL_LIMIT`) with a value from 3 to 72 is in
effect. On the testnet the row was counted in block 1522926: value 24, in effect from block 1556480
([`DEPLOY_RUNBOOK.md` §2.2](DEPLOY_RUNBOOK.md) "Live hard forks" and "Setting 28
`STORAGE_FAIL_LIMIT`"). Until a row is in effect, and on a chain that never gets one, every
statement in this page about "3 failed epochs", about twelve epochs of waiting and about a node in
grace earning nothing is exactly how the chain behaves. A row whose value lies outside 3 to 72 has
no effect at all. A row with the value 3 is the new rule with the limit 3, not the old rule.
Governing records: `docs/plans/decisions/2026-12-25-storage-offline-rule.md` (with its "Added
2026-12-28"), `2026-12-25-storage-offline-limit-24.md` and
`2026-12-25-kurultay-62-storage-offline-summary.md`. The testnet voted 24;
the number that counts is the one in the chain's row, and it is never compiled into the
program. In what follows **L** is that number and one **epoch** is 720 blocks.

**What changes, in four points.**

1. **The limit.** A node is skipped (its files are given to other nodes) after **L** failed epochs
   in a row, not 3. An epoch is settled two epochs after it starts, so the files move
   **L + 1 epochs after the first failed epoch started, at the earliest.** "At the earliest" is
   literal: a node that was given older files and is still in grace with a counter of 0 is not
   counted until that grace is over.
2. **The way back is seen, not timed.** A skipped node does not come back after a fixed number of
   epochs. Its counter goes up by 1 at every settled epoch up to **L + 11** and waits there. Only
   an epoch in which the witnesses saw the node again sets the counter to 0, and the node is
   placed again at the same boundary. The epoch that brings the counter to L + 11 does not reset
   it itself.
3. **A node in grace is asked and paid.** Under the old rule a node in grace is not asked, earns
   nothing and its counter does not move. Under the new rule it is asked about all the files it
   has to hold, like every other node: an epoch it answers correctly is paid its share and sets the
   counter to 0; an epoch it fails earns nothing and its blocks are not counted in the pool's
   total; a counter of 0 stays 0 while the node is in grace, a counter above 0 goes on exactly as
   outside grace; an epoch without evidence leaves the counter alone.
4. **Placement.** The limit that decides who is placed for files at a boundary is the one in effect
   at that boundary. Everything about one epoch (who is asked, over which files, the verdict, the
   share, the counter) follows the limit in effect at the epoch's start.

**What one settled epoch does to the counter** (the table the program is built from; "holds" means
the node has files to hold in that epoch; `STEP` is: counter + 1 up to L + 11, and a counter above
L + 11, possible after a vote that lowers L, comes down to L + 11):

| The node | Verdict | Paid | In the pool's total | Counter afterwards |
|---|---|---|---|---|
| holds, not in grace | OK | its share | yes | 0 |
| holds, not in grace | not OK | no | yes | STEP |
| holds, not in grace | no evidence | no | yes | unchanged |
| holds, in grace | OK | its share | yes | 0 |
| holds, in grace | not OK | no | no | 0 stays 0, above 0: STEP |
| holds, in grace | no evidence | no | no | unchanged |
| holds nothing, counter at or above L | seen (it answered "nothing to answer for" in time) | no | no | up to L + 10: counter + 1; at L + 11 or more: 0 |
| holds nothing, counter at or above L | not seen | no | no | STEP |
| holds nothing, counter at or above L | no evidence | no | no | unchanged |
| holds nothing, counter below L | any | no | no | unchanged |

If too few validators report an epoch (the reporting seats must hold more than half of the total
voting power), nothing moves for that epoch, as before.

**How a skipped node is asked whether it is there.** A skipped node holds no files, so there is
nothing to sample. When it opens an epoch, a validator asks a member for its files if it has files to
hold, and asks the **presence question** if its counter in the frozen set of that epoch is at or
above L and it has no files to hold. The question has the same bytes as every other question; the
node answers "nothing to answer for" (code 9), but only after it has checked that the question is
meant for it, belongs to this chain and names the list of this epoch with the right hash. For this
question alone an in-time answer of that kind from the node's registered key gives the bit 1; the
answer "here are the samples" never does. For a files question it is the other way round: only valid
samples give the bit 1, so a node that holds files and answers "nothing to answer for" gets bit 0.
The bit goes through the same payment condition as every other bit: until the payment release
([runbook §2.6 item 7](DEPLOY_RUNBOOK.md); `NODUS_STPAY_REQUIRED` is 0 in this tree) the answer alone
decides, so a node with a closed port that reaches the validators from its own side is still seen;
from that release on a node whose port is closed is not seen. A node whose counter in the frozen set
of an epoch was still below L is not asked in that epoch: its bit is 0 and its counter goes on
toward L + 11.

**When files move and when they come back, for a computer that is switched off (from the payment
release on also: a port that closes) at the start of epoch 0.** The files move at epoch L + 1 (counted from the start of epoch 0). From then on the node has no files and
no pay. If the computer is back (the port open) by epoch L + 11, the node is placed again at epoch L + 13: it was
**12 epochs without files**. If it is back later, the node stays without files until the
first epoch in which it was seen has been settled, which is two epochs after that epoch started:
**longer than 12 epochs, and gone at L + 1 either way.** One case is shorter: a node is still asked
for its old files in the epoch in which they moved. If it is back and answers correctly for them in
that epoch (L + 1) or in the one before (L), its counter goes to 0 when that epoch is settled and it
is placed again at epoch L + 3 or L + 2: one or two epochs without files. After it is placed again it
takes over older files and gets grace, in which it is paid when its answers are correct. Example, as
arithmetic and not as a statement about the chain: with L = 24 the files move 25 epochs after the
first failed epoch started and the node is without files for 12 epochs; at about 56 minutes an
epoch (4.7 s a block) that is about 23 hours and about 11 hours, and on a quiet chain
(64.6 s a block, about 13 hours an epoch) about 13 days and about 6.5 days. The window of the
Windows program shows these times from the chain's measured pace, never a fixed one.

**What a later vote on L does to counters that are already stored.** The counters are not changed by
a vote; they are compared with the new L. Because the placement at a boundary reads the limit at that
boundary and the settlement of an epoch reads the limit at that epoch's start, for the two
boundaries after the new limit takes effect counters are still stepped by the old L while placement
already uses the new one. Derived from `nodus_storage_fail_streak_step`
(`nodus/src/storage/nodus_storage_pure.c`):

- *Lowering* L: a node whose counter is at or above the new L is skipped at the first boundary at
  which the new L is in effect, and its files move. A counter above the new L + 11 comes down to
  the new L + 11 at its next step if the node is not seen, and is set to 0 if the node is seen. A
  node that is not seen stays parked at the new L + 11.
- *Raising* L by less than 12: a node parked at the old L + 11 has a counter that is still at or
  above the new L. It stays skipped, keeps counting up to the new L + 11 and is placed again only
  by an epoch in which it was seen after its counter has reached the new L + 11.
- *Raising* L by 12 or more: the parked counter (old L + 11) is below the new L, so the node is
  placed again at the first boundary without having been seen, takes over older files and gets
  grace. No file is lost: other nodes keep them meanwhile.
- The first row ever in effect is a change of this kind from the old rule: counters between 3 and 14
  that meant "skipped" before now mean "that many failures out of L". Members below L are placed
  again at the first boundary where the rule is in effect and take over files (see the procedure in
  `DEPLOY_RUNBOOK.md`).

**What the operator of a node reads.** `nodus-cli status` and `nodus-cli storage status` print the
row. Without the rule the lines are as in §7. From the height at which the rule is in effect the
chain's answer carries the limit (the optional key `fl` of `dnac_storage_status`, present only
while a row is in effect at the epoch's start), and the output changes:

- `fail limit  <L> epochs (STORAGE_FAIL_LIMIT)` in `status`; `STORAGE_FAIL_LIMIT in effect: <L>
  epochs` in `storage status`.
- `fail_streak` at or above L is marked "skipped for segment placement until the validators have
  seen it again".
- `grace_until` while in grace says that the node is asked like any node and that a correct answer
  is paid (instead of "not probed, earns nothing"); `storage status` adds the counter rule for
  grace, except for a skipped node without files (counter at or above L, no segments), for which it
  prints no "IN GRACE" note: such a node is only asked whether it is there.
- An older `nodus-cli` ignores the `fl` key and prints today's lines.

**What the light program's window says before and after.** Before the rule is in force (no `rule_new`
in the status file) the window keeps every sentence of §"The window" below word for word. When the
program's own verified set shows the rule in effect, the sentences below change; the Windows window
changes them as pictures that the operator reviews before the program is published, so they are
proposals until then.

| Screen | Before | After |
|---|---|---|
| Skipped, what to do | "Keep the port open and the computer on, and wait." | "Keep the port open and the computer on; it gets its place back by itself." |
| Getting files, pay | "Pay starts in about X." (X from the chain's grace) | "Pay starts when your files are here. You may switch the computer off; it goes on where it stopped." |
| Port closed, files still here | "Open the port again within X, or your files go to other nodes and you wait Y for the next pay." | "Open the port again within X, or your files go to other nodes and it can take Y or more until you are paid again." |
| Port closed, files probably going | "… Open the port as soon as you can: then you wait Y for the next pay." | "… Open the port as soon as you can. When they are gone, it can take Y or more until you are paid again." |
| Port closed, node skipped | "… then you wait up to Y for the next pay." | "… then your node gets its place back within Y." |
| Port closed, in grace | "The waiting time before the first pay for your files ends in X. …" | One sentence whatever the counter is: "Open the port as soon as you can: nothing is paid while it is closed, and your files go to other nodes if it stays closed." (it says only what is true for a counter of 0 and above 0 alike) |

Here X is the time left that is sure: (2L − 1) half epochs after the port closed (2.5 epochs at
L = 3, 23.5 at L = 24) minus the time the port has been closed; it is rounded down, and
beyond two days written as whole days. Y is the time without files: 12 epochs under the new rule
(the short case of 7.1 is why the window says "can take"),
whatever L is and however many files the node had (under the old rule 4 + 12 epochs plus one epoch
for every older file). The hours come from the chain's measured pace and are left out while it is
not known. Source: `nodus/tools/nodus_storage_view.c` (`node_view`, `nsv_closed_cost`,
`nsv_sure_keep_s`), `nodus/tools/nodus_light_storage_cmd.c` (`nlcmd_state_sentence`).

**A program that does not know the setting.** `nodus-light storage` stops with "Update required" when
a chain setting it does not know is in effect at its boundary (`NODUS_SA_UNKNOWN_SETTING`): it
cannot judge the rules of that epoch, as a full node stops at the block before. A row that takes effect
later changes nothing yet. This holds for every later setting too, and applies with the program
itself, not only after a vote on 28. A light program built before this change does not stop on an
unknown setting (inference from its source, not a recorded run): until it is updated it can compute
another file list than the validators while a member has a counter from 3 to L − 1, fails questions
and earns little, but deletes nothing it needs (leaving members out only adds files to its own
list).

## 8. Leaving

In Nodus Connect: **More → Nodus**, or `nodus-cli storage exit` ([runbook §2.6](DEPLOY_RUNBOOK.md)).
The owner signs and pays only the fee. The node leaves the storage set at the next epoch
boundary; the bond comes back to the owner as one coin, locked for 12 epochs.

**Stopping the machine is not leaving.** The bond stays locked and the node fails its checks
until it is skipped. Always leave first, then shut down.

The same holds for turning the chain program off on a running machine. The storage-node
role runs in the `witness` package, so the command is `sudo nodus-cli package remove
witness` (`remove storage` is the DHT store, a different program, and is not available
in this version). It refuses while this node is registered — as a storage node or a
witness — and names the owner, who must leave first in Nodus Connect (More → Nodus → My
registered nodes). After leaving, it still refuses until the node's last duties are done
(the release at the epoch boundary, the archive hand-over, the last storage report) and
says the block after which to try again. It also refuses while the node is not caught up
with the chain, or when the witness cannot answer. Turning a package off never deletes
its data or the node's key.

## Good to know

- One machine can be a witness and a storage node at the same time; each role has its own
  owner and its own pay.
- A storage node registered under the **same owner** as the witnesses that check it gets no
  credit from them (a witness cannot vouch for itself). This matters only if you also run
  witnesses.
- The node must keep TCP 4004 open and stay connected: the witnesses' checks and the segment
  downloads both travel on 4004. The other ports (4000-4002) serve the DHT and clients; the
  storage role does not need them reachable from the internet (`nodus-cli` on the node itself
  uses 4001 on `127.0.0.1`).
- A browser entry (next section) is optional. Without it the node is complete and earns the
  same; only wallets that run in a browser cannot reach it.

## Browser entry: wallets in a browser reach your node

The web wallet, Nodus Connect and the wallet extension run in a browser, and a browser cannot
open a plain TCP connection. A node that has a **browser entry** can be used by them: the wallet
learns the node from the chain (the node's address is in its signed address record) and
connects to it over `wss://<your IP>:443`. The node's own listener stays on
`127.0.0.1:4005` (`"ws_port": 4005` in `/etc/nodus.conf`); a reverse proxy, the program Caddy,
takes the connection on port 443 with a free certificate for your server's IP address and passes
it on. Nobody signs up anywhere: no account, no e-mail address, no domain name. The node also tells
the other nodes that it has the entry (`wss://<your IP>:443` in its 4004 handshake), which only
helps wallets to try such nodes first. How it works and what is checked:
[`DEPLOY_RUNBOOK.md` §2.4](DEPLOY_RUNBOOK.md), `ARCHITECTURE.md` §22.

**What the install command does about it** (`website/install-node.sh`):

- **A new node** gets the entry together with the node, unless you give `--no-web` or
  something is in the way (below). The script writes `"ws_port": 4005` into the new settings,
  installs Caddy from the Caddy project's own signed package source (the key's fingerprint is
  written in the script and checked; the source may deliver the package `caddy` and nothing
  else), blocks the package's own service `caddy` so that it never opens a port, and starts
  its own service `nodus-web` (settings `/etc/nodus-web/Caddyfile`, certificates in
  `/var/lib/nodus-web`). It then waits up to 3 minutes for the certificate.
- **A firewall question**, only when `ufw` is active: "The ufw firewall is on. Allow TCP 4004
  (other nodes) and TCP 443 (wallets in a browser)?" With `--yes`, or without a terminal,
  nothing is asked and nothing is opened unless you give `--open-firewall`.
- **An existing node is not changed by an update.** Its settings and its firewall stay byte for
  byte as they were. If the node has no browser entry, the script asks once: "Wallets in a
  browser cannot reach this node. Set that up? It changes the node's settings and needs port
  443." Without a terminal, or with `--yes`, the answer is no and the script says to run it
  again with `--web`. `--web` means yes; `--no-web` means no and asks nothing. After a yes it
  copies the settings to `/etc/nodus.conf.bak-web`, adds the line, restarts `nodus-core` and
  waits up to 60 seconds until the node runs and `127.0.0.1:4005` is open. If that fails, or
  the script is cut off and run again, the copy goes back and the script says the node runs
  as before. Its own restarts do not count against the limit of `nodus-core.service` (3 starts in
  5 minutes): the script clears that counter before each of them. A node whose settings already
  name a `ws_port` that this script did not write is not touched and not asked.
- **Nothing foreign is touched.** If Caddy, its package, its service or `/etc/caddy` is already
  on the server, or any program uses port 443 or 4005, or a file the script would write exists
  and is not its own, the entry is left out, the script says why and that the node works and
  earns the same, and nothing of the other program is changed. The address must be a public
  IPv4 address; for a private one no certificate can be had and the entry is left out.
- **A run that is cut off** ends in one of two states: the node as before, or the node with the
  entry. The script keeps a journal, `/var/lib/nodus/web-install.record`, of what it added. A run
  that was killed while the package `caddy` was being installed is taken back too: `dpkg` does
  the removal, because `apt-get` refuses to work in that state, and a package that was cut in the
  middle of its files is finished first. If that fails (the package manager is busy, say), the
  journal, the package's source and the block of its service stay, and the next run tries again.
- **Two lines at the end** tell the result: "Certificate: received, port 443 is open to the
  internet." and "Entry: the node answers. Wallets in a browser can now reach it." The first
  comes from Let's Encrypt itself: it connects to port 443 of the address, so a certificate
  proves that the port is open. The second is the script's own check that a browser-style
  connection to `127.0.0.1:443` is answered by the node; it says nothing about the port. If the
  certificate does not come, the script says that port 443 usually cannot be reached from the
  internet, to open TCP 443 on the provider's firewall page or, at home, forward 443 in the
  router, and that it is tried again by itself. When Let's Encrypt's limit (5 equal
  certificates in 7 days) is reached, the script names the time of the next try.
  If the node has not reached the network yet when the script looks, it says "Entry: not tested
  yet": until the node knows its chain it answers no client at all, and the entry works as soon as
  it does. When that lasts, another Nodus node usually already runs behind the same internet
  address (every node accepts only one connection from an address on TCP 4004, so a second node
  behind the same address is refused by each node the first one is connected to), or the server
  may not open connections to TCP 4004.
- **Removal:** `sudo bash install-node.sh --remove-web` takes away exactly what the script
  added for the entry and takes the `ws_port` line out of the settings, if it is still the
  line the script wrote (a line that was changed afterwards is left and the script says so;
  the node's core service is then restarted). The certificate folder
  `/var/lib/nodus-web` stays, because the certificate limit above applies to a new one.
- **Updates.** `nodus-web` renews the certificate itself. The script's update restarts
  `nodus-web` when its program on disk is newer than the running one.

**Doing it by hand, or with your own web server.** Step 1 and 2 of
[`DEPLOY_RUNBOOK.md` §2.4](DEPLOY_RUNBOOK.md) are the manual way (the same `ws_port`, a reverse
proxy on 443 that forwards to `127.0.0.1:4005` and sets `X-Forwarded-For`). An owner with a web
server of their own can use it instead of Caddy; the setting used on the swap machine (nginx
and the program lego) is in `website/deploy/README.md`.

## Windows light storage node (`nodus-light`)

> **Status of this part.** The program is written in the source tree and is **not published**:
> there is no download and no version number for it yet. The nodes it talks to must run nodus
> 0.27.3 or later: 0.27.2 brought the new messages it speaks (the rows request on port
> 4001 and the reachability check on 4004 channel 0x74; [`ARCHITECTURE.md`](ARCHITECTURE.md)
> "Light storage node") and switches the nodes' proof service on
> ([`DEPLOY_RUNBOOK.md` §2.6](DEPLOY_RUNBOOK.md) "The light storage
> node and the proof service"). Against older nodes `run` shows "Starting. Nothing to do." and then stays at "Waiting for a
> verified answer from the Nodus network" (the source's state for an answer the nodes refuse; read
> from the code, not run) and `consent` ends with "It could not be found out
> whether this computer is already registered" (exit code 5). `nodus-light` has no window; it is
> used from a command line. The window is a separate program, `nodus-storage.exe` ("The window"
> below). This page describes what the source does today; no run of this
> program on Windows is recorded (the records of the earlier `nodus-light.exe` say it was not
> run on Windows either, `README.md`). The commands below are the same on Linux; the Linux
> package, its one-command installer and its helper are in
> [Light storage node on Linux](#light-storage-node-on-linux).

### What it is

A storage node for a home computer. A normal storage node (above) is a whole chain node on a
Linux server. `nodus-light storage` is a small program instead (it is built for Windows and for
Linux; [Light storage node on Linux](#light-storage-node-on-linux) below): it does **not** run the
chain. It follows the chain's signed block headers, learns from cryptographic proofs which
archive files (segments) the chain has given it, downloads them from other storage nodes and
checks every piece before it keeps it, answers the questions the validators ask every epoch, and
hands files to other storage nodes that need them. It also downloads the newest blocks, so that a
fresh segment is already on its disk when the chain publishes it. It is paid like any storage
node: the owner's wallet receives the reward.

### What you need

| | |
|---|---|
| A public IPv4 address | The program speaks IPv4 only. Your internet provider must give your home its own public address, not one shared with other customers. |
| Port forwarding | In your router, forward **TCP port 4004** to this computer. The program cannot do it for you (no automatic router setup). Without it nobody can reach the computer and `check` fails. |
| Windows firewall | Allow `nodus-light` through it, for incoming connections on port 4004. |
| A computer that stays on | It must be on, awake and connected to the internet whenever the network asks. Switch sleep and hibernation off. A question that finds the computer asleep counts as not answered. |
| Free disk space | One folder holds everything. It keeps the 7 newest periods (one segment file each, about 0.7 GB per file in October 2026, growing with the block size) and every older segment the chain assigns to this node. A segment is assigned to R of the storage nodes (default 4), so the number of assigned older files is about (published segments × R) ÷ (storage nodes). Arithmetic example, not live figures: 80 segments, R = 4, 6 storage nodes give about 53 files. The share falls as more storage nodes join. `status` shows "Files held: x of y assigned" and "Recent periods held: x of 7". The program asks for **150 GB** free at its first start ("The free disk space it asks for" below). |
| Internet traffic | The first download of the assigned files, then the new blocks every day. Since the decision of 2026-12-25 the program takes ONE state proof per epoch (not one per new header): it learns that a new epoch has begun from the block height the validators announce (a short question to each validator: once a minute while the next epoch is far away, every 10 seconds within 15 blocks of it, every 2 seconds within 3 blocks of it), then asks for one proof at once and verifies it with the signed header of the next block. Once in a while it also asks one node whether the registration of this computer has changed. How long the start takes depends on your line and on the nodes that serve you. |
| The clock | Windows time synchronisation on. A validator's question carries a deadline 10 seconds ahead. |
| A wallet | The **owner** wallet in [Nodus Connect](https://connect.nodusnetwork.io) holds the bond (the number the page shows) plus a fee. The bond is not spent; you get it back when you leave. The bond and the rewards belong to the owner wallet, never to the program. |

### Who cannot run one

- A home behind a **shared public address** of the provider (usual on mobile internet, also on
  some fixed lines). The port cannot be forwarded. `check` says nobody could connect. Some
  providers give an own public address on request.
- Anyone who **cannot change the router** (dormitory, office, rented line).
- A home with **IPv6 only**.
- A **second** storage node behind the **same** public address. A validator accepts one ordinary
  connection from one address, so a second node there cannot be checked.
- A computer that sleeps or is switched off at night misses questions (see above).

### What becomes public

Other computers see your home's public address together with the node's key: `check` shows the
address, and the node publishes a signed address record (address, port 4004, key) once it is a
member of a storage set, so that other storage nodes can fetch files from it. The registration
ties that key to the owner's wallet. Decide this before you register.

### The commands, in order

Every command takes `--data <folder>`, the folder that holds the node (it is made by `init`).
Every command also takes `--chain-id <64 hex>`; without it the compiled testnet chain is used.
`check`, `consent` and `run` take `--node host:port:pinfp` (repeatable) for the Nodus nodes to
ask; without it the compiled list is used. One folder is used by one program at a time. The
program's log goes to `storage.log` in the folder, so the screen shows only what changes
(the file is set aside as `storage.log.old` above 5 MB).

**1. `nodus-light storage init --data <folder>`**
Makes the folder, the node's key and its small database. Never overwrites an existing key.
It prints "This computer is set up as a storage node." (or "This folder was set up before.
Nothing was changed."), then "Its key fingerprint: <128 hex characters>", then a line that begins
"IMPORTANT: back up the folder `identity`". Exit code 0. A key folder that is not one whole key
is left untouched and `init` stops (exit 1) with the instruction to restore your backup.

**2. `nodus-light storage check --data <folder>`**
Asks several Nodus computers to connect back to your port 4004. It prints
"Connecting to the Nodus network...", possibly "Still waiting for answers (N seconds so far)...",
"Your public address, as the others see it: <ip:port>", then either
"Port 4004 is open: others can reach you." and "Your computer can be reached from the internet on
port 4004." (exit 0), or "Port 4004 is closed: others cannot reach you." with what to do (exit
3). If something else answers on that port it says the router sends port 4004 to another
computer. If too few helpers answered it says "Too few Nodus computers answered to tell." (exit
4); the helpers answer a new visitor only once a minute, so wait a minute and run it again. A
check that is stopped before it has an answer ends with exit 1. It waits at most 150 seconds. The verdict needs at least 4 different Nodus nodes to agree.

**3. `nodus-light storage consent --data <folder> <code> [--yes] [--out <file>]`**
`<code>` is the request code from Nodus Connect, "Become a storage node": the single line that
begins `nodus-consent-v1:storage:`. The page shows a whole command for a Linux server
(`sudo nodus-cli consent nodus-consent-v1:storage:…`); on Windows copy **only** the part that
begins `nodus-consent-v1:` (a command text for `nodus-light` on that page is not built yet) and
use it as `<code>`. The command repeats the check, looks whether this computer is
already registered, and refuses to sign while the port is closed. It then shows the owner, the
network, **this computer's key**, and the block the consent is valid until, and asks
`Sign this consent? [y/N]`. Answer `y` only if you asked Nodus Connect for this code yourself,
and compare the key with the one the page shows. The signed consent text (it begins
`nodus-valbind-consent v1`; it holds no secret) goes to the screen, or into `--out <file>`;
paste it into Nodus Connect. Exit codes: 0 signed; 5 nothing signed because you answered no, or
the code is wrong, expired or valid for too long, or the computer is already registered, or it
could not be found out; 3 the port is closed; 4 too few helpers answered; 1 another failure
(no network, signing or writing failed) or stopped before the end. It waits up to 200 seconds for the check and then up to 90 seconds more to find out whether the computer is registered. A wrong code for a
validator or another network is refused with its own message and nothing is signed. The consent
is valid only until the block it names, so do the steps in one go.

**4. Register in Nodus Connect.** Paste the consent text. The page shows the node's key; it
must be the key `init` printed. The wallet locks the bond and pays the fee. Registration is done
by the **owner's wallet**; the program only signed "I agree to be registered under this owner".

**5. `nodus-light storage run --data <folder>`**
Starts the node and keeps it running; Ctrl-C stops it (a stop takes up to 12 seconds; Windows
allows about 5 seconds when a window is closed or the user logs off, and what an interrupted
stop leaves behind is safe: an open file build is resumed, files are replaced whole). It prints a
line when something changes, for example "Files held: 3 of 53.", "Recent periods held: 2 of 7.",
and the state sentences below. Exit code 0 when stopped; 1 when it could not start (most often
another program already uses port 4004). It does not end when no node answers; it keeps trying.

**6. `nodus-light storage status --data <folder>`**
Reads what the running node writes (the file `storage.status`, written at the start, at a change
and at least every 30 seconds) without touching its database. It prints one sentence on what is going on or
what to do, then "Port 4004: open | closed | not known yet", "Public address: …", "Files held:
x of y assigned", "Downloading: file k", "Recent periods held: x of 7", "Last verified block: n,
s seconds ago" and "Written s seconds ago". Exit code 0; 6 when no program is running (the file
is older than 90 seconds) or the node was never started in this folder.

The sentences you may see: "Starting. Nothing to do." / "Waiting for a verified answer from the
Nodus network. Nothing to do; it tries again by itself." / "This computer is not registered as a
storage node. Get a code in Nodus Connect and run `nodus-light storage consent`." / "Registered.
Waiting to be given files at the next period (about 56 minutes at 4.7 s a block; the time is computed from the
chain's measured pace, and left out while that is not known). Nothing to do." / "Working. Keep
the computer on and the port open." / "Port closed: other computers cannot reach yours. In your
router, forward TCP port 4004 …" / "Skipped: this node failed the network's checks several times
in a row, so it gets no files and no pay for now … Keep the port open and wait; your files stay."
(from the height at which the rule of chain setting 28 is in effect, the end reads "Keep the port
open and the computer on; it gets its place back by itself. Your files stay.", 7.1)
/ "Update required: the Nodus network has changed. Install the newest nodus-light." / "No
connection to the Nodus network … the program keeps trying." / "Disk trouble: the disk is full or
cannot be written. Free some space; files that are complete stay." / "Locked: the program found a
conflict between Nodus computers and serves nothing …" (stop the program and look at
`nodus-light status --data <folder>`; `nodus-light clear-attack` is the operator's clear).

### The window (`nodus-storage.exe`)

`nodus-storage.exe` is the same node with a window, for a user who does not use a command line
(source built, not published, no run on Windows recorded). The folder is
`%USERPROFILE%\Nodus Storage`. The window walks through the steps in order: the four things you
need (the bond of 100 000 NODUS, 150 GB free on the drive with the line "The files grow by about 0.5
to 0.8 GB a day.", your router, a computer that stays on);
copy the folder `identity` to a USB stick and tick the box (the program does not go on before);
open the port (it shows the four values for the router, this computer's address and the router's
page, and asks every Nodus node it is connected to to connect back, four of which must agree on
the verdict; the helpers answer a new visitor once a minute,
so "Check again" waits and says how long; after a second closed result it names the two causes it
cannot tell apart: the Windows firewall and a provider that shares one address); connect the
wallet; then the everyday screen. Closing the window keeps the program in the tray (green, yellow,
red); "Stop and exit" says that nothing is paid while the program is off. The words are all in
`tools/nodus_storage_view.c`.

- **Connecting the wallet.** In Nodus Connect, "Become a storage node", "Connect to this
  computer" opens a link `nodus-storage:connect?...`; the program registers that scheme for the
  Windows account (HKCU) at every start. The window shows the wallet's fingerprint (four
  characters, an ellipsis, four) and asks "Is this your wallet?"; on "Yes" it does what `consent`
  does (port check, expiry, chain, registration) and signs. The signed text goes back to Nodus
  Connect through a page the program serves on `127.0.0.1` (a port the system picks, one random
  path, one use, 120 s) that sends the browser to the Connect site; the same text is shown with a
  Copy button if nothing takes it. A link that comes before the key copy or the port step is kept
  and used when those are done, and dropped after 15 minutes. For a wallet on another device:
  "Paste the code from Nodus Connect" takes the line `nodus-consent-v1:storage:...` and shows the
  signed text with Copy. Only `from=connect` links are accepted.
- **A closed port, in hours.** The window computes the time from when the port closed. A block
  takes what the chain's own pace says (`block_ms` in the status file, measured from the heights the
  validators announce over a window of 30 to 60 minutes; the decision of 2026-12-25 replaced the
  fixed 4.7 s a block: an epoch of 720 blocks is about 56 minutes at 4.7 s and about 13 hours at
  64.6 s, a quiet chain); the numbers below are the 4.7 s case. While the pace is not known (the
  first five minutes of a run) every sentence is said without its time and still says what to
  do. The time itself belongs to the registered node, not to one run of it:
  it starts at the first "closed" seen after "open", ends only when the port is seen open (or the
  node is not registered any more), and is kept in the status file (`closed_since`), so a "Check
  again" or a restart of the program does not start the count again. A computer that was off is as
  bad as a closed port: the count starts at the last time the port was seen open (`open_last` in the
  status file, kept over runs), so a short run without a verified answer in between loses nothing. What is SURE
  after the port closed is 2.5 epochs (3384 s each, 8460 s, 2 hours 21 minutes): three failed
  epochs in a row decide, and the last dial of an epoch starts 360 blocks (half an epoch) after
  its start (plan 5.8 "Queue and capacity"). So the window says "Open the port again within about
  X, or your files go to other nodes", X being 2.5 epochs minus the time closed, and after that
  "Your files are probably being given to other nodes". The way back to pay is 4 + 12 epochs plus
  one epoch for every file assigned (70 epochs, about 66 hours, for 54 files); the number of files is
  the last one the chain gave (`files_last` in the status file), because the assignment falls to
  nothing when the files have moved. While the node is in the chain's grace (`grace_until`) no check
  counts against it: the window says when the grace ends (counted from the time in the last verified
  block), and the 2.5 epochs start at its end when the port closed before, less one epoch for every
  epoch in a row that had failed before the grace (`grace_fails` in the status file: the chain leaves
  its counter alone in grace and goes on counting after it). A time to act within is rounded down. A node whose files have
  already gone (skipped), one that has none yet and one that is leaving are told that instead of the
  time that is left. A node that has
  left the network (released) never shows the closed-port screen: the test of the port comes after
  the released states. "Check again" on a running node stops the node for the
  check (the check and the running node hold the same lock) and starts it again; the running node
  finds an open port by itself.
  **Under the rule of chain setting 28** (7.1; the program picks it when its own verified set shows a
  row in effect, `rule_new` and `fail_limit` in the status file; without it every number above
  stays) the limit is L, not 3. What is SURE after the port closed is (2L − 1) / 2 epochs (23.5 at
  L = 24), the files move at the earliest L + 1 epochs after the first failed epoch started (so the
  window says "within X" for the sure time and "or more" for the time without files), and the
  way back is not "4 + 12 epochs plus one epoch for every file": a node in grace is asked and paid, so
  the window names only the time without files, **12 epochs** ("it can take 12 epochs or more until you are paid again"
  before the files are gone, "gets its place back within 12 epochs" once the node is skipped and the
  port is opened). A counter of 0 in grace stays 0 and a counter above 0 goes on; the window computes
  the counter at the end of the grace from the stored one (`nlcmd_grace_fails`, with the new rule's
  branch) for the 2.5-epoch (new: (2L − 1)/2) start after the grace.
- **When the node runs.** One rule (`nsv_node_should_start` in `tools/nodus_storage_view.c`,
  tested on Linux), asked after every finished job and once a second: the computer is set up, it is
  registered or a consent was signed (remembered until the wallet has registered it, so a program
  or computer that is closed in between starts the node again and shows "Finish in Nodus Connect"
  instead of the port step), the program is not quitting, Windows is not shutting down, no failed
  start waits for the user's "Try again", no job runs, no check or consent waits for the node to
  stop, and no node object exists. "Windows is shutting down" is set at every
  `WM_QUERYENDSESSION` (also while a start runs), cleared by `WM_ENDSESSION` with FALSE (the
  shutdown was cancelled: the node that was stopped for it ends without a failure on the screen
  and the rule starts it again) and never cleared after TRUE. While it is set the buttons start
  nothing, no page goes to the browser, and a check or a consent that waited for the node to stop
  waits on: it goes on after a cancelled shutdown. A cancelled Windows shutdown, a
  finished check and "This computer is already registered" (window state lost: the node is then
  taken as registered) are covered by it. Signing while the own node runs stops the node first, as
  the check does (both need the folder's lock). "Stop and exit" while a check or a consent waits for
  the node to stop drops the wait: neither one starts, and a consent that ends then goes to no
  browser; the window says "Stopping your node. This takes a few seconds." A failed start of a
  computer that is signed but not registered shows "Try again" on every screen it can land on. A
  link that comes to a registered computer is dropped with a note; nothing is signed. A link that
  comes while a consent is being made from the same wallet on the same chain replaces the token of
  the older one (the answer fits the newest request in the browser); any other request gets a note
  that it was not used. A link that comes after the signing ends the page of the older answer, which
  may still wait for the browser.
- **A node that has left.** The chain says "not registered" (`nlcmd_registered_of`) for a node in
  the state RELEASED_OUT as for a new one, so the window forgets its remembered registration, keeps
  the files and shows "Your node has left the network" with "Connect your wallet again": that goes
  to the wallet step as for a new computer, and a link from the wallet works as for a new
  computer. The same screen never shows the closed-port hours (a node that has left is not paid
  anyway). A node that left before it was ever in a frozen set waits for the same moment: the chain
  takes a new registration from two epochs after the exit on, and only then the state is
  RELEASED_OUT.
- **What is written.** `window.state` in the folder (the tick, "Continue", registered, signed, the
  "Start with Windows" choice, the first balloon), replaced as a whole; a key that is made new
  starts its steps from nothing (the copy step is never skipped for a new key; the "Start with
  Windows" choice stays); the same `storage.log` as above; the registry keys `HKCU\Software\Classes\nodus-storage` (its command is
  `"<program>" --link "%1"`: with `--link` first the program reads exactly the one argument after it
  as the link and looks at no option; a link without `--link` is taken only when it is the only
  argument) and, with "Start with Windows", the value "Nodus Storage" in `HKCU\...\Run`, which is
  switched on (unless the user switched it off) when the consent is signed and whose path is
  brought up to date at every start. Nothing else outside the folder. System libraries are loaded
  from the system folder only (the program's `DependentLoadFlags` is 0x800, and
  `SetDefaultDllDirectories` at the start covers what is loaded by name while it runs; both hold for
  `nodus-light.exe` too).
- **Test and screens.** `nodus-storage.exe --self-test-screens <folder>` paints every state with
  sample facts into BMP files and ends (a test only: no registry, tray or network). The icon
  `tools/nodus-storage.ico` is made from `web-wallet/public/assets/nodus-mark.svg` with
  `rsvg-convert` (16 to 256 pixels) and ImageMagick `convert`.
- **Small screens.** A screen that does not fit the monitor's work area is drawn at a smaller scale
  (never below 0.75 of 96 dpi); the next screen starts again at the monitor's own scale. The
  address shown as "Address of this computer" is that of the adapter the system uses to reach a
  Nodus node (the first adapter with a router only when that cannot be asked).
- **Limits.** A screen reader reads the buttons, the box and the edit field, not the painted
  paragraphs; the window caption carries the title of the screen. A user name with letters outside
  the system code page needs Windows 10 1903 or later (the manifest asks for the UTF-8 code page).

### The waiting time before the first pay

The chain's grace rule is the one of the Linux node (`DEPLOY_RUNBOOK.md` §2.6 "1b"): at the epoch
boundary where an older segment is first assigned to the node, the chain gives it one epoch
(720 blocks) for each such segment to get the file, counted from that boundary and **not** from
the moment the file arrives; it earns nothing until the grace is over. The program's own
sentences use the chain's measured pace (`block_ms`; 4.7 seconds per block would make one epoch about
56 minutes, and the arithmetic example above, 53 older files, about 50 hours; at 64.6 seconds per
block an epoch is about 13 hours and the same example about 28 days). Segments published after the node joined are
not counted: the program already holds them as it downloads the newest blocks, and the chain
gives no grace for them. Rewards then accrue to the owner wallet and are paid on paydays (every
17 280 blocks). The time depends on the number of storage nodes and is computed here, not
measured. The window does not guess it from the number of files: while the chain itself says the
node is in grace (its own verified row of the storage set carries `grace_until`, a block height,
`src/storage/nodus_storage_assign.h`), it says "Pay starts in about X" with X = (`grace_until` -
the last verified block) x the measured block time, and it says nothing about pay when the grace is over,
is not known, or the pace is not known yet.

**Under the rule of chain setting 28** (7.1) the wait is gone. A node that is given older files is asked
over them like every other node, from its first epoch in grace on, and an epoch it answers correctly
is paid its share. Pay therefore starts when the files are here (the chain asks only about files the
node has to hold; a validator that asked before a file arrived marks that epoch as failed and does
not ask again in it), and the window says "Pay starts when your files are here. You may switch the
computer off; it goes on where it stopped." and names no time. The paragraph above is the rule
while no row of setting 28 is in effect.

### The free disk space it asks for

The program checks the free space of its drive at the first start and the window's first screen shows
it: **150 GB** (`NSV_NEED_FREE_GB` in `nodus/tools/nodus_storage_view.h`; the installer on Linux has
the same number in `NEED_FREE_GB`). It was 50 GB before. This does not depend on the rule of chain
setting 28 and applies with the program. The number comes from this computation, which is repeated
at every release of the program: needed = (published files + 97) × average file size × min(1, 4 / M)
+ 1 GB, rounded up to the next 50 GB. One file is 24 epochs of blocks (17 280 blocks, about 0.75
GB, so about 0.5 to 0.8 GB of new files a day); 4 is the number of copies of a file (chain setting
25) and M is the number of members that hold files plus this computer (with M = 4 every member
keeps every file); 97 is the number of files published in 90 days, and **the 90 days are an
assumption of the plan, not a measurement**; 1 GB is the file being built. With 83 published files
and M = 4 (the plan's inputs): (83 + 97) × 0.75 + 1 = 136, rounded up to 150; from 102 published
files the same rule gives 200, so the number is looked at again at every release. If the disk fills
up anyway the node keeps what is complete, takes nothing new and fails more questions. The full
node's 150 GB in the table at the top of this page is a different number (50 GB for the node and 100
GB for its segment files, operator 2026-10-15) and is not changed.

When the disk is full the window says what the node does: the files that are complete go on
working, new ones cannot be stored, and a node is not paid for a file it was given and does not
hold; it shows the free space of the drive.

### What a closed port costs

**No pay for that time.** In every epoch (about 56 minutes when the chain is busy, up to about 13
hours when it is quiet) each validator connects to your port
itself; it counts your node only if that worked and your node answered its question. The program
tells you ("Port closed"), keeps your files and keeps trying. `consent` will not sign while the
port is closed.

| How long the port is closed | What happens |
|---|---|
| Part of an epoch | Usually nothing: a validator that got no connection tries again about 14 minutes later, at most three times in an epoch |
| 1 or 2 epochs | No pay for those epochs. The next good epoch counts as before; pay that was missed is not paid later |
| 3 epochs in a row | No pay, and the network gives your files to other nodes, about 4 to 5 hours after the port closed. Your node is skipped for 12 epochs (about 11 hours) and comes back by itself; every older file it is then given has one epoch of grace without pay. With 54 files about 66 hours pass from the first failed epoch until pay starts again |

The hours in the table are those of 4.7 seconds per block; the window computes them from the chain's
measured pace (a quiet chain, one block in about a minute, makes every epoch many hours long) and names
none while the pace is not known. Your files stay on your disk the
whole time and are not downloaded again. The same happens when the computer is off or has no
network. (The validators do this from the node release that carries the payment condition,
[runbook §2.6 item 7](DEPLOY_RUNBOOK.md) "The payment release"; before it a node with a closed
port could still be counted.) Keep the port open.

The table is the rule while no row of chain setting 28 is in effect. From the height at which one is
(7.1) with the limit L instead of 3: "L epochs in a row" fail; the files move at the earliest L + 1
epochs after the first failed epoch started; the node is then without files for 12 epochs if the port
is open by epoch L + 11, and for longer while it is not seen; a node given older files is asked and
paid in its grace, so "every older file it is then given has one epoch of grace without pay" no longer
holds and the hours for "pay starts again" are the 12 epochs without files, not 4 + 12 + the number of
files.

### Stopping, leaving and the files

- **Stopping the program is not leaving.** The bond stays locked and the node fails its checks
  until it is skipped. Leave first: Nodus Connect **More → Nodus**, or `nodus-cli storage exit`
  ([runbook §2.6](DEPLOY_RUNBOOK.md)). The owner signs and pays only the fee.
- After the exit the program says "This node is leaving the network; it serves what it holds
  until it is released." and then "Released. It serves the files it still has for one more
  period, then stops. You may remove the folder afterwards." and finally "Released. The node does nothing now.
  You may remove the folder." The program deletes nothing in these states; removing the folder
  is yours to do. A node that left may sign a new consent and register again from two epochs
  after its exit on.
- While the node works it deletes a segment file only when the chain has published it, it is no
  longer assigned to this node, it is not among the 7 newest period files, and the node's own
  row is in the verified storage set and is not skipped (its counter is below the limit of the
  storage rule at the boundary of that set: 3, or the value of chain setting 28 once a row is in effect,
  read from the verified chain-config rows and handed to the deletion decision, never compiled in;
  a limit outside 3 to 72 deletes nothing). A skipped node keeps all its files.

### The key folder and its backup

The folder `<folder>\identity` is the node's key. **Back it up now**, to a place that is not this
computer. A lost key cannot be replaced: a new key is a new node that registers again. `init`
never overwrites a key and never makes a second one. The key can sign consents and pose as the
node; it cannot move the bond or the rewards, which belong to the owner's wallet. Whoever has the
folder has the node's key, so protect it as you protect the Windows account.

### What is in the folder

`identity\` (the key), `light.db` (the light client's store of verified headers), `storage.db`
(what the node verified and which files it completed itself), `segments\` (the segment files,
`seg-<k>.dat`, `.idx`, `.ok`, a marker file `chain`, and `span-<low>-<high>.tmp` for blocks
being downloaded), `storage.status`, `storage.log`. A segment file copied in by hand is checked
completely before the node uses it.

## Light storage node on Linux

> **Status of this part.** The files are in the source tree (`nodus/deploy/install-light.sh`,
> `nodus/deploy/make-light-dist.sh`, `nodus/deploy/nodus-light-storage`,
> `nodus/deploy/nodus-light-storage.service`, `website/install-light.sh`). Tests:
> `test_install_light` (fake system commands) and `test_make_dist` (the package builders). Run for
> real on 2026-12-25 on one Debian 12 computer (x86-64) behind a router without the port forward:
> install, `check` (answer of the live network: closed; also stopped by a signal), `status`, `key`,
> `start`, `stop`, updates while the service ran (the key files unchanged), an install with a kept key
> and with a restored one, and the removal by hand. Not run for real: a signed consent (it needs an
> open port 4004), a registered node, a reboot, Ubuntu. The one command works once the
> site carries `install-light.sh` (`website/public-files.mjs`). The nodes it talks to must run nodus
> 0.27.3 or later (see the status of the Windows part above).

The program is the same `nodus-light storage` as above, with the same commands, sentences and exit
codes. On Linux it runs as a systemd service, and a short helper command does the owner's steps.
It is for Debian and Ubuntu on x86-64 (another machine type is refused with "not tested yet").
The needs (public IPv4 address, TCP port 4004 forwarded in the router, a computer that stays on,
a synchronised clock, a wallet in Nodus Connect) are those of the table "What you need" above;
the free disk space it warns about is 150 GB (`NEED_FREE_GB` in `website/install-light.sh`, the
same number as `NSV_NEED_FREE_GB`, the number the Windows window shows;
`nodus/tests/scripts/test_install_light.sh` compares the two; "The free disk space it asks for"
above). The CPU check of the full node's installer (AVX, BMI2, ADX) does not apply: it
belongs to the node's self-test of its EVM at start (`nodus_witness.c`,
`evm_precompile_selftest_report`), and `nodus-light` does not run it. Read from a Release build of
`nodus-light` (nm and objdump, not run; 2026-12-25): it links none of the mcl or blst code and
holds no AVX, BMI2 or ADX instruction.

### One command

    curl -fsSL https://nodusnetwork.io/install-light.sh | sudo bash

The same file is the updater. As for the full node's `install-node.sh`
(`docs/plans/decisions/2026-10-14-node-install-script.md`): always the newest `main`, built on the
machine; Debian and Ubuntu only; the clock is set up by the script, which stops when it does not
synchronise; the firewall (ufw) is opened for TCP 4004 only after the question `[y/N]`. It builds
only the program `nodus-light` (Release), packages it with `nodus/deploy/make-light-dist.sh`
(`nodus-light-<version>-linux-<arch>.tar.gz` with `SHA256SUMS`) and installs it with the package's
`install-light.sh`. `--build-only` stops after the package; `--help` lists the options.

`install-light.sh` refuses, changing nothing, when: a full Nodus node is on the machine
(`/etc/nodus.conf`, or one of the units nodus, nodus-core, nodus-storage, nodus-witness installed,
enabled or running: both need port 4004); TCP port 4004 is used by another program, or `ss` cannot
tell; the package fails its `SHA256SUMS`; another install holds `/run/lock/nodus-admin.lock`. It
never changes a key that is there and never deletes anything. A run that is cut off after it
stopped the service starts it again. `--dry-run` prints the plan and changes nothing.

At the end of a new install it runs `check`, then prints the next steps: back up the folder
`identity`, forward port 4004 in the router, get the code in Nodus Connect ("Become a storage
node"), and `sudo nodus-light-storage consent <code>`. Every later run prints the steps again until
the node is switched on, so an install that was cut off is completed by running the command again
(after a power cut it may first name a git lock file that you have to delete).

### The helper `nodus-light-storage`

| Command | What it does |
|---|---|
| `status` | The service's state, then the program's `storage status` sentences (exit code of the program; 6 when no program runs) |
| `check` | `storage check` (exit codes 0, 3, 4 as above) |
| `consent <code>` | `storage consent`; `<code>` is only the part that begins `nodus-consent-v1:storage:`. After a signed consent (exit 0) the service is enabled and started |
| `start` | Switches the node on: the service starts now and at every boot. A signed consent does the same; `start` is for a node that is registered already (its key was kept or restored) and for one that was stopped |
| `stop` | Stops the service until `start` or the next boot. Stopping is not leaving (see "Stopping, leaving and the files") |
| `log [-f]` | The last 50 lines of the service's log (`journalctl -u nodus-light-storage`) |
| `key` | The node's key fingerprint and where the key folder is; never the contents of a key file |
| `help` | The list |

One folder is used by one program at a time: `check`, `consent` and `key` stop the service first
and start it again afterwards if it ran before (also when the program fails and when the helper is
interrupted). The program is always run as the system user `nodus-light`, never as root; its exit
code is passed on.

### What is where

| | |
|---|---|
| `/usr/local/bin/nodus-light`, `/usr/local/bin/nodus-light-storage` | The program and the helper |
| `/etc/systemd/system/nodus-light-storage.service` | The service: `nodus-light storage run --data /var/lib/nodus-light` as the user `nodus-light`; restarts on failure; allows 30 seconds to stop (the program needs up to 12); only `/var/lib/nodus-light` is writable. It has no `Conflicts=` with any full-node unit |
| `/var/lib/nodus-light` | The node's folder (mode 0700, owner `nodus-light`), as "What is in the folder" above; the key is `/var/lib/nodus-light/identity` |
| `/usr/local/share/nodus-light/install-commit` | The commit the last install or update built |
| `/opt/nodus-light-src` | The source and the build of the last run (another place with `--src-dir`). An update uses it again; it may be deleted at any time |

### The key: backup and another computer

Back up `/var/lib/nodus-light/identity` as root (`sudo cp -a /var/lib/nodus-light/identity <place>`).
To bring the node back on this or another computer: run the installer if the program is not there,
stop the node (`sudo nodus-light-storage stop`), put the folder back as
`/var/lib/nodus-light/identity` (a key the installer made there in the meantime was never
registered; move it away first), give it to the node's user, and switch the node on:

    sudo chown -R nodus-light:nodus-light /var/lib/nodus-light/identity
    sudo nodus-light-storage start

No new consent is needed; for a registered key `consent` refuses.

### Update

Run the same command again. The node keeps its key, its data and its settings; the service is
stopped for the swap of the files and started again only if it ran. It says "Already up to date"
when `main` has not moved (`--force` rebuilds anyway).

### Leaving and removing by hand

Leave first (Nodus Connect -> More -> Nodus, or `nodus-cli storage exit`): see "Stopping,
leaving and the files". After the exit the program says that the folder may be removed. By hand:

    sudo systemctl disable --now nodus-light-storage
    sudo rm /etc/systemd/system/nodus-light-storage.service
    sudo rm /usr/local/bin/nodus-light /usr/local/bin/nodus-light-storage
    sudo rm -r /opt/nodus-light-src /usr/local/share/nodus-light
    sudo systemctl daemon-reload

The folder `/var/lib/nodus-light` (it holds the key) and the user `nodus-light` stay until you
remove them yourself; remove the folder only when you no longer need the key.
