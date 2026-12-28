#!/usr/bin/env bash
# ════════════════════════════════════════════════════════════════════
# test_light_storage.sh — the light storage node (`nodus-light storage`) on a
# 7-node chain born at generation 8: reach check, consent, registration, hold
# list = the witness's, old and fresh segments, settlement, serving, restarts,
# false rows, closed port, skip, exit (T14 run A); no pay while the port is
# closed (T14 run B: steps 16, 17); standalone — NOT in the sweep
# ════════════════════════════════════════════════════════════════════
#
# Plan docs/plans/approved/2026-12-23-light-storage-node.md: 5.8 to 5.11,
# section 10 (T14 run A), section 11 package 8, Errata. Here the real light
# client, the proofs, the row lists, the sessions and a real chain work
# together, so a failure prints what happened:
# the light node's `status`, its status file, the tail of storage.log and the
# rows that were compared ("--- light node ---" block of die()).
#
# THE LANE
#   --prepare          bring the chain to the point where the light node can
#                      register and STOP: claim the leaves, register the three
#                      full storage nodes 4, 5, 6, pump until segment 1 is
#                      published, then stop all 7 nodes and print the path to
#                      copy. Nothing of the light node is made.
#   --resume DIR       run from DIR (a copy of the prepared $BASE_DIR, or that
#                      directory itself): the 7 nodes are started again and
#                      the steps run. The preparation is not repeated.
#   --steps 1,2,5      run only these steps (after --resume of a directory in
#                      which the earlier steps already left their state: the
#                      light node's folder is $BASE_DIR/light1).
#   --production       the chain has E = 720 (P = 17 280): ONLY steps 1 to 4
#                      are in reach, and step 3 and 4 need segment 1 and 2 of
#                      17 280 blocks each (publication at 18 720 and 36 000);
#                      steps 5 to 14 are NOT RUN and are printed as
#                      [MISSING COVERAGE] (exit 99, never a pass).
#   no flag            prepare + resume in one go on the active bring-up.
#   The copy for --resume must be taken with the nodes stopped (--prepare stops
#   them). nodus.json embeds $BASE_DIR (network_file): a copy at another path
#   gets that one line rewritten by stagef_write_nodus_json, which needs the
#   same STAGEF_STATE_SYNC / STAGEF_SNAPSHOT_* / STAGEF_ADDR_HISTORY_INDEX
#   exported as at bring-up.
#
# WHAT EACH STEP PROVES  (how it can pass falsely: see HOW IT CAN LIE)
#   1  `check` says reachable (exit 0); with the listener on another address than
#      the one the checkers dial it says not reachable (exit 3); `consent` signs
#      only when reachable (consent file: the eight lines of the container);
#      after the registration `consent` says "already registered" (exit 5) and
#      writes nothing.
#   2  the light node is a member of the frozen set (7/7); `status` counts and
#      the files in <dir>/segments equal the WITNESS's hold list for its key
#      (v2_storage_assign, the rule of nodus_witness_storage_member_ks:
#      union of the rows current at H and at H - E), at two boundaries.
#   3  segment 1, published BEFORE the registration, is downloaded; its
#      seg-1.dat / .idx / .ok are byte-equal to a full node's.
#   4  segment 2 is built from FRESH blocks: its seg-2.ok exists while the chain
#      tip is still below the publication height (no other source can supply a
#      file whose root is not published); byte-equal to a full node's; its bit in
#      the reports of its first epoch is set by a >2/3 majority of the seats.
#      LS_FRESH_SEGMENT=3 watches the next segment instead (a run that goes on
#      from a later height, before 3*P).
#   5  settlement: the owner's accrual rose by EXACTLY floor(budget * w / W)
#      (budget = pool 1 >> 16, w = P * held_union of the light node, W the sum
#      over the set members not in grace, all read from committed rows and
#      computed here), the same on 7 of 7 nodes.
#   6  node 6, wiped and state-synced (empty block store below S), fetches its
#      assigned old segments over 0x73 while it cannot connect to the other two
#      holders: every piece comes from the light node (node 6's log names the
#      giver, the light node's sockets sent the bytes), byte-equal files.
#   7  node 7 (a validator, not yet a storage member, and one of the nodes the
#      light node asks) stops and leaves the validator set (Rule N, three epochs);
#      the state proof of the first epoch with node 7 switched off still comes in
#      time (storage.log, and the light node is OK in all reports of that epoch),
#      and the light node goes on after the change of the set.
#   8  restarts: (b) stopped while a span of fresh blocks is being written
#      (numbers: records before the stop and after the start; the file must
#      not be thrown away), (d) SIGKILL (the number of its address record goes on), (e) all seven nodes stopped and
#      started while it runs, (f) started while NO node runs, from a folder
#      with a stored header. (a) interrupting a download of an assigned file is
#      step 15, (c) a segment build is step 18.
#   9  (only with --steps 9) a file taken away by the placement: node 7 joins and
#      the light node loses a file. It stays on the disk while it is among the 7
#      newest complete files (NODUS_SPAN_RETAIN_PERIODS, nodus_span_fill.h) and is
#      deleted once it is not; every file that is assigned or among the 7 newest
#      stays. Needs the segment 7 periods after the lost one (from a chain with
#      segment 2 lost: height 3240).
#  10  node 2 serves altered `dnac_storage_rows` of table 5 (fault build):
#      nothing is deleted, the light node goes on.
#  11  every node's connection to the listener is refused while it runs
#      (node<N>/blocked_addr, tools/stagef_src_ip.c): `port closed` and since when in the
#      status file, and open again.
#  12  stopped for three epochs it is skipped (fail_streak 3); started again it
#      says "skipped" and keeps every file.
#  13  exit by the owner: the old hold list is served for one epoch and nothing
#      after; after the release a new consent is signed (exit 0).
#  14  `nodus-light run` (no storage role) on the same cluster verifies blocks.
#  15  (only with --steps 15, inside tools/light_storage_netns.sh) the light node
#      loses segment 1 and downloads it again over a link with a round trip of
#      0, 50, 100, 200 ms (LS_RTTS): time per block; SIGKILL in the middle: the
#      partial file is kept; epoch boundaries pass during a slow download
#      (LS_RTT_LONG): it goes on and never shrinks. Not shown: the grace of a
#      newly assigned file (the node held this one before).
#  16  (only with --steps 16, a build with the payment condition of plan 5.8)
#      node 7 joins as a fifth storage member, so that a file has somewhere to go.
#      Every validator is refused at the light node's port while the light node's
#      own connections stay up. In each of three epochs: its bit is 0 in every
#      report, the validators' logs say "probe OK but bit 0 ... its dials failed"
#      (the probe was good, the port alone decides), pool 1 falls by exactly the
#      other members' shares, fail_streak goes 1, 2, 3. At H + 4E its files are
#      taken away and one goes to a member that did not have it (that one gets
#      the grace of plan 5.8 and builds the file). The port opens again after
#      epoch H + 4E: skipped until the counter passes from 14 to 0 (H + 16E),
#      placed again, grace_until = H + 16E + one epoch per old file, nothing paid
#      in grace, then paid its exact share. Every file stays on its disk.
#  17  (only with --steps 17, the same build) validators 1, 2, 3 cannot dial any
#      storage member in epoch H: no member is OK (pool 1 does not move,
#      fail_streak 1 for all, 7/7); the epoch before and the epoch after pay
#      every member its exact share and the counters are 0 again.
#  20  (only with --steps 20, the tree's own build, NODUS_STPAY_REQUIRED 0: the node
#      release that comes before the payment release) every validator is refused at
#      the light node's port for two epochs: the validators log "probe OK, bit 1 (the
#      dial is only measured) ... its dials failed", every report still carries 1,
#      every member is paid its exact share and fail_streak stays 0; the light node's
#      own status says closed, and open once the port is open again.
#  21  (only with --steps 21, on a chain in which the light node is a member) one
#      state proof per epoch: over three epochs with a block every few seconds and
#      over one boundary without any transaction (a block a minute, so about 15
#      minutes) storage.log says exactly one proof because of the new epoch, at most
#      one more for another reason, and at most three looks for a header per epoch;
#      the light node is OK in ALL the reports of the epoch that began on the idle
#      chain (the validators whose slot comes first probe at tip H + 2 and wait ten
#      seconds, so the proof must be taken within seconds of block H, not a minute
#      later);
#      block_ms in the status file is measured. It does not measure the seconds
#      between block H + 2 and the proof: it shows that no probe of the epoch
#      was lost for want of a context.
#  18  (only with --steps 18) SIGKILL while a segment is being built from fresh
#      blocks (its seg-k.dat.tmp is growing): the partial file is kept and never
#      shrinks after the restart, the segment is ready before its publication,
#      byte-equal to a full node's, and the node is OK in its first epoch.
#  19  (only with --steps 19) the last epoch after the exit: node 7 joins, the one
#      full member that does not hold a file of the light node is wiped and
#      state-synced (it has no old blocks); every other full node then answers
#      "not held"; the owner takes the light node out; at the next boundary that
#      member is given the file and gets every piece from the light node, which is
#      no member any more; an epoch later it says that it does nothing (state 10)
#      and its files stay. That it refuses every request in state 10 is
#      test_light_storage_host's (the table of what each state serves).
#  THE STORAGE-OFFLINE RULE, steps 22 to 29 (plan docs/plans/approved/2026-12-25-
#  storage-offline.md 8.2, build conditions docs/plans/2026-12-25-storage-offline-
#  build-conditions.md 2 and 3 "Package 6"). By name only (--steps), at E = 15,
#  voting window 45, grace waits 15 / 15, a chain born at generation 8; the limit L
#  is 4, voted in step 22. Every step ends with identical state_root and block id on
#  7 of 7 nodes. THE LEDGER: in every one of these steps the script follows the
#  settlement of each epoch H, captured from committed rows in the second half of the
#  next epoch (the reports are pruned at H + 2E) and compared with the table of build
#  conditions 2, which tools/storage_offline_model.py holds (its own body, not the
#  node's function; `selftest` checks it against hand-written rows): verdict from the
#  committed report bits and the seat powers (own seat left out), weight, W summed
#  behind the verdicts, the share of every member, pool 1 falls by exactly their sum
#  (on paydays too), the counter of every member after the settlement, and, when B is
#  no payday, what the chain credited: the light node's owner has only its share; a
#  member that is a validator too has the reward of its seat beside it, which is read
#  from the seats that are no storage member (all equal, else not compared; a node the
#  step stopped or wiped is not compared). The info line of each epoch counts the
#  compared incomes. The rule used for epoch H
#  is the one in effect AT H (rows of setting 28 read from chain_config_history, L = 0
#  = the old rule), so the epochs settled across A use the old rule. A pool of 0, a
#  settlement in which nobody is OK where a step needs one, or an empty set fails the
#  step. Steps that need a fact the run did not produce print [MISSING COVERAGE].
#  22  the switch. Needs a chain on which steps 1 to 3 have run (the light node is
#      registered, running and holds segment 1; the `after4` copy of a --prepare
#      chain is such a chain: about 790 blocks) and LS_OLD_SERVER = the nodus-server of
#      the previous release (same DNAC_* flags; it must not carry the string
#      "the STORAGE_FAIL_LIMIT history is unreadable", the new one must), run on node
#      LS_OLD_NODE (default 2; not 1, 3, 4 to 7). Node 7 joins as the fifth storage
#      member (so that a file has somewhere to go). Node 1 proposes setting 28 = 4,
#      effective A (A mod E = E - 3, so that A - 2 .. A lie in a quiet part of the
#      epoch); nodes 1, 3, 4, 5, 6, 7 vote yes (6 of 7: this passes under the chain-
#      rule class AND under the settings class, so step 22 does not tell the two
#      classes apart; step 28 does). The row (28, A, 4) is equal on 7/7, the count
#      block T included; the old node and the six new ones agree on the full root and
#      block id of EVERY height from before the proposal to A - 2 (one digest of the
#      whole range per node). THE HEIGHT OF ADMISSION: the chain is left idle (the
#      script pumps to A - 8, then waits for the idle blocks with a no-progress
#      bound) and `nodus-cli governance propose` for setting 28 (value 6, effective
#      EP) is sent twice, with the tip read before and after each send: at tip
#      exactly A - 2 the node must refuse (28 is not defined at the block that would
#      carry it, A - 1; its row has used the single use up); the refusal is told
#      apart from a check of nodus-cli itself by `envelope built:` in the output
#      (nodus-cli printed it only after all its own checks) followed by
#      `dnac_spend RPC failed` (the node's answer), with no `accepted:` line; no
#      proposal row may exist on 7/7 at A - 2 and A - 1; at tip exactly A - 1 the same
#      proposal (same value, same EP) must be accepted and land in a block >= A. A
#      tip that moved between the two reads, or was not the wanted height, is a FAIL
#      ("the check shows nothing"), never a retry. The old node stops before A - 1
#      (its stored tip stays A - 2 while the six advance, `UPDATE REQUIRED ...
#      parameter id 28 (effective A)` in its log) and is restarted on the new program
#      before the second missed boundary (Rule N would retire it), without a wipe; 7/7
#      agree again. Across A and B1 (the first boundary >= A) the ledger checks the
#      epochs settled at B1 and B1 + E (old rule, they were frozen before A) and the
#      epoch B1 (new rule). The probe proposal stays OPEN (nobody votes it; it is
#      rejected at A + 45 for lack of votes) and is carried in the saved state.
#      Leaves the chain "switched": the light node and all seven nodes are stopped when
#      the script exits (tip about B1 + 2E), `$BASE_DIR/ls_switched` = A|B1|L|tip|EP;
#      COPY $BASE_DIR THEN; steps 23 to 29 start from a copy (--resume COPY --steps N).
#      About 330 blocks from `after4` (about 25 min at 4.7 s a block, plus about 5 min
#      of idle blocks at 60 s).
#  23  the light node off for two epochs (stopped at H0 + 1, started at H0 + 2E + 1):
#      its counter stays below L (the old rule's 3 would have skipped it), no file of
#      its assignment moves, every file stays on its disk, and in the first whole
#      epoch afterwards (H0 + 3E) its verdict is OK and it is paid exactly its share
#      (ledger), counter 0. Needs "switched". About 90 blocks.
#  24  the light node off until it is skipped: from the first epoch it failed (H_f,
#      read from the ledger) its counter climbs 1..L and its files move at B = H_f +
#      (L + 1)E and not before (rows of v2_storage_assign: closed at B only); with
#      five members and R = 4 the four eligible members hold every file, so the
#      holders of each of its files after B are computed in the script from the
#      members of set(B) with counter < L; the member that takes a file over has
#      grace_until = B + n_new * E (n_new counted from the assign rows), is asked in
#      its grace and, once it has the file, is paid its exact share (ledger: an epoch
#      with in_grace 1, verdict OK, paid > 0 is REQUIRED, else [MISSING COVERAGE]: with
#      one file taken over the grace is the single epoch B and the download may not
#      have been quicker than the first question). Needs "switched". About 140
#      blocks. Leaves the chain "skipped": light node off, counter between L and L +
#      10, nodes stopped at exit; `$BASE_DIR/ls_skipped`; steps 25 and 26 start from a
#      copy of it.
#  25  on again (from "skipped"): the light node is started with its files on the disk.
#      It gets no file before it has been seen; its counter goes on by 1 at every
#      settled epoch seen or not up to L + 11 (ledger), the epoch with the counter at
#      L + 11 and an OK presence answer resets it to 0 (the epoch that brings it to L +
#      11 does not), it gets its place back at B_r = that epoch + 2E (rows of
#      set(B_r) and v2_storage_assign), grace_until = B_r + n_new * E, and it is paid
#      its exact share in its grace (an epoch with in_grace 1, OK, paid > 0). About
#      (L + 12 - counter) * 15 + 75 blocks, 150 to 250.
#  26  the same return with its files moved away on disk (`segments` renamed) and every
#      node answering a segment fetch "not held" (node<N>/fetch_not_held, fault build:
#      -DQGP_FAULT_INJECT=ON; else [MISSING COVERAGE]), so it cannot fetch them back:
#      in its grace its verdict is NOT OK, it is unpaid and out of W, its counter
#      (0 after the return) STAYS 0 (the branch "0 stays 0"; the branch "above 0 goes
#      on" is step 29's), the other members are paid floor(budget * w / W) with W
#      WITHOUT its weight (ledger), and that total differs from the total with its
#      weight counted (else the check proves nothing and the step fails). Same size as
#      25.
#  27  one node (6) wiped and restored by state sync across B1 (the newest snapshot S
#      must satisfy S - 2E <= B1 <= S, else [MISSING COVERAGE]: start the step within
#      2E of B1, i.e. right after resuming "switched"), one node (5) wiped and
#      replayed from the first block (no state sync); then the full root and block id of
#      every height above S are equal on 7/7, node 5's from height 1 on equal to node
#      1's, and the storage rows (current assignment, registry rows, the frozen sets
#      and member rows of the last two boundaries, published segments) are equal on 7/7
#      (the from_h column of the assignment is not compared: a restored node's
#      differs by design). About 100 blocks plus the restore and the replay.
#  28  later votes after A, from "switched": (a) the proposal left open by step 22 is
#      not passed; (b) a second vote on setting 28 (value 7, node 3 proposes) passes
#      with more yes than no and BELOW two thirds of (yes + no + veto): the voters are
#      chosen in the script from the real seat powers (governance status) and the
#      fraction is computed there with integers, strictly between 1/2 and 2/3, the
#      step fails otherwise; the counted power at the tally block that `governance
#      status` prints is read and the same fraction is computed from it; the row is
#      equal on 7/7 and the rule in effect at the effective height is 7 (a raise);
#      (c) a third vote (value 5, node 4) the same way: a lowering; (d) a value
#      outside 3..72 (2 and 73): NOT THE CHAIN'S VERDICT: nodus-cli refuses to send it
#      (nodus-cli.c STORAGE_FAIL_LIMIT check); the step compares that refusal's text
#      and shows that no proposal row exists on 7/7; the chain's own refusal is
#      test_gov_vote's. Full roots equal on 7/7 over every height of each vote. About
#      230 blocks.
#  29  two members off a few epochs apart, from "switched": the light node is stopped
#      at H0 - 3; the first epoch it fails (H_f, from the ledger) decides B = H_f +
#      (L + 1)E, the boundary at which its files move; a full member X2 that lacks at
#      least one of its files is stopped just after B - E and started again before B +
#      E (one missed boundary: more and Rule N retires its validator seat, which a node
#      that is skipped after L = 4 epochs always hits), so it is off when it takes the
#      light node's files over at B; ledger: its counters and shares for every epoch,
#      the epoch B - E (hold, not in grace: counter 0 -> 1) and the epoch B (in grace,
#      not OK, old counter 1: it goes on to 2, "above 0 goes on in grace" — if the
#      first epoch was OK the branch that ran is "0 stays 0" and the step prints
#      [MISSING COVERAGE]); the move of the light node's files at B; X2's grace_until =
#      B + n_new * E. That X2 itself is moved away (skipped after L epochs) is NOT
#      shown: see HOW IT CAN LIE. About 150 blocks.
#  SAVED STATES AND WHAT THE CALLER SEPARATES. steps 23, 27, 28, 29 start from a copy of
#  "switched", 25 and 26 from a copy of "skipped", 24 from "switched". Copies may run
#  side by side only if each runs inside tools/light_storage_netns.sh (its own
#  network namespace: the ports 14000+, 127.0.0.x and 203.0.113.x) with its own
#  STAGEF_POINTER (the pointer file is /tmp/stagef_current otherwise) and its own
#  BASE_DIR (the copy). Nothing else under /tmp is shared: BASE_DIR is the copy. A
#  nodus-light/nodus-server/nodus-cli of one build is shared read-only. The script
#  stops everything it started (the light node by the pid it wrote, checked against
#  /proc/<pid>/cmdline; the nodes by their executable, the old one too) when it
#  exits, also after a [FAIL].
#  END full state_root and block id identical on 7/7 at one height; the pass
#      line names E, P, BPY, birth generation, copies R, the number of members.
#
# PARAMETERS. E = 15, P = 24 E = 360, BPY 20, birth generation 8, R = 4 (the
# no-row default, nodus_witness_chain_config.c:556-558; no vote is needed: a
# chain born at generation 8 has every switch row at height 0). Members: the
# light node, 4, 5, 6 at first, then 7, 1, 2 in step 9 (7 at most), 7 in step 16. Ports: the
# seven nodes use 14000-14064; the light node listens on 14500 (own address
# 127.0.0.2), with STAGEF_PUBLIC_IPS=1 on 4004 of every address, as in
# production (own address 203.0.113.2, which it learns from the checkers);
# nothing else is opened. Everything lives under
# $BASE_DIR (the light node in $BASE_DIR/light1, its run.out / storage.log).
#
# BUILD FLAGS (nodus-server AND nodus-cli AND nodus-light from ONE tree)
#   short epoch: -DDNAC_EPOCH_LENGTH=15 -DDNAC_BLOCKS_PER_YEAR=20
#     -DDNAC_CHAIN_CONFIG_GRACE_SAFETY_BLOCKS=15
#     -DDNAC_CHAIN_CONFIG_GRACE_ERGONOMIC_BLOCKS=15 -DDNAC_GOV_WINDOW_BLOCKS=45
#   the proof service needs no flag: it is ON in the default build since 0.27.2
#     (NODUS_STATE_PROOF_PRODUCTION_ENABLED, nodus_witness_state_proof.h;
#     `nodus.json` has no key for it). `read_service_readers` is a different
#     service, default 4, which the rows method rides on
#     (nodus_witness_read_svc.h, nodus_node_config.c)
#   -DQGP_FAULT_INJECT=ON (Debug) for step 10 only (NODUS_FAULT_STORAGE_ROWS_FLIP,
#     nodus_witness_handlers.c); without it step 10 prints [MISSING COVERAGE].
#   Steps 16 and 17 need a nodus-server that carries the payment condition
#     (nodus_witness_storage_reporter.h: -DNODUS_STPAY_REQUIRED=1 beside the
#     DNAC_* flags; 0 in the tree until the payment release); with another binary
#     they print [MISSING COVERAGE].
#   nodus-light is built from the same tree with the same DNAC_* flags
#   (the light program compiles E: `p.epoch_length = DNAC_EPOCH_LENGTH`).
# ENVIRONMENT, exported BEFORE stagef_up_v2.sh:
#   STAGEF_BIRTH_GENERATION=8  STAGEF_EPOCH_LENGTH=15  STAGEF_BLOCKS_PER_YEAR=20
#   STAGEF_CC_GRACE_SAFETY=15 STAGEF_CC_GRACE_ERGONOMIC=15
#   STAGEF_TREASURY_POOL1_RAW=1000000000000000   (pool 1 funded: no pay without)
#   STAGEF_STATE_SYNC=1                          (step 6: the nodes serve snapshots)
#   STAGEF_PUBLIC_IPS=1                          (instead of STAGEF_DISTINCT_IPS: each node
#     on 203.0.113.(10+N) and addr_book_strict on; --resume only, see below)
#   STAGEF_DISTINCT_IPS=1                        (each node on 127.0.0.(10+N); may be
#     set only for --resume, the preparation runs without it too)
#   STAGEF_NODUS_BIN STAGEF_NODUSCLI_BIN         (the build above);
#   STAGEF_NODUSLIGHT_BIN (default nodus/build/nodus-light)
# Tools: sqlite3 xxd openssl(SHA3-512) ss python3 cmp cc (tools/stagef_src_ip.c).
#
# WHAT IT LEAVES BEHIND: the chain (nodes 4, 5, 6 + 7, 1, 2 registered storage
# nodes, the light node registered then exited, segments 1..S published, pool 1
# debited), $BASE_DIR/light1 and light_plain, $BASE_DIR/lstest/ (logs of every
# CLI call, the consent files), node 6 wiped and state-synced, node 7 retired.
# Single use: tear down with stagef_down.sh.
#
# HOW IT CAN LIE
#  - E = 15 proves the logic, not 17 280. A segment is 360 blocks.
#  - Step 2 compares the SET of finished files and the COUNT of `files_assigned`
#    (storage.status has counts only, nodus_light_storage_cmd.c:612-631); the
#    list of k the program computed is not printed anywhere, so a wrong k with
#    a right count is caught only through the files that must exist and must not.
#  - Step 4's "fresh" is read from seg-2.ok existing below the publication tip;
#    a program that copied seg-2 from a peer without root would also pass it.
#  - Step 5 trusts the verdict by its effect (accrual rose by exactly the share);
#    a node that is not paid is a FAIL naming "not judged OK or weight 0".
#  - Step 6 makes the light node the only reachable holder by refusing the
#    connections between node 6 and nodes 4, 5; the choice among several holders
#    is test_seg_fetch's.
#  - Steps 16 and 17 close the port by refusing the connect inside the DIALING
#    node (tools/stagef_src_ip.c); no router and no firewall is in the path. At
#    E = 15 an epoch lasts about 70 s: the block counts are the chain's, the
#    hours of the plan are not shown. Voting power is equal on all seven nodes:
#    "three cannot dial" is about these powers, not the live ones.
#  - Step 16 needs the light node to hold a file while there are five members;
#    the placement depends on the keys of the run. Without one it prints
#    [MISSING COVERAGE].
#  - 8b and 18 interrupt a file that exists for seconds at E = 15: when the
#    window is missed the step is [MISSING COVERAGE] (exit 99), never a pass.
#  - Step 19 makes the light node the only source by `fetch_not_held` (fault build)
#    on every other full node; the log of the receiving node names the giver.
#  - A false [FAIL] "the pump stopped ... 3 fault", "Auth FAILED": a node of this
#    cluster is ONE program, logins wait while it waits for the disk, and a login
#    is given up after 3 s. A 4 GB copy with a forced write (`sync -f`) on the same
#    disk held all seven nodes for up to 4.95 s (measured 2026-12-25): copy
#    chains before the run, not beside it.
#  - Distinct addresses are addresses of one machine: no NAT, no router. With
#    STAGEF_DISTINCT_IPS=1 addr_book_strict is off (loopback is not routable);
#    every other filter of port 4004 is the production one. With
#    STAGEF_PUBLIC_IPS=1 (in tools/light_storage_netns.sh) it is on too: only
#    that run shows that the port check works on the live network.
#  - Steps 22 to 29, build flags: nodus-server, nodus-cli and nodus-light of ONE tree
#    with the short-epoch flags above PLUS -DDNAC_GOV_WINDOW_BLOCKS=45 (the voting
#    window; the script reads it from the CLI's usage text and prints
#    [MISSING COVERAGE] with another one); step 26 also -DQGP_FAULT_INJECT=ON
#    (NODUS_FAULT_STFETCH_NOT_HELD). Environment: LS_OLD_SERVER (step 22: the
#    previous release's nodus-server, same DNAC_* flags), LS_OLD_NODE (default 2),
#    STAGEF_POINTER (one per copy), the others as above.
#  - The ledger trusts the committed report bits as the evidence of the validators
#    and the seat powers of `governance status` (the committee at the tip, taken as
#    the snapshot of every epoch in the step: no seat is added or retired inside a
#    step, which is why step 29 keeps X2 below two missed boundaries); equal powers
#    are NOT assumed, but the model's own seat of a full member is the seat whose
#    fingerprint starts like its own (the owner-OR-key exclusion is only the key
#    half: a full node's owner is its own key here).
#  - The settlement is compared with the table for the members of set(H) only and the
#    owner accrual only for the light node (a full node's owner also earns validator
#    rewards in v2_reward_accrual); the pool fall covers every member.
#  - Step 22: all-yes passes the first vote under either class; the admission probe
#    shows that a proposal at tip A - 2 is refused and at A - 1 accepted, NOT the
#    reason of the refusal (single use; the same proposal accepted one block later is
#    the control that it was the height); a node that read the height one block
#    late would accept at A - 2 and fail the step.
#  - Step 24 and 25 on a chain in which the keys of the run give the light node no
#    file, or no other member lacks one, print [MISSING COVERAGE].
#  - A member that is switched off long enough to be skipped (L = 4 epochs) is a full
#    node retired by Rule N after two missed boundaries, so the harness cannot show a
#    SECOND full member being moved away by its own counter; the unit tests do.
#  - Epochs are E = 15 blocks of about 70 s: the block counts are the chain's, the hours
#    of the plan are not shown; L = 4 proves the logic, not L = 24.
# ESTIMATE (block counts, NOT measured; pumped chain ~4.7 s a block, JUDGMENT
# from README "timeout_commit 4 s"): prepare ~395 blocks ~ 0.5 h; steps 1-8 up to
# segment 2 published (750) ~ 0.5 h; steps 5-7, 10-12 to ~1250 ~ 1.2 h; step 9
# needs LS_STEP9_SEGMENTS=10 published: 390 + 9*360 = 3630 + 2E ~ 4.3 h; step
# 13 ~ 0.2 h; in all ~ 5-6 h. --production: 18 720 blocks for step 3 alone.
# From a chain with segments 1 and 2: step 16 ~ 26 epochs, step 17 ~ 6 epochs; they
# do not depend on each other and may run on two copies, each in a network
# namespace of its own (tools/light_storage_netns.sh).
# ════════════════════════════════════════════════════════════════════
set -euo pipefail

MODE=all; RESUME=""; STEPS=""; PRODUCTION=0
usage() {
    echo "usage: $0 [--prepare | --resume DIR] [--steps N,M,...] [--production]" >&2
    exit "${1:-2}"
}
while [ $# -gt 0 ]; do
    case "$1" in
        --prepare)    MODE=prepare ;;
        --resume)     [ $# -ge 2 ] || usage; RESUME="$2"; MODE=resume; shift ;;
        --steps)      [ $# -ge 2 ] || usage; STEPS="$2"; shift ;;
        --production) PRODUCTION=1 ;;
        -h|--help)    usage 0 ;;
        *)            usage ;;
    esac
    shift
done
if [ -n "$RESUME" ]; then
    [ -d "$RESUME" ] || { echo "[FAIL] --resume: $RESUME is not a directory" >&2; exit 1; }
    BASE_DIR="$(cd "$RESUME" && pwd)"; export BASE_DIR
fi
. "$(dirname "$0")/../stagef_env.sh"
S_DIR="$(cd "$(dirname "$0")/.." && pwd)"
stagef_split_skip_if --reason "storage RPCs and the light node were not checked through a split core" \
    $(seq 1 "$STAGEF_COMMITTEE_SIZE")

LIGHT_DUMPS=0
ok()   { echo "[ok] $*"; }
info() { echo "[info] $*"; }
MISSING=""
missing() { MISSING="$MISSING"$'\n'"[MISSING COVERAGE] $*"; echo "[MISSING COVERAGE] $*"; }
dump_light() {
    [ -n "${LDIR:-}" ] && [ -d "$LDIR" ] || return 0
    [ "$LIGHT_DUMPS" = 0 ] || return 0
    LIGHT_DUMPS=1
    echo "--- light node ($LDIR) ---" >&2
    "$LIGHT" storage status --data "$LDIR" --chain-id "$CHAIN_HEX" >&2 2>&1 || true
    cat "$LDIR/storage.status" >&2 2>/dev/null || true
    ls -l "$LDIR/segments" >&2 2>/dev/null || true
    tail -40 "$LDIR/storage.log" >&2 2>/dev/null || true
    tail -5 "$LDIR/run.out" >&2 2>/dev/null || true
    echo "--- end light node ---" >&2
}
die() { dump_light || true; echo "[FAIL] $*" >&2; exit 1; }
skip99() { echo "[SKIP] $*"; exit 99; }

SRV="$STAGEF_NODUS_BIN"; CLI="$STAGEF_NODUSCLI_BIN"
LIGHT="${STAGEF_NODUSLIGHT_BIN:-$STAGEF_REPO_ROOT/nodus/build/nodus-light}"
TOOL="$S_DIR/tools/light_storage_tool.py"
CONF="$BASE_DIR/v2_genesis.conf"
N="$STAGEF_COMMITTEE_SIZE"
LOGD="$BASE_DIR/lstest"; mkdir -p "$LOGD"
LDIR="$BASE_DIR/light1"
LIP=127.0.0.2; LPORT=14500; LIP_WRONG=127.0.0.3; STRICT=()
# every address rule on: a strict checker dials port 4004 only
if stagef_public_ips; then LIP=203.0.113.2; LPORT=4004; LIP_WRONG=203.0.113.3; STRICT=(--strict-addresses); fi
STEP9_SEGMENTS="${LS_STEP9_SEGMENTS:-10}"
SPAN_LOSS_MAX="${LS_SPAN_LOSS_MAX:-0}"
FRESH_K="${LS_FRESH_SEGMENT:-2}"        # step 4 watches this segment being built

# ── gates (rc 99 = a missing prerequisite, named; a skip is never a pass) ──
for pair in "STAGEF_NODUS_BIN=$SRV" "STAGEF_NODUSCLI_BIN=$CLI" "STAGEF_NODUSLIGHT_BIN=$LIGHT"; do
    [ -x "${pair#*=}" ] || skip99 "${pair%%=*} is unset or not executable ('${pair#*=}')"
done
for t in sqlite3 xxd openssl ss python3 cmp; do
    command -v "$t" >/dev/null 2>&1 || skip99 "'$t' is not installed"
done
[ "$(printf 'abc' | openssl dgst -sha3-512 2>/dev/null | awk '{print $NF}')" = \
  "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0" ] \
    || skip99 "this openssl has no working SHA3-512"
[ -n "${BASE_DIR:-}" ] && [ -d "$BASE_DIR" ] || die "no active Stage F run (bring one up with stagef_up_v2.sh)"
[ -f "$CONF" ] || skip99 "no $CONF — this scenario needs a stagef_up_v2.sh bring-up"
[ "$(stagef_birth_generation)" = 8 ] || skip99 "the genesis document names birth_generation $(stagef_birth_generation), not 8 (STAGEF_BIRTH_GENERATION=8 before bring-up)"
E=$(sed -n 's/^epoch_length *= *\([0-9][0-9]*\) *$/\1/p' "$CONF")
case "$E" in 15|720) ;; *) skip99 "the genesis epoch_length is '${E:-?}' (15 or 720 expected)" ;; esac
if [ "$E" = 720 ] && [ "$PRODUCTION" != 1 ]; then skip99 "E = 720: run with --production (steps 1 to 4 only)"; fi
if [ "$E" = 15 ] && [ "$PRODUCTION" = 1 ]; then skip99 "--production needs a chain with E = 720"; fi
P=$(( 24 * E )); DELAY=$(( 2 * E ))
BPY=$(sed -n 's/^blocks_per_year *= *\([0-9][0-9]*\) *$/\1/p' "$CONF" | head -1); BPY="${BPY:-${STAGEF_BLOCKS_PER_YEAR:-6307200}}"
INTERVAL=$(sed -n 's/^payout_interval_epochs *= *\([0-9][0-9]*\) *$/\1/p' "$CONF")
case "$INTERVAL" in ''|*[!0-9]*) die "no payout_interval_epochs in $CONF" ;; esac
stagef_distinct_ips || [ "$MODE" = prepare ] || skip99 "STAGEF_DISTINCT_IPS=1 is needed: the reachability check opens one window per address, seven checkers on 127.0.0.1 cannot answer"
[ "$INTERVAL" -gt 1 ] || skip99 "payout_interval_epochs = $INTERVAL: every boundary is a payday"
CHAIN_HEX=$(tr -d '\n' < "$BASE_DIR/v2_chain_id" | tr 'A-F' 'a-f')
[[ "$CHAIN_HEX" =~ ^[0-9a-f]{64}$ ]] || die "$BASE_DIR/v2_chain_id is not 64 hex characters"
PIN=$(cat "$BASE_DIR/v2_genesis_pin" 2>/dev/null || true)
printf '%s' "$BASE_DIR" > "$STAGEF_POINTER"          # stagef_down.sh finds a resumed copy
"$LIGHT" storage -h 2>&1 | grep -q -- '--local-test' || skip99 "$LIGHT has no \`storage ... --local-test\` (an older nodus-light)"
POOL_UNSET=0

# ── script-local helpers (test_storage_archive.sh's, unless noted) ──
db_of()  { stagef_node_chain_db "$1"; }
tip_of() { stagef_cmt_tip "$(db_of "$1")"; }
node_keys() { echo "$(stagef_node_dir "$1")/identity"; }
fp_lc() { tr 'A-F' 'a-f' < "$1/nodus.fp"; }
node_log() { stagef_node_log "$1"; }
dial_for() { if [ "$2" = "$(node_keys "$1")" ]; then echo $(( $1 % N + 1 )); else echo "$1"; fi; }
sq() { sqlite3 "$(db_of "$1")" "$2" 2>/dev/null || echo ERR; }
q1() { sq 1 "$1"; }
node_up() { [ -n "$(stagef_node_pids "$1")" ]; }

CONSENT_AHEAD=150
STORAGE_BOND_RAW=100000000000000      # 100 000 coins, what a registration locks
CS_EXP=0
claim_leaf() {
    local keys="$1" node="$2" port db fp log h wrc
    port=$(stagef_tcp_port "$(dial_for "$node" "$keys")"); db=$(db_of "$node"); fp=$(cat "$keys/nodus.fp")
    log="$LOGD/claim_$(basename "$keys")_$(basename "$(dirname "$keys")").log"
    "$CLI" -s 127.0.0.1 -p "$port" v2-claim --config "$CONF" --db "$db" --keys "$keys" \
        --submit "127.0.0.1:$port" > "$log" 2>&1 || { cat "$log" >&2; die "v2-claim for $keys was refused"; }
    # the leaf itself, not any coin: a validator already owns small reward coins
    h=$(stagef_cmt_wait_row "$db" "SELECT COUNT(*) FROM utxo_set WHERE owner = '$fp'
           AND token_id = zeroblob(64) AND amount > $STORAGE_BOND_RAW;") && wrc=0 || wrc=$?
    [ "$wrc" = 0 ] || die "the claimed coin of $keys never appeared (rc=$wrc, tip $h)"
    ok "claimed the genesis leaf of $keys (tip $h)"
}
# pump to a height (a pumped chain makes a block in seconds; an idle one in ~60 s)
LG_NEXT=""; LG_LAST=""; LG_CAP=""; LG_BUSY=0       # the ledger of steps 22 to 29 (ticks after every pump)
pump_to() {
    local h rc=0
    h=$(stagef_cmt_pump_to "$(db_of 1)" "$1" 3) || rc=$?
    [ "$rc" = 0 ] || die "the pump stopped at tip $h before $1 (rc $rc: 1 stall, 2 dropped, 3 fault)"
    [ -z "$LG_NEXT" ] || ledger_tick "$(tip_of 1)"
}
# wait_cond DESC MAX_BLOCKS CMD... — pump one block at a time and test CMD. The
# bound is BLOCK DISTANCE since the call (MAX_BLOCKS); the light process must
# still run when CMD needs it (LIGHT_NEEDED=1), else the wait is a FAIL at once.
LIGHT_NEEDED=0
wait_cond() {
    local desc="$1" maxb="$2" t0 t; shift 2
    t0=$(tip_of 1)
    while ! eval "$*"; do
        if [ "$LIGHT_NEEDED" = 1 ] && ! light_alive; then die "$desc: the light node is not running"; fi
        t=$(tip_of 1)
        [ $(( t - t0 )) -lt "$maxb" ] || die "$desc: not met within $maxb blocks (tip $t0 -> $t)"
        pump_to $(( t + 1 ))
        sleep 1
    done
}
wait_tip() { [ "$(tip_of 1)" -ge "$1" ] || pump_to "$1"; }

# ── the light node ───────────────────────────────────────────────────
NODE_ARGS=()
for _n in $(seq 1 "$N"); do
    NODE_ARGS+=(--node "$(stagef_node_ip "$_n"):$(stagef_tcp_port "$_n"):$(fp_lc "$(node_keys "$_n")")")
done
# No --update-every: since the decision 2026-12-25 (one proof per epoch) the light
# node looks for a header and takes a proof by its own rule (a new epoch announced
# by the validators), and that is what runs here.
LOCAL=(--local-test "${STRICT[@]}" --bind "$LIP" --listen "$LPORT" --dial-source "$LIP")
# the production form: it listens on 0.0.0.0 and knows its own address only from
# the port check (with --bind the address is known at start: another way through
# the code, which hid that the number of its address record began again at 1)
if stagef_public_ips; then LOCAL=(--local-test "${STRICT[@]}" --listen "$LPORT" --dial-source "$LIP"); fi
lt()  { local sub="$1"; shift; "$LIGHT" storage "$sub" --data "$LDIR" --chain-id "$CHAIN_HEX" "$@"; }
LRC=0; LOUT=""
lt_rc() {      # lt_rc LOGNAME SUB ARGS... — output to $LOGD/LOGNAME, rc in LRC
    local name="$1"; shift
    LRC=0; "$@" > "$LOGD/$name.out" 2>&1 || LRC=$?
    LOUT=$(cat "$LOGD/$name.out"); printf '%s\n' "$LOUT"
}
light_pid() { cat "$LDIR/run.pid" 2>/dev/null || true; }
# alive = the pid of THIS folder's run.pid exists and its command line names this
# folder: a copy of a saved chain carries the run.pid of the copy it came from, and
# the pid may belong to another run or to an unrelated process by now
light_alive() {
    local p; p=$(light_pid)
    [ -n "$p" ] && kill -0 "$p" 2>/dev/null && grep -qaF -- "$LDIR" "/proc/$p/cmdline" 2>/dev/null
}
start_light() {
    [ -z "$(light_pid)" ] || ! light_alive || die "the light node already runs (pid $(light_pid))"
    # `cd` on its own line: `cd X && prog &` runs prog in a subshell whose pid
    # would be the one written down, and a stop would miss the program
    ( cd "$LDIR" || exit 1
      nohup "$LIGHT" storage run --data "$LDIR" --chain-id "$CHAIN_HEX" \
        "${NODE_ARGS[@]}" "${LOCAL[@]}" >> "$LDIR/run.out" 2>&1 & echo $! > "$LDIR/run.pid" )
    sleep 2
    light_alive || die "the light node ended at start (see run.out)"
}
# stop_light [SIG] — a clean stop is within NLCMD_STOP_MAX_S = 12 s; 20 s here
stop_light() {
    local sig="${1:-TERM}" p i
    p=$(light_pid); [ -n "$p" ] || return 0
    light_alive || { rm -f "${LDIR:?}/run.pid"; return 0; }      # a stale pid is never signalled
    kill -s "$sig" "$p" 2>/dev/null || true
    for i in $(seq 1 40); do kill -0 "$p" 2>/dev/null || return 0; sleep 0.5; done
    die "the light node (pid $p) did not exit within 20 s of SIG$sig (the program's own bound is 12 s)"
}
skv() { sed -n "s/^$1=//p" "$LDIR/storage.status" 2>/dev/null | head -1; }
LFP=""
held_ks() { ls "$LDIR/segments" 2>/dev/null | sed -n 's/^seg-\([0-9][0-9]*\)\.ok$/\1/p' | sort -n; }
max_published() { q1 "SELECT COALESCE(MAX(k),0) FROM v2_storage_segments;"; }

# the witness's hold list of the light node at boundary H (nodus_witness_storage_member_ks,
# nodus_witness_v2_storage.c:1131-1177, rows from st_ks_rows_at :1061-1088)
hold_expected() {
    local H="$1" X=$(( $1 - E )) q
    q="SELECT k FROM v2_storage_assign WHERE node_fp = X'$LFP' AND from_h <= $H AND (to_h IS NULL OR to_h > $H)"
    [ "$H" -gt "$E" ] && q="$q UNION SELECT k FROM v2_storage_assign WHERE node_fp = X'$LFP' AND from_h <= $X AND (to_h IS NULL OR to_h > $X)"
    sq 1 "$q ORDER BY k;"
}
registry_row() {   # NODE FPHEX -> status|exit|fail_streak|grace_until|bond
    sq "$1" "SELECT status||'|'||exit_height||'|'||fail_streak||'|'||grace_until||'|'||bond FROM v2_storage_nodes WHERE node_fp = X'$2';"
}
in_set() { [ "$(sq "$1" "SELECT COUNT(*) FROM v2_storage_set_members WHERE epoch_start = $2 AND node_fp = X'$3';")" = 1 ]; }

# consent + register for a full node (its own key owns it) — test_storage_archive.sh consent_make/st_register
register_node() {
    local n="$1" keys fp port exp f log
    keys=$(node_keys "$n"); fp=$(fp_lc "$keys"); port=$(stagef_tcp_port "$(dial_for "$n" "$keys")")
    exp=$(( $(tip_of 1) + CONSENT_AHEAD )); f="$LOGD/consent_node$n.txt"; log="$LOGD/register_node$n.log"
    "$CLI" -s 127.0.0.1 -p "$(stagef_tcp_port "$(dial_for "$n" "$keys")")" -i "$keys" \
        storage consent --owner "$fp" --expiry "$exp" --out "$f" > "$LOGD/consent_node$n.log" 2>&1 \
        || { cat "$LOGD/consent_node$n.log" >&2; die "node$n's storage consent was refused"; }
    "$CLI" -s 127.0.0.1 -p "$port" storage register --keys "$keys" --consent "$f" \
        --submit "127.0.0.1:$port" > "$log" 2>&1 || { cat "$log" >&2; die "storage register of node$n was refused"; }
    wait_cond "node$n's registry row" 20 'test "$(registry_row 1 "$fp" | cut -d"|" -f1)" = 1'
    ok "node$n registered as a storage node (owner = its own key), row $(registry_row 1 "$fp")"
}
all_nodes_equal() {   # LABEL SQL — identical text on every node
    local a="" n r first=""
    for n in $(seq 1 "$N"); do
        r=$(sq "$n" "$2")
        [ "$r" != ERR ] || die "$1: node$n could not read it"
        if [ -z "$first" ]; then first="$r"; elif [ "$r" != "$first" ]; then die "$1: node$n differs: '$r' vs '$first'"; fi
    done
    printf '%s' "$first"
}

# ═════════════════════════════ PREPARE ═══════════════════════════════
prepare() {
    local n tipx b
    for n in $(seq 1 "$N"); do node_up "$n" || die "node$n is not running — bring up with stagef_up_v2.sh"; done
    [ "$(q1 'SELECT COUNT(*) FROM v2_storage_nodes;')" = 0 ] || die "the storage registry is not empty — needs a fresh bring-up"
    [ "$(q1 'SELECT COUNT(*) FROM v2_storage_segments;')" = 0 ] || die "a segment is already published — needs a fresh bring-up"
    local p1; p1=$(q1 "SELECT balance FROM v2_treasury WHERE pool_id = 1;")
    case "$p1" in ''|*[!0-9]*) die "treasury pool 1 unreadable ('$p1')" ;; esac
    [ "$p1" -ge 131072 ] || skip99 "pool 1 holds $p1 raw: export STAGEF_TREASURY_POOL1_RAW=1000000000000000 before bring-up"
    [ -d "$BASE_DIR/v2user/identity" ] || die "no $BASE_DIR/v2user (the owner of the light node)"
    stagef_cmt_pump_ready "$(db_of 1)" || die "the pump is not available"
    ok "gates: birth generation 8, E=$E, P=$P, pool 1 = $p1 raw, no storage registry, pump ready"
    claim_leaf "$BASE_DIR/v2user/identity" 1
    for n in 4 5 6; do claim_leaf "$(node_keys $n)" "$n"; done
    for n in 4 5 6; do register_node "$n"; done
    tipx=$(( P + DELAY + 5 * E ))
    info "pumping to $tipx (segment 1 is published at the first boundary >= $(( P + DELAY )))"
    pump_to "$tipx"
    wait_cond "segment 1 published" 5 'test "$(max_published)" -ge 1'
    b=$(q1 "SELECT published_height FROM v2_storage_segments WHERE k = 1;")
    [ "$(( b % E ))" = 0 ] && [ "$b" -ge $(( P + DELAY )) ] || die "segment 1 published at $b (expected a boundary >= $(( P + DELAY )))"
    all_nodes_equal "segment 1 row" "SELECT k||'|'||lower(hex(root))||'|'||published_height FROM v2_storage_segments;" >/dev/null
    ok "segment 1 published at $b, identical on 7/7; members: $(q1 'SELECT COUNT(*) FROM v2_storage_nodes WHERE status = 1;')"
    for n in $(seq 1 "$N"); do
        [ -s "$(stagef_node_dir "$n")/data/segments/seg-1.ok" ] || [ "$n" -lt 4 ] || [ "$n" -gt 6 ] || \
            wait_cond "node$n's seg-1.ok" 10 test -s "$(stagef_node_dir "$n")/data/segments/seg-1.ok"
    done
    echo "$tipx|$E|$P" > "$BASE_DIR/ls_prepared"
}
stop_all_nodes() {
    local n rc
    for n in $(seq 1 "$N"); do
        rc=0; stagef_stop_node "$n" TERM || rc=$?
        [ "$rc" = 0 ] || [ "$rc" = 1 ] || die "stopping node$n failed (rc $rc)"
    done
}
start_all_nodes() {
    local n
    for n in $(seq 1 "$N"); do
        node_up "$n" || stagef_spawn_node "$n" || die "node$n did not come up"
    done
}

# ═════════════════════════════ STEPS ═════════════════════════════════
OWNER_KEYS="$BASE_DIR/v2user/identity"
want() { [ -z "$STEPS" ] || [[ ",$STEPS," == *",$1,"* ]]; }
STEPS_RUN=""

step1() {
    STEPS_RUN="$STEPS_RUN 1"
    mkdir -p "$LDIR"
    lt_rc init lt init >/dev/null; [ "$LRC" = 0 ] || die "init exited $LRC"
    LFP=$(printf '%s' "$LOUT" | sed -n 's/^Its key fingerprint: \([0-9a-f]\{128\}\)$/\1/p' | head -1)
    [ "${#LFP}" = 128 ] || die "init printed no key fingerprint"
    echo "$LFP" > "$LDIR/fp.txt"
    ok "1: init: node key ${LFP:0:16}.."
    # blocked listener: the checkers dial the address they SAW (the dial source .2) but the
    # listener is on .3 — nobody answers there (no root needed)
    lt_rc check_blocked lt check "${NODE_ARGS[@]}" --local-test "${STRICT[@]}" --bind "$LIP_WRONG" --listen "$LPORT" \
        --dial-source "$LIP"
    [ "$LRC" = 3 ] || die "1: check with the listener on the wrong address exited $LRC, expected 3 (not reachable)"
    ok "1: check with a blocked listener: exit 3, \"cannot be reached\""
    sleep 62                                   # a checker answers a stranger once in 60 s
    lt_rc check lt check "${NODE_ARGS[@]}" "${LOCAL[@]}"
    [ "$LRC" = 0 ] || die "1: check exited $LRC, expected 0 (reachable)"
    ok "1: check: exit 0, reachable"
    # consent: needs the check again (a minute apart)
    local exp code f="$LOGD/consent_light.txt" ofp
    ofp=$(cat "$OWNER_KEYS/nodus.fp" | tr 'A-F' 'a-f')
    exp=$(( $(tip_of 1) + CONSENT_AHEAD ))
    code="nodus-consent-v1:storage:$ofp:$exp:$CHAIN_HEX"
    sleep 62
    lt_rc consent lt consent "$code" --yes --out "$f" "${NODE_ARGS[@]}" "${LOCAL[@]}"
    [ "$LRC" = 0 ] && [ -s "$f" ] || die "1: consent exited $LRC / no file (see $LOGD/consent.out)"
    local pkhex; pkhex=$(xxd -p "$LDIR/identity/nodus.pk" | tr -d '\n'); local zero; zero=$(printf '%0128d' 0)
    local -a L=(); mapfile -t L < "$f"
    [ "${#L[@]}" = 8 ] && [ "${L[0]}" = "nodus-valbind-consent v1" ] && [ "${L[1]}" = "op 3" ] \
        && [ "${L[2]}" = "chain_id $CHAIN_HEX" ] && [ "${L[3]}" = "subject $zero" ] \
        && [ "${L[4]}" = "owner $ofp" ] && [ "${L[5]}" = "consensus_pk $pkhex" ] \
        && [ "${L[6]}" = "expiry $exp" ] && [[ "${L[7]}" =~ ^sig\ [0-9a-f]{9254}$ ]] \
        || die "1: the consent file is not the eight-line container for op 3 / this chain / this owner / this key / this expiry"
    ok "1: consent signed after a reachable check; file = the container (op 3, owner ${ofp:0:16}.., expiry $exp)"
    local port; port=$(stagef_tcp_port 1)
    "$CLI" -s 127.0.0.1 -p "$port" storage register --keys "$OWNER_KEYS" --consent "$f" \
        --submit "127.0.0.1:$port" > "$LOGD/register_light.log" 2>&1 \
        || { cat "$LOGD/register_light.log" >&2; die "1: storage register of the light node was refused"; }
    wait_cond "the light node's registry row" 20 'test "$(registry_row 1 "$LFP" | cut -d"|" -f1)" = 1'
    REG_H=$(q1 "SELECT registered_height FROM v2_storage_nodes WHERE node_fp = X'$LFP';")
    ok "1: registered at height $REG_H: row $(registry_row 1 "$LFP")"
    sleep 62
    lt_rc consent2 lt consent "$code" --yes --out "$LOGD/consent_light2.txt" "${NODE_ARGS[@]}" "${LOCAL[@]}"
    [ "$LRC" = 5 ] || die "1: consent after the registration exited $LRC, expected 5 (already registered)"
    grep -q 'already registered' "$LOGD/consent2.out" || die "1: the answer does not say 'already registered'"
    [ ! -e "$LOGD/consent_light2.txt" ] || die "1: consent signed a second time (file written)"
    ok "1: consent after the registration: exit 5, \"already registered\", nothing signed"
    [ "$(max_published)" -ge 1 ] && [ "$(q1 "SELECT published_height FROM v2_storage_segments WHERE k = 1;")" -lt "$REG_H" ] \
        || die "1: segment 1 was not published before the registration (step 3's premise)"
}

FIRST_H=""
light_ready() {   # the status file is fresh, no network trouble, a verified block exists
    [ -s "$LDIR/storage.status" ] && [ "$(skv last_block)" -gt 0 ] 2>/dev/null
}
expected_matches() {      # status counts and files = witness hold list at the light node's own H
    local lb H exp held n_exp extra k newest
    lb=$(skv last_block); [ -n "$lb" ] && [ "$lb" -gt 0 ] || return 1
    H=$(( lb / E * E )); [ "$H" -gt 0 ] || return 1
    [ "$(( $(tip_of 1) / E * E ))" = "$H" ] || return 1       # the light node is in the chain's epoch
    in_set 1 "$H" "$LFP" || return 1
    exp=$(hold_expected "$H"); n_exp=$(printf '%s\n' "$exp" | grep -c . || true)
    [ "$(skv files_assigned)" = "$n_exp" ] || return 1
    held=$(held_ks)
    for k in $exp; do printf '%s\n' "$held" | grep -qx "$k" || return 1; done
    newest=$(max_published)
    for k in $held; do
        printf '%s\n' "$exp" | grep -qx "$k" || [ "$k" -gt $(( newest - 7 )) ] || return 1
    done
    CMP_H="$H"; CMP_EXP="$exp"
    return 0
}
step2() {
    STEPS_RUN="$STEPS_RUN 2"
    LIGHT_NEEDED=1
    local nb h1 h2 s1
    nb=$(( ($(tip_of 1) / E + 1) * E )); wait_tip $(( nb + 2 ))
    wait_cond "the light node a member of a frozen set" $(( 3 * E )) 'in_set 1 "$(( $(tip_of 1) / E * E ))" "$LFP"'
    h1=$(( $(tip_of 1) / E * E ))
    all_nodes_equal "set(H)" "SELECT group_concat(lower(hex(node_fp))) FROM (SELECT node_fp FROM v2_storage_set_members WHERE epoch_start = $h1 ORDER BY node_fp);" >/dev/null
    ok "2: the light node is in the frozen set of $h1 (7/7 identical members: $(q1 "SELECT COUNT(*) FROM v2_storage_set_members WHERE epoch_start = $h1;"))"
    wait_cond "status counts and files = the witness's hold list" $(( 4 * E )) expected_matches
    s1="$CMP_H"
    ok "2: boundary $s1: files_assigned = $(skv files_assigned) = the witness's list [$(echo $CMP_EXP)]; finished files [$(echo $(held_ks))]"
    # a second, later boundary
    wait_tip $(( s1 + 2 * E + 2 ))
    wait_cond "the same at a later boundary" $(( 4 * E )) expected_matches
    h2="$CMP_H"
    [ "$h2" -gt "$s1" ] || die "2: the second comparison is at the same boundary $h2"
    ok "2: boundary $h2: the same equality (the two boundaries $s1 and $h2; lists $( [ "$(hold_expected "$s1")" = "$(hold_expected "$h2")" ] && echo equal || echo different))"
}

cmp_file() {   # LIGHT_FILE OTHER_FILE
    [ -s "$1" ] && [ -s "$2" ] && cmp -s "$1" "$2"
}
full_node_with() {   # k -> a node of 4 5 6 holding seg-k.ok
    local n
    for n in 4 5 6 7 1 2; do [ -s "$(stagef_node_dir $n)/data/segments/seg-$1.ok" ] && { echo "$n"; return 0; }; done
    return 1
}
seg_equal() {   # k
    local k="$1" n ext
    n=$(full_node_with "$k") || return 1
    for ext in dat idx ok; do
        cmp_file "$LDIR/segments/seg-$k.$ext" "$(stagef_node_dir "$n")/data/segments/seg-$k.$ext" || return 1
    done
    SEG_EQ_NODE="$n"
}
step3() {
    STEPS_RUN="$STEPS_RUN 3"
    LIGHT_NEEDED=1
    wait_cond "segment 1 complete on the light node" $(( 6 * E )) test -s "$LDIR/segments/seg-1.ok"
    wait_cond "segment 1 byte-equal to a full node's" 10 seg_equal 1
    ok "3: segment 1 (published at $(q1 'SELECT published_height FROM v2_storage_segments WHERE k = 1;'), registered at $REG_H): seg-1.dat/.idx/.ok byte-equal to node$SEG_EQ_NODE's export"
}

member_bits() {   # H FPHEX -> sets REP_Y REP_I for that member's bit in the reports of epoch H
    local i rows bm
    i=$(sq 1 "SELECT COUNT(*) FROM v2_storage_set_members WHERE epoch_start = $1 AND node_fp < X'$2';")
    rows=$(sq 1 "SELECT lower(hex(bitmap)) FROM v2_storage_reports WHERE epoch_start = $1;")
    REP_Y=0; REP_I=0
    for bm in $rows; do
        REP_I=$(( REP_I + 1 ))
        local byte=$(( 16#${bm:$(( (i / 8) * 2 )):2} ))
        [ $(( (byte >> (i % 8)) & 1 )) = 1 ] && REP_Y=$(( REP_Y + 1 ))
    done
    [ "$REP_I" -gt 0 ]
}
bits_ok() { member_bits "$1" "$LFP"; }   # the light node's
step4() {
    STEPS_RUN="$STEPS_RUN 4"
    LIGHT_NEEDED=1
    local k="$FRESH_K"
    local k_end=$(( k * P )) pub=$(( k * P + DELAY ))
    info "4: segment $k covers up to height $k_end and is published at $pub"
    [ "$(tip_of 1)" -lt "$k_end" ] || die "4: the tip is already at $(tip_of 1): segment $k cannot be watched being built (LS_FRESH_SEGMENT)"
    wait_tip $(( k_end + 2 ))
    fresh_segment 4 "$k"
}
# fresh_segment STEP K - segment K is built from fresh blocks before its publication, then
# equal to a full node's, and the light node is OK in its first epoch
fresh_segment() {
    local T="$1" k="$2" t pub=$(( $2 * P + DELAY )) ph
    # the light node must have built segment k from fresh blocks BEFORE it is published
    wait_cond "seg-$k.ok built from fresh blocks before the publication" $(( DELAY - 3 )) test -s "$LDIR/segments/seg-$k.ok"
    t=$(tip_of 1)
    [ "$t" -lt "$pub" ] && [ "$(max_published)" -lt "$k" ] \
        || die "$T: seg-$k.ok appeared only at tip $t (published segments: $(max_published); publication at $pub) — not fresh"
    ok "$T: seg-$k.ok exists at tip $t, below the publication height $pub (nothing was published yet): built from fresh blocks"
    wait_cond "segment $k published" $(( DELAY + 5 )) 'test "$(max_published)" -ge "$k"'
    ph=$(q1 "SELECT published_height FROM v2_storage_segments WHERE k = $k;")
    wait_cond "segment $k byte-equal to a full node's" $(( 2 * E )) seg_equal "$k"
    ok "$T: segment $k published at $ph; seg-$k.dat/.idx/.ok byte-equal to node$SEG_EQ_NODE's"
    # the reports of epoch ph (committed in (ph+E, ph+E+E/2]); read before ph+2E prunes them
    wait_tip $(( ph + E + E / 2 + 1 ))
    [ "$(tip_of 1)" -lt $(( ph + 2 * E )) ] || die "$T: the report window of $ph closed before it could be read (tip $(tip_of 1))"
    bits_ok "$ph" || die "$T: no committed report for epoch $ph"
    [ $(( 3 * REP_Y )) -gt $(( 2 * REP_I )) ] \
        || die "$T: the light node's bit in epoch $ph is set by $REP_Y of $REP_I seats (needs 3Y > 2I)"
    ok "$T: epoch $ph (its first epoch with segment $k): the light node's bit set by $REP_Y of $REP_I reporting seats"
}

snap_settle() {   # NODE -> tip|pool1|accrual of the light node's owner, ONE statement (one read state)
    sq "$1" "SELECT (SELECT MAX(global_height) FROM v2_blocks)||'|'||(SELECT balance FROM v2_treasury WHERE pool_id = 1)||'|'||COALESCE((SELECT amount FROM v2_reward_accrual WHERE owner_fp = X'$OWNER_FP'),0);"
}
next_boundary() { echo $(( ($(tip_of 1) / E + 1) * E )); }
step5() {
    STEPS_RUN="$STEPS_RUN 5"
    LIGHT_NEEDED=1
    paid_exact 5 "$(next_boundary)"
}
paid_exact() {    # STEP FROM_H — the light node's owner is paid exactly its share
    OWNER_FP=$(tr 'A-F' 'a-f' < "$OWNER_KEYS/nodus.fp")
    local T="$1" H="$2" B pre post gu hu W exp d tp pp ap tq pq aq n
    # the first epoch H >= FROM_H in which the light node holds files, is not in grace,
    # and whose settlement B = H + 2E is not a payday
    while :; do
        wait_tip $(( H + 1 ))
        gu=$(sq 1 "SELECT grace_until FROM v2_storage_set_members WHERE epoch_start = $H AND node_fp = X'$LFP';")
        hu=$(sq 1 "SELECT held_union FROM v2_storage_member_epoch WHERE epoch_start = $H AND node_fp = X'$LFP';")
        B=$(( H + 2 * E ))
        if [ -n "$gu" ] && [ "$gu" != ERR ] && [ "$H" -ge "$gu" ] && [ -n "$hu" ] && [ "$hu" -gt 0 ] && [ $(( (B / E) % INTERVAL )) != 0 ]; then break; fi
        [ "$H" -lt $(( $(max_published) * P + 40 * E )) ] || die "$T: no epoch with the light node paid-eligible and a non-payday settlement was found"
        H=$(( H + E ))
    done
    info "$T: epoch H=$H (grace_until $gu, held_union $hu): settlement at B=$B"
    wait_tip $(( B - 2 ))                         # after the previous settlement at B-E, before B
    pre=$(snap_settle 1); tp="${pre%%|*}"; pp=$(echo "$pre" | cut -d'|' -f2); ap="${pre##*|}"
    [ "$tp" -lt "$B" ] && [ "$tp" -gt $(( B - E )) ] || die "$T: the pre-read was at tip $tp, outside ($(( B - E )), $B)"
    wait_tip $(( B + 1 ))
    for n in $(seq 1 "$N"); do
        post=$(snap_settle "$n"); tq="${post%%|*}"
        [ "$tq" -ge "$B" ] && [ "$tq" -lt $(( B + E )) ] || die "$T: node$n's post-read was at tip $tq, outside [$B, $(( B + E )))"
        pq=$(echo "$post" | cut -d'|' -f2); aq="${post##*|}"
        [ "$n" != 1 ] || { P1_POST="$pq"; A1_POST="$aq"; }
        [ "$pq|$aq" = "$P1_POST|$A1_POST" ] || die "$T: node$n reads pool1|accrual $pq|$aq, node1 $P1_POST|$A1_POST"
    done
    # expected, from committed rows only
    W=$(sq 1 "SELECT COALESCE(SUM(me.held_union),0) FROM v2_storage_member_epoch me JOIN v2_storage_set_members sm ON sm.epoch_start = me.epoch_start AND sm.node_fp = me.node_fp WHERE me.epoch_start = $H AND $H >= sm.grace_until;")
    exp=$(python3 -I -c "
b=($pp)>>16; w=$hu*$P; W=$W*$P
print(b*w//W if W>0 else 0)")
    d=$(( A1_POST - ap ))
    [ "$exp" -gt 0 ] || die "$T: the expected share is 0 (budget ${pp}>>16, weight $hu*$P, W $W*$P) — nothing to prove"
    [ "$d" = "$exp" ] || die "$T: the owner's accrual rose by $d, expected exactly $exp (= floor(($pp>>16) * $hu*$P / ($W*$P))); pool 1 $pp -> $P1_POST. 0 means: not judged OK, or in grace."
    ok "$T: settlement at $B (pre tip $tp, post tip $tq): owner accrual +$d = floor(($pp>>16) * $((hu*P)) / $((W*P))) exactly; pool 1 $pp -> $P1_POST; 7/7 equal"
}

p2p_addr() { echo "$(stagef_node_ip "$1"):$(stagef_witness_port "$1")"; }
unblock_all() { rm -f "${BASE_DIR:?}"/node[1-7]/blocked_addr "${BASE_DIR:?}"/node[1-7]/fetch_not_held; }
wipe_node() {       # NODE - stopped and emptied (segments included; its keys and signing state stay)
    local nd; nd="$(stagef_node_dir "$1")"
    stagef_stop_node "$1" KILL || die "stopping node$1 failed"
    sleep 3
    rm -f "${nd:?}/data/"*.db "${nd:?}/data/"*.db-wal "${nd:?}/data/"*.db-shm "${nd:?}/data/.witness_db_seen" \
          "${nd:?}/data/.bootstrap_in_progress" "${nd:?}/data/.recovery_in_progress" \
          "${nd:?}/data/state_sync_attack.lock" "${nd:?}/data/state_sync_unresolved.record"
    rm -rf "${nd:?}/data/archive" "${nd:?}/data/snapshots" "${nd:?}/data/.v2join.restore" \
           "${nd:?}/data/.v2join.tmp" "${nd:?}/data/segments"
    : > "$(node_log "$1")"
}
sync_node() {       # STEP NODE [idle] - a wiped node comes back by state sync; idle: the chain is not
                    # pumped meanwhile (it makes a block a minute), so the node misses few epochs
    local nlog; nlog="$(node_log "$2")"
    stagef_write_node_ss_join_config "$2" || die "could not write node$2's state sync join config"
    stagef_spawn_node "$2" --v2-genesis-pin "$PIN" || die "node$2 did not come up"
    # (one string: wait_cond evaluates its words again). The restore walks and
    # verifies every height below the snapshot (backfill [1, S]), so it grows
    # with the chain: MEASURED 33 blocks at tip 1135 (Debug build, 2026-12-24).
    if [ "${3:-}" = idle ]; then
        local deadline; deadline=$(( $(date +%s) + 900 ))
        until grep -q 'the restored database is adopted' "$nlog"; do
            [ "$(date +%s)" -lt "$deadline" ] || die "$1: node$2 was not restored by state sync in 900 s (tip $(tip_of 1))"
            sleep 2
        done
    else
        wait_cond "node$2 restored by state sync" $(( 6 * E )) "grep -q 'the restored database is adopted' '$nlog'"
    fi
    grep -q 'falling back to block sync from genesis' "$nlog" && die "$1: node$2 fell back to block sync from genesis (it then has the blocks and never fetches)"
    ok "$1: node$2 wiped (segments included) and restored by state sync (its block store starts above S)"
}
step6() {
    STEPS_RUN="$STEPS_RUN 6"
    LIGHT_NEEDED=1
    local nd="$(stagef_node_dir 6)" nlog; nlog="$(node_log 6)"
    local lpid n k b1 ks got t0 t1
    # (without the fault build the switch does nothing and the file comes from
    # another node: the check of the source below then fails)
    lpid=$(light_pid)
    wipe_node 6
    # the other two holders (4, 5) and node 6 cannot connect to each other: the
    # light node is the ONLY holder node 6 can fetch from
    { p2p_addr 4; p2p_addr 5; } > "$nd/blocked_addr"
    p2p_addr 6 > "$(stagef_node_dir 4)/blocked_addr"
    p2p_addr 6 > "$(stagef_node_dir 5)/blocked_addr"
    # the nodes that hold no file still have every block of this short chain and
    # would serve them; on the real chain they have pruned them. They answer
    # "not held" while this file exists (fault build, nodus_witness_storage_fetch.c)
    for n in 1 2 3 7; do : > "$(stagef_node_dir "$n")/fetch_not_held"; done
    sync_node 6 6
    ks=$(sq 1 "SELECT DISTINCT k FROM v2_storage_assign WHERE node_fp = X'$(fp_lc "$(node_keys 6)")' AND to_h IS NULL ORDER BY k;")
    [ -n "$ks" ] || die "6: node6 holds no segment in the witness's current rows"
    # node 6 misses probes while it has no file: three epochs in a row and it is
    # skipped and lets go of its files (rule K5a). So each file is compared as
    # soon as it is there, and each must come within three epochs.
    got=""
    for k in $ks; do
        wait_cond "node6's seg-$k.ok" $(( 3 * E )) test -s "$nd/data/segments/seg-$k.ok"
        # from the creation of the partial file to the marker
        t0=$(stat -c %W "$nd/data/segments/seg-$k.dat"); t1=$(stat -c %Y "$nd/data/segments/seg-$k.ok")
        cmp -s "$nd/data/segments/seg-$k.dat" "$LDIR/segments/seg-$k.dat" || die "6: node6's seg-$k.dat differs from the light node's"
        n=$(sed -n "s/.*segment $k: complete, \([0-9]*\) pieces from ${LFP:0:64}.*/\1/p" "$nlog" | tail -1)
        [ -n "$n" ] || die "6: node6's log does not say that segment $k came from the light node: $(grep "segment $k: complete" "$nlog" || echo none)"
        info "6: segment $k: $n pieces from the light node in $(( t1 > t0 ? t1 - t0 : 1 )) s"
        got="$got $k"
    done
    b1=$(python3 -I "$TOOL" ss-bytes "$lpid" "$(stagef_node_pids 6 | awk '{print $1}')" 2>/dev/null | cut -d' ' -f1 || echo 0)
    [ "${b1:-0}" -gt 100000 ] || die "6: the light node's sockets to node6 carry only ${b1:-0} bytes sent"
    ok "6: node6 fetched segment(s)$got over 0x73 from the light node only (byte-equal; $b1 bytes sent on its sockets)"
    unblock_all
}

val_status() { sq 1 "SELECT status FROM validators WHERE lower(hex(pubkey)) = '$1';"; }
step7() {
    STEPS_RUN="$STEPS_RUN 7"
    LIGHT_NEEDED=1
    local n=7 a b v pk hd
    [ -z "$(registry_row 1 "$(fp_lc "$(node_keys 7)")")" ] || die "7: node7 is already a storage member"
    pk=$(xxd -p -c 999999 "$(node_keys 7)/nodus.pk")
    a=$(sq 1 "SELECT COUNT(*) FROM validators WHERE status = 0;")
    wait_tip $(( ($(tip_of 1) / E + 1) * E + 1 ))
    stagef_stop_node 7 TERM || die "stopping node7 failed"
    hd=$(( ($(tip_of 1) / E + 1) * E ))
    b=$(( ($(tip_of 1) / E + 3) * E + E ))
    info "7: node7 stopped at tip $(tip_of 1); Rule N retires it at the second missed boundary, cometbft drops it one epoch later (~$b)"
    # node7 is one of the nodes the light node asks: with it switched off the proof
    # of the next epoch must still be waited for and come in time
    # (its reports are committed in the epoch after it and dropped at the end of that)
    wait_tip $(( hd + E + E / 2 + 1 ))
    [ "$(tip_of 1)" -lt $(( hd + 2 * E )) ] || die "7: the report window of $hd closed before it could be read (tip $(tip_of 1))"
    proofs_of "$hd"
    [ "$PR_NEW" -ge 1 ] || die "7: no state proof for epoch $hd, the first one with node7 switched off"
    bits_ok "$hd" || die "7: no committed report for epoch $hd"
    [ "$REP_Y" = "$REP_I" ] || die "7: epoch $hd, node7 switched off: the light node's bit is set by $REP_Y of $REP_I seats, expected all of them"
    ok "7: epoch $hd, the first one with node7 switched off: $PR_NEW proof because the epoch is new, the light node is OK in $REP_Y of $REP_I reports"
    wait_cond "node7 AUTO_RETIRED" $(( 4 * E )) 'test "$(val_status "$pk")" = 3'
    wait_tip $(( $(tip_of 1) / E * E + E + 2 ))
    v=$(sq 1 "SELECT COUNT(*) FROM validators WHERE status = 0;")
    [ "$v" -lt "$a" ] || die "7: the active validator count did not fall ($a -> $v)"
    local lb0 lb1; lb0=$(skv last_block)
    wait_cond "the light node advanced past the change" $(( 2 * E )) 'test "$(skv last_block)" -gt "$lb0"'
    [ "$(skv no_network)" = 0 ] && [ "$(skv locked)" = 0 ] || die "7: the light node shows no_network/locked after the change"
    ok "7: node7 retired (active validators $a -> $v); the light node advanced $lb0 -> $(skv last_block), not locked"
    stagef_spawn_node 7 || die "node7 did not come up again"
}

step8() {
    STEPS_RUN="$STEPS_RUN 8"
    LIGHT_NEEDED=1
    local t n0 n1 f sz0 sz1 span
    # (d) SIGKILL once
    local held0 s0; held0=$(held_ks | tr '\n' ' ')
    s0=$(cat "$LDIR/nodus.addr_seq" 2>/dev/null || echo 0)
    [ "$s0" -ge 1 ] || die "8d: the light node has signed no address record (nodus.addr_seq: $s0)"
    stop_light KILL; sleep 1
    start_light
    wait_cond "8d: after SIGKILL the light node verified blocks again" $(( 2 * E )) light_ready
    [ "$(held_ks | tr '\n' ' ')" = "$held0" ] || die "8d: the finished files changed across SIGKILL ([$held0] -> [$(held_ks | tr '\n' ' ')])"
    # the nodes refuse an address record that is not newer than the one they hold
    wait_cond "8d: the address record signed after the restart has a higher number than $s0" $(( 2 * E )) \
        'test "$(cat "$LDIR/nodus.addr_seq" 2>/dev/null || echo 0)" -gt "$s0"'
    ok "8d: SIGKILL: restarted, no lock error, files unchanged [$held0]; its address record went on from number $s0 to $(cat "$LDIR/nodus.addr_seq")"
    # (b) in the middle of a span of fresh blocks (the open span file grows while it runs)
    span=$(ls "$LDIR/segments"/span-*.tmp 2>/dev/null | tail -1 || true)
    if [ -n "$span" ]; then
        n0=$(python3 -I "$TOOL" span-count "$span" | cut -d' ' -f1)
        stop_light TERM
        n1=$(python3 -I "$TOOL" span-count "$span" | cut -d' ' -f1)
        start_light
        sleep 8
        local n2; n2=$(python3 -I "$TOOL" span-count "$span" 2>/dev/null | cut -d' ' -f1 || echo 0)
        [ -e "$span" ] || n2=0
        info "8b: span $(basename "$span"): records at the stop $n1, first read after the restart $n2 (blocks taken again: $(( n1 > n2 ? n1 - n2 : 0 )))"
        [ $(( n1 - n2 )) -le "$SPAN_LOSS_MAX" ] || die "8b: the restart threw $(( n1 - n2 )) downloaded blocks away (allowed $SPAN_LOSS_MAX, LS_SPAN_LOSS_MAX)"
        ok "8b: stopped in the middle of a span: $n1 records kept, $n2 after the restart (re-taken: $(( n1 > n2 ? n1 - n2 : 0 )) blocks)"
    else
        missing "8b: no span-*.tmp file was open when the step looked (the span is complete between periods) — run --steps 8 at a height inside a period"
    fi
    # (e) all seven nodes stopped and started while it runs
    LB_NB0=$(skv newest_block); LB_NB0=${LB_NB0:-0}
    stop_all_nodes
    sleep 20
    light_alive || die "8e: the light node ended when the nodes stopped (it must keep trying)"
    ok "8e: all seven nodes stopped; the light node is still running ($(skv no_network) = no_network flag)"
    # (f) started while NO node runs, from a folder with a stored header
    stop_light TERM
    start_light
    sleep 40
    light_alive || die "8f: the light node ended with no node running"
    lt status > "$LOGD/status_nonet.out" 2>&1 || true
    grep -qiE 'No connection to the Nodus network|keeps trying|Waiting for a verified answer' "$LOGD/status_nonet.out" \
        || die "8f: status does not say that it is waiting for the network: $(cat "$LOGD/status_nonet.out")"
    ok "8f: started with no node running: it does not end and \`status\` says so"
    start_all_nodes
    wait_cond "8e/8f: the light node works again with the nodes back" $(( 4 * E )) light_back
    ok "8e/8f: the nodes are back: the light node hears of new blocks again (newest block $(skv newest_block), last verified $(skv last_block)), no_network=$(skv no_network)"
    info "8a (a download interrupted) is step 15, 8c (a segment build interrupted) is step 18; both run by name only"
}
# The nodes are back: no network trouble, and the newest block the validators
# announce is above the one it knew when they stopped. (Before the decision of
# 2026-12-25 the VERIFIED block followed the tip at every header; it is verified
# once per epoch now, so it lags the tip by up to an epoch.)
LB_NB0=0
light_back() { light_ready && [ "$(skv no_network)" = 0 ] && [ "$(skv newest_block)" -gt "$LB_NB0" ] 2>/dev/null; }

step10() {
    STEPS_RUN="$STEPS_RUN 10"
    LIGHT_NEEDED=1
    if ! grep -qa NODUS_FAULT_STORAGE_ROWS_FLIP "$SRV" 2>/dev/null; then
        missing "10: nodus-server is not a -DQGP_FAULT_INJECT=ON build (no NODUS_FAULT_STORAGE_ROWS_FLIP in the binary)"; return 0
    fi
    local held0 nlog nstart bad
    held0=$(held_ks | tr '\n' ' ')
    bad=2; nlog="$(node_log $bad)"
    stagef_stop_node "$bad" TERM || die "stopping node$bad failed"
    NODUS_FAULT_STORAGE_ROWS_FLIP=5 stagef_spawn_node "$bad" || die "node$bad did not come up with the fault"
    nstart=$(grep -c 'QGP_FAULT_INJECT: serving altered dnac_storage_rows' "$nlog" || true)
    # one proof an epoch, each asked first of the node after the one before
    # (nlsc_refresh): the turn of node $bad comes within N epochs
    wait_cond "node$bad served altered rows to the light node" $(( (N + 1) * E )) \
        'test "$(grep -c "QGP_FAULT_INJECT: serving altered" "$nlog" || true)" -gt "$nstart"'
    wait_tip $(( $(tip_of 1) + E + 2 ))
    # nothing deleted: every file of before is still there (a new one may have
    # been finished meanwhile, the step can last a third of a period)
    local k; for k in $held0; do
        held_ks | grep -x "$k" > /dev/null || die "10: seg-$k is gone while a node sent false rows ([$held0] -> [$(held_ks | tr '\n' ' ')])"
    done
    [ "$(skv locked)" = 0 ] && light_alive || die "10: the light node is locked or ended"
    [ "$(skv state)" = 7 ] || die "10: the light node's state is $(skv state), expected 7 (working)"
    ok "10: node$bad served altered rows (table 5) $(( $(grep -c 'QGP_FAULT_INJECT: serving altered dnac_storage_rows' "$nlog") - nstart )) times; no file deleted, not locked, still working"
    stagef_stop_node "$bad" TERM || die "stopping node$bad failed"
    stagef_spawn_node "$bad" || die "node$bad did not come up clean"
}

step11() {
    STEPS_RUN="$STEPS_RUN 11"
    LIGHT_NEEDED=1
    local bn; for bn in $(seq 1 "$N"); do printf '%s:%s\n' "$LIP" "$LPORT" > "$(stagef_node_dir "$bn")/blocked_addr"; done
    wait_cond "port closed in the status" $(( 8 * E )) 'test "$(skv port)" = 2'
    local since; since=$(skv port_since)
    [ -n "$since" ] && [ "$since" -gt 0 ] || die "11: status says closed but not since when (port_since=$since)"
    lt status > "$LOGD/status_closed.out" 2>&1 || true
    grep -q 'Port 4004: closed' "$LOGD/status_closed.out" || die "11: \`status\` text does not say closed: $(cat "$LOGD/status_closed.out")"
    ok "11: connections refused: port closed since $since (unix), light node still running"
    unblock_all
    wait_cond "port open again" $(( 8 * E )) 'test "$(skv port)" = 1'
    ok "11: connections accepted again: status port=open"
}

step12() {
    STEPS_RUN="$STEPS_RUN 12"
    local held0 H fs row
    held0=$(held_ks | tr '\n' ' ')
    stop_light TERM
    info "12: light node stopped at tip $(tip_of 1); three epochs without probe answers"
    wait_tip $(( ($(tip_of 1) / E + 5) * E + 2 ))
    wait_cond "fail_streak 3 at settlement" $(( 6 * E )) 'test "$(registry_row 1 "$LFP" | cut -d"|" -f3)" -ge 3'
    start_light
    LIGHT_NEEDED=1
    wait_cond "the light node says skipped" $(( 6 * E )) 'test "$(skv skipped)" = 1'
    [ "$(held_ks | tr '\n' ' ')" = "$held0" ] || die "12: files changed while skipped ([$held0] -> [$(held_ks | tr '\n' ' ')])"
    ok "12: fail_streak $(registry_row 1 "$LFP" | cut -d'|' -f3): status 'skipped', every file kept [$held0]"
}

step13() {
    STEPS_RUN="$STEPS_RUN 13"
    LIGHT_NEEDED=1
    local port code exp ofp H
    port=$(stagef_tcp_port 1)
    "$CLI" -s 127.0.0.1 -p "$port" storage exit --keys "$OWNER_KEYS" --node-fp "$LFP" \
        --submit "127.0.0.1:$port" > "$LOGD/exit_light.log" 2>&1 || { cat "$LOGD/exit_light.log" >&2; die "13: storage exit was refused"; }
    wait_cond "the light node RELEASED" $(( 3 * E )) 'test "$(registry_row 1 "$LFP" | cut -d"|" -f1)" = 3'
    local xh; xh=$(registry_row 1 "$LFP" | cut -d'|' -f2)
    ok "13: exited by the owner at height $xh, row RELEASED"
    H=$(( ($(tip_of 1) / E) * E ))
    wait_tip $(( H + E + 2 ))
    local lbl; lbl=$(skv state)
    info "13: state after the release epoch: $lbl (9 = released but still in set(H-E), 10 = released and out)"
    [ "$lbl" = 9 ] || [ "$lbl" = 10 ] || die "13: unexpected state $lbl after the exit"
    wait_tip $(( ($(tip_of 1) / E + 2) * E + 2 ))
    wait_cond "state released-out" $(( 3 * E )) 'test "$(skv state)" = 10'
    ok "13: after one more epoch the node does nothing (state 10)"
    ofp=$(tr 'A-F' 'a-f' < "$OWNER_KEYS/nodus.fp")
    stop_light TERM
    wait_tip $(( xh + 2 * E + 2 ))
    exp=$(( $(tip_of 1) + CONSENT_AHEAD ))
    code="nodus-consent-v1:storage:$ofp:$exp:$CHAIN_HEX"
    sleep 62
    lt_rc consent3 lt consent "$code" --yes --out "$LOGD/consent_light3.txt" "${NODE_ARGS[@]}" "${LOCAL[@]}"
    [ "$LRC" = 0 ] && [ -s "$LOGD/consent_light3.txt" ] || die "13: a new consent after the release exited $LRC (expected 0, signed)"
    ok "13: after the release a new consent is signed again (exit 0)"
    info "13: the states only; that the old files are really served in that epoch is step 19 (by name)"
}

step14() {
    STEPS_RUN="$STEPS_RUN 14"
    LIGHT_NEEDED=0          # step 13 released the storage node and stopped it
    local d="$BASE_DIR/light_plain" pid h0 h1 t
    mkdir -p "$d"
    ( cd "$d" || exit 1
      nohup "$LIGHT" run --data "$d" --chain-id "$CHAIN_HEX" "${NODE_ARGS[@]}" --interval 10 \
        > "$d/run.out" 2>&1 & echo $! > "$d/run.pid" )
    pid=$(cat "$d/run.pid")
    plain_h() { "$LIGHT" status --data "$d" --chain-id "$CHAIN_HEX" 2>/dev/null | sed -n 's/^trusted height: \([0-9]*\)$/\1/p' | head -1; }
    t=$(tip_of 1); wait_cond "nodus-light run (no role) verified a block" $(( 3 * E )) 'test -n "$(plain_h)"'
    h0=$(plain_h); wait_tip $(( t + E ))
    wait_cond "nodus-light run (no role) follows the chain" $(( 3 * E )) 'test "$(plain_h)" -gt "$h0"'
    h1=$(plain_h)
    kill -TERM "$pid" 2>/dev/null || true
    ok "14: \`nodus-light run\` without the role: trusted height $h0 -> $h1 on this cluster"
}

# set_rtt MS - the round trip between the light node (127.0.0.2) and everybody
# else; needs the private network namespace of tools/light_storage_netns.sh
set_rtt() {
    "$LS_TC" qdisc change dev lo parent 1:4 handle 40: netem delay "$(( $1 / 2 ))ms" limit 100000 \
        || die "15: tc could not set the delay"
}
tmp_size() { stat -c %s "$LDIR/segments/seg-1.dat.tmp" 2>/dev/null || echo 0; }
now_ms() { date +%s%3N; }
drop_seg1() {      # the light node loses segment 1 (kept in lstest) and must download it again
    stop_light TERM
    mkdir -p "$LOGD/seg1"
    mv -f "$LDIR"/segments/seg-1.* "$LOGD/seg1/" || die "15: no segment 1 to take away"
}
same_seg1() { cmp -s "$LDIR/segments/seg-1.dat" "$(stagef_node_dir 4)/data/segments/seg-1.dat"; }

step15() {
    STEPS_RUN="$STEPS_RUN 15"
    LIGHT_NEEDED=1
    if [ -z "${LS_TC:-}" ]; then missing "15: LS_TC is unset (run inside tools/light_storage_netns.sh)"; return; fi
    local rtt t0 t1 deadline full
    full=$(stat -c %s "$(stagef_node_dir 4)/data/segments/seg-1.dat")
    # (a) the speed at several round trips, on an idle chain
    for rtt in ${LS_RTTS:-0 50 100 200}; do
        drop_seg1; set_rtt "$rtt"; start_light
        deadline=$(( $(date +%s) + 600 ))
        until [ "$(tmp_size)" -gt 0 ] || [ -s "$LDIR/segments/seg-1.ok" ]; do
            [ "$(date +%s)" -lt "$deadline" ] || die "15: round trip $rtt ms: the download did not start in 600 s"
            sleep 0.1
        done
        t0=$(now_ms)
        until [ -s "$LDIR/segments/seg-1.ok" ]; do
            [ "$(date +%s)" -lt "$deadline" ] || die "15: round trip $rtt ms: not complete in 600 s ($(tmp_size) of $full bytes)"
            sleep 0.1
        done
        t1=$(now_ms)
        same_seg1 || die "15: round trip $rtt ms: seg-1.dat differs from node4's"
        ok "15a: round trip $rtt ms: segment 1 ($P blocks, $full bytes) in $(( t1 - t0 )) ms = $(( (t1 - t0) / P )) ms a block; byte-equal"
    done
    # (b) killed in the middle, then (c) epoch boundaries passing during the download
    drop_seg1; set_rtt "${LS_RTT_LONG:-600}"; start_light
    deadline=$(( $(date +%s) + 600 ))
    until [ "$(tmp_size)" -gt $(( full / 4 )) ]; do
        [ "$(date +%s)" -lt "$deadline" ] || die "15b: a quarter of the file did not come in 600 s"
        [ ! -s "$LDIR/segments/seg-1.ok" ] || die "15b: the file was complete before it could be interrupted"
        sleep 0.2
    done
    stop_light KILL
    local s0 s1 low h0 h1 last sz
    s0=$(tmp_size); start_light; sleep 5; s1=$(tmp_size)
    [ "$s1" -ge $(( s0 - 131072 )) ] || die "15b: after SIGKILL the partial file fell from $s0 to $s1 bytes"
    ok "15b: SIGKILL in the middle: $s0 of $full bytes before, $s1 after the restart"
    h0=$(tip_of 1); last="$s1"; low="$s1"; deadline=$(( $(date +%s) + 900 ))
    while [ ! -s "$LDIR/segments/seg-1.ok" ]; do
        light_alive || die "15c: the light node ended"
        [ "$(date +%s)" -lt "$deadline" ] || die "15c: not complete in 900 s ($(tmp_size) of $full bytes, tip $(tip_of 1))"
        # two boundaries, not more: after three failed epochs the chain takes the
        # file away (step 12) and the download ends for that reason
        if [ $(( $(tip_of 1) / E - h0 / E )) -lt 2 ]; then pump_to $(( $(tip_of 1) + 1 )); else sleep 1; fi
        sz=$(tmp_size)
        if [ "$sz" -gt 0 ]; then
            [ "$sz" -ge "$last" ] || die "15c: the partial file shrank from $last to $sz bytes at tip $(tip_of 1)"
            last="$sz"
        fi
    done
    h1=$(tip_of 1)
    same_seg1 || die "15c: seg-1.dat differs from node4's"
    [ $(( h1 / E - h0 / E )) -ge 2 ] || missing "15c: fewer than two epoch boundaries passed during the download ($h0 -> $h1)"
    ok "15c: $(( h1 / E - h0 / E )) epoch boundaries passed during the download (tip $h0 -> $h1), the partial file never shrank from $low bytes, byte-equal; registry row $(registry_row 1 "$LFP")"
    set_rtt 0
}

# ═══════════ no pay while the port is closed (T14 run B) ═════════════
PAY_LINE='probe OK but bit 0 in epoch H='
# release B only (nodus_witness_storage_reporter.h NODUS_STPAY_REQUIRED; build with
# -DCMAKE_C_FLAGS=-DNODUS_STPAY_REQUIRED=1): the sentence that build logs at its start
has_payment_condition() { grep -qa "a good bit needs this validator's own dial" "$SRV"; }
close_port_on() {    # ADDR NODE... — these nodes are refused at ADDR ("ip:port")
    local a="$1" n; shift
    for n in "$@"; do printf '%s\n' "$a" >> "$(stagef_node_dir "$n")/blocked_addr"; done
}
all_nodes_at() {     # HEIGHT — pumped to it, and every node has committed it
    local n
    wait_tip "$1"
    for n in $(seq 1 "$N"); do wait_cond "node$n at height $1" 5 "test \"\$(tip_of $n)\" -ge $1"; done
}
cur_ks() { q1 "SELECT k FROM v2_storage_assign WHERE node_fp = X'$LFP' AND to_h IS NULL ORDER BY k;"; }
# what the light node held at height H, whatever the tip is by now (a pump step can commit two blocks)
ks_at() { q1 "SELECT k FROM v2_storage_assign WHERE node_fp = X'$LFP' AND from_h <= $1 AND (to_h IS NULL OR to_h > $1) ORDER BY k;"; }
# the validators whose log says: the probe of FP was good, its dials failed, and what the
# bit of epoch H is for it (PAY_LINE: bit 0; step 20 sets the line of the measuring build)
said_port() {        # H FPHEX NODE... -> how many of NODE...
    local h="$1" fp="$2" n c=0; shift 2
    for n in "$@"; do
        grep -aF "storage member ${fp:0:16}.. $PAY_LINE$h: its dials failed: no connection" "$(node_log "$n")" >/dev/null && c=$(( c + 1 ))
    done
    echo "$c"
}
# settle_epoch STEP H UNPAID — the settlement of epoch H at B = H + 2E: pool 1 falls by
# exactly the sum of the shares of the members not named in UNPAID (node_fp's; computed here
# from the committed rows of H), equal on 7/7. Sets S_SUM (that sum) and S_ACC (what the light
# node's owner accrued; "payday" when B pays the accruals out).
settle_epoch() {
    local T="$1" H="$2" unpaid="$3" B=$(( $2 + 2 * E )) pre tp pp ap rows post pq aq
    OWNER_FP=$(tr 'A-F' 'a-f' < "$OWNER_KEYS/nodus.fp")
    wait_tip $(( B - 2 ))
    pre=$(snap_settle 1); tp="${pre%%|*}"; pp=$(echo "$pre" | cut -d'|' -f2); ap="${pre##*|}"
    [ "$tp" -lt "$B" ] && [ "$tp" -ge $(( B - E )) ] || die "$T: the read before the settlement of $H was at tip $tp, outside [$(( B - E )), $B)"
    rows=$(sq 1 "SELECT lower(hex(sm.node_fp))||'|'||me.held_union||'|'||($H >= sm.grace_until) FROM v2_storage_set_members sm JOIN v2_storage_member_epoch me ON me.epoch_start = sm.epoch_start AND me.node_fp = sm.node_fp WHERE sm.epoch_start = $H;")
    [ -n "$rows" ] && [ "$rows" != ERR ] || die "$T: no member rows of epoch $H"
    S_SUM=$(python3 -I -c '
import sys
pool, P, unpaid = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3].split()
m = [r.split("|") for r in sys.argv[4].split()]
w = {fp: int(hu) * P if g == "1" else 0 for fp, hu, g in m}
W = sum(w.values())
print(sum((pool >> 16) * w[fp] // W for fp in w if fp not in unpaid) if W else 0)' "$pp" "$P" "$unpaid" "$rows")
    all_nodes_at "$B"
    post=$(all_nodes_equal "$T: settlement of $H" "SELECT (SELECT balance FROM v2_treasury WHERE pool_id = 1)||'|'||COALESCE((SELECT amount FROM v2_reward_accrual WHERE owner_fp = X'$OWNER_FP'),0);")
    [ "$(tip_of 1)" -lt $(( B + E )) ] || die "$T: the read after the settlement of $H came too late (tip $(tip_of 1))"
    pq="${post%%|*}"; aq="${post##*|}"
    [ $(( pp - pq )) = "$S_SUM" ] || die "$T: epoch $H: pool 1 fell by $(( pp - pq )), expected $S_SUM (members not paid: $(for f in $unpaid; do printf '%s ' "${f:0:8}"; done))"
    if [ $(( (B / E) % INTERVAL )) = 0 ]; then S_ACC=payday; else S_ACC=$(( aq - ap )); fi
}
streaks() { all_nodes_equal "fail_streak" "SELECT group_concat(fail_streak) FROM (SELECT fail_streak FROM v2_storage_nodes WHERE status = 1 ORDER BY node_fp);"; }

step16() {
    STEPS_RUN="$STEPS_RUN 16"
    LIGHT_NEEDED=1
    if ! has_payment_condition; then missing "16: this nodus-server has no payment condition (it needs -DNODUS_STPAY_REQUIRED=1)"; return 0; fi
    local H0 H i n files held0 B k new moved="" nn gu
    join_node7
    # the control: the same chain, the same program, the port open
    paid_exact 16 "$(next_boundary)"
    files=$(cur_ks)
    [ -n "$files" ] || { missing "16: with five members the light node was given no file (the keys of this run)"; return 0; }

    H0=$(next_boundary); [ $(( H0 - $(tip_of 1) )) -ge 5 ] || H0=$(( H0 + E ))
    wait_tip $(( H0 - 4 ))
    close_port_on "$LIP:$LPORT" $(seq 1 "$N")
    info "16: port closed at tip $(tip_of 1); H = $H0; the light node holds [$(echo $files)]"
    for i in 0 1 2; do
        H=$(( H0 + i * E ))
        wait_tip $(( H + E + E / 2 + 1 ))
        [ "$(tip_of 1)" -lt $(( H + 2 * E )) ] || die "16: the report window of $H closed before it could be read (tip $(tip_of 1))"
        bits_ok "$H" || die "16: no committed report for epoch $H"
        [ "$REP_Y" = 0 ] && [ $(( 2 * REP_I )) -gt "$N" ] || die "16: epoch $H: the light node's bit is set by $REP_Y of $REP_I seats, expected 0 of more than half"
        n=$(said_port "$H" "$LFP" $(seq 1 "$N"))
        [ $(( 3 * n )) -gt $(( 2 * N )) ] || die "16: epoch $H: only $n of $N validators say 'probe OK' and 'its dials failed' (something else than the port decided)"
        settle_epoch 16 "$H" "$LFP"
        [ "$S_ACC" = 0 ] || [ "$S_ACC" = payday ] || die "16: epoch $H: the owner accrued $S_ACC with the port closed"
        [ "$(all_nodes_equal "16: the light node's row" "SELECT fail_streak FROM v2_storage_nodes WHERE node_fp = X'$LFP';")" = $(( i + 1 )) ] \
            || die "16: after the settlement of $H the row is $(registry_row 1 "$LFP"), expected fail_streak $(( i + 1 ))"
        ok "16: epoch $H, port closed: bit 0 in $REP_I of $REP_I reports, $n of $N validators name the dial (probe OK); not paid (accrual $S_ACC), the others paid exactly $S_SUM; fail_streak $(( i + 1 )) on 7/7"
    done
    held0=$(held_ks | tr '\n' ' ')
    [ "$(skv port)" = 2 ] || die "16: the light node's status does not say that the port is closed (port=$(skv port))"
    printf '%s\n%s\n%s\n' "$H0" "$(echo $files)" "$held0" > "$LOGD/step16.state"

    B=$(( H0 + 4 * E ))
    [ -z "$(cur_ks)" ] || die "16: at $B the light node still has files [$(echo $(cur_ks))]"
    [ "$(all_nodes_equal "16: closed rows" "SELECT group_concat(k) FROM (SELECT k FROM v2_storage_assign WHERE node_fp = X'$LFP' AND to_h = $B ORDER BY k);")" = "$(echo $files | tr ' ' ',')" ] \
        || die "16: the files [$(echo $files)] were not all taken away at $B"
    for k in $files; do
        new=$(all_nodes_equal "16: new holder of $k" "SELECT COALESCE((SELECT lower(hex(node_fp)) FROM v2_storage_assign WHERE k = $k AND from_h = $B AND to_h IS NULL),'');")
        [ -n "$new" ] || continue
        for n in $(seq 1 "$N"); do [ "$(fp_lc "$(node_keys "$n")")" != "$new" ] || break; done
        nn=$(q1 "SELECT n_new FROM v2_storage_member_epoch WHERE epoch_start = $B AND node_fp = X'$new';")
        gu=$(registry_row 1 "$new" | cut -d'|' -f4)
        [ "$nn" -gt 0 ] && [ "$gu" = $(( B + nn * E )) ] || die "16: node$n took over $nn file(s) at $B: grace_until is $gu, expected $(( B + nn * E ))"
        wait_cond "node$n's seg-$k.ok" $(( 2 * E )) test -s "$(stagef_node_dir "$n")/data/segments/seg-$k.ok"
        moved="$moved segment $k -> node$n (grace until $gu);"
    done
    [ -n "$moved" ] || die "16: five members, four copies, and no file of the light node got a new holder at $B"
    ok "16: at $B (= H + 4E) every file was taken away, 7/7:$moved the new holder has the file"

    # closed through epoch H + 4E, the last one in which it still had to answer for files
    wait_tip $(( H0 + 5 * E + 1 ))
    unblock_all
    info "16: port open again at tip $(tip_of 1)"
    wait_cond "port open in the status" $(( 4 * E )) 'test "$(skv port)" = 1'
    wait_cond "the light node says skipped" $(( 4 * E )) 'test "$(skv skipped)" = 1'
    H=$(( ($(tip_of 1) / E + 1) * E ))
    settle_epoch 16 "$H" "$LFP"
    [ "$S_ACC" = 0 ] || [ "$S_ACC" = payday ] || die "16: skipped, port open: the owner accrued $S_ACC in epoch $H"
    n=$(( (H - H0) / E + 1 ))
    [ "$(registry_row 1 "$LFP" | cut -d'|' -f3)" = "$n" ] || die "16: skipped: after the settlement of $H the row is $(registry_row 1 "$LFP"), expected fail_streak $n"
    ok "16: port open, but skipped: epoch $H not paid, fail_streak $n"
    step16b
}
# the return: also --steps 16b, on a chain on which the first half has run
step16b() {
    LIGHT_NEEDED=1
    local H0 H B k new nn gu held0
    [ -s "$LOGD/step16.state" ] || die "16b: the first half of step 16 has not run on this chain"
    H0=$(sed -n 1p "$LOGD/step16.state"); held0=$(sed -n 3p "$LOGD/step16.state")
    [ "$(tip_of 1)" -lt $(( H0 + 15 * E )) ] || die "16b: the tip $(tip_of 1) is past $(( H0 + 15 * E ))"
    all_nodes_at $(( H0 + 15 * E ))
    [ "$(streaks_light)" = 14 ] && [ -z "$(cur_ks)" ] || die "16: at $(( H0 + 15 * E )): fail_streak $(streaks_light) (expected 14), files [$(echo $(cur_ks))] (expected none)"

    B=$(( H0 + 16 * E ))
    all_nodes_at "$B"
    [ "$(streaks_light)" = 0 ] || die "16: at $B fail_streak is $(streaks_light), expected 0"
    new=$(all_nodes_equal "16: placed again" "SELECT COALESCE(group_concat(k),'') FROM (SELECT k FROM v2_storage_assign WHERE node_fp = X'$LFP' AND from_h = $B AND to_h IS NULL ORDER BY k);")
    nn=$(q1 "SELECT n_new FROM v2_storage_member_epoch WHERE epoch_start = $B AND node_fp = X'$LFP';")
    gu=$(registry_row 1 "$LFP" | cut -d'|' -f4)
    [ -n "$new" ] && [ "$nn" -gt 0 ] && [ "$gu" = $(( B + nn * E )) ] \
        || die "16: at $B: files [$new], $nn of them old, grace_until $gu (expected $(( B + nn * E )))"
    for k in $held0; do [ -s "$LDIR/segments/seg-$k.ok" ] || die "16: seg-$k.ok is gone from the light node's disk"; done
    ok "16: at $B (= H + 16E) fail_streak 0 and placed again: files [$new], grace until $gu ($nn old file(s)); every earlier file [$held0] stayed on its disk"
    settle_epoch 16 "$B" "$LFP"
    [ "$S_ACC" = 0 ] || [ "$S_ACC" = payday ] || die "16: in grace the owner accrued $S_ACC in epoch $B"
    [ "$(streaks_light)" = 0 ] || die "16: in grace fail_streak moved to $(streaks_light)"
    ok "16: epoch $B, in grace: not paid (accrual $S_ACC), fail_streak 0"
    H=$(next_boundary); [ "$H" -ge "$gu" ] || H="$gu"
    paid_exact 16 "$H"
    ok "16: paid again after the grace"
}
streaks_light() { all_nodes_equal "the light node's fail_streak" "SELECT fail_streak FROM v2_storage_nodes WHERE node_fp = X'$LFP';"; }

step17() {
    STEPS_RUN="$STEPS_RUN 17"
    LIGHT_NEEDED=1
    if ! has_payment_condition; then missing "17: this nodus-server has no payment condition (it needs -DNODUS_STPAY_REQUIRED=1)"; return 0; fi
    local fps cnt Hc H n m own I zeros ones
    fps=$(q1 "SELECT lower(hex(node_fp)) FROM v2_storage_nodes WHERE status = 1 ORDER BY node_fp;")
    cnt=$(printf '%s\n' "$fps" | grep -c .)
    zeros=$(printf '0,%.0s' $(seq 1 "$cnt")); zeros="${zeros%,}"; ones="${zeros//0/1}"
    for n in 1 2 3; do
        ! printf '%s\n' "$fps" | grep -qx "$(fp_lc "$(node_keys "$n")")" || die "17: node$n is a storage member (the three that cannot dial must not be)"
    done
    # Hc: every member has files to answer for, none is in grace
    Hc=$(next_boundary); n=0
    while :; do
        wait_tip $(( Hc + 1 ))
        [ "$(q1 "SELECT COUNT(*) FROM v2_storage_set_members sm JOIN v2_storage_member_epoch me ON me.epoch_start = sm.epoch_start AND me.node_fp = sm.node_fp WHERE sm.epoch_start = $Hc AND $Hc >= sm.grace_until AND me.held_union > 0;")" != "$cnt" ] || break
        n=$(( n + 1 )); [ "$n" -lt 10 ] || die "17: no epoch in which all $cnt members have files and none is in grace"
        Hc=$(( Hc + E ))
    done
    H=$(( Hc + E ))
    wait_tip $(( H - 4 ))
    close_port_on "$LIP:$LPORT" 1 2 3
    for n in $(seq 4 "$N"); do
        ! printf '%s\n' "$fps" | grep -qx "$(fp_lc "$(node_keys "$n")")" || close_port_on "$(p2p_addr "$n")" 1 2 3
    done
    info "17: nodes 1, 2, 3 cannot dial a storage member from tip $(tip_of 1); H = $H"
    settle_epoch 17 "$Hc" ""
    unblock_all                    # epoch H is over
    [ "$(tip_of 1)" -ge $(( H + E )) ] || die "17: the ports were opened inside epoch $H (tip $(tip_of 1))"
    [ "$(streaks)" = "$zeros" ] || die "17: after epoch $Hc the counters are $(streaks), expected $zeros"
    ok "17: epoch $Hc, all can dial: every one of the $cnt members paid its exact share ($S_SUM), fail_streak $zeros"
    wait_tip $(( H + E + E / 2 + 1 ))
    [ "$(tip_of 1)" -lt $(( H + 2 * E )) ] || die "17: the report window of $H closed before it could be read (tip $(tip_of 1))"
    for m in $fps; do
        member_bits "$H" "$m" || die "17: no committed report for epoch $H"
        own=1; [ "$m" != "$LFP" ] || own=0        # a full member is a validator: its own seat does not count
        I=$(( REP_I - own ))
        [ "$REP_I" = "$N" ] || die "17: only $REP_I of $N seats reported epoch $H"
        [ "$REP_Y" = $(( I - 3 )) ] && [ $(( 3 * REP_Y )) -le $(( 2 * I )) ] \
            || die "17: epoch $H: member ${m:0:8}: bit set by $REP_Y of $I independent seats, expected $(( I - 3 ))"
        n=$(said_port "$H" "$m" 1 2 3)
        [ "$n" = 3 ] || die "17: epoch $H: $n of the three validators say about ${m:0:8} 'probe OK' and 'its dials failed'"
        info "17: epoch $H: member ${m:0:8}: $REP_Y of $I independent seats; the three name the dial (probe OK)"
    done
    settle_epoch 17 "$H" "$fps"
    [ "$S_SUM" = 0 ] && [ "$(streaks)" = "$ones" ] || die "17: after epoch $H the counters are $(streaks), expected $ones"
    ok "17: epoch $H, three of $N validators could not dial: nobody paid (pool 1 unchanged), fail_streak $ones on 7/7"
    settle_epoch 17 $(( H + E )) ""
    [ "$(streaks)" = "$zeros" ] || die "17: after epoch $(( H + E )) the counters are $(streaks), expected $zeros"
    ok "17: epoch $(( H + E )), all can dial again: every member paid its exact share ($S_SUM), fail_streak $zeros"
}

# the node release that comes first (NODUS_STPAY_REQUIRED 0): the dial is measured and logged,
# the pay goes on by the probe alone
step20() {
    STEPS_RUN="$STEPS_RUN 20"
    LIGHT_NEEDED=1
    if has_payment_condition; then missing "20: this nodus-server pays by the dial (NODUS_STPAY_REQUIRED=1); the step is for the tree's own build"; return 0; fi
    local H0 H i n PAY_LINE='probe OK, bit 1 (the dial is only measured) in epoch H='
    H0=$(next_boundary); [ $(( H0 - $(tip_of 1) )) -ge 5 ] || H0=$(( H0 + E ))
    wait_tip $(( H0 - 4 ))
    close_port_on "$LIP:$LPORT" $(seq 1 "$N")
    info "20: port closed at tip $(tip_of 1); H = $H0"
    for i in 0 1; do
        H=$(( H0 + i * E ))
        wait_tip $(( H + E + E / 2 + 1 ))
        [ "$(tip_of 1)" -lt $(( H + 2 * E )) ] || die "20: the report window of $H closed before it could be read (tip $(tip_of 1))"
        bits_ok "$H" || die "20: no committed report for epoch $H"
        [ "$REP_Y" = "$REP_I" ] && [ $(( 2 * REP_I )) -gt "$N" ] || die "20: epoch $H: the light node's bit is set by $REP_Y of $REP_I seats, expected all of more than half"
        n=$(said_port "$H" "$LFP" $(seq 1 "$N"))
        [ $(( 3 * n )) -gt $(( 2 * N )) ] || die "20: epoch $H: only $n of $N validators log that their dials failed"
        settle_epoch 20 "$H" ""
        [ "$S_ACC" = payday ] || [ "$S_ACC" -gt 0 ] || die "20: epoch $H: the owner accrued $S_ACC"
        [ "$(registry_row 1 "$LFP" | cut -d'|' -f3)" = 0 ] || die "20: after the settlement of $H the row is $(registry_row 1 "$LFP"), expected fail_streak 0"
        ok "20: epoch $H, port closed: $n of $N validators log the failed dial, bit 1 in $REP_Y of $REP_I reports, every member paid its exact share ($S_SUM; the owner accrued $S_ACC), fail_streak 0"
    done
    [ "$(skv port)" = 2 ] || die "20: the light node's status does not say that the port is closed (port=$(skv port))"
    unblock_all
    wait_cond "port open in the status" $(( 4 * E )) 'test "$(skv port)" = 1'
    ok "20: the light node itself says closed, and open again after the port opened"
}

# step 21: the proofs of epoch H in storage.log: PR_NEW because the epoch is new
# (its header, or a validator that asks about it first), PR_ALL for any reason
proofs_of() {
    local l="state proof verified: epoch $1, block [0-9]*, because of"
    PR_ALL=$(grep -c "$l" "$LDIR/storage.log" || true)
    PR_NEW=$(grep -cE "$l (a new epoch|a validator asks about a new epoch)" "$LDIR/storage.log" || true)
}
looks_now() { grep -c "looked for a header:" "$LDIR/storage.log" || true; }

step21() {
    STEPS_RUN="$STEPS_RUN 21"
    LIGHT_NEEDED=1
    local H0 H i l0 l1 t last since
    wait_cond "the light node has a verified context" $(( 2 * E )) light_ready
    H0=$(next_boundary); [ $(( H0 - $(tip_of 1) )) -ge 5 ] || H0=$(( H0 + E ))
    wait_tip $(( H0 - 3 ))
    l0=$(looks_now)
    for i in 0 1 2; do
        H=$(( H0 + i * E ))
        wait_tip $(( H + E - 3 ))
        proofs_of "$H"
        [ "$PR_NEW" = 1 ] && [ "$PR_ALL" -le 2 ] || die "21: epoch $H: $PR_NEW proofs because the epoch is new, $PR_ALL in all; expected 1 and at most 2"
    done
    l1=$(looks_now)
    [ $(( l1 - l0 )) -le 9 ] || die "21: $(( l1 - l0 )) looks for a header in three epochs, expected at most 9"
    ok "21: three epochs ($H0 to $H) with a block every few seconds: one proof each for the new epoch, $(( l1 - l0 )) looks for a header"
    # nobody sends a transaction: the chain makes a block a minute by itself
    H=$(( H + E )); l0=$(looks_now); last=$(tip_of 1); since=$(date +%s)
    info "21: idle from tip $last to $(( H + 5 ))"
    while [ "$(tip_of 1)" -lt $(( H + 5 )) ]; do
        light_alive || die "21: the light node is not running"
        t=$(tip_of 1)
        if [ "$t" != "$last" ]; then last=$t; since=$(date +%s); fi
        [ $(( $(date +%s) - since )) -lt 200 ] || die "21: the idle chain stands at $last"
        sleep 5
    done
    proofs_of "$H"; l1=$(looks_now)
    [ "$PR_NEW" = 1 ] && [ "$PR_ALL" -le 2 ] || die "21: idle chain, epoch $H: $PR_NEW proofs because the epoch is new, $PR_ALL in all; expected 1 and at most 2"
    [ $(( l1 - l0 )) -le 3 ] || die "21: idle chain: $(( l1 - l0 )) looks for a header, expected at most 3"
    [ "$(skv block_ms)" -gt 0 ] || die "21: the pace of the chain is not measured (block_ms=$(skv block_ms))"
    ok "21: idle chain, epoch $H: one proof for the new epoch, $PR_ALL in all, $(( l1 - l0 )) looks for a header, block_ms=$(skv block_ms)"
    wait_tip $(( H + E + E / 2 + 1 ))
    bits_ok "$H" || die "21: no committed report for epoch $H"
    [ "$REP_Y" = "$REP_I" ] || die "21: epoch $H, begun on the idle chain: the light node's bit is set by $REP_Y of $REP_I seats, expected all of them"
    ok "21: epoch $H, begun on the idle chain: the light node is OK in $REP_Y of $REP_I reports (all)"
}

join_node7() {       # node 7 becomes the fifth storage member (once)
    local fp7; fp7=$(fp_lc "$(node_keys 7)")
    if [ -z "$(registry_row 1 "$fp7")" ]; then claim_leaf "$(node_keys 7)" 7; register_node 7; fi
    wait_cond "node7 a member of a frozen set" $(( 3 * E )) "in_set 1 \"\$(( \$(tip_of 1) / E * E ))\" $fp7"
}

step18() {
    STEPS_RUN="$STEPS_RUN 18"
    LIGHT_NEEDED=1
    local k tmp k_end pumper s0=0 low sz deadline
    k=$(( $(tip_of 1) / P + 1 )); k_end=$(( k * P )); tmp="$LDIR/segments/seg-$k.dat.tmp"
    [ ! -e "$LDIR/segments/seg-$k.ok" ] || die "18: segment $k is built already"
    wait_tip $(( k_end - 1 ))
    ( pump_to $(( k_end + 2 )) ) & pumper=$!
    deadline=$(( $(date +%s) + 300 ))
    while :; do
        s0=$(stat -c %s "$tmp" 2>/dev/null || echo 0)
        [ "$s0" -lt 1000000 ] || break
        [ ! -e "$LDIR/segments/seg-$k.ok" ] || break
        [ "$(date +%s)" -lt "$deadline" ] || die "18: no build of segment $k was seen in 300 s"
        sleep 0.01
    done
    stop_light KILL
    wait "$pumper" || die "18: the pump failed"
    if [ -e "$LDIR/segments/seg-$k.ok" ]; then
        start_light
        missing "18: segment $k was complete before the build could be interrupted"
        return 0
    fi
    s0=$(stat -c %s "$tmp"); low="$s0"
    ok "18: SIGKILL while segment $k was being built: $s0 bytes written, not complete (tip $(tip_of 1))"
    # started here and not by start_light, which sleeps two seconds: the size is
    # watched from the first moment
    ( cd "$LDIR" || exit 1
      nohup "$LIGHT" storage run --data "$LDIR" --chain-id "$CHAIN_HEX" \
        "${NODE_ARGS[@]}" "${LOCAL[@]}" >> "$LDIR/run.out" 2>&1 & echo $! > "$LDIR/run.pid" )
    while [ ! -e "$LDIR/segments/seg-$k.ok" ]; do
        [ "$(date +%s)" -lt "$deadline" ] || die "18: segment $k was not finished after the restart"
        sz=$(stat -c %s "$tmp" 2>/dev/null || echo "$low")      # renamed at the end
        [ "$sz" -ge "$low" ] || low="$sz"
        sleep 0.01
    done
    light_alive || die "18: the light node ended after the restart"
    [ "$low" -ge $(( s0 - 131072 )) ] || die "18: after the restart the partial file fell from $s0 to $low bytes"
    ok "18: restarted: the partial file never fell below $low of $s0 bytes; the build went on"
    fresh_segment 18 "$k"
}

step9() {
    STEPS_RUN="$STEPS_RUN 9"
    LIGHT_NEEDED=1
    local k j K2 newest t
    join_node7
    # the oldest file that was taken away and is still on the disk
    k=""
    for j in $(held_ks); do
        [ -n "$(q1 "SELECT 1 FROM v2_storage_assign WHERE node_fp = X'$LFP' AND k = $j LIMIT 1;")" ] || continue
        [ -z "$(q1 "SELECT 1 FROM v2_storage_assign WHERE node_fp = X'$LFP' AND k = $j AND to_h IS NULL;")" ] || continue
        k="$j"; break
    done
    [ -n "$k" ] || { missing "9: no file of the light node was taken away (the keys of this run)"; return 0; }
    K2=$(( k + 7 ))
    info "9: segment $k was taken away and is on the disk; it leaves the 7 newest files with segment $K2 (height $(( K2 * P )))"
    [ "$(tip_of 1)" -lt $(( K2 * P - E )) ] || die "9: the tip $(tip_of 1) is too far to see segment $k go"
    while [ "$(tip_of 1)" -lt $(( K2 * P - 3 )) ]; do
        t=$(( $(tip_of 1) + 4 * E )); [ "$t" -le $(( K2 * P - 3 )) ] || t=$(( K2 * P - 3 ))
        pump_to "$t"
        light_alive || die "9: the light node ended at tip $(tip_of 1)"
        [ -s "$LDIR/segments/seg-$k.ok" ] || die "9: segment $k was deleted at tip $(tip_of 1), before segment $K2 existed"
    done
    ok "9: segment $k stayed on the disk up to tip $(tip_of 1) (files [$(echo $(held_ks))])"
    wait_cond "segment $k deleted" $(( DELAY + 2 * E )) "test ! -e '$LDIR/segments/seg-$k.ok' && test ! -e '$LDIR/segments/seg-$k.dat'"
    newest=$(held_ks | tail -1)
    [ "$newest" -ge "$K2" ] || die "9: segment $k was deleted while the newest file was $newest"
    for j in $(hold_expected $(( $(tip_of 1) / E * E ))) $(seq $(( newest - 6 )) "$newest"); do
        [ -s "$LDIR/segments/seg-$j.ok" ] || die "9: segment $j is gone too (assigned, or among the 7 newest)"
    done
    wait_cond "status counts and files = the witness's hold list" $(( 4 * E )) expected_matches
    ok "9: segment $k deleted at tip $(tip_of 1), after segment $K2 was complete; kept: [$(echo $(held_ks))], assigned [$(echo $CMP_EXP)]"
}

step19() {
    STEPS_RUN="$STEPS_RUN 19"
    LIGHT_NEEDED=1
    local k="" X="" n j H B port nd nlog deadline got
    if ! grep -qa NODUS_FAULT_STFETCH_NOT_HELD "$SRV" 2>/dev/null; then missing "19: nodus-server is not a -DQGP_FAULT_INJECT=ON build"; return 0; fi
    join_node7
    # a file of the light node and the one full member that does not hold it
    for j in $(cur_ks); do
        [ "$(q1 "SELECT published_height FROM v2_storage_segments WHERE k = $j;")" -le $(( $(tip_of 1) - E )) ] || continue
        for n in 4 5 6 7; do
            [ -n "$(q1 "SELECT 1 FROM v2_storage_assign WHERE k = $j AND to_h IS NULL AND node_fp = X'$(fp_lc "$(node_keys "$n")")';")" ] || { k="$j"; X="$n"; }
        done
        [ -z "$k" ] || break
    done
    [ -n "$k" ] || { missing "19: the light node holds no file that another member lacks (the keys of this run)"; return 0; }
    nd="$(stagef_node_dir "$X")"; nlog="$(node_log "$X")"
    info "19: segment $k is held by the light node and not by node$X"
    wipe_node "$X"
    sync_node 19 "$X" idle
    for j in $(sq 1 "SELECT k FROM v2_storage_assign WHERE to_h IS NULL AND node_fp = X'$(fp_lc "$(node_keys "$X")")' ORDER BY k;"); do
        wait_cond "node$X's seg-$j.ok" $(( 3 * E )) test -s "$nd/data/segments/seg-$j.ok"
    done
    [ ! -e "$nd/data/segments/seg-$k.ok" ] || die "19: node$X has segment $k already"
    # it missed probes while it was away; three epochs in a row would make it skipped,
    # and a skipped node is given nothing: one whole epoch with it back must be settled
    H=$(next_boundary); all_nodes_at $(( H + 2 * E ))
    n=$(registry_row 1 "$(fp_lc "$(node_keys "$X")")" | cut -d'|' -f3)
    [ "$n" = 0 ] || die "19: node$X's fail_streak is $n after its whole epoch $H was settled (expected 0)"
    # from here every other full node answers "not held" (fault build), holders too. Not
    # by closing connections as in step 6: a validator that cannot reach node X does not
    # count it, and a skipped node is given nothing
    for n in $(seq 1 "$N"); do [ "$n" = "$X" ] || : > "$(stagef_node_dir "$n")/fetch_not_held"; done
    # the owner takes the light node out, early in an epoch
    H=$(next_boundary); wait_tip $(( H + 1 ))
    port=$(stagef_tcp_port 1)
    "$CLI" -s 127.0.0.1 -p "$port" storage exit --keys "$OWNER_KEYS" --node-fp "$LFP" \
        --submit "127.0.0.1:$port" > "$LOGD/exit_light19.log" 2>&1 || { cat "$LOGD/exit_light19.log" >&2; die "19: storage exit was refused"; }
    B=$(( H + E )); all_nodes_at "$B"
    ! in_set 1 "$B" "$LFP" || die "19: the light node is still in the set of $B (row $(registry_row 1 "$LFP"))"
    [ -n "$(q1 "SELECT 1 FROM v2_storage_assign WHERE k = $k AND from_h = $B AND to_h IS NULL AND node_fp = X'$(fp_lc "$(node_keys "$X")")';")" ] \
        || die "19: at $B segment $k was not given to node$X"
    ok "19: the light node is no member from $B on; node$X was given segment $k at $B; every other node answers 'not held'"
    # by the clock and not by blocks: an idle chain stays inside the epoch
    deadline=$(( $(date +%s) + 600 ))
    until [ -s "$nd/data/segments/seg-$k.ok" ]; do
        [ "$(tip_of 1)" -lt $(( B + E )) ] && [ "$(date +%s)" -lt "$deadline" ] \
            || die "19: node$X did not get segment $k in the epoch of $B (tip $(tip_of 1)): $(grep -a "segment $k" "$nlog" | tail -3)"
        sleep 1
    done
    [ "$(tip_of 1)" -lt $(( B + E )) ] && [ "$(skv state)" = 9 ] || die "19: at the end of the download the tip is $(tip_of 1), the light node's state $(skv state) (9 = released, serving the last epoch)"
    got=$(sed -n "s/.*segment $k: complete, \([0-9]*\) pieces from ${LFP:0:64}.*/\1/p" "$nlog" | tail -1)
    [ -n "$got" ] || die "19: node$X's log does not say that segment $k came from the light node: $(grep -a "segment $k: complete" "$nlog" || echo none)"
    cmp -s "$nd/data/segments/seg-$k.dat" "$LDIR/segments/seg-$k.dat" || die "19: node$X's seg-$k.dat differs from the light node's"
    ok "19: node$X got segment $k ($got pieces) from the released light node at tip $(tip_of 1), byte-equal"
    unblock_all
    wait_tip $(( B + E + 1 ))
    wait_cond "the light node says that it is out" $(( 2 * E )) 'test "$(skv state)" = 10'
    lt status > "$LOGD/status_out19.out" 2>&1 || true
    grep -q 'The node does nothing now' "$LOGD/status_out19.out" || die "19: \`status\` does not say that the node does nothing now: $(cat "$LOGD/status_out19.out")"
    [ -s "$LDIR/segments/seg-$k.ok" ] || die "19: seg-$k.ok is gone from the light node's disk (the user removes the files, not the program)"
    ok "19: an epoch later: state 10, \"The node does nothing now\"; it still runs and its files stay: [$(echo $(held_ks))]"
}

# ═════════ the storage-offline rule: steps 22 to 29 (header: THE STORAGE-OFFLINE RULE) ═════════
OFFLINE_MODEL="$S_DIR/tools/storage_offline_model.py"
LIM=4                                   # the value voted in step 22
OLD_SRV="${LS_OLD_SERVER:-}"            # the previous release's nodus-server (step 22)
OLD_NODE="${LS_OLD_NODE:-2}"
OFFLINE_MARK='the STORAGE_FAIL_LIMIT history is unreadable'    # in the new nodus-server only
ALIVE=()
only_offline() {      # --steps names nothing but steps 22 to 29
    local s; [ -n "$STEPS" ] || return 1
    for s in ${STEPS//,/ }; do case "$s" in 22|23|24|25|26|27|28|29) ;; *) return 1 ;; esac; done
    return 0
}
# a node is found by its executable: stop it as the old and as the new program
stop_node_any() {
    local n="$1" save="$STAGEF_NODUS_BIN" b
    for b in "$SRV" ${OLD_SRV:+"$OLD_SRV"}; do
        STAGEF_NODUS_BIN="$b"; stagef_stop_node "$n" TERM >/dev/null 2>&1 || true
    done
    STAGEF_NODUS_BIN="$save"
}
# everything this run started is stopped on exit, after a [FAIL] too (pids: the light
# node's run.pid checked against its command line, the nodes' own executables)
offline_cleanup() {
    local n i
    trap - EXIT
    if light_alive; then
        kill -TERM "$(light_pid)" 2>/dev/null || true
        for i in $(seq 1 40); do light_alive || break; sleep 0.5; done
        if light_alive; then kill -KILL "$(light_pid)" 2>/dev/null || true; fi
    fi
    rm -f "${LDIR:?}/run.pid"
    for n in $(seq 1 "$N"); do stop_node_any "$n"; done
}
offline_gate() {      # STEP — the build facts steps 22 to 29 need; 0, or [MISSING COVERAGE] and 1
    local T="$1" w
    [ "$E" = 15 ] || { missing "$T: E = $E: steps 22 to 29 are laid out for E = 15"; return 1; }
    grep -qa -- "$OFFLINE_MARK" "$SRV" 2>/dev/null \
        || { missing "$T: nodus-server carries no storage-offline code (no \"$OFFLINE_MARK\" in the binary)"; return 1; }
    w=$(timeout 60 "$CLI" -s 127.0.0.1 -p 14999 governance propose 2>&1 | sed -n 's/.*The vote lasts \([0-9][0-9]*\) blocks.*/\1/p' | head -1 || true)
    [ "$w" = 45 ] || { missing "$T: the voting window of nodus-cli is '${w:-?}' blocks, not 45 (-DDNAC_GOV_WINDOW_BLOCKS=45)"; return 1; }
    WINDOW="$w"
    return 0
}
alive_all() { local n; ALIVE=(); for n in $(seq 1 "$N"); do ALIVE+=("$n"); done; }
alive_at() {          # HEIGHT — every ALIVE node has committed it
    local n; wait_tip "$1"
    for n in "${ALIVE[@]}"; do wait_cond "node$n at height $1" 8 "test \"\$(tip_of $n)\" -ge $1"; done
}
# caught_up LABEL HEIGHT — every ALIVE node has committed HEIGHT, which node 1 has: a node commits a block a
# moment after the others, so a comparison across nodes first lets each reach the height. No pump; a node
# that commits nothing for 60 s below HEIGHT is a FAIL
caught_up() {
    local n last t since
    for n in "${ALIVE[@]}"; do
        last=$(tip_of "$n"); since=$(date +%s)
        while [ "$last" -lt "$2" ]; do
            [ $(( $(date +%s) - since )) -lt 60 ] || die "$1: node$n stands at height $last, below $2"
            sleep 0.2; t=$(tip_of "$n")
            if [ "$t" != "$last" ]; then last="$t"; since=$(date +%s); fi
        done
    done
}
alive_equal() {       # LABEL SQL — the same text on every ALIVE node; printed
    local n r first="" fs=0
    caught_up "$1" "$(tip_of 1)" >&2
    for n in "${ALIVE[@]}"; do
        r=$(sq "$n" "$2")
        [ "$r" != ERR ] || die "$1: node$n could not read it"
        if [ "$fs" = 0 ]; then first="$r"; fs=1; elif [ "$r" != "$first" ]; then die "$1: node$n differs: '$r' vs '$first'"; fi
    done
    printf '%s' "$first"
}
same_roots() {        # LABEL FROM TO — full root and block id of EVERY height FROM..TO equal on every ALIVE node
    local r n first="" fs=0 want=$(( $3 - $2 + 1 ))
    caught_up "$1" "$3"
    for n in "${ALIVE[@]}"; do
        r=$(sq "$n" "SELECT COUNT(*)||'#'||COALESCE(group_concat(x, ','),'') FROM (SELECT global_height||':'||hex(global_root)||'/'||hex(block_id) AS x FROM v2_blocks WHERE global_height BETWEEN $2 AND $3 ORDER BY global_height);")
        [ "$r" != ERR ] || die "$1: node$n could not be read"
        [ "${r%%#*}" = "$want" ] || die "$1: node$n has ${r%%#*} of the $want heights $2..$3"
        if [ "$fs" = 0 ]; then first="$r"; fs=1; elif [ "$r" != "$first" ]; then die "$1: node$n DIFFERS from node${ALIVE[0]} somewhere in the heights $2..$3"; fi
    done
    ok "$1: the full root and block id of every height $2..$3 identical on ${#ALIVE[@]} node(s)"
}
rule_limit_at() {     # X — L of the rule in effect at X (0 = the old rule): the latest row of 28 with effective_block <= X, in 3..72
    local v; v=$(sq 1 "SELECT COALESCE((SELECT new_value FROM chain_config_history WHERE param_id = 28 AND effective_block <= $1 ORDER BY effective_block DESC LIMIT 1),0);")
    case "$v" in ''|*[!0-9]*) die "the rows of setting 28 are unreadable ('$v')" ;; esac
    if [ "$v" -ge 3 ] && [ "$v" -le 72 ]; then echo "$v"; else echo 0; fi
}
first_mod() { local v="$1"; while [ $(( v % E )) != "$2" ]; do v=$(( v + 1 )); done; echo "$v"; }
prop_key() { printf '%08x%016x' "$1" "$2" | tr 'a-f' 'A-F'; }          # PARAM EFFECTIVE
prop_rows() { sq "$2" "SELECT COUNT(*) FROM v2_gov_proposals WHERE hex(pkey) = '$1';"; }     # KEY NODE
vote_rows() { sq 1 "SELECT COUNT(*) FROM v2_gov_votes WHERE substr(hex(pkey), 1, 24) = '$1';"; }
tool_cfg() {          # NODE -> the two-key tool config `governance` needs (test_cmt_hf11.sh)
    local nd; nd="$(stagef_node_dir "$1")"
    printf '{"identity_path": "%s", "data_path": "%s"}\n' "$nd/identity" "$nd/data" > "$nd/cli-tool-ls.json"
    echo "$nd/cli-tool-ls.json"
}
gov_cli_try() {       # NODE LOG ARGS... — nodus-cli governance ... on that node, own key; rc of the CLI
    local n="$1" log="$2" grc=0; shift 2
    "$CLI" -s 127.0.0.1 -p "$(stagef_tcp_port "$n")" -i "$(node_keys "$n")" governance "$@" \
        --config "$(tool_cfg "$n")" > "$log" 2>&1 < /dev/null || grc=$?
    return "$grc"
}
gov_cli() {           # as gov_cli_try; a refusal is a FAIL
    local n="$1" log="$2" grc=0; shift 2
    gov_cli_try "$n" "$log" "$@" || grc=$?
    [ "$grc" = 0 ] || { cat "$log" >&2; die "nodus-cli governance $1 on node$n exited $grc (see $log)"; }
}
load_seats() {        # the committee as `governance status` prints it: $LOGD/seats.txt = index|fp16|power
    local out="$LOGD/gauge.out" n f
    "$CLI" -s 127.0.0.1 -p "$(stagef_tcp_port 1)" governance status > "$out" 2>&1 || { cat "$out" >&2; die "governance status failed"; }
    sed -n 's/^  seat \([0-9][0-9]*\) fp=\([0-9a-f]*\)\.\.\. power \([0-9][0-9]*\) .*/\1|\2|\3/p' "$out" > "$LOGD/seats.txt"
    [ "$(grep -c . "$LOGD/seats.txt")" = "$N" ] || die "governance status lists $(grep -c . "$LOGD/seats.txt") seats, expected $N (see $out)"
    for n in $(seq 1 "$N"); do
        f=$(fp_lc "$(node_keys "$n")")
        grep -q "^[0-9]*|${f:0:16}|" "$LOGD/seats.txt" || die "node$n (fingerprint ${f:0:16}..) has no seat in $LOGD/seats.txt"
    done
}
seat_of_node() { local f; f=$(fp_lc "$(node_keys "$1")"); sed -n "s/^\([0-9]*\)|${f:0:16}|.*/\1/p" "$LOGD/seats.txt"; }
node_of_fp() {        # FP (128 hex) -> node number, "" if none
    local n; for n in $(seq 1 "$N"); do [ "$(fp_lc "$(node_keys "$n")")" != "$1" ] || { echo "$n"; return 0; }; done
}
restart_on() {        # NODE NEWBIN OLDBIN — stop the node running OLDBIN, start it on NEWBIN, no wipe
    local n="$1" bin="$2" old="$3" src=0 save="$STAGEF_NODUS_BIN"
    STAGEF_NODUS_BIN="$old"; stagef_stop_node "$n" TERM || src=$?
    STAGEF_NODUS_BIN="$save"
    [ "$src" = 0 ] || [ "$src" = 1 ] || die "stopping node$n failed (rc $src)"
    STAGEF_NODUS_BIN="$bin"
    stagef_spawn_node "$n" || { STAGEF_NODUS_BIN="$save"; die "node$n did not come back on $bin"; }
    STAGEF_NODUS_BIN="$save"
    ok "node$n restarted on $(readlink -f "$bin")"
}
node_near_tip() { [ $(( $(tip_of 1) - $(tip_of "$1") )) -le 2 ]; }

# ── idle blocks: the pump overshoots by up to 2, an idle chain makes a block a minute ──
# idle_to HEIGHT — no pump; waits for the tip of node 1 to reach exactly HEIGHT; a tip past
# it, or no block for three empty-block intervals, is a FAIL
idle_to() {
    local want="$1" t last since stall
    stall=$(( 3 * STAGEF_CMT_EMPTY_INTERVAL_MS / 1000 + 30 ))
    last=$(tip_of 1); since=$(date +%s)
    while [ "$last" -lt "$want" ]; do
        sleep 0.2; t=$(tip_of 1)
        [ "$t" -le "$want" ] || die "idle: the tip $t is past $want"
        if [ "$t" != "$last" ]; then last="$t"; since=$(date +%s); fi
        [ $(( $(date +%s) - since )) -lt "$stall" ] || die "idle: no block for ${stall} s at tip $last (waiting for $want)"
    done
    [ "$(tip_of 1)" = "$want" ] || die "idle: the tip is $(tip_of 1), wanted $want"
}

# ── THE LEDGER (header): every settled epoch compared with the table ──
LG_NEXT=""; LG_LAST=""; LG_CAP=""; LG_BUSY=0
LG_OFF=""             # fps of full nodes a step has stopped or wiped: their seats' reward may differ
ledger_arm() {        # LAST_EPOCH — follow the settlement of every epoch H <= LAST_EPOCH from now on
    local t; t=$(tip_of 1)
    mkdir -p "$LOGD/ep"; : > "$LOGD/ledger.tsv"
    LG_NEXT=$(( ((t - 2 * E) / E + 1) * E )); LG_LAST="$1"; LG_CAP=""
    ledger_tick "$t"
}
ledger_arm_open() { ledger_arm 999999999; }
ledger_capture() {    # H — the inputs of epoch H, at the last tips before its settlement prunes the reports
    local H="$1" B=$(( $1 + 2 * E )) f="$LOGD/ep/$1.cap" L pool mem rep acc pay=0
    L=$(rule_limit_at "$H")
    pool=$(sq 1 "SELECT balance FROM v2_treasury WHERE pool_id = 1;")
    mem=$(sq 1 "SELECT 'mem|'||lower(hex(sm.node_fp))||'|'||me.held_union||'|'||sm.grace_until||'|'||COALESCE((SELECT s2.fail_streak FROM v2_storage_set_members s2 WHERE s2.epoch_start = $(( H + E )) AND s2.node_fp = sm.node_fp),-1)||'|'||lower(hex(n.payee_fp)) FROM v2_storage_set_members sm JOIN v2_storage_member_epoch me ON me.epoch_start = sm.epoch_start AND me.node_fp = sm.node_fp JOIN v2_storage_nodes n ON n.node_fp = sm.node_fp WHERE sm.epoch_start = $H ORDER BY sm.node_fp;")
    rep=$(sq 1 "SELECT 'rep|'||seat||'|'||lower(hex(bitmap)) FROM v2_storage_reports WHERE epoch_start = $H ORDER BY seat;")
    acc=$(sq 1 "SELECT 'acc|'||lower(hex(owner_fp))||'|'||amount FROM v2_reward_accrual ORDER BY owner_fp;")
    [ "$pool" != ERR ] && [ "$mem" != ERR ] && [ "$rep" != ERR ] && [ "$acc" != ERR ] || die "ledger: epoch $H could not be read"
    case "$pool" in ''|*[!0-9]*) die "ledger: pool 1 unreadable ('$pool')" ;; esac
    [ -n "$mem" ] || die "ledger: no member rows of epoch $H"
    [ -n "$rep" ] || die "ledger: no committed report of epoch $H (tip $(tip_of 1))"
    [ $(( (B / E) % INTERVAL )) = 0 ] && pay=1
    {
        echo "meta|$H|$L|$P|$pool|$pay|$E"
        sed 's/^/seat|/' "$LOGD/seats.txt"
        printf '%s\n' "$mem" "$rep" "$acc"
        [ -z "${LFP:-}" ] || echo "chk|$OWNER_FP|$LFP"
        for f_off in $LG_OFF; do echo "off|$f_off"; done
    } > "$f"
}
ledger_verify() {     # H — after the settlement at B = H + 2E: the chain against the table
    local H="$1" B=$(( $1 + 2 * E )) n r tq data first="" fs=0 cnt pf="$LOGD/ep/$1.post" out rc=0
    alive_at "$B"
    for n in "${ALIVE[@]}"; do
        r=$(sq "$n" "SELECT (SELECT MAX(global_height) FROM v2_blocks)||'|'||(SELECT balance FROM v2_treasury WHERE pool_id = 1)||'|'||COALESCE((SELECT group_concat(lower(hex(owner_fp))||':'||amount, ',') FROM (SELECT owner_fp, amount FROM v2_reward_accrual ORDER BY owner_fp)),'');")
        [ "$r" != ERR ] || die "ledger: node$n could not be read after the settlement of $H"
        tq="${r%%|*}"; data="${r#*|}"
        [ "$tq" -ge "$B" ] && [ "$tq" -lt $(( B + E )) ] \
            || die "ledger: node$n was read at tip $tq, outside [$B, $(( B + E ))) (the settlement of epoch $H)"
        if [ "$fs" = 0 ]; then first="$data"; fs=1; elif [ "$data" != "$first" ]; then die "ledger: node$n's pool|accruals differ after the settlement of $H: '$data' vs '$first'"; fi
    done
    cnt=$(alive_equal "ledger: counters at $B" "SELECT 'cnt|'||lower(hex(node_fp))||'|'||fail_streak FROM v2_storage_set_members WHERE epoch_start = $B ORDER BY node_fp;")
    {
        echo "pool|${first%%|*}"
        printf '%s\n' "${first#*|}" | tr ',' '\n' | sed -n 's/^\([0-9a-f][0-9a-f]*\):\([0-9][0-9]*\)$/acc|\1|\2/p'
        printf '%s\n' "$cnt"
    } > "$pf"
    out=$(python3 -I "$OFFLINE_MODEL" settle "$LOGD/ep/$H.cap" "$pf") || rc=$?
    if [ "$rc" != 0 ]; then printf '%s\n' "$out" >&2; die "ledger: epoch $H: $(printf '%s\n' "$out" | sed -n 's/^FAIL|//p' | head -1 | grep . || echo "the model gave no answer (rc $rc, see $LOGD/ep/$H.cap and .post)")"; fi
    printf '%s\n' "$out" >> "$LOGD/ledger.tsv"
    info "ledger: epoch $H settled at $B by the rule L=$(rule_limit_at "$H"): $(printf '%s\n' "$out" | sed -n 's/^SUM|[0-9]*|\([0-9]*\)|\([0-9]*\)|\([0-9]*\)$/paid \1, W \2, budget \3/p'); $(printf '%s\n' "$out" | awk -F'|' '$1 == "RES" { n++; c += $11 } END { print c + 0 " of " n " members: the income of the owner compared" }')"
}
ledger_tick() {       # TIP — called by every pump (pump_to) and by drive_to; not re-entered
    local t="$1" H B
    [ "$LG_BUSY" = 0 ] || return 0
    LG_BUSY=1
    while [ -n "$LG_NEXT" ] && [ "$LG_NEXT" -le "$LG_LAST" ]; do
        H=$LG_NEXT; B=$(( H + 2 * E ))
        if [ "$LG_CAP" != "$H" ]; then
            [ "$t" -ge $(( H + E + E / 2 + 1 )) ] || { LG_BUSY=0; return 0; }   # the reports of H come in (H+E, H+E+E/2]
            [ "$t" -lt "$B" ] || die "ledger: the tip $t is past $B: the reports of epoch $H were pruned before they were read"
            ledger_capture "$H"; LG_CAP=$H
        fi
        [ "$t" -ge "$B" ] || { LG_BUSY=0; return 0; }
        ledger_verify "$H"
        LG_NEXT=$(( H + E ))
        t=$(tip_of 1)
    done
    LG_BUSY=0
}
drive_to() {          # TARGET — pump block by block, the ledger ticks at every tip
    local target="$1" last
    last=$(tip_of 1); ledger_tick "$last"
    while [ "$last" -lt "$target" ]; do
        pump_to $(( last + 1 ))
        ledger_tick "$(tip_of 1)"
        last=$(tip_of 1)
    done
}
lg_light() { awk -F'|' -v f="${LFP:0:8}" '$1=="RES" && $3==f' "$LOGD/ledger.tsv"; }       # the light node's rows
lg_of() { awk -F'|' -v f="$1" '$1=="RES" && $3==f' "$LOGD/ledger.tsv"; }                   # FP8
light_on()  { start_light; LIGHT_NEEDED=1; wait_cond "the light node verified a block" $(( 3 * E )) light_ready; }
light_off() { stop_light TERM; LIGHT_NEEDED=0; rm -f "${LDIR:?}/run.pid"; }
offline_prelude() {   # STEP — a copy of "switched": the rule in effect, the committee read
    local T="$1" l
    [ -s "$BASE_DIR/ls_switched" ] || { missing "$T: no $BASE_DIR/ls_switched: run step 22 first and resume from a copy of what it leaves"; return 1; }
    IFS='|' read -r SW_A SW_B1 SW_L SW_TIP SW_EP < "$BASE_DIR/ls_switched"
    [ -n "${LFP:-}" ] || die "$T: no light node folder ($LDIR/fp.txt)"
    l=$(rule_limit_at "$(tip_of 1)")
    [ "$l" = "$LIM" ] || die "$T: the rule in effect is L=$l, not $LIM: this is not a copy of \"switched\""
    alive_all; load_seats
    OWNER_FP=$(tr 'A-F' 'a-f' < "$OWNER_KEYS/nodus.fp")
    mkdir -p "$LOGD/ep"
    return 0
}
r_param25() { q1 "SELECT COALESCE((SELECT new_value FROM chain_config_history WHERE param_id = 25 ORDER BY effective_block DESC LIMIT 1),4);"; }

# assignment facts, computed here from committed rows
holders_now() {       # K -> member fps with a current row, sorted, comma-joined
    q1 "SELECT COALESCE(group_concat(f, ','), '') FROM (SELECT lower(hex(node_fp)) AS f FROM v2_storage_assign WHERE k = $1 AND to_h IS NULL ORDER BY node_fp);"
}
eligible_at() {       # B -> the members of set(B) with counter < L, sorted, comma-joined
    q1 "SELECT COALESCE(group_concat(f, ','), '') FROM (SELECT lower(hex(node_fp)) AS f FROM v2_storage_set_members WHERE epoch_start = $1 AND fail_streak < $LIM ORDER BY node_fp);"
}
n_new_of() {          # B FP -> the old files FP newly holds at B, from the assignment rows
    q1 "SELECT COUNT(*) FROM v2_storage_assign a JOIN v2_storage_segments s ON s.k = a.k WHERE a.node_fp = X'$2' AND a.from_h = $1 AND a.to_h IS NULL AND s.published_height <= $1 - $E AND NOT EXISTS (SELECT 1 FROM v2_storage_assign p WHERE p.k = a.k AND p.node_fp = a.node_fp AND p.from_h <= $1 - $E AND (p.to_h IS NULL OR p.to_h > $1 - $E));"
}
takeover_check() {    # T B FP — FP took files over at B: n_new and grace_until are what the rows say
    local T="$1" B="$2" fp="$3" nn mn gu
    nn=$(n_new_of "$B" "$fp")
    mn=$(q1 "SELECT n_new FROM v2_storage_member_epoch WHERE epoch_start = $B AND node_fp = X'$fp';")
    gu=$(q1 "SELECT grace_until FROM v2_storage_set_members WHERE epoch_start = $B AND node_fp = X'$fp';")
    [ "$nn" -gt 0 ] || die "$T: ${fp:0:8} has no old file newly assigned at $B"
    [ "$mn" = "$nn" ] || die "$T: ${fp:0:8}: n_new in v2_storage_member_epoch is $mn, the assignment rows give $nn"
    [ "$gu" = $(( B + nn * E )) ] || die "$T: ${fp:0:8}: grace_until is $gu, expected $B + $nn * $E = $(( B + nn * E ))"
    TK_NN="$nn"; TK_GU="$gu"
}

# ═════════════════════════ step 22: the switch ═══════════════════════
PROBE_VALUE=6
refused_by_node() {   # LOG — nodus-cli got past its own checks and the NODE said no
    grep -q '^envelope built:' "$1" && grep -q 'dnac_spend RPC failed' "$1" && ! grep -q '^accepted:' "$1"
}
probe_send() {        # NAME WANTTIP — one send, the tip of node 1 read right before and right after
    local name="$1" want="$2"
    PR_T0=$(tip_of 1)
    [ "$PR_T0" = "$want" ] || die "22: $name: the tip is $PR_T0 before the send, wanted $want: the check shows nothing"
    PR_LOG="$LOGD/probe_$name.log"; PR_RC=0
    gov_cli_try 1 "$PR_LOG" propose --param-id 28 --value "$PROBE_VALUE" --effective "$PROBE_EP" || PR_RC=$?
    PR_T1=$(tip_of 1)
}
step22() {
    STEPS_RUN="$STEPS_RUN 22"
    local T=22 A B1 EH t0 R0 PH T1 KEY n lt1 lt2 nvotes PKEY pk_ph
    offline_gate 22 || return 0
    if [ ! -x "$OLD_SRV" ] || grep -qa -- "$OFFLINE_MARK" "$OLD_SRV" 2>/dev/null; then
        missing "22: LS_OLD_SERVER ('${OLD_SRV}') is not an executable nodus-server of the previous release (it must not carry \"$OFFLINE_MARK\")"; return 0
    fi
    case "$OLD_NODE" in 4|5|6|7|1|3) die "22: LS_OLD_NODE=$OLD_NODE: node 1 is the reference, 3 the pump funder, 4 to 7 storage members" ;; esac
    [ "$(registry_row 1 "$LFP" | cut -d'|' -f1)" = 1 ] || die "22: the light node is not a registered member (steps 1 to 3 first)"
    [ "$(q1 "SELECT COUNT(*) FROM chain_config_history WHERE param_id = 28;")" = 0 ] || die "22: a row of setting 28 exists: the switch is made once per chain"
    alive_all; load_seats
    OWNER_FP=$(tr 'A-F' 'a-f' < "$OWNER_KEYS/nodus.fp")
    light_on
    join_node7
    [ -n "$(cur_ks)" ] || { missing "22: with five members the light node holds no file (the keys of this run)"; return 0; }
    # the previous release on node $OLD_NODE from here to A - 2
    restart_on "$OLD_NODE" "$OLD_SRV" "$SRV"
    wait_cond "node$OLD_NODE caught up on the previous release" 40 "node_near_tip $OLD_NODE"
    R0=$(tip_of 1)
    # the vote: A late in its epoch, the count (proposal + 45) and the grace floor (15) below it
    t0="$R0"
    A=$(first_mod $(( t0 + 90 )) $(( E - 3 ))); B1=$(( (A + E - 1) / E * E ))
    PROBE_EP=$(first_mod $(( A + 75 )) $(( E - 3 )))
    info "22: tip $t0: A = $A (A mod E = $(( A % E ))), B1 = $B1, the probe proposal's effective height $PROBE_EP"
    gov_cli 1 "$LOGD/g22_propose.log" propose --param-id 28 --value "$LIM" --effective "$A"
    KEY=$(prop_key 28 "$A")
    wait_cond "the proposal landed" 20 '[ "$(prop_rows "$KEY" 1)" = 1 ]'
    PH=$(q1 "SELECT proposal_height FROM v2_gov_proposals WHERE hex(pkey) = '$KEY';"); T1=$(( PH + WINDOW ))
    [ "$A" -ge $(( T1 + 1 + 15 )) ] || die "22: A $A is below the tally block $T1 + 1 + the grace 15"
    nvotes=0
    for n in $(seq 1 "$N"); do
        [ "$n" != "$OLD_NODE" ] || continue
        gov_cli "$n" "$LOGD/g22_vote_node$n.log" vote --param-id 28 --effective "$A" --option yes
        nvotes=$(( nvotes + 1 ))
    done
    wait_cond "the votes landed" 20 "[ \"\$(vote_rows $KEY)\" = $nvotes ]"
    ledger_arm "$B1"                        # every settlement from here to the epoch B1 against the table
    drive_to $(( T1 + 1 ))
    [ "$(alive_equal "22: the row" "SELECT new_value||'|'||commit_block FROM chain_config_history WHERE param_id = 28 AND effective_block = $A;")" = "$LIM|$T1" ] \
        || die "22: the row (28, $A) is not $LIM committed at the count block $T1"
    [ "$(alive_equal "22: the status" "SELECT status FROM v2_gov_proposals WHERE hex(pkey) = '$KEY';")" = 3 ] || die "22: the proposal is not PASSED on 7/7"
    ok "22: the row (28, A=$A, value $LIM) committed at the count block $T1, identical on 7/7 (node$OLD_NODE on the previous release); the proposal PASSED ($nvotes yes of $N seats)"
    same_roots "22: the previous release and the new one, every height up to and across the count block" "$R0" "$(tip_of 1)"
    [ "$(rule_limit_at $(( A - 1 )))" = 0 ] && [ "$(rule_limit_at "$A")" = "$LIM" ] || die "22: the rule is not the old one at A - 1 and L=$LIM at A"
    # ── the height of admission: the chain idle, the tip exactly A - 2, then A - 1 ──
    drive_to $(( A - 8 ))
    [ "$(tip_of 1)" -le $(( A - 4 )) ] || die "22: the pump stopped at tip $(tip_of 1), too close to A - 2 = $(( A - 2 )) to wait for it idle"
    idle_to $(( A - 2 ))
    probe_send at_Aminus2 $(( A - 2 ))
    [ "$PR_T1" = "$PR_T0" ] || die "22: the tip moved from $PR_T0 to $PR_T1 during the send at A - 2: the check shows nothing"
    [ "$PR_RC" != 0 ] || die "22: a proposal for setting 28 at tip A - 2 = $PR_T0 was ACCEPTED (the chain admits it at the height of A, not A - 1): $(tail -3 "$PR_LOG")"
    refused_by_node "$PR_LOG" || die "22: the send at A - 2 failed, but not as the node's answer (no 'envelope built:' then 'dnac_spend RPC failed'; nodus-cli's own check?): $(tail -3 "$PR_LOG")"
    PKEY=$(prop_key 28 "$PROBE_EP")
    for n in $(seq 1 "$N"); do
        [ "$(tip_of "$n")" = $(( A - 2 )) ] || die "22: node$n is at tip $(tip_of "$n"), not A - 2 = $(( A - 2 ))"
        [ "$(prop_rows "$PKEY" "$n")" = 0 ] || die "22: node$n holds a proposal row for (28, $PROBE_EP) after the refusal"
    done
    ok "22: tip A - 2 = $PR_T0 before and after: the node refused the proposal ($(grep -o 'dnac_spend RPC failed[^)]*)' "$PR_LOG" | head -1)); no proposal row on 7/7"
    idle_to $(( A - 1 ))
    for n in $(seq 1 "$N"); do [ "$(prop_rows "$PKEY" "$n")" = 0 ] || die "22: a proposal row for (28, $PROBE_EP) appeared on node$n in block A - 1"; done
    probe_send at_Aminus1 $(( A - 1 ))
    [ "$PR_RC" = 0 ] && grep -q '^accepted: mempool CheckTx approved' "$PR_LOG" || { cat "$PR_LOG" >&2; die "22: the same proposal at tip A - 1 = $PR_T0 was NOT accepted (rc $PR_RC)"; }
    [ "$PR_T1" -ge "$PR_T0" ] && [ "$PR_T1" -le "$A" ] || die "22: the tip went from $PR_T0 to $PR_T1 during the send at A - 1"
    ok "22: tip A - 1 = $PR_T0: the same proposal was accepted (setting 28 is defined at A)"
    # the previous release stops before A - 1; the others go on
    ALIVE=(); for n in $(seq 1 "$N"); do [ "$n" = "$OLD_NODE" ] || ALIVE+=("$n"); done
    wait_cond "the proposal in a block" 10 '[ "$(prop_rows "$PKEY" 1)" = 1 ]'
    pk_ph=$(q1 "SELECT proposal_height FROM v2_gov_proposals WHERE hex(pkey) = '$PKEY';")
    [ "$pk_ph" -ge "$A" ] || die "22: the accepted proposal landed at $pk_ph, below A = $A"
    lt1=$(tip_of "$OLD_NODE")
    [ "$lt1" -le $(( A - 2 )) ] || die "22: node$OLD_NODE (previous release) committed past A - 2: its tip is $lt1"
    drive_to $(( A + 6 ))
    lt2=$(tip_of "$OLD_NODE")
    [ "$lt1" = "$lt2" ] && [ "$lt2" -le $(( A - 2 )) ] || die "22: node$OLD_NODE's tip moved ($lt1 -> $lt2) while the six advanced, or is above A - 2"
    grep -qF "UPDATE REQUIRED - a committed chain_config row for parameter id 28 (effective $A)" "$(node_log "$OLD_NODE")" \
        || grep -qF "UPDATE REQUIRED - a committed chain_config row for parameter id 28 (effective $A)" "$(stagef_node_dir "$OLD_NODE")/nodus.log" \
        || die "22: node$OLD_NODE's log has no 'UPDATE REQUIRED ... parameter id 28 (effective $A)' line"
    same_roots "22: the six new programs across A - 1, A" $(( A - 2 )) "$(tip_of 1)"
    ok "22: node$OLD_NODE (previous release) stopped with its tip at $lt2 <= A - 2 while the six passed A = $A"
    # before the second missed boundary (Rule N retires a validator at the second one): restart, no wipe
    [ "$(tip_of 1)" -lt $(( B1 + E - 2 )) ] || die "22: the tip $(tip_of 1) is too late: node$OLD_NODE would miss two boundaries"
    restart_on "$OLD_NODE" "$SRV" "$OLD_SRV"
    alive_all
    wait_cond "node$OLD_NODE caught up through A" 60 "node_near_tip $OLD_NODE"
    # the epochs settled at B1 and B1 + E by the old rule (frozen before A), the epoch B1 by the new
    drive_to $(( B1 + 2 * E + 1 ))
    same_roots "22: the previous release's heights and the new program's, A - 4 to the end" $(( A - 4 )) "$(tip_of 1)"
    same_roots "22: every height from before the vote to the end, all seven" "$R0" "$(tip_of 1)"
    [ "$(alive_equal "22: the row again" "SELECT new_value||'|'||commit_block FROM chain_config_history WHERE param_id = 28 AND effective_block = $A;")" = "$LIM|$T1" ] || die "22: the row differs at the end"
    [ "$(alive_equal "22: the open probe proposal" "SELECT status||'|'||proposal_height FROM v2_gov_proposals WHERE hex(pkey) = '$PKEY';")" = "2|$pk_ph" ] \
        || die "22: the probe proposal is not OPEN with proposal height $pk_ph on 7/7"
    [ "$(rule_limit_at $(( B1 - 1 )))" = "$LIM" ] || die "22: the rule at B1 - 1 is not L=$LIM (A <= B1 - 1 or A = B1)"
    awk -F'|' -v h1="$B1" '$1=="RES" && ($2==h1-2*'"$E"' || $2==h1-'"$E"' || $2==h1)' "$LOGD/ledger.tsv" | grep -q . \
        || die "22: the ledger did not follow the epochs around B1"
    echo "$A|$B1|$LIM|$(tip_of 1)|$PROBE_EP" > "$BASE_DIR/ls_switched"
    ok "22: switched: A=$A B1=$B1 L=$LIM; the epochs $(( B1 - 2 * E )) and $(( B1 - E )) settled by the old rule, $B1 by the new, each equal to the table; the probe proposal (28, $PROBE_EP) is open. The light node and the nodes stop when this script exits: COPY $BASE_DIR then (tip $(tip_of 1))"
}

# ═════════════════════════ step 23: off for two epochs ═══════════════
step23() {
    STEPS_RUN="$STEPS_RUN 23"
    offline_gate 23 || return 0
    offline_prelude 23 || return 0
    local H0 H1 files0 disk0 maxnew nfail row S0 cmp
    S0=$(tip_of 1)
    light_on
    files0=$(cur_ks); [ -n "$files0" ] || { missing "23: the light node holds no file (the keys of this run)"; return 0; }
    disk0=$(held_ks | tr '\n' ' ')
    H0=$(next_boundary); [ $(( H0 - $(tip_of 1) )) -ge 3 ] || H0=$(( H0 + E ))
    ledger_arm_open
    drive_to $(( H0 + 1 ))
    light_off
    info "23: the light node stopped at tip $(tip_of 1) (epoch H0 = $H0 begun)"
    drive_to $(( H0 + 2 * E + 1 ))
    light_on
    H1=$(( H0 + 3 * E ))
    drive_to $(( H1 + 2 * E + 1 ))            # the epoch H1 settled
    maxnew=$(lg_light | awk -F'|' '{ if ($10 + 0 > m) m = $10 + 0 } END { print m + 0 }')
    nfail=$(lg_light | awk -F'|' '$4 == "NOT_OK" { c++ } END { print c + 0 }')
    [ "$nfail" -ge 1 ] || die "23: the light node failed no epoch while it was off (nothing was tested)"
    [ "$maxnew" -ge 1 ] && [ "$maxnew" -lt "$LIM" ] || die "23: the light node's counter reached $maxnew (it must have been above 0 and below L=$LIM)"
    [ "$(cur_ks)" = "$files0" ] || die "23: the light node's assignment changed ([$(echo $files0)] -> [$(echo $(cur_ks))])"
    [ "$(q1 "SELECT COUNT(*) FROM v2_storage_assign WHERE node_fp = X'$LFP' AND to_h IS NOT NULL AND to_h > $S0;")" = 0 ] || die "23: a file of the light node was taken away"
    for k in $disk0; do [ -s "$LDIR/segments/seg-$k.ok" ] || die "23: seg-$k.ok is gone from the light node's disk"; done
    row=$(lg_light | awk -F'|' -v h="$H1" '$2 == h')
    [ -n "$row" ] || die "23: the ledger has no row of the light node for the first whole epoch $H1"
    [ "$(echo "$row" | cut -d'|' -f4)" = OK ] && [ "$(echo "$row" | cut -d'|' -f8)" -gt 0 ] && [ "$(echo "$row" | cut -d'|' -f10)" = 0 ] \
        || die "23: the first whole epoch $H1: the light node is not OK / paid / counter 0 ($row)"
    # what the chain credited can be read only when the epoch is not settled on a payday
    cmp=$(lg_light | awk -F'|' -v h="$H1" '$2 >= h && $4 == "OK" && $8 > 0 && $11 == 1 && !d { print $2"|"$8; d = 1 }')
    if [ -z "$cmp" ]; then
        drive_to $(( H1 + 3 * E + 1 ))
        cmp=$(lg_light | awk -F'|' -v h="$H1" '$2 >= h && $4 == "OK" && $8 > 0 && $11 == 1 && !d { print $2"|"$8; d = 1 }')
    fi
    [ -n "$cmp" ] || die "23: in the two whole epochs from $H1 on the income of the light node's owner was never compared with its share"
    ok "23: off for two epochs: $nfail failed epoch(s), counter up to $maxnew < L=$LIM, every file kept (assignment and disk); the first whole epoch $H1: OK, share $(echo "$row" | cut -d'|' -f8), counter 0; epoch ${cmp%%|*}: its owner was credited exactly its share (${cmp##*|})"
}

# ═════════════════════════ step 24: off until skipped ════════════════
step24() {
    STEPS_RUN="$STEPS_RUN 24"
    offline_gate 24 || return 0
    offline_prelude 24 || return 0
    local H0 Hf Bm S0 files0 k tk R n fpt el row taker nn
    S0=$(tip_of 1)
    light_on
    files0=$(cur_ks); [ -n "$files0" ] || { missing "24: the light node holds no file (the keys of this run)"; return 0; }
    # a file of the light node that another member lacks: the member that will take it over
    tk=""
    for k in $files0; do
        tk=$(q1 "SELECT COALESCE(group_concat(f, ','), '') FROM (SELECT lower(hex(m.node_fp)) AS f FROM v2_storage_nodes m WHERE m.status = 1 AND m.node_fp != X'$LFP' AND NOT EXISTS (SELECT 1 FROM v2_storage_assign a WHERE a.k = $k AND a.node_fp = m.node_fp AND a.to_h IS NULL) ORDER BY m.node_fp);")
        if [ -n "$tk" ]; then break; fi
    done
    [ -n "$tk" ] || { missing "24: no other member lacks a file of the light node (fewer than five members, or the keys of this run)"; return 0; }
    R=$(r_param25); [ "$R" = 4 ] || die "24: copies R = $R, the steps are laid out for 4"
    H0=$(next_boundary); [ $(( H0 - $(tip_of 1) )) -ge 3 ] || H0=$(( H0 + E ))
    ledger_arm_open
    drive_to $(( H0 + 1 ))
    light_off
    drive_to $(( H0 + 3 * E + 1 ))
    Hf=$(lg_light | awk -F'|' '$4 == "NOT_OK" && !d { print $2; d = 1 }')
    [ -n "$Hf" ] || die "24: the light node failed no epoch yet (tip $(tip_of 1))"
    Bm=$(( Hf + (LIM + 1) * E ))
    info "24: the first failed epoch is $Hf: the files must move at $Hf + $(( LIM + 1 )) * $E = $Bm (and not before)"
    [ "$(tip_of 1)" -lt "$Bm" ] || die "24: the tip $(tip_of 1) is already at $Bm"
    drive_to $(( Bm - 1 ))
    [ "$(ks_at $(( Bm - 1 )))" = "$files0" ] || die "24: the files of the light node moved before $Bm ([$(echo $files0)] -> [$(echo $(ks_at $(( Bm - 1 ))))])"
    [ "$(q1 "SELECT COUNT(*) FROM v2_storage_assign WHERE node_fp = X'$LFP' AND to_h IS NOT NULL AND to_h > $S0 AND to_h < $Bm;")" = 0 ] || die "24: a file of the light node was taken away before $Bm"
    drive_to $(( Bm + 1 ))
    # at B: counters, holders, takeover, computed from the table and the committed rows
    [ "$(lg_light | awk -F'|' -v h=$(( Bm - 2 * E )) '$2 == h { print $10 }')" = "$LIM" ] || die "24: the light node's counter after the settlement at $Bm is not L=$LIM"
    [ "$(lg_light | awk -F'|' -v h=$(( Bm - 3 * E )) '$2 == h { print $10 }')" = $(( LIM - 1 )) ] || die "24: its counter one epoch earlier is not L-1"
    [ -z "$(cur_ks)" ] || die "24: at $Bm the light node still holds [$(echo $(cur_ks))]"
    [ "$(q1 "SELECT COALESCE(group_concat(k), '') FROM (SELECT k FROM v2_storage_assign WHERE node_fp = X'$LFP' AND to_h = $Bm ORDER BY k);")" = "$(echo $files0 | tr ' ' ',')" ] \
        || die "24: the rows of the light node were not all closed at $Bm"
    el=$(eligible_at "$Bm")
    [ "$(echo "$el" | tr ',' '\n' | grep -c .)" -le "$R" ] || { missing "24: more than R=$R eligible members at $Bm: the holders are not all of them"; return 0; }
    for k in $files0; do
        [ "$(holders_now "$k")" = "$el" ] || die "24: segment $k: holders [$(holders_now "$k")] are not the eligible members [$el]"
    done
    taker=""
    for fpt in $(q1 "SELECT COALESCE(group_concat(f, ' '), '') FROM (SELECT DISTINCT lower(hex(node_fp)) AS f FROM v2_storage_assign WHERE from_h = $Bm AND to_h IS NULL AND k IN ($(echo $files0 | tr ' ' ',')) ORDER BY node_fp);"); do
        [ "$(n_new_of "$Bm" "$fpt")" -gt 0 ] || continue            # only files published within the last epoch: no grace
        takeover_check 24 "$Bm" "$fpt"
        ok "24: node$(node_of_fp "$fpt") took $TK_NN file(s) over at $Bm: grace_until $TK_GU = $Bm + $TK_NN * $E, rows and member_epoch agree"
        taker="$taker${taker:+ }$fpt"
    done
    [ -n "$taker" ] || { missing "24: no member took an old file of the light node over at $Bm"; return 0; }
    drive_to $(( Bm + 3 * E + 1 ))
    nn=0
    for fpt in $taker; do
        row=$(lg_of "${fpt:0:8}" | awk -F'|' '$6 == 1 && $4 == "OK" && $8 > 0 && $11 == 1 && !d { print; d = 1 }')
        if [ -n "$row" ]; then nn=$(( nn + 1 )); ok "24: node$(node_of_fp "$fpt") in its grace: asked, OK, paid exactly its share ($row)"; fi
        lg_of "${fpt:0:8}" | awk -F'|' '$6 == 1 && $4 == "NOT_OK" && ($7 != 0 || $8 != 0 || ($9 == 0 && $10 != 0)) { bad = 1 } END { exit bad }' \
            || die "24: a taker was NOT OK in its grace and still paid, in W, or its counter 0 moved"
    done
    [ "$nn" -ge 1 ] || { missing "24: no member that took a file over was OK and paid in its grace (grace of one epoch and a download slower than the first question?)"; return 0; }
    echo "$Bm|$(tip_of 1)" > "$BASE_DIR/ls_skipped"
    ok "24: the light node's files moved at $Bm = $Hf + $(( LIM + 1 ))E and not before; counter now $(lg_light | tail -1 | cut -d'|' -f10). The nodes stop when this script exits: COPY $BASE_DIR for steps 25 and 26"
}

# ═════════════════════ steps 25 and 26: on again ═════════════════════
return_run() {        # STEP AWAY(0/1) — the shared body
    local T="$1" away="$2" c0 n Hr Br rows seen gu nn k first_new row alt sumline H
    [ -s "$BASE_DIR/ls_skipped" ] || { missing "$T: no $BASE_DIR/ls_skipped: run step 24 and resume from a copy of what it leaves"; return 1; }
    local SK_B; SK_B=$(cut -d'|' -f1 "$BASE_DIR/ls_skipped")
    c0=$(registry_row 1 "$LFP" | cut -d'|' -f3)
    [ "$c0" -ge "$LIM" ] && [ "$c0" -le $(( LIM + 10 )) ] || die "$T: the light node's counter is $c0, not in [$LIM, $(( LIM + 10 ))]"
    [ -z "$(cur_ks)" ] || die "$T: the light node holds files [$(echo $(cur_ks))] while skipped"
    ledger_arm_open
    if [ "$away" = 1 ]; then
        mv "$LDIR/segments" "$LOGD/segments.away" || die "26: the segments could not be moved away"
        for n in $(seq 1 "$N"); do : > "$(stagef_node_dir "$n")/fetch_not_held"; done
    fi
    light_on
    info "$T: the light node is on again at tip $(tip_of 1), counter $c0"
    n=0
    until lg_light | awk -F'|' -v l=$(( LIM + 11 )) '$9 == l && $10 == 0 { f = 1 } END { exit !f }'; do
        drive_to $(( $(tip_of 1) + E )); n=$(( n + 1 ))
        [ "$n" -le 30 ] || die "$T: no epoch reset the counter after 30 epochs (ledger: $(lg_light | tail -2 | tr '\n' ' '))"
    done
    Hr=$(lg_light | awk -F'|' -v l=$(( LIM + 11 )) '$9 == l && $10 == 0 && !d { print $2; d = 1 }'); Br=$(( Hr + 2 * E ))
    row=$(lg_light | awk -F'|' -v h="$Hr" '$2 == h')
    [ "$(echo "$row" | cut -d'|' -f4)" = OK ] && [ "$(echo "$row" | cut -d'|' -f5)" = 0 ] || die "$T: the reset epoch $Hr is not an OK presence epoch without files ($row)"
    # seen epochs below L + 11 did NOT reset the counter: they went on by 1
    seen=$(lg_light | awk -F'|' -v l=$(( LIM + 11 )) '$4 == "OK" && $5 == 0 && $9 >= '"$LIM"' && $9 < l && $10 == $9 + 1 { c++ } END { print c + 0 }')
    if [ "$seen" -lt 1 ]; then missing "$T: no epoch with the light node seen below L + 11 (nothing shows that being seen does not reset it there)"; fi
    # no file before the return
    [ "$(q1 "SELECT COUNT(*) FROM v2_storage_assign WHERE node_fp = X'$LFP' AND from_h > $SK_B AND from_h < $Br;")" = 0 ] || die "$T: the light node was given a file before $Br"
    [ "$(q1 "SELECT fail_streak FROM v2_storage_set_members WHERE epoch_start = $Br AND node_fp = X'$LFP';")" = 0 ] || die "$T: its counter in set($Br) is not 0"
    first_new=$(q1 "SELECT COALESCE(group_concat(k), '') FROM (SELECT k FROM v2_storage_assign WHERE node_fp = X'$LFP' AND from_h = $Br AND to_h IS NULL ORDER BY k);")
    [ -n "$first_new" ] || { missing "$T: the light node got no file back at $Br (the keys of this run)"; return 1; }
    takeover_check "$T" "$Br" "$LFP"
    ok "$T: counter went on $seen epoch(s) while seen below L+11, reset to 0 in epoch $Hr (the epoch after its counter stood at L+11); files [$first_new] given back at $Br = $Hr + 2E, not before; grace_until $TK_GU = $Br + $TK_NN * $E"
    drive_to $(( Br + 2 * E + 1 ))
    H="$Br"
    row=$(lg_light | awk -F'|' -v h="$H" '$2 == h')
    [ -n "$row" ] && [ "$(echo "$row" | cut -d'|' -f6)" = 1 ] || die "$T: the epoch $H is not in the light node's grace ($row)"
    if [ "$away" = 0 ]; then
        [ "$(echo "$row" | cut -d'|' -f4)" = OK ] && [ "$(echo "$row" | cut -d'|' -f8)" -gt 0 ] \
            || die "$T: in its grace the light node is not OK and paid ($row; its files were on its disk)"
        [ "$(echo "$row" | cut -d'|' -f11)" = 1 ] || { missing "$T: epoch $H was settled on a payday: the income of the light node's owner could not be compared"; return 1; }
        ok "$T: in its grace (epoch $H < $TK_GU) it is asked, OK and paid exactly its share ($(echo "$row" | cut -d'|' -f8)); counter 0"
    else
        [ "$(echo "$row" | cut -d'|' -f4)" = NOT_OK ] || die "26: in its grace the light node is $(echo "$row" | cut -d'|' -f4), not NOT OK (did it get its files back? $(held_ks | tr '\n' ' '))"
        [ "$(echo "$row" | cut -d'|' -f7)" = 0 ] && [ "$(echo "$row" | cut -d'|' -f8)" = 0 ] && [ "$(echo "$row" | cut -d'|' -f9)" = 0 ] && [ "$(echo "$row" | cut -d'|' -f10)" = 0 ] \
            || die "26: in its grace, NOT OK, counter 0: not unpaid / out of W / counter 0 ($row)"
        sumline=$(python3 -I "$OFFLINE_MODEL" settle "$LOGD/ep/$H.cap" "$LOGD/ep/$H.post" | sed -n 's/^SUM|[0-9]*|\([0-9]*\)|.*/\1/p')
        alt=$(python3 -I "$OFFLINE_MODEL" alt "$LOGD/ep/$H.cap" "${LFP:0:8}" | cut -d'|' -f3)
        [ "$sumline" -gt 0 ] || die "26: the others were paid nothing in epoch $H: the check proves nothing"
        [ "$alt" != "$sumline" ] || die "26: the total paid ($sumline) is the same with its weight counted: the check proves nothing"
        ok "26: in its grace, files gone from its disk and no node serving them: NOT OK, unpaid, out of W, counter 0 stays 0 (the branch 'above 0 goes on' is step 29's); the others were paid $sumline (with its weight in W it would be $alt), pool 1 fell by exactly that"
    fi
    if [ "$away" = 1 ]; then unblock_all; fi
}
step25() {
    STEPS_RUN="$STEPS_RUN 25"
    offline_gate 25 || return 0
    offline_prelude 25 || return 0
    return_run 25 0 || return 0
}
step26() {
    STEPS_RUN="$STEPS_RUN 26"
    offline_gate 26 || return 0
    if ! grep -qa NODUS_FAULT_STFETCH_NOT_HELD "$SRV" 2>/dev/null; then missing "26: nodus-server is not a -DQGP_FAULT_INJECT=ON build (no NODUS_FAULT_STFETCH_NOT_HELD)"; return 0; fi
    offline_prelude 26 || return 0
    return_run 26 1 || return 0
}

# ═════════════════════ step 27: state sync and replay ════════════════
storage_rows_of() {   # FROM_EPOCH — the storage rows that must be equal on a restored, a replayed and a running node
    echo "SELECT 'assign|'||COALESCE((SELECT group_concat(k||':'||lower(hex(node_fp))||':'||lower(hex(score)), ',') FROM (SELECT k, node_fp, score FROM v2_storage_assign WHERE to_h IS NULL ORDER BY k, node_fp)),'') ;
          SELECT 'nodes|'||COALESCE((SELECT group_concat(x, ',') FROM (SELECT lower(hex(node_fp))||':'||status||':'||bond||':'||registered_height||':'||exit_height||':'||fail_streak||':'||grace_until AS x FROM v2_storage_nodes ORDER BY node_fp)),'');
          SELECT 'members|'||COALESCE((SELECT group_concat(x, ',') FROM (SELECT epoch_start||':'||lower(hex(node_fp))||':'||fail_streak||':'||grace_until AS x FROM v2_storage_set_members WHERE epoch_start >= $1 ORDER BY epoch_start, node_fp)),'');
          SELECT 'member_epoch|'||COALESCE((SELECT group_concat(x, ',') FROM (SELECT epoch_start||':'||lower(hex(node_fp))||':'||held_union||':'||n_new AS x FROM v2_storage_member_epoch WHERE epoch_start >= $1 ORDER BY epoch_start, node_fp)),'');
          SELECT 'segments|'||COALESCE((SELECT group_concat(k||':'||lower(hex(root))||':'||published_height, ',') FROM (SELECT k, root, published_height FROM v2_storage_segments ORDER BY k)),'');"
}
origin_s() {          # NODE -> the height S of the snapshot the node was really restored from (test_ss_join.sh)
    local hx; hx=$(sq "$1" "SELECT hex(substr(value,1,8)) FROM cmt_state WHERE key = CAST('ssOrigin' AS BLOB);")
    [[ "$hx" =~ ^[0-9A-F]{16}$ ]] && printf '%d' "$((16#$hx))"
}
step27() {
    STEPS_RUN="$STEPS_RUN 27"
    offline_gate 27 || return 0
    offline_prelude 27 || return 0
    local S snapd W1=6 W2=5 t Bc tip1 lastB
    LG_OFF="$(fp_lc "$(node_keys "$W1")") $(fp_lc "$(node_keys "$W2")")"
    ledger_arm_open
    snapd="$(stagef_node_dir 1)/data/snapshots"
    S=$(ls "$snapd" 2>/dev/null | sed -n 's/^\([0-9][0-9]*\)$/\1/p' | sort -n | tail -1)
    [ -n "$S" ] || die "27: node 1 has no snapshot in $snapd"
    if [ $(( S - 2 * E )) -gt "$SW_B1" ] || [ "$S" -lt "$SW_B1" ]; then
        missing "27: the newest snapshot S = $S does not satisfy S - 2E <= B1 = $SW_B1 <= S: start this step within 2E of B1 (right after resuming \"switched\")"; return 0
    fi
    info "27: the snapshot S = $S, B1 = $SW_B1: the window [S - 2E, S] = [$(( S - 2 * E )), $S] holds B1"
    # node W1: state sync across B1
    wipe_node "$W1"
    ALIVE=(); for t in $(seq 1 "$N"); do [ "$t" = "$W1" ] || ALIVE+=("$t"); done
    sync_node 27 "$W1"
    grep -q 'the restored database is adopted' "$(node_log "$W1")" || die "27: node$W1 was not restored by state sync"
    # the node takes the newest snapshot offered when it joins, which may be a later one than S above
    S=$(origin_s "$W1"); [ -n "$S" ] || die "27: node$W1 carries no snapshot-origin record"
    if [ $(( S - 2 * E )) -gt "$SW_B1" ] || [ "$S" -lt "$SW_B1" ]; then
        missing "27: node$W1 was restored from S = $S, whose window [$(( S - 2 * E )), $S] does not hold B1 = $SW_B1"; return 0
    fi
    info "27: node$W1 was restored from the snapshot S = $S"
    wait_cond "node$W1 caught up" $(( 4 * E )) "node_near_tip $W1"
    alive_all
    # node W2: replayed from the first block (no state sync config)
    wipe_node "$W2"
    stagef_remove_node_config "$W2"
    stagef_spawn_node "$W2" --v2-genesis-pin "$PIN" || die "27: node$W2 did not come up"
    ALIVE=(); for t in $(seq 1 "$N"); do [ "$t" = "$W2" ] || ALIVE+=("$t"); done
    wait_cond "node$W2 replayed the chain from the first block" $(( 60 * E )) "node_near_tip $W2"
    ! grep -q 'the restored database is adopted' "$(node_log "$W2")" || die "27: node$W2 was restored by state sync, not replayed"
    [ "$(sq "$W2" "SELECT MIN(global_height) FROM v2_blocks;")" -le 1 ] || die "27: node$W2's block store does not start at the first block"
    alive_all
    drive_to $(( $(tip_of 1) + 2 * E ))
    tip1=$(tip_of 1)
    same_roots "27: heights above the snapshot, all seven" $(( S + 1 )) "$(sq "$W2" 'SELECT MAX(global_height) FROM v2_blocks;')"
    ALIVE=(1 "$W2"); same_roots "27: node$W2 (replayed) and node 1, from the first block" 1 "$(tip_of "$W2")"
    alive_all
    lastB=$(( ($(sq "$W1" "SELECT MAX(global_height) FROM v2_blocks;") / E) * E ))
    [ "$lastB" -gt "$SW_B1" ] || die "27: the restored node is not past B1"
    local sql="" n ref=""
    sql=$(storage_rows_of $(( lastB - E )))
    ALIVE=(); for n in $(seq 1 "$N"); do ALIVE+=("$n"); done
    # all nodes at the same boundary: the rows are read while the chain stands still
    alive_at $(( lastB + 1 ))
    for n in $(seq 1 "$N"); do
        r=$(sq "$n" "$sql"); [ "$r" != ERR ] || die "27: node$n's storage rows could not be read"
        if [ -z "$ref" ]; then ref="$r"; elif [ "$r" != "$ref" ]; then diff <(printf '%s\n' "$ref") <(printf '%s\n' "$r") >&2 || true; die "27: node$n's storage rows differ from node 1's"; fi
    done
    case "$ref" in *'assign|k'*|'') die "27: no storage rows read" ;; esac
    [ "$(printf '%s\n' "$ref" | sed -n 's/^assign|//p')" != "" ] || die "27: the assignment is empty: the comparison proves nothing"
    ok "27: node$W1 restored by state sync (S=$S, across B1=$SW_B1) and node$W2 replayed from the first block: roots equal on 7/7 over every height above S, node$W2's from height 1; storage rows (assignment, registry, frozen sets and member rows from $(( lastB - E )), segments) equal on 7/7"
}

# ═════════════════════ step 28: later votes after A ══════════════════
gov_status_counts() { # PARAM EFFECTIVE -> "yes no abstain veto total" from `governance status --status passed`
    local f="$LOGD/gstatus_$1_$2.out"
    "$CLI" -s 127.0.0.1 -p "$(stagef_tcp_port 1)" governance status --param-id "$1" --status passed > "$f" 2>&1 || { cat "$f" >&2; die "governance status failed"; }
    awk -v e="$2" '
        $0 ~ ("^proposal parameter=[0-9]+ effective=" e " ") { hit = 1; next }
        hit && /counted power at the tally block:/ {
            for (i = 1; i <= NF; i++) { if ($i == "yes") y = $(i+1); if ($i == "no") n = $(i+1); if ($i == "abstain") a = $(i+1); if ($i == "no-with-veto") v = $(i+1); if ($i == "of") t = $(i+1) }
            print y, n, a, v, t; exit }' "$f"
}
vote_second() {       # STEP PROPOSER VALUE VARIANT — one later vote on 28; sets V_EFF
    local T="$1" prop="$2" val="$3" var="$4" plan="$LOGD/plan_$1.txt" eff key ph tl yes_p no_p all_p c opt n seat cY cN cA cV cT lim_before
    python3 -I "$OFFLINE_MODEL" choose "$LOGD/seats.txt" "$var" > "$plan" || { cat "$plan" >&2; die "$T: no assignment of the seat powers gives a yes share strictly between 1/2 and 2/3"; }
    read -r yes_p no_p all_p < <(tail -1 "$plan")   # (never a local N: the helpers called from here count nodes with N)
    python3 -I "$OFFLINE_MODEL" fraction "$yes_p" "$no_p" || die "$T: the planned share $yes_p / $(( yes_p + no_p )) is not strictly between 1/2 and 2/3"
    eff=$(( $(tip_of 1) + WINDOW + 60 )); while [ $(( eff % E )) = 0 ] || [ $(( eff % E )) = 1 ]; do eff=$(( eff + 1 )); done
    V_EFF="$eff"; key=$(prop_key 28 "$eff")
    lim_before=$(rule_limit_at "$eff")
    gov_cli "$prop" "$LOGD/g${T}_propose.log" propose --param-id 28 --value "$val" --effective "$eff"
    wait_cond "the proposal landed" 20 "[ \"\$(prop_rows $key 1)\" = 1 ]"
    ph=$(q1 "SELECT proposal_height FROM v2_gov_proposals WHERE hex(pkey) = '$key';"); tl=$(( ph + WINDOW ))
    c=0
    while IFS='|' read -r seat opt; do
        [ "$opt" != "-" ] || continue
        n=$(for x in $(seq 1 "$N"); do [ "$(seat_of_node "$x")" != "$seat" ] || echo "$x"; done)
        [ -n "$n" ] || die "$T: seat $seat is no node of this run"
        gov_cli "$n" "$LOGD/g${T}_vote_seat$seat.log" vote --param-id 28 --effective "$eff" --option "$opt"
        c=$(( c + 1 ))
    done < <(sed '$d' "$plan")
    wait_cond "the votes landed" 20 "[ \"\$(vote_rows $key)\" = $c ]"
    drive_to $(( tl + 1 ))
    [ "$(alive_equal "$T: status" "SELECT status FROM v2_gov_proposals WHERE hex(pkey) = '$key';")" = 3 ] || die "$T: the proposal did not PASS on 7/7 (yes $yes_p no $no_p of $all_p)"
    [ "$(alive_equal "$T: row" "SELECT new_value||'|'||commit_block FROM chain_config_history WHERE param_id = 28 AND effective_block = $eff;")" = "$val|$tl" ] || die "$T: the row (28, $eff, $val) is not committed at the count block $tl on 7/7"
    read -r cY cN cA cV cT <<< "$(gov_status_counts 28 "$eff")"
    [ -n "${cT:-}" ] || die "$T: governance status prints no counted power for (28, $eff)"
    python3 -I "$OFFLINE_MODEL" fraction "$cY" $(( cN + cV )) || die "$T: at the tally block: yes $cY no $cN veto $cV: not strictly between 1/2 and 2/3"
    [ "$cY" = "$yes_p" ] && [ "$cN" = "$no_p" ] || die "$T: the counted power (yes $cY no $cN) is not the one planned from the seat powers (yes $yes_p no $no_p)"
    drive_to $(( eff + 2 ))
    [ "$(rule_limit_at $(( eff - 1 )))" = "$lim_before" ] && [ "$(rule_limit_at "$eff")" = "$val" ] || die "$T: the rule in effect is not $lim_before before $eff and $val from it"
    ok "$T: setting 28 = $val passed with yes $cY / (yes $cY + no $cN + veto $cV) = $cY/$(( cY + cN + cV )) of the counted power (more than 1/2, below 2/3, computed here from the seat powers and again from the chain's count); row at the count block $tl equal on 7/7; the rule in effect from $eff is L=$val (was $lim_before)"
}
step28() {
    STEPS_RUN="$STEPS_RUN 28"
    offline_gate 28 || return 0
    offline_prelude 28 || return 0
    local R0 pk st n v rc
    R0=$(tip_of 1)
    ledger_arm_open
    # (a) the probe proposal of step 22 had no vote: it is not passed
    pk=$(prop_key 28 "$SW_EP")
    drive_to $(( $(q1 "SELECT proposal_height FROM v2_gov_proposals WHERE hex(pkey) = '$pk';") + WINDOW + 1 ))
    st=$(alive_equal "28: the probe proposal" "SELECT status FROM v2_gov_proposals WHERE hex(pkey) = '$pk';")
    [ "$st" != 2 ] && [ "$st" != 3 ] || die "28: the probe proposal without a vote has status $st (open or passed)"
    [ "$(alive_equal "28: no row" "SELECT COUNT(*) FROM chain_config_history WHERE param_id = 28 AND effective_block = $SW_EP;")" = 0 ] || die "28: the probe proposal wrote a row"
    ok "28: the proposal left open by step 22 is not passed (status $st) and wrote no row"
    # (b) a raise, (c) a lowering, both below two thirds
    vote_second 28b 3 7 0
    vote_second 28c 4 5 0
    # (d) a value outside 3..72 is refused (nodus-cli's pre-check: NOT the chain's verdict)
    for v in 2 73; do
        rc=0; gov_cli_try 1 "$LOGD/g28d_$v.log" propose --param-id 28 --value "$v" --effective $(( $(tip_of 1) + WINDOW + 80 )) || rc=$?
        [ "$rc" != 0 ] && grep -q 'STORAGE_FAIL_LIMIT must be in \[3, 72\]' "$LOGD/g28d_$v.log" || { cat "$LOGD/g28d_$v.log" >&2; die "28: value $v was not refused by nodus-cli's range check"; }
        grep -q '^envelope built:' "$LOGD/g28d_$v.log" && die "28: value $v got as far as an envelope"
    done
    n=$(q1 "SELECT COUNT(*) FROM v2_gov_proposals WHERE new_value IN (2, 73);")
    [ "$(alive_equal "28: no row of 2 or 73" "SELECT COUNT(*) FROM v2_gov_proposals WHERE new_value IN (2, 73);")" = 0 ] || die "28: a proposal with value 2 or 73 exists"
    ok "28: the values 2 and 73 were refused by nodus-cli before any send (its own text; the chain's own verdict on them is test_gov_vote's); no such proposal exists on 7/7"
    same_roots "28: every height of the votes, all seven" "$R0" "$(tip_of 1)"
}

# ═════════════════════ step 29: two members off ══════════════════════
step29() {
    STEPS_RUN="$STEPS_RUN 29"
    offline_gate 29 || return 0
    offline_prelude 29 || return 0
    local H0 Hf B files0 k n X2="" lacking fpx X2fp S0 el nn row r
    S0=$(tip_of 1)
    light_on
    files0=$(cur_ks); [ -n "$files0" ] || { missing "29: the light node holds no file (the keys of this run)"; return 0; }
    for n in 4 5 6 7; do
        fpx=$(fp_lc "$(node_keys "$n")")
        for k in $files0; do
            [ -n "$(q1 "SELECT 1 FROM v2_storage_assign WHERE k = $k AND node_fp = X'$fpx' AND to_h IS NULL;")" ] || { X2="$n"; X2fp="$fpx"; break 2; }
        done
    done
    [ -n "$X2" ] || { missing "29: every full member holds every file of the light node: nobody takes one over (the keys of this run)"; return 0; }
    H0=$(next_boundary); [ $(( H0 - $(tip_of 1) )) -ge 5 ] || H0=$(( H0 + E ))
    ledger_arm_open
    drive_to $(( H0 - 3 ))
    light_off
    drive_to $(( H0 + 2 * E + 1 ))
    Hf=$(lg_light | awk -F'|' '$4 == "NOT_OK" && !d { print $2; d = 1 }')
    [ -n "$Hf" ] || die "29: the light node failed no epoch (tip $(tip_of 1))"
    B=$(( Hf + (LIM + 1) * E ))
    info "29: the light node's first failed epoch is $Hf: its files move at $B; node$X2 (lacks a file of it) is off from $(( B - E + 1 )) to $(( B + E - 4 ))"
    [ "$(tip_of 1)" -le $(( B - E )) ] || die "29: the tip $(tip_of 1) is past $(( B - E )): X2 cannot be stopped in time"
    drive_to $(( B - E + 1 ))
    LG_OFF="$X2fp"
    stagef_stop_node "$X2" TERM || die "29: stopping node$X2 failed"
    ALIVE=(); for n in $(seq 1 "$N"); do [ "$n" = "$X2" ] || ALIVE+=("$n"); done
    drive_to $(( B + E - 4 ))
    stagef_spawn_node "$X2" || die "29: node$X2 did not come up"
    alive_all
    wait_cond "node$X2 caught up" $(( 4 * E )) "node_near_tip $X2"
    # at B (read when it is fresh): the light node's files moved, X2 took files over while it was off
    [ -z "$(cur_ks)" ] || die "29: at $B the light node still holds [$(echo $(cur_ks))]"
    [ "$(q1 "SELECT COUNT(*) FROM v2_storage_assign WHERE node_fp = X'$LFP' AND to_h IS NOT NULL AND to_h < $B AND to_h > $S0;")" = 0 ] || die "29: a file of the light node moved before $B"
    [ "$(q1 "SELECT COALESCE(group_concat(k), '') FROM (SELECT k FROM v2_storage_assign WHERE node_fp = X'$LFP' AND to_h = $B ORDER BY k);")" = "$(echo $files0 | tr ' ' ',')" ] || die "29: the light node's rows were not all closed at $B"
    nn=$(n_new_of "$B" "$X2fp")
    [ "$nn" -gt 0 ] || die "29: node$X2 took no file over at $B"
    if [ "$(tip_of 1)" -lt $(( B + 2 * E )) ]; then takeover_check 29 "$B" "$X2fp"; info "29: node$X2 took $TK_NN file(s) over at $B while off: grace_until $TK_GU = $B + $TK_NN * $E"; fi
    drive_to $(( B + 3 * E + 1 ))
    # the table, per epoch, for both members: the epochs of X2
    row=$(lg_of "${X2fp:0:8}" | awk -F'|' -v h=$(( B - E )) '$2 == h')
    r=$(lg_of "${X2fp:0:8}" | awk -F'|' -v h="$B" '$2 == h')
    [ -n "$row" ] && [ -n "$r" ] || die "29: the ledger has no rows for node$X2 at $(( B - E )) and $B"
    [ "$(echo "$r" | cut -d'|' -f6)" = 1 ] || die "29: node$X2 is not in grace in epoch $B ($r)"
    if [ "$(echo "$row" | cut -d'|' -f4)" = NOT_OK ] && [ "$(echo "$row" | cut -d'|' -f10)" = 1 ] && [ "$(echo "$r" | cut -d'|' -f4)" = NOT_OK ] \
       && [ "$(echo "$r" | cut -d'|' -f9)" = 1 ] && [ "$(echo "$r" | cut -d'|' -f10)" = 2 ] && [ "$(echo "$r" | cut -d'|' -f8)" = 0 ] && [ "$(echo "$r" | cut -d'|' -f7)" = 0 ]; then
        ok "29: node$X2: epoch $(( B - E )) NOT OK with files (counter 0 -> 1), epoch $B in grace NOT OK with counter 1: it goes on to 2, unpaid, out of W (the branch 'above 0 goes on in grace')"
    else
        missing "29: node$X2's epochs were not the ones the step needs ($(( B - E )): $row; $B: $r): the branch 'above 0 goes on in grace' did not run here"
    fi
    row=$(lg_of "${X2fp:0:8}" | awk -F'|' -v h=$(( B + E )) '$2 == h')
    [ -n "$row" ] && [ "$(echo "$row" | cut -d'|' -f4)" = OK ] && [ "$(echo "$row" | cut -d'|' -f10)" = 0 ] || die "29: node$X2 back on is not OK with counter 0 in epoch $(( B + E )) ($row)"
    [ "$(lg_light | awk -F'|' -v h=$(( B - 2 * E )) '$2 == h { print $10 }')" = "$LIM" ] || die "29: the light node's counter after the settlement at $B is not L=$LIM"
    ok "29: the light node's files moved at $B = $Hf + $(( LIM + 1 ))E; node$X2 (off over that boundary) took them over and went on by the table; every epoch's counters, the compared incomes and the pool fall equal the table"
}

# ═════════════════════════ the production flag ═══════════════════════
run_production() {
    for s in 1 2 3 4; do want "$s" && "step$s"; done
    for s in 5 6 7 8 9 10 11 12 13 14; do missing "step $s is not run on the production constants (a segment is 17 280 blocks)"; done
}

# ═════════════════════════════ MAIN ══════════════════════════════════
if only_offline; then
    # steps 22 to 29 start from a copy of a saved chain and stop everything they started
    [ "$MODE" = resume ] || { echo "[FAIL] steps 22 to 29 run on a copy: --resume DIR --steps N" >&2; exit 2; }
    trap offline_cleanup EXIT
fi
if [ "$MODE" = resume ]; then
    # the copy has another path: nodus.json names the network file by absolute path
    # (and the preparation may have run with one address for all nodes)
    stagef_write_nodus_json
    stagef_write_network_file "$PIN" || die "could not write the network file"
    unblock_all                    # left by a run that ended inside step 6 or 11
    start_all_nodes
    stagef_cmt_pump_ready "$(db_of 1)" || die "the pump is not available on the resumed chain"
    wait_tip "$(( $(tip_of 1) + 1 ))"
    ok "resumed from $BASE_DIR at tip $(tip_of 1)"
fi
if [ "$MODE" = prepare ] || [ "$MODE" = all ]; then
    prepare
    if [ "$MODE" = prepare ]; then
        stop_all_nodes
        echo "[ok] PREPARED at $BASE_DIR (E=$E P=$P): the nodes are stopped. Copy the directory, then:"
        echo "     bash $0 --resume <copy>"
        exit 0
    fi
fi
if [ "$MODE" = resume ] && [ -f "$LDIR/fp.txt" ]; then LFP=$(cat "$LDIR/fp.txt"); REG_H=$(q1 "SELECT registered_height FROM v2_storage_nodes WHERE node_fp = X'$LFP';"); fi
OWNER_FP=$(tr 'A-F' 'a-f' < "$OWNER_KEYS/nodus.fp" 2>/dev/null || true)
[ -f "$BASE_DIR/ls_prepared" ] || [ "$MODE" = all ] || die "$BASE_DIR holds no ls_prepared file: run --prepare first"

if [ "$PRODUCTION" = 1 ]; then
    run_production
else
    want 1 && step1
    # the downloader starts with `run`, before the node is in a frozen set (plan 5.6)
    if ! only_offline && [ -d "$LDIR/identity" ] && ! light_alive 2>/dev/null; then start_light; fi
    for s in 2 3 4 5 6 7 8 10 11 12; do want "$s" && "step$s"; done
    [ -n "$STEPS" ] || missing "9, 15 to 29 run by name only (--steps): hours of blocks, a delayed link, a chain of their own, or the storage-offline rule's saved states"
    want 13 && step13
    want 14 && step14
    if [[ ",$STEPS," == *",15,"* ]]; then step15; fi      # only by name: it needs a delayed link
    if [[ ",$STEPS," == *",16,"* ]]; then step16; fi      # only by name: a build with the payment
    if [[ ",$STEPS," == *",16b,"* ]]; then STEPS_RUN="$STEPS_RUN 16b"; step16b; fi
    if [[ ",$STEPS," == *",17,"* ]]; then step17; fi      #   condition, before the exit of step 13
    if [[ ",$STEPS," == *",20,"* ]]; then step20; fi      # only by name: the build without it
    if [[ ",$STEPS," == *",21,"* ]]; then step21; fi      # only by name: a quarter of an hour idle
    if [[ ",$STEPS," == *",18,"* ]]; then step18; fi
    if [[ ",$STEPS," == *",9,"* ]]; then step9; fi        # hours: nine segments must exist
    if [[ ",$STEPS," == *",19,"* ]]; then step19; fi      # the light node leaves: the last one
    # the storage-offline rule: by name only, each on a copy of its saved state (header)
    for s in 22 23 24 25 26 27 28 29; do
        if [[ ",$STEPS," == *",$s,"* ]]; then "step$s"; fi
    done
fi
# the end: 7/7 at one height
h=$(stagef_cmt_diff_at_floor "final" 2>&1) || { echo "$h" >&2; die "the final 7/7 comparison failed"; }
ok "state_root and block id identical on 7/7 at the common floor ($(echo "$h" | tail -1))"
members=$(q1 "SELECT COUNT(*) FROM v2_storage_nodes WHERE status = 1;")
R=$(q1 "SELECT COALESCE((SELECT new_value FROM chain_config_history WHERE param_id = 25 ORDER BY effective_block DESC LIMIT 1), 4);")
if [ -n "$MISSING" ]; then
    echo "$MISSING"
    echo "[NOT A PASS] steps run:$STEPS_RUN; E=$E P=$P BPY=$BPY birth_generation=8 copies R=$R members=$members — coverage above did not happen"
    exit 99
fi
echo "[PASS] test_light_storage: steps$STEPS_RUN; E=$E P=$P BPY=$BPY birth_generation=8 copies R=$R members=$members"
