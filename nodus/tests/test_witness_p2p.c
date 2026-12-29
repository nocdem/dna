/**
 * @file nodus/tests/test_witness_p2p.c
 * @brief The 4004 p2p HOST (nodus_witness_p2p.{h,c}, fleet P2P-PORT phase
 *        F5) driven over REAL loopback sockets, REAL ML-DSA-87 / ML-KEM-1024
 *        keys, the REAL worker threads and a REAL derived version-3 chain.
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 * Part 1 — two hosts P and Q (no chain; Q names P as a persistent peer):
 *  (1a) THE WORKER THREADS RUN: creating P with n_workers = 3 adds exactly
 *       3 threads to the process (/proc/self/task) and freeing it removes
 *       them; every handshake below completes, and a handshake job has no
 *       other executor than those threads (h_submit only queues).
 *  (1b) A REAL-SOCKET CONNECTION: Q dials P over 127.0.0.1 and both switch
 *       peer sets name the other's ID (the ID is derived from the
 *       authenticated key, so a wrong key could not produce it).
 *  (1b') BLOCK SYNC 0x40 BEFORE LIVE (the held-StatusResponse DEVIATION,
 *       nodus_witness_p2p.h "THE BLOCK SYNC SEAM"): before Q's lane is
 *       live, P sends a BlockRequest and two StatusResponses (41, then
 *       42) on 0x40. Q stops nobody, holds only the LATEST (42), and at
 *       lane_live — its block sync reactor built and started first —
 *       the reactor's pool already knows P at height 42 (base 1,
 *       maxPeerHeight 42) with NO tick and NO status broadcast
 *       (reactor.go:325), and the held entry is consumed. Q's pool
 *       routine is then stopped (P serves no blocks; its requests would
 *       time P out during (1c)-(1e)).
 *  (1c) CONSENSUS ON 0x20: a real marshalled NewRoundStep sent by P on
 *       channel 0x20 lands in Q's cmt_conr_t — Q's PeerState for P reads
 *       height 5, round 0. Q's lane went live AFTER the connection existed
 *       (the R-P2P-47 admission path, nodus_witness_p2p_lane_live); P's
 *       lane was live before (the switch's InitPeer/AddPeer path). The same
 *       state gives the reachability asker's row: P announced height 5, so
 *       nodus_witness_p2p_peer_committed_height(Q, P) = 4; an unknown peer
 *       has none. (Single-line break: `*h = (uint64_t)(ht - 1);` ->
 *       `*h = (uint64_t)ht;`.)
 *  (1d) CONSENSUS ON 0x21 / 0x22 / 0x23: bytes P sends on each channel are
 *       decoded by Q's cmt_conr_receive — an undecodable body makes the
 *       reactor ask for StopPeerForError (reactor.go:237-240), which the
 *       host defers and runs: Q drops P. The shim has no decoder of its
 *       own, so only the consensus reactor can cause this drop. Q then
 *       re-dials P (persistent, switch.go:343-357) and the reactors see P
 *       again.
 *  (1e) MEMPOOL ON 0x30: a tx admitted to P's mempool (sender 0, the RPC
 *       idiom) is gossiped by P's cmt_memr over channel 0x30 and admitted
 *       to Q's mempool (cmt_mem_size == 1).
 *  (1e') A RECEIVE FAULT STOPS THE LANE (red-team rows 5-n / 5-n+): with
 *       Q's application CheckTx failing (CMT_FAULT, the reference's panic
 *       at mempool/clist_mempool.go:272-274), a second tx P gossips makes
 *       Q's cmt_memr_receive return CMT_FAULT inside the switch's receive
 *       callback, and Q's nodus_witness_p2p_lane_tick then returns
 *       CMT_FAULT — and again on the next call (sticky); P's stays CMT_OK.
 *  (1f) RESTART RE-DIALS PERSISTENT PEERS: Q is freed and rebuilt with the
 *       same identity and config; the new Q dials P on its own (node.go:
 *       563-564) and both sides see each other again.
 * Part 2 — a seat B on a REAL derived version-3 chain (7 committee keys):
 *  (2a) THE BONDED SET is the chain's: B's host reports the committee keys
 *       bonded and an outside key not.
 *  (2a') THE PURGE RUNS ONLY ON A SET CHANGE (RT2 D-F1): the IDs handed
 *       to the address book's purge (nodus_witness_p2p_bonded_joined_total)
 *       are every member at the first refresh, none at a refresh over the
 *       same chain, and every member again after the set was emptied (no
 *       chain database) and refilled. The purge itself — only the given
 *       IDs lose their unsigned entry / ban — is test_p2p_pex's
 *       (test_book_bans). B runs without PEX (no book): the joined count
 *       is computed whether or not a book exists.
 *  (2a'') NO PENDING KEY IS BONDED (HF-6 D1, khan decision 2026-10-13-
 *       kurultay-18-summary.md items 1 / 4): forged pending keys in
 *       v2_validator_roles (rolled back) bond nothing, under an ACTIVE or
 *       a RETIRING row; the set size stays the chain's. It can lie only if
 *       the forged state differs from what a buggy writer would produce —
 *       it pins that the host never reads the column.
 *  (2a''') FROZEN STORAGE-SET MEMBERS ARE BONDED (khan decision 2026-10-14-
 *       kurultay-22-summary.md item 3(a), membership rule of the DHT v2
 *       design §2 "4004 admission", operator decision 2026-10-14 "Evet"):
 *       with a synthetic tip planted at 3E + 1 (rolled back), the members
 *       of S(3E) and S(2E) are bonded — an EXITING or RELEASED registry
 *       row does not matter — and an ACTIVE registry row in neither set,
 *       a member of S(E) only and a member without a registry row are
 *       not; a member that is already a validator stays validator-bonded.
 *       It can lie if the planted sets / rows differ from what the
 *       storage boundary and the register exec write (the set hash is
 *       re-derived by the reader, so a wrong hash FAILS the test, it does
 *       not pass it), and the tip ± 1 committees at the planted epoch 3E
 *       are whatever the legacy recompute yields on this fixture — every
 *       count is taken relative to the set re-measured at the planted tip.
 *  (2b) THE INBOUND CAP BINDS THE UNBONDED ONLY (K2): with
 *       max_num_inbound_peers = 1, an unbonded C gets in, a second unbonded
 *       D is refused, and a BONDED A still gets in (B then has 2 inbound
 *       peers, above the cap of 1).
 *  (2c) A WRONG-CHAIN PEER IS REFUSED: E, whose chain id differs in one
 *       byte, fails its dial with an error and B never lists it.
 *  (2d) 0x71 ROUND TRIP, COLLECTED BY THE PROPOSER'S OWN NODE (decision
 *       2026-09-26-cc-approval-via-own-node.md): B starts an approval
 *       collection for its OWN identity's 4001 session (a real
 *       nodus_tcp_conn_t over a socketpair in B's session table) with an
 *       undecodable envelope. B sends the 0x71 request over its EXISTING
 *       connection to seat A — A is a p2p host WITH a witness on the same
 *       chain (a second database handle, key 0) — and A's responder
 *       answers on 0x71: it passes the requester-seat gate (B is a seat)
 *       and refuses at the preflight ("the envelope failed preflight").
 *       B's cc_receive hands that to its collection, which ends (A was
 *       the only connected seat) and writes the reply to the session's
 *       socket: A's seat ANSWERED with that reason, seats 2..6 NOT
 *       CONNECTED, B's own seat absent — decoded with the client SDK's
 *       decoder. No second 4004 identity is ever dialed.
 *  (2e) 0x70 REQUEST / RESPONSE: a fresh joiner J (pin = B's chain id, no
 *       chain) connected to B and to C asks for the genesis bundle on
 *       0x70 (nodus_witness_v2_join_tick), B serves it on 0x70 (from its
 *       in-memory bundle copy, RT2 B-F2), J re-derives it, ADOPTS the
 *       chain (v2_join.active clears, J's chain id equals the pin) and
 *       builds its consensus binding on its OWN p2p host
 *       (nodus_witness_cmt_live_init) — after which J's host reports the
 *       adopted chain's bonded set. C (no witness) answers no 0x70
 *       request: if J's first source is C, C is excluded after one
 *       request interval and B is asked from offset 0 — either order ends
 *       in the adoption.
 *  (2g) 0x70 ONE SOURCE PER DOWNLOAD (decision 2026-09-27-p2p-fix-2.md
 *       (3)), run on J before (2e) with J's own requests (its tick) and
 *       FORGED answers handed to its 0x70 entry: a chunk from the peer
 *       that is not the source is dropped; the source's chunk is taken;
 *       the next chunk is asked of the SAME source; a changed `total`
 *       excludes the source and drops its bytes; the next peer starts
 *       from offset 0; a request left unanswered for an interval
 *       excludes its source, and with every connected peer excluded the
 *       ring is cleared and a source chosen again; a whole bundle that
 *       fails at adopt excludes its source. Before all that: a connected
 *       peer that does not list 0x70 is never the source, also when the
 *       cursor names it first (break: drop the peer_has_channel test in
 *       join_pick_source).
 *  (2f) 0x70 OUTSTANDING REQUEST / PER-REQUESTER GATE (red-team H2),
 *       run before (2e): a response is taken only from the peer asked,
 *       for the offset asked, once; a newer request replaces the older;
 *       a request to a peer not held leaves nothing outstanding. B's
 *       serve gate holds a requester for 100 ms without holding back
 *       another. The request C sends names a pin B does not run, so B
 *       answers nothing; the take is driven directly (the joiner's
 *       handle_gbundle_r path is (2e)'s).
 * Part 3 — VALIDATOR PRIORITY ON A FULL INDEX TABLE (operator decision
 *  2026-10-14, docs/plans/2026-10-14-dht-v2-design.md §2 "4004
 *  admission"; nodus_witness_p2p.c lane_slot_evict_for), a fresh seat B
 *  (key 1) on its own derived chain and CMT_CONR_MAX_PEERS (128) unbonded
 *  filler hosts, each with its own ML-DSA-87 key:
 *  (3)  FIXTURE: F0 is B's CONFIGURED persistent peer (B dials it at
 *       start) and holds index 0; the other 127 dial B (inbound cap raised
 *       above 128) — then every one of the 128 holds an index: the table
 *       is full.
 *  (3a) A VALIDATOR TAKES A NON-VALIDATOR'S INDEX: V (committee key 0,
 *       validator-bonded at B) dials B. V is admitted with index 1; the
 *       filler that held index 1 (the lowest non-validator, non-persistent
 *       one) is disconnected; F0 (persistent, index 0) is NOT chosen; every
 *       other filler keeps its connection and index; B's peer count stays
 *       128 — exactly one peer was stopped.
 *  (3b) A NON-VALIDATOR EVICTS NOBODY: the stopped filler dials B again, is
 *       admitted, holds NO index (today's behaviour, unchanged) and nobody
 *       is disconnected (129 peers, V and F0 keep theirs).
 *  (3c) (BUGS.md P-03) block sync's StopPeerForError for that filler,
 *       which holds no index, stops it at the next poll (asked twice, one
 *       stop); every other peer stays.
 * Part 4 — dnac_node_addrs ON REAL HOSTS (N2 of the wallet node-list plan,
 *  docs/plans/approved/2026-12-29-wallet-node-list.md 7.1, 7.2, 12.1): a seat
 *  B (key 1, an address book, a public external address, no browser entry),
 *  two connected peers A (key 0, announces its entry) and C (key 2, none),
 *  and the signed records the test puts into B's book:
 *  (4a) THE LOOK-UP BY HASH (nodus_witness_p2p_node_addr): a bonded key with
 *       a record gives the RECORD's "a.b.c.d:port"; web 1 for the connected
 *       peer whose NodeInfo says exactly "wss://<that IP>:443", 0 for a peer
 *       that says nothing, for one not connected and for B itself (own hash,
 *       own record); left out: a key with no record, a record naming a
 *       private IPv4 address, an outside key (the book refuses its record),
 *       a hash whose first 32 bytes are a bonded key's and whose last 32
 *       are not, an unknown hash.
 *  (4b) THE HANDLER, through the dispatcher: 64 ascending hashes make exactly
 *       64 look-ups and no walk over the bonded set (the counters
 *       nodus_witness_p2p_node_addr_calls / _bonded_at_calls); the client
 *       decoder reads the answer: the four rows that have an address, "h" =
 *       the committed height, at most 6600 bytes.
 *  (4c) A peer that leaves reads web 0 again, its address unchanged.
 *  (4d) A storage node (member of the planted S(3E), in a transaction rolled
 *       back) is looked up like a validator; after the rollback it is left
 *       out although its record is still held.
 *
 * ── WHAT IT REQUIRES ───────────────────────────────────────────────────
 * Compile flags: none beyond a default build (CMT_SOFTWARE_VERSION, which
 * every cmt_* target gets). Environment: none. Loopback TCP on 127.0.0.1
 * (ephemeral ports), /proc/self/task (Linux), SQLite >= 3.35.0 (the S14
 * rung the chain derivation needs, as test_cc_appr). Part 3 holds ~131
 * hosts at once: about 650 file descriptors (each host an epoll fd, an
 * eventfd and a listener; each of the ~130 loopback connections two ends
 * in this process) and ~132 worker threads (one per filler, two for B
 * and for V) — below the usual 1024
 * `ulimit -n`; a lower limit fails a part 3 host or connection check.
 *
 * ── WHAT IT LEAVES BEHIND ──────────────────────────────────────────────
 * One /tmp/test_witness_p2p_XXXXXX directory (part 3 adds B3/, V3/ and
 * F000/..F127/ inside it), removed at the end. A run
 * that fails a check leaves it behind (and its sockets die with the
 * process).
 *
 * ── HOW IT CAN LIE ─────────────────────────────────────────────────────
 *  1. Every wait is bounded (WAIT_MS, 30 s; the joiner 60 s). A machine
 *     that cannot finish a loopback handshake or a reconnect (5-8 s,
 *     switch.go:26 + the dial randomizer) inside the bound FAILS the check
 *     as a timeout — it never passes for the wrong reason. The bounds are
 *     not tuned to a measurement: the test has never been run by its
 *     author (BUILDER agents do not run tests).
 *  2. (1d) proves the bytes of 0x21-0x23 reach cmt_conr_receive through
 *     the decode-failure stop; it does NOT prove a VALID Data / Vote /
 *     VoteSetBits message is acted on — the reactors run with
 *     wait_sync = true (no started state machine, test_cmt_net's former
 *     shape), under which the reference IGNORES those three channels
 *     (reactor.go:317, :336, :358). A live state machine over this host is
 *     the Genesis Protocol harness's ground.
 *  3. Part 1's block store is a zeroed nodus_cmt_store_t (the deleted
 *     test_cmt_net's HOW IT CAN LIE 1 applies unchanged): no gossip branch
 *     that loads a block runs here.
 *  4. (2b)'s refusal of D is observed from outside: D's dial concluded
 *     (the dial observer fired) and D holds no peer afterwards, and B's
 *     peer set never named D. WHICH gate refused D (the switch's inbound
 *     filter or the transport's listener limit) is not distinguished.
 *  5. (2e) depends on the joiner's whole adoption path (bundle apply,
 *     scan, cmt_live_init); a failure anywhere there reads as a 0x70
 *     timeout. B's serve and J's receive are not separately observed.
 *     Whether J asked C first is not asserted (the peer set's order);
 *     the exclusion of an unanswering source is asserted in (2g), where
 *     the "interval" is simulated by clearing last_req_ms, not waited.
 *     (2g)'s answers are forged: that a REAL peer's changed total or bad
 *     bundle reaches the joiner is the path (2e) takes for a good one.
 *  6. The address book file and PEX are not exercised (pex = false on
 *     every host here but B of part 4, which has PEX on only to HOLD an
 *     address book: no record travels over it; test_p2p_addrbook /
 *     test_p2p_pex own them).
 *  7. (2d) proves the relay with a REFUSAL (an undecodable envelope): a
 *     seat's SIGNED approval over a valid envelope is test_cc_appr's
 *     (the verdict) and test_cc_collect's (the relay, byte-exact), not
 *     this file's. A's answer must arrive inside B's 5000 ms collection
 *     deadline (B's poll feeds it the real monotonic clock); a slower
 *     machine reads A as NO_ANSWER and the check fails as such.
 *  8. (1e') provokes the sticky lane fault through ONE seam only — the
 *     mempool receive, via the application's CheckTx (no production test
 *     hook exists or is added). The other sites that feed the same flag
 *     (consensus and block sync receive, the held-status replay, the
 *     reactors' InitPeer / AddPeer / RemovePeer) share its one code path
 *     (lane_fault_note / the flag) but are covered by reading, not by this
 *     test. That the witness stops on the lane tick's CMT_FAULT
 *     (nodus_witness.c witness_cmt_tick) is not exercised here either.
 *  9. Part 3 runs with B's lane NOT live (no consensus / mempool reactor
 *     bound): it proves the index table and the disconnect, not that the
 *     reactors' RemovePeer / InitPeer on the reused index leave a clean
 *     PeerState for V (that is the same RemovePeer-then-reuse any freed
 *     index already sees). The fillers are UNBONDED peers under a raised
 *     inbound cap, not ACTIVE storage rows: the eviction rule reads only
 *     "validator-bonded or not", which both are not. Neither "every index
 *     held by validators or protected peers → the validator gets none",
 *     a configured unconditional ID being skipped, nor rule 1 (an index
 *     whose peer already left the switch is reused without a disconnect)
 *     is exercised. Which filler sits at index 1 is the inbound arrival
 *     order; the test reads it from B and does not fix it.
 *     The 30 s bound covers 127 loopback handshakes and the switch's dial
 *     randomizer (up to 3 s); it is not tuned to a measurement.
 * 10. Part 4's records are put into B's book by the test, signed with the
 *     real keys and accepted by the book's own signature check (worker
 *     thread, R-P2P-43): they are not records a peer pushed over PEX, which
 *     the scenario H1 of the plan runs for real. The addresses 203.0.113.x
 *     are text (a documentation range): every socket listens on 127.0.0.1.
 *     The counters prove the handler made one look-up per hash and never
 *     called nodus_witness_p2p_bonded_at; they cannot see another way of
 *     walking the set, which is excluded by reading the handler.
 *     Part 4 adds A4/, C4/ and B4/ under the temporary directory.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#define NODUS_WITNESS_INTERNAL_API 1

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sched.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sqlite3.h>

#include "crypto/hash/qgp_sha3.h"
#include "crypto/sign/qgp_dilithium.h"
#include "crypto/enc/qgp_mlkem.h"

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_db.h"
#include "witness/nodus_witness_p2p.h"
#include "witness/nodus_witness_handlers.h"     /* dnac_node_addrs (part 4) */
#include "witness/nodus_witness_read_svc.h"     /* the reply capture (part 4) */
#include "crypto/nodus_sign.h"                  /* signed ADDR records (part 4) */
#include "protocol/nodus_tier2.h"
#include "dnac/cmt_p2p_addrbook.h"
#include "witness/nodus_witness_v2_gen.h"
#include "witness/nodus_witness_v2_join.h"
#include "witness/nodus_witness_v2_bundle.h"    /* the served bytes (2e) */
#include "witness/nodus_witness_v2_produce.h"   /* tip height (2d)       */
#include "witness/nodus_witness_committee.h"    /* A's seat index (2d)   */
#include "witness/nodus_witness_emission.h"
#include "server/nodus_server.h"
#include "transport/nodus_tcp.h"
#include "protocol/nodus_tier3.h"
#include "protocol/nodus_wire.h"
#include "nodus/nodus.h"                      /* nodus_dnac_cc_collect_decode */

#include "dnac/dnac.h"
#include "dnac/cmt_mem.h"
#include "dnac/cmt_msgs.h"
#include "dnac/cmt_pb.h"
#include "dnac/cmt_p2p_peer.h"
#include "dnac/ledger_roots_v2.h"     /* DNA_V2_STORAGE_* (2a''')    */

#include "test_cmt_common.h"

#define WAIT_MS        30000
#define JOIN_WAIT_MS   60000

static int g_checks = 0;

#define CHECK(cond, msg) do {                                              \
    if (!(cond)) {                                                         \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, \
                (msg));                                                    \
        rc = 1;                                                            \
        goto out;                                                          \
    }                                                                      \
    g_checks++;                                                            \
} while (0)

/* ══ keys — deterministic REAL ML-DSA-87 (test_cc_appr.c's shape) ═════ */

#define N_KEYS  ((int)DNAC_COMMITTEE_SIZE)
#define K_C     (N_KEYS + 0)      /* unbonded, admitted under the cap  */
#define K_D     (N_KEYS + 1)      /* unbonded, refused by the cap      */
#define K_E     (N_KEYS + 2)      /* another chain                     */
#define K_P     (N_KEYS + 3)      /* part 1                            */
#define K_Q     (N_KEYS + 4)      /* part 1                            */
#define K_R     (N_KEYS + 5)      /* (2a'') a forged pending key, row 2 */
#define K_S     (N_KEYS + 6)      /* (2a'') a forged pending key, row 3 */
#define N_ALL   (N_KEYS + 7)
#define GEN_TIME_MS 1767225600000ULL

typedef struct {
    uint8_t pk[QGP_DSA87_PUBLICKEYBYTES];
    uint8_t sk[QGP_DSA87_SECRETKEYBYTES];
    uint8_t voter[32];
} keyset_t;

static keyset_t g_ks[N_ALL];

static int make_keys(void) {
    for (int i = 0; i < N_ALL; i++) {
        uint8_t seed[32], full[64];
        memset(seed, (uint8_t)(0x40 + i), sizeof(seed));
        if (qgp_dsa87_keypair_derand(g_ks[i].pk, g_ks[i].sk, seed) != 0)
            return -1;
        if (qgp_sha3_512(g_ks[i].pk, QGP_DSA87_PUBLICKEYBYTES, full) != 0)
            return -1;
        memcpy(g_ks[i].voter, full, 32);
    }
    return 0;
}

/* A node identity for key `k`: the DSA pair, node_id = SHA3-512(pk), and
 * an ML-KEM-1024 pair from deterministic coins (any valid key serves). */
static int ident_make(nodus_identity_t *id, int k) {
    uint8_t coins[QGP_MLKEM1024_COINS_BYTES];

    memset(id, 0, sizeof(*id));
    memcpy(id->pk.bytes, g_ks[k].pk, NODUS_PK_BYTES);
    memcpy(id->sk.bytes, g_ks[k].sk, QGP_DSA87_SECRETKEYBYTES);
    if (qgp_sha3_512(id->pk.bytes, NODUS_PK_BYTES, id->node_id.bytes) != 0)
        return -1;
    memset(coins, (uint8_t)(0x90 + k), sizeof(coins));
    if (qgp_mlkem1024_keypair_derand(id->mlkem_pk, id->mlkem_sk, coins) != 0)
        return -1;
    id->has_mlkem = true;
    return 0;
}

static int key_id(int k, char out[CMT_P2P_ID_CAP]) {
    return cmt_p2p_pubkey_to_id(g_ks[k].pk, out) == CMT_OK ? 0 : -1;
}

static void rmrf(const char *path) {
    char cmd[300];
    if (!path || !path[0]) return;
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", path);
    if (system(cmd) != 0) { /* best effort */ }
}

static char g_root[64];

static int subdir(const char *tag, char *out, size_t cap) {
    snprintf(out, cap, "%s/%s", g_root, tag);
    return mkdir(out, 0700) == 0 ? 0 : -1;
}

static int64_t mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Threads in this process right now (Linux). */
static int thread_count(void) {
    DIR *d = opendir("/proc/self/task");
    struct dirent *e;
    int n = 0;

    if (d == NULL) return -1;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] != '.') n++;
    }
    closedir(d);
    return n;
}

/* The thread count once it has come down to `want`, or the last count
 * read. pthread_join returns when the joined thread clears its tid (the
 * CLONE_CHILD_CLEARTID wake in do_exit), BEFORE the kernel removes it
 * from /proc/self/task — measured on this machine: a count read right
 * after joining three threads still listed one of them 238 times in
 * 200 000 (scratchpad join_race.c, 2026-09-28), and no /proc state
 * (Z/X) marks those entries reliably. That lag is what failed this test
 * once under `ctest -j4` ("freeing P did not join its 3 worker threads"
 * after 3.16 s). A thread that was NOT joined never leaves the list, so
 * re-reading until the count drops still tells the two apart; the bound
 * is on reads (each after a sched_yield), not on seconds. */
static int thread_count_settled(int want) {
    int n = thread_count();
    for (int i = 0; i < 100000 && n != want; i++) {
        sched_yield();
        n = thread_count();
    }
    return n;
}

/* ══ hosts ═════════════════════════════════════════════════════════════ */

static void cfg_local(nodus_p2p_config_t *c) {
    nodus_p2p_config_default(c);
    c->pex = false;
    c->addr_book_strict = false;
    c->allow_duplicate_ip = true;
}

static nodus_witness_p2p_t *host_new(nodus_witness_t *w,
                                     const nodus_identity_t *id,
                                     const uint8_t chain[32],
                                     const nodus_p2p_config_t *cfg,
                                     const char *dir, int n_workers) {
    nodus_witness_p2p_params_t prm;

    memset(&prm, 0, sizeof(prm));
    prm.identity = id;
    prm.chain_id = chain;
    prm.cfg = cfg;
    prm.listen_ip = "127.0.0.1";
    prm.listen_port = 0;
    prm.external_ip = "";
    prm.data_path = dir;
    prm.seq_dir = dir;
    prm.open_listener = true;
    prm.n_workers = n_workers;
    return nodus_witness_p2p_new(w, &prm);
}

static void dial_str(const nodus_witness_p2p_t *p, char *out, size_t cap) {
    snprintf(out, cap, "%s@127.0.0.1:%u", nodus_witness_p2p_id(p),
             (unsigned)nodus_witness_p2p_listen_port(p));
}

static bool has_peer(nodus_witness_p2p_t *p, const char *id) {
    return cmt_p2p_peer_set_get(cmt_p2p_switch_peers(nodus_witness_p2p_switch(p)),
                                id) != NULL;
}

/* One dial through the switch (non-persistent), outcome to `obs`. */
typedef struct {
    bool fired;
    int  err;
} dial_obs_t;

static void on_dial(void *ctx, const cmt_p2p_netaddr_t *addr, int err) {
    dial_obs_t *o = (dial_obs_t *)ctx;
    (void)addr;
    o->fired = true;
    o->err = err;
}

static int dial_once(nodus_witness_p2p_t *from, const nodus_witness_p2p_t *to,
                     dial_obs_t *obs) {
    char s[CMT_P2P_NETADDR_STR_MAX];
    const char *list[1];

    memset(obs, 0, sizeof(*obs));
    cmt_p2p_switch_set_dial_observer(nodus_witness_p2p_switch(from), on_dial, obs);
    dial_str(to, s, sizeof(s));
    list[0] = s;
    return cmt_p2p_switch_dial_peers_async(nodus_witness_p2p_switch(from), list, 1)
           == CMT_P2P_ERR_NONE ? 0 : -1;
}

/* ══ the consensus lane of part 1 (test_cmt_net's former fixture shape) */

static int app_error(void *ctx) { (void)ctx; return CMT_OK; }

static int app_check_tx(void *ctx, const cmt_mem_request_check_tx_t *req,
                        cmt_mem_response_check_tx_t *res) {
    (void)ctx; (void)req;
    res->code       = CMT_MEM_CODE_TYPE_OK;
    res->gas_wanted = 0;
    res->gas_used   = 0;
    return CMT_OK;
}

static int app_flush(void *ctx) { (void)ctx; return CMT_OK; }

/* (1e') the application connection failing — the reference panics
 * (mempool/clist_mempool.go:272-274); cmt_mem_check_tx answers CMT_FAULT. */
static int app_check_tx_fault(void *ctx, const cmt_mem_request_check_tx_t *req,
                              cmt_mem_response_check_tx_t *res) {
    (void)ctx; (void)req; (void)res;
    return CMT_FAULT;
}

/* The lane's STAMP clock: the wall clock, canonical — the witness's own
 * witness_cmt_now shape. */
static int real_now(void *ctx, cmt_time_t *out) {
    struct timespec ts;
    cmt_time_t raw;

    (void)ctx;
    if (out == NULL || clock_gettime(CLOCK_REALTIME, &ts) != 0) return CMT_FAULT;
    raw.seconds = (int64_t)ts.tv_sec;
    raw.nanos   = (int32_t)ts.tv_nsec;
    return cmt_time_canonical(raw, out);
}

/* The lane's WAIT clock: CLOCK_MONOTONIC — the witness's own
 * witness_cmt_mono shape (decision 2026-09-30-monotonic-waits.md), a
 * read failure is CMT_FAULT, never 0 (not nodus_p2p_mono_ns). The
 * reactors' sleeps are armed and read against it, so a frozen clock
 * would stall the gossip routine. */
static int real_mono(void *ctx, int64_t *out_ns) {
    struct timespec ts;

    (void)ctx;
    if (out_ns == NULL || clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return CMT_FAULT;
    *out_ns = (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
    return CMT_OK;
}

typedef struct {
    tc_t                 tc;
    nodus_cmt_store_t    store;      /* zeroed — HOW IT CAN LIE 3 */
    cmt_conr_t           conr;
    cmt_mem_app_t        app;
    cmt_mempool_config_t mcfg;
    cmt_mem_t            mem;
    cmt_memr_t           memr;
    bool tc_up, conr_up, mem_up, memr_up;
    nodus_witness_p2p_t *p;
    /* (1b') the block sync reactor, when `want_bs` (built, started and
     * bound BEFORE lane_live, as nodus_witness.c does) */
    bool                 want_bs;
    cmt_bsync_reactor_t *bs;
} lane_t;

/* The block sync reactor's store/executor rows for (1b'): an EMPTY store
 * at the genesis state's height 0 — nothing to serve, nothing to apply
 * (no block reaches this reactor here). */
static int bs_h_zero(void *ctx, int64_t *out) { (void)ctx; *out = 0; return CMT_OK; }
static int bs_h_load(void *ctx, int64_t h, cmt_block_t **out, size_t *hint,
                     bool *found)
{
    (void)ctx; (void)h; (void)hint;
    *out = NULL;
    *found = false;
    return CMT_OK;
}
static int bs_h_ext(void *ctx, int64_t h, cmt_extended_commit_t *out, bool *found)
{
    (void)ctx; (void)h; (void)out;
    *found = false;
    return CMT_OK;
}
static int bs_h_save(void *ctx, cmt_block_t *b, const cmt_part_set_t *ps,
                     const cmt_commit_t *c)
{
    (void)ctx; (void)b; (void)ps; (void)c;
    return CMT_FAULT;
}
static int bs_h_save_ext(void *ctx, cmt_block_t *b, const cmt_part_set_t *ps,
                         const cmt_extended_commit_t *ec)
{
    (void)ctx; (void)b; (void)ps; (void)ec;
    return CMT_FAULT;
}
static int bs_h_abci(void *ctx, cmt_abci_params_t *out)
{
    (void)ctx;
    memset(out, 0, sizeof(*out));
    return CMT_OK;
}
static int bs_h_validate(void *ctx, const cmt_state_t *st, cmt_block_t *b)
{
    (void)ctx; (void)st; (void)b;
    return CMT_FAULT;
}
static int bs_h_apply(void *ctx, const cmt_block_id_t *id, cmt_block_t *b,
                      cmt_state_t *st)
{
    (void)ctx; (void)id; (void)b; (void)st;
    return CMT_FAULT;
}

static int lane_bs_up(lane_t *l, nodus_witness_p2p_t *p) {
    cmt_bsync_host_t   h;
    cmt_bsync_limits_t lim;

    memset(&h, 0, sizeof(h));
    if (nodus_witness_p2p_bsync_host_fill(p, &h) != CMT_OK) return -1;
    h.exec_ctx = NULL;
    h.bs_base = bs_h_zero;
    h.bs_height = bs_h_zero;
    h.bs_load_block = bs_h_load;
    h.bs_load_block_extended_commit = bs_h_ext;
    h.bs_save_block = bs_h_save;
    h.bs_save_block_with_extended_commit = bs_h_save_ext;
    h.ss_load_abci_params = bs_h_abci;
    h.validate_block = bs_h_validate;
    h.apply_verified_block = bs_h_apply;
    lim.max_txs = 16;
    lim.max_evidence = 1;
    l->bs = calloc(1, sizeof(*l->bs));
    if (l->bs == NULL ||
        cmt_bsync_reactor_init(l->bs, l->tc.genesis, true, NULL, 0, &h, &lim) != CMT_OK ||
        cmt_bsync_reactor_start(l->bs) != CMT_OK)
        return -1;
    nodus_witness_p2p_bsync_bind(p, l->bs);
    return 0;
}

static int lane_up(lane_t *l, nodus_witness_p2p_t *p) {
    l->p = p;
    if (tc_setup(&l->tc, 1, 0, 0) != 0) return -1;
    l->tc_up = true;
    if (nodus_witness_p2p_lane_prepare(p, &l->store, real_now, NULL,
                                       real_mono, NULL) != CMT_OK)
        return -1;
    if (cmt_conr_init(&l->conr, l->tc.cs, true /* wait_sync */,
                      nodus_witness_p2p_conr_host(p), p,
                      nodus_witness_p2p_recv_arena(p)) != CMT_OK)
        return -1;
    l->conr_up = true;
    if (cmt_conr_start(&l->conr) != CMT_OK) return -1;
    l->app.ctx      = NULL;
    l->app.error    = app_error;
    l->app.check_tx = app_check_tx;
    l->app.flush    = app_flush;
    if (cmt_mempool_config_default(&l->mcfg) != CMT_OK) return -1;
    if (cmt_mem_init(&l->mem, &l->mcfg, &l->app, 0, NULL, NULL) != CMT_OK)
        return -1;
    l->mem_up = true;
    if (cmt_memr_init(&l->memr, &l->mcfg, &l->mem,
                      nodus_witness_p2p_memr_host(p)) != CMT_OK)
        return -1;
    l->memr_up = true;
    if (cmt_memr_start(&l->memr) != CMT_OK) return -1;
    nodus_witness_p2p_lane_bind(p, &l->conr, &l->memr);
    if (l->want_bs && lane_bs_up(l, p) != 0) return -1;
    return nodus_witness_p2p_lane_live(p) == CMT_OK ? 0 : -1;
}

/* Before the host is freed (the host lets go of the reactors first). */
static void lane_down(lane_t *l) {
    if (l->p != NULL) nodus_witness_p2p_lane_unbind(l->p);
    if (l->bs != NULL) {
        cmt_bsync_reactor_stop(l->bs);
        cmt_bsync_reactor_free(l->bs);
        free(l->bs);
        l->bs = NULL;
    }
    if (l->memr_up) cmt_memr_free(&l->memr);
    if (l->mem_up)  cmt_mem_free(&l->mem);
    if (l->conr_up) cmt_conr_free(&l->conr);
    if (l->tc_up)   tc_teardown(&l->tc);
    l->memr_up = l->mem_up = l->conr_up = l->tc_up = false;
    l->p = NULL;
}

/* The index of the one peer the consensus reactor holds, or -1. */
static int conr_only_peer(const cmt_conr_t *c) {
    int found = -1;
    for (int i = 0; i < CMT_CONR_MAX_PEERS; i++) {
        if (c->peers[i].in_set) {
            if (found >= 0) return -1;
            found = i;
        }
    }
    return found;
}

/* A real marshalled NewRoundStep (height 5, round 0) — the deleted
 * test_cmt_net.c's build_new_round_step. */
static int build_new_round_step(uint8_t *out, size_t cap, size_t *out_len) {
    cmt_msg_t             msg;
    cmt_pb_cons_message_t pb;

    memset(&msg, 0, sizeof(msg));
    msg.kind                               = CMT_PB_CONS_MSG_NEW_ROUND_STEP;
    msg.u.new_round_step.height            = 5;
    msg.u.new_round_step.round             = 0;
    msg.u.new_round_step.step              = CMT_ROUND_STEP_NEW_HEIGHT;
    msg.u.new_round_step.last_commit_round = 0;
    cmt_pb_cons_message_init(&pb);
    if (cmt_msg_to_proto(&msg, &pb) != CMT_OK) return -1;
    return cmt_pb_cons_message_marshal(&pb, out, cap, out_len) == CMT_OK ? 0 : -1;
}

/* ══ the driver: every host polled in turn until `pred` holds ═════════ */

typedef struct {
    nodus_witness_p2p_t *p;
    bool                 lane;      /* its lane is live: tick it        */
    nodus_witness_t     *joiner;    /* run its join tick                */
} drv_t;

typedef bool (*pred_fn)(void *ctx);

static bool drive(drv_t *d, int n, pred_fn pred, void *ctx, int64_t budget_ms) {
    int64_t end = mono_ms() + budget_ms;

    for (;;) {
        for (int i = 0; i < n; i++) {
            if (d[i].joiner != NULL) nodus_witness_v2_join_tick(d[i].joiner);
            if (d[i].p != NULL) nodus_witness_p2p_poll(d[i].p, 1);
            if (d[i].p != NULL && d[i].lane)
                (void)nodus_witness_p2p_lane_tick(d[i].p, NULL);
        }
        if (pred(ctx)) return true;
        if (mono_ms() > end) return false;
    }
}

/* ── predicates ─────────────────────────────────────────────────────── */

typedef struct {
    nodus_witness_p2p_t *a, *b;
    lane_t *la, *lb;             /* when set: the reactors hold the peer */
} pair_t;

static bool pred_linked(void *ctx) {
    pair_t *x = (pair_t *)ctx;
    if (!has_peer(x->a, nodus_witness_p2p_id(x->b)) ||
        !has_peer(x->b, nodus_witness_p2p_id(x->a)))
        return false;
    if (x->la != NULL && conr_only_peer(&x->la->conr) < 0) return false;
    if (x->lb != NULL && conr_only_peer(&x->lb->conr) < 0) return false;
    return true;
}

static bool pred_unlinked_at_b(void *ctx) {
    pair_t *x = (pair_t *)ctx;
    return !has_peer(x->b, nodus_witness_p2p_id(x->a));
}

static bool pred_nrs(void *ctx) {
    lane_t *l = (lane_t *)ctx;
    int i = conr_only_peer(&l->conr);
    cmt_prs_t prs;

    if (i < 0) return false;
    cmt_ps_get_round_state(&l->conr.peers[i].ps, &prs);
    return prs.height == 5 && prs.round == 0;
}

static bool pred_mempool_one(void *ctx) {
    return cmt_mem_size(&((lane_t *)ctx)->mem) == 1;
}

/* (1e') the host's lane tick reports the fault a receive raised. */
static bool pred_lane_fault(void *ctx) {
    return nodus_witness_p2p_lane_tick((nodus_witness_p2p_t *)ctx, NULL)
           == CMT_FAULT;
}

typedef struct {
    dial_obs_t *obs;
    nodus_witness_p2p_t *dialer;
} dial_done_t;

static bool pred_dial_settled(void *ctx) {
    dial_done_t *x = (dial_done_t *)ctx;
    return x->obs->fired && nodus_witness_p2p_peer_count(x->dialer) == 0;
}

static bool pred_dial_fired(void *ctx) {
    return ((dial_obs_t *)ctx)->fired;
}

typedef struct {
    nodus_witness_p2p_t *p;
    const char *id;
} has_t;

static bool pred_has(void *ctx) {
    has_t *x = (has_t *)ctx;
    return has_peer(x->p, x->id);
}

/* (1b') the host holds `id`'s StatusResponse at height 42. The two
 * statuses travel on one channel in order, so 42 held means 41 was
 * seen and replaced. */
static bool pred_bs_held_42(void *ctx) {
    has_t *x = (has_t *)ctx;
    int64_t h = -1;

    return nodus_witness_p2p_bsync_status_held(x->p, x->id, &h) && h == 42;
}

static bool pred_join_done(void *ctx) {
    return !nodus_witness_v2_join_active((nodus_witness_t *)ctx);
}

typedef struct {
    nodus_witness_p2p_t *p;
    const char *id1, *id2;
} pair2_t;

/* The byte of `ch` in p's copy of the NodeInfo of the connected peer `id`
 * (writable: the test edits what the peer advertised), or NULL. */
static uint8_t *listed_channel(const nodus_witness_p2p_t *p, const char *id,
                               uint8_t ch) {
    cmt_p2p_peer_t *peer = cmt_p2p_peer_set_get(
        cmt_p2p_switch_peers(nodus_witness_p2p_switch((nodus_witness_p2p_t *)p)), id);
    size_t n = 0;
    const uint8_t *c;
    if (peer == NULL) return NULL;
    c = cmt_p2p_node_info_get(cmt_p2p_peer_node_info(peer), CMT_P2P_NI_CHANNELS, &n);
    for (size_t i = 0; i < n; i++)
        if (c[i] == ch) return (uint8_t *)&c[i];
    return NULL;
}

static bool pred_has_both(void *ctx) {
    pair2_t *x = (pair2_t *)ctx;
    return has_peer(x->p, x->id1) && has_peer(x->p, x->id2);
}

/* ══ PART 1 — P and Q ══════════════════════════════════════════════════ */

static int part1(void) {
    int rc = 0;
    static nodus_identity_t idP, idQ;
    static const uint8_t chain[32] = {
        0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a,
        0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a,
        0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a,
        0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a };
    nodus_p2p_config_t cfgP, cfgQ;
    char dirP[128], dirQ[128], sP[CMT_P2P_NETADDR_STR_MAX];
    char idp[CMT_P2P_ID_CAP], idq[CMT_P2P_ID_CAP];
    nodus_witness_p2p_t *P = NULL, *Q = NULL;
    lane_t *lP = calloc(1, sizeof(*lP)), *lQ = calloc(1, sizeof(*lQ));
    drv_t d[2];
    pair_t pr;
    int t0;

    CHECK(lP != NULL && lQ != NULL, "lane alloc");
    CHECK(ident_make(&idP, K_P) == 0 && ident_make(&idQ, K_Q) == 0, "identities");
    CHECK(key_id(K_P, idp) == 0 && key_id(K_Q, idq) == 0, "ids");
    CHECK(subdir("P", dirP, sizeof(dirP)) == 0 &&
          subdir("Q", dirQ, sizeof(dirQ)) == 0, "dirs");

    /* (1a) the worker threads */
    cfg_local(&cfgP);
    t0 = thread_count();
    CHECK(t0 > 0, "/proc/self/task readable");
    P = host_new(NULL, &idP, chain, &cfgP, dirP, 3);
    CHECK(P != NULL, "host P");
    CHECK(thread_count() == t0 + 3, "(1a) n_workers = 3 started 3 threads");
    CHECK(strcmp(nodus_witness_p2p_id(P), idp) == 0, "P's id is its key's");
    CHECK(nodus_witness_p2p_listen_port(P) != 0, "P listens");
    /* P's lane is live BEFORE any peer exists: the switch's InitPeer /
     * AddPeer path feeds its reactors. */
    CHECK(lane_up(lP, P) == 0, "P's lane");

    cfg_local(&cfgQ);
    dial_str(P, sP, sizeof(sP));
    CHECK(nodus_p2p_config_add_persistent(&cfgQ, sP) == 0, "Q persistent P");
    Q = host_new(NULL, &idQ, chain, &cfgQ, dirQ, 0);
    CHECK(Q != NULL, "host Q");

    /* (1b) real-socket connection */
    memset(&pr, 0, sizeof(pr));
    pr.a = P; pr.b = Q; pr.la = lP;
    memset(d, 0, sizeof(d));
    d[0].p = P; d[0].lane = true;
    d[1].p = Q;
    CHECK(drive(d, 2, pred_linked, &pr, WAIT_MS), "(1b) P and Q connected");
    CHECK(nodus_witness_p2p_peer_count(P) == 1 &&
          nodus_witness_p2p_peer_count(Q) == 1, "(1b) one peer each");

    /* (1b') 0x40 BEFORE Q's lane is live (the block sync seam's
     * DEVIATION, nodus_witness_p2p.h): P sends a BlockRequest (dropped,
     * P not stopped) and then TWO StatusResponses; Q holds only the
     * latest, and the moment its lane goes live — block sync reactor
     * started first — the pool knows P at height 42 without any tick,
     * i.e. without waiting for the 10 s status broadcast (reactor.go:325). */
    {
        cmt_bsync_msg_t m;
        uint8_t b[32];
        size_t n = 0;
        const cmt_bsync_peer_t *bp;
        has_t hq = { Q, idp };

        cmt_bsync_msg_init(&m);
        m.kind = CMT_BSYNC_MSG_BLOCK_REQUEST;
        m.height = 1;
        CHECK(cmt_bsync_msg_marshal(&m, b, sizeof(b), &n) == CMT_OK, "(1b') BlockRequest");
        CHECK(nodus_witness_p2p_send(P, idq, CMT_BSYNC_CHANNEL, b, n), "(1b') send BlockRequest");
        m.kind = CMT_BSYNC_MSG_STATUS_RESPONSE;
        m.base = 1;
        m.height = 41;
        CHECK(cmt_bsync_msg_marshal(&m, b, sizeof(b), &n) == CMT_OK, "(1b') status 41");
        CHECK(nodus_witness_p2p_send(P, idq, CMT_BSYNC_CHANNEL, b, n), "(1b') send status 41");
        m.height = 42;
        CHECK(cmt_bsync_msg_marshal(&m, b, sizeof(b), &n) == CMT_OK, "(1b') status 42");
        CHECK(nodus_witness_p2p_send(P, idq, CMT_BSYNC_CHANNEL, b, n), "(1b') send status 42");
        CHECK(drive(d, 2, pred_bs_held_42, &hq, WAIT_MS),
              "(1b') Q holds P's LATEST StatusResponse (42, not 41) before "
              "its lane is live");
        CHECK(has_peer(Q, idp) && has_peer(P, idq),
              "(1b') nothing received before live stops the peer");

        lQ->want_bs = true;
        CHECK(lane_up(lQ, Q) == 0, "Q's lane (with block sync)");
        bp = cmt_bsync_pool_peer(cmt_bsync_reactor_pool(lQ->bs), idp);
        CHECK(bp != NULL && bp->height == 42 && bp->base == 1,
              "(1b') at lane_live the pool knows P at 42 — no tick, no broadcast");
        CHECK(cmt_bsync_pool_max_peer_height(cmt_bsync_reactor_pool(lQ->bs)) == 42,
              "(1b') maxPeerHeight 42");
        CHECK(!nodus_witness_p2p_bsync_status_held(Q, idp, NULL),
              "(1b') the held status is consumed by the replay");
        /* Stop the pool routine: P serves no blocks (it has no block sync
         * reactor), so Q's requests would time P out (pool.go:623-631) in
         * the middle of (1c)-(1e). Receive keeps working when stopped. */
        cmt_bsync_reactor_stop(lQ->bs);
    }
    d[1].lane = true;
    pr.lb = lQ;
    CHECK(drive(d, 2, pred_linked, &pr, WAIT_MS),
          "(1c) the reactors hold the peer on both sides");

    /* (1c) 0x20 */
    {
        uint8_t nrs[256];
        size_t len = 0;
        CHECK(build_new_round_step(nrs, sizeof(nrs), &len) == 0, "build NRS");
        CHECK(nodus_witness_p2p_send(P, idq, 0x20, nrs, len), "(1c) send 0x20");
        CHECK(drive(d, 2, pred_nrs, lQ, WAIT_MS),
              "(1c) NewRoundStep on 0x20 reached Q's consensus reactor");
        CHECK(has_peer(Q, idp), "(1c) a valid 0x20 message keeps the peer");
        /* the reachability asker's row (light storage plan 5.8): P announced
         * height 5, so it has committed 4; an unknown peer has no height */
        {
            uint64_t hc = 0;

            CHECK(nodus_witness_p2p_peer_committed_height(Q, idp, &hc) && hc == 4,
                  "(1c) a peer that announced height 5 has committed 4");
            CHECK(!nodus_witness_p2p_peer_committed_height(Q, "no-such-peer", &hc),
                  "(1c) an unknown peer has no committed height");
        }
    }

    /* (1d) 0x21 / 0x22 / 0x23 — undecodable body, the reactor stops P */
    for (uint8_t ch = 0x21; ch <= 0x23; ch++) {
        static const uint8_t junk[3] = { 0xff, 0xff, 0xff };
        char what[96];

        snprintf(what, sizeof(what), "(1d) send 0x%02x", ch);
        CHECK(nodus_witness_p2p_send(P, idq, ch, junk, sizeof(junk)), what);
        snprintf(what, sizeof(what),
                 "(1d) Q's consensus reactor decoded 0x%02x and dropped P", ch);
        CHECK(drive(d, 2, pred_unlinked_at_b, &pr, WAIT_MS), what);
        snprintf(what, sizeof(what),
                 "(1d) Q re-dialed its persistent peer after 0x%02x", ch);
        CHECK(drive(d, 2, pred_linked, &pr, WAIT_MS), what);
    }

    /* (1e) 0x30 */
    {
        static const uint8_t tx[8] = { 9, 9, 9, 9, 9, 9, 9, 9 };
        cmt_mem_tx_info_t info;

        memset(&info, 0, sizeof(info));        /* sender 0: the RPC idiom */
        CHECK(cmt_mem_check_tx(&lP->mem, tx, sizeof(tx), &info, NULL, NULL)
              == CMT_OK, "(1e) P admits the tx");
        CHECK(cmt_mem_size(&lP->mem) == 1, "(1e) P holds it");
        CHECK(drive(d, 2, pred_mempool_one, lQ, WAIT_MS),
              "(1e) the tx crossed channel 0x30 into Q's mempool");
    }

    /* (1e') a CMT_FAULT inside a receive callback reaches the lane tick
     * (red-team rows 5-n / 5-n+): Q's application connection now fails,
     * P gossips a SECOND tx (the first is in Q's cache and would not
     * reach CheckTx), Q's cmt_memr_receive answers CMT_FAULT from inside
     * the switch's callback, and Q's nodus_witness_p2p_lane_tick — the
     * call on which the witness stops participating — returns CMT_FAULT,
     * and keeps returning it. P is untouched: the fault is Q's own. */
    {
        static const uint8_t tx2[8] = { 7, 7, 7, 7, 7, 7, 7, 7 };
        cmt_mem_tx_info_t info;

        CHECK(nodus_witness_p2p_lane_tick(Q, NULL) == CMT_OK,
              "(1e') before the fault Q's lane tick is OK");
        lQ->app.check_tx = app_check_tx_fault;   /* cmt_mem keeps &lQ->app */
        memset(&info, 0, sizeof(info));
        CHECK(cmt_mem_check_tx(&lP->mem, tx2, sizeof(tx2), &info, NULL, NULL)
              == CMT_OK, "(1e') P admits the second tx");
        CHECK(drive(d, 2, pred_lane_fault, Q, WAIT_MS),
              "(1e') Q's receive FAULT surfaces as a lane-tick CMT_FAULT");
        CHECK(nodus_witness_p2p_lane_tick(Q, NULL) == CMT_FAULT,
              "(1e') the lane fault is sticky");
        CHECK(nodus_witness_p2p_lane_tick(P, NULL) == CMT_OK,
              "(1e') P's lane is not faulted");
    }

    /* (1f) restart Q: the new Q dials its persistent peer on its own */
    lane_down(lQ);
    nodus_witness_p2p_free(Q);
    Q = NULL;
    Q = host_new(NULL, &idQ, chain, &cfgQ, dirQ, 0);
    CHECK(Q != NULL, "host Q rebuilt");
    d[1].p = Q; d[1].lane = false;
    pr.b = Q; pr.lb = NULL;
    CHECK(drive(d, 2, pred_linked, &pr, WAIT_MS),
          "(1f) the restarted Q re-dialed P");

out:
    if (lQ != NULL) lane_down(lQ);
    nodus_witness_p2p_free(Q);
    if (lP != NULL) lane_down(lP);
    if (P != NULL) {
        /* Back to the count before P existed (Q runs no workers): a count
         * read here, right after Q's free, could itself still list a
         * thread the kernel has not reaped (thread_count_settled). */
        nodus_witness_p2p_free(P);
        if (rc == 0 && thread_count_settled(t0) != t0) {
            fprintf(stderr, "CHECK failed: (1a) freeing P did not join its "
                    "3 worker threads\n");
            rc = 1;
        } else if (rc == 0) {
            g_checks++;
        }
    }
    free(lP);
    free(lQ);
    return rc;
}

/* ══ PART 2 — the chain fixture (test_cc_appr.c:156-277's shape, this
 * file's own copy: the tree's per-file fixture convention) ═══════════ */

typedef struct {
    nodus_v2_gen_config_t *cfg;
    nodus_v2_gen_alloc_t  *allocs;
} cfgbox_t;

static void cfg_free(cfgbox_t *b) {
    if (b) { free(b->cfg); free(b->allocs); memset(b, 0, sizeof(*b)); }
}

static int cfg_make_v3_real(cfgbox_t *b) {
    nodus_v2_gen_config_t *c;
    memset(b, 0, sizeof(*b));
    b->cfg    = calloc(1, sizeof(*b->cfg));
    b->allocs = calloc(1, sizeof(*b->allocs));
    if (!b->cfg || !b->allocs) { cfg_free(b); return -1; }
    c = b->cfg;
    c->config_version        = NODUS_V2_GEN_CONFIG_VERSION_V3;
    c->total_supply_raw      = DNAC_DEFAULT_TOTAL_SUPPLY;
    c->epoch_length          = (uint64_t)DNAC_EPOCH_LENGTH;
    c->blocks_per_year       = (uint64_t)DNAC_BLOCKS_PER_YEAR;
    c->decimal_unit          = (uint64_t)DNAC_DECIMAL_UNIT;
    c->inflation_start_block = 0ULL;
    c->claim_start_height    = 0;
    c->claim_end_height      = UINT64_MAX;
    c->n_validators          = (uint16_t)N_KEYS;
    for (uint16_t k = 0; k < (uint16_t)N_KEYS; k++) {
        nodus_v2_gen_validator_t *v = &c->validators[k];
        memcpy(v->pubkey, g_ks[k].pk, DNAC_PUBKEY_SIZE);
        for (size_t bb = 0; bb < DNAC_PUBKEY_SIZE; bb++)
            v->unstake_destination_pubkey[bb] = (uint8_t)(v->pubkey[bb] ^ 0x5A);
        {
            static const char hexd[] = "0123456789abcdef";
            uint8_t dg[64];
            qgp_sha3_512(v->unstake_destination_pubkey, DNAC_PUBKEY_SIZE, dg);
            for (int i = 0; i < 64; i++) {
                v->unstake_destination_fp[2 * i]     = (uint8_t)hexd[dg[i] >> 4];
                v->unstake_destination_fp[2 * i + 1] = (uint8_t)hexd[dg[i] & 0x0F];
            }
            v->unstake_destination_fp[128] = 0;
        }
        /* general multisig ONAY 2: a genesis row's destination pubkey is
         * ALL ZERO (the fp above is only a shape-valid address) */
        memset(v->unstake_destination_pubkey, 0, DNAC_PUBKEY_SIZE);
        v->self_stake     = DNAC_SELF_STAKE_AMOUNT;
        v->commission_bps = (uint16_t)(100 * (k + 1));
    }
    memset(b->allocs[0].source_id, 0, sizeof(b->allocs[0].source_id));
    b->allocs[0].source_id[0] = 0x30;
    qgp_sha3_512(g_ks[0].pk, DNAC_PUBKEY_SIZE, b->allocs[0].dest_binding);
    b->allocs[0].amount = 93000000000000000ULL;
    c->n_allocs = 1;
    c->allocs   = b->allocs;

    if (nodus_witness_v2_gen_v3_defaults(c) != 0) { cfg_free(b); return -1; }
    c->reward_pool_initial = 0;
    c->genesis_time_ms = GEN_TIME_MS;
    c->initial_height  = 1;
    if (nodus_witness_v2_gen_v3_fill_comet_rows(c) != 0) { cfg_free(b); return -1; }
    return 0;
}

typedef struct {
    nodus_witness_t *w;
    nodus_server_t  *srv;
    nodus_witness_host_t host;              /* w->host, filled from srv */
    cfgbox_t         box;
    char             dir[128];
    uint8_t          chain32[32];
} gfx_t;

/* The seat: the derived chain opened as a successor, identity key `k`,
 * in the fresh directory `tag` under g_root. */
static int gfx_open(gfx_t *g, int k, const char *tag) {
    char path[600];
    memset(g, 0, sizeof(*g));
    if (cfg_make_v3_real(&g->box) != 0) return -1;
    if (nodus_witness_v2_gen_v3_validate(g->box.cfg) != 0) return -1;
    if (subdir(tag, g->dir, sizeof(g->dir)) != 0) return -1;
    if (nodus_witness_v2_gen_derive_v3(g->dir, g->box.cfg, g->chain32) != 0)
        return -1;
    {
        char hex[33];
        for (int i = 0; i < 16; i++) snprintf(hex + 2 * i, 3, "%02x", g->chain32[i]);
        hex[32] = '\0';
        snprintf(path, sizeof(path), "%s/witness_%s.db", g->dir, hex);
    }
    g->w   = calloc(1, sizeof(*g->w));
    g->srv = calloc(1, sizeof(*g->srv));
    if (!g->w || !g->srv) return -1;
    if (sqlite3_open_v2(path, &g->w->db, SQLITE_OPEN_READWRITE, NULL) != SQLITE_OK)
        return -1;
    snprintf(g->w->data_path, sizeof(g->w->data_path), "%s", g->dir);
    g->w->cached_committee_epoch_start = UINT64_MAX;
    g->w->v2_successor     = true;
    g->w->v2_ingress_armed = true;
    memcpy(g->w->v2_chain32, g->chain32, 32);
    if (ident_make(&g->srv->identity, k) != 0) return -1;
    nodus_server_witness_host(g->srv, &g->host);
    g->w->host = &g->host;
    memcpy(g->w->my_id, g_ks[k].voter, 32);
    return 0;
}

static void gfx_close(gfx_t *g) {
    if (g->w) {
        nodus_witness_p2p_free(g->w->p2p);
        g->w->p2p = NULL;
        if (g->w->db) sqlite3_close(g->w->db);
        free(g->w);
        g->w = NULL;
    }
    free(g->srv); g->srv = NULL;
    cfg_free(&g->box);
}

/* (2d) — a second witness on the SAME chain database (its own handle),
 * identity key `k`: seat A's responder. `h` (caller-owned, outlives the
 * witness) receives its host view. */
static int seat_witness_open(const gfx_t *g, int k, nodus_witness_t **w_out,
                             nodus_server_t **s_out, nodus_witness_host_t *h) {
    char path[600], hex[33];
    nodus_witness_t *w = calloc(1, sizeof(*w));
    nodus_server_t  *s = calloc(1, sizeof(*s));

    *w_out = w;
    *s_out = s;
    if (!w || !s) return -1;
    for (int i = 0; i < 16; i++) snprintf(hex + 2 * i, 3, "%02x", g->chain32[i]);
    hex[32] = '\0';
    snprintf(path, sizeof(path), "%s/witness_%s.db", g->dir, hex);
    if (sqlite3_open_v2(path, &w->db, SQLITE_OPEN_READWRITE, NULL) != SQLITE_OK)
        return -1;
    snprintf(w->data_path, sizeof(w->data_path), "%s", g->dir);
    w->cached_committee_epoch_start = UINT64_MAX;
    w->v2_successor     = true;
    w->v2_ingress_armed = true;
    memcpy(w->v2_chain32, g->chain32, 32);
    if (ident_make(&s->identity, k) != 0) return -1;
    nodus_server_witness_host(s, h);
    w->host = h;
    memcpy(w->my_id, g_ks[k].voter, 32);
    return 0;
}

/* (2d) — the requesting 4001 session: a real nodus_tcp_conn_t over one
 * end of a socketpair, in `srv`'s session table as identity key `k`. */
typedef struct {
    int               sv[2];          /* [0] the node's end, [1] ours  */
    nodus_tcp_conn_t *conn;
    uint8_t           token[NODUS_SESSION_TOKEN_LEN];
} sess_t;

static int sess_open(sess_t *s, nodus_server_t *srv, int k) {
    s->sv[0] = s->sv[1] = -1;
    s->conn = NULL;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, s->sv) != 0) return -1;
    if (fcntl(s->sv[0], F_SETFL, O_NONBLOCK) != 0 ||
        fcntl(s->sv[1], F_SETFL, O_NONBLOCK) != 0)
        return -1;
    s->conn = calloc(1, sizeof(*s->conn));
    if (!s->conn) return -1;
    s->conn->fd = s->sv[0];
    s->conn->state = NODUS_CONN_CONNECTED;
    memset(s->token, 0x3c, sizeof(s->token));
    memset(&srv->sessions[0], 0, sizeof(srv->sessions[0]));
    srv->sessions[0].conn = s->conn;
    srv->sessions[0].authenticated = true;
    memcpy(srv->sessions[0].client_pk.bytes, g_ks[k].pk, NODUS_PK_BYTES);
    memcpy(srv->sessions[0].token, s->token, sizeof(s->token));
    return 0;
}

static void sess_close(sess_t *s, nodus_server_t *srv) {
    if (srv) memset(&srv->sessions[0], 0, sizeof(srv->sessions[0]));
    if (s->conn) {
        free(s->conn->wbuf);
        free(s->conn->rbuf);
        free(s->conn);
        s->conn = NULL;
    }
    if (s->sv[0] >= 0) close(s->sv[0]);
    if (s->sv[1] >= 0) close(s->sv[1]);
    s->sv[0] = s->sv[1] = -1;
}

/* Read the one framed reply off our end and decode it with the client
 * SDK's decoder. @return 0; 1 nothing there; -1 malformed. */
static int sess_read_reply(sess_t *s, nodus_dnac_cc_collect_result_t *out) {
    static uint8_t buf[1 << 20];
    size_t have = 0;
    nodus_frame_t fr;

    for (;;) {
        ssize_t n = read(s->sv[1], buf + have, sizeof(buf) - have);
        if (n > 0) { have += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        break;
    }
    if (have == 0) return 1;
    if (nodus_frame_decode(buf, have, &fr) <= 0) return -1;
    return nodus_dnac_cc_collect_decode(fr.payload, fr.payload_len, out) == 0
           ? 0 : -1;
}

static bool pred_collect_done(void *ctx) {
    return ((nodus_witness_t *)ctx)->cc_collect == NULL;
}

/* (2a'') — `sql` with blob ?1 (`l1` bytes) and int ?2, changing exactly
 * one row. 0 / -1. */
static int sql_one(sqlite3 *db, const char *sql, const uint8_t *b1, int l1,
                   int i2) {
    sqlite3_stmt *st = NULL;
    int ok = sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK &&
             sqlite3_bind_blob(st, 1, b1, l1, SQLITE_TRANSIENT) == SQLITE_OK &&
             sqlite3_bind_int(st, 2, i2) == SQLITE_OK &&
             sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(db) == 1;
    if (st) sqlite3_finalize(st);
    return ok ? 0 : -1;
}

/* (2a'') — the validators.pubkey_hash of genesis key `k`'s row. 0 / -1. */
static int row_key_of(sqlite3 *db, int k, uint8_t out[64]) {
    sqlite3_stmt *st = NULL;
    int ok = sqlite3_prepare_v2(db, "SELECT pubkey_hash FROM validators "
                                    "WHERE pubkey = ?1", -1, &st, NULL)
                 == SQLITE_OK &&
             sqlite3_bind_blob(st, 1, g_ks[k].pk, DNAC_PUBKEY_SIZE,
                               SQLITE_TRANSIENT) == SQLITE_OK &&
             sqlite3_step(st) == SQLITE_ROW &&
             sqlite3_column_bytes(st, 0) == 64;
    if (ok) memcpy(out, sqlite3_column_blob(st, 0), 64);
    if (st) sqlite3_finalize(st);
    return ok ? 0 : -1;
}

/* (2a'') HF-6 D1 — NO pending consensus key is bonded. HF-6 slice 6e had
 * added the pending key of every v2_validator_roles row to the bonded
 * set (for ROTATE); the khan removed ROTATE (decision docs/plans/
 * decisions/2026-10-13-kurultay-18-summary.md items 1 and 4) and the
 * pending field is always zero, so the set is again "ACTIVE / ELIGIBLE
 * validators keys ∪ the committees at tip ± 1" and nothing else.
 * Inside ONE transaction on B's chain database, rolled back at the end:
 * genesis row 2 (ACTIVE) gets a roles row with a FORGED pending key K_R,
 * genesis row 3 (made RETIRING, then ACTIVE) one with K_S — a state no
 * committed chain can reach (every reader refuses a non-zero pending
 * field). Neither K_R nor K_S is in any committee or validators row.
 *   - refreshed: neither K_R nor K_S is bonded and the set size is the
 *     chain's (`nb`) — the pending column is not read at all;
 *   - rolled back → the set is the chain's again (`nb`). */
static int part2_pending(gfx_t *g, nodus_witness_p2p_t *B, int nb) {
    int rc = 0;
    bool in_tx = false;
    char idr[CMT_P2P_ID_CAP], ids[CMT_P2P_ID_CAP];
    uint8_t vid2[64], vid3[64], owner[64];
    sqlite3 *db = g->w->db;
    static const char *roles_ins =
        "INSERT INTO v2_validator_roles (validator_id, owner_fp, "
        "pending_consensus_pubkey, consensus_key_effective_epoch) "
        "VALUES (?1, ?2, ?3, ?4)";
    static const char *set_status =
        "UPDATE validators SET status = ?2 WHERE pubkey_hash = ?1";

    memset(owner, 0x5E, sizeof(owner));
    CHECK(key_id(K_R, idr) == 0 && key_id(K_S, ids) == 0, "(2a'') ids");
    CHECK(row_key_of(db, 2, vid2) == 0 && row_key_of(db, 3, vid3) == 0,
          "(2a'') rows 2 and 3 read");
    CHECK(!nodus_witness_p2p_is_bonded(B, idr) &&
          !nodus_witness_p2p_is_bonded(B, ids),
          "(2a'') FIXTURE GUARD: K_R / K_S are in no committee and no row");
    CHECK(sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) == SQLITE_OK,
          "(2a'') begin");
    in_tx = true;
    for (int r = 0; r < 2; r++) {
        sqlite3_stmt *st = NULL;
        const uint8_t *vid = r ? vid3 : vid2;
        const uint8_t *pk = g_ks[r ? K_S : K_R].pk;
        int ok = sqlite3_prepare_v2(db, roles_ins, -1, &st, NULL) == SQLITE_OK &&
                 sqlite3_bind_blob(st, 1, vid, 64, SQLITE_TRANSIENT) == SQLITE_OK &&
                 sqlite3_bind_blob(st, 2, owner, 64, SQLITE_TRANSIENT) == SQLITE_OK &&
                 sqlite3_bind_blob(st, 3, pk, DNAC_PUBKEY_SIZE, SQLITE_TRANSIENT)
                     == SQLITE_OK &&
                 sqlite3_bind_int64(st, 4, (sqlite3_int64)DNAC_EPOCH_LENGTH)
                     == SQLITE_OK &&
                 sqlite3_step(st) == SQLITE_DONE;
        if (st) sqlite3_finalize(st);
        CHECK(ok, "(2a'') a roles row with a forged pending key");
    }

    CHECK(sql_one(db, set_status, vid3, 64, (int)DNAC_VALIDATOR_RETIRING) == 0,
          "(2a'') row 3 RETIRING");
    nodus_witness_p2p_refresh_bonded(B);
    CHECK(!nodus_witness_p2p_is_bonded(B, idr) &&
          !nodus_witness_p2p_is_bonded(B, ids),
          "(2a'') no pending key is bonded (ACTIVE row 2, RETIRING row 3)");
    CHECK(sql_one(db, set_status, vid3, 64, (int)DNAC_VALIDATOR_ACTIVE) == 0,
          "(2a'') row 3 ACTIVE again");
    nodus_witness_p2p_refresh_bonded(B);
    CHECK(!nodus_witness_p2p_is_bonded(B, idr) &&
          !nodus_witness_p2p_is_bonded(B, ids) &&
          nodus_witness_p2p_bonded_count(B) == nb,
          "(2a'') ... nor under an ACTIVE row: the set is the chain's");

    CHECK(sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL) == SQLITE_OK,
          "(2a'') rollback");
    in_tx = false;
    nodus_witness_p2p_refresh_bonded(B);
    CHECK(!nodus_witness_p2p_is_bonded(B, idr) &&
          !nodus_witness_p2p_is_bonded(B, ids) &&
          nodus_witness_p2p_bonded_count(B) == nb,
          "(2a'') rolled back: the chain's set again");
out:
    if (in_tx) (void)sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    return rc;
}

/* (2a''') — one v2_storage_nodes row for identity key `k` (node_fp =
 * SHA3-512(node_pk), as the registry keys it) with `status`. 0 / -1. */
static int plant_storage_row(sqlite3 *db, int k, int status) {
    sqlite3_stmt *st = NULL;
    uint8_t fp[64], payee[64];
    int ok;

    memset(payee, 0x5D, sizeof(payee));
    if (qgp_sha3_512(g_ks[k].pk, QGP_DSA87_PUBLICKEYBYTES, fp) != 0) return -1;
    ok = sqlite3_prepare_v2(db,
             "INSERT INTO v2_storage_nodes (node_fp, node_pk, payee_fp, "
             "bond, status, registered_height, exit_height, "
             "fail_streak, grace_until) "
             "VALUES (?1, ?2, ?3, 1000000, ?4, 1, 0, 0, 0)",
             -1, &st, NULL) == SQLITE_OK &&
         sqlite3_bind_blob(st, 1, fp, 64, SQLITE_TRANSIENT) == SQLITE_OK &&
         sqlite3_bind_blob(st, 2, g_ks[k].pk, QGP_DSA87_PUBLICKEYBYTES,
                           SQLITE_TRANSIENT) == SQLITE_OK &&
         sqlite3_bind_blob(st, 3, payee, 64, SQLITE_TRANSIENT) == SQLITE_OK &&
         sqlite3_bind_int(st, 4, status) == SQLITE_OK &&
         sqlite3_step(st) == SQLITE_DONE;
    if (st) sqlite3_finalize(st);
    return ok ? 0 : -1;
}

static int fp64_cmp(const void *a, const void *b) {
    return memcmp(a, b, 64);
}

/* (2a''') — the frozen storage set S(H) over identity keys keys[0..n):
 * the member rows (fail_streak 0, grace_until 0) and the header row whose
 * set_hash is S(H) over the node_fps ascending — the derivation
 * nodus_witness_storage_set_get re-checks (a wrong hash makes the reader
 * fail, which fails the assertions below, never passes them). 0 / -1. */
static int plant_storage_set(sqlite3 *db, uint64_t H, const int *keys, int n) {
    uint8_t fps[8][64], sh[64];
    sqlite3_stmt *st = NULL;
    int ok;

    if (n < 1 || n > 8) return -1;
    for (int i = 0; i < n; i++)
        if (qgp_sha3_512(g_ks[keys[i]].pk, QGP_DSA87_PUBLICKEYBYTES, fps[i]) != 0)
            return -1;
    qsort(fps, (size_t)n, sizeof(fps[0]), fp64_cmp);
    if (dna_v2_storage_set_hash(H, (const uint8_t (*)[64])fps, (size_t)n, sh) != 0)
        return -1;
    ok = sqlite3_prepare_v2(db,
             "INSERT INTO v2_storage_sets (epoch_start, set_hash, member_count) "
             "VALUES (?1, ?2, ?3)", -1, &st, NULL) == SQLITE_OK &&
         sqlite3_bind_int64(st, 1, (sqlite3_int64)H) == SQLITE_OK &&
         sqlite3_bind_blob(st, 2, sh, 64, SQLITE_TRANSIENT) == SQLITE_OK &&
         sqlite3_bind_int(st, 3, n) == SQLITE_OK &&
         sqlite3_step(st) == SQLITE_DONE;
    if (st) sqlite3_finalize(st);
    if (!ok) return -1;
    for (int i = 0; i < n && ok; i++) {
        st = NULL;
        ok = sqlite3_prepare_v2(db,
                 "INSERT INTO v2_storage_set_members (epoch_start, node_fp, "
                 "fail_streak, grace_until) VALUES (?1, ?2, 0, 0)",
                 -1, &st, NULL) == SQLITE_OK &&
             sqlite3_bind_int64(st, 1, (sqlite3_int64)H) == SQLITE_OK &&
             sqlite3_bind_blob(st, 2, fps[i], 64, SQLITE_TRANSIENT) == SQLITE_OK &&
             sqlite3_step(st) == SQLITE_DONE;
        if (st) sqlite3_finalize(st);
    }
    return ok ? 0 : -1;
}

/* (2a''') — a synthetic v2_blocks row at `height` (the column shape the
 * block apply writes, nodus_witness_v2_apply.c phase 13; the same
 * synthetic form test_storage_b2.c pub_seed_blocks plants): the committed
 * tip both nodus_witness_block_height_checked and
 * nodus_witness_v2_tip_height read (MAX(global_height)). 0 / -1. */
static int plant_tip_block(sqlite3 *db, uint64_t height) {
    sqlite3_stmt *st = NULL;
    uint8_t id[64];
    int ok;

    memset(id, 0xB7, sizeof(id));
    ok = sqlite3_prepare_v2(db,
             "INSERT INTO v2_blocks (global_height, block_id, prev_block_id, "
             "epoch, tx_root, domain_updates_root, domains_root, global_root, "
             "vset_hash, tx_count) VALUES (?1, ?2, zeroblob(64), 0, "
             "zeroblob(64), zeroblob(64), zeroblob(64), zeroblob(64), "
             "zeroblob(64), 0)", -1, &st, NULL) == SQLITE_OK &&
         sqlite3_bind_int64(st, 1, (sqlite3_int64)height) == SQLITE_OK &&
         sqlite3_bind_blob(st, 2, id, 64, SQLITE_TRANSIENT) == SQLITE_OK &&
         sqlite3_step(st) == SQLITE_DONE;
    if (st) sqlite3_finalize(st);
    return ok ? 0 : -1;
}

/* (2a''') — the members of the frozen storage sets S(H) and S(H − E) join
 * the bonded (cap-exempt) set, whatever their registry status; nothing
 * else from the storage leg does (khan decision docs/plans/decisions/
 * 2026-10-14-kurultay-22-summary.md item 3(a), membership rule of docs/
 * plans/2026-10-14-dht-v2-design.md §2 "4004 admission" / "One
 * eligibility function", operator decision 2026-10-14 "Evet").
 * The fixture is a freshly derived chain: its tip is below the first
 * boundary E (asserted), so no set can be in force at it. Inside ONE
 * transaction on B's chain database, rolled back at the end:
 *   - registry rows: K_C, K_D, K_R, K_P, key 1 ACTIVE, K_S EXITING; K_Q
 *     none. At the fixture's tip → none of them is bonded and the set is
 *     `nb` (an ACTIVE registry row alone bonds nothing);
 *   - a synthetic tip at 3E + 1 → H = 3E. The set is RE-MEASURED there
 *     (`nb2`): the tip ± 1 committees now resolve at epoch 3E, which has
 *     no snapshot row on this fixture (legacy recompute,
 *     nodus_witness_committee.c) — the test does not assume it equals
 *     `nb`. Still none of the storage keys is bonded (no set yet);
 *   - S(E) = {K_P}, S(2E) = {K_C, K_D}, S(3E) = {K_C, K_S, key 1, K_Q}:
 *       K_C (S(3E) and S(2E)) → bonded, once;
 *       K_D (S(2E) = S(H − E) only) → bonded;
 *       K_S (S(3E), row EXITING) → bonded — membership, not status;
 *       K_R (ACTIVE row, in no set) → NOT bonded;
 *       K_P (S(E) only — older than H − E) → NOT bonded;
 *       K_Q (S(3E), no registry row) → NOT bonded (skipped, one WARN);
 *       the set is exactly `nb2 + 3`;
 *     and the admission is ALL they get (the 4001 dnac_roster list and
 *     the 0x71 gate read nodus_witness_p2p_is_validator_bonded): none of
 *     K_C / K_D / K_S is validator-bonded, the roster walk finds exactly
 *     `nb2` validator entries, and key 1 — a genesis `validators` row,
 *     member of S(3E) with an ACTIVE registry row — stays validator-
 *     bonded (the flag is ORed);
 *   - the reachability view (nodus_witness_p2p_is_storage_member, package 9):
 *     K_C / K_D / K_S AND key 1 (a validator in S(3E)) are members; key 0 (a
 *     validator outside the sets), K_R, K_P and K_Q are not. Single-line break:
 *     `return b != NULL && b->storage;` -> `return b != NULL && b->storage &&
 *     !b->validator;` in nodus_witness_p2p_is_storage_member (key 1 fails).
 *   - K_D's row RELEASED → K_D still bonded, set still `nb2 + 3`;
 *   - rolled back → the chain's set again (`nb`), key 1 validator-bonded.
 * The joins bump bonded_joined_total, which the rollback does not undo;
 * (2a') asserts on that counter BEFORE this part runs, so keep the order.
 * B runs without PEX (no book, (2a')), so the joins purge nothing. */
static int part2_storage(gfx_t *g, nodus_witness_p2p_t *B, int nb) {
    int rc = 0, nb2 = 0;
    bool in_tx = false;
    const uint64_t E = (uint64_t)DNAC_EPOCH_LENGTH;
    uint64_t tip0 = 0;
    char idc[CMT_P2P_ID_CAP], idd[CMT_P2P_ID_CAP], idr[CMT_P2P_ID_CAP];
    char ids[CMT_P2P_ID_CAP], idp[CMT_P2P_ID_CAP], idq[CMT_P2P_ID_CAP];
    char id1[CMT_P2P_ID_CAP];
    uint8_t fpd[64];
    sqlite3 *db = g->w->db;
    static const int set_e[]  = { K_P };
    static const int set_2e[] = { K_C, K_D };
    static const int set_3e[] = { K_C, K_S, 1, K_Q };
    static const char *set_status =
        "UPDATE v2_storage_nodes SET status = ?2 WHERE node_fp = ?1";

    CHECK(key_id(K_C, idc) == 0 && key_id(K_D, idd) == 0 &&
          key_id(K_R, idr) == 0 && key_id(K_S, ids) == 0 &&
          key_id(K_P, idp) == 0 && key_id(K_Q, idq) == 0 &&
          key_id(1, id1) == 0, "(2a''') ids");
    CHECK(qgp_sha3_512(g_ks[K_D].pk, QGP_DSA87_PUBLICKEYBYTES, fpd) == 0,
          "(2a''') K_D's node fingerprint");
    CHECK(!nodus_witness_p2p_is_bonded(B, idc) &&
          !nodus_witness_p2p_is_bonded(B, idd) &&
          !nodus_witness_p2p_is_bonded(B, idr) &&
          !nodus_witness_p2p_is_bonded(B, ids) &&
          !nodus_witness_p2p_is_bonded(B, idp) &&
          !nodus_witness_p2p_is_bonded(B, idq) &&
          nodus_witness_p2p_is_validator_bonded(B, id1) &&
          nodus_witness_p2p_bonded_count(B) == nb,
          "(2a''') FIXTURE GUARD: the six storage keys are outside the set, "
          "key 1 a validator inside");
    CHECK(nodus_witness_v2_tip_height(g->w, &tip0) == 0 && tip0 < E,
          "(2a''') FIXTURE GUARD: the fixture's tip is below the first "
          "storage boundary E");
    CHECK(sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) == SQLITE_OK,
          "(2a''') begin");
    in_tx = true;
    CHECK(plant_storage_row(db, K_C, (int)DNA_V2_STORAGE_ACTIVE) == 0 &&
          plant_storage_row(db, K_D, (int)DNA_V2_STORAGE_ACTIVE) == 0 &&
          plant_storage_row(db, K_R, (int)DNA_V2_STORAGE_ACTIVE) == 0 &&
          plant_storage_row(db, K_S, (int)DNA_V2_STORAGE_EXITING) == 0 &&
          plant_storage_row(db, K_P, (int)DNA_V2_STORAGE_ACTIVE) == 0 &&
          plant_storage_row(db, 1, (int)DNA_V2_STORAGE_ACTIVE) == 0,
          "(2a''') registry rows planted (K_Q has none)");

    nodus_witness_p2p_refresh_bonded(B);
    CHECK(!nodus_witness_p2p_is_bonded(B, idc) &&
          !nodus_witness_p2p_is_bonded(B, idd) &&
          !nodus_witness_p2p_is_bonded(B, idr) &&
          nodus_witness_p2p_bonded_count(B) == nb,
          "(2a''') no frozen set at the fixture's tip: an ACTIVE registry "
          "row alone bonds nothing");

    CHECK(plant_tip_block(db, 3 * E + 1) == 0, "(2a''') tip planted at 3E + 1");
    nodus_witness_p2p_refresh_bonded(B);
    nb2 = nodus_witness_p2p_bonded_count(B);
    CHECK(!nodus_witness_p2p_is_bonded(B, idc) &&
          !nodus_witness_p2p_is_bonded(B, idd) &&
          !nodus_witness_p2p_is_bonded(B, idr) &&
          !nodus_witness_p2p_is_bonded(B, ids) &&
          !nodus_witness_p2p_is_bonded(B, idp) &&
          !nodus_witness_p2p_is_bonded(B, idq) &&
          nodus_witness_p2p_is_validator_bonded(B, id1) && nb2 > 0,
          "(2a''') at the planted tip, before any set: no storage key bonded");

    CHECK(plant_storage_set(db, E, set_e, 1) == 0 &&
          plant_storage_set(db, 2 * E, set_2e, 2) == 0 &&
          plant_storage_set(db, 3 * E, set_3e, 4) == 0,
          "(2a''') S(E), S(2E), S(3E) planted");
    nodus_witness_p2p_refresh_bonded(B);
    CHECK(nodus_witness_p2p_is_bonded(B, idc),
          "(2a''') a member of S(H) (and S(H - E)) is bonded");
    CHECK(nodus_witness_p2p_is_bonded(B, idd),
          "(2a''') a member of S(H - E) only is bonded");
    CHECK(nodus_witness_p2p_is_bonded(B, ids),
          "(2a''') a member of S(H) whose registry row is EXITING is bonded");
    CHECK(!nodus_witness_p2p_is_bonded(B, idr),
          "(2a''') an ACTIVE registry row in neither set is NOT bonded");
    CHECK(!nodus_witness_p2p_is_bonded(B, idp),
          "(2a''') a member of a set older than H - E is NOT bonded");
    CHECK(!nodus_witness_p2p_is_bonded(B, idq),
          "(2a''') a member without a registry row is NOT bonded");
    CHECK(nodus_witness_p2p_bonded_count(B) == nb2 + 3,
          "(2a''') the set grew by exactly the three members (K_C once)");
    CHECK(!nodus_witness_p2p_is_validator_bonded(B, idc) &&
          !nodus_witness_p2p_is_validator_bonded(B, idd) &&
          !nodus_witness_p2p_is_validator_bonded(B, ids) &&
          nodus_witness_p2p_is_validator_bonded(B, id1),
          "(2a''') storage-only members are NOT validator-bonded; key 1 "
          "(a validator and an S(H) member) stays validator-bonded");
    CHECK(nodus_witness_p2p_is_storage_member(B, idc) &&
          nodus_witness_p2p_is_storage_member(B, idd) &&
          nodus_witness_p2p_is_storage_member(B, ids) &&
          nodus_witness_p2p_is_storage_member(B, id1),
          "(2a''') every member of S(H) and S(H - E) is a storage member, key "
          "1, a validator too, among them (it asks for its own check)");
    {
        int n_sto = 0;

        for (int i = 0; i < nodus_witness_p2p_bonded_count(B); i++) {
            char bid[CMT_P2P_ID_CAP];

            CHECK(nodus_witness_p2p_bonded_at(B, i, bid, NULL),
                  "(2a''') bonded_at inside the set");
            n_sto += nodus_witness_p2p_is_storage_member(B, bid) ? 1 : 0;
        }
        CHECK(n_sto == 4 && !nodus_witness_p2p_is_storage_member(B, idr) &&
              !nodus_witness_p2p_is_storage_member(B, idq),
              "(2a''') and nobody else: no other validator, no key in neither set");
    }
    {
        /* the reachability service's view (light storage plan 5.8, package
         * 9): a member of S(H) or S(H - E) is a member WHETHER OR NOT it is a
         * validator too (key 1 must still be dialed back to be paid); a
         * validator outside the sets (key 0) is not a member, and neither is
         * an outside key. Order: the validators query adds key 1 first (as a
         * validator), the storage set then ORs the member flag. */
        char id0[CMT_P2P_ID_CAP];

        CHECK(key_id(0, id0) == 0 && nodus_witness_p2p_is_validator_bonded(B, id0),
              "(2a''') key 0 is a validator outside the sets");
        CHECK(nodus_witness_p2p_is_storage_member(B, idc) &&
              nodus_witness_p2p_is_storage_member(B, idd) &&
              nodus_witness_p2p_is_storage_member(B, ids),
              "(2a''') storage-only members are members for the reachability service");
        CHECK(nodus_witness_p2p_is_storage_member(B, id1) &&
              nodus_witness_p2p_is_validator_bonded(B, id1),
              "(2a''') a validator that is in the frozen set is a member AND "
              "validator-bonded");
        CHECK(!nodus_witness_p2p_is_storage_member(B, id0) &&
              !nodus_witness_p2p_is_storage_member(B, idr) &&
              !nodus_witness_p2p_is_storage_member(B, idp) &&
              !nodus_witness_p2p_is_storage_member(B, idq),
              "(2a''') a validator outside the set, a key in no set, a set older "
              "than H - E and a key with no registry row are not members");
    }
    {
        /* the roster's view: the full set filtered by the validator flag */
        int n_val = 0, n_all = nodus_witness_p2p_bonded_count(B);
        bool saw_storage = false;

        for (int i = 0; i < n_all; i++) {
            char bid[CMT_P2P_ID_CAP];

            CHECK(nodus_witness_p2p_bonded_at(B, i, bid, NULL),
                  "(2a''') bonded_at inside the set");
            if (nodus_witness_p2p_is_validator_bonded(B, bid)) {
                n_val++;
                if (strcmp(bid, idc) == 0 || strcmp(bid, idd) == 0 ||
                    strcmp(bid, ids) == 0)
                    saw_storage = true;
            }
        }
        CHECK(n_val == nb2 && !saw_storage,
              "(2a''') the validator subset is the set re-measured at the "
              "planted tip, no storage-only member in it");
    }
    CHECK(sql_one(db, set_status, fpd, 64, (int)DNA_V2_STORAGE_RELEASED) == 0,
          "(2a''') K_D's row RELEASED");
    nodus_witness_p2p_refresh_bonded(B);
    CHECK(nodus_witness_p2p_is_bonded(B, idd) &&
          nodus_witness_p2p_bonded_count(B) == nb2 + 3,
          "(2a''') membership decides, not status: K_D (RELEASED) still bonded");

    CHECK(sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL) == SQLITE_OK,
          "(2a''') rollback");
    in_tx = false;
    nodus_witness_p2p_refresh_bonded(B);
    CHECK(!nodus_witness_p2p_is_bonded(B, idc) &&
          !nodus_witness_p2p_is_bonded(B, idd) &&
          !nodus_witness_p2p_is_bonded(B, ids) &&
          nodus_witness_p2p_bonded_count(B) == nb,
          "(2a''') rolled back: the chain's set again");
    CHECK(nodus_witness_p2p_is_validator_bonded(B, id1),
          "(2a''') rolled back: key 1 still validator-bonded");
out:
    if (in_tx) (void)sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    return rc;
}

static int part2(void) {
    int rc = 0;
    gfx_t g;
    static nodus_identity_t idA, idC, idD, idE;
    static nodus_witness_host_t hostA, hostJ;   /* wA->host, wJ->host */
    nodus_witness_p2p_t *A = NULL, *C = NULL, *D = NULL, *E = NULL, *B = NULL;
    nodus_witness_t *wJ = NULL, *wA = NULL;
    nodus_server_t *sJ = NULL, *sA = NULL;
    sess_t sess = { { -1, -1 }, NULL, { 0 } };
    nodus_dnac_cc_collect_result_t *cres = NULL;
    nodus_p2p_config_t cfgB, cfgX, cfgJ;
    char dA[128], dC[128], dD[128], dE[128], dJ[128];
    char ida[CMT_P2P_ID_CAP], idc[CMT_P2P_ID_CAP], idd[CMT_P2P_ID_CAP];
    char ide[CMT_P2P_ID_CAP], idb[CMT_P2P_ID_CAP];
    uint8_t other_chain[32];
    dial_obs_t obs;
    drv_t d[6];
    int nd;

    memset(&g, 0, sizeof(g));
    CHECK(gfx_open(&g, 1, "B") == 0, "the derived version-3 chain (seat = key 1)");
    CHECK(ident_make(&idA, 0) == 0 && ident_make(&idC, K_C) == 0 &&
          ident_make(&idD, K_D) == 0 && ident_make(&idE, K_E) == 0, "identities");
    CHECK(key_id(0, ida) == 0 && key_id(K_C, idc) == 0 && key_id(K_D, idd) == 0 &&
          key_id(K_E, ide) == 0 && key_id(1, idb) == 0, "ids");
    CHECK(subdir("A", dA, sizeof(dA)) == 0 && subdir("C", dC, sizeof(dC)) == 0 &&
          subdir("D", dD, sizeof(dD)) == 0 && subdir("E", dE, sizeof(dE)) == 0 &&
          subdir("J", dJ, sizeof(dJ)) == 0, "dirs");

    cfg_local(&cfgB);
    cfgB.max_num_inbound_peers = 1;
    B = host_new(g.w, &g.srv->identity, g.chain32, &cfgB, g.dir, 0);
    CHECK(B != NULL, "host B");
    g.w->p2p = B;

    /* (2a) the bonded set is the chain's */
    CHECK(nodus_witness_p2p_bonded_count(B) >= 1, "(2a) B has a bonded set");
    for (int k = 0; k < N_KEYS; k++) {
        char id[CMT_P2P_ID_CAP];
        CHECK(key_id(k, id) == 0 && nodus_witness_p2p_is_bonded(B, id),
              "(2a) every committee key is bonded");
        CHECK(nodus_witness_p2p_is_validator_bonded(B, id),
              "(2a) every committee key is validator-bonded");
    }
    CHECK(!nodus_witness_p2p_is_validator_bonded(B, idc) &&
          !nodus_witness_p2p_is_validator_bonded(B, idd),
          "(2a) an outside key is not validator-bonded");
    CHECK(!nodus_witness_p2p_is_bonded(B, idc) && !nodus_witness_p2p_is_bonded(B, idd),
          "(2a) an outside key is not bonded");

    /* (2a') RT2 D-F1 — the purge's input is only the IDs that JOINED the
     * set: the first refresh (from no set) joined every member; a refresh
     * over the same chain joins none; a set emptied (no chain database)
     * and refilled joins every member again. */
    {
        uint64_t j0 = nodus_witness_p2p_bonded_joined_total(B);
        int nb = nodus_witness_p2p_bonded_count(B);
        sqlite3 *keep = g.w->db;

        CHECK(j0 == (uint64_t)nb, "(2a') the first refresh joined every member");
        nodus_witness_p2p_refresh_bonded(B);
        CHECK(nodus_witness_p2p_bonded_joined_total(B) == j0 &&
              nodus_witness_p2p_bonded_count(B) == nb,
              "(2a') an unchanged set joins nothing: no purge");
        g.w->db = NULL;
        nodus_witness_p2p_refresh_bonded(B);
        CHECK(nodus_witness_p2p_bonded_count(B) == 0, "(2a') no chain: empty set");
        g.w->db = keep;
        nodus_witness_p2p_refresh_bonded(B);
        CHECK(nodus_witness_p2p_bonded_count(B) == nb &&
              nodus_witness_p2p_bonded_joined_total(B) == j0 + (uint64_t)nb,
              "(2a') refilled: every member joined again");
    }

    /* (2a'') HF-6 D1 — no pending consensus key is bonded (part2_pending) */
    CHECK(part2_pending(&g, B, nodus_witness_p2p_bonded_count(B)) == 0,
          "(2a'') no pending key bonded");
    /* (2a''') frozen storage-set members are bonded (part2_storage) */
    CHECK(part2_storage(&g, B, nodus_witness_p2p_bonded_count(B)) == 0,
          "(2a''') S(H) / S(H - E) members bonded");

    cfg_local(&cfgX);
    /* A is seat key 0 WITH a witness on the same chain (a second
     * database handle): its responder answers B's 0x71 request in (2d). */
    CHECK(seat_witness_open(&g, 0, &wA, &sA, &hostA) == 0,
          "seat A's witness (key 0)");
    A = host_new(wA, &sA->identity, g.chain32, &cfgX, dA, 0);
    if (A != NULL) wA->p2p = A;
    C = host_new(NULL, &idC, g.chain32, &cfgX, dC, 0);
    D = host_new(NULL, &idD, g.chain32, &cfgX, dD, 0);
    memcpy(other_chain, g.chain32, 32);
    other_chain[31] ^= 0x01;
    E = host_new(NULL, &idE, other_chain, &cfgX, dE, 0);
    CHECK(A != NULL && C != NULL && D != NULL && E != NULL, "hosts A C D E");

    memset(d, 0, sizeof(d));
    d[0].p = B; d[1].p = A; d[2].p = C; d[3].p = D; d[4].p = E;
    nd = 5;

    /* (2b) unbonded C under the cap: in */
    {
        has_t h = { B, idc };
        CHECK(dial_once(C, B, &obs) == 0, "C dials B");
        CHECK(drive(d, nd, pred_has, &h, WAIT_MS), "(2b) unbonded C admitted (1/1)");
    }
    /* (2b) unbonded D over the cap: refused */
    {
        dial_done_t x = { &obs, D };
        CHECK(dial_once(D, B, &obs) == 0, "D dials B");
        CHECK(drive(d, nd, pred_dial_settled, &x, WAIT_MS),
              "(2b) D's dial concluded and D holds no peer");
        CHECK(!has_peer(B, idd), "(2b) unbonded D refused over the cap");
    }
    /* (2b) bonded A over the cap: in */
    {
        has_t h = { B, ida };
        CHECK(dial_once(A, B, &obs) == 0, "A dials B");
        CHECK(drive(d, nd, pred_has, &h, WAIT_MS), "(2b) bonded A admitted over the cap");
        CHECK(has_peer(B, idc) && !has_peer(B, idd), "(2b) C kept, D absent");
    }

    /* (2c) wrong chain: refused */
    CHECK(dial_once(E, B, &obs) == 0, "E dials B");
    CHECK(drive(d, nd, pred_dial_fired, &obs, WAIT_MS), "(2c) E's dial concluded");
    CHECK(obs.err != CMT_P2P_ERR_NONE, "(2c) E's dial failed");
    CHECK(!has_peer(B, ide) && nodus_witness_p2p_peer_count(E) == 0,
          "(2c) the wrong-chain peer is on neither side");

    /* (2d) 0x71 collected by B for its own identity: B asks seat A over
     * the existing connection; A's responder refuses the undecodable
     * envelope at the preflight (the requester gate passed: B is a seat). */
    {
        static const uint8_t junk_env[3] = { 0x01, 0x02, 0x03 };
        char err[160];
        nodus_committee_member_t *cm = NULL;
        int cmn = 0, seat_a = -1, seat_b = -1;
        uint64_t tip = 0;

        cres = calloc(1, sizeof(*cres));
        CHECK(cres != NULL, "(2d) result alloc");
        CHECK(nodus_witness_v2_tip_height(g.w, &tip) == 0 &&
              nodus_committee_get_for_block_alloc(g.w, tip, &cm, &cmn) == 0,
              "(2d) the committee at the tip");
        for (int i = 0; i < cmn; i++) {
            if (memcmp(cm[i].pubkey, g_ks[0].pk, NODUS_PK_BYTES) == 0) seat_a = i;
            if (memcmp(cm[i].pubkey, g_ks[1].pk, NODUS_PK_BYTES) == 0) seat_b = i;
        }
        free(cm);
        CHECK(seat_a >= 0 && seat_b >= 0 && cmn == N_KEYS, "(2d) A and B hold seats");
        CHECK(sess_open(&sess, g.srv, 1) == 0, "(2d) B's own 4001 session");
        CHECK(nodus_witness_cc_collect_start(g.w, g_ks[1].pk, sess.token, 7,
                                             junk_env, sizeof(junk_env),
                                             nodus_p2p_mono_ns(NULL) / 1000000,
                                             err, sizeof(err)) == 0, err);
        CHECK(g.w->cc_collect != NULL, "(2d) A was asked: the collection pends");
        CHECK(drive(d, nd, pred_collect_done, g.w, WAIT_MS),
              "(2d) the collection ended");
        CHECK(sess_read_reply(&sess, cres) == 0, "(2d) the reply is on B's session");
        CHECK(cres->count == N_KEYS - 1, "(2d) one entry per seat but B's own");
        for (int i = 0; i < cres->count; i++) {
            const nodus_dnac_cc_collect_entry_t *e = &cres->entries[i];
            CHECK(e->seat != (uint16_t)seat_b, "(2d) B's own seat absent");
            if (e->seat == (uint16_t)seat_a) {
                CHECK(e->status == NODUS_CC_COLLECT_ST_ANSWERED && !e->ok,
                      e->status == NODUS_CC_COLLECT_ST_NO_ANSWER
                          ? "(2d) A did not answer inside B's deadline"
                          : "(2d) A answered with a refusal");
                CHECK(strcmp(e->reason, "the envelope failed preflight") == 0,
                      e->reason);
            } else {
                CHECK(e->status == NODUS_CC_COLLECT_ST_NOT_CONNECTED,
                      "(2d) every other seat: not connected to B");
            }
        }
    }

    /* (2f) red-team H2 — 0x70: the joiner's ONE outstanding request and
     * the serving side's per-requester gate. C (connected to B) sends a
     * real 0x70 request through nodus_witness_p2p_gb_request — naming a
     * pin B does not run, so B answers nothing and nothing else moves.
     * A response is taken only from the peer asked, for the offset asked,
     * once; a newer request replaces the older (its late answer is
     * dropped). Every refusal is a DROP (the caller stops nobody). */
    {
        nodus_t3_w_v2_gbundle_q_t q;
        uint8_t qb[128];
        size_t ql = 0;

        memset(&q, 0, sizeof(q));
        memcpy(q.chain, other_chain, 32);
        memcpy(q.pin, other_chain, 32);
        q.offset = 0;
        CHECK(nodus_t3_gbundle_q_encode(&q, qb, sizeof(qb), &ql) == 0, "(2f) encode @0");
        CHECK(!nodus_witness_p2p_gb_take(C, idb, 0),
              "(2f) nothing outstanding: a response is dropped");
        CHECK(nodus_witness_p2p_gb_request(C, idb, 0, qb, ql), "(2f) C asks B @0");
        CHECK(!nodus_witness_p2p_gb_take(C, ida, 0), "(2f) from another peer: dropped");
        CHECK(!nodus_witness_p2p_gb_take(C, idb, 1), "(2f) another offset: dropped");
        CHECK(nodus_witness_p2p_gb_take(C, idb, 0),
              "(2f) the peer asked, the offset asked: taken");
        CHECK(!nodus_witness_p2p_gb_take(C, idb, 0), "(2f) a second copy: dropped");

        CHECK(nodus_witness_p2p_gb_request(C, idb, 0, qb, ql), "(2f) C asks B @0 again");
        q.offset = 4096;
        CHECK(nodus_t3_gbundle_q_encode(&q, qb, sizeof(qb), &ql) == 0, "(2f) encode @4096");
        CHECK(nodus_witness_p2p_gb_request(C, idb, 4096, qb, ql), "(2f) C asks B @4096");
        CHECK(!nodus_witness_p2p_gb_take(C, idb, 0),
              "(2f) the replaced request's late answer: dropped");
        CHECK(nodus_witness_p2p_gb_take(C, idb, 4096), "(2f) the current one: taken");
        CHECK(!nodus_witness_p2p_gb_request(C, idd, 0, qb, ql),
              "(2f) a request to a peer C does not hold is not queued");
        CHECK(!nodus_witness_p2p_gb_take(C, idd, 0),
              "(2f) ... and leaves nothing outstanding");

        /* the serving side: 100 ms per REQUESTER, not node-wide */
        CHECK(nodus_witness_p2p_gb_serve_allow(B, idc, 1000), "(2f) C served @1000");
        CHECK(!nodus_witness_p2p_gb_serve_allow(B, idc, 1099), "(2f) C again @1099: held");
        CHECK(nodus_witness_p2p_gb_serve_allow(B, idd, 1099),
              "(2f) D @1099: not held back by C's gap");
        CHECK(nodus_witness_p2p_gb_serve_allow(B, idc, 1100), "(2f) C @1100: served");
        CHECK(!nodus_witness_p2p_gb_serve_allow(B, idc, 1050),
              "(2f) a clock that went back reads as just served");
    }

    /* (2e) 0x70: the joiner J pulls the bundle and adopts — preceded by
     * (2g), the single-source download driven by hand on the same J */
    {
        char sB[CMT_P2P_NETADDR_STR_MAX], sC[CMT_P2P_NETADDR_STR_MAX];
        pair2_t jl;

        sJ = calloc(1, sizeof(*sJ));
        wJ = calloc(1, sizeof(*wJ));
        CHECK(sJ != NULL && wJ != NULL, "joiner alloc");
        CHECK(ident_make(&sJ->identity, 2) == 0, "joiner identity (key 2)");
        sJ->config.has_v2_genesis_pin = true;
        memcpy(sJ->config.v2_genesis_pin, g.chain32, 32);
        nodus_server_witness_host(sJ, &hostJ);
        wJ->host = &hostJ;
        wJ->cached_committee_epoch_start = UINT64_MAX;
        snprintf(wJ->data_path, sizeof(wJ->data_path), "%s", dJ);
        memcpy(wJ->my_id, g_ks[2].voter, 32);
        CHECK(nodus_witness_v2_join_arm(wJ) == 1, "(2e) the joiner is armed");

        /* J's peers: B (serves the bundle) and C (a host with no witness:
         * it answers no 0x70 request — the "refusing" peer) */
        cfg_local(&cfgJ);
        dial_str(B, sB, sizeof(sB));
        dial_str(C, sC, sizeof(sC));
        CHECK(nodus_p2p_config_add_persistent(&cfgJ, sB) == 0 &&
              nodus_p2p_config_add_persistent(&cfgJ, sC) == 0,
              "J persistent B and C");
        wJ->p2p = host_new(wJ, &sJ->identity, g.chain32, &cfgJ, dJ, 0);
        CHECK(wJ->p2p != NULL, "host J (network = the pin)");
        CHECK(nodus_witness_p2p_bonded_count(wJ->p2p) == 0,
              "(2e) a joiner has no bonded set yet");

        /* linked first, with NO join tick running: (2g) drives it */
        d[nd].p = wJ->p2p;
        d[nd].joiner = NULL;
        nd++;
        jl.p = wJ->p2p; jl.id1 = idb; jl.id2 = idc;
        CHECK(drive(d, nd, pred_has_both, &jl, WAIT_MS), "(2g) J holds B and C");

        /* (2g) decision 2026-09-27-p2p-fix-2.md (3): ONE source per
         * download; a failing source is excluded and the next one starts
         * from offset 0. The responses are forged and handed to the
         * joiner's own 0x70 entry (the one gb_receive calls); the
         * requests are the joiner's real ones (its tick, through the
         * host's outstanding-request record). */
        {
            static const uint8_t junk[64] = { 0x5c };
            char first[CMT_P2P_ID_CAP], other[CMT_P2P_ID_CAP], s[CMT_P2P_ID_CAP];
            nodus_t3_w_v2_gbundle_r_t r;

            memset(&r, 0, sizeof(r));
            memcpy(r.chain, g.chain32, 32);
            memcpy(r.pin, g.chain32, 32);
            r.total = 1000;
            r.offset = 0;
            r.chunk = junk;
            r.chunk_len = (uint32_t)sizeof(junk);

            /* a connected peer that does not list 0x70 (a light storage
             * node) is never the source; the one the cursor names first is
             * made one here, in J's copy of its NodeInfo */
            {
                char at0[CMT_P2P_ID_CAP], at1[CMT_P2P_ID_CAP];
                uint8_t *c0, *c1;

                CHECK(nodus_witness_p2p_peer_id_at(wJ->p2p, 0, at0) &&
                      nodus_witness_p2p_peer_id_at(wJ->p2p, 1, at1) &&
                      wJ->v2_join.peer_rr == 0, "(2g) the two peers, in order");
                c0 = listed_channel(wJ->p2p, at0, NODUS_P2P_CH_GBUNDLE);
                c1 = listed_channel(wJ->p2p, at1, NODUS_P2P_CH_GBUNDLE);
                CHECK(c0 != NULL && c1 != NULL, "(2g) both list 0x70");
                *c0 = *c1 = 0x7F;
                wJ->v2_join.last_req_ms = 0;
                nodus_witness_v2_join_tick(wJ);
                CHECK(wJ->v2_join.src[0] == '\0' && !wJ->v2_join.awaiting,
                      "(2g) nobody serves the bundle: nobody is asked");
                *c1 = NODUS_P2P_CH_GBUNDLE;
                wJ->v2_join.last_req_ms = 0;
                nodus_witness_v2_join_tick(wJ);
                CHECK(strcmp(wJ->v2_join.src, at1) == 0 && wJ->v2_join.awaiting,
                      "(2g) the peer that serves it is asked");
                *c0 = NODUS_P2P_CH_GBUNDLE;
            }
            wJ->v2_join.src[0] = '\0';
            wJ->v2_join.awaiting = false;
            wJ->v2_join.peer_rr = 0;

            wJ->v2_join.last_req_ms = 0;
            nodus_witness_v2_join_tick(wJ);
            CHECK(wJ->v2_join.src[0] != '\0' && wJ->v2_join.awaiting,
                  "(2g) a source is chosen and asked @0");
            snprintf(first, sizeof(first), "%s", wJ->v2_join.src);
            snprintf(other, sizeof(other), "%s", strcmp(first, idb) == 0 ? idc : idb);

            nodus_witness_v2_join_handle_gbundle_r(wJ, other, &r);
            CHECK(wJ->v2_join.acc_len == 0 && strcmp(wJ->v2_join.src, first) == 0,
                  "(2g) a chunk from a peer that is not the source: dropped");
            nodus_witness_v2_join_handle_gbundle_r(wJ, first, &r);
            CHECK(wJ->v2_join.acc_len == sizeof(junk) && !wJ->v2_join.awaiting,
                  "(2g) the source's chunk @0: taken");

            wJ->v2_join.last_req_ms = 0;
            nodus_witness_v2_join_tick(wJ);
            CHECK(strcmp(wJ->v2_join.src, first) == 0 && wJ->v2_join.awaiting &&
                  wJ->v2_join.acc_len == sizeof(junk),
                  "(2g) the next chunk is asked of the SAME source");

            r.offset = sizeof(junk);
            r.total = 2000;                        /* the source changed it */
            nodus_witness_v2_join_handle_gbundle_r(wJ, first, &r);
            CHECK(nodus_witness_v2_join_is_excluded(wJ, first) &&
                  wJ->v2_join.src[0] == '\0' && wJ->v2_join.acc_len == 0,
                  "(2g) a changed total: the source is excluded, its bytes dropped");

            wJ->v2_join.last_req_ms = 0;
            nodus_witness_v2_join_tick(wJ);
            CHECK(strcmp(wJ->v2_join.src, other) == 0 && wJ->v2_join.awaiting &&
                  wJ->v2_join.acc_len == 0,
                  "(2g) the next peer starts from offset 0");

            /* no answer for a whole interval: `other` refused too; with
             * every connected peer excluded the round starts over */
            wJ->v2_join.last_req_ms = 0;
            nodus_witness_v2_join_tick(wJ);
            CHECK(wJ->v2_join.n_excl == 0 && wJ->v2_join.src[0] != '\0' &&
                  wJ->v2_join.acc_len == 0 && wJ->v2_join.awaiting,
                  "(2g) an unanswered chunk excludes; all excluded: start over");

            /* a whole bundle that fails at adopt excludes its source */
            snprintf(s, sizeof(s), "%s", wJ->v2_join.src);
            r.offset = 0;
            r.total = sizeof(junk);
            nodus_witness_v2_join_handle_gbundle_r(wJ, s, &r);
            CHECK(nodus_witness_v2_join_active(wJ) &&
                  nodus_witness_v2_join_is_excluded(wJ, s) &&
                  wJ->v2_join.src[0] == '\0' && wJ->v2_join.acc_len == 0,
                  "(2g) a bundle that fails at adopt: its source is excluded");
            /* Z-16: the adoption's scratch directory is removed whole,
             * its nested archive directory included (it used to survive
             * every adopt attempt as .v2join.tmp/archive). */
            {
                char scratch[640];
                struct stat sst;
                snprintf(scratch, sizeof(scratch), "%s/.v2join.tmp", wJ->data_path);
                CHECK(stat(scratch, &sst) != 0,
                      "(2g) a rejected bundle leaves no .v2join.tmp scratch directory");
            }

            /* (2e) starts a fresh join attempt */
            wJ->v2_join.n_excl = 0;
            wJ->v2_join.excl_next = 0;
            wJ->v2_join.awaiting = false;
            wJ->v2_join.last_req_ms = 0;
        }

        d[nd - 1].joiner = wJ;
        CHECK(drive(d, nd, pred_join_done, wJ, JOIN_WAIT_MS),
              "(2e) the bundle crossed 0x70 and the joiner adopted it");
        CHECK(wJ->db != NULL && memcmp(wJ->v2_chain32, g.chain32, 32) == 0,
              "(2e) the adopted chain is the pinned one");
        CHECK(wJ->cmt_node != NULL, "(2e) the consensus binding was built on J's host");
        {
            char scratch[640];
            struct stat sst;
            snprintf(scratch, sizeof(scratch), "%s/.v2join.tmp", wJ->data_path);
            CHECK(stat(scratch, &sst) != 0,
                  "(2e) the adopted join leaves no .v2join.tmp scratch directory");
        }
        CHECK(nodus_witness_p2p_is_bonded(wJ->p2p, idb),
              "(2e) J's host now reads the adopted chain's bonded set");
        /* RT2 B-F2: B served from its in-memory copy, the database's
         * bytes exactly; another chain id finds no copy */
        {
            const uint8_t *cp = NULL;
            size_t cl = 0, dl = 0;
            uint8_t *db = NULL;

            CHECK(nodus_witness_p2p_gb_bundle(B, g.chain32, &cp, &cl),
                  "(2e) B holds the bundle copy it served from");
            CHECK(nodus_witness_v2_bundle_get(g.w, &db, &dl) == 0 &&
                  dl == cl && memcmp(db, cp, cl) == 0,
                  "(2e) the copy is the database's bundle, byte-exact");
            free(db);
            CHECK(!nodus_witness_p2p_gb_bundle(B, other_chain, &cp, &cl),
                  "(2e) no copy for another chain id");
        }
    }

out:
    if (wJ != NULL) {
        nodus_witness_close(wJ);          /* frees its p2p host too */
        free(wJ);
    }
    free(sJ);
    sess_close(&sess, g.srv);
    free(cres);
    nodus_witness_p2p_free(A);
    if (wA != NULL) {
        if (wA->db) sqlite3_close(wA->db);
        free(wA);
    }
    free(sA);
    nodus_witness_p2p_free(C);
    nodus_witness_p2p_free(D);
    nodus_witness_p2p_free(E);
    gfx_close(&g);                        /* frees B */
    return rc;
}

/* ══ PART 3 — validator priority on a full index table ═════════════════
 * (operator decision 2026-10-14, docs/plans/2026-10-14-dht-v2-design.md §2
 * "4004 admission"; nodus_witness_p2p.c lane_slot_evict_for). */

#define N_FILL ((int)CMT_CONR_MAX_PEERS)   /* F0 (persistent) + the rest */

static nodus_identity_t g_fill_id[N_FILL];
static nodus_witness_p2p_t *g_fill[N_FILL];

/* Filler `j`'s identity: its own deterministic ML-DSA-87 pair (a seed no
 * g_ks key uses — those are one repeated byte) and ML-KEM pair. */
static int fill_ident(int j) {
    nodus_identity_t *id = &g_fill_id[j];
    uint8_t seed[32], coins[QGP_MLKEM1024_COINS_BYTES];

    memset(id, 0, sizeof(*id));
    memset(seed, 0xF7, sizeof(seed));
    seed[0] = (uint8_t)j;
    seed[1] = 0xA5;
    if (qgp_dsa87_keypair_derand(id->pk.bytes, id->sk.bytes, seed) != 0)
        return -1;
    if (qgp_sha3_512(id->pk.bytes, NODUS_PK_BYTES, id->node_id.bytes) != 0)
        return -1;
    memset(coins, 0x3C, sizeof(coins));
    coins[0] = (uint8_t)j;
    if (qgp_mlkem1024_keypair_derand(id->mlkem_pk, id->mlkem_sk, coins) != 0)
        return -1;
    id->has_mlkem = true;
    return 0;
}

/* Poll B, the fillers and V until `pred` holds or `budget_ms` passes. B
 * waits up to 1 ms per pass, every other host 0 ms (a 1 ms wait on each of
 * ~130 hosts would make one pass ~130 ms). */
static bool drive3(nodus_witness_p2p_t *B, nodus_witness_p2p_t *V,
                   pred_fn pred, void *ctx, int64_t budget_ms) {
    int64_t end = mono_ms() + budget_ms;

    for (;;) {
        nodus_witness_p2p_poll(B, 1);
        for (int j = 0; j < N_FILL; j++) {
            if (g_fill[j] != NULL) nodus_witness_p2p_poll(g_fill[j], 0);
        }
        if (V != NULL) nodus_witness_p2p_poll(V, 0);
        if (pred(ctx)) return true;
        if (mono_ms() > end) return false;
    }
}

static bool pred_full(void *ctx) {
    return nodus_witness_p2p_peer_count((nodus_witness_p2p_t *)ctx) == N_FILL;
}

/* (3b) the host holds no peer (its side of a stopped connection closed). */
static bool pred_alone(void *ctx) {
    return nodus_witness_p2p_peer_count((nodus_witness_p2p_t *)ctx) == 0;
}

/* (3c) `id` is no longer connected to `p` */
static bool pred_gone(void *ctx) {
    has_t *x = (has_t *)ctx;
    return !has_peer(x->p, x->id);
}

static int part3(void) {
    int rc = 0;
    gfx_t g;
    static nodus_identity_t idV;
    static dial_obs_t fobs[N_FILL];
    nodus_witness_p2p_t *B = NULL, *V = NULL;
    nodus_p2p_config_t cfgB, cfgX;
    char fid[N_FILL][CMT_P2P_ID_CAP], idv[CMT_P2P_ID_CAP], dir[128];
    char s[CMT_P2P_NETADDR_STR_MAX];
    int x = -1;
    dial_obs_t obs;

    memset(&g, 0, sizeof(g));
    CHECK(gfx_open(&g, 1, "B3") == 0, "(3) the derived version-3 chain (seat = key 1)");
    CHECK(ident_make(&idV, 0) == 0 && key_id(0, idv) == 0, "(3) V = committee key 0");
    cfg_local(&cfgX);
    for (int j = 0; j < N_FILL; j++) {
        char tag[16];

        snprintf(tag, sizeof(tag), "F%03d", j);
        CHECK(fill_ident(j) == 0 &&
              cmt_p2p_pubkey_to_id(g_fill_id[j].pk.bytes, fid[j]) == CMT_OK,
              "(3) filler identity");
        CHECK(subdir(tag, dir, sizeof(dir)) == 0, "(3) filler dir");
        g_fill[j] = host_new(NULL, &g_fill_id[j], g.chain32, &cfgX, dir, 1);
        CHECK(g_fill[j] != NULL, "(3) filler host");
    }

    /* B: F0 is a CONFIGURED persistent peer (B dials it at start); the
     * unbonded fillers fit under the inbound cap. */
    cfg_local(&cfgB);
    cfgB.max_num_inbound_peers = N_FILL + 8;
    dial_str(g_fill[0], s, sizeof(s));
    CHECK(nodus_p2p_config_add_persistent(&cfgB, s) == 0, "(3) F0 persistent at B");
    B = host_new(g.w, &g.srv->identity, g.chain32, &cfgB, g.dir, 0);
    CHECK(B != NULL, "(3) host B");
    g.w->p2p = B;
    CHECK(nodus_witness_p2p_is_validator_bonded(B, idv), "(3) FIXTURE GUARD: V is a validator");
    for (int j = 0; j < N_FILL; j++) {
        CHECK(!nodus_witness_p2p_is_bonded(B, fid[j]), "(3) FIXTURE GUARD: fillers unbonded");
    }

    {
        has_t h = { B, fid[0] };
        CHECK(drive3(B, NULL, pred_has, &h, WAIT_MS), "(3) B dialed its persistent F0");
        CHECK(nodus_witness_p2p_lane_index(B, fid[0]) == 0,
              "(3) FIXTURE GUARD: F0 holds index 0");
        CHECK(cmt_p2p_peer_is_persistent(cmt_p2p_peer_set_get(
                  cmt_p2p_switch_peers(nodus_witness_p2p_switch(B)), fid[0])),
              "(3) FIXTURE GUARD: B marks F0 persistent");
    }
    for (int j = 1; j < N_FILL; j++) {
        dial_str(B, s, sizeof(s));
        {
            const char *list[1] = { s };
            memset(&fobs[j], 0, sizeof(fobs[j]));
            cmt_p2p_switch_set_dial_observer(nodus_witness_p2p_switch(g_fill[j]),
                                             on_dial, &fobs[j]);
            CHECK(cmt_p2p_switch_dial_peers_async(nodus_witness_p2p_switch(g_fill[j]),
                                                  list, 1) == CMT_P2P_ERR_NONE,
                  "(3) filler dials B");
        }
    }
    CHECK(drive3(B, NULL, pred_full, B, WAIT_MS), "(3) all fillers connected to B");
    /* The table is full: N_FILL connected peers, each holding an index
     * (lane_find maps one pointer to one index, so N_FILL indexed peers
     * are N_FILL distinct indices = all of them). */
    for (int j = 0; j < N_FILL; j++) {
        int i = nodus_witness_p2p_lane_index(B, fid[j]);

        CHECK(i >= 0, "(3) every filler holds an index: the table is full");
        if (i == 1) x = j;
    }
    CHECK(x > 0, "(3) the filler at index 1 (the expected victim) found");

    /* (3a) a validator arrives to the full table */
    {
        has_t h = { B, idv };
        CHECK(subdir("V3", dir, sizeof(dir)) == 0, "(3a) V dir");
        V = host_new(NULL, &idV, g.chain32, &cfgX, dir, 0);
        CHECK(V != NULL, "(3a) host V");
        CHECK(dial_once(V, B, &obs) == 0, "(3a) V dials B");
        CHECK(drive3(B, V, pred_has, &h, WAIT_MS), "(3a) V admitted");
    }
    CHECK(nodus_witness_p2p_lane_index(B, idv) == 1,
          "(3a) the validator holds the evicted index 1");
    CHECK(!nodus_witness_p2p_has_peer(B, fid[x]),
          "(3a) the non-validator at index 1 was disconnected");
    CHECK(nodus_witness_p2p_has_peer(B, fid[0]) &&
          nodus_witness_p2p_lane_index(B, fid[0]) == 0,
          "(3a) the persistent F0 at index 0 was NOT chosen");
    for (int j = 0; j < N_FILL; j++) {
        if (j == x) continue;
        CHECK(nodus_witness_p2p_has_peer(B, fid[j]) &&
              nodus_witness_p2p_lane_index(B, fid[j]) >= 0,
              "(3a) every other filler kept its connection and index");
    }
    CHECK(nodus_witness_p2p_peer_count(B) == N_FILL,
          "(3a) exactly one peer stopped (N_FILL - 1 fillers + V)");

    /* (3b) a NON-validator arriving to the full table evicts nobody: the
     * victim re-dials and is connected without an index (unchanged). */
    CHECK(drive3(B, V, pred_alone, g_fill[x], WAIT_MS),
          "(3b) the victim saw its connection to B close");
    {
        has_t h = { B, fid[x] };
        memset(&fobs[x], 0, sizeof(fobs[x]));
        CHECK(dial_once(g_fill[x], B, &fobs[x]) == 0, "(3b) the victim re-dials B");
        CHECK(drive3(B, V, pred_has, &h, WAIT_MS), "(3b) the victim admitted again");
    }
    CHECK(nodus_witness_p2p_lane_index(B, fid[x]) == -1,
          "(3b) a non-validator to a full table holds no index");
    CHECK(nodus_witness_p2p_peer_count(B) == N_FILL + 1 &&
          nodus_witness_p2p_lane_index(B, idv) == 1 &&
          nodus_witness_p2p_lane_index(B, fid[0]) == 0,
          "(3b) nobody was disconnected for it");

    /* (3c) BUGS.md P-03: block sync's StopPeerForError for that peer, which
     * holds NO index, stops it — deferred by its ID (asked twice: one
     * queued stop) and carried out at the next poll; nobody else is
     * stopped. Before the fix it was only logged ("peer holds no index —
     * not stopped") and the peer stayed connected. */
    nodus_witness_p2p_bsync_stop_peer(B, fid[x], 1);
    nodus_witness_p2p_bsync_stop_peer(B, fid[x], 1);
    CHECK(nodus_witness_p2p_has_peer(B, fid[x]) &&
          nodus_witness_p2p_lane_index(B, fid[x]) == -1,
          "(3c) deferred: still connected, still without an index, until "
          "the next poll");
    {
        has_t h = { B, fid[x] };
        CHECK(drive3(B, V, pred_gone, &h, WAIT_MS),
              "(3c) the peer with no index is stopped by block sync's request");
    }
    CHECK(nodus_witness_p2p_peer_count(B) == N_FILL &&
          nodus_witness_p2p_lane_index(B, idv) == 1 &&
          nodus_witness_p2p_lane_index(B, fid[0]) == 0,
          "(3c) only that peer was stopped; the indexed peers stay");

out:
    nodus_witness_p2p_free(V);
    for (int j = 0; j < N_FILL; j++) {
        nodus_witness_p2p_free(g_fill[j]);
        g_fill[j] = NULL;
    }
    gfx_close(&g);                        /* frees B */
    return rc;
}

/* ══ part 4 — dnac_node_addrs on real hosts (N2 of the wallet node-list plan,
 *    docs/plans/approved/2026-12-29-wallet-node-list.md 7.1, 7.2, 12.1) ═══ */

/* A host as host_new builds it, with an external address and a browser entry
 * port (0 = none). */
static nodus_witness_p2p_t *p4_host(nodus_witness_t *w, const nodus_identity_t *id,
                                    const uint8_t chain[32],
                                    const nodus_p2p_config_t *cfg,
                                    const char *dir, const char *ext,
                                    uint16_t ws) {
    nodus_witness_p2p_params_t prm;

    memset(&prm, 0, sizeof(prm));
    prm.identity = id;
    prm.chain_id = chain;
    prm.cfg = cfg;
    prm.listen_ip = "127.0.0.1";
    prm.listen_port = 0;
    prm.external_ip = ext;
    prm.ws_port = ws;
    prm.data_path = dir;
    prm.seq_dir = dir;
    prm.open_listener = true;
    prm.n_workers = 0;
    return nodus_witness_p2p_new(w, &prm);
}

/* The ADDR record of key `who` at ip:port (seq `seq`), signed by `who`, put
 * into the book of `p`. The book checks the signature on a worker thread
 * (R-P2P-43), so a good record answers PENDING and is in the book only after
 * the host has been polled. @return the book's answer. */
static int p4_put(nodus_witness_p2p_t *p, const uint8_t chain[32], int who,
                  const char *ip, uint16_t port, uint64_t seq) {
    static uint8_t rec[CMT_P2P_ADDR_REC_SIZE];
    static nodus_identity_t idw;
    nodus_sig_t sig;
    cmt_p2p_netaddr_t src;
    cmt_p2p_ip_t ipv;
    uint8_t fp[64];
    char id[CMT_P2P_ID_CAP];

    if (ident_make(&idw, who) != 0 || key_id(who, id) != 0 ||
        qgp_sha3_512(g_ks[who].pk, QGP_DSA87_PUBLICKEYBYTES, fp) != 0 ||
        !cmt_p2p_ip_parse(ip, strlen(ip), &ipv) ||
        cmt_p2p_addr_rec_payload(chain, fp, &ipv, port, seq, rec) != CMT_OK ||
        nodus_sign_witness_addr(&sig, rec, CMT_P2P_ADDR_REC_PAYLOAD_SIZE,
                                &idw.sk) != 0 ||
        cmt_p2p_netaddr_new(id, &ipv, port, &src) != CMT_OK)
        return -1;
    memcpy(rec + CMT_P2P_ADDR_REC_PAYLOAD_SIZE, sig.bytes,
           CMT_P2P_ADDR_REC_SIG_SIZE);
    return cmt_p2p_addrbook_add_signed(nodus_witness_p2p_host(p)->book, NULL,
                                       &src, rec, CMT_P2P_ADDR_REC_SIZE, NULL);
}

static bool p4_accepted(int arc) {
    return arc == CMT_P2P_AB_OK || arc == CMT_P2P_AB_PENDING;
}

/* The book of `p` holds a record for the identity key `k`. */
static bool p4_held(nodus_witness_p2p_t *p, int k) {
    char id[CMT_P2P_ID_CAP];

    return key_id(k, id) == 0 &&
           cmt_p2p_addrbook_record(nodus_witness_p2p_host(p)->book, id, NULL) != NULL;
}

typedef struct {
    nodus_witness_p2p_t *p;
    int                  keys[8];
    int                  n;
} p4_held_t;

static bool pred_p4_held(void *ctx) {
    p4_held_t *x = (p4_held_t *)ctx;

    for (int i = 0; i < x->n; i++)
        if (!p4_held(x->p, x->keys[i])) return false;
    return true;
}

static void p4_fp(int k, uint8_t fp[64]) {
    (void)qgp_sha3_512(g_ks[k].pk, QGP_DSA87_PUBLICKEYBYTES, fp);
}

/* node_addr for key `k` at `p`: false, or true with `addr` and `web`. */
static bool p4_ask(nodus_witness_p2p_t *p, int k, char addr[NODUS_P2P_NODE_ADDR_CAP],
                   uint8_t *web) {
    uint8_t fp[64];

    p4_fp(k, fp);
    return nodus_witness_p2p_node_addr(p, fp, addr, web);
}

static int p4_cmp64(const void *a, const void *b) { return memcmp(a, b, 64); }

/* A request of `n` ascending hashes through the real dispatcher; the node's
 * one answer frame is decoded by the client decoder into `out`.
 * @return 0; 1 not one 'r' frame; 2 the decoder refused it. */
static int p4_call(nodus_witness_t *w, const uint8_t (*fps)[64], size_t n,
                   nodus_dnac_node_addrs_t *out, size_t *frame_len) {
    static uint8_t req[8192];
    uint8_t token[NODUS_SESSION_TOKEN_LEN];
    nodus_read_capture_t cap;
    nodus_tcp_conn_t *conn = calloc(1, sizeof(*conn));
    nodus_tier2_msg_t m;
    size_t len = 0;
    int rc = 1;

    memset(token, 0x42, sizeof(token));
    if (conn == NULL ||
        nodus_dnac_node_addrs_request_encode(77, token, fps, n, req,
                                             sizeof(req), &len) != 0) {
        free(conn);
        return 1;
    }
    nodus_read_capture_begin(&cap);
    nodus_witness_handle_dnac(w, conn, req, len, "dnac_node_addrs", 77);
    nodus_read_capture_end();
    free(conn);
    memset(&m, 0, sizeof(m));
    if (cap.n == 1 &&
        nodus_t2_decode(cap.frames[0].data, cap.frames[0].len, &m) == 0 &&
        m.type == 'r') {
        if (frame_len) *frame_len = cap.frames[0].len;
        rc = nodus_dnac_node_addrs_decode(cap.frames[0].data, cap.frames[0].len,
                                          fps, n, out) == 0 ? 0 : 2;
    }
    nodus_t2_msg_free(&m);
    nodus_read_capture_free(&cap);
    return rc;
}

/* The row of `out` for key `k`, or NULL. */
static const nodus_dnac_node_addr_t *p4_row(const nodus_dnac_node_addrs_t *out, int k) {
    uint8_t fp[64];

    p4_fp(k, fp);
    for (size_t i = 0; i < out->n_rows; i++)
        if (memcmp(out->rows[i].fp, fp, 64) == 0) return &out->rows[i];
    return NULL;
}

/* part 4 — a seat B (key 1) on the derived chain, its address book holding
 * the signed records the test puts in, two connected peers (A, key 0, with a
 * browser entry; C, key 2, without), and the real handler answering through
 * the dispatcher:
 *  (4a) THE LOOK-UP BY HASH, validators: a bonded key with a record gives
 *       "a.b.c.d:port" of the RECORD; web 1 for the connected peer that
 *       announces exactly "wss://<that IP>:443", web 0 for one that
 *       announces nothing, for one that is not connected and for ourselves
 *       (no entry); our own hash is answered from our own signed record. A
 *       key with no record, a record naming a private IPv4 address, an
 *       outside key (its record is refused by the book and it is not
 *       bonded), a hash whose first 32 bytes are a bonded key's and whose
 *       last 32 are not, and an unknown hash are all left out.
 *  (4b) THE HANDLER: a request of 64 ascending hashes — the seven committee
 *       keys, five keys that are not, 52 invented — makes exactly 64 calls of
 *       the look-up and NO call of the walk over the bonded set
 *       (nodus_witness_p2p_bonded_at_calls does not move); the answer decodes
 *       with the client decoder, holds exactly the four rows of (4a) that
 *       have an address, ascending, with "h" = the committed height, and is
 *       at most 6600 bytes.
 *  (4c) A PEER THAT LEAVES reads web 0 again, its address unchanged.
 *  (4d) A STORAGE NODE: a member of the frozen storage set S(3E) (planted as
 *       part2_storage does, in one transaction, rolled back) is bonded and
 *       its record is looked up like a validator's; after the rollback it is
 *       bonded no more and is left out although its record is still in the
 *       book.
 * It can lie if: the committee keys' records are put in by the test (they are
 * real signatures by the real keys, accepted by the book's own check, but not
 * ones a peer pushed over PEX — H1 uses real ones); the peers' NodeInfos
 * announce a text the host built from the external address the test gave them
 * (203.0.113.x, a documentation range that is only text here: the sockets
 * listen on 127.0.0.1); and (4d)'s S(3E) is the planted fixture of
 * part2_storage, whose set the reader re-derives (a wrong hash would fail the
 * bonded check, not pass it). */
static int part4(void) {
    int rc = 0;
    gfx_t g;
    static nodus_identity_t idA, idC;
    static nodus_dnac_node_addrs_t out;
    static uint8_t fps[64][64];
    nodus_witness_p2p_t *B = NULL, *A = NULL, *C = NULL;
    nodus_p2p_config_t cfgB, cfgX;
    char dA[128], dC[128], ida[CMT_P2P_ID_CAP], idc[CMT_P2P_ID_CAP];
    char addr[NODUS_P2P_NODE_ADDR_CAP], want[48];
    uint8_t web = 9, fp[64];
    dial_obs_t obs;
    drv_t d[3];
    p4_held_t hd;
    has_t h;
    bool in_tx = false;
    sqlite3 *db;
    size_t flen = 0;
    int nd;
    const uint64_t E = (uint64_t)DNAC_EPOCH_LENGTH;
    uint64_t tip = 0;

    memset(&g, 0, sizeof(g));
    CHECK(gfx_open(&g, 1, "B4") == 0, "(4) the derived version-3 chain (seat = key 1)");
    db = g.w->db;
    CHECK(ident_make(&idA, 0) == 0 && ident_make(&idC, 2) == 0 &&
          key_id(0, ida) == 0 && key_id(2, idc) == 0, "(4) identities");
    CHECK(subdir("A4", dA, sizeof(dA)) == 0 && subdir("C4", dC, sizeof(dC)) == 0,
          "(4) dirs");

    /* B: PEX on (an address book), our own address public, no browser entry */
    cfg_local(&cfgB);
    cfgB.pex = true;
    B = p4_host(g.w, &g.srv->identity, g.chain32, &cfgB, g.dir, "203.0.113.21", 0);
    CHECK(B != NULL, "(4) host B");
    g.w->p2p = B;
    /* A and C: witness-free hosts, PEX off; A announces its entry */
    cfg_local(&cfgX);
    A = p4_host(NULL, &idA, g.chain32, &cfgX, dA, "203.0.113.20", 4001);
    C = p4_host(NULL, &idC, g.chain32, &cfgX, dC, "203.0.113.22", 0);
    CHECK(A != NULL && C != NULL, "(4) hosts A and C");
    memset(d, 0, sizeof(d));
    d[0].p = B; d[1].p = A; d[2].p = C;
    nd = 3;

    h.p = B; h.id = ida;
    CHECK(dial_once(A, B, &obs) == 0, "(4) A dials B");
    CHECK(drive(d, nd, pred_has, &h, WAIT_MS), "(4) A connected to B");
    h.id = idc;
    CHECK(dial_once(C, B, &obs) == 0, "(4) C dials B");
    CHECK(drive(d, nd, pred_has, &h, WAIT_MS), "(4) C connected to B");

    /* the signed records B holds: A, C, an unconnected key 5, key 3 at a
     * PRIVATE address; key 4 has none; an outside key's is refused */
    CHECK(p4_accepted(p4_put(B, g.chain32, 0, "203.0.113.20", 5004, 1)) &&
          p4_accepted(p4_put(B, g.chain32, 2, "203.0.113.22", 5004, 1)) &&
          p4_accepted(p4_put(B, g.chain32, 5, "203.0.113.25", 5004, 1)) &&
          p4_accepted(p4_put(B, g.chain32, 3, "10.0.0.9", 5004, 1)),
          "(4a) the records of the bonded keys are accepted by the book");
    CHECK(!p4_accepted(p4_put(B, g.chain32, K_C, "203.0.113.30", 5004, 1)),
          "(4a) an outside key's record is refused by the book (not bonded)");
    hd.p = B; hd.n = 4;
    hd.keys[0] = 0; hd.keys[1] = 2; hd.keys[2] = 5; hd.keys[3] = 3;
    CHECK(drive(d, nd, pred_p4_held, &hd, WAIT_MS),
          "(4a) the four records are in B's book");
    CHECK(!p4_held(B, 4) && !p4_held(B, K_C), "(4a) key 4 and the outside key have none");

    /* (4a) the look-up */
    web = 9;
    CHECK(p4_ask(B, 0, addr, &web) && strcmp(addr, "203.0.113.20:5004") == 0 &&
          web == 1,
          "(4a) A: the record's address, web 1 (connected, announces its entry)");
    web = 9;
    CHECK(p4_ask(B, 2, addr, &web) && strcmp(addr, "203.0.113.22:5004") == 0 &&
          web == 0, "(4a) C: connected, announces nothing: web 0");
    web = 9;
    CHECK(p4_ask(B, 5, addr, &web) && strcmp(addr, "203.0.113.25:5004") == 0 &&
          web == 0, "(4a) key 5: not connected: web 0");
    snprintf(want, sizeof(want), "203.0.113.21:%u",
             (unsigned)nodus_witness_p2p_listen_port(B));
    web = 9;
    CHECK(p4_ask(B, 1, addr, &web) && strcmp(addr, want) == 0 && web == 0,
          "(4a) B's own hash: B's own signed address, web 0 (no entry)");
    web = 9;
    CHECK(!p4_ask(B, 3, addr, &web) && web == 0,
          "(4a) a record naming a private address is left out");
    CHECK(!p4_ask(B, 4, addr, &web), "(4a) a bonded key with no record is left out");
    CHECK(!p4_ask(B, K_C, addr, &web), "(4a) an outside key is left out");
    p4_fp(0, fp);
    fp[63] ^= 0x01;
    CHECK(!nodus_witness_p2p_node_addr(B, fp, addr, &web),
          "(4a) first 32 bytes are A's, last 32 are not: left out");
    p4_fp(0, fp);
    fp[40] ^= 0x80;
    CHECK(!nodus_witness_p2p_node_addr(B, fp, addr, &web),
          "(4a) a change inside the second half: left out");
    memset(fp, 0, sizeof(fp));
    CHECK(!nodus_witness_p2p_node_addr(B, fp, addr, &web), "(4a) an unknown hash is left out");
    CHECK(!nodus_witness_p2p_node_addr(NULL, fp, addr, &web) &&
          !nodus_witness_p2p_node_addr(B, NULL, addr, &web),
          "(4a) a missing argument is refused");

    /* (4b) the handler: 64 hashes, 64 look-ups, no walk */
    {
        static const int keys[] = { 0, 1, 2, 3, 4, 5, 6, K_C, K_D, K_E, K_P, K_Q };
        const size_t nk = sizeof(keys) / sizeof(keys[0]);
        uint64_t calls0, walk0, h0 = 0;

        for (size_t i = 0; i < nk; i++) p4_fp(keys[i], fps[i]);
        for (size_t i = nk; i < 64; i++) {
            uint8_t pre[4] = { 'p', '4', (uint8_t)i, 0x21 };
            (void)qgp_sha3_512(pre, sizeof(pre), fps[i]);
        }
        qsort(fps, 64, 64, p4_cmp64);
        for (size_t i = 1; i < 64; i++)
            CHECK(memcmp(fps[i - 1], fps[i], 64) < 0, "(4b) the 64 hashes are distinct");
        CHECK(nodus_witness_v2_tip_height(g.w, &h0) == 0, "(4b) the committed height");
        calls0 = nodus_witness_p2p_node_addr_calls(B);
        walk0 = nodus_witness_p2p_bonded_at_calls(B);
        CHECK(p4_call(g.w, (const uint8_t (*)[64])fps, 64, &out, &flen) == 0,
              "(4b) the node answers one 'r' frame and the client decoder reads it");
        CHECK(nodus_witness_p2p_node_addr_calls(B) - calls0 == 64,
              "(4b) exactly one look-up for each of the 64 hashes");
        CHECK(nodus_witness_p2p_bonded_at_calls(B) == walk0,
              "(4b) no walk over the bonded set by position");
        CHECK(flen <= 6600, "(4b) the answer is at most 6.6 KB");
        CHECK(out.height == h0, "(4b) h is the node's committed height");
        CHECK(out.n_rows == 4 && p4_row(&out, 0) != NULL && p4_row(&out, 1) != NULL &&
              p4_row(&out, 2) != NULL && p4_row(&out, 5) != NULL,
              "(4b) exactly the four hashes that have a public address");
        CHECK(p4_row(&out, 3) == NULL && p4_row(&out, 4) == NULL &&
              p4_row(&out, 6) == NULL && p4_row(&out, K_C) == NULL &&
              p4_row(&out, K_D) == NULL && p4_row(&out, K_E) == NULL &&
              p4_row(&out, K_P) == NULL && p4_row(&out, K_Q) == NULL,
              "(4b) the private-address key, the key with no record, key 6 (no "
              "record) and the five outside keys are not in it");
        CHECK(strcmp(p4_row(&out, 0)->addr, "203.0.113.20:5004") == 0 &&
              p4_row(&out, 0)->web == 1 &&
              strcmp(p4_row(&out, 2)->addr, "203.0.113.22:5004") == 0 &&
              p4_row(&out, 2)->web == 0 &&
              strcmp(p4_row(&out, 5)->addr, "203.0.113.25:5004") == 0 &&
              p4_row(&out, 5)->web == 0 &&
              strcmp(p4_row(&out, 1)->addr, want) == 0 && p4_row(&out, 1)->web == 0,
              "(4b) the rows carry the addresses and web values of (4a)");
        /* a smaller request through the same handler */
        CHECK(p4_call(g.w, (const uint8_t (*)[64])fps, 1, &out, &flen) == 0 &&
              out.height == h0, "(4b) one hash is answered too");
    }

    /* (4c) A leaves: its record stays, web is 0 again */
    nodus_witness_p2p_free(A);
    A = NULL;
    d[1].p = NULL;
    h.id = ida;
    CHECK(drive(d, nd, pred_gone, &h, WAIT_MS), "(4c) B saw A go");
    web = 9;
    CHECK(p4_ask(B, 0, addr, &web) && strcmp(addr, "203.0.113.20:5004") == 0 &&
          web == 0, "(4c) A's address is unchanged and web is 0: it is not connected");

    /* (4d) a storage node: the planted S(3E), as part2_storage plants it */
    {
        static const int set_e[]  = { K_P };
        static const int set_2e[] = { K_C, K_D };
        static const int set_3e[] = { K_C, K_S, 1, K_Q };

        CHECK(nodus_witness_v2_tip_height(g.w, &tip) == 0 && tip < E,
              "(4d) FIXTURE GUARD: the tip is below the first storage boundary");
        CHECK(sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) == SQLITE_OK,
              "(4d) begin");
        in_tx = true;
        CHECK(plant_storage_row(db, K_C, (int)DNA_V2_STORAGE_ACTIVE) == 0 &&
              plant_storage_row(db, K_D, (int)DNA_V2_STORAGE_ACTIVE) == 0 &&
              plant_storage_row(db, K_S, (int)DNA_V2_STORAGE_EXITING) == 0 &&
              plant_storage_row(db, K_P, (int)DNA_V2_STORAGE_ACTIVE) == 0 &&
              plant_storage_row(db, 1, (int)DNA_V2_STORAGE_ACTIVE) == 0,
              "(4d) registry rows");
        CHECK(plant_tip_block(db, 3 * E + 1) == 0 &&
              plant_storage_set(db, E, set_e, 1) == 0 &&
              plant_storage_set(db, 2 * E, set_2e, 2) == 0 &&
              plant_storage_set(db, 3 * E, set_3e, 4) == 0,
              "(4d) the tip and S(E), S(2E), S(3E)");
        nodus_witness_p2p_refresh_bonded(B);
        {
            char idk[CMT_P2P_ID_CAP];

            CHECK(key_id(K_C, idk) == 0 && nodus_witness_p2p_is_bonded(B, idk) &&
                  !nodus_witness_p2p_is_validator_bonded(B, idk),
                  "(4d) K_C is bonded as a storage member only");
        }
        CHECK(p4_accepted(p4_put(B, g.chain32, K_C, "203.0.113.30", 5004, 1)),
              "(4d) the book now accepts K_C's record");
        hd.n = 1; hd.keys[0] = K_C;
        CHECK(drive(d, nd, pred_p4_held, &hd, WAIT_MS), "(4d) K_C's record is in the book");
        web = 9;
        CHECK(p4_ask(B, K_C, addr, &web) && strcmp(addr, "203.0.113.30:5004") == 0 &&
              web == 0, "(4d) a storage node: its record's address, web 0");

        CHECK(sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL) == SQLITE_OK,
              "(4d) rollback");
        in_tx = false;
        nodus_witness_p2p_refresh_bonded(B);
        CHECK(p4_held(B, K_C), "(4d) the record is still in the book");
        CHECK(!p4_ask(B, K_C, addr, &web),
              "(4d) rolled back: K_C is not bonded, left out although its "
              "record is held");
    }
out:
    if (in_tx) (void)sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    nodus_witness_p2p_free(A);
    nodus_witness_p2p_free(C);
    gfx_close(&g);                        /* frees B */
    return rc;
}

int main(void) {
    int rc = 0;

    snprintf(g_root, sizeof(g_root), "/tmp/test_witness_p2p_XXXXXX");
    if (mkdtemp(g_root) == NULL) {
        fprintf(stderr, "mkdtemp failed\n");
        return 1;
    }
    if (make_keys() != 0) {
        fprintf(stderr, "key generation failed\n");
        return 1;
    }
    if (part1() != 0) rc = 1;
    if (rc == 0 && part2() != 0) rc = 1;
    if (rc == 0 && part3() != 0) rc = 1;
    if (rc == 0 && part4() != 0) rc = 1;
    if (rc == 0) {
        rmrf(g_root);
        fprintf(stderr, "test_witness_p2p: all %d checks passed\n", g_checks);
    } else {
        fprintf(stderr, "test_witness_p2p: FAILED (%d checks passed before "
                "the failure; %s left behind)\n", g_checks, g_root);
    }
    return rc;
}
