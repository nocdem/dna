/**
 * @file shared/dnac/cmt_time.h
 * @brief cometbft @v0.38.26 `types/time/time.go` ported to C — BFT-time.
 *
 * ═══ STATUS: LIVE ═══════════════════════════════════════════════════════
 * Wave R1-A of the cometbft → C consensus port. Reached on every
 * version-3 node since THE LIVE FLIP (4a43e3a96, v0.19.61): e.g. the
 * host's `now` row canonicalises through it
 * (nodus/src/witness/nodus_witness.c:1834 `cmt_time_canonical`, in
 * witness_cmt_now) and block time is the weighted median computed here
 * (cmt_state.c:221). NOTHING IN THIS FILE READS A CLOCK — see "The
 * clock" below.
 * ════════════════════════════════════════════════════════════════════════
 *
 * ── The time value ─────────────────────────────────────────────────────
 * A time is {int64 seconds; int32 nanos}, the shape of
 * google.protobuf.Timestamp (K-1 rev 2 rule c,
 * atlas-dec-3ba8153088b0d60c63083028023b61be), because that is what goes
 * on the wire and into every hash. Valid range, from gogoproto
 * v1.7.0 types/timestamp.go:45-48 and :61-75:
 *     seconds in [-62135596800, 253402300800)   lower bound INCLUSIVE
 *     nanos   in [0, 1e9)
 *
 * ⚠ A ZERO-INITIALISED cmt_time_t IS NOT GO'S ZERO TIME. `{0, 0}` is
 * 1970-01-01 (the Unix epoch), which marshals to ZERO BYTES. Go's zero
 * `time.Time` is 0001-01-01, i.e. seconds = -62135596800, which marshals
 * to the eleven bytes 08 80 92 b8 c3 98 fe ff ff ff 01. Anywhere the
 * reference leaves a time.Time at its zero value — an Absent CommitSig
 * (types/block.go:622-626), a vote that carries no time, the fallback of
 * WeightedMedian below — the correct C value is CMT_TIME_ZERO, never a
 * memset. Getting this wrong changes bytes that are inside BlockID and
 * therefore inside every signature.
 *
 * ── The clock ──────────────────────────────────────────────────────────
 * `Now()` (time.go:9-11) is HOST, not ported: it is the single place the
 * reference reads a wall clock, and under the APPROVED clock POLICY
 * (atlas-dec-4ac0423068085c100fdfa3e264ca16bc) the port routes every clock
 * read in a ported body through one host callback. This header declares
 * only the callback's TYPE. No function in wave R1-A calls it and no
 * translation unit here links a clock. The host supplies the callback in a
 * later wave; the sites that will use it are listed in
 * tasks/comet-port-map.md ("Saat okuma yerleri — TAM liste").
 *
 * ── Determinism ────────────────────────────────────────────────────────
 * cmt_time_canonical, cmt_time_unix_nano, cmt_new_weighted_time and
 * cmt_weighted_median are pure functions of their arguments. The median is
 * the value every validator must reach identically from the previous
 * commit's timestamps (BFT-time, D-20), so its ordering is fully specified
 * below — see cmt_weighted_median's note on the reference's unstable sort.
 *
 * Reference @v0.38.26: types/time/time.go, 58 lines,
 * 96b30a90fccf88db6c54cb7da5db0a6497cfdd5de8013d6aff0774f789d2393b.
 * (`libs/time/time.go`, named in the port map's rev-1 pin table, does not
 * exist in this tree; types/time/time.go is the file.)
 * Moved from 709fd12b (decision 2026-09-30-cometbft-pin-v0.38.26), where
 * types/time/time.go was 58 lines,
 * a7c231ae400d7e2520c2d721bc6162dcd57a1f815df86752db996c6f74a88a2e — one
 * line differs, :45 (the sort key; see cmt_weighted_median). Every
 * citation below names v0.38.26 lines.
 * Governing records: umbrella rev 3 (atlas-dec-d5e766defde138eb6dd02e5b81e735a8),
 * clock POLICY (atlas-dec-4ac0423068085c100fdfa3e264ca16bc),
 * K-1 rev 2 (atlas-dec-3ba8153088b0d60c63083028023b61be).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef SHARED_DNAC_CMT_TIME_H
#define SHARED_DNAC_CMT_TIME_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#include "cmt_tmhash.h"   /* CMT_OK / CMT_REJECT / CMT_FAULT */

#ifdef __cplusplus
extern "C" {
#endif

/** gogoproto v1.7.0 types/timestamp.go:45 — `minValidSeconds`. Also the
 *  seconds field of Go's zero time.Time (0001-01-01T00:00:00Z). */
#define CMT_TIME_MIN_SECONDS ((int64_t)-62135596800)
/** gogoproto v1.7.0 types/timestamp.go:48 — `maxValidSeconds`, EXCLUSIVE. */
#define CMT_TIME_MAX_SECONDS ((int64_t)253402300800)
/** Nanoseconds per second; the exclusive upper bound on `nanos`. */
#define CMT_TIME_NANOS_PER_SECOND ((int32_t)1000000000)

/** A point in time, in the shape google.protobuf.Timestamp puts on the
 *  wire. `nanos` is always in [0, 1e9) for a valid value: Go normalises,
 *  it never carries a negative nanosecond remainder. */
typedef struct {
    int64_t seconds;
    int32_t nanos;
} cmt_time_t;

/** Go's zero `time.Time`. Use this, never `{0, 0}` — see the header. */
#define CMT_TIME_ZERO ((cmt_time_t){ CMT_TIME_MIN_SECONDS, 0 })

/**
 * Go `time.Time.IsZero()` — "reports whether t represents the zero time
 * instant, January 1, year 1, 00:00:00 UTC".
 *
 * ⚠ THE SAME WARNING AS CMT_TIME_ZERO: this is TRUE for
 * {CMT_TIME_MIN_SECONDS, 0} and FALSE for a memset-zeroed `cmt_time_t`,
 * which is 1970. Every reference site that tests a time for zero means
 * year one — see the file header.
 *
 * The pinned tree tests a `time.Time` for zero in exactly TWO places
 * (`grep -n '\.IsZero()' types/ state/`, every other hit is a BlockID or a
 * PartSetHeader, a different type):
 *   · types/block.go:674     `CommitSig.ValidateBasic` — an ABSENT entry
 *                            must carry the zero time.
 *   · types/genesis.go:101   `GenesisDoc.ValidateAndComplete` — a zero
 *                            genesis time is completed from the clock.
 *
 * It lived in cmt_genesis.{h,c} through wave R1-C — the wrong home, since
 * it is a property of a time and cmt_block.c had to keep a private copy of
 * it. Wave R1-D moved it here; both call sites now use this one function
 * and the behaviour is unchanged.
 */
bool cmt_time_is_zero(cmt_time_t t);

/**
 * cometbft@v0.38.26 types/time/time.go:9-11 — `Now()`, HOST.
 *
 * The type only. A host that supplies this MUST return a canonical UTC
 * time, i.e. what `Canonical(time.Now())` produces. It is not called
 * anywhere in wave R1-A.
 *
 * @param ctx opaque host context.
 * @param out receives the current time.
 * @return CMT_OK, or CMT_FAULT if the host has no usable clock.
 */
typedef int (*cmt_now_fn)(void *ctx, cmt_time_t *out);

/**
 * The WAIT clock, HOST — CLOCK_MONOTONIC, in nanoseconds from an
 * arbitrary, process-local origin (decision
 * docs/plans/decisions/2026-09-30-monotonic-waits.md).
 *
 * The reference's waits run on Go's monotonic clock: runtime timers
 * (`time.Timer`, `time.Ticker`, `time.AfterFunc`, consensus/ticker.go:126
 * `timer.Reset(d)`), `time.Sleep` (consensus/reactor.go, mempool/
 * reactor.go), and `time.Since(t)` of a `time.Now()` that still carries
 * its monotonic reading (blocksync/pool.go:114/:128/:232). The port's
 * single event loop turns each of those into a deadline, and the
 * deadline is armed and checked on THIS clock, so a step of the wall
 * clock (NTP, an operator) neither delays nor hastens it.
 *
 * NOT a timestamp: a value of this clock never enters a vote, a
 * proposal, a block, a WAL record, the privval file or anything else
 * that is stored or sent, and it is meaningless across a restart and
 * across nodes. Every STAMP stays on `cmt_now_fn` (`cmttime.Now()`,
 * which has no monotonic component, types/time/time.go:9-15).
 *
 * @param ctx    opaque host context.
 * @param out_ns receives the current monotonic instant, nanoseconds.
 * @return CMT_OK, or CMT_FAULT if the clock cannot be read — never a
 *         silent 0 (a 0 would read as "long ago" and fire every deadline).
 */
typedef int (*cmt_mono_fn)(void *ctx, int64_t *out_ns);

/**
 * cometbft@v0.38.26 types/time/time.go:16-18 — `Canonical()`.
 *
 * The reference computes `t.Round(0).UTC()`: `Round(0)` strips the
 * monotonic clock reading and `.UTC()` sets the location to UTC. NEITHER
 * CHANGES THE INSTANT — they change only representation details that a
 * Go time.Time carries and a {seconds, nanos} pair does not have. On this
 * representation Canonical is therefore the IDENTITY, and this function
 * exists so that the ported call sites read like the reference and so that
 * the reasoning above is recorded at the place it applies. It still
 * validates, so a caller cannot canonicalise an out-of-range value into
 * the consensus path.
 *
 * @return CMT_OK, CMT_REJECT if `t` is out of range, CMT_FAULT on NULL.
 */
int cmt_time_canonical(cmt_time_t t, cmt_time_t *out);

/**
 * gogoproto v1.7.0 types/timestamp.go:61-75 — `validateTimestamp()`.
 * The check every decoded Timestamp passes (K-1 rev 2 rule c); shared with
 * cmt_pb so there is one definition of "a valid time" in the port.
 * @return CMT_OK or CMT_REJECT.
 */
int cmt_time_validate(cmt_time_t t);

/**
 * Go `time.Time.UnixNano()` — seconds*1e9 + nanos, as an int64 that WRAPS.
 *
 * Go's int64 arithmetic wraps on overflow by specification; the wrap is
 * reproduced here with unsigned arithmetic (C signed overflow is
 * undefined). UnixNano overflows outside roughly [1677-09-21, 2262-04-11],
 * while the Timestamp range reaches year 9999.
 *
 * It is NO LONGER WeightedMedian's sort key: up to 709fd12b
 * types/time/time.go:45 sorted on UnixNano, and cometbft v0.38.26 sorts on
 * `Time.Before` instead (see cmt_weighted_median). Its callers now are the
 * scheduling paths that turn a time into nanoseconds (cmt_cs.c,
 * cmt_conr.c, cmt_memr.c, cmt_bsync_reactor.c).
 */
int64_t cmt_time_unix_nano(cmt_time_t t);

/**
 * Go `time.Time.After` — strictly later.
 *
 * Moved here, body unchanged, from cmt_cs.c (where it was the static
 * `cs_time_after`) so that the consensus state machine and the light
 * verifier (cmt_light_verifier.c) share one definition. Callers:
 * cmt_cs.c (consensus/state.go:2424, the validator's own vote stamp) and
 * cmt_light_verifier.c (light/verifier.go:170, :209).
 *
 * Go's `Time.After` is in the Go standard library, which is NOT in the
 * pinned cometbft tarball. For the record, the local go1.21.5 source
 * (/usr/local/go/src/time/time.go:250-257 — not the pinned toolchain,
 * go.mod says 1.22.11) compares seconds, then nanoseconds, when neither
 * value carries a monotonic reading; a `cmt_time_t` never carries one.
 */
bool cmt_time_after(cmt_time_t a, cmt_time_t b);

/**
 * Go `time.Time.Before` — strictly earlier. Defined as
 * `cmt_time_after(b, a)`: "a is before b" is "b is after a", and both are
 * strict, so equal instants are neither before nor after each other.
 *
 * Same standard-library status as cmt_time_after: the local go1.21.5
 * source (/usr/local/go/src/time/time.go:260-267, not the pinned
 * toolchain) is the mirror image of After (:250-257). Callers:
 * cmt_light_verifier.c (light/verifier.go:176, :230).
 */
bool cmt_time_before(cmt_time_t a, cmt_time_t b);

/**
 * Go `t.Add(d)` for a nanosecond duration, with the carry `cmt_time_t`
 * needs (nanos always in [0, 1e9) — cmt_time.h:89-91). The arithmetic is
 * formed in unsigned words because Go's int64 arithmetic wraps and C's
 * signed overflow is undefined; the value is identical wherever the
 * reference is itself well defined. Same shape as cmt_config.h:205-231.
 *
 * Moved here, body unchanged, from cmt_cs.c (where it was the static
 * `cs_time_add_ns`). Callers: cmt_cs.c (consensus/state.go:2419, :2421)
 * and cmt_light_verifier.c (light/verifier.go:47, :106, :176, :208).
 */
cmt_time_t cmt_time_add_ns(cmt_time_t t, int64_t ns);

/** cometbft@v0.38.26 types/time/time.go:21-24 — `type WeightedTime`. */
typedef struct {
    cmt_time_t time;      /* time.go:22 */
    int64_t    weight;    /* time.go:23 */
} cmt_weighted_time_t;

/**
 * cometbft@v0.38.26 types/time/time.go:27-32 — `NewWeightedTime()`.
 * A plain field-for-field constructor; it validates nothing, exactly as
 * the reference does not.
 * @return CMT_OK, CMT_FAULT on NULL.
 */
int cmt_new_weighted_time(cmt_time_t t, int64_t weight,
                          cmt_weighted_time_t *out);

/**
 * cometbft@v0.38.27 types/time/time.go:37-60 — `WeightedMedian()` (the
 * walk below is v0.38.26 :35-58, whose `:NN` it cites; v0.38.27 changes
 * only the crossing to STRICT — see `cmt_weighted_median_legacy`).
 * The block time of BFT-time: the weighted median of the previous
 * commit's vote timestamps.
 *
 * The walk, line by line: `median = totalVotingPower / 2` (:36, truncating
 * division — C99 and Go truncate toward zero identically); the entries are
 * sorted ascending by `Time.Before` — the instant, seconds then
 * nanoseconds — with NULLs last (:38-46; at 709fd12b :45 compared
 * UnixNano, which wraps outside 1678..2262); then the first
 * entry whose weight is STRICTLY GREATER than the remaining median
 * (v0.38.27 :52; "at least" in v0.38.26 and the legacy rule) is the
 * answer, and
 * every entry passed over subtracts its weight from the remaining median
 * (:48-56). NULL entries are skipped (:49).
 *
 * If the loop never selects — an empty array, all-NULL entries, or weights
 * that never reach the median — the result is Go's zero time (:35 names
 * the result `res` and never assigns it), i.e. CMT_TIME_ZERO, NOT the
 * Unix epoch.
 *
 * ⚠ THE ARRAY IS REORDERED IN PLACE, exactly as the reference's
 * `sort.Slice` reorders the caller's slice (:38). A caller that needs its
 * original order must copy first.
 *
 * NOTE reference quirk: Go's `sort.Slice` is NOT STABLE. Two entries
 * whose times are equal can be ordered either way, and if their WEIGHTS
 * differ the running subtraction visits them in an unspecified order —
 * but only entries with EQUAL times can swap, and the walk returns a
 * time, so every order yields the same answer. Since the sort key is the
 * instant itself (v0.38.26 :45), that holds over the whole Timestamp
 * range; at 709fd12b it held only inside the UnixNano range, where the
 * key was injective. This port sorts with a STABLE insertion sort, so two
 * DNA nodes always agree with each other, and with Go on every input.
 *
 * @param weighted_times array of n pointers; an entry may be NULL.
 * @return CMT_OK, CMT_FAULT on NULL arguments.
 */
int cmt_weighted_median(const cmt_weighted_time_t **weighted_times, size_t n,
                        int64_t total_voting_power, cmt_time_t *out);

/**
 * cometbft@v0.38.27 types/time/time.go:65-88 — `WeightedMedianLegacy()`.
 *
 * GHSA-xhmq-g59g-c4cv. `cmt_weighted_median` above is the v0.38.27
 * `WeightedMedian` (:37-60): the walk documented above, except that an
 * entry is selected only when its weight is STRICTLY greater than the
 * remaining median (:52 `median < weightedTime.Weight`), so a set of
 * stamps holding at most half of the weight cannot select the median on
 * its own. This function is the PRE-FIX rule (:80 `median <=
 * weightedTime.Weight`, identical to v0.38.26 :50): at total power 2k+1 a
 * set of power k selects. Same sort, same NULL handling, same zero-time
 * fallback, same in-place reordering.
 *
 * Nodus selects between the two by height (decision
 * docs/plans/decisions/2026-12-10-cometbft-v0.38.27-median-hf11.md): the
 * legacy rule below the HF-11 activation height, the strict rule from it.
 *
 * @return CMT_OK, CMT_FAULT on NULL arguments.
 */
int cmt_weighted_median_legacy(const cmt_weighted_time_t **weighted_times,
                               size_t n, int64_t total_voting_power,
                               cmt_time_t *out);

#ifdef __cplusplus
}
#endif

#endif /* SHARED_DNAC_CMT_TIME_H */
