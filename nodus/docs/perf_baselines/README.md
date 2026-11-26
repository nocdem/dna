# Perf Baselines

Committed baseline JSON files from the Nodus benchmark harness. The executable
workflow is defined by `bench_diff.py` and the benchmark CMake targets; cluster
throughput is measured with `nodus/tests/integration/stagef/bench_tps_v2.sh`.

## Current inventory

This checkout contains `micro_v0.17.7.json` only. It does not contain a
cluster baseline, and the audited Nodus header reports v0.26.35
(2026-11-13 source snapshot). Do not treat
the available file as a current-version performance claim; capture a new
host-specific baseline before running a release regression gate.

## File naming

- `micro_v<VERSION>.json` — aggregated output of the Phase 1 micro
  benchmarks (primitives only, no cluster).
- `cluster_v<VERSION>.json` — output of `bench_cluster_tps` against
  the Stage F cluster (real throughput under load). No current script
  produces this file (its driver `bench_run.sh` was removed, 2026-11-26).

Version in the filename is the nodus semver at capture time (e.g.
`micro_v0.17.7.json`).

## How to regenerate

### Micro baselines

```bash
cmake -S nodus -B nodus/build -DCMAKE_BUILD_TYPE=Release -DQGP_BENCH=ON
cmake --build nodus/build -j"$(nproc)"
ctest --test-dir nodus/build -L bench --output-on-failure

# Capture aggregated JSON from the 5 Phase 1 bench binaries:
{ ./nodus/build/tests/bench/bench_dilithium_verify
  ./nodus/build/tests/bench/bench_dilithium_sign
  ./nodus/build/tests/bench/bench_sha3_512
  ./nodus/build/tests/bench/bench_merkle_combine
  ./nodus/build/tests/bench/bench_sqlite_commit
} | jq -s '{ nodus_version: "X.Y.Z", results: . }' \
  > nodus/docs/perf_baselines/micro_vX.Y.Z.json
```

### Cluster measurement

Cluster throughput is measured with `nodus/tests/integration/stagef/bench_tps_v2.sh`
on the 7-node localhost Genesis Protocol cluster; the procedure, parameters and
outputs are in `nodus/tests/integration/stagef/README.md`, section "The TPS bench".
It writes `$BASE_DIR/bench/summary.txt` and `$BASE_DIR/bench/blocks.csv`, not the
`cluster_v<VERSION>.json` that `bench_diff.py` reads, so `bench_diff.py` currently
gates the micro baselines only.

## Threshold policy (bench_diff.py)

A new measurement is considered a regression when it falls OUTSIDE
these bands relative to baseline:

| Metric | Threshold | Action |
|--------|-----------|--------|
| `tps_commit` | -10% | FAIL (exit 1) |
| `submit_success_rate` | -5 percentage points | FAIL |
| `p95_us` | +25% | WARN (exit 0 + stderr) |

Tune per-run with `--tps-threshold`, `--success-pp`, `--p95-threshold`.

## Host dependency

Measurements are host-specific. The baseline filename **does not**
encode host, but each baseline file carries `"cpu"` and `"timestamp"`
fields captured at baseline time. When moving to a different host,
recapture the baseline — do NOT compare across hosts.

Recommended practice: keep one reference host for baselines (the
machine where the user runs `bench_tps_v2.sh` habitually), and name
baselines after the nodus version rather than the host.
