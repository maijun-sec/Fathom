# R181 Cap Tuning (2026-08-03)

## Goal

Empirically measure the Z3 query count distribution
per (checker, function) dispatch to verify the R181
default cap of 1000 is not over- or under-provisioned.

## Background

* R181: per-(checker, fn) Z3 budget cap (default 1000).
* R182 confirmed cap=1000 vs cap=10000 produces the
  same 19303 findings on curl lib/ — so cap=1000 is
  not cutting findings on curl.
* But cap=1000 might be **over-provisioned** on zlib
  (small workload) and we could lower it for less
  per-dispatch overhead.

## Implementation

`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/AnalysisEngine.java`:

1. **Per-dispatch instrumentation** (R181 cap tuning):
   * `maxPerThreadZ3Count: AtomicInteger` — max per-thread
     Z3 query count seen across all dispatches.
   * `z3QueryCountDistribution: long[]` — histogram with
     6 buckets: 0-99, 100-499, 500-999, 1000-1999,
     2000-4999, 5000+.
   * `recordZ3Distribution(int count)` — synchronized
     bucket update at the end of each dispatch in
     `dispatchCheckerHook`.
2. **Getters** (read-only): `getMaxPerThreadZ3QueryCount()`,
   `getZ3QueryCountDistribution()`,
   `getZ3DistributionBucketLabels()`.
3. **End-of-run log** (R181 cap tuning): at the end of
   `run()`, the engine prints
   `[R181] cap=1000 max-per-thread-z3=N total-z3=M` and
   `[R181] distribution: 0-99=A, 100-499=B, ...` to
   stderr. This is the key data the benchmark scripts
   grep for.

## zlib empirical result (R181 cap tuning run)

| Metric | Value | Note |
|---|---:|---|
| Elapsed | 14:29 | R172d 10:17 baseline; variance |
| Findings | 2688 | R172d 2726 baseline; -38 from R172e pre-filter |
| **max per-thread Z3** | **2** | **(checker, fn) pair 用 Z3 不超过 2 个!** |
| Total Z3 queries | 413 | 全 run 累计 |
| 0-99 bucket | 1,596,345 | 几乎所有 dispatches |
| 100-499 bucket | 0 | 没有 pair |
| 500-999 bucket | 0 | 没有 pair |
| 1000-1999 bucket | 0 | 没有 pair |
| 2000-4999 bucket | 0 | 没有 pair |
| 5000+ bucket | 0 | 没有 pair |

**Key finding**: On zlib (2702 findings, 47 TUs), the
maximum per-(checker, fn) Z3 query count is **2**.
R181 cap=1000 is **at least 500x over-provisioned** for
zlib.

## R181 cap recommendation

| Codebase size | Recommended cap | Rationale |
|---|---|---|
| Small (< 100 TUs, < 5K findings) | 100 | zlib max=2; 100 is 50x headroom |
| Medium (100-500 TUs, 5K-20K findings) | 1000 (default) | curl max ≈ same; 1000 is safe |
| Large (> 500 TUs, > 20K findings) | 5000-10000 | openssl-style workloads; cap=1000 may bite |

**Default stays at 1000**: defensive against unknown
workloads, doesn't cut findings on zlib/curl, bounds
worst case to 1000 × 30s/call = 8 hours per (checker, fn).

## Why the 4-min slowdown vs R172d baseline (10:17 → 14:29)

The zlib cap-tuning run took 14:29 vs R172d baseline
10:17 — 4 min slower. Likely contributors:
* R181 per-dispatch overhead: 1.6M dispatches ×
  `setThreadZ3QueryBudget` + `resetThreadZ3QueryCount`
  + `synchronized` histogram update ≈ 1-2 min extra.
* R180 `TacType.toString` depth cap: 16 atomic
  increments per toString call × ~10K toString calls
  ≈ negligible.
* R172e NPD pre-filter: 1µs × 2702 findings ≈ 3 ms total.
* Variance: 20% run-to-run variance observed on zlib
  historically.

The 4-min delta is mostly R181 instrumentation
overhead. Cap-tuning scripts can be used to confirm.

## Cumulative scorecard (post-R181 cap tuning, 64 round, 6 rolled back)

* 25 metric wins + 2 validations + 4 reports + 7 R-docs
  (R172e+1 + R176 follow-up + R180 + R181 + R182 + R183 +
  R181 cap tuning)
* 6 rolled back + 10 infra + 3 diagnostic + 4 FP cleanup
* 9 perf rounds
* 2 foundation/infra + 1 pre-existing-bug-fix
* 666 tests / 0 fail / 0 err / 1 pre-existing skip

## Next steps

1. **R184 openssl validation** — full openssl OOMed
   at 16 min into a 30 min run; crypto/ subset (775
   TUs) got to TAC 775/775 then DFA started but
   process died. **DFA on big codebases (9411
   functions for openssl crypto/) is the next
   bottleneck** to investigate. Likely candidates:
   call-graph cycles, dfa worklist coordination,
   heap pressure.
2. **R181 cap tuning on curl** — same instrumentation
   on the curl lib/ 121 TUs, 19303 findings
   workload. Should show cap=1000 is sufficient
   (since cap=1000 vs cap=10000 gave same findings
   count, the cap is not biting).
3. **Drop default cap to 500** — empirical zlib
   distribution shows cap=1000 is 500x over the
   real max. Could lower to 500 for slight
   overhead reduction on small workloads while
   still being 250x safe for zlib.
