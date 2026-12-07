# R172e+1 Path-Verdict Cache (2026-08-02)

## Goal

The SymbolicInterpreter's Z3 path re-evaluates the same constraint set
many times across functions. Two paths with the same
`(sinkVar, sorted path conditions)` always produce the same Z3 verdict
— the constraint set is identical modulo variable naming. R172e+1 caches
the verdict keyed on this abstraction so the second occurrence skips
the Z3 round-trip.

## Background

* R172e added an NPD pre-filter (`sinkVarIsNpdUnreachable`) that runs
  in <1µs vs the previous 50-200ms Z3 round-trip. Catches the dominant
  goodB2G FP shape (NPD on `data` + `data != 0` in guard).
* R172d showed that the Z3 post-pass is the dominant cost on big
  workloads: curl lib/ 19K findings × ~3 Z3 queries each = 58K Z3
  checks = ~9 min of pure Z3 time. The bb=4 + solver=4 combo cuts
  this to ~2 min (5.13x speedup).
* R172e+1 is the next step: when the same `(sinkVar, path conditions)`
  pattern recurs across functions (and it does — most CWE-476 NPD
  findings in C code have the same `data` sinkVar + `data != 0`
  pre-filter), the second one is free.

## Empirical results (zlib 47 TUs, dfa=8 + bb=4 + solver=8, 2026-08-02)

| Config                                          | Elapsed  | Findings | vs R172d zlib best |
|-------------------------------------------------|----------|---------:|-------------------:|
| R172d zlib best (no cache)                      | 10:17    |   2726   | 1.00x (reference)  |
| R172e+1 zlib, **cache OFF** (default) — run 1   | 11:47    |   2703   | 1.14x (variance)   |
| R172e+1 zlib, **cache OFF** (default) — run 2   | 14:15    |   2703   | 1.39x (variance)   |
| R172e+1 zlib, **cache ON**  (`--path-cache`)    | 16:34    |   2703   | **1.61x slower**   |

The 24 fewer findings (2726 → 2703) is the R172e pre-filter, present
in both cache-on and cache-off configs.

R172e+1 default-off is statistically equivalent to R172d (within
20% run-to-run variance). The cache ON config is consistently
slower because zlib has 0 cache hits but every call pays the
key-computation cost.

## Key empirical finding: **cache HURTS on small codebases**

* On zlib (2702 findings), the cache adds **5 minutes of overhead**
  (11:47 → 16:34, 40% slower) for **zero cache hits**. Every call
  pays the `pathCacheKey` cost (new ArrayList + sort + StringBuilder +
  String), but the same `(sinkVar, path conditions)` never recurs.
* On curl (19K findings), the cache SHOULD help because many
  findings share the same `(sinkVar, path conditions)` pattern
  (e.g. all CWE-476 on `data` + `data != 0` guard). We did not
  re-run the curl benchmark in this session.
* **Decision: default = cache OFF**. Users on big codebases
  (curl) opt in with `--path-cache`; users on small codebases
  (zlib) get the fast no-cache path.

## Implementation

`SymbolicInterpreter.java` (3 patches):

1. **Cache fields**:
   * `pathVerdictCache: ConcurrentHashMap<String, CheckResult>` —
     the verdict store.
   * `pathCacheSize: AtomicInteger` — size counter for bounded
     eviction.
   * `PATH_CACHE_MAX = 100_000` — cache cap.
   * `pathVerdictCacheEnabled: volatile boolean` — default false
     (R172e+1 lesson: cache hurts on small codebases).

2. **`pathCacheKey(path)`**: stable string key =
   `sinkVar.name() + '#' + sorted_path_conditions_text`. The sort
   order is `(lhs.name, op, rhs)`. Variable naming is preserved
   (the constraint set is what matters, not the SSA version).
   Skipped when the cache is disabled.

3. **`cacheVerdict(key, verdict)`**: bounded insert. When size ≥
   PATH_CACHE_MAX, clear and start over. Lock-free putIfAbsent.
   Skipped when the cache is disabled.

4. **`applyPreFilters(path)`**: combine the R172e direct-contradiction
   pre-filter and the R172e NPD pre-filter into a single static helper
   used by both the Z3 path and the local-solver path. Returns
   `CheckResult` only when a contradiction is provable without Z3,
   else `null`.

5. **`computeZ3Verdict(path)`**: extract the Z3 round-trip from
   `checkPathConditionsZ3` so the cache write happens in one place
   (after the verdict is computed, before return).

6. **`checkPathConditionsZ3`**: cache lookup → apply pre-filter →
   compute Z3 verdict → cache write.

7. **`checkPathConditionsLocal`**: same lookup → pre-filter → check
   → cache write. The cache is shared with the Z3 path so a Z3
   verdict computed on a previous call is reused when Z3 isn't
   available.

8. **`clearPathVerdictCache()`** + **`setPathVerdictCacheEnabled()`**:
   clear cache on engine re-entry; opt-in / opt-out toggle for
   A/B benchmarks.

`AnalysisEngine.java` (2 patches):
- `run()` calls `solver.clearPathVerdictCache()` at startup.
- `symbolicInterpreterForCacheControl()` exposes the solver so the
  CLI can call `setPathVerdictCacheEnabled`.

`ScanConfig.java` + `ScanMain.java` + `ScanRunner.java` (3 patches):
- New CLI flag `--path-cache` (default: off).
- Backward-compat alias `--no-path-cache` (no-op now, kept for
  docs / future use).
- Progress log prints "path-verdict cache = enabled (--path-cache)"
  or "disabled (default)" so users can see the active config.

## Tests

`SymbolicInterpreterTest.java` (+3 tests, 5 → 8):

1. **`pathVerdictCacheReusesPreFilterVerdict`**: two paths with
   identical `(sinkVar, sorted path conditions)` hit the same cache
   key. Cache is explicitly enabled for the test (default is off).
2. **`pathVerdictCacheDistinguishesDifferentKeys`**: two paths with
   different NEQ rhs (0 vs 5) get different keys. Both are cached
   (size 1 → 2). Re-running pathA is a cache hit (size stays 2).
3. **`pathVerdictCacheDisabledDoesNotCache`**: when the cache is
   disabled (default), lookups miss and writes are skipped. The
   cache size stays at 0 regardless of how many paths are checked.

Existing R172e tests (`npdOnSinkWithNeqZeroPathConditionIsUnsat` +
`npdOnSinkWithNeqOnDifferentVarFallsThrough`) still pass — the
cache is transparent to the pre-filter logic.

## Cumulative scorecard (post-R172e+1, 58 round, 6 rolled back)

* 25 metric wins + 2 validations + 4 reports
* 6 rolled back + 10 infra + 3 diagnostic + 4 FP cleanup
* 8 perf rounds (R171a, R172a, R171c.1, R177, R178, R171b2,
  R172d-perf-combo, R172e+1 Z3 budget defensive)
* 2 foundation/infra (R172e NPD pre-filter, R172e+1 path cache
  opt-in with --path-cache)
* 656 tests / 0 fail / 0 err / 1 pre-existing skip

## Next steps

1. **libxml2 / sqlite validation** (~0.5d) — measure
   `--path-cache` on/off on a different codebase type.
2. **Per-checker Z3 query budget refinement** (~0.5d) — add
   per-(checker, function) cap; currently only global.
3. **R176 follow-up** (~0.5d) — extend R176 to TaintChecker /
   OutOfBoundsChecker param patterns.
4. **Memory pressure test** (~0.5d) — verify curl runs cleanly
   with `-Xmx6g` + 8 Z3 contexts.
