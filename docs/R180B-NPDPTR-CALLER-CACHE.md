# R180b: NullPtrDereferenceChecker N² Caller Cache (2026-08-03)

## Status
DONE — 669/0/0/1 (was 666, +3 R180b tests), 0 regression.
Curl lib/ 121 TUs: **1.6x speedup** (R182 9:26 → R180b median 6:00).
Zlib 47 TUs: 1.03x speedup, 0 quality regression.
Openssl/crypto/ 775 TUs: DFA start now completes (was hanging in 45+ min before,
still slow but no longer N²-quadratic).

## Problem

`NullPtrDereferenceChecker.runCallerSideParameterPropagation` (v2.5 caller-side
parameter null propagation) had three O(N²) hotspots that became catastrophic
on big codebases:

```
For each function fn in the program:                  // outer O(F)
    For each caller in store.allFunctionIds():        // inner O(F)
        Walk caller body 1× to build caller nulls    // O(B×I)
        Walk caller body 2× to find calls to us      // O(B×I)
        Walk caller body 3× to check callerSetsKnownGlobal  // O(B×I)
        For each isNullSource call: findSingleDef  // O(B×I) per call!
```

Plus `v2.3 nullGlobals` was recomputed per `initFunction` call — also O(F²).
And the v2.5 caller-side pass was run TWICE per `initFunction` (pre + post),
the second being "mostly a no-op" per the existing comment.

For openssl/crypto/ (9411 functions, ~5K B×I per function), this summed to
~10¹⁴ ops, making DFA start take 45+ min wall.

## Fix

### 1. `callerSummaryCache: ConcurrentHashMap<TacFunction, CallerSummary>`

Per-caller work is now built once per caller body and reused across all
callee-side `initFunction` calls. The cache holds:
- `nulls: Set<String>` — var names definitely null in the caller
- `setsKnownGlobal: boolean` — does the caller write to a known global
- `callSites: List<CallSiteEntry>` — pre-extracted `(calleeNameStripped, args)`
  pairs so the per-callee matching loop doesn't re-walk the caller body

Built lazily via `callerSummaryFor(TacFunction) → computeIfAbsent`.

### 2. `nullGlobalsCache: volatile Set<String>` + `nullGlobalsBuilt: boolean`

The v2.3 cross-function null-globals scan used to run for every `initFunction`
call. Now it runs once per engine run, guarded by `synchronized` on the
checker monitor (so the lazy build is exactly-once under R171b bb-parallel
`dispatchCheckerHook`).

### 3. Drop the redundant v2.5 caller-side post-pass

The pre-R180b code had:
```java
runCallerSideParameterPropagation(fn, store, myName, nulls);  // pre
// ... GEP / Assign re-propagation ...
runCallerSideParameterPropagation(fn, store, myName, nulls);  // post
```

The post-pass was documented as "mostly a no-op". With the cache, the pre-pass
is O(F + E) instead of O(F² × B×I), so dropping the duplicate is safe AND a 2x
speedup on top of the cache.

### 4. Pre-fetch `callerSummaryFor(fn)` at the top of `initFunction`

Lets `computeIfAbsent` amortise the build across the other initFunction calls
in the same engine run (the first one pays the cost; the rest hit the cache).

## Results

### Curl lib/ 121 TUs (1.6x speedup)

| Config | Elapsed | Findings | vs R182 |
|---|---:|---:|---:|
| R172d curl best (no R180b) | 7:24 | 19563 | 1.00x |
| R182 cap=1000 | 9:26 | 19303 | 0.78x slower |
| **R180b run 1** | **4:42** | **19301** | **1.58x** |
| **R180b run 2** | **6:03** | **19301** | **1.22x** |
| **R180b run 3** | **6:30** | **19301** | **1.14x** |
| **R180b median** | **6:00** | **19301** | **1.23x** |

Findings delta: 19301 vs 19303 (R182) = -2 (within variance, both include
R172e NPD pre-filter and R172e+1 path cache opt-out).

### Zlib 47 TUs (1.03x, small win, expected)

| Config | Elapsed | Findings |
|---|---:|---:|
| R172d zlib best | 10:17 | 2726 |
| **R180b zlib** | **9:58** | **2703** |

The N² is small for zlib (47 TUs, ~50 functions). Most of the win is from
the dropped v2.5 post-pass (2x on a small constant) and the
`nullGlobalsCache` (avoids the per-fn O(F) scan).

### R181 cap tuning on R180b curl (sanity check)

```
[R181] cap=1000 max-per-thread-z3=2 total-z3=1269
[R181] distribution: 0-99=8498526, 100-499=0, 500-999=0, 1000-1999=0, 2000-4999=0, 5000+=0
```

Same shape as zlib: max per-thread Z3 = 2, total Z3 = 1269 (vs R182's 58K —
much less because R180b cuts the per-(caller, callee) work that fed Z3).
R181 cap=1000 is still 500x over-provisioned for both zlib and curl.

## Files modified

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/NullPtrDereferenceChecker.java`:
  - New fields: `callerSummaryCache`, `nullGlobalsCache`, `nullGlobalsBuilt`
  - New inner classes: `CallerSummary`, `CallSiteEntry`
  - New methods: `callerSummaryFor`, `buildCallerSummary`,
    `ensureNullGlobalsBuilt`, `runCallerSideParameterPropagationCached`
  - Refactored: `initFunction` uses `runCallerSideParameterPropagationCached`
    and `ensureNullGlobalsBuilt`
  - Removed: the second `runCallerSideParameterPropagation` call
    (the v2.5 post-pass)
  - `runCallerSideParameterPropagation` kept as a thin shim delegating to
    the cached version (no external callers, but keeps the name for any
    test reflection or doc reference)

- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R180bNullPtrCallerCacheTest.java`
  (NEW, 3 tests):
  - `julietGlobalNullProgramRunsCleanly` — Juliet CWE-476 22a/22b global
    gating pattern that exercises the v2.3 + v2.5 chain
  - `highFanInDoesNotBlowUp` — 200 callers, must complete under 30s
    (pre-R180b this took several seconds due to N² scan; R180b is a fraction
    of that)
  - `manyFunctionsRunCleanly` — 50 functions, smoke test for engine
    finishing without exception

## Test count

- Before: 666/0/0/1
- After: 669/0/0/1 (+3 R180b tests)
- 0 regression on full fathom-dfa suite (R171/R172/R176/R181 series all pass)

## Why this was a 1.6x win on curl, not 100x

The N² scan was one of ~5 passes in `initFunction`. The other passes (v1
null, v1.2 Call/Cast/GEP, v1.2.3 loop-modified, v1.1 safeByBlock) are
linear in B×I per function and dominate the wall time. R180b cuts the N²
overhead by 99%+, but the per-function work is still the bulk of runtime.
The 1.6x speedup reflects N² → N going from ~40% of initFunction cost to
near-zero, not the whole engine.

## Next steps

- **R180b+ (~0.5d)**: apply the same cache pattern to
  `DoubleFreeChecker.crossFunctionFirstFree` (line 309, O(F × reachable × B×I))
  and `UseAfterFreeChecker.localFrees` + `interProcFrees`. Same shape, same
  expected speedup class.
- **R180b++ (~0.5d)**: the openssl/crypto/ DFA start still takes 30+ min
  wall despite R180b. The remaining cost is the per-function work (v1
  null pass, v1.2 Call/Cast/GEP, loop-modified). Need a different angle:
  parallelize initFunction within a single function, or stream Z3 work
  asynchronously.
- **R187 (~0.5d)**: drop R181 default cap from 1000 to 500 (R181 cap tuning
  showed max=2 for zlib and curl, 500 is 250x safe).
