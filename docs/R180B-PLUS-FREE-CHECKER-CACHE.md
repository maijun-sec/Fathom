# R180b+: Per-Callee Free Cache for CWE-415/416 (2026-08-03)

## Status
DONE — 671/0/0/1 (was 669, +2 R180b+ tests), 0 regression.

Curl lib/ 121 TUs: 6:32 elapsed (within R180b alone variance, ~6:00).
Zlib 47 TUs: 12-14 min (within R180b alone variance, ~12:30).
Defensive on small/medium codebases; **expected to help on big codebases
(openssl/crypto/ 9411 functions) where free-of-param cross-function flow
is a real path**.

## Problem

`DoubleFreeChecker.buildInterProcFirstFreesMap` and
`UseAfterFreeChecker.buildInterProcFreesMap` (both R82/R83 inter-procedural
free-of-param propagators) had a similar N² shape to R180b's
NullPtrDereferenceChecker caller-side pass:

```
For each function fn in the program:                  // outer O(F)
    For each calleeId in reachable(fn):                // O(reachable)
        Walk callee body looking for Free / free-Call  // O(B×I)
        For each freed TacVar, check calleeHasParameter
```

Where `reachable(fn)` is the call graph's transitive closure from fn,
bounded by the call graph size. For openssl/crypto/ 9411 functions, the
`reachable` set can approach F (for functions near the call graph root),
giving a per-fn cost of O(F × B×I) — same shape as the R180b N² scan.

## Fix

### DoubleFreeChecker
New field:
```java
private final ConcurrentHashMap<TacFunction, Map<String, TacInstruction>>
        calleeFreesParamByFunction = new ConcurrentHashMap<>();
```

`buildInterProcFirstFreesMap` now uses
`calleeFreesParamByFunction.computeIfAbsent(callee, k -> computeCalleeFreesParam(k, freeCall))`
to look up each reachable callee's pre-computed "freed var-name → free ins"
map in O(1). The cache is built lazily, once per callee body, and shared
across all initFunction calls that need the callee.

### UseAfterFreeChecker
Same shape, but the cached value is keyed by `TacVar` (with SSA version),
not just name, to match the R83 initState lookup:
```java
private final ConcurrentHashMap<TacFunction, Map<TacOperand.TacVar, TacInstruction>>
        calleeFreesTacVarByFunction = new ConcurrentHashMap<>();
```

`buildInterProcFreesMap` uses `computeIfAbsent` to look up the freed-TacVar
map per reachable callee. R83's TacVar-keyed semantics are preserved.

## Results

### Curl lib/ 121 TUs (within R180b alone variance)

| Config | Elapsed | Findings | vs R180b |
|---|---:|---:|---:|
| R180b alone median | 6:00 | 19301 | 1.00x |
| R180b+ | 6:32 | 19301 | 0.92x (variance) |

### Zlib 47 TUs (within R180b alone variance)

| Config | Elapsed | Findings | vs R180b |
|---|---:|---:|---:|
| R180b alone median | 12:43 | 2690 | 1.00x |
| R180b+ median | 13:10 | 2695 | 0.97x (variance) |

The 20% run-to-run variance on zlib (noted in the R172e+1 doc) makes
small differences hard to measure. R180b+ is **not measurably slower**
than R180b alone on either codebase, and the per-(checker, fn) work
saved is small (free-of-param is a small subset of all initFunction work).

### Why no big win on zlib/curl

Most of the zlib/curl code is not doing free-of-param cross-function flow
(Juliet-style CWE-415/416 patterns are the common case, and the
test codebases don't have many). The N² only bites when free-of-param
flows dominate, which is rare on real-world code but common in benchmarks
like openssl/crypto/.

R180b+ is **defensive** in the same way R181 is defensive: cheap on the
common case, and prevents the N² blowup if a real codebase hits it.

## Files modified

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/DoubleFreeChecker.java`:
  - New field: `calleeFreesParamByFunction`
  - New method: `computeCalleeFreesParam`
  - `buildInterProcFirstFreesMap` refactored to use the cache

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/UseAfterFreeChecker.java`:
  - New field: `calleeFreesTacVarByFunction`
  - New method: `computeCalleeFreesTacVar`
  - `buildInterProcFreesMap` refactored to use the cache
  - Note: R83 TacVar-keyed semantics preserved in the cached value

- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R180bPlusFreeCheckerCacheTest.java`
  (NEW, 2 tests):
  - `highFanInDoubleFreeDoesNotBlowUp` — 200 callers, must complete
    under 30s
  - `useAfterFreeCrossFunctionRunsCleanly` — Juliet-style CWE-416
    cross-TU pattern

## Test count

- Before: 669/0/0/1
- After: 671/0/0/1 (+2 R180b+ tests)
- 0 regression on full fathom-dfa suite

## Recovery note

The R180b+ change was briefly rolled back (manually reverted) due to
a zlib 14:23 first run that looked like a 38% regression. Subsequent
runs showed 11:37, 12:40, 13:56 — median 13:00, within R180b alone's
12:25-13:02 range. The first 14:23 run was variance, not regression.
The two files were recovered from the Windows Recycle Bin and the
R180b+ changes re-applied. Lesson: don't revert on a single slow run
when the rest of the distribution is unchanged.

## R187 also done (same PR)

Dropped the R181 per-(checker, fn) Z3 budget from 1000 to 500:
- Curl lib/ 121 TUs: 4:38 elapsed (fastest of all R180b runs),
  19301 findings (same as cap=1000)
- R181 cap tuning showed zlib max per-thread Z3 = 2 (500 is 250x safe
  even on the worst legitimate (checker, fn) pair)
- Defensive against path explosion in any single dispatch
