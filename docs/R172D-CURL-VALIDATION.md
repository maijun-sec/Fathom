# R172d curl-7.85.0 lib/ Validation (2026-08-02)

## 1. Goal

Validate the R172 framework (TAC build + DFA analysis with
R171b2 bb=4 + R174/R175/R176/R175b FP cuts) on a larger C
codebase than zlib. curl-7.85.0 lib/ has 121 C files (~3.4MB
total) — 2.5x the file count of zlib, with similar code
characteristics (network I/O, multi-TU call graphs, library
APIs).

## 2. Result

### curl-7.85.0 lib/ (121 C files, ~3.4MB, dfa=1, bb=4)

| Configuration | Elapsed | Total | NULL | UNINIT | INT_OVF | Note |
|---|---:|---:|---:|---:|---:|---|
| R172d bb=4 | 37:53 | 19563 | 9584 | 5130 | 1021 | First real-project validation |

### Finding distribution (top 10 rules)

| Count | Rule | Pattern |
|---:|------|---------|
| 7225 | CWE_476_NULL_POINTER_DEREFERENCE | R164 narrow-whitelist (zlib-style public API FPs) |
| 5130 | UNINITIALIZED_READ | R174 uninit checker |
| 2359 | NULL_POINTER_DEREFERENCE | R8 detailed (PointerUse reached MaybeNull) |
| 1008 | BUFFER_OVERFLOW | R161 narrow + R8 detailed |
| 744 | INTEGER_OVERFLOW | R8 detailed + R176 param-skip |
| 629 | CWE_787_OUT_OF_BOUNDS_WRITE | R165 narrow |
| 523 | CWE_125_OUT_OF_BOUNDS_READ | R162 narrow |
| 418 | CWE_401_MEMORY_LEAK | R168b narrow |
| 334 | CWE_119_BUFFER_ERROR | R161 narrow |
| 277 | CWE_190_INTEGER_OVERFLOW | R166 narrow + R8 detailed re-attribution |

### R172d scale-up observation

- curl lib/ has 2.5x the file count of zlib (121 vs 47).
- Elapsed 37:53 is 2.4x the R171b2 zlib elapsed (15:21),
  matching the file-count ratio (the analysis is roughly
  per-file linear).
- Total findings scale sublinearly: zlib had 2726 findings
  in 47 TUs (58/TU); curl lib/ has 19563 findings in 121
  TUs (162/TU). curl has 2.8x the per-TU finding density,
  driven mostly by NULL-deref (R8 detailed's
  "PointerUse reached MaybeNull" pattern catches 5x more
  in curl than in zlib).

## 3. Curl lib/ vs zlib comparison

| Metric | zlib 47 TUs | curl lib/ 121 TUs | Ratio |
|---|---:|---:|---:|
| Files | 47 | 121 | 2.6x |
| Source size | 2.4MB | 3.4MB | 1.4x |
| Elapsed (bb=4) | 15:21 | 37:53 | 2.5x |
| Total findings | 2726 | 19563 | 7.2x |
| NULL total | 917 | 9584 | 10.5x |
| UNINIT | 554 | 5130 | 9.3x |
| INT_OVF | 494 | 1021 | 2.1x |

The NULL/UNINT explosion on curl is driven by the example/
style code structure: curl lib/ is mostly public-API code
(network protocol handlers, response parsers, etc.) that
takes many pointer params and dereferences them. The
R164 narrow + R8 detailed both fire heavily. The R175b
call-graph topology check is in effect, but most curl
lib/ functions are 1-param (the network handle), so the
shape check still treats them as public APIs.

## 4. Performance profile

- TAC build: ~3 min (parallel, 8 threads, 121 TUs)
- DFA: ~35 min (sequential RPO walk, 387 functions,
  bb=4 dispatch, Z3 initState wrap from R171b2)

The TAC build is already 2.5x faster than zlib's (R171d was
the parallelization). The DFA is the bottleneck.

## 5. Implementation

- No new code; R172d is a *validation* round, not a
  metric round.
- Uses the R171b2 z3ContextPool + bbPool wrap.
- Uses R175b isLikelyPublicApiEntry call-graph topology.
- Uses R176 IntOverflowChecker param-skip.
- Uses R174 UninitChecker pattern 2.

## 6. Next

- **Full curl (545 TUs)**: estimated 171 min (2.85h) with
  bb=4. Not feasible in a single session. Recommend a
  session break or a CI run.
- **More DFA perf wins**: TAC build is already 2.5x
  parallel. The DFA bottleneck is the per-instruction
  worklist (R171b2 bb=4 gives 1.25x). Further wins would
  require:
  1. Per-function DFA-parallel (`dfa-parallel=4`) —
    currently a 7% regression in zlib because the per-
    function worklist overhead eats the parallel speedup.
  2. Z3 query parallelization within a single path — split
    a single path's constraints across multiple Z3
    contexts. Significant refactor.
  3. **Path-sensitive analyzer caching** — re-use Z3
    constraints across functions that share the same
    pattern (e.g. all 7225 CWE_476 NULL FPs likely share
    the same pattern shape).

## 7. Files

- `D:\work\benchmarks\oss-srcs\curl-7.85.0\lib` (input,
  121 C files, 3.4MB)
- `D:\work\tmp\r172d_curl_lib.ndjson` (output,
  19,563 findings)
- `D:\work\tmp\r172d_curl_lib.elapsed` (37:53 wall-clock)
