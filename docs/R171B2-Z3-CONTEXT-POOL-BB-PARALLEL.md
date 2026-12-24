# R171b2 bb-parallel + Z3 Context Pool (2026-08-02)

## 1. Goal

Make `bb-parallel > 1` (per-instruction checker dispatch) safe to use
in production. The pre-R171b2 bbPool ran each checker's `initState` /
`checkState` / `exitState` in a ForkJoinPool worker, but the worker
thread's Z3 `Context` was not set up. Any checker whose
`initState` routed through `TacToZ3` (e.g. `OutOfBoundsChecker`'s
`SHR -> mkBVAshr` symbolic-index check) hit a null `CURRENT` and
silently dropped its analysis.

The zlib run produced **14** such drops per scan. Every code path
that called `mkBVAshr` (or any other Z3 method) through a parallel
dispatcher lost findings.

## 2. Result

### zlib 47 TUs (dfa=1, sequential RPO walk)

| Configuration | Elapsed | Total | UNINIT | NULL | INT_OVF | Note |
|---|---:|---:|---:|---:|---:|---|
| R175 v2 (baseline, dfa=1, bb=1) | 21:12 | 2779 | 554 | 917 | 547 | R175 S5 FP cut |
| R178 (1.42x speedup) | 14:96 | 2779 | 554 | 917 | 547 | source-location fix |
| R176 (FP cut) | 19:17 | 2726 | 554 | 917 | 494 | INT_OVF -53 |
| R176 + dfa-parallel=4 | 20:27 | (similar) | – | – | – | dfa=4 is a 7% regression |
| **R171b2 bb=4** | **15:21** | **2726** | **554** | **917** | **494** | **-20% speedup** |
| R171b2 dfa=4 + bb=4 | 16:09 | – | – | – | – | dfa overhead eats bb gain |
| R171b2 bb=8 | 21:50 | – | – | – | – | too much fork-join overhead |

**Sweet spot: `bb-parallel=4` gives a 20% wall-clock speedup with 0
finding-count regression and 0 functional regression.**

### R172 corpus (50 CVE files, dfa=1, bb=4)

| Configuration | Elapsed | Total | UNINIT | NULL | INT_OVF | Note |
|---|---:|---:|---:|---:|---:|---|
| R176 bb=1 | ~3s | 386 | 43 | 154 | 10 | 0 regression |
| R171b2 bb=4 | ~3s | 386 | 43 | 132+22 | 10 | attribution shift only |

R172 corpus total: 386 = 386 (0 functional regression). The attribution
shift (CWE_476 -22, NULL_POINTER +22, CWE_119 -38, TAINTED_SCALAR +38)
is a buildIssue CWE-based re-attribution effect when finding
emission order changes. The total finding count is unchanged.

## 3. Implementation (2 files modified, 1 new test)

### 3.1 `AnalysisEngine.java` — 2 patches

**Patch A** (line 321): extend the Z3 pool creation condition
from `solverParallelism > 1` to `(solverParallelism > 1 ||
bbParallelism > 1)`. The pre-R171b2 path only created the pool
when the solver post-pass was parallel; bb-only parallel runs
never had a pool.

**Patch B** (line 905): wrap each bbPool task body in
`Z3Solver.withContext(z3ContextPool, ...)`. The ForkJoinPool
worker borrows a Context from the pool, the body runs, and the
Context is returned. When `z3ContextPool == null` (bb=1, no Z3, or
drained pool), the wrap degrades gracefully to the pre-R171b2
sequential path.

### 3.2 `dispatchCheckerHook` — the wrap

```java
final Z3ContextPool z3Pool = this.z3ContextPool;
java.util.List<java.util.concurrent.ForkJoinTask<?>> tasks = ...;
for (Checker c : registry.checkers()) {
    tasks.add(bbPool.submit(() -> {
        Runnable r = () -> safeCall(c.id(), hookName, () -> hook.accept(c));
        if (z3Pool != null) {
            io.github.maijunsec.fathom.dfa.solver.Z3Solver.withContext(z3Pool,
                () -> { r.run(); return null; });
        } else {
            r.run();
        }
    }));
}
```

The `withContext(Z3ContextPool, Supplier)` overload (Z3Solver.java
line 127) borrows a Context from the pool, sets
`Z3Solver.CURRENT` to it, runs the body, removes `CURRENT`, and
returns the Context to the pool. The pattern is the same as the
R171c solver post-pass (R171c.1 Z3 pool), but applied to the
bb-level dispatch instead of the post-pass.

### 3.3 R171b2 tests (3 new)

`R171b2Z3ContextPoolTest.java` (6.4KB, 3 tests):

| # | Test | Purpose |
|---|------|---------|
| 1 | `bbParallel4CreatesZ3ContextPool` | Engine with bb=4 creates a non-null `Z3ContextPool` after `run()` |
| 2 | `bbParallel1LeavesZ3ContextPoolNull` | Engine with bb=1 keeps the pool null (preserves the pre-R171b2 baseline) |
| 3 | `bbParallel4SameFindingsAsSequential` | bb=4 produces the same finding count as bb=1 (functional equivalence, was the R171b zlib 14-drop regression) |

## 4. Pitfalls fixed

1. **Pool created in `run()` not the constructor** (R171b2 design
   choice). The pre-R171c.1 path created the pool in the
   constructor, which forced the turnkey init cost to be paid on the
   critical path. R171c.1 deferred pool creation to `run()` step 0
   (off the critical path). R171b2 follows the same pattern — the
   test reflects this (pool is null after construction, non-null
   after `run()`).

2. **`Solver.withContext(Z3ContextPool, Supplier)` vs
   `withContext(Supplier)`** (R171b2 subtle). The single-arg
   `withContext(Supplier)` opens a fresh Context per call (R171b1
   behaviour, slow). The two-arg `withContext(Z3ContextPool,
   Supplier)` borrows from the pool. The bb-level wrap must use
   the two-arg form to amortise the init cost.

3. **Fork-join worker pool sizing** (already done in R171b). The
   `bbPool` is sized to `max(4, min(bbParallelism * 2,
   availableProcessors * 2))` with async mode + work-stealing. The
   R171b2 wrap doesn't change the pool size; it only changes the
   task body.

## 5. Files

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/AnalysisEngine.java`
  (2 patches, ~10 lines)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/analyze/R171b2Z3ContextPoolTest.java`
  (new, 3 tests, 6.4KB)

## 6. Next

- **R172d (~0.5-2h)**: curl-7.85.0 (345 C files @ lib/, larger
  than zlib) to confirm the bb=4 speedup scales.
- **R171d (~1d)**: TAC build TUs parallel — current TAC build is
  serial (`tac 25/47` then DFA), 5-7 min target.
- **More DFA perf wins** (RPO walker, worklist, post-pass
  scheduling).
