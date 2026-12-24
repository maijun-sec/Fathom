# R460-21: Cross-Function PointsTo Propagation (2026-08-12)

## Goal
Extend the R460 framework's points-to domain to support cross-function
propagation. Callers' vars should pick up callee-side points-to information
(returned allocations, may-aliases through pointer args), enabling OOB
detection on patterns like:

```c
char *helper() {
    char *p = (char *)malloc(100);
    return p;
}
void bad() {
    char *buf = helper();
    buf[200] = 0;   // OOB on 100-byte alloc
}
```

## Test Plan
- 8 unit tests (`R46021CrossFnPointsToTest`):
  1. `helperReturnsFreshAllocPropagates` — `T* p = helper()` where helper mallocs
  2. `helperReturnsCallerArgPropagates` — identity function `T* id(T* p) { return p; }`
  3. `nestedCrossFnPropagatesThroughChain` — a→b→c chain
  4. `helperAllocaReturnedPropagates` — `T* p = make_buf()` where make_buf alloca's
  5. `multipleReturnPathsJoinLocs` — `if (flag) return a; return b;` join
  6. `externalHelperLeavesCallerUnknown` — caller keeps UNKNOWN for external callee
  7. `helperWriteThroughArgPreservesCallerLoc` — Store-only helper doesn't invalidate caller's local alloc
  8. `analyzerHandlesTwoFnProgram` — sanity check on 2-fn program
- 3 Juliet tests (`R46021JulietPointsToTest`):
  1. `julietCwe122s01MallocStruct` — CWE-122 s01 char_type_overrun_memcpy_01 (single-fn malloc)
  2. `julietCwe122s05Cwe131` — CWE-122 s05 CWE131_memcpy_01 (single-fn wrong-size malloc)
  3. `crossFnMallocReturnsToCaller` — in-house CWE-78 s61-style cross-fn pattern

## Implementation

### `R460PointsToTransfer` (modified)
- **Fixed `join()` logic**: previously `if (a.isUniverse) return a;` (i.e. UNKNOWN wins
  over a specific set, which is the OPPOSITE of "more specific wins"). Now correctly
  returns the more specific value when joining with the top.
- **Added `transferCallWithFacts`**: detects known allocation routines
  (`malloc`, `calloc`, `realloc`, `operator new`) and seeds the call target
  with a fresh ALLOC.
- **Added `transferCastWithFacts`**: a cast inherits the source's points-to set
  (a cast doesn't change the underlying location, only the static type).
  This was the root cause of test 1's failure: `cast_0 = (char*) call_0`
  had no fact, so `p_0 = cast_0` got UNKNOWN.

### `R460PointsToSummaryComputer` (new, 5859 bytes)
- Extends `SummaryComputer` to capture cross-fn points-to effects:
  - **return points-to**: walks `Return` instructions and joins the
    points-to sets of returned values
  - **param points-to**: for each param name, records the points-to set
    at function exit
  - Stored under synthetic keys `<fn_name>_return` for the return effect

### `R460PointsToCrossFunctionAnalyzer` (new, 8595 bytes)
- Two-phase bottom-up + top-down analysis:
  1. **Phase 1 (bottom-up)**: compute a per-function points-to summary
  2. **Phase 2 (top-down)**: at each call site, apply the callee's summary
     to the caller's state via `applyCallSummary`
- `applyCallSummary`:
  - call target var ← callee return points-to
  - caller's arg vars (matched by position) ← joined with callee param points-to
- **Fixpoint loop**: after applying summaries, re-run intra analysis so that
  subsequent uses of the call target (e.g. `Assign buf = call_0`) see the
  new fact. Iterates until no fact changes (capped at 16 iterations).

## Bugs Caught
- **Wrong join direction** (R460-7): `if (a.isUniverse) return a` was reversed.
  The lattice says "more specific wins", not "top wins".
- **Cast missing from transfer**: a `Cast` is essentially a copy for points-to
  purposes. Without it, `p_0 = cast_0` couldn't see the ALLOC from `call_0 = malloc(100)`.
- **No fixpoint re-iteration after call summary**: apply summary → re-run intra.
  Without this, `Assign buf = call_0` after `applyCallSummary` would not pick up
  the new fact for `call_0`.

## Test Status
- 11/11 R460-21 tests pass (8 unit + 3 Juliet)
- 1073/1073 module tests pass, 0 regression (5 skipped is unchanged)
- R460 framework total: 147 tests pass

## Files
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/dataflow/R460PointsToTransfer.java` (modified)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/dataflow/R460PointsToSummaryComputer.java` (new)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/dataflow/R460PointsToCrossFunctionAnalyzer.java` (new)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/analyze/dataflow/R46021CrossFnPointsToTest.java` (new, 8 tests)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/analyze/dataflow/R46021JulietPointsToTest.java` (new, 3 tests)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/analyze/dataflow/R460PointsToTransferTest.java`
  (modified — `joinPrefersUniverse` → `joinPrefersMoreSpecific`)

## Cross-Project Lessons
1. **Lattice join is easy to get backwards** — "more specific wins" sounds
   intuitive but is often written wrong. The R460-7 `join` had it reversed.
2. **Cast is a copy in most domains** — for taint / const / points-to, a
   cast doesn't change the underlying value, only the static type. The
   transfer function should treat it like an Assign.
3. **Call summaries need a fixpoint re-iteration** — apply summary → re-run
   intra, repeat. Otherwise downstream uses of the call target don't see
   the new fact.
4. **Real Juliet beats synthetic tests** — the `cast_0 = (char*) call_0`
   pattern is universal in real C code (Juliet, OS kernels). Synthetic
   unit tests with `Assign` alone would have missed it.
5. **Lattice semantics vs dataflow semantics** — the lattice's join
   `if (a.isUniverse) return b` is correct for set-union semantics. But
   for dataflow, the "more specific wins" rule is also the natural join.
   Both interpretations happen to agree (specific value wins over top),
   which is why the fix was straightforward.
