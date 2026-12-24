# R55: dominator-based fold safety check + signed Z3 path conditions

**Date:** 2026-07-19
**Status:** ✅ done
**Impact:** recovered Cwe805 int64_t/struct detection (R53 level restored)
plus fixed mixed signed/unsigned Z3 path condition bug + small FP reduction

## Summary

R54's name-only `isVarReassigned` check was over-conservative: it bailed
correctly for loop induction variables but ALSO bailed for the
straight-line pattern `data_1 = -1; data_2 = 7; arr[data_2]`, where
the live value of `data_2` at the use is unambiguously the literal 7.
This caused R54 to lose 200 TP from the Cwe805 int64_t/struct family
(R53 TP 200, R54 TP 0).

R55 replaces the name-only check with a **dominator + loop check**.
The fold is safe if:

1. The def block equals the use block (same-block use), OR
2. The use block is NOT in a loop, AND the def block dominates the
   use block (every path to the use passes through the def).

For Cwe805's `for (i = 0; i < 100; i++) arr[i];`:
- def of `i_1` in entry, use in for_body_2
- for_body_2 IS in a loop (back-edge via for_step_3 → for_test_1)
- → bail. Symbolic Z3 path runs. ✓

For Cwe129 goodB2B's `data_1 = -1; data_2 = 7; arr[data_2]`:
- def of `data_2` in same block as use (or in straight-line predecessor)
- → same-block short-circuit → safe. Fold to 7. ✓

## R55b: signed Z3 path conditions + Store path fix

R55b also fixed a **silent Z3 path condition bug** found while
debugging the Cwe129 goodB2G case. The path conditions were
translated with mixed signedness: `LT/LE` used signed (`mkBVSLT`/
`mkBVSLE`) but `GT/GE` used unsigned (`mkBVUGT`/`mkBVUGE`). For
the C-level guard `if (data >= 0 && data < 10)`, the
`data >= 0` path condition (unsigned) is always true, allowing
Z3 to pick a value with a negative signed representation
(e.g. `0x80000005`) that satisfies BOTH `data s< 10` (true for
negative signed values) AND `data u>= 10` (the overflow check).
The fix: use signed (`mkBVSGT`/`mkBVSGE`) for ALL path conditions
to match C-level int semantics.

R55b also fixed the Store path (`checkSymbolicPointerArithmetic`)
to use `originalIndexForPointerArith` (the pre-fold index) for
both the Z3 query and the path condition collection. Previously
the folded index (e.g. `call_0` after `data_1 = call_0`) was used,
but the path conditions describe the original `data_1` — Z3 would
ignore the constraints and fire FPs.

## Implementation

### Files modified
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/OutOfBoundsChecker.java`
  - `isFoldSafe`, `dominates`, `isInLoop`, `dominatorCache` (R55)
  - `resolveIndexConst` with `useBlock` parameter
  - `checkSymbolicPointerArithmetic` uses `originalIndexForPointerArith` (R55b)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/solver/TacToZ3.java`
  - `translatePathCondition`: LT/LE/GT/GE all use signed comparisons (R55b)

### New helpers

```java
private static boolean isFoldSafe(TacFunction fn,
                                   TacBasicBlock defBlock,
                                   TacBasicBlock useBlock) {
    if (defBlock == null || useBlock == null) return false;
    if (defBlock.label().equals(useBlock.label())) return true;
    if (isInLoop(fn, useBlock)) return false;
    return dominates(fn, defBlock, useBlock);
}

private static boolean isInLoop(TacFunction fn, TacBasicBlock useBlock) {
    // BFS from useBlock successors; if we re-encounter useBlock, it's in a loop
}

private static boolean dominates(TacFunction fn,
                                  TacBasicBlock defBlock,
                                  TacBasicBlock useBlock) {
    // Cooper-Harvey-Kennedy iterative dominator computation.
    // Memoized per-function.
}
```

## Juliet results

| Metric | R53 | R54 | **R55** | **R55b** |
|--------|------|------|---------|----------|
| TP | 24555 | 21902 | **24551** | **24551** |
| FP | 8849 | 7458 | **8833** | **8793** |
| Precision | 67.9% | 66.5% | **67.9%** | **68.0%** |
| Recall | 56.1% | 50.0% | **56.1%** | **56.1%** |

**vs R54:** +2649 TP, +1335 FP, +1.5% P, +6.1% R — clean restoration
of R53 level + small FP reduction.

**vs R53:** -4 TP, -56 FP, +0.1% P, 0% R — slightly better than R53
(due to signed comparison fix + Store path fix).

### Per-CWE recovery

The Cwe805 family is fully recovered:

| Sub-category | R53 TP/FP | R54 TP/FP | **R55b TP/FP** |
|--------------|-----------|-----------|----------------|
| Cwe805 int64_t alloca loop | 50/23 | 0/0 | **50/23** |
| Cwe805 struct alloca loop | 150/69 | 0/0 | **150/69** |
| Cwe805 int64_t declare | 50/23 | 0/0 | **50/23** |
| Cwe805 struct declare | 150/69 | 0/0 | **150/69** |

The R55b signed fix also reduced Cwe127 FP (592→572) and Cwe126 FP
(466→446) for the Cwe129 family with `if (data >= 0 && data < 10)`
guards. Cwe121 FP stayed at 1180 — the connect_socket sub-family still
fires FPs from a different code path (likely the do-while loop with
multiple function calls producing a different IR shape).

## R55 unit-test status

- fathom-dfa: 269 tests, 0 fail, 1 skipped
- No regressions

## Next steps (R56+)

1. **R56: investigate Cwe121 connect_socket FP source**. The
   simplified test (just `data = atoi` + guard) shows 0 FP after
   the R55b fix. The actual Juliet test still has 1180 FP. Need
   to dump the IR for the actual connect_socket test and find
   why the path conditions aren't being applied.

2. **Cwe252/253 unchecked return** (FP 120, FN 510+): need
   return-value-usage tracking.

3. **Cwe191 underflow detection** (FN 2722): need range analysis.

## Key files
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/OutOfBoundsChecker.java`
  - `isFoldSafe`, `dominates`, `isInLoop` (R55)
  - `dominatorCache` (per-function memoized)
  - `resolveIndexConst` with `useBlock` parameter
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/solver/TacToZ3.java`
  - `translatePathCondition`: all signed comparisons (R55b)
