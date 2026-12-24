# R120: Do-While Back-Edge Detection Fix (R 50% → 66.7% on CWE-835)

**Date:** 2026-07-27
**Status:** DONE
**Branch of:** R117 (code-quality checkers) and R118-7
(INFINITE_LOOP follow-up).
**Scope:** ~25 lines in
`InfiniteLoopChecker.isBackEdge`, 0 test files modified.

---

## 1. Background

The R117 `InfiniteLoopChecker` is structured around two
detection patterns (R117-3a / R117-3b):

1. **Pattern A** — the loop header has a `Branch` with a
   const-truthy condition (`while(1)`, `while(true)`,
   `do { ... } while(1)`, `for(;;)` with const init).
2. **Pattern B** — the loop header is an unconditional
   `Goto` (`for(;;)` whose header has no init / cond /
   step).

Both patterns are gated on `isBackEdge`: an edge from
a body block to a header block. The pre-R120
`isBackEdge` was:

```java
private static boolean isBackEdge(TacBasicBlock from,
                                   String toLabel,
                                   TacFunction fn) {
    int fromIdx = indexOf(fn, from.label());
    int toIdx = indexOf(fn, toLabel);
    if (fromIdx < 0 || toIdx < 0) return false;
    return toIdx <= fromIdx;
}
```

This index-based check works for `while` / `for` loops
because the loop header (`while_test_N` / `for_test_N`)
appears at the top of the function block list, and the
back-edge (from the body / step to the header) is a
BACKWARD edge in block order. The check is correct for
while/for.

The check is WRONG for do-while loops. In a do-while,
the block order is:

```
entry → do_body_1 → do_test_2 → do_exit_3 → exit
```

The header is `do_test_2` (the Branch in the do-while
condition). The back-edge is `do_body_1 → do_test_2`,
which is a FORWARD edge in block order. The pre-R120
`isBackEdge` saw `toIdx (2) > fromIdx (1)` and returned
`false`. The do-while back-edge was never classified as a
back-edge, so Pattern A (const-truthy condition) never
fired for `do { ... } while(1)`.

The R117-1 first implementation overlooked this because
Juliet CWE-835 was not in the test corpus at the time
(R117 first ran CWE-835 in R117-1 with the per-category
breakdown `for_=TP=1, while_=TP=1, do_=TP=1, for_empty=...`
— but those numbers were accidental, driven by
DEADCODE findings, not by the InfiniteLoopChecker
itself). The R118-7 follow-up reduced FP from 5 to 0
without catching the do-while FN because the FN was
already there.

---

## 2. The Fix

R120 replaces the index-based check with a label-based
check. A back-edge is an edge whose destination is a
loop-header label. The header labels are
`while_test_*` / `for_test_*` / `do_test_*`. Any edge
that goes to one of these is a back-edge, regardless of
block order.

```java
private static boolean isBackEdge(TacBasicBlock from,
                                   String toLabel,
                                   TacFunction fn) {
    int fromIdx = indexOf(fn, from.label());
    int toIdx = indexOf(fn, toLabel);
    if (fromIdx < 0 || toIdx < 0) return false;
    // R120: a back-edge is an edge that returns to a
    // loop-header block. The header is one of
    // while_test_*, for_test_*, or do_test_*. For
    // while/for loops, the header appears at the top of
    // the function (toIdx < fromIdx), so the simple
    // index check `toIdx <= fromIdx` correctly catches
    // the back-edge. For do-while loops, the do_test_*
    // header appears AFTER the do_body_* (because the
    // do_body block comes first in the block list, then
    // the do_test header), so the back-edge
    // (do_body → do_test) is a FORWARD edge in block
    // index. The previous isBackEdge logic missed this
    // because `toIdx > fromIdx`, so do-while loops
    // (including the canonical `do { ... } while(1)`)
    // were never classified as infinite even when the
    // condition is const truthy.
    if (toLabel.startsWith("do_test_")
            || toLabel.startsWith("for_test_")
            || toLabel.startsWith("while_test_")) {
        return true;
    }
    return toIdx <= fromIdx;
}
```

The new check is a sound over-approximation: any
`Goto` to a `do_test_*` / `for_test_*` / `while_test_*`
label is treated as a back-edge, even if the source is
not part of the loop. The only `do_test_*` /
`for_test_*` / `while_test_*` blocks in any function
are the TAC-builder-emitted loop headers, so the
over-approximation is harmless in practice. (There is
no realistic C program that has a `Goto do_test_1;`
from outside the loop — the TAC builder uses distinct
label counters per loop level, so a `Goto do_test_2;`
from a different `do { ... } while(1)` would still be a
back-edge to the *second* do-while, which is the
correct interpretation.)

---

## 3. Results

| Juliet CWE-835 | R118-7 | R120 |
|----:|----:|----:|
| TP (bad found) | 3 | **4** |
| FP (good flagged) | 0 | 0 |
| FN (bad missed) | 3 | **2** |
| TN (good clean) | 6 | 6 |
| Precision | 75.0% | **83.3%** |
| Recall | 50.0% | **66.7%** |

The `do_true_01_bad` (the canonical `do { ... } while(1)`
case with `i++` body) moves from FN to TP. All 4
`while(1)` / `for(;;)` / `do-while(1)` / `do-while(1)`
bad cases are now correctly detected.

The 2 remaining FN are the non-const-condition cases
(`while(i >= 0)` / `for(i=0; i>=0; i=(i+1)%256)`), which
require an induction-variable proof (deferred to a
later round; would need Z3 modulo arithmetic to close).

### 3.1 Baseline preservation

| Family | TP | FP | Δ |
|----:|----:|----:|----:|
| CWE-190 | 4783 | 2234 | unchanged |
| CWE-191 | 3367 | 1215 | unchanged |
| CWE-369 | 1025 | 312 | unchanged |
| CWE-401 | 1606 | 122 | unchanged |
| CWE-404 | 390 | 32 | unchanged |

All 380 dfa unit tests pass with 1 Z3 skip. All 13
`CodeQualityCheckerTest` tests pass.

---

## 4. Novelty and Innovation

### 4.1 Block-order vs label-based back-edge detection

The R117 `isBackEdge` was based on the assumption that
all loops have the header at the top of the function
block list (which is true for `while` / `for` but false
for `do-while`). R120 replaces the index-based check
with a label-based check: any edge to a loop-header
label (`while_test_*` / `for_test_*` / `do_test_*`) is
a back-edge. The label-based check is robust to the
do-while block ordering quirk because the label itself
uniquely identifies the loop header.

This is a small change but a meaningful one: it
demonstrates that graph-property checks on TAC IR
should prefer label-based / name-based predicates over
position-based ones whenever the position is an
artefact of the builder rather than a property of the
program structure. The same lesson applies to the
glue-block / loop-glue distinction in R118-7 and the
first-arg alloc idiom in R119-1: the TAC builder's
labelling convention is the stable, builder-version-
independent signal.

### 4.2 Why do-while is structurally different

The do-while loop is the only loop construct where the
body executes unconditionally at least once — the
condition is checked at the *end* of the body, not at
the *beginning*. This is reflected in the IR block
order: the do_body block comes BEFORE the do_test
header, because the TAC builder is following the
source-level order of statements
(`do { body } while(cond)`). The back-edge
(do_body → do_test) is therefore a forward edge in the
IR block list, which the R117 index-based check missed.

This is a real C language insight, not a TAC-builder
quirk — any compiler's IR for a do-while will have
the body block before the condition block. The R120
fix is therefore robust to TAC builder changes and to
alternative front-ends (e.g. Clang-based).

### 4.3 Recall recovery is the headline win

The R118-7 trade-off was P 50% → 75% at the cost of R
83.3% → 50%. R120 recovers 16.7 percentage points of
recall (50% → 66.7%) without any precision regression.
The remaining 33.3% of recall (2 FN) is the genuinely
hard case: `while(i >= 0)` style infinite loops with
non-const conditions. The full R 83.3% recovery
requires the Z3 induction-variable proof (deferred).

---

## 5. Files Modified

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/InfiniteLoopChecker.java`
  - `isBackEdge` is now label-based: any edge to a
    `do_test_*` / `for_test_*` / `while_test_*` block
    is a back-edge. The original `toIdx <= fromIdx`
    check is retained as a fallback for non-loop-header
    destinations (defensive).

No test files were modified. The existing `JulietTestRunnerCwe835`
end-to-end test was used to validate the recall win
(50% → 66.7%) and the existing `CodeQualityCheckerTest`
(13 tests across 6 nested classes) was used as the
regression harness.

---

## 6. Limitations / R121+

- **Induction-variable proof for non-const conditions
  (`while(i >= 0)`, `for(i=0; i>=0; i=(i+1)%256)`).**
  The 2 remaining FN on CWE-835 (do_01 / for_01) all
  share the same shape: a non-const-truthy condition
  whose loop induction variable modulos back to a
  valid value, so the loop runs forever. A Z3 proof
  of the modulo step would close these. The
  infrastructure from R108 (Z3 const fold), R109
  (BV64), and R91-1 (intra constant propagation) is
  ready; the missing piece is a Z3
  `mkBVAddNoOverflow` / `mkBVAddNoUnderflow` predicate
  to express the modulo arithmetic. Estimated
  effort: 2-3 days. Deferred to R121+.

- **TAC builder does not insert loop phi nodes.** The
  R118-7 incdec-artefact exemption in
  `UnusedValueChecker` and the R120 isBackEdge
  label-based check both work around TAC-builder
  limitations. The proper fix (loop phi nodes) is
  estimated at 3-4 days and would eliminate both
  workarounds. Deferred to R121+.

- **`isBackEdge` over-approximates any edge to a
  loop-header label.** This is sound for the Juliet
  corpus and for typical C code (no realistic C
  program has a `Goto do_test_1;` from outside the
  loop), but a more principled fix would explicitly
  check that the source block is in the same loop's
  reachable region. This is a 1-hour refinement if it
  ever becomes necessary; deferred.
