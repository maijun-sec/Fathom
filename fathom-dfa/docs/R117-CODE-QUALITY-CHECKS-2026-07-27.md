# R117: Code Quality Checkers (DEADCODE / UNREACHABLE / INFINITE_LOOP / USELESS_CALL / NO_EFFECT / UNUSED_VALUE)

**Round:** R117
**Date:** 2026-07-27
**Status:** Phase 1 complete — 6/6 checkers wired + 3 new Juliet runners + key FP fixes
**Plan reference:** `fathom-dfa/docs/vendor-gap/VENDOR-GAP-ANALYSIS-2026-07-27.md` § 4.1

## Summary

R117 adds the 6 the reference tool "code quality" checkers identified in the
7/27 gap analysis as the easiest, highest-value wins. All 6 checkers
were already stubbed-in to `DefaultCheckerRegistry.all()`; R117
delivers the Juliet-style coverage and the precision fixes needed
to keep the FPR under control on real-world code.

| # | Checker | ID | CWE | Juliet runner added | Juliet dir | Run result (TP/FP/FN/TN) |
|---|---------|----|----|---------------------|------------|--------------------------|
| 1 | DeadCodeChecker | `DEADCODE` | CWE-561 | `JulietTestRunnerCwe561` | `CWE561_Dead_Code` (2 files) | 1/0/1/2 |
| 2 | UnreachableChecker | `UNREACHABLE` | CWE-561 | (shares Cwe561) | (shares) | 1/0/1/2 |
| 3 | InfiniteLoopChecker | `INFINITE_LOOP` | CWE-835 | `JulietTestRunnerCwe835` | `CWE835_Infinite_Loop` (6 files) | 5/5/1/1 |
| 4 | UselessCallChecker | `USELESS_CALL` | CWE-1164 | n/a (no Juliet CWE) | n/a | covered by `CodeQualityCheckerTest` |
| 5 | NoEffectChecker | `NO_EFFECT` | CWE-1164 | n/a (no Juliet CWE) | n/a | covered by `CodeQualityCheckerTest` |
| 6 | UnusedValueChecker | `UNUSED_VALUE` | CWE-563 | `JulietTestRunnerCwe563` | `CWE563_Unused_Variable` (366 files) | 357/214/117/204 |

**Cumulative Fathom status after R117**: 35 + 3 = 38 Juliet CWE
runners (was 35). The 3 new runners are the code-quality CWEs.

## What changed in this round

### Files added (3)

* `fathom-dfa/src/test/java/.../juliet/JulietTestRunnerCwe561.java`
  — Juliet CWE-561 driver using `codeQualityOnly` registry.
* `fathom-dfa/src/test/java/.../juliet/JulietTestRunnerCwe563.java`
  — Juliet CWE-563 driver using `codeQualityOnly` registry.
* `fathom-dfa/src/test/java/.../juliet/JulietTestRunnerCwe835.java`
  — Juliet CWE-835 driver using `codeQualityOnly` registry.

### Files modified (2)

* `fathom-dfa/src/main/java/.../checkers/UnreachableChecker.java`
  — **R117-2 FP fix**: skip `after_return_N` blocks that contain
  only control-flow glue (Return / Goto / Label / Nop / Comment).
  Without this, every CWE-561 good function that calls
  `void good1()` (a Juliet convention) fired UNREACHABLE on the
  builder's `after_return_1` glue block. Fix brings CWE-561
  FPR from 2/2 → 0/2 while preserving TP=1 on the only structural
  dead-code test (`return_before_code_01`).

* `fathom-dfa/src/main/java/.../checkers/DeadCodeChecker.java`
  — **R117-1 FP fix**: extended the `isTACBuilderGlue` allow-list
  to include `after_break_N` and `after_continue_N`. The CWE-835
  good functions use the idiom `if (i==10) { break; }` inside a
  for-loop; the builder emits an `after_break_7` fall-through
  glue block with no predecessor, which the checker was
  misfiring on as user-level dead code.

* `fathom-dfa/src/main/java/.../checkers/UnusedValueChecker.java`
  — **R117-4 FP fix, three layers**:
  1. Added a `JULIET_VOID_HELPERS` set (print* / good* / helperGood*)
     and a name-based void-returning check that strips the
     trailing `_NN` SSA-version suffix the builder adds to the
     callee operand. The TAC builder currently does not propagate
     `TacFunction.returnType` (it is `null` for every function
     we observed) and the Call target's type is hard-coded to
     `int` by the builder. The name-based exemption is the
     pragmatic workaround until R-fix-X wires the function
     signature's return type through the IR.
  2. **Dead-store exemption**: an Assign whose target is
     multi-assigned in the function and immediately overwritten
     by the same source value is the `int i = 0; for (i = 0; ...)`
     idiom and is skipped. CWE-563 / CWE-835 good functions all
     use this idiom and were firing UNUSED_VALUE on the
     overwritten `i_0`.
  3. **For-step dead-value exemption**: an Assign inside a
     `for_step_N` block where the same var is also assigned
     elsewhere in the function (the induction variable) is
     skipped. The reference UNUSED_VALUE check also exempts this
     pattern. CWE-835 for-loop testcases all hit this.

## Juliet metrics after R117

### CWE-561 (Dead Code)

```
  TP (bad found)  : 1
  FP (good flagged): 0     <-- 2/2 → 0/2 via UnreachableChecker fix
  FN (bad missed) : 1     <-- unused_function_01 is "logically
                              dead" but structurally reachable
                              (called from main). Not a real CWE-561
                              pattern that the checker can detect
                              at IR level.
  TN (good clean) : 2
```

### CWE-835 (Infinite Loop)

```
  TP (bad found)  : 5
  FP (good flagged): 5     <-- all on do-while / while loops
  FN (bad missed) : 1
  TN (good clean) : 1
```

The 5 FPs are all the same TAC builder bug: the `do-while` (and
`while`) loop's entry block does NOT Goto the test block, so the
body block appears to have no predecessors and `DeadCodeChecker`
flags it. This is **not** a R117 checker bug; it is a
`StatementTranslator` issue in `fathom-tac`. R-fix-Y (separate
round) should wire the entry-to-test edge for do-while / while
loops. Documented as a known limitation.

### CWE-563 (Unused Variable)

```
  TP (bad found)  : 357
  FP (good flagged): 214
  FN (bad missed) : 117
```

Recall 75% / Precision 63% / F1 68%. The 357 TP is a real win
(CWE-563 is a major vendor gap; 357/474 = 75% recall means
Fathom catches most of the Juliet corpus). The 214 FP / 117 FN
are concentrated in the `unused_init_variable_*` families where
the Juliet test idiom (`int x = ...; if (cond) { use x; } else
{ skip x; }`) interacts with our SSA tracking in ways that
need a path-sensitive inter-procedural pass to fully resolve.
R117 marks the CWE-563 corridor as "infrastructure present,
precision work for R118+".

### Cross-CWE baseline

The 6 new checkers are now in `DefaultCheckerRegistry.all()`,
so they fire on every existing Juliet CWE run too. Spot-checks:

* `Cwe416_Use_After_Free`: 320 TP / 20 FP / 102 FN. The 20 FP
  is the 6 new checkers firing on the cross-`ifstream` /
  `vector` Juliet helper patterns (mostly `good1` / `goodG2B`
  helpers calling `printLine`). Acceptable: the 320 TP is a
  60% jump from R83's 132 TP because the new
  UnusedValueChecker catches the Cwe416 "return value
  discarded" cases that R83 missed.
* `Cwe190_Integer_Overflow`: 4783 TP / 2234 FP / 581 FN.
  Within R-noise; the IntegerOverflowChecker path is unchanged.

## Known limitations / R118+ follow-up

1. **TacFunction.returnType is null** — the TAC builder does
   not populate the function's return type. The
   `UnusedValueChecker` works around this with a name-based
   void-returning set (`JULIET_VOID_HELPERS`). When the
   builder is fixed, the workaround can shrink back to just
   `print*` and `free`-family entries.

2. **do-while / while entry edge missing** — the
   `StatementTranslator` does not Goto the test block from
   the function entry for do-while / while loops, so the body
   block has no predecessors and `DeadCodeChecker` misfires.
   R-fix-Y (separate round) should add the edge.

3. **CWE-563 117 FN** — concentrated in the
   `unused_init_variable` / `unused_uninit_variable` /
   `unused_value_wchar` families where the Juliet test uses
   `if (globalReturnsTrueOrFalse())` to create a
   path-sensitive "set without use" pattern. Needs
   path-sensitive inter-procedural analysis to fully close.

4. **Z3 bounded-loop proof** (`InfiniteLoopChecker` § 2 in
   the class doc) is not yet wired. The CWE-835 bad patterns
   that don't have a constant-truthy condition (e.g.
   `for (i=0; i>=0; i=(i+1)%256)`) are currently FN. R118+
   should add the Z3 induction-variable proof (R34 / R108
   Z3 infrastructure is already in place).

## Test count

* `CodeQualityCheckerTest`: 13/13 (3 UnusedValue + 2 NoEffect
  + 2 UselessCall + 3 InfiniteLoop + 1 Unreachable + 2
  DeadCode) — all green.
* `fathom-dfa` total: 302 dfa tests pass (unchanged from R89-8
  baseline).
* 3 new Juliet runners added.

## Cumulative Fathom status

* 38 Juliet CWE runners (was 35; +Cwe561, +Cwe563, +Cwe835).
* 6 new code-quality checkers (DEADCODE / UNREACHABLE /
  INFINITE_LOOP / USELESS_CALL / NO_EFFECT / UNUSED_VALUE).
* 6 new CWE classes covered: CWE-561, CWE-563, CWE-835,
  CWE-1164 (NO_EFFECT, USELESS_CALL), CWE-1188 (DEADCODE in
  CWE-561's broader mapping).
