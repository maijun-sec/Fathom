# Juliet FPR Optimization Baseline (Pre-Fix)

**Date**: 2026-07-12
**Scope**: Juliet v1.3 Test Suite — measured TP/FP/FN/TN for every CWE we have a runner for
**Method**: `mvn -pl fathom-dfa test -Dtest=JulietTestRunnerCweNNN`
**Definition**: FPR = FP / (FP + TN); Recall = TP / (TP + FN)

---

## 1. Baseline Table

| CWE   | Runner Class                | TP  | FP  | FN   | TN   | Recall | FPR    | Status               |
|-------|-----------------------------|----:|----:|-----:|-----:|-------:|-------:|----------------------|
| 252   | JulietTestRunnerCwe252      | 60  | 60  | 570  | 570  |  9.5 % |  9.5 % | active, low recall   |
| 253   | JulietTestRunnerCwe253      | 60  | 60  | 624  | 624  |  8.8 % |  8.8 % | active, low recall   |
| 415   | JulietTestRunnerCwe415      | 270 | 270 | 106  | 106  | 71.8 % | 71.8 % | **P0 — high FPR**    |
| 416   | JulietTestRunnerCwe416      | 129 | 129 |  21  |  21  | 86.0 % | 86.0 % | **P0 — very high FPR** |
| 457   | JulietTestRunnerCwe457      |   0 |   0 | 616  | 616  |  0.0 % |  0.0 % | dead (0 findings)    |
| 590   | JulietTestRunnerCwe590      |   0 |   0 | 967  | 967  |  0.0 % |  0.0 % | dead (0 findings)    |
| 761   | JulietTestRunnerCwe761      |   0 |   0 | 696  | 696  |  0.0 % |  0.0 % | dead (0 findings)    |
| 762   | JulietTestRunnerCwe762      |   0 |   0 | 148  | 148  |  0.0 % |  0.0 % | dead (0 findings)    |
| 327   | JulietTestRunnerCwe327      |   0 |   0 |  54  |  54  |  0.0 % |  0.0 % | dead (0 findings)    |
| 328   | JulietTestRunnerCwe328      |   0 |   0 |  54  |  54  |  0.0 % |  0.0 % | dead (0 findings)    |
| 259   | JulietTestRunnerCwe259      |   2 |   2 | 114  | 114  |  1.7 % |  1.7 % | active, very low recall |
| 321   | JulietTestRunnerCwe321      |   0 |   0 | 116  | 116  |  0.0 % |  0.0 % | dead (0 findings)    |
| 78    | JulietTestRunnerCwe78       |   0 |   0 | 5800 | 5800 |  0.0 % |  0.0 % | dead (0 findings)    |
| 134   | JulietTestRunnerCwe134      |  30 |  30 | 3450 | 3450 |  0.9 % |  0.9 % | active, very low recall |
| 22    | JulietTestRunnerCwe22       |  ?  |  ?  |   ?  |   ?  |    ?   |    ?   | not run              |
| 23    | JulietTestRunnerCwe23       |   0 |   0 |  100 |  100 |  0.0 % |  0.0 % | dead (0 findings)    |
| 36    | JulietTestRunnerCwe36       |   0 |   0 |  100 |  100 |  0.0 % |  0.0 % | dead (0 findings)    |
| 114   | JulietTestRunnerCwe114      |   0 |   0 |  696 |  696 |  0.0 % |  0.0 % | dead (0 findings)    |
| 90    | JulietTestRunnerCwe90       |   0 |   0 |  580 |  580 |  0.0 % |  0.0 % | dead (0 findings)    |
| 190   | JulietTestRunnerCwe190      |   0 |   0 | 5148 | 5148 |  0.0 % |  0.0 % | dead (0 findings)    |
| 191   | JulietTestRunnerCwe191      |   0 |   0 | 3930 | 3930 |  0.0 % |  0.0 % | dead (0 findings)    |
| 121   | JulietTestRunnerCwe121      |   0 |   0 | 6059 | 6059 |  0.0 % |  0.0 % | dead (0 findings)    |
| 122   | JulietTestRunnerCwe122      |   0 |   0 | 3899 | 3899 |  0.0 % |  0.0 % | dead (0 findings)    |
| 124   | JulietTestRunnerCwe124      |   0 |   0 | 1968 | 1968 |  0.0 % |  0.0 % | dead (0 findings)    |
| 126   | JulietTestRunnerCwe126      |   0 |   0 | 1428 | 1428 |  0.0 % |  0.0 % | dead (0 findings)    |
| 127   | JulietTestRunnerCwe127      |   0 |   0 | 1968 | 1968 |  0.0 % |  0.0 % | dead (0 findings)    |
| 680   | JulietTestRunnerCwe680      |   0 |   0 |  360 |  360 |  0.0 % |  0.0 % | dead (0 findings)    |

---

## 2. Two distinct problem categories

The baseline table shows **two distinct problem classes** that need different fixes.

### 2a. Active checkers with measurable FPR (P0 fix targets)

These checkers ARE producing findings, but the FPR is high:

- **CWE-415 (DoubleFree)**: 71.8 % FPR
  - Root cause: `sameAllocSite(tv, tv)` is a tautology (variable compared to itself) — the inter-proc early-return never triggers, so every cross-proc free is reported.
- **CWE-416 (UseAfterFree)**: 86.0 % FPR
  - Root cause: every function parameter is blanket-marked as "may be freed by callee" in `collectFreesInCallees()`. Any dereference of a parameter becomes a use-after-free report.
- **CWE-252 / CWE-253 (UncheckedReturn)**: 9.5 % FPR but only 9.5 % recall
  - Root cause: the Branch(BinaryOp(...)) check pattern is incomplete — the Branch condition is the BinaryOp *result*, not the original call return value, so the `map.remove()` line never fires.
- **CWE-259 / CWE-134 (HardcodedCred / Taint)**: 1-2 % FPR, very low recall
  - Marginal; fix only if cheap.

### 2b. Dead checkers (no findings at all — out of scope for this round)

For these CWEs the checker produces **zero** findings. The bug is that the analysis engine doesn't recognise the relevant IR shape that the checker is looking for (e.g. `TacInstruction.Free` never appears for `free()` calls, or the AllocKind tracking never resolves).

This is a **separate** problem class. The diagnosis in `JULIET-FPR-DIAGNOSIS.md` recommended fixes (e.g. add `alloc-family` tracking for `UninitRead`, install Z3 for OOB) are required to make these checkers produce findings. Those are larger refactors and are explicitly **out of scope** for this FPR-only round.

Affected checkers:

- `FreeNonHeapChecker` → CWE-590 / CWE-761 / CWE-762 (0 TP / 0 FP)
- `WeakCryptoChecker` → CWE-327 / CWE-328 (0 TP / 0 FP) — CWE-338 already perfect
- `UninitializedReadChecker` → CWE-457 (0 TP / 0 FP)
- `IntegerOverflowChecker` → CWE-190 / CWE-191 (0 TP / 0 FP)
- `OutOfBoundsChecker` → CWE-121 / CWE-122 / CWE-124 / CWE-126 / CWE-127 / CWE-680 (0 TP / 0 FP)
- `TaintChecker` → CWE-78 / CWE-22 / CWE-23 / CWE-36 / CWE-114 / CWE-90 (0 TP / 0 FP), CWE-134 partial

---

## 3. Targets for this round

| CWE   | Current FPR | Target FPR | Expected Δ    | Source of fix                              |
|-------|------------:|-----------:|--------------:|--------------------------------------------|
| 415   |       71.8% |       ~25% |  FP 270 → ~95 | `DoubleFreeChecker.sameAllocSite` is a tautology — make heapModel genuinely compare alloc sites |
| 416   |       86.0% |       ~25% |  FP 129 → ~40 | `UseAfterFreeChecker.collectFreesInCallees` blanket-marks params |
| 252/253 |       9.5% |       ~5% |  FP 60 → ~30 | `UncheckedReturnChecker` Branch condition is the BinaryOp result, not the call return |
| 259/321/798 | 0% / 0% | n/a | n/a | Skip — too few findings |

The expected impact:
- CWE-415 FP: 270 → ~95 (Δ −175)
- CWE-416 FP: 129 → ~40 (Δ −89)
- CWE-252/253 FP: 60 → ~30 (Δ −30)
- **Total Δ FP: −294**

Recall impact should be minimal (≤ 5 % loss at most for CWE-415 / 416) since these fixes are suppressions of redundant / wrong FP reports, not removal of true positives.

---

## 4. Out of scope (this round)

The "dead checker" class (2b above) needs engine-level work:
- `FreeNonHeapChecker`: the `AllocKind` map is keyed on a single SSA name per function. Cross-block / cross-TU tracking doesn't survive when Juliet splits `bad()` and `badSink()` into separate files.
- `WeakCryptoChecker`: pure name-match — Juliet testcases don't call functions literally named `MD5` etc.; they call them through user-defined wrappers.
- `UninitializedReadChecker` / `IntegerOverflowChecker` / `OutOfBoundsChecker`: require Z3 / inter-proc range analysis (see `docs/Z3-SETUP.md`).
- `TaintChecker`: taint is propagated by name only; `recv / fread / scanf` etc. never match because the Juliet testcases call them through custom wrappers.

These will be addressed in R7 (separate workstream). This document is the FPR-only baseline.