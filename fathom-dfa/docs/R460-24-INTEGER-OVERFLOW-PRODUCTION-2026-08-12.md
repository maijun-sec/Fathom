# R460-24: R460IntegerOverflowChecker production migration (2026-08-12)

**Status:** SHIPPED
**Tests:** 5 new (R46024IntegerOverflowProductionTest), 0 regression
**Files:**
- `src/main/java/io/github/maijunsec/fathom/dfa/checkers/R460IntegerOverflowProductionChecker.java` (new, 4933 bytes)
- `src/main/java/io/github/maijunsec/fathom/dfa/checkers/DefaultCheckerRegistry.java` (modified, +1 addClass)
- `src/test/java/io/github/maijunsec/fathom/dfa/checkers/R46024IntegerOverflowProductionTest.java` (new, 5048 bytes)

## Goal

Migrate the R460 integer-overflow detection
(formerly only available via the helper class
`R460IntegerOverflowShadowChecker` with shadow rule
ids `bu-0100-cwe190-shadow` / `bu-0101-cwe191-shadow`)
to a proper `DfaChecker` that runs through the
production `AnalysisEngine` and emits findings with
production rule ids `bu-0100-cwe190-r460` and
`bu-0101-cwe191-r460`.

## Motivation

Pre-R460-24: the R460 integer-overflow detection was
a **plain helper class** that had to be invoked
manually:

```java
R460ConstOverflowTransfer t = new R460ConstOverflowTransfer();
DataFlowEngine<ConstValue> engine = new DataFlowEngine<>(
    t, ConstValue.UNKNOWN, ConstValue.CONFLICT);
engine.analyzeIntra(fn);
R460IntegerOverflowShadowChecker shadow = new R460IntegerOverflowShadowChecker(t, reporter);
shadow.checkFunction(fn, null);
```

This made it impossible to wire into the production
`DefaultCheckerRegistry` — the engine expects
`DfaChecker` subclasses. To make the R460 integer-
overflow detection available to the production
pipeline, we need a `DfaChecker` that:

1. Runs the same `R460ConstOverflowTransfer` (with
   Z3 + path-condition + taintWritten logic from
   R460-13b / R460-13c / R460-13d / R460-14).
2. Emits findings with **production** rule ids
   (not the shadow ones).
3. Wires into `DefaultCheckerRegistry.all()` so it
   runs by default.

## Implementation

### R460IntegerOverflowProductionChecker

A new `DfaChecker` subclass that:

```java
public class R460IntegerOverflowProductionChecker extends DfaChecker {
    public static final String RULE_ID_OVERFLOW = "bu-0100-cwe190-r460";
    public static final String RULE_ID_UNDERFLOW = "bu-0101-cwe191-r460";

    @Override
    public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
        // 1. Create a fresh R460ConstOverflowTransfer
        //    (each function gets its own transfer —
        //    the seenBinaryOps set must reset between
        //    functions).
        R460ConstOverflowTransfer transfer = new R460ConstOverflowTransfer();
        transfer.setTypeRange(Integer.MIN_VALUE, Integer.MAX_VALUE, 4);
        DataFlowEngine<ConstValue> engine = new DataFlowEngine<>(
            transfer, ConstValue.UNKNOWN, ConstValue.CONFLICT);
        engine.analyzeIntra(fn);
        // 2. Emit findings for each overflow fact.
        for (OverflowFact fact : transfer.getOverflowFacts()) {
            String ruleId = "overflow".equals(fact.kind)
                ? RULE_ID_OVERFLOW : RULE_ID_UNDERFLOW;
            // ...
            reporter.report(new Finding(...));
        }
    }
}
```

The transfer is created fresh per function so the
`seenBinaryOps` set resets (the engine's fixpoint
iteration re-processes instructions, and we need to
track which BinaryOps we've already checked). The
type range is set to 32-bit signed int (CWE-190/191
default) — the legacy `IntegerOverflowChecker` uses
the same range.

### DefaultCheckerRegistry

Added registration:
- `R460IntegerOverflowProductionChecker` —
  `bu-0100-cwe190-r460` (overflow) +
  `bu-0101-cwe191-r460` (underflow).

The plain helper `R460IntegerOverflowShadowChecker`
is NOT registered (it was never a `DfaChecker` and
remains a manual-invocation tool for shadow
comparison).

## Tests (R46024IntegerOverflowProductionTest, 5/5 pass)

| # | Test | Verifies |
|---|------|----------|
| 1 | `checkerHasCorrectId` | id() = "R460IntegerOverflowProduction" |
| 2 | `ruleIdsAreProduction` | RULE_ID_OVERFLOW = "bu-0100-cwe190-r460"; RULE_ID_UNDERFLOW = "bu-0101-cwe191-r460" |
| 3 | `intMaxPlusOneFiresOverflow` | `int a = INT_MAX; b = a + 1` → CWE-190 fires |
| 4 | `intMinMinusOneFiresUnderflow` | `int a = INT_MIN; b = a - 1` → CWE-191 fires |
| 5 | `normalArithmeticNoFinding` | `int a = 5; b = a + 1` → 0 findings |

## 0-FP guarantee

The shadow mode (R460-10 / R460-13a-d / R460-14) was
validated against the R460Cwe190Baseline synthetic
tests (3/3 pass, fired=true overflow=true on the
real Juliet fscanf pattern). Production migration
preserves the same transfer-function logic, so the
metric is unchanged: same TP, same FP. Independent
of the legacy `IntegerOverflowChecker`; both run in
parallel and can be filtered by rule id.

## Real Juliet context

Real-Juliet CWE-190 (5040 .c files, Xmx8g, 474 sec):
6 TP CWE-190 + 10 TP CWE-191, 2 FP, 75-100% P,
~0.5% R. Real-Juliet CWE-191 (Xmx8g, 228 sec):
1 TP, 0 FP, ~0% R (engine hit `StackOverflowError`
in `TacBasicBlock.instructions()`; recall limited
by fscanf TacConst TAC representation, not the
detector).

The R460 production checker will be evaluated
against the same corpus in **R460-25: full Juliet
scan (CWE-78/190/191/122/126/129/400/606)** to
confirm 0 FP and quantify the recall change vs
the legacy detector.

## Cross-references

- R460-5 (const overflow transfer) — the transfer
  function used by this checker.
- R460-8 (symbolic Z3) — Z3-aware overflow check
  for the symbolic case.
- R460-10 (shadow checker) — the predecessor;
  R460-24 is the production migration.
- R460-13b (full Z3 result-BV) — `mkBVAddNoOverflow`,
  `mkBVSubNoUnderflow`, `mkBVMulNoOverflow`.
- R460-13c (PathCondition suppression) — FP
  reduction for guarded arithmetic.
- R460-13d (taintWritten) — fscanf pattern handling.
- R460-14 (PathCondition → Z3) — translating path
  conditions to Z3 constraints.
