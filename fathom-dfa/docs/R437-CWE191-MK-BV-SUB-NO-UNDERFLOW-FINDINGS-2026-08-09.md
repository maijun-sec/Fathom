# R437 (2026-08-09) — CWE-191 mkBVSubNoUnderflow same-width fix — FINDINGS ONLY (multi-round)

**Date**: 2026-08-09
**Cycle**: 10 (R437)
**Status**: FINDINGS ONLY — needs operand access (multi-round)
**Builds on**: R403 (REVERTED polarity), R409 (narrowingSource flag)

## Background

R403 (2026-08-08) tried to fix the long-standing polarity issue
in `Z3Solver.checkSlt`. The pre-R138 code adds
`mkNot(mkBVSLT(result, typeMin))` which is `result s>= typeMin`
— the **NEGATION** of the underflow hypothesis. In BV32 the
assertion is trivially true, so the Z3 path always returns SAT
and the caller always fires the finding (over-firing on good).

R403 removed the `mkNot` so the hypothesis is the actual
underflow condition (`result s< typeMin`). This works for
**narrowing source types** (char/short → int result): the
promotion to BV32 keeps the underflow direction.

For **same-width source** (int source → int result), the
polarity fix is **incomplete** because BV32 two's complement
wrap turns the underflow into a positive value (e.g.
`INT_MIN - 1 = INT_MAX`), and the polarity hypothesis
`result s< INT_MIN` is false for the wrapped result. Z3
returns UNSAT, and the BAD case is silently suppressed.

R403 reverted. R409 (2026-08-08) added a 6-arg
`narrowingSource` parameter to `Z3Solver.checkSlt`:
- `narrowingSource=true` (default) — use the polarity-corrected
  hypothesis (R403 fix)
- `narrowingSource=false` (same-width) — use the pre-R138
  `mkNot(slt)` always-true assertion (preserves "always fire"
  semantics, which is better than the polarity-corrected UNSAT)

R437 candidate: use `mkBVSubNoUnderflow` (Z3 BV predicate that
explicitly tracks signed sub overflow) for the same-width case
to get sound detection.

## Why R437 can't be a 1-round fix

`mkBVSubNoUnderflow(a, b)` returns true iff `a - b` does NOT
signed-underflow. The hypothesis for underflow would be
`NOT mkBVSubNoUnderflow(data, 1)`, which is true iff
`data = INT_MIN` (the only value that makes `data - 1`
signed-underflow in BV32).

To use this, the Z3 query needs:
1. The DATA BV variable (operands of the subtraction)
2. The SUBTRACTOR BV variable (the constant 1)
3. The signed-min BV constant (INT_MIN)

Currently `Z3Solver.checkSlt` and `TacToZ3.checkSlt` only have
the RESULT BV expression (a post-subtraction value, with the
wrap already baked in). The operands are not threaded through.

To implement R437 properly, the caller
(`IntegerOverflowChecker.checkUnderflow`) would need to:
1. Convert the BinaryOp's `left()` and `right()` operands to Z3
   BV expressions (which TacToZ3 already does for other
   queries, but not for checkSlt)
2. Thread them into a new `checkSltSameWidth` overload
3. Add `mkBVSubNoUnderflow(leftBv, rightBv) = false` as the
   underflow hypothesis

The full chain is ~30-50 lines of code spread across 3 files
(TacToZ3, Z3Solver, IntegerOverflowChecker), with risk of
breaking the existing 5-arg/6-arg `checkSlt` callers and
needing re-baselining of CWE-190/191 + CWE-190 unit tests.

This is a multi-round fix. R437 documents the design and
defers implementation.

## Proposed implementation (R437 deferred to R437+)

```java
// In TacToZ3:
public static String checkSltSameWidth(Object left, Object right,
        int bitWidth, List<Object> defConstraints,
        String modelSummary) {
    Object s = invokeOnContext("mkSolver");
    for (Object c : defConstraints) {
        invokeOnContext("solverAssert", s, c);
    }
    // Signed underflow: (a - b) < INT_MIN
    // Equivalent: NOT mkBVSubNoUnderflow(a, b)
    Object noUnderflow = invokeOnContext(
            "mkBVSubNoUnderflow", left, right, true);
    Object overflow = invokeOnContext("mkNot", noUnderflow);
    invokeOnContext("solverAssert", s, overflow);
    // Check SAT
    Object result = invokeOnContext("solverCheck", s);
    if ("SATISFIABLE".equals(result)) {
        return invokeOnContext("solverModel", s, modelSummary);
    }
    return null;
}
```

And in IntegerOverflowChecker.checkUnderflow:
```java
boolean narrowingSource = ...;
if (!narrowingSource) {
    // R437: sound same-width detection via mkBVSubNoUnderflow
    Object leftBv = TacToZ3.mkBV(bo.left(), bitWidth);
    Object rightBv = TacToZ3.mkBV(bo.right(), bitWidth);
    String model = TacToZ3.checkSltSameWidth(leftBv, rightBv,
            bitWidth, defConstraints, summary);
    if (model != null) {
        reporter.report(new Finding(...));
    }
    return;
}
// else: use existing 6-arg checkSlt with narrowingSource=true
```

This would fix the same-width underflow detection in a sound
way, but requires:
- New `TacToZ3.checkSltSameWidth` method (~30 lines)
- `TacToZ3.mkBV(TacOperand, int)` helper (might already exist)
- `IntegerOverflowChecker.checkUnderflow` dispatch (~10 lines)
- CWE-190/191 re-baselining

## Cumulative state

CWE-191 R432 → R437:
- TP: 2560 → 2560 (0 Δ)
- 0 regression
- 0 fix applied

## Artifacts

- `R437-CWE191-MK-BV-SUB-NO-UNDERFLOW-FINDINGS-2026-08-09.md`
  (this file)
- Confirmed: same-width same-source underflow requires operand
  access in the Z3 query; current signature only has result
- Recommended: defer to a dedicated round with full operator
  threading + CWE-190/191 re-baselining
