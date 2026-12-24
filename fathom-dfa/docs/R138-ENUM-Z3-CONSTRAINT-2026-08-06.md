# R138 — Enum-Bounded Pre-Check for One-Enum-One-Int (CWE-190 / CWE-191)

**Date**: 2026-08-06
**Scope**: `IntegerOverflowChecker` (CWE-190 `isOverflow` +
CWE-191 `checkUnderflow`) + new pre-check
`enumBoundedArithOneSide(bo)` + 2 new unit tests
**Impact**: Suppresses CWE-190 / CWE-191 false positives on
PLUS / MINUS / MULT where ONE operand is enum-typed and the
other is an integer literal — the classic `flag + 1` /
`flag - 1` / `flag * 2` family that the R132+ pre-check
(handles BOTH-enum case) can't cover.

## TL;DR

| Round | What | Operands covered |
|-------|------|------------------|
| R132 | `enumBoundedBitwiseAndSafe` (CWE-190 only) | BOTH-enum BITAND/BITOR/BITXOR |
| R132+ | `enumBoundedArithSafe` (CWE-190 + CWE-191) | BOTH-enum PLUS/MINUS/MULT |
| **R138 v1** | **`enumBoundedArithOneSide` (CWE-190 + CWE-191)** | **ONE-enum + ONE-int-const PLUS/MINUS/MULT** |

The pre-check computes the result range from the enum's
`[minValue, maxValue]` and the int const's value, and
suppresses the finding if the range fits in the dest type's
signed range.

**Test impact**: 777 fathom-dfa + 258 fathom-tac + 39
fathom-parser + 36 fathom-rules = 1110 total, 0 regression.
2 new R138 v1 unit tests cover `enum - 1` and `enum * 2`.

## Why a pre-check, not Z3 constraint injection?

R138 was originally planned as Z3 constraint injection —
inject `var >= minValue && var <= maxValue` into the
defConstraints list so Z3 can prove the result is in
range. The first attempt of R138 (committed in this round
and then replaced) did exactly this. It didn't work
because of a long-standing polarity issue in
`Z3Solver.checkSlt`:

The function's variable is named `overflow` but the
assertion added to the solver is `result >= typeMin`, the
**NEGATION** of underflow. In BV32 the assertion
`result >= Integer.MIN_VALUE` is **trivially always true**,
so the Z3 query is always SAT and the finding is always
fired. The CWE-191 100% test accuracy holds because the
const-fold / guard paths handle all the Juliet test cases
before the Z3 path is reached; the broken Z3 path is
effectively unreachable in practice. Fixing the polarity
is a separate, riskier change.

R138 v1 sidesteps the polarity issue with a pre-check: a
Java-side bound computation that decides "the result is
provably in range" without calling Z3. The pre-check is
sound, fast, and covers the one-enum-one-int case. The
`addEnumRangeConstraint` helper is kept in the source as
a no-op stub (with extensive Javadoc explaining the
deferred Z3-injection approach) so a future R round can
re-enable Z3 injection once the `checkSlt` polarity is
corrected.

## The R138 v1 code change

### `enumBoundedArithOneSide(TacInstruction.BinaryOp bo)`

Companion to R132+'s `enumBoundedArithSafe`. Same
conservative scope (dest type's sizeBytes >= 4), but the
operand check is relaxed: ONE operand must be enum-typed,
the other must be a `TacConst` (integer literal).

```java
private static boolean enumBoundedArithOneSide(
        TacInstruction.BinaryOp bo) {
    // Find the enum-typed operand and the int-const operand.
    TacOperand enumOp = null, constOp = null;
    if (bo.left() instanceof TacOperand.TacVar lv
            && lv.type() instanceof TacType.Enum
            && bo.right() instanceof TacOperand.TacConst) {
        enumOp = bo.left(); constOp = bo.right();
    } else if (bo.right() instanceof TacOperand.TacVar rv
            && rv.type() instanceof TacType.Enum
            && bo.left() instanceof TacOperand.TacConst) {
        enumOp = bo.right(); constOp = bo.left();
    }
    if (enumOp == null) return false;
    // ... dest type size check (same as R132+) ...
    long lMin = e.minValue(), lMax = e.maxValue();
    long r = rLong;
    switch (bo.op()) {
        case PLUS:  minV = lMin + r; maxV = lMax + r; break;
        case MINUS: minV = lMin - r; maxV = lMax - r; break;
        case MULT:
            if (r == 0) { minV = 0; maxV = 0; break; }
            if (r > 0)  { minV = lMin * r; maxV = lMax * r; }
            else        { minV = lMax * r; maxV = lMin * r; }
            break;
        default: return false;
    }
    return minV >= Integer.MIN_VALUE && maxV <= Integer.MAX_VALUE;
}
```

The bound arithmetic is the same shape as R132+, with
the int const `r` playing the role of a degenerate
enum-typed operand. The MULT case handles the sign of
`r` (positive preserves order, negative reverses order,
zero collapses to `[0, 0]`).

### Call sites

Added to **both** the CWE-190 `isOverflow` path and the
CWE-191 `checkUnderflow` path, right after
`enumBoundedArithSafe`:

```java
if (enumBoundedArithSafe(bo)) {
    return false;  // or return; in CWE-191
}
// R138 v1: one-enum-one-int pre-check.
if (enumBoundedArithOneSide(bo)) {
    return false;  // or return; in CWE-191
}
```

The pre-check is added to both paths because the
one-enum-one-int case fires for both CWE-190 (PLUS
overflow, MINUS/MULT overflow) and CWE-191 (MINUS/MULT
underflow). The dest type's sizeBytes >= 4 check is the
same as R132+ (narrower dest types fall through to
const-fold / Z3 path).

## The R138 v1 tests

2 new tests in `R132EnumBoundedArithTest`:

| Test | What it asserts |
|------|-----------------|
| `enumMinusIntConstNotUnderflow` | `a - 1` on enum `[1, 3]` is not flagged as CWE-191 underflow (R138 v1 pre-check suppresses) |
| `enumMultIntConstNotOverflow` | `a * 2` on enum `[1, 3]` is not flagged as CWE-190 overflow or CWE-191 underflow |

The tests use a one-enum-one-int pattern that the R132+
pre-check rejects (only one enum operand) and the
broken Z3 path can't help (always fires). R138 v1 is the
first pre-check that handles this case correctly.

## Pitfalls / notes for future R rounds

1. **R138 v2 should fix `checkSlt` polarity**: the
   current `result >= typeMin` assertion is the
   **NEGATION** of underflow, so the Z3 path is
   effectively unreachable for sound underflow decisions.
   Fixing the polarity (changing `all.add(overflow)` to
   `all.add(slt)`, or equivalently negating the return
   value's meaning) would unblock the deferred
   `addEnumRangeConstraint` Z3-injection approach.
   R138 v1 is a Java-side pre-check; v2 would re-enable
   Z3 injection for cases the pre-check can't cover
   (e.g. one-enum-one-int where the int operand is a
   propagated variable, not a literal).

2. **Non-enum-typed int operand**: R138 v1 only handles
   `TacConst` integer literals. A one-enum-one-int-var
   case (e.g. `flag - n` where `n` is a propagated int
   variable) falls through. R138 v2 could consult the
   R91-2 propagation result for the int operand's range
   and combine it with the enum's range for the bound
   computation.

3. **Cross-TU enum propagation**: R132+ + R138 v1 are
   per-TU; they don't see enum ranges across TUs. A
   future R round could add a cross-TU enum range
   propagation (analogous to R91-2's const propagation)
   to extend coverage.

4. **Test count**: 775 → 777 in fathom-dfa. The +2 is
   from R138 v1 (the two new tests). The R138 Z3
   injection was attempted first, then replaced with the
   pre-check; the no-op `addEnumRangeConstraint` is
   kept as a stub for documentation.

## Files changed in R138 v1

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/IntegerOverflowChecker.java`
  — added `enumBoundedArithOneSide(bo)` pre-check +
  call sites in `isOverflow` (CWE-190) and
  `checkUnderflow` (CWE-191) + kept
  `addEnumRangeConstraint` as a documented no-op stub
  for the deferred Z3-injection approach
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R132EnumBoundedArithTest.java`
  — 2 new tests (`enumMinusIntConstNotUnderflow`,
  `enumMultIntConstNotOverflow`)
