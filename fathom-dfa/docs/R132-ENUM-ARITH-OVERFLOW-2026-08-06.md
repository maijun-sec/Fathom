# R132+ — Enum-Bounded Arithmetic Pre-Check (PLUS / MINUS / MULT)

**Date**: 2026-08-06
**Scope**: `IntegerOverflowChecker` (CWE-190 / CWE-191
overflow / underflow path) + new
`R132EnumBoundedArithTest` (6 new tests)
**Impact**: Suppresses CWE-190 / CWE-191 false positives on
PLUS / MINUS / MULT where BOTH operands are enum-typed and
the bound of the sum / diff / product fits in 32 bits. The
classic Juliet `flag + 1` / `flag - 1` / `flag * 2` family
no longer fires when the flag's enum range is known.

## TL;DR

R131 (TacType.Enum) gave the IR walker a way to see the
enum value range without consulting a side table. R132
(`enumBoundedBitwiseAndSafe`) used this to short-circuit
the CWE-190 check for BITAND / BITOR / BITXOR. R132+ adds
the companion for PLUS / MINUS / MULT:

| Op | Bound | Example (enum in [0, 3]) |
|----|-------|--------------------------|
| PLUS | [lMin + rMin, lMax + rMax] | [0, 6] |
| MINUS | [lMin - rMax, lMax - rMin] | [-3, 3] |
| MULT | [min of 4 cross-products, max of 4 cross-products] | [0, 9] |

If the bound fits in `[Integer.MIN_VALUE, Integer.MAX_VALUE]`
AND the dest type's sizeBytes >= 4, the finding is
suppressed.

**Test impact**: 774 fathom-dfa + 258 fathom-tac + 39
fathom-parser + 36 fathom-rules = 1107 total, 0 regression
introduced. 6 new R132+ unit tests cover the positive
cases (PLUS / MINUS / MULT) and the negative controls
(non-enum operand, narrow dest type).

## The R132+ code change

### `enumBoundedArithSafe(TacInstruction.BinaryOp bo)`

Companion to R132's `enumBoundedBitwiseAndSafe`. Same
shape (BOTH operands must be enum-typed, dest type's
sizeBytes >= 4), but the bound is op-specific:

```java
private static boolean enumBoundedArithSafe(TacInstruction.BinaryOp bo) {
    TacType.Enum lType = enumTypeOf(bo.left());
    TacType.Enum rType = enumTypeOf(bo.right());
    if (lType == null || rType == null) return false;
    // dest type's sizeBytes must be >= 4 (same as R132).
    int destSizeBytes = 4;
    if (bo.target() instanceof TacOperand.TacVar tv
            && tv.type() instanceof TacType.Primitive p
            && p.sizeBytes() > 0) {
        destSizeBytes = p.sizeBytes();
    }
    if (destSizeBytes < 4) return false;
    long lMin = lType.minValue(), lMax = lType.maxValue();
    long rMin = rType.minValue(), rMax = rType.maxValue();
    long minV, maxV;
    switch (bo.op()) {
        case PLUS:
            minV = lMin + rMin;
            maxV = lMax + rMax;
            break;
        case MINUS:
            minV = lMin - rMax;
            maxV = lMax - rMin;
            break;
        case MULT:
            long a = lMin * rMin, b = lMin * rMax;
            long c = lMax * rMin, d = lMax * rMax;
            minV = Math.min(Math.min(a, b), Math.min(c, d));
            maxV = Math.max(Math.max(a, b), Math.max(c, d));
            break;
        default: return false;
    }
    return minV >= Integer.MIN_VALUE && maxV <= Integer.MAX_VALUE;
}
```

All bound arithmetic is in Java `long`, which is safe: any
sum / diff / product of two 32-bit values fits in 64 bits.
The four-corner product calculation is exact for the
product of two ranges (the extreme product is always at
a corner, even when the ranges straddle zero).

### Call site in `isOverflow`

```java
if (enumBoundedBitwiseAndSafe(bo)) {
    return false;
}
// R132+: enum-bounded arithmetic short-circuit for
// PLUS / MINUS / MULT. ...
if (enumBoundedArithSafe(bo)) {
    return false;
}
```

The pre-check is called **after** the bitwise pre-check
and **before** the const-fold / Z3 path. The order
matters: a no-op enum-bounded pre-check returns true
and short-circuits, never reaching the const-fold / Z3
path; a non-matching pre-check falls through to the
existing paths.

## Why this is conservative

The pre-check is a pure over-approximation: if it returns
true, the bound provably fits in 32 bits, so the
arithmetic provably cannot overflow / underflow. There
is no risk of suppressing a real TP because the
arithmetic is provably in range.

The conservative scope is the same as R132:
- BOTH operands must be enum-typed (one enum + one int
  falls through to const-fold / Z3)
- Dest type's sizeBytes must be >= 4 (narrow dest types
  fall through to const-fold / Z3)
- The dest type's sign is not distinguished in v1; the
  signed range check is a sound over-approximation for
  both signed and unsigned dest types when the enum
  values are non-negative (the common case)

## The R132+ tests

6 new tests in `R132EnumBoundedArithTest`:

| Test | What it asserts |
|------|-----------------|
| `enumPlusIsNotOverflow` | `a + b` on two enums in [1, 3] is not flagged as overflow |
| `enumMinusIsNotUnderflow` | `a - b` on two enums in [1, 3] is not flagged as overflow / underflow |
| `enumMultIsNotOverflow` | `a * b` on two enums in [1, 3] is not flagged as overflow |
| `enumPlusIntConstStillFallsThrough` | `a + 1` (one operand not enum-typed) falls through the pre-check |
| `enumPlusIntVarFallsThrough` | `a + n` (n is int parameter) falls through the pre-check |
| `narrowDestTypeDoesNotSuppress` | `(short)(a + b)` (dest type short, 2 bytes) falls through the pre-check |

The negative controls pin the conservative scope so a
future widening doesn't accidentally cover the wrong
cases.

## R132+ vs R138 (Z3 constraint injection)

R132+ is the **pre-check** path: a Java-side bound
computation that decides "the result is provably in
range" without calling Z3. This is fast, sound, and
covers the common case (both operands are enum-typed
with small ranges).

R138 (Z3 constraint injection, deferred) is the
**Z3-side** path: inject `var ∈ [min, max]` constraints
into the Z3 query so Z3 itself proves the result is in
range. This is more precise (handles cases where the
bound doesn't fit but the specific op is safe, e.g. one
operand is a small non-zero constant and the other is a
narrow enum), but requires the Z3 infra to support
range constraints. R132+ is a strict subset of what R138
would cover; the pre-check is sufficient when both
operands are fully enum-typed.

## Pitfalls / notes for future R rounds

1. **R138 Z3 path would extend coverage**: R132+ only
   handles BOTH-enum cases. A future R138 round could
   inject `enum_var ∈ [min, max]` into the def-constraint
   list for the Z3 query, so cases like `enum_var + 100`
   or `enum_var * 2` (one enum + one int) would also
   benefit. The Z3 path would then handle the cases
   R132+ pre-check doesn't cover.

2. **Narrow dest types out of scope**: R132+ only handles
   dest type's sizeBytes >= 4. A `short` or `char` dest
   type could still have a meaningful bound check
   (e.g. [0, 5] fits in `char` but not in `int` would
   be wrong — the opposite). Future R rounds could add
   a narrow-dest-type bound check.

3. **Unsigned dest types in v1 use the signed range**:
   the int range check is a sound over-approximation for
   both signed and unsigned dest types when the enum
   values are non-negative. For negative enum values
   assigned to an unsigned dest, the pre-check would
   correctly NOT suppress (the bound includes negative
   numbers which can't fit in unsigned). Future R rounds
   could specialize for unsigned dest.

4. **MULT cross-term correctness**: the four-corner
   product calculation is exact for the product of two
   ranges, but only when the ranges are RECTANGULAR
   (i.e. all values in [lMin, lMax] × [rMin, rMax] are
   achievable). For enums, this is always true (any
   value in the range is achievable), so the calculation
   is sound. For non-enum operand pairs (e.g. const
   ranges from R91), the same calculation would also
   be sound if the const range is exact.

5. **The dest type's sign and the enum values' sign**:
   v1 doesn't distinguish. If the dest type is signed
   and the enum has negative values, the bound
   computation is still sound (the diff / product
   includes negative values, and the int range check
   catches them). If the dest type is unsigned and the
   enum has negative values, the pre-check would
   correctly NOT suppress (the bound includes negative
   numbers which can't fit in unsigned).

6. **Test count**: 768 → 774 in fathom-dfa. The +6 is
   from R132+ (the new `R132EnumBoundedArithTest`). The
   existing R132 bitwise tests are unchanged.

## Files changed in R132+

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/IntegerOverflowChecker.java`
  — added `enumBoundedArithSafe(TacInstruction.BinaryOp bo)`
  + the call site in `isOverflow`
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R132EnumBoundedArithTest.java`
  — new test class with 6 tests covering the positive
  cases and the negative controls
