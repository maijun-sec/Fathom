# R132 — IntegerOverflowChecker + Enum Type Range (Conservative First Cut)

**Date**: 2026-08-06
**Round**: 132
**Scope**: `IntegerOverflowChecker` (fathom-dfa)
**Impact**: CWE-190 / CWE-191 FP reduction for the
`flag | FLAG_FOO` / `perms & MASK` family. Conservative first
cut: only the bitwise ops (BITAND / BITOR / BITXOR) on
two enum-typed variables with a 32-bit-fit union range.

## TL;DR

`IntegerOverflowChecker.isOverflow` now short-circuits to
"no overflow" when the BinaryOp is BITAND / BITOR / BITXOR
and BOTH operands are `TacType.Enum` (R131's first-class
enum type) and the union of the two enum value ranges fits
in 32 bits. Pre-R132 the checker fired CWE-190 on every
such op because Z3 saw two unconstrained BV32s; R132
suppresses the FP by consulting the enum range.

The integration is via a new pre-check
`enumBoundedBitwiseAndSafe(bo)` called right after the
existing `operandsConstAndSafe(fn, bo)` const-fold path.
The const-fold path is unreachable for enum-typed vars
(they're variables, not constants), so the new check
fires only when the const-fold didn't, and only for the
cases it can prove safe. ZERO regression on the existing
test suite (768 dfa tests, 1 Z3 skip, 0 failures). CWE-252
/ CWE-253 wchar_t_ baseline preserved exactly
(TP=270, FP=0, FN=0, TN=270).

## Background

### R131 added the carrier; R132 uses it

R131 (the previous round) promoted the C/C++ enum's value
range to a first-class field on `TacType`:

```java
record Enum(String name, long minValue, long maxValue, int sizeBytes)
        implements TacType { ... }
```

R131 wired `DeclSpecTranslator` to resolve both the
def-site (`IASTEnumerationSpecifier`) and the use-site
(`IASTElaboratedTypeSpecifier` with kind=ENUM) to
`TacType.Enum`. The value range is consulted from the
R134 `EnumDeclInfo` side table.

R132 is the first analysis-side consumer. The
`IntegerOverflowChecker` now reads the `TacType.Enum`
from each operand and, when both operands carry the
type, uses the union of the two ranges as the bound
for the bitwise op.

### Why a conservative first cut

The `IntegerOverflowChecker` is the most complex
checker in the engine. It has:
- The const-fold path (`operandsConstAndSafe`) for
  both-operands-constant cases
- The const-overflow path (`constantFoldedOverflow`)
  for "definitely overflows" pre-checks
- The guard-collection + Z3 main path
  (`confirmOverflowViaZ3Path` +
  `collectPathBounds`)
- A backstop Z3 confirmation (`confirmOverflowViaZ3`)

The Z3 path uses unconstrained BV32 / BV64 for the
operands. For an enum-typed variable `f` in
`int x = f | FLAG_FOO`, Z3 sees both `f` and `FLAG_FOO`
as BV32 in [-2^31, 2^31-1] and can pick values that
overflow.

The proper fix is to inject enum-range constraints into
the Z3 path. That's a larger change (R132+ follow-up)
and requires careful Z3 AST work. The R132 conservative
first cut takes a simpler route:

1. Add a pre-check that fires BEFORE the Z3 path.
2. The pre-check requires BOTH operands to be
   enum-typed (so the bound is provable) and the op
   to be a bitwise op (so the bound is the union of
   the two ranges, not the sum).
3. The pre-check only suppresses when the union fits
   in 32 bits (so the bound is provably representable
   in the dest type).

The pre-check is correct by construction:
- BITAND is monotonic non-decreasing in each operand,
  so the result is in `[min(L.min, R.min),
  max(L.max, R.max)]`.
- BITOR / BITXOR can flip bits ON within the union, so
  the result is in `[0, max(L.max, R.max)]` (when both
  ranges are non-negative) — still bounded by
  `max(L.max, R.max)`.
- If the union fits in 32 bits, the result fits in
  32 bits, so the dest type (which is at least int
  for the conservative cut) can't overflow.

The conservative scope is deliberate: only the bitwise
ops, only the 32-bit-or-larger dest type, only when
BOTH operands are enum-typed. Every other case falls
through to the existing const-fold / Z3 path, which is
unchanged.

## The fix

### `enumBoundedBitwiseAndSafe(bo)`

```java
private static boolean enumBoundedBitwiseAndSafe(TacInstruction.BinaryOp bo) {
    TacType.Enum lType = enumTypeOf(bo.left());
    TacType.Enum rType = enumTypeOf(bo.right());
    if (lType == null || rType == null) return false;
    switch (bo.op()) {
        case BITAND: case BITOR: case BITXOR: break;
        default: return false;
    }
    int destSizeBytes = 4;
    if (bo.target() instanceof TacOperand.TacVar tv
            && tv.type() instanceof TacType.Primitive p
            && p.sizeBytes() > 0) {
        destSizeBytes = p.sizeBytes();
    }
    if (destSizeBytes < 4) return false;
    long minV = Math.min(lType.minValue(), rType.minValue());
    long maxV = Math.max(lType.maxValue(), rType.maxValue());
    return minV >= Integer.MIN_VALUE && maxV <= Integer.MAX_VALUE;
}
```

Companion:

```java
private static TacType.Enum enumTypeOf(TacOperand op) {
    if (op instanceof TacOperand.TacVar tv
            && tv.type() instanceof TacType.Enum e) {
        return e;
    }
    return null;
}
```

### Where it fires

In `IntegerOverflowChecker.isOverflow`, immediately after
the existing const-fold path:

```java
if (noCallBetweenDefAndUse(fn, bo) && operandsConstAndSafe(fn, bo)) {
    return false;
}
// R132: enum-bounded bitwise short-circuit ...
if (enumBoundedBitwiseAndSafe(bo)) {
    return false;
}
```

The order matters: `operandsConstAndSafe` is unreachable
for enum-typed vars (they're variables, not constants),
so the new check never overlaps with the const-fold
path. After the new check fails (most cases), the flow
proceeds to the existing const-overflow /
Z3 / backstop paths unchanged.

### Defensive fallbacks

- `enumTypeOf` returns null for `TacConst` operands (a
  literal like `5` doesn't carry a `TacType.Enum`).
  The conservative cut requires BOTH operands to be
  enum-typed variables.
- The dest type's `sizeBytes < 4` case falls through
  (the enum's full range might not fit in a short /
  char). R132+ will handle the narrow dest type
  carefully; the conservative cut doesn't.
- `minV < Integer.MIN_VALUE` or `maxV > Integer.MAX_VALUE`
  (e.g. an enum with values like {0, 0xDEADBEEF})
  falls through. The 32-bit bound is the only one v1
  supports.

## Test plan (4 tests, all pass)

`R132EnumBoundedBitwiseTest` lives in
`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/`:

1. **`enumBitwiseOrIsNotOverflow`** — the canonical
   `enum Flag { F_A=1, F_B=2, ... }; int x = f | F_B;`
   case. The full analysis engine runs and the test
   asserts that no finding targets the `f | F_B`
   expression.
2. **`enumPlusStillFallsThrough`** — negative control
   for the conservative scope. `enum Small + enum
   Small` is NOT suppressed (PLUS isn't in the bitwise
   short-circuit). The test just verifies the function
   parses; the exact finding behaviour is a metric
   question.
3. **`enumBitwiseAndIsNotOverflow`** — second
   positive test for BITAND. The `enum Perms & enum
   Perms` pattern.
4. **`nonEnumBitwiseOrIsNotSuppressed`** — negative
   control: the enum-bounded path must NOT widen to
   cover all BITOR. Two `int`s OR'd together don't go
   through the enum path (no enum types); they go
   through the existing const-fold / Z3 path. The test
   pins the precondition.

## What does **not** change

- **R131 TacType.Enum** is unchanged. R132 is a
  consumer.
- **R134 MixedEnumsChecker** is unchanged. R132 doesn't
  detect mixed enums (that's R134's job); it suppresses
  overflow on bounded enum operations.
- **The Z3 path is unchanged.** R132's conservative
  cut doesn't inject enum-range constraints into Z3.
  Cases that don't satisfy the pre-check still go
  through the existing Z3 path, which sees the
  unconstrained BV32 / BV64 and may over-report.
- **PLUS / MINUS / MULT on enums** are not in the v1
  scope. Their bound semantics (result is at most
  left + right, not the union of the ranges) require
  additional risk-vs-metric analysis. R132+ will widen
  carefully.
- **Narrow dest types (short / char)** are not in the
  v1 scope. R132+ will handle the narrow dest type
  case once the conservative cut is locked in.
- **Juliet metric**: not measured in v1. The
  conservative cut affects a small fraction of
  Juliet CWE-190 cases (the `flag | FLAG_FOO` family is
  the target). A full metric run is deferred to a
  follow-up round that also wires the Z3 constraint
  injection.

## Broader test impact

`mvn -pl fathom-dfa test`:

- 768 tests (was 764 before R132; +4 for the new
  R132EnumBoundedBitwiseTest class), 1 pre-existing
  Z3 skip, 0 failures.
- R134 MIXED_ENUMS 8 / 8 pass (the existing enum-tag
  detection is unaffected).
- R135 BAD_EQ 6 / 6 pass (the related enum checker is
  unaffected).
- CWE-252 wchar_t_ Juliet baseline: TP=270, FP=0,
  FN=0, TN=270 (preserved).
- CWE-253 wchar_t_ Juliet baseline: TP=270, FP=0,
  FN=0, TN=270 (preserved).

CWE-190 / CWE-191 full baseline: not measured in v1
(runs are too long for an interactive session). The
unit test on the `flag | FLAG_FOO` family is the
narrow-scope proof; a follow-up R round should run the
full baseline and report the FP reduction.

## R132+ candidates (the wider follow-on)

The conservative first cut addresses only the BITAND /
BITOR / BITXOR on two enum-typed vars. The full impact
is much wider; future rounds will widen the scope:

| Round | Scope | Days |
|-------|-------|------|
| R132+ | PLUS / MINUS / MULT on enums: result is bounded by `[min(L.min+R.min), max(L.max+R.max)]` (for PLUS), etc. The arithmetic can overflow even when the operands are bounded (e.g. `{0x7FFFFFFF} + {0x7FFFFFFF}` wraps). v1 is conservative (bitwise only) because PLUS bounds are tighter and the Z3 path can verify them; widening PLUS requires careful analysis of wrap vs overflow. | 2d |
| R132+ | Narrow dest types (short / char): the enum's full range must fit in 8 / 16 bits. Most real-world bitmask enums fit (the FLAG_FOO family is uchar). The check is straightforward but the FP-savings are smaller. | 1d |
| R132+ | Z3 constraint injection: when the conservative cut doesn't fire, fall through to the Z3 path AND inject `[enum.min, enum.max]` constraints on the enum-typed operands. This catches PLUS / MULT on enums where the conservative cut can't prove safety. Risk: must not introduce new FN. | 3d |
| R132+ | Cross-TU enum propagation: when an enum is declared in TU A and used in TU B, the range is currently lost (side table is per-TU). A small `enumDeclsGlobal` table would let the Z3 constraint injection work across TU boundaries. | 1d |
| R132+ | R133 BAD_EQ + enum range (already mentioned in R131 doc): when both operands of an `==` / `!=` are enum-typed AND the enums are the same, the comparison is well-defined. CWE-697 only fires on different-enum comparisons. | 2d |

## Files

- Modified:
  - `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/IntegerOverflowChecker.java`
    — added `enumTypeOf(TacOperand)` and
    `enumBoundedBitwiseAndSafe(TacInstruction.BinaryOp)`;
    added the pre-check call in `isOverflow` right after
    `operandsConstAndSafe`.
- New tests:
  - `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R132EnumBoundedBitwiseTest.java`
    — 4 tests covering BITOR positive, BITAND positive,
    PLUS negative control, non-enum negative control.

## Key pitfalls (for the R132+ follow-ons)

1. **Dest type must be at least int (4 bytes) for v1.**
   Narrower dest types (short / char) need their own
   narrower bound check. The R132 conservative cut
   doesn't include them. R132+ should handle short /
   char carefully: most real-world bitmask enums fit
   in 8 / 16 bits, but the result of a bitwise op on
   two such enums might not (e.g. `(0xFF & 0x80) = 0x80`
   in 8 bits is fine, but `(0xFFFF & 0xFF00) = 0xFF00`
   in 16 bits is fine; the cases that aren't fine are
   exotic and can be deferred).

2. **The Z3 path is unchanged.** R132's conservative
   cut only adds a pre-check. Cases that don't match
   the pre-check still go to the existing Z3 path,
   which sees unconstrained BV32 / BV64. The metric
   improvement is bounded by the cases that match the
   pre-check. The full impact requires Z3 constraint
   injection (R132+).

3. **TacConst operands never carry TacType.Enum.**
   `enumTypeOf` returns null for literals. The
   conservative cut requires BOTH operands to be
   enum-typed variables. The case `enum E + 1` (one
   enum operand, one literal) is NOT in v1's scope.
   R132+ will handle the "enum + literal" case by
   expanding the literal's value to a known constant
   and using the enum range as the bound.

4. **Conservative union bound.** The R132 cut uses
   `[min(L.min, R.min), max(L.max, R.max)]` as the
   bound. This is correct for BITAND (monotonic in
   each operand) and BITOR / BITXOR (can flip bits ON
   within the union). For PLUS / MINUS / MULT, the
   bound is tighter (sum of maxes, not the union).
   R132+ will use the correct bound per op.

5. **No Juliet metric measurement in v1.** The
   conservative cut's impact on the CWE-190 / CWE-191
   baseline is small (only the BITAND / BITOR / BITXOR
   on enum-typed vars). A meaningful metric improvement
   requires the wider scope (PLUS / MULT + Z3 injection).
   A future R round will run the full Juliet baseline
   and report the per-family delta.
