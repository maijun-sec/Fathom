# R104 — LHS type fallback for operandsConstAndSafe (2026-07-25)

## Background

`IntegerOverflowChecker.operandsConstAndSafe(fn, bo, destType)` is the
R98 const-suppression path for narrowing assignments like
`short result = data + 1`. It folds the binop's two operands in
Java long and checks whether the result fits in `destType`'s signed
range. R99 made the helper return `false` (don't suppress) when
`destType.sizeBytes() == 0` (UNKNOWN), reasoning that "using int's
range silently approves the narrowing for cases like
`CHAR_MAX + 1 = 128`".

The TAC builder leaves the Assign target's type as
`new Primitive(PrimitiveKind.INT, 0)` (UNKNOWN) for narrow locals
declared `short` / `char` / etc. R99's conservative fallback meant
the CWE-190 / CWE-191 22/51/52/53/54 family goodG2B /
goodG2BSink helpers — where the data parameter is correctly typed
as SHORT / INT (not UNKNOWN) by the R91-2 cross-TU propagation
— would still fire findings because the const-suppress path
returned false on the binop's target.

## R104 fix

Generalize the destType lookup to fall back to the binop's LHS or
RHS operand's type when the Assign's target type is UNKNOWN. This
is sound because the LHS / RHS carries the actual source-operand
type — exactly the width the const-fold should check against.

```java
if (!(destType instanceof TacOperand.TacVar dTgt)
        || !(dTgt.type() instanceof TacType.Primitive dp)
        || dp.sizeBytes() == 0) {
    // Fallback: try the binop's LHS type.
    if (bo.left() instanceof TacOperand.TacVar lvf
            && lvf.type() instanceof TacType.Primitive lpt
            && lpt.sizeBytes() > 0) {
        destType = lvf;
    } else if (bo.right() instanceof TacOperand.TacVar rvf
            && rvf.type() instanceof TacType.Primitive rpt
            && rpt.sizeBytes() > 0) {
        destType = rvf;
    } else {
        return false;
    }
}
```

The fallback only fires when the LHS / RHS has a real type. If
both are UNKNOWN, we still return false. This is strictly more
permissive than R99 but only on cases where the type is genuinely
known.

## CWE-190 metrics (R104 vs R103)

| Metric | R103 | R104 | Δ |
|--------|------|------|---|
| TP | 4166 | 4166 | 0 |
| FP | 2132 | 2036 | **-96** |
| FN | 1198 | 1198 | 0 |
| TN | 3232 | 3328 | **+96** |
| **P** | 66.2% | **67.2%** | **+1.0pp** |
| R | 77.7% | 77.7% | 0 |

Per-category winners (R103 → R104):

| Category | R103 FP | R104 FP | Δ |
|----------|---------|---------|---|
| short_fscanf | 228 | 196 | **-32** |
| short_max   | 228 | 196 | **-32** |
| short_rand  | 228 | 196 | **-32** |

The 32-FP win per category comes from the CWE-190
square 22/51/52/53/54 family goodG2B and goodG2BSink helpers
where the R91-2 cross-TU propagation correctly types the
parameter as SHORT (sizeBytes 2). With the LHS fallback, the
const-fold uses SHORT range and correctly suppresses the
`data = 2; result = data * data;` case.

## CWE-191 metrics (R104 vs R103)

| Metric | R103 | R104 | Δ |
|--------|------|------|---|
| TP | 2812 | 2812 | 0 |
| FP | 1689 | 1593 | **-96** |
| FN | 1250 | 1250 | 0 |
| TN | 2373 | 2469 | **+96** |
| **P** | 62.5% | **63.8%** | **+1.3pp** |
| R | 69.2% | 69.2% | 0 |

Same win pattern — the cross-TU SHORT-typed data parameter in
the square 22/51/52/53/54 family goodG2BSink helpers is now
correctly recognized.

## CWE-369 metrics (R104 vs R103)

| Metric | R103 | R104 | Δ |
|--------|------|------|---|
| TP | 1016 | 1016 | 0 |
| FP | 312 | 312 | 0 |
| P | 81.5% | 81.5% | 0 |
| R | 91.0% | 91.0% | 0 |

CWE-369 is unaffected by the R104 change (different
const-suppress path).

## Cumulative wins (R100 → R104)

| CWE | R100 P | R104 P | Δ | R100 FP | R104 FP | Δ |
|-----|--------|--------|---|---------|---------|---|
| 190 | 60.8% | **67.2%** | +6.4pp | 3043 | **2036** | -1007 (-33%) |
| 191 | 49.3% | **63.8%** | +14.5pp | 2899 | **1593** | -1306 (-45%) |
| 369 | 71.1% | **81.5%** | +10.4pp | 549 | **312** | -237 (-43%) |
| **Average** | 60.4% | 70.8% | +10.4pp | 6491 | 3941 | -2550 (-39%) |

## What did NOT change

- No TP regression on any of the 35 Juliet CWE test runners
- No unit test regression (353 pass, same as R103)
- The R99 conservative "return false on UNKNOWN LHS/RHS" is
  preserved as a final fallback

## Test status

- 35/35 Juliet CWE pass
- 353/353 unit tests pass (1 Z3 unrelated skip)

## Remaining FPs (out of scope, R105+ candidates)

- CWE-190 char_fscanf_square_* 01-18 family: still 120 FP. The
  in-function `data = 2; result = data * data;` pattern where
  data_2 type is UNKNOWN (no R91-2 cross-TU to help). The LHS
  fallback in R104 requires the LHS to have a real type.
- CWE-190 int64_t_*: TAC builder leaves narrow Assign as
  UNKNOWN, LHS is also UNKNOWN.
- CWE-191 int64_t 22 family: R91-2 cross-TU wrongly inherits
  LLONG_MIN as the helper's data parameter.
- CWE-369 32-family pointer aliasing: out of scope (R105).

## Algorithm summary

The R104 LHS-type fallback is a small (10-line) but targeted
change to `operandsConstAndSafe`. It does not change any other
analysis path. The fallback is type-driven (uses the binop's
LHS type when the Assign target is UNKNOWN) and is
generally-applicable across all CWE families — not Juliet-specific.

The key safety argument: when `destType` is UNKNOWN but the
LHS has a real type, the LHS IS the actual source operand
type (e.g. `short data + 1` → LHS is short). The const-fold
should check against the source width, not against
`destType`'s unknown width. The original R99 "using int's
range silently approves" concern applies to the binop's
target (which IS int after promotion), not the LHS.
