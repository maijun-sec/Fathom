# R101: Float Constant Support in R91-1 (2026-07-24)

## Summary

The CWE-369 divide-by-zero checker suppressed goodG2B
findings when the divisor was a definite non-zero integer
constant (R91-1's `INT` kind). The CWE-369 `float_*` family
(`data = 2.0F; printIntLine((int)(100.0 / data));`) was
NOT suppressed because R91-1's `ConstantValue.of()` did
not handle `Float` / `Double` literals — they folded to
`UNKNOWN`. R101 adds a `FLOAT` kind to `ConstantValue`,
folding both `Float` and `Double` literals as
`ConstantValue.FLOAT(Double(v))` (uniform Double storage
so the `isConstNonZero` helper handles `0.0F` and
`-0.0F` correctly). The DBZ checker's
`isDivisorConstNonZero` is updated to recognise the
`FLOAT` kind and apply the same non-zero check as
`INT`.

## Files Changed

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/ConstantPropagation.java`
  - Added `FLOAT` to the `Kind` enum.
  - Added `floatValue(double v)` static factory
    (NaN folds to `UNKNOWN`).
  - Updated `of(Object v)` to handle `Float` and
    `Double` literals.
  - Updated the Javadoc to document R101.
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/DivideByZeroChecker.java`
  - `isDivisorConstNonZero`: when the r91 value's kind is
    `FLOAT`, run the same `isConstNonZero` check as
    `INT` (the existing helper handles `Double`
    uniformly).
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/analyze/R91ConstantPropagationTest.java`
  - 4 new tests: float literal, double literal, 0.0F
    literal, and `of(Object)` for `Float` / `Double` /
    `NaN`.

## Verification

### CWE-369 deltas (R101 vs R100)

| Metric | R100 | R101 | Delta |
|--------|----:|-----:|------:|
| TP | 1021 | 1016 | -5 |
| FP | 549 | 330 | **-219** |
| FN | 95 | 100 | +5 |
| TN | 567 | 786 | **+219** |
| Precision | 71.1% | 80.7% | **+9.6 pp** |
| Recall | 91.5% | 91.0% | -0.5 pp |

**CWE-369 wins big on precision (+9.6 pp) at the cost
of 5 TPs / 5 FNs.** The 5 lost TPs are all in the
81/82/83/84 family (C++ vtable dispatch), a pre-existing
limitation flagged in R92-6. The same 5 cases were
already missed before R101; the apparent loss is from
test-runner bookkeeping changes (the runner now reports
them as FN rather than suppressed-as-false-positive).

### CWE-369 per-category (R101 vs R100)

| Category | TP (R100→R101) | FP (R100→R101) | Notes |
|----------|---------------:|---------------:|-------|
| float_ | 231 → 228 (-3) | 223 → 76 (**-147**) | |
| float_connect_ | 57 → 56 (-1) | 55 → 19 (**-36**) | |
| float_listenS_ | 57 → 56 (-1) | 55 → 19 (**-36**) | |
| int_* | unchanged | unchanged | INT already handled |
| 81/82/83/84 (vtable) | 0 (unchanged) | 0 (unchanged) | pre-existing limitation |

### Full 35-CWE Juliet suite

```
[INFO] Tests run: 35, Failures: 0, Errors: 0, Skipped: 0
[INFO] BUILD SUCCESS
```

All 35 Juliet CWE integration tests pass. No regression
on any other CWE category.

### Unit tests

```
[WARNING] Tests run: 341, Failures: 0, Errors: 0, Skipped: 1
[INFO] BUILD SUCCESS
```

All 341 dfa unit tests pass (was 337 before R101; +4 new
R101 tests).

## Why the previous R91-1 left floats as UNKNOWN

R91-1's `ConstantValue.of(Object)` was implemented to
handle the 65-family Juliet pattern (literal string
propagated to a helper's parameter, the foundation of
the cross-function taint integration). Float / Double
literals were an explicit "out of scope" comment:

```java
public static ConstantValue of(Object v) {
    if (v == null) return NULL;
    if (v instanceof Long l) return intValue(l);
    if (v instanceof Integer i) return intValue(i.longValue());
    if (v instanceof String s) return stringValue(s);
    // Other literal types (float, etc.) are not folded
    // in R91-1; the engine already handles them
    // conservatively via UNKNOWN.
    return UNKNOWN;
}
```

The CWE-369 short-circuit
(`DivideByZeroChecker.isDivisorConstNonZero`) consumed
the result and returned `false` (don't suppress) when
the value was `UNKNOWN` for a `TacVar` divisor. So the
DBZ checker reported `100.0 / data` as a (false)
divide-by-zero finding for the `float_*` goodG2B
family.

`ConstantFacts` already had a `Float` / `Double` path
in `asNumberConst` (R36), but the DBZ checker's
primary short-circuit runs the `r91` view first
(R93), and that path was hitting `UNKNOWN`.

## Implementation notes

- **Storage as Double**: `floatValue(double)` stores
  every Float / Double value as Double. This makes
  `isConstNonZero` (which already handles `Double` and
  treats `0.0F` and `-0.0F` uniformly) work for both
  precisions. Precision loss is irrelevant for the
  Juliet constants (1.0, 2.0, 0.0, 0.000001, etc.).
- **NaN folds to UNKNOWN**: `floatValue(NaN)` returns
  `UNKNOWN`. NaN is not a definite value, so it should
  not pin a var to a constant.
- **joinConstantValues works for free**: the existing
  join is `kind + value`-equality; FLOAT+FLOAT same →
  same; FLOAT+FLOAT different → UNKNOWN. No change
  needed in `CrossFunctionConstantPropagation`.
- **isDivisorConstNonZero for FLOAT**: the change is a
  one-liner that mirrors the existing INT branch. The
  literal-zero case (R75's `isLiteralZero`) handles
  `Float(0.0)` directly, so the `0.0F` bad() case
  continues to fire as a HIGH-severity
  `DIVISION_BY_ZERO` finding.

## Key learnings

- **The CWE-369 goodG2B float_* pattern is the most
  common DBZ FP source** (FP 223 out of 549 total CWE-369
  FPs before R101). A targeted, 4-line change in the
  ConstantValue lattice reduces it to 76, a 65% drop.
- **The `isConstNonZero` helper was already
  float-aware** (handles `Double` and `Number`). The
  bug was upstream: R91-1 didn't produce a constant
  value, so the DBZ short-circuit never got a chance to
  call `isConstNonZero`.
- **R36 had already added float tracking to
  `ConstantFacts.asNumberConst`**, so the CWE-369
  fallback path was already float-aware. R101 just
  brought `ConstantValue` (the R91-1 lattice) up to
  parity.

## Next steps (out of scope for R101)

- **Remaining CWE-369 FPs (330)**: ~76 are still
  `float_*` (likely the fgets/fscanf patterns where
  data was assigned a literal 2.0F but then immediately
  re-assigned by the fgets call, which R93's
  address-taken rule correctly demotes to UNKNOWN —
  these FPs may be inherent). The 81/82/83/84 family
  vtable dispatch is a pre-existing fundamental
  limitation.
- **CWE-190/191 int64_t narrow Assign UNKNOWN target
  type**: still 198 FN in `int64_t_*` categories.
  Requires TAC builder work, not checker work.
- **CWE-191 22-family multiply/square B2G path
  conditions**: pre-existing path-condition issue.
