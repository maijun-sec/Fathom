# R403 (2026-08-08) — CWE-191 checkSlt polarity fix — FINDINGS-ONLY, REVERTED

## Background

R37X+ #2 priority was the deferred work from R138 v1: fix
the long-standing polarity issue in `Z3Solver.checkSlt` and
re-enable the `addEnumRangeConstraint` Z3-injection. The
pre-R138 code adds `mkNot(mkBVSLT(result, typeMin))` to the
solver, which is `result s>= typeMin` — the **NEGATION** of
the underflow hypothesis. In BV32 the assertion
`result s>= Integer.MIN_VALUE` is trivially always true, so
the Z3 path always returns SAT and the caller always fires
the finding. R138 v1 sidestepped this with the
`enumBoundedArithOneSide` pre-check (Java-side bound
computation, no Z3).

## Attempt: R138 v2 polarity fix

Remove the `mkNot` from `checkSlt` so the hypothesis becomes
`result s< typeMin` (the actual underflow condition). The
char_fscanf_sub_01 unit test passes:

```
io.github.maijunsec.fathom.dfa.checkers.R138V2Cwe191SltPolarityTest.charFscanfSub01FiresOnBad PASS
```

But the int_fscanf_sub_01 unit test fails:

```
io.github.maijunsec.fathom.dfa.checkers.R138V2Cwe191SltPolarityTest.intFscanfSub01FiresOnBad
expected: <true> but was: <false>
int_fscanf_sub_01 bad() should fire (R138 v2 polarity)
```

## Root cause analysis

The polarity fix is **incomplete**. It works for
**narrowing source types** (char/short) but breaks for
**same-width source types** (int/long).

For `char data; int result = data - 1;`:
- typeMin = CHAR_MIN = -128 (from `bo.left().type()`, the
  source char)
- resultBV is a BV32 (int promotion)
- For data = -128, result = -129 (BV32: 0xFFFFFF7F)
- 0xFFFFFF7F s< 0xFFFFFF80 (-128) → true → **SAT → fire ✓**
- For data = -127 (B2G guarded by `data > CHAR_MIN`),
  result = -128 (BV32: 0xFFFFFF80)
- 0xFFFFFF80 s< 0xFFFFFF80 → false → **UNSAT → suppress ✓**

For `int data; int result = data - 1;`:
- typeMin = INT_MIN = 0x80000000
- resultBV is a BV32 (int)
- For data = INT_MIN, result = INT_MAX (BV32 wrap)
- INT_MAX s< INT_MIN → false → **UNSAT → BAD suppressed ✗**
- The C semantic says this is UB, but BV32 two's complement
  wraps, and the wrap goes the "wrong way" (from below INT_MIN
  to above INT_MAX). The polarity hypothesis can't detect the
  UB.

## Why this is a real blocker

The Juliet CWE-191 corpus is dominated by the
`int_fscanf_sub_*` and `int64_t_fscanf_sub_*` families (the
int-fscanf BAD pattern is the canonical CWE-191 example).
The polarity fix would suppress the BAD for these families
even though they SHOULD fire.

The C semantic of signed integer overflow is "undefined
behavior" — the result is NOT defined to wrap in C. Z3 BV32
two's complement IS a wrap, which doesn't match the C
semantic for the same-width case. A correct C-semantic Z3
query would use `mkBVSubNoUnderflow(_, _, true)` (or
equivalent for ADD/MULT) — the same predicate the R125
overflow path uses for unsigned detection. The polarity fix
is the wrong abstraction.

## Correct fix (deferred to a future R round)

Replace `checkSlt` with a per-source-type predicate:

- For **narrowing source** (e.g. char source, int result):
  the polarity-corrected hypothesis `result s< sourceMin`
  works because BV32 wrap of `data - 1` for data ∈
  [sourceMin, sourceMax] gives values in [sourceMin-1,
  sourceMax-1], and sourceMin-1 s< sourceMin is
  satisfiable.
- For **same-width source** (e.g. int source, int result):
  use `mkBVSubNoUnderflow(lhs, rhs, true)` (the C-UB
  semantic). This is the same predicate the R125 path uses
  for the overflow check. The R125 path is at
  `IntegerOverflowChecker.confirmOverflowViaZ3` (line 3087)
  and `confirmOverflowViaZ3Path` (line 2015) for the signed
  case.

The R138 v2 plan was originally "polarity fix +
addEnumRangeConstraint re-enable". The
`addEnumRangeConstraint` injection would be useful for the
BOTH-enum case (R132+ handles BOTH-enum arith) and the
one-enum-one-int case (R138 v1 pre-check handles that).
After the polarity fix, the injection is moot because the
correct predicate (`mkBVSubNoUnderflow`) is source-type
specific and doesn't benefit from enum range constraints.

## Why REVERT immediately

The R37X+ plan is "conservative changes, 0 regression on
existing test suites". The polarity fix is a 100% regression
on the int_fscanf_sub_01 family (the dominant CWE-191
pattern). R125 already added the `mkBVSubNoUnderflow`
predicate for the unsigned case — the same pattern is the
right direction for the signed underflow, but a future R
round, not R403.

## Files

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/solver/Z3Solver.java`
  (line 866 — `checkSlt` reverted to the pre-R138 behavior
  with extensive Javadoc explaining the analysis)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R138V2Cwe191SltPolarityTest.java`
  (2 unit tests, char_fscanf passes / int_fscanf fails —
  documents the per-source-type behavior)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/IntegerOverflowChecker.java`
  (line 1452 — `addEnumRangeConstraint` remains a no-op
  stub)

## Future R round

R403 v2: rewrite `checkUnderflow` to use
`mkBVSubNoUnderflow` / `mkBVMulNoOverflow` (with
`signedness=TRUE`) for the same-width case, and keep the
polarity-corrected `checkSlt` only for the narrowing case.
Expected impact: same as the polarity fix on the narrowing
case (precision up via GOOD B2G suppression) PLUS TP
preservation for the same-width case.
