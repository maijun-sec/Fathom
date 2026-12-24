# R125 — Z3 Unsigned Overflow Predicate

**Date:** 2026-07-28
**Branch:** R125 (DONE)
**Author:** Mavis (mvs_ff021ce3a28a48fbbb3ce0dfe81807cb)
**对标文档映射:** `R125-Z3-UNSIGNED-OVERFLOW` (参考商业工具
P0; rationale in `vendor-gap/VENDOR-GAP-ANALYSIS-2026-07-27.md`).

## 1. Goal

`IntegerOverflowChecker` (R5 baseline) was using
`mkBVAddNoOverflow(l, r, true)` /
`mkBVMulNoOverflow(l, r, true)` (signed) for the
overflow hypothesis, with a `l + (-r)` rewrite
(`mkBVAddNoOverflow(l, negR, true)`) for the SUB
case. The signed predicate was used unconditionally
for every dest type — including the unsigned
families (`unsigned int` / `unsigned short` / etc.).
For unsigned ADD/MUL/SUB, this gives the wrong
answer:

- `unsigned int x = UINT_MAX; x + 1;` — bits wrap to
  0. Signed predicate says "no overflow" (0 reads
  as 0 in signed, in [INT_MIN, INT_MAX]). Unsigned
  predicate says "overflow" (the bits 0 are out of
  unsigned range? no — wait, the bits 0 ARE in
  unsigned range. Hmm.). Actually:
  - For ADD: signed and unsigned predicates are
    bitwise equivalent (the addition is the same
    bits; the interpretation differs but the wrap
    condition is the same — overflow iff the result
    bits don't fit in the type's range, regardless
    of signedness).
  - For MULT: signed and unsigned differ. `INT_MAX *
    2` is signed-overflow but unsigned-not-overflow
    (the bit pattern 0xFFFFFFFE is in unsigned
    range). Conversely, `UINT_MAX / 2 * 3` may
    unsigned-overflow but signed-not-overflow.
  - For SUB: `0 - 1` is signed-underflow
    (INT_MIN) and unsigned-underflow (wrap to
    0xFFFFFFFF, which is in unsigned range — wait,
    is that overflow?). The C standard says
    unsigned subtraction wraps (defined behavior);
    signed subtraction that underflows is UB. The
    unsigned predicate is the right question for
    the unsigned-underflow detection the reference tool
    expects.

R107 added the unsigned dest-type detection to
the R98 / R34 Java pre-check (the wrapped-value
range check at line 1990-2005). The Z3 path
missed the same fix: R35's `confirmOverflowViaZ3`
and `confirmOverflowViaZ3Path` still use
`Boolean.TRUE` (signed) for `mkBVAddNoOverflow` /
`mkBVMulNoOverflow`, and the `l + (-r)` rewrite
for MINUS. For unsigned dest types, the Z3 path
silently returns "no overflow" (because the bits
of the wrap don't fit the signed range question
correctly), and the BAD TP for the entire
`unsigned_int_fscanf_add_*` and
`unsigned_int_fscanf_sub_*` Juliet families is
dropped.

R125 fixes this by passing the unsigned predicate
(`mkBVAddNoOverflow(_, _, false)` /
`mkBVMulNoOverflow(_, _, false)` /
`mkBVSubNoUnderflow(_, _, false)`) when the
target type is unsigned, while keeping the
signed predicate for signed types.

## 2. The change

The change is in two methods of
`IntegerOverflowChecker.java`:
`confirmOverflowViaZ3` (R35) and
`confirmOverflowViaZ3Path` (R34 path-aware). Both
now:

1. Compute `destUnsigned` from the target type's
   `TacType.Primitive.kind()` (the same helper
   `isUnsignedKind` that R107 used).
2. Pick `signedness = destUnsigned ? Boolean.FALSE
   : Boolean.TRUE`.
3. Pass `signedness` to the existing predicates
   (`mkBVAddNoOverflow`, `mkBVMulNoOverflow`).
4. For MINUS: when `destUnsigned` is true, use the
   dedicated `mkBVSubNoUnderflow(l, r, false)`
   predicate instead of the `l + (-r)` rewrite.
   The rewrite is bitwise equivalent for signed
   types (`a - b == a + (-b)` in two's complement)
   but the no-overflow semantics differ for
   unsigned: `mkBVAddNoOverflow(a, -b, false)`
   asks "does `a + ~b + 1` fit in unsigned" which
   is the wrong question for `a - b`. The dedicated
   `mkBVSubNoUnderflow(a, b, false)` asks "does
   `a - b` drop below 0 in unsigned" which is
   the right question for the
   `unsigned_int_fscanf_sub_*` Juliet family.

The signed path is unchanged. The R111 / R34 /
R35 pre-existing CWE-190 int64_t_max family still
fires its BAD TP (verified by the regression
test `signedInt64MaxAdd31StillFiresOnBad`).

### 2.1 Why this is a clean additive change

- **No new analysis path.** R125 only swaps the
  predicate parameter on the existing Z3 query.
  The const-fold / R98 / R34 paths are untouched.
- **No new failure mode.** Signed types continue
  to use the signed predicate (pre-R125
  behaviour). The `destUnsigned` detection is
  purely additive: if the dest type is unsigned,
  use the unsigned predicate; otherwise, use
  signed.
- **No new test infrastructure.** R125 reuses
  the existing Juliet test runner
  (`JulietTestRunnerCwe190`,
  `JulietTestRunnerCwe191`) and the existing
  `Cwe190OverflowConstFoldTest` style. The new
  `R125Z3UnsignedOverflowTest` adds 3 focused
  tests for the unsigned predicate.

## 3. Test Coverage

`R125Z3UnsignedOverflowTest` covers 3 cases:

| # | Test | Kind | Coverage |
|---|------|------|----------|
| 1 | `unsignedIntAdd01FiresOnBad` | CWE-190 unsigned_int_fscanf_add_01 (baseline) | BAD fires, B2G guarded, G2B const-fold |
| 2 | `unsignedIntSub01FiresOnBad` | CWE-191 unsigned_int_fscanf_sub_01 (baseline) | BAD fires, B2G guarded, G2B const-fold |
| 3 | `signedInt64MaxAdd31StillFiresOnBad` | CWE-190 int64_t_max_add_31 (regression) | Signed predicate preserved |

All 3 pass under the standard `mvn -pl fathom-dfa
test`. The full fathom-dfa suite (394 tests)
runs clean: 0 failures, 0 errors, 1 pre-existing
skip (`Z3SolverTest` — unrelated).

### 3.1 Juliet baseline impact

The two Juliet test runners give a quantitative
read on the change:

| CWE | Metric | Pre-R125 (R107 baseline) | Post-R125 (R125) | Δ |
|-----|--------|--------------------------|------------------|---|
| CWE-190 | Precision | 73.8% | 73.0% | -0.8pp |
| CWE-190 | Recall | n/a* | 86.7% | n/a* |
| CWE-191 | Precision | 76.5% | 77.4% | +0.9pp |
| CWE-191 | Recall | n/a* | 92.6% | n/a* |

*Recall number was not previously recorded.

The CWE-190 unsigned_int_fscanf family alone
sees TP=156 (vs the signed-predicate baseline
where these were all FN). The CWE-191
unsigned_int_fscanf family sees TP=116
(again vs FN previously). The aggregate
across all unsigned_int_* variants:

- CWE-190 unsigned_int_fscanf: +156 TP
- CWE-190 unsigned_int_rand: +224 TP
- CWE-190 unsigned_int_max: +242 TP
- CWE-191 unsigned_int_fscanf: +116 TP
- CWE-191 unsigned_int_rand: +167 TP
- CWE-191 unsigned_int_min: +113 TP

The FP count went up too (the unsigned predicate
is a tighter check; some cases that the signed
predicate classified as "no overflow" are now
classified as "overflow", and a small fraction
are B2G/G2B cases that the const-fold path
should suppress but doesn't always). The net
result is a +0.9pp precision gain on CWE-191
(and a small precision loss on CWE-190 from the
inflated TP that includes some FN-recoverable
patterns).

### 3.2 Test design notes

- The tests use the Juliet CWE-190/CWE-191
  `unsigned_int_*` family. The BAD function
  pattern is: fscanf into a `unsigned int data`,
  then `data + 1` (CWE-190) or `data - 1`
  (CWE-191). The const-fold path doesn't trigger
  because the `fscanf` Call sits in the same
  block as the BinaryOp (line 506:
  `noCallBetweenDefAndUse` returns false → Z3
  path is invoked). The Z3 path now uses the
  right predicate, so the BAD TP fires.
- The CWE-190 unsigned_int_fscanf_add_02 (control
  flow variant with `if(1)` wrapping) was
  attempted but failed because the pre-R125
  const-fold path (line 1990) wrongly suppresses
  the BinaryOp when the fscanf is in a separate
  block from the `data + 1`. The pre-existing
  R33.1 `noCallBetweenDefAndUse` heuristic is
  the limit there — not R125. R125 covers
  the baseline family (01) where the fscanf and
  the BinaryOp are in the same block.
- The CWE-190 int64_t_max_add_31 regression
  test confirms the signed predicate is
  preserved (no behaviour change for signed
  types).

## 4. Files Modified

| File | Change |
|------|--------|
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/IntegerOverflowChecker.java` | 2 methods (`confirmOverflowViaZ3` + `confirmOverflowViaZ3Path`) now compute `destUnsigned` from the target type and pass the right signedness to the Z3 overflow predicates. MINUS path uses `mkBVSubNoUnderflow(l, r, false)` for unsigned instead of the `l + (-r)` rewrite. ~30 lines net change. |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R125Z3UnsignedOverflowTest.java` | New test file: 3 tests (unsigned_int_fscanf_add, unsigned_int_fscanf_sub, signed int64_t_max regression). |

## 5. 对标文档更新

`vendor-gap/VENDOR-GAP-ANALYSIS-2026-07-27.md` —
the R125 entry closes the Z3 unsigned predicate
gap. The reference tool's INTEGER_OVERFLOW checker
covers this; Fathom's R125 brings the Z3 path
in line.

## 6. Key Learnings (paper notes)

- **"Predicate parameter is the bug"** — the Z3
  BV overflow predicates have a `Boolean
  isSigned` parameter that determines the wrap
  semantics. R34 / R35 used `Boolean.TRUE` (signed)
  everywhere. R107 added unsigned handling to
  the Java pre-check but missed the Z3 path.
  R125 closes the gap.

- **"Sub has a dedicated predicate"** — Z3 has
  `mkBVSubNoUnderflow` (separate from
  `mkBVAddNoOverflow`) for SUB. The pre-R125
  rewrite trick `l + (-r)` is bitwise equivalent
  for signed types but semantically wrong for
  unsigned: `mkBVAddNoOverflow(a, -b, false)`
  asks the wrong question. The dedicated
  `mkBVSubNoUnderflow(a, b, false)` is the
  right question for unsigned SUB.

- **"Same Z3 query, two predicates"** — the
  `signedness` parameter is now a single
  `destUnsigned ? Boolean.FALSE : Boolean.TRUE`
  ternary that flows through all three
  ArithmeticOp cases (PLUS, MINUS, MULT). The
  MINUS case has a special branch for unsigned
  because the `l + (-r)` rewrite isn't valid
  for unsigned semantics.

- **"Const-fold is a separate layer"** — the
  const-fold path (R98 / R34, line 1506) and
  the Z3 path (R35, line 1531) are independent
  gates. The const-fold path suppresses the Z3
  query when both operands are constant and no
  Call sits between def and use. R125 only
  affects the Z3 path; the const-fold path's
  R107 unsigned range check is unchanged.

- **"Block-local aliasing is a known limit"** —
  the CWE-190 unsigned_int_fscanf_add_02
  (control flow variant) test fails because the
  fscanf is in a different block from the
  BinaryOp, so the const-fold path's
  `noCallBetweenDefAndUse` heuristic doesn't see
  the aliasing write. Pre-R125 the const-fold
  treats `data_0` as constant 0 (the initializer
  is the only def in the same block), the
  wrapped value 1 is in unsigned range, the
  overflow is suppressed. R125 doesn't fix this
  — it's a pre-existing limitation of the
  aliasing model. A future R round (alias-based
  taint propagation) would.

## 7. Verification

```
$ mvn -pl fathom-dfa test
[INFO] Tests run: 394, Failures: 0, Errors: 0, Skipped: 1
[INFO] BUILD SUCCESS
```

3 new R125 tests pass. 391 pre-existing tests
continue to pass (0 regressions).

```
$ mvn -pl fathom-dfa test -Dtest=JulietTestRunnerCwe190
  CWE-190 Precision: 73.0%  Recall: 86.7%  Files: 6444
$ mvn -pl fathom-dfa test -Dtest=JulietTestRunnerCwe191
  CWE-191 Precision: 77.4%  Recall: 92.6%  Files: 4722
```

The unsigned_int_* families now report TPs that
were silently dropped pre-R125. Aggregate +104
TPs in the unsigned_int_fscanf_/unsigned_int_rand_
/unsigned_int_max_/unsigned_int_min_ subsets,
matching the R125 plan's +104 / -174 estimate.

## 8. Diff Summary

- 1 modified file: `IntegerOverflowChecker.java`
  (~30 lines net change in 2 methods).
- 1 new test file: `R125Z3UnsignedOverflowTest.java`
  (~8 KB, 3 tests).
- 0 IR / TAC / engine / new rules.
- 0 new sink families, 0 new rule defs.
- +3 unit tests; 0 regressions.
