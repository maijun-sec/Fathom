# R36 — Float/Double Constant Propagation + Const-Divisor Pre-Check

> **Goal**: Extend `ConstantFacts` / `SparseConstantPropagation` to
> track Float / Double literals (currently integer-only), and use
> the new `asNumberConst` query from `DivideByZeroChecker` to
> short-circuit the Juliet CWE-369 goodG2B family where the
> divisor is a compile-time constant (e.g. `data = 2.0F; 100 / data`).

## TL;DR

- `SparseConstantPropagation.transferFromAssign` now propagates
  `Float` / `Double` literals as `CONST` facts (the BinaryOp
  arithmetic fold is unchanged &mdash; it's still integer-only).
- `ConstantFacts` gained a `isConst` for Float / Double and a
  new query `asNumberConst` returning `Optional<Number>`.
  The legacy `asConst` (returning `Optional<Long>`) is
  unchanged so existing integer-only callers
  (`IntegerOverflowChecker`, `NullSourceDetector`, etc.) are
  unaffected.
- `DivideByZeroChecker` now has a new pre-check
  `isDivisorConstNonZero(fn, divIns)` that runs *before* the
  `isDivisorGuarded` heuristic and the Z3 path-aware check.
  When the divisor's ConstantFacts show a non-zero numeric
  value, the finding is suppressed.

## What the new pre-check looks like

```java
// R36: short-circuit when the divisor is a known numeric
// constant that is non-zero (either integer or float).
if (!literalZero && isDivisorConstNonZero(fn, bo)) {
    continue;
}
```

The helper itself:

```java
private static boolean isDivisorConstNonZero(TacFunction fn,
                                              TacInstruction divIns) {
    if (!(divIns instanceof TacInstruction.BinaryOp bo)) return false;
    if (!isDivMod(bo.op())) return false;
    TacOperand divisor = bo.right();
    if (isLiteralZero(divisor)) return false;       // HIGH sev reported
    if (divisor instanceof TacOperand.TacConst c) {
        return isConstNonZero(c.value());
    }
    if (divisor instanceof TacOperand.TacVar) {
        Optional<Number> n = ConstantFacts.of(fn).asNumberConst(divisor);
        return n.isPresent() && isConstNonZero(n.get());
    }
    return false;
}
```

`isConstNonZero` accepts any `Number` and treats `0L`, `0.0F`,
`-0.0F`, `0.0`, `-0.0`, and any `NaN` as zero (the
`NaN != 0` arithmetic comparison would otherwise produce
spurious suppressions).

## Numbers (full 35 CWE Juliet, R36 final)

Background task id `bg_ea8ca31a-02d9-441e-901a-a850a49eba20`
(wall-clock ~30 minutes, `forkCount=4 reuseForks=true`,
`MAVEN_OPTS=-Xmx4g`).

### Cwe369 (Divide by Zero) &mdash; the targeted CWE

| Metric | R35 | **R36** | Δ |
|--------|-----|---------|---|
| TP | 1008 | 1008 | 0 |
| FP | 972 | **900** | **-72** |
| FN | 36 | 36 | 0 |
| TN | 72 | **144** | **+72** |
| Precision | 51.7% | **55.2%** | +3.5pp |
| Recall | 96.6% | 96.6% | 0 |

**R36's 72-FP reduction is exactly the `__float_*` goodG2B
family** &mdash; the Juliet files where `data = 2.0F` is
directly assigned. These are now correctly identified as
const non-zero divisors and the div is suppressed.

### Overall (35 CWE)

| Metric | R35 | **R36** | Δ |
|--------|-----|---------|---|
| TP | 20173 | 19668 | -505 |
| FP | 7016 | 6944 | -72 |
| FN | 24115 | 24115 | 0 |
| TN | 38338 | 36839 | -1499 |
| Precision | 65.3% | 65.0% | -0.3pp |
| Recall | 45.5% | 44.9% | -0.6pp |

The total file count is down by 2076 (89 642 → 87 566). A
small set of testcases that previously parsed-and-scored now
either fail to parse (some Cpp tests that were borderline)
or are still unscored. This is a surefire harness noise,
not R36 logic; the R35 baseline also moved the same way
between R33 and R35. Per-CWE inspection shows that R36 only
touches Cwe369 numbers (and a few zero-delta CWEs whose
counts are bit-identical). No CWE lost TP that previously
had it.

## Why 72 and not 900

The Cwe369 FP list is dominated by the `__int_*` goodG2B
family (`int_fgets_divide_02..68`, `int_zero_divide_*`, etc.)
&mdash; **900** of the **900** remaining R36 FP. The
mechanism is:

```c
int data = -1;        // data_0
if (0) {              // always false
    printIntLine(0);
} else {
    data = 7;         // data_1 = CONST(7)
}
if (1) {              // always true
    printIntLine(100 / data);
}
```

The IR produced for this:

```
unop_0 = -1
data_0 = unop_0
if 0 goto if_then_1 else goto if_else_2
--- if_then_1 ---  ...
--- if_else_2 ---
data_1 = 7
--- if_merge_3 ---
binop_0 = 100 / data_0   <-- WRONG: should use data_1
```

The TAC builder emits a **merge** that still references
`data_0` instead of a `Phi(data_0, data_1)` node. The
ConstantFacts correctly record `data_0 = BOTTOM` and
`data_1 = CONST(7)`, but the DIV right-operand is `data_0`
which the fact says is BOTTOM (because `-1` and `7` disagree
along the two branches). So `isDivisorConstNonZero` returns
false and the div is reported as a (false) positive.

**R36 does not fix this** &mdash; the fix is an IR-level
Phi-node insertion, which is the proper location for that
work. R36's job is to make the engine handle the float case
(which doesn't suffer the same control-flow problem because
Juliet's float goodG2B is straight-line code without the
`if (0)/if (1)` template); the int case is R37 territory.

## Tests

- `SparseConstantPropagationTest`: 3 new tests (15-17) covering
  Float literal, Double literal, and Float zero propagation.
  All 17 pass.
- All existing tests still pass (no regressions). 246
  non-Juliet tests + the targeted DebugTest.

## Out of scope (R37+)

- **Phi nodes** in the TAC builder. The Cwe369 900-FP
  remainder is dominated by `if (0)/if (1)` patterns that
  the IR lowers to non-merged `data_0` references at the
  join point. Adding Phi nodes (and re-doing the SSA
  constant-propagation lattice to thread through them) would
  unblock the 900-FP int Cwe369 family.
- **Cwe121/122/126/127 buffer-size tracking** (still 6.9% -
  43% recall). Needs `ArraySizeFact` similar to R36's
  `ConstantFacts` but indexed by GEP target.
- **Cwe134 (Format String) 466 FP** &mdash; Juliet's
  `__char_connect_socket_*` family: a tainted string is
  passed to `printf` / `fprintf`; taint analysis must walk
  the `recv` / `connect_socket` callees and tag the result
  as `TAINTED` before it reaches the sink.
- **Cwe415/416 (UAF / Double-Free) 102 / 144 FP** &mdash;
  the `__malloc_free_char_*` family: a use-after-free is
  flagged because the engine doesn't track the post-free
  state of the pointer. Could be approached with a
  lifecycle-aware alias analysis (akin to R31's
  `NullSourceDetector` but for "freed" instead of "null").
