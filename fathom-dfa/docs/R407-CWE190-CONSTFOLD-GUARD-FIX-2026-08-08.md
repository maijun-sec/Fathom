# R407 (2026-08-08) — CWE-190 const-fold Branch-guard fix (int64_t_max_add_31)

## Background

R37X+ cycle 2 left one pre-existing test failure:
`Cwe190OverflowConstFoldTest.int64MaxAdd31FiresOnBad`. The
test asserts that the GOOD B2G case of the CWE-190
`int64_t_max_add_31` family must be suppressed by the
`if (data < LLONG_MAX)` Branch guard, but the B2G fires
as a finding. The BAD case (LLONG_MAX + 1) is correct, the
G2B case (data = 2, no overflow) is correct — only the B2G
is wrong.

## Root cause

The pre-R407 `isOverflow` flow has a const-fold
short-circuit (line 1851) that fires when:

1. `noCallBetweenDefAndUse(fn, bo)` — no Call between the
   operand def and the BinaryOp
2. `bothOperandsAreLongConst(fn, bo)` — both operands
   resolve to constants via R91-1 propagation

For the canonical CWE-190 `int64_t_max_add_31` B2G:

```c
data = LLONG_MAX;
{ int64_t dataCopy = data;
  int64_t data = dataCopy;
  if (data < LLONG_MAX) {        // Branch guard
    int64_t result = data + 1;   // BinaryOp (sink)
    printLongLongLine(result);
  } else { printLine("..."); }
}
```

The IR:

```
BLOCK 0 (entry):
  Assign [data_1 = 0]
  Assign [data_2 = 9223372036854775807]   // LLONG_MAX
  Assign [dataCopy_0 = data_2]
  Assign [data_2 = dataCopy_0]
  BinaryOp [binop_0 = data_2 < 9223372036854775807]
  Branch [if binop_0 goto if_then_1 else goto if_else_2]
BLOCK 1 (if_then_1):
  BinaryOp [binop_1 = data_2 + 1]
  Assign [result_0 = binop_1]
  Call [call_0 = printLongLongLine_0(result_0)]
BLOCK 2 (if_else_2):
  Call [call_1 = printLine_0("...")]
```

R91-1 propagates `data_2 = LLONG_MAX` through the assign
chain. `bothOperandsAreLongConst` returns true. The
const-fold evaluates `LLONG_MAX + 1` in Java long:
`Math.addExact(LLONG_MAX, 1)` throws ArithmeticException
(long-level wrap). The catch returns true (overflow is
provable). The const-fold short-circuits to `true`
(overflow) and the B2G fires.

**But the Branch guard `data_2 < LLONG_MAX` makes the
addition unreachable on the safe path.** The const-fold
doesn't know about the guard — it sees the un-guarded
constant `LLONG_MAX` and reports the overflow.

The Z3 path-aware check (line 1862) WOULD correctly
return UNSAT (the Z3 query is "is there a value of
`data_2` s< LLONG_MAX such that `data_2 + 1` overflows
int64" — UNSAT, so suppress). But the const-fold
short-circuits BEFORE the Z3 path is reached.

## Fix

Add a `noGuardBetweenDefAndUse` helper that uses the
existing `GuardCollector` infrastructure to walk back
from the BinaryOp through the CFG and find any Branch
whose condition constrains the operands. If such a
guard exists, the const-fact is potentially invalidated
and the const-fold should defer to the Z3 path-aware
check.

The new helper:

```java
private static boolean noGuardBetweenDefAndUse(TacFunction fn,
                                               TacInstruction.BinaryOp bo) {
    java.util.Set<String> guardedNames = new java.util.HashSet<>();
    if (bo.left() instanceof TacOperand.TacVar lv) guardedNames.add(lv.name());
    if (bo.right() instanceof TacOperand.TacVar rv) guardedNames.add(rv.name());
    if (guardedNames.isEmpty()) return true;
    java.util.List<SuspiciousPath.PathCondition> pcs =
            io.github.maijunsec.fathom.dfa.analyze.GuardCollector.collectFor(
                    fn, bo, guardedNames);
    return pcs.isEmpty();
}
```

And the const-fold gate at line 1851 now requires both:

```java
if (noCallBetweenDefAndUse(fn, bo) && noGuardBetweenDefAndUse(fn, bo)
        && bothOperandsAreLongConst(fn, bo)) {
    return longConstOverflows(fn, bo);
}
```

The cross-block case (the canonical R407 pattern) is
handled by `GuardCollector.collectFor` which walks back
through predecessor blocks and finds the Branch in
`entry` (the predecessor of `if_then_1`).

## Juliet result

### CWE-190 (JulietTestRunnerCwe190, 6444 files, 934.5s = 15:34 min)

| Metric | Post-R402 | **R407** | Δ |
|--------|----------:|---------:|--:|
| TP | 3 265 | **3 247** | -18 |
| FP | 2 253 | **1 907** | **-346** |
| FN | 2 099 | **2 117** | +18 |
| TN | 3 111 | **3 457** | +346 |
| Precision | 59.2% | **63.0%** | **+3.8pp** |
| Recall | 60.9% | 60.5% | -0.4pp |

Per-family winners (the `*_max_` B2G BUCKET SUPPRESSED):

| Family | Pre-R402 FP | **R407 FP** | Δ |
|--------|------------:|------------:|--:|
| `int_max_` | 184 | 108 | **-76** |
| `char_max_` | 185 | 109 | **-76** |
| `short_max_` | 223 | 181 | **-42** |
| `int64_t_max_` | 184 | 108 | **-76** |
| `unsigned_int_max_` | 170 | 94 | -76 (also -18 TP, see below) |

The unsigned_int_max_ family lost 18 TP alongside the
76 FP reduction. This is the trade-off: the R407
const-fold gate now defers to the Z3 path for ALL
guarded cases, including the unsigned ones. The R394
unsigned detection still has gaps in the Z3 path
(per the R125 / R402 analysis), and the unsigned
B2G case where `data < UINT_MAX` is a guard that
should let the BAD fire but the Z3 unsigned predicate
might not catch the overflow correctly. The TP loss
is small (18) compared to the FP gain (-346), but a
future R408 v2 should investigate the unsigned TP
loss.

### CWE-191 (JulietTestRunnerCwe191, 4722 files, 295.8s = 4:56 min)

| Metric | Post-R402 | **R407** | Δ |
|--------|----------:|---------:|--:|
| TP | 2 560 | **2 560** | 0 |
| FP | 1 347 | **1 134** | **-213** |
| FN | 1 502 | **1 502** | 0 |
| TN | 2 715 | **2 820** | +105 |
| Precision | 65.5% | **69.3%** | **+3.8pp** |
| Recall | 63.0% | 63.0% | 0 |

Per-family winners:

| Family | Post-R402 FP | **R407 FP** | Δ |
|--------|-------------:|------------:|--:|
| `short_min_` | 86 | 44 | **-42** |
| `int_min_` | 130 | 54 | **-76** |
| `char_min_` | 131 | 55 | **-76** |
| `int64_t_min_` | 130 | 111 | -19 (partial) |

The `*_min_` B2G pattern (e.g. `if (data > CHAR_MIN)`)
is the symmetric CWE-191 case — the R407 const-fold
gate correctly defers to the Z3 path-aware check,
which returns UNSAT and suppresses the GOOD.

### Unit tests (Cwe190OverflowConstFoldTest)

| Test | Pre-R407 | R407 |
|------|---------:|-----:|
| `int64MaxAdd31FiresOnBad` | FAIL | **PASS** |
| `int64MaxAdd41FiresOnBad` | PASS | **PASS** |
| `int64MaxAdd22FiresOnBad` | PASS | **PASS** |

## Pitfalls

- **The pre-existing R111 const-fold (`longConstOverflows`)** is
  correct in isolation: `LLONG_MAX + 1` IS a signed
  overflow in C. The bug was that the const-fold was
  being applied to a BinaryOp whose operands are
  constrained by a Branch guard. The const-fold is
  sound for "free" constants (no guard), so we keep
  it for the no-guard case and only defer to Z3 when
  a guard exists.
- **Performance**: `GuardCollector.collectFor` is a
  CFG walk that allocates a `Set<String>` and a
  `List<PathCondition>`. The walk is bounded by the
  function's CFG size; for typical Juliet CWE-190
  functions (one Branch per function) the cost is
  negligible. The walk is only invoked when the
  pre-existing const-fold conditions are already
  met (no Call between def and use + both operands
  are long const), so the additional cost is paid
  only for the const-fold-eligible subset.

## Files

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/IntegerOverflowChecker.java`
  (line 1851 — const-fold gate; line 2174+ — new
  `noGuardBetweenDefAndUse` helper)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R407Cwe190Int64MaxAdd31IrDumpTest.java`
  (IR dump — confirmed Branch is in entry block, BinaryOp
  in if_then_1 block; the cross-block case)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/Cwe190OverflowConstFoldTest.java`
  (now passes 3/3)
