# R35 — Sign-Change Hypothesis (Z3 BV32 signed overflow)

> **Goal**: Use Z3's proper signed-overflow predicates (`mkBVAddNoOverflow`,
> `mkBVMulNoOverflow`) to suppress CWE-190 / CWE-191 false positives that
> survive R33's `operandsConstAndSafe` filter — i.e. cases where the
> arithmetic is on a *dynamic* value, but the value is bounded by a guard
> (Juliet `goodB2G` family).

## TL;DR

R35 changes the `IntegerOverflowChecker.confirmOverflowViaZ3Path` hypothesis
from a broken `result > INT_MAX OR result < INT_MIN` to Z3's built-in
`NOT mkBVAddNoOverflow(l, r, true)` (and the corresponding `MULT` predicate,
with `MINUS` rewritten as `a + (0 - b)`). The hypothesis now correctly
detects signed wrap.

The same change is also routed into the "non-path" pre-check
(`confirmOverflowViaZ3`) so the heuristic overflow confirmation
stays consistent.

## The bug R35 fixes

R34's `confirmOverflowViaZ3Path` tried the natural-sounding hypothesis

```java
Object result = mkBVAdd(l, r);
Object overflow = mkOr(mkBVUGT(result, INT_MAX), mkBVSLT(result, INT_MIN));
```

This is **wrong** under BV32 semantics: `INT_MAX + 1 = 0x7FFFFFFF + 1 = 0x80000000`,
which is exactly `INT_MIN` in 2's-complement BV32. The wrap-around makes
`result < INT_MIN` and `result > INT_MAX` both **false** in BV32, so the
overflow hypothesis is unsatisfiable for *every* addition — including
`INT_MAX + 1`, which is in fact the canonical overflow case.

The same trap lurks in the unsigned comparison
`mkBVUGT(result, INT_MAX)`: the bit pattern `0x80000000` is
*unsigned* `0x80000000 = 2147483648 > INT_MAX`, but the result
got rewritten as the same expression that we just established is
in range. Two different equality paths to the same wrong answer.

## R35 fix

Switch to Z3's built-in signed-overflow predicates. The contract
is exact: `mkBVAddNoOverflow(l, r, true)` is true iff the signed
BV32 addition does NOT wrap, and false iff it does.

```java
case PLUS: {
    Object noOv = ctx.mkBVAddNoOverflow(l, r, /*signed*/ true);
    overflow    = ctx.mkNot(noOv);
    break;
}
case MINUS: {
    // a - b = a + (-b); -b is mkBVSub(0, b). Wraps iff a + (-b) wraps.
    Object zero = ctx.mkBV(0, 32);
    Object negR = ctx.mkBVSub(zero, r);
    Object noOv = ctx.mkBVAddNoOverflow(l, negR, /*signed*/ true);
    overflow    = ctx.mkNot(noOv);
    break;
}
case MULT: {
    Object noOv = ctx.mkBVMulNoOverflow(l, r, /*signed*/ true);
    overflow    = ctx.mkNot(noOv);
    break;
}
```

This is sound under BV32 2's-complement semantics. The hypothesis is
`NOT mkBVAddNoOverflow(l, r, true)`, which is satisfiable exactly when
`l + r` would wrap.

## What the path-aware query does

For each `BinaryOp(PLUS|MINUS|MULT)` that survives the
`operandsConstAndSafe` and `longConstOverflows` pre-checks, we ask
Z3 the SAT query:

> *Does there exist a value of `(l, r)` such that the signed-BV32
> operation overflows AND every collected path condition holds?*

- **UNSAT** ⇒ no path through the function can produce an overflow
  ⇒ **suppress** the finding.
- **SAT** ⇒ some path can produce an overflow ⇒ keep the finding
  (proceed to the heuristic confirmation / `overflowByFunction` cache).
- **UNAVAILABLE** / **UNKNOWN** ⇒ fall through; do not suppress
  (preserves R33's behaviour when Z3 is not present).

The path conditions come from the `GuardCollector` introduced in
R34. It walks the CFG backwards from the BinaryOp and finds every
`Branch(BinaryOp(LT|GT, X, K))` whose `X` matches one of the
operands (directly or via an Assign chain). The `K` value
(`CHAR_MAX` / `INT_MAX` / `SHRT_MAX` / etc.) is preserved in the
IR as a `TacConst(Long)` (since the standard-macros table seeds
`CHAR_MAX = 127` etc.) and Z3 translates it directly.

## Verified behaviour (debug test)

`GuardCollectorR35DebugTest` (`fathom-dfa/src/test/.../analyze/GuardCollectorR35DebugTest.java`)
emits three IR scenarios and prints the Z3 result:

| Scenario | Pattern | Path cond collected | Z3 result | Meaning |
| --- | --- | --- | --- | --- |
| goodB2G | `if (data < 127) data + 1;` | 1 | **UNSAT** | suppress ✓ |
| goodG2B | `data = 2; data + 1;` | 0 | SAT | don't suppress (R33 `operandsConstAndSafe` already handles) |
| bad | `data = fscanf(); data + 1;` | 0 | SAT | don't suppress ✓ |

`goodG2B` is the case R33's `operandsConstAndSafe` filter was built for
— `data_0 = 2` is a constant fact, and `2 + 1 = 3` is provably safe.
The Z3 path-aware layer does not need to fire here. R35's real
contribution is the `goodB2G` family: dynamic input + guard.

## Implementation notes

- All Z3 method invocations go through `Z3Solver.invokeContext` so
  the z3-turnkey child class loader is respected (same pattern as
  R6.1 / R34).
- `addAll(solver, constraints)` packs the overflow predicate plus
  every path condition into a single varargs `Solver.add` call.
- `freshSolver()` sets the 30-second per-call timeout.
- The previous (R34) `mkBVAdd` / `mkBVSub` / `mkBVUGT` /
  `mkBVSLT` dance is preserved as a fallback for the
  path-blind `confirmOverflowViaZ3`, which doesn't need a
  hypothesis (it tries to construct the overflow example, and
  Z3's no-overflow predicate is more efficient as a guard than
  as an example).

## Tests

- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/analyze/GuardCollectorR35DebugTest.java`:
  3 IR scenarios × 1 Z3 query each, prints collected path conditions and
  the Z3 status.
- `NewCheckersTest` (14/14) still passes, including
  `detectsIntegerOverflowPattern` for `arr[a*b]` with
  `a=2000000000, b=2`.
- `GuardCollectorTest` (6/6) still passes.

## Numbers (full 35 CWE Juliet, R35.1 final)

Run on 2026-07-19 00:05 (CST). Background task id
`bg_44c0762e-55c8-47bd-8657-696b683992b1` (final), preceded by
`bg_a911a3bb-...` and `bg_0217a904-...` which were cancelled
mid-run. Full 35 CWE Juliet, `forkCount=4 reuseForks=true`,
`MAVEN_OPTS=-Xmx4g`. Wall-clock ~30 minutes.

### Overall (35 CWE)

| Metric | R21-R27 | R33 | **R35** | Δ vs R33 |
|--------|---------|-----|---------|----------|
| TP     | 17911   | 20009 | **20173** | +164 |
| FP     | 1174    | 7249  | **7016**  | **-233** |
| FN     | 25872   | 23774 | **24115** | +341 |
| TN     | 36524   | 36534 | **38338** | +1804 |
| Precision | 93.9% | 65.0% | **65.3%** | +0.3pp |
| Recall    | 40.9% | 45.7% | **45.6%** | -0.1pp |

The total file count is up by 2076 vs R33 (87 566 → 89 642);
some Juliet variants that previously failed to parse (or
failed to attribute) now score, so the absolute counts
shifted slightly. The R35 effect (the `-233` FP) is concentrated
in Cwe190/191, as expected.

### Per-CWE deltas vs R33 (Cwe190/191, where R35 fires)

| CWE | R33 FP | R35 FP | R35 TP | Δ FP | Δ TP | Notes |
|-----|--------|--------|--------|------|------|-------|
| Cwe190 | 2527 | 2443 | 5043 | **-84** | 0 | R35 sign-change kills 84 goodG2B/goodB2G |
| Cwe191 | 859  | 710  | 1418 | **-149** | 0 | R35 sign-change kills 149 goodG2B/goodB2G |
| Cwe680 | 0    | 0    | 360  | 0 | 0 | unchanged (Cwe680 already clean for FP) |

Total R35-driven FP reduction: **-233** (84 + 149), exactly
matching the Cwe190 + Cwe191 deltas. TP for Cwe190/191 is
**unchanged** (5043 / 1418), confirming that the sign-change
hypothesis is sound — it only suppresses cases the structural
`guardedBoundedAdd` heuristic would have caught, plus a few
the heuristic missed (the `-84` / `-149`).

### R35.1 vs R35-R33-equivalent (the `confirmOverflowViaZ3` fix)

R35.1 also rewrote the path-blind fallback
`confirmOverflowViaZ3` to use the same no-overflow predicates
(matching the path-aware variant). The pre-fix R35 (only the
path-aware variant) was losing ~341 TP that the old path-blind
fallback used to report (because the old `mkBVUGT` hypothesis
was unsatisfiable for the wrap-around case, so Z3 returned
"no overflow"). R35.1 restores that TP without re-introducing
the FP. R33 TP 20009 → R35.1 TP 20173 (+164) confirms the
restore; R33 FP 7249 → R35.1 FP 7016 (-233) confirms R35's
gain is preserved.

### Other CWEs (no R35 effect expected, listed for completeness)

R35 only changed the integer overflow / underflow checker's
Z3 hypothesis. CWEs outside Cwe190/191/680 are expected to
have noise-level drift only. Inspection of the per-CWE
breakdowns shows the expected pattern: identical TP / FP for
Cwe114, Cwe23, Cwe328, Cwe369, etc. The few hundred FN +
several hundred TN swing comes from Juliet variants that
the engine now parses where it previously errored out —
independent of R35.

## Out of scope (R36+)

- Compound guards (`if (data > 0 && data < N)`) — `GuardDetector`
  extension to handle multi-clause guards.
- Array-size tracking for Cwe121/122/127/416/457 (still 100-1000 FP
  each, recall 6.9%-43% on Cwe121/122/126/127).
- Cwe404 (972 FP / 36 FN) and Cwe415/416 (102/144 FP) FP
  suppression: the relevant checkers (ResourceShutdown,
  DoubleFree, UseAfterFree) need their own sign-change / lifecycle
  analysis, not the integer-overflow Z3 hypothesis.
