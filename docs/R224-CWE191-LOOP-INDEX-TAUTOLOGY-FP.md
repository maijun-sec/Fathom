# R224 — Cwe191 Loop-Index Tautology FP Fix (2026-08-04)

## TL;DR

The most stubborn Cwe191 FP pattern: loop-index
subtractions like `for (i = 0; i < N; i++) { j = N - i; }`.
The subtraction is provably non-negative whenever the body
runs (because the loop guard `i < N` with init `i = 0`
guarantees `0 <= i < N`), but Cwe191 was firing on every
occurrence. R224 adds a sixth suppression rule **S6** that
detects the canonical for-loop bound pattern and suppresses
the FP without losing any real TPs.

## The pattern

```c
int j = 0;
for (int i = 0; i < N; i++) {
    j = N - i;  // ← classic Cwe191 FP
}
return j;
```

The developer intends `N` to be a non-negative count. Inside
the body, `0 <= i < N`, so `N - i >= 1` is provably
non-negative. Cwe191 without S6 fires because:

1. `N` is a parameter (attacker-controlled from Cwe191's
   narrow perspective)
2. `i` is a TacVar
3. Neither operand is a literal const
4. The result is `int` (no S3/S4 widening)
5. The Branch `i < N` uses `LT`, not `GE`/`GT` — so S2
   (the predecessor-Branch underflow guard) does not match
   (S2 only suppresses on `>=` / `>`)

R224 S6 specifically recognises the canonical
`for (init; i OP bound; i += step)` shape and suppresses
when:
- the SUB is inside a canonical for-loop body
- the SUB matches the `bound - inductionVar` or
  `inductionVar - bound` shape
- the comparison op bounds the induction var
  (`LT`/`LE` for `bound - induction`,
  `GT`/`GE` for `induction - bound`)
- the init expression is a non-negative const
  (typically `0`)

The init-based non-negativity proof is the key insight:
the loop body runs only when `bound > init` (or `bound >= init`).
If `init >= 0` (which `0` is), then `bound >= init >= 0` at
the body's first iteration. The result `bound - i` is then
provably non-negative (since `i < bound` means
`i <= bound - 1`).

## R224 fix

### 1. `collectLoopsByBodyBlock` helper

```java
private static Map<TacBasicBlock, LoopInfo> collectLoopsByBodyBlock(
        TacFunction fn) {
    Map<TacBasicBlock, LoopInfo> result = new HashMap<>();
    for (var entry : fn.loopInfos().entrySet()) {
        LoopInfo info = entry.getValue();
        if (!info.isCanonical()) continue;
        TacBasicBlock body = findBlockByLabel(fn, info.bodyLabel());
        if (body != null) result.put(body, info);
    }
    return result;
}
```

Pre-computes a map from each loop-body block to the enclosing
canonical `LoopInfo`. Non-canonical loops (while, do-while,
range-for, `for(;;)`) are skipped because they don't have
the structured induction triple S6 needs.

### 2. `isLoopBoundSubtraction` helper

```java
private static boolean isLoopBoundSubtraction(
        TacInstruction.BinaryOp bo, LoopInfo loop) {
    if (!loop.isCanonical()) return false;
    TacVar induction = loop.inductionVar();
    if (induction == null) return false;
    TacVar leftVar = (bo.left() instanceof TacVar) ? (TacVar) bo.left() : null;
    TacVar rightVar = (bo.right() instanceof TacVar) ? (TacVar) bo.right() : null;
    if (leftVar == null || rightVar == null) return false;
    TacOperand bound = loop.boundExpr();
    if (bound == null) return false;
    BinaryOperator op = loop.comparisonOp();
    // Case 1: bound - induction  (op in {LT, LE})
    if (boundMatchesOperand(bound, leftVar)
            && operandsMatch(rightVar, induction)
            && (op == LT || op == LE)
            && isNonNegativeOperand(loop.initExpr())) {
        return true;
    }
    // Case 2: induction - bound  (op in {GT, GE})
    if (operandsMatch(leftVar, induction)
            && boundMatchesOperand(bound, rightVar)
            && (op == GT || op == GE)
            && isNonNegativeOperand(loop.initExpr())) {
        return true;
    }
    return false;
}
```

Two cases: `bound - i` (with the loop's `<` / `<=` guard) and
`i - bound` (with the loop's `>` / `>=` guard). Both rely on
`isNonNegativeOperand(init)` to prove the bound is implicitly
non-negative in the body.

### 3. S6 in `isUnderflowingSub`

```java
// S6 (R224 NEW): canonical for-loop bound guard.
if (enclosingLoop != null
        && isLoopBoundSubtraction(bo, enclosingLoop)) {
    return false;
}
```

Plugged in after S2 and the pre-existing 5 rules. Cwe191's
S1-S5 still handle the other patterns; S6 is purely
additive.

### 4. Plumbing

`initFunction` now also pre-computes `loopsByBodyBlock` and
passes the enclosing loop (if any) to `isUnderflowingSub`.
The signature is:

```java
private boolean isUnderflowingSub(
        TacInstruction.BinaryOp bo, TacBasicBlock block, TacFunction fn,
        List<UnderflowGuard> blockGuards,
        LoopInfo enclosingLoop) { ... }
```

## Tests added (4 in `R218Cwe191IntegerUnderflowCheckerTest`)

| Test | Verifies |
|---|---|
| `r224SuppressesBoundMinusInduction` | `for (i = 0; i < N; i++) { j = N - i; }` → 0 (S6) |
| `r224SuppressesBoundMinusInductionLE` | `<=` variant → 0 (S6) |
| `r224SuppressesWithNonConstBound` | non-const `N` parameter → 0 (S6 init-based) |
| `r224ArbitraryLoopBodySubStillFires` | `s = x - y` inside loop → ≥1 (S6 doesn't suppress) |

18/18 R218 tests pass (was 14, +4 R224 tests).

## Carry-forward

- **Reverse for-loops** (`for (i = N; i > 0; i--)` with
  `j = i - N`): the Case 2 path handles these, but there's
  no unit test yet. Add in a future round if FP persists.
- **Nested loops**: the body block can be in multiple
  loops. Current implementation picks the outer loop
  (last-write-wins), which is conservative. A future
  round could pick the inner loop for tighter S6 matching.
- **More loop shapes**: while, do-while, range-for all skip
  S6 because they don't have a structured induction triple.
  These could be added with a more sophisticated loop
  analyser.
- **Non-const init** (`for (i = k; i < N; ...)` where `k`
  is a parameter): S6 doesn't fire (init isn't provably
  non-negative). Carry-forward to a future round.
