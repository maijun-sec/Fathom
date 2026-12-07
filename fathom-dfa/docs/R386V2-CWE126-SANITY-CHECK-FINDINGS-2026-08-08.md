# R386 v2 (2026-08-08) — CWE-126 pre-Z3 sanity check — 0 Δ (reverted)

## Background

R392 (FINDINGS-ONLY, 2026-08-08) and R392 v2 (empty-model
suppress) both failed to reduce CWE-126 FP. R386 v2 tried
a different angle: a pre-Z3 sanity check that suppresses
findings when a path condition's upper bound is greater
than or equal to the access bound (meaning the access is
provably in-bounds).

## Attempt

`OutOfBoundsChecker.doZ3UgeOverflowQuery` — before invoking
Z3, scan `pcs` for an `i < N` (or `i <= N`) where `N >= bound`:

```java
boolean provablyInBounds = false;
for (var pc : pcs) {
    if (pc.op() == Condition.Operation.LT
            && pc.rhs() >= bound) {
        provablyInBounds = true;
        break;
    }
    if (pc.op() == Condition.Operation.LE
            && pc.rhs() + 1 >= bound) {
        provablyInBounds = true;
        break;
    }
}
if (provablyInBounds) {
    return;  // suppress
}
```

The reasoning: the R50 path-solver already adds `i < destLen`
to the Z3 query. If `destLen >= access_bound`, the access is
in-bounds on the path where the condition holds. No need to
ask Z3.

## Result: 0 Δ

`JulietTestRunnerCwe126` (2292 files):

| Metric | Pre-R386v2 | **Post-R386v2** | Δ |
|--------|----------:|---------------:|--:|
| TP | 865 | 865 | 0 |
| FP | 736 | 736 | 0 |
| FN | 815 | 815 | 0 |
| Precision | 53.8% | 53.8% | 0 |
| Recall | 51.5% | 51.5% | 0 |

Per-category numbers identical (including `char_alloca_`
at TP=159 FP=111).

## Why 0 Δ

The pre-Z3 sanity check requires the path condition's `rhs`
to equal the access's `bound`. For the `_01.c` GOOD case:
- Access: `data[i]` (read from data)
- bound for `data`: 100 (via Assign chain from dataGoodBuffer)
- Path condition: `i < destLen = 100`

If both are 100, `pc.rhs() >= bound` is `100 >= 100` = true
and the check should suppress. Yet the FP didn't drop.

Possible reasons:
1. The path condition's `rhs` is symbolic (not the literal
   100) at this code path. `pc.rhs()` might return a
   `TacOperand` reference rather than a long.
2. The path condition is on a different index var
   (`idx` renamed from `i`).
3. The bound is actually 0 or UNKNOWN for `data` (not 100).

The R392 diagnostic dump would tell us, but the test was
removed in this round (moved to R396+ candidates).

## Reverted

The pre-Z3 check is reverted. The CWE-126/121 data-pointer
bound issue is documented as R386 FIX (R367-style Alloca
chain resolver on the data pointer side) and deferred to
R396+ as a multi-round fix.

## Doc history

- R386 (2026-08-08): CWE-126 data-pointer bound FINDINGS
- R392 (2026-08-08): R50 path-solver findings, identified
  empty Z3 model as a possible cause
- R392 v2 (2026-08-08): empty-model suppress, 0 Δ (reverted)
- R386 v2 (2026-08-08): pre-Z3 sanity check, 0 Δ (reverted).
  CWE-126 data-pointer bound requires proper bound
  propagation; deferred to R396+ as a multi-round fix.
