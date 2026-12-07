# R392 v2 (2026-08-08) — CWE-126 data-pointer bound empty-model fix — 0 Δ

## Background

R392 (FINDINGS-ONLY, 2026-08-08) identified the CWE-126
`char_alloca_loop_01` goodG2B over-fire as a data-pointer
bound issue. The diagnostic showed 12 findings in a single
test file, all with `Z3 counterexample: {}` (empty model).
R392 v2 attempted to suppress findings when the Z3 model is
empty (meaning no concrete witness).

## Attempt

`OutOfBoundsChecker.doZ3UgeOverflowQuery` — add a guard to
suppress findings when the model ends in `{}` (empty):

```java
if (model != null && !model.endsWith("{}")) {
    // emit finding
}
```

The reasoning: Z3 returned SAT but no concrete witness. The
engine conservatively assumes no reachable OOB index.

## Result: 0 Δ

`JulietTestRunnerCwe126` (2292 files):

| Metric | Pre-R392v2 | **Post-R392v2** | Δ |
|--------|----------:|---------------:|--:|
| TP | 865 | 865 | 0 |
| FP | 736 | 736 | 0 |
| FN | 815 | 815 | 0 |
| Precision | 53.8% | 53.8% | 0 |
| Recall | 51.5% | 51.5% | 0 |

Per-category numbers identical (including `char_alloca_` at
TP=159 FP=111 FN=0).

## Why 0 Δ

The R392 diagnostic's `Z3 counterexample: {}` was for ONE
specific test file (the `char_alloca_loop_01` case). The
CWE-126 baseline's 736 FP is distributed across many
sub-cases and the per-file model is not `{}` for most of
them. The 4-fire residual FP in the R392 doc may have been
specific to `char_alloca_loop_01` only.

The empty-model fix only suppresses the cases where Z3
explicitly returns SAT with no concrete values. The dominant
CWE-126 FP pattern (111 in `char_alloca_`, 132 in `CWE129_`,
58 in `malloc_char_`, etc.) has Z3 models with concrete
witnesses — Z3 actually finds an i in [0, bound) that
satisfies the constraints, so suppression based on empty
model doesn't apply.

## What would actually fix CWE-126 FP

The 4 residual FP in `char_alloca_loop_01` (and probably
similar cases in other sub-cases) require:

1. **Verify the data pointer's bound** (R386 finding). The
   current OOB check knows `i < destLen` (loop bound) but
   not `i < dataBound` (the actual buffer size). Adding the
   data pointer's bound as a Z3 path condition would close
   the gap for the GOOD case (where data is 100 bytes and
   loop bound is 100).

2. **Improve Z3 model extraction** for cases where the index
   is a complex expression. The empty model suggests the
   index wasn't tracked through some intermediate operation.

Both are 1-2 round fixes in the OutOfBoundsChecker.

## Doc history

- R386 (2026-08-08): CWE-126 data-pointer bound FINDINGS
- R392 (2026-08-08): R50 path-solver findings, identified
  empty Z3 model as a possible cause
- R392 v2 (2026-08-08): empty-model suppression, 0 Δ.
  The dominant CWE-126 FP has non-empty Z3 models, so
  this fix is a no-op. CWE-126 FP reduction requires
  data-pointer bound propagation (R386 fix) — deferred.
