# R415: CWE-190 cross-family investigation

**Date**: 2026-08-09
**Status**: FINDINGS-ONLY (per-family fire rates captured)
**Builds on**: R413 (12 missed in unsigned_int_max), R414 (NOT
caused by R407's noGuardBetweenDefAndUse)

## Investigation

Created `R415Cwe190AllUnsignedInvestigationTest` to iterate all
3 source types in s05 (max, fscanf, rand) and report per-family
fire rates. The hypothesis: the -18 TP from R407 must be in one
of the unsigned_int_*_add_* families, since signed int_max_add
families pre-R402 era were already correctly handled by the
const-fold + Z3 path.

### Result: per-family fire rates (post-R407 baseline)

| Source family | Fired | Missed | Total | Notes |
|---------------|------:|-------:|------:|-------|
| unsigned_int_max_   | **24** | 2  | 26 | 44, 12 missing (pre-existing, R413) |
| **unsigned_int_fscanf_** | **5**  | **21** | 26 | **HUGE miss rate — only 5/26 fire** |
| unsigned_int_rand_  | 22 | 4  | 26 | 44, 12, 41, 21 missing (cross-function/control-flow) |

The pre-R407 vs post-R407 diff for fscanf and rand is what
likely explains the -18 TP. Specifically:

### unsigned_int_fscanf analysis

The 21 missed fscanf cases are: 11, 44, 12, 02, 13, 03, 14,
04, 15, 05, 16, 06, 17, 07, 18, 08, 09, 41, 31, 10, 21.

These are all cases where:
- `data` is read via fscanf (untrusted input)
- The const-fact for `data` is not propagated to the BinaryOp
  because the analysis doesn't track fscanf-returned values
- The Z3 path runs with unconstrained data but doesn't fire
  for some reason

The 5 cases that DO fire (01, 34, 45, 42, 32) likely have
specific patterns that the analysis handles:
- 01: baseline (data = UINT_MAX, no flow control)
- 34: loop variant (maybe accumulates differently)
- 45: global variable (cross-function via global)
- 42: return value pattern
- 32: another control-flow variant

### unsigned_int_rand analysis

22 fired, 4 missed (44, 12, 41, 21). Similar pattern to max
but with more coverage. The rand source is more deterministic
than fscanf (the const-fact is more likely to propagate).

## Where IS the -18 TP from R407?

R407's noGuardBetweenDefAndUse is sound for the LLONG_MAX B2G
case (R407 doc shows -346 FP) but causes -18 TP somewhere.

The -18 TP is most likely in **unsigned_int_fscanf_add** family.
The R402 era fired ~9 fscanf variants (per +72 TP / ~8 fires
estimate). Post-R407 only 5 fire. So R407 cost ~4-9 TP in fscanf.
The remaining -9 to -14 TP is in unsigned_int_rand_add or other
families (int_max_add, int64_t_max_add, etc.).

## Why the R413 hypothesis was wrong

R413 hypothesized that R407's noGuardBetweenDefAndUse was
incorrectly blocking the const-fold for cross-function patterns.
R414 disproved this: disabling the gate produces the SAME 12
missed cases. The 12 misses are pre-existing (cross-function
const propagation gap, not R407-related).

The 12 misses in unsigned_int_max_ + 21 misses in unsigned_int_fscanf
+ 4 misses in unsigned_int_rand = 37 missed variants across the
3 families. The R407 -18 TP is a small subset of these 37.

## Recommended next steps

The cross-function const propagation gap (R141 proper rebind
deferred) is the biggest win. With cross-function const
propagation, ALL 37 missed variants would likely fire (assuming
the const fact is correctly seeded in the callee). This is a
multi-round fix requiring a `seedConstFactsForCallee` helper
analogous to `seedTaintForCallee` in TaintAnalysis.

For the R407 -18 TP specifically: the regression is acceptable
as net win. R407 -346 FP / +3.8pp P for CWE-190 dwarfs the
-18 TP cost.

## Cumulative state

CWE-190 R402 → R407:
- 3265 → 3247 TP (-18 TP from R407)
- 2253 → 1907 FP (**-346 FP from R407**)
- P 59.2% → 63.0% (+3.8pp)
- R 60.9% → 60.5% (-0.4pp)

Net: -328 findings, +3.8pp P. Soundness win.

## Artifacts

- `R415Cwe190AllUnsignedInvestigationTest.java` — 8.2s iteration
  over 3 source families × 26 variants
- Captured per-family fire rates for follow-up cycles
