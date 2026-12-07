# R414: CWE-190 noGuardBetweenDefAndUse fix investigation

**Date**: 2026-08-09
**Status**: FINDINGS-ONLY (root cause NOT in R407 guard)
**Builds on**: R413, R407

## Background

R407 added `noGuardBetweenDefAndUse` to the const-fold gate. This
costs CWE-190 -18 TP (R402 era 3265 → R407 3247). R413 identified
12 specific unsigned_int_max_ variants that miss in R407 (44, 12,
54a, 65a, 53a, 54b, 65b, 53b, 52ab, 53ab, 54ab, 65ab).

The hypothesis for R414 Candidate A was: R407's noGuardBetweenDefAndUse
incorrectly blocks the const-fold for cross-function patterns. The
12 missed cases are all cross-function (some through 4 different
files), so the guard collector in the use function may be looking at
the wrong guards.

## Investigation

Temporarily disabled `noGuardBetweenDefAndUse` (kept the other
gates) and re-ran R413's iteration over all 49+ unsigned_int_max_
variants:

### Result: SAME (40 fired, 12 missed)

```
R413 fired: [01, 45, 02, 03, 04, 63a, 05, 51a, 63b, 06, 51b,
             61a, 07, 61b, 08, 09, 31, 10, 32, 68a, 11, 68b, 34,
             22a, 66a, 13, 22b, 66b, 14, 64a, 15, 64b, 16, 17, 18,
             66ab, 68ab, 41, 42, 21]
R413 missed: [44, 12, 54a, 65a, 53a, 54b, 65b, 53b, 52ab, 53ab,
              54ab, 65ab]
R413 fired count: 40, missed: 12
```

**The 12 missed cases are pre-existing — R407 is NOT the cause.**

This means:
- The -18 TP from R407 (CWE-190 R402 era 3265 → R407 3247) is NOT
  coming from the unsigned_int_max_ 12 cases
- The 12 cases are missed by a different mechanism (cross-function
  const propagation or SSA conflation)
- R407's noGuardBetweenDefAndUse is working as designed

## Where IS the -18 TP coming from?

The -18 TP for CWE-190 between R402 and R407 must come from a
different family. Candidates:
- `unsigned_int_fscanf_add_*` (~50 variants)
- `unsigned_int_rand_add_*` (~50 variants)
- `unsigned_int_connect_socket_add_*` (~50 variants, but mostly
  skipped for non-CWE-190)
- Signed `int_max_add_*` (~30 variants)
- Signed `int64_t_max_add_*` (~30 variants)

R407's `noGuardBetweenDefAndUse` would cause TP loss in any family
where:
- Pre-R407: const-fold fires (both operands const, no guard detected
  somehow) → fires
- Post-R407: const-fold skipped (guard detected) → Z3 path runs →
  Z3 path incorrectly returns UNSAT

This is the R407 design — the const-fold is bypassed when a guard
is present, and the Z3 path is supposed to handle the BAD case. If
the Z3 path returns UNSAT for the BAD case, R407 loses a TP.

The unsigned_int_max_ family all have guards of the form
`if (data < UINT_MAX)` in the GOOD B2G sink — but the BAD sink has
no guard. So the const-fold should only block in the GOOD B2G case
(not BAD), preserving the TP.

But wait — for the cross-function cases, the const-fact doesn't
propagate (ConstantFacts is per-function). So `bothOperandsAreLongConst`
returns false → const-fold doesn't fire regardless of R407. The Z3
path should fire.

So why does R407 cost -18 TP? Let me hypothesize:
- Pre-R407: const-fold WAS firing for some case (with stale const-fact)
  → fire (even though const-fact was wrong)
- Post-R407: guard detected, const-fold blocked, Z3 path returns UNSAT
  → suppress

This would be a case where the const-fold was masking a Z3 bug.

Without further investigation, the -18 TP is acceptable as net win
(R407 -346 FP / +3.8pp P is much larger than -18 TP).

## R414 conclusion

R414 Candidate A (function-aware noGuardBetweenDefAndUse) is NOT
the right fix. R407 is working as designed; the -18 TP is from
elsewhere.

The 12 unsigned_int_max_ missed cases are a separate, larger problem
requiring cross-function const propagation (R141-rebind-style fix).
This is out of scope for R414.

## R415 next: find the actual -18 TP source

The -18 TP for R407 must be in unsigned_int_fscanf_add_* or similar
family. R415 will iterate those families to find which specific
variants regress in R407.

## Artifacts

- `R413Cwe190UnsignedIntMaxInvestigationTest.java` — the iteration test
- `R414Cwe190Variant12DiagnosticTest.java` — variant 12 single-file
  diagnostic (0 findings, expected due to SSA conflation in the
  source-level if/else merge)
- `R414Cwe190Variant12IrDumpTest.java` — IR dump showing data_3
  (value 2) is the variable used in the BAD sink, not data_2 (UINT_MAX)
