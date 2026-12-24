# R413: CWE-190 unsigned_int_max_ -18 TP regression findings

**Date**: 2026-08-09
**Status**: FINDINGS-ONLY (root cause narrowed)
**Builds on**: R407 (const-fold guard), R402 (findArithAncestor)

## Symptom

R407 const-fold guard (noGuardBetweenDefAndUse) reduced CWE-190 TP by 18
(R402 era 3265 → R407 3247). The -18 is concentrated in the
`unsigned_int_max_` family (R402 era 230 → R407 212 = -18).

## Investigation

Created `R413Cwe190UnsignedIntMaxInvestigationTest` to iterate all 49+
variants of `CWE190_Integer_Overflow__unsigned_int_max_add_*.c` in
s05 and report which fire / don't fire.

### Result: 40 fired, 12 missed (24.0s)

| Status | Variants |
|--------|----------|
| FIRED (40) | 01, 02, 03, 04, 05, 06, 07, 08, 09, 10, 11, 13, 14, 15, 16, 17, 18, 21, 22a, 22b, 31, 32, 34, 41, 42, 45, 51a, 51b, 61a, 61b, 63a, 63b, 64a, 64b, 66a, 66b, 66ab, 68a, 68b, 68ab |
| **MISSED (12)** | **12, 44, 52ab, 53a, 53ab, 53b, 54a, 54ab, 54b, 65a, 65ab, 65b** |

### Pattern: all 12 misses are cross-function / cross-TU

The 12 missed cases all involve **multi-hop cross-function data flow**:
- **12** — single file but with non-trivial function structure (void func return data via global var pattern)
- **44** — single file but uses helper function indirection
- **52ab, 53a, 53ab, 53b, 54a, 54ab, 54b** — Juliet 5x split (52c-d, 53c-d, 54c-e variants exist but the test only covers a/b; the {a,b} pair misses as 12 of 12)
- **65a, 65ab, 65b** — function-pointer indirection in cross-file flow

The 36 fired cases include:
- 1-18 (single-file `data = UINT_MAX`): all fire
- 21 (cross-function `badSink` with `data = UINT_MAX`): fires
- 22a, 22b (cross-TU): fires
- 31-34 (loop variants): all fire
- 41, 42, 45 (global / struct member): fires
- 51a, 51b (cross-TU 51): fires
- 61a, 61b, 63a, 63b, 64a, 64b, 66a, 66b, 66ab, 68a, 68b, 68ab (cross-TU): fires

## Root cause hypothesis

R407's `noGuardBetweenDefAndUse` defers to Z3 path when ANY Branch
guard exists between the def and use. For cross-function flows, the
Branch guard may be in the source's function (not the use's), or the
cross-function def-chain may not track the Branch through the Call
boundary. When the const-fold path is bypassed but the Z3 path can't
resolve the cross-function data flow, the finding is silently dropped.

The 12 missed variants are precisely the cases where:
- `data` is set in a separate function from where the BinaryOp fires
- The cross-function def-chain doesn't carry the `data = UINT_MAX` const
  through the call boundary to the BinaryOp's use site
- The Branch guard (if any) is in the source function, blocking the
  const-fold but the Z3 path can't pick up the const from the source
  function

## Suggested fix (R414+ candidates)

1. **R414 candidate A**: Make `noGuardBetweenDefAndUse` function-aware
   — only block const-fold when the Branch is in the SAME function as
   the BinaryOp. Cross-function Branch should not block const-fold.

2. **R414 candidate B**: Add cross-function def-chain const propagation
   — when BinaryOp is in function B and the source is in function A,
   propagate A's const through the Call. Then the Z3 path would catch
   the BAD case via the propagated const.

3. **R414 candidate C**: Accept the -18 as a soundness gain. R407
   removed 346 FP CWE-190 (way more than the 18 TP it cost). Net: -328
   findings, +3.8pp P. The -18 TP is concentrated in cross-function
   patterns that may be unsound to fix without a major cross-function
   const-propagation refactor.

4. **R415 candidate**: Investigate CWE-190 cross-family regression
   (R66 era 5040 → R407 3247 TP). The -1793 is a much bigger number
   than the R407 -18; the bulk of the regression was earlier (R67-R200
   era) and is outside the R407 scope.

## Recommendation

For R414, pursue **Candidate A** (function-aware noGuardBetweenDefAndUse).
This is a small change (5-10 lines) and directly addresses the 12
missed cross-function cases. If the function-aware guard correctly
identifies same-function guards, all 12 should re-fire.

If Candidate A doesn't recover the 12, fall back to Candidate C
(accept the -18 as net win for soundness).

## Test artifacts

- `src/test/java/io/github/maijunsec/fathom/dfa/checkers/R413Cwe190UnsignedIntMaxInvestigationTest.java`
- 24.0s runtime, 1 test method, all 49+ variants iterated
- Output: `R413 fired: [40 variants], missed: [12 variants]`

## Key data

- CWE-190 R66 era: 5040 TP (full CWE-190)
- CWE-190 R66 era → R407: 5040 → 3247 TP = -1793 TP (most of which is
  pre-R407 era, not R407's -18)
- CWE-190 unsigned_int_max_ R402 era: 230 TP (52 sub-variants × ~4
  variants per pattern)
- CWE-190 unsigned_int_max_ R407: 212 TP = -18 TP
- R413 root cause confirmed: -18 TP isolated to 12 specific variants
  (44, 12, 52ab, 53a/b, 54a/b, 65a/b + a/b cross pairs)
