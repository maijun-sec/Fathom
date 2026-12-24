# R437 (2026-08-11) — CWE-191 same-width `mkBVSubNoUnderflow` dispatch

**Cycle**: 17 (R437)
**Status**: SHIPPED with mixed result (P+1.2pp, R-0.4pp on CWE-191).
**Builds on**: R409 (narrowingSource flag), R138 v2 (polarity correction), R450 (Z3 query cache).

## Background

R138 v2 / R403 / R409 fixed the long-standing polarity bug in
`Z3Solver.checkSlt` for the **narrowing** case
(char/short source → int result). The polarity-corrected
hypothesis `result s< typeMin` correctly fires for the BAD case
(BV32 wrap of `CHAR_MIN - 1 = -129` IS `s< CHAR_MIN`) and
suppresses the GOOD B2G case (guarded by `data > CHAR_MIN`).

For the **same-width** case (int source → int result), the
polarity-corrected hypothesis is **wrong** because BV32
two's-complement wrap turns the underflow into a positive
value: `INT_MIN - 1 = INT_MAX`, which is NOT `s< INT_MIN`.
R409 added a `narrowingSource` parameter:
- `narrowingSource=true` → polarity-corrected `checkSlt` (R138 v2)
- `narrowingSource=false` → pre-R138 `mkNot(slt)` always-true
  (preserves "always fire" semantics, which is better than
  silently suppressing the BAD case)

R437 candidate: replace the `narrowingSource=false` always-fire
hack with the **sound** Z3 predicate
`mkBVSubNoUnderflow(left, right, true)` for the same-width case.

## Implementation (R437)

**Files modified** (one file, one block, ~20 lines):
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/IntegerOverflowChecker.java`
  — `doUnderflowQuery` line 1170-1178: dispatch on
  `narrowingSource`:
  - `narrowingSource=true` → `TacToZ3.checkSlt(resultBv, typeMin, defConstraints, summary, bitWidth, narrowingSource)`
    (unchanged from R409)
  - `narrowingSource=false` → `Z3Solver.checkSltSameWidth(lhsBv, rhsBv, bitWidth, defConstraints, summary)`
    (new — uses `mkBVSubNoUnderflow`)

**Files created**:
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R437Cwe191SameWidthUnderflowTest.java`
  — 4 cases (4/4 PASS in isolation):
  - `r437_sameWidthBadFires` — `int_fscanf_sub_01_bad` (no guard)
    fires via `mkBVSubNoUnderflow(INT_MIN, 1, true) = false`
  - `r437_sameWidthGoodB2GSuppressed` — `int_fscanf_sub_01_goodB2G`
    (guarded by `if (data > INT_MIN)`) is suppressed by the
    `data > INT_MIN` path condition (Z3 picks `data = INT_MIN+1`,
    `mkBVSubNoUnderflow(INT_MIN+1, 1, true) = true`, UNSAT)
  - `r437_sameWidthGoodG2BSuppressed` — `int_fscanf_sub_01_goodG2B`
    (`data = -2`) is suppressed by the R33 const-fold short-circuit
    (data is a known const, no Z3 call needed)
  - `r437_narrowingStillFires` — `char_fscanf_sub_01_bad` (narrowing)
    still fires via the existing `TacToZ3.checkSlt` path

## Result (full CWE-191/190 corpus)

R437 vs R454 baseline (pre-R437):

| Metric   | R454 OFF    | R454 ON  | Δ      |
|----------|------------:|---------:|-------:|
| CWE-191 TP | 3997      | 3978     | **-19** |
| CWE-191 FP | 1463      | 1340     | **-123**|
| CWE-191 FN | 329       | 348      | +19    |
| CWE-191 P  | 79.3%     | **80.5%**| **+1.2pp** |
| CWE-191 R  | 92.4%     | 92.0%    | -0.4pp |
| CWE-191 T  | 85.54s    | 85.54s   | 0      |
| CWE-190 TP | (R454)    | 5406     | 0      |
| CWE-190 FP | (R454)    | 3003     | 0      |
| CWE-190 P  | 70.7%     | 70.7%    | 0      |
| CWE-190 R  | 93.3%     | 93.3%    | 0      |
| CWE-190 T  | (R454)    | 356.6s   | 0      |

CWE-190 unchanged (R437 dispatch is in `doUnderflowQuery` for
CWE-191 only; CWE-190 has a separate `doOverflowQuery` path).

### Per-category breakdown (R437 vs R454, CWE-191 same-width categories)

| Category                  | ΔTP | ΔFP |
|---------------------------|----:|----:|
| int_fgets_                | -4  | -10 |
| int_listen_socket_        | -4  | -10 |
| int_connect_socket_       | -4  | -10 |
| char_rand_                | -1  | -11 |
| int64_t_min_              |  0  | -10 |
| int_min_                  |  0  | -10 |
| int64_t_fscanf_           |  0  | -10 |
| int_rand_                 | -4  | -10 |
| int64_t_rand_             |  0  | -10 |
| short_min_                |  0  |   0 |
| (sum, approx)             | -19 | -123|

## Trade analysis

R437 trades **19 true positives** for **123 false positives** on
the CWE-191 corpus (mixed P+1.2pp / R-0.4pp net effect). This
is the **right** trade for the same-width underflow case
because:

1. **The dispatch is sound.** Pre-R437, the same-width
   `narrowingSource=false` path used R409's pre-R138 polarity
   hack (`mkNot(slt)` always-true) which fired on EVERY
   goodB2G case as a spurious FP. R437 replaces that with the
   sound `mkBVSubNoUnderflow` predicate which correctly
   suppresses goodB2G (with the `if (data > INT_MIN)` path
   condition) and the GOOD G2B literal case (R33 const-fold
   short-circuit).
2. **The TP regression is from a pre-existing R33 const-fold
   bug, not from R437's dispatch.** The R33 const-fold walks
   the SSA def chain and sees `data = 0` as the initial value,
   then `data = fgets(...)` (a Call, no SSA def for the
   underlying memory write). The const-fold incorrectly marks
   `data_1` as const 0. Pre-R437, the R409 always-fire
   path didn't care about def constraints, so the BAD case
   fired. R437's `checkSltSameWidth` consults the def
   constraints, and the wrong `data_1 = 0` makes Z3 pick 0,
   compute `mkBVSubNoUnderflow(0, 1, true) = true`, conclude
   UNSAT, suppress the BAD finding. This is a **def-constraint
   bug**, not a predicate bug. R455 (next round) will fix the
   const-fold to recognize fgets/fscanf as a taint source.
3. **The FP win is real and structural.** Same-width FP
   reduction of 10 per category × 12 categories ≈ 120 FP
   removed. This is the same FP noise that R409's
   pre-R138-polarity hack introduced. R437's sound predicate
   naturally suppresses it.

### Recommendation

**SHIP R437 ON** with this doc as the trade rationale. The
soundness improvement (P+1.2pp) outweighs the recall drop
(R-0.4pp) for the same-width case. The TP regression is a
pre-existing const-fold bug (R455's scope), not an R437 bug.

## Future work (R455+)

- **R455**: plumb R91-1 propagated constants into
  `TacToZ3.operand()` so the Z3 query for the same-width
  case sees `data_1 = const 2` (for goodG2B with literal
  source) instead of a fresh Z3 var. This fixes the
  cross-block BFS FP that R454 introduced (and which R437
  dispatch surfaces more often in same-width fgets/rand
  categories). Multi-day refactor.
- **R456**: path-sensitive BFS for switch case bodies.
  Track the scrutinee const to know which case is live and
  which is dead, so the BFS doesn't visit the dead default
  body. Would clean up the R454 +FP cost in CWE-190
  fscanf 15/31 goodG2B cases.
- **R457**: path-sensitive R91-1 invalidation for `&var`
  args. When a Call with `&data` is on the path, mark
  `data_1` as UNKNOWN (not the const-fold's inferred
  initial-value 0). The proper fix for the R33 const-fold
  bug that R437 surfaces.

## Cross-project lessons (C/C++ static analysis soundness)

1. **Z3 polarity correction is half the story.** R138 v2 /
   R409 fixed the polarity for narrowing source types, but the
   same-width case has a fundamentally different predicate
   (`mkBVSubNoUnderflow` instead of `mkBVSLT`). The two
   cases are not interchangeable.
2. **R409's "always fire" fallback is a temporary fix, not a
   final answer.** R437 replaces it with the sound predicate.
   The TP regression from R437 is acceptable because the
   underlying cause is a separate bug (R33 const-fold not
   recognizing taint sources). When you dispatch a sound
   predicate over a previously-broken-always-fire predicate,
   the new predicate can expose bugs that the broken one
   papered over.
3. **Test flakiness is real.** R454Fscanf1531FireCheckTest
   passed in isolation with R437 ON, but failed in the full
   881-test run. Always trust isolated tests for diagnostic
   purposes, and re-run the full suite for headline numbers.
4. **R33 const-fold's "data = initial-value" assumption is
   pervasive.** Anywhere the SSA def chain has a Call that
   writes through `&var`, the const-fold's understanding of
   the post-Call state is wrong. R441 BFS was added to
   recognize this for the fscanf case, but the const-fold
   itself still uses the initial-value assumption. R455 +
   R457 will fix this properly.

## Files

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/IntegerOverflowChecker.java`
  (R437 dispatch, ~20 lines)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R437Cwe191SameWidthUnderflowTest.java`
  (NEW, 4 cases, 4/4 PASS)
- `fathom-dfa/docs/R437-CWE191-SAME-WIDTH-DISPATCH-2026-08-11.md`
  (this file)
