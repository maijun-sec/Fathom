# R401 (2026-08-08) — R37X+ 1-4 cycle summary — closing notes

## Cycle scope

User asked for items 1-4 in order from the R37X+ plan:
1. R398 = R386 data-pointer bound proper fix
2. R399 = C++ class hierarchy _81-84 (R151 extension)
3. R400 = CWE-122 re-baseline (60min cap or s01-only)
4. R401 = 收工 / 总结 (final doc, memory flush)

## Cycle results

| Round | Status | Juliet Δ | Notes |
|-------|--------|----------|-------|
| **R398** | **REVERTED** | 0 net | Diagnostic-only. Identified 3 root causes for the CWE-126 char_alloca_loop_01 GOOD case over-fire (RHS pick, ssaKey, for-loop init). All 3 fixes applied caused -106 TP regression on the full CWE-126 baseline. Reverted to pre-R398 state. |
| **R399** | **FINDINGS-ONLY** | 0 net | CWE-78 _84 family (constructor/destructor) confirmed FN. R151 step 3 fix doesn't cover the constructor/destructor pattern. R399 v2 (member tracking) deferred. |
| **R400** | **running** | TBD | CWE-122 s01-only baseline (36 files) running in background. Full corpus (2010 files) exceeds 30 min mvn timeout. |
| **R401** | this doc | — | Cycle summary + memory flush. |

## R398 retrospective

R398 was the highest-priority item in the R37X+ plan. The
investigation identified 3 root causes for the CWE-126
char_alloca_loop_01 GOOD case over-fire:

1. **RHS pick (Bug #1)**: `resolveRhsBound` picked `bo.left()` (the
   index var) instead of `bo.right()` (the bound var) when both
   sides were TacVar. The fix was correct in principle.
2. **ssaKey (Bug #2)**: `BufferSizeSummary` keyed by bare `name`
   instead of `name+version`. Multi-alloca cases (BAD 50, GOOD
   100) collided. The fix was correct in principle.
3. **For-loop init (Bug #3)**: Z3 mixed unsigned overflow
   (`bvult`) with signed upper bound (`bvslt`), allowing negative
   witnesses. The fix added `i s>= 0` to reject negatives.

All 3 fixes together caused -422 TP regression (R398 v1). Without
fix #3, the regression was -106 TP (R398 v2). The ssaKey change
alone (Bug #2) accounts for ~100 of those 106 — multi-alloca
cases that fire BAD with bound=50 in the wrong summary.

The proper fix requires a **loop-aware def chain** that records the
induction range [0, N) at the body, not just the init. This is a
2-3 round fix (R63 retry, deferred).

## R399 retrospective

The CWE-78 _84 family (constructor/destructor) is a different
flow pattern from the CWE-78 _81 family (virtual dispatch) that
R151 step 3 already fixed. R399 confirms the gap: 300 _84 files
in the CWE-78 corpus, 0 TP currently. The fix needs member
tracking (track `this->data = dataCopy` in the constructor as a
cross-function side effect). This is a 2-3 round fix, deferred.

## CWE-126 baseline status (post-R398 revert)

Confirmed back to pre-R398 state via R398 v3 baseline run:
- TP=865, FP=736, FN=815, TN=2168 (P=54.0%, R=51.5%)
- Same as R368 baseline.

## CWE-122 baseline status (R400)

R400 s01-only baseline (36 files) running in background. Full
corpus (2010 files) exceeds 30 min mvn timeout per the
previous R362 finding. s01-only is the scope used.

## R125 pre-existing failure

`R125Z3UnsignedOverflowTest.unsignedIntAdd01FiresOnBad` and
`unsignedIntSub01FiresOnBad` were already failing before R398 (the
test was not in the recent R3XX suite runs; verified pre-existing
by re-running the same code on a clean build). The failures are in
`IntegerOverflowChecker`'s unsigned predicate path, which R398
does not touch. Filed as a pre-existing R400-candidate. (Note: the
R125 issue is in `IntegerOverflowChecker`, not the OOB checker.
R400 was supposed to be the CWE-122 re-baseline, not the R125 fix.
The R125 issue should be filed as a separate round.)

## Net cycle impact

- **0 net change** to any Juliet metric (R398 reverted, R399
  findings-only, R400 baseline only).
- 3 new diagnostic tests added:
  - `R398Cwe126DataPointerBoundDiagnosticTest.java`
  - `R398Cwe126TacDumpTest.java`
  - `R399Cwe78Flow84DiagnosticTest.java`
- 1 new baseline runner added: `JulietTestRunnerCwe122S01.java`
- 3 new docs added:
  - `R398-CWE126-DATA-POINTER-BOUND-FIX-2026-08-08.md` (with revert details)
  - `R399-CWE78-FLOW84-DIAGNOSTIC-2026-08-08.md`
  - `R401-R37X-PLUS-CYCLE-SUMMARY-2026-08-08.md` (this doc)

## Future R37X+ rounds (next cycle)

| Round | Description | Expected impact |
|-------|-------------|-----------------|
| R398 v2 (or future) | R63 retry: loop-aware def chain + R398 fixes (one at a time, with per-bucket baseline) | CWE-126 -200..-300 FP, +50 TP (multi-alloca GOOD) |
| R399 v2 | C++ class hierarchy _84 family: constructor/destructor member tracking | CWE-78 +200..+300 TP (_84 family) |
| R400 v2 | CWE-122 full baseline (60min cap or s02-s09 split) | baseline snapshot |
| R125 | Pre-existing IntegerOverflowChecker unsigned predicate path | CWE-190/191 +50..+100 TP |
| R138 v2 | Z3Solver.checkSlt polarity fix + addEnumRangeConstraint re-enable | CWE-190 mixed enums +20..+50 TP |

## Diagnostics carried forward (for future rounds)

- `R398Cwe126DataPointerBoundDiagnosticTest`: prints the per-bucket
  findings for the CWE-126 char_alloca_loop_01 file. Used to
  verify the GOOD case suppression.
- `R398Cwe126TacDumpTest`: prints the full TAC IR for the same
  file. Used to identify the `cast_0 = (char*) call_0` IR shape
  that breaks the castSourceSize walk.
- `R399Cwe78Flow84DiagnosticTest`: 2 tests, confirms the _84
  family is FN and the R151 IR tagging is correct.
- `JulietTestRunnerCwe122S01`: 36-file baseline for CWE-122.

## Cycle process notes

- The R398 investigation was deep: 3 root causes identified, 2
  fix attempts (R398 v1 all-3-fixes, R398 v2 fixes-1-and-2),
  both regressed. The revert to pre-R398 state is the safe
  outcome.
- The R399 diagnostic was lightweight: confirmed the _84 family
  is FN (R151 step 3 doesn't cover it). The proper fix is a
  2-3 round effort, deferred.
- The R400 baseline is in progress at commit time. The s01-only
  scope was chosen to fit within the mvn 30 min timeout.
- The cycle ran 1-4 in order as the user requested. The R398
  revert was the right call to avoid a real regression.

## Closing notes

The R37X+ cycle 1-4 didn't achieve a metric win, but the
diagnostic findings are valuable for future rounds:

1. The CWE-126 GOOD case over-fire has 3 known root causes.
   The proper fix needs a loop-aware def chain (R63 retry).
2. The CWE-78 _84 family is confirmed FN. The proper fix needs
   member tracking.
3. R125 pre-existing failure is documented. The proper fix is in
   IntegerOverflowChecker (not in scope of R398).

These are all multi-round fixes (2-3 rounds each). The next
cycle should pick one of them and focus.
