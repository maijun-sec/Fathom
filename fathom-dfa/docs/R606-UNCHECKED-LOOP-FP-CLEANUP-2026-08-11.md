# CWE-606 (2026-08-11) — Unchecked Loop Condition baseline

**Cycle**: 18 (CWE-606 baseline)
**Status**: BASELINE only — no checker changes.

## Baseline

CWE-606 (Unchecked Loop Condition) is already detected by
existing checkers (likely `TaintedChecker` or a generic loop
bound check that flags tainted data flowing into a for-loop
condition). Current state:

| Metric   | CWE-606 |
|----------|--------:|
| TP       | 700     |
| FP       | 700     |
| FN       | 0       |
| TN       | 0       |
| Precision| 50.0%   |
| Recall   | 100.0%  |
| Files    | 820     |

**Key insight**: 100% recall means 0 BAD sub-cases are missed.
The win is in **precision**: 700 good cases are
false-positive. Each FP needs the checker to recognise the
guarding `if (data < MAX_LOOP)` pattern (flow variant 01
Baseline) and skip the for-loop flag when the guard is on
the live path.

## Why this is harder than the original "+200 TP" estimate

The cycle 17 work summary projected +200 TP for CWE-606. The
projection was based on 0 TP baseline. The actual baseline
is 700 TP (existing checkers already detect all BAD cases).
The actual win is precision improvement, not recall
improvement. Different kind of work — instead of writing a
new checker, need to add a guard-recognition short-circuit
to an existing checker.

## Future work (CWE-606 precision improvement)

- **R606-1 (cycle 19 candidate)**: add a Branch-walk
  short-circuit to the existing taint flow into for-loop
  bounds. For the GOOD case pattern
  ```
  if (data < MAX_LOOP) {
      for (i = 0; i < data; i++) { ... }
  }
  ```
  the Branch in the predecessor of the for-loop header is
  a `data < MAX_LOOP` upper bound. R103 already implements
  the B2G guard walk for CWE-190/191. The CWE-606 detector
  needs an analogous walk: for any taint flow into the
  for-loop bound, check if a Branch with an upper bound on
  the bound var guards the for-loop.

- **R606-2 (cycle 20+)**: handle cross-function guards
  (e.g. `helper(data); helper has if (data < MAX)` then
  the for-loop is in the caller's frame). Requires
  cross-function Branch walking.

## Files

- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/JulietTestRunnerCwe606.java`
  (NEW, 1555 bytes) — basic test runner to measure CWE-606
  baseline. 700 TP / 700 FP / 50% P / 100% R / 820 files.
- `fathom-dfa/docs/R606-UNCHECKED-LOOP-FP-CLEANUP-2026-08-11.md`
  (this file)

## Cross-project lessons (static analysis taint-to-sink)

1. **Always measure baseline before estimating new-checker
   win.** The original cycle 17 projection said +200 TP for
   CWE-606. The actual baseline is 700 TP — the existing
   checkers already detect all BAD sub-cases. The work
   is precision improvement, not new-checker development.
   Different effort, different design.
2. **The 50/50 P/R baseline is the typical pattern for a
   pure taint-flow checker.** Every BAD fires (taint
   reaches sink), every GOOD also fires (no guard
   recognition). To reach 100% precision, the checker
   must learn the guard pattern. R103 (R91 path-aware
   B2G guard walk for CWE-190/191) is the template.
3. **820 files / 700 TP** is a lot of test cases. A
   single per-file test would miss the headline metric.
   The Juliet test runner's per-bucket attribution is
   the right way to track CWE-606 progress.
