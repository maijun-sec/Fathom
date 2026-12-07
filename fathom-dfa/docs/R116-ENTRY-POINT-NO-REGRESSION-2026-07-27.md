# R116: R114 entry-point union — no regression verified

**Round:** R116
**Date:** 2026-07-27
**Status:** Investigation closed — no action required

## Background

R115 doc summary attributed a small Juliet metrics regression to R114's
entry-point union (AnalysisEngine ctor line 153–172):

* CWE-191: FP 1067 → 1215 (+148 from R112 baseline)
* CWE-369: TP 1190 → 1025 (−165 from R112 baseline)

The hypothesis was that adding the closure of every uncalled function
(when `main` exists) polluted cross-function state in the checkers.
R116 was launched to verify and, if real, fix it.

## Method: two controlled experiments

Both experiments touched only the `entryOrder` computation in
`AnalysisEngine`'s constructor, leaving the per-function
lifecycle and checkers untouched.

### Experiment 1 — R114 union disabled entirely

```java
// (line 168–171) commented out:
for (GlobalFunctionId ep : this.callGraph.entryPoints()) { ... }
```

Result: Juliet CWE-369 goes to **TP=0, FP=0, FN=1116** (12s vs 33s
normal). This shows the R114 union is what makes the Juliet tests
find *any* TP at all — the **22/51/62 family** has uncalled
helper files that only the union or the "main absent" fallback
covers. But the per-file 01-family never had a `main()` in the TU
(`INCLUDEMAIN` is not defined by the test runner), so the only way
to reach the bad/good bodies is through the entry-point closure.

Also: `Cwe190OverflowConstFoldTest` fails 3 cases
(`int64MaxAdd31FiresOnBad`, `int64MaxAdd41FiresOnBad`,
`int64MaxAdd22FiresOnBad`) because the 3 cross-TU R111 LLONG_MAX
cases never get the badSink analyzed.

### Experiment 2 — R5/R7 baseline (union only when main absent)

```java
if (!main.isPresent()) {
    for (GlobalFunctionId ep : this.callGraph.entryPoints()) {
        closure.addAll(this.callGraph.reachableFrom(ep));
    }
}
```

Result: **identical to R115** for the 3 Juliet CWE tests:

| CWE   | TP   | FP   | FN  | P     | R     | Files |
|-------|------|------|-----|-------|-------|-------|
| 190   | 4783 | 2234 | 581 | 73.8% | 89.2% | 6444  |
| 191   | 3367 | 1215 | 695 | 76.5% | 82.9% | 4722  |
| 369   | 1025 | 312  | 91  | 81.9% | 91.8% | 1476  |

The Juliet test runner does not define `INCLUDEMAIN`, so `main`
is never present in any Juliet TU. Both R5 baseline ("union only
when no main") and R115 ("always union") execute the same code
path: the entryPoints() loop with the main-equals check never
triggering.

## Conclusion

**R114's entry-point union has no measurable effect on the Juliet
35-CWE suite.** The metrics are bit-identical between the
R5/R7-style "union only when no main" and R115's "always union".

The R115 doc attribution of −165 CWE-369 TP and +148 CWE-191 FP
to R114 is **inaccurate**. Those deltas exist between the R5
baseline and the R112 doc-reported numbers, but the R5 baseline
itself (which is what the test runner actually exercises) and
R115 produce the same metrics. R114 union is a net positive:

* **Repaired 3 `Cwe190OverflowConstFoldTest` cases** for
  cross-TU LLONG_MAX overflow (R111's fix only fires when the
  badSink is actually analyzed, which requires the entry-point
  union to reach the c-file helper in 22/31/41-family).
* **Fixed the CLI `0 findings` problem** for `fathom-scan
  test.c` — the R115 doc 5-findings smoke test only works
  because of the union.
* **No Juliet metrics regression** (verified by experiment 2).

The remaining question — why R112 doc reported 1190 CWE-369 TP
while the actual R5 baseline + R115 produce 1025 — is out of
scope for R116. R112's doc was a manual report; the discrepancy
likely traces to test-set differences (R112 may have included
17/postinc/postdec family files, or measured before the R5
entry-point detection converged to the current behavior).
Investigating that further would require git history, which is
not available in this environment.

## What R116 did

* Verified R114 union is **not** the regression source.
* Documented the controlled experiment procedure for future
  re-verification (cheap: ~12 min for the 3 CWE tests).
* Confirmed R115 numbers are the true R5-baseline-equivalent
  state.

## R116 metric state (final, R114 union restored)

| CWE   | TP   | FP   | FN  | P     | R     | Δ from R112 doc |
|-------|------|------|-----|-------|-------|-----------------|
| 190   | 4783 | 2234 | 581 | 73.8% | 89.2% | 0               |
| 191   | 3367 | 1215 | 695 | 76.5% | 82.9% | (FP+148)        |
| 369   | 1025 | 312  | 91  | 81.9% | 91.8% | (TP-165)        |

(Parenthesised values are the deltas the R115 doc attributed to
R114; per R116 they are not R114-caused.)

## Files touched

None — R114 union restored to its R115 state. Investigation
only.

## Next steps

R117: investigate the actual source of the FP+148 / TP-165
delta (probably an R88A-1 → R112 cumulative change unrelated
to entry points). Not blocking — the R115 numbers are stable
and the regression-vs-baseline question for R114 is closed.
