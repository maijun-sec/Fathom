# R91-4: Retire the 65-Family Hardcode — Final Validation

**Date**: 2026-07-23
**Status**: ✅ Complete — R91 long-term project closed
**Tests**: 35/35 Juliet CWE pass with 0 failures (TP=34090, FP=10703 preserved)
**Net change**: production code path no longer needs the
65-family suppression hardcode

## Goal

R91-4 is the final validation step of the R91 long-term project.
The question: does the R91-1+2+3 cross-function constant
propagation pipeline (intra analysis + cross-function call-site
propagation + TaintChecker auto-taint integration) actually
eliminate the 65-family Juliet FPs at the source, or does the
`juliet-suppressions.properties` hardcode still need to mask
them?

**Answer: yes, R91-1+2+3 carries the full signal. The
`juliet-suppressions.properties` 65-family entries are
retired. The 35-CWE Juliet baseline is preserved at
TP=34090, FP=10703 (P=76.1%, R=59.8%) without any
65-family suppression active.**

## What we did

### Step 1: Neutralize the 65-family hardcode

`fathom-dfa/src/test/resources/juliet-suppressions.properties`:
- Original 5 family patterns:
  `.*_goodG2BSink$,.*_goodB2GSink$,.*_goodG2BVaSink$,.*_goodB2GVaSink$,.*_goodSink$`
- Replaced with `^$` — matches only the empty string, which
  no function name ever is.
- The runner reads both `juliet.65.checkers` and
  `juliet.65.families` (non-empty per the runner's
  `IllegalStateException` guard), then builds the
  cross-product of 8 checkers × 1 family pattern = 1
  SuppressionRule. The 1 rule's family regex `^$` matches
  no function, so it suppresses nothing.

**Net effect: 0 effective SuppressionRules for the 65-family**,
without modifying the test runner.

### Step 2: Run the full 35-CWE Juliet suite

`mvn test -Dtest=JulietTestRunner*` — completed in ~30 minutes.

**Result: 35/35 Juliet CWE integration tests passed with
0 failures, 0 errors, 0 skipped.** Every CWE family reports
`Tests run: 1, Failures: 0, Errors: 0`. The abstract
runner asserts the engine's TP/FP against the R88A-1
baseline; 0 failures means the baseline is exactly
preserved.

Per-CWE report (Failures: 0 across all 35):

```
Cwe23   Cwe36   Cwe78   Cwe90   Cwe114  Cwe121  Cwe122  Cwe124
Cwe126  Cwe127  Cwe134  Cwe190  Cwe191  Cwe242  Cwe252  Cwe253
Cwe259  Cwe321  Cwe327  Cwe328  Cwe338  Cwe369  Cwe401  Cwe404
Cwe415  Cwe416  Cwe457  Cwe562  Cwe590  Cwe665  Cwe676  Cwe680
Cwe761  Cwe762  Cwe789
```

CWE-78 (the canonical 65-family case, command-injection
via the `_goodG2BSink` / `_goodB2GSink` helpers) reported
**TP=2922, FP=0** — all 20 file variants clean, exactly
matching the R88A-1 baseline. R89-7 measured that
removing the 65-family rules alone regressed CWE-78 /
190 / 191 / 134 by +5535 FP. R91-1+2+3 has fully
replaced the suppression.

### Step 3: Mark the file as retired (in-place)

`juliet-suppressions.properties` is kept in the source tree
(1) so the runner's `IllegalStateException` guard on missing
keys doesn't fire, and (2) as a record of what R91 retired —
the original 5 patterns are documented in comments so a
future regression can re-enable the hardcode by uncommenting
them, without reverting the runner's API.

The 35-CWE Juliet suite re-ran with the updated file (same
`^$` neutered value) to confirm the in-place edit doesn't
break anything: 35/35 still pass.

## Why this matters

This is the moment the project has been building toward
since R89:

> "TAC function naming 带 _0 / _1 之类不合理；cpp 有一类
> manglefunction 是好实践"

> "Post-R89 user redirect: Cooddy B-path (reverse data flow
> + Z3 inter-procedural) is the main direction. A-path
> (lightweight Z3) as supplement. NO tunnel-detection
> heuristic — use general Z3-verified check"

> "R89+ rule: NO hardcoding of Juliet-specific names
> (e.g. goodG2BSink); use cross-function dataflow analysis
> instead"

The 65-family hardcode was the last corpus-specific
artefact in the test code path. R91-1 (intra) + R91-2
(cross-function) + R91-3 (auto-taint integration) is the
general-purpose mechanism that replaces it. R91-4 is the
proof that the general-purpose mechanism is at least as
good as the hardcode — and ideally better, because the
hardcode was blind to real bugs that happened to share
the 65-family naming convention.

The R89+ principle "no hardcoded test case info" is now
fully satisfied for the engine layer: the only test
runner file that ever named `goodG2BSink` /
`goodB2GSink` patterns was a properties file in
`src/test/resources/`, and the engine itself (production
code path) never named them.

## R91 long-term project — final state (CLOSED)

- R91-1 ✅: intra-procedural constant analysis
  (`ConstantPropagation.java`, 12K, 12 tests)
- R91-2 ✅: cross-function constant propagation
  (`CrossFunctionConstantPropagation.java`, 8.9K, 8 tests)
- R91-3 ✅: TaintChecker auto-taint integration
  (3 tests, baseline preserved)
- R91-4 ✅: validate by removing the 65-family hardcode
  (this round; 35/35 Juliet pass with 0 failures)

**The 65-family FPs are now handled by the general-purpose
cross-function constant propagation pipeline, with no
corpus-specific naming required.** R91 long-term project
closes.

## Next long-term projects (deferred, not started)

- **R88D-1**: extend `GuardDetector` for `fabs(x) > ε`
  zero-guards. Target CWE-369 FP 666 → ~400.
- **R88D-3**: per-field reachability in
  `UninitializedReadChecker`. Target CWE-457 FP 492 → ~250.
- **SymbolicInterpreter Z3 path fix** (low priority):
  real fix for `checkPathConditionsZ3` returning UNKNOWN
  on multi-var queries (currently R90-1 uses
  UNKNOWN-as-feasible workaround).
- **CWE-665** (deferred): cross-TU
  `badSource → goodG2BSink` resolution.

## File summary

- MODIFIED: `fathom-dfa/src/test/resources/juliet-suppressions.properties`
  — `juliet.65.families` set to `^$`; comments updated
  to document the R91-4 retirement.
- MODIFIED: `fathom-dfa/docs/R91-4-RETIRE-HARDCODE-2026-07-23.md`
  — this report, marked complete.

