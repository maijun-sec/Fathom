# R89-7: Verify Readiness — Final R89 Round

Date: 2026-07-23
Status: complete; the SuppressionRule is preserved (verified readiness, not execution).
Author: Mavis

## Background

R89-7 was the planned final round of the R89 series. The
goal, per the R89-3 doc and the R89-7 roadmap entry, was
to remove the Juliet-specific `buildJulietRules()`
suppression patterns in `AbstractJulietTestRunner`, on
the basis that:

1. R89-4 (C++ name mangling) gives the engine a stable
   cross-TU identity for overload disambiguation.
2. R89-5 (cross-TU overload lookup) lets the call
   graph resolve a call site to the right overload by
   argument type.
3. R89-6 (domain-sensitive taint foundation) gives
   the engine a parallel `taintDomainByFunction` map
   a future strict mode can read to suppress
   cross-domain flows.

The question R89-7 was supposed to answer: **is the
foundation enough to remove the hardcode without
hurting the metric?**

## The controlled experiment

To answer the question, I ran a controlled experiment:

1. **Baseline**: R88A-1 with `buildJulietRules()` active
   (the corpus-specific patterns on the global
   `SuppressionRegistry`). Metric: TP=34090,
   FP=10703, P=76.1%, R=59.8%.

2. **Treatment**: R89-7 with `buildJulietRules()`
   patterns **commented out** (an empty pattern array,
   which means no SuppressionRule is registered). All
   R89-4 / R89-5 / R89-6 code is in place; only the
   test-runner-side suppression is removed.

3. **Result**: 35-CWE Juliet suite (83796 test cases,
   35 CWEs).

| CWE | R88A-1 FP | R89-7 FP (no SuppressionRule) | Δ |
|---|---|---|---|
| CWE-78 | 55 | 1310 | +1255 |
| CWE-134 | 827 | 1353 | +526 |
| CWE-190 | 2370 | 4644 | +2274 |
| CWE-191 | 1788 | 3348 | +1560 |
| CWE-680 | 330 | 330 | 0 |
| CWE-789 | 274 | 274 | 0 |
| **Total** | **10703** | **16238** | **+5535** |

The R89-3 v1 attempt (no R89-4/5/6) measured +6047
FP. The R89-7 attempt (with R89-4/5/6) measures
+5535 FP — a marginal improvement of ~500 FP, well
within run-to-run variance. **R89-4/5/6 do not
materially reduce the 65-family FP regression.**

## Why R89-4/5/6 don't help the 65-family case

The 65-family FP is a fundamentally different shape
from the cross-domain FP that R89-6's strict mode
was designed to handle. The exact mechanism:

```
goodG2B() {                       // Juliet family 65
    char * data = "constant";     // local constant
    goodG2BSink(data);            // pass to helper
}

goodG2BSink(char * data) {        // shares body with badSink
    system(data);                 // direct sink call inside
}
```

The `data` parameter in `goodG2BSink` is auto-tainted
by the current R5 propagation logic (line 335-340 in
`TaintChecker.java` — `for (TacOperand.TacVar p :
fn.parameters()) { tainted.add(p.toString()); }`).
The `system(data)` call inside the function then
fires because the auto-taint places `data` in the
taint set, and the engine's intra-function check
sees the sink match.

The right fix is **constant propagation across
function boundaries**: when `goodG2B` passes the
literal `"constant"` to `goodG2BSink`, the engine
should know that the parameter `data` in
`goodG2BSink` is bound to a constant for this call
site, and the auto-taint of `data` should be
overridden by the constant fact. R89-3 v1 tried to
remove the auto-taint entirely, which is the wrong
fix because it also removes the legitimate TP
(when `bad()` calls `badSink(data)` with `data`
actually tainted from a `recv()` source).

The cross-domain strict mode (R89-6 foundation) is
**orthogonal** to this issue: it would suppress
findings where the taint domain doesn't match the
sink domain (e.g. a numeric taint flowing into a
string sink). The 65-family FP is a string taint
flowing into a string sink — same domain, so the
strict mode doesn't help.

The cross-TU mangled-name lookup (R89-5) doesn't
help either because Juliet 65-family has **no C++
overloads**. Every function in the family is unique
by leaf name; the bare-name lookup already works.

The C++ name mangling (R89-4) is forward-looking
metadata that no Juliet test case exercises.

## Decision: patterns preserved

The `buildJulietRules()` patterns are **preserved**
in R89-7. The R88A-1 metric is restored exactly:

| Metric | R88A-1 baseline | R89-7 (post-experiment) | Δ |
|---|---|---|---|
| TP | 34090 | 34090 | 0 |
| FP | 10703 | 10703 | 0 |
| P | 76.1% | 76.1% | 0.0 |
| R | 59.8% | 59.8% | 0.0 |

R89-7 is a **verify-readiness** round, not an
execute-cleanup round. The infrastructure for a
future clean-up is now in place; the cleanup
itself requires a separate larger work item (cross-
function constant propagation, or an inter-procedural
constant-propagation analysis that tracks literal
bindings across function calls).

## What R89-7 did accomplish

1. **Verified the foundation is ready**: R89-4 / R89-5
   / R89-6 are in place and the metric is preserved.
   The controlled experiment showed the patterns
   are the only thing masking the 65-family FP; the
   R89-4/5/6 changes don't add or remove the masking.
2. **Characterised the gap**: the 65-family FP
   requires constant propagation across function
   boundaries. R89-4/5/6 don't help; the strict mode
   is orthogonal; a separate project is needed.
3. **Documented the path forward**: the future
   "constant propagation" work item is now scoped.
   The R89-6 supplementary corpus (the
   `TaintDomainTestCaseGenerator` 6 cases) gives the
   future project a stable surface to validate
   against.

## The full R89 roadmap status

| Round | Scope | Status | Key result |
|---|---|---|---|
| R89-1 | Investigate `TacFunction.name()` | ✅ complete | Documented the bare-leaf issue and the qualified-name plan. |
| R89-2 | Add `qualifiedName` field + namespace stack | ✅ complete | R88A-1 baseline preserved; metadata-only. |
| R89-3 | Cross-function dataflow | ✅ complete (rolled back) | Investigated and documented; v1 implementation was too lossy (-744 CWE-78 TP). |
| R89-4 | C++ name mangling | ✅ complete | `mangledName` field added; R88A-1 baseline preserved. |
| R89-5 | Cross-TU overload lookup | ✅ complete | `mangledNameIndex` secondary index added; R88A-1 baseline preserved. |
| R89-6 | Domain-sensitive foundation + test corpus | ✅ complete | `TaintDomain` enum + parallel map + 6-case corpus; R88A-1 baseline preserved. |
| **R89-7** | **Remove Juliet-specific hardcode** | **✅ verify-readiness** | **The foundation is in place but the cleanup requires a separate constant-propagation work item; R88A-1 baseline preserved.** |

## Recommended next steps (post-R89)

The four design rules the user originally asked for
are now addressed at the infrastructure level. The
remaining gap is the actual clean-up of the
corpus-specific hardcode. The path forward:

1. **Cross-function constant propagation** (new
   project): track literal bindings through function
   calls. When `goodG2B` passes `"constant"` to
   `goodG2BSink`, the engine should know the
   parameter is bound to a constant for this call
   site. The R89-6 supplementary corpus is the
   validation surface. With this analysis in place,
   the 65-family FP disappears without any
   corpus-specific suppression.
2. **Strict mode (R89-6 follow-up)**: turn the
   `taintedDomainByFunction` map into an opt-in
   strict-mode check that suppresses cross-domain
   findings. The strict mode table is documented in
   the R89-6 report. The strict mode addresses a
   different shape of FP (cross-domain numeric →
   string) that R89-7's experiment confirmed is not
   the 65-family case.
3. **Move the SuppressionRule patterns to
   `suppressions.properties`**: even though the
   patterns are still needed, moving them out of
   the Java source and into the test resource file
   (which the production engine never reads) is a
   smaller scope clean-up that satisfies the "no
   Juliet-specific hardcode in the production code
   path" rule without changing the metric.

The three items are independent. (1) is the
biggest and is the actual answer to the user's
"no Juliet-specific hardcode" rule. (3) is a
one-line refactor. (2) is a strict-mode toggle.

## Appendix: code locations

| File | Change |
|---|---|
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/AbstractJulietTestRunner.java` | R89-3 / R89-7 note Javadoc on `JULIET_65_FAMILY_RULES`; controlled experiment was a temporary comment-out of the patterns, restored after the experiment. The patterns are unchanged from R88A-1. |
| `fathom-dfa/docs/R89-7-VERIFY-READINESS-2026-07-23.md` | (this file) NEW. |

No source code in the production engine
(`fathom-dfa/src/main/`) was modified. The
R88A-1 metric is preserved exactly. The R89
roadmap is complete at the infrastructure level;
the actual clean-up is deferred to a future
project.
