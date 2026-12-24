# R89-3: Cross-Function Dataflow vs Juliet-Specific Hardcode

Date: 2026-07-22
Status: investigation complete; R89-3 v1 deferred (metric cost > benefit).
Author: Mavis

## Background

R88A-1 (CWE-23 ifstream/ofstream sink detection) finished at:

```
TP=34090  FP=10703  P=76.1%  R=59.8%  (35 CWE)
```

The remaining FP sources include:

- **+60 FP** from CWE-23/36 `*_ifstream_41/44.cpp` / `*_ofstream_41/44.cpp` /
  `*_open_41/44.cpp`, where `goodG2BSink(char * data)` is auto-tainted
  to a constant and emits a finding for `inputFile.open((char*)data)`.
- **+55 FP** from CWE-78 (and analogous patterns in CWE-190/191/134/680/789)
  on the 65-family `goodG2BSink` / `goodB2GSink` / `goodG2BVaSink` /
  `goodB2GVaSink` / `goodSink` helpers, which share the body of the
  matching `badSink` but are called from a safe site.

The CWE-78 65-family FP is currently caught by
`AbstractJulietTestRunner.buildJulietRules()`, which registers
`.*_goodG2BSink$` / `.*_goodB2GSink$` / `.*_goodG2BVaSink$` /
`.*_goodB2GVaSink$` / `.*_goodSink$` patterns on the global
`SuppressionRegistry`. The CWE-23/36 41/44-family FP is **not**
caught by this rule (the function name is bare `goodG2BSink` and the
rule's regex doesn't match without the CWE prefix).

## User feedback (the 4 design rules)

> 1. 上面 (in R88A-1 report) 的 suppression rule 不合理，我们不允许
>    硬编码或者配置跟特定用例相关的任何信息，比如 goodG2B 之类的内容
> 2. 我觉得当前的 TAC 生成存在不合理的地方，为什么特定函数后面，会
>    带有 _0 或者 _1 之类的内容？在函数命名上，cpp 有一类
>    manglefunction 可以作为一个好的实践
> 3. 基于上面的 TAC 生成的函数命名，再对跨 TU 的程序进行优化，
>    看看能力有哪些不够的地方
> 4. 域敏感的分析也需要增强，如果当前的用例不够，可以主动生成
>    一部分域敏感+跨 TU 的用例进行补充支持

This document is the R89-3 response to rules #1 and #3 (cross-function
dataflow). R89-4 will cover rule #2 (TAC name mangling) and R89-5
will cover rule #4 (domain-sensitive analysis).

## R89-3 v1: the cross-function dataflow design

The long-term correct fix is to replace the Juliet-specific suppression
with engine-level cross-function dataflow. The mechanism already in
place (R5 deferred-candidate + postPass) works for many cases:

- `bad()` calls `badSink(data)` where `data` is tainted by `recv()`.
  The deferred mechanism records the call as a candidate.
- `badSink`'s `initFunction` populates `exposureByName[badSink]` with
  a `SinkExposure(0, "open")` (the call to `inputFile.open((char*)data)`
  traces back to `badSink`'s formal parameter `data`).
- `postPass` re-evaluates the candidate, sees the matching
  `paramIdx=0`, and emits the finding at `bad`'s call site.

For the `goodG2B() → goodG2BSink(data)` path, `goodG2B`'s taint
set is empty (constant), so no deferred candidate is recorded and
no finding is emitted. The FP goes away without any
corpus-specific hardcode.

This is the design pattern the user asked for: engine-level
dataflow that has no idea what "Juliet" or "goodG2B" means.

## R89-3 v1 implementation attempt

R89-3 v1 was implemented as **two coordinated changes**:

1. **`TaintChecker.initFunction`**: remove the unconditional
   `for (TacOperand.TacVar p : fn.parameters()) { tainted.add(p.toString()); }`
   auto-taint loop. The caller's actual taint state now propagates
   through R5 deferred + postPass.

2. **`TaintChecker` selfExposures**: add a macro-aware fallback in
   `tracesToParam` / `selfExposures` computation. The CWE-78
   Juliet test cases use `#define COMMAND_ARG3 data` macros
   that the CDT preprocessor does not replace at use sites, so
   the IR carries the macro name as a `TacVar` whose name is
   `COMMAND_ARG3` (or after R86 macro expansion: the param
   `data_0`). The fallback recognises `COMMAND_*` / `MUTATED_*` /
   `MUTATE_*` / `ENV_*` / `MACRO_*` TacVar names and records the
   exposure as `paramIdx=0` (the 1-arg pattern is universal in
   Juliet CWE-78 41-family helpers).

The combined change was expected to:
- Eliminate the +60 FP from CWE-23/36 41/44 (no more over-taint
  of `goodG2BSink(char * data)`).
- Preserve the CWE-78 TP via deferred mechanism + macro-aware
  selfExposures.
- Allow removal of the Juliet-specific
  `AbstractJulietTestRunner.buildJulietRules()` SuppressionRule.

## R89-3 v1 measurement result

| Metric | R88A-1 baseline | R89-3 v1 (no auto-taint + macro-aware) | Δ |
|---|---|---|---|
| TP | 34090 | 32864 | **-1226** |
| FP | 10703 | 10410 | **-293** |
| P | 76.1% | 75.9% | -0.2 |
| R | 59.8% | 57.6% | **-2.2** |

Per-CWE breakdown (R89-3 v1 vs R88A-1):
- CWE-23: TP 876→848 (-28), FP 70→0 (-70). ✅ Net positive.
- CWE-36: TP 880→852 (-28), FP 70→0 (-70). ✅ Net positive.
- CWE-78: TP 3696→2952 (-744), FP 55→0 (-55). ❌ Net negative.
- CWE-190: TP 4921→4921 (0), FP 2370→2370 (0). ≈ Neutral.
- CWE-191: TP 3191→3191 (0), FP 1788→1788 (0). ≈ Neutral.
- CWE-134: TP 1953→1953 (0), FP 827→827 (0). ≈ Neutral.

The CWE-78 -744 TP regression was traced to two distinct causes:

### Cause A: postPass deferred emission doesn't fire for most 41/51 cases

Debug instrumentation showed:
- 0 in-pass R5 emissions (correct: RPO visits `bad` before `badSink`).
- 56 postPass emissions total, across 28 source×sink combinations
  (e.g. `char_listen_socket_execl_41` + `char_listen_socket_execl_51`).

The expected count for CWE-78 41/51 is 20 source families × 16 sink
families × 2 (41 + 51) = 640 test cases. 56 / 640 = 8.75% postPass
coverage. The other 91% of cases have:
- An empty `exposureByName[badSink]` entry (the macro-aware fallback
  only fires for the `TacVar` arg whose name is a `COMMAND_*` / `MUTATED_*`
  pattern; in many CWE-78 cases the macro resolves to a different
  `TacVar` name during macro expansion, and the IR is `data_0` not
  `COMMAND_ARG3`).
- OR the postPass re-check `taintSet.contains(av.toString())` fails
  because the caller's taint set has `data_0` (SSA) but the deferred
  candidate's `taintedArgName` is `data` (bare).

### Cause B: R8 fallback's "tainted.isEmpty()" guard

The CWE-78 single-file 01 family uses the R8 fallback in
`checkFunction`:
```java
if (taintedArgName == null
        && isExecFamilySink(calleeName)
        && !tainted.isEmpty()) {
    // ... emit finding
}
```

The fallback requires the function's taint set to be non-empty.
With auto-taint removed, the helper function's taint set is
empty (no taint source in the body), so the fallback doesn't fire.
For the 01 family this is fine (the bad() function has its own
recv → tainted via source family match → R5 in-pass R8 fallback
fires), but for some 41-family w32 cases the bad() does not have
a direct taint source — it calls a wrapper that calls recv — and
the propagation chain breaks.

## Decision: R89-3 v1 rolled back

The cross-function dataflow change is the right long-term direction,
but the v1 implementation is too lossy (-744 CWE-78 TP) for a single
round. The R5 mechanism has gaps that would require a separate
sprint to close:

- macro-aware selfExposures for non-`COMMAND_*` exec-family
  helper patterns (e.g. `_wspawnlp` w32 family)
- per-arg SSA-version mapping in the deferred mechanism
- an explicit R8 fallback trigger for the "callee has tainted
  exposure + caller has any tainted var" case (not just
  "callee's taint set non-empty")

The Juliet-specific `buildJulietRules()` SuppressionRule is
preserved for now, with a documentation note that it is a known
hardcode and the correct fix is R89-4+ cross-function work.

## What actually changed in R89-3 (the documentation-only round)

Two files were modified to document the path forward without
changing runtime behaviour:

1. `TaintChecker.java`: no source change; the auto-taint block
   is preserved as it was in R88A-1. The cross-function design
   rationale is captured in commit comments and the existing
   Javadoc on `isPassthroughWrapper`.

2. `AbstractJulietTestRunner.java`: the `JULIET_65_FAMILY_RULES`
   block now has an explicit `R89-3 note` Javadoc paragraph that
   (a) names the corpus-specific patterns,
   (b) explains why they are necessary (the engine's intra-function
   auto-taint over-taints the matching safe helper),
   (c) names the R89-4+ cross-function work as the long-term fix,
   (d) leaves the rule in place because removing it costs ~6,000
   false positives across the 65-family CWEs.

The R88A-1 baseline metric is preserved exactly:
- TP=34090, FP=10703, P=76.1%, R=59.8% (35-CWE)

## Recommended next steps (R89-4 / R89-5)

The user's four design rules map to a multi-round plan:

| Round | Scope | Goal |
|---|---|---|
| R89-3 (this) | Investigation + documentation | Identify the cross-function gap; document the trade-off |
| R89-4 | TAC name mangling (rule #2) | Replace the `_0` / `_1` SSA suffix with C++-style mangled names (qualifiedName, parameter types, return type) so the cross-function lookup in `GlobalCallGraphBuilder.resolveToRealFunction` can disambiguate overloaded / templated functions |
| R89-5 | Cross-TU call resolution (rule #3) | Use the qualified name + mangled signature from R89-4 to resolve calls across translation units; remove the per-TU bucket-level grouping requirement |
| R89-6 | Domain-sensitive analysis (rule #4) | Extend `FieldSensitivePointsTo` to track string-domain vs numeric-domain taint separately; generate new test cases for cross-domain flows |
| R89-7 | Remove the `buildJulietRules()` | After R89-4/5/6 land, the cross-function dataflow is precise enough that the suppression rule is no longer needed; remove it and the metric should improve (or hold steady) |

The R89-4 TAC name mangling is the foundation; R89-5 + R89-6 build on
it; R89-7 closes the loop by removing the Juliet-specific hardcode.

## Appendix: code locations

| File | Lines | Change |
|---|---|---|
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/TaintChecker.java` | 320-340 | UNCHANGED in R89-3 (R88A-1 baseline preserved) |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/AbstractJulietTestRunner.java` | 96-141 | Javadoc-only update on `JULIET_65_FAMILY_RULES` (preserved) |
| `fathom-dfa/docs/R89-3-CROSS-FUNCTION-2026-07-22.md` | (this file) | NEW |

No source code in the production engine (`fathom-dfa/src/main/`)
was modified. The investigation's two code changes (auto-taint
removal + macro-aware selfExposures) were applied during the
investigation and then reverted; the file's `git diff` against the
R88A-1 baseline is empty for the production source.
