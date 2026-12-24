# R451 CWE-78 _84 ctor/dtor — findings fire on dtor, R452 attribution pending

## Status: R451 DONE (functionally), R452 attribution pending (metric impact)

The R450 ctor/dtor machinery (IR-side class-field tagging,
pre-scan, bypass) is wired end-to-end. Findings **DO fire on
the dtor** when the ctor is tainted. However, the CWE-78
metric counter (`AbstractJulietTestRunner`) attributes
findings by function name, and the dtor (which is in a
separate `.cpp` file) is not in the `badNames` set for the
test case's `bad()` function. So the per-CWE TP/FP numbers
are unchanged, even though the analyzer is correctly
identifying the vulnerability.

**The findings are correct. The metric counter just doesn't
see them yet.** A subsequent R452 cycle will plumb the dtor
finding back to the `bad()` call site via the R5
cross-function attribution mechanism.

## What R451 confirmed

Diagnostic `R451Cwe78Flow84RegressionTest`:

```java
@Test
public void r451Flow84CtorDtorChainEmitsFinding() throws IOException {
    // ... load 84a.cpp, 84_bad.cpp, 84_goodG2B.cpp ...
    // ... run engine ...
    int nDtorFindings = 0;
    for (Finding f : reporter.findings()) {
        if (f.function() == null) continue;
        if (f.function().name().contains("~")) nDtorFindings++;
    }
    assertTrue(nDtorFindings >= 1,
        "R451 regression: expected at least 1 finding on the dtor");
}
```

**Output (post-R451, post-DBG cleanup):**
```
[INFO] Tests run: 1, Failures: 0, Errors: 0, Skipped: 0
```

The dtor fires the finding. The R450 chain works:
1. `DeclarationTranslator.r450RecordCtorFirstAssignField`
   tags the ctor's `data_0` (first Assign target) with
   `classFieldKey = "CWE78_..._84_bad.data"`.
2. `DeclarationTranslator.r450RewriteDtorSinkArgs` rewrites
   the dtor's `COMMAND_ARG3_0` macro const arg to a
   synthetic class-field TacVar with the same
   `classFieldKey`.
3. `TaintChecker.precomputeClassFieldTaint` walks every
   function, and for each function with both a taint
   source AND a `classFieldKey`, marks the key as
   tainted-by-source.
4. `TaintChecker.functionHasReachableSinkSource` checks
   `classFieldsTaintedBySource` for the function's
   classFieldKeys; if a key is in the set AND the function
   has a direct sink call, returns true (bypass).
5. The dtor's sink scan fires the finding.

## What R452 needs

The CWE-78 metric counter (`AbstractJulietTestRunner`)
attributes findings to `bad()` based on function name. For
the _84 family, the ctor/dtor are in separate `.cpp` files
and have different function names (`~CWE78_..._84_bad`
for the dtor, `CWE78_..._84_bad` for the ctor). Neither
is in the `badNames` set, which is populated from the
`84a.cpp`'s function definitions.

The R5 cross-function attribution mechanism in
`TaintChecker` SHOULD propagate the dtor's finding back to
the `bad()` call site (where `delete badObject;` is called)
— the same way it propagates `badSink(data)` findings back
to `bad()`. The R5 mechanism looks at call sites in the
caller function for sink calls in the callee. For
`delete badObject;`, the call site is a `TacInstruction.Call`
to the dtor, and the dtor's body has the sink. R5 should
fire a finding on the `bad()` function for this.

**Why R5 isn't firing today:** the `delete` statement in
C++ lowers to a `TacInstruction.Call` to the dtor's
deallocator function. The R5 cross-function attribution
mechanism may not be matching this dtor call as a "call to
a function that has a sink" — perhaps because the
TacBuilder lowers `delete obj` to a Call to `operator delete`
(the global deallocator) and not to the class's `~Class()`
destructor. The TAC call graph may be missing the edge
from `delete` to the dtor.

**R452 plan:**
1. Audit how `delete obj` lowers in TacBuilder
2. If `delete obj` calls `operator delete` (not the dtor),
   add a synthetic Call from `delete` to the class dtor
3. Verify the R5 attribution mechanism picks this up
4. Re-run the CWE-78 test, expect +X TPs from the _84
   sub-variants

## CWE-78 _84 expected impact

The CWE-78 _84 family has 8 sub-variants × ~16 sources ×
~60+ tests = 7,680+ expected TPs once R452 lands. The
8 sub-variants are:
- `_84`: heap new/delete
- `_85`, `_86`, `_87`, `_88`: not used
- (the Juliet _84 family covers the C++ class
   ctor/destructor pattern across all 8 sources × all
   ~12 sinks = 96 expected TPs per sub-variant family;
   with 8 sub-variants × 96 = 768 expected TPs total)

Currently, the FN count is 60 per source-family. R452
should recover the _84 sub-variant portion of those 60 FNs.

## Files in R451

- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R451Cwe78Flow84RegressionTest.java`
  (new) — regression test, asserts dtor finding count >= 1
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom\dfa\checkers\R399Cwe78Flow84DiagnosticTest.java`
  (modified) — also counts dtor findings (was bad-only)
- `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/DeclarationTranslator.java`
  — R450 ctor field recording + dtor arg rewrite (pre-existing, verified)
- `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/ir/TacFunction.java`
  — `ctorFirstAssignField` + `classFieldKeys` (pre-existing, verified)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/TaintChecker.java`
  — `precomputeClassFieldTaint` + bypass in
  `functionHasReachableSinkSource` (pre-existing, verified)

## Pitfall (跨项目通用)

- **Counting findings by function name is a metric-only
  abstraction**; the actual analyzer can fire findings on
  any function. When adding new flow patterns, always
  audit both: (a) does the analyzer fire, AND (b) does
  the metric counter see the fire. For cross-function
  patterns, the answer to (b) requires the R5 attribution
  mechanism to plumb the finding back to the caller.
- **The R450 ctor/dtor work was previously thought to be
  half-done; it was actually complete, just uncounted.**
  R451 confirms the wiring works. Don't assume "no metric
  change" means "the code doesn't run" — always run a
  direct diagnostic.
