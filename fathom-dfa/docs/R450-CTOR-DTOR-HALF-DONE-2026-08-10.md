# R450 CWE-78 _84 ctor/dtor — HALF DONE (deferred to R451)

> **STATUS (2026-08-10)**: STALE — superseded by R451 doc. The
> analysis-side wiring IS complete (TaintChecker
> `precomputeClassFieldTaint` + bypass in
> `functionHasReachableSinkSource`). The R451 diagnostic
> confirmed dtor findings fire. The CWE-78 metric counter
> doesn't attribute dtor findings back to `bad()`, so the
> per-CWE TP/FP numbers are unchanged. R452 plan documented
> in `R451-CWE78-CTOR-DTOR-FINDINGS-2026-08-10.md`.
>

## Status: IR-side complete, analysis-side NOT YET WIRED

The CWE-78 _84 (C++ class ctor/destructor) flow is the next
big unblocked win. The IR-side machinery is in place
(`TacFunction.ctorFirstAssignField`,
`TacFunction.classFieldKeys`, `DeclarationTranslator` ctor
recorder + dtor arg rewriter). The analysis side
(`TaintChecker` / `CrossFunctionConstantPropagation`)
does **NOT** yet read the class-field keys, so the
IR-side work produces tagged TacVars but no TPs.

## What works today

1. `DeclarationTranslator.r450RecordCtorFirstAssignField`:
   scans the ctor's entry block, finds the first
   `this->field = param` Assign (matched by name equality
   with the ctor's first param), records the field name
   in `TacFunction.ctorFirstAssignField`, tags the
   target TacVar with the class-field key
   `"ClassName.fieldName"` in
   `TacFunction.recordClassFieldKey`.

2. `DeclarationTranslator.r450RewriteDtorSinkArgs`:
   walks every block's Call instructions, replaces
   macro-named TacVars (e.g. `COMMAND_ARG3_0`,
   `COMMAND_ARG1_0`, `COMMAND_INT_0`) in sink-arg
   positions with a synthetic class-field TacVar (named
   after the ctor's first Assign field, version 0).
   Tags the new var with the same class-field key as
   the ctor's first Assign target.

3. `TacBuilderContext.recordCtorFirstAssignField` /
   `getCtorFirstAssignField`: global map from
   class name to the ctor's first Assign field, so
   the dtor can look it up.

## What's missing

`TaintChecker` / `CrossFunctionConstantPropagation` does
NOT consult the class-field keys. Without analysis-side
wiring:

- The dtor's `data_0` (rewritten from `COMMAND_ARG3_0`)
  has the class-field key but no taint label.
- The ctor's `data_0` has the same class-field key but
  the analysis treats it as a regular local — it does not
  propagate the ctor's first param's taint to the
  class-field key.
- Cross-function taint propagation sees two unrelated
  vars in two different functions and does not link them.

**Result: CWE-78 _84 produces 0 TPs today**, even though
the IR is correctly tagged.

## Diagnostic confirmation

`R399Cwe78Flow84DiagnosticTest` runs the engine on a
handful of CWE-78 _84 files and reports the current
bad() finding count. As of R450 (Z3 cache) landing, the
diagnostic prints `nBadFindings = 0` for all _84 files
because no taint flows from ctor first param to dtor
sink arg.

## Why R450 Z3 cache did not fix this

The Z3 query cache (the official R450) is a
performance-only refactor in `IntegerOverflowChecker`.
It does not change any taint-flow semantics. The
ctor/dtor work in `DeclarationTranslator.java` is a
different R450 effort that was started in a previous
session but never completed; it's parked here for
follow-up.

## R451 plan (the next cycle)

To make CWE-78 _84 fire, the analysis side needs:

1. **In `TaintChecker` pre-scan** (or a sibling
   pre-scan), walk every TacFunction. For each function
   that has a class-field key map:
   - If the function is a ctor, the ctor's first Assign
     target is treated as "tainted by the ctor's first
     param". Record this in a global class-field-taint
     map: `classFieldKey → taintSource`.
   - If the function is a dtor, the dtor's class-field
     TacVar (the rewritten one) is treated as "tainted by
     the class-field-taint map's value".

2. **In `CrossFunctionConstantPropagation`** (or
   similar), the class-field taint map is consulted
   during the pre-scan: when a function reads
   `this->field`, the taint state is determined by
   whether the ctor for that class set the field
   to a tainted value.

3. **For each CWE-78 _84 sub-variant** (8 sub-variants ×
   ~16 sources = ~128 expected TPs once working), the
   BAD function passes `data` (tainted by `recv()`,
   `fgets()`, `connect_socket()` etc.) to the ctor; the
   dtor then uses the class field in a sink
   (`execlp(..., COMMAND_ARG3 = data, ...)`). With the
   analysis-side wiring, the BAD cases fire and the
   GOOD cases (where `data` is a hardcoded safe string)
   do not fire.

## Estimated effort

- IR-side work: **DONE** (no further work needed)
- Analysis-side work: **1-2 d** for a focused
  R451 cycle
- Test + doc: **0.5 d**
- Total R451: **1.5-2.5 d**

## File map (R450 ctor/dtor work)

- `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/ir/TacFunction.java`:
  - `ctorFirstAssignField` field + getter/setter
  - `classFieldKeys` map + `recordClassFieldKey` /
    `classFieldKey` / `classFieldKeys`
- `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/DeclarationTranslator.java`:
  - `r450PostTranslateFunction` (post-translate hook)
  - `r450RecordCtorFirstAssignField`
  - `r450RewriteDtorSinkArgs`
  - `r450IsMacroNamedVar`
- `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/TacBuilderContext.java`:
  - `recordCtorFirstAssignField` / `getCtorFirstAssignField`

## Tests

- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R399Cwe78Flow84DiagnosticTest.java`:
  diagnostic, not a regression test
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R448Cwe78Variant84CtorDtorIrDumpTest.java`:
  IR dump, confirms the IR-side work is reachable
