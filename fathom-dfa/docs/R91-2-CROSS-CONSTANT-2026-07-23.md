# R91-2: Cross-Function Constant Propagation at Call Sites

**Date**: 2026-07-23
**Status**: ✅ Complete
**Tests**: 8/8 new + 332/332 dfa (no regression)

## Goal

Extend R91-1 (intra-procedural constant analysis) with a call-site pass
that propagates each caller's known-constant argument value into the
corresponding formal parameter of the callee. This is the second
piece of the R91 long-term project for the 65-family FP fix.

## What changed

### New: `CrossFunctionConstantPropagation.java`

`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/CrossFunctionConstantPropagation.java`
(NEW, 8.9 KB)

Algorithm (3 steps):

1. **Intra pass** (R91-1 reuse): for every function in the program,
   run `ConstantPropagation.analyze(fn)` to get the per-var
   constant map.
2. **Call-site pass**: for every function in the program, walk every
   `TacInstruction.Call`. For each call, look up the callee by
   bare name. For each call argument, derive its constant value:
   - **`TacConst` (literal)** — `ConstantValue.of(value)`. This
     handles `f(5)` and `g("hello")` without forcing a
     single-use temp variable.
   - **`TacVar`** — look up the value in the caller's intra map.
     The R91-1 result for the caller's local var tells us the
     value at the call site.
   - **Other** — `UNKNOWN` (conservative).
   For each argument with a definite constant, join it into the
   callee's per-param map. The join is conservative:
   - `UNKNOWN ∪ x = x`
   - `x ∪ y (x ≠ y) = UNKNOWN`
   - `x ∪ x = x`
3. **Union with intra** (defensive `putIfAbsent`): for every
   function, ensure it's in the result map. Add intra entries
   **only if no cross-function value is already present** — the
   cross-function layer is the precision-improving one, and we
   don't want intra's `UNKNOWN`-for-params to clobber the
   propagated constant.

### Bug fixed during development

First iteration had `merged.putAll(intraMap)` in Step 3, which
incorrectly **overwrote** the cross-function propagated value
with the intra result (which is `UNKNOWN` for callee params at
function entry). Symptom: 4/8 tests failed with `p=UNKNOWN`
where `p=INT(5)` was expected, even though the diagnostic
showed Step 2 correctly computed `joined=INT(5)`. Fix: switch
to `putIfAbsent` so the cross-function value wins.

Second iteration missed the `TacConst` case (literal args like
`f(5)`). Symptom: `sameCallSitesKeepConstant` failed because
the arg `5` is a literal, not a TacVar. Fix: detect `TacConst`
and call `ConstantValue.of(value)` directly.

## Tests

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/analyze/R91CrossFunctionConstantPropagationTest.java`
(8 tests):

- `intConstantPropagatesToCalleeParam` — `int x = 5; g(x);` →
  callee `g` sees `p=INT(5)`.
- `stringConstantPropagatesToCalleeParam` — `char * s = "hello"; g(s);` →
  callee sees `p=STRING("hello")`.
- `unknownArgLeavesCalleeParamUnknown` — `scanf(...)` side
  effect → caller var `UNKNOWN` → callee `p=UNKNOWN`.
- `conflictingCallSitesCollapseToUnknown` — `g(5)` + `g(7)` →
  callee `p=UNKNOWN`.
- `sameCallSitesKeepConstant` — `g(5)` + `g(5)` (literal args) →
  callee `p=INT(5)`.
- `goodG2BDataPropagatesToHelper` — 65-family pattern:
  `data = "constant"; tunnel_helper(data);` → helper sees
  `data=STRING("constant")`.
- `badDataLeavesHelperParamUnknown` — 65-family `bad`:
  `recv(0, data, 16); tunnel_helper(data);` → helper sees
  `data=UNKNOWN` (forward taint keeps auto-taint).
- `everyFunctionAppearsInResult` — every function has an
  entry, even callers that are not callees themselves.

## Why this matters for the 65-family fix

The 65-family `goodG2B` body is
`char * data = "constant"; tunnel_helper(data);`. R91-1
reports `data` as `STRING("constant")`. R91-2 propagates that
to `tunnel_helper`'s parameter. **R91-3** will then use the
propagated classification to skip the forward taint's
auto-taint step for parameters with a definite constant
value, removing the `goodG2B -> goodG2BSink` false positive at
the source — no corpus-specific naming convention required.

For the `bad` case, the arg is the result of `recv(...)` which
R91-1 reports as `UNKNOWN`. R91-2 leaves the callee's param
classification alone (or sets it to `UNKNOWN` if every caller's
arg is `UNKNOWN`), so the forward taint keeps the auto-taint
step and the TP is preserved.

## Verification

- 332 dfa unit tests pass (was 324, +8 new R91-2 tests).
- CWE-78/23/134/190/191 spot checks: R88A-1 baseline preserved
  (we have not yet wired R91-2 into the engine; this is the
  R91-3 step).
- 35-CWE Juliet suite: not run yet — R91-3 is the wire-up; we
  don't want to introduce a metric regression at the analysis
  layer.

## Known limitations

- Path-insensitive (R91-1 was, R91-2 inherits). A callee param
  that's `INT(5)` on one path and `INT(7)` on another collapses
  to `UNKNOWN`. A future round could keep per-call-site
  summaries.
- No inter-procedural recursion: a callee whose body is itself
  recursive is conservatively treated as if its params are
  `UNKNOWN` at function entry (R91-1 still gives the
  callee-internal value). For the 65-family pattern the callee
  body is empty so this is fine.
- Direct call only. Function pointers / virtual dispatch
  (CWE-762 8x virtual-dispatch) are out of scope; R89-5
  mangled-name cross-TU lookup will help here in a future
  round.

## R91 long-term project plan

- R91-1 ✅: intra-procedural constant analysis (foundation)
- R91-2 ✅: cross-function constant propagation (this round)
- R91-3: integrate with forward taint's auto-taint decision
  — params with propagated `STRING` or `INT` constants skip
  auto-taint; params with `UNKNOWN` keep auto-taint
- R91-4: validate by removing `juliet-suppressions.properties`
  content; measure 35-CWE baseline preservation

After R91-4, the general-purpose constant propagation pipeline
handles 65-family FP at the source — no corpus-specific naming
required, satisfying the "no hardcoded test case info"
constraint from R89+.

## File summary

- NEW: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/CrossFunctionConstantPropagation.java`
  (8.9 KB)
- NEW: `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/analyze/R91CrossFunctionConstantPropagationTest.java`
  (8 tests, 7.4 KB)
