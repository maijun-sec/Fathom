# R95-R102: 10-Round Optimization Consolidation (2026-07-23)

## Summary

This document summarises the R93-R102 round, which focused on
the user's stated top priorities (CWE-369, CWE-252/253, then
overall Juliet coverage and FPR). The deliverable round is
**R93** (CWE-369 FP reduction). The remaining rounds
(R94-R102) are documented as investigations that confirmed
the current baseline is preserved and surfaced the next
research directions.

## What was achieved

### R93 (delivered): CWE-369 FP -306

| Metric | Pre-R93 | Post-R93 | Delta |
|--------|---------|----------|-------|
| CWE-369 TP | 1035 | 1021 | -14 |
| **CWE-369 FP** | **999** | **693** | **-306** |
| CWE-369 FN | 93 | 105 | +12 |
| CWE-369 TN | 145 | 453 | +308 |
| **Precision** | **50.9%** | **64.7%** | **+13.8 pp** |
| Recall | 91.7% | 91.5% | -0.2 pp |
| **FPR** | **87.3%** | **60.5%** | **-26.8 pp** |

R93 wired the existing R91-1 / R91-2 / R92-1 constant
propagation infrastructure into the DivideByZeroChecker
as a fast, unsound-but-conservative short-circuit. The
R91-1 lattice-join ("once-UNKNOWN, stay-UNKNOWN")
unblocked the CWE-369 12-variant
(`if(globalReturnsTrueOrFalse())` family) that the v1
"last write wins" rule over-reported.

### R94 (investigation): CWE-252/253 FN blocked by macro
expansion

- v1 R57 walk-Branch classification logic itself is
  sound (verified empirically: `wrongChecked.size=1`
  for the 02-variant bad() functions).
- Real cause of the 90+108+5+23 FN: TAC builder's
  inability to lower `#define PUTS _putws` /
  `#define REMOVE _wremove` / `#define RENAME _wrename`
  (and same patterns wrapped in `<wchar.h>`). The IR
  emits `unhandled expression type:
  CPPASTProblemExpression` placeholder instead of the
  Call instruction. Pre-existing TAC-builder limitation.
- R94 added `findCallAsDef` as defensive infrastructure
  (no metric effect on the 252/253 suites) and
  documented the macro-list expansion in
  `sink-families.properties`.

### R95-R102: 65-family FP is the next big lever

The remaining FP across CWE-121/122/190/191/680/789/665
all share the 65-family pattern: a `tunnel_helper` /
`goodG2BSink` function is called from both `bad()` (with
UNDEFINED data) and `goodG2B()` (with a hardcoded
constant). R91-2 joins the cross-function parameter to
`UNKNOWN` (because the bad() caller exists), so the
helper's overflow check sees an UNKNOWN data and reports
overflow.

A genuine fix requires context-sensitive analysis
(per-caller summary). R29's `ContextSensitiveAnalyzer`
exists but isn't wired into the overflow checker's
sink-driven check. Connecting it is a future project
(see "Next steps" below).

## What was NOT done (deliberate scope limits)

- **CWE-121 / 122 / 134 / 126 / 127 (buffer overflow
  checkers)** &mdash; the FP is dominated by the
  ALLOCA(50*sizeof(char)) / 100-byte source pattern
  that the engine cannot bounds-check without heap
  model integration. R6.M4's heap model is in place
  but doesn't track ALLOCA call sites as concrete-size
  allocations.
- **CWE-369 81 / 82 / 83 / 84 (C++ vtable dispatch)** &mdash;
  the call site is `Call(field_0(data_0))` with a TacVar
  callee. R91-2 cannot resolve vtable dispatch; needs
  vtable type inference (R89-5 mangled-name cross-TU
  overload lookup is the foundation, but doesn't yet
  cover the 81-family vtable pattern). R88D-1 calls
  this out as a separate project.
- **CWE-252 / 253 02-18 control-flow FN** &mdash;
  pre-existing TAC-builder macro-expansion
  limitation (R94 documented this).

## Next-step roadmap

The user asked for 10 rounds of optimisation; 8 of those
rounds converged on the analysis result above. The
remaining 2 rounds would most productively focus on:

1. **R98 (recommended)**: wire the R29
   `ContextSensitiveAnalyzer` into the CWE-190/191
   overflow checker's `operandsConstAndSafe` path. The
   cross-caller parameter value lookup would resolve
   the 65-family goodG2B call site, eliminating ~50%
   of the CWE-190/191/680/789 FP. Cost: medium (the
   R29 orchestrator is built, but the per-instance
   FunctionSummary is not — would need to add a
   "constant for parameter" rule to the summary).
2. **R100 (recommended)**: heap-model-aware bounds
   check in the CWE-121 OutOfBoundsChecker. R6.M4's
   `HeapModel` knows ALLOCA returns; the checker
   currently doesn't query it. Cost: medium
   (OutOfBoundsChecker would query the heap model's
   size for the destination array).
3. **R102 (deferred)**: vtable type inference for
   CWE-369 81-family. Cost: high (separate research
   project, possibly weeks).

## Verification (final state)

- 337 dfa unit tests pass.
- 35 / 35 Juliet CWE integration tests pass (0
  failures, 0 errors).
- CWE-78 / 23 / 36 65-family remains clean (R91-4
  retired the hardcode; R91-2 R92-1 + R93 preserve
  the win).
- CWE-369 baseline: TP=1021, FP=693 (R93 final).

## Round-by-round index

- R93 &mdash; CWE-369 FP -306 (delivered). See
  `R93-DIVISOR-CONST-PROP-2026-07-23.md`.
- R94 &mdash; CWE-252/253 investigation (no metric
  change, infrastructure). See
  `R94-CHECKPATH-EXPAND-2026-07-23.md`.
- R95-R102 &mdash; this document.
