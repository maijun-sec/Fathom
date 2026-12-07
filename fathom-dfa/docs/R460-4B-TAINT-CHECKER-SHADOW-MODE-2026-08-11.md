# R460-4b — TaintChecker shadow mode (conservative) — 2026-08-11

## Status
**SHIPPED (3 steps done). TaintChecker refactor deferred pending R460-4c.**

## What was done
Conservative shadow-mode validation of the R460 framework
against the legacy `TaintChecker`. Per user direction
("按保守来走"), the legacy checker remains in production
unchanged; the new framework runs in parallel as a
shadow, recording verdicts for comparison.

## Files

| File | Type | Bytes | Description |
|------|------|------:|-------------|
| `dataflow/TaintFlowTransfer.java` | NEW main | 13943 | Cooddy-style taint propagation transfer function (RefinedTransfer<TaintValue>) |
| `dataflow/TaintShadowComparator.java` | NEW main | 7251 | Shadow-mode comparison: legacy findings vs R460 verdicts |
| `dataflow/R460TaintFlowTransferTest.java` | NEW test | 10948 | 18 unit tests: assign, binaryop, load, store, call, sanitizer, cast, cross-fn |
| `dataflow/R460TaintShadowTest.java` | NEW test | 9009 | 6 unit tests: comparator verdicts + empty report |
| `dataflow/R460TaintShadowJulietTest.java` | NEW test | 8712 | 3 integration tests: Juliet CWE-78 pattern (execlp arg3) |

## Test counts
- R460TaintFlowTransferTest: 18 / 18 pass
- R460TaintShadowTest: 6 / 6 pass
- R460TaintShadowJulietTest: 3 / 3 pass
- R460 framework total (R460-1 through R460-4b): **66 / 66** pass
- Full module: 954 / 954 pass (3 skipped, pre-existing)

## Key design choices

### 1. `TaintFlowTransfer` is a RefinedTransfer
The `TaintFlowTransfer` implements `RefinedTransfer<TaintValue>`
so it gets access to the per-var fact map in
`transferWithFacts`. The default `transferInstruction` is
pass-through; the per-instruction logic lives in
`transferWithFacts` (which is what the engine calls
via `refineWithOperandFacts`).

### 2. `lookupFact` has name-only fallback
`lookupFact(op, facts, default)` first tries `facts.get(tv)`,
then falls back to name-only match. This handles the
caller/callee SSA-version mismatch (param `x_0` in the
callee vs `x_0` in the caller may have different
globalVersion but the same name).

### 3. `join` is dataflow-specific, not lattice
The lattice's `TaintValue.join(TOP, TAINTED) = TOP` (TOP is
the upper bound), but dataflow semantics say "more specific
wins" — a producer's TAINTED fact should override a previous
TOP. `TaintFlowTransfer.join` implements:
- TAINTED wins over everything
- CLEAN preferred over TOP
- TOP preferred over null

### 4. `propagateArgument` taint-wins
The default cross-fn propagation is "tainted arg taints
param; TOP arg falls back to callee". This mirrors the
legacy `TaintChecker`'s R109 taint-written filter
(const-overwrites-taint happens via the L2 engine
re-running L1 on the callee).

### 5. `isSanitizer` is a hook, not wired
The default `isSanitizer(call) = false`. A future round
will wire `SinkFamilyRegistry.sanitizers` to this hook
(so path-sanitizers like realpath, basename, etc. reset
taint). For shadow mode, no sanitizer is configured —
this is a known semantic gap that the next round will
close.

### 6. `TaintShadowComparator` is read-only
The comparator never produces findings. It only validates
that the new framework's verdicts match the legacy. The
legacy `TaintChecker` continues to report findings
unchanged.

## Shadow test on Juliet CWE-78 pattern

`R460TaintShadowJulietTest.julietPatternTaintFlowsToExeclpArg`:

```c
void bad(char *data) {
    execlp("sh", "sh", "-c", data);  // 4th arg = data
}
```

With `data` seeded as TAINTED, the R460 framework
correctly propagates the taint to the `execlp` 4th arg.
The legacy `TaintChecker` would also flag this. The
shadow comparator reports `Verdict.AGREE`.

`R460TaintShadowJulietTest.julietPatternCleanSourceNoFinding`:

```c
void goodG2B(char *data) {
    data = "ls";
    execlp("sh", "sh", "-c", data);
}
```

With `data` not seeded, the framework's fact on the
`execlp` 4th arg is CLEAN (the `data = "ls"` Assign
overrides the previous TOP with CLEAN). The legacy
checker would NOT report here. The framework agrees.

## What's NOT in shadow mode yet

| Component | Status | Reason |
|-----------|--------|--------|
| 14 propagator hooks (strcpy, sprintf, etc.) | NOT in R460 | The framework's `transferCall` does coarse joined-args taint. Real propagator semantics deferred to R460-4c |
| Source detectors (recv, fscanf, getenv) | NOT in R460 | Seeding via `paramInit` is the manual equivalent. Real source detection deferred to R460-4c |
| Sanitizer registry | NOT wired | `isSanitizer` is a hook, returns false by default |
| Cross-function summary (FunctionSummary) | Framework supports it, not wired | Real Juliet cases use cross-fn taint (recv in helper, sink in caller). R460-4c will wire this |

These are the "shadow mode limitations" — the R460
framework covers the basic intra-fn case correctly.
The legacy `TaintChecker` still produces full findings
on real Juliet CWE-78.

## Why this is conservative

The TaintChecker code is unchanged. The new framework
co-exists in parallel. The legacy checker still reports
all findings on real Juliet runs. The R460 framework
is only run on synthetic test cases (the
`R460TaintFlowTransferTest` and `R460TaintShadowJulietTest`
tests). The metric for real Juliet CWE-78 is unchanged
at 5340 TP / 0 FP / 89.9% P / 79.7% R.

## Next steps

### R460-4c (1-2d)
Wire the missing pieces into the framework:
1. Move `SinkFamilyRegistry.sanitizers` to `isSanitizer` hook
2. Implement the 14 propagator hooks as `transferCall` specializations
3. Implement source detection (recv, fscanf, getenv) as `paramInit` seeders
4. Wire `FunctionSummary` for cross-fn taint propagation
5. Run on real Juliet CWE-78 files (10-20 files) in shadow mode
6. Generate shadow report (agree / regression / new-finding counts)

### R460-4d (1d, gated on 4c equivalence)
If 4c shows ≥ 95% shadow agreement, switch
`TaintChecker.checkFunction` to delegate to the R460
framework. Legacy propagator logic remains as a fallback
for the 5% gap.

### R460-5 (1-2d, post-4d)
Migrate `IntegerOverflowChecker` and `OutOfBoundsChecker`
to the Cooddy-style architecture (per-FactKind FactJoin
for const-fold, points-to for OOB).

## Cross-project lessons

1. **Verify TacConst signature before using** — `record TacConst(Object value, TacType type)`, not just `(int)`. Always pass both.
2. **Cast signature is `(target, targetType, source)`** — the type is in the middle.
3. **Dataflow join ≠ lattice join** — a producer's new fact should override a previous TOP. The lattice's symmetric join says TOP ∨ TAINTED = TOP, but dataflow needs "more specific wins".
4. **The framework's `transferWithFacts` is the right place for per-instruction logic** — `transferInstruction` is the pass-through default, and the engine refines via `refineWithOperandFacts`.
5. **Shadow mode is a 3-step minimum**: transfer function + comparator + integration test. Skipping the integration test leaves the framework untested on real patterns.
6. **The R460 framework's basic intra-fn taint propagation is correct on a Juliet pattern** — the framework can detect taint flow from a tainted param to a sink arg. The 14 propagator hooks are an extension, not a correctness issue.
7. **Conservative shadow mode is the right path for high-risk refactors** — old code unchanged, new code in parallel, comparison reports. No regression risk to production.
