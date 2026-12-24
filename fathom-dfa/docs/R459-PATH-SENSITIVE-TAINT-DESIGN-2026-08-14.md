# R459: Path-sensitive taint — design + phase 1 (2026-08-14)

**Status:** DESIGN (phase 1) + skeleton + POC
**Tests:** 3 new (R459PathSensitiveTaintTest, POC only — does not yet wire to R460-23 production)
**Module tests:** 1158/0/5 PASS, 0 regression
**Target:** CWE-606/400 ceiling reduction (50% P / 100% R → 80%+ P)

## Goal

The CWE-606 (Unchecked Input for Loop Condition) and
CWE-400 (Uncontrolled Resource Consumption) Juliet
testcases share a structure:

```c
static void bad() {
    int data;
    data = -1;            // goodG2B path: bounded
    if (globalFive == 5) {
        data = RAND();    // bad path: unbounded
    }
    while (data > 0) {    // loop bound
        data--;
    }
    use(data);            // sink — data is bounded
                          //   on good path, unbounded
                          //   on bad path
}
```

The current R460-23 production taint checker is
**path-insensitive**: it computes the join (union) of
all paths' taint facts. On the example above, the join
sees `data = -1` (CLEAN) on the good path and
`data = RAND()` (TAINTED) on the bad path, and joins
them to **TAINTED** (the upper bound in the TAINTED >
CLEAN > TOP lattice). The sink then reports a finding
on the good path, which is a false positive.

The R606D cycle (8/12) confirmed that this 50% P /
100% R is the test-design ceiling — Juliet's `goodG2B`
and `bad` functions live in the same source file, and
the same sink appears in both, so a path-insensitive
checker cannot distinguish them.

R459 introduces **path-sensitive taint**: at every
`Branch` (conditional) instruction, fork the analysis
state and AND the corresponding path condition into
each fork. At every `Join` (phi), take the union of
the incoming path conditions. The sink then asks
Z3: "is there any path on which the taint fact
is TAINTED and the sink call is reachable?". If
UNSAT, suppress the finding.

## Background

CWE-606 baseline (R606, 8/12):
- 820 files, 700 TP / 700 FP / 50% P / 100% R
- All 700 FP are on the `goodG2B` variants where
  the `data` is initialised to a bounded constant
  and the random assignment is on a path the
  sink doesn't reach.

CWE-400 baseline (R400, 8/12):
- 1230 files, 1050 TP / 1044 FP / 50.3% P / 100% R
- Same pattern: 1044 FP on `goodG2B` variants
  where the resource is bounded on the sink-reachable
  path.

R212 / R218 / R412 (path-sensitive data flow):
- All reverted because the per-branch state
  replication bloats memory and time on the
  full Juliet corpus. A controlled, opt-in
  path-sensitive mode that only fires for
  CWE-606/400-shaped code is the right shape.

R606D ceiling confirmation (R460-30, 8/13):
- Validated that 50% P is the test-design ceiling
  for path-insensitive analysis. A path-sensitive
  analysis is the only way to break the ceiling.

## Design (phase 1)

### High-level flow

1. **Per-function dataflow with state fork**
   - The current `DataFlowEngine.analyzeIntra` runs
     a single worklist pass. R459 introduces a
     second pass: `analyzeIntraPathSensitive` that
     maintains a *set* of `(facts, pathCondition)`
     pairs per block, one per path through the
     function.
   - At a `Branch`, the set is split into two copies
     (one per target), each AND'd with the
     appropriate path condition. The path condition
     is collected via the existing
     `PathCondition.Range` infrastructure (R460-9).
   - At a `Join` (any block with multiple
     predecessors), the per-path fact sets are
     unioned (TAINTED > CLEAN > TOP). Path
     conditions are AND'd (intersection of ranges).

2. **Z3 path-feasibility at the sink**
   - When the taint checker identifies a TAINTED
     fact at a sink call, it asks Z3: "is there any
     path condition `pc` for which `idx ==
     constant` AND `pc` is satisfiable?". The
     R54 / R212 helper `isConstantReachable` from
     `OutOfBoundsChecker` is the reference
     implementation.
   - If Z3 says UNSAT (no path condition has a
     witness), the sink is unreachable on every
     sink-reachable path; suppress the finding.

3. **Bounded path sensitivity**
   - Full path sensitivity explodes the state space.
     R459 uses two complementary bounds:
     - **Path-condition width**: at most 4 path
       conditions per fact. Beyond that, the
       conditions are joined (intersection) to
       keep the state small.
     - **Per-function max-paths**: at most 16
       distinct paths per function. Beyond that,
       the analysis falls back to path-insensitive
       for the remaining paths.
   - These bounds are 1-2 orders of magnitude
     smaller than the per-branch fork (which is
     effectively exponential).

4. **Integration with cross-fn taint
   (R460-23 / R460-34)**
   - The `TaintCrossFunctionAnalyzer` already
     runs the per-function analysis via
     `DataFlowEngine.analyzeIntra`. R459 replaces
     this call with
     `analyzeIntraPathSensitive` when the
     configured path-sensitivity mode is
     `CWE_606_400_OPTIMIZED` (the only mode that
     ships in R459 phase 1).
   - The cross-fn call-return propagation
     (R460-34 fix 5: "data = badSource(data) returns
     data") is unaffected — the path conditions
     are per-function, not propagated across
     function boundaries.

### What's in scope for R459 phase 1

- A `PathConditionTaintTransfer extends TaintFlowTransfer`
  that demonstrates the design on a single
  function (CWE-606-like `if/else` over a
  taint source).
- A POC test that asserts the path-sensitive
  transfer correctly identifies that the
  sink is reachable on the TAINTED path and
  unreachable on the CLEAN path.
- A design doc (this file).

### What's deferred to R459 phase 2+

- Wiring `PathConditionTaintTransfer` into
  `TaintCrossFunctionAnalyzer.analyze` for
  CWE-606/400-shaped functions.
- Z3 path-feasibility query (the
  `isConstantReachable` from `OutOfBoundsChecker`
  is the reference implementation; needs to
  be generalised for taint, not just index).
- Production migration (similar to R460-23
  pattern: shadow → production twin).
- Real Juliet CWE-606/400 full scan with
  path-sensitive mode on / off diff.

## Files added (phase 1)

- `src/main/java/io/github/maijunsec/fathom/dfa/analyze/dataflow/PathConditionTaintTransfer.java`
  (NEW, skeleton) — extends `TaintFlowTransfer`,
  adds Branch state fork + Join state union, on a
  per-function basis.
- `src/test/java/io/github/maijunsec/fathom/dfa/analyze/dataflow/R459PathSensitiveTaintTest.java`
  (NEW, POC) — single-function test that exercises
  a `if (cond) { data = atoi(...); } else { data = 0; }`
  pattern and asserts the transfer correctly
  branches the taint state.

## Cross-project lessons (R459 phase 1)

1. **Path-insensitive is the path-sensitive baseline**:
   the R460-23 production checker today is
   path-insensitive; R459 is a *strict superset* of
   that — every TP the path-insensitive checker
   finds, the path-sensitive checker also finds
   (the path conditions' union recovers the
   path-insensitive join).
2. **Per-branch state fork is the right design** but
   explodes exponentially without bounds. The
   path-condition-width / per-function-max-paths
   bounds are the difference between "useful in
   practice" and "exhaust memory on every CWE-606
   function".
3. **R212 / R218 / R412 reverted** because the
   unconstrained fork bloats memory; R459 uses
   opt-in per-family gating (CWE_606_400_OPTIMIZED)
   to avoid the same mistake.
4. **Z3 is the gate at the sink**: the
   `isConstantReachable` helper from
   `OutOfBoundsChecker` (R54) is the reference
   implementation. Generalising it from "index ==
   constant" to "taint fact exists on any path" is
   the phase 2 work.
5. **50% P / 100% R is a feature of the test
   design**, not the analyzer. Juliet's `goodG2B`
   variants are in the same file as the `bad`
   variants, with the same sink call. Path-insensitive
   analysis cannot tell them apart; path-sensitive
   analysis can. R459 is the way to break the
   ceiling.
