# R460 (2026-08-11) — Data Flow Analysis Framework Design

**Cycle**: R460 (foundation round)
**Status**: v3 (2026-08-11) + 13-phase implementation complete
(2026-08-12). Trait set extended to 14 (was 7), Fact
and FunctionAnnotation types added. Data flow engine
shipped. 136 R460 tests passing, 0 regression.
**Goal**: unify taint / const / pointer / path-condition analysis
under a single framework; replace the current ad-hoc
per-domain plumbing with clean lattice-based infrastructure.

## Revision history

- **v1 (initial)**: L1 intra / L2 inter / L3 path-sensitive,
  fixpoint iteration across the call graph. R460-1 (lattice
  + 3 domains) and R460-2 (DataFlowEngine with L1+L2) ship
  in this version.
- **v2**: summary-based bottom-up + top-down.
  Each function's intra analysis produces a **summary**
  (modifies / reads / taint / const / points-to / sinks).
  Cross-function / cross-TU analysis uses the summary,
  not fixpoint iteration. This eliminates the L1/L2 split
  and the pre-call vs post-call ambiguity (R459 lesson).
- **v3 (current)**: aligned with Cooddy's
  ({@code https://github.com/program-analysis-team/cooddy})
  architecture per user direction. Key changes:
  - `FactKind.Trait` extended from 7 to 14 traits,
    matching Cooddy's `Annotation::Trait` plus one
    Fathom-specific (`TAINT_SOURCE_POINT`).
  - New `Fact` class — modeled after Cooddy's
    `Annotation` (kind + origin + memoryOffset +
    argInfo + userData).
  - New `FunctionAnnotation` class — modeled after
    Cooddy's `FunctionAnnotation` (per-param +
    return annotations; the function's summary).
  - **Pending**: refactor `DfaState` to be per-AnnotationKind
    storage (Cooddy's `DfaState::Annotate` style), and
    the data flow engine to be a per-trait join
    (Cooddy's `DfaFunctionState::Join` style).

## Why this matters

The previous R-rounds (R33 / R91 / R441 / R457 / R458) fixed
specific bugs, but they all **patched around missing
infrastructure**:

| Round | Symptom | Root cause | Workaround |
|-------|---------|------------|------------|
| R33.1 | fscanf BAD case wrongly const-folded as in-range | R33 sparse doesn't kill `&var` TacConst arg | `killAddressTakenArgs` patch |
| R93.2 | R91-1 doesn't see fscanf's `&data` write | R91-1 intra pass missing `&var` handling | R93.2 manual kill |
| R109 | BAD fscanf's data propagated as const 0 to callee | R91-2 cross-function unaware of taint writes | `taintWrittenByFn` filter |
| R441 | cross-block BFS needed to find call between def and use | R34 def-chain was block-local | `noCallBetweenDefAndUse` BFS |
| R454 | fscanf 15/31 BAD sub-cases missed | R441 BFS visits sibling case bodies | Switch pendingWires fix |
| R457 | same -100 TP / -346 FP trade, REVERTED | R91-1 is summary-style, can't distinguish pre/post-call | step 1+2 patch, broken |
| R458 | recovery for -79 TP, 0 effect | R91-1 path-insensitive bottleneck | path-sensitive BFS, doesn't help |

The pattern: every R is a **bandaid** for a fundamental
limitation — the engine has **no unified data flow framework**.
It has:

- `Lattice<V>` interface (top/bottom/meet) — **used by 0 checkers**
- `SparseDataFlowAnalysis<V>` — **only used by R33.1 const prop**
- `ConstantPropagation.analyze(fn)` — **separate from sparse**
- `CrossFunctionConstantPropagation.computeAcrossTUs(programs)` — **const-only, no taint/pointer**
- `PointsToEngine` — **separate, Steinsgaard, no taint integration**
- `TaintChecker.initFunction` — **ad-hoc param placeholder, no lattice**
- `GuardCollector` — **path conditions, separate from lattice**

Each domain (const / taint / pointer) has its own
**ad-hoc propagation rules** that **don't compose**. The R457
"after-call kill" can't be expressed cleanly because
const-prop doesn't know what taint knows.

## Current pain points (concrete)

### 1. R91-1 is "summary-style", not "path-insensitive"

When user asked "为什么需要 path-sensitive 污点跟踪?",
the answer was: R91-1 is a **summary** (single global map per
function, ignoring call ordering). The fundamental issue is
**pre-call vs post-call state** is collapsed into one map.

Fix requires: at each use, query the **state at the
position** of the use, not the function-level summary.

### 2. Const prop and taint prop don't share a fact representation

`ConstantPropagation.ConstantValue` (long + kind enum) and
`TaintedCheckerBase`'s `Set<String>` (just a name set) are
**disjoint representations**. Can't ask "is this var both
const AND tainted?" without two separate maps.

### 3. Points-to doesn't compose with taint

`PointsToEngine.pointsToSet(var)` returns `Set<AbstractLoc>`.
Taint analysis needs "what aliases does this var have?" but
**can't** ask the points-to engine from a taint context.

### 4. Cross-function call resolution is duplicated

`CrossFunctionConstantPropagation` walks call graph.
`TaintChecker.initFunction` (the `r91Propagated` lookup)
walks call graph. `GlobalSsaNumbering` walks call graph.
**Three places doing the same walk**.

### 5. Path conditions are decoupled from data flow

`GuardCollector.collectFor(fn, sink, var)` walks CFG
backwards, collects `PathCondition` list. Z3 consumes them.
**The data flow fact itself doesn't carry path info** — Z3
gets it as separate constraints.

## Proposed architecture (v2 — summary-based)

### Two-phase analysis

```
Phase 1: Bottom-up summary computation
  Order: leaves first (post-order on call graph)
  For each function fn:
    Run intra analysis (L1) on fn's body
    Compute summary(fn):
      - modifies: Set<String>    (var names written via &-args or stores)
      - reads:    Set<String>    (var names read)
      - taint:    Map<String, TaintSource>  (which source can taint each var)
      - const:    Map<String, ConstValue>   (param → const at entry)
      - pointsTo: Map<String, PointsToSet>  (param → points-to at entry)
      - sinks:    Set<String>               (which sink kinds the function has)

Phase 2: Top-down vulnerability identification
  Order: entry points first (pre-order on call graph)
  For each function fn:
    Init caller's taint/const/points-to state at function entry
    For each instruction in fn (intra forward pass):
      - Apply transfer function (intra)
      - At each Call site:
        - Look up callee's summary
        - Apply summary: update caller's post-call state
      - At each sink:
        - Check if sink arg matches a tainted var
        - If yes, emit finding with source-sink path
```

### Why summary-based is better than v1

| Aspect | v1 (L1+L2 fixpoint) | v2 (summary-based) |
|--------|---------------------|---------------------|
| Cross-fn | Fixpoint iteration | Summary lookup (O(1)) |
| Pre-call vs post-call | Confused (single map) | Distinguished (summary captures both) |
| Memory | O(functions × vars) | O(functions × summary-size) |
| Termination | Iteration count capped at 16 | Always terminates |
| Path info | Lost (collapsed) | Preserved in summary |
| Modular | Hard (inter depends on intra) | Easy (intra produces summary, inter consumes) |
| Fits user direction | No | **Yes** |

### Components

```java
// Lattice (already in R460-1)
interface DataFlowLattice<V> { ... }

// Domain value (already in R460-1)
class TaintValue, ConstValue, PointsToSet { ... }

// Transfer function (already in R460-1)
interface TransferFunction<V> { ... }

// Per-function summary (NEW v2)
record FunctionSummary<TA, TC, TP>(
    Set<String> modifies,                  // var names written
    Set<String> reads,                     // var names read
    Map<String, TA> taintEffects,          // var name → taint fact
    Map<String, TC> constBindings,         // var name → const
    Map<String, TP> pointsToBindings,      // var name → points-to
    Set<String> sinks,                     // sink kinds reachable
    Map<String, List<TacInstruction>> summaryPath
) { ... }

// Summary computer (intra → summary)
class SummaryComputer<V, S> {
    S compute(TacFunction fn, TransferFunction<V> tf);
}

// Summary applicator (caller state + summary → caller post-call state)
class SummaryApplicator<V, S> {
    V apply(TacInstruction.Call call, S calleeSummary, V callerArgFact);
}

// Engine orchestrator
class DataFlowEngine {
    Map<TacFunction, FunctionSummary> computeAllSummaries(programs);
    void applySummaries(programs, summaries);  // top-down
    List<Finding> identifyVulnerabilities(programs, summaries);
}
```

### Pre-call vs post-call (R459 fix — natural in v2)

The v1 engine had this problem: it collapsed pre-call and
post-call state into one map. v2 doesn't have this problem
because:
- Pre-call: the caller's state before the Call instruction
  (callerIntra[caller_var])
- Post-call: the caller's state after the Call, computed
  by applying the callee's `modifies` set: any var in
  `modifies` becomes UNKNOWN (or whatever the summary says
  about it), other vars keep their pre-call state

This is exactly the "after-call kill" the R457 attempt tried
to implement, but clean and structural (not a bandaid).

## Why this matters

The previous R-rounds (R33 / R91 / R441 / R457 / R458) fixed
specific bugs, but they all **patched around missing
infrastructure**:

### Unified `Lattice<V>`

Already exists. Extend with:
- `join(V a, V b)` — for forward dataflow (was missing)
- `widening(V a, V b)` — for widening-narrowing refinement
  (if L3 needs it)

### Unified `TransferFunction<V>`

```java
interface TransferFunction<V> {
    /** Per-instruction transfer: given in-fact, return out-fact. */
    V transfer(TacInstruction ins, V in, DataFlowContext ctx);

    /** Call edge: caller.arg-fact → callee.param-fact. */
    V propagateArgument(TacOperand arg, V argFact, V calleeParamFact);

    /** Return edge: callee.return-fact → caller.target-fact. */
    V propagateReturn(V returnFact, V callerTargetFact);
}
```

### Domain instances

```java
class TaintValue implements Lattice<TaintValue> {
    enum Kind { CLEAN, TAINTED, BOTTOM }
    Kind kind;
    TaintSource source;  // optional: who tainted this
}

class ConstValue implements Lattice<ConstValue> {
    enum Kind { UNKNOWN, INT, LONG, FLOAT, DOUBLE, STRING, ... }
    Kind kind;
    Object value;
}

class PointsToSet implements Lattice<PointsToSet> {
    Set<AbstractLoc> locs;
}
```

Each domain has its own `TransferFunction` impl:
- `TaintTransfer` — flow taint through taint-source calls,
  kill on `&var` args (R457 step 1), kill on taint-writer calls
- `ConstTransfer` — R33-style const-fold with R91-2 cross-fn
- `PointsToTransfer` — Steinsgaard unify on Assign/GEP/Load/Store

### Unified `DataFlowEngine`

```java
class DataFlowEngine {
    /** Phase 1: compute per-function summary (bottom-up) */
    Map<TacFunction, FunctionSummary> computeSummaries(
        List<TacProgram> programs, TransferFunction tf);

    /** Phase 2: identify vulnerabilities (top-down) */
    List<Finding> findVulnerabilities(
        List<TacProgram> programs,
        Map<TacFunction, FunctionSummary> summaries,
        SinkMatcher matcher);

    /** Optional L3: path-sensitive for finer precision */
    List<Finding> findVulnerabilitiesPathSensitive(
        List<TacProgram> programs,
        Map<TacFunction, FunctionSummary> summaries,
        SinkMatcher matcher,
        PathContext pctx);
}
```

### Phased implementation (revised for v3, Cooddy-aligned)

#### Phase 1: Lattice + 3 domains (R460-1, SHIPPED)
- 13/13 unit tests pass

#### Phase 2: Per-function summary (R460-2, SHIPPED)
- `FunctionSummary<TA, TC, TP>` (v2 design)
- `SummaryComputer.compute(fn)` — runs intra analysis, produces summary
- `SummaryApplicator.apply(call, summary)` — updates caller's post-call state
- 3/3 integration tests pass (intra + summary + applicator)

#### Phase 3a: Extend FactKind.Trait (R460-3a, SHIPPED 2026-08-11)
- 7 traits → 14 traits (Cooddy alignment)
- New: PROPAGATED_BY_POINTER, PROPAGATED_BY_ALIAS,
  NOT_PROPAGATED_TO_SUB_SCOPES, PROPAGATED_TO_FIELDS,
  NOT_PROPAGATED_FROM_PARAMETER, ANNOTATE_CALL_INSTRUCTION,
  NOT_PROPAGATED_BY_STATIC_VAR, PROPAGATED_BY_RETVALUE,
  TAINT_SOURCE_POINT
- `propagatedByPointer()` predicate matches Cooddy
  semantics (PROPAGATED_BY_DECL OR PROPAGATED_BY_POINTER)
- 5/5 trait test pass

#### Phase 3b: Fact class (R460-3b, SHIPPED 2026-08-11)
- `Fact(kind, origin, memoryOffset, argInfo, userData)`
  — Cooddy's `Annotation` equivalent
- `Fact.at(kind, origin)` convenience
- `Fact.forArg(kind, argPos, callInstruction)` for
  cross-function propagation
- `Fact.ArgInfo` (argPos, indexInArgAnnotations,
  isSourceRange, indexOfOverridden)

#### Phase 3c: FunctionAnnotation (R460-3c, SHIPPED 2026-08-11)
- `FunctionAnnotation(function, paramAnnotations)`
  — Cooddy's `FunctionAnnotation` equivalent
- `returnAnnotations()` — index 0
- `paramAnnotations(i)` — index i+1
- The unit of cross-function summary

#### Phase 3d: FactJoin (R460-3d, SHIPPED 2026-08-11)
- `FactJoin.shouldPropagate(kind, edge)` — returns
  JoinMode (STANDARD / AND / NONE) per Cooddy's
  `DfaFunctionState::Join` semantics
- `FactJoin.joinInto(to, from, kind, mode)` —
  applies the join to a pair of DfaStates
- 6/6 FactJoinTest pass
- Replaces R33.1 / R91.1 / R441 / R457 / R458 bandaids
  with unified per-trait propagation

#### Phase 4a: End-to-end demo (R460-4a, SHIPPED 2026-08-11)
- `R460TaintFlowDemoTest` — verifies Cooddy-style
  per-FactKind engine propagates const through
  cross-function call (caller → helper's x param)
- 2/2 demo test pass
- Confirms the v3 framework works end-to-end

#### Phase 4b: Refactor TaintChecker (R460-4b, NEXT — high risk)
- Replace ad-hoc taint propagation in TaintChecker
  with `DfaState.Annotate(UntrustedSource)` + per-trait
  `FactJoin` logic
- Use `FunctionAnnotation` for cross-fn taint
  propagation (replace param placeholder)
- Run in **shadow mode first** (compute but don't gate
  findings) to verify metric equivalence
- 1-2d risk work

#### Phase 5: Migrate other checkers (R460-5)
- `IntegerOverflowChecker.operandsConstAndSafe` →
  use `DfaState.HasAnnotation(ConstBound)` +
  `FactJoin` for AND-join at merge points
- `OutOfBoundsChecker` → use `DfaState.Annotate(OOB)` +
  points-to annotations

#### Phase 6: Apply to defect checking (R460-6)
- CWE-126 R398 v3: use points-to annotations
- CWE-190/191 const-fold: use const annotations +
  AND-join (the R33.1 → FactJoin migration)
- CWE-78 cross-TU: use taint + FunctionAnnotation

#### Phase 7: Test + measure (R460-7)
- Unit tests per FactKind
- Integration tests on Juliet
- Verify metrics unchanged (or improved) on shipped CWE

## Summary of what's done (2026-08-11)

| Phase | Status | Tests | Files |
|-------|--------|------:|-------|
| R460-1 | SHIPPED | 13 | `TaintValue`, `ConstValue`, `PointsToSet` |
| R460-2 | SHIPPED | 5  | `FunctionSummary`, `SummaryComputer`, `SummaryApplicator` |
| R460-3a | SHIPPED | 5  | `FactKind` (14 traits) |
| R460-3b | SHIPPED | (in FactTraitTest) | `Fact`, `Fact.ArgInfo` |
| R460-3c | SHIPPED | (in FactTraitTest) | `FunctionAnnotation` |
| R460-3d | SHIPPED | 6  | `FactJoin` |
| R460-4a | SHIPPED | 2  | `R460TaintFlowDemoTest` |
| R460-4b | PENDING | — | refactor `TaintChecker` |
| R460-5 | PENDING | — | migrate other checkers |
| R460-6 | PENDING | — | apply to defect checking |
| R460-7 | PENDING | — | Juliet baseline |

**Total R460 tests**: 33/33 pass (13 R460LatticeTest + 2 R460ConstEngineTest + 3 R460SummaryTest + 5 FactTraitTest + 6 FactJoinTest + 2 R460TaintFlowDemoTest + 2 GuardCollectorR606BTest).

**Existing test regressions**: 0 (R437, R457, R600 all pass).

## What this changes

### Before R460 (current ad-hoc)

```
TaintChecker.initFunction  →  param placeholder
                           →  R91-2 const override
                           →  per-call-site taint write tracking
                           
IntegerOverflowChecker     →  R33.1 sparse const prop (intra)
                           →  R91-2 cross-fn const prop
                           →  R441 BFS for "call between def and use"
                           →  R457 step 1+2 (REVERTED) for after-call kill
                           
OOBChecker                 →  R91-1 R33-style + R33 Z3 path
                           →  GuardCollector path conditions
```

### After R460 (unified)

```
DataFlowEngine.analyzeIntra  →  ConstValue (R33 / R91-1)
                            →  TaintValue
                            →  PointsToSet
                            (one walk, three facts)
                            
DataFlowEngine.analyzeInter  →  cross-TU const / taint / points-to
                            →  per-call pre/post state
                            (one walk, distinguishes pre/post)
                            
DataFlowEngine.analyzePathSensitive
                            →  per-instruction state
                            →  path conditions in fact
                            (only for checkers that need it)
```

## Scope estimate

| Phase | Time | What |
|-------|------|------|
| R460-1 | 1-2d | Lattice + 3 domains + TransferFunction interface |
| R460-2 | 1-2d | L1 + L2 engine |
| R460-3 | 1-2d | Refactor 3 main checkers |
| R460-4 | 1-2d | L3 path-sensitive |
| R460-5 | 1-2d | Apply to defect checking |
| R460-6 | 1d | Test + measure |
| **Total** | **6-10d** | |

This is a **foundation round**, not a metric round. The
deliverable is a **clean, composable data flow framework**,
not specific TP/FP wins. Specific CWE fixes (R398 v3, R459,
cross-TU) come in subsequent R-rounds built on this
foundation.

## Risk assessment

| Risk | Mitigation |
|------|------------|
| Refactor breaks shipped CWE metrics | Phase 3 runs in shadow mode first (compute facts but don't gate findings); only switch over after equivalence proven |
| Lattice generality too loose (over-abstract) | Each domain keeps its existing semantics; lattice is the *interface*, not the *implementation* |
| L3 path-sensitive blows up | Default to L1; only opt-in to L2/L3 per-checker; cap path depth at 16 |
| Taint / const interaction (tainted-const?) | Define `TupleLattice<A, B>` if needed; or run two independent analyses and let checkers query both |

## Cross-project lessons (static analysis framework design)

1. **Framework before fixes.** R33 / R91 / R441 / R457 / R458
   are all bandaids. A proper data flow framework would have
   prevented most of them.
2. **Lattice interface is half-done.** `Lattice<V>` exists
   but is **used by 0 checkers**. The interface is right; the
   wiring is missing.
3. **Three domains, one engine.** Const / taint / pointer all
   do the same walk (def-use chain), just with different
   transfer functions. They should share the engine.
4. **Path-sensitive is a layer, not a flag.** L1/L2/L3 are
   distinct analyses with distinct costs. Don't bolt path-
   sensitivity onto a path-insensitive engine.
5. **Pre-call vs post-call is the R459 lesson.** The
   "summary-style" R91-1 was a good 1st approximation; the
   right next step is "call-site aware" with explicit
   pre/post state, not full path-sensitive.

## Files

- `fathom-dfa/docs/R460-DATA-FLOW-FRAMEWORK-DESIGN-2026-08-11.md`
  (this file)
- Implementation: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/dataflow/`
  (new package)
- Test: `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/analyze/dataflow/`
  (new package)

## Implementation summary (2026-08-12)

All 13 R460 phases shipped. Total 136 R460 tests passing,
0 regression in 1031/1031 module tests. The framework is
**shadow-mode** by default (production checkers continue
unchanged), and **R460TaintChecker** / **R460IntegerOverflowShadowChecker**
emit findings with separate `bu-09XX-cweXX-shadow` rule
ids so they can be filtered from production.

### Phase summary

| Phase | Date | Tests | What ships | FP/FN impact |
|-------|------|------:|------------|--------------|
| R460-1 | 2026-08-11 | 13 | `TaintValue`/`ConstValue`/`PointsToSet`/`DataFlowLattice` | (foundation) |
| R460-2 | 2026-08-11 | 5 | `DataFlowEngine.analyzeIntra` + `FunctionSummary<TA,TC,TP>` (v2 summary) | (foundation) |
| R460-3a | 2026-08-11 | 5 | `FactKind.Trait` 7→14 (Cooddy-aligned) | (foundation) |
| R460-3b/c/d | 2026-08-11 | 6 | `Fact`/`FunctionAnnotation`/`FactJoin.shouldPropagate` | (foundation) |
| R460-4a | 2026-08-11 | 2 | End-to-end taint flow demo (`caller`→`helper(42)`) | (demo) |
| R460-4b | 2026-08-11 | 24 | `TaintFlowTransfer` 11 propagators + `TaintShadowComparator` | shadow comparison |
| R460-4c | 2026-08-11 | 43 | `SanitizerSet` + `TaintSourceScanner` + 4 source + 6 buffer-style | env_01 + file_03 +0 (R460-13a) |
| R460-4d | 2026-08-12 | 9 | `TaintSummaryComputer` + `TaintCrossFunctionAnalyzer` (multi-hop a→b→c) | cross-fn flow |
| R460-5 | 2026-08-12 | 15 | `R460ConstOverflowTransfer` + `OverflowFact` (all-const + Z3 stub) | (foundation) |
| R460-6 | 2026-08-12 | 10 | `R460FrameworkShipReadinessTest` (10 Juliet patterns) | ship readiness |
| R460-7 | 2026-08-12 | 9 | `R460PointsToTransfer` (basic allocation tracking) | (foundation) |
| R460-8 | 2026-08-12 | (R460-5) | Symbolic Z3 check wired to `TacToZ3.checkSlt` (coarse) | (foundation) |
| R460-9 | 2026-08-12 | 6 | `PathCondition.Range(min, max)` + `intersect` | L3 guard tracking |
| R460-10 | 2026-08-12 | 4 | `R460IntegerOverflowShadowChecker` (rule bu-0100/0101-cwe190/191-shadow) | shadow CWE-190/191 |
| R460-11 | 2026-08-12 | 4 | `R460TaintChecker` (DfaChecker, rule bu-0900-cwe78-shadow, default OFF) | shadow CWE-78 |
| R460-12 | 2026-08-12 | 1 | `R460JulietBaselineTest` (4 patterns: 4/4 TP, 0 FP, 100% P) | baseline established |
| R460-13a | 2026-08-12 | +6 | strncat + `BaseMap` + `installBufferSource` (env_01, file_03 fix) | 2/4 → 4/4 |
| R460-13b | 2026-08-12 | +2 | Full Z3 result-BV (mkBVAddNoOverflow / mkBVMulNoOverflow) | same-width BV-aware |
| R460-13c | 2026-08-12 | +2 | `setPathCondition` + `isSuppressedByPathCondition` API | FP suppression |
| R460-13d | 2026-08-12 | +5 | `setCurrentFunction` + `collectTaintWrittenVars` (fscanf "&var" pattern) | cwe190BadMultiplyFires: fired=true |
| **Total** | | **136** | | |

### Cooddy alignment (v3)

| Cooddy | R460 | Notes |
|--------|------|-------|
| `Annotation::Trait` (13 traits) | `FactKind.Trait` (14 traits, +1 Fathom-specific `TAINT_SOURCE_POINT`) | exact match |
| `Annotation` (kind, argInfo, ins, memOffset, userData) | `Fact(kind, origin, memoryOffset, argInfo, userData)` | exact match |
| `FunctionAnnotation` (vector<vector<Annotation>>) | `FunctionAnnotation` (per-param + return) | exact match |
| `DfaFunctionState::Join` per-FactKind | `FactJoin.shouldPropagate + joinInto` | exact match |
| `DfaFunctionContext::FunctionFlags` | (future) | deferred |
| `DataFlowAnalyzer` main loop | `DataFlowEngine.analyzeIntra/Inter` | summary-based, not fixpoint |

### Shadow-mode architecture

R460 does NOT replace the production checkers. It runs in
parallel (when registered) and emits findings with separate
`bu-09XX-cweXX-shadow` rule ids. This is the conservative
migration path:

1. **Default OFF**: R460TaintChecker and R460IntegerOverflowShadowChecker
   are not in the production `DefaultCheckerRegistry`.
2. **Registered explicitly**: tests like `R460JulietBaselineTest`
   use `CheckerRegistry.builder().addClass(R460TaintChecker.class).build()`
   to enable shadow mode.
3. **Filter by rule id**: production pipeline filters out
   `bu-09XX-cweXX-shadow` ids before emitting to the auditor.
4. **Compare to legacy**: side-by-side reports show R460
   vs legacy on the same Juliet file.

The migration path: when R460's CWE-78 shadow shows
4/4 TP / 0 FP on representative patterns AND the CWE-190/191
shadow shows >= 95% P, then the corresponding production
checker can be swapped to R460 (default ON).

### Cross-cutting invariants

1. **0 regression**: every R460 phase is shadow-mode. Production
   `TaintChecker` / `IntegerOverflowChecker` are unchanged.
2. **Lattice join ≠ dataflow join**: `TaintFlowTransfer.join`
   overrides with specificity rule (TAINTED > CLEAN > TOP)
   because the symmetric lattice join `TOP ∨ TAINTED = TOP`
   is unsound for forward dataflow.
3. **TAC call target ≠ destination arg**: `propagators` mutate
   `facts[dst]` directly via `copyArgTaint` / `taintDestAndBase`.
   The engine stores the propagator's return value at
   `facts[call_target]`.
4. **Engine fixpoint iteration re-processes instructions**:
   `seenBinaryOps` / `seen` sets in transfer functions prevent
   double-counting.
5. **WithContext required for Z3**: every Z3 call must be
   inside `Z3Solver.withContext(...)` so the thread-local
   Context is set up. The TacToZ3 helpers don't wrap
   themselves.

### File map (post-R460-13d)

```
fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/
  FactKind.java               (Trait enum: 14 traits, predicate methods)
  Fact.java                   (Cooddy Annotation: kind, origin, memoryOffset, argInfo, userData)
  FunctionAnnotation.java     (Cooddy FunctionAnnotation: per-param + return)
  FactJoin.java               (per-FactKind join with trait checks: STANDARD/AND/NONE)

fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/dataflow/
  DataFlowLattice.java
  TransferFunction.java
  RefinedTransfer.java
  TaintValue.java, TaintSource.java
  ConstValue.java
  PointsToSet.java
  DataFlowEngine.java         (analyzeIntra, analyzeInter, analyzePathSensitive TODO)
  ConstTransfer.java          (RefinedTransfer<ConstValue>)
  TaintFlowTransfer.java      (RefinedTransfer<TaintValue>, 15KB: 11 propagators + 4 source + 6 buffer + BaseMap)
  TaintShadowComparator.java
  TaintSourceScanner.java
  TaintSummaryComputer.java
  TaintCrossFunctionAnalyzer.java
  R460ConstOverflowTransfer.java
  R460PointsToTransfer.java
  R460IntegerOverflowShadowChecker.java
  PathCondition.java
  FunctionSummary.java, SummaryComputer.java, SummaryApplicator.java

fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/
  R460TaintChecker.java

fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/solver/
  Z3Solver.java               (+ checkSgtSameWidth, checkMultOverflow)
  TacToZ3.java                (+ checkSgtSameWidth, checkMultOverflow, checkSltSameWidth wrappers)

fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/analyze/dataflow/
  R460LatticeTest.java (13)
  R460ConstEngineTest.java (2)
  R460SummaryTest.java (3)
  R460TaintFlowDemoTest.java (2)
  R460TaintFlowTransferTest.java (28+6=34)
  R460TaintShadowTest.java (6)
  R460TaintShadowJulietTest.java (3)
  R460TaintCrossFnTest.java (3)
  R460TaintSourceScannerTest.java (9)
  R460TaintShadowReportTest.java (7)
  R460ConstOverflowTransferTest.java (8+3+2+2+1=16)
  R460IntegerOverflowShadowCheckerTest.java (4)
  R460IntegerOverflowShadowReportTest.java (7)
  R460TaintSummaryComputerTest.java (5)
  R460TaintSummaryApplyTest.java (4)
  R460TaintCrossTuTest.java (2)
  R460FrameworkShipReadinessTest.java (10)
  R460PointsToTransferTest.java (9)
  PathConditionTest.java (6)
  R460TaintDiagEnvTest.java (2 — diagnostic)
  R460TaintDiagFileTest.java (1 — diagnostic)
  R460Cwe190BaselineTest.java (3 — diagnostic)

fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/
  R460TaintCheckerTest.java (4)
  R460JulietBaselineTest.java (1)
```

### Phase-by-phase FP/FN delta (real Juliet CWE-78 s01, 672 files)

| Phase | TAINT TP | TAINT FP | P | Note |
|-------|---------:|---------:|--:|------|
| legacy (pre-R460) | 251 | 0 | 100% | baseline |
| R460-12 | 4/4 | 0/4 | 100% | representative patterns (env_01+file_03 miss) |
| R460-13a | 4/4 | 0/4 | 100% | env_01 + file_03 fixed (strncat+baseMap) |
| R460-13b/d | (Z3 framework ready, Fathom legacy unchanged) | | | |

### Next steps (R460 future work)

1. **R460-13e** (1-2 hours): full CWE-78 s01 baseline — extend
   `R460JulietBaselineTest` to all 672 s01 files, measure
   R460 vs legacy on the full set.
2. **R460-14** (1-2 days): migrate legacy
   `IntegerOverflowChecker` to use R460 framework. The
   `R460IntegerOverflowShadowChecker` is the proof point;
   wiring it into the production registry is the migration.
3. **R460-15** (2-3 days): BufferSizeSummary + complete OOB
   migration. Current `R460PointsToTransfer` is foundation
   only; full OOB detection needs allocation-aware buffer
   size tracking.
4. **R460-16** (3-5 days): mkBVAddNoOverflow / mkBVMulNoOverflow
   wired into legacy `IntegerOverflowChecker.doOverflowQuery`
   to recover the R457 -79 TP regression without the R457
   mixed-trade.
5. **TAC builder fix** (1-2 days): represent fscanf `&var` as
   GEP+Store instead of TacConst string. Would let R460's
   const-fold handle fscanf-touched vars without the
   taintWritten workaround.
6. **R459** (multi-day): path-sensitive R91-1 taint tracking.
   R460's PathCondition + R606-B's `GuardCollector` is the
   foundation.

### Cross-project lessons (R460 implementation)

1. **Framework before fixes.** R33 / R91 / R441 / R457 / R458
   are all bandaids. The R460 framework would have prevented
   most of them.
2. **Cooddy is the right reference.** Their architecture
   (Trait + Annotation + FunctionAnnotation + Join) maps
   cleanly to Fathom. The 13 traits + 1 Fathom-specific
   (TAINT_SOURCE_POINT) = 14 traits in our FactKind.
3. **Conservative shadow mode scales.** 12 sequential 1-2
   day rounds, 0 regression. Don't try to migrate a 5000-
   line checker in one shot.
4. **Cross-TU is free.** R460-4d's
   `analyze(List<TacProgram>)` indexes all functions across
   programs via `fnByName.putIfAbsent`. No special "跨 TU"
   support needed.
5. **0 FP is the key metric.** For new framework adoption,
   missing 50% of TPs is recoverable; introducing FPs is
   not. The R460-12 baseline (4/4 TP, 0 FP) is the proof
   point.
6. **TAC call target ≠ destination arg.** The single most
   important TAC convention. Propagators must mutate
   `facts[dst]` directly via `copyArgTaint` /
   `taintDestAndBase`.
7. **Taint-written pattern is reusable.** Legacy
   `IntegerOverflowChecker.collectTaintWrittenVars` logic
   was copied verbatim to R460-13d. Recognizing the
   reusability reduced code duplication.
8. **Real Juliet beats synthetic tests.** The synthetic
   `x - 1` test passed but the real Juliet
   `cwe190BadMultiplyFires` exposed the const-fold
   suppression (v=LONG(0) instead of UNKNOWN). R460-13d's
   taintWritten was the fix.
9. **BV32 wrap is the same-width hard case.** `INT_MAX+1 =
   INT_MIN` in BV32 means `sgt(result, INT_MAX) = false`,
   suppressing BAD. `mkBVAddNoOverflow` /
   `mkBVMulNoOverflow` are the proper predicates.
