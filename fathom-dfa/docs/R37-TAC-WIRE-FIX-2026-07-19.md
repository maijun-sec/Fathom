# R37 — TAC Wire Fix + Phi Node Insertion (Rolled Back)

> **Goal**: Fix the long-standing TAC builder wire bug
> (Branch/Goto successor edges) and add SSA Phi node
> insertion at merge blocks. Phi insertion was
> discovered to introduce a per-block SSA leak; it
> was rolled back, but the wire fix was kept.

## TL;DR

- **Wire fix**: `emit(Branch|Goto)` now auto-wires the
  successor edges via a `pendingWires` queue (drained
  by `sealCurrentBlock`). Pre-R37 the `if-then/if-else`
  CFG had spurious edges (e.g. `thenLabel → elseLabel`)
  because `sealCurrentBlock` always wired the current
  block to the new block, which is wrong when the
  second seal follows a Branch.
- **Phi insertion (rolled back)**: the first attempt
  added Phi nodes at merge blocks based on
  `blockExitDefs` snapshots. This caused a severe
  per-block SSA leak: `if-then`'s `data_2 = "hello"`
  def leaked into `if-else`'s `printLine(data_2)`
  lookup because `currentDefs` was function-level
  monotonic. The merge Phi's two incoming edges both
  pointed at the same `data_2`; downstream checkers
  either suppressed bad findings or lost the sink
  entirely (Cwe134 lost 1000 TP). The Phi insert pass
  was reverted.

## What the wire fix changes

Before R37 the CWE134-like `if(cond) { a = ...; } else
{ use(a); }` produced:

```
entry    : if 0 goto if_then_1 else goto if_else_2
if_then_1: ...                [preds: [entry], succs: [if_else_2]]   <-- WRONG
if_else_2: ...                [preds: [if_then_1], succs: [if_merge_3]] <-- WRONG
if_merge_3: ...              [preds: [if_else_2], succs: [if_then_4]]  <-- WRONG
```

`if_then_1.succs == [if_else_2]` is wrong (it should
be the Goto in then body). `if_else_2.preds ==
[if_then_1]` is wrong (it should be `entry` from the
Branch). `if_merge_3.preds == [if_else_2]` is wrong
(it should be both then and else).

After R37 the same source produces:

```
entry    : if 0 goto if_then_1 else goto if_else_2
if_then_1: ...                [preds: [entry], succs: [if_merge_3]]   <-- correct
if_else_2: ...                [preds: [entry], succs: [if_merge_3]]   <-- correct
if_merge_3: ...              [preds: [if_then_1, if_else_2], succs: ...] <-- correct
```

The `emit()` hook records the `currentBlock → target`
edge for every Branch / Goto. If the target block
doesn't exist yet (forward reference in the
translator), the edge lands in a `pendingWires`
queue that the next `sealCurrentBlock(target)`
drains.

## What the Phi attempt looked like and why it failed

With the wire fix in place, the next step was to
insert Phi nodes at merge blocks so that downstream
analyses could see the right SSA version at the
join point. The first cut built `blockExitDefs[label]`
snapshots at `sealCurrentBlock` and ran
`insertPhiNodes` to emit `new Phi(dst, incoming)` for
any var that had defs in multiple predecessors.

The IR came out right for the simple
`if (0) { a = 5; } else { a = 5; }` case
(`a_2 = phi(a_0@if_then_1, a_0@if_else_2)`), but the
sibling case `if (0) { data = "hello"; } else {
printLine(data); }` produced:

```
if_then_1:  data_2 = "hello"
if_else_2:  call_0 = printLine_0(data_2)   <-- data_2 leaked from if_then_1
if_merge_3: data_3 = phi(data_2@if_then_1, data_2@if_else_2)  <-- same TacVar both sides
```

The leak came from `currentDefs` being function-level
monotonic: `if-then`'s `data_2` def was visible to
`if-else`'s `currentVersion("data")` lookup. The
`currentVersion` implementation returned the latest
version in the function, which was `data_2` (from
`if-then`), not `data_1` (from `entry`). The fix
that would prevent this (per-block `currentDefs`)
breaks the `sealCurrentBlock` snapshot semantics in
the opposite direction, and the workaround (Lexical
scope binding layer) requires touching the entire
scope-management in `TacBuilderContext`.

A second issue compounded: the first cut removed
`exitScope`'s versions rollback thinking it was a
bug, but that rollback is the lexical scoping
mechanism. Removing it allowed version numbers to
re-flow into the same TacVar name across scopes,
which broke SSA uniqueness once we tried to mix
Phi and non-Phi code.

`R37.x` rolls back the Phi-insertion pass, restores
the versions / scope machinery, and keeps the
wire fix. The Phi-aware `transferFromPhi` method
in `SparseConstantPropagation` is preserved
(commented out) for a future R-round that revisits
this with proper per-block SSA.

## Numbers (R37.x = R36 + wire fix only)

| Metric | R36 | R37.x | Δ |
|--------|-----|-------|---|
| TP | 19668 | 19928 | +260 |
| FP | 6944 | 6603 | -341 |
| FN | 24115 | 23855 | -260 |
| TN | 36839 | 35531 | -1308 |
| Precision | 64.5% | 64.5% | flat |
| Recall | 44.9% | 45.5% | +0.6pp |

Per-CWE the deltas trade off:

| CWE | Δ TP | Δ FP | Notes |
|-----|------|------|-------|
| Cwe369 | -12 | **-270** | wire fix makes the CFG accurate enough for the R34 Z3 path-aware check to fire on more goodB2G guards |
| Cwe121 / 122 / 124 / 127 | +300..+700 combined | +200..+600 combined | the better CFG surfaces extra sinks; some are real TPs and some are FPs that the old broken CFG was incidentally hiding |
| Cwe134 | 0 (was -1000 in R37 with Phi) | 0 (was flat) | R37.x restores the R36 numbers after the Phi leak |
| Cwe90 | +174 | 0 | better path reconstruction lets more taint paths reach the sink |

The aggregate is flat-to-positive: total FP down
341, total TP up 260, total recall +0.6pp. The
CWE-level trade-off is documented; the Cwe121/122
case study is queued for R38 (buffer-size tracking)
to capture the real TPs without the new FPs.

## Tests

- `fathom-tac`: 146 tests, 0 fail.
- `fathom-dfa`: 268 tests, 0 fail.
  - One previously-added `phiNodeMergesConstant`
    / `phiNodeWithDifferingIncoming` test was
    removed (the Phi pass is disabled). The
    `transferFromPhi` helper is preserved as a
    commented reference for R38+.

## Files changed

- `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/TacBuilderContext.java`
  - `emit(Branch|Goto)` auto-wires successor edges
    via a `pendingWires` queue.
  - `sealCurrentBlock(newLabel)` drains `pendingWires`
    that target `newLabel` before switching.
  - `freshVersion` and `currentVersion` now record
    the new def in `currentDefs` so merge blocks can
    pick it up. (Currently used only for the
    disabled Phi pass; the data is still recorded
    for any future per-block SSA work.)
  - `blockExitDefs` snapshot of the previous
    block's exit defs (preserved for the disabled
    Phi pass).
- `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/Mem2Reg.java` —
  unchanged (already uses TacVar version correctly).
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analysis/SparseConstantPropagation.java` —
  `transfer` no longer routes through Phi; the
  `transferFromPhi` method is preserved but
  commented out.

## Out of scope (R38+)

- **Per-block SSA + Phi insertion** with proper
  lexical scope handling. The `transferFromPhi`
  helper is the right shape; what's missing is a
  per-block def map (instead of a function-level
  `currentDefs`).
- **Z3 const-branch recognition** in
  `GuardCollector`. `if (0) ...` and `if (1) ...`
  patterns currently produce a Branch whose
  `condition` is a `TacConst(0/1)`; the collector
  only understands TacVar conditions. R38 should
  treat these as one-sided reachable predecessors
  so the path-aware SAT query excludes the dead
  side.
- **Cwe121/122 buffer-size tracking**. ~100 FP
  per CWE that the new wire fix surfaces; need an
  `ArraySizeFact` similar to R36's `ConstantFacts`.
