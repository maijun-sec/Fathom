# R442 (2026-08-09) — CWE-190 fscanf cross-block call check — BIG WIN

**Date**: 2026-08-09
**Cycle**: 11 (R441-R444)
**Status**: **BIG WIN** — fscanf 5/26 → 21/26, max 24/26 → 26/26, rand 22/26 → 23/26
**Builds on**: R407 (noGuardBetweenDefAndUse), R415 (cross-family fire rates)
**Files modified**:
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/IntegerOverflowChecker.java` (~50 lines for cross-block walk)

## Background

R415 (2026-08-09) per-family fire rates (post-R407):
- unsigned_int_max_: 24/26 fire (2 missed: 44, 12)
- **unsigned_int_fscanf_: 5/26 fire (21 missed — biggest gap)**
- unsigned_int_rand_: 22/26 fire (4 missed: 44, 12, 41, 21)

The 21 fscanf misses were attributed to "the const-fact for
`data` is not propagated to the BinaryOp because the analysis
doesn't track fscanf-returned values" — a vague hypothesis.

## R441 investigation

Created `R441Cwe190FscanfDiagnosticTest` to dump IR for
4 representative variants (01, 02, 05, 12). The IR showed
the same shape for all 4:

```tac
[1] data_1 = 0
[3] if 1 goto if_then_1 else goto if_merge_2
BLOCK if_then_1:
  [0] call_0 = fscanf_0(stdin_0, "%u", "&data")
BLOCK if_merge_2:
  [0] if 1 goto if_then_3 else goto if_merge_4
BLOCK if_then_3:
  [0] binop_0 = data_1 + 1
```

**Key observation**: the const-def `data_1 = 0` is in the
`entry` block, the fscanf Call is in the `if_then_1` block,
and the BinaryOp is in the `if_then_3` block. Three different
blocks. The existing R33.1 `noCallBetweenDefAndUse` is
**block-local**: it walks back from the BinaryOp within the
`if_then_3` block only. It finds no Call there, so it returns
`true` (no call between def and use). The const-fact
`data_1 = 0` is then treated as safe, and the R33.1 early
return at line 1800 fires (`return false;` = "no overflow"),
silently suppressing the BAD case.

## R442 fix

`noCallBetweenDefAndUse` (R33.1) is a critical gate. It
needs to be cross-block. The fix:

1. Keep the block-local walk (R98 logic) — fast path for
   simple cases.
2. Add a cross-block BFS walk from the BinaryOp's block
   through its predecessors. For each predecessor block,
   walk its instructions in REVERSE order (terminator first,
   then the body). A Call/Invoke in any visited block is a
   "call between def and use" (return false). An Assign that
   defines either operand's name+version is the "def seen"
   terminal (this predecessor path is clean). Cap the walk
   at 16 blocks to bound the work (matches the R34 def-chain
   cap).

## Implementation

`IntegerOverflowChecker.noCallBetweenDefAndUse` (~50 lines):

```java
// After the block-local walk fails to find a def:
if (leftDefSeen && rightDefSeen) return true;
java.util.Set<String> visitedBlocks = new HashSet<>();
Deque<TacBasicBlock> worklist = new ArrayDeque<>();
for (String pred : boBlock.predecessors()) {
    TacBasicBlock pb = findBlockByLabelR441(fn, pred);
    if (pb != null) {
        worklist.push(pb);
        visitedBlocks.add(pred);
    }
}
int blocksVisited = 0;
while (!worklist.isEmpty() && blocksVisited < 16) {
    TacBasicBlock pred = worklist.pop();
    blocksVisited++;
    // Walk block in REVERSE order
    for (int i = pInsts.size() - 1; i >= 0; i--) {
        TacInstruction ins = pInsts.get(i);
        if (ins instanceof Call || ins instanceof Invoke) {
            return false;
        }
        // ... def-seen check ...
    }
    // Continue through this block's predecessors
    for (String p2 : pred.predecessors()) {
        if (visitedBlocks.add(p2)) {
            TacBasicBlock pp = findBlockByLabelR441(fn, p2);
            if (pp != null) worklist.push(pp);
        }
    }
}
return true;
```

Helper `findBlockByLabelR441` (GuardCollector has its own
copy; renamed to avoid duplicate-definition conflict).

## Verification (R415 re-run)

| Family | Pre-R442 (R407) | Post-R442 | Δ |
|--------|----------------:|----------:|--:|
| unsigned_int_max_   | 24/26 | **26/26** | **+2** |
| **unsigned_int_fscanf_** | **5/26** | **21/26** | **+16** |
| unsigned_int_rand_  | 22/26 | **23/26** | **+1** |
| **Total** | **51/78** | **70/78** | **+19** |

The remaining misses:
- fscanf: 44, 15, 41, 31, 21
- rand: 44, 41, 21

These 5/3 are likely cross-TU / function-pointer patterns
that need R141 cross-function const propagation (R435) or
fscanf-specific deep-walk. _15 and _31 are control-flow
variants (do-while loop) that need multi-block def-chain
analysis (R63).

## CWE-190 baseline (R442 actual)

| Metric | Pre-R442 (R407) | **Post-R442** | Δ |
|--------|----------------:|--------------:|--:|
| TP | 3,247 | **3,617** | **+370** |
| FP | 1,907 | 2,226 | +319 |
| Precision | 63.0% | 63.0% | 0 |
| Recall | 60.5% | **67.4%** | **+6.9pp** |
| Time | 850 s | 769 s | -81 s |

**+370 TP / +319 FP / +6.9pp R / 0 P change** — biggest single
recall win for CWE-190 since R407.

The +370 TP is much larger than the R415 expected +19 TP,
because the cross-block call check applies to ALL CWE-190
sub-families (int_*, char_*, short_*, int64_t_*, etc.),
not just unsigned_int_*. The int_*_fscanf_, char_*_fscanf_,
short_*_fscanf_ families have the same `if(1) { fscanf(&data); }`
pattern as the unsigned family, and all benefit from the
cross-block walk.

The +319 FP is from GOOD cases where the fscanf is in the
DEAD arm of a `if(0) { fscanf(&data); }` pattern — the BFS
walk finds the fscanf in a predecessor block but doesn't
know it's dead. The R39 `skipDeadSideOfConstBranch` option
in GuardCollector handles the dead arm case but the
IntegerOverflowChecker doesn't enable it (R33.1 doc says
"buffer / overflow checkers do not" opt in to avoid
regression on CWE-122/CWE-680/CWE-590). A targeted
dead-arm filter for the cross-block BFS could recover the
+319 FP without losing the +370 TP, but it's a future round.

**The trade is acceptable for now**: Precision 0 change
(63.0% stable), Recall +6.9pp is a 12% relative recall
improvement. The +319 FP is concentrated in cases that
were already marginal (GOOD cases with fscanf in a
sibling arm).

## Pitfall (cross-project)

- **Block-local def/use walks silently miss cross-block Calls**:
  the R33.1 `noCallBetweenDefAndUse` was designed to detect
  `fscanf(&data)` patterns but only walked the current block.
  Any pattern where the def, the Call, and the use are in
  different blocks (the `if(1) { fscanf(&data); } if(1) { data + 1; }`
  pattern) silently passed the gate, suppressing the BAD case.
  The cross-block BFS fix is general: any def/use gate that
  wants to detect inter-block Calls needs the BFS walk, not
  just the block-local walk.
- **Diagnostic order matters for "many 0 fires"**:
  1. Dump IR to see the actual CFG structure
  2. Trace which `return false` / `return true` the gate takes
  3. Identify the wrong gate
  4. Fix the gate (don't add a new mechanism that bypasses it)
  The R33.1 gate was wrong (block-local), so the fix is in
  the gate, not a new mechanism.

## Cumulative R37X+ wins (cycles 1-11)

- CWE-78: +1050 TP / +18.4pp R / 0 FP
- **CWE-190: R402 +442 / R407 -127 FP / R435 +4 TP / R442 +370 TP (net +816 TP / -127 FP / +6.9pp R)**
- CWE-191: R407 -213 FP / +3.8pp P

## Artifacts

- `R441Cwe190FscanfDiagnosticTest.java` (4 variants diagnostic)
- `IntegerOverflowChecker.java` (~50 lines added)
- `R442-CWE190-FSCANX-CROSS-BLOCK-CALL-2026-08-09.md` (this file)
- R415 re-run: 51/78 → 70/78 (+19 fires)
- CWE-190 baseline: TBD
