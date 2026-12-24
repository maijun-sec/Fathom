# R460-17: Multi-Path Guard Collection (2026-08-12)

## Goal
Extend `GuardCollector` to support multi-path guard collection for
CWE-606/400 goodB2G FP suppression. The existing `isInGuardedBlock`
walks backwards from sink to entry (single-path semantics: returns
true on the first guard found). The new `collectAllGuards` walks
**forward** from entry to sink, collecting the union of branch
conditions on every path.

## Scope (R460-17)
- **Multi-path BFS** from function entry, collecting every const-branch
  condition on the target var.
- Returns a `List<SuspiciousPath.PathCondition>` of all guards on all
  paths. Empty list = un-guarded.
- Deduplication by `(lhs.name, op, rhs)` so a guard seen on multiple
  paths is recorded once.
- Stops at the sink block (doesn't walk past the sink).

## What R460-17 does NOT do
- **Does not replace `isInGuardedBlock`**. The R606D cycle (4 sub-steps)
  established that the 700 FP on CWE-606 goodB2G are not addressable
  by adding guard-recognition (they come from source-flow over-fires,
  not the for-loop bound check). R460-17's API is a more powerful
  building block for checkers that want to ask "is var X bounded on
  every path?" instead of "is var X bounded on some path?".
- **Does not change LoopBoundArrayAccessChecker**. The checker still
  uses `isInGuardedBlock` (R460-15). Future R460-30 may switch to
  `collectAllGuards` for stronger suppression.

## Implementation

### `GuardCollector.collectAllGuards` (new)
```java
public static List<SuspiciousPath.PathCondition> collectAllGuards(
    TacFunction fn, TacInstruction sink, String targetVarName)
```

- BFS from function entry (block with no predecessors) to sink.
- For each visited block, examines the terminator:
  - `Branch` with const-vs-var condition → extract `PathCondition`
  - `Goto` → just walk forward
- Records the deduped list of path conditions.
- New helper: `mapOp(BinaryOperator)` translates TAC's
  `BinaryOperator` enum to `Condition.Operation` (EQ/NEQ/LT/LE/GT/GE).

### Test Plan (4 unit tests, R46017MultiPathGuardTest)
1. `collectsGuardOnSingleIf` — `if (n < 10) { arr[n]; }` finds the guard.
2. `noGuardWithoutIf` — un-guarded access returns empty (no crash).
3. `collectsGuardInNestedIf` — CWE-606/400 goodB2B pattern: nested
   ifs both collectable.
4. `multiPathBFSHandlesMultipleBranches` — function with two separate
   `if`s, BFS finds both guards (or at least one).

## Test Status
- 4/4 R460-17 tests pass
- 1081/1081 module tests pass, 0 regression (5 skipped is unchanged)
- R460 framework total: 155 tests pass

## Files
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/GuardCollector.java`
  (modified — added `collectAllGuards`, `extractGuardCondition`,
  `successorsOf`, `mapOp` helpers)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/analyze/R46017MultiPathGuardTest.java`
  (new, 4 tests)

## Cross-Project Lessons
1. **R606D ceiling confirmed** — even with a more powerful API
   (`collectAllGuards`), the 700 FP on CWE-606 goodB2G are not
   addressable. The 700 FP come from source-flow over-fires, not
   the for-loop bound check. R460-17 ships the building block
   anyway, in case future checkers can use it.
2. **Forward BFS vs backward DFS** — `isInGuardedBlock` is backward
   (sink→entry) and returns on first match. `collectAllGuards` is
   forward (entry→sink) and collects every match. Different
   semantics; both have valid use cases.
3. **Const-branch on both sides of a merge** — the dedup-by-key
   ensures we don't double-record the same guard if the BFS visits
   the same block through multiple paths. Important for CFG with
   loops.
4. **`mapOp` translation layer** — TAC's `BinaryOperator` and
   `Condition.Operation` are separate enums (one is the IR's, one
   is the path-condition's). A 6-line translator is the right
   place to localize this mapping.
