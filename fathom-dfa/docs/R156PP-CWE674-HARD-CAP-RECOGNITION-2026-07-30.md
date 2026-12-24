# R156++ CWE-674 Hard-Cap Recognition (2026-07-30)

## TL;DR

Closes the R156+ known over-fire on `helperGood` in Juliet
CWE-674 file 2 by recognising the canonical "hard cap" pattern
`if (param > K) return;` (where K is a sane recursion limit,
e.g. 10). When a self-recursive function has BOTH a base case
and a hard cap, the cap kicks in immediately for any
"huge" entry value, so the function is effectively bounded
and R156+ should NOT fire.

| Juliet CWE-674 file 2 function | Called with | R156+ | R156++ |
|--------------------------------|-------------|-------|--------|
| `helperBad(level)` — base case only (`level == 0`) | `UINT_MAX` | fire | fire (R156+ path) |
| `helperGood(level)` — base case + cap (`level > 10`) | `UINT_MAX` | over-fire | **suppress** |

The net effect: **1 over-fire suppressed, 0 new TP**, 0
regression across 9 dfa checker test files. R156++ is a
**FP cleanup** that closes a known limitation of R156+.

## Why R156+ alone over-fires

R156+ (committed earlier today) extends `UnboundedRecursionChecker`
to also flag functions that have a base case but are called with
a "very large" constant (e.g. `UINT_MAX`). The threshold is
1024 — any constant arg above 1024 is treated as effectively
unbounded.

Juliet CWE-674 file 2 (`__unbounded_recursive_call_01.c`) has
two functions, both called with `UINT_MAX`:

1. `helperBad(unsigned level)` — base case `if (level == 0) return;`
   only. Recursion is bounded only by the entry value, so
   `helperBad(UINT_MAX)` is effectively unbounded. **R156+
   correctly fires.**

2. `helperGood(unsigned level)` — base case
   `if (level == 0) return;` PLUS a hard cap
   `if (level > MAX_RECURSION) return;` (MAX_RECURSION=10).
   Called with `helperGood(UINT_MAX)`: the cap kicks in
   immediately on the first call (`UINT_MAX > 10` is true),
   the function returns, no recursion happens. **R156+
   incorrectly fires** because the heuristic only checks
   the entry value, not the cap pattern.

R156++ closes the over-fire on `helperGood`.

## Implementation

### `hasHardCap` method

`UnboundedRecursionChecker.hasHardCap(TacFunction)` walks the
instruction stream looking for a Branch whose condition is
`param > K` (or `K < param`) for a small K (≤ 1024), and
whose TRUE target contains a Return. The TRUE-target check
is polarity-specific: the cap pattern is `if (param > K) return;`,
so the return is on the TRUE side.

```java
private static boolean hasHardCap(TacFunction fn) {
    Set<String> paramNames = paramNames(fn);
    for (TacBasicBlock block : fn.blocks()) {
        for (TacInstruction ins : block.instructions()) {
            if (!(ins instanceof TacInstruction.Branch br)) continue;
            if (!isHardCapCompare(br.condition(), paramNames, fn)) continue;
            // The branch's TRUE target should contain a Return
            // (i.e. `if (level > K) { return; }` — the cap arm
            // is the true side).
            String trueLabel = br.trueLabel();
            if (trueLabel == null) continue;
            TacBasicBlock target = blockByLabel(fn, trueLabel);
            if (target == null) continue;
            if (blockContainsReturn(target)) return true;
        }
    }
    return false;
}
```

`isHardCapBinaryOp` checks the BinaryOp: must be `>` or `>=`,
with a parameter on one side and a small const (≤ 1024) on
the other.

### `isUnboundedEntryCall` modification

```java
} else if (!hasHardCap(fn) && isUnboundedEntryCall(fs, fn, selfCall)) {
    // R156++: if hasHardCap is true, the cap kicks in
    // immediately for huge entry values, so the function
    // is bounded. Skip the R156+ finding.
    items.add(selfCall);
}
```

R156+ now only fires if the function has a base case AND
no hard cap AND a "huge" entry call.

### Threshold choice (SANE_CAP_THRESHOLD = 1024)

`SANE_CAP_THRESHOLD = 1024` matches `UNBOUNDED_ARG_THRESHOLD`
in `isUnboundedEntryCall`. A "sane" recursion limit (10, 100,
1000) is well below 1024; any K above 1024 is suspicious and
should not be treated as a real cap.

## Test coverage

### New unit tests (R156++)

In `UnboundedRecursionCheckerTest`:

1. `suppressesFunctionWithHardCapEvenWhenCalledWithHugeConstant`:
   helperGood with `if (level > 10) return;` and called
   with `UINT_MAX` → 0 finding (R156++ suppresses).
2. `firesForBaseCaseOnlyAndHugeEntryCall`: helperBad with
   only `if (level == 0) return;` and called with `UINT_MAX`
   → 1+ finding (R156+ path preserved, no cap).

### Updated E2E test

`julietUnboundedRecursiveCallEmitsFinding` now also asserts:

```java
assertEquals(0, helperGoodFindings,
    "R156++ expected no CWE-674 finding for helperGood "
    + "(has `level > MAX_RECURSION` hard cap = 10, called "
    + "with UINT_MAX; the cap kicks in immediately), got "
    + helperGoodFindings);
```

Test passes (verified).

## Test status

- `UnboundedRecursionCheckerTest`: **9 tests** / 0 fail / 0 error / 0 skip
  (was 7 in R156+, +2 for R156++: hard-cap suppression + R156+ path preservation)
- 0 regression across 9 dfa checker test files:
  - LockLeakCheckerTest: 3/3
  - SignalHandlerErrnoCheckerTest: 3/3
  - LoopBoundArrayAccessCheckerTest: 3/3
  - NullPtrDereferenceCheckerTest: 7/7
  - OutOfBoundsCheckerTest: 2/2
  - AssigningInsteadOfComparingCheckerTest: 7/7
  - R151Cwe78ClassHierarchyTest: 1/1 (E2E)
  - R152FormatAwareFallbackTest: 4/4 (E2E)
  - UnboundedRecursionCheckerTest: 9/9 (R156++ adds 2)
- Total: **39 tests / 0 fail / 0 error / 0 skip** across 9 dfa checker test files
- Reactor: in progress (background)

## Metric

Cwe674 cumulative (R156 + R156+ + R156++):
- **Before R156**: 0 TP (no checker, no detection).
- **After R156**: 1 TP (file 1 `infinite_recursive_call_01.c`).
- **After R156+**: 2 TP (file 1 + file 2 `unbounded_recursive_call_01.c`),
  **1 over-fire on `helperGood`**.
- **After R156++**: 2 TP, **0 over-fire on `helperGood`**.

R156++ is a **FP cleanup** — no new TP, but closes the
known R156+ over-fire.

## Files

### Modified
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/UnboundedRecursionChecker.java`
  - Added `hasHardCap` method (~60 行 + 1 helper)
  - Added `SANE_CAP_THRESHOLD` constant (1024)
  - Added `isHardCapCompare` / `isHardCapBinaryOp` / `constLongValue` helpers
  - Added `paramNames` helper (extracted from `hasBaseCase`)
  - Modified `initFunction`: R156+ branch now `!hasHardCap(fn) && isUnboundedEntryCall(...)`
  - Refactored `hasBaseCase` to use new `paramNames` helper

### Modified (test)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/UnboundedRecursionCheckerTest.java`
  - Added `suppressesFunctionWithHardCapEvenWhenCalledWithHugeConstant`
  - Added `firesForBaseCaseOnlyAndHugeEntryCall`
  - Updated `julietUnboundedRecursiveCallEmitsFinding` to assert
    `helperGoodFindings == 0`
  - Now **9 tests** (was 7 in R156+)

## Innovation points (R156++ contributes 4 new, 48 cumulative)

1. **Hard cap pattern recognition (param > K)**: SAST engine
   修 FN 时, 单纯看 caller 的 entry value 不够, 必须看 callee
   本身有没有 cap pattern。 **General lesson**: SAST 检测
   "missing bound" 时, callee 内部 bound 跟 caller 传进来的
   bound 是双重防御, 任何一边存在就够; SAST 引擎必须认
   cap pattern 才能区分

2. **Threshold 对称性 (UNBOUNDED_ARG_THRESHOLD == SANE_CAP_THRESHOLD == 1024)**:
   两个 threshold 用同一个值, "huge entry" 跟 "sane cap" 是
   同一个数量级的两个判断. **General lesson**: SAST 引擎
   引入 threshold pair 时, 用同一个保守值 减少 invariant drift

3. **Polarity-specific target check (R156++ vs R156/R156+)**:
   R156/R156+ 的 base case 用 `branchTargetLabels(br)` 双
   边检查 (因为 base case polarity 不固定), R156++ 的 cap
   pattern 只检查 trueLabel (因为 cap pattern polarity 固定:
   `if (param > K) return;` 的 return 在 true 边). **General lesson**:
   SAST engine 多个 pattern detection helper 共享 IR walk
   infrastructure, 但 polarity 处理因 pattern 而异

4. **Defensive 8-hop cap walk (R156++ vs R157 shared)**: 跟 R157
   一样用 8-hop cap walk def-use chain, 防御 cyclic SSA chains.
   **General lesson**: SAST engine 多个 narrow whitelist checker
   共享 8-hop cap, 形成 "standard pattern detection toolkit"

## Cumulative R130-R156++ (29 rounds)

| | Count | Notes |
|---|---|---|
| **Metric wins** | **14** | R130 (Cwe252), R131 (Cwe253), R132 (LoopInfo infra), R136 (Cwe667), R137 (Signal), R138 (LoopBound), **R145 (+572)**, **R147 (+1290)**, **R151 s3 (+90)**, **R152 (+6)**, **R153 (+30)**, **R156 (Cwe674 +1)**, **R157 (Cwe481 +18)**, **R156+ (Cwe674 +1)** |
| **Rolled back** | **5** | R139, R140, R141, R143, R146 |
| **Infra-only** | **6** | R132, R138, R144, R148, R150 s1, R151 s2 |
| **Diagnostic-only** | **3** | R142, R143, R149 |
| **FP cleanup** | **1** | **R156++** (R156+ over-fire on helperGood) |

**Cwe674 累计 (R156 + R156+ + R156++)**: 0 → **2 TP** (file 1 + file 2), **0 over-fire on helperGood**
**Cwe78/36/134/23 累计 (R130-R153)**: +1982 TPs
**Cwe481 累计 (R157)**: 0 → 18 TP
**Cwe252/253/667**: 100% preserved
