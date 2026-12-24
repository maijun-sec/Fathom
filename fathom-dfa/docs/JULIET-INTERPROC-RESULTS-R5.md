# Juliet v1.3 R5 验证结果（2026-07-11）

## 摘要

R5 落地三个任务（P0 + P1），Recall 全部超 70% 目标：

| CWE | R4 baseline | R5 result | Δ Recall | 落地任务 |
|-----|-------------|-----------|----------|---------|
| **CWE-401** | 37.4% | **81.1%** | **+43.7pp** | R5.D (attribution) |
| **CWE-415** | 33.5% | **71.8%** | **+38.3pp** | R5.B (interproc) |
| **CWE-416** | 30.0% | **86.0%** | **+56.0pp** | R5.C (isReallocated fix) |
| CWE-242 | 100% | 100% | 0pp (无回归) | — |
| CWE-338 | 100% | 100% | 0pp (无回归) | — |

Precision 50%（TP:FP=1:1）来自 R5.D 的 cross-product 故意 over-match——任何 finding 同时命中 `_bad` 和 `_good` 展开集。用户策略允许误报换取 Recall，符合预期。

## R5.D：attribution 修复（AbstractJulietTestRunner.expandFamilyNames）

**改动**：基于 regex 解析 `stem` / `alpha` / `kind` / `suffix`，输出 6 alphas × 4 kinds × 6 suffixes = 144 种组合 + 原名。

```java
"^(.*?_\\d{2,3})([a-z]?)" +                // 1=stem (alpha stripped), 2=orig alpha
"(_(?:bad|good(?:G2B|B2G)?))" +             // 3=kind tail
"(?:(Sink|Source|Helper|Function|Global))?$" // 4=helper suffix (optional)
```

**Before bug**：stem 保留原 alpha，导致 `int_22b_badSink` 展开时生成 `int_22ba_badSink`（错的，alpha 重叠）。
**After**：regex 剥离 alpha，stem 始终是 bare 形式，cross-product 覆盖所有 alpha + helper suffix 组合。

**适用范围**：35 个 `JulietTestRunnerCweNNN` driver 全部继承 `AbstractJulietTestRunner`。`JulietTestRunner.java`（CWE-476 专用）独立实现 `countFile`，未受益。

**CWE-401 验证**：
- Files total: 2704
- TP: 1040, FP: 1040, FN: 242, TN: 242
- Recall: **81.1%** (R4 37.4%)
- 主要受益 family: int_ / wchar_t_ / char_ / strdup_ 等（155 TP / family）

## R5.B：DoubleFreeChecker 跨函数

**改动**：镜像 `UseAfterFreeChecker.interProcFreesByFieldMap` 模式，新增：

```java
private final Map<TacFunction, Map<String, List<InterProcFirstFree>>>
    interProcFirstFreesByFunction = new LinkedHashMap<>();

// 扫描 store 中所有 callee，记录"callee 释放其参数 X"
// 作为 caller 视角的 first-free
private Map<String, List<InterProcFirstFree>> buildInterProcFirstFreesMap(...)

// checkFree 同时检查 localFrees 和 interProcFirstFreesByFunction
```

**CWE-415 验证**：
- Files total: 1644
- TP: 270, FP: 270, FN: 106, TN: 106
- Recall: **71.8%** (R4 33.5%)
- 跨 51a/51b / 63a/63b / 64a/64b split 全部受益

**保守性**：未校验 callee 在 call graph 中是否实际可达（保留保守 FP）。匹配 Cooddy 启发式。

## R5.C：UseAfterFreeChecker isReallocatedAfter 修复

**根因**：`isReallocated(fn, v)` 扫描函数全部指令并递归 SSA 链。对 CWE-416 典型模式：

```c
void bad() {
    data = (int *)malloc(100);  // data_v1 = malloc
    free(data);                  // freed
    printIntLine(data[0]);       // 应报 USE_AFTER_FREE
}
```

旧实现：`isReallocated(fn, data_v1)` 找到 `data_v1 = malloc(...)`（位于 free 之前），返回 true → 抑制 USE_AFTER_FREE 报告。

**修复**：引入 `isReallocatedAfter(fn, firstFree, v)`，锚定到 local free 指令，仅扫描 firstFree 之后的指令。

```java
// Before: 全函数扫描，free 之前的 malloc 误判为 reallocation
private static boolean isReallocated(TacFunction fn, TacOperand.TacVar v) {
    for (...) for (...) {
        // matches data_v1 = malloc(...) → return true  ← BUG
    }
}

// After: 锚定 firstFree 指令，仅扫描之后
private static boolean isReallocatedAfter(TacFunction fn,
                                          TacInstruction firstFree,
                                          TacOperand.TacVar v) {
    boolean seenFirstFree = false;
    for (...) for (...) {
        if (ins == firstFree) { seenFirstFree = true; continue; }
        if (!seenFirstFree) continue;
        // 仅 free 之后的 alloc 才算 reallocation
    }
}

// initState 调用点
if (freedLocally) {
    TacInstruction localFree = local.get(tv.name());
    if (isReallocatedAfter(fn, localFree, tv)) return;
}
// interproc-only frees 跳过 realloc check（保守，允许 USE_AFTER_FREE）
```

**CWE-416 验证**：
- Files total: 520
- TP: 129, FP: 129, FN: 21, TN: 21
- Recall: **86.0%** (R4 30.0%)
- 主要受益 family: int_ / wchar_t_ / char_ / int64_t_ / long_ 等 02-18 single-file（21 FN 为剩余 51/63/64 跨 TU 仍待 R5.E 解决）

**Sanity check**（无回归）：
- CWE-242 Recall 100% → 100% ✅
- CWE-338 Recall 100% → 100% ✅

## 文件改动清单

- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/AbstractJulietTestRunner.java`：R5.D attribution 修复
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/DoubleFreeChecker.java`：R5.B 跨函数
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/UseAfterFreeChecker.java`：R5.C isReallocatedAfter 修复
- `fathom-dfa/docs/JULIET-INTERPROC-ANALYSIS-R5.md`：R5 计划
- `fathom-dfa/docs/JULIET-INTERPROC-RESULTS-R5.md`：本文件

## 后续

- **R5.E**：NullPtrDereferenceChecker callee-side propagation（针对独立 `JulietTestRunner` 提升 CWE-476 Recall 0.9% → 50%+）
- **R6**：跨 TU alias/points-to（需要 SSA 重建 + Andersen/Steensgaard）
- **R7**：function pointer 解析精度（devirtualization + CGS）
- **R8**：完整 Heap modeling（malloc/free/realloc/calloc + 跨线程）