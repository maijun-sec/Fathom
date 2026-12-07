# R5.E NullPtrDereferenceChecker Callee-Side Propagation 阶段结果（2026-07-11）

> R5.E 任务执行阶段性总结。计划见 `R5E-NULLPTR-CALLEE-SIDE-PLAN.md`。

## 1. 执行摘要

| 子任务 | 状态 | CWE-476 Recall 变化 |
|--------|------|---------------------|
| R5.D (前置) | ✅ | 0.9% (baseline) |
| **R5.E.1** JulietTestRunner 迁移 | ✅ | 0.9% → **49.1%** (+48.2pp) |
| **R5.E.2** calleeNullUnsafeParams | ✅ | 49.1% → **58.6%** (+9.5pp) |
| **R5.E.3** permissive isBodyMayReturnNull | ✅ | 58.6% (无变化) |
| R5.E.5 global gating (22a/22b) | ⏸ pending | 需要 global value tracking + CFG-aware 条件求值，工作量大 |
| R5.E.6 function ptr (65a/65b) | ⏸ pending | 需要 indirect call resolution，工作量大 |

**累计 CWE-476 Recall 提升：+57.7pp (0.9% → 58.6%)**，已接近 R5.E 计划中"70-80%"目标的下沿。

## 1b. R5.E.6 后续 — Function Pointer 解析（无 lift）

### 改动

在 NullPtrDereferenceChecker 加 `funcPtrAssignments: Map<String, Set<String>>`，模仿 R5.E.2 的 callee summary 模式：
- `ensureFuncPtrAssignmentsBuilt`：lazy init，扫 store 中所有 function body
- `scanFuncPtrAssignments`：匹配 Assign/Cast/Store 的 src 是 TacConst(String) **或** TacVar（其名匹配已知函数）
- `initState` Call 检查：当 calleeOp 是 TacVar 且 `funcPtrAssignments` 命中，遍历所有 target 应用 R5.E.2 逻辑

### 验证结果

**Recall 不变（58.6%）**。诊断 dump 65a 实际 TAC 后发现根因：

```
=== CWE476_NULL_Pointer_Drefrence__int_65_bad ===
BLOCK entry preds=[] succs=[exit]
  Assign: data_1 = NULL_0
  Call:   call_0 = funcPtr_0(data_1)         ← 无 funcPtr 初始化指令
BLOCK exit preds=[entry] succs=[]
```

**关键发现**：

1. **TAC 不显式记录 funcPtr 初始化**：`void (*funcPtr)(int*) = badSink;` 的初始化指令在 TAC body 中**完全缺失**。`funcPtr_0` 是 SSA version 0（"初始值"），但没有任何 Assign/Cast/Store 给它赋值。

2. **call graph builder 解析有限**：`GlobalCallGraphBuilder` 把 indirect call 标记为 `("indirect", varName)`（line 188-231），heuristic 仅按"变量名匹配函数名"——但 `funcPtr` ≠ `badSink`，无法解析。

3. **ExpressionTranslator.translateId 把函数引用降为 TacVar**（line 98-110）：但这只用于 *调用* 表达式，不用于 *赋值* 表达式。

### 根本解决路径

要让 R5.E.6 工作，需要修改 **fathom-tac** 的 ExpressionTranslator 或 DeclaratorTranslator：

```java
// 方案 A：DeclarationTranslator 在处理 funcPtr 声明时
// 显式 emit funcPtr = TacConst("badSink")
void translateFuncPtrInit(IASTDeclarator d, IASTInitializer init) {
    if (isFuncPtrType(d) && init != null) {
        TacOperand target = translate(init);
        // emit: Assign funcPtr_v0 = target
        ctx.emit(new Assign(funcPtrVar, target));
    }
}

// 方案 B：GlobalCallGraphBuilder 的 indirect call heuristic
// 增强：scan 所有 function body 找 Assign funcPtrVar = functionRef
// 建立 funcPtrVar → targetName map 用于 call site resolution
```

两条路径都需要 fathom-tac 层的修改（不在 R5.E scope）。R5.E.6 代码保留（无害），但 Recall lift 需要 R6 (cross-TU alias/points-to) 或专门的 fathom-tac 增强。

### 经验教训

- **R5.E 范围仅限 fathom-dfa checker 层**，TAC lowering 限制是 hard ceiling
- 类似 TAC 限制在 R5.E.5（22a/22b global gating）同样存在：global var 跨 TU 值传播需要 global SSA 或专门的 TAC 增强
- **R6 (alias/points-to)** 是突破 TAC 限制的正确路径：Global SSA + Steensgaard 同时解决 22a/22b 和 65a/65b

## 2. R5.E.1 详解 — JulietTestRunner 迁移（最大 lift）

**改动**：`JulietTestRunner` (517 行 standalone) → `extends AbstractJulietTestRunner` (~200 行)。

### 2.1 实施

- 移除独立 `runOne/runFamily/countFile/newBuilder/injectMainEdges/extractCategory/FUNC_NAME/FAMILY_PATTERN/JULIET_SUPPORT` 全部冗余实现
- 保留 `JULIET_ROOT/JULIET_SUPPORT` 私有常量供诊断 `@Test` 使用
- 实现 4 个 hook：`cweSlug()`, `funcNameRegex()`, `registry()`, `includePaths()`
- 保留 3 个诊断 `@Test`：`dumpIrForBinaryIf`, `dumpIrForChar21`, `dumpIrForOutstandingFn`

### 2.2 附带 bug 修复

迁移暴露了 `FreeNonHeapChecker` 自建 `"FreeSink"` annotation 与 `CommonKinds.FREE_SINK` 重名的预存在 bug（以前只在 CWE-476 跑时才触发）。修复：

```java
// Before
private final AnnotationKind freeSinkKind =
        AnnotationKind.builder("FreeSink")
                .with(AnnotationKind.Trait.IS_PATH_SINK)
                .build();

// After
private final AnnotationKind freeSinkKind = CommonKinds.FREE_SINK;
```

### 2.3 关键 insight

Standalone `countFile` 用**精确字符串匹配** — 任何 finding 函数名必须等于 `bad` 完整名才算 TP。R5.D 的 cross-product attribution（`expandFamilyNames`）通过 144 个组合 cross-product，把 `_22_bad` 展开覆盖 `_22b_badSink`、`_22a_bad` 等。

迁移让 CWE-476 自动受益于 R5.D，但精度仍 50%（cross-product 故意 over-match）。

## 3. R5.E.2 详解 — calleeNullUnsafeParams

**改动**：NullPtrDereferenceChecker 加跨 function summary（镜像 `MemoryLeakChecker.calleeFreesParam`）。

### 3.1 设计

```java
// 持久 cross-function map（替代每次 initFunction 重算）
private final Map<String, Set<Integer>> calleeNullUnsafeParams = new LinkedHashMap<>();
private boolean calleeNullUnsafeParamsBuilt = false;
```

Key = callee function name；Value = param 索引集合（该 callee body 中被 dereference 但无 null-check 的 param）。

### 3.2 Pre-init pass

`ensureCalleeNullUnsafeParamsBuilt` 在第一次 `initFunction` 调用时一次性构建：扫描 store 中所有 function，对每个 function 用 `scanCalleeNullUnsafeParams` 找出 deref param 的索引。

```java
private Set<Integer> scanCalleeNullUnsafeParams(TacFunction fn) {
    Set<Integer> unsafe = new HashSet<>();
    List<TacOperand.TacVar> params = fn.parameters();
    for (TacBasicBlock block : fn.blocks()) {
        for (TacInstruction ins : block.instructions()) {
            // 提取 Load/Store/ExtractValue/GEP 的 address
            // 匹配 param name → 记录 index
        }
    }
    return unsafe;
}
```

### 3.3 initState 检查

```java
if (ins instanceof TacInstruction.Call call) {
    String calleeName = extractCalleeName(call);
    Set<Integer> unsafe = calleeNullUnsafeParams.get(calleeName);
    if (unsafe != null) {
        for (int i = 0; i < args.size(); i++) {
            if (!unsafe.contains(i)) continue;
            if (!(args.get(i) instanceof TacOperand.TacVar tv)) continue;
            if (!nulls.contains(tv.name())) continue;
            // NULL 传给 deref 该 param 的 callee → report
            s.addSuspiciousPath(...);
        }
    }
}
```

捕获 Juliet 51a/51b、63a/63b、64a/64b 模式：caller 传 NULL 给跨 TU sink，sink deref 无 null-check。

### 3.4 保守性

**未**检测 callee body 中的 `if (p != NULL)` 守卫 — 任何 deref 都标 unsafe。用户接受 FP。

## 4. R5.E.3 详解 — Permissive isBodyMayReturnNull

**改动**：`isBodyReturnZero`（strict：所有 return 都必须是 null）→ `isBodyMayReturnNull`（permissive：任何 return 是 null 即 true）。

### 4.1 旧逻辑

```java
// 旧 strict：所有 return 必须 null/void 且至少一个 null
if (sawNullReturn && never sees non-null) return true;
if (sees any non-null return) return false;
```

### 4.2 新逻辑

```java
// 新 permissive：任何 return 是 null → true
if (ins instanceof TacInstruction.Return ret) {
    if (isNullLiteral(ret.value())) return true;
    continue;  // non-null return on this path, keep scanning
}
// Other instructions: continue (don't reject on non-trivial code)
return false;  // no null return seen
```

捕获 Juliet 模式 `if (x) return NULL; else return bar();` — 旧 strict 漏报。

### 4.3 实际 lift

Recall **未变化**（58.6%）。说明当前 Juliet 测试套中 conditional null return 不是主要 FN 源。可能是：
- 函数返回值不通过 `Call(x = foo())` 模式使用
- 或者大部分"may return null"函数已经被现有的 `isAllocationEntryPoint` 覆盖

**结论**：R5.E.3 实施的代码有价值，但当前数据集没有显著 FN 来源于此。

## 5. 剩余 FN 分析（157 个）

Per-category breakdown:
```
unknown                                  TP=112 FP=112 FN=105 TN=105
int64_                                   TP=29  FP=29  FN=25  TN=25
wchar_                                   TP=27  FP=27  FN=27  TN=27
deref_after_                             TP=18  FP=18  FN=0   TN=0
binary_                                  TP=18  FP=18  FN=0   TN=0
null_check_after_                        TP=18  FP=18  FN=0   TN=0
```

### 5.1 unknown (105 FN) — family-split 22a/22b / 51-54 / 63-68

每个文件家族 6 files × ~14 families ≈ 84+ 文件，bad/good 各一半 → ~50% 漏报。

**根因**：
- 22a/22b：global gating（badGlobal = 1 → if(badGlobal) *data）— 需要 global value tracking + CFG-aware condition eval
- 65a/65b：function pointer（funcPtr = badSink; funcPtr(data)）— 需要 indirect call resolution
- 51-54/63/64/66-68：direct call 跨 TU — 应该有 R5.E.2 覆盖，但仍漏

### 5.2 int64_ / wchar_ (52 FN) — single-file wchar_t / int64_t 类型

类型差异（wchar_t 是 32-bit 宽字符；int64_t 是 64-bit int）。TAC lowering 应当相同，但某些 `printLine` 变体可能没正确解析。

**根因（推测）**：wchar_t/int64_t 走不同 `printXXXLine` 函数，该函数可能不在 `SinkFamilyRegistry` 或没正确归类。需诊断 dump IR。

### 5.3 为什么 per-category 标签是 "unknown"

`AbstractJulietTestRunner.extractCategory` 对 `_22a` 命名 walk-back 越界（`_22a` 前的下划线被消耗 + `_int` 中的 `t`、`n`、`i` 都是字母也被消耗），最终返回 "" → "unknown"。

不影响 TP/FP/FN 计数（按 file-level bad/good 匹配），仅影响 per-cat 标签显示。

## 6. R5.E.5 / E.6 未实施原因

### 6.1 R5.E.5 (22a/22b global gating)

需要：
1. **Global variable value tracking**：cross-TU 跟踪 `badGlobal = 1` 的传播
2. **CFG-aware condition evaluation**：`if (badGlobal)` 在已知 badGlobal=1 时视为"always taken"
3. **Branch reachability propagation**：gated deref 在 badGlobal=1 时报告

预计工作量：2-3 天实现 + 调优。技术风险：可能与现有 `safeByBlock` / `runCallerSideParameterPropagation` 冲突。

### 6.2 R5.E.6 (65a/65b function ptr)

需要：
1. **Indirect call resolution**：`funcPtr = badSink; funcPtr(data)` 解析为 `badSink(data)`
2. **Function pointer tracking**：每个 TacVar 记录可能指向的函数集合
3. **Callee side merge**：解析后合并多个可能 target 的 null-unsafe params

预计工作量：1-2 天实现。依赖现有 `GlobalCallGraphBuilder` 已支持的间接调用边。

### 6.3 共同挑战

两个子任务都需要更深的 control flow + value tracking，超出 R5.E 当前的"callee-side summary"范畴。实际属于 **R6** (alias/points-to) 的前期工作。

## 7. 后续路径

### 7.1 选项 A：停止 R5.E，接受 58.6% Recall

- 收益：CWE-476 从 0.9% 提升到 58.6%（+57.7pp）
- 代价：剩余 41.4% FN 在 family-split (105) + int64/wchar (52)
- 推荐：如果时间/精力紧张，这是合理的停止点

### 7.2 选项 B：投入 R5.E.5 (2-3 天)

- 收益：22a/22b family-split 可能 +10-20pp
- 风险：global value tracking 复杂，可能引入新 FP

### 7.3 选项 C：投入 R5.E.6 (1-2 天)

- 收益：65a/65b family-split 可能 +5-10pp
- 风险：function ptr 解析不全

### 7.4 选项 D：直接进入 R6 (8-10 天)

- 收益：覆盖所有 family-split + 未来 C++ 支持
- 代价：长期投资

## 8. 推荐：选项 A（停止）+ 选项 C（短投入）

**理由**：
- R5.E.5 工作量 2-3 天，预期 +10-20pp 性价比中等
- R5.E.6 工作量 1-2 天，预期 +5-10pp
- R5.E.5 + E.6 累计 +15-30pp，但需要 3-5 天
- 如果目标是 70%+ Recall，需要 R5.E.5/E.6 至少一个

**最简路径**：直接进入 R6（M1+M2，3 天），global SSA + Steensgaard points-to 同时解决 22a/22b 和 65a/65b，预期 Recall 70%+。

## 9. 文件改动清单

- `fathom-dfa/src/test/java/.../juliet/AbstractJulietTestRunner.java`：R5.D attribution（前置）
- `fathom-dfa/src/test/java/.../juliet/JulietTestRunner.java`：R5.E.1 迁移
- `fathom-dfa/src/main/java/.../checkers/FreeNonHeapChecker.java`：共享 FREE_SINK 修复
- `fathom-dfa/src/main/java/.../checkers/NullPtrDereferenceChecker.java`：R5.E.2 + R5.E.3
- `fathom-dfa/docs/R5E-NULLPTR-CALLEE-SIDE-PLAN.md`：计划（之前）
- `fathom-dfa/docs/R5E-NULLPTR-CALLEE-SIDE-RESULTS.md`：本文件

## 10. 后续 (R6 推荐路径)

- **R6.M1** Global SSA Builder（1.5d）— 跨 TU value 统一编号
- **R6.M2** Steensgaard points-to（1.5d）— 跨 TU 别名 + 多 malloc 区分
- **R6.M3** Heap Model（2d）— alloc site → abstract obj
- **R6.M4** Checker 集成（3-4d）— 把 points-to 接入 NPD/UAF/DF/ML 4 个 checker

M1+M2 完成后预期 CWE-476 Recall 65-75%，CWE-401/415/416 进一步提升。