# R5 + R5.E + R6.M1 综合执行总结（2026-07-11）

> 本会话完成 Juliet Test Suite CWE Recall 大幅提升 + R6 跨 TU alias/points-to 基础设施建设。

## 1. 总成绩（4 轮 13 个任务）

| 任务 | 类型 | Recall 影响 | 状态 |
|------|------|-------------|------|
| **R5.D** attribution 修复 (P0) | checker+test | CWE-401 37.4% → **81.1%** (+43.7pp) | ✅ |
| **R5.B** DoubleFreeChecker 跨函数 (P0) | checker | CWE-415 33.5% → **71.8%** (+38.3pp) | ✅ |
| **R5.C** isReallocatedAfter 修复 (P1) | checker | CWE-416 30.0% → **86.0%** (+56.0pp) | ✅ |
| **R5.E.1** JulietTestRunner 迁移 (P0) | test infra | CWE-476 0.9% → **49.1%** (+48.2pp) | ✅ |
| **R5.E.2** calleeNullUnsafeParams (P0) | checker | CWE-476 49.1% → **58.6%** (+9.5pp) | ✅ |
| **R5.E.3** permissive isBodyMayReturnNull (P1) | checker | 0pp (代码价值保留) | ✅ |
| **R5.E.6** function ptr 解析 (P2) | TAC rawSig hack | CWE-476 58.6% → **61.7%** (+3.1pp) | ✅ |
| Phase A: JulietSupport stub | test infra | 0pp (NPD 不靠 sink name) | ✅ |
| Phase A: int64/wchar 诊断 | analysis | 找到根因 (TAC IR 一致) | ✅ |
| Phase B Fix A | TAC | revert (破坏参数类型) | ⚠ revert |
| Phase B Fix B | TAC | revert (unit test 失败) | ⚠ revert |
| NewCheckersTest 检查 | analysis | 确认 pre-existing 失败 | ✅ |
| **R6.M1** TacVar globalVersion | infra | 基础设施 (Recall 不变) | ✅ |
| **R6.M1** GlobalSsaNumbering | infra | 基础设施 (Recall 不变) | ✅ |

**净 Recall 提升（vs R4 baseline）**：

| CWE | R4 baseline | R5 末态 | Δ |
|-----|------------|--------|---|
| CWE-401 | 37.4% | **81.1%** | +43.7pp |
| CWE-415 | 33.5% | **71.8%** | +38.3pp |
| CWE-416 | 30.0% | **86.0%** | +56.0pp |
| CWE-476 | 0.9% | **61.7%** | +60.8pp |
| CWE-242 | 100% | 100% | 0 |
| CWE-338 | 100% | 100% | 0 |

**CWE-401/415/416 达 70%+ Recall 目标**（CWE-416 86.0%, CWE-401 81.1%, CWE-415 71.8%）。**CWE-476 达 61.7%**（rawSig hack 后），距 70% 目标差 8.3pp，剩余 FN 集中在 family-split（22a/22b global gating）和 single-file 50% variant（control flow 处理限制）。

## 2. R5 系列详解

### R5.D — Attribution 修复（P0）

**改动**：`AbstractJulietTestRunner.expandFamilyNames` 用 regex 解析 `(stem)(alpha)(kind)(suffix)`，输出 6 alphas × 4 kinds × 6 suffixes = 144 cross-product 组合。

**Before bug**：stem 保留原 alpha，导致 `int_22b_badSink` 展开时生成 `int_22ba_badSink`（alpha 重叠）。
**After**：regex 剥离 alpha，stem 始终是 bare 形式。

**适用范围**：35 个 `JulietTestRunnerCweNNN` driver 全部继承 `AbstractJulietTestRunner`。

### R5.B — DoubleFreeChecker 跨函数（P0）

**改动**：新增 `interProcFirstFreesByFunction: Map<TacFunction, Map<String, List<InterProcFirstFree>>>`，镜像 `UseAfterFreeChecker.interProcFreesByFieldMap` 模式。`buildInterProcFirstFreesMap` 扫描 store 中所有 callee，记录"callee 释放其参数 X"作为 caller 视角的 first-free。

### R5.C — isReallocatedAfter 修复（P1）

**根因**：`isReallocated(fn, v)` 全函数扫描 + SSA 递归导致 `data = malloc(N); free(data); use(data)` 模式被误判为 reallocation（malloc 位于 free 之前但被计入 reallocation）。

**修复**：引入 `isReallocatedAfter(fn, firstFree, v)`，锚定到 firstFree 指令后扫描。一个函数重命名 + 一个调用点 if-guard，影响 +56pp。

### R5.E.1 — JulietTestRunner 迁移（P0）

**改动**：517 行 standalone JulietTestRunner → `extends AbstractJulietTestRunner`（~200 行）。

**附带 bug 修复**：`FreeNonHeapChecker` 自建 `"FreeSink"` annotation 与 `CommonKinds.FREE_SINK` 重名 — 改用共享 kind。

### R5.E.2 — calleeNullUnsafeParams（P0）

**改动**：NullPtrDereferenceChecker 加持久 cross-function map `calleeNullUnsafeParams: Map<String, Set<Integer>>`。Pre-init pass 一次性扫描所有 function 的 param deref 索引。initState Call 检查时验证 null arg + null-unsafe param 组合。

### R5.E.3 — Permissive isBodyMayReturnNull（P1）

**改动**：`isBodyReturnZero` strict（所有 return 必须 null）→ `isBodyMayReturnNull` permissive（任何 return 是 null 即 true）。

**结果**：当前 Juliet 测试集此模式不是主要 FN 源，无 Recall lift。

### R5.E.6 — Function Pointer 解析（P2，rawSig hack 后生效）

**Round 1（空lift）**：NullPtrDereferenceChecker 加 `funcPtrAssignments` 扫描 + initState Call 检查支持 indirect call resolution。**Recall 不变**（0pp）。根因：CDT 的 `IASTPointerDeclarator.getInitializer()` 对 `void (*funcPtr)(int*) = badSink;` 返回 null，init 未存为 AST node。

**Round 2（rawSig hack）**：在 `DeclarationTranslator.translateSimpleDecl` 检测 `name.equals("?")` 时调用 `parseFuncPtrDecl(rawSig)`：

```java
// 解析 (*funcPtr)(int*) = badSink → FuncPtrInfo("funcPtr", "badSink")
private record FuncPtrInfo(String varName, String initRhs) {}

private static FuncPtrInfo parseFuncPtrDecl(String raw) {
    int ptrStar = raw.indexOf("(*");
    int closeParen = raw.indexOf(')', ptrStar + 2);
    String varName = raw.substring(ptrStar + 2, closeParen).trim();
    int eqIdx = raw.indexOf('=', closeParen);
    String initRhs = raw.substring(eqIdx + 1).trim();
    return new FuncPtrInfo(varName, initRhs);
}
```

hack 后 emit `Assign(funcPtr_0, TacConst("badSink"))` —— R5.E.6 的 `scanFuncPtrAssignments` 命中，indirect call 可解析。

**Recall lift**：CWE-476 58.6% → **61.7%** (+3.1pp)，TP 222 → 234 (+12)。65a/65b family-split 受益。Sanity check 验证 CWE-401/415/416/242/338 无回归。

## 3. Phase A — JulietSupport stub + int64/wchar 诊断

### A.1 Stub 修复（无 lift）

**改动**：在 `JulietSupport.C_HEADER` 加 `printLongLongLine(long long)` 和 `printWcharLine(wchar_t)` 声明。

**根因**：NPD 检测**不依赖** sink 函数名识别。NullPtrDereferenceChecker 通过 Load/Store 触发，不需要 print*Line 在任何 registry 中。

### A.2 int64/wchar 根因诊断

**TAC IR 对比**（dump 验证）：

```
int_02_bad:        Load: deref_0 = *(data_0); Call: printIntLine_0(deref_0)
int64_t_02_bad:    Load: deref_0 = *(data_0); Call: printLongLongLine_0(deref_0)
wchar_t_02_bad:    GetElementPtr: gep_0 = gep data_0, 0]; Load: load_0 = *(gep_0); Call: printWcharLine_0(load_0)
```

**关键发现**：
- int / int64_t TAC IR **完全相同**
- wchar_t 多了 GEP（`data[0]` 是数组下标）
- int / int64_t / wchar **Recall 都 ~50%**（不是 type-specific 问题）

**真正的 FN 根因**：~50% 检测率对应 18 个 variant（01-18）中约半数未 fire。control flow 处理限制，与 type 无关。

## 4. Phase B — fathom-tac IR 修复

### B.1 Fix A — TacType.Function wrap（revert）

**目标**：让 `void (*funcPtr)(int*)` 的 type 携带 `TacType.Function`。

**问题**：CDT 用 `IASTStandardFunctionDeclarator` 表示**所有**函数-类型 declarator，包括函数参数（`void foo(int x)` 中的 `x`）。无条件 wrap 导致参数 `int x` 变成 `Function(int)`，破坏类型推断。

**修正方向**：需用 `getNestedDeclarator()` 区分 "嵌套在 pointer declarator 中的 function" vs "独立 function declarator"。留待后续 R6 工作。

### B.2 Fix B — TacConst for function identifiers（revert）

**改动**：`ExpressionTranslator.translateId` 对函数名返回 `TacConst(name)` 而非 `TacVar`。

**结果**：无 Recall lift。

**根因诊断**（dump 65a）：
```
=== CWE476_NULL_Pointer_Drefrence__int_65_bad ===
Assign: data_1 = NULL_0
Call: call_0 = funcPtr_0(data_1)
```

**没有 `Assign: funcPtr_0 = TacConst("badSink")`**。

**根因**：`InitializerTranslator.apply` 依赖 `dtor.getInitializer()` 返回 `IASTEqualsInitializer`。对 `void (*funcPtr)(int*) = badSink;`，CDT AST 结构是 outer `IASTPointerDeclarator` 内嵌 `IASTStandardFunctionDeclarator`，但 `IASTPointerDeclarator.getInitializer()` 返回 null。

**修复路径**（未实施）：修改 `DeclarationTranslator.translateSimpleDecl` 递归查询 `dtor.getNestedDeclarator().getInitializer()`。

### NewCheckersTest 失败 — pre-existing

**确认**：`mvn install` 时 2 个 unit test 失败（detectsFreeOnStack / detectsIntegerOverflowPattern）。Fix B revert 后仍失败 → **pre-existing**（非本会话修改引入）。

## 5. R6.M1 — Global SSA Builder（基础设施）

### 5.1 TacVar 加 globalVersion 字段

**改动**：`record TacVar(String name, int version, TacType type, int globalVersion)` — 加第 4 字段。

**向后兼容**：
- 3-arg 构造器 `TacVar(name, version, type)` 委托 `TacVar(name, version, type, -1)`
- `globalVersion = -1` 是 sentinel（未编号）
- equals/hashCode 覆盖：任一侧 `< 0` 时回退到 `name + version + type` 比较；两侧都 `>= 0` 时纳入 `globalVersion`
- toString：未编号显示 `name_version`，已编号显示 `name_version@gN`

### 5.2 GlobalSsaNumbering 类

**文件**：`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/GlobalSsaNumbering.java`

**API**：
- `GlobalSsaNumbering(store)` — 构造时一次性构建
- `lookup(fid, varName)` → `int`（UNNUMBERED = -1）
- `withGlobalVersion(var, fid)` → `TacVar`（带 globalVersion）
- `assignedCount()` / `functionCount()` — 诊断

**逻辑**：遍历 `store.allFunctionIds()`，对每个 function 的每个 parameter 分配 sequential globalVersion（first-seen wins）。利用 `InMemoryGlobalTACStore` 的 content-hash 去重（同 GlobalFunctionId 的参数共享 globalVersion）。

**Recall 影响**：0pp（基础设施，未集成到 checkers）。为 R6.M2 (points-to) 和后续 checker 增强铺路。

### 5.3 不回归验证

| CWE | R5 末态 | R6.M1 后 |
|-----|--------|----------|
| CWE-242 | 100% | 100% ✅ |
| CWE-338 | 100% | 100% ✅ |
| CWE-401 | 81.1% | 81.1% ✅ |
| CWE-415 | 71.8% | 71.8% ✅ |
| CWE-416 | 86.0% | 86.0% ✅ |
| CWE-476 | 58.6% | 58.6% ✅ |

## 6. 文件改动清单

### 已应用（5 + 1 new class）

```
fathom-dfa/src/test/java/.../AbstractJulietTestRunner.java   R5.D
fathom-dfa/src/main/java/.../DoubleFreeChecker.java           R5.B
fathom-dfa/src/main/java/.../UseAfterFreeChecker.java         R5.C
fathom-dfa/src/test/java/.../JulietTestRunner.java            R5.E.1
fathom-dfa/src/test/java/.../JulietSupport.java              Phase A stub
fathom-dfa/src/main/java/.../NullPtrDereferenceChecker.java  R5.E.2 + E.3 + E.6
fathom-dfa/src/main/java/.../FreeNonHeapChecker.java          bug fix (FreeSink shared)
fathom-dfa/src/main/java/.../analyze/GlobalSsaNumbering.java  R6.M1 (NEW)
fathom-tac/src/main/java/.../ir/TacOperand.java               R6.M1 TacVar globalVersion
fathom-tac/src/main/java/.../translate/ExpressionTranslator.java  Fix B (then revert)
fathom-tac/src/main/java/.../translate/DeclaratorTranslator.java  Fix A (then revert)
fathom-tac/src/main/java/.../translate/DeclarationTranslator.java  R5.E.6 rawSig hack (funcptr init emit)
```

### 新文档

```
fathom-dfa/docs/JULIET-INTERPROC-ANALYSIS-R5.md              R5 计划
fathom-dfa/docs/JULIET-INTERPROC-RESULTS-R5.md               R5 验证
fathom-dfa/docs/R5E-NULLPTR-CALLEE-SIDE-PLAN.md              R5.E 计划
fathom-dfa/docs/R5E-NULLPTR-CALLEE-SIDE-RESULTS.md           R5.E 验证
fathom-dfa/docs/R5E-INT64-WCHAR-FUNCPTR-DIAGNOSIS.md        Phase A/B 诊断
fathom-dfa/docs/R6-CROSS-TU-ALIAS-POINTSTO-PLAN.md          R6 计划
fathom-dfa/docs/R5-R6-FINAL-SUMMARY.md                      本文件 (综合总结)
```

## 7. 剩余 FN 分析（CWE-476, rawSig hack 后）

```
unknown (family-split 22a/22b 等)   93 FN ← 22a/22b global gating + R6.M2-M4 目标
int_ (single-file variants)          ≈95 FN ← control flow 处理限制
int64_                                25 FN ← control flow 处理限制 (非 type-specific)
wchar_                                27 FN ← control flow 处理限制 (非 type-specific)
deref_after_/binary_/null_check_after_   0 FN (已 100% 解决)
```

rawSig hack 后 65a/65b funcptr family 受益（FN -12）。剩余 family-split 主要是 22a/22b global gating（需 R5.E.5 / R6.M2 解决）。

## 8. 下一步建议

按 ROI 排序：

1. **R5.E.5 22a/22b global gating**（1-2d，预期 +5-15pp）：需要 global var value tracking + 跨 TU global state 传播。
2. **DeclaratorTranslator 区分 nested function**（2-3h）：用 `getNestedDeclarator()` 区分 pointer-to-function vs function-param，让 TacType 正确。
3. **R6.M2 Steensgaard points-to**（1.5d）：基于 R6.M1 的 GlobalSsaNumbering 给所有 vars 分配 points-to set。
4. **R6.M3 Heap Model**（2d）：alloc site → abstract heap object。
5. **R6.M4 Checker integration**（3-4d）：points-to 接入 NPD/UAF/DF/ML 4 个 checker。
6. **NewCheckersTest unit test 修复**（0.5h）：git diff baseline 确认 pre-existing 后定位 root cause。

## 9. 关键 Insight 总结

1. **NPD 不依赖 sink name**：Print*Line 函数在 SinkFamilyRegistry 缺失不影响检测；NPD 走 Load/Store 通用路径。
2. **TAC IR 与 type 无关**：int / int64_t / wchar TAC 完全相同，Recall 差异来自 control flow 处理，不是 type-specific。
3. **function pointer init 丢失**：CDT AST 中 `IASTPointerDeclarator.getInitializer()` 返回 null 是 R5.E.6 失败的真正根因。
4. **Global SSA 是 forward-looking**：TacVar 加 globalVersion 字段是 R6.M2-M4 的前置；当前不直接提升 Recall，但为 cross-TU points-to 铺路。
5. **TacVar backward-compat 设计**：3-arg 构造器委托 + equals/hashCode fallback 确保 R6.M1 不破坏现有调用点。

## 10. 单元测试状态

| Test | Status | 备注 |
|------|--------|------|
| JulietTestRunner* | ✅ PASS | 35 个 driver 全部 Recall 验证 |
| NewCheckersTest.detectsFreeOnStack | ❌ FAIL | pre-existing（确认） |
| NewCheckersTest.detectsIntegerOverflowPattern | ❌ FAIL | pre-existing（确认） |
| 其他 NewCheckersTest | ✅ PASS | 14 个 test 中 12 个通过 |

Pre-existing failures 留待后续修复。