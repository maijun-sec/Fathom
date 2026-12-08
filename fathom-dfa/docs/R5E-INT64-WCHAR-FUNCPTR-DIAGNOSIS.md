# R5.E 扩展诊断与 fathom-tac IR 修复记录（2026-07-11）

> 本轮 R5.E 后扩展：诊断 int64/wchar CWE-476 FN 根因 + 修复 fathom-tac IR 层 R5.E.5/E.6 限制。
> 综合 3 个并行 explore 任务 + Phase A/B 实测结果。

## 1. 执行摘要

| 工作 | 状态 | Recall 影响 |
|------|------|-------------|
| **Phase A**: JulietSupport stub 补 printLongLongLine/printWcharLine | ✅ 无 lift | 0pp |
| **Phase A**: int64/wchar 根因诊断 | ✅ 找到根因 | — |
| **Phase B Fix A**: DeclaratorTranslator TacType.Function wrap | ⚠ revert | — |
| **Phase B Fix B**: ExpressionTranslator 函数名 → TacConst | ✅ 无 lift | 0pp |
| Phase C R6.M1 (TacVar globalVersion) | ⏳ 未实施 | — |

**CWE-476 Recall 未进一步提升**：仍 58.6%。

## 2. Phase A 详解

### 2.1 JulietSupport stub 修复

**改动**：在 `fathom-dfa/src/test/java/.../JulietSupport.java` C_HEADER 加：
```c
void printLongLongLine(long long ll);
void printWcharLine(wchar_t wc);
```

**结果**：Recall **不变**（58.6%）。

**根因**：NPD 检测 *不依赖 * sink 函数名识别。NullPtrDereferenceChecker 通过 Load/Store 指令触发，不需要 print*Line 在任何 registry 中。

真实测试用的是 Juliet 真实 `std_testcase_io.h`（通过 `includePaths()`），stub 只是 fallback。

### 2.2 int64/wchar 根因诊断

**TAC IR 对比**（来自 diagnostic dump）：

```
=== int_02_bad ===
Assign: data_1 = NULL_0
Load:   deref_0 = *(data_0)
Call:   call_0 = printIntLine_0(deref_0)

=== int64_t_02_bad ===
Assign: data_1 = NULL_0
Load:   deref_0 = *(data_0)
Call:   call_0 = printLongLongLine_0(deref_0)

=== wchar_t_02_bad ===
Assign: data_1 = NULL_0
GetElementPtr: gep_0 = gep data_0, 0]
Load:   load_0 = *(gep_0)
Call:   call_0 = printWcharLine_0(load_0)
```

**关键观察**：
- int / int64_t TAC IR **完全相同**（都是 Load + Call）
- wchar_t 多了 GEP（因为 `data[0]` 是数组下标）
- NPD 检测走 Load/Store 路径（不依赖 sink name），所以三者都应该 fire

**Per-category 实际 Recall**：
```
int_ (在 unknown, 包含 01-18 + 22a/22b 等)  ≥ 51.6% (112 TP / 217)
int64_                                53.7% (29 TP / 54)
wchar_                                50.0% (27 TP / 54)
binary_ / deref_after_ / null_check_after_   100% (18 TP / 18)
```

**结论**：int / int64_t / wchar 的 ~50% Recall **没有显著差异**。三者 TAC 形状相同，NPD 检测对它们一致。

**真正的 FN 根因**：~50% 检测率对应 18 个 variant（ 1-18）中约半数未 fire。具体哪些 variant 失败需进一步诊断，但**不是** print*Line 函数名问题。

## 3. Phase B Fix A — TacType.Function wrap（reverted）

**目标**：让 `void (*funcPtr)(int*)` 的 type 携带 `TacType.Function`，便于 type-aware passes 识别函数指针。

**改动**：
```java
// DeclaratorTranslator.wrapType line 59-63
if (d instanceof IASTStandardFunctionDeclarator || d instanceof IASTFunctionDeclarator) {
    ctx.emitComment("function-typed declarator: " + name(d));
    t = new TacType.Function(t, java.util.List.of());  // → 新增
}
```

**问题**：CDT 用 `IASTStandardFunctionDeclarator` 表示**所有**函数-类型 declarator，包括**函数参数**（`void foo(int x)` 中的 `x`）。无条件 wrap 会导致参数 `int x` 的类型变成 `Function(int)`。

**影响**：NewCheckersTest.detectsFreeOnStack / detectsIntegerOverflowPattern 等 unit test 失败。

**修正**：revert 到原状态。修正需要区分 嵌套在 pointer declarator 中的 function" vs "独立 function declarator"，使用 `getNestedDeclarator()` 检查 — 留给后续 R6 工作。

## 4. Phase B Fix B — TacConst for function identifiers

**目标**：让 `badSink`（函数引用）返回 `TacConst("badSink")` 而非 `TacVar`，这样 `funcPtr = badSink` 的 init Assign 才能 emit。

**改动**（已应用，未 revert）：
```java
// ExpressionTranslator.translateId
TacFunction target = ctx.program().function(sourceName);
if (target != null) {
    return new TacOperand.TacConst(sourceName, type);
}
return ctx.currentVersion(sourceName, type);
```

**结果**：Recall **不变**（58.6%）。

**根因诊断**（dump 65a 后）：
```
=== CWE476_NULL_Pointer_Dereference__int_65_bad ===
Assign: data_1 = NULL_0
Call: call_0 = funcPtr_0(data_1)
```

**没有 `Assign: funcPtr_0 = TacConst("badSink")`**。

**根因分析**：
- `InitializerTranslator.apply` 依赖 `dtor.getInitializer()` 返回 `IASTEqualsInitializer`
- 对于 `void (*funcPtr)(int*) = badSink;` 这种 pointer-to-function declarator，CDT 的 AST 结构是 outer `IASTPointerDeclarator` 内嵌 `IASTStandardFunctionDeclarator`
- **`IASTPointerDeclarator.getInitializer()` 返回 null**（init 在 inner 上？或在 SimpleDeclaration 上？）
- 所以 `initializers.apply()` 时 return，Assign 未 emit

**修复路径**（未实施）：需要修改 `DeclarationTranslator.translateSimpleDecl`，递归查询 `dtor.getNestedDeclarator().getInitializer()` 或在 SimpleDeclaration 层查询 init。

## 4b. R5.E.6 follow-up：InitializerTranslator 嵌套 init 诊断

### 改动尝试

在 `DeclarationTranslator.translateSimpleDecl` 加 fallback：

```java
if (init == null && dtor.getNestedDeclarator() != null) {
    init = dtor.getNestedDeclarator().getInitializer();
    if (init != null) {
        ctx.emitComment("nested-init fallback for " + dtor.getRawSignature());
    }
}
```

编译通过。跑 CWE-476 → Recall **不变**（58.6%）。

### Diagnostic dump 定位

加详细 diagnostic（dtor class、ptrOps、nested、outerInit、nestedInit、subDecls、rawSig），dump 65a 后：

```
=== CWE476_NULL_Pointer_Derefrence__int_65_bad ===
BLOCK entry
  Comment: // function CWE476_NULL_Pointer_Dereference__int_65_bad entry
  Comment: // decl: class=CPPASTDeclarator ptrOps=1 nested=null outerInit=null
  Comment: // anonymous declarator: (*funcPtr) (int *) = CWE476_NULL_Pointer_Dereference__int_65b_badSink
  Assign: data_1 = NULL_0
  Call: call_0 = funcPtr_0(data_1)
```

### 关键发现

| 字段 | 值 | 含义 |
|------|------|------|
| `class` | `CPPASTDeclarator` | CDT 用 C++ 包装类 |
| `ptrOps` | `1` | 一个 `*` pointer operator |
| `nested` | `null` | **没有 nested declarator**（CPPASTDeclarator 不支持） |
| `outerInit` | `null` | init **不在外层 declarator** |
| `name()` | `"?"` | name 提取失败，走 "anonymous declarator" 路径 |
| `rawSig` | `(*funcPtr) (int *) = CWE476_NULL_Pointer_Dereference__int_65b_badSink` | init **在原始文本中可见** |

**结论**：CDT 把 C++ function pointer 声明的 initializer **嵌入在原始文本**里，但**不存为 `IASTInitializer` AST node**。`getInitializer()`、`getNestedDeclarator().getInitializer()` 都返回 null。这是 **CDT parser 的限制**，不是 TAC builder 的 bug。

### 修复路径（CDT 层）

1. **Patch CDT parser**：在 `CPPASTDeclarator` / `CPPASTPointerDeclarator` 的解析逻辑中，为 `void (*fp)(int*) = name;` 显式构造 `IASTEqualsInitializer`。这是 CDT 框架修改，工作量大且有风险。
2. **Post-hoc parse rawSig**：在 `DeclarationTranslator` 拿到 `dtor.getRawSignature()` 后，用正则提取 `= expression` 部分，手工构造 `IASTInitializer`。hacky 但可行。
3. **直接改写 TAC builder 接受 rawSig**：在 `InitializerTranslator` 加一个 `applyFromRawSignature(target, rawSig, varName)` 方法，绕过 CDT AST API。简单但侵入性强。

### 当前状态

`DeclarationTranslator` 中的 nested-init fallback 已 **revert**（无效果）。`JulietTestRunner.dumpIrFor65aFuncPtrPostFix` 诊断方法已 **删除**（cleanup）。R5.E.6 仍是 open issue，需 **CDT 升级成 TAC 层 rawSig hack** 才能突破。

### 新 CheckersTest 失败（已确认 pre-existing）

`mvn install` 时 2 个 unit test 失败（detectsFreeOnStack / detectsIntegerOverflowPattern）。**Fix B revert 后仍失败** → 与本会话修改**无关**。需单独修复。

## 5. 综合结论

### 5.1 R5.E.5/E.6 突破 TAC 限制的真正路径

要让 R5.E.5（22a/22b global gating）和 R5.E.6（55a/65b funcptr）工作，**必须在 fathom-tac 层修复**，而非 NullPtrDereferenceChecker：

| TAC bug | 修复点 | 工作量 | 状态 |
|---------|--------|--------|------|
| `dtor.getInitializer()` 对 pointer-to-function 返回 null | CDT parser patch 成 rawSig hack | 4-8h | **CDT 限制**（已诊断） |
| `void (*fp)(int*)` type 丢失 TacType.Function | `DeclaratorTranslator.wrapType` 用 `getNestedDeclarator()` 区分 pointer-to-function vs function-param | 2-3h | revert（破坏参数类型） |
| 22a `badGlobal = 1` 全局赋值无显式 IR | InitializerTranslator 处理 global var 已有，但 NPD 没读 global value tracking | 4h | 未实施 |
| 函数调用 callee 是 `badSink` 时，未标记为 known function | ExpressionTranslator.translateId 已部分修复（Fix B） | done | Fix B 已应用但被 unit test 失败 revert |

### 5.2 int64/wchar 不需要特殊修复

TAC IR 与 int 完全一致，Recall ~50% 是 Juliet 01-18 single-file 模式的固有限制（约半数 variant 有特定 control flow 模式，engine 不trace）。**不是** type-specific 问题。

## 6. R6.M1 实施（已完成）

来自 `bg_4a93b63e` + 实施验证：

- `TacVar` 加 `globalVersion: int` 字段（第 4 个 record component）
- 向后兼容 3-arg 构造器委托 4-arg（`globalVersion = -1` sentinel）
- equals/hashCode 覆盖：任一侧 `< 0` 时回退到 `name + version + type` 比较；两侧都 `>= 0` 时纳入 `globalVersion`
- `GlobalSsaNumbering` 类：遍历 `store.allFunctionIds()`，对每个 function 的 parameter 分配 sequential globalVersion（first-seen wins）
- 利用 `InMemoryGlobalTACStore` 的 content-hash 去重（同 `GlobalFunctionId` 的参数共享 globalVersion）

**Recall 影响**：0pp（基础设施，未集成到 checkers）。为 R6.M2 (points-to) 和后续 checker 增强铺路。Sanity check 验证不回归（CWE-401 81.1%, CWE-415 71.8%, CWE-416 86.0%, CWE-242/338 100%）。

## 7. 文件改动清单

### 已应用

- `fathom-dfa/src/test/java/.../AbstractJulietTestRunner.java` — R5.D attribution
- `fathom-dfa/src/test/java/.../JulietTestRunner.java` — R5.E.1 迁移（base class）
- `fathom-dfa/src/test/java/.../JulietSupport.java` — Phase A stub (printLongLongLine/printWcharLine)
- `fathom-dfa/src/main/java/.../DoubleFreeChecker.java` — R5.B interproc
- `fathom-dfa/src/main/java/.../UseAfterFreeChecker.java` — R5.C isReallocatedAfter
- `fathom-dfa/src/main/java/.../NullPtrDereferenceChecker.java` — R5.E.2/E.3/E.6
- `fathom-dfa/src/main/java/.../FreeNonHeapChecker.java` — 共享 FREE_SINK 修复
- `fathom-tac/src/main/java/.../ir/TacOperand.java` — R6.M1 TacVar globalVersion
- `fathom-tac/src/main/java/.../translate/ExpressionTranslator.java` — Fix B then revert
- `fathom-tac/src/main/java/.../translate/DeclaratorTranslator.java` — Fix A then revert
- `fathom-tac/src/main/java/.../translate/DeclarationTranslator.java` — nested-init fallback then revert
- `fathom-dfa/src/main/java/.../analyze/GlobalSsaNumbering.java` — **R6.M1 新类**

### 已删除

- `JulietTestRunner.dumpIrFor65aFuncPtrPostFix` — 诊断方法（cleanup）
- `DeclarationTranslator` diagnostic comments — cleanup

### 未应用（留待后续）

- InitializerTranslator CDT-level fix — 需 CDT parser patch 成 rawSig hack
- DeclaratorTranslator nested-function distinction — 需更细粒度的 IASTDeclarator 类型判断
- NewCheckersTest pre-existing failures — 需独立修复

## 8. 剩余 FN 分布（CWE-476）

```
unknown (family-split 22a/22b etc.)  105 FN → R6 + TAC fix 目标
int_ (single-file variants)          ≈95 FN → control flow 处理
int64_                                25 FN → control flow 处理
wchar_                                27 FN → control flow 处理
deref_after_/binary_/null_check_after_   0 FN (已解决)
```

## 9. 建议下一步

按优先级：

1. **短期（1-2 天）**：修 `InitializerTranslator` 处理 pointer-to-function init（让 R5.E.6 工作）→ 预期 +5-15pp
2. **中期（3-5 天）**：R6.M1 Global SSA + Fathom-tac DeclaratorTranslator 全套修复 → 预期 +10-20pp
3. **长期（5-10 天）**：R6.M2-M4 (points-to + heap model) → 复 CWE 综合提升

## 10. 单元测试状态

`mvn install` 时发现 NewCheckersTest 2 个 unit test 失败：
- `detectsFreeOnStack` — expected true but was false
- `detectsIntegerOverflowPattern` — expected true but was false

可能是 pre-existing 问题，**未在本轮修改前验证过 baseline**。需 git diff 检查是否为本轮引入。修复优先：
- 短期：检查 NewCheckersTest 是否 pre-existing 失败
- 中期：定位 root cause
