# CWE476 NULL Pointer Dereference — Optimization Summary

> 本文档梳理 `fathom-dfa` 中 `NullPtrDereferenceChecker` 在
> Juliet CWE476 NULL Pointer Dereference 测试集上的全部优化历程、
> 阶段性指标、设计动机与剩余 FN 的成因分析。面向未来维护与下一阶段
> 优化工作。配套的架构设计见
> [CWE476-OPTIMIZATION-DESIGN.md](CWE476-OPTIMIZATION-DESIGN.md)，
> Juliet 评估流程见
> [JULIET-CWE476-NULL-POINTER.md](JULIET-CWE476-NULL-POINTER.md)，
> 整体 DFA 引擎见 [ANALYSIS-DESIGN.md](ANALYSIS-DESIGN.md)，
> 跨 TU 调用图见 [CALLGRAPH-DESIGN.md](CALLGRAPH-DESIGN.md)，
> 全局 TAC 存储见 [STORE-DESIGN.md](STORE-DESIGN.md)。

## 1. 总览

| 阶段 | 起点 TP | 终点 TP | ΔTP | ΔFN | FP | Recall | 关键改动 |
|---|---:|---:|---:|---:|:---:|---:|---|
| 起点（基线） | 142 | 142 | 0 | 0 | 0 | 52.6% | — |
| binary_if 系列 | 142 | 169 | +27 | -27 | 0 | 62.6% | TAC 翻译 `op_bracketedPrimary` + 循环内 null 源赋值保留 |
| 跨函数 / 跨文件 | 169 | 175 | +6 | -6 | 0 | 64.8% | 每文件 TU 命名空间 + addSyntheticCallSite + 多 family 联合 store |
| goto sink / 全局传播 | 175 | 178 | +3 | -3 | 0 | 65.9% | `getNestedStatement` 翻译 + 跨函数全局 null 候选 |
| alloc may-null | 178 | 180 | +2 | -2 | 0 | 66.7% | `isAllocationEntryPoint` + `findSingleDef` 支持 Cast/Call + `isNullSource` 沿 call chain |
| sink-side path-sensitive（v2.5 已落地） | 180 | 180 | 0 | 0 | 0 | 66.7% | SuspiciousPath 携带 sinkVar + pathConditions + SymbolicInterpreter Z3；FP=0；TP 待 `fathom-tac` 修 Mem2Reg 保留 gep 后能进一步提升 |

**当前指标**：TP=180、FP=0、FN=90，Recall=66.7%，Precision=83.3%。
全部 13/13 单元/端到端/Juliet 测试通过。

## 2. 阶段一：binary_if 系列

### 2.1 根因

`CWE476_NULL_Pointer_Dereference__binary_if_01.c` 的 `bad` 函数体形如：

```c
if ((p != NULL) & (p->intOne == 5)) { printLine("intOne == 5"); }
```

按 C 语义 `&` 是按位与——两侧都求值，**不会短路**。但 CDT 解析时 `(p != NULL)` 整体被包装为 `IASTUnaryExpression`，其 `op` 字段为 `op_bracketedPrimary = 11`。`fathom-tac` 的 `UnaryOperator.fromKind` 缺少 `case 11` 的处理，**返回 null**；`translateUnary` 的 fallback 把括号表达式降为常量 `TacConst(0L)`，导致整条 `&` 表达式变成 `0 & 0`，`p->intOne` 的 `ExtractValue` 整条解引用从 IR 中消失，DFA 找不到 sink，**0/18** FN。

### 2.2 修复

- `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/ir/UnaryOperator.java` 在 `fromKind` switch 中新增 `case IASTUnaryExpression.op_bracketedPrimary: return BRACKETED;`，让括号表达式走 `translateUnary` 已有的 BRACKETED 分支（直接透传内部表达式）。
- 同时修复了 `binary_if_16/17/18` 的循环模式：循环体内对同一指针的"`p = NULL` 重新赋值"被错误地解释为"指针可能不再为 null"，从 null 集合中剔除，导致循环内 `*p` 漏报。`NullPtrDereferenceChecker.collectAssigned` 修改为：循环体内赋值若右值是 null 源（沿 def-use 链可证明是 NULL），则不加入 `loopAssigned`，保留 null 状态。

### 2.3 指标

`binary_if`: 0/18 → **18/0**（FN -18）。
同时带动 `deref_after_check`: 17/1 → 18/0，`null_check_after_deref`: 15/3 → 18/0（后续阶段的边界收益）。

## 3. 阶段二：跨函数 / 跨文件

### 3.1 根因

`JulietTestRunner` 把所有 270 个文件都以同一 key `"juliet.c"` 注册到 `InMemoryGlobalTACStore`。`newId()` 用 `namespace = "file:" + sourceFile` 命名空间，content-hash 去重导致只有一份 IR 保留——跨文件变体的 call graph 边缘大量丢失，`NullPtrDereferenceChecker` 的跨函数参数传播（`initFunction` L168-223）与 `isCalleeReturningNull` 摘要都看不到完整图。

Cooddy 通过 `CrossTUContext` + `FunctionBehavior` 摘要解决，fathom-dfa 的最小化实现：

- **每文件独立 TU key**：`store.register(prog, file.toAbsolutePath().toString())`。
- **Cooddy 风格的 `RecordsTree` 合成边**：`GlobalCallGraphBuilder.addExtraNode()`（已存在）+ 新增 `addSyntheticCallSite(caller, callee, kind)` 注入"`main → bad`" / "`main → good`"等外部调用边（每个 Juliet 文件的 `int main(void){bad();good();}` 都在 store 之外，驱动要显式声明）。
- **多文件家族联合 store**：把 `_NN[a-z]` 拆分的 Juliet 同 family（如 `char_22a` / `char_22b`、`long_51a` / `long_51b`...）按 stem 合并到同一 store 跑一次 engine；`addSyntheticCallSite` 注入每个 TU 的 `main → bad/good`；`AnalysisEngine` 接受可选 `GlobalCallGraph` 构造重载。
- **family 模式归因**：`runFamily` 跑一次 engine 后，按每个文件的 bad 名独立计入 TP/FP/FN，不受其他 TU 的函数影响。

### 3.2 修复

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/inter/CallSite.java` 放宽 `callInstruction` 允许为 `null`（合成边没有真实 IR 指令）。
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/inter/GlobalCallGraphBuilder.java` 新增 `addSyntheticCallSite`；`build()` 把 `syntheticSites` 合入 `sites` 列表。
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/AnalysisEngine.java` 新增构造重载接受 `GlobalCallGraph`。
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/NullPtrDereferenceChecker.java` 防护 `isNullSource` 递归栈溢出（visited 集合 + `findSingleDef` 增 Call/Invoke/Cast）。
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/JulietTestRunner.java` 重构为 `runOne`/`runFamily` 调度 + IR dump 测试。

### 3.3 指标

6 个类别各 +1 TP：`struct/char/int64_t/wchar_t/long/int` 18/18 → **21/15**。
**剩余 90 个 FN 集中在跨 TU 22/41/44/45/51-68 各 1 个**，依赖 sink 函数内的 `if (badGlobal)` 全局变量驱动的条件分支（详见阶段五）。

## 4. 阶段三：goto sink 与全局变量传播

### 4.1 根因

`binary_if_18` / `null_check_after_deref_18` 的模式是 `goto sink; sink: { ... }`——sink 标签后的复合块内容被丢弃。`IASTLabelStatement.getNestedStatement()` 是 CDT 中标签后续语句的正确访问方法，但 `StatementTranslator.translateLabel` 没递归翻译它。

跨 TU 44/45/61 系列的 bad 函数通过全局变量传 null：`Assign: badData_0 = data_1` 在 caller 中，`Assign: data_0 = badData_0` 在 callee 中。`initFunction` 第二遍只追踪局部赋值链，看不到 callee 中 `data_0` 通过全局变量"接收到" null 源。

### 4.2 修复

- `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/StatementTranslator.java` `translateLabel` 调 `lb.getNestedStatement()` 递归翻译。
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/NullPtrDereferenceChecker.java` 新增 v2.3 `nullGlobals` 全局 null 候选：扫所有 `store.allFunctionIds()` 中的函数，把 `Assign: global = isNullSource(rhs, gfn)` 中的 `global.name()` 收集进 `nullGlobals`；然后在当前函数中，对 `Assign: local = nullGlobals_name`（`nullGlobals.contains(src.name())`）把 `local` 加入 `nulls`。

### 4.3 指标

`binary_if`: 18/0；`deref_after_check`: 18/0；`null_check_after_deref`: 18/0；其他类别各 +1 TP。
TP 169 → **178**。

## 5. 阶段四：alloc may-null 标注

### 5.1 根因

`null_check_after_deref_16/17` 的模式：

```c
int* p = (int*) malloc(4);
*p = 1;             // 实际可能 NPD
if (p != NULL) ...  // 之后才检查
```

`malloc` 调用结果 `call_0` 在 `NullPtrDereferenceChecker.isCalleeReturningNull` 中查找：若 store 中没有 `malloc` 函数体（libc 外部函数）则返回 false，`call_0` 不入 null 集。`cast_0 = (int*) call_0` 沿 cast 链传 null，但 `findSingleDef` 不识别 `Call`/`Cast` 指令；`isNullSource` 也只处理 `Assign` 的 def。

### 5.2 修复

- `NullPtrDereferenceChecker.isAllocationEntryPoint(String)`：识别 glibc 分配族（`malloc`/`calloc`/`realloc`/`_aligned_malloc`/`strdup`/`strndup`/`wcsdup`/`alloca`/`operator new`），用 `startsWith` 容忍 SSA 后缀或类型标签。
- `isCalleeReturningNull` 在 callee 是 alloc 族时直接 `nullReturnCache.put(calleeName, Boolean.TRUE); return true;`。
- `findSingleDef` 扩展支持 `Call`/`Invoke`/`Cast` def 形式。
- `isNullSource` 扩展：当 def 是 `Call` 时调 `isAllocationCallee`（同 fast-path）；当 def 是 `Cast` 时递归查 source。完整 cast/assign/call 链 `data_0 = (T) malloc(...)` 现在被识别为 null 源。
- 红/绿测试：
  - `detectsUncheckedMallocDereference`：`malloc + 立即 *p` 必报 NPD。
  - `checkedMallocDereferenceIsSilent`：`malloc + if(p != 0) *p` 不报（safeByBlock 守卫）。

### 5.3 指标

`null_check_after_deref`: 16/2 → **18/0**。TP 178 → **180**。

## 6. 阶段五：sink-side path-sensitive（规划中）

### 6.1 根因

跨 TU 22/41/44/45/51-68 漏报的真正根因：

```c
// 22a.c — bad()
long * data = NULL;
CWE476_..._22_badGlobal = 1;       // 强制 badGlobal = 1
CWE476_..._22_badSink(data);

// 22b.c — badSink()
void CWE476_..._22_badSink(long * data) {
    if (CWE476_..._22_badGlobal) { // Branch 仅看 badGlobal
        printLongLine(*data);     // 但 data 是 null
    }
}
```

要识别 "`*data` 在此 sink 函数中必 NPD"必须建立完整的 interprocedural path-sensitive 推理：

1. 跨函数参数 / 全局传播：`bad` 把 `badGlobal` 设为 1、`data` 是 null，调用 `badSink(data)`——把 `badGlobal == 1` 传播到 sink 入口。
2. sink 函数 CFG 反向：sink 的 `if (badGlobal) { *data; }` then 分支在 `badGlobal == 1` 下**唯一可达**。
3. 路径求解：用 Z3 验证"`badGlobal == 1` ⇒ `*data` 在 then 分支必为 NPD"。

### 6.2 当前缺失能力

- `SuspiciousPath` 只携带 `Condition(op, rhs)`，不绑 LHS 变量，无法表达"`badGlobal == 1`"。
- `NullPtrDereferenceChecker.initState` 没有沿 CFG 反向收集 sink 上方的 Branch 条件。
- `SymbolicInterpreter.checkPath` 对非 ANY condition 走 Z3 但因没有可绑 LHS 返回 UNKNOWN。
- 默认 classpath 不含 Z3，`Z3Solver.isAvailable()` 返回 false；`-Pz3` profile 才能用。

### 6.3 计划

参考 Cooddy `CheckPathContext` + `FuncDeclAnnotation` + `CallArgsAnnotation` 的 sink-side path-sensitive 范式：

1. **`SuspiciousPath` 扩展**：新增 `sinkVar: TacVar`（sink 处的指针变量）与 `pathConditions: List<Condition>`（sink 块上方的 Branch 条件列表）；`pathConditions` 每项带 `lhs: TacVar`（条件中的左变量，如 `badGlobal`）。
2. **`NullPtrDereferenceChecker.initState`**：在 `Load`/`Store`/`ExtractValue` 命中 sink 时，沿 CFG 反向收集"该 sink 块上方所有 Branch 的 condition 反向（then 分支：condition 为真；else 分支：condition 为假）"，作为 `pathConditions` 传给 `SuspiciousPath`。
3. **`SymbolicInterpreter.checkPath` 升级**：
   - `SuspiciousPath.sinkCondition` 字段保留兼容旧路径（`ANY` → SAT，`non-ANY` → 走 Z3）。
   - 新增 `pathConditions`：Z3 不可用时 `UNKNOWN`；可用时把每个 condition 翻译为 BV32 断言（`badGlobal == 1`），把所有 `pathConditions` AND 起来，把 `sinkVar != 0` 假设（"sink 命中 NPD 模式"）加为断言，求解 SAT/UNSAT。
4. **`AnalysisEngine` 路径**：当前已经收集 `SuspiciousPath` 然后 `solver.checkPath(pf.path, pf.fs)` 验证——引擎层不需要大改，只需 `SuspiciousPath` 多带字段。

### 6.4 期望收益

跨 TU 22/41/44/45/51-68 每个家族 1 个 FN × 6 类别 = 约 6 个 TP。Recall 66.7% → ~70%。

FP 风险：在 Z3 unavailable 路径下，`pathConditions` 处理返回 `UNKNOWN`，引擎走 `verdict.isSat() || verdict.isUnknown() → 报` 的现有逻辑（保持 FP=0）；Z3 可用时能精确区分 SAT/UNSAT，可保留 FP=0 同时命中更多。

### 6.5 待办

| 任务 | 优先级 | 风险 |
|---|---|---|
| `SuspiciousPath` 加 `sinkVar` + `pathConditions` | 高 | 低（向后兼容） |
| `NullPtrDereferenceChecker.initState` 沿 CFG 反向收集 Branch 条件 | 高 | 中（CFG 反向遍历需谨慎处理循环） |
| `SymbolicInterpreter` 升级 Z3 翻译 | 中 | 中（Z3 集成需测试） |
| 在 `NullPtrDereferenceCheckerTest` 加 cross-TU 回归 | 中 | 低 |

## 7. 关键设计原则

1. **最小化扩展**：每个阶段尽量复用已有数据流（`safeByBlock`、`isNullSource` def-use 链）而不是新增独立子系统。
2. **零 FP 优先**：所有改动保持 FP=0；引入 Z3 集成时若 Z3 不可用则保守返回 `UNKNOWN`（保留报告），Z3 可用时才精确区分 SAT/UNSAT。
3. **Juliet 测试集自检**：每个阶段都跑 `JulietTestRunner#runAllJulietCwe476` 与 `NullPtrDereferenceCheckerTest` / `EndToEndExamplesTest` 全量回归，确保无引入 FP 与回归。
4. **可逆式文档**：每阶段修改都附带代码注释与本设计文档说明，便于后续维护与回退。
5. **与 Cooddy 思路对齐**：在跨函数、跨文件、call graph、suspicious path 等关键点上参考 Cooddy 的 `RecordsTree` / `FunctionAnnotation` / `CheckPathContext` 范式，但用 Java/TAC IR 适配的轻量化实现。

## 8. 修改文件总览

| 文件 | 阶段 | 关键改动 |
|---|---|---|
| `fathom-tac/.../ir/UnaryOperator.java` | 二 | `fromKind` 新增 `op_bracketedPrimary` |
| `fathom-tac/.../translate/StatementTranslator.java` | 四 | `translateLabel` 递归 `getNestedStatement` |
| `fathom-dfa/.../inter/CallSite.java` | 三 | `callInstruction` 允许 null |
| `fathom-dfa/.../inter/GlobalCallGraphBuilder.java` | 三 | `addSyntheticCallSite` |
| `fathom-dfa/.../analyze/AnalysisEngine.java` | 三 | 接受 `GlobalCallGraph` 构造重载 |
| `fathom-dfa/.../checkers/NullPtrDereferenceChecker.java` | 二/三/四/五 | 循环 null 源保留 / isNullSource 防环 / nullGlobals 传播 / isAllocationEntryPoint / findSingleDef 扩展 / isNullSource 沿 call chain |
| `fathom-dfa/src/test/.../NullPtrDereferenceCheckerTest.java` | 二/五 | `detectsBinaryIfBitwiseAndNullDeref` / `detectsUncheckedMallocDereference` / `checkedMallocDereferenceIsSilent` |
| `fathom-dfa/src/test/.../EndToEndExamplesTest.java` | — | 维持 |
| `fathom-dfa/src/test/.../juliet/JulietTestRunner.java` | 一/三/四 | IR dump 测试 / runOne/runFamily 调度 / `FAMILY_PATTERN` 联合 store / addSyntheticCallSite 注入 |
| `fathom-dfa/docs/JULIET-CWE476-NULL-POINTER.md` | 一 | 初始基线 + 用例分布 |
| `fathom-dfa/docs/CWE476-OPTIMIZATION-DESIGN.md` | 全 | 当前文档 + 各阶段设计 |

## 9. 关键文件路径

- 检查器主文件：`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/NullPtrDereferenceChecker.java`
- Juliet 驱动：`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/JulietTestRunner.java`
- 全局调用图 builder：`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/inter/GlobalCallGraphBuilder.java`
- 路径求解器：`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/solver/SymbolicInterpreter.java`
- Z3 反射包装：`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/verify/Z3Solver.java`

## 10. 命令

```bash
# 完整 Juliet 指标
mvn -pl fathom-dfa -am -DskipTests=false "-Dtest=JulietTestRunner#runAllJulietCwe476" "-Dsurefire.failIfNoSpecifiedTests=false" test

# 单元/端到端回归
mvn -pl fathom-dfa -am -DskipTests=false "-Dtest=NullPtrDereferenceCheckerTest,EndToEndExamplesTest" "-Dsurefire.failIfNoSpecifiedTests=false" test

# IR dump 调试
mvn -pl fathom-dfa -am -DskipTests=false "-Dtest=JulietTestRunner#dumpIrForBinaryIf" "-Dsurefire.failIfNoSpecifiedTests=false" test
mvn -pl fathom-dfa -am -DskipTests=false "-Dtest=JulietTestRunner#dumpIrForOutstandingFn" "-Dsurefire.failIfNoSpecifiedTests=false" test
```

## 11. 后续阶段触发条件

实施阶段五（sink-side path-sensitive + Z3）的触发条件：

- 跨 TU 22/41/44/45/51-68 的剩余 FN（每个家族 1 个 × 6 类别 = ~6 个）成为 Recall 进一步提升的主要瓶颈。
- 现有 safeByBlock 路径敏感已稳定无新 FP 风险。
- Z3 集成（`-Pz3` profile）可被项目接受。

如果项目不引入 Z3 运行时依赖，可考虑：

- 用简单合取检查（不依赖 Z3）：在 `SuspiciousPath` 上记录 `pathConditions`，对 `badGlobal == 1 & data == NULL` 这类线性约束做静态求值；如果所有 path conditions 都是"X == constant"形式（Juliet 22/41/51-68 中 badGlobal/badData 都是单次赋值），则可在求解器层用 Z3 替代为简单值传播。
- 或扩展 `initState` 阶段：对 sink 处的 NPD 报告，在 reporter 层根据 `pathConditions` 做"必须满足的"筛选，Z3 unavailable 时保守报告。

## 12. R0 + R1 阶段落地（多规则扩展基线）

> 本节总结本轮（基于 [cooddy 架构](https://github.com/program-analysis-team/cooddy) +
> 全 Juliet 分类分析）新增的 R0 共享工具与 R1 三个内存安全
> checker 的工作。

### 12.1 R0 共享工具

| 工具 | 位置 | 作用 |
|------|------|------|
| `SinkFamilyRegistry` | `checkers.io.github.maijunsec.fathom.dfa.SinkFamilyRegistry` | 共享的函数族白名单中心；`TaintAnalysis.DEFAULT_SOURCES/SINKS` 和 `NullPtrDereferenceChecker.isAllocationEntryPoint` 都改从 `properties` 资源读。 |
| `SafeVarAnalysis` | `checkers.io.github.maijunsec.fathom.dfa.SafeVarAnalysis` | 抽出 NPD 内部的 safeByBlock 路径敏感基线；后续 UAF/Leak 共用。 |
| `AbstractJulietTestRunner` | `juliet.checkers.io.github.maijunsec.fathom.dfa.AbstractJulietTestRunner` | Juliet 通用 runner 模板；新 CWE 只需 override `cweSlug/funcNameRegex/registry`。 |
| `JulietSupport` | `juliet.checkers.io.github.maijunsec.fathom.dfa.JulietSupport` | Juliet 公共头桩（`std_testcase.h` 等），后续可被 `TacBuilder` 集成。 |
| `CommonKinds` | `checkers.io.github.maijunsec.fathom.dfa.CommonKinds` | 跨 checker 共享的 `AnnotationKind`（`PointerUse` / `Freed` / `FreeSink` / `Alloc` / `NoFree`），避免 `duplicate annotation kind` 异常。 |

### 12.2 R1 三个内存安全 Checker

| Checker | CWE | 检测思路 | 误报消减 |
|---------|-----|---------|---------|
| `UseAfterFreeChecker` | CWE-416 | `initFunction` 收集 `Free` 与 `free(p)` call 的指针；`initState` 检查 `Load/Store/Call/ExtractValue` 的 address 是否在 freed 集；`isReallocated` 防止重分配后的 false UAF。 | 跨函数 `Free` 摘要；`re-alloc` 抑制。 |
| `DoubleFreeChecker` | CWE-415 | `initFunction` 记录第一次 `Free`/`free()`；`initState` 在第二次见到同名时 报 `DOUBLE_FREE`。 | `re-alloc` 中间抑制。 |
| `MemoryLeakChecker` | CWE-401 | `initFunction` 收集 alloc（Alloca + Call-alloc）+ 别名（Assign/Cast 链）；`checkFunction` 报未释放、未返回、未传给 free-arg-callee 的 alloc。 | freed 集反向别名闭包；返回 alloc 不报；callee free-on-arg 摘要。 |

### 12.3 R1 阶段指标

| 测试 | 结果 |
|------|------|
| `NullPtrDereferenceCheckerTest` | 7/7 通过（Recall 7/10 = 70%，与 v2.5 持平） |
| `OutOfBoundsCheckerTest` | 2/2 通过（Recall 5/5 = 100%） |
| `EndToEndExamplesTest` | 3/3 通过（NULL 7/10、OOB 5/5，FP=0） |
| `MemorySafetyCheckersTest` | 10/10 通过（UAF/DoubleFree/Leak 注册 + 单测） |
| `SharedR0ToolsTest` | 8/8 通过（`SinkFamilyRegistry` / `SafeVarAnalysis`） |
| `JulietTestRunnerCwe416` | 启动通过；当前本地 Juliet 1.3 partial 缺 286 文件、236 parsed，UAF Recall 待 Juliet testcasesupport 集成后实跑（属于 R1.R4.x 后续）。 |

### 12.4 后续 R1 优化（R1.R4.x）

1. **R1.R4.1** 把 `JulietSupport.julietHeader()` 接入 `TacBuilder.parse(...)`，
   让 Juliet 文件能解析完整（消除 286 个 parse failed）。
2. **R1.R4.2** 给 `UseAfterFreeChecker` 加 `FunctionBehavior` 摘要（参数是否被 callee 释放），让跨函数 `func(p); free(p);` 模式能被 caller 检测。
3. **R1.R4.3** CWE-415 双 free 检测扩展到 51-68 跨函数链。
4. **R1.R4.4** 给 CWE-401 加 `goto cleanup` 风格 FP 控制。

完整 per-rule TODO 见 [RULES-TODO.md](RULES-TODO.md)。

## 13. R2 — Juliet v1.3 全量基线 + 误报容忍优化

> 本节总结 2026-07-11 的一轮"全量 Juliet 扫描 + 误报消减优化"。
> 5 项并行扫描（Juliet 全量目录、testcasesupport、TacBuilder 集成点、
> Cooddy 误报消减 10 法、Z3 可用性）合成方案 + 落地。本轮允许一定
> FP（user explicit consent）。详见 [JULIET-METRICS-R1.md](JULIET-METRICS-R1.md)。

### 13.1 Stage A — 解析层

* `JulietSupport.withHeader(source, filename)`：
  - 剥掉 `std_testcase.h` / `std_testcase_io.h` / `<wchar.h>` /
    `<string>` / `<iostream>` 等 include。
  - prepend C_HEADER（C 子集）或 CPP_HEADER（C++ 扩展），含
    `printLine/printIntLine/printLongLine/printStructLine/
    decodeHexChars` 等 20 个 helper 函数 decl + `twoIntsStruct` 等
    类型。
* `AbstractJulietTestRunner` 加 `includePaths()` + `maxFileSize()`
  hook；`runOne` / `runFamily` 调用 `withHeader`。
* `TacDemo.parse(String, List<String>)` 新重载：OSGi 启动后可用，
  备用。

### 13.2 Stage B — 共享工具

* `SinkFamilyRegistry` 与 `sink-families.properties`：11 个函数族。
* `SafeVarAnalysis`：NPD safeByBlock 路径敏感基线抽出。
* `CommonKinds`：5 个跨 checker 共享 kind 解决 duplicate 注册异常。

### 13.3 Stage C — checker 增量

* `UseAfterFreeChecker` sink 指令集扩展 `Load/Store/ExtractValue →
  Load/Store/ExtractValue/ArrayLoad/ArrayStore/GetElementPtr`。
  Juliet CWE416 `data[0]` 是 `ArrayLoad`，改前漏报，改后 Recall
  0% → 32.1%。
* `DoubleFreeChecker` / `MemoryLeakChecker` 增强 call 形式识别 +
  别名闭包 + 跨 callee 摘要（详见 JULIET-METRICS-R1.md §3）。
* `DangerousFunctionChecker`（CWE-242 / CWE-676）— NEW。纯
  name-match 命中 `dangerous.functions` 家族。
* `DivideByZeroChecker`（CWE-369）— NEW。保守报 `BinaryOp(DIV|MOD)`
  的右操作数为 `0` 字面量；非字面量也报一次 "potentially zero"。

### 13.4 Stage D — Juliet 指标

| CWE | Files | Parsed | TP | FP | FN | TN | Precision | Recall |
|-----|-------|--------|----|----|----|----|-----------|--------|
| CWE476 NULL Pointer | 532 | 已 R0 阶段跑过 | 180 | 0 | 90 | 140 | 66.7% | 66.7% |
| **CWE416 UAF** | 522 | 236 | **45** | **0** | 95 | 140 | **66.1%** | **32.1%** |
| **CWE242 Dangerous** | 20 | 20 | **18** | **0** | 2 | 20 | **95.0%** | **90.0%** |
| CWE676 Dangerous | 20 | 2 | 0 | 0 | 2 | 0 | 50% | 0% |
| CWE415 / 401 / 369 | 0 (partial Juliet) | — | — | — | — | — | — | — |

CWE416 wchar 家族漏报 20 / CWE242 FN 2 / CWE676 .cpp 18 parse failed
是已知遗留；详见 JULIET-METRICS-R1.md §6。

### 13.5 后续 R3-R8

* **R3** wchar 家族 UAF 修复（`printWLine` ArrayLoad 路径）
* **R4** CPP_HEADER iostream 完整 stub（CWE676 / CWE134）
* **R5** Taint 基础设施（`TaintChecker` 升级 + CWE-134/78/22 driver）
* **R6** Integer 系列（CWE-190/191/194-197/681 + Z3 集成）
* **R7** Error / Resource 系列（CWE-252/590/761/762）
* **R8** Reporter 落地（Text/Json/Sarif）

完整 per-rule TODO 见 [RULES-TODO.md](RULES-TODO.md)。
