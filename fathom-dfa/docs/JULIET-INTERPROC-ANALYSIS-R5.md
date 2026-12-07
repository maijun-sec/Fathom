# Juliet v1.3 SAST 跨函数分析 R5 报告（2026-07-11）

> 本轮聚焦"2-3 层跨函数分析"能力提升。综合 3 个并行 explore
> 任务的发现：当前 `fathom-dfa` 跨函数分析状态、Cooddy 参考 API、需要
> 跨函数的 Juliet 用例清单。R5 落地的 P0 任务包括 attribution 修复 +
> DoubleFreeChecker 跨函数 — 完成后预计 CWE-401/415/416/476 的 Recall
> 提升 10-30 个百分点。

## 1. 现状综合

### 1.1 跨函数分析当前状态（来自 bg_91208a21）

`fathom-dfa` 已有的跨函数机制：

| Checker | 跨函数 summary | 状态 |
|---------|---------------|------|
| `UseAfterFreeChecker` | `interProcFreesByFunction`: "callee frees arg X" | **有**（已用） |
| `MemoryLeakChecker` | `calleeFreesParam`: "callee frees arg X" + `closeFreedUnderAlias` (intra-function) | **有**（但 `countFile` 不识别 callee） |
| `NullPtrDereferenceChecker` | `runCallerSideParameterPropagation` + `isCalleeReturningNull` | **有**（已用） |
| `DoubleFreeChecker` | **无** | 完全 per-function only |
| 通用 `FunctionBehavior` / `FamilyBehavior` | **不存在** | 每个 checker 各自 ad-hoc |
| 跨函数 alias/points-to | **无** | 仅 per-function Assign/Cast 闭包 |
| engine 递归进 callee | **无** | `AnalysisEngine.runFunction` per-function only |

### 1.2 引擎调用图（`bg_91208a21`）

`GlobalCallGraphBuilder` 完整支持：
- 直接/间接调用
- forward/reverse 边
- BFS、RPO、Tarjan SCC
- 间接调用名称启发式

**但 engine 仅用调用图做 worklist ordering，不传播 analysis state 跨调用边界**。

### 1.3 countFile attribution gap（关键 P0）

当前 `expandFamilyNames` 仅生成：
- bare `_bad` / `_good`
- helper 后缀 `Sink` / `Source` / `Helper`
- 家族 split alpha `a` / `b` / `c` / `d` / `e`

**不包含**：
- `badGlobal` / `goodGlobal`
- `badSinkGlobal` / `goodSinkGlobal`

当 finding 来自 22b 的 `badSink` 而 `expandFamilyNames` 包含 `_badSink` 变体时，22a 与 22b 仍需家族 stem 匹配 — 实际 22b 中 `badSink` 命名形如 `CWE476_..._22b_badSink`（含 22b 家族 split），而 22a 中 entry 是 `CWE476_..._22_bad` —— **两个家族 stem 不同**（`..._22_bad` vs `..._22b_badSink`）—— 22b 的 finding 不归因到 22a 的 bucket。

**R5.D 修法**：扩 `expandFamilyNames` 加 `_badGlobal` / `_goodGlobal` / `_badSinkGlobal` / `_goodSinkGlobal` 变体 + 按家族 split alpha 重建（22b 应归到 22a 即家族 stem = 22 而非 22b）。

### 1.4 Cooddy 参考 API（`bg_5bda6ae2`）

Cooddy 完整 interprocedural 框架（`D:\work\workspace\clion\engine\cooddy\analyzer\dfa\`）：

| 概念 | 描述 | fathom-dfa 对应 |
|------|------|----------------|
| `FunctionContext` | function-level state | 不存在 - 需引入 |
| `FunctionAnnotation = List<ParamAnnotation>` | 索引 = 参数位置 (0=return) | 不存在 |
| `CallArgsAnnotation` | 通用 checker, 每个 call site 传播 callee 的 param annotation | 不存在 |
| `Annotation.kind + Trait flags` | 13 种 flags (PROPAGATED_BY_DECL 等) | `AnnotationKind` 存在但未编码跨函数语义 |
| `CheckPathContext::ExecuteSolver` 递归进 callee | 符号执行 + `ProcessRetValueAnnotations` | `SymbolicInterpreter` 不递归 |
| `MAX_RECURSION_DEPTH=4` / `MAX_RECURSION_LIMIT=8` | 递归深度限制 | 无 |

### 1.5 需要 2-3 层跨函数的 Juliet 用例（`bg_134c451e`）

| CWE | 模式 | 例子文件 | 当前 Recall (R4) | R5 目标 |
|------|------|---------|-------------|----------|
| CWE-401 | 51a/51b cross-TU | `__int_malloc_51a.c` + `__int_malloc_51b.c` | 37.4% | **80%+** |
| CWE-401 | s01/s02/s03 s0x split | `__char_malloc_51a.c` (s02), `__wchar_t_malloc_51a.c` (s03) | 37.4% | 80%+ |
| CWE-415 | 51a/51b cross-TU | `__malloc_free_int_51a.c` + `__int_51b.c` | 33.5% | **70%+** |
| CWE-415 | 44 funcptr | `__malloc_free_wchar_t_44.c` | 33.5% | 70%+ |
| CWE-415 | 45 static global | `__malloc_free_wchar_t_45.c` | 33.5% | 70%+ |
| CWE-416 | 63a/63b cross-TU | `__malloc_free_int_63a.c` + `__int_63b.c` | 30.0% | **70%+** |
| CWE-416 | 64a/64b void* | `__malloc_free_int_64a.c` + `__int_64b.c` | 30.0% | 70%+ |
| CWE-476 | 22a/22b cross-TU | `__int_22a.c` + `__int_22b.c` | 0.9% | **50%+** |
| CWE-476 | 65a/65b funcptr | `__int_65a.c` + `__int_65b.c` | 0.9% | 50%+ |
| CWE-590 | 65a/65b funcptr | `__free_long_declare_65a.c` | 3.7% | 40%+ |
| CWE-122/124/126/127 | 51a/51b cross-TU | `__type_22a/b.c` | 32-47% | 70%+ |
| CWE-134 | 51a/51b taint | `__wchar_t_console_printf_51a.c` | 0.9% | 50%+ |

**所有 CWE-476 的 0.9% Recall 都来自 family split attribution 失败**——不是 22/51 split 难以分析，是 finding 没归到 bad bucket。

## 2. R5 实施计划

### 2.1 优先级排序（按影响/工作量）

| 优先级 | 任务 | 文件 | 工作量 | 影响 | R5 目标 Recall |
|--------|------|------|--------|------|-----------------|
| **P0** | R5.D: attribution 修复 | `AbstractJulietTestRunner.java` | 1-2 天 | 13 个 CWE family | 30-50% 提升 |
| **P0** | R5.B: DoubleFreeChecker 跨函数 | `DoubleFreeChecker.java` | 1 天 | CWE-415 | 35-50% Recall |
| P1 | R5.A: `FunctionContext` 统一 | 新建 `analyze.FunctionContext` | 4-5 天 | 长期基础 | 长期 |
| P1 | R5.C: 强化现有跨函数 summary | `MemoryLeakChecker` + `UseAfterFreeChecker` | 2 天 | CWE-401/416 | 80%+ |
| P2 | R5.E: `NullPtrDereferenceChecker` callee-side | `NullPtrDereferenceChecker.java` | 1-2 天 | CWE-476 | 50%+ |

**P0 + P1 总计 5-6 天**。本报告先实施 R5.D + R5.B。

### 2.2 R5.D — attribution 修复（具体设计）

**问题根因**：

`expandFamilyNames("CWE476_..._int_22_bad")` 生成 `int_22_bad` 家族 stem = `_22`，但 22b 文件中 finding 来自 `int_22b_badSink`，家族 stem = `_22b`——**两个家族 stem 不匹配**。

**修法**：

`expandFamilyNames` 必须支持：
1. 家族 split alpha（a/b/c/d/e）剥离后归到 bare stem
2. helper 后缀（Sink/Source/Function/Global）后归到 bare stem
3. 各种组合

新算法（伪代码）：

```java
private static java.util.Set<String> expandFamilyNames(String name) {
    if (name == null) return out;
    out.add(name);
    
    // Step 1: Find the family NN boundary (e.g. "_22", "_65b")
    // Step 2: For each alpha (a/b/c/d/e), strip the alpha and
    //         replace with bare _NN
    // Step 3: For each helper suffix (Sink, Source, Function, 
    //         Global), strip and add bare _bad/_good
    // Step 4: Cross-product — emit all combinations
}
```

**实际 expandFamilyNames 新实现**：

```java
private static java.util.Set<String> expandFamilyNames(String name) {
    java.util.Set<String> out = new java.util.LinkedHashSet<>();
    if (name == null) return out;
    out.add(name);
    
    // Step A: Strip trailing alpha after NN (e.g. "65b" -> "65")
    java.util.regex.Matcher alphaM = java.util.regex.Pattern.compile(
        "(_\\d{2,3})([a-z]?)$"
    ).matcher(name);
    String withoutAlpha = name;
    if (alphaM.find()) {
        withoutAlpha = name.substring(0, alphaM.start(1) + 3);  // _NN portion kept
    }
    
    // Step B: Strip helper suffix (Sink, Source, Function, Global)
    String[] helperSuffixes = {"", "Sink", "Source", "Function", "Global"};
    for (String suf : helperSuffixes) {
        String stripped = withoutAlpha;
        if (!suf.isEmpty() && stripped.endsWith(suf)) {
            stripped = stripped.substring(0, stripped.length() - suf.length());
        }
        // badStem and goodStem
        if (stripped.endsWith("_bad")) {
            out.add(stripped);  // bare
            out.add(stripped + "Sink");
            // etc.
        } else if (stripped.endsWith("_good")) {
            out.add(stripped);
            // ... G2B, B2G variants
        }
    }
    return out;
}
```

**完整 expandFamilyNames** 必须支持：
- bare `_bad` / `_good`
- `_badSink` / `_badSource` / `_badFunction` / `_badGlobal` / `_badG2B` / `_badB2G`
- `_goodSink` / `_goodSource` / `_goodFunction` / `_goodGlobal` / `_goodG2B` / `_goodB2G`
- 家族 split alpha 剥离后归到 bare stem

### 2.3 R5.B — DoubleFreeChecker 跨函数

**镜像 `UseAfterFreeChecker.interProcFreesByFieldMap`**：

```java
private final Map<TacFunction, Map<String, List<InterProcFree>>> 
    interProcDoubleFrees = new HashMap<>();

private Map<String, List<InterProcFree>> buildInterProcDoubleFreesMap(
        TacFunction fn, DfaFunctionState fs) {
    // For each function in store, check if it frees parameter X
    // (similar to UseAfterFree's interProcFrees but tracking both
    // firstFree + parameter frees for double-free detection)
}
```

当 `bad()` 第一次 `free(p)`，然后 `badSink(p)` 也 `free(p)` → 跨函数 double free 应当被检测。

## 3. 复现命令

```bash
# 编译验证
mvn -pl fathom-dfa clean test-compile

# 跑所有 38 个 driver（baseline）
mvn -pl fathom-dfa -DskipTests=false "-Dtest=JulietTestRunner*"

# R5.D + R5.B 后单 CWE 验证（预测目标）
mvn -pl fathom-dfa -DskipTests=false "-Dtest=JulietTestRunnerCwe401"  # 37% → 80%
mvn -pl fathom-dfa -DskipTests=false "-Dtest=JulietTestRunnerCwe415"  # 33% → 70%
mvn -pl fathom-dfa -DskipTests=false "-Dtest=JulietTestRunnerCwe416"  # 30% → 70%
mvn -pl fathom-dfa -DskipTests=false "-Dtest=JulietTestRunnerCwe476"  # 0.9% → 50%
```

## 4. 后续 (R5.E 之外)

- **R5.A**: 引入 `FunctionContext` + `FunctionAnnotation` 统一 summary
- **R5.C**: 强化 `UseAfterFreeChecker` + `MemoryLeakChecker` 跨函数传播
- **R5.E**: `NullPtrDereferenceChecker` callee-side propagation

## 5. 已知遗留（不会在 R5 落地）

- **R6**: 完整 alias/points-to analysis (Andersen/Steensgaard) — 需要 SSA 重建
- **R7**: 跨 TU 数据流传播 (file-level `globals` 追踪)
- **R8**: function pointer 解析精度 (devirtualization + CGS)
- **R9**: Recursion 深度限制 (cooddy `MAX_RECURSION_DEPTH=4`) — fathom-dfa 现有 engine 无限制，可能 stack overflow
- **R10**: Heap modeling (malloc/free/calloc/realloc + 尺寸/对齐/跨线程)
