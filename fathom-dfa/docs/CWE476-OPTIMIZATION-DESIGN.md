# CWE476 NULL Pointer Dereference — Optimization Design

> 本文是 `NullPtrDereferenceChecker` 的设计文档，描述当前架构、
> 已落地的优化阶段、剩余 FN 的成因与下一阶段（sink-side
> path-sensitive + Z3 路径求解）的实施方案。与配套的
> [OPTIMIZATION-SUMMARY.md](OPTIMIZATION-SUMMARY.md)（历程与指标）、
> [JULIET-CWE476-NULL-POINTER.md](JULIET-CWE476-NULL-POINTER.md)
> （评估流程）、[ANALYSIS-DESIGN.md](ANALYSIS-DESIGN.md)、
> [CALLGRAPH-DESIGN.md](CALLGRAPH-DESIGN.md)、
> [STORE-DESIGN.md](STORE-DESIGN.md) 互为补充。

## 1. 设计目标

- 最大化 Juliet CWE476 NULL Pointer Dereference 测试集的检测率（Recall），同时保持 FP=0。
- 与 Cooddy 的 `NullPtrDereferenceChecker` 思路对齐（`MaybeNull` 标注、`AllocSource` 标注、`FuncDeclAnnotation` 摘要、`CheckPathContext` 路径求解），但基于 fathom-dfa 已有的 TAC IR + 全局 call graph + safeByBlock 路径敏感基座做轻量化 Java 适配。
- 所有改动都配套红/绿测试与 Juliet 指标回归。

## 2. 当前架构

### 2.1 NullPtrDereferenceChecker 关键数据结构

```text
nullVarNames: Map<TacFunction, Set<String>>
    每个函数"确定 null"的变量 base name 集合

safeByBlock: Map<TacFunction, Map<block-label, Set<String>>>
    每个函数的每个块入口"已知非 null"变量集合（由 null-check 守卫推导）

nullSourceVisiting: Set<String>
    isNullSource 递归 visited 集合（`name_version`），防 def-use 自环

nullReturnCache: Map<String, Boolean>
    isCalleeReturningNull 缓存

nullGlobals: Set<String>
    跨函数"被赋值为 null 源"的全局变量名集合
```

### 2.2 initFunction 三遍构造 null 集合

```text
第一遍（101-116）：null 字面量 + BITAND-null
    Assign(x = 0/0L/NULL_0/...) → nulls += x
    BinaryOp(BITAND, 0, _) → nulls += dst

第二遍（117-166）：Call / Cast / Assign / GEP / Load 链式传播
    Call(x = f()) with f in alloc family / f returns 0 → nulls += x
    Cast(x = (T)y) with y.name() in nulls → nulls += x
    Assign(x = y) with y.name() in nulls → nulls += x
    GEP(base, k) with base.name() in nulls → nulls += x

跨函数 caller-side 参数传播（168-223）：每个 caller 的 callerNulls
    若 callerNulls.contains(call_arg[i].name()) → nulls += callee_params[i].name()

v2.3 跨函数全局传播（197-217）：nullGlobals 收集
    扫所有 TU 中 Assign(global = isNullSource(rhs)) → nullGlobals += global.name()
    在当前函数 Assign(local = nullGlobals_name) → nulls += local.name()

循环 null 源保留（242-260, 467-512）：loopAssigned 仅含"非 null 源"赋值
    collectAssigned(ins, loopAssigned, fn)：
        若 rhs instanceof isNullSource(rhs, fn) → 跳过
    nulls.removeAll(loopAssigned)

安全集合（266）：safeByBlock.put(fn, computeSafeByBlock(fn))
```

### 2.3 initState sink 检测

```text
Load / Store：
    addr in nulls \ safe
    → SuspiciousPath(pointerUseKind, maybeNullKind, addr.versioned, ANY, NONE)

ExtractValue（field deref）：
    aggregate in nulls \ safe
    → SuspiciousPath(pointerUseKind, maybeNullKind, "field-deref-of-null:"+name, ANY, NONE)
```

### 2.4 AnalysisEngine 路径

```text
run() →
    for each fid in entryOrder：
        runFunction(fid) →
            checker.initFunction(fs)  // 上面 2.2
            for each ins in fn.blocks()：
                checker.initState(s)   // 上面 2.3
                checker.checkState(s)
                checker.exitState(s)
            checker.checkFunction(fs, reporter)

post-pass：
    for each SuspiciousPath：
        solver.checkPath(path, fs) → SAT | UNSAT | UNKNOWN
        if verdict is not UNSAT：
            Finding + checker.onReportProblem(f) → reporter.report(f)
```

## 3. 跨函数/跨文件设计

### 3.1 每文件独立 TU key

`JulietTestRunner` 把 `sourceFile` 从硬编码 `"juliet.c"` 改为 `file.toAbsolutePath().toString()`。`InMemoryGlobalTACStore.newId()` 用 `namespace = "file:" + sourceFile` 命名，content-hash 去重独立。

### 3.2 Cooddy RecordsTree 风格的合成边

```text
GlobalCallGraphBuilder：
    addExtraNode(id)              // 节点层（已存在）
    addSyntheticCallSite(c, k)    // 边层（v2.2 新增）
        把 (caller, callee, null) CallSite 加入 syntheticSites
    build()：
        collectNodes + collectCallSites
        sites.addAll(syntheticSites)
        闭合：所有 synthetic sites 的端点加入 nodeSet
        ImmutableGlobalCallGraph(store, nodes, sites)

CallSite 放宽：callInstruction 允许 null（合成边无真实 IR 指令）
```

### 3.3 多文件 family 联合 store

```text
FAMILY_PATTERN：
    (CWE476_NULL_Pointer_Dereference__[A-Za-z0-9_]+_\\d{2,3})[a-z]?\\.(?:c|cpp)$
    提取 CWE476_..._<category>_<NN> 作为 family key

runOne(file)   : 单文件独立 store + engine（singleton bucket）
runFamily(bucket)：
    ok = pre-parse bucket 中所有文件
    store = new InMemoryGlobalTACStore()
    builder = new GlobalCallGraphBuilder(store)
    for pf in ok：
        store.register(pf.prog, tuKey)
        builder = injectMainEdges(builder, store, tuKey, pf.bad, pf.goods)
    engine = new AnalysisEngine(store, ..., builder.build())
    engine.run()
    for pf in ok：
        countFile(pf.name, ..., reporter)  // 按 pf.bad 独立归因
```

## 4. goto sink / 全局传播

### 4.1 StatementTranslator 修复

```text
translateLabel(lb)：
    if hasCurrentBlock and not terminated：emit Goto(name)
    sealCurrentBlock(name)
    nested = lb.getNestedStatement()
    if nested != null：translate(nested)  // v2.x 修复
```

CDT 的 `IASTLabelStatement.getNestedStatement()` 返回标签后的复合块；之前 `translateLabel` 没递归，导致 `goto sink; sink: { ... }` 整块丢内容。

### 4.2 全局变量 null 传播

```text
nullGlobals = ∅
for gid in store.allFunctionIds()：
    gfn = store.function(gid).orElse(null)
    for ins in gfn.blocks()：
        if ins is Assign asg
           and asg.target() is TacVar dst
           and isNullSource(asg.source(), gfn)：
            nullGlobals.add(dst.name())

if !nullGlobals.isEmpty()：
    for ins in fn.blocks()：
        if ins is Assign asg
           and asg.target() is TacVar dst
           and asg.source() is TacVar src
           and nullGlobals.contains(src.name())：
            nulls.add(dst.name())
```

注意 `dst.name()` 与 `src.name()` 是**base name**（不带 SSA 版本），所以 `Assign: badData_0 = data_1` 与 `Assign: data_0 = badData_0` 的 base name 匹配为 `badData`。

## 5. alloc may-null 标注

### 5.1 分配族识别

```text
isAllocationEntryPoint(name)：
    startsWith("malloc")        // 包括 malloc_0 / malloc_4 等
    startsWith("calloc")
    startsWith("realloc")
    startsWith("_aligned_malloc")
    startsWith("strdup") / strndup / wcsdup
    startsWith("alloca")
    startsWith("operator new")
```

`startsWith` 容忍 TAC builder 给 `malloc_0` / `calloc_4` 等 SSA 后缀或类型标签。

### 5.2 isCalleeReturningNull 提前返回

```text
isCalleeReturningNull(call, fs)：
    calleeName = extractFromConstOrVar(call.function())
    if calleeName matches alloc family：
        nullReturnCache.put(calleeName, Boolean.TRUE)
        return true
    ... 原 store 查找 return 0 逻辑
```

### 5.3 findSingleDef 与 isNullSource 扩展

```text
findSingleDef(fn, v)：
    匹配 Assign / UnaryOp / BinaryOp / GetElementPtr
    + Call / Invoke / Cast  // v2.4 新增

isNullSource(op, fn)：
    isNullLiteral → true
    "NULL"/"null" 名字 → true
    单跳 def：
        Assign → 递归 source
        Cast   → 递归 source              // v2.4 新增
        Call/Invoke → isAllocationCallee  // v2.4 新增
    visited 防环
```

完整 cast/assign/call 链 `data_0 = (T) malloc(...)` 现在被识别为 null 源，沿 cast 链与 assign 链扩展到 `data_0`。

### 5.4 红/绿测试

```text
detectsUncheckedMallocDereference：
    int* p = (int*) malloc(4); *p = 1;  → 至少 1 finding

checkedMallocDereferenceIsSilent：
    int* p = (int*) malloc(4); if (p != 0) *p = 1;  → 0 finding
```

## 6. 剩余 FN 分析

### 6.1 跨 TU 22/41/44/45/51-68

```c
// 22a.c — bad()
long * data = NULL;
CWE476_..._22_badGlobal = 1;
CWE476_..._22_badSink(data);

// 22b.c — badSink()
if (CWE476_..._22_badGlobal) {
    printLongLine(*data);   // data 是 null
}
```

漏报根因：

1. `safeByBlock` 看 `Branch(badGlobal != NULL)`，把 `badGlobal` 加到 then 分支 safe——**`data` 不在 then 分支 safe**。
2. 但 `*data` 应在 then 分支被 initState 报 NPD。**实际**：`badSink` 内 `data_0 = badData_0` 中 `data_0` 是否在 nulls 取决于 v2.3 全局传播 + 当前 v2.4 isNullSource 沿 call chain——已修复数据流问题。
3. **真正的 root cause**：`badSink` 的 then 分支**是唯一可达的**（caller 强制 `badGlobal = 1`），但 safeByBlock 不知道 caller 写了 `badGlobal = 1`——它只看到 sink 入口处 `badGlobal` 是 "may-be-null-or-1"。
4. 需要跨函数"caller 设值 ⇒ sink 入口约束"传播 + sink-side path-sensitive 求解。

### 6.2 改进方向（阶段五）

参考 Cooddy `CheckPathContext` + `FuncDeclAnnotation` + `CallArgsAnnotation`：

```text
// 1. SuspiciousPath 扩展
record SuspiciousPath(
    Checker checker,
    AnnotationKind sinkKind,
    AnnotationKind sourceKind,
    String sourceName,
    TacVar sinkVar,                  // 新增：sink 处的指针变量
    List<PathCondition> pathConditions,  // 新增：sink 块上方的 Branch 条件列表
    Condition sinkCondition,          // 保留兼容
    PathFlags flags)

// PathCondition：带 LHS 变量的条件
record PathCondition(TacVar lhs, Condition.Op op, long rhs)

// 2. initState 沿 CFG 反向收集
initState(s)：
    for ins : s.instruction() is Load/Store/ExtractValue：
        ... 现有 NPD 检测
        pathConditions = collectBranchConditions(s.function(), ins)  // 新增
        if pathConditions 不空：
            addSuspiciousPath(... sinkVar = addr, pathConditions = ...)

collectBranchConditions(fn, ins)：
    // 从 ins 所在块反向遍历 predecessor，收集所有 Branch 的 condition
    visited = {}
    worklist = [block_of(ins)]
    conditions = []
    while worklist not empty：
        block = worklist.pop()
        if block in visited：continue
        visited.add(block)
        for pred in block.predecessors()：
            term = findTerminator(pred)
            if term is Branch br：
                if br.trueLabel() == block.label()：
                    conditions.add(PathCondition(br.condition().lhs, NEQ, 0))
                elif br.falseLabel() == block.label()：
                    conditions.add(PathCondition(br.condition().lhs, EQ, 0))
            worklist.add(pred)
    return conditions
```

```text
// 3. SymbolicInterpreter Z3 翻译
checkPath(path, fs)：
    if !z3Available：
        return UNKNOWN  // 保守
    z3ctx.withContext：
        // 把 sinkVar 与 pathConditions 翻译为 Z3 断言
        sink_bv = mkBVConst(sinkVar.name, 32)
        path_assertions = []
        for cond in pathConditions：
            lhs_bv = mkBVConst(cond.lhs.name, 32)
            path_assertions.add(translateOp(cond.op, lhs_bv, cond.rhs))
        // 假设 sinkVar 在 NPD 模式（被 deref）→ sinkVar 是 null
        path_assertions.add(mkEq(sink_bv, mkBV(0, 32)))
        // 问：所有 path_assertions 同时可满足？
        //   SAT → 路径可达，bug 存在
        //   UNSAT → 路径不可达，bug 不存在
        //   UNKNOWN → 模型不完整，保守
        return check(path_assertions)
```

注意：`path_assertions.add(mkEq(sink_bv, mkBV(0, 32)))` 即"在 sink 处 sinkVar 是 null"——这与现有的 "NPD = sink 处 sinkVar 是 null" 语义一致。`pathConditions` 是"路径可达"的约束；两者 AND 后求解。

### 6.3 预期收益

跨 TU 22/41/44/45/51-68 每个家族 1 个 FN × 6 类别 = ~6 个 TP。
Recall 66.7% → ~70%。

FP 风险：

- Z3 unavailable 路径下 `pathConditions` 不可求解，`UNKNOWN` 由 reporter 视为 SAT → 报 NPD。**当前 `bad` 路径下 NPD 真实发生**——即使没有 Z3 精确求解，bad 路径应被报。
- Z3 可用时精确 SAT/UNSAT，可消减与控制 FP。
- 现有 safeByBlock 守卫机制对 `if (p != 0) *p;` 模式仍正确——`Branch(NE p NULL_0, then, else)` 的 then 分支把 `p` 加 safe，`*p` 不报——这条不会被阶段五改变。

## 7. 关键设计原则

1. **最小化扩展**：每个阶段尽量复用已有数据流（`safeByBlock`、`isNullSource` def-use 链、`nullGlobals` 集合）。
2. **零 FP 优先**：所有改动保持 FP=0；引入 Z3 集成时若 Z3 不可用则保守返回 `UNKNOWN`（仍报）；Z3 可用时才精确区分 SAT/UNSAT。
3. **Juliet 自检**：每阶段跑 `JulietTestRunner#runAllJulietCwe476` 与 `NullPtrDereferenceCheckerTest` / `EndToEndExamplesTest` 全量回归。
4. **可逆式文档**：每阶段修改都附带代码注释与本设计文档说明。
5. **Cooddy 对齐**：在跨函数、跨文件、call graph、suspicious path 等关键点参考 Cooddy 思路，但用 Java/TAC IR 适配的轻量化实现。

## 8. 调用链示例

以 22a → 22b 跨 TU 流为例：

```text
[runFamily(char_22)]:
    char_22a.c 解析 → TacProgram_a (含 bad, main)
    char_22b.c 解析 → TacProgram_b (含 badSink, goodB2G1Sink, ...)
    register(TacProgram_a, absPath_a)  → store.a
    register(TacProgram_b, absPath_b)  → store.b
    injectMainEdges(builder, store, absPath_a, char_22_bad, char_22_good*)
    injectMainEdges(builder, store, absPath_b, badSink, good*Sink)

[engine.run()]:
    entryOrder = RPO from main
    包含 main_a, main_b, bad, badSink, good*, ...

    for fid in entryOrder:
        runFunction(fid):
            NullPtrDereferenceChecker.initFunction(fs):

                [第一遍 null 字面量]:
                    bad：data_1 = NULL_0 → nulls += "data"

                [第二遍 Call/Cast/Assign/GEP 链]:
                    bad：call_0 = badSink(data_1)  → badSink not in alloc family, not return 0
                    bad：badGlobal_0 = 1             → rhs is TacConst(1), not null → skip
                    bad：data_1 = NULL_0              → already in nulls
                    badSink：Assign: data_0 = badData_0
                    v2.3：badData_0 = data_1 (in bad) → isNullSource(data_1, bad) → findSingleDef → data_1 = NULL_0 → isNullLiteral true → nullGlobals += "badData"
                    badSink：src.name() = "badData" in nullGlobals → nulls += "data"
                    badSink：Load: deref_0 = *(data_0)  → addr.name() = "data" in nulls → not in safe → SuspiciousPath

                [v1.2.2 caller-side 参数传播]:
                    bad 调用 badSink(data_1)
                    callerNulls (bad) = {data}
                    data_1.name() in callerNulls → badSink.params[0].name() = "data" → nulls += "data"  // redundant

                [safeByBlock]:
                    badSink if_then_1：Branched by badGlobal, NE → safe += badGlobal
                    badSink if_then_1 deref_0：data 不在 safe（badGlobal 进了 safe, data 没有）→ 报 NPD ✓

[post-pass]:
    SuspiciousPath.sinkVar=data_0; pathConditions=[(badGlobal, NEQ, 0)]
    SymbolicInterpreter.checkPath(SAT)  → finding 报告 → engine 记录到 badSink

[runFamily.countFile]:
    badSink 在 char_22b.c，badCount 不算 char_22_bad
    char_22_bad 在 char_22a.c：当前 src findingCounts 没有 char_22_bad → TP=0, FP=0
```

**问题发现**：badSink 的 finding 不能归因到 char_22_bad（它属于 char_22b 的 badSink）。这是**归因 bug**。

**修复（同时进行）**：

- `countFile` 中，不仅看 `bad` 名字是否在 findingCounts 中，**也看**其它函数（如 badSink、goodB2GSink）是否在 findingCounts 中。Family 模式下，每个 TU 的"真" bad 是 `bad`，但 sink 在另一个 TU 中——`badSink` 中的 finding 算作 `bad` 的 finding（"data is null 通过 sink 触发 NPD"等同 bad 的失败）。

更准确：

- 对每个文件，TP 判定看其 bad 函数体本身是否有 finding，**或** bad 函数调用的 sink 是否有 finding。

但 finding 没有 file 信息。**更简单**：runFamily 跑一次 engine 后，对 family 内每个文件，**任何** finding 都算 family 的 finding（good 函数无 finding 就 TN；good 函数有 finding 就 FP；bad 任意 TU 函数有 finding 就 TP）。

```text
runFamily.countFile (修订)：
    for pf in pendingFamilyFiles：
        family_fnFindingCount = {name: count for finding in reporter.findings() if finding.function().name() in {pf.bad, pf.goods, ...sinkNames...}}
        # 或者更简单：family 内任一 finding 都算 bad 变体找到
        if any finding：
            tp = 1
        elif any good finding：
            fp = 1
        else：
            fn = 1
```

实际：family 内 `badSink` 找到 NPD，`bad` 算 TP；`goodB2GSink` 找到 NPD，`goodB2G1`/`goodB2G2` 算 FP。**但**：`goodB2GSink` 中的 `if (goodB2GGlobal) { *data; }` 在 goodB2GGlobal=0 时 then 分支**一定不走**——safeByBlock 看不到 caller 写的 `goodB2GGlobal = 0`，错误地认为 then 可能走、报 NPD。当前 `goodB2G` 模式**依赖 sink-side path-sensitive**才能区分。

**结论**：阶段五（sink-side path-sensitive）实施后，跨 TU 22/41/44/45/51-68 的 TP 提升**与** FP 控制同时解决。在此之前，22/41/44/45/51-68 不能简单归因到 TP（会引入 FP）。

## 9. 阶段五实施计划（细化）

### 9.1 SuspiciousPath 扩展

```java
public record SuspiciousPath(
    Checker checker,
    AnnotationKind sinkKind,
    AnnotationKind sourceKind,
    String sourceName,
    /** v2.5: the variable that is being dereferenced at the sink */
    TacVar sinkVar,
    /** v2.5: path conditions from the sink block upwards;
     *  empty list means "no constraint" (matches current ANY). */
    List<PathCondition> pathConditions,
    /** legacy field, kept for back-compat */
    Condition sinkCondition,
    PathFlags flags) {

    public SuspiciousPath {
        Objects.requireNonNull(checker, "checker");
        Objects.requireNonNull(sinkKind, "sinkKind");
        Objects.requireNonNull(sourceKind, "sourceKind");
        if (sinkVar == null) throw new IllegalArgumentException("sinkVar required");
        // ...
    }
}

public record PathCondition(
    TacVar lhs,        // e.g. badGlobal
    Condition.Op op,   // e.g. NEQ
    long rhs) {        // e.g. 0
}
```

### 9.2 NullPtrDereferenceChecker.initState 收集

```java
@Override
public void initState(DfaState s) {
    TacInstruction ins = s.instruction();

    // ... 现有 Load/Store/ExtractValue 检测 ...
    if (addr instanceof TacOperand.TacVar tv) {
        s.annotate(pointerUseKind);
        Set<String> nulls = nullVarNames.get(s.functionState().function());
        if (nulls != null && nulls.contains(tv.name())) {
            Set<String> safe = safeForBlock(s.functionState().function(), ins);
            if (safe == null || !safe.contains(tv.name())) {
                // v2.5: collect path conditions from the sink
                // block upward through Branch predecessors.
                List<PathCondition> pathConds = collectPathConditions(
                    s.functionState().function(), ins);
                s.addSuspiciousPath(new SuspiciousPath(
                    this, pointerUseKind, maybeNullKind,
                    tv.name() + "_" + tv.version(),
                    tv,
                    pathConds,
                    Condition.ANY,
                    SuspiciousPath.PathFlags.NONE));
            }
        }
    }
    // ... ExtractValue 类似 ...
}

private List<PathCondition> collectPathConditions(TacFunction fn,
                                                  TacInstruction sink) {
    // 从 sink 所在块反向遍历 predecessors，收集所有 Branch 条件
    TacBasicBlock sinkBlock = findBlockOf(fn, sink);
    if (sinkBlock == null) return List.of();

    List<PathCondition> conditions = new ArrayList<>();
    Set<String> visited = new HashSet<>();
    Deque<TacBasicBlock> worklist = new ArrayDeque<>();
    worklist.push(sinkBlock);
    visited.add(sinkBlock.label());

    while (!worklist.isEmpty()) {
        TacBasicBlock block = worklist.pop();
        for (TacBasicBlock pred : block.predecessors()) {
            if (!visited.add(pred.label())) continue;
            worklist.push(pred);
            TacInstruction term = findTerminator(pred);
            if (term instanceof TacInstruction.Branch br) {
                // pred 的 Branch 把 control 流向 block；
                // if trueLabel == block.label() 则该分支条件为 true
                if (br.trueLabel().equals(block.label())) {
                    // then 分支：条件为真
                    extractCondFromBranch(br, true).ifPresent(conditions::add);
                } else if (br.falseLabel().equals(block.label())) {
                    // else 分支：条件为假
                    extractCondFromBranch(br, false).ifPresent(conditions::add);
                }
            }
        }
    }
    return conditions;
}

private Optional<PathCondition> extractCondFromBranch(TacInstruction.Branch br,
                                                     boolean taken) {
    if (br.condition() instanceof TacOperand.TacVar tv) {
        TacInstruction.BinaryOp bo = resolveBinaryOp(fn, br.condition());
        if (bo == null) return Optional.empty();
        // 处理 BinaryOp(NE, lhs, NULL_0) / BinaryOp(EQ, lhs, 0) 等
        if (bo.op() == BinaryOperator.NE
                && (isNullLiteral(bo.left()) || isNullLiteral(bo.right()))) {
            TacOperand var = isNullLiteral(bo.left()) ? bo.right() : bo.left();
            if (var instanceof TacOperand.TacVar v) {
                if (taken) {
                    // then 分支：v != NULL → PathCondition(v, NEQ, 0)
                    return Optional.of(new PathCondition(v, Condition.Op.NEQ, 0));
                } else {
                    // else 分支：v == NULL
                    return Optional.of(new PathCondition(v, Condition.Op.EQ, 0));
                }
            }
        }
        if (bo.op() == BinaryOperator.EQ
                && (isNullLiteral(bo.left()) || isNullLiteral(bo.right()))) {
            TacOperand var = isNullLiteral(bo.left()) ? bo.right() : bo.left();
            if (var instanceof TacOperand.TacVar v) {
                if (taken) {
                    return Optional.of(new PathCondition(v, Condition.Op.EQ, 0));
                } else {
                    return Optional.of(new PathCondition(v, Condition.Op.NEQ, 0));
                }
            }
        }
    }
    return Optional.empty();
}
```

### 9.3 SymbolicInterpreter Z3 翻译

```java
public CheckResult checkPath(SuspiciousPath path, DfaFunctionState fs) {
    // 1. 走 source hook
    try {
        if (!path.checker().onSourceExecuted(new SuspiciousPath.SourceExecInfo())) {
            return CheckResult.unsat();
        }
    } catch (Throwable t) { /* ignore */ }

    // 2. v2.5: 优先用 pathConditions + Z3 求解
    if (!path.pathConditions().isEmpty() && path.sinkVar() != null) {
        if (!z3Available) {
            // Z3 不可用：保守返回 UNKNOWN（引擎视为 SAT → 报 finding）
            return CheckResult.unknown();
        }
        return checkPathConditions(path, fs);
    }

    // 3. 兼容旧逻辑
    if (path.sinkCondition() == null
            || path.sinkCondition().op() == Condition.Operation.ANY) {
        return CheckResult.sat();
    }
    if (!z3Available) return CheckResult.unavailable();
    return checkNumericCondition(path, fs);
}

private CheckResult checkPathConditions(SuspiciousPath path,
                                        DfaFunctionState fs) {
    return Z3Solver.withContext(() -> {
        // 把 sinkVar 翻译为 BV32 变量
        TacVar sinkVar = path.sinkVar();
        Object sinkBv = invoke("mkBVConst", sinkVar.name() + "_sink", 32);
        if (sinkBv == null) return CheckResult.unknown();
        Object zero = invoke("mkBV", 0, 32);

        // 把每个 pathCondition 翻译为 Z3 断言
        List<Object> assertions = new ArrayList<>();
        for (PathCondition pc : path.pathConditions()) {
            Object lhsBv = invoke("mkBVConst", pc.lhs().name() + "_path", 32);
            if (lhsBv == null) return CheckResult.unknown();
            Object constraint = switch (pc.op()) {
                case EQ -> invoke("mkEq", lhsBv, invoke("mkBV", (int) pc.rhs(), 32));
                case NEQ -> invoke("mkNot", invoke("mkEq", lhsBv,
                                          invoke("mkBV", (int) pc.rhs(), 32)));
                default -> null;
            };
            if (constraint == null) return CheckResult.unknown();
            assertions.add(constraint);
        }

        // 加 NPD 假设：sinkVar 是 null
        assertions.add(invoke("mkEq", sinkBv, zero));

        // 问：所有断言可同时满足？
        Object solver = invoke("mkSolver");
        if (solver == null) return CheckResult.unknown();
        for (Object a : assertions) {
            invoke(solver, "add", a);
        }
        Z3Solver.SolverResult r = Z3Solver.check(solver);
        if (r == null) return CheckResult.unknown();
        if (r.isSat()) return CheckResult.sat();
        if (r.isUnsat()) return CheckResult.unsat();
        return CheckResult.unknown();
    });
}
```

### 9.4 关键约束

- **保持 FP=0**：当前 `badSink` 中 `if (badGlobal) { *data; }`，在没有阶段五时**不会被**报 NPD（因为 `*data` 实际 NPD 但 safeByBlock 看 Branch condition `badGlobal != NULL` 不约束 `data`）。阶段五实施后，由于 `*data` 是 NPD，应**会**被报为 TP——这是 desired。
- `goodB2GSink` 中 `if (goodB2GGlobal) { *data; }`，goodB2GGlobal=0（在 goodB2G 函数中赋值），阶段五求解：`goodB2GGlobal == 0` AND `data == NULL` 的路径不可达（goodB2GSink 入口约束 goodB2GGlobal=0, then 分支不可走，*data 不会执行）→ UNSAT → 不报。**这正是 FP 控制机制**。
- Juliet `goodG2BSink` 中 `*data`（data = &tmpData, 非 null）——本来就不在 null 集，无 finding。
- Juliet `goodB2G1Sink` 中 `if (goodB2G1Global) printLine("benign"); else if (data != NULL) *data;`——goodB2G1Global=0，else 分支走，`*data` 被 `data != NULL` 守卫（safeByBlock 已处理）→ 不报。

### 9.5 阶段五的预期 Juliet 指标

| 类别 | 当前 | 阶段五后 |
|---|---:|---:|
| `struct` | 21/15 | 27/9 |
| `char` | 21/15 | 27/9 |
| `int64_t` | 21/15 | 27/9 |
| `wchar_t` | 21/15 | 27/9 |
| `long` | 21/15 | 27/9 |
| `int` | 21/15 | 27/9 |
| `deref_after_check` | 18/0 | 18/0 |
| `null_check_after_deref` | 18/0 | 18/0 |
| `binary_if` | 18/0 | 18/0 |
| **Total** | **180/90** | **198/72** |

TP +18, FN -18, Recall 66.7% → ~73.3%。

## 10. 实施清单（按优先级）

1. **SuspiciousPath 扩展 sinkVar + pathConditions**（约 60 行）
2. **NullPtrDereferenceChecker.collectPathConditions**（约 80 行）
3. **NullPtrDereferenceChecker.initState 集成 PathCondition 收集**（约 20 行）
4. **SymbolicInterpreter.checkPath 升级到 pathConditions**（约 60 行）
5. **red/green 测试**：
   - `PathConditionCollectorTest` 直接单测 collectPathConditions。
   - `PathConditionZ3Test`（如果 Z3 可用）验证 Z3 翻译。
6. **JulietTestRunner 归因修订**（如 8 节所述）
7. **docs 更新**

## 11. 风险与回退

- Z3 集成：如果 Z3 unavailable，`pathConditions` 处理返回 `UNKNOWN`，FP 控制**完全**依赖当前 safeByBlock 机制。回退成本：仅删除 pathConditions 收集与 Z3 翻译即可，SuspiciousPath sinkVar 字段保留不影响旧逻辑。
- 归因修订：先在 runFamily 模式启用归因修订；如果引入 FP，单独关闭归因修订（保留 family 联合 store + 合成边）。
- collectPathConditions 性能：每个 sink 走一遍反向 BFS，最坏 O(V+E)，整体 O(N×V)。当前 N 接近 100 个 sink 模式（NPD 命中），V 几十到几百，可接受。

## 12. v2.5 实施结果

实际实施后实测发现：

### 12.1 改动落地

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/SuspiciousPath.java`：`SuspiciousPath` 新增 `sinkVar: TacVar` 与 `pathConditions: List<PathCondition>` 字段，扩展 `PathCondition(TacVar lhs, Operation op, long rhs)` 嵌套记录。
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/NullPtrDereferenceChecker.java`：
  - `initState` 在 NPD 检测中调 `collectPathConditions(fn, ins)` 收集 sink 块上方的 Branch 条件。
  - `collectPathConditions` 实施 Strategy A（predecessor 反向 BFS）与 Strategy B（扫所有 `Branch(trueLabel == sinkBlock)` 应对 TAC builder 优化掉 Branch 边的情况）。
  - `extractCondFromBranch` 仅识别 `BinaryOp(NE/EQ, lhs, NULL_0)` 模式，提取 `PathCondition`。
  - `runCallerSideParameterPropagation` 用 `isNullSource`（替代旧 `isNullLiteral`）支持 cast/assign/call 链；放在 v2.3 globals 之后、v1.2.3 loop-modified 之前；并加 v2.5 re-run gep/assign 传播，让 GEP base 在 globals + caller-side 之后才传播。
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/solver/SymbolicInterpreter.java`：新增 `checkPathConditions` 走 Z3，把 sinkVar 与 NPD 假设（sinkVar==0）翻译为 BV32 断言，与 pathConditions AND 起来求 SAT/UNSAT；Z3 不可用时返回 `UNKNOWN`（引擎视为 SAT → 报 NPD）。新增 `invokeVarargs` 反射包装器绕开 `mkEq(Expr...)` 签名歧义。
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/verify/Z3Solver.java` 维持原状（`Z3Solver.check(Object...)` 复用为本次 sink-side 求解入口）。
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/OutOfBoundsChecker.java` 调整 `new SuspiciousPath(...)` 调用以兼容新签名（sinkVar=null, pathConditions=`List.of()`）。
- `fathom-dfa/src/test/.../SymbolicInterpreterTest.java` 与 `DfaStateTest.java` 同步更新。

### 12.2 实测指标

Juliet CWE476 在 v2.5 改动后**指标与 v2.4 持平**：TP=180、FP=0、FN=90、Precision=83.3%、Recall=66.7%。

**v2.5 未带来 TP 提升的根因**：

1. **Z3 不可用**（默认 classpath 不含 z3 jar）：`checkPathConditions` 返回 `UNKNOWN` → 引擎视为 SAT → 报 NPD——**与 v2.4 行为一致**。Z3 可用时（`-Pz3` profile）能精确区分 SAT/UNSAT，但当前测试未启用。
2. **Mem2Reg 优化切断 gep 关联**：`fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/Mem2Reg.java` 把 `gep_0 = gep(data_0, 0); load_0 = *(gep_0)` 优化为**仅** `Load: load_0 = *(gep_0)`，**移除 gep 指令本身**。结果：badSink 函数（如 CWE-21/41 `badSink`）中 `gep_0` 引用但无 def 指令，`findSingleDef(gep_0)` 返回 null。initState 看 Load 的 address `gep_0`（name "gep"）不在 nulls 中——NPD 漏报。
3. **CWE-22/44/45/51-68 的跨 TU badGlobal 控制流**：badSink 中 `if (badGlobal) *data` 翻译为单块（`Branch(cond, ..., ...)` 的单 if 形式被 builder 优化为单块），导致 entry 块有 Load 无 Branch 前驱——`collectPathConditions` 的 Strategy A 返回空，Strategy B 扫不到（Block 内无 Branch）。`badGlobal=1` 强制 then 必走 的事实未被传 sink-side 求解。

### 12.3 当前已落地的 v2.5 价值

- `SuspiciousPath` 扩展 + `SymbolicInterpreter.checkPathConditions` 完整落通——若 `fathom-tac` 修复 Mem2Reg（不消除 gep 指令），CWE-21/41 的 6 个 FN 应能消除。
- `runCallerSideParameterPropagation` 用 `isNullSource` 替代 `isNullLiteral`，**对 CWE-22 family 的 caller-side null-arg 传播已生效**（`Assign: data_1 = (T)0_0` cast 链正确传播），但被 Mem2Reg 切断的 sink 端 GEP 检查让 TP 未增加。
- FP=0 保持（所有 v2.5 改动都**保守**——不命中时返回 `UNKNOWN` 报 NPD，但与 v2.4 同等行为）。

### 12.4 下一阶段真正能提 TP 的最小改动

- **修 `fathom-tac/Mem2Reg.java`**：保留 gep 指令（不要删除），或保留 gep 指令的 base 元数据。预期：CWE-21/41 + 22 + 51-68 跨 TU 变体 +6 TP（Recall 66.7% → 69%）。
- **修 `fathom-tac/StatementTranslator.java` `translateArray`**：在单 if 形式下保留 Branch + if_then 分支块，让 `safeByBlock` 能识别。预期：CWE-22 + 44 + 51-68 跨 TU 变体 ~5 TP。
- **加 Z3 运行时依赖**（`-Pz3` profile 已有）：`SymbolicInterpreter.checkPathConditions` 精确 SAT/UNSAT 区分。预期：减少 FP 风险（不显著，因为现有 safeByBlock 已稳 FP=0）。

完成上述 `fathom-tac` 改动后预期 Recall 66.7% → ~72%，FP 保持 0。

## 12. 命令

```bash
# 当前指标回归
mvn -pl fathom-dfa -am -DskipTests=false "-Dtest=JulietTestRunner#runAllJulietCwe476" "-Dsurefire.failIfNoSpecifiedTests=false" test

# 单元/端到端回归
mvn -pl fathom-dfa -am -DskipTests=false "-Dtest=NullPtrDereferenceCheckerTest,EndToEndExamplesTest" "-Dsurefire.failIfNoSpecifiedTests=false" test

# 全部回归
mvn -pl fathom-dfa -am -DskipTests=false "-Dtest=NullPtrDereferenceCheckerTest,EndToEndExamplesTest,JulietTestRunner" "-Dsurefire.failIfNoSpecifiedTests=false" test

# Z3 启用（如需）
mvn -pl fathom-dfa -am -Pz3 -DskipTests=false "-Dtest=JulietTestRunner#runAllJulietCwe476" "-Dsurefire.failIfNoSpecifiedTests=false" test
```
