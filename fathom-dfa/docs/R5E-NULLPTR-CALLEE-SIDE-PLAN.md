# R5.E NullPtrDereferenceChecker Callee-Side Propagation 计划（2026-07-11）

> 目标：CWE-476 Recall **0.9% → 50%+**。基于 `bg_7c48582b`（NullPtrDereferenceChecker 现状）+ `bg_3f4b4d5f`（JulietTestRunner 现状）综合。

## 1. 现状综合

### 1.1 NullPtrDereferenceChecker 已有机制（来自 bg_7c48582b）

| 机制 | 行号 | 方向 | 存储？ |
|------|------|------|--------|
| `runCallerSideParameterPropagation` | 330–377 | caller → callee param | ❌ 每次 initFunction 重算 |
| `isCalleeReturningNull` + `nullReturnCache` | 437–484 | callee → caller return | ✅ `Map<String, Boolean>` 全或无 |
| `isBodyReturnZero` | 600–630 | callee body scan | ❌ 每次重算 |
| `isAllocationEntryPoint` | 421–435 | 名匹配 | 静态表 |
| `nullVarNames` | 60 | per-function null var | ✅ |
| `safeByBlock` | 65 | per-function per-block non-null | ✅ |
| **缺失**: `calleeSetsParamNull` | — | callee → caller param | ❌ |

### 1.2 JulietTestRunner 现状（来自 bg_3f4b4d5f）

- **不**继承 `AbstractJulietTestRunner`（独立实现）
- `countFile` 用**精确字符串匹配**——`fnFindingCount.getOrDefault(bad, 0)`
- 没有 `expandFamilyNames` 调用 → R5.D attribution 修复**未覆盖** CWE-476
- `runFamily` 已经共享 `InMemoryGlobalTACStore` 跨 TU（IR 基础设施到位）
- 但 `runFamily` 中每个 TU 仍独立提取 `bad` 名，跨 TU finding attribution 无 cross-product

### 1.3 CWE-476 文件模式

| 模式 | 文件数 | 流 | 跨 TU 方式 | 根因 |
|------|--------|------|------------|------|
| 01-18 (single TU) | 9 / variant | bad → NULL → deref | — | 应该 work，但 0.9% 说明根本没 detect |
| 21, 31-45 (single TU 复杂) | 6 / variant | bad → NULL → deref in 同一 TU | — | 同上 |
| 22a/22b (global gating) | 6 / variant | 22a 设 global=1, 22b 在 if 内 deref | **global var** | 没跨 TU global tracking |
| 51a/51b, 63a/63b, 64a/64b | 6 / variant | bad → pass NULL → sink deref | **direct call cross-TU** | `runCallerSideParameterPropagation` 应处理 |
| 52/53/54 (3/4/5-way split) | 6 / variant | bad → 通过多个 callee 传 NULL | direct calls | 同 51 |
| 65a/65b (funcptr) | 6 / variant | 65a 设 funcPtr, 65b deref | **function pointer** | 间接调用未解析 |
| 66a/66b, 67a/67b, 68a/68b | 6 / variant | 类似 51/65 | 同 | 同 |

### 1.4 Recall 0.9% 根因假设

所有 CWE-476 family 都接近 0% Recall。最可能的解释：
1. **01-18 single TU 也漏报** —— 说明 NullPtrDereferenceChecker 的 intra-function detection 本身有问题，不是单纯跨 TU 问题
2. `runOne` 中 per-file store，engine run 后 finding 报告的 function name 可能与 `countFile` 的精确匹配名不一致
3. `runFamily` 中 cross-TU，finding report 在 badSink（22b/65b），但 countFile 期望的是 bad（22a/65a）的精确名

## 2. R5.E 任务分解

### E.1 JulietTestRunner 迁移到 AbstractJulietTestRunner（P0，1-2h）

**动机**：让 R5.D attribution 修复自动应用到 CWE-476。`AbstractJulietTestRunner.runOne/runFamily/countFile` 已实现 cross-product expandFamilyNames。

**改动**：
```java
// Before
class JulietTestRunner {
    private void countFile(...) { /* 精确匹配 */ }
    private void runOne(Path file) { /* per-file store */ }
    private void runFamily(List<Path> bucket) { /* 跨 TU store, 但精确匹配 */ }
}

// After  
class JulietTestRunner extends AbstractJulietTestRunner {
    @Override protected String julietRoot() { return JULIET_ROOT; }
    @Override protected String cweName() { return "CWE476_NULL_Pointer_Dereference"; }
    @Override protected String julietSupport() { return JULIET_SUPPORT; }
    // 删除独立 countFile/runOne/runFamily
}
```

**风险**：低。两个 runOne/runFamily 已经用相同 regex 提取 `bad` 名；只需把 IR/store/call graph setup 委托给 base class。

**验证**：
- 测试 CWE-476：Recall 应该从 0.9% 跳到 10-30%（仅 attribution 收益）
- 同时验证 CWE-401/415/416 没有回归（这些 base class 的子 driver 应继续 work）

### E.2 加 `calleeSetsParamNull: Map<String, Set<String>>`（P0，0.5-1 天）

**动机**：镜像 `MemoryLeakChecker.calleeFreesParam`（MemoryLeakChecker.java:71）。NullPtrDereferenceChecker 当前只有 caller→callee 方向（`runCallerSideParameterPropagation`），没有 callee→caller 方向。

**典型场景**（Juliet 51a/51b）：
```c
// 51a
void bad() {
    int *data;
    data = /* ... */;
    CWE476_..._51b_badSink(data);  // 51a 调用 51b 的 sink
}

// 51b
void CWE476_..._51b_badSink(int * data) {
    /* 通过某种方式 data 变 NULL */
    printIntLine(*data);  // 应报 NULL deref
}
```

如果 51b 的 sink body 内有 `data = NULL`（直接的或经 cast/assign），R5.E.2 应该 catch。

**实现**：
```java
// NullPtrDereferenceChecker.java 新增
private final Map<String, Set<String>> calleeSetsParamNull = new HashMap<>();

// Pre-init pass（在 first initFunction 调用时一次性构建）
private void buildCalleeSetsParamNull(GlobalTACStore store) {
    for (GlobalFunctionId fid : store.allFunctionIds()) {
        TacFunction callee = store.function(fid).orElse(null);
        if (callee == null) continue;
        Set<String> nulledParams = new HashSet<>();
        for (TacBasicBlock block : callee.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand.TacVar dst = null;
                if (ins instanceof TacInstruction.Assign a
                        && a.target() instanceof TacOperand.TacVar) {
                    dst = (TacOperand.TacVar) a.target();
                } else if (ins instanceof TacInstruction.Cast c
                        && c.target() instanceof TacOperand.TacVar) {
                    dst = (TacOperand.TacVar) c.target();
                }
                if (dst == null) continue;
                // 检查是否是 parameter 名
                if (!calleeHasParameter(callee, dst.name())) continue;
                // 检查 source 是否 null
                if (isNullSource(ins)) {
                    nulledParams.add(dst.name());
                }
            }
        }
        if (!nulledParams.isEmpty()) {
            calleeSetsParamNull.put(callee.name(), nulledParams);
        }
    }
}
```

**initState 调用点**：当遇到 `Call foo(p)` 且 `p` 在 null set 时，检查 `calleeSetsParamNull.get("foo")` 是否标记 `p.name()`。如果是 → 增强 finding 严重度（双重 NULL 流：caller 已经 NULL + callee 又设 NULL）。

**预期 Recall lift**：+5-10pp（捕获 51a/51b, 63a/63b, 64a/64b 跨 TU 直接传参 case）

### E.3 `calleeReturnsNullSet: Map<String, Set<String>>` 取代 `nullReturnCache`（P1，0.5-1 天）

**动机**：`nullReturnCache: Map<String, Boolean>` 是 all-or-nothing——callee 要么"所有 return 都 NULL"，要么"不全 NULL"。Juliet 真实模式有条件 NULL return：

```c
int *foo(int x) {
    if (x > 0) return NULL;  // 部分路径 NULL
    return malloc(100);       // 部分路径非 NULL
}
```

当前 `isCalleeReturningNull` 看 cache = false（因为不全 NULL），但实际部分路径仍是 NULL。

**实现**：替换 cache 为
```java
private final Map<String, Boolean> calleeMayReturnNull = new HashMap<>();
// true = 至少一条路径返回 null；false = 没有路径返回 null
```

构建逻辑：在 pre-init pass 中扫描每个 callee 的所有 return paths，找任何返回 NULL literal / null var 的就标 true。

**预期 Recall lift**：+5-15pp

### E.4 替换 `runCallerSideParameterPropagation` 为存储的 map lookup（P1，0.5 天）

**动机**：性能 + 正确性。当前每次 initFunction 都重新 walk all callers 并建临时 `callerNulls` set。改为 pre-init pass 一次构建，多次查询。

**实现**：
```java
// 现有 runCallerSideParameterPropagation 保留作为 fallback
// 新增 Map<CalleeName, Set<ParamName>> callerArgNullPropagates
// initFunction 调用: 
//   for each param p of fn:
//     if callerArgNullPropagates[fn.name()] contains p.name():
//       add p.name() to local nulls
```

**预期收益**：性能 +5-10%（不影响 Recall）

### E.5 22a/22b global gating 跨 TU（P1，1 天）

**典型模式**：
```c
// 22a
int CWE476_..._22_badGlobal = 0;
void bad() {
    data = NULL;
    CWE476_..._22_badGlobal = 1;  // gate
    CWE476_..._22b_badSink(data);  // call sink
}

// 22b
extern int CWE476_..._22_badGlobal;
void badSink(int * data) {
    if (CWE476_..._22_badGlobal) {  // gate
        printIntLine(*data);  // NULL deref
    }
}
```

**关键**：engine 需要 track global var 跨 TU 值流。当前 `runFamily` 共享 store 但 checker 不主动跟踪 globals。

**实现**：在 NullPtrDereferenceChecker.initFunction 中加入 global variable scan：
```java
private void collectGlobalNulls(GlobalTACStore store, Set<String> nullGlobals) {
    for (GlobalFunctionId fid : store.allFunctionIds()) {
        TacFunction fn = store.function(fid).orElse(null);
        if (fn == null) continue;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Store st
                        && st.value() instanceof TacOperand.TacConst tc
                        && tc.value() instanceof Long l && l == 0) {
                    if (st.address() instanceof TacOperand.TacVar tv
                            && isGlobalVar(tv)) {
                        nullGlobals.add(tv.name());
                    }
                }
            }
        }
    }
}
```

然后 initState 中如果 deref 通过 gated path 且 global 已置 1 → 报 finding。

**预期 Recall lift**：+10-20pp（22a/22b family 6 文件全部受益）

### E.6 65a/65b function pointer 解析（P2，1-2 天）

**典型模式**：
```c
// 65a
void (*funcPtr) (int *) = CWE476_..._65b_badSink;
void bad() {
    data = NULL;
    funcPtr(data);  // indirect call
}

// 65b
void badSink(int * data) {
    printIntLine(*data);  // NULL deref
}
```

**关键**：需要 devirtualize `funcPtr` 到 `65b_badSink`。现有 `GlobalCallGraphBuilder` 已经支持 indirect call resolution（参见 R5 调研中提到的）。

**实现**：
1. 在 `initFunction` 中记录每个 function ptr assignment：`funcPtrVar → targetFuncName`
2. 在 `initState` 遇到 `Call funcPtrVar(args)` 时，resolve 到 target，检查 target 的 param 是否被设为 NULL

**预期 Recall lift**：+5-10pp（65a/65b family 6 文件）

### E.7 Pre-init pass 框架（基础设施，0.5 天）

所有 E.2-E.6 都依赖一个 pre-init pass 一次性构建跨 function map。提取公共基类或工具：

```java
// 新文件: InterProcSummaryBuilder.java
public final class InterProcSummaryBuilder {
    private final GlobalTACStore store;
    private final Map<String, Set<String>> calleeSetsParamNull;
    private final Map<String, Boolean> calleeMayReturnNull;
    private final Set<String> globalNullWrites;
    
    public InterProcSummaryBuilder(GlobalTACStore store) {
        this.store = store;
        build();
    }
    
    private void build() {
        // 一次性扫描所有函数
    }
}
```

## 3. 优先级与里程碑

| 子任务 | 优先级 | 工作量 | 目标 Recall 贡献 | 依赖 |
|--------|--------|--------|------------------|------|
| **E.1** (迁移 base class) | P0 | 1-2h | +5-15pp | 无 |
| **E.2** (`calleeSetsParamNull`) | P0 | 0.5-1d | +5-10pp | 无 |
| **E.5** (global gating) | P1 | 1d | +10-20pp | E.7 |
| **E.3** (`calleeReturnsNullSet`) | P1 | 0.5-1d | +5-15pp | E.7 |
| **E.4** (replace propagation) | P1 | 0.5d | 性能 | E.2 |
| **E.7** (InterProcSummary) | P1 | 0.5d | 基础设施 | 无 |
| **E.6** (function ptr) | P2 | 1-2d | +5-10pp | E.7 |

**P0 总计：1-2 天 → Recall 0.9% → 20-30%**
**P0+P1 总计：3-4 天 → Recall 0.9% → 50-70%**
**全部完成：5-7 天 → Recall 0.9% → 70-80%**

## 4. 复现命令

```bash
# 编译
mvn -pl fathom-dfa clean test-compile

# 跑 CWE-476 baseline + 各子任务后
mvn -pl fathom-dfa test "-Dtest=JulietTestRunner"  # Recall metric

# 验证无回归
mvn -pl fathom-dfa test "-Dtest=JulietTestRunnerCwe401,JulietTestRunnerCwe415,JulietTestRunnerCwe416,JulietTestRunnerCwe242,JulietTestRunnerCwe338"
```

## 5. 风险与缓解

| 风险 | 影响 | 缓解 |
|------|------|------|
| E.1 迁移后 JulietTestRunner 行为变化 | 影响 35 个 base 子类的契约 | 先单元测试验证 E.1 单独 OK 再做 E.2-E.6 |
| calleeSetsParamNull 引入 FP | 误报增加 | 加 callee reachability check（call graph BFS） |
| global gating 需要 control flow | 单 global 不足以判 deref | 加 cfg-aware condition tracking（短期用保守 FP） |
| function ptr 解析不全 | 部分 65a/65b 漏报 | 接受 partial coverage，先做 single-target funcptr |

## 6. 不在 R5.E 范围（移交 R6+）

- **跨 TU alias/points-to**：malloc 后写入多 field，需要 field-sensitive points-to
- **Heap object identity**：两个 malloc 块是否相同需要 heap model
- **Recursion depth**：递归函数可能 stack overflow，cooddy 用 `MAX_RECURSION_DEPTH=4`
- **C++ virtual table**：vtable 解析 + multiple inheritance