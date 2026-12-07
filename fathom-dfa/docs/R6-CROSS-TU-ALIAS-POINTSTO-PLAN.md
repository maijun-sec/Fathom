# R6 跨 TU Alias/Points-To Analysis 计划（2026-07-11）

> 目标：跨 TU alias + points-to + heap modeling，作为 R5.E 之外的更深度基础设施投入。预算 5-10 天，分 4 个里程碑。

## 1. 动机

R5.D/B/C/E 已经把 CWE-401/415/416 Recall 提到 70-86%，CWE-476 提到 0.9%→50-70%。但 R5 系列有几个根本性局限：

| 局限 | 影响 CWE | 根因 |
|------|---------|------|
| Per-function SSA，跨 TU value 不同 | 22a/22b, 65a/65b, 51a/51b | `TacBuilderContext` 单函数编号 |
| 无 points-to：两个 ptr 是否同一对象 | CWE-416 多 malloc，CWE-415 字段别名 | `TacInstruction` 只追踪值，不追踪指向 |
| 无 heap model：malloc/free 无法 cross-version | CWE-401/415 realloc 模式 | 无 abstract heap object |
| 无 alias set：`*p = *q` 不知谁写谁 | CWE-787, CWE-119 | Cast/Assign 闭包无 alias 边 |

## 2. 现状基线（基于已有 explore）

| 组件 | 现状 | 来源 |
|------|------|------|
| `GlobalTACStore` / `InMemoryGlobalTACStore` | ✅ 跨 TU TAC 共享 | R5 调研 |
| `GlobalCallGraphBuilder` | ✅ 直接+间接调用 forward/reverse 边 | R5 调研 |
| `TacBuilderContext` | ❌ per-function SSA 编号 | 推断 |
| Points-to analysis (Andersen/Steensgaard) | ❌ 不存在 | R5 调研 |
| Heap object model | ❌ 每个 malloc 一个版本号，无抽象 heap obj | R5 调研 |
| Alias analysis | ❌ 仅 per-function Cast/Assign 闭包 | R5 调研 |
| `FunctionContext` (Cooddy-like) | ❌ 不存在 | R5 调研 |

## 3. 架构设计

### 3.1 核心数据结构

```
                     ┌─────────────────────┐
                     │  GlobalTACStore     │  (existing)
                     │  TACProgram(s)      │
                     └──────────┬──────────┘
                                │ allFunctionIds()
                                ▼
                  ┌──────────────────────────────┐
                  │  GlobalSsaBuilder (NEW)      │
                  │  - global value numbering    │
                  │  - version map: var → ver   │
                  └──────────┬───────────────────┘
                             │ GlobalSsaResult
                             ▼
                  ┌──────────────────────────────┐
                  │  PointsToEngine (NEW)        │
                  │  - Steensgaard unify         │
                  │  - per-var points-to set     │
                  └──────────┬───────────────────┘
                             │ PointsToResult
                             ▼
                  ┌──────────────────────────────┐
                  │  HeapModel (NEW)             │
                  │  - abstract HeapObj per      │
                  │    alloc site                │
                  │  - field-sensitive for       │
                  │    struct/array              │
                  └──────────┬───────────────────┘
                             │ HeapModelResult
                             ▼
                  ┌──────────────────────────────┐
                  │  AliasEngine (NEW)           │
                  │  - alias(p, q) at stmt I     │
                  └──────────────────────────────┘
```

### 3.2 数据流

1. **Build phase**：`GlobalSsaBuilder` 扫描 store 中所有 TACProgram，重编号 SSA vars 跨 TU 一致
2. **Points-to phase**：`PointsToEngine` 在统一 SSA 上跑 Steensgaard
3. **Heap model phase**：`HeapModel` 为每个 alloc site 分配抽象 heap object
4. **Query phase**：`AliasEngine` 接受 `(var, stmt) → alias set`

## 4. 子任务设计

### R6.1 Global SSA Builder（基础设施，1.5 天）

**目标**：让 `data_v1` 在 22a 和 22b 是同一个 SSA value。

**当前 SSA 编号**（`TacBuilderContext.freshVersion`）：
```java
// 现有：per-function counter
private int versionCounter = 0;
public TacVar freshVersion(String base, TacType type) {
    return new TacVar(base + "_" + (versionCounter++), type);
}
```

**问题**：22a 和 22b 各有自己的 counter。`data_v1` in 22a ≠ `data_v1` in 22b。

**修复**：用 `GlobalFunctionId + varName` 作 version key：

```java
// 新文件: GlobalSsaBuilder.java
public final class GlobalSsaBuilder {
    // 已有: Map<String, Integer> varVersion;  // (globalFuncId + varName) → version
    // 已有: Map<String, Map<Integer, TacOperand.TacVar>> versionedVars;
    
    public void renumber(GlobalTACStore store) {
        for (GlobalFunctionId fid : store.allFunctionIds()) {
            TacFunction fn = store.function(fid).orElse(null);
            if (fn == null) continue;
            renumberFunction(fn, fid);
        }
    }
    
    private void renumberFunction(TacFunction fn, GlobalFunctionId fid) {
        // Walk instructions, for each Assign/Cast/Call:
        //   dst.name → ("fid", dst.name) → fresh global version
        //   if same ("fid", dst.name) seen before, reuse version
    }
}
```

**实施步骤**：
1. 提取 `TacOperand.TacVar` 增加 `globalVersion` 字段（可选，旧 var 用 local version）
2. 新 `TacVar` 构造：`new TacVar(name, type, globalVersion)`
3. 兼容性：所有 checkers 不感知 version 时仍 work

**风险**：medium。修改 `TacVar` 数据结构可能影响其他模块（StatementTranslator 等）。需要充分回归测试。

### R6.2 Points-To Engine（Steensgaard，1.5 天）

**目标**：每个 TacVar 知道它**可能**指向哪些抽象位置。

**Steensgaard 算法**（unification-based，O(n)）：
```
p = &q       → pts(p) = {q}
p = q        → unify(pts(p), pts(q))
p = *q       → for each o in pts(q): pts(p) ∪= pts(o)
*p = q       → for each o in pts(p): pts(o) ∪= pts(q)
malloc       → pts(p) = {new abstract obj}
```

**伪代码**：
```java
public final class PointsToEngine {
    private final Map<String, Set<AbstractLoc>> pts = new HashMap<>();
    private final UnionFind<AbstractLoc> uf = new UnionFind<>();
    
    public PointsToResult analyze(GlobalTACStore store) {
        for (GlobalFunctionId fid : store.allFunctionIds()) {
            TacFunction fn = store.function(fid).orElse(null);
            if (fn == null) continue;
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (ins instanceof TacInstruction.Assign a) {
                        // p = q: unify pts(p), pts(q)
                        unifyPointsTo(a.target(), a.source());
                    } else if (ins instanceof TacInstruction.Call c
                            && isAllocCall(c)) {
                        // p = malloc(): pts(p) = {new abstract obj}
                        AbstractLoc obj = new AbstractLoc(...);
                        pts.put(varName(c.target()), Set.of(obj));
                    }
                    // ...
                }
            }
        }
        return new PointsToResult(pts);
    }
    
    public boolean mayAlias(TacOperand p, TacOperand q) {
        Set<AbstractLoc> pp = pointsTo(p);
        Set<AbstractLoc> qq = pointsTo(q);
        return !Collections.disjoint(pp, qq);
    }
}
```

**与 Andersen 的取舍**：用户允许 FP（误报），Steensgaard 更快（O(n) vs O(n^3)）。先用 Steensgaard，看 Recall 是否达标。

### R6.3 Heap Model（2 天）

**目标**：每个 malloc site → 1 个抽象 heap object；field-sensitive for struct/array。

**核心数据结构**：
```java
public final class HeapModel {
    // 每个 alloc site → abstract heap object
    private final Map<TacInstruction, AbstractHeapObj> allocSites;
    
    // 抽象 heap object 可能被多个 var 指向
    private final Map<AbstractHeapObj, Set<String>> aliases;
    
    // Field-sensitive: obj → field → 可能指向的 sub-obj
    private final Map<AbstractHeapObj, Map<String, AbstractHeapObj>> fields;
    
    public AbstractHeapObj getOrCreate(TacInstruction allocSite) {
        return allocSites.computeIfAbsent(allocSite, k -> new AbstractHeapObj(k));
    }
    
    public Set<AbstractHeapObj> pointsTo(String varName) {
        // delegate to PointsToEngine
    }
    
    public AbstractHeapObj fieldOf(AbstractHeapObj obj, String fieldName) {
        return fields.computeIfAbsent(obj, k -> new HashMap<>())
                .computeIfAbsent(fieldName, k -> new AbstractHeapObj(obj, fieldName));
    }
}
```

**与 TAC 集成**：
- `TacInstruction.Alloca` → 创建 `AbstractHeapObj`
- `TacInstruction.GetElementPtr(obj, field)` → `fieldOf(obj, field)`
- `TacInstruction.Load/Store(addr)` → 通过 points-to 反查 heap obj

### R6.4 Alias Engine（1 天）

**目标**：`alias(var p, var q, at stmt I) → boolean`

```java
public final class AliasEngine {
    private final PointsToEngine pts;
    private final HeapModel heap;
    
    public boolean mayAlias(TacOperand p, TacOperand q) {
        Set<AbstractHeapObj> pp = pts.pointsTo(p);
        Set<AbstractHeapObj> qq = pts.pointsTo(q);
        // intersect
        for (AbstractHeapObj a : pp) {
            for (AbstractHeapObj b : qq) {
                if (a.equals(b) || heap.mayOverlap(a, b)) return true;
            }
        }
        return false;
    }
    
    public boolean mustAlias(TacOperand p, TacOperand q) {
        // Steensgaard 给出的 alias 是 may-alias；must-alias 需要 extra constraint
        return mayAlias(p, q) && singleTon(p) && singleTon(q);
    }
}
```

### R6.5 Checker Integration（1-2 天）

**改造 4 个 checker 使用 alias/heap info**：

```java
// UseAfterFreeChecker
if (aliasEngine.mayAlias(freedVar, usedVar)) {
    // report USE_AFTER_FREE
}

// NullPtrDereferenceChecker  
if (ptsEngine.pointsTo(derefVar).contains(NULL_LOC)) {
    // report NULL_DEREF
}

// DoubleFreeChecker
if (aliasEngine.mayAlias(firstFreeVar, secondFreeVar)) {
    // report DOUBLE_FREE
}

// MemoryLeakChecker
if (ptsEngine.pointsTo(leakedVar).size() > 0
        && !escapedToCallee(leakedVar)) {
    // report MEMORY_LEAK
}
```

## 5. 里程碑与预期收益

| 里程碑 | 子任务 | 工作量 | 预期 Recall 提升 |
|--------|--------|--------|------------------|
| **M1: 基础设施** | R6.1 (GlobalSSA) | 1.5d | 基础，必备 |
| **M2: Points-To** | R6.2 (Steensgaard) | 1.5d | CWE-401 realloc +5pp |
| **M3: Heap Model** | R6.3 + R6.4 | 3d | CWE-416 realloc +10pp, CWE-119 +20pp |
| **M4: Checker 集成** | R6.5 | 1-2d | 综合 +10-20pp |

**M1+M2**：3 天 → CWE-401/415/416 微提升
**M1+M2+M3**：6 天 → CWE-401/415/416 显著提升，CWE-119 启动
**全部**：8-10 天 → 多个 CWE 突破 90%

## 6. 风险评估

| 风险 | 概率 | 影响 | 缓解 |
|------|------|------|------|
| `TacVar` 改数据结构影响其他模块 | 高 | 高 | 增量迁移：保留 `version` 字段，加 `globalVersion` 字段，checkers 优先看 globalVersion |
| Steensgaard 不够精确（无法 must-alias） | 中 | 中 | 用 Andersen 升级；用户允许 FP |
| Heap model field-sensitive 爆炸 | 中 | 中 | 单层 field 即可；多层 lazy |
| 性能下降（O(n) 变 O(n^3)） | 低 | 高 | pre-init 一次性 build，engine run 时只查询 |
| 跨 TU static var 混淆 | 中 | 中 | 用 `GlobalFunctionId` 命名空间区分 |

## 7. 测试策略

### 7.1 单元测试

每子任务配套单元测试：
- `GlobalSsaBuilderTest`：跨 TU 同名 var 应得同 version
- `PointsToEngineTest`：
  - `int *p, *q; p = q;` → alias(p, q) = true
  - `int *p, *q; p = malloc; q = malloc;` → alias(p, q) = false
- `HeapModelTest`：
  - `struct s *p = malloc; p->x = 5;` → field x 是 sub-obj
- `AliasEngineTest`：mayAlias / mustAlias / mustNotAlias

### 7.2 Juliet 全量 driver 验证

每完成一个 M：
```bash
mvn -pl fathom-dfa test "-Dtest=JulietTestRunner*" 2>&1 | tee r6-mN.log
# 比对 metrics 变化
```

### 7.3 回归基线

R5 末态基线（已记录）：
- CWE-401: 81.1%
- CWE-415: 71.8%
- CWE-416: 86.0%
- CWE-242: 100%
- CWE-338: 100%
- CWE-476: 0.9%（E.1+E.2 后应 ≥ 20%）

R6 不应降低这些。

## 8. 与 R5.E 的关系

R5.E 是 checker 层的 callee-side 增强（局部 1-2 天投入，Recall +30-50pp for CWE-476）。
R6 是数据流层的基础设施（全局 8-10 天投入，多 CWE 受益）。

**推荐路径**：
1. 先做 R5.E（P0+P1，3-4 天）→ CWE-476 0.9% → 50-70%
2. 再做 R6（M1+M2+M3+M4，8-10 天）→ 多 CWE 进一步提升

如果资源受限，**只做 R5.E 也已经达成 R5 系列 70% Recall 目标**。R6 是长期投资。

## 9. 后续（不在 R6 范围）

- **R7**: C++ virtual table 解析（vtable + multiple inheritance）
- **R8**: Recursion depth 限制（cooddy `MAX_RECURSION_DEPTH=4`）
- **R9**: 多线程 / signal handler modeling
- **R10**: C++ template instantiation 完整支持
- **R11**: Datalog-based 跨 checker query（a Datalog-style query language 风格）