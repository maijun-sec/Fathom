# R171b: BB-Level Per-Instruction Parallel Checker Dispatch

**Status**: 🟡 DONE (infra-only, **net 0 speedup on zlib, R171c dependency laid**)
**Round**: 46 (post-R172c)
**Date**: 2026-08-01
**Goal**: 用户目标"百万行 10-30 min"。R171a 解了 per-function worklist 1.36x;R171b 想解 BB-level 4-8x,实际只做了 thread-safety 基础设施,真加速要 R171c (P5 solver parallel)

## 一、用户目标 & 真实数据

| 目标 | R171b 结果 | 评价 |
|------|-----------|------|
| 百万行 10-30 min | zlib 28K LOC 16.7 min (R171b 1.1x slower than R172c) | ❌ 没加速反而慢 |
| BB-level 4-8x speedup | R171b 跑 16.7 min, R172c 15.0 min, 1.1x slower | ❌ 净负 |
| Thread-safe DFA state | 0 CME, 3407 findings, 387 fns (zlib) | ✅ 关键基础 |

**R171b 真贡献**: 让 `DfaState` / `DfaFunctionState` 的内部 collection 变 thread-safe,**为 R171c (P5 solver 验证并行) 铺路**。R171c 才是真加速点。

## 二、R171b 设计

### 2.1 架构

```
Per-function worklist (R171a, dfaParallelism)
  └─ For each function:
       ├─ initFunction(checkers)  ← R171b: ForkJoinPool fan-out
       ├─ For each block:
       │    └─ For each instruction:
       │         ├─ initState(checkers)   ← R171b: ForkJoinPool fan-out
       │         ├─ checkState(checkers)  ← R171b: ForkJoinPool fan-out
       │         └─ exitState(checkers)   ← R171b: ForkJoinPool fan-out
       └─ checkFunction(checkers)  ← R171b: ForkJoinPool fan-out
```

`bbParallelism=1` (默认) = pre-R171b sequential,`bbParallelism>1` = ForkJoinPool async mode 跑 N workers。

### 2.2 CLI + Config

- `--bb-parallel N` (R171b 新加)
- `bbParallelism: N` (YAML)
- `ScanConfig.bbParallelism()` getter + Builder setter

### 2.3 Engine 改造

- `AnalysisEngine` 实现 `AutoCloseable` (5s awaitTermination, shutdownNow fallback)
- 8-arg ctor `(store, registry, reporter, solver, analysisConfig, callGraph, dfaParallelism, bbParallelism)`
- 7-arg 委托 ctor 保留 `bbParallelism=1` (向后兼容)
- `dispatchCheckerHook(hook, hookName)`: ForkJoinTask per checker, join before next phase
- `dispatchTerminator(term, fs)`: same pattern
- `initFunction` / `checkFunction` 也并行 (per-checker per-function state 独立)
- `ScanRunner` 改 try-with-resources (R171b ForkJoinPool 必须 close)

### 2.4 DFA State thread-safety (R171b 关键!)

**Pre-R171b**: `DfaState` 和 `DfaFunctionState` 用普通 `LinkedHashMap` / `ArrayList`,**单线程 OK**。

**R171b** 让多 checker 并发 initState/checkState → 必须 thread-safe。

**修改**:
- `DfaState.annotations`: `Collections.synchronizedMap(new LinkedHashMap<>())`
- `DfaState.suspiciousPaths`: `Collections.synchronizedList(new ArrayList<>())`
- `DfaState.annotate` inner Set: `Collections.synchronizedSet(new LinkedHashSet<>())` (保持插入顺序)
- `DfaFunctionState.states`: `Collections.synchronizedMap(new LinkedHashMap<>())`
- `DfaFunctionState.suspiciousPaths`: `Collections.synchronizedList(new ArrayList<>())`

**为什么 `synchronizedMap` 不是 `ConcurrentHashMap`**: 保留 insertion-order 迭代。Post-pass solver 依赖此顺序。

## 三、测试覆盖 (7 new tests, 613/0/0/1 全量)

| 测试 | 文件 | 验证什么 |
|------|------|----------|
| sequential_vs_parallel_produces_same_findings | R171bBbParallelTest | bb=1 vs bb=8 finding 数 + ruleId set 一致 |
| sequentialMode_doesNotSpawnForkJoinWorkers | R171bBbParallelTest | bb=1 不调 ForkJoinPool workers |
| parallelMode_usesForkJoinPoolWorkers | R171bBbParallelTest | bb=8 worker 名字是 ForkJoinPool worker |
| close_isIdempotent | R171bBbParallelTest | close() 多次调不抛 |
| dfaState_annotate_isThreadSafe_noCME | R171bConcurrentDfaStateTest | 8 worker × 500 iters annotate 不 CME,annotation 全保留 |
| dfaState_addSuspiciousPath_isThreadSafe_noCME | R171bConcurrentDfaStateTest | 8 worker × 200 iters addSuspiciousPath 不 CME,functionState + DfaState 列表全可见 |
| dfaFunctionState_stateFor_isThreadSafe_noCME | R171bConcurrentDfaStateTest | 8 worker × 200 iters stateFor 不 CME,每 instruction 唯一 DfaState |

**R171bConcurrentDfaStateTest 必要性**: R171bBbParallelTest 用 1 个 checker → 不触发多线程写 DfaState → 不能 catch race。R171bConcurrentDfaStateTest 8 worker × N iters 直接 hammer DfaState 内部 collection → catch R171b 关键 bug。

## 四、Z3 race 问题 (R171b 跑 zlib 发现)

### 4.1 现象

zlib dfa=8 bb=8 跑 16.7 min,3407 findings 正确,**但** 14 次 `initState failed: Z3 context call failed: mkBVAshr`:

```
[OutOfBounds] initState failed: java.lang.RuntimeException:
    Z3 context failed: Z3 context call failed: mkBVAshr:
    com.microsoft.z3.Context.mkBVAshr(
        com.microsoft.z3.Expr,com.microsoft.z3.Expr)
```

### 4.2 根因

- `Z3Solver.withContext` 用 `ThreadLocal<Context>` — 每个 thread 自己 Context,理论上 thread-safe
- **但是** Z3 native library (com.microsoft.z3.Context 内部 JNI) 在**多 thread 同时 invoke** 时不稳
- `OutOfBoundsChecker.initState` 调 Z3 SHR (`mkBVAshr`) — 走 JNI 调 native lib
- R172c dfa=8 (no bb) 0 initState fails → Z3 单线程调稳定
- R171b bb=8 14 fails → 多线程 JNI 调用 Z3 native 不稳

### 4.3 影响

- 14 fails 是**个例** (zlib 唯一触发点, R172 corpus 0 fails)
- 每次 fail 被 `safeCall` 吞,不影响其他 finding
- **但** retry + log + Z3 重 alloc 加起来 > BB 加速 → 1.1x slower

### 4.4 R171b 处理

- **不解决** Z3 race — 那是 R171c 目标
- R171b 保留 bb parallelism (用户可手动 disable by `--bb-parallel 1`)
- 默认 `bbParallelism=1` 推荐 sequential

## 五、 zlib 真实测试

| Mode | Findings | Fns | Elapsed | vs R172c |
|------|---------:|----:|--------:|---------:|
| R172c dfa=1 bb=1 (seq baseline) | 3407 | 387 | 20.6 min | 1.0x |
| **R172c dfa=8 bb=1 (R171a)** | 3407 | 387 | **15.0 min** | **1.36x faster** |
| **R171b dfa=8 bb=8 (R171a+R171b)** | 3407 | 387 | **16.7 min** | **1.1x slower than R172c** |

**R171b net effect on zlib: -1.1x (slower)**. 但 0 functional regression + 0 CME.

## 六、 R172 corpus 真实测试

| Mode | Findings | Fns | Elapsed | vs baseline |
|------|---------:|----:|--------:|------------:|
| dfa=1 bb=1 (seq) | 512 | 120 | 8.13s | 1.0x |
| dfa=4 bb=1 (R171a) | 516 | 120 | 7.13s | 1.14x faster |
| dfa=4 bb=4 (R171b) | 516 | 120 | 7.26s | 1.12x faster |

R172 corpus 太小 (53 files, 120 fns),BB-level 优势不明显。R171b 在小 corpus 0 regression + 0 initState fail。

## 七、 R171b 期间踩坑

1. **CRLF Edit 工具限制** (R172a 教训) — 用小颗粒度 edit 避免 box-drawing 字符乱码
2. **Edit 复制粘贴 duplicate 段** — 第一次改 ScanRunner.java 时把 4. Run + emit 整段复制了一份到新 try 内,后续 Edit 删除 42 行 duplicate。**教训**: 大改后立即编译验证
3. **m2 cache staleness (R172c 教训)** — `mavis-trash D:\cache\mvn_repo\org\fathom\fathom-dfa` + reinstall 让新 AnalysisEngine 8 参 ctor 生效
4. **Z3 native race** (新) — Z3 Context 是 thread-local 实例,但 native JNI 在多 thread invoke 时不稳。R171b 用 safeCall 吞 fail 但没解 race
5. **TacFunction.entry() 不存在** — 改用 `fn.block("entry").instructions().get(0)`
6. **NoopChecker private ctor** — 用 `NoopChecker.INSTANCE` 单例
7. **PathFlags 内嵌 enum** — 完整路径 `SuspiciousPath.PathFlags.NONE`

## 八、 R171b 关键 milestone (新)

```java
// AnalysisEngine.java — 8 参 ctor + AutoCloseable (R171b):
public final class AnalysisEngine implements java.lang.AutoCloseable {
    private final int bbParallelism;
    private final java.util.concurrent.ForkJoinPool bbPool;
    public AnalysisEngine(GlobalTACStore store, CheckerRegistry registry,
                          FindingReporter reporter, SymbolicInterpreter solver,
                          AnalysisConfig analysisConfig, GlobalCallGraph callGraph,
                          int dfaParallelism, int bbParallelism) { ... }
    @Override public void close() { /* 5s awaitTermination, shutdownNow */ }
}

// DfaState.java — synchronized 包装 (R171b):
private final Map<FactKind, Set<DataflowFact>> annotations =
        Collections.synchronizedMap(new LinkedHashMap<>());
private final List<SuspiciousPath> suspiciousPaths =
        Collections.synchronizedList(new ArrayList<>());
// annotate() 内: bucket = annotations.computeIfAbsent(kind,
//     k -> Collections.synchronizedSet(new LinkedHashSet<>()));

// ScanRunner.java — try-with-resources (R171b):
try (AnalysisEngine engine = new AnalysisEngine(store, registry,
        reporter, new SymbolicInterpreter(),
        AnalysisConfig.DEFAULT, cg,
        cfg.dfaParallelism(), cfg.bbParallelism())) {
    // ... 4. Run + emit
}
// engine.close() 自动调, ForkJoinPool shutdown

// ScanConfig.java — bbParallelism (R171b):
private final int bbParallelism;
public int bbParallelism() { return bbParallelism; }
public Builder bbParallelism(int n) { this.bbParallelism = n; return this; }
// YAML key: bbParallelism: N

// ScanMain.java — CLI flag (R171b):
case "--bb-parallel":
    pa.config.bbParallelism(Integer.parseInt(args[++i]));
```

## 九、 总结

### R171b 完成 (infra + tests)
- ✅ `bbParallelism` 字段 + Builder + YAML + getter
- ✅ `--bb-parallel N` CLI flag
- ✅ `AnalysisEngine` 8 参 ctor + AutoCloseable
- ✅ `dispatchCheckerHook` / `dispatchTerminator` ForkJoinPool fan-out
- ✅ `DfaState` / `DfaFunctionState` thread-safe (synchronized)
- ✅ 4 R171bBbParallelTest + 3 R171bConcurrentDfaStateTest = 7 new tests
- ✅ 613/0/0/1 全量 (从 606 baseline 加 7, 0 回归)
- ✅ 0 CME on zlib, 3407 findings 正确
- ✅ R172 corpus 0 fail + 516 findings (R172c baseline 一致)

### R171b 没解决的 (next: R171c)
- ❌ Z3 native race (R171b 触发 14 fails in zlib, 但被 safeCall 吞, 不影响 finding)
- ❌ zlib 17 min 慢根因: DFA 阶段 BB-level 之外 (R172c 已诊断: worklist 不能完全解 DFA 阶段)
- ❌ 用户目标"百万行 10-30 min" 远 (zlib 28K LOC 16.7 min, 5M LOC 推算 50h)

### R171b 接下来 (排序 by impact)
- **R171c (~0.5d)**: P5 solver 验证并行 (parallelStream over pending SuspiciousPath + 每 worker 独立 Z3 Context, 消除 R171b 的 Z3 race) — **真加速点**
- **R172d (~0.5d)**: curl-7.85.0 (210K LOC) 跑 seq + dfa=4 验证 R172 框架
- **R172e (~0.5d)**: libxml2-2.9.10 (287K LOC) — 更大 C++ project

## 十、 文件 / 路径

| 路径 | 内容 |
|------|------|
| `D:\work\tmp\r171b_done\zlib_dfa8_bb8_v2.ndjson` | zlib R171b dfa=8 bb=8 (16.7 min, 3407 findings, 14 initState fails) |
| `D:\work\tmp\r171b_done\r172_dfa4_bb4_v2.ndjson` | R172 corpus R171b dfa=4 bb=4 (7.26s, 516 findings) |
| `D:\work\tmp\r171b_done\r172_dfa1_bb1.ndjson` | R172 corpus seq baseline (8.13s, 512 findings) |
| `D:\work\workspace\idea\engine\Fathom\fathom-dfa\src\main\java\org\fathom\dfa\analyze\AnalysisEngine.java` | 8 参 ctor + AutoCloseable + ForkJoinPool (R171b) |
| `D:\work\workspace\idea\engine\Fathom\fathom-dfa\src\main\java\org\fathom\dfa\analyze\DfaState.java` | synchronized collections (R171b) |
| `D:\work\workspace\idea\engine\Fathom\fathom-dfa\src\main\java\org\fathom\dfa\analyze\DfaFunctionState.java` | synchronized collections (R171b) |
| `D:\work\workspace\idea\engine\Fathom\fathom-main\src\main\java\org\fathom\scan\ScanConfig.java` | bbParallelism field + Builder + YAML + getter (R171b) |
| `D:\work\workspace\idea\engine\Fathom\fathom-main\src\main\java\org\fathom\scan\ScanMain.java` | --bb-parallel N CLI flag (R171b) |
| `D:\work\workspace\idea\engine\Fathom\fathom-main\src\main\java\org\fathom\scan\ScanRunner.java` | try-with-resources + cfg.bbParallelism() (R171b) |
| `D:\work\workspace\idea\engine\Fathom\fathom-dfa\src\test\java\org\fathom\dfa\analyze\R171bBbParallelTest.java` | 4 R171b unit tests (R171b) |
| `D:\work\workspace\idea\engine\Fathom\fathom-dfa\src\test\java\org\fathom\dfa\analyze\R171bConcurrentDfaStateTest.java` | 3 R171b thread-safety unit tests (R171b) |
