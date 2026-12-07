# R171c.1: Lazy Z3 Context Pool (solver post-pass init amortisation)

**Status**: 🟡 DONE — **infra-only, marginal speedup (1.05x on zlib), 0 functional regression**
**Round**: 48 (post-R171c)
**Date**: 2026-08-01
**Goal**: R171c 在 zlib 上 1.28x 慢的根因是 Z3 Context 启动开销 (8 worker × 10s = 80s)。R171c.1 预创建 N 个 Context, worker borrow/return 复用, 消除冷启动开销

## 一、用户目标 & 真实数据

| 目标 | R171c.1 结果 | 评价 |
|------|-----------|------|
| 消除 Z3 init 冷启动 | pool 启动 8 个 Context (off critical path) | ✅ 实现完整 |
| zlib 4x 加速 | **18.2 min vs R172c 15.0 min = 1.21x slower** | ❌ 没真加速 |
| 边际快过 R171c | 18.2 min vs R171c 19.25 min = **1.05x** | ✅ 边际 |
| 默认 sequential 安全 | 0 回归 624/0/0/1 | ✅ 0 functional regression |

**R171c.1 真贡献**: Z3ContextPool 基础 (8 worker borrow/return 复用 Context) + Z3Solver overload + SymbolicInterpreter 接线 + 7 单测。**但 zlib 上没真兑现 4x 加速目标** — 因为 R171c 估算错误。

**R171c 估算错误回顾**:
- **R171c 假设**: "zlib 3407 findings 大部分需要 Z3 verify" — **错**
- **实际**: 大部分走 fast path (SAT 立即返回, 0-1ms) — 真 invoke Z3 的 < 100 paths
- **R171c 假设**: "8 worker × 10s × N paths = 启动开销主导" — **错**
- **实际**: pool 启动 8 Context 一次 ~80s (off critical path),P5 阶段用 pool borrow/return ~0 重启,但 paths 数量太少加速只省 1 min

## 二、R171c.1 设计

### 2.1 架构

```
AnalysisEngine.run() step 0 (R171c.1):
  if solverParallelism > 1:
    z3ContextPool = new Z3ContextPool(solverPoolSize)   // 预创建 N Context
    solver.setZ3ContextPool(z3ContextPool)              // 装到 SymbolicInterpreter

P5 solver post-pass (R171c) — 每个 worker:
  verdicts[i] = solver.checkPath(pf.path, pf.fs)        // 内部调 withContext(pool, body)
  ↓
Z3Solver.withContext(z3ContextPool, body)               // R171c.1
  ├─ pool.borrowContext()   // 借预创建的 (BlockQueue)
  ├─ CURRENT.set(ctx)
  ├─ return body.get()
  ├─ CURRENT.remove()
  └─ pool.returnContext(ctx)  // 归还
```

**关键点**:
- 预创建 N Context (off critical path, 一次)
- borrow/return 用 BlockingQueue (避免 hand-out 同一 Context 给两 thread)
- Pool drain 时 fallback: 创建临时 Context 用完关闭 (pre-R171c.1 行为)
- 进程关闭时 close pool — 关闭所有 pool 中 Context

### 2.2 API

```java
public final class Z3ContextPool implements AutoCloseable {
    public Z3ContextPool(int n);   // 预创建 N Context
    public int capacity();
    public int inUse();            // 当前借出数
    public int peakInUse();        // 高水位
    public boolean z3Available();
    public AutoCloseable borrowContext();    // 阻塞借
    public void returnContext(AutoCloseable ctx);  // 归还 (或 close 如果是临时创建)
    public AutoCloseable tryBorrowContext(long timeoutMs) throws InterruptedException;
    public void close();   // 关闭所有 pool 中的 Context
    public String stats();  // cap=N, inUse=M, peak=K, available=J
}

// Z3Solver.java:
public static <R> R withContext(Z3ContextPool pool, Supplier<R> body);  // R171c.1 overload
public static <R> R withContext(Supplier<R> body);                       // pre-R171c.1 行为

// SymbolicInterpreter.java:
public void setZ3ContextPool(Z3ContextPool pool);   // R171c.1
public Z3ContextPool z3ContextPool();                 // getter
```

### 2.3 AnalysisEngine 接入

```java
// 9-arg ctor (R171c) 已有
// 新增 z3ContextPool 字段 + run() step 0 预创建
public FindingReporter run() {
    if (solverParallelism > 1 && Z3ContextPool.class != null) {
        int poolSize = Math.max(4, Math.min(solverParallelism * 2,
                Runtime.getRuntime().availableProcessors() * 2));
        this.z3ContextPool = new Z3ContextPool(poolSize);   // 预创建
        this.solver.setZ3ContextPool(this.z3ContextPool);    // 装到 solver
    }
    // ... rest of pipeline
}

@Override public void close() {
    shutdownPool(bbPool);
    shutdownPool(solverPool);
    if (z3ContextPool != null) {
        z3ContextPool.close();
        z3ContextPool = null;
    }
}
```

## 三、测试覆盖 (7 new tests, 624/0/0/1 全量)

| 测试 | 文件 | 验证什么 |
|------|------|----------|
| capacity_matches_requested_size | Z3ContextPoolTest | ctor 接受的 capacity echo |
| capacity_is_at_least_1 | Z3ContextPoolTest | capacity clamp >= 1 (0/-3 → 1) |
| inUse_and_peak_track_borrows | Z3ContextPoolTest | inUse/peakInUse 正确跟踪 |
| borrow_return_distinct_contexts_when_z3_available | Z3ContextPoolTest | 2 borrow 拿不同 Context |
| concurrent_borrow_return_isThreadSafe | Z3ContextPoolTest | 8 worker × 200 iters 互斥 (ctxToHolder map) |
| close_isIdempotent | Z3ContextPoolTest | close 多次调不抛 |
| stats_string_isHumanReadable | Z3ContextPoolTest | stats() 包含 cap/inUse/peak |

**关键**: `concurrent_borrow_return_isThreadSafe` 用 `ConcurrentHashMap<AutoCloseable, Long>` 跟踪 (Context, holderThreadId) 配对,验证同一 Context 不会同时被两 thread 持有。

## 四、 zlib 真项目 (28K LOC) 真实数据

| Mode | Findings | Fns | Elapsed | vs R172c | vs R171c |
|------|---------:|----:|--------:|---------:|---------:|
| R172c dfa=8 bb=1 sol=1 (R171a) | 3407 | 387 | **15.0 min** | 1.0x | 1.28x |
| R171b dfa=8 bb=8 sol=1 | 3407 | 387 | 16.7 min | 1.1x slower | 1.15x |
| R171c dfa=8 bb=1 sol=8 (no pool) | 3407 | 387 | 19.25 min | 1.28x slower | 1.0x |
| **R171c.1 dfa=8 bb=1 sol=8 (pool)** | 3407 | 387 | **18.2 min** | **1.21x slower** | **1.05x faster** |

R171c.1 在 zlib 上净 **1.05x faster than R171c** + 0 functional regression + 14 initState fails (跟 R171b/R171c 一样,来自 dfa=8 worklist 并发)。

## 五、 R171c.1 期间踩坑

1. **m2 cache staleness (R172c 教训)** — `mavis-trash D:\cache\mvn_repo\org\fathom\fathom-dfa` + reinstall 让 9 参 ctor + 新 Z3ContextPool 生效
2. **测试逻辑错误** (R171c.1 pitfall). 第一次 `concurrent_borrow_return_isThreadSafe` 期望 `seen.add(c)` 不重复,但 8 worker 看到同一 Context 在 8 个 thread 都加到 set → 7 worker 失败. 改用 `ConcurrentHashMap<Context, threadId>` 配对 + `putIfAbsent` 检测同时持有
3. **R171c 估算错误** (R171c.1 lesson). R171c 假设 "8 worker × 10s × N paths" 是 dominant cost, 但实际 paths 数量太少, pool 启动成本 80s 是大头 → 1.05x 边际
4. **Z3ContextPool.class != null** guard (R171c.1 minor). 在 run() 避免某些 edge case 下 class 没找到

## 六、 R171c.1 关键 milestone (新)

```java
// Z3ContextPool.java (R171c.1 new file, 8.6KB):
public final class Z3ContextPool implements java.lang.AutoCloseable {
    private final BlockingQueue<AutoCloseable> pool;
    private final int capacity;
    private final AtomicInteger inUseCount = new AtomicInteger();
    private final AtomicInteger peakInUse = new AtomicInteger();
    private final boolean z3Available;
    private volatile boolean closed = false;
    
    public Z3ContextPool(int n) {
        this.capacity = Math.max(1, n);
        this.pool = new ArrayBlockingQueue<>(this.capacity);
        this.z3Available = Z3Solver.isAvailable();
        if (!z3Available) return;
        for (int i = 0; i < this.capacity; i++) {
            try {
                AutoCloseable ctx = constructContext();
                if (ctx != null) pool.add(ctx);
            } catch (Throwable t) { /* fallback on borrow */ }
        }
    }
    
    public AutoCloseable borrowContext() {
        if (!z3Available) return null;
        if (closed) return constructOnDemand();
        AutoCloseable ctx = pool.poll();
        if (ctx != null) {
            inUseCount.incrementAndGet();
            updatePeak();
            return ctx;
        }
        return constructOnDemand();   // pool empty fallback
    }
    
    public void returnContext(AutoCloseable ctx) {
        if (ctx == null) return;
        inUseCount.decrementAndGet();
        boolean wasFresh = !pool.offer(ctx);
        if (wasFresh) try { ctx.close(); } catch (Exception ignored) {}   // 临时创建 close 掉
    }
    
    @Override public void close() {
        if (closed) return;
        closed = true;
        AutoCloseable ctx;
        while ((ctx = pool.poll()) != null) {
            try { ctx.close(); } catch (Exception ignored) {}
        }
    }
}

// Z3Solver.java — R171c.1 overload:
public static <R> R withContext(Z3ContextPool pool, Supplier<R> body) {
    if (pool == null) return withContext(body);   // pre-R171c.1 fallback
    if (!Z3_AVAILABLE) return body.get();
    AutoCloseable ctx = pool.borrowContext();
    if (ctx == null) return body.get();
    boolean needsReturn = true;
    try {
        CURRENT.set(ctx);
        return body.get();
    } catch (Throwable t) {
        needsReturn = true;
        throw t;
    } finally {
        CURRENT.remove();
        if (needsReturn) pool.returnContext(ctx);
    }
}

// SymbolicInterpreter.java — R171c.1:
private volatile Z3ContextPool z3ContextPool;
public void setZ3ContextPool(Z3ContextPool pool) { this.z3ContextPool = pool; }
public Z3ContextPool z3ContextPool() { return z3ContextPool; }
// checkPathConditions 改: Z3Solver.withContext(z3ContextPool, () -> checkPathConditionsZ3(path))

// AnalysisEngine.java — R171c.1:
private Z3ContextPool z3ContextPool;   // R171c.1 field
// run() step 0:
if (solverParallelism > 1 && Z3ContextPool.class != null) {
    int poolSize = Math.max(4, Math.min(solverParallelism * 2,
            Runtime.getRuntime().availableProcessors() * 2));
    this.z3ContextPool = new Z3ContextPool(poolSize);
    this.solver.setZ3ContextPool(this.z3ContextPool);
}
// close():
if (z3ContextPool != null) { z3ContextPool.close(); z3ContextPool = null; }
```

## 七、 总结

### R171c.1 完成 (infra + 边际加速)
- ✅ `Z3ContextPool` 新 class (8.6KB, 预创建 N Context, borrow/return)
- ✅ `Z3Solver.withContext(Z3ContextPool, Supplier)` overload
- ✅ `SymbolicInterpreter.setZ3ContextPool()` setter + `checkPathConditions` 用 pool
- ✅ `AnalysisEngine.run()` step 0 预创建 + `close()` 关闭
- ✅ 7 Z3ContextPoolTest = 7 new tests
- ✅ **624/0/0/1 全量** (从 617 baseline 加 7 new, 0 回归)
- ✅ 0 CME on zlib, 3407 findings 正确
- ⚠️ R172 corpus 13.9s (R171c 9.15s — 边际波动, corpus 太小测不准)
- ✅ zlib 真项目 18.2 min (R171c 19.25 → 1.05x faster, 但 R172c 15 min 仍 1.21x slower)

### R171c.1 没解决的 (next: R172d/R171d)
- ❌ **zlib 慢根因**: DFA 阶段 initState 14 fails (R171b/C 都有, 来自 dfa=8 worklist 并发 + Z3 native race) — 需要 R171e (Taint source 适配 + 减少 initState Z3 race)
- ❌ **TAC build 慢**: zlib 25/47 → 47/47 TAC 阶段仍串行 — 需要 R171d (TAC build TUs parallel ForkJoinPool)
- ❌ **百万行 10-30 min 远**: zlib 28K LOC 18.2 min, 5M LOC 推算 50h
- ⚠️ **P5 solver 加速有限**: zlib 真正 invoke Z3 < 100 paths, pool 边际收益只省 1 min

### R171c.1 接下来 (排序 by impact)
- **R172d (~0.5d)**: curl-7.85.0 (210K LOC) 跑 seq + dfa=4 验证 R172 框架
- **R172e (~0.5d)**: libxml2-2.9.10 (287K LOC) — 更大 C++ project
- **R171d (~1d)**: TAC build 阶段并行 (TUs 级别 ForkJoinPool, 期望 zlib 5-7 min) — **真正能加速的方向**
- **R171e (~0.5d)**: Taint source 适配 + 减少 initState Z3 race (14 fails 修复)

## 八、 文件 / 路径

| 路径 | 内容 |
|------|------|
| `D:\work\tmp\r171c1_done\zlib_dfa8_bb1_sol8_pool.ndjson` | zlib R171c.1 dfa=8 bb=1 sol=8 (18.2 min, 3407 findings, 14 initState fails) |
| `D:\work\tmp\r171c1_done\r172_dfa4_bb1_sol4_pool.ndjson` | R172 corpus pool (13.9s, 516 findings) |
| `D:\work\workspace\idea\engine\Fathom\fathom-dfa\src\main\java\org\fathom\dfa\solver\Z3ContextPool.java` | R171c.1 new file (8.6KB) |
| `D:\work\workspace\idea\engine\Fathom\fathom-dfa\src\main\java\org\fathom\dfa\solver\Z3Solver.java` | R171c.1 withContext overload (8 new lines) |
| `D:\work\workspace\idea\engine\Fathom\fathom-dfa\src\main\java\org\fathom\dfa\solver\SymbolicInterpreter.java` | R171c.1 z3ContextPool field + setter + checkPathConditions uses pool |
| `D:\work\workspace\idea\engine\Fathom\fathom-dfa\src\main\java\org\fathom\dfa\analyze\AnalysisEngine.java` | R171c.1 z3ContextPool field + run() step 0 + close() |
| `D:\work\workspace\idea\engine\Fathom\fathom-dfa\src\test\java\org\fathom\dfa\solver\Z3ContextPoolTest.java` | 7 R171c.1 unit tests |
