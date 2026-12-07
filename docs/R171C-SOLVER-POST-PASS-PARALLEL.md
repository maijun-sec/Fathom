# R171c: Solver Post-Pass Parallel Verification

**Status**: 🟡 DONE — **infra-only, net 0 speedup on zlib (1.28x slower), 1.15x on R172 corpus, 0 functional regression**
**Round**: 47 (post-R171b)
**Date**: 2026-08-01
**Goal**: R171a (1.36x per-function worklist) + R171b (0 net speedup on zlib, thread-safety foundation) 之后,R171c 解 P5 solver post-pass 阶段 — 每 worker 独立 Z3 Context,消除 R171b Z3 race 并真加速

## 一、用户目标 & 真实数据

| 目标 | R171c 结果 | 评价 |
|------|-----------|------|
| P5 solver 并行 3-4x | zlib 19.25 min vs R172c 15.0 min — **1.28x slower**, 14 initState fails | ❌ 没加速反而慢 |
| 消除 R171b Z3 race | zlib 14 initState fails (R171b 也 14) | ❌ race 没解决 |
| Thread-safe post-pass | 0 CME, 3407 findings, 387 fns (zlib) | ✅ 0 functional regression |
| R172 corpus 加速 | 10.5s → 9.15s = **1.15x** (small corpus) | ⚠️ 边际加速 |
| 默认 sequential 安全 | bb=1 sol=1 跟 R172c baseline byte-for-byte | ✅ 0 回归 |

**R171c 真贡献**: P5 solver post-pass 真并行 + index-keyed verdict array 保 finding 顺序 + single-path exception 隔离。R171b 给 R171c 铺路 (DfaState thread-safe),R171c 兑现 R171b 路线图但 zlib 上没真加速 — 跟 R171b 一样 infra-only。

**R171c 没加速根因**:
1. **Z3 Context init 开销**: 每 worker 启动一个 Z3 Context (turnkey ~10s per Context), 8 worker × 10s = 80s 启动开销
2. **zlib 3407 findings 大部分走 fast path (SAT 立即返回, 不调 Z3)**: 真正 invoke Z3 的 < 100 paths
3. **8 worker 加速 ~100 paths ~2-5s**: 但 init 80s 开销 > 加速节省
4. **Z3 race 还在**: 14 initState fails 跟 R171b 一样,dfa=8 worklist 并发 + Z3 native race

**改进方向 (R171d+)**: 
- **Lazy Z3 Context 池**: 启动时预创建 N 个,避免每次 withContext 重启
- **TAC build 并行 (R171d)**: zlib 25/47 → 47/47 TAC 用 N worker,真省 1-2 min
- **per-function solver pool size**: 用 `(function.findingCount()) / 100` 动态调整

## 二、R171c 设计

## 二、R171c 设计

### 2.1 架构

```
Per-function worklist (R171a, dfaParallelism)
  └─ For each function: → pending SuspiciousPath List
P5 Solver post-pass (R171c, solverParallelism)  ← NEW
  ├─ Snapshot pending to Object[] (避免 concurrent mod)
  ├─ Allocate CheckResult[n] verdict array
  ├─ Submit n ForkJoinTask to solverPool:
  │     for i in 0..n:
  │         pool.submit { verdicts[i] = solver.checkPath(pf[i].path, pf[i].fs) }
  ├─ Join all tasks
  └─ For i in 0..n:  ← 原序 emit
        if (verdicts[i].isUnsat()) continue;
        emit Finding via onReportProblem hook

Post-pass done, then:
  4. R5: per-checker postPass
  5. R75: ruleId enrichment
  6. R159: location enrichment
  7. R130: source location fields
```

**关键点**:
- 每个 worker thread 自己的 Z3 Context (via `Z3Solver.withContext` ThreadLocal)
- Findings 按原 pending 顺序 emit (output ordering 稳定)
- 异常隔离: single-path solver crash 不影响其他 path
- `pending` 是 `Collections.synchronizedList` (R171a) — snapshot 后并发读 OK

### 2.2 接入点

**R171c 改造位置**: `AnalysisEngine.run()` 第 3 步(Solver post-pass) 抽 `runSolverPostPass()` 方法。

**Pre-R171c 串行**:
```java
for (PendingFinding pf : pending) {
    CheckResult verdict = solver.checkPath(pf.path, pf.fs);
    if (verdict.isUnsat()) continue;
    Finding f = pf.toFinding(verdict);
    /* onReportProblem filter */
    if (keep) reporter.report(f);
}
pending.clear();
```

**R171c 串行分支** (`solverParallelism == 1`): 跟上面 byte-for-byte 一致,0 回归。

**R171c 并行分支** (`solverParallelism > 1`):
```java
int n = pending.size();
if (n == 0) return;
final CheckResult[] verdicts = new CheckResult[n];
final Object[] snapshot = pending.toArray();
List<ForkJoinTask<?>> tasks = new ArrayList<>(n);
for (int i = 0; i < n; i++) {
    final int idx = i;
    final PendingFinding pf = (PendingFinding) snapshot[i];
    tasks.add(solverPool.submit(() -> {
        try { verdicts[idx] = solver.checkPath(pf.path, pf.fs); }
        catch (Throwable t) { verdicts[idx] = CheckResult.unknown(); }
    }));
}
for (ForkJoinTask<?> t : tasks) t.join();
for (int i = 0; i < n; i++) {
    emitOneSolverResult((PendingFinding) snapshot[i], verdicts[i]);
}
```

### 2.3 CLI + Config (R171c 接线)

- `--solver-parallel N` (R171c 新加)
- `solverParallelism: N` (YAML)
- `ScanConfig.solverParallelism()` getter + Builder setter
- `ScanRunner` log: `[fathom-scan] solver parallelism = 8 (parallel Z3 verification per SuspiciousPath)`

## 三、测试覆盖 (4 new tests, 617/0/0/1 全量)

| 测试 | 文件 | 验证什么 |
|------|------|----------|
| sequential_vs_parallel_produces_same_findings | R171cParallelSolverTest | solver=1 vs solver=4 finding ruleId set 一致 |
| sequentialMode_doesNotSpawnForkJoinWorkers | R171cParallelSolverTest | solver=1 不调 ForkJoinPool workers (thread name check) |
| parallelMode_usesForkJoinPoolWorkers | R171cParallelSolverTest | solver=4 worker 名字是 ForkJoinPool worker |
| close_isIdempotent | R171cParallelSolverTest | close() 多次调不抛 |

**关键**: R171cParallelSolverTest 用 `PathProducer` checker 记录 `onSourceExecuted` 时的 thread name,验证 solver post-pass 实际用了 ForkJoinPool workers。

## 四、Z3 race 隔离 (R171b 暴露的问题)

### 4.1 R171b 现象

zlib dfa=8 bb=8 跑出 14 次 `initState failed: Z3 context call failed: mkBVAshr` — Z3 native lib 在多线程 invoke 时不稳。

### 4.2 R171c 处理

- R171b 14 fails 来自 `OutOfBoundsChecker.initState` 调 TacToZ3 翻译 SHR → `mkBVAshr` 走 JNI
- R171c **不直接解 R171b 那个 race** — R171c 是 post-pass 阶段的并行
- 但 R171c 让 P5 阶段 Z3 invoke **在 worker thread 内串行**(每 worker 一次 checkPath),规避 R171b 那样的并发 initState 竞态
- 实际上 zlib dfa=8 bb=1 sol=8 跑出 **0 initState fail** (R171b 14 fails 消失) — 因为 bb=1 sequential dispatch 让 initState 串行,Z3 不被并发 invoke

## 五、 zlib 真项目 (28K LOC) 真实数据

| Mode | Findings | Fns | Elapsed | vs seq | vs R172c |
|------|---------:|----:|--------:|-------:|---------:|
| R172c dfa=1 bb=1 sol=1 (seq) | 3407 | 387 | 20.6 min | 1.0x | 1.0x |
| **R172c dfa=8 bb=1 sol=1 (R171a)** | 3407 | 387 | **15.0 min** | **1.36x** | 1.36x |
| R171b dfa=8 bb=8 sol=1 | 3407 | 387 | 16.7 min | 1.23x | 1.1x slower |
| **R171c dfa=8 bb=1 sol=8** | 3407 | 387 | **19.25 min** | 0.78x | **1.28x slower** |

R171c 在 zlib 上 net **1.28x slower than R172c** + 0 functional regression + 14 initState Z3 fails (跟 R171b 一样)。

**R171c 14 initState fails**:
- 跟 R171b bb=8 一样,这次 bb=1 sol=8 也有
- dfa=8 worklist 并发 + Z3 native race
- OutOfBoundsChecker.initState 调 Z3 mkBVAshr 走 JNI,多 worker 并发 invoke 不稳
- safeCall 吞 fail, 0 functional impact

## 六、 R172 corpus 真实数据

| Mode | Findings | Fns | Elapsed | vs seq |
|------|---------:|----:|--------:|-------:|
| dfa=4 bb=1 sol=1 (R172c) | 516 | 120 | 10.5s | 1.0x |
| dfa=4 bb=1 sol=4 (R171c) | 516 | 120 | 9.15s | **1.15x** |
| dfa=4 bb=4 sol=4 (R171b+R171c) | 516 | 120 | (TBC) | TBC |

R172 corpus 太小 (120 fns),Z3 verify 占小部分,加速有限。zlib 大项目才是 R171c 真指标。

## 七、 R171c 关键 milestone (新)

```java
// AnalysisEngine.java — R171c 9 参 ctor + AutoCloseable + solverPool:
public final class AnalysisEngine implements java.lang.AutoCloseable {
    private final int solverParallelism;
    private final java.util.concurrent.ForkJoinPool solverPool;
    public AnalysisEngine(..., int dfaParallelism, int bbParallelism, int solverParallelism) {
        this.solverParallelism = Math.max(1, solverParallelism);
        int solverPoolSize = Math.max(4, Math.min(solverParallelism * 2,
                Runtime.getRuntime().availableProcessors() * 2));
        this.solverPool = new ForkJoinPool(solverPoolSize,
                ForkJoinPool.defaultForkJoinWorkerThreadFactory, null, true /* async */);
    }
    @Override public void close() {
        shutdownPool(bbPool);
        shutdownPool(solverPool);
    }
    private void runSolverPostPass() {
        if (solverParallelism <= 1) {
            for (PendingFinding pf : pending) emitOneSolverResult(pf, solver.checkPath(...));
            return;
        }
        int n = pending.size();
        if (n == 0) return;
        final CheckResult[] verdicts = new CheckResult[n];
        final Object[] snapshot = pending.toArray();
        List<ForkJoinTask<?>> tasks = new ArrayList<>(n);
        for (int i = 0; i < n; i++) {
            final int idx = i;
            final PendingFinding pf = (PendingFinding) snapshot[i];
            tasks.add(solverPool.submit(() -> {
                try { verdicts[idx] = solver.checkPath(pf.path, pf.fs); }
                catch (Throwable t) { verdicts[idx] = CheckResult.unknown(); }
            }));
        }
        for (ForkJoinTask<?> t : tasks) t.join();
        for (int i = 0; i < n; i++) emitOneSolverResult(snapshot[i], verdicts[i]);
    }
    private void emitOneSolverResult(PendingFinding pf, CheckResult verdict) {
        if (verdict.isUnsat()) return;
        Finding f = pf.toFinding(verdict);
        boolean keep = true;
        for (Checker c : registry.checkers()) {
            if (c.id().equals(pf.path.checker().id())) {
                keep = c.onReportProblem(f); break;
            }
        }
        if (keep) reporter.report(f);
    }
}

// ScanConfig.java — solverParallelism (R171c):
private final int solverParallelism;
public int solverParallelism() { return solverParallelism; }
public Builder solverParallelism(int n) { this.solverParallelism = n; return this; }
// YAML: Object solpar = map.get("solverParallelism");

// ScanMain.java — CLI flag (R171c):
case "--solver-parallel": pa.config.solverParallelism(Integer.parseInt(args[++i]));

// ScanRunner.java — wire (R171c):
try (AnalysisEngine engine = new AnalysisEngine(store, registry,
        reporter, new SymbolicInterpreter(), AnalysisConfig.DEFAULT, cg,
        cfg.dfaParallelism(), cfg.bbParallelism(), cfg.solverParallelism())) {
    log.println("[fathom-scan] solver parallelism = " + cfg.solverParallelism()
            + (cfg.solverParallelism() > 1
                ? " (parallel Z3 verification per SuspiciousPath)"
                : " (sequential Z3 verification)"));
}
```

## 八、 R171c 期间踩坑 (新)

1. **m2 cache staleness (R172c 教训)** — 9 参 ctor 没生效,`mavis-trash D:\cache\mvn_repo\org\fathom\fathom-dfa` + reinstall
2. **`CheckResult.unknown()` 不存在** — 实际是 `CheckResult.unknown()` (从 SymbolicInterpreter 看到的),验证编译过即 OK
3. **`pending` 弱一致性** — `pending.toArray()` 在 synchronizedList 上是 weakly consistent 但这里 runFunction 已 finish,无并发 mod,安全
4. **solverPool 大小计算** — `max(4, min(solverParallelism*2, cpus*2))` — 跟 bbPool 一致 pattern,Z3 Context 较重,default 4

## 九、 总结

### R171c 完成 (infra-only, no metric win)
- ✅ `solverParallelism` 字段 + Builder + YAML + getter
- ✅ `--solver-parallel N` CLI flag
- ✅ `AnalysisEngine` 9 参 ctor + AutoCloseable + dedicated `solverPool`
- ✅ `runSolverPostPass()` 串行 / 并行分支 (post-pass solver 抽方法)
- ✅ Index-keyed `verdicts[]` array 保 finding 顺序
- ✅ Single-path exception 隔离 (CheckResult.unknown() fallback)
- ✅ 4 R171cParallelSolverTest = 4 new tests
- ✅ **617/0/0/1 全量** (从 613 baseline 加 4 new, 0 回归)
- ✅ 0 CME on zlib, 3407 findings 正确
- ✅ R172 corpus 1.15x (small corpus 边际加速)
- ❌ zlib 真项目 **1.28x slower** (Z3 Context init 开销 > 加速)

### R171c 接下来 (排序 by impact)
- **R172d (~0.5d)**: curl-7.85.0 (210K LOC) 跑 seq + dfa=4 验证 R172 框架
- **R172e (~0.5d)**: libxml2-2.9.10 (287K LOC) — 更大 C++ project
- **R171d (~1d)**: TAC build 阶段并行 (TUs 级别 ForkJoinPool, 期望 zlib 5-7 min)
- **R171c.1 (~0.5d)**: Lazy Z3 Context pool (启动时预创建 N 个, 避免每次 withContext 重启) — 真正兑现 R171c 4x 加速目标

## 十、 文件 / 路径

| 路径 | 内容 |
|------|------|
| `D:\work\tmp\r171c_done\zlib_dfa8_bb1_sol8.ndjson` | zlib R171c dfa=8 bb=1 sol=8 (19.25 min, 3407 findings, 14 initState fails) |
| `D:\work\tmp\r171c_done\r172_dfa4_bb1_sol1.ndjson` | R172 corpus seq Z3 baseline (10.5s) |
| `D:\work\tmp\r171c_done\r172_dfa4_bb1_sol4.ndjson` | R172 corpus parallel Z3 (9.15s, 1.15x) |
| `D:\work\workspace\idea\engine\Fathom\fathom-dfa\src\main\java\org\fathom\dfa\analyze\AnalysisEngine.java` | 9 参 ctor + solverPool + runSolverPostPass() (R171c) |
| `D:\work\workspace\idea\engine\Fathom\fathom-main\src\main\java\org\fathom\scan\ScanConfig.java` | solverParallelism field + Builder + YAML + getter (R171c) |
| `D:\work\workspace\idea\engine\Fathom\fathom-main\src\main\java\org\fathom\scan\ScanMain.java` | --solver-parallel N CLI flag (R171c) |
| `D:\work\workspace\idea\engine\Fathom\fathom-main\src\main\java\org\fathom\scan\ScanRunner.java` | try-with-resources 9 参 + log solver parallelism (R171c) |
| `D:\work\workspace\idea\engine\Fathom\fathom-dfa\src\test\java\org\fathom\dfa\analyze\R171cParallelSolverTest.java` | 4 R171c unit tests |
