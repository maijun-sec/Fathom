# R171: Parallel Data-Flow Analysis (完整设计 + 内存预算)

**Status**: 🟡 R171a DONE / R171b+c 待实施
**Round**: 41 (post-R170)
**User directive**: 并行化分析框架 + 真实项目验证
**Target**: 百万行 10-30 min，500万行 1h

## 〇、R171 状态总览

| 阶段 | 内容 | 状态 | 测试 | 备注 |
|------|------|------|------|------|
| **R171a** | 函数间 worklist (Kahn, callees-before-callers) | ✅ DONE | 9/9 R171WorklistTest + 602/0/0/1 全量 | `--dfa-parallel N` CLI flag + cycle fallback |
| R171b | 函数内 BB-level + insn-level 摘要并行 | 📋 TODO | — | BB-RPO + intra-BB reverse (P4 阶段 ②) |
| R171c | Solver 验证并行 (P5 阶段 ③) | 📋 TODO | — | parallelStream over pending findings |
| R172 | 真实项目 sqlite 验证 (POC 已经在跑) | 📋 TODO | — | D:\work\benchmarks\oss-srcs\sqlite ~700K LOC |

R171a 关键发现、坑、修复方案见 §14-§16 末尾增补。

## 一、整体架构：5 个可并行阶段

Fathom 数据流分析（DFA）pipeline 拆成 5 个阶段，每阶段独立可并行：

```
┌─────────┐   ┌─────────┐   ┌─────────┐   ┌─────────┐   ┌─────────┐
│  P1     │   │  P2     │   │  P3     │   │  P4     │   │  P5     │
│  Parse  │ → │ TAC     │ → │ Call    │ → │ DFA     │ → │ Solver  │
│  AST    │   │ Build   │   │ Graph   │   │ Analysis│   │ Verify  │
│         │   │         │   │         │   │         │   │         │
│ per-file│   │ per-TU  │   │ global  │   │ per-fn  │   │ per-path│
└─────────┘   └─────────┘   └─────────┘   └─────────┘   └─────────┘
                  ↑              ↑              ↑             ↑
                已并行         已有数据        **R171**     **R171**
                ForkJoin       (sequential)   改造点        改造点
```

P3 (call graph) 一次构建、单次使用，无并行需求。
P1, P2 已经有并行实现（ParseOptions.parallel, ScanConfig.parallelism）。
**R171 改造点 = P4 (DFA Analysis) + P5 (Solver)**。

## 二、用户给的并行规则

> ① 想办法把分析并行起来，按理来说，只要其所有的 callee 都完成了分析，或者本身不存在 callee，就可以进行分析
> ② 单个函数内部，也应该根据 basicblock 逆序，然后单个 basicblock 内部再逆序来进行摘要分析
> ③ 在最后发现可能的问题后，再正向汇总分析一把，确定特定缺陷是否确实存在
> ④ 上面的第①步、第③步 等，均可以考虑并行起来

→ 对应 3 个并行改造点：
- **R171a**: P4 阶段 ① — 函数间 worklist (callees 先于 callers，callers 之间并行)
- **R171b**: P4 阶段 ② — 函数内 BB-level + insn-level 摘要并行
- **R171c**: P5 阶段 ③ — 正向汇总+solver 验证并行

## 三、内存预算

百万行 ≈ 20MB 源码，5 千万行 ≈ 1GB 源码。考虑 Fathom TAC 膨胀系数 ~10x：

| 数据结构 | 单 TU 占用 (估) | 100 TU 总量 | 1M LOC 项目 | 5M LOC 项目 |
|---------|---------------|-------------|-------------|-------------|
| 源码文件 (`.c`) | 1KB-1MB | 10-100MB | 200MB-2GB | 1-10GB |
| AST 节点 | 源码 ×3-5 | 30-500MB | 0.6-10GB | 3-50GB |
| TAC IR | 源码 ×10 | 100MB-1GB | 2-20GB | 10-100GB |
| Call Graph 节点 | 1KB/func | 1MB | 100MB | 500MB |
| Function Summary | 1KB/func | 1MB | 100MB | 500MB |
| Findings (live) | 0.5KB/finding | 5MB | 500MB | 2.5GB |
| **DFA check state** (per-fn) | 0.5MB-5MB | 5-50MB | 50-500MB | 250MB-2.5GB |
| **总内存峰值** | | | **~10-30GB** | **~50-150GB** |

### 内存控制策略

1. **不缓存全部 DFA check state**: 每个 function 分析完，立即 release `DfaFunctionState`
2. **TAC 按需加载**: 不用 `InMemoryGlobalTACStore` (全内存)，改 `DiskBackedGlobalTACStore`
3. **P4.② 的 per-BB summary cache**: 限制 max BBs (e.g. 10000 BBs/function 上限)
4. **P5 阶段 batch 处理**: pending findings 分批 validate，限制 batch size (e.g. 100/batch)
5. **GC 调优**: G1GC + `-Xmx` 软上限 (e.g. 16GB)，避免 OOM
6. **off-heap** (后期): TAC 用 Chronicle Map / direct ByteBuffer

## 四、R171a — 函数间 worklist (callgraph-level parallelism)

### 4.1 算法 (worklist-based bottom-up inter-procedural)

```
伪代码:
1. Compute SCCs(callGraph)              // Tarjan, O(V+E)
2. Build SCC-DAG (callee-SCC → caller-SCC edges)
3. remainingCount[scc] = number of distinct callee-SCCs
4. worklist = leaf SCCs (remainingCount = 0)
5. while worklist not empty:
     scc = worklist.pop()
     analyze SCC:   // SCC 内 functions 串行
       for f in scc.funs:
         runFunction(f)                 // 每个 function 一次 DFA
     for callerScc in SCC-DAG.successors(scc):
       remainingCount[callerScc] -= 1
       if remainingCount[callerScc] == 0:
         worklist.push(callerScc)
6. (P5 阶段: pending findings → solver 验证, see 4c)
```

### 4.2 并行版 (多 worker)

```
伪代码:
ExecutorService pool = newFixedThreadPool(parallelism)
ConcurrentLinkedQueue<GlobalFunctionId> worklist
CountDownLatch done = new CountDownLatch(totalFuncs)

for f in leafFuncs:
  pool.submit(() -> {
    runFunction(f)
    decrementCallers(f)
    if (callerWorklistReady) pool.submit(caller)
    done.countDown()
  })
done.await()
```

### 4.3 线程安全审计

| 共享对象 | 当前 | 改造 |
|---------|------|------|
| `FindingReporter.findings` | `CopyOnWriteArrayList` ✓ | 不动 |
| `AnalysisEngine.pending` | `ArrayList` ✗ | `Collections.synchronizedList` |
| `CheckerContext` | 部分 read-only | 改用 `ConcurrentHashMap` for caching |
| `DfaFunctionState` | per-fn 独立 ✓ | 不动 |
| `TAC store` | read-only post-build ✓ | 不动 |
| `Checker.initFunction/checkState` | 假设无跨 function 共享 | 加 javadoc 警告 + unit test |

### 4.4 关键问题

- **SCC 内串行**: cycle (递归函数) 不能并行，串行处理
- **callers 可能多**: 一个 func 被 100 个 caller 调用，全部 caller 都进入 worklist
- **memory 爆炸**: 1000 个 function 同时在 worklist，每个有自己的 DFA state → 改用 bounded queue

### 4.5 内存友好的 worklist

```java
class BoundedWorklist {
  private final BlockingQueue<GlobalFunctionId> queue;
  private final Semaphore available = new Semaphore(MAX_INFLIGHT);
  
  void enqueue(GlobalFunctionId fid) {
    if (available.tryAcquire()) {
      queue.offer(fid);
    } else {
      // backpressure: park caller until a slot frees
      available.acquire();
      queue.offer(fid);
    }
  }
  
  GlobalFunctionId dequeue() {
    GlobalFunctionId fid = queue.poll();
    if (fid != null) return fid;
    return null;
  }
  
  void finishOne() {
    available.release();
  }
}
```

`MAX_INFLIGHT = parallelism × 2` (typical 16-32) 控制并发 DFA state 内存。

## 五、R171b — 函数内 BB-level + insn-level 摘要并行 (intra-function parallelism)

### 5.1 算法 (BB-RPO + intra-BB reverse)

```
伪代码 (单 function):
Phase A: BB-summary (reverse post-order, intra-BB reverse insn)
  worklist = BBs in post-order (leaves first)
  parallel for each BB in worklist:
    summary[bb] = computeSummary(bb, predecessors' summaries)
  barrier()
Phase B: forward walk emit findings
  parallel for each BB:
    emitFindings(bb, summary[bb])
```

### 5.2 关键 insight

- **BB-summary 阶段可完全并行** (BB 之间无数据依赖)
- **intra-BB 顺序**: 摘要阶段按 insn 逆序；emit 阶段按 insn 正序
- **memory 友好**: 每个 BB summary 仅 1-10KB, 1000 BB/func × 10KB = 10MB
- **瓶颈在 checker**: 复杂 checker (IntegerOverflow with Z3) 才是 hot path

### 5.3 实施

```java
void runFunction(GlobalFunctionId fid) {
  TacFunction function = ...;
  DfaFunctionState fs = ...;
  
  // Phase A: BB summary (parallel)
  List<TacBasicBlock> postOrder = computePostOrder(function);
  ConcurrentMap<TacBasicBlock, BBState> bbState = new ConcurrentHashMap<>();
  ForkJoinPool bbPool = new ForkJoinPool(bbParallelism);
  bbPool.submit(() ->
    postOrder.parallelStream().forEach(bb -> {
      BBState s = computeBBSummary(bb, bbState);  // reverse insn
      bbState.put(bb, s);
    })
  ).get();
  
  // Phase B: forward emit (parallel)
  bbPool.submit(() ->
    function.blocks().parallelStream().forEach(bb -> {
      emitFindings(bb, bbState.get(bb), fs);  // forward insn
    })
  ).get();
}
```

### 5.4 内存开销

- `bbState`: 1000 BBs × 10KB = 10MB per function
- 并发 16 个 function: 160MB (acceptable)
- 完了立即释放 (function 分析完就 clear)

## 六、R171c — Solver 验证并行 (post-pass parallelism)

### 6.1 算法

```
P5 阶段: pending findings (after R171a + R171b)
  parallelStream over pending:
    for pf in pending:
      verdict = solver.checkPath(pf.path, pf.fs)
      if !verdict.unsat:
        Finding f = pf.toFinding(verdict)
        reporter.report(f)
```

### 6.2 关键 insight

- 每个 PendingFinding 完全独立
- Z3 验证是 CPU 密集，可完美并行
- 内存: pending list + Z3 contexts (~10MB/each) → limit batch size

### 6.3 内存控制

```java
// 限制并发 Z3 context 数量
int maxZ3Batch = Math.min(parallelism, 8);
List<List<PendingFinding>> batches = partition(pending, 100);
for (List<PendingFinding> batch : batches) {
  processInParallel(batch, maxZ3Batch);
}
```

## 七、配置项 (CLI flags)

| Flag | Default | Description |
|------|---------|-------------|
| `--parallel N` | `Runtime.availableProcessors()/2` | Function-level worklist parallelism |
| `--bb-parallel N` | `parallel/2` | BB-level intra-function parallelism |
| `--max-dfa-mb 4096` | 4096 | DFA state 内存软上限 |
| `--max-inflight N` | `parallel*2` | 同时在 flight 的 DFA 状态数 |
| `--z3-batch N` | 100 | Solver batch size |

## 八、性能预估

| 文件 | LOC | 串行 (估) | R171a (8x) | R171a+b (8x*3x) | R171a+b+c (8x*3x*2x) |
|------|-----|---------|-----------|---------------|------------------|
| 1k funcs | 50K | 5s | 0.7s | 0.25s | 0.15s |
| 10k funcs | 500K | 50s | 7s | 2.5s | 1.5s |
| 100k funcs | 5M | 500s | 70s | 25s | 15s |
| 1M funcs | 50M | 5000s | 700s (12min) | 250s (4min) | 150s (2.5min) |

(估算，未实测；具体数字看 Step 4 R174 真实项目验证)

**预估结论**:
- 1M LOC: 12min (4c target 10-30min ✓)
- 5M LOC: 60min (4c target 60min ✓，边界)

## 九、风险 + 缓解

| 风险 | 概率 | 影响 | 缓解 |
|------|------|------|------|
| thread safety bug in checker | 中 | 高 | 保留 `--parallel 1` fallback + 537 unit tests 跑全 |
| OOM on 5M LOC | 中 | 高 | `--max-dfa-mb` + G1GC + early release |
| determinism 破缺 | 中 | 中 | 用 `List.copyOf()` 排序 findings，test 验证 |
| 真实项目 FP ↑ | 中 | 中 | 留 `--no-narrow` 跳过 R161-R168 |
| Z3 内存爆炸 | 中 | 中 | batch size + lazy Z3 context |

## 十、Step-by-step 执行计划

| Step | 内容 | 风险 | Time | Stop condition |
|------|------|------|------|----------------|
| **1** | R171a POC: `runFunctionWorklist` + `--parallel 2` | 中 (thread safety) | 30min | 0 regression |
| **2** | R171a full: `--parallel 8` + bounded queue | 中 | 30min | 0 regression |
| **3** | R171b POC: `runFunctionBBParallel` (single func) | 中 | 30min | 0 regression |
| **4** | R171b full: BB-pool + barrier | 中 | 30min | 0 regression |
| **5** | R171c: solver pass parallel | 低 | 20min | 0 regression |
| **6** | 真实项目 sqlite (~700K LOC) 测 | 中 | 30min | 30min 限时 |
| **7** | FP 复盘 + 修 | 中 | 30min | 30min 限时 |
| **8** | Doc + memory | 低 | 10min | — |

**总预算 ~3.5h** (单 session)。每步 30min 硬上限（用户硬约束）。

## 十一、第一阶段交付 (R171a)

**目标**: function-level worklist，--parallel 8，0 regression

**改动**:
1. `AnalysisEngine.java`:
   - Add `private final int parallelism`
   - Add `runFunctionWorklist()` method (parallel)
   - Keep `runFunction(fid)` as private worker
   - Make `pending` thread-safe
2. `CheckerContext.java`:
   - Audit thread safety, add `ConcurrentHashMap` where needed
3. `ScanConfig.java`:
   - Add `parallelism` already exists; add `dfaParallelism` if needed
4. New `R171WorklistTest.java`:
   - Verify same findings sequential vs parallel
   - Test bounded queue backpressure
   - Test cyclic SCC fallback
5. Doc + memory

**第一步先**:
1. 改 `AnalysisEngine` 加 parallelism
2. 写 worklist 调度
3. 跑 537 unit tests，0 regression → 进入下一步

## 十二、文件路径 (实现)

| 改/新 | 路径 |
|------|------|
| 改 | `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/AnalysisEngine.java` |
| 改 | `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/CheckerContext.java` |
| 改 | `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/cg/GlobalCallGraph.java` (新增 `stronglyConnectedComponents()` 调用入口已有，加 `directCalleesOf()` helper) |
| 新 | `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/BoundedWorklist.java` |
| 新 | `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/WorklistAnalysisEngine.java` (or as method) |
| 新 | `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/analyze/R171WorklistTest.java` |
| 新 | `docs/R171-PARALLEL-INTER-PROCEDURAL-ANALYSIS.md` (this file) |
| 改 | `fathom-main/src/main/java/io/github/maijunsec/fathom/scan/ScanConfig.java` (add dfaParallelism) |
| 改 | `fathom-main/src/main/java/io/github/maijunsec/fathom/scan/ScanMain.java` (add --dfa-parallel flag) |

## 十三、下一步 (R172 真实项目验证)

R171a 完成后，Step 6：
1. 选 sqlite 源码 (D:\work\benchmarks\oss-srcs\sqlite\)
2. 跑 Fathom-scan:
   - Sequential: baseline time
   - Parallel 8: optimized time
3. 对比:
   - Finding count 一致
   - Parallel 比 sequential 快多少
4. Manual review 5-10 个 findings，确认无 FP
5. 如果有 FP，调整对应 narrow checker 的 suppression

详细 plan 在 R172 doc 写。

## 十四、R171a 实施现状 (DONE, 2026-08-01)

**改动文件**:

| 改/新 | 路径 | 内容 |
|------|------|------|
| 改 | `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/AnalysisEngine.java` | 加 `dfaParallelism` 字段、6 参 / 7 参 ctor、`runFunctionsInParallel()` 方法、`run()` dispatch |
| 改 | `fathom-main/src/main/java/io/github/maijunsec/fathom/scan/ScanConfig.java` | 加 `dfaParallelism` 字段、Builder.dfaParallelism(int)、YAML key `dfaParallelism` |
| 改 | `fathom-main/src/main/java/io/github/maijunsec/fathom/scan/ScanMain.java` | `--dfa-parallel N` CLI flag + help text |
| 改 | `fathom-main/src/main/java/io/github/maijunsec/fathom/scan/ScanRunner.java` | `cfg.dfaParallelism()` 透传到 `new AnalysisEngine(...)` |
| 新 | `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/analyze/R171WorklistTest.java` | 9 个测试 (sequivalence, threads, cycle, self-recursion, empty, default) |

**R171a 关键决策**:

1. **保留 `dfaParallelism <= 1` 的 sequential 路径** — 默认 `dfaParallelism = 1` 走原 RPO walk,保证 R170 之前的 537 unit test 0 回归
2. **不引入 BoundedWorklist 单独类** — 直接把 Kahn-style worklist 实现为 `AnalysisEngine.runFunctionsInParallel()` 私有方法。BoundedWorklist (Semaphore + max_inflight) 留给 R172 大项目验证时再加
3. **6 参 ctor delegate 到 7 参 ctor** — `dfaParallelism = 1` 是默认值;`run()` dispatch 看 parallelism 决定 sequential vs parallel
4. **Self-loop 在 dep count 阶段过滤** — `if (callee.equals(fid)) continue;` 让递归函数起始 remaining=0,直接入队
5. **Cycle fallback 在 workersDone 后跑** — 见 §15 cycle 修复

## 十五、R171a cycle 死锁坑 (2026-08-01, 必修)

**症状**: `worklist_handlesCycleViaFallback` 测试触发 watchdog 10s 超时。

**根因**: 初版用 `CountDownLatch done = new CountDownLatch(n)` 跟踪"完成函数数"。

```java
// 初版 (有 bug):
CountDownLatch done = new CountDownLatch(n);  // n = 总函数数
for (int i = 0; i < parallelism; i++) {
    pool.submit(() -> {
        while ((fid = ready.poll()) != null) {
            runFunction(fid);
            done.countDown();   // 只有真处理了才 countDown
        }
    });
}
done.await();   // 死锁!
```

**死锁路径**:
- 输入是 `a() → b() → a() → ...` 互递归
- 没有任何函数 remaining=0 → readyQ 初始空
- 4 个 worker 都 `poll()` 返 null,直接退出,无人调 `countDown`
- `done.await()` 永远等 4 个 countDown 但只有 0 个来 → 死锁
- 即使 main thread 醒了想做 cycle fallback 也来不及 —— await 永远不返回

**修法**: 用 `workersDone = new CountDownLatch(parallelism)` 跟踪"worker 退出",不跟踪"函数完成"。

```java
// 修后:
CountDownLatch workersDone = new CountDownLatch(parallelism);
for (int i = 0; i < parallelism; i++) {
    pool.submit(() -> {
        try {
            while ((fid = ready.poll()) != null) {
                runFunction(fid);
                processed.add(fid);
                totalProcessed.incrementAndGet();
                // ... 减 caller dep ...
            }
        } finally {
            workersDone.countDown();   // 永远调,即使 poll 返 null
        }
    });
}
workersDone.await();   // 4 workers 退出后立刻返回

// Cycle fallback: totalProcessed < n 时,把剩余的串行处理
if (totalProcessed.get() < n) {
    for (GlobalFunctionId fid : entryOrder) {
        if (!processed.contains(fid)) {
            runFunction(fid);
        }
    }
}
```

**修后测试结果**:
- `worklist_handlesCycleViaFallback`: a ↔ b 互递归,3 个函数全处理,0 deadlock
- `worklist_handlesSelfRecursion`: `fact(n) → fact(n-1)`,self-loop 过滤,2 个函数处理
- `worklist_emptyProgramIsNoOp`: 空 store,0 worker poll 成功,1 poll 返 null 退出,totalProcessed=0==n 跳过 fallback

**Paper-ready lesson**: "用 CountDownLatch 跟踪 completion 时,completion 的定义必须比"任务完成"更宽松 —— 至少要覆盖 'task 没有东西可做' 的退出路径。或者干脆用 worker-exit 计数 + task-exit 计数两个独立信号,fallback 在 worker-exit 之后再跑"。

## 十六、R171a 测试覆盖 (9 个测试)

| 测试 | 验证点 |
|------|--------|
| `dfaParallelismGetterReturnsConfiguredValue` | ctor 透传 + 6 参 ctor 默认 1 |
| `sequentialVsParallel_producesSameFindings` | parallel=1 和 parallel=4 产出 findings 数量、ruleId 集合一致 |
| `parallelismOne_usesSequentialPath` | parallel=1 时不出现 `fathom-dfa-*` worker 线程 |
| `parallelismFour_usesFathomDfaWorkerThread` | parallel=4 时出现 `fathom-dfa-*` worker 线程 |
| `worklist_runsCalleesBeforeCallers` | c (leaf) 在 main (root) 之前;main 不是第一个 |
| `worklist_handlesCycleViaFallback` | a↔b 互递归,3 个函数全处理,10s watchdog 不触发 |
| `worklist_handlesSelfRecursion` | fact() 自递归,2 个函数处理 |
| `worklist_emptyProgramIsNoOp` | 空 store 不崩溃,0 findings |
| `worklist_parallelismOneAndDefaultSequential_produceIdenticalFindings` | 6 参 ctor (dfaParallelism=1) 和 7 参 ctor (dfaParallelism=1) 行为一致 |

**全量验证**: `mvn -o -pl fathom-dfa test` = **602/0/0/1** (从 R170 599 增加 R171a 9 - 已跳过 1 个 Z3 不可用 skip),0 回归。

## 十七、R172 (Real project validation) 准备

R171a DONE 后立刻进 R172 真实项目验证。候选目标:

| 项目 | LOC | 路径 | 备注 |
|------|-----|------|------|
| sqlite | ~700K | `D:\work\benchmarks\oss-srcs\sqlite` | 经典 C 项目,call graph 深,test harness 完整 |
| cJSON | ~3K | `D:\work\benchmarks\oss-srcs\cjson` | 小型,可做 sequential 校准 |
| curl | ~180K | `D:\work\benchmarks\oss-srcs\curl` | R159 已经在测过 |

R172 步骤:
1. Sequential baseline (--dfa-parallel 1)
2. Parallel 8 (--dfa-parallel 8)
3. 对比: findings 一致、time ratio
4. Manual review 5-10 个 findings 看 FP
5. 如果有 FP,修对应 narrow checker
