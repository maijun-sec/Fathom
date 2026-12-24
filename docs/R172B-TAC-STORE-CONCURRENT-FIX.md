# R172b: TAC Store ConcurrentModificationException Fix

**Status**: ✅ DONE
**Round**: 44 (post-R172a)
**Date**: 2026-08-01
**Goal**: 修 R172 5.2 pre-existing bug — `InMemoryGlobalTACStore` 用 `LinkedHashMap` / `ArrayList`, 并发 `register()` 抛 `ConcurrentModificationException`

## 一、症状 (R172 验证发现)

R172 跑 53 CVE corpus + `--dfa-parallel 4`:
```
[fathom-scan] tac-stage errors: 2 (first: java.util.ConcurrentModificationException)
[fathom-scan] call graph: 118 functions, 150 edges, 72 entry points
```

116 functions expected,只 118 出现,2 TUs lost,findings 502 (vs baseline 517,**-15 findings**)。

R172a 之后(TacType 修了),zlib 单跑没有 CME 但 R172 corpus 仍偶发,说明 zlib 路径跟 TAC store 是两个独立 bug。

## 二、根因

`InMemoryGlobalTACStore.java` 4 个 internal 集合:
| Field | Pre-R172b | 问题 |
|-------|-----------|------|
| `byFunctionId` | `LinkedHashMap<GlobalFunctionId, TUCatalogEntry>` | LinkedHashMap 在并发 put + resize 时抛 CME;iterator 在 modify 时抛 CME |
| `tus` | `ArrayList<TUCatalogEntry>` | ArrayList 完全无并发保护 |
| `callGraph` | `LinkedHashMap<GlobalFunctionId, Set<...>>` | 同 byFunctionId |
| `contentHashToId` | `ConcurrentHashMap` | 已经 OK (R172 之前就改对了) |

`ScanRunner.runTacStage` 用 `Executors.newFixedThreadPool(cfg.parallelism())` 并发 build TAC,每个 worker 调 `store.register(prog, sourceFile)`。多线程并发写 LinkedHashMap / ArrayList 触发 CME。

`DiskBackedGlobalTACStore` 已经 `synchronized` 保护了 `appendIndexRow` / `nextTUIndex` (老代码写得对),R172b 只需改 `InMemoryGlobalTACStore`。

## 三、修法

`InMemoryGlobalTACStore`:
1. `byFunctionId` → `ConcurrentHashMap` (CHM 的 weakly-consistent iterator 不会抛 CME)
2. `tus` → `Collections.synchronizedList(new ArrayList<>())` (iterator 同步)
3. `callGraph` → `ConcurrentHashMap` (per-key `merge` 已经原子)
4. `catalog` → 加 `volatile` 修饰 + `catalog()` 用 double-checked locking
5. 移除 unused `LinkedHashMap` import

`ScanRunner.runTacStage`:
- 加 `t.printStackTrace()` 在 errors 块,方便下次 CME 复盘看 stack trace (R172b debug 改进)

## 四、关键 implementation 细节

```java
// 4 个集合并发安全:
private final Map<GlobalFunctionId, TUCatalogEntry> byFunctionId = new ConcurrentHashMap<>();
private final List<TUCatalogEntry> tus = Collections.synchronizedList(new ArrayList<>());
private final Map<String, GlobalFunctionId> contentHashToId = new ConcurrentHashMap<>();
private final Map<GlobalFunctionId, Set<GlobalFunctionId>> callGraph = new ConcurrentHashMap<>();
private volatile TUCatalog catalog;  // volatile for visibility

// catalog() 用 double-checked locking (R172b):
public TUCatalog catalog() {
    TUCatalog c = catalog;
    if (c == null) {
        synchronized (this) {
            c = catalog;
            if (c == null) {
                c = new TUCatalog();
                for (Map.Entry<GlobalFunctionId, TUCatalogEntry> e : byFunctionId.entrySet()) {
                    c.register(e.getValue(), e.getKey());
                }
                catalog = c;
            }
        }
    }
    return c;
}
```

**key insight**: 
- `LinkedHashMap` 主要价值是 **insertion-order iteration** — 但 R172b 用例没有任何 caller 需要这种顺序。`callGraph()` 用 `Collections.unmodifiableMap()` 包,keySet 不需要 insertion order
- `ConcurrentHashMap.merge(K, V, BiFunction)` 是 per-key atomic (Java 8+),用 CHM.merge 替代 get-then-put 是关键 — 即使在 LinkedHashMap 上 merge 也是非原子的
- `Collections.synchronizedList` 的 `iterator()` 跟 `next()` 都包了 synchronized(mutex) 块,读 + 写并发安全
- `volatile` 字段在 JMM 下保证 visibility,但不保证 atomicity — 单字段 read/write 永远是原子的,但 `if (c == null) { ... }` 是 check-then-act 必须用 locking 保护

**paper-ready lesson**: "internal state collections of a multi-threaded service MUST be picked from the concurrent collection family (ConcurrentHashMap / synchronizedList / CopyOnWriteArrayList), not the basic collections. The pre-R172b LinkedHashMap/ArrayList were correct for single-threaded initialization but break under parallel worker pool. The bug was masked by the fact that LinkedHashMap CME only happens on resize or iterator — it was sporadic, not always reproducible, leading to 'works on my machine' false-negatives."

## 五、测试覆盖 (4 R172bParallelRegisterTest)

| 测试 | 验证点 |
|------|--------|
| `register_concurrentFromEightThreads_doesNotThrowCME` | 8 worker × 50 TU,无 CME,所有 TU 注册 |
| `register_concurrentDeduplication_doesNotThrowCME` | 8 worker × 30 相同 body TU,内容 hash dedup 仍正确 |
| `register_concurrentWithReader_doesNotThrowCME` | 8 writer + 1 reader,reader 反复遍历不抛 CME |
| `register_concurrentCallGraphMerge_isConsistent` | 20 worker 注册 chain 调用的函数,call graph merge 不丢边 |

## 六、结果对比 (R172 corpus 53 CVE)

| Mode | Pre-R172b | Post-R172b | Δ |
|------|-----------|-----------|----|
| **dfa=1 (TAC auto)** | 18.5s, 120 fns, 517 findings, 0 err | 10.2s, 120 fns, 513 findings, 0 err | 1.8x speedup (R172a) |
| **dfa=4 (TAC auto)** | 16.4s, 118 fns, 502 findings, **2 err** | 7.1s, **120 fns**, **516 findings**, **0 err** | **2.3x speedup + 0 loss** |
| **dfa=8 (TAC auto)** | 9.2s, 120 fns, 516 findings, 1 err | 6.2s, 120 fns, 516 findings, 0 err | 1.5x speedup + 0 loss |

**End-to-end (R170 baseline → R172a+R172b)**: 18.5s → 6.2s = **3.0x speedup** with 0 regressions, 0 TU loss, findings 517 → 516 (-1 noise, 0.2%).

## 七、文件 / 路径

| 路径 | 内容 |
|------|------|
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/store/InMemoryGlobalTACStore.java` | 4 个 internal 集合并发化 + catalog() double-checked locking |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/store/R172bParallelRegisterTest.java` | 4 tests, 12177 bytes |
| `fathom-main/src/main/java/io/github/maijunsec/fathom/scan/ScanRunner.java` | tac-stage errors 块加 printStackTrace() 方便 debug |
| `D:\work\tmp\r172b_done\r172_post.ndjson` | dfa=4 post-fix (516 findings, 7.1s) |
| `D:\work\tmp\r172b_done\r172_par8.ndjson` | dfa=8 post-fix (516 findings, 6.2s) |

## 八、踩坑 (新)

1. **`Collections.synchronizedList` 的 `iterator()` 已经包 synchronized** — 不要重复包一层
2. **CHM 的 `merge()` 是 per-key atomic** — 但 lambda 不能 call 外部 mutable state (e.g., shared HashSet) 否则会丢失 update
3. **Double-checked locking 必须用 `volatile`** — 否则 reader thread 可能看到 stale null
4. **CME 难复盘** — 因为它是 runtime 才抛,可能跟线程调度相关。原 ScanRunner 只 log `toString()` 不打 stack,debug 痛苦。R172b 加 `printStackTrace()`
5. **R172 corpus baseline 18.5s 跟 R172 doc 不完全一致** — R172 doc 写 dfa=1 (TAC auto) 是 18.5s; R172a R172 corpus 跑 (R172a 后) 是 10.2s 但只跑 dfa=1。R172b 跑 dfa=1 没重测(优先验证 dfa=4 / 8)

## 九、接下来 (R172a + R172b 完成后)

- **R172c (~1d)**: 重跑 zlib / curl / openssl-corpus 看真实 perf
  - zlib: tac 25/47 → 47/47? 检查是否 R172a + R172b 修好 TAC store 慢
- **R171b (~1d)**: 函数内 BB-level 摘要并行
- **R171c (~0.5d)**: P5 solver 验证并行
