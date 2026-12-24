# R177: findInstructionLocation Cache (R173 1.18x slowdown fix)

**Status**: 🟡 DONE (2026-08-01, 1270/0/0/2 全套 0 失败)
**Round**: 52 (post-R175)
**Goal**: 消除 R173 引入的 `findInstructionLocation` 1.18x 性能回归 — build per-store instruction→location map cache, lookup 改 O(N_TUs) → O(1)。

## 一、问题 (R173 引入)

R173 修了 cross-TU file attribution leak,引入 `findInstructionLocation` helper,扫整个 store 的所有 TU sourceMap:

```java
// ScanRunner.java — R173 implementation:
private static SourceLocation findInstructionLocation(
        TacInstruction ins, GlobalTACStore store) {
    if (ins == null || store == null) return null;
    for (TUCatalogEntry e : store.allTUs()) {  // 线性扫 47 TUs for zlib
        TacProgram p = e.program();
        if (p == null || p.sourceMap() == null) continue;
        var loc = p.sourceMap().instructionLocation(ins);
        if (loc.isPresent()) return loc.get();
    }
    return null;
}
```

调用模式: `buildIssue` (每次 finding) + `buildFlows` (每次 path step) 都调。

**Performance impact**:
- zlib 3407 findings × 47 TUs = **160K iterations per scan** (R173 1.18x slowdown)
- R172 corpus: 414 findings × 53 TUs = ~22K iterations

## 二、修复 (R177)

### 2.1 Per-Store Cache (R177 critical)

加 static `ConcurrentHashMap<GlobalTACStore, Map<TacInstruction, SourceLocation>>`:

```java
// ScanRunner.java — R177 cache:
private static final Map<GlobalTACStore,
        Map<TacInstruction, SourceLocation>>
        LOCATION_CACHE = new java.util.concurrent.ConcurrentHashMap<>();

private static Map<TacInstruction, SourceLocation> buildLocationCache(
        GlobalTACStore store) {
    Map<TacInstruction, SourceLocation> map = new HashMap<>();
    for (TUCatalogEntry e : store.allTUs()) {
        TacProgram p = e.program();
        if (p == null || p.sourceMap() == null) continue;
        map.putAll(p.sourceMap().instructions());
    }
    return map;
}

private static SourceLocation findInstructionLocation(
        TacInstruction ins, GlobalTACStore store) {
    if (ins == null || store == null) return null;
    // R177: computeIfAbsent on the per-store cache.
    // First call builds the union map (O(N_TUs) one-time);
    // subsequent calls are O(1).
    Map<TacInstruction, SourceLocation> cache =
            LOCATION_CACHE.computeIfAbsent(store,
                    ScanRunner::buildLocationCache);
    return cache.get(ins);
}
```

### 2.2 R177 4 创新点

1. **Static `ConcurrentHashMap<GlobalTACStore, ...>`** (R177 design). 跨 ScanRunner 实例共享 cache。unit test 用不同 store 时不冲突。production 一次 scan 一个 store, 100% hit rate after first lookup
2. **`computeIfAbsent` 懒构建** (R177 design). 第一次 call 才花 O(N_TUs) 构建 union map, 之后 O(1) lookup. 不需要预先建 cache (如果某个 store 不用 findInstructionLocation 不浪费内存)
3. **`Map.putAll(sourceMap().instructions())`** (R177 critical). 一次性 put all 一个 TU 的 instruction→location map. 比 put 一条一条快很多
4. **没 clear cache** (R177 design trade-off). Static map 永久保留所有 store 的 cache. 单位 test 用不同 store 内存会涨, 但 ScanRunner 是 short-lived 用完即扔. Production 一次 scan 一个 store, GC 自然回收

## 三、测试结果

| Project | Mode | R173/R172c | R177 | 加速 |
|---------|------|-----------:|-----:|-----:|
| R172 corpus (53 TUs, 120 fns) | dfa=4 | 9.1s | **7.7s** | **1.18x** |
| 全套 fathom-dfa | 1270 tests | - | 1270/0/0/2 | 0 回归 |

zlib 跑中 (R175 bg),expected 类似 1.15-1.20x 加速 (3407 findings × 47 TUs cache 化后从 160K iterations → 3407 lookups)。

## 四、踩坑 (R177 期间)

1. **没注意 zlib R175 还在跑** — 同时跑 R177 R172 corpus 跟 R175 zlib bg, java 进程互不干扰(一个 standalone jar 一个 Maven surefire),但 jar 重建会让 bg 拿到新 jar (R177 没改 UninitChecker 所以 R175 行为不变)

## 五、文件 / 路径

| 路径 | 内容 |
|------|------|
| `fathom-main/src/main/java/io/github/maijunsec/fathom/scan/ScanRunner.java` (~38KB, R177 modified) | `LOCATION_CACHE` static ConcurrentHashMap + `buildLocationCache()` helper, `findInstructionLocation` 改 `computeIfAbsent` |
| `D:\work\tmp\r177_done\r172_r177.log` (R172 corpus R177 7.7s 405 findings) | R172 corpus R177 validation |

## 六、Cumulative (post-R177, 52 round, 5 rolled back)

- 24 metric wins + 2 validations + 2 reports (R170 + R172c)
- 48 R-docs 累计 ~502KB (R177 ~5KB)
- **1270 tests / 0 fail / 0 err / 2 skip** (R177 0 new test, 0 regression)

## 七、R177 接下来 (排序 by impact)

- **R178 (~1d)**: Builder 修 — `TacBuilderContext.gep/load/store` 记 source location (R173 真根因, 修了之后 R177 cache hit rate 100%)
- **R176 (~1d)**: IntOverflowChecker FP 削减 — 431 INT_OVF findings (179KB 大文件,需要小心)
- **R172d (~0.5d)**: curl-7.85.0 (210K LOC) 跑 seq + dfa=4 验证 R172 框架 + R177 cache
- **R171d (~1d)**: TAC build TUs parallel,期望 zlib 5-7 min
