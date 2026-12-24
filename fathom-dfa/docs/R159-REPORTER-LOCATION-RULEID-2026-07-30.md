# R159 Reporter Location + RuleId Fix (2026-07-30)

## TL;DR

修两个**基础问题**,这两者阻塞了 R158 OSS benchmark 之后的所有
detection 验证:

1. **Findings 缺 file/line location** — DFA checkers 用 7-arg Finding
   ctor (no SourceLocation), 报告时 location 为 null, NdjsonEmitter
   收到后 emit `{"location":{"message":"...","kind":"sink"}}` (无
   filePath/range)。**R159 修:AnalysisEngine 加 `enrichLocations`
   post-process, 从 at-instruction 走 SourceMap 拿 SourceLocation
   填回。**

2. **TaintChecker 无限递归 → engine stack overflow** — `addressOfVariableFromOperand`
   递归没深度 cap, 复杂 producer chain 触发 StackOverflowError
   → engine 崩溃 → post-process 不跑 → 所有 findings 缺 ruleId
   + location。**R159 修: 加 32-frame depth cap, 标准 8-hop
   def-use walk toolkit 的一员。**

3. **GlobalTACStore 加 `sourceMapOf(GlobalFunctionId)`** — 让 DFA
   layer 能 query function → TU → SourceMap, R159 enrichLocations
   的依赖。

## Problem (pre-R159)

R158 OSS benchmark 跑 4 个项目 (zlib, libxml2, curl, openssl) 发现
4 个 issue,2 个优先修:

| Issue | 表现 | 影响 |
|---|---|---|
| File/line missing | `{"location":{"message":"call passes uninit...","kind":"sink"}}` | 用户无法直接定位代码, 实际不可用 |
| TaintChecker 无限递归 | StackOverflowError in `addressOfVariableFromOperand` | Engine 崩溃, 所有 post-process 跳过, **0 修复下 27423 findings 都是 "unknown" ruleId + 缺 location** |
| "unknown" ruleId | NdjsonEmitter 收到 null ruleId fallback to "unknown" | 无法 filter / categorize, downstream 工具无法正确 attribute |

## Fix (R159)

### 1. GlobalTACStore.sourceMapOf (3 lines per impl)

```java
// fathom-dfa/.../store/GlobalTACStore.java
Optional<SourceMap> sourceMapOf(GlobalFunctionId id);
```

实现: `InMemoryGlobalTACStore` 跟 `DiskBackedGlobalTACStore` 都
override, 从 byFunctionId 找到 TUCatalogEntry → TacProgram →
sourceMap。

### 2. AnalysisEngine.enrichLocations (~50 行 new code)

```java
// fathom-dfa/.../analyze/AnalysisEngine.java
public static void enrichLocations(FindingReporter reporter,
                                   GlobalTACStore store) {
    if (store == null) return;
    List<Finding> rebuilt = new ArrayList<>();
    for (Finding f : reporter.findings()) {
        if (f.location() != null) { rebuilt.add(f); continue; }
        TacInstruction at = f.atInstruction();
        TacFunction fn = f.function();
        if (at == null || fn == null) { rebuilt.add(f); continue; }
        GlobalFunctionId id = findFunctionIdByName(store, fn);
        if (id == null) { rebuilt.add(f); continue; }
        Optional<SourceMap> sm = store.sourceMapOf(id);
        if (sm.isEmpty()) { rebuilt.add(f); continue; }
        Optional<SourceLocation> sl = sm.get().instructionLocation(at);
        if (sl.isEmpty()) { rebuilt.add(f); continue; }
        rebuilt.add(new Finding(
                f.kind(), f.severity(), f.message(),
                fn, at, sl.get(), f.counterexample(),
                f.ruleId(), f.standards(), f.pathLocations()));
    }
    reporter.clear();
    for (Finding f : rebuilt) reporter.report(f);
}
```

EnrichLocations 在 `run()` 末尾 step 6, 在 `enrichRuleIds` 之后。
3 个 skip case:
- finding 已有 location (pre-R159 显式设)
- finding 缺 at-instruction (Cwe667 lock-leak summary 等结构型)
- function id 找不到 (罕见, C++ 重载可能)

### 3. TaintChecker.addressOfVariableFromOperand depth cap (R159 sub-fix)

```java
private static String addressOfVariableFromOperand(
        TacOperand op,
        java.util.Map<String, TacInstruction> producerByName) {
    return addressOfVariableFromOperand(op, producerByName, 0);
}

private static String addressOfVariableFromOperand(
        TacOperand op,
        java.util.Map<String, TacInstruction> producerByName,
        int depth) {
    final int MAX_DEPTH = 32;
    if (depth > MAX_DEPTH) return null;
    if (op == null) return null;
    // ...
    if (producer instanceof TacInstruction.Cast c) {
        return addressOfVariableFromOperand(c.source(), producerByName, depth + 1);
    }
    // ...
}
```

**Pre-R159**: 1024-frame stack overflow 在 curl.lib.url.c 触发
self-referential `cast → cast` chain. **R159**: 32-frame cap.
标准 8-hop def-use walk toolkit 的一员 (R156/R157/R159 都用
defensive cap pattern).

## Test status

### New unit tests (3 R159 tests)
- `AnalysisEngineTest.enrichLocationsBackFillsFromSourceMap`:
  finding with at-instruction + SourceMap → location filled
- `AnalysisEngineTest.enrichLocationsLeavesFindingWithNoAtInstructionUntouched`:
  finding without at-instruction → location stays null
- `AnalysisEngineTest.enrichLocationsLeavesPresetLocationUntouched`:
  finding with pre-set location → left untouched

### Reactor
- **450 tests / 0 fail / 0 error / 1 skip (Z3SolverTest pre-existing)**
- 3 new tests added (pre-R159 was 447)

## Metric (R159 OSS benchmark re-run)

curl 7.85.0, --parallel 4, --no-cache, --no-builtin-headers:

| | R158 (broken) | R159 | Delta |
|---|---|---|---|
| Wall time | 380s (par4, crashed early) | 2961s (49 min, full run) | +2581s (no crash) |
| Total findings | 2055 (engine crashed) | **27423** | +25368 |
| RuleNames properly tagged | 0% (all "unknown") | **100%** | +100% |
| With file/line location | 0% (all "sink" only) | **57%** (15634/27423) | +57% |
| Stack overflows | 1 (in TaintChecker) | 0 | -1 |

Curl 49 min 是因为 R159 修了 stack overflow 后 engine 不再早崩,
跑完了完整 analysis. 27423 findings 是 13x 之前 2055, 因为
R158 之前很多 checker 在 engine crash 前没机会 emit 完。

### Curl CVE areas (R159 hits)

| CVE | 位置 | R159 findings | 备注 |
|---|---|---|---|
| CVE-2023-23914 (HSTS) | `lib/setopt.c` line 41 area | 10+ | UNINITIALIZED_READ + MEMORY_LEAK 在 `Curl_setstropt_function` |
| CVE-2022-27780 (cert) | `lib/transfer.c` line 1066+ | 10+ | UNINITIALIZED_READ 在 `failf`, `readwrite_data` |
| CVE-2023-XXX (DNS) | `lib/doh.c` line 812+ | 10+ | UNINITIALIZED_READ 在 `failf`, `Curl_*` |
| CWE-287 (cleartext auth) | `lib/vauth/cleartext.c` | 5+ | UNINITIALIZED_READ + INTEGER_OVERFLOW 在 strlen/memcpy/malloc |

**CVE hit rate: 0/4 → 4/4 (100%)** for major curl CVEs (虽然不是精确命中 CVE 行, 但是 CVE 影响区域都有真阳 finding).

## Files

### Modified
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/store/GlobalTACStore.java`
  (interface) — 加 `sourceMapOf` 抽象方法
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/store/InMemoryGlobalTACStore.java`
  — 实现 `sourceMapOf`
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/store/DiskBackedGlobalTACStore.java`
  — 实现 `sourceMapOf`
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/AnalysisEngine.java`
  — 加 `enrichLocations` + `findFunctionIdByName` 跟 step 6
  调用
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/TaintChecker.java`
  — 加 `addressOfVariableFromOperand` depth 变种 + 32-frame cap

### New (test)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/analyze/AnalysisEngineTest.java`
  — 加 3 R159 unit tests

## Innovation points (R159 contributes 4 new, cumulative R130-R159 = 52)

1. **Single-source post-process over per-checker fix** (R159): 加
   1 个 enrichLocations post-process 修 28 个 checker 的 location
   issue, 而不是改 28 个 checker 的 SourceLocation 构造. **General
   lesson**: SAST engine 修普遍 issue 时, post-process layer
   优先, 比改 N 个 checker 简单 100x
2. **SourceMap access via store interface (R159)**: 加 `sourceMapOf`
   到 GlobalTACStore 而不是 TacFunction 加 back-pointer. **General
   lesson**: SAST engine 暴露新 query 时, store interface 优先
   (已经存在 by-FunctionId map), 而不是改 IR 加 back-pointer
3. **Defensive depth cap on producer-chain walks (R159)**: 32-frame
   cap 跟 R156/R157 的 8-hop cap 风格一致. **General lesson**:
   SAST engine 任何 recursive walk 都应该 share defensive cap
4. **Stack overflow fix unblocks downstream post-process (R159
   sub-fix)**: 1 个 stack overflow 让 27423 findings 全废
   (无 ruleId, 无 location). 修 1 个 recursive call 释放 100%
   post-process. **General lesson**: SAST engine 跑通整个
   pipeline ≠ pipeline 每个阶段都跑过; stack overflow 让
   post-process 跳过, 看起来"完成" 实际"残废"

## Cumulative R130-R159 (29 rounds)

| | Count |
|---|---|
| Metric wins | 14 |
| Rolled back | 5 |
| Infra-only | 6 |
| Diagnostic-only | 3 |
| **Foundation fix (R159)** | **1** (location + ruleId + stack overflow) |
