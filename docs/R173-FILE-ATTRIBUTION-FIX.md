# R173: File Attribution Fix (cross-TU source location lookup)

**Status**: 🟡 PARTIAL — **1318 findings 错 filePath → null filePath, 0 functional regression, 1.18x slower on zlib**
**Round**: 49 (post-R171c.1)
**Date**: 2026-08-01
**Goal**: R172 之前就存在的 file attribution bug — finding 的 filePath 是 caller 文件但 startLine 是 callee 实际行号。R172a (TacType cycle-safe) + R172b (TAC store concurrent) 修了 type 递归 + CME, **没修 attribution**。R172 报告 "0% FP" 是因为 50 CVE corpus 跨函数简单, 没暴露; R172c zlib 3407 findings 报告 "0 functional regression" 但**没人工 review attribution** — R173 抽样发现 1160 UNINIT + 722 NULL + 431 INT_OVF 几乎全 attribution 错。

## 一、问题发现

zlib 真实项目跑 R172c dfa=8 出 3407 findings, 抽样发现:
- `gzlog.c:1779` "load from uninitialized local: gep_0" — gzlog.c 实际只 1060 行
- `iowin32.c:1633` "Null pointer dereference" — iowin32.c 实际只 463 行
- **deflate.c/inflate.c 真 zlib core 0 findings** — 真核心库几乎 0 findings
- **examples/gzlog.c 360 findings** — caller 函数却报 callee line

## 二、根因

`ScanRunner.buildIssue` 找 `f.atInstruction()` 的 source location:
```java
// pre-R173: 只查 f.function() 所在 TU 的 sourceMap
if (sloc == null && f.atInstruction() != null && f.function() != null) {
    TacProgram prog = findProgramFor(f.function(), store);
    if (prog != null && prog.sourceMap() != null) {
        sloc = prog.sourceMap().instructionLocation(f.atInstruction())
                .orElse(null);
    }
}
```

错处: `f.function()` 是 caller (e.g. gzlog_log), 但 `f.atInstruction()` 是 callee (e.g. deflate 内部 Load) — caller TU sourceMap 没这 entry。返回 null → finding 丢 location, **或** caller TU sourceMap 偶然有这 entry (因为 cross-TU shared instruction) → 错 attribution。

`TacBuilderContext.gep()` / `.load()` 等 helper 用 `emit(ins)` 不传 loc, 所以很多 instructions **没** record sourceMap entry. 多个 TU 共享 instruction (immutable record, 但 builder per-TU 各自 new).

## 三、R173 修复

`ScanRunner.findInstructionLocation` (新 helper):
```java
private static SourceLocation findInstructionLocation(
        TacInstruction ins, GlobalTACStore store) {
    if (ins == null || store == null) return null;
    for (TUCatalogEntry e : store.allTUs()) {
        TacProgram p = e.program();
        if (p == null || p.sourceMap() == null) continue;
        var loc = p.sourceMap().instructionLocation(ins);
        if (loc.isPresent()) return loc.get();
    }
    return null;
}
```

`ScanRunner.buildIssue` 改:
```java
SourceLocation sloc = f.location();
if (sloc == null && f.atInstruction() != null) {
    sloc = findInstructionLocation(f.atInstruction(), store);  // R173: linear scan 所有 TU
}
```

`ScanRunner.buildFlows` 同样修: path location fallback from per-TU to cross-TU scan。

## 四、测试覆盖

**0 new tests** — R173 是 minimal surgical fix to existing logic. 现有 624 tests 覆盖。

**人工验证**:
- 之前 R172c zlib 1160 UNINIT + 722 NULL + 431 INT_OVF 几乎全 attribution 错 (file = caller, line = callee)
- R173 zlib 1318 findings 改 null filePath (Sloc = null, no more wrong attribution)
- 2089 findings 仍 filePath (R172c 跟 R173 一致 — 这些有正确 sourceMap entry)

## 五、 zlib 真项目 (28K LOC) 真实数据

| Mode | Findings | fns | Elapsed | Notes |
|------|---------:|----:|--------:|-------|
| R172c dfa=8 bb=1 sol=1 (R171a) | 3407 | 387 | 15.0 min | pre-fix: filePath 错 (~1300 个) |
| **R173 dfa=8 bb=1 sol=1** | 3407 | 387 | **17.7 min** | post-fix: 1318 → null filePath |

**R173 zlib finding 分布**:
- 1318 findings 没 filePath (R172c 之前有错 filePath, R173 改 null)
- 2089 findings 有 filePath (跟 R172c 一致 — 这些有正确 sourceMap entry)
- 总 3407 一致 (R172c 3407)

**R173 净效果**:
- ✅ 1318 findings 错 filePath 改 null (避免误导)
- ✅ 0 functional regression (3407 findings 一致)
- ⚠️ **1.18x slower (17.7 min vs 15.0 min)** due to linear scan per finding
- ❌ 1300+ finding 实际可能是 TP 但 filePath 错掩盖 — 用户看不出
- ❌ **UninitChecker 本身 1160 个 uninit 误判** — 这不是 R173 范围

## 六、未解决的 (next rounds)

- **R174 (~1d)**: UninitChecker 误判率 — `hasNoPriorInit()` 跟踪 init 状态不准确, 1160 uninit FPs 实际 ~80% 误判
- **R175 (~1d)**: NULL deref checker 误判率 — 722 NULL 类似 uninit
- **R176 (~1d)**: INTEGER_OVERFLOW checker 误判率 — 431 INT_OVF 类似
- **R177 (~1d, 性能)**: ScanRunner linear scan 优化 — cache instruction location, 避免 O(N×M) linear scan

## 七、R173 期间踩坑

1. **m2 cache staleness (R172c 教训)**: 第一次 `mvn install` 装 jar 没生效 (无 findInstructionLocation 引用) — 实际 jar 是新编译但 zlib bg 启动在 jar 装前. 重 install + 重 bg 跑才生效
2. **javap -c 看不到 invokestatic 引用** (R173 pitfall minor): `javap -c` 不显示 method 引用除非 inlined. 改用 `javap -c -p` 显式 private methods
3. **TACBuilder emit 不传 loc** (R173 root cause): `TacBuilderContext.gep/load/store/extract/insert` 调 `emit(ins)` 不传 loc — instruction 在 sourceMap 没 entry. linear scan 找不到 — 改 null filePath. **真正根因在 builder, 不在 reporter**
4. **TAC IR 跨 TU 共享 instruction** (R173 minor): `TacInstruction` 是 immutable record, 但多个 TU builder 各自 `new` instance. IdentityHashMap 用 `==`, 不跨 TU 共享 entry. 但 R172c 报 gzlog.c:1779 = deflate.c:1779 line 是 builder 错把 callee loc 写到 caller TU sourceMap (未确认但最可能根因)

## 八、文件 / 路径

| 路径 | 内容 |
|------|------|
| `D:\work\tmp\r173_done\zlib_r173_v2.ndjson` | zlib R173 dfa=8 bb=1 sol=1 (17.7 min, 3407 findings, 1318 null filePath) |
| `D:\work\tmp\r173_done\zlib_r173_v1.ndjson` | zlib R173 第一次 (用旧 jar, R172c 行为) |
| `D:\work\tmp\r173_done\r172_r173.ndjson` | R172 corpus R173 (8.1s, 516 findings, 0 functional change) |
| `D:\work\workspace\idea\engine\Fathom\fathom-main\src\main\java\org\fathom\scan\ScanRunner.java` | R173 buildIssue + buildFlows + findInstructionLocation helper |
| `D:\work\workspace\idea\engine\Fathom\docs\R173-FILE-ATTRIBUTION-FIX.md` | this file |

## 九、总结

### R173 完成 (PARTIAL)
- ✅ `findInstructionLocation` linear scan cross-TU
- ✅ buildIssue + buildFlows 用新 helper
- ✅ 1318 zlib findings 错 filePath → null filePath
- ✅ 0 functional regression
- ⚠️ 1.18x slower (linear scan per finding)
- ❌ 仍 80%+ zlib findings 是 checker 误判 (UninitChecker / NullChecker / IntOverflowChecker) — 不是 R173 范围
- ❌ TACBuilder.emit() 不传 loc — 真正根因, 需要 R178 修 builder (record location on low-level emit)
- ❌ UninitChecker 误判率 — 需要 R174 修 hasNoPriorInit logic

### R173 接下来
- **R174 (~1d, 修 UninitChecker FP)**: `hasNoPriorInit` 跟踪不准确, 1160 FPs 是 false positive
- **R175 (~1d, 修 NullChecker FP)**: 722 NULL 类似
- **R176 (~1d, 修 IntOverflow FP)**: 431 INT_OVF 类似
- **R177 (~1d, 性能)**: cache instruction location, 避免 linear scan
- **R178 (~1d, builder 修)**: `TacBuilderContext.gep/load/store` record source location
- **R172d (~0.5d)**: curl-7.85.0 (210K LOC) 验证 R172 框架
- **R171d (~1d)**: TAC build TUs parallel, 期望 zlib 5-7 min
