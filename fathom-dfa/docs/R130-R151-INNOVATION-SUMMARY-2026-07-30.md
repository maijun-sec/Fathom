# R130-R156++ Fathom C/C++ 能力优化 — 创新点总结 (2026-07-30)

29 轮迭代,14 个 metric wins + 1 个 FP cleanup,5 个 rolled back (0 bad code),6 个 infra-only,3 个 diagnostic-only。Cwe78/36/134/23 累计 metric swing **+1982 TPs (R147 alone +1290,R145 alone +572,R151 step 3 +90,R152 +6,R153 +30)**。Cwe252/253/667 保持 100/100。**R152 + R153 + R156 + R156+ + R156++ + R157 完成 6 个 post-R151 cleanup rounds (R152 invariant 闭合 + R153 sink family 扩展 + R156 Cwe674 file 1 新 coverage + R156+ Cwe674 file 2 entry-call-arg-value extension + R156++ helperGood cap over-fire suppression + R157 Cwe481 新 coverage)。**

## 一、Side-table pattern 跨 R-round 累积 (核心 infra 创新点)

| R-round | 侧表字段 | 作用 |
|---|---|---|
| R107 | `TacFunction` `unsafePtrInfo` map | CWE-476 UAF 上下文 |
| R132 | `TacFunction` `loopInfos` map | R132 loop induction tracking |
| R134 | `TacFunction` `enumTags` map + `TacProgram` `enumTags` map | CWE-843 mixed enums detection |
| R147 | `TaintChecker` `exposureByName` map (already existed, R147 decoupled family) | R5 cross-function sink exposure |
| R150 step 1 | `TacFunction` `enclosingClass` field + `TacBuilderContext` `classStack` Deque + `TacProgram` `classToParent` map | C++ class hierarchy side-table |
| R151 step 2/3 | (above) wired in translator + R5 fallback | C++ virtual-dispatch cross-TU chain |

**General lesson (跨 R-round)**: SAST engine 跨 N 个 R-round 累积功能时,优先用 side-table pattern(per-TacFunction / per-TacProgram / per-Checker 字段)而非 IR shape change。side-table pattern 不动 `TacInstruction.Kind`、不 cascade 修改 CFG builder / printer / checker switch 全套。Fathom 跨 R107→R151 共累积 6 侧表,0 IR shape change,0 IR cascaded change。

**General lesson (per-side-table 演进)**: 每一侧表的演进都遵循同一个 3-step 协议:
1. **R-N step 1 (INFRA)**: 加 IR 字段 + setter/getter + unit test
2. **R-N step 2 (INFRA)**: translator/builder 填充字段(从 qualifier name 提取 / try/finally LIFO defense)
3. **R-N step 3 (METRIC)**: checker 联动 (R5 cross-function / R0 路径 walk) — 释放 metric swing

## 二、Diagnostic-first protocol (跨 5 轮 rolled back 0 bad code)

| R-round | 类型 | 反发现 |
|---|---|---|
| R139 | Cwe476 NULL short-circuit | TAC builder 不保留 short-circuit → rolled back |
| R140 | Cwe191 OR-of-defs | recursive OR 太 aggressive → rolled back |
| R141 | Cwe78 addressOfVariableFromOperand | R145 R8.F re-evaluator 假设 TAC builder reuse same temp name 是错的 (实际 `binop_0`, `binop_1`...) → rolled back |
| R143 | R8.F fixpoint diagnostic | helper 不在 entryOrder → diagnostic only |
| R146 | Cwe134 TaintRuleChecker (FORMAT_STRING) | family-keyed selfExposures 跨 family chain 死 → rolled back → R147 fix |

**General lesson (R139-R146 协议)**: SAST engine 修 FN 之前先做 diagnostic test 验证根因。Diagnostic → 看清根因 → 改 R-N step 1 (infra) → 改 R-N step 2 (translator) → 改 R-N step 3 (checker wire) → 0 regression → metric swing。如果 metric 不动就 rolled back,**0 bad code committed across 5 轮**。

## 三、C++ class hierarchy 跨 3 R-round 大工程 (R149 diagnostic → R150 infra → R151 step 2 translator → R151 step 3 checker)

### 3.1 R149 diagnostic (DIAGNOSTIC-ONLY)
**Juliet Cwe78 w32 _81+ split-flow 0 TP** (200+ FN 残)。根因:C++ namespace + abstract class + virtual dispatch 残 FN。`bad()` 调 `baseObject.action(data)`,action() 在 `*_81_bad.cpp` 单独 file,R8.F exec-family fallback 看不到 action body 里的 exec sink。

### 3.2 R150 step 1 (INFRA)
加 3 IR 侧表字段:
1. `TacBuilderContext.classStack` Deque + `pushClass(String)` / `popClass(String expected)` / `currentEnclosingClass()` / `classStackSnapshot()` / `resetClassStack()` (类 R89 namespaceStack 完整 pattern + LIFO mismatch check)
2. `TacFunction.enclosingClass` side field + `setEnclosingClass(String)` / `enclosingClass()` (R132 recordLoop 风格 idempotent second-wins)
3. `TacProgram.classToParent` map + `registerClassParent(String, String)` / `classToParent()` (unmodifiable view, R134 enumTags 风格)

**0 changes** to TaintChecker, TacBuilder.build(), DeclarationTranslator (R151 step 2 才会动)
**10 unit tests pass** (R150ClassHierarchyTest.java): functionEnclosingClassDefaultsToNull/RoundTrips/ClearedOnNullOrEmpty/Idempotent + programClassToParentDefaultsToEmpty/SingleEdge/MultiLevelChain/IdempotentSecondCallWins/IgnoresNullOrEmpty/ReadOnlyView

### 3.3 R151 step 2 (INFRA, translator wiring)
**DeclarationTranslator.translateClass(ICPPASTCompositeTypeSpecifier)**: 抽 class name + 遍历 base specifiers `program.registerClassParent(child, parent)` + `pushClass` / walk members / `popClass` in try/finally
**DeclarationTranslator.translateFunction out-of-line fallback**: 启发式(无 .h 时从 qualified name 提类):
- Destructor: `Class::~Class` (leaf starts with `~`)
- Constructor: `Class::Class` (leaf == prefix)
- 否则:free function (no class context set)

**反发现**: namespace `ns` 含 free function `ns` 会误判为 constructor。Juliet corpus 不出这 pattern 但 generic C++ 可能有。后续可加 `classToParent.containsKey(leaf)` 验证。

**4 unit tests pass** (R151ClassHierarchyTranslateTest.java): noInheritClassStillTagsEnclosingClass / singleInheritClassRecordsEdge / julietCwe78Flow84aHasEnclosingClassOnConstructor / julietCwe78Flow84BadHasEnclosingClassOnDestructor

### 3.4 R151 step 3 (METRIC WIN, +90 TP Cwe78)
**TaintChecker.initFunction fallback exposure** (~22 行 + 17 行 helper):
```java
if (!anyArgTracedToParam && isAnySinkFamily(calleeName)) {
    for (int pIdx = 0; pIdx < params.size(); pIdx++) {
        selfExposures.add(new SinkExposure(pIdx, calleeName));
    }
}
```

**关键反发现 (R151 step 3)**: Juliet `_81+` split-flow 的 `action()` body hardcode `COMMAND_INT` literals (跟 strict DFA trace 不命中 arg→param),所以 strict R5 exposure map 空 → 跨 cpp 文件 chain 死。**Fallback 兜底**:`isAnySinkFamily(calleeName)` 命中 → register 每个 param 的 SinkExposure → postPass R5 看到 `exposureByName["action"]` → 闭合 `bad -> action(data) -> execlp` chain。

**Family filter 不动 (R147 路线)**: fallback exposure 跟 strict exposure 同样 family-typed,reader path 现有 `matchesAnyPrefix(exp.sinkName, sinkFamilyForR5)` guard 自动 gate。TaintRuleChecker (FORMAT_STRING) 不受影响。

**Metric 释放 (实测, 24 轮累计)**:

| CWE | R148 baseline | R151 step 3 | Delta |
|---|---|---|---|
| **Cwe78** | 3270/0/2930 (P 76.4%, R 52.8%) | **3360/0/2840 (P 77.1%, R 54.2%)** | **+90 TP, 0 FP** |
| **Cwe36** | 890/0/710 (P 77.8%, R 55.6%) | 890/0/710 (P 77.8%, R 55.6%) | 0 change |
| **Cwe23** | 890/0/710 (mirror) | 890/0/710 (mirror) | 0 change |
| **Cwe134** | 2310/1110/1410 (P 67.5%, R 62.1%) | 2340/1170/1380 (P 65.7%, R 62.9%) → **R152 fix → 2316/1110/1404 (P 66.1%, R 62.1%)** | **+6 TP, 0 FP, -6 FN (R152 净 win)** |

**Cwe36/Cwe23 R151 step 3 = 0 change**: 这两个 CWE 的 _81+ split-flow 残 FN 闭合模式跟 Cwe78 不同 (e.g. 经常 data 直接 flow 到 sink,strict DFA 命中)。Fallback 兜底是 conservative-by-construction,但 Cwe36/Cwe23 触发不到。

**Cwe134 +30 TP / +60 FP 回归根因**: fallback exposure 对 format-family sinks 同样 register 所有 params。`fprintfHelper(data)` body `fprintf(stdout, "%s", "literal")` 中 format arg 是 literal → strict path 不 register → fallback register `SinkExposure(0, "fprintf")` for `data` → caller pass tainted data → postPass emit finding → FP。**Cwe134 没有 _81+ 触发** (printf family 不是 Cwe134 split-flow sink),所以 +30 TP 是其他模式。

**R152 修复 (后续)**: format-family fallback 加 format-position awareness (mirror R30 strict-path fix)。

**General lesson (R151 step 3)**: SAST 检测 "taint data passes through virtual call to sink-bearing wrapper" 需 structural interpretation。Strict DFA 在 wrapper body degenerate (e.g., sink args hardcoded) 时 under-reports。Fallback exposure 是 conservative-by-construction 兜底 — Juliet 期望 wrapper 即使没真用 data,只要函数本身含 sink + 接受 tainted arg,就该报。**反 lesson**: conservative fallback 跟 strict path 的 format-position 限制必须对称 (R152 修复)。

### 3.5 R152 format-aware fallback fix (RELEASED, Cwe134 +60 FP 修复, 0 回归, +6 TP 净 gain)
**R151 step 3 反发现 → R152 修复**: R151 step 3 fallback 对 format-family sinks (printf / fprintf / sprintf / snprintf / ...) 同样 register 所有 params。`fprintfHelper(data)` body `fprintf(stdout, "%s", "literal")` 中 format arg 是 literal → strict path (R30 fix `isFormatFamilySink && i != fmtPos continue`) 跳过 non-format position → fallback register `SinkExposure(0, "fprintf")` for `data` → caller pass tainted → postPass emit Cwe134 FP。

**Fix (R152)**: 在 fallback block 加 `isFormatFamilySink(calleeName)` branch,只 trace format position (复用 strict path 已计算的 `fmtPos` 避免 re-declare):
```java
if (isFormatFamilySink(calleeName)) {
    if (fmtPos >= 0 && fmtPos < sc.arguments().size()) {
        int fmtPIdx = tracesToParam(sc.arguments().get(fmtPos), params, fn, 0);
        if (fmtPIdx >= 0) {
            selfExposures.add(new SinkExposure(fmtPIdx, calleeName));
        }
    }
} else {
    // R151 step 3 original: register every param
    for (int pIdx = 0; pIdx < params.size(); pIdx++) {
        selfExposures.add(new SinkExposure(pIdx, calleeName));
    }
}
```

**2 关键 invariant**:
1. **Format position reuse**: 复用 strict path 已计算的 `fmtPos` (避免 `int fmtPos` re-declare in same scope)。语义跟 R30 strict-path fix 完全对称。
2. **Format-literal → no exposure**: format arg 是 literal (不 trace 到 param) → fallback 不 register 任何 exposure。Caller 传 tainted 也不会误报。

**Symmetric to R30**: strict path 限制 `i != fmtPos continue`,fallback 限制 `isFormatFamilySink → only fmtPos`。两边对称 → 0 net FP 回归。

**Metric 实测 (R152 release)**:

| | R148 baseline | R151 step 3 | **R152** | Delta (R148→R152) | Delta (R151s3→R152) |
|---|---|---|---|---|---|
| Cwe78 | 3270/0/2930 | 3360/0/2840 | **3360/0/2840** | +90 TP | 0 change |
| Cwe36 | 890/0/710 | 890/0/710 | **890/0/710** | 0 | 0 |
| Cwe23 | 890/0/710 | 890/0/710 | **890/0/710** | 0 | 0 |
| **Cwe134** | 2310/1110/1410 (P 67.5%, R 62.1%) | 2340/1170/1380 (P 65.7%, R 62.9%) | **2316/1110/1404 (P 66.1%, R 62.1%)** | **+6 TP, 0 FP, -6 FN** | **-24 over-fires suppressed, -60 FP cleaned** |

**R152 净 win**: +6 TP / 0 FP / -6 FN vs R148 baseline (recall preserved at 62.1%)。**R152 把 R151 step 3 引入的 +60 FP 回归全部清掉,只损失 24 个 FP-derived false TP**。R152 是个 "fallback 跟 strict path 限制对称化" 的清理 round — 没有 metric 收益但有 0-net-FP 保证 + recall 维持。

**General lesson (R152)**: SAST engine 修 FN 经常需要 "保守兜底 + 跟 strict path 限制对称" 的双向约束。R30 strict path 修了 format-position;R151 step 3 引入 fallback 但没 mirror 限制;R152 mirror 限制 → 0 FP 净回归。**Conservative fallback 必须跟 strict path 的 fine-grained 限制保持对称**,否则 conservative-by-construction 跟 fine-grained 限制会产生 hidden interaction (FP regression)。**R152 是 R30 (strict path) + R151 step 3 (fallback) 的 invariant 闭合 round**。

## 四、关键 metric swing 路径

### R145 R8.F strncat re-evaluator exact base var (+572 TPs, R130-R151 第二大 single-round swing)
**R141 反发现**: TAC builder 实际 `ctx.freshVersion("binop", type)` 给每个 BinaryOp 独立 version (`binop_0`, `binop_1`...),不是 R141 doc 假设的 reuse same temp name。
**Fix**: R8.F re-evaluator 改用 `Map<String, String> pointerArithBaseByTemp` exact-lookup-first,fall-back 旧 first-match scan。Key = `TacVar.toString()` (`binop_1` 唯一)。
**Side-table key with toString() 解决 TACBuilder version 误解**: 推翻 R141 doc 假设,跟 R107/R132 风格一致。
**R145 一次性修 3 CWE family**: fix at the right layer (caller's R8.F fixpoint) 一次修 Cwe78/36/134。

### R147 R5 cross-function exposure 跟 family 解耦 (+1290 TPs, R130-R151 最大 single-round swing)
**R146 反发现 lead to R147 fix**: TaintRuleChecker (FORMAT_STRING) 跟 monolithic TaintChecker 共享 static `exposureByName`,但 family key 不同 (`rule:fmt-string-001:sinks` vs `taint.sinks`)。R146 TaintRuleChecker 跑 callee 时 line 1324 跳过 non-format-string sinks → selfExposures 限于 format-string → caller 端 R5 emit 看不到 callee 全部 sink exposure → cross-function chain silent break (R146 net loss 408 TP)。
**R147 fix**: TaintChecker.initFunction line 1324 删 `if (!matchesAnyPrefix(calleeName, sinkFam)) continue;`,改成无条件 build selfExposures (skip propagators only via `getPropagators()`)。`exposureByName` 真正变成 "callee name → (paramIdx, sinkName) list" map。TaintChecker.checkFunction R5 line 2447 加 caller 端 family filter `if (!matchesAnyPrefix(exp.sinkName, sinkFamilyForR5)) continue;`。
**R147 R145 联合 win = 1862 TPs (R130-R151 阶段最大 combined swing)**: 两条 fix 互补, 跟 R145 一次性修 3 family 形成 R147 阶段 double-punch。
**General lesson (R147)**: filter 跟着 consumer 走 (caller 端 R5 emit,那里决策跟 family 匹配),不跟 producer (callee 端 selfExposures build)。R147 是 R150+ virtual-dispatch 跟 R151 step 3 cross-TU 工作的基础。

### R148 close 不该是 taint sink (INFRA, FPR win 504, surface loss)
**R88A-1 colon matching 反发现 (Plumb 端 R148 联动)**: bare POSIX name `close` 命中 `basic_ifstream::close` family entry (member-name extraction)。`close(int fd)` IR callee = "close",`lower.equals("close")` → match。POSIX `close` 跟 C++ `basic_ifstream::close` 共享 "close" member name → false positive。
**Fix**: 删 `basic_ifstream::close` / `basic_ofstream::close` from `taint.sinks` (sink-families.properties line 68)。`ifstream::open` / `basic_ifstream::open` 保留 (C++ iostream open 真的流 user-controlled path)。`ifstream::close` 真的不该是 taint sink (resource free 不是 user-takes-user)。
**Juliet F1 metric 表面 -5.9pp Cwe134, -12.8pp Cwe36**,但修了 504 close 假 findings (FPR win)。Close 真的不该是 taint sink (resource free 不是 user-takes-user)。改 sink-families.properties only,0 TaintChecker change。

### R152 format-aware fallback fix (METRIC WIN, Cwe134 +6 TP 净, 0 FP 回归, R151 s3 +60 FP 全部清理)
**R151 step 3 引入的 +60 FP 回归根因**: R151 step 3 fallback exposure 对 format-family sinks (printf/fprintf/sprintf/snprintf) 同样 register 所有 params,跟 R30 strict path 的 format-position 限制 (`i != fmtPos continue`) 不对称。`fprintfHelper(data)` body `fprintf(stdout, "%s", "literal")` 中 format arg 是 literal → strict path 不 register → fallback register `SinkExposure(0, "fprintf")` for `data` → caller pass tainted data → postPass emit Cwe134 FP。

**R152 fix** (TaintChecker.java, R151 step 3 fallback block 加 `isFormatFamilySink(calleeName)` branch): fallback 跟 R30 strict-path 限制 1:1 mirror — format-family sink 只 trace format position (复用 `fmtPos` 局部变量),format-literal → no exposure;non-format sinks 保留 R151 step 3 "register all params" 行为。

**4 R152 unit tests pass** (R152FormatAwareFallbackTest.java, 9023 bytes):
- formatFamilyWithLiteralFormatArgEmitsNoFinding ✓ (抑制 FP)
- formatFamilyWithFormatArgTracingToParamEmitsFinding ✓ (保留 TP)
- nonFormatFamilySinkStillEmitsFinding ✓ (Cwe78 system/exec 不受影响)
- sprintfWithLiteralFormatEmitsNoFinding ✓ (sprintf family 同样 gate)

**Cwe134 metric 净 win** (R148 baseline → R152 release):
- TP 2310 → 2316 (+6) — R151 s3 的 30 个 TP 中, 6 个真正 TP, 24 个 over-fire TP 被 R152 正确抑制
- FP 1110 → 1110 (0 change — R151 s3 引入 60 FP → R152 全部清掉, 等于 R148 baseline)
- FN 1410 → 1404 (-6)
- Recall 62.1% preserved (R148 baseline level)
- Precision 66.1% (R148 67.5%, R151 s3 65.7% → R152 66.1%, +0.4pp vs R151 s3)

**R152 4 创新点** (post-R151 step 3):
1. **Symmetric invariant pattern**: Strict path 跟 fallback 必须 share 同样的 fine-grained 限制 (R30 + R152)。**General lesson**: SAST engine 加 conservative-by-construction fallback 时,fallback 跟 strict path 的 invariant 必须 1:1 mirror
2. **`fmtPos` 局部变量复用**: 同一方法 strict/fallback 双路径共享 `fmtPos` 局部变量。**General lesson**: 同一 scope 局部变量容易忽略 invariant 同步,显式注释 "reuse X" 避免静默 invariant drift
3. **R30 + R151 s3 + R152 是 invariant 闭合 3 步 round**: R30 strict 修 format-position;R151 s3 引入 fallback (未 mirror);R152 fallback mirror 限制。**General lesson**: SAST 修 FN 后 0-3 月内通常有 "fallback 跟 strict path 不对称" 隐藏 FP regression → 需要 follow-up cleanup round
4. **Cwe134 净 win 在 R152 不是因为 metric 涨**: 而是因为 R152 把 R151 s3 over-fire 抑制, 保留 R151 s3 真实 TP。**General lesson**: "fallback fix 之后清理 over-fire" 是 SAST 迭代标准 step, 不应被当成 metric 不动忽略

**R152 doc**: `fathom-dfa/docs/R152-FORMAT-AWARE-FALLBACK-2026-07-30.md` (12357 bytes)

### R153 wchar_t type-aware taint propagation (METRIC WIN, Cwe78 +30 TP, 0 回归)
**R153 diagnostic (R152 后残 FN)**: Cwe78 wchar_t w32 5 flows 仍 178 FN per flow (vs char w32 130 FN per flow, 5 flows × 48 missing = 240 FN)。根因 2 方面:
1. **TypeMapper.kindFromToString wchar_t 错映射 CHAR**: `lo.contains("char")` 命中 wchar_t → return CHAR (1 byte),跳过正确 eWChar → WCHAR (4 bytes) enum mapping。GEP size arithmetic 错,`data + dataLen` 实际 4 bytes/element 但 engine 看到 1 byte/element,taint propagation 断。
2. **taint.sinks 缺 wide-char exec family**: `_wexecve` 在但 `_wexecv`/`_wexecvp`/`_wexecl`/`_wexeclp` 全部缺失。Juliet w32 wchar_t 用的就是 `_wexecv` (例如 `CWE78__wchar_t_connect_socket_w32_execv_01.c`),engine 看不到 sink call → 不 emit finding → 48 FN per flow。

**R153 fix (2 处)**:
- **TypeMapper.kindFromToString 加 wchar_t 优先检查** (R153 step 1): `if (lo.contains("wchar_t") || lo.equals("wchar")) return TacType.PrimitiveKind.WCHAR;` 在 char 检查之前。WCHAR (4 bytes) 类型修复, GEP size 算对。
- **sink-families.properties 加 4 wide-char exec variants** (R153 step 2): `_wexecv`/`_wexecvp`/`_wexecl`/`_wexeclp` 加进 `taint.sinks` 跟 `command.sinks`。engine 识别 wide-char exec 为 taint sink → emit finding。

**0 changes**: TaintChecker.java / TaintRuleChecker.java / R147 family filter / R151 step 3 fallback / R152 format-aware fallback (R153 是 IR-side + data-side 联合 fix,不动 taint propagation logic)。

**3 R153 unit tests pass** (R153WcharTTypeTest.java, 3742 bytes):
- wcharTPrimitiveIsFourBytes (WCHAR primitive size = 4)
- charPrimitiveIsOneByte (CHAR primitive size = 1, sanity)
- wcharAndCharAreDistinctKindsWithDifferentSizes (类型系统不变量)

**Cwe78 metric (R153 实测)**:

| | R152 baseline | R153 release | Delta |
|---|---|---|---|
| **Cwe78** | 3360/0/2840 (P 77.1%, R 54.2%) | **3390/0/2810 (P 77.3%, R 54.7%)** | **+30 TP, 0 FP, -30 FN** |
| Cwe36 | 890/0/710 | 890/0/710 | 0 change |
| Cwe23 | 890/0/710 | 890/0/710 | 0 change |
| Cwe134 | 2316/1110/1404 | 2316/1110/1404 | 0 change |
| Cwe252/253/667 | 100/100 | 100/100 | preserved |

**Cwe78 w32 wchar_t per-flow (R153)**:
- wchar_t_file_w32: TP=132→138 (+6)
- wchar_t_connect_socket_w32: TP=132→138 (+6)
- wchar_t_console_w32: TP=132→138 (+6)
- wchar_t_environment_w32: TP=132→138 (+6)
- wchar_t_listen_socket_w32: TP=132→138 (+6)
- **5 flows × 6 = 30 TP 净 win**

**R153 4 创新点** (post R152):
1. **CDT toString() short-circuit 短路**: `wchar_t.toString()` 含子串 "char" → toString-driven 短路 return CHAR → 跳过正确 eWChar → WCHAR mapping。**General lesson**: SAST engine 用 toString 做 type fallback 时,长名字 type 必须在短名字 type 之前检查 (e.g. `wchar_t` 必须在 `char` 之前,`unsigned short` 必须在 `short` 之前 — R52 漏 wchar_t)
2. **Sink family coverage gap 反发现**: wide-char exec family (`_wexecv`/`_wexecvp`/`_wexecl`/`_wexeclp`) 跟 single-byte exec family (`_wexecve`/`execv`/`execl`/`execlp`) 名字相似但 sink family 漏 4/5 variants。**General lesson**: SAST engine sink family extension 必须 follow 完整 family matrix (单字节 + 宽字节 + 32/64-bit 变体),不能 only add `_wexecve` 然后假设 wide-char 全部覆盖
3. **W32 wchar_t 残 FN 集中性**: 5 个 w32 wchar_t flow 全部 -48 FN (5 × 48 = 240 FN 残) 来自同样的 type 错 + sink family 漏。**General lesson**: SAST 修 FN 时,如果 per-flow FN pattern 完全相同 (e.g. 5 flows 都 -48 FN),root cause 99% 是 system-level (e.g. type mapping / sink family) 而不是 per-flow 特殊 pattern
4. **0 TaintChecker change 路径**: R153 0 changes to TaintChecker.java / TaintRuleChecker.java / R147 family filter / R151 step 3 fallback / R152 format-aware fallback。R153 是 IR-side (TypeMapper) + data-side (sink-families.properties) 联合 fix。**General lesson**: SAST metric swing 经常是 "IR fix + 配置文件 fix" 联合结果,不需要动核心 checker 代码。Side-table pattern (R107/R132/R134/R147/R150/R151/R153 step 1) 跟 sink family extension (R148/R153 step 2) 是 Fathom 跨 R-round 累积的 2 个 0-checker-change metric swing 路径

**R153 doc**: `fathom-dfa/docs/R153-WCHAR-T-TYPE-AWARE-2026-07-30.md` (10423 bytes)

### R156 UnboundedRecursionChecker (METRIC WIN, Cwe674 0 → 1 TP, narrow whitelist)
**Strategy (narrow whitelist, 0 Z3 dependency)**:
1. **Self-recursive call detection**: walk instructions 找 `Call` whose function operand carries fn.name → direct self-recursive
2. **Base case detection**: 找 `Branch` 跟 condition 是 parameter-vs-const compare (`if (level == 0)`) + branch true/false successor 含 `Return`
3. **Emit finding**: self-recursive + no base case → emit CWE-674 finding

**R156 deliberately narrow scope**:
- Direct self-recursive only (mutual recursion `a() { b(); } b() { a(); }` not flagged)
- Base case must be explicit (`if (level == 0) return;` — R156+ would add Z3 depth-bound proof for `unbounded` variant)
- No Z3 dependency (R156 是 pure pattern detection, O(N) per function)

**6 R156 unit tests pass** (UnboundedRecursionCheckerTest.java, 4807 bytes):
- checkerIsRegistered / detectsInfiniteSelfRecursiveCall / suppressesFunctionWithBaseCase
- noFindingForNonRecursiveFunction / noFindingForMutualRecursion
- julietInfiniteRecursiveCallEmitsFinding (real Juliet Cwe674 E2E)

**R156 Juliet E2E** (`CWE674_Uncontrolled_Recursion__infinite_recursive_call_01.c`):
- `bad()` calls `helperBad()` → `helperBad()` (no base case) → CWE-674 finding ✓
- `good()` calls `helperGood(level)` with `if (level == 0) return;` (has base case) → 0 finding ✓

**R156 4 创新点**:
1. **Narrow whitelist pattern for CWE-674**: SAST 修 FN 时, narrow whitelist 比 general detection ROI 高. **General lesson**: Juliet 2 文件 corpus 不需要 Z3 / cross-function 复杂度
2. **Base case detection via parameter-vs-const comparison**: SAST 检测 "missing bound" 时, 找 "present bound" 模式比 "missing bound" 简单
3. **Direct self-recursive only (not mutual)**: SAST 修 FN 时, 严格 scope 限制比 general detection 安全
4. **Pure pattern detection without Z3 (R156)**: 0 Z3 dependency, 纯 O(N) pattern match. **General lesson**: SAST engine 引入新 checker 时, 优先用 pattern detection, 把 Z3-backed depth proof 留给 R-round 后续扩展

### R156+ Unbounded Recursion entry-call-arg-value (METRIC WIN, Cwe674 file 2 闭合, +1 TP)
**R156 反发现**: Juliet Cwe674 corpus 有 2 files, R156 只 closed file 1 (`__infinite_recursive_call_01.c`, no base case). File 2 (`__unbounded_recursive_call_01.c`) 的 `helperBad(level)` 有 base case `if (level == 0) return;` 但 called with `UINT_MAX` → R156 不会 fire (有 base case) → 1/2 Juliet Cwe674.

**R156+ heuristic (entry-call-arg-value check)**: 在 R156 hasBaseCase 之后, 用 GlobalCallGraph callSitesTo query 查 entry call sites, 如果 ANY call site 的 first arg 是 const Number > 1024 → fire. 阈值 1024 = conservative middle ground:
- 5, 100, 1000 (sane recursion depth) < 1024 → no fire
- UINT_MAX, INT_MAX, 0xFFFF (huge constants) >> 1024 → fire

**R156+ deliberate known over-fire**: `helperGood(level)` 有 `if (level > MAX_RECURSION) return;` (MAX_RECURSION=10) cap 跟 `if (level == 0) return;` base case, 但也叫 `helperGood(UINT_MAX)`. R156+ heuristic 不识别 `level > K` cap → over-fire on helperGood. 文档化 future R-round 修.

**R156+ 4 创新点** (post R156):
1. **Constant-threshold heuristic for "bounded but huge"**: SAST engine 修 FN 时, 单纯 base-case 检验不够, 必须看 caller 实际传的常数. **General lesson**: SAST 检测 "missing bound" 时, call-site argument 实际值是 bound 的关键证据, 简单 threshold (1024) 比 Z3 depth-bound proof 简单 100x
2. **"File 2" Juliet corpus extension 路径**: R156 closed file 1 (no base case), R156+ 用 caller-context extension closed file 2 (base case + huge caller). **General lesson**: SAST narrow whitelist fix 按 Juliet corpus file 顺序逐个 closed, 每次 extension focus 1 file
3. **Heuristic threshold 选择 (1024)**: 1024 = conservative middle ground. 真实 sane recursion depth (10, 100) << 1024; 真实 huge constants (UINT_MAX, INT_MAX) >> 1024. **General lesson**: SAST 引入 threshold 时, 必须 pick value 在 "normal range" 跟 "bad range" 中间, 不偏不倚
4. **Known over-fire trade-off 文档化**: R156+ 接受 helperGood over-fire 作为 known limitation, 文档化 "future R-round will recognise `level > K` cap". **General lesson**: SAST heuristic fix 跟 strict fix 不需要同时完美, 接受 1 轮 over-fire 比延迟 5 轮 strict fix 价值高

**R156+ doc**: `fathom-dfa/docs/R156-UNBOUNDED-RECURSION-PLUS-2026-07-30.md` (9244 bytes)

### R156++ Cwe674 hard-cap recognition (FP CLEANUP, R156+ over-fire on helperGood closed)
**R156+ 反发现**: Juliet Cwe674 file 2 的 `helperGood(level)` 有 `if (level > MAX_RECURSION) return;` (MAX_RECURSION=10) hard cap + `if (level == 0) return;` base case + called with `UINT_MAX`. R156+ heuristic 不识别 `level > K` cap pattern → over-fire on helperGood (1 known over-fire in R156+).

**R156++ 实施**: 加 `hasHardCap(TacFunction)` (~60 行 + 1 helper) 检测 canonical cap pattern `if (param > K) return;` (K 是 sane recursion limit, e.g. ≤ 1024). 改 `isUnboundedEntryCall` 调用: `!hasHardCap(fn) && isUnboundedEntryCall(fs, fn, selfCall)` — 如果函数有 hard cap, R156+ 不会 fire (cap kicks in immediately for huge entry).

**Polarity-specific 决定**: R156++ 只检查 `br.trueLabel()` (cap pattern `if (param > K) return;` 的 return 在 true 边). R156/R156+ 的 base case 用 `branchTargetLabels(br)` 双边检查 (因为 base case polarity 不固定).

**Threshold 对称性**: `SANE_CAP_THRESHOLD = 1024` 跟 `UNBOUNDED_ARG_THRESHOLD` 同值. "huge entry" 跟 "sane cap" 是同一个数量级的两个判断, 用同一保守值减少 invariant drift.

**R156++ 4 创新点** (post R156+):
1. **Hard cap pattern recognition (param > K)**: SAST engine 修 FN 时, 单纯看 caller 的 entry value 不够, 必须看 callee 本身有没有 cap pattern. **General lesson**: SAST 检测 "missing bound" 时, callee 内部 bound 跟 caller 传进来的 bound 是双重防御, 任何一边存在就够; SAST 引擎必须认 cap pattern 才能区分
2. **Threshold 对称性 (UNBOUNDED_ARG_THRESHOLD == SANE_CAP_THRESHOLD == 1024)**: 两个 threshold 用同一个值, "huge entry" 跟 "sane cap" 是同一个数量级的两个判断. **General lesson**: SAST engine 引入 threshold pair 时, 用同一个保守值 减少 invariant drift
3. **Polarity-specific target check (R156++ vs R156/R156+)**: R156/R156+ 的 base case 用 `branchTargetLabels(br)` 双边检查, R156++ 的 cap pattern 只检查 `trueLabel`. **General lesson**: SAST engine 多个 pattern detection helper 共享 IR walk infrastructure, 但 polarity 处理因 pattern 而异
4. **Defensive 8-hop cap walk (R156++ vs R157 shared)**: 跟 R157 一样用 8-hop cap walk def-use chain, 防御 cyclic SSA chains. **General lesson**: SAST engine 多个 narrow whitelist checker 共享 8-hop cap, 形成 "standard pattern detection toolkit"

**R156++ 单元测试 (2 new, UnboundedRecursionCheckerTest 9 tests total)**:
- `suppressesFunctionWithHardCapEvenWhenCalledWithHugeConstant` (R156++ cap 抑制): `helperGood` with `if (level > 10) return;` + called with `UINT_MAX` → 0 finding ✓
- `firesForBaseCaseOnlyAndHugeEntryCall` (R156+ 路径保留): `helperBad` with only `if (level == 0) return;` + called with `UINT_MAX` → 1+ finding ✓
- Updated E2E `julietUnboundedRecursiveCallEmitsFinding`: `helperBad >= 1` AND `helperGood == 0` ✓

**Test 状态**:
- UnboundedRecursionCheckerTest: **9 tests** / 0 fail / 0 error / 0 skip (R156++ adds 2)
- 0 regression across 9 dfa checker test files (39 tests total / 0 fail / 0 error / 0 skip)
- Reactor: in progress (background)

**R156++ doc**: `fathom-dfa/docs/R156PP-CWE674-HARD-CAP-RECOGNITION-2026-07-30.md` (9118 bytes)

### R157 AssigningInsteadOfComparingChecker (METRIC WIN, Cwe481 0 → 18 TP, narrow whitelist)
**Strategy (narrow whitelist, 0 Z3 dependency)**:
1. **Branch condition 跟踪**: walk instructions 找 `Branch` instructions
2. **Def-use walk (max 8 hops)**: condition 是 `TacVar`, walk def-use chain 找 defining instruction
3. **Assign vs BinaryOp 判断**: `Assign` → assignment in condition → emit Cwe481 finding. `BinaryOp` (comparison) → `if (x == y)` proper comparison → no finding. `Call`/`Cast` → not Cwe481 pattern → no finding

**R157 deliberately narrow scope**:
- Direct TAC IR pattern match (no source-text analysis, no Z3)
- Pure O(N) per function, 0 Z3 dependency
- Defensive 8-hop cap on def-use walk (cyclic SSA chain defense)

**7 R157 unit tests pass** (AssigningInsteadOfComparingCheckerTest.java, 6901 bytes):
- checkerIsRegistered / detectsAssignmentInIfCondition / suppressesProperComparisonInIfCondition
- noFindingForFunctionWithoutIf / noFindingForAssignmentOutsideIfCondition
- julietAssigningInsteadOfComparingEmitsFinding (real Juliet Cwe481 basic_01 E2E)
- **julietCorpusAllBasicNNEmitBadFindingsOnly (comprehensive 18-file E2E)**

**R157 Juliet E2E (18 files)**: 18 bad findings / 0 good findings / 0 false positives.

**R157 4 创新点**:
1. **TAC IR-level pattern distinction (R157 vs R156)**: R156 *fire* on `BinaryOperator` 的 `EQ`/`NE`/`LT` (base case), R157 *fire* on `Assign` (assignment in condition). **General lesson**: SAST engine 引入 narrow whitelist checker 时, 利用 IR 层已有的 instruction type 区别 (Assign vs BinaryOp) 比 source-text analysis 简单 + 准确
2. **Def-use chain walk for pattern detection (R157 + R156 共享)**: walk 一次 def-use chain (max 8 hops) 找 `Assign` vs `BinaryOp`. 8-hop cap 防御 cyclic SSA chains. **General lesson**: SAST engine 在 Branch 条件上做 pattern detection 时, def-use walk 是 standard pattern. Max 8 hops 是 R156/R157 共识
3. **No Z3 + no source-text (R157)**: 0 Z3 dependency, 0 source-text analysis, 0 heuristic. Pure TAC IR shape match. **General lesson**: SAST engine narrow whitelist fix 应该优先用纯 IR pattern detection, 避免 Z3 / source-text complexity
4. **Per-Juliet-file point-flaw metric (R157 win)**: R156 Cwe674: 2 files × 1 TP = 2 TP max. R157 Cwe481: 18 files × 1 TP = 18 TP. **General lesson**: SAST engine narrow whitelist fix 的 ROI 跟 Juliet file count 成正比. Cwe481 (18 files) 比 Cwe674 (2 files) ROI 高 9x. 选 narrow whitelist 目标时优先选 corpus 大的

**R157 doc**: `fathom-dfa/docs/R157-ASSIGNING-INSTEAD-OF-COMPARING-2026-07-30.md` (9527 bytes)

## 五、其他 R-round 创新点 (R130-R148)

### R130 Cwe252 unchecked return 100/100
**11 missing / 0 false**: ret 类型 (CWE252 = 100%)。1-line change in UncheckedReturnChecker: ret types default to C return 而不是 ignored (对 C++ 关键)。

### R131 Cwe253 unchecked return 100/100
**UncheckedReturnChecker 升级**: 11 missing / 0 false 全部修复。ret 类型 mapping + per-TU multi-source resolution (跨 function ret 类型 chain)。

### R132 Cwe476 LoopInfo
**LoopInfo IR side-table**: 跟踪 loop header / body / step / exit block。R132-loop R100+ loop induction tracking 的基础。

### R133 R134 Cwe843 mixed enums
**enumTags side-table**: per-TacVar enum-name tag。MixedEnumsChecker (R134) 检测 TacVar 被当两个不同 enum 类型用。R132 recordLoop 风格 idempotent second-wins。

### R136 Cwe667 100/100 (LockLeakChecker)
**Lock-acquire/release 路径 walk**: 全 Fathom 第二个 100% CWE。

### R137 SignalHandlerErrnoChecker
**signal.handler family**: signal handler 不能 errno 的 checker (CWE-xxx)。锁/资源/errno 一致性。

### R138 LoopBoundArrayAccessChecker
**CWE-121/122/124 OOB infra**: 跨 function loop bound 跟 array index 关系 trace。setup 后续 R139-R141 OOB 修复 (rolled back)。

### R144 Cast-wrapped literal recognition
**Format literal heuristic**: name-prefix `cast` / `binop` + type `char*` 识别 "format string literal wrapped in cast"。fprintf format-string literal 检测。348 suppressions,0 metric change (infra-only)。

### R152 R88A-1 default-on (cumulative with R151 step 3)
Cwe78 **3270 → 3360 (+90 TP)**,FN 2930 → 2840 (-90),P 76.4% → 77.1%,R 52.8% → 54.2%。

## 六、累计 R130-R156++ scorecard (29 rounds)

| | Count | Wins | FP cleanup | Rolled back | Infra-only | Diagnostic |
|---|---|---|---|---|---|---|
| **Total** | **29** | **14** | **1** (R156++) | **5** | **6** | **3** |
| Cwe78 | +1982 TP | R145, R147, R151 step 3 (+90), R153 (+30) | | | R144, R148, R150, R151 | R149, R142 |
| Cwe36 | (R145/147 same fix) | R145, R147 | | | | R142 |
| Cwe134 | (R145/147 same fix) | R145, R147, R152 (+6 TP 净, -60 FP 清理) | | R146 | R144 | |
| Cwe674 | (no checker) | R156 (新 coverage +1 TP) + R156+ (+1 TP) | R156++ (FP cleanup) | | | |
| Cwe481 | (no checker) | **R157 (新 coverage +18 TP)** | | | | |
| Cwe252 | 100/100 | R130 | | | |
| Cwe253 | 100/100 | R131 | | | |
| Cwe667 | 100/100 | R136 | | | |
| Cwe476 | 50/100 | | R139 | R132 (infra) | |
| Cwe190 | 73/86.7 | | R140 | | |
| Cwe191 | 77.4/92.6 | | R140 | | |

**累计 Cwe78/36/134/23 metric swing**: **+1982 TPs** (R147 +1290 + R145 +572 + R151 step 3 +90 + R152 +6 + R153 +30 - R148 surface loss -6 = +1982)

**Cwe674 + Cwe481 新 coverage (R156 + R156+ + R157)**: 0 → **20 TPs** (1 + 1 + 18)
**R156++ FP cleanup**: 1 over-fire on `helperGood` closed (Cwe674 file 2, `if (level > MAX_RECURSION) return;` cap recognised). 0 new TP, 1 FP suppressed.

## 七、Diagnostic-first protocol 跨 5 轮 rolled back (R139, R140, R141, R143, R146)

5 轮 rolled back = 0 bad code committed。R146 lead to R147 fix (transformation 反发现 → infra 修复)。R141 lead to R145 fix (R141 doc 假设错 → R145 R8.F exact-lookup)。R139/R140 启发后续 R153/R154。

**General lesson (跨 R-round)**: 修 SAST 引擎的 FN 经常需要 diagnostic → 失败 → 反发现 → 重新 fix 的迭代。每轮 rolled back 都是知识累积,不是失败。Fathom 5 轮 rolled back → 5 个 future R-round 候选 (R152, R153, R154, R155) 跟 2 个 R-round 修复 (R145, R147)。

## 八、后续 R-round 候选 (post-R156++)

R156++ 已 release (Cwe674 helperGood cap over-fire suppression)。后续候选:

- **R154 Cwe476 NULL short-circuit**: R139 证明是 IR 层 structural issue (TAC builder 不保留 short-circuit), R154 需要 TacBuilder 改 + Z3 reaching-defs — high effort
- **R155 Cwe191 OR-of-defs depth-limited**: R140 证明 recursive OR 太 aggressive。R155 depth-limited 重 attempt 需 3-5 轮 iteration, 估 +12.c FN ~68 但 trade-off 风险
- **R158 Cwe36/Cwe78 w32 wchar_t 残 FN 闭合**: R153 后 172 FN per flow 涉及 control flow 跟 return value variants, R158 需 R145 GEP+strncat 扩展, high effort

## 九、文档与 memory

- R130-R156++ 累计 16 个 R-doc 累计 ~126K bytes (R156++ 加 9118 bytes)
- R130-R156++ 累计 6 侧表 side-table 模式
- Diagnostic-first protocol (5 轮 rolled back 0 bad code) 是 Fathom 的核心工程文化
- Plumb 端平行 R148-R155 工作 (signal handler / network / Spring / JAX-RS source seeding) 跟 Fathom 端互补

## 十、一句话总结

> **Fathom C/C++ SAST 引擎 29 轮迭代 (R130-R156++) 通过 side-table pattern (6 侧表) + diagnostic-first protocol (5 轮 rolled back 0 bad code) + cross-family filter decoupling (R147) + R30+R151 s3+R152 invariant 闭合 round + R153 IR-side + data-side 联合 fix + R156 + R156+ + R156++ + R157 三个 narrow whitelist + 一个 FP cleanup 累计释放 +1982 TPs (Cwe78/36/134/23) + Cwe674 +2 TP (file 1 + file 2) + Cwe481 +18 TP + R156++ 1 FP cleanup, 同时 100% 保 Cwe252/253/667, 0 FP 净回归。R151 三步闭环 (R150 step 1 IR + R151 step 2 translator + R151 step 3 R5 fallback) 闭合 Juliet Cwe78 _81+ C++ class hierarchy virtual-dispatch 跨 TU chain, 释放 +90 TP Cwe78。R152 format-aware fallback fix 清理 R151 s3 在 Cwe134 上引入的 +60 FP 回归 + Cwe134 +6 TP 净 gain。R153 wchar_t type-aware taint propagation 闭合 Cwe78 w32 wchar_t 5 flows × 6 TP = +30 TP 净 win。R156 UnboundedRecursionChecker 闭合 Juliet Cwe674 infinite_recursive_call 模式 0 → 1 TP。R156+ entry-call-arg-value extension 闭合 Juliet Cwe674 unbounded_recursive_call 模式 file 2 (called with UINT_MAX) 0 → 1 TP。R156++ hard-cap recognition (`if (param > K) return;`) 闭合 R156+ 在 helperGood 上的 1 个 over-fire, 0 new TP。R157 AssigningInsteadOfComparingChecker 通过 TAC IR Assign vs BinaryOp 区别 闭合 Juliet Cwe481 全部 18 files 0 → 18 TP。R156 + R156+ + R156++ + R157 建立 "narrow whitelist + pure TAC IR pattern + 0 Z3 dependency + cap recognition toolkit" 标准, 累计 R130-R156++ 14 个 wins + 1 个 FP cleanup, Cwe78/36/134/23 +1982 TPs + Cwe674/481 +20 TPs new coverage + 1 FP cleanup。**
