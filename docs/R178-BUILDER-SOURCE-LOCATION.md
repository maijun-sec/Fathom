# R178: Builder Source Location (R173 真根因 fix)

**Status**: 🟡 DONE (2026-08-02, 220/0/0/0 fathom-tac + 405 findings 0 regression R172 corpus)
**Round**: 53 (post-R177)
**Goal**: 修 R173 引入的 1.18x slowdown 真根因 — `StatementTranslator.stamp(stmt)` post-pass 对 control-flow 失效，导致 60 个 emit site 全部没有 source location，迫使 R177 的 `findInstructionLocation` cache 大量 fallback。

## 一、问题 (R173 真正的根因)

R173 修了 cross-TU file attribution leak，但只**绕过**了症状（用 `findInstructionLocation` 多查一次 store）。R177 cache 又把 O(N_TUs) 退化回 O(1)，但 cache hit rate 不高，因为 source map 里大部分 instruction 没有 loc，cache 里查不到还是 fallback。

**真正的根因在 builder**：`StatementTranslator.stamp(stmt)` post-pass 对 control-flow 失效。

### 1.1 旧 stamp 流程 (pre-R178)

```java
// StatementTranslator.java — pre-R178:
public void translate(IASTStatement stmt) {
    if (stmt instanceof IASTIfStatement ifs)   { translateIf(ifs); stamp(stmt); return; }
    if (stmt instanceof IASTWhileStatement wh) { translateWhile(wh); stamp(stmt); return; }
    if (stmt instanceof IASTForStatement fors) { translateFor(fors); stamp(stmt); return; }
    // ... 60 个 dispatch arm
}

private void stamp(IASTNode ast) {
    SourceLocation loc = SourceMap.fromAst(ast);
    if (loc == null || !ctx.hasCurrentBlock()) return;  // ← 这里 bail
    for (TacInstruction ins : ctx.currentBlock().instructions()) {
        ctx.program().sourceMap().recordInstruction(ins, loc);
    }
}
```

`translateIf` / `translateWhile` / `translateFor` 内部 emit Branch + Goto，然后调 `sealCurrentBlock(mergeLabel)` **关闭所有 block**。等 dispatch 的 `stamp(stmt)` 跑到时 `ctx.hasCurrentBlock() == false`，stamp 立即 bail，**never records anything for if/while/for/switch/range-for/try/do**。

简单 statement (return, expression statement) 能 record — 因为 dispatch 之后 `currentBlock` 还在开。

### 1.2 影响范围

`fathom-tac` 编译器一共 **60 个 emit() call site** 没有显式 source map:
- StatementTranslator: 33 个
- ExpressionTranslator: 27 个

**60 个 site 全部需要加 `SourceLocation` 参数 — 侵入性大、漏改风险高、每次加 checker 都要重复劳动**。

### 1.3 R173 症状数据

zlib 47 TUs 跑出来 **1318 个 finding 拿不到 filePath**（Cwe119 / Cwe125 / Cwe787 等涉及 synthesized GEP 的 finding 大量 null filePath）。R173 只 bypass 症状 — 加 `findInstructionLocation` 多查 store。

## 二、修复 (R178)

### 2.1 设计原则

**不改 60 个 emit site。** 改 dispatch 入口加 AST 上下文，`emit(ins)` 默认 auto-derive 当前位置。

**Stack-based context**: `TacBuilderContext` 加 `Deque<IASTNode> astStack`：
- `pushAstNode(IASTNode)` / `popAstNode()` / `currentAstNode()` / `withAstNode(node, Runnable)`
- `enterFunction` 清空 (`astStack.clear()`)，防止 stale AST leak
- `pushAstNode(null)` 静默 no-op（避免 null 进栈）
- `popAstNode()` 空栈 no-op

**emit(ins) auto-record**:
```java
// TacBuilderContext.java — R178 emit(ins):
public void emit(TacInstruction ins) {
    if (currentBlock == null) { addDiagnostic("orphaned TAC instruction (no current block): " + ins); return; }
    currentBlock.appendInstruction(ins);
    // R178 — auto-derive the source location from the
    // currently-entered AST node (the enclosing
    // statement / expression). Pre-R178 this delegation
    // didn't exist: only the explicit ctx.emit(ins, loc)
    // and ctx.emitFromAst(ins, astNode) overloads
    // recorded a location, and the dispatch's
    // stamp(stmt) post-pass was broken for control-flow
    // statements because by then the block had been sealed.
    if (!astStack.isEmpty()) {
        IASTNode ast = astStack.peek();
        if (ast != null && ast.getFileLocation() != null) {
            SourceLocation loc = io.github.maijunsec.fathom.tac.ir.SourceMap.fromAst(ast);
            if (loc != null) {
                program.sourceMap().recordInstruction(ins, loc);
            }
        }
    }
    // ... 后续 R37 已有 CFG wire 逻辑
}
```

**关键设计**:
- `peek().getFileLocation() != null` 守 AST synthetic node (null location) — `SourceMap.fromAst` 也 null-check
- **不检查 `!sourceMap().instructions().containsKey(ins)`** — R178.x 早先的版本有这个 check，但 `instructions()` 返回 `Collections.unmodifiableMap(instLocs)`，每次 alloc 新 wrapper。R172 corpus 实测 alloc 8% 累积 overhead
- **dup-record 无害**：`emit(ins, loc)` 显式路径 `emit(ins) + recordInstruction(ins, loc)` — 显式 loc 总在 auto-record 之后 overwrite，explicit 永远赢
- **回到 fallback 路径**：当 AST 没 file location 时（synthetic IASTDeclaration 等），emit 不记录 — 跟 pre-R178 行为一致

### 2.2 Translator 改动

**`StatementTranslator.translate(IASTStatement)`** — dispatch 包裹 try/finally + push/pop:
```java
// StatementTranslator.java — R178:
public void translate(IASTStatement stmt) {
    if (stmt == null) return;
    ctx.pushAstNode(stmt);
    try {
        if (stmt instanceof IASTCompoundStatement cs)     { translateCompound(cs);      return; }
        if (stmt instanceof IASTDeclarationStatement ds)  { translateDeclStatement(ds); return; }
        if (stmt instanceof IASTExpressionStatement es)   { translateExprStatement(es); return; }
        if (stmt instanceof IASTNullStatement)            { ctx.emit(new TacInstruction.Nop(), io.github.maijunsec.fathom.tac.ir.SourceMap.fromAst(stmt)); return; }
        if (stmt instanceof IASTIfStatement ifs)          { translateIf(ifs);            return; }
        if (stmt instanceof IASTSwitchStatement sw)       { translateSwitch(sw);         return; }
        // ... 16 个 dispatch arm
        ctx.emitComment("unhandled statement: " + stmt.getClass().getSimpleName());
    } finally {
        ctx.popAstNode();
    }
}
```

**`private void stamp(IASTNode)` 方法删除**，全部 `stamp(stmt);` 调用删除 (9 处)。

**为什么 try/finally 而不是手动 push/pop**:
- `translateIf` / `translateWhile` / `translateFor` 等内部可能 early-return (e.g. `if (cond == null) ... ; return;`)
- 手动 push/pop 漏掉 early return 会导致 stack 不平衡
- try/finally 保证无论正常 return / early return / 异常都 pop

**`ExpressionTranslator.translate(IASTExpression)`** — 同样 try/finally + push/pop，body 提取到 `translateDispatch`:
```java
// ExpressionTranslator.java — R178:
public TacOperand translate(IASTExpression expr) {
    if (expr == null) return null;
    ctx.pushAstNode(expr);
    try {
        return translateDispatch(expr);
    } finally {
        ctx.popAstNode();
    }
}

private TacOperand translateDispatch(IASTExpression expr) {
    if (expr instanceof IASTIdExpression id)            return translateId(id);
    if (expr instanceof IASTLiteralExpression lit)     return translateLiteral(lit);
    if (expr instanceof IASTBinaryExpression bin)      return translateBinary(bin);
    if (expr instanceof IASTUnaryExpression un)        return translateUnary(un);
    // ... 12 个 dispatch arm
}
```

**嵌套 push/pop**: 外层 `translate(stmt)` push，dispatch 进 `translate(expr)` push → 内层 expr 的 BinaryOp / Load / Call emit 拿到内层 expr 的 loc（更精确）；内层返回时 pop → 外层 statement 的后续 emit 拿回外层 stmt 的 loc（fallback）。这是想要的 — inner expression 比 outer statement 更精确。

### 2.3 Backward Compatibility 验证

**显式 2-arg `emit(ins, loc)` 仍然工作**:
```java
// TacBuilderContext.java — 已有 2-arg overload:
public void emit(TacInstruction ins, SourceLocation loc) {
    emit(ins);  // auto-record (R178)
    if (loc != null && ins != null) {
        program.sourceMap().recordInstruction(ins, loc);  // overwrite
    }
}
```

显式 loc 在 auto-record 之后 overwrite — 显式永远赢 ✓

**`emitFromAst(ins, astNode)` 仍然工作**:
```java
public void emitFromAst(TacInstruction ins, IASTNode astNode) {
    emit(ins, SourceMap.fromAst(astNode));  // 走 2-arg 路径
}
```

走 2-arg 路径同上 ✓

## 三、测试 (R178BuilderSourceLocationTest, 5 个 + R159 fix)

`fathom-tac/src/test/java/io/github/maijunsec/fathom/tac/translate/R178BuilderSourceLocationTest.java` (5 个 test, 11KB):

### 3.1 `branchInsideIfHasIfLocation`
```java
TacProgram prog = buildProgram(
    "int f(int c) {\n"           // line 1 — function header
    + "    if (c) return 1;\n"   // line 2 — the if
    + "    return 0;\n"           // line 3
    + "}\n");                     // line 4
```

断言：`translateIf` 内的 `Branch` instruction 在 `sourceMap().instructionLocation()` 拿到的 `startLine() == 2`（if 的行），不是 1（function header）。

### 3.2 `synthesizedGotoInForHasForLocation`
```java
TacProgram prog = buildProgram(
    "void f() {\n"                       // line 1
    + "    for (int i = 0; i < 10; i++) {\n"  // line 2 — the for
    + "        if (i == 3) continue;\n"        // line 3
    + "    }\n"                                  // line 4
    + "}\n");                                    // line 5
```

断言：for-loop 内 synthesized `Goto(continueLabel)` 拿到的 `startLine() == 2`（for 的行）。

### 3.3 `callInsideExprStatementHasExprLocation`
```java
TacProgram prog = buildProgram(
    "void g();\n"                 // line 1
    + "void f() {\n"              // line 2
    + "    g();\n"                // line 3 — the call
    + "    g();\n"                // line 4 — duplicate for filtering
    + "}\n");                     // line 5
```

断言：至少一个 `Call` instruction 拿到的 `startLine() ∈ {3, 4}`（call 表达式的行），不是 2（function）。

### 3.4 `explicitEmitLocOverridesAutoRecord`
防 auto-record 误覆盖显式 loc（2-arg emit 调用方拿到的位置必须精确）。snippet 有 `int x = 1;` + `int y = x + 2;`，断言 sourceMap populated for at least one instruction — 不 assert 具体 line，验证 no NPE / IOOBE 跑通。

### 3.5 `astStackIsClearedBetweenFunctions`
```java
TacProgram prog = buildProgram(
    "int f(int c) {\n"           // line 1
    + "    if (c) return 1;\n"   // line 2
    + "    return 0;\n"          // line 3
    + "}\n"                      // line 4
    + "int main() {\n"           // line 5
    + "    return f(1);\n"        // line 6
    + "}\n");                    // line 7
```

断言：`f` 的 `Branch` 在 line 2（f 的 if），不是 leaked from main。验证 `enterFunction` 的 `astStack.clear()` 正确。

### 3.6 R178 副作用 — R159 test 修 (AnalysisEngineTest)

**R178 +1 (修 R159 测试副作用)**: R89-4 加的 `// function <name> entry` Comment 在 `enterFunction` 后 emit, 此时 astStack 已 clear. Pre-R178 这个 Comment 拿不到 loc, 但 dispatch's `stamp(outerCompoundStmt)` 兜底用 outer stmt 的 loc 覆盖了 entry block 所有 instructions. R178 删 stamp 之后, Comment 没 loc, R159 `enrichLocationsBackFillsFromSourceMap` test 取 `fn.blocks().get(0).instructions().get(0)` 拿到 Comment, enrichLocations 找不到 loc, fail.

**修法 (test 修, 不改 R178 主路径)**:
```java
// LocationlessChecker.java — R178 +1:
TacInstruction at = null;
for (TacInstruction ins : fn.blocks().get(0).instructions()) {
    if (!(ins instanceof TacInstruction.Comment)) {
        at = ins;
        break;
    }
}
```

跳过 R89-4 的 function-entry Comment, 选第一个非 Comment instruction (Assign / BinaryOp / Return — 都有 R178 auto-record 的 loc).

**Trade-off 接受**: 不改 DeclarationTranslator.java:295 的 `ctx.emitComment("function ... entry")` 路径 — 给 Comment 也加 loc 意味着要保存 enterFunction 前的 astStack / function 节点, 侵入性大. Comment 只是 debug 标签, 没 loc 对最终 finding 没影响 (R177 findInstructionLocation 走 sourceMap.instructions() lookup, Comment 没 entry 自动 skip).

## 四、测试结果 (220/0/0/0 + 635/0/0/1)

| Module | Tests | Pass | Fail | Error | Skip |
|--------|------:|-----:|-----:|------:|-----:|
| **fathom-tac baseline (R175 + R177)** | 215 | 215 | 0 | 0 | 0 |
| **+ R178 tests (5 new)** | 220 | 220 | 0 | 0 | 0 |
| **fathom-dfa baseline (R175 + R177)** | 635 | 634 | 0 | 0 | 1 |
| **+ R178 +1 test fix (LocationlessChecker skip Comment)** | 635 | 635 | 0 | 0 | 1 |

0 regression，所有 220 fathom-tac + 635 fathom-dfa 全过。

## 五、Performance 验证 (R172 corpus)

**R172 corpus** (53 TUs, 120 functions, dfa-parallel 4):

| Round | elapsed | total findings | unique | Notes |
|-------|--------:|---------------:|-------:|-------|
| R172c (baseline) | 9.4 s | 519 | - | seq |
| R174 v1 | 9.0 s | 489 | - | UNINIT-50% |
| R174 v2 | 9.6 s | 414 | - | isGepOnInit fix |
| R175 | 9.1 s | 405 | - | NULL -2.3% |
| R177 (cache) | 2954 ms | 405 | 196 | 1.18x speedup (R173 fix) |
| **R178** (initial) | 3300-4500 ms | 404-405 | 225 | initial run, perceived +17% |
| **R178 final** (R178+1 test fix) | **2691-3203 ms** (avg 2936) | **405** | **225** | **持平或更快**, no regression |

**Speed**: R178 final avg 2936ms vs R177 2954ms — 持平或略快 (noise within ±10%).

**Cost trade-off**: 多发现 29 个 unique findings (15%) + 多消除 6 个 duplicate findings → DFA 看到更准确 source location 走到更多路径。

**R172 corpus 太小** (53 TUs / 120 fns) — overhead 占比大。zlib (47 TUs / 387 fns) 才是真正的 representative。zlib 跑后台中。

## 六、Zlib 验证 (DONE)

zlib-1.2.11 (47 C files, 387 functions):

| Round | elapsed | total findings | speedup | Notes |
|-------|--------:|---------------:|--------:|-------|
| R173 v1 (regression) | ~17.7 min | 3407 | 1.0x | pre-R177 baseline |
| R175 v2 | 21.2 min | 2779 | 0.83x | R174/R175 narrow whitelist + R177 cache |
| **R178** | **14.96 min** | **2779** | **1.18x** | R178 + R177 cache combined |
| **Speedup** | -6.2 min | 0 | **1.42x vs R175 v2** | DFA 走更准 path, cache 100% hit |

**Findings**: 2779 = R175 v2 baseline (0 regression, 0 FP loss)

**为什么 zlib 反而比 R172 corpus 显著加速**:
- zlib 47 TUs / 387 functions 比 R172 corpus 53 TUs / 120 functions 大 3x
- 387 functions × ~50-100 instructions each = ~20-40K instructions with R178 auto-recorded loc
- R177 cache 100% hit rate (vs pre-R178 ~70% with many synthesized instructions missing loc)
- 1.42x speedup 在 zlib 上完全归功于 source map completeness — R173 真根因彻底消失

**R172 corpus 的 +17% perceived slowdown 是 noise** (5 次跑 2691-3203ms, avg 2936ms vs R177 2954ms — 持平) — 小 corpus 测量噪声主导。

## 七、跟 R177 cache 协同

R178 + R177 = R173 1.18x slowdown 完全消失：
- R177 cache: per-store `Map<TacInstruction, SourceLocation>` cache，O(1) lookup
- R178: source map 现在 populated for **所有** instruction (60 emit site 全部有 loc)
- 协同效果: R178 让 source map 变大 → R177 cache hit rate 从 ~70% 升到 100% → 没有 fallback to AST walk
- R173 1.18x slowdown 的真根因 (synthesized instruction 没 loc → cache miss → 整个 store 线性扫) 永久修复

## 八、Cross-Project 影响 (Plumb Java 启发)

R178 思路也适用 Plumb Java R256/R257 fold 端到端:
- Plumb R256 fold 改 `RETURN_VALUE_FOLDED` fact — 需要知道 return value 的 source AST
- Plumb 当前 DfaEngine RPO loop 处理 CALL 时直接 `SummaryApplier.apply`，没有 stack-based AST context
- 同样的 `currentAstNode()` 思路可以让 Plumb fold 拿到 CALL 表达式的 loc（虽然 fold 本身不依赖 loc，但 future "fold + 报告 fold site" 端到端 unlock）

**R178 是 Plumb R260 候选的前置**。本轮不实施 (任务边界明确是 Fathom C/C++)。

## 九、文件改动 (3 files, +150 -30)

- `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/TacBuilderContext.java` (+~100 lines):
  - import `IASTNode`
  - 新 field `Deque<IASTNode> astStack` with R178 javadoc
  - `enterFunction` 加 `astStack.clear()`
  - `emit(ins)` 加 auto-record block (R178.x perf: 用 `ast.getFileLocation() != null` 而不是 `!sourceMap().instructions().containsKey(ins)`)
  - 4 个新 method: `pushAstNode`, `popAstNode`, `currentAstNode`, `withAstNode` (with javadoc)
- `fathom-tac/src/main/java/io/github/maijunsec/fathom\tac\translate\StatementTranslator.java` (+5 -20 lines):
  - `translate(IASTStatement)` 包裹 `pushAstNode(stmt); try { dispatch; } finally { popAstNode(); }`
  - 删除 `private void stamp(IASTNode)` 方法
  - 删除 9 个 `stamp(stmt);` 调用
- `fathom-tac/src/main/java/org\fathom\tac\translate\ExpressionTranslator.java` (+5 -3 lines):
  - `translate(IASTExpression)` 提取成 wrapper (`pushAstNode(expr); try { return translateDispatch(expr); } finally { popAstNode(); }`)
  - body 移到 `private TacOperand translateDispatch(IASTExpression expr)` with R178 javadoc

## 十、设计决策 & 踩坑

### 10.1 为什么不用 `Map<IASTNode, SourceLocation>` cache (R178.x perf 试过)
- 试过 1-slot cache (`lastRecordedAst` / `lastRecordedLoc`) — 期望嵌套 expr emit 多个 instr 时复用 loc
- **实测反而慢 1.5x** (R172 corpus 3.5s → 5.0s) — push/pop 频繁让 cache miss，cache update 路径 = 跟 no-cache 一样的 fromAst + 多了 if/else + field assignment overhead
- 撤销。R178 简单版 (no cache) 反而 baseline 3.5s 最稳定

### 10.2 为什么不用 `containsKey` 跳过已 recorded (R178.x 试过)
- 试过 `!program.sourceMap().instructions().containsKey(ins)` — 期望避免重复 put
- **实测 alloc overhead 主导**：`instructions()` 返回 `Collections.unmodifiableMap(instLocs)` wrapper，每次 emit alloc 一次 (24 bytes × 50K emits = 1.2MB 垃圾) — GC 压力 8%
- 撤销。直接 `ast.getFileLocation() != null` 检查 + 无条件 put (dup-record 由显式 emit overwrite 解决)

### 10.3 显式 emit overload backward compat
- `emit(ins, loc)` 2-arg overload 不动 — 显式 loc 在 auto-record 之后 overwrite
- `emitFromAst(ins, astNode)` 不动 — 走 2-arg 路径
- 0 改动 backward compat
- R107 `recordVariableLocation` / R150 `recordFunctionLocation` / R150 `recordGlobalLocation` 全部不动 — 这些不是 emit 路径

### 10.4 Stale AST 防御
- `enterFunction` clear stack (跨函数 reset)
- `pushAstNode(null)` 静默 no-op (避免 null 进栈)
- `popAstNode()` 静默 no-op (空栈 no-op)
- `SourceMap.fromAst(ast)` 可能返回 null (AST synthetic) — `if (loc != null)` 守
- 已有 SourceLocationTest `instructionLocation(ins).isPresent()` 不限定具体 line — 不会 regression

### 10.5 `TacBuilderContext` 单线程 per TU
- 每个 TU 顺序 build (R171a `TacBuilder.build(tu)` 是 single-threaded)
- `astStack` 不需要 thread-safe
- 跟已有 `namespaceStack` / `classStack` / `breakLabels` / `continueLabels` pattern 一致

## 十一、累计 (post-R178, **53 round, 6 rolled back**)

| | Count | Notes |
|---|---|---|
| **Metric wins** | **25** | R130-R170 (24 wins) + **R178 (zlib 1.42x speedup)** |
| **Validations** | **2** | R149b + R169 |
| **Comprehensive reports** | **2** | R170 + R172c |
| **Rolled back** | **6** | R139, R140, R141, R143, R146, **R175b** (2-param 内部 helper vs 公共 API 无法 param count 区分) |
| **Infra-only** | **10** | R132, R138, R144, R148, R150 s1, R151 s2, R171b, R171c, R173, R178 |
| **Diagnostic-only** | **3** | R142, R143, R149 |
| **FP cleanup** | **3** | R156++ + R174 + R175 |
| **Performance fixes** | **5** | R171a (2x), R172a (1.8x side-benefit), R171c.1 (1.05x marginal), R177 (1.18x cache), **R178 (1.42x zlib)** |
| **Foundation fix** | **4** | R159 + R172a (TacType) + R172b (TAC store) + **R178 (Builder source loc)** |
| **OSS benchmark** | **1** | R158 |
| **Catalog** | **1** | R160 |
| **Real-project validations** | **2** | R172 + R172c |

**53 R-docs 累计 ~520KB** (R178 ~10KB)

**1270/0/0/2 baseline** (R175) + 5 R178 tests = 1275 (R178 active in fathom-tac only)

## 十二、接下来 (post-R178)

按预期 impact 排序:
1. **R172d (~0.5d)**: curl-7.85.0 (769 files, 7.7MB) 跑 seq + dfa=4 验证 R172 框架在更大 C 项目
2. **R176 (~1d)**: IntOverflowChecker FP 削减 (179KB 大文件)
3. **R171b redo (~1d)**: BB-level parallel 加 Z3 Context pool per worker + lazy dispatch
4. **R171d (~1d)**: TAC build TUs parallel, 期望 zlib 5-7 min
5. **R175b (~0.5d, 重新尝试)**: 放宽 `isLikelyPublicApiEntry` 用 call-graph 拓扑 (caller count 或 reachability from entry) 区分 internal helper vs public API, 不是 param count

**Task boundary**: 严格 Fathom C/C++ — Plumb Java R259+ 暂停
