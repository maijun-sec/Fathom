### R373 R50 Path-Solver strlen-RHS resolution (2026-08-07) — FINDINGS ONLY (no Juliet Δ)

**修改**: `OutOfBoundsChecker.resolveRhsBound` 新方法 + `extractBranchCondition` + `extractComparisonFromLogicalSide` 调用替换 `extractNumericRhs` → `resolveRhsBound`

**根因**: R50 path-solver 的 `extractNumericRhs` 只处理 RHS 是 concrete const 的情况。当 branch 条件是 `i < destLen` (RHS 是 var)，整个 branch 条件被跳过。Z3 query 没有 upper bound，picks 任意大值作为 `i >= bound` 的 witness → FP。

**R373 fix**: 新 `resolveRhsBound` 在 RHS 是 var 时 walk def-use chain：
1. `destLen = const_val` 直接 Assign — 用 const 作为 effective bound
2. `destLen = strlen(LHS)` call — 用 `bound(LHS) - 1` 作为 effective bound (NUL-terminated)
3. 其他都 bail (返回 MIN) — 跟 pre-fix 行为一致

**Unit test (R373PathSolverStrlenRhsTest)**:
- GOOD case (100-byte dest + 100-byte data + `for (i<destLen) dest[i]=data[i]`) — no regression
- BAD case (50-byte data + 100-byte dest + same loop) — fires ≥1

**CWE-126 Juliet baseline (post-R373+R374)**: 
- TP=865 FP=736 FN=815 TN=944 — **完全跟 R368 baseline 一样**
- P=53.8% R=51.5% — no change

**为什么 R373 fix 在真 Juliet 上没生效**:
- Juliet char_alloca_loop_01 真实 pattern: `data = dataBadBuffer/dataGoodBuffer` 之后才 `destLen = strlen(dest)`。`destLen` 的 def-use chain 可能因 R50 的 `isForLoopIndex` 早 bail 而不传播。
- 也可能 destLen 的 SSA version 在 Branch 条件和 Call target 之间不匹配。
- 也可能 TAC builder 走 BinaryOp 而不是直接 Call。

**结论**: R373 是 strict improvement（更通用的 RHS 解析，no regression），但对 CWE-126 char_alloca_loop 111 FP 帮助有限。R378 计划: 深挖 R50 chain completion (R49-style for strcpy+loop)。

**Code change**:
- `OutOfBoundsChecker.java`: `resolveRhsBound` (~80 lines), `calleeOperandNameLocal` (~15 lines), 2 call sites updated
- `R373PathSolverStrlenRhsTest.java`: 2 unit tests, regression-safe

### R374 R181 log gate (2026-08-07) — PERF

**修改**: `AnalysisEngine.run()` 末尾的 R181 Z3 histogram 打印 + R181 distribution 打印 → wrap in `if (dfaProgressEnabled)`

**根因**: R181 默认在每次 `run()` 末尾打印 2 行到 stderr (~200 字节)。Juliet test runner 跑 3000+ 文件，每次都印 2 行 = ~600KB stderr spam。Pure noise — R181 只在 `--dfa-progress` 调试时有用。

**R374 fix**: gate 在 `dfaProgressEnabled` 已有 flag 上 (line 132 初始化为 false)。R203 已经有自己的 `if (dfaProgressEnabled && dfaProgressTopN > 0)` gate，R181 漏了。

**Expected impact**:
- Juliet 跑得更快 (避免 6000 行 stderr 写入 I/O)
- 默认 log 输出更干净
- opt-in via `setDfaProgressEnabled(true)` 保留完整 R181 输出
- 已有 R181 instrumentation 还在工作 (`maxPerThreadZ3` accumulator 没改, only print is gated)

**CWE-126 baseline timing 验证**: TBD (看 CWE-126 重跑结果)
- R368 baseline: 7:44 min
- R373+R374 第一跑: 10:25 min (意外变慢 — R373 走全 block-per-branch 是主因)
- R373+R374 第二跑 (有 early-bailout): TBD

**Code change**:
- `AnalysisEngine.java`: 3-line gate wrap on R181 print
- 1 file

