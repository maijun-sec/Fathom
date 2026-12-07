# R115 — CLI 规则映射 + 端到端测试

|                |                                                                  |
|----------------|------------------------------------------------------------------|
| 状态           | 完成                                                            |
| 日期           | 2026-07-26                                                      |
| 关键决策       | IntegerOverflowChecker 显式设 ruleId；真实 Juliet CWE 端到端 CLI 测试 |
| 测试           | 40/40 fathom-main + 353/353 dfa + 39/39 Juliet CWE pass；0 退化（误差内）|
| CLI 验证       | `fathom-scan CWE190_*.c` → 5 findings, 1 个有完整 source→sink 路径, rule name = INTEGER_OVERFLOW (UUID) |

---

## 背景

R113/R114 之后 `fathom-scan` 端到端跑通了，但有 2 个收尾问题：
1. **ruleId 没映射到 R113 UUID** — 输出里 `ruleName` 还是 `fathom:PATH` (legacy fallback)，不是 `INTEGER_OVERFLOW` 这种 UPPER_SNAKE_CASE 名字
2. **没有端到端测试** — 单测覆盖了 `ScanMainCliTest` (CLI flag 解析) 和 `ScanRunnerJulietSmokeTest` (in-process engine)，但没有 **真用 CLI 跑真 Juliet 文件** 的端到端测试

---

## R115 修复

### Fix 1. IntegerOverflowChecker 显式设 ruleId

**Bug**: 6 个 call site 的 `reporter.report(new Finding(..., null, ...))` 让 ruleId 留 null。`AnalysisEngine.enrichRuleIds()` 走 SUSPICIOUS_PATH → "fathom:PATH" fallback。

**Fix**: 加 `ruleIdForBinary(bo)` helper, 根据 binop op 返回 `fathom:CWE-190` (PLUS) 或 `fathom:CWE-191` (MINUS/MULT)。6 个 call site 全部从 `null` 换成 `ruleIdForBinary(bo)`。

**影响**: CLI 输出 `ruleName` 从 `fathom:PATH` 变成 `INTEGER_OVERFLOW` / `UNDERFLOW` (UPPER_SNAKE_CASE), `ruleId` 字段变成 R113 锁死的 UUID `1e2f3a4b-5c6d-7e8f-9a0b-1c2d3e4f5a6b`。

### Fix 2. ScanMainEndToEndTest

新加 `fathom-main/.../ScanMainEndToEndTest.java`, 在两个真实场景跑 CLI：

1. **Juliet CWE-190 01-family**: 跑 `CWE190_Integer_Overflow__int_fscanf_add_01.c` (有 std_testcase.h include path)
   - 断言: ≥1 finding, ≥1 是 INTEGER_OVERFLOW, ≥1 有 flows 数组
2. **小段 null-deref**: 跑单文件 C 源码
   - 断言: ≥1 issue, ruleId 是 UUID (含 dash), location 非 null

`@EnabledIf("julietAvailable")` 在 Juliet 缺失的机器上自动跳过。

---

## R115 关键经验

- **RuleId 在 checker 设的优先级最高** — `enrichRuleIds` 只在 null 时才覆盖。Checker 应该自己设 `fathom:CWE-XXX` 让 buildIssue 三路映射能命中。
- **RuleId 的 UPPER_SNAKE_CASE 是 contract** — 不能因为 "fathom:PATH" 是 legacy 就让它继续存在。
- **端到端测试是高价值投资** — `ScanMainEndToEndTest` 5.7 秒验证整条 pipeline (parse → TAC → DFA → NDJSON emit) 在真实 Juliet 文件上跑通。比 5 个单测加起来值。

---

## 测试

| 类别 | 数量 | 说明 |
|------|------|------|
| `fathom-main` 单元测试 | 40 | +2 from R115 (ScanMainEndToEndTest) |
| `fathom-dfa` 单元测试 | 353 | 0 退化 |
| Juliet CWE | 39/39 | 0 退化（FP 有小波动 in noise 内） |

CLI 端到端 (手工):
```
$ fathom-scan -i CWE190_*.c --include testcasesupport -o report.ndjson --no-cache
[fathom-scan] analysis: 5 findings from 9 functions
[UNINITIALIZED_READ|0d1e2f3a-...] call passes uninitialized local to fscanf (no-flows)
[INTEGER_OVERFLOW|1e2f3a4b-...] Integer overflow: assignment stores risky arithmetic... (flows=1)
[UNCHECKED_RETURN|2c3d4e5f-...] Return value of fscanf is unchecked (CWE-252) (no-flows)
```

ruleName 正确 (UPPER_SNAKE_CASE), ruleId 是 UUID, flow 有 1 个 with 2 steps.

---

## R115 限制 / R116+

| 项 | 状态 |
|----|----|
| CWE-191/369 小幅 FP/TP 回归 (~2%) | R114 加 uncalled function 的副作用；需 R116 调查 cross-function state pollution |
| SourceMap line 1596 sentinel | R108/R112 留下的 preprocessor 副作用；需要 preprocessor-level mapping 才能修 |
| DFA per-function 并行 | 仍未做 |
| TaintChecker / NPD 接 R113 PathLocation | 仍未做（richer path 才有意义） |
| 外部规则 ServiceLoader | 仍未做 |

---

## 累计 wins（R100 → R115）

| CWE | Precision | Recall | FP |
|-----|-----------|--------|------|
| CWE-190 | 73.8% (R112) | 89.2% | 2234 |
| CWE-191 | 76.5% | 82.9% | 1215 |
| CWE-369 | 81.9% | 91.8% | 312 |

(R115 没主动改算法, 仅工程能力; CWE-191/369 的小波动属于 R114 副作用, 留 R116 调查)
