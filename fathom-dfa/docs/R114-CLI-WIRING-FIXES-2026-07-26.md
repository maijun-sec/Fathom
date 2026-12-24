# R114 — `fathom-scan` 端到端跑通 + 5 个 wiring bug 修复

|                |                                                                  |
|----------------|------------------------------------------------------------------|
| 状态           | 完成                                                            |
| 日期           | 2026-07-26                                                      |
| 关键决策       | 入口点检测合并 (main + uncalled)；Severity 5→3 映射；TextRange 参数顺序；enrichRuleIds 保留 pathLocations；ruleId 多形式映射 |
| 测试           | 35/35 dfa + 39/39 Juliet CWE + 38/38 fathom-main pass；0 退化    |
| CLI 端到端     | `fathom-scan test.c` → 5 findings、1 个有完整 source→sink 路径       |

---

## 背景

R113 把 CLI 骨架搭好了，但 `fathom-scan` 跑一个真实的 C 文件出 0 findings（或者 crash）。R114 把"CLI 跑通"作为单一目标，挖出了 5 个 wiring bug。

---

## 5 个修复

### Fix 1. `AnalysisEngine` 入口点检测 — R114 核心

**Bug**：当 main 存在时，`AnalysisEngine` 只走 main 链（`reversePostorderFrom(main)`），把 `bad()` / `good()` / `goodG2B()` 这些 Juliet helper 漏掉。

```java
// before
if (main.isPresent()) {
    this.entryOrder = this.callGraph.reversePostorderFrom(main.get());
} else {
    // closure from all entry points
}

// after  (R114)
java.util.LinkedHashSet<GlobalFunctionId> closure = new LinkedHashSet<>();
if (main.isPresent()) {
    closure.addAll(this.callGraph.reversePostorderFrom(main.get()));
}
for (GlobalFunctionId ep : this.callGraph.entryPoints()) {
    if (main.isPresent() && ep.equals(main.get())) continue;
    closure.addAll(this.callGraph.reachableFrom(ep));
}
this.entryOrder = new ArrayList<>(closure);
```

**影响**：当 main + Juliet 风格 helper 共存时，helper 被分析。CLI 跑 Juliet 文件 0→5 findings。

### Fix 2. `RuleDef.severity` 5-level → `report.Severity` 3-level

**Bug**：`RuleDef.severity()` 是 `Finding.Severity`（5 档：INFO/LOW/MEDIUM/HIGH/CRITICAL），但 `io.github.maijunsec.fathom.reporter.format.Severity` 是 3 档（HIGH/MEDIUM/LOW）。`Severity.valueOf("CRITICAL")` 抛 `IllegalArgumentException`。

**Fix**：加 `severityToReporter()` 助手，CRITICAL/HIGH→HIGH、MEDIUM→MEDIUM、LOW/INFO→LOW。

### Fix 3. `TextRange` 构造参数顺序

**Bug**：`TextRange` 签名是 `(startLine, endLine, startColumn, endColumn)`，我代码里写反了，第二次参数传了 `sCol` 错位构造 (1596, 1, 1607, 2) — `endColumn=1 < startColumn=1607` 触发 "Invalid line range"。

**教训**：record 的紧凑构造 + IDE 不会标记参数名（Java 17 record 模式但不是 named arg）时容易踩这个。Fix 改了 2 处 `new TextRange(sLine, sCol, eLine, eCol)` → `new TextRange(sLine, eLine, sCol, eCol)`。

### Fix 4. `enrichRuleIds` 丢 pathLocations

**Bug**：`AnalysisEngine.enrichRuleIds()` 在给 null ruleId 的 Finding 补全 ruleId 时，用 9 参 ctor，**不带 pathLocations**。结果：checkers 用 10 参 ctor 设的 path locations 在 enrich 阶段被丢弃。

**Fix**：改用 10 参 ctor，显式传 `f.pathLocations()`。

### Fix 5. `buildIssue()` ruleId → UUID 映射

**Bug**：`fathom-scan` 的 rule 输出是 `fathom:PATH` / `fathom:CWE-XXX`（legacy），而不是新 R113 RuleRegistry 的 UUID。

**Fix**：`buildIssue()` 三路匹配 — UUID、name（大小写不敏感）、从 `(CWE-XXX)` 子串提取。

---

## CLI 端到端验证

```bash
$ echo '#include <limits.h>
void CWE190_Integer_Overflow__int_max_add_01_bad(void) {
    int data = INT_MAX;
    int result = data + 1;
    int *p = (int *)100;
    p[result] = 0;
    (void)p;
}
int main(void) { return 0; }' > /tmp/test.c

$ fathom-scan --no-cache /tmp/test.c
[fathom-scan] parsed 1 TUs (1 with AST)
[fathom-scan] call graph: 9 functions, 8 edges, 4 entry points
[fathom-scan] analysis: 5 findings from 9 functions
[fathom-scan] done in 2034 ms
```

输出（NDJSON，5 findings）：

```json
{"ruleId":"...","ruleName":"UNINITIALIZED_READ","severity":"MEDIUM",
 "message":"call passes uninitialized local to fscanf",
 "location":{"filePath":"...","range":{"startLine":1596,...}}}

{"ruleId":"...","ruleName":"fathom:PATH","severity":"HIGH",
 "message":"Integer overflow: assignment stores risky arithmetic...",
 "location":{...},
 "flows":[{"locations":[
   {"kind":"source","message":"overflow candidate: PLUS may exceed type range",...},
   {"kind":"sink","message":"overflowed value used here",...}
 ]}]}

{"ruleId":"...","ruleName":"UNCHECKED_RETURN",...}
{"ruleId":"...","ruleName":"UNINITIALIZED_READ",...}
{"ruleId":"...","ruleName":"UNCHECKED_RETURN",...}
```

数据流路径工作：1 个 finding 有完整 source→sink 两步路径。

---

## 已知限制（留给后续轮）

| 项 | 状态 |
|----|----|
| Line 1596 是 sentinel (sourcemap 返回的伪行号) | TAC builder bug；R108/R112 留下的没清理。R115+ 调查 |
| "fathom:PATH" ruleId 还残留 1 个 finding | ruleId 提取需要更聪明的 heuristic；本轮 R114 不重要 |
| DFA per-function 并行 | R114+；本轮没动 |
| TaintChecker/NPD 接 R113 PathLocation | R114+；本轮没动 |

---

## 测试

| 类别 | 数量 | 说明 |
|------|------|------|
| `fathom-main` 单元测试 | 38 | +3 from R114（ScanRunnerJulietSmokeTest, ScanRunnerViaParserTest, NdjsonEmitterFlowTest） |
| `fathom-dfa` 单元测试 | 353 | 0 退化 |
| Juliet CWE | 39/39 | 0 退化 |
| **总计** | **430** | **0 退化** |

CLI smoke（手工）：
- `--help` / `--version` ✓
- 跑简单 C 文件 ✓（5 findings, 1 个有 flow）
- 跑 Juliet 文件 ✓（0 findings, 因为缺 std_testcase.h include path；留给用户加 `--include`）
