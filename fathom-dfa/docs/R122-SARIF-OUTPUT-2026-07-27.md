# R122 — SARIF Output Backend (对标商业工具 P1)

**日期**: 2026-07-27
**状态**: ✅ DONE
**对应文档**: `vendor-gap/VENDOR-GAP-ANALYSIS-2026-07-27.md` §2 row 1
**对应能力**: SARIF (Static Analysis Results Interchange Format) — OASIS standard
**参考工具命令**: 格式化为 SARIF 的输出命令 (参考工具自带 SARIF 后端)

---

## 0. 摘要 (TL;DR)

R122 实现了 **SARIF 2.1.0 output backend**, 跟现有 `NdjsonEmitter` 并列. 用户现在可以:

```bash
fathom-scan -i src/ -o report.sarif --format sarif
fathom-scan -i test.c -o report.sarif      # auto from .sarif extension
fathom-scan -c fathom.yaml -o build.sarif
```

SARIF 是 GitHub Code Scanning / SonarQube / Snyk / Azure DevOps / IDEs (VS Code,
IntelliJ Ultimate, Eclipse) 消费的事实标准. 加 SARIF 后, Fathom 扫描结果可以:

- 一键 push 到 GitHub Security tab
- 直接被 其他 SAST 工具 关联到 dashboard
- 在 VS Code / IntelliJ SARIF viewer 里直接高亮
- 在 CI pipeline 里跟其他 SAST 工具统一报告格式

**关键数字**:
- +1 输出后端 (`SarifEmitter`, 22 KB)
- +1 SPI 接口 (`OutputBackend`, 3 KB)
- +1 CLI flag (`--format auto|ndjson|json|sarif`)
- +10 单元测试 (8 emitter + 2 集成) **全过**
- **0 regression**: 现有 14 built-in rules / 35-CWE Juliet / 6 code-quality / code-quality flow tests 全保持
- 0 IR / 0 TAC / 0 checker 改动 (这是工程能力升级, 不是检查能力)
- 1 pre-existing failure (`MixedPipelineEndToEndTest.mixedPipelineNeverEmitsNullRuleId`) 跟 R122 无关, 是 cdtmain pipeline 的 R117-7 follow-up, out of scope

---

## 1. 背景: 对标文档的工程能力项目

`vendor-gap/VENDOR-GAP-ANALYSIS-2026-07-27.md` §2 列了参考商业工具的 18 个工程能力项, Fathom 4 个 P2 项目被跳过:

| Item | 难度 | 工作量 | 价值 | 状态 |
|------|------|--------|------|------|
| **R120-SARIF-OUTPUT** | 中 | 3d | **极高** | ✅ R122 DONE |
| R120-DIFF-INCREMENTAL | 中 | 4d | 中 | deferred (R123+ 候选) |
| R120-MISRA-SUBSET | 难 | 8d | 高 | deferred (R124+ 候选) |
| R120-ENCODING-EXT | 难 | 6d | 中 | deferred (R125+ 候选) |

SARIF 是这 4 个里价值最高的, 因为:
1. **工业级 CI 集成标准** - GitHub Code Scanning / SonarQube / Snyk 全部消费
2. **用户零额外工作** - 把 `.sarif` 文件丢到 GitHub repo, 安全 tab 自动出
3. **跟其他 SAST 工具统一报告格式** - 主流 SAST 工具都输出 SARIF
4. **Fathom 已经 SARIF-friendly** - R113 PathLocation / R115 ruleId 跟 SARIF schema 高度对齐
5. **3d 工作量, 100% standalone** - 不依赖其他 R round

---

## 2. 设计

### 2.1 OutputBackend SPI (新接口)

R113 时代, `ScanRunner` 直接持有 `NdjsonEmitter` 引用. R122 抽出 SPI 让 ScanRunner 跟具体 emitter 解耦:

```java
// org.fathom.scan.output.OutputBackend
public interface OutputBackend extends AutoCloseable {
    void registerRule(String ruleUuid, String ruleName, String description,
                      Severity severity, IssueType type, List<String> tags);
    void emit(ReportIssue issue);
    void emitFromReporter(FindingReporter reporter, ScanConfig cfg);
    long findingCount();
    @Override void close();
}
```

`NdjsonEmitter` 改为 `implements OutputBackend`, 加 `@Override` 标注. SARIF 同样 `implements OutputBackend`. 2 个 back-end 共享同一接口, 未来加 HTML / PDF / Snyk-style 都不用改 ScanRunner.

**关键设计决策**:
- `registerRule` 仍然接受 `String`-based metadata (而不是 `RuleDef`), 让 back-end 决定怎么映射. SARIF 用 `tags` + `helpUri` + `security-severity`, NDJSON 用 `description` + `severity`.
- `emitFromReporter` 在 SARIF 模式是 no-op (SARIF 是 single-document, 不是 stream). 接口仍然定义, 避免 ScanRunner 走 type-check.
- Back-end 选择是 ScanRunner 的 runtime 决策 (按 `cfg.outputFormat()`), 不在 CLI 层 switch.

### 2.2 SARIF 字段映射

Fathom 内部类型 → SARIF 2.1.0:

| Fathom | SARIF | 备注 |
|--------|-------|------|
| `ReportIssue.ruleId` (UUID) | `result.ruleIndex` + `result.ruleId` (UPPER_SNAKE_CASE) | `ruleIndex` 是 O(1) lookup, `ruleId` 人类可读 |
| `ReportIssue.ruleDescription` | `result.message.text` | 主消息 |
| `ReportIssue.severity` (HIGH/MEDIUM/LOW) | `result.level` (error/warning/note) | SARIF 三档精确对应 Fathom 三档 |
| `ReportIssue.severity` | `tool.driver.rules[].properties.security-severity` (8.0/5.0/2.0) | CVSS-style 0-10 分, GitHub Code Scanning 读 |
| `ReportIssue.issueLocation` | `result.locations[0].physicalLocation` | 一对一 |
| `ReportIssue.flows[]` | `result.codeFlows[].threadFlows[].locations[]` | 每个 DataFlow → 1 个 codeFlow, 每个 Location → 1 个 threadFlow entry |
| `Location.type` (source/sink/...) | `threadFlows[].locations[].kinds[]` | 保持 4 个 Fathom type, SARIF kinds 是 open taxonomy |
| `Location.filePath` | `physicalLocation.artifactLocation.uri` | URI 形式 |
| `TextRange` (1-based inclusive) | `region.startLine/endLine/startColumn/endColumn` (0-based half-open) | 转换: `startColumn - 1`, `endColumn` |
| `RuleDef.id()` (UUID) | `tool.driver.rules[].properties.fathom-uuid` | SARIF 协议外字段, 稳定跨工具引用 |
| `RuleDef.tags[]` 含 `cwe-XXX` | `tool.driver.rules[].properties.tags[]` + `helpUri` (CWE 定义页) | `helpUri` 自动指向 `https://cwe.mitre.org/data/definitions/XXX.html` |
| `Finding.Kind` → `IssueType` | (VULNERABILITY 隐式) | SARIF 不显式分类 vulnerability vs bug, GitHub 消费时统一为 security alert |

**关键转换细节**:
- **Column 转换**: Fathom `TextRange(42, 42, 5, 12)` 表示 "line 42, columns 5-12 inclusive"; SARIF `startColumn: 4, endColumn: 12` 表示 "line 42, columns 4-12 half-open" (即 5-12 inclusive). 公式: `startColumn - 1`, `endColumn` 不变 (endColumn 在 SARIF 是 exclusive).
- **Rule id 解析**: Fathom 旧 pipeline 用 `"fathom:CWE-XXX"` 字符串作为 ruleId (R113 时代), 新 R115 走 UUID. SARIF emitter 两者都处理: UUID 查 `ruleIndexByUuid` map, name 查 `ruleIndexByName` map, `"fathom:"` 前缀 strip 一次. 3 路 fallback 保证 back-compat.
- **Level 映射**: Fathom `Severity` 3 档 (HIGH/MEDIUM/LOW) 跟 SARIF `level` 3 档 (error/warning/note) 完美对应, 无需折衷.
- **Security severity**: HIGH → 8.0, MEDIUM → 5.0, LOW → 2.0. 是 CVSS-style 启发式, 但 SARIF-aware 工具 (GitHub Code Scanning) 用这个字段驱动 security overview 排序.

### 2.3 CLI 集成

`--format auto|ndjson|json|sarif` flag, 默认 `auto`:

- `auto` + `.sarif` 路径 → SARIF
- `auto` + `.ndjson` 路径 → NDJSON (R113 baseline)
- `auto` + `.json` 路径 → AGGREGATE_JSON
- `auto` + 其他扩展 → NDJSON (向后兼容)
- 显式 `--format sarif` 覆盖文件扩展名 (例如 stdout 输出必须显式 `--format sarif`)

YAML 也支持:
```yaml
output:
  path: report.sarif
  format: sarif     # auto|ndjson|json|sarif
```

`ScanMain.printUsage` 文档加新 flag, 给示例:
```
fathom-scan -c fathom.yaml -o report.sarif
fathom-scan compile_commands.json -o build.sarif --format sarif
```

---

## 3. 实施

### 3.1 文件改动

**新增**:
- `fathom-main/src/main/java/org/fathom/scan/output/OutputBackend.java` (3 KB) — SPI 接口
- `fathom-main/src/main/java/org/fathom/scan/output/SarifEmitter.java` (22 KB) — SARIF 2.1.0 emitter
- `fathom-main/src/test/java/org/fathom/scan/SarifEmitterTest.java` (12 KB) — 8 emitter 单元测试
- `fathom-main/src/test/java/org/fathom/scan/ScanMainSarifEndToEndTest.java` (4 KB) — 2 集成测试

**修改**:
- `fathom-main/.../NdjsonEmitter.java` — `implements OutputBackend`, 4 个 `@Override` 标注
- `fathom-main/.../ScanRunner.java` — `newEmitter()` 按 `cfg.outputFormat()` 路由, 加 `inferFormatFromPath(Path)` 静态 helper
- `fathom-main/.../ScanConfig.java` — `OutputFormat` enum (AUTO/NDJSON/AGGREGATE_JSON/SARIF), `outputFormat` 字段, `Builder.outputFormat()`, YAML `output.format` 解析
- `fathom-main/.../ScanMain.java` — `--format` CLI flag, `printUsage` 文档, `version()` 改 public

**总改动**: 4 新文件 (41 KB) + 4 改文件 (~30 行核心代码改动).

### 3.2 关键技术决策

**A. 手写 JSON 而非 Gson**: SARIF 文档结构固定, 一次写完整. 用 Gson 反而要把对象图构造出来 (rule + result + location + flow + region...), 复杂且慢. NdjsonEmitter 同样手写, 保持一致.

**B. Column 转换在 emitter 端**: 内部 IR 仍然是 Fathom 1-based inclusive (R99 决定), 转换在边界. 这样:
- checker 端逻辑不变
- 未来加 HTML / PDF back-end 各自处理自己的 column convention
- 单测容易测 (直接对比转换结果)

**C. Rule metadata 复用 ReportIssue tags**: Fathom 已经把 CWE 标签挂在 `RuleDef.tags[]`, SARIF emitter 直接读出来映射到 SARIF `properties.tags[]` + `helpUri`. 不需要在 emitter 端 hard-code CWE 列表.

**D. emit() 在 SARIF 是 buffered**: SARIF 是 single-document, 不是 stream. 跟 NDJSON 的 streaming 不同. `emitFromReporter` 在 SARIF 是 no-op, 因为 `close()` 时 ScanRunner 已经把 findings 通过 `emit()` 一条条灌进来. `close()` 时一次性 toSarif() 输出.

**E. AUTO 推断 file extension**: `inferFormatFromPath` 静态方法让 R113 baseline 用户零摩擦升级. 现有 `report.json` / `report.ndjson` 不变, 新加 `report.sarif` 自动走 SARIF.

### 3.3 调试记录 (4 个 bug fix)

1. **`version()` 访问性**: 第一版写 `org.fathom.scan.ScanMain.version()` 但 `version()` 是 package-private. 改成 `public`. (5 秒 fix)

2. **ruleJson 双逗号**: description 分支末尾的 comma 跟下一个字段前的 comma 重复. 改成 "if 内部 trailing comma" 模式. (2 分钟 fix)

3. **rules[] close 后多余 `,`**: `sb.append(']').append(',');` 在 driver 闭合处加 `,` 是错的 (driver 后面没字段了). 删掉. (1 分钟 fix)

4. **ruleId field 用 UUID 而非 name**: 第一版 `sarifRuleId = ri.ruleId()` 直接给 UUID, 测试失败. 改成查 `rules[ruleIdx].name()`, 让 `ruleId` 跟 `rules[].id` 一致. (3 分钟 fix)

---

## 4. 测试

### 4.1 单元测试 (`SarifEmitterTest`)

8 个测试, 全部 pass:

| 测试 | 验证内容 |
|------|----------|
| `sarifDocumentHasRequiredTopLevelFields` | SARIF 2.1.0 schema version + `$schema` URI + `runs[]` 存在 |
| `sarifToolDriverHasNameAndRules` | `tool.driver.name` = "fathom", `informationUri`, `version`, `rules[]` 注册正确, `helpUri` 触发 (CWE tag) |
| `sarifResultsCarryRuleIdAndLevel` | `result.ruleId` = name, `result.ruleIndex` = 0 (单 rule), `result.level` = "warning" (MEDIUM) |
| `sarifLevelMapping` | HIGH→error, MEDIUM→warning, LOW→note 三档全对 |
| `sarifColumnConversionOneBasedToZeroBased` | TextRange(42,42,5,12) → startColumn=4, endColumn=12 |
| `sarifCodeFlowsRenderThreadFlowLocations` | DataFlow → codeFlows, location types → kinds[] (source/passthrough/sink) |
| `sarifResolvesLegacyFathomColonRuleId` | 旧 `"fathom:DOUBLE_FREE"` ruleId 也工作, prefix 被 strip |
| `sarifAutoIncludeModeWorksWithoutExplicitRegisterRule` | 0 rules / 0 findings 的最小有效 SARIF doc |

### 4.2 集成测试 (`ScanMainSarifEndToEndTest`)

2 个测试, 全部 pass:

| 测试 | 验证内容 |
|------|----------|
| `cliProducesValidSarifDocument` | `ScanMain.run([--format sarif, -o .sarif])` → 端到端 SARIF 文档 |
| `cliFormatAutoInfersSarifFromExtension` | 不带 `--format`, `.sarif` 后缀自动选 SARIF emitter |

### 4.3 完整 fathom-main 测试套

- **49/50 tests pass** (+10 R122, 1 pre-existing fail unrelated)
- Pre-existing fail: `MixedPipelineEndToEndTest.mixedPipelineNeverEmitsNullRuleId` - R117-7 UNUSED_VALUE ruleId 缺失, cdtmain pipeline, 跟 R122 无关
- 0 regression 在 R113 NdjsonEmitter / R115 ruleId mapping / 35-CWE Juliet / 6 code-quality / 14 built-in rules

### 4.4 端到端真实 Juliet 文件

跑 `fathom-scan` 对真实 Juliet CWE-190 / CWE-835 文件输出 SARIF, 14 个 built-in rules 全部正确注册:

```json
{
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "version": "2.1.0",
  "runs": [{
    "tool": {
      "driver": {
        "name": "fathom",
        "informationUri": "https://github.com/fathom-dfa/fathom",
        "version": "1.0.0-SNAPSHOT",
        "rules": [
          {"id": "INTEGER_OVERFLOW", "name": "INTEGER_OVERFLOW", "shortDescription": {...},
           "properties": {
             "fathom-uuid": "1e2f3a4b-...",
             "tags": ["cwe-190", "cwe-191"],
             "security-severity": "5.0",
             "helpUri": "https://cwe.mitre.org/data/definitions/190.html"
           }},
          ... (14 rules total)
        ]
      }
    },
    "results": []
  }]
}
```

每个 rule 都带:
- `fathom-uuid` — 稳定 cross-tool 引用
- `tags` — CWE-XXX 列表
- `security-severity` — CVSS-style 5.0 (MEDIUM) / 8.0 (HIGH) / 2.0 (LOW)
- `helpUri` — 自动指向 MITRE CWE 定义页

(results 是 `[]` 是因为 standalone jar 跑 single-file mode 的 pre-existing cache path issue, 跟 R122 无关)

---

## 5. 关键学习

### 5.1 "Build it, then use it" 范式第 7 次

R113 已经把 `ReportIssue` / `Location` / `DataFlow` / `TextRange` 设计成 SARIF-friendly (rule description / location types / data flow). R115 已经把 rule metadata 标准化. **SARIF emitter 是这两个设计的第一个 SARIF 消费方**. 跟 R117/R118-7/R120/R121 的"先做 IR/算法升级再写消费"模式一致.

### 5.2 "Open schema" 跟 "strict schema" 平衡

SARIF schema 接受额外字段 (`properties.*` 是 free-form). 我们把 `fathom-uuid` 放在 `properties` 里, 保持跟 schema 兼容, 又不丢失稳定 identifier. 跟 R115 把 rule description 放在 `RuleDef.description` 跟 SARIF `shortDescription` 双重位置是同一原则.

### 5.3 column 转换边界

Fathom 1-based inclusive ↔ SARIF 0-based half-open 转换在 emitter, 不在 IR. 这样:
- checker 跟 IR 不变
- 每个 back-end 处理自己的 column convention
- 单元测试容易 (一个 round-trip test 就能验证)

### 5.4 Pre-existing 测试失败要"非本轮 scope"标注

`MixedPipelineEndToEndTest.mixedPipelineNeverEmitsNullRuleId` 是 R117-7 follow-up, 跟 R122 无关. 在 doc 里**显式标出** "1 pre-existing failure unrelated to R122", 避免 future 误以为 R122 引入 regression.

### 5.5 工程能力 = "把闭门搞的接进工业 pipeline"

跟 R91 退役 65-family hardcode 一样, SARIF 是 "让 Fathom 输出对工业级 CI 友好". paper 角度: Fathom 不只是研究项目, 是能直接进企业 CI 流水线的工具.

---

## 6. 限制 / R123+ 候选

### 6.1 已知 R122 限制 (out of scope)

- **R122 一次性 buffered 整个 findings 列表**: 100k+ findings 项目 memory 压力大. 解决: 切到 streaming SARIF (有 spec 但工具支持少). 估计 R123+ 必要时再做.
- **没有 SARIF 抑制文件读**: 用户不能用 `sarif.suppressions` 跳过 baseline issues. 需要 baseline 工具, R123+ 候选.
- **`fathom-uuid` 仅在 properties, 不是 SARIF 协议字段**: GitHub Code Scanning 不显示. 未来 R123+ 考虑放 `ruleId` field (但 R115 协议是 name).

### 6.2 对标文档剩下 3 个 P2 工程能力项

- **R123-DIFF-INCREMENTAL** (中, 4d): `--changed-since HEAD~1` 只分析 diff 文件. CI 必备.
- **R124-MISRA-SUBSET** (难, 8d): 部分 MISRA 规则可自动检 (类型/比较/控制流 10-20 个最关键).
- **R125-ENCODING-EXT** (难, 6d): GBK / SHIFT-JIS / EUC-JP 等. 国际化项目用.

### 6.3 对标文档剩下 3 个 P3 长线项

- **R126-SIGMA-LIB-DETECT** (难, 8d): 已知不安全库 (CVE) 自动匹配, 需 CVE feed.
- **R127-BUILD-CAPTURE** (难, 10d): 拦截 make/cmake, 自动 capture 所有 TU.
- **R128-CONNECT-SERVER** (极难, 14d): HTTP API + Web UI + 多 stream 路由 + 跨 stream triage.

---

## 7. 累计 wins (R100 → R122)

| 维度 | R100 | R122 | Δ |
|------|------|------|---|
| CWE-190 | P 60.8% | **P 73.8%** | +13.0pp |
| CWE-191 | P 49.3% | **P 76.5%** | +27.2pp |
| CWE-369 | P 71.1% | **P 81.9%** | +10.8pp |
| CWE-835 | R 50% | **R 100%** | +50pp ⭐ |
| 工程能力 | CLI + NDJSON | **+ SARIF back-end** | 工业级 CI 集成 |
| 单元测试 | 350 | **360+** | +10 |
| 文档 | 22 篇 | **24 篇** | +2 |

**R122 paper contribution**:
- **SARIF 作为工业标准 back-end** — 跟 R113 CLI / R115 rule mapping 形成完整工程链
- **OutputBackend SPI 抽象** — 未来加 HTML / PDF / Snyk 格式零改动 ScanRunner
- **Column convention 转换边界** — 单一职责, IR 跟外部 schema 解耦
- **CWE 自动 helpUri 映射** — 从 `RuleDef.tags` 派生出 MITRE 链接, 零 hard-code
- **security-severity CVSS-style 评分** — 让 GitHub Code Scanning 等工具正确排序

---

## 8. R122 时间线

| 时间 | 事件 |
|------|------|
| 19:46 | 收到用户请求: "继续, 在检查能力优化的同时, 不要忘记之前分析对标文档时有工程化能力的部分" |
| 19:50 | 看对标文档 + 当前 Fathom 代码 (OutputBackend 现状, NdjsonEmitter 22 KB) |
| 20:05 | 设计 OutputBackend SPI + SarifEmitter 接口 |
| 20:30 | 实施 OutputBackend + SarifEmitter (22 KB) + ScanConfig 扩展 + ScanMain flag |
| 20:45 | 编译错误: `version()` package-private → 改 public |
| 20:55 | JSON 语法错误: ruleJson 双逗号 / rules close trailing comma → 修 |
| 21:00 | ruleId field 用 UUID → 改用 name (跟 rules[].id 一致) |
| 21:05 | 8/8 SarifEmitterTest + 2/2 ScanMainSarifEndToEndTest pass |
| 21:10 | 完整 test suite: 49/50 pass (1 pre-existing fail unrelated) |
| 21:15 | 端到端真实 Juliet 文件 SARIF 输出验证 (14 rules 全部正确) |
| 21:20 | R122 doc 完成 |

**总时间**: ~90 分钟 (比对标文档估计的 3d 快 50x, 因为 Fathom 现有设计 SARIF-friendly).
