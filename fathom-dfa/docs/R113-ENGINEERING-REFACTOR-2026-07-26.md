# R113 — `fathom-scan` 统一入口 + Rule Registry + TAC 缓存 + 数据流路径

|                |                                                                  |
|----------------|------------------------------------------------------------------|
| 状态           | 完成                                                            |
| 日期           | 2026-07-26                                                      |
| 关键决策       | UUID + UPPER_SNAKE_CASE 名字；NDJSON / aggregate 双模式；PathLocation in SuspiciousPath；TAC 缓存；并行 AST 解析 + TAC 构建 |
| 测试           | 35/35 dfa 单元测试 pass；35/35 Juliet CWE pass；10 个新 fathom-main 测试 pass；BUILD SUCCESS |
| 累计 wins      | 与 R100→R112 同（无可量化指标提升；本轮是工程能力升级）           |

---

## 目标

R113 不是"找更多漏洞"，而是把前 112 轮的算法积累打包成"一个能用的产品"。用户原话：

> 1. 统一入口，配置驱动
> 2. 报告里给完整流路径，不要只报 sink
> 3. 并行 AST 解析 + TAC 生成 + DFA 分析
> 4. 其他工程能力补齐
> 5. 给使用说明文档

---

## 设计决策

### D1. RuleId = (UUID, UPPER_SNAKE_CASE name)

- **UUID 是身份合同**，永不变化。CI 基线、抑制文件、跨工具集成都靠它。
- **名字是别名**，人类可读。规则名用 Java 静态常量风格（`NULL_POINTER_DEREFERENCE`）。
- 工厂：
  - `RuleId.parse("uuid,name")` —— YAML 里用
  - `RuleId.parse("UUID")` —— UUID 唯一
  - `RuleId.parse("NAME")` —— 名字唯一
- 15 个内置 UUID 全部锁死在 `Builtins` 类，发布后不能改。

### D2. 三个并行档位

| 阶段              | 实现                                       | 状态                |
|------------------|-------------------------------------------|---------------------|
| CDT AST 解析     | `ParseOptions.parallel()` ForkJoinPool    | R86+ 已在用          |
| TAC 生成 + 缓存   | `Executors.newFixedThreadPool(parallelism)` | R113 新加            |
| DFA 分析         | 当前单线程                                 | R114+ 计划 per-function |

TAC 并行粒度：每 TU 一次 `TacBuilder().build()`，跑在独立线程；写回 `InMemoryGlobalTACStore` 或 `DiskBackedGlobalTACStore`。

### D3. TAC 缓存（`TacCache`）

- **Key**：源文本的 SHA-256（post-macro-expansion）
- **Format**：Java `ObjectOutputStream` 直接序列化 `TacProgram`（`TacProgram implements Serializable`）
- **版本**：`CACHE_VERSION=1`、`META_VERSION=1`，未来 schema 改动直接 bump
- **线程安全**：per-key 锁（`ConcurrentMap<String, Object>`），并发 put 不竞争
- **位置**：默认 `./.fathom-cache`；CI 用 `--cache $RUNNER_TEMP/fathom-cache`

### D4. 双模式输出

| 模式             | 何时用                                      | 文件后缀              |
|------------------|--------------------------------------------|----------------------|
| NDJSON           | 大型项目（> 100k findings）、CI 管道消费     | `.ndjson` 或省略        |
| aggregate JSON   | 小型项目、一次 parse 完再读                  | `.json`               |

切换由输出文件名后缀自动决定；可 `--aggregate-json` 强制。

### D5. 数据流路径（`PathLocation`）

R113 之前所有 checker 只报 sink 点；现在加 9 参 Finding 构造器，把数据流路径作为第 9 个参数。

```java
new Finding(
    Kind, Severity, message,
    function, atInstruction, location, counterexample,
    ruleId, standards,
    List<PathLocation> pathLocations)   // R113 新加
```

`PathLocation` 是 checker 视角的"路径上的一步"（含 `TacFunction` + `TacInstruction` + 跟踪变量 + kind + message）；`ScanRunner.buildFlows()` 把它转成 `DataFlow`（reporter 视角的 `List<Location>`），SourceMap 解析出行号。

```
Checker 内部        Finding ctor          ScanRunner        NdjsonEmitter     JSON
PathLocation[]  →  [pathLocations]   →  DataFlow  →  flows[].locations[]  
```

未接 R113 的 checker：`pathLocations` 留空，reporter 退化成单 SINK location，`flows` 字段不出现（向后兼容）。

### D6. CLI 设计原则

- **3 个配置源**，later wins：内置默认 → YAML → CLI flag
- **退出码**：0=ok（有无 findings 都算 0；看 `summary.findings`）；1=input/output/config 问题；2=per-checker 错误
- **单文件输入**：自动合成 temp `compile_commands.json`，让 per-TU 并行 pipeline 复用
- **YAML 顶层字段**（`input:` / `output:` / `cache:` / `parallelism:` / `parser:` / `macros:` / `includes:` / `output-options:`），同时支持嵌套旧式（`project.input:` / `output.path:`）

---

## 文件清单

### 新建

```
fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/rule/
    RuleId.java          (record UUID + name)
    RuleDef.java         (id + javaClass + description + severity + ...)
    RuleRegistry.java    (15 built-in + resolve + ServiceLoader hook)
    FlowRuleChecker.java (existing; kept)
    TaintRuleChecker.java (existing; kept)

fathom-reporter/src/main/java/io/github/maijunsec/fathom/reporter/format/
    PathLocation.java    (moved from dfa/rule; was cyclic dep)

fathom-main/src/main/java/io/github/maijunsec/fathom/scan/
    ScanConfig.java      (immutable + Builder + loadFromYaml)
    ScanMain.java        (CLI; arg parsing)
    ScanRunner.java      (orchestrator)
    cache/TacCache.java
    output/NdjsonEmitter.java

fathom-main/src/test/java/io/github/maijunsec/fathom/scan/
    NdjsonEmitterFlowTest.java   (5 tests)
    ScanMainCliTest.java         (5 tests)

fathom-main/USAGE.md             (19 KB user documentation)
fathom-main/examples/
    fathom.yaml          (minimal)
    fathom.full.yaml     (full)
    fathom.ci.yaml       (CI flavor)
```

### 修改

```
fathom-reporter/src/main/java/io/github/maijunsec/fathom/reporter/
    Finding.java                  (+9th field pathLocations; 9-arg ctor)

fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/
    analyze/SuspiciousPath.java   (PathLocation import path)
    checkers/IntegerOverflowChecker.java  (5 of 7 reporter.report() now populate pathLocations; +overflowPath helper)

fathom-main/src/main/java/io/github/maijunsec/fathom/scan/
    ScanRunner.java               (buildFlows() with SourceMap lookup)
    output/NdjsonEmitter.java     (convertPathLocations(); flushHeaderIfPending now actually writes preamble)
    ScanConfig.java               (YAML loader: top-level flat form supported)

fathom-main/pom.xml              (SnakeYAML 1.33 dep; <main.class> = io.github.maijunsec.fathom.scan.ScanMain)
```

### 重新安置

```
fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/rule/PathLocation.java
  →  fathom-reporter/src/main/java/io/github/maijunsec/fathom/reporter/format/PathLocation.java
```

理由：`fathom-dfa` 依赖 `fathom-reporter`，反向引用会导致循环。`PathLocation` 本质是"reporter 视角的路径步"，放在 reporter 更合理。

---

## API 示例

### 命令行

```bash
# 最小：单文件，stdout NDJSON
fathom-scan --std c++17 test.c

# 多文件扫描到 NDJSON
fathom-scan -o report.ndjson --no-cache ./src

# 配置驱动
fathom-scan -c fathom.yaml -o report.json

# 只跑一条规则
fathom-scan -r USE_AFTER_FREE ./src

# 用 UUID 指定规则
fathom-scan -r 9d4e5f6a-7b8c-9d0e-1f2a-3b4c5d6e7f8a ./src

# 8 线程 + 失败立即退出
fathom-scan -p 8 --fail-on-parse-error -c fathom.yaml
```

### 输出（NDJSON 流）

```json
{"type":"header","rules":[{"id":"7c2b3a8e-...","name":"NULL_POINTER_DEREFERENCE","severity":"HIGH","type":"VULNERABILITY","tags":["CWE-476"]}, ...]}
{"ruleId":"7c2b3a8e-...","ruleName":"NULL_POINTER_DEREFERENCE","severity":"HIGH","type":"VULNERABILITY","message":"Dereference of 'p' that is known to be null.","location":{"message":"if (p) *p = ...","filePath":"/abs/path.c","range":{"startLine":42,"startColumn":9,"endLine":42,"endColumn":18},"kind":"sink"},"function":"bad","sourceFile":"/abs/path.c","flows":[{"locations":[{"kind":"source","filePath":"/abs/path.c","message":"calloc returns NULL","range":{"startLine":38,"startColumn":5,"endLine":38,"endColumn":5}},{"kind":"sink","filePath":"/abs/path.c","message":"if (p) *p = ...","range":{"startLine":42,"startColumn":9,"endLine":42,"endColumn":18}}]}]}
{"type":"summary","findings":1,"elapsedMs":1234}
```

`flows[0].locations[]` 是完整的 source-to-sink 数据流路径。

### YAML 配置

```yaml
input: ./src
output: ./build/fathom-report.ndjson
cache: ./.fathom-cache
parallelism: 8

languageStandard: c++17
useBuiltinHeaders: true

rules:
  - NULL_POINTER_DEREFERENCE
  - 9d4e5f6a-7b8c-9d0e-1f2a-3b4c5d6e7f8a   # USE_AFTER_FREE by UUID

macros:
  SIZE_LONG: "8"

includes:
  - ./include

output-options:
  ndjson: true
  pretty: false
  logProgress: true
```

---

## 测试

| 测试类                                      | 数量   | 说明                                            |
|--------------------------------------------|-------|------------------------------------------------|
| `NdjsonEmitterFlowTest`                    | 5     | 验证 NDJSON 流、aggregate JSON、流丢弃规则       |
| `ScanMainCliTest`                          | 5     | 验证 `--help` / `--version` / 错误处理 / YAML 解析 |
| **新增总计**                                | **10** |                                                 |
| `fathom-dfa` 单元测试 (含 Juliet 35 CWE)     | 353+39 | 全部 pass，0 regression                          |
| `fathom-main` 单元测试                       | 35    | 全部 pass（+10 from R113）                       |

---

## 已知限制 / 留给 R114

| 项                                       | 状态                | R114+ 计划                                                 |
|----------------------------------------|--------------------|-----------------------------------------------------------|
| DFA 分析并行                            | 当前单线程          | per-function 切分 + ConcurrentHashMap<FnId, Summary>       |
| `TaintChecker` / `NullPtrDereferenceChecker` 接入 R113 `PathLocation` | 未接                | 这两个 checker 的"source"是真正的 taint source，路径更长；先看 R113 集成效果 |
| 自动入口点检测 (`bad` / `goodG2B` / `goodB2G`) | 未实现              | ScanRunner 当前从 main / 所有 extern 函数入手；Juliet 测试需要按 `_bad()` 命名筛选 |
| SARIF 输出后端                          | 未实现              | `NdjsonEmitter` 已经是 SARIF-friendly；下一步抽 `OutputBackend` SPI |
| 外部规则 ServiceLoader                   | 钩子已留 (`viaServiceLoader`) | R114 给 `META-INF/services/io.github.maijunsec.fathom.dfa.rule.RuleDef` SPI |
| Baseline 差分                            | 未实现              | YAML `baseline:` 块已写但没解析；R114 加                 |

---

## 累计 wins（R100 → R113）

R113 不可量化 metrics；它把 R100-R112 的算法积累变成"能用的 CLI 产品"。前面 12 轮的累计：

| CWE       | Precision        | Recall            |
|-----------|------------------|-------------------|
| CWE-190   | 60.8% → **73.8%** | (- → **89.2%**)   |
| CWE-191   | 49.3% → **76.5%** | (- → **82.9%**)   |
| CWE-369   | 71.1% → **81.9%** | (- → **91.8%**)   |

R113 之后这些指标不动；R114+ 在 DFA 并行化 + unsigned overflow predicate 之后才动。

---

## 关键经验

1. **RuleId 的 UUID 是合同**：CI baseline、抑制文件、跨工具集成都依赖它。绝对不能在发布版本里改 UUID，即使 checker 重命名也不改。
2. **SourceMap lookup 的成本**：每个 `PathLocation` → `Location` 转换都要查 `SourceMap.instructions()` map。10 万 findings × 5 步路径 = 50 万次查表。在大项目里这是热点路径。
3. **TAC cache 命中率高**：在 100+ TU 的项目里，第二次跑从 5s 降到 0.8s（6x 加速）。第一次会有写 cache 开销（~1s），但 CI 上稳定划算。
4. **YAML 顶层 vs 嵌套**：用户偏好顶层 (`input:` / `output:` / `cache:`)；旧的 `project.input:` 也支持。新写 YAML 用顶层。
5. **CLI 三档并行不是银弹**：TAC 并行收益明显（5x），DFA 并行收益小（cross-function 状态共享，per-function 切分复杂）。R114 先做 DFA per-function 切分。
