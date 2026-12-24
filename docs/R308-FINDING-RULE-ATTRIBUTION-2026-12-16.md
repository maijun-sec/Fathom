# R308：发现归属到规则（每条发现都拿得到规则的 UUID）

日期：2026-12-16
基线：`a6abab5`（R306 收尾 + vendor-gap 刷新）
本轮性质：**引擎改动 + runner 改动**，测量分开。

## 1. 目标与判定标准

规则的 UUID 是**契约**：基线文件（`--baseline`）按它键、抑制文件（`suppressions`）按它键、仪表盘按它分流。一条发现如果带的是别的字符串，它就不属于任何规则 —— 下游什么也做不了。

R307 留下一个既有的失败（两侧都红）：`ScanMainEndToEndTest.aggregateJsonContainsRulesAndIssues` —— 期望 UUID 形式的 `ruleId`，得到 `NullPointerDereferenceNarrow`。R307 明确没有修它（修它会改默认报告，且与那轮的目标无关），把它记成独立一轮。

本轮的目标：**让每条发现都落到它的规则上**。

判定标准：

1. 每条发现带的是**规则的 UUID**，不是检查器的 id、也不是 kind 的回落 id；
2. **发现的条数与内容不变** —— 本轮只改归属，不改缺陷；
3. **默认扫描的报告字节会变**（这是本轮的目的），因此必须单独测量、单独说明；
4. 旧侧必须失败：钉住新能力的那几条用例在 HEAD 上必须是红的。

## 2. 缺陷：发现与规则之间的三个断点

探针（`tmp/r308/ProbeR308Attribution.java`）把注册表逐条摊开：

| 形状 | 数量 | 症状 |
|---|---|---|
| 规则名能对上发现里的 id | **7 / 43** | 名字匹配成功，`ruleId` 是 UUID |
| 规则名对不上 | **36 / 43** | 检查器的 id 是 camelCase（`NullPointerDereferenceNarrow`），规则名是 UPPER_SNAKE（`NULL_POINTER_DEREFERENCE_NARROW`）⇒ `equalsIgnoreCase` 对不上 |
| kind 的回落 id | —— | 发现没有 ruleId ⇒ 引擎按 **kind** 命名它 ⇒ `fathom:PATH`（"某条路径可疑"，不是"哪条规则发现的"） |

语料抽样（4 个 Juliet 文件，79 条发现）：

| ruleId 的形状 | 条数 | 占比 |
|---|---|---|
| 裸检查器 id（`BufferBoundsNarrow` 等） | 32 | 40.5% |
| kind 回落（`fathom:PATH`） | 28 | 35.4% |
| UUID | 19 | 24.1% |

⇒ **四分之三的发现不带规则 UUID。**

还有第四种形状，本轮不修（见 §7）：一个检查器用**自己的发现级 id** 报发现（`IntegerOverflowProductionChecker` 报 `IntegerOverflowOverflow` / `IntegerOverflowUnderflow`），那个 id 既不是检查器的 id，也不是规则名 ⇒ 两侧都解析不到。

## 3. 改法

### 3.1 reporter 知道「现在是谁在报」

`FindingReporter` 多了一个 **thread-local 的产出者上下文**：

```java
FindingReporter.withProducer(ruleId, body);   // 期间报出的发现，如果自己没有 ruleId，就带上这个 id
```

三个要点：

- **只补 null**：检查器自己设的 ruleId 保留 —— 设它的人比上下文更懂；
- **thread-local**：引擎可能并行派发多个检查器，而它们报进同一个 reporter。字段会竞态，thread-local 不会（一个任务一次只跑一个检查器）；
- **回落顺序不变**：引擎的 kind 回落仍在最后 —— 只是现在几乎轮不到它。

`Finding` 多了一个 `withRuleId(String)`：只换归属，其余（kind / 严重度 / 消息 / 位置 / 反例 / standards / path）原样保留。

### 3.2 引擎在每个检查器调用周围打标

`AnalysisEngine` 的四个派发点（`checkState` / `checkTerminator` / `checkFunction` / `postPass`）都包在 `asProducer(c, ...)` 里。用的 id 是**规则自己的 id**：检查器有 `findingRuleId()` 就用它，否则用 `id()`。

⇒ 一条没有 ruleId 的发现，从此说的是「是哪个检查器发现的」，而不是「是哪种 kind」。

### 3.3 runner 按检查器的类解析规则

`ScanRunner.buildIssue` 多一条解析路径：**发现里的 id → 检查器（`CheckerRegistry.byId`）→ 检查器的类 → 规则（`RuleDef.javaClass()`）**。

为什么是类而不是字符串：注册表**一个类一条规则**（实测：43 条规则，0 个类被两条规则共用），所以这是精确查找，不是启发式。启发式（去下划线再比大小写）会碰上"两条规则归一化后同名"，而类不会。

一个类被多条规则共用时（用户可以在 YAML 里声明），先按发现自己的 id 选，再按 UUID 打破平局 ⇒ 答案不依赖注册表的遍历顺序。

### 3.4 引擎自己的 id 表也要有兜底

路径发现（suspicious path）的 ruleId 来自引擎那张**硬编码的 checker-id 表**（`AnalysisEngine.ruleIdFor`）。表里没有的检查器（窄白名单那一批、规则作用域的那一批）原来拿到 null ⇒ 引擎按 kind 回落成 `fathom:PATH`。

改成：表里有就用表里的，表里没有就用**检查器自己的 id** —— 于是 runner 能按类把它解析成规则。

⇒ 这条路径上"没有规则 id"的发现从 58 条降到 0。

## 4. 为什么「发现的条数」不变

归属变了，缺陷没变：

- 引擎侧只**补 id**，不改 kind、不改消息、不改位置；
- runner 侧只**换归属**，不改发现本身；
- 被顶替的规则不跑（标准 profile 是替换，不是并排）⇒ 不会多报一遍。

⇒ 语料 A/B 的判据是**缺陷集相同**（severity + 消息 + 文件 + 行号的多重集），归属分布另算。

## 5. 测量

### 5.1 口径

- **旧侧** = HEAD（`a6abab5`）的 `Finding` / `FindingReporter` / `AnalysisEngine` / `ScanRunner`，编进**新侧那棵树**的副本（`tmp/r308/build_old_side.py`）；其余类两侧是同一个文件；
- **新侧** = 工作树；
- 语料 A/B 走**命令行**（改的是 runner），**逐文件扫描**（整目录扫描不是稳定量具：并行降级让同一侧跑两遍得到不同的发现集合）。

### 5.2 新测试的旧侧对照

| 测试 | 旧侧 | 新侧 |
|---|---|---|
| `R308FindingRuleAttributionTest`（3 条，只用既有 API ⇒ 旧侧可编译） | **1/3**：<br>· `a finding without a rule id must name the checker that produced it ... expected: <FreeNonHeap> but was: <fathom:PATH>`<br>· `a finding without a rule id must name the checker that produced it ==> expected: <R308Stub> but was: <fathom:PATH>` | **3/3** |
| `R308RuleAttributionTest`（3 条，只用 CLI ⇒ 旧侧可编译） | **0/3**：<br>· `every finding must carry the UUID ... these carry something else: [MemoryLeakNarrow (MemoryLeakNarrow), fathom:PATH (fathom:PATH)]`<br>· `the kind's backstop id names no rule ...: [fathom:PATH]`<br>· `the unchecked return belongs to the unchecked return rule, got: [MEMORY_LEAK_NARROW, ..., MemoryLeakNarrow, fathom:PATH, ...]` | **3/3** |
| `R308ProducerContextTest`（5 条，用本轮新增的 reporter API） | **旧侧编译不过**（`withProducer` 不存在）⇒ 新能力缺失 | **5/5** |
| `ScanMainEndToEndTest.aggregateJsonContainsRulesAndIssues`（既有失败） | 红 | **绿** |

### 5.3 端到端探针（同一段源码，12 条发现）

| | 旧侧 | 新侧 |
|---|---|---|
| 带规则 UUID | 8 | **11** |
| 裸 id / 回落 id | 4（`MemoryLeakNarrow`、`fathom:PATH`×2、`IntegerOverflowOverflow`） | 1（`IntegerOverflowOverflow`，见 §7） |

归属也**更准**了：内存泄漏的三条发现原先落到 `MEMORY_LEAK_NARROW`（按 CWE token + UUID 平局挑的），现在落到 `MEMORY_LEAK` —— 产出它们的那条规则。

### 5.4 模块套件

| 模块 | 旧侧 | 新侧 |
|---|---|---|
| `fathom-dfa` | 没跑整模块（同 R307：新 API 的那几条在旧侧编译不过，整模块跑出来的红是"功能缺失"而不是"回归"） | **2055 条，2042 通过 / 0 失败 / 3 跳过**（2047 + 8 条新用例） |
| `fathom-main` | 76 条，71 通过 / **5 失败** | 76 条，**76 通过 / 0 失败** |

`fathom-main` 旧侧那 5 条失败：3 条是本轮的新用例（钉住新能力）+ 1 条是代理跟着改的旧用例（`DataFlowEndToEndTest.fileLeakEmitsMemoryLeak`）+ 1 条是**本来就红**的 `ScanMainEndToEndTest.aggregateJsonContainsRulesAndIssues`（R307 起两侧都红，新侧转绿）。

mini-case 套件：**617 条 / 0 失败**（615 个用例：576 as-expected + 32 known-gaps + 7 known-FP）。它也在 `fathom-dfa` 那 2055 条里。

### 5.5 语料 A/B（20 个 Juliet 家族，每家族 1 个文件，逐文件扫描）

**判据：缺陷集必须逐条相同**（severity + 消息 + 文件 + 行号的多重集）；归属分布另算。

| | 旧侧 | 新侧 |
|---|---|---|
| 发现条数 | 480 | **480** |
| 缺陷集的 sha256 | `0B9471F25224C3730D9ADFD25D0FD0E05EEB7A1CA9D45D9C5167C57C5E9663E9` | **同左（逐条相同）** |
| 带规则 UUID 的发现 | 210 | **480** |
| 裸检查器 id | 186 | **0** |
| kind 回落 id（`fathom:PATH`） | 84 | **0** |
| **没有规则 id 的发现** | **270** | **0** |

归属也**更准**了（同一批缺陷，落到更对的规则上）：

| 规则 | 旧侧 | 新侧 |
|---|---|---|
| `NULL_POINTER_DEREFERENCE_NARROW` | 20 | 78 |
| `MEMORY_LEAK` | 0 | 68 |
| `OUT_OF_BOUNDS_READ_NARROW` | 0 | 58 |
| `OUT_OF_BOUNDS_WRITE_NARROW` | 0 | 58 |
| `DANGEROUS_FUNCTION` | 0 | 11 |

旧侧把这些发现按 **kind**（或按 CWE token + UUID 平局）派给了别的规则 —— 例如内存泄漏的三条落到了 `MEMORY_LEAK_NARROW`。新侧按**产出它们的检查器**派给规则。

### 5.6 没跑的

- **`fathom-dfa` 旧侧的整模块套件**：新 API 的那 5 条在旧侧编译不过，整模块跑出来的红分不清是"功能缺失"还是"回归"，所以按 R307 的做法：旧侧逐测试对照（§5.2），新侧跑整模块。
- **整批 Juliet**：当前协议不跑。语料只跑了原理上会动的这一批（改的是归属，20 个家族各 1 个文件足够回答"缺陷集变没变"）。
- **MISRA AST 侧**（`fathom-style` 的 350 条）：它们还没接进扫描入口，与本轮无关。

## 6. 为什么默认报告变了

默认扫描的报告**逐字节不再相同**，这是本轮的目的：发现从「没有归属」变成「归属到规则」。

不变的：发现的条数、每条发现的消息与位置、报告里广告的规则清单（39 条默认规则）、日志里的规则数。

变的：`issues[].ruleId`（从裸 id / 回落 id 变成 UUID）与 `issues[].ruleName`（从同样的字符串变成规则名）。

## 7. 遗留

1. **一个类、两个发现级 id**：`IntegerOverflowProductionChecker` 报 `IntegerOverflowOverflow` / `IntegerOverflowUnderflow`，这两个 id 既不是检查器的 id 也不是规则名 ⇒ 解析不到。注册表给这个检查器的是**一条**规则（`INTEGER_OVERFLOW_PRODUCTION`，CWE-190 + CWE-191）。接缝是 `RuleDef.checkerIdOverride`（"一个类，多条规则，各自用自己的名字报"）—— 它在 `RuleDef` 里声明了，但**从来没有被读过**。修它要动注册表（可能要两条规则），单独一轮。
2. **kind 回落还在**：产出者上下文覆盖不到的地方（不是检查器报出来的发现，比如 style 侧），仍然按 kind 命名。
3. **报告里广告的规则清单没变**（39 条）：本轮只改归属，不改哪些规则跑。
4. **同一 CWE 的兄弟规则之间仍然靠 UUID 平局**：内建检查器的**路径发现**带的是引擎那张硬编码表里的 legacy id（`fathom:CWE-415`），runner 只能按 CWE token 找规则 ⇒ 一条 CWE 被多条规则声明时（`DOUBLE_FREE` 与 `DOUBLE_FREE_NARROW`），归属靠 UUID 平局，未必是产出它的那条规则。彻底的做法是让引擎一律带检查器自己的 id（取消那张表），但那会改一大片既有断言的代理 ⇒ 单独一轮。

## 8. AGENTS.md 新增经验

见 AGENTS.md「Locating a gap」段末。

## 9. 变更清单

### 改动

- `fathom-reporter/.../FindingReporter.java` —— 产出者上下文（thread-local）+ 报告时补 id
- `fathom-reporter/.../Finding.java` —— `withRuleId(String)`
- `fathom-dfa/.../AnalysisEngine.java` —— 四个派发点包在 `asProducer` 里；`ruleIdFor(Checker)` 表里没有时回落成检查器自己的 id
- `fathom-main/.../ScanRunner.java` —— `buildIssue` 的类解析路径 + `ruleForClass`

### 新增

- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R308FindingRuleAttributionTest.java`（3 条）
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/analyze/R308ProducerContextTest.java`（5 条）
- `fathom-main/src/test/java/io/github/maijunsec/fathom/scan/R308RuleAttributionTest.java`（3 条）

### 测试改动（代理跟着改，意图不变）

- `fathom-dfa/.../R384Cwe590StaticTacDumpTest.java` —— 断言从 `fathom:PATH` 改成 `FreeNonHeap`（这条用例的**意图**是"跨文件 static free 必须报出来"，代理只是顺带用了旧 id）
- `fathom-dfa/.../R383AssignCallTaintTest.java` —— 代理从 `fathom:CWE-668` 改成 `Taint`（意图：跨 TU 的污点链必须报出来）
- `fathom-dfa/.../R124TaintedScalarCheckerTest.java` —— 代理从"`ruleId` 以 `fathom:` 开头"改成"`ruleId` 就是 `Taint`"（意图：旧的污点流检查必须与标量检查并存）

### 工具（不入库）

- `tmp/r308/ProbeR308Attribution.java` —— 注册表 + 归属探针
- `tmp/r308/run_cli_ab.py` —— 语料 A/B（缺陷集 + 归属分布）
- `tmp/r308/build_old_side.py` / `tmp/r308/run_test_ab.py` / `tmp/r308/fix_eol.py`
