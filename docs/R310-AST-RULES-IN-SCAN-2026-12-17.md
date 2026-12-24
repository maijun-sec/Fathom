# R310 — AST 规则接进扫描入口

> 2026-12-17 · 一轮把 MISRA C++:2023 的 **AST 侧 350 条规则**接进主扫描入口 `fathom-scan`，
> 让它们成为「规则」而不是「另一个入口的输出」。

## 1. 这一轮解决什么

`fathom-style` 里有一套 350 条的 AST 规则（`/ast-rule-catalog.txt`），它们一直能跑 ——
但只���能通过自己的入口 `fathom-ast-scan` 跑。主扫描 `fathom-scan` **完全跑不到它们**：

| 事实 | 后果 |
|---|---|
| 规则注册表里没有这 350 条 | `--rule <某条 AST 规则>` 报 `unknown rule` |
| 发现没有规则可归属 | 报告里的 `ruleId` 只能是内容派生串（`octal-constant`），不是 UUID |
| 报告不广告这些规则 | 消费端（基线 / 抑制 / 看板）无法按规则路由 |
| 标准（段号）只在 finding 上 | 报告格式里没有承载位，段号落不了地 |

**规则跑不到 = 规则没法被测量。** 这一轮把它们变成扫描的一等规则。

## 2. 断点在哪（实测，不是推理）

### 2.1 入口

`fathom-style` 的 `AstScanMain`（`fathom-ast-scan`）与 `fathom-main` 的 `ScanMain`（`fathom-scan`）
是两个独立入口。主扫描的规则注册表由 `RuleRegistry.withBuiltinDefaults()` + `ScanConfig.withMisraRules()`
构成 — 两者都只认 `fathom-dfa` 的数据流检查器。`fathom-dfa` **不依赖** `fathom-style`
（依赖方向相反），所以 AST 规则不能进 `RuleRegistry.withBuiltinDefaults()`；
`fathom-main` 依赖 `fathom-style`，接缝在**配置层**（与 R307 的 `--standard misra-cpp-2023` 同一处）。

### 2.2 名字

`RuleId.name` 强制 `UPPER_SNAKE_CASE`（`RuleId` 构造器直接拒绝），而 AST 规则的内容 id 是
kebab-case（`octal-constant`）。两者之间必须有一层转换。

**实测的碰撞**（`tmp/r310/collisions.py`，350 个内容 id × 注册表里的名字）：

```
DANGEROUS_FUNCTION  <- dangerous-function
DOUBLE_FREE         <- double-free
FREE_NON_HEAP       <- free-non-heap
INFINITE_LOOP       <- infinite-loop
MEMORY_LEAK         <- memory-leak
USE_AFTER_FREE      <- use-after-free
```

6 条内容 id 拼出的名字与**数据流轨道已有规则同名**。`RuleRegistry` 按名字唯一，
直接转换会抛 `duplicate rule name`。⇒ AST 轨道的名字带 `AST_` 前缀。

### 2.3 归属

R309 之后归属由**产出发现的探测器**决定（`RuleAttribution`）。AST 规则不是 `Checker`，
不进 `CheckerRegistry`，所以它没有探测器可归属。⇒ AST 发现直接带**规则的 UUID**，
`RuleAttribution` 的第 1 步（finding 直接点名规则）命中。

### 2.4 输入：AST 轨道必须自己解析

这是本轮最关键的一个发现。

TAC 管线的解析走 `MacroAugmentedParser`：**展开宏、剥掉 `#define` 行** —— 因为 TAC 要建模
「代码运行时的样子」。这对 AST 规则是**错的输入**：宏副作用、宏参数没加括号、include guard
这类规则，在指令被剥掉之后**什么可看的东西都没有**。

更糟的是：TAC 的 TU 里**强制包含了建模的系统头**（`SystemHeadersModel.materialize`）。
实测：82 行的自写用例，AST 规则报了 **1006 条**，其中绝大部分来自建模系统头
（`va_list`、`extern "C"`……），行号到 1304 —— 而报告把它们的 file 记成了**被扫描的那个文件**。

⇒ **AST 轨道必须自己解析**，用 `io.github.maijunsec.fathom.style.ast.AstParser`（源码原样交给 CDT，
不展开宏、不强制包含建模头）。这正是 `fathom-ast-scan` 用的解析器 ——
两个入口因此看的是同一份规则、同一份文本、说同样的话。

代价：每个文件多解析一次。只在显式要求 AST 轨道时付。

## 3. 实现

### 3.1 `AstRules`（新，`fathom-main`）

AST 规则与扫描规则之间的桥：

- **三个名字**：内容 id（`octal-constant`，规则自己的名字，也是 `fathom-ast-scan` 打印的）、
  规则名（`AST_OCTAL_CONSTANT`，报告与 CLI 用）、UUID（从内容 id **派生**）。
- **UUID 是派生的，不是列表**：`UUID.nameUUIDFromBytes(("fathom:ast:" + contentId))`。
  内容 id 是规则自己的名字、不会变 ⇒ 派生的 UUID 不会变；而且**没有 350 个常量要跟目录同步**。
- **标准挂在规则上**（新增 `RuleDef.standards()`），进报告时成为规则的 tags。
  **不进** `cwe` / `tags` —— 那两处是「弱点兜底」匹配 `fathom:CWE-XXX` 的地方，
  一条 AST 规则去认领自己没产生的发现，是错的。

### 3.2 `ScanRunner`

- `TacSource` 不变（AST 轨道自己解析，不需要 TAC 的 TU）。
- `buildCheckerRegistry` 跳过 AST 规则（它们不是 `Checker`）。
- `activeRuleIds`：`--ast-rules` 时把 AST 规则加进活跃集合；`--rule <某条 AST 规则>` 时
  由 `enabledRuleIds` 带进来。
- 新增 `runAstStage`：对每个被扫描的文件用 `AstParser.parseFile` 解析，跑选中的 AST 规则，
  发现改写成带 UUID 后送进同一个 reporter ⇒ 两个轨道共用一套归属规则、一份报告。
- `registerRulesForEmitter` / `buildIssue` 用 `def.type()`：AST 规则报的是
  `CODE_SMELL`（编码规范违反），不是 `VULNERABILITY`。

### 3.3 CLI

- `--ast-rules`：跑整条 AST 轨道（默认关）。
- `--rule octal-constant` / `--rule AST_OCTAL_CONSTANT`：单选一条 AST 规则。
- YAML：`astRules: true`。

## 4. 测量

测量形状：旧侧 = HEAD（`e6ddb20`）的代码编进**新侧那棵树**的副本；
新侧 = 工作树。两侧共用同一份非引擎类，只有被测的代码不同。

### 4.1 行为闸门（旧侧必须失败）

`R310AstRulesCliTest`（7 条，**只用命令行**，所以在旧引擎上也能编译）：

| | 旧侧 | 新侧 |
|---|---|---|
| 7 条用例 | **2 绿 / 5 红** | **7 绿** |

旧侧红的 5 条正是需要新能力的那几条：`--ast-rules` 跑整条轨道、
单选一条 AST 规则、AST 发现的规则 id 是 UUID、两条轨道并行、
以及「AST 规则被报告出来」。旧侧绿的 2 条是「默认扫描没有变」——
那两条**本来就该在两侧都绿**（它们钉的是「没变」）。

`R310AstRuleCatalogTest`（6 条，用了这一轮新增的 API ⇒ 只在新侧跑）：**6/6 绿**。

### 4.2 语料抽样（20 家族 × 2 文件 = 40 个文件）

| 测量 | 旧侧 | 新侧 |
|---|---|---|
| 默认扫描的报告 | 40/40 与新侧**逐字节相同**（除 `elapsedMs` 这一项计时） | 同左 |
| 默认扫描的缺陷集 | 1173 条，两侧 sha256 相同 `F592CE81…D22DCA` | 同左 |
| AST 轨道（`--ast-rules`） | 旗标不存在 | **40/40 个文件有发现**，共 **6149 条**、**69 条**不同规则 |

「默认扫描逐字节相同」这一条是本轮的关键否证：AST 规则是**已知但默认关**的，
所以一个没有显式要求 AST 轨道的扫描，报告必须与改动前**一模一样**。
（`elapsedMs` 是对这次运行的测量，不是关于代码的陈述，所以单独排除。）

AST 轨道的量（40 个文件 6149 条 ≈ 每文件 154 条）**看着很大，这是对的**：
它报的是**编码规范违反**，不是漏洞 —— 一个开了 MISRA profile 的扫描本来就会很吵。
这也是它默认关闭、并且以 `CODE_SMELL` 而不是 `VULNERABILITY` 出现在报告里的原因。

### 4.3 模块套件

| 模块 | 结果 |
|---|---|
| `fathom-main` | 见 §6 |
| `fathom-style` | 见 §6 |
| `fathom-dfa` | 见 §6 |

### 4.4 顺带修掉的一个旧账

`fathom-rules` 的 `MisraCpp2023FamiliesTest.loadsAllExpectedFamilies` 在 **HEAD 上就是红的**：
R306 给 MISRA 规则文件加了两个前置条件家族（16 ⇒ 18），但没改测试里的期望值。
本轮把期望值改成 18 并更新了注释 —— 这不是本轮引入的失败，是本轮发现的。

## 5. 没做的 / 没跑的

- **没跑全量 Juliet 语料**（当前协议不跑）。语料侧只做了「默认扫描逐字节相同」的抽样。
- **AST 轨道在 clang 前端下也跑**：AST 轨道自己解析，所以与 TAC 后端无关 ——
  这是 R310 相对 R307（data-flow 规则挂在 `--standard` 上）的一个性质差别。
- **AST 规则的质量没有逐条评估**。这一轮只证明「接得上、归属对、默认不变」，
  哪条规则报得准不准（soundness 类别的分布、误报面）是另一件事。
- **AST 轨道与 `fathom-ast-scan` 的等价性没有做全量比对**：只比了同一条用例下两者的发现集合
  （见 §4）。
