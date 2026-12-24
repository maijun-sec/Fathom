# R270：AST 风格模块 —— 从 Plumb 移植到 Fathom

- 日期：2026-12-10
- 触发：用户指令 —— 「在 Plumb 的 plumb-style 模块，是使用 AST 做的 AST 风格类的检查，你在 Fathom 中，补充这样的一个模块」
- 规则清单（同轮的另份文档）：`docs/R270-AST-STYLE-RULE-INVENTORY-2026-12-10.md`
- 范围：**只做 AST 风格**。污点、指针别名、路径条件、守卫跟踪、调用图归 DFA 那条任务。

---

## 1. 一句话

把 Plumb 的 `plumb-style` 框架搬到 Fathom 的 `fathom-style`，把原来 168 个「对每个同类节点都报一次」的占位实现换成 **348 条真规则**，每条规则 1 正 1 反单元测试，外加两层语料基准。

---

## 2. 移植地图：Plumb 的文件 → Fathom 的文件

### 2.1 搬过来的（框架部分）

| Plumb | Fathom | 搬过来什么 | 丢掉了什么、为什么 |
|---|---|---|---|
| `plumb-style/src/main/java/org/plumb/style/AstChecker.java` | `fathom-style/src/main/java/io/github/maijunsec/fathom/style/ast/AstChecker.java` | 检查器的契约：声明关心哪些节点、逐节点被调用、生命周期钩子 | **JavaParser 的具体节点类** —— CDT 的具体节点类（`CPPASTLiteralExpression` 等）是包私有的，规则没法在方法签名里点名。改成声明**公开 CDT 接口**（`IASTLiteralExpression.class`），语义等价、粒度上一层 |
| `plumb-style/src/main/java/org/plumb/style/AstCheckerRegistry.java` | `fathom-style/src/main/java/io/github/maijunsec/fathom/style/ast/AstCheckerRegistry.java` | 三种装载方式：`builtins()` 全量、`load(glob)` 按类名、`byCategory(...)` 按分类；classpath 扫描；无参构造器反射实例化 | **`CheckerCategories`（构建期生成的分类表）** —— Plumb 用构建期生成解决「平铺包后看不出分类」；Fathom 的分类来自生成的目录资源 `/ast-rule-catalog.txt`，目录与实现只有一份，不会漂 |
| `plumb-style/src/main/java/org/plumb/style/AstDispatcher.java` | `fathom-style/src/main/java/io/github/maijunsec/fathom/style/ast/AstDispatcher.java` | 单趟遍历 + 派发表 + 按节点类型分发的整体形状 | **反射扫描每个 checker 的 visit 方法** —— 改成读 `nodeTypes()` 声明；**`CompilationUnit.walk`** —— 改成显式栈手动递归 `getChildren()`（Juliet 语料嵌套很深，递归有爆栈风险）；**ASTVisitor** —— 探针实测：所有 `shouldVisit*` 标志都打开的 visitor **仍然到不了指针运算符**（`CPPASTPointer`），手工遍历能到（见 §5.6） |
| `plumb-style/src/main/java/org/plumb/style/StyleContext.java` | `fathom-style/src/main/java/io/github/maijunsec/fathom/style/ast/StyleContext.java` | 每文件一份上下文、累积 findings、当前规则、定位/取文本的助手 | **类型求解器、静态成员查找、强制规则集** —— 这些是 Java 特有的，C/C++ 侧本轮不引入（跨 TU 与类型推导归 DFA 那条任务） |
| `plumb-style/.../AstChecker` 的 `RuleDef` 静态字段模式 | `fathom-style/src/main/java/io/github/maijunsec/fathom/style/ast/AbstractAstChecker.java` | 「规则自带定义」的形状 | 改成构造器参数（`ruleId / ruleName / severity / nodeTypes`）—— Java 的静态字段反射在 C/C++ 规则上没有意义 |

### 2.2 明确没搬的（Plumb 侧文件）

| Plumb | 为什么没搬 |
|---|---|
| `plumb-style/.../CheckerCategories.java` | 构建期生成的分类表；Fathom 改读生成的目录资源 |
| `plumb-style/.../config/CheckerConfig.java` | Plumb 的检查器配置文件；Fathom 的规则集由目录驱动，不需要第二份配置 |
| `plumb-style/.../annotations/AnnotationExtractor.java`、`AnnotationFacts.java` | Java 注解提取，C/C++ 无对应物 |
| `plumb-style/.../ObjectHijackCheck.java` | Java 反序列化劫持 |
| `plumb-style/.../bug/*`、`concurrency/*`、`design/*`、`error/*`、`naming/*`、`style/*` 全部规则 | **每一条都是 Java 特有的**（`equals`/`hashCode` 约定、Servlet、`Optional`、线程同步、`finalize`……）。Fathom 的规则来自 MISRA / Juliet / CWE，不来自 Plumb 的规则集 —— 这部分不构成「移植」 |

### 2.3 Plumb 没有对应物、本轮新写的

| Fathom | 作用 |
|---|---|
| `fathom-style/src/main/java/io/github/maijunsec/fathom/style/ast/AstParser.java` | AST 专用解析入口：**不做宏展开**，预处理指令原样保留（否则 27 条预处理规则全是静默空转）。DFA 那条任务继续用 `TacDemo.parse` |
| `fathom-style/src/main/java/io/github/maijunsec/fathom/style/ast/AstRuleSet.java` | 规则集门面：装载、跑一遍、把规范归属贴到 findings 上 |
| `fathom-style/src/main/java/io/github/maijunsec/fathom/style/ast/AstCorpusBaseline.java` | Juliet 全语料逐规则 TP/FP/FN/TN 量测 |
| `fathom-style/src/main/java/io/github/maijunsec/fathom/style/ast/MisraBaseline.java` | MISRA C++:2023 示例语料量测（真值 vs 实测 vs 落在 Compliant 行上的误报） |
| `fathom-style/src/main/java/io/github/maijunsec/fathom/style/ast/AstScanMain.java` | 独立扫描 CLI（NDJSON 输出）。**刻意不接 `fathom-scan`** —— 免得扰动 DFA 那条任务的测量 |
| `fathom-style/scripts/ast_rule_catalog.py` | 规则目录（唯一真相源） |
| `fathom-style/scripts/misra_cpp_2023_sections.py` | MISRA C++:2023 全部 179 条章节的标题（从标准 PDF 抽出） |
| `fathom-style/scripts/misra_cpp_2023_rule_map.py` | 规则 → 章节的归属 |
| `fathom-style/scripts/gen_ast_standards.py` | 生成运行期的两份资源 |

### 2.4 原地覆写的既有基础设施（公开 API 不破）

| 文件 | 改动 |
|---|---|
| `fathom-style/.../StyleChecker.java` | 改为 `extends AbstractAstChecker`，保留旧的 `check(tu, reporter)` 单规则入口 |
| `fathom-style/.../AbstractStyleCheck.java` | 改为 `extends StyleChecker`，新增带 `nodeTypes` 的构造器 |
| `fathom-style/.../AliasedStyleChecker.java` | 改为 `AstChecker` 装饰器（无无参构造器，故不参与 classpath 扫描） |
| `fathom-style/.../StyleCheckRunner.java` | 改为单趟 `AstDispatcher` 驱动 |
| `fathom-style/.../checks/AbstractStyleCheckFactory.java` | 改为由 registry 发现全量规则 |
| `fathom-style/.../misra/MisraCpp2023StyleRuleSet.java` | 改为基于新 `AstRuleSet` + 外部映射 |

### 2.5 对 Plumb 语义的一处补回：`StyleContext` 携带源码文本

Plumb 的 `StyleContext` 明确写着「carries the parsed source」。Fathom 第一版移植时把这一项当成 Java 特有丢掉了，代价是**凡是需要看原始文本的规则都写不出来** —— 注释类规则（TODO / FIXME / 注释泄密）、缩进类规则、以及「空文件」这类整体形态规则。

本轮把它补回来：

| 改动 | 说明 |
|---|---|
| `StyleContext` 新增 `source` 字段、`source()` 与 `sourceLines()` | 源码文本可选；两参构造器保留，行为不变 |
| `StyleContext` 新增三参构造器 `(tu, file, source)` | 文本从**内存**传入，不从磁盘重读 —— 内存片段（单元测试）与磁盘文件（语料量测）走同一条路 |
| `AstRuleSet.run(tu, file, source, reporter)` | 新增带源码的重载；旧重载保留 |
| `MisraBaseline` / `AstCorpusBaseline` / `AstScanMain` | 把已经读到的源码传进 context（语料量测本来就读全文，不额外读盘） |
| `StyleChecker.check(tu, reporter, source)` / `AbstractStyleCheck.run(tu, reporter, source)` | 单规则入口同样支持带源码 |
| `RuleTestSupport.run(rule, source)` | 单元测试把片段文本传进 context ⇒ 单元测试与语料量测看到的是同一份文本 |

注释本身不需要源码：`IASTTranslationUnit.getComments()` 直接给出 `IASTComment[]`（含文本、是否块注释、行号）。

### 2.6 根包 6 个旧版规则文件：改成门面

`fathom-style/src/main/java/io/github/maijunsec/fathom/style/` 下原有 6 个旧版规则文件
（`DangerousFunctionChecker`、`ObsoleteFunctionChecker`、`MissingDefaultCaseChecker`、
`OmittedBreakChecker`、`UncheckedMallocChecker`、`InfiniteLoopChecker`）。
它们用的是旧接口（rule id 形如 `fathom:CWE-676`），并且与 `checks/` 下的新规则**同名**。

问题：`AstCheckerRegistry` 扫的是整个 `io.github.maijunsec.fathom.style` 树，**按简单类名做 key**。
同名文件若仍实现 `AstChecker`，注册表会挑中其中一个，于是：

- 被挑中的那个 rule id 不在目录里 ⇒ `RuleCatalogueTest.everyImplementationIsInTheCatalogue` 失败；
- 或者两条实现各报一遍 ⇒ 同一条规则双份 findings。

修法（删除在本环境不可用，只能原地覆写）：把这 6 个文件改写成**门面** ——
保留旧的调用形状 `check(tu, reporter)`，内部委托给 `checks/` 下的真规则，
并且**刻意不实现 `AstChecker`**，注册表因此扫不到它们。

| 文件 | 委托给 | 旧调用形状 |
|---|---|---|
| `DangerousFunctionChecker.java` | `checks.DangerousFunctionChecker`（`dangerous-function`） | `check(tu, reporter)` / `check(tu, reporter, source)` |
| `ObsoleteFunctionChecker.java` | `checks.ObsoleteFunctionChecker`（`obsolete-function`） | 同上 |
| `MissingDefaultCaseChecker.java` | `checks.MissingDefaultCaseChecker`（`missing-default-case`） | 同上 |
| `OmittedBreakChecker.java` | `checks.OmittedBreakChecker`（`omitted-break`） | 同上 |
| `UncheckedMallocChecker.java` | `checks.UncheckedMallocChecker`（`unchecked-malloc`） | 同上 |
| `InfiniteLoopChecker.java` | `checks.InfiniteLoopChecker`（`infinite-loop`） | 同上 |

`FunctionNames` 改成**读规则自己的名单**（`checks` 里的两个 public 常量），不再留第二份会漂的拷贝；
`LOOP_MARKERS` 没有规则消费它，保留并在注释里写明。

`StyleCheckerTest` 里加了一条闸门
（`legacyEntryPointsAreNotRegisteredAsRules`）：注册表里**不允许**出现这 6 个门面类名 ——
这道闸门把「门面被当成规则注册」这件事钉死，以后谁把门面改回实现就会红。

---

## 3. 规则台账

- 目录：`fathom-style/scripts/ast_rule_catalog.py`（348 条，10 个分类包）
- 运行期映射：`fathom-rules/src/main/resources/ast-standards.properties`
- 目录快照：`fathom-style/src/main/resources/ast-rule-catalog.txt`

| 包 | 条数 | 覆盖的 MISRA C++:2023 章节 |
|---|---|---|
| lexical | 22 | 14 |
| declaration | 37 | 17 |
| statement | 41 | 13 |
| expression | 43 | 19 |
| class | 48 | 21 |
| function | 22 | 13 |
| preprocessor | 27 | 11 |
| library | 39 | 20 |
| quality | 32 | 4 |
| security | 37 | 8 |
| **合计** | **348** | **119**（另有 MISRA C:2012 **94** 条章节、Juliet **63** 个家族、CWE **73** 个） |

**自动核对（测试层）**：

| 闸门 | 查什么 |
|---|---|
| `RuleCatalogueTest.everyCatalogueRuleHasAnImplementation` | 目录里的每条规则都有实现，且 `ruleId()` 与目录一致 |
| `RuleCatalogueTest.everyImplementationIsInTheCatalogue` | 反向：实现里多出来的规则也是失败 |
| `RuleCatalogueTest.everyRuleDeclaresTheNodeTypesItNeeds` | 每条规则必须声明 `nodeTypes`，否则它永远不会触发 |
| `AstStandardsMappingTest.everyCatalogueRuleIsMappedToAtLeastOneStandard` | 每条规则至少挂一个规范 |
| `AstStandardsMappingTest.theMisraCppSectionsMatchTheStandard` | 8 个锚点，逐条对过标准原文 |

---

## 4. 基准

基准不是「跑通了」，是**每个规则都有可核对的数字**。两层。

### 4.1 第一层：逐规则单元测试（主）

- 正例：构造一段必然触发该规则的最小代码，断言 findings 数 **== 1**（多节点触发的规则按其真实语义断言）。
- 反例：构造一段**结构相似但不触发**的代码，断言 findings 数 **== 0**。
  这一条是关键：只写正例的规则集等于没有基准 —— 占位实现（对每个同类节点都报一次）能通过全部正例。
- 断言里写死数字，不写「大于 0」。
- **每条规则至少 2 个正例 + 2 个反例**（R271 起）。

> **R271 收紧**：一个正例只证明规则在某处会响，一个反例只证明它在某一处不响；反例若与正例
> 结构不像（换个语言、换个完全不同的构造），它什么都没证明。所以第二个用例必须是**同一种弱点的
> 另一种形状**，第二个反例必须是**结构相似但不触发**。
> `RuleCaseCoverageTest` 是这一层的闸门：它读测试源码（断言写在方法体里，反射看不见），
> 数每条规则有几个方法断言了非零的 findings 数、几个断言了零，少一个就红。

这一层是**主**量测 —— 只有它能给出**每条规则**的结论。

**R271 的达成情况**：348 条规则**全部**达到 2 正例 + 2 反例（合计 766 个正例、751 个反例，
1575 个测试方法）。另有一个脚本把每个用例喂给规则的那段代码抽出来两两比对：
**没有任何一条规则的正例只喂了一种代码**，也没有反例只喂了一种代码 ⇒
两个用例确实是「同一种弱点的另一种形状」，不是同一个片段数两遍。
细节见 [`R271-AST-STYLE-AUDIT-2026-12-11.md`](R271-AST-STYLE-AUDIT-2026-12-11.md) §6.3。

### 4.2 第二层：语料量测（辅）

两个语料、两种真值形态：

| 语料 | 真值 | 量测口径 |
|---|---|---|
| MISRA C++:2023 示例语料（`fathom-rules/docs/misra-cpp-2023/testcases/`，179 个文件） | 文件里 `// Non-compliant` 标记的**实例**、与 `// Compliant` 标记的合规实例 | 每条有对应文件的规则：`expected`（应报数）、`actual`（实报数）、`onCompliant`（落在合规行上的误报数） |
| Juliet C/C++ v1.3 全语料（118 个家族 / 101,231 个文件） | 文件名后缀：`_bad` / `_good1` / `_NN` | 每条挂到家族上的规则：TP / FN / FP / TN / other |

两个工具：`fathom-style/src/main/java/io/github/maijunsec/fathom/style/ast/MisraBaseline.java`、`fathom-style/src/main/java/io/github/maijunsec/fathom/style/ast/AstCorpusBaseline.java`。

这一层回答「规则集整体在真实代码上表现如何」，抓的是逐条用例抓不到的东西（规则之间的互相干扰、
解析层的限制、真实代码里的分布）。两层缺一不可。

<!-- BASELINE-TABLES -->

### 4.3 MISRA 示例语料上的实测

完整表：`docs/R270-AST-STYLE-BASELINE-MISRA-2026-12-10.md`。

> **R271 已订正本节。** 下表是**订正后**的数字（口径与计数器修了三处，见
> [`R271-AST-STYLE-BASELINE-MISRA-2026-12-11.md`](R271-AST-STYLE-BASELINE-MISRA-2026-12-11.md)）。
> 订正前那份表（吻合 114 / 多报 37 / 少报 64 / 沉默 54 / 误报 1）**是虚高的**：
> 吻合大半来自「规则之间串味」，多报大半来自「真值数错」，误报 1 是合规侧只看了单行。

| 项 | 订正前（R270） | **订正后（R271）** |
|---|---|---|
| 被测（规则 × 章节） | 215（涉及 214 条规则） | **215（涉及 214 条规则）** |
| 计数吻合 | 114 | **93** |
| 多报 | 37 | **9** |
| 少报 | 64 | **113** |
| 在章节示例上完全沉默 | 54 | **99**（53 条是「同章节另有规则报出过」⇒ 示例考的是别人的形状；46 条是「同章节无人报出」⇒ 待查） |
| 落在合规行上的误报 | 1 条规则、1 个 finding | **10 条规则** |

订正后**没有**一条规则是因为「规则之间串味」而虚报吻合；沉默从 54 涨到 99 是因为真值数对了
（原来漏数的那一半实例现在被算进去了），少报从 64 涨到 113 同理。

订正过程中查出并修掉的三处缺陷：

| 缺陷 | 症状 | 修法 |
|---|---|---|
| `MisraBaseline` 在**文件**循环外建 `StyleContext`，在**规则**循环内读累积的 `ctx.findings()` | 9.4.2 的 9 条规则里，6 条自己 0 条却各记 1；`omitted-break` 自己 1 条却记 2 | 每条规则跑在自己的 context 上 |
| 真值只认「行内标记」 | 179 文件的 426 个标记里 **203 个（47%）是题注块**，旧计数器一个没数 | 区域模型：题注块引入下方代码块 + 行内标记两种形态；合规侧按**代码块**收 |
| 合规侧只收标记所在单行 | 落在合规**代码块**里的 findings 不算误报 ⇒ 误报轴半盲 | 同上，区域模型统一处理 |

区域模型有两份**独立实现**（Java `MisraBaseline.regions()` / Python `tmp/r270/region_model.py`），
在 179 个文件上逐个比对**零分歧**才算口径可信。实测全语料 226 个非合规实例 / 199 个合规实例。

**R270 当时把误报从 4 降到 1**（本轮改了两条规则的判据）—— 但那是在**旧口径**下数的，
R271 订正口径后真实数字是 **10 条规则**带误报：

| 规则 | 原判据 | 改后 | 依据 |
|---|---|---|---|
| `global-function` | 「命名空间作用域下有外部链接的函数」 | 「**全局**命名空间下的函数」，且放过命名命名空间、`static`、`main`、`extern "C"` 块 | 6.0.3 的原文是「全局命名空间里只应有 `main`、命名空间声明与 `extern "C"` 声明」；旧判据把命名命名空间里的函数也报了 |
| `bitfield-inappropriate-type` | 「位域的类型不是有符号/无符号整数」 | 「位域的类型既不是整数类型也不是 `bool`」 | 12.2.2 把 `bool` 列为适当类型；一个布尔正好需要一个位 |

**订正后带误报的是 10 条规则**（旧口径只看得见 1 条），明细在
[`R271-AST-STYLE-BASELINE-MISRA-2026-12-11.md`](R271-AST-STYLE-BASELINE-MISRA-2026-12-11.md) 的「误报明细」一节。
其中 `logical-and-side-effect` 在 8.14.1 的示例上：示例把 `++g_count > 0` 标成 Compliant，
但那个自增就是右操作数里的副作用。规则按条款原文判定，与示例标记不一致 —— 记在基准文档里，
不为了对齐示例而改规则。

**沉默规则里的最大一组（7.0.6 的 11 条转换规则）不是规则写错了**，是解析层面的限制：
示例用 `int32_t` / `int16_t`，这两个类型来自 `<cstdint>`，而 AST 专用解析器把 `#include` 解析成空文件，
于是 `int32_t` 是未解析类型，CDT 给不出变量的类型 —— 任何靠「目标类型 vs 源类型」判定的规则在这个语料上都触发不了。

### 4.4 Juliet 全语料上的实测

完整表：`docs/R270-AST-STYLE-BASELINE-JULIET-2026-12-10.md`。

> **R271 已订正本节。** 上面的逐规则 `other` 列来自一次**不确定的跑**：`AstCorpusBaseline` 的分数表
> 是个 `TreeMap`，8 个工作线程并发写它 ⇒ 并发结构修改会损坏树 ⇒ 偶发抛
> `ConcurrentModificationException`，**那个文件的计分整个被丢掉** ⇒ 每条规则各少 1。
> 表头的总数走另一条路径，所以总数一直稳，逐规则却每次跑都不同。
> 修法与证据见 [`R271-AST-STYLE-AUDIT-2026-12-11.md`](R271-AST-STYLE-AUDIT-2026-12-11.md) §2.4。

| 项 | 值 |
|---|---|
| 扫描文件 | 101,231（解析成功 101,231，解析失败 0，打分出错 0 —— 修掉并发写之前的跑是 1） |
| `_bad` / `_good` / 无配对 | 4,323 / 5,891 / 91,017 |
| 挂了家族的规则 | 72 |
| 家族内 TP / FN / FP / TN | 26 / 301 / **0** / 383 |
| 没挂家族的规则 | 125（只有「触发文件数」可报，没有真值可比） |

**家族内 TP / FN / FP / TN 不受那个并发缺陷影响** —— 它不经过那张被并发写的表（每个规则的分是
独立计数出来的），这组数字一直是可信的。

**误报 0**：在自己家族的 `_good` 文件上，一次都没有被报出来 —— 规则不是在「见到可疑形态就报」，
它分得清缺陷版与修复版。

**命中 3 条 / 漏报 9 条**，漏报分两类，都不是「规则写错了」：

| 原因 | 例子 |
|---|---|
| 语料缺陷的形态与规则覆盖的形态不同 | CWE563 的 `_bad` 文件多是**类成员**/**结构体成员**没被用，而 `unused-variable` 判的是「局部变量从头到尾没被读」 |
| 判据必须跟值 | CWE252（返回值没检查）、CWE416（free 之后又用）、CWE401（泄漏）—— 归 DFA 那条任务 |

⇒ 这一层量的是「规则在自己的家族上分不分得清」，**不是**「规则能不能发现语料里的缺陷」；
后者的上限由 AST 能判到什么决定，跨不过去的那些就落在上面那张表里。

---

## 5. 本轮发现并修掉的既有问题

### 5.1 仓内旧映射表把规则与标准的对应关系弄错了

`fathom-rules/src/main/resources/misra-cpp-2023/misra-cpp-2023-rule-mapping.properties`（175 条）里的「规则 id → MISRA C++:2023 章节」与标准原文对不上：

| 规则 | 旧映射 | 该章节在标准里讲的是什么 | 标准里真正的对应章节 |
|---|---|---|---|
| `union` | 6.5.1 | 有外部链接的函数或对象应当放进头文件 | **12.3.1** |
| `public-data-member` | 12.2.1 | 不应声明位域 | **14.1.1** |
| `local-var-hiding` | 10.1.2 | `volatile` 限定符应当恰当地使用 | **6.4.1** |

全量比对：**本轮认领了 C++ 章节的 226 条规则里，104 条与旧文件不一致**。

处理方式：

- **不改那个文件** —— 它是 DFA 那条任务也在用的输入，改了会扰动对方的测量数字。
- 本轮的归属写在新文件 `fathom-style/scripts/misra_cpp_2023_rule_map.py` 里，章节标题从标准 PDF 抽出后逐条对照写定。
- `gen_ast_standards.py` 每次生成时把两份对照一遍并打印差异条数；生成器还校验「规则 id 必须在目录里」「章节号必须在标准表里」，不满足**直接失败**。

### 5.2 规范 id 里的点号被键解析吃掉

`RuleStandardsRegistry` 的扁平形式 `<rule-id>.<standard-id> = <section>` 按**最后一个点**切键。标准 id `juliet-c-cpp-v1.3` 自带一个点，于是被切成「规则 id = `…-misra-cpp-v1`」「标准 id = `3`」—— 映射静默失效。

修法：映射文件改用注册表本来就支持的**结构化形式**（`standard <rule-id> { … }`，引用写成 `cwe-758` / `misra-c-2012:7.1` / `juliet-c-cpp-v1.3:467`）。不动共享的注册表代码，DFA 那条任务不受影响。

### 5.3 语料量测的 FN / TN 恒为 0

`AstCorpusBaseline` 原来只遍历「触发了的规则」，没触发的规则压根没被记一条，于是 FN（`_bad` 里没报）和 TN（`_good` 里没报）永远是 0 —— 表格看着有四列，其实只有两列有数。

修法：每条挂了家族的规则在每个文件上都被记一次（触发了记 TP/FP，没触发记 FN/TN）。

### 5.4 生成器把 MISRA C++ 章节整段漏掉了

`gen_ast_standards.py` 写映射文件时遍历的是 `ast_rule_catalog.ALL_SECTIONS`（**原始行**），
而 C++ 章节是挂在 `all_rules()` 这个**加工后**的列表上的 —— 于是
`ast-standards.properties` 里 `misra-cpp-2023` / `misra-cpp-2008` 的条目数是 **0**。

后果：整条 C++ 章节归属链在运行期是空的 —— 规则照样报 findings，但每条 finding 都不带章节号；
`AstStandardsMappingTest.theMisraCppSectionsMatchTheStandard` 报 `octal-constant` 的映射是 `[]`。

修法：生成器改用 `ast_rule_catalog.sections_with_cpp()`（按包分组的加工后行），
映射文件里现在有 **226 条** C++:2023 归属与 226 条 C++:2008 归属。

### 5.5 AST 规则的章节归属没进 findings

上一条修好之前，`AstRuleSet` 用的还是仓里那份旧映射文件（它与标准在 104 条上不一致）。
本轮把 **AST 这一侧**的归属改成从标准映射文件（`/ast-standards.properties`）派生，
旧文件原样留给 DFA 那条任务。

- `AstRuleSet.misraCppMapper(RuleStandardsRegistry)`：从注册表里取每条规则的 `misra-cpp-2023` 章节，
  转成 `MisraCpp_X_Y_Z` 的 id 喂给既有的 `RuleIdMapper` 机制 —— **机制没变，来源换了**。
- `MisraCpp2023StyleRuleSet` 的默认构造器同上。

### 5.6 `ASTVisitor` 的漏报清单写错了

`AstTraversalTest` 断言「所有 `shouldVisit*` 标志都打开的 visitor 仍然不报字段声明器」。
实测（`tmp/r270/probe/TraversalProbe.java`）：visitor **会**报字段声明器（字段声明器就是声明器），
真正漏掉的是**指针运算符**（`CPPASTPointer`）。

差集实测：手工遍历多出 `CPPASTNamespaceDefinition` 与 `CPPASTPointer`；visitor 多出 `CPPASTTranslationUnit`
（手工遍历从 TU 的子节点起步，不含 TU 自己）。

修法：断言改成「手工遍历能到达 `CPPASTPointer`，而 visitor 到达不了」；类注释里那条
「字段声明器和指针运算符都不在标志里」的说法改成只留指针运算符。

### 5.7 语料量测的家族匹配从来没有匹配上

`AstCorpusBaseline` 原来把家族目录名整个拿来比：语料里的目录叫
`CWE676_Use_of_Potentially_Dangerous_Function`，规则侧的家族是 `CWE676` ——
**两者永不相等**，于是 `inFamily` 恒为假，TP/FN/FP/TN 四列**全是 0**，
只有「家族外触发」那一列有数。表格看着有六列，其实只有一列有内容。

修法：家族取目录名的 `CWE<编号>` 前缀。修完重跑，72 条挂家族的规则里
**误报 0**、命中 3 条、漏报 9 条。

顺带修：解析成功但打分出错的文件原来被记进「解析失败」，现在单独记 `errors`。

### 5.8 `data-race` 的粒度：一条变量一个 finding 还是一次写入一个 finding

旧实现是「一个共享变量给一个 finding」，MISRA 示例里 4.6.1 有 2 个非合规实例，
于是这条规则在示例上少报 1 个。

改成**一次未经同步的写入给一个 finding**（锚点就是那次写入）：示例的 2 个非合规函数
（`increment_race` 的 `++shared_counter`、`increment_race2` 的 `shared_counter = v`）
各报一次 ⇒ 与示例真值一致。`increment_safe` 只读不写、`increment_locked` 持锁 ⇒ 不报。

### 5.9 语料量测多线程下会串味

`AstCorpusBaseline` 把**一个** `AstRuleSet` 交给所有工作线程。但派发器会缓存「节点类 → 匹配规则」的表，
而有些规则（如 `data-race`）在处理一个编译单元期间是有状态的 —— 两个线程共用一套规则实例，
计数就取决于线程怎么交错。

修法：每个工作线程一套自己的规则集（`ThreadLocal<AstRuleSet>`）。

### 5.10 12 条「规则主题与章节文本不符」的归属

逐条对着标准原文的章节标题 + 示例文件核对后，删掉 12 条归属、移动 1 条、扩宽 1 条：

| 规则 | 原归属 | 该章节真正讲的是 | 处理 |
|---|---|---|---|
| `catch-generic-exception` | 18.3.1 | 18.3.1 要求**有**一个兜底的 catch 处理器，规则却禁止兜底 —— **方向相反** | 删 |
| `redundant-cast` | 8.2.2 | 8.2.2 禁止 C 风格转换与函数式转换 | 删 |
| `unchecked-malloc` | 21.6.1 | 21.6.1 是「不应使用动态内存」，由 `stdlib-alloc-used` 覆盖 | 删 |
| `self-assignment` | 15.8.1 | 15.8.1 要求拷贝/移动赋值运算符处理自赋值 | 删 |
| `enum-forward-declaration` | 10.2.1 | 10.2.1 是「枚举要有显式底层类型」 | 删 |
| `multiple-inheritance` | 13.1.2 | 13.1.2 是「同一个基类不能既虚又非虚」 | 删 |
| `auto-ptr` | 23.11.1 | 23.11.1 是「`shared_ptr`/`unique_ptr` 不该用裸指针构造」 | 删 |
| `predicated-foreach` | 28.6.4 | 28.6.4 是「`remove`/`unique`/`empty` 的返回值要用」 | 删 |
| `typedef-redefinition` | 6.2.2 | 6.2.2 是「同一实体的所有声明要有同一类型」 | 删 |
| `member-initializer-order` | 15.1.4 | 15.1.4 是「成员要在对象被用之前初始化」 | 删 |
| `implicit-pointer` | 7.0.5 | 7.0.5 是「整型提升与通常算术转换不得改变符号性」 | 删 |
| `range-based-for` | 9.5.2 | 9.5.2 是「range-for 的初始化式里最多一次函数调用」，而规则是「用了 range-for 就报」 | 删 |
| `unnecessary-parameter-write` | 0.2.2 | 0.2.2 是「命名形参至少用一次」；写形参是 0.1.1（值不应被不必要地写进局部对象） | **移到 0.1.1**（改后 3/3 吻合） |
| `unscoped-enum` | 10.2.2 | 同一条检测同时违反 10.2.1（无显式底层类型）与 10.2.2（不应声明非限定枚举） | **扩到 10.2.1 + 10.2.2** |

于是 C++ 章节覆盖数从 126 降到 **119**：少认领的 7 条章节里，**没有一条是因为能力不够**，
全都是「规则检测的东西与章节讲的东西不是一回事」——留着它们只会在基准里造出假的命中率。

---

## 6. 与 DFA 那条任务的边界

| 本轮（AST 风格） | DFA 那条任务 |
|---|---|
| 声明形态、类型、字面量、运算符、语句结构、宏体 | 污点传播 |
| 单文件内的控制流结构（不可达、死代码、缺 default） | 跨函数的路径条件、守卫跟踪 |
| 单作用域内的名字关系（遮蔽、未使用） | 指针别名、堆模型 |
| 单个表达式的类型转换形态 | 符号执行、Z3 约束求解 |
| 标准库调用的**名字**与形态 | 污点源/汇的**值**传播 |
| 预处理指令的文本形态 | 编译数据库、跨 TU 解析 |

**没有一条规则同时落在两边**：每条规则要么只看语法树，要么需要跟值。边界写死在清单 §1 与 §8。

本轮也**没有接入 `fathom-scan`**：AST 扫描走独立的 `AstScanMain`，免得改动扰动 DFA 那条任务的测量数字。

---

## 7. 文档与代码纪律

- 代码注释与提交信息：**英文**。
- **不出现任何商用工具名**（厂商名、产品名、内部格式名、专有开关名）。需要指代时写 "a commercial static analysis tool"。
- 引用代码用「文件路径 + 符号名」，不用行号。
- 规则 id：内容型、小写、连字符分隔、跨版本稳定；规范归属在外部映射里，规则源码永不写规范号。
- 模块以 **release 17** 编译；不得出现 Java 21 专属的无条件 pattern matching。

### 7.1 工作区行尾：没有统一约定，不要去「统一」它

本轮收尾时曾怀疑「被改过的文件行尾风格变了」，实测之后判定为**假问题**，特此记下以免重复排查：

- 全仓 2206 个文本文件里，**工作区本来就是 CRLF / LF 混用**：`fathom-dfa/src` 298 个 CRLF + 274 个 LF，
  `fathom-dfa/docs` 122 + 204，`fathom-rules/docs` 7 + 204，根 `docs/` 下 200 余篇几乎全是 LF。
  这些文件本轮一个都没碰 ⇒ 混用状态早于本轮存在，不存在「某个文件原本是 CRLF、被我改成了 LF」这回事。
- `.gitattributes` 的 `* text=auto` 在 `git add` 时把工作区行尾归一化成 LF ⇒ **提交内容与工作区行尾无关**。
- `git diff` 也未被污染：本轮 194 个改动文件的 diff 是 15853 增 / 9866 删，不是整文件重写。
- 全仓只有 41 个文件存在**同一文件内**混用行尾，且全部在 `fathom-dfa` 与 `fathom-parser/local-p2-repo`，
  `fathom-style` / `fathom-rules` / `docs/` 下**一个都没有**。

⇒ 结论：不需要「按原始行尾还原」，那是在修一个不存在的缺陷。

---

## 8. 本轮没做完的

| 项 | 原因 |
|---|---|
| 没有接进 `fathom-scan` | 刻意如此 —— 见 §6 |
| 134 条规则没有 MISRA C++:2023 对应章节 | 标准里没有对应条款（例如「硬编码口令」），它们只挂 CWE 与 Juliet 家族 |
| 8 个 Juliet 家族只落了形态规则 | 完整判据要跟值，归 DFA —— 见清单 §4.2 的 B 类 |
| 跨编译单元的判据 | 本轮全部是单 TU 的 |
| R271 复查发现：19 条「沉默但章节被考到」的规则待查 | 基准文档列了清单；最大的一组（7.0.6 的 11 条转换规则）卡在**解析层**：`int32_t` 来自 `<cstdint>`，而 AST 解析器把 `#include` 解析成空文件 ⇒ 类型未知 ⇒ 靠类型比较判定的规则触发不了。要测这一族得给解析器一条真实 include 路径，或另找类型来源 |
| `logical-and-side-effect` 在 8.14.1 示例上留 1 个误报 | 示例把 `++g_count > 0` 标成 Compliant，与条款原文冲突 —— 记在基准里，不为了对齐示例改规则 |
| R271 复查发现：46 条规则在「同章节无人报出」 | 订正后的沉默规则共 99 条，其中 53 条是「同章节另有规则报出过」（示例考的是别人的形状，不算缺陷）；剩下 **46 条**是真正的待查项，逐条清单见 R271 审计文档 |
| R271 复查发现：**28 条规则的判据与它认领的条款对不上** | 全部逐条列在 [`R271-AST-STYLE-AUDIT-2026-12-11.md`](R271-AST-STYLE-AUDIT-2026-12-11.md) §5.1。最典型的是 `redundant-parentheses` 判的是「括号多余」（8.0.1 要的是**加**括号）、`static-at-namespace-scope` 报的是 `static`（6.5.2 里 `static` 正是合规形式）。本轮只记录，不改实现 —— 改判据要逐条重写并重跑基线，留一轮 |
| R271 复查发现：**7 处 checker 行为异常** | 三条路径走不到（`ImplicitPointerConversionChecker` 的实参分支、`ArrayToPointerCastChecker` 的指针→数组分支、`FunctionStyleCastOnClassChecker` 的转换分支）、一份整型清单缺 `long`/`short`/`unsigned`、两处限定符靠 `toString()` 子串判定。逐条见 R271 审计文档 §5.2。本轮只记录，不改实现 |
| R271 复查发现：Juliet 基线自己不确定 | `AstCorpusBaseline` 用 `TreeMap` 存分数、8 个线程并发写 ⇒ 偶发丢文件 ⇒ 逐规则数字每次跑都不同。已改成 `ConcurrentHashMap` + 按 rule id 排序打印 + 把计分失败的文件与原因记进报告；同一份语料连跑两次两张表逐行相同 |
