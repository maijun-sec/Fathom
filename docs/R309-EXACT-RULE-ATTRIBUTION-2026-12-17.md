# R309：归属彻底精确（发现归到「拥有它的那个探测器」的规则上）

日期：2026-12-17
基线：`85c898e`（R308 收尾 + vendor-gap 跟踪）
本轮性质：**引擎改动 + runner 改动**，测量分开说。

## 1. 目标与判定标准

R308 让每条发现都带上**规则的 UUID**。但「规则是谁」这件事本身还没有定下来：
runner 是靠发现身上那串字符串去猜规则的，而那串字符串有好几种形状，其中一种
（`fathom:CWE-XXX`）只说**弱点**，不说规则。

本轮目标：**一条发现归到「拥有产出它的那个探测器的规则」上**。

判定标准：

1. 每条发现落在**产出它的那条规则**上——两个规则覆盖同一个 CWE 时，按产出者分，
   不按 CWE 猜；
2. **缺陷集不变**（条数、消息、位置逐条相同）——本轮只改归属，不改缺陷；
3. 用户能在自己的配置里声明一条规则接管某个内建探测器，且**内建规则不重复报**；
4. 旧侧必须失败：钉住新能力的几条用例在 HEAD 上必须是红的。

## 2. 断点（先实测，后写断言）

用 `tmp/r309/scan_dump.py` 扫一个 Juliet 的 CWE-476 文件，看报告里每条发现挂在
哪条规则下：

```
UNINITIALIZED_READ                 field access on uninitialized local: load_0
NULL_POINTER_DEREFERENCE_NARROW    Null pointer dereference (NULL pointer dereference: A:load:twoIntsStructPointer_0) [R164 narrow-whitelist, ...]
NULL_POINTER_DEREFERENCE_NARROW    PointerUse reached MaybeNull
```

三个断点：

| 断点 | 现象 | 根因 |
|---|---|---|
| **兄弟规则抢归属** | 详细检查器（`NullPtrDereferenceChecker`）的路径发现被挂在 `NULL_POINTER_DEREFERENCE_NARROW` 下；详细规则一条发现都没有 | 路径发现由引擎在求解后构造，rule id 是引擎自己那张硬编码表给的 `fathom:CWE-476`——只说弱点；runner 只能按 CWE 选，而 CWE-476 上有两条规则，`primaryCwe` 那条（narrow）得分更高 |
| **一个探测器两个发现级 id** | `IntegerOverflowProductionChecker` 报的 `IntegerOverflowOverflow` / `IntegerOverflowUnderflow` **两条都解析不到任何规则**，报告里带的是这两个裸字符串 | 这两个 id 既不是探测器 id 也不是规则名；R308 的 `KNOWN_LEFTOVER` 就是它们 |
| **用户不能接管探测器** | 用户在 YAML 里声明一条规则挂在 `IntegerOverflowProductionChecker` 上 ⇒ 扫描直接崩：`duplicate checker id: IntegerOverflowProduction` | runner 按「每条规则一个注册表条目」建注册表；注册表拒绝重复的 checker id ⇒ 这不是误归属，是**死扫描** |

## 3. 方法

### 3.1 发现带两个 id：规则 id 与产出者

R308 的 thread-local 产出者上下文只带一个字符串，本轮拆成两个：

```java
FindingReporter.withProducer(detectorId, ruleId, body);
```

- `detectorId` = **探测器**的 id（`Checker.id()`）：这是「哪个分析看到了这个缺陷」，
  只有分析自己知道；
- `ruleId` = 发现没有自己的规则 id 时用的名字（`Checker.findingRuleId() ?? id()`）：
  这是检查器给发现起的**规则级**名字。

两者必须分开：`TaintedScalarChecker` 的 `findingRuleId()` 是 `"Taint"`，而它的
`id()` 是 `"TaintedScalar"`——runner 要按**探测器 id** 查注册表，用规则名去查会
查到另一个探测器。

`Finding` 多了一个 `producerId` 字段（可空），`withRuleId` / `withProducerId`
两个复制方法各自只换自己那一个、其余原样保留。

### 3.2 路径发现也要有产出者

引擎构造路径发现的地方在**所有检查器跑完之后**（求解器后处理），
`PendingFinding.toFinding` 造出来的发现从来没过产出者上下文——而恰恰是这些
「路径类」检查器（详细 null-deref / UAF / OOB）最需要它，它们的兄弟规则正在
抢它们的归属。

⇒ `AnalysisEngine.emitOneSolverResult` 把上报放进该路径所属检查器的产出者上下文。

### 3.3 一个会吞掉字段的后处理

`AnalysisEngine.enrichLocations` 会**重建**发现（补源码位置）。它用的是十参
构造器 ⇒ 新加的 `producerId` 被静默丢掉 ⇒ 产出者归零 ⇒ 退回弱点名。

⇒ 重建发现的每一处都要带上新字段；`withRuleId` 同样。

### 3.4 runner：按产出者解析规则

新增 `fathom-main/.../scan/RuleAttribution.java`，一个只读器，解析顺序：

1. 发现带的是某条规则的 **UUID** ⇒ 那条规则；
2. **产出者**已知：
   2.1 有规则**声明接管**这个探测器（`RuleDef.checkerIdOverride()`）⇒ 那条规则
       （只算**跑过**的规则：关掉的、被标准顶替的，都不是找到它的那条规则）；
   2.2 否则按**产出者的类**找规则——一个探测器一条规则；
3. 发现带的是某条规则的**名字** ⇒ 那条规则；
4. 最后的兜底：旧的弱点串（`fathom:CWE-476`）——只对**没有探测器**的发现
   （纯 AST 风格规则）有意义。

关键点：**第 2 步在第 3 步之前**。否则 `TaintedScalarChecker` 的发现（自带
`TAINTED_SCALAR`）会被名字匹配带走——不对，它带的就是它自己的规则名；
真正的问题是「弱点名」不是规则名，它绝不该参与挑选。

### 3.5 一个类只能有一个实例

runner 改成**按类去重**：一条规则声明的类已经建过就不再建。
哪个规则拥有这个探测器的发现，交给 3.4 决定（声明接管的优先）。
这同时修掉了 3.4 里那个「用户声明一条规则 ⇒ 扫描崩溃」的死路。

### 3.6 `checkerIdOverride` 终于被读到了

`RuleDef.checkerIdOverride` 从 R304 起就声明了，但**从来没有人读过它**。
本轮它有了明确的语义：**这条规则接管这个 id 的探测器**。
`ScanConfig` 早就能从 YAML 的 `checker_id` 读进来（同样没人读），
现在两件事接上了：YAML → `RuleDef` → `RuleAttribution`。

## 4. 场景与用例

| 场景 | 形状 | 旧侧 | 新侧 |
|---|---|---|---|
| **S1** 兄弟规则 | 同一弱点上的两条规则（详细 / narrow），各自的发现各归各的 | 详细规则的发现被挂到 narrow 规则下 ⇒ 红 | 各归各的 ⇒ 绿 |
| **S1b** 兄弟规则（UAF） | 同上，形状换成释放后读取 | `USE_AFTER_FREE_NARROW` ⇒ 红 | `USE_AFTER_FREE` ⇒ 绿 |
| **S2** 一个探测器两个 id | 生产溢出检查器报溢出与下溢 | 两条都带裸 id，解析不到规则 ⇒ 红 | 两条都落到 `INTEGER_OVERFLOW_PRODUCTION` ⇒ 绿 |
| **S3** 用户声明的规则 | YAML 声明一条规则 + `checker_id` 接管探测器 | 扫描崩溃 ⇒ 红 | 落到用户的规则，内建规则不重复报 ⇒ 绿 |
| **S4** 标准顶替 | MISRA profile 顶替内建规则 | 已经是绿的 ⇒ **钉子**（不是本轮修的） | 仍然是绿的 |

用例文件：

- `fathom-main/src/test/java/io/github/maijunsec/fathom/scan/R309AttributionTest.java` —— 行为闸门，
  只用命令行 ⇒ **旧引擎可编译** ⇒ 旧侧跑出 5 红；
- `fathom-main/src/test/java/io/github/maijunsec/fathom/scan/R309RuleResolutionTest.java` —— 解析器
  单测（新 API，只能在新侧编译）。

用例的源码是自写的多函数 C 源：守卫不成立的解引用、指针穿过 helper、释放后读取、
释放发生在一跳之外的 helper 里、INT_MAX+1 与 INT_MIN-1、以及各自有守卫/拷贝的
「好」版本。

另外把 R308 闸门里的 `KNOWN_LEFTOVER` 豁免清空了——那两条 id 现在解析得到规则，
豁免不再需要。

## 5. 测量

### 5.1 行为闸门

| 侧 | 结果 |
|---|---|
| 旧侧（HEAD 引擎） | 7 条：**2 绿 / 5 红**（S1、S1b、S2×2、S3） |
| 新侧 | 7 条：**7 绿** |

解析器单测（只在新侧）：9 条全绿。

### 5.2 模块套件

| 模块 | 结果 | 与 R308 比 |
|---|---|---|
| `fathom-dfa` | **2055 条 / 0 失败 / 0 错误 / 3 跳过** | 相同（R308：2055/0/0/3） |
| `fathom-main` | **92 条 / 0 失败** | R308 是 76 条，本轮多了 16 条（7 条行为闸门 + 9 条解析器单测） |

mini-case 套件在 `fathom-dfa` 的套件里（`io.github.maijunsec.fathom.dfa.minicases.MiniCaseSuiteTest`），
随套件一起绿。

### 5.3 语料抽样 A/B

**没有跑全量语料**（按本轮协议）。抽样口径：**20 个家族，每个家族 2 个文件，
共 40 个文件**，逐文件扫描、两侧各跑一遍。

| | 旧侧 | 新侧 |
|---|---|---|
| 发现条数 | 1173 | 1173 |
| 缺陷集（消息 + 位置 + 严重级） | sha256 `56F4703A2D5D799FC5696200173901D3BCA6B4E6A267C1510FA64D8FB9EB2B40` | **逐条相同** |
| 没有规则 id 的发现 | 0 | 0 |

归属变化：

| 原来 | 现在 | 条数 |
|---|---|---|
| `NULL_POINTER_DEREFERENCE_NARROW` | `NULL_POINTER_DEREFERENCE` | 49 |
| `INTEGER_UNDERFLOW_NARROW` | `INTEGER_OVERFLOW` | 37 |
| `INTEGER_OVERFLOW_NARROW` | `INTEGER_OVERFLOW` | 11 |

⇒ **97 条换了归属，1076 条不变。** 换的全是「兄弟规则抢走」的形状：同一条
发现以前落在覆盖同一弱点的另一条规则下，现在落在产出它的那条规则下。
**缺陷一条不多、一条不少。**

> 与前几轮全量口径**不可比**：本轮只跑了 40 个文件的抽样，不是全量语料。

### 5.4 数字小结

- 行为闸门：旧侧 **5 红 / 2 绿**，新侧 **7 绿**；
- 解析器单测（新 API，只在新侧）：**9 绿**；
- `fathom-dfa` **2055/0/0/3**，`fathom-main` **92/0**；
- 语料抽样：缺陷集**逐条相同**（1173 条），归属变化 **97 条**。

## 6. 遗留

- 引擎那张硬编码 checker-id 表（`AnalysisEngine.ruleIdFor(String)`）还在，
  但**已经不再参与归属**：路径发现的 rule id 仍是弱点名，归属由产出者决定。
  下一步可以把它删掉，让发现一律带探测器 id——那一轮会动到若干断言里
  `fathom:CWE-121` 这类字符串（代理断言跟着改，意图不改）。
- 没有探测器的发现（纯 AST 风格规则）仍走弱点兜底。
- MISRA profile 顶替内建规则这件事本轮只是钉住，没有改。

## 7. 下一轮候选

- ② MISRA AST 侧那 350 条（`MisraCpp2023StyleRuleSet`）仍不可达；
- ③ vendor-gap §6 的 P0 三项（`SizeofMismatchChecker` CWE-467 /
  `UnboundedRecursionChecker` CWE-674 / `DangerousFunctionChecker` CWE-676）
  带旧侧对照的家族级测量，以及锁顺序那一半；
- ④ 删掉引擎的硬编码 checker-id 表（见 §6）。
