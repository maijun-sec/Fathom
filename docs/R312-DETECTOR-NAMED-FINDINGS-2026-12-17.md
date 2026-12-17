# R312 — 删掉引擎自己那张 checker-id 表

> 2026-12-17 · 一轮一件事：**发现一律带探测器 id**。
> 引擎里那张「checker id → 弱点 token」的硬编码表，是规则注册表的第二份拷贝。

## 1. 这一轮解决什么

R308 定了「归属由产出者决定」，R309 定了「发现带 producerId」。
这两条定完之后，引擎里**还有两张弱点表**：

| 表 | 内容 | 谁在用 |
|---|---|---|
| `AnalysisEngine.ruleIdFor(String)` | checker id → 弱点 token（17 条） | **路径发现**的 ruleId |
| `AnalysisEngine.ruleIdForKind(Kind)` | finding kind → 弱点 token | ruleId 为 null 的发现的兜底 |

第一张表是**规则注册表的第二份拷贝**，而且是「拷贝错掉」的那种错法：

- 表里**没有**的检查器 ⇒ 落成 kind 兜底，名字是 `fathom:PATH`（「某条路径可疑」）——
  既没说规则，也没说弱点；
- 表里**有**的检查器 ⇒ 被钉死在一个弱点上，哪怕好几个规则覆盖同一个弱点
  （`DANGEROUS_FUNCTION` 同时覆盖 CWE-676 与 CWE-242，弱点名字说不清是哪一个）。

⇒ 删掉它，让发现说**探测器**的名字。弱点在**规则**上，规则在注册表里，
而注册表本来就是「哪个规则站在哪个探测器后面」的唯一真相。

## 2. 断点（实测）

同一个检查器的两类发现，名字口径本来就不一致：

| 发现怎么来的 | ruleId 是什么 | 依据 |
|---|---|---|
| 检查器**直接上报** | **探测器 id**（`MemoryLeak`、`OutOfBounds`…） | R308 的 producer context |
| **路径发现**（suspicious path） | **弱点 token**（`fathom:CWE-476`…） | 引擎自己那张表 |

⇒ R312 把路径发现也改成探测器 id，两类发现口径一致。

**那张表里也有死条目**：实测里 `DivideByZero` 这条**从来没生效过** ——
除零检查器自己上报的是 `SUSPICIOUS_PATH`，ruleId 留空，
R308 的 producer context 直接给了它探测器 id。
⇒ 表里 17 条里有一部分只是「看起来像在管这件事」。

## 3. 实现

- `AnalysisEngine.ruleIdFor(String)`：**删掉**。
- `AnalysisEngine.ruleIdFor(Checker)`：检查器自报 id > 检查器自己的 id。
- `AnalysisEngine.ruleIdForKind(Kind)`：**保留**。
  它服务的是**一条规则 id 都没有**的发现 —— 没有任何探测器产出的那种
  （AST-only 的发现并进 dfa 的 reporter 时，`enrichRuleIds` 要给 ruleId
  为 null 的发现兜底）。这是「**没有探测器可指**」，
  跟「有探测器却指错」不是一回事，所以两张表不是一件事。
  顺带说一句：R312 之后，仓库里**已经没有**流程会产出 ruleId 为 null 的
  发现了（dfa 引擎给每条发现都盖了名字，AST 轨道带的是规则 UUID）
  ⇒ 它在仓库内部**事实上是死的**；但 `enrichRuleIds` 是**公开 API**
  （给外部把别的来源的发现并进来的调用方用），一个「只在没有话可说时才响」
  的兜底就该留在那里。

扫描层**不受影响**：`RuleAttribution` 的解析顺序是
「规则 UUID → 产出者（探测器）→ 规则名 → 弱点兜底」，
而报告里的 ruleId 是**规则的 UUID**，不是发现的 ruleId
⇒ **报告内容不变**。

## 4. 测量

旧侧 = R311 提交（`1a0fa9b`）的类目录快照，新侧 = 工作树的快照；
两侧共用同一份非引擎类，只有被测的代码不同。

### 4.1 行为闸门（旧侧必须失败）

`R312DetectorNamedFindingsTest`（3 条，**只用 HEAD 已有的 API**，
所以旧引擎也能编译）：

| | 旧侧 | 新侧 |
|---|---|---|
| 3 条用例 | **0 绿 / 3 红** | **3 绿** |

旧侧红的 3 条正是要改的那件事：

| 用例 | 旧侧为什么红 |
|---|---|
| `pathFindingNamesItsDetector` | 路径发现说 `fathom:CWE-121`，不是 `OutOfBounds` |
| `noFindingCarriesAWeaknessToken` | 4 条发现都还带弱点 token |
| `theFindingNamesTheCheckersOwnId` | 发现的名字不是检查器自己的名字 |

### 4.2 探针：数量不变，只有名字变了

探针（`tmp/r312/probe/R312RuleIdProbe.java`）在两侧跑同一组程序，
把每条发现的 kind / ruleId / producerId 打出来：

| 场景 | 旧侧条数 | 新侧条数 | 旧侧 ruleId | 新侧 ruleId |
|---|---|---|---|---|
| OOB 循环（坏） | 4 | 4 | `fathom:CWE-121` | `OutOfBounds` |
| OOB 循环（好） | 4 | 4 | `fathom:CWE-121` | `OutOfBounds` |
| OOB strlen（坏 / 好） | 4 / 4 | 4 / 4 | `fathom:CWE-121` | `OutOfBounds` |
| OOB 下溢写 | 1 | 1 | `fathom:CWE-121` | `OutOfBounds` |
| 空指针解引用 | 3 | 3 | `fathom:CWE-476` | `NullPtrDereference` |
| use-after-free | 6 | 6 | `fathom:CWE-416` | `UseAfterFree` |
| double free | 4 | 4 | `fathom:CWE-415` | `DoubleFree` |
| 除零 | 1 | 1 | `DivideByZero`（**两侧相同**） | `DivideByZero` |

⇒ **发现一条不多一条不少，变的只有名字**。
除零那一行两侧相同：那张表里的 `DivideByZero` 条目**本来就是死的**。

### 4.4 跟着改的既有断言（7 处），逐条在两侧各跑一遍

旧断言按**弱点 token** 过滤（R375 / R373 / R367 / R617 / R615 / R46037 的
`fathom:CWE-121`（R46037 写成前缀 `CWE-12`），
以及 `DataFlowEndToEndTest` 的 476 / 416 / 415 / 369）。
改法有两条，**各有各的理由**：

1. **被数的那一组发现要一模一样**（R375 / R373 / R367 / R617 / R615 / R46037）：
   改成「**kind 是 `SUSPICIOUS_PATH` 且 producer 是 `OutOfBounds`**」
   （R46037 那个注册表里只有一个检查器，所以只按 producer 过滤即可）。
   producer 是 R309 定的「哪个探测器看到的」，与怎么命名无关
   ⇒ 新旧两侧**数出来的条数逐条相同**：

   | 测试类 | 旧侧 | 新侧 |
   |---|---|---|
   | `R375AssignCallChainTest` | 2 / 2 | 2 / 2 |
   | `R373PathSolverStrlenRhsTest` | 2 / 2 | 2 / 2 |
   | `R367UnderwriteChainTest` | 6 / 6 | 6 / 6 |
   | `R617AddressCellTest` | 5 / 5 | 5 / 5 |
   | `R615Cwe121StructBoundTest` | 6 / 6 | 6 / 6 |
   | `R46037OobZ3ComplexityFilterTest` | 4 / 4 | 4 / 4 |

   ⇒ 那些用例的期望值（好例 ≤ 4、坏例 ≥ 1、越界 0）**一个字都不用改**。
   这比改成按新名字过滤更强：它证明**这一轮只改了名字，没改发现**。
2. **端到端那几个断言**（`DataFlowEndToEndTest`，8 条）：断言的是
   「这个弱点被报出来了」，所以改成断言**探测器 id**
   （`NullPtrDereference` / `UseAfterFree` / `DoubleFree`）。
   弱点（CWE-476 / 416 / 415）现在在**规则**上，扫描层从那里取。
   ⇒ 旧侧 **5 绿 / 3 红**（红的正是那三条改名断言），新侧 **8 绿**。

**第 7 处是模块套件抓出来的，不是搜索抓出来的。**
先用 `grep 'fathom:CWE-'` 找代理断言，漏了 R46037 ——
它写的是 `ruleId().contains("CWE-12")`（**前缀**，没有 `fathom:` 那一截），
所以字面量搜索看不见它。
⇒ 代理断言有**三种藏法**：完整字面量、**前缀**、以及 `startsWith`。
**穷举式的证据是模块套件，不是 grep。**

`DataFlowEndToEndTest` 里除零那一段有个**已经存在**的问题：
它按 `kind == DIVISION_BY_ZERO` 过滤，而引擎实际报的是 `SUSPICIOUS_PATH`
⇒ 那个分支**从来没被执行过**。这一轮只把里面的期望值改成探测器 id
（`DivideByZero`），**没有**改那个 kind 过滤 —— 那是另一件事，
不该混在这一轮里。

### 4.5 默认扫描与家族

| 测量 | 旧侧 | 新侧 |
|---|---|---|
| 默认扫描（20 家族 × 2 文件 = 40 个文件） | 1173 条发现 | **1173 条，逐条相同**（0 多 / 0 少） |
| CWE-415 家族（1644 个文件） | TP 778 / FP 180 / FN 866 / TN 1464（P 68.2% / R 47.3%） | **逐位相同** |

⇒ 报告**不变**的原因：报告里的 ruleId 是**规则的 UUID**，
不是发现的 ruleId ⇒ 发现的改名到不了报告里。
Juliet 的 runner **按函数名归属**（`juliet` 目录下的测试源码里根本没有
`ruleId` 这个词）⇒ 家族数字也不会动。上面那 1644 个文件是实测，不是推论。

### 4.6 模块套件

对着**类目录的快照**跑（不读 `target/`：另一个会话在同一棵工作树里构建）：

| 模块 | 结果 |
|---|---|
| `fathom-dfa` | **2072 found / 3 skipped / 2066 successful / 0 failed** |
| `fathom-main` | **105 found / 0 skipped / 105 successful / 0 failed** |

`fathom-style` / `fathom-rules` / `fathom-tac` / `fathom-clang` **没跑** ——
这一轮没动这四个模块。

**这一轮的模块套件抓到一处字面量搜索漏掉的断言**（R46037）：
第一次跑是 **1 红**（`constantIndexFastPathUnchanged`），
红的原因就是 §4.4 说的那个**前缀**过滤器。改完重跑即 0 红。
⇒ 这不是「运气好」，是**套件在跑**才有这条信息。

## 5. 没做的 / 没跑的

- **弱点从发现上搬走了**：改完之后，一条路径发现在 `ruleId` 上**不再带弱点**，
  弱点在**规则**上。直接用引擎（不经扫描层）的调用方，
  拿到的 `ruleId` 是探测器 id，要拿弱点得去规则注册表里按探测器查。
  这是 R308/R309 那一贯方向（「归属是规则的事，不是发现的事」）的延续，
  但确实是一次**信息位置的变化**，值得写下来。
- **`ruleIdForKind` 留着**：它服务的是**一条规则 id 都没有**的发现
  （没有探测器产出的那种）。它与被删的那张表不是一回事。
- **没跑全量 Juliet 语料**（当前协议不跑）。只跑了原理上会动的
  **CWE-415 家族**（它的发现名字从 `fathom:CWE-415` 变成了 `DoubleFree`），
  两侧逐位相同。
- **模块套件只跑了 `fathom-dfa` 与 `fathom-main`**；
  `fathom-style` / `fathom-rules` / `fathom-tac` / `fathom-clang` 没跑
  （这一轮没动这四个模块）。
