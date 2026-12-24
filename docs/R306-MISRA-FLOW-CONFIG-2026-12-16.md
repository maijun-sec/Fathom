# R306 — MISRA 数据流规则配置化

> 日期：2026-12-16
> 上一轮：R305（`628445b`，dfa 模块的包结构重整）
> 性质：**规则来源重构** —— 把硬编码搬进配置，并把两条不可能生效的规则修好

## 1. 用户诉求

R304 的三条诉求里的第 3 条：

> `dfa` 里有个 misra 的文件，我感觉这个啥都不是，misra 部分 AST 做到了 fathom-style 里面，数据流的做到了 dfa 里面，和 misra 映射放配置文件就行

对应的任务：**移除 `MisraCpp2023FlowRuleSet`，复用 `RuleIdMapper`，以配置驱动 MISRA 数据流规则，并完成验证。**

## 2. 调查：那个类为什么"啥都不是"

不是"看起来没用"，是**四条规则里有两条在结构上不可能生效**，而且整个集合**生产扫描路径跑不到**。

### 2.1 不可达（R270 已记，未处理）

`DefaultCheckerRegistry.all()` 不包含它，`fathom-main` 里也没有任何 MISRA 入口 —— 全仓只有它自己的单元测试 `MisraCpp2023FlowRuleSetTest` 实例化它。

### 2.2 两条规则带不上自己的段号

规则 id 要落到 finding 上，得由引擎写进去。引擎有两条路：

| 路径 | 规则 | 结果 |
|---|---|---|
| `SuspiciousPath` → `AnalysisEngine.ruleIdFor(checkerId)` | 6.8.1（use-after-free） | 那是一个**硬编码的 switch**，只认内置检查器的 id。`MisraCpp_6_8_1` 不在里面 ⇒ 返回 null ⇒ `enrichRuleIds` 按 finding 的 kind 回落成 **`fathom:PATH`** |
| 检查器直接报 finding、ruleId 留空 | 11.6.2（read-before-write） | `UninitializedReadChecker` 报的 finding 没有 ruleId ⇒ 引擎按 kind 回落成 **`fathom:CWE-457`** |

⇒ **这两条规则无论跑在什么集合里，产出都不可能带 `MisraCpp_6_8_1` / `MisraCpp_11_6_2`。** 它们的 `id()` 覆写只是装饰。

### 2.3 直接注册会重复报告

6.8.1 就是 `UseAfterFreeChecker`（同一份探测逻辑），11.6.2 就是 `UninitializedReadChecker`。把它们塞进默认规则集合 ⇒ **每个缺陷报两次**，一次 `fathom:CWE-416`、一次 `MisraCpp_6_8_1`。

### 2.4 4.1.3 与内置污点规则并不等价

`TaintChecker` 的默认 sanitizer 族是 `path-sanitizers`；`TaintRuleChecker` 的 `GENERIC_TAINT` 默认是 `taint.sinks`。旧的 4.1.3 走后者 ⇒ **两条"看起来一样"的污点规则，sanitizer 集合不同**。

### 2.5 0.3.2 的 sink 名单与引擎的不是子集

0.3.2 的 sink 是 `{memcpy, memmove, strcpy, strcat, strlen, strncat, strncpy}`，引擎的 `taint.sinks` 里**没有** memcpy / memmove / strlen / strncat / strncpy，却有一堆 0.3.2 不含的（system、execve、printf…）。⇒ 它不是"更窄的 taint"，是**另一个形状**。

### 2.6 硬编码散在四处

MISRA 段号、描述、严重度、CWE、函数名单，全在 Java 常量里。配置其实**早就存在**且没人读：

- `fathom-rules/src/main/resources/misra-cpp-2023/misra-cpp-2023-rules.properties` 末尾有一段 `# ── families consumed by DFA flow rules ──`，声明了 `family.taint.sources` / `family.taint.sinks`；
- `MisraCpp2023Families` 能读它，但**除自己的单测外没有任何消费者**；
- `misra-cpp-2023-standards.properties` 里四条规则的 CWE（754 / 758 / 416 / 457）**已经在了**，而 Java 里又写了一遍。

⇒ 真相源有三份，代码里的那份是没人用的那份。

## 3. 方案

### 3.1 两份配置，各管一件事

| 文件 | 谁读 | 说什么 |
|---|---|---|
| `misra-cpp-2023-flow-rule-mapping.properties` | **`io.github.maijunsec.fathom.rules.RuleIdMapper`** | 哪条规则覆盖哪个 MISRA 段（`<rule-key> = MisraCpp_X_Y_Z`） |
| `misra-cpp-2023-flow-rules.properties` | `MisraFlowRuleConfig` | 规则**怎么实现**：探测器、三个函数名族、严重度、描述 |

段号**只在映射文件里出现一次**；实现细节**只在定义文件里出现一次**。两个文件以同一个 `<rule-key>` 对齐，加一条断言保证它们覆盖同一批规则。

`<rule-key>` 用的是**内容派生的 id**（`Taint`、`UseAfterFree`、`UninitRead`、`TaintPrecondition`），不是 MISRA 段号 —— 段号是标准给规则的**身份**，探测器的身份由内容决定。

CWE 不在配置里：它来自 `misra-cpp-2023-standards.properties`（由标准生成），和 MISRA 段的对应关系已经在那儿。

### 3.2 规则集与 profile

`io.github.maijunsec.fathom.dfa.misra.MisraCpp2023FlowRules`（替代被删的 `MisraCpp2023FlowRuleSet`）从配置构建 4 条规则：

| 规则 | 探测器 | 说明 |
|---|---|---|
| `MisraCpp_0_3_2` | taint + `misra.precondition.sources/sinks` | 新增的规则，没有内置对应物 |
| `MisraCpp_4_1_3` | taint + 引擎的 `taint.sources`/`taint.sinks`/`path-sanitizers` | **就是**内置污点规则 |
| `MisraCpp_6_8_1` | `MisraObjectLifetimeChecker`（继承 `UseAfterFreeChecker`） | **就是**内置 UAF 规则 |
| `MisraCpp_11_6_2` | `MisraObjectValueReadChecker`（继承 `UninitializedReadChecker`） | **就是**内置未初始化读规则 |

`profile(base)` 把 base 里**被替代**的三条规则换成 MISRA 版本，再把 0.3.2 加进去：

```java
CheckerRegistry misra = new MisraCpp2023FlowRules()
        .profile(DefaultCheckerRegistry.all());
```

⇒ 内置规则被**顶替**，不是并排再跑一遍：profile 的缺陷条数与默认扫描**相同**（引擎本来就有的 shadow / production 多份实现照旧在跑，profile 不改这一点），变的只是那一条规则的 id 与描述。profile 的规模 = base + 1（三换一增）。

### 3.3 归属接口

`Checker` 新增一个默认方法：

```java
default String findingRuleId() { return null; }
```

`AnalysisEngine.PendingFinding.toFinding` 优先用它，再落到引擎自己的 checker-id 表；`UninitializedReadChecker` 报 finding 时也带上它（默认 null ⇒ 行为不变）。

⇒ 这就是 §2.2 两条规则缺的那一环：规则自己说自己的 id，段号才落得到 finding 上。

## 4. 改动清单

| 类别 | 内容 |
|---|---|
| 新增配置 | `misra-cpp-2023-flow-rule-mapping.properties`、`misra-cpp-2023-flow-rules.properties` |
| 扩配置 | `misra-cpp-2023-rules.properties` 增加 `misra.precondition.sources` / `misra.precondition.sinks` 两个族（名字逐字取自旧 Java 常量） |
| 新增类 | `MisraFlowRuleConfig`（加载器）、`MisraCpp2023FlowRules`（规则集 + profile）、`MisraObjectLifetimeChecker`、`MisraObjectValueReadChecker` |
| 改动 | `Checker`（`findingRuleId()`）、`AnalysisEngine`（用它）、`UninitializedReadChecker`（用它） |
| 删除 | `MisraCpp2023FlowRuleSet` 及其测试 |
| 新增测试 | `MisraCpp2023FlowRulesTest`（15 条） |

## 5. 测量

### 5.1 口径

| 项 | 值 |
|---|---|
| 旧侧 | `tmp/r305/cp_new` —— HEAD `628445b` 的 class 快照 |
| 新侧 | `tmp/r306/cp_new` —— 工作树的 class 快照 |
| 编译 | `mvn -o -pl fathom-dfa,fathom-main -am -DskipTests test-compile` ⇒ BUILD SUCCESS（exit 0） |

本轮**没有改动默认扫描路径**：新规则不进 `DefaultCheckerRegistry.all()`，`findingRuleId()` 对所有既有检查器返回 null ⇒ 默认扫描的产出应当**逐字节相同**。

### 5.2 新测试（15 条，全绿）

覆盖三件事：

1. **配置说了旧 Java 说过的那些话** —— 4 条规则的 id、描述、严重度、0.3.2 的函数名名单、4.1.3 用的是引擎自己的污点族；
2. **profile 是替换而不是叠加** —— base 里的 `Taint`/`UseAfterFree`/`UninitRead` 消失，MISRA 版本在场，规模是 base + 1；
3. **profile 报出同样的缺陷** —— 同一段代码，默认扫描与 profile 的缺陷集合（kind + 函数 + 消息）**逐项相等**，且三条被替代的规则都带上了自己的段号。

### 5.3 mini-case 套件

**617 tests / 0 failures / 0 skipped**（615 例：576 as-expected / 32 known-gaps / 7 known-false-positives）—— 与 R304/R305 逐位相同。

### 5.4 模块测试

**2033 tests / 0 failures / 0 errors / 3 skipped**（274 个测试类）。

R305 的基线是 2025 / 0 / 0 / 3；本轮删掉旧规则集的 7 条、加上新规则集的 15 条 ⇒ 2025 − 7 + 15 = **2033**，与预期逐位相同。跳过的 3 条与基线相同。

### 5.5 语料 A/B

只跑**原理上会动的家族**：本轮改的是 `UninitializedReadChecker` 的报告路径与 `AnalysisEngine.toFinding` 的归属 ⇒ 走可疑路径报告的家族（415 / 416）与未初始化读家族（457）；污点族（78）作为对照。

| 家族 | 结果 |
|---|---|
| CWE-415 Double Free | **2493 行 IDENTICAL** |
| CWE-416 Use After Free | **426 行 IDENTICAL** |
| CWE-457 Use of Uninitialized Variable | **1116 行 IDENTICAL** |
| CWE-78 OS Command Injection | **998 行 IDENTICAL** |

### 5.6 跨家族抽样

每家族 25 个文件，覆盖全部家族：

| | 行数 | SHA-256 |
|---|---|---|
| 旧侧 | 8721 | `32DC02ADEBD8B043679EB098AE23DC823D5CD4EA4D8705FCB861D1974C92A7F5` |
| 新侧 | 8721 | `32DC02ADEBD8B043679EB098AE23DC823D5CD4EA4D8705FCB861D1974C92A7F5` |

逐字节相同（哈希与 R305 的基线也相同）。

### 5.7 全局副作用的实测

构造 MISRA 规则会把它的两个族注册进**进程级** sink 注册表，而 `TaintChecker.sinkNames()` 取的是所有族的并集 ⇒ 原则上会加宽每个污点规则的跨函数 sink 集合。

`tmp/r306/ProbeR306Pollution.java` 实测（同一段代码，三次运行）：

| 运行 | 产出 |
|---|---|
| 默认规则集合（构造 MISRA 规则**之前**） | 10 条 |
| 默认规则集合（构造 MISRA 规则**之后**） | 10 条，**逐条相同** |
| MISRA profile | 10 条 |

⇒ 污染没有落到报告上。（它仍然是真实的全局副作用，见 §7。）

### 5.8 数字汇总

| 测量 | 结果 |
|---|---|
| 新测试 | **15 / 0** |
| mini-case 套件 | **617 / 0**（615 例，与 R304/R305 逐位相同） |
| 模块测试 | **2033 / 0**（3 skipped，274 个测试类；R305 基线 2025，−7 +15） |
| 语料 A/B | 415 / 416 / 457 / 78 全部逐字节相同 |
| 跨家族抽样 | 8721 行逐字节相同 |
| 全局副作用实测 | 默认集合的产出前后逐条相同 |
| 提交前检查 | 新增 8 个文件：bom=0 fffd=0 mixed=0 cjk=0（Java）vendor=0 |

## 6. 结论

1. **那个类"啥都不是"是有原因的**：两条规则带不上自己的段号（引擎的 checker-id 表是硬编码 switch，未初始化读那条连 ruleId 都不报），整个集合生产路径跑不到，而直接注册会重复报告。删掉它不是丢功能，是丢一层幻觉。
2. **MISRA 段号是身份，探测器是实现**：段号进配置（`RuleIdMapper`），实现进配置（族 + 严重度 + 描述），CWE 留在标准注册表里。三处真相源合成一处。
3. **同一份探测器可以有多个标准身份，但不能同时跑两遍** —— 所以 MISRA 的形态是 **profile（替换）**，不是"再加四条规则"。替换而不是并排，profile 的缺陷条数才与默认扫描一样。
4. **归属要由规则自己说**：`findingRuleId()` 这个默认方法补上了"引擎不知道这个检查器"的路。
5. **配置驱动的代价要知道**：MISRA 规则把自己的族注册进**进程级** sink 注册表，而 `TaintChecker.sinkNames()` 取的是所有族的并集。实测（`tmp/r306/ProbeR306Pollution.java`）：**构造 MISRA 规则前后，默认规则集合的产出逐条相同**（10 条，同一份清单）—— 污染没有落到报告上，但它是真实存在的全局副作用。

## 7. 遗留（本轮没做，单独记）

| 项 | 为什么没做 | 代价 |
|---|---|---|
| MISRA profile 的 **CLI 开关** | 要让 `--rule` 能选到它们，得把规则放进 `RuleRegistry`（那里按**类名**找检查器），而它们是配置构建的实例 ⇒ 需要"每条规则一个类" ⇒ 再加上默认集合的开关 ⇒ **这是 runner 改动，必须单独一轮、单独测量** | MISRA profile 目前只能从代码调用 |
| MISRA 文件里的 `family.taint.sources` / `family.taint.sinks` | 它们与引擎的 `taint.sources` / `taint.sinks` **不是同一份名单**（前者更短）。4.1.3 用的是引擎那份（与内置污点规则一致）⇒ 这两个族至今无人消费 | 改用 MISRA 那份会改变 4.1.3 报什么 ⇒ 单独一轮 |
| `MisraCpp2023FlowRuleSet` 的旧 API（`runFunction` / `runAll` / `defaultRegistry`） | 新规则集面向 profile，`runFunction`/`runAll` 是那段死代码的配套 | 无 |

> 上一版这里还有一行「`--reverse-validate` 下的 R201 精化」。它已经不在遗留里了 —— 见 §8。
> 那一行对 `UseAfterFreeNarrowChecker` 的描述是**错的**：那个类**根本没有** `reverseValidatePath`
> （它自己的 javadoc 里那句 `{@link #reverseValidatePath}` 指向一个不存在的成员）。
> 共享的是 `UseAfterFreeChecker` 与 `TaintChecker` 两个**可被子类继承**的探测器，
> 而它们的子类里恰好就有一个 MISRA 规则。

## 8. R306 收尾：让 MISRA 规则参与内置规则的精化

### 8.1 缺陷

`--reverse-validate` 的后处理会问每条路径的检查器一句话：「这条路径是不是我的？」

| 检查器 | 旧问法 | 后果 |
|---|---|---|
| `UseAfterFreeChecker` | `path.checker().id()` 等于字面量 `"UseAfterFree"` | MISRA 生命周期规则（id `MisraCpp_6_8_1`）⇒ 回答「不是」⇒ **整个 R201 精化被跳过** |
| `TaintChecker` | id 等于 `"Taint"` 或 `"TaintedScalar"` | MISRA 未定义行为规则（id `MisraCpp_4_1_3`，载体是 `TaintRuleChecker`）⇒ 同样被跳过 |

⇒ 两条规则**用比它们所替代的规则更弱的通道被分析**。这不是「少报了一些」，是**分析通道不同**。

（第三条 MISRA 规则 11.6.2 不在此列：`UninitializedReadChecker` **没有**覆写
`reverseValidatePath`，它走的是 `Checker` 的默认实现（恒为 true），
所以 MISRA 的 11.6.2 与内置规则走的是同一条通道，没有东西可跳过。）

### 8.2 为什么「规则 id」问不出这个答案

**规则 id 与探测器 id 是两个身份。**「顶替内置规则的规则」有它自己的规则 id（MISRA 段号），
却是同一个探测器。所以这个问句必须问**探测器**。

修法：`Checker` 增加一个接缝

```java
default String detectorId() { return id(); }
```

默认值就是 `id()` ⇒ 对「自己就是自己探测器」的检查器**逐字没有变化**。
`UseAfterFreeChecker` 与 `TaintChecker` 各自把它覆写成一个常量，
**顶替它们的规则继承这个常量** ⇒ 第一次与被顶替的规则落进同一个判定。

| 探测器 | 子类 | 旧判定接受 | 新判定接受 | 差集 | 生产影响 |
|---|---|---|---|---|---|
| `UseAfterFreeChecker` | `MisraObjectLifetimeChecker` | {UAF} | {UAF, MISRA 6.8.1} | MISRA 6.8.1 | 仅 MISRA |
| `TaintChecker` | `TaintedScalarChecker`、`TaintRuleChecker`、`FlowRuleChecker` | {Taint, TaintedScalar} | 上述全部 | `TaintRuleChecker`、`FlowRuleChecker` | `TaintRuleChecker` 在主代码里**只有 MISRA 规则集**实例化 ⇒ 仅 MISRA 4.1.3；`FlowRuleChecker` 只出现在测试里 |

⇒ **没有任何内置规则的判定结果发生变化**（它们的 `detectorId()` 就是原来的 id）。

### 8.3 但「修好」不等于「发现有变化」

这一点必须说清楚，否则会把一个空改动报成收益。两条精化各自的情况：

- **UAF 的 R201 精化是安全网。** 前向检查（R83）已经用同一套 freed map、同一个
  `isReallocatedAfter` 判过一遍，精化只在「前向检查根本不会产生这条路径」时才丢它
  （陈旧路径泄漏）。正常代码上它几乎不丢路径 —— 它自己的注释也这么写。
- **污点的精化在今天的扫描里根本不会运行。** `TaintChecker` **从不调用** `addSuspiciousPath`，
  它的发现是直接 `reporter.report(...)` 上报的 ⇒ 引擎的 post-pass 队列里没有污点路径，
  精化无从谈起。（引擎注释里「typically drops 20-40% of taint paths」说的是 post-pass 的
  **设计意图**，不是当前扫描的实测。）

⇒ 所以这次修复**不改变任何一条发现**。它改的是**通道**：一条将来会被精化覆盖的规则，
今天不再被跳过。这也是为什么回归测试要钉**守卫的行为**，而不是发现条数。

### 8.4 回归测试

新测试类 `MisraReverseValidateTest`（4 条）只使用**旧引擎就已存在**的 API，
所以同一个文件能在旧引擎上编译并运行 —— 这正是「旧侧必须失败」的必要条件。

| 用例 | 钉住什么 | 旧引擎 | 新引擎 |
|---|---|---|---|
| `theLifetimeRuleDropsAStalePath` | MISRA 生命周期规则必须参与 R201 精化（丢弃陈旧路径） | **红** | 绿 |
| `theTaintRuleDropsAPathWithoutAReachableSource` | MISRA 未定义行为规则必须参与污点精化 | **红** | 绿 |
| `theBuiltInLifetimeRuleDropsAStalePathToo` | 对照：内置规则本来就丢这条路径 ⇒ 上面那条不是巧合 | 绿 | 绿 |
| `theLifetimeRuleKeepsAPathOfAnotherDetector` | 别人的路径要留着 ⇒ 精化不能变成「全丢」 | 绿 | 绿 |

接缝本身另在 `MisraCpp2023FlowRulesTest` 里钉了两条
（`aStandingRuleIsTheDetectorOfTheRuleItStandsFor`、
`aCheckerThatIsItsOwnDetectorKeepsItsId`），那个类本就是新侧专属，不要求旧侧可编译。

### 8.5 顺带修正的一处注释

`UseAfterFreeNarrowChecker` 的 javadoc 写着「suppression is handled by
`{@link #reverseValidatePath}` below」——**那个类没有这个方法**，
它的 S1/S2/S3 抑制是在匹配处内联做的。注释已改成实情。这条陈旧的 `{@link}`
正是上一版文档把 `UseAfterFreeNarrowChecker` 误写成「共享方」的原因。

## 9. R306 收尾的测量

### 9.1 口径

| 项 | 值 |
|---|---|
| 旧侧 | `tmp/r306/cp_new` —— HEAD `ff0c8a2`（R306）的 class 快照 |
| 新侧 | `tmp/r307/cp_final` —— 本轮工作树的 class 快照（1627 个 class） |
| 语料探针 | `tmp/r307/ProbeR307Corpus.java` —— 与 R306 的探针**逐字相同**，只多一个 `rev` 参数把 post-pass 打开 |

**关键口径**：`--reverse-validate` 默认**关**，所以标准语料探针**看不见**这次改动 ——
两侧会「逐字节相同」，而这个相同是**空的**。本轮另做了一份打开 post-pass 的探针
（`tmp/r307/ProbeR307Corpus.java`），并且**先证明口径是敏感的**：post-pass 必须
在某个家族上真的动东西，否则「两侧相同」证明不了任何事。

### 9.2 语料 A/B（post-pass 打开）

| 家族 | off（行） | on / 旧侧 | on / 新侧 | post-pass 动了吗 | old(on) vs new(on) |
|---|---|---|---|---|---|
| CWE-416 Use After Free | 2474 | 2474 | 2474 | 否 | **逐字节相同** |
| CWE-476 NULL Pointer Dereference | 1180 | 1180 | 1180 | 否 | **逐字节相同** |
| CWE-121 Stack Buffer Overflow | 3325 | **3319** | 3319 | **是（−6 行）** | **逐字节相同** |
| CWE-122 Heap Buffer Overflow | 3923 | 3923 | 3923 | 否 | **逐字节相同** |
| CWE-78 OS Command Injection | 2974 | 2974 | 2974 | 否 | **逐字节相同** |
| CWE-134 Uncontrolled Format String | 5916 | 5916 | 5916 | 否 | **逐字节相同** |

⇒ **口径是敏感的**（CWE-121 上 post-pass 丢了 6 行），而在这样的口径下
**内置规则的发现一条都没动**。这与 §8.2 的构造性结论一致：
内置规则的 `detectorId()` 就是它们原来的规则 id，判定结果逐字不变。

### 9.3 回归测试的双侧对照

| 用例 | 旧引擎 | 新引擎 |
|---|---|---|
| `theLifetimeRuleDropsAStalePath` | **红**（expected false but was true） | 绿 |
| `theTaintRuleDropsAPathWithoutAReachableSource` | **红**（expected false but was true） | 绿 |
| `theBuiltInLifetimeRuleDropsAStalePathToo` | 绿 | 绿 |
| `theLifetimeRuleKeepsAPathOfAnotherDetector` | 绿 | 绿 |

旧引擎 **4 found / 2 successful / 2 failed**，红的**恰好**是那两条钉住新能力的用例；
新引擎 **4 found / 4 successful / 0 failed**。

### 9.4 其余测量

| 测量 | 结果 |
|---|---|
| mini-case 套件 | **617 / 0**（615 例，与 R304/R305/R306 逐位相同） |
| 模块测试 | **2039 / 0**（3 skipped，275 个测试类）—— R306 是 2033/0/274 个类；本轮 +4（`MisraReverseValidateTest`）+2（接缝断言）= 2039 |
| 跨家族抽样（每家族 25 文件，全量 registry，post-pass 开） | 两侧各 **91830 行**，SHA-256 同为 `E5A2764A4619AE1FF031A3E3773F27DA1C57B6DAA9B9FE1CCB63D221AB9B6C1B` ⇒ **逐字节相同** |
| 探针：污点守卫双侧 | 旧侧 MISRA 规则 `reverseValidate` = **true**（跳过），内置规则 = false；新侧两者都是 **false** |
| 提交前检查 | 见 §9.6 |

### 9.5 这次改动**没有**带来什么

必须写清楚，否则会把一个空改动报成收益：

- **没有新增任何发现**，**没有减少任何发现**。内置规则逐字节相同；MISRA 规则本来就不在
  默认扫描路径上，而它们被跳过的那两道精化在今天的代码里也几乎不丢路径（§8.3）。
- **没有 IR 改动**，**没有 IR_VERSION 提升**，**没有 runner 改动**。
- 改的是**通道**：顶替内置规则的 MISRA 规则，从今天起和被顶替的规则走同一条判定。

### 9.6 提交前检查

9 个文件（8 个改动 + 1 个新增）：**bom=0 fffd=0 mixed=0 vendor=0**，
Java 与 properties 里 **cjk=0**（markdown 正文的中文是允许的）。

另有一处需要说清的测量细节：本轮第一次跑模块测试时，快照是 17:33 拍的，
**新测试类不在里面**（跑批报 "not in the snapshot, skipped"）⇒ 那个 2033
的数字没有覆盖本轮的新用例。重新拍快照（`tmp/r307/cp_final`，1627 个 class，
比之前 +1）后重跑，才是 **2039 / 0 / 0 / 3 skipped、275 个测试类**。
（同时用逐文件 SHA-256 比对确认：两个快照的**引擎类树**只差一个
`UseAfterFreeNarrowChecker.class`，而那处改动只是 javadoc 引起的行号位移。）



