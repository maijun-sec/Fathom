# R307：让 MISRA 数据流规则可达（接进扫描入口）

日期：2026-12-16
基线：`4bc8177`（R306 收尾）
本轮性质：**runner 改动 + 引擎新增能力**，分开测量。

## 1. 目标与判定标准

R306 把 MISRA C++:2023 的数据流规则改成了配置驱动（两份 properties + 一个规则集类）。但那四条规则**两侧注册表都进不去**：

- `RuleRegistry.withBuiltinDefaults()` 里没有它们的条目；
- 它们的类只有带参构造，扫描入口按「类 + 无参构造」实例化规则，因此即便写进注册表也实例化不出来。

AGENTS.md 的铁律是「扫不到的规则无法被度量」。R306 把规则做成了，却仍然扫不到，所以本轮的目标是**接通扫描入口**。

判定标准（本轮全部要有证据）：

1. 每条规则有**自己的类**，且该类有 public 无参构造 —— 扫描入口能实例化；
2. 规则在注册表里有**稳定 id**（UUID + 名字）—— 发现能归属、能按名选中、能进抑制文件；
3. 命令行能选中它：`--rule <名字>` 或 `--standard misra-cpp-2023`；
4. MISRA profile 下，同一个缺陷**只报一次**，段号取代 CWE，被顶替的内建规则不再报；
5. **默认扫描逐字节不变**。

## 2. 缺陷：规则到扫描入口之间的四个断点

| # | 断点 | 位置 | 症状 |
|---|---|---|---|
| 1 | 规则没有自己的类 | `MisraCpp2023FlowRules.build` | taint 规则共用 `TaintRuleChecker`，两条 taint 规则只能有一份身份 |
| 2 | 类没有无参构造 | `MisraObjectLifetimeChecker` / `MisraObjectValueReadChecker` / `TaintRuleChecker` | 扫描入口 `getDeclaredConstructor().newInstance()` 直接抛 `NoSuchMethodException` |
| 3 | 注册表没有条目 | `RuleRegistry.withBuiltinDefaults()` | 没有 UUID ⇒ 发现无法归属；`--rule` 选不中 |
| 4 | runner 没有「标准」概念 | `ScanRunner.buildCheckerRegistry` | 只能全开或全关，没有「用 MISRA 段号报同一批缺陷」的入口 |

R306 已经把「规则是什么」（段号、严重度、描述、三个函数名族）搬进了配置，所以本轮**不需要**再往代码里搬一次 —— 需要的是把**身份**从配置里读出来，并给规则一个可实例化的入口。

## 3. 改法（引擎侧）

### 3.1 一个身份读取器

新增 `io.github.maijunsec.fathom.dfa.misra.MisraRuleIdentity`：一条规则的身份 = 键 + 段号 id + 描述 + 严重度 + CWE + 三个函数名族 + 探测器。全部从 `MisraFlowRuleConfig` 读。

R306 之后身份散在三处（规则集的 Java 常量、段号映射文件、规则定义文件），而「profile 构造」和「runner 按类构造」是**两条构造路径** —— 身份散在三处时，两条路径可能给出同一个规则的两个身份。所以本轮把身份收敛到一个读取器。

### 3.2 每条规则一个类，且有 public 无参构造

| 规则键 | 段号 | 类 | 探测器 |
|---|---|---|---|
| `TaintPrecondition` | `MisraCpp_0_3_2` | `MisraPreconditionChecker`（新增） | taint（自带函数名族） |
| `Taint` | `MisraCpp_4_1_3` | `MisraUndefinedBehaviourChecker`（新增） | taint（引擎自带族） |
| `UseAfterFree` | `MisraCpp_6_8_1` | `MisraObjectLifetimeChecker`（改造） | use-after-free |
| `UninitRead` | `MisraCpp_11_6_2` | `MisraObjectValueReadChecker`（改造） | 未初始化读 |

每个类都有两个构造器：无参（读默认配置，供扫描入口用）与 `MisraRuleIdentity`（供 profile 用）。**两条构造路径读的是同一个身份**，所以「runner 建的规则」和「profile 建的规则」逐字相同。

注意「一个类一条规则」不是装饰：两条 taint 规则共用一个类，就只能有一份身份，而扫描入口是**按类**实例化的。

### 3.3 注册表条目

`RuleRegistry.Builtins` 增加 4 个固定 UUID（段号 → UUID 的映射在 `MisraCpp2023FlowRules.uuidFor`）。`MisraCpp2023FlowRules.ruleDefs()` 把每条规则变成注册表条目：

- **名字** = 段号 id 的 upper-snake 形式（`MISRACPP_4_1_3`），**不是**段号的点分形式（`MISRA_CPP_4_1_3`）—— 归属靠 `name.equalsIgnoreCase(段号 id)`，下划线位置不同就对不上；
- `javaClass` = 该规则的类；
- `enabled=false` —— 默认不跑（见 §5.1）。

### 3.4 profile 幂等

`MisraCpp2023FlowRules.profile(base)` 原来会把 4 条规则无条件加进去。runner 的 base 是**从注册表建的**，而注册表现在含这 4 条规则 ⇒ 加两遍 ⇒ `CheckerRegistry` 抛「duplicate checker id」。改成：base 里已有同 id 的规则就跳过。

## 4. 改法（runner 侧）

### 4.1 `--standard`

`ScanConfig` 增加 `standards()`（列表，默认空），YAML 键 `standards:`；`ScanMain` 增加 `--standard <id>`，未知标准直接报错并列出支持的标准。

`ScanRunner.applyStandards(base)` 把 profile 叠在 base 上：MISRA 的三条「顶替」规则**取代**内建的 `Taint` / `UseAfterFree` / `UninitRead`，第四条（前置条件）新增。

### 4.2 显式选中的规则一定跑

`buildCheckerRegistry` 原来对显式 `--rule` 选中的规则也检查 `def.enabled()`。本轮改成：**默认集合**看 `enabled`，**显式点名**的规则一律跑。

「默认关」说的是「没点名的扫描不跑它」，不是「用户点名了也不跑」。

### 4.3 报告只广告跑过的规则

`registerRulesForEmitter` 原来遍历注册表的全部条目。注册表现在多了 4 条 MISRA 规则 ⇒ 默认扫描的规则清单会多 4 行 ⇒ 报告变了。改成：只注册**活跃**的规则（默认集合 / 显式选中的 / 标准带来的，减去被标准顶替的）。

### 4.4 归属只认跑过的规则

`buildIssue` 的遗留 CWE token 路径（`fathom:CWE-XXX` → 找声明了这个 CWE 的规则）在多个规则声明同一个 CWE 时会挑一个 —— 有可能挑到**没跑**的那条（本轮之前就存在：注册表里的 39 条规则里，窄名单规则也可能被挑中）。本轮把该匹配限制在活跃规则集合内。

### 4.5 日志里的规则数

`[fathom-scan] rules = N (all)` 原先打的是注册表大小。注册表多了 4 条 ⇒ 数字会变成 43，而实际跑 39。改成打**实际会跑的规则数**，并在 `run()` 开头就解析规则（日志顺序不变）。

## 5. 为什么默认扫描不变

| 不变量 | 机制 |
|---|---|
| 跑的规则集合不变 | MISRA 条目 `enabled=false`；默认集合只看 `enabled` |
| 报告的规则清单不变 | emitter 只注册活跃规则 |
| 发现的归属不变 | 归属优先按 UUID / 名字匹配；CWE token 路径现在只看活跃规则，而默认扫描的活跃集合 = 原来的全部 39 条 |
| 日志不变 | 规则数改打活跃规则数，默认扫描下 = 39（与 HEAD 相同） |
| profile 不影响默认扫描 | `--standard` 默认空 |

## 6. 测量

### 6.1 两侧定义

- **旧侧** = HEAD（`4bc8177`）的引擎与 runner，编进**新侧那棵树**的副本里（`tmp/r307/build_old_side.py`）；
- **新侧** = 工作树；
- 两侧 class 树逐文件比对：**只有本轮改动的 20 个 class 不同**，另 3 个 class 只在新侧存在（`MisraRuleIdentity` / `MisraPreconditionChecker` / `MisraUndefinedBehaviourChecker`）。其余 1985 个 class 两边是同一个文件。

### 6.2 新测试的旧侧对照（行为断言与新 API 断言分开）

| 测试 | 旧侧 | 新侧 |
|---|---|---|
| `MisraFlowRuleWiringTest`（3 条，只用规则集自己的 API ⇒ 旧侧可编译） | **0/3 通过**：<br>· `TaintRuleChecker has no no-argument constructor, so the scan runner cannot instantiate it and the rule MisraCpp_0_3_2 cannot be selected`<br>· `NoSuchMethodException: TaintRuleChecker.<init>()`<br>· `duplicate checker id: MisraCpp_0_3_2` | **3/3 通过** |
| `MisraStandardCliTest`（7 条，只用 CLI 与配置自己的 API ⇒ 旧侧可编译） | **1/7 通过**（6 条失败，失败原因分别是「unknown flag: --standard」「unknown rule: MISRACPP_4_1_3」「规则不在注册表」） | **7/7 通过** |

旧侧失败的那几条正是钉住新能力的那几条；`theDefaultScanDoesNotAdvertiseTheMisraRules` 在旧侧**通过** —— 它钉的是「默认行为不变」，本来就该两边都绿。

### 6.3 runner 级语料 A/B（本轮改的是 runner，所以必须走 runner）

改的是 runner ⇒ 引擎级采样看不见它。测量走**命令行**：20 个 Juliet 家族各取 1 个文件，**每个文件单独扫一次**。

> 为什么逐文件：扫描并行降级多个 TU 进同一个 store，函数到达调用图的顺序逐次不同 ⇒ **同一侧跑第二遍，得到的是另一组发现**。整目录扫描不是稳定量具。逐文件扫描只有一个 TU，稳定。

| 扫描 | 旧侧 | 新侧 | 判定 |
|---|---|---|---|
| 默认扫描 | 520 行 | 520 行 | **逐字节相同**（sha256 `48119B82EEFF6C82131BF2102E9D48B19A22827E741E524AF9654109B2DF744C`） |
| 默认扫描（新侧跑两遍） | — | 520 行 | 逐字节相同 ⇒ **量具稳定**（sha256 同上） |
| `--standard misra-cpp-2023` | 退出码 1（`unknown flag: --standard`） | 退出码 0，报 `MISRACPP_0_3_2` / `MISRACPP_4_1_3` / `MISRACPP_11_6_2` | 被顶替的 `TAINT` / `USE_AFTER_FREE` / `UNINITIALIZED_READ` **不再出现** |

### 6.4 模块测试

| 模块 | 旧侧 | 新侧 |
|---|---|---|
| `fathom-main` | 73 条，66 通过 / **7 失败** | 73 条，72 通过 / **1 失败** |
| `fathom-dfa` | R306 基线 2039 条 / 0 失败 | **2047 条，2041 通过 / 0 失败 / 3 跳过**（= 基线 + 8 条新测试） |

`fathom-dfa` 的旧侧没有重跑整模块套件：旧侧跑不出那 8 条新测试（其中 5 条用的是本轮新增的 API，旧侧没有 ⇒ 旧侧那份必然是「功能缺失」而不是「回归」），所以旧侧对照按 §6.2 的逐测试口径做；这里的新侧数字与 R306 的基线可比（同一套件、同一条选择逻辑）。

那 1 条失败在**两侧一模一样**：`ScanMainEndToEndTest.aggregateJsonContainsRulesAndIssues` —— 「期望 UUID 形式的 ruleId，得到 `NullPointerDereferenceNarrow`」。原因是检查器的 id 是 camelCase，注册表的名字是 UPPER_SNAKE，`equalsIgnoreCase` 对不上（`NULL_POINTER_DEREFERENCE_NARROW` ≠ `NullPointerDereferenceNarrow`）。

**本轮没有修它**：修它（在名字匹配时忽略下划线）会改默认扫描的报告内容，与 §5「默认扫描逐字节不变」冲突，且它与本轮目标无关。留作下一轮的独立条目。

### 6.5 mini-case 套件

**617 条测试 / 0 失败**（615 个用例：576 as-expected + 32 known-gaps + 7 known-FP）。

mini-case 套件是**一个类**：`io.github.maijunsec.fathom.dfa.minicases.MiniCaseSuiteTest`（参数化 ⇒ 617 条测试）。它也被 §6.4 的 `fathom-dfa` 模块套件选中，所以那 2047 条里就含着它；单独跑它是为了在分析侧改动后第一时间看到「哪一条用例红了」，而不是等到整模块跑完。

## 7. 遗留与下一步

1. **检查器 id 与注册表名字对不上**（既有问题，两侧都红）：`NullPointerDereferenceNarrow` 这类 camelCase 的检查器 id 匹配不到 UPPER_SNAKE 的规则名，发现因此拿不到 UUID。修法是把名字匹配改成「去下划线后比较」，但它会改默认报告 ⇒ 单独一轮。
2. **MISRA 的 AST 侧仍不可达**：`MisraCpp2023StyleRuleSet` 在 `fathom-style` 里，同样没有接进扫描入口。本轮只做了数据流侧。
3. **归属的 CWE 通路仍是多对一**：一条 CWE 被多条规则声明时，遗留 token 路径要靠 `primaryCwe` + UUID 兜底排序。活跃集合限制解决的是「挑到没跑的规则」，不是「挑到更合适的那条」。
4. **锁顺序未做**：`LockLeakChecker` 只管锁的收支不平衡（LOCK-IMBALANCE），锁顺序（deadlock）仍无实现。

## 8. AGENTS.md 新增经验

本轮新增 9 条（见 AGENTS.md「Locating a gap」段末）：

- 规则不能实例化 ⇒ 不能被选中 ⇒ 不能被度量；
- 同一规则的两条构造路径必须给出同一个身份；
- 「默认关」与「不能被打开」是两回事；
- 没跑的规则不能是找到缺陷的那条规则；
- 报告广告的是跑过的规则，不是注册表里的规则；
- 注册表名字与检查器 id 必须对得上（下划线位置）；
- profile 必须幂等；
- 整目录扫描不是稳定量具，逐文件才是；
- （原有）javadoc `{@link}` 不是证据。

## 9. 变更清单

### 新增

| 文件 | 作用 |
|---|---|
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/misra/MisraRuleIdentity.java` | 一条规则的身份（从配置读） |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/misra/MisraPreconditionChecker.java` | 前置条件规则（无参构造） |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/misra/MisraUndefinedBehaviourChecker.java` | 未定义行为规则（无参构造） |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/misra/MisraFlowRuleWiringTest.java` | 行为闸门（旧侧可编译、旧侧红） |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/misra/MisraFlowRuleRegistryTest.java` | 注册表侧闸门（用本轮新增 API） |
| `fathom-main/src/test/java/io/github/maijunsec/fathom/scan/MisraStandardCliTest.java` | CLI 闸门（旧侧可编译、旧侧红） |
| `fathom-main/src/test/java/io/github/maijunsec/fathom/scan/ProbeR307MisraStandard.java` | 端到端探针 |

### 改动

| 文件 | 改了什么 |
|---|---|
| `fathom-dfa/.../misra/MisraCpp2023FlowRules.java` | 构造走 identity；`classFor` / `ruleDefs` / `uuidFor` / `replacedCheckerIds`；profile 幂等 |
| `fathom-dfa/.../misra/MisraFlowRuleConfig.java` | 4 个规则键常量 |
| `fathom-dfa/.../misra/MisraObjectLifetimeChecker.java` | 无参构造 + identity 构造 |
| `fathom-dfa/.../misra/MisraObjectValueReadChecker.java` | 无参构造 + identity 构造 |
| `fathom-dfa/.../rule/RuleRegistry.java` | 4 个固定 UUID |
| `fathom-main/.../scan/ScanConfig.java` | `standards`；注册表合并 MISRA 条目（默认关）；YAML `standards:` |
| `fathom-main/.../scan/ScanMain.java` | `--standard` |
| `fathom-main/.../scan/ScanRunner.java` | `applyStandards` / `activeRuleIds`；显式选中即生效；emitter 只注册活跃规则；归属只认活跃规则；日志规则数 |
| `AGENTS.md` | 9 条新经验 |
| `fathom-dfa/docs/vendor-gap/VENDOR-GAP-ANALYSIS-2026-07-27.md` | 文档刷新（R129 → R306 口径） |
