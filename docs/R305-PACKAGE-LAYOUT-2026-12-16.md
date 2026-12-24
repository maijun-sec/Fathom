# R305 — dfa 模块的包结构重整

> 日期：2026-12-16
> 上一轮：R304（`df0e0e4`，规则命名与 CWE 映射）
> 性质：**结构调整**，不改任何判定逻辑

## 1. 用户诉求

R304 之后用户提出三条诉求，本轮处理第 2 条：

1. 规则命名规范化 —— **R304 已完成**
2. `dfa` 的 `checkers` 包几十条规则细分；`analyze` 与 `analyze/dataflow` 的关系理清 —— **本轮**
3. `dfa` 里的 MISRA 文件"啥都不是" —— **R306 待办**

第 2 条有两半：**细分**（`checkers` 下面 55 个文件平铺，规则、辅助类、注册表混在一起）与**理清关系**（`analyze`（48 个文件）和 `analyze/dataflow`（26 个文件）之间的依赖方向说不清）。

## 2. 调查：先量清事实

### 2.1 全仓依赖普查

脚本 `tmp/r305/census2.py` 对仓库内全部 Java 文件做**按 import 精确统计**（含通配符 import 与内联全限定名）。

> **口径一**：不能按类名统计。两个包各有一个 `BufferSizeSummary`（`checkers` 与 `analyze.dataflow`），按类名会把两个分析混成一个。
> **口径二**：`import a.b.*` 覆盖 `a.b` 的全部类型，不覆盖 `a.b.c`；内联全限定名（`io.github.maijunsec.fathom.dfa.analyze.MixedEnumsChecker.class`）也不是 import。三种都要算。

结果（主源码）：

| 包 | 顶层类型 | 被主代码引用 | 仅被测试引用 | 无引用 |
|---|---|---|---|---|
| `io.github.maijunsec.fathom.dfa.checkers` | 55 | 54 | 0 | 1 |
| `io.github.maijunsec.fathom.dfa.analyze` | 48 | 43 | 3 | 2 |
| `io.github.maijunsec.fathom.dfa.analyze.dataflow` | 26 | 23 | 3 | 0 |

### 2.2 纠正 R303 文档里的一句话

R303 的文档里写过「R460 框架未被生产检查器使用」。**这句话不准确。**

`analyze.dataflow` 里被**生产检查器**实际使用的有 10 个：

| 类 | 使用者 |
|---|---|
| `BufferSizeComputer` / `BufferSizeSummary` | `OobShadowChecker`、`OobProductionChecker` |
| `ConstValue` / `DataFlowEngine` / `R460ConstOverflowTransfer` | `IntegerOverflowProductionChecker` |
| `PathConditionTaintTransfer` | `TaintPathSensitiveChecker` |
| `TaintCrossFunctionAnalyzer` | 三个 taint 检查器 |
| `TaintFlowTransfer` / `TaintShadowComparator` | `TaintShadowChecker`、`TaintProductionChecker` |
| `TaintSourceScanner` / `TaintValue` | 三个 taint 检查器 |

真正只带 `R460` 前缀、且**生产代码里没有任何使用者**的只有 5 个：
`R460IntegerOverflowShadowChecker`（已被 `IntegerOverflowProductionChecker` 取代）、`R460PointsToCrossFunctionAnalyzer` / `R460PointsToSummaryComputer` / `R460PointsToTransfer`（已被 `analyze.PointsToEngine` + `solver.FieldSensitivePointsTo` 取代）、`SummaryApplicator`（从未接线）。

### 2.3 依赖方向是**反的** —— 这是「理不清」的根因

`analyze` 里的框架类反过来依赖 `checkers`：

- `analyze.HeapModel`、`analyze.PointsToEngine`、`analyze.TaintChecker` → `checkers.SinkFamilyRegistry`
- `analyze.NullPlaces` → `checkers.SafeVarAnalysis`
- `analyze.dataflow.TaintSourceScanner` → `checkers.SinkFamilyRegistry`

⇒ **框架层在依赖规则层**。读者无法用包名判断谁在上层。

### 2.4 规则实现混在框架包里

`analyze` 里住着 5 个**规则实现**：`TaintChecker`、`TaintedChecker`、`TaintedScalarChecker`、`MixedEnumsChecker`、`BadEqChecker`。

### 2.5 同名不同包

`checkers.BufferSizeSummary`（包私有，扁平 map）与 `analyze.dataflow.BufferSizeSummary`（public，`Size` 记录）**同名**。

`OobProductionChecker` / `OobShadowChecker` 显式 `import io.github.maijunsec.fathom.dfa.analyze.dataflow.BufferSizeSummary;`，而它们本来就在 `io.github.maijunsec.fathom.dfa.checkers` 包里 —— **import 遮蔽了同包的类**。读者看到 `BufferSizeSummary` 两个字，无法判断说的是哪一个。

### 2.6 死代码

| 类 | 状态 |
|---|---|
| `checkers.DebugFieldDeref` | 一个带 `main()` 的一次性 TAC dump 工具，全仓零引用 |
| `analyze.GlobalSsaNumbering` | R6.M1 的跨 TU SSA 编号方案，零引用；跨 TU 对象身份已由 `GlobalVarScopes`（R296）解决 |

## 3. 目标结构

### 3.1 分层

```
io.github.maijunsec.fathom.dfa.analyze                  框架 SPI + 共享词汇 + 原语
io.github.maijunsec.fathom.dfa.analyze.pointer          指向 / 堆 / null / 地方
io.github.maijunsec.fathom.dfa.analyze.constant         常量传播
io.github.maijunsec.fathom.dfa.analyze.dataflow         通用跨过程数据流框架
io.github.maijunsec.fathom.dfa.checkers                 注册表入口
io.github.maijunsec.fathom.dfa.checkers.memory          内存安全与对象生命周期
io.github.maijunsec.fathom.dfa.checkers.integer         整数运算
io.github.maijunsec.fathom.dfa.checkers.taint           污点
io.github.maijunsec.fathom.dfa.checkers.resource        资源生命周期与错误处理
io.github.maijunsec.fathom.dfa.checkers.quality         代码质量与正确性
io.github.maijunsec.fathom.dfa.checkers.crypto          密码学与密钥
io.github.maijunsec.fathom.dfa.checkers.platform        平台 API 陷阱
```

依赖方向（箭头 = 依赖）：

```
   checkers.*          规则：用引擎，也用底座
        │
        │ 依赖
        ↓
  analyze.dataflow     领域无关的跨过程引擎
        │
        │ 依赖
        ↓
     analyze           框架 SPI、共享词汇、原语
        │
        ├── analyze.pointer     指向 / 堆 / null / 地方
        └── analyze.constant    常量传播
```

**`analyze` 与 `analyze.dataflow` 不再依赖 `checkers`** —— 这是本轮最实质的变化，由脚本 `tmp/r305/verify_layers.py` 机械验证。

### 3.2 `analyze` 与 `analyze/dataflow` 是什么关系

`analyze.dataflow` 是**领域无关的跨过程数据流框架**，由三件套定义：

- **格**：`DataFlowLattice` 及其实现
- **转移函数**：`TransferFunction` / `RefinedTransfer`
- **函数摘要**：`FunctionSummary` / `SummaryComputer` / `SummaryApplicator`

`DataFlowEngine` 跑函数内定点，`TaintCrossFunctionAnalyzer` 驱动函数间。

每个领域用**自己的格与转移函数**实例化它：

| 领域 | 格 | 转移 |
|---|---|---|
| 常量 | `ConstValue` | `ConstTransfer` / `ConstOverflowTransfer` |
| 污点 | `TaintValue` | `TaintFlowTransfer` / `PathConditionTaintTransfer` |
| 指向 | `PointsToSet` | `PointsToTransfer` |
| 缓冲区大小 | `dataflow.BufferSizeSummary` | `BufferSizeComputer` |

⇒ **`analyze` 是底座，`analyze.dataflow` 是建在底座上的一层通用引擎，`checkers.*` 是同时用两层的规则。**

### 3.3 共享设施上移

下列类原先在 `checkers`（框架依赖规则层），本轮移到 `analyze`：

| 类 | 理由 |
|---|---|
| `SinkFamilyRegistry` | 规则无关的函数名白/黑名单，被框架（`HeapModel`、`PointsToEngine`）和数据流框架（`TaintSourceScanner`）共用 |
| `SafeVarAnalysis` | 逐函数状态摘要，被 `analyze.pointer.NullPlaces` 用 |
| `CommonKinds` | `FactKind` 单例集合，属框架词汇 |
| `CalleeTargets` | 间接调用解析，与 `analyze.MemberCalls` 同类 |
| `NullSourceDetector` | 「这个操作数是 null 吗」的共享判定 |

另有两个助手原本是 `TaintChecker` 的**包私有静态方法**，却被框架调用（`analyze.ParameterWriteSizes` 调 `calleeOperandName`，`analyze.constant.CrossFunctionConstantPropagation` 调 `resolveFunctionPointer`）。搬 `TaintChecker` 会让框架反过来依赖规则，所以这两个助手按「读者已有」的规矩提到 `analyze.CalleeTargets`：

- `CalleeTargets.sinkOperandName(TacOperand)` —— **方法体逐字取自 HEAD 的 `TaintChecker.calleeOperandName`**（HEAD 里叫 `calleeOperandName`，因为它读的是「被调用者操作数」，搬到 `CalleeTargets` 后与该类的其它方法对齐）
- `CalleeTargets.resolveFunctionPointer(TacFunction, TacVar)` —— 同上

`TaintChecker` 保留**原名**的一行委托（`calleeOperandName` → `CalleeTargets.sinkOperandName`），它三十来处调用点一行未改。逐字性由 `tmp/r305/verify_verbatim.py` 机械核验（§6.3）。

## 4. 改动清单

### 4.1 换包（74 个类）与原地改名（4 个类）

**换包 74 个类**：

| 从 | 到 | 数量 |
|---|---|---|
| `checkers` | `checkers.memory` | 24 |
| `checkers` | `checkers.quality` | 9 |
| `checkers` | `checkers.taint` | 4 |
| `checkers` | `checkers.integer` | 5 |
| `checkers` | `checkers.resource` | 2 |
| `checkers` | `checkers.crypto` | 2 |
| `checkers` | `checkers.platform` | 2 |
| `analyze` | `checkers.taint` | 5（含 `TaintChecker` 等 3 个规则 + `ParamWriteTaintCauses` + `ReturnTaintCauses`） |
| `analyze` | `checkers.quality` | 2（`BadEqChecker`、`MixedEnumsChecker`） |
| `checkers` | `analyze` | 5（共享设施） |
| `analyze` | `analyze.pointer` | 8 |
| `analyze` | `analyze.constant` | 5 |
| `analyze.dataflow` | `checkers.integer` | 1 |

**原地改名 4 个类**（包不变，只去轮次号）：`R460ConstOverflowTransfer`、`R460PointsToCrossFunctionAnalyzer`、`R460PointsToSummaryComputer`、`R460PointsToTransfer` —— 全在 `analyze.dataflow`。

合计动过 **78 个类**（74 换包 + 4 原地改名；其中 2 个既换包又改名）。

落地后的各包规模（不含 `package-info.java`）：

| 包 | 类数 |
|---|---|
| `analyze` | 32 |
| `analyze.pointer` | 8 |
| `analyze.constant` | 5 |
| `analyze.dataflow` | 25 |
| `checkers` | 1 |
| `checkers.memory` | 24 |
| `checkers.integer` | 6 |
| `checkers.taint` | 9 |
| `checkers.quality` | 11 |
| `checkers.crypto` | 2 |
| `checkers.platform` | 2 |
| `checkers.resource` | 2 |

### 4.2 改名

| 旧 | 新 | 理由 |
|---|---|---|
| `checkers.BufferSizeSummary` | `checkers.memory.BufferSizeResolver` | 与 `analyze.dataflow.BufferSizeSummary` 同名，必须消歧 |
| `analyze.dataflow.R460ConstOverflowTransfer` | `ConstOverflowTransfer` | 去轮次号 |
| `analyze.dataflow.R460IntegerOverflowShadowChecker` | `checkers.integer.IntegerOverflowShadowChecker` | 去轮次号，且它是**规则**不是框架 |
| `analyze.dataflow.R460PointsToCrossFunctionAnalyzer` | `PointsToCrossFunctionAnalyzer` | 去轮次号 |
| `analyze.dataflow.R460PointsToSummaryComputer` | `PointsToSummaryComputer` | 去轮次号 |
| `analyze.dataflow.R460PointsToTransfer` | `PointsToTransfer` | 去轮次号 |

与 R304 的口径一致：**类名不带轮次号**；shadow/production 两份实现**保留两份**。

### 4.3 删除

- `checkers/DebugFieldDeref.java`
- `analyze/GlobalSsaNumbering.java`

### 4.4 可见性

| 类 | 变化 | 原因 |
|---|---|---|
| `analyze.ParameterTargets` + 7 个成员 | 包私有 → public | 用户 `ParamWriteTaintCauses` 搬到了 `checkers.taint` |
| `analyze.ReverseTaintWalker.findAssignSource` / `calleeName` / `calleeWritesTaintedThrough` | 包私有 → public | 用户 `checkers.taint.TaintChecker` |
| `checkers.taint.TaintChecker.resetStaticSummaries` | 包私有 → public | 测试从别的包调用 |
| `checkers.taint.TaintedScalarChecker.RULE_ID` | 包私有 → public | 同上 |

`checkers.memory.BufferSizeResolver` 与 `checkers.memory.StringBoundTracker` **仍是包私有** —— 需要它们的 5 个测试**随包移动**到 `checkers.memory`。

### 4.5 测试随包移动（35 个）

| 目标测试包 | 数量 | 构成 |
|---|---|---|
| `checkers.memory` | 18 | 13 个原本住在 `checkers` 的规则测试 + 5 个需要包私有成员的测试 |
| `checkers.taint` | 9 | 6 个原本住在 `analyze` 的污点测试 + 3 个原本住在 `checkers` 的规则测试 |
| `checkers.quality` | 3 | 2 个规则测试 + 1 个索引测试 |
| `checkers.integer` | 3 | 2 个 Z3 缓存测试 + 1 个规则测试 |
| `checkers.platform` | 1 | 规则测试 |
| `checkers.resource` | 1 | 规则测试 |

需要 `checkers.memory` 包私有成员的 5 个测试：`Cwe193R41DebugTest`、`R363BufferSizeSummaryGepTest`、`R453Cwe122CppDestSizeRegressionTest`、`R615Cwe121StructBoundTest`、`R617AddressCellTest`。

### 4.6 `package-info.java`（12 个）

每个新包一个 `package-info.java`，写清这个包负责什么、依赖谁。Java 里解释包职责的标准位置就是它。

## 5. 工具与过程

移动由 `tmp/r305/move.py` 完成，规则写在 `tmp/r305/plan.py`（一张 old FQCN → new FQCN 的表）。脚本做的四件事：

1. **改名**：只在一个引用**确实绑定到**被改名类的地方改。绑定按 javac 的顺序解：单类型 import > 同包 > 通配符 import。
2. **改 import**：显式 import、通配符 import 的覆盖范围、内联全限定名（含字符串字面量里的那种）。
3. **补 import**：文件搬了包、或者类搬了包 ⇒ 按简单名引用就断了 ⇒ 补上。
4. **可见性**：`tmp/r305/post_fix.py`（精确声明文本替换，断言替换次数为 1）、`tmp/r305/post_fix2.py`（共享助手上提）。

脚本还会报告**跨包使用包私有类**的情况 —— 每一处都必须是「跟着一起搬」或「提升为 public」，没有第三种。

### 5.1 验证脚本

本轮不靠「看一遍觉得对」，而是把三条关键声明写成脚本，让它们**可重跑、可证伪**：

| 脚本 | 验的是什么 |
|---|---|
| `tmp/r305/verify_layers.py` | `analyze` / `analyze.dataflow` 不再依赖 `checkers` |
| `tmp/r305/verify_verbatim.py` | 上提的两个助手**方法体**与 HEAD 逐字一致，调用侧是一行委托 |
| `tmp/r305/verify_classnames.py` | 全仓 48 个字符串类名在快照里都能解析（漏一个就是规则静默不接线） |
| `tmp/r305/precommit_check.py` | BOM / U+FFFD / 文件内混行尾 / CJK / 厂商名 |

### 5.2 踩过的坑

- **import 正则的尾部不能带 `\s*$`** —— 它会把 import 块后面的空行一起吞掉，一轮就改了 1295 个文件。正确形状是 `^import\s+(static\s+)?([\w.]+)\s*;([ \t\r]*)$`，替换时保留第 3 组。
- **改可见性不要用正则匹配声明** —— `return of(fn, addr, params, 0);` 会被当成声明（生成 `public return of(...)`），而且原修饰符会叠成 `public private static`。用精确声明文本，断言替换次数为 1。
- **名字表要按模块建** —— `fathom-style` 有自己的 `UseAfterFreeChecker` / `DangerousFunctionChecker` / `MemoryLeakChecker` / `DoubleFreeChecker`，`fathom-dfa` 看不见它们；一张全仓表会把「本模块不存在的歧义」当真，于是 import 改漏、编译不过。
- **搬包的脚本要会重置** —— `git reset --hard HEAD` 会把**已跟踪文件**的未提交改动一起还原：本轮的 `AGENTS.md` 经验就是这样被冲掉的，只能重写。未跟踪文件不受影响。
- **PowerShell 的 `>` 会写 UTF-16** —— `git show HEAD:file > out.java` 出来的是 UTF-16，读都读不了。要从 git 取内容就让 Python 调 `git show`。

## 6. 测量

本轮是**纯结构调整**：不改任何判定逻辑。所以测量的口径是「结果必须逐字节相同」，不是「数字变好」。

### 6.1 口径

| 项 | 值 |
|---|---|
| 旧侧 | `tmp/r304/cp_new_c` —— HEAD `df0e0e4` 的 class 快照 |
| 新侧 | `tmp/r305/cp_new` —— 工作树的 class 快照 |
| 两侧共用 | 同一份非引擎类（同一套驱动、同一份资源） |
| 编译 | `mvn -o -pl fathom-dfa,fathom-main -am -DskipTests test-compile` ⇒ BUILD SUCCESS（exit 0）；全仓 `mvn -o -DskipTests test-compile`（9 个模块）⇒ BUILD SUCCESS（exit 0） |

跑批一律从**快照目录**读 class，不碰 `target/` —— 同工作树的另一会话在并发构建，`mvn clean` 会把对方正在写的目录删掉。

### 6.2 分层目标（机械验证）

`tmp/r305/verify_layers.py` 扫全仓 import 与内联全限定名：

```
files per layer: analyze=48, checkers=66, dataflow=26, other=42
OK: analyze and analyze.dataflow do not depend on checkers
```

### 6.3 助手上提的逐字性（机械验证）

`tmp/r305/verify_verbatim.py` 把 `analyze.CalleeTargets` 的两个方法体与 HEAD 的 `analyze.TaintChecker` 对比（剥掉注释与空白，只比大括号里的代码）：

```
OK   sinkOperandName (HEAD calleeOperandName): body verbatim from HEAD (554 chars)
OK   sinkOperandName: TaintChecker.calleeOperandName delegates to CalleeTargets.sinkOperandName with one line
OK   resolveFunctionPointer (HEAD resolveFunctionPointer): body verbatim from HEAD (820 chars)
OK   resolveFunctionPointer: TaintChecker.resolveFunctionPointer delegates to CalleeTargets.resolveFunctionPointer with one line
```

### 6.4 字符串里的类名（机械验证）

规则注册表用**字符串**写死 checker 的类名（`RuleRegistry.withBuiltinDefaults()`）。搬包漏掉一个字符串 ⇒ 规则在运行期找不到类 ⇒ **静默不接线**，编译与单测都不会报。

`tmp/r305/verify_classnames.py` 扫全仓的 `io.github.maijunsec.fathom.dfa.*` 字符串字面量，逐个对快照里的 class 文件：

```
distinct io.github.maijunsec.fathom.dfa.* string literals: 51
  class names that resolve : 48
  package prefixes / keys   : 3  io.github.maijunsec.fathom.dfa.checkers, io.github.maijunsec.fathom.dfa.checkers.juliet., io.github.maijunsec.fathom.dfa.strictMode
OK: every class name spelled out as a string exists in the snapshot
```

另核：其它模块（`fathom-main` / `fathom-agent` / `fathom-reporter` / `fathom-style` / `fathom-rules` / `fathom-tac` / `fathom-parser` / `fathom-clang`）引用的 `dfa` 类只有 7 个 —— `analyze.AnalysisEngine`、`analyze.Checker`、`analyze.CheckerContext`、`analyze.CheckerRegistry`、`analyze.DfaChecker`、`analyze.SuspiciousPath`、`checkers.DefaultCheckerRegistry` —— **全都没换包**，所以跨模块不受影响。

### 6.5 mini-case 套件

| | 结果 |
|---|---|
| 新侧 | **617 tests / 0 failures / 0 skipped**（615 例：576 as-expected / 32 known-gaps / 7 known-false-positives） |
| 基线 | 与 R304 逐位相同 |

### 6.6 模块测试

新侧 **2025 tests / 0 failures / 0 errors / 3 skipped**（274 个测试类）—— 与 R303 / R304 的基线逐位相同。

（Juliet 语料 driver 不计入模块测试：它们是语料测量，不是模块单测。另有 2 个测试源文件是 HEAD 就有的**空占位**（`R373JulietCwe126LoopDumpTest`、`R448Cwe190Fscanf44ResolvePtrTest`），里面没有类，编译不出 class，所以不参与运行 —— 与本轮无关。）

### 6.7 语料 A/B（四个家族）

只跑**原理上会动的家族**：`checkers` 整包换结构、`analyze` 整包换结构，规则实现全在其中，所以任何家族都可能动 —— 于是四个家族各取 40 个文件（stride 41）做两侧对比。

| 家族 | 结果 |
|---|---|
| CWE-415 Double Free | **2493 行 IDENTICAL** |
| CWE-190 Integer Overflow | **2579 行 IDENTICAL** |
| CWE-476 NULL Pointer Dereference | **146 行 IDENTICAL** |
| CWE-78 OS Command Injection | **998 行 IDENTICAL** |

### 6.8 跨家族抽样

每家族 25 个文件，覆盖全部家族：

| | 行数 | SHA-256 |
|---|---|---|
| 旧侧 | 8721 | `32DC02ADEBD8B043679EB098AE23DC823D5CD4EA4D8705FCB861D1974C92A7F5` |
| 新侧 | 8721 | `32DC02ADEBD8B043679EB098AE23DC823D5CD4EA4D8705FCB861D1974C92A7F5` |

逐字节相同。

### 6.9 提交前检查

`tmp/r305/precommit_check.py`：249 个改动 Java 文件 —— `bom=0 fffd=0 mixed=0 cjk=0 vendor=0`，**clean**。12 个新增的 `package-info.java` 与本文档另行单查：无 BOM、无 U+FFFD、文件内行尾一致。

### 6.10 没跑的

- **没有跑全量 Juliet 语料**（按用户协议：不跑大测试用例）。
- **没有测性能**。本轮只动包结构，理论上包名只影响类加载一次的成本；改动幅度远低于本机计时方法的噪声底线（±6%），测了也只是噪声，所以不测、不报数字。

## 7. 结论

1. **「说不清关系」的根因是依赖方向反了**，不是文件多。`analyze` 反过来依赖 `checkers`，读者无法判断谁在上层。修好方向之后，三个包的关系一句话说得清：`analyze` 是底座，`analyze.dataflow` 是建在底座上的通用跨过程引擎，`checkers.*` 是同时用两层的规则。
2. **规则实现的归属按能力域分，不按「一个大包 + 几个小包」分**。`checkers` 从 55 个平铺类型变成 7 个能力域子包，包根只剩注册表。
3. **框架需要的共享设施必须住在框架里**。sink 名单、callee 解析、null 源判定、fact 单例、逐函数状态摘要从 `checkers` 上移到 `analyze`；两个被框架调用的 `TaintChecker` 私有助手上移到 `analyze.CalleeTargets`，方法体**逐字取自 HEAD**，调用侧保留一行委托。
4. **同名不同包是必踩的坑**。`checkers.BufferSizeSummary` 与 `analyze.dataflow.BufferSizeSummary` 同名，且一个显式 import 遮蔽了同包的那个 —— 改名消歧（`BufferSizeResolver`）比加 import 更可靠。
5. **改名与换包要一起做**：类名去掉轮次号（与 R304 口径一致），shadow / production 两份实现保留两份。
6. **本轮没有任何一条判定逻辑变化**：四个家族语料逐字节相同，跨家族抽样逐字节相同，mini-case 套件与模块测试与基线逐位相同。

