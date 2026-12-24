# R268：按 Plumb 实现对齐 Fathom 的分析引擎（移植地图与计划）

- 日期：2026-12-09
- 触发：用户指令 —— 「Fathom 在实现时，因为 Fathom 只支持 C/C++，Plumb 支持其他语言，因此 Fathom 在实现时，除了 TAC 和相关的规则，其他的所有模块均需要尽可能参考 Plumb 的实现，代码拷贝过来即可；检查能力上，涉及数据流分析、污点分析、全局 CallGraph 构建、TAC 存储、指向分析、域敏感分析等，均可以参考 Plumb 实现，尽可能参考 Plumb 实现。」

---

## 1. 约定

**参照实现**：Plumb，与 Fathom 同级目录（`../Plumb`），Java 多语言程序分析引擎，作者自有项目。

**保留在 Fathom 自己的部分**（不拷贝）：

| 保留项 | 位置 | 理由 |
|---|---|---|
| TAC IR 与下降 | `fathom-tac` | 指令集是 clang 风格的，与 Plumb 的字节码 TAC 不同构 |
| CWE / MISRA 规则定义与 checker 前端 | `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers`、`fathom-rules` | 规则内容是 C/C++ 的 |

**其余模块一律以 Plumb 为准**：新写一个分析模块之前，先在 Plumb 里找对应实现，读它，然后拷过来，只在 TAC 边界上做替换。Java 特有的东西（反射、字节码库、框架注解、javac AST）在 C/C++ 里没有对应概念，**丢弃而不是翻译**。

**落库约定**：每个移植过来的类，头注释写明来源文件；本轮文档记录移植了什么、丢了什么、为什么。

---

## 2. 模块地图

| Plumb 模块 | 规模 | Fathom 对应 | 判定 |
|---|---|---|---|
| `plumb-dfa/.../taint/` | 38 类 / 23,341 行 | `analyze/` + `analyze/dataflow/` + `rule/TaintRuleChecker` | 逐类判定，见 §4 |
| `plumb-dfa/.../trace/` | 1 类 / 213 行 | 无 | SKIP（Fathom 无 v2 trace 节点模型；finding 本身已有） |
| `plumb-dfa/.../types/` | 3 类 / 552 行 | 无 | COPY-WITH-PORT |
| `plumb-dfa/.../summary/` | 17 类 / 约 5,400 行 | `context/` + `analyze/dataflow/` | 逐类判定，见 §4 |
| `plumb-dfa/.../solver/` | 9 类 / 约 2,500 行 | `solver/` | 逐类判定，见 §4 |
| `plumb-dfa/.../points/` | `PointsToSolver` 1,330+ 行等 | `analyze/PointsToEngine`、`analyze/HeapModel`、`analyze/AbstractLoc` | 重大缺口，见 §5 |
| `plumb-dfa/.../cg/` | 全局 callgraph / CHA / RTA / VTA / 1-CFA / 2-CFA | `cg/` + `context/ContextSensitiveCallGraph` | 策略层与缓存层缺口，见 §5 |
| `plumb-tac/.../io/` | `IrSerializer`、`SqliteTacStore`、`SourcePathMapper` | `store/` | 版本化 IR 格式缺口，见 §5 |

---

## 3. 替换表

### 3.0 先说清楚「拷贝」能拷贝到什么程度

**两个 TAC 的形状不同，这不是命名差异，是结构差异：**

| | Plumb | Fathom |
|---|---|---|
| 指令表示 | 一个 `TacInstruction` 类 + `Kind` 枚举 | sealed interface + 35 个 record |
| 指令种类 | `MOVE` / `BINOP` / `CALL` / `NEWARRAY` / `ARRAYLOAD` / `FIELDLOAD` / `BRANCH` / `JUMP` / `RETURN` | `Assign` / `BinaryOp` / `UnaryOp` / `Cast` / `Load` / `Store` / `GetElementPtr` / `MemberLoad` / `MemberStore` / `ArrayLoad` / `ArrayStore` / `Call` / `Invoke` / `Alloca` / `Alloc` / `Free` / `VAStart` / `VAArg` / `VAEnd` / `VariadicCall` / `Atomic*` / `Fence` / `Phi` / `LoopPhi` / `Switch` / `Branch` / `Goto` / `Return` / … |
| 指令字段 | `dest` / `lhs1` / `lhs2` / `fieldName` / `calleeSig` | 每个 record 自己的字段（`target` / `op` / `left` / `right` / `base` / `index` …） |
| CFG | 有 `TacCfg` / `TacBasicBlock`，但**守卫跟踪是按线性 IR 的栈模型做的** | CFG 是主线（基本块 + 前驱边） |

⇒ **两类模块的可移植性不同**：

1. **不碰 TAC 的模块 —— 「拷贝过来即可」成立**：`StructuralImply`、`FreeConstantSolver`、`LocalSolverBridge`、`GuardStore`、`CharsetRestriction`、`ValueAliasTracker`、`SummaryKey`、`SideEffect`、`FieldOp`、`CallSiteBinding`、`CopyEquivalence`、`ReturnsItsArgument`、`IrSerializer` 等。这类占 Plumb 分析层代码的相当一部分，且零风险。
2. **要遍历 TAC 指令的模块 —— 拷贝的是知识，不是文件**：指令分派要按 Fathom 的 record 重写，语义相近但不等价的指令要显式对齐：

   | Plumb | Fathom | 注意 |
   |---|---|---|
   | `MOVE` | `Assign` | 直接对应 |
   | `BINOP` | `BinaryOp` | 直接对应 |
   | `BRANCH t LABEL` | `Branch(cond, trueLabel, falseLabel)` | Plumb 的假边是「下一条」，Fathom 显式给 |
   | `JUMP LABEL` | `Goto(target)` | 直接对应 |
   | `ARRAYLOAD` | `ArrayLoad` | 直接对应 |
   | `FIELDLOAD` | `MemberLoad` | **不等价**：Plumb 用它取「静态 final 常量」，Fathom 的 `MemberLoad` 是实例字段读 |
   | `NEWARRAY` | `Alloca` | **不等价**：分配语义与数组长度都不同 |

3. **算法层面也要改的**：`GuardTracker` 的核心是「线性 IR 上 `BRANCH` 压栈 / `JUMP` 出栈」的**活动守卫栈**。Fathom 的 TAC 是 CFG，同一个块可能有多条前驱 ⇒ 栈模型不能直接搬，要改成「按块计算活动守卫集合」的 CFG 不动点。**算法要重写，只有结论（哪些守卫能证明什么）可以照搬。**

这一条会影响排期：原以为「1,900 行、只有 2 处耦合」的 `GuardTracker`，实际耦合是「指令分派 + 活动守卫模型」两处，都要动。

### 3.1 类型替换表

移植时每个 Plumb 类型对应到哪个 Fathom 类型：

| Plumb | Fathom | 说明 |
|---|---|---|
| `org.plumb.tac.ir.TacOperand.TacVar` | `io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar` | 仅改名 |
| `org.plumb.tac.ir.TacOperand.Const` | `io.github.maijunsec.fathom.tac.ir.TacOperand.TacConst` | **嵌套类型改名** |
| `org.plumb.tac.ir.TacType` | `io.github.maijunsec.fathom.tac.ir.TacType` | **结构不同**：Plumb 有 `Kind` 枚举 + `className()`；Fathom 是 sealed record（`Primitive`/`Pointer`/`Struct`/`Array`/`Enum`），**没有 `Kind`** |
| `org.plumb.tac.ir.TacInstruction` | `io.github.maijunsec.fathom.tac.ir.TacInstruction` | 同名；Fathom 是 sealed record（`Call`/`BinaryOp`/`Branch`/`Goto`/`Return`/`Assign`/`Cast`/`Load`） |
| `org.plumb.tac.ir.TacAccessPath` | `io.github.maijunsec.fathom.dfa.context.AccessPath` | **能力不同**：Fathom 只有 root + 字段名列表，没有数组下标 / map key 选择子，也没有前缀覆盖语义 |
| `org.plumb.tac.ir.SourceLanguage` | `io.github.maijunsec.fathom.tac.ir.SourceLanguage` | Fathom 只有 `C` / `CPP` |
| `org.plumb.tac.ir.BinaryOperator` | `io.github.maijunsec.fathom.tac.ir.BinaryOperator` | 仅改名 |
| `org.plumb.tac.ir.TacFunction.params()` | `TacFunction.parameters()` | 方法名不同 |
| `org.plumb.tac.ir.TacFunction.signature()` | `qualifiedName()` / `mangledName()` | 方法名不同 |
| `org.plumb.dfa.cg.FunctionSignature` | `io.github.maijunsec.fathom.dfa.store.GlobalFunctionId` | 无对应类型 |
| `org.plumb.dfa.engine.AnalysisContext` | `io.github.maijunsec.fathom.dfa.analyze.CheckerContext` + `context/AnalysisConfig` | Fathom 版薄得多：无 `FactBag`、无 `GuardStore`、无 `PointsToSolver` 槽位 |
| `org.plumb.dfa.summary.FunctionSummary` / `Operation` / `FieldOp` | `io.github.maijunsec.fathom.dfa.context.FunctionSummary` / `SummaryBuilder` | **形状不同**：Fathom 的是「形参 → 输出」布尔规则，不是 shape 模型 |
| `org.plumb.dfa.taint.TaintDomain` | `io.github.maijunsec.fathom.dfa.analyze.TaintChecker.TaintDomain` | 同名不同层 |
| `org.plumb.reporter.trace.*` / `FlowStep` | 无 | Fathom 的报告器没有流路径模型 |

**Plumb 的 fact 框架**（`Fact` / `FactKind` / `FactBag` / `FactKindRegistry` / `BuiltinFactKinds`）在 Fathom 里**没有对应的一组**：Fathom 有 `analyze/Fact`、`analyze/FactKind`，但形状不同（Plumb 的 `Fact` = kind + operand + value + origin；Fathom 的 = kind + 指令来源 + memoryOffset + ArgInfo + userData），`FactBag` 与 `FactKindRegistry` 不存在。移植 `SummaryApplier` / `SideEffectConsumer` 时要么补齐，要么改挂到 `CheckerContext` 上。

---

## 4. 逐类判定

### 4.1 可原样拷贝（零依赖）

| Plumb 类 | 行数 | 说明 |
|---|---|---|
| `solver/StructuralImply` | 137 | 守卫之间的廉价语法蕴含判断（只用正则，无外部类型） |
| `solver/GuardStore` | 147 | 跨 checker 的已证守卫仓库 |
| `solver/CachedZ3Bridge` | 154 | 求解结果 LRU 缓存 |
| `points/CopyEquivalence` | 小 | 指针事实：两个变量指向同一对象 |
| `points/ReturnsItsArgument` | 小 | 指针事实：函数原样返回其形参 |
| `taint/CharsetRestriction` | 139 | 污点值可含字符集合（纯 `Set`） |
| `taint/LiteralContext` | 74 | 字面量的引号上下文 |
| `taint/TemplateEscaping` | 87 | 模板是否全量转义 |
| `taint/NumericParsers` | 103 | 「该调用把参数转成数字」的判定（名字表要按 C/C++ 重列） |
| `taint/ValueAliasTracker` | 160 | 别名组（赋值即 kill） |
| `summary/SummaryKey` | 131 | 摘要项身份：签名 + 调用串上下文 |
| `summary/CallSiteBinding` | 135 | 调用点：被污染实参下标 → 形参下标 |
| `summary/SideEffect` | 161 | 副作用集合（写了哪些 this 字段 / 形参 / 静态字段） |
| `summary/FieldOp` | 132 | 字段写入记录 |

### 4.2 需要替换后拷贝

| Plumb 类 | 行数 | 替换点 | 价值 |
|---|---|---|---|
| `taint/GuardTracker` | 1,900 | **指令分派重写 + 活动守卫模型从栈改为 CFG 不动点**（见 §3.0）；`TacOperand.Const` → `TacConst`；`TacType.Kind.ARRAY/UNKNOWN` → Fathom 的 `TacType.Array` | **最高**：守卫跟踪（假边取反、析取分支、算术派生守卫、数组长度界、数值区间查询），Fathom 完全没有 |
| `taint/AccessPathTaintStore` | 249 | `TacAccessPath` → 扩展后的 `AccessPath`；`FlowStep` 无对应 | 访问路径污点存储 |
| `taint/FieldTaintTracker` | 588 | `FieldOp` → `context/FunctionSummary.Rule`；`FlowStep` 无对应 | 字段级污点 |
| `taint/ArrayTaintTracker` | 308 | `FlowStep` 无对应 | 数组元素级污点 |
| `taint/GuardConditionAnalysis` | 740 | 无外部依赖 | 守卫条件的 MUST 分析 |
| `taint/ValidationGuards` | 1,073 | 无外部依赖 | 校验守卫 → 字符集限制 |
| `taint/RegexGuardTracker` | 1,105 | 匹配器 API 名 → `std::regex` / PCRE | 正则守卫 |
| `taint/TruthinessGuards` | 517 | `AnalysisContext` → `CheckerContext` | 真值 / 非空证明 |
| `taint/EqualityAllowlistTracker` | 347 | 无 | 等值白名单证明 |
| `taint/TypeEnv` + `types/TypeSet` + `types/TypeCompatibility` + `types/CalleeReturnTypes` | 823 | `TacType.Kind` → Fathom `TacType` record；`CalleeKeyNormalizer` → `GlobalFunctionId` | 类型环境（变量可能持有的类型集合） |
| `taint/AccumulatorCatalog` | 438 | 目录内容换成 C/C++（`std::string::append`、`std::vector::push_back`…） | 接收者吸收污点实参 |
| `taint/TaintFact` | 150 | `TaintValue` 增加限制分量 | 污点事实带字符集限制 |
| `taint/TaintRule` / `TaintRuleRegistry` | 515 | `RuleDef.Severity` → Fathom 报告器 severity；`SourceLanguage` 收敛到 C/C++ | 每规则的污点域 + 多 CWE + 按语言启用 |
| `taint/SourceVariables` / `SourceFamilyMatcher` / `InputSourcePatterns` / `NumericTypeModel` / `NullabilityFacts` / `LiteralContextTracker` / `StorePathTracker` / `ContainerMemberTracker` / `ReceiverTypeTracker` / `FieldOpClassifier` | 约 2,000 | 名字表按 C/C++ 重列 | 源识别与类型判定 |
| `solver/LocalSolverBridge` | 494 | 无 | 谓词 DSL 的纯 Java 解析 + 求值 |
| `solver/FreeConstantSolver` | 566 | 输入是字符串 DSL，需适配器 | 自由整数常量的可满足性判定（无 Z3 也能判 UNSAT） |
| `solver/GuardPredicateTranslator` | 373 | `BinaryOperator` 换包名 | 守卫事实 → 谓词；守卫集矛盾检测 |
| `solver/TimeBoundedSolverBridge` | 213 | 需要一个桥接口 | 单次查询墙钟超时（超时返回 UNKNOWN，绝不返回 SAT/UNSAT） |
| `solver/PathCondition`（Plumb 版） | 189 | 桥接口 | 谓词列表式的路径条件（与 Fathom 的区间映射型 `PathCondition` 不同） |
| `summary/FunctionSummary`（Plumb 版） | 1,305 | `TacFunction` 换包名；`Operation.RangeSeed` → `analyze/PathCondition.Range` | shape 化的函数摘要 |
| `summary/FunctionSummaryCache`（Plumb 版） | 450 | `TuningConfig` / `SourceOrigin` 无对应 | **上下文相关的摘要缓存**（见 §5 第 2 条） |
| `summary/SummaryApplier` / `SideEffectConsumer` / `Operation` / `ReturnShape` / `ReturnDependency` / `SummaryKeyOwnership` / `MethodSummary` | 约 2,000 | fact 框架 → Fathom `CheckerContext` + `Fact`/`FactKind` | 跨函数摘要应用 |
| `taint/TaintedCheckerBase` | 10,428 | 引擎上下文 + fact 框架 + IR | **移植设计，不是搬文件**（Plumb 是每 checker 可变状态 + 引擎回调；Fathom 是格 + 传递函数驱动）—— 独立一轮做 |

### 4.3 不移植

| Plumb 类 | 原因 |
|---|---|
| `taint/FrameworkEntryPoints`、`taint/FrameworkFieldBindings` | Spring / JAX-RS / Micronaut 注解，C/C++ 无对应概念 |
| `taint/DeserializationFilterTracker` | `ObjectInputStream` / `ObjectInputFilter`，C/C++ 无对应概念 |
| `taint/R593Debug` | 调试开关 |
| `taint/PathSensitiveCheckerBase` | 依赖 Java 的 try/finally 区域；C/C++ TAC 无该结构（分配/释放部分可单独取） |
| `summary/MethodSummaryBuilder`、`MethodSummaryCache` | 依赖读 `.java` 源文件文本解析 `public static final` 的 `StaticFieldResolver` |
| `summary/CalleeSummaryKeys` | `Class :: method/arity` 别名格式 + 外层类层级，是 Java 命名概念 |
| `summary/StringOp` | 内容是 `java.lang.String` 的方法名集合 |
| `solver/Z3Bridge`、`SolverZ3Bridge`、`LocalSolverBridge` 的 DSL 形态 | 见 §4.4 |

### 4.4 求解器：不要整层替换

| 维度 | Plumb | Fathom |
|---|---|---|
| Z3 绑定 | 编译期 `com.microsoft.z3` 依赖（`tools.aqua:z3-turnkey`） | **纯反射**，Z3 jar 可缺席 |
| 输入 | 文本谓词 DSL + 绑定表 | TAC 指令 / 操作数 |
| 算术 | 无界整数 | 位向量，按位宽（32/64） |
| 主要用途 | 路径条件可满足性、守卫蕴含、跨 checker 守卫共享 | 整数上溢/下溢、越界下标、符号路径可行性 |
| 回退 | `LocalSolverBridge`（DSL 求值）+ `FreeConstantSolver`（可满足性判定） | `LocalSolver`（BV32 有界枚举，**永远给不出 UNSAT**） |
| 结果形态 | `enum Result {SAT, UNSAT, UNKNOWN}` | `CheckResult` / `SolverResult`，多一个 `UNAVAILABLE` + 反例表 |

⇒ **两边不能互相替换**：Plumb 的桥吃不下 TAC 指令，也没有位向量语义（`checkSlt` / `checkUgeOverflow` 无对应）；Fathom 的 `LocalSolver` 是枚举器而不是可满足性判定器，也没有 DSL 解析器。

⇒ **可行的方向是把 Plumb 的守卫抑制机制搬到 Fathom 现有的求解器上**，而不是替换 Fathom 的 Z3 层。移植时注意：Plumb 的 `Result` 没有 `UNAVAILABLE`，适配器必须把「Z3 不在 classpath 上」映射到 Fathom 的 `UNAVAILABLE`，不能映射成 `UNKNOWN` —— 两者的含义不同（前者是「没问成」，后者是「问了但答不了」）。

---

## 5. 按价值排序的缺口（结合 Fathom 当前的全语料数据）

Fathom 当前全语料基线（118 家族、179,464 计分文件）：TP 54,260 / FP 25,954 / FN 35,472 / TN 63,778，精度 65.8%，召回 60.5%。

**误报集中在哪**（家族 FP 数）：CWE-190 整数上溢 3,123；CWE-194/195 符号扩展各 1,824；CWE-197 数值截断 1,368；CWE-191 整数下溢 1,496；CWE-400 资源耗尽 1,224；CWE-121 栈溢出 1,171；CWE-427 搜索路径 780；CWE-401 内存泄漏 726；CWE-563 未用变量 722；CWE-789 内存分配 659；CWE-680 上溢转溢出 612；CWE-690 空指针解引用 580；CWE-476 空指针 530。

**漏报集中在哪**：CWE-121 5,414；CWE-762 4,772；CWE-590 3,173；CWE-124 3,152；CWE-78 命令注入 2,112；CWE-126 1,750；CWE-23/36 路径穿越各 1,664；CWE-134 1,640；CWE-789 958；CWE-690 932；CWE-190 943。

按「价值 ÷ 耦合成本」排序的缺口：

1. **`solver/StructuralImply`（137 行，零耦合）** —— Fathom 没有任何「守卫 A 蕴含守卫 B」的廉价判断，每次都要付一次 Z3 查询。**可原样拷贝**。
2. **`taint/GuardTracker`（1,900 行）** —— 守卫跟踪能力整体缺失：假边取反、析取分支、算术派生守卫、数组长度界、数值区间查询。**本计划的第一落地对象**：CWE-190 / 191 / 680 / 369 / 400 / 606 的误报都指向「守卫没被证明」。但要按 §3.0 重写指令分派与活动守卫模型，**按「重写一轮」的规模排期，不是「拷贝一轮」**。
3. **`solver/FreeConstantSolver`（566 行）+ DSL 适配器** —— 让「没有 Z3 时也能判 UNSAT」成为可能（Fathom 的 `LocalSolver` 永远给不出 UNSAT）。本体可原样拷贝，适配器要写。
4. **`solver/GuardStore` + `GuardPredicateTranslator`** —— 跨 checker 共享已证守卫：一个 checker 证过的守卫可以压掉另一个 checker 的误报。
5. **上下文相关的摘要缓存** —— Plumb 用 `SummaryKey`（签名 + 调用串）缓存摘要，`FunctionSummaryCache` 有 `getInContext` / `putInContext`。Fathom 的 `ContextSensitiveAnalyzer.run()` 每个函数只算一份摘要、跨实例共用。
   **先别把它当缺陷**：Fathom 的 `SummaryBuilder.build(body)` 产出的是纯函数体属性（形参是否流向返回值），本来就不随调用链变化 —— R260 的注释把这一点写清楚了。⇒ 移植 Plumb 的按调用串缓存是**缓存结构的移植**，语义上多半不改变结论；只有当 Plumb 的摘要内容里含有真正依赖上下文的部分时才会有差别。**先确认 Plumb 的 `FunctionSummary` 里哪部分是上下文相关的，再决定要不要移植**，否则是白花一轮测量。
6. **`points/PointsToSolver`（1,330+ 行）+ `AbstractObject`** —— Fathom 的 `analyze/PointsToEngine` 只是它的薄影子。先补 `CopyEquivalence` / `ReturnsItsArgument` 两个小事实，再动主体。
7. **`cg/CallGraphStrategyFactory` + `CachedCallGraphStrategy`** —— callgraph 的策略轴（CHA / RTA / VTA / k-CFA）与磁盘缓存。
8. **`plumb-tac/io/IrSerializer`** —— 版本化的磁盘 IR 格式（Fathom 现在是裸 `ObjectOutputStream`，跨版本缓存有失效风险）。

**排期上的结论**：第 1、3、4、5 条都属于「拷贝即可」或「拷贝 + 写个适配器」，**一周内可以见到东西**；第 2、6 条是重写，**按独立一轮排**。

**Fathom 领先、Plumb 缺的**（反向可移植）：`context/FieldSensitivePointsTo` / `FieldSensitiveHeapModel` / `FieldSensitivityConfig` / `AccessPath` —— 字段敏感这一层 Plumb 没有。

---

## 6. 移植纪律

1. **先量后改**：每一轮改动都要用真 runner 在 Juliet 语料上量，旧/新两侧除被测代码外完全共用。改引擎就要重跑全部批次。
2. **量具自检**：被测类放 classpath 最前，且该目录必须确有那两个 class 文件；classpath 上排在前面的是过期副本，是本项目已经踩过两次的坑（一次是补丁根本没被加载，一次是 `ReceiverAllocation` 被 R262 时代的旧副本遮蔽）。
3. **完整性闸门**：合并两侧之前，两侧的家族集合必须完全相同，否则不许合并 —— 被超时杀掉的批次不是「跑完了」。
4. **编译参数对齐**：比对两份产物之前先对齐 `-g` 等参数，否则会把调试信息差异误读成语义差异。
5. **发布前把「哪几个家族变了」写清楚**：移植带来的变化必须能定位到家族，而不是只有一个总数。

---

## 7. 本轮的边界

本轮（R267）只完成「地图 + 约定」，不动分析引擎。R267 本身的改动是变参转发器的格式位判定、暴露链终点解析与写穿引用形参识别，与 Plumb 移植无关，但量具纪律沿用本文档 §6。
