# R260 — 引擎能力：把「声称支持、实际不生效」的三处修掉

**日期：** 2026-12-09
**范围：** `fathom-dfa` 指向分析 / 字段敏感 / k-CFA 摘要

---

## 1. 本轮的出发点

用户指令点名要：**全局 callgraph、CHA、RTA、k-CFA、指向分析（增量 / 按需 / 域敏感）、
逆向正向结合、污点分析、约束求解**。

盘点的结论不是「这些没有」，而是「**这些有一部分在，但没生效**」。
本轮只动那些**能证明是缺陷**的地方，不动还没设计好的部分。

---

## 2. 缺陷一：字段敏感的路径键把根丢了

`AccessPath.of(rootName, fields)` 在 `fields` 为空时返回**全局 EMPTY 路径**：

```java
if (fields == null || fields.isEmpty()) return EMPTY;   // ← 缺陷
```

后果不是「少一个 case」，而是**整个字段敏感分析失效**：
`FieldSensitivePointsTo` 用 `Map<AccessPath, Set<AbstractLoc>>` 做字段维度的
points-to 表，而它的根路径正是 `AccessPath.of(varName)`（无字段）⇒
**所有根变量共用一个 key** ⇒ `p` 和 `q` 的分配集合被并在一起 ⇒
「`p.x` 与 `p.y` 互不影响」这条类注释承诺的语义根本没有生效。

**修法**：有根无字段是**带根的路径**，不是全局空路径。只有根为空时才返回 EMPTY。
`parse("p")` 同理（原来解析一个根名会丢掉根）。

> 判据：**一个值对象返回自己的「空形态」，等于把身份信息扔掉**。
> `EMPTY` 的语义是「没有根」，不是「有根但没字段」。

---

## 3. 缺陷二：指向分析的键是裸变量名

`PointsToEngine` 的 points-to 表原本按 `TacVar.name()` 建键：

```java
private final Map<String, Set<AbstractLoc>> pointsTo = new HashMap<>();
...
Set<AbstractLoc> pa = pointsTo.get(a.name());     // ← 缺陷
```

SSA 变量有版本：`p_0` 与 `p_1` 是**同一个源变量的两个不同定义**。
用裸名做键 ⇒ 这两个定义共享一份分配集合 ⇒

```c
p = malloc(10);
free(p);
p = malloc(20);
free(p);      /* ← 旧行为：两个 free 看到同一份 {第二个 malloc}，
                    于是「第二次 free」被当成「对同一块内存二次释放」 */
```

**修法**：键改为 SSA 身份 `name@version`（用 `@` 而不是 `_` 分隔，
因为 C 标识符不能含 `@`，而 `p_1` 这种变量名是合法的，不能让它和 `p` 的版本 1 撞键）。

**预期效果**：CWE-415（double free）的误报应下降 —— 真正的二次释放
（不重新分配就再 free 一次）仍然会被检出（同一个 SSA 定义 ⇒ 同一份分配集合）。

---

## 4. 缺陷三：k-CFA 的摘要恒为空

`ContextSensitiveAnalyzer.run()` 给每个实例塞的是**空摘要**：

```java
summaries.putIfAbsent(inst, FunctionSummary.builder().build());   // ← 缺陷
```

`FunctionSummary` 本身设计完整（有 `return-from-param` / `return-from-call`
两类规则、有定点求值 `evaluate`），`NullPtrDereferenceChecker` 也在读它
（`paramIndicesKnownNullInContext`）。但摘要恒空 ⇒
「这个被调函数会不会把形参 0 的空值带出来」这个问题**永远答「不会」**
⇒ **把 k 从 0 调到 1，除了实例数变化之外，不产生任何可观测差异**。

**修法**：新增 `SummaryBuilder`，从函数体算出摘要：

| 形状 | 触发条件 |
|---|---|
| `return-from-param[i]` | `return` 的操作数沿赋值 / 转换链回溯到第 i 个形参 |
| `return-from-call[name]` | `return` 的操作数回溯到某个调用的返回值 |

回溯不出来（通过指针读到的值、全局变量、phi）⇒ **不产生规则**
（保守方向：没有规则 = 摘要不声称「值来自形参」）。

摘要是**函数体**的性质，不是上下文的性质 ⇒ 同一个函数的所有实例共享一份，
这与 `NullPtrDereferenceChecker` 里已有的注释一致
（"the body is shared across all instances of a function"）。

**影响面**：摘要只在 `k > 0` 时被读到
（`NullPtrDereferenceChecker.buildCallerSummaryFor` 里判断了
`callerInst.context() != ContextKey.EMPTY`）⇒ **默认扫描（k=0）行为完全不变**。

---

## 5. 门禁

新增 `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/context/R260EngineCapabilityTest.java`（6 项）：

1. `accessPathKeepsRootWithoutFields` —— 有根无字段的路径必须保留根，
   且不等于 `EMPTY`、不等于另一个根；
2. `pointsToDistinguishesSsaVersions` —— 两次 `malloc` 的两个 SSA 定义
   必须落在**不同**的分配集合里；
3. `summaryBuilderRecordsReturnFromParam` —— 透传函数必须产出
   `return-from-param[0]` 规则；
4. `summaryOfConstantReturnHasNoRule` —— 返回常量不产出规则
   （摘要不声称「值来自形参」）；
5. `summaryOfCallResultHasReturnFromCallRule` —— 返回调用结果必须产出
   `return-from-call` 规则；
6. `contextAnalyzerProducesNonEmptySummaries` —— 上下文分析器必须给出
   **非空**摘要（这一条直接钉住「摘要恒为空」这个缺陷）。

---

## 6. 实测：这三处修完，指标动了没有

同一批家族、同一份默认注册表，修前（R259 后）与修后各跑一遍：

| 家族 | 修前 TP/FP/FN/TN | 修后 TP/FP/FN/TN | 差值 |
|---|---|---|---|
| CWE-252 | 630/108/0/522 | 630/108/0/522 | 0/0/0/0 |
| CWE-328 | 54/54/0/0 | 54/54/0/0 | 0/0/0/0 |
| CWE-369 | 1180/806/80/454 | 1180/806/80/454 | 0/0/0/0 |
| CWE-415 | 812/530/168/450 | 812/530/168/450 | 0/0/0/0 |
| CWE-416 | 422/422/0/0 | 422/422/0/0 | 0/0/0/0 |
| CWE-457 | 813/779/116/150 | 813/779/116/150 | 0/0/0/0 |
| CWE-467 | 54/54/0/0 | 54/54/0/0 | 0/0/0/0 |
| CWE-476 | 432/414/0/18 | 432/414/0/18 | 0/0/0/0 |
| CWE-481 | 18/18/0/0 | 18/18/0/0 | 0/0/0/0 |
| CWE-561 | 0/0/2/2 | 0/0/2/2 | 0/0/0/0 |
| CWE-563 | 0/0/582/582 | 0/0/582/582 | 0/0/0/0 |
| CWE-674 | 0/0/2/2 | 0/0/2/2 | 0/0/0/0 |
| CWE-835 | 6/6/0/0 | 6/6/0/0 | 0/0/0/0 |
| **合计** | | | **dTP=0 dFP=0 dFN=0 dTN=0** |

**差值全是 0。这是预期内的，而且能逐条解释：**

* **AccessPath**：唯一消费者是 `FieldSensitivePointsTo`，而它整段**未接线**
  （只在测试里出现）⇒ 修好路径键，生产路径上还没有人读它。
* **PointsToEngine 的 SSA 键**：消费者是 `HeapModel` ⇒ `DoubleFreeChecker` /
  `UseAfterFreeChecker`。这两条在 Juliet 上没有变化，因为 Juliet 的释放模式
  几乎不包含「重新赋值指针后再释放」这一形态 —— 而那正是旧键会出错的形态。
  ⇒ **修的是一类语料上不出现的 bug**，不能拿这批数字说它「有效」。
* **k-CFA 摘要**：摘要**只在 k > 0 时被读**（默认扫描 k=0）⇒ 按构造就不影响默认结果。

⇒ **本轮是修缺陷，不是提指标。** 三处缺陷都是「声称支持、实际不生效」，
修完它们只是让对应能力**具备可生效的前提**，指标要等对应的消费路径接上线才会动。

---

## 7. 还没做的（诊断已完成，留给后续轮次）

以下都是**实测确认**的现状，不是猜测：

| 能力 | 现状 | 落点 |
|---|---|---|
| **CHA / RTA** | **不存在**。类层次只在 TAC 侧（`TacProgram.classToParent`、`TacFunction.enclosingClass`），DFA 侧零消费 | `cg/GlobalCallGraphBuilder.addSyntheticCallSite` 是人工注入落点 |
| **间接调用分派** | `cg/CallSite` 只能挂**一个** callee ⇒ 装不下候选集 ⇒ CHA/RTA/指向分析驱动的分派**都没有接口可接** | 这是分派侧的头号阻塞 |
| **全局 callgraph** | 存在，但全程序、上下文不敏感、一次性构建 | `cg/GlobalCallGraphBuilder` |
| **k-CFA** | 本轮修好了摘要；`AnalysisConfig` 的 `maxCloningPerFunction` / `contextSensitiveTaint` / `contextSensitiveAlias` **三个旋钮仍无人读**（源码实测） | `context/AnalysisConfig` |
| **指向分析** | 本轮修了键；仍是**单趟前向扫描、无不动点**，且缺 `&x` 规则（`AbstractLoc.var/field/unknown` 三个工厂零调用） | `analyze/PointsToEngine`、`analyze/AbstractLoc` |
| **字段敏感** | 本轮修了路径键；但 `FieldSensitivePointsTo` / `FieldSensitiveHeapModel` / `FieldSensitivityConfig` **整段仍未接线**（只在测试里出现） | `context/` |
| **增量 / 按需** | **完全没有**。全部 eager whole-program，无脏位 / 依赖追踪 / 失效机制 | `analyze/AnalysisEngine` |
| **逆向 + 正向结合** | `runReverseValidatePass` 存在但**默认关闭**；且是串行流水线，后向结果**不回灌**前向传播（不是双向不动点）。`ReverseTaintWalker` 的 javadoc 自陈无 def-use 追踪 | `analyze/ReverseTaintWalker`、`analyze/AnalysisEngine` |
| **跨函数 points-to** | `analyze/dataflow/R460PointsToCrossFunctionAnalyzer` 等**未接进** `AnalysisEngine` | `analyze/dataflow/` |
| **污点分析** | 两套并行：旧的名字级引擎（参数自动污染 ⇒ 最大误报源）与 R460 的格引擎；R459 路径敏感版是 opt-in | `analyze/TaintChecker`、`analyze/dataflow/` |
| **规则 DSL** | `fathom-rules/.../default-rules.properties` 是**死配置**：没有任何 Java 读它，`RuleSetLoader` 只活在 javadoc 里 | `fathom-rules/` |
| **报告层 kind 表** | `fathom-reporter` 的 `RuleRegistry` 只有 10 个 kind，`forKind` 对 `DEADCODE` / `INFINITE_LOOP` / `UNUSED_VALUE` / `SIZEOF_MISMATCH` / `UNCHECKED_MALLOC` 等会抛 `IllegalStateException`（**本轮已修**） | `fathom-reporter/.../RuleRegistry` |

### 7.1 头号性能问题：默认配置下每次 Z3 查询都新建一个 Z3 Context

这一条不是读代码猜的，是**抓线程栈抓到的**。回归跑到
`R449Cwe190FpscandumpTest` 时，主线程的栈是：

```
com.microsoft.z3.Native.INTERNALmkContextRc(Native Method)
com.microsoft.z3.Context.<init>(Context.java:42)
io.github.maijunsec.fathom.dfa.solver.Z3Solver.newContext(Z3Solver.java:352)
io.github.maijunsec.fathom.dfa.solver.Z3Solver.withContext(Z3Solver.java:304)
io.github.maijunsec.fathom.dfa.checkers.IntegerOverflowChecker.checkUnderflow(...)
io.github.maijunsec.fathom.dfa.checkers.IntegerOverflowChecker.checkState(...)
```

⇒ **进程的大部分时间花在「新建 Z3 Context」上，而不是在求解上。**

原因（源码实测）：

* `Z3Solver.withContext(Supplier)` 每次调用都 `newContext()` 再 `close()`；
* 带池的重载 `withContext(Z3ContextPool, Supplier)` 只有两处用：
  `SymbolicInterpreter.checkPath` 和 `AnalysisEngine` 的并行后处理；
* 而 `AnalysisEngine` 只在 `solverParallelism > 1 || bbParallelism > 1` 时才建池
  ⇒ **默认配置（三者都是 1）下根本没有池**。

**热路径上的 checker 全部用的是单参重载**，也就是每个查询付一次 Context 创建：

| 调用点 | 每次查询 |
|---|---|
| `IntegerOverflowChecker.checkUnderflow` / `checkState` 等 5 处 | 新建 + 销毁 Context |
| `OutOfBoundsChecker` 2 处 | 同上 |
| `DivideByZeroChecker` 1 处 | 同上 |
| `R460ConstOverflowTransfer` 1 处 | 同上 |

Z3 Context 的初始化本身就不便宜（代码注释写「首次 0.5–10 s，之后 0.5–1 s」），
所以这是**整个引擎最大的单点开销**。

**为什么本轮没有直接改**：把单参重载切到池子上，会让**多个查询共享同一个 Z3 Context**，
而同一个 Context 共享符号表 —— 不同查询里的同名变量会变成同一个符号，
可能悄悄改掉判定结果。这个风险要用专门一轮来量（先量符号碰撞，再决定上下文复用的边界）。
本轮只把它定位到具体行，留给下一轮。
