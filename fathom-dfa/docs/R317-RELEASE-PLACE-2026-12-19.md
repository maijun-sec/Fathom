# R317 — 释放一个「地方」：把释放点从「变量」改成「对象 + 路径」

- 日期：2026-12-19
- 上一轮：R316（`2fb7225`）
- 触发：本轮由用户提出两件事——(1) 合并污点侧与泄漏侧的共享参数读取器，
  把 `MemoryOps.freedParamsOf` 改为基于路径；(2) 核实引擎的**两段式**
  结构（先逆向识别候选路径，再正向约束求解确认）是否被改动，并回答
  「16U64G 能不能分析千万行代码」。

---

## 1. 这一轮改了什么

### 1.1 共享读取器 `analyze/ParamReads`（新增）

之前**两个**分析各有一份「这个值在形参的哪个位置」的读取器：

| | 污点侧 `TaintChecker` | 泄漏侧 `FreeNonHeapChecker` |
|---|---|---|
| 入口 | `paramOfExpression` / `traceSinkArgToParam` / `traceAddressToParam` | `paramReads` / `readOf` |
| 固定点 | 无（每次沿 producer 链走） | 有（最多 16 轮） |
| **指针上做一步** | `i:0` | `* , i:0`（多一级解引用） |
| **load 一个元素地址** | 不动 | 再加一级解引用 |
| **load 一个成员** | 不动 | 再加一级解引用 |

两套拼写差**一级**，于是**调用两侧永远对不上**：

- 调用方拿着**数组**，说「第 0 个元素」；
- 被调方拿着**指向该数组的指针**，说「第 0 个元素」——
  按泄漏侧的拼写变成了「第 0 个元素所指向的东西」。

⇒ 元素形状的跨函数流**从来就没通过**。

现在规则只有一份，在 `ParamReads` 里，**两边都委托**：

- 指针上做一步 = **索引步**（不再额外加解引用）；
- load 一个**元素地址** ⇒ 读到的是元素本身（元素是自己的地方）；
- load **对象本身** ⇒ 读到的是它指向的东西，比它低一级解引用；
- 成员步按 **ordinal** 命名（两侧唯一能对齐的身份）；
- 索引常量解析成**数字**（`gep arr, (long)0` 是「第 0 个」，不是「索引是 tmp_0」）。

> **统一到哪一侧？** 统一到**污点侧**的约定——因为它是**两侧能对上**的那一个：
> 调用方的数组说「第 0 个元素」，被调方的指针也得说「第 0 个元素」，
> 而「指针的第 0 个元素」**就是**「数组的第 0 个元素」。泄漏侧的约定
> 让两者差一级，所以泄漏侧的行为会变（见第 3 节的抽样）。

### 1.2 `MemoryOps.freedParamsOf`：**等级 → 路径**

旧答案只有两个值：

- `DIRECT`：被调方释放形参本身；
- `DEREF`：被调方释放形参指向的东西。

**形参内部的释放没有答案**：被调方释放 `box->slot`，是「参数指向的对象的
成员」，旧词汇里无处安放 ⇒ 调用方无从对齐 ⇒ 沉默。

新答案是**路径**（`ParamPath`）：

| 被调方释放 | 路径（相对形参） | 调用点的绑定 |
|---|---|---|
| `free(param)` | `[]` | 实参变量本身 |
| `free(*param)` | `[*]` | 实参是 `&x` ⇒ 剥掉前导解引用 ⇒ `x` 本身 |
| `free(param->f)` | `[* , m:0]` | 实参是 `&x` ⇒ `x` 的成员 0 |
| `free(param[i])` | `[i:0]` | 实参变量内部的第 0 个元素 |

> `MemoryOps.Level` 没有删：文件作用域表（`FileScopeReleases`）只关心
> 「对象本身」和「它指向的东西」两种读法，于是用 `MemoryOps.levelOf(path)`
> 把路径**读回**等级——**旧行为逐位不变**。

### 1.3 `DoubleFreeChecker`：释放点带「地方」

一个释放点现在带两样东西：

- **变量**（旧的身份）：`free(p)` 里的 `p`；
- **地方**（新的身份）：**对象 + 路径**。

「地方」由 `ParamReads.placeOf` 读出，规则与参数读取器同源：

- 成员读 ⇒ 对象 + 一级成员步；
- 元素读 ⇒ 对象 + 一级索引步；
- **拷贝是另一个地方**（`q = p` 有自己的槽）。

**比较规则**（`sameRelease`）：

1. 两条路径都指向**对象内部**（成员/元素）且是同一个地方 ⇒ 同一块；
2. 否则回落到旧的对象身份（堆模型 / 同名变量）。

第 2 条保证了**旧行为不变**：形参本身、形参指向的东西这两类，仍然走旧的
对象身份。

**一处保护**：两次释放之间，那个地方被**重写**过（`box.slot = 另一个块`）
⇒ 两次释放给回的是**两块**，不报。保护是**按路径粒度**的：写了**别的
成员**不算重写（`box.other = ...` 不影响 `box.slot`）。

### 1.4 R316 遗留的资源问题

`FileScopeReleases` 原来给「每个共同祖先的每个被调方」算一次正向可达，
内存是 **O(K·V)** 的二次方。改成：

- 用**目标的祖先表**一次性回答「被调方可达目标吗」；
- 祖先搜索**有界**（深度 6、最多 512 个函数、缓存最多 1024 张表）；
- 截断时结论是**未决**，不是错判。

---

## 2. 这一轮关掉的缺口

R316 的能力矩阵第三版把两个格子写成了 `KNOWN_GAP`：**释放对象内部的值**
（成员、元素）引擎完全看不见。现在两格都绿了。

| 格子 | 旧侧 | 新侧 |
|---|---|---|
| `c415-r316-member-release` | 0 | 1（`r316_df_member`） |
| `c415-r316-element-release` | 0 | 1（`r316_df_element`） |
| `c415-r317-member-by-value` | 0 | 1（`r317_df_member_value`） |
| `c415-r317-place-rewritten` | 0 | 1（`r317_df_refilled`） |

> 最后一行是**报告态**的一半；它的安静态（成员在两次释放之间被换成另一块）
> 两侧都是 0 ⇒ 保护生效。

矩阵 A/B：**SAME 118 / CHANGED 4**，四处全是靶子。

闸门 `R317ReleaseInsideObjectTest`（6 例）：

- **旧侧 3 红 / 3 绿**（三个「必须报」的新能力用例在 HEAD 上是红的，
  三个「必须安静」的两侧都绿）；
- **新侧 6 绿 / 0 红**。

---

## 3. 测量

| 口径 | 旧侧 | 新侧 |
|---|---|---|
| 能力矩阵 A/B | — | **SAME 118 / CHANGED 4**（四处全是靶子） |
| 闸门 A/B（6 例） | **3 红 / 3 绿** | **6 绿 / 0 红** |
| `fathom-dfa` 单元套件 | 2119 found / 3 skipped / 2106 成功 / **7 失败** | 2119 found / 3 skipped / **2113 成功 / 0 失败** |
| 语料抽样（17 文件 / 8 家族） | 343 条 | **343 条（added 0 / removed 0）** |
| **全量语料** | — | **没跑**（用户协议：≤20 文件用例） |

**旧侧的 7 个失败就是本轮的新钉子**：闸门 3 条（成员/成员副本/元素
「必须报」）+ 矩阵 4 条（两个 `KNOWN_GAP` 格子转绿后的报告态、两格
新矩阵的报告态）。旧侧其余 2106 条与 R316 逐位相同 ⇒ **旧侧确实是
HEAD 的引擎**，harness 口径没变。

**语料抽样的「零位移」不是「什么都没报」**：逐文件看，
`CWE415` 的 6 个文件每个都报了 `DOUBLE_FREE`（第一个还有
`DOUBLE_FREE_NARROW`），`CWE762` 报 `MEMORY_LEAK`/`FREE_NON_HEAP`，
对照家族也都有发现 ⇒ 检查器**确实在跑**，两侧说的是同一件事。

抽样家族：

- **会动的**：`CWE415`（6）、`CWE762`（3）、`CWE590`（1）
  —— 双重释放检查器与泄漏侧读取器；
- **对照**：`CWE476`（2）、`CWE121`（2）、`CWE78`（1）、`CWE134`（1）、
  `CWE23`（1）—— 跨家族对照。

**语料为什么没动？** Juliet 的 CWE-415 家族里**没有**「释放对象内部的
值」这种形状（成员/元素释放），本轮的新能力在语料里**没有对应形状**
⇒ 语料只能证明**没有回退**，证不了增益。增益由自写用例承担。

---

## 4. 用户的两问

### 4.1 「先逆向识别路径，再正向约束求解」这套逻辑被改掉了吗？

**没有。** R316 的改动只在「释放顺序」与「落点」，不在这套结构上。
代码位置：

- **阶段序**在 `AnalysisEngine.run()`：
  1. 全局调用图 → `initEngine`；
  2. **PointsToEngine / HeapModel**：急切的全程序分析；
  3. **逐函数 DFA**（RPO 或并行 worklist）—— 这一步里，污点侧用
     `ReverseTaintWalker` 做**正向过程中的门槛**
     （`TaintChecker.functionHasReachableSinkSource`）；
  4. `runReverseValidatePass()`（`--reverse-validate` 打开，**默认关**）
     —— 逆向腿的后置过滤（`Checker.reverseValidatePath`）；
  5. `runSolverPostPass()` —— **正向约束求解**（Z3）：
     `SymbolicInterpreter.checkPath` 里，没有 path condition 且 sink
     condition 是 `ANY` ⇒ 直接判 SAT（不启动 Z3）；有条件才走 Z3。
- 默认实现 `return true`（`Checker.reverseValidatePath`），
  覆写者：TaintChecker / NullPtrDereferenceChecker / UseAfterFreeChecker /
  OutOfBoundsChecker / BufferSizeCalculationNarrowChecker /
  IntegerUnderflowNarrowChecker。
  **`DoubleFreeChecker` 不覆写** ⇒ 它的路径恒保留 ⇒
  **本轮的改动不会把双重释放的发现挡在逆向腿之外**。
- R317 的改动：`ParamReads`（新增）、`ParamPath`（加一个方法）、
  `MemoryOps` / `FileScopeReleases`（释放摘要路径化）、
  `DoubleFreeChecker`（释放点带地方）、`TaintChecker` /
  `FreeNonHeapChecker`（改为委托共享读取器）。
  **没有一行碰 `AnalysisEngine` 的阶段序、`ReverseTaintWalker`、
  `SymbolicInterpreter` 或 Z3 后处理。**
- 本轮的发现仍然走 `addSuspiciousPath` → `pending` → 反向过滤 →
  Z3 后处理 ⇒ **两段式未被破坏**。

### 4.2 「16U64G 能不能分析千万行代码」

**不能无条件保证。** 现在的实现是为「中等规模代码库、单机、分钟级」
调的，千万行规模上**有几个结构会先撑不住**。调研结论（只读子代理）：

**并行旋钮默认全是 1**：`dfaParallelism` / `bbParallelism` /
`solverParallelism` —— 16 核机器上默认只用 1 核。

**全程序结构的代价**：

| 结构 | 代价 |
|---|---|
| `PointsToEngine`（急切） | O(V·vars) |
| `HeapModel`（急切第二遍） | 全程序第二遍 |
| points-to 分析 | **跑 3 遍** |
| `GlobalVarScopes.of` | **5 个检查器各建一次** |
| 磁盘 store 的 `function(id)` | **每次查找 O(V)** |
| 入口闭包构建 | **O(EP·(V+E))** |
| `enrichLocations` → `findFunctionIdByName` | **O(F·V)** |

**我自己引入的一处二次方**（R316 的 `FileScopeReleases` 逐被调方算正向
可达，O(K·V)）已在 R317 修掉（见 1.4）。

**结论**：千万行规模要跑，当前需要 (a) 把三个并行旋钮打开、
(b) 磁盘 store 的查找改成索引（现在是线性扫）、(c) 入口闭包与
`enrichLocations` 改成按需/哈希、(d) 避免同一份全程序表被重复建 5 次。
在这几件事做完之前，**16U64G 上跑千万行是「大概率能跑完，但内存不可控」**，
不能对用户承诺。

---

## 5. 数字（实测）

见第 3 节的表格，由 `tmp/r317/run_all.py` 产出（模块套件两侧各约
12 分钟，语料抽样 17 个文件两侧各一遍）。

**没有跑的**：

- **全量 Juliet 语料**（用户协议：只跑 ≤20 文件的自写用例）；
- `fathom-main` 的模块套件（本轮没改 `fathom-main`）；
- **性能测量**：本轮没有测时间——读取器合并省掉的是重复计算，
  而测量方法的噪声底是 ±6%（AGENTS.md 记着 R297 的教训），
  这个改动在 0.35 分钟的 driver 上测不出来。

---

## 6. 产物

| 文件 | 说明 |
|---|---|
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/ParamReads.java` | 新增：共享的参数路径读取器 + 释放「地方」读取器 |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/ParamPath.java` | 新增 `startsWithDeref()` |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/pointer/MemoryOps.java` | `freedParamsOf` 返回路径；新增 `levelOf` |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/pointer/FileScopeReleases.java` | 祖先搜索有界，去掉 O(K·V) 的二次方 |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/memory/DoubleFreeChecker.java` | 释放点带「地方」；调用点绑定路径化 |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/memory/FreeNonHeapChecker.java` | 改为委托共享读取器 |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/taint/TaintChecker.java` | 改为委托共享读取器 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R317ReleaseInsideObjectTest.java` | 新增：闸门（6 例） |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R317MatrixCases.java` | 新增：能力矩阵第四版（2 格 × 两态 = 4 例） |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R316MatrixCases.java` | 两个 `KNOWN_GAP` 格子转绿 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/MiniCases.java` | 接线第四版 |
