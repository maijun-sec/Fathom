# R368：护栏读取器要看得见短路 merge 后面的比较

## 这一轮改了什么

越界检查器（`OutOfBoundsChecker`）读取"索引的护栏"时，只看得懂"分支条件就是一个
比较"。前端把短路 `&&` / `||` 降成的是**一个 merge（phi）**，不是比较 ⇒ 右边那个
操作数上写的约束整个丢掉 ⇒ 程序明明把索引限住了，越界检查器照样报。

修法是新增一个**共享读取器** `analyze/BranchComparisons`：它回答"这个分支条件背后
是哪个比较、那个比较**必须成立还是不成立**"，并且按 merge 上的**常量**决定极性。

## 缺口：护栏读取器读不到短路 merge

### 现象

R367 之后留了一笔账：CWE-122 的 3 个桶（`c_CWE129_listen_socket_82`、
`c_CWE806_wchar_t_loop_82`、`c_src_wchar_t_cpy_82`）共 10 条误报。那 3 个桶是
flow 82——数据交给一个**经指针调用的虚方法**。

先按账去查：`DataFlowEngine.analyzeInter`（跨函数事实传播）里有两处
`fnByName.get(calleeName)`，按**裸名**解析被调方，看着正是"跨函数界该来的地方"。
**但那条路是死的**：`analyzeInter` 在生产代码里**没有任何调用点**，只有测试调它
（`Select-String` 全量扫 `fathom-dfa/src/main/java`：`analyzeInter` 只出现在
`DataFlowEngine` 自己的定义和两处 javadoc 里）。⇒ 改它会是**零效果**的改动，
按"零效果的改动要回退"必须放弃这条根因。

### 探针实测

真正的机制在越界侧**自己的**护栏读取器里。探针把 Juliet flow 82 的三个 override
逐个跑一遍，打印可疑路径的**路径条件**（`tmp/r368/probe_R368Paths.txt`）：

```
FUNC ..._82_bad::action
  PATH source=array index provably out of bounds (size=10) pcs=[PathCondition[lhs=data_0, op=GE, rhs=0]]
  PATH source=pointer-arith provably out of bounds (size=10) pcs=[PathCondition[lhs=data_0, op=GE, rhs=0]]
FUNC ..._82_goodG2B::action
  PATH source=array index provably out of bounds (size=10) pcs=[PathCondition[lhs=data_0, op=GE, rhs=0]]
  PATH source=pointer-arith provably out of bounds (size=10) pcs=[PathCondition[lhs=data_0, op=GE, rhs=0]]
FUNC ..._82_goodB2G::action
  PATH source=array index provably out of bounds (size=10) pcs=[PathCondition[lhs=data_0, op=GE, rhs=0]]
  PATH source=pointer-arith provably out of bounds (size=10) pcs=[PathCondition[lhs=data_0, op=GE, rhs=0]]
```

三个 override 的**路径条件完全一样**：只有 `data_0 >= 0`。而 `goodB2G` 的函数体里
明明写着 `if (data >= 0 && data < 10)` ⇒ **`data < 10` 那一条根本没进路径条件**。

### 根因

三个 override 的 TAC（探针 `tmp/r368/probe_TacDump362.txt`）：

```
binop_2 = data_0 >= 0
if binop_2 goto sc_rhs_7 else goto sc_skip_8
binop_3 = data_0 < 10
bool_0 = binop_3 != 0
goto sc_merge_9
goto sc_merge_9
binop_4 = phi(binop_3@sc_rhs_7, binop_2@sc_skip_8)
logic_0 = phi(bool_0@sc_rhs_7, 0@sc_skip_8)
if logic_0 goto if_then_10 else goto if_else_11
gep_1 = gep buffer_0, data_0
*(gep_1) = 1
```

前端把 `a && b` 降成（前端的 `TacBuilderContext.shortCircuit`）：

```
branch a -> rhs / skip
rhs:  b' = (b != 0) ; goto merge
skip: goto merge
merge: result = phi(rhs -> b', skip -> 0)
```

⇒ 分支条件 `logic_0` 是**一个 phi**，不是比较。越界侧的读取器
（`OutOfBoundsChecker.extractBranchCondition`）只做一件事：把条件变量解析成它定义
它的那条 `BinaryOp` ⇒ phi 不是 `BinaryOp` ⇒ **直接放弃** ⇒ 分支上的约束一条也没
有。

顺带一说：`OutOfBoundsChecker` 里 R54 那段"拆 `LOGICAL_AND`"的代码处理的是
`binop_c = binop_a && binop_b` 那种**直线**形状，而前端**从来不**产出那种形状
（`translateShortCircuit` 永远走 `shortCircuit`）⇒ 那段代码是死的。

## 修法

### 一个带极性的共享读取器

新增 `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/BranchComparisons.java`：

- `behind(fn, condition, requiredTruth)` → 这个条件背后是哪个比较、那个比较**必须成立
  （true）还是不成立（false）**。
- 读 phi 的办法：merge 的两个 incoming 里有一个是**常量**（`&&` 是 0，`||` 是 1），
  它落在**短路跳过的那条边**上 ⇒ 这个常量说出了"哪条边能走到一个把 merge 当真的
  分支"：
  - `&&` + 分支要 TRUE ⇒ 跳过边（0）不可能是被走的那条 ⇒ **右操作数的比较成立**；
  - `&&` + 分支要 FALSE ⇒ 跳过边（0）可能就是 ⇒ 右操作数的比较**不受约束** ⇒
    什么都不说（保守）；
  - `||` 是上面两条的镜像。
- 读 `x != 0` 包装的办法：**只有当 `x` 自己是比较结果（0/1 值）时才剥**。在任意整数
  上，`x != 0` 说的是"x 不为零"，不是"x 在范围内" ⇒ 剥了会把范围检查变成非零检查。

### 越界检查器接入

`OutOfBoundsChecker.extractBranchCondition` 在"条件变量解析不成 `BinaryOp`"时，改问
`BranchComparisons.behind(fn, cv, takeTrue)`，并用读回来的**极性**（而不是分支自己的
极性）来定比较的方向。

### 为什么不用 `GuardCollector`

`GuardCollector`（R34 建的那个共享护栏收集器）**早就有**拆 merge 的能力（R269 的
`findComparisonBehind`），污点/除零/空指针侧都走它。但它回答的是另一个问题——"哪个
比较在守着这个变量"——而且**不建模极性** ⇒ 它不能直接被这里复用。两个读者对同一形状
给出两个判定，正是"一个形状一个读取器"要治的病。

## 用例

新增 `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R368MatrixCases.java`：3 格，
每格两半。报告半各 2 条发现，安静半各 0 条。

| 格子 | 旧侧 | 新侧 |
| --- | --- | --- |
| `c121-r368-short-circuit-guard-report` | 2 | 2 |
| `c121-r368-short-circuit-guard-quiet` | 2 | 0 |
| `c121-r368-short-circuit-other-var-report` | 2 | 2 |
| `c121-r368-short-circuit-other-var-quiet` | 2 | 0 |
| `c121-r368-short-circuit-else-arm-report` | 2 | 2 |
| `c121-r368-short-circuit-else-arm-quiet` | 1 | 0 |

- `c121-r368-short-circuit-guard`：`if (data >= 0 && data < 10)` 与它的孪生
  `if (data >= 0)`。
- `c121-r368-short-circuit-other-var`：同一个 `&&`，但第二个合取式限的是**另一个
  变量** ⇒ 索引仍然无界 ⇒ 仍然要报（防止把比较安到错的变量上）。
- `c121-r368-short-circuit-else-arm`：`||` 在 **else 分支**里——那里 merge 是 FALSE，
  右操作数的比较必须**翻过来**。

安静半都是报告半的**同形状孪生**：同一段代码，只改了决定判定的那一个标识符。

## 测量

### 模块套件（两侧）

旧侧（HEAD 的引擎 + 本轮的用例）：

| 模块 | 找到 | 跳过 | 成功 | 失败 |
| --- | --- | --- | --- | --- |
| fathom-dfa | 2567 | 3 | 2557 | 4 |
| fathom-main | 105 | 0 | 105 | 0 |

新侧：

| 模块 | 找到 | 跳过 | 成功 | 失败 |
| --- | --- | --- | --- | --- |
| fathom-dfa | 2567 | 3 | 2561 | 0 |
| fathom-main | 105 | 0 | 105 | 0 |

旧侧恰好红在本轮新格上（1 个矩阵方法 + 3 个安静半边），其余逐条相同。

### 语料 A/B（真实 runner，逐桶）

旧侧 = HEAD（`98705c2`），新侧 = 本轮改动；两侧跑**同一个** runner、**同一** 家族
集合、**同一** 采样。

| 家族 | 采样 | 桶数 | 未变 | 变化 | TP | FP | FN | TN |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **CWE-761** | all | 576 | 576 | 0 | 0 | 0 | 0 | 0 |
| **CWE-590** | all | 2680 | 2680 | 0 | 0 | 0 | 0 | 0 |
| **CWE-762** | all | 3564 | 3564 | 0 | 0 | 0 | 0 | 0 |
| CWE-78 | stride 13 | 370 | 370 | 0 | 0 | 0 | 0 | 0 |
| CWE-190 | stride 13 | 305 | 305 | 0 | 0 | 0 | 0 | 0 |
| CWE-191 | stride 13 | 228 | 228 | 0 | 0 | 0 | 0 | 0 |
| CWE-134 | stride 13 | 222 | 222 | 0 | 0 | 0 | 0 | 0 |
| CWE-36 | stride 13 | 185 | 185 | 0 | 0 | 0 | 0 | 0 |
| CWE-23 | stride 13 | 185 | 185 | 0 | 0 | 0 | 0 | 0 |
| CWE-114 | stride 13 | 45 | 45 | 0 | 0 | 0 | 0 | 0 |
| CWE-90 | stride 13 | 37 | 37 | 0 | 0 | 0 | 0 | 0 |
| CWE-121 | stride 13 | 381 | 381 | 0 | 0 | 0 | 0 | 0 |
| CWE-122 | stride 13 | 456 | 445 | 11 | 0 | −12 | 0 | +12 |
| CWE-126 | stride 13 | 112 | 112 | 0 | 0 | 0 | 0 | 0 |
| CWE-127 | stride 13 | 158 | 150 | 8 | 0 | −21 | 0 | +21 |
| CWE-124 | stride 13 | 158 | 150 | 8 | 0 | −21 | 0 | +21 |
| CWE-401 | stride 13 | 128 | 128 | 0 | 0 | 0 | 0 | 0 |
| CWE-415 | stride 13 | 74 | 74 | 0 | 0 | 0 | 0 | 0 |
| CWE-404 | stride 13 | 30 | 30 | 0 | 0 | 0 | 0 | 0 |
| CWE-690 | stride 13 | 74 | 74 | 0 | 0 | 0 | 0 | 0 |
| CWE-416 | stride 13 | 36 | 36 | 0 | 0 | 0 | 0 | 0 |
| CWE-789 | stride 13 | 74 | 74 | 0 | 0 | 0 | 0 | 0 |
| CWE-369 | stride 13 | 67 | 67 | 0 | 0 | 0 | 0 | 0 |
| CWE-843 | stride 13 | 7 | 7 | 0 | 0 | 0 | 0 | 0 |
| **合计** | — | **10152** | **10125** | **27** | 0 | −54 | 0 | +54 |

动的只有 3 个家族：CWE-122（11 桶）、CWE-127（8 桶）、CWE-124（8 桶）。每一个位移的桶
都是**好侧**从"报了"变成"不报"（FP → 0，TN 加上同样的条数）⇒ **坏侧一条没少，真阳性
一条没丢**。其余 21 个家族**逐桶零位移**。

位移的桶正是 Juliet 那些"好侧带 `if (data >= 0 && data < 10)` 护栏"的形状
（CWE-122 的 `cpp_CWE129_*`、CWE-127/124 的 `CWE839_*`）⇒ 护栏被读出来之后，好侧不再
被报成缺陷。

## 遗留

- **`GuardCollector` 的私有拆解与新读取器还没有统一。** 两者回答的是不同的问题
  （"哪个比较守着这个变量" / "这个条件背后是什么、极性是什么"），但拆 merge 的
  那段逻辑现在有两份。下一轮要么让 `GuardCollector` 也走 `BranchComparisons`，要么
  把两者的差别写进文档再合。
- **`||` 在 then 分支里的并集界读不出来。** `if (data < 0 || data < 10)` 的并集是
  `data < 10`，索引其实有界，但读者只能保守地说"不知道" ⇒ 仍然报。这是**漏掉一个
  护栏**（误报），不是**安错一个护栏**（漏报）——方向是安全的那一边。
- **一个访问报两条。** 同一个访问同时走"数组下标"和"指针算术"两条路，各报一条。
  本轮不碰。
- **R367 记下的"越界侧 10 条误报来自 `analyzeInter`"是死路径**，真机制就是上面这条
  ——护栏读取器读不到短路 merge。
