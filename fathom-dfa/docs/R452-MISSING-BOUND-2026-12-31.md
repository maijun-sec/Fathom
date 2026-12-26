# R452：**一个「没有的界」不是一个可以被拆箱的值** —— 读取器不许在合并事实时炸掉

> 轮次：R452　日期：2026-12-31　上一轮：[R451](R451-HEAP-OBJECT-2026-12-31.md)
> 目标：**修一个 HEAD 上就已存在的崩溃** —— 共享的「下标区间」读取器
> (`IndexBounds`) 在合并两份事实时把「不存在的那一端」**拆箱**了，
> 拆箱 null ⇒ `NullPointerException` ⇒ 引擎吞掉异常 ⇒ **整个函数的分析被丢弃**。
> 本轮只改 `IndexBounds.java` **一个文件**，**不动前端**，不改任何规则定义。

---

## 0. 为什么这一轮单独拆出来

原计划的 R452 是**下标区间机制**（partial-init 家族：写了一半、读了全部）。
做普查时发现：**旧侧（HEAD）的文件里就有 42 处引擎崩溃**，
⇒ 这是一个**HEAD 上已存在的缺陷**，不是新机制带来的。

AGENTS.md 的纪律：**一个机制一轮**；**两个机制耦合时分开数**。
所以拆成两轮：

| 轮次 | 机制 | 触及的文件 |
| --- | --- | --- |
| **R452（本轮）** | 读取器不许把「没有的界」拆箱 | `IndexBounds.java` 一个文件 |
| R453 | 下标区间机制（partial-init） | `UninitializedReadChecker.java` + 用例 |

★ **两个机制共用一条证据链**（R453 把 `IndexBounds` 接到未初始化读检查器上，
那一轮又把崩溃的数量放大了一个量级）⇒ 必须分开数，否则普查的差异无法归因。

---

## 1. 观察：崩溃长什么样

### 1.1 症状（HEAD 上就有，语料 FLOW17 家族）

旧侧的普查文件 `tmp/r451/v451_FLOW17_ALL__new.txt` 里，**29 个桶**的分析里带着
这样的栈：

```
[BufferBoundsNarrow] initFunction failed: java.lang.NullPointerException:
  Cannot invoke "java.lang.Long.longValue()"
  because the return value of "IndexBounds$Bounds.lower()" is null
    at IndexBounds$Bounds.tighter(IndexBounds.java:73)
    at IndexBounds.intersect(IndexBounds.java:437)
    at IndexBounds.computeFacts(IndexBounds.java:386)
    at IndexBounds.boundsAt(IndexBounds.java:299)
    at IndexBounds.provenInBounds(IndexBounds.java:325)
    at BufferBoundsNarrowChecker.matchesPatternCGep(BufferBoundsNarrowChecker.java:452)
    at BufferBoundsNarrowChecker.initFunction(BufferBoundsNarrowChecker.java:242)
    at AnalysisEngine.safeCall(AnalysisEngine.java:1765)
```

★ **关键的一行是 `safeCall`**：引擎把异常吞掉，只打一行日志
⇒ **这个函数在这个检查器上的分析结果整体丢失**
⇒ 挂在它身上的那条发现也跟着丢了。

### 1.2 语料的形状（`CWE121_Stack_Based_Buffer_Overflow__CWE129_connect_socket_17.c`）

```c
for(j = 0; j < 1; j++) {
    int buffer[10] = { 0 };
    if (data >= 0) {                       /* ← 只从下面设界 */
        buffer[data] = 1;                 /* ← 写，索引没设上界 */
        for(i = 0; i < 10; i++) { printIntLine(buffer[i]); }
    } else { ... }
}
```

### 1.3 ★ 根因：条件表达式的类型

`Bounds` 是 `record Bounds(Long lower, Long upper)`；`null` 表示**这一端没有界**。
原来的合并写法是：

```java
Long lo = a.lower() == null ? b.lower()
        : (b.lower() == null ? a.lower() : Math.max(a.lower(), b.lower()));
```

★ Java 的条件表达式里，**一个分支是 `Long`、另一个分支是 `long`** 时，
整个表达式的类型是 **`long`**（数值提升）⇒ 被选中的那个 `Long` 分支要**拆箱**。
而 `null` 被拆箱 ⇒ `NullPointerException`。

拆箱发生在**被选中的那一支**，所以炸的是这两种情形：

| a.lower() | b.lower() | 选中的分支 | 结果 |
| --- | --- | --- | --- |
| null | **null** | 外层选 `b.lower()` | **NPE** |
| 非 null | null | 内层选 `a.lower()`（非 null） | OK |
| null | 非 null | 外层选 `b.lower()`（非 null） | OK |
| 非 null | 非 null | `Math.max` | OK |

⇒ **炸的条件：两份事实的同一端都「没有界」。**
上界同理（`a.upper()` 与 `b.upper()` 都为 null 时炸）。

而事实集**天生就是单边的**：`comparisonBounds` 里
`LT` ⇒ `(null, value-1)`、`GE` ⇒ `(value, null)`。

⇒ **只要两个事实在同一端都没有界，就会炸。**
语料里 `data >= 0` 在**循环头**上被自己碰到一次（`intersect`），
`data < 5` 在嵌套 `if` 里被碰到一次（`merge`）—— 两条路径都通。

### 1.4 规模（实测，HEAD）

| | 数字 |
| --- | --- |
| FLOW17 家族里**分析抛异常**的桶 | **29**（共 1603 桶） |
| 引擎打出的栈 | **42** 次 |
| 别的家族 | **0**（其余 13 个家族的旧侧文件里没有一条栈） |

★ 其中 `CWE327_Use_Broken_Crypto__w32_3DES_17` 是 **TP=0 / FN=1** ——
**一个真的漏报**：分析被丢弃了，所以那条发现也没了。

---

## 2. 机制

### 2.1 改法：**两端分开算，永不拆箱**

```java
static Bounds tighter(Bounds a, Bounds b) {
    if (a == null) return b == null ? NONE : b;
    if (b == null) return a;
    return new Bounds(tighterLower(a.lower(), b.lower()),
                      tighterUpper(a.upper(), b.upper()));
}

/** The tighter lower bound: the larger one; null means "no bound". */
private static Long tighterLower(Long a, Long b) {
    if (a == null) return b;
    if (b == null) return a;
    return a >= b ? a : b;          /* ← 两端都是 Long，不拆箱 */
}

/** The tighter upper bound: the smaller one; null means "no bound". */
private static Long tighterUpper(Long a, Long b) {
    if (a == null) return b;
    if (b == null) return a;
    return a <= b ? a : b;          /* ← 两端都是 Long，不拆箱 */
}
```

★ **语义与原意完全一致**：
「两个都 null ⇒ 合并后仍是 null（= 没有界）」，
「一个 null ⇒ 取另一个」，「两个都有 ⇒ 取更紧的那个」。
唯一的差别是**不再把 null 拆箱**。

★ `a >= b` / `a <= b` 里两个操作数都是 `Long`
⇒ Java 会用 `longValue()` 做比较，**但只有在两个都不是 null 时才会走到**（前面两个 `if` 已经挡住了）
⇒ 不炸。

### 2.2 为什么**只改这里**

* 读取器是**共享的**：`BufferBoundsNarrow` / `OutOfBoundsReadNarrow` /
  `OutOfBoundsWriteNarrow` 三条窄规则都问它「这个下标在里面吗」。
  ⇒ 改一处，三条规则一起受益。
* 事实的**形状**没有变：`null` 还是「这一端没有界」。
  ⇒ 下游读 `lower()` / `upper()` 的地方**一行都不用改**。
* **不动前端**、不动规则定义、不动任何检查器。

### 2.3 保守性

「没有界」**仍然是「没有界」**：合并两份事实不会**凭空造出**一端。
⇒ 本轮**不会**把一条「不知道」的访问变成「在里面」，
也**不会**把一条「在里面」变成「不知道」。

---

## 3. 用例与测量

### 3.1 用例（`R452MatrixCases.java` 5 条 = 1 格 × 2 + 3 守卫，
外加 `IndexBoundsTest` 里的 1 条单元钉子）

| 格 / 守卫 | 形状 | 旧侧（HEAD） | 新侧 |
| --- | --- | --- | --- |
| **格** `c119-r452-missing-bound` | 同一侧的两个事实（`data < 5`、`data < 8`）在同一个块里相遇（**merge** 路径）；访问的下标**证明不了在里面** | **红**（0 条，读取器炸了） | 绿（1 条） |
| 格的安静半 | 同样的形状，但下标**两端都有界**（`data >= 0 && data < 8`）⇒ 证明得了在里面 | 绿 | 绿 |
| 守卫 `c119-r452-single-bound` | **只有一个**单边事实 ⇒ 判定不许变 | 绿（1 条） | 绿（1 条） |
| 守卫 `c119-r452-join-one-sided` | 一个 **JOIN**：同一个单边事实从两条路各来一次（**intersect** 路径，语料走的就是这条） | **红**（0 条） | 绿（1 条） |
| 守卫 `c119-r452-constant-index` | **常量**下标且装得下 ⇒ 读取器根本不用问 | 绿 | 绿 |

★ 单元钉子 `IndexBoundsTest.twoUpperBoundsMeet`：
读取器在「两份都只有上界」的事实面前**不许抛异常**，
而且要给出**更紧的那个上界**（`[no lower, 4]`）。

★ 格与守卫**各钉一条路径**：读取器把事实合并有两条路
（`merge` = 块自己的事实 + 分支的事实；`intersect` = 汇合点的两条边），
**两条路都炸**，所以两条都要钉。

### 3.2 探针（旧侧必须红）

`tmp/r453/probe_cases.py`（两侧同一套用例）：

| 侧 | 结果 |
| --- | --- |
| 旧侧（R451 快照 = HEAD） | **恰好 2 红**：`c119-r452-missing-bound-report`、`c119-r452-join-one-sided` |
| 新侧（工作树） | 6/6 全绿（含一条**上一轮**的用例 `c457-r449-static-slot`，用来证明这次没碰它） |

⇒ 旧侧红的那两条正是本轮的新能力；新侧全绿**证明得了**新代码起了作用。

### 3.3 ★ 守卫不是空守卫：把修复改坏三种方式，守卫必须红

守卫里的 `single-bound` / `constant-index` **两侧都绿**（它们钉的是「别的形状的判定不许变」），
所以「旧侧红」证明不了它们有效。于是另做一次对照：
把读取器**改坏三种方式**，各自编一份**只在本轮临时目录**的 `IndexBounds`，
放在 classpath **最前面**（工作树不动）：

| 改坏的方式 | 意思 | 哪条用例红了 |
| --- | --- | --- |
| `drop-end` | 两端只要有一端缺，就**丢掉另一端** | **格的安静半红**（读取器丢了已有的一端，本该在里面的访问被报出来） |
| `invent-end` | 两端只要有一端缺，就**造一个 0** | **格的报告半红**（读取器凭空造了下界 ⇒ 本该报的访问被吞掉） |
| `ignore-second` | 合并时**只看第一份事实** | **格的安静半红**（读取器不再合并 ⇒ 两端都有界的事实没合上） |

⇒ 报告半与安静半**各钉一个方向**：
一个钉「不许造界」，一个钉「不许丢界」；
三种改法各打中一条 ⇒ 这两条**不是摆设**。

### 3.4 模块套件 A/B（`fathom-dfa`，同一套测试类）

| 侧 | tests | successful | **failed** |
| --- | --- | --- | --- |
| 旧侧（R451 快照 = HEAD） | 3370 | 3360 | **4** |
| 新侧（R452 工作树） | 3370 | 3364 | **0** |

旧侧那 4 条红**全是本轮靶子**：
迷你用例的 report 半（1）、迷你用例的 `join-one-sided` 守卫（1）、
矩阵绿断言里的同一格（1）、单元钉子（1）—— 没有一条是别的用例变红。

### 3.5 能力矩阵 A/B

`python -u tmp/r448/matrix_ab2.py tmp/r452/cp_old tmp/r452/cp_new`：

```
cells: 1086   SAME 1085   CHANGED 1
  CHANGED c119-r452-missing-bound-report              old=0 new=1
```

矩阵登记：`MATRIX_CELLS` 534 → **535**（一格），新增绿断言
`theHundredAndThirtyEighthEditionCellsAreGreen`（断言这一格的两个半）。

### 3.6 闸门

`python -u tmp/r447/gate_chain.py`（先 `--update-baseline` 再校验）：

| | cases | as-expected | known-gaps | known-fp | tests / failures |
| --- | --- | --- | --- | --- | --- |
| R451 | 1669 | 1640 | 22 | 7 | 1703 / 0 |
| R452 | **1674** | **1645** | 22 | 7 | **1708 / 0** |

新增 5 条**全部**落在 as-expected（没有新缺口、没有新误报）。

### 3.7 ★ 两个快照只差被测代码

`tmp/r452/build_sides.py` 建完两侧之后**逐文件比对**两棵树：

```
the two sides differ only in: IndexBounds
```

⇒ 旧侧 = HEAD 的引擎 + 本轮的测试类，新侧 = 工作树；
**两个快照之间只有被测的那几个类不同** —— 差出来的数是这一轮的数。

---

### 3.8 普查（14 个家族，两侧各跑一遍）

按约定**只跑原理上会动的家族**：本轮改的是**共享的下标区间读取器**，
挂它的三条窄规则（`BufferBoundsNarrow` / `OutOfBoundsReadNarrow` /
`OutOfBoundsWriteNarrow`）都在 `all()` 注册表里 ⇒ 跑 13 个 `_ALL` 家族；
`CWE-457` 用 `uninit` 注册表（**不挂**边界读取器 ⇒ 原理上不会动）⇒ 跑它作**对照**。

| 家族 | 桶 | TP 旧 | TP 新 | FP 旧 | FP 新 | Δ |
| --- | --- | --- | --- | --- | --- | --- |
| CWE247_ALL | 18 | 18 | 18 | 0 | 0 | +0 |
| CWE256_ALL | 96 | 164 | 164 | 112 | 112 | +0 |
| CWE390_ALL | 90 | 90 | 90 | 18 | 18 | +0 |
| CWE400_ALL | 720 | 1230 | 1230 | 834 | 834 | +0 |
| CWE427_ALL | 480 | 780 | 780 | 530 | 530 | +0 |
| CWE457_UNINIT | 948 | 737 | 737 | 241 | 241 | +0 |
| CWE459_ALL | 36 | 36 | 36 | 0 | 0 | +0 |
| CWE506_ALL | 158 | 158 | 158 | 0 | 0 | +0 |
| CWE534_ALL | 36 | 36 | 36 | 0 | 0 | +0 |
| CWE606_ALL | 480 | 820 | 820 | 560 | 560 | +0 |
| CWE675_ALL | 192 | 290 | 290 | 174 | 174 | +0 |
| CWE773_ALL | 144 | 226 | 226 | 103 | 103 | +0 |
| CWE775_ALL | 144 | 234 | 234 | 116 | 116 | +0 |
| FLOW17_ALL | 1603 | 1593 | 1593 | 403 | 403 | +0 |
| **TOTAL** | **5145** | **6412** | **6412** | **3091** | **3091** | **+0** |

★ **runner 层 TP/FP 一个都没动**（ΔTP +0 / ΔFP +0）。

**口径检查**：旧侧的 14 个家族文件与**上一轮（R451）**的普查文件**逐字节相同**
（14/14 IDENTICAL）⇒ 旧侧复现了上一轮的数字，测的确实是这一轮。

**两侧逐字节比对**（`bytecheck.py`）：13 个家族 IDENTICAL，
**只有 FLOW17 DIFFERENT** —— 而它的差异**只是崩溃栈消失了**：

* 旧侧 42 条 `initFunction failed` 栈 ⇒ 新侧 **0** 条；
* 其余行 552 → 6，新侧只剩 JVM warning 与 `PROBE DONE` 标记。

**桶判定一个没动**（`diff_family.py FLOW17_ALL` → `bucket verdicts moved: 0`；
`cmp3` → TP gained 0 / TP lost 0 / FP gained 0 / FP lost 0）。

### 3.9 ★ 引擎层差异（29 个崩溃桶，单独量）

runner 层 ΔTP=0，**但引擎层不是 0**。为什么？

runner 的桶判定是**按文件**的（`countFile`）：一个桶只要**已经**被别的检查器
打成了 TP=1，再来一条落在同一个桶里的发现，它**仍然是** TP=1 ⇒ 计数不动。

⇒ 于是**单独量引擎层**：把 29 个崩溃桶的文件两侧各跑一遍，打印每个文件的**全部发现**。

| | 数字 |
| --- | --- |
| 对比的文件 | 29 |
| 发现集变了的文件 | **19** |
| **新增**的发现 | **26** |
| **丢失**的发现 | **0** |

26 条**全是** `[BufferBoundsNarrow]`（三条窄规则里的一条），分两类：

| 落点 | 条数 | 是什么 |
| --- | --- | --- |
| `..._bad` | **21** | 真的越界（分析被丢弃时它们就没了） |
| 好名字（`good1`×3、`goodB2G`×2） | **5** | 也是**找回**的发现，但落在好名字上 |

★ 那 5 条**不加分**：按 runner 的桶归属，桶已经是 TP=1，
而好名字是**短名**（`good1`），带前缀名的桶不用短名展开 ⇒ 归属不上 ⇒ 仍是 FN。
⇒ 这就是 runner 层 ΔTP=0 的原因。

#### ★★ 顺带发现：runner 侧「名字重建」的缺口（另一个机制，本轮不修）

`CWE327_Use_Broken_Crypto__w32_3DES_17` 这个桶，**引擎已经报出来了**
（`..._3DES_17_bad` 上 +1 条 `[BufferBoundsNarrow]`），**但这个桶仍然是 FN=1**。

原因在 runner 的 `CWE_PREFIXED_NAME`：它把
`CWE327_Use_Broken_Crypto__w32_3DES_17_bad(` 重建回桶名时，
把 stem 里的 `3DES` 拆成了 `3_DES` ⇒ 重建出的名字与引擎报出的名字**对不上**
⇒ 归属不上 ⇒ 算成漏报。

（`tmp/r452/name_rebuild.py` 单独验证过这个重建。）
★ 这是 **runner 的另一个机制**，另开一轮修；本轮只**记账**，不动 runner。

### 3.10 性能（**先测底噪**）

`tmp/r452/time_ab.py`：**先底噪**（旧侧对旧侧，3 遍），**再两侧**（各 2 遍），
驱动是 **FLOW17 家族**（本轮修的读取器在那里炸过）。

| 阶段 | 遍 | 用时（分钟） |
| --- | --- | --- |
| **底噪**：旧侧 vs 旧侧 | 1 | 8.03 |
| | 2 | 8.33 |
| | 3 | 5.75 |
| **A/B** 旧侧 | 1 | 6.27 |
| | 2 | 5.11 |
| **A/B** 新侧 | 1 | 6.02 |
| | 2 | 4.84 |

| | 数字 |
| --- | --- |
| **底噪**（同一份引擎对自己）的散布 max/min | **44.9%** |
| 底噪的中位数与最小值之差 | **39.7%** |
| A/B 的 min 对 min | **−5.3%** |
| A/B 的中位数对中位数 | **−4.6%** |

⇒ **本轮测不出差别。**

★ 理由有三条，缺一不可：

1. **效应比底噪小一个量级**：底噪 44.9%，效应 5.3% ⇒ 效应落在噪声里。
2. **符号不合物理**：本轮的改动是**多做工作**（把「抛异常」换成「算一遍」），
   测出来却是**新侧更快** ⇒ 这是噪声，不是效应。
3. **两个阶段的机器负载不一样**：底噪那三遍是 8.03 / 8.33 / 5.75 分钟，
   A/B 里的旧侧是 6.27 / 5.11 分钟 ⇒ 底噪是在**更挤**的机器上量的，
   两个阶段的数字本来就不该直接比。

★ **为什么底噪这么高**：另一个会话在**同一台机器**上并发跑 Plumb 的测量
（同一时刻有第二个 JVM，机器总占用 27%–81%）。
AGENTS.md 记的这台机器的底噪是 **±6%** —— 那是**没有并发**时量的。
⇒ **底噪要在同机器同负载下先量**，否则报出来的百分比没有意义。

★ 所以本轮**不报「慢了/快了百分之几」**，只写「**测不出差别**」。
## 4. 留账

* **本轮没有跑全量语料**（按约定只跑原理上会动的家族），
  ⇒ **这些数字与前几轮的全量口径不可比**。
* 本轮修的是**崩溃**，不是新形状：修好之后，那些函数的分析**恢复**了，
  于是它们身上**原本就该报**的发现**现在报出来了**（见 §3.9）。
  这是**找回**不是**新增**——引擎一直该报，只是分析被丢弃了。
* **下界不可知**的形状仍然沉默（合并只比「更紧的那一端」，
  两端都缺时仍然是「没有界」）⇒ 保守，记账。
* **runner 侧的名字重建缺口**：`3DES` 这类**含数字**的 stem 会被
  `CWE_PREFIXED_NAME` 重建成 `3_DES` ⇒ 重建出的名字与引擎报出的名字对不上
  ⇒ 归属不上 ⇒ 该桶仍是 FN=1。★ 这是**另一个机制**，留到下一轮修。
* **引擎层新增的 26 条里有 5 条落在好名字的函数上**（`good1`×3、`goodB2G`×2）：
  它们是**找回**的发现，但按桶归属**不加分**。记着这一条，
  **别把「引擎层 +26」写成「runner 层 +26」**。
* 修复后**恢复**的那 21 条 `..._bad` 上的真越界，所在的桶**早就被别的检查器**
  打成了 TP=1 ⇒ runner 层 ΔTP=0。这也是**别把引擎层数字当 runner 层数字**的一条。
* **归因的粒度**：一条发现只落在**一个**函数上（不是整条路径），
  所以「一条检测 = 四个 TP 行」那条纪律在这里**不适用** —— 本轮没有靠桶展开拿到分。

---

## 5. 下一轮

R453：**下标区间机制**（partial-init 家族：写了一半、读了全部）。
IR 里已经有现成的东西（`IndexBounds` 算出来的区间），
本轮把读取器修好之后，**R453 可以在它上面直接接线**。

★ 还有一个更大的一块留给之后：**字段级机制也要下标敏感**
（`struct` / `twointsclass` 的 partial-init，126 个桶，是剩下最大的一块）。
