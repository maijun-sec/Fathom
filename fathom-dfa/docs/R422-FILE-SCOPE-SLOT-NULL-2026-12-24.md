# R422：*槽事实* —— 文件作用域的槽**处处为空**时，拷贝它就是空指针

> 轮次：R422。日期：2026-12-24。上一轮：[R421](./R421-GLOBAL-COPY-SLOT-2026-12-24.md)
> 主题：R421 留的账 —— 「读一个文件作用域的指针进局部」降成的是**赋值**
> （`Assign`），而空指针侧只从 `Load` / `ExtractValue` / `ArrayLoad`
> 推出「这个值是空的」⇒ 标准 C 里最简单的空指针解引用**沉默**。
> 本轮把这条补上：**槽处处为空 ⇒ 它的拷贝处处为空**。
>
> 本轮动的是**读取器**（IR 形状**不变** ⇒ **IR 版本不动**），
> 两侧**各带各的引擎**（旧侧是 R421 的引擎）。

## 1. 观察：**空指针侧**看不见「槽里就是空」

```c
// tmp/r422/probe/r422_gaps.c
static char *g_null    = 0;        /* 初值就是空指针，且没人写它 */
static char *g_src     = "abc";    /* 持有非空的值 */
static char *g_copy    = g_null;   /* ★ 拷贝（R421 的机制在这里会合） */
static char *g_written;            /* 别的函数把它写成空 */
static char *g_late    = 0;        /* 初值空，后来被写成非空 */
static char *g_unknown;            /* 值不可知 */
```

### 1.1 探针对照

| | 旧侧（R421 引擎） | 新侧（R422 引擎） |
| --- | --- | --- |
| `FINDINGS` | **2** | **4** |
| `r422_local`（局部的空指针） | ✅ | ✅ |
| `r422_written`（全局**被写成空**） | ✅ | ✅ |
| `r422_direct`（全局**初值就是空**） | 无 ❌ | ✅ |
| `r422_copy`（**拷贝**一个初值就是空的全局） | 无 ❌ | ✅ |
| `r422_src`（同形状，全局持有非空值） | 安静 ✔ | 安静 ✔ |
| `r422_late`（初值空，后来被写成非空） | 安静 ✔ | 安静 ✔ |
| `r422_unknown`（值不可知） | 安静 ✔ | 安静 ✔ |

★ 旧侧**已经**能报「全局在别处被写成空」⇒ 那条路是**通的**；
缺的是**另一半**：全局**从一开始**就是空的，而且**没人写它**
⇒ 那时全局**从头到尾**都是空的 ⇒ 它的拷贝也是。

### 1.2 IR 的形状：读一个全局是**赋值**

```c
char *p = g_null;    /* p_0 = g_null_0   —— Assign */
*p = 'x';            /* *(p_0) = 'x'      —— Store 穿过 p_0 */
```

★ 因为 `p_0` **有定义**（那条 `Assign`），检查器的**保守兜底**
（「这个指针的来源 IR 里没写 ⇒ 也许为空」）**不会触发**
⇒ 这条指针只能靠「它确实是空的」来判 ⇒ 而这条事实**没人读**。

### 1.3 ★ 检查器里已经有「全局桥」—— 它答的是**另一个问题**

`NullPtrDereferenceChecker` 里早就有一段「全局桥」：

> 全局在**程序的某处**被写成空 ⇒ **拷贝**它的局部也是空。

★ 它答的是「**可能**为空」：全局被写成空**可能**发生在这次读**之前**，
也可能没发生 ⇒ 拷贝**也许**是空 ⇒ 报出来。
⇒ 一个**初值就是空、而且没人写**的全局**不在这张表里**
（它从来没被「写成空」过）⇒ 它的拷贝不被判为空。

⇒ 所以本轮要问的是**另一个事实**：「这个槽**处处**是空吗？」

### 1.4 ★「可能为空」与「处处为空」是两个事实

| 事实 | 问的问题 | 判据 |
| --- | --- | --- |
| **可能为空** | 这个槽**会不会**是空？ | 初值非空、别处被写成空 ⇒ **会** |
| **处处为空** | 这个槽**从头到尾**是空吗？ | 初值就是空（或是零初始化）**且**没有任何一次写入写进非空的值 |

★ 两者都叫「空」，混用就在**正确的程序**上造**误报**：
一个全局初值是 `"abc"`、被别处写成 `0` ⇒
「可能为空」成立（读它可能是空），
「处处为空」**不成立**（它一开始不是空）⇒
拿「可能为空」当「处处为空」用 ⇒ 就会把一个**持有地址**的全局
当成空指针 ⇒ 误报。

★ 而且**语料自己就否掉了「可能为空」这个读法**：
CWE-476 的 **45 号变体**（"data passed as a static global variable"）
里，好的一侧是这样的：

```c
static char *goodG2BData;          /* 零初始化 ⇒ 初始值是空指针 */
void goodG2B(void) { char *d = "Good"; goodG2BData = d; }   /* 后来写成非空 */
static void goodG2BSink(void) {
  char *data = goodG2BData;        /* ★ 本轮的形状 */
  printHexCharLine(data[0]);       /* 好的一侧不该报 */
}
```

⇒ 这个全局**初始值是空**（零初始化）⇒ 按「可能为空」来判 ⇒ 拷贝就是空指针
⇒ 好的一侧会变成**误报**。
⇒ 所以这一条只能按**「处处为空」**来判。

### 1.5 ★ 全局的初值有**两种**形状

```c
static char *g_a = 0;   /* IR 里有初值（空指针常量） */
static char *g_b;       /* IR 里【没有】初值：静态存储期 ⇒ 零初始化 ⇒ 空指针 */
```

★ 两条路在 IR 里**不一样**（一条有初值、一条没有）⇒ 矩阵里占**两格**。

## 2. 诊断：两处「读不到槽的空」

- **`GlobalSlotFacts`** 的合并值回答的是「**可能**为空」：
  它的 `NULL` 分支**只看写入**，不看初值
  ⇒ 「初值非空 + 别处写成空」也判成「空」⇒ **不能**当「处处为空」用；
- **检查器的全局桥**只看「**被写成空**」的那张表
  ⇒ 「初值就是空、没人写」的全局**不在这张表里**。

⇒ 两个事实各归各的表；本轮给**槽事实表**加**第二个答案**，
让全局桥**多问一句**。

## 3. 修法（**读取器**，IR 版本不动）

- **`GlobalSlotFacts`**：
  - 新增 `nullThroughoutGlobals()`：**初值是空、且每一次写入写的也是空**
    ⇒ 这个槽**处处为空**；读法在**合并之前**（合并会把初值覆盖掉）；
  - ★ 合并值的语义**写进文档**：`Value.NULL` 是「**可能**为空」，
    `Value.NON_NULL` 是「**从不**为空」——枚举的说明从「持有空指针」
    改成「可能持有空指针」，让两个答案**不重名**；
- **`NullPtrDereferenceChecker`** 的全局桥：判据多问一句
  `nullSlots.contains(key)` ⇒ 局部拷贝是空指针；
  ★ **扩展那一个读取器**，不在别处另写一条 `Assign` 规则
  （同一个形状两个判定 ⇒ 报告可能重复也可能互相抵消）；
- **IR 版本不动**：本轮只改读取器，IR 形状**没变** ⇒ `TacProgram.IR_VERSION` 仍是 `r420`。

## 4. 测量

### 4.1 能力矩阵：910 半格，SAME 907 / CHANGED 3

本轮四格（CWE-476，**空指针侧**）：

| 格 | 形状 | 报告半边 | 安静半边 | 旧侧 |
| --- | --- | --- | --- | --- |
| `c476-r422-global-slot-null` | 初值**就是空指针** | 1 | 0 | 0 ❌ |
| `c476-r422-global-slot-zero` | **没有**初值（零初始化） | 1 | 0 | 0 ❌ |
| `c476-r422-global-slot-copy` | **拷贝**一个处处为空的全局 | 1 | 0 | 0 ❌ |
| `c476-r422-global-written-control` | **控制**：全局被写成空（旧桥） | 1 | 0 | 1 ✅ |

- 三个报告半边 **0→1**（找回三条真阳性）；
- 三个安静半边 **0→0**（同形状孪生：只差槽里**持有什么值**）；
- **控制格 1→1** —— 旧桥**没被改坏**，而且它答的是**另一个事实**；
- 其余 902 半格**逐格未动**。

### 4.2 模块套件

**fathom-dfa / 旧 侧**：

```
[      3065 tests found           ]
[         3 tests skipped         ]
[      3051 tests successful      ]
[         8 tests failed          ]
```

红项（8 条）：

```
=> org.opentest4j.AssertionFailedError: case c476-r422-global-slot-null-report produced 0 finding(s) but is pinned at 1: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the copy took the value of the variable it copies when the program started, and that value is the null pointer, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the slot holds the null pointer wherever the program is, so the copy of it is the null pointer, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: an object with static storage duration is zero-initialised, and a zero-initialised pointer is the null pointer, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c476-globalslot-report (CWE-476) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c476-r422-global-slot-null-report (CWE-476) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c476-r422-global-slot-zero-report (CWE-476) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c476-r422-global-slot-copy-report (CWE-476) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
```

**fathom-dfa / 新 侧**：

```
[      3065 tests found           ]
[         3 tests skipped         ]
[      3059 tests successful      ]
[         0 tests failed          ]
```

红项：**无**。

**fathom-tac / 旧 侧**：

```
[       383 tests found           ]
[         0 tests skipped         ]
[       383 tests successful      ]
[         0 tests failed          ]
```

红项：**无**。

**fathom-tac / 新 侧**：

```
[       383 tests found           ]
[         0 tests skipped         ]
[       383 tests successful      ]
[         0 tests failed          ]
```

红项：**无**。


### 4.3 家族普查

★ **本轮改的是「空指针侧」** ⇒ 普查的家族集必须是**挂 null 检查器**的家族
⇒ **桶级这 15 个**（R397 起的那一套，与前几轮口径一致）。
★ driver 级那 6 个家族挂的是**污点检查器**，本轮**一行污点侧的代码都没动**
⇒ 它们**原理上不会动** ⇒ **故意没跑**（不是漏跑）。

```
family         buckets    TP0 old    TP0 new   FP>0 old   FP>0 new     +TP     +FP
CWE247_ALL         18          0          0          0          0       0       0
CWE256_ALL         96          0          0         44         44       0       0
CWE390_ALL         90          0          0         18         18       0       0
CWE400_ALL        720          0          0        327        327       0       0
CWE427_ALL        480          0          0        230        230       0       0
CWE459_ALL         36          0          0          0          0       0       0
CWE476_NULL       348          0          0          0          0       0       0
CWE506_ALL        158          0          0          0          0       0       0
CWE534_ALL         36          0          0          0          0       0       0
CWE606_ALL        480          0          0        220        220       0       0
CWE675_ALL        192         27         27         72         72       0       0
CWE690_NULL       960          0          0          0          0       0       0
CWE773_ALL        144          6          6         49         49       0       0
CWE775_ALL        144          0          0         50         50       0       0
FLOW17_ALL       1603         10         10        403        403       0       0
--------------------------------------------------------------------------------------------
TOTAL            5505         43         43       1413       1413       0       0
lost a TP: 0   lost an FP: 0
```

**5505 个桶**：+TP=0、+FP=0、丢 TP=0、丢 FP=0。

★ **这 15 个家族挂的是 null 检查器** —— 桶级这一段量的就是**空指针侧**，而本轮动的正是**空指针侧** ⇒ 这一段是本轮的**证据**。
★ 本轮的形状在语料里**几乎不存在**：这 15 个家族里的文件作用域指针**没有一个带初值**，「初值就是空、而且没人写它」的形状因此**一个也没有** ⇒ 两侧**逐桶相同**是**预期**，不是「没测到」。
⇒ 本轮的效果由**自写用例**承担（§4.1），语料只作「没有回退」的额外证据。

### 4.4 口径等价

```
families compared: 15   identical: 15
THE OLD SIDE REPRODUCES THE PREVIOUS ROUND BYTE FOR BYTE
```

### 4.5 闸门链

```
suite: tests=1479 failures=0 errors=0 skipped=0
  cases                    1445
  as-expected              1413
  known-gaps               25
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

## 5. 留账

- **流敏感性**：全局**初值是空、后来被写成非空**，
  读它时它**也许**是空（写还没跑）——本轮**不报**。
  ⇒ 槽事实表不是流敏感的，「写之前的那一刻」它答不出来 ⇒ 留账。
- **「处处为空」只判写入的值**：写入一个**来路不明**的值
  （比如 `g = f();`）⇒ 槽变成 UNKNOWN ⇒ 不报。
  ⇒ 保守方向，代价是漏报。
- **跨 TU 的全局**：判据问的是**作用域键**。
  外部链接的全局，键里**不带文件**（`global#name`）
  ⇒ 在**同一个分析范围**里的两个 TU 说的是**同一个对象** ⇒ 这条路是通的。
  ★ 但一个**定义在分析范围之外**的 TU 里的全局 ⇒ 引擎只看见**声明**
  ⇒ 声明没有初值 ⇒ 当成**零初始化** ⇒ 当成空指针 ⇒ **可能误报**。
  ⇒ 这是**分析范围**的边界，不是事实的边界 ⇒ 留账。
- **非空方向在本形状上不可观测**：全局**从不**为空 ⇒ 它的拷贝不是空指针，
  但这条事实**没有可观测的效果**（保守兜底要求指针**没有定义**，
  而拷贝**有**定义）⇒ 本轮**不实现**，免得加一条**零效果**的规则。
- **空指针侧的兜底**（读一个来源不明的指针）依然保守：
  它会报「可能是空」⇒ 本轮补的这一条**不覆盖**那个形状。

## 6. 落点

| 文件 | 作用 |
| --- | --- |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/pointer/GlobalSlotFacts.java` | 新增「处处为空」这个答案；合并值的语义写进文档 |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/memory/NullPtrDereferenceChecker.java` | 全局桥多问一句「这个槽处处为空吗」 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R422MatrixCases.java` | **新**：矩阵第一百零八版（4 格） |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R422FileScopeSlotNullTest.java` | **新**：本轮的定向用例 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/RuleMiniCases.java` | CWE-476 规则用例（槽） |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/MiniCases.java` | 接线新格 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/MatrixRegressionTest.java` | 格数 443→447、NULL_LINE 加 4 格、本轮绿断言 |
| `fathom-dfa/scripts/r270_mini_case_baseline.txt` | 闸门基线 |
