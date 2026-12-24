# R421：*槽事实* —— 文件作用域的拷贝要继承被拷贝变量的**值**

> 轮次：R421。日期：2026-12-24。上一轮：[R420](./R420-FILE-SCOPE-COPY-INITIALIZER-2026-12-24.md)
> 主题：R420 把**文件作用域的拷贝**的初值（**它拷贝的那个变量**）放进了 IR；
> 但**空指针侧**的两张程序级表从来没读过这条边 ⇒ 拷贝的**值**和**指向**
> 都是 UNKNOWN ⇒ ① **拷贝**的指向关系读不到空指针（漏报）、
> ② 拷贝一个**持有非空值的**指针，反而被当成「来源不明 ⇒ 可能是空」（误报）。
>
> 本轮动的是**读取器**（IR 形状**不变** ⇒ **IR 版本不动**），
> 两侧**各带各的引擎**（旧侧是 R420 的引擎）。

## 1. 观察：空指针侧**看不见**拷贝的值

```c
// tmp/r421/probe/r421_gaps.c
static char *g_null      = 0;          /* 持有空指针 */
static char *g_copy_null = g_null;      /* ★ 拷贝 */
static char *g_chain_null = g_copy_null;/* ★ 拷贝的拷贝 */
static char **g_pp       = &g_null;     /* 指向 g_null 的槽 */
static char **g_pp_copy  = g_pp;        /* ★ 拷贝（指向关系） */
static char **g_pp_to_copy = &g_copy_null; /* ★ 指向**拷贝**的指针 */
static char *g_src       = "abc";       /* 持有非空的值 */
static char *g_copy_src  = g_src;       /* ★ 拷贝（非空方向） */
```

### 1.1 探针对照

| | 旧侧（R420 引擎） | 新侧（R421 引擎） |
| --- | --- | --- |
| `FINDINGS` | **3** | **4** |
| `r421_local_null`（局部的空指针） | ✅ | ✅ |
| `r421_pp_direct`（**没有**拷贝的指向关系） | ✅ | ✅ |
| `r421_pp_copy`（**拷贝**的指向关系） | 无 ❌ | ✅ |
| `r421_pp_to_copy`（**指向拷贝**的指针） | 无 ❌ | ✅ |
| `r421_copy_src_load`（读**拷贝**一个非空指针） | ⚠️ **误报** | 无 ✔ |

★ 旧侧有**一条误报**：拷贝一个持有非空值的指针，读它时引擎把它当成
「来源不明 ⇒ 可能是空」⇒ 报了一个**不存在**的空指针解引用。
★ 同形状的**控制**（直接读那个非空指针）旧侧就是安静的
⇒ 差的不是「引擎读不出非空」，是「引擎读不出**拷贝**」。

### 1.2 IR 的形状：**拷贝的初值已经在 IR 里**（R420 的成果）

`GlobalsDump` 的输出 —— **旧侧和新侧一样**：

```
GLOBAL g_null       type=char*  init=0
GLOBAL g_copy_null  type=char*  init=g_null_0      ← ★ 变量（它拷贝的那个）
GLOBAL g_chain_null type=char*  init=g_copy_null_0 ← ★ 变量
GLOBAL g_pp         type=char** init=&g_null
GLOBAL g_pp_copy    type=char** init=g_pp_0        ← ★ 变量
```

⇒ 本轮**不是** IR 缺口：**事实已经在 IR 里**，是**读取器**没读。

### 1.3 ★ 两张程序级表，两个方向

空指针侧的程序级事实有**两张表**，问的是两个问题：

| 表 | 问的问题 | 答案的形状 |
| --- | --- | --- |
| `GlobalSlotFacts` | 这个槽**持有什么值**、**指向哪个槽** | 三态（NULL / NON_NULL / UNKNOWN）+ `pointsTo` |
| `GlobalNullFacts` | 这个全局的初值**是不是非空** | 集合 `nonNullInitial` |

两张表都只读**初值是常量**的形状（地址、字符串字面量、非零数）
⇒ **初值是「另一个变量」**的形状（**拷贝**）两张表都答不上来
⇒ 拷贝的值 = UNKNOWN、拷贝的指向 = 空、拷贝的「初值非空」= 否。

### 1.4 ★ 为什么拷贝继承的是**初值**，不是「现在的值」

文件作用域的初值在**程序开始前**求值 ⇒ 拷贝持有的是**源变量那一刻的值**：

```c
static char *g_src  = "abc";   /* 非空 */
static char *g_copy = g_src;   /* 拷贝：也是非空 */
void f(void) { g_src = 0; }    /* 源变量后来被清空 */
```

⇒ `g_src` **可能**是空，`g_copy` **仍然**不是空。
⇒ 所以拷贝继承**源变量的初值**。
（`GlobalSlotFacts` 的赋值合并在初值**之后**跑 ⇒ 顺序天然对。）

### 1.5 ★ 读一个文件作用域的指针，有**两种**形状

IR 里读一个全局是**赋值**（`Assign`），不是**读槽位**（`Load`）：

```c
char *p = g_null;    /* p_0 = g_null_0   —— Assign */
char *p = *g_pp;     /* p_0 = *(q_0)    —— Load  */
```

★ 空指针侧的模型只从 `Load` / `ExtractValue` / `ArrayLoad` 推出
「这个值是空的」⇒ **Assign 那一条今天仍然沉默**。
⇒ 那是**另一个机制**（空指针侧的**地方模型**）⇒ 本轮**不动**它 ⇒ 留账（R422）。

## 2. 诊断：两处「不读拷贝」

- `GlobalSlotFacts.readInitializers`：初值是 `TacVar` 时落进最后的
  `UNKNOWN` 分支 ⇒ 拷贝的**槽值**丢了，`pointsTo` 也没有；
- `GlobalNullFacts.readInitializers`：只认 `isNonNullConstant(init)`
  ⇒ 拷贝**不在** `nonNullInitial` 里 ⇒ `isKnownNonNull(copy)` = false
  ⇒ 读拷贝的那一处落进「来源不明 ⇒ 可能是空」的兜底 ⇒ **误报**。

★ 两条路都在问「这个初值是什么形状」⇒ **一个形状一个读取器**：
新建 `GlobalCopies` 作为**唯一**读这条边的地方，两张表都问它。

## 3. 修法（**读取器**，IR 版本不动）

- **新表 `GlobalCopies`**（程序级，`ProgramTables` 持有）：
  - 读全局表里「初值是**变量**」的形状 ⇒ 记一条**拷贝边**
    （拷贝的作用域键 → 被拷贝变量的作用域键）；
  - **链一次解到底**：拷贝的拷贝的拷贝，指向**最底下**那个变量
    ⇒ 下游两张表一次就拿到答案，**不需要**不动点；
  - ★ 链长上限 32，超长的链当作**没有答案**（不是「随便挑一个」）。
- **`GlobalSlotFacts`**：每个拷贝继承**根变量**的
  **槽值**（NULL / NON_NULL / UNKNOWN）和 **`pointsTo`**；
- **`GlobalNullFacts`**：每个拷贝继承根变量的
  **「初值非空」**这个事实；★ **不继承**「被赋过空」——
  源变量后来被改成空，拷贝仍持有那个初值（§1.4）。
- **IR 版本不动**：本轮只改读取器，IR 形状**没变**
  （拷贝的初值 R420 就已经在 IR 里）⇒ `TacProgram.IR_VERSION` 仍是 `r420`。
- ★ **零效果的改动要回退**：本轮**没有**第一版；判据问的是**形状**
  （初值是谁），不是**类型**（R420 的教训：typedef 的函数指针在 IR 里是 `int*`）。

## 4. 测量

### 4.1 能力矩阵：902 半格，SAME 899 / CHANGED 3

本轮四格（CWE-476，**空指针侧**）：

| 格 | 形状 | 报告半边 | 安静半边 | 旧侧 |
| --- | --- | --- | --- | --- |
| `c476-r421-global-copy-points-to` | **拷贝**的指向关系 | 1 | 0 | 0 ❌ |
| `c476-r421-global-copy-value` | **指向拷贝**的指针 | 1 | 0 | 0 ❌ |
| `c476-r421-global-copy-load` | 读**拷贝**的值 | 1 | 0 | 安静半边 1 ❌ |
| `c476-r421-global-points-to-control` | **控制**：没有拷贝 | 1 | 0 | 1 ✅ |

- 两个报告半边 **0→1**（找回两条真阳性）；
- 一个安静半边 **1→0**（**去掉一条误报**：读一个拷贝来的非空指针）；
- **控制格 1→1** —— R323 覆盖的形状**没被改坏**；
- 其余 894 半格**逐格未动**。

★ **安静半边必须是报告半边的「同形状孪生」**：第三格的两个半边
只差「指针在链底**持有什么值**」这一件事。

### 4.2 模块套件

**fathom-dfa / 旧 侧**：

```
[      3048 tests found           ]
[         3 tests skipped         ]
[      3034 tests successful      ]
[         8 tests failed          ]
```

红项（8 条）：

```
=> org.opentest4j.AssertionFailedError: case c476-r421-global-copy-points-to-report produced 0 finding(s) but is pinned at 1: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the copy holds the value of a pointer that is not null, so the read through it is not a null dereference, got: [[HIGH] NullPtrDereference in r421_apply@<unknown>: PointerUse reached MaybeNull  [Z3 counterexample: {}]] ==> expected: <0> but was: <1>
=> org.opentest4j.AssertionFailedError: the copy points at the same variable the pointer it copies points at, so the read reaches the null pointer, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the copy holds what the variable it copies holds, so the pointer to the copy reaches the null pointer, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c476-globalcopy-report (CWE-476) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c476-r421-global-copy-points-to-report (CWE-476) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c476-r421-global-copy-value-report (CWE-476) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c476-r421-global-copy-load-quiet (CWE-476) expected 0 finding(s) but got 1: PointerUse reached MaybeNull ==> expected: <0> but was: <1>
```

**fathom-dfa / 新 侧**：

```
[      3048 tests found           ]
[         3 tests skipped         ]
[      3042 tests successful      ]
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
★ 拷贝这个形状在语料里**不存在**：C 的静态初值必须是常量表达式，`static char *g_copy = g_src;` 编译器会报错 ⇒ 两侧**逐桶相同**是**预期**，不是「没测到」。
⇒ 本轮的效果由**自写用例**承担（§4.1），语料只作「没有回退」的额外证据。

### 4.4 口径等价

```
families compared: 15   identical: 15
THE OLD SIDE REPRODUCES THE PREVIOUS ROUND BYTE FOR BYTE
```

### 4.5 闸门链

```
suite: tests=1469 failures=0 errors=0 skipped=0
  cases                    1435
  as-expected              1403
  known-gaps               25
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

## 5. 留账

- **读一个文件作用域的指针**（`char *p = g_null; *p = 'x';`）今天仍然沉默：
  那是**赋值**（`Assign`）而不是**读槽位**（`Load`），
  而模型只从 `Load` / `ExtractValue` / `ArrayLoad` 推出「这个值是空的」
  ⇒ **另一个机制**（空指针侧的**地方模型**）⇒ 留账（**R422**）。
  ★ 这一条是**标准 C** 的形状，比拷贝那一条更值钱。
- **跨 TU 的拷贝**：前端只认**本 TU 的**文件作用域变量
  ⇒ 拷贝一个**别的 TU** 的指针仍然没有来源 ⇒ 留账。
- **拷贝这个形状不是标准 C**：C 的静态初值必须是常量表达式，
  `static char *g_copy = g_src;` 编译器会报错 ⇒ 语料里**没有**这个形状
  ⇒ 普查两侧**逐桶相同**是**预期**，不是「没测到」。
  ⇒ 本轮的能力由**自写用例**承担（§4.1）。
- **拷贝的链**：一次解到底，链长上限 32 ⇒ 超长的链当作没有答案。
- **空指针侧的兜底**（读一个来源不明的指针）依然保守：
  它会报「可能是空」⇒ 拷贝这一条修好后，**兜底**仍然覆盖别的形状。

## 6. 落点

| 文件 | 作用 |
| --- | --- |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/pointer/GlobalCopies.java` | **新**：程序级的拷贝边，链一次解到底 |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/pointer/GlobalSlotFacts.java` | 拷贝继承根变量的槽值与指向 |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/pointer/GlobalNullFacts.java` | 拷贝继承根变量的「初值非空」 |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/pointer/ProgramTables.java` | 持有新表 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R421MatrixCases.java` | **新**：矩阵第一百零七版（4 格） |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R421GlobalCopySlotTest.java` | **新**：本轮的定向用例 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/RuleMiniCases.java` | CWE-476 规则用例（拷贝） |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/MiniCases.java` | 接线新格 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/MatrixRegressionTest.java` | 格数 439→443、NULL_LINE 加 4 格、本轮绿断言 |
| `fathom-dfa/scripts/r270_mini_case_baseline.txt` | 闸门基线 |
