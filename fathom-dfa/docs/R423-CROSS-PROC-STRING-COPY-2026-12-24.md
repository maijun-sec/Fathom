# R423：*拷贝的长度* —— 被调方拷**字符串**时，长度不是参数，是**源串的长度**

> 轮次：R423。日期：2026-12-24。上一轮：[R422](./R422-FILE-SCOPE-SLOT-NULL-2026-12-24.md)
> 主题：跨过程越界检查的**两半**里，被调方那半只会说
> 「我往形参里写了**参数**那么多字节」⇒ 而 `strcpy` **没有长度参数**
> ⇒ 它的长度是**源串的长度**，被调方**知道**、调用方**不知道**
> ⇒ 一个把长串拷进调用方小缓冲区的帮手**沉默**。
>
> 本轮动的是**读取器**（IR 形状**不变** ⇒ **IR 版本不动**），
> 两侧**各带各的引擎**（旧侧是 R422 的引擎）。

## 1. 观察：**越界侧**看不见「被调方拷了多少字节」

```c
// tmp/r423/probe/r423_gaps.c
static void r423_fill_const(char *buf) {   /* 长度是常量 */
  char src[32]; memset(src, 'C', 32);
  memcpy(buf, src, 20);
}
static void r423_fill_size(char *buf) {    /* 长度是源的大小 */
  char src[32]; memset(src, 'C', 32);
  memcpy(buf, src, sizeof(src));
}
static void r423_fill_str(char *buf) {     /* ★ 长度是源串的长度 */
  char src[100]; memset(src, 'C', 99); src[99] = '\0';
  strcpy(buf, src);
}
void r423_str_small(void) { char buf[10];  r423_fill_str(buf); }   /* ★ 溢出 */
void r423_str_big(void)   { char buf[200]; r423_fill_str(buf); }   /* 安静 */
```

### 1.1 探针对照

| | 旧侧（R422 引擎） | 新侧（R423 引擎） |
| --- | --- | --- |
| `FINDINGS` | **3** | **4** |
| `r423_const_small`（跨过程 memcpy，常量长度） | ✅ | ✅ |
| `r423_size_small`（跨过程 memcpy，源的大小） | ✅ | ✅ |
| `r423_local`（**同函数**的 strcpy） | ✅ | ✅ |
| `r423_str_small`（跨过程 **strcpy**） | 无 ❌ | ✅ |
| `r423_const_big` / `r423_size_big` / `r423_str_big` | 安静 ✔ | 安静 ✔ |

★ 旧侧**已经**能报「被调方拷**常量**那么多字节」（R318 的形状）
⇒ 那条路是**通的**；缺的是**长度不是参数**的那一族。

### 1.2 跨过程越界检查的**两半**

| 半 | 谁 | 问什么 | 在哪 |
| --- | --- | --- | --- |
| **摘要** | **被调方** | 我往你的形参 0 里写了**多少字节**？ | `ParameterWriteSizes` |
| **绑定** | **调用方** | 我传进去的缓冲区有**多大**？ | `OutOfBoundsChecker.checkCalleeWriteSize` |

★ 两半**必须用同一把尺子**：摘要说「100 字节」，调用方的缓冲区是 10 字节
⇒ **溢出落在调用方**（谁传的谁负责）。

### 1.3 ★ 拷贝的长度有**两种**

```c
memcpy(buf, src, 20);   /* 长度是【参数】：调用方一眼看得到 */
strcpy(buf, src);       /* 长度是【源串的长度】：调用方看不到 */
```

★ `strcpy` / `wcscpy` **没有长度参数** ⇒ 它写的字节数 = 源串长度 + 1（结尾 NUL）
⇒ 这个数**被调方知道**（源串是它自己的东西）⇒ 摘要**可以**说出来
⇒ 以前摘要**只认参数** ⇒ 这一族**一个字都没说** ⇒ 调用方**无从比较**。

★ 注意摘要给的是**最坏情况**（上界 + 结尾 NUL），**不是**精确长度
⇒ 调用方的规矩是「**最坏情况装不下**就报」
⇒ 这与**同函数**的检查**同一把尺子**（那里也是拿上界去比容量）。

### 1.4 ★ `strcat` 为什么**不算**

```c
strcat(buf, src);       /* 追加：写多少取决于 buf 【已经】有多少 */
```

★ 追加要写多少，取决于**目标缓冲区里已经有什么** ⇒ 那是**调用方**的事
（调用方知道自己的缓冲区里放了什么）⇒ 被调方**说不了** ⇒ 本轮**不算**它
⇒ 摘要这句话**保持为真**。

### 1.5 ★ 「被调方知道源串有多长」这件事**已经有读取器**

`StringBoundTracker` 早就回答「这个函数里这个字符串**最多**多长」
（`memset` 的长度、`fgets` 的长度、栈数组的 N-1、字符串字面量的长度）。

★ 但它住在 `checkers.memory` 包里，而要问它的 `ParameterWriteSizes`
住在 `analyze` 包 ⇒ **框架依赖规则**，违反 R305 的布局纪律
⇒ 本轮把它**搬进 `analyze`**（纯粹的搬家，不改行为），
框架才问得到它。

## 2. 诊断：一处「长度只认参数」

- **`ParameterWriteSizes.of(fn)`**：拷贝的大小**只**从**大小参数**取
  （`sizeArgumentOf`：`memcpy` / `memmove` / `strncpy` / `strncat` 家族 ⇒ 参数 2）
  ⇒ `strcpy` / `wcscpy` 落在 `sizeArgumentOf` 的 **-1**（「不是一个有界大小的拷贝」）
  ⇒ 这一族**整个跳过** ⇒ 被调方**什么也不说**。

⇒ 本轮给摘要加**第二个答案**：拷贝的大小不是参数时，它**问源串**。

## 3. 修法（**读取器** + 一次搬家，IR 版本不动）

- **`StringBoundTracker` 搬到 `io.github.maijunsec.fathom.dfa.analyze`**：
  - 它是**共享读取器**（三个检查器在用）⇒ 按 R305 的布局，读取器住 `analyze`；
  - 类变 `public`、`forFunction` / `strlenBoundOf` / `wcslenBoundOf` 变 `public`、
    `UNKNOWN_BOUND` 变 `public`；
  - ★ **纯搬家**：行为一个字没改 ⇒ 旧侧保留**旧位置**的类文件，
    新侧删掉旧位置、编译新位置（两个 class 文件**不同路径**）。
- **`ParameterWriteSizes`**：
  - 新增 `stringCopySize(name, c, bounds, fn)`：拷贝的**大小不是参数**时，
    问**被调方自己的**字符串上界（`strlenBoundOf` / `wcslenBoundOf`），
    **+1**（结尾 NUL）⇒ 被调方能说出「我**最多**写了多少字节」；
  - ★ 这个数是**最坏情况**，**不是**精确长度
    ⇒ 调用方的规矩是「**最坏情况装不下**就报」
    ⇒ 与**同函数**的检查（`strlenBound >= 容量`）**同一把尺子**；
  - ★ 只算 `strcpy` / `wcscpy`（**不算 `strcat`**，见 §1.4）；
  - ★ 上界**不可知**（`UNKNOWN_BOUND`）⇒ 返回 `null` ⇒ **不说**（保守）；
  - 跟踪器**按需**建（只有走到这一族才建）。
- **IR 版本不动**：本轮只改读取器，IR 形状**没变** ⇒ `TacProgram.IR_VERSION` 仍是 `r420`。
- ★ **一个形状一个读取器**：没有另写第二套「字符串长度」的算法
  —— 摘要**问**既有的跟踪器，不是自己算。

## 4. 测量

### 4.1 能力矩阵：914 半格，SAME 913 / CHANGED 1

本轮两格（CWE-119，**越界侧**）：

| 格 | 形状 | 报告半边 | 安静半边 | 旧侧 |
| --- | --- | --- | --- | --- |
| `c119-r423-cross-proc-strlen` | 跨过程 **strcpy**（长度来自源串） | 1 | 0 | 0 ❌ |
| `c119-r423-cross-proc-strlen-control` | **控制**：跨过程 memcpy（长度是参数） | 1 | 0 | 1 ✅ |

- 报告半边 **0→1**（找回一条真阳性）；
- 安静半边 **0→0**（同形状孪生：只差调用方缓冲区**多大**）；
- **控制格 1→1** —— R318 的形状**没被改坏**；
- 本轮占 **4 个半格**（两格 × 两半）⇒ 其余 **910 半格逐格未动**。

### 4.2 模块套件

**fathom-dfa / 旧 侧**：

```
[      3078 tests found           ]
[         3 tests skipped         ]
[      3068 tests successful      ]
[         4 tests failed          ]
```

红项（4 条）：

```
=> org.opentest4j.AssertionFailedError: case c119-r423-cross-proc-strlen-report produced 0 finding(s) but is pinned at 1: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the callee copies ninety-nine characters and their terminator into the caller's ten-byte buffer, so the call is the overflow, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c119-crossprocstrlen-report (CWE-119) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c119-r423-cross-proc-strlen-report (CWE-119) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
```

**fathom-dfa / 新 侧**：

```
[      3078 tests found           ]
[         3 tests skipped         ]
[      3072 tests successful      ]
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

★ **本轮改的是「越界侧」** ⇒ 普查的家族集必须是**挂 OOB 检查器**的家族
⇒ **桶级这 5 个**（CWE-121 / 122 / 124 / 126 / 127），用 **stride 10** 抽样
（这 5 个家族一共 16414 个桶 ⇒ 抽样后 ~1641 个/侧）；
★ 另外 15 个家族挂的是 **null 检查器**，本轮的改动**只在 OOB 检查器的路径上**
⇒ 它们**原理上不会动** ⇒ **故意留作口径校验**（旧侧必须逐字节复现上一轮的数字）。

```
family         buckets    TP0 old    TP0 new   FP>0 old   FP>0 new     +TP     +FP
CWE121_OOB        495        279        279         43         43       0       0
CWE122_OOB        593        340        340         77         77       0       0
CWE124_OOB        205        154        154          1          1       0       0
CWE126_OOB        146        103        103         11         11       0       0
CWE127_OOB        205        172        172         17         17       0       0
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
TOTAL            7149       1091       1091       1562       1562       0       0
lost a TP: 0   lost an FP: 0
```

**7149 个桶**：+TP=0、+FP=0、丢 TP=0、丢 FP=0。

★ **这 5 个家族挂的是 OOB 检查器** —— 桶级这一段量的就是**越界侧**，而本轮动的正是**越界侧** ⇒ 这一段是本轮的**证据**。
★ 另外 15 个家族挂的是 null 检查器，它们**不能动**（本轮的改动只在 OOB 检查器的路径上），但它们是**口径校验**：旧侧必须逐字节地复现上一轮的数字。
⇒ 本轮的效果由**自写用例**承担（§4.1），语料只作「没有回退」的额外证据。

### 4.4 口径等价

```
families compared: 15   identical: 15
THE OLD SIDE REPRODUCES THE PREVIOUS ROUND BYTE FOR BYTE
```

★ 口径校验比的是**上一轮跑过的那 15 个家族**（挂 null 检查器的那一套）
⇒ 旧侧**逐字节**复现了上一轮的数字 ⇒ 换 harness 没有换口径。
★ 本轮**新加**的 5 个 OOB 家族**上一轮没有跑过** ⇒ 它们**没有**可比对的数字
⇒ 它们的「没动」是**两侧互比**（旧侧 vs 新侧），不是与上一轮比。

### 4.5 闸门链

```
suite: tests=1485 failures=0 errors=0 skipped=0
  cases                    1451
  as-expected              1419
  known-gaps               25
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

## 5. 留账

- **`strcat` 不算**（§1.4）：追加的长度取决于目标**已经**有多少 ⇒ 那是调用方的事
  ⇒ 这一族**仍然沉默** ⇒ 留账。
- **上界不可知就不说**：源串的长度**不可知**（比如从一个来路不明的指针来的）
  ⇒ 摘要**不给数字** ⇒ 调用方**无从比较** ⇒ 这一族**仍然沉默** ⇒ 留账。
- **只算 `strcpy` / `wcscpy`**：`strncpy` / `strncat` 走**参数**那条路（早就有），
  `sprintf` / `snprintf` 之类的**格式化**拷贝**没有**进摘要 ⇒ 留账。
- **`strcpy_s` 这种「带缓冲区的安全变体」落在这族里**（第三个参数是
  **目标的大小**，不是长度）⇒ 摘要会把它当成「长度来自源」的拷贝
  ⇒ 可能**多报**。
  ★ 这不是本轮引入的：**同函数**的检查用的是**同一个判据**
  （`low.startsWith("strcpy")`）⇒ 摘要跟的是引擎**自己**的规矩
  ⇒ 两处**一致** ⇒ 留账（要修就两处一起修）。
- **宽字符**：`wcscpy` 走同一套逻辑，但摘要数的是**宽字符个数**，
  而写入的**字节数**是它的 **2 或 4 倍** ⇒ 摘要给「**元素个数**」、
  调用方的容量是**字节** ⇒ 这个比较**偏保守**（**少报**，不会多报）
  ⇒ 这一族**只到元素粒度** ⇒ 留账。
  ★ **同函数**的检查**也是**这么比的（那里的注释写着
  「`strlenBound` 数的是字符，`boundBytes` 数的是字节」）⇒ 两处**一致**。
- **被调方拷的是自己的形参时，它仍然说不出长度**：
  `void fill(char *dst, char *src) { strcpy(dst, src); }`
  ⇒ 被调方**不知道** `src` 多长（那是**调用方**的东西）
  ⇒ 摘要**不给数字** ⇒ 这一族**仍然沉默**。
  ⇒ 要解决它，得让摘要说「**关系**」（param0 装的是 param1 的内容），
  而不是「**数字**」⇒ 那是**另一种机制**，留账。
- **同一个跟踪器、同一个上界**：摘要给的是跟踪器的**上界**（不是精确长度）
  ⇒ 判据是「**最坏情况装不下**就报」⇒ 与**同函数**的检查**同一把尺子**
  ⇒ 这是既有跟踪器的性质，本轮**沿用**。

## 6. 落点

| 文件 | 作用 |
| --- | --- |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/StringBoundTracker.java` | **搬**：`checkers.memory` → `analyze`；类与方法变 `public`（纯搬家） |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/ParameterWriteSizes.java` | 新增 `stringCopySize`：拷贝的大小不是参数时，问**源串**的上界 |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/memory/OutOfBoundsChecker.java` | 只补 import（读取器搬家） |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/memory/BufferBoundsNarrowChecker.java` | 只补 import（读取器搬家） |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/memory/BufferSizeResolver.java` | 只补 import（读取器搬家） |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/package-info.java` | 共享读取器清单里加上跟踪器 |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/memory/package-info.java` | 文档里的链接跟到新位置 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R423MatrixCases.java` | **新**：矩阵第一百零九版（2 格） |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R423CrossProcStringCopyTest.java` | **新**：本轮的定向用例（6 例） |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/memory/Cwe193R41DebugTest.java` | import 跟着读取器搬家 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/RuleMiniCases.java` | CWE-119 规则用例（跨过程字符串拷贝） |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/MiniCases.java` | 接线新格 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/MatrixRegressionTest.java` | 格数 447→449、本轮绿断言 |
| `fathom-dfa/scripts/r270_mini_case_baseline.txt` | 闸门基线 |
