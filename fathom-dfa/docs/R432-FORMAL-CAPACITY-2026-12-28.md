# R432：**被交出去的形参**也是写 —— 声明要**传递**一层

> 轮次：R432。日期：2026-12-28。上一轮：[R431](./R431-FILE-SCOPE-CAPACITY-2026-12-27.md)
> 主题：R431 留的账 ——「**形参**的容量不旅行」。
> 语料里 flow **52**（把**目的地**交给另一个函数、再交给第三个函数）整族沉默。
> 本轮修的是**读取器**（IR 形状**不变** ⇒ **IR 版本不动**，仍是 `r429`）。
> ★ 本轮**只**修「声明传递」这一条；**源是形参**（被调方说不出写多少字节）
> 与**宽的长度界**（R431 §3.3.1）是**另外两条**机制 ⇒ **留账**（§4）。

## 1. 观察：被交出去的形参，声明**断了**

### 1.1 症状（自写用例，八个探针，**旧侧先跑**）

`tmp/r432/probe/r432_q*.c`（`tmp/r432/run_probes.py` 跑两侧，**每个探针一个进程**）：

| 探针 | 形状 | 旧侧 | 新侧 | 读法 |
| --- | --- | --- | --- | --- |
| `q1` | **一跳**：容量 10 的缓冲区交给 sink，拷贝 11 | 1 ✅ | 1 ✅ | 对照：现有机制**已经**会报 |
| `q2` | 同上，容量 **11** | 0 | 0 | 孪生：装得下 ⇒ 安静是对的 |
| `q3` | **两跳**：容量 10 → `mid` 的形参 → `sink` 的形参 | 0 ❌ | **1** ✅ | ★ **本轮的靶子** |
| `q4` | 同上，容量 **11** | 0 | 0 | 孪生 |
| `q5` | **三跳** | 0 ❌ | **1** ✅ | ★ 链要**解到不动点** |
| `q6` | **源是形参**（目的地也是形参） | 0 | 0 | ★ **另一条机制**（§1.4） |
| `q7` | 一个 sink、**两个调用点**、两个容量 | 1 | 1 | 对照：判定**按调用点** |
| `q8` | 形参是**源**，目的地是**被调方自己的局部** | 1 | 1 | 对照 |

★ `q1` 与 `q3` 只差「中间那个函数**转发**了它的形参」⇒
缺口不在拷贝、不在容量，而在**声明**。

### 1.2 机制：两个声明，各管一半

R301 的机制由**两个声明**组成：

* **被调方对自己**：它往每个形参里写多少字节
  （`analyze/ParameterWriteSizes`）；
* **调用方对一次调用**：它交出去的那个缓冲区有多大
  （`checkers/memory/BufferSizeResolver`）。

★ 缺口在**第一个**声明：它**只读被调方自己的函数体**
⇒ 一个把形参**转发**给另一个 helper 的函数，对自己的形参**一句话都没有**
⇒ 调用方拿不到「这个缓冲区会被写多少字节」⇒ 静默。

★ 而**第二个**声明是好的：调用方**自己**的缓冲区有多大，它知道
（那正是 R431 修好的那一侧）。

### 1.3 修法：声明**传递**一层

函数 F 把自己的形参 i 交给被调方 G，而 G 往**它的**形参 i 里写 W 字节
⇒ **F 也往自己的形参 i 里写 W 字节**
（写只是发生在栈的更下面，事实不变）
⇒ ⇒ 声明**传递**一层 ⇒ 表**解到不动点**。

### 1.4 ★ 同一条链上的**第二个**缺口（**留账**）

`q6`：被调方把**形参**当**源**来拷贝 ⇒ 被调方**说不出**它写多少字节
（源的长度它不知道）⇒ **另一条机制** ⇒ 本轮**不混进来**，**留账**（§4）。
⇒ 语料里 flow 52 的 `memcpy` / `ncpy` 变体也是这一条
（大小是 `(strlen(source) + 1) * sizeof(char)`，**符号的**）⇒ 仍然沉默（§3.4）。
★ 而 `wchar_t` 的 `cpy 52` 是**宽**那条（R431 §3.3.1）⇒ 仍然沉默。
★ 下一轮把那一条**拆细**：它是**两个**事实（字面量的**值**是拼写、
字面量的长度进了**窄表**）**加上一个单位**（宽拷贝的**声明**按元素，
**容量**按字节）⇒ **三个**子事实，**分开数**（§4）。

## 2. 诊断与修法（**读取器**，IR 版本不动）

### 2.1 诊断表

| # | 诊断 | 位置 |
| --- | --- | --- |
| ① | 被调方关于**自己形参**的声明只读**自己**的函数体 | `analyze/ParameterWriteSizes` |
| ② | 一个**转发**形参的函数，关于那个形参**没有声明** | 同上 |
| ③ | 链可以有两跳、三跳、四跳 ⇒ 表要**解到不动点** | 同上（`program(...)`） |
| ④ | 声明是**程序级**的事实，不是**函数级**的 | `analyze/ParameterWriteSizes.Program` |

### 2.2 修法：程序级的**传递**声明表

`ParameterWriteSizes` 多了一个**程序级**的构造
（`ParameterWriteSizes.program(functions)`）：

* 起点＝每个函数**直接**的声明（现有 `of(fn)`）；
* 每轮加上「F 把形参 i 交给 G，而 G 往它的形参 i 写 W 字节」⇒
  **F 往自己的形参 i 写 W 字节**；
* 合并用 **max**（一个形参上的多次写，取最大的那次）;
* **不动点**：值只增不减，且每个值都来自某个**直接**声明 ⇒ 轮次会停。

### 2.3 ★ 为什么在**被调方**那一侧修，而不是在**调用方**那一侧

缺口在**声明**这一侧 ⇒ 修声明，**容量**那一侧一个字都不用动。
★ 而且这样一来，**判定仍然落在所有者**（那个缓冲区是谁的）：
调用方拿被调方的声明比自己拿被调方的声明**更近**
⇒ 语料上发现落在 `..._52_bad`（**持有**那个缓冲区的人），不是中间那个 helper（§3.4）。

### 2.4 ★ 为什么**不动点**

链可以有两跳、三跳、四跳（Juliet 自己就有这样的流）
⇒ 只做一轮 ⇒ 链的后半段仍然沉默
⇒ ⇒ **解到不动点**（`MAX_ROUNDS = 8`；每一轮至少多传一层，
八层足够覆盖语料里最长的链）。

### 2.5 ★ 为什么判定仍然**按调用点**

传递的是**声明**，不是**判定**：
每个调用点仍然拿**自己**的实参去比被调方的声明
⇒ 两个调用点、两个缓冲区 ⇒ 两个判定（`q7`：一个报、一个不报）✔
⇒ 矩阵的第三格（`c119-r432-formal-capacity-domains`）就是**钉这一条**的：
它在旧侧与新侧**都是 1** ⇒ 本轮**没有**把它变红，
而且如果有人用「把容量按调用点取最小」的写法来实现，它会立刻变红。

## 3. 测量

### 3.1 能力矩阵：966 半格，SAME 964 / CHANGED 2

| 半格 | 旧侧 | 新侧 |
| --- | --- | --- |
| `c119-r432-formal-capacity-report` | 0 | **1** |
| `c119-r432-formal-capacity-quiet` | 0 | 0 |
| `c119-r432-formal-capacity-chain-report` | 0 | **1** |
| `c119-r432-formal-capacity-chain-quiet` | 0 | 0 |
| `c119-r432-formal-capacity-domains-report` | 1 | 1 |
| `c119-r432-formal-capacity-domains-quiet` | 0 | 0 |

★ **动的正是本轮两个报告半格**（0 → 1）；两个**安静半格逐格未动**
⇒ 本轮没有把「装得下」的程序报出来。
★ 第三格**没有动**（旧侧 1、新侧 1）—— 这是**有意的**：
它钉的是「判定按调用点」这条性质（§2.5），它**本来就该是 1**。
★ 格数 472 → **475**（矩阵第十七版：
`theHundredAndSeventeenthEditionCellsAreGreen`）。

### 3.2 模块套件

**fathom-dfa / 旧侧**：

```
[      3195 tests found           ]
[         3 tests skipped         ]
[      3185 tests successful      ]
[         4 tests failed          ]
```

红项（4 条）：

```
=> org.opentest4j.AssertionFailedError: case c119-formalcapacity-report (CWE-119) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c119-r432-formal-capacity-report (CWE-119) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c119-r432-formal-capacity-chain-report (CWE-119) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c119-r432-formal-capacity-report produced 0 finding(s) but is pinned at 1: <none> ==> expected: <1> but was: <0>
```

**fathom-dfa / 新侧**：

```
[      3195 tests found           ]
[         3 tests skipped         ]
[      3189 tests successful      ]
[         0 tests failed          ]
```

红项：**无**。

★ 旧侧的 4 条红**全是本轮的新能力**
（2 个矩阵报告半格 + 1 个闸门用例 + 1 条矩阵断言）
⇒ 新侧**逐条转绿**，其余**逐条未动**。

### 3.3 家族普查（20 个家族）

```
family         buckets    TP0 old    TP0 new   FP>0 old   FP>0 new     +TP     +FP
CWE121_OOB        495        124        122         49         49       2       0
CWE122_OOB        593        265        254         76         76      11       0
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
TOTAL            7149        861        848       1567       1567      13       0
lost a TP: 0   lost an FP: 0
```

**7149 个桶**：+TP=**13**、+FP=**0**、丢 TP=0、丢 FP=0。

★ **两个单位都要说**（桶级归属）：
**13 个桶**从「没有真阳性」变成「有真阳性」；
**runner 层的真阳性行**多了 **51 行**
（7 个桶各 +3 行、6 个桶各 +5 行）。
桶级归属是「一条发现落在**坏侧**函数 ⇒ 整个桶的文件都算真阳性」，
所以**引擎层**的真相是「每个桶 1 条发现落在坏侧函数上」。

★ 动的**全部**落在**两个家族**：CWE121_OOB（+2 桶）、CWE122_OOB（+11 桶），
其余 **18 个家族逐位相同**（TP0、FP>0 两列都没动）⇒ 本轮**只**动了越界这一侧。

★ 动的 13 个桶（按**变体**铺开，不是按文件名字典序）：

| 家族 | 桶 | TP 行 |
| --- | --- | --- |
| CWE121_OOB | `dest_char_alloca_cpy_52` | +3 |
| CWE121_OOB | `dest_char_declare_cpy_52` | +3 |
| CWE122_OOB | `c_CWE193_char_cpy_52` | +3 |
| CWE122_OOB | `c_CWE805_int_memcpy_52` | +3 |
| CWE122_OOB | `cpp_CWE805_char_memcpy_52` | +3 |
| CWE122_OOB | `cpp_CWE805_int64_t_memmove_52` | +3 |
| CWE122_OOB | `cpp_CWE805_wchar_t_memcpy_52` | +3 |
| CWE122_OOB | `CWE131_memcpy_54` | +5 |
| CWE122_OOB | `c_CWE805_char_memcpy_54` | +5 |
| CWE122_OOB | `c_CWE805_int_memmove_54` | +5 |
| CWE122_OOB | `c_CWE805_wchar_t_memcpy_54` | +5 |
| CWE122_OOB | `cpp_CWE805_char_memmove_54` | +5 |
| CWE122_OOB | `cpp_CWE805_wchar_t_memmove_54` | +5 |

★ 这 13 个桶的共同形状：**指针穿过形参**（flow 52 / 54）——
`cpy` 家族（隐式尺寸：字符串长度 + 终止符）与
`memcpy` / `memmove` 家族（显式尺寸）**都**动了
⇒ 本轮修的**声明传递**是**声明层**的修法，**不挑**拷贝家族 ✔。
★ `cpy 52` 与 `cpy 54` 一并动 ⇒ 链有**两跳**的也有**三跳**的
⇒ 不动点（`MAX_ROUNDS = 8`）确实把链解到了底（§2.4）。
★ `int` / `int64_t` / `wchar_t` 的变体也动 ⇒ 尺寸**不是**按字符算的
（`memcpy` 的尺寸是**字节**，而容量也是**字节**）⇒ 单位一致。

### 3.4 语料上的定点探针

`tmp/r432/probe_corpus.py`（带 Juliet 头，按**变体**（拷贝族、存储方式、
宽/窄）与**flow**（52 / 45 / 05）铺开，**不**按文件名字典序取前 N）：

| 组 | 旧侧 | 新侧 |
| --- | --- | --- |
| `121 s01 窄 alloca cpy 52`（**两个 helper**） | 0 | **1** ✅ |
| `121 s02 窄 declare cpy 52`（两个 helper，声明的缓冲区） | 0 | **1** ✅ |
| `121 s02 窄 alloca memcpy 52`（两个 helper） | 0 | 0 ✗ |
| `121 s02 窄 alloca ncpy 52`（两个 helper） | 0 | 0 ✗ |
| `121 s02 宽 alloca cpy 52`（两个 helper，宽） | 0 | 0 ✗ |
| `121 s01 窄 alloca cpy 45`（对照：R431 的靶子） | 1 | 1 ✔ |
| `121 s01 窄 alloca cpy 05`（对照：同一个函数） | 1 | 1 ✔ |
| `121 s02 窄 alloca memcpy 05`（对照：同一个函数） | 1 | 1 ✔ |

★ 落点：`..._52_bad` —— 那是**持有**那个缓冲区的人（`ALLOCA(10)` 就在那儿）
⇒ 落点与 R301 的规则一致（「**调用方**是那个拥有太小的缓冲区的人」）。
★ 仍然沉默的三行**各自**是**另一条机制**：
`memcpy` / `ncpy` 是「**源的长度**被调方不知道」（大小是符号的），
**宽**的是「**宽的长度界**是数组的元素数」（R431 §3.3.1）⇒ §4。

### 3.5 口径等价

```
families compared: 20   identical: 20   identical after folding the package name: 0
THE OLD SIDE REPRODUCES THE PREVIOUS ROUND BYTE FOR BYTE
(0 family file(s) carry the package name inside a stack trace; folding it back makes them identical)
```

★ 本轮**没有**改 harness（上一轮 R431 修过跑批 harness 之后，
探针与启动脚本都已经是新包名）⇒ 20 个家族**全部逐字节相同**，
连 `FLOW17_ALL`（带栈回溯的那个）也**逐字节**相同
⇒ 折包名的比较**这次一条都用不上**（脚本仍然保留折包名的逻辑，
因为下一次改名时它还得用）。
★ 旧侧 = R431 的**新侧** ⇒ 本轮测的确实是「R431 的成果 + 本轮的改动」，
而不是一个混了别的会话改动的树。

### 3.6 闸门链

```
suite: tests=1555 failures=0 errors=0 skipped=0
  cases                    1521
  as-expected              1489
  known-gaps               25
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

★ 用例数 1547 → **1555**（本轮新增 6 个矩阵半格 + 2 个闸门用例）。
★ `known-gaps` 25、`known-false-positives` 7 **逐条未动**
⇒ 本轮**没有**把一个已知的欠账改写成「已知缺口」，
也**没有**把一条已知的误报藏起来。

### 3.7 性能：**测不出**

本轮在**两侧**之间唯一的改动是**读侧**多问一张表
（表**每个程序**建一次；语料里**每个文件**就是一个程序）
⇒ 期望的代价是「每个程序多走一遍指令」。

**先校准噪声底**（`tmp/r432/time_floor.py`，家族 `CWE121_OOB`）：
**旧侧对旧侧**的**无效**测量（改动按构造是惰性的）：

```
inert run 1: 0.98 min
inert run 2: 0.61 min
inert run 3: 0.73 min
inert side: min 0.61  median 0.73  max 0.98
the spread of an INERT measurement: 60.7% (max over min)
the median-to-min spread: 19.2%
```

⇒ **本机本方法的噪声底是 60.7%**（上一轮 R431 测到 44%）。

两侧交替计时（`tmp/r432/time_family.py`，家族 `CWE121_OOB`）：

| 侧 | min | median | max |
| --- | --- | --- | --- |
| 旧 | 0.49 | 0.59 | 0.70 |
| 新 | 0.55 | 0.57 | 0.62 |

```
min-to-min: +11.9%
median-to-median: -2.4%
```

★ **测不出**：+11.9% 与 −2.4% **都远小于 60.7% 的噪声底**，
而且**两个统计量连符号都反了**
⇒ 这是**噪声**，不是代价。
★ 教训（本轮再次确认）：**先量噪声底，再看差异**；
一个**无效**测量的跨度就能把两侧的差异整个吞掉。

## 4. 留账

* **源是形参**（`q6`）：被调方把形参当**源**拷贝 ⇒ 它**说不出**写多少字节
  ⇒ 语料里 flow 52 的 `memcpy` / `ncpy` 变体仍然沉默 ⇒ 留账。
* ★ **宽的长度界**是**数组的元素数**，不是**字符串的长度**
  （R431 §3.3.1）⇒ 语料里 flow 52 的**宽** `cpy` 变体仍然沉默 ⇒ 留账。
  ★ 本轮把这条**拆细**了（下一轮的靶子）：
  **宽**字面量的**值**是它的**拼写**（`"L\"AAAAAAAAAA\""`，13 个字符），
  而**类型**才是真相（`const wchar[11]` ＝ 10 个字符 + 终止符）；
  而且字面量的长度被记进**窄表** ⇒ **宽表**只剩数组的元素数。
* ★ **新增**一条账（本轮普查时发现的，**独立于**上面那条）：
  **宽**拷贝的**声明**（被调方说「我往这个形参写多少」）按**元素**算，
  而调用方的**容量**按**字节**算
  ⇒ **11 个元素**永远小于 **40 字节** ⇒ 宽的 flow 52 整族沉默。
  ⇒ **单位**要与**声明**的单位一致（窄拷贝没有这个问题：一个 `char` 就是一个字节）。
* **形参的容量**（R431 §4 的那条）与本轮是**两条**机制：
  R431 修的是「文件作用域指针的容量」，本轮修的是「**声明**的传递」
  ⇒ 两条**分开**、**分开**测。
* **目的地是合并出来的指针**（R430 §1.4）仍然沉默 ⇒ 本轮**未动**。
* **宽字符串字面量**：字面量的长度记在**窄表**里 ⇒ 宽的长度**不知道**
  ⇒ 留账（R430）—— 与上面「宽的长度界」是**同一条**。
* **减法**（`strlen(src) - 1`）**不折**（会下溢）⇒ 留账（R430）。
* **`fathom-style` 从 jar 里发现 0 个 AST 检查器**（R430 §3.2 的候选靶子）
  ⇒ 本轮**未动**（该轨道正被**另一轮次**盯着）。

## 5. 落点

| 文件 | 动 |
| --- | --- |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/ParameterWriteSizes.java` | 程序级**传递**声明表（`program(...)`，不动点） |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/memory/OutOfBoundsChecker.java` | `initEngine` 建表、`writeSizesOf` 读表 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R432MatrixCases.java` | 新增：矩阵 3 格 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/MiniCases.java` | 接线（两个列表都要接） |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/RuleMiniCases.java` | 闸门用例一对 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/MatrixRegressionTest.java` | 格数 472 → 475 + 本轮断言 |
| `fathom-dfa/scripts/r270_mini_case_baseline.txt` | 闸门基线 |

★ **IR 版本不动**（`r429`）：本轮只改**读取器**，IR 形状**没有**变化。
