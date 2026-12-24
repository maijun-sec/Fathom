# R431：**容量**要旅行 —— 文件作用域指针背后的缓冲区有多大

> 轮次：R431。日期：2026-12-27。上一轮：[R430](./R430-LENGTH-PLUS-ONE-2026-12-26.md)
> 主题：R430 留的账 ——「**容量**没有跟着走」。
> 语料里那一族（把**目的地**交给**另一个函数**／**另一个源文件**：
> flow 45/52/66/68）**整族沉默**。
> 本轮修的是**读取器**（IR 形状**不变** ⇒ **IR 版本不动**，仍是 `r429`）。
> ★ 本轮**只**修**一级**（容量从**写者**到**拷贝点**直接旅行）；
> **两级链**（形参 ← 实参 ← 全局指针）是**另一条机制** ⇒ **留账**（§4）。

## 1. 观察：**容量**没有跟着走

### 1.1 症状（自写用例，八个探针，**旧侧先跑**）

`tmp/r431/probe/r431_p*.c`（`tmp/r431/run_probes.py` 跑两侧，**每个探针一个进程**）：

| 探针 | 形状 | 旧侧 | 新侧 | 读法 |
| --- | --- | --- | --- | --- |
| `p1` | `static` 文件作用域指针，容量 10，拷贝 11（`strcpy`） | 0 ❌ | **1** ✅ | ★ **容量**没旅行 |
| `p2` | 同上，容量 **11** | 0 | 0 | 孪生：装得下 ⇒ 安静是对的 |
| `p3` | **外部链接**的文件作用域指针，容量 10 | 0 ❌ | **1** ✅ | 一个对象 = 整个程序 |
| `p4` | 同上，容量 **11** | 0 | 0 | 孪生 |
| `p5` | `static` 指针，**显式**大小（`strlen+1`），容量 10 | 0 ❌ | **1** ✅ | 容量要跟着**带尺寸**的拷贝走 |
| `p6` | 同上，容量 **11** | 0 | 0 | 孪生 |
| `p7` | 容量与拷贝在**同一个函数** | 1 ✅ | 1 ✅ | 对照：本来就报 |
| `p8` | **两级链**：形参 ← 实参 ← 全局指针 | 0 ❌ | 0 ❌ | ★ **另一条机制**（§1.4） |

★ `p1` 与 `p7` 只差「容量**在哪个函数**」⇒ 缺口不在拷贝、不在尺寸，
在**容量有没有跨函数**。

### 1.2 IR：容量**在写者那一侧**

`tmp/r431/dump_tac.py`（探针 `p1` 的 TAC；**两侧逐字相同** ⇒ IR 没变）：

```
FUNCTION r431_bad_sink
  BLOCK entry
    data_0 = r431_g_bad_0
    source_0 = alloca char[11], source
    source_0 = "AAAAAAAAAA"
    call_0 = strcpy_0(data_0, source_0)
    nop
    return
FUNCTION r431_p1
  BLOCK entry
    call_0 = alloca_0(10)
    cast_0 = (char*) call_0
    buf_0 = cast_0
    r431_g_bad_0 = buf_0
    nop
    call_1 = r431_bad_sink_0()
    nop
    return
```

★ `alloca_0(10)`（**容量 10**）在 **`r431_p1`** 里，而 `strcpy` 在
**`r431_bad_sink`** 里 ⇒ 容量与拷贝**分处两个函数**
⇒ 读侧只看**一个函数**的 TAC ⇒ 那里**没有**容量。
★ `r431_g_bad_0` 是**文件作用域变量**的 SSA 名 —— 这不是分析侧猜的，
是前端标上的事实（`TacFunction.globalRefs()`，R296 加的）。

### 1.3 为什么读不到

`checkers/memory/BufferSizeResolver` 是**容量的唯一读取器**
（`sizeOfInternal` / `sizeOfWithUnit`），而它**只读一个函数体**：
`ownerFn` 的 alloca、赋值链、malloc 家族……
⇒ 文件作用域指针的容量**不在**读侧那个函数里 ⇒ 读到的是「**不知道**」
⇒ 拷贝的大小**没有上界** ⇒ 静默。

### 1.4 ★ 同一条链上的**第二个**缺口（**留账**）：**两级**链

`p8` 的形状是：全局指针 → 中间函数读成**局部** → **形参** → 拷贝。
本轮修的是「**全局 → 局部**」这一级；「**局部 → 形参**」这一级
（**形参**的容量旅行）是**另一条机制** ⇒ 本轮**不混进来**，**留账**（§4）。

★ 语料里同一个形状的**最纯**版本是 `cpy 52`（**三个**文件）：
`52a` 里 `data = ALLOCA(10)`，把它当**实参**交给 `52b` 的**形参**，
`52b` 再转发给 `52c` 的**形参**，`52c` 里拷贝
⇒ **容量要穿过两级形参** ⇒ 两侧**都还是 0**（§3.4）。
★ 而 `cpy 52` **没有**全局指针 ⇒ 它**只要**形参那一级
⇒ 它与本轮的表**无关** ⇒ 两条机制**分得干净**。

## 2. 诊断与修法（**读取器**，IR 版本不动）

### 2.1 诊断表

| # | 诊断 | 位置 |
| --- | --- | --- |
| ① | 容量的**写者**与**读者**分处两个函数 | `checkers/memory/BufferSizeResolver` |
| ② | 容量**不在**读侧那一侧的 IR 里（§1.2） | 同上 |
| ③ | 「这个指针指向的缓冲区**多大**」是**程序级**的事实，不是**函数级**的 | 新表 `checkers/memory/GlobalBufferCapacities` |
| ④ | 文件作用域对象要按**作用域键**命名（外部链接＝整个程序一个对象，`static`＝每个翻译单元一个） | `analyze/pointer/GlobalVarScopes`（**复用**，不新造一套） |

### 2.2 修法：一张**程序级**的容量表

新表 `GlobalBufferCapacities`：**键**＝作用域键，**值**＝**字节**。

* **写者**＝对文件作用域变量的**赋值**（`global = value`）；
* 每个写者用**自己那个函数**的 `BufferSizeResolver` 问源的容量；
* 表取**最紧**（最小）的那一个（§2.3）；
* 写者的源**本身**也是文件作用域变量 ⇒ 表**依赖自己**
  ⇒ 迭代到**不动点**（`MAX_ROUNDS = 4`，每轮用上一轮的表）。

读侧：`BufferSizeResolver.globalCapacityBytes(v)` 按**精确 SSA 名**
（`name()` + `version()`）找 `v` 的定义（`data = global`），再问表；
命中就把**字节**换算成**元素**（§2.6）。

### 2.3 ★ 为什么取**最紧**的

容量是**上界**（「这个指针指向的缓冲区**最多**这么大」）
⇒ 多个写者给出的答案**取最小** ⇒ 保守：**可能多报，不会漏报**。
★ 而「某个写者**说不出**容量」**不许**让表变哑 ⇒ 那种写者**不写**表
⇒ 表里**没有**这一条，而不是写一个猜测值。

### 2.4 ★ 为什么是**兜底**

读侧**只**在 `sizeOfInternal` **全落空**（`UNKNOWN_BOUND`）时才问表
⇒ 只能把「不知道」变成「知道」⇒ **不会**覆盖函数自己已经知道的答案
⇒ **不会**改变任何既有红绿（§3.1 的 957 个 SAME 半格是这条纪律的证据）。

### 2.5 ★ 为什么落在 **rules 层**（`checkers.memory`）

表是用 `BufferSizeResolver` 建的，而那个读取器是**容量的唯一读取器**
—— 在别处再写一份就是**同一个形状的第二个判定**
⇒ 表必须和它**同一层**。
★ 而 `analyze` 包**不得依赖** `checkers` 包 ⇒ 表**不能**放到 `analyze`
⇒ 代价：表**不挂** `ProgramTables`，由越界检查器**每轮懒建**一份
（`OutOfBoundsChecker.capacitiesOf`；`initEngine` 里清缓存
——摘要表跨轮次缓存，而容量表**不能跨程序**）。

### 2.6 ★ 单位：表存**字节**，读侧要**元素**

`sizeOf` 报的是**元素数**（`char buf[10]` ⇒ 10 个元素），
而容量**本身**是**字节** ⇒ 用**元素大小**换算
（`elementByteSize(v.type())`；宽字符按 `wchar_t` 算）
⇒ 元素大小**不知道** ⇒ **保持未知**，不猜。

## 3. 测量

### 3.1 能力矩阵：960 半格，SAME 957 / CHANGED 3

| 半格 | 旧侧 | 新侧 |
| --- | --- | --- |
| `c119-r431-file-scope-capacity-report` | 0 | **1** |
| `c119-r431-file-scope-capacity-quiet` | 0 | 0 |
| `c119-r431-file-scope-capacity-external-report` | 0 | **1** |
| `c119-r431-file-scope-capacity-external-quiet` | 0 | 0 |
| `c119-r431-file-scope-capacity-explicit-report` | 0 | **1** |
| `c119-r431-file-scope-capacity-explicit-quiet` | 0 | 0 |

★ **动的正是本轮三个报告半格**（0 → 1）；三个**安静半格逐格未动**
⇒ 本轮没有把「装得下」的程序报出来。
★ 格数 469 → **472**（矩阵第十六版：
`theHundredAndSixteenthEditionCellsAreGreen`）。

### 3.2 模块套件

**fathom-dfa / 旧侧**：

```
[      3186 tests found           ]
[         3 tests skipped         ]
[      3175 tests successful      ]
[         5 tests failed          ]
```

红项（5 条）：

```
=> org.opentest4j.AssertionFailedError: case c119-filescopecapacity-report (CWE-119) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c119-r431-file-scope-capacity-report (CWE-119) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c119-r431-file-scope-capacity-external-report (CWE-119) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c119-r431-file-scope-capacity-explicit-report (CWE-119) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c119-r431-file-scope-capacity-report produced 0 finding(s) but is pinned at 1: <none> ==> expected: <1> but was: <0>
```

**fathom-dfa / 新侧**：

```
[      3186 tests found           ]
[         3 tests skipped         ]
[      3180 tests successful      ]
[         0 tests failed          ]
```

红项：**无**。

★ 旧侧的 5 条红**全是本轮的新能力**
（3 个矩阵报告半格 + 1 个闸门用例 + 1 条矩阵断言）
⇒ 新侧**逐条转绿**，其余**逐条未动**。

### 3.3 家族普查（20 个家族）

```
family         buckets    TP0 old    TP0 new   FP>0 old   FP>0 new     +TP     +FP
CWE121_OOB        495        208        124         47         49      84       2
CWE122_OOB        593        276        265         75         76      11       1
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
TOTAL            7149        956        861       1564       1567      95       3
lost a TP: 0   lost an FP: 0
```

**7149 个桶**：+TP=**95**、+FP=**3**、丢 TP=0、丢 FP=0。

**语料上动的家族**（2 个）：CWE121_OOB（+84）、CWE122_OOB（+11）。

★ 动的**全部**是 **CWE-193 / CWE-805** 那一族
（`cpy` / `memcpy` / `memmove` / `ncpy` / `ncat` / `snprintf`）的
**flow 45 / 68** —— 「把**目的地**交给另一个函数／另一个源文件」
⇒ **正是本轮的靶子**。
★ **flow 52**（两个 helper 的链）**没有**动 ⇒ 那是**另一条机制**（§1.4、§4）。

#### 3.3.1 ★ 三个**新误报**桶：**宽**的 `cpy` 68

| 桶 | 旧侧 | 新侧 |
| --- | --- | --- |
| `CWE121_..._CWE193_wchar_t_alloca_cpy_68` | TP=0 FP=0 | TP=2 FP=**2** |
| `CWE121_..._CWE193_wchar_t_declare_cpy_68` | TP=0 FP=0 | TP=2 FP=**2** |
| `CWE122_..._c_CWE193_wchar_t_cpy_68` | TP=0 FP=0 | TP=2 FP=**2** |

★ 这三个桶的**误报**不是本轮引入的缺陷，而是**旧缺陷被本轮露出来**。
自写用例 `tmp/r431/probe/r431_w3.c`（**同一个函数**里的**宽**拷贝：
缓冲区 11 个宽字符、拷贝 11 个 —— 正好装下）**在旧侧就报**（1 条）：

```
r431_w3.c   （同一个函数）        旧侧 1 条   新侧 1 条
r431_w1.c   （文件作用域指针）      旧侧 0 条   新侧 1 条
r431_w4.c   （文件作用域指针，缓冲区 20）  旧侧 0 条   新侧 0 条
```

⇒ 「**宽**的长度界是**数组的元素数**，不是**字符串的长度**」
⇒ 正好装下也被报 ⇒ **与本轮的表无关**（`w3` 不用表）。
★ 本轮让**容量**知道之后，**跨文件**的**宽** `cpy` 那一族**第一次**有了容量
⇒ 那个旧缺陷在**那个形状**上也露了出来 ⇒ **数出来，不藏**。
★ 本轮**不修**它：它是**另一条机制**（**宽**的长度界）⇒ **留账**（§4）。

### 3.4 语料上的定点探针

`tmp/r431/probe_corpus.py`（带 Juliet 头，按**变体**（窄/宽、拷贝族）与
**flow**（45/52/68/05）铺开，**不**按文件名字典序取前 N）：

| 组 | 旧侧 | 新侧 |
| --- | --- | --- |
| `121 s01 窄 alloca cpy 45`（文件作用域指针，`strcpy`） | 0 | **1** ✅ |
| `121 s02 窄 alloca memcpy 45` | 0 | **1** ✅ |
| `121 s02 窄 declare ncpy 45`（`strncpy`） | 0 | **1** ✅ |
| `121 s02 宽 alloca memcpy 45`（宽字符） | 0 | **1** ✅ |
| `121 s01 窄 alloca cpy 68`（**跨文件**） | 0 | **1** ✅ |
| `121 s01 窄 alloca cpy 52`（**两个 helper 的链**） | 0 | 0 ✗ |
| `121 s01 窄 alloca cpy 05`（对照：同函数） | 1 | 1 ✔ |
| `121 s02 窄 alloca memcpy 05`（对照：同函数） | 1 | 1 ✔ |

★ 落点：flow 45 落在 `badSink`、flow 68 落在 `..._cpy_68b_badSink`
⇒ 落在**坏侧**函数上（不是好侧）⇒ 不是误报。
★ 唯一还沉默的是 **flow 52**（两个 helper 的链）⇒ **另一条机制**（§1.4）⇒ 留账。
★ 对照组（容量与拷贝在**同一个函数**）**逐条未动**。

### 3.5 口径等价

```
families compared: 20   identical: 19   identical after folding the package name: 1
  ~~ v_FLOW17_ALL__new.txt differs only in the package name of a stack trace
THE OLD SIDE REPRODUCES THE PREVIOUS ROUND BYTE FOR BYTE
```

★ 本轮**先修了一处 harness**：普查的探针（`tmp/r365/probe/R365FamilyVerdict.java`）
与启动它的脚本（`tmp/r386/run_verdict.py`）在**改名**后**还写着旧包名**
⇒ 探针**编译不过** ⇒ **每一族**的两侧都**失败**
（读起来像「引擎全炸了」，其实是 harness 坏了）。
★ 修完之后**复跑一个族**（`CWE459_ALL`）：与 R430 的**新侧**（改名前跑的）
**逐字节相同** ⇒ 证明 harness 的修改**没有动数字**。
★ `FLOW17_ALL` 的文件里带**栈回溯**，而栈回溯里带**包名**
⇒ 改名前后**必然**不同 ⇒ **把新包名折回旧包名**再比 ⇒ **逐字节相同**
⇒ 口径**成立**（20/20）。

### 3.6 闸门链

```
suite: tests=1547 failures=0 errors=0 skipped=0
  cases                    1513
  as-expected              1481
  known-gaps               25
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

★ 用例数 1505 → **1513**（本轮新增 6 个矩阵半格 + 2 个闸门用例）。

### 3.7 性能：**测不出**

本轮在**两侧**之间唯一的改动是**读侧**多问一张表
（表**每个程序**建一次；语料里**每个文件**就是一个程序）
⇒ 期望的代价是「每个程序多走一遍指令」。

交替 min-of-N 计时（`tmp/r431/time_family.py`，家族 `CWE121_OOB`）：

| 侧 | min | median | max |
| --- | --- | --- | --- |
| 旧 | 0.67 | 0.75 | 1.06 |
| 新 | 0.75 | 0.77 | 0.80 |

min-to-min **+12.5%**，median-to-median **+3.7%**。

★ ★ **但这两个数都不能用**：先用**证明无效**的测量校准本机这个 driver 的
**噪声底**（`tmp/r431/time_floor.py`：把**旧侧**与**它自己**比，
改动**在构造上就是无效的**）：

```
inert run 1: 0.67 min
inert run 2: 0.66 min
inert run 3: 0.60 min
inert run 4: 0.46 min
the spread of an INERT measurement: 44.4% (max over min)
```

⇒ **一个什么都不改的测量**，在这个 driver 上就有 **44%** 的跨度
⇒ 两侧之间的 **+12.5% / +3.7%** **远在**噪声底**之内**
⇒ ⇒ **测不出**（不是「+3.7%」，也不是「+12.5%」）。

★ 这也是为什么**性能**这一条**不写进**本轮的结论里：
能说的只有「本轮**没有**量出可归因的代价」。

## 4. 留账

* **形参的容量不旅行**（局部 → 形参）：探针 `p8`（局部来自**全局**）与
  语料 `cpy 52`（局部来自 `ALLOCA`）两侧**都是 0** ⇒ **另一条机制** ⇒ 留账。
  ★ `cpy 52` **不需要**本轮的表 ⇒ 它**单独**就能修 ⇒ 下一轮的靶子。
* ★ **宽**的长度界是**数组的元素数**，不是**字符串的长度**
  （§3.3.1）：自写用例 `r431_w3.c` 在**旧侧**就报 ⇒ **旧缺陷**，
  本轮让**跨文件**的**宽** `cpy` 那一族第一次有了**容量**
  ⇒ 那个缺陷在**那个形状**上也露了出来（3 个桶的新误报）⇒ 留账。
* **目的地是合并出来的指针**（R430 §1.4 的留账）仍然沉默 ⇒ 本轮**未动**。
* **`cpy`（`strcpy`）家族的**宽**变体**（CWE121 的 `wchar_t_*_cpy_05/15`）
  仍沉默 ⇒ **宽字符串的长度**那条机制（R430 的留账）⇒ 本轮**未动**。
* **宽字符串字面量**：字面量的长度记在**窄表**里 ⇒ 宽的长度**不知道**
  ⇒ 留账（R430）。
* **终止符当长度事实**（`*(gep p, i) = 0` ⇒ `strlen(p) <= i`）⇒ 未动（R428 §3.7）。
* **减法**（`strlen(src) - 1`）**不折**（会下溢）⇒ 留账（R430）。
* **`fathom-style` 从 jar 里发现 0 个 AST 检查器**（R430 §3.2 的候选靶子）
  ⇒ 本轮**未动**（该轨道正被**另一轮次**盯着）。

## 5. 落点

| 文件 | 动 |
| --- | --- |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/memory/GlobalBufferCapacities.java` | **新**：程序级容量表（作用域键 → 字节） |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/memory/BufferSizeResolver.java` | 读侧**兜底**：`setGlobalCapacities` / `globalCapacityBytes` |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/memory/OutOfBoundsChecker.java` | `capacitiesOf`（每轮懒建）、`initEngine` 清缓存、`checkCallSize` 注入 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R431MatrixCases.java` | 新增：矩阵 3 格 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/MiniCases.java` | 接线（两个列表都要接） |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/RuleMiniCases.java` | 闸门用例一对 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/MatrixRegressionTest.java` | 格数 469 → 472 + 本轮断言 |
| `fathom-dfa/scripts/r270_mini_case_baseline.txt` | 闸门基线 |

★ **IR 版本不动**（`r429`）：本轮只改**读取器**，IR 形状**没有**变化
（§1.2 的 TAC 两侧逐字相同）。
