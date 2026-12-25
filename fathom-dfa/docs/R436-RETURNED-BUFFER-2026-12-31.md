# R436：缓冲区**经返回值回来** —— 容量**往回**走

> 轮次：R436。日期：2026-12-31。上一轮：[R435](./R435-UNDERWRITE-OFFSET-2026-12-31.md)
> 主题：自写用例里的一条**已知欠账** ——
> `c121-layer-return-buffer-oob-report`（缓冲区经返回值回来，越界写看不见）。
> 本轮修的是**判定侧的一条接线**（容量**已经**能算 ⇒ **IR 版本不动**，仍是 `r429`）。
> ★ 本轮只修**一条**机制：**返回值**那条路；
> **形参**、**容器元素**、**引用形参**、**文件作用域**各自**分开**（§4）。

## 1. 观察：缓冲区**不是**交出去的，是**回来**的

### 1.1 症状（自写用例，**旧侧先跑**）

自写用例里的一条**已知欠账**（`minicases/LayeredMiniCases.java`）：

```c
extern void *malloc(unsigned long n);
static char *pick(void) { char buf[8]; return buf; }
void f(void) { char *p = pick(); p[16] = 1; }
```

`p[16]` 写进一个**只有 8 字节**的缓冲区 ⇒ 越界。
但引擎**安静**：它读的是**这个函数自己**的摘要，而缓冲区在**另一个**函数里。

### 1.2 机制：一个事实，一处**问法**

**事实**：**这个指针所指的地方有多长**。

* **判定侧·同函数**（拷贝在调用点）：问**目的地**自己的摘要 ⇒ 答得上；
* **判定侧·跨函数**（拷贝在被调方，`checkCalleeWriteSize`）：
  问「**我传进去的这个实参**指向的地方有多长？」⇒
  实参的尺寸链走到 `pick()` 的返回值就**断了** ⇒ **未知** ⇒ 跳过；
* ★ **第三种交法**：缓冲区**经返回值回来** ——
  `char *p = pick();` ⇒ **实参根本不是它**，是**调用结果**。
  这条路**连问都没问过**。

⇒ **不是分析不会算容量，是「返回值」这条路没有读者。**

### 1.3 IR 形状（**读**，不猜）

`tmp/r436/probe/CallOps.java` 读出来的 TAC：

```
FUNCTION pick
    buf_0 = alloca char[8], buf
    return buf_0
FUNCTION f
    call_0 = pick_0()          ← 被调方是**变量**（名字带版本后缀）
    p_0 = call_0               ← 实参是**调用结果**
    gep_0 = gep p_0, 16
    *(gep_0) = 1
```

⇒ **三件事**由此定：
1. 被调方的名字要**去掉版本后缀**（`pick_0` ⇒ `pick`）——
   用**共享**的读取器（`CalleeTargets.operandName`），不另写一份；
2. 值**可能是调用结果本身**，也**可能是它的一份拷贝**（`p = q = pick()`）
   ⇒ 沿赋值**走几跳**；
3. 目的地的**容量**要换成**元素数**（下标是元素计数）⇒
   **指针的元素大小**（`char*` ⇒ 1）。

## 2. 诊断与修法（**判定侧**的一条接线，IR 版本不动）

### 2.1 诊断表

| # | 诊断 | 位置 |
| --- | --- | --- |
| ① | 「返回值」这条路**没有读者**：实参是调用结果时，尺寸链走不到分配 | `checkers/memory/BufferSizeResolver`（`sizeOfWithUnit`） |
| ② | 容量**能算**（被调方的摘要知道它返回的缓冲区），但**没人问** | 同上 |
| ③ | 跨函数的那张表（文件作用域的容量）**已经有**这个形状 ⇒ 照它的样子做 | `checkers/memory/GlobalBufferCapacities` |

### 2.2 修法（**一张程序级的表** + **一条接线**）

**① 新增 `ReturnedBufferSizes`（程序级）**

* 「**这个函数返回的缓冲区有多长**」——由**被调方自己**的摘要回答
  （`BufferSizeResolver`，**唯一**的容量读取器）；
* 键 = **叶子名**（调用点写的就是它）；
* 一个函数返回多个缓冲区 ⇒ 取**最紧**的（与文件作用域那张表**同一条规则**：
  容量是写的**上界**，最小的那个**不会藏**缺陷）；
* 一个函数返回**另一个函数**的缓冲区 ⇒ **不动点**（MAX_ROUNDS = 4）。

**② `BufferSizeResolver` 多一条**兜底**

`sizeOfWithUnit` 在**自己答不上**的时候问那张表：
实参的定义是**调用结果**（或它的拷贝）⇒ 查被调方的返回值容量 ⇒
换算成**元素数**（下标是元素计数）⇒ 答。

★ 这条**兜底**只把「未知」变成一个数，**不会推翻**函数自己已有的数。

### 2.3 ★ 为什么**不动 IR**

IR 里**已经有**真相：`buf_0 = alloca char[8]` 与 `return buf_0`
（`TacInstruction.Return` 带值）⇒ **读侧**改就够了 ⇒ **IR 版本不动**（仍是 `r429`）。

### 2.4 ★ **单位**：字节 → 元素

那张表回答的是**字节**（容量是字节），而下标是**元素计数**
⇒ 用**指针的元素大小**换算（`char*` ⇒ 1，`wchar_t*` ⇒ 4）。

★ 元素大小**不明**时按**一字节一个元素**算（`elementSizeOfBuffer` 的老读法）——
那让**界**变大 ⇒ **少报**，不制造误报。

### 2.5 ★ 与文件作用域那张表**同形**、**不同键**

`GlobalBufferCapacities` 的键是**作用域键**（`GlobalVarScopes`）；
本轮的键是**叶子名**（调用点写的名字）。
⇒ 两个分析**不会**把同一个对象叫成两个名字：
一个是**对象**（变量），一个是**函数**（被调方）。

## 3. 测量

### 3.1 自写用例（**旧侧先跑**）

`tmp/r436/probe/r436_*.c`（四个探针，**每个探针一个 JVM**，两侧各跑一遍）：

| 探针 | 形状 | 旧侧 | 新侧 | 读法 |
| --- | --- | --- | --- | --- |
| `s1` | 缓冲区**经返回值回来**，下标越过末尾 | 0 ❌ | **1** ✅ | ★ **本轮的新能力** |
| `s2` | 缓冲区**经两层返回值**回来 | 0 ❌ | **1** ✅ | ★ **不动点**：一跳一层 |
| `s3` | 返回的缓冲区被当作**源**（读方向） | 1 | 1 ✔ | 对照：那条路**本来就会** |
| `q1` | `s1` 的**孪生**：下标在缓冲区**里面** | 0 | 0 ✔ | 孪生：不能报 |

★ 两条新能力都落在**调用方**（`f`）身上 —— 缓冲区**在**另一个函数里，
**持有**它的是调用方 ⇒ 与 R301/R423/R432/R433/R434/R435 的落点一致。

★ `s2` 说明**不动点**真的在工作：一个函数返回**另一个函数**的缓冲区时，
容量**再走一跳**就到得了（§2.2）。

### 3.2 迷你用例（欠账转绿 + 孪生）

`minicases/LayeredMiniCases.java`：

| 用例 | 旧侧 | 新侧 |
| --- | --- | --- |
| `c121-layer-return-buffer-oob-report`（**原来**是 `KNOWN_GAP`） | 0 ❌ | **1** ✅ |
| `c121-layer-return-buffer-oob-quiet`（**新增**的孪生） | 0 ✔ | 0 ✔ |

### 3.3 能力矩阵

`tmp/r436/matrix_ab.py`（**两侧快照**，矩阵探针跑在快照上，不碰工作树）：

```
cells: 996   SAME 993   CHANGED 3
  CHANGED c121-r436-return-buffer-chain-report   old=0 new=1
  CHANGED c121-r436-return-buffer-heap-report    old=0 new=1
  CHANGED c121-r436-return-buffer-index-report   old=0 new=1
```

★ 动的**全部**是本轮那三格的**报告半**；三格的**安静半**逐条未动（0 → 0），
其余 **993** 格逐格未动。格数 487 → **490**
（矩阵第二十一版：`theHundredAndTwentyFirstEditionCellsAreGreen`）。

### 3.4 模块套件

**fathom-dfa / 旧侧**：

```
[      3236 tests found           ]
[         3 tests skipped         ]
[      3225 tests successful      ]
[         5 tests failed          ]
```

红项（**全部是本轮的新能力**）：

```
=> case c121-layer-return-buffer-oob-report (CWE-121) expected 1 finding(s) but got 0
=> case c121-r436-return-buffer-index-report (CWE-121) expected 1 finding(s) but got 0
=> case c121-r436-return-buffer-chain-report (CWE-121) expected 1 finding(s) but got 0
=> case c121-r436-return-buffer-heap-report (CWE-121) expected 1 finding(s) but got 0
=> case c121-r436-return-buffer-index-report produced 0 finding(s) but is pinned at 1
```

**fathom-dfa / 新侧**：

```
[      3236 tests found           ]
[         3 tests skipped         ]
[      3230 tests successful      ]
[         0 tests failed          ]
```

★ 测试数 3228 → **3236**（+8：一条欠账转绿、一条新孪生、3 格 × 2 半）。

### 3.5 家族普查（**只跑会动的家族**）

`tmp/r436/measure_r436.py`（**两侧**，每个家族一个 JVM，同一条驱动、同一个 stride）：

```
family          buckets   TP0 old   TP0 new   FP0 old   FP0 new      +TP      +FP
CWE121_OOB          495       387       387        47        47       +0       +0
CWE122_OOB          593       364       370        74        74       +6       +0
CWE124_OOB          205        75        75         1         1       +0       +0
CWE126_OOB          146        43        43        11        11       +0       +0
CWE127_OOB          205        33        33        17        17       +0       +0
CWE247_ALL           18        18        18         0         0       +0       +0
CWE256_ALL           96        96        96        44        44       +0       +0
CWE390_ALL           90        90        90        18        18       +0       +0
CWE400_ALL          720       720       720       327       327       +0       +0
CWE427_ALL          480       480       480       230       230       +0       +0
CWE459_ALL           36        36        36         0         0       +0       +0
CWE506_ALL          158       158       158         0         0       +0       +0
CWE534_ALL           36        36        36         0         0       +0       +0
CWE606_ALL          480       480       480       220       220       +0       +0
CWE675_ALL          192       165       165        72        72       +0       +0
CWE773_ALL          144       138       138        49        49       +0       +0
CWE775_ALL          144       144       144        50        50       +0       +0
FLOW17_ALL         1603      1593      1593       403       403       +0       +0
------------------------------------------------------------------------------
TOTAL              5841      5056      5062      1563      1563       +6       +0

lost a TP: 0   lost an FP: 0
```

★ **5841 个桶**（18 个家族）：**+TP = 6 行**、**+FP = 0**、
**丢 TP = 0**、**丢 FP = 0**。
★ 动的**只有** CWE-122 那一个家族；其余 **17 个**家族（5 个 `_OOB` 里的 4 个、
**13 个 `_ALL`**）**逐条未动**。

★ 动的 **6 个桶**（`tmp/r436/tp_deltas.py`）**全是 flow 21** ——
「缓冲区**经返回值回来**」的那一族：

```
CWE122_Heap_Based_Buffer_Overflow__c_dest_char_cpy_21      dTP=+1 dFP=+0
CWE122_Heap_Based_Buffer_Overflow__c_CWE193_char_ncpy_21   dTP=+1 dFP=+0
CWE122_Heap_Based_Buffer_Overflow__c_CWE193_wchar_t_ncpy_21 dTP=+1 dFP=+0
CWE122_Heap_Based_Buffer_Overflow__c_CWE805_char_ncpy_21   dTP=+1 dFP=+0
CWE122_Heap_Based_Buffer_Overflow__c_CWE805_int_loop_21    dTP=+1 dFP=+0
CWE122_Heap_Based_Buffer_Overflow__c_CWE805_wchar_t_ncpy_21 dTP=+1 dFP=+0
```

⇒ 引擎层是 **6 个桶各 1 条发现**；runner 按**桶**归属 ⇒ **6 行**真阳性
（这几个桶**各只有一种拼写**，所以行数与检测数相同）。

★ 那 6 个桶的形状就是本轮的那条路（语料里 `data = badSource(data);`）：
```c
static char * badSource(char * data) {
    data = (char *)malloc(50*sizeof(char));   /* 50 字节 */
    return data;                              /* ★ 容量经返回值回来 */
}
...
data = badSource(data);
strcpy(data, source);                        /* 源有 100 字节 ⇒ 越界 */
```

### 3.6 闸门

`fathom-dfa/scripts/r270_mini_case_gate.py`（先 `--update-baseline`，再**不带参数**跑一遍）：

```
suite: tests=1592 failures=0 errors=0 skipped=0
  cases                   1558
  as-expected             1527
  known-gaps                24
  known-false-positives      7
GATE PASSED: the suite is green and nothing moved
```

★ 基线 1551 → **1558**（+7：3 格的矩阵两半 = 6 条，加上新孪生
`c121-layer-return-buffer-oob-quiet` 1 条）；
`as-expected` 1519 → **1527**；
★ **`known-gaps` 25 → 24** —— 那一条**欠账**（`c121-layer-return-buffer-oob-report`）
**转绿了**；`known-false-positives` **不变**（7）⇒ 本轮**没有**新增误报。

### 3.7 口径：**哪些家族跑了，哪些没跑**

本轮改的是 **OOB 检查器**的容量读取器（`BufferSizeResolver` +
`OutOfBoundsChecker`）。`BufferSizeResolver` **只有**这个检查器在用
（`grep` 过：其余使用者都是同一包里的两张程序级表）⇒ **只有挂了 OOB
检查器的家族会动**。

* **跑了**：5 个 `_OOB` 家族（上面那张表的前五行）；
* **也跑了**：13 个 `_ALL` 家族（同一张表的后 13 行）—— 它们跑的是 `all()`
  注册表，**里面也挂着 OOB 检查器** ⇒ **原理上会动**，所以不能靠「推理」跳过；
* **没跑**：**2 个 `_NULL` 家族**（CWE-476 / CWE-690）——
  它们跑的是 `nullPointerOnly()` 注册表，**不挂** OOB 检查器
  ⇒ 本轮**原理上不会动** ⇒ 不跑，并在文档里写明。

★ 两侧的**家族集合相同** ⇒ 可以合并成一个总数；
**不**把不同家族集合的两侧合并成一个数（R289 的教训）。

### 3.8 性能

**先测噪声底，再测两侧**（`tmp/r436/time_floor.py` + `tmp/r436/time_family.py`，
CWE-121 家族，各三次，**交替**跑）：噪声底 = **旧侧对旧侧**（一次**证明不动**的测量）。

```
=== 噪声底（旧侧对它自己）===
inert run 1: 0.55 min      inert run 2: 0.58 min      inert run 3: 0.56 min
inert side: min 0.55  median 0.56  max 0.58
一次「不动」的测量的散度：4.4%（max/min），中位数对最小值：1.3%

=== 两侧（交替）===
old side: 0.66 / 0.72 / 0.66 min      new side: 0.64 / 0.70 / 0.68 min
min 对 min：−3.5%      中位数对中位数：+2.4%
```

★ 两个差（−3.5% / +2.4%）**都在底噪 4.4% 之内** ⇒ ⇒ **测不出差别**：
本轮新增的那张**程序级表**（每个程序建一次，按 store 缓存）**没有**可测的代价。
★ 本机此时**没有**别的会话在跑 maven，所以底噪只有 4.4%
（R435 那轮底噪是 **76%** —— 同一个方法，换一台机器的负载，结论就完全不同）。

## 4. 留账

### 4.1 **形参**（形参传进来一个指针，形参本身不是返回值）

「**我传进去的这个实参**指向的地方」这句话在**形参**的形状里问错了对象
⇒ **另一条机制**（形参的**路径**，R280/R285 的 `ParamPath` 那一族）⇒ 留账。

### 4.2 **容器元素 / 引用形参**（CWE-193 flow 62 / 66 / 73 / 83）

实参是**容器**（数组元素、`list<char *>`）或**引用形参**时，
真正被写的是**容器里的那个元素** ⇒ **另一条机制** ⇒ 留账。

### 4.3 **同名的两个函数**

叶子名是键 ⇒ 程序里有两个**同名**的函数时，取**最紧**的那个。
（**可能**少报：调用点其实调的是大的那个 ⇒ 保守方向。）

### 4.4 **读方向**（从返回的缓冲区**读**）

本轮修的是**写**（目的地的容量）。从返回的缓冲区**读**越界
（CWE-127 那族）是**另一条机制**（被调方的**读**声明）⇒ 留账。

## 5. 落点

| 东西 | 位置 |
| --- | --- |
| 新表（函数返回的缓冲区容量） | `checkers/memory/ReturnedBufferSizes` |
| 兜底（实参是调用结果时） | `checkers/memory/BufferSizeResolver`（`returnedCapacityBytes` / `sizeOfWithUnit`） |
| 接线（把表交给摘要） | `checkers/memory/OutOfBoundsChecker`（`returnedSizesOf` / `initFunction`） |
| 名字的归一（**共享**读取器） | `analyze/CalleeTargets`（`operandName`，**没改**） |
| 迷你用例（欠账转绿 + 孪生） | `minicases/LayeredMiniCases.java`（`c121-layer-return-buffer-oob-report` / `-quiet`） |
| 矩阵 | `minicases/R436MatrixCases.java`（3 格 × 2 半） |
| 回归断言 | `checkers/MatrixRegressionTest.java`（`theHundredAndTwentyFirstEditionCellsAreGreen`，格数 487 → **490**） |
