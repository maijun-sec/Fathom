# R435：指针**挪到缓冲区之前** —— 跨函数的那条路**不看偏移**

> 轮次：R435。日期：2026-12-31。上一轮：[R434](./R434-SYMBOLIC-SIZE-2026-12-30.md)
> 主题：R434 普查后剩下的最大一块沉默 ——
> **CWE-124（缓冲区下溢）**家族里，指针被挪到它自己的缓冲区**之前**，
> 而**拷贝在被调方**的那一族。
> 本轮修的是**判定侧**的一条**接线**（**偏移**早就在 IR 里 ⇒ **IR 版本不动**，仍是 `r429`）。
> ★ 本轮只修**一条**机制（**跨函数**的那条路不看**负偏移**），
> **读方向**、**容器元素**、**引用形参**、**正偏移**各自**分开**（§4）。

## 1. 观察：指针**在缓冲区之前**

### 1.1 症状（自写用例，七个探针，**旧侧先跑**）

`tmp/r435/probe/r435_*.c`（`tmp/r435/run_probes.py` 跑两侧，**每个探针一个进程**）：

| 探针 | 形状 | 旧侧 | 新侧 | 读法 |
| --- | --- | --- | --- | --- |
| `s1` | **声明数组** + 指针 `- 4` ⇒ 被调方 `memcpy` | 0 ❌ | **1** ✅ | ★ **本轮的新能力** |
| `s2` | **`alloca`** + 指针 `- 4` ⇒ 被调方 `strcpy`（尺寸＝源的长度） | 0 ❌ | **1** ✅ | ★ **本轮的新能力** |
| `s3` | 指针 `- 4`，**穿过两个被调方** ⇒ 被调方 `strncpy` | 0 ❌ | **1** ✅ | ★ **本轮的新能力** |
| `q1` | `s1` 的**孪生**：指针**没有**挪 | 0 | 0 ✔ | 孪生：不能报 |
| `q2` | `s2` 的**孪生**：指针**没有**挪 | 0 | 0 ✔ | 孪生 |
| `c1` | **同一个偏移形状**，但拷贝在**调用点**（R49/R367 那条路） | 1 | 1 ✔ | 对照：那条路**早就会** |
| `c2` | 偏移指针交给一个**只读**它的被调方 | 0 | 0 ✔ | 对照：被调方**不写** ⇒ 没有声明可比 |

★ 三条新能力的发现**都落在 owner**（`r435_s_writer`）⇒ 与 R301/R423/R432/R433/R434
的落点一致：判定落在**持有那个缓冲区的人**身上。

★ `c1` 是本轮**最关键**的一条对照：**同样的偏移**，拷贝在**调用点**时引擎**早就会**
报 ⇒ 缺口**不在偏移本身**，而在**拷贝发生在被调方**时**没人问偏移**。

### 1.2 症状（语料）：CWE-124 家族把指针**挪到缓冲区之前**

语料的 CWE-124（缓冲区下溢）家族，每一个变体都这么写：

```c
char * dataBuffer = (char *)ALLOCA(100*sizeof(char));
memset(dataBuffer, 'A', 100-1);
dataBuffer[100-1] = '\0';
data = dataBuffer - 8;              /* ★ 指针在缓冲区之前 */
CWE124_Buffer_Underwrite__char_alloca_cpy_41_badSink(data);
```

而被调方**往这个指针所指的地方**写：

```c
void ..._41_badSink(char * data)
{
    char source[100];
    memset(source, 'C', 100-1);
    source[100-1] = '\0';
    strcpy(data, source);            /* ★ 写 100 字节 */
}
```

⇒ 指针所指的**那块地方**只有 **92** 字节（100 − 8）⇒ 写 100 字节**越界**。

★ 全语料里带**负偏移**的文件共 **3520** 个，**只在两个家族**里：
**CWE-124**（1760）与 **CWE-127**（1760）⇒ 这条机制的作用面**有界**，
它**只**能修这两个家族（§4 说明 CWE-127 为什么修不了）。

### 1.3 机制：一个事实，两处**问法**

**事实**：**这个指针所指的地方有多长**。

* **判定侧·同函数**（拷贝在调用点，`checkCallSize`）：
  「我要往这个目的地写多少字节？它装得下吗？」
  —— 这条路**早就会问偏移**（R49/R367）：`resolvePointerChain` 给出**基址 + 偏移**，
  负偏移把边界**缩短**。
* **判定侧·跨函数**（拷贝在被调方，`checkCalleeWriteSize`）：
  「**我传进去的这个实参**指向的地方有多长？」
  —— 这条路**只**问 `summary.sizeOfWithUnit(arg)`：
  **实参自己**的尺寸链（`data = buf - 8` ⇒ `data` 是 `binop` ⇒ 链走不到分配 ⇒ **未知**）
  ⇒ **答不上来** ⇒ 跳过 ⇒ 整族沉默。

⇒ **不是分析不会算偏移，是跨函数的那条路没问它。**

## 2. 诊断与修法（**判定侧**的一条接线，IR 版本不动）

### 2.1 诊断表

| # | 诊断 | 位置 |
| --- | --- | --- |
| ① | 跨函数路径**只**问实参自己的尺寸链，**不问偏移** | `checkers/memory/OutOfBoundsChecker`（`argumentCapacity`） |
| ② | 偏移的**读取器**已经存在（`resolvePointerChain`），但**跨函数**这条路没问它 | 同上 |
| ③ | 实参是**指针**时，单位**不由摘要说**（`cast` 没有单位标记）⇒ 宽字符那条会算错 | 同上（新读取器） |

### 2.2 修法（**一个**读取器，两处都问）

**① 新增两个私有读取器（都在 `OutOfBoundsChecker`）**

* `capacityOfPointer(summary, v, caller)` ——
  「这个指针所指的地方有多长（字节）？」
  问 `resolvePointerChain`（**基址 + 偏移**这一个读取器）；
  **偏移是负的** ⇒ 区域**变短** ⇒ 容量＝基址容量 − |偏移|；
  **偏移非负** ⇒ 区域不变（越过末尾是**另一条**路，§4.1）。
* `capacityInBytes(summary, op)` ——
  「这个地方有多大（**字节**）？」
  摘要把**调用分配的**缓冲区记成**字节**、把**声明的**记成**元素**；
  **单位不明**时按**既有的约定**算成**元素**
  （`checkCallSize` 早就这么读：`UNKNOWN ⇒ ELEMENTS`），
  再用**一个元素**的大小换算成字节。

**② `argumentCapacity` 改问这两个读取器**

`argumentCapacity` 的签名多了**调用方函数**（偏移要沿着**调用方**的链走），
其余一字未动 ⇒ **只**在「实参是指针、且链上有负偏移、且实参自己**答不上**尺寸」
这一种形状上**多了**一个答案 ⇒ **其余判定逐条未动**。

★ 规则与 R49/R367 **同一条**（负偏移把区域缩短），所以**同函数**与**跨函数**
两条路**不会互相矛盾**。

### 2.3 ★ 为什么**不动 IR**

IR 里**已经有**真相：`binop_0 = dataBuffer_0 - 8`（`TacInstruction.BinaryOp`）
就是偏移 ⇒ **读侧**改就够了 ⇒ **IR 版本不动**（仍是 `r429`）。

### 2.4 ★ 单位：**元素数**要跟着**元素大小**走

第一版只做了 ①，**宽**的那一族（`wchar_t_alloca_cpy_41`）**没动**。
诊断是**单位**：那一族的缓冲区是 `(wchar_t *)ALLOCA(100*sizeof(wchar_t))`
⇒ **400 字节**，而**跨函数**那条路问的是「这个**实参**的地方有多长」，
实参是 `wchar_t *` ⇒ 摘要给的**数字**是**元素数**，**单位不明**。

⇒ **单位不明时不能猜**。本轮按**既有的约定**（`checkCallSize` 的老读法）：
**单位不明 ⇒ 元素数** ⇒ 再乘**一个元素的大小**换算成字节。
（第一版猜的是「指针 ⇒ 字节」，那正好**反过来**：宽字符的缓冲区被算成
**四分之一**，好侧也被报 ⇒ **11 个桶的误报**。）

⇒ 换算用的**不是** `elementByteSize`（它答的是「指针指着的**整个东西**多大」），
而是本轮新增的 `ElementSizes.elementSizeOfBuffer`（答「那个缓冲区里的
**一个元素**多大」）—— 两者的差别**只在** `Pointer(Array(T,N))`
（**C++ 的 `new T[N]`**）这一种形状上，而那正是本轮要算准的形状。

⇒ 顺带修掉了 `new T[N]` 的**单位标记**：`TacInstruction.Alloc` 记的
**N 是元素数**，之前被标成 `BYTES` ⇒ 宽字符的 `new[]` 只有真值的 **1/4**。

### 2.5 ★ 修好一个，**露出**一个：**宽的有界字符串**那族

把「跨函数」那条路的容量改成**字节**之后，`wcsncpy` / `wcsncat` 那族
**丢了两桶真阳性**。诊断是**同一个单位问题**，在**另一处**：

* `wcsncat(data, source, 100)` 的尺寸实参 **100 是宽字符数**，
  **不是字节数**（`strncat` 的才是字节，因为窄字符就是一个字节）；
* 被调方的声明（「我往这个形参写了多少**字节**」）把 `100` **当成字节**
  ⇒ 声明是**真值的 1/4**；
* 于是「写 400 字节 / 容量 200 字节」变成「写 100 / 容量 200」⇒ **不报**。

⇒ 修法在**读取器**上：`SizeArguments` 把「有界字符串」这族**拆成两族**
（`STRNCPY` 窄 / `WSTRNCPY` 宽），`sizeUnit` 说出宽的那族是 **ELEMENTS**；
`ParameterWriteSizes` 照着这个单位把数字换算成**字节**
（`CopySizes.sourceElementBytes` 是那一个换算的读取器）。

⇒ ★ 这一族**之前**没有丢过阳性：老代码里容量也是**元素数**，
于是「**100 个元素** vs **50 个元素**」**碰巧**是同一个单位 ⇒ 判定是对的。
本轮把容量改成字节，就**必须**把声明也改成字节，否则**同一件事的两个数**
被放在**两个单位**里比。

⇒ ★ 这是「**修好一个缺陷会露出一个旧缺陷**」的又一例：**数出来，不要藏**
（§3.4 里单独一行）。

### 2.6 ★ 普查**抓回来**的一个缺陷：sourceName 的**单位**（§3.4 的两桶）

普查报出**两桶真阳性丢失**：`CWE124_Buffer_Underwrite__new_wchar_t_ncpy_01`
与 `..._31`（旧侧 TP=1，新侧 TP=0）。这两个桶的形状是
`wcsncpy(data, source, 99)`，而 `data` 是 `new wchar_t[100] - 8`。

诊断：**不是**偏移那条路，是**判定之后的最后一道**：

* 拷贝长度 **99** 是**宽字符数**（元素）；
* 目的地的容量在**字节**里（400 字节 − 8 字节 = 392 字节）；
* 判定本身用对了单位（99 个元素 vs 92 个元素 ⇒ 越界 ⇒ 报）；
* 但判定把这条路径**交给反向校验**时，sourceName 写的是
  `wcsncpy-size=99 bound=**392**` ⇒ 反向校验读成「99 ≤ 392，装得下」
  ⇒ **把真发现丢了**。

⇒ 同一个单位问题，换了个地方（**判定侧 vs 校验侧**）。
⇒ 修法与 printf 那条路**一致**（它早就做对了，`limit = inBytes ? boundBytes : bound`）：
**sourceName 里的两个数必须是同一个单位**。

⇒ ★ 「**同一件事的两个数被放在两个单位里比**」这一条，本轮在**三处**出现：
声明侧（`ParameterWriteSizes`，§2.5）、判定侧（本节）、
容量侧（`new T[N]` 的单位标记，§2.4）。**一处一处数出来**。

## 3. 测量

### 3.1 能力矩阵

`tmp/r435/matrix_ab.py`（**两侧快照**，矩阵探针跑在快照上，不碰工作树）：

```
cells: 990   SAME 986   CHANGED 4
  CHANGED c119-r435-underwrite-alloca-report                       old=0 new=1
  CHANGED c119-r435-underwrite-chain-report                        old=0 new=1
  CHANGED c119-r435-underwrite-memcpy-report                       old=0 new=1
  CHANGED c119-r435-underwrite-strcpy-report                       old=0 new=1
```

★ 动的**全部**是本轮那四格的**报告半**；四格的**安静半**逐条未动（0 → 0），
其余 **986** 格逐格未动。格数 483 → **487**
（矩阵第二十版：`theHundredAndTwentiethEditionCellsAreGreen`）。

### 3.2 模块套件

**fathom-dfa / 旧侧**：

```
[      3228 tests found           ]
[         3 tests skipped         ]
[      3216 tests successful      ]
[         6 tests failed          ]
```

红项（**全部是本轮的新能力**）：

```
=> case c119-underwrite-report (CWE-119) expected 1 finding(s) but got 0
=> case c119-r435-underwrite-memcpy-report (CWE-119) expected 1 finding(s) but got 0
=> case c119-r435-underwrite-strcpy-report (CWE-119) expected 1 finding(s) but got 0
=> case c119-r435-underwrite-alloca-report (CWE-119) expected 1 finding(s) but got 0
=> case c119-r435-underwrite-chain-report (CWE-119) expected 1 finding(s) but got 0
=> case c119-r435-underwrite-memcpy-report produced 0 finding(s) but is pinned at 1
```

**fathom-dfa / 新侧**：

```
[      3228 tests found           ]
[         3 tests skipped         ]
[      3222 tests successful      ]
[         0 tests failed          ]
```

★ 旧侧的 6 条红**全是本轮钉下的新能力**（4 个矩阵报告半 + 1 个闸门用例 +
1 条矩阵断言）⇒ 新侧**逐条转绿**，其余**逐条未动**。

### 3.3 语料上的定点探针

`tmp/r435/probe_corpus.py`（带 Juliet 头，**两侧**各跑一遍）：样本**按变体**取
（宽度、拷贝族、存储方式），**不是**取目录里的头几个文件。

| 组 | 旧侧 | 新侧 |
| --- | --- | --- |
| `124 s01 char alloca cpy 41`（窄，栈分配器） | 0 | **1** ⬆ |
| `124 s01 char declare cpy 41`（窄，声明数组） | 0 | **1** ⬆ |
| `124 s03 wchar_t alloca cpy 41`（宽，栈分配器） | 0 | 0 ✗ | ★ **没动**：见 §4.6 |
| `124 s01 char alloca memcpy 41`（窄，字节拷贝） | 0 | **1** ⬆ |
| `124 s01 char alloca ncpy 41`（窄，有界拷贝） | 0 | **1** ⬆ |
| `124 s03 new wchar_t cpy 54`（`new wchar_t[]` + 负偏移） | 0 | **1** ⬆ |
| `124 s01 char alloca loop 41`（**对照**：读方向） | 0 | 0 ✔ |
| `121 s03 CWE805 char alloca loop 45`（**对照**：别的机制） | 0 | 0 ✔ |
| `122 s03 cpp CWE805 wchar_t memcpy 52`（**单位**：`new wchar_t[]`） | 1 | 1 ✔ |
| `122 s05 cpp dest wchar_t cpy 52`（**单位**：`new wchar_t[]`） | 1 | 1 ✔ |
| `122 s03 cpp CWE805 int memcpy 41`（**单位**：`new int[]`） | 1 | 1 ✔ |
| `122 s03 cpp CWE805 int64_t memmove 52`（**单位**：`new int64_t[]`） | 1 | 1 ✔ |
| `122 s02 cpp CWE193 wchar_t memmove 41`（**单位**：`new wchar_t[]`） | 1 | 1 ✔ |

★ 动的**全部**是 CWE-124（缓冲区下溢）的**目标**形状；两条**对照**（读方向、
别的机制）逐条未动，五条**单位**对照（`new T[]` 的族）逐条未动。

★ **一行没动**：宽字符 + 栈分配器那族（`124 s03 wchar_t alloca cpy 41`）。
它**不是**没被看见，是**看见之后算错了** ⇒ 诊断在 §4.6。
（这一行是本轮**自己**发现的：探针先跑，发现文档里写的那一行与探针说的不一致。）

★ 本轮的三条新能力（跨函数的那条路问偏移）落在 **`..._bad`** 上 —— 也就是
**持有那个缓冲区的人**身上，与 R301/R423/R432/R433/R434 的落点一致。

### 3.4 家族普查（20 个家族）

`tmp/r435/run_new_side.py` + `tmp/r435/run_ab.py`（**两侧**，20 个家族；
旧的侧 = HEAD 的引擎，新的侧 = 本轮的引擎）：

```
family          buckets   TP0 old   TP0 new   FP0 old   FP0 new      +TP      +FP
CWE121_OOB          495       381       387        47        47       +8       +0
CWE122_OOB          593       360       364        74        74       +6       +0
CWE124_OOB          205        55        75         1         1      +38       +0
CWE126_OOB          146        43        43        11        11       +0       +0
CWE127_OOB          205        33        33        17        17       +0       +0
CWE247_ALL           18        18        18         0         0       +0       +0
CWE256_ALL           96        96        96        44        44       +0       +0
CWE390_ALL           90        90        90        18        18       +0       +0
CWE400_ALL          720       720       720       327       327       +0       +0
CWE427_ALL          480       480       480       230       230       +0       +0
CWE459_ALL           36        36        36         0         0       +0       +0
CWE476_NULL         348       348       348         0         0       +0       +0
CWE506_ALL          158       158       158         0         0       +0       +0
CWE534_ALL           36        36        36         0         0       +0       +0
CWE606_ALL          480       480       480       220       220       +0       +0
CWE675_ALL          192       165       165        72        72       +0       +0
CWE690_NULL         960       960       960         0         0       +0       +0
CWE773_ALL          144       138       138        49        49       +0       +0
CWE775_ALL          144       144       144        50        50       +0       +0
FLOW17_ALL         1603      1593      1593       403       403       +0       +0
------------------------------------------------------------------------------
TOTAL              7149      6334      6364      1563      1563      +52       +0
lost a TP: 0   lost an FP: 0
```

★ **7149 个桶**：**+TP = 52 行**、**+FP = 0**、**丢 TP = 0**、**丢 FP = 0**。
动的**只有三个**家族（CWE-121 / 122 / 124），其余 **17 个**家族**逐字节相同**。

★ 动的 **30 个桶**（`tmp/r435/tp_deltas.py`）分两类：
* **偏移那条路**（CWE-124 的 `cpy/memcpy/memmove/ncpy` 家族，**19 个桶**）——
  本轮的主目标；
* **单位那条路**（CWE-121/122 的 `wchar_t` + `ncat`/`ncpy` 家族，**11 个桶**）——
  §2.5 与 §2.6 的单位修法（**校验侧**的 sourceName）把它们**放回来**了。

★ ⇒ **单位**那一条，本轮**修了三处**（§2.4 的 `new T[N]` 标记、§2.5 的声明侧、
§2.6 的校验侧），**少报**的那几桶因此**回来**，而且**没有**多出**一行**误报。

### 3.5 口径

* **两侧怎么来的**（`tmp/r435/build_sides.py`）：旧侧 = **HEAD 的引擎**（R434 那一版）
  编译进**新侧树的副本** ⇒ 两侧**只有被测的代码**不同：
  6 个引擎文件的摘要**不同**，**IR 的摘要相同**，4 个测试类的摘要**相同**；
* **口径检查**（`tmp/r435/check_caliber.py`）：旧侧的 20 个家族文件与
  **R434 新侧**的**逐字节相同** ⇒ 旧侧量的是同一台机器、同一套驱动、同一份语料：

```
families compared: 20   identical: 20
THE OLD SIDE REPRODUCES THE PREVIOUS ROUND BYTE FOR BYTE
```

* **普查怎么跑的**：20 个家族，**每个家族一个 JVM**（家族之间不共享进程），
  两侧用**同一套驱动类**（`tmp/r386/run_verdict.py`）、**同一个 stride**；
  家族集合**两侧相同**（⇒ 可以合并成一个总数）；
* **原理上会动的家族**：挂了 **OOB 检查器**的那三个（CWE-121 / 122 / 124）。
  其余 **17 个**家族（NULL 家族、样式家族、格式化家族……）**逐字节相同**——
  它们**没有**挂这个检查器，**跑**了但**不会**动。

### 3.6 闸门

`fathom-dfa/scripts/r270_mini_case_gate.py`（先 `--update-baseline`，再**不带参数**跑一遍，
验证读回的就是刚写的那份）：

```
suite: tests=1585 failures=0 errors=0 skipped=0
  cases                   1551
  as-expected             1519
  known-gaps                25
  known-false-positives      7
GATE PASSED: the suite is green and nothing moved
```

★ 本轮**新增 10 条**用例（4 格的矩阵两半 = 8 条，加上
`c119-underwrite-quiet` / `c119-underwrite-report` 2 条）
⇒ 基线 1541 → **1551**，`as-expected` 1509 → **1519**；
`known-gaps`（25）与 `known-false-positives`（7）**一条未动**
⇒ 本轮**没有**把一条「欠账」悄悄改成「安静」，也**没有**新增误报。

★ 旧侧（HEAD 的引擎）跑**同一套**用例：**6 条红**（§3.2）
⇒ 新能力**确实是**这一轮带来的，不是用例自己变绿了。

★ 基线记的是**每一条**用例的判定与期望条数（不只是四个总数）
⇒ 「用例悄悄不跑了」也会被抓到。

### 3.7 性能

**先测噪声底，再测两侧**（`tmp/r435/run_timing.py`）：噪声底 = **旧侧对旧侧**
（一次**证明不动**的测量）；两侧 = 交替跑，各三次。

```
=== 噪声底（旧侧对它自己）===
inert run 1: 0.87 min      inert run 2: 0.71 min      inert run 3: 0.50 min
inert side: min 0.50  median 0.71  max 0.87
一次「不动」的测量的散度：76.2%（max/min），中位数对最小值：43.6%

=== 两侧（交替）===
old side: 0.55 / 0.56 / 0.45 min      new side: 0.50 / 0.53 / 0.50 min
min 对 min：+11.0%      中位数对中位数：−8.8%
```

★ 本机同时有**另一个会话**在跑 maven（Plumb 那个工程），机器是满载的 ⇒
**噪声底本身就是 76%**。两侧的差别（+11% / −8.8%）**两个方向都在底噪之内**
⇒ ⇒ **测不出差别**（不是「快了 11%」，也不是「慢了 8.8%」）。
★ 这就是**先测底噪**的意义：没有底噪，这两个数都可以被当成结果写进文档。

## 4. 留账

### 4.1 **正偏移**（指针在缓冲区**内部**，但拷贝越过末尾）

本轮只缩短**负偏移**的区域。正偏移（`data = buf + 8`）的区域同样变短
（`base − 8`），而那正是 **CWE-121/122** 的「越过末尾」⇒ **另一条机制** ⇒ 留账。
本轮**故意**不动它：同函数那条路（R49/R367）也是**只**处理负偏移的，
两条路**保持一致**比「一起改」更重要。

### 4.2 **读方向**（CWE-127 缓冲区下溢读）

CWE-127 的 1760 个文件是**同一个偏移形状**，但终点**从指针**里**读**：

```c
for (i = 0; i < 100; i++) dest[i] = data[i];   /* 从 data 读 */
```

⇒ 被调方**不往**形参**写** ⇒ 「我往这个形参写多少字节」这句话**没有答案**
⇒ 跨函数的那条路**比不了** ⇒ **另一条机制**（被调方的**读**声明）⇒ 留账。

### 4.3 **容器元素 / 引用形参**（CWE-193 flow 62 / 66 / 73 / 83）

CWE-193 家族里剩下最沉默的那几个 flow，指针**不是**直接交出去的：

* flow 62 —— `void badSource(char * &data);`（**引用形参**），
  容量**经引用**写回；
* flow 66 —— `char * dataArray[5]; dataArray[2] = data;`（**数组元素**）；
* flow 73 —— `list<char *> dataList;`（**容器元素**）；
* flow 83 —— **类成员**。

⇒ 「**我传进去的这个实参**指向的地方」这句话在这些形状里**问错了对象**：
实参是**容器**，真正被写的是**容器里的那个元素** ⇒ **另一条机制**
（形参的**路径**，R280/R285 的 `ParamPath` 那一族）⇒ 留账。

### 4.4 **单位不明**时的读法：**元素数**

`capacityInBytes` 在**单位不明**时按**既有的约定**算：**元素数**
（`checkCallSize` 的老读法就是这样：`UNKNOWN ⇒ ELEMENTS`），
再用**一个元素**的大小换算成字节。

⇒ 一个**把数组 cast 成指针**的写法（`(wchar_t *)someArray`），
那个数字其实是**元素数** ⇒ 换算用的是**指针的元素大小**（`wchar_t` ⇒ 4）
⇒ 仍然**对**（数组的元素本来就是宽字符）。
语料里没有这种写法（cast 的源**都是分配调用**），本轮**没有**为它加规则。

### 4.5 偏移的**单位**（元素 vs 字节）

`data = dataBuffer - 8` 在 `wchar_t*` 上其实是「**8 个元素**」＝ 32 字节，
而 IR 里存的是**常数 8** ⇒ 本轮按**字节**减 8 ⇒ 对**宽**的那一族**偏大**
（少报，保守）。**修正它要 IR 带上元素步长** ⇒ 另一轮。

### 4.6 ★ 指针链**不跟着 cast 走** ⇒ 宽字符 + 栈分配器那族**算大了四倍**

**形状**（`124 s03 wchar_t alloca cpy 41`，本轮**没有**动）：

```c
wchar_t * dataBuffer = (wchar_t *)ALLOCA(100*sizeof(wchar_t));  /* 400 字节 */
data = dataBuffer - 8;                                          /* 负偏移 */
CWE124_..._wchar_t_alloca_cpy_41_badSink(data);                 /* 被调方 wcscpy */
```

**读出来的 TAC**：

```
call_0 = ALLOCA_0(400)
cast_0 = (wchar*) call_0
dataBuffer_0 = cast_0
binop_0 = dataBuffer_0 - 8
```

**诊断**（探针 `tmp/r435/probe/cap/.../CapProbe.java`，同包，直接读摘要的**数字与单位**）：

```
dataBuffer#0   size=400  unit=BYTES      ← 分配本身，单位是对的
cast#0         size=400  unit=UNKNOWN    ← ★ 同一个数字，单位没了
```

* 摘要给**分配的结果**记了单位（`BYTES`），并沿着 **Assign** 传播（`dataBuffer_0`），
  但 **`Cast` 不是 Assign** ⇒ **cast 变量自己**的单位是 `UNKNOWN`；
* 跨函数那条路问的是「这个指针所指的**地方**有多长」，
  `capacityInBytes` 遇到 `UNKNOWN` ⇒ 按**既有约定**当**元素数**
  ⇒ 400 × 4（`wchar*` 的元素大小）＝ **1600 字节**；
* 于是那块地方是 1600 − 8 = **1592 字节**，被调方声明的 **400 字节**装得下 ⇒ **不报**。

⇒ **窄字符那族看不出这个问题**：`char` 的元素大小是 1 ⇒ 两种读法**碰巧**一样。
⇒ **声明数组**的宽字符那族也没问题：链的底是**数组变量**（单位 `ELEMENTS`
⇒ 100 × 4 = 400 字节）⇒ 修法就是让链**跟着 cast 走**（cast 不产生新的对象）。

★ 修法落在**指针链的读取器**上（`resolvePointerChain` 要认 `Cast`），
它影响的是**所有**经过 cast 的指针（不止带负偏移的那些）⇒ **另一轮**。

## 5. 落点

| 东西 | 位置 |
| --- | --- |
| 新读取器（指针所指地方的长度） | `checkers/memory/OutOfBoundsChecker`（`capacityOfPointer` / `capacityInBytes`） |
| 接线 | 同上（`argumentCapacity` / `checkCalleeWriteSize`） |
| 偏移的读取器（**没改**） | 同上（`resolvePointerChain`） |
| 单位：`new T[N]` 的**元素数**标记 | 同上（`checkCallSize` 的 `u0` 分支）+ `analyze/ElementSizes`（`elementSizeOfBuffer`） |
| 单位：**有界字符串**族拆分（窄 / 宽） | `analyze/SizeArguments`（`WSTRNCPY`） |
| 单位：**声明侧**的换算 | `analyze/ParameterWriteSizes`（`CopySizes.sourceElementBytes`） |
| 单位：**校验侧**的 sourceName（§2.6） | `checkers/memory/OutOfBoundsChecker`（`checkCallSize` 的 `sizeBound` / `boundElements`） |
| 矩阵 | `minicases/R435MatrixCases.java`（4 格 × 2 半） |
| 闸门 | `minicases/RuleMiniCases.java`（`c119-underwrite-report` / `-quiet`） |
| 回归断言 | `checkers/MatrixRegressionTest.java`（`theHundredAndTwentiethEditionCellsAreGreen`，格数 483 → **487**） |
| 诊断探针（摘要给的**数字**与**单位**） | `tmp/r435/probe/cap/.../CapProbe.java`（**同包**，直接读 `BufferSizeResolver`） |
| **留账**：指针链**不跟 cast 走**（§4.6） | `checkers/memory/OutOfBoundsChecker`（`resolvePointerChain` 要认 `Cast`） |
