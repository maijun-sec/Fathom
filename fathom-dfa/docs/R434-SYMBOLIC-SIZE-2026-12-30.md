# R434：拷贝的**尺寸**写成**字符串的长度** —— 声明侧只问**常量事实**

> 轮次：R434。日期：2026-12-30。上一轮：[R433](./R433-WIDE-LENGTH-2026-12-29.md)
> 主题：R433 §4 留下的账 ——
> 「语料里 flow 52 的 `memcpy` / `ncpy` 变体仍然沉默」。
> 本轮修的是**接线**（**读侧**早就会折这个形状 ⇒ **IR 版本不动**，仍是 `r429`）。
> ★ 本轮只修**一条**机制（声明侧读不到**符号尺寸**），**单位**那条**分开**（§4）。

## 1. 观察：语料的拷贝**尺寸不是数字**

### 1.1 症状（自写用例，九个探针，**旧侧先跑**）

`tmp/r434/probe/r434_*.c`（`tmp/r434/run_probes.py` 跑两侧，**每个探针一个进程**）：

| 探针 | 形状 | 旧侧 | 新侧 | 读法 |
| --- | --- | --- | --- | --- |
| `s1` | **窄** `memcpy`，尺寸＝`(strlen(src)+1)*sizeof(char)` | 0 ❌ | **1** ✅ | ★ **本轮的新能力** |
| `s2` | **窄** `strncpy`，尺寸＝`strlen(src)+1` | 0 ❌ | **1** ✅ | ★ **本轮的新能力** |
| `s3` | **宽** `memcpy`，尺寸＝`(wcslen(src)+1)*sizeof(wchar_t)` | 0 ❌ | **1** ✅ | ★ **本轮的新能力** |
| `s4` | **宽** `wcsncpy`，尺寸＝`wcslen(src)+1` | 0 ❌ | **1** ✅ | ★ **本轮的新能力** |
| `q1` | `s1` 的**孪生**：缓冲区装得下（11 装 11） | 0 | 0 ✔ | 孪生：不能报 |
| `q2` | `s3` 的**孪生**：缓冲区装得下 | 0 | 0 ✔ | 孪生 |
| `c1` | 尺寸是**数字**（`memcpy(..., 11)`），同一条链 | 1 | 1 ✔ | 对照：常量那条路**不动** |
| `c2` | 尺寸是长度，但**源是形参** ⇒ 被调方**不知道**源有多长 | 0 | 0 ✔ | 对照：不知道 ⇒ 不许制造声明 |
| `c3` | 尺寸是长度，但拷贝**正好装下**（10 装 10） | 0 | 0 ✔ | 对照：比较是**严格**的 |

★ 四条新能力的发现**都落在 owner**（`r434_s_writer` / `r434_s2_writer` /
`r434_s3_writer` / `r434_s4_writer`）⇒ 与 R301/R432/R433 的落点一致：
判定落在**持有那个太小的缓冲区的人**身上。

### 1.2 症状（语料）：flow 52 有**四个**拷贝变体

语料的 CWE-193 flow 52（`CWE121_Stack_Based_Buffer_Overflow/s02`）在终点
那个 sink（`..._52c.c`）里写着**四种**拷贝：

```c
strcpy(data, source);                                  /* cpy  */
memcpy(data, source, (strlen(source) + 1) * sizeof(char));   /* memcpy */
memmove(data, source, (strlen(source) + 1) * sizeof(char));  /* memmove */
strncpy(data, source, strlen(source) + 1);              /* ncpy  */
```

★ R432/R433 把 **`cpy`** 那一族修好了（R423 的字符串长度 + R432 的声明传递），
**另外三个**仍然沉默 —— 它们的尺寸**不是数字**，是**字符串的长度**。
⇒ 「这个家族修好了」这句话在 R433 结束时是**假的**。

★ 还有第五个变体：`loop`（`for (i = 0; i < sourceLen + 1; i++) data[i] = source[i];`）——
它**不是拷贝调用**，是**按下标逐个写** ⇒ **另一条机制** ⇒ 留账（§4）。

### 1.3 机制：**一个**事实，两处**问法**

**事实**：拷贝的尺寸是多少字节。

* **判定侧**（检查器，在 sink 处问）：「这次拷贝往我能看见的缓冲区里写了多少字节？」
  —— 这个问法**早就有答案**：尺寸实参是 `(strlen(source)+1)*sizeof(char)`，
  而**字符串长度跟踪器早就会折这个形状**（R430 折 `strlen(x)+1`，
  R424 折 `strlen(x)*sizeof(T)`）⇒ 折叠出来的界是 **11 字节**，对的。
* **声明侧**（`analyze/ParameterWriteSizes`，被调方关于**自己形参**的声明）：
  「我往这个形参写多少字节？」—— 这个问法**只会问常量事实**
  （`ConstantFacts.asNumberConst`）⇒ **长度不是常量** ⇒ **答不上来**
  ⇒ 被调方关于那个形参**一句话都没有**
  ⇒ 调用方**没有东西可比** ⇒ 整族沉默。

⇒ **不是分析不会，是接线没接上**：会折的那个读取器（`StringBoundTracker`）
在**声明侧**根本没被问。

### 1.4 ★ 第三张脸：同一个 sink 家族有**四个**拷贝变体

`cpy` 的尺寸**不是实参**（是源的长度），`memcpy` / `memmove` / `ncpy` 的尺寸**是实参**
⇒ 两组走**不同的读取器** ⇒ 修好一组，另一组仍然沉默。
★ 这也是为什么本轮的探针要写**四条**：一条钉不住「尺寸是长度」这件事。

## 2. 诊断与修法（**接线** + **一个读取器**，IR 版本不动）

### 2.1 诊断表

| # | 诊断 | 位置 |
| --- | --- | --- |
| ① | 声明侧只问**常量事实**，长度**不是**常量 | `analyze/ParameterWriteSizes` |
| ② | 会折长度的读取器在**判定侧**（检查器），不在声明侧 | `checkers/memory/OutOfBoundsChecker` |
| ③ | 同一个形状有**两个**读取器（判定侧一个、声明侧一个） | 两处 |

### 2.2 修法（**一个**读取器，两侧都问）

**① 新增 `analyze/CopySizes`（分析层）——「拷贝的尺寸」这一个形状的读取器**

把尺寸的折叠从检查器里**提出来**（判定侧原来问的是「这次写多少」，
声明侧问的是「被调方往它的形参写多少」—— **同一个事实的两种问法**）：

* `upperBoundBytes(fn, sizeOp, sbt, srcElemBytes)` —— 尺寸实参是**长度表达式**时的
  **上界**（字节）：`X`（长度本身）、`K * X` / `X * K`（乘子＝程序写下来的元素大小）。
  其余（减法会下溢、除法、跟踪器不知道的长度）⇒ **没有界**（0）。
* `constantOf(sizeOp, facts)` —— 尺寸实参是**数字**时的那个数字。
* `sourceElementBytes(call)` —— 拷贝**源**的元素大小（长度的单位是**元素**，
  尺寸的单位是**字节** ⇒ 换算靠它）。

★ **换算只做一次**：表达式里**带** `sizeof(T)` 这个显式乘子时，
乘子**已经**完成了一次「元素→字节」；**不带**乘子时
（`strncpy(dst, src, strlen(src)+1)`）才用源的元素大小换算。

**② 声明侧改问这个读取器（`analyze/ParameterWriteSizes`）**

尺寸实参先问**常量事实**（老读法，**一个字没动**），
答不上来再问 `CopySizes.upperBoundBytes`（**新能力**）
⇒ 被调方终于能说「我往这个形参写 **11** 字节」
⇒ R432 的**传递**把它送上一层（`52b` → `52`）
⇒ 调用方拿 **10 字节**的缓冲区去比 ⇒ **报**，落在**持有缓冲区的人**身上。

**③ 判定侧改为**委托**给同一个读取器（`checkers/memory/OutOfBoundsChecker`）**

`upperBoundForSymbolicSize` 的实现搬到 `CopySizes`，
检查器只留一行委托 ⇒ 两个读取器读一个形状＝**两个判定**这条纪律落地。
★ 判定侧的**数字**不变（`resolveCopySize` 那条路**一个字没动**）。

### 2.3 ★ 为什么**不动 IR**

IR 里**已经有**真相：字符串的长度是**跟踪器**的事实（跟踪器从**字面量类型**读长度，
R433 修过）⇒ **读侧**改就够了 ⇒ **IR 版本不动**（仍是 `r429`）。

## 3. 测量

### 3.1 能力矩阵：982 半格，SAME 978 / CHANGED 4

| 半格 | 旧侧 | 新侧 |
| --- | --- | --- |
| `c119-r434-symbolic-memcpy-report` | 0 | **1** |
| `c119-r434-symbolic-memcpy-quiet` | 0 | 0 |
| `c119-r434-symbolic-strncpy-report` | 0 | **1** |
| `c119-r434-symbolic-strncpy-quiet` | 0 | 0 |
| `c119-r434-symbolic-wide-memcpy-report` | 0 | **1** |
| `c119-r434-symbolic-wide-memcpy-quiet` | 0 | 0 |
| `c119-r434-symbolic-wide-strncpy-report` | 0 | **1** |
| `c119-r434-symbolic-wide-strncpy-quiet` | 0 | 0 |

★ 动的**正是**本轮四格：**四个**「0 → 1」＝四条**新能力**
（窄 `memcpy`、窄 `strncpy`、宽 `memcpy`、宽 `wcsncpy`），
**四个安静半格逐格未动**（每个安静半格都是报告半格的**孪生**：只差**目的地有多少空间**），
其余 974 个半格**逐格未动**。
★ 格数 479 → **483**（矩阵第十九版：
`theHundredAndNineteenthEditionCellsAreGreen`）。

### 3.2 模块套件

**fathom-dfa / 旧侧**：

```
[      3217 tests found           ]
[         3 tests skipped         ]
[      3205 tests successful      ]
[         6 tests failed          ]
```

红项（6 条）：

```
=> case c119-symbolicsize-report (CWE-119) expected 1 finding(s) but got 0
=> case c119-r434-symbolic-memcpy-report (CWE-119) expected 1 finding(s) but got 0
=> case c119-r434-symbolic-strncpy-report (CWE-119) expected 1 finding(s) but got 0
=> case c119-r434-symbolic-wide-memcpy-report (CWE-119) expected 1 finding(s) but got 0
=> case c119-r434-symbolic-wide-strncpy-report (CWE-119) expected 1 finding(s) but got 0
=> case c119-r434-symbolic-memcpy-report produced 0 finding(s) but is pinned at 1
```

**fathom-dfa / 新侧**：

```
[      3217 tests found           ]
[         3 tests skipped         ]
[      3211 tests successful      ]
[         0 tests failed          ]
```

★ 旧侧的 6 条红**全是本轮的新能力**
（4 个矩阵报告半格 + 1 个闸门用例 + 1 条矩阵断言）
⇒ 新侧**逐条转绿**，其余**逐条未动**。
★ 注意旧侧的**矩阵格数断言没有红**（矩阵在两侧都是 483 格）
⇒ 本轮加的格子**两侧都在**，红的是「判定」，不是「清单」。

### 3.3 语料上的定点探针

`tmp/r434/probe_corpus.py`（带 Juliet 头，按**变体**（宽/窄、拷贝族、
语言、存储方式）与**flow**（52 / 05）铺开，**不**按文件名字典序取前 N）：

| 组 | 旧侧 | 新侧 |
| --- | --- | --- |
| `121 s02 char declare memcpy 52`（窄，栈） | 0 | **1** ✅ |
| `121 s02 char declare ncpy 52`（窄，有界拷贝） | 0 | **1** ✅ |
| `121 s03 wchar_t declare memcpy 52`（宽，栈） | 0 | **1** ✅ |
| `121 s03 wchar_t declare ncpy 52`（宽，有界拷贝） | 0 | **1** ✅ |
| `122 s01 cpp char memcpy 52`（C++，堆） | 0 | **1** ✅ |
| `121 s02 char declare cpy 52`（整串，对照：R432 的靶子） | 1 | 1 ✔ |
| `121 s02 char declare memcpy 05`（对照：同函数） | 1 | 1 ✔ |

★ 五个「0 → 1」的落点都是 `..._52_bad`
（那是**持有**那个太小的缓冲区的人）⇒ 与 R301/R423/R432/R433 的落点一致。
★ 两行**对照**逐条未动 ⇒ 本轮**没有**动**尺寸是数字**那条路，
也**没有**动已有的家族。
★ C++ 那一组也动了 ⇒ 本轮**不是**「只对 C 有效」。

### 3.4 家族普查（20 个家族）

```
family         buckets    TP0 old    TP0 new   FP>0 old   FP>0 new     +TP     +FP
CWE121_OOB        495        114        114         47         47       0       0
CWE122_OOB        593        243        233         74         74      10       0
CWE124_OOB        205        150        150          1          1       0       0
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
TOTAL            7149        825        815       1563       1563      10       0
lost a TP: 0   lost an FP: 0
```

**7149 个桶**：**+TP = 10 桶**、**+FP = 0**、丢 TP = 0、丢 FP = 0。

★ **两个单位都要说**（桶级归属）：
**10 个桶**从「没有真阳性」变成「有真阳性」，**runner 层的真阳性行**多了 **26 行**；**误报行**一行没多。

★ 动的**全部**是 **`memcpy` / `memmove`** 那两个 sink 家族（尺寸写成**长度**的那一族），其余 **19 个家族逐位相同**：

| 家族 | 桶 | TP 行 | FP 行 |
| --- | --- | --- | --- |
| CWE122_OOB | `CWE122_Heap_Based_Buffer_Overflow__c_CWE193_char_memcpy_41` | +1 | +0 |
| CWE122_OOB | `CWE122_Heap_Based_Buffer_Overflow__c_CWE193_char_memcpy_81` | +3 | +0 |
| CWE122_OOB | `CWE122_Heap_Based_Buffer_Overflow__c_CWE193_wchar_t_memcpy_41` | +1 | +0 |
| CWE122_OOB | `CWE122_Heap_Based_Buffer_Overflow__c_CWE193_wchar_t_memcpy_81` | +3 | +0 |
| CWE122_OOB | `CWE122_Heap_Based_Buffer_Overflow__cpp_CWE193_char_memcpy_54` | +5 | +0 |
| CWE122_OOB | `CWE122_Heap_Based_Buffer_Overflow__cpp_CWE193_char_memmove_41` | +1 | +0 |
| CWE122_OOB | `CWE122_Heap_Based_Buffer_Overflow__cpp_CWE193_char_memmove_81` | +3 | +0 |
| CWE122_OOB | `CWE122_Heap_Based_Buffer_Overflow__cpp_CWE193_wchar_t_memcpy_54` | +5 | +0 |
| CWE122_OOB | `CWE122_Heap_Based_Buffer_Overflow__cpp_CWE193_wchar_t_memmove_41` | +1 | +0 |
| CWE122_OOB | `CWE122_Heap_Based_Buffer_Overflow__cpp_CWE193_wchar_t_memmove_81` | +3 | +0 |

★ ★ **「CWE121 一个桶都没动」是**采样**的事实，不是引擎的事实。**
普查对越界家族按**步长 10**采样 ⇒ **CWE121 的样本里根本没有 CWE193 flow 52 的桶**
（实测：0 个；CWE122 的样本里有 4 个）⇒ 靶子家族**不在**那个样本里。
⇒ 定点探针（§3.3，**直接**取 flow 52）显示它**动了**：五组全部 0 → 1。
★ 样本里 `CWE193_char_alloca_memcpy_05` 那一族（拷贝**在同一个函数**里）
**本来就报**（sink 侧看得见那个 `ALLOCA` 的容量）⇒ 本轮**不动**它是对的。

★ **`ncpy`（`strncpy`）家族仍然沉默的那几桶，是**另一条机制**：
`c_CWE193_char_ncpy_21` 那个形状里，缓冲区是**另一个函数分配并返回**的
（`data = badSource(data);`）⇒ 调用方拿到的是**返回值**
⇒ 它的**容量**没有跟着返回值**旅行** ⇒ 调用方**无从比较** ⇒ 留账（§4）。

### 3.5 口径等价

```
families compared: 20   identical: 20   identical after folding the package name: 0
THE OLD SIDE REPRODUCES THE PREVIOUS ROUND BYTE FOR BYTE
(0 family file(s) carry the package name inside a stack trace; folding it back makes them identical)
```

★ 本轮**没有**改 harness ⇒ 20 个家族**全部逐字节相同**
⇒ 旧侧 = R433 的**新侧** ⇒ 本轮测的确实是「R433 的成果 + 本轮的改动」。
★ ★ **踩到的坑**：`tmp/r434/check_eol.py` 是从上一轮复制来的，
里面的**文件清单是写死的** ⇒ 它检查的是**上一轮**的文件
⇒ 「全部 LF」这句话**什么也没说**（文件清单也要核对，不只是路径）。
⇒ 改掉清单后重跑：10 个文件**全部 LF**。

### 3.6 闸门链

```
suite: tests=1575 failures=0 errors=0 skipped=0
  cases                    1541
  as-expected              1509
  known-gaps               25
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

★ 用例数 1565 → **1575**（本轮新增 8 个矩阵半格 + 2 个闸门用例）。
★ `known-gaps` 25、`known-false-positives` 7 **逐条未动**
⇒ 本轮**没有**把一个已知的欠账改写成「已知缺口」，
也**没有**把一条已知的误报藏起来。

### 3.7 性能：**测不出**

本轮在**两侧**之间的改动是**声明侧多问一次读取器**
（尺寸是**长度**时，多一次「长度上界」的折叠）
⇒ 期望的代价是「每个拷贝多问一次跟踪器」。

**先校准噪声底**（`tmp/r434/time_floor.py`，家族 `CWE121_OOB`）：
**旧侧对旧侧**的**无效**测量：

```
inert run 1: 0.45 min
inert run 2: 0.44 min
inert run 3: 0.51 min
inert side: min 0.44  median 0.45  max 0.51
the spread of an INERT measurement: 15.4% (max over min)
the median-to-min spread: 1.2%
```

两侧交替计时（`tmp/r434/time_family.py`，家族 `CWE121_OOB`）：

| 侧 | min | median | max |
| --- | --- | --- | --- |
| 旧 | 0.47 | 0.48 | 0.63 |
| 新 | 0.40 | 0.47 | 0.56 |

```
min-to-min: -13.4%
median-to-median: -2.7%
```

★ **测不出**：两个统计量都在**噪声底之内**（15.4%），而且
**新侧比旧侧还快**（−13.4% / −2.7%）—— 本轮的改动**不可能**让它更快
⇒ 这是**噪声**。
★ 同一个 host、同一套方法，上一轮的噪声底是 **22.4%**、再上一轮是 **60.7%**，
这一轮是 **15.4%** ⇒ **噪声底本身**每一轮都不一样
⇒ 差值**小于当轮**的噪声底才有意义，**拿上一轮**的噪声底来比是错的。

## 4. 留账

* **逐元素写的拷贝**（语料 flow 52 的第五个变体）：
  `for (i = 0; i < sourceLen + 1; i++) data[i] = source[i];`
  —— 那**不是**拷贝调用，是**按下标逐个写** ⇒ 判定它要的是**循环边界**，
  **另一条机制** ⇒ 本轮**未动**，仍沉默。
* **★常量**的有界拷贝尺寸**仍按字节读**：
  `strncpy(dst, src, 10)` 的那个 10 按**字节**读（`SizeArguments` 的约定），
  而**长度**那条路按**元素**读、再用元素大小换算成字节
  ⇒ **宽**拷贝的**常量**尺寸**少算**了元素大小 ⇒ 保守（**少报**，不少报）
  ⇒ 但两条路的**单位**确实**不一致** ⇒ **另一条机制**，本轮**不混**（§2.2 的换算只做一次）。
* **减法**（`strlen(src) - 1`）**不折**（会下溢）⇒ 留账（R430）。
* **源是形参**（探针 `c2`）：被调方**不知道**源有多长 ⇒ **不写**声明 ⇒ 沉默
  ⇒ 留账（R433 的 `q6`）。
* **字面量的值**仍是**源码文本**（R433 §4）⇒ 前端该把**值**换成**内容**（含转义解码）
  ⇒ **单独一轮**。

## 5. 落点

| 文件 | 动 |
| --- | --- |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/CopySizes.java` | 新增：拷贝尺寸的**唯一**读取器（常量、长度上界、单位） |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/ParameterWriteSizes.java` | **声明侧**改问那个读取器（尺寸是长度 ⇒ 上界） |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/memory/OutOfBoundsChecker.java` | **判定侧**改为**委托**给那个读取器（删掉自己的折叠） |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R434MatrixCases.java` | 新增：矩阵 4 格 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/MiniCases.java` | 接线（**两个**列表都要接） |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/RuleMiniCases.java` | 闸门用例一对 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/MatrixRegressionTest.java` | 格数 479 → 483 + 本轮断言（**两个**清单：格子与断言都要接） |
| `fathom-dfa/scripts/r270_mini_case_baseline.txt` | 闸门基线 |

★ **IR 版本不动**（`r429`）：本轮只改**读侧的接线**，
IR 形状**没有**变化（长度**已经**在 IR 里 —— 作为跟踪器读的那个事实）。

★ 判定落在**持有那个太小的缓冲区的人**身上：
  语料上是 `..._52_bad`（坏侧），自写用例上是 `r434_s_writer` / `r434_s2_writer` /
  `r434_s3_writer` / `r434_s4_writer`
  ⇒ 与 R301（声明）、R423（字符串长度）、R432（声明传递）、R433（宽的单位）**一致**。
* 传的还是**声明**（被调方关于**自己**的形参），**容量**仍然按**调用点**取
  ⇒ **域敏感**不变：同一个 helper 被两个调用点用、两个缓冲区 ⇒ 两个判定
  （R432 的 `-domains` 格仍然旧侧 1、新侧 1 —— **有意**钉住这条性质）。
