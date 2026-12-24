# R428：*长度不旅行* —— 文件作用域指针后面的那段字符串

> 轮次：R428。日期：2026-12-26。上一轮：[R427](./R427-PRINTF-SIZE-2026-12-26.md)
> 主题：R427 的普查里，**flow 45（同文件全局）与 flow 68（跨文件全局）**
> 合计约 **124** 个桶 `TP=0` 且 `FP=0`（= 一个发现也没有）
> ⇒ 这一族**整个**没有被判定 —— 而它不是「难判」，是**长度没有传过去**。
>
> 本轮动的是**读取器**（IR 形状**不变** ⇒ **IR 版本不动**，仍是 `r420`），
> 两侧**各带各的引擎**（旧侧是 R427 的引擎）。

## 1. 观察：**长度**在**别的函数**里建立

### 1.1 探针：两个形状（镜像语料）

```c
// tmp/r428/probe/r428_global.c
static char *r428_badData;
static char *r428_goodData;

static void r428_badSink(void) {
    char *data = r428_badData;
    char dest[50] = "";
    memcpy(dest, data, strlen(data));      /* 九十九进五十 */
}

void r428_bad(void) {
    char *data = (char *)alloca(100);
    memset(data, 'A', 99);
    data[99] = '\0';
    r428_badData = data;
    r428_badSink();
}
```

| | 旧侧（R427 引擎） | 新侧（R428 引擎） |
| --- | --- | --- |
| `FINDINGS` | **0** | **1** |
| `r428_badSink`（九十九进五十） | 无 ❌ | **报** ✅ |
| `r428_goodSink`（四十九进五十） | 无 ✔ | 无 ✔ |

★ 探针**先在旧引擎上跑过**（`tmp/r428/probe_old_global.txt`：`FINDINGS: 0`）
⇒ 缺口是**旧引擎**上的缺口，不是新写的用例自说自话。

### 1.2 语料形状：Juliet 的 flow 45 / flow 68

```
s06/..._CWE806_char_alloca_memcpy_45.c
    static char * ..._45_badData;          ← 文件作用域，无初值
    static void badSink(void) {
        char *data = ..._45_badData;       ← 读
        char dest[50] = "";
        memcpy(dest, data, strlen(data)*sizeof(char));
    }
    void ..._45_bad(void) {
        char *dataBuffer = (char *)ALLOCA(100*sizeof(char));
        data = dataBuffer;
        memset(data, 'A', 100-1);          ← 长度在**这里**建立
        data[100-1] = '\0';
        ..._45_badData = data;             ← 交出去
        badSink();
    }
```

flow 68 是**同一个形状**，只是**写**在 `68a.c`、**读**在 `68b.c`，
变量是**外部链接**（`char *..._badData;` / `extern char *..._badData;`）。

★ 坏侧与好侧是**两个不同的全局**（`..._badData` 与 `..._goodG2BData`）
⇒ 两边**分得开**：一个九十九，一个四十九。

### 1.3 TAC：写进去的是**指针**，读出来的是**指针**

探针 `tmp/r428/probe/GlobalRefsDump.java`（语料样本）：

```
FUNCTION badSink
  globalRefs={..._45_badData_0=..._45_badData, strlen_0=strlen, printLine_0=printLine}
FUNCTION ..._45_bad
  globalRefs={..._45_badData_0=..._45_badData}
  ASSIGN-TO-GLOBAL ..._45_badData <- data_1
```

```
FUNCTION badSink
    data_0 = ..._45_badData_0
    dest_0 = alloca char[50], dest
    call_0 = strlen_0(data_0)
    binop_0 = call_0 * 1
    call_1 = memcpy_0(dest_0, data_0, binop_0)

FUNCTION ..._45_bad
    call_0 = ALLOCA_0(100)
    cast_0 = (char*) call_0
    data_1 = cast_0
    call_1 = memset_0(data_1, 'A', 99)
    ..._45_badData_0 = data_1
```

★ IR **已经**带着两样东西：**对全局的赋值**（`..._45_badData_0 = data_1`）
与**对全局的引用**（`fn.globalRefOf`）⇒ 缺的**不是 IR**，是**分析侧**没人问。

### 1.4 ★ 长度读器的边界

`analyze/StringBoundTracker` 读的是**一个函数**的函数体：
`memset(data, 'A', 99)` ⇒ 它知道 `strlen(data) <= 99`；
但 `badSink` 的函数体里**没有**那次 `memset`
⇒ `strlen(data_0)` 顺着赋值链走到 `..._45_badData_0` 就**断了**
⇒ 拷贝的大小**拿不到任何上界** ⇒ 静默。

★ 与 R427 的 printf 缺口是**同一种病**：
**知识存在，但跨不过函数的边界**。

## 2. 诊断与修法（**读取器**，IR 版本不动）

### 2.1 诊断

| # | 诊断 | 位置 |
| --- | --- | --- |
| ① | 长度的读取器只读**一个函数**的函数体 ⇒ **文件作用域**后面建立的长度**传不过来** | `analyze/StringBoundTracker.strlenBoundOf` |
| ② | 程序级已经有**三张**文件作用域的表（null 事实、槽事实、副本）—— **长度**这一张**没有** | `analyze/pointer/ProgramTables` |

### 2.2 修法：程序级表 `analyze/pointer/GlobalStringLengths`

新表**一处**回答「这个文件作用域变量后面的字符串有多长」：

* 键＝**作用域键**（`GlobalVarScopes` 的那套：`global#name` /
  `static:<file>#name`）⇒ 与污点侧**同一个键** ⇒ 两个分析不会给同一个
  对象起两个名字；**外部链接**的变量在**整个程序**里是**一个对象**，
  `static` 的是**每个翻译单元**一个。
* **写者**＝对它的赋值（`global = value`）；写者**自己知道**它存进去的
  值有多长（那是它函数体里的事实）。
* 取各写者答案里**最紧**的那个。

★ **为什么是最紧**：这个界是当作拷贝大小的**上界**读的 ——
**界越小，检查越安静**。所以两个写者**造不出**一次溢出：
拷贝是拿**两者里更短的那份内容**去量的，而那份内容**程序真的可能有**。

★ **写者说不知道 ⇒ 不计入**：它那份内容可能更长，
一个**偏小**的界会把真的缺陷**藏起来**。界仍然是上界
（读到的内容来自**某一个**写者，而**说了话**的写者都说了它最多那么长）
⇒ 这张表**只会少报，不会多报**。

### 2.3 ★ 不动点：写者的值**也**可能是全局

写者存进去的值可能**本身就是**一个文件作用域变量
（`g2 = g1;`）⇒ 表要**解到不动点**：一轮一轮地建，答案不再变就停，
轮数有上限（4）⇒ 两个全局互相指向也不会**转不停**。

### 2.4 走链的位置：**最后**才问程序

`StringBoundTracker` 的走链顺序保持不变：

1. 长度调用（`strlen(x)` / `wcslen(x)`）⇒ 跟着它测量的那个字符串；
2. **本函数**的精确表（带版本的身份）；
3. **本函数**的基名表；
4. **本函数**的定义链（Assign / Cast / Phi / BinaryOp / Call）；
5. ★ **程序级表**（本轮新增）—— 变量是**文件作用域**时。

★ 程序级表**最后**问：本函数里的定义是**比整个程序更近的说法**。

### 2.5 ★ 共享读取器住在**分析层**

新表住在 `analyze/pointer`（与 `GlobalNullFacts` / `GlobalSlotFacts` /
`GlobalCopies` 同侧），接口 `analyze/GlobalLengthSource` 住在 `analyze` ——
分析层**不依赖**规则层（R305 的布局纪律），跟踪器只认**接口**。

## 3. 测量

### 3.1 能力矩阵：942 半格，SAME 939 / CHANGED 3

| 半格 | 旧侧 | 新侧 |
| --- | --- | --- |
| `c119-r428-global-length-over-capacity-report`（窄，同文件） | 0 | **1** |
| `c119-r428-global-length-over-capacity-quiet`（窄孪生） | 0 | 0 |
| `c119-r428-global-length-wide-report`（宽，同文件） | 0 | **1** |
| `c119-r428-global-length-wide-quiet`（宽孪生） | 0 | 0 |
| `c119-r428-global-length-cross-file-report`（跨文件） | 0 | **1** |
| `c119-r428-global-length-cross-file-quiet`（跨文件孪生） | 0 | 0 |

★ **只有三个报告半格动了**；三个安静半格**逐格未动**
⇒ 本轮没有把「装得下」的程序报出来。

### 3.2 模块套件

**fathom-dfa / 旧 侧**：

```
[      3157 tests found           ]
[         3 tests skipped         ]
[      3143 tests successful      ]
[         8 tests failed          ]
```

红项（8 条）：

```
=> org.opentest4j.AssertionFailedError: case c119-r428-global-length-over-capacity-report produced 0 finding(s) but is pinned at 1: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the writer fills ninety-nine wide characters - four hundred bytes - and the reader copies them into a fifty element buffer, so the copy writes past the end of the buffer - got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the writer is in one translation unit and the reader in another, and the variable has external linkage - so the two sides are one object and the length travels - got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the writer fills ninety-nine characters and the reader copies them into a fifty byte buffer, so the copy writes past the end of the buffer - got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c119-globallength-report (CWE-119) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c119-r428-global-length-over-capacity-report (CWE-119) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c119-r428-global-length-wide-report (CWE-119) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c119-r428-global-length-cross-file-report (CWE-119) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
```

**fathom-dfa / 新 侧**：

```
[      3157 tests found           ]
[         3 tests skipped         ]
[      3151 tests successful      ]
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


### 3.3 家族普查（20 个家族）

```
family         buckets    TP0 old    TP0 new   FP>0 old   FP>0 new     +TP     +FP
CWE121_OOB        495        240        232         49         48       8       1  LOST FP 2
CWE122_OOB        593        313        305         77         75       8       0  LOST FP 2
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
TOTAL            7149       1025       1009       1568       1565      16       1
lost a TP: 0   lost an FP: 4
```

**7149 个桶**：+TP=16、+FP=1、丢 TP=0、丢 FP=4。

**语料上动的家族**（2 个）：CWE121_OOB、CWE122_OOB。

★ **丢 TP=0** —— 本轮**没有**把任何一个真阳性变成漏报。

★ **丢 FP=4**（4 个桶的误报消失）—— 这**不是**损失，是**精度变好**：

| 桶 | 旧 | 新 |
| --- | --- | --- |
| `CWE121_OOB__src_char_declare_cat_68` | FP 2 | **0** |
| `CWE121_OOB__src_wchar_t_declare_cpy_68` | FP 2 | **0** |
| `CWE122_OOB__c_src_wchar_t_cpy_68` | FP 2 | **0** |
| `CWE122_OOB__cpp_src_wchar_t_cpy_45` | FP 1 | **0** |

这四个桶里，**好侧**原先**被报**了（读侧拿到的界**不够紧**，
把**装得下**的内容也量成了溢出）；新表给的是**最紧**的界
⇒ **好侧装得下** ⇒ 误报**消失**，而**坏侧**照样报
（这四个桶的 TP **一个没少**：TP 2→2 / TP 1→1）。

⇒ 本轮的效果由**自写用例**承担（§3.1、§3.4），
语料只作「没有回退」的额外证据。

### 3.4 语料上的定点探针

`tmp/r428/probe_corpus.py`（带 Juliet 头，12 组文件 = 16 个文件，
按**变体**（窄/宽、栈/堆、C/C++）与**flow**（45/68/01/05/43/62）铺开，
**不**按文件名字典序取前 N）：

| 组 | 旧侧 | 新侧 |
| --- | --- | --- |
| 121 s06 窄 `alloca` 45（同文件） | 0 | **1** ✅ |
| 121 s07 宽 `alloca` 45（同文件） | 0 | **1** ✅ |
| 121 s06 窄 `alloca` 68（跨文件） | 0 | **1** ✅ |
| 121 s07 宽 `alloca` 68（跨文件） | 0 | **1** ✅ |
| 122 s09 窄 heap 45（同文件） | 0 | **1** ✅ |
| 122 s09 宽 heap 45（同文件） | 0 | **1** ✅ |
| 122 s09 窄 heap 68（跨文件） | 0 | **1** ✅ |
| 122 s04 C++ 窄 heap 45（同文件） | 0 | **1** ✅ |
| 121 s06 窄 `alloca` 01（填充在本函数） | 1 | 1 ✔ |
| 121 s06 窄 `alloca` 05（对照） | 1 | 1 ✔ |
| 121 s06 窄 `alloca` 43（填充在别处，非全局） | 2 | 2 ✔ |
| 121 s06 窄 `alloca` 62（家族拆分） | 2 | 2 ✔ |
| 121 s02 窄 `alloca` 01（CWE-193） | 0 | 0 ✔ |

★ 八个**靶子**变体**全部** 0 → 1（窄/宽、栈/堆、C/C++、同文件/跨文件
**都**接上了）；五个**对照**组**逐条未动**
⇒ 本轮没有动到「填充在本函数」与「填充在别处但不经全局」这两种形状。

★ 跨文件那一组（flow 68）接上了 ⇒ **作用域键**在两个翻译单元里
是**同一个键**（外部链接 ⇒ 整个程序一个对象）。

### 3.5 口径等价

```
families compared: 20   identical: 20
THE OLD SIDE REPRODUCES THE PREVIOUS ROUND BYTE FOR BYTE
```

### 3.6 闸门链

```
suite: tests=1523 failures=0 errors=0 skipped=0
  cases                    1489
  as-expected              1457
  known-gaps               25
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

### 3.7 ★ 自身损伤：**一个**新增误报（诚实记账）

普查里 **+FP=1** 的**全部**来源是 `CWE121_OOB` 的一个桶：

```
CWE121_Stack_Based_Buffer_Overflow__CWE806_wchar_t_declare_snprintf_68
```

★ 诊断探针 `tmp/r428/probe_len/GlobalLengthTable.java`（**新侧专用**：
它引用 HEAD 没有的类 ⇒ 只在新侧编译）把那张程序级表**摊开**：

```
== the program-level table ==
  wide   global#..._68_badData     = 99
  wide   global#..._68_goodG2BData = 99      ← ★ 好侧也是 99
== the writers ==
  ..._68_bad : ..._68_badData     <- data_1   strlen=…  wcslen=99
  goodG2B    : ..._68_goodG2BData <- data_1   strlen=…  wcslen=99
```

好侧写的是 **四十九**（`wmemset(data, L'A', 50-1)`），表里却是 **九十九**
⇒ **写者自己都不知道内容有多长** ⇒ 读侧拿 99 去量 50 个元素的 `dest`
⇒ **好侧也被报**（FP）。

#### 3.7.1 为什么写者不知道：那一行**没被降低**

语料的 TAC（`tmp/r428/tac_68a.txt`）：

```
FUNCTION goodG2B
    dataBuffer_0 = alloca wchar[100], dataBuffer
    data_1 = dataBuffer_0
    nop
    // degraded: unhandled statement: CPPASTProblemStatement   ← 填充那一行
    gep_0 = gep data_1, 49
    *(gep_0) = L_0                                                ← 终止符还在
```

★ `wmemset` **不在 IR 里** ⇒ 跟踪器只剩**容量**这一条事实
（`alloca wchar[100]` ⇒ 99），而**终止符的下标（49）这条更紧的事实没人读**。

#### 3.7.2 触发条件：**文件里有 `#define`**（`tmp/r428/bisect_macro.py`）

同一个函数体，逐个换掉文件里的宏定义：

| 文件里的宏 | `wmemset` 调用 |
| --- | --- |
| 没有宏 | **在** ✅ |
| `#define SNPRINTF snprintf` | **丢** ❌ |
| `#define SNPRINTF _snwprintf` | **丢** ❌ |
| `#define FOO snprintf`（换个名字） | **丢** ❌ |
| `#define SNPRINTF 1`（换成数字） | **丢** ❌ |
| `#ifdef _WIN32 … #else … #endif`（整块） | **丢** ❌ |

★ 与**宏的名字**、与**宏的值**都无关 ⇒ 触发条件是
**「这个翻译单元里定义过宏」**。

再换一个维度（`tmp/r428/bisect_literal.py`）：

| 宏 + 字面量 | 那条语句 |
| --- | --- |
| 宏 + **窄**字面量（`memset(d, 'A', 49)`） | **在** ✅ |
| 宏 + **宽**字面量（`wmemset(d, L'A', 49)`） | **丢** ❌ |
| 宏 + 宽字面量，**没有**填充那一句 | **丢** ❌（丢的是**含宽字面量的那一句**） |

⇒ **CDT 的解析**在「有宏」时把**含宽字符字面量的语句**降级成
problem statement（`CPPASTProblemStatement`）⇒ 整条语句从 IR 里**消失**。
这是**前端**的缺陷，**不是**本轮引入的。

★ 语料为什么中招：`..._declare_snprintf_68a.c` 里有

```c
#ifdef _WIN32
#define SNPRINTF _snwprintf
#else
#define SNPRINTF snprintf
#endif
```

★ 而 `..._alloca_memcpy_68a.c` **没有**这段宏 ⇒ 它的 `wmemset` **在** IR 里
⇒ 跟踪器拿到 49 ⇒ **好侧安静**（普查里那个桶 FP=0）⇒
**同一族的两个变体，一个报一个不报，差别就是这段宏**。

#### 3.7.3 判定

**引擎没有判错**：按它知道的事实（内容至多 99 个宽字符），
99 > 50 **确实**是溢出。错的是**事实不够紧** ——
它被一个**前端丢掉语句**的缺陷饿着了。
这条 FP 是本轮把一个**沉默**的桶**叫醒**之后露出来的**旧缺陷**，
本轮**没有**引入新缺陷，但**确实**新增了一次误报 ⇒ **记在这里，不藏**。

★ 两条修法（本轮**不做**，留账）：

| 修法 | 落在哪 | 代价 |
| --- | --- | --- |
| 读**显式终止符**：`*(gep p, i) = 0` ⇒ `strlen(p) <= i`（IR 里**有**：`gep data_1, 49` + `*(gep_0) = L_0`） | `analyze/StringBoundTracker`（**新的一种事实来源**） | 分析侧；会**收紧**很多界 ⇒ 要**另起一轮**测量（可能丢 TP） |
| 让前端**看得见**宽字面量（有宏时别把语句降级） | `fathom-tac`（**前端**） | 改 IR ⇒ 按纪律**旧侧要带旧前端**；而且它是**解析**层面的改动 ⇒ 要**单独**测量 |

⇒ 下一轮（R429）从**第一条**入手。

## 4. 留账

* **初始化值不算写者**：它在程序**之前**跑，而**之后的**写者会把内容**换掉**
  ⇒ 把它算进去只会让界**更小**（更小＝少报）⇒ 一个**从不**被写的变量
  保留它初始化时的内容，而这张表对它**什么也不说**。
* **就地改内容不算**：`strcat(global, ...)` 只会让内容**更长**
  ⇒ 界仍然是上界 ⇒ **漏报**，不会**误报**。
* **两个写者**：取**最紧**的那个 ⇒ 哪个写者**最后**跑是**调用顺序**的问题，
  这张表**不回答** ⇒ 长的那个写者本该造成的缺陷被**漏掉**。
  （单元用例 `twoWritersOfOneFileScopeVariableAnswerWithTheTightestOne`
  把这条规则**钉住**。）
* **`ParameterWriteSizes` 与 `BufferBoundsNarrowChecker` 没有接上**这张表：
  它们问的是**别的问题**（被调方对自己说的话 / 窄缓冲区边界），
  本轮只动**越界检查器**的判定路径 ⇒ **留账**。
* **宽侧的容量 vs 长度**：本轮的宽侧探针**精确**（九十九 / 四十九），
  但那是**自写**用例（没有 `#define`）⇒ 语料里带**宏**的文件上，
  前端会把**含宽字面量的那一句**降级丢弃 ⇒ 写者只剩**容量**这一条事实
  ⇒ **好侧被误报**。机制、证据与两条修法见 **§3.7** ⇒ **留账**。
* **前端：宏 + 宽字面量 ⇒ 整条语句消失**（§3.7.2）：这是**前端**缺陷，
  改它要**改 IR** ⇒ 按纪律**旧侧要带旧前端** ⇒ **另起一轮**。

## 5. 落点

| 文件 | 动 |
| --- | --- |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/GlobalLengthSource.java` | 新增：程序级长度的**契约**（接口） |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/pointer/GlobalStringLengths.java` | 新增：程序级表（作用域键 → 最紧的长度），**解到不动点** |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/StringBoundTracker.java` | 走链的**最后**一步问程序 |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/pointer/ProgramTables.java` | 注册这张表（**按需**建） |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/memory/OutOfBoundsChecker.java` | 把表接到跟踪器上（**第一个问题**时才建表） |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R428MatrixCases.java` | 新增：矩阵 3 格 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R428GlobalLengthTest.java` | 新增：单元用例 7 例 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/MiniCases.java` | 接线（两个列表都要接） |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/RuleMiniCases.java` | 闸门用例一对 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/MatrixRegressionTest.java` | 格数 460 → 463 + 本轮断言 |
| `fathom-dfa/scripts/r270_mini_case_baseline.txt` | 闸门基线 |

★ **IR 版本不动**（`r420`）：本轮只改**读取器**，
IR 形状**没有**变化（`..._45_badData_0 = data_1` 与
`fn.globalRefOf` 本来就在 IR 里）。
