# R444：被调方顺着**调用方给的指针**写回去 —— 写的大小**往前**走

> 轮次：R444。日期：2026-12-31。上一轮：[R443](./R443-REFERENCE-PARAM-2026-12-31.md)
> 主题：R436 修了「缓冲区经**返回值**回来」，
> R443 修了它的姊妹路「缓冲区经**C++ 引用形参**回来」。
> 本轮修**第三条路**，也是**方向相反**的一条：
> **被调方**顺着调用方递过来的**指针**写进**调用方自己的缓冲区**。
>
> ```cpp
> /* 被调方 */
> void badSink(char **dataPtr) {          /* ★ 指向指针的形参 */
>     char *data = *dataPtr;               /* ★ 从形参里读出内层指针 */
>     memcpy(data, source, 11);            /* ★ 顺着它写 11 字节 */
> }
> /* 调用方 */
> void bad() {
>     char *data = new char[10];           /* ★ 十个字节 */
>     badSink(&data);                      /* ★ 把「指针的地址」递过去 */
> }
> ```
>
> ⇒ 这次**容量不需要回程**：缓冲区本来就是**调用方**的，
> 缺的是**被调方写了多少**这句话要**穿过调用点**传到调用方。
> ★ 本轮只修**一条**机制：**指针到指针形参通道**。
> **IR 不动**，**规则不动**，**检查器的判定逻辑不动**。

## 1. 观察：写在**调用方缓冲区**里的那一次写，调用方不知道

### 1.1 症状（语料自己的形状，`CWE122_..._cpp_CWE193_char_memcpy_63`）

```cpp
/* _63a.cpp —— 调用方 */
void badSink(char * * dataPtr);
void bad() {
    char * data;  data = NULL;
    data = new char[10];                   /* ★ FLAW: 没给结尾留位置 */
    badSink(&data);                        /* ★ 传的是「指针的地址」 */
}
```

```cpp
/* _63b.cpp —— 被调方 */
void badSink(char * * dataPtr) {
    char * data = *dataPtr;                /* ★ 从形参里读出内层指针 */
    { char source[10+1] = SRC_STRING;
      memcpy(data, source, (strlen(source) + 1) * sizeof(char));  /* ★ 11 字节进 10 字节 */
      printLine(data);  delete [] data; }
}
```

⇒ 引擎**安静**（本轮之前）。

### 1.2 读出来的 TAC（`TacDump`，两个文件在同一个 store 里）

```
FUNCTION r444_sink  params=[dataPtr_0]
    // qualified=...::badSink, mangled=badSink(char**)
    deref_0 = *(dataPtr_0)                 ← ★ 从形参里读出内层指针
    data_0 = deref_0                       ← ★ 拷一份到局部变量
    source_0 = alloca char[11], source
    call_0 = memcpy_0(data_0, source_0, 11)   ← ★ 顺着它写 11 字节
FUNCTION r444_caller  params=[]
    alloc_0 = new char[10]()               ← ★ 调用方自己的缓冲区：10 字节
    data_0 = alloc_0
    call_0 = r444_sink_0(&data)            ← ★ 实参是「data 的地址」
```

★ 三件事由 TAC 直接给出：

1. **被调方写的地方**是 `data_0`（一个**指针值**），
   而**指针的值**来自 `deref_0 = *(dataPtr_0)` —— 形参** pointee **里的那个指针**。
2. 调用点传的是 `&data` —— **不是** `data`。
3. 调用方那一侧，`data` 的值是 `new char[10]` ⇒ **10 字节**，
   这是**调用方**的摘要**已经知道**的事。

### 1.3 为什么引擎看不见

被调方的「我往形参 i 里写了 N 字节」这句话由
`ParameterWriteSizes`（`analyze` 包）产生。
它问的是**共享读取器** `ParameterTargets`：
「这个写的**落点**是哪个形参？」

而 `ParameterTargets.of` 答的是**另一个**问题：
「这个**地址**指向哪个形参的 pointee？」
—— 拷贝的实参**不是地址**，是**指针值** ⇒ 两个问题**答案不同**：

| 形状 | 写的落点 | 旧读取器的答案 |
| --- | --- | --- |
| 实参**就是**形参（`char *p`） | 形参的 pointee | `Target(p, [])` ✓ |
| 实参是**从形参读出来的**指针（`char **p`） | 形参 pointee 的**再下面一层** | `Target(p, [])` ✗ **少了一层** |

而且本轮这个形状**还多一截**：`data_0 = deref_0` 是**一次拷贝**，
旧读取器**不跟** `Assign` ⇒ 它连「这是从形参来的」都看不出来 ⇒
**根本不说这句话** ⇒ 调用方无从比较 ⇒ 沉默。

### 1.4 判据：**落点**要跟着话一起走

AGENTS.md 的纪律：「**两侧必须说同一个地方**」。
本轮的落点是**参数 pointee 的下面一层**（`*`），
所以两边都得知道这件事：

| 侧 | 谁说 | 说什么 |
| --- | --- | --- |
| 被调方 | `ParameterWriteSizes` | 「我往**我形参后面那个缓冲区**写了 N 字节」 |
| 调用方 | `OutOfBoundsChecker` | 「我递过去的那个指针**指着**的缓冲区有 M 字节」 |

⇒ **不是**把被调方的话**改写**成「我写进了形参」——
那会把**两层地方**当成**一层**，制造误报。

## 2. 机制

### 2.1 新的落点读取器：`ParameterTargets.ofWriteThrough`

`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/ParameterTargets.java`

`of` **不动**（污点侧在用它，改它会动到污点侧）。
**新增**一个方法，答**另一个**问题：

```java
public static Target ofWriteThrough(TacFunction fn, TacOperand pointer,
                                    List<TacOperand.TacVar> params)
```

- 实参是**指针值**，不是**地址** ⇒ 写的落点是**指针所指的那一块**，
  比指针自己**低一层**。
- 三种形状：

| 形状 | 落点 | 例子 |
| --- | --- | --- |
| 指针**就是**形参 | `Target(p, [])` | `void f(char *p){ memcpy(p, s, n); }` |
| 指针**从形参读出来** | `Target(p, ["*"])` | `void f(char **p){ char *q=*p; memcpy(q, s, n); }` |
| 指针**被索引挪过** | `Target(p, ["*", index])` | `void f(char **p){ char *q=(*p)+2; memcpy(q, s, n); }` |

- **跟一次 `Assign`**（拷贝）：`data_0 = deref_0` 里的 `data_0`
  跟到 `deref_0` ⇒ 才认得出它**来自形参**。
- **路径的相对基准**与 `of` 相同（相对**形参的 pointee**），
  **解引用步**用**污点侧**的词汇 `ParamPath.DEREF`（`"*"`）——
  ★「两侧必须说同一个地方」⇒ **同一个词汇**。

★ ★ **本轮最重要的一条**：**调用方只能判断它知道的那些地方**。

| 落点 | 调用方能判断吗 | 怎么办 |
| --- | --- | --- |
| 形参的**整个 pointee**（路径空） | **能**：它递过去的就是那个缓冲区 | 说（**原来就在说**） |
| pointee 的**下面一层**（路径 `["*"]`） | **能**：它递的是**指针的地址**，那个指针指着缓冲区 | 说（**本轮新增**） |
| pointee 里的**一个元素**（路径 `["i"]`） | **不能**：元素里那个指针指着多大，是**另一个问题** | **不新增**（沿用旧读取器的说法） |

⇒ 第三行是本轮**踩到**的：第一次实现时，元素路径也进了新表，
⇒ 语料里 `CWE122_..._66`（**「数据装在数组里传过去」**）那一族
**多出 58 个误报**（拿**数组**的大小去比**元素里那个缓冲区**的大小）。
⇒ 改法不是「比得准一点」，而是**别声称那个地方**——
调用方判不了的地方，被调方**就不说**。

### 2.2 陈述分成**两张表**：`ParameterWriteSizes`

`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/ParameterWriteSizes.java`

| 表 | 含义 | 调用方怎么用 |
| --- | --- | --- |
| `bytesByFormal` | 写在**形参自己的 pointee** 里 | 原来的绑定（实参是**指针值**或**数组地址**） |
| `bytesBehindByFormal` | 写在**形参后面那个缓冲区** 里 | **只有**实参是**地址**时才用 |

- 两张表**分开**：这两个**地方**不是同一个地方，
  拿**同一个**容量去比**两个**地方 ⇒ 比错一层 ⇒ 误报。
- **两张表都取 max**：写的大小是**上界**，最大的那个**先**溢出。
- **不定点**照旧（R432）：函数把形参**转交**给另一个函数时，
  两张表**各自**传递。

### 2.3 调用方一侧：`OutOfBoundsChecker.checkCalleeWriteSize`

`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/memory/OutOfBoundsChecker.java`

```java
Long behind = writes.bytesBehindFor(i);
if (behind == null) continue;
if (!TacAddresses.isAddressOf(arg)) continue;   /* ★ 实参必须是「地址」 */
long capacity = argumentCapacity(arg, summary, caller);
if (capacity < 0) continue;
if (behind <= capacity) continue;
reportCalleeWrite(s, calleeName, behind, capacity, "callee-write-behind=");
```

- **实参必须是地址**：只有**调用方递了「指针的地址」**，
  被调方顺着写的才**是调用方那个缓冲区**。
  实参是**指针值** ⇒ 那是**另一件事**（写进调用方缓冲区**的下面一层**）
  ⇒ 程序没说的话 ⇒ **沉默**。
- 容量还是**同一个读取器**（`argumentCapacity`）：实参是地址时，
  它读的是「**这个指针指着**的缓冲区有多大」——
  ★ 对 `char *data = new char[10]`，`bytesOfNamed("data")` = 10 ✓。
- **发现落在调用方**：拷贝在被调方，但**太小的那块**是调用方的 ⇒
  归属按**调用方**（与 R301/R432 同一约定）。

## 3. 测量

### 3.1 自写用例（**主证据**）

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R444MatrixCases.java`

3 格 × 两半 = **6 例**：

| 格 | 形状 | 报出半格 | 安静半格 |
| --- | --- | --- | --- |
| `c122-r444-pointer-to-pointer` | 语料自己的形状（11 字节进 10 字节） | 1（落在 `r444_writer`） | 0（拷 10 字节） |
| `c122-r444-pointer-to-pointer-crossfile` | 被调方在**另一个 TU** | 1 | 0（拷 5 字节） |
| `c122-r444-pointer-to-pointer-int` | 缓冲区按**元素**算（`new int[50]` = 200 字节） | 1（拷 400 字节） | 0（拷 200 字节） |

★ 每一半的发现**钉住函数** `r444_writer` ——
拷贝在被调方，**太小的那块**是调用方的 ⇒ 发现落在调用方。

★ 另有 **1 条「守卫」用例**（不是格子：格子有报出的那一半，
守卫只有安静的那一半）：
`c122-r444-pointer-value-not-the-place` ——
调用方递的是**指针值**（不是**指针的地址**）⇒
被调方顺着写的那个缓冲区在调用方缓冲区的**下面一层**
⇒ 程序没说 ⇒ **必须沉默**。
★ 「钉住沉默」的用例是**唯一**能抓住「把守卫放松成误报」的东西。

### 3.2 旧侧对照（**旧侧必须红**）

旧侧 = R443 的新侧（HEAD 的引擎）。

| 侧 | 迷你用例套件 | 矩阵版本测试 | 格子总数测试 |
| --- | --- | --- | --- |
| **旧侧** | **3 红**（正好是本轮 3 个「报出」半格：`got 0`，要 1） | 红 | 红（512 ≠ 515） |
| **新侧** | 0 红 | 绿 | 绿（515） |

★ 旧侧的红**只有**本轮的三条：旧的引擎看不见**指针到指针**那条通道，
而安静的那三格在旧侧**也是**安静的 ⇒ 「安静」那三格**不钉**新能力。
★ **守卫用例**（`c122-r444-pointer-value-not-the-place`）在**两侧都是绿** ——
它钉的是**沉默**，不是新能力 ⇒ 它在旧侧**不该**红，也确实**不红**。

### 3.3 模块套件（`fathom-dfa`，两侧）

| 侧 | tests found | successful | failed | skipped |
| --- | --- | --- | --- | --- |
| 旧侧 | 3296 | 3286 | **4**（= 本轮的三条 + 矩阵版本测试） | 3 |
| **新侧** | 3296 | **3290** | **0** | 3 |

### 3.4 能力矩阵 A/B（两侧快照，**1046 格**）

```
cells: 1046   SAME 1043   CHANGED 3
  CHANGED c122-r444-pointer-to-pointer-crossfile-report   old=0 new=1
  CHANGED c122-r444-pointer-to-pointer-int-report        old=0 new=1
  CHANGED c122-r444-pointer-to-pointer-report            old=0 new=1
```

★ 动的**只有**本轮的三条 ⇒ 没有别的格子被动。
（格子总数 1040 → 1046：本轮加了 3 格 × 2 半。）

### 3.5 迷你用例闸门

```
suite: tests=1644 failures=0 errors=0 skipped=0
  cases                    1610   (was 1603   → +7)
  as-expected              1580   (was 1573   → +7)
  known-gaps                 23   (不变)
  known-false-positives       7   (不变)
GATE PASSED: the suite is green and nothing moved
```

★ 新增的 7 例（3 格的 6 半 + 1 条守卫）全是 **as-expected**
⇒ **没有**新增的缺口，也没有新增的误报。

### 3.6 语料普查

**会动的家族 = 挂了越界检查器的家族**：

| 家族 | 注册表 | 为什么 |
| --- | --- | --- |
| CWE121 / 122 / 123 / 124 / 126 / 127 | `outOfBoundsOnly()` | 越界检查器**单独**跑 |
| 13 个 `_ALL` 家族 | `all()` | `all()` **含**越界检查器 |

**故意没跑**（它们的注册表**不跑**本轮动的检查器 ⇒ 原理上不会动）：
CWE-415（`doublefree`）、CWE-416（`uaf`）、CWE-590 / CWE-401（释放/泄漏检查器）、
CWE-476（`nullPointerOnly()`）。
⇒ 两边的**家族集完全相同**，可以合并。

**结果**（`tmp/r444/family_table.py`，桶级对照，
每一行都是**同一个家族集**的两侧）：

| 家族 | 桶数 | TP0 旧 | TP0 新 | FP0 旧 | FP0 新 | **+TP 行** | **+FP 行** |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **CWE121_OOB** | 4944 | 3298 | **3320** | 458 | 458 | **+44** | **+0** |
| **CWE122_OOB** | 5922 | 3860 | **3882** | 713 | 713 | **+44** | **+0** |
| CWE123_OOB | 144 | 0 | 0 | 0 | 0 | +0 | +0 |
| CWE124_OOB | 2048 | 710 | 710 | 4 | 4 | +0 | +0 |
| CWE126_OOB | 1452 | 447 | 447 | 114 | 114 | +0 | +0 |
| CWE127_OOB | 2048 | 334 | 334 | 150 | 150 | +0 | +0 |
| **6 个 OOB 家族小计** | 16558 | 8649 | **8737** | 1439 | 1439 | **+88** | **+0** |
| 13 个 `_ALL` 家族 | 4197 | 4154 | 4154 | 1413 | 1413 | +0 | +0 |
| **合计** | **20755** | 12803 | **12847** | 2852 | 2852 | **+88** | **+0** |

★ **两个口径不是一个数**：`TP0` 数的是「**报了至少一条**的桶」，
`+TP 行` 数的是**行**（一个桶里 `TP=2` 就是两行）。
⇒ **44 个桶**开始报 ⇒ **+88 行**命中。
（AGENTS.md 的纪律：引擎层检测数与 runner 行数分开说。）

★ **丢 TP 0 / 丢 FP 0** ⇒ 本轮**没有**让任何桶变差。
★ **动的是哪几个桶**（`tmp/r444/cmp_family.py`）：
CWE-121 的 **22 个桶**、CWE-122 的 **22 个桶**
（TP 0→2，FP 一直 0，FN 2→0）⇒ 动的全是 **`_63`** 那一条流 ——
**「把数据的指针从**一个**文件传到**另一个**文件」**，
也就是本轮修的那条通道。
★ 桶级归属：一条发现落在**坏函数**上 ⇒ 那个桶的**所有**拼写都算命中
（AGENTS.md 的纪律）⇒ 「+88 行」= **44 个桶**。
★ 其余 **17 个家族逐位相同**。
★ **口径检查**：旧侧的一个家族重跑一遍，与从 R443 复制来的文件
**逐字节相同**（IDENTICAL）⇒ 旧侧的文件确实是同一个引擎的同一次测量。
★ 每个家族的文件都带**完成标记**（`PROBE DONE`）——
没有标记的文件**不算结果**（`family_table.py` 会跳过并报出来）。

★ ★ **本轮**在普查里**抓到过自己**：第一版实现让**元素路径**
（`dataArray[2]`）也进了新表 ⇒ 普查测出 **58 个误报**
（`CWE122_..._66` 那一族）⇒ 改法是**不声称那个地方**（见 2.1）⇒ 重跑。

### 3.7 性能

**先测噪声底**（旧侧对旧侧，同一个 driver，`CWE122_OOB`，stride 10，
交替 min-of-3）：min 0.60 / median 0.76 / max 0.91 min
⇒ **底噪 ≈ 52.2%**（max over min），median-to-min 27.5%。
★ 这个底噪**很宽**，因为测量的时候**另一个会话**在同机上跑 maven/surefire
⇒ 底噪**必须**先测出来，否则任何差值都会被读成「结果」。

**再测两侧**（交替 min-of-5，`CWE122_OOB`，stride 10）：

| 侧 | min | median | max |
| --- | --- | --- | --- |
| 旧侧 | 0.56 | 0.60 | 0.79 |
| 新侧 | 0.60 | 0.62 | 0.76 |

- min-to-min：**+7.6%**
- median-to-median：**+2.9%**

⇒ 两个差值都**在底噪之内**（52.2%）⇒ **测不出差别**。

★ 这次选的是 **CWE-122**（**新通道真的会在这里触发**的那一族），
不是 R443 用的 CWE-121（那一族是纯 C，**一个引用/指针形参都没有**）。
⇒ 即便在**新代码真的会跑**的路上，差值也**落在底噪里**。

## 4. 留账（本轮**没做**的）

1. **类的 `sizeof` 没有折成数** ⇒ `class_*` 那一族仍然沉默：
   TAC 里 `sizeof(TwoIntsClass)` 落成字符串 `"typeid"` ⇒ 拷贝大小不知道。
   （自写用例 `tmp/r444/case_same.cpp` 的同族形状：**能**报；
   语料里 `class_*` 的那一族**不能** ⇒ 差别就在这个 `sizeof`。）
2. **C 语言的 `_63` 那一族仍然沉默**：调用方写的是
   `data = (char *)malloc(10 * sizeof(char));`
   ⇒ 尺寸落在 `call_0` / `cast_0` 上，**没有**落到 `data` 那个名字
   ⇒ 调用方的摘要里 `data` **没有**界 ⇒ 沉默。
   ★ 决定性对照（自写）：把那个**强制转换**去掉
   （`data = malloc(10);`）⇒ **就报了**（`tmp/r444/case_c_malloc_nocast.c`）
   ⇒ 缺口在**摘要的名字表不跟强制转换走**，**不在**本轮的通道上。
3. **「数据装在数组里传过去」那一族（`CWE122_..._66`）仍然沉默**：
   调用方递的是 `char *dataArray[5]`，被调方写的是 `dataArray[2]` 指着的那块。
   那个落点是**数组的一个元素** ⇒ 调用方**判不了**（元素里那个指针指着多大，
   是**另一个问题**：容器里的指针要一条**路径**）⇒ 被调方**不说话** ⇒ 沉默。
   ★ 这一族**本身**是真缺陷（坏的那侧确实溢出）⇒ 记为**欠账**。
   ★ 本轮**第一版**实现没有这条判据 ⇒ 普查测出 **58 个误报**
   ⇒ 改法不是「比得准一点」，而是**别声称那个地方**。
4. **实参是「指针值」时沉默**（故意）：被调方顺着写的那个缓冲区
   在调用方缓冲区的**下面一层** ⇒ 程序没说 ⇒ 沉默。
   （守卫用例 `c122-r444-pointer-value-not-the-place` 钉住这条。）
5. **实参是「数组的地址」时没有单独判**（留账）：形参是 `char**`、
   实参却是 `char(*)[10]` ⇒ **良构程序里是类型错误**，
   而「形参后面那个缓冲区」在数组上**不存在**。
   本轮**没有**为这种形状加判据 ⇒ 那一路的容量读的是**数组本身**的大小。
   ⇒ 语料里**没有**这种形状（普查的 FP 计数没动），
   但**别的**程序里可能有 ⇒ 记在这里。
6. **落点是「那个缓冲区里的一个元素」时不新增**：
   `Target(p, ["*", "2"])`（**缓冲区后面那个缓冲区**里的第 2 个元素）
   ⇒ 调用方**判不了** ⇒ 沿用**旧**读取器的说法（与本轮之前一样）。
7. **索引式写（`d[i] = ...`）跨调用仍然是缺口**（R443 的候选一）：
   本轮修的是**拷贝大小**这一侧；「被调方对形参的**最大下标**」是另一条摘要。

## 5. 下一轮

- **候选一**：「越界写 × 跨过程 × **索引式写**」——
  需要「被调方对形参的**最大下标**」的新摘要
  （`ParameterWriteSizes` 只认**拷贝**的字节数）
  ⇒ 实现要从 2000 行的 `OutOfBoundsChecker` 里抽出索引界读取器 ⇒ **风险大**。
- **候选二**：「**指针输出形参**」（`void f(char **out){ *out = malloc(10); }`）
  —— 与本轮**同族**，但方向相反：那里的**容量**要**往回**走
  （被调方**做**缓冲区，调用方**用**它）。
- **候选三**：`free(&标量局部)` 的 **IR 缺口**（前端要记下标量局部也可以被取地址）。

## 6. 文件

| 角色 | 文件 |
| --- | --- |
| 落点读取器 | `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/ParameterTargets.java` |
| 陈述 | `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/ParameterWriteSizes.java` |
| 检查器 | `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/memory/OutOfBoundsChecker.java` |
| 用例 | `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R444MatrixCases.java` |
| 登记 | `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/MiniCases.java` |
| 断言 | `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/MatrixRegressionTest.java`（`MATRIX_CELLS` 512 → **515**） |
| 基线 | `fathom-dfa/scripts/r270_mini_case_baseline.txt` |
| 诊断脚本 | `tmp/r444/case_pp_a.cpp`、`tmp/r444/case_pp_b.cpp`、`tmp/r444/case_same.cpp` |
| 测量脚本 | `tmp/r444/measure_r444.py`、`tmp/r444/run_cells.py`、`tmp/r444/matrix_ab.py`、`tmp/r444/gate_chain.py`、`tmp/r444/family_table.py`、`tmp/r444/cmp_family.py`、`tmp/r444/time_floor.py`、`tmp/r444/time_family.py` |
