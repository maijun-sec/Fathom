# R445：名字表要**穿过强制转换** —— 尺寸被 `cast` 挡住了

> 轮次：R445。日期：2026-12-31。上一轮：[R444](./R444-POINTER-TO-POINTER-2026-12-31.md)
> 主题：R444 修好了「被调方顺着调用方给的指针写回去」这条通道，
> 但它在 C 语言的那一族**仍然沉默**。
> 本轮修的是**摘要**的一处**缺口**，不是通道：
> **调用方自己的缓冲区有多大，这件事被一个 `cast` 挡住了。**
>
> ```c
> /* 被调方 */
> void badSink(char **dataPtr) {
>     char *data = *dataPtr;
>     memcpy(data, source, 11);            /* ★ 顺着它写 11 字节 */
> }
> /* 调用方 */
> void bad() {
>     char *data = (char *)malloc(10);      /* ★ 十个字节 —— 尺寸在 cast 后面 */
>     badSink(&data);                        /* ★ 把「指针的地址」递过去 */
> }
> ```
>
> ⇒ **强制转换不制造新对象**：`data` 和 `malloc` 的结果**指的是同一块内存**，
> 十个字节这个事实**成立**。
> ★ 本轮只修**一条**机制：**名字表穿过强制转换**。
> **IR 不动**，**规则不动**，**检查器的判定逻辑不动**。

## 1. 观察：尺寸**在 IR 里**，却**不在名字表里**

### 1.1 症状（语料自己的形状，`CWE122_..._CWE131_memcpy_63`）

```c
/* _63a.c —— 调用方 */
void CWE122_..._63b_badSink(int **dataPtr);
void CWE122_..._63_bad() {
    int * data;  data = NULL;
    data = (int *)malloc(10);               /* ★ FLAW: 没按 sizeof(int) 分配 */
    if (data == NULL) {exit(-1);}
    CWE122_..._63b_badSink(&data);          /* ★ 传的是「指针的地址」 */
}
```

```c
/* _63b.c —— 被调方 */
void CWE122_..._63b_badSink(int **dataPtr) {
    int * data = *dataPtr;
    { int source[10] = {0};
      memcpy(data, source, 10*sizeof(int));   /* ★ 40 字节进 10 字节 */
      printIntLine(data[0]);  free(data); }
}
```

⇒ 引擎**安静**（本轮之前）。

### 1.2 读出来的 TAC（`TacDump`）

```
FUNCTION CWE122_..._63_bad
    cast_0 = (int*) 0
    data_1 = cast_0
    call_0 = malloc_0(10)          ← ★ 十个字节在这里
    cast_1 = (int*) call_0         ← ★ ★ 尺寸被这个 cast 挡住
    data_2 = cast_1
    ...
    call_3 = CWE122_..._63b_badSink_0(&data)   ← ★ 实参是「data 的地址」
FUNCTION CWE122_..._63b_badSink
    deref_0 = *(dataPtr_0)
    data_0 = deref_0
    call_0 = memcpy_0(data_0, source_0, 40)   ← ★ 写 40 字节
```

### 1.3 为什么引擎看不见：**两种读法，答案不一样**

调用方要回答的是「**我递过去的那个指针指着多大一块**」。
实参是**地址**（`&data`）⇒ 地址**只带名字** ⇒ 只能**按名字**查 ⇒
查的是 `BufferSizeResolver` 的**名字表**（`bytesByName`）。

而**名字表按裸名（bare name）做键**，且**只**在这些地方被写入：
`Alloca`、`ALLOCA(N)`、`malloc`/`calloc`/`realloc`、`new T[N]`、以及
**赋值的一跳**（`data_0 = call_0`）。

⇒ `cast_1` **不在**表里 ⇒ `data_2 = cast_1` 这一跳**查不到源的名字**
⇒ 名字表里**没有** `data` ⇒ 调用方**不知道自己只有十个字节** ⇒ 沉默。

★ 决定性对照（自写，两个文件只差一个 `cast`）：

| 文件 | 写法 | 发现 |
| --- | --- | --- |
| `tmp/r444/case_c_malloc.c` | `char *data = (char *)malloc(10);` | **0**（本轮之前） |
| `tmp/r444/case_c_malloc_nocast.c` | `char *data = malloc(10);` | **1**（落在 `r444_writer`） |

⇒ 缺口在**摘要**，**不在**通道。

### 1.4 ★ 为什么**恰好**是「按名字」这件事会疼

同一个缓冲区，**实参是「指针值」**时引擎**早就知道**它多大：
`argumentCapacity` 对指针值走 `capacityInBytes` ⇒ `sizeOfWithUnit`
⇒ 那条**精确 SSA** 的链**会穿过 cast**（`castSourceSize` 跟着
`sizesBySsa` 走到分配那里）⇒ **10 字节** ✓。

⇒ 所以：**只有**当尺寸要**按名字**旅行时（实参是**地址**），
这个 cast 才会挡住它。
⇒ 这也解释了本轮的形状为什么**必须**配 R444 的通道：
「实参是地址」⇒ 被调方是**指向指针的形参** ⇒ R444 的
「写在形参**后面那个缓冲区**」的通道。

## 2. 机制

### 2.1 新表：**精确 SSA** 的字节表 `bytesBySsa`

`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/memory/BufferSizeResolver.java`

| 表 | 键 | 谁写 | 谁读 |
| --- | --- | --- | --- |
| `bytesByName`（原有） | **裸名** | 分配点 + 赋值一跳 | `bytesOfNamed` ⇒ `argumentCapacity`（**地址**实参） |
| `bytesBySsa`（**本轮新增**） | **`name#version`** | 分配点 + **cast** + 赋值一跳 | 本轮的**兜底** |

★ 为什么**必须**另开一张表：
裸名**说不出是哪一个值**——一个函数里两次分配就有两个 `call`，
而 `bytesByName` 是**先写者赢**。**cast** 又恰好是**同名**的
（一个函数里两个 cast 都叫 `cast`）⇒ **只能**按**精确 SSA** 记。
★ 这也解释了为什么**不能**把 cast 直接写进 `sizesByName`：
那样会**污染**裸名表，`sizeOfInternal` 的**第一跳**（裸名直查）
就会拿到**先写者**的尺寸 ⇒ 把**两个 cast** 的答案**混成一个**。

### 2.2 三处改动（**都只是「把尺寸带过 cast」**）

1. **分配点**：`Alloca` / `ALLOCA(N)` / `malloc` 家族 / `new T[N]`
   ⇒ 多写一份 `bytesBySsa[ssaKey(值)]`（与 `sizesBySsa` **同一个键**）。
2. **cast 一步**（新增分支）：
   ```java
   if (ins instanceof TacInstruction.Cast ca
           && ca.target() instanceof TacOperand.TacVar dst
           && ca.source() instanceof TacOperand.TacVar src) {
       Long count = s.sizesBySsa.get(ssaKey(src));
       if (count != null) s.sizesBySsa.putIfAbsent(ssaKey(dst), count);
       Long bytes = s.bytesBySsa.get(ssaKey(src));
       if (bytes != null) s.bytesBySsa.putIfAbsent(ssaKey(dst), bytes);
   }
   ```
   ★ **cast 不制造新对象** ⇒ 它带的尺寸就是**它 cast 的那个值**的尺寸。
3. **赋值一跳**（**兜底**）：名字表**什么都不知道**时，
   问**精确表**：
   ```java
   if (srcLen == null && srcBytes == null) {
       Long throughBytes = s.bytesBySsa.get(ssaKey(src));
       if (throughBytes != null) {
           srcBytes = throughBytes;
           s.bytesByName.putIfAbsent(dst.name(), throughBytes);
       }
   }
   ```
   ★ **两条限制**，两条都是**普查教出来的**：

   | 限制 | 为什么 |
   | --- | --- |
   | 只在名字表**什么都不知道**时才问 | 否则会改变**原有路径**说的话 |
   | 只写**字节表**，**不写** `pointsToByName` | 那张表是**裸名 + 后写者赢** ⇒ 一个分支的值会**盖掉**另一个 ⇒ **PHI 取最小值**的机制**永远轮不到问** |

   ★ 第二条是**本轮抓到的回归**（见 §3.7）。

### 2.3 **单位**（unit）怎么办

`bytesBySsa` 记的是**字节**，所以**不需要**再推单位。
但**计数**（`sizesBySsa`）的单位要跟着走：
`effectiveUnitForVar` **本来就会**穿过 cast（它走 `Cast`/`Assign` 两种 def）⇒
`malloc(10)` 的 `BYTES` 单位**自动**传到 `data` ⇒ 无需改动。

## 3. 测量

### 3.1 自写用例（**主证据**）

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R445MatrixCases.java`

3 格 × 两半 = **6 例**：

| 格 | 形状 | 报出半格 | 安静半格 |
| --- | --- | --- | --- |
| `c122-r445-cast-in-the-name-table` | 语料自己的形状（11 字节进 10 字节） | 1（落在 `r445_writer`） | 0（拷 10 字节） |
| `c122-r445-cast-int-elements` | 缓冲区按**元素**算（`10 * sizeof(int)` = 40 字节） | 1（拷 44 字节） | 0（拷 40 字节） |
| `c122-r445-cast-crossfile` | 被调方在**另一个 TU** | 1 | 0（拷 5 字节） |

★ 每一半的发现**钉住函数** `r445_writer`。

★ 另有 **1 条「守卫」用例**（不是格子）：
`c122-r445-cast-without-a-known-size` ——
分配的大小是**变量**（`malloc(n)`）⇒ 程序**没有说**缓冲区多大
⇒ 容量**未知** ⇒ **必须沉默**。
★ 「钉住沉默」的用例是**唯一**能抓住「有 cast 就有界」这种放松的东西。

### 3.2 旧侧对照（**旧侧必须红**）

旧侧 = R444 的新侧（HEAD 的引擎）。

| 侧 | 迷你用例套件 | 矩阵版本测试 | 格子总数测试 |
| --- | --- | --- | --- |
| **旧侧** | **3 红**（正好是本轮 3 个「报出」半格：`got 0`，要 1） | 红 | 红（515 ≠ 518） |
| **新侧** | 0 红 | 绿 | 绿（518） |

★ 旧侧的红**只有**本轮的三条 ⇒ 「安静」那三格**不钉**新能力。
★ **守卫用例**在**两侧都是绿** —— 它钉的是**沉默**，不是新能力。

### 3.3 模块套件（两侧）

`fathom-dfa`：

| 侧 | tests found | successful | failed | skipped |
| --- | --- | --- | --- | --- |
| 旧侧 | 3304 | 3294 | **4**（= 本轮的三条 + 矩阵版本测试） | 3 |
| **新侧** | 3304 | **3298** | **0** | 3 |

`fathom-main`（端到端那一侧）：

| 侧 | tests found | successful | failed |
| --- | --- | --- | --- |
| 旧侧 | 105 | 105 | **0** |
| **新侧** | 105 | **105** | **0** |

### 3.4 能力矩阵 A/B（两侧快照，**1052 格**）

```
cells: 1052   SAME 1049   CHANGED 3
  CHANGED c122-r445-cast-crossfile-report          old=0 new=1
  CHANGED c122-r445-cast-in-the-name-table-report  old=0 new=1
  CHANGED c122-r445-cast-int-elements-report       old=0 new=1
```

⇒ 动的**只有**本轮的三条 ⇒ 没有别的格子被动。
（格子总数 1049 → 1052：本轮加了 3 格 × 2 半。）

### 3.5 迷你用例闸门

```
suite: tests=1651 failures=0 errors=0 skipped=0
  cases                    1617   (was 1610   → +7)
  as-expected              1587   (was 1580   → +7)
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

**结果**（`tmp/r444/family_table.py tmp/r445`，桶级对照，
每一行都是**同一个家族集**的两侧）：

| 家族 | 桶数 | TP0 旧 | TP0 新 | FP0 旧 | FP0 新 | **+TP 行** | **+FP 行** |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **CWE121_OOB** | 4944 | 3320 | **3322** | 458 | 458 | **+4** | **+0** |
| **CWE122_OOB** | 5922 | 3882 | **3906** | 713 | 713 | **+48** | **+0** |
| CWE123_OOB | 144 | 0 | 0 | 0 | 0 | +0 | +0 |
| CWE124_OOB | 2048 | 710 | 710 | 4 | 4 | +0 | +0 |
| CWE126_OOB | 1452 | 447 | 447 | 114 | 114 | +0 | +0 |
| CWE127_OOB | 2048 | 334 | 334 | 150 | 150 | +0 | +0 |
| **6 个 OOB 家族小计** | 16558 | 8693 | **8719** | 1439 | 1439 | **+52** | **+0** |
| 13 个 `_ALL` 家族 | 4197 | 4154 | 4154 | 1413 | 1413 | +0 | +0 |
| **合计** | **20755** | 12847 | **12873** | 2852 | 2852 | **+52** | **+0** |

★ **两个口径不是一个数**：`TP0` 数的是「**报了至少一条**的桶」，
`+TP 行` 数的是**行**（一个桶里 `TP=2` 就是两行）。
⇒ **26 个桶**开始报 ⇒ **+52 行**命中。
（AGENTS.md 的纪律：引擎层检测数与 runner 行数分开说。）

★ **丢 TP 0 / 丢 FP 0** ⇒ 本轮**没有**让任何桶变差。
★ **动的是哪几个桶**（`tmp/r444/cmp_family.py`）：
CWE-121 的 **2 个桶**、CWE-122 的 **24 个桶**
（TP 0→2，FP 一直 0，FN 2→0）⇒ 动的全是 **`_63`** 那一条流 ——
**「把数据的指针从**一个**文件传到**另一个**文件」**，
也就是本轮修的那条通道（通道是 R444 的，本轮修的是**调用方那侧的容量**）。
★ 桶级归属：一条发现落在**坏函数**上 ⇒ 那个桶的**所有**拼写都算命中
（AGENTS.md 的纪律）⇒ 「+52 行」= **26 个桶**。
★ 其余 **17 个家族逐位相同**。
★ **口径检查**：旧侧的一个家族（CWE122）重跑一遍，与从 R444 复制来的文件
→ **逐字节相同**（IDENTICAL）⇒ 旧侧的文件确实是同一个引擎的同一次测量。
★ 每个家族的文件都带**完成标记**（`PROBE DONE`）——
没有标记的文件**不算结果**（`family_table.py` 会跳过并报出来）。

### 3.7 ★ 普查**抓到过自己**：`_12` 那条流**丢了**一个真阳性

第一版实现里，那个**兜底**顺手也把**计数**写进了 `pointsToByName`。
普查立刻报出来：

```
CWE122_Heap_Based_Buffer_Overflow__CWE131_memcpy_12   TP 1->0   FN 0->1
CWE122_Heap_Based_Buffer_Overflow__CWE131_loop_12     TP 1->0   FN 0->1
CWE122_Heap_Based_Buffer_Overflow__CWE131_memmove_12  TP 1->0   FN 0->1
```

⇒ **一个桶从 1 个命中变成 0 个** ⇒ 这是**回归**，不是零位移。

**为什么**（`_12` 流的 TAC）：

```
BLOCK if_then_1
    call_1 = malloc_0(10)
    cast_1 = (int*) call_1
    data_2 = cast_1          ← 这个分支：10 字节
BLOCK if_else_2
    call_4 = malloc_0(40)
    cast_3 = (int*) call_4
    data_3 = cast_3          ← 另一个分支：40 字节
BLOCK if_merge_3
    data_4 = phi(data_2@if_merge_5, data_3@if_merge_7)   ← 合并
    call_8 = memcpy_0(data_4, source_0, 40)               ← 写 40 字节
```

★ 正确的界是**两个分支里小的那个**（10 字节）⇒ 40 > 10 ⇒ 该报。
这由 `sizeOfInternal` 的 **PHI 机制**（`phiSourceSize`：**取最小**）给出。

而本轮第一版把 `pointsToByName["data"]` 写成了**某一个分支**的值 ——
那张表是**裸名 + 后写者赢** ⇒ 它在 `sizeOfInternal` 里排在
`phiSourceSize` **前面** ⇒ **PHI 机制根本没被问到** ⇒ 界变成了 40 ⇒ 不报。

⇒ **修法**：那个兜底**只写字节表**（`bytesByName`），
**不碰** `pointsToByName` ⇒ `sizeOfInternal` 的**原有次序**恢复原样。
⇒ 重跑定向对照（flow 12/33/34/63，两侧）：

```
buckets old=492 new=492   moved=24
  （全部是 _63：TP 0->2  FP 0->0  FN 2->0）
```

⇒ `_12` **不再丢**；`_33`/`_34` **回到旧侧的样子**（第一版里的那两个「+」
也是这个毛病的产物，不是真的能力）。

★ 教训（写进 AGENTS.md 的同一类）：**一张表被谁读、什么时候被读**，
决定它能写什么。`pointsToByName` 是 `sizeOfInternal` 的**快路**，
它一旦有值，**PHI 取最小**就轮不到了。

### 3.8 性能

**先测噪声底**（旧侧对旧侧，同一个 driver，`CWE122_OOB`，stride 10）：
**测了两次**——这台机器**时安静时吵**：

| 底噪测量 | min | median | max | max over min | median over min |
| --- | --- | --- | --- | --- | --- |
| 第 1 次（安静时） | 0.75 | 0.75 | 0.77 | **2.2%** | 0.3% |
| 第 2 次（吵时） | 0.70 | 0.76 | 0.79 | **13.1%** | 7.7% |

★ 同一个**没有变化**的引擎，两次底噪测量就差了 **6 倍** ⇒
**底噪本身是变的**，所以单看一次底噪不够。

**再测两侧**（交替 min-of-5，`CWE122_OOB`，stride 10）——**也测了两次**：

| 测量 | 旧侧 min / median | 新侧 min / median | min-to-min | median-to-median |
| --- | --- | --- | --- | --- |
| 第 1 次 | 0.66 / 0.73 | 0.73 / 0.77 | **+10.8%** | **+6.2%** |
| 第 2 次 | 0.50 / 0.54 | 0.50 / 0.52 | **+0.7%** | **−4.2%** |

⇒ ★★ **两次测量彼此的差，比它们与零的差还大**
⇒ ⇒ **测不出差别**（不是「没有差别」，是**测不出来**）。

★ 第 2 次测量里两侧的 max 分别是 1.81 / 2.33 min（正常值 0.5）
⇒ 主机在测量末尾有一次**很大的**扰动。

★ 代价的来源（记为欠账，见 §4 第 7 条）：
本轮给**每个 cast** 和**每个赋值**加了一次**精确表**查询，
而那张表的键是**拼出来的字符串**（`name + "#" + version`）⇒
每个 cast 多两次字符串拼接。

## 4. 留账（本轮**没做**的）


1. **名字表是「先写者赢」** ⇒ 一个**被重新赋值**的变量，
   它的容量可能被**说小** ⇒ 误报。
   ★ 这个毛病是**旧的**：HEAD 上**没有** cast 的同一个形状**也**报
   （自写 `tmp/r445/case_two_nocast.c`，旧侧 1 条）。
   本轮只是把它**延伸**到**带 cast** 的形状。
2. **「引用形参」那一条流（`_33`/`_34`）仍然沉默**：
   ```cpp
   int * &dataRef = data;      /* ★ 局部引用绑定到 data */
   data = (int *)malloc(10);
   { int * data = dataRef;     /* ★ 顺着引用读 */
     memcpy(data, source, 10*sizeof(int)); }   /* ★ 40 字节进 10 字节 */
   ```
   TAC 里是 `dataRef_0 = &data` + `load_0 = *(dataRef_0)` ⇒
   **地址格子模型**认得出「这个格子就是 `data`」，
   但格子**没有**被**指针**写过 ⇒ 它**不知道** `data` 现在指着谁
   ⇒ 界**未知** ⇒ 沉默。
   ⇒ 缺口是「**格子的主人是个普通变量时，格子里装的就是那个变量的值**」
   —— 一条**格子模型**的判据，**不是**本轮的机制。
3. **索引式写（`d[i] = ...`）跨调用仍然是缺口**（R443 的候选一）：
   `CWE122_..._CWE131_loop_63` 那一族**本轮仍然沉默**
   （它的 sink 是**逐元素**写，不是拷贝 ⇒ 要另一条摘要：
   「被调方对形参的**最大下标**」）。
4. **「数据装在数组里传过去」那一族（`CWE122_..._66`）仍然沉默**：
   落点是**数组的一个元素** ⇒ 调用方**判不了** ⇒ 被调方**不说话**。
5. **类的 `sizeof` 没有折成数** ⇒ `class_*` 那一族仍然沉默
   （TAC 里 `sizeof(TwoIntsClass)` 落成字符串 `"typeid"`）。
6. **cast 的源是**一个**已经被 mem2reg 掉的声明数组**时，
   尺寸**可能**到不了 cast（`Alloca` 指令被删 ⇒ 第一遍扫描看不到它）。
   ⇒ 自写 `tmp/r445/case_edges.c` 的 `r445_cast_of_a_local_array`
   **仍然报**（因为那个数组的 `Alloca` **还在**——它的地址被取过），
   但**别的**形状里可能拿不到 ⇒ 记在这里。
7. **性能**：本轮给**每个 cast** 和**每个赋值**加了一次**精确表**查询，
   而那张表的键是**拼出来的字符串**（`name + "#" + version`）
   ⇒ 每个 cast 多两次字符串拼接。
   ⇒ 在这台机器上**测不出差别**（两次测量互相矛盾，见 §3.8），
   但**安静的机器上**仍可能看到百分之几的代价
   ⇒ 记为欠账：精确表改用**不拼字符串的键**（一个 `(name, version)` 记录）。

## 5. 下一轮

- **候选一（本轮定的靶子）**：「**局部引用绑定**」——
  `int * &dataRef = data;` ⇒ 顺着引用读，**读到的就是那个变量**。
  ⇒ 缺口是**格子模型**的一条判据：
  「**格子的主人是个普通变量时，格子里装的就是那个变量的值**」。
  ⇒ 自写对照（`tmp/r446/case_ref_binding.cpp`）：
  同样的拷贝，**顺着普通变量**会报，**顺着引用**不会 ⇒ 缺口定位在引用这一侧。
  ⇒ 影响的是语料的 `_33`/`_34` 那两条流（引用形参，**同一个文件**里）。
- **候选二**：「越界写 × 跨过程 × **索引式写**」——
  需要「被调方对形参的**最大下标**」的新摘要
  ⇒ 要从 2000 行的 `OutOfBoundsChecker` 里抽出索引界读取器 ⇒ **风险大**。
- **候选三**：「**指针输出形参**」（`void f(char **out){ *out = malloc(10); }`）
  —— 与 R444 **同族**，方向相反：那里的**容量**要**往回**走。
- **候选四**：`free(&标量局部)` 的 **IR 缺口**（前端要记下标量局部也可以被取地址）。
- **候选五**：**名字表的「先写者赢」** ⇒ 容量可能被说小 ⇒ 误报
  （旧的，但本轮延伸了它）。修法：按**调用点之前活着的那个值**来查。
- **候选六**（性能）：精确表改用**不拼字符串的键**。

## 6. 文件

| 角色 | 文件 |
| --- | --- |
| 摘要（生产侧） | `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/memory/BufferSizeResolver.java` |
| 用例 | `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R445MatrixCases.java` |
| 登记 | `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/MiniCases.java` |
| 断言 | `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/MatrixRegressionTest.java`（`MATRIX_CELLS` 515 → **518**） |
| 基线 | `fathom-dfa/scripts/r270_mini_case_baseline.txt` |
| 诊断脚本 | `tmp/r445/case_edges.c`、`tmp/r445/case_two_nocast.c`、`tmp/r445/probe_summary.py` |
| 测量脚本 | `tmp/r445/measure_r445.py`、`tmp/r445/run_cells.py`、`tmp/r445/matrix_ab.py`、`tmp/r445/gate_chain.py`、`tmp/r445/cmp_buckets.py`、`tmp/r445/time_floor.py`、`tmp/r445/time_family.py` |
