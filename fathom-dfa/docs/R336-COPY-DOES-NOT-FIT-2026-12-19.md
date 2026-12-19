# R336 拷贝装不下目的地

## 1. 这一轮改了什么

### 1.1 先量：家族长什么样

R336 的起点是一次**普查**，不是一次猜测。取 Juliet 的两个缓冲溢出家族
（CWE-121 栈、CWE-122 堆），**六个变体、十二个文件**（变体感知抽样，
不是按文件名字典序取前 N 个），逐侧数：

| | TP | FP | FN | TN |
|---|---|---|---|---|
| HEAD（`4ab72a4`） | 6 | 6 | 6 | 6 |

一半漏报、一半误报。把十二个文件按**汇点**拆开，缺口是**两种**：

| 形状 | 文件 | 现象 |
|---|---|---|
| `memcpy(s.first, src, sizeof(s))` —— 把**整个对象**的大小写进它的一个**字段** | `char_type_overrun_memcpy` ×4 | 一条都不报（FN） |
| `memcpy(data, src, 100)`，`data = malloc(50)` —— 拷贝比**分配**大 | `c_CWE805_char_memcpy` ×2 | 一条都不报（FN） |
| `strcpy(data, source)`，`data = malloc(50/100)` —— 分配大小不可见 | `c_dest_char_cpy` / `c_src_char_cpy` ×4 | 好侧也报（FP） |
| `buffer[data] = 1`，`data` 来自 `atoi` —— 下标上界没有 guard | `CWE129_connect_socket` ×2 | 好侧也报（FP） |

⇒ **两个漏报形状都是同一个规则缺的东西**：缓冲区溢出是**两个数**的比较
——拷贝写多少、目的地装多少——而检查器一个数都不问。

### 1.2 探针实测：IR 里到底有什么

`tmp/r336/probe/Shapes336.java` 与 `Shapes336b.java`（自写片段），
`tmp/r336/probe/Real336.java`（**真实 Juliet 文件**的 TAC）。

真实文件 `c_CWE805_char_memcpy_01.c` 的 TAC：

```
TAC Call  :: call_0 = malloc_0(50)      CALLEE malloc_0 class=TacVar
TAC Cast  :: cast_1 = (char*) call_0
TAC Assign:: data_2 = cast_1
TAC Call  :: call_4 = memcpy_0(data_2, source_0, 100)   ARG data_2 type=char*
```

三件事由此确定：

1. **被调方是 `TacVar`（`malloc_0`），不是字符串常量** ⇒
   `BufferSizeComputer` 的分配器分支**够得着**这一条链（它的 `Call`
   分支只认 `TacVar` 形状）。
2. **分配大小不在 IR 的类型里**（`data_2` 的类型是 `char*`），只在
   `malloc_0(50)` 的**实参**里 ⇒ 要沿 `call_0 → cast_1 → data_2` 三跳
   走回去。
3. **字段的类型活过了指针**：`memcpy(p->first, src, sizeof(*p))` 的
   实参类型是 **`char[16]`** ⇒ **栈变体和堆变体可以用同一个数**回答
   「字段多大」。

### 1.3 改法

**(a) 新共享读取器 `analyze/dataflow/PlaceCapacity`** —— 回答
「这个地方能装多少字节」：

* **静态类型**：操作数的类型是数组 / 结构体 / union ⇒ 它自带大小
  （`char[16]` 是 16 字节）。
* **分配大小**：操作数是指针 ⇒ 沿定义链回到分配器调用。

⚠️ **按 `name#version` 走，不按裸名**：`BufferSizeSummary` 用**裸名**做键，
两个同名分配会撞车（Juliet 的 CWE-805 struct 家族正是这个形状：两个
`ALLOCA` 都叫 `call`）⇒ 拿到的容量是**另一个**缓冲区的大小 ⇒ 那不是漏报，
是**在正确程序上的误报**。

**(b) `BufferBoundsNarrowChecker` 的第四个形状（Pattern D）**：

```java
size  = 常量（实参 2）
cap   = 目的地的容量（静态类型或分配）
if (cap 已知 && size > cap) ⇒ 越界
```

`memcpy` / `memmove` 的第三个数是**字节**；`wmemcpy` 的第三个数是
**元素** ⇒ 本轮只做前两个（把元素数和字节数比会造出假阳性）。

**(c) Phi 的两条规则**（Juliet 的 flow variant 02 把源包在一个块里，
目的地于是成了 `phi(NULL, malloc(50))`）：

* **空指针那一支不是缓冲区** —— 往空指针里写是**空指针解引用**
  （CWE-476），不是溢出 ⇒ 不参与容量比较；
* 其余分支**都要有容量**，而目的地**以其中最小的一个为准** —— 拷贝装不下
  **最小**的那个缓冲区时，它就装不下。

---

## 2. 缺口与边界

### 2.1 本轮**没有**解决的四个误报

| 形状 | 为什么本轮不做 |
|---|---|
| `strcpy(data, source)` —— Pattern A 只判「dst 是变量」，不看目的地多大 | 需要「源的大小 vs 目的地的容量」⇒ 下一个形状 |
| `buffer[data] = 1` —— Pattern C 只判「下标是变量」，不看上界 guard | 需要区间事实 ⇒ 另一轮 |
| `memcpy` 的大小**不是常量** | 「不知道」不是证据 ⇒ 规则安静（这是 Pattern B 的地盘） |
| `wmemcpy` 的元素计数 | 需要按元素大小换算 ⇒ 另一轮 |

### 2.2 目的地容量读不出来的三种情况

* 目的地是**指针**而分配器的大小**不是常量**（`malloc(n)`，`n` 算出来）；
* 目的地是 **Phi**，其中一支的容量**不知道**（不是空指针，是真的读不出来）；
* 目的地是**字段**而结构体在堆上 —— 静态类型答得出**字段**多大，分配链
  答不出**字段在对象里的位置**（⇒ 本轮走静态类型那条路）。

---

## 3. 测量

### 3.1 家族普查（12 文件 / 6 变体，两侧）

| | TP | FP | FN | TN |
|---|---|---|---|---|
| 旧侧（HEAD `4ab72a4`） | 6 | 6 | 6 | 6 |
| **新侧（工作树）** | **12** | 6 | **0** | 6 |

⇒ **六个漏报全部变成真阳性，误报一个不多**（误报都落在另外两个形状上，
本轮没碰）。

### 3.2 矩阵（第二十三版，4 格 / 8 例）

矩阵：**194 格**（第二十三版新增 4 格 / 8 例）。

| 格 | 报告半边 | 安静半边 | 旧侧 |
|---|---|---|---|
| `c121-r336-copy-into-field` | 1 ✔ | 0 ✔ | ✘ |
| `c121-r336-copy-into-array` | 1 ✔ | 0 ✔ | ✘ |
| `c122-r336-copy-into-heap` | 1 ✔ | 0 ✔ | ✘ |
| `c122-r336-copy-into-heap-field` | 1 ✔ | 0 ✔ | ✘ |

每一格的安静半边都是**报告半边的孪生**：同样的代码，只有拷贝大小不同
（`sizeof(s)` 对 `sizeof(s.first)`、`malloc(50)` 对 `malloc(100)`）⇒
安静半边量的是**这条规则**，不是别的东西。

矩阵的欠账集合**不变**（本轮没有新增缺口，也没有还掉旧的）。

### 3.3 单元测试

`BufferBoundsNarrowCheckerTest` 新增 **6** 条：写进字段的整个对象要报、
写进字段的字段要安静、比分配大的拷贝要报、正好等于分配的拷贝要安静、
堆对象字段要报、大小**不是常量**要安静。

### 3.4 旧侧构造与模块套件

这一轮**动了两个已有文件**（`BufferBoundsNarrowChecker`、
`BufferSizeComputer`——后者的两个助手改成 `public`）并**加了一个新文件**
（`PlaceCapacity`）⇒ 旧侧是 **HEAD 的那两个文件**编进新树的副本，
**外加删掉 HEAD 没有的 `PlaceCapacity` 的三个 class**。两棵树的 class 差异
**5 个**，`build_old_side.py` 会核对（差异必须**只**落在被测代码上）。

| | 找到 | 跳过 | 成功 | 失败 |
|---|---|---|---|---|
| 新侧（工作树） | 2377 | 3 | 2371 | 0 |
| 旧侧（HEAD `4ab72a4`） | 2377 | 3 | 2363 | 8 |

旧侧的红，全部落在新能力上：

* org.opentest4j.AssertionFailedError: case c121-r336-copy-into-field-report produced 0 finding(s) but is pinned at 1: <none> ==> expected: <1> but was: <0>
* org.opentest4j.AssertionFailedError: expected one BUFFER_BOUNDS_NARROW finding for a copy that does not fit the field it writes into, got 0 ==> expected: <1> but was: <0>
* org.opentest4j.AssertionFailedError: expected one BUFFER_BOUNDS_NARROW finding for a copy that does not fit the field of a heap object, got 0 ==> expected: <1> but was: <0>
* org.opentest4j.AssertionFailedError: expected one BUFFER_BOUNDS_NARROW finding for a copy that is bigger than the allocation it writes into, got 0 ==> expected: <1> but was: <0>
* org.opentest4j.AssertionFailedError: case c121-r336-copy-into-field-report (CWE-121) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
* org.opentest4j.AssertionFailedError: case c121-r336-copy-into-array-report (CWE-121) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
* org.opentest4j.AssertionFailedError: case c122-r336-copy-into-heap-report (CWE-122) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
* org.opentest4j.AssertionFailedError: case c122-r336-copy-into-heap-field-report (CWE-122) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>


### 3.5 语料抽样（≤20 文件，变体感知）

files scanned: 16
MOVED CWE121_0_CWE121_Stack_Based_Buffer_Overflow__char_type_overrun_memcpy_01.c (CWE121): old=3 new=4
MOVED CWE121_1_CWE121_Stack_Based_Buffer_Overflow__char_type_overrun_memcpy_02.c (CWE121): old=4 new=5
MOVED CWE122_5_CWE122_Heap_Based_Buffer_Overflow__char_type_overrun_memcpy_01.c (CWE122): old=9 new=10
MOVED CWE122_6_CWE122_Heap_Based_Buffer_Overflow__char_type_overrun_memcpy_02.c (CWE122): old=13 new=14
MOVED CWE122_7_CWE122_Heap_Based_Buffer_Overflow__c_CWE805_char_memcpy_01.c (CWE122): old=7 new=8
MOVED CWE122_8_CWE122_Heap_Based_Buffer_Overflow__c_CWE805_char_memcpy_02.c (CWE122): old=17 new=18
findings: old=170 new=176
by finding (file + message): added=6 removed=0

⇒ **old=170 → new=176，added=6 / removed=0**：六个文件各多**一条**
`BUFFER_BOUNDS_NARROW`（ruleId `a1b2c3d4-…`），其余十个文件**逐条相同**。

那六个文件正是普查里那六个**漏报**的文件（`char_type_overrun_memcpy` ×4、
`c_CWE805_char_memcpy` ×2）⇒ 多出来的那一条**落在坏侧**，是**真阳性**。

⚠️ 抽样里还有 **10 个文件逐条相同**，包括 CWE-476（2）、CWE-415、CWE-467、
CWE-78、CWE-457 —— 本轮**没碰**那些家族，这是**不回退**的证据。

### 3.6 mini-case 库存与门禁

suite: tests=958 failures=0 errors=0 skipped=0
cases                    924
as-expected              887
known-gaps               30
known-false-positives    7
GATE PASSED: the suite is green and nothing moved

### 3.7 全仓编译

[INFO] BUILD SUCCESS

---

## 4. 下一轮的靶子

1. **`strcpy` 家族按「源的大小 vs 目的地的容量」判**（CWE-122 的四个
   变体、四个误报）：Pattern A 现在只判「dst 是变量」，所以**堆指针**也
   中招，而好侧的 `malloc(100)` 明明装得下。
2. **数组下标的上界 guard**（`connect_socket` 的两个误报）：Pattern C 只
   判「下标是变量」，`data >= 0 && data < 10` 这种上界它不认。
3. **`wmemcpy` 的元素计数**：按目的地的元素大小换算成字节。
4. **前端 `sizeof(<指针类型>)` 大小算错**：`sizeof(char *)` 被算成 1。
5. CWE-191 / 404 / 338 家族「该出的规则没出」；23/36、457/761/787/788、
   资源泄漏、并发、MISRA、符号执行、性能方向。
