# R446：**局部引用绑定** —— 格子的主人是普通变量时，格子里装的就是那个变量的值

> 轮次：R446。日期：2026-12-31。上一轮：[R445](./R445-CAST-SIZE-TABLE-2026-12-31.md)
> 主题：R445 的留账第 2 条（**「引用形参」那一条流（`_33`/`_34`）仍然沉默**）就是本轮的靶子。
> 本轮修的是**格子模型**的一条判据：
> **格子的主人是个普通变量时，格子里装的就是那个变量的值。**
>
> ```cpp
> int * data;
> int * &dataRef = data;          /* ★ 局部引用绑定 */
> data = (int *)malloc(10);        /* ★ 十个字节 */
> { int * data = dataRef;          /* ★ 顺着引用读 —— 读到的就是 data */
>   memcpy(data, source, 10*sizeof(int)); }   /* ★ 40 字节进 10 字节 */
> ```
>
> ⇒ 引用绑定给 `data` 的存储**加了第二个名字**；顺着引用读，**读到的就是那个变量**。
> ⇒ ★ 本轮只修**一条**机制：**局部引用绑定这条通道**。
> **IR 不动**（前端 R282 已经把绑定降成了「取地址 + 顺着它读」），
> **规则不动**，**检查器的判定逻辑不动**。

## 1. 观察：**地址格子**认得出主人，格子却**没有装东西**

### 1.1 症状（语料自己的形状，`CWE122_..._CWE131_memcpy_33`）

```cpp
void bad() {
    int * data;
    int * &dataRef = data;          /* ★ 局部引用绑定 */
    data = NULL;
    data = (int *)malloc(10);       /* ★ FLAW: 没按 sizeof(int) 分配 */
    if (data == NULL) {exit(-1);}
    {
        int * data = dataRef;       /* ★ 顺着引用读（★ 而且这里还**遮蔽**了外层的 data） */
        {
            int source[10] = {0};
            memcpy(data, source, 10*sizeof(int));   /* ★ 40 字节进 10 字节 */
            printIntLine(data[0]);
            free(data);
        }
    }
}
```

⇒ 引擎**安静**（本轮之前）。

### 1.2 读出来的 TAC（`TacDump` + `ShadowDump`）

```
FUNCTION bad
  dataRef_0 = &data              ← ★ 绑定：引用 = data 的地址
  call_0 = malloc_0(10)
  cast_0 = (int*) call_0
  data_1 = cast_0                ← ★ data 的值：十个字节
  ...
  load_0 = *(dataRef_0)          ← ★ 顺着引用读 = 读 data 的格子
  data_3 = load_0                ← ★ 这一行**遮蔽**了外层的 data
  ...
  call_3 = memcpy_0(data_3, source_0, 40)   ← ★ 写 40 字节

  shadowings = {data_3=data}     ← ★ R388 的事实：data_3 是**另一个变量**
  defs data  = 1:Assign | 2:Assign | 3:Assign(SHADOW)
```

### 1.3 为什么引擎看不见：**格子只收 store**

`AddressCells`（R617 的**地址格子模型**）的两条规则是：

```
p = &x;   ⇒  p designates x
d = *p;   ⇒  d reads x's cell
*p = v;   ⇒  x's cell becomes v
```

⇒ `load_0 = *(dataRef_0)` 读的是 **`data` 的格子**，这一点模型**认得出**
（`designatedObject` 顺着 `dataRef_0 = &data` 走到 `AddressOf("data")`）。
⇒ 但**格子里的东西**只从 **store** 里收（`cellValues` 只看 `TacInstruction.Store`），
而 `data` 的值是**直接赋值**的（`data_1 = cast_0`）⇒ **格子是空的** ⇒
`addressCellSize` 答不出界 ⇒ 界**未知** ⇒ 沉默。

★ `AddressCells` 的类注释**早就写下了**这件事：

> **Why the cell only collects stores.** … would confuse the *shadowed*
> variables: in C a block may declare a new `x` that shadows an outer one,
> and TAC gives both the same base name.

⇒ 这条注释说「**直接赋值不能进格子**」的理由是**影子变量**分不清。
⇒ ★ **R388 把那个缺的事实放进 IR 了**：`TacFunction.isShadowing(var)`
  说「这个声明引入的是**另一个**变量，它遮蔽了同名的外层变量」。
⇒ ⇒ 缺的不是「直接赋值能不能进格子」，而是「**怎么把影子认出来**」。

### 1.4 ★ 决定性对照（自写，同一个形状，只差「顺着引用」还是「顺着变量」）

`tmp/r446/case_ref_binding.cpp`：两个函数，**只差一个 `&`**。

| 函数 | 写法 | 旧侧 | **新侧** |
| --- | --- | --- | --- |
| `r446_plain_copy` | `int *p = data;`（顺着**普通变量**） | **1** | **1** |
| `r446_ref_binding` | `int *p = dataRef;`（顺着**引用**） | **0** | **1** ★ |

⇒ 缺口在**格子模型**，**不在**通道，也**不在**分配大小那一侧：
同样的缓冲区、同样的拷贝长度，**顺着变量**会报，**顺着引用**不会。

### 1.5 规模

`tmp/r446/ref_flows.py`：语料里「局部引用」这条流（`_33`/`_34`）共 **840 个桶**
（CWE121 228、CWE122 244、CWE124 92、CWE127 92、CWE126 60、CWE123 6、
CWE256 4、CWE400 30、CWE427 20、CWE606 20、CWE675 8、CWE773 6、CWE775 6）。

`tmp/r446/ref_state.py`（读普查的文件，**不看源码**）：

| | 沉默（TP=0） | 有报告 | 带误报 |
| --- | --- | --- | --- |
| **旧侧** | 382 | 434 | 107 |
| **新侧** | **314** | **502** | **107** |

⇒ **68** 个桶从沉默变成有报告，**误报一个没多** ✔
（这个 **68** 与 §3.6 普查的 **+68** 是同一批桶。）

## 2. 机制

### 2.1 新读取器：`AddressCells.localCellValue(String)`

`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/pointer/AddressCells.java`

**回答**：「这个**局部变量**现在装着什么值？」

| 判据 | 做法 | 为什么 |
| --- | --- | --- |
| **哪些定义属于这个变量** | 跳过 `fn.isShadowing(var)` 为真的那些定义 | R388 的事实：影子声明是**另一个**变量，只是**同名** |
| **哪一个赢** | **版本号最大的那个**（TAC 按程序顺序发版本号 ⇒ 最后一个定义） | 变量**只装一个值**；「取最小」会把**后来那次**更大的分配说小 ⇒ 误报 |

★ **不写进任何名字表**：它只回答「这个变量装什么」，
由调用方（`BufferSizeResolver`）在**问的时候**去解 ⇒ 不会污染
`sizesByName` / `pointsToByName` 那些**裸名**表（R445 的教训：一张表被谁读，
决定它能写什么）。

### 2.2 引用绑定这条通道（**尺寸**）

`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/memory/BufferSizeResolver.java`

`addressCellSize` 里，store 那条路走完之后加一条**兜底**：

```java
Long refLen = referenceBindingSize(ld, object, visited);
if (refLen != null) return refLen;
```

`referenceBindingSize` 的三个条件：

1. **load 的地址操作数是 `TacType.Reference`** ⇒ 这是**引用绑定**，
   不是普通的 `&x`（那是**指向指针的指针**，它的格子是**被 store 写过的**，
   老路已经管了）⇒ **判据是类型，不是名字**；
2. `cells.localCellValue(object)` ⇒ 被绑定变量的值（§2.1）；
3. `sizeOfInternal(那个值)` ⇒ 它的尺寸。

★ 兜底 ⇒ 只在**老路什么都说不出来**的时候才问 ⇒ **不会改**老路说的话。

### 2.3 ★ 引用绑定这条通道（**单位**）：**尺寸**和**单位**必须**一起**走

第一版实现只做了 §2.2 ⇒ 自写用例**只有影子那一格**绿，另外两格**不报**。
探针（`tmp/r435/probe/CapSizes.java`）把话说得很清楚：

```
call memcpy_0 dst=p_0 size=10 unit=UNKNOWN
```

⇒ **尺寸**对了（10 字节），**单位**是 `UNKNOWN`。
⇒ 而「单位未知 ⇒ 按**元素**算」（R363 v6）⇒ 10 字节被当成 10 个元素 ⇒
× 元素大小 4 ⇒ **40 字节** ⇒ 拷贝 40 字节 ⇒ **正好装下** ⇒
R200 的反向校验（`size=N bound=M` ⇒ `N <= M` ⇒ 丢弃）把这条发现**丢了**。

⇒ 原因：**单位**的链（`effectiveUnitForVar`）只走 **Cast / Assign**，
**不走 Load** ⇒ 而引用绑定恰好在链上插了一个 **load**。

⇒ **修法**：在**同一条通道**上补一步 —— load 的地址是引用时，
**单位**就是被绑定变量的值的单位：

```java
if (ins instanceof TacInstruction.Load ld
        && ... && addr.type() instanceof TacType.Reference) {
    Unit viaRef = referenceBindingUnit(s, fn, ld, visited);
    if (viaRef != Unit.UNKNOWN) return viaRef;
}
```

★ 尺寸与单位是**同一个值**的两个侧面 ⇒ **一起**走同一条通道。
★ 判据仍然是**类型**（`TacType.Reference`）⇒ 普通的 `&x` **不受影响**。

## 3. 测量

### 3.1 自写用例（**主证据**）

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R446MatrixCases.java`
（3 格 × 2 半 + **2** 条守卫 = **8** 例）。

| 用例 | 形状 | 期望 |
| --- | --- | --- |
| `c122-r446-reference-binding-report` | 引用把缓冲区带到拷贝，拷贝写 40 字节而缓冲区只有 10 字节 | **1** |
| `c122-r446-reference-binding-quiet` | 同样的形状，缓冲区是 40 字节 | **0** |
| `c122-r446-reference-binding-last-assignment-report` | 变量被赋**两次**，**最后一次**是 10 字节 | **1** |
| `c122-r446-reference-binding-last-assignment-quiet` | 同样的形状，**最后一次**是 40 字节 | **0** |
| `c122-r446-reference-binding-shadow-report` | 语料自己的形状：内层声明**遮蔽**外层变量 | **1** |
| `c122-r446-reference-binding-shadow-quiet` | 同样的形状，外层变量是 40 字节 | **0** |
| `c122-r446-reference-binding-unknown-size`（守卫） | 分配大小是**变量** ⇒ 界未知 | **0** |
| `c122-r446-reference-binding-unassigned`（守卫） | 被绑定的变量**从没被赋值** | **0** |

★ **第 2 格（`last-assignment`）的安静半格是判据**：
「取**最小**的分配」会把那个形状**说成缺陷**（先 10 字节、后 40 字节 ⇒ 最小是 10）
⇒ 这一格把「**最后一个定义赢**」钉住。
★ **第 3 格（`shadow`）的报出半格也是判据**：
把**影子**声明的值当成外层变量的值 ⇒ 界会**递归**到读不出 ⇒ **不报**。

### 3.2 旧侧对照（**旧侧必须红**）

旧侧 = **R445 的新侧**（= 本轮之前的引擎），两侧跑**同一套**用例
（用例类是量具，两侧**必须**相同）：

```
CASE c122-r446-reference-binding-report                    expect=1 got=0   ★ 红
CASE c122-r446-reference-binding-quiet                     expect=0 got=0
CASE c122-r446-reference-binding-last-assignment-report   expect=1 got=0   ★ 红
CASE c122-r446-reference-binding-last-assignment-quiet    expect=0 got=0
CASE c122-r446-reference-binding-shadow-report             expect=1 got=0   ★ 红
CASE c122-r446-reference-binding-shadow-quiet              expect=0 got=0
GUARD c122-r446-reference-binding-unknown-size             expect=0 got=0
GUARD c122-r446-reference-binding-unassigned               expect=0 got=0
```

⇒ 旧侧**恰好**红在 **3** 个报出半格，安静半格与守卫**全绿** ✔
⇒ 新侧 **8/8 绿** ✔
⇒ ★ 「新侧全绿」**没有**证明新代码起了作用 —— 是**旧侧红**证明的。

### 3.3 模块套件（两侧）

**fathom-dfa**：

| 侧 | found | successful | failed | skipped |
| --- | --- | --- | --- | --- |
| **旧** | 3313 | 3303 | **4** | 3 |
| **新** | 3313 | 3307 | **0** | 3 |

旧侧的 4 条红项 = **3** 条 mini-case 的报出半格 + **1** 条矩阵版本断言
（`theHundredAndThirtyFirstEditionCellsAreGreen`）—— 也就是**本轮钉的东西**。

**fathom-main**：两侧 **105 / 105 / 0 failed**。

### 3.4 能力矩阵 A/B（两侧快照，**1058 格**）

```
cells: 1058   SAME 1055   CHANGED 3
  CHANGED c122-r446-reference-binding-last-assignment-report   old=0 new=1
  CHANGED c122-r446-reference-binding-report                   old=0 new=1
  CHANGED c122-r446-reference-binding-shadow-report            old=0 new=1
```

⇒ 动的**只有**本轮的 3 个报出半格；其余 **1055** 格**逐位相同**。

### 3.5 迷你用例闸门

```
suite: tests=1659 failures=0 errors=0 skipped=0
  cases                    1625   (旧 1617)
  as-expected              1595   (旧 1587)
  known-gaps                  23   (不变)
  known-false-positives        7   (不变)
GATE PASSED: the suite is green and nothing moved
```

★ 基线的 diff **只有** 2 个计数器 + **8** 条新用例，
**没有**既有用例改判定 ⇒ 本轮**没有**制造新的缺口，也没有消掉旧的。

### 3.6 语料普查

**会动的家族 = 挂了越界检查器的家族**（与 R445 同一批）：

| 家族 | 注册表 | 为什么 |
| --- | --- | --- |
| CWE121 / 122 / 123 / 124 / 126 / 127 | `outOfBoundsOnly()` | 越界检查器**单独**跑 |
| 13 个 `_ALL` 家族 + FLOW17_ALL | `all()` | `all()` **含**越界检查器 |

**故意没跑**（它们的注册表**不跑**本轮动的检查器 ⇒ 原理上不会动）：
CWE-415（`doublefree`）、CWE-416（`uaf`）、CWE-590 / CWE-401（释放/泄漏检查器）、
CWE-476（`nullPointerOnly()`）。
⇒ 两边的**家族集完全相同**，可以合并。

**结果**（`tmp/r444/family_table.py tmp/r446`，桶级对照）：

| 家族 | 桶数 | TP0 旧 | TP0 新 | FP0 旧 | FP0 新 | **+TP 行** | **+FP 行** |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **CWE121_OOB** | 4944 | 3322 | **3354** | 458 | 458 | **+32** | **+0** |
| **CWE122_OOB** | 5922 | 3906 | **3938** | 713 | 713 | **+32** | **+0** |
| CWE123_OOB | 144 | 0 | 0 | 0 | 0 | +0 | +0 |
| CWE124_OOB | 2048 | 710 | 710 | 4 | 4 | +0 | +0 |
| **CWE126_OOB** | 1452 | 447 | **451** | 114 | 114 | **+4** | **+0** |
| CWE127_OOB | 2048 | 334 | 334 | 150 | 150 | +0 | +0 |
| **6 个 OOB 家族小计** | 16558 | 8719 | **8787** | 1439 | 1439 | **+68** | **+0** |
| 13 个 `_ALL` 家族（含 FLOW17_ALL） | 4197 | 4154 | 4154 | 1413 | 1413 | +0 | +0 |
| **合计** | **20755** | 12873 | **12941** | 2852 | 2852 | **+68** | **+0** |

★ **丢 TP 0 / 丢 FP 0** ⇒ 本轮**没有**让任何桶变差。
★ 动的 **68** 个桶**全部**是 **`_33`** 那一条流
（`CWE122_..._CWE131_memcpy_33`、`CWE121_..._CWE193_char_alloca_memcpy_33`、
`CWE126_..._char_alloca_loop_33` …）—— **「用 C++ 引用读数据」**，
也就是本轮修的那条通道。
★ 每一个都是 **TP 0→1 / FP 0→0 / FN 1→0** ⇒ **纯增益**，
**没有**一个桶多出误报。
★ **两个口径不是一个数**：`TP0` 数的是「**报了至少一条**的桶」，
`+TP 行` 数的是**行**。本轮 **68** 个桶 ⇒ **+68** 行（每个桶 1 条）。
★ **口径检查**：旧侧的一个家族（CWE122）重跑一遍，与从 R445 复制来的文件
→ **逐字节相同**（IDENTICAL）⇒ 旧侧的文件确实是同一个引擎的同一次测量。
★ 每个家族的文件都带**完成标记**（`PROBE DONE`）——
没有标记的文件**不算结果**。

### 3.7 性能

**先测噪声底**（旧侧对旧侧，同一个 driver，`CWE122_OOB`，stride 10）——
**测了两次**：

| 底噪测量 | min | median | max | max over min | median over min |
| --- | --- | --- | --- | --- | --- |
| 第 1 次（吵时） | 0.50 | 0.60 | 0.81 | **60.8%** | 20.0% |
| 第 2 次（安静时） | 0.53 | 0.54 | 0.61 | **13.9%** | 1.9% |

★ 同一个**没有变化**的引擎，两次底噪测量差了 **4 倍** ⇒
**底噪本身是变的**（这台机器上还有别的会话在跑）⇒ 单看一次底噪不够。

**再测两侧**（交替 min-of-5，`CWE122_OOB`，stride 10）——**也测了两次**：

| 测量 | 旧侧 min / median | 新侧 min / median | min-to-min | median-to-median |
| --- | --- | --- | --- | --- |
| 第 1 次 | 0.94 / 1.09 | 0.79 / 0.96 | **−16.5%** | **−12.3%** |
| 第 2 次 | 0.56 / 0.58 | 0.54 / 0.58 | **−3.8%** | **−0.7%** |

⇒ ★★ 两次测量**彼此矛盾**（−16.5% vs −3.8%），而且**都在底噪之内**
（底噪本身在 13.9%–60.8% 之间）⇒ ⇒ **测不出差别**。
★ 而且新侧看起来**更快**——本轮只**增加**了工作 ⇒ 这本身就是噪声的证据。

★ 代价的来源（记为欠账，见 §4 第 7 条）：
本轮给**每个 load** 多了一次 `localCellValue` 扫描
（它只在**引用绑定**这个形状上才触发 ⇒ 只在很少的函数上），
而它扫描的是**整个函数**的指令。

## 4. 留账（本轮**没做**的）

1. **绑定指的是「哪一个声明」**这件事，IR 里**仍然没有事实**：
   `AddressOf` 只带**名字**，不带**声明的身份**。
   ⇒ 本轮的读法是「**同名的、非影子的那些定义**」。
   ⇒ 如果一个引用绑定的是**内层**那个**同名**的声明，而外层也有一个，
   本轮会读到**外层**的值 ⇒ **可能说小**（误报）。
   ⇒ 修法：前端在**绑定那一句**上记下被绑定变量的**身份**（IR 扩展）。
2. **「取最小」的老问题**（R445 §4 第 1 条）**仍然在**：
   名字表是「先写者赢」⇒ 一个被**重新赋值**的变量，容量可能被说小。
   本轮**没有**碰它（本轮读的是**最后一个定义**，不是名字表）。
3. **索引式写（`d[i] = ...`）跨调用仍然是缺口**（R443 的候选一）。
4. **「数据装在数组里传过去」那一族（`CWE122_..._66`）仍然沉默**。
5. **类的 `sizeof` 没有折成数** ⇒ `class_*` 那一族仍然沉默。
6. **`free(&标量局部)` 的 IR 缺口**（前端要记下标量局部也可以被取地址）。
7. **性能**：本轮给**每个 load** 多了一次 `localCellValue` 扫描
   （在**引用绑定**这个形状上才触发 ⇒ 只在很少的函数上）。
   ⇒ 在这台机器上**测不出差别**（见 §3.x）⇒ 记为欠账。

## 5. 下一轮

- **候选一**：**绑定指的是「哪一个声明」**（§4 第 1 条）⇒ 要**前端记事实**。
- **候选二**：「越界写 × 跨过程 × **索引式写**」⇒ 要新摘要
  「被调方对形参的**最大下标**」。
- **候选三**：「**指针输出形参**」（`void f(char **out){ *out = malloc(10); }`）
  —— 与 R444 同族，方向相反。
- **候选四**：名字表的「先写者赢」⇒ 容量可能被说小 ⇒ 误报。

## 6. 文件

| 角色 | 文件 |
| --- | --- |
| 格子模型（生产侧） | `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/pointer/AddressCells.java` |
| 摘要（生产侧） | `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/memory/BufferSizeResolver.java` |
| 用例 | `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R446MatrixCases.java` |
| 登记 | `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/MiniCases.java` |
| 断言 | `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/MatrixRegressionTest.java`（`MATRIX_CELLS` 518 → **521**） |
| 基线 | `fathom-dfa/scripts/r270_mini_case_baseline.txt` |
| 诊断 | `tmp/r446/case_ref_binding.cpp`、`tmp/r446/case1.cpp`、`tmp/r446/ref_flows.py`、`tmp/r446/ref_state.py`、`tmp/r435/probe/ShadowDump.java`、`tmp/r435/probe/CapSizes.java` |
| 测量 | `tmp/r446/measure_r446.py`、`tmp/r446/run_cells.py`、`tmp/r446/matrix_ab.py`、`tmp/r446/gate_chain.py`、`tmp/r446/time_floor.py`、`tmp/r446/time_family.py` |
