# R443：缓冲区经 **C++ 引用形参** 回来 —— 容量**往回**走（第二条路）

> 轮次：R443。日期：2026-12-31。上一轮：[R442](./R442-ADDRESS-USE-2026-12-31.md)
> 主题：R436 修了「缓冲区经**返回值**回来」那条路。
> 本轮修它的**姊妹**那条路：**C++ 引用形参**。
> `void badSource(char * &data) { data = new char[10]; }`
> —— 引用就是**调用方自己的变量**，所以调用完之后
> **调用方**手里握着那个缓冲区，而**越界的写发生在调用方**。
> ⇒ 容量必须**从被调方回到调用方**。
> ★ 本轮只修**一条**机制：**引用形参通道**。
> **IR 不动**，**规则不动**，**检查器的判定逻辑不动**。

## 1. 观察：容量没有跟着引用形参回到调用方

### 1.1 症状（语料自己的形状，`CWE122_..._cpp_CWE193_char_memcpy_62`）

```cpp
/* _62a.cpp —— 调用方 */
void badSource(char * &data);              /* ★ 引用形参 */
void bad() {
    char * data;  data = NULL;
    badSource(data);                        /* ★ 容量在这里产生 */
    { char source[10+1] = SRC_STRING;       /* 10 个字符 + 结尾 */
      memcpy(data, source, (strlen(source) + 1) * sizeof(char));  /* ★ 11 字节进 10 字节 */
      printLine(data);  delete [] data; }
}
```

```cpp
/* _62b.cpp —— 被调方 */
void badSource(char * &data) {
    data = new char[10];                    /* ★ FLAW: 没给结尾留位置 */
}
```

⇒ 引擎**安静**（本轮之前）。

### 1.2 读出来的 TAC（`TacDump`，两侧都在同一个 store 里）

```
FUNCTION badSource  params=[data_0]
    // qualified=CWE122_..._62::badSource, mangled=badSource(char*&)
    alloc_0 = new char[10]()
    data_1 = alloc_0                 ← ★ 引用形参被写进了 10 字节的块
FUNCTION bad  params=[]
    data_1 = cast_0                  ← data = NULL
    call_0 = badSource_0(data_1)     ← ★ 调用：传的是变量本身
    source_0 = alloca char[11], source
    call_1 = strlen_0(source_0)
    call_2 = memcpy_0(data_1, source_0, binop_1)   ← ★ 拷贝 11 字节进同一个 data_1
```

★ 三件事由 TAC 直接给出：

1. **引用活下来了**：形参的类型是 `char*&`（`TacType.Reference`），
   它的**名字**是 `data_0`，但**被写的是 `data_1`**（同一���的下一个版本）。
2. **调用点传的是变量本身**（`badSource_0(data_1)`），不是 `&data` ——
   这正是**引用**与**指针**的差别。
3. **调用方那一侧的版本没变**：调用点与拷贝点用的是**同一个 SSA 名字** `data_1`。
   ⇒ 调用方在拷贝那一刻，手里握的**就是**被调方交回来的那个块。

### 1.3 为什么引擎看不见

`BufferSizeResolver` 读的是**一个函数**的函数体。
`badSource` 里的 `new char[10]` 只在**它自己**的摘要里；
调用方 `bad()` 的摘要里 `data_1` 什么也没有
（它是 `NULL`，后来被一个**调用**改了值，而调用不改**调用方**的 SSA）。
⇒ 拷贝那一侧量的是「**没有界**」⇒ 不报。

### 1.4 判据：**引用形参**是「容量回程」的第三种走法

| 走法 | 形状 | 谁说容量 | 谁是主人 |
| --- | --- | --- | --- |
| R431 | 文件作用域指针 | 程序级表 | 调用方 |
| R436 | **返回值** | 被调方的返回 | 调用方 |
| **R443** | **引用形参** | **被调方的形参** | **调用方** |

★ 三条路的**共同点**：容量在**别处**建立 ⇒ 读取方（`BufferSizeResolver`）
只读**一个**函数 ⇒ 容量必须**带着走**。
⇒ **表必须和读取器同层**（AGENTS.md 的纪律）：
表放在 `checkers/memory`，紧挨着 `ReturnedBufferSizes`。

## 2. 机制

### 2.1 新的程序级表：`ReferencedBufferSizes`

`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/memory/ReferencedBufferSizes.java`

- **键**：被调方的**叶子名**（调用点写的就是它）
  → 形参下标 → **容量（字节）**。
- **三种回答**（刻意不同）：

| 回答 | 含义 | 调用点怎么用 |
| --- | --- | --- |
| **没有这一项** | 这个形参**不是引用形参**，或者被调方**从不写它** | 调用方的变量**不变** ⇒ 没有容量 |
| `UNKNOWN`（−1） | 被调方**写了**它，但程序**没说**多大 | 调用方**不许**拿它当界 ⇒ 沉默 |
| **一个数** | 被调方**每次调用**都把一个这么大的块交给它 | 调用方按它量 |

- **「每次调用」这条是本轮最要紧的约束**：
  只在**入口块**（entry block）里写的形参，才算「每次调用都写」——
  入口块的指令在任何分支之前执行，所以那条路**一定**发生过。
  只在分支里写 ⇒ 另一条路上调用方的变量**还是它原来的值**，
  而那个值**是调用方的事**，被调方说不了 ⇒ `UNKNOWN` ⇒ 沉默。
- **多个写者取最紧**（min）：容量是「写的大小」的**上界**，
  最小的那个**不会藏起缺陷**（与 `ReturnedBufferSizes` 同一约定）。
- **不定点**（最多 4 轮）：被调方可以把形参**转交**给另一个函数，
  那个函数再通过**它自己的**引用形参写进去 ⇒ 一轮一跳。
- **性能**：程序里**一个引用形参都没有**时，**先问一句便宜的**
  （扫一遍形参的类型）就返回空表 ⇒ C 程序一分不花。

### 2.2 读取器：`BufferSizeResolver` 的**第三级兜底**

`checkers/memory/BufferSizeResolver.java`

```java
if (size == UNKNOWN_BOUND) {
    Long bytes = referencedCapacityBytes(v, at);      // ★ R443
    if (bytes != null && bytes > 0) {
        int esz = elementSizeOfBuffer(v.type());
        if (esz > 0) return new SizeResult(bytes / esz, Unit.ELEMENTS);
    }
}
```

- **顺序**：R431（文件作用域）→ R436（返回值）→ **R443（引用形参）**。
  三级都是**兜底**：只在函数自己**什么也没说**的时候才问，
  ⇒ 只能把「不知道」变成一个数，**永远盖不掉**已经知道的数。
- **实参按**精确 SSA 名**匹配**（`av.toString().equals(v.toString())`）：
  答案属于**这个值**，不属于碰巧同名的另一个值。
- **顺序**：`at`（提问的位置）之前的调用才算 ——
  调用**在后面**的话，它还没往变量里写东西。
  位置用函数内**指令序号**（`IdentityHashMap`，块的顺序 = 程序的顺序）。
  ★ 提问的位置**不知道**时（`at == null`）不设这道约束 ⇒ 见 §4 的留账。

### 2.3 检查器：把表交给摘要

`checkers/memory/OutOfBoundsChecker.java`

- `referencedSizes` / `referencedStore`：**每个程序建一次**，`initEngine` 清空
  （检查器在不同程序之间复用，表属于**一个**程序）。
- `referencedSizesOf(ctx)`：**懒建**（第一次问才建），
  和 `returnedSizesOf` 同一套写法；建表时把**返回值表**也递进去
  （被调方可能把**返回值**塞进引用形参里 ⇒ 那条容量也得跟着走）。
- `initFunction` 与两处「兜底建摘要」的地方都 `summary.setReferencedSizes(...)`。
- `elementBound` / `checkPointerArithmetic` 现在**带着位置**问。

## 3. 测量

### 3.1 能力矩阵：第 128 版（3 格 × 2 半 = 6 例）

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R443MatrixCases.java`

| 格子 | 报出的那一半 | 安静的那一半 |
| --- | --- | --- |
| `c121-r443-reference-malloc` | 被调方 `malloc(10)`，调用方拷 11 字节 | 拷 5 字节（放得下） |
| `c121-r443-reference-new` | 被调方 `new char[10]`（**语料自己的形状**），拷 11 字节 | 拷 10 字节（**正好**放得下） |
| `c121-r443-reference-crossfile` | 被调方在**另一个 TU**，拷 11 字节 | 被调方给的是 **20** 字节 ⇒ 放得下 |

★ 每一半都**钉住函数**：发现在**调用方**（`r443_writer`）身上 ——
拥有那个太小的缓冲区的人，是调用方。

### 3.2 旧侧对照（**旧侧必须红**）

| 侧 | 迷你用例套件 | 矩阵版本测试 | 格子总数测试 |
| --- | --- | --- | --- |
| **旧侧**（R442 的新侧） | **3 红**（正好是本轮 3 个「报出」半格：`got 0`，要 1） | 红 | 红（509 ≠ 512） |
| **新侧** | 0 红 | 绿 | 绿（512） |

★ 旧侧的红**只有**本轮的三条：旧的引擎看不见引用通道，
而安静的那三格在旧侧**也是**安静的 ⇒ 「安静」那三格**不钉**新能力。

### 3.3 模块套件（`fathom-dfa`）

| 侧 | tests found | successful | failed | skipped |
| --- | --- | --- | --- | --- |
| 旧侧 | 3288 | 3278 | **4**（= 本轮的三条 + 矩阵版本测试） | 3 |
| **新侧** | 3288 | **3282** | **0** | 3 |

### 3.4 能力矩阵 A/B（两侧快照，**1040 格**）

```
cells: 1040   SAME 1037   CHANGED 3
  CHANGED c121-r443-reference-crossfile-report   old=0 new=1
  CHANGED c121-r443-reference-malloc-report      old=0 new=1
  CHANGED c121-r443-reference-new-report         old=0 new=1
```

★ 动的**只有**本轮的三条 ⇒ 没有别的格子被动。

### 3.5 闸门（迷你用例基线）

```
suite: tests=1637 failures=0 errors=0 skipped=0
  cases                    1603   (was 1597   → +6)
  as-expected              1573   (was 1567   → +6)
  known-gaps                 23   (不变)
  known-false-positives       7   (不变)
GATE PASSED
```

★ 新增的 6 例全是 **as-expected** ⇒ **没有**新增的缺口，也没有新增的误报。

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

**结果**（`tmp/r443/family_table.py`，桶级对照，
每一行都是**同一个家族集**的两侧）：

| 家族 | 桶数 | TP0 旧 | TP0 新 | FP0 旧 | FP0 新 | **+TP 行** | **+FP 行** |
| --- | --- | --- | --- | --- | --- | --- | --- |
| CWE121_OOB | 4944 | 3298 | 3298 | 458 | 458 | +0 | +0 |
| **CWE122_OOB** | 5922 | 3730 | **3860** | 713 | 713 | **+195** | **+0** |
| CWE123_OOB | 144 | 0 | 0 | 0 | 0 | +0 | +0 |
| CWE124_OOB | 2048 | 710 | 710 | 4 | 4 | +0 | +0 |
| **CWE126_OOB** | 1452 | 439 | **447** | 114 | 114 | **+12** | **+0** |
| CWE127_OOB | 2048 | 334 | 334 | 150 | 150 | +0 | +0 |
| **6 个 OOB 家族小计** | 16558 | 8511 | **8718** | 1439 | 1439 | **+207** | **+0** |
| 13 个 `_ALL` 家族 | 4197 | 4154 | 4154 | 1413 | 1413 | +0 | +0 |
| **合计** | **20755** | 12665 | **12803** | 2852 | 2852 | **+207** | **+0** |

★ **两个口径不是一个数**：`TP0` 数的是「**报了至少一条**的桶」，
`+TP 行` 数的是**行**（一个桶里 `TP=2` 就是两行）。
⇒ **+138 个桶**开始报 ⇒ **+207 行**命中。
（AGENTS.md 的纪律：引擎层检测数与 runner 行数分开说。）

★ **丢 TP 0 / 丢 FP 0** ⇒ 本轮**没有**让任何桶变差。
★ **动的是哪几个桶**（`tmp/r443/cmp_family.py`）：
CWE-122 的 **130 个桶**（TP 0→1 或 0→2，FP 一直 0）、
CWE-126 的 **8 个桶**（同上）。⇒ 动的全是 **`_43` / `_62` 那两条流** ——
**流 43 = 引用形参跨函数**，**流 62 = 引用形参跨文件**。
★ 桶级归属：一条发现落在**坏函数**上 ⇒ 那个桶的**所有**拼写都算命中
（AGENTS.md 的纪律）⇒ 「+195 行」= **130 个桶**。
★ 其余 **17 个家族逐位相同**。
★ **口径检查**：旧侧的一个家族重跑一遍，与从 R442 复制来的文件
**逐字节相同**（IDENTICAL）⇒ 旧侧的文件确实是同一个引擎的同一次测量。
★ 每个家族的文件都带**完成标记**（`PROBE DONE`）——
没有标记的文件**不算结果**（`family_table.py` 会跳过并报出来）。

### 3.7 性能

**先测噪声底**（旧侧对旧侧，同一个 driver，`CWE121_OOB`，
交替 min-of-3）：min 0.36 / median 0.37 / max 0.37 min
⇒ **底噪 ≈ 5.2%**（max over min），median-to-min 4.5%。

**再测两侧**（交替 min-of-5，`CWE121_OOB`）：

| 侧 | min | median | max |
| --- | --- | --- | --- |
| 旧侧 | 0.37 | 0.38 | 0.38 |
| 新侧 | 0.36 | 0.38 | 0.40 |

- min-to-min：**−2.0%**
- median-to-median：**+1.1%**

两个差值都**在底噪之内**（5.2%）⇒ **测不出差别**。

★ 为什么这个 driver 上**本来就不该有差别**：新表只在
「程序里有**引用形参**」时才建；`CWE121_OOB` 的形状是 C 家族的
`char buf[N]` ⇒ 程序里**一个引用形参都没有** ⇒ 新表**一次都不建**，
读取器的新分支也**一次都不进** ⇒ 这条路上的差值**应当是零**。
实测正好落在底噪内 ⇒ 与预期一致。
（代价落在**有引用形参**的程序上，本轮**没有**为那条路单独计时。）

## 4. 留账（本轮**没做**的）

1. **只在分支里写引用形参 ⇒ 沉默**（故意）：另一条路上调用方的变量
   还是它原来的值，那个值**是调用方的事**。⇒ 这类形状仍然查不出来。
2. **表按叶子名建**：两个同名（不同命名空间/文件）的函数是**两个答案**，
   取最紧。⇒ 一个**大**的缓冲区可能被一个**小**的同名函数压住。
3. **提问位置不知道时不设顺序约束**：`at == null` 的几处
   （R301 的「调用方陈述」机器、`strlen` 源串的界）**接受任何调用**。
   ⇒ 「用在前、调用在后」的形状在**那几处**仍可能判错；
   本轮动的两处（拷贝大小、数组下标）**带着位置** ⇒ 不受影响。
4. **指针输出形参（`char **`）仍然是缺口**：诊断里的 (b) 例
   （`void f(char **out) { *out = malloc(10); }`）本轮**没有**修 ——
   那是**另一条**通道。
5. **索引式写（`d[i] = ...`）跨调用仍然是缺口**：本轮修的是
   **拷贝大小**这一侧；「被调方对形参的**最大下标**」是另一条摘要。
6. `free(&标量局部)` 仍然不报 ⇒ **IR 缺口**（标量局部没有 Alloca），
   与本轮无关。

## 5. 下一轮

- **候选一**：「越界写 × 跨过程 × **索引式写**」——
  诊断已做：同函数能报、跨过程沉默 ⇒ 需要「被调方对形参的**最大下标**」
  的新摘要（`ParameterWriteSizes` 只认**拷贝**的字节数）。
  ⇒ 实现要从 2000 行的 `OutOfBoundsChecker` 里抽出索引界读取器 ⇒ **风险大**。
- **候选二**：「指针输出形参（`char **`）」—— 与本轮**同族**，
  诊断已做（0 条 ⇒ 缺口）。
- **候选三**：`free(&标量局部)` 的 **IR 缺口**（前端要记下标量局部也可以被取地址）。

## 6. 文件

| 角色 | 文件 |
| --- | --- |
| 新表 | `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/memory/ReferencedBufferSizes.java` |
| 读取器 | `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/memory/BufferSizeResolver.java` |
| 检查器 | `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/memory/OutOfBoundsChecker.java` |
| 用例 | `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R443MatrixCases.java` |
| 登记 | `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/MiniCases.java` |
| 断言 | `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/MatrixRegressionTest.java`（`MATRIX_CELLS` 509 → **512**） |
| 基线 | `fathom-dfa/scripts/r270_mini_case_baseline.txt`（cases 1597 → **1603**） |
| 诊断脚本 | `tmp/r443/diag_families.py`、`tmp/r443/diag_cwe415.py`、`tmp/r443/summarize_diag.py`、`tmp/r443/cmp_flows.py` |
| 测量脚本 | `tmp/r443/measure_r443.py`、`tmp/r443/prep.py`、`tmp/r443/run_cells.py`、`tmp/r443/apply_r443.py` |
