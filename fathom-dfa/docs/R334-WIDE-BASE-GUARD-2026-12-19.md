# R334 宽侧也要沿基址找检查

## 1. 这一轮改了什么

R333 的家族测量留下一笔账：**宽侧**（`NullPtrDereferenceChecker`）在
CWE-476 家族的好侧上报 `data[0]` —— 而好侧是**正确**的代码。

宽侧的 `safe` 集合是**按块**建的，而且它**是方向敏感的**，但这个集合
的键是**被比较的那个变量的名字**，而读的地址是**步的结果**：

```c
if (data != NULL) { char c = data[0]; }   /* 好侧：正确 */

gep_0 = gep data_0, 0     /* 程序检查的是 data_0 */
load_0 = *(gep_0)          /* 引擎问的是 gep_0 */
```

程序检查了 `data`，引擎问的是 `gep_0` ⇒ 集合里没有它 ⇒ 报了一条
**被守住的**读。

⇒ R334 的任务：**宽侧也要沿基址找检查**。

### 1.1 共享读取器上移

R333 把「读经过的那个指针」这件事做成了窄检查器的私有方法
（`pointerReadThrough` / `isObjectBase`）。本轮把它提到**共享包**
`analyze/pointer/AddressBases`，两个检查器都用它。

⚠️ **但两个检查器问的不是同一个问题**：

| 检查器 | 问的问题 | `data + 1` 的答案 |
|---|---|---|
| 宽侧 | 「这个**地址**是不是 null」 | 地址不是 null（它是 1） |
| 窄侧 | 「这个**指针**是不是已知非 null」 | 指针是从 null 算出来的 |

⇒ **只有「解析基址」这一步共享**，两个判定**不能合并**。

### 1.2 探针实测（9 个形状，`tmp/r334/probe/Shapes334.java`）

| 形状 | 旧侧（宽侧） | 新侧（宽侧） | 判读 |
|---|---|---|---|
| 1. `if (data != NULL) { c = data[0]; }` —— 检查在**基址** | 报 1（误报） | **不报** | 读被守住了 |
| 2. `if (data == NULL) { c = data[0]; }` —— 读在**空的那一侧** | 报 1 | 报 1 | 该报，**真阳性保住** |
| 3. `if (data != NULL) { c = data[0]; } else { d = data[1]; }` | 报 2 | 报 **1** | else 侧真的空 ⇒ 留一条 |
| 4. `c = data[0];`（没有检查） | 报 1 | 报 1 | 该报 |
| 5. `data = malloc(); if (data != NULL) { c = data[0]; }` | 报 1（误报） | **不报** | 分配器形状 |
| 6. `data = malloc(); c = data[0];`（没有检查） | 报 1 | 报 1 | 该报 |
| 7. `if (data != NULL) { c = *(data + 1); }` —— 算术形状 | 不报 | 不报 | 对照 |
| 8. `c = *(data + 1);` —— 算术形状，**没有检查** | **不报** | **不报** | ⚠️ **宽侧看不见这个形状** |
| 9. `c = data[1];` —— 同样读写成下标 | 报 1 | 报 1 | 该报 |

**SAME 6 / CHANGED 3** —— 三处变化**全是**「被守住的读不再被报」，
**没有一条真阳性被弄丢**。

形状 8 是本轮**记下来的账**：宽侧只把 `GetElementPtr` 当成「对指针的
使用」，`*(data + 1)` 降成 `BinaryOp` ⇒ 宽侧**根本认不出**这是一个
解引用。窄侧认得出（它走基址）。

---

## 2. 缺口与边界

### 2.1 宽侧不认指针算术（矩阵里记成 KNOWN_GAP）

`*(data + 1)` 降成：

```c
binop_0 = data_0 + 1
deref_0 = *(binop_0)
```

宽侧的 sink 只认 `Load` / `Store` 的地址是**指针变量**；`binop_0` 是
一个算出来的值，宽侧没把它当成「对一个指针的使用」⇒ 整条链断在
sink 之前 ⇒ 沉默。

矩阵新格 `c476-r334-wide-arithmetic-report` 把这个沉默写成
**KNOWN_GAP**，`MatrixRegressionTest` 的欠账集合里也添上了它 ——
这样「宽侧看不见算术形状」是**写在账上的**，而不是留给下一个人重新发现。

### 2.2 剩下的 4 个宽侧误报不是分析缺口，是**约定分歧**

家族里剩下的误报全在 `null_check_after_deref` 的 `good1` / `good2`：

```c
int *intPointer = NULL;
intPointer = (int *)malloc(sizeof(int));
*intPointer = 5;              /* 引擎报：malloc 可能返回 null */
```

Juliet 的**好侧**约定是「没到这里就说明指针不是 null」，所以它把这一
侧叫「正确」。但从静态分析看，**不检查 malloc 的结果就解引用**就是一条
该报的东西 —— 引擎说的是对的，两边是**约定不同**，不是引擎缺了什么事实。

⇒ 这 4 个误报**不动**：改引擎去迎合测试套件的约定，是拿能力换分数。

---

## 3. 测量

### 3.1 矩阵（第二十一版，4 格 / 8 例）

矩阵：**186 格**（第二十一版新增 4 格 / 8 例）。

| 格 | 报告半边 | 安静半边 | 旧侧 |
|---|---|---|---|
| `c476-r334-wide-guarded-element` | 1 ✔ | 0 ✔ | ✘ |
| `c476-r334-wide-guarded-malloc` | 1 ✔ | 0 ✔ | ✘ |
| `c476-r334-wide-null-side-element` | 1 ✔ | 0 ✔ | ✘ |
| `c476-r334-wide-arithmetic` | 0（**KNOWN_GAP**） | 0 ✔ | 同（两侧都沉默） |

旧侧**一处红**（`theTwentyFirstEditionCellsAreGreen`）—— 旧引擎在**被
守住**的读上报了一条。新侧 **22 个测试全绿**。

### 3.2 CWE-476 家族测量（**宽侧**单独跑，16 文件 / 6 变体）

| | TP | FP | FN | TN |
|---|---|---|---|---|
| 旧侧（HEAD `51ffdb2`） | 16 | 8 | 0 | 8 |
| **新侧（工作树）** | 16 | **4** | 0 | **12** |

⇒ **TP 不变、FP −4、FN 不变** —— 纯减误报。

被拿掉的 4 条**全部**是 `null_check_after_deref` 好侧（`good1` / `good2`）
上**被守住的元素读**。剩下的 4 个误报见 §2.2。

### 3.3 窄侧家族测量（不变）

窄侧本轮**没有判定变化**（共享读取器只是搬家，行为一致）：
**TP 16 / FP 7 / FN 0 / TN 9**（R333 的数字）。

### 3.4 语料抽样（19 文件 / 8 家族）

  MOVED CWE476_6_CWE476_NULL_Pointer_Dereference__char_01.c (CWE476): old=6 new=5
  - 7c2b3a8e-4d1a-4e9f-9a1b-2c3d4e5f6a7b HIGH       -1
  MOVED CWE476_7_CWE476_NULL_Pointer_Dereference__char_02.c (CWE476): old=12 new=10
  - 7c2b3a8e-4d1a-4e9f-9a1b-2c3d4e5f6a7b HIGH       -2
  findings: old=261 new=258
  by finding (file + message): added=0 removed=3
  - CWE476_7_CWE476_NULL_Pointer_Dereference__char_02.c HIGH
  - CWE476_6_CWE476_NULL_Pointer_Dereference__char_01.c HIGH


被拿掉的 3 条**全部**是 `NULL_POINTER_DEREFERENCE`（规则 UUID
`7c2b3a8e-4d1a-4e9f-9a1b-2c3d4e5f6a7b`，**宽侧**那条）：

* `char_01.c` −1：落在 `goodB2G` 上（**好侧**）；
* `char_02.c` −2：落在 `goodB2G1` / `goodB2G2` 上（**好侧**）。

**一条都没多**（added=0），其余 **16 个文件逐条相同** ⇒ 纯减误报，
**没有哪个文件因此少了一条检出**（坏侧的 `_bad` 发现**都还在**）。

### 3.5 单元测试

新增 8 条：

* `NullPtrDereferenceCheckerTest`（**4 条**）：被守住的元素读（安静）、
  被守住的分配器读（安静）、**空的那一侧**的元素读（**报**）、
  没有检查的元素读（**报**）。
* `AddressBasesTest`（**4 条**）：元素读穿过它的基址、指针算术穿过它的
  基址、**对象的元素**的基址不是指针、一个普通指针就是它自己的基址。

旧侧在「被守住的元素读」与「被守住的分配器读」这两条上**红**。

### 3.6 旧侧构造与模块套件

这一轮**只改了检查器**（IR 没动）⇒ 旧侧是 **HEAD 的 2 个文件**
（两个检查器）编进新树的副本；新共享类在旧侧闲置（HEAD 的检查器不用它）。
两棵树的 class 差异 **5 个**（`build_old_side.py` 会核对，全部落在被测代码上）。

| | 找到 | 跳过 | 成功 | 失败 |
|---|---|---|---|---|
| 新侧（工作树） | 2350 | 3 | 2344 | 0 |
| 旧侧（HEAD `51ffdb2`） | 2350 | 3 | 2336 | 8 |

旧侧 **8 处红**，全部落在新能力上：

* org.opentest4j.AssertionFailedError: case c476-r334-wide-guarded-element-quiet produced 1 finding(s) but is pinned at 0: f: PointerUse reached MaybeNull ==> exp
* org.opentest4j.AssertionFailedError: a read the program guards must not be reported ==> expected: <0> but was: <1>
* org.opentest4j.AssertionFailedError: a read of an allocation the program checks must not be reported ==> expected: <0> but was: <1>
* org.opentest4j.AssertionFailedError: the read on the null side must still be reported ==> expected: <1> but was: <2>
* org.opentest4j.AssertionFailedError: case c476-r334-wide-guarded-element-quiet (CWE-476) expected 0 finding(s) but got 1: PointerUse reached MaybeNull ==> expec
* org.opentest4j.AssertionFailedError: case c476-r334-wide-guarded-malloc-quiet (CWE-476) expected 0 finding(s) but got 1: PointerUse reached MaybeNull ==> expect
* org.opentest4j.AssertionFailedError: case c476-r334-wide-null-side-element-report (CWE-476) expected 1 finding(s) but got 2: PointerUse reached MaybeNull | Poin
* org.opentest4j.AssertionFailedError: case c476-r334-wide-null-side-element-quiet (CWE-476) expected 0 finding(s) but got 1: PointerUse reached MaybeNull ==> exp


### 3.7 mini-case 库存与门禁

suite: tests=942 failures=0 errors=0 skipped=0
cases                    908
as-expected              870
known-gaps               31
known-false-positives    7
GATE PASSED: the suite is green and nothing moved


基线已刷新（`r270_mini_case_baseline.txt`，保持 **LF** 行尾）：
908 / 870 / 31 / 7。+8 = 第二十一版的 4 格 × 2 半边，
其中 1 个是**记下来的缺口**（宽侧看不见算术形状）。

### 3.8 全仓编译

`mvn.cmd -o -f pom.xml test-compile` ⇒ **BUILD SUCCESS**（全仓 10 个模块）。


---

## 4. 下一轮的靶子

1. **宽侧不认指针算术**（本轮记下的 KNOWN_GAP）：`*(data + 1)` 降成
   `BinaryOp`，宽侧没把它当成「对一个指针的使用」⇒ 一条都不报。
   窄侧能报 ⇒ 宽侧也该能。
2. **初始化在别的块里**：S3（就地非空初始化）只看**同一个块**，所以
   `data = "Good";` 在别的块里时看不见 ⇒ 窄侧还剩 **2 个**误报
   （`char_02` / `wchar_t_02` 的 `goodG2B1` / `goodG2B2`）。
3. **一个缺陷报在两条指令上**：窄侧的元素读在**步**和**读**各报一次
   （`A:gep:` 与 `A:load:`）—— 同一个地方，只该有一条。
4. **前端 `sizeof(<指针类型>)` 大小算错**：`sizeof(char *)` 被算成 1。
5. CWE-191 / 404 / 338 家族「该出的规则没出」；121/122 缓冲溢出、
   23/36、457/761/787/788、资源泄漏、并发、MISRA、符号执行、性能方向。
