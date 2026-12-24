# R401：这张表属于持有它的那个函数

> 轮次：R401　日期：2026-12-22　上一轮：[R400](./R400-THE-GATE-GUESS-YIELDS-TO-THE-CALLER-2026-12-22.md)
> 主题：CWE-476 家族剩下的误报桶里，**函数指针**那一族。

## 1. 背景

R400 把「跨文件闸门猜测」那 7 个误报桶清零之后，CWE-476 家族还剩 **4** 个带误报的桶：

```
BUCKET CWE476_NULL_Pointer_Dereference__class_33   TP=1 FP=1
BUCKET CWE476_NULL_Pointer_Dereference__struct_33  TP=1 FP=1
BUCKET CWE476_NULL_Pointer_Dereference__class_44   TP=1 FP=1
BUCKET CWE476_NULL_Pointer_Dereference__class_65   TP=2 FP=2
```

R400 写下的话是「4 个是『守卫没被看见』（流 33 的引用、流 44/65 的函数指针）」——
**两个机制**。本轮只动**函数指针**那一个。

## 2. 侦察：先把两个机制分开数

用自写探针（复刻 runner 的解析设置：`TacBuilder.setPreserveMemberCallNameForTU(null)`）跑这 4 个桶的
真实语料文件，每个桶一个 store（runner 就是按桶归的）：

| 桶 | 旧侧发现 | 误报落在 |
|---|---|---|
| `class_33` | 3 | `goodB2G` |
| `struct_33` | 3 | `goodB2G` |
| `class_44` | 4 | `goodB2G` ×2 |
| `class_65` | 4 | `goodB2G` ×2 |

`class_44` / `class_65` 的语料形状是**函数指针**（Juliet 流 44 / 65）：

```c
static void CWE476_NULL_Pointer_Dereference__char_44_bad(void) {
    char * data;
    void (*funcPtr) (char *) = badSink;      /* 本地 */
    data = NULL;
    funcPtr(data);
}
static void goodB2G(void) {
    char * data;
    void (*funcPtr) (char *) = goodB2GSink;   /* 本地，守卫在 sink 里 */
    data = NULL;
    funcPtr(data);
}
```

**三个函数在同一个文件里各有一个叫 `funcPtr` 的局部。**

`class_33` / `struct_33` 是**另一个形状**：C++ 引用 + 影子变量（流 33）。本轮不动它，
第 7 节把它连同已经定位到的机制一起写进留账。

## 3. 机制：一张按名字建键的表，把两个函数的局部并成了一条

`NullPtrDereferenceChecker` 里有一张表，回答「**这个函数指针可能指向谁**」。
它原来按**变量基名**建键：

```java
private final Map<String, Set<String>> funcPtrAssignments = new LinkedHashMap<>();
```

于是：

* `bad` 的 `funcPtr` ⇒ `{badSink}`
* `goodG2B` 的 `funcPtr` ⇒ `{goodG2BSink}`
* `goodB2G` 的 `funcPtr` ⇒ `{goodB2GSink}`

三条并成一条：`funcPtr ⇒ {badSink, goodG2BSink, goodB2GSink}`。

好侧的 `funcPtr(data)` 于是**同时**被判成「调用 `badSink`」——而 `badSink` 不检查指针，
`goodB2GSink` 检查。两个 sink 的差别（有没有守卫）被这张表抹平了，
**好侧报告了它没有的空指针解引用**。

`DumpEngineTac` 也证实了这一点：两个函数里的指针变量**版本名完全一样**
（都是 `funcPtr_0`）——所以光看名字分不出来，必须带上**函数身份**。

## 4. 修法：表是持有者的属性

函数指针通常是**持有它的那个函数的局部** ⇒ 表的键是「**函数身份 + 变量名**」：

```java
private final Map<GlobalFunctionId, Map<String, Set<String>>> funcPtrAssignments
```

### 4.1 文件作用域的指针是另一个对象

文件作用域的函数指针是**全程序一个对象**：赋值与调用可以分处两个函数
（Juliet 流 44/65 之外的形状、以及矩阵里 `c476-r322-indirect-global` 那一格）。
所以还需要一张全程序视图——但这张表的键必须是**作用域键**，不是名字：

```java
private final Map<String, Set<String>> funcPtrFileAssignments
```

作用域键用 `GlobalVarScopes`（`analyze/pointer`）——**全引擎共用的那一张**：
`global#name`（外部链接）/ `static:<file>#name`（内部链接）。
赋值侧与调用侧指着同一个对象，两边才对得上。

### 4.2 查找是两级，而且回落是**窄**的

```java
private Set<String> funcPtrTargetsOf(GlobalFunctionId fid, String name,
                                     GlobalVarScopes scopes) {
    // 1) 本函数自己的条目
    // 2) 只有当这个名字确实是「本文件作用域里的对象」时，才查全程序表
}
```

**为什么不能无条件回落**：全程序表按名字建键时，另一个函数里同名的局部会混进来。
那正是 R400 刚清掉的「猜测」味道——用一个**别处的**事实去覆盖**这里**的事实。
所以回落的前提是「这个名字确实是个文件作用域对象」，判据由共享读取器
`GlobalVarScopes.keyOfInFile` 给出。

### 4.3 改键的代价：一条真阳性差点丢了

第一版只把表改成「函数内表」，**没有**全程序回落 ⇒ 矩阵立刻报：

```
CHANGED c476-r322-indirect-global-report   old=1 new=0
```

`c476-r322-indirect-global` 是矩阵里已有的格子：文件作用域的函数指针
`r322_g_fp`，在 `b.c` 的 `r322_setup()` 里赋值，在 `a.c` 的 `r322_s()` 里调用。
纯函数内表查不到它 ⇒ **真阳性丢失**。

⇒ 这条格子就是**回归护栏**：改键之前先看哪些单元依赖旧键。
加上按作用域键的全程序视图之后，它回到 `old=1 new=1`。

## 5. 矩阵：第八十七版，两格

新增 `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R401MatrixCases.java`：

| 格 | 形状 |
|---|---|
| `c476-r401-funcptr-scope` | 两个调用方 + 两个 sink 在**同一个**翻译单元（流 44 的形状） |
| `c476-r401-funcptr-cross-file` | 调用方在一个文件、sink 在另一个文件（流 65 的形状） |

每格的**安静半边**是报告半边的**同形状孪生**：同样的调用方、同样的 sink、
同样的指针，**只换一个值**——坏侧的调用方交出去的那个值从 `0` 换成 `&local`。
于是安静半边里唯一的缺陷只剩好侧那一次调用，而好侧没有缺陷。

`MatrixRegressionTest`：格数 379 → **381**，新增断言
`theEightySeventhEditionCellsAreGreen`（两格各 expect 1）。

## 6. 测量

### 6.1 矩阵 A/B

```
cells: 778   SAME 774   CHANGED 4
  CHANGED c476-r401-funcptr-cross-file-quiet     old=1 new=0
  CHANGED c476-r401-funcptr-cross-file-report    old=2 new=1
  CHANGED c476-r401-funcptr-scope-quiet          old=1 new=0
  CHANGED c476-r401-funcptr-scope-report         old=2 new=1
```

**只有本轮的 4 个半格移动**，其余 774 格逐格相同。
报告半边新侧 1 条（与格子的期望一致），安静半边新侧 0 条。
`c476-r322-indirect-global-report` 保持 `old=1 new=1` —— **没有丢真阳性**。

### 6.2 发现级（真实语料，4 个桶 / 5 个文件）

```
BUCKET class_33   old=3 finding(s)   new=3 finding(s)     (no change)
BUCKET struct_33  old=3 finding(s)   new=3 finding(s)     (no change)
BUCKET class_44   old=4 finding(s)   new=1 finding(s)     gone 2, came 0
BUCKET class_65   old=4 finding(s)   new=1 finding(s)     gone 2, came 0
```

`class_44` / `class_65` 各少 2 条 `goodB2G` 上的发现，
**坏侧那两条一条没少**。`class_33` / `struct_33` 零位移——**另一个机制**，见第 7 节。

### 6.3 家族普查（15 家族 × 两侧 = 5505 桶）

```
family         buckets    TP0 old    TP0 new   FP>0 old   FP>0 new     +TP     +FP
CWE247_ALL         18          0          0          0          0       0       0
CWE256_ALL         96          0          0         44         44       0       0
CWE390_ALL         90          0          0         18         18       0       0
CWE400_ALL        720          0          0        327        327       0       0
CWE427_ALL        480          0          0        230        230       0       0
CWE459_ALL         36          0          0          0          0       0       0
CWE476_NULL       348          0          0          4          2       0       0  LOST FP 2
CWE506_ALL        158          0          0          0          0       0       0
CWE534_ALL         36          0          0          0          0       0       0
CWE606_ALL        480          0          0        220        220       0       0
CWE675_ALL        192         27         27         72         72       0       0
CWE690_NULL       960          0          0          0          0       0       0
CWE773_ALL        144          6          6         49         49       0       0
CWE775_ALL        144          0          0         50         50       0       0
FLOW17_ALL       1603         10         10        403        403       0       0
--------------------------------------------------------------------------------------------
TOTAL            5505         43         43       1417       1415       0       0
lost a TP: 0   lost an FP: 2
```

**只有 CWE-476 动**，而且只有两个桶：

```
CWE476_NULL: 348 buckets, 2 moved
  CWE476_NULL_Pointer_Dereference__class_44    FP 1->0  TN 0->1
  CWE476_NULL_Pointer_Dereference__class_65    FP 2->0  TN 0->2
```

其余 **14 个家族逐格零位移**；总计 **+TP = 0、+FP = 0、丢 TP = 0、丢 FP = 2**。

**口径等价性**：本轮的旧侧（HEAD）与 R400 的**新侧**逐字节相同
（`CWE476_NULL` / `CWE690_NULL` / `FLOW17_ALL` / `CWE675_ALL` / `CWE400_ALL` /
`CWE606_ALL` 抽样全部 SAME）⇒ 跑批口径未变，数字与上一轮可比。

### 6.4 模块套件（两侧）

```
旧侧：2817 tests found / 3 skipped / 2806 ok / 5 failed
新侧：2817 tests found / 3 skipped / 2811 ok / 0 failed
```

旧侧的 5 条红**全部**是本轮的新格——4 个 mini-case（两个格子的报告半边与安静半边）
加 1 条矩阵断言：

```
theEightySeventhEditionCellsAreGreen
  case c476-r401-funcptr-scope-report produced 2 finding(s) but is pinned at 1
theCaseHasThePinnedVerdict
  case c476-r401-funcptr-scope-report        expected 1 finding(s) but got 2
  case c476-r401-funcptr-scope-quiet         expected 0 finding(s) but got 1
  case c476-r401-funcptr-cross-file-report   expected 1 finding(s) but got 2
  case c476-r401-funcptr-cross-file-quiet    expected 0 finding(s) but got 1
```

新侧 **0 红**。用例总数 2812 → 2817（+4 个 mini-case +1 条断言）。

### 6.5 闸门链

```
suite: tests=1328 failures=0 errors=0 skipped=0
  cases                    1294
  as-expected              1261
  known-gaps               26
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

用例数 1290 → **1294**、as-expected 1257 → **1261**（正是本轮的 4 个新格）；
known-gaps 26 与 known-false-positives 7 **不变**。

## 7. 留账：`class_33` / `struct_33`（C++ 引用 + 影子变量）

这两个桶**零位移**，它们的机制**已经定位**，留给下一轮。

语料形状（`CWE476_NULL_Pointer_Dereference__class_33.cpp`）：

```cpp
void goodB2G() {
    TwoIntsClass * data;
    TwoIntsClass * &dataRef = data;   /* C++ 引用 */
    data = NULL;
    {
        TwoIntsClass * data = dataRef; /* 影子变量 */
        if (data != NULL) {            /* 守卫在影子变量上 */
            printIntLine(data->intOne);
        }
    }
}
```

自写用例把它拆成了 5 个形状（`tmp/r401/probe/flow33_shape2.cpp`）：

| 形状 | 发现 |
|---|---|
| 普通局部 + 守卫 | 0 |
| 复制后 + 守卫 | 0 |
| **同名影子** + 守卫 | 0 |
| **经 C++ 引用复制** + 守卫 | **1** |
| 非空外层的同名影子 + 守卫 | 0 |

⇒ **守卫本身是被认的**（同名影子 + 守卫 ⇒ 0 条）。被报的是**另一条 load**。

再拆一层（`tmp/r401/probe/flow33_shape3.cpp`）：

| 形状 | 发现 |
|---|---|
| **C++ 引用** + 外层 NULL + 守卫 | **1** |
| **普通二级指针** + 外层 NULL + 守卫 | 0 |
| C++ 引用 + 外层**非空** + 守卫 | 0 |
| C++ 引用 + 外层 NULL + **无守卫** | 2（真缺陷，该报） |

⇒ 判别式是**引用绑定**，不是「地方模型」。两者的 TAC 只差两处：

```
/* C++ 引用 */                     /* 普通二级指针 */
dataRef_0 = &data                  dataRef_0 = &data
// reference binding: dataRef -> &data
load_0 = *(dataRef_0)              deref_0 = *(dataRef_0)
```

两处差别都**在 IR 里**：

1. 引用绑定那条赋值带 **`reference binding:` 标记**（并且它的类型是
   `TacType.Reference`，打印成 `char*&`）；
2. 穿过引用读出来的那条 load 的**基名**是 `load`，穿过普通指针读出来的那条是
   `deref` —— 两条不同的下降路径。

**不是**地址载荷：`TacOperand.AddressOf` 在两种降法里**完全相同**
（`AddressOf("data", "")`），所以判别式不在 `&data` 上。

⇒ **这是 IR 层面的事实，不是分析层的重建**：判别式在 IR 里，
下一轮的修法应当先问「这条 load 穿过的是不是一个引用」。
