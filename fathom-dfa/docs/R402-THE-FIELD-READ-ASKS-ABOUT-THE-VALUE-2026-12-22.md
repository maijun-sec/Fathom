# R402：字段读问的是**值**，不是基名

> 轮次：R402　日期：2026-12-22　上一轮：[R401](./R401-THE-TABLE-BELONGS-TO-THE-HOLDER-2026-12-22.md)
> 主题：CWE-476 家族剩下的**最后两个**误报桶（流 33 的引用形状）。

## 1. 背景

R401 清掉了 CWE-476 家族里**函数指针**那一族的误报桶（`class_44` / `class_65`）。
剩下的是**另一个机制**——流 33 的**引用形状**：

```
BUCKET CWE476_NULL_Pointer_Dereference__class_33   TP=1 FP=1
BUCKET CWE476_NULL_Pointer_Dereference__struct_33  TP=1 FP=1
```

## 2. 侦察：守卫被认了，被报的是**另一条 use**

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

自写用例把它拆成 5 个形状（`tmp/r401/probe/flow33_shape2.cpp`）：

| 形状 | 发现 |
|---|---|
| 普通局部 + 守卫 | 0 |
| 复制后 + 守卫 | 0 |
| **同名影子** + 守卫 | 0 |
| **经 C++ 引用复制** + 守卫 | **1** |
| 非空外层的同名影子 + 守卫 | 0 |

⇒ **守卫本身是被认的**（同名影子 + 守卫 ⇒ 0 条）。所以被报的不是那次被守卫的解引用。

再拆一层（`tmp/r401/probe/flow33_shape3.cpp`）：

| 形状 | 发现 |
|---|---|
| **C++ 引用** + 外层 NULL + 守卫 | **1** |
| **普通二级指针** + 外层 NULL + 守卫 | 0 |
| C++ 引用 + 外层**非空** + 守卫 | 0 |
| C++ 引用 + 外层 NULL + **无守卫** | 2（真缺陷，该报） |

⇒ 判别式在**引用绑定**。

## 3. 诊断：把每个 sink 问的问题打印出来

**诊断先于改动**：诊断侧在每个 `addSuspiciousPath` 之前打印「哪个 sink 落在哪个操作数上、
它看到的空值集合是什么、它问的问题的答案是什么」。

```
R402DIAG SINK=field-deref operand=load_1 nulls=[data, load, copy] safe=[copy_0]
              own=[data] ownByName=false modelByValue=false fn=v_full
```

三个事实一次说清：

1. 被报的是**字段读** sink（`extractvalue load_1, 0`），**不是**解引用 sink
   （解引用那条被守卫正确地抑制了：`safe=[copy_0]`）；
2. 字段读 sink 问的是 **`nulls.contains(evSrc.name())`** —— 按**基名**问；
3. 而 **`nulls` 里有 `load`** —— 因为 TAC 给**每一次 load** 都起基名 `load`。

集合里的 `load` 和 `copy` 是哪来的？`initFunction` 里有这一行：

```java
Set<String> own = new HashSet<>(nulls);
nulls.addAll(places.derivedNullNames());   /* ← 地方模型的结论被投影到名字上 */
```

地方模型判 `load_0`、`copy_0` 为空（`load_0` 读的是那个放着 NULL 的**地方**，
`copy_0` 是从它复制来的），投影到**基名**就是 `load`、`copy` ⇒
**一次空值 load 污染了函数里所有 load**。

而 `v_full` 里被报的那条 load 是 `load_1`——**另一个值**，只是碰巧同名。

★ 这一条其实**早就写在代码里了**，只是没被遵守：

```java
// R323: the model's conclusions are about a VALUE, and the
// projection of them onto names is lossy - two values of one
// function can share a name.  The checker's own facts are kept
// apart, and the sink asks the model about the exact value.
```

**R323 把 Load sink 改成了问带版本的通道，这个 sink 漏了。**

## 4. 修法：把 R323 自己那条规则补到漏掉的 sink 上

`NullPtrDereferenceChecker.initState` 的字段读 sink 原来问：

```java
Set<String> nulls = nullVarNames.get(fn);
if (nulls != null && nulls.contains(evSrc.name())) { ... }
```

现在问**和 Load sink 一模一样的两个问题**（一个形状一个读取器）：

```java
Set<String> own = ownNullNames.get(fn);
NullPlaces places = placesByFunction.get(fn);
boolean aggregateIsNull = own != null && own.contains(evSrc.name());
if (!aggregateIsNull && places != null && places.derivedNull(evSrc)) {
    aggregateIsNull = true;
}
```

* `own` ＝**检查器自己的**事实（按名问，和 Load sink 一样）；
* `places.derivedNull(evSrc)` ＝**地方模型对这个确切值**的答案（带版本）。

诊断侧已经证明这两个答案在三个被报的地方**都是假**
（`ownByName=false modelByValue=false`），而真正的缺陷仍由**解引用 sink** 兜住。

## 5. 矩阵：第八十八版，两格

新增 `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R402MatrixCases.java`：

| 格 | 形状 | 角色 |
|---|---|---|
| `c476-r402-field-read` | **C++ 引用**绑定 + 经它读出 + 解引用 | 本轮的能力 |
| `c476-r402-field-twin` | **普通二级指针**的同一读 | **窄度对照** |

每格的安静半边是报告半边的**同形状孪生**：同一个程序，**只多一个守卫**
（报告半边把复制品不加检查地解引用，安静半边先检查再解引用）。

`MatrixRegressionTest`：格数 381 → **383**，新增断言
`theEightyEighthEditionCellsAreGreen`（两格各 expect 1）。

## 6. 测量

### 6.1 矩阵 A/B

```
cells: 782   SAME 780   CHANGED 2
  CHANGED c476-r402-field-read-quiet    old=1 new=0
  CHANGED c476-r402-field-read-report   old=2 new=1
--- the round's own cells ---
  c476-r402-field-read-quiet    old=1 new=0
  c476-r402-field-read-report   old=2 new=1
  c476-r402-field-twin-quiet    old=0 new=0
  c476-r402-field-twin-report   old=1 new=1
```

**只有本轮的两个半格移动**，其余 780 格逐格相同。
报告半边由 **2** 条变成 **1** 条——少掉的那条是**同一个缺陷的重复报告**
（解引用 sink 已经报了它，字段读 sink 又报了一次；R328 的重复账）。
**缺陷仍在报告**。窄度对照格**逐格不变** ⇒ 修法没有越界。

### 6.2 发现级（真实语料，4 个桶）

```
BUCKET class_33     old=3  new=1
  -  bad          old=2 new=1
  -  goodB2G      old=1 new=0
BUCKET struct_33    old=3  new=1
  -  bad          old=2 new=1
  -  goodB2G      old=1 new=0
BUCKET class_44     old=1  new=1
     bad          old=1 new=1
BUCKET class_65     old=1  new=1
     bad          old=1 new=1
```

两个靶子桶：好侧的 `goodB2G` **各少 1 条**（误报清零），
坏侧的 `bad` 由 2 条变成 1 条——**少掉的是重复**，缺陷仍然报。
R401 的两个桶**零位移**。

### 6.3 家族普查（15 家族 × 两侧）

```
family         buckets    TP0 old    TP0 new   FP>0 old   FP>0 new     +TP     +FP
CWE247_ALL         18          0          0          0          0       0       0
CWE256_ALL         96          0          0         44         44       0       0
CWE390_ALL         90          0          0         18         18       0       0
CWE400_ALL        720          0          0        327        327       0       0
CWE427_ALL        480          0          0        230        230       0       0
CWE459_ALL         36          0          0          0          0       0       0
CWE476_NULL       348          0          0          2          0       0       0  LOST FP 2
CWE506_ALL        158          0          0          0          0       0       0
CWE534_ALL         36          0          0          0          0       0       0
CWE606_ALL        480          0          0        220        220       0       0
CWE675_ALL        192         27         27         72         72       0       0
CWE690_NULL       960          0          0          0          0       0       0
CWE773_ALL        144          6          6         49         49       0       0
CWE775_ALL        144          0          0         50         50       0       0
FLOW17_ALL       1603         10         10        403        403       0       0
--------------------------------------------------------------------------------------------
TOTAL            5505         43         43       1415       1413       0       0
lost a TP: 0   lost an FP: 2
```

**只有 CWE-476 动**（FP>0 2 → 0），其余 **14 个家族逐格零位移**。
**+TP = 0、+FP = 0、丢 TP = 0、丢 FP = 2** ⇒ 本轮只**去掉误报**，没有动任何真阳性。

桶级差异：

```
CWE476_NULL: 348 buckets, 2 moved
  CWE476_NULL_Pointer_Dereference__class_33    FP 1->0  TN 0->1
  CWE476_NULL_Pointer_Dereference__struct_33   FP 1->0  TN 0->1
```

⇒ 正是本轮的两个靶子桶（**TN** ＝ 该桶上**没有**发现 ⇒ 好侧安静了）。

口径等价性：抽样核验 **6 个家族**上 `r402-old` 与 R401 的 `r401-new`
**逐字节相同** ⇒ 旧侧仍然是 HEAD 的引擎，普查数字可以与上一轮直接对比。

### 6.4 模块套件（两侧）

```
旧侧（HEAD 引擎）：2822 found   3 skipped   2813 ok   3 红
新侧（本轮引擎）  ：2822 found   3 skipped   2816 ok   0 红
```

旧侧的三条红**全在本轮新格**：

* `theEightyEighthEditionCellsAreGreen`（矩阵断言）；
* `c476-r402-field-read-report`（期望 1，旧引擎给 2）；
* `c476-r402-field-read-quiet`（期望 0，旧引擎给 1）。

⇒ **旧侧在这三条上失败 = 新能力确实由本轮引擎产生**（新侧全绿不能单独证明这一点）。

### 6.5 闸门链

```
suite: tests=1332 failures=0 errors=0 skipped=0
  cases                    1298   （R401: 1294）
  as-expected              1265   （R401: 1261）
  known-gaps                26    （不变）
  known-false-positives      7    （不变）
GATE PASSED: the suite is green and nothing moved
```

⇒ 新增 4 个用例全部落进 **as-expected**，缺口与已知误报**一条未动**。

## 7. 留账：`nulls.addAll(places.derivedNullNames())` 是颗地雷

本轮**没有**动那一行。地方模型的结论被**投影到名字**上再折进按名建的集合，
而 TAC 把每次 load 起基名 `load`、每次 GEP 起基名 `gep` ⇒
**同一个基名下的所有值都被染上**。

本轮修的是**问这个集合的那个 sink**。还有别的 sink 在问它：

* 调用点的实参判据 `nulls.contains(tv2.name())`；
* GEP 基座的特判 `nulls.contains(baseVar.name())`；
* 传播规则 `nulls.contains(src.name())` ⇒ 一次污染会**继续扩散**。

⇒ 要根治，得让**按名建的集合不再装模型的结论**，而让每个 sink 去问模型
（带版本的那条通道）。那是比本轮大得多的改动，**先写进账**。
