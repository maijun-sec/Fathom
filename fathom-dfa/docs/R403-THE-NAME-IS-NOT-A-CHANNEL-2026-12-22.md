# R403：**名字不是一条通道**

> 轮次：R403　日期：2026-12-22　上一轮：[R402](./R402-THE-FIELD-READ-ASKS-ABOUT-THE-VALUE-2026-12-22.md)
> 主题：把 R402 留账的那颗地雷拆掉——**按名建的集合不再装模型的结论**。

## 1. 背景：R402 的留账

R402 修好了**字段读 sink**（`extractvalue`），但它在文档 §7 里写下了一颗地雷：

```java
Set<String> own = new HashSet<>(nulls);
nulls.addAll(places.derivedNullNames());   /* ← 模型结论被投影到名字上 */
```

`nulls` 是**按名**建的集合，而 `places.derivedNullNames()` 是模型的结论——
**关于值**的结论。把它折进去，就等于把「值级事实」放进「名字级通道」。

而 TAC 给每一次解引用起基名 `deref`、每一次 load 起基名 `load`、
每一次 GEP 起基名 `gep` ⇒ **同一基名下的所有值共用一条表项**。

R402 的诊断已经量到了这件事：`nulls=[data, load, copy]`——`load` 是模型放进去的。

R403 把这颗雷拆掉。

## 2. 侦察：污染入口钉死

污染要发生，得有一件事：**模型推出的空值**和**另一个值**共享基名。

模型的 Load 规则（`NullPlaces.deriveNullName`）只在两件事同时成立时生效：

1. **读出的值本身是指针**（`isPointerValue(ld.target())`）；
2. **该 load 的地址是「某个变量的地址」**，而那个变量为空。

于是污染入口是**经地址取址读出一个空指针**：

```c
int *nullHolder = 0;
int **slot = &nullHolder;   /* slot 装着 nullHolder 的地址 */
int *z = *slot;             /* 读出 nullHolder 的内容 ⇒ NULL */
```

自写用例的 TAC（`DumpEngineTac`）：

```
FUNCTION r403_caller
    x_0 = 5
    nullHolder_0 = 0
    slot_0 = &nullHolder
    q_0 = &x
    deref_0 = *(slot_0)      /* ← 读出 NULL，模型据此结论 */
    z_0 = deref_0
    call_0 = r403_print_0(x_0)
    deref_1 = *(q_0)         /* ← 读出 5，不是空 */
    call_1 = r403_sink_0(deref_1)
```

**两个解引用共享基名 `deref`。** 模型的结论是「`deref_0` 是空的」，
折到名字上就是「`deref` 是空的」⇒ `deref_1` 也成了空的。

旧引擎的实测（`NullFindings` 探针）：

```
FINDINGS: 1
  r403_caller  kind=SUSPICIOUS_PATH  rule=NullPtrDereference
               msg=PointerUse reached MaybeNull
```

⇒ `r403_sink(*q)` 里的 `*q` 明明是 `&x`（`x = 5`），却被报了。

**同一个文件里的 `r403_control`（没有那次空值读）一条都不报** ⇒
变量就是那次读。

## 3. 修法：一条通道，一种事实

### 3.1 按名通道只装**检查器自己的**事实

```java
// R403: the model's conclusions do NOT go into the name-keyed set.
Set<String> own = new HashSet<>(nulls);
nulls.addAll(places.derivedNullNames());     /* ← 删掉 */
```

`ownNullNames` 于是**只**装检查器自己的事实：它自己的扫描得出的
「这个变量被赋了 NULL」「这个变量是从一个空变量复制来的」。

这些事实本来就是**关于名字**的——函数里一次赋值只发生一次，
别的值不会跟它同名。

### 3.2 三个 sink 改问**带版本**的通道

模型早就有另一条通道（`NullPlaces.derivedNull`，按**带版本的名字**问），
只是有三个 sink 还在问按名的那条：

| sink | 原来 | 现在 |
|---|---|---|
| 调用点实参（直接调用） | `nulls.contains(tv2.name())` | `own.contains(tv2.name())` ＋ 已经在问的 `places.derivedNull(tv3)` |
| 调用点实参（间接调用） | `nulls.contains(tv.name())` | `own.contains(tv.name())` ＋ `places.derivedNull(tv)` |
| 解引用 sink 的 GEP 基座 | `nulls.contains(baseVar.name())` | `own.contains(baseVar.name())` ＋ `places.derivedNull(baseVar)` |

### 3.3 模型不再发布按名投影

`NullPlaces` 有两个公开的按名方法：`nullVarNames()` 和 `derivedNullNames()`。
R403 之后**两个都没有调用者** ⇒ 删掉。

这一步不是洁癖：**把结论按名发布出去，就是把「一次污染」这件事
再复制一次的机会**。模型现在只按值发布（`derivedNull` / `derivedNonNull`）。

### 3.4 为什么不是「模型也按名字问」

模型的**内部**规则仍然按名字推理（`NullPlaces.holdsNull` 看
`derived.contains(object)`，`propagate` 的名字链也在）——那是模型
**自己声明的**精度（R302 的文档里写着：「两个同名局部共享一个地方，
这是名字级空值集合本来就有的精度」）。

**模型内部的模糊**和**调用方的污染**是两件事：
前者的结论只留在模型内部，后者会跑到别的值身上。
R403 拆的是后者。

## 4. 矩阵：第八十九版，两格

新增 `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R403MatrixCases.java`：

| 格 | 形状 | 角色 |
|---|---|---|
| `c476-r403-contamination` | 空指针读出槽 + **调用点**交出好指针 | 本轮的能力 |
| `c476-r403-gep-base` | 经空指针**读元素** | **护栏**（本来就对，不能丢） |

两格的安静半边都是报告半边的**同形状孪生**：

* 第一格：同一个程序，**交出去的指针**从空的那个换成好的那个；
* 第二格：同一个程序，元素读**加一个守卫**。

`MatrixRegressionTest`：格数 383 → **385**，新增断言
`theEightyNinthEditionCellsAreGreen`（两格各 expect 1）。

## 5. 测量

### 5.1 矩阵 A/B

```
cells: 786   SAME 784   CHANGED 2
  CHANGED c476-r403-contamination-quiet    old=1 new=0
  CHANGED c476-r403-contamination-report   old=2 new=1
--- the round's own cells ---
  c476-r403-contamination-quiet    old=1 new=0
  c476-r403-contamination-report   old=2 new=1
  c476-r403-gep-base-quiet         old=0 new=0
  c476-r403-gep-base-report        old=1 new=1
```

**只有本轮的两个半格移动**，其余 784 格逐格相同。

* **安静半边 1 → 0**：那一条是**误报**——交出去的是 `&x`（`x = 5`），
  不是空指针。
* **报告半边 2 → 1**：少掉的那条**也是误报**（同一个污染，
  报在调用点的实参上）；**真正的缺陷还在报**——交出去的是空指针，
  解引用 sink 照报。

**护栏格（`gep-base`）逐格不变** ⇒ 修法没有把「经空指针读元素」
这条真阳性弄丢。

### 5.2 发现级（真实语料，4 个桶）

```
BUCKET class_33   old=1  new=1   (no change)
BUCKET struct_33  old=1  new=1   (no change)
BUCKET class_44   old=1  new=1   (no change)
BUCKET class_65   old=1  new=1   (no change)
```

R402 修好的四个桶**零位移**，坏侧仍然报。

### 5.3 家族普查（15 家族 × 两侧）

```
family         buckets    TP0 old    TP0 new   FP>0 old   FP>0 new     +TP     +FP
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
TOTAL            5505         43         43       1413       1413       0       0
lost a TP: 0   lost an FP: 0
```

**语料一格未动**：+TP=0、+FP=0、丢 TP=0、丢 FP=0，**15 个家族逐桶相同**。

⇒ 这一轮**在语料上没有效果**。原因是可解释的：语料里**没有**「一次空值读 + 另一个同基名的解引用」这个形状
（R402 的四个目标桶里，空的那次读和好的那次读不在同一个函数里）。
本轮的效果由**自写用例**承担（§5.1），语料只证明**没有回退**。

口径等价性：R403 的旧侧与 R402 的新侧 **15 个家族文件逐字节相同**
（`check_caliber.py`：15 compared / 15 identical）⇒ 两轮的数字可以直接对比。

### 5.4 模块套件（两侧）

```
旧侧（HEAD 引擎）：2827 found   3 skipped   2818 ok   3 红
新侧（本轮引擎）  ：2827 found   3 skipped   2821 ok   0 红
```

旧侧的三条红**全在本轮新格**：

* `theEightyNinthEditionCellsAreGreen`（矩阵断言）；
* `c476-r403-contamination-report`（期望 1，旧引擎给 2）；
* `c476-r403-contamination-quiet`（期望 0，旧引擎给 1）。

⇒ **旧侧在这三条上失败 = 新能力确实由本轮引擎产生**（新侧全绿不能单独证明这一点）。

### 5.5 闸门链

```
suite: tests=1336 failures=0 errors=0 skipped=0
  cases                    1302   （R402: 1298）
  as-expected              1269   （R402: 1265）
  known-gaps                26    （不变）
  known-false-positives      7    （不变）
GATE PASSED: the suite is green and nothing moved
```

⇒ 新增 4 个用例全部落进 **as-expected**，缺口与已知误报**一条未动**。

## 6. 留账

* **模型内部的按名推理**还在（§3.4）。它是模型自己声明的精度，
  结论不外泄 ⇒ 不在本轮。
* **非空方向还是按名问的**（`nonNullVarNames`）。原因不同：
  「这个变量被赋了一个非空值」这个事实**只**在名字通道里
  （`NullPlaces.recordNonNullPlace` 对赋值只记名字、不记版本），
  所以那条通道是它**唯一**的载体，不能删。
  它的代价是：一次非空赋值会染上整个基名 ⇒ **可能漏报**（不是误报）。
  这是 R319 的既有设计，本轮没动。
* **`initFunction` 自己的传播**（Cast / Assign / GEP 从空变量复制）
  一直就是按名做的，而且现在按名集合是**干净的** ⇒ 传播链更准了。
