# R380：调用方自己那次「存进去」说出了被调方释放的是谁

> 本轮的结论：**两侧已经对上「地方」，缺的是「地方 → 值」这一步**。
> ⇒ 调用方**自己**写进那个地方的值，就是被调方释放的东西
> ⇒ 释放就绑回**调用方自己的变量** ⇒ 调用方自己那次释放就是第二次释放。
> ★新读取器 `ParamReads.valueAtPlace` 是 `placeOf` 的**逆**：
> 一个问「这个值住在哪」，一个问「这个地方装的是什么」。

## 一、缺口：流 66 / 67 整族沉默

语料自己给这一族起了名字：**流 66**「data passed as an argument in an array」与
**流 67**（同一个形状，位置是**结构体成员**）：

```c
/* 流 66：被调方 */
void CWE415_..._66b_badSink(char * dataArray[])
{
    char * data = dataArray[2];      // ★从元素里读出来
    free(data);
}

/* 流 66：调用方 */
void CWE415_..._66_bad()
{
    char * data;
    char * dataArray[5];
    data = (char *)malloc(100*sizeof(char));
    free(data);                                  // 第一次释放
    dataArray[2] = data;                         // ★把块放进那个地方
    CWE415_..._66b_badSink(dataArray);           // 第二次释放（经那个地方）
}
```

流 67 的地方是成员：`myStruct.structFirst = data;` ↔ `data = myStruct.structFirst;`。

★**流 74（`map`）也一起动了**：它的元素是用**成员调用**读出来的
（`dataMap[2]`），而元素的下标同样落在 `i:` 这一步 ⇒ 同一套词汇 ⇒ 同一修法。

好侧两个孪生各只释放一次（goodG2B：调用方**不**释放；goodB2G：被调方**不**释放）⇒ 不该报。

## 二、机制：地方对上了，值没对上

R317 起，释放的两侧就以**路径**为单位对话：

* 被调方的摘要：「我释放的是**形参里的哪个地方**」——
  流 66 是 `i:2`（第二个元素），流 67 是 `m:0`（第一个成员）；
* 调用方的绑定：「**我传过去的那个东西**里的同一个地方」。

⇒ **两侧对得上「地方」**。缺的**从地方到值**：
**那个地方装的是哪一块内存？** 只有**调用方自己**知道 ——
因为**是它写进去的**。

实测的 TAC（R380 的探针）：

```
function bad                       function badSink params=[dataArray_0]
    Alloca : dataArray_0 = ...          GetElementPtr : gep_0 = gep dataArray_0, 2
    ...                                 Load          : load_0 = *(gep_0)
    GetElementPtr : gep_0 = ...         Assign        : data_0 = load_0
    Store : *(gep_0) = data_1           Call          : free_0(data_0)
    Call : badSink_0(dataArray_0)
```

调用方那次 `Store` 就是**值**的来源；被调方那边只有**地方**。

⇒ 改之前，调用方的两次释放是：
「`free(data_1)`（变量自己）」与「被调方那次（地方 `dataArray_0[i:2]`）」——
**两个不同的地方** ⇒ `samePlace` 不成立（一边是 `whole`，一边是 `i:`），
而被调方那次**没有变量**（路径不是 `whole` ⇒ `freed = null`）⇒ **比不了** ⇒ 沉默。

## 三、修法：新增「这个地方装的是什么值」的读取器

```java
// ParamReads: R380
public static TacOperand valueAtPlace(TacFunction fn,
        TacOperand.TacVar root, ParamPath path,
        Map<String, TacInstruction> producers,
        TacInstruction before) { ... }
```

* **它是 `placeOf` 的逆**：`placeOf` 问「这个值住在哪」，它问「**这个地方装的是什么**」。
* **两个写进去的形状**：数组元素的**索引写**（`array[i] = value`）与**经元素地址的写**
  （`*(p + i) = value`）；聚合的**成员写**（`insertvalue`）。
* **只读「一步」的地方**：元素的元素、元素的成员**是另一个地方**，走不到 ⇒ 少报，不会误报。
* **写必须在调用之前** ⇒ 读取器在 `before` 之前扫，取**最后一次**写。

调用方那侧（`DoubleFreeChecker.bindRelease`）：

```java
// R380: the callee releases a value that sits INSIDE the
// argument - an element of it, or a member of it.  The
// caller put a value in that place, and that value is what
// the callee releases: so the release names the caller's own
// variable, and the caller's own release of that variable
// is the second release of one block.  The PLACE stays as
// well - a release of the place is a release of it too, and
// the two sides of a call may meet on the place.
TacOperand held = ParamReads.valueAtPlace(fn, variable, bound,
        producers, callIns);
if (held instanceof TacOperand.TacVar hv) {
    freed = hv;
}
```

⇒ 被调方那次释放**多了一个名字**：调用方变量 `data_1`。
与调用方自己那次 `free(data_1)` **按变量身份**对上 ⇒ 第二次释放被发现，
**落点在调用方**（拥有那块内存的那一侧）。

### ★第一版把「地方」换掉了 ⇒ 两格旧格变红

第一版是把绑定**换成**那个变量（`variable = hv; bound = whole;`），
结果 **R316 的「元素被还了两次」与 R317 的「聚合的拷贝持有同一个指针」两格变红**：
那两格的两次释放**说的就是同一个地方**（`slots[0]` / `box.slot`），
而改成变量之后，两边说的**不再是同一个地方** ⇒ 对不上。

⇒ **教训：新读法要「叠加」，不要「替换」。**
**一个地方可以有两种读法**（地方本身、装着它的值），**两次释放可能靠任意一种对上**。
⇒ 修法：地方**留着**，变量**补上** ⇒ 旧的对法不破，新的对法多一条路。

## 四、用例：4 格 × 报告/安静两半

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R380MatrixCases.java`

| 格子 | 旧侧 | 新侧 |
| --- | --- | --- |
| `c415-r380-array-element-quiet` | 0 | 0 |
| `c415-r380-array-element-report` | 0 | 1 |
| `c415-r380-cross-file-quiet` | 0 | 0 |
| `c415-r380-cross-file-report` | 0 | 1 |
| `c415-r380-second-parameter-quiet` | 0 | 0 |
| `c415-r380-second-parameter-report` | 0 | 1 |
| `c415-r380-struct-member-quiet` | 0 | 0 |
| `c415-r380-struct-member-report` | 0 | 1 |

* **旧侧恰好红在 4 个报告半边上**，新侧 8 个半边全绿 ⇒ 用例精确钉住了新能力。
* 第一格是**语料形状**（数组元素），安静半边是它的孪生：调用方放进元素的是**另一块**
  ⇒ 被调方释放的是那一块 ⇒ 调用方自己那次释放**不是**第二次释放。
* 第二格是**流 67**（结构体成员，聚合**按值**传递）。
* 第三格钉**跨 TU**：被调方在另一个文件里。
* 第四格钉**位置**：数组是**第二个形参** ⇒ 绑定要用序号。

## 五、模块套件（两侧）

两侧跑**同一个** runner（把 `checkers.juliet` 包与两个整族扫描语料的语料跑批类排除
掉——它们不是单元测试，而且在这台机器上会把 JVM 拖到被外部终止）。

新侧：

| 模块 | 找到 | 跳过 | 成功 | 失败 |
| --- | --- | --- | --- | --- |
| fathom-dfa | 2659 | 3 | 2653 | 0 |
| fathom-main | 105 | 0 | 105 | 0 |

旧侧：

| 模块 | 找到 | 跳过 | 成功 | 失败 |
| --- | --- | --- | --- | --- |
| fathom-dfa | 2659 | 3 | 2648 | 5 |
| fathom-main | 105 | 0 | 105 | 0 |

旧侧恰好红在本轮新格上：**5 个失败 = 4 个报告格 + 1 个读它们的矩阵回归方法**，
其余逐条相同。新侧 0 个失败。

## 六、语料 A/B（真实 runner、逐桶）

旧侧 = HEAD（`bb74100`）的**引擎**（本轮只改了检查器与共享读取器，前端没动 ⇒ 旧侧的前端
就是 HEAD 的前端），新侧带本轮改动；两侧跑**同一个 runner**、**同一组家族**、**同样的采样**。

会动的家族：

* **CWE-415**（double free 注册表）——本轮的靶子，**全桶**；
* **CWE-590 / CWE-762 / CWE-761**（free 注册表）——**共用释放摘要与这套地方词汇**
  ⇒ 原则上会动，跑出来是**零位移**才算干净；
* **CWE-401**（leak 注册表）——对照组。

```
  CWE-415                     962 buckets  SAME   902 CHANGED   60   TP +120  FP 0  FN −120  TN 0
  CWE-590                     383 buckets  SAME   383 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-762                     275 buckets  SAME   275 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-401                      23 buckets  SAME    23 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-761                     192 buckets  SAME   192 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  total                      1835 buckets  SAME  1775 CHANGED   60   TP +120  FP 0  FN −120  TN 0
  CWE-415 by flow (the flows that moved or that have a gap):
    flow 12      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP   14  new FP   14
    flow 45      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 66      20 buckets  SAME     0 CHANGED   20   old silent   20  new silent    0  old FP    0  new FP    0
    flow 67      20 buckets  SAME     0 CHANGED   20   old silent   20  new silent    0  old FP    0  new FP    0
    flow 68      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 72      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 73      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 74      20 buckets  SAME     0 CHANGED   20   old silent   20  new silent    0  old FP    0  new FP    0
    flow 83      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 84      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
```

| **CWE-415** | all buckets | 962 | 902 | 60 | +120 | 0 | −120 | 0 |
| CWE-590 | stride 7 | 383 | 383 | 0 | 0 | 0 | 0 | 0 |
| CWE-762 | stride 13 | 275 | 275 | 0 | 0 | 0 | 0 | 0 |
| CWE-401 | stride 74 | 23 | 23 | 0 | 0 | 0 | 0 | 0 |
| CWE-761 | stride 3 | 192 | 192 | 0 | 0 | 0 | 0 | 0 |
| **合计** | — | **1835** | **1775** | **60** | +120 | 0 | −120 | 0 |

**CWE-415 按流号**（本轮的机制级数字）：

| 流号 | 桶数 | SAME | CHANGED | 旧侧静默 | 新侧静默 | 旧侧误报桶 | 新侧误报桶 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 01 | 22 | 22 | 0 | 0 | 0 | 0 | 0 |
| 02 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 03 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 04 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 05 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 06 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 07 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 08 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 09 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 10 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 11 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 12 | 20 | 20 | 0 | 20 | 20 | 14 | 14 |
| 13 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 14 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 15 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 16 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 17 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 18 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 21 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 22 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 31 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 32 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 33 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 34 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 41 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 42 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 43 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 44 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 45 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 51 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 52 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 53 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 54 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 61 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 62 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 63 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 64 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 65 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 66 | 20 | 0 | 20 | 20 | 0 | 0 | 0 |
| 67 | 20 | 0 | 20 | 20 | 0 | 0 | 0 |
| 68 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 72 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 73 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 74 | 20 | 0 | 20 | 20 | 0 | 0 | 0 |
| 81 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 82 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 83 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 84 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |

## 七、桶级真值（引擎层，不是 runner 层）

runner 的数字是**文件 × 规则**配对（桶级归属：一条落在坏侧函数上的 finding 把整个桶
的文件都算成真阳性）。桶探针（`DoubleFreeBucketProbe`，R374 新增，double free 注册表）
重放流 66 / 67 的桶，按**函数名**给每一条 finding 归类：

| | 旧侧 | 新侧 |
| --- | --- | --- |
| 桶数 | 40 | 40 |
| **静默**的桶 | **40** | **0** |
| 有坏侧 finding 的桶 | 0 | 12 |
| 有好侧 finding 的桶 | 0 | 0 |
| 落在**坏侧**函数上的 finding | 0 | 12 |
| 落在**好侧**函数上的 finding | 0 | 0 |
| 每桶 finding 数直方图 | `{0=40}` | `{0=28, 1=12}` |

**两条读法都要读**（R374 的遗留：探针的 qualified 路径不回退短名）：

| 读法 | 旧侧 坏/好 | 新侧 坏/好 |
| --- | --- | --- |
| OLD rule（普通名） | 0 / 0 | 40 / 0 |
| NEW rule（qualified 名） | 0 / 0 | 12 / 0 |

⇒ 引擎层：**落在好侧函数上的 finding 必须一条不多**。

## 八、闸门

```
suite: tests=1190 failures=0 errors=0 skipped=0
  cases                    1156
  as-expected              1123
  known-gaps               26
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

## 九、遗留

1. **只读「一步」的地方**：元素的元素、元素的成员**是另一个地方**，
   `valueAtPlace` 走不到 ⇒ 那一类只会少报，不会误报。
2. **调用方把地址包进一个变量再传**（`char **pp = &data; sink(pp);`）仍**不报**：
   地址在调用方这里也是一次拷贝（R379 的遗留）。
3. **被调方释放「形参指向的东西」而调用方按值传**（`char *` 形参 + `free(*param)`）
   仍**不报**：调用方那次释放落在变量自己身上，摘要那次落在「变量之下」，两侧名字对不上。
4. **CWE-415 还剩的静默桶**分属别的机制：全局变量（流 45 / 68）、容器（流 72 / 73）、
   构造析构（流 83 / 84）、控制流（流 12）。
5. **clang 前端仍然读不到放置实参**（R371 的遗留）：那一侧只会少报，不会误报。
6. **文件作用域变量的地址**（`&globalVar`）与**形参的地址**（`&param`）仍读不出存储期。
7. `fathom-style` 模块里另有一份 `FreeNonHeapChecker`，本轮没有同步。
