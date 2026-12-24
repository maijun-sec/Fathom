# R376：返回的指针带着被调方的那次释放

> 本轮的结论：**被调方还有第二个问题：「你释放了你返回的那个值吗？」**
> 释放摘要原来**只问实参**（「你释放了你的哪个形参？」），
> 于是一个**释放了它返回的指针**的被调方 handing back 一个**已经释放过的指针**，
> 调用方再释放一次 ⇒ 第二次释放，而调用图永远不会说这件事（释放发生在被调方**里面**）。
> 修法：新增共享读取器 `MemoryOps.releasesReturnedValue`，
> 并把这次释放**绑定到调用方接收返回值的那个变量**上。

## 一、缺口：返回值携带已释放指针 ⇒ 整族沉默

语料自己给这一族起了名字：**流 42**「data returned from one function to another in the same
source file」与**流 61**「…in different source files」：

```c
/* 流 42 */
static char * badSource(char * data)
{
    data = (char *)malloc(100*sizeof(char));
    free(data);          // 释放在被调方里面
    return data;         // 调用方收到一个已经释放过的指针
}
void bad()
{
    char * data;
    data = NULL;
    data = badSource(data);
    free(data);          // 第二次释放
}
```

坏侧在**被调方里**释放一次、在**调用方里**再释放一次 ⇒ 两次释放 ⇒ 该报。
好侧两个孪生各只释放一次（goodG2B：被调方**不**释放；goodB2G：调用方**不**释放）⇒ 不该报。

本轮之前引擎**一个都不报**：释放摘要问的是「**被调方释放了它的哪个形参**」，
而一个**从调用里回来**的值**根本不是形参** ⇒ 那次释放根本没有进入摘要。

## 二、机制：摘要只问实参

| 方向 | 摘要问的问题 | 本轮之前 |
| --- | --- | --- |
| 调用方 → 被调方 | 「你释放了你的哪个形参？」 | ✔ 有（R273/R317） |
| 被调方 → 调用方 | 「你释放了你返回的那个值吗？」 | ✘ **没有** |

⇒ 调用图只按**名字**建边，看不见被调方**函数体里**的那次释放 ⇒ 这条流一直沉默。

## 三、修法：被调方的第二个问题

**共享读取器**（`analyze/pointer/MemoryOps`）：

```java
/**
 * R376: does the function release the value it returns?
 * ...
 * <p>The match is on the SSA identity - the name and the version -
 * so a function that frees a pointer, allocates a new one and
 * returns THAT is not a match: the value it returns was not
 * released.</p>
 */
public static boolean releasesReturnedValue(TacFunction callee)
```

**检查器**（`DoubleFreeChecker`）把这次释放**绑定到调用方的变量**上：

```java
// R376: the releases the call sites of a function carry in their RESULT.
private Map<TacInstruction, List<BoundRelease>> buildCalleeFreedResultMap(
        TacFunction fn, DfaFunctionState fs) { ... }
```

* 绑定点是**接收返回值的那条赋值**（`data_2 = call_0`）；返回值**直接**被释放时
  （`free(f(x))`）没有变量接收 ⇒ 绑定点是**那次调用本身**。
* 释放站点落在绑定点上 ⇒ 调用方**后面**的那次释放就与它同名同对象 ⇒ 第二次释放成立。
* **SSA 身份**挡住了误报：被调方**先释放、再重新分配、然后返回新的那个** ⇒
  返回值**没有**被释放 ⇒ 不是匹配（用例 `freed-then-reallocated` 钉住这一点）。

### 这次释放**不**走 `checkFree`

绑定点上加的是**一个释放站点**（`buildFreeSites`），**不是**一次「检查这里的释放」。
区别在于顺序：被调方的那次释放发生在**调用返回之前**，
所以它是**先**发生的那一次，调用方后面那次才是第二次释放。
若把绑定点也送进 `checkFree`，它会去找**更早**的一次释放 ⇒ 报在错误的位置。

## 四、用例：3 格 × 报告/安静两半

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R376MatrixCases.java`

| 格子 | 旧侧 | 新侧 |
| --- | --- | --- |
| `c415-r376-return-value-cross-file-quiet` | 0 | 0 |
| `c415-r376-return-value-cross-file-report` | 0 | 1 |
| `c415-r376-return-value-direct-free-quiet` | 0 | 0 |
| `c415-r376-return-value-direct-free-report` | 0 | 1 |
| `c415-r376-return-value-released-quiet` | 0 | 0 |
| `c415-r376-return-value-released-report` | 0 | 1 |

* **旧侧恰好红在 3 个报告半边上**，新侧 6 个半边全绿 ⇒ 用例精确钉住了新能力。
* 每个安静半边都是报告半边的**同形状孪生**：同一段代码，只把**决定判定的事实**换掉
  —— 调用方**不释放**（前两格）或被调方**不释放**（第三格）⇒ 整个块最多释放一次 ⇒ 沉默。
* 第三格钉的是**直接释放**的形状：返回值**没有变量接收** ⇒ 绑定点是那次调用本身。
* 第二格钉的是**跨 TU**：被调方在另一个文件里 ⇒ 释放要跨过文件边界才能到达调用方。

## 五、模块套件（两侧）

两侧跑**同一个** runner（把 `checkers.juliet` 包与两个整族扫描语料的语料跑批类排除
掉——它们不是单元测试，而且在这台机器上会把 JVM 拖到被外部终止）。

新侧：

| 模块 | 找到 | 跳过 | 成功 | 失败 |
| --- | --- | --- | --- | --- |
| fathom-dfa | 2627 | 3 | 2621 | 0 |
| fathom-main | 105 | 0 | 105 | 0 |

旧侧：

| 模块 | 找到 | 跳过 | 成功 | 失败 |
| --- | --- | --- | --- | --- |
| fathom-dfa | 2627 | 3 | 2617 | 4 |
| fathom-main | 105 | 0 | 105 | 0 |

旧侧恰好红在本轮新格上，其余逐条相同。

## 六、语料 A/B（真实 runner、逐桶）

旧侧 = HEAD（`21da451`）的**引擎**（本轮只改了检查器与一个共享读取器，前端没动 ⇒
旧侧的前端就是 HEAD 的前端），新侧带本轮改动；两侧跑**同一个 runner**、**同一组家族**、
**同样的采样**。

会动的家族只有挂了 **double free** 注册表的那些：CWE-415（本轮的靶子，**全桶**）。
CWE-590 / CWE-762 跑的是 **free** 注册表的检查器，CWE-401 跑的是 **leak** 检查器 ⇒
它们是**对照组**，不该动（抽样跑，写明采样步长）。

```
  CWE-415                     962 buckets  SAME   922 CHANGED   40   TP +60  FP 0  FN −60  TN 0
  CWE-590                     383 buckets  SAME   383 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-762                     275 buckets  SAME   275 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-401                      23 buckets  SAME    23 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  total                      1643 buckets  SAME  1603 CHANGED   40   TP +60  FP 0  FN −60  TN 0
  CWE-415 by flow (the flows that moved or that have a gap):
    flow 12      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP   14  new FP   14
    flow 42      20 buckets  SAME     0 CHANGED   20   old silent   20  new silent    0  old FP    0  new FP    0
    flow 43      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 44      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 45      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 61      20 buckets  SAME     0 CHANGED   20   old silent   20  new silent    0  old FP    0  new FP    0
    flow 62      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 63      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 64      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 65      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 66      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 67      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 68      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 72      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 73      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 74      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 83      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 84      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
```

| **CWE-415** | all buckets | 962 | 922 | 40 | +60 | 0 | −60 | 0 |
| CWE-590 | stride 7 | 383 | 383 | 0 | 0 | 0 | 0 | 0 |
| CWE-762 | stride 13 | 275 | 275 | 0 | 0 | 0 | 0 | 0 |
| CWE-401 | stride 74 | 23 | 23 | 0 | 0 | 0 | 0 | 0 |
| **合计** | — | **1643** | **1603** | **40** | +60 | 0 | −60 | 0 |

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
| 42 | 20 | 0 | 20 | 20 | 0 | 0 | 0 |
| 43 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 44 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 45 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 51 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 52 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 53 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 54 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 61 | 20 | 0 | 20 | 20 | 0 | 0 | 0 |
| 62 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 63 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 64 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 65 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 66 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 67 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 68 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 72 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 73 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 74 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 81 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 82 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 83 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 84 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |

## 七、桶级真值（引擎层，不是 runner 层）

runner 的数字是**文件 × 规则**配对（桶级归属：一条落在坏侧函数上的 finding 把整个桶
的文件都算成真阳性）。桶探针（`DoubleFreeBucketProbe`，R374 新增，double free 注册表）
重放流 42 / 61 的桶，按**函数名**给每一条 finding 归类：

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

⇒ runner 层：**ΔTP / ΔFP / ΔFN** 见上表；引擎层：**落在好侧函数上的 finding 必须一条不多**。

## 八、闸门

```
suite: tests=1162 failures=0 errors=0 skipped=0
  cases                    1128
  as-expected              1095
  known-gaps               26
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

## 九、遗留

1. **返回值携带的释放只认「被调方自己函数体里」的那次释放**：被调方把返回值交给
   链上更深处去释放（释放发生在更深的一层）时，这条机制看不见 ⇒ 少报，不会误报。
2. **CWE-415 还剩的静默桶**分属别的机制：C++ 引用（流 43 / 62）、函数指针（流 44 / 65）、
   全局变量（流 45 / 68）、指针 / void 指针（流 63 / 64）、数组（流 66）、结构体（流 67）、
   容器（流 72 / 73 / 74）、构造析构（流 83 / 84）、控制流（流 12）。
3. **clang 前端仍然读不到放置实参**（R371 的遗留）：那一侧只会少报，不会误报。
4. **文件作用域变量的地址**（`&globalVar`）与**形参的地址**（`&param`）仍读不出存储期。
5. `fathom-style` 模块里另有一份 `FreeNonHeapChecker`，本轮没有同步。
