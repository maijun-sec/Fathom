# R379：释放摘要读的是「值的来源」，不是「值住在哪」

> 本轮的结论：**摘问的是「这次释放到达了哪个形参」**，
> 不是「被释放的值住在哪个槽」。
> ⇒ **拷贝的值是来源的值** ⇒ 摘要必须读**来源**，不能读**地方**。
> ★两个读取器都在 `ParamReads` 里，**读同一个形状的两问**：
> `originOf`（来源）与 `placeOf`（地方）。
> ⇒ 这次是**读错了那一个**，不是缺一个读取器。

## 一、缺口：流 63 / 64 整族沉默

语料自己给这一族起了名字：**流 63**「pointer to data passed from one function to
another in different source files」与**流 64**（同一形状，前面多一个 `void *`）：

```c
/* 流 63：被调方在另一个文件里 */
void CWE415_..._63b_badSink(char * * dataPtr)
{
    char * data = *dataPtr;      // ★读进局部
    free(data);                  // ★释放局部
}

/* 流 63：调用方 */
void CWE415_..._63_bad()
{
    char * data;
    data = (char *)malloc(100*sizeof(char));
    free(data);                              // 第一次释放
    CWE415_..._63b_badSink(&data);           // 第二次释放（经地址）
}
```

流 64 的被调方前面多一段：`void *` → `(char **)` 强转 → 再读。

好侧两个孪生各只释放一次（goodG2B：调用方**不**释放；goodB2G：被调方**不**释放）⇒ 不该报。

## 二、机制：摘要读了「地方」，而它要问的是「来源」

`ParamReads` 里有两个读取器，**规则不同、问的问题也不同**：

| 读取器 | 问的问题 | 对**拷贝**的回答 |
| --- | --- | --- |
| `originOf`（来源） | 这个值**是谁的** | 拷贝**带着**来源的值 ⇒ 跟着走 |
| `placeOf`（地方） | 这个值**住在哪** | 拷贝**有自己的槽** ⇒ 停在拷贝处 |

R317 明确选了「地方」那套规则，而且是**故意**的：
「`q = p` 把同一块内存放进两个槽，释放哪一个都是释放同一块 — 但两个槽是**两个地方**」。

**问题在于：释放摘要问的不是「地方」。**
`MemoryOps.freedParamSitesOf` 问的是「**这次释放到达了哪个形参、到达形参里的哪条路径**」，
而它当时用的是 `placeOf` ⇒ 遇到拷贝就停在局部 ⇒ **形参根本不在答案里** ⇒ 摘要为空。

实测的 TAC（R379 的探针）：

```
function badSink params=[dataPtr_0]
    Load   : deref_0 = *(dataPtr_0)     ← 读形参指的东西
    Assign : data_0 = deref_0           ← ★拷进局部（读法在这里断了）
    Call   : call_0 = free_0(data_0)    ← 释放局部
```

`placeOf(data_0)` ⇒ 地方 = `(data_0, whole)` ⇒ 根是**局部**，不是形参 ⇒ 摘要为空。
⇒ 调用方自己那次释放和被调方那次释放**永远碰不上** ⇒ 整族沉默。

★对照：`free(*dataPtr)` **直接**释放时是能报的 ——
因为那时没有拷贝，`placeOf` 走的是 `Load` 分支，形参还在路径里。
⇒ **缺口不是「跨文件」也不是「void *」，是那个中间拷贝。**

## 三、修法：摘要改读来源（共享读取器，不新造）

```java
// R379: the summary asks WHICH PARAMETER this release reaches,
// so it reads the ORIGIN of the released value - not the PLACE
// the value sits in.
ParamReads reads = ParamReads.of(callee, producers);
...
ParamReads.Read read = reads.readOf(v.toString());
if (read == null) continue;
```

* **不新造第二套解析**：`ParamReads` 的定点表（`computeReads`）**早就会**跟拷贝、
  跟 `Cast`、跟 `Load`（读形参 ⇒ 路径加一层 `deref`）——
  污点侧一直用它。⇒ 这次是**让释放摘要用对那一个读取器**。
* **调用方那一侧不动**：调用方问的是「我的哪个槽」，仍然用 `placeOf`（R317 的规则不变）。
* 两侧于是对上：被调方说「**形参的内容**」，调用方说「**我自己的变量**」——
  因为调用方交出去的是**地址**，`bindRelease` 消费掉路径开头那层 `deref`。

### 读法是共享的 ⇒ 另两个使用者也一起动

`MemoryOps.freedParamsOf` / `freedParamSitesOf` 是**共享读取器**，
除 double free 外还有两个使用者：

* `FreeNonHeapChecker`（CWE-761 的「释放非堆内存」规则）；
* `FileScopeReleases`（文件作用域对象的释放表）。

⇒ 本轮的 A/B **必须**把这两个使用者驱动的家族一起跑（CWE-761 / CWE-590 / CWE-762），
否则测的是「只改了一处」的世界。

## 四、用例：4 格 × 报告/安静两半

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R379MatrixCases.java`

| 格子 | 旧侧 | 新侧 |
| --- | --- | --- |
| `c415-r379-cross-file-quiet` | 0 | 0 |
| `c415-r379-cross-file-report` | 0 | 1 |
| `c415-r379-local-copy-quiet` | 0 | 0 |
| `c415-r379-local-copy-report` | 0 | 1 |
| `c415-r379-parameter-copy-quiet` | 0 | 0 |
| `c415-r379-parameter-copy-report` | 0 | 1 |
| `c415-r379-void-pointer-quiet` | 0 | 0 |
| `c415-r379-void-pointer-report` | 0 | 1 |

* **旧侧恰好红在 4 个报告半边上**，新侧 8 个半边全绿 ⇒ 用例精确钉住了新能力。
* 第一格是**语料形状**（读进局部再释放），安静半边是它的孪生：被调方**读**但不**释放**
  ⇒ 整块只释放一次。
* 第二格是**流 64**：`void *` → 强转 → 再读 ⇒ 链要穿过强转。
* 第三格钉**跨 TU**：被调方在另一个文件里 ⇒ 摘要要穿过文件边界。
* 第四格钉**没有解引用的拷贝**：被调方直接拷形参再释放 ⇒ 摘要要给的是「形参本身」。

## 五、模块套件（两侧）

两侧跑**同一个** runner（把 `checkers.juliet` 包与两个整族扫描语料的语料跑批类排除
掉——它们不是单元测试，而且在这台机器上会把 JVM 拖到被外部终止）。

新侧：

| 模块 | 找到 | 跳过 | 成功 | 失败 |
| --- | --- | --- | --- | --- |
| fathom-dfa | 2650 | 3 | 2644 | 0 |
| fathom-main | 105 | 0 | 105 | 0 |

旧侧：

| 模块 | 找到 | 跳过 | 成功 | 失败 |
| --- | --- | --- | --- | --- |
| fathom-dfa | 2650 | 3 | 2639 | 5 |
| fathom-main | 105 | 0 | 105 | 0 |

旧侧恰好红在本轮新格上：**5 个失败 = 4 个报告格 + 1 个读它们的矩阵回归方法**，
其余逐条相同。新侧 0 个失败。

## 六、语料 A/B（真实 runner、逐桶）

旧侧 = HEAD（`7376269`）的**引擎**（本轮只改了共享读取器，前端没动 ⇒ 旧侧的前端就是 HEAD
的前端），新侧带本轮改动；两侧跑**同一个 runner**、**同一组家族**、**同样的采样**。

会动的家族：

* **CWE-415**（double free 注册表）——本轮的靶子，**全桶**；
* **CWE-590 / CWE-762 / CWE-761**（free 注册表）——**共用同一个释放摘要**
  ⇒ 原则上会动，跑出来是**零位移**才算干净（CWE-761 是本轮新加的家族）；
* **CWE-401**（leak 注册表）——对照组。

```
  CWE-415                     962 buckets  SAME   922 CHANGED   40   TP +80  FP 0  FN −80  TN 0
  CWE-590                     383 buckets  SAME   383 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-762                     275 buckets  SAME   275 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-401                      23 buckets  SAME    23 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-761                     192 buckets  SAME   192 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  total                      1835 buckets  SAME  1795 CHANGED   40   TP +80  FP 0  FN −80  TN 0
  CWE-415 by flow (the flows that moved or that have a gap):
    flow 12      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP   14  new FP   14
    flow 45      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 63      20 buckets  SAME     0 CHANGED   20   old silent   20  new silent    0  old FP    0  new FP    0
    flow 64      20 buckets  SAME     0 CHANGED   20   old silent   20  new silent    0  old FP    0  new FP    0
    flow 66      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 67      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 68      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 72      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 73      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 74      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 83      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 84      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
```

| **CWE-415** | all buckets | 962 | 922 | 40 | +80 | 0 | −80 | 0 |
| CWE-590 | stride 7 | 383 | 383 | 0 | 0 | 0 | 0 | 0 |
| CWE-762 | stride 13 | 275 | 275 | 0 | 0 | 0 | 0 | 0 |
| CWE-401 | stride 74 | 23 | 23 | 0 | 0 | 0 | 0 | 0 |
| CWE-761 | stride 3 | 192 | 192 | 0 | 0 | 0 | 0 | 0 |
| **合计** | — | **1835** | **1795** | **40** | +80 | 0 | −80 | 0 |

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
| 63 | 20 | 0 | 20 | 20 | 0 | 0 | 0 |
| 64 | 20 | 0 | 20 | 20 | 0 | 0 | 0 |
| 65 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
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
重放流 63 / 64 的桶，按**函数名**给每一条 finding 归类：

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
suite: tests=1182 failures=0 errors=0 skipped=0
  cases                    1148
  as-expected              1115
  known-gaps               26
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

## 九、遗留

1. **摘要只认「值的来源」，不认「值来自哪个文件作用域对象」**：
   流 45 / 68（静态全局 / 全局变量）走的是 `FileScopeReleases` 那条路，仍旧沉默。
2. **被调方释放「形参指向的东西」而调用方按值传**（`char *` 形参 + `free(*param)`）
   仍**不报**：调用方那次释放落在变量自己身上，摘要那次落在「变量之下」，
   两侧的名字对不上 ⇒ 少报，不会误报。
3. **调用方把地址包进一个变量再传**（`char **pp = &data; sink(pp);`）
   仍**不报**：地址在调用方这里也是一次拷贝。
4. **CWE-415 还剩的静默桶**分属别的机制：全局变量（流 45 / 68）、数组（流 66）、
   结构体（流 67）、容器（流 72 / 73 / 74）、构造析构（流 83 / 84）、控制流（流 12）。
5. **clang 前端仍然读不到放置实参**（R371 的遗留）：那一侧只会少报，不会误报。
6. **文件作用域变量的地址**（`&globalVar`）与**形参的地址**（`&param`）仍读不出存储期。
7. `fathom-style` 模块里另有一份 `FreeNonHeapChecker`，本轮没有同步。
