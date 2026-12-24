# R386：泄漏是一条路径，不是一个名字

> 本轮的结论：**「这个变量被释放过吗」问的是名字，泄漏问的是路径**。
> ⇒ 一个分支上分配、另一个分支上释放 ⇒ 名字上答「释放过」⇒ **不报**
> ⇒ 而那条**没有释放**的路径上，块真的丢了（CWE-401 流 12，34 个桶）。

## 一、缺口：CWE-401 的流 12 整族沉默（34 桶）

语料自己给这一族起了名字：**「Flow Variant: 12 Control flow:
if(globalReturnsTrueOrFalse())」**。

```c
/* 坏侧 */
void CWE401_Memory_Leak__char_malloc_12_bad()
{
    char * data;
    data = NULL;
    if(globalReturnsTrueOrFalse())
    {
        data = (char *)malloc(100*sizeof(char));   /* ← 分配点在这条路径上 */
        if (data == NULL) {exit(-1);}
        strcpy(data, "A String");
        printLine(data);
    }
    else
    {
        data = (char *)ALLOCA(100*sizeof(char));    /* ← 栈块 */
        strcpy(data, "A String");
        printLine(data);
    }
    if(globalReturnsTrueOrFalse())
    {
        ;                                          /* ← 这条路径上不释放 */
    }
    else
    {
        free(data);                                /* ← 只有那条路径释放 */
    }
}
```

★**这一族当时有 34 个桶一个都不报**（全族 40 个桶）：坏侧全沉默（漏报）。

好侧两个孪生：`goodB2G` 两个分支都用**堆**分配、两个分支都**释放**；
`goodG2B` 两个分支都用**栈**分配（`ALLOCA`）、两个分支都**不释放**。

## 二、机制：三个事实

### 事实 A：「释放过」是名字上的事实，泄漏是路径上的事实

泄漏检查器的「匹配家族的释放」这条分支长这样：

```java
if (allFreeFamilies.contains(allocFamily)) {
    // Right free: alloc + matching-family free observed.
    continue;                       // ← 名字上有一次匹配 ⇒ 判成「没泄漏」
}
```

它问的是**这个变量（按别名类）在什么地方被释放过**，一次就够
⇒ 一个变量在**一条**路径上被释放 ⇒ 名字上「释放过」
⇒ **另一条路径上的泄漏被盖住**。

而泄漏问的是「**这条路径上**块还在吗」。

### 事实 B：「释放」在有些形状里不是「每一处都有」

**第一侧**（只有路径判定，没有「没拿到」侧、没有死臂）把 CWE-404
资源族的**安静半边**弄红了：

* mini-case：**3 个安静格**红了，每格 **2 条** finding（`call` 与那个流）；
* 语料：CWE-404 全桶 384 个桶，ΔTP **0** / ΔFP **+8**。

形状是这个：

```c
int fd = open("data.txt", 0);
if (fd >= 0)
{
    close(fd);
}
```

★**这一族的另一边是「根本没拿到文件描述符」的那一侧**
⇒ 那一侧**什么也没丢** ⇒ 不是泄漏。

⇒ 判据：**分支的条件提到了被释放的值**，而且**只有一侧能到达释放点**
⇒ 另一侧就是「没拿到」的一侧。
⇒ 实测：加上这一条，CWE-404 的 ΔFP 从 **+8** 回到 **0**
（中间侧的 CWE-404 与旧侧**逐桶相同**）。

### 事实 C：CFG 看不见「条件是一个常量返回的调用」

路径判定在 CWE-401 上换来了 **+34** 个真阳性，代价是
**+42** 个误报桶（好侧，集中在**流 08 / 11 / 17**）。
「没拿到」侧修不了它们（那一族里没有「在值的测试下才释放」的形状）
⇒ 需要的是**死臂**。那一族的好侧长这样：

```c
static int staticReturnsFalse() { return 0; }

static void goodB2G1()
{
    char * data = NULL;
    if (staticReturnsTrue()) { data = (char *)malloc(100); ... }
    if (staticReturnsFalse())
    {
        printLine("Benign, fixed string");    /* ← 这一臂永不执行 */
    }
    else
    {
        free(data);                          /* ← 释放永远执行 */
    }
}
```

★**释放其实每条路径上都执行** —— 但 CFG 不知道：
`staticReturnsFalse()` 的条件是一个**调用**，不是字面量
⇒ `CfgLiveness.liveSuccessors` 只能把**两条臂都当成活的**
⇒ 路径判定走进那条永不执行的臂 ⇒ 报出一个**不会发生的泄漏**。

★而 `staticReturnsFalse()` **就在被测文件里**，函数体是 `return 0;`
⇒ 引擎有全部材料知道这条臂是死的，只是没去读。

## 三、修法：一条路径判定 + 两个共享读取器

```java
// analyze/CfgLiveness: R386
public Set<String> reachableAvoiding(String from, Set<String> blocked)
```

> 从一个块出发、**避开**给定的那些块，还能走到哪些块。
> 普通的 `reachableFrom` 回答不了这个问题——它会**穿过**释放点。

```java
// analyze/GuardedRelease: R386
public static Set<String> unacquiredBlocks(TacFunction fn,
                                           String valueBaseName,
                                           Set<String> releaseBlocks)
```

> 「值根本没拿到」的那一侧是哪些块。
> ⇒ 分支的条件**提到了被释放的值**（比较由 `BranchComparisons.behind` 读）
> ⇒ 且**只有一侧能到达释放点** ⇒ 另一侧就是「没拿到」的一侧。
> ⇒ 两侧都能到达（或都到不了）⇒ 这个分支什么也没说 ⇒ 不报告任何一侧。

```java
// analyze/ConstantReturnValues: R386
public static Long constantReturnValue(TacFunction fn)
```

> 函数交回的常量：**可达**的 return 都交回同一个常量。
> ⇒ 不可达的 return 不算证据（翻译器在 `return` 语句后面封的那个块不可达）。
> ⇒ 这一条修掉了中间侧 42 个误报桶里的 **14 个**：流 08 的那个 helper
> 就在被测文件里 ⇒ 可折叠 ⇒ 死臂被判出来 ⇒ 误报归零。
> ⇒ 剩下的 28 个在流 11 / 17：那里的 helper 是**外部**函数
> （`testcasesupport/io.c`），解析里没有它 ⇒ 折不了 ⇒ 仍然误报（第九节遗留 9）。

```java
// checkers/memory/MemoryLeakChecker: R386
private boolean leaksOnSomePath(TacFunction fn,
                                 TacInstruction allocIns,
                                 Set<FreeSite> freeSites)
```

> 从分配点所在的块出发，**避开所有释放点**（再加上「没拿到」的那一侧
> 与**死臂**）走 CFG；走得通到出口 ⇒ 那条路径上块是活的、而且没人释放 ⇒ 报。

★判定挂在**既有分支**上：「完全没有释放」（`is never freed`）与
「释放家族不对」（CWE-404）两条**一个字都没动**。

## 四、用例：4 格 × 报告/安静两半

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R386MatrixCases.java`

| 格子 | 旧侧 | 新侧 |
| --- | --- | --- |
| `c401-r386-free-in-the-other-arm-quiet` | 0 | 0 |
| `c401-r386-free-in-the-other-arm-report` | 0 | 3 |
| `c401-r386-free-on-one-arm-quiet` | 0 | 0 |
| `c401-r386-free-on-one-arm-report` | 0 | 3 |
| `c401-r386-release-in-loop-body-quiet` | 0 | 0 |
| `c401-r386-release-in-loop-body-report` | 0 | 3 |
| `c401-r386-release-under-test-quiet` | 0 | 0 |
| `c401-r386-release-under-test-report` | 0 | 3 |

* **旧侧红在 4 格上**（4 个报告半边：新能力——释放只发生在一部分路径上
  ⇒ 另一部分路径上块丢了），安静半边两侧都绿。
* 第一格是**语料形状**（流 12：一个分支上分配、另一个分支上释放），
  安静孪生：**两条路径都释放**。
* 第二格钉**「在值的测试下才释放」**：报告孪生的释放挂在**别的**条件下
  ⇒ 另一条路径上块真的丢了；安静孪生的释放挂在**被释放的值自己**的条件下
  ⇒ 另一边是「根本没拿到」的那一侧 ⇒ 什么也没丢。
* 第三格钉**循环体**：释放在循环体里 ⇒ 循环可能一次都不跑 ⇒ 块丢了；
  安静孪生：释放是**无条件**的。
* 第四格钉**释放发生在另一条臂上**：分配在 then 臂、释放在 else 臂
  ⇒ then 臂上的块没人释放；安静孪生：then 臂也释放。

## 五、模块套件（三个侧）

三个侧跑**同一个** runner（把 `checkers.juliet` 包与两个整族扫描语料的语料跑批类排除
掉——它们不是单元测试，而且在这台机器上会把 JVM 拖到被外部终止）。

新侧：

| 模块 | 找到 | 跳过 | 成功 | 失败 |
| --- | --- | --- | --- | --- |
| fathom-dfa | 2715 | 3 | 2709 | 0 |
| fathom-main | 105 | 0 | 105 | 0 |

旧侧：

| 模块 | 找到 | 跳过 | 成功 | 失败 |
| --- | --- | --- | --- | --- |
| fathom-dfa | 2715 | 3 | 2704 | 5 |
| fathom-main | 105 | 0 | 105 | 0 |

旧侧红在：**5 个失败**（本轮的新格子 + 读它们的矩阵回归方法），
其余逐条相同。新侧 0 个失败。

**第一侧**（只有路径判定，机制 2 与机制 3 都还没有）：

| 模块 | 找到 | 跳过 | 成功 | 失败 |
| --- | --- | --- | --- | --- |
| fathom-dfa | 2715 | 3 | 2703 | 6 |

★它红在 **6 个**格子上 —— 3 个 CWE-404 的安静格（每格 2 条 finding）
＋ 1 个本轮的安静孪生（3 条 finding）
⇒ 这 6 个红正是**机制 2 与机制 3 要修的那两个形状**。

## 六、语料 A/B（真实 runner、逐桶）

旧侧 = HEAD（`b751814`）的**引擎**（本轮只改了泄漏检查器与两个 CFG 读取器，
前端没动 ⇒ 旧侧的前端就是 HEAD 的前端），新侧带本轮改动；
两侧跑**同一个 runner**、**同一组家族**、**同样的采样**。

会动的家族：

* **CWE-401**（leak 注册表）——本轮的靶子，**全桶**；
* **CWE-404**（leak 注册表）——**同一个检查器** ⇒ 原则上会动，
  跑出来是**零位移**才算干净（同样是全桶）；
* **CWE-415**（double free 注册表）、**CWE-590 / CWE-762**（free 注册表）
  ——**别的检查器** ⇒ 对照组，必须零位移。

```
  CWE-401                    1658 buckets  SAME  1596 CHANGED   62   TP +34  FP +28  FN −34  TN −28
  CWE-404                     384 buckets  SAME   384 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-415                      74 buckets  SAME    74 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-590                     207 buckets  SAME   207 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-762                     275 buckets  SAME   275 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  total                      2598 buckets  SAME  2536 CHANGED   62   TP +34  FP +28  FN −34  TN −28
  CWE-401 by flow (the flows that moved or that have a gap):
    flow 01      42 buckets  SAME    42 CHANGED    0   old silent    0  new silent    0  old FP    2  new FP    2
    flow 11      40 buckets  SAME    26 CHANGED   14   old silent    0  new silent    0  old FP    0  new FP   14
    flow 12      40 buckets  SAME     6 CHANGED   34   old silent   34  new silent    0  old FP    0  new FP    0
    flow 17      40 buckets  SAME    26 CHANGED   14   old silent    0  new silent    0  old FP    0  new FP   14
    flow 43      20 buckets  SAME    20 CHANGED    0   old silent    0  new silent    0  old FP   20  new FP   20
    flow 45      34 buckets  SAME    34 CHANGED    0   old silent    0  new silent    0  old FP   14  new FP   14
    flow 52      34 buckets  SAME    34 CHANGED    0   old silent    0  new silent    0  old FP   14  new FP   14
    flow 53      34 buckets  SAME    34 CHANGED    0   old silent    0  new silent    0  old FP   14  new FP   14
    flow 54      34 buckets  SAME    34 CHANGED    0   old silent    0  new silent    0  old FP   14  new FP   14
    flow 62      20 buckets  SAME    20 CHANGED    0   old silent    0  new silent    0  old FP   20  new FP   20
    flow 63      34 buckets  SAME    34 CHANGED    0   old silent    0  new silent    0  old FP   14  new FP   14
    flow 64      34 buckets  SAME    34 CHANGED    0   old silent    0  new silent    0  old FP   14  new FP   14
    flow 66      34 buckets  SAME    34 CHANGED    0   old silent    0  new silent    0  old FP   14  new FP   14
    flow 67      34 buckets  SAME    34 CHANGED    0   old silent    0  new silent    0  old FP   14  new FP   14
    flow 68      34 buckets  SAME    34 CHANGED    0   old silent    0  new silent    0  old FP   14  new FP   14
    flow 72      34 buckets  SAME    34 CHANGED    0   old silent    0  new silent    0  old FP   34  new FP   34
    flow 73      34 buckets  SAME    34 CHANGED    0   old silent    0  new silent    0  old FP   34  new FP   34
    flow 74      34 buckets  SAME    34 CHANGED    0   old silent    0  new silent    0  old FP   34  new FP   34
    flow 81      34 buckets  SAME    34 CHANGED    0   old silent   34  new silent   34  old FP    0  new FP    0
    flow 82      34 buckets  SAME    34 CHANGED    0   old silent   34  new silent   34  old FP    0  new FP    0
    flow 83      20 buckets  SAME    20 CHANGED    0   old silent    0  new silent    0  old FP   20  new FP   20
    flow 84      20 buckets  SAME    20 CHANGED    0   old silent    0  new silent    0  old FP   20  new FP   20
```

| **家族** | 采样 | 桶数 | SAME | CHANGED | ΔTP | ΔFP | ΔFN | ΔTN |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **CWE-401** | all buckets | 1658 | 1596 | 62 | +34 | +28 | −34 | −28 |
| **CWE-404** | all buckets | 384 | 384 | 0 | 0 | 0 | 0 | 0 |
| CWE-415 | stride 13 | 74 | 74 | 0 | 0 | 0 | 0 | 0 |
| CWE-590 | stride 13 | 207 | 207 | 0 | 0 | 0 | 0 | 0 |
| CWE-762 | stride 13 | 275 | 275 | 0 | 0 | 0 | 0 | 0 |
| **合计** | — | **2598** | **2536** | **62** | +34 | +28 | −34 | −28 |

**CWE-401 按流号**（本轮的机制级数字）：

| 流号 | 桶数 | SAME | CHANGED | 旧侧静默 | 新侧静默 | 旧侧误报桶 | 新侧误报桶 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 01 | 42 | 42 | 0 | 0 | 0 | 2 | 2 |
| 02 | 40 | 40 | 0 | 0 | 0 | 0 | 0 |
| 03 | 40 | 40 | 0 | 0 | 0 | 0 | 0 |
| 04 | 40 | 40 | 0 | 0 | 0 | 0 | 0 |
| 05 | 40 | 40 | 0 | 0 | 0 | 0 | 0 |
| 06 | 40 | 40 | 0 | 0 | 0 | 0 | 0 |
| 07 | 40 | 40 | 0 | 0 | 0 | 0 | 0 |
| 08 | 40 | 40 | 0 | 0 | 0 | 0 | 0 |
| 09 | 40 | 40 | 0 | 0 | 0 | 0 | 0 |
| 10 | 40 | 40 | 0 | 0 | 0 | 0 | 0 |
| 11 | 40 | 26 | 14 | 0 | 0 | 0 | 14 |
| 12 | 40 | 6 | 34 | 34 | 0 | 0 | 0 |
| 13 | 40 | 40 | 0 | 0 | 0 | 0 | 0 |
| 14 | 40 | 40 | 0 | 0 | 0 | 0 | 0 |
| 15 | 40 | 40 | 0 | 0 | 0 | 0 | 0 |
| 16 | 40 | 40 | 0 | 0 | 0 | 0 | 0 |
| 17 | 40 | 26 | 14 | 0 | 0 | 0 | 14 |
| 18 | 40 | 40 | 0 | 0 | 0 | 0 | 0 |
| 21 | 34 | 34 | 0 | 0 | 0 | 0 | 0 |
| 22 | 34 | 34 | 0 | 0 | 0 | 0 | 0 |
| 31 | 34 | 34 | 0 | 0 | 0 | 0 | 0 |
| 32 | 34 | 34 | 0 | 0 | 0 | 0 | 0 |
| 33 | 34 | 34 | 0 | 0 | 0 | 0 | 0 |
| 34 | 34 | 34 | 0 | 0 | 0 | 0 | 0 |
| 41 | 34 | 34 | 0 | 0 | 0 | 0 | 0 |
| 42 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 43 | 20 | 20 | 0 | 0 | 0 | 20 | 20 |
| 44 | 34 | 34 | 0 | 0 | 0 | 0 | 0 |
| 45 | 34 | 34 | 0 | 0 | 0 | 14 | 14 |
| 51 | 34 | 34 | 0 | 0 | 0 | 0 | 0 |
| 52 | 34 | 34 | 0 | 0 | 0 | 14 | 14 |
| 53 | 34 | 34 | 0 | 0 | 0 | 14 | 14 |
| 54 | 34 | 34 | 0 | 0 | 0 | 14 | 14 |
| 61 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 62 | 20 | 20 | 0 | 0 | 0 | 20 | 20 |
| 63 | 34 | 34 | 0 | 0 | 0 | 14 | 14 |
| 64 | 34 | 34 | 0 | 0 | 0 | 14 | 14 |
| 65 | 34 | 34 | 0 | 0 | 0 | 0 | 0 |
| 66 | 34 | 34 | 0 | 0 | 0 | 14 | 14 |
| 67 | 34 | 34 | 0 | 0 | 0 | 14 | 14 |
| 68 | 34 | 34 | 0 | 0 | 0 | 14 | 14 |
| 72 | 34 | 34 | 0 | 0 | 0 | 34 | 34 |
| 73 | 34 | 34 | 0 | 0 | 0 | 34 | 34 |
| 74 | 34 | 34 | 0 | 0 | 0 | 34 | 34 |
| 81 | 34 | 34 | 0 | 34 | 34 | 0 | 0 |
| 82 | 34 | 34 | 0 | 34 | 34 | 0 | 0 |
| 83 | 20 | 20 | 0 | 0 | 0 | 20 | 20 |
| 84 | 20 | 20 | 0 | 0 | 0 | 20 | 20 |

### 六·一、三个机制分开数（多跑两侧）

本轮加了三样东西：

| 机制 | 是什么 | 哪一侧有 |
| --- | --- | --- |
| 1 | **路径判定**：从分配点出发、避开释放点走 CFG | 第一侧 |
| 2 | **「没拿到」侧**：释放只挂在被释放的值自己的测试下 ⇒ 另一侧什么也没丢 | 中间侧 |
| 3 | **死臂**：条件是「交回常量的调用」的臂不会执行 | 最终侧 |

只看旧侧与新侧 ⇒ 三者混在一起 ⇒ 看不出**每一个**机制各做了什么。

⇒ 所以多跑了**两侧**：

* **第一侧** ＝ 最终侧的全部代码，少了机制 2 与机制 3；
* **中间侧** ＝ 最终侧的全部代码，只少机制 3
  （少的那一行是 `blocking.addAll(deadArms(fn));`）。

四侧（旧侧、第一侧、中间侧、最终侧）的 class 摘要**互不相同**
（脚本会核对，有两个相同就直接拒绝继续）。

两个家族、全桶、同一个 runner：

| 侧 | 桶数 | TP | FP | FN | TN |
| --- | --- | --- | --- | --- | --- |
| **CWE-401** | 1658 | 2398 | 750 | 306 | 1954 |
| 第一侧（只有路径判定） | 1658 | 2432 | 792 | 272 | 1912 |
| 中间侧（+「没拿到」侧） | 1658 | 2432 | 792 | 272 | 1912 |
| 最终侧（+死臂） | 1658 | 2432 | 778 | 272 | 1926 |
| 第一侧 − 旧侧 | — | +34 | +42 | −34 | −42 |
| 中间侧 − 旧侧 | — | +34 | +42 | −34 | −42 |
| 最终侧 − 旧侧 | — | +34 | +28 | −34 | −28 |
| **CWE-404** | 384 | 564 | 132 | 60 | 492 |
| 第一侧（只有路径判定） | 384 | 564 | 140 | 60 | 484 |
| 中间侧（+「没拿到」侧） | 384 | 564 | 132 | 60 | 492 |
| 最终侧（+死臂） | 384 | 564 | 132 | 60 | 492 |
| 第一侧 − 旧侧 | — | 0 | +8 | 0 | −8 |
| 中间侧 − 旧侧 | — | 0 | 0 | 0 | 0 |
| 最终侧 − 旧侧 | — | 0 | 0 | 0 | 0 |

★读法（**把机制分开数**，不要只看最终的两侧）：

* **机制 1 单独的贡献**（第一侧 − 旧侧）：
  CWE-401 ΔTP **+34**（流 12 的 34 个桶从静默变成报出），
  代价是 CWE-401 ΔFP **+42**、CWE-404 ΔFP **+8**。
* **机制 2 单独的贡献**（中间侧 − 第一侧）：
  CWE-404 ΔFP **+8 → 0**（逐桶相同），
  CWE-401 **零位移**（那一族里没有「在值的测试下才释放」的形状）。
* **机制 3 单独的贡献**（最终侧 − 中间侧）：
  CWE-401 ΔTP **0**（一个真阳性都没丢）、ΔFP **−14**；
  CWE-404 零位移。
* 这 14 个桶**全部在流 08** —— 那一族的 helper 就写在被测文件里
  ⇒ 引擎有全部材料 ⇒ 死臂判得出来。
* 剩下的 **28** 个误报桶在**流 11 / 17** —— 那一族的 helper 是
  **外部**函数（`testcasesupport/io.c`），被测文件的解析里没有它
  ⇒ 折不了 ⇒ 死臂救不了（第九节遗留 9）。
* ★**最终侧在 CWE-404 上与旧侧逐桶相同** ⇒ 同一个检查器的另一个家族
  没有被这一轮带偏。

CWE-401 逐流（四个侧）：

```
| 流号 | 桶数 | 第一侧 CHANGED | 中间侧 CHANGED | 最终侧 CHANGED | 旧侧误报桶 | 第一侧误报桶 | 中间侧误报桶 | 最终侧误报桶 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 01 | 42 | 0 | 0 | 0 | 2 | 2 | 2 | 2 |
| 02 | 40 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 03 | 40 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 04 | 40 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 05 | 40 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 06 | 40 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 07 | 40 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 08 | 40 | 14 | 14 | 0 | 0 | 14 | 14 | 0 |
| 09 | 40 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 10 | 40 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 11 | 40 | 14 | 14 | 14 | 0 | 14 | 14 | 14 |
| 12 | 40 | 34 | 34 | 34 | 0 | 0 | 0 | 0 |
| 13 | 40 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 14 | 40 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 15 | 40 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 16 | 40 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 17 | 40 | 14 | 14 | 14 | 0 | 14 | 14 | 14 |
| 18 | 40 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 21 | 34 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 22 | 34 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 31 | 34 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 32 | 34 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 33 | 34 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 34 | 34 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 41 | 34 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 42 | 20 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 43 | 20 | 0 | 0 | 0 | 20 | 20 | 20 | 20 |
| 44 | 34 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 45 | 34 | 0 | 0 | 0 | 14 | 14 | 14 | 14 |
| 51 | 34 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 52 | 34 | 0 | 0 | 0 | 14 | 14 | 14 | 14 |
| 53 | 34 | 0 | 0 | 0 | 14 | 14 | 14 | 14 |
| 54 | 34 | 0 | 0 | 0 | 14 | 14 | 14 | 14 |
| 61 | 20 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 62 | 20 | 0 | 0 | 0 | 20 | 20 | 20 | 20 |
| 63 | 34 | 0 | 0 | 0 | 14 | 14 | 14 | 14 |
| 64 | 34 | 0 | 0 | 0 | 14 | 14 | 14 | 14 |
| 65 | 34 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 66 | 34 | 0 | 0 | 0 | 14 | 14 | 14 | 14 |
| 67 | 34 | 0 | 0 | 0 | 14 | 14 | 14 | 14 |
| 68 | 34 | 0 | 0 | 0 | 14 | 14 | 14 | 14 |
| 72 | 34 | 0 | 0 | 0 | 34 | 34 | 34 | 34 |
| 73 | 34 | 0 | 0 | 0 | 34 | 34 | 34 | 34 |
| 74 | 34 | 0 | 0 | 0 | 34 | 34 | 34 | 34 |
| 81 | 34 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 82 | 34 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 83 | 20 | 0 | 0 | 0 | 20 | 20 | 20 | 20 |
| 84 | 20 | 0 | 0 | 0 | 20 | 20 | 20 | 20 |
```

**第一侧的 mini-case 套件**（同一棵测试树）：**6 红** ——
3 个 CWE-404 安静格（每格 2 条 finding）＋ 1 个本轮的安静孪生
（`c401-r386-release-under-test-quiet`，3 条 finding）；
这 6 个红全部由机制 2 与机制 3 修掉（最终侧 0 红）。

## 七、桶级真值（引擎层，不是 runner 层）

runner 的数字是**文件 × 规则**配对（桶级归属：一条落在坏侧函数上的 finding 把整个桶
的文件都算成真阳性）。桶探针（`MemoryLeakBucketProbe`，leak 注册表）
重放流 12 的桶，按**函数名**给每一条 finding 归类：

| | 旧侧 | 新侧 |
| --- | --- | --- |
| 桶数 | 40 | 40 |
| **静默**的桶 | **34** | **0** |
| 有坏侧 finding 的桶 | 6 | 26 |
| 有好侧 finding 的桶 | 0 | 0 |
| 落在**坏侧**函数上的 finding | 6 | 66 |
| 落在**好侧**函数上的 finding | 0 | 0 |
| 每桶 finding 数直方图 | `{0=34, 1=6}` | `{0=14, 1=6, 3=20}` |

**两条读法都要读**（R374 的遗留：探针的 qualified 路径不回退短名）：

| 读法 | 旧侧 坏/好 | 新侧 坏/好 |
| --- | --- | --- |
| OLD rule（普通名） | 6 / 0 | 95 / 0 |
| NEW rule（qualified 名） | 6 / 0 | 66 / 0 |

⇒ 引擎层：**落在好侧函数上的 finding 必须一条不多**。

## 八、闸门

```
suite: tests=1240 failures=0 errors=0 skipped=0
  cases                    1206
  as-expected              1173
  known-gaps               26
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

## 九、遗留

1. **路径判定是块粒度的**：同一个块内的**先后次序**看不见
   ⇒ 同一块里「先释放后重新分配」的形状这一轮仍判不出来。
2. **CFG 读不出来时不新增报告**：`CfgLiveness.cfgClosed()` 为 false 的函数
   沿用旧判定 ⇒ 那里的路径泄漏仍然静默。
3. **死臂是块粒度的**：被判定为死的臂整个块都不走
   ⇒ 那块若还有别的入口，引擎会保守地不看它（漏报而不是误报）。
4. **跨函数的释放没有路径判定**：被调方释放、调用方不释放这一族
   （R385 的机制）走的是另一条代码路径（`xprocLeaksByFunction`），
   本轮没有给它加路径判定。
5. **CWE-401 还有别的静默流**：流 81 与流 82（各 34 桶，块交给了**虚方法**）
   仍沉默 ⇒ 要的是**虚调用**的解析，是另一处机制。
6. **跨函数的常量返回没有接进常量传播**：本轮新增的
   `analyze/ConstantReturnValues` 只被路径判定用；
   `CrossFunctionConstantPropagation` 的返回值合并仍然把**不可达**的
   return 算进去 ⇒ 它的调用点视图里 `staticReturnsFalse()` 的结果
   仍然不是常量。
7. `fathom-style` 模块里另有一份 `MemoryLeakChecker`，本轮没有同步。
8. **别名类仍按基名建**（R385 的遗留）：`data_1` 与 `data_2` 仍共用一个名字。
9. **残余的 28 个误报桶在流 11 / 17**：好侧的释放挂在
   `if (globalReturnsFalse())` 下面，而 `globalReturnsFalse()` 是
   **外部**函数 —— 语料把它定义在 `testcasesupport/io.c` 里，注释明写
   「The two functions always return 1 or 0, so a tool should be able to
   identify that uses of these functions will always return these values」
   ⇒ **被测文件的解析里没有它** ⇒ 引擎折不了这个分支
   ⇒ 报出一个**不会发生**的泄漏。
   ★这一族与流 12 的**真阳性在结构上不可区分**（两者都是「释放挂在
   一个未知的调用条件下」）⇒ 只有语料的事实能区分它们。
   ⇒ 修法是**语料 harness 改动**（把那个 helper 的事实交给引擎），
   按「runner 改动要单独测」的纪律**另开一轮**。
10. **死臂只认「被调方交回的常量」**：一个条件是**参数**、
    一个条件是**全局变量**、一个条件是**比较两个未知值**的分支，
    这一轮都判不出死活 ⇒ 那些形状上「释放只发生在一部分路径上」
    的泄漏仍然会被路径判定报出来（保守方向：宁可多报）。
