# R385：泄漏从被调方回到调用方

> 本轮的结论：**一次分配可以不走返回值，走一个函数边界**。
> ⇒ 分配点在**被调方**，块却属于**调用方**；
> ⇒ 调用方拿着这个块却什么都不做 ⇒ 泄漏属于调用方；
> ⇒ 而引擎在这条链上**两个方向都错**：坏侧整族沉默，好侧的「栈分配」被当成堆分配。

## 一、缺口：CWE-401 的两个「返回」流号整族沉默（40 桶）

语料自己给这两族起了名字，而它们是**同一个形状的两种变体**：

* **流 42**「Data flow: data returned from one function to another in the
  **same source file**」；
* **流 61**「Data flow: data returned from one function to another in
  **different source files**」。

★**两族当时都是「一个桶都不报」**：坏侧全沉默（漏报）⇒ **40 个桶全漏**。

```c
/* 被调方：分配，然后交回去 */
int * badSource(int * data)
{
    data = (int *)malloc(100*sizeof(int));      /* ★分配点在这里 */
    if (data == NULL) {exit(-1);}
    data[0] = 5;
    printIntLine(data[0]);
    return data;
}

/* 调用方：接住，然后什么也不做 */
void bad()
{
    int * data;
    data = NULL;
    data = badSource(data);
    /* POTENTIAL FLAW: No deallocation */
    ;
}
```

（流 42 的被调方与调用方在**同一个文件**里；流 61 的被调方在**另一个文件**里。）

好侧两个孪生：`goodG2B` 用**栈**分配（`ALLOCA`），`goodB2G` 在调用方**释放**。

★**这一族当时是「20 个桶一个都不报」**：坏侧全沉默（漏报）。

## 二、机制：两个事实，一个在「逃逸」上，一个在「分配」上

实测的 TAC（R385 的探针，语料真实文件）：

```
function CWE401_Memory_Leak__int_malloc_61_bad
    entry: Cast  : cast_0 = (int*) 0
    entry: Assign: data_1 = cast_0                 ← 传进去的那个变量
    entry: Call  : call_0 = CWE401_..._61b_badSource_0(data_1)
    entry: Assign: data_2 = call_0                 ← 接回来的那个变量
    entry: Return: return

function CWE401_Memory_Leak__int_malloc_61b_badSource
    entry: Call  : call_0 = malloc_0(400)           ← 分配点
    entry: Cast  : cast_0 = (int*) call_0
    entry: Assign: data_1 = cast_0
    entry: Return: return data_1
```

### 事实 A：一次调用之前发生的事，不是这个块的「逃逸」

泄漏机制问的是「调用方把这个块**交给别人**了吗」——答「是」就不是泄漏。
它把**整个函数体**扫一遍，看有没有一次调用**持有**了这个块的别名。

★**而调用方的两个版本共用一个基名**：`data_1`（传进去的 NULL）与
`data_2`（接回来的块）在别名表里是**同一个名字**「data」
⇒ 那次调用 `badSource_0(data_1)` 的**实参**落在别名集里
⇒ 「这个块被交给了一次调用」⇒ 判成**逃逸** ⇒ **不报泄漏**。

⇒ 探针直接问机制，问出来的收据是：`use=ESCAPED var=data_2`
⇒ 而真实情况是：**这个块是在那次调用之后才存在的**。

⇒ 修法：**逃逸的扫描从「块进入调用方的那条指令」之后开始**。
一个值不可能从**它还不存在的时候**逃出去。

### 事实 B：「这次调用是需要释放的分配吗」只问了半句

检查器问分配的时候问的是**两句**：

```java
isAllocCall(c, alloc) && !isNoFreeNeededCall(c, noFreeNeeded)
```

而「被调方交回来的块」的摘要**只问了前一半** ⇒ 一个**栈**分配
（`ALLOCA` 属于 `no-free-needed` 家族）被当成**堆**块
⇒ 好侧的 `goodG2B`（栈分配）被报成泄漏。

★这是**修好事实 A 之后才露出来的**旧误报（原来它被事实 A 的误判盖住了）。

⇒ 修法：**这个判断只留一个读取器**（`MemoryLeakChecker.isAllocNeedingFree`），
三个调用点（本地泄漏检查、状态标注、返回摘要）都问它。

## 三、修法：一处顺序 + 一个共享读取器

```java
// AllocReturnSummary: R385
private Receipt storedIn(TacFunction caller, TacOperand.TacVar dst,
                         Set<String> globals, TacInstruction entry) {
    ...
    // R385: the block enters the caller at `entry`, so only what
    // happens AFTER that instruction can be an escape of it.
    boolean entered = entry == null;
    ...
}
```

```java
// MemoryLeakChecker: R385
static boolean isAllocNeedingFree(TacInstruction.Call c,
                                  Set<String> alloc,
                                  Set<String> noFreeNeeded) {
    return isAllocCall(c, alloc) && !isNoFreeNeededCall(c, noFreeNeeded);
}
```

## 四、用例：4 格 × 报告/安静两半

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R385MatrixCases.java`

| 格子 | 旧侧 | 新侧 |
| --- | --- | --- |
| `c401-r385-returned-block-cross-file-quiet` | 0 | 0 |
| `c401-r385-returned-block-cross-file-report` | 0 | 1 |
| `c401-r385-returned-block-quiet` | 0 | 0 |
| `c401-r385-returned-block-report` | 0 | 1 |
| `c401-r385-returned-block-two-callers-quiet` | 0 | 0 |
| `c401-r385-returned-block-two-callers-report` | 0 | 1 |
| `c401-r385-returned-stack-block-quiet` | 0 | 0 |
| `c401-r385-returned-stack-block-report` | 0 | 1 |

* **旧侧红在 4 格上**（4 个报告半边：新能力——被调方交回来的块，调用方不释放
  ⇒ 泄漏属于调用方），安静半边两侧都绿。
* 第一格是**语料形状**（流 61：分配在被调方、返回给调用方、调用方不释放），
  安静孪生：调用方**释放**它。
* 第二格钉**栈分配**：被调方交回来的是**栈**块 ⇒ 栈块在栈帧返回时就回收了
  ⇒ 不是调用方能弄丢的东西 ⇒ 安静；报告孪生：被调方交回来的是**堆**块。
* 第三格钉**跨文件**：被调方在**另一个翻译单元**里（流 61 的原话是
  "different source files"）⇒ 安静孪生：调用方释放它。
* 第四格钉**域敏感**：一个被调方、两个调用方，一个不释放、一个释放
  ⇒ 发现必须落在**不释放的那一个**上；安静孪生：两个都释放。

## 五、模块套件（两侧）

两侧跑**同一个** runner（把 `checkers.juliet` 包与两个整族扫描语料的语料跑批类排除
掉——它们不是单元测试，而且在这台机器上会把 JVM 拖到被外部终止）。

新侧：

| 模块 | 找到 | 跳过 | 成功 | 失败 |
| --- | --- | --- | --- | --- |
| fathom-dfa | 2706 | 3 | 2700 | 0 |
| fathom-main | 105 | 0 | 105 | 0 |

旧侧：

| 模块 | 找到 | 跳过 | 成功 | 失败 |
| --- | --- | --- | --- | --- |
| fathom-dfa | 2706 | 3 | 2695 | 5 |
| fathom-main | 105 | 0 | 105 | 0 |

旧侧红在：**5 个失败**（本轮的新格子 + 读它们的矩阵回归方法），
其余逐条相同。新侧 0 个失败。

## 六、语料 A/B（真实 runner、逐桶）

旧侧 = HEAD（`c4af651`）的**引擎**（本轮只改了泄漏检查器与它的返回摘要，
前端没动 ⇒ 旧侧的前端就是 HEAD 的前端），新侧带本轮改动；
两侧跑**同一个 runner**、**同一组家族**、**同样的采样**。

会动的家族：

* **CWE-401**（leak 注册表）——本轮的靶子，**全桶**（1658 桶）；
* **CWE-404**（leak 注册表）——**同一个检查器** ⇒ 原则上会动，
  跑出来是**零位移**才算干净（同样是全桶，384 桶）；
* **CWE-415**（double free 注册表）、**CWE-590 / CWE-762**（free 注册表）
  ——**别的检查器** ⇒ 对照组，必须零位移。

```
  CWE-401                    1658 buckets  SAME  1618 CHANGED   40   TP +60  FP 0  FN −60  TN 0
  CWE-404                     384 buckets  SAME   384 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-415                      74 buckets  SAME    74 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-590                     207 buckets  SAME   207 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-762                     275 buckets  SAME   275 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  total                      2598 buckets  SAME  2558 CHANGED   40   TP +60  FP 0  FN −60  TN 0
  CWE-401 by flow (the flows that moved or that have a gap):
    flow 01      42 buckets  SAME    42 CHANGED    0   old silent    0  new silent    0  old FP    2  new FP    2
    flow 12      40 buckets  SAME    40 CHANGED    0   old silent   34  new silent   34  old FP    0  new FP    0
    flow 42      20 buckets  SAME     0 CHANGED   20   old silent   20  new silent    0  old FP    0  new FP    0
    flow 43      20 buckets  SAME    20 CHANGED    0   old silent    0  new silent    0  old FP   20  new FP   20
    flow 45      34 buckets  SAME    34 CHANGED    0   old silent    0  new silent    0  old FP   14  new FP   14
    flow 52      34 buckets  SAME    34 CHANGED    0   old silent    0  new silent    0  old FP   14  new FP   14
    flow 53      34 buckets  SAME    34 CHANGED    0   old silent    0  new silent    0  old FP   14  new FP   14
    flow 54      34 buckets  SAME    34 CHANGED    0   old silent    0  new silent    0  old FP   14  new FP   14
    flow 61      20 buckets  SAME     0 CHANGED   20   old silent   20  new silent    0  old FP    0  new FP    0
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

| **CWE-401** | all buckets | 1658 | 1618 | 40 | +60 | 0 | −60 | 0 |
| **CWE-404** | all buckets | 384 | 384 | 0 | 0 | 0 | 0 | 0 |
| CWE-415 | stride 13 | 74 | 74 | 0 | 0 | 0 | 0 | 0 |
| CWE-590 | stride 13 | 207 | 207 | 0 | 0 | 0 | 0 | 0 |
| CWE-762 | stride 13 | 275 | 275 | 0 | 0 | 0 | 0 | 0 |
| **合计** | — | **2598** | **2558** | **40** | +60 | 0 | −60 | 0 |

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
| 11 | 40 | 40 | 0 | 0 | 0 | 0 | 0 |
| 12 | 40 | 40 | 0 | 34 | 34 | 0 | 0 |
| 13 | 40 | 40 | 0 | 0 | 0 | 0 | 0 |
| 14 | 40 | 40 | 0 | 0 | 0 | 0 | 0 |
| 15 | 40 | 40 | 0 | 0 | 0 | 0 | 0 |
| 16 | 40 | 40 | 0 | 0 | 0 | 0 | 0 |
| 17 | 40 | 40 | 0 | 0 | 0 | 0 | 0 |
| 18 | 40 | 40 | 0 | 0 | 0 | 0 | 0 |
| 21 | 34 | 34 | 0 | 0 | 0 | 0 | 0 |
| 22 | 34 | 34 | 0 | 0 | 0 | 0 | 0 |
| 31 | 34 | 34 | 0 | 0 | 0 | 0 | 0 |
| 32 | 34 | 34 | 0 | 0 | 0 | 0 | 0 |
| 33 | 34 | 34 | 0 | 0 | 0 | 0 | 0 |
| 34 | 34 | 34 | 0 | 0 | 0 | 0 | 0 |
| 41 | 34 | 34 | 0 | 0 | 0 | 0 | 0 |
| 42 | 20 | 0 | 20 | 20 | 0 | 0 | 0 |
| 43 | 20 | 20 | 0 | 0 | 0 | 20 | 20 |
| 44 | 34 | 34 | 0 | 0 | 0 | 0 | 0 |
| 45 | 34 | 34 | 0 | 0 | 0 | 14 | 14 |
| 51 | 34 | 34 | 0 | 0 | 0 | 0 | 0 |
| 52 | 34 | 34 | 0 | 0 | 0 | 14 | 14 |
| 53 | 34 | 34 | 0 | 0 | 0 | 14 | 14 |
| 54 | 34 | 34 | 0 | 0 | 0 | 14 | 14 |
| 61 | 20 | 0 | 20 | 20 | 0 | 0 | 0 |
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

## 七、桶级真值（引擎层，不是 runner 层）

runner 的数字是**文件 × 规则**配对（桶级归属：一条落在坏侧函数上的 finding 把整个桶
的文件都算成真阳性）。桶探针（`MemoryLeakBucketProbe`，R385 新增，leak 注册表）
重放流 42 与流 61 的桶，按**函数名**给每一条 finding 归类：

| | 旧侧 | 新侧 |
| --- | --- | --- |
| 桶数 | 40 | 40 |
| **静默**的桶 | **40** | **0** |
| 有坏侧 finding 的桶 | 0 | 40 |
| 有好侧 finding 的桶 | 0 | 0 |
| 落在**坏侧**函数上的 finding | 0 | 40 |
| 落在**好侧**函数上的 finding | 0 | 0 |
| 每桶 finding 数直方图 | `{0=40}` | `{1=40}` |

**两条读法都要读**（R374 的遗留：探针的 qualified 路径不回退短名）：

| 读法 | 旧侧 坏/好 | 新侧 坏/好 |
| --- | --- | --- |
| OLD rule（普通名） | 0 / 0 | 40 / 0 |
| NEW rule（qualified 名） | 0 / 0 | 40 / 0 |

⇒ 引擎层：**落在好侧函数上的 finding 必须一条不多**。

★**这一族两条读法一致**（40 / 0 与 40 / 0）：这一族用**普通 C 写法**声明函数
⇒ qualified 名里也带着边标记 ⇒ 两种读法判的是同一件事。
（**命名空间族**不是这样：命名空间**不带 `_bad` / `_good` 标记**
⇒ qualified 读法分不出边 ⇒ 那种族只能靠普通名读法。）

## 八、闸门

```
suite: tests=1232 failures=0 errors=0 skipped=0
  cases                    1198
  as-expected              1165
  known-gaps               26
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

## 九、遗留

1. **别名类仍按基名建**：`data_1` 与 `data_2` 仍共用一个名字，
   本轮靠**顺序**（逃逸只能发生在块进入之后）挡住了误判，
   但「别名」这个概念本身仍是粗的——一个被覆盖的块仍可能被认成
   另一个块。
2. **「栈分配」在摘要里是「没有家族」**：一个被调方交回来的栈块
   现在被正确地不当作泄漏，但摘要给它的答案是「没有家族」，
   而不是「栈」——要问得更细，得让摘要也带上存储期。
3. **`MemoryLeakNarrowChecker` 是另一个检查器**：它没有用返回摘要，
   本轮没有同步它。
4. **CWE-401 还有别的静默流**：流 12（34 桶，路径上分配、另一条路径上释放）、
   流 81 与流 82（各 34 桶，块交给了**虚方法**）仍沉默
   ⇒ 它们要的是**路径敏感**的泄漏判定与**虚调用**的解析，是另外两处机制。
5. `fathom-style` 模块里另有一份 `MemoryLeakChecker`，本轮没有同步。
6. **文件作用域变量的地址**（`&globalVar`）与**形参的地址**（`&param`）仍读不出存储期。
