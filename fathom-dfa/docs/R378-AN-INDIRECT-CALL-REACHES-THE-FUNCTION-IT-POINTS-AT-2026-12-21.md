# R378：间接调用到达它指针指向的那个函数

> 本轮的结论：**一个间接调用给的是「一个变量」，不是一个被调方**。
> 调用图于是给它一个**幽灵 id**（`("indirect", varName)`）⇒ 释放摘要**没有被调方可读**
> ⇒ 整族沉默。
> ★目标**就在 IR 里**：函数指针的槽里放的是**被调函数的字面量名**
> ⇒ 共享读取器 `CalleeTargets`（R294 给泄漏检查器用的那个）**已经会解它** ⇒ 直接复用。

## 一、缺口：函数指针形状整族沉默

语料自己给这一族起了名字：**流 44**「data passed as an argument to a function in the same
source file called via a function pointer」与**流 65**（跨文件）：

```c
/* 流 44 */
static void badSink(char * data)
{
    free(data);          // 释放在被调方里面
}

void bad()
{
    char * data;
    void (*funcPtr) (char *) = badSink;   // 指针里放的是**名字**
    data = (char *)malloc(100*sizeof(char));
    free(data);                              // 第一次释放
    funcPtr(data);                           // 第二次释放
}
```

好侧两个孪生各只释放一次（goodG2B：被调方**不**释放；goodB2G：调用方**不**释放）⇒ 不该报。

## 二、机制：调用图给的是幽灵 id

**IR 里看到的**（R378 的探针实测）：

```
function bad
    Assign : funcPtr_0 = "badSink"     ← 名字是**字符串常量**
    ...
    Call : call_2 = funcPtr_0(data_2)  ← 间接调用：被调方操作数是**变量**
```

调用图对**间接调用**的处理是：被调方是变量 ⇒ 给它一个 id `("indirect", varName)`；
只有当**有一个真函数叫这个名字**时才当成直接调用（这里是 `funcPtr` ⇒ 没有）
⇒ 幽灵 id ⇒ **store 里没有这个函数** ⇒ 释放摘要读不到被调方 ⇒ 链断在那里。

⇒ 这正是 AGENTS.md 那条老教训：「**一个间接调用对每个没有先解析指针的跨函数视图都是不可见的**」。

## 三、修法：复用共享读取器解析指针

**不新造第二套解析**（AGENTS.md：「写解析之前，先在别的检查器里找一份，共享它」）：

```java
// R378: an indirect call names a VARIABLE, so the call graph
// gives it a phantom id and there is no callee to read.  The
// target is in the IR: the pointer holds the function's name,
// and the shared reader resolves it.
for (String name : CalleeTargets.resolveCalleeNames(call, fn)) {
    TacFunction target = programByName.get(name);
    ...
}
```

* 解析器：`analyze/CalleeTargets.resolveCalleeNames`（R294 已把它从泄漏检查器提上来，
  就是为了「调用通过函数指针时，**每一个**没有先解析指针的跨函数视图都看不见它」）。
* 名字 → 函数：检查器新增一份**按叶子名**的索引（`programByName` / `programIdsByName`），
  来自 `ProgramFunctions.all(store)`（store 的 id 带源文件 ⇒ 两个 TU 的同名函数分得开）。
* **名字不唯一就不解析** ⇒ 那一格保持沉默（少报优于误报）。
* 递归时用的是**解析出来的那个 id**（不是幽灵 id）⇒ 链（R375 的闭包）照样走得通。

## 四、用例：3 格 × 报告/安静两半

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R378MatrixCases.java`

| 格子 | 旧侧 | 新侧 |
| --- | --- | --- |
| `c415-r378-function-pointer-chain-quiet` | 0 | 0 |
| `c415-r378-function-pointer-chain-report` | 0 | 1 |
| `c415-r378-function-pointer-cross-file-quiet` | 0 | 0 |
| `c415-r378-function-pointer-cross-file-report` | 0 | 1 |
| `c415-r378-function-pointer-quiet` | 0 | 0 |
| `c415-r378-function-pointer-report` | 0 | 1 |

* **旧侧恰好红在 3 个报告半边上**（旧侧套件 4 个失败 = 3 个报告格 + 1 个矩阵回归方法），
  新侧 6 个半边全绿 ⇒ 用例精确钉住了新能力。
* 报告半边的 finding 落在**调用方**（`r378_caller`）上，规则名是 `FreeSink reached Freed`
  ⇒ 释放的**归属**没有漂到被调方那边。
* 第一格的安静半边是**孪生**：同一段代码，指针指向一个**不释放**的 sink ⇒ 整个块只释放一次。
* 第二格钉的是**跨 TU**：指针里放的是**外部名字** ⇒ 目标要在**整个程序**里找。
* 第三格钉的是**链**：指针到达的是**一个把实参往下传**的中间函数 ⇒ 释放在链上更深处
  ⇒ 摘要要**穿过那一跳**（R375 的闭包）才够。

## 五、模块套件（两侧）

两侧跑**同一个** runner（把 `checkers.juliet` 包与两个整族扫描语料的语料跑批类排除
掉——它们不是单元测试，而且在这台机器上会把 JVM 拖到被外部终止）。

新侧：

| 模块 | 找到 | 跳过 | 成功 | 失败 |
| --- | --- | --- | --- | --- |
| fathom-dfa | 2641 | 3 | 2635 | 0 |
| fathom-main | 105 | 0 | 105 | 0 |

旧侧：

| 模块 | 找到 | 跳过 | 成功 | 失败 |
| --- | --- | --- | --- | --- |
| fathom-dfa | 2641 | 3 | 2631 | 4 |
| fathom-main | 105 | 0 | 105 | 0 |

旧侧恰好红在本轮新格上，其余逐条相同。

## 六、语料 A/B（真实 runner、逐桶）

旧侧 = HEAD（`305d789`）的**引擎**（本轮只改了检查器，前端没动 ⇒ 旧侧的前端就是 HEAD
的前端），新侧带本轮改动；两侧跑**同一个 runner**、**同一组家族**、**同样的采样**。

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
    flow 44      20 buckets  SAME     0 CHANGED   20   old silent   20  new silent    0  old FP    0  new FP    0
    flow 45      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 63      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 64      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 65      20 buckets  SAME     0 CHANGED   20   old silent   20  new silent    0  old FP    0  new FP    0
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
| 42 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 43 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 44 | 20 | 0 | 20 | 20 | 0 | 0 | 0 |
| 45 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 51 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 52 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 53 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 54 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 61 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 62 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 63 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 64 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 65 | 20 | 0 | 20 | 20 | 0 | 0 | 0 |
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
重放流 44 / 65 的桶，按**函数名**给每一条 finding 归类：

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
suite: tests=1174 failures=0 errors=0 skipped=0
  cases                    1140
  as-expected              1107
  known-gaps               26
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

## 九、遗留

1. **函数指针的解析只认「指针的槽里是名字字符串常量」这一种形状**：
   通过**结构体字段**或**函数指针形参**进来的间接调用解析不出来
   （`CalleeTargets` 解析不出来时回退成「变量名」⇒ 查不到函数）⇒ 少报，不会误报。
2. **名字不唯一时不解析**（两个 TU 里有同名函数）⇒ 那一格保持沉默。
3. **CWE-415 还剩的静默桶**分属别的机制：全局变量（流 45 / 68）、指针 / void 指针
   （流 63 / 64）、数组（流 66）、结构体（流 67）、容器（流 72 / 73 / 74）、
   构造析构（流 83 / 84）、控制流（流 12）。
4. **clang 前端仍然读不到放置实参**（R371 的遗留）：那一侧只会少报，不会误报。
5. **文件作用域变量的地址**（`&globalVar`）与**形参的地址**（`&param`）仍读不出存储期。
6. `fathom-style` 模块里另有一份 `FreeNonHeapChecker`，本轮没有同步。
