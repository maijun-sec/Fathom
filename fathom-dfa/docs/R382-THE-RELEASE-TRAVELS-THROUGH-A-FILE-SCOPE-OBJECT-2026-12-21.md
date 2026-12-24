# R382：释放穿过一个文件作用域对象

> 本轮的结论：**一次释放可以不走参数，而是走一个文件作用域对象**。
> ⇒ 调用方说「我把一个**已释放**的值放进了这个文件作用域对象」，
> 被调方说「我释放这个文件作用域对象的**内容**」——
> ⇒ 两句话对上，就是**同一块**被还了两次。
> ⇒ 落点在**调用方**（拥有那块内存的那一侧）。

## 一、缺口：流 45 / 68 整族沉默

语料自己给这一族起了名字：**流 45**「data passed as a static global variable from one
function to another in the same source file」与**流 68**（同一个形状，变量在**两个翻译单元**之间）：

```c
/* 流 45 */
static char * badData;

static void badSink()
{
    char * data = badData;
    delete data;              /* ★第二次释放 */
}

void bad()
{
    char * data = NULL;
    data = new char;
    delete data;              /* ★第一次释放 */
    badData = data;           /* ★把已释放的指针放进全局 */
    badSink();
}
```

好侧两个孪生各只释放一次（goodG2B：调用方**不**释放；goodB2G：被调方**不**释放）⇒ 不该报。

## 二、机制：两次释放之间隔着一个「地方」

前面十几轮（R375–R381）做的都是**同一条调用链**上的事：把「被调方释放的东西」与
「调用方自己释放的东西」对上。这一族**也在一条链上**（`bad()` 调 `badSink()`），
但两次释放**不在同一个函数里**，而且中间隔着一个**地方**——那个文件作用域对象。

实测的 TAC（R382 的探针，语料真实文件）：

```
function badSink   globals={badData_0=badData}
    Assign : data_0 = badData_0      ← 从全局读回来
    Free   : delete data_0           ← 第二次释放

function bad       globals={badData_0=badData}
    Assign : data_2 = alloc_0        ← new char
    Free   : delete data_2           ← 第一次释放
    Assign : badData_0 = data_2      ← ★把已释放的值放进全局
    Call   : call_0 = badSink_0()
```

★**值的来源链在全局这里断了**：`data_0` 的来源是 `badData_0`，而 `badData_0` 是
**文件作用域对象**——再往里走就没有来源了 ⇒ 指向分析看不到那块内存 ⇒
两个释放碰不上 ⇒ 沉默。

⇒ 缺的**不是**「来源链要穿过全局」，而是**两个事实**：

| 事实 | 谁知道 | 形状 |
| --- | --- | --- |
| 「我把一个**已释放**的值放进了这个文件作用域对象」 | **调用方** | 自己释放过，然后才存进去 |
| 「我释放这个文件作用域对象的**内容**」 | **被调方** | 释放的值是从全局读出来的 |

## 三、修法：两个读取器 + 一个调用点绑定

### 两个共享读取器（`MemoryOps`，IR 内存操作的唯一读取器）

```java
// MemoryOps: R382
public static List<GlobalRelease> releasedGlobalsOf(TacFunction fn)
public static List<ReleasedGlobalStore> releasedGlobalStores(TacFunction fn)
```

* `releasedGlobalsOf`：**被调方**的话——这个函数释放了哪些文件作用域对象的**内容**
  （释放的值是从全局读出来的 ⇒ 顺着拷贝链往回走一步就是那个对象）。
* `releasedGlobalStores`：**调用方**的话——这个函数把哪些**已释放**的值放进了
  哪些文件作用域对象（先释放、后存进去 ⇒ 存进去的是已释放的指针）。
  存进去的可以是**拷贝**（`char *e = d; g = e;`）⇒ 顺着拷贝链找到那个被释放的变量。

### 调用点绑定（`DoubleFreeChecker.boundReleasesOf`）

`boundReleasesOf` 已经在问「被调方释放了调用方的哪个变量」（R273/R375 的那条路）。
本轮给它加了第三种问法：

```java
// (c) the callee releases the CONTENT of a file-scope object, and
//     the caller put a RELEASED value into that object: the callee's
//     release gives the block back a second time.
```

绑定出来的释放**命名调用方自己那个被释放的变量** ⇒ 调用方自己那次释放就是
**第一次**释放，调用点就是**第二次** ⇒ 发现落在**调用方**。

⇒ **顺序**由一条判据守着：那次「存进去」必须**在调用之前**
（`isEarlier(store.store(), callIns, idx)`）——
调用在前的话，被调方读到的是**旧的内容**，两次释放还给的是两块。

## 四、用例：4 格 × 报告/安静两半

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R382MatrixCases.java`

| 格子 | 旧侧 | 新侧 |
| --- | --- | --- |
| `c415-r382-call-before-store-quiet` | 0 | 0 |
| `c415-r382-call-before-store-report` | 0 | 1 |
| `c415-r382-copy-into-global-quiet` | 0 | 0 |
| `c415-r382-copy-into-global-report` | 0 | 1 |
| `c415-r382-cross-file-quiet` | 0 | 0 |
| `c415-r382-cross-file-report` | 0 | 1 |
| `c415-r382-file-scope-global-quiet` | 0 | 0 |
| `c415-r382-file-scope-global-report` | 0 | 1 |

* **旧侧恰好红在 4 个报告半边上**，新侧 8 个半边全绿 ⇒ 用例精确钉住了新能力。
* 第一格是**语料形状**（同一个文件），安静孪生：**调用方不释放**那块内存
  ⇒ 全局里存的是一个**没被还过**的指针。
* 第二格是**流 68**（变量在另一个翻译单元，被调方也在另一个翻译单元）。
* 第三格钉**拷贝**：放进全局的是被释放变量的一个**拷贝**。
* 第四格钉**顺序**：安静孪生把调用放在**存进去之前**
  ⇒ 被调方读到的是旧内容 ⇒ 两次释放还给的是两块。

## 五、模块套件（两侧）

两侧跑**同一个** runner（把 `checkers.juliet` 包与两个整族扫描语料的语料跑批类排除
掉——它们不是单元测试，而且在这台机器上会把 JVM 拖到被外部终止）。

新侧：

| 模块 | 找到 | 跳过 | 成功 | 失败 |
| --- | --- | --- | --- | --- |
| fathom-dfa | 2679 | 3 | 2673 | 0 |
| fathom-main | 105 | 0 | 105 | 0 |

旧侧：

| 模块 | 找到 | 跳过 | 成功 | 失败 |
| --- | --- | --- | --- | --- |
| fathom-dfa | 2679 | 3 | 2668 | 5 |
| fathom-main | 105 | 0 | 105 | 0 |

旧侧恰好红在本轮新格上：**5 个失败 = 4 个报告格 + 1 个读它们的矩阵回归方法**，
其余逐条相同。新侧 0 个失败。

## 六、语料 A/B（真实 runner、逐桶）

旧侧 = HEAD（`78bb756`）的**引擎**（本轮只改了检查器与共享读取器，前端没动 ⇒
旧侧的前端就是 HEAD 的前端），新侧带本轮改动；两侧跑**同一个 runner**、
**同一组家族**、**同样的采样**。

会动的家族：

* **CWE-415**（double free 注册表）——本轮的靶子，**全桶**；
* **CWE-590 / CWE-762 / CWE-761**（free 注册表）——**共用释放摘要**
  ⇒ 原则上会动，跑出来是**零位移**才算干净；
* **CWE-401**（leak 注册表）——对照组。

```
  CWE-415                     962 buckets  SAME   922 CHANGED   40   TP +60  FP 0  FN −60  TN 0
  CWE-590                     383 buckets  SAME   383 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-762                     275 buckets  SAME   275 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-401                      23 buckets  SAME    23 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-761                     192 buckets  SAME   192 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  total                      1835 buckets  SAME  1795 CHANGED   40   TP +60  FP 0  FN −60  TN 0
  CWE-415 by flow (the flows that moved or that have a gap):
    flow 12      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP   14  new FP   14
    flow 45      20 buckets  SAME     0 CHANGED   20   old silent   20  new silent    0  old FP    0  new FP    0
    flow 68      20 buckets  SAME     0 CHANGED   20   old silent   20  new silent    0  old FP    0  new FP    0
    flow 72      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 73      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
```

| **CWE-415** | all buckets | 962 | 922 | 40 | +60 | 0 | −60 | 0 |
| CWE-590 | stride 7 | 383 | 383 | 0 | 0 | 0 | 0 | 0 |
| CWE-762 | stride 13 | 275 | 275 | 0 | 0 | 0 | 0 | 0 |
| CWE-401 | stride 74 | 23 | 23 | 0 | 0 | 0 | 0 | 0 |
| CWE-761 | stride 3 | 192 | 192 | 0 | 0 | 0 | 0 | 0 |
| **合计** | — | **1835** | **1795** | **40** | +60 | 0 | −60 | 0 |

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
| 45 | 20 | 0 | 20 | 20 | 0 | 0 | 0 |
| 51 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 52 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 53 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 54 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 61 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 62 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 63 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 64 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 65 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 66 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 67 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 68 | 20 | 0 | 20 | 20 | 0 | 0 | 0 |
| 72 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 73 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 74 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 81 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 82 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 83 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 84 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |

## 七、桶级真值（引擎层，不是 runner 层）

runner 的数字是**文件 × 规则**配对（桶级归属：一条落在坏侧函数上的 finding 把整个桶
的文件都算成真阳性）。桶探针（`DoubleFreeBucketProbe`，R374 新增，double free 注册表）
重放流 45 / 68 的桶，按**函数名**给每一条 finding 归类：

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
suite: tests=1208 failures=0 errors=0 skipped=0
  cases                    1174
  as-expected              1141
  known-gaps               26
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

## 九、遗留

1. **「已释放的值」只认同一个 SSA 变量**（或其拷贝链）：中间经过别的块
   （`d` 被重新分配过）就认不出 ⇒ 少报，不会误报。
2. **「存进去」必须是同一个函数里的那次释放**：跨函数把已释放的值存进全局的形状
   （调用方释放、另一个函数存进去）仍**不报**。
3. **全局在存进去之后又被写成新值**的情形：被调方释放的是**新值**，
   本轮仍会报 ⇒ 那一类要收紧（方向：只会误报，不会漏报）。
4. **值的内容穿过全局时的指向身份**仍读不出：本轮靠「两边各说一句话」对上，
   不是靠指向分析 ⇒ 全局里装的是**哪一块**仍是靠调用方自己说。
5. **CWE-415 还剩的静默桶**分属别的机制：容器（流 72 / 73）、控制流（流 12）。
6. **clang 前端仍然读不到放置实参**（R371 的遗留）：那一侧只会少报，不会误报。
7. **文件作用域变量的地址**（`&globalVar`）与**形参的地址**（`&param`）仍读不出存储期。
8. `fathom-style` 模块里另有一份 `FreeNonHeapChecker`，本轮没有同步。
