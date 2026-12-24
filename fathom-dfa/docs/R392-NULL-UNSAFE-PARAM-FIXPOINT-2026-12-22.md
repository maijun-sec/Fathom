# R392：「摘要要追到不动点」—— null-unsafe 参数摘要在调用图上不是不动点（CWE-476 的链式流 52/53/54 整族沉默）

## 一、缺口：63 个静默桶，是**三种**机制，不是一种

CWE-476 家族在 NULL 注册表下有 348 个桶，其中 **63 个 TP=0**（引擎一条都不报）。
63 = 9 个流 × 7 种类型（char / int / long / int64_t / wchar_t / struct / class）。

按 AGENTS.md 的纪律「同一个缺陷有两个机制时，先把机制分开数」，这 63 个桶**不是一种机制**：

| 流 | 形状 | 桶数 | 机制 |
|---|---|---|---|
| 52 / 53 / 54 | 2 / 3 / 4 跳的**跨文件调用链** | 21 | 摘要不追链（本轮） |
| 64 / 66 / 67 | 把指针的**地址**（`&data`）传过去 | 21 | R314 的地址形状，另一套机制 |
| 72 / 73 / 74 | 容器（vector / list / map） | 21 | 容器形状，第三个机制 |

本轮只修第一种。另外两种留账，写在第六节。

## 二、根因：摘要只从函数自己的体里来

`NullPtrDereferenceChecker` 的调用点要问两个问题：

1. 这个实参在这里是不是空？（调用方自己知道）
2. **被调函数会不会解引用这个形参？**（要查摘要）

第二个问题的答案是 `calleeNullUnsafeParams` —— 一张「哪个函数解引用了它的哪个形参」的表。
这张表由 `scanCalleeNullUnsafeParams` 扫**函数自己的体**得到：Load / Store / ExtractValue / GetElementPtr。

而 Juliet 的链是这样的（流 52，三个**文件**）：

```c
/* char_52a.c —— 空在这里产生 */
void CWE476_..._char_52_bad(void) {
    char *data;
    data = NULL;
    CWE476_..._char_52b_badSink(data);
}

/* char_52b.c —— 只转发，自己不解引用任何东西 */
void CWE476_..._char_52b_badSink(char *data) {
    CWE476_..._char_52c_badSink(data);
}

/* char_52c.c —— 解引用在这里 */
void CWE476_..._char_52c_badSink(char *data) {
    printHexCharLine(data[0]);
}
```

中间那个函数**不解引用任何东西** ⇒ 它不在摘要里 ⇒ 携带 null 的那个调用点「不是缺陷」
⇒ 整条链静默。缺陷在三跳之外，没有任何一跳看得到它。

## 三、修法：把「null-unsafe 参数」做成调用图上的不动点

**规则**：一个函数在形参 i 上是 null-unsafe，当且仅当它把形参 i 交给了
「在被交出去的那个位置上会解引用它」的被调函数。

集合只增（每个函数每个形参最多从「安全」变成「不安全」一次），迭代必然收敛；
代码里另有 32 轮的上限兜底。

实现（`NullPtrDereferenceChecker`）：

* `propagateNullUnsafeParams(GlobalTACStore)` —— 不动点本体；
* `forwardingCallsOf(TacFunction)` —— 一个函数的所有调用点，每个实参一条记录
  （被调函数的名字、实参位置、实参、所在块的安全集）；
* 被调函数的名字用 `CalleeTargets.resolveCalleeNames` 读 —— **共享读取器**，
  不另写一份名字解析；
* 形参归属用 `ParameterTargets.parameterIndex` 判 —— 也是共享读取器
  （只认**本函数的形参**，同名局部变量不算）；
* 调用方自己的守卫（R328 的 `safeAtCall`）在转发的这一跳上照样生效。

另外顺带修了一处**并行安全**：`ensureCalleeNullUnsafeParamsBuilt` 原来只有一个标志位，
而 `initFunction` 是由 bb-parallel worker 分发的 ⇒ 第二个 worker 看到「已建」就直接返回，
读到的是**半张表** ⇒ 静默丢发现。现在建表 + 填表都在 monitor 里。

## 四、守卫要沿着链传下去：好侧为什么仍然沉默

不动点**不是**「一旦不安全就永远不安全」。叶子上的守卫让叶子安全，于是中间函数安全，
于是链顶的调用点不报。这正是 Juliet `goodB2G` 变体不能报的原因：

| 变体 | 源 | 叶子 | 链顶报不报 |
|---|---|---|---|
| `bad` | NULL | 不检查 | **报** ✔ |
| `goodG2B` | `"Good"` | 不检查 | 不报（实参不是空） |
| `goodB2G` | NULL | `if (data != NULL)` | 不报（叶子安全 ⇒ 链安全） |

实测（`tmp/r392/probe_NullFindings.txt`）：流 52 的三个文件一起跑，
**新侧 1 条发现**，落在 `CWE476_NULL_Pointer_Dereference__char_52_bad`（坏侧），
好侧的两个变体一条都没有。

## 五、测量

### 5.1 自写用例（主证据）

新增 `R392MatrixCases`：3 格 × 两态 = 6 例。

| 格 | 形状 | 报告半边 | 安静半边 |
|---|---|---|---|
| `c476-r392-two-hop` | 中间一个函数，三个**文件** | 1 | 0（叶子加守卫） |
| `c476-r392-three-hop` | 中间两个函数，四个**文件** | 1 | 0（叶子加守卫） |
| `c476-r392-one-hop` | **对照**：直接交给解引用的函数 | 1 | 0（叶子加守卫） |

每个报告半边里放**两个调用方**：一个交 null、一个交好指针 ⇒ 报告半边的计数
（1）同时钉住了好调用方必须沉默。

**旧侧对照**（`tmp/r392/probe_R392Cells.txt`）：

```
CELL c476-r392-two-hop-report   0 (expect 1)     ← 旧侧红
CELL c476-r392-three-hop-report 0 (expect 1)     ← 旧侧红
CELL c476-r392-one-hop-report   1 (expect 1)     ← 对照格，两侧都绿
```

新侧 6/6 绿。旧侧恰好在新能力的那两格红 ⇒ 新代码确实起了作用。

### 5.2 矩阵 A/B（728 个半格）

```
cells: 728   SAME 726   CHANGED 2
  CHANGED c476-r392-three-hop-report   old=0 new=1
  CHANGED c476-r392-two-hop-report     old=0 new=1
```

位移**只有本轮新增的两格报告半边**，既有格子一个没动
（`c476-r392-one-hop-report` 是对照格：两侧都是 1 ⇒ SAME）。

### 5.3 语料（家族普查，NULL 注册表）

能分辨本轮的仪器是 **NULL 注册表下的普查**（两个家族：驱动跑 NULL 注册表的
CWE-476 与 CWE-690），两侧同一棵树：

| 家族 | 桶数 | 旧侧 TP=0 | 新侧 TP=0 | 旧侧 FP>0 | 新侧 FP>0 | 位移 |
|---|---|---|---|---|---|---|
| CWE-476 | 348 | 63 | **42** | 25 | **25** | 21 |
| CWE-690 | 960 | 336 | **300** | 24 | **24** | 36 |

**57 个桶从 TP=0 变成 TP>0，两个家族的误报桶一个没多。**

CWE-476 的位移（每个流对应家族的文件数：52 三个文件、53 四个、54 五个）：

```
CWE476_..._char_52      TP 0->3  FN 3->0
CWE476_..._char_53      TP 0->4  FN 4->0
CWE476_..._char_54      TP 0->5  FN 5->0
（class / int64_t / int / long / struct / wchar_t 同样各 3 个）
```

CWE-690 的位移是**同一种形状**：流 52/53/54 × 4 种类型
（int64_t / int / long / struct）× 3 种分配器（calloc / malloc / realloc）
＝ 36 个桶。

数字就是文件数 ⇒ 发现落在坏侧文件上，桶的归属把整个桶算成真阳性。

### 5.4 ⚠️ CWE-476 的驱动跑的是 `all` 注册表，家族的**头条数字不动**

两个 null 注册表家族的驱动注册表**不一样**：

* `JulietTestRunnerCwe690.registry()` ⇒ `DefaultCheckerRegistry.nullPointerOnly()`
  ⇒ 5.3 里 CWE-690 的那 36 个桶**就是它的驱动数字**；
* `JulietTestRunner.registry()`（CWE-476）⇒ `DefaultCheckerRegistry.all()`
  ⇒ 而 `all` 下这张表**本来就是饱和的**（旧侧 348 个桶里 TP=0 的桶是 **0** 个，
  FP>0 的桶有 144 个）—— 别的检查器（越界、未初始化读、……）已经把这些桶打满了
  ⇒ CWE-476 的家族头条数字在两侧**逐桶相同**（`v_CWE476_ALL__old.txt` 与
  `__new.txt` 完全一致）。

这是 R391 记过的同一件事：「桶已被别的检查器打饱和」⇒ 家族数字看不见引擎的变化，
必须在**发现级**举证（下一节）。

### 5.5 发现级（8 组家族，NULL 注册表）

每一组是一个家族（文件进同一个 store），两侧逐条比对：

| 组 | 旧侧 | 新侧 | 位移 |
|---|---|---|---|
| `char-52` | 0 | 1 | +1（坏侧 `..._char_52_bad`） |
| `char-53` | 0 | 1 | +1 |
| `char-54` | 0 | 1 | +1 |
| `int-52` | 0 | 1 | +1 |
| `class-52` | 0 | 1 | +1 |
| `char-64-address` | 0 | 0 | 0（地址形状，另一个机制） |
| `char-72-container` | 0 | 0 | 0（容器形状，第三个机制） |
| `char-01-control` | 1 | 1 | 0（对照组：本来就报） |

新增的发现**一条不少地落在坏侧函数上**，好侧一条没有。

### 5.6 对照组

FLOW-17 树（ALL 注册表，1603 个桶）：旧侧与新侧 **0 桶位移**
（两侧都是 1603 桶 / TP=0 10 个 / FP>0 403 个）。

### 5.7 性能：**测不出来**

用交替 min-of-N（`tmp/r392/time_driver.py`，FLOW-17 驱动，每侧 2 轮）量到：

```
old side: min 4.75  median 4.93  max 5.11  (all: 4.75, 5.11)
new side: min 4.37  median 4.44  max 4.51  (all: 4.37, 4.51)
min-to-min: -8.0%   median-to-median: -9.9%
```

**这个数字不作数**：本轮只往引擎里**加**工作（不动点 + 一次安全集走表），
新侧不可能快 8%。测量全程宿主上跑着**另一个会话的作业**
（`jar_p4b_new.jar`，一个 CVE 覆盖扫描器，8:17 起就在抢 CPU），
两轮旧侧恰好都撞在它的高峰、两轮新侧恰好都撞在它的低谷
⇒ 测到的是环境，不是引擎。

按 AGENTS.md 的纪律（噪声底之上不报数字），这一项记为**测不出来**。

顺带把本轮的一处真实开销修掉了：安全集（`computeSafeByBlock`，O(块²) 的 CFG 走表）
原来每个函数算两遍（种子扫描一遍、转发扫描一遍）⇒ 现在**每函数只算一遍**，
由建表的那一次算好，两边共用。

### 5.8 模块套件（两侧同一棵测试树）

| | 找到 | 跳过 | 成功 | 红 |
|---|---|---|---|---|
| 旧侧 | 2758 | 3 | 2749 | **3** |
| 新侧 | 2758 | 3 | **2752** | **0** |

旧侧的三条红**全部**是钉本轮新能力的：

```
MatrixRegressionTest.theSeventyEighthEditionCellsAreGreen
  case c476-r392-two-hop-report produced 0 finding(s) but is pinned at 1
MiniCaseSuiteTest: c476-r392-two-hop-report expected 1 finding(s) but got 0
MiniCaseSuiteTest: c476-r392-three-hop-report expected 1 finding(s) but got 0
```

（`c476-r392-one-hop-report` 是对照格，两侧都过。）

### 5.9 闸门

```
suite: tests=1278 failures=0 errors=0 skipped=0
  cases                    1244   （基线 1238 → 1244，本轮 3 格 × 2 半边）
  as-expected              1211   （基线 1205 → 1211）
  known-gaps                26
  known-false-positives      7
GATE PASSED: the suite is green and nothing moved
```

## 六、遗留

1. **流 64 / 66 / 67**（21 个桶）：把指针的**地址**传过去（`&data`），
   是 R314 的地址形状 —— 另一套机制，本轮没碰。
2. **流 72 / 73 / 74**（21 个桶）：容器形状，第三个机制。
3. **转发的是局部变量而不是形参**时，链断在这里：不动点只认「本函数的形参」。
   语料里 `char *tmp = data; sink(tmp);` 这种拷贝一层的形状仍然静默。
4. **间接调用**的转发用的是 `CalleeTargets.resolveCalleeNames`，
   而调用点用的是检查器自己的 `funcPtrAssignments` —— 两处读法不同，
   链在间接调用上仍可能在一侧断掉（R347 记过同一类漂移）。
5. **摘要表按函数名索引** ⇒ 同名的两个函数（重载）共用一张表。
6. **`ensureFuncPtrAssignmentsBuilt` 还有同样的并行隐患**（只有标志位、没有 monitor），
   本轮只修了 null-unsafe 那张表 —— 函数指针表留给下一轮。
6. **本次没跑全量语料**：家族普查是 CWE-476 与 FLOW-17 两棵子树。

## 七、附：本轮改动的文件

* `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/memory/NullPtrDereferenceChecker.java`
  —— 不动点 + 共享读取器 + monitor 建表。
* `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R392MatrixCases.java`（新）—— 3 格。
* `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/MiniCases.java` —— 接线。
* `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/MatrixRegressionTest.java`
  —— 接线 + 矩阵格数 353 → 356 + 新断言。
