# R393：「形参背后的值」要真的读得到 —— 「按地址传」的形状整族沉默（CWE-476 / CWE-690 的流 64）

## 一、缺口：25 个静默桶，是**一种**机制

上一轮（R392）把 CWE-476 家族里 63 个 TP=0 的桶按**机制**分成了三堆：

| 流 | 形状 | 桶数 | 机制 |
|---|---|---|---|
| 52 / 53 / 54 | 2 / 3 / 4 跳的跨文件调用链 | 21 | 摘要不追链（R392 已修） |
| **64 / 66 / 67** | 把指针的**地址**（`&data`）传过去 | 21 | **R314 的地址形状（本轮）** |
| 72 / 73 / 74 | 容器（vector / list / map） | 21 | 容器形状（另一个机制，留账） |

本轮只修「按地址传」这一堆里的**流 64**。流 66（数组元素）与流 67（结构体成员）
是另外两种机制，本轮没碰（第七节留账）。

R392 之后剩下的静默桶：

| 家族 | 桶数 | 旧侧 TP=0 | 旧侧 FP>0 |
|---|---|---|---|
| CWE-476（NULL 注册表） | 348 | 42 | 25 |
| CWE-690（NULL 注册表） | 960 | 300 | 24 |

## 二、根因：规则是对的，**读取器**只看见了一半

`NullPtrDereferenceChecker` 里有一条规则（R314 引入）：

> 调用方交出的是**自己变量的地址**（`&data`）⇒ 被调方形参**背后**的值就是那个变量
> ⇒ 调用方的变量为空 ⇒ 被调方形参背后的值为空。

这条规则有**两半**：

* **调用方那半**（`propagateCallSitesToCalleeParams`）：实参是 `&x`、`x` 在调用方为空
  ⇒ 把「被调方从形参里读出来的那些名字」加进被调方的空值集合。✔ 一直在。
* **被调方那半**（`loadedNamesByParam`）：回答「这个函数从它的形参里读出了哪些名字」。

被调方那半原来用的是一句**临时判据**——只看「load 的**地址就是**形参」：

```java
if (!(ld.address() instanceof TacOperand.TacVar av)) continue;
if (!p.name().equals(av.name()) || p.version() != av.version()) continue;
```

而 Juliet 的流 64 长这样（`CWE476_NULL_Pointer_Dereference__char_64b.c`）：

```c
void CWE476_..._char_64b_badSink(void * dataVoidPtr)
{
    char * * dataPtr = (char * *)dataVoidPtr;   /* 形参被 cast 进一个局部 */
    char * data = (*dataPtr);                   /* load 的地址是那个局部 */
    printHexCharLine(data[0]);                  /* 缺陷在这里 */
}
```

`void *` 形参**必须先 cast** 才能读 ⇒ load 的地址是**局部**（`dataPtr`），
不是形参 ⇒ 临时判据永远看不见 ⇒ **凡是收 `void *` 的被调函数一律不可见**
⇒ 「按地址传」这一族整族沉默。

引擎 TAC（`tmp/r393/probe_DumpEngineTac.txt`）：

```
cast_0 = (char**) p_0
pp_0   = cast_0
deref_0 = *(pp_0)          ← load 的地址是 pp_0，不是形参 p_0
q_0    = deref_0
gep_0  = gep q_0, 0
load_0 = *(gep_0)
```

## 三、修法：把读取器换成**共享的那一个**

`ParamReads.addressOriginOf`（R317 立的共享读取器）回答的是同一个问题：
「这个地址指向的值，是哪个形参的哪个位置？」

* 地址**就是**形参 ⇒ 形参**背后**的值（`deref` 一步）；
* 地址是形参的**拷贝**（cast / 赋值）⇒ 跟着拷贝走，**抄几遍都还是形参背后**；
* 地址是形参的**元素**地址 ⇒ 那个元素是它自己的地方（index 一步）—— **不是**形参背后。

所以 `loadedNamesByParam` 改成：

```java
ParamReads.Read origin = ParamReads.addressOriginOf(
        ld.address(), params, fn, producers, 0);
if (origin == null) continue;
if (!origin.path().isDeref()) continue;      // 只取「背后」
out.computeIfAbsent(origin.paramIndex(), k -> new LinkedHashSet<>())
   .add(tv.name());
```

**规则没有变，IR 没有变，被调方那半的读取器换了。**

## 四、为什么只接受 `deref`

`addressOriginOf` 也会把「形参的元素地址」认成形参的一部分（index 一步）。
如果那也算「形参背后」，就会造出误报：**对象为空 ≠ 它的元素为空**。
一个空指针指向的数组的元素地址本身不是空的，元素更不是空的。
所以这里只接受 `isDeref()`。

## 五、测量

### 5.1 自写用例（主证据）

新增 `R393MatrixCases`：3 格 × 两态 = 6 例。

| 格 | 形状 | 报告半边 | 安静半边 |
|---|---|---|---|
| `c476-r393-address-cast` | 被调方把 `void *` cast 进局部再解引用 | 1 | 0（被调方加守卫） |
| `c476-r393-address-direct` | **对照**：直接读形参，不抄副本 | 1 | 0（被调方加守卫） |
| `c476-r393-address-two-copies` | 中间抄了两遍 | 1 | 0（被调方加守卫） |

每个报告半边里放**两个调用方**：一个交 null、一个交好指针 ⇒ 报告半边的计数（1）
同时钉住了好调用方必须沉默。

**旧侧对照**（矩阵 A/B）：

```
cells: 734   SAME 732   CHANGED 2
  CHANGED c476-r393-address-cast-report       old=0 new=1
  CHANGED c476-r393-address-two-copies-report old=0 new=1
  c476-r393-address-direct-report             old=1 new=1   ← 对照格，两侧都绿
```

旧侧**恰好**在本轮新能力的两格红、对照格绿 ⇒ 新代码确实起了作用，
且没有动到旧规则已经覆盖的形状。

### 5.2 语料（家族普查，NULL 注册表）

| 家族 | 桶数 | 旧侧 TP=0 | 新侧 TP=0 | 旧侧 FP>0 | 新侧 FP>0 | 位移 |
|---|---|---|---|---|---|---|
| CWE-476 | 348 | 42 | **35** | 25 | **25** | 7 |
| CWE-690 | 960 | 300 | **282** | 24 | **24** | 18 |

**25 个桶从 TP=0 变成 TP>0，两个家族的误报桶一个没多。**

位移的桶**全部是流 64**：

```
CWE476_..._char_64       TP 0->2  FN 2->0      （7 种类型各一个）
CWE690_..._char_calloc_64 TP 0->2  FN 2->0     （6 种类型 × 3 种分配器 = 18）
```

### 5.3 ⚠️ CWE-476 的驱动跑的是 `all` 注册表，家族的**头条数字不动**

* `JulietTestRunner.registry()`（CWE-476）⇒ `DefaultCheckerRegistry.all()`
  ⇒ 而 `all` 下这张表**本来就是饱和的**（两侧都是 348 桶 / TP=0 0 个 / FP>0 144 个）
  ⇒ CWE-476 的家族头条数字在两侧**逐桶相同**。
* `JulietTestRunnerCwe690.registry()` ⇒ `DefaultCheckerRegistry.nullPointerOnly()`
  ⇒ 5.2 里 CWE-690 的那 18 个桶**就是它的驱动数字**。

这是 R391 记过的同一件事：「桶已被别的检查器打饱和」⇒ 家族数字看不见引擎的变化，
必须在**发现级**举证（下一节）。

### 5.4 发现级（9 组家族，NULL 注册表，17 个文件）

每一组是一个家族（文件进同一个 store），两侧逐条比对：

| 组 | 旧侧 | 新侧 | 位移 |
|---|---|---|---|
| `476-char-64` | 0 | 1 | +1（坏侧 `..._char_64b_badSink`） |
| `476-int-64` | 0 | 1 | +1（坏侧 `..._int_64b_badSink`） |
| `476-class-64` | 0 | 1 | +1（C++ 的 `badSink`） |
| `476-struct-64` | 0 | 1 | +1（坏侧 `..._struct_64b_badSink`） |
| `476-char-66-array` | 0 | 0 | 0（数组形状，另一个机制） |
| `476-char-67-struct` | 0 | 0 | 0（结构体形状，另一个机制） |
| `476-char-01-control` | 1 | 1 | 0（对照组：本来就报） |
| `690-char-calloc-64` | 0 | 1 | +1（坏侧 `..._char_calloc_64b_badSink`） |
| `690-char-malloc-64` | 0 | 1 | +1（坏侧 `..._char_malloc_64b_badSink`） |
| **合计** | **1** | **7** | **+6，0 条消失** |

新增的发现**一条不少地落在坏侧函数上**；好侧（`goodG2BSink` / `goodB2GSink`）一条没有：
`goodG2B` 的源不是空，`goodB2G` 的叶子有守卫。

### 5.5 对照组

FLOW-17 树（ALL 注册表，1603 个桶）：旧侧与新侧 **0 桶位移**
⇒ 本轮没有动到别的形状。

### 5.6 模块套件（两侧同一棵测试树）

| | 找到 | 跳过 | 成功 | 红 |
|---|---|---|---|---|
| 旧侧 | 2765 | 3 | 2756 | **3** |
| 新侧 | 2765 | 3 | **2759** | **0** |

旧侧的三条红**全部**是钉本轮新能力的：

```
MatrixRegressionTest.theSeventyNinthEditionCellsAreGreen
  case c476-r393-address-cast-report produced 0 finding(s) but is pinned at 1
MiniCaseSuiteTest: c476-r393-address-cast-report expected 1 finding(s) but got 0
MiniCaseSuiteTest: c476-r393-address-two-copies-report expected 1 finding(s) but got 0
```

（`c476-r393-address-direct-report` 是对照格，两侧都过。）

### 5.7 闸门

```
suite: tests=1284 failures=0 errors=0 skipped=0
  cases                    1250   （基线 1244 → 1250，本轮 3 格 × 2 半边）
  as-expected              1217   （基线 1211 → 1217）
  known-gaps                26
  known-false-positives      7
GATE PASSED: the suite is green and nothing moved
```

## 六、本轮踩到的一个坑：**格子自己写错了**

「两层拷贝」那格第一次跑出来两侧都是 0，看起来像「引擎还差一层拷贝」。
真相是**用例生成器**把副本序号拼到了变量名上：

```c
char **qq1 = pp0;      /* pp0 是个未定义变量 */
```

⇒ 链断在一个没人定义的变量上 ⇒ 那一格测的是「一个坏掉的用例」。
把生成器改成 `char **qq1 = pp;` 之后，新侧立刻报 1。

**教训**（已写进 AGENTS.md）：一格在两侧都「安静」时，**先怀疑格子，再怀疑引擎**；
期望值要**实测**（先让探针打印实际条数，再把数字写进格子）。

另一个坑：共享读取器 `ParamReads.originOf` 的 `depth` 是**剩余预算**
（每递归一层用掉一层），起始传 `MAX_DEPTH` 会让递归一步用尽、结果**恒为 null**。
起始要传 `0`。

## 七、遗留

1. **流 66（数组元素）与流 67（结构体成员）**：同样是「按地址传」，
   但值不是形参**背后**的值，而是形参**里面**的某个地方（元素 / 成员）
   ⇒ 是**另一个地方**，不是 deref ⇒ 本轮的读取器不会把它们算进来
   （实测两侧都是 0 条）。CWE-476 里还有 14 个桶、CWE-690 里还有 54 个桶是这两种形状。
2. **流 72 / 73 / 74**：容器形状，第三个机制。
3. **转发的是局部变量而不是形参**时链断在这里（不动点只认「本函数的形参」）。
4. **`ensureFuncPtrAssignmentsBuilt` 还有同样的并行隐患**（只有标志位、没有 monitor），
   R392 留下的，本轮没碰。
5. **本次没跑全量语料**：家族普查是 CWE-476、CWE-690 与 FLOW-17 三棵子树。

## 八、附：本轮改动的文件

* `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/memory/NullPtrDereferenceChecker.java`
  —— `loadedNamesByParam` 改用共享读取器 `ParamReads.addressOriginOf`，只收 `isDeref()`。
* `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R393MatrixCases.java`（新）—— 3 格。
* `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/MiniCases.java` —— 接线。
* `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/MatrixRegressionTest.java`
  —— 接线 + 矩阵格数 356 → 359 + 新断言。
* `fathom-dfa/scripts/r270_mini_case_baseline.txt` —— 基线（+3 格 × 2 半边）。
* `AGENTS.md` —— 6 条教训。
* `fathom-dfa/docs/R393-ADDRESS-PARAM-VALUE-2026-12-22.md`（本文件）。
