# R303: 重复释放 × 指向分析——「同一个对象的两个名字」

## 1. 这一轮要做什么

用户这一轮的指示是：**实现「重复释放 × 指向分析/跨过程/域敏感」，识别同一对象的两个别名，
并补齐回归测量与文档。**

这是 R302 文档 §8 建议的第 1 项。R301 写下「漏洞类 × 分析能力」的矩阵，R302 填厚了
**空指针**那一列（null 活在地方里），R303 填**重复释放**那一列。

理由与空指针那一列是同一条：**重复释放问的是对象，不是名字**。

```c
char *p = (char *)malloc(10);
char *q = p;        /* 一个对象，两个名字 */
free(q);            /* 释放了 */
free(p);            /* 又释放了一次 —— 这是重复释放 */
```

旧的释放检查器把「释放点」按**变量名**记（`Map<TacFunction, Map<String, List<TacInstruction>>>`），
于是 `free(q)` 和 `free(p)` 永远碰不到面——**名字不同就不是同一件事**。
R303 要做的是把释放点按**对象**记：两个名字指向同一块堆内存时，第二次释放就该报。

## 2. 基线（HEAD = `efe9ae1`）

探针 `tmp/r303/ProbeR303DoubleFree.java`（6 个形状，走 `MiniCases.run`，与永久套件同一条测量路径），
基线用 `tmp/r303/cp_base`（就是 `efe9ae1` 的引擎）。

| 形状 | 家族 | 形状 | HEAD | R303 |
|---|---|---|---|---|
| `dfree-copy` | CWE-415 | 一个对象经拷贝释放两次 | **0** | **1** |
| `dfree-copy-reversed` | CWE-415 | 同上，两次释放的顺序反过来 | **0** | **1** |
| `dfree-cross-proc` | CWE-415 | helper 释放拷贝、调用方释放原件 | **0** | **1** |
| `dfree-cross-file` | CWE-415 | 释放的 helper 在另一个 TU | **0** | **1** |
| `dfree-domain` | CWE-415 | 两个调用方：一个释放同一个对象两次，一个释放两个不同对象 | **0** | **1**（落在坏的那一个） |
| `dfree-two-allocs` | CWE-415 | 两个不同的分配、两个名字（误报对照） | 0 | 0 |
| `dfree-realloc` | CWE-415 | 同一个名字、两次分配（误报对照） | 0 | 0 |

⇒ HEAD 上 **6 个形状全部 0**。缺口就是「两个名字、一个对象」这四种形状。

## 3. 断点定位：先量出来，再改

R303 的断点**不是一个**，是五个，而且它们叠在一起——只看一个会修不到底。

### 3.1 断点一：cast 把链子断了

`PointsToEngine` 的传递规则里**没有非地址 cast 这一条**。TAC 长这样
（`tmp/r303/ProbeR303DoubleFree.java` 打的）：

```
call_0 = malloc_0(10)
cast_0 = (char*) call_0     ← cast：改的是静态类型，不是对象
p_0 = cast_0
q_0 = p_0
```

HEAD 上的指向集（探针实测）：

```
pts(call@0) = [alloc(call_0 = malloc_0(10))]   ← 只有 malloc 的结果有对象
pts(cast@0) = {}
pts(p@0) = {}
pts(q@0) = {}
```

**链子在 cast 处断了**。于是「一个对象、两个名字」这件事，模型连问都问不出来——
两个名字都没有对象。

### 3.2 断点二：分配点的身份是指令，而指令是 record

`AbstractLoc.alloc(TacInstruction)` 把**分配指令本身**当作堆对象的身份。
而 TAC 指令是 record ⇒ **值相等**。探针 `tmp/r303/ProbeR303AllocIdentity.java` 实测：

```
alloc[0] in r303_bad : call_0 = malloc_0(10)
alloc[1] in r303_good : call_0 = malloc_0(10)

alloc[0] vs alloc[1] : sameInstruction=false equalInstruction=true
                       equalLoc=true hashEqual=true
```

**两个不同调用方的分配是同一个对象**。这意味着「域敏感」根本无从谈起：
坏调用方和好调用方共用同一块堆内存，好调用方会被拿来和坏调用方的内存比。

### 3.3 断点三：指向集没有作用域

`PointsToEngine` 的键是**变量的 SSA 身份**（`name@version`），**不带函数**。
两个函数里同名的局部变量因此共用一个指向集：

```c
void r303_bad(void)  { char *p = malloc(10); char *q = p; ... }
void r303_good(void) { char *p = malloc(10); char *q = malloc(10); ... }
```

HEAD 上 `pts(p@0)` 是**两个函数共用**的一份集合 ⇒ 坏调用方的分配落进了好调用方的集合 ⇒
好调用方看起来像「释放了同一个对象」。

（R260 已经修过一层：键从裸名换成了 `name@version`，区分开了同一函数里的两次定义。
R303 补的是作用域这一层。）

### 3.4 断点四：phi 不断

`data` 在分支里被赋值、在分支外被释放时，TAC 里出现一个 **phi**：

```
data_3 = phi(data_1@entry, data_2@if_merge_4)
```

HEAD 的 `PointsToEngine` **没有 phi 规则** ⇒ 合并出来的变量**没有对象**。
而 Juliet CWE-415 家族的一半文件正是这个形状（`02`–`15`：`if(1){ malloc; free; } if(1){ free; }`）。

### 3.5 断点五：释放点按名字记

`DoubleFreeChecker` 的释放点表按**变量名**索引：

```java
private final Map<TacFunction, Map<String, List<TacInstruction>>> freeSitesByFunction;
```

于是 `free(q)` 与 `free(p)` 永远不相遇。**名字不是对象。**

## 4. 修法

### 4.1 对象身份：作用域 + 指令序号

`AbstractLoc` 新增 `AllocOrigin(scope, index)`：堆对象的身份是**分配它的作用域**和
**分配指令在作用域里的序号**，不是指令本身。作用域用**全局函数 id**（`file:x.c::f`），
所以两个 TU 里同名的函数是两个作用域，两个调用方的分配是两个对象。

### 4.2 指向集带上作用域

`PointsToEngine` 的键变成 `scope|name@version`，`scope` 就是当前扫描的函数 id。
查询 API 因此多带一个 `GlobalFunctionId`：`pointsToSet(fid, v)`、`mayAlias(fid, a, b)`、
新增的 `heapObjects(fid, v)`（只取 ALLOC 位置，即「这根指针可能持有哪些堆对象」）。

### 4.3 两条新规则

- **cast**：`cast_0 = (T*)src` ⇒ `pts(cast_0) = pts(src)`。cast 改静态类型，不改对象。
- **phi**：`x = phi(a, b, ...)` ⇒ `pts(x) = pts(a) ∪ pts(b) ∪ ...`。合并不是新对象。

### 4.4 释放点按对象比较

`DoubleFreeChecker` 的释放点表改成一张**平的表**，每个释放点记着它释放的是**哪个变量**：

```java
private record FreeSite(TacInstruction at, TacOperand.TacVar freed) { }
```

比较两个释放点时问的不再是「名字一样吗」，而是「**这两个变量持有同一个堆对象吗**」
（`DoubleFreeChecker.sameObject`）。

规则有两条，缺一不可：

1. **模型能证明**：两个变量的堆对象集合有交集 ⇒ 是同一个对象；
2. **模型不能证明，但两个是同一个源变量**（名字相同）⇒ 仍算同一个对象
   —— 这是旧检查器的规则，保留它是为了不丢召回；两次「代际」由 `isReallocatedAfter` 分开。

**「不知道」不算答案。** 两个不同名字、而模型放不下它们的指针，被当作两个不同的对象。
把「不知道」当成「可能是同一个」意味着函数里**每一次释放都可能是其他每一次释放的对象**——
Juliet `CWE415_..._82` 家族就是证明这个的形状（缓冲区被释放，`new` 出来的对象也被释放，
那是两块不同的内存）。

同时删掉了四个**死代码** helper：`interprocSharesAllocSite` 与 `sameAllocSite`
（没有任何调用者，而且它们问的那个问题在模型能回答之前是问不出来的），
以及 R273 改写调用点绑定后遗留的 `reachableFrom` 与 `calleeHasParameter`
（同样没有调用者）。后两个问的正是「callee 会不会释放调用方传的参数」——
和 `calleeFreedArgsByFunction` 是同一件事，留着两套机制只会让人以为它们各有分工。

### 4.5 照 Plumb 的分工

Plumb 的对象通道是 `PointsToSolver`：`pts: VarKey → Set<Obj>`，`Obj` 是分配点身份，
`released: Set<Obj>`——**释放的是对象，不是变量**。R303 把 Fathom 这一侧对齐到那个分工：
`PointsToEngine` 出 `heapObjects(fid, v)`（这根指针可能持有哪些堆对象），
`DoubleFreeChecker` 按对象比较释放点。Plumb 的 Java IR 里没有 cast 指令，
所以「cast 不改对象」「phi 要跟」这两条规则是 Fathom 自己 IR 形状带来的，
其余（对象的身份、释放按对象记）照 Plumb。

## 5. 过程中的两次自伤

### 5.1 自伤一：探针把 registry 跨文件复用了

第一版语料探针把 `DefaultCheckerRegistry.doubleFreeOnly()` 建在循环**外面**，
于是**同一个 checker 实例**跑完了整个家族。而 checker 是有状态的：
`DoubleFreeChecker` 缓存了 `heapModel`（`heapModelBuilt` 只置一次），
**堆模型属于一个 store**。于是第一个文件的堆模型被带进了后面每一个文件，
对象比较拿着别的文件的对象去做。

症状很怪：新侧在 374 个文件上**少了**一条本该有的发现，而逐文件单跑却是对的。
定位靠 `tmp/r303/ProbeR303Check.java`（逐步复现检查器的判定）和 `ProbeR303MemberFree.java`
（打 TAC + 调用点解析 + 判定）。

⇒ **一个 checker 是有状态的：一个 registry 不能跨文件复用。**
（生产引擎没有这个问题：它一个 store 跑一遍，堆模型就是那个 store 的。）

### 5.2 自伤二：规则一开始太松

第一版 `sameObject` 是「不知道 ⇒ 假设是同一个对象」。这在**跨名字**比较上是灾难：
`free(data)` 与 `delete baseObject` 被判成同一个对象 ⇒ 12 个 `CWE415_..._82` 文件多出一条
**落在好函数 `goodB2G` 上的误报**（`new` 出来的对象，模型放不下它 ⇒ 指向集是空的
⇒ 「不知道」⇒ 假设同一个）。

判据收紧到 §4.4 的两条之后，那 12 个文件的误报消失，而旧有的发现一条不少。

## 6. 测量

两侧：**旧侧 = HEAD 的引擎编进新侧的快照**（`tmp/r303/build_old_side.py`，
5 个引擎文件 + 3 个用到改了 API 的测试文件用 HEAD 的版本，其余类文件两侧完全相同）。
本轮**不改 IR**，**不升 `IR_VERSION`**，**不动 runner**。

### 6.1 永久用例（主证据）

新增 `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R303DoubleFreeCases.java`：
8 格 × 2（会报 + 安静）= 16 例；R302 的两个重复释放缺口格从 `KNOWN_GAP` 翻成 `AS_EXPECTED`。

| 侧 | tests | failures | 用例 | as-expected | known-gaps | known-false-positives |
|---|---|---|---|---|---|---|
| 新侧（工作树） | 617 | **0** | 615 | 576 | 32 | 7 |
| 旧侧（HEAD） | 617 | **7** | 615 | 576 | 32 | 7 |

旧侧的 7 条红**恰好**是钉住新能力的那些用例：

```
c415-r302-pt-copy-report        c415-r303-copy-report
c415-r302-pt-cross-proc-report  c415-r303-copy-reversed-report
                                c415-r303-cross-proc-report
                                c415-r303-cross-file-report
                                c415-r303-domain-report
```

其余 9 条新用例两侧都绿——它们钉的是「不该报的地方没报」和「旧能力没丢」
（`c415-r303-same-name` 是回归护栏：旧引擎本来就报，所以它两侧都绿，
钉的是新比较**没有丢掉**旧能力）。

> 收尾时又清掉了两个死代码（见 §4.4）并重跑了这一对数字：**新侧 617/0、
> 旧侧 617/7**，与上表逐位相同。

### 6.2 CWE-415 家族语料（单检查器、逐文件）

`tmp/r303/ProbeR303Corpus.java`（只跑 `DoubleFreeChecker`，逐文件打印 finding），
家族 = `CWE415_Double_Free`（`.c` + `.cpp`，两侧各 2133 行）：

| 侧 | 文件数变了 | 逐行差异 |
|---|---|---|
| 新侧 vs 旧侧 | **0** | **0**（逐字节相同） |

**为什么没有增益**：Juliet 的 CWE-415 家族用的全是**同一个名字**释放两次
（`free(data); free(data);`），旧引擎按名字比较本来就报。家族里**没有**「两个名字、
一个对象」的形状，所以语料测不出这一轮的新能力——这是语料的事实，不是这一轮的事实。

### 6.3 CWE-416 家族语料（另一个读同一个模型的检查器）

`UseAfterFreeChecker` 也读 `PointsToEngine`（`HeapModel.isHeapAlloc`），
所以这一族是「原理上会动」的那一族。两侧各 619 行：**逐字节相同，0 差异**。

### 6.4 跨家族抽样

Juliet 的每个 driver 都跑 `DefaultCheckerRegistry.all()`，所以改一个检查器**原则上能动任何家族**。
抽样按家族各取 25 个文件，只跑本轮改动的 `DoubleFreeChecker`，两侧逐行 diff：

| 侧 | 行数 | 与旧侧的差异条目 |
|---|---|---|
| 新侧（工作树） | 8722 | **0** |
| 旧侧（HEAD） | 8722 | **0** |

⇒ **没有动到别的家族**。（`tmp/r303/ProbeR303Sample.java` / `run_sample.py`）

### 6.5 模块测试

从快照跑模块自己的测试（`tmp/r303/run_module_tests.py`，选中的类与 surefire 的
默认 include 一致，Juliet 语料 driver 除外——那是语料测量，不是模块单测）：

| 侧 | tests | failures | errors | skipped |
|---|---|---|---|---|
| 新侧（工作树快照） | **2025** | **0** | 0 | 3 |

选中了 274 个测试类，其中 2 个在仓库里只有 `package` 声明（占位文件，仓库既有状态），
没有 class 文件，跳过。

### 6.6 本轮**没有**跑的东西

- **没有跑整批 Juliet 语料**（按用户协议：自写用例为主证据，语料只跑原理上会动的家族）。
  与前几轮的全量口径**不可比**。
- **没有跑**除 CWE-415、CWE-416 之外的家族的全量；这些家族只进了 §6.4 的抽样。
- **没有做性能测量**：本轮改的是指向模型的键与两条规则，没有改 IR，也没有改 runner，
  语料侧耗时没有可比的旧侧数字；按 AGENTS.md 的噪声底线（±6%），小于底线的差别
  应当写「测不出差别」，所以这里不写数字。

## 7. 遗留缺口（下一轮的靶子）

1. **`new` 表达式产出的对象没有指向集。** TAC 里 C++ 的 `new` 的 callee 名是**类名**
   （`alloc_0 = new CWE415_..._82_goodB2G()`），不在 `alloc` 家族里
   ⇒ `PointsToEngine` 不认它是分配 ⇒ 它的对象是空的。
   这一条正是 §4.4 那条「不知道不算答案」存在的理由；把它补上（前端把 `operator new`
   的名字记下来，或者分析侧按 `TacInstruction.Alloca`/分配形状认）会让
   `new`/`delete` 这一族进入对象比较。
2. **指针经过容器成员（union/struct 成员）时模型跟不下去。**
   Juliet `CWE415_..._34/42` 正是这个形状：缓冲区释放后放进 union 成员，再从成员读回来释放。
   模型没有「存进成员 / 从成员读出」的规则 ⇒ 内层那个指针没有对象
   ⇒ 现在靠「同名字」这条兜底规则报出来（与旧引擎一致）。补上成员路径，
   这一族就能由对象模型自己判。
3. **两个不同名字、而模型放不下它们的指针**，仍被当成两个对象（保守方向）。
   「拷贝了一个模型放不下的指针」这类形状因此漏报——缺口要写下来，不是猜。

## 8. 下一轮

两条路，按代价从低到高：

1. **把这一列做厚**——先补 §7 的第 1 条（`new` 产出的对象要有指向集）。
   它是 Juliet CWE-415 的 `82a`/`81`–`84` 家族（`new` + 成员调用）进不了对象比较的
   原因，补上之后**同一批语料**能从「靠同名字兜底」变成「由对象模型判」。
   落点在分析侧还是前端要看 `TacInstruction.Alloc` 的形状——先量再改。
2. **矩阵的第三列**：**缓冲区溢出（CWE-121/122）**——「分配大小 vs 写入长度」
   正是「一个对象、两个视角」的另一面（分配点知道多大，写入点知道写了多少，
   两个数要能在**同一个对象**上对齐）。R303 已经把「对象身份」这条路修通
   （作用域 + 分配序号），这一列要用的正是它。
