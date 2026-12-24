# R366：**接收者的分配类表要用「版本化名」做键**——两个临时变量不能并成一条

## 缺口

R365 把归属层修好之后，引擎在**好侧成员**上的既有误报显性化了：
语料逐桶 A/B（真实 runner）给出 **TP +488 / FP +338**。

那 338 条误报**不是同一个机制**。把它们分开数（本轮实测）：

| 家族 | 误报数 | 机制 |
| --- | ---: | --- |
| CWE-762 | **296** | 自由侧自己的接收者判定：**接收者的类集合永远不唯一** |
| CWE-190 / 191 / 122 / 789 / 369 | **42** | **调用图按叶子名选覆盖**：好侧成员拿到坏侧的值，坏侧反而漏报 |

本轮做第一个（296 条）。第二个（42 条 + 坏侧漏报）是**调用图**的机制 ⇒ R367。

## 根因：两个 `new` 临时变量**共享基名**，并成了一条

自由侧判定「接收者的类是否唯一」用的是 `ReceiverAllocation.allocatedClassesByVariable`
这张表，而这张表**按基名做键**。

前端给同一个函数里的每个临时变量**同一个基名**：

```
alloc_0 = new int[100]()                     // base name "alloc"
alloc_1 = new CWE762_..._82_bad()            // base name "alloc"  ← 同一个！
baseObject_0 = alloc_1
```

于是 `alloc_0` 与 `alloc_1` 落进**同一条**记录，那条记录里既有数组的类型
`int[100]`（**根本不是类**），又有派生类的名字。

探针实测（`tmp/r366/probe_R366MemberDispatch.txt`，两套键并排打印）：

```
FN bad  qualified=CWE762_..._new_array_free_int_82::bad
    receiverClasses[baseObject]  = [int[100], CWE762_..._82_bad]     ← 基名键：两项
    versionedClasses[baseObject_0] = [CWE762_..._82_bad]              ← 版本化键：一项
    RECEIVER baseObject_0 base=baseObject versioned=baseObject_0
        baseClasses=[int[100], CWE762_..._82_bad]
        versionedClasses=[CWE762_..._82_bad]
```

⇒ `FreeNonHeapChecker.memberCalleeClass` 要求集合**恰好一项**
（`classes.size() != 1` 就放弃）⇒ 两项 ⇒ **放弃分派**
⇒ 这次调用按**叶子名 `action`** 落到**所有覆盖体**上
⇒ `goodG2B::action` 的形参来源里混进了 `bad()` 的 `new[]`
⇒ 在 `free(data)` 上报「分配/释放不匹配」。

## 改法（2 个文件，主源码）

`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/cg/ReceiverAllocation.java`

* 分配类的表改用**版本化名**（`TacVar.toString()`，`name_version`）做键：
  `Alloc` 的目标、构造调用的结果、以及 `Assign` / `Load` / `Cast` / `Phi` 的边
  全部用同一个名字空间；
* 内部查找（`allocatedClasses`）也跟着改成版本化名。

`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/memory/FreeNonHeapChecker.java`

* `memberCalleeClass` 的查找改成版本化名——**与表对上**才算数。

> 键换了，**所有与它对上的地方都要换**，否则表里有、查不到 ⇒ 退化成「不唯一」
> ⇒ 和改之前一样（AGENTS.md 的名字空间纪律）。

### 为什么不是「剔掉不是类的条目」

那条路也能让 CWE-762 的误报归零，但表里那条记录**仍然是错的**：
它说「`baseObject` 可能是一个 `int[100]`」。同一个错误答案还会喂给
`AllocationDispatchResolver.allocatedClasses`（R262 的分派器）和
`TaintChecker.receiverCallees`——后者按类名去查覆盖体，查不到就跳过，
所以今天没有出事，但那是**运气**，不是设计。

版本化键把这个错误**从源头去掉**。

## 新增用例（矩阵第 53 版，+2 格）

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R366MatrixCases.java`

两格，同一个形状的两种成员调用降级：

| 格 | 形状 |
| --- | --- |
| `c762-r366-receiver-class` | 旧降级（成员读） |
| `c762-r366-receiver-class-r88a1` | R88A-1 降级（语料用的那一种） |

用例的程序：

```c
void badPath() {
    char *data = new char[100];        // 第一个 new 临时变量
    r366_base *object = new r366_bad;   // 第二个 new 临时变量 ← 基名相同
    object->action(data);
}
void goodPath() {
    char *data = (char *)malloc(100);
    r366_base *object = new r366_good;
    object->action(data);
}
```

* 报告格：坏侧的成员 `free` 一个 `new[]` 数组 ⇒ 1 条发现，落在成员 `action` 上；
* 安静半边（孪生）：坏侧的成员改成 `delete []`（与它的分配方式一致）⇒ 0 条发现。

矩阵格数 264 → **266**（`MatrixRegressionTest.MATRIX_CELLS`，有意为之）。

## 测量

### 用例（两侧同一棵测试树，旧侧＝HEAD 的引擎）

矩阵格的实际数字由探针 `CellsProbe366` **实测**（不是猜的）：

| 格 | 旧侧 | 新侧 |
| --- | ---: | ---: |
| `c762-r366-receiver-class-report` | **2** | **1** |
| `c762-r366-receiver-class-quiet` | **1** | **0** |
| `c762-r366-receiver-class-r88a1-report` | **2** | **1** |
| `c762-r366-receiver-class-r88a1-quiet` | **1** | **0** |

旧侧在好侧的成员上多报一条 ⇒ **旧侧红、新侧绿** ⇒ 用例有鉴别力。

`MatrixRegressionTest`（两侧）：

| 侧 | 结果 |
| --- | --- |
| 旧侧 | 51 found / 50 successful / **1 failed** —— 红的正是 `c762-r366-receiver-class-report`（produced 2 but is pinned at 1） |
| 新侧 | 51 found / **51 successful** / 0 failed |

### 语料：真实 runner 逐桶判定（两侧，桶集一致）

用**真实 runner**（`runFamily`，与语料 driver 调的是同一个）跑，每桶打印
`{parseFail, tp, fp, fn, tn}`。

| 家族 | 取样 | 桶 | SAME | CHANGED | TP Δ | FP Δ | FN Δ | TN Δ |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **CWE-761** | 全家族 | 576 | 576 | 0 | 0 | 0 | 0 | 0 |
| **CWE-590** | 全家族 | 2680 | 2680 | 0 | 0 | 0 | 0 | 0 |
| **CWE-762** | 全家族 | 3564 | 3490 | **74** | 0 | **−296** | 0 | **+296** |
| CWE-78 | stride 13 | 370 | 370 | 0 | 0 | 0 | 0 | 0 |
| CWE-190 | stride 13 | 305 | 305 | 0 | 0 | 0 | 0 | 0 |
| CWE-191 | stride 13 | 228 | 228 | 0 | 0 | 0 | 0 | 0 |
| CWE-134 | stride 13 | 222 | 222 | 0 | 0 | 0 | 0 | 0 |
| CWE-36 | stride 13 | 185 | 185 | 0 | 0 | 0 | 0 | 0 |
| CWE-23 | stride 13 | 185 | 185 | 0 | 0 | 0 | 0 | 0 |
| CWE-114 | stride 13 | 45 | 45 | 0 | 0 | 0 | 0 | 0 |
| CWE-90 | stride 13 | 37 | 37 | 0 | 0 | 0 | 0 | 0 |
| CWE-121 | stride 13 | 381 | 381 | 0 | 0 | 0 | 0 | 0 |
| CWE-122 | stride 13 | 456 | 456 | 0 | 0 | 0 | 0 | 0 |
| CWE-126 | stride 13 | 112 | 112 | 0 | 0 | 0 | 0 | 0 |
| CWE-127 | stride 13 | 158 | 158 | 0 | 0 | 0 | 0 | 0 |
| CWE-124 | stride 13 | 158 | 158 | 0 | 0 | 0 | 0 | 0 |
| CWE-401 | stride 13 | 128 | 128 | 0 | 0 | 0 | 0 | 0 |
| CWE-415 | stride 13 | 74 | 74 | 0 | 0 | 0 | 0 | 0 |
| CWE-404 | stride 13 | 30 | 30 | 0 | 0 | 0 | 0 | 0 |
| CWE-690 | stride 13 | 74 | 74 | 0 | 0 | 0 | 0 | 0 |
| CWE-416 | stride 13 | 36 | 36 | 0 | 0 | 0 | 0 | 0 |
| CWE-789 | stride 13 | 74 | 74 | 0 | 0 | 0 | 0 | 0 |
| CWE-369 | stride 13 | 67 | 67 | 0 | 0 | 0 | 0 | 0 |
| CWE-843 | stride 13 | 7 | 7 | 0 | 0 | 0 | 0 | 0 |
| **合计** | — | **10152** | **10078** | **74** | 0 | **−296** | 0 | **+296** |

**这是纯误报消除**：真阳性 ±0、漏报 ±0、误报 −296、真阴性 +296。
74 个变动的桶**全部**在 CWE-762 的**流 82**（虚方法经指针）。

单桶对照（`CWE762_..._new_array_free_int_82`）：

| | TP | FP | FN | TN |
| --- | ---: | ---: | ---: | ---: |
| 旧侧 | 4 | **4** | 0 | 0 |
| 新侧 | 4 | **0** | 0 | **4** |

⇒ 坏侧那条发现一直在（TP 4 不变），只是**好侧那条不再被算成误报**。

### 模块套件与闸门

| 套件 | 旧侧 | 新侧 |
| --- | --- | --- |
| fathom-dfa | 2555 found / 3 skipped / 2544 successful / **5 failed** | 2555 found / 3 skipped / 2549 successful / **0 failed** |
| fathom-main | 105 found / 0 skipped / 105 successful / **0 failed** | 105 found / 0 skipped / 105 successful / **0 failed** |

旧侧那 5 条红**正好**是本轮的新能力：

* `MatrixRegressionTest.theFiftyThirdEditionCellsAreGreen`
  （`c762-r366-receiver-class-report` produced 2 but is pinned at 1）；
* `MiniCaseSuiteTest.theCaseHasThePinnedVerdict` × 4（新矩阵格的四个半格）。

⇒ 旧侧除新能力外**逐条相同**。

闸门：

```
suite: tests=1098 failures=0 errors=0 skipped=0
  cases                    1064
  as-expected              1031
  known-gaps               26
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

基线只多了新矩阵格的四个半格（`cases` 1060 → 1064、`as-expected` 1027 → 1031），
**known-gaps 26 与 known-false-positives 7 未动** ⇒ 没有一条欠账或误报被顺带改掉。

## 遗留

1. **整型 / OOB / 除零侧的 42 条误报**（CWE-190/191/122/789/369 的流 82）
   **机制不同**：它们的跨函数视图走**调用图**，而调用图按**叶子名**选覆盖
   （`action` 的三个覆盖共用一个名字）⇒ 三个调用点抽到同一个覆盖体
   ⇒ **好侧成员拿到了坏侧的值**（探针实测：CWE-190 的 `goodG2B::action`
   被报，而 `bad::action` 一条都没有），坏侧反而漏报。
   ⇒ 下一个靶子＝**调用图按接收者类分派**
   （`AllocationDispatchResolver`，R262 写好了，产品里在 `--member-dispatch` 后面，默认关）。
2. **CWE-590 流 81 的 88 个桶仍然是漏报**（指针种类 = 被指向对象种类）。
3. **CWE-114 的 w32 流 32/34 两个桶仍然是漏报**。
4. 本轮**没有跑全量语料**：CWE-761/590/762 是**全家族**，其余 21 个家族是
   **stride 13 的系统抽样**（按变体铺开，不是取前 N）。
