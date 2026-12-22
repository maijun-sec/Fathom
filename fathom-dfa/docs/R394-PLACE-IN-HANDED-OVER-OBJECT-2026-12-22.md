# R394：「递过去一个对象」——被调方读的是对象**里面**的那个地方（CWE-476 / CWE-690 的流 66 / 67 / 72 / 74）

## 一、缺口：「按地址传」这一族有**第二种**机制

R393 把「按地址传」这一族里的**流 64**（`&data` 地址形状）修好了，还欠着同一族的另外几种机制。
R392 曾按机制把 CWE-476 家族里 TP=0 的桶分成三堆：

| 流 | 形状 | 机制 | 状态 |
|---|---|---|---|
| 64 | 把指针的**地址**（`&data`）传过去 | 形参**背后**的值 | R393 已修 |
| **66 / 67 / 72 / 74** | 把**数组 / 结构体 / 容器**递过去 | 形参**里面**的地方 | **本轮** |

本轮修「把对象递过去」：调用方往对象的**一个地方**写 null，被调方从形参里的**同一个地方**读出来并解引用。

Juliet 的流 66（数组）长这样（`CWE476_NULL_Pointer_Dereference__char_66b.c`）：

```c
void CWE476_..._char_66b_bad(void)
{
    char *data = NULL;
    char *dataArray[2] = { NULL, NULL };
    dataArray[0] = data;
    CWE476_..._char_66b_badSink(dataArray);
}

void CWE476_..._char_66b_badSink(char * dataArray[])
{
    char *data = dataArray[0];
    printHexCharLine(data[0]);          /* 缺陷在这里 */
}
```

引擎 TAC（`tmp/r394/probe_DumpEngineTac.txt`）：

```
// 调用方
data_0    = 0
arr_0     = alloca char*[4], arr
gep_0     = gep arr_0, 2
*(gep_0)  = data_0                      ← 调用方把 null 写进「元素 2」这个地方
call_0    = ..._66b_badSink_0(arr_0)

// 被调方
gep_0     = gep arr_0, 2                ← 被调方读「元素 2」
load_0    = *(gep_0)
q_0       = load_0
gep_1     = gep q_0, 0
load_1    = *(gep_1)
call_0    = useChar_0(load_1)
```

**两侧各知道一半**：调用方知道「我把 null 放进了元素 2」，被调方知道「我从元素 2 读出来」。
只看任何一边都看不到缺陷 ⇒ 这一族整族沉默。

## 二、根因（一）：形参摘要只知道「形参背后」

R393 之后的形参摘要（`loadedNamesByParam`）是这样一张表：

> **参数位置 → 该函数从这个形参里读出来的名字集合**

它只回答「形参**背后**的值」（`deref` 一步，地址形状）。本轮需要回答的是另一个问题：

> **参数位置 → 地方路径 → 在这个地方读出来的名字集合**

对象形状读出来的东西**不是**形参背后，而是形参**里面**的一个地方（元素步 `i:2`、成员步 `m:0`）。
两种形状共用一个被调方、共用一个调用点，所以**不能**做成两份摘要 ⇒ 一张表，两个键。

根因（二）：调用方那半根本没有这条规则。R314 的规则问的是「实参是不是我自己变量的**地址**」，
对象形状里实参是**对象本身**，规则整条不适用。

## 三、修法：三处改动

### 3.1 形参摘要升级成「地方 → 名字」的路径表

`NullPtrDereferenceChecker.loadedPlacesByParam` 的返回值从
`Map<Integer, Set<String>>` 变成 `Map<Integer, Map<ParamPath, Set<String>>>`：

* **Load** 用共享读取器 `ParamReads.addressOriginOf`（R393 立的）：地址指向的是形参的哪个位置；
* **ExtractValue**（成员读）用 `ParamReads.sinkArgOriginOf`：成员读自带成员序号。

### 3.2 调用方那半：用共享读取器问「这个地方放着什么」

新方法 `NullPtrDereferenceChecker.propagateNullPlacesOfArgument`：

1. `ParamReads.placeOf(argVar, caller, producers, 0)` ⇒ 实参的**地方根 + 路径**；
2. 把被调方读的那个路径**接在**调用方的路径后面 ⇒ 绑定后的地方；
3. `ParamReads.valueAtPlace(caller, root, bound, producers, cs.instruction)` ⇒ **这个地方放着什么**
   （R380 释放侧问过同一个问题的**同一个读取器**，不另写一份）；
4. `isNullSourceCached(caller, held)` ⇒ 是 null ⇒ 事实写进被调方的**值**通道。

`cs.instruction`（调用指令）是新加的字段：调用**之后**的写不 reaching 调用**之前**的被调方。

**逐路径相等**：调用方填元素 2、被调方读元素 3 ⇒ 什么都不传（由安静半边钉住）。

### 3.3 事实改走「值」通道（`NullPlaces` 第 5 个参数）

`NullPlaces.of(fn, seedNullVars, scopes, slots, valueSeeds)`：value 种子只进模型的
**versioned 通道**（`derivedValues`），不污染按名字的 `derived`。

sink 侧从「这个名字是不是空的」改成「**这个值**是不是空的」（`places.derivedNull(tv)`）。

## 四、★核心发现：一条关于「值」的事实**不能**走按名字的通道

检查器的空值集合是按**基名**索引的。而 TAC 给**每次 load** 起同一个基名 `load`、
给**每次元素指针**起同一个基名 `gep` ⇒ 往集合里加一个「为空的值」，**所有共用这个基名的值**都变成空的。

实测后果（对象形状下）：元素**地址**（`gep_0`）被另一个 `gep`（`gep_1`）染成了空的
⇒ 「读数组元素」被报成空指针解引用（**误报**），而**真正的缺陷在另一条指令上**（漏报）。

⇒ **关于值的事实要按值记**（带版本号 `toString()`），走 `NullPlaces` 的 versioned 通道。
R393 那条规则的事实也一并挪到同一通道（同一类隐患，不能只修一半）。

**连带修复**：调用点 sink（缺陷在库调用里，例如 `strcpy(data, "Initialize")`）
原来只问**名字** ⇒ 事实挪到值通道后看不见 ⇒ 12 个桶回归（CWE-690 的 char/wchar_t × 3 分配器 × 流 63/64）。
修法＝调用点 sink 也问 `places.derivedNull(tv3)`。
回归修好后，那 12 个桶回到原值，另外还多救了 24 个 ⇒ CWE-690 净得救 72 桶。

★ 这条回归是本轮**唯一**的退步，它同时证明了「事实的通道」不是随手选的：
名字通道与值通道问的是两个不同的问题，换通道就要把**两个**提问点一起换。

## 五、★一个机制，三个载体

改完之后，流 66 / 67 / 72 / 74 一起活了。它们的 TAC 形状不同，但**机制是同一个**：
「调用方把 null 放进对象里的一个地方，被调方从形参里的同一个地方读出来」。
载体有三个，而**读取器早就会读这三个**（R380/R384 的 `ParamReads.valueAtPlace`）：

| 载体 | 调用方写 | 被调方读 | 路径步 | 对应流 |
|---|---|---|---|---|
| 数组元素 | `*(gep arr, 2) = v` / `ArrayStore` | `gep p, 2` + load | `i:2` | 66 |
| 结构体成员 | `insertvalue s, v, 0` | `extractvalue s, 0` | `m:0` | 67 |
| 容器元素 | `push_back(v)`（降成字段方法调用） | `dataVector[2]` | `i:2` | 72 / 74 |

三条都是**按路径精确匹配**：

* 数组：`ArrayStore` 的下标与 load 的下标必须**逐个相等**；
* 结构体：`InsertValue` 的成员序号与 `ExtractValue` 的成员序号必须相等；
* 容器：第 k 次 append 填元素 k（`ContainerElements` 的序号），被调方读 `i:k` 才对上。

★ 所以本轮**没有**新写一个「容器怎么读」的读取器，只是把已有的那个接到空值侧。
R297 的教训（同一个词在语料里是三种形状）在这里再次成立：容器（72/74）是**按值传**的 `vector`，
它的 append 在 TAC 里是**字段方法调用**而不是 store —— 只有把 TAC 读完才敢这么说。

## 六、矩阵：第八十版（3 格 × 两态）

| 格 | 形状 | 报告半边 | 安静半边 |
|---|---|---|---|
| `c476-r394-array-element` | 调用方填元素 2、被调方读元素 2 | 1（落在 `r394_arr_sink`） | 被调方加守卫 ⇒ 0 |
| `c476-r394-array-mismatch` | 报告半边双方都用元素 3；安静半边调用方填 2、被调方读 3 | 1 | 0 |
| `c476-r394-array-local` | **对照**：同一函数内的存 + 读 | 1 | 0 |

每个报告半边带**两个调用方**：一个填 null、一个填好指针 ⇒ 计数把好调用方也钉住了
（在好调用方上报 ⇒ 计数变 2）。
每个安静半边都是报告半边的**同形状孪生**：只改一处（被调方加守卫 / 换元素）。

对照格的作用：那一形状在轮次之前就工作 ⇒ 对照格证明这次改动**是扩展不是替换**。

## 七、测量

**矩阵 A/B（两侧重建，740 个半格）**：SAME 738 / CHANGED 2。
动的两格只有 `c476-r394-array-element-report` 与 `c476-r394-array-mismatch-report`（old=0 → new=1）；
安静半边两侧都是 0；对照格 `c476-r394-array-local` 两侧 1/0；
**R393 的格子一个没动** ⇒ 事实挪到 value 通道没有改变既有判定。

**模块套件**：

| 侧 | found | skipped | successful | failed |
|---|---|---|---|---|
| 旧（HEAD 引擎） | 2772 | 3 | 2763 | **3** |
| 新（工作树） | 2772 | 3 | **2766** | **0** |

旧侧的 3 红全部是本轮的新能力：两个新报告格（`c476-r394-array-element-report`、
`c476-r394-array-mismatch-report`）+ 矩阵回归断言 `theEightiethEditionCellsAreGreen`。

**家族普查**（额外证据，**未跑全量语料**）：

| 家族（注册表） | 桶数 | 旧侧 TP=0 | 新侧 TP=0 | 旧侧 FP>0 | 新侧 FP>0 | 位移桶 |
|---|---|---|---|---|---|---|
| CWE-476（NULL） | 348 | 35 | **7** | 25 | 25 | **28** |
| CWE-690（NULL） | 960 | 282 | **210** | 24 | 24 | **72** |
| CWE-476（ALL，对照） | 348 | 0 | 0 | 144 | 144 | **0** |
| FLOW-17 小树（ALL，对照） | 1603 | 10 | 10 | 403 | 403 | **0** |

逐桶看：**每一个位移桶都是 TP 0→2、FN 2→0，没有任何一个桶的 FP 发生变化**。
位移的桶是流 66 / 67 / 72 / 74（476 侧 7 个类型 × 4 个流 = 28；690 侧 6 个类型 × 3 个分配器 × 4 个流 = 72）。

**发现级 diff**（9 组 17 文件）：old=4 → new=12，**+8 条**、**0 条消失**。
新增全部落在坏侧（`..._66b_badSink`、`..._67b_badSink`；C++ 变体的落点是 `badSink`），
好侧的 `goodG2BSink` / `goodB2GSink` 一条都没有；
流 63 / 64 / 01 三组逐条相同 ⇒ R393 的地址形状与对照形状没有被本轮动到。

## 八、留账与下一轮

* **流 72 / 73 / 74**：本轮靠**已有的容器 append 读取器**顺带救回 72 / 74，73（list）还没活
  ⇒ 容器族仍要单独立轮做扎实（`push_back` 之外的写法、`at()` / `back()` 的索引对应）。
* **流 67（结构体成员）**：靠 `InsertValue` / `ExtractValue` 载体活；
  「按值传的结构体」与「按地址传的结构体」是两种形状，后者仍留账。
* **转发的是局部变量而不是形参**、**间接调用的转发读法不一致**
  （`CalleeTargets` 与 `funcPtrAssignments` 两份读法）仍未统一。
* **`valueWrittenInto` 仍按基名比对根变量**（`tv.name().equals(root.name())`）
  ⇒ 与本轮第四节同一个隐患；本轮没有引入新问题，但也没有修它。
* **CWE-476 的 25 个 FP 桶**、**CWE-401 的 310 个 FP 桶 + 68 个 TP=0 桶**仍是留账。
