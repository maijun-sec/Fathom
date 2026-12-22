# R395：容器里那个元素，被调用**成员函数**读出来的时候（CWE-476 / CWE-690 的流 73）

## 一、缺口：剩下的静默桶**正好**是流 73

R394 把「把对象递过去」这一族修好之后，CWE-476 家族（NULL 注册表）只剩 **7 个**静默桶：

| 家族（注册表） | 桶数 | 旧侧 TP=0 | 旧侧 FP>0 |
|---|---|---|---|
| CWE-476（NULL） | 348 | 35 | 25 |
| CWE-690（NULL） | 960 | 282 | 24 |

R394 之后，CWE-476 侧剩下的 7 个静默桶**全部是流 73**（每个类型一个），
CWE-690 侧则是 20 个流 73 的桶。

流 73 的官方描述（语料头里的 `Flow Variant`）是：

```
73 Data flow: data passed in a list from one function to another in different source files
```

`std::list`。

## 二、根因：被调方读容器，用的是**调用**

R394 之后，被调方的摘要（`loadedPlacesByParam`）收两种读法：

* **Load**（`ld.target()`）：数组元素、结构体成员、指针背后 —— 都是 load；
* **ExtractValue**（成员读）：`insertvalue` / `extractvalue` 的成员。

而 `std::list` 的元素在堆上，TAC 里**根本没有 load**：

```
// 被调方（流 73）
field_0 = extractvalue dataList_0, 1000000   // limited: field back: ordinal unresolved
call_0 = field_0()                          // ← back()：一个调用
data_0 = call_0
gep_0 = gep data_0, 0
load_0 = *(gep_0)
call_1 = printHexCharLine_0(load_1)
```

`back()` 降成**通过成员的调用**，不是 load ⇒ 摘要对它是空的
⇒ 调用方那半没有任何东西可以告诉被调方 ⇒ **整个流 73 沉默**。

调用方那边是好的（`push_back` 早就会被认出来）：

```
// 调用方（流 73）
field_0 = extractvalue dataList_0, 1000000   // limited: field push_back: ...
call_0 = field_0(data_1)
call_1 = field_1(data_1)
call_2 = field_2(data_1)
call_3 = badSink_0(dataList_0)
```

⇒ **两侧各知道一半，被调方那半是空的。**

## 三、修法：摘要补上「读」的第一种形状 —— 调用

共享读取器 `ParamReads` 早就知道这一形状（它的 `readOf` 有 `Call` 那一支：
`back()` / `front()` / `at(k)` / `operator[]` 是「容器读取器」，
它读的是形参里的哪个元素由 `ContainerElements.readerKey` 命名），
**检查器没有用它**。

修法：`loadedPlacesByParam` 再收一种读法 ——

```java
} else if (ins instanceof TacInstruction.Call call) {
    // R395: a container reader reads a place INSIDE the parameter,
    // and it reads it with a CALL - not with a load, so the two cases
    // above never see it.
    target = call.target();
    String name = ParamReads.definedName(call);
    if (name == null) continue;
    ParamReads.Read read = reads.get(name);     // 共享读取器的固定点
    if (read == null) continue;
    if (read.path().isWhole()) continue;         // 形参本身不是它里面的地方
    origin = read;
}
```

`reads` 就是共享读取器 `ParamReads.of(fn, producers).reads()` ——
**不另写一份容器读法**（R297 的教训：同一个容器在两个模块里各读一遍就会漂移）。

## 四、★两侧的载体可以不同，对上的是**同一个元素**

R394 之后，四种载体都在摘要里了。R395 实测把它们摆在一起，得到一张更准的表：

| 流 | 调用方写 | 被调方读 | 路径步 |
|---|---|---|---|
| 66 | `*(gep arr, 2) = v`（gep + store） | `gep p, 2` + load | `i:2` |
| 67 | `insertvalue s, v, 0` | `extractvalue s, 0` | `m:0` |
| 72 | `push_back(v)`（成员调用） | `v[2]`（load） | `i:2` |
| 74 | `m[k] = v`（**gep + store**） | `m[k]`（load） | `i:2` |
| **73** | `push_back(v)`（成员调用） | **`v.back()`（成员调用）** | `i:last` |

★ **map 的 `m[k] = v` 降成 gep + store，不是 append** ——
所以 74 走的是「数组元素」那条载体，72 才是「容器 append」。
（R394 的文档把 74 写成了 append，本轮订正。）

★ **两侧的载体可以不同**：调用方 append、被调方下标读（72）；调用方下标写、被调方 append 读（反过来也会有）。
要对上的是**同一个元素**，不是同一个载体。

★ `back()` 读的是「容器**最后一次** append 填的那个元素」，路径步是 `i:last`；
`at(2)` 读第三个，路径步是 `i:2`。所以调用方填 null 的位置与被调方读的位置必须**逐个相等**。

## 五、矩阵：第八十一版（3 格 × 两态）

| 格 | 形状 | 报告半边 | 安静半边 |
|---|---|---|---|
| `c476-r395-list-back` | 调用方把 null 放进 list，被调方 `back()` 读出来 | 1（落在 `r395_list_sink`） | 被调方加守卫 ⇒ 0 |
| `c476-r395-list-last` | 报告半边 null 在**最后**一个元素；安静半边 null 在**第一个** | 1 | 0 |
| `c476-r395-vector-element` | **对照**：同一族但用下标读（`v[2]`，load） | 1 | 0 |

每个报告半边带**两个调用方**：一个放 null、一个放好指针 ⇒ 计数把好调用方也钉住。
每个安静半边都是报告半边的**同形状孪生**：只改一处（被调方加守卫 / null 换位置）。

第二个格是本轮的关键钉子：`back()` 读的是**最后一次** append 填的元素，
所以 null 放在第一个元素上时**什么都不传**。

## 六、测量

**矩阵 A/B（两侧重建，746 个半格）**：SAME 744 / CHANGED 2。
动的两格只有 `c476-r395-list-back-report` 与 `c476-r395-list-last-report`（old=0 → new=1）；
安静半边两侧都是 0；对照格 `c476-r395-vector-element` 两侧 1/0；
**R393 与 R394 的格子一个没动** ⇒ 补一个读法没有动到别的形状。

**模块套件**：

| 侧 | found | skipped | successful | failed |
|---|---|---|---|---|
| 旧（HEAD 引擎） | 2779 | 3 | 2770 | **3** |
| 新（工作树） | 2779 | 3 | **2773** | **0** |

旧侧的 3 红全部是本轮的新能力：矩阵回归断言 `theEightyFirstEditionCellsAreGreen`
与两个新用例（`c476-r395-list-back-report`、`c476-r395-list-last-report`）。

**家族普查**（额外证据，**未跑全量语料**）：

| 家族（注册表） | 桶数 | 旧侧 TP=0 | 新侧 TP=0 | 旧侧 FP>0 | 新侧 FP>0 | 位移桶 |
|---|---|---|---|---|---|---|
| CWE-476（NULL） | 348 | 7 | **0** | 25 | 25 | **7** |
| CWE-690（NULL） | 960 | 210 | **192** | 24 | 24 | **18** |
| CWE-476（ALL，对照） | 348 | 0 | 0 | 144 | 144 | **0** |
| FLOW-17 小树（ALL，对照） | 1603 | 10 | 10 | 403 | 403 | **0** |

逐桶看：**每一个位移桶都是 TP 0→2、FN 2→0，没有任何一个桶的 FP 发生变化**。
位移的桶全是流 73（CWE-476 侧 7 个类型，CWE-690 侧 6 个类型 × 3 个分配器）。

⇒ **CWE-476 家族在 NULL 注册表下不再有静默桶**（TP=0 从 35 一路降到 0：
R393 救 25、R394 救 7、R395 救 7）。

⇒ CWE-690 侧还剩 **2 个流 73 桶**沉默：`fopen_73` 与 `w32_wfopen_73`。
它们的空来自 **`fopen` 自己可能返回 NULL**（未检查返回值），不是调用方放进容器的那个值
⇒ 那是**另一个机制**（`error-return.functions` 那条线），本轮的规则管不到，留账。

**发现级 diff**（10 组 19 文件）：old=6 → new=10，**+4 条**、**0 条消失**。
新增全部落在 `badSink`（坏侧）；流 66 / 64 / 72 / 01 与 690 的 66 / 64 共六组逐条相同
⇒ 前两轮修好的形状没有被本轮动到。

## 七、留账与下一轮

* **`valueWrittenInto` 仍按基名比对根变量**（`tv.name().equals(root.name())`）——
  同一个隐患，两轮没动；本轮的新载体（append）走的是容器的名字，也是基名。
* **流 83 / 84**（CWE-690 侧各 20 个静默桶）仍是另一个机制，未查。
* **转发的是局部变量而不是形参**、**间接调用的转发读法不一致**
  （`CalleeTargets` 与 `funcPtrAssignments` 两份读法）仍未统一。
* **CWE-476 的 25 个 FP 桶**、**CWE-401 的 310 个 FP 桶 + 68 个 TP=0 桶**仍是留账。
