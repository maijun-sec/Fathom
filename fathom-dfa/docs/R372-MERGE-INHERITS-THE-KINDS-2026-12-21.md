# R372：合并点要继承「种类」这个事实

> 本轮的结论：**分配种类是 SSA「版本」的属性，不是「名字」的属性。**
> 分支的两条臂定义的是同一个基名的**两个版本**，合并点产生的第三个版本**可能带两种
> 种类**，而挂在名字上的种类表**只能装一种** ⇒ **最后写入者赢**，另一条臂的种类被
> **抹掉** ⇒ 合并之后的释放只看见了一条臂。
> 修法：种类挂在**版本**上，**合并点继承到达它的那些种类的并集**，并按 **may** 规则判定。

## 一、缺口：CWE-590 的控制流变体（流 12）整族沉默

R369 把 CWE-590 的 2680 个桶逐个普查过，R371 又修好了 placement new 那一族；剩下
**193** 个静默桶按 Juliet 的**变体号**分成三种机制：

| 机制 | 变体 | 桶数 |
| --- | --- | --- |
| **控制流** | 流 12 | **67** |
| 跨函数 | 流 41 / 44 / 51 / 52 / 53 / 54 / 65 | 98 |
| 虚方法 | 流 81 / 82 | 28 |

本轮修**第一种**：控制流。

流 12 的坏侧与好侧只差**一个分支**：

```cpp
// 坏侧：一个分支指向栈上的局部，另一个分支指向堆上的对象
char * data = NULL;
if (globalReturnsTrueOrFalse()) {
    char dataBuffer;
    dataBuffer = 'A';
    data = &dataBuffer;      // 栈地址
} else {
    char * dataBuffer = new char;
    data = dataBuffer;       // 堆对象
}
delete data;                 // 可能释放一个栈地址
```

好侧（`goodG2B`）的**两个分支都是堆对象** ⇒ 合并点的种类只有一个 ⇒ 释放是对的。

## 二、机制：名字只能装一个事实

IR 里合并点是真正的 **phi**：

```
data_2 = &dataBuffer          ← 坏侧的第一条臂（栈地址）
data_3 = dataBuffer_2         ← 坏侧的第二条臂（堆对象）
data_4 = phi(data_2@if_then_1, data_3@if_else_2)
delete data_4                  ← 释放的是**合并出来**的那个版本
```

而检查器的种类表是 `Map<String, AllocKind>`：**按基名**（`data`）⇒ 两条臂写的是**同一个
键** ⇒ 走一遍块的时候**后写的覆盖先写的** ⇒ 释放看到的是**第二条臂**的种类 ⇒
`delete` 一个堆对象是**对的** ⇒ 沉默。

⇒ 根因是**事实挂错了键**：种类是**版本**的属性（「这一条臂里那个值是什么」），不是
名字的属性（「这个变量是什么」）。

## 三、修法

### 3.1 种类挂在版本上

新增一张按 `TacOperand.TacVar`（= 名字 + 版本）索引的表 `versionKindsByFunction`：

* `Alloca` ⇒ `{STACK}` 或 `{STATIC}`；
* `Alloc` ⇒ `{NEW}` / `{NEW_ARRAY}`（placement new 则继承缓冲的种类）；
* 分配器调用（`operator new` / `new[]` / `alloca` / `malloc`）⇒ 对应的单一种类；
* **拷贝**（`q = p`）⇒ **继承被拷贝值的集合**（不是集合里的某一个）；
* **取地址**（`p = &local`）⇒ 继承那个**局部变量自己的存储期**（R369 的事实）；
* **合并**（phi）⇒ **到达它的各个活跃入边的种类的并集**。

传播跑到**不动点**：合并可以喂给合并，用也可以排在定义前面（块的顺序不是拓扑序），
一遍是不够的。

### 3.2 只有走得通的入边算数

只跟 `CfgLiveness.liveIncoming(phi)` 给出的入边：常量条件永远不走的那条臂**不带值**，
也不带种类。

### 3.3 判定规则：合并点是 may

集合里的**任何一种**种类与释放形式矛盾 ⇒ 报。理由：合并点的值**就是**两条臂之一，
而两条臂**都可能发生**。

⇒ 与全局变量的老规矩**方向相反**（R296：全局的写者之间**没有顺序关系**，所以只有
**每一种**种类都矛盾才报）。**同一个集合，两种规则，取决于集合是怎么来的。**

## 四、用例：4 格 × 报告/安静两半

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R372MatrixCases.java`

| 格子 | 旧侧 | 新侧 |
| --- | --- | --- |
| `c590-r372-merge-copy-quiet` | 0 | 0 |
| `c590-r372-merge-copy-report` | 0 | 1 |
| `c590-r372-merge-free-stack-and-malloc-quiet` | 0 | 0 |
| `c590-r372-merge-free-stack-and-malloc-report` | 0 | 1 |
| `c590-r372-merge-new-and-array-quiet` | 0 | 0 |
| `c590-r372-merge-new-and-array-report` | 0 | 1 |
| `c590-r372-merge-stack-and-heap-quiet` | 0 | 0 |
| `c590-r372-merge-stack-and-heap-report` | 0 | 1 |

* **旧侧恰好红在 4 个报告半边上**，新侧 8 个半边全绿 ⇒ 用例精确钉住了新能力。
* 第四格（合并 `new char` 与 `new char[8]`）第一版在旧侧**也报**——旧侧按名字读「最后
  写入」，而最后写入恰好是数组那一支 ⇒ 旧侧是**碰巧**对的。**把两条臂对调**之后旧侧就
  红了，新侧照样报。
* 每个安静半边都是报告半边的**同形状孪生**：同一段代码，只把**第二条臂**改成跟第一条
  一样 ⇒ 合并点的种类只有一个 ⇒ 释放与它匹配 ⇒ 沉默。

## 五、模块套件（两侧）

两侧跑**同一个** runner（把 `checkers.juliet` 包与两个整族扫描语料的语料跑批类排除
掉——它们不是单元测试，而且在这台机器上会把 JVM 拖到被外部终止）。

新侧：

| 模块 | 找到 | 跳过 | 成功 | 失败 |
| --- | --- | --- | --- | --- |
| fathom-dfa | 2599 | 3 | 2593 | 0 |
| fathom-main | 105 | 0 | 105 | 0 |

旧侧：

| 模块 | 找到 | 跳过 | 成功 | 失败 |
| --- | --- | --- | --- | --- |
| fathom-dfa | 2599 | 3 | 2588 | 5 |
| fathom-main | 105 | 0 | 105 | 0 |

旧侧恰好红在本轮新格上，其余逐条相同。

## 六、语料 A/B（真实 runner、逐桶）

旧侧 = HEAD（`bd1cbb0`）的**引擎**（本轮只改了检查器，前端没动 ⇒ 旧侧的前端就是 HEAD
的前端），新侧带本轮改动；两侧跑**同一个 runner**、**同一组家族**、**同样的采样**。

会动的家族只有挂了 `free` 注册表的那些：CWE-590（本轮的靶子，**全桶**）、CWE-761、
CWE-762；CWE-401（leak）与 CWE-415（double free）跑的是**另一个检查器**，作为
**对照组**，它们不该动。

```
  CWE-590                        2680 buckets  SAME  2613 CHANGED   67   TP +67  FP 0  FN −67  TN 0
  CWE-761                          83 buckets  SAME    83 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-762                         510 buckets  SAME   510 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-401                          23 buckets  SAME    23 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-415                          15 buckets  SAME    15 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  total                          3311 buckets  SAME  3244 CHANGED   67   TP +67  FP 0  FN −67  TN 0
  CWE-590 by shape:
    alloca           800 buckets  SAME   780 CHANGED   20   TP +20  FP 0  FN −20  TN 0
    declare          800 buckets  SAME   780 CHANGED   20   TP +20  FP 0  FN −20  TN 0
    placement_new    280 buckets  SAME   273 CHANGED    7   TP +7  FP 0  FN −7  TN 0
    static           800 buckets  SAME   780 CHANGED   20   TP +20  FP 0  FN −20  TN 0
```

| **CWE-590** | all buckets | 2680 | 2613 | 67 | +67 | 0 | −67 | 0 |
| **CWE-761** | stride 7 | 83 | 83 | 0 | 0 | 0 | 0 | 0 |
| **CWE-762** | stride 7 | 510 | 510 | 0 | 0 | 0 | 0 | 0 |
| CWE-401 | stride 74 | 23 | 23 | 0 | 0 | 0 | 0 | 0 |
| CWE-415 | stride 65 | 15 | 15 | 0 | 0 | 0 | 0 | 0 |
| **合计** | — | **3311** | **3244** | **67** | +67 | 0 | −67 | 0 |

**CWE-590 按形状**（本轮的机制级数字）：

| 形状 | 桶数 | SAME | CHANGED | ΔTP | ΔFP | ΔFN | ΔTN |
| --- | --- | --- | --- | --- | --- | --- | --- |
| alloca | 800 | 780 | 20 | +20 | 0 | −20 | 0 |
| declare | 800 | 780 | 20 | +20 | 0 | −20 | 0 |
| placement_new | 280 | 273 | 7 | +7 | 0 | −7 | 0 |
| static | 800 | 780 | 20 | +20 | 0 | −20 | 0 |

**CWE-590 按形状的沉默数**（哪一族还沉默）：

| 形状 | 桶数 | 旧侧静默 | 新侧静默 | 变化的桶 | 旧侧误报桶 | 新侧误报桶 |
| --- | --- | --- | --- | --- | --- | --- |
| alloca | 800 | 20 | 0 | 20 | 0 | 0 |
| declare | 800 | 83 | 63 | 20 | 0 | 0 |
| placement_new | 280 | 7 | 0 | 7 | 0 | 0 |
| static | 800 | 83 | 63 | 20 | 0 | 0 |

## 七、闸门

```
suite: tests=1138 failures=0 errors=0 skipped=0
  cases                    1104
  as-expected              1071
  known-gaps               26
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

## 八、遗留

1. **CWE-590 还剩 126 个静默桶**（流 41：14, 流 44：14, 流 51：14, 流 52：14, 流 53：14, 流 54：14, 流 65：14, 流 81：14, 流 82：14），两种机制：
   * **跨函数**（流 41 / 44 / 51 / 52 / 53 / 54 / 65）：**种类**在调用方，**释放**在被调方
     ⇒ 事实要**过调用边**传过去（现有的跨函数机制按**基名**走，且要求「只有一个写者」）。
   * **虚方法**（流 81 / 82）：经引用 / 指针传给虚方法。
2. **clang 前端仍然读不到放置实参**（R371 的遗留）：那一侧的 placement new 仍被当成普通
   分配，**只会少报，不会误报**。
3. **文件作用域变量的地址**（`&globalVar`）与**形参的地址**（`&param`）仍读不出存储期。
4. `fathom-style` 模块里另有一份 `FreeNonHeapChecker`，本轮没有同步。
