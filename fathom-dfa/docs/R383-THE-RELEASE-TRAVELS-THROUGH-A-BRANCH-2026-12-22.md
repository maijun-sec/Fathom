# R383：释放穿过一个分支

> 本轮的结论：**一次释放可以不走参数，走一个分支**。
> ⇒ 第一次释放在**一条路径**上，第二次释放的是**两条路径合并出来的值**；
> ⇒ 而「另一条路径上的重新分配」**不发生在**这次释放之后，
> ⇒ 「同一个分支的两个臂里各释放一次」也**不是**重复释放。
> ⇒ 两个判据都关于**路径**，而原来的两个判据都只看**指令流**。

## 一、缺口：流 12 整族沉默（而且好侧在误报）

语料自己给这一族起了名字：**流 12**「Control flow: if(globalReturnsTrueOrFalse())」：

```c
void bad()
{
    char *data = NULL;
    if (globalReturnsTrueOrFalse())
    {
        data = (char *)malloc(100);
        free(data);              /* ★第一次释放（只在这条路径上） */
    }
    else
    {
        data = (char *)malloc(100);
    }
    if (globalReturnsTrueOrFalse())
    {
        free(data);              /* ★第二次释放：释放的是合并出来的值 */
    }
}
```

好侧两个孪生各只释放一次（goodB2G：第一次释放在**两个**臂里、合并值不释放；
goodG2B：两个臂里都不释放、只释放合并值）⇒ 不该报。

★**这一族当时是「20 个桶一个都不报，但其中 14 个桶在好侧报错」**：
坏侧全沉默（漏报）+ 好侧 14 桶误报 ⇒ 引擎在这一族上**两个方向都错**。

## 二、机制：两个事实，都关于路径

实测的 TAC（R383 的探针，语料真实文件，C++ 变体）：

```
function bad
    if_then_1: Alloc  alloc_0 = new char()
    if_then_1: Assign data_2 = alloc_0
    if_then_1: Free   : delete data_2          ← 第一次释放
    if_else_2: Alloc  alloc_1 = new char()
    if_else_2: Assign data_3 = alloc_1
    if_merge_3: Phi   : data_4 = phi(data_2@if_then_1, data_3@if_else_2)
    if_then_4: Free   : delete data_4          ← 第二次释放（合并出来的值）
```

⇒ 第二次释放的值是**两个 incoming 的合并**，其中一个 incoming（`data_2`）
**已经释放过** ⇒ 「可能释放了同一块两次」。

### 事实 A：另一条路径上的重新分配，不发生在这次释放之后

原来的判据（「变量在第一次释放之后被重新分配 ⇒ 两次释放的是两块」）是
**按指令流**走的：

```java
// 旧：seenFirstFree 之后出现的任何重新分配都算数
```

而 `data_3 = alloc_1` 在**指令流里**排在 `free data_2` 之后（另一个臂），
在**路径上**却排在它之前（两个臂互斥）⇒ 判据把「另一条路径上的分配」
当成了「这次释放之后的分配」⇒ 两次释放被当成两块不同的内存 ⇒ 坏侧沉默。

⇒ 修法：**重新定义只有在「释放之后、并且能在路径上到达」时才算数**。

### 事实 B：同一个分支的两个臂里各释放一次，不是重复释放

好侧 goodG2B 的两个 `delete data_4` 分别在 `if_then_4` 与 `if_else_5`：
两个臂互斥 ⇒ 只跑一个 ⇒ 不是重复释放。

★**原来的互斥判据看不见这件事**，原因是**键碰撞**：
`TacInstruction.Free` 是 **record** ⇒ 两条 `delete data_4` **值相等**，
而「这条指令在哪个块里」那张表按**值**做键 ⇒ 后者覆盖前者 ⇒
两条释放看起来在**同一个块**里 ⇒ 互斥判据判成「不互斥」⇒ 好侧误报。

（C 变体的 `free(data)` 是 `Call`，两条调用的**目标不同**（`call_9`/`call_10`）
⇒ 不相等 ⇒ 不碰撞 ⇒ C 变体当时没有这条误报 ⇒ **误报正好是 14 个 C++ 桶**。）

## 三、修法：一个共享读取器 + 一张表换成 identity 键

### 共享读取器（`MemoryOps`，IR 内存操作的唯一读取器）

```java
// MemoryOps: R383
public record Redefinition(TacInstruction at, TacOperand source) { }
public static List<Redefinition> redefinitionsAfter(TacFunction fn,
        CfgLiveness cfg, TacInstruction release, TacOperand.TacVar v)
```

* 「释放之后重新定义了这个名字」这个形状**只有一份读取器**：
  `DoubleFreeChecker` 的两条判据（**重新分配**与**置 NULL**）都问它，
  不要各写一份。
* 读取器问 CFG：**重新定义所在的块能从释放所在的块到达吗**？
  到达不了（另一个臂）⇒ 不算「释放之后」。
* 指令流里的**先后**仍然保留（释放之前的重新定义不算），
  而 **CFG 答不出来时算**（答案不明不能藏缺陷）。

### `CfgLiveness`：指令→块的那张表改成 identity 键

```java
// R383: an IDENTITY map, not a LinkedHashMap.
private final Map<TacInstruction, String> blockOfInstruction =
        new java.util.IdentityHashMap<>();
```

★指令是 record ⇒ **按值相等**；任何以指令为键的表都会让**两条等值指令**
共用一个键。`DoubleFreeChecker.indexInstructions` 早就是 identity map
（R273 的注释里写着这件事），而 `CfgLiveness` 这张表不是 ⇒ **两张表对
同一条指令给出不同的块** ⇒ 互斥判据失效。

## 四、用例：4 格 × 报告/安静两半

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R383MatrixCases.java`

| 格子 | 旧侧 | 新侧 |
| --- | --- | --- |
| `c415-r383-branch-merge-quiet` | 0 | 0 |
| `c415-r383-branch-merge-report` | 0 | 1 |
| `c415-r383-mutually-exclusive-quiet` | 1 | 0 |
| `c415-r383-mutually-exclusive-report` | 1 | 1 |
| `c415-r383-null-in-other-arm-quiet` | 0 | 0 |
| `c415-r383-null-in-other-arm-report` | 0 | 1 |
| `c415-r383-realloc-after-quiet` | 0 | 0 |
| `c415-r383-realloc-after-report` | 1 | 1 |

* **旧侧恰好红在 3 格上**：2 个报告半边（新能力：另一条路径上的分配/置 NULL
  不再压掉重复释放）+ 1 个**安静**半边（旧侧的误报：两个臂里的两次释放）。
* 第一格是**语料形状**（流 12），安静孪生：**第一个臂不释放**那块内存。
* 第二格用 **C++ 的 `delete`**（两条 `Free` 指令**值相等**⇒旧侧碰撞），
  安静孪生把第二次释放挪进**另一个臂**。
* 第三格钉**同一条路径上的重新分配**：两次释放还给的是两块 ⇒ 不报
  （**回归钉**，两侧都绿）。
* 第四格钉**另一个臂上的 NULL**：它不发生在这次释放之后 ⇒ 第二次释放
  还给的是那块内存 ⇒ 报；安静孪生把 NULL 放在**释放之后的路径上**。

## 五、模块套件（两侧）

两侧跑**同一个** runner（把 `checkers.juliet` 包与两个整族扫描语料的语料跑批类排除
掉——它们不是单元测试，而且在这台机器上会把 JVM 拖到被外部终止）。

新侧：

| 模块 | 找到 | 跳过 | 成功 | 失败 |
| --- | --- | --- | --- | --- |
| fathom-dfa | 2688 | 3 | 2682 | 0 |
| fathom-main | 105 | 0 | 105 | 0 |

旧侧：

| 模块 | 找到 | 跳过 | 成功 | 失败 |
| --- | --- | --- | --- | --- |
| fathom-dfa | 2688 | 3 | 2678 | 4 |
| fathom-main | 105 | 0 | 105 | 0 |

旧侧红在：**4 个失败**（本轮的新格子 + 读它们的矩阵回归方法），
其余逐条相同。新侧 0 个失败。

## 六、语料 A/B（真实 runner、逐桶）

旧侧 = HEAD（`341d72e`）的**引擎**（本轮只改了检查器、共享读取器与 CFG 表，
前端没动 ⇒ 旧侧的前端就是 HEAD 的前端），新侧带本轮改动；
两侧跑**同一个 runner**、**同一组家族**、**同样的采样**。

会动的家族：

* **CWE-415**（double free 注册表）——本轮的靶子，**全桶**；
* **CWE-590 / CWE-762 / CWE-761**（free 注册表）——**共用释放摘要**
  ⇒ 原则上会动，跑出来是**零位移**才算干净；
* **CWE-401**（leak 注册表）——对照组。

```
  CWE-415                     962 buckets  SAME   942 CHANGED   20   TP +20  FP −14  FN −20  TN +14
  CWE-590                     383 buckets  SAME   383 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-762                     275 buckets  SAME   275 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-401                      23 buckets  SAME    23 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-761                     192 buckets  SAME   192 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  total                      1835 buckets  SAME  1815 CHANGED   20   TP +20  FP −14  FN −20  TN +14
  CWE-415 by flow (the flows that moved or that have a gap):
    flow 12      20 buckets  SAME     0 CHANGED   20   old silent   20  new silent    0  old FP   14  new FP    0
    flow 72      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 73      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
```

| **CWE-415** | all buckets | 962 | 942 | 20 | +20 | −14 | −20 | +14 |
| CWE-590 | stride 7 | 383 | 383 | 0 | 0 | 0 | 0 | 0 |
| CWE-762 | stride 13 | 275 | 275 | 0 | 0 | 0 | 0 | 0 |
| CWE-401 | stride 74 | 23 | 23 | 0 | 0 | 0 | 0 | 0 |
| CWE-761 | stride 3 | 192 | 192 | 0 | 0 | 0 | 0 | 0 |
| **合计** | — | **1835** | **1815** | **20** | +20 | −14 | −20 | +14 |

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
| 12 | 20 | 0 | 20 | 20 | 0 | 14 | 0 |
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
| 45 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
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
| 68 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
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
重放流 12 的桶，按**函数名**给每一条 finding 归类：

| | 旧侧 | 新侧 |
| --- | --- | --- |
| 桶数 | 20 | 20 |
| **静默**的桶 | **6** | **0** |
| 有坏侧 finding 的桶 | 0 | 6 |
| 有好侧 finding 的桶 | 0 | 0 |
| 落在**坏侧**函数上的 finding | 0 | 6 |
| 落在**好侧**函数上的 finding | 0 | 0 |
| 每桶 finding 数直方图 | `{0=20}` | `{0=14, 1=6}` |

**两条读法都要读**（R374 的遗留：探针的 qualified 路径不回退短名）：

| 读法 | 旧侧 坏/好 | 新侧 坏/好 |
| --- | --- | --- |
| OLD rule（普通名） | 0 / 14 | 20 / 0 |
| NEW rule（qualified 名） | 0 / 0 | 6 / 0 |

⇒ 引擎层：**落在好侧函数上的 finding 必须一条不多**。

## 八、闸门

```
suite: tests=1216 failures=0 errors=0 skipped=0
  cases                    1182
  as-expected              1149
  known-gaps               26
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

## 九、遗留

1. **「释放之后的重新定义」只在同一函数里看**：跨函数把已释放的值写回同名
   变量的形状仍不报。
2. **「另一条路径上的分配」只按**块**判**：更细的路径条件（同一个块里的
   分支）仍按块序处理。
3. **释放的是 phi 值时，靠的是**基名**兜底（`data_2` 与 `data_4` 同名）
   ⇒ **指针身份**仍没有穿过 phi（堆模型不穿 phi）。
4. **`UseAfterFreeChecker` / `UseAfterFreeNarrowChecker` 各有自己的一份
   `isReallocatedAfter`**：本轮只把**重复释放**这一侧换成了共享读取器，
   那两份仍是旧的按指令流走的读法（四份读取器漂移的欠账少了一份）。
5. **CWE-415 还剩的静默桶**分属别的机制：容器（流 72 / 73）。
6. `fathom-style` 模块里另有一份 `FreeNonHeapChecker`，本轮没有同步。
7. **文件作用域变量的地址**（`&globalVar`）与**形参的地址**（`&param`）仍读不出存储期。
