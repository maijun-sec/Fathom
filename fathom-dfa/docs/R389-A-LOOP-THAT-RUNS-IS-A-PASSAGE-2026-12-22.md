# R389：会跑的循环是一段必经的路 —— 循环次数事实 ⇒ 修 CWE-401 流 17 的 14 个误报桶

> 本轮的结论：泄漏是**一条路径**（R386），但 CFG 说不出**哪条路径程序真的走得了**。
> 循环头的「条件为假」那条臂，只有在**循环体跑过之后**才走得到
> ⇒ 补一条**循环次数事实**，让路径判定知道「循环体是必经的一段」。

## 一、缺口：CWE-401 流 17 的 14 个误报桶

R386 把泄漏改成路径判定之后，语料的 **for 循环**流变体（流 17）整族变成误报：

```c
static void goodB2G()
{
    char * data;
    data = NULL;
    for(i = 0; i < 1; i++) {
        data = new char;        /* 分配 */
        ...
    }
    for(k = 0; k < 1; k++) {
        delete data;            /* 释放：恰好跑一次 ⇒ 一定释放 */
    }
}
```

★ 好侧**一定**释放了那块内存 ⇒ 不该报。

⇒ 但引擎报的是「**is not freed on every path to the exit**」。

## 二、机制：CFG 有一条程序走不到的边

循环头的 TAC（实测 dump）：

```
BLOCK for_test_5
    k_0 = loop_phi@for_test_5(k_0@for_exit_4, k_0@for_step_7)
    binop_1 = k_1 < 1
    if binop_1 goto for_body_6 else goto for_exit_8     <-- 这条臂
BLOCK for_body_6
    delete data_2
    goto for_step_7
BLOCK for_step_7
    incdec_1 = k_1 + 1
    goto for_test_5
BLOCK for_exit_8
    return
```

★ CFG 里**有一条从循环头直接到循环出口的边**（条件为假的那条臂）。
★ CFG **没有说**这条边只有在**循环体跑过之后**才走得到。

⇒ R386 的路径判定（`CfgLiveness.reachableAvoiding`）从分配点出发、避开释放块，
⇒ 它顺着这条边走到了 `for_exit_8`（那个块以 `return` 结束）
⇒ 「有一条到出口而没有释放的路径」⇒ **报泄漏**。

★ **这是引擎的缺口，不是语料的缺口**：那条边程序走不到。

## 三、事实：循环跑几次（IR 里已经有了）

R132 的 `LoopInfo` 侧表早就记着 canonical `for` 循环的诱导三元组：

```
// R132-loop: header=for_test_5 body=for_body_6 step=for_step_7 exit=for_exit_8
//             induction=k_0 init=0 bound=1 op=LT step=1
```

⇒ **init / bound / op / step 四个事实** ⇒ 循环的**首次求值**成立与否是**可判定的**：

| 条件 | 首次求值 | 循环体 |
| --- | --- | --- |
| `for (k = 0; k < 1; k++)` | `0 < 1` **真** | **一定跑** |
| `for (k = 2; k < 2; k++)` | `2 < 2` **假** | 一次都不跑 |
| `for (k = 0; k < n; k++)` | `n` 不是字面量 | **不知道** ⇒ 保守 |

⇒ **首次求值成立 ⇒ 循环体是必经的一段 ⇒ 循环出口只能穿过循环体到达。**

## 四、读法：一个形状一个读取器

新读取器：`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/LoopTripCount.java`

| 问 | 答 | 为什么 |
| --- | --- | --- |
| 循环体至少跑一次吗？ | `firstEvaluationHolds` | 路径判定要的是**这个**，不是「跑几次」 |
| 循环跑几次？ | `tripCount` | 附带的能力；计数器**背离**边界时循环**永不结束** ⇒ 次数不是一个数 ⇒ 不知道 |
| 比较的域（signed/unsigned）？ | **不建模** | 只在 init 与 bound **都非负**时用 ⇒ 两种读法一致 |

⇒ 消费点：`CfgLiveness.reachableAvoiding`
⇒ **IR 没变**（`LoopInfo` 早就带着那四个事实）⇒ 两侧前端相同。

## 五、边怎么去掉的

`reachableAvoiding` 里，对每个「循环体一定跑」的循环：

1. **循环体能不能穿过？** —— 从循环体的入口块走到本轮的 step 块，
   避开被禁的块（被禁的块 = 释放块 ∪ R386 的「没拿到侧」∪「死臂」）。
2. 穿得过去 ⇒ **保留**循环头的直退边（循环能跑完，出口还是走得到）。
3. 穿不过去 ⇒ **去掉**循环头的直退边（循环体一定跑，而它一定经过被禁的块
   ⇒ 出口只能穿过它 ⇒ 出口在「避开被禁块」的走法里不可达）。

★ **关键的一致性**：走法与「能不能穿过」用的是**同一个被禁集合**
⇒ 「循环体穿不过去」⇒「走法也过不去」⇒ 去掉那条边**不会**藏掉一条真阳性。

★ 护栏：循环体的入口块或 step 块**不在 CFG 里**时，问题答不了 ⇒ **保留那条边**
（保守方向）。实测（探针 `LoopFactsProbe`，测量范围 5175 个文件）：
**6834 个循环，body/step/header/exit 缺失数全为 0，exit 不是循环头后继的次数也是 0**
⇒ 护栏在语料上是死代码。

## 六、测量

### 六·一、两侧构建

| | 旧侧 | 新侧 |
| --- | --- | --- |
| 引擎 | HEAD | 本轮（`LoopTripCount` ＋ `CfgLiveness`） |
| 前端 | HEAD | HEAD（**本轮 IR 没变**） |
| harness | R387 | R387（相同） |
| 测试树 | 本轮 | 本轮（相同） |

class 摘要：引擎 `CfgLiveness` old=`5f9886af25e9` new=`a2fedbd9da36`（不同）；
`LoopTripCount` 是新文件（旧的没有）；
测试树 3 个类与 `JulietSupport` ⇒ **两侧逐字节相同**。

### 六·二、本轮矩阵格（4 格 × 两态，341 → 345 格）

| 格 | 旧侧 | 新侧 |
| --- | --- | --- |
| `c401-r389-loop-runs-once`（报告半边：边界是**变量** ⇒ 循环可能不跑） | 3 | 3 |
| `c401-r389-loop-runs-zero-times`（报告半边：次数**是 0**） | 3 | 3 |
| `c401-r389-free-under-a-test`（报告半边：释放**在别的条件下**） | 3 | 3 |
| `c401-r389-new-in-a-loop`（报告半边，C++ `new`/`delete`） | 2 | 2 |
| 四格的**安静半边** | **3 / 3 / 3 / 2** | **0 / 0 / 0 / 0** |

★ 安静半边在旧侧**全红** ⇒ 它们钉的正是本轮的能力。
★ 报告半边两侧计数**不变** ⇒ 没有藏掉真阳性。

### 六·三、全矩阵 A/B（706 个半格）

```
cells: 706   SAME 702   CHANGED 4
  CHANGED c401-r389-free-under-a-test-quiet        old=3 new=0
  CHANGED c401-r389-loop-runs-once-quiet           old=3 new=0
  CHANGED c401-r389-loop-runs-zero-times-quiet     old=3 new=0
  CHANGED c401-r389-new-in-a-loop-quiet            old=2 new=0
```

★ **既有格子一个都没动** ⇒ 本轮没有动到别的能力。

### 六·四、语料 A/B（桶级）

| 扫描（注册表） | 家族 | 桶数 | 动了 | ΔTP | ΔFP | ΔFN |
| --- | --- | --- | --- | --- | --- | --- |
| **CWE-401（leak）** | 1 | 1658 | **14** | 0 | **−14** | 0 |
| CWE-404（leak） | 1 | 384 | 0 | 0 | 0 | 0 |
| CWE-773（all） | 1 | 144 | 0 | 0 | 0 | 0 |
| 流 11（all） | 110 | 1603 | 0 | 0 | 0 | 0 |
| 流 11（leak） | 110 | 1603 | 0 | 0 | 0 | 0 |
| **流 17（all）** | 110 | 1603 | **0** | 0 | 0 | 0 |
| 流 17（leak，**跨家族探针**） | 110 | 1603 | 129 | 见下 | | |

★ CWE-401 动的 14 个桶全是 **流 17 的 C++ `new*` 家族**
（`new_char_17` / `new_int_17` / `new_wchar_t_17` / `new_int64_t_17` /
`new_TwoIntsClass_17` / `new_twoIntsStruct_17` / `new_struct_twoIntsStruct_17` /
`new_array_char_17` / `new_array_int_17` / `new_array_int64_t_17` /
`new_array_wchar_t_17` / `new_array_TwoIntsClass_17` / `new_array_twoIntsStruct_17` /
`new_array_struct_twoIntsStruct_17`）
⇒ 每个桶 `FP 1→0`、`TN 0→1` ⇒ **误报归零，真阳性一个没少**
（CWE-401 整体：`FP>0` 桶 324 → 310，`TP=0` 桶 68 → 68）。

★ **流 17 的「并集」扫描（`all`，110 个家族、1603 个桶）零位移**
⇒ 这一轮**没有在任何家族里弄丢真阳性**。

### 六·五、★ 跨家族探针里的「真阳性掉了」不是那个家族掉了

「流 17（leak）」那一行动了 **129** 个桶，看着吓人：

| 家族 | 桶数 | 变化 | 该家族**真实**的注册表 |
| --- | --- | --- | --- |
| CWE-401 | 14 | FP 1→0 | `memoryLeakOnly` ← **就是本轮改的那个** |
| CWE-415 | 14 | FP 1→0 | `doubleFreeOnly` |
| CWE-476 | 1 | FP 1→0 | `nullPointerOnly` |
| CWE-457 | 6 | TP 1→0、FP 1→0 | `uninitReadOnly` |
| CWE-690 | 19 | TP 1→0 | `nullPointerOnly` |
| CWE-762 | 75 | TP 1→0、FP 1→0 | `freeNonHeapOnly` |

⇒ **只有 CWE-401 与 CWE-404 的真实数字会因本轮改动而变**
（这两个家族用 `memoryLeakOnly`）；其余家族压根没跑泄漏检查器，
⇒ 那些桶上的「TP 掉了」是**泄漏检查器的那条发现离开了桶**，不是那个家族丢了真阳性。

⇒ 逐个核实（CWE-762 的 `new_delete_array_char_17`，`all` 注册表）：

```
旧侧：bad  MEMORY_LEAK  "Local allocation alloc in bad is not freed on every path to the exit"
新侧：bad  SUSPICIOUS_PATH  FreeNonHeap  "delete[] called on non-array new allocation: data"
```

★ 旧侧那条发现的**理由是错的**（路径判定说「有一条没释放的路径」，而那条路径不存在），
**结论碰巧是对的**（`new char` 配 `delete[]` 确实是错的释放形式）。
新侧由**对的检查器**用**对的理由**报出来 ⇒ 坏侧仍然报出来，好侧不再报。

⇒ 同样的核实（CWE-690）：新侧坏侧仍有 `NullPtrDereference`（"PointerUse reached MaybeNull"）
⇒ 真阳性由**空指针检查器**保住。

⇒ **并集扫描零位移**就是这件事的全局证据。

### 六·六、模块套件（两侧同一棵测试树）

| 侧 | 找到 | 跳过 | 成功 | 失败 |
| --- | --- | --- | --- | --- |
| 旧侧 | 2733 | 3 | 2722 | **5** |
| 新侧 | 2733 | 3 | 2727 | **0** |

★ 旧侧的 5 红 = **4 个新安静半格** ＋ **矩阵回归方法**
⇒ **新侧全绿不证明新代码起了作用，旧侧在这 5 条上红才证明。**

### 六·七、闸门

见「七、闸门」一节。

## 七、★ 一个引擎缺陷在语料上可能有**两种拼法**，runner 只看得见一种

同一个缺陷（好侧 `goodB2G` 里「释放一定发生」却报成误报）**C 侧与 C++ 侧都在**：

* C 版 `CWE401_Memory_Leak__char_malloc_17.c`：好侧函数叫 `goodB2G`，
  但这个桶的**规范名**是带 CWE 前缀的 `CWE401_Memory_Leak__char_malloc_17_good`
  ⇒ `goodB2G` **既不匹配坏侧也不匹配好侧** ⇒ 那条发现**谁也不算** ⇒ 桶里看不见。
* C++ 版 `CWE401_Memory_Leak__new_char_17.cpp`：函数在命名空间里叫
  `bad` / `good` / `goodB2G` / `goodG2B` ⇒ 桶**没有**带前缀的名字
  ⇒ 短名成为规范名 ⇒ `goodB2G` 落在好侧 ⇒ **FP = 1**。

⇒ **语料数字是引擎缺陷的「下界」**：runner 归属看不见的那一半，引擎照样在报。
⇒ 修引擎时**两种拼法都要看**，别只看桶数。

## 八、闸门

```
suite: tests=1256 failures=0 errors=0 skipped=0
  cases                    1222
  as-expected              1189
  known-gaps               26
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

★ `cases` 1214 → 1222（+8 ＝ 本轮 4 格 × 两态），
`as-expected` 1181 → 1189（+8），`known-gaps` / `known-false-positives` **不变**
⇒ 本轮没有把任何一个欠账写成「已预期」。

## 九、本轮没做的

* **性能**：本轮给路径判定加了「循环体能不能穿过」的走法（每个循环一次 BFS）。
  用 CWE-401（leak）这个归因驱动做交替 min-of-N 计时：

  | | min | median | max |
  | --- | --- | --- | --- |
  | 旧侧 | 0.571 min | 0.630 min | 2.045 min |
  | 新侧 | 0.579 min | 0.619 min | 0.950 min |

  min-to-min **+1.4%**、median-to-median **−1.7%**。
  ⇒ 但**同侧对同侧**（同一份 class、同一台机器）的噪声底是
  **min-to-min +14.4% / median-to-median −5.1%**（同一份代码的 6 次耗时落在
  0.455 ~ 0.633 min 之间）
  ⇒ **两侧的差别远小于噪声底 ⇒ 端到端测不出差别**（不打印百分比当结论）。
* 循环**跑几次**的精确值目前只用来回答「至少一次」；
  「这个循环恰好跑 N 次 ⇒ 第 N 次迭代里释放的东西一定被释放」这类
  **迭代级**事实还没做。
* **非 canonical 循环**（`while` / `do-while` / range-for / `for(;;)`）
  仍然没有次数事实 ⇒ R386 钉住的 `while` 静默保持不变。
* 计数器**背离**边界时循环**永不结束**（`for (i = 0; i < 10; i--)`）：
  本轮只用「首次求值成立 ⇒ 循环体必经」处理它，
  没有单独建模「出口永不可达」。
* 「分配的值被**非分配**的值覆盖」（`data = other;`）这个形状仍然不报
  （R388 文档里留下的那一项）。
