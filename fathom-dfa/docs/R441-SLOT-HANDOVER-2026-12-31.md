# R441：调用方交出去的是**槽**，不是指针

> 轮次：R441。日期：2026-12-31。上一轮：[R440](./R440-ADDRESS-USE-2026-12-31.md)
> 主题：`badSink(&data)` 交出去的是**指针变量自己那个槽**，
> 被调方从那个槽里**读出**指针、然后**用它**。
> ⇒ 槽在块被释放之后**还活着**，所以「交出去」本身**不是**缺陷；
> 缺陷是**被调方对那个值的使用**。
> ★ 本轮只修**一条**机制：**把一个已释放指针的槽交给被调方，而被调方用了它**。
> **IR 不动**，**规则不动**。

## 1. 观察：交出去的是槽

### 1.1 症状（Juliet 自己的形状，`CWE416_Use_After_Free__malloc_free_char_63a.c` / `_63b.c`）

```c
/* _63a.c —— 调用方 */
data = (char *)malloc(100*sizeof(char));
free(data);                                          /* ★ 释放 */
CWE416_Use_After_Free__malloc_free_char_63b_badSink_0(&data);   /* ★ 交出去的是「槽」 */

/* _63b.c —— 被调方 */
void CWE416_Use_After_Free__malloc_free_char_63b_badSink(char ** dataPtr) {
    char * data = *dataPtr;      /* ★ 从槽里读出指针 */
    printLine(data);             /* ★ 使用 */
}
```

⇒ 引擎**安静**（旧侧探针：**0** 条）。

### 1.2 读出来的 TAC（`TacDump`）

```
FUNCTION CWE416_Use_After_Free__malloc_free_char_63_bad
    call_4 = free_0(data_2)
    call_5 = CWE416_Use_After_Free__malloc_free_char_63b_badSink_0(&data)

FUNCTION CWE416_Use_After_Free__malloc_free_char_63b_badSink  params=[dataPtr_0]
    deref_0 = *(dataPtr_0)        ← ★ 被调方从槽里读出指针
    data_0 = deref_0
    call_0 = printLine_0(data_0)  ← ★ 使用
```

★ 调用方的实参是 `&data` —— `AddressOf("data","")`：**路径为空**
⇒ 它是**那个槽**，**不是**块里面的位置。
⇒ R440 那一轮**故意**跳过它（报它就是**误报**：槽还活着）。

### 1.3 三个孪生兄弟决定了判据在**哪一边**

| 被调方 | 调用方 | 是不是缺陷 |
| --- | --- | --- |
| `badSink`：读出槽里的指针并**用它** | **释放过** | **是** |
| `goodG2BSink`：读出槽里的指针并**用它** | **没释放** | 否 |
| `goodB2GSink`：读出槽里的指针，**不用它** | **释放过** | **否** |

★ 第三个孪生是关键：它**读**了那个槽，但**没有用**那个值 ⇒
它**没有碰**那块内存 ⇒ 交出去**不构成**缺陷。
⇒ 判据**必须**是「**被调方用了它**」，而且这个判断**只能**在**被调方**那一侧做。

### 1.4 机制

| 事实 | 在哪一侧 |
| --- | --- |
| 调用方的 `data` **被释放过** | 调用方（已有的释放集合） |
| 被调方**从形参里读出**一个值并**用它** | 被调方（新的摘要） |
| 两边**在这一次调用上**对上 | 调用点 |

## 2. 诊断与修法

### 2.1 诊断表

| # | 诊断 | 位置 |
| --- | --- | --- |
| ① | 检查器只问「**这个变量**被释放过吗」⇒ 一个**槽**（`&data`）不是那个变量 | `checkers/memory/UseAfterFreeChecker` |
| ② | 「**被调方从形参里读出的值，它用了吗**」这个摘要**没有** | `analyze/pointer` |
| ③ | 共享读取器 `ParamReads` 已经知道「这个变量是从**哪个形参的哪个位置**读出来的」 | `analyze/ParamReads`（R295/R317） |

### 2.2 修法（**一个新读取器**，**一处接上**）

**① 被调方的摘要**（`analyze/pointer/ParamUses`）

```java
public static Set<Integer> usedReadParams(TacFunction fn)
```

★ **读出**：值位于形参**下面一层**（`*p`，路径是 `deref`）⇒
`ParamReads` 已经会算（拷贝**带着**来源的值 ⇒ `char *d = *p;` 里的 `d` 也是）。
★ **使用**：值出现在**碰内存**的位置上——被 load / store 穿过、被指针算术指着、
被成员或元素读出来、或者**被一个调用收到**。
★ **拷贝不算使用**：`char *d = *p;` 只是把值从槽里搬进变量，**什么也没碰**。
★ 这条摘要是**被调方自己**的性质 ⇒ **不需要**调用图，**不需要**不动点。

**② 检查器接上**（`UseAfterFreeChecker`）

```java
private void checkUseOfSlot(DfaState s, TacOperand.AddressOf leaf,
                            LiveVariable live, int argIndex) {
    GlobalFunctionId calleeId = calleeByCall.get(s.instruction());
    ...
    if (!usedReadParams(calleeId, callee).contains(argIndex)) return;
    TacOperand.TacVar tv = live.at(leaf.baseName(), s.instruction());
    ...
    checkUseOfTacVar(s, tv);      // 后面那套判断一个字都不用改
}
```

★ R440 的 `checkUseOfAddress` **只多了一支**：路径为空 ⇒ 走**槽**这条路，
路径不为空 ⇒ 走 R440 那条路。
★ **发现落在调用方**（`r441_writer` / `..._63_bad`）⇒
它就是那个**把释放和交付合在一起**的函数 ⇒ 桶级归属算 **TP**。

### 2.3 位置纪律：发现落在**坏函数**上

本轮的报告落在 `CWE416_Use_After_Free__malloc_free_char_63_bad`
（**调用方**）⇒ 桶里那一行算 **TP**。

## 3. 测量

### 3.1 探针（自写用例，**两侧**对照）

`tmp/r441/case_slot_*.c`，`UafFindings` 探针：

| 形状 | 旧侧（R440） | 新侧（R441） |
| --- | --- | --- |
| `case_slot_handover` + `case_slot_handover_callee`：释放后把**槽**交给被调方，被调方**读出并使用** | **0** | **1** |
| `case_slot_live` + 被调方：同上，但调用方**没有释放** | 0 | 0 |
| `case_slot_unused`：释放后把**槽**交给被调方，被调方**读出但不用** | 0 | 0 |

**Juliet 的文件**（`--header`，两个文件注册进**同一个** store）：

```
CWE416_Use_After_Free__malloc_free_char_63a.c + _63b.c
  旧侧：FINDINGS: 0
  新侧：FINDINGS: 1
    CWE416_Use_After_Free__malloc_free_char_63_bad  kind=SUSPICIOUS_PATH  rule=UseAfterFree

CWE416_Use_After_Free__malloc_free_char_64a.c + _64b.c（中间隔一个 void *）
  新侧：FINDINGS: 1
    CWE416_Use_After_Free__malloc_free_char_64_bad  kind=SUSPICIOUS_PATH  rule=UseAfterFree

CWE416_Use_After_Free__new_delete_struct_63a.cpp + _63b.cpp（C++ 命名空间）
  新侧：FINDINGS: 1
    bad  kind=SUSPICIOUS_PATH  rule=UseAfterFree
```

⇒ 发现**落在调用方**（`..._63_bad` / `bad`）⇒ 桶里那一行算 **TP**。
⇒ 同一批文件里的 `goodG2B` / `goodB2G`（调用方不释放 / 被调方不用）**都没有**发现。

### 3.2 模块套件（`fathom-dfa`，两侧共用**同一份** test-classes）

| 侧 | tests found | skipped | aborted | successful | failed |
| --- | --- | --- | --- | --- | --- |
| 旧侧（R440 引擎） | 3272 | 3 | 3 | 3262 | **4** |
| 新侧（R441 引擎） | 3272 | 3 | 3 | **3266** | **0** |

旧侧那 4 条红**全部**是本轮的新能力：

1. `c416-r441-slot-handover-report`
2. `c416-r441-slot-unused-report`
3. `c416-r441-slot-void-report`
4. `theHundredAndTwentySixthEditionCellsAreGreen`（矩阵测试，**停在第一个红格**）

⇒ **旧侧对照**成立：新用例在 HEAD 引擎上**确实失败**。

### 3.3 能力矩阵（**两侧**逐格对照）

```
cells: 1026   SAME 1023   CHANGED 3
  CHANGED c416-r441-slot-handover-report   old=0 new=1
  CHANGED c416-r441-slot-unused-report     old=0 new=1
  CHANGED c416-r441-slot-void-report       old=0 new=1
```

★ 变的三格**全是**本轮的**报告半边**；三个**安静半边**两侧都是 0。
矩阵格数 502 → **505**（`MATRIX_CELLS`）。

### 3.4 闸门（mini-case 基线）

```
suite: tests=1623 failures=0 errors=0 skipped=0
  cases                    1589   (1583 → 1589)
  as-expected              1559   (1553 → 1559)
  known-gaps                23    (不变)
  known-false-positives      7    (不变)
GATE PASSED: the suite is green and nothing moved
```

★ **known-gaps 23 不变、known-FP 7 不变** ⇒ 本轮**没有**把任何一条
「已知的沉默」或「已知的误报」改成新的样子。


### 3.5 普查（**14 个家族**，两侧对照）

口径：每个家族**一个 JVM**；两侧跑**同一个** runner、**同一份**非引擎类，
只有引擎代码不同；旧侧的普查文件**逐字节复跑**（口径检查 **IDENTICAL**）。

| 家族 | 桶 | TP 旧 | TP 新 | FP 旧 | FP 新 | ΔTP | ΔFP |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **CWE416_UAF** | 459 | 418 | **454** | 0 | 0 | **+72** | **+0** |
| CWE247_ALL | 18 | 18 | 18 | 0 | 0 | 0 | 0 |
| CWE256_ALL | 96 | 96 | 96 | 44 | 44 | 0 | 0 |
| CWE390_ALL | 90 | 90 | 90 | 18 | 18 | 0 | 0 |
| CWE400_ALL | 720 | 720 | 720 | 327 | 327 | 0 | 0 |
| CWE427_ALL | 480 | 480 | 480 | 230 | 230 | 0 | 0 |
| CWE459_ALL | 36 | 36 | 36 | 0 | 0 | 0 | 0 |
| CWE506_ALL | 158 | 158 | 158 | 0 | 0 | 0 | 0 |
| CWE534_ALL | 36 | 36 | 36 | 0 | 0 | 0 | 0 |
| CWE606_ALL | 480 | 480 | 480 | 220 | 220 | 0 | 0 |
| CWE675_ALL | 192 | 165 | 165 | 72 | 72 | 0 | 0 |
| CWE773_ALL | 144 | 138 | 138 | 49 | 49 | 0 | 0 |
| CWE775_ALL | 144 | 144 | 144 | 50 | 50 | 0 | 0 |
| FLOW17_ALL（混合树） | 1603 | 1593 | 1593 | 403 | 403 | 0 | 0 |
| **合计** | **4656** | 4572 | **4608** | 1413 | 1413 | **+72** | **+0** |

★ **只有 CWE-416 动了**，其余 **13 个**家族（含 1603 桶的混合树 FLOW17）**逐位相同**。
★ **丢 TP 0 / 丢 FP 0** ⇒ 本轮没有把任何一条已有的判定弄丢。
★ 口径检查：**IDENTICAL**（旧侧复跑与上一轮逐字节相同）。

**动了的 36 个桶**（`dTP=+2 dFP=+0`，每个桶两个拼写 `_a` / `_b`）：

```
malloc_free_{char,int,long,int64_t,wchar_t}_{63,64}
new_delete_{char,class,int,long,int64_t,struct,wchar_t}_{63,64}
new_delete_array_{char,class,int,long,int64_t,wchar_t}_{63,64}
```

★ **全部**是本轮那个形状（`_63` = 槽交接，`_64` = 中间隔一个 `void *`）。
⇒ 引擎层是 **36 个桶各 1 条发现**；runner 按**桶**归属 ⇒
**+72 个 TP 行**、**+0 个 FP 行**。

**仍然沉默的 5 个桶**：

```
CWE416_Use_After_Free__malloc_free_struct_63
CWE416_Use_After_Free__malloc_free_struct_64
CWE416_Use_After_Free__new_delete_array_struct_63
CWE416_Use_After_Free__new_delete_array_struct_64
CWE416_Use_After_Free__operator_equals_01
```

★ 前 4 个的**被调方**的使用本身是**地址形状**
（`printStructLine_0(&data[0])`）⇒ `ParamUses` 的「使用」白名单只认**变量操作数**
⇒ 它**不认**这个使用 ⇒ 那是**另一个机制**（见 §5）。
★ 最后一个是**另一个形状**。

**没有跑的家族**：`_OOB` 五个、`_NULL` 两个、free / leak 家族 ——
它们的 registry **不挂** use-after-free 检查器 ⇒ 本轮**原理上不会动** ⇒ 不跑。

### 3.6 性能

**噪声底**（旧侧**对**旧侧，同一台机器、同一批文件、交替跑）：

```
inert run 1: 0.20 min   run 2: 0.19 min   run 3: 0.20 min
max-over-min   4.1%
median-to-min  3.2%
```

**两侧**（CWE416_UAF 家族，旧侧 / 新侧交替，各 5 次）：

```
old side: min 0.18  median 0.23  max 0.26
new side: min 0.19  median 0.20  max 0.31
min-to-min      +5.0%
median-to-median -13.8%
```

★ **测不出差别**。
★ 判据：两个差值（+5.0% / −13.8%）都**落在**噪声底那条带子里
（4.1% / 3.2%）⇒ 差值本身是噪声。
★ 而且**方向相反**（一个慢 5%、一个快 13.8%）⇒ 没有任何可解释的效应
⇒ 这台机器上还有别的会话在抢 CPU（Plumb 的 JVM 在跑）⇒ 端到端**不可测**。
★ 结论：**本轮没有可测量的性能影响**（不是「没有影响」，是「测不出来」）。


## 4. 留账

1. **「被调方用了它」这个判据是一张白名单**：值出现在**碰内存**的位置上
   （被 load / store 穿过、被指针算术指着、被成员或元素读出来、
   或者**被一个调用收到**）⇒ 才算「用了」。
   ⇒ 一个只**比较**那个指针（`if (*p == NULL)`）的被调方**不算**用它
   ⇒ 那条比较**没有**碰那块内存 ⇒ **不报**（这是对的）。
2. **摘要只有一跳**：被调方**自己**读了形参并用了那个值。
   如果被调方把读出来的值**再交给另一个函数**，而那个函数才用它 ⇒
   看不见 ⇒ **闭包**是**另一轮**。
3. **释放必须在调用方那一帧**：调用方**自己**释放的（局部的）、
   或者调用方**交给别人释放**的（跨函数的）都算；
   被调方自己把那个值释放掉 ⇒ **另一个机制**。
4. **4 个 `*_struct_{63,64}` 桶仍然沉默**：它们的被调方长这样——

   ```c
   twoIntsStruct * data = *dataPtr;
   printStructLine(&data[0]);      /* ← 使用是「地址形状」 */
   ```

   ⇒ 这个使用**不是**变量操作数，而是**一个地址**（`&data[0]`）
   ⇒ `ParamUses` 的白名单只认**变量操作数** ⇒ 不认它
   ⇒ 需要把 **R440 的地址形状**接进被调方摘要。
   ★ 这是**另一个机制**（按「一个机制一轮」留给下一轮）。
5. `operator_equals_01`（**1 个桶**）仍然沉默 ⇒ 另一个形状，留着。

## 5. 下一轮

**候选一（首选）**：把 **R440 的地址形状**接进被调方摘要 ——
被调方对读出来的值**取地址**再用（`printStructLine(&data[0])`）⇒
那是**同一个家族里剩下的 4 个桶**。
⇒ 机制：被调方的「使用」白名单要认**地址操作数**
（用 `AddressOfResolver.addressLeaf` 把地址还原成 (基名, 路径)，
再问那个基名是不是从形参读出来的那个变量）。

**候选二**：把「被调方用了它」这个摘要**做成闭包**——
被调方把读出来的值交给另一个函数、那个函数才用它 ⇒ 同一族。

**候选三**：**重复释放**那一侧有没有同样的形状？——
「把一个槽交给被调方，被调方把它释放了两次」。

**候选四**：换一个**漏洞类 × 分析能力**的组合。
CWE-416 家族在本轮之后只剩 **5 个**沉默的桶 ⇒ 这一族基本走完，
下一轮该看别的组合（例如**缓冲区溢出 × 指向分析**）。

