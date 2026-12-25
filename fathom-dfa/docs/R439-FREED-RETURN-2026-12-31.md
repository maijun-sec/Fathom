# R439：被调方释放了它返回的值 ⇒ 调用方拿到的是**已释放**的指针

> 轮次：R439。日期：2026-12-31。上一轮：[R438](./R438-FREE-CLOSURE-2026-12-31.md)
> 主题：释放**发生在被调方里面**，而**被调方把那个值返回了** ——
> 调用方拿到的是一块**已经释放**的内存，调用方再用它 ⇒ **释放后使用**。
> ★ 本轮只修**一条**机制：**「这次调用的结果」是不是**已经释放**的值。
> **IR 不动**，**规则不动**，**已有的释放摘要不动**（R438 的闭包不动）。

## 1. 观察：被调方释放了它返回的值

### 1.1 症状（Juliet 自己的形状，`CWE416_Use_After_Free__return_freed_ptr_01.c`）

```c
static char * helperBad(char * aString) {
    char * reversedString = (char *) malloc( ... );
    ...
    free(reversedString);        /* ★ 释放 */
    return reversedString;       /* ★ 返回那个已经释放的指针 */
}

void CWE416_Use_After_Free__return_freed_ptr_01_bad() {
    char * reversedString = helperBad("BadSink");
    printLine(reversedString);   /* ★ 释放后使用 */
}
```

⇒ 引擎**安静**（旧侧探针：**0** 条）。

### 1.2 读出来的 TAC（`TacDump`）

```
FUNCTION helperBad
    call_4 = free_0(reversedString_1)
    return reversedString_1          /* ★ 释放之后又返回它 */

FUNCTION CWE416_Use_After_Free__return_freed_ptr_01_bad
    call_0 = helperBad_0("BadSink")
    reversedString_0 = call_0        /* ★ 调用方拿到的就是这个值 */
    call_1 = printLine_0(reversedString_0)   /* ★ 使用 */
```

### 1.3 机制：释放**在别的帧里**，而且**跟着返回值回来了**

R438 修好之后，UAF 检查器知道「**被调方释放了哪些形参**」——
那是**形参**上的事实。而这里的释放**不在形参上**：
被调方释放的是它**自己的局部变量**，然后**把它返回**。

⇒ 事实是「**这次调用的结果**是**已释放**的值」。
⇒ 而**调用图**是唯一知道这件事的地方（释放发生在被调方体内）。

**重复释放那一侧早就知道这件事**：R376 的
`MemoryOps.releasesReturnedValue(callee)` 就是这个问题，
重复释放检查器用它判「调用方随后释放这个值 ⇒ 第二次释放」。
**释放后使用这一侧没有问过它。**

## 2. 诊断与修法

### 2.1 诊断表

| # | 诊断 | 位置 |
| --- | --- | --- |
| ① | UAF 检查器只问「被调方释放了哪些**形参**」，**不问**「被调方释放了它**返回**的值吗」 | `checkers/memory/UseAfterFreeChecker`（`buildInterProcFreesMap`） |
| ② | 共享读取器 `MemoryOps.releasesReturnedValue` **已经**回答了这个问题（重复释放那一侧在用） | `analyze/pointer/MemoryOps`（R376） |
| ③ | 「这次调用的结果**被哪些变量持有**」这张表是**重复释放检查器自己**的私有表 ⇒ 两边各写一份 ⇒ 会漂 | `checkers/memory/DoubleFreeChecker`（`buildCalleeFreedResultMap`） |

### 2.2 修法（**一处新事实**，**一张表提到共享处**）

**① 新事实**：一次调用的结果**已经释放** ⇒ 调用方**持有**它的每个变量
（结果本身、它被**赋值**给谁、它又被**cast**给了谁）**都是已释放的值**。

```java
private Map<TacOperand.TacVar, List<InterProcFree>> buildReturnedFreedMap(
        TacFunction fn, DfaFunctionState fs) {
    ...
    if (!releasesReturnedValue(cs.callee(), callee)) continue;
    TacOperand target = MemoryOps.targetOf(callIns);
    if (!(target instanceof TacOperand.TacVar tv)) continue;
    // The value the call produced is already released.
    out.computeIfAbsent(tv, k -> new java.util.ArrayList<>())
            .add(new InterProcFree(cs.callee(), callIns));
    // And so is every copy of it.
    for (MemoryOps.Holder h : MemoryOps.holdersOf(fn, tv, uses,
            RETURNED_FREED_DEPTH)) {
        out.computeIfAbsent(h.var(), k -> new java.util.ArrayList<>())
                .add(new InterProcFree(cs.callee(), h.definedBy()));
    }
    ...
}
```

★ 释放的位置 = **那个变量被定义的那条指令**：
结果本身 ⇒ 调用的那一条；副本 ⇒ 赋值 / cast 的那一条。
⇒ 「使用在定义之后」正是 UAF 的形状。

**② 共享读取器**（`MemoryOps`）：

| 新读取器 | 回答什么 |
| --- | --- |
| `sourceUses(fn)` | 哪些指令**拿一个变量当源**（赋值 / cast） |
| `holdersOf(fn, value, uses, depth)` | **哪些变量持有**这个值（跟着赋值 / cast 走） |

★ **cast 不产生新的对象**（R437）⇒ cast 出来的变量**持有**同一个值 ⇒
**也是**已释放的 ⇒ 沿着 cast 走是**必须**的，不是**可选**的。
★ 走多深**有上限**（`RETURNED_FREED_DEPTH = 4`）⇒ 链太长就**截断**
（**只少报**，不**多报**）。
★ 重复释放检查器那张私有表**删掉**，改用**同一个**读取器
⇒ 两边**不会**再漂。

### 2.3 位置纪律：发现落在**坏函数**上

规则的归属是**桶级**的：发现**落在哪个函数**上，决定它算 TP 还是 FP。
本轮的报告落在 `CWE416_Use_After_Free__return_freed_ptr_01_bad`
（**调用方**），**不是** `helperBad` ⇒ 桶里那一行算 **TP**。
（落在 `helperBad` 上会算 **OTHER**，桶**不动**。）

## 3. 测量

### 3.1 探针（自写用例，**两侧**对照）

`tmp/r439/case_*.c`，`UafFindings` 探针（`useAfterFreeOnly()` 注册表）：

| 形状 | 旧侧（R438） | 新侧（R439） |
| --- | --- | --- |
| `case_freed_return`：被调方释放并返回，调用方**用**它 | **0** | **1** |
| `case_freed_return_quiet`：同上，但调用方**不用**它 | 0 | 0 |
| `case_freed_return_cast`：结果**经过 cast** 再用 | **0** | **1** |
| `case_live_return`：被调方返回**没释放**的指针 | 0 | 0 |

**Juliet 的文件**（`CWE416_Use_After_Free__return_freed_ptr_01.c`）：

```
旧侧：FINDINGS: 0
新侧：FINDINGS: 1
  CWE416_Use_After_Free__return_freed_ptr_01_bad  kind=SUSPICIOUS_PATH  rule=UseAfterFree
```

⇒ 发现**落在坏函数上**（不是 `helperBad`）⇒ 桶里那一行算 **TP**。

### 3.2 模块套件（`fathom-dfa`，两侧共用**同一份** test-classes）

| 侧 | tests found | successful | failed |
| --- | --- | --- | --- |
| 旧侧（R438 引擎） | 1700 | 1696 | **4** |
| 新侧（R439 引擎） | 1700 | **1700** | **0** |

旧侧那 4 条红**全部**是本轮的新能力：

1. `c416-r439-freed-return-report`
2. `c416-r439-freed-return-cast-report`
3. `c416-r439-freed-return-direct-report`
4. `theHundredAndTwentyFourthEditionCellsAreGreen`（矩阵测试，**停在第一个红格**）

⇒ **旧侧对照**成立：新用例在 HEAD 引擎上**确实失败**。

### 3.3 能力矩阵（**两侧**逐格对照）

```
cells: 1014   SAME 1011   CHANGED 3
  CHANGED c416-r439-freed-return-cast-report      old=0 new=1
  CHANGED c416-r439-freed-return-direct-report    old=0 new=1
  CHANGED c416-r439-freed-return-report           old=0 new=1
--- the round's own cells ---
  c416-r439-freed-return-cast-quiet      old=0 new=0
  c416-r439-freed-return-cast-report     old=0 new=1
  c416-r439-freed-return-direct-quiet    old=0 new=0
  c416-r439-freed-return-direct-report   old=0 new=1
  c416-r439-freed-return-quiet           old=0 new=0
  c416-r439-freed-return-report          old=0 new=1
```

⇒ **动的 3 格全是本轮的靶子**，**安静的 3 个孪生格**两侧都**安静**；
⇒ **另外 1011 格逐格未动**。

### 3.4 闸门（mini-case 基线）

```
cases                    1577   (was 1571)
as-expected              1547   (was 1541)
known-gaps                23   (不变)
known-false-positives      7   (不变)
GATE PASSED: the suite is green and nothing moved
```

★ **known-gaps 仍是 23**、**known-false-positives 仍是 7**
⇒ 本轮**没有**还掉一条欠账，也**没有**制造新的误报。

### 3.5 语料普查（**只跑会动的家族**）

**会动的家族** = 注册表里**挂着本轮碰过的检查器**的那些：
CWE-416（`uaf`）、CWE-415（`doublefree`）、13 个 `_ALL`（`all()` 两者都含）。

**没跑**：5 个 `_OOB`（`outOfBoundsOnly()`）、2 个 `_NULL`（`nullPointerOnly()`）、
free / leak 家族（各自的检查器）—— 注册表里**没有**本轮碰过的检查器。

（家族表见下）

```
family                buckets   TP0 old   TP0 new   FP0 old   FP0 new      +TP      +FP
CWE416_UAF                459       360       378         0         0      +18       +0
CWE415_DOUBLEFREE         962       962       962         0         0       +0       +0
CWE247_ALL                 18        18        18         0         0       +0       +0
CWE256_ALL                 96        96        96        44        44       +0       +0
CWE390_ALL                 90        90        90        18        18       +0       +0
CWE400_ALL                720       720       720       327       327       +0       +0
CWE427_ALL                480       480       480       230       230       +0       +0
CWE459_ALL                 36        36        36         0         0       +0       +0
CWE506_ALL                158       158       158         0         0       +0       +0
CWE534_ALL                 36        36        36         0         0       +0       +0
CWE606_ALL                480       480       480       220       220       +0       +0
CWE675_ALL                192       165       165        72        72       +0       +0
CWE773_ALL                144       138       138        49        49       +0       +0
CWE775_ALL                144       144       144        50        50       +0       +0
FLOW17_ALL               1603      1593      1593       403       403       +0       +0
------------------------------------------------------------------------------
TOTAL                    5618      5476      5494      1413      1413      +18       +0

lost a TP: 0   lost an FP: 0
moved buckets: 18
```

★ **+18 TP 行**，全部是 `return_freed_ptr_01` … `return_freed_ptr_18`
（`dTP=+1 dFP=+0`，**逐个桶**都是）。
★ **CWE-415（重复释放）零位移** ⇒ 共享读取器的抽取是**行为保持**的
（这是**本轮**唯一碰到重复释放检查器的地方，**必须**证明没动它）。
★ **其余 13 个 `_ALL` 家族逐条未动**，**FP0 逐个不变**。
★ **丢 TP 0、丢 FP 0**。
★ 口径检查：旧侧**重跑**一个家族 ⇒ 与复制过来的文件**逐字节相同**
（`the caliber check: the old side re-run is IDENTICAL`），
每个家族文件都带完成标记（`PROBE DONE`）。

### 3.6 性能

噪声底（旧侧**对旧侧**，`time_floor.py CWE416_UAF 3`）：

```
inert side: min 0.13  median 0.17  max 0.17
the spread of an INERT measurement: 27.5% (max over min)
```

两侧（交替 5 轮，`time_family.py CWE416_UAF 5`）：

```
old side: min 0.16  median 0.18  max 0.21
new side: min 0.18  median 0.20  max 0.20
min-to-min:      +13.5%
median-to-median:  +9.6%
```

⇒ **+13.5%** 和 **+9.6%** **都在 27.5% 的噪声底之内**
⇒ **测不出差别**（这个驱动器只有 **0.16 分钟**，噪声底本来就**宽**）。

### 3.7 全仓编译

`mvn -q -DskipTests test-compile`（全仓）⇒ **BUILD SUCCESS**。

### 3.8 一句话

| 证据 | 结果 |
| --- | --- |
| 自写用例（探针，两侧） | 旧 **0** → 新 **1**（两帧 / 经 cast）；该安静的**依旧安静** |
| Juliet 真实文件 | 旧 **0** → 新 **1**，落在 **`..._bad`** 上（不是 `helperBad`） |
| 模块套件（两侧） | 旧 **4 红**（全是新能力）→ 新 **0 红**（1700/1700） |
| 能力矩阵（两侧逐格） | 1014 格：SAME 1011 / CHANGED **3**（全是本轮靶子） |
| 闸门 | known-gaps **23 不变**；known-FP **7 不变**；GATE PASSED |
| 语料普查（15 家族 / 5618 桶） | **+18 TP 行**、**+0 FP**；丢 TP **0**、丢 FP **0** |
| 性能 | 噪声底 27.5%；两侧 +13.5% / +9.6% ⇒ **测不出差别** |

## 4. 留账

### 4.1 走的深度**有上限**

「这次调用的结果被**拷贝**给了谁」这条链走 **4 层**为止
（`RETURNED_FREED_DEPTH = 4`）⇒ 更长的链**看不见**（**只少报**）。

### 4.2 重复释放那一侧**还是一跳**

重复释放检查器（`DoubleFreeChecker`）用的是**同一张**共享表，
但它只走**一跳**（`bindings.get(...)`）⇒ 被调方**经过 cast** 交出来的
值，重复释放那一侧**仍然**看不见。
本轮**没**改它（**一个机制一轮**）—— 但**表**已经是共享的了，
下一轮改**深度**就行。

### 4.3 「释放了它返回的值」这件事**只认直接释放**

`MemoryOps.releasesReturnedValue` 认的是「被调方**自己**释放了它返回的值」。
被调方**间接**释放（通过它调用的函数释放了同一个值）**认不出来**
⇒ 那要 R438 的**闭包**接上来，是**下一轮**的活。

### 4.4 释放后使用**这一侧**还有别的形状

CWE-416 家族里还剩：
- `malloc_free_struct_*` / `new_delete_array_struct_*`（**44** 个桶）——
  形状是「使用是**一个地址**（`&data[0]`）」⇒ 那是**另一条**机制
  （`TacAddresses` / `AddressOfResolver` 已经知道地址指向谁）；
- `_63` / `_64` 变体（**36** 个桶）；
- `operator_equals`（**1** 个桶）。

⇒ **下一轮**的自然靶子：**「使用」可以是一个地址**。

## 5. 下一轮

R440 的候选：

1. **「使用」是一个地址**（`&data[0]`）⇒ 地址指向的根变量是不是已释放的？
   —— 语料上**44** 个桶（`malloc_free_struct` / `new_delete_array_struct`），
   而且**读取器已经有了**（`AddressOfResolver` / `TacAddresses`）。
2. **重复释放那一侧**把共享表走深（§4.2）—— 同一张表，**只改深度**。
3. **「释放了它返回的值」接上 R438 的闭包**（§4.3）。
