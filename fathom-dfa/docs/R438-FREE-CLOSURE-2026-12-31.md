# R438：释放发生在**两帧**之外 ⇒ 「被调方释放了哪些形参」得是**闭包**

> 轮次：R438。日期：2026-12-31。上一轮：[R437](./R437-CAST-UNIT-2026-12-31.md)
> 主题：R269 的**摘要只走一帧** —— `caller -> release -> drop -> free`
> 这条链上，`release` 的摘要是**空**的，于是调用方在 `release(p)` 之后
> 再用 `p`，引擎**安静**。
> ★ 本轮只修**一条**机制：**被调方释放了哪些形参**这份摘要的
> **传递闭包**（对调用图取不动点）。**IR 不动**，**规则不动**。

## 1. 观察：释放发生在**两帧**之外

### 1.1 症状（自写用例，**旧侧先跑**）

```c
extern void *malloc(unsigned long n);
extern void free(void *p);
extern void use(char *p);
static void drop(char *p) { free(p); }
static void release(char *p) { drop(p); }
void f(void) {
    char *p = (char *)malloc(10);
    release(p);
    use(p);            /* ★ 指针在两帧之外被释放 */
}
```

⇒ `p` 在 `release(p)` 那一调里**已经**被 `drop` 释放了 ⇒ `use(p)` 是
**释放后使用**。但引擎**安静**。

### 1.2 读出来的 TAC（`TacDump`）

```
FUNCTION drop     params=[p_0]
  call_0 = free_0(p_0)

FUNCTION release  params=[p_0]
  call_0 = drop_0(p_0)          /* ★ 释放不在这一帧里 */

FUNCTION f        params=[?_0]
  call_0 = malloc_0(10)
  cast_0 = (char*) call_0
  p_0 = cast_0
  call_1 = release_0(p_0)       /* 释放发生在这里 */
  call_2 = use_0(p_0)           /* ★ 使用在释放之后 */
```

### 1.3 机制：摘要在**一帧**处断掉

R269 的摘要是这样算的（`UseAfterFreeChecker.computeCalleeFreedParams`）：
**扫被调方自己的函数体**，找 `Free` 指令或者 `free(...)` 调用，
把「被释放的变量名」和被调方的**形参名**对起来。

⇒ 对 `release` 来说：函数体里**没有** `Free`，也**没有** `free(...)`
（只有一句 `drop(p)`）⇒ 摘要 = **空**。

⇒ 调用方 `f` 问 `release` 的摘要，拿到**空** ⇒ `release(p)` **不是**一次释放
⇒ `use(p)` **不是**释放后使用 ⇒ **安静**。

**一帧**够不够？**够**的那一帧是**同一族**里已经能用的形状
（`c416-xproc-report`：`release` 自己 `free(p)`）。
**两帧**就断了 —— 因为**「谁释放了什么」这份事实**在链的中间那一帧
**没有被人带上去**。

### 1.4 ★ 这不是「分析不够深」，是**摘要的深度**不够

`UseAfterFreeChecker` 已经有跨函数的机制（R269）：调用点把
「被调方释放了哪些形参」和「我传的实参」对起来，把**调用方自己的变量**
记成「被这调释放了」。缺的**不是**这套机制，而是**它读的那份摘要**。

⇒ 修法落点很窄：**摘要本身**要对调用图取**闭包**。

## 2. 诊断与修法

### 2.1 诊断表

| # | 诊断 | 位置 |
| --- | --- | --- |
| ① | 摘要**只扫被调方自己的函数体** ⇒ 链在**一帧**处断掉 | `checkers/memory/UseAfterFreeChecker`（`computeCalleeFreedParams`） |
| ② | 摘要是**每帧现算**的（`computeIfAbsent`），**不传递** | 同上（`calleeFreedParamsByFunction`） |
| ③ | 摘要的**值**（释放指令）**从来没人读** —— 只有**键**（形参名）被用 | 同上（`buildInterProcFreesMap`） |

### 2.2 修法：**闭包**

摘要改成两条规则的**不动点**：

1. 一个函数**释放**它自己释放的形参；
2. 一个函数**释放**它**交给**另一个函数、而那个函数释放**同一个形参**的形参 ——
   交付**按位置**对（实参 `i` ↔ 形参 `i`），交付的必须是**调用方自己的形参**
   （**名字 + 版本**都对）。

```java
private Set<String> freedParamsOf(GlobalFunctionId fid, TacFunction body,
                                  GlobalTACStore store, GlobalCallGraph cg,
                                  Set<GlobalFunctionId> inProgress) {
    Set<String> memo = freedParamsByCallee.get(fid);
    if (memo != null) return memo;
    Set<String> out = new LinkedHashSet<>(directFreedParamNames(body));
    if (!inProgress.add(fid)) return out;   // cycle: direct frees only
    for (CallSite cs : cg.callSitesFrom(fid)) {
        ...
        for (int i = 0; i < calleeParams.size() && i < args.size(); i++) {
            if (!calleeFreed.contains(calleeParams.get(i).name())) continue;
            if (!(args.get(i) instanceof TacOperand.TacVar v)) continue;
            for (TacOperand.TacVar p : callerParams) {
                if (p.name().equals(v.name()) && p.version() == v.version()) {
                    out.add(p.name());
                    break;
                }
            }
        }
    }
    inProgress.remove(fid);
    ...
}
```

★ **闭包**而不是「多跳一跳」：不动点 ⇒ **三帧、四帧**一样成立
（矩阵里 `c416-r438-three-frames` 钉住这一点）。
★ **按位置**交付 ⇒ 「被调方释放了**别的**形参」**不会**牵连到调用方的指针
（矩阵里 `c416-r438-second-position` 钉住这一点）。
★ **交付的必须是调用方自己的形参**（名字 + 版本）⇒ 一个**同名局部变量**
不会让调用方的形参看起来被释放。
★ **环**用 `inProgress` 截断：环上的函数只贡献**直接**释放，
**只会少报，不会多报**（保守方向）。
★ 摘要的**键**从 `TacFunction` 换成 `GlobalFunctionId`
（跨 TU 的同一个函数是**一个** id）。

### 2.3 顺手清掉的一处：**列表**只写在一处

`free` / `delete` 的名字表原来写在**两个**地方（R269）；
本轮闭包要**第三**处 ⇒ 提成**一个**常量 `FREE_CALL_NAMES`。

## 3. 测量

### 3.1 探针（自写用例，**两侧**对照）

`tmp/r438/case_*.c`，`UafFindings` 探针（`useAfterFreeOnly()` 注册表）：

| 形状 | 旧侧（R437） | 新侧（R438） |
| --- | --- | --- |
| `case_two_frames`：`release -> drop -> free`，之后使用 | **0** | **1** |
| `case_three_frames`：`dispose -> release -> drop -> free`，之后使用 | **0** | **1** |
| `case_quiet`：同上，但**之后不使用** | 0 | 0 |
| `case_realloc`：释放之后**重新分配** | 0 | 0 |
| `case_other_pointer`：释放的是**别的**指针 | 0 | 0 |

⇒ 旧侧**恰好**在两条「该报」上**红**，在三条「该安静」上**绿**；
⇒ 新侧**该报的报了**，**该安静的安静**（重新分配抑制**仍然**管用）。

### 3.2 模块套件（`fathom-dfa`，两侧共用**同一份** test-classes）

| 侧 | tests found | successful | failed |
| --- | --- | --- | --- |
| 旧侧（R437 引擎） | 1693 | 1688 | **5** |
| 新侧（R438 引擎） | 1693 | **1693** | **0** |

旧侧那 5 条红**全部**是本轮的新能力：

1. `c416-complex-two-frames-report`（原来的 known gap）
2. `c416-r438-two-frames-report`
3. `c416-r438-three-frames-report`
4. `c416-r438-second-position-report`
5. `theHundredAndTwentyThirdEditionCellsAreGreen`（矩阵测试，**停在第一个红格**）

⇒ **旧侧对照**成立：新用例在 HEAD 引擎上**确实失败**。

### 3.3 能力矩阵（**两侧**逐格对照）

`MatrixProbe400`（`MiniCases.matrixCases()`，1008 格 = 1002 + 本轮 3 格 × 2 半）：

```
cells: 1008   SAME 1005   CHANGED 3
  CHANGED c416-r438-second-position-report      old=0 new=1
  CHANGED c416-r438-three-frames-report         old=0 new=1
  CHANGED c416-r438-two-frames-report           old=0 new=1
--- the round's own cells ---
  c416-r438-second-position-quiet     old=0 new=0
  c416-r438-second-position-report    old=0 new=1
  c416-r438-three-frames-quiet        old=0 new=0
  c416-r438-three-frames-report       old=0 new=1
  c416-r438-two-frames-quiet          old=0 new=0
  c416-r438-two-frames-report         old=0 new=1
```

⇒ **动的 3 格全是本轮的靶子**，**安静的 3 个孪生格**两侧都**安静**；
⇒ **另外 1005 格逐格未动** ⇒ 本轮**没有**动到别的形状。

### 3.4 闸门（mini-case 基线）

```
cases                    1571   (was 1564)
as-expected              1541   (was 1533)
known-gaps                23   (was 24)   ← 本轮还掉了一条欠账
known-false-positives      7   (不变)
GATE PASSED: the suite is green and nothing moved
```

★ **known-gaps 24 → 23**：`c416-complex-two-frames-report` 从「欠账」变成
「按预期报」—— 欠账是**写下来的**，还掉要**写下来**。
★ **known-false-positives 不变（7）** ⇒ 本轮**没有**制造新的误报。

### 3.5 语料普查（**只跑会动的家族**）

**会动的家族** = 注册表里**挂着 UAF 检查器**的那些：
CWE-416（`uaf`）＋ 13 个 `_ALL`（`all()` 含 UAF 检查器）。

**没跑**（注册表里**没有** UAF 检查器 ⇒ 原理上**不会动**）：
5 个 `_OOB`（`outOfBoundsOnly()`）、2 个 `_NULL`（`nullPointerOnly()`）、
以及 free / leak / double-free 家族（各自的检查器）。
★ **两侧的家族集**完全一致（14 个），**不合并**不同家族集的数字。

```
family          buckets   TP0 old   TP0 new   FP0 old   FP0 new      +TP      +FP
CWE416_UAF          459       360       360         0         0       +0       +0
CWE247_ALL           18        18        18         0         0       +0       +0
CWE256_ALL           96        96        96        44        44       +0       +0
CWE390_ALL           90        90        90        18        18       +0       +0
CWE400_ALL          720       720       720       327       327       +0       +0
CWE427_ALL          480       480       480       230       230       +0       +0
CWE459_ALL           36        36        36         0         0       +0       +0
CWE506_ALL          158       158       158         0         0       +0       +0
CWE534_ALL           36        36        36         0         0       +0       +0
CWE606_ALL          480       480       480       220       220       +0       +0
CWE675_ALL          192       165       165        72        72       +0       +0
CWE773_ALL          144       138       138        49        49       +0       +0
CWE775_ALL          144       144       144        50        50       +0       +0
FLOW17_ALL         1603      1593      1593       403       403       +0       +0
------------------------------------------------------------------------------
TOTAL              4656      4514      4514      1413      1413       +0       +0

lost a TP: 0   lost an FP: 0
moved buckets: 0
```

★ **零位移**：Juliet 的 CWE-416 家族是**一帧**的
（`malloc_free_char_*` 这些桶本来就是 **TP=1**），
所以本轮的机制**在语料里没有对应形状** ⇒ 语料**证不了**本轮的能力，
也**证不了**本轮**没**弄坏别的形状。
★ 这正是「**主证据 = 自写用例**」的原因。
★ 但语料**证了两件**事：
① **没有丢**任何 TP / FP（`lost a TP: 0`、`lost an FP: 0`）；
② **没有新造**任何误报（14 个家族 / 4656 个桶，**FP0 逐个不变**）——
   这正是「闭包把更多东西算成释放」最该出事的地方，**没出事**。

★ 口径检查：旧侧**重跑**一个家族 ⇒ 与复制过来的文件**逐字节相同**
（`the caliber check: the old side re-run is IDENTICAL`），
每个家族文件都带完成标记（`PROBE DONE`）。

### 3.6 性能

噪声底（旧侧**对旧侧**，`time_floor.py CWE416_UAF 3`）：

```
inert side: min 0.14  median 0.16  max 0.16
the spread of an INERT measurement: 15.5% (max over min)
```

两侧（交替 5 轮，`time_family.py CWE416_UAF 5`）：

```
old side: min 0.15  median 0.16  max 0.22
new side: min 0.16  median 0.16  max 0.17
min-to-min:      +10.2%
median-to-median:  -0.1%
```

⇒ **+10.2%** 和 **−0.1%** **都在 15.5% 的噪声底之内**
⇒ **测不出差别**（两个数**符号都不一致**，也不构成任何方向的证据）。

### 3.7 全仓编译

`mvn -q -DskipTests test-compile`（全仓）⇒ **BUILD SUCCESS**。

### 3.8 一句话

| 证据 | 结果 |
| --- | --- |
| 自写用例（探针，两侧） | 旧 **0** → 新 **1**（两帧 / 三帧）；该安静的**依旧安静** |
| 模块套件（两侧） | 旧 **5 红**（全是新能力）→ 新 **0 红**（1693/1693） |
| 能力矩阵（两侧逐格） | 1008 格：SAME 1005 / CHANGED **3**（全是本轮靶子） |
| 闸门 | known-gaps **24 → 23**；known-FP **7 不变**；GATE PASSED |
| 语料普查（14 家族 / 4656 桶） | **零位移**；丢 TP **0**、丢 FP **0**、新 FP **0** |
| 性能 | 噪声底 15.5%；两侧 +10.2% / −0.1% ⇒ **测不出差别** |

## 4. 留账

### 4.1 交付必须**就是**调用方的形参

闭包认的交付是「实参 **就是** 调用方的某个形参」（**名字 + 版本**都对）。
如果被调方**先拷一份**再交出去：

```c
static void release(char *p) { char *q = p; drop(q); }   /* 认不出来 */
```

⇒ 闭包**看不见**这条链 ⇒ **漏报**（保守方向）。
这**不是**本轮的机制（那是**值流**：一个值从哪儿来），
留到**值流**那一轮。

### 4.2 `DoubleFreeChecker` 有**同一条**机制，但**没跟着改**

`DoubleFreeChecker` 用的 `MemoryOps.freedParamsOf` 也**只走一帧**
⇒ 两帧之外的**重复释放**同样**看不见**。
本轮**没**动它（**一个机制一轮**），下一轮可以照本轮的路子做。

### 4.3 `UseAfterFreeNarrowChecker` 有**自己**的一套摘要

窄版检查器（`UseAfterFreeNarrowChecker`）**不**共享本轮的闭包
⇒ 两帧的形状它**仍然**看不见。它的缺口是**另一条**
（`c416narrow-report` 连**一帧**都还没有触发形状）。

### 4.4 `Return` **不是**「使用」

CWE-416 家族里的 `return_freed_ptr_*`（**459 个桶**里有一批）
每个都是 **FN=1**：「返回一个已释放的指针」**不报** ——
本轮的闭包管的是「释放发生在哪儿」，**不是**「什么算使用」。
那是**另一条**机制。

### 4.5 环上**会漏**

环上的函数只贡献**直接**释放（`inProgress` 截断）
⇒ **环形**的释放链**漏报**。方向是保守的（**少报**，不**多报**）。

### 4.6 摘要的键换成了 `GlobalFunctionId`

跨 TU 的同一个函数现在**只算一次**（好），
但 `calleeFreedParamsByFunction`（按 `TacFunction` 键）那个缓存被**删掉**了 ——
它是**本轮**的旧实现，留档在这儿，免得下一轮以为它还在。

## 5. 下一轮

R439 的候选（按「**一条机制一轮**」挑）：

1. **闭包搬到重复释放那一侧**：`DoubleFreeChecker` 用的
   `MemoryOps.freedParamsOf` 也**只走一帧**（§4.2）——
   同一套闭包，同一个理由。
2. **交付经过一次拷贝**（§4.1）—— 那是**值流**机制，更大。
3. **窄版检查器**（§4.3）—— 它的缺口**更浅**（连一帧都没有）。

