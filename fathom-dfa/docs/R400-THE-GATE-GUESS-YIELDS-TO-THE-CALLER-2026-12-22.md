# R400：闸门的猜测要让位于调用方的事实

**日期**：2026-12-22
**上一轮**：R399（`926280d`）——「构造函数可能留 NULL 的那个成员，析构函数解引用了它」
**靶子**：CWE-476 家族仍剩的 **11 个误报桶**中的 **7 个**（流 22 的「跨文件闸门」家族）

---

## 一、这一轮解决什么

R399 把 CWE-690 家族最后 40 个静默桶点亮了。剩下的误报在 **CWE-476** 家族里：
**11 个桶**的 FP>0。

按 AGENTS.md 的纪律，**先数机制，再动手**：这 11 个桶不是一个机制。

| 机制 | 桶 | 本轮是否处理 |
| --- | --- | --- |
| **A：跨文件的闸门猜测** | `char_22` / `class_22` / `int_22` / `int64_t_22` / `long_22` / `struct_22` / `wchar_t_22` | **是**（本轮） |
| **B：守卫没被看见**（引用 / 函数指针的形状） | `class_33` / `struct_33` / `class_44` / `class_65` | 否（另一轮） |

⇒ 本轮只动机制 A。机制 B 的四条留账，写在第七节。

---

## 二、侦察（R339 纪律：先证明口径对，再谈缺口）

### 2.1 误报落在哪个函数（`NullFindings`，runner 口径的探针）

探针复刻 runner 的解析开关（`TacBuilder.setPreserveMemberCallNameForTU(null)`），
把一个桶的**所有文件放进同一个 store**（桶就是桶：一个 testcase 的两半）。

```
$ NullFindings --header char_22a.c char_22b.c
FINDINGS: 3
  CWE476_..._char_22_bad          kind=SUSPICIOUS_PATH rule=NullPtrDereference msg=PointerUse reached MaybeNull
  CWE476_..._char_22_badSink      kind=SUSPICIOUS_PATH rule=NullPtrDereference msg=PointerUse reached MaybeNull
  CWE476_..._char_22_goodG2BSink  kind=SUSPICIOUS_PATH rule=NullPtrDereference msg=PointerUse reached MaybeNull
```

⇒ **误报落在 `goodG2BSink`**（好侧的 sink）。前两条落在坏侧 ⇒ 桶是 TP+FP。

### 2.2 好侧到底做了什么（语料 `char_22a.c` / `char_22b.c`）

```c
/* 22a.c - 好侧 */
static void goodG2B() {
    char * data;
    data = "Good";                                    /* FIX: 初始化 data —— 不是 NULL */
    CWE476_..._char_22_goodG2BGlobal = 1;             /* true */
    CWE476_..._char_22_goodG2BSink(data);             /* sink 在另一个文件 */
}

/* 22b.c - 好侧的 sink */
void CWE476_..._char_22_goodG2BSink(char * data) {
    if (CWE476_..._char_22_goodG2BGlobal) {
        printHexCharLine(data[0]);                   /* 无守卫的解引用 */
    }
}
```

⇒ **调用方交给 sink 的是字符串字面量的地址** —— 一个**不是 NULL** 的值。
引擎却在 sink 里说它可能是 NULL。

### 2.3 IR 形状（`DumpEngineTac`，runner 口径）

```
FUNCTION goodG2B
    data_1 = "Good"                                  ← 字符串常量
    CWE476_..._char_22_goodG2BGlobal_0 = 1            ← 调用方写了一个「Global」
    call_0 = CWE476_..._char_22_goodG2BSink_0(data_1) ← 调用点

FUNCTION CWE476_..._char_22_bad
    cast_0 = (int*) 0
    data_1 = cast_0                                  ← 坏侧：确实是 NULL
    CWE476_..._char_22_badGlobal_0 = 1
    call_0 = CWE476_..._char_22_badSink_0(data_1)
```

### 2.4 根因：闸门规则**越过**了调用方的事实

`NullPtrDereferenceChecker.propagateCallSitesToCalleeParams` 里有一条
「**global gating**」规则（R5.E.5）：

```java
// 当调用方往某个已知全局写过东西时，sink 里的 if 闸门一定是开着的，
// 于是把**所有**实参都当作「可能是空」传进被调方。
if (summary.setsKnownGlobal) {
    for (int i = 0; i < args.size() && i < params.size(); i++) {
        nulls.add(params.get(i).name());
    }
}
```

**判据只有一条**：调用方写过名字里带 `Global` 的变量。它**不看实参是什么**，
所以它给 `data = "Good"` 也盖了一个「可能是空」的章。

⇒ **一个猜测越过了一个事实。**

### 2.5 诊断：把规则整个关掉，别的会丢吗？

先做**诊断**（不是改动）：把这条规则整个短路掉，重跑 19 个相关文件的
11 个桶，看发现级的差异。

```
22-char     old=3  diag=1     GONE  ..._char_22_badSink       GONE  ..._char_22_goodG2BSink
22-class    old=3  diag=1     GONE  badSink                   GONE  goodG2B1Sink
22-int      old=3  diag=1     GONE  ..._int_22_badSink        GONE  ..._int_22_goodG2BSink
22-int64    old=3  diag=1     GONE  ..._int64_t_22_badSink    GONE  ..._int64_t_22_goodG2BSink
22-long     old=3  diag=1     GONE  ..._long_22_badSink       GONE  ..._long_22_goodG2BSink
22-struct   old=3  diag=1     GONE  ..._struct_22_badSink     GONE  ..._struct_22_goodG2BSink
22-wchar    old=3  diag=1     GONE  ..._wchar_t_22_badSink    GONE  ..._wchar_t_22_goodG2BSink
33-class    old=3  diag=3     SAME
33-struct   old=3  diag=3     SAME
44-class    old=4  diag=4     SAME
65-class    old=4  diag=4     SAME
```

⇒ 两件事：

1. **坏侧那条 `bad`（调用点上的报告）在关掉规则后仍然在** ⇒ 缺陷由**调用方**
   那一侧承担，关掉规则不会丢真阳性。
2. **坏侧的 `badSink`（被调方那条）也一起没了** ⇒ 那条发现是**调用点报告的重复**
   （R328 的注释早就写下了这笔账：「the call site reports it, and the callee
   reporting it again would be the same defect twice」）。

⇒ 诊断给出的结论：**整条规则都可以让位**。但**整条删掉**会把那条重复发现
也删掉 —— 而本轮要修的是**误报**，不是那条重复。所以本轮**收窄**而不是删除：
规则只在调用方**没有否认**实参非空时才成立。

---

## 三、实现

### 3.1 规则（`NullPtrDereferenceChecker`）

```java
if (summary.setsKnownGlobal) {
    for (int i = 0; i < args.size() && i < params.size(); i++) {
        if (cs.nonNullArgs.contains(i)) continue;   // R400：调用方说了它不是空
        nulls.add(params.get(i).name());
    }
}
```

`cs.nonNullArgs` 在**调用方的摘要**里算好（`buildCallerSummary`），
跟着 `CallSiteEntry` 一起过边界 —— 与 `nullArgs` / `safeAtCall` 同一形状：
**调用方的事实随调用点一起走**。

### 3.2 「这个值不是空指针」的**共享**读取器

`nonNullArgPositions` 用的是 **`AddressValues`**（`analyze/pointer`）——
它回答「这个值指向一个对象吗」，而**空值侧的地方模型**（`NullPlaces`）
问的正是同一个问题。**一个形状一个读取器**：两侧不能各说各话。

但 `AddressValues` 原来不认识**字符串字面量**：

```java
if (producer instanceof TacInstruction.Assign asg) {
    return isAddress(asg.source(), depth + 1);   // 源是字符串常量 ⇒ 不是地址
}
```

⇒ R400 补上这个形状：

```java
if (producer instanceof TacInstruction.Assign asg) {
    // R400: 字符串常量是静态对象的地址，不是空指针。
    if (asg.source() instanceof TacOperand.TacConst sc
            && sc.value() instanceof String) {
        return true;
    }
    return isAddress(asg.source(), depth + 1);
}
```

**为什么读在赋值的「源」上**：TAC 也用字符串常量拼函数名，但**函数名只出现在
调用的 callee 位置**，从来不是赋值的源。而当它确实被赋值（赋给函数指针）时，
它是**函数的地址** —— 也是地址。

### 3.3 三种「不是空指针」的值（读取器认的三种形状）

| 调用方交给的 | TAC | `isAddress` | 本轮之前 |
| --- | --- | --- | --- |
| 字符串字面量 | `data_1 = "Good"` | **新增** | ✗（被当成可能为空） |
| 命名对象的地址 | `data_1 = &tmpData` | 已有（R617 的 `&name`） | ✗（规则不看） |
| 堆对象的地址 | `data_1 = alloc_0` | 已有（R390 的 `Alloc`） | ✗（规则不看） |
| **NULL** | `cast_0 = (int*) 0; data_1 = cast_0` | 不是地址 | ✓（规则照旧成立） |

⇒ **真阳性不受影响**：坏侧交的是 NULL，`isAddress` 说不是地址 ⇒ 规则照旧
把参数标成空 ⇒ 报告照旧落在调用方与被调方两处。

---

## 四、矩阵（自写用例，两侧 A/B）

三个新格（第八十六版）：

| 格 | 调用方交给的值 | 报告半边 | 安静半边 |
| --- | --- | --- | --- |
| `c476-r400-gate-string` | 字符串字面量的地址 | 2 | 0 |
| `c476-r400-gate-object` | 自己的局部对象的地址 | 2 | 0 |
| `c476-r400-gate-heap` | 堆对象的地址（C++） | 2 | 0 |

安静半边是**同形状孪生**：同一个 sink 文件、同一个闸门、同一句调用，
**只有交出去的那个值不同**。

报告半边是 **2** 条：调用方那条（`r400_path`）与被调方那条（`r400_sink`）
—— 同一个缺陷的两个位置，本轮**只修误报**，那条重复留账（见第七节）。

```java
cells: 774   SAME 771   CHANGED 3
  CHANGED c476-r400-gate-heap-quiet     old=1 new=0
  CHANGED c476-r400-gate-object-quiet   old=1 new=0
  CHANGED c476-r400-gate-string-quiet   old=1 new=0
```

⇒ 动的**只有**本轮三个安静半边（1→0），三个报告半边保持 2，其余 **771 个半格
逐个相同**。

---

## 五、测量

### 5.1 发现级（19 个真实语料文件，11 个桶）

| 桶 | 旧侧发现 | 新侧发现 | 差 |
| --- | --- | --- | --- |
| `22-char` | 3 | 2 | `goodG2BSink` 没了 |
| `22-class` | 3 | 2 | `goodG2B1Sink` 没了 |
| `22-int` | 3 | 2 | `goodG2BSink` 没了 |
| `22-int64` | 3 | 2 | `goodG2BSink` 没了 |
| `22-long` | 3 | 2 | `goodG2BSink` 没了 |
| `22-struct` | 3 | 2 | `goodG2BSink` 没了 |
| `22-wchar` | 3 | 2 | `goodG2BSink` 没了 |
| `33-class` / `33-struct` / `44-class` / `65-class` | 3/3/4/4 | 3/3/4/4 | **零位移**（另一个机制） |

⇒ 7 个桶各**少一条误报**；坏侧的两条（`bad` 与 `badSink`）**一条没少**。

### 5.2 家族普查（15 家族 × 两侧，5505 个桶）

```
family         buckets    TP0 old    TP0 new   FP>0 old   FP>0 new     +TP     +FP
CWE247_ALL         18          0          0          0          0       0       0
CWE256_ALL         96          0          0         44         44       0       0
CWE390_ALL         90          0          0         18         18       0       0
CWE400_ALL        720          0          0        327        327       0       0
CWE427_ALL        480          0          0        230        230       0       0
CWE459_ALL         36          0          0          0          0       0       0
CWE476_NULL       348          0          0         11          4       0       0  LOST FP 7
CWE506_ALL        158          0          0          0          0       0       0
CWE534_ALL         36          0          0          0          0       0       0
CWE606_ALL        480          0          0        220        220       0       0
CWE675_ALL        192         27         27         72         72       0       0
CWE690_NULL       960          0          0          0          0       0       0
CWE773_ALL        144          6          6         49         49       0       0
CWE775_ALL        144          0          0         50         50       0       0
FLOW17_ALL       1603         10         10        403        403       0       0
--------------------------------------------------------------------------------------------
TOTAL            5505         43         43       1424       1417       0       0
lost a TP: 0   lost an FP: 7
```

**只有 CWE-476 动了**，动的正是 7 个靶子桶：

```
CWE476_NULL: 348 buckets, 7 moved
  ...__char_22       FP 2->0  TN 0->2
  ...__class_22      FP 2->0  TN 0->2
  ...__int64_t_22    FP 2->0  TN 0->2
  ...__int_22        FP 2->0  TN 0->2
  ...__long_22       FP 2->0  TN 0->2
  ...__struct_22     FP 2->0  TN 0->2
  ...__wchar_t_22    FP 2->0  TN 0->2
```

⇒ **lost a TP = 0**（一个真阳性都没丢）、**+FP = 0**（没有新的误报）、
**lost an FP = 7**（七个误报清零）。其余 14 个家族**逐位相同**
（连输出文件都同样长）。

**性能**：两侧同一批跑批的端到端时间**分不出来**（每个家族两侧的耗时在噪声里），
本轮**测不出差别** —— 按噪声底（±6%）的说法，不该印一个百分比。

### 5.3 模块套件（两侧，同一棵测试树）

| 侧 | tests found | skipped | successful | failed |
| --- | --- | --- | --- | --- |
| 旧（HEAD） | 2812 | 3 | 2802 | **4** |
| 新 | 2812 | 3 | 2806 | **0** |

旧侧的 **4 个红全是本轮的新格**：

```
MatrixRegressionTest.theEightySixthEditionCellsAreGreen
  => case c476-r400-gate-string-quiet produced 1 finding(s) but is pinned at 0
     r400_sink: PointerUse reached MaybeNull ==> expected: <0> but was: <1>
MiniCaseSuiteTest.theCaseHasThePinnedVerdict   (三个安静半边各一条)
  => case c476-r400-gate-string-quiet (CWE-476) expected 0 finding(s) but got 1
  => case c476-r400-gate-object-quiet (CWE-476) expected 0 finding(s) but got 1
  => case c476-r400-gate-heap-quiet   (CWE-476) expected 0 finding(s) but got 1
```

⇒ 新格在旧侧**红**（旧引擎确实在报那条误报），在新侧**绿**。

### 5.4 闸门（mini-case 基线链）

```
suite: tests=1324 failures=0 errors=0 skipped=0
  cases                    1290      (1278 -> 1284 -> 1290)
  as-expected              1257      (1245 -> 1251 -> 1257)
  known-gaps               26        不变
  known-false-positives    7         不变
GATE PASSED: the suite is green and nothing moved
```

基线里多出来的正好是本轮 6 个半格：

```
case=c476-r400-gate-heap-quiet   AS_EXPECTED 0
case=c476-r400-gate-heap-report  AS_EXPECTED 2
case=c476-r400-gate-object-quiet AS_EXPECTED 0
case=c476-r400-gate-object-report AS_EXPECTED 2
case=c476-r400-gate-string-quiet AS_EXPECTED 0
case=c476-r400-gate-string-report AS_EXPECTED 2
```

⇒ 缺口数与已知误报数**一个没动**（26 / 7）—— 本轮清掉的是**语料里的**误报，
不是矩阵里记账的误报；两笔账分开记。


---

## 六、这一轮的纪律

- **一个形状一个读取器**：「这个值不是空指针」由 `AddressValues` 回答，
  空值侧的地方模型与检查器都问它；没有第二份「非空」的判法。
- **猜测不许越过事实**：闸门规则是**猜测**，调用方交出去的值是**事实**。
  事实赢。
- **机制分开数**：11 个误报桶是**两个**机制；本轮只动一个，另一个写进账。
- **诊断先于改动**：整条规则短路的诊断先跑出来，才知道它除了误报还带着什么。

---

## 七、留账

1. **坏侧那条重复发现**（`badSink`）：同一个缺陷，调用方与被调方各报一条。
   R328 的注释早就写下这笔账。本轮**只修误报**，不动它 —— 动了会把 7 个桶的
   发现数从 2 降到 1（桶仍是 TP，因为 `bad` 那条还在）。
2. **机制 B 的 4 个桶**（`class_33` / `struct_33` / `class_44` / `class_65`）：
   误报落在好侧 `goodB2G` 上，形状是**引用**（33）与**函数指针**（44/65）
   —— 守卫没被看见。跟本轮不是一个机制。
3. **`AddressValues` 的字符串常量形状**只认在**赋值的源**上。若 TAC 以后把
   字符串字面量换个拼法，这个读取器要跟着改 —— 一个形状一个读取器。

---

## 八、改动的文件

| 文件 | 改动 |
| --- | --- |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/pointer/AddressValues.java` | 新增形状：赋值源是字符串常量 ⇒ 这个值指向一个静态对象 |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/memory/NullPtrDereferenceChecker.java` | `CallSiteEntry` 带上 `nonNullArgs`；闸门规则让位于调用方的事实 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R400MatrixCases.java` | 三个新格 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/MiniCases.java` | 接线 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/MatrixRegressionTest.java` | 接线、格数 376→379、新断言 |
| `fathom-dfa/scripts/r270_mini_case_baseline.txt` | 基线 |
| `AGENTS.md` | 教训 |
