# R426：*分配的是字节，长度数的是元素* —— 宽缓冲区的元素数

> 轮次：R426。日期：2026-12-25。上一轮：[R425](./R425-BASE-NAME-IS-NOT-AN-IDENTITY-2026-12-25.md)
> 主题：R425 的留账里写着的下一步机制 ——
> **`alloca` 出来的宽缓冲区，元素数没人知道**。
>
> 本轮动的是**读取器**（IR 形状**不变** ⇒ **IR 版本不动**，仍是 `r420`），
> 两侧**各带各的引擎**（旧侧是 R425 的引擎）。

## 1. 观察：**宽缓冲区**只有**字节数**

### 1.1 探针：宽/窄**孪生**，外加一个「填充在本函数」的**对照**

```c
// tmp/r426/probe/r426_wide_alloca.c
void r426_wide_alloca_over(void) {
    wchar_t *data = (wchar_t *)alloca(100 * sizeof(wchar_t));  /* 一百个宽字符 */
    wchar_t dest[50] = L"";
    wcsncat(dest, data, wcslen(data));   /* 拷一百个宽字符进五十个 */
}

void r426_narrow_alloca_over(void) {     /* 窄孪生：同一个程序，换元素类型 */
    char *data = (char *)alloca(100);
    char dest[50] = "";
    strncat(dest, data, strlen(data));
}
```

| | 旧侧（R425 引擎） | 新侧（R426 引擎） |
| --- | --- | --- |
| `FINDINGS` | **2** | **3** |
| `r426_narrow_alloca_over`（一百进五十） | 报 ✅ | 报 ✅ |
| `r426_wide_alloca_over`（一百进五十） | **无** ❌ | **报** ✅ |
| `r426_wide_alloca_fits`（四十进五十） | 无 ✔ | 无 ✔ |
| `r426_narrow_alloca_fits`（四十进五十） | 无 ✔ | 无 ✔ |
| `r426_wide_fill_here_over`（填充在本函数） | 报 ✅ | 报 ✅ |
| `r426_wide_fill_here_fits`（填充在本函数） | 无 ✔ | 无 ✔ |

★ 三个形状把缺口**隔离**出来了：

* **窄孪生**（同一个程序，只换元素类型）**一直**是好的
  ⇒ 缺口不在「分配」，在**宽**；
* **填充在本函数**的宽孪生**一直**是好的
  ⇒ 缺口不在「宽表」，在**分配的容量**；
* ⇒ 缺的正是：**宽缓冲区按 `alloca` 容量**这一条。

### 1.2 形状：字节数在 `call_0`，**元素大小**在 `cast_0`

TAC（探针 `tmp/r426/probe/r426_wide_alloca.c`）：

```
call_0 = alloca_0(400)          ← ★ 四百个**字节**
cast_0 = (wchar*) call_0        ← ★ 这里才知道元素是 wchar_t
data_0 = cast_0
dest_0 = alloca wchar[50], dest ← 五十个**元素**
call_1 = wcslen_0(data_0)       ← ★ 大小是这次调用的结果
call_2 = wcsncat_0(dest_0, data_0, call_1)
```

要回答「`data_0` 有多长」，走链得**穿过** `call_1` ⇒ 走到 `data_0`
⇒ 走到 `cast_0` ⇒ 走到 `call_0` ⇒ 那里有**四百**。

★ 而 `wcslen` 数的是**元素** ⇒ 答案该是**一百**，不是四百。

### 1.3 ★ 单位：字节数 ≠ 元素数

`StringBoundTracker` 的 `alloca` 折叠把**字节数**记进了**窄表**：

```java
// alloca(n)：n 是字节数
recordNarrow(dst, n, false);      // ← 窄表
```

对**窄**缓冲区这是对的 —— 一个 `char` 就是**一个字节**，
所以**字节数就是字符数**。
对**宽**缓冲区这是错的 —— 四百个字节是**一百个** `wchar_t`。

⇒ 窄表里有「四百」，宽表里**什么都没有**
⇒ `wcslenBoundOf(data_0)` 一路走到 `cast_0` ⇒ **查不到** ⇒ 长度不可知
⇒ 静默。

★ 这正是 R424 §5 记下的那笔账：
「**`alloca` 出来的宽缓冲区，元素数没人知道**（表里只有字节数；
**元素大小只有 cast 之后才知道**）」。

## 2. 诊断与修法（**读取器**，IR 版本不动）

### 2.1 诊断

| # | 诊断 | 位置 |
| --- | --- | --- |
| ① | `alloca` 的**字节数**只进了**窄表** ⇒ 宽缓冲区没有元素数 | `StringBoundTracker` 的 `alloca` 折叠 |
| ② | **元素大小**只有 `cast` 知道（分配没有类型） ⇒ 换算的**时机**在 cast | `StringBoundTracker` 的折叠遍 |

### 2.2 修法：**在 cast 处换算**

| # | 修法 | 落点 |
| --- | --- | --- |
| ① | 新表 `allocBytesByVar`：**带版本**的键（`name_version`）⇒ **字节数** | `StringBoundTracker` |
| ② | 折叠遍加 **Cast 分支**：cast 的**目标类型**给出**元素大小** ⇒ `字节数 / 元素大小` = **元素数** ⇒ 记进**宽表** | `StringBoundTracker` |
| ③ | 只记**带版本**的键 —— 基名不是身份（R425 的纪律） | `StringBoundTracker` |

★ 元素数记进**宽表**，而不是另开一张表 ——
因为它和宽 `wmemset` 的计数**问的是同一个问题**：
「这个缓冲区能装下**多少个宽字符**」。

★ **精确的界优先于容量**：`wmemset` 把精确的长度记在**数据变量**的键上，
容量记在**cast 结果**的键上；查表**先问精确的那个**（R425 的次序）
⇒ 「填充在本函数」的程序仍然按**精确长度**判，不被容量盖掉。

### 2.3 共享读取器**上移**：`analyze/ElementSizes`

「一个类型的元素有多大」这个读取器原来住在
`BufferSizeResolver`（**规则层**），而**分析层**现在也要读它
（跟踪器要换算元素数）—— 而**分析层不许依赖规则层**
（R305 的布局纪律）。

⇒ 读取器**上移**到 `analyze/ElementSizes`，
`BufferSizeResolver.elementByteSize` 变成**转发**。
**逻辑只有一份**，两侧读的是同一个。

## 3. 测量

### 3.1 能力矩阵：932 半格，SAME 931 / CHANGED 1

| 半格 | 旧侧 | 新侧 |
| --- | --- | --- |
| `c119-r426-wide-allocated-buffer-report` | 0 | **1** |
| `c119-r426-wide-allocated-buffer-quiet` | 0 | 0 |
| `c119-r426-wide-fill-here-report`（对照） | 1 | 1 |
| `c119-r426-wide-fill-here-quiet`（对照） | 0 | 0 |

★ **只有靶子那半格动了**；两个对照半格**逐格未动**
⇒ 本轮没有把「装得下」的程序报出来。

### 3.2 模块套件

**fathom-dfa / 旧 侧**：

```
[      3128 tests found           ]
[         3 tests skipped         ]
[      3117 tests successful      ]
[         5 tests failed          ]
```

红项（5 条）：

```
=> org.opentest4j.AssertionFailedError: case c119-r426-wide-allocated-buffer-report produced 0 finding(s) but is pinned at 1: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the buffer holds a hundred wide characters and the destination holds fifty, so the copy overflows - and the fill being in another function does not change the capacity, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the buffer holds a hundred wide characters and the destination holds fifty, so the copy overflows - and the length of an allocated buffer is the size of the allocation counted in ELEMENTS, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c119-wideallocbuffer-report (CWE-119) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c119-r426-wide-allocated-buffer-report (CWE-119) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
```

**fathom-dfa / 新 侧**：

```
[      3128 tests found           ]
[         3 tests skipped         ]
[      3122 tests successful      ]
[         0 tests failed          ]
```

红项：**无**。

**fathom-tac / 旧 侧**：

```
[       383 tests found           ]
[         0 tests skipped         ]
[       383 tests successful      ]
[         0 tests failed          ]
```

红项：**无**。

**fathom-tac / 新 侧**：

```
[       383 tests found           ]
[         0 tests skipped         ]
[       383 tests successful      ]
[         0 tests failed          ]
```

红项：**无**。


### 3.3 家族普查

```
family         buckets    TP0 old    TP0 new   FP>0 old   FP>0 new     +TP     +FP
CWE121_OOB        495        258        256         45         47       2       2
CWE122_OOB        593        324        324         77         77       0       0
CWE124_OOB        205        154        154          1          1       0       0
CWE126_OOB        146        103        103         11         11       0       0
CWE127_OOB        205        172        172         17         17       0       0
CWE247_ALL         18          0          0          0          0       0       0
CWE256_ALL         96          0          0         44         44       0       0
CWE390_ALL         90          0          0         18         18       0       0
CWE400_ALL        720          0          0        327        327       0       0
CWE427_ALL        480          0          0        230        230       0       0
CWE459_ALL         36          0          0          0          0       0       0
CWE476_NULL       348          0          0          0          0       0       0
CWE506_ALL        158          0          0          0          0       0       0
CWE534_ALL         36          0          0          0          0       0       0
CWE606_ALL        480          0          0        220        220       0       0
CWE675_ALL        192         27         27         72         72       0       0
CWE690_NULL       960          0          0          0          0       0       0
CWE773_ALL        144          6          6         49         49       0       0
CWE775_ALL        144          0          0         50         50       0       0
FLOW17_ALL       1603         10         10        403        403       0       0
--------------------------------------------------------------------------------------------
TOTAL            7149       1054       1052       1564       1566       2       2
lost a TP: 0   lost an FP: 0
```

**7149 个桶**：+TP=2、+FP=2、丢 TP=0、丢 FP=0。

**语料上动的家族**（1 个）：CWE121_OOB。

本轮的新判定在语料上**确实触发**了。
⇒ 本轮的效果由**自写用例**承担（§4.1），语料只作「没有回退」的额外证据。

**语料上的定点探针**（R424 §5 记下的那两笔账，
`tmp/r426/probe_corpus.py`，带 Juliet 头，
三个文件：宽 `alloca` 的 `ncpy_43` 与 `ncat_62a/62b`）：

| | 旧侧 | 新侧 |
| --- | --- | --- |
| `FINDINGS` | **0** | **4** |
| `bad`（两个家族各一个） | 无 ❌ | **报** ✅ |
| `goodG2B`（两个家族各一个） | 无 ✔ | **报** ⚠️ |

★ R424 记下的那两个**桶**（`..._wchar_t_alloca_ncat_62`、
`..._wchar_t_alloca_ncpy_43`）**回来了**，代价是**好侧也被报**
—— 填充在**别的函数**里 ⇒ 调用方只知道**容量** ⇒ 报的是**最坏情况**。
这和**窄侧**是**同一种交换**（R424：窄侧 flow 43 同样是 TP=1 / FP=1）。

### 3.4 口径等价

```
families compared: 20   identical: 20
THE OLD SIDE REPRODUCES THE PREVIOUS ROUND BYTE FOR BYTE
```

### 3.5 闸门链

```
suite: tests=1509 failures=0 errors=0 skipped=0
  cases                    1475
  as-expected              1443
  known-gaps               25
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

## 4. 留账

* **容量 = 最坏情况**：填充在**别的函数**里时，调用方只知道**容量**，
  于是引擎报的是**最坏情况** ⇒ Juliet CWE-806 **flow 43**（跨函数 C++ 引用）
  的好侧也会被报。这和**窄侧**是**同一种交换**
  （R424 记过：窄侧 flow 43 同样是 TP=1 / FP=1）。
  ⇒ **数出来，不藏**。
* `ParameterWriteSizes` 的宽分支把 `wcslen` 的**元素数**当**字节数**用
  （`bound + 1`），差一个元素大小 ⇒ 它**少报**，不会多报。
  这是**另一个**机制，本轮不动。

## 5. 落点

| 文件 | 动 |
| --- | --- |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/ElementSizes.java` | 新增：共享读取器「一个类型的元素有多大」 |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/StringBoundTracker.java` | `allocBytesByVar` 表 + Cast 折叠分支 + `recordAllocatedCapacity` / `allocBytesOf` |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/memory/BufferSizeResolver.java` | `elementByteSize` 改为转发到 `analyze/ElementSizes` |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R426MatrixCases.java` | 新增：矩阵 2 格 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R426WideAllocatedBufferElementsTest.java` | 新增：单元用例 6 例 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/MiniCases.java` | 接线 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/RuleMiniCases.java` | 闸门用例一对 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/MatrixRegressionTest.java` | 格数 456 → 458 + 本轮断言 |
| `fathom-dfa/scripts/r270_mini_case_baseline.txt` | 闸门基线 |

★ **IR 版本不动**（`r420`）：本轮只改**读取器**，
IR 形状**没有**变化（`cast_0 = (wchar*) call_0` 本来就在 IR 里）。
