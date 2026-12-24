# R429：*宽字符字面量*在**有宏**的文件里活下来了

> 轮次：R429。日期：2026-12-26。上一轮：[R428](./R428-GLOBAL-LENGTH-2026-12-26.md)
> 主题：R428 的普查里 **+FP=1** 的**全部**来源
> （`CWE121_..._wchar_t_declare_snprintf_68` 桶）——
> **好侧**被误报。
> R428 把诊断写进了 §3.7：**不在分析侧，在前端**。
> 本轮把那条根因**修掉**。
>
> 本轮动的是**前端**（`fathom-parser` 的宏展开器）⇒ **IR 版本升版**
> （`r420` → `r429`，缓存键）⇒ 两侧**各带各的前端**
> （旧侧＝HEAD 的引擎 **+ HEAD 的前端**）。

## 1. 观察：**好侧**为什么被报

### 1.1 症状（`tmp/r428/probe_len/GlobalLengthTable.java`）

R428 的程序级表把那个桶的**两个**写者都记成了 **99**：

```
== the program-level table ==
  wide   global#..._68_badData     = 99
  wide   global#..._68_goodG2BData = 99      ← ★ 好侧也是 99
== the writers ==
  ..._68_bad : ..._68_badData     <- data_1   wcslen=99
  goodG2B    : ..._68_goodG2BData <- data_1   wcslen=99
```

好侧写的是 **四十九**（`wmemset(data, L'A', 50-1)`），表里却是 **九十九**
⇒ **写者自己都不知道内容有多长** ⇒ 读侧拿 99 去量 50 个元素的 `dest`
⇒ **好侧被报**。

### 1.2 IR 里那句**不见了**（`tmp/r428/tac_68a.txt`）

```
FUNCTION goodG2B
    dataBuffer_0 = alloca wchar[100], dataBuffer
    data_1 = dataBuffer_0
    nop
    // degraded: unhandled statement: CPPASTProblemStatement   ← 填充那一行
    gep_0 = gep data_1, 49
    *(gep_0) = L_0
```

★ `wmemset` **不在 IR 里** ⇒ 跟踪器只剩**容量**这一条事实
（`alloca wchar[100]` ⇒ 99）。

★ 而且那个**终止符**的值也坏了：它是**一个没有定义的变量** `L`
（`valueClass TacVar name=L version=0`）⇒ 它的值**不知道**。

### 1.3 ★ 触发条件：**文件里定义过宏**（`tmp/r428/bisect_macro.py`）

同一个函数体，逐个换掉文件里的宏定义：

| 文件里的宏 | `wmemset` 调用 |
| --- | --- |
| 没有宏 | **在** ✅ |
| `#define SNPRINTF snprintf` | **丢** ❌ |
| `#define SNPRINTF _snwprintf` | **丢** ❌ |
| `#define FOO snprintf`（换个名字） | **丢** ❌ |
| `#define SNPRINTF 1`（换成数字） | **丢** ❌ |
| `#ifdef _WIN32 … #else … #endif`（整块） | **丢** ❌ |

★ 与**宏的名字**、与**宏的值**都无关 ⇒ 触发条件是
**「这个翻译单元里定义过宏」**。

再换一个维度（`tmp/r428/bisect_literal.py`）：

| 宏 + 字面量 | 那条语句 |
| --- | --- |
| 宏 + **窄**字面量（`memset(d, 'A', 49)`） | **在** ✅ |
| 宏 + **宽**字面量（`wmemset(d, L'A', 49)`） | **丢** ❌ |
| 宏 + 宽字面量，**没有**填充那一句 | **丢** ❌（丢的是**含宽字面量的那一句**） |

⇒ 丢的是**含宽字符字面量的那一句**。

### 1.4 根因：分词器把 `L'x'` 拆成了两个 token

`fathom-parser` 的 `MacroTextualExpander` 有两条路径：

* **没有宏**的源 ⇒ 原样返回（`TacDemo.parse` 的快路径）；
* **定义过宏**的源 ⇒ 先分词、再展开、最后**重建**。

分词器里：

* 宽**字符串**前缀 `L"..."` / `u8"..."` / `u"..."` / `U"..."` —— **R127 修过**，
  它们是**一个** token；
* 宽**字符**前缀 `L'x'` —— **没人修** ⇒ 标识符分支读走 `L`，
  下一个字符是 `'`（不是 `"`）⇒ `L` 变成一个**标识符 token**，
  `'\0'` 变成另一个**字符字面量 token** ⇒ **重建时中间插了一个空格**：

```
wmemset(data, L'A', 99);   ->   wmemset(data, L 'A', 99);
data[99] = L'\0';          ->   data[99] = L '\0';
```

★ 这**不是**排版问题：`L 'A'` 是**语法错** ⇒ CDT 把它降级成
`CPPASTProblemStatement` ⇒ **整条语句从 IR 里消失**。

★ 而 `L` 本身被当成了**一个未定义的标识符** ⇒ 终止符的值也**不知道**。

## 2. 诊断与修法（**前端**）

### 2.1 诊断表

| # | 诊断 | 位置 |
| --- | --- | --- |
| ① | 有宏的源会走**分词 → 重建**这条路 ⇒ 源**被重新排版** | `fathom-parser/.../MacroTextualExpander.expand` |
| ② | 分词器认得宽**字符串**前缀（R127），**不认**宽**字符**前缀 ⇒ `L'x'` 被拆成两个 token | `fathom-parser/.../MacroTextualExpander.tokenize` |
| ③ | 重建时两个 token 之间插了空格 ⇒ `L 'A'` 是语法错 ⇒ CDT 降级 ⇒ **语句从 IR 里消失** | 同上（`reconstruct` / `needsSpaceBetween`） |

### 2.2 修法：宽字符字面量是**一个** token

分词器的标识符分支里，`L` / `u` / `U` 后面跟着 `'` 时，
把**前缀 + 字符字面量**一起读成**一个** token
（与 R127 的宽字符串前缀**同一个形状**、**同一处**代码）。

★ 改的是**一个形状一个读取器**里的那一个读取器：
分词器**只**有一个，它**只**认两种前缀 ⇒ 现在认三种。

### 2.3 ★ 为什么落在**前端**而不是分析侧

R428 §3.7 的两条候选修法里，第一条（读**显式终止符**）**不成立**：
那个桶的终止符的值是**未定义的变量** ⇒ 引擎**不知道**那里写的是零
⇒ 分析侧**读不出**长度。

★ 判据：**前端丢掉的东西要在前端修** —— 前提是**分析侧已经会读了**。
这里分析侧**读不出来**（值不知道）⇒ 只能在前端把那句话**放回 IR**。

### 2.4 ★ 两侧各带各的前端

本轮改的是**前端** ⇒ 旧侧必须是 **HEAD 的引擎 + HEAD 的前端**，
否则旧侧量的是一个**没人跑过的混合体**。
两侧快照里 `fathom-parser/classes` **逐类不同**，其余模块**逐类相同**
（`build_sides.py` 会核对）。

### 2.5 ★ IR 版本升版

`TacProgram.IR_VERSION`：`r420` → **`r429`**。

★ 理由：同一个源文件**现在产出的 TAC 不一样**了
（以前丢掉的语句回来了）⇒ **落盘的 TAC artifact** 是**过期的**
⇒ 缓存键要变。
★ 走**源文件**解析的**跑批不受影响**（那一层的缓存按**源文件**）
⇒ 本轮普查的**速度**与上一轮**一样**。

## 3. 测量

### 3.1 能力矩阵：948 半格，SAME 945 / CHANGED 3

| 半格 | 旧侧 | 新侧 |
| --- | --- | --- |
| `c119-r429-wide-literal-macro-report` | 1 | 1 ✔ |
| `c119-r429-wide-literal-macro-quiet` | **1** | **0** ✅ |
| `c119-r429-wide-literal-cross-file-report` | 1 | 1 ✔ |
| `c119-r429-wide-literal-cross-file-quiet` | **1** | **0** ✅ |
| `c119-r429-wide-printf-macro-report` | 1 | 1 ✔ |
| `c119-r429-wide-printf-macro-quiet` | **1** | **0** ✅ |

★ **动的正是三个安静半格**（1 → 0）：旧侧把**装得下**的程序报了，
新侧不报了。三个**报告**半格**逐格未动**（旧侧报它，是因为它量的是
**容量**——**对**的**结论**，**错**的**理由**）。

### 3.2 模块套件

**fathom-dfa / 旧 侧**：

```
[      3166 tests found           ]
[         3 tests skipped         ]
[      3155 tests successful      ]
[         5 tests failed          ]
```

红项（5 条）：

```
=> org.opentest4j.AssertionFailedError: case c119-r429-wide-literal-macro-quiet produced 1 finding(s) but is pinned at 0: r429_sink: ArrayAccess reached ArrayIndex ==> expected: <0> but was: <1>
=> org.opentest4j.AssertionFailedError: case c119-wideliteral-quiet (CWE-119) expected 0 finding(s) but got 1: ArrayAccess reached ArrayIndex ==> expected: <0> but was: <1>
=> org.opentest4j.AssertionFailedError: case c119-r429-wide-literal-macro-quiet (CWE-119) expected 0 finding(s) but got 1: ArrayAccess reached ArrayIndex ==> expected: <0> but was: <1>
=> org.opentest4j.AssertionFailedError: case c119-r429-wide-literal-cross-file-quiet (CWE-119) expected 0 finding(s) but got 1: ArrayAccess reached ArrayIndex ==> expected: <0> but was: <1>
=> org.opentest4j.AssertionFailedError: case c119-r429-wide-printf-macro-quiet (CWE-119) expected 0 finding(s) but got 1: ArrayAccess reached ArrayIndex ==> expected: <0> but was: <1>
```

**fathom-dfa / 新 侧**：

```
[      3166 tests found           ]
[         3 tests skipped         ]
[      3160 tests successful      ]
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

**fathom-parser / 旧 侧**：

```
[        53 tests found           ]
[         0 tests skipped         ]
[        49 tests successful      ]
[         4 tests failed          ]
```

红项（4 条）：

```
=> org.opentest4j.AssertionFailedError: the L prefix should NOT be split from the character literal. Got:
=> org.opentest4j.AssertionFailedError: the wide fill should keep its literal in one piece. Got:
=> org.opentest4j.AssertionFailedError: u prefix should be preserved. Got:
=> org.opentest4j.AssertionFailedError: the wide terminator should survive as one token. Got:
```

**fathom-parser / 新 侧**：

```
[        53 tests found           ]
[         0 tests skipped         ]
[        53 tests successful      ]
[         0 tests failed          ]
```

红项：**无**。


### 3.3 家族普查（20 个家族）

```
family         buckets    TP0 old    TP0 new   FP>0 old   FP>0 new     +TP     +FP
CWE121_OOB        495        232        232         48         47       0       0  LOST FP 1
CWE122_OOB        593        305        300         75         75       5       0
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
TOTAL            7149       1009       1004       1565       1564       5       0
lost a TP: 0   lost an FP: 1
```

**7149 个桶**：+TP=5、+FP=0、丢 TP=0、丢 FP=1。

**语料上动的家族**（2 个）：CWE121_OOB、CWE122_OOB。

本轮的新判定在语料上**确实触发**了。
⇒ 本轮的效果由**自写用例**承担（§3.1），语料只作「没有回退」的额外证据。

丢的那**一个桶**，是 R428 记下来的那个桶：`CWE121_Stack_Based_Buffer_Overflow__CWE806_wchar_t_declare_snprintf_68`（该桶的**两条**误报消失）。

两条误报的消失不是损失，是**精度变好**：好侧原先被报了（它的填充在容量上被定义为**容量**），修好之后它的**内容**可以被看见了。


### 3.4 语料上的定点探针

`tmp/r429/probe_corpus.py`（带 Juliet 头，按**变体**铺开）：

| 组 | 旧侧 | 新侧 |
| --- | --- | --- |
| 121 s08 宽 `declare` `snprintf` 68（**R428 记下的那个桶**） | 坏侧 + **好侧** | 坏侧 ✔ **好侧安静** ✅ |
| 121 s07 宽 `alloca` `memcpy` 68（**没有宏**的孪生） | 坏侧 | 坏侧 ✔ **逐字节未动** |
| 121 s06 窄 `alloca` `memcpy` 45 | 0 | 0 ✔（窄字面量**没**被拆） |
| 122 s09 窄 heap 45 | 0 | 0 ✔ |

### 3.5 口径等价

```
families compared: 20   identical: 20
THE OLD SIDE REPRODUCES THE PREVIOUS ROUND BYTE FOR BYTE
```

### 3.6 闸门链

```
suite: tests=1531 failures=0 errors=0 skipped=0
  cases                    1497
  as-expected              1465
  known-gaps               25
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

### 3.7 ★ 两侧快照里的 **IR 版本**

两侧快照是在**本轮的版本升版之前**
建的，所以新侧的 `TacProgram` 类带的是
**r420**，而仓库里的源文件已经是 **r429**
（本轮把版本从 r420 升到 r429）。

这个差异**不能改变任何判定**，原因有两个：

| | |
| --- | --- |
| **IR 版本是缓存键** | 它只出现在 `ScanRunner` 的
落盘 TAC 缓存键里（`TacCache.keyOf(IR_VERSION + ...)`）
；没有测试断言它 |
| **跑批是跟源文件解析的** | 跑批用的 `run_verdict.py`
里**没有**缓存（全文检索 `cache` = 0 次）
；缓存键不同只会导致缓存不命中 |

另外，**行尾归一**本身也不改变程序：
`tmp/r429/check_eol_probe.py` 把**同一个源文件**分别以
LF 与 CRLF 编译两次，两个类文件**逐字节
相同**：

```
io/github/maijunsec/fathom/cdtparser/preprocess/MacroTextualExpander.class LF=b68c0db269e0 CRLF=b68c0db269e0 SAME
io/github/maijunsec/fathom/tac/ir/TacProgram.class                       LF=3c4803a15b6a CRLF=3c4803a15b6a SAME
```

⚠ 但记在这里：下一轮建两侧快照时，
**先升版本、再建快照**，快照里就会带着
新版本（R430 的 `build_sides.py` 把 `TacProgram` 放进
`ENGINE_BOTH`，两侧同编。）

## 4. 留账

* **宽字符字面量的**值**还是错的**：`parseCharLiteral` 只认 `'` 开头的写法
  ⇒ `L'A'` 的**值**读成 **0**（`L'\0'` 碰巧对）。
  ⇒ 本轮**不影响长度**（长度看的是**个数**，不是**字符**）
  ⇒ 但任何要**比较字符值**的检查都会读到 0 ⇒ **留账**，
  下一轮修（同一个前端、同一个形状）。
* **终止符当长度事实**还没做：`*(gep p, i) = 0` ⇒ `strlen(p) <= i`
  （IR 里**有**这条信息）。R428 §3.7 列过它，本轮**证实**它在
  **那个桶**上**不成立**（值是未定义的变量）⇒ 留到下一轮，
  单独一轮、单独测量。
* **前端丢语句的其余形状**没查：这一轮查的是**宽字符字面量**；
  别的字面量/宏形状（`#` 运算符、`##` 拼接、字符串里的宏）**没动**。
* **`u8'x'`** 不是合法的 C 字面量（`u8` 只用于字符串），
  本轮的分词器**只**给 `L` / `u` / `U` 加前缀 ⇒ `u8'x'` 仍会被拆
  ⇒ **留账**（语料里没有这种写法）。

## 5. 落点

| 文件 | 动 |
| --- | --- |
| `fathom-parser/src/main/java/io/github/maijunsec/fathom/cdtparser/preprocess/MacroTextualExpander.java` | 分词器：宽**字符**前缀与字面量读成**一个** token |
| `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/ir/TacProgram.java` | `IR_VERSION` `r420` → `r429`（缓存键） |
| `fathom-parser/src/test/java/io/github/maijunsec/fathom/cdtparser/preprocess/R429WideCharLiteralTest.java` | 新增：分词器 6 例 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R429MatrixCases.java` | 新增：矩阵 3 格 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/MiniCases.java` | 接线（两个列表都要接） |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/RuleMiniCases.java` | 闸门用例一对 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/MatrixRegressionTest.java` | 格数 463 → 466 + 本轮断言 |
