# R424：*拷贝的长度* —— 拷贝的大小写成 `strlen(src)` 时，长度藏在一次**调用**里

> 轮次：R424。日期：2026-12-24。上一轮：[R423](./R423-CROSS-PROC-STRING-COPY-2026-12-24.md)
> 主题：Juliet 的 **CWE-806** 家族（以及 CWE-193 / CWE-805 一族）的写法是
> `memcpy(dest, data, strlen(data) * sizeof(char))` ⇒ 拷贝的大小是
> **字符串的长度**，而长度**是一次调用的结果** ⇒ 字符串长度的那个读取器
> **停在调用上** ⇒ 大小**不可知** ⇒ 溢出的那次拷贝**沉默**。
>
> 本轮动的是**读取器**（IR 形状**不变** ⇒ **IR 版本不动**），
> 两侧**各带各的引擎**（旧侧是 R423 的引擎）。
> 顺带查出：旧引擎那条「bare 形状」的报告**是一个巧合**，而且它同时在**报错东西**。

## 1. 观察：**越界侧**看不见「这次拷贝有多大」

```c
// tmp/r424/probe/r424_gaps.c
void r424_bad(void) {                 /* 99 个字符进 50 字节的缓冲区 */
    char data[100];
    memset(data, 'A', 99);
    data[99] = '\0';
    char dest[50] = "";
    memcpy(dest, data, strlen(data) * sizeof(char));
}
void r424_good(void) {                /* 49 个字符进 50 字节的缓冲区 */
    char data[100];
    memset(data, 'A', 49);
    data[49] = '\0';
    char dest[50] = "";
    memcpy(dest, data, strlen(data) * sizeof(char));
}
```

### 1.1 探针对照

| | 旧侧（R423 引擎） | 新侧（R424 引擎） |
| --- | --- | --- |
| `FINDINGS` | **0** | **1** |
| `r424_bad`（99 个字符进 50 字节） | 无 ❌ | ✅ |
| `r424_good`（49 个字符进 50 字节） | 无 ✔ | 无 ✔ |

★ 两个孪生只差**写了多少个字符** ⇒ 旧侧**两个都不报**
⇒ 「大小不可知」⇒ 静默。

### 1.2 IR 的形状：大小是**一次调用的结果**

```
data_0 = alloca char[100], data
call_0 = memset_0(data_0, 'A', 99)
gep_0  = gep data_0, 99
*(gep_0) = ' '
dest_0 = alloca char[50], dest
dest_0 = ""
call_1 = strlen_0(data_0)          ← ★ 长度是一次调用的结果
binop_0 = call_1 * 1                ← ★ 大小是它乘 sizeof(char)
call_2 = memcpy_0(dest_0, data_0, binop_0)
```

★ 大小那一格是 `binop_0 = call_1 * 1`（`sizeof(char)` 被前端折成 1）
⇒ 要知道它 ⇒ 要知道 `call_1` ⇒ `call_1` 是 **`strlen` 的结果**
⇒ **长度就在 `data_0` 那里**（`memset` 写了 99 个字符）。

### 1.3 ★ 读取器的「走定义链」**停在调用上**

`StringBoundTracker` 的走链认识四种定义：`Assign` / `Cast` / `Phi` / `BinaryOp`
⇒ **没有 `Call`** ⇒ 一次调用产出的值**从来不参加**这条链
⇒ `call_1` 没有上界 ⇒ 大小不可知。

★ 而「哪些指令参加走链」是由**命名那个值的函数**决定的
（`findAssignDef`）—— 这不是「再加一条规则」，是**那条链少认一种指令**。

## 2. ★★ 诊断之二：旧引擎那条「bare 形状」的报告是**一个巧合**

语料里还有另一种写法：**不乘** `sizeof(char)`：

```c
memcpy(dest, data, strlen(data));      /* bare */
```

探针（`tmp/r424/probe/r424_two_shapes.c`）：

| 形状 | 旧侧 | 新侧 |
| --- | --- | --- |
| `r424_bare`（99 个字符进 50 字节） | **报** ✅ | 报 ✅ |
| `r424_scaled`（同上，但乘了 `sizeof(char)`） | 无 ❌ | 报 ✅ |

★ 裸的形状旧引擎**早就会报** ⇒ 它走**另一条路**。把那条路找出来，
才看得见本轮真正的缺口 —— 以及**一个一直存在的误报**。

### 2.1 那条路是**基名碰撞**

长度表 `strlenByName` 是按 **`TacVar.name()`（基名）**建键的，而
**TAC 给每个调用结果起同一个基名 `call`**：

```
call_0 = memset_0(data_0, 'A', 99)    ← memset 的返回值，基名 "call"
call_1 = strlen_0(data_0)              ← strlen 的返回值，基名 "call"
```

`memset` 的那一条 fold 记的是**它自己的返回值**（`call_0`）
⇒ 表里多了一条 `strlenByName["call"] = 99`
⇒ 于是 `strlenBoundOf(call_1)`（strlen 的结果）**查到了 99**
⇒ 拷贝的大小成了 99 ⇒ 报。

⇒ ★ 旧引擎的这条报告**不是推理出来的，是撞出来的**：
它量的是**别处那次 `memset` 的界**。

### 2.2 而它撞错的时候，就是一个误报

```c
// tmp/r424/probe/r424_mech.c
void mech_collision_bare(void) {
    char big[100];
    memset(big, 'A', 99);          /* ← 另一个字符串的界 */
    char small[10] = "abc";
    char dest[50] = "";
    memcpy(dest, small, strlen(small));   /* 拷 3 个字节进 50 字节 */
}
```

| | 旧侧 | 新侧 |
| --- | --- | --- |
| `mech_collision_bare` | **报** ❌（误报：3 字节进 50 字节是安全的） | 无 ✅ |

★ 旧引擎**已经在报这个** ⇒ 这是**一个旧缺陷**，本轮把它**数出来**，
并**修掉**（§3.2）—— 不是藏起来。

## 3. 诊断与修法（**读取器**，IR 版本不动）

### 3.1 六处诊断

| # | 诊断 | 位置 |
| --- | --- | --- |
| ① | 走链**不认 `Call`** ⇒ 一次调用产出的值没有上界 | `StringBoundTracker.findAssignDef` |
| ② | 长度表**按基名建键** ⇒ 所有调用结果共用一条界 ⇒ 撞错就是误报 | `StringBoundTracker.strlenByName` |
| ③ | 乘法分支**是死代码**：上面那个「变量」分支无条件 `return` | `OutOfBoundsChecker.upperBoundForSymbolicSize` |
| ④ | 「长度调用」这个形状有**两个读取器**（R375 的路径条件摘要 + 本轮的走链），各读各的规则 | `OutOfBoundsChecker.resolveStrlenCallBound` / `StringBoundTracker.lengthOfCall` |
| ⑤ | **宽的那张表**（`wcslenByName`）**从来没有被填过**：`wmemset` 写的个数只记进了**窄的**那张表；
  **宽数组**的容量也**根本没进来**（那个 fold 的条件**只放行窄的数组**） | `StringBoundTracker.foldInstruction` |
| ⑥ | **单位不一致**：拷贝的大小是**字节数**，而目标的界是**元素数** ⇒ 宽字符的好侧（196 字节对 50 个元素）被当成溢出 | `OutOfBoundsChecker.checkCallSize` 的符号大小那一段 |

★ ③ 与 R317 的 `definedName` 是**同一课**：
**哪些指令参加一条链，由命名那个值的函数决定** ——
少认一种指令，那一族就永远沉默；这里少认的是 `Call`，
而**死代码**的那一条分支则从来没跑过。

★ ⑤ 是**普查拿出来的**：本轮把「由长度调用定义的值」改成
「问那次调用」之后，宽的那一族的真阳性**反而消失了**（语料 2 个桶）
⇒ 很快就算出了根因：宽的那张表**根本是空的**，
旧引擎能报，是因为**宽的那个长度**是用**窄的那张表**的碰撞答的。

★ ⑥ 也是**普查拿出来的**：本轮把那条**死分支复活**之后，宽字符的**好侧**开始被报 ⇒ 根因是**单位**：大小是字节数，界是元素数
⇒ 把符号大小**统一成字节数**，和目标的**字节容量**比。

### 3.2 修法

- **新增 `analyze/LengthCalls`**（**形状的唯一读取器**）：
  哪些调用是长度调用（`strlen` / `wcslen`），它**量的是哪个字符串**。
  两个读者都改问它 ⇒ **一个形状一个读取器**。
  ★ 两个读者问的**不是同一件事**：
  路径条件那一侧问的是**调用方上下文**的绑定（摘要），
  拷贝大小这一侧问的是**本函数自己**的事实（本地 fold）
  ⇒ 两个**视图**，不是两个**判定**。
- **`StringBoundTracker`**：
  - `findAssignDef` 认 **`Call`**（调用的 target 就是它定义的值）；
  - 两条走链加 `Call` 分支：**`strlen(x)` 的结果就是 `x` 的长度**；
  - ★ **由长度调用定义的值，长度问那次调用**（诊断②）：
    名字表**答不了**它 —— 表按基名建键，而所有调用结果共用基名 `call`

    ⇒ 表会拿**别的调用**的界来答 ⇒ 先问调用，答不出来就是「不知道」，
    **不许**退回那张表。
- **`StringBoundTracker` 的 fold**（诊断⑤）：
  `wmemset` 填的是**宽的缓冲区** ⇒ 它的个数就是**宽长度**的界

  ⇒ **宽的那张表**也记一条（窄的那条保留：窄的走链也会问宽的缓冲区）。
  ⇒ **宽数组**的容量也记进去：否则**同一个程序形状**在窄侧被量、在宽侧沉默
  （语料的跨文件族：填充在**另一个 TU** 里）。
- **`OutOfBoundsChecker`**：
  - `upperBoundForSymbolicSize` 的「变量」分支**不再无条件 return**

    ⇒ 下面那条乘法分支**活了**（诊断③）；
  - 符号大小**统一成字节数**（诊断⑥）：
    跟踪器给的是**元素数**（或窄字符数）⇒ **源的元素大小**把它变成字节数；
    而目标的容量也用**字节**的那个数（`boundBytes`）⇒ 两个数的单位一致。

  - `resolveStrlenCallBound` 改问 `LengthCalls`（诊断④），

    它那份私有的「读被调用者名字」的副本**删掉**。

### 3.3 ★ 形状收进共享读取器的那一步

`LengthCalls` 住的是**形状**（一次调用测的是哪个字符串），
**不是**那个字符串有多长 —— 后者由各自的视图回答：

| 视图 | 问的问题 | 事实来源 |
| --- | --- | --- |
| 拷贝大小（R424） | **本函数**里的这个字符串有多长？ | 本地 fold（`memset` / 字面量 / 分配点） |
| 路径条件（R375） | **调用方**传进来的这个缓冲区有多大？ | 摘要（`BufferSizeResolver`） |

⇒ 同一个程序在两侧得到的**数**可以不同 ——
那是**两个问题**，不是**两个判定**。

## 4. 测量

### 4.1 能力矩阵：924 半格，SAME 920 / CHANGED 4

本轮五格（CWE-119，**越界侧**）：

| 格 | 形状 | 报告半边 | 安静半边 | 旧侧 |
| --- | --- | --- | --- | --- |
| `c119-r424-strlen-size` | 大小是**字符串的长度**（源是**字面量**） | 1 | 0 | 0 ❌ |
| `c119-r424-strlen-size-scaled` | 同一个长度 **乘上 `元素大小`**（语料的写法） | 1 | 0 | 0 ❌ |
| `c119-r424-strlen-size-wide-scaled` | **宽字符**版：长度 **乘上 `sizeof(wchar_t)`** | 1 | 0 | 0 ❌ |
| `c119-r424-strlen-size-other-buffer` | 大小是**另一个字符串**的长度（函数里还有一个 `memset` 过的字符串） | 1 | 0 | **1** ❌ |
| `c119-r424-strlen-size-control` | **控制**：大小是**常量**（R318 覆盖过） | 1 | 0 | 1 ✅ |

- 三个报告半边 **0→1**（找回三条真阳性：
  字面量源的 **bare** 形状、语料的 **scaled** 形状，
  以及**宽字符**的 scaled 形状）；
- **安静半边 0→0**（同形状孪生：只差**写了多少字符**）；
- 第四格的**安静半边 1→0** ⇒ **旧引擎那条报告是误报**
  （3 个字节进 50 字节，它量的是**别处那次 `memset`**）
  ⇒ 本轮**修掉**（这条是旧缺陷，**数出来而不是藏掉**）；
- **控制格 1→1** —— R318 的形状**没被改坏**；
- 本轮占 **10 个半格**（五格 × 两半）⇒ 其余 **914 半格逐格未动**。

★ 本轮的变动全部落在**本轮的格**上，
其余 914 半格逐格未动。

### 4.2 模块套件

**fathom-dfa / 旧 侧**：

```
[      3102 tests found           ]
[         3 tests skipped         ]
[      3086 tests successful      ]
[        10 tests failed          ]
```

红项（10 条）：

```
=> org.opentest4j.AssertionFailedError: the source holds forty characters and the destination holds ten, so the copy overflows - and the length is the only thing that says so, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the size is the wide length times the element size - a byte count - and the destination holds fifty elements, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the copy is three characters into a ten-byte buffer, and the ninety-nine characters of the OTHER buffer say nothing about it, got: [[HIGH] OutOfBounds in r424_apply@<unknown>: ArrayAccess reached ArrayIndex  [Z3 counterexample: {}]] ==> expected: <0> but was: <1>
=> org.opentest4j.AssertionFailedError: the size is the length times the element size, and the shape is a different one from the bare length, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c119-r424-strlen-size-report produced 0 finding(s) but is pinned at 1: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c119-strlensize-report (CWE-119) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c119-r424-strlen-size-scaled-report (CWE-119) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c119-r424-strlen-size-report (CWE-119) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c119-r424-strlen-size-other-buffer-quiet (CWE-119) expected 0 finding(s) but got 1: ArrayAccess reached ArrayIndex ==> expected: <0> but was: <1>
=> org.opentest4j.AssertionFailedError: case c119-r424-strlen-size-wide-scaled-report (CWE-119) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
```

**fathom-dfa / 新 侧**：

```
[      3102 tests found           ]
[         3 tests skipped         ]
[      3096 tests successful      ]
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


### 4.3 家族普查

```
family         buckets    TP0 old    TP0 new   FP>0 old   FP>0 new     +TP     +FP
CWE121_OOB        495        279        260         43         44      21       3  LOST TP 2  LOST FP 2
CWE122_OOB        593        340        324         77         77      16       0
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
TOTAL            7149       1091       1056       1562       1563      37       3
lost a TP: 2   lost an FP: 2
```

**7149 个桶**：+TP=37、+FP=3、丢 TP=2、丢 FP=2。

**语料上动的家族**（2 个）：CWE121_OOB、CWE122_OOB。

本轮的新判定在语料上**确实触发**了。
⇒ 本轮的效果由**自写用例**承担（§4.1），语料只作「没有回退」的额外证据。

★ **两个桶把「最坏情况」的报丢了**（CWE121）：
`CWE806_wchar_t_alloca_ncat_62`（−2 TP / −2 FP）与
`CWE806_wchar_t_alloca_ncpy_43`（−1 TP / −1 FP）。

- 旧侧在这两个桶上**好侧和坏侧各报一条**
  （探针：`bad` 和 `goodG2B` 各一条）
  ⇒ 那条报告**分不出好坏**
  ⇒ 它量的是**那次 `alloca` 的字节数**（400），而目的地是 **50 个元素**
  ⇒ **单位不同** ⇒ 那是**撞出来的**。
- 本轮把「由长度调用定义的值，长度问那次调用」钉死
  （**不许**退回按基名建键的表）⇒ 那两个桶**一起沉默**
  ⇒ **真阳性和误报一起丢**（各 −3）⇒ **数出来，不藏**。
- 根因：**`alloca` 出来的宽缓冲区，它的**元素数**没人知道**
  （表里只有**字节数**；而**元素大小只有 cast 之后才知道**）
  ⇒ 下一步的机制：`alloca` 的字节数 ⇒ 缓冲区的**元素数**，
  记进**宽的那张表** ⇒ **宽侧**就能像**窄侧**那样被量（§5）。

### 4.4 口径等价

```
families compared: 20   identical: 20
THE OLD SIDE REPRODUCES THE PREVIOUS ROUND BYTE FOR BYTE
```

### 4.5 闸门链

```
suite: tests=1497 failures=0 errors=0 skipped=0
  cases                    1463
  as-expected              1431
  known-gaps               25
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

## 5. 留账

- **`strnlen(x, n)` 不算**：它给的是「长度**封顶**在 n」⇒ 那是**两个事实**的合流
  ⇒ 本轮**不算** ⇒ 那一族**仍然沉默** ⇒ 留账。
- **源串的长度不可知就不说**（探针里的 `r424-strlen-size-unknown`）
  ⇒ 「不知道」**不许**当长度用 ⇒ 留账。
- **上界是上界**：跟踪器给的是**最多**多长 ⇒ 报告的判据是
  「**最坏情况装不下**」⇒ 与**同函数**的检查**同一把尺子**。
- **长度表仍然按基名建键**（诊断②只治了「由调用定义的值」那一类）：
  两个**同名**的局部变量还会共用一条界 ⇒ 那是**另一个形状**
  ⇒ 留账，下一轮治。
- **跨文件的族（语料 4 个桶）：填充在**另一个 TU** 里 ⇒ 新引擎**只看得见容量**（而不是长度）
  ⇒ 它报的是**最坏情况**（拷贝的大小最多是容量）⇒ 它会报**好侧**也被报：
  Juliet 的那个「好」只是因为**另一个文件的内容**才安全。
  ⇒ 这是**一个可接受的交换**（换回来的真阳性与误报同步增），**数出来**，不藏。
  下一步的机制：**字符串的长度 ≤ 它指向的缓冲区的容量**（分配点的大小
  归算成元素数）。
- **本轮丢了两个桶的「最坏情况」报告**（CWE121：
  `CWE806_wchar_t_alloca_ncat_62`、`CWE806_wchar_t_alloca_ncpy_43`）：
  旧侧在**好侧和坏侧各报一条** ⇒ 那条报告**分不出好坏**
  ⇒ 它量的是**那次 `alloca` 的字节数**（400），而目的地是 **50 个元素**
  ⇒ **单位不同** ⇒ 撞出来的。
  本轮把「由长度调用定义的值，长度问那次调用」钉死
  （**不许**退回按基名建键的表）⇒ 那两个桶**一起沉默**
  ⇒ **−3 真阳性 / −3 误报**（§4.3）。
  ⇒ 根因：**`alloca` 出来的宽缓冲区，它的**元素数**没人知道**
  （表里只有**字节数**；而**元素大小只有 cast 之后才知道**）。
  ⇒ 下一步的机制：`alloca` 的字节数 ⇒ 缓冲区的**元素数**，
  记进**宽的那张表** ⇒ **宽侧**就能像**窄侧**那样被量。
  ★ 这也是 R424 那条纪律（宽窄两侧要给同一个答案）的**下一个实例**。
- **跟踪器的 `upperBoundForMemcpy` 是死代码**（全仓没有调用者）：它做的事（拷贝大小的上界）现在是检查器的 `upperBoundForSymbolicSize` 在做 ⇒ 此轮**不动**（不是本轮的机制）⇒ 留账。
- **`strlen` 的名字规则放宽了**：共享读取器认「名字以 `strlen` 结尾」的调用
  （旧规则只认**正好** `strlen`）⇒ 语料里**没有任何**别的 `*strlen` 调用
  （`[A-Za-z0-9_]strlen\s*\(` 在语料里 **0 命中**）⇒ 放宽在语料上是**惰性的**。

## 6. 落点

| 文件 | 作用 |
| --- | --- |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/LengthCalls.java` | **新**：长度调用这个形状的唯一读取器 |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/StringBoundTracker.java` | 走链认 `Call`；由调用定义的值长度问那次调用；`wmemset` 的个数也记进**宽的**那张表；**宽数组**的容量也进宽表 |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/memory/OutOfBoundsChecker.java` | 乘法分支复活；路径条件那一侧改问共享读取器 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R424MatrixCases.java` | **新**：矩阵第一百一十版（5 格） |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R424StringLengthCopySizeTest.java` | **新**：本轮的定向用例（11 例） |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/RuleMiniCases.java` | CWE-119 规则用例（大小是长度 × 元素大小） |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/MiniCases.java` | 接线新格 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/MatrixRegressionTest.java` | 格数 449→454、本轮绿断言 |
| `fathom-dfa/scripts/r270_mini_case_baseline.txt` | 闸门基线 |
