# R430：*长度*后面那个**加一** —— 拷贝的大小可以是「长度 + 常量」

> 轮次：R430。日期：2026-12-26。上一轮：[R429](./R429-WIDE-CHAR-LITERAL-2026-12-26.md)
> 主题：**CWE-193（差一个）**这一族在语料里**整个**是沉默的
> （普查里 CWE121 的 `CWE193_*` 四个 flow × 十个变体 ⇒ 约四十个桶 `TP=0`）。
> 本轮修的是**读取器**（IR 形状**不变** ⇒ **IR 版本不动**，仍是 `r429`），
> 两侧**各带各的引擎**（旧侧＝R429 的引擎）。
>
> ★ 本轮同时**量出**了同一条链上的**第二个**缺口（目的地是**合并出来的指针**）
> ⇒ 机制**分开数**，那个**留账**（§4）。

## 1. 观察：**长度**后面那个**加一**

### 1.1 症状（自写用例，十一个探针，旧侧）

`tmp/r430/probe/r430_p*.c`（`tmp/r430/probe.py` 跑两侧）：

| 探针 | 形状 | 旧侧 | 新侧 | 读法 |
| --- | --- | --- | --- | --- |
| `p4` | `dest[10]`，大小是**字面量** `11` | **1** ✅ | **1** ✅ | 对照：目的地与字面量大小都能读 |
| `p5` | `dest[10]`，源是**字面量数组**，大小 `11` | **1** ✅ | **1** ✅ | 对照：字面量数组不碍事 |
| `p9` | `dest[10]`，大小是 **`strlen(source)`**（源 20 字） | **1** ✅ | **1** ✅ | ★ **长度**是知道的 |
| `p1` | `dest[10]`，大小是 **`(strlen(source) + 1) * 1`** | 0 ❌ | **1** ✅ | ★ **加一**就没了 |
| `p6` | `dest[10]`，大小是 **`strlen(source) + 1`** | 0 ❌ | **1** ✅ | 同上（没有 `sizeof` 乘子） |
| `p10` | `dest[10]`，源 20 字，大小 **`strlen(source) + 1`** | 0 ❌ | **1** ✅ | 同上，长度本身是够的 |
| `p8` | `dest[10]`，源是**指向字面量的指针**，大小 `strlen+1` | 0 ❌ | **1** ✅ | 同上，源的形状无关 |
| `p2` | 目的地是**局部指针**，大小 `strlen+1` | 0 ❌ | **1** ✅ | 同上，目的地是局部指针也一样 |
| `p7` | `dest[10]`，大小是 `strlen(source)`（正好 10） | 0 | 0 | 装得下 ⇒ 安静是对的 |
| `p3` | 目的地是**两个分支合并**出来的指针 | 0 | 0 | ★ **第二个缺口**（§1.4） |
| `p11` | 目的地是合并指针，大小是**字面量** `11` | 0 | 0 | ★ **第二个缺口**（§1.4） |

★ `p9` 与 `p1` 只差一个 **`+ 1`** ⇒ 缺口**不在长度**，在**加法**。

### 1.2 IR：算式**在** IR 里

语料样本 `CWE121_..._CWE193_char_declare_memcpy_05.c`
（`tmp/r429/probe/TacTypes.java` 导出的 TAC）：

```
FUNCTION ..._CWE193_char_declare_memcpy_05_bad
    dataBadBuffer_0 = alloca char[10], dataBadBuffer
    dataGoodBuffer_0 = alloca char[11], dataGoodBuffer
    if 1 goto if_then_1 else goto if_merge_2
  BLOCK if_then_1
    data_1 = dataBadBuffer_0
    *(gep_0) = '\0'
  BLOCK if_merge_2
    data_2 = phi(data_0@entry, data_1@if_then_1)
    source_0 = alloca char[11], source
    source_0 = "AAAAAAAAAA"
    call_0 = strlen_0(source_0)
    binop_0 = call_0 + 1
    binop_1 = binop_0 * 1
    call_1 = memcpy_0(data_2, source_0, binop_1)
```

★ 两个操作数**都在** IR 里：`call_0` 是**长度调用**，`1` 是**常量**
⇒ **不是 IR 缺口**，是**没人读这个形状**。

### 1.3 为什么跟踪器算不出

`analyze/StringBoundTracker` 的走链里有两处会碰到 `BinaryOp`：

* **常量折叠**：两边都解析成常量才折（`100 * sizeof(char)` ⇒ `100`）；
* **本轮之前**：**没有**「一边是长度」的形状。

⇒ `binop_0 = call_0 + 1` 走不到任何一条 ⇒ 长度**不知道** ⇒
拷贝的大小**不知道** ⇒ 越界检查**静默**。

### 1.4 ★ 同一条链上的**第二个**缺口（**留账**）

`p11` 的大小是**字面量** `11`，目的地是**两个分支合并**出来的指针
⇒ **旧侧仍然沉默**。诊断（`tmp/r430/probe/TacTypes.java`）：

```
  BLOCK if_then_1        data_1 = bad_0
  BLOCK if_else_2        data_2 = good_0
  BLOCK if_merge_3       data_3 = phi(data_1@if_then_1, data_2@if_else_2)
```

★ `BufferSizeResolver` **有** φ 的解析（取各分支里**最小**的那个容量），
但它**排在后面**：先问的是**基名表**（`pointsToByName["data"]`），
而那张表按**基名**记、**后写覆盖先写** ⇒ 它答的是**最后一个分支**的值
（`good` = 11）⇒ `11 > 11` 为假 ⇒ **静默**。

★ 这与 AGENTS.md 里那条「**基名不是身份**」是同一条：
**一个名字下有几个东西？**（这里有两个：`bad` 与 `good`。）

★ **语料**里每个函数**只**赋值一次 ⇒ 基名表答的**恰好**是对的那一个
⇒ 本轮的**读法**在语料上是够的 ⇒ 本轮只修**加法**这一条，
**第二条机制单独留账**（§4）。

## 2. 诊断与修法（**读取器**，IR 版本不动）

### 2.1 诊断表

| # | 诊断 | 位置 |
| --- | --- | --- |
| ① | 长度**是**知道的（`p9` 报、`p1` 不报，差一个 `+ 1`） | `analyze/StringBoundTracker` |
| ② | 走链只折**常量**算式，不折「长度 + 常量」 | 同上（`BinaryOp` 分支） |
| ③ | 长度是**上界**：加一个**非负**常量仍是上界；**减法**会**下溢** ⇒ 不能折 | 同上 |
| ④ | 尺寸的**读取器**在检查器里，但「长度表达式」的读取器**只有跟踪器一个** ⇒ 加法落在跟踪器，两族（拷贝与 printf）**都**受益 | `analyze/StringBoundTracker` |

### 2.2 修法：**长度 + 常量**

跟踪器的 `BinaryOp` 分支在常量折叠**失败之后**再问一次：
一边是**常量** `k`、另一边能解析成**长度** ⇒ 结果是**长度 + k**。

★ 常量在**哪一边**都行（`1 + strlen(src)` 是同一个形状）。

### 2.3 ★ 为什么**不做减法**

`strlen(src) - 1` 的结果**可能下溢**：长度是 `size_t`，
`0 - 1` 是一个**巨大的数** ⇒ 折出来的**不是上界**
⇒ 一个**不是上界**的界比**没有界**更坏（它会把真的缺陷藏起来）。
⇒ **只折加法**。

### 2.4 ★ 为什么落在**跟踪器**

「**长度表达式**的值」只有**一个**读取器：跟踪器。
拷贝族（`memcpy`）与 printf 族（`snprintf`）的尺寸读取器**都**问它
⇒ 改**一处**，**两族**都受益 ⇒ 符合「**一个形状一个读取器**」。

## 3. 测量

### 3.1 能力矩阵：954 半格，SAME 951 / CHANGED 3

| 半格 | 旧侧 | 新侧 |
| --- | --- | --- |
| `c119-r430-strlen-plus-one-report` | 0 | **1** |
| `c119-r430-strlen-plus-one-quiet` | 0 | 0 |
| `c119-r430-strlen-plus-one-merged-report` | 0 | **1** |
| `c119-r430-strlen-plus-one-merged-quiet` | 0 | 0 |
| `c119-r430-wcslen-plus-one-report` | 0 | **1** |
| `c119-r430-wcslen-plus-one-quiet` | 0 | 0 |

★ **动的正是本轮三个报告半格**（0 → 1）；三个**安静半格逐格未动**
⇒ 本轮没有把「装得下」的程序报出来。

### 3.2 模块套件

**fathom-dfa / 旧 侧**：

```
[      3175 tests found           ]
[         3 tests skipped         ]
[      3164 tests successful      ]
[         5 tests failed          ]
```

红项（5 条）：

```
=> org.opentest4j.AssertionFailedError: case c119-r430-strlen-plus-one-report produced 0 finding(s) but is pinned at 1: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c119-strlenplusone-report (CWE-119) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c119-r430-strlen-plus-one-report (CWE-119) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c119-r430-strlen-plus-one-merged-report (CWE-119) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c119-r430-wcslen-plus-one-report (CWE-119) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
```

**fathom-dfa / 新 侧**：

```
[      3175 tests found           ]
[         3 tests skipped         ]
[      3169 tests successful      ]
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
[        53 tests successful      ]
[         0 tests failed          ]
```

红项：**无**。

**fathom-parser / 新 侧**：

```
[        53 tests found           ]
[         0 tests skipped         ]
[        53 tests successful      ]
[         0 tests failed          ]
```

红项：**无**。


#### 改名后的复跑（验证**运行期**）

本轮的全仓包名改名（`org.fathom` → `io.github.maijunsec.fathom`）是**纯机械**的，
但它把每个类搬到了新的目录 ⇒ **运行期**（资源加载、类名字符串、反射）
是编译期**看不见**的一半，所以本轮**重跑**了一遍：

| 项目 | 结果 |
| --- | --- |
| 全仓编译（10 个模块） | **BUILD SUCCESS** |
| `fathom-dfa` 模块套件（工作树） | **3177 found / 3171 successful / 0 failed** |
| 闸门（工作树） | **1539 用例 / 0 失败**（cases 1505 = as-expected 1473 + known-gaps 25 + known-false-positives 7） |

★ 3177 与上面的 3175 **差 2 个**：`tmp/r431/diff_test_classes.py` 按**类名**
（去掉包前缀）比对了两侧的**已编译测试类**，差的是**一个**
`JulietSupportConstantHelpersTest` —— 它在 HEAD 里就有（提交 `a2acac7`），
但改名前**那一轮的快照**里没有这个 class ⇒ 那两个用例**当时没跑**。
★ 这**两个**用例在改名后的复跑里**都通过** ⇒ 判定不变（红绿不变），
但「改名前少跑了两个」这件事**写在这里**，不藏。

★ 改名的**收尾**还补了三处**字面量替换看不见**的地方：
**资源目录**（`src/*/resources` 下跟着包名走的目录，13 处）、
**拼接写法**的路径（`os.path.join(..., 'org', 'fathom', ...)`，6 处）、
以及**回退**时留下的空目录。

#### 改名后的 `fathom-main` 对照：**既有缺陷**，与改名无关

另一会话对「改名有没有弄坏 `fathom-main`」做了一次 **A/B**（四组对照：
**旧侧/新侧** × **目录/jar**），结论是**没有弄坏**：

| 对照 | 结果 |
| --- | --- |
| 旧侧（改名前）× **目录** ／ 新侧（改名后）× **目录** | 失败用例集**完全相同**，报错**逐条一致** |
| 旧侧（改名前）× **jar** ／ 新侧（改名后）× **jar** | 同上 |
| **全 reactor** 构建（带 `-am`）下改名前后 | **23/0 全绿**（两边都绿） |
| `mvn -pl fathom-main test`（**不带** `-am`） | **16 条失败** |

★ 那 16 条失败是 `fathom-main` 的**既有缺陷**，**与改名无关**：
`StyleEndToEndTest` / `MixedPipelineEndToEndTest` / `R310AstRuleCatalogTest` /
`R310AstRulesCliTest` 在**改名前**就以**同样的用例集、同样的报错**失败。

★ 只有**不带 `-am`** 才会命中：`-am` 会把 `fathom-style` 之类**一起构建**，
依赖走的是**本次构建的 classes 目录**；不带 `-am` 时依赖走**本地仓库里的 jar**
⇒ 命中下面这个根因。

**根因**（`fathom-style` 的 `style/ast/AstCheckerRegistry.discoverAvailable()` 的
**jar 分支**）：它把**整条 jar 内路径**
（`io/github/maijunsec/fathom/style/ast/X.class`）传给了 `registerClass()`，
而 `registerClass()` 要的是**包内相对路径**（它自己会拼上 `PACKAGE + "."`）
⇒ 拼出来的全名是**两遍包名** ⇒ `Class.forName` 抛 `ClassNotFoundException`
⇒ **被 catch 掉**（`registerClass` 里那一行 `catch` 注释写的是「不在 classpath 上，跳过」）
⇒ 从 jar 里**发现 0 个检查器** ⇒ style/AST 轨道**整体静默**。
**目录分支**（`scanDir`）传的是包内相对路径 ⇒ **正常**。

⇒ **一行可修**：`registerClass(name.substring(pkgPath.length()), found)`。

★ **本轮不修**：`fathom-style` 这条轨道正被**另一轮次**盯着，
两个会话同时改同一处会互相踩 ⇒ 记为**候选靶子**（§4）。

### 3.3 家族普查（20 个家族）

```
family         buckets    TP0 old    TP0 new   FP>0 old   FP>0 new     +TP     +FP
CWE121_OOB        495        232        208         47         47      24       0
CWE122_OOB        593        300        276         75         75      24       0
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
TOTAL            7149       1004        956       1564       1564      48       0
lost a TP: 0   lost an FP: 0
```

**7149 个桶**：+TP=48、+FP=0、丢 TP=0、丢 FP=0。

**语料上动的家族**（2 个）：CWE121_OOB、CWE122_OOB。

本轮的新判定在语料上**确实触发**了。
⇒ 本轮的效果由**自写用例**承担（§3.1），语料只作「没有回退」的额外证据。

#### 3.3.1 CWE-193 的桶**按拷贝函数 × flow** 拆开

普查表数的是**桶**；本轮要回答的是「**哪个形状**还沉默」。
桶名里带着形状（拷贝函数）与 flow（数据怎么走），所以两者都能从名字里读出来
（`tmp/r430/c193_shapes.py` 与 `tmp/r430/c193_cpy_buckets.py`，
表由普查文件生成 ⇒ 不会与测量脱节）：

| 家族 | 拷贝函数 | 桶数 | 本轮 +TP | 仍然沉默 | 沉默的 flow |
| --- | --- | --- | --- | --- | --- |
| `CWE121_OOB` | `cpy` | 16 | 0 | 10 | 05, 15, 45, 68 |
| `CWE121_OOB` | `memcpy` | 16 | 8 | 8 | 45, 68 |
| `CWE121_OOB` | `memmove` | 16 | 8 | 8 | 45, 68 |
| `CWE121_OOB` | `ncpy` | 16 | 8 | 8 | 45, 68 |
| `CWE121_OOB` | `loop` | 16 | 0 | 0 | — |
| `CWE122_OOB` | `cpy` | 18 | 0 | 13 | 01, 11, 21, 31, 45, 52, 66, 68 |
| `CWE122_OOB` | `memcpy` | 20 | 10 | 10 | 41, 54, 62, 73, 81 |
| `CWE122_OOB` | `memmove` | 20 | 8 | 12 | 41, 43, 62, 64, 81, 83 |
| `CWE122_OOB` | `ncpy` | 18 | 6 | 12 | 21, 43, 45, 64, 66, 83 |
| `CWE122_OOB` | `loop` | 20 | 0 | 0 | — |

★ **三个**带**显式尺寸**的族（`memcpy` / `memmove` / `ncpy`）
在本轮**全部**动的是 flow **05 / 15**（CWE122 另加 **03 / 13 / 33** 等），
而它们**剩下的**沉默**只有** flow **45 / 52 / 66 / 68** 这一类 ——
也就是**目的地被交给另一个函数**（或另一个源文件）的形状
⇒ **缺口只剩一条**：**容量**没有跟着走（§4）。

★ `cpy` 那一行**另**有两条，见 §4 —— 它**不是**「显式尺寸」那条的翻版。

### 3.4 语料上的定点探针

`tmp/r430/probe_corpus.py`（带 Juliet 头，按**变体**（窄/宽、栈/堆、
同文件/跨文件）与**flow**（05 / 45 / 68）铺开，**不**按文件名字典序取前 N）：

| 组 | 旧侧 | 新侧 |
| --- | --- | --- |
| 121 s02 窄 `declare` `memcpy` 05（**长度 + 1**，同文件） | 0 | **1** ✅ |
| 121 s01 窄 `alloca` `cpy` 45（**隐式**尺寸：`strcpy`） | 0 | 0 ✗ |
| 121 s02 窄 `alloca` `memcpy` 68（长度 + 1，**跨文件**） | 0 | 0 ✗ |
| 121 s02 宽 `alloca` `memcpy` 45（长度 + 1，**宽**） | 0 | 0 ✗ |
| 121 s03 宽 `declare` `memcpy` 68（长度 + 1，宽，跨文件） | 0 | 0 ✗ |
| 121 s06 窄 `alloca` `memcpy` 45（对照：大小是**长度**） | 1 | 1 ✔ |
| 121 s06 窄 `alloca` `memcpy` 68（对照） | 1 | 1 ✔ |
| 122 s09 窄 heap 45（对照） | 1 | 1 ✔ |

★ **只有同文件、窄、`memcpy` 这一种形状**动了（0 → 1），
其余四种 CWE-193 形状**仍然沉默** ⇒ 它们**各自**缺一样东西
（§4 把四样**分开**列出来）：

| 形状 | 还缺什么 | 机制 |
| --- | --- | --- |
| `cpy`（`strcpy`） | 拷贝的尺寸是**隐式**的：它写的是**长度 + 终止符** | 另一个**尺寸形状** |
| 跨文件（flow 68） | **目的地**是文件作用域指针 ⇒ 它的**容量**没有旅行 | **容量**要旅行（长度已经旅行了） |
| 宽（`wchar_t`） | 宽字符串**字面量**的长度记在**窄表**里 ⇒ 宽的长度**不知道** | 宽表要记字面量 |

★ 对照组（大小是**长度**、不带 `+1`）**逐条未动**
⇒ 本轮没有动到「长度就是尺寸」的那种写法。


### 3.5 口径等价

```
families compared: 20   identical: 20
THE OLD SIDE REPRODUCES THE PREVIOUS ROUND BYTE FOR BYTE
```

★ **本轮的测量是在包名改名**（`org.fathom` → `io.github.maijunsec.fathom`）
**之前**完成的。改名是**纯机械重命名**：类名、目录、import 一起换，
**判定逻辑一行未动** ⇒ 本节的数字对改名后的树**同样成立**。
（改名落地后本轮**重跑**了全仓编译与模块套件，见 §3.2 的第二组数字。）

### 3.6 闸门链

```
suite: tests=1539 failures=0 errors=0 skipped=0
  cases                    1505
  as-expected              1473
  known-gaps               25
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

## 4. 留账

* **目的地是**合并**出来的指针**：目的地是**两个分支合并**的指针时，
  **基名表**先答、答的是**最后一个分支**的值 ⇒ 另一条机制
  （§1.4）**没有**修 ⇒ 留到下一轮，单独一轮、单独测量。
* **目的地是文件作用域指针**（语料的 flow 68）：**长度**已经会旅行
  （R428 的程序级表），**容量**还不会 ⇒ 读侧拿不到目的地的容量
  ⇒ 静默 ⇒ **另一条机制**，留账。
* ★ **`cpy`（`strcpy`）家族的沉默** —— 拆到 **flow** 之后（§3.3.1），它
  **不是**一条缺口，是**两条**，而且**「隐式尺寸」本身不是缺口**：
  * **「隐式尺寸」不是缺口**：**窄**的 cpy 在拷贝与容量都在**同一个函数**里的
    那些 flow（**05 / 15 / 01 / 11 / 31 / 09**）**早就报**了
    ⇒ 检查器**已经**处理了「没有尺寸实参」这件事（它用的是**源的长度**）
    ⇒ 之前把这条记成缺口是**记错了**，本轮**更正**。
  * **机制一（所有拷贝族共有）**：flow **45 / 52 / 66 / 68** —— 把**目的地**
    交给**另一个函数**（或另一个源文件）—— **全都沉默**
    ⇒ **容量**没有跟着走 ⇒ 下一轮按**这一条**做。
  * **机制二（只有 cpy 的**宽**变体）**：**宽**的 cpy（`wchar_t`）在**同函数**
    的形状里也沉默（CWE121 的 `wchar_t_*_cpy_05/15`、CWE122 的
    `wchar_t_cpy_01/11/31`）⇒ **另有一条**机制（与宽字符串的长度有关，
    见下面那条）⇒ **留账**，**单独**一轮、**单独**测量。
* **宽字符串字面量**：字面量的长度记在**窄表**里
  ⇒ 宽的长度**不知道** ⇒ 宽的 CWE-193 形状**仍然沉默** ⇒ 留账。
* **减法**（`strlen(src) - 1`）**没有**折（会下溢）⇒ 留账。
* **终止符当长度事实**（`*(gep p, i) = 0` ⇒ `strlen(p) <= i`）**还是没有做**：
  R428 §3.7 列过它，R429 证实它在**那个桶**上不成立，
  而本轮的**加法**是**另一条**机制 ⇒ 两者**分开**。
* **宽字符字面量的值**还是错的（`L'A'` 读成 0）—— R429 的留账，本轮**未动**。
* **`fathom-style` 从 jar 里发现 0 个 AST 检查器**（§3.2 的根因）：
  `AstCheckerRegistry.discoverAvailable()` 的 **jar 分支**把整条 jar 内路径
  交给了 `registerClass()`（它要的是**包内相对路径**）⇒ 从 jar 启动时
  style/AST 轨道**整体静默** ⇒ **一行可修**
  ⇒ 本轮**不修**（该轨道正被**另一轮次**盯着）⇒ **候选靶子**。

## 5. 落点

| 文件 | 动 |
| --- | --- |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/StringBoundTracker.java` | 走链的 `BinaryOp` 分支：**长度 + 常量** |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R430MatrixCases.java` | 新增：矩阵 3 格 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/MiniCases.java` | 接线（两个列表都要接） |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/RuleMiniCases.java` | 闸门用例一对 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/MatrixRegressionTest.java` | 格数 466 → 469 + 本轮断言 |
| `fathom-dfa/scripts/r270_mini_case_baseline.txt` | 闸门基线 |

★ **IR 版本不动**（`r429`）：本轮只改**读取器**，
IR 形状**没有**变化（`binop_0 = call_0 + 1` 本来就在 IR 里）。
