# R419：*下法* —— 直接声明器的拷贝要写**变量**，不是写**名字**

> 轮次：R419。日期：2026-12-24。上一轮：[R418](./R418-FUNCTION-POINTER-COPY-2026-12-24.md)
> 主题：R418 让读取器认了**拷贝**（指针可以持有另一个指针的值）；
> 但**直接声明器**写法的前端把拷贝的来源写成了**名字**（一个字符串常量）
> ⇒ 读取器分不出「函数的名字」和「变量的名字」⇒ 那条路仍然到不了 sink。
>
> 本轮动的是**前端**，所以 **IR 版本升版**（`r416` → `r419`），
> 两侧**各带各的前端**（旧侧是 R418 的引擎）。

## 1. 观察：同一个 C 构造，前端有**两种下法**

```c
// tmp/r419/probe/r419_gaps.c
static cmd_fn g_addr = &system;        /* 文件作用域，持有 sink 的地址 */

void r419_typedef_copy(void) {
  cmd_fn p = g_addr;                   /* typedef 形式   → p_0 = g_addr_0 */
  p(buf);
}

void r419_direct_copy(void) {
  int (*b)(const char *) = g_addr;     /* 直接声明器形式 → b_0 = "g_addr" */
  b(buf);
}
```

### 1.1 探针对照

| | 旧侧（R418 引擎） | 新侧（R419 引擎） |
| --- | --- | --- |
| `FINDINGS` | **1** | **2** |
| `r419_typedef_copy`（控制：R418 覆盖的形状） | ✅ | ✅ |
| `r419_direct_copy`（**直接声明器**的拷贝） | 无 | ✅ |
| `r419_direct_copy_safe`（同一形状，目标不是 sink） | 无 | 无 ✔ |
| `r419_init_copy`（文件作用域拷贝的**初值**） | 无 | 无 ❌ |

★ 探针是在**改代码之前**先在旧引擎上跑过一次：那一次拿到的是
「缺口长什么样」的证据（下面那条 `b_0 = "g_addr"`），
改完再跑 ⇒ 形状变了、发现多了一条。
**只跑新侧就看不出原来是什么形状。**

### 1.2 IR 的形状（`DumpEngineTac`）

旧侧：

```
r419_typedef_copy:  p_0 = g_addr_0      ← 变量
r419_direct_copy:   b_0 = "g_addr"      ← ★ 名字（字符串常量）
```

新侧：

```
r419_typedef_copy:  p_0 = g_addr_0      ← 变量
r419_direct_copy:   b_0 = g_addr_0      ← ★ 变量（形状与 typedef 形式一致）
```

★ 前端读不出**函数类型声明器**里的变量 ⇒ 兜底把**名字**写成一个字符串常量。

### 1.3 ★ 这个字符串常量**背了两句话**

- 「这个字符串是**函数**的名字」⇒ **绑定**（`int (*fp)(...) = system;`）；
- 「这个字符串是**变量**的名字」⇒ **拷贝**（`int (*fp)(...) = g;`）。

⇒ 读取器**分不出** ⇒ 所以拷贝那条路在 R418 之后**仍然**到不了 sink。

★ 而这两句话**只有一条**是对的：函数的**名字**就是绑定值，
变量的**名字**不是（拷贝的值是**来源持有的东西**，不是那个变量的地址）。

### 1.4 ★ 两个缺口，**机制不同** —— 本轮只修一个

R418 留下的两笔账都在「文件作用域的拷贝」上：

| 缺口 | 形状 | 机制 | 本轮 |
| --- | --- | --- | --- |
| ① | `int (*b)(const char *) = g_addr;`（局部，来源是文件作用域） | 前端把来源写成**名字** | **本轮修** |
| ② | `static cmd_fn g_copy = g_addr;`（文件作用域的拷贝） | 文件作用域的**初值根本没进 IR** | 留账 |

★ ②在探针里是 `r419_init_copy`：它的调用点是
`call_1 = g_init_copy_0(buf_0)`，而 `g_init_copy` 的**初值**在 IR 里没有 ⇒
那不是一个「下法」问题，是**事实缺失** ⇒ 另一轮的事。

## 2. 诊断：前端的兜底问错了问题

`fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/DeclarationTranslator.java`
的 raw-signature 恢复问的是「这个名字**有没有可见的定义**」
（`ctx.hasVisibleDefinition`）
⇒ 那个问题只看得见**当前函数里读过的变量**
⇒ **文件作用域的变量**看不见 ⇒ 兜底写成名字。

★ 而**文件作用域的变量**前端本来就是知道的
（`TacBuilderContext.isFileScopeVariable`，R417 立的）
⇒ 判据本来就该加上这一条。

★ 问句本身也可以换个问法：**「这个名字是什么」**（函数？变量？）
比「我有没有见过它」**更准** —— 后者依赖**读取的顺序**，
前者只依赖**这个名字在这个单元里是什么**。

## 3. 修法（**前端**，IR 版本升）

- 判据加一条：**是本 TU 的文件作用域变量** ⇒ 解析成**变量**；
  - `ctx.hasVisibleDefinition(name) || ctx.isFileScopeVariable(name)`
    ⇒ `ctx.currentVersion(name, fpType)`；
- 形状与 typedef 形式**一致**（一个变量引用）
  ⇒ R418 的读取器**一个就够**，分析侧**零改动**；
- 函数的**名字**仍然写成字符串常量（那才是绑定值）
  ⇒ `isFileScopeVariable` 排除**已声明的函数**，判据不会误伤；
- `TacProgram.IR_VERSION` `r416` → **`r419`**
  （拷贝的下法变了 ⇒ 落盘的 TAC 缓存键要跟着变）。

★ 旧侧必须是**旧前端**编译出来的引擎：
否则旧侧量的是一个**没人跑过的混合体**（新前端 + 旧分析，或反过来）。

## 4. 测量

### 4.1 能力矩阵：888 半格，SAME 887 / CHANGED 1

本轮两格（CWE-78，**下法**）：

| 格 | 形状 | 报告半边 | 安静半边 | 旧侧 |
| --- | --- | --- | --- | --- |
| `c78-r419-funcptr-copy-direct-declarator` | 直接声明器 ← 文件作用域 | 1 | 0 | 0 ❌ |
| `c78-r419-funcptr-copy-typedef-control` | **控制**：typedef 形式（R418 覆盖） | 1 | 0 | 1 ✅ |

- 报告半边 **0→1**（找回一条真阳性）；
- 安静半边 **0→0**（**同形状孪生**：同一份源、同一根指针、同一次调用，
  只把指针持有的**目标**换成一个**不是 sink** 的函数 ⇒ 不报）；
- **控制格 1→1** —— R418 覆盖的形状**没被改坏**；
- 其余 884 半格**逐格未动**。

### 4.2 模块套件

**fathom-dfa / 旧 侧**：

```
[      3021 tests found           ]
[         3 tests skipped         ]
[      3012 tests successful      ]
[         3 tests failed          ]
```

红项（3 条）：

```
=> org.opentest4j.AssertionFailedError: the copy holds what the file-scope pointer holds, so the tainted buffer reaches the sink behind it, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c78-taint-funcptr-copy-direct-declarator-report (CWE-78) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c78-r419-funcptr-copy-direct-declarator-report (CWE-78) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
```

**fathom-dfa / 新 侧**：

```
[      3021 tests found           ]
[         3 tests skipped         ]
[      3015 tests successful      ]
[         0 tests failed          ]
```

红项：**无**。

**fathom-tac / 旧 侧**：

```
[       379 tests found           ]
[         0 tests skipped         ]
[       378 tests successful      ]
[         1 tests failed          ]
```

红项（1 条）：

```
=> org.opentest4j.AssertionFailedError: the copy hands over the VALUE of the other pointer, so the IR should carry the variable and not the name of it; the value is "other" ==> Unexpected type, expected: <io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar> but was: <io.github.maijunsec.fathom.tac.ir.TacOperand.TacConst>
```

**fathom-tac / 新 侧**：

```
[       379 tests found           ]
[         0 tests skipped         ]
[       379 tests successful      ]
[         0 tests failed          ]
```

红项：**无**。


### 4.3 家族普查

### 4.3.1 桶级：**NULL 侧**的 15 个家族

```
family         buckets    TP0 old    TP0 new   FP>0 old   FP>0 new     +TP     +FP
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
TOTAL            5505         43         43       1413       1413       0       0
lost a TP: 0   lost an FP: 0
```

**5505 个桶**：+TP=0、+FP=0、丢 TP=0、丢 FP=0。

★ **这 15 个家族挂的是 null 检查器** —— 桶级这一段量的是**空指针侧**有没有回退（空指针侧也读**函数指针的目标**，那张表是**共享**的 ⇒ 逐字节相同说明**没有改坏**空指针侧）。
★ 本轮的新能力在**污点侧**（sink 藏在**函数指针**的**拷贝**后面，而拷贝的来源是**文件作用域的指针**）⇒ 桶级这 15 个家族**不是**它的证据⇒ 见 §4.3.2（driver 级，**挂污点检查器**的家族）。
⇒ 本轮的效果由**自写用例**承担（§4.1），语料只作「没有回退」的额外证据。

### 4.3.2 driver 级：**污点侧**的 6 个家族

```
family                                   TP old   TP new | FP old FP new | FN old FN new | TN old TN new
CWE114_Process_Control                      780      780 |      0      0 |    156    156 |    936    936
CWE134_Uncontrolled_Format_String          4794     4794 |      0      0 |    126    126 |   4920   4920
CWE23_Relative_Path_Traversal              3680     3680 |      0      0 |    220    220 |   3900   3900
CWE36_Absolute_Path_Traversal              3680     3680 |      0      0 |    220    220 |   3900   3900
CWE78_OS_Command_Injection                 7800     7800 |      0      0 |      0      0 |   7800   7800
CWE90_LDAP_Injection                        615      615 |      0      0 |    165    165 |    780    780
------------------------------------------------------------------------------------------------
TOTAL                                     21349    21349 |      0      0 |    887    887 |  22236  22236
```

**6 个家族**：+TP=0、+FP=0、−FN=0、−TN=0；动的家族：**无**。

★ **CWE-78 这个家族在旧侧就已经没有漏报了**（每个变体 `TP=8 FN=0`）⇒ 本轮新增的能力在语料上**无处可补** ⇒ 两侧相同。
★ 语料里经函数指针的调用指向的都是**程序自己的** helper，而那些 helper 早就被 R147 的**暴露摘要**那条路覆盖；本轮修的是**前端把拷贝的来源写成了「名字」**（`int (*fp)(...) = g;` 这种写法）⇒ 那个形状在语料里**不存在**⇒ 本轮的效果由**自写用例**承担（§4.1）。

### 4.4 口径等价

```
families compared: 15   identical: 15
THE OLD SIDE REPRODUCES THE PREVIOUS ROUND BYTE FOR BYTE
```

### 4.5 闸门链

```
suite: tests=1451 failures=0 errors=0 skipped=0
  cases                    1417
  as-expected              1385
  known-gaps               25
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

## 5. 留账

- **文件作用域**拷贝的**初值**（`static cmd_fn g_copy = g_addr;`）：
  **前端不发初值** ⇒ IR 里没有那个事实 ⇒ 留账（**R420**）。
- **拷贝链的跨 TU 一支**：本轮的解析只认**本 TU 的**文件作用域变量
  ⇒ 拷贝一个**别的 TU** 的指针仍然写成名字 ⇒ 留账。
- **文件作用域变量在函数之后声明**：前端按**声明顺序**填表
  ⇒ 后声明的全局在被拷贝时还看不见 ⇒ 留账（C 本身也要求先声明后使用）。
- **旧读取器的漂移**：`CalleeTargets.resolveCalleeNames`（内存侧用的那条）
  只会跟 Assign 链、且只认字符串常量 ⇒ 它与共享读取器对同一个形状的说法不同
  ⇒ 留账（**R421**：让内存侧也用共享读取器）。
- **未跑全量语料**（按协议：只跑会动的家族普查 + 自写用例）。

## 6. 本轮新增的纪律

1. **★★★前端写不下变量时，兜底会把「名字」写成字符串常量 —— 那个常量背了两句话。**
   同一个字符串常量既是「**函数**的名字」（⇒ 绑定），又是「**变量**的名字」（⇒ 拷贝）
   ⇒ 读取器**分不出** ⇒ 拷贝那条路到不了 sink。
   ★ 修法在**前端**（把文件作用域变量解析成变量），**不要**在分析侧猜。
2. **★★★判据要问「这个名字**是什么**」，而不是「我**有没有见过**它」。**
   R419：前端的兜底问的是 `hasVisibleDefinition`（**当前函数里读过的**变量）
   ⇒ 文件作用域的变量看不见 ⇒ 兜底写成名字。
   ★ 前端其实**知道**文件作用域的变量（`TacBuilderContext.isFileScopeVariable`）
   ⇒ 判据本来就该加上这一条。
3. **★★★前端的下法变了 ⇒ IR 版本要升；两侧要各带各的前端。**
   拷贝的下法从「名字」变成「变量」⇒ `TacProgram.IR_VERSION` 升版
   ⇒ 旧侧必须是**旧前端**编译出来的引擎，
   否则旧侧量的是一个**没人跑过的混合体**。
4. **★★★一个缺陷有两个机制时，探针要把它们分开，而且一次只修一个。**
   R419：两笔账都在「文件作用域的拷贝」上，但**机制不同**：
   ①拷贝的**下法**（名字 vs 变量）⇒ 前端的兜底；
   ②文件作用域拷贝的**初值**根本没进 IR ⇒ 事实缺失。
   ⇒ 本轮只修 ①，②留到下一轮 ⇒ 两轮的测量互不干扰。
5. **★★★探针要在改代码之前先在旧引擎上跑一次。**
   改之前跑 ⇒ 拿到「缺口长什么样」的证据（`b_0 = "g_addr"`）；
   改完再跑 ⇒ 形状变成 `b_0 = g_addr_0`，发现多了一条。
   ★ 只跑新侧 ⇒ 看不出「原来是什么形状」，文档里那条 `b_0 = "..."` 就只能靠猜。
