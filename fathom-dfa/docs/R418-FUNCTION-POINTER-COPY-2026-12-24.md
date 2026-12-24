# R418：*拷贝* —— 函数指针的拷贝带着绑定走

> 轮次：R418。日期：2026-12-24。上一轮：[R417](./R417-DIRECT-DECLARATOR-FILE-SCOPE-2026-12-23.md)
> 主题：读「程序里函数指针可能持有哪些函数」的那个读取器知道三种绑定的形状，
> 缺第四种：**拷贝** —— 指针可以持有**另一个指针**的值。

## 1. 观察：一个指针可以持有**另一个指针**的值

```c
// tmp/r418/probe/r418_copy.c
static cmd_fn g_addr = &system;      /* 持有 sink 的地址 */
static cmd_fn g_copy = g_addr;       /* ★ 文件作用域的拷贝 */

void r418_local_copy_of_file(void) {
  cmd_fn p = g_addr;                 /* ★ 局部拷贝一个文件作用域指针 */
  p(buf);
}

void r418_local_copy_of_local(void) {
  cmd_fn a = &system;
  cmd_fn b = a;                      /* ★ 局部拷贝一个局部指针 */
  b(buf);
}
```

### 1.1 探针对照

| | 旧侧（R417 引擎） | 新侧（R418 引擎） |
| --- | --- | --- |
| `FINDINGS` | **1** | **5** |
| `r418_file_scope`（控制：R416/R417 覆盖的形状） | ✅ | ✅ |
| `r418_local_copy_of_local`（局部 ← 局部） | 无 | ✅ |
| `r418_local_copy_of_file`（局部 ← 文件作用域） | 无 | ✅ |
| `r418_global_assign`（文件作用域 ← 文件作用域） | 无 | ✅ |
| `r418_chain`（文件作用域拷贝的**链**） | 无 | ✅ |
| `r418_file_scope_copy`（文件作用域**初值**的拷贝） | 无 | 无 ❌ |
| 四个 `*_safe`（目标不是 sink） | 无 | 无 ✔ |

### 1.2 IR 里长什么样（`DumpEngineTac`）

```
r418_local_copy_of_file:   p_0 = g_addr_0        ← 拷贝：一个变量的值
r418_local_copy_of_local:  a_0 = &system
                           b_0 = a_0            ← 拷贝：一个变量的值
r418_global_assign:       g_assigned_0 = g_addr_0  ← 拷贝：一个变量的值
```

★ **拷贝在 IR 里是一个 `Assign`，它的来源是另一个变量** ⇒
**事实已经在 IR 里** ⇒ 缺的是**读取器**（分析侧）。

### 1.3 ★ 前端把「**直接声明器**写法的拷贝」写成了**名字**

```c
int (*b)(const char *) = g_direct;   /* 直接声明器 */
```

```
b_0 = "g_direct"     ← 前端写下了名字，而不是变量
```

★ 前端的 raw-signature 恢复读不出**函数类型声明器**里的变量，
所以它把**名字**写成一个**字符串常量** ⇒
读取器**分不出**「这个字符串是函数的名字」和「这个字符串是变量的名字」。

⇒ 那是**前端**的欠账（**R419**）⇒ 本轮不动（改了要动 IR ⇒ 要升版本）。
⇒ 本轮的三个格因此都写在**能看见变量**的那条路上（typedef 形式 / 函数内的赋值）。

### 1.4 ★ 同一个 C 构造，**两种下法**

| 写法 | 前端下的形状 |
| --- | --- |
| `cmd_fn b = a;`（typedef 形式） | `b_0 = a_0`（**变量**） |
| `int (*b)(const char *) = a;`（直接声明器，来源是**局部**） | `b_0 = a_0`（**变量**） |
| `int (*b)(const char *) = g;`（直接声明器，来源是**文件作用域**） | `b_0 = "g"`（**字符串常量**） |

⇒ 分析侧要按**名字**读，不要按**形状**读。

## 2. 诊断：共享读取器只认识三种形状

`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/pointer/FunctionPointerTargets.java`
的 `targetNameOf` 认识三种绑定的形状：

| 形状 | 例子 | 读法 |
| --- | --- | --- |
| 字符串常量 | `funcPtr = "badSink"` | 常量里的名字 |
| **函数的地址** | `funcPtr = &system` | 地址指向谁（R414–R417） |
| 名字是**函数**的变量 | `funcPtr = badSink` | 问「这个名字是不是函数」（R413） |

⇒ **拷贝**哪一种都不是：它的值是**另一个指针持有的东西**，
不是某个函数的地址，也不是某个函数的名字 ⇒
读取器在这里停下 ⇒ **拷贝之后的调用到不了 sink**。

★ 而**旧读取器**（`CalleeTargets` 的 Assign 链遍历）**会**跟着链走，
但它只认**字符串常量**那一种形状 ⇒
**两个读取器对同一个形状的说法不同** ⇒ 漂移（R413 的老问题）。

## 3. 修法（**分析侧**，IR 版本不动）

共享读取器多认识一种形状：**拷贝**。

- 拷贝记成**一条边**（拷贝的来源），不是一条绑定 ——
  值是**来源持有的东西**，不是来源的地址；
- 查找时**跟着边走**：拷贝能到达的函数，就是来源能到达的；
- **链要跟到头**：局部拷贝链与文件作用域拷贝链都**解到不动点**
  （`g_a = g_b; g_b = &system;` ⇒ `g_a` 也到得了 sink）；
  ★ 第一版只跟了**一跳**（文件作用域那一支）⇒ 是探针自己抓出来的
  ⇒ 那一支改成递归；
- 环（`p = q; q = p;`）由**已访问的名字**挡住 ⇒ 查找不会打转；
- 边的键要说清是**哪个对象**：
  - **局部**拷贝按**持有它的函数**入表（局部属于那个函数）；
  - **文件作用域**拷贝按**作用域键**入表（全局是**一个程序级对象**，
    赋值它的那句可能在**别的函数**里）。

⇒ 本轮只动**分析侧** ⇒ **IR 版本不动** ⇒ 两侧读同一份 IR。

## 4. 测量

### 4.1 能力矩阵：884 半格，SAME 880 / CHANGED 4

本轮五格（CWE-78，**拷贝**）：

| 格 | 形状 | 报告半边 | 安静半边 | 旧侧 |
| --- | --- | --- | --- | --- |
| `c78-r418-funcptr-copy-local` | 局部 ← 局部 | 1 | 0 | 0 ❌ |
| `c78-r418-funcptr-copy-of-file-scope` | 局部 ← 文件作用域 | 1 | 0 | 0 ❌ |
| `c78-r418-funcptr-copy-file-scope` | 文件作用域 ← 文件作用域（函数内赋值） | 1 | 0 | 0 ❌ |
| `c78-r418-funcptr-copy-chain` | 文件作用域拷贝的**链** | 1 | 0 | 0 ❌ |
| `c78-r418-funcptr-addr-file-scope-control` | **控制**：R416/R417 覆盖的形状 | 1 | 0 | 1 ✅ |

- 四个报告半边 **0→1**（找回四条真阳性）；
- 四个安静半边 **0→0**（**同形状孪生**：同一份源、同一根指针、同一次调用，
  只把指针持有的**目标**换成一个**不是 sink** 的函数 ⇒ 不报）；
- **控制格 1→1** —— R416/R417 覆盖的形状**没被改坏**；
- 其余 876 半格**逐格未动**。

**fathom-dfa / 旧 侧**：

```
[      3011 tests found           ]
[         3 tests skipped         ]
[      2995 tests successful      ]
[        10 tests failed          ]
```

红项（10 条）：

```
=> org.opentest4j.AssertionFailedError: case c78-r418-funcptr-copy-local-report produced 0 finding(s) but is pinned at 1: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the copy holds what the source holds, so the tainted buffer reaches the sink behind it, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the local copy holds what the file-scope pointer holds, so the tainted buffer reaches the sink behind it, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the file-scope pointer is one object of the whole program, so the copy reaches the sink behind the pointer it copies, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the chain of copies is followed to the end, so the tainted buffer reaches the sink behind it, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c78-taint-funcptr-copy-local-report (CWE-78) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c78-r418-funcptr-copy-local-report (CWE-78) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c78-r418-funcptr-copy-of-file-scope-report (CWE-78) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c78-r418-funcptr-copy-file-scope-report (CWE-78) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c78-r418-funcptr-copy-chain-report (CWE-78) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
```

**fathom-dfa / 新 侧**：

```
[      3011 tests found           ]
[         3 tests skipped         ]
[      3005 tests successful      ]
[         0 tests failed          ]
```

红项：**无**。

**fathom-tac / 旧 侧**：

```
[       376 tests found           ]
[         0 tests skipped         ]
[       376 tests successful      ]
[         0 tests failed          ]
```

红项：**无**。

**fathom-tac / 新 侧**：

```
[       376 tests found           ]
[         0 tests skipped         ]
[       376 tests successful      ]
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
★ 本轮的新能力在**污点侧**（sink 藏在**函数指针**后面，而指针持有的是**地址**）⇒ 桶级这 15 个家族**不是**它的证据⇒ 见 §4.3.2（driver 级，**挂污点检查器**的家族）。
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
★ 语料里经函数指针的调用指向的都是**程序自己的** helper，而那些 helper 早就被 R147 的**暴露摘要**那条路覆盖；本轮修的是**读取器不认识的第四种形状**（**拷贝**：指针持有**另一个指针**的值）⇒ 那个形状在语料里**不存在**⇒ 本轮的效果由**自写用例**承担（§4.1）。

### 4.4 口径等价

```
families compared: 15   identical: 15
THE OLD SIDE REPRODUCES THE PREVIOUS ROUND BYTE FOR BYTE
```

### 4.5 闸门链

```
suite: tests=1445 failures=0 errors=0 skipped=0
  cases                    1411
  as-expected              1379
  known-gaps               25
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

## 5. 留账

- **直接声明器**写法的**文件作用域**拷贝（`static cmd_fn g_copy = g_addr;`）：
  **前端不发初值** ⇒ IR 里没有那个事实 ⇒ 留账（**R419**）。
- **直接声明器**写法的拷贝，前端把**名字**写成字符串常量 ⇒
  读取器分不出「函数的名字」和「变量的名字」⇒ 留账（**R419**）。
- **旧读取器的漂移**：`CalleeTargets.resolveCalleeNames`（内存侧用的那条）
  只会跟 Assign 链、且只认字符串常量 ⇒ 它与共享读取器对同一个形状的说法不同
  ⇒ 留账（**R420**：让内存侧也用共享读取器）。
- **一个指针被两个来源拷贝**（`g = a;` 在一个函数里、`g = b;` 在另一个函数里）：
  边表只记**最后一个** ⇒ 那是**保守**方向（只会漏报，不会误报）⇒ 留账。
- **影子问题**：局部与文件作用域同名时，作用域键的回落会把全局的绑定当成局部的
  （这是**直接查找**就有的老问题，拷贝只是多一跳）⇒ 留账。
- **未跑全量语料**（按协议：只跑会动的家族普查 + 自写用例）。

## 6. 本轮新增的纪律

1. **★★★「拷贝」是第四种形状：指针可以持有另一个指针的值。**
   读取器要记**边**（拷贝的来源），查找时**跟着边走**；
   环（`p = q; q = p;`）由**已访问的名字**挡住。
   ★ 记成「绑定」是错的：绑定的值是**某个函数**，拷贝的值是**另一个指针的值**。
2. **★★★拷贝的链要跟到头（解到不动点），不能只跟一跳。**
   R418：第一版的文件作用域那一支只跟一跳
   ⇒ `g_a = g_b; g_b = &system;` 到不了 sink ⇒ 是**探针**抓出来的
   ⇒ 那一支改成递归。
   ★ 「局部链是递归的、文件作用域链不是」这种**两支不一致**，
   只有把链的形状**摆进探针**才看得见。
3. **★★★一条边的键要说清是哪个对象。**
   局部拷贝按**持有它的函数**入表（局部属于那个函数）；
   文件作用域拷贝按**作用域键**入表（全局是一个程序级对象，赋值它的那句
   可能在别的函数里）。
   ★ 键错了 ⇒ 拷贝的来源解析到**别的对象**上 ⇒ 静默或误报。
4. **★★★同一个 C 构造，前端可能有两种下法 —— 分析侧要按名字读，不要按形状读。**
   R418：拷贝在 typedef 形式下是**变量**，在直接声明器形式下（来源是文件作用域时）
   是**字符串常量** ⇒ 分析侧要按**名字**读，不要按**形状**读。
   ★ 前端把**变量的名字**写成字符串常量时，读取器**分不出**它和「函数的名字」
   ⇒ 那是**前端**的欠账，不要在分析侧猜。
5. **★★★两个读取器对同一个形状说法不同，就是漂移 —— 要写下来。**
   R418：旧的 Assign 链遍历**会**跟链但只认字符串常量，
   共享读取器认三种形状 + 拷贝 ⇒ 两者的知识集合不同 ⇒ 留账并写下来。
6. **★★★矩阵格要挑「**前端看得见变量**」的那条路。**
   R418：直接声明器形式的拷贝，来源是**文件作用域**时前端写下的是**名字**
   ⇒ 那条路在 R419（前端）修好之前**不能**当矩阵格
   ⇒ 本轮的格写在 typedef 形式 / 函数内赋值上 ⇒ 报告半边真的 0→1。
