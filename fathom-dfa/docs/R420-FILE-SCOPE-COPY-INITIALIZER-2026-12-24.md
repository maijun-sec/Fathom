# R420：*初值* —— 文件作用域的拷贝要带上它的**来源**

> 轮次：R420。日期：2026-12-24。上一轮：[R419](./R419-FUNCTION-POINTER-COPY-SPELLING-2026-12-24.md)
> 主题：R419 让前端把**局部**拷贝的来源写成**变量**；
> 但**文件作用域**的拷贝（`static cmd_fn g_copy = g_addr;`）的**初值**
> 根本没进 IR ⇒ 读取器**看不到那条边** ⇒ 拷贝之后的调用到不了 sink。
>
> 本轮动的是**前端 + 读取器**，所以 **IR 版本升版**（`r419` → `r420`），
> 两侧**各带各的引擎**（旧侧是 R419 的引擎）。

## 1. 观察：文件作用域的拷贝**没有初值**

```c
// tmp/r420/probe/r420_gaps.c
static cmd_fn g_addr = &system;        /* 持有 sink 的地址 */
static cmd_fn g_copy  = g_addr;         /* ★ 拷贝：初值不见了 */
static cmd_fn g_chain = g_copy;         /* ★ 拷贝的拷贝 */

void r420_copy(void) {
  char buf[64];
  read(0, buf, 64);
  g_copy(buf);
}
```

### 1.1 探针对照

| | 旧侧（R419 引擎） | 新侧（R420 引擎） |
| --- | --- | --- |
| `FINDINGS` | **0** | **3** |
| `r420_copy`（**文件作用域**的拷贝） | 无 | ✅ |
| `r420_chain`（拷贝的**拷贝**） | 无 | ✅ |
| `r420_local_copy`（局部拷贝一个**文件作用域的拷贝**） | 无 | ✅ |
| `r420_copy_safe`（同一形状，目标不是 sink） | 无 | 无 ✔ |

★ 旧侧是**零发现**：那个形状整族沉默。

### 1.2 IR 的形状（`GlobalsDump`）

旧侧：

```
GLOBAL g_addr       type=int*  init=&system
GLOBAL g_copy       type=int*  init=null        ← ★ 初值不见了
GLOBAL g_chain      type=int*  init=null        ← ★ 初值不见了
GLOBAL g_copy_safe  type=int*  init=&r420_safe
```

新侧：

```
GLOBAL g_addr       type=int*  init=&system
GLOBAL g_copy       type=int*  init=g_addr_0    ← ★ 变量（它拷贝的那个）
GLOBAL g_chain      type=int*  init=g_copy_0    ← ★ 变量
GLOBAL g_copy_safe  type=int*  init=&r420_safe
```

### 1.3 ★ 为什么这个初值只能待在**全局自己的记录**里

文件作用域的声明**没有函数体**⇒ 前端**发不出 `Assign` 指令**
⇒ 局部拷贝那条路（「一条 `Assign`，来源是另一个变量」）在这里用不上。

R417 已经为**文件作用域的绑定**开了这个口子：全局的记录里带着**地址**
（`init=&system`）⇒ 读取器读全局表时就能拿到那条绑定。
★ **拷贝**当时被**故意**留空（R417 的注释写得很明白：「拷贝不是地址」）
⇒ 事实**根本不在 IR 里** ⇒ 不是读取器读不出来，是**它没有可读的东西**。

### 1.4 ★ 第一版没生效：**类型判据不成立**

第一版的判据是「这个全局的类型是**指向函数的指针**吗？」
⇒ 前端把 `typedef int (*cmd_fn)(const char *);` 映射成 **`int*`**
⇒ 判据**永远不成立** ⇒ 补丁**没生效**（探针的 globals dump 看出来的：
初值还是 `null`）。

★ **类型**在这个形状上**不可靠**，判据要问**形状**（初值是谁？），
不要问**类型**。

## 2. 诊断：两处「不记录」

前端有**两条**路径降到文件作用域的函数指针，两条都**不记录**拷贝：

| 写法 | 路径 | 拷贝的初值 |
| --- | --- | --- |
| `cmd_fn g_copy = g_addr;`（typedef 形式） | 普通文件作用域路径 | `constantInitializer` 只认**字面量**和**静态地址** ⇒ **null** |
| `int (*g_copy)(const char *) = g_addr;`（直接声明器） | raw-signature 恢复 | R417 **故意**写 `null` |

读取器那一侧同样有一个洞：`FunctionPointerTargets.scanGlobals`
只读**地址**那一种形状 ⇒ 就算初值在 IR 里，它也读不出来。

## 3. 修法（**前端 + 读取器**，IR 版本升）

- **前端**：初值是**另一个文件作用域变量**时 ⇒ 把**变量**写进全局的初值槽
  （两条路径都改）；
  - typedef 形式：`constantInitializer` 拿不到值时，问「这个初值是不是
    **本 TU 的文件作用域变量**」⇒ 是就把那个**变量**写进去；
  - 直接声明器形式：R417 的 `null` 换成 `ctx.currentVersion(...)`；
  ★ **函数**的名字仍然写成常量（那才是绑定值）⇒ `isFileScopeVariable`
  排除**已声明的函数**，判据不会误伤；
- **读取器**：全局的初值是**变量**时 ⇒ 记一条**文件作用域的拷贝边**
  （和局部拷贝的边**同一张表**、**同一种形状**）⇒ 查找跟着边走；
- `TacProgram.IR_VERSION` `r419` → **`r420`**
  （全局的初值多了一种形状 ⇒ 落盘的 TAC 缓存键要跟着变）。

★ **零效果的改动要回退**：第一版带着类型判据，**一行都没生效** ⇒ 去掉。

## 4. 测量

### 4.1 能力矩阵：894 半格，SAME 892 / CHANGED 2

本轮三格（CWE-78，**初值**）：

| 格 | 形状 | 报告半边 | 安静半边 | 旧侧 |
| --- | --- | --- | --- | --- |
| `c78-r420-funcptr-copy-file-scope` | 文件作用域 ← 文件作用域 | 1 | 0 | 0 ❌ |
| `c78-r420-funcptr-copy-file-scope-chain` | 文件作用域拷贝的**链** | 1 | 0 | 0 ❌ |
| `c78-r420-funcptr-addr-file-scope-control` | **控制**：文件作用域持有**地址** | 1 | 0 | 1 ✅ |

- 两个报告半边 **0→1**（找回两条真阳性）；
- 两个安静半边 **0→0**（**同形状孪生**：同一份源、同一根指针、同一次调用，
  只把指针持有的**目标**换成一个**不是 sink** 的函数 ⇒ 不报）；
- **控制格 1→1** —— R416/R417 覆盖的形状**没被改坏**；
- 其余 888 半格**逐格未动**。

### 4.2 模块套件

**fathom-dfa / 旧 侧**：

```
[      3033 tests found           ]
[         3 tests skipped         ]
[      3022 tests successful      ]
[         5 tests failed          ]
```

红项（5 条）：

```
=> org.opentest4j.AssertionFailedError: the chain has to reach the end, so the copy of a copy holds the sink as well, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the copy holds what the file-scope pointer holds, so the tainted buffer reaches the sink behind it, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c78-taint-funcptr-copy-file-scope-report (CWE-78) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c78-r420-funcptr-copy-file-scope-report (CWE-78) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c78-r420-funcptr-copy-file-scope-chain-report (CWE-78) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
```

**fathom-dfa / 新 侧**：

```
[      3033 tests found           ]
[         3 tests skipped         ]
[      3027 tests successful      ]
[         0 tests failed          ]
```

红项：**无**。

**fathom-tac / 旧 侧**：

```
[       383 tests found           ]
[         0 tests skipped         ]
[       380 tests successful      ]
[         3 tests failed          ]
```

红项（3 条）：

```
=> org.opentest4j.AssertionFailedError: the global should carry its initializer; the globals are [system = null, other = &system, copy = null] ==> expected: not <null>
=> org.opentest4j.AssertionFailedError: the global should carry its initializer; the globals are [system = null, other = &system, copy = null] ==> expected: not <null>
=> org.opentest4j.AssertionFailedError: a copy hands over whatever the other pointer holds - so the global should carry the VARIABLE it takes its value from (R420 changed this: the fact was not in the IR at all before); the global table is [system = null, other = &system, fp = null] ==> expected: not <null>
```

**fathom-tac / 新 侧**：

```
[       383 tests found           ]
[         0 tests skipped         ]
[       383 tests successful      ]
[         0 tests failed          ]
```

红项：**无**。

★ **一个旧钉子被翻了**：R417 的 `R417FileScopeInitializerTest`
钉的是「拷贝**不记录**任何东西」—— 那正是本轮关上的缺口
⇒ 钉子翻成「拷贝记录**它取值的那个变量**」⇒ **旧侧**因此多一条红
⇒ 这条红是**本轮的鉴别力**，不是回归。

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
★ 语料里经函数指针的调用指向的都是**程序自己的** helper，而那些 helper 早就被 R147 的**暴露摘要**那条路覆盖；本轮修的是**文件作用域的拷贝的初值根本没进 IR**（`static cmd_fn g_copy = g_addr;` 这种写法）⇒ 那个形状在语料里**不存在**⇒ 本轮的效果由**自写用例**承担（§4.1）。

★ **第一遍 driver 级跑批被后台任务的 1 小时上限截断**（新侧只剩 3 个家族没跑完）
⇒ 那一遍的文件**不作数**，**整批重跑**（两小时预算）⇒ 这里的数字来自**完整**的那一遍。

### 4.4 口径等价

```
families compared: 15   identical: 15
THE OLD SIDE REPRODUCES THE PREVIOUS ROUND BYTE FOR BYTE
```

### 4.5 闸门链

```
suite: tests=1459 failures=0 errors=0 skipped=0
  cases                    1425
  as-expected              1393
  known-gaps               25
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

## 5. 留账

- **拷贝的值**在**空指针侧**仍然没有用起来：
  一个文件作用域的拷贝，今天被当成**零初始化**的指针（`GlobalSlotFacts`
  看不见这个初值）⇒ 读它的每一处都像空指针解引用
  ⇒ 那是**另一个机制**（空指针侧的槽事实）⇒ 留账（**R421**）。
- **跨 TU 的拷贝**：本轮的前端只认**本 TU 的**文件作用域变量
  ⇒ 拷贝一个**别的 TU** 的指针仍然没有来源 ⇒ 留账。
- **函数指针的类型**在 IR 里是 **`int*`**（typedef 形式）⇒
  任何按**类型**问「这是不是函数指针」的代码都会判错 ⇒ 留账。
- **旧读取器的漂移**：`CalleeTargets.resolveCalleeNames`（内存侧用的那条）
  只会跟 Assign 链、且只认字符串常量 ⇒ 它与共享读取器对同一个形状的说法不同
  ⇒ 留账（**R422**：让内存侧也用共享读取器）。
- **未跑全量语料**（按协议：只跑会动的家族普查 + 自写用例）。

## 6. 本轮新增的纪律

1. **★★★文件作用域的「初值」没有指令可放 ⇒ 它只能待在全局自己的记录里。**
   R420：文件作用域的拷贝的初值**根本没进 IR** ⇒ 读取器**看不到那条边**
   ⇒ 拷贝之后的调用到不了 sink。
   ★ 修法：前端把**变量**写进全局的初值槽；读取器读这个形状
   （它和局部拷贝是**同一条边**）。
2. **★★★同一个 C 构造，前端的类型映射可能不认得它 —— 判据要问形状，不要问类型。**
   R420：`typedef int (*cmd_fn)(const char *);` 的类型在 IR 里是 **`int*`**
   ⇒ 用**类型**做判据会把要修的形状**整个丢掉**
   ⇒ 第一版**一行都没生效** ⇒ 是探针的 globals dump 看出来的。
   ★ 「零效果的改动要回退」：带着类型判据的那一版直接去掉。
3. **★★★拷贝的「边」有两种载体：指令里的赋值，和全局记录里的初值。**
   局部拷贝的边在 `Assign` 指令里；文件作用域拷贝的边在**全局的初值**里
   （因为文件作用域**发不出指令**）⇒ 读取器**两处都要读**，
   而两条边写进**同一张表**（`fileCopies`）⇒ 查找只有一条路。
4. **★★★DOM 的访问器要 javap，不要猜。**
   R420：`IASTName` 在这个 CDT 版本里**没有** `getSimpleName()`
   （只有 `toString` 和 `getLastName`）⇒ 编译失败。
   ★ 而且 C++ 命名空间成员的**源名**是**限定名**（`ns::g`）
   —— 那正是全局表和作用域表用的名字。
