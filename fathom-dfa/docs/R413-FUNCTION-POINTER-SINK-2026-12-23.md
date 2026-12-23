# R413：*sink 藏在**函数指针**后面* —— 污点侧读不出函数指针的**目标**

> 轮次：R413。日期：2026-12-23。上一轮：[R412](./R412-FILE-SCOPE-FUNCTION-POINTER-2026-12-23.md)
> 主题：污点侧用**调用点携带的名字**认 sink；经函数指针的调用携带的是**指针**的名字 ⇒
> 指针后面那个 sink **根本不被认出来** ⇒ 缺口有两半：**绑定表**是空指针侧**私有**的，
> 而「这个名字是个**函数**」这条事实被**前端**丢掉了。

## 1. 观察：sink 可以藏在指针后面

```c
// r413_taint_funcptr.c
extern int read(int fd, void *buf, unsigned long n);
extern int system(const char *cmd);
typedef int (*cmd_fn)(const char *);

void f(void) {
  char buf[64];
  cmd_fn fn = system;      // 指针**持有**那个 sink
  read(0, buf, 64);        // 源把缓冲区填脏
  fn(buf);                 // 经指针发起调用 ⇒ 到达 system
}
```

含 R412 的引擎下：**`FINDINGS: 0`** ⇒ 缺口确认（空指针侧同形状为 1）。

**四种形状的对照**（同一份源，四种写法；探针 `tmp/r413/probe/r413_shapes.c`）：

| 函数 | 形状 | 旧侧 | 新侧 |
| --- | --- | --- | --- |
| `direct_call` | **直接**调用 `system(buf)` | `1` ✅ | `1` ✅（控制） |
| `via_typedef` | `cmd_fn fn = system; fn(buf);` | `0` ❌ | `1` ✅ |
| `via_direct_decl` | `int (*fp)(const char *) = system; fp(buf);` | `0` ❌ | `1` ✅ |
| `via_address_of` | `int (*fp)(const char *) = &system; fp(buf);` | `0` ❌ | `0` ❌（**前端缺口，留账**） |

★ 前三种形状的**差别只在写法** ⇒ 引擎的判定不该随写法变。

### 1.1 TAC 形状：函数引用被降成了**普通变量**

```
FUNCTION f  params=[?_0]
  buf_0 = alloca char[64], buf
  fn_0 = system_0            // ← 源是**变量**，不是字符串常量
  call_0 = read_0(0, buf_0, 64)
  call_1 = fn_0(buf_0)       // ← 被调用者是**指针**
```

★ 直接调用时，被调用者也是**变量**（`system_0`）—— 引擎就是靠**这个名字**认 sink 的
（`calleeOperandName` 读出 `system`，拿去和 sink 家族比）。
经指针时，被调用者换成了 `fn_0` ⇒ 名字变成 `fn` ⇒ **没有函数叫这个名字** ⇒
**不是 sink** ⇒ 值到了 sink 也不报。

### 1.2 那条**绑定**其实在 IR 里

`fn_0 = system_0` 就是绑定：**指针的值是那个函数的名字**。
绑定表早就存在（空指针侧 R5.E.6 立的），按**对象的身份**存（局部按函数、
文件作用域按**作用域键**）⇒ 跨函数、跨 TU 本来就能读。

★ 缺口**不在「读不到绑定」**，而在两处：

1. **表是空指针侧私有的** —— 污点侧看不见它；
2. **`system_0` 这个名字是不是函数，前端没说** —— 空指针侧的判据是
   「这个名字是**程序自己的函数**」，而 `system` 是**库函数**（程序只**声明**了它）
   ⇒ 判据不成立 ⇒ **绑定根本没被记下来**。

## 2. 诊断：两半，各归各的

### 2.1 前端丢了一条事实

`extern int system(const char *cmd);` 这样的**函数声明**被前端记成**全局变量**
（和变量声明一样）：

```
TU ...\r413_taint_funcptr.c
  GLOBAL read  linkage=EXTERNAL  type=int
  GLOBAL system  linkage=EXTERNAL  type=int
```

★ 全局表**分不出**「这个名字是个变量」与「这个名字是个函数」⇒
IR 里**没有**这条事实 ⇒ 分析侧**重建不出来**（函数声明**没有存储**，
它压根不是对象）。

### 2.2 绑定表是**私有的**

`NullPtrDereferenceChecker.scanFuncPtrAssignments` 造了两张表
（局部按函数、文件作用域按作用域键）⇒ 空指针侧读得到，污点侧读不到。
⇒ 同一个形状，两个分析用**两套词汇** ⇒ 一侧报、另一侧不报。

## 3. 修法

### 3.1 前端：**程序说出自己声明了哪些函数**

`TacProgram.declaredFunctions()`：一个**声明过的函数名**的列表。
`DeclarationTranslator` 在**文件作用域**遇到**函数声明器**时登记一个名字。

★ 判据是 `declaresFunction(dtor)` ＝「是函数声明器」且「**不是**指针到函数」——
后者用的是 R412 立的 `declaresFunctionPointer`（**同一个形状的同一个读取器**，
不新写第二套词汇）⇒ 指针到函数的**变量**不会被误认成函数。

### 3.2 绑定表提升为**共享读取器**

`analyze/pointer/FunctionPointerTargets`：程序的**函数指针目标表**。
`ProgramTables.functionPointerTargets()` 是它的（惰性、synchronized）入口。

- 局部指针的绑定按**持有它的函数**存；
- 文件作用域指针的绑定按**作用域键**存（R401/R412 的口径）；
- 绑定的**值**是函数名：字符串常量直接是名字；变量则要求**这个名字是个函数**
  （程序自己的函数 ∪ **程序声明过的函数** —— §3.1 的那条事实）。

★ **一个形状一个读取器**：空指针侧改为**委托**给这张表，污点侧也问它 ——
两个分析从此用**同一套词汇**说同一根指针。

### 3.3 污点侧：sink 判定读指针的**值**

`TaintChecker.sinkNameOf`：调用点的**被调用者**是变量时，先问「这根指针可能持有
哪些函数」；**其中有 sink** ⇒ 那个**目标**就是 sink，判定与消息都用**它**的名字。

★ 直接调用**判定不变**（被调用者的名字自己就是 sink 时，原样返回）⇒
早先覆盖的形状**不动**。

★ R5（跨函数**暴露摘要**那条路）的守卫也改问**同一个** sink 名 ⇒
**同一个调用不会被报两次**。

## 4. 测量

### 4.1 能力矩阵：854 半格，SAME 851 / CHANGED 3

本轮四格（CWE-78，**sink 藏在函数指针后面**）：

| 格 | 形状 | 报告半边 | 安静半边 | 旧侧 |
| --- | --- | --- | --- | --- |
| `c78-r413-funcptr-sink-local` | 绑定与调用**同函数**，指针持有 sink | 1 | 0 | 0 ❌ |
| `c78-r413-funcptr-sink-cross-function` | 绑定在**另一个函数**（文件作用域对象） | 1 | 0 | 0 ❌ |
| `c78-r413-funcptr-sink-cross-file` | 绑定在**另一个 TU** | 1 | 0 | 0 ❌ |
| `c78-r413-funcptr-sink-direct` | **控制格**：**直接**调用同一个 sink | 1 | 0 | 1 ✅ |

- 三个报告半边 **0→1**（找回三条真阳性）；
- 三个安静半边 **0→0**（**同形状孪生**：同一份源、同一根指针、同一次调用，
  只把指针持有的**目标**换成一个**不是 sink** 的函数 ⇒ 不报）；
- **控制格 1→1** —— 早就覆盖的形状**没被改坏**；
- 其余 846 半格**逐格未动**。

★ 安静半边是**报告半边的孪生**，不是「另一个形状」：两半只差「指针持有谁」。


### 4.2 模块套件

**fathom-dfa / 旧 侧**：

```
[      2943 tests found           ]
[         3 tests skipped         ]
[      2929 tests successful      ]
[         8 tests failed          ]
```

红项（8 条）：

```
=> org.opentest4j.AssertionFailedError: case c78-r413-funcptr-sink-local-report produced 0 finding(s) but is pinned at 1: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the pointer holds a sink and the tainted buffer reaches it, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the pointer has external linkage, so it is one object for the whole program, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the binding sits in another function, but the pointer is one object of the program, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c78-taint-funcptr-report (CWE-78) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c78-r413-funcptr-sink-local-report (CWE-78) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c78-r413-funcptr-sink-cross-function-report (CWE-78) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c78-r413-funcptr-sink-cross-file-report (CWE-78) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
```

**fathom-dfa / 新 侧**：

```
[      2943 tests found           ]
[         3 tests skipped         ]
[      2937 tests successful      ]
[         0 tests failed          ]
```

红项：**无**。

**fathom-tac / 旧 侧**：

```
[       367 tests found           ]
[         0 tests skipped         ]
[       367 tests successful      ]
[         0 tests failed          ]
```

红项：**无**。

**fathom-tac / 新 侧**：

```
[       372 tests found           ]
[         0 tests skipped         ]
[       372 tests successful      ]
[         0 tests failed          ]
```

红项：**无**。


### 4.3 桶级普查（**NULL 侧**的家族，额外证据）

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

★ **这 15 个家族挂的是 null 检查器** —— 它们覆盖的是本轮改动的**另一半**
（空指针侧改为**委托**共享读取器）⇒ 逐字节相同说明**委托没有改坏**空指针侧。
但本轮的新能力在**污点侧**，而**这 15 个家族里没有挂污点检查器的** ⇒
这一段**不是**本轮新能力的证据 ⇒ 见 §4.4。

### 4.4 driver 级普查（**本轮的目标家族**：挂污点检查器的）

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
★ 语料里经函数指针的调用指向的都是**程序自己的** helper，而那些 helper 早就被 R147 的**暴露摘要**那条路覆盖 ⇒ 「指针后面藏着**库函数** sink」这个形状在语料里**不存在** ⇒ 本轮的效果由**自写用例**承担（§4.1）。

### 4.5 口径等价

```
families compared: 15   identical: 15
THE OLD SIDE REPRODUCES THE PREVIOUS ROUND BYTE FOR BYTE
```

### 4.6 闸门链

```
suite: tests=1405 failures=0 errors=0 skipped=0
  cases                    1371
  as-expected              1339
  known-gaps               25
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

## 5. 留账

- **`&system` 那个形状 —— 要按「谁丢了它」分成两笔**：
  - **直接声明器**（`int (*fp)(const char *) = &system;`）：前端把这条**声明**
    **整条丢弃**（匿名声明器分支）⇒ 指针**没有绑定** ⇒ 静默。
    这是**前端/IR 的缺口**，修法在前端。
  - **typedef 写法**（`cmd_fn fn = &system;`）：**声明是在 IR 里的** ——
    TAC 降成 `fn_0 = &system`，也就是一个**带地址的常量**
    （在 TAC 里，**一个对象的地址是「常量里的一个值」，不是一个操作数种类**）。
    丢它的是**共享读取器**：它认「字符串常量」与「是函数的变量」，
    认不出**地址常量** ⇒ 绑定没被记下来 ⇒ 这是**分析侧**的缺口。
  ★ 两个**机制**不同（一个是前端丢声明，一个是分析侧不认形状）⇒ 分开数，
  本轮只修了一个（见 §3），另一个留给下一轮。
- **函数指针的**类型推导顺序**（R412 已记）**：本轮新增的能力**不读那个类型**
  （判据是**名字**）⇒ 记下来，不在本轮修。
- **未跑全量语料**（按协议：只跑会动的家族普查 + 自写用例）。

## 6. 本轮新增的纪律

1. **★★★两个分析用**不同的词汇**说同一个对象 ⇒ 一侧报、另一侧不报。**
   R413：绑定表是空指针侧**私有**的 ⇒ 污点侧看不见 ⇒ sink 藏在指针后面时
   污点侧**不报**。⇒ 遇到「某个形状只有一侧认得」，先问：**这张表是谁的？**
   ⇒ 该**共享**的表**提到共享读取器**（`analyze/pointer/…` ＋ `ProgramTables` 的
   惰性 accessor），两侧**都问它**。
2. **★★★前端丢掉一条事实 ⇒ 分析侧重建不出来 ⇒ 补回 IR。**
   R413：函数**声明**被记成全局**变量** ⇒ 「这个名字是个函数」这条事实
   **IR 里没有** ⇒ 分析侧无从判断 ⇒ 前端补 `TacProgram.declaredFunctions()`。
   ★ 函数声明**没有存储**，它不是对象 —— 放进全局表是**借位**，所以另设一张表。
3. **★★「这个名字是不是函数」要有**可判定的**依据。**
   R413：绑定 `fn = system` 的值是**变量** `system_0`；判据＝
   「程序自己的函数 ∪ **程序声明过的函数**」⇒ 程序**定义**的函数在 store 的函数表里，
   **只声明**的函数在 IR 新表里 ⇒ 两条来源合起来才答得全。
4. **★★一个形状的判据只能有**一套词汇。**
   R413：「这是不是**函数**声明」用 R412 的 `declaresFunctionPointer` 反着答
   ⇒ 指针到函数的**变量**不会被误认成函数 ⇒ **不新写第二套判据**。
5. **★★同一处判定只能有**一个主人。**
   R413：sink 在指针后面时，**直连那条路**报；R5（暴露摘要）那条路的**守卫**
   改问**同一个** sink 名 ⇒ **同一个调用不会被报两次**。
   ★ 新增一条路时，先看**另一条路**的守卫问的是什么。
6. **★★新加的测试只能用 HEAD 已有的 API —— 否则旧侧连编译都过不了。**
   R413：前端那条测试钉的是**新 API**（`declaredFunctions()`）⇒ **只能进新侧**；
   本轮的鉴别力由**分析侧**的测试承担（它只用 HEAD 的 API ⇒ 旧侧**红**）。
   ★ 判据是**新侧 0 红**；旧侧红是**期望**，两侧都红是**抄错**。
