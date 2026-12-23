# R414：*函数地址（`&func`）也是一种**绑定值*** —— 共享读取器不认**地址常量**

> 轮次：R414。日期：2026-12-23。上一轮：[R413](./R413-FUNCTION-POINTER-SINK-2026-12-23.md)
> 主题：R413 让引擎读「函数指针的值」，但只认**两种**形状（字符串常量、
> 是函数的变量）。前端在源码写 `&func` 时降出的是**第三种**形状 ⇒ 绑定丢了。

## 1. 观察：同一条语句，三种写法，三种 IR

```c
// tmp/r414/probe/r414_addr_of.c
extern int read(int fd, void *buf, unsigned long n);
extern int system(const char *cmd);
typedef int (*cmd_fn)(const char *);

void r414_addr_of(void) {
  char buf[64];
  cmd_fn fn = &system;     // ← 取地址
  read(0, buf, 64);
  fn(buf);
}
```

**四种写法的 TAC**（`tmp/r414/dump_typed.txt`）：

| 写法 | TAC | R413 能认吗 |
| --- | --- | --- |
| `cmd_fn fn = system;` | `fn_0 = system_0`（source 是**变量** `system#0 : int`） | ✅ |
| `int (*fp)(const char *) = system;` | `fp_0 = "system"`（source 是**字符串常量**） | ✅ |
| `cmd_fn fn = &system;` | `fn_0 = &system`（source 是**带地址的常量**） | ❌ ← **本轮** |
| `int (*fp)(const char *) = &system;` | **初始化整行消失**（前端丢弃了这条声明） | ❌（**前端缺口，留账**） |

★ 第四行与第三行**只差写法**，而第三行的**声明是在 IR 里的** ⇒ 第三行不是前端问题。

★ 这一条是 R413 的**留账**里没有分清的地方：R413 记的是「`&system` 那个形状」，
但那句话下面其实有**两个机制**（见 §5）。

### 1.1 为什么共享读取器没认出它

在 TAC 里，**一个对象的地址是「常量里的一个值」，不是一个操作数种类** ——
`TacOperand` 只有 `TacVar` 和 `TacConst` 两种。于是 `&system` 到分析侧是
`TacConst`，载荷不是 `String` ⇒ 读取器走到「常量 ⇒ 是字符串常量吗？」这一支
就**返回 null** ⇒ 绑定**根本没被记下来**。

★ 与 AGENTS.md 里那条纪律一致：**在 TAC，`&x` 是值 inside 一个 constant，
不是 operand kind** —— 要用 `TacAddresses` 读，而不是 `instanceof`。

### 1.2 探针对照

`tmp/r414/probe/r414_addr_of.c` 里四个函数（`&system` 形状、同一形状的安全目标、
直接调用、`= system` 形状）：

| | 旧侧（R413 引擎） | 新侧（R414 引擎） |
| --- | --- | --- |
| `FINDINGS` | **2** | **3** |
| `r414_addr_of`（`&system`） | 无 | ✅ `Tainted value flows into system` |
| `r414_addr_of_safe`（`&r414_safe`） | 无 | 无 ✔ |
| `r414_plain`（`= system`） | ✅ | ✅ |
| `r414_direct`（直接调用） | ✅ | ✅ |

★ 安静孪生（同一个指针持有**不是 sink** 的目标）**两侧都不报** ⇒ 新能力没有把
「取地址」这件事本身当成 sink。

## 2. 诊断：缺的是**第三种形状**，不是「地址」这个概念

`FunctionPointerTargets.targetNameOf` 认两种形状：

- 字符串常量 ⇒ 名字就是它；
- 变量 ⇒ 名字要**是函数**（程序定义的 ∪ 程序声明过的，R413 的 `declaredFunctions()`）。

第三种形状（带 `AddressOf` 载荷的常量）落在这两条之间 ⇒ 被跳过。

★ 判据不能改成「凡地址都算」：`&data` 的载荷是**变量**的名字 ⇒ 那是**取变量的地址**，
不是函数引用 ⇒ 必须再问一次「这个名字**是不是函数**」。

## 3. 修法

`FunctionPointerTargets.targetNameOf` 多认一条形状：

- 用 **`TacAddresses.addressOf`**（已有的**唯一**地址读取器）读出常量指向的对象名；
- 再用**同一套**判据问「这个名字是不是函数」⇒ `&system`（库函数，R413 的
  `declaredFunctions()` 认得）成立；`&data`（变量）不成立 ⇒ 不记。

★ **一个形状一个读取器**：不新写 `instanceof AddressOf`，问 `TacAddresses`。
★ **判据复用**：函数名判据与另外两种形状**同一条**，不新写第二套「什么是函数」。
★ 改动只在**分析侧** ⇒ IR 版本**不动** ⇒ 两侧读同一份 IR，缓存照旧。

## 4. 测量

### 4.1 能力矩阵：862 半格，SAME 859 / CHANGED 3

本轮四格（CWE-78，**指针持有 sink 的地址**）：

| 格 | 形状 | 报告半边 | 安静半边 | 旧侧 |
| --- | --- | --- | --- | --- |
| `c78-r414-funcptr-addr-local` | 绑定与调用**同函数**，指针持有 `&system` | 1 | 0 | 0 ❌ |
| `c78-r414-funcptr-addr-cross-function` | 绑定在**另一个函数**（文件作用域对象） | 1 | 0 | 0 ❌ |
| `c78-r414-funcptr-addr-cross-file` | 绑定在**另一个 TU** | 1 | 0 | 0 ❌ |
| `c78-r414-funcptr-plain-control` | **控制格**：**不取地址**的同一形状（R413 已覆盖） | 1 | 0 | 1 ✅ |

- 三个报告半边 **0→1**（找回三条真阳性）；
- 三个安静半边 **0→0**（**同形状孪生**：同一份源、同一根指针、同一次调用，
  只把指针持有的**目标**换成一个**不是 sink** 的函数 ⇒ 不报）；
- **控制格 1→1** —— R413 覆盖的形状**没被改坏**；
- 其余 854 半格**逐格未动**。

★ 安静半边是**报告半边的孪生**，不是「另一个形状」：两半只差「指针持有谁」。
★ 控制格**必须**存在：没有它，「本轮把上一轮改坏了」这件事看不出来。

### 4.2 模块套件

**fathom-dfa / 旧 侧**：

```
[      2960 tests found           ]
[         3 tests skipped         ]
[      2946 tests successful      ]
[         8 tests failed          ]
```

红项（8 条）：

```
=> org.opentest4j.AssertionFailedError: case c78-r414-funcptr-addr-local-report produced 0 finding(s) but is pinned at 1: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the pointer has external linkage, so it is one object for the whole program, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the pointer holds the address of a sink and the tainted buffer reaches it, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the binding sits in another function, but the pointer is one object of the program, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c78-taint-funcptr-addr-report (CWE-78) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c78-r414-funcptr-addr-local-report (CWE-78) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c78-r414-funcptr-addr-cross-function-report (CWE-78) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c78-r414-funcptr-addr-cross-file-report (CWE-78) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
```

**fathom-dfa / 新 侧**：

```
[      2960 tests found           ]
[         3 tests skipped         ]
[      2954 tests successful      ]
[         0 tests failed          ]
```

红项：**无**。

**fathom-tac / 旧 侧**：

```
[       372 tests found           ]
[         0 tests skipped         ]
[       372 tests successful      ]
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


### 4.3 家族普查（**两侧都跑**：共享读取器是两侧共用的）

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

★ **这 15 个家族挂的是 null 检查器** —— 桶级这一段量的是**空指针侧**有没有回退（本轮改的是**共享读取器**，空指针侧也用它⇒ 逐字节相同说明**委托与共享没有改坏**空指针侧）。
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
★ 语料里经函数指针的调用指向的都是**程序自己的** helper，而那些 helper 早就被 R147 的**暴露摘要**那条路覆盖 ⇒ 「指针后面藏着**库函数** sink」这个形状在语料里**不存在** ⇒ 本轮的效果由**自写用例**承担（§4.1）。

### 4.4 口径等价

```
families compared: 15   identical: 15
THE OLD SIDE REPRODUCES THE PREVIOUS ROUND BYTE FOR BYTE
```

### 4.5 闸门链

```
suite: tests=1415 failures=0 errors=0 skipped=0
  cases                    1381
  as-expected              1349
  known-gaps               25
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

## 5. 留账

- **`int (*fp)(const char *) = &system;`（直接声明器 + 取地址）**：前端把这条
  **声明**整条丢弃（匿名声明器分支）⇒ 指针没有绑定 ⇒ 静默。
  这是**前端/IR 的缺口**，与本轮的形状**机制不同**（本轮是分析侧不认地址常量），
  ⇒ 分开数，不在本轮修。
- **函数指针的**类型推导顺序**（R412 已记）**：本轮能力**不读那个类型**（判据是名字）。
- **未跑全量语料**（按协议：只跑会动的家族普查 + 自写用例）。

## 6. 本轮新增的纪律

1. **★★★同一个形状可能有**两个机制** —— 先分清「谁丢了它」，再动手。**
   R414：`&func` 这个写法有两副面孔：typedef 写法**声明在 IR 里**
   （TAC 是 `fn_0 = &system`），丢它的是**分析侧**；直接声明器写法**声明被前端
   丢掉**，丢它的是**前端**。★ R413 的留账把它们写成了一笔 ⇒ 下一轮差点修错地方。
   ⇒ 写留账时问一句：「**丢它的是哪一层？**」
2. **★★★在 TAC 里，**一个对象的地址是「常量里的一个值」** —— 读它要问
   `TacAddresses`，不要 `instanceof`。**
   R414：共享读取器只认「字符串常量」与「是函数的变量」，于是**地址常量**
   掉进了缝里。⇒ 一个形状一个读取器：已经有 `TacAddresses` 就**问它**。
3. **★★★判据不能放宽成「凡地址都算」。**
   R414：`&data` 是**取变量的地址**，不是函数引用 ⇒ 新形状仍要过「这个名字
   是不是函数」那一关（**与另外两种形状同一条**）⇒ 变量地址**不会**被误认成
   函数，安静孪生两侧都不报。
4. **★★★分析侧的改动**不用升 IR 版本** —— 两侧读同一份 IR，缓存照旧。**
   R414：只改了读取器 ⇒ 普查的新侧**缓存是热的** ⇒ 比升版那几轮快得多。
   ★ 但仍要**逐家族核对字节**，不能因为「缓存是热的」就假定没有位移。
