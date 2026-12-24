# R416：*文件作用域的函数指针* —— 绑定在**全局表**里，不在指令里

> 轮次：R416。日期：2026-12-23。上一轮：[R415](./R415-DIRECT-DECLARATOR-ADDRESS-2026-12-23.md)
> 主题：R415 修的是**局部**的函数指针。**文件作用域**的同一种声明，
> 绑定**待在另一个地方** ⇒ 丢它的是**另一层**。

## 1. 观察：同一种「文件作用域」，两种写法，两种命运

```c
// tmp/r416/probe/r416_file_scope.c
extern int system(const char *cmd);
typedef int (*cmd_fn)(const char *);

static cmd_fn      g_typedef = &system;   // ← typedef 写法
static int (*g_direct)(const char *) = &system;   // ← 直接声明器写法
```

### 1.1 探针对照

`tmp/r416/probe/r416_file_scope.c`（现状，工作树 = R415 引擎）：

| | 旧侧（R415 引擎） | 新侧（R416 引擎） |
| --- | --- | --- |
| `FINDINGS` | **2** | **3** |
| `r416_typedef_local`（局部，typedef） | ✅ | ✅ |
| `r416_direct_local`（局部，直接声明器） | ✅ | ✅ |
| `r416_typedef_file_scope`（**文件作用域**，typedef） | 无 | ✅ |
| `r416_typedef_file_scope_safe`（同形状，目标不是 sink） | 无 | 无 ✔ |
| `r416_direct_file_scope`（**文件作用域**，直接声明器） | 无 | **无**（R417 的活） |
| `r416_direct_file_scope_safe`（同形状，目标不是 sink） | 无 | 无 ✔ |

★ 四个**文件作用域**形状在 R415 引擎上**全部沉默**。

### 1.2 决定性证据：IR 的**全局表**

新写的探针 `GlobalsDump` 打印 IR 的全局表：

| 全局 | 写法 | IR 里的初值 | 丢在哪一层 |
| --- | --- | --- | --- |
| `g_typedef` | **typedef** 形式，文件作用域 | **`init=&system`** | **分析侧** |
| `g_direct` | **直接声明器**，文件作用域 | **`init=null`** | **前端** |

★ ⇒ **不是一笔，是两笔**：
① **typedef + 文件作用域** ⇒ **IR 里有事实** ⇒ 缺的是**分析侧**的读取；
② **直接声明器 + 文件作用域** ⇒ **IR 里没事实** ⇒ 缺的是**前端**。

⇒ 本轮只做 ①；②留给 **R417**（前端 ⇒ 升 IR 版本 ⇒ 另一种口径）。

## 2. 诊断：共享读取器只读**指令**

`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/pointer/FunctionPointerTargets.java`
的 `FunctionPointerTargets.of(store, scopes)` 扫的是：

- `store.allFunctionIds()` ⇒ 每个函数的**指令**（`Assign` / `Cast` / `Store`）；
- `store.allTUs()` ⇒ 只取 `declaredFunctions()`（R413 立的**声明**表）。

★ **全局表里的初值**从未被读过 ⇒ 文件作用域的绑定看不见
⇒ 经该指针的调用**到不了 sink**。

## 3. 修法（**分析侧**，IR 版本不动）

`FunctionPointerTargets` 新增一步：**每个 TU 的全局表**里，
凡初值是**地址常量**、且那个名字**是一个函数**的，就是一条绑定。

- 只认**地址**这个形状：全局的初值也可能是**字符串字面量**（R321），
  读取器分不清「字面量的文本」和「函数的名字」⇒ **不放宽判据**；
- 「这个名字是不是函数」这个问题由 **R414 立的那个方法**回答
  （`addressTargetNameOf`）⇒ **一个形状一个读取器**。

⇒ 绑定按**作用域键**入表（与局部→文件作用域的回退同一套键）。

★ **IR 版本不动**：本轮只改**分析侧** ⇒ 两侧读**同一份 IR** ⇒ 缓存照旧。

## 4. 测量

### 4.1 能力矩阵：870 半格，SAME 869 / CHANGED 1

本轮两格（CWE-78，**文件作用域**的函数指针）：

| 格 | 形状 | 报告半边 | 安静半边 | 旧侧 |
| --- | --- | --- | --- | --- |
| `c78-r416-funcptr-addr-file-scope` | **文件作用域**指针（typedef 形式），持有 `&system` | 1 | 0 | 0 ❌ |
| `c78-r416-funcptr-addr-local-control` | **控制格**：同一声明，**局部**（R414 已覆盖） | 1 | 0 | 1 ✅ |

- 报告半边 **0→1**（找回一条真阳性）；
- 安静半边 **0→0**（**同形状孪生**：同一份源、同一根指针、同一次调用，
  只把指针持有的**目标**换成一个**不是 sink** 的函数 ⇒ 不报）；
- **控制格 1→1** —— R414 覆盖的形状**没被改坏**；
- 其余 866 半格**逐格未动**。

### 4.2 模块套件

**fathom-dfa / 旧 侧**：

```
[      2982 tests found           ]
[         3 tests skipped         ]
[      2972 tests successful      ]
[         4 tests failed          ]
```

红项（4 条）：

```
=> org.opentest4j.AssertionFailedError: the file-scope pointer holds the address of a sink and the tainted buffer reaches it, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c78-r416-funcptr-addr-file-scope-report produced 0 finding(s) but is pinned at 1: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c78-taint-funcptr-addr-file-scope-report (CWE-78) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c78-r416-funcptr-addr-file-scope-report (CWE-78) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
```

**fathom-dfa / 新 侧**：

```
[      2982 tests found           ]
[         3 tests skipped         ]
[      2976 tests successful      ]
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
★ 语料里经函数指针的调用指向的都是**程序自己的** helper，而那些 helper 早就被 R147 的**暴露摘要**那条路覆盖；本轮修的是**读取器看不见全局表里的初值**（**文件作用域**的函数指针）⇒ 那个形状在语料里**不存在**⇒ 本轮的效果由**自写用例**承担（§4.1）。

### 4.4 口径等价

```
families compared: 15   identical: 15
THE OLD SIDE REPRODUCES THE PREVIOUS ROUND BYTE FOR BYTE
```

### 4.5 闸门链

```
suite: tests=1427 failures=0 errors=0 skipped=0
  cases                    1393
  as-expected              1361
  known-gaps               25
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

## 5. 留账

- **直接声明器 + 文件作用域**：前端**不发初值**（rawSig-hack 的文件作用域那一支
  只 `addGlobal`，没有初值）⇒ **绑定不在程序里** ⇒ 静默。
  这是**另一个缺口**（前端要能记录**文件作用域函数指针**的初值），
  本轮**不修**，由**单测**钉住这个沉默 ⇒ **R417 的靶子**。
- **rawSig-hack 文件作用域那一支的 linkage**：它 `addGlobal(g0)` ⇒
  全局表里是 `EXTERNAL`，而同一支又 `noteFileScopeVar(name, 推断的 linkage)`
  ⇒ 两张表**对同一个对象**的说法**可能不一致**（`static` 的文件作用域函数指针
  的作用域键会是 `global#name` 而不是 `static:<file>#name`）。
  本轮**不动**（改它会改作用域键 ⇒ 另一笔）⇒ 留账。
- **函数指针的**类型推导顺序**（R412 已记）**：本轮能力**不读那个类型**。
- **未跑全量语料**（按协议：只跑会动的家族普查 + 自写用例）。

## 6. 本轮新增的纪律

1. **★★★「同一个形状」要按**写法**分，而且要问「事实**在不在** IR 里」。**
    R416：文件作用域的函数指针有**两种写法**；探针打印**全局表**才看得出
    一个有 `init=&system`、一个 `init=null` ⇒ 一个缺**分析侧**、一个缺**前端**。
    ★ 读**指令**的引擎看不见**全局表**里的事实 ⇒ 「IR 里有」不等于「引擎看见了」。
2. **★★★读**全局的初值**时，判据要按**那个位置**能有的形状**收紧。**
    R416：全局的初值可以是**字面量**、**地址**（R320）、**字符串字面量的文本**（R321）
    ⇒ 读取器分不清「字面量的文本」和「函数的名字」⇒ 只认**地址**形状。
    ★ 若照抄局部那一支的**字符串常量**形状 ⇒ `char *g = "system";` 会成为绑定
    ⇒ **假绑定**。
    ★ 同一个读取器（`addressTargetNameOf`）也是 R414 为**地址常量**立的那个
    ⇒ **一个形状一个读取器**。
3. **★★★判据**不放宽**：那个名字**必须是一个函数**
    ⇒ `&notAFunction` 不是绑定；`&data`（变量的地址）也不是。
