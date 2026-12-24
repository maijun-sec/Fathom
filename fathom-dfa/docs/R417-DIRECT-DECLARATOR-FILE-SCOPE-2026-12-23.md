# R417：*直接声明器 + 文件作用域* —— 前端**不发初值**，绑定不在程序里

> 轮次：R417。日期：2026-12-23。上一轮：[R416](./R416-FILE-SCOPE-FUNCTION-POINTER-2026-12-23.md)
> 主题：R416 修的是**typedef 形式**的文件作用域函数指针（IR 里**已有**事实）。
> **直接声明器**形式的同一种声明，**IR 里没有**那个事实 ⇒ 丢它的是**前端**。

## 1. 观察：同一种「文件作用域」，两种写法，两种命运

```c
// tmp/r417/probe/r417_file_scope.c
extern int system(const char *cmd);
typedef int (*cmd_fn)(const char *);

static cmd_fn             g_typedef = &system;   // ← typedef 写法
static int (*g_direct)(const char *) = &system;   // ← 直接声明器写法
```

### 1.1 探针对照

| | 旧侧（R416 引擎） | 新侧（R417 引擎） |
| --- | --- | --- |
| `FINDINGS` | **3** | **4** |
| `r416_typedef_local`（局部，typedef） | ✅ | ✅ |
| `r416_direct_local`（局部，直接声明器） | ✅ | ✅ |
| `r416_typedef_file_scope`（**文件作用域**，typedef） | ✅ | ✅ |
| `r416_direct_file_scope`（**文件作用域**，直接声明器） | 无 | ✅ |
| 两个 `*_safe`（目标不是 sink） | 无 | 无 ✔ |

### 1.2 决定性证据：IR 的**全局表**（R416 的探针 `GlobalsDump`）

| 全局 | 写法 | IR 里的初值 | 丢在哪一层 |
| --- | --- | --- | --- |
| `g_typedef` | **typedef** 形式，文件作用域 | `init=&system` | **分析侧**（R416 已修） |
| `g_direct` | **直接声明器**，文件作用域 | **`init=null`** | **前端**（本轮） |

### 1.3 ★ 第一版修法**自己招来一个 bug**（探针抓到的）

第一版的前端判据是「这个名字是不是**本 TU 的文件作用域变量**」
（`ctx.hasFileScopeVar`）⇒ 是 ⇒ 那是**拷贝**，不记初值。

★ 但**函数声明**也在那张表里：函数声明是文件作用域声明，它**没有存储**，
前端却把它记进全局表**像变量一样**（R413）⇒ 文件作用域名字表里也有它。

⇒ 探针的结果：`g_direct`（`&system`）**仍然没有初值**，
而 `g_direct_safe`（`&r416_safe`，一个**函数定义**）**有了**
⇒ 判据把**函数声明**当成了变量。

★ 修法：那张问题要问的是「是不是文件作用域变量**且不是**已声明的函数」
⇒ 函数的**声明**由 R413 的 `declaredFunctions` 说；函数的**定义**根本不在
那张表里（定义走函数体那条路）⇒ 两个方向都对。

⇒ **这正是探针的价值**：改引擎之前先看 IR 里到底有什么。

### 1.4 ★ 修好这个缺口 ⇒ **两个被钉住的沉默**变成真阳性

R415 与 R416 各留了一个**纯负例**：单测钉住「**文件作用域的直接声明器**保持沉默」
（那时候前端不发初值 ⇒ 绑定不在程序里）。

⇒ R417 把那个缺口修好 ⇒ 这两个沉默**都变成真阳性**
⇒ 那两个钉子必须**翻过来**（`expect(0)` → `expect(1)`，
并把「**故意留着**」的说明改成「**缺口已闭合**」）。

★ **数出来，不藏**：旧侧 dfa 套件从 4 红变成 **6 红**
（4 条是本轮的新能力，2 条是翻转后的钉子）⇒ 新侧 **0 红**。
⇒ 旧侧红得更多，**不是回退** —— 那两条钉子钉的是**一个已经修好的缺口**。

## 2. 诊断：raw-signature 恢复的**文件作用域**那一支不发初值

`fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/DeclarationTranslator.java`
的 raw-signature 恢复（指针到函数的声明要读**原始签名**，因为类型化的 AST
读不出变量名和初值）：

```java
} else {
    // File-scope: register as global so downstream
    // pass can resolve `badSink` references, but
    // we can't emit an Assign at file scope (no
    // enclosing function entry).
    TacOperand.TacVar g0 = ctx.freshVersion(name, fpType);
    ctx.addGlobal(g0);
    ...
}
```

★ 文件作用域的**变量**的初值住在**全局表**里（R269 立的 `GlobalVariable.initializer`）
⇒ 这一支**只登记变量、不给初值** ⇒ **绑定不在程序里**。

## 3. 修法（**前端**，IR 版本升）

这一支改成**带上初值**，形状与 **typedef 形式完全一致**：

- `&system` / `= system` ⇒ 函数的**地址** ⇒ `TacConst(AddressOf("system"))`；
- 形状是**地址常量** ⇒ R416 立的读取器（`addressTargetNameOf`）**同一个读取器**；
  它问「这个名字**是不是函数**」⇒ `&notAFunction` 不是绑定；
- **拷贝**（`int (*fp)(...) = other;`，`other` 是本 TU 的文件作用域变量）
  ⇒ 值是**别的指针持有的东西**，不是那个变量的地址 ⇒ **不记任何初值**；
  ★ 判据是「是文件作用域变量**且不是**已声明的函数」（§1.3）。

`TacProgram.IR_VERSION` r415 → **r416**（全局表里多了一个初值 ⇒ 缓存键要变）。

## 4. 测量

### 4.1 能力矩阵：874 半格，SAME 873 / CHANGED 1

本轮两格（CWE-78，**文件作用域**的**直接声明器**）：

| 格 | 形状 | 报告半边 | 安静半边 | 旧侧 |
| --- | --- | --- | --- | --- |
| `c78-r417-funcptr-addr-direct-file-scope` | **文件作用域**指针（直接声明器），持有 `&system` | 1 | 0 | 0 ❌ |
| `c78-r417-funcptr-addr-local-control` | **控制格**：同一声明器，**局部**（R415 已覆盖） | 1 | 0 | 1 ✅ |

- 报告半边 **0→1**（找回一条真阳性）；
- 安静半边 **0→0**（**同形状孪生**：同一份源、同一根指针、同一次调用，
  只把指针持有的**目标**换成一个**不是 sink** 的函数 ⇒ 不报）；
- **控制格 1→1** —— R415 覆盖的形状**没被改坏**；
- 其余 870 半格**逐格未动**。

### 4.2 模块套件

**fathom-dfa / 旧 侧**：

```
[      2993 tests found           ]
[         3 tests skipped         ]
[      2981 tests successful      ]
[         6 tests failed          ]
```

红项（6 条）：

```
=> org.opentest4j.AssertionFailedError: the file-scope pointer holds the address of a sink and the tainted buffer reaches it, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c78-r417-funcptr-addr-direct-file-scope-report produced 0 finding(s) but is pinned at 1: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the file-scope pointer holds the address of a sink and the tainted buffer reaches it, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the file-scope pointer holds the address of a sink and the tainted buffer reaches it, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c78-taint-funcptr-addr-direct-file-scope-report (CWE-78) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c78-r417-funcptr-addr-direct-file-scope-report (CWE-78) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
```

**fathom-dfa / 新 侧**：

```
[      2993 tests found           ]
[         3 tests skipped         ]
[      2987 tests successful      ]
[         0 tests failed          ]
```

红项：**无**。

**fathom-tac / 旧 侧**：

```
[       376 tests found           ]
[         0 tests skipped         ]
[       375 tests successful      ]
[         1 tests failed          ]
```

红项（1 条）：

```
=> org.opentest4j.AssertionFailedError: the global should carry the address of the function it holds; the global table is [system = null, fp = null] ==> expected: not <null>
```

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
★ 语料里经函数指针的调用指向的都是**程序自己的** helper，而那些 helper 早就被 R147 的**暴露摘要**那条路覆盖；本轮修的是**前端丢掉的声明**（`int (*fp)(...) = &sink;`这种写法）⇒ 那个形状在语料里**不存在**⇒ 本轮的效果由**自写用例**承担（§4.1）。

### 4.4 口径等价

```
families compared: 15   identical: 15
THE OLD SIDE REPRODUCES THE PREVIOUS ROUND BYTE FOR BYTE
```

### 4.5 闸门链

```
suite: tests=1433 failures=0 errors=0 skipped=0
  cases                    1399
  as-expected              1367
  known-gaps               25
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

## 5. 留账

- **rawSig-hack 文件作用域那一支的 linkage**：它登记全局时**不带 linkage**
  ⇒ 全局表里是 `EXTERNAL`，而同一支又 `noteFileScopeVar(name, 推断的 linkage)`
  ⇒ 两张表**对同一个对象**的说法**可能不一致**（`static` 的文件作用域函数指针的作用域键
  会是 `global#name` 而不是 `static:<file>#name`）。本轮**不动**（改它会改作用域键
  ⇒ 另一笔）⇒ 留账。
- **拷贝**的绑定**看不见**：读取器**不追拷贝**（局部那一支也是这样）
  ⇒ 文件作用域的指针若拷贝自另一个指针，那个绑定到不了 sink ⇒ 留账。
- **函数指针的**类型推导顺序**（R412 已记）**：本轮能力**不读那个类型**。
- **未跑全量语料**（按协议：只跑会动的家族普查 + 自写用例）。

## 6. 本轮新增的纪律

1. **★★★前端记初值时，形状要与**同一种声明的另一种写法**一致。**
    R417：直接声明器形式记**地址常量**（与 typedef 形式同一个形状）
    ⇒ 一个读取器读两种写法。
    ★ 记**字符串常量**（局部那一支用的形状）⇒ 与 R321 的**字符串字面量**混在一起
    ⇒ 假绑定。
2. **★★★「拷贝」和「取地址」不是一回事。**
    R417：`int (*fp)(...) = other;` 交出的是**别的指针持有的值**，
    不是那个变量的地址 ⇒ **不记初值**。
    ★ 记成 `&other` 会在 IR 里放一个**假事实** ⇒ 分析侧「问这个名字是不是函数」
    只能挡住**假发现**，挡不住**假事实**。
