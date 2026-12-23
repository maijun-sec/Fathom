# R408：*作为**形参**到达的函数指针，事实只能由**调用点**陈述*

> 轮次：R408。日期：2026-12-23。上一轮：[R407](./R407-THE-TWO-METHODS-ONE-FILE-2026-12-22.md)
> 主题：函数指针**形参**的目标在被调方**不可知** ⇒ 事实必须落在**调用点**，结论落在**调用方**。

## 1. 观察：R401 覆盖了「函数自己持有的指针」，没覆盖「作为形参到达的指针」

R401 补的是**局部变量**持有的函数指针：

```c
void r401_badPath(void) {
  int *p = 0;
  void (*funcPtr)(int *) = r401_badSink;   // 指针是本函数的局部
  funcPtr(p);
}
```

本轮的形状是**指针作为形参**：

```c
// r408_funcptr_param.c
extern void r408_print(int v);

static void r408_target(int *p) {
  r408_print(*p);                        // **不解引用检查** ⇒ 不安全
}

void r408_apply(void (*fp)(int *), int *p) {
  fp(p);                                  // 被调方**不知道** fp 是谁
}

void r408_badPath(void) {
  int *d = 0;
  r408_apply(r408_target, d);           // **调用方**知道
}
```

HEAD 引擎下的探针：**`FINDINGS: 0`** ⇒ 缺口确认。
同轮的另两个探针是**已覆盖**的形状（不是缺口）：

| 探针 | 形状 | HEAD |
| --- | --- | --- |
| `r408_funcptr.c` | 局部变量持有目标（R401 的形状） | `FINDINGS: 1` ✅ |
| `r408_null_receiver.cpp` | 空接收者上的成员调用 | `FINDINGS: 1` ✅ |
| `r408_funcptr_param.c` | **函数指针作为形参** | `FINDINGS: 0` ❌ |

## 2. 诊断：被调方**无法自述**，链在第一跳就断了

链是**按名字**走的：`NullPtrDereferenceChecker.propagateNullUnsafeParams` 让「被调方把形参 i 交给了一个在位置 j 上不安全的被调方」⇒「本函数在形参 i 上不安全」。

于是问题变成：**`fp(p)` 这个调用，被调方是谁？**

`forwardingCallsOf` 用 `CalleeTargets.resolveCalleeNames(call, fn)` 解析被调方。`fp` 是形参，没有赋值链可走 ⇒ 落到兜底答案「被调操作符自己的名字」：

```
r408_apply 的 TAC：
    call_0 = fp_0(p_0)          ← 被调操作符是形参 fp_0
```

兜底给出 `"fp"` ⇒ **没有任何函数叫 `fp`** ⇒ `calleeNullUnsafeParams.get("fp")` 为空 ⇒
链在第一跳断掉 ⇒ `r408_apply` 的形参 1 永远进不了「不安全」集合 ⇒
调用点 `r408_apply(r408_target, d)` 拿到的摘要里没有位置 1 ⇒ **空指针看不见了**。

关键在于：**目标在被调方不可知**。`r408_apply` 手里只有一个指针，它不知道（也不可能是）`r408_target`。
所以「我交出去的指针会被解引用」这句话，**不能是被调方对自身的陈述** —— 它只能是
**调用方对这一次调用的陈述**。

这正是 R301 画的那条线：**被调方对自身的陈述** vs **调用方对某一次调用的陈述**。

## 3. 修法：调用点绑定 + 沿链下降

### 3.1 共享读取器：`analyze/FunctionPointerForwarding`

一个形状一个读取器。被调方**能**自述的只有一半事实：**它的跳（hops）**。

```java
public record Hop(int calleeParam, String calleeName, List<Integer> sourceParams) { }
```

- `calleeParam`：**通过哪个形参**调用（函数指针），直接点名时为 −1；
- `calleeName`：直接点名时，被调方的名字；
- `sourceParams`：逐个实参位置，本定义的**哪个形参**是这个实参（不是则 −1）。

`hopsOf(fn)` 只收**带着本定义形参**的调用 —— 不带形参的调用不可能扩展本定义关于形参的陈述。

### 3.2 形参是不是函数指针：**看类型**

链式传递里，中间层**不直接调用**指针，只是把它交给下一层：

```c
void r408_apply2(void (*fp)(int *), int *p) { fp(p); }
void r408_apply1(void (*fp)(int *), int *p) { r408_apply2(fp, p); }   // 只**转交**
```

「本函数调用过这个形参」在 `r408_apply1` 上**不成立** ⇒ 靠「调用过」判不出它是函数指针。
**类型**可以：形参的类型是 `Pointer(Function(...))`（实测打印为 `void (*)()*`）。

```java
public static boolean isFunctionPointer(TacOperand.TacVar param) {
    TacType type = param.type();
    return type instanceof TacType.Pointer p
            && p.pointee() instanceof TacType.Function;
}
```

### 3.3 调用点绑定（`NullPtrDereferenceChecker`）

在直接调用的分支里并入一组位置：

```
1. 被调方的定义（按叶子名）
2. 它的函数指针形参 k
3. 调用点第 k 个实参**指名**了哪个函数  ← 调用方的陈述
4. 被调方的跳：这个形参在哪个位置交给了目标
5. 目标自己的「不安全形参集合」：它在哪个位置解引用
⇒ 被调方的哪个形参因此不安全 ⇒ **就是调用点第几个实参**
```

沿链下降用**递归**：`funcPtrNullUnsafeParams(def, k, target, depth, visiting)`。

- 跳是「**通过**形参 k 的调用」⇒ 目标在位置 p 上不安全 ⇒ `def` 的形参 `sourceParams[p]` 不安全；
- 跳是「**点名**被调方 g 的调用，且第 q 个实参是 `def` 的形参 k」⇒ `g` 的第 q 个形参**继续**表示同一个函数 ⇒ 递归进 `g`，再把答案映射回 `def` 的形参。

有**深度上限**和**环检测**。

### 3.4 结论落在调用方

并入的位置是**调用点实参的位置**，所以现有的直接调用分支照旧处理它：
实参是空（按名字 / 按值事实）且没被调用方的守卫保护 ⇒ **在调用点报**。

⇒ 判定落在**拥有空指针的那个函数**（`r408_badPath`），域敏感：
同一个 helper，被两个调用方绑到**不同的目标** ⇒ 两个不同的结论。

## 4. 测量

### 4.1 能力矩阵：814 半格，SAME 809 / CHANGED 5

本轮五格（安静半边都是报告半边的同形状孪生，只差一个值）：

| 格 | 形状 | 报告半边 | 安静半边 |
| --- | --- | --- | --- |
| `c476-r408-funcptr-param` | 指针是 helper 的形参 | 1 | 0 |
| `c476-r408-funcptr-param-chain` | 指针**转交**一层 | 1 | 0 |
| `c476-r408-funcptr-param-cross-file` | helper 与调用方**跨文件** | 1 | 0 |
| `c476-r408-funcptr-param-own-local` | **窄化守卫**：指针收到的是 helper 自己的局部 | 1 | 0 |
| `c476-r408-funcptr-param-local-bind` | 调用方用**自己的局部**绑定指针 | 1 | 0 |

**五个报告半边 0→1**（找回五条真阳性），**五个安静半边 0→0**，其余半格**逐格未动**
（既没有丢真阳性，也没有多出误报）。

### 4.2 模块套件

**旧 侧**：

```
[      2870 tests found           ]
[         3 tests skipped         ]
[      2855 tests successful      ]
[         9 tests failed          ]
```

红项（9 条）：

```
=> org.opentest4j.AssertionFailedError: the helper that only hands the pointer on still passes the null to the target, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the null pointer handed to the target of the function pointer has to be reported at the call site, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the binding is the caller's statement, wherever the caller keeps the pointer, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c476-r408-funcptr-param-report produced 0 finding(s) but is pinned at 1: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c476-r408-funcptr-param-report (CWE-476) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c476-r408-funcptr-param-chain-report (CWE-476) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c476-r408-funcptr-param-cross-file-report (CWE-476) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c476-r408-funcptr-param-own-local-report (CWE-476) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c476-r408-funcptr-param-local-bind-report (CWE-476) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
```

**新 侧**：

```
[      2870 tests found           ]
[         3 tests skipped         ]
[      2864 tests successful      ]
[         0 tests failed          ]
```

红项：**无**。


### 4.3 家族普查（15 家族，额外证据）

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

**为什么语料不动**：Juliet 语料里**没有**「函数指针作为**形参**」这个形状（它的函数指针都是函数**自己持有的局部变量**，那是 R401 已经覆盖的）⇒ 本轮的调用点绑定在语料上**一次也没有触发** ⇒ 两侧**逐字节相同**。
⇒ 本轮的效果由**自写用例**承担（§4.1），语料只作「没有回退」的额外证据。

### 4.4 口径等价

```
families compared: 15   identical: 15
THE OLD SIDE REPRODUCES THE PREVIOUS ROUND BYTE FOR BYTE
```

### 4.5 闸门链

```
suite: tests=1364 failures=0 errors=0 skipped=0
  cases                    1330
  as-expected              1297
  known-gaps               26
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

## 5. 留账

- **调用图仍按叶子名抽签**：store 的 id 分开了两个同名方法，但 `GlobalCallGraphBuilder.resolveToRealFunction`
  仍按 symbol 全等匹配 ⇒ 调用图里两个类的同名方法仍撞名。R407 已记账，本轮未动。
- **函数指针形参的类型可能是 `UNKNOWN`**：此时靠「本函数调用过这个形参」兜底 ⇒ 链式传递的中间层
  认不出来。本轮用类型解决，UNKNOWN 的路径留账。
- **磁盘版 store 的 `callGraph()`** 仍用 artifact 名当文件（分析路径不用它）。
- **未跑全量语料**（按协议：只跑会动的家族普查 + 自写用例）。

## 6. 本轮新增的纪律

1. **一个事实如果在被调方不可知，就不属于被调方。** 函数指针形参的目标只有调用方知道 ⇒
   事实归调用点，结论归调用方。硬塞进被调方的摘要 ⇒ 链在第一跳断，而且断得**静默**。
2. **「是不是函数指针」要看类型，不能只看「有没有调用过」。** 只转交、不调用的中间层
   靠「调用过」认不出来 ⇒ 链式传递整条断掉。形参的 `TacType` 才是判据。
3. **调用点绑定 ⇒ 域敏感是分出来的，不是额外做出来的。** 同一个 helper 被两个调用方绑到
   不同的目标，判定自然不同；不需要额外的上下文机制。
4. **探针要先分清「已覆盖」与「缺口」。** 同轮的三个探针里，两个早就覆盖了
   （`FINDINGS: 1`），只有形参那一个是 `0` ⇒ 不修那两个，否则会把已知正确的行为改坏。
