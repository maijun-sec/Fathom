# R411：*回调结果被 **return** 给调用方，而三半事实都在调用点*

> 轮次：R411。日期：2026-12-23。上一轮：[R410](./R410-FUNCTION-POINTER-TRAVEL-2026-12-23.md)
> 主题：函数指针**形参**的**返回值**可能为空，且这个结果被**返回**给调用方 ——
> 被调方说「我的返回值**就是**那个结果」、调用方说「我绑的目标会返回空」、调用方自己读它。

## 1. 观察：同一根指针的第三个头

R401 覆盖**函数自己持有的局部**函数指针。R408 换成**形参**，覆盖「交出去的值」。
R409 覆盖同一根指针**带回来的值**，而且那个值**在本函数里**被解引用。
R410 覆盖结果**外传**给另一个函数去读。

本轮是第三个头：被调方**不读**结果，它把结果**交还**给调用方。

```c
// r411_result_returned.c
extern void r411_print(int v);

static int *r411_target(void) {
  return 0;                       // **可能返回空**
}

int *r411_apply(int *(*get)(void)) {
  return get();                   // **返回值就是那个结果**
}

void r411_badPath(void) {
  int *p = r411_apply(r411_target);
  r411_print(*p);                 // **调用方**读它
}
```

含 R410 的引擎下：**`FINDINGS: 0`** ⇒ 缺口确认。

**孪生对照**（同一轮探针）：

| 探针 | 形状 | 引擎 |
| --- | --- | --- |
| `r411_result_returned_local.c` | 指针是**调用方自己的局部**（R401 的形状） | `FINDINGS: 1` ✅ 已覆盖 |
| `r411_result_returned_safe.c` | 目标**不**返回空 | `FINDINGS: 0` ✅ 安静孪生 |
| `r411_result_returned_guarded.c` | **调用方**先检查再读 | `FINDINGS: 0` ✅ 安静孪生 |
| `r411_result_returned_other.c` | 被调方返回的是**别的东西** | `FINDINGS: 0` ✅ 安静孪生 |
| `r411_result_returned.c` | 指针是**形参**，结果被 return | `FINDINGS: 0` ❌ **缺口** |

### 1.1 TAC 形状

```
FUNCTION r411_apply  params=[get_0]
  call_0 = get_0()                // 通过形参发起的调用
  return call_0                   // **返回值就是那个结果**
FUNCTION r411_badPath  params=[?_0]
  call_0 = r411_apply_0(r411_target_0)   // 调用方绑定目标
  p_0 = call_0
  deref_0 = *(p_0)                // 调用方读它
FUNCTION r411_target  params=[?_0]
  return 0                        // 目标会返回空
```

★ 被调方的函数体里**没有**一次读指针的指令 ⇒ 它的空集里永远没有那个结果
⇒ 调用方读它的时候，看不出任何东西。

## 2. 诊断：三半事实，**全都在调用点**

- 被调方能说：「我的**返回值**就是通过形参 k 发出的那次调用的**结果**」——它看得见自己的
  函数体；
- 调用方能说：「我绑给 k 的**目标**会返回空」——只有它知道目标是谁；
- 调用方还能说：「我**读**了这个值」——它看得见自己的函数体。

⇒ 与 R409/R410 不同，这里**没有半句事实落在被调方读不到的地方**：
三半都是**能说**的，只是**分属两边** ⇒ 必须在**调用点**合起来判，结论落在**调用方**
（选了目标的那个函数）。

引擎里已有的机制为什么接不上：
- 「这个被调方会不会返回空」由 `NullPtrDereferenceChecker.isCalleeReturningNull` 判定，
  它读**被调方的函数体** ⇒ `return get();` 里没有空字面量 ⇒ 答「不会返回空」。
  ★ 而且这个答案是**按名字**缓存的（`nullReturnCache`）⇒ **不能**把调用点的绑定塞进去：
  同一个被调方在另一个调用点可能绑到**别的**目标。
- 「调用方的实参是不是空指针」看的是实参本身 ⇒ 这里传的是**函数指针**，空的是**回调的
  返回值** ⇒ 也不报。

## 3. 修法

### 3.1 被调方的半句：返回值**就是**那个结果

共享读取器新增一问：

```java
public static boolean returnsResultOfParam(TacFunction fn, int calleeParam)
```

它回答「我的返回值是不是通过形参 k 发出的那次调用的结果」。拷贝链要跟
（`int *p = get(); return p;` 也是）⇒ 探针 `r411_result_returned_copy.c` 钉住这一条。

### 3.2 调用方的半句：绑定 + 目标

`NullPtrDereferenceChecker.returnsCallbackResult` 在**调用点**上把两半合起来：
被调方的形参 k 是函数指针（**类型**判定，R408 立的规矩）⇒ 被调方**返回**了那个结果
⇒ 调用方绑给 k 的**目标**会返回空（`mayReturnNull`，R409 的那个判定与**同一个缓存**）
⇒ **调用的结果可能为空** ⇒ 调用方读它 ⇒ 报在**调用方**。

★ 这个答案**不进** `nullReturnCache`：那个缓存是**按名字**的，而这里的事实**依赖调用方的
绑定** ⇒ 同一个被调方在另一个调用点绑到别的目标 ⇒ 答案**反过来**。

### 3.3 域敏感

同一个 helper，两个调用方，绑不同的目标 ⇒ 两个结论。绑定在调用点 ⇒ 域敏感是**分出来**的。

### 3.4 答案按（定义，形参）缓存

`funcPtrReturnsResultOf` 按（定义，形参序号）缓存：答案只取决于**函数体**，而函数体在
一次分析里不变 ⇒ **走一遍**，不是每调用点走一遍（与 R410 同一把尺子）。

## 4. 测量

### 4.1 能力矩阵：836 半格，SAME 833 / CHANGED 3

本轮四格：

| 格 | 形状 | 报告半边 | 安静半边 | 旧侧 |
| --- | --- | --- | --- | --- |
| `c476-r411-funcptr-result-returned` | **形参** + 结果被 return + 调用方读 | 1 | 0 | 0 ❌ |
| `c476-r411-funcptr-result-returned-copy` | 同上，但结果**经一个拷贝**再 return | 1 | 0 | 0 ❌ |
| `c476-r411-funcptr-result-returned-guarded` | 同上，但**调用方先检查** | 1 | 0 | 0 ❌ |
| `c476-r411-funcptr-result-returned-local` | **控制格**：指针是调用方局部（R401 已覆盖） | 1 | 0 | 1 ✅ |

- 三个报告半边 **0→1**（找回三条真阳性）；
- 四个安静半边 **0→0**（目标不返回空 / 调用方先检查 ⇒ 不报）；
- **控制格 1→1** —— R401 已覆盖的形状**没被改坏**；
- 其余 828 半格（R410 的四格与其余全部）**逐格未动**。

★ 一格纯负例（「被调方返回的是**别的东西**」）**没有**进矩阵：矩阵的安静半边必须是报告半边
的**同形状孪生**，而那一格**没有报告半边** ⇒ 它由单测与探针钉住，不占格。

### 4.2 模块套件

**旧 侧**：

```
[      2910 tests found           ]
[         3 tests skipped         ]
[      2898 tests successful      ]
[         6 tests failed          ]
```

红项（6 条）：

```
=> org.opentest4j.AssertionFailedError: the target the caller binds may return null and the caller reads the value it got back, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the callee returns a copy of the result, so the reader has to follow the copy chain, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c476-r411-funcptr-result-returned-report produced 0 finding(s) but is pinned at 1: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c476-r411-funcptr-result-returned-report (CWE-476) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c476-r411-funcptr-result-returned-guarded-report (CWE-476) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c476-r411-funcptr-result-returned-copy-report (CWE-476) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
```

**新 侧**：

```
[      2910 tests found           ]
[         3 tests skipped         ]
[      2904 tests successful      ]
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

**为什么语料不动**：Juliet 语料里**没有**「**函数指针形参的调用结果被 return 出去**给调用方、调用方再解引用它」这个形状（它的回调要么是函数**自己持有的局部变量**——那是 R401 已经覆盖的——要么根本不 return 这个结果）⇒ 本轮新增的「返回值就是那个结果」在语料上**一次也没有触发** ⇒ 两侧**逐字节相同**。
⇒ 本轮的效果由**自写用例**承担（§4.1），语料只作「没有回退」的额外证据。

### 4.4 口径等价

```
families compared: 15   identical: 15
THE OLD SIDE REPRODUCES THE PREVIOUS ROUND BYTE FOR BYTE
```

### 4.5 闸门链

```
suite: tests=1386 failures=0 errors=0 skipped=0
  cases                    1352
  as-expected              1319
  known-gaps               26
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

## 5. 留账

- **摘要仍不跟着调用走**（R410 已记账）：「形参被交给另一个函数、那个函数再解引用它」这条链
  **不在** `calleeNullUnsafeParams` 里，但**已被上下文敏感的分析覆盖** ⇒ 欠账只在**分析到不
  了的地方**。
- **函数指针形参的**类型**可能是 `UNKNOWN`**：那时「是不是函数指针」只能靠「本函数调用过
  这个形参」兜底 ⇒ 只转交不调用的中间层认不出来（R409 已记账）。
- **返回值的拷贝链只跟赋值与转换**：经**数组元素**或**结构体成员**再返回，链会断。
- **调用图仍按叶子名抽签**（R407 已记账）。
- **未跑全量语料**（按协议：只跑会动的家族普查 + 自写用例）。

## 6. 本轮新增的纪律

1. **★★★事实可以**三半分在两边**，但每一半都要是**能说**的。**
    R411：被调方说「我的返回值**就是**那个结果」、调用方说「我绑的目标会返回空」、
    调用方说「我读了它」⇒ 三半都**能说**，只是**分属两边** ⇒ 在**调用点**合起来。
    ★ 与 R409/R410 对照：R409/R410 的半句事实落在**被调方读不到的地方**
    （结果外传给谁、结果会不会被读），R411 的半句落在**被调方能说但调用方不知道**的地方
    ⇒ 两种缺口都要在**边界上**解决，但读法不同。
2. **★★★按名字缓存的答案，不能装**依赖调用点绑定**的事实。**
    R411：`nullReturnCache` 是**按被调方名字**的（「这个被调方会不会返回空」），
    而「我绑的目标会不会返回空」**依赖这一次调用的绑定** ⇒ 同一个被调方在另一个调用点
    绑到别的目标 ⇒ 答案**反过来** ⇒ **不能**进那个缓存。
    ★ 缓存的**键**必须与事实的**依赖**一致 ⇒ 键错了就是**静默的错误答案**。
3. **★★纯负例不占矩阵格。**
    R411：「被调方返回的是别的东西」那一格两个半边都是 0 ⇒ 它**没有报告半边**
    ⇒ 不该占一格（矩阵的安静半边必须是报告半边的同形状孪生）⇒ 由**单测与探针**钉住。
    ★ 写矩阵格时先问：「这一格的报告半边是几？」答不上来 ⇒ 它不是矩阵格。
4. **★★矩阵 A/B 会当场抓出「格声明错了」。**
    R411 第一版的「other」格声明报告半边＝1，实际两侧都是 0 ⇒ A/B 的 CHANGED 列表里没有它
    ⇒ 一眼看出这一格是纯负例 ⇒ 换成正例（「结果经一个拷贝再 return」）。
