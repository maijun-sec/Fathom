# R410：*回调结果**外传**后被读取，而事实仍被劈在调用的两边*

> 轮次：R410。日期：2026-12-23。上一轮：[R409](./R409-FUNCTION-POINTER-RESULT-2026-12-23.md)
> 主题：函数指针**形参**的**返回值**可能为空，且这个结果**被交给另一个函数**去读 ——
> 被调方说「结果到了会读它的地方」、调用方说「我绑的目标会返回空」，**两边各说一半**。

## 1. 观察：同一个指针的第三个头

R401 覆盖的是**函数自己持有的局部**函数指针。R408 把它换成**形参**，覆盖了「交出去的
值」。R409 覆盖了同一根指针**带回来的值**，而且那个值**在本函数里**被解引用。

本轮是同一根指针的**另一头**：结果**不留在本函数**，而是**交给另一个函数**去读。

```c
// r410_funcptr_result_travel.c
extern void r410_print(int v);

static int *r410_target(void) {
  return 0;                       // **可能返回空**
}

static void r410_consume(int *p) {
  r410_print(*p);                 // **读它的地方在另一个函数**
}

void r410_apply(int *(*get)(void)) {
  int *p = get();                 // 被调方**不知道** get 是谁
  r410_consume(p);                // 结果**外传**
}

void r410_badPath(void) {
  r410_apply(r410_target);        // **调用方**知道
}
```

含 R409 的引擎下：**`FINDINGS: 0`** ⇒ 缺口确认。

**孪生对照**（同一轮探针）：

| 探针 | 形状 | 引擎 |
| --- | --- | --- |
| `r410_funcptr_result_travel_local.c` | 指针是**调用方自己的局部**（R401 的形状），结果同样外传 | `FINDINGS: 1` ✅ 已覆盖 |
| `r410_funcptr_result_travel.c` | 指针是**形参**，结果外传 | `FINDINGS: 0` ❌ **缺口** |

⇒ 缺口**只**在「指针跨过调用边界」时出现，与 R409 的结论一致。

### 1.1 TAC 形状

```
FUNCTION r410_apply  params=[get_0]
  call_0 = get_0()                // 通过形参发起的调用
  p_0 = call_0                    // 结果的拷贝
  call_1 = r410_consume_0(p_0)    // 结果**外传**
FUNCTION r410_consume  params=[p_0]
  deref_0 = *(p_0)                // **读它的地方在另一个函数**
FUNCTION r410_badPath  params=[?_0]
  call_0 = r410_apply_0(r410_target_0)   // 调用方绑定目标
```

★ R409 的读者只看**本函数**的指令 ⇒ 它看见 `call_1`（一次调用），**看不见**那次调用
的另一头有谁在读 ⇒ 链在**外传**这一跳断掉。

## 2. 诊断：还是那两半事实，只是「到达」要跨一跳

被调方 `r410_apply` 能说：「我把 `get()` 的结果交给了 `r410_consume`」。
它**不能**说：「这个结果可能被读成空」——目标只有调用方知道。

调用方 `r410_badPath` 知道目标（`r410_target` 会返回空）。但它**不能**说：「结果会被读」
——那件事发生在**第三个函数**里。

⇒ 与 R409 一样：**两边各持一半事实，谁都判不了**。但比 R409 多一层：
「结果到达了会读它的地方」这件事**本身**也要跨函数地说出来。

引擎里已有的机制为什么接不上：
- 被调方体内的「读取」由 `FunctionPointerForwarding.dereferencesResultOf` 判定，它
  **只看本函数**的指令 ⇒ 看见的是一次调用，不是那次调用另一头的解引用。
- `calleeNullUnsafeParams`（R5.E.2 的摘要）说的是「**这个函数**的**哪个形参**在**它自己
  的**指令里被解引用」⇒ 它答的是**形参**，不是「某个值外传出去以后被读」。

## 3. 修法

### 3.1 被调方的半句：结果**外传**给谁

结果外传时，「地方」是**被调方的形参序号**：外传成 `g` 的第 i 个形参 ⇒ 那个形参
就是「结果到达的地方」。这与 R317 的纪律同源：**跨函数的判定必须带位置，不能只带名字**
——丢了 i 就说不清下游是谁在读。

新增共享读取器（同一个类，同一个形状）：

```java
public static boolean resultReachesDereference(TacFunction def, int calleeParam,
                                               Facts facts)
```

它先问 R409 的那一句（结果在**本函数**里被读），再问「结果被**交给**谁」。

### 3.2 链要走到不动点

结果可能外传给 `mid`，`mid` 再交给 `consume`，`consume` 才读 ⇒ **一跳不够**。
⇒ 沿链走，每一跳都把「形参序号」带着，链上有环就停，深度有上限（8）。

链的每一级都问同一句：「这个值在**这一级**被读了吗？」——拷贝链要跟
（`p_0 = call_0` 这种），守卫也要认。

### 3.3 守卫仍然无害

被调方 `if (p != 0) r410_consume(p);` ⇒ 外传的值**非空** ⇒ 下游的读是安全的
⇒ **不报**。守卫可以落在**拷贝链的任何一个变量**上 ⇒ 判定看**值**不是看某一个名字
（与 R409 同一把尺子）。

### 3.4 事实表是传进来的

读取器不拥有程序 ⇒ 需要的两张表由检查器交给它：`FunctionPointerForwarding.Facts`
（按叶子名的定义表、按函数的每块安全集）。检查器侧是一个匿名实现，读的就是它**自己**
的 `definitionsBySymbol` 与 `safeBlocksByFunction` ⇒ 两边看的是同一份事实。

### 3.5 走一遍就够：答案按（定义，形参）缓存

这条链在**每个绑定函数指针的调用点**都会被问一次，而每次问都要读一遍函数体
（R409 的 `dereferencesResultOf` 也是这样）⇒ 每调用点 × 函数体大小。

答案只取决于**函数体**与**程序**，而两者在一次分析里都不变 ⇒
`NullPtrDereferenceChecker.funcPtrResultReaches` 按（定义，形参序号）缓存，
**走一遍**而不是每调用点走一遍。

★ 这条缓存**不改判定**：加了缓存之后矩阵读数与套件读数**逐条相同**
（矩阵仍是 SAME 825 / CHANGED 3，套件仍是旧 6 红、新 0 红）。

## 4. 测量

### 4.1 能力矩阵：828 半格，SAME 825 / CHANGED 3

本轮四格：

| 格 | 形状 | 报告半边 | 安静半边 | 旧侧 |
| --- | --- | --- | --- | --- |
| `c476-r410-funcptr-result-travel` | **形参** + 结果外传 | 1 | 0 | 0 ❌ |
| `c476-r410-funcptr-result-travel-guarded` | 同上，但被调方**先检查** | 1 | 0 | 0 ❌ |
| `c476-r410-funcptr-result-travel-two-hops` | 结果**穿过两个函数**才被读 | 1 | 0 | 0 ❌ |
| `c476-r410-funcptr-result-travel-local` | **控制格**：指针是调用方局部（R401 已覆盖） | 1 | 0 | 1 ✅ |

- 三个报告半边 **0→1**（找回三条真阳性）；
- 四个安静半边 **0→0**（目标不返回空 / 被调方先检查 ⇒ 不报）；
- **控制格 1→1** —— R401 已覆盖的形状**没被改坏**；
- 其余 820 半格（R409 的三格与其余全部）**逐格未动**。

### 4.2 模块套件

**旧 侧**：

```
[      2895 tests found           ]
[         3 tests skipped         ]
[      2883 tests successful      ]
[         6 tests failed          ]
```

红项（6 条）：

```
=> org.opentest4j.AssertionFailedError: case c476-r410-funcptr-result-travel-report produced 0 finding(s) but is pinned at 1: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the result travels through two functions before anybody reads it, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the target the caller binds may return null and the result reaches a reader, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c476-r410-funcptr-result-travel-report (CWE-476) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c476-r410-funcptr-result-travel-guarded-report (CWE-476) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c476-r410-funcptr-result-travel-two-hops-report (CWE-476) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
```

**新 侧**：

```
[      2895 tests found           ]
[         3 tests skipped         ]
[      2889 tests successful      ]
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

**为什么语料不动**：Juliet 语料里**没有**「**函数指针形参的返回值**外传给另一个函数去读」这个形状（它的回调要么是函数**自己持有的局部变量**——那是 R401 已经覆盖的——要么根本不解引用返回值）⇒ 本轮新增的「结果外传的链」在语料上**一次也没有触发** ⇒ 两侧**逐字节相同**。
⇒ 本轮的效果由**自写用例**承担（§4.1），语料只作「没有回退」的额外证据。

### 4.4 口径等价

```
families compared: 15   identical: 15
THE OLD SIDE REPRODUCES THE PREVIOUS ROUND BYTE FOR BYTE
```

### 4.5 闸门链

```
suite: tests=1378 failures=0 errors=0 skipped=0
  cases                    1344
  as-expected              1311
  known-gaps               26
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

### 4.6 性能

本轮给读取器加了**按（定义，形参序号）的缓存**（§3.5）——不加的话，这条链会在**每个**
绑定函数指针的调用点重走一遍函数体。

普查本身给出了两侧的耗时（同机器、同语料、同一批家族、背靠背）：两侧**测不出差别**。
理由：同一轮里**旧侧**（引擎与 R409 的新侧完全相同）自己在短家族上的耗时就有 **±20%**
的浮动，而新侧与旧侧的差落在同一个浮动里 ⇒ **低于噪声底**，不报数字。

★ 加缓存前后的**判定**是逐条相同的（矩阵读数与套件读数都没动）⇒ 缓存**只**改代价，
不改结论。

## 5. 留账

- **摘要仍不跟着调用走**：`calleeNullUnsafeParams` 只读函数**自身**的指令 ⇒「形参传给
  另一个函数、那个函数再解引用它」这条链**不在**那个摘要里。
  ★ 但这条形状**已经被覆盖**了：引擎是**上下文敏感**的，被调方的函数体在调用方的上下文里
  分析 ⇒ 空值顺着参数流到下游的解引用（侦察实测：形参外传的形状两侧都 `FINDINGS: 1`）。
  ⇒ 真正的欠账是：摘要**自己**说不出来 ⇒ 只能靠上下文敏感的分析兜底 ⇒
  **分析到不了的地方**（被调方没有函数体、间接调用）仍然漏。
- **函数指针形参的**类型**可能是 `UNKNOWN`**：那时「是不是函数指针」只能靠「本函数调用过
  这个形参」兜底 ⇒ 只转交不调用的中间层认不出来（R409 已记账）。
- **守卫在链上只认拷贝链上的变量**：被调方若在**别处**检查了结果，引擎看不出来
  ⇒ 方向是**漏报**。
- **调用图仍按叶子名抽签**（R407 已记账）。
- **未跑全量语料**（按协议：只跑会动的家族普查 + 自写用例）。

## 6. 本轮新增的纪律

1. **★★★「结果到达了会读它的地方」这件事，本身也可以跨函数。**
    R410：被调方**不读**回调结果，它把结果**交给另一个函数**去读 ⇒
    「结果会到达一次解引用」这句话**不是**被调方对自身的陈述
    ⇒ 结论仍归**调用方**（它选了目标），但「到达」这件事要**沿链走**。
    ★ 与 R409 同一个坑的**第二层**：R409 是「事实横跨调用的两边」，
    R410 是「**半句事实本身**也横跨了一个函数」。
2. **★★★链上的每一跳都要带**地方**，否则一跳就断。**
    R410：结果外传给 `g` 时，「地方」是 **`g` 的第 i 个形参** ⇒ 那个形参就是
    「结果到达的地方」。丢了 i 就说不清下游是谁在读 ⇒ 链停在第一跳。
    ★ 与 R317「释放点带地方」是同一条纪律的两次应用。
3. **★★守卫在链上也要认：被调方在**外传之前**检查了结果 ⇒ 外传的值非空。**
    R410：下游的解引用是安全的 ⇒ **不报**。★ 守卫可以落在**拷贝链的任何一个变量**上
    ⇒ 判定看**值**，不是看**某一个名字**（与 R409 同一把尺子）。
4. **★★★摘要是**自身**的，链是**读器**的 —— 两个形状不要混。**
    R410：`calleeNullUnsafeParams` 只读函数**自身**的指令 ⇒「形参传给另一个函数、
    那个函数再解引用它」这条链**不在**那个摘要里。
    ★ 但这条形状**已被覆盖**：引擎是**上下文敏感**的，被调方的函数体在调用方的上下文里
    分析 ⇒ 空值顺着参数流到下游的解引用（实测：形参外传的形状两侧都 `FINDINGS: 1`）。
    ⇒ 欠账是：**分析到不了的地方**（被调方没有函数体、间接调用）仍然漏，
    摘要自己说不出来 ⇒ **别把「摘要没说」当成「没有」**。
