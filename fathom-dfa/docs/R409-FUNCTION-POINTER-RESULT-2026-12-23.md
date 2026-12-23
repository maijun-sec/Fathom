# R409：*回调**结果**可能为空，而事实被劈在调用的两边*

> 轮次：R409。日期：2026-12-23。上一轮：[R408](./R408-FUNCTION-POINTER-PARAMETER-2026-12-23.md)
> 主题：函数指针**形参**的**返回值**可能为空 ⇒ 被调方说「我解引用了结果」、调用方说
> 「我绑的目标会返回空」——**两边各说一半**，必须**在调用点合起来判**。

## 1. 观察：同一个形状，局部指针通、形参不通

R401 覆盖的是**函数自己持有的局部**函数指针。R408 把它换成**形参**，覆盖了「交出去的
值」。本轮是同一个指针的**另一头**：它**带回来的值**。

```c
// r409_funcptr_return.c
extern void r409_print(int v);

static int *r409_target(void) {
  return 0;                       // **可能返回空**
}

void r409_apply(int *(*get)(void)) {
  int *p = get();                 // 被调方**不知道** get 是谁
  r409_print(*p);                 // 结果可能为空
}

void r409_badPath(void) {
  r409_apply(r409_target);        // **调用方**知道
}
```

HEAD 引擎下：**`FINDINGS: 0`** ⇒ 缺口确认。
**孪生对照**（同一轮探针）：

| 探针 | 形状 | HEAD |
| --- | --- | --- |
| `r409_funcptr_return_local.c` | 指针是**调用方自己的局部**（R401 的形状） | `FINDINGS: 1` ✅ 已覆盖 |
| `r409_funcptr_return.c` | 指针是**形参** | `FINDINGS: 0` ❌ **缺口** |

⇒ 缺口**只**在「指针跨过调用边界」时出现。

## 2. 诊断：事实被劈成两半，两边都判不了

被调方 `r409_apply` 手里只有一个指针。它**能**说：「我解引用了 `get()` 的结果」。
它**不能**说：「这个结果可能是空的」——那取决于**目标**，而目标只有调用方知道。

调用方 `r409_badPath` 知道目标（`r409_target` 会返回空）。但它**不能**说：「结果被
解引用了」——那件事发生在**被调方体内**。

⇒ **两边各持一半事实，谁都判不了。** 这不是「某个摘要缺了一项」，而是**事实本身横跨了
调用的两边**。

引擎里已有的机制为什么接不上：
- 被调方体内的「调用结果可能为空」由 `NullPtrDereferenceChecker.isCalleeReturningNull`
  判定，它靠 `CalleeTargets` 解析被调方。**通过形参的调用解析不出任何函数** ⇒ 结果从来
  不被标成可能为空 ⇒ 被调方里的解引用看不见。
- 调用方一侧看的是「我传的**实参**是不是空指针」。这里传的是**函数指针**，空的是**回调
  的返回值** ⇒ 实参并不为空 ⇒ 也不报。

## 3. 修法：两半事实**在调用点**合起来

### 3.1 被调方的半句：共享读取器

`analyze/FunctionPointerForwarding` 的 `Hop` 现在带上**结果变量**：

```java
public record Hop(int calleeParam, String calleeName,
                  List<Integer> sourceParams,
                  TacOperand.TacVar result) { }
```

新增判定（同一个读取器，同一个形状）：

```java
public static boolean dereferencesResultOf(TacFunction fn, int calleeParam,
                                           Map<String, Set<String>> safeBlocks)
```

它回答被调方能回答的那半句：「**我解引用了通过我的形参 k 发出的那次调用的结果**」。
- 结果的**拷贝链**要跟：`call_0 = get_0()` / `p_0 = call_0` / `deref_0 = *(p_0)` ⇒
  拷贝 `p_0` 带着结果。
- **守卫要认**：`if (p != 0)` 再解引用 ⇒ 空结果无害 ⇒ **不算**（与 R328 的
  「被调方自己检查过的参数不算不安全」同一条规则）。守卫可以落在拷贝链的**任何一个**
  变量上。

### 3.2 调用方的半句：绑定

`NullPtrDereferenceChecker.funcPtrNullResultTargets`：在调用点上，
1. 被调方的形参 `k` 是函数指针（**类型**判定，R408 立的规矩）；
2. 被调方**解引用了**通过 `k` 的调用结果（读取器判定，带守卫）；
3. 调用方绑给 `k` 的**目标可能返回空**（`mayReturnNull`）；
⇒ 三条都成立 ⇒ **在调用点报**，落在**调用方**（选了目标的那个函数）。

「目标可能返回空」用的是引擎**已有**的那套判定（`isBodyMayReturnNull`）与**同一个缓存**
⇒ 两侧对「可能返回空」用的是同一把尺子。

### 3.3 域敏感

同一个 helper，两个调用方，绑不同的目标 ⇒ 两个结论。绑定在调用点 ⇒ 域敏感是**分出来**
的，不需要额外的上下文机制。

## 4. 测量

### 4.1 能力矩阵：820 半格，SAME 818 / CHANGED 2

本轮三格：

| 格 | 形状 | 报告半边 | 安静半边 | 旧侧 |
| --- | --- | --- | --- | --- |
| `c476-r409-funcptr-result-param` | **形参** + 被调方读结果 | 1 | 0 | 0 ❌ |
| `c476-r409-funcptr-result-guarded` | 同上，但被调方**先检查** | 1 | 0 | 0 ❌ |
| `c476-r409-funcptr-result-local` | **控制格**：指针是调用方局部（R401 已覆盖） | 1 | 0 | 1 ✅ |

- 两个报告半边 **0→1**（找回两条真阳性）；
- 两个安静半边 **0→0**（目标不返回空 / 被调方先检查 ⇒ 不报）；
- **控制格 1→1** —— R401 已覆盖的形状**没被改坏**；
- 其余 814 半格（R408 的五格与其余全部）**逐格未动**。

### 4.2 模块套件

**旧 侧**：

```
[      2881 tests found           ]
[         3 tests skipped         ]
[      2871 tests successful      ]
[         4 tests failed          ]
```

红项（4 条）：

```
=> org.opentest4j.AssertionFailedError: case c476-r409-funcptr-result-param-report produced 0 finding(s) but is pinned at 1: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the target the caller binds may return null and the callee reads through the result, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c476-r409-funcptr-result-param-report (CWE-476) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c476-r409-funcptr-result-guarded-report (CWE-476) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
```

**新 侧**：

```
[      2881 tests found           ]
[         3 tests skipped         ]
[      2875 tests successful      ]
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

**为什么语料不动**：Juliet 语料里**没有**「**函数指针形参的返回值**可能为空」这个形状（它的回调要么是函数**自己持有的局部变量**——那是 R401 已经覆盖的——要么根本不解引用返回值）⇒ 本轮新增的「调用点把空事实与解引用事实合起来判」在语料上**一次也没有触发** ⇒ 两侧**逐字节相同**。
⇒ 本轮的效果由**自写用例**承担（§4.1），语料只作「没有回退」的额外证据。

### 4.4 口径等价

```
families compared: 15   identical: 15
THE OLD SIDE REPRODUCES THE PREVIOUS ROUND BYTE FOR BYTE
```

### 4.5 闸门链

```
suite: tests=1370 failures=0 errors=0 skipped=0
  cases                    1336
  as-expected              1303
  known-gaps               26
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

## 5. 留账

- **函数指针形参的**类型**可能是 `UNKNOWN`**：那时「是不是函数指针」只能靠「本函数调用过
  这个形参」兜底 ⇒ 只转交不调用的中间层认不出来。本轮用类型解决，UNKNOWN 留账。
- **守卫只认拷贝链上的变量**：被调方若在**别处**检查了结果（而不是在解引用之前），
  引擎看不出来 ⇒ 方向是**漏报**，不是误报。
- **调用图仍按叶子名抽签**（R407 已记账）：store 的 id 分开了两个同名方法，调用图没有。
- **磁盘版 store 的 `callGraph()`** 仍用 artifact 名当文件（分析路径不用它）。
- **未跑全量语料**（按协议：只跑会动的家族普查 + 自写用例）。

## 6. 本轮新增的纪律

1. **★★★事实横跨调用的两边时，两边都不能独断——在调用点合起来判。**
    R409：「被调方解引用了回调结果」＋「调用方绑的目标会返回空」＝一个缺陷。
    前者只有被调方能说，后者只有调用方能说 ⇒ 谁单独说都判不了。
    ★ 这类缺口**不是**「某个摘要缺一项」，而是**事实本身跨了边界** ⇒
    补摘要项**补不上**，必须在**边界上**把两半合起来。
2. **★★★守卫是「无害」的一部分，不是「防御」的一部分。**
    R409：被调方 `if (p != 0)` 再解引用 ⇒ 空结果**无害** ⇒ 不报。
    只看「有没有解引用」会把**正确程序**报成缺陷 ⇒ 误报比漏报更糟。
    ★ 守卫可以落在**拷贝链的任何一个变量**上 ⇒ 判定要看**值**，不是看**某一个名字**。
3. **★★跨轮次的形状要留**控制格**：R409 加了一格「指针是调用方局部」（R401 已覆盖），
    报告半边**两侧都是 1** ⇒ 它不区分新旧，但**改坏旧形状时会变红**。
4. **★★一个形状的读取器扩展时，要检查旧判据是否仍然成立。**
    R409：`hopsOf` 的过滤条件从「带着形参」放宽到「带着形参**或**通过形参」，
    多出来的 hop 在 R408 的两条规则下**都不产生新的判定** ⇒ 旧行为不变；
    但这是**要验的**，不是**可以推的** ⇒ 靠矩阵 A/B 与语料普查证明。
