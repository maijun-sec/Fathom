# R349：暴露摘要必须跟着**接收者的类**走

## 缺口

R348 把污点链接到了 C++ 虚派发边界上，但**链到了哪个覆盖体**还是没定下来。

形状：一个虚方法 `action`，两个覆盖体：

* `r349_bad::action` → `system(data)`：形参到了 sink；
* `r349_quiet::action` → `r349_helper(data)`：形参到了一个**不是 sink** 的助手。

两个调用方：一个在坏对象上（**应报 1 条**），一个在安静对象上（**应 0 条**）。

探针实测（**修复前**）：

| 口径 | 坏调用方（应 1） | 安静调用方（应 0） |
| --- | --- | --- |
| R86（**产品默认**） | **0** —— 漏报 | 0 ✓ |
| R88A-1（runner） | 1 ✓ | 0 ✓ |

而且消息会**互换**：产品口径下，坏调用方报的是安静覆盖体的 sink，安静调用方报的是坏覆盖体的 sink
（`Tainted value flows into system via action` 落在安静调用方上）。

## 根因

暴露摘要（「这个函数把它的第几个形参交给了哪个 callee」）有两张表：

* `exposureByFunction` —— 按**函数**键，精确；
* `exposureByName` —— 按**名字**键，而**一个方法的所有覆盖体共用这个名字**。

`exposuresFor` 先按名字取，再用接收者把查找收窄到某一个覆盖体。**收窄那一步读错了接收者**：

```java
TacOperand receiver = call.receiver();                     // R88A-1 有；R86 没有
if (receiver == null) {                                     // R86 走这里
    MemberCall member = memberCallOf(call, producers);
    if (member != null) receiver = member.aggregate();      // ← 算出来了
}
if (!(receiver instanceof TacOperand.TacVar)) return byName;
TacFunction callee = receiverCallee(callerFn, call, calleeName);
                                    // ↑ 又回 call 上读了一次接收者
```

`receiverCallee` 内部用的还是 `call.receiver()` ⇒ **R86 下拿到的是 null** ⇒ 类集合为空 ⇒
收窄失败 ⇒ 退回按名字读 ⇒ 拿到「**最后被分析的那个覆盖体**」的摘要。

而「最后被分析的那个」取决于程序被行走的顺序 ⇒ 判决是**漂移**的：同一个程序，
坏调用方可能安静、安静调用方可能报出来。

调试副本（`exposuresFor` 里加打印）把这一步拍下来了：

```
DBG exposuresFor calleeName=action callReceiver=null memberAggregate=object_0 byName=1
DBG   -> classes=[r349_bad] callee=null          ← 类是对的，查找却失败了
DBG   -> byName (no callee)                     ← 退回按名字读
```

## 改法

`receiverCallee` 的接收者改成**参数** —— 它本来就该由调用方给；调用点传
`exposuresFor` 刚算出来的那个。

一行改动、一个调用点（`receiverCallee` 在整个仓库只有这一处调用）。

## 测量

### 矩阵（`MATRIX_CELLS` 231 → **234**）

新增 3 格：

| 格 | 形状 |
| --- | --- |
| `c78-r349-receiver-pins-summary` | 产品口径的降级，调用方单独一个 TU |
| `c78-r349-receiver-pins-summary-same-file` | 同一形状，调用方在覆盖体所在 TU |
| `c78-r349-receiver-pins-summary-r88a1` | R88A-1 的降级（它本来就钉住了接收者），判决必须不变 |

矩阵 A/B（两侧同一棵测试树，旧侧 = HEAD 的引擎）：

```
cells: 484
SAME 482 / CHANGED 2
  c78-r349-receiver-pins-summary-report            OLD=0  NEW=1 | badPath/Taint
  c78-r349-receiver-pins-summary-same-file-report  OLD=0  NEW=1 | badPath/Taint
```

变化的正好是本轮的两个新报告格（旧侧那里是**漏报**）；R88A-1 那一格与**全部安静半边**逐位相同。

### 语料抽样（15 文件 / 5 桶，CWE-78 flow 81）

| 口径 | 结果 |
| --- | --- |
| R86（产品口径） | SAME 5 / CHANGED 0 |
| R88A-1（runner 口径） | SAME 5 / CHANGED 0 |

语料里两个覆盖体的**体一模一样**（都是字面量），所以按名字读和按接收者读结论相同 ——
这一族测不出本轮的改动，只能证**没回退**。

### 家族普查（额外证据）

CWE-78 的 flow 81 + flow 82 全部 200 个桶 / 600 个文件，两个口径各跑一遍：

| 口径 | 桶 | SAME | CHANGED | 新增坏侧 | 丢失坏侧 | 新增好侧 |
| --- | --- | --- | --- | --- | --- | --- |
| R86（产品口径） | 200 | **200** | 0 | 0 | 0 | 0 |
| R88A-1（runner 口径） | 200 | **200** | 0 | 0 | 0 | 0 |

> 普查属额外证据（按用户协议不跑全量语料），此处只覆盖 flow 81/82 两个流，不是整族。

### 模块套件与闸门

模块套件（两侧同一棵测试树，旧侧 = HEAD 的引擎）：

| 模块 | 旧侧 | 新侧 |
| --- | --- | --- |
| `fathom-dfa` | 2481 found / 3 skipped / 2472 successful / **3 failed** | 2481 found / 3 skipped / 2475 successful / **0 failed** |
| `fathom-main` | 105 found / 0 skipped / 105 successful / 0 failed | 105 found / 0 skipped / 105 successful / 0 failed |

旧侧那 3 条红**正好**是本轮的新能力：

* `MatrixRegressionTest.theThirtySixthEditionCellsAreGreen`
* `MiniCaseSuiteTest.theCaseHasThePinnedVerdict` ×
  `c78-r349-receiver-pins-summary-report`
* `MiniCaseSuiteTest.theCaseHasThePinnedVerdict` ×
  `c78-r349-receiver-pins-summary-same-file-report`

（R88A-1 那一格在旧侧就是绿的 —— 它本来就钉住了接收者。）

闸门（`fathom-dfa/scripts/r270_mini_case_gate.py`）：

```
suite: tests=1038 failures=0 errors=0 skipped=0
  cases                    1004   (was 998)
  as-expected              967   (was 961)
  known-gaps                30
  known-false-positives      7
GATE PASSED
```

+6 条全是 as-expected —— 没有一条 gap 或误报被顺带改掉。

## 遗留

1. **调用图仍然按叶子名选覆盖**：`action` 的多个覆盖共用一个名字，调用图的边可能指向别的覆盖体。
   本轮修的是**暴露摘要**这一侧；调用图那侧要动 `ChaCallTargetResolver`（默认未安装）。
2. **四份 producer-map 读取器仍在漂移**：`AddressOfResolver.producerMap`（不含 ExtractValue）、
   `LockOrderChecker.producerMap`、`NullPlaces.producerMap` 与 `ParamReads.producerMap`（含 ExtractValue）。
3. **flow 82（经指针的虚方法）**还没有单独钉一格：它与 flow 81 的 TAC 形状不同
   （接收者是指针），目前靠同一个「成员调用」读取器兜住。
