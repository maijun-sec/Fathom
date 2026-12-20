# R348：污点链跨不过 C++ 虚派发边界（产品口径的那条降级）

## 缺口

CWE-78 家族里 flow 81 / 82 的两个变体是 Juliet 专门为「数据经一个**虚方法**（经引用 / 经指针）传下去」准备的：

```
Flow Variant: 81 Data flow: data passed in a parameter to an virtual method called via a reference
Flow Variant: 82 Data flow: data passed in a parameter to an virtual method called via a pointer
```

调用方的形状是：

```cpp
const ..._base& baseObject = ..._bad();
baseObject.action(data);      // data 是 socket 读进来的
```

坏侧的 `action` 把参数交给 sink，所以这是 CWE-78；好侧的 `action` 交给 sink 的是字面量，所以不是。

**产品自己的入口在这两个变体上完全沉默。** 探针实测（CWE78 flow 81 三个文件）：

| 降级 | 发现 |
| --- | --- |
| R88A-1（语料 runner 用的那条） | 1 条 `bad \| Tainted value flows into execlp via action` |
| R86（**产品默认**那条） | **0 条** |

R347 已经把这件事记成纪律：*「哪条降级是产品口径是测量事实」*。本轮就把它修掉。

## 根因

R86 那条降级把成员调用降成「先读成员、再经读到的值调用」：

```
ExtractValue | field_0 = extractvalue o_0, 1000000
Call         | call_4 = field_0(data_3)
```

被调用操作数是那个**临时变量**（名字 `field`），它不是任何函数。于是：

* **调用图**：`GlobalCallGraphBuilder` 用操作数的名字找被调函数 —— `field` 谁也不是 ⇒ 边断。
* **污点侧**：延迟候选、暴露摘要查找、发射三处各读一次操作数名 —— 同样读到 `field` ⇒ 摘要找不到。

R88A-1 那条降级把方法名放在被调位（`Call | call_4 = "action"(data_3)`），所以它一直是对的。

**同一个形状有四种读法**（调用图、候选、摘要查找、发射），必须用**同一个读取器**命名，否则摘要「找得到、丢得掉」。

## 改法

1. 新增共享读取器 `analyze/CalleeTargets.callSiteName(TacInstruction.Call, Map<String, TacInstruction> producers)`：
   成员调用取 `MemberCalls.of(call, producers).memberName()`，否则退回 `sinkOperandName`。
   （`MemberCalls` 是 R347 提的共享读取器，两条降级都认。）
2. `cg/GlobalCallGraphBuilder`：`buildCallSites` 为每个函数建一份 `ParamReads.producerMap(fn)`，成员调用的边按**方法名**记。
3. `checkers/taint/TaintChecker`：延迟候选记录处、`exposuresFor`、`emitExposedCalls` 三处改用同一个 `CalleeTargets.callSiteName`。
4. `TaintChecker.exposuresFor`：R86 下降级里 `call.receiver()` 为 null，接收者取 `memberCallOf(...).aggregate()` —— **摘要按名字读，而所有覆盖同名**，不钉住接收者就会拿「最后分析的那个覆盖」的摘要去判别的调用。

## 测量

### 矩阵（`MATRIX_CELLS` 228 → **231**）

新增 3 格（每格报告半边 + 安静半边）：

| 格 | 形状 |
| --- | --- |
| `c78-r348-member-call-taint-crosses` | 产品口径的降级，调用方与覆盖体同 TU |
| `c78-r348-member-call-taint-crosses-r88a1` | R88A-1 的降级，判决必须不变 |
| `c78-r348-member-call-cross-file` | 调用方单独一个 TU，链要跨文件边界 |

矩阵 A/B（两侧同一棵测试树，旧侧 = HEAD 的引擎）：

```
cells: 478
SAME 476 / CHANGED 2
  c78-r348-member-call-cross-file-report        OLD=0  NEW=1 | badPath/Taint
  c78-r348-member-call-taint-crosses-report     OLD=0  NEW=1 | badPath/Taint
```

变化的正好是本轮的两个新报告格；R88A-1 那格与**全部安静半边逐位相同**。旧侧在新用例上恰好红这 2 条 —— 新侧全绿不证明新代码起了作用，旧侧红才证明。

**安静孪生为什么差在「来源」而不是「覆盖体」**：R151 的兜底暴露会给「函数体里有 sink 调用」的**每一个形参**登记 SinkExposure，所以一个把字面量交给 sink 的覆盖**照样暴露它的形参** —— 调用方递脏缓冲区进来照样会报。 Juliet 好侧之所以安静，正是因为它递的是**固定字符串**。所以安静孪生必须是「调用方递字面量」。

### 语料抽样（15 文件 / 5 桶，CWE-78 flow 81）

抽样按变体铺开（不同来源 × 不同 sink），不是按文件名字典序取前 N。

| 口径 | 结果 |
| --- | --- |
| R86（产品口径） | SAME 0 / CHANGED 5 —— 5 个桶全部从沉默变成 1 条坏侧发现，**零好侧误报** |
| R88A-1（runner 口径） | SAME 5 / CHANGED 0 —— 无回退 |

### 家族普查（额外证据）

CWE-78 的 flow 81 + flow 82 全部 200 个桶 / 600 个文件，两个口径各跑一遍：

| 口径 | 桶 | SAME | CHANGED | 新增坏侧 | 丢失坏侧 | 新增好侧 |
| --- | --- | --- | --- | --- | --- | --- |
| R86（产品口径） | 200 | 0 | **200** | **200** | 0 | **0** |
| R88A-1（runner 口径） | 200 | **200** | 0 | 0 | 0 | 0 |

即：**产品口径下，CWE-78 的两个虚派发流（200 个桶）此前整族沉默，本轮全部点亮，且一条好侧误报都没有。**

> 普查属额外证据（按用户协议不跑全量语料），此处只覆盖 flow 81/82 两个流，不是整族。

### 模块套件与闸门

模块套件（两侧同一棵测试树，旧侧 = HEAD 的引擎）：

| 模块 | 旧侧 | 新侧 |
| --- | --- | --- |
| `fathom-dfa` | 2474 found / 3 skipped / 2465 successful / **3 failed** | 2474 found / 3 skipped / 2468 successful / **0 failed** |
| `fathom-main` | 105 found / 0 skipped / 105 successful / 0 failed | 105 found / 0 skipped / 105 successful / 0 failed |

旧侧那 3 条红**正好**是本轮的新能力：

* `MatrixRegressionTest.theThirtyFifthEditionCellsAreGreen`
* `MiniCaseSuiteTest.theCaseHasThePinnedVerdict` ×
  `c78-r348-member-call-taint-crosses-report`
* `MiniCaseSuiteTest.theCaseHasThePinnedVerdict` ×
  `c78-r348-member-call-cross-file-report`

（R88A-1 那一格在旧侧就是绿的 —— 它本来就对。）

闸门（`fathom-dfa/scripts/r270_mini_case_gate.py`）：

```
suite: tests=1032 failures=0 errors=0 skipped=0
  cases                    998   (was 992)
  as-expected              961   (was 955)
  known-gaps                30
  known-false-positives      7
GATE PASSED
```

+6 条全是 as-expected —— 没有一条 gap 或误报被顺带改掉。

## 遗留

1. **调用图按叶子名选覆盖仍不精确**：`action` 的多个覆盖共用一个名字，R88A-1 口径下 `goodG2B -> …_81_bad.cpp::action` 也指向坏侧。要用接收者类收窄（`ChaCallTargetResolver` 默认未安装）。
2. **flow 82（经指针的虚方法）**本轮一并点亮，但它与 flow 81 的 TAC 形状不同（`p->action` 的接收者是指针），目前是靠同一个「成员调用」读取器兜住的；还没有单独钉一格。
3. **四份 producer-map 读取器仍在漂移**：`AddressOfResolver.producerMap`（不含 ExtractValue）、`LockOrderChecker.producerMap`、`NullPlaces.producerMap` 与 `ParamReads.producerMap`（含 ExtractValue）。本轮调用图用的是 `ParamReads.producerMap`。
