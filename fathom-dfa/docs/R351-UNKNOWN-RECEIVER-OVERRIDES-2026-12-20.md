# R351：接收者的类未知时，摘要是**所有覆盖体的并集**

## 缺口

形状：一个虚方法 `action`，两个派生类：

* `r351_sink::action` → `system(data)`：形参到了 sink；
* `r351_quiet::action` → `r351_helper(data)`：形参到了一个**不是 sink** 的助手。

调用方的接收者是**形参**：

```cpp
void maybePath(const r351_base *object) {
  char buffer[64];
  read(3, buffer, 64);
  object->action(buffer);          // 这一次运行是哪个类？不知道
}
```

⇒ 接收者的**类未知**：这一次调用可能到达 `r351_sink::action`，也可能到达
`r351_quiet::action`。坏的那个覆盖体能把脏数据交给 sink ⇒ 这条调用**必须**报出来。

探针实测（**修复前**）：**同一个程序**，只把两个 TU 的**名字**与**内容**的对应关系对调：

| 布局（`r351sink.cpp` 里放的是） | 结果 |
| --- | --- |
| 到达 sink 的覆盖体 | 1 条 |
| 安静的那个覆盖体 | **0 条** |

R88A-1 的降级：1 条。

⇒ 判决跟着**遍历顺序**走。

## 根因

`exposureByName` 是**按名字**建的表，键是 `fn.name()`（叶子名）⇒ 一个方法的
**所有覆盖体共用一个键** ⇒ 写入是 **last wins** ⇒ 表里留下的是**最后被分析的那个
覆盖体**的摘要。

而「最后被分析的是谁」取决于**遍历顺序**；遍历顺序取决于函数 id 字符串的哈希，
id 形如 `file:<文件>#<叶子名>` ⇒ **改一下文件名就改了顺序**。

⇒ 同一个程序，换一组文件名，判决就变了。R350 修的是「类**不唯一**时取并集」，
但**类完全未知**（接收者来自形参）这条路当时仍然**退回按名读** ⇒ 抽签。

## 改法

1. 新增程序级索引 `overridesByName`（`Map<String, List<TacFunction>>`）：
   在 `initEngine` 的**全程序预扫**里（与 `memberByQualifiedName` 同一处）把每个
   成员函数按 `fn.name()`（方法名）归组。

   ⇒ 这张表在**任何分析开始之前**就已经完整 ⇒ 判决不再依赖顺序。

2. `exposuresFor` 里，**接收者的类集合为空**且**这次调用确实是成员调用**时，
   答案改成**所有覆盖体的并集**（`overridesOf(calleeName)`）。

3. 成员调用的识别**提到两条降级共用**：`memberCallOf` 原来只在 `receiver == null`
   的分支里算 ⇒ R88A-1（接收者就在 `call` 上）永远拿不到 `member` ⇒ 覆盖体这条路
   在 R88A-1 下**走不到**。

理由是 may 分析：接收者的类未知 ⇒ 调用可能到达任一覆盖体 ⇒ 摘要必须覆盖全部。
退回按名读就是**抽签**：读到的那个覆盖体可能正是这次运行**不会**到达的那个。

## 测量

### 矩阵（`MATRIX_CELLS` 237 → **240**）

新增 3 格：

| 格 | 形状 |
| --- | --- |
| `c78-r351-receiver-class-unknown` | 产品口径的降级，接收者来自形参 |
| `c78-r351-receiver-class-unknown-order` | 同一程序，两个覆盖体**放在对方的文件名下**（就是**丢发现**的那个布局） |
| `c78-r351-receiver-class-unknown-r88a1` | R88A-1 的降级（同病） |

矩阵 A/B（两侧同一棵测试树，旧侧 = HEAD 的引擎）：

```
cells: 496
SAME 495 / CHANGED 1
  c78-r351-receiver-class-unknown-order-report   OLD=0  NEW=1 | maybePath/Taint
```

变化的正好是**那个丢发现的布局**（旧侧 0 条 = 漏报，新侧 1 条）。

第一格（同一个程序、抽签抽中的那个布局）在旧侧**本来就是 1** —— 旧侧碰巧读到了
坏的那个覆盖体。它被留下来是为了钉住**新侧没有把已经能报的情况报坏**；
真正判别判决的是第二格，因为它复现的正是**旧侧丢发现**的布局。
第三格（R88A-1）在旧侧也是 1 —— 它的降级下顺序恰好没翻转 ⇒ 它钉的是
「新侧没有把 R88A-1 的路径改坏」。

### 语料抽样（15 文件 / 5 桶，CWE-78 flow 81）

| 口径 | 结果 |
| --- | --- |
| R86（产品口径） | SAME 5 / CHANGED 0 |
| R88A-1（runner 口径） | SAME 5 / CHANGED 0 |

### 家族普查（额外证据）

CWE-78 的 flow 81 + flow 82 全部 200 个桶 / 600 个文件，两个口径各跑一遍：

| 口径 | 桶 | SAME | CHANGED | 新增坏侧 | 丢失坏侧 | 新增好侧 |
| --- | --- | --- | --- | --- | --- | --- |
| R86（产品口径） | 200 | **200** | 0 | 0 | 0 | 0 |
| R88A-1（runner 口径） | 200 | **200** | 0 | 0 | 0 | 0 |

> 普查属额外证据（按用户协议不跑全量语料），此处只覆盖 flow 81/82 两个流，不是整族。

语料测不出本轮：Juliet 那两个流里接收者的类**都是确定的**（临时对象绑定到引用），
而且两个覆盖体**体一模一样**（全字面量）⇒「所有覆盖体的并集」与「抽到一个」
结论相同 ⇒ 这一族只能证**没回退**。

### 模块套件与闸门

模块套件（两侧同一棵测试树，旧侧 = HEAD 的引擎）：

| 模块 | 旧侧 | 新侧 |
| --- | --- | --- |
| `fathom-dfa` | 2495 found / 3 skipped / 2487 successful / **2 failed** | 2495 found / 3 skipped / 2489 successful / **0 failed** |
| `fathom-main` | 105 found / 0 skipped / 105 successful / 0 failed | 105 found / 0 skipped / 105 successful / 0 failed |

旧侧那 2 条红**正好**是本轮的新能力：

* `MatrixRegressionTest.theThirtyEighthEditionCellsAreGreen`
* `MiniCaseSuiteTest.theCaseHasThePinnedVerdict` ×
  `c78-r351-receiver-class-unknown-order-report`

（另外两个报告格在旧侧就是绿的 —— 旧侧在第一格上**碰巧**抽到了坏的那个覆盖体，
在 R88A-1 上顺序恰好没翻转。）

闸门（`fathom-dfa/scripts/r270_mini_case_gate.py`）：

```
suite: tests=1050 failures=0 errors=0 skipped=0
  cases                    1016   (was 1010)
  as-expected              979   (was 973)
  known-gaps                30
  known-false-positives      7
GATE PASSED
```

+6 条全是 as-expected —— 没有一条 gap 或误报被顺带改掉。

### 一处中途的清理

补丁脚本第一次落盘时把 `overridesByName.clear()` 插了**两遍**，而且漏掉了
`resetStaticSummaries` 那一处。两处都改了：重复的那行删掉，
`resetStaticSummaries` 补上 —— 它和 `exposureByName` / `memberByQualifiedName`
这些同族的表在同一处清理，索引不能是唯一不清理的一个。

这一处**没有可测量的效果**（`resetStaticSummaries` 只在 `@AfterEach` 里被调用，
而每次引擎运行都会重新 `initEngine` 建索引），但它是**一致性**：
读代码的人看到同族的表都清、就这一张不清，会以为它是故意的。

改完之后**在修好的树上把新侧全部重测了一遍**（矩阵 / 语料 / 普查 / 套件），
数字与第一次逐条相同。

## 遗留

1. **调用图仍然按叶子名选覆盖**（R347 起就记着）：`action` 的多个覆盖共用一个名字，
   调用图的边可能指向别的覆盖体；`ChaCallTargetResolver` 默认未安装。
2. **净偏移未建模**（R345 遗留）：`p = p + 1; p = p - 1;` 之后释放仍会报。
3. **CWE-761 的 flow 00 与 81–84**（R345/R346 遗留）仍需按正确口径复查。
4. 四份 `producerMap` 读取器仍然漂移（R347 遗留）：
   `AddressOfResolver.producerMap`（不含 `ExtractValue`）、
   `LockOrderChecker.producerMap`、`NullPlaces.producerMap`、
   `ParamReads.producerMap`（含 `ExtractValue`）。
