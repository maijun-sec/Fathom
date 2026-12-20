# R353：引用形参**传下去**时，写回要跟着走

## 缺口

C++ 的引用形参**就是**调用方自己的变量，所以被调方往里写，调用方立刻就看见了。
R294 修好了**一跳**：被调方写进它的引用形参 ⇒ 调用方学到那个指针。

但调用方再把**自己的引用形参**传下去时，写回必须**再走一跳**：

```cpp
void source(char*& data) { data = (char*)calloc(100, 1); }  // 写穿引用
void middle(char*& data) { source(data); }                  // 把自己的引用形参传下去
void bad() { char* data = 0; middle(data); delete[] data; } // calloc 的块被 delete[]
```

探针实测（**修复前**）：**报 0 条** —— 缺陷漏了。

三跳（`middle_two` → `middle_one` → `source`）同样 **0 条**。

安静孪生（中间层传的是**局部**，不是自己的引用形参）两侧都是 0 ——
`delete[]` 一个仍是 `0` 的指针是合法的，不该报。

⇒ 这正是矩阵里记着的那笔欠账 `c762-r294-reference-two-hops-gap`。

## 根因

写回是**逐跳**传播的，而每一跳的判据是「**被调方自己写了它的引用形参**」。

中间层 `middle` 做的事是「把引用形参传下去」，它**自己一个字都没写** ——
于是 `referenceWrites[middle]` 是**空的**。R294 的那条边（被调方的写回到达调用方）
于是拿不到东西，写回**断在中间层**。

链断的地方不是规则，是**形状**：引用链有 N 跳，就要走 N 跳。

## 改法

在 `FreeNonHeapChecker.resolveKinds()` 的**不动点循环**里加一条边：

> 调用方把**自己的引用形参**（按**基名**匹配）传给被调方的引用形参时，
> 被调方写进那个形参的东西，落进**调用方**的引用形参。

* 判据是「实参**是不是**调用方的引用形参」，不是「实参是不是按地址传的」——
  中间层传**局部**时，写回**停**在那里（局部不是调用方的变量）。
* 名字用**基名**比：一个函数的形参和它的局部**不可能同名**（C++ 里那是重定义），
  所以基名相同就是同一个变量。
* 这条边放在 `referenceWrites` 计算之后、R294 那条边**之前** ——
  于是同一轮里就能贯通；三跳靠不动点自己走到头。

## 测量

### 矩阵（`MATRIX_CELLS` 243 → **245**）

新增 2 格：

| 格 | 形状 |
| --- | --- |
| `c762-r353-reference-two-hops` | 写回穿过**两个**引用形参 |
| `c762-r353-reference-three-hops` | 穿过**三个** —— 不动点要走到的深度 |

两格的安静半边都是**同形状孪生**：唯一的差别是中间层传**自己的引用形参**
还是传一个**局部**。

矩阵 A/B（两侧同一棵测试树，旧侧 = HEAD 的引擎）：

```
cells: 506
SAME 504 / CHANGED 2
  c762-r353-reference-two-hops-report     OLD=0   NEW=1 | r353_caller/FreeNonHeap
  c762-r353-reference-three-hops-report   OLD=0   NEW=1 | r353_caller_three/FreeNonHeap
```

变的正是两个**报告半边**；四个安静半边两侧都是 0 ⇒ **没有新误报**，
其余 500 个半格逐位相同 ⇒ **没有回退**。

### 语料抽样（20 文件 / 11 桶，CWE-762）

抽样按**流**铺开（01 / 11 / 21 / 31 / 33 / 41 / 43 / 51 / 53 / 54 / 62 / 68 /
72 / 74 / 81 / 83），每个流取不同的形状，凑够 20 个文件。

| 口径 | 结果 |
| --- | --- |
| R86（产品口径） | SAME 11 / CHANGED 0 |

### 家族普查（额外证据）

CWE-762 家族里**带引用形参的流**（43 / 62 / 63 / 64）全部跑一遍：

| 口径 | 桶 | 文件 | SAME | CHANGED | 新增坏侧 | 丢失坏侧 | 新增好侧 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| R86（产品口径） | 296 | 518 | **296** | 0 | 0 | 0 | 0 |

> 普查属额外证据（按用户协议不跑全量语料）。该家族共 3564 个桶 / 6048 个
> 文件 / 48 个流；这里**只跑带引用形参的那 4 个流** —— 其余流**根本没有引用
> 形参**，R353 的规则够不着它们，是**有意**留出来的。

### 语料为什么零位移（这是事实，不是缺口）

CWE-762 的引用形状**只有一跳**：`badSource(char*& data)` 被调用方用一个
**局部**传进去（flow 43 / 62 / 63 / 64 的源文件实测如此）。
R353 修的是**第二跳**（中间层把自己的引用形参传下去），语料里**没有这个形状**。

⇒ 语料证明的是「**没回退**」，新能力由**自写用例**（矩阵格）证明。
这条要说清楚：语料零位移**不是**「规则没生效」，是**语料里没有那个形状**。

### 模块套件与闸门

模块套件（两侧同一棵测试树，旧侧 = HEAD 的引擎）：

| 模块 | 旧侧 | 新侧 |
| --- | --- | --- |
| `fathom-dfa` | 2506 found / 3 skipped / 2497 successful / **3 failed** | 2506 found / 3 skipped / 2500 successful / **0 failed** |
| `fathom-main` | 105 found / 0 skipped / 105 successful / 0 failed | 105 found / 0 skipped / 105 successful / 0 failed |

旧侧的红**正好**是本轮的新能力：

* `MatrixRegressionTest.theFortiethEditionCellsAreGreen`
* `MiniCaseSuiteTest.theCaseHasThePinnedVerdict` × `c762-r353-reference-two-hops-report`
* `MiniCaseSuiteTest.theCaseHasThePinnedVerdict` × `c762-r353-reference-three-hops-report`

闸门（`fathom-dfa/scripts/r270_mini_case_gate.py`）：

```
suite: tests=1059 failures=0 errors=0 skipped=0
  cases                    1025   (was 1022)
  as-expected              989   (was 985)
  known-gaps                29   (was 30)
  known-false-positives      7   (unchanged)
GATE PASSED
```

基线的差异**只有**两件事：R294 那笔欠账 `c762-r294-reference-two-hops-gap`
**消失**（本轮付清），以及 4 条新的 as-expected（两格 × 两个半边）——
没有一条别的判定被顺带改掉。

> 行尾归一化（工作树 CRLF）之后重编的 `R353MatrixCases.class` 与测量时用的
> 那一份**逐字节相同**（SHA-256 相同）⇒ 测的就是同一份代码。

### 欠账

R294 的那笔欠账 `c762-r294-reference-two-hops-gap` 由本轮**付清** ——
用例从 `R294IndirectCallReferenceCases` 移出（它记的是**链**，不是那个文件自己的
形状），落到付它的那一轮的矩阵格里，id 也去掉了 `-gap` 后缀。

## 遗留

1. **引用链只到「形参」这一级**：引用形参指向一个**成员**、一个**容器元素**的
   形状还没有 —— 那是「地方」那一级的词汇（`ParamPath`），本轮没碰。
2. **引用链没有跨 TU 的形状**：跨文件的全局是**另一个**作用域键
   （`GlobalVarScopes`），引用形参穿过文件边界仍然是空白。
3. **`ArgForm.BY_ADDRESS` 与「引用」的区分**：R353 沿用 R294 的口径
   （被调方的引用形参写 ⇒ 调用方的变量拿到它），没有额外要求实参是
   `BY_VALUE`。一个「把引用形参的**地址**传过去」的程序在 C++ 里本来就编译不过
   （`char**` 绑不到 `char*&`），所以这条口径在真实代码上不会造出发现；
   但它**不是**由类型检查兜底的。
4. **四份 `producerMap` 读取器仍然漂移**（R347 遗留）：
   `AddressOfResolver.producerMap`（不含 `ExtractValue`）、
   `LockOrderChecker.producerMap`、`NullPlaces.producerMap`、
   `ParamReads.producerMap`。
