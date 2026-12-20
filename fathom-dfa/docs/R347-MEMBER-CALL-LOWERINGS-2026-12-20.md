# R347：C++ 成员调用的**两种 TAC 降级** ⇒ 自由侧只读了一条 ⇒ 产品默认路径上调用两侧对不上

## 主题

TAC 把 C++ 成员调用降级成两种形状，而**分析侧必须两种都会读**。本轮把自由侧
（`FreeNonHeapChecker`）改成用共享读取器 `MemberCalls` 读**两条**降级。

更要紧的是一个**口径事实**：语料 runner 走的是其中一条，而**产品自己的入口走的是
另一条** —— 所以这条缺口在语料数字上永远看不见。

## 两条降级（IR 事实）

同一个 C++ 源：

```cpp
const r347_base &object = r347_bad();
object.action(data);
```

**R88A-1 降级**（方法名是校准子，接收者是 receiver）：

```
Call | call_3 = CWE762_..._81_bad_0()
Assign | o_0 = call_3
Call | call_4 = "action"(data_3) [this=o_0]
```

**R86 降级**（默认；名字在成员**读**里，调用从那里穿过去）：

```
Call | call_3 = CWE762_..._81_bad_0()
Assign | o_0 = call_3
ExtractValue | field_0 = extractvalue o_0, 1000000
Call | call_4 = field_0(data_3)
```

两条降级里，**方法名与接收者都在 IR 里**，只是位置不同。

## 哪一条是产品的（口径事实）

| 入口 | 成员调用降级 |
| --- | --- |
| `AbstractJulietTestRunner`（第 697、907 行）对**每个**用例调 `TacBuilder.setPreserveMemberCallNameForTU(null)` | **R88A-1** |
| `TacDemo.parse` → `MacroAugmentedParser.builder()…build().parse(source)`，而 `MacroAugmentedParser.Builder.preserveMemberCallName` 默认 `false` | **R86** |

⇒ **语料 runner 与产品入口走的是两条不同的降级。**

⇒ 推论：**一个只在 R86 降级上存在的缺口，语料数字永远看不见**。本轮之前，自由侧
只读 R88A-1 ⇒ 产品默认路径上，成员调用两侧对不上。

（顺带一个坑：`setPreserveMemberCallNameForTU(IASTTranslationUnit tu)` **忽略它的
参数**，函数体只有 `PRESERVE_MEMBER_CALL.set(Boolean.TRUE)` —— 传 `null` 也是
**打开**。)

## 根因

自由侧 `FreeNonHeapChecker.initFunction` 的 Call 分支按 R88A-1 读成员调用：

```java
String dynamicClass = memberCalleeClass(cc, receiverClasses);   // cc.receiver() == null ⇒ null
for (String calleeNameStr : CalleeTargets.resolveCalleeNames(cc, fn)) {
```

在 R86 降级下：

- `cc.receiver()` 是 `null` ⇒ 动态类拿不到；
- `CalleeTargets.resolveCalleeNames` 的 callee 是个变量，它沿着赋值链找函数名，
  R86 降级里那条链是 `ExtractValue`（不是字符串常量）⇒ 找不到 ⇒ 回退成**临时变量
  的基名**（`field`）。

⇒ 调用点记在 `field` 名下 ⇒ `calleesOf("field", …)` 命中**零个函数** ⇒ 实参的
**分配种类**（以及「已推进」这个事实）**到不了被调方**。

实测（旧侧，打印调用点）：

```
DBG call in CWE762_..._81::bad callee=field arg=data      <- R86 降级：临时变量的名字
DBG call in CWE762_..._81::bad callee=action arg=data     <- R88A-1 降级：方法名
```

## 修法

用共享读取器 `MemberCalls.of(cc, producerOf)`：它两条降级都读（R88A-1 用
`call.receiver()` + `TacConst` 名；R86 用 `ExtractValue.memberName()` +
`read.aggregate()`）。调用点因此记在**方法名** + **接收者的类**下。

能穿过的东西（实测，`tmp/r347/probe/KindProbe347.java`）：

| 穿过的东西 | 形状 | 旧侧 | 新侧 |
| --- | --- | --- | --- |
| 分配**种类**（MALLOC / NEW / NEW_ARRAY） | 调用方 `malloc`，方法 `delete[]` | 0 | **1**（CWE-762） |
| 分配**种类** | 调用方 `new char[10]`，方法 `delete[]` | 0 | 0（配对正确） |
| 「**已推进**」事实 | 调用方 `data = data + 1`，方法 `free(data)` | 0 | **1**（CWE-761） |

⇒ 同一个修法同时补上了「种类」和「偏移」两条通道。

## 测量

### 矩阵两侧 A/B（472 个半格 = 236 格 × 两态）

```
cells: 472
SAME 469 / CHANGED 3
  c761-r347-member-call-default-lowering-report   OLD=0  NEW=1 | action/FreeNonHeap
  c761-r347-member-call-cross-file-report         OLD=0  NEW=1 | action/FreeNonHeap
  c762-r347-member-call-kind-crosses-report       OLD=0  NEW=1 | action/FreeNonHeap
```

3 个变化全是本轮的靶子；**安静侧两侧都是 0**。`c761-r347-member-call-r88a1-lowering`
那格两侧相同 —— HEAD 已经会读 R88A-1，所以那格本来就该不动。

矩阵格数 224 → **228**（新增 `c762-r347-member-call-kind-crosses`）。

### 语料两侧 A/B —— **两种口径**（18 个文件 / 13 个桶 / 2 个家族）

**语料 runner 口径（R88A-1）**：SAME 13 / CHANGED 0。

**产品口径（R86，探针不打开那个开关）**：

```
SAME 11 / CHANGED 2
  char_fixed_string_81   OLD=BG（无发现）  NEW=BG FreeNonHeap/BAD x1
  char_console_82        OLD=BG（无发现）  NEW=BG FreeNonHeap/BAD x1
```

两个桶从**沉默**变成各报 1 条**坏侧**发现，好侧 0 新增，其余 11 个桶逐位相同
（含 CWE-762 的 9 个抽样桶）。

⇒ **同一个改动，在语料口径上是 0，在产品口径上是 +2。** 这就是本轮最该被记住的
一条。

### 整个 CWE-761 家族的普查（两种口径，576 个桶 / 936 个文件）

**产品口径（R86）**：

| | 桶数 | 有发现 | 沉默 |
| --- | --- | --- | --- |
| 旧侧 | 576 | 528 | 48 |
| 新侧 | 576 | 552 | **24** |

逐桶比较：**SAME 552 / CHANGED 24**，新增 **bad=24 / good=0 / other=0** —— 24 条
全部落在坏侧，好侧 0 新增。变化的桶正好是 **flow 81**（12 个）与 **flow 82**
（12 个）—— 两个虚派发流。

⇒ **产品默认路径上，这个家族有一半的沉默是分析侧看不见造成的**，本轮把其中 24 个
桶从沉默变成有发现，且没有制造任何一条好侧发现。

**语料 runner 口径（R88A-1）**：旧侧 552 有发现 / 24 沉默，新侧 552 / 24 —— 逐桶
**SAME 576 / CHANGED 0**（HEAD 已经会读那条降级，所以这一侧本来就该不动）。

**交叉比较**：把「旧侧 / R88A-1」与「新侧 / R86」放在一起 ⇒ **SAME 576 /
CHANGED 0**，逐桶完全相同。

⇒ 一句话：**本轮把产品默认路径补齐到了语料口径的水平** —— 同一个家族、同一条
降级下，两侧给出的桶级判定一模一样。

### 模块套件与闸门

- dfa 模块套件（新侧）：**2467 found / 3 skipped / 2461 successful / 0 failed**。
- dfa 模块套件（旧侧）：**2467 / 3 / 2457 / 4 failed** —— 1 个矩阵方法
  （`MatrixRegressionTest.theThirtyFourthEditionCellsAreGreen`）+ 3 个新报告格
  （`c761-r347-member-call-default-lowering-report`、
  `c761-r347-member-call-cross-file-report`、
  `c762-r347-member-call-kind-crosses-report`）—— 正是本轮的钉子。
- main 模块：两侧 **105 / 0 / 105 / 0**。
- 闸门 `fathom-dfa/scripts/r270_mini_case_gate.py`：1026 例 0 失败；cases 984 → **992**
  （955 as-expected / 30 known-gaps / 7 known-false-positives，+8 全 as-expected）
  ⇒ **GATE PASSED**。

### 没有跑的

- **没有跑全量语料**（按用户协议）。
- CWE-761 全族普查只在新口径下抽样，**没有在 R86 口径下跑全族**（全族 576 桶）。

## 附带：普查口径的更正

`tmp/r339/census2.py` 原先按**文件名**自推 shape/flow，把 `…_81_bad.cpp` 归到 flow
**00** ⇒ 调用方与 sink 落进**不同的 store** ⇒ flows 81–84 的「沉默」是**测量假象**。

改成 runner 的 **bucket stem**（`CWE\d+_[A-Za-z0-9_]+_[0-9]{2,3}` + 可选变体后缀）
后，CWE-761 的分桶 **591 → 576**，flow-81 的桶含 3 个文件（`_81_bad.cpp` /
`_81_goodB2G.cpp` / `_81a.cpp`）—— 同一 flow 的所有拼写同桶同 store。

## 遗留

1. **污点侧同样的缺口**：R151 的注释已经写明「R86 下 R5 的跨过程链在 C++ 虚派发
   边界断掉」。自由侧修了，污点侧还没修 ⇒ 下一轮。
2. 「已推进」这个事实仍按**基名**记（`advancedVarsByFunction`）。
3. **净偏移未建模**：`p = p + 1; p = p - 1;` 之后释放仍会报。
4. R86 口径下的 CWE-761 全族普查没跑。
