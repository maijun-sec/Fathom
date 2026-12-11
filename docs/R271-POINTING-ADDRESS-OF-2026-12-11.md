# R271：让指向分析读得懂 &var

日期：2026-12-11
上一轮：[R270-CAPABILITY-MATRIX-2026-12-11.md](R270-CAPABILITY-MATRIX-2026-12-11.md)

## 1. 这一轮修的是哪个洞

R270 的七维度实测（§8）里，**七个维度有洞，但只有三个根因**：

| 根因 | 吃掉了哪些维度 |
| --- | --- |
| 指向分析不读 `AddressOf` 操作数 | 多层指向、多层对象敏感、域敏感指向 |
| 污点转移不跨过程 | 长调用链上的污点 |
| 统一数据流引擎没有路径敏感层 | 路径条件只能靠旁路的 `GuardCollector` |

本轮修**第一个根因**。它的样子是：TAC 把 `&var` 降级成
`TacOperand.AddressOf(baseName, memberPath)`，而两套指向分析的转移函数
**根本没有这条规则**——`p = &x` 里的源操作数既不是 `TacVar`（所以不走
「p = q」的合并规则），也不是 `Call`（所以不走分配规则），于是
`pts(p)` 保持为空。

后果不是「不太准」，是**整个维度是空的**：

- `PointsToEngine`：任何指向程序自己对象的指针，指向集都是空集；
- `FieldSensitivePointsTo`：任何 `fieldDepthLimit` 下，`&h.x` 的路径都返回空集。

## 2. 改了什么

### 2.1 `PointsToEngine`：转移函数多了两条「地址」规则

```java
// p = &x  ->  pts(p) = { the storage of x }
if (ins instanceof TacInstruction.Assign a
        && a.target() instanceof TacOperand.TacVar dst) {
    AbstractLoc designated = addressLocation(a.source());
    if (designated != null) { ... }
}
// cast_0 = cast(char *) &x  ->  pts(cast_0) = { the storage of x }
if (ins instanceof TacInstruction.Cast c
        && c.target() instanceof TacOperand.TacVar dst) {
    AbstractLoc designated = addressLocation(c.source());
    if (designated != null) { ... }
}
```

两条都要，因为带类型的地址在 TAC 里常被拆成两步：先 `cast`，再赋值。
只写赋值那条，指向集会在 `cast` 这一步断掉。

### 2.2 读的时候多读一跳

`p = *q` 的旧规则是「p 指向 q 指向的那个对象」——**少一跳**。链
`p = &a; q = &p; r = *q` 因此断在中间。现在读的时候多走一步：当地址指向
某个具名对象的**存储**时，读到的是那个对象**装着的东西**。

「存储里装的是什么」就是那个变量自己的指向集，所以引擎在扫描时记下每个
函数里每个变量名的最新定义（`latestDef`），读的时候按名字回查。

### 2.3 `FieldSensitivePointsTo`：同一件事的第二份实现

对象敏感的指向分析是**另一份独立的转移函数**（不共用 `PointsToEngine`），
所以它也得自己加一条地址规则。加完之后：

| 片段 | 改之前的指向集 | 改之后 |
| --- | --- | --- |
| `px = &h.x` | 空 | `field(storage(f,h), x)` |
| `py = &h.y` | 空 | `field(storage(f,h), y)` |

两个字段是两个地方——这正是对象维度要的东西。

### 2.4 存储位置的键：为什么是（函数, 名字）

一个「存储」的身份有两个性质，和变量的 SSA 身份正好相反：

- **同一个变量的存储不随重新赋值而变** ⇒ SSA 版本不该进键；
- **两个函数里同名的局部量是两个对象** ⇒ 函数必须进键。

所以 `AbstractLoc.storage(function, name)` 用 (函数, 名字) 做键，
`AbstractLoc.Storage` 是个 record，顺带让渲染可读
（`storage(f.a)` 而不是数组下标）。

## 3. 量具：没有语料的时候拿什么量

语料跑批按 R270 的决定停掉了，那**全量单元测试集也不能用**——它里面
有 154 个 Juliet 包下的语料驱动用例（`AbstractJulietTestRunner` 直接
跑家族），跑一轮和跑语料没区别。本轮实测：排除 Juliet 包之后仍然卡在
一个语料扫描用例上十分钟不出报告，只能停掉。

所以本轮的量具是两层：

1. **R270 的小用例套件**（`MiniCaseSuiteTest` + `SensitivityDimensionTest`，
   95 项，4 秒）——覆盖指针、别名、内存安全这一族规则的判定；
2. **受影响的测试类**（21 个类，229 项，约 35 秒）——按「源码里引用了
   `PointsToEngine` / `HeapModel` / `FieldSensitivePointsTo` /
   `AbstractLoc`，或者那四个内存安全检查器」筛出来的。

## 4. A/B 结果

### 4.1 产品级：HEAD 全量 vs 工作区全量

两侧跑**同一批测试类、同一套 runner、同一条命令行**，old 侧整个仓库回到
HEAD，new 侧是工作区：

| 侧 | 测试类 | 测试项 | 失败 | 错误 | 跳过 |
| --- | ---: | ---: | ---: | ---: | ---: |
| old（HEAD） | 21 | 227 | 0 | 0 | 0 |
| new（工作区） | 21 | **229** | 0 | 0 | 0 |

逐类比较：**只有 `SensitivityDimensionTest` 一个类移动**，
`[15 项, 0 失败]` → `[17 项, 0 失败]`——多出来的两条是本轮新增的用例，
两条都绿。其余 20 个类（含 `Cwe415DoubleFreeCheckerTest`、
`Cwe416UseAfterFreeCheckerTest`、`FieldSensitiveHeapModelTest`、
`FieldSensitivePointsToTest`、`R460PointsToTransferTest`、
`R46021CrossFnPointsToTest`、`R460LatticeTest` 与小用例套件本身）
**逐类结果完全一致**。

### 4.2 引擎级：同一批用例，只换引擎

把用例也固定成 HEAD 的那一版，只换被测的引擎：

| 侧 | 引擎 | 测试项 | 失败 |
| --- | --- | ---: | ---: |
| old | HEAD 引擎 | 227 | 0 |
| new | R271-1 引擎 | 227 | **2** |

那 2 条失败就是 R270 写下来、专门钉住空维度的两条用例
（`aPointerChainIsNotResolvedYet`、
`fieldSensitivePointingDoesNotYetSeeTheAddressOfOperand`）。它们变红不是
回归，是**缺口被关掉时门禁按设计说话**：缺口被写下来，才关得掉；关掉了，
用例就得改成新事实。改完之后两条都绿，上面的 4.1 就是最终状态。

### 4.3 规则的判定一个没变

小用例套件的状态数字**一个没动**：76 例，58 例符合预期，11 例已知缺口，
7 例已知误报。**这一轮没有改变任何一条规则的判定**——引擎多知道了一个
事实，但还没有检查器去用它。


## 5. 这一轮没有修的（诚实清单）

| 没修的 | 为什么 | 影响 |
| --- | --- | --- |
| 堆模型还不消费「这是栈地址」这个事实 | `HeapModel.isHeapAlloc` 对 VAR 仍答「假设是堆」 | 引擎知道 `p = &x` 不是堆指针，但检查器还用不上；use-after-free 的判定维持原样，不增不减 |
| 跨过程指向仍然是空的 | 返回值到不了调用方（`R460PointsToCrossFunctionAnalyzer` 对每个变量返回 universe） | 见 R270 §8.7 |
| 域敏感指向仍看不到效果 | 它依赖的指向分析刚有内容，但域划分本身没接上 | 见 R270 §8.8 |
| 变量的指向集键仍是 `名字@版本`，**不含函数** | 两个函数里同名的局部量共用一份指向集 | 本轮量具抓到的真问题（见 §6）；方向是保守的（可能混在一起，不会漏报），但不准 |
| 字段的**内容**还没有跟踪 | `FieldSensitivePointsTo` 的 Store 规则仍是空实现 | `&h.x` 能定位到地方了，但「x 里装着什么」还不知道 |
| 指针没有解析到它指向的堆对象 | `&g1->x` 的基座是**指针变量 g1**，不是它指向的堆对象 | 对象维度目前是「访问路径」级的，不是「堆对象」级的 |
| 污点不跨调用边界 | 见 R270 §8.2 | **R271-2 已修**：8 跳上限换成环保护与显式栈，10 帧以上的链现在能报了 |
| 路径敏感层没实现 | 见 R270 §8.5 | 不在本轮范围 |

## 6. 顺带量出来的两个真问题

### 6.1 变量的指向集键不含函数

`PointsToEngine.key(TacVar)` 是 `名字@版本`。两个函数里同名的局部量因此
共用一份指向集——本轮写用例时直接撞上了：期望 `storage(a.x)`，拿到的是
`storage(b.x)`。

这是 R260 留下的（那次把键从裸名字改成 SSA 身份）。方向是保守的：混在
一起只会让可能别��变多，不会漏报。修它要改键的形状，而键是
`pointsToSet(TacVar)` 这个公开 API 的实现细节——`TacVar` 本身不携带
函数信息，所以要么给 API 加参数，要么把函数编进键。

### 6.2 `AbstractLoc.field` 的 origin 是 `Object[]`

它渲染成数组下标（`field([Ljava.lang.Object;@3c9754d8)`），而且没法再
拆开看基座和字段名。本轮换成 `AbstractLoc.FieldOrigin` record，并补了
`fieldBase()` / `fieldName()` 两个访问器——用例要断言「这个字段坐在哪个
对象上」，没有它们就只能断言字符串。

## 7. 下一轮

按 R270 §9.2 的顺序，本轮拿掉了第 1 项。剩下按收益/风险排：

1. ~~**污点跨调用边界**（R270 §8.2）~~ —— **R271-2 已做**：
   断点不在「污点不走调用图」，而在走链被一个 8 跳的长度上限截断了。
   上限换成了逐路径的环保护（形状取自 Plumb 的
   `ReturnDependency.dependsOnInput`）+ 死胡同记忆化 + 显式栈，
   10 帧以上的链现在能报，链长不再有上限。见
   [R271-2-TAINT-CROSS-CALL-2026-12-11.md](R271-2-TAINT-CROSS-CALL-2026-12-11.md)。
2. **堆模型消费「这是栈地址」**——本轮把事实造出来了，但没人用；
   `isHeapAlloc` 一旦真的答「不是堆」，use-after-free 的判定会变，需要
   单独的测量。
3. **变量的指向集键加上函数**（§6.1）。
4. **R460 L3 路径敏感实现**（R270 §8.5）。
5. `OutOfBoundsChecker.resolveIndexConst` 的 Phi 分支（连 `findSingleDef`
   一起改）。
6. **把 MISRA 规则集接进生产注册表**（R270 §3）。
7. CWE-467 的 TAC 层 `sizeof` 来源保留。
8. 缓冲区大小参与 CWE-119 的判定；循环上界与数组大小比较；全局量与栈量
   的区分；`(void)` 强制转换读成一次使用（R270 §7.4 的 4 条误报）。

### 7.1 关于测量的一句话

本轮没有跑 Juliet 语料，所以**这一轮的改动没有在全语料上量过**。定向
测试类与小用例套件证明的是「没有弄坏已知的判定」，不是「在语料上更好」。
等语料跑批恢复，第 1、2 两项仍然需要一次全语料 A/B 才能落地。
