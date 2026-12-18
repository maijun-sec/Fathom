# R319 — 地方模型的第二个方向：「这个地方持有确定非空」；能力矩阵第六版 + 回归断言

## 1. 这一轮改了什么

### 1.1 问题：从 load 里读出来的指针，一律被当成 maybe-null

R318 的能力矩阵在 CWE-476 这一行上记了两条真误报。两条是同一个毛病：

| 形状 | 旧侧 | 新侧 |
|---|---|---|
| 文件作用域指针（`c476-r318-cross-file`） | 1 | 1（**本轮范围外**） |
| 指针的指针（`c476-r318-points-to`） | 1 | **0** |

根因在 `checkers/memory/NullPtrDereferenceChecker.initFunction` 的保守兜底：

```java
// 旧侧：IR 里看不到这个指针是从哪儿来的 ⇒ 它可能就是空的 ⇒ 报
TacInstruction addrDef = SafeVarAnalysis.findSingleDef(fn, addrVar);
if (addrDef == null) { report(); }
```

`SafeVarAnalysis.findSingleDef` 只认 `Assign` / `Cast` / `Call` 这一类**赋值**形状，
**不认 `Load` 和 `ExtractValue`**。而一个从成员、数组单元或指针的指针后面读出来的指针，
它的生产者就是一次 load ⇒ `addrDef == null` ⇒ 走保守兜底 ⇒ 报。

于是这条规则的真实含义不是「指针在空集里」，而是「**指针不在空集里，而且我看得见它的来源**」。
两者差得很远：从 load 里读出来的指针**从来不在空集里**，但它的来源**看不见**。

### 1.2 为什么不能直接让 `findSingleDef` 认 load

最直觉的修法是让常量事实读取器跟着 load 走。**实测会丢真阳性**：

> 「跨函数把成员写成 null，再读回来」这条真阳性（形状 4/2/3）依赖的正是
> `findSingleDef` 看不见 load 这件事 —— 一旦它看得见，
> 「被调方写 null」与「调用方写 null」就再也分不开了。

所以 `SafeVarAnalysis.findSingleDef` **故意不改**。要改的是「地方」模型。

### 1.3 修法：把地方模型做成三值

`analyze/pointer/NullPlaces`（R302 从 Plumb 的 `org.plumb.dfa.points.PointsToSolver`
移植过来的 null 通道）原来只有一个方向：

> **一个地方持有 null**

R319 给它补上第二个方向，于是每个地方有三个状态：

| 状态 | 含义 |
|---|---|
| `null` | 这个地方放着 null 字面量 |
| `non-null` | 这个地方放着一个**已知不是 null**的值 |
| `unknown` | 分析不知道 |

Plumb 的模型本来就是三值槽（`PointsToSolver` 的注释：对象非空且无 null ⇒ 确定是对象；
对象空且有 null ⇒ 确定是 null；对象空且无 null ⇒ UNKNOWN），Fathom 之前只实现了其中一格。

新方向的事实来源是**「这个值是不是某个对象的地址」**：

- 分配的目标（`Alloca`）、`&name`、`GetElementPtr`，以及它们的拷贝 ⇒ 地址 ⇒ 一定不是 null；
- 写侧：这样的值写进一个地方 ⇒ **这个地方持有 non-null**；
- 读侧：从一个持有 non-null 的地方读出来的值 ⇒ **这个值非空**。

代码上：

| 位置 | 改动 |
|---|---|
| `analyze/pointer/NullPlaces` | 新增 `nonNullPlaces`（FIELD/CELL）、`nonNullVars`（变量名）、`isAddress`、`isNonNullValue`、`recordNonNullPlace`、`deriveNonNullName`、`addNonNull`、`holdsNonNull`、`variablePlace`；`solve()` 同一轮里跑两个方向；`producerMap` 补 `Alloca`；公开 `nonNullVarNames()` |
| `checkers/memory/NullPtrDereferenceChecker` | 新增 `Map<TacFunction,Set<String>> nonNullVarNames`；`initFunction` 里 `nonNullVarNames.put(fn, places.nonNullVarNames())`；保守兜底分支**先问非空集合**，已知非空 ⇒ 不报 |

### 1.4 三条不能越过的线

1. **非空方向不得推出「非 null」的对面。** 未知仍是未知 ⇒ 保守兜底对读不出形状的指针仍然开火
   ⇒ 真阳性一个不丢。
2. **「非空」不是「不报」的同义词。** 只有**已知非空**才能让兜底退让；
   `unknown` 必须照旧报告。
3. **这是一次分析侧的改动，不是 IR 的改动。** TAC 里已经有 load/extractvalue/alloca，
   缺的只是「这个地方持有非空」这句话。

## 2. 能力矩阵第六版

### 2.1 三格新形状

`minicases/R319MatrixCases.java`：3 格 × 两态 = 6 例。每格的两半是**同一个形状**，
只有里面的值不同（null ↔ 局部地址）：

| 格子 | 报告侧 | 安静侧 |
|---|---|---|
| `c476-r319-member-load` | 成员里是 null | 成员里是局部数组的地址 |
| `c476-r319-element-load` | 数组单元里是 null | 数组单元里是局部数组的地址 |
| `c476-r319-slot-load` | 指针的指针后面是 null | 指针的指针后面是局部数组的地址 |

### 2.2 回归断言（用户要求的第二件事）

`checkers/R319MatrixRegressionTest.java`。**为什么套件本身不够**：

小用例套件钉的是「引擎现在产出多少条发现」。一个格子只要把期望值改成新的实际值，
套件照样是绿的 —— **能力没了，套件也是绿的**。所以矩阵需要第二层断言：

| 断言 | 钉住什么 |
|---|---|
| `everyCellHasBothHalves` | 矩阵有 122 格，每格恰好两半（一报告一安静）；格子不能被悄悄删掉 |
| `theNullLineKeepsItsCells` | CWE-476 这一行的 24 个格子逐个列出；增删要**故意**改这个文件 |
| `theLoadCellsAreGreen` | 第六版的三格两半都是 `AS_EXPECTED`，**并且实跑引擎**的条数对得上 |
| `thePointsToCellIsGreen` | 第五版那条记为误报的格子转绿（同样实跑） |
| `theCrossFileCellIsStillOpen` | 第五版那条**仍是**误报（`KNOWN_FALSE_POSITIVE`）—— 修好的那天它会红 |
| `theDebtIsTheWrittenDownDebt` | 矩阵的「欠账清单」就是写下来的那一条；新增缺口必须登记 |

**为什么必须实跑引擎**：第一版只钉「声明」，两侧都绿 —— 声明在两侧是同一份文件，
所以它对引擎的改动**没有鉴别力**。补上实跑之后：

| 侧 | 回归断言类 |
|---|---|
| 新侧（R319） | **6 found / 6 successful / 0 failed** |
| 旧侧（HEAD 引擎） | 6 found / 4 successful / **2 failed** |

旧侧红的两条正是本轮修掉的格子：
`c476-r319-member-load-quiet` 与 `c476-r318-points-to-quiet`。

> 一条断言要同时钉住「**声明**」与「**引擎的行为**」，才有鉴别力。
> 只钉声明，它对引擎的改动是恒真的。

## 3. 测量

### 3.1 形状探针（13 个形状，两侧）

`tmp/r319/probe/R319ShapeProbe.java`。旧侧 = HEAD 引擎，新侧 = 工作树。

| 形状 | 旧侧 | 新侧 | 说明 |
|---|---|---|---|
| 1 `**pp` 里是 null | 1 | 1 | 真阳性，保住 |
| 2 成员为 null | 1 | 1 | 真阳性，保住 |
| 3 数组单元为 null | 1 | 1 | 真阳性，保住 |
| 4 经形参传 null | 2 | 2 | 真阳性，保住 |
| 5 文件作用域为 null | 1 | 1 | 真阳性，保住 |
| 6 文件作用域初值 `&storage` | 1 | 1 | **误报，本轮范围外**（全局初值要程序级读取） |
| 7 helper 返回 null | 1 | 1 | 真阳性，保住 |
| 8 helper 返回本地 | 0 | 0 | 两边一致 |
| 9 成员持有非空指针 | 1 | **0** | 误报修掉 |
| 10 数组单元持有非空指针 | 1 | **0** | 误报修掉 |
| 11 局部非空 | 0 | 0 | 两边一致 |
| 12 有守卫 | 0 | 0 | 两边一致 |
| 13 指针的指针非空 | 1 | **0** | 误报修掉 |

### 3.2 矩阵 A/B（全部 9 个矩阵轮次，244 个用例）

`tmp/r319/probe/R319MatrixProbe.java` + `tmp/r319/diff_matrix.py`。

```
cases: new 244, old 244
SAME 240 / CHANGED 4
  CHANGED c476-r318-points-to-quiet    old 1  new 0
  CHANGED c476-r319-element-load-quiet old 1  new 0
  CHANGED c476-r319-member-load-quiet  old 1  new 0
  CHANGED c476-r319-slot-load-quiet    old 1  new 0
```

- 改的**只有**安静侧 ⇒ **报告侧（真阳性）一个都没动**。
- 新侧「实际计数 ≠ 钉住计数」的用例数 = **0** ⇒ 矩阵与引擎完全一致。
- 两侧的「欠账清单」都是同一条：`c476-r318-cross-file-quiet`（`KNOWN_FALSE_POSITIVE`）。

### 3.3 模块套件（两侧，串行）

`tmp/r319/run_module_suite_unit.py <快照> fathom-dfa <tag>`，排除 `checkers.juliet.*`。
两侧**测试集完全相同**（两侧共用同一份非引擎类）。

| 侧 | found | skipped | successful | failed |
|---|---|---|---|---|
| 旧侧（HEAD 引擎） | 2177 | 3 | 2165 | **6** |
| 新侧（R319） | 2177 | 3 | **2171** | **0** |

旧侧失败的 6 条，**全部**落在本轮修的那 4 格里（其中 2 格各被数了两次：一次在回归断言类，
一次在小用例套件）：

| 用例 | 旧侧 | 新侧 |
|---|---|---|
| `c476-r318-points-to-quiet` | 1 条发现（期望 0） | 0 |
| `c476-r319-member-load-quiet` | 1 条发现（期望 0） | 0 |
| `c476-r319-element-load-quiet` | 1 条发现（期望 0） | 0 |
| `c476-r319-slot-load-quiet` | 1 条发现（期望 0） | 0 |

**没有别的用例动** —— 2177 条里其余 2171 条两侧逐条相同。

> 一次旧侧套件跑被系统**杀掉**了（exit -1、无摘要、输出只有一半）。
> 同一时刻另一个会话也在跑 JVM ⇒ 内存争用。**重跑即完整**。
> 教训同 AGENTS.md：重活必须串行，且**没有摘要 = 没跑完**，不能当作「跑过了」。

### 3.4 语料抽样（≤20 文件）

`tmp/r319/run_family_sample.py`：会动的家族 **CWE-476**（8 个文件）+
跨家族对照 **CWE-415 / 416 / 78 / 121 / 190 / 369 / 23 / 36**（12 个文件）= **20 文件 / 9 家族**。

| 侧 | 发现数 |
|---|---|
| 旧侧（HEAD 引擎） | 373 |
| 新侧（R319） | 373 |

`by finding (file + message): added=0 removed=0` ⇒ **零位移**。

> 先跑过一版 22 个文件的（CWE-476 取 10 个），结果同样是 `added=0 removed=0`。
> 协议是 ≤20 个文件，所以改成 8 + 12 重跑了一遍，数字不变。

**只跑了原理上会动的家族 + 跨家族抽样，没跑全量语料** ⇒ 与前几轮的全量口径**不可比**。

### 3.5 全仓编译

```
mvn -o -Dmaven.test.skip.exec=true test-compile
→ 10 个模块全部 SUCCESS，exit=0
```

## 4. 一个必须写下来的坑：手写用例的源码必须是真程序

本轮第一次写矩阵用例时，源码里写成了 `"...;\\n"`（Java 里的**字面反斜杠 + n**），
整个文件变成**一行**带 `\n` 文本的垃圾：

```
struct r319_box { char *p; };\nvoid r319_null_member(void) {\n  ...
```

解析器把它勉强恢复成了一个函数，于是：

- 报告侧产出 **2** 条发现（而不是 1 条）；
- 安静侧产出 **1** 条发现（而不是 0 条）；
- 而**形状探针**里同一份源码（用的是正确的 `\n`）却是 0 条。

**定位过程**（值得写下来，因为它是一类可复现的病）：

1. 矩阵 A/B 与形状探针**互相矛盾** ⇒ 先怀疑「两份证据不是同一件事」；
2. 隔离探针：同一份源码**单独跑 = 0**，**接在报告格之后跑 = 1** ⇒ 怀疑跨用例污染；
3. TAC 对比：两次构建的 TAC **逐字相同** ⇒ 前端没带状态 ⇒ 不是前端；
4. 逐字段打印 case：期望值、判定、配置、文件名、源码全都一样 —— **只有源码里的 `\n` 是字面量**。

**教训**：自写用例的源码要**逐字**对照一个真程序；矩阵 A/B 与形状探针**互相矛盾**时，
先怀疑用例本身，再怀疑引擎。

## 5. 遗留

- **文件作用域指针的初值**（形状 6 / `c476-r318-cross-file`）仍是误报。
  它不是「load 读出的」，而是**全局变量的初值** ⇒ 需要程序级的「全局初值」读取
  （`TacProgram.GlobalVariable.initializer()`，可经 `TUCatalogEntry.program()` 取到），
  以及与 `nullGlobals` 的对称规则（全局在别处被赋 null 时仍须报）。**下一轮靶子。**
- 只跑了**会动的家族**（CWE-476）+ 跨家族抽样，**没跑全量语料** ⇒ 与前几轮的全量口径不可比。

## 6. 复现

```powershell
$repo='D:\work\workspace\idea\engine\Fathom'
$env:JAVA_TOOL_OPTIONS='-Djava.io.tmpdir=D:\fathom_tmp\jtmp'
mvn -o -f "$repo\pom.xml" -pl fathom-dfa -am '-Dmaven.test.skip.exec=true' test-compile
python "$repo\tmp\r319\make_new.py"                     # 构建 + 快照 -> tmp/r319/cp_new
python "$repo\tmp\r319\build_old_side.py" "$repo\tmp\r319\cp_new" "$repo\tmp\r319\cp_base"
python "$repo\tmp\r319\run_probe.py" "$repo\tmp\r319\cp_new"  new R319ShapeProbe
python "$repo\tmp\r319\run_probe.py" "$repo\tmp\r319\cp_base"  old R319ShapeProbe
python "$repo\tmp\r319\run_probe.py" "$repo\tmp\r319\cp_new"  new R319MatrixProbe
python "$repo\tmp\r319\run_probe.py" "$repo\tmp\r319\cp_base"  old R319MatrixProbe
python "$repo\tmp\r319\diff_matrix.py"
python "$repo\tmp\r319\run_module_suite_unit.py" "$repo\tmp\r319\cp_new"  fathom-dfa new
python "$repo\tmp\r319\run_module_suite_unit.py" "$repo\tmp\r319\cp_base"  fathom-dfa old
python "$repo\tmp\r319\run_family_sample.py"  "$repo\tmp\r319\cp_base" "$repo\tmp\r319\cp_new"
```
