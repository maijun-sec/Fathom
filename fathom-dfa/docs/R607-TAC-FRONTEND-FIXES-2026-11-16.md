# R607 — TAC 前端结构性修复：字段区分 / 合流值 / 取地址 / 作用域泄漏 / 遮蔽声明

**日期**: 2026-11-16
**状态**: DONE（F1 / F2 / F4 / F6 / F7 已落地；F3 只落了「不静默忽略」的一半，真实 rebind 见文末「未完成项」）
**影响模块**: `fathom-tac`（前端 IR）+ `fathom-dfa`（下游适配）
**测试**: `fathom-tac` 290 tests / 0 失败（基线 258，+32）；`fathom-dfa` 全量套件 / 0 失败

---

## 0. 本轮起点：前端评估的 6 个实证缺陷

前端评估在 TAC 生成部分定位到 6 个缺陷，全部用可复现的探针程序验证过。本轮处理其中 5 个：

| 编号 | 缺陷 | 本轮状态 |
|---|---|---|
| F1 | 字段无区分（所有字段序号都是 0） | **已修** |
| F2 | if/else 合流丢值（取「最后翻译的那一路」） | **已修** |
| F3 | LoopPhi 是空操作且全仓无人读取 | **部分修**（见 §5） |
| F4 | 取地址退化成字符串字面量 | **已修** |
| F5 | `p->field` 缺解引用 | **已修**（随 F1） |
| F6 | 字段 / typedef 名泄漏成全局变量 | **已修** |

> **另外还有一个 F7，是本轮「造出来」的**：F2 的合流 Phi 让一处**早就存在**的
> 「重复定义」从良性变成致命 —— 遮蔽声明复用了合流 Phi 的 SSA 版本号，
> 定义链成环 ⇒ `OutOfBoundsChecker` 栈溢出。
> 它是被 §7 补上的语料门禁**第一次真的跑起来**抓到的。详见 §6。

---

## 1. F1 — 字段区分：结构体布局、真实字段序号、共享 TypeMapper、`->` 解引用

### 1.1 根因（两个，都不是「忘了写」）

**(a) CDT 的 `IType.getFields()` 在本项目的解析配置下恒返回空数组。**
所有结构体都被定型成 `struct S{}`——没有字段名，sizeBytes 固定 8。
⇒ 字段序号只能是 0，所有字段互相别名，字段级污点 / OOB / 未初始化读分析无从谈起。

**(b) 每个翻译器各自持有一个私有 `TypeMapper`。**
`ExpressionTranslator` / `DeclSpecTranslator` / `DeclarationTranslator` / `DeclaratorTranslator`
各 new 一个。于是同一个 C++ 类型在不同翻译器里可能被表示成不同的 `TacType`，
布局登记表也无法共享。

### 1.2 修法

1. **布局以 AST 为准**：`TypeMapper.harvestStructLayouts(IASTTranslationUnit)` 在
   `TacBuilder.build()` 里、任何类型映射之前跑一遍，把每个结构体的
   （字段名 → 序号 / 偏移 / 大小）登记下来。
   `mapComposite` 在 `ct.getFields()` 为空时回退到这份 harvested layout。
2. **共享唯一 TypeMapper**：`ctx.typeMapper()` 由 `TacBuilderContext` 持有，
   四个翻译器都从它拿。同一类型在整个 TU 里只有一种表示。
3. **真实字段序号**：`ExtractValue` / `InsertValue` 用 `typeMapper.fieldOrdinalOf(...)`
   而不是硬编码 0。
4. **`->` 降为真正的解引用**：`translateField` 对 `->` 先 `ctx.load(owner, pointee)`，
   再 `ExtractValue`；`translateAssign` 的 `->` 分支走 load → InsertValue →
   `ctx.store(owner, newAgg)` 回写。
5. **`.` 写入对后续读可见**：`.` 分支用 `ctx.freshVersion(baseName, aggType)`
   重新版本化基础变量，而不是往一个没人读的回写槽里写。

### 1.3 实证

```
struct S { char *a; char *b; };   →  s.a 序号 0、s.b 序号 1、s.y 序号 2
typedef struct { int w; int h; } Size;  →  保留真实布局
sizeof(struct {int a,b,c,d}) = 16
p->f  →  Load → ExtractValue，并回写
自引用结构体（struct N { struct N *next; }）不死循环
```

### 1.4 下游适配

- `Cwe476NullPointerDereferenceChecker`：ExtractValue 分支新增 `isPointerTyped` 判定，
  避免把新的 `Load+ExtractValue` 形状误判成「可空指针解引用」。
- `UninitializedReadChecker`：ExtractValue 的聚合若是「参数 Load 的结果」，
  沿用 R174「参数恒已初始化」规则。

---

## 2. F2 — 合流值：块级 def 状态 + 合流 Phi

### 2.1 根因

`currentDefs` 原本是**函数级单调**的版本表。于是：

```c
if (c) { data = "hello"; }
else   { data = "world";  }
printLine(data);     // 总是拿到最后翻译的那一路
```

合流块的 `Phi` 两条 incoming 指向**同一个** `data_2`，另一条路的值被静默丢弃。

### 2.2 修法

- `currentDefs` 改成**当前块可见**的 def 状态，块级维护。
- `sealCurrentBlock` 末尾调用新的 `seedBlockDefs`：按 CFG **前驱**播种新块的 def 状态，
  前驱定义不一致时生成真正的 `Phi`（每条前驱一条 incoming）。
- 循环头特殊处理：seed 之后又出现新前驱（回边）的块，保留函数级「最新定义」状态，
  避免循环携带值被冻结（这一条保住了「循环行为与改前一致」）。

### 2.3 实证

```c
if (x) r = 1; else r = 2;  →  r_3 = phi(r_1@if_then_1, r_2@if_else_2)，return 目标是 phi
嵌套三路                   →  嵌套 phi（r_4 = phi(r_2@if_then_4, r_3@if_else_5) 等）
while 循环携带值            →  无回归（出口仍是 s_1）
```

---

## 3. F4 — 取地址：`&x` 变成一等值对象

### 3.1 根因

`&x` 被降成 `TacConst("&" + name)`——一个**字符串字面量**。三个后果：

1. 地址和真正的字符串常量无法区分，于是 `fathom-dfa` 里有 **8 处**各自重写
   `startsWith("&") + substring(1)`，而且**三套规则互不相同**：
   - `IntegerOverflowChecker` / `R460ConstOverflowTransfer` 在**第一个下划线**处截断
     （为了剥掉其实根本不存在的 SSA 后缀）⇒ `&my_data` 变成 `"my"`；
   - `TaintChecker` 剥掉 `[0]` / `.field` 后缀；
   - `ReturnStackAddressChecker` 根本不看名字。
2. 非标识符左值全部退化成 `&?`：`&s.field` 和 `&arr[3]` 都**丢掉了所指对象**。
3. 强转后的地址 `((char*)&data)` 和强转的字符串无法区分。

这也是项目自己的 `R460-33-FINAL-REPORT` 列的「未来工作第 1 条」
（「TAC builder 修复，1-2 天」），`R460-13D` 给出的根因链完全一致。

### 3.2 修法

**IR 层**：新增 `TacOperand.AddressOf(baseName, memberPath)`，作为
`TacConst` 的载荷。`&data` → `AddressOf("data", "")`；`&s.f` → `AddressOf("s", ".f")`；
`&arr[3]` → `AddressOf("arr", "[3]")`；`&*p` 直接折叠成 `p`（解引用抵消取地址）。

**识别层**：`io.github.maijunsec.fathom.tac.ir.TacAddresses` 是**唯一**的识别点，同时懂
新形状和旧的 `"&name"` 字符串形状（手写 IR / 老版本 TAC 文本仍要能读）。

**下游层**：`io.github.maijunsec.fathom.dfa.analyze.AddressOfResolver` 在识别点之上补上
**生产者链**（Cast / BinaryOp / GetElementPtr），所以 `(char*)&data` 能解析回 `data`。
8 处字符串匹配全部收敛到这一个解析器，`fathom-dfa` 主源码里已经**没有**
`startsWith("&")` 了。

### 3.3 「designated variable」为什么对数组和字段不对称

| 形状 | 指定变量 | 理由 |
|---|---|---|
| `&data` | `data` | 对象本身 |
| `&arr[3]` | `arr` | 元素属于**数组缓冲区**，数组类分析以缓冲区为单位 |
| `&obj.f` | `obj.f` | 指定的是**字段**。若解析成 `obj`，一次写入会把整个结构体的所有无关字段一起污染 → 制造误报。限定名匹配不到普通变量，所以在字段级污点跟踪落地之前保持保守。 |

### 3.4 顺带修掉的一个真 bug

`&my_data` 之前被截成 `"my"`，导致污点源（fscanf/recv）与变量的联系断掉。
现在名字**精确**恢复。

---

## 4. F6 — 作用域泄漏：字段和 typedef 名不再变成全局变量

### 4.1 实证

一段 6 行的翻译单元，改动前 TAC 里有 **9** 个「全局变量」：

```
x, y, name          ← struct Point 的三个字段
Size, MyInt         ← 两个 typedef 名
origin, g_size, g_int, g_counter   ← 4 个真全局
```

改动后只剩 4 个真全局。

### 4.2 两条泄漏路径

1. **字段**：`translateClass` 遍历类体成员，对每个成员调用 `translate(child)`；
   成员里的 `int x;` 是 `IASTSimpleDeclaration`，于是走文件作用域分支 →
   `ctx.addGlobal(...)`。
   ⇒ 修法：类体成员里的普通声明是**数据字段**，不是外层作用域的变量，跳过；
   `static` 数据成员是类作用域的全局，仍然登记；成员函数**定义**
   （`IASTFunctionDefinition`）照常翻译。
2. **typedef**：`typedef int MyInt;` 的声明符被当成普通变量声明符走了一遍，
   于是注册出一个叫 `MyInt` 的全局。
   ⇒ 修法：typedef 声明的是**类型**，把名字记进 declared-types 表
   （这样后面 `MyInt x;` 仍能解析出别名类型），不创建变量。

### 4.3 为什么这很重要

字段名进入全局表后，会和**任何同名真实变量**撞名。下游把
`TacProgram.globals()` 的名字集合当作全局变量集合用
（`MemoryLeakChecker.analyzeGlobalFlows` 的跨函数流分析就是），
于是一个局部 `int x` 会被当成全局处理。

---

## 5. F3 — LoopPhi：只落了「不静默忽略」的一半

### 5.1 现状（诚实陈述）

`TacInstruction.LoopPhi` 目前是一个**空操作**：target 和两个 incoming 携带的是
**同一个**变量（`emitLoopPhi` 里两个 incoming 都传 `indVar`，target 也是 `indVar`）。
它看起来像一次合并，但什么都没合并。

而且整个 `fathom-dfa` 主源码里**没有任何一处**处理 LoopPhi——只有注释提到它。
DFA 的分派全是 `if/else-if instanceof` 链、**没有 default**，未知指令被静默忽略。

### 5.2 本轮落地的部分

1. **DFA 不再静默忽略它**：`SparseDataFlowAnalysis`（producedAt / operandsOf ×2）、
   `DataFlowEngine`（defOf / operandsOf）、`SummaryComputer`（defOf / operandsOf）、
   `TaintSummaryComputer`（defOf）、`TaintCrossFunctionAnalyzer`（defOf）、
   `TaintChecker`（operandsOf）、`UninitializedReadChecker`（insTarget）
   全部补上了 LoopPhi 分支，且**保留**了原有的 Phi 分支。
   ⇒ 以后 TAC 真发一个 loop-header rebind，下游不需要再逐点审计。
2. **合流点不再误报「未初始化」**：`UninitializedReadChecker.hasNoPriorInit`
   现在把 Phi / LoopPhi 当作**初始化证据的来源**——合并变量的名字和合并前一样，
   而这个检查是按**名字**找 Store / Alloca / Assign 的，所以合并出来的指针
   在改动前找不到任何初始化证据，会被报成 CWE-457。
   现在：只要**任一** incoming 是已初始化的，合并结果就是已初始化的。

### 5.3 未完成的部分（为什么不做）

要让 LoopPhi 的 incoming **说实话**（回边携带循环末端的真实定义，而不是循环前的旧值），
需要**迭代式 SSA 构造**（多趟建 IR）——线性翻译在原理上表达不了循环携带值。

这不是新问题：项目自己的 **R62 for-loop 改造曾因回归被回退**
（见 `fathom-dfa/docs/` 的 R61/R62 记录）。在没有可用的**语料 A/B 门禁**之前
（本轮才发现，见 §7）重做一次同类改造，风险大于收益。

⇒ 明确留给下一轮的前置条件：
1. 先有语料 A/B 门禁（§7 已把 profile 补上）；
2. 再做迭代式 SSA（头部 phi + 回边 incoming 回填）；
3. 然后才谈「循环归纳变量」的下游分析。

---

## 6. F7 — 遮蔽声明复用 SSA 版本号：一个 (name, version) 两个定义 ⇒ 定义链成环 ⇒ 栈溢出

> 这是 §7 补上的语料门禁**第一次真的跑起来**之后立刻暴露的崩溃。
> 它是本轮引入的（F2 把一处良性的「重名」变成了致命的环）。

### 6.1 现象

`mvn -pl fathom-dfa test -Pjuliet` 第一次执行到语料 runner，三个 runner 直接报错：

| runner | 结果 |
|---|---|
| `JulietTestRunnerCwe121` | `Tests run: 1, Errors: 1` — `java.lang.StackOverflowError` |
| `JulietTestRunnerCwe122` | `Tests run: 1, Errors: 1` — `java.lang.StackOverflowError` |
| `JulietTestRunnerCwe122S01` | `Tests run: 1, Errors: 1` — `java.lang.StackOverflowError` |

栈帧（取自 surefire 报告）：

```
java.lang.StackOverflowError
    at io.github.maijunsec.fathom.dfa.checkers.OutOfBoundsChecker.findSingleDef(OutOfBoundsChecker.java:1776)
    at io.github.maijunsec.fathom.dfa.checkers.OutOfBoundsChecker.resolveIndexConst(OutOfBoundsChecker.java:1594)
    at io.github.maijunsec.fathom.dfa.checkers.OutOfBoundsChecker.resolveIndexConst(OutOfBoundsChecker.java:1618)
    at io.github.maijunsec.fathom.dfa.checkers.OutOfBoundsChecker.resolveIndexConst(OutOfBoundsChecker.java:1618)
    ... （同一个帧重复上千次）
```

本轮开始时，**2026-08-14 那次的 surefire 报告还在**（后来被本轮运行覆盖），
其中 `JulietTestRunnerCwe121` 是 `err=0` ⇒ **这是新现象**。
（该 runner 在 2026-08-14 是被显式跑过的 —— 见 §7.1：它虽然不匹配
surefire 的默认 includes，但可以 `-Dtest=JulietTestRunner*` 单独跑。）

### 6.2 定位过程

1. **栈帧**：`resolveIndexConst` 在 `Assign` 分支（:1618）**无深度守卫、无 visited 集**，
   顺着 `asg.source()` 一直走；`findSingleDef`（:1776）按 **name + version** 匹配
   `Assign / UnaryOp / BinaryOp / GEP / Cast / Call / Invoke`。
   ⇒ 结论：只要存在**两个指令定义同一个 (name, version)**，这条链就能成环。
2. **dump TAC**（探针打印每个块的指令 + 前驱）在崩溃文件上看到：

   ```
   block do_exit_3  preds=[if_then_4, if_then_7, if_then_10, do_test_2]
       Phi data_3 <- [Incoming[... source=data_1], ..., Incoming[... source=data_2]]
   block if_merge_14 preds=[do_exit_3, if_then_13]
       Assign dataCopy_0 <- data_3
       Assign data_3 <- dataCopy_0          ← ← ← 和上面的 Phi 同名同版本
   ```

   `data_3` 有**两个**定义：合流点的 `Phi` 和这条 `Assign`。
3. **读源码**（`CWE121_..._fgets_31.c`，Juliet "Flow Variant 31"）：

   ```c
   {
       int dataCopy = data;
       int data = dataCopy;      // ← 这是【声明】，不是赋值！
       {
           int i;
           int buffer[10] = { 0 };
           if (data >= 0) { buffer[data] = 1; ... }
       }
   }
   ```

   `int data = dataCopy;` 在内层作用域**遮蔽（shadow）**外层的 `data`。

### 6.3 根因

声明走的是 `DeclarationTranslator.translateSimpleDecl` 的
`ctx.currentVersion(name, varType)`（本地变量）/ `ctx.currentVersion(name, fpType)`
（funcptr 原始签名兜底）。**`currentVersion` 的语义是「读当前可见的定义」**，
用在声明上是错的：

- **R607 之前**：`currentVersion` 取函数级 `versions` map ⇒ 遮蔽声明拿到外层
  `data` 的版本号 ⇒ 同样有「两个定义同版本」的隐患，
  但 `findSingleDef` 按块序返回**第一个**命中 ⇒ 先命中的是常量定义
  （`data_2 = 7`）⇒ 链有出口 ⇒ **良性**。
- **R607 之后（F2 落地）**：`currentVersion` 改为优先返回**当前块可见的 def**，
  合流点的 `Phi` 目标就占了这个版本号；而 `findSingleDef` **不匹配 `Phi`**
  ⇒ 链上只剩一条 `Assign data_3 <- dataCopy_0`，而它读 `dataCopy_0`，
  `dataCopy_0` 又读 `data_3` ⇒ **纯二环，链上没有出口** ⇒ 无限递归。

⇒ 一句话：**同一个「重名」，改前有出口，改后没出口。**
IR 改版让「良性重复」升级成了「致命环」。

> **方法论（可推广）**：判断「IR 改版后某处重复定义是否危险」，
> 不能只看「改前有没有报错」——要问「**新形态下这条链还有没有出口**」。
> 凡是按 (name, version) 匹配定义的消费点，
> **IR 改版后必须重新审计一遍匹配集合**。

### 6.4 修法（生产者 + 消费者两侧都改）

**生产者（TAC）**：新增 `TacBuilderContext.declareVariable(name, type)` ——
**声明一律铸造新 SSA 版本**，不再复用可见版本。

```java
public TacOperand.TacVar declareVariable(String name, TacType type) {
    Scope s = scopes.peek();
    if (s != null) {
        TacOperand.TacVar visible = currentDefs.get(name);
        if (visible != null) s.shadowedBindings.putIfAbsent(name, visible);
    }
    return freshVersion(name, type);
}
```

`Scope` 新增 `shadowedBindings`：记录本作用域**遮蔽**了哪些名字、以及遮蔽前
的外层绑定。`exitScope()` 只恢复**被遮蔽**的名字：

```java
for (var e : closed.shadowedBindings.entrySet()) {
    currentDefs.put(e.getKey(), e.getValue());
}
```

只恢复被遮蔽的名字是必须的：作用域里**没有**遮蔽的普通赋值
（`x = 3;`）必须保留作用域结束时的定义，不能被回滚。

**消费者（DFA，防御纵深）**：

- `OutOfBoundsChecker.resolveIndexConst`：加 `visited` 集，
  环 ⇒ 退化成「值未知」而不是爆栈（与仓里 `defChainReachesCall` 已有的
  `visited + MAX_DEF_CHAIN_DEPTH` 同一套形状）。
- `Cwe190IntegerOverflowChecker.isConstTransitive`：同样是无守卫的
  定义链递归，一并加上 `visited`。

⇒ **根因在生产者修，守卫在消费者补**：即使将来 IR 变化、手写 TAC、
或磁盘上缓存着旧版 TAC 产生的重复定义，checker 也只会「少报一个」，
不会「整个语料跑不完」。

### 6.5 新增的不变量

> **每一个「会被 def-chain walker 匹配」的 `(name, version)`，
> 在一个函数里有且只有一个定义。**

这条不变量由 `R607ShadowingDeclTest`（TAC 侧，6 条）和
`R607DefChainCycleTest`（DFA 侧，3 条）双向钉住：

- TAC 侧断言「遮蔽声明有自己的版本」「作用域结束后外层变量重新可见」
  「合流 Phi 与遮蔽声明不撞版本」「普通赋值照常推进版本」，
  以及**逐条扫描全函数的定义点**、断言没有重复定义。
- DFA 侧断言「人工制造一个成环的定义链时 checker 不抛异常」
  （把 `i_0 = 5` 改写成 `i_0 = j_0`，人为造出 `i_0 -> j_0 -> i_0`）。

#### 6.5.0 在**真实语料**上全量验证这条不变量

6 条单测只能覆盖手写的形状。⇒ 写了一个探针，对语料目录里**每个文件**
建 TAC、逐函数统计「每个 (name, version) 被几条指令定义」，
把违例全部列出来。

第一轮结果（Juliet CWE-121 s01，**864 个文件**）：

```
files=864  badFiles=15  badDefs=31
  ..._fgets_12.c :: [_bad:i_0x2, goodB2G:i_0x2, goodG2B:i_0x2]
  ...
```

⇒ **还有重复定义**！逐个追下去，发现来源是 `LoopPhi`：

```
i_0 = loop_phi@for_test_13(i_0@if_then_10, i_0@for_step_15)
```

`LoopPhi` 的 **target 和它自己的 incoming 是同一个变量** ⇒ 它定义
`i_0`，而 `i_0` 又是它的 incoming ⇒ **自引用**。这正是 F3 那个
「LoopPhi 是空操作」的缺陷（§5）的另一面：它不只是「没有信息」，
它还**违反 SSA 唯一性**。

**为什么它今天不会炸**：全仓 grep 确认，**没有任何 def-chain walker
把 `LoopPhi` 当作「定义」并顺着它的 incoming 走**：

| 位置 | 对 LoopPhi 的处理 | 会不会成环 |
|---|---|---|
| `SparseDataFlowAnalysis.producedAt/operandsOf` | 当作**传播的边**（读 incoming），不是「变量→定义」的查找 | 否 |
| `DataFlowEngine.defOf` / `SummaryComputer.defOf` / `TaintSummaryComputer.defOf` / `TaintCrossFunctionAnalyzer.defOf` | 「指令→它定义了哪个变量」的方向 | 否 |
| `UninitializedReadChecker.findDefinition` | **匹配** LoopPhi 的 target，但字段敏感遍历里 LoopPhi 落到 `else` 分支**直接返回**（不递归进 incoming），而且那条遍历**自带 visited 守卫** | 否 |
| `OutOfBoundsChecker.findSingleDef` / `findSingleDefForVarOOB` / `SafeVarAnalysis.findSingleDef` | **不匹配** LoopPhi | 否 |

⇒ 探针把两类重复分开统计后，**walker 可见的重复 = 0**：

```
files=864   WALKER-VISIBLE hits = 0
（31 处重复全部是 loopphi-only）
```

扩到 CWE-121 **整棵目录**（**7889 个文件**）：

```
files=7889  badFiles=135  badDefs=237
walker-visible hits: 0
```

⇒ **237 处重复定义，walker 可见的 0 处**。也就是说：F7 修完之后，
真实语料里**再没有任何一处会让 def-chain walker 成环的重复定义**。

**这一条留给 F3 完整版**（§5.3 已说明为什么本轮不做）：要让 LoopPhi
既不违反 SSA 唯一性、又说实话，必须做**迭代式 SSA 构造**——
线性翻译原理上表达不了循环携带值，而项目自己的 R62 for-loop
改造曾因回归被回退过。

> **但要注意一个后果**：LoopPhi 是**自引用**的
> （`i_0 <- i_0`）。今天安全，**只因为没有任何 walker 顺着它走**。
> 将来只要有人把 LoopPhi 加进某个 `findSingleDef` 的匹配集合，
> 它就会立刻变成一个**一步即到**的环。
> ⇒ §6.4 加的 visited 守卫就是为这一刻准备的保险丝：
> **环 ⇒ 退化成「值未知」，而不是爆栈。**

#### 6.5.1 一个必须验证的边界：分支里的遮蔽会不会泄漏出去

`exitScope()` 恢复外层绑定之后，**分支块的「出口定义」快照**里装的
是恢复前的值还是恢复后的值？两种都自洽，但只有一种是对的：

- 若快照取在**恢复前** ⇒ then 分支的出口是 `x_1`（被遮蔽的），
  else 分支是 `x_0` ⇒ 合流点分歧 ⇒ **生成一个 `Phi(x_1, x_0)`**
  ⇒ **被遮蔽的值流出了它的作用域** ⇒ 错。
- 若快照取在**恢复后** ⇒ 两边都是 `x_0` ⇒ 合流无分歧 ⇒ 无 Phi ⇒ 对。

实测（探针 dump `if (c) { int x = 2; use(x); } else { use(x); } use(x);`）：

```
block if_then_1  preds=[entry]
    Assign x_1 <- 2
    Call use_0(x_1)            ← 分支内读到被遮蔽的 x_1 ✓
block if_else_2  preds=[entry]
    Call use_0(x_0)            ← else 分支读到外层 x_0 ✓
block if_merge_3  preds=[if_then_1, if_else_2]
    Phi call_2 <- [...]        ← 合流只 Phi 了 call 的返回值，没有 Phi x ✓
    Call use_0(x_0)            ← 合流之后读到外层 x_0 ✓
```

⇒ 快照取在**恢复后**（合流块是在分支作用域关闭之后才创建的），
语义正确。这条边界由 `shadowingInsideABranchDoesNotLeakIntoTheMerge` 钉住。

### 6.6 验证

| 项 | 修前 | 修后 |
|---|---|---|
| TAC 全量 | 284 / 0 | **290 / 0**（+6 新测试） |
| Juliet CWE-121 目录逐文件扫（7889 个文件） | **3 个 `StackOverflowError`** | **0** |
| 同一次扫描里剩下的 5 次异常 | — | 全是 `main.cpp` / `main_linux.cpp` 的 `IllegalStateException`（Juliet 的 harness 主程序，不是测试用例） |

---

## 7. 顺带发现并修复的**流程**缺陷：项目从来没有语料门禁

### 7.1 事实

`fathom-dfa/src/test/.../juliet/` 下有 **~50 个** Juliet 语料 runner
（`JulietTestRunnerCwe190`、`JulietTestRunnerCwe121` …），每个都打印
TP / FP / FN / TN / Precision / Recall。

但 surefire 的默认 includes 是 `**/Test*.java`、`**/*Test.java`、
`**/*Tests.java`、`**/*TestCase.java` —— **`JulietTestRunnerCwe190` 一个都不匹配**。

⇒ `mvn test` **从来没有执行过它们**。语料指标之所以还存在，是因为
`R449Cwe190FpscandumpTest` 和 `R450Z3QueryCacheTest` 这两个诊断测试
**顺带**扫了语料并打印了 CWE-190 / CWE-191 的块。

### 7.2 修法

在 `fathom-dfa/pom.xml` 加 `juliet` profile，把
`**/JulietTestRunner*.java` 加进 includes：

```powershell
mvn -o -f pom.xml -pl fathom-dfa test -Pjuliet
```

做成 profile 而不是默认，是因为整轮扫描要几个小时
（2026-08-14 那次实测：CWE-78 约 27 分钟，CWE-190 约 15 分钟，CWE-121 约 6 分钟），
默认构建必须保持快。

### 7.3 指标提取脚本

`.omo/scan/juliet_metrics.py` —— 从 surefire XML 里抽出逐 CWE 的
files / TP / FP / FN / TN / P / R。

---

## 8. 验证

### 8.1 单元测试

| 测试类 | 数量 | 覆盖 |
|---|---|---|
| `R607FieldOrdinalTest` | 7 | 字段序号、真实类型、sizeof、`->` 解引用、typedef 布局、自引用不死循环 |
| `R607MergePhiTest` | 6 | if/else 合流 phi、嵌套三路、三元、循环携带值无回归 |
| `R607AddressOfTest` | 7 | AddressOf 形状、字段/数组路径、`&*p` 折叠、旧字符串形状仍可读、非地址不被误认 |
| `R607ScopeLeakTest` | 6 | 字段/typedef 不进全局表、真全局保留、同名局部不受影响、static 数据成员仍是全局 |
| `R607ShadowingDeclTest` | 6 | 遮蔽声明铸造新版本、作用域结束外层变量重新可见、**分支内遮蔽不泄漏到合流点**、合流 Phi 与遮蔽声明不撞版本、**全函数无重复 (name, version) 定义** |
| `R607AddressOfResolverTest`（DFA 侧） | 9 | 解析器四类输入、合流/回退路径、端到端污点契约（R126）、名字不被截断 |
| `R607DefChainCycleTest`（DFA 侧） | 3 | 人为造出成环定义链时 checker 不爆栈、Juliet Flow-31 形状跑通、生产者不再产出重复定义 |

`fathom-tac`：**290 tests / 0 failures**（基线 258，本轮新增 32）。
`fathom-dfa`：**1200 tests / 0 failures / 5 skipped**（基线 1188，本轮新增 12）。

DFA 全量套件跑了四轮：F1+F2 之后（1188 绿）、F4 之后（1197 绿）、
F6+F3-lite 之后（1197 绿）、**F7 崩溃修复之后（1200 绿）**。
⇒ 崩溃修复**没有引入任何回归**。

> **负对照（证明测试真的咬得住）**：`R607DefChainCycleTest` 里那条
> 「人为造环」的用例，在把 `OutOfBoundsChecker.resolveIndexConst` 的
> visited 守卫临时关掉后**必须变红** —— 实测确实变红，报
> `Unexpected exception thrown: java.lang.StackOverflowError`。
> 守卫开 ⇒ 绿，守卫关 ⇒ 红 ⇒ 这条测试不是「永远绿」的摆设。

### 8.2 真实语料（Juliet v1.3，本机 `D:\work\tools\testcase\...`）

#### 8.2.1 F4 的 A/B：**表示换了，分析结果不变**

同一套 `fathom-dfa`（**完全不动**），只切换 TAC 的地址表示形态，扫同一批真实语料。

| CWE | 形态 | TP | FP | FN | TN | Precision | Recall |
|---|---|---:|---:|---:|---:|---:|---:|
| CWE190_Integer_Overflow | legacy `"&data"` | 5399 | 3003 | 397 | 2793 | 70.7% | 93.2% |
| CWE190_Integer_Overflow | **new `AddressOf`** | 5399 | 3003 | 397 | 2793 | **70.7%** | **93.2%** |
| CWE191_Integer_Underflow | legacy `"&data"` | 4072 | 1340 | 254 | 2986 | 81.6% | 94.1% |
| CWE191_Integer_Underflow | **new `AddressOf`** | 4072 | 1340 | 254 | 2986 | **81.6%** | **94.1%** |

**逐项完全相同**。即：F4 是**表示层的等价改写**——前端保真度提高了
（`&s.f` / `&arr[3]` 不再退化成 `&?`、名字不再被截断），
但**下游分析结论一个都没变**。这正是想要的性质：
改进 IR 而不动既有分析语义。

> **A/B 方法论上的两个坑（都踩了）**：
> 1. `mvn install` 会跑 test 阶段，而 legacy 形态下 TAC 自己的
>    `R607AddressOfTest` 会失败 ⇒ **install 中止 ⇒ 本地仓库里还是新 jar**
>    ⇒ 两侧跑的是同一份代码，DELTA 全 0。
>    修法：用 `-Dmaven.test.skip=true`（这个 pom 把 `<skipTests>false</skipTests>`
>    **写死**在 surefire 插件配置里，**覆盖**了 `-DskipTests` 属性），
>    并且**断言 jar 的 mtime 真的前移了**才允许测量。
> 2. `shutil.copy2` **保留原 mtime** ⇒ Maven 增量编译跳过了改回的文件
>    ⇒ 编译产物仍是旧形态。修法：`shutil.copy` + `os.utime(path, None)`。
>
> ⇒ 一般化：**A/B 夹具必须自证「两侧跑的不是同一份产物」**——
> 光看「两次跑完了」是不够的。

#### 8.2.2 改动后的绝对指标（语料 runner 口径，按文件）

本轮把 `juliet` profile 真正跑起来后，**语料 runner 第一次产出了
可复现的指标**（此前这些 runner 从未被 `mvn test` 执行过）：

| Runner | 文件数 | TP | FP | FN | TN | Precision | Recall | Errors |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `JulietTestRunnerCwe190` | 6444 | 5399 | 3021 | 397 | 2775 | 70.5% | 93.2% | **0** |
| `JulietTestRunnerCwe121` | 7871 | 2196 | 1427 | 4510 | 5279 | 55.7% | 32.7% | **0** |
| `JulietTestRunnerCwe122` | 9630 | 2167 | 1004 | 4371 | 5534 | 58.9% | 33.1% | **0** |
| `JulietTestRunnerCwe122S01` | 918 | 283 | 124 | 178 | 337 | 67.2% | 61.4% | **0** |
| `JulietTestRunnerCwe114` | 936 | 590 | 0 | 214 | 804 | 86.7% | 73.4% | 0 |
| `JulietTestRunner`（CWE476 等） | 530 | 432 | 432 | 0 | 0 | 50.0% | 100.0% | 0 |

> **口径说明（重要，别误读）**：
> 1. 这里的数字来自**语料 runner**（按文件计），与 §8.2.2 早期版本里
>    `R449Cwe190FpscandumpTest` / `R450Z3QueryCacheTest` 的**按函数计**
>    口径**不同**，两组数字不可直接比较。
> 2. **本轮之前，本项目唯一可追溯的语料基线**是
>    `fathom-dfa/docs/opt-log/baseline.md`（**2026-07-13** 采集的
>    "run 0"）。它的表头最后一列叫 `Errors`，实测那其实是
>    **2 × 用例数**（每个用例两条期望），不是错误数；
>    **TP/FP/FN/TN/P/R 六列与今天同口径**。对比：

    | Runner | 2026-07-13 基线 (P / R) | 2026-11-16 本轮后 (P / R) | 用例数 07-13 → 11-16 |
    |---|---|---|---|
    | Cwe190 | 55.0% / 11.0% | **70.5% / 93.2%** | 5148 → 5796 |
    | Cwe121 | 52.5% / 5.4% | **55.7% / 32.7%** | 6059 → 6706 |
    | Cwe122 | 52.6% / 5.6% | **58.9% / 33.1%** | 3899 → 6538 |
    | 全体 | 56.16% / 12.97% | — | — |

    ⇒ **这个提升跨了 2026-07-13 至今的所有轮次（R1xx…R606 + R607），
    不能归因到 R607**；而且**分母（用例数）也变了**，
    说明 runner 的用例选取或语料目录在这期间调整过。
    ⇒ 所以这里**只陈述「当前状态 vs 文档化基线」**，
    不宣称「R607 带来了这些提升」。

    R607 **自己**能归因的只有两件，都在上文：
    §8.2.1 的**受控 A/B**（表示层改写 ⇒ 逐项完全相同）与
    §6 的**崩溃修复**（三个 runner 的 `Errors: 1` → `0`）。

> **关于文档里原先引用的「4263/1902/1533/3894（P 70.4% / R 73.6%）」**：
> 那个数字来自 2026-08-14 的一次全量套件运行，
> **原始 surefire XML 已被本轮运行覆盖，全仓 grep 不到任何可追溯来源**
> ⇒ 它**不作为基线使用**，本节已删除该引用。

#### 8.2.3 F7 的语料证据

| Runner | 修前 | 修后 |
|---|---|---|
| `JulietTestRunnerCwe121` | `Errors: 1` — `StackOverflowError`（6.1 s 就崩） | `Errors: 0`（612.1 s 跑完） |
| `JulietTestRunnerCwe122` | `Errors: 1` — `StackOverflowError`（21.2 s 就崩） | `Errors: 0`（785.1 s 跑完） |
| `JulietTestRunnerCwe122S01` | `Errors: 1` — `StackOverflowError`（7.7 s 就崩） | `Errors: 0`（98.4 s 跑完） |
| `JulietTestRunnerCwe190` | — | `Errors: 0`（805.4 s 跑完） |

另外，**逐文件**跑 CWE-121 整棵目录（**7889 个文件**）的探针：

```
修前：3 个文件 StackOverflowError
修后：0
（剩下的 5 次异常全是 main.cpp / main_linux.cpp 的 IllegalStateException
  —— 那是 Juliet 的 harness 主程序，不是测试用例）
```

#### 8.2.4 「一个 (name, version) 只有一个定义」在真实语料上的全量验证

探针对语料目录里**每个文件**建 TAC、逐函数统计每个 `(name, version)`
被几条指令定义。跨 6 个 CWE 目录：

| 目录 | 文件数 | 重复定义 | **walker 可见的重复** |
|---|---:|---:|---:|
| CWE121_Stack_Based_Buffer_Overflow | 7889 | 237 | **0** |
| CWE190_Integer_Overflow | 6458 | 0 | **0** |
| CWE191_Integer_Underflow | 4732 | 0 | **0** |
| CWE78_OS_Command_Injection | 7813 | 0 | **0** |
| CWE416_Use_After_Free | 522 | 45 | **0** |
| CWE476_NULL_Pointer_Dereference | 532 | 0 | **0** |
| **合计** | **≈27946** | 282 | **0** |

所有重复都来自 `LoopPhi`（详见 §6.5.0），**没有一个会让 def-chain walker 成环**。

---

## 9. 未完成项 / 下一轮入口

1. **F3 完整版**：迭代式 SSA，让 LoopPhi 的 incoming 说实话。
   前置条件：语料 A/B 门禁（§7 已就位）。
2. **字段级污点**：`AddressOf("s", ".f")` 已经把「字段」和「结构体」区分开了，
   `ExtractValue` 的真实序号也在了，字段级污点传播的**数据前提**已具备。
3. **取地址的内存模型**：`&x` 现在是**一等值**而不是字符串，
   下一步可以把它接到 points-to 上（`R460-7` 已有基础），
   支持 `p = &x; *p = v;` 这类「写穿指针」。
4. **`MemberLoad` / `MemberStore`**：IR 里已有定义，但全仓没有任何 translator 构造它们。
   F1 之后序号方案已经够用，是否启用它们是独立决策。
5. **语料 A/B 基线**：用 `-Pjuliet` 跑一轮，存下逐 CWE 指标作为下次比较的锚点。
   —— **本轮已做**：§8.2.2 给出四个 runner 的当前指标，
   且已确认 `opt-log/baseline.md`（2026-07-13）是**同口径**的可追溯基线
   （TP/FP/FN/TN/P/R 六列）。下一轮起可直接拿它做同口径对比。
6. **审计所有按 (name, version) 匹配定义的消费点**：F7 的教训是
   ——**IR 改版会让「早已存在的重复定义」从良性变致命**。
   本轮已知需要复查的：`findSingleDef` / `findSingleDefForVarOOB` /
   `SafeVarAnalysis.findSingleDef` 三个「按 name+version 找定义」的实现
   （它们的匹配集合互不相同：`findSingleDef` **不认 `Phi`**，
   `findSingleDefForVarOOB` 认 `Call`/`Cast`）。⇒ 建议把它们合并成
   **一个**带「哪些指令算定义」开关的实现，避免三处集合漂移。
7. **把 `LoopPhi` 的自引用清掉**（F3 的最后一公里）：§8.2.4 显示
   语料里仍有 282 处 `LoopPhi` 自引用（target == carried var）。
   今天安全**只因为**没有任何 walker 顺着它走；
   要么让它铸造新版本，要么在 F3 完整版里让它说实话。

---

## 10. 涉及文件

```
fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/
  ir/TacOperand.java                  + AddressOf 值对象、TacConst 渲染
  ir/TacAddresses.java                (新) 唯一的地址识别点
  ir/TypeMapper.java                  + AST 布局采集、字段序号、共享映射
  translate/TacBuilderContext.java    + 块级 def 状态、seedBlockDefs、共享 TypeMapper、
                                            declareVariable（声明必铸新版本）、
                                            Scope.shadowedBindings + exitScope 恢复
  translate/ExpressionTranslator.java + 真实字段序号、-> 解引用、AddressOf 降级
  translate/DeclarationTranslator.java+ typedef 不建变量、类成员不泄漏成全局、
                                            声明走 declareVariable
  translate/DeclSpecTranslator.java   + 共享 TypeMapper、优先 harvested 布局
fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/
  analyze/AddressOfResolver.java      (新) 生产者链解析
  analyze/TaintChecker.java           + 委派解析器、LoopPhi 分支
  analyze/ConstantPropagation.java    + 用 TacAddresses 取代字符串解析
  analyze/CrossFunctionConstantPropagation.java  同上
  analyze/SparseDataFlowAnalysis.java + LoopPhi 分支
  analyze/dataflow/DataFlowEngine.java / SummaryComputer.java /
                 TaintSummaryComputer.java / TaintCrossFunctionAnalyzer.java  + LoopPhi 分支
  analyze/dataflow/R460ConstOverflowTransfer.java  + 用 TacAddresses 取代字符串解析
  checkers/IntegerOverflowChecker.java + 用 TacAddresses 取代字符串解析（修掉下划线截断）
  checkers/ReturnStackAddressChecker.java          + 用 TacAddresses 取代字符串解析
  checkers/UninitializedReadChecker.java           + Phi/LoopPhi 初始化证据、-> 形状适配
  checkers/Cwe476NullPointerDereferenceChecker.java+ -> 形状适配
  checkers/OutOfBoundsChecker.java                  + resolveIndexConst 环守卫（visited）
  checkers/Cwe190IntegerOverflowChecker.java        + isConstTransitive 环守卫（visited）
fathom-dfa/pom.xml                    + juliet profile（语料门禁）
.omo/scan/juliet_metrics.py           (新) 逐 CWE 指标提取
```

探针（临时目录 `%TEMP%\fathom-tac-eval\`，不进仓库）：

```
Eval15.java   dump TAC（块 + 前驱 + Assign/Phi/Load/GEP/BinOp）
Eval16.java   同上 + Call 实参（看「谁读了哪个版本」）
Eval17.java   全语料扫描：统计每个 (name, version) 的定义数，区分
               「walker 可见的重复」与「LoopPhi 例外」
Eval18.java   打印某个 (name, version) 的全部定义点及其指令类型
```

新增测试：

```
fathom-tac/src/test/java/io/github/maijunsec/fathom/tac/translate/R607ShadowingDeclTest.java   (新, 5)
fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R607DefChainCycleTest.java    (新, 3)
```
