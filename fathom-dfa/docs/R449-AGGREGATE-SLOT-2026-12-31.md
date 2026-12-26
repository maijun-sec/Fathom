# R449：**聚合体的槽位不是聚合体的内容** —— 槽位从第一条指令就存在，内容要等有人写

## 1. 观察：CWE-457 的 struct / class 家族**整族沉默**

### 1.1 症状（语料形状，CWE-457 `struct_01`）

```c
/* 坏侧 */
void ..._struct_01_bad(void) {
    twoIntsStruct data;          /* ← 槽位：函数一开始就存在 */
    ;                             /*   什么也没写 */
    printIntLine(data.intOne);   /* ← 读的是没有初始化的内容 */
    printIntLine(data.intTwo);
}

/* 好侧 */
static void goodG2B(void) {
    twoIntsStruct data;
    data.intOne = 1;             /* ← 内容在这里才被定义 */
    data.intTwo = 2;
    printIntLine(data.intOne);
    printIntLine(data.intTwo);
}
```

### 1.2 语料的 TAC（实测，`tmp/r447/probe_worktree.py TacDump`）

```tac
/* 坏侧 */
data_0 = alloca struct twoIntsStruct{int intOne, int intTwo}, data
field_0 = extractvalue data_0, 0
field_1 = extractvalue data_0, 1

/* 好侧 */
data_0 = alloca struct twoIntsStruct{int intOne, int intTwo}, data
data_1 = insertvalue data_0, 1, 0
data_2 = insertvalue data_1, 2, 1
field_0 = extractvalue data_2, 0
field_1 = extractvalue data_2, 1
```

⇒ 坏侧**没有 `insertvalue`** ⇒ 内容从来没被写过。
⇒ 好侧的链是 `data_2 → data_1 → data_0`，**三个 SSA 版本**。

### 1.3 ★ 为什么整族沉默：`Alloca` 被当成了「初始化」的证据

旧规则把 `alloca` 放进**初始化证据表**（R614）：「栈槽存在 ⇒ 变量已初始化」。
这对**标量**成立（`int x;` 的内容确实是没有意义的垃圾，但 C 里对标量读未初始化
本身就是缺陷，槽位与内容合而为一），对**聚合体**不成立：

> 槽位（storage）从第一条指令就存在；
> 内容（contents）要等有人**写过**字段或整体赋值过。

旧规则把这两件事**当成一件** ⇒ `alloca struct ...` 直接给出「已初始化」
⇒ `extractvalue` 的读从不被质疑 ⇒ **整个 struct / class 家族沉默**。

### 1.4 ★ 第二个、藏得更深的原因：**基名键让 SSA 版本不可分**

`findVarRoot` 用 `defByName` 查定义，而那张表的键是**基名**
（`TacVar.name()`），**不是版本化名**（`TacVar.toString()`）：

```java
// 旧代码
while (v != null && !visited.contains(v.name())) {
    visited.add(v.name());
    TacInstruction def = index.defByName.get(v.name());
    ...
}
```

好侧的链是 `data_2 = insertvalue data_1 = insertvalue data_0`，
**三个版本的基名都是 `data`** ⇒ `visited` 里第一轮就塞满了 `data`
⇒ 走链走到 `data_1` 时认为「已经来过」⇒ 停在半路。

⇒ **字段检查其实是死代码**：它从来没有在一条真实的 `insertvalue` 链上生效过。
⇒ 这才是 struct / class 家族沉默的**直接**原因；
`Alloca` 那个原因是**第二层**（即便字段检查活着，槽位也会把整件事挡掉）。

### 1.5 规模：CWE-457 的 948 个桶里，**439 个仍沉默**

（`tmp/r449/silent_buckets.py`，逐桶对照 R448 的普查文件）

| 簇 | 桶数 | 本轮是否处理 |
|---|---|---|
| `struct` | 21 | ✅ 本轮 |
| `twointsclass` | 21 | ✅ 本轮 |
| `*_array_declare_no_init` / `*_array_malloc_no_init` / `*_array_*_partial_init` / `*_array_alloca_partial_init` / `new_*_partial_init` | 396 | ❌ **留账给 R450**（需要「指向物存储」这一套新机制，误报风险大） |
| 其余 | 1 | ❌ 别的形状 |

⇒ 本轮只做 **42 个桶**（struct / class），数组簇留账。
**选择理由**：数组簇要回答的是「**指针背后的存储**有没有被写过」，
那需要「写穿调用族」（`memset` / `memcpy` / `strcpy`…）一起建模，
一次做两件事容易制造误报 ⇒ 一个机制一轮。

⇒ **本轮之后**：CWE-457 的沉默桶 **439 → 400**；
`struct` 只剩 `struct_12` / `struct_63`，`twointsclass` 只剩
`twointsclass_12` / `twointsclass_63`（别的形状）。

## 2. 机制

### 2.1 两张定义表，一个都不能少

| 表 | 键 | 谁用 | 为什么 |
|---|---|---|---|
| `defByName` | **基名** | 初始化证据链（R614 的规则） | R614 的匹配本来就是「按名字」的，链通常停在一个 SSA 版本里 |
| `defByVersion`（**新**） | **版本化名**（`toString()`） | 字段链（R449 的规则） | 字段链要穿 `insertvalue` 的 SSA 版本链 |

**两张表并存**：把它们合成一张会同时坏掉两条规则。

### 2.2 `findVarRoot` 改成走版本链

```java
while (v != null && !visited.contains(v.toString())) {
    visited.add(v.toString());
    TacInstruction def = index.defByVersion.get(v.toString());
    ...
    } else if (def instanceof TacInstruction.InsertValue iv
            && iv.aggregate() instanceof TacOperand.TacVar agg) {
        v = agg;              // 跟着被改的那个聚合体走
    }
}
```

`InsertValue` 分支本来就有（跟着 aggregate 走，不是跟着被插入的值走），
只是**从来没走到过** —— 因为基名链在第一轮就断了。

### 2.3 ★ 新判据：**这是不是一个「聚合体槽位」？**

```java
private static boolean isAggregateSlot(FnIndex index, TacFunction fn,
                                       TacOperand.TacVar v) {
    // 静态存储期 ⇒ 程序启动前零初始化 ⇒ 内容有定义，问题不成立
    if (fn != null
            && fn.localStorage().get(v.name())
                    == TacFunction.StorageDuration.STATIC) {
        return false;
    }
    TacInstruction def = index.defByVersion.get(v.toString());
    if (!(def instanceof TacInstruction.Alloca a)) return false;
    if (a.staticLocal()) return false;
    TacType t = a.target().type();
    return t instanceof TacType.Struct || t instanceof TacType.Union;
}
```

三个条件，缺一不可：

1. **存储期不是 STATIC**（静态的槽位是零初始化的）；
2. **定义是 `Alloca`**（一个真的局部槽位）；
3. **类型是 struct / union**（聚合体才有「槽位 ≠ 内容」这回事）。

### 2.4 ★ Pattern 4（`ExtractValue`）的新分支

```java
TacOperand.TacVar aggRoot = findVarRoot(index, av);
if (aggRoot != null && isAggregateSlot(index, s.functionState().function(), aggRoot)) {
    if (!index.wholeAssigned.contains(aggRoot.name())
            && !isStructFieldInitializedInFunction(index, av, ev.indices())) {
        s.annotate(uninitKind);
    }
    return;                       // 槽位的问题已经回答完了
}
```

**内容有定义的两种方式**：

| 方式 | 事实 | 判据 |
|---|---|---|
| **写过字段** | `data_1 = insertvalue data_0, 1, 0` | `isStructFieldInitializedInFunction`（R88D-3 的字段检查，**这轮才第一次真的生效**） |
| **整体赋值** | `struct S s = other;` | `FnIndex.wholeAssigned`（**新表**，R449） |

### 2.5 ★ 前端的一处真缺口：`static` 的存储期丢了

守卫用例 `c457-r449-static-slot`（`static struct TwoInts data;`）一开始是**红的**：
新侧报了 1 条。查下去是**前端**的问题：

```java
// 旧代码
public boolean isStatic(IASTDeclSpecifier spec) {
    if (spec instanceof IASTSimpleDeclSpecifier s) {
        return s.getStorageClass() == IASTDeclSpecifier.sc_static;
    }
    return false;
}
```

CDT 只在**简单**声明说明符（`static int x;` 那种一个节点同时带类型和存储类）
上暴露存储类。**具名类型**（`static struct S s;`）走的是 **elaborated type
specifier**，那个节点**根本没有存储类字段** ⇒ API 对**每一个** static
聚合体都回答「不是 static」⇒ IR 里给静态聚合体发布的存储期是
**`AUTOMATIC`**（错的）。

⇒ 修法（前端，`fathom-tac`）：先问基接口 `spec.getStorageClass()`，
再从**具名类型**的 `getRawSignature()` 读**首词**：

```java
String trimmed = spec.getRawSignature().trim();
if (!trimmed.startsWith("static")) return false;
return trimmed.length() == 6
        || !Character.isJavaIdentifierPart(trimmed.charAt(6));
```

**只认首词** ⇒ 一个名字以 `static` 开头的类型不会被误判成静态声明。

⇒ 同一份事实同时喂两个地方（`fathom-tac/DeclarationTranslator.java`）：

```java
boolean staticLocal = declSpecs.isStatic(spec);
ctx.noteLocalStorage(name, staticLocal);
...
ctx.emit(new TacInstruction.Alloca(v0, varType, name, 0, staticLocal));
```

以前这两处各调一次 `isStatic`，现在**一次求值、一处使用** ⇒
存储期表和 `Alloca.staticLocal` 不会互相矛盾。

### 2.6 ★ 第三种「内容有定义」的来源：**被调方透过引用形参的写回**

第一遍普查跑完，CWE-457 家族里冒出来 **4 个桶的新误报**：

```
== FP gained (4) ==
  struct_43          0 -> 1
  struct_62          0 -> 2
  twointsclass_43    0 -> 1
  twointsclass_62    0 -> 2
```

查下去是 **flow 43 / 62**（C++ 引用传递）：

```cpp
/* 好侧（flow 43） */
void goodG2BSource(twoIntsStruct &data) {
    data.intOne = 1;          /* ← 被调方写的 */
    data.intTwo = 2;
}
void goodG2B() {
    twoIntsStruct data;
    goodG2BSource(data);      /* ← 引用传参 */
    printIntLine(data.intOne);/* ← 读：内容其实有定义 */
}
```

⇒ 调用方的 TAC 与坏侧**逐字同形**（`data_0 = alloca` + `call_0 = f(data_0)`
+ `field_0 = extractvalue data_0, 0`），差别**只在被调方**。

⇒ 所以「内容有定义」有**第三个**来源：**被调方的写回**。

框架层已经有这块地砖（R447 建的）：`analyze/ReferenceWrites` 答
「被调方是否透过第 i 个引用形参写」。本轮把它**加细到字段**：

| 新方法 | 答什么 |
|---|---|
| `fieldsWrittenThrough(fn, i)` | 被调方透过第 i 个引用形参写了**哪些字段**（ordinal 集合） |
| `writesWholeThrough(fn, i)` | 被调方**整体**写了那个对象（⇒ 字段不可知） |

`fieldsWrittenThrough` 沿 `InsertValue` 的 aggregate 链回溯到形参本身：

```
data_1 = insertvalue data_0, 1, 0     ← aggregate = data_0（形参）⇒ 字段 0
data_2 = insertvalue data_1, 2, 1     ← aggregate = data_1 ⇒ 链 ⇒ data_0 ⇒ 字段 1
```

调用方把三种答案记进三张表（`FnIndex`）：

| 表 | 含义 |
|---|---|
| `refFieldsWritten` | 被调方写了哪些字段 |
| `refNotWritten` | 被调方**没**写（⇒ 内容保持原样 ⇒ 未定义） |
| `refContentUnknown` | 被调方**整体**写了，**或**被调方不在本程序里（⇒ 不知道） |

判定是 **must**：内容算「有定义」的条件是**每一个**拿到该对象的调用点都写了那个字段
—— 只要有一个调用点没写，它就仍可能未定义 ⇒ 报。

**「不知道 ⇒ 不报」**：被调方在**另一个翻译单元**（本程序里没有它）时，
引擎无法判断它是按值还是按引用 ⇒ 内容不可知 ⇒ **沉默**
（不制造误报；代价是漏报，记在 §4）。

> 实测：Juliet 的 runner 按**桶**跑，62a.cpp 与 62b.cpp 合成**一个程序**
> ⇒ 跨文件的被调方**在程序内** ⇒ flow 62 的坏侧真阳性**保住了**，
> 好侧也**不报** ⇒ 那 4 个桶的 6 行误报全部消失。


## 3. 用例与测量

### 3.1 用例（`R449MatrixCases.java`，9 条）

| 用例 | 形状 | 期望 |
|---|---|---|
| `c457-r449-aggregate-slot-report` | C：`struct TwoInts data;` + 读 `data.intOne`，**没写** | 1 |
| `c457-r449-aggregate-slot-quiet` | 同上，但**写了** `data.intOne = 1;` | 0 |
| `c457-r449-class-slot-report` | C++ 编译单元里的**真 class**（`class TwoInts { public: ... }`）+ 读成员，**没写** | 1 |
| `c457-r449-class-slot-quiet` | 同上，写过成员 | 0 |
| `c457-r449-reference-write-report` | C++ 引用传参：**被调方什么也没写** ⇒ 报，落在**调用方** | 1 |
| `c457-r449-reference-write-quiet` | 同一个调用方，被调方**写了字段** ⇒ 不报 | 0 |
| `c457-r449-whole-assignment`（守卫） | `struct TwoInts data = other;` 整体赋值 | 0 |
| `c457-r449-static-slot`（守卫） | `static struct TwoInts data;` 静态存储期 | 0 |
| `c457-r449-whole-reference-write`（守卫） | 被调方**整体**写了那个引用对象 ⇒ 字段不可知 ⇒ 沉默 | 0 |

**三个守卫各自钉住一条「内容有定义 / 不可知」的路径**：
整体赋值（`wholeAssigned`）、静态存储期（前端修复）、被调方整体写回（`refContentUnknown`）。

**引用那一格的两个半，调用方的函数体逐字相同**，差别只在**被调方** ——
这正是「内容由被调方决定」这件事的形状。

### 3.2 探针（旧侧必须红）

```
旧侧（R448）：3 FAIL（三个 report 半）+ 6 ok
新侧（R449）：9 ok
```

旧侧红的那三条正是本轮的新能力 ⇒ 新侧全绿**证明得了**新代码起了作用。

### 3.3 模块套件 A/B（`fathom-dfa`）

| 侧 | tests | successful | failed |
|---|---|---|---|
| 旧侧（R448 快照） | 3344 | 3333 | **5** |
| 新侧（R449 快照） | 3344 | 3338 | **0** |

旧侧的 5 条红**全是靶子**：3 条迷你用例（三个 report 半）
+ 2 条矩阵版（同样三个格子的矩阵断言）。

### 3.4 能力矩阵 A/B

```
cells: 1076   SAME 1073   CHANGED 3
  CHANGED c457-r449-aggregate-slot-report    old=0 new=1
  CHANGED c457-r449-class-slot-report        old=0 new=1
  CHANGED c457-r449-reference-write-report   old=0 new=1
```

**三个 CHANGED 都是靶子**，其余 1073 格逐位相同 ⇒ **没有回归**。

### 3.5 闸门

```
suite: tests=1686 failures=0 errors=0 skipped=0
  cases                    1652   （R448 后是 1643，+9）
  as-expected              1623   （R448 后是 1614，+9）
  known-gaps                 22
  known-false-positives      7
GATE PASSED: the suite is green and nothing moved
```

### 3.6 普查（14 个家族，两侧同一套 runner 与同一套非引擎类）

| 家族 | 桶 | TP 旧 | TP 新 | FP 旧 | FP 新 | ΔTP |
|---|---:|---:|---:|---:|---:|---:|
| CWE247_ALL | 18 | 18 | 18 | 0 | 0 | +0 |
| CWE256_ALL | 96 | 164 | 164 | 112 | 112 | +0 |
| CWE390_ALL | 90 | 90 | 90 | 18 | 18 | +0 |
| CWE400_ALL | 720 | 1230 | 1230 | 834 | 834 | +0 |
| CWE427_ALL | 480 | 780 | 780 | 530 | 530 | +0 |
| **CWE457_UNINIT** | 948 | 628 | **669** | 241 | **241** | **+41** |
| CWE459_ALL | 36 | 36 | 36 | 0 | 0 | +0 |
| CWE506_ALL | 158 | 158 | 158 | 0 | 0 | +0 |
| CWE534_ALL | 36 | 36 | 36 | 0 | 0 | +0 |
| CWE606_ALL | 480 | 820 | 820 | 560 | 560 | +0 |
| CWE675_ALL | 192 | 290 | 290 | 174 | 174 | +0 |
| CWE773_ALL | 144 | 226 | 226 | 103 | 103 | +0 |
| CWE775_ALL | 144 | 234 | 234 | 116 | 116 | +0 |
| FLOW17_ALL | 1603 | 1593 | 1593 | 403 | 403 | +0 |
| **合计** | 5145 | 6303 | **6344** | 3091 | **3091** | **+41** |

**只有 CWE-457 动**：TP **+41 行**（39 个桶：struct 19 + twointsclass 19 +
struct_pointer_12 1），**FP ±0**，其余 13 个家族**逐字节相同**。

**口径检查**：旧侧重跑与 R448 存下的文件**逐字节 IDENTICAL**（14/14）⇒
两侧数字可比。

**引擎层 vs runner 层**：这 39 个桶各 1 条引擎检测
（`struct_62` / `twointsclass_62` 各 2 条）⇒ runner 层 **41 行** TP。

### 3.7 前端那一半的影响面：可达面**论证** + 被碰到的那部分**测量**

前端改的是 `DeclSpecTranslator.isStatic`，而它**只有一个调用点**：
`DeclarationTranslator` 的**局部**声明处 ⇒ 一个文件能被这次改动碰到，
当且仅当它有

1. 一个**局部**（函数体内）的 `static` 声明，
2. 类型**不是内置类型**（内置类型走的是 SIMPLE 说明符，API 本来就答得对）。

⇒ 用 `tmp/r449/static_reach.py` 扫全语料（10 万文件）：
**201 个文件、6 个子家族**能被这次前端改动碰到 ——

| 子家族 | 文件数 | 家族 |
|---|---:|---|
| `delete_array_class_static` | 40 | CWE-590 |
| `delete_array_struct_static` | 40 | CWE-590 |
| `delete_class_static` | 40 | CWE-590 |
| `delete_struct_static` | 40 | CWE-590 |
| `free_struct_static` | 40 | CWE-590 |
| `return_local_class_member` | 1 | CWE-562 |

⇒ 其它家族**一个文件都碰不到** ⇒ 它们的 TAC **逐字节不变**
⇒ 引擎的结论必然不变 ⇒ **不必跑**（这是**论证**，不是测量，所以明写在这里）。

⇒ **被碰到的那些，两侧都跑了**（`tmp/r449/census_r449_static.py`，
把它们复制进私有树 `tmp/r449/static_reach/`，保持目录结构以便一个桶的文件仍在一起）：

```
family              buckets   TP old   TP new   FP old   FP new    delta
CWE590                  201      201      201      168      168       +0
```

⇒ **逐桶零差异** ⇒ 前端修复**在语料上不改变任何结论**。

★ 这是一个**诚实的结果**：前端那一处是真缺口（守卫用例一开始是红的），
但**语料里没有这个形状** ⇒ 它的收益是**将来的**，不是现在的。
⇒ 语料上的收益全部来自检查器那两处（槽位 vs 内容、跨过程写回）。

### 3.8 性能

**方法**：CWE-457 家族（`uninit` 注册表，整家族 stride=1），同一套 runner，
每侧一个 JVM，**交替**跑，旧侧 = R448 快照，新侧 = R449 快照。

**底噪**（旧侧对旧侧，新侧对新侧 —— 一个**证明为惰性**的对照）：

| 测量 | min | median | max | 跨度（max/min） | median/min |
|---|---|---|---|---|---|
| 旧侧对旧侧（第 1 遍） | 0.44 | 0.44 | 0.45 | **3.7 %** | 1.8 % |
| 旧侧对旧侧（第 2 遍） | 0.62 | 0.98 | 1.35 | **119.0 %** | 59.5 % |
| 新侧对新侧（第 2 遍） | 1.29 | 1.30 | 1.31 | **1.0 %** | 0.5 % |

⚠️ 第 2 遍的旧侧底噪 **119 %**：同一台机器、同一份代码、同一个 driver，
两次跑差了**三倍**（0.44 → 1.35 分钟）⇒ 是**主机负载**变的，不是引擎。
⇒ 这一遍的底噪说明：**在这台机器上，端到端的墙钟时间在这个量级上不可信**。

**两侧对比**：

| 测量 | min-to-min | median-to-median |
|---|---|---|
| A/B 第 1 遍 | −3.2 % | −7.4 % |
| A/B 第 2 遍 | **+2.0 %** | **+3.1 %** |

⇒ **两遍的符号相反**，且两个差值都在底噪的量级之内
（第 2 遍底噪 1.0 %～3.7 %，负载剧变时到 119 %）。

⇒ **结论：性能测不出差别。**（不打印「快了 X %」——
那个数字会随主机负载翻面。）

**结论条数**（端到端计时不可信时能信的那一半）：
两侧各 **948** 个桶，其中 **909 行逐字相同**，**39 行不同** ——
正是本轮新报的 39 个桶（§3.6）。

（另：早先在 stride=5 的短 driver 上测过一次，底噪 53.1 % ⇒
那个 driver 太短，弃用。）


## 4. 留账

- **数组 / 堆存储的初始化**（≈ 396 个桶）：需要「指针背后的存储有没有被写过」
  + 写穿调用族 ⇒ **R450**。
- `malloc` 家族的存储**仍未初始化**（旧账）：分配器返回的存储没有内容。
- 前端 `globalRefs()` 仍不把「取地址」算作「使用」（R448 的账）。
- `readThroughParam` 一个局部只记一个位置（R448 的账）。
- 本轮的前端修复只覆盖**局部**声明；**文件作用域**的 `static` 不走这条路。
- ★ **「把聚合体交给一个本程序里没有的函数」⇒ 内容不可知 ⇒ 沉默**：
  引擎分不出那是**按引用**还是**按值**，于是选择不报。
  代价是漏报（一个按值传参的聚合体交给外部函数后，调用方再读它的字段，
  这一类不会报）。
  ⇒ Juliet 的 runner 按**桶**跑文件（62a + 62b 合成一个程序）⇒
  语料里的跨文件被调方**在程序内** ⇒ 这条保险在语料上**没有触发**。
- ★ **被调方「整体写」那个对象 ⇒ 字段不可知 ⇒ 沉默**（守卫
  `c457-r449-whole-reference-write` 钉住）。代价同上：漏报。
- ★ **被调方只写了别的字段** ⇒ 被读的那个字段仍算未定义 ⇒ 报。
  这是 must 语义的一条边：被调方「写了字段 1」不能让「读字段 0」变成已定义。
- **部分初始化**（`partial_init` 家族）仍沉默：引擎不建模循环边界，
  「这个数组上有过写」⇒ 判为「有定义」⇒ 漏报（R450 的账）。
- 引用写回的判定只走**一层**调用图：被调方再往下传给第三个函数时，
  第三层的写**看不见**。

## 5. 复盘

- ★ **「槽位」与「内容」是两个问题**。对一个 `alloca`，旧规则问的是
  「这个变量有没有值」，新规则问的是「这个对象的**字段**有没有被写过」。
  两者在标量上重合，在聚合体上分开。
- ★ **基名键和版本化名键不是同一张表**。`TacVar.name()` 是基名，
  `TacVar.toString()` 是版本化名；一张表做两件事 ⇒ 一条规则悄悄变成死代码，
  而且**不报错**。
- ★ **一个**检查器在语料上**整族沉默**，通常有两个原因叠在一起：
  近因（版本链断了）和远因（`Alloca` 顶掉了提问）。
  只修近因不够 —— 修完远因才会暴露出来。
- ★ **守卫用例会暴露前端缺口**：本轮的 `static` 守卫一开始是红的，
  而红的根因**不在检查器**，在**前端把静态存储期记成了 AUTOMATIC**。
  这类缺口只有当一条用例**专门去问它**时才会露头。
- ★ ★ **普查比用例更早发现设计缺口**：用例全绿之后，普查在 4 个桶上
  冒出来 6 行**新误报**（flow 43 / 62 的 C++ 引用传递）。
  根因是「内容有定义」有**第三个来源**（被调方的写回），
  而第一版机制只认了函数内的两个来源。
  ⇒ **一条新规则要先问「有几种方式能让它成立」**，再写代码；
  只按用例能想出来的形状写，语料会替你补上剩下的那些。
- ★ **「不知道」与「没有」要分开**。被调方不在本程序里 ⇒ **不知道**
  ⇒ 沉默；被调方在程序里但没写 ⇒ **没有** ⇒ 报。
  把两者混成一个「沉默」，真阳性就没了；混成一个「报」，误报就来了。

