# R288：类字段经派生量到达 sink 的污点断裂

## 1. 这一轮要做什么

R287 收尾时留了两件事：

1. **R287 的净收益已经量完**（TP +320 / FP +0 / FN −320），这一轮没有新的数字任务。
2. **「让 runner 读 Juliet 的 `..._83.h`」这条路还没评完** —— R286 把它列为
   「比逐个形状打补丁更根本的一条路」，R287 评出了机制（`savedFilesProvider` 在独立
   JVM 里用不了 ⇒ 只能把头文件**文本**内联进源文件），但没评出**收益**。

这一轮的做法是：**先把那条路实现出来、实测收益**，再把真正的断点定位掉、修掉。

结论先说：**那条路对目标格 0 收益，接进 runner 还是在别的家族上倒退 ⇒ 撤掉**（§2）；
真正的断点有两层，都在「类字段污点」这条链上（§3），两处都修好之后目标格从
40/100 变成 80/100（§5）。

⇒ **这一轮 runner 侧零改动**，交付的是引擎侧（`fathom-tac` 的下降 +
`fathom-dfa` 的污点播种）与 mini-case。

## 2. R287 的假设被实测证伪，而且那条路要撤掉

### 2.1 实验做了什么

R287 收尾时把「让 runner 读 Juliet 的 `..._83.h`」列为「比逐个形状打补丁更根本的一条路」。
这一轮先把它**实现出来**再量：

`JulietSupport.withSiblingHeaders` —— 在 `withHeader` 给的桩头之外，把**同目录**的
**引号** include 就地展开：

- 只展开**引号**形式（`<...>` 是系统头，不动）；
- 只解析**源文件同目录**下能解析到的那个文件；
- **条件编译块内也展开** —— Juliet 的 C++ 家族把 include 放在 `#ifndef OMITGOOD` 里，
  只展开顶层 include 会一个都展开不到；
- 递归展开（深度上限 8）+ 去重防环；
- 解析不到就**保留原 include 行**（不吞掉）。

`AbstractJulietTestRunner` 的两处解析点（单文件的 `runOne` 与家族桶的 bucket 路径）
都改用它。

### 2.2 内联确实生效

TAC 层面的差别是实的：

| | 桩头（原来） | 同目录内联（实验） |
|---|---|---|
| ctor 字段类型 | `int` | `char *` |
| `memset(&service, 0, 0)` | 长度 `0` | 长度 `8` |

字段类型对了 ⇒ 解析器看得见类了。

### 2.3 但对目标格 0 收益

CWE-36 / CWE-23 的 flow 83 / 84，**两种模式的结果完全相同**：

| 家族 | 桩头 | 同目录内联 |
|---|---|---|
| CWE-36 flow 83+84 | `{BAD_ONLY=40, SILENT=60}` | `{BAD_ONLY=40, SILENT=60}` |
| CWE-23 flow 83+84 | `{BAD_ONLY=40, SILENT=60}` | `{BAD_ONLY=40, SILENT=60}` |

ifstream 变体的析构 TAC 在两种模式下**逐字相同**：

```
cast_0 = (char*) data_0
call_0 = "open"(cast_0) [this=inputFile_0]
keys={}
```

⇒ **头文件不是这条缺口的断点**。

### 2.4 它在别处是负收益 ⇒ 撤掉

把内联接进 runner 之后跑整批语料 A/B，**多出来三个家族在倒退**，而 CWE-36 /
CWE-23 的 +240 被抵掉了大半：

| 家族 | 旧侧 TP/FP/FN | 带内联的新侧 TP/FP/FN |
|---|---|---|
| CWE-23 | 3160 / 0 / 740 | **3280** / 0 / 620 |
| CWE-36 | 3160 / 0 / 740 | **3280** / 0 / 620 |
| CWE-127 | 129 / 335 / 829 | **113** / 335 / **845** |
| CWE-190 | 5814 / 2934 / 630 | **5790** / **2910** / **654** |
| CWE-78 | 6710 / 0 / 1090 | **6650** / 0 / **1150** |

**归因是确定的**：CWE-190 跑的是 `integerOverflowOnly()`、CWE-127 跑的是
`outOfBoundsOnly()` —— 这两个家族**根本不用污点检查器**，而 R288 的引擎改动
全在污点检查器里。⇒ 它们的倒退只可能来自 **runner 的解析变了**：类声明看得见之后，
字段类型从 `int` 变成 `char *`，结构体的大小与布局跟着变，检查器算出来的东西就变了。

⇒ **这一轮的交付把内联撤掉**：三个 runner 侧文件回到 `105db12` 的内容
（`JulietSupport` / `AbstractJulietTestRunner` / `JulietBucketVerdictProbe`，
逐字相同、连行尾都保持原样）。**runner 侧零改动**。

### 2.5 结论

- 「头文件可见」作为**修这条缺口**的办法是**错的**（§2.3）；
- 「头文件可见」作为**runner 的改动**是**负收益**（§2.4）；
- 它带来的字段类型修正是真的，但与这条缺口无关，而且代价是别的家族倒退。

这三条写在这里，是为了让后面的轮次**不要**再把这条路走一遍。

## 3. 真正的断点：两层，各断一处

目标格（CWE-36 flow 83）每个 flow 50 个桶，按 sink 分：

| sink | 桶数 | 断点 |
|---|---|---|
| `fopen` / `open` | 20 | ✅ 报出（sink 实参就是 `data_0`，dtor `keys={data_0=...}`） |
| `ifstream` / `ofstream` | 20 | ❌ sink 实参是**派生量** `cast_0 = (char*)data_0`，dtor `keys={}` 空 |
| `w32CreateFile` | 10 | ❌ 另一个通用缺口（§6.1），本轮未修 |

`fopen` 变体与 `ifstream` 变体的**构造函数逐字相同**，差别只在析构里的 sink：

```cpp
// fopen 变体：sink 实参就是字段本身
C::~C() { fopen(data, "wb+"); }

// ifstream 变体：sink 实参是字段的转换
C::~C() { inputFile.open((char *)data); }
```

降成 TAC：

```
// fopen
call_0 = "fopen"(data_0, "wb+")

// ifstream
cast_0 = (char*) data_0
call_0 = "open"(cast_0) [this=inputFile_0]
```

### 3.1 断点一（TAC 侧）：R450 打键扫描漏了 `Cast`

类字段键的语义是「**这个变量读的是 `this->field`**」。R450 在析构函数里遍历指令，
给「读到这个字段」的变量打键 —— 但那次扫描是**尽力而为**的，只覆盖了
`Assign` / `Call` / `Return` / `ArrayLoad` / `ArrayStore` / `GetElementPtr`
这几种带操作数的指令种类。

ifstream 变体里，字段只出现在 **`Cast` 指令的源操作数**上：

```
cast_0 = (char*) data_0
```

`Cast` 不在那张清单里 ⇒ 字段没被打上键 ⇒ **析构函数一个类字段键都没有**
（实测 `keys={}`）⇒ R450 的污点预扫描没有东西可传播。

⇒ 修法：把打键扫描补齐到**所有带操作数的指令种类** —— `Cast` / `BinaryOp` /
`UnaryOp` / `Load` / `Store` / `MemberLoad` / `MemberStore` / `ExtractValue` /
`InsertValue` / `Phi` / `LoopPhi` / `Invoke` / `VariadicCall` / `Alloc`。

补齐后实测：ifstream 析构的 `classFieldKeys` 从 `{}` 变成 `{data_0=...}`。

### 3.2 断点二（引擎侧）：类字段污点注入发生在定点迭代**之后**

键的作用是：告诉检查器「哪个类字段被源调用污染了」。检查器拿到键之后，把这个字段
放进**读取它的那个函数**的污点集合。

而这次注入原来发生在 `initFunction` 的**最末尾** —— 也就是**函数内传播的定点迭代
已经跑完之后**。

- `fopen` 变体不受影响：sink 的实参**就是** `data_0` 本身。注入发生在末尾没关系，
  因为发现在 `checkFunction` 里做，那时 `tainted` 里已经有 `data_0` 了。
- `ifstream` 变体受害：sink 的实参是 `cast_0`，而 `cast_0` 是在**传播过程中**从
  `data_0` 派生出来的。传播跑完时 `data_0` 还是干净的（注入还没发生），
  `cast_0` 因此拿不到污点。注入补上时，`cast_0` 已经定型。

⇒ 修法：在 `initFunction` 里，**函数内传播之前**就播种类字段污点。

### 3.3 两处都必须修

只修断点一（打键）**实测无效**：键有了，但注入仍然在末尾，`cast_0` 依然拿不到污点。
两处一起修之后才出现 §5.1 的 40 → 80。

## 4. 修法

### 4.1 TAC 侧（`DeclarationTranslator`）

`r450TagMatchingFieldVarInOperands` 与 `r450TagFieldVarInOperands` 补齐所有带操作数
的指令种类（§3.1）。原来那条「尽力而为只覆盖 CWE-78 _84」的过时注释一并更新。

### 4.2 引擎侧（`TaintChecker.initFunction`）

在 `Set<String> tainted = new LinkedHashSet<>();` 之后**提前播种**：

```java
if (!classFieldsTaintedBySource.isEmpty()
        && fn.ctorFirstAssignField() == null
        && !fn.classFieldKeys().isEmpty()) {
    for (Map.Entry<String, String> entry : fn.classFieldKeys().entrySet()) {
        String classFieldKey = entry.getValue();
        if (classFieldKey != null
                && classFieldsTaintedBySource.contains(classFieldKey)) {
            tainted.add(entry.getKey());
        }
    }
}
```

前向传播本来就认 `Cast`（R88A-1 那条规则），所以字段一旦在传播**之前**是脏的，
派生出来的临时量就会跟着脏，sink 就响了。

### 4.3 为什么排除构造函数

构造函数的字段本来就是**被那次源调用污染的**（`data = dataCopy; read(0, data, 64);`
这种形状）。如果在构造函数里也提前播种，反向规则会把构造函数的**形参**也标脏 ⇒
调用方的实参看起来被污染 ⇒ **误报**。

排除条件 `fn.ctorFirstAssignField() == null` 精确地表达这件事：R450 只会给
构造函数记 `ctorFirstAssignField`，所以这个条件等价于「这不是构造函数」。

### 4.4 与 Plumb 的对应

按 AGENTS.md 的规矩，分析侧的改动先看 Plumb 的对应实现。Plumb 的
`TaintedCheckerBase.restoreFieldTaintOnLoad` 做的是同一件事：**在读的地方恢复字段的
污点**，而不是在函数末尾补一张表。

- Plumb 的读是 `FIELDLOAD` 指令（IR 形状不同），所以恢复挂在那条指令上；
- Fathom 这里类字段的读降成**普通变量**，没有专门的读指令，所以恢复挂在
  「这个函数的污点集合的初始化」上。

**两边的原则一致**：污点要挂在**读发生的地方**，这样后面的派生才吃得到。
Plumb 用**访问路径**（location）区分「构造函数自己写的」和「别处读的」；
Fathom 的 IR 在这个形状上没有访问路径，所以用「排除构造函数」来达到同样的效果。

## 5. 测量

### 5.1 定向探针（stub 模式，隔离引擎改动）

`JulietBucketVerdictProbe`（已入库）逐桶回放 runner 的归属逻辑。下面每个格子是
flow 83 与 flow 84 **合起来**的桶数：

| 家族 / 格子 | 桶数 | 修前报出 | 修后报出 |
|---|---|---|---|
| **CWE-36 flow 83+84** | 100 | 40 | **80** |
| ├ `ifstream` | 20 | 0 | **20** |
| ├ `ofstream` | 20 | 0 | **20** |
| ├ `fopen` | 20 | 20 | 20（不倒退） |
| ├ `open` | 20 | 20 | 20（不倒退） |
| └ `w32CreateFile` | 20 | 0 | 0（§6.1） |
| **CWE-23 flow 83+84** | 100 | 40 | **80** |
| **CWE-134 flow 83+84** | 120 | 120 | **120**（不倒退） |

逐 flow 拆开看也一样：83 与 84 各 40 个桶报出、各 10 个桶沉默（沉默的是
`w32CreateFile`）。

**新增的 finding 全部落在 `_bad` 命名函数上**（析构函数）—— 修后 CWE-36 的 80 条
finding 里 `_bad` 80 条、good 命名 0 条、其它 0 条；CWE-23 同理；CWE-134 的 120 条
也全在 `_bad` 上 ⇒ **FP +0**。

按 AGENTS.md 的归属纪律，这 80 个桶每个 1 条 finding ⇒ **引擎层 80 个桶**；
CWE-36 / CWE-23 的类桶有 3 个拼法（`83a` / `83_bad` / `83_goodG2B`）⇒
**runner 层 80 × 3 = 240 个文件行**。

### 5.2 整批语料 A/B

### 5.2.1 两侧的构成

- **旧侧** = `105db12`（R287 那一轮的提交）：TAC 侧 `TacProgram.java` /
  `DeclarationTranslator.java`，分析侧 `TaintChecker.java`，加上
  `MiniCases.java` 与 mini-case 基线；R288 新增的测试文件在旧侧**不存在**。
- **新侧** = 工作树。
- 两侧**同一个** runner 类、**同一条**命令行、**同一批**非引擎类，只有被测的引擎不同。
- 跑批用 `mvn -o -pl fathom-dfa -am clean test -Pjuliet -Dtest=<18 个家族>` ——
  `clean` 保证没有过期 class；`-am` 保证 `fathom-tac` 取的是工作树而不是本地仓库
  里的旧 jar。
- 跑批前**清空** surefire 报告目录 ⇒ 两侧的家族集合就是实际跑出来的集合，
  两边集合不同就拒绝合并。

**这一轮 runner 侧零改动**（§2.4）：runner 的三个文件与 `105db12` 逐字相同，
所以两侧的 runner 行为完全一致。

### 5.2.2 数字

| | 旧侧 `105db12` | 新侧（工作树） | Δ |
|---|---|---|---|
| TP（报出） | 34273 | **34513** | **+240** |
| FP（误报） | 7021 | **7021** | **+0** |
| FN（漏报） | 18331 | **18091** | **−240** |
| TN（沉默正确） | 45583 | **45583** | **+0** |
| 家族数 | 15 | 15 | — |
| 语料文件数 | 52604 | 52604 | — |
| parse fail | 0 | 0 | — |
| 耗时 | 30.2 min | 24.5 min | — |

两侧**家族集合完全相同**，逐个家族比对后**只有 CWE-23 与 CWE-36 变了**，
其余 13 个家族的数字**逐位相同**：

| 家族 | 旧侧 TP / FP / FN | 新侧 TP / FP / FN |
|---|---|---|
| CWE-23 | 3160 / 0 / 740 | **3280** / 0 / **620** |
| CWE-36 | 3160 / 0 / 740 | **3280** / 0 / **620** |

**这正是 §5.1 预测的数字**：80 个桶各 1 条 finding（引擎层），× 3 个拼法
（runner 层）= 240 个文件行。

### 5.2.3 flow 格子

`fathom-dfa/scripts/juliet_flow_gaps.py` 按 **flow 号**（不是文件名后缀）逐格比：

| | 旧侧 | 新侧 | Δ |
|---|---|---|---|
| gap（漏报文件数） | 2576 | **2416** | **−160** |
| good-only 记分假象 | 120 | **40** | **−80** |
| 有缺口的 flow 数 | 108 | 108 | ±0 |

逐格看，只有四个格子动了 —— CWE-36 / CWE-23 的 flow 83 与 84，
每个格子 **修好 40 个文件**：

```
Cwe36   83    150     60        20        20      40
Cwe36   84    150     60        20        20      40
Cwe23   83    150     60        20        20      40
Cwe23   84    150     60        20        20      40
```

（最后一列是「修好的文件数」。）

每个格子那 40 个文件里，**20 个是真正修好的漏报**（ifstream / ofstream 变体的
`_bad.cpp`），**20 个是 good-only 记分假象**（同一批桶里的 `_goodG2B.cpp`
—— 引擎本来就不该报它们，但桶里现在有了一条落在 `_bad` 函数上的 finding，
runner 的 bucket 级归属把它们一起算成 TP）。

剩下的 20 个漏报是 `w32CreateFile` 变体（§6.1），所以**有缺口的 flow 数没变**。

### 5.2.4 第一轮 A/B 的那三个倒退去哪了

第一轮把 runner 的头文件内联也带上了，A/B 出来是 **TP +140 / FP −24 / FN −140**，
而且 **CWE-127（−16 TP）、CWE-190（−24 TP 且 −24 FP）、CWE-78（−60 TP）**
三个家族在倒退。把内联撤掉重跑（§2.4），这三个家族**逐位回到旧侧的数字**，
剩下的净收益正好是 **+240 / +0 / −240**。

⇒ **归因是确定的**：那三个家族的倒退来自 runner 的解析变化，不是引擎改动 ——
CWE-190 跑 `integerOverflowOnly()`、CWE-127 跑 `outOfBoundsOnly()`，
两个都不用污点检查器。

### 5.3 mini-case

新增 `R288ClassFieldDerivedSinkCases`（4 条），注册进 `MiniCases`：

| 用例 | 钉住的事 | 期望 |
|---|---|---|
| `c36-r288-derived-field-sink-report` | sink 实参是字段的转换 | 1 |
| `c36-r288-derived-field-clean-field-quiet` | 字段是干净的 | 0 |
| `c36-r288-derived-field-unrelated-sink-quiet` | sink 不读这个字段 | 0 |
| `c36-r288-member-function-not-modelled-quiet` | 普通成员函数读类字段**当前不建模** | 0 |

mini-case 基线：424 → **428**（386 → **390** as-expected），闸门自检 **PASSED**。

## 6. 边界与诚实说明

### 6.1 `w32CreateFile` 仍然不报（根因已定位，修复留给下一轮）

CWE-36 / CWE-23 的 flow 83 / 84 里的 `w32CreateFile` 变体，**修完这一轮仍然是 0 报出**。
这一轮把根因查清楚了，但它**不在**类字段那条链上，所以这一轮不修。

**根因：sink 家族缺名字。**

Juliet 的 CWE-36 / CWE-23 驱动用的是 `DefaultCheckerRegistry.taintOnly()` ——
就是**基类** `TaintChecker`，它的 sink 家族是 `taint.sinks`：

```java
// TaintChecker 的默认家族键
private String sourceFamilyKey = "taint.sources";
private String sinkFamilyKey = "taint.sinks";
private String sanitizerFamilyKey = "path-sanitizers";
```

而 `taint.sinks` 里**没有** `CreateFile` / `CreateFileA` / `CreateFileW`
（它们只在 `file-path.sinks` 里）。检查器的 in-pass sink 判定是

```java
if (!matchesAnyPrefix(calleeName, sinkFamily)) continue;
```

⇒ `CreateFileA` 根本不被当成 sink，函数内扫描直接跳过它；
`functionHasReachableSinkSource` 里的 R450 旁路用的也是同一个
`sinkFamilyKey` 家族，同样不认它。

**为什么 `fopen` / `ifstream` 变体不受影响**：

- `fopen` **在** `taint.sinks` 里；
- ifstream 变体的 callee 降成了裸的 `open`，而 `taint.sinks` 里有
  `ifstream::open` / `ofstream::open` / `basic_ifstream::open` /
  `basic_ofstream::open`，`matchesAnyPrefix` 的 R88A-1 规则（家族项带
  `::` 时也匹配裸方法名）把它们匹配上了。

**为什么 `flow 01` 同样漏**：flow 01 没有类、没有构造/析构，就是一个普通的
`bad()` 里 `CreateFileA(data, ...)` —— 与类字段那条链无关，是**同一个**家族缺口。

**影响面（实测过，不是推测）**：把语料里所有 `w32CreateFile*` 文件的
`CreateFile*` 调用按「第一个实参是不是字面量」扫了一遍（注释先剥掉）：

| 家族 | 非字面量实参的 `CreateFile*` 调用 |
|---|---|
| CWE-23 | 555 × `CreateFileA` + 555 × `CreateFileW` |
| CWE-36 | 555 × `CreateFileA` + 555 × `CreateFileW` |
| CWE-404 / 675 / 773 / 775 | **0**（路径参数都是字面量） |

⇒ 把 `CreateFile*` 加进 `taint.sinks` **不会**给那四个资源生命周期家族带来误报
（它们的路径是常量，污点根本到不了）。

这个形状和 `fathom-dfa/docs/JULIET-OPT-2026-07-14.md` 记的那次是**同一类**：
Windows 变体不在 `taint.sinks` 里 ⇒ 整个子族漏报。那次的修法是
「`taint.sinks` 同步加入 + 规则文件同步」，这一轮照抄那个做法（下一轮做）。

### 6.2 普通成员函数读类字段仍然不建模

R450 只连接**构造/析构这一对**：类字段键由构造函数的第一个 `Assign` 和析构函数的
操作数扫描打上，普通成员函数两者都没有 ⇒ 那里的字段读没有键 ⇒ 不报。

mini-case `c36-r288-member-function-not-modelled-quiet` 把这个**现状**钉住，
并在用例注释里写清原因。Juliet 语料的 sink 都在析构里，所以语料暂时不依赖它；
引入这个形状会扩大行为面，留给下一轮单独评估。

### 6.3 头文件内联：撤掉了

`withSiblingHeaders` 与 runner 的两处接线**没有留在树里** —— §2.4 的整批语料 A/B
显示它是负收益（CWE-127 −16 TP、CWE-190 −24 TP 且 −24 FP、CWE-78 −60 TP）。

三个 runner 侧文件回到 `105db12` 的内容，**逐字相同**（行尾也保持各文件原来的
约定：`JulietSupport` 与 `AbstractJulietTestRunner` 是 CRLF，
`JulietBucketVerdictProbe` 是 LF）。

⇒ **这一轮 runner 侧零改动**，只有引擎侧（`fathom-tac` 的下降 +
`fathom-dfa` 的污点播种）与 mini-case。

### 6.4 `IR_VERSION`

R288 改了**下降**的结果：同一个源文件，现在打出来的类字段键比以前多 ⇒ 缓存里的
旧 IR 与新的不等价。`TacFunction` 是 `Serializable`，`classFieldKeys` 在
`ObjectOutputStream` 的缓存里 ⇒ 缓存键必须变。

⇒ **`TacProgram.IR_VERSION` 从 `r284` 升到 `r288`。**

> 语料测量**不受**这个改动影响：Juliet 的 runner 从不经过 `TacCache`
> （`fathom-dfa` 模块里没有任何一处引用它），IR 是在进程里直接建的。
> A/B 两侧的 `IR_VERSION` 因此不同（`r284` / `r288`），但它进不了任何一个读数。

## 7. 下一轮

- **`w32CreateFile` 这一格**：根因已经查清（§6.1）—— `taint.sinks` 家族里没有
  `CreateFile` / `CreateFileA` / `CreateFileW`，检查器因此不把它们当 sink。
  修法与影响面都已量好（`docs/R289-CREATEFILE-SINK-FAMILY-2026-12-14.md`）。
  这一格不只影响 flow 83/84：CWE-23 / CWE-36 的**每一个** flow 都有
  `w32CreateFile` 变体在漏（基线上两个家族合计约 350 个漏报文件是它们）。
- **普通成员函数读类字段**：把 R450 从「构造/析构这一对」扩到「所有读这个字段的
  函数」—— 需要先把「成员函数怎么拿到类字段键」这件事在 IR 里表达出来。
- **R286 欠的两侧模块逐类 A/B**：仍未做。
