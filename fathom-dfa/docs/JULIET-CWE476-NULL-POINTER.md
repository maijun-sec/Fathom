# Juliet CWE476 NULL Pointer Dereference 评估文档

> 本文档梳理 Juliet Test Suite v1.3 CWE476 测试集的结构、命名规则
> 以及当前 `fathom-dfa` 在该测试集上的评估流程与基线指标。
> 面向 `NullPtrDereferenceChecker` 的后续优化工作。

## 1. 背景与路径

`fathom-dfa` 模块的 NULL 指针解引用检查器以 Juliet Test Suite v1.3 中
的 CWE476 目录作为主回归集。所有相关源码均在 `fathom-dfa` 内部,
不需要修改其他子模块。

| 用途 | 路径 |
|------|------|
| Juliet 测试集根 | `D:\work\tools\testcase\Juliet_Test_Suite_v1.3_for_C_Cpp-master` |
| CWE476 用例目录 | `...\C\testcases\CWE476_NULL_Pointer_Dereference` |
| Juliet 头文件支持 | `...\C\testcasesupport` (后 `std_testcase.h`) |
| 测试驱动 | `fathom-dfa\src\test\java\org\fathom\dfa\checkers\juliet\JulietTestRunner.java` |
| 检查器实现 | `fathom-dfa\src\main\java\org\fathom\dfa\checkers\NullPtrDereferenceChecker.java` |
| 注册中心 | `fathom-dfa\src\main\java\org\fathom\dfa\checkers\DefaultCheckerRegistry.java` |
| 当前评估文档目录 | `fathom-dfa\docs` |

驱动命令(从仓库根目录执行):

```
mvn -pl fathom-dfa -am -DskipTests=false ^
  "-Dtest=JulietTestRunner#runAllJulietCwe476" ^
  "-Dsurefire.failIfNoSpecifiedTests=false" test
```

`JulietTestRunner.runAllJulietCwe476` 跑完会向 stdout 打印汇总。
分类计数、FP 列表和 FN 列表。注意它只检查路径是否存在
若 Juliet 目录缺失则用 `assumeTrue(false, ...)` 跳过该 JUnit 用例,
不会让构建失败。

## 2. Juliet CWE476 用例命名规则

CWE476 目录里的源文件统一采用如下模式:

```
CWE476_NULL_Pointer_Dereference__<category>_<variant>.<ext>
```

- `category` 描述数据类型或汇点(sink)模式。当前可见的类别:
  `char`, `int`, `int64_t`, `long`, `struct`, `wchar_t`(C 数据类型);
  `class`(C++ 类);以及三种汇点模式 `binary_if`, `deref_after_check`,
  `null_check_after_deref`。
- `variant` 是两位或两位以上数字,数字后面可能还有字母后缀 `a/b/c/d/e`,
  表示源码被拆到多个文件中以构造跨文件流。
- 扩展名  `.c` 或 `.cpp`。`class` 全为 `.cpp`;`char_33`、`int_33`。
  `int64_t_33`、`long_33`、`struct_33`、`wchar_t_33` 是 C++ 用例,
  其他类别基本是 C。
- 头注释里的 `Sinks:` / `Flow Variant:` 标明该用例针对的具体缺陷模式
  与流变体,可与变体编号交叉对照。

## 3. 变体编号范围与含义

变体编号是 Juliet 用来区分控制流 / 数据流形态的核心维度。
CWE476 覆盖以下编号段

| 编号段 | 含义 |
|--------|------|
| `01`-`18` | 基线流变体。源代码与汇点都在同一个函数体内,差异主要在汇点模式或变量来源方式。 |
| `21`    | 指针在函数间传递并最终被解引用,源函数把 `NULL` 作为返回值传出。 |
| `22`    | 源与汇点拆到不同文件,通常拆成 `22a.c`(源/分发) 与 `22b.c`(汇点)。 |
| `31`    | `const` 限定符数据。 |
| `32`    | `volatile` 限定符数据。 |
| `33`    | C++ 类类型,带构造/析构路径(`.cpp`)。 |
| `34`    | 指针数组 / 数组形式的间接解引用。 |
| `41`    | 结构体成员通过函数指针使用。 |
| `44`-`45` | 与 41 相近的结构体 / 控制流变体,具体语义以用例头注释为准。 |
| `51`-`54` | 跨函数调用链。51 通常是二函数链,52 三函数,53 四函数,54 五函数,当用例拆文件时,会出现 `a/b/c/d/e` 后缀。 |
| `61`-`68` | 跨函数 + 复杂控制流。61-68 大量以 `a/b` 两文件出现,具体形态,回调、间接调用、值驱动的分发等,以头注释为准。 |
| `72`-`74` | C++ 类相关的跨函数 / 跨文件流变体,均为 `.cpp`,常见 `a/b` 拆分。 |
| `81`-`84` | 虚函数调用流变体。`81` 与 `82` 在 CWE476 中体现为四种文件: `_a.cpp`(驱动)、`_bad.cpp`、`_goodB2G.cpp`、`_goodG2B.cpp`,分别承担"坏源 + 坏汇"、"坏源 + 好汇(原 null 化)"、"好源 + 坏汇"的角色。 |

> 注:变体编号的某些段(如 51-54)在源码中被进一步细分为 `a/b/c/...`
> 子文件以构造更深的调用链。`JulietTestRunner` 通过函数名前缀
> (不依赖变体编号)定位 bad/good 函数,所以子文件拆分对计数没有影响。

## 4. good/bad 函数与 TP/FP/FN/TN 映射

每个 `.c` / `.cpp` 文件里都有形如

```
void CWE476_NULL_Pointer_Dereference__<cat>_<NN>_bad() { ... }
void CWE476_NULL_Pointer_Dereference__<cat>_<NN>_good() { ... }
static void good1() / goodB2G1() / goodG2B() / ... { ... }
```

的函数定义。`JulietTestRunner` 通过源码里的正则

```
(CWE476_NULL_Pointer_Dereference__[A-Za-z0-9_]+?)_(bad|good\w*)\(
```

扫描出所有 bad / good 函数后,并把坏代码统一收纳在 `_bad` 一个出口下,
好代码收纳在 `_good*`(可能多个,例如 `goodB2G1`, `goodB2G2`, `goodG2B`)
各出口下。

源文件用 `#ifndef OMITBAD` / `#ifndef OMITGOOD` 把坏/好代码块隔开,
确保编译时只保留一侧。`#ifdef INCLUDEMAIN` 块里的 `main()` 在打包
单个用例调试时才会被启用,正式回归时不进入分析。

判断矩阵(JuliettestRunner 用此对每个文件打标签):

| 条件 | 分类 |
|------|------|
| `_bad()` 中至少 1 条 finding | TP |
| `_good*()` 中至少 1 条 finding | FP |
| `_bad()` 完全没有 finding | FN |
| `_good*()` 完全没有 finding | TN |

注意:每个文件计为 1 个 TP/FP/FN/TN,而不是按 finding 条数计
跨文件变体 `22a`/`22b`、`81a` + `81_bad` 等,用 `JulietTestRunner`
独立处理。

## 5. 当前 fathom-dfa 扫描流程

驱动类是 `JulietTestRunner`,单测方法是 `runAllJulietCwe476`,
伪代码概括如下

1. 列出 `JULIET_ROOT` 下所有 `.c` / `.cpp` 文件并按文件名排序。
2. 对每个文件
   1. 读取源码,用正则扫描出所有 `bad` / `good*` 函数名。
      若缺失 bad 或 good,则记个 `parseFail` 并跳过。
   2. 通过 `TacBuilder` + `fathom-tac` 的 `TacDemo.parse` 把源码
      解析到 TAC IR。`TacBuilder` 在解析 C/C++ 时需要 `JULIET_SUPPORT`
      作为头文件搜索路径,以便识别 `std_testcase.h` 中的辅助类型
      (`twoIntsStruct` 等)。
   3. 把程序注册进 `InMemoryGlobalTACStore` 并用 `FindingReporter`
      收集 finding。
   4. 用 `AnalysisEngine` + `DefaultCheckerRegistry.all()` 触发整套
      检查器,包括 `NullPtrDereferenceChecker`。
   5. 按函数名把 finding 数累加,根据上面的判断矩阵给当前文件
      找 TP/FP/FN/TN,并把结果累加到 `perCat`(按类别,例如
      `binary_if`, `char_22`)分类桶里。
3. 跑完后把失败的文件名 + 类别记录到 `failures` 列表,FP 单独
   记到 `fpDetails` 列表,以便人工定位。
4. 按以下公式输出汇总

```
Precision = (TP + TN) / (TP + FP + FN + TN)  * 100%
Recall    = TP / (TP + FN)                   * 100%
```

注意 `Precision` 用的是准确率(accuracy)的口径,因为它把 TN 也计入了。
这是 JulietTestRunner 当前实现的口径,不要与经典信息检索的
`Precision = TP / (TP + FP)` 混淆。

驱动还内置了 `dumpIrForBinaryIf()` 单测,可打印 `binary_if_01.c`
的 TAC IR,用于人工调试漏报。

## 6. 当前基线指标

| 指标 | 值 |
|------|----|
| Parsed     | 270 |
| TP         | 142 |
| FP         | 0  |
| FN         | 128 |
| Precision  | 76.3% |
| Recall     | 52.6% |

> 上述数据是 `JulietTestRunner` 最近一次跑通后的输出快照。
> 任何后续优化在做效果对比时,必须基于同一份 Juliet 数据集与同一
> 条 Maven 命令。

主要漏报类别(per-category 桶):

| 类别      | TP | FN | 说明 |
|-----------|----|----|------|
| `binary_if` | 0 | 18 | 全员漏报,见下文 |
| 其他类别    | 142 | 110 | 各类变体的零散漏报 |

## 7. 当前主要漏报类别:binary_if(0/18)

`binary_if` 一整组 18 个用例全军覆没,根因在 C 源码本身:

```c
if ((twoIntsStructPointer != NULL) & (twoIntsStructPointer->intOne == 5))
```

注意中间是一个按位与 `&`,**不是** 短路与 `&&`。因为 `&` 两侧都会被求值
右侧的 `twoIntsStructPointer->intOne` 即便在 `pointer == NULL` 时也会执行
从而触发空指针解引用。好代码 `good1()` 的修复就是把它改成 `&&`。

漏报原因:`NullPtrDereferenceChecker` 的 null-check 消除目前只看
`Branch` 条件是否为 `p != 0` 的短路判断,对按位与构成的复合条件不识别,
于是把右侧的 `ExtractValue` / `Load` 当成"已经被守卫过",直接放行,
也就不会产生 finding。

修复方向在第 9 节列出。

## 8. 常见评估陷阱

1. **类别字段的歧义**: `extractCategory` 用文件名最后一个 `_` 之前
   的子串做类别,所以 `char_22a` 桶下其实会同时出现 `22a` 个 `22b`
   两个文件;`81_bad.cpp` 会落入名为 `81_bad` 的桶,而不是 `81`。
   真 per-category 桶时要意识到这一点。
2. **跨文件流变体**: `22a`/`22b`、`81a` + `81_bad` + `81_goodB2G` 等
   是逻辑上的同一个用例被拆成多文件 `JulietTestRunner` 各自独立
   计 TP/FP/FN/TN。这意味着一个跨文件流变体的"漏报"会在两个文件的
   桶里都出现,做,每个用例一件 统计时需要做一次归并。
3. **Baseline 不含 SARIF/JSON 输出**: 当前评估只有 stdout 文本输出。
   任何提到"基线里 SARIF/JSON 报告"的说法都不准确。`verify` 包下
   只有 `FindingReporter`,没有 `SarifReporter` / `JsonReporter` /
   `TextReporter`。
4. **Precision 的口径**: 上面的 76.3% 是 accuracy 口径(后 TN);
   不是 `TP / (TP + FP)`。汇报指标时务必说明用的是 JulietTestRunner
   的实现口径。
5. **解析失败与非法变体**: `.cpp` 用例需要 `TacBuilder` 完整支持 C++,
   `class_*` 与 `33` 系列目前能否解析取决于 `fathom-tac` 对 C++ 的
   覆盖。出现 `parseFail++` 时,这些文件既不计入 TP 也不计入 FN,
   不要把它直接折算进召回率分母。
6. **TAC IR 中 `NULL` 的表示**: `data = NULL;` 在 TAC 里通常被
   lower 成 `data_1 = NULL_0`,其中 `NULL_0` 是一个全局常量 `TacVar`。
   `isNullSource` 已经在 v1.2.4 通过 `NULL`/`null` 命名 + 单跳 def-use
   解析处理了这种情况,但任何对它的人为简化都可能让一类用例集体翻车。
7. **`good*` 函数不会做 负向检查 **: TP=142,FN=128 的不对称说明
   检查器大体不会把好代码误报,但任何引入新的 汇点模式"的工作都要
   警惕引入新的 FP;优化指标时不要只盯 FN。

## 9. 后续优化关注点

围绕当前基线,后续工作建议沿以下方向展开。每条都标注了对哪条基线
指标或哪类变体起作用。

### 9.1 位运算 `&` 的非短路语义

- 目标:消灭 `binary_if` 的 18 个 FN。
- 思路:扩展 `extractNonNullFromCheck`,识别 `BinaryOp(BITAND, ...)`
  形式构成的复合条件,只把 `Branch` 条件为**显式带短路 `&&`**(在 TAC
  里表现为 `LogicalAnd`)的复合条件视作守卫,对按位 `&` 一律不做
  任何 null-guard 假设。
- 验证:跑完 `binary_if` 桶期望 TP=18 FN=0,且不破坏其他桶的 TP/FN
  与整体 FP=0。

### 9.2 跨函数流变体(21/22/51-54/61-68)

- 目标:补齐 interprocedural 流分析。
- 现状:`NullPtrDereferenceChecker` v1.2.2 已经能识别 调用者把 NULL
  传入"这种简单情况(`call_with_condition`),但只覆盖同一个 TU 内
  的直接 `Call`。
- 待补:
  - 跨文件 `22a`/`22b`,`81a` + `81_bad.cpp` 等拆分 通过
    `GlobalCallGraph` + `GlobalTACStore` 跨 TU 只 callee 体。
  - 51-54 多层调用链需要函数摘要缓存 见(9.5)。
  - 61-68 中 以全局变量驱动控制流 的形态 参而 `char_22_badGlobal`)
    需要把全局变量也纳入 null 状态传播。
- 指标:目标是让 `22` 系列(以及 `61-68` 中所有拆 `a/b` 的变体
  的 TP 从当前水平往上抬;FP 必须继续维持 0。

### 9.3 null-check 守卫识别

- 目标:让 `deref_after_check` 与 `null_check_after_deref` 两个分类
  桶不再过度保守或过度激进。
- 现状:`safeByBlock` 走的是单跳 `Branch` 条件 + 单跳 def-use 解析。
  对以下形态识别不到
  - `p` 经过 `Assign`/`Cast`/`GEP` 后再比较。
  - 多层嵌套 `if`。
  - 通过宏或内联函数展开后的守卫。
- 思路:把守卫识别从单跳扩展到 def-use 链上的多跳传播,或换用
  现有的 `analysis.SparseReachingDefinitions` 在块入口做 may-null
  求反。

### 9.4 别名与赋值传播

- 目标:覆盖 `struct_*` / `class_*` / `int_*` 中通过结构体成员或
  引用别名间接得到 NULL 的用例。
- 现状:`isNullSource` 已经处理了 `Assign`、`Cast`、`GEP`、`Load` 的
  一跳 def-use。但跨指针链(`p = q; q = NULL; *p;`)和别名赋值
  (`*p = NULL; ...; *p;`)还没覆盖。
- 思路:复用 `SparseReachingDefinitions` 的 def-use 链 报
  `Load` / `Store` 上的别名纳入传播;对 GEP 链做多跳追踪。

### 9.5 函数摘要

- 目标:支撑 9.2 的跨函数流分析,避免每次遇到 callee 都重做全量
  分析。
- 现状:`isBodyReturnZero` 只识到"整个函数只有一个 `return 0;`"
  的最简形态。
- 待补:
  - 对 `if/else` 分支均返回 `NULL` 的函数返回 NULL 摘要。
  - 对带 `void func(int* p)` 形参的函数,基于形参生成
    "若实参可能为 NULL,到 p 在 callee 内可能为 NULL"的摘要。
  - 在 `GlobalCallGraph` 上做 memo,把摘要缓存到 `GlobalTACStore`
    或独立的 `FunctionSummaryCache`。

### 9.6 解引用汇点建模

- 目标:让汇点模型不再只覆盖 `Load` / `Store` / `ExtractValue` 三种
  IR 节点,减少"代码看上去明显有 NPD 但 checker 不报"的漏报。
- 现状:`initState` 只在 `Load` / `Store` / `ExtractValue` 上挂
  `PointerUse`。其他可能触发 NPD 的形态 如某些 `Call`/`Invoke`
  的实参求值、`InsertValue`、自定义操作符的隐式 this 解引用 在
  TAC IR 出现时不会被识别。
- 思路:为汇点定义一个清晰的 `PointerSink` 接口,让所有 试 内
  TacVar 作为地址"的指令统一挂载;同时和 `OutOfBoundsChecker`
  共享一件 地址类型筛选 逻辑,避免重复判定。
