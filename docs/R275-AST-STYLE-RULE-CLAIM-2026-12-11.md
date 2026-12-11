# R275：把条款认领补齐，把两条判据重叠的规则拆开

本轮的做法变了：R272 是「拿已知的坏规则逐条修」，本轮是**拿每条认领了条款的规则，回到它自己认领的那条款的示例文件上，看它判不判**。

方法的落点有三条：

1. **扫一遍条款缺口** —— 179 个 MISRA C++:2023 示例文件里，有 119 个条款带示例文件；把每条规则在它认领的条款示例上跑一遍，找出「有示例却没人报」的条款：**19 条**。这 19 条逐条核实过，分成三类：判据不触发的（本轮修好了）、语料本身没有实例的、要跨文件或数据流事实的（见 §8）。
2. **补规则** —— 4 条新规则认领此前无人认领的条款，7 条已有规则的判据改成能触发（见 §2、§3）。
3. **查重叠** —— 7.11.2 的两条规则判据重叠，本轮拆开（见 §3）。

需要数据流才能判定的条款，本轮**没有**在 AST 侧硬做，理由逐条写在 §8。

---

## 1. 验收判据

| 项 | 值 |
|---|---|
| 新增规则 | **4**（`uninitialized-member`、`noexcept-throw`、`implicit-conversion-from-bool`、`cstring-function-used`） |
| 判据修复 | **7**（`array-decay-in-arg`、`implicit-array-decay`、`function-pointer-cast`、`pointer-to-integer-cast`、`variadic-args-used`、`unused-function`、`uninitialized-variable`） |
| 条款示例上 ACCEPTED | **11 / 11**（本轮动的每一条规则都对着自己认领的条款示例文件跑过） |
| 条款归属重排 | 6 个条款（见 §5） |
| 全量 JUnit | **1712 通过 / 0 失败** |
| MISRA 基线 exact match | 112 → **120** |
| MISRA 基线 with FP | 4 → **4**（没有新增误报） |
| Juliet 家族层 TP / FN / FP / TN | 26 / 301 / 0 / 383 → **26 / 301 / 0 / 383**（一个数都没动） |
| 全规则验收闸门 | 本轮动过的 11 个条款对全部 covered（见 §7） |

「ACCEPTED」的判据是 R272 沿用的那套：规则在自己的条款示例文件上，报出标记为非合规的那处实例，且在标记为合规的那处沉默。

---

## 2. 四条新规则

四条都认领了此前**无人认领**的条款：条款示例文件里有非合规实例，而没有任何规则报它。

### 2.1 `uninitialized-member` —— MISRA C++:2023 条款 15.1.4

判据：一个类的**非静态数据成员**，该类的任何构造函数都没有初始化它。

- 只在 C++ 单元生效。C 的 struct 成员在对象创建处初始化，条款讲的是「类对象变为可访问之前」，C 里没有这个时刻；否则每个普通 C struct 成员都会被报一遍。
- 类类型成员不算：它由自己的构造函数初始化。
- 类型解析不出来时按**声明的类型名**兜底（内建关键字 + 标准基本类型 typedef 名单）；其它名字不报（看不见的类型可能是类）。
- 逐构造函数核对：初始化列表、函数体里的赋值、委托构造（按「任一构造函数初始化过」近似）。

示例文件 15.1.4.cpp 上：非合规块 2 处、合规块 0 处。

### 2.2 `noexcept-throw` —— MISRA C++:2023 条款 18.5.1

判据：显式声明 `noexcept` 的函数，函数体里有 throw 表达式。

`noexcept(false)` 不算（那是不抛的承诺被撤掉，不是承诺了却抛）。这条规则接管了 18.5.1 —— 此前认领该条款的四条规则（`throwing-dtor`、`throw-from-ctor`、`throw-from-dtor`、`throw-from-swap`）判据里都没有 noexcept 这个前提，在条款示例上全部沉默，且它们的判据本身也不要求 noexcept。

### 2.3 `implicit-conversion-from-bool` —— MISRA C++:2023 条款 7.0.1

判据：一个 bool 类型的表达式，出现在**声明类型不是 bool** 的位置：

- 变量的初始化子句；
- 传给形参声明类型不是 bool 的实参。

声明类型按拼写读（类型系统在本仓库读不到，见 §4.1），表达式的类型按 CDT 的解析结果读，解析不出来时回退到表达式所指的声明。

条件表达式里的 bool 不是转换：那里的初始化子句是条件表达式本身，类型是 int。

### 2.4 `cstring-function-used` —— MISRA C++:2023 条款 21.2.2

判据：调用了 `<cstring>` 的 14 个字符串处理函数之一。

排除两个：`strtok`（已有 `strtok-call` 规则管，报同一处会重复）与 `mem*`（内存函数不是字符串处理函数，已有别的规则在看）。

---

## 3. 七条判据不触发的规则

这些规则此前在各自条款的示例文件上一个都不报。

| 规则 | 条款 | 改前判什么 | 改后判什么 |
|---|---|---|---|
| `array-decay-in-arg` | 7.11.2 | 数组实参 + 被调者的**解析签名**里形参是指针 | 数组实参（从**声明**读数组性）+ **同一翻译单元内被调者的声明**里形参是指针；本单元没声明就沉默 |
| `implicit-array-decay` | —— | （同上，两兄弟） | 改成管**调用之外**的数组到指针隐式转换；不再声明 MISRA 条款 |
| `function-pointer-cast` | 8.2.4 | 任何碰到函数指针的转换 | **恰有一侧**是指针到函数 |
| `pointer-to-integer-cast` | 8.2.7 | 按 kind 常量清单判目标类型 | 按目标类型的**拼写名**判，并把 `uintptr_t` / `intptr_t` 挖掉（它们本来就是指针大小的整数） |
| `variadic-args-used` | 21.10.1 | 可变参函数 / 对可变参函数的调用 | `<cstdarg>` 的**特性**按名字报：`va_start` / `va_arg` / `va_end` / `va_copy` + `va_list` 类型 |
| `unused-function` | 0.2.4 | 只有 `static` | **内部链接**：`static` 或匿名命名空间里的函数 |
| `uninitialized-variable` | 11.6.1 + 11.6.2 | 只认 11.6.2 | 两条都认（11.6.1「变量应当初始化」，11.6.2「值在被赋值前不得被读」） |

### 3.1 7.11.2 的两兄弟：为什么必须拆开

本轮最重要的一次纠正发生在这一对规则上。

`implicit-array-decay`（表达式视角）与 `array-decay-in-arg`（调用视角）在 R272 之前**判的不是同一件事**：

- `implicit-array-decay`：实参**是数组**就报（不看被调者要什么）；
- `array-decay-in-arg`：实参是数组**且被调者的形参是指针**才报。

前者宽、后者窄，所以后者是前者的子集。两者在本轮修好「数组性从声明读」之后，**判据变成了同一个**，于是同一次调用会被两条 id 各报一遍 —— 同一个缺陷被数了两次。

要把它们拆开，得先回答一个问题：**宽判据为什么不成立？**

因为它不成立时才需要看被调者：`process_buf_safe(arr)` 的形参是 `int32_t (&)[16]`（数组的引用），实参**没有**衰减 —— 宽判据会在这条合规实例上报，是误报。所以「被调者的形参」不是可选的补充条件，而是判据成立的前提。

⇒ 结论：宽判据不成立 ⇒ 两条规则的**实例集合必然相同** ⇒ 必须让其中一条改管别的东西。

拆法依据是条款文档本身。`fathom-rules/docs/misra-cpp-2023/section-4.7-standard-conversions.md` 里 7.11.2 写的形状是：

```
nodeType    = IASTFunctionCallExpression
match {
    argument.type matches ".*\[\d+\].*" and
    parameter.type matches ".*\*.*"
}
```

条款文档给的形状是**调用侧**，所以 7.11.2 归 `array-decay-in-arg`（它的分发类型也正是 IASTFunctionCallExpression）。

`implicit-array-decay` 改管**调用之外**的数组到指针转换：数组初始化一个指针、数组赋给指针、指针函数返回数组。转换发生在哪里由语法树说了算，和被调者无关，于是它的实例集合与 `array-decay-in-arg` **没有交集**。

代价：`implicit-array-decay` 不再是任何 MISRA 条款的实现，只留 CWE-120。目录里本来就有 108 条这样的规则（只有 CWE、没有条款），所以这是既有形态，不是新形态。

两条规则都还活着、都还有用例、都还进了 Juliet 基线；它们的 id 一个没改。

### 3.2 `va_arg` 在语法树里不存在

`variadic-args-used` 改成按名字报 `<cstdarg>` 的特性之后，条款 21.10.1 的示例文件上仍然少一个：`va_arg`。

原因是解析层：`va_arg(ap, int)` 的形状与「函数式转换」相同，解析器不认识 `va_arg` 这个类型，于是**整条语句被留成 problem statement**：

```
CPPASTProblemStatement  '(void)va_arg(ap, int);'
```

语法树里没有这个调用 ⇒ 任何只走语法树的规则都看不见它。

处理办法沿用本仓库既有的做法（`break-with-value` 规则对 break 的处理）：规则也分发到 `IASTProblemStatement`，读那条语句的原文，按词边界找 `<cstdarg>` 的特性名。problem statement 的原文就是解析器放弃的那条语句，所以解析器读到了的用法不会被报第二遍。

⇒ 21.10.1 的示例文件上，这条规则现在报 4 处（`va_list`、`va_start`、`va_arg`、`va_end`），与该条款示例里的 4 个特性一一对应。

---

## 4. 解析层的两个洞

### 4.1 include 路径为空 ⇒ 类型解析不出来

`AstParser.parse` 不带 include 路径，所以 `<cstdint>` 里的类型与函数一个都解析不出来：调用 `fscanf` 绑到的是 problem binding，函数签名里的形参类型是 problem type。

⇒ **凡是把类型问题交给类型系统的规则都拿不到答案。** 本仓库的做法是**读「写出来的类型名」**，不读类型系统：`ImplicitConversionToBoolChecker` 与 `LibraryRuleSupport` 的类注释里写的就是这个约定。

本轮新增的两条走类型名判定的规则（`implicit-conversion-from-bool`、`uninitialized-member`）都按这个约定写。

### 4.2 UTF-8 BOM 会让解析器丢掉文件里的第一个声明

本轮实测：文件开头带 UTF-8 BOM 时，CDT 的解析器把**第一个声明整条丢掉**（同一段源码，带 BOM 时 `g` 函数不在语法树里，不带 BOM 时在）。

MISRA 示例语料 179 个文件里没有 BOM（已核）。测量时如果自造样本，要留意这一点 —— 本轮就有一次误判是它造成的：同一段源码，带 BOM 时第一个函数不在语法树里，于是「这条规则为什么不触发」的排查绕了一圈。

---

## 5. 条款归属的重排

| 条款 | 改前认领的规则 | 改后认领的规则 | 为什么 |
|---|---|---|---|
| 7.11.2 | `implicit-array-decay`、`array-to-pointer-cast`、`array-decay-in-arg` | `array-to-pointer-cast`、`array-decay-in-arg` | 条款文档给的形状是调用侧；两兄弟判据重叠，拆开（§3.1） |
| 18.5.1 | `throwing-dtor`、`throw-from-ctor`、`throw-from-dtor`、`throw-from-swap` | `noexcept-throw` | 前四条判据里没有 noexcept 这个前提，在条款示例上全部沉默 |
| 7.0.1 | `implicit-bool` | `implicit-conversion-from-bool` | `implicit-bool` 判的是「转到 bool」，那是 7.0.2 |
| 7.0.2 | —— | `implicit-bool` | 同上 |
| 21.2.2 | `strtok-call`、`cstring-in-std-string` | + `cstring-function-used` | 前两条各管一种形态（strtok、与 std::string 混用），一般形态此前无人管 |
| 11.6.1 | `array-brace-initializer`、`partial-array-init` | `partial-array-init`、`uninitialized-variable` | `array-brace-initializer` 判的是「初始化形式」，条款里没有对应条款；11.6.1 是「变量应当初始化」 |

`fathom-rules/src/main/resources/misra-cpp-2023/misra-cpp-2023-rule-mapping.properties` **没有改**：它是 MISRA C++:2008 编号的另一套映射，AST 规则集运行时不读它（`AstRuleSet.MAPPING_RESOURCE` 只是个常量）。

---

## 6. 订正后的基线

### 6.1 MISRA C++:2023 示例语料

| 项 | R272 | R275 |
|---|---|---|
| rules measured | 214 | 213 |
| exact match | 112 | **120** |
| over-firing | 8 | 10 |
| under-firing | 94 | **83** |
| with FP | 4 | **4** |
| no example | 60 | 59 |

逐条对比（`tmp/r273/diff_baseline.py`）：

**新增的 6 个「规则 × 条款」对**

| 规则 | 条款 | expected | actual | onCompliant |
|---|---|---|---|---|
| `uninitialized-member` | 15.1.4 | 1 | 2 | 0 |
| `noexcept-throw` | 18.5.1 | 1 | 1 | 0 |
| `implicit-conversion-from-bool` | 7.0.1 | 2 | 2 | 0 |
| `cstring-function-used` | 21.2.2 | 1 | 1 | 0 |
| `uninitialized-variable` | 11.6.1 | 1 | 1 | 0 |
| `implicit-bool` | 7.0.2 | 1 | 0 | 0 |

**撤掉的 7 个对**：`array-brace-initializer`/11.6.1、`implicit-array-decay`/7.11.2、`implicit-bool`/7.0.1、`throwing-dtor`/18.5.1、`throw-from-ctor`/18.5.1、`throw-from-dtor`/18.5.1、`throw-from-swap`/18.5.1 —— 全是此前认领了却从不触发的声明。

**变了的 5 个对**：本轮修好的规则，全部从 0 变成命中。

| 规则 | 条款 | R272 | R275 |
|---|---|---|---|
| `array-decay-in-arg` | 7.11.2 | 0 | 1 |
| `function-pointer-cast` | 8.2.4 | 0 | 1 |
| `pointer-to-integer-cast` | 8.2.7 | 0 | 1 |
| `unused-function` | 0.2.4 | 0 | 1 |
| `variadic-args-used` | 21.10.1 | 0 | 4 |

**两个 over-firing 的解释**：基线把「一个标记块」当一个实例，而这两条规则在一个标记块里报多处 —— `uninitialized-member` 在 15.1.4 的那个 struct 里有两个未初始化的成员，`variadic-args-used` 在 21.10.1 的那个函数里用了四个 `<cstdarg>` 特性。两处都是真阳性，不是误报。

### 6.2 Juliet C/C++ v1.3 全语料

```
files=101231 parsed=101231 parseFailed=0 errors=0 bad=4323 good=5891 neutral=91017 findings=1774875
```

与 R272 的同一份语料对比：

| 项 | R272 | R275 |
|---|---|---|
| 扫描文件 | 101231 | 101231 |
| 解析失败 / 抛分错误 | 0 / 0 | 0 / 0 |
| 触发 finding 的文件对 | 1764283 | 1774875 |
| 家族层 TP / FN / FP / TN | 26 / 301 / 0 / 383 | **26 / 301 / 0 / 383** |
| 家族外的 other | 1763082 | 1773674 |

**家族层的四个数一个都没动** —— 家族层是「规则认领的 CWE 家族」与语料 ground truth 的交集。本轮动的规则里只有 `uninitialized-member` 认领了家族（CWE457），而该家族的文件没有 `_bad` / `_good` 命名，四个计数因此都是 0；其余动的规则都不落在有 ground truth 的家族里 ⇒ **没有新增误报，也没有新增漏报**。

逐规则的变化只有 5 条：

| 规则 | R272 | R275 | 说明 |
|---|---|---|---|
| `array-decay-in-arg` | other 1239 | other 892 | 判据改成从**声明**读数组性，并排除字符串字面量 ⇒ 命中的文件变少 |
| `implicit-array-decay` | other 28784 | other 20739 | 判据改成调用之外的隐式转换 |
| `variadic-args-used` | other 60 | other 1680 | 判据改成按名字报 `<cstdarg>` 的特性 ⇒ 命中的文件大幅变多（实测：均匀抽样 1044 个文件里 20 个用了变参特性，外推约 1950 个，与 1680 相符；抽查一个文件，命中的正是 `va_list` / `va_start` / `va_end` 三处真使用） |
| `cstring-function-used` | （新规则） | other 16263 | 无家族 ⇒ 只有活动量 |
| `uninitialized-member` | （新规则） | other 1101 | 家族 CWE457，但该家族的文件没有 `_bad` / `_good` 命名 ⇒ TP/FN/FP/TN 四个数都是 0 |

另有三条规则在这份语料上一次都没触发，因而在基线里连行都没有：`noexcept-throw`（语料里没有 `noexcept` 函数）、`implicit-conversion-from-bool`（语料里几乎没有 bool）、`function-pointer-cast`（语料里没有函数指针强转）。这是语料的性质，不是规则哑火 —— 三条规则在各自条款的示例文件上都是 covered。

### 6.3 逐规则用例这一层

| 项 | 值 |
|---|---|
| rules | 352 |
| test methods scanned | 1712 |
| rules with ≥2 positive cases | 352 |
| rules with ≥2 negative cases | 352 |
| total positive cases | 846 |
| total negative cases | 809 |
| 全量结果 | 1712 通过 / 0 失败 |

本轮新增/改写的用例文件：

| 文件 | 内容 |
|---|---|
| `ArrayDecayRulesTest.java` | 7.11.2 两兄弟的分工：各 2 条正例、2 条反例，外加「两条规则不报同一处」的对拍用例 |
| `CastAndVariadicRulesTest.java` | 8.2.4 / 8.2.7 / 21.10.1 三条修好的规则 |
| `CStringAndUnusedFunctionRulesTest.java` | 21.2.2 新规则与 0.2.4 修好的规则 |
| `ClassBRulesTest.java` | 15.1.4 新规则（含 C 单元沉默、类外构造函数、类类型成员、静态成员） |
| `FunctionRulesTest.java` | 18.5.1 新规则 |

---

## 7. 全规则验收闸门

本轮的闸门从「本轮动过的规则」扩到**全规则**：每条认领了条款的规则，都在**它自己认领的条款的示例文件**上跑一遍，判定为：

| 判定 | 含义 |
|---|---|
| covered | 报出非合规实例，且在合规实例上沉默 |
| outside-only | 只在标记块外触发 |
| compliant-hit | 在合规实例上触发 —— 永远是缺陷 |
| silent | 完全不触发 |
| no-example | 条款没有示例文件 |
| no-clause | 规则不认领任何条款 |

`silent` 本身不算缺陷（一条款可以有多条规则各管一种形态），但**本轮动过的规则必须是 covered**。

本轮的结果：

| 判定 | 数量 |
|---|---|
| covered | 136 |
| silent | 67 |
| outside-only | 6 |
| compliant-hit | 4 |
| no-clause | 141 |
| 检查的「规则 × 条款」对 | 354 |

**本轮动过的 10 条规则（11 个条款对）全部 covered，0 条未覆盖。**

4 条 compliant-hit 都是**本轮没有动过**的规则：

| 规则 | 条款 | 现象 |
|---|---|---|
| `c-style-cast` | 8.2.2 | `(void)x` 这种丢弃式强转也是一次 C 风格转换，条款禁的就是 C 风格转换 —— 判据没错，是语料的合规块里有这种写法 |
| `unused-variable` | 0.2.1 | R272 §2.1 记录过：条款示例文件自身不一致，三个块要「值被读」、一个块要「名字出现」，没有一条判据能同时满足 |
| `logical-and-side-effect` | 8.14.1 | 本轮之前没有被全规则闸门量到（那时的闸门只量本轮动过的规则） |
| `reinterpret-cast-to-pointer` | 8.2.6 | 同上 |

后两条是**这一轮第一次被量到**，不是这一轮弄坏的 —— 它们的实现文件本轮没有改动。

---

## 8. 剩下的

### 8.1 条款认领了，但 finding 落在别的行上（outside-only）

全规则闸门里还有 6 条规则是 `outside-only`：它们**判到了自己的条款**，但 finding 落在语料标记的那一行之外。

| 规则 | 条款 | 语料标的那一行 | 规则报的那一行 | 为什么 |
|---|---|---|---|---|
| `virtual-function-hiding` | 6.4.2 | 隐藏基类函数的那个成员（`void process(int32_t x);`） | 派生类的类声明（`struct Derived : Base {`） | 规则报的是「哪个类藏了基类的函数」，语料标的是「哪个成员藏的」 |
| `setjmp-used` | 21.10.2 | `setjmp(env)` 那一处 | `#include <csetjmp>` | 规则报的是「头文件被引进来了」，语料标的是「设施被用了」 |
| `signal-header-used` | 21.10.3 | `signal(...)` 那一处 | `#include <csignal>` | 同上 |
| `nested-comment` | 5.7.1 | 嵌套的 `/*` 所在的那一行 | 外层注释的起始行 | 规则报的是「这段注释有嵌套」，语料标的是「嵌套发生在哪里」 |
| `line-splice-in-comment` | 5.7.3 | 续行发生的那一行 | 注释的起始行 | 同上 |
| `final-method-non-final` | 13.3.1 | 那个 `final` 方法 | 类声明 | 同 `virtual-function-hiding`；这一条款另有 `override-without-keyword` 认领且是 covered |

⇒ 这一类**不是漏报也不是误报**：规则找到的是同一个弱点，finding 的**位置**与语料标的位置不同。语料标的位置往往更具体（成员、调用点），规则报的位置是构造的起点。把这 6 条的 finding 移到语料标的那一行，是下一步能做的事，本轮没有做 —— 改了要重跑两层基线，而这一类改动不影响 TP / FP / FN。

### 8.2 需要 DFA 或跨文件事实的条款，本轮没有在 AST 侧做

19 条「有示例却无人报」的条款里，下列几条本轮**没有**在 AST 侧做，理由如下：

| 条款 | 为什么不在 AST 侧做 |
|---|---|
| 4.1.3（implementation-defined / unspecified-behaviour） | 条款本身要求「不可判定」的判定 —— 要的是值与路径事实 |
| 19.1.2（预处理指令组） | 指令组在**另一个文件**里打开，判它要跨翻译单元 |
| 19.2.1（include guard 缺失） | 判它要知道这个头文件被谁包含 —— 跨翻译单元 |
| 6.2.4（头文件里的定义） | 同上，要另一个文件 |

### 8.3 语料里没有实例的条款

`19.1.2` / `19.2.1` / `6.2.4` 三条在示例语料里需要 `.h` 文件才有实例，而语料里只有 `.cpp`。

### 8.4 待决问题（id 层面的产品决定）

1. **`implicit-array-decay` 与 `array-decay-in-arg` 的措辞**：现在两条规则各管一种形态、不再重叠，但 id 的字面意思（"in-arg" 与 "implicit"）与分工并不完全对齐 —— `implicit-array-decay` 管的恰恰是调用**之外**的转换，而 `array-decay-in-arg` 管的恰恰是调用**之内**的。要不要改 id、或合并其中一条，是 id 层面的产品决定，本轮没有做。
2. **`uninitialized-member` 的 soundness 分类**：它判的是「没有任何构造函数初始化这个成员」，但成员**最终**的值还取决于对象的创建方式与成员初始化顺序 ⇒ 归为 shape（形状）而不是 sound。
3. **outside-only 那 6 条规则的 finding 位置**：要不要把 finding 从「构造的起点」移到「语料标的那一行」（成员、调用点、嵌套注释的那一行）？这会改 finding 的落点，影响按行归集的报表，但不改变 TP / FP / FN。

### 8.5 已知局限

| 局限 | 影响 |
|---|---|
| `va_arg` 只能从解析器放弃的语句里读出来 | 语法树里没有它；规则只能读 problem statement 的原文 |
| 类型解析不出来（没有 include 路径） | 规则读「写出来的类型名」，看不见的类型一律沉默 |
| `implicit-array-decay` 的判定是形状 | 数组的大小可能用别的方式传过去，规则看不见 |
| `uninitialized-member` 只在 C++ 单元生效 | C 的 struct 成员不在条款的适用范围内 |
| 文件开头的 UTF-8 BOM 会让解析器丢掉第一个声明 | 自造样本时要留意；语料没有这个问题 |
