# R276：把 finding 的落点搬到条款示例标的那一行

R275 收尾时全规则闸门里剩下 6 条 `outside-only`：它们**判到了自己的条款**，但 finding 落在语料标记的那一行之外。本轮处理的就是这个。

「落点」这件事在测量上是硬指标，不是观感问题：

- MISRA 基线判定一个 finding 是不是落在合规实例上，看的是 `f.location().startLine()`（`MisraBaseline.run`）；
- 闸门（`tmp/r276/gate.py`）用同一套区域模型：语料文件里的标记决定哪些行是非合规实例、哪些是合规实例。

⇒ 落点不对，规则在条款示例上就仍然是「只报在标记块外」，闸门永远收不了。

---

## 1. 验收判据

| 项 | 值 |
|---|---|
| 落点改动的规则 | **5**（`nested-comment`、`line-splice-in-comment`、`virtual-function-hiding`、`setjmp-used`、`signal-header-used`） |
| 落点无法对齐的规则 | **1**（`final-method-non-final`，见 §5 —— 前提被证伪，不是落点问题） |
| 条款示例上 outside-only | 6 → **0** |
| 全量 JUnit | **1717 通过 / 0 失败**（R275 为 1712） |
| MISRA 基线 exact match | 120 → **119**（少掉的那一行是 §5 里撤掉的归属，见 §6.1） |
| MISRA 基线 with FP | 4 → **4**（没有新增误报） |
| Juliet 家族层 TP / FN / FP / TN | 26 / 301 / 0 / 383 → **26 / 301 / 0 / 383**（一个数都没动） |
| Juliet 逐规则比对 | 新增 0 / 删除 0 / 变化 0（**一条 finding 都没有多、都没有少**） |
| 全规则验收闸门 | 本轮动过的 5 个条款对全部 covered，outside-only 归零（见 §6.3） |

---

## 2. 语料的标记模型：哪一行才算「实例」

搬落点之前先把判定口径核实了一遍，因为「把 finding 放在标记那一行」并不是一句显然的话。

区域模型在 `MisraBaseline.regions`（`fathom-style/src/main/java/io/github/maijunsec/fathom/style/ast/MisraBaseline.java`）里：

- **独占一行的标记**开启一个块，块一直延伸到下一个标记；块里的行才是这个实例。
- **与代码同一行的标记**标注那段代码，它自己那一行就是实例所在行。
- 文件开头的注释块是抬头，不算标记。

⇒ 有一条细节是本轮核对时才发现的：**独占一行的标记行本身不属于任何块** —— 块从它下面的代码开始。

这条细节决定了每一条规则的落点该往哪儿搬。以 5.7.3 为例：

```
8  // Non-compliant: line-splicing in // comment \      ← 标记独占一行
9  extern int32_t bad;                                  ← 非合规实例在这里开始
10                                                        ← 块到下一个标记为止
11 // Compliant: regular comment                        ← 标记独占一行
12 extern int32_t good;                                  ← 合规实例在这里开始
```

⇒ 非合规行是 **9-10**，合规行是 **12-13**。规则原来报在第 8 行（注释的起始行），第 8 行既不在非合规行也不在合规行 —— 闸门判它 `outside-only`，而它**没有**误报到合规实例上。这就是 R275 §8.1 说的那一类：不是漏报也不是误报，是位置不对。

以 13.3.1 为例则是另一种形状：

```
13     void f();                    // Non-compliant — missing override
```

标记与代码同行 ⇒ **第 13 行就是非合规实例所在行**。

把这两条规则的口径并起来，本轮对每条规则要回答的问题就只有一个：**规则判出来的那件事，在语料里标在哪一行？**

---

## 3. 五条规则的落点改动

| 规则 | 条款 | 改前的落点 | 改后的落点 | 语料标的实例 |
|---|---|---|---|---|
| `nested-comment` | 5.7.1 | 外层块注释的起始行（第 8 行） | 嵌套 `/*` 所在的那一行（第 9 行） | 第 9 行 |
| `line-splice-in-comment` | 5.7.3 | 行注释的起始行（第 8 行） | 续行符拉进来的那一行（第 9 行） | 第 9-10 行 |
| `virtual-function-hiding` | 6.4.2 | 派生类的类声明（第 12 行） | 藏了基类函数的那个成员（第 14 行） | 第 14-16 行 |
| `setjmp-used` | 21.10.2 | `#include <csetjmp>`（第 6 行） | `setjmp(env)` 调用（第 13 行） | 第 10-18 行 |
| `signal-header-used` | 21.10.3 | `#include <csignal>`（第 6 行） | `signal(SIGINT, handler)` 调用（第 13 行） | 第 10-15 行 |

逐条的依据：

### 3.1 `nested-comment` —— 5.7.1

语料标的是**嵌套的开括号那一行**（` * Outer comment /* nested Non-compliant …`）。嵌套的开括号才是出错的地方：它把外层注释截断，让后面的文字被当成代码读。规则原来报在注释的起始行（第 8 行），那一行是「这段注释有问题」的起点，不是「问题在这里」。

### 3.2 `line-splice-in-comment` —— 5.7.3

语料的非合规块是第 9-10 行，也就是**被续行符藏起来的那一行**。规则原来报在注释的起始行（第 8 行），而第 8 行恰恰是标记独占的一行 —— 按 §2 的模型它不属于任何块。续行符的效果是让第 9 行的代码看不见，所以 finding 该落在第 9 行。

### 3.3 `virtual-function-hiding` —— 6.4.2

语料标的是**藏了基类函数的那个成员**（`void process(int32_t x);`）。规则原来报在派生类的类声明上，报的是「哪个类藏了基类的函数」；语料问的是「哪个成员藏的」。成员才是读者要改的那一处。

### 3.4 / 3.5 `setjmp-used` —— 21.10.2、`signal-header-used` —— 21.10.3

两条规则判的都是「标准设施被用了」，而语料标的非合规块是**用这个设施的那段代码**，不是引进头文件的那一行（头文件在第 6 行，在标记块之外）。

⇒ 落点从 include 搬到调用点。

这里带出一个判据问题：**头文件被引进来了、但设施一次也没用**，该怎么办？规则此时报在 include 上 —— 那时 include 就是唯一可报的东西，检测不会因此丢失。两条规则都是「调用优先、include 兜底」。

> 规则 id 一个没改：`setjmp-used` / `signal-header-used` 依旧只在这两种标准头文件被引进时才可能触发，判据的**范围**没有变，变的只是 finding 落在哪里。

---

## 4. 框架改动：按位置报 finding

两条注释规则要报的是**注释里面的一行**，而 AST 里没有节点代表那一行 —— 注释根本不在语法树里（CDT 把它们挂在 translation unit 上）。所以框架补了一小块能力。

### 4.1 `AbstractAstChecker.flag(StyleContext, SourceLocation, String)`

按显式位置报一条 finding，与按节点报的那两个 `flag` 并列。

**移植来源**：Plumb 的 `plumb-style/src/main/java/org/plumb/style/StyleContext.java` 里的
`report(int line, int col, RuleDef rule, String message, RuleDef.Severity severity, String dataflowHead)`
—— Plumb 的 StyleContext 直接收**行号与列号**，收不到节点。Fathom 的 reporter 收的是
`io.github.maijunsec.fathom.tac.ir.SourceLocation`（TAC IR 的类型），所以移植时把 (line, col) 换成 `SourceLocation`，
这是本轮在 TAC 边界上**唯一**的改动。

### 4.2 `StyleContext.lineOf(IASTNode, int)`

给定一个节点所在的文件与一行，造一个指向那一行的位置。文件名取自节点自己，
所以这样落点的 finding 与落在节点上的 finding 指向同一个文件。

AST 规则的位置约定一直是「起始行、列 1..2」（`StyleContext.locationOf` 就是这么造的，
没有真实列号）。本轮只改行号，列保持这个约定不变。

### 4.3 注释里的位置怎么算

两条注释规则读注释的原文（`IASTComment.getComment()` 给出**含分隔符**的全文），
数出目标位置之前有多少个换行，加到注释的起始行上。

两段读法（取原文、起始行、数换行）两条规则都要用，放在 `NestedCommentChecker.java` 里的包级类
`CommentText` —— 与 `LibraryRuleSupport`（在 `CLibraryMixedChecker.java` 里）、
`SourceDeclarations`（在 `ArrayDecayInArgChecker.java` 里）同一个做法：
**不新增文件**，共享代码放在包自己的某个文件里。

---

## 5. 第六条：`final-method-non-final` —— 前提被证伪

R275 §8.1 给这六条列的目标落点里，`final-method-non-final` 写的是「那个 `final` 方法」。本轮核实下来，**这一条搬不了**，原因不是难搬，是搬了会产生缺陷。

### 5.1 语料里没有这条规则的形状

13.3.1 的示例文件（`fathom-rules/docs/misra-cpp-2023/testcases/13.3.1.cpp`）：

```
12 struct Bad : Base {
13     void f();                    // Non-compliant — missing override
14 };
15
16 struct Good : Base {
17     void f() override;           // Compliant
18     void g() final;              // Compliant
19 };
```

- 非合规实例是**第 13 行**：派生类里藏了基类的 `f`，却既没写 `override` 也没写 `final`。
- 这正是 `override-without-keyword` 的形状（该规则在 13.3.1 上本来就是 covered）。
- 这条规则自己报的是**第 18 行**那件事（非 final 类里的 final 方法），而语料把第 18 行标成了 **Compliant**。

### 5.2 条款自己的形状也不含它

条款文档 `fathom-rules/docs/misra-cpp-2023/section-4.13-derived-classes.md` 里 13.3.1 的形状是：

```
nodeType    = IASTMethodDeclaration
match {
    (ancestor.kind == "ClassDeclaration" and ancestor.baseClass.hasMethod(name)) and
    (not (rawSignature matches ".*\\boverride\\b.*" or rawSignature matches ".*\\bfinal\\b.*"))
}
```

即「派生类里藏了基类的函数，就必须写 `override` 或 `final`」。写了 `final` 的成员**满足**这一条 ——
所以语料把第 18 行标成 Compliant 是对的。

⇒ 这条规则**不是 13.3.1 的实现**，13.3.1 属于 `override-without-keyword`
（`virtual-in-final-class` 是它的一个特化：final 类里的虚函数同样躲不过「藏了基类函数」这条判据）。

### 5.3 三条路与本轮的选择

| 做法 | 后果 |
|---|---|
| 把 finding 搬到那个 `final` 方法（第 18 行） | **compliant-hit** —— 规则在语料标为合规的那一行上报。闸门把 compliant-hit 判为必错的缺陷，比现在的 outside-only 更糟 |
| 把规则的判据改成 13.3.1 的形状 | 与 `override-without-keyword` 判同一件事，两条 id 各报一遍 —— R275 刚拆掉的那类重叠 |
| **不再声称实现 13.3.1** | 规则本身、id、CWE-758、判据、落点全都不变，只是不再挂在一个它并不实现的条款下面 |

⇒ 本轮走第三条：`final-method-non-final` 保留规则与 id，只去掉它对 MISRA C++:2023 13.3.1
（以及 2008 的 13-3-1）的归属。

这与 R275 立下的原则是同一条：**一个条款只交给真正实现它的那条规则**。
R275 用这条原则把没人认领的条款补给了对的规则，本轮用它把认错了的条款收回来。

代价是 MISRA 基线少一行（见 §6.1 的表），而这一行原本是「exact match」——
但它量的不是这条规则判得准不准，而是这条规则挂在 13.3.1 上时凑巧报了一次。

这条归属是**一行映射**（`fathom-style/scripts/misra_cpp_2023_rule_map.py` 里的一个条目 +
重新生成 `ast-standards.properties`）。要退回只需把它加回去；规则本身、它的检测、它的 id
一个字都没有动。

---

## 6. 测量

### 6.1 MISRA 示例语料基线

| 项 | R275 | R276 |
|---|---|---|
| rules measured | 213 | **212** |
| exact match | 120 | **119** |
| over-firing | 10 | **10** |
| under-firing | 83 | **83** |
| with FP | 4 | **4** |
| no example | 59 | **59** |

本轮动的 5 条规则，在各自条款的示例文件上（expected / actual / onCompliant）：

| 规则 | 条款 | expected | actual | onCompliant |
|---|---|---|---|---|
| `nested-comment` | 5.7.1 | 1 | 1 | 0 |
| `line-splice-in-comment` | 5.7.3 | 1 | 1 | 0 |
| `virtual-function-hiding` | 6.4.2 | 1 | 1 | 0 |
| `setjmp-used` | 21.10.2 | 1 | 1 | 0 |
| `signal-header-used` | 21.10.3 | 1 | 1 | 0 |

⇒ 五条都是 **1/1 精确命中**，且没有一条落在合规实例上（onCompliant 全是 0）。

唯一的差别是**少了一行**：13.3.1 少了 `final-method-non-final` 那一行（§5）。
那一行原本算「exact match」，但它量的不是这条规则判得准不准 —— 它量的是
「这条规则挂在 13.3.1 上时凑巧报了一次」，而语料把这条规则的形状标成了 Compliant。

**落点改了，条数一个没动**：五条规则的 expected / actual 都与 R275 相同，
因为改的是位置，不是判据。

### 6.2 Juliet 语料基线

| 项 | R275 | R276 |
|---|---|---|
| files / parsed / parseFailed / errors | 101231 / 101231 / 0 / 0 | **同** |
| findings | 1774875 | **1774875** |
| 家族层 TP / FN / FP / TN | 26 / 301 / 0 / 383 | **26 / 301 / 0 / 383** |
| other | 1773674 | **1773674** |
| 逐规则比对（新增 / 删除 / 变化） | —— | **0 / 0 / 0** |

单次耗时 2 283 333 ms（38 分钟，8 线程）。

⇒ 本轮只改落点：**一条 finding 都没有多、都没有少**。哪条规则在哪个文件上触发过，
一模一样 —— 这就是「改落点不影响 TP / FP / FN」的实测证据，而不是推断。

（`signal-header-used` 在 Juliet 上仍是 other=36：引进标准头文件的文件数没变，
只是报的行从 include 挪到了调用点。`setjmp-used` / `nested-comment` /
`line-splice-in-comment` 在这份语料上一次都没触发过，改前改后都没有行。）

### 6.3 全规则验收闸门

闸门口径与 R275 相同（每条认领了条款的规则，都在**它自己认领的条款的示例文件**上跑一遍）：

| 判定 | R275 | R276 |
|---|---|---|
| covered | 136 | **141** |
| outside-only | 6 | **0** |
| compliant-hit | 4 | **4** |
| silent | 67 | **67** |
| no-clause | 141 | **142** |
| 检查的「规则 × 条款」对 | 354 | **354** |

本轮动的 5 条规则（5 个条款对）**全部 covered，0 条未覆盖**。

R275 剩下的 6 条 outside-only 现在是这样收的：

| 规则 | 条款 | R275 | R276 |
|---|---|---|---|
| `nested-comment` | 5.7.1 | outside-only | **covered** |
| `line-splice-in-comment` | 5.7.3 | outside-only | **covered** |
| `virtual-function-hiding` | 6.4.2 | outside-only | **covered** |
| `setjmp-used` | 21.10.2 | outside-only | **covered** |
| `signal-header-used` | 21.10.3 | outside-only | **covered** |
| `final-method-non-final` | 13.3.1 | outside-only | **no-clause**（不再认领该条款，见 §5） |

4 条 compliant-hit 与 R275 相同，都是**本轮没有动过**的规则：
`c-style-cast`（8.2.2）、`logical-and-side-effect`（8.14.1）、
`reinterpret-cast-to-pointer`（8.2.6）、`unused-variable`（0.2.1）。
R275 §7 已经逐条记过原因，本轮它们一行未动。

### 6.4 逐规则用例这一层

| 项 | 值 |
|---|---|
| 全量结果 | **1717 通过 / 0 失败**（R275 为 1712） |

本轮新增 5 条用例，全部是**落点**的断言（哪一行报，而不是报不报）：

| 文件 | 新增用例 |
|---|---|
| `LexicalRulesTest.java` | `nestedComment_reportsTheLineOfTheNestedOpener`、`lineSpliceInComment_reportsTheLineTheSpliceHides`；两条 `matchesMisraExample` 各加一条「落点行」断言 |
| `ClassRulesTest.java` | `virtualFunctionHiding_reportsTheMemberThatConceals`；`matchesMisraExample` 加落点断言 |
| `LibraryRulesTest.java` | `setjmpUsed_reportsTheCallAndNotTheInclude`、`signalHeaderUsed_reportsTheCallAndNotTheInclude`；两条 `flagsTheInclude` 改成断言落点行（include 兜底路径）；两条 `matchesMisraExample` 加落点断言 |

落点断言不写死行号，而是用「语料里那一行长什么样」反查行号
（`lineOf(src, "/* nested")`），这样语料改了行号，用例不用改。

---

## 7. 已知局限

| 局限 | 影响 |
|---|---|
| `setjmp-used` / `signal-header-used` 报的是 CDT 解析出来的那个调用 | 解析器把 `setjmp(env)` 读成**声明**（`env` 不是它认识的变量名时）时，跳就没有调用节点可报，规则回落到 include 上。语料里 `jmp_buf env;` 已声明，所以示例文件上落点是对的 |
| 落点只改行号，不改列号 | AST 规则的位置约定一直是「起始行、列 1..2」，本轮保持不变 |
| 注释规则的位置靠数换行算出来 | 注释原文与文件原文在换行上必须一致；CDT 给的注释原文就是文件原文，所以一致 |
| 闸门只量「规则 × 条款」的落点 | 一条规则在**别的**文件上的落点是否也合适，闸门量不到 |

---

## 8. 待决问题

1. **`final-method-non-final` 这个判据本身是否成立**：它现在只留 CWE-758。它的两种命中情形，一
   种（final 方法覆盖继承来的虚函数、而类不是 final）是合法的 C++ 惯用法 —— `final` 在那里表示
   「派生类不许再替换这个方法」；另一种（final 方法不覆盖任何东西）是非法 C++（`final` 只能用在
   虚函数上）。也就是说这条规则目前**没有干净的真正例**。改判据是规则语义的产品决定，本轮没有做。
2. **`virtual-in-final-class` 与 13.3.1 的关系**：它现在认领 13.3.1，但在示例文件上 silent（那个文件里
   没有 final 类）。它是 13.3.1 形状的一个特化，归属成立；只是没有实例可报。
3. **落点与按行归集的报表**：本轮改了 5 条规则的落点，任何按行号聚合 finding 的报表都会跟着变。
   这是本轮唯一的**外部可见**变化 —— TP / FP / FN 一个没动。
