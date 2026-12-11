# R271：AST 风格模块的规则复查

- 日期：2026-12-11
- 触发：用户指令 ——「再次 check 实现的规则，可以用 ast 实现的用 ast 实现，不然就用 dfa 实现」
- 范围：`fathom-style` 的 348 条规则；DFA 那条任务的模块一个字没动
- 结论：**四处缺陷**（三处在量测、一处在规则）、**六处 CWE 归属错误**、
  **63 条规则需要值或流事实**（其中 16 条连形态判据都给不出，只能交回 DFA 那条任务）

> **后续**：本报告第 5.1 节的 28 条 BROKEN 规则与第 5.2 节的 7 处 checker 行为异常，
> 已在 [R272](R272-AST-STYLE-RULE-REPAIR-2026-12-11.md) 里处理。第 5.1 节保留原样，
> 作为「改之前判的是什么」的记录；第 5.2 节同理。

## 1. 复查怎么做

| 层 | 方法 | 证据 |
|---|---|---|
| 量测口径 | 读基线实现本身，再用探针复现 | `MisraBaseline.run` 的逐行代码 + 一个只跑一条规则的探针 |
| 真值 | 把语料的标记写法统计出来，抽样人工核对 | 179 个示例文件里 **426 个标记，203 个（47%）单独占行** |
| 规则 | 逐条读实现，对照它认领的条款原文与条款示例 | 每条判定带条款文本或示例文件名 |
| 边界 | 按 CWE 号与 DFA 已注册的 checker 求交集 | `DefaultCheckerRegistry.all()` 的 45 个 checker |
| 用例 | 每条规则至少 2 个正例 + 2 个反例，闸门守住 | `RuleCaseCoverageTest` |

**量测分两层，主次分明**：

| 层 | 作用 | 规模 |
|---|---|---|
| 逐规则用例 | 每条规则的判据本身对不对 | 348 条规则 × ≥4 个用例，跑一遍二十来秒 |
| 语料量测 | 规则集整体在真实代码上的表现 | MISRA 179 个示例文件 / Juliet 全语料 |

主层是逐规则用例，理由是它**逐条**回答「这条规则判的是不是它认领的那件事」；
语料层回答「规则集整体在真实代码上表现如何」，它抓的是逐条用例抓不到的东西
（规则之间的互相干扰、解析层的限制、真实代码里的分布）。两层缺一不可，但只有逐规则用例
能给出**每条规则**的结论。

判定分三类：

- **AST** —— 判定只看语法树：节点的形状、文本、同 TU 内可见的声明、语句的语法顺序。
- **SHAPE** —— 规则判的是某个弱点**常见的形态**，而弱点的真判定要一个值或流事实
  （「这块内存到底有没有被释放」「这个变量到底有没有被读过」）。规则本身是站得住的启发式，
  但它的结论不是那个弱点的结论。
- **DFA** —— 判定在语法树上根本做不出来：触发条件是**值**、**别名**、**路径条件**，
  或者来自**另一个函数／另一个翻译单元**的事实。

**BROKEN** 不是这四类之一 —— 它是「规则判的不是它认领的条款」，需要改实现，留一轮。

## 2. 查出来的四处缺陷

三处是**尺子**的问题，一处是**规则**的问题。尺子的三处更要紧：
尺子不准的时候，「规则有多差」这个判断本身就是错的。

### 2.1 量测：同一章节的规则之间串味

`MisraBaseline` 在**文件**循环外建了一个 `StyleContext`，却在**规则**循环内读 `ctx.findings()`。
那个列表是**累积**的 —— 于是同一章节里，第一条产出 findings 的规则之后，每一条规则都把
前面规则的 findings 算成自己的。

9.4.2 有 9 条规则认领，量出来是这样：

| 规则 | 自己产出 | 基线记的 |
|---|---|---|
| `duplicate-case-label` | 0 | 0 |
| `case-outside-switch` | 0 | 0 |
| `switch-fallthrough` | 1 | 1 |
| `empty-switch` | **0** | **1** |
| `default-not-first-or-last` | **0** | **1** |
| `switch-single-clause` | **0** | **1** |
| `switch-missing-default` | **0** | **1** |
| `case-in-nested-block` | **0** | **1** |
| `missing-default-case` | **0** | **1** |
| `omitted-break` | 1 | **2** |

⇒ 修法：每条规则跑在自己的 context 上，量到的才是这条规则自己的 findings。

### 2.2 量测：真值数错，误报轴只看得见单行

实例计数只接受「标记与代码同行」的写法。语料里两种写法都有：

```cpp
// Non-compliant: type alias declared but never used
using UnusedAlias = int32_t;
```

这种「题注」单独占一行，引入它下面那一块代码 —— 而 **426 个标记里有 203 个（47%）** 是这种写法，
于是这些实例**一个都没被数**。合规侧同样只收标记所在**单行**，落在合规**代码块**里的 findings
不算误报 —— 误报轴是半盲的。

⇒ 修法：把文件切成**块**。标记单独占一行 ⇒ 题注，引出它下面那一块，那一块延伸到下一个题注；
标记与代码同行 ⇒ 行内标记，在题注块内它细化的是同一个构造，不另计一个实例；不在题注块内，
它自己就是一个实例。文件头的连续注释块是**标题**不是标记（标题里是条款原文，
而条款原文常含 "compliant" 一词 —— 179 个文件里 81 个如此）。

NC 块可以没有代码（例如 19.2.1 演示「缺少 include guard」），所以实例数 = NC 区域数，
不要求含代码。

这个模型写了两遍：Java（在基线里）和 Python（独立脚本），**179 个文件逐个比对，零分歧**。
全语料实测 **226 个非合规实例 / 199 个合规实例**。

### 2.3 规则：`local-var-hiding` 看不见文件作用域

MISRA 6.4.1「内层作用域不得遮蔽外层作用域变量」的示例遮蔽的是**文件作用域**变量：

```cpp
int32_t count = 0;         // 文件作用域
void f() {
    if (local > 0) {
        int32_t count = 2; // 非合规：遮蔽了外层的 count
    }
}
```

而规则只看两种外层作用域：函数的**形参**，和**外层块**里先声明的名字。文件作用域根本不在眼里，
所以它在条款自己的示例上一声不吭。

⇒ 修法：外层作用域再加上**命名空间作用域**与**翻译单元作用域**。修完在 6.4.1 的示例上
精确命中那一行，合规的两处不报。

### 2.4 量测：Juliet 基线自己不确定 —— 同一份语料，三次跑，三张表

这一处不是规则的问题，是**尺子**的问题，而且它比前两处更危险：前两处让数字**偏**，
这一处让数字**每次跑都不一样**。

| 跑 | 代码 | 表头 `findings` | 逐规则表 |
|---|---|---|---|
| A | R270 提交时的代码 | 1589049 | 表一 |
| B | 本轮工作树（改动前） | 1589049 | 表二：与表一有 4 条不同 |
| C | **已提交的 HEAD 单独编一份** | 1589049 | 表三：与表二有 32 条不同 |

三次的总数一模一样，逐规则却每条差 1~2 个文件。

**根因**：`AstCorpusBaseline` 的 `scores` 是一个 `TreeMap`，而 8 个工作线程并发对它
`computeIfAbsent`。`TreeMap` 不是线程安全的，并发结构修改会损坏树 —— 轻则**丢一条规则的分数**
（那条规则后面的计数全部归零），重则插入抛 `ConcurrentModificationException`，
**那个文件的计分整个被丢掉**。

两处细节对上了这个诊断：

- **为什么总数不变** —— 表头的 `findings` 走的是另一条路径（每个文件上触发过的规则数），
  它不经过 `scores`。
- **为什么正好是「每条规则少 1」** —— 抛异常的那个文件被 `catch (RuntimeException)` 吞掉，
  只留下一个 `errors++` 计数。丢一个文件，就是每条规则各少 1。
- **为什么有的跑是 `errors=0`** —— 树损坏是时序事件，那一次没赶上就没事，
  于是那一跑多算了那个文件，三十二条规则各多 1。

⇒ 修法：`scores` 换成 `ConcurrentHashMap`（`computeIfAbsent` 是原子的），报告按 rule id
排序打印（顺序不再依赖 map 的实现），并且把计分失败的**文件和原因**记进报告 ——
一个不带原因的计数，是没人能据以行动的数。

修完用同一份语料、同样 8 个线程连跑两次，两张表**逐行相同**；而且它与 HEAD 那一次
（恰好没撞上竞争、`errors=0` 的那一次）也**逐行相同** —— 也就是说修完之后，每次跑都得到
「没有文件被丢」的那一份量测。

后来按要求**不再重复全语料量测**，这条性质改由两样东西守着：

- `AstCorpusBaselineTest` 的三个闸门 —— 分数表必须是并发 map；
  **1 个线程与 4 个线程量出来的表必须逐行相同**；同一份语料连跑两次必须逐行相同。
- 逐规则用例这一层（见下）。

### 2.5 表里看不见的那部分触发

顺带记一件量测口径的事：表头的 `findings` 与表内 `TP+FP+other` 的和**不相等**，
差 **1194**。差掉的那部分是「规则在**自己家族**的文件上触发、而那个文件的真值既不是 bad
也不是 good」的那些触发 —— 四个列都记不到它。表因此只看得见**有真值可比**的那部分触发。
这不是错，但引用数字时要说清是哪一个。

## 3. 六处 CWE 归属错误

规则源码不写规范号，规范归属全在映射里 —— 所以映射错了，规则就在替一个它没实现的弱点说话。
逐条对过 CWE 原文后改了六处：

| 规则 | 原归属 | 改成 | 依据 |
|---|---|---|---|
| `dangling-else` | CWE-481 | CWE-398 | CWE-481 是「Assigning instead of Comparing」，else 挂错分支与赋值/比较无关 |
| `null-statement` | CWE-481 | CWE-398 | 同上 |
| `increment-in-condition` | CWE-481 | CWE-398 | 同上 |
| `if-without-else` | CWE-561 | CWE-398 | CWE-561 是「Dead Code」，缺 else 分支不是死代码 |
| `single-point-of-exit` | CWE-561 | CWE-398 | 同上 |
| `multiple-break-in-loop` | CWE-561 | CWE-398 | 同上 |

CWE-398「Code Quality」是通用类，本模块已有 20 条规则用它。改完生成的文件只动了 6 行，
规则目录表一行没动。

## 4. AST 与 DFA 的边界

### 4.1 判据

一个弱点的真判定需要**值**或**流**事实时，AST 侧能做的是判它的**形态**。
形态规则不是错的规则，但它的结论不是那个弱点的结论 —— 读 findings 的人必须知道这一点。

### 4.2 重叠面

按 CWE 号与 DFA 已注册的 checker 求交集：**48 条** AST 规则与某个 DFA checker 认领同一个 CWE。
其中 **63 条**的判定真的需要值或流事实，其余的判定在语法树上就是完整的，两个模块是**两个独立探测器**，不是同一个探测器的强弱两版。

### 4.3 移交 DFA 那条任务的清单

下面这些规则，判定需要 DFA 才有的事实。**AST 侧保留形态级实现**（它不误报，
且形态本身就是有用的信号），但真判定归 DFA。

| 规则 | 判定需要的事实 | DFA 侧已有的 checker |
|---|---|---|
| `array-decay-in-arg` | The declared parameter type of the callee, which for a library call lives in a header the parser does not read. | **没有** |
| `ctime-pointer-reuse` | that the pointer used after the second call is the one the first call returned; the sites are matched by name, so the verdict needs an alias fact. | **没有** |
| `double-free` | that both releases target the same block; the sites are matched by name, so the verdict needs an alias fact. | the same pointer freed twice |
| `exit-path-no-return` | whether a path through the function actually reaches its end; the walk treats a loop that may end, a goto and a try block as fall-through paths, so the verdict needs path-sensitive control flow. | **没有** |
| `file-not-freed` | whether the handle is released on every path out of the function; the rule sees only the function's own subtree and matches the handle by name. | **没有** |
| `free-non-heap` | the provenance of the pointer at the release site; the rule classifies only the initialiser and stays silent when the origin cannot be told. | free applied to a pointer that did not come from the allocator |
| `fstream-positioning` | that the read and the write are on the same stream object; the sites are matched by name, so the verdict needs an alias fact. | **没有** |
| `implicit-conversion-arg` | The declared parameter type of the callee, which for a library call lives in a header the parser does not read. | **没有** |
| `implicit-conversion-overload` | The complete overload set of the called function, which is spread over several translation units. | **没有** |
| `implicit-conversion-template` | The parameter list of the template declaration, which normally lives in a header the parser does not read. | **没有** |
| `implicit-pointer` | The type expected at the use site; for a call argument that is the callee's declared parameter type from another translation unit. | **没有** |
| `memory-leak` | whether the block is released on some path out of the function or escapes through the return; the rule matches the pointer by name and sees only the function's own subtree. | allocated block that is never freed |
| `missing-return` | whether every path through the function returns; endsWithReturn accepts only a trailing return, an if-else whose two branches return, or a label that ends in a return | **没有** |
| `moved-from-state` | that the later use reads the moved-from object; the two sites are matched by name, so the verdict needs a value-flow fact. | use of an object after it has been moved from |
| `no-recursion` | the call graph of the program; longer cycles and calls through a function pointer, a virtual dispatch or a qualified name are not resolved. | function that calls itself |
| `use-after-free` | that the later use refers to the object whose lifetime the release ended; the two sites are matched by name, so the verdict needs an alias fact. | pointer used after it was freed |

⇒ 带 checker 的 6 条是**同一个弱点的两个探测器**：DFA 侧已经有实现，AST 侧这份是
形态级替身，移交过去是「对账」而不是「从零做」。标 **没有** 的 10 条，DFA 侧目前也
没有对应的 checker —— 那是需要**新建**的。

### 4.4 形态级（SHAPE）规则的清单

这些规则的判定是**弱点的常见形态**，不是弱点本身：

| 规则 | 差的那个事实 |
|---|---|
| `abort-call` | that the callee is the standard library's abort; the decision is the callee's name. |
| `atof-call` | that the callee is the standard library's atof; the decision is the callee's name. |
| `atoi-family-call` | that the callee is the standard library's conversion routine; the decision is the callee's name. |
| `bsearch-qsort-used` | that the callee is the standard library's routine; the decision is the callee's name. |
| `cin-unbounded` | the width the stream carries at that point, which the syntax tree does not hold |
| `commented-out-code` | that the commented-out text parses as code; the decision is made from keyword, type name and terminator patterns in the comment text. |
| `cstring-in-std-string` | the resolved type of the argument expression; the rule reads the declared type name of the variable instead, because the parser does not read headers. |
| `data-race` | Whether the accesses can actually run concurrently, i.e. a thread and happens-before model that one translation unit does not carry. |
| `directive-in-macro-arg` | whether the directive-like token sits in an argument at a call site; the rule scans the macro's replacement list, while the clause speaks about a macro argument. |
| `else-without-endif` | the inclusion context of the file, that is whether the group was opened in another file; a per-file rule cannot see it. |
| `enum-duplicate-value` | the value of an enumerator whose initialiser is not an integer literal, which the rule has to treat as unknown |
| `evaluation-order-side-effect` | Whether the operands' values actually depend on the unspecified evaluation order. |
| `exit-call` | that the callee is the standard library's exit; the decision is the callee's name. |
| `format-string` | whether the format argument carries attacker-controlled data, which the syntax tree does not hold |
| `getenv-call` | the resolved type of the variable the result is bound to; the rule reads the declared type name instead, because the parser does not read headers. |
| `improper-cleanup` | a release that reaches the return on every path |
| `inconsistent-return-type` | the resolved type of the returned expression and of the declared return type; the rule compares only the kind of a type and stays silent on unresolved types, which is why it cannot fire on the 9.6.5 instance (int32_t is unknown because the header is not read). |
| `incorrect-return-check` | that the callee is one of the routines of that convention; the decision is the callee's name. |
| `initializer-local-reference` | the storage duration of the object the address is stored into; the rule accepts only file scope targets, so a static local or a member that outlives the local is not covered. |
| `ldap-injection` | whether the concatenated parts carry attacker-controlled data, which the syntax tree does not hold |
| `least-privilege-violation` | a privilege restore that follows on every path |
| `missing-required-crypto-step` | an update and final pair that completes the cipher operation on the path |
| `new-delete-mismatch` | Which allocation the deleted pointer actually refers to, i.e. an aliasing and flow fact. |
| `new-without-delete` | Whether the allocation is in fact released on some path, i.e. a flow and aliasing fact across functions. |
| `nonconst-ref-temporary` | the parameter type of the callee for calls into functions declared outside the translation unit; only declarations visible in the same unit are used. |
| `plaintext-password-storage` | that the stored value is the plaintext secret, which the syntax tree does not hold |
| `return-local-pointer` | the storage duration of the object a returned pointer refers to; the rule recognises only a directly named local, so an address that reaches the return through another local is not covered. |
| `return-local-reference` | the storage duration of the object a returned reference refers to; the rule recognises only a directly named local. |
| `return-value-unused` | the return type of a callee declared in an included header; the parser does not read headers, so those calls are reported without knowing whether they return a value. |
| `sensitive-data-not-cleared` | a clearing call that reaches the release on every path |
| `setlocale-multithreaded` | that the callee is the standard library's setlocale and, for the other half of clause 25.5.1, that the call is the locale global function; the rule matches the name only, so it is silent on the std::locale::global instance. |
| `shift-negative-operand` | The runtime value of the shift amount; only a negative literal is recognised today. |
| `shift-out-of-range` | The runtime value of the shift amount; only a literal amount is recognised today. |
| `stdio-used` | that the callee is the standard library's routine; the decision is the callee's name. |
| `stdlib-alloc-used` | that the callee is the standard library's allocator; the decision is the callee's name. |
| `strtok-call` | that the callee is the standard library's strtok and one of the whole family of C string handling routines clause 21.2.2 names; the rule matches one name, so it is silent on the clause's own strcmp instance. |
| `system-call` | that the callee is the standard library's system; the decision is the callee's name. |
| `time-functions-used` | that the callee is the standard library's routine; the decision is the callee's name. |
| `unchecked-malloc` | a null test that dominates the dereference on every path |
| `unchecked-return-value` | that the callee is a routine whose failure is reported through the return value; the decision is the callee's name against a fixed table. |
| `uninitialized-variable` | a write that reaches the read on every path |
| `unnecessary-local-write` | whether the value the write produces is read on some path; the rule matches the events by name, so it cannot tell a local from another one of the same name |
| `unnecessary-parameter-write` | whether the value the parameter holds after the write is read on some path; the rule counts the uses of the name, so it cannot tell the parameter from a local of the same name |
| `unused-function` | internal linkage as a property of the declaration; only the static storage class counts, so a function in an anonymous namespace is left out and the rule is silent on the 0.2.4 instance. |
| `unverified-password-change` | a verification that precedes the change on every path |
| `variable-as-argument` | the declared parameter type of the callee; only functions declared in the same translation unit are known. |
| `variadic-args-used` | whether the callee is variadic; only the functions declared in the same translation unit are known to be. |

## 5. 逐条判定

| 包 | 条数 | AST | SHAPE | DFA | BROKEN |
|---|---|---|---|---|---|
| lexical | 22 | 21 | 0 | 0 | 1 |
| declaration | 37 | 31 | 1 | 0 | 5 |
| statement | 41 | 35 | 2 | 1 | 3 |
| expression | 43 | 35 | 3 | 5 | 0 |
| class | 48 | 39 | 3 | 0 | 6 |
| function | 22 | 8 | 9 | 2 | 3 |
| preprocessor | 27 | 23 | 3 | 0 | 1 |
| library | 39 | 10 | 15 | 8 | 6 |
| quality | 32 | 27 | 2 | 0 | 3 |
| security | 37 | 28 | 9 | 0 | 0 |
| **合计** | **348** | **257** | **47** | **16** | **28** |

### 5.1 BROKEN：规则判的不是它认领的条款

这些规则条款归属成立，但判据与条款对不上。本轮只记录不改实现（改判据要逐条重写并重跑基线，
留下一轮）。

| 规则 | 认领的条款 | 规则实际判什么 | 怎么修 |
|---|---|---|---|
| `array-parameter-size` | 11.3.1 | Reports an array parameter that is declared without a size. | The rule reports an unsized array parameter, but such a parameter decays to a pointer and is not a variable of array type, so the rule never decides clause 11.3.1 and is silent on the clause's own instance (int32_t buf[10] in 11.3.1.cpp). Report every variable declaration of array type instead. |
| `assert-side-effects` | 22.3.1 | Reports an assert call whose argument contains a function call. | Clause 22.3.1 forbids the assert macro with a constant expression; the rule looks for a call inside the assertion instead, so it is silent on the clause's own instance assert(true). Detect whether the controlling expression of the assertion is a constant expression. |
| `bitfield-inappropriate-type` | 12.2.2 | Reports a bit-field whose declared type is not an integer type. | Clause 12.2.2 rejects a signed bit-field, but isIntegerType accepts t_int, so the clause's own instance signed int flag : 1; is never reported. Report a bit-field whose type is signed or plain int, and keep unsigned and bool. |
| `catch-all-no-rethrow` | 18.3.1 | Reports a catch-all handler whose body contains no throw. | Clause 18.3.1 asks for at least one catch-all handler, so report a function whose handlers contain no catch-all; today the rule reports the catch-all that is present, which is the compliant instance in 18.3.1.cpp. |
| `constant-condition` | 0.0.2 | Reports a controlling expression that is a literal; on 0.0.2.cpp it fires on the compliant while(true) that has a break and misses the marked invariant if. | match an invariant condition such as a constexpr comparison, and leave a constant loop condition that can exit alone |
| `cstdio-mixed` | 30.0.1 | Reports a translation unit that includes the C header stdio.h and uses one of the standard C++ stream objects. | Clause 30.0.1 forbids the C input/output functions; mixing two interfaces is a different property, and the clause's own instance (a cstdio include with std::scanf) cannot make the rule fire. Leave the detection of the C I/O calls to stdio-used and re-map this rule to a clause about mixing. |
| `declaration-after-statement` | 6.0.1 | Reports a declaration that comes after a statement in the same block. | Clause 6.0.1 is about a declaration that shares a line with code, and the rule only walks the statements of a block, so it cannot see the clause's own instance extern int32_t f();. Report a declaration whose declarator list mixes a declaration with a call on one line. |
| `delete-overload` | 21.6.4 | Reports every global operator delete definition, sized or unsized. | Clause 21.6.4 requires the sized and the unsized form to be defined together; report only when exactly one of the two is defined, because today the rule reports the compliant pair. |
| `dtor-union-like` | 12.3.1 | Reports a union-like class that declares a destructor. | Clause 12.3.1 bans the union keyword itself; report every union declaration, because the rule can never fire on the clause's own instance union Bad, which has no destructor. |
| `dynamic-exception-spec` | 18.4.1 | Reports a function declarator whose raw signature matches a throw(...) dynamic exception specification. | Clause 18.4.1 asks for noexcept on exception-unfriendly functions; the rule looks for the removed throw(...) form instead, so it is silent on the clause's own instance (a swap without noexcept in 18.4.1.cpp). Decide whether a function can throw and require noexcept. |
| `else-after-else` | 19.1.2 | Reports a conditional-compilation group that holds more than one else directive. | Clause 19.1.2 asks that the else, elif and endif of a group sit in the same file as their if; a second else in one group is a preprocessor error, a different property, and the rule is silent on the clause's instance. |
| `exception-spec` | 18.4.1 | Reports a function with a dynamic exception specification such as throw(int). | Clause 18.4.1 requires exception-unfriendly functions to be noexcept; the rule never inspects noexcept, so it cannot decide the clause and stays silent on the swap without noexcept in 18.4.1.cpp. |
| `expression-always-true` | 0.0.2 | Reports a controlling expression that is a true literal, a non-zero literal or a comparison of identical operand text; on 0.0.2.cpp it fires on the compliant while(true) and misses the marked constexpr comparison. | compare a constexpr or otherwise invariant condition instead of a literal one, and leave the compliant constant loop condition alone |
| `extern-c-in-implementation` | 6.5.1 | Reports an extern "C" linkage specification in a file that is not a header. | Clause 6.5.1 is about a function or object with external linkage that is not introduced in a header, and the rule matches only ICPPASTLinkageSpecification, so it never sees the clause's own instance external_helper(). Report every external-linkage function or object that is defined in a non-header file. |
| `global-new-delete` | 21.6.4 | Reports the presence of a global operator new or operator delete replacement. | Clause 21.6.4 concerns the pairing of the sized and the unsized global operator delete; report only when one of the two is missing, because today every global replacement operator is reported. |
| `identifier-leading-underscore` | 5.10.1 | Reports every declared identifier whose name starts with an underscore. | Clause 5.10.1 allows a single leading underscore in front of a lowercase letter, and the rule reports the example's own compliant name _counter. Report only the reserved forms, a leading double underscore or an underscore followed by an uppercase letter. |
| `implicit-copy-assignment` | 15.0.1 | Reports a class that declares a copy constructor or a destructor but no copy assignment operator. | Also report a class that owns a raw pointer and declares no copy assignment at all: that is the non-compliant instance in 15.0.1.cpp, and the implementation skips it because it requires a copy constructor or destructor to be present. |
| `incorrect-number-of-arguments` | 8.2.11 | Reports a call whose argument count does not fit the parameter count of a function declared in the same translation unit. | Clause 8.2.11 constrains the type of an argument passed through an ellipsis, not the number of arguments; the clause's own instance vaf(1, s) has the correct count, so the rule is silent on it while variable-as-argument implements the clause and matches exactly. Implement the ellipsis argument type check here and drop the count check. |
| `invariant-controlling-expression` | 0.0.2 | Reports a loop whose controlling expression reads no identifier, or reads only identifiers the body never writes. | The rule reports the example's own compliant loop while (true) { if (n <= 0) break; --n; } and misses the clause's other instance if (LIMIT > 0). Decide whether the controlling expression is constant, and let a body that can break leave the loop. |
| `localeconv-call` | 25.5.2 | Reports a call to the free function named localeconv. | Clause 25.5.2 constrains the const-qualification of the pointer that localeconv, getenv, setlocale or strerror return, and it allows the call itself; the rule reports the call, so it is silent on the clause's own instance (char* p = getenv("PATH")). Check the qualifiers of the pointer the result is bound to. |
| `loop-floating-counter` | 0.3.1 | Reports a loop whose counter or whose condition carries a floating type. | Clause 0.3.1 is about a direct equality comparison on floating values, which the rule never inspects, so it is silent on both instances of 0.3.1.cpp. Report an equality comparison whose operands are floating. |
| `mutating-overlapping-range` | 28.3.1 | Reports a mutating algorithm applied to a container that an enclosing range-based for loop ranges over. | Clause 28.3.1 forbids a predicate with a persistent side effect; mutating a container that a loop ranges over is a different property, and the clause's own instance (std::partition with a side-effecting predicate, outside any loop) cannot make the rule fire. Detect a predicate whose body changes state. |
| `pointer-nesting-depth` | 11.3.2 | Reports a type id whose declarator chain holds more than two pointer levels. | The checker registers IASTTypeId, but the clause is about the declaration of an object, so the example's int32_t*** bad; is a simple declaration and no type id is ever visited. Walk the declarator chain of a simple declaration instead. |
| `predicated-count` | 28.3.1 | Reports a call to std::count_if whose predicate is a lambda whose body is a single return of true. | Clause 28.3.1 forbids a predicate with a persistent side effect; a constant-true predicate has no side effect, so the rule reports code the clause allows and is silent on the clause's own instance. Detect a predicate whose body changes state. |
| `predicated-find` | 28.3.1 | Reports a call to std::find_if whose predicate is a lambda whose body is a single return of true. | Clause 28.3.1 forbids a predicate with a persistent side effect; a constant-true predicate has no side effect, so the rule reports code the clause allows and is silent on the clause's own instance. Detect a predicate whose body changes state. |
| `redundant-parentheses` | 8.0.1 | Reports parentheses that can be dropped without changing the meaning. | Clause 8.0.1 wants parentheses where the precedence is ambiguous, and isRedundant reports the opposite, so the clause's own instance return a + b * c; is never reported. Report a mixed-precedence expression that carries no parentheses. |
| `static-at-namespace-scope` | 6.5.2 | Reports a static declaration at namespace scope. | Clause 6.5.2 wants the internal linkage to be specified, and static is the compliant form, so the rule reports the opposite of the clause and misses the clause's own instance namespace app { int32_t exposed() }. Report the namespace-scope entities that carry neither static nor an unnamed namespace. |
| `unused-variable` | 0.2.1 | Reports a local variable that is never read, counting any reference including a cast-to-void discard as a read; on 0.2.1.cpp it reports neither marked instance. | count only a reference that uses the value, so that a cast-to-void discard and a loop counter read by its own condition count as unused |

### 5.2 写用例时顺带查到的 checker 行为异常

逐条规则写用例时，每个用例都要先弄清这条规则**到底在什么上会响**，于是又暴露了一批
checker 本身的问题。这些不是「判据与条款对不上」，是**实现里的洞**与**解析层的限制**：

| checker | 现象 | 后果 |
|---|---|---|
| `ImplicitPointerConversionChecker` | 实参位置不解析被调函数的形参类型 | 放在调用点的指针转换用例**永远不可能**是正例 —— 那条路径是死的 |
| `InappropriateOperandTypeChecker` | 只覆盖 `&`、`^`、`|`、`%` | `5 / d` 这类算术不报，条款想管的「不合适的操作数类型」少了一半 |
| `ArrayToPointerCastChecker` | 指针→数组那一支走不到 | CDT 把 `(int[3])p` 的**操作数与目标类型都**解析成 `int *`（转换里的数组 type-id 不生效），所以没有转换能带着数组目标类型 |
| `CastToInappropriateTypeChecker` / `IntegerToPointerCastChecker` / `PointerToIntegerCastChecker` | 整型清单里只有 `eInt`、`eInt128`、`eChar`、`eChar8`、`eWChar`、`eChar16`、`eChar32`，**没有 `long` / `short` / `unsigned`** | `double → long` 这种截断转换不报，`(long)ptr` 这个常见写法也不报 |
| `FunctionStyleCastOnClassChecker` | 转换那一支走不到 | CDT 把函数式写法 `Point(1)` 解析成**函数调用**（被调者 `Point`，一个实参），不是转换节点 ⇒ findings 全来自调用那一支 |
| `CastRemovesConstChecker` / `ConstCastRemovalChecker` | 限定符靠 `IType.toString()` 里的**子串**判定 | 名字里含 `const` / `volatile` 这几个字母的类型或变量会被误判 |
| `CStyleCastChecker` | `(void)x` 这种丢弃式转换也算一次 | 片段里带 `(void)` 转换就会多一条 finding —— 写用例时必须绕开 |

这七条本轮**只记录不改**：改判据要连同基线重跑，留一轮。

## 6. 订正后的基准

### 6.1 MISRA C++:2023 示例语料

完整表：`docs/R271-AST-STYLE-BASELINE-MISRA-2026-12-11.md`。

| 项 | R270 报的数字 | 订正后 |
|---|---|---|
| 被测（规则 × 章节） | 215 | **215** |
| 计数吻合 | 114 | **93** |
| 多报 | 37 | **9** |
| 少报 | 64 | **113** |
| 有误报的规则 | 1 | **10** |

数字变难看是真的：原来的「吻合」大半是别人的 findings，原来的「多报」大半是尺子的毛病，
原来的「误报 1」是漏看的。

**沉默 99 条要分两类看** —— 一条规则在某个章节上沉默，并不等于它坏了：

| 沉默的类型 | 条数 | 含义 |
|---|---|---|
| 同章节另有规则报出过 | 53 | 条款的示例演示的是**别的形状**；这条规则沉默不代表它坏了 |
| 同章节无人报出 | 46 | 示例演示的形状**没人实现**，或者规则集整个漏了它 —— 这一类才值得查 |

### 6.2 Juliet C/C++ v1.3 全语料

| 项 | 值 |
|---|---|
| 扫描文件 | 101231 |
| 解析失败 | 0 |
| 打分出错 | 0 |
| 触发的规则-文件对（表头 `findings`） | 1589049 |
| 表内可见的规则-文件对（`TP+FP+other`） | 1587889 |
| 家族内 TP / FN / FP / TN | 26 / 301 / **0** / 383 |

**这一层没有 §2.1 那个缺陷**：`AstCorpusBaseline` 是一次跑完整套规则、再按 `ruleId` 归集
findings，每条 findings 记在自己的规则名下 ⇒ 那组 TP/FN/FP/TN 一直是可信的。

**但这一层有 §2.4 那个缺陷** —— 它让逐规则的 `other` 列在两次跑之间差 1~2。
修掉并发写之后，同一份语料、同样 8 个线程连跑两次，两张表**逐行相同**。
下面这张表是修完之后跑出来的。

### 6.3 逐规则用例这一层

这一层是**主**量测：它逐条回答「这条规则判的是不是它认领的那件事」。

| 项 | 值 |
|---|---|
| 规则 | 348 |
| 测试方法 | 1575 |
| ≥2 个正例的规则 | 348 |
| ≥2 个反例的规则 | 348 |
| 正例总数 | 766 |
| 反例总数 | 751 |
| 每条规则的正例下限 | 2 |
| 每条规则的反例下限 | 2 |

**为什么要两个** —— 一个正例只证明规则在某处会响，一个反例只证明它在某一处不响。
反例若与正例在结构上不像（换个语言、换个完全不同的构造），它什么都没证明。
所以第二个用例必须是**同一种弱点的另一种形状**，而第二个反例必须是**结构相似但不触发**。

`RuleCaseCoverageTest` 是这一层的闸门：它读测试源码（而不是编译后的类 ——
断言写在方法体里，反射看不见），数每条规则有几个方法断言了非零的 findings 数（正例）、
几个断言了零（反例），少一个就红。

**「两个用例」这条要求本身也得量** —— 闸门只能数出「两个断言」，数不出「两种形状」。
另有一个脚本把每个用例喂给规则的那段代码抽出来，两两比对：

| 项 | 值 |
|---|---|
| 正例喂了同一段代码的规则 | 18 |
| 反例喂了同一段代码的规则 | 4 |
| 正例只喂了一种代码的规则 | **0** |
| 反例只喂了一种代码的规则 | **0** |

最后两行是这一层真正的判据：**0** —— 每条规则的两个用例都喂了**不同的代码**，
所以它们确实是「同一种弱点的另一种形状」，不是同一个片段数两遍。
前面两行不为 0 的，是有规则拿了三个用例、其中两个喂了同一段代码 ——
不影响达标（仍然有两个不同的代码），但记在这里。

## 7. 剩下的

| 项 | 原因 |
|---|---|
| 28 条 BROKEN 规则**没有改实现** | 本轮只做复查与量测订正；改实现要逐条重写判据并重跑基线，留下一轮。它们的条款归属仍然成立（条款是它们的），但判据与条款对不上这件事已记在这里 |
| 7 处 checker 行为异常**没有改实现** | 见 §5.2：三条路径走不到（死分支）、一份整型清单缺 `long`/`short`/`unsigned`、两处限定符靠子串判定。它们是实现里的洞，改判据要连同基线重跑 |
| 7.0.6 的 11 条转换规则测不了 | `int32_t` 来自 `<cstdint>`，AST 解析器把 `#include` 解析成空文件，
  类型未知 ⇒ 靠类型比较的规则触发不了。要测这一族得给解析器一条真实 include 路径 |
| 移交 DFA 的 16 条没有在 DFA 侧实现 | DFA 是另一条任务的工作区，本轮一个字没动 |
| 46 条「同章节无人报出」待查 | 清单在 `docs/R271-AST-STYLE-BASELINE-MISRA-2026-12-11.md`；本轮只做了分类，没有逐条查 |

