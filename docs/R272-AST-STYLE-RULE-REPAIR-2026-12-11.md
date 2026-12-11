# R272：把 28 条判错了的规则改回来

- 日期：2026-12-11
- 触发：用户指令 ——「请修复这 28 条 BROKEN 规则和 7 处 checker 行为异常，并重跑相关基线与用例」
- 范围：`fathom-style` 的 28 条规则与 7 处 checker 行为异常；`fathom-dfa/**` 一个字没动

R271 复查查出 28 条规则**判的不是它认领的条款**，还有 7 处 checker 行为异常。
那一轮只记录不改，理由是「改判据要逐条重写并重跑基线」—— 这一轮就是那件事。

## 1. 验收判据

一条认领了某条款的规则，必须**在该条款的示例上触发**，并且**在合规实例上保持沉默**。

这条判据是**机械**的：一个探针把规则跑在条款示例文件上，用基线同一套区域模型
把每条 finding 归位到「非合规块 / 合规块 / 块外」，于是「触发」与「沉默」都是数。

| 项 | 值 |
|---|---|
| 修好的规则 | **25** / 28 |
| 未通过验收 | `else-after-else`, `unused-variable` |
| 撒掉条款声明（不再是条款实现） | `cstdio-mixed` |
| 只在标记块外触发（判据放水） | 0 |

**判据本身先量过**：探针对全部 348 条规则在各自条款示例上的输出，与 R271 基线逐条比对。
改判据**之前**，两把尺子的数在 215 组「规则×条款」配对上**全部相同** ——
闸门量的是与基线同一件事，它才有资格当闸门。
改判据**之后**，配对数 214 组、相同 187 组、不同 27 组。不同的那 27 组正是
本轮改动的规则（`cstdio-mixed` 撒掉条款声明后离开了比较；`else-after-else`
前后都是 0 条，无差异），**没有一条旁路规则被误伤** —— 这是这轮改动的边界证据。

**一处口径修正**：最初的判据要求 finding 落在被标记的那一行。查下来是错的 ——
标记标的是**实例**，而规则报的可能是**另一个节点**：条款禁止的那个 `#include`、
装着违规成员的整个类、一段多行注释的起始行。这些 finding 落在区域模型之外，
但报的确实是那个实例。判据因此改成与基线同一口径：**触发，且不在合规块上报**。

**一处口径收紧**：改完 28 条之后又查了一遍「只在块外触发」的那几条，发现
`cstdio-mixed` 是靠这个口子蒙混过关的 —— 它触发了，但报的不是条款的实例。
这一类现在单独列出来（本轮为 0 条），闸门不再把它算成「通过」。

## 2. 三条例外

验收不是 28/28。三条各有各的原因，都不是规则没改好，是**语料或条款声明**的问题。

### 2.1 `unused-variable`：语料的标记与判据互相矛盾

条款 0.2.1 的示例文件把函数 `g()` 标成合规。但 `g()` 里的 `sum` 的值
和同一文件里标成**不合规**的那个变量一样，没人读 —— 它被 `(void)sum;` 丢弃。

语料自身是不一致的：`f()` 与 `h()` 两个块要求「按值读」，`g()` 这个块要求「按名字出现」，
没有任何单一判据能同时满足三个块。**「按值读」满足 3/4 个块**，是唯一站得住的读法，
规则按它实现。

代价是明摆着的：`unused-variable` 会在 `g()` 这个块里报 1 条 ⇒ 合规块上有 finding。
这是本轮**唯一一条会在合规块上报的规则**，如实记在这里。
当初那个「初值来自另一个变量就不报」的收窄，就是为了迎合这一个标记而加的 ——
它没有条款依据，已被去掉。

### 2.2 `else-after-else`：条款示例里没有非合规实例

条款 19.1.2 的示例文件里**没有**非合规实例 —— 文件里只有一句说明性注释：

> `#endif in a different file (illustrative — actual cross-file validation requires system analysis)`

⇒ **任何单文件规则在 19.1.2.cpp 上都无 firing 可言**。规则现在判的是 19.1.2 在单文件内
可判的那一半：本文件里没有对应 `#if` 的 `#else`/`#elif`（孤立分支）。
另一半（分支的组没有在本文件闭合）归 `else-without-endif`。

### 2.3 `cstdio-mixed`：条款声明被撒掉，而不是判据被改

30.0.1 是「C 库的输入输出函数不得使用」—— 条款的实例是**函数级**的
（`bad()` 里的 `std::scanf`），而「两套接口混用」是**文件级**的属性：
同一个文件里的 `good()` 也带着同一个 `<cstdio>` 头，文件级规则对它无话可说。

查实 30.0.1 已经被 `stdio-used` 实现（它在 `bad()` 的 `std::scanf` 上报，
在合规的 `good()` 上沉默）。R271 给的处方就是「把这条规则重新映射到一条讲混用的条款」，
而 MISRA C++:2023 里没有讲混用的条款（30.0.2 讲的是流定位），
⇒ **撒掉 `cstdio-mixed` 对 30.0.1 的声明**，它保留 `cwe-758`，
作为一条仓库自有的启发式规则继续存在并被基线测量。

## 3. 逐条改动

| 规则 | 改前判什么 | 改后判什么 | 条款示例上的表现 |
|---|---|---|---|
| `array-parameter-size` | Reports an array parameter that is declared without a size. | a variable declared with an array type; a typedef, a pointer or reference to an array and an array parameter are not variables of array type | 触发且合规块沉默 |
| `assert-side-effects` | Reports an assert call whose argument contains a function call. | an assert whose controlling expression is a constant expression | 触发且合规块沉默 |
| `bitfield-inappropriate-type` | Reports a bit-field whose declared type is not an integer type. | a bit-field whose declared type is a signed integer type or a floating point type; unsigned, bool and a type whose signedness cannot be decided are left alone | 触发且合规块沉默 |
| `catch-all-no-rethrow` | Reports a catch-all handler whose body contains no throw. | a try block whose handlers do not include a catch-all handler | 触发且合规块沉默 |
| `constant-condition` | Reports a controlling expression that is a literal; on 0.0.2.cpp it fires on the compliant while(true) that has a break and misses the marked invariant if. | a controlling expression whose value is fixed before the program runs; a loop whose body can break out of it is excused | 触发且合规块沉默 |
| `cstdio-mixed` | Reports a translation unit that includes the C header stdio.h and uses one of the standard C++ stream objects. | a translation unit that holds the C input/output interface and the C++ stream interface at once, reported on the C header include | 不再声明条款 |
| `declaration-after-statement` | Reports a declaration that comes after a statement in the same block. | a declaration whose declarator is a function with an empty parameter list, so the line reads like a call; a declarator with a parameter list and a member declaration are left alone | 触发且合规块沉默 |
| `delete-overload` | Reports every global operator delete definition, sized or unsized. | a global operator delete overload set that is defined in only one of its two forms, reported on the first definition of the set | 触发且合规块沉默 |
| `dtor-union-like` | Reports a union-like class that declares a destructor. | a declaration that uses the union keyword | 触发且合规块沉默 |
| `dynamic-exception-spec` | Reports a function declarator whose raw signature matches a throw(...) dynamic exception specification. | an exception-unfriendly function, named swap or hash and working on a class type, that is not declared noexcept; a function that throws itself is left alone, noexcept(false) is reported | 触发且合规块沉默 |
| `else-after-else` | Reports a conditional-compilation group that holds more than one else directive. | an #else or an #elif whose group was opened in another file, so no #if of this file opens it | **未通过** |
| `exception-spec` | Reports a function with a dynamic exception specification such as throw(int). | a swap function that cannot throw and is not declared noexcept | 触发且合规块沉默 |
| `expression-always-true` | Reports a controlling expression that is a true literal, a non-zero literal or a comparison of identical operand text; on 0.0.2.cpp it fires on the compliant while(true) and misses the marked constexpr comparison. | an expression used as a truth value that is always true: a comparison of identical operands, a comparison of compile time constants that holds, or a logical operator over always true operands | 触发且合规块沉默 |
| `extern-c-in-implementation` | Reports an extern "C" linkage specification in a file that is not a header. | a function or object of the global namespace that introduces external linkage outside a header file, whether it is a declaration or a definition | 触发且合规块沉默 |
| `global-new-delete` | Reports the presence of a global operator new or operator delete replacement. | a global deallocation replacement that is provided in only one of its two forms | 触发且合规块沉默 |
| `identifier-leading-underscore` | Reports every declared identifier whose name starts with an underscore. | only the reserved leading forms: a double underscore or an underscore followed by an upper case letter | 触发且合规块沉默 |
| `implicit-copy-assignment` | Reports a class that declares a copy constructor or a destructor but no copy assignment operator. | a class that owns a raw pointer or writes its own copy constructor or destructor and declares no copy assignment operator | 触发且合规块沉默 |
| `incorrect-number-of-arguments` | Reports a call whose argument count does not fit the parameter count of a function declared in the same translation unit. | a call whose argument count does not fit the declaration of a function in the same translation unit, or an argument passed through an ellipsis whose type is a class type | 触发且合规块沉默 |
| `invariant-controlling-expression` | Reports a loop whose controlling expression reads no identifier, or reads only identifiers the body never writes. | a controlling expression of an if, while, do or for whose value is a compile-time constant; a loop whose body can break out of it is excused | 触发且合规块沉默 |
| `localeconv-call` | Reports a call to the free function named localeconv. | a call to localeconv, getenv, setlocale or strerror whose result is bound to a pointer whose pointee is not const-qualified | 触发且合规块沉默 |
| `loop-floating-counter` | Reports a loop whose counter or whose condition carries a floating type. | an equality comparison with a floating point operand; a tolerance based comparison and an integer comparison are left alone | 触发且合规块沉默 |
| `mutating-overlapping-range` | Reports a mutating algorithm applied to a container that an enclosing range-based for loop ranges over. | a standard algorithm run with a predicate that changes state that outlives the call | 触发且合规块沉默 |
| `pointer-nesting-depth` | Reports a type id whose declarator chain holds more than two pointer levels. | the declaration of an object whose declarator chain holds more than two levels of pointer indirection; a typedef and a function declaration are not object declarations | 触发且合规块沉默 |
| `predicated-count` | Reports a call to std::count_if whose predicate is a lambda whose body is a single return of true. | the predicate handed to the algorithm that changes state that outlives the call | 触发且合规块沉默 |
| `predicated-find` | Reports a call to std::find_if whose predicate is a lambda whose body is a single return of true. | the expression inside the predicate that changes state that outlives the call | 触发且合规块沉默 |
| `redundant-parentheses` | Reports parentheses that can be dropped without changing the meaning. | a binary expression that combines operators of different precedence without parentheses making the grouping explicit | 触发且合规块沉默 |
| `static-at-namespace-scope` | Reports a static declaration at namespace scope. | a function or object at namespace scope that specifies neither static nor an unnamed namespace | 触发且合规块沉默 |
| `unused-variable` | Reports a local variable that is never read, counting any reference including a cast-to-void discard as a read; on 0.2.1.cpp it reports neither marked instance. | a local variable whose every reference is a write, an increment, a cast to void or a read by the condition of the loop it counts | **未通过** |

## 4. 目录表的同步

规则的 `description` 是目录里的一行短句，判据变了它就得跟着变。
这次不手抄 —— 从 checker 的构造串与台账机械生成，再逐条核对。

| 项 | 数 |
|---|---|
| 改掉的描述 | 32 |
| 改掉的节点类型 | 14 |

节点类型直接从 checker 声明的节点类型推出来（`sync_node_types.py`），
不是照着 worker 的口头报告抄的 —— 报告里提到的 6 条之外，机械同步又补上了 7 条，
再加上 checker 异常那轮改的 1 条。

| 规则 | 旧节点类型 | 新节点类型 |
|---|---|---|
| `array-parameter-size` | PARAM | SIMPLEDECL |
| `catch-all-no-rethrow` | CATCH | STMT |
| `declaration-after-statement` | COMPOUND | SIMPLEDECL |
| `else-after-else` | PPELSE | PPELSE, PPELIF |
| `extern-c-in-implementation` | LINKAGE | SIMPLEDECL, FUNCDECL |
| `function-style-cast-on-class` | CAST, CALL | CALL |
| `invariant-controlling-expression` | FOR, WHILE, DO | IF, WHILE, DO, FOR |
| `loop-floating-counter` | FOR, WHILE | BIN |
| `mutating-overlapping-range` | FUNCDECL | CALL |
| `pointer-nesting-depth` | TYPEID | SIMPLEDECL |
| `predicated-count` | CALL | FUNCDECL, LAMBDA |
| `predicated-find` | CALL | BIN, UNI, CALL |
| `redundant-parentheses` | EXPR | BIN |
| `static-at-namespace-scope` | SIMPLEDECL | SIMPLEDECL, FUNCDECL |

## 5. 七处 checker 行为异常

这七处不是「判据与条款对不上」，是**实现里的洞**与**解析层的限制**。

| checker | 现象 | 处理 |
|---|---|---|
| `ImplicitPointerConversionChecker` | 实参位置不解析被调函数的形参类型 ⇒ 放在调用点的指针转换用例永远不可能是正例，那条路径是死的 | 改了：调用点解析不出被调者时，改用**同一翻译单元内**被调者的声明取形参类型；本翻译单元里没声明就沉默 |
| `InappropriateOperandTypeChecker` | 只覆盖 &、^、\|、% ⇒ 5 / d 这类算术不报，条款想管的「不合适的操作数类型」少了一半 | 改了：按条款（位运算与移位）重写为「左操作数必须是无符号整型」；类型判不出来就沉默 |
| `ArrayToPointerCastChecker` | 指针→数组那一支走不到：CDT 把 (int[3])p 的操作数与目标类型都解析成 int * | 改了：**目标侧改从转换的声明符链读**，于是 (int[3])p 的数组那一支能看见（探针：CPPASTArrayDeclarator raw=[3]） |
| `CastToInappropriateTypeChecker / IntegerToPointerCastChecker / PointerToIntegerCastChecker` | 整型清单里只有 eInt、eInt128、eChar、eChar8、eWChar、eChar16、eChar32，没有 long / short / unsigned | 改了（前提被纠正）：整型清单其实早就够宽（long / short / unsigned 都报 kind=eInt），漏的是**宽字符类型、枚举类型、十进制浮点类型**；改成按「这个类型是什么」判，而不是按 kind 常量列表判 |
| `FunctionStyleCastOnClassChecker` | 转换那一支走不到：CDT 把函数式写法 Point(1) 解析成函数调用，不是转换节点 | 改了：**删掉那一支**。它不是走不到，是只看到了具名转换（static_cast<Point>(1)），而那恰恰不是函数式写法 —— 那一支本来就在报不该报的东西 |
| `CastRemovesConstChecker / ConstCastRemovalChecker` | 限定符靠 IType.toString() 里的子串判定 ⇒ 名字里含 const / volatile 的类型或变量会被误判 | 改了：改用限定符 API（IQualifierType.isConst/isVolatile，指针还要看它指向的那个类型）。探针：struct constant 的打印形式含 const，改前误报，改后沉默 |
| `CStyleCastChecker` | (void)x 这种丢弃式转换也算一次 | **不改**：(void)x 解析出来就是一个 C 风格转换（IASTCastExpression，op=op_cast），条款 8.2.2 禁的就是 C 风格转换 —— 它本来就该报。这不是缺陷，是写用例时要绕开的坑 |

## 6. 两处规则重叠（本轮查出来，没有改）

### 6.1 `delete-overload` 与 `global-new-delete`：同一个判定，两条 id

R271 给这两条规则开的方子是同一副：「只在两种形式里定义了一种时报」。
照着做出来的结果是**两份逐字相同的实现** —— 同样的收集、同样的判据、
同样把 finding 落在第一个定义上（`GlobalNewDeleteChecker` 与
`DeleteOverloadChecker`）。

两边都算「判了条款」：验收闸门对两条都通过，MISRA 基线里两条都是 1/1/0。
代价是同一个缺陷被数了两次 —— 语料基线里它占两个 rule id。

**没有改**，因为两条 id 都是目录的对外接口，而「合并它们」或「给每一条
换一个自己的判定对象」都是 id 层面的产品决定。这一条已写进两条 checker 的
类注释，不再是藏在代码里的巧合。

### 6.2 `inappropriate-operand-type` 与 `bitwise-on-signed`：同一个条款，重叠但不等价

两条规则都认领 MISRA C++:2023 条款 7.0.4，在该条款的示例上报同一对表达式。
但它们判的不是同一件事：本规则判**左操作数**（它决定结果类型），
`bitwise-on-signed` 判**有没有操作数是有符号的**。左操作数无符号、右操作数有符号
的式子只有后者报。重叠记在这里。

## 7. 订正后的基线

### 7.1 MISRA C++:2023 示例语料

| 项 | 值 |
|---|---|
| rules measured | 214 |
| exact match | 112 |
| over-firing | 8 |
| under-firing | 94 |
| with FP | 4 |
| no example | 60 |

### 7.2 Juliet C/C++ v1.3 全语料

```
files=101231 parsed=101231 parseFailed=0 errors=0 bad=4323 good=5891 neutral=91017 findings=1764283
```

与 R271 的同一份语料对比：

| 项 | R271 | R272 |
|---|---|---|
| 扫描文件 | 101231 | 101231 |
| 解析失败 / 打分出错 | 0 / 0 | 0 / 0 |
| 触发的规则-文件对 | 1589049 | 1764283 |
| 家族内 TP / FN / FP / TN | 26 / 301 / 0 / 383 | 26 / 301 / 0 / 383 |

**家族级的四个数一个没动**（TP 26 / FN 301 / FP 0 / TN 383）。
动的是逐规则那一层：

| 规则 | R271 的 other | R272 的 other | 说明 |
|---|---|---|---|
| `array-parameter-size` | 2826 | 46079 | 判据改成「声明了数组类型的变量」—— 条款 11.3.1 说的正是这件事 |
| `assert-side-effects` | 0 | 18 | 判据从「断言里有函数调用」改成「断言的控制表达式是常量表达式」⇒ 在真实代码上开始报 |
| `cast-removes-const` | 286 | 272 | 限定符改用 API 而不是打印出来的字符串 ⇒ 名字里含 const 的类型不再误报 |
| `cast-to-inappropriate-type` | 1670 | 1628 | 类型分类改成按「这个类型是什么」判 ⇒ 少了误报 |
| `catch-all-no-rethrow` | 54 | 72 | 判据从「有 catch-all 但不重抛」改成「try 块里没有 catch-all」 |
| `constant-condition` | 13529 | 6446 | 判据从「字面量」改成「编译期常量」，能 break 的循环放过 ⇒ 少报近一半 |
| `declaration-after-statement` | 8988 | 1239 | 判据从「块内声明在语句之后」改成「声明读起来像一次调用」⇒ 少报很多 |
| `dtor-union-like` | 0 | 1256 | 判据从「union 里有析构函数」改成「用了 union 关键字」⇒ 在真实代码上开始报 |
| `dynamic-exception-spec` | 3 | 0 | 判据从「有 throw(...)」改成「异常不友好且没有 noexcept」⇒ Juliet 里没有这类函数 |
| `exception-spec` | 3 | 0 | 同上 |
| `expression-always-true` | 4826 | 3222 | 判据从「字面量 / 相同操作数」改成「当作真值用且恒真」 |
| `extern-c-in-implementation` | 0 | 55298 | 判据从「extern "C" 链接说明」改成「非头文件里的外部链接实体」⇒ 在真实代码上开始报 |
| `implicit-copy-assignment` | 3 | 2129 | 判据扩展到「持有裸指针、又没有拷贝赋值」的类 |
| `inappropriate-operand-type` | 0 | 164 | 判据从「&、^、|、% 的浮点或指针操作数」改成「位运算与移位的左操作数必须无符号」⇒ 在真实代码上开始报 |
| `invariant-controlling-expression` | 12197 | 6450 | 判据从「循环条件不依赖循环」改成「控制表达式是编译期常量」，能 break 的循环放过 |
| `redundant-parentheses` | 19012 | 21484 | 判据反过来：从「括号多余」改成「混合优先级却没有括号」 |
| `static-at-namespace-scope` | 8956 | 101231 | 判据反过来：从「命名空间作用域上的 static」改成「命名空间作用域上既没有 static 也没有匿名命名空间」 |
| `unused-variable` | 5427 | 6011 | 判据从「没人引用」改成「没人读它的值」 |

两处要单独说：

- `static-at-namespace-scope` 变成 101231 —— **每个文件都报**。
  条款 6.5.2 是 Advisory（「应正确指定内部链接」），而语料里每个 C 文件都有
  一个非 static 的 `main`，所以一条文件级的规则只能报出这么多。这是条款
  在这份语料上的诚实数字，不是规则出了错。
- `exception-spec` 与 `dynamic-exception-spec` 从 3 掉到 0 —— 这两条规则
  在 Juliet 上**不再有任何命中**。条款 18.4.1 说的是「异常不友好的函数应当
  `noexcept`」，而 Juliet 的语料里没有这类函数；改判据前它们报的是已经被
  C++17 删掉的 `throw(...)`，那报的是条款不管的东西。两条规则仍由条款
  自己的示例文件测量。

### 7.3 逐规则用例这一层

| 项 | 值 |
|---|---|
| rules | 348 |
| test methods | 1630 |
| rules with 2+ positive cases | 348 |
| rules with 2+ negative cases | 348 |
| total positive cases | 803 |
| total negative cases | 769 |

## 8. 剩下的

| 项 | 原因 |
|---|---|
| 规则的 **id 没有改** | 改判据让约 7 条规则的 id 与内容极性相反、约 14 条主题变了。
  id 是目录的对外接口，仓库要求「跨版本稳定」，是否改名是产品决定，不是这轮能顺手做的 |
| `else-after-else` 在条款示例上无法验收 | 语料没有非合规实例，见 §2.2 |
| `unused-variable` 会在合规块上报一条 | 语料标记与判据矛盾，见 §2.1 |
| `delete-overload` 与 `global-new-delete` 判同一件事 | 见 §6.1 |

