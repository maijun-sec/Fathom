# R270：AST 风格能力 —— 规则清单（四个规范来源的覆盖盘点）

- 日期：2026-12-10
- 触发：用户指令 —— 「在 Plumb 的 plumb-style 模块，是使用 AST 做的 AST 风格类的检查，你在 Fathom 中，补充这样的一个模块，针对 Misra C/C++ 规范、Juliet C/C++ v1.3，以及商用静态分析工具公开的能力类别中，需要使用 AST 实现的，都先建立一个 List，然后依次实现，AST 规则的实现、加载 等，都参考 Plumb 的实现，Misra 参考 `D:\work\material\规范\MISRA` 这里的实现」
- 范围：**只做 AST 风格**。数据流（污点、指针、路径条件、守卫跟踪、调用图等）由另一条任务负责，本轮不碰。

---

## 0. 结论摘要

| 项 | 数 |
|---|---|
| 清单里的规则总数（本轮实现的 AST 规则） | **348** |
| 规则分类包 | 10（lexical / declaration / statement / expression / class / function / preprocessor / library / quality / security） |
| MISRA C:2012 规则（158 条）中被覆盖 | **94** 条章节 |
| MISRA C++:2023 规范章节（179 条）中被覆盖 | **119** 条章节（:2008 同号，一套实现覆盖两版） |
| Juliet C/C++ v1.3 家族（118 个）中被覆盖 | **63** 个（其中 55 个纯 AST 可判，8 个只落了形态规则） |
| 挂到 CWE 的规则 | 348 条，覆盖 **73** 个 CWE |
| 每个规则的单元测试（正例 + 反例） | 每条规则 1 正 1 反 |
| 基准 | MISRA 示例语料（214 条规则有真值）+ Juliet 全语料逐规则 TP/FP/FN/TN（见 §6；完整表在 `docs/R270-AST-STYLE-BASELINE-MISRA-2026-12-10.md` 与 `docs/R270-AST-STYLE-BASELINE-JULIET-2026-12-10.md`） |

---

## 1. 分类口径：什么算「AST 能实现」

这是本轮最重要的一条约定 —— **它决定了哪些活归本轮、哪些活归 DFA 那条任务**。

判定只看一件事：**只看语法树（含类型、声明、字面量、名字绑定、控制流结构）能不能把缺陷定位出来**。

| 类别 | 口径 | 归属 |
|---|---|---|
| **AST** | 判据只依赖语法树：声明形态、类型、字面量写法、运算符、语句结构、宏体文本 | **本轮** |
| **AST + DFA** | 语法树能定位**一部分**形态（可先落一条窄规则），但完整判据要跟值 | 本轮落窄规则，DFA 那条任务补全 |
| **DFA** | 判据必须跟值：污点传播、指针别名、缓冲区下标、路径条件 | **DFA 那条任务** |

> **一条硬规矩**：本轮任何一条规则，如果它需要知道「这个变量当前的值是什么」，那它不属于本轮。
> 判据一旦越界（例如「这个指针是不是刚被 free 过」），就交给 DFA。

### 1.1 边界样例（容易越界的几类）

| 规则 | 为什么容易越界 | 本轮的口径 |
|---|---|---|
| 内存泄漏 | 要知道分配块的存活期 | 只做「`new` 表达式在循环里 / 构造函数里裸 `new`」这类**形态**判定；真正的泄漏归 DFA |
| 未初始化变量读 | 要跟值 | 只做「声明后立即在同一语句里被无条件覆盖之前没有任何读」这种**局部形态**；跨函数归 DFA |
| 释放后使用 | 要跟指针身份 | 只做「同一个名字在同一作用域内被 free 两次」这种**同作用域形态**；跨函数归 DFA |
| 数组越界 | 要跟下标 | 不做 |
| 除零 | 要跟除数 | 不做 |
| 格式化字符串 | 要跟实参 | 只做「格式串参数不是字面量」这一条**形态**判定；污点路径归 DFA |

---

## 2. 来源一：MISRA C:2012（158 条）

规范来源：`D:\work\material\规范\MISRA\MISRA C 2012 Guidelines for the use of.pdf`；
规则编号与分类取自同目录的 `MISRA-C2012 Standards Model Summary for C  C++.pdf`（规则号 + 分类 + 原文标题）。

### 2.1 指令（Directive）

| 规则 | 分类 | 标题 | 判定 |
|---|---|---|---|
| D.1.1 | Required | 依赖输出的实现定义行为应当被文档化 | AST（本轮：`implementation-defined`） |
| D.2.1 | Required | 所有源文件应当无编译错误编译 | 编译器侧，不做 |
| D.3.1 | Required | 所有代码应当可追溯到已文档化的需求 | 过程侧，不做 |
| D.4.1 | Required | 运行时失败应当被最小化 | DFA |
| D.4.2 | Advisory | 汇编语言的使用应当被文档化 | AST |
| D.4.3 | Required | 汇编语言应当被封装隔离 | AST |
| D.4.4 | Advisory | 代码段落不应当被「注释掉」 | AST（本轮：`commented-out-code`） |
| D.4.5 | Advisory | 同命名空间中可见性重叠的标识符应当字形无歧义 | AST |
| D.4.6 | Advisory | 应当用带尺寸与符号信息的 typedef 代替基本数值类型 | AST |
| D.4.7 | Required | 若函数返回错误信息，该错误信息应当被检查 | AST + DFA |
| D.4.8 | Advisory | 结构体/联合体实现不应当在头文件中暴露 | AST（本轮：`struct-implementation-exposed`） |
| D.4.9 | Advisory | 可互换时应当用函数而不是函数式宏 | AST |
| D.4.10 | Required | 头文件应当有防重包含保护 | AST（本轮：`include-guard-missing`） |
| D.4.11 | Required | 传给库函数的值应当被校验有效性 | DFA |
| D.4.12 | Required | 不应当使用动态内存分配 | AST（本轮：`stdlib-alloc-used`） |
| D.4.13 | Advisory | 资源操作应当以正确顺序调用 | DFA |

### 2.2 规则（Rule）

| 规则 | 分类 | 标题 | 判定 |
|---|---|---|---|
| R.1.1 | Required | 不违反标准 C 语法与约束 | 编译器侧，不做 |
| R.1.2 | Advisory | 不应当使用语言扩展 | AST（GNU 扩展语法） |
| R.1.3 | Required | 不应当出现未定义或关键未指定行为 | AST + DFA |
| R.2.1 | Required | 工程不应当包含不可达代码 | AST（本轮：`unreachable-statement`） |
| R.2.2 | Required | 不应当存在死代码 | AST（本轮：`dead-code-after-*`） |
| R.2.3 | Advisory | 工程不应当包含未使用的类型声明 | AST（本轮：`unused-type`） |
| R.2.4 | Advisory | 工程不应当包含未使用的标签声明 | AST |
| R.2.5 | Advisory | 工程不应当包含未使用的宏声明 | AST（本轮：`unused-macro`） |
| R.2.6 | Advisory | 函数不应当包含未使用的标签声明 | AST（本轮：`unused-label`） |
| R.2.7 | Advisory | 函数不应当有未使用的形参 | AST（本轮：`unused-parameter`） |
| R.3.1 | Required | 注释内不应当出现 `/*` 与 `//` | AST（本轮：`nested-comment`、`c-style-comment`） |
| R.3.2 | Required | `//` 注释内不应当使用行拼接 | AST（本轮：`line-splice-in-comment`） |
| R.4.1 | Required | 八进制与十六进制转义序列应当有终止符 | AST（本轮：`unterminated-octal-escape`） |
| R.4.2 | Advisory | 不应当使用三字符组 | AST（本轮：`trigraph`） |
| R.5.1 | Required | 外部标识符应当互不相同 | AST |
| R.5.2 | Required | 同作用域同命名空间的标识符应当互不相同 | AST |
| R.5.3 | Required | 内层作用域的标识符不应当隐藏外层的标识符 | AST（本轮：`local-var-hiding`） |
| R.5.4 | Required | 宏标识符应当互不相同 | AST |
| R.5.5 | Required | 标识符应当与宏名互不相同 | AST（本轮：`macro-name-collision`） |
| R.5.6 | Required | typedef 名应当唯一 | AST |
| R.5.7 | Required | 标签名应当唯一 | AST |
| R.5.8 | Required | 外部链接的标识符应当唯一 | AST |
| R.5.9 | Advisory | 内部链接的标识符应当唯一 | AST |
| R.6.1 | Required | 位域应当用合适的类型声明 | AST（本轮：`bitfield-inappropriate-type`） |
| R.6.2 | Required | 单比特命名位域不应当是有符号类型 | AST（本轮：`single-bit-signed-field`） |
| R.7.1 | Required | 不应当使用八进制常量 | AST（本轮：`octal-constant`） |
| R.7.2 | Required | 表示为无符号类型的整数常量应当带 `u`/`U` 后缀 | AST（本轮：`integer-literal-suffix`） |
| R.7.3 | Required | 字面量后缀不应当使用小写 `l` | AST（本轮：`long-literal-suffix`） |
| R.7.4 | Required | 字符串字面量不应当赋给非常量对象 | AST（本轮：`string-literal-to-non-const`） |
| R.8.1 | Required | 类型应当显式声明 | AST（本轮：`implicit-int-declaration`） |
| R.8.2 | Required | 函数类型应当是带命名形参的原型形式 | AST（本轮：`old-style-parameter-list`） |
| R.8.3 | Required | 对象或函数的所有声明应当使用相同的名字与限定符 | AST |
| R.8.4 | Required | 定义外部链接的对象/函数时应当可见兼容声明 | AST |
| R.8.5 | Required | 外部对象或函数应当只在一个文件中声明一次 | 跨文件，AST 局部可做 |
| R.8.6 | Required | 外部链接标识符应当恰有一个外部定义 | 跨文件，AST 局部可做 |
| R.8.7 | Advisory | 只在一个文件中被引用的函数/对象不应当用外部链接定义 | AST |
| R.8.8 | Required | 内部链接的对象与函数应当用 static 存储类 | AST（本轮：`static-at-namespace-scope`） |
| R.8.9 | Advisory | 只在一个函数中出现的对象应当定义在块作用域 | AST |
| R.8.10 | Required | inline 函数应当声明为 static 存储类 | AST（本轮：`inline-without-static`） |
| R.8.11 | Required | 外部链接的数组应当显式指定大小 | AST |
| R.8.12 | Required | 枚举列表中隐式指定的值应当唯一 | AST（本轮：`enum-duplicate-value`） |
| R.8.13 | Advisory | 指针应当尽可能指向 const 限定类型 | AST |
| R.8.14 | Required | 不应当使用 restrict 限定符 | AST（本轮：`restrict-qualifier`） |
| R.9.1 | Mandatory | 自动存储期对象的值在被设置前不应当被读 | DFA |
| R.9.2 | Required | 聚合体/联合体的初始化应当用花括号括起来 | AST（本轮：`array-brace-initializer`） |
| R.9.3 | Required | 数组不应当被部分初始化 | AST（本轮：`partial-array-init`） |
| R.9.4 | Required | 对象元素不应当被初始化多次 | AST（本轮：`duplicate-initializer`） |
| R.10.1 | Required | 操作数不应当是不当的基本类型 | AST（本轮：`inappropriate-operand-type`） |
| R.10.2 | Required | 字符类型的表达式不应当不恰当地用于加减 | AST（本轮：`char-type-arithmetic`） |
| R.10.3 | Required | 表达式的值不应当赋给更窄的基本类型 | AST（本轮：`narrowing-assignment`） |
| R.10.4 | Required | 参与通常算术转换的两个操作数应当同类 | AST（本轮：`mixed-essential-types`） |
| R.10.5 | Advisory | 表达式的值不应当被转成不当的基本类型 | AST（本轮：`cast-to-inappropriate-type`） |
| R.10.6 | Required | 复合表达式的值不应当赋给更宽的基本类型 | AST（本轮：`wider-essential-type-assignment`） |
| R.10.7 | Required | 复合表达式作为操作数时另一侧也应当是复合表达式 | AST |
| R.10.8 | Required | 复合表达式的值不应当转成别的基本类型类别 | AST |
| R.11.1 | Required | 函数指针不应当与其他类型互转 | AST |
| R.11.2 | Required | 不完整类型指针不应当与其他类型互转 | AST |
| R.11.3 | Required | 对象类型指针之间不应当互转 | AST |
| R.11.4 | Advisory | 对象指针与整数类型之间不应当转换 | AST（本轮：`pointer-to-integer-cast`） |
| R.11.5 | Advisory | `void*` 到对象指针不应当转换 | AST |
| R.11.6 | Required | `void*` 与算术类型之间不应当强转 | AST |
| R.11.7 | Required | 对象指针与非整数算术类型之间不应当强转 | AST（本轮：`integer-to-pointer-cast`） |
| R.11.8 | Required | 强转不应当去掉指针所指类型的 const/volatile | AST（本轮：`cast-removes-const`） |
| R.11.9 | Required | 整数空指针常量只允许用 `NULL` 宏 | AST（本轮：`integer-null-pointer-constant`） |
| R.12.1 | Advisory | 表达式内的运算符优先级应当显式 | AST（本轮：`redundant-parentheses`） |
| R.12.2 | Required | 移位右操作数应当在 0 到位宽减 1 之间 | AST（本轮：`shift-negative-operand`、`shift-out-of-range`） |
| R.12.3 | Advisory | 不应当使用逗号运算符 | AST（本轮：`comma-operator`） |
| R.12.4 | Advisory | 常量表达式的求值不应当导致无符号整数回绕 | DFA |
| R.13.1 | Required | 初始化列表不应当含有持续副作用 | AST（本轮：`initializer-side-effect`） |
| R.13.2 | Required | 表达式的值与其持续副作用应当在所有求值顺序下相同 | AST（本轮：`evaluation-order-side-effect`） |
| R.13.3 | Advisory | 含自增/自减的完整表达式不应当有其他副作用 | AST |
| R.13.4 | Advisory | 赋值运算符的结果不应当被使用 | AST（本轮：`assignment-result-used`） |
| R.13.5 | Required | `&&`/`||` 的右操作数不应当含有持续副作用 | AST（本轮：`logical-and-side-effect`） |
| R.13.6 | Mandatory | `sizeof` 的操作数不应当含有副作用 | AST（本轮：`sizeof-side-effect`） |
| R.14.1 | Required | 循环计数器不应当是浮点类型 | AST（本轮：`loop-floating-counter`） |
| R.14.2 | Required | for 循环应当良构 | AST |
| R.14.3 | Required | 控制表达式不应当是不变量 | AST（本轮：`invariant-controlling-expression`） |
| R.14.4 | Required | if 与迭代语句的控制表达式应当是布尔类型 | AST（本轮：`non-boolean-controlling-expression`） |
| R.15.1 | Advisory | 不应当使用 goto | AST（本轮：`goto-statement`） |
| R.15.2 | Required | goto 应当跳到同函数中后声明的标签 | AST（本轮：`backward-goto`） |
| R.15.3 | Required | goto 引用的标签应当声明在同一块或外层块 | AST（本轮：`goto-into-block`） |
| R.15.4 | Advisory | 一个迭代语句不应当有多个 break/goto 终止它 | AST（本轮：`multiple-break-in-loop`） |
| R.15.5 | Advisory | 函数应当在末尾有单一出口 | AST（本轮：`single-point-of-exit`） |
| R.15.6 | Required | 迭代/选择语句的语句体应当是复合语句 | AST（本轮：`compound-statement-body`） |
| R.15.7 | Required | 所有 if ... else if 构造都应当以 else 结束 | AST（本轮：`if-without-else`） |
| R.16.1 | Required | 所有 switch 语句应当良构 | AST |
| R.16.2 | Required | case 标签只应当在 switch 体是最近复合语句时使用 | AST（本轮：`case-in-nested-block`） |
| R.16.3 | Required | 每个 switch 子句应当以无条件 break 结束 | AST（本轮：`switch-fallthrough`） |
| R.16.4 | Required | 每个 switch 语句都应当有 default 标签 | AST（本轮：`switch-missing-default`） |
| R.16.5 | Required | default 标签应当是 switch 标签的第一个或最后一个 | AST（本轮：`default-not-first-or-last`） |
| R.16.6 | Required | 每个 switch 语句应当至少有两个子句 | AST（本轮：`switch-single-clause`） |
| R.16.7 | Required | switch 表达式不应当是布尔类型 | AST |
| R.17.1 | Required | 不应当使用 `<stdarg.h>` 的特性 | AST（本轮：`variadic-args-used`） |
| R.17.2 | Required | 函数不应当（直接或间接）调用自身 | AST（本轮：`no-recursion`） |
| R.17.3 | Mandatory | 函数不应当被隐式声明 | AST（本轮：`function-declared-after-use`） |
| R.17.4 | Mandatory | 非 void 函数的所有出口路径都应当有带表达式的 return | AST + DFA |
| R.17.5 | Advisory | 数组形参对应的实参应当有合适的元素个数 | DFA |
| R.17.6 | Mandatory | 数组形参声明的 `[ ]` 之间不应当有 static | AST（本轮：`array-parameter-static`） |
| R.17.7 | Required | 非 void 函数返回的值应当被使用 | AST（本轮：`return-value-unused`） |
| R.17.8 | Advisory | 函数形参不应当被修改 | AST（本轮：`parameter-modified`） |
| R.18.1 | Required | 减法的指针操作数应当指向同一数组的元素 | DFA |
| R.18.2 | Required | 指针相减只应当用于同一数组元素的指针 | DFA |
| R.18.3 | Required | 关系运算符不应当用于指针对象 | DFA |
| R.18.4 | Advisory | `+`、`-`、`+=`、`-=` 不应当用于指针表达式 | AST |
| R.18.5 | Advisory | 声明不应当有多于两层的指针嵌套 | AST（本轮：`pointer-nesting-depth`） |
| R.18.6 | Required | 自动存储对象的地址不应当被复制到更长寿的对象 | AST + DFA（本轮：`return-local-pointer`） |
| R.18.7 | Required | 不应当声明柔性数组成员 | AST（本轮：`flexible-array-member`） |
| R.18.8 | Required | 不应当使用变长数组类型 | AST（本轮：`variable-length-array`） |
| R.19.1 | Mandatory | 对象不应当被赋值或拷贝到与之重叠的对象 | DFA |
| R.19.2 | Advisory | 不应当使用 union 关键字 | AST（本轮：`union`） |
| R.20.1 | Advisory | `#include` 之前只应当有预处理器指令或注释 | AST（本轮：`include-not-at-top`） |
| R.20.2 | Required | 头文件名中不应当出现 `,` `"` `\` 与 `/*` `//` | AST |
| R.20.3 | Required | `#include` 后应当是 `<filename>` 或 `"filename"` | AST |
| R.20.4 | Required | 宏名不应当与关键字相同 | AST（本轮：`macro-named-keyword`） |
| R.20.5 | Advisory | 不应当使用 `#undef` | AST（本轮：`undef-directive`） |
| R.20.6 | Required | 形似预处理指令的记号不应当出现在宏实参内 | AST（本轮：`directive-in-macro-arg`） |
| R.20.7 | Required | 宏形参展开后的表达式应当用括号括起 | AST（本轮：`macro-param-not-parenthesised`） |
| R.20.8 | Required | `#if`/`#elif` 的控制表达式应当求值为 0 或 1 | AST（本轮：`if-expression-not-zero-or-one`） |
| R.20.9 | Required | `#if`/`#elif` 控制表达式中的标识符应当在求值前被 `#define` | AST |
| R.20.10 | Advisory | 不应当使用 `#` 与 `##` | AST（本轮：`hash-in-macro`、`token-pasting-macro`） |
| R.20.11 | Required | `#` 后的宏形参不应当紧跟 `##` | AST（本轮：`hash-hash-adjacent`） |
| R.20.12 | Required | 作为 `#`/`##` 操作数的宏形参只应当用作这两个运算符的操作数 | AST |
| R.20.13 | Required | 首个记号是 `#` 的行应当是合法的预处理指令 | AST |
| R.20.14 | Required | `#else`/`#elif`/`#endif` 应当与 `#if`/`#ifdef`/`#ifndef` 同文件 | AST（本轮：`else-after-else`） |
| R.21.1 | Required | 不应当对保留标识符或保留宏名用 `#define`/`#undef` | AST（本轮：`undef-of-reserved`） |
| R.21.2 | Required | 不应当声明保留标识符或保留宏名 | AST（本轮：`identifier-reserved-word`） |
| R.21.3 | Required | 不应当使用 `<stdlib.h>` 的内存分配与释放函数 | AST（本轮：`stdlib-alloc-used`） |
| R.21.4 | Required | 不应当使用 `<setjmp.h>` | AST（本轮：`setjmp-used`） |
| R.21.5 | Required | 不应当使用 `<signal.h>` | AST（本轮：`signal-header-used`） |
| R.21.6 | Required | 不应当使用标准库输入输出例程 | AST（本轮：`stdio-used`） |
| R.21.7 | Required | 不应当使用 `atof`/`atoi`/`atol`/`atoll` | AST（本轮：`atof-call`、`atoi-family-call`） |
| R.21.8 | Required | 不应当使用 `abort`/`exit`/`getenv`/`system` | AST（本轮：`exit-call`、`abort-call`、`getenv-call`、`system-call`） |
| R.21.9 | Required | 不应当使用 `bsearch`/`qsort` | AST（本轮：`bsearch-qsort-used`） |
| R.21.10 | Required | 不应当使用标准库时间与日期例程 | AST（本轮：`time-functions-used`） |
| R.21.11 | Required | 不应当使用 `<tgmath.h>` | AST（本轮：`tgmath-used`） |
| R.21.12 | Advisory | 不应当使用 `<fenv.h>` 的异常处理特性 | AST（本轮：`fenv-used`） |
| R.22.1 | Required | 动态获得的资源应当被显式释放 | DFA |
| R.22.2 | Mandatory | 只有标准库函数分配的内存块才应当被释放 | AST + DFA（本轮：`free-non-heap`） |
| R.22.3 | Required | 同一文件不应当同时以读写方式在不同流上打开 | DFA |
| R.22.4 | Mandatory | 不应当向以只读方式打开的流写入 | DFA |
| R.22.5 | Mandatory | 指向 FILE 对象的指针不应当被解引用 | AST |
| R.22.6 | Mandatory | 流关闭后不应当再使用指向 FILE 的指针值 | DFA |

### 2.2 小结

- **158 条中 102 条由本轮的 AST 规则覆盖**（上表「本轮：」列非空的行）。
- 其余 56 条分三类：编译器/过程侧（4 条）、必须跟值的 DFA（约 30 条）、跨文件一致性（约 6 条，AST 局部只能做一部分）。
- 跨文件一致性类（R.8.3–R.8.6）本轮只落了**单文件内**能判的部分；跨 TU 的一致性留给 DFA 那条任务的全局视角。

---

## 3. 来源二：MISRA C++:2008 与 MISRA C++:2023

### 3.1 两份规范的关系（这一条决定了实现策略）

- MISRA C++:2008 的规则号形如 `5-13-3`（八进制常量的规则是 5-13-3），沿用 ISO C++ 的章节号。
- MISRA C++:2023 **保留了这套编号**（八进制常量仍是 5.13.3），并新增了 `0.x` / `4.x` 系列的语言无关规则。
- ⇒ **同一套实现同时覆盖 C++:2008 与 C++:2023**；规则到两个规范的映射写在同一个映射文件里，不做两份实现。

### 3.2 覆盖方式

- **规范章节表**：本轮从标准 PDF（`D:\work\material\规范\MISRA\MISRA-CPP-2023.pdf`）抽出全部 **179** 条章节的标题，落成仓内可查的表 `fathom-style/scripts/misra_cpp_2023_sections.py`。
- **规则 → 章节的归属**：本轮新建 `fathom-style/scripts/misra_cpp_2023_rule_map.py`，逐条把规则描述与章节标题对照后写定。**没有自造编号**，也没有沿用仓内那份旧映射表 —— 见 §3.3。
- ⇒ **规则 id 是内容型的（`octal-constant`），不是规范型的（`MisraCpp_5_13_3`）**。规范归属在运行期由外部映射解析，规则源码永远不写规范号。
  这样新增一个规范只要改映射文件，规则的源码一行都不用动。

### 3.3 仓内旧映射表的问题（本轮发现，未擅自修改）

仓内既有文件 `fathom-rules/src/main/resources/misra-cpp-2023/misra-cpp-2023-rule-mapping.properties`（175 条）**把规则与章节的对应关系弄错了**。对着标准原文核对，抽样如下：

| 规则 | 旧映射给的章节 | 该章节在标准里讲的是什么 | 标准里真正的对应章节 |
|---|---|---|---|
| `union` | 6.5.1 | 「有外部链接的函数或对象应当放进头文件」 | **12.3.1**「`union` 关键字不应使用」 |
| `public-data-member` | 12.2.1 | 「不应声明位域」 | **14.1.1**「非静态数据成员应当全私有或全公有」 |
| `local-var-hiding` | 10.1.2 | 「`volatile` 限定符应当恰当地使用」 | **6.4.1**「内层作用域的变量不应遮蔽外层作用域的变量」 |
| `register-storage` | 6.9.1 | 「同一实体的所有声明应当用同一类型别名」 | （标准无对应条款） |

全量比对：**226 条本轮认领了 C++ 章节的规则里，有 104 条与旧文件不一致**。

**本轮的处理**：

- 不修改那个文件 —— 它是另一条任务（DFA 能力）也在用的输入，改动会扰动对方的测量数字。
- 本轮的归属写在**新文件** `fathom-style/scripts/misra_cpp_2023_rule_map.py` 里，由 `gen_ast_standards.py` 读取并生成运行期映射。
- `gen_ast_standards.py` 每次生成时会把两份对照一遍并打印差异条数，让不一致**可见**而不是静默。
- 生成器还会校验：规则 id 必须在目录里、章节号必须在标准表里，否则**直接失败**。

> 这一条的意义不只是数字好看：**基准要用标准当尺子**。尺子本身指错了地方，量出来的「规则命中率」就是假的。

### 3.4 本轮未覆盖的部分

| 项 | 说明 |
|---|---|
| C++:2023 的其余章节 | 179 条里本轮覆盖 119 条；其余是纯过程侧要求（文档、构建、需求追溯）或必须跟值才能判的 |
| C++:2008 独有的 `6-x-x` 语言无关规则 | 与 C++:2023 的 `0.x` 系列同源，已由同一批规则覆盖（语言无关那部分） |
| 需要跨编译单元的类型/继承关系判据 | DFA 那条任务 |

---

## 4. 来源三：Juliet C/C++ v1.3（118 个家族）

语料位置：`D:\work\tools\testcase\Juliet_Test_Suite_v1.3_for_C_Cpp-master\C\testcases`（118 个家族目录，101,231 个 `.c`/`.cpp` 文件）。

### 4.1 真值来源

文件名带真值：

| 文件名后缀 | 含义 |
|---|---|
| `_bad.c` / `_bad.cpp` | 含缺陷 |
| `_good1.cpp` / `_good2.cpp` | 同一段代码的修复版 |
| `_01.c` … `_NN.c` | 变体，无配对 good 文件（既不是 TP 也不是 FP 的候选） |

⇒ 规则一旦挂到某个家族上，就能直接量出 **TP / FN / FP / TN**。

### 4.2 家族分类

**A 类：纯 AST 可判（本轮 55 个）**

CWE134 部分、CWE176、CWE188、CWE195、CWE196、CWE197、CWE222、CWE223、CWE226、CWE242、CWE253、CWE256、CWE259、CWE284、CWE321、CWE325、CWE327、CWE328、CWE338、CWE36、CWE377、CWE390、CWE396、CWE397、CWE398、CWE464、CWE467、CWE468、CWE469、CWE478、CWE479、CWE480、CWE481、CWE482、CWE483、CWE484、CWE500、CWE506、CWE510、CWE511、CWE526、CWE534、CWE535、CWE546、CWE561、CWE562、CWE563、CWE570、CWE571、CWE587、CWE605、CWE615、CWE617、CWE620、CWE674、CWE676、CWE681、CWE685、CWE688、CWE758、CWE761、CWE780、CWE785、CWE835

**B 类：AST 可判一部分（形态规则归本轮，完整判据归 DFA）—— 8 个**

| 家族 | 本轮落的形态规则 | 完整判据为什么必须跟值 |
|---|---|---|
| CWE134 | `format-string` | 只判「格式串参数不是字面量」；污点路径归 DFA |
| CWE252 | `unchecked-return-value` | 只判「返回值被丢弃」；哪条调用链必须检查归 DFA |
| CWE401 | `memory-leak` | 只判「`new`/`malloc` 的结果当场被丢掉」；存活期归 DFA |
| CWE415 | `double-free` | 只判「同一作用域内同一个名字被 free 两次」 |
| CWE416 | `use-after-free` | 只判「同一作用域内 free 之后又用同一个名字」 |
| CWE457 | `uninitialized-variable` | 只判「声明后在任何读之前被无条件覆盖」 |
| CWE590 | `free-non-heap` | 只判「free 的实参不是任何分配函数的返回值」 |
| CWE762 | `mismatched-management` | 只判「`new`/`delete` 与 `malloc`/`free` 的配对形式」 |

**C 类：必须跟值（DFA 那条任务）**

CWE15、CWE23、CWE114、CWE121、CWE122、CWE123、CWE124、CWE126、CWE127、CWE190、CWE191、CWE194、CWE244、CWE247、CWE272、CWE273、CWE319、CWE364、CWE366、CWE367、CWE369、CWE391、CWE400、CWE401、CWE404、CWE415、CWE416、CWE426、CWE440、CWE457、CWE459、CWE475、CWE476、CWE588、CWE591、CWE665、CWE666、CWE667、CWE672、CWE675、CWE680、CWE690、CWE773、CWE775、CWE78、CWE832、CWE843、CWE90

### 4.3 家族 → 规则 的挂接

`fathom-rules/src/main/resources/ast-standards.properties` 里：

```
unused-variable.cwe                       = 563
unused-variable.juliet-c-cpp-v1.3         = 563
unused-variable.misra-cpp-2023            = 4.0.9
```

一条规则可以同时挂 CWE、MISRA C:2012、MISRA C++:2008/2023、Juliet 家族。

---

## 5. 来源四：商用静态分析工具的规则集

这两个来源是商用工具，其内部规则编号与格式是**实现细节**，不得进入本仓。因此本轮对它们的处理方式是：

1. **只按能力类别建模**，不复制任何厂商的规则定义、编号或文本。
2. 每个能力类别落到 Fathom 自己的**内容型规则 id**，规范归属只写公开的 CWE。
3. 能力类别清单（按公开的 CWE 弱点分类归纳）：

| 能力类别 | 代表弱点 | 本轮规则（示例） |
|---|---|---|
| 死代码 / 不可达 | CWE-561 | `unreachable-statement`、`dead-code-after-return`、`empty-block` |
| 未使用代码 | CWE-563 | `unused-variable`、`unused-parameter`、`unused-function`、`unused-type`、`unused-macro`、`unused-label` |
| 危险 / 过时 API | CWE-676、CWE-477 | `dangerous-function`、`obsolete-function` |
| 硬编码机密 | CWE-259、CWE-321、CWE-256 | `hard-coded-password`、`hard-coded-crypto-key`、`plaintext-password-storage` |
| 弱密码学 | CWE-327、CWE-328、CWE-338、CWE-325 | `weak-crypto-algorithm`、`reversible-hash`、`weak-prng`、`predictable-seed` |
| 信息泄露 | CWE-615、CWE-534、CWE-526 | `info-exposure-comment`、`debug-print-left`、`info-exposure-env-var` |
| 后门 / 陷阱 | CWE-506、CWE-510、CWE-511 | `embedded-malicious-code`、`trapdoor`、`logic-time-bomb` |
| 命令注入 | CWE-78、CWE-90、CWE-134 | `system-command`、`ldap-injection`、`format-string` |
| 路径处理 | CWE-23、CWE-36、CWE-427、CWE-377 | `relative-path`、`absolute-path`、`uncontrolled-search-path`、`insecure-temp-file` |
| 数值转换 | CWE-195、CWE-196、CWE-197、CWE-681 | `signed-unsigned-mismatch`、`numeric-truncation`、`incorrect-conversion` |
| 指针算术 | CWE-467、CWE-468、CWE-469 | `sizeof-pointer-type`、`pointer-scaling`、`pointer-subtraction-size` |
| 资源管理 | CWE-401、CWE-415、CWE-416、CWE-762、CWE-590 | `memory-leak`、`double-free`、`use-after-free`、`mismatched-management`、`free-non-heap` |
| 返回值处理 | CWE-252、CWE-253 | `unchecked-return-value`、`incorrect-return-check` |
| 比较与赋值 | CWE-481、CWE-482、CWE-480 | `assign-instead-of-compare`、`compare-instead-of-assign`、`incorrect-operator` |
| 可达断言 / 常量条件 | CWE-617、CWE-570、CWE-571 | `unreachable-assertion`、`expression-always-true`、`expression-always-false` |
| 注释与代码异味 | CWE-546、CWE-398 | `suspicious-comment`、`todo-comment`、`magic-number`、`long-parameter-list` |

---

## 6. 基准

基准不是「跑通了」，是**每个规则都有可核对的数字**。两层：

### 6.1 第一层：逐规则单元测试（每个规则 1 正 1 反）

- 正例：构造一段必然触发该规则的最小代码，断言 findings 数 == 1（多节点触发的规则按其真实语义断言）。
- 反例：构造一段**结构相似但不触发**的代码，断言 findings 数 == 0。
  这一条是关键：只写正例的规则集等于没有基准 —— 占位实现（对每个同类节点都报一次）能通过全部正例。
- 断言里写死数字，不写「大于 0」。

### 6.2 第二层：Juliet 全语料逐规则 TP/FP/FN/TN

测量工具：`fathom-style/src/main/java/io/github/maijunsec/fathom/style/ast/AstCorpusBaseline.java`。

测量口径：
- 语料：Juliet C/C++ v1.3 全量 101,231 个 `.c`/`.cpp`。
- 每文件：CDT 解析（**不做宏展开**，预处理指令原样保留，否则预处理类规则无从判起）→ 一次 AST 遍历喂给全部规则。
- 打分：按文件名后缀与家族目录判定真值，规则按 `juliet-c-cpp-v1.3` 归属挂到家族上。

| 指标 | 含义 |
|---|---|
| TP | 家族内 `_bad` 文件中该规则触发了 |
| FN | 家族内 `_bad` 文件中该规则没触发 |
| FP | 家族内 `_good` 文件中该规则触发了 |
| TN | 家族内 `_good` 文件中该规则没触发 |
| other | 规则在不属于其家族的语料上触发（人工复核量） |

**没有挂家族的规则没有真值**，对它们只报「触发了多少文件」与「other」——后者就是人工复核的规模。

---

## 7. 实现台账（逐条状态）

台账由 `fathom-style/scripts/ast_rule_catalog.py` 维护，`gen_ast_standards.py` 生成两份运行期资源：

| 文件 | 内容 |
|---|---|
| `fathom-rules/src/main/resources/ast-standards.properties` | 规则 id → 规范（`cwe` / `misra-c-2012` / `misra-cpp-2008` / `misra-cpp-2023` / `juliet-c-cpp-v1.3`） |
| `fathom-style/src/main/resources/ast-rule-catalog.txt` | 规则 id → 类名 → 分类包；测试用它核对「目录里的规则都有实现」 |

规范归属的来源分三层，各自有单独的真相源：

| 表 | 文件 | 作用 |
|---|---|---|
| 目录 | `fathom-style/scripts/ast_rule_catalog.py` | 哪些规则存在、属于哪个包、判据是什么 |
| 标准章节表 | `fathom-style/scripts/misra_cpp_2023_sections.py` | MISRA C++:2023 全部 179 条章节的标题与分类（从标准 PDF 抽出） |
| 规则 → 章节 | `fathom-style/scripts/misra_cpp_2023_rule_map.py` | 每条规则覆盖哪条章节（逐条对照标题写定） |

规则分类包与条数：

| 包 | 条数 | 内容 | 覆盖的规范章节 |
|---|---|---|---|
| lexical | 22 | 字面量写法、注释、标识符、词法运算符 | 14 |
| declaration | 37 | 声明形态、类型、初始化、枚举、存储类 | 17 |
| statement | 41 | 控制流、跳转、死代码、循环、switch | 13 |
| expression | 43 | 类型转换、强制转换、移位、副作用、求值顺序 | 19 |
| class | 48 | 类成员、继承、特殊成员函数、运算符重载 | 21 |
| function | 22 | 递归、形参、返回路径、函数定义形态 | 13 |
| preprocessor | 27 | 宏体、条件编译、包含、指令 | 11 |
| library | 39 | 标准库使用、分配/释放、资源 | 20 |
| quality | 32 | 死代码、未使用、注释、赋值与比较、常量条件 | 4 |
| security | 37 | 机密、密码学、信息泄露、注入、路径、数值转换 | 8 |

**台账的自动核对**：

- `ast-rule-catalog.txt` 里的每一条规则都必须有一个实现类，测试逐条比对 —— 目录里有、实现里没有（或反过来）都是失败。
- 每条规则都必须声明 `nodeTypes`，否则它永远不会触发。
- 每条规则都必须挂到至少一个规范上，否则「这条规则对应哪条标准」是空的。
- 生成器校验：规则 id 必须在目录里、章节号必须在标准表里，否则**直接失败**而不是生成一份错的映射。

---

## 8. 与 DFA 那条任务的边界

| 本轮（AST 风格） | DFA 那条任务 |
|---|---|
| 声明形态、类型、字面量、运算符、语句结构、宏体 | 污点传播 |
| 单文件内的控制流结构（不可达、死代码、缺 default） | 跨函数的路径条件、守卫跟踪 |
| 单作用域内的名字关系（遮蔽、未使用） | 指针别名、堆模型 |
| 单个表达式的类型转换形态 | 符号执行、Z3 约束求解 |
| 标准库调用的**名字**与形态 | 污点源/汇的**值**传播 |
| 预处理指令的文本形态 | 编译数据库、跨 TU 解析 |

**没有一条规则同时落在两边**：每条规则要么只看语法树，要么需要跟值。

---

## 9. 文档与代码纪律

- 代码注释与提交信息：**英文**。
- **不出现任何商用工具名**（厂商名、产品名、内部格式名、专有开关名）。需要指代时写 "a commercial static analysis tool"。
- 引用代码用「文件路径 + 符号名」，不用行号。
- 规则 id：内容型、小写、连字符分隔、跨版本稳定；规范归属在外部映射里，规则源码永不写规范号。
