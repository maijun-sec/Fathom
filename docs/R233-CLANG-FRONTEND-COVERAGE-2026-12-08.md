# R233 — Clang 前端覆盖度分析：AST 全面性、TAC 语义覆盖、C/C++ 分治

> 本文回答三个问题，并把结论落到了代码上：
> 1. 编译命令的捕获与转换由谁做（已改为 CommandCapture）；
> 2. 当前 parse 支持的 AST 是否全面（**不全面**，缺口已逐条列出）；
> 3. 支持的 TAC 是否能完整覆盖 C/C++ 语义（**不能**，缺口已按影响排序）。
>
> 引用一律用「文件路径 + 符号名」，不用行号——代码会变，行号是一次性快照。

---

## 0. 结论摘要

| 问题 | 结论 |
|---|---|
| 编译命令捕获与转换 | 已从本仓的手写翻译器改为 CommandCapture 完成，产出 clang 样式 `compile_commands.json` |
| 前端技术栈 | python3 + libclang 侧车（worker）→ JSON AST → Java `ClangTranslator` → TAC；本轮保持不变并补齐了语言判定 |
| parse 支持的 AST 是否全面 | **不全面**。18 项静默丢失（丢失后分析会给出错误结论，而不是少报），其中 13 项属 C++ 独有语义，另 5 项 C 与 C++ 共有 |
| 支持的 TAC 能否完整覆盖 C/C++ 语义 | **不能**。IR 的 38 个指令中只有 22 个真正会被构造；缺的恰好是异常、原子、可变参、具名成员访问那一组 |
| C/C++ 是否被当作两个语言 | **本轮开始是**：语言判定由驱动决定并写进 IR；但 IR 的类型模型仍把 C++ 类当结构体，成员函数、虚分派、模板实例化仍未建模 |

一句话结论：**这条前端目前对 C 是可用的，对 C++ 只是部分可用**；两者共用一套 TAC，而后者的语义在 IR 里根本没有位置。

---

## 1. 本轮改造：编译命令捕获与转换交给 CommandCapture

### 1.1 改了什么

| 位置 | 改动 |
|---|---|
| `CommandCaptureTool`（新增） | 定位并调用 CommandCapture：`FATHOM_CCAP` 环境变量 → `fathom.clang.ccap` 系统属性 → `PATH` → 开发检出目录 |
| `CompileDatabaseCapture`（新增） | 捕获与转换管线：把已有编译库/构建日志转成 clang 样式库；也可用 `ccap build` 直接跑一次构建来捕获 |
| `CompileCommandTranslator`（重写） | **删除了手写的 MSVC→clang 翻译**。现在只做 libclang 侧的事：丢弃解析用不到的选项、去掉源文件参数、补 `-working-directory`、钉住目标三元组、判定语言 |
| `ClangProjectParser.prepareDatabase`（新增） | 编译库若已是 clang 样式就原样使用；否则走捕获工具转换 |
| `ScanRunner` / `ScanConfig` / `ScanMain` | 新增 `--ccap PATH`；Clang 前端在解析前先把编译库过一遍捕获工具 |
| `CompilationDatabase.Entry.compiler`（新增字段） | 编译库的扩展字段，记录构建真正用的编译器——目标三元组只能由它推导 |

### 1.2 为什么必须换掉手写翻译

原来的 `CompileCommandTranslator.convertMsvcFlag` 是一份**手写的小型切换表**，它有三个静默错误（都已由实测复现）：

- `/D NAME`（分离式宏定义）**丢值**：产出 `-D`，宏名消失；
- `/I dir`（分离式包含路径）**丢目录**：产出裸 `-I`；
- `/FI file`（强制包含头）被当成**源文件**，于是编译库的 `file` 字段指向那个头而不是真正的源文件。

这三条都不会报错，只会**让分析少看见东西**。切换表在 CommandCapture 里，那一份是经过测试的；本仓再放一份，就等于有两份 bug。

### 1.3 CommandCapture 侧为此补的能力

为了让「转换后仍然是可用的编译库」，CommandCapture 增了一个输出格式 `clang-db`：

- `arguments` 是 clang 参数（`clang` / `clang++` 驱动 + clang 选项拼写）；
- `directory` 与 `file` **原样保留**——相对包含路径只对着正确的目录才解析得出来；
- 额外写一个扩展字段 `compiler`，记录原编译器（目标三元组靠它推导）。

同时修了 CommandCapture 里三处 MSVC 拼写解析缺陷：`/D`、`/U`、`/I`、`/FI`、`/external:I`、`/imsvc`、`/Fo` 的**分离式**取值现在都会被正确取走；「下一个 token 是不是选项」的判定改为**按编译器家族**（MSVC 用 `/`，unix 用 `-`），否则 `/D /std:c++17` 会把语言标准吞成宏的值。

### 1.4 已知保真度缺口

转换后的命令**不会**带上原编译器隐式预定义的宏（`_MSC_VER`、`_MSVC_LANG` 等）。这意味着 MSVC 构建的源码在 libclang 下会看到不同的预处理分支。这是「编译命令 → clang 命令」这一步的固有损失，已记录在案，未在本轮修复。

---

## 2. 前端架构：python3 + libclang

现状即用户要求的形态，未改动主干：

```
compile_commands.json  ──CommandCapture──▶  clang 样式编译库
                                              │
                                     python3 + libclang 侧车
                                     (clang_worker.py, 一行一个 JSON 请求)
                                              │
                                          JSON AST
                                              │
                              ClangTranslator（Java）──▶ TAC
```

- 侧车进程池在 `ClangSidecarPool`，每个进程内串行解析（libclang 的线程契约就是进程级串行），Java 侧的 TAC 构建与解析重叠。
- 绑定用的是 PyPI 的 `libclang` 包，其 `cindex.py` 是**裁剪版**：`CursorKind` 名字缺几个、`Cursor.get_fields` / `get_enumerators` 不存在、转换以嵌套 UNEXPOSED 表达而非 IMPLICIT_CAST。worker 用 `_KindProxy` 发一个**永不匹配**的哨兵来兜住缺失名字。
- 机器上已就绪：`.venv-clang`（Python 3.14.3 + `libclang-18.1.1`），由 `ClangPython` 自动发现。

---

## 3. AST 覆盖分析

完整证据见附录 A（`docs/R233-CLANG-AST-COVERAGE-AUDIT.md`，英文，86 KB）。此处是结论。

### 3.1 已处理的 cursor kind

worker 的 `translate_expr` / `translate_stmt` / `translate_decl` 三个分派覆盖了常见的表达式、语句与声明；Java 侧 `ClangTranslator.declaration` / `statementInner` / `expressionInner` 三个分派把 AST 节点变成 TAC。

**一个结构性问题**：`AstNode` / `AstType` 是开放的 JSON 访问器，schema 实际由那三个分派决定，没有集中的枚举。于是：

- **声明被丢弃是隐形的**：`translate_decl` 产出不带 cursor kind 的 `UnknownDecl`，而 `ClangTranslator.declaration` 对它直接返回，**不留任何标记**（表达式与语句会留标记）。
- 现有的覆盖门禁**看不见函数体级的丢失**：`R618FeatureMatrix.meaningful` 把 `TacBuilderContext.exitFunction` 隐式补的 `Return` 也算进去，于是「函数体被清空」永远不会触发 EMPTY 判定。

### 3.2 C 侧的主要缺口

| 构造 | 状态 | 丢失了什么 |
|---|---|---|
| 长度未知的数组（VLA） | 静默丢失 | 变成**零长度数组**，于是任何 VLA 写入都像越界 |
| 指定初始化器（数组形式） | 静默丢失 | 写到**位置下标**而不是指定下标 |
| 隐式/窄化转换 | 静默丢失 | 转换是透明的，收窄不可见 |
| 枚举 | 静默丢失 | 值域被当成整个 `int` 区间，有符号性丢失 |
| `if` / `switch` 带初始化语句（C23） | 静默丢失 | 与 C++17 同一个缺口：子节点按**位置**取 |
| `restrict` / `volatile` / `thread_local` / `constexpr` | 丢弃 | 纯拼写或语义属性，与 C++ 同名属性一起被混同 |

### 3.3 C++ 侧的主要缺口

| 构造 | 状态 | 丢失了什么 |
|---|---|---|
| `try` / `catch` | 静默丢失 | **整个区域被抹掉**，不留标记 |
| 成员字段的值 | 静默丢失 | **完全没有建模**，字段身份靠构造函数的第一次赋值反推 |
| range-based `for` | 静默丢失 | 被降成**单次迭代的 if** |
| `if` / `switch` 带初始化语句（C++17 / C23） | 静默丢失 | 子节点按**位置**取，分支极性反转、switch 体丢失 |
| lambda 捕获 | 静默丢失 | 捕获模式未建模，init-capture 的初值丢失 |
| 字段序号解析 | 静默丢失 | 继承/位域/匿名成员全部落到 0 号字段 |
| 模板特化 | 静默丢失 | 用**泛型模板的布局**分析 |
| `dynamic_cast` | 静默丢失 | 退化成无条件转换 |
| `throw` / `noexcept(expr)` | 静默丢失 | 操作数被丢弃 |
| `new` / placement `new` | 静默丢失 | **从不调用构造函数** |
| 虚分派 | 静默丢失 | 重写方法**永远不会被分析**（系统性漏报） |
| 重载解析 | 静默丢失 | 调用点只按**名字**匹配 |
| `delete` / `delete[]` | 静默丢失 | 两者不可区分，**析构函数从不调用** |
| 默认实参 | 静默丢失 | 调用点传 `0`，常量错、漏读越界 |
| 访问控制、`explicit`、`override`/`final`、`inline namespace`、`friend`、`using` | 丢弃 | 与 C 的同名属性混同 |

### 3.4 静默丢失清单（18 项，按影响排序）

完整表述见附录 A 的 “Silent-loss findings”。这里的判据是：**丢掉之后，分析给出的结论是错的，而不只是少报**。编号与附录 A 的 S1–S18 一一对应，括号里是这项缺口所属的语言。

| # | 缺口 | 语言 |
|---|---|---|
| S1 | `CXX_TRY_STMT` —— 整个 try/catch 区域被抹掉，无标记（`translate_stmt`） | C++ |
| S2 | C++ 成员字段值完全未建模（`ClangTranslator.reference`、`memberInitialisers`） | C++ |
| S3 | range-based `for` 被降成单次迭代的 `if`（`ClangTranslator.rangeForStatement`） | C++ |
| S4 | `if`/`switch` 带初始化语句：子节点按位置取，分支极性反转、switch 体丢失 | C++17 / C23 |
| S5 | lambda 捕获：模式未建模、init-capture 初值丢失（`clang_worker._lambda_captures`） | C++ |
| S6 | 长度未知的数组 → 零长度数组（`translate_decl` + `ClangTypeMapper.toTac`） | C / C++ |
| S7 | 指定初始化器的数组下标写到位置下标（`ClangTranslator.initializerList`） | C / C++ |
| S8 | 默认实参在调用点传 `0` | C++ |
| S9 | 隐式/窄化转换透明，无 `Cast` 节点 | C / C++ |
| S10 | 继承/位域/匿名成员的字段序号落到 0（记录表只按名字索引） | C++ |
| S11 | 模板特化用泛型模板的布局分析 | C++ |
| S12 | `dynamic_cast` 无条件转换 | C++ |
| S13 | `throw` / `noexcept(expr)` 的操作数丢弃 | C++ |
| S14 | `new` 不调用构造函数；placement `new` 退化为普通分配 | C++ |
| S15 | 无虚分派，重写方法永远不会被分析 | C++ |
| S16 | 重载解析只按名字 | C++ |
| S17 | 枚举值域为整个 `int`，有符号性丢失 | C / C++ |
| S18 | `delete[]` 与 `delete` 不可区分，析构函数不调用 | C++ |

---

## 4. TAC 语义覆盖分析

完整证据见附录 B（`docs/R233-TAC-EXPRESSIVENESS-AUDIT.md`，英文）。此处是结论。

### 4.1 结构性结论

> `TacInstruction` 允许 38 个记录，但**全仓只有 22 个真正被构造过**。

从未被构造的 16 个恰好是承载异常语义、原子性、可变参与具名成员访问的那一组：
`Invoke`、`LandingPad`、`Resume`、`VariadicCall`、`VAStart`/`VAArg`/`VAEnd`、`AtomicLoad`/`AtomicStore`/`AtomicRMW`/`AtomicCmpXchg`、`Fence`、`MemberLoad`/`MemberStore`、`ArrayLoad`、`Label`。
`TacType.Atomic`、`Vector`、`Complex` 同样从未被实例化。

也就是说：**IR 里画了格子，但前端从不往里放东西**。

另有一处文档与代码矛盾：`fathom-tac/docs/COVERAGE.md` 声称 `_Atomic T` 降成 `TacType.Atomic` 加 `AtomicLoad`/`AtomicStore`，代码里这些记录从未被构造。这是一处**会让人以为覆盖到了的盲区**，比缺功能更危险。

### 4.2 类型模型

- C 结构体与 C++ 类**没有区分**（都是 `TacType.Struct`）；
- 没有字段偏移、没有填充、没有位域、没有继承、没有虚表；
- union 只存成员**类型**不存成员**名**，`TypeMapper.fieldIndexOf` 只处理 `Struct` ⇒ 每个 union 成员访问都落到 0 号；
- typedef 被擦除；`restrict` 从不记录（`TypeMapper.map` 传的是 `false`）；
- `Function.isVariadic` 恒为 `false`；多重继承塌成单亲。

### 4.3 操作数模型

- 只有 `TacVar` / `TacConst`，**没有内存操作数**；
- `&x` 是一个**名字字符串常量**，不是指针值；
- `this` 是字符串 `"this"`；
- `Mem2Reg` 是逐块的，没有支配边界 ⇒ 跨块读变成 `UNINIT`（CWE-457 误报），并且它**删掉了 `Alloca`**。

### 4.4 控制流模型

忠实的部分：`if` / `while` / `do-while` / `for` / `switch`（靠顺序边表达 fall-through）/ `goto` / 标签 / `?:`（`Branch` + `Phi`）。
`ExpressionTranslator.translateConditional` 是整个 IR 里应当被照抄的范式。

不忠实的部分（按影响排序，完整 20 项见附录 B）：

1. **`&&` / `||` 不短路** —— 两侧都求值。`if (p != NULL && *p == 1)` 里的解引用会被报出来（误报），整族「有守卫保护」的检查全部失效。**修法不需要新 IR**：照 `translateConditional` 的形状降成 `Branch` + `Phi`。
2. **`try`/`catch`/`throw` 直线降级** —— 没有 unwind 边，handler 体是普通可达代码（里面每一条发现都是误报），`throw` 完全没有分支。`Invoke`/`LandingPad`/`Resume` 与 `TacCfg.EdgeKind.UNWIND` **已经存在**，`TacCfgBuilder` 已经在建这些边。
3. **循环携带的值不在 SSA 里** —— `LoopPhi` 是**刻意的空操作标记**，`TacBuilderContext.seedBlockDefs` 在循环头提前返回。循环里写的污点在循环后读不到（漏报），只在循环里赋值的变量在循环头被读成未初始化（误报）。
4. **range-based `for` 变成死循环** —— `Branch(TacConst(1L), body, exit)`，出口块不可达。
5. **C++ 类数据成员没有定义点** —— `DeclarationTranslator.translateClass` 跳过所有非 static 成员声明。
6. **没有虚分派** —— 经基类指针的调用只解析到一个静态目标，**重写方法里的漏洞系统性漏报**。
7. `continue` 在 `switch` 里会跳出 switch（`translateSwitch` 压的是 `(exitLabel, exitLabel)`）。
8. 非字面量的 `case` 值全塌成 `0`（`extractCaseValue`）。
9. `buf[i] += 3` 变成 `buf[i] = 3` —— 旧值被丢弃。

### 4.5 一个必须记住的前提

TAC 审计针对的是 `fathom-tac` 的 CDT 构建器（`ExpressionTranslator` / `StatementTranslator` / `DeclarationTranslator`）。
**Clang 前端并不走它们**：`ClangTranslator` 只复用 `TacBuilderContext`（作用域、SSA 版本、块封存）与 `Mem2Reg`，**表达式/语句/声明的下降逻辑是它自己重写的一套**。

⇒ **两套后端的下降语义已经分叉。** 本节第 1、4、9 条等结论描述的是 CDT 路径；Clang 路径的对应缺口见第 3 节（其中 range-based `for`、指定初始化器、复合赋值等在 Clang 路径上同样有问题，但形态不同）。

这本身是「实现得很别扭」的一个来源：**同一份 TAC，两套下降逻辑，行为不一致**。后续应当把下降逻辑收敛到一处，让 Clang 与 CDT 共用。

---

## 5. C 与 C++ 作为两个语言

### 5.1 本轮落地的部分

| 位置 | 内容 |
|---|---|
| `io.github.maijunsec.fathom.tac.ir.SourceLanguage`（新增） | 语言枚举与判定：驱动 → 强制语言（`-x`）→ 文件名；`clang-cl` **不作决定**（它两种语言都编） |
| `TacProgram.language` / `setLanguage`（新增） | IR 记录自己建模的是哪种语言，下游（检查器、调用图、类型映射）可以问 |
| `ClangTranslator.translate` | 把 AST 的语言写进 TAC 程序 |
| `CompileCommandTranslator.toRequest` | 语言由**驱动**决定（`clang` → C，`clang++` → C++），强制语言覆盖，文件名兜底 |
| CommandCapture `clang-db` 导出 | 驱动按语言选（`clang` / `clang++`），而不是 MSVC 家族的 `clang-cl`——后者两种语言都编，说不清语言 |

这一条不是形式主义：**驱动选择会改变 ABI**（`clang++` 链接 C++ 运行时，`clang` 不链接），而语言判定错位会让同一个 `.c` 文件在两种语言下被当成不同程序。

### 5.2 尚未区分的部分（IR 层）

即便语言记录下来了，**IR 的表达能力仍然把两者当同一种语言**：

- C 结构体与 C++ 类都是 `TacType.Struct`，没有区分；
- 成员函数、虚分派、模板实例化、异常展开、`this` 对象都没有 IR 位置；
- C++ 独有构造在 IR 里大多落成「近似 C」的形状（类→结构体、`new`→分配、`catch`→直线代码）。

⇒ **语言标记只是必要条件，不是充分条件。** 要真正把两者当作两个语言，IR 需要新增：类的成员表与虚表、成员函数的接收者、模板实例化的独立体、异常边。

---

## 6. 后续工作排序

| 优先级 | 事项 | 影响的误报/漏报 |
|---|---|---|
| P0 | `&&` / `||` 短路（Clang 路径同样要改） | 整族「有守卫保护」的检查当前全部误报 |
| P0 | `try`/`catch`/`throw` 的 unwind 边 | catch 体里的发现全是误报；抛出的污点全部漏报 |
| P0 | 虚分派建模 | 重写方法里的漏洞系统性漏报 |
| P0 | C++ 成员字段的定义点 | 构造函数里写字段的污点无处落地 |
| P1 | 循环携带值的 SSA（真 `LoopPhi`） | 循环内污点在循环后丢失（漏报） |
| P1 | 长度未知的数组不塌成零长度 | VLA 的每次写入都像越界 |
| P1 | 指定初始化器按指定下标写 | 字段敏感性检查全错 |
| P1 | 隐式转换显式化 | 窄化不可见，整数溢出类检查失准 |
| P2 | 枚举值域与有符号性 | 值域类检查失准 |
| P2 | `&&`/`||` 之外：`case` 值、`continue` 语义、复合赋值保留旧值 | 各自漏报/误报 |
| P2 | 收敛 Clang 与 CDT 两套下降逻辑 | 同一份源码两种后端结论不一致 |
| P3 | 变长参、`_Atomic`、位域、`restrict`、`setjmp`/`longjmp` | 各自的族缺失 |
| P3 | MSVC 隐式预定义宏（`_MSC_VER` 等）的补齐 | MSVC 构建的预处理分支与真实构建不同 |

---

## 附录

- **A**：`docs/R233-CLANG-AST-COVERAGE-AUDIT.md` —— AST 覆盖审计全文（英文）。含已处理 cursor kind 一览、C 与 C++ 逐构造的 `captured`/`partial`/`dropped`/`silent-loss` 判定表、18 项静默丢失的完整场景描述。
- **B**：`docs/R233-TAC-EXPRESSIVENESS-AUDIT.md` —— TAC 表达力审计全文（英文）。含 38 个操作码表、类型/操作数/控制流模型、C 与 C++ 各 70 行覆盖表、按影响排序的 20 项缺口及最小修法。

两份审计都由独立子代理通读源码生成，符号引用可核对。
