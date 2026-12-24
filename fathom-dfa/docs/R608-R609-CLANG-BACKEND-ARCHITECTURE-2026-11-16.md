# R608 / R609 — Clang TAC 后端：架构、语法全覆盖、位置栈

> 日期：2026-11-16
> 范围：新模块 `fathom-clang`、`fathom-tac`（`TacBuilderContext`）、`fathom-main`（CLI）
> 目标：把「基于 Eclipse CDT 的 TAC 生成」之外，再做一套**基于 clang** 的 TAC 生成器，
> 默认走 clang、输入编译数据库、支持参数控制，并把**全部语法特性**正确转换成 TAC。

R610 / R611 在这个基础上继续做跨后端一致性收敛，见
[R610-CLANG-TAC-PARITY-2026-11-16.md](R610-CLANG-TAC-PARITY-2026-11-16.md) 与
[R611-CLANG-TAC-QUALITY-2026-11-16.md](R611-CLANG-TAC-QUALITY-2026-11-16.md)。

---

## 1. 形态：Python libclang sidecar + 自定义紧凑 AST + 复用 TacBuilderContext

### 1.1 为什么是 sidecar 而不是 JNI

libclang 有**进程级全局状态**，一个 JVM 进程里只能同时跑一次解析。
把解析放进独立进程，就把这个限制从「整个扫描」缩到「一个 worker 进程」：

- Java 侧维持 N 个 worker 进程，每个**串行**解析（这正是 libclang 的线程契约），
  TAC 构建在 Java 侧并行 ⇒ 解析与翻译重叠。
- 不用 JNI：JNI 会把 libclang 的全局状态带进 JVM，限制就又回来了。
- 不用 `clang -ast-dump=json`：那份 JSON 每个文件几 MB、不带宏信息、节点名是
  Clang 内部命名。
- 不用 ctypes 直调：绑定层不稳定，调试成本高。

### 1.2 通信协议

sidecar 常驻进程，**一行一个 JSON 请求、一行一个 JSON 响应**（stdin/stdout）：

```json
请求  {"id":1,"file":"C:/src/a.c","args":["-std=c11"],"defines":{},"includes":["C:/inc"],"language":"c"}
响应  {"id":1,"ok":true,"ast":{"decls":[...],"records":{...},"diagnostics":[...]}}
```

worker 发出的是**自定义紧凑 AST**（只带 TAC 翻译器需要的字段，稳定 schema），
不是 Clang 的 AST dump。

### 1.3 SSA 只有一份

Java 侧翻译器直接复用 CDT 后端那一套 `TacBuilderContext`
（SSA 版本分配 / Phi / 作用域遮蔽）。**两套后端共用同一个 builder**，
所以「SSA 语义」只有一个实现，不会出现「Clang 后端的 SSA 和 CDT 后端的 SSA 不是一回事」。

模块依赖方向：

```
fathom-parser  ←  fathom-tac  ←  fathom-clang / fathom-dfa
                                   ↑
                             fathom-main（CLI，两个后端都从这里进）
```

`fathom-clang` 传递依赖 `fathom-parser` ⇒ **可以在 `fathom-clang` 的测试作用域内
做 CDT/Clang 跨后端对比**（`ClangBackendParityTest` 就住在那里）。

---

## 2. CLI 与选项

```
ScanMain --frontend clang|cdt --input <compile_commands.json> [--no-cache] -o out.ndjson
```

- `--frontend` 默认 **clang**。
- `--input` 接受**编译数据库**（`compile_commands.json`）；也接受单个源文件
  （自动合成一条目的数据库）。
- Clang 后端的编译数据库文件名必须正好是 `compile_commands.json`；
  Windows 路径在 JSON 里要双反斜杠（用 Python `json.dump` 生成，别手写）。
- `--no-builtin-headers` 可关掉建模头。

---

## 3. 建模头（modeled headers）

PyPI 的 `libclang` 包**带共享库但不带编译器自带头文件**，所以 `#include <stdio.h>`
在没装 libc 的机器上解析不了。项目本来就为 CDT 后端准备了一份系统头模型
（`modeled_system_headers.h`），`ModeledHeaders` 把它**物化成一个目录**：

- 25 个头名（`stdio.h` / `stdlib.h` / `string.h` / `sys/stat.h` / …），
  内容是同一份模型（模型自带一个 guard 宏，所以每个名字写同样的内容是安全的）；
- Clang 侧默认 `-nostdinc` + 把该目录加进 include 路径 ⇒ **模型是系统声明的唯一来源**，
  与 CDT 后端的空 include provider 行为一致，两后端才可比；
- 因为 Clang 预定义了 `size_t`、把 `_Bool` 当关键字，模型里对应两处要用
  `-DFATHOM_MODELLED_SKIP_SIZE_T` / `-DFATHOM_MODELLED_SKIP_BOOL` 跳过。

> **已知缺口**：`io.h` / `fcntl.h` / `sys/types.h` / `sys/stat.h` / `wchar.h` /
> `new` 未覆盖 ⇒ Juliet 的 `std_testcase.h` 会触发 `'io.h' file not found` 的
> fatal 诊断。实测**不影响函数产出**（会丢诊断），但补齐是明确的后续项。

---

## 4. 共享层：后端中立的位置栈

### 4.1 问题

CDT 后端的位置来自 **AST 栈**（`ctx.pushAstNode` / `popAstNode`），
共享 helper（`gep` / `load` / `store` / `alloca`）从那里取位置。
Clang 后端没有 AST 栈，只有自己那份紧凑 JSON ⇒ helper 拿不到位置
⇒ 位置覆盖率 67/78，**CWE_476/119/125/787 的告警没有行号**。

### 4.2 做法

在 `TacBuilderContext` 里加一个**后端中立的位置栈**：

```java
private final Deque<Optional<SourceLocation>> locationStack = new ArrayDeque<>();
public void pushLocation(SourceLocation loc) { ... }
public void popLocation() { ... }
public Optional<SourceLocation> currentLocation() { ... }
```

- `emit(ins)` 在 **AST 栈为空**时回退到位置栈；
- `enterFunction` 清空位置栈；
- CDT 侧继续走 AST 栈（**零改动**）；
- Clang 侧在 **function / statement / expression** 三处 push/pop。

结果：Clang TAC 的位置覆盖 **67/78 → 73/78**，CWE_476/119/125/787 的告警恢复行号。

---

## 5. 语法全覆盖（R609）

### 5.1 门禁

两支探针文件，一个语言构造一个函数：

| 文件 | 覆盖 |
|---|---|
| `fathom-clang/src/test/resources/io/github/maijunsec/fathom/clang/features/features_c.c` | F01–F28 |
| `fathom-clang/src/test/resources/io/github/maijunsec/fathom/clang/features/features_cpp.cpp` | F30–F55 |

`ClangFeatureCoverageTest` 断言：

1. 清单里的**每个函数都进了 TAC**；
2. **全项目零 `unhandled` 标记** —— 这是「没有东西被静默跳过」的机器可查形式：
   翻译器对看不懂的构造会发一条 `unhandled ...` 注释而不是悄悄丢掉，
   所以「一处标记都没有」就等于「什么都没跳过」；
3. 位置覆盖率 ≥ 90%；
4. canonical for 循环填了 LoopInfo。

### 5.2 补齐的十个语法缺口

| 缺口 | 处理 |
|---|---|
| `PAREN_EXPR` | 分组表达式不产生值节点，保留操作数身份 |
| `MEMBER_REF` | 设计化初始化 `{[1] = 10}` |
| 函数指针声明 | `int (*fp)(int)` 的参数属于**类型**不是值（否则会丢初始化器） |
| 数组初始化器 | `int buf[10] = {...}` 走 ArrayStore 路径（bound 与 initializer 是两个子节点，不能取最后一个） |
| 逗号表达式 | |
| 复合字面量 | `CompoundLit` |
| 赋值表达式作值 | |
| 类模板成员函数 | parent 判定补 `CLASS_TEMPLATE` / `FUNCTION_TEMPLATE` |
| 成员函数模板 | record methods 收集 `FUNCTION_TEMPLATE` |
| `CXX_DYNAMIC_CAST_EXPR` | |

### 5.3 同名方法不再丢

`TacProgram.addFunction` 改用 **`enclosingClass::name`** 作 key（冲突加 `#n` 后缀），
`function(String)` 保留「精确 → 裸名」回退。此前 C++ 里两个类的同名方法会互相顶掉。

> **已知未修**：`InMemoryGlobalTACStore.newId` 仍用**裸名**作 GlobalFunctionId 的
> symbol ⇒ 跨 TU 同名方法仍会折叠。纯 C 影响 0（C 没有方法重名）。

---

## 6. LoopInfo 边表

`LoopInfo`（R132 引入的 per-function 旁表）是**纯 TAC 层产物**，
两个后端都必须填，否则 `LOOP_BOUND` 这类规则在某个后端上永远不触发。

Clang 侧：`forStatement` / `whileStatement` / `doStatement` 末尾调
`ctx.recordLoop(...)`；另外实现 `detectCanonicalFor(AstNode)` 对齐 CDT 的
canonical 判定。实测两后端的 LoopInfo **完全一致**：

```
canonical=true induction=i init=0 bound=100 op=LT step=1
gep indices=[i_1]
```

---

## 7. 隐式转换不产出 Cast（R608）

这个 libclang 构建**不发出 implicit-cast 游标**：`double d = i;` 呈现为
`UNEXPOSED_EXPR(double) -> UNEXPOSED_EXPR(int) -> DECL_REF`。
于是「包装器的类型与操作数的类型不同」成了隐式转换的唯一信号。

R608 的结论：**隐式转换不产出 Cast 节点**，只改写子表达式的类型。
理由与 CDT 后端一致 —— 下游检查器是按 CDT 的 IR 形状写的：
一个被 Cast 包住的 `free(data)` 会**不再被认成 free 了**，污点流与
free-non-heap 判定会静默失效。

数组/函数衰减（`arr2ptr` / `fn2ptr`）保留 Cast 节点，但 Java 侧跳过。

**效果**：CWE_416 语料上 Clang 后端的命中 **0 → 24**。

---

## 8. C++ 三处真 bug（R608）

| bug | 现象 | 修法 |
|---|---|---|
| 构造调用识别 | `Point p(1,2);` 没被认成构造调用 | 用「子节点的起始 offset」判定：普通调用的 callee 与调用同起点，构造调用的第一个参数起点更晚 |
| lambda 内联破坏 CFG | lambda 体被内联进外层函数，CFG 被搅乱 | lambda 降级成**独立合成函数** + 捕获变量前置形参，**不内联** |
| 成员调用丢接收者 | `obj.method()` 的接收者求值但不传参 | 保持 sink 家族名与实参位置语义不变（下游依赖它） |

另外覆盖：成员函数体、模板函数体、构造初始化列表、`this->field`
（降级为「已初始化的未知值」）、lambda 捕获。

---

## 9. 两处关键的方法论

### 9.1 不要从告警数量反推 TAC 形状

**必须直接比 TAC 本身**（`ProbeTacDiff` / `ProbeTacDiffAll` / `ClangBackendParityTest`）。

R610 一开始就栽在这里：上一轮留下的「CDT 的 callee 是 `TacConst`、Clang 的是 `TacVar`，
所以调用图断了」的判断，实测**三个前提全不成立** —— 两边的 `Call.function()` 都是
`TacVar`，而且 `GlobalCallGraphBuilder.addCallSite` 对 `TacVar` callee **也会**
调 `resolveToRealFunction` 按名解析。调用图根本没断。

⇒ **告警数量是分析层的量，不是 TAC 层的量**；两者的偏差要分层归因。

### 9.2 下游允许按临时量**名字前缀**做启发式 ⇒ 两后端命名必须一致且有门禁

`TaintChecker` 会展开 `binop_*` 临时量的基变量；
`FreeNonHeapChecker` 按 `binop` / `gep` 前缀识别指针算术参数。
Clang 侧原来叫 `bin_*` ⇒ **污点流与 free-non-heap 判定静默失效**。

R610 把 Clang 侧命名对齐成 CDT 的：`bin`→`binop`、`un`→`unop`、`cond`→`ternary`
（块标签 `ternary_then` / `ternary_else` / `ternary_merge`），
并由 `ClangBackendParityTest` 守住。

---

## 10. 绑定层（PyPI `libclang`）的已知偏差

worker 里用 `_KindProxy` 解决「绑定缺少某些枚举名」的问题：
`CursorKind.__eq__` 会解引用 `other.value`，拿 `None` 去比会抛
`AttributeError` 而不是返回 False ⇒ 缺名时必须发一个**永不匹配**的哨兵 kind，
不能发 `None`。

方法名也不同：只有 `Type.get_result` / `Type.argument_types` /
`Type.get_array_element_type` / `Type.element_type` / `Cursor.semantic_parent` 这些拼法存在；
`Cursor.get_fields` / `Cursor.get_enumerators` **根本不存在** ⇒ 用 `_record_fields` /
`_enum_constants` 自己的 helper 顶上。

枚举名缺失的还有 `CursorKind.IMPLICIT_CAST_EXPR`（120）与
`CursorKind.UNARY_EXPR_OR_TYPE_TRAIT_EXPR`（136）⇒ 用 libclang C API 的数字常量补。

`ci.Index.parse()` **不支持** `language=` 参数 ⇒ 要用 `args=['-std=...', '-x', lang]`。

> R611 又追加了四个游标形状陷阱（转型有两个子节点 / `ELABORATED` 包装 typedef /
> `GOTO_STMT` 目标在 `LABEL_REF` 子节点 / 依赖型模板体延迟解析），
> 见 [R611 文档](R611-CLANG-TAC-QUALITY-2026-11-16.md) 第 2–5 节。

---

## 11. 回归

| 模块 | R608/R609 末 |
|---|---|
| `fathom-tac` | 290 / 0 |
| `fathom-main` | 62 / 0 |
| `fathom-clang` | 25 / 0（7 + 5 + 6 + 7） |
| `fathom-dfa` | 1200 / 0 / 0（5 skipped） |
