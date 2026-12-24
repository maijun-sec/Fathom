# R618 — C/C++ 语法覆盖：把「不许漏」变成可执行门禁

日期：2026-11-17
模块：`fathom-clang`（Clang/TAC 后端主线）、`fathom-parser`（建模系统头）
相关文档：`fathom-dfa/docs/R618-JULIET-COVERAGE-2026-11-17.md`（本轮的另一半：语料覆盖能力）

---

## 1. 结论先说

用户的要求是：**「这个项目只用来支持 C/C++，TAC 必须把 C/C++ 全部的语法支持完整，支持最新的标准，不允许漏。」**

这句话在工程上无法用「读一遍代码列缺口」来兑现——缺口一定会漏掉。所以本轮的做法是：

> 把「全部语法」写成 **187 个可执行的语法特性探针**，每个探针一个独立翻译单元；
> 用**同一个探针同时驱动 Clang 后端和 CDT 后端**，量出「解析 / 进 TAC / 体非空 / 有降级」四级状态；
> 把量出来的缺口写成**签入仓库的 `gaps.tsv`**，每行带实测理由；
> 再用 **JUnit 门禁**卡住：构造一旦升级，缺口行不删，门禁就红。

本轮的结果：

| 后端 | 探针数 | 完整降级 | 语法缺口 | 解析失败 |
|---|---|---|---|---|
| **Clang（主线）** | 187 | **181** | **0** | 6（全部是 libclang 18.1.1 本身不支持） |
| CDT（遗留，Juliet 指标用） | 187 | 140 | 4 | 43（全部是 CDT 的 GNU C++ 解析器不认识） |

本轮开始时（Clang 侧，186 个探针）：完整 146 / 降级 31 / 解析失败 9。
**现在：完整 181 / 语法缺口 0 / 解析失败 6**，且新增了 1 个探针把「内建 `<=>`」单独拆出来测量。

**收尾阶段还挖出了 CDT 侧的一整条因果链**（详见 §4.9～§4.11）：
CDT 9 的遗留扫描器是 GNU C++ 解析器（每个 TU 都按 C++ 解析，自己报告 `__cplusplus == 201103L`），
而把建模头拼进 TU 的文本预处理器**没有 `__cplusplus`** ⇒ 它选了建模头的 C-only 分支
⇒ 那里的 C 关键字 `_Atomic` / `_Complex` 被 GNU C++ 解析器拒收
⇒ **每个 CDT 翻译单元都是 SYNTAX_ERROR**。
顺着这条链还挖出文本预处理器本身的三个缺陷，其中一个是
**「带 include guard 的文件正文被整段丢掉」**——这是本轮修掉的最大的既有缺陷。

---

## 2. 为什么用「一特性一文件」

一个前端不支持的语法通常会把**整个翻译单元**打废，而不是只坏掉自己那一行。
如果把一个标准的所有语法写进一个文件，解析失败就无法归因——测出来只有一句「这个文件挂了」。

所以语料是 **一特性一文件**：

```
fathom-clang/src/test/resources/io/github/maijunsec/fathom/clang/features2/
├── manifest.tsv          187 行，每行一个特性
├── c/                    82 个 C 探针  (c90 26, c99 16, c11 10, c17 1, c23 29)
├── cxx/                 105 个 C++ 探针 (cpp98 29, cpp11 24, cpp14 8, cpp17 13, cpp20 20, cpp23 11)
```

语料由**生成器**产出（`fathom-clang/scripts/gen_feature_corpus.py`，185 条特性定义），
不手工维护；生成器负责符号抽取和 C++ 里「类名与同名自由函数互相遮蔽」的改名。

`manifest.tsv` 的列：`id / std / lang / file / symbols / expect`。
`expect` 是该构造**必须达到**的档位（`full` = 完整降级，`parse` = 只要能解析）。

---

## 3. 探测器与四级状态

`fathom-clang/src/test/java/io/github/maijunsec/fathom/clang/R618FeatureMatrix.java`
同时驱动两个后端，逐探针测四件事：

| level | 含义 |
|---|---|
| 0 | 翻译单元没解析成功 |
| 1 | 解析了，但 manifest 里的符号没进 TAC |
| 2 | 符号都进了 TAC，但函数体是空的 |
| 3 | 函数体在，但有**降级标记**（构造没被完整翻译） |
| 4 | 完整降级 |

**降级标记分两类**，这是本轮把「语法覆盖」和「取值建模」分开的关键：

* **语法缺口**（`R618FeatureMatrix.isDegradation`）：构造的**一部分没有被翻译**。
  例：`unhandled expression`、`unknown unary operator`、`not supported`。
  这类必须让门禁失败。
* **取值限制**（`R618FeatureMatrix.isValueLimit`）：构造**翻译了**，但它带的**值**是近似。
  例：成员经 `this` 读取（`read through this (value not modelled)`）、
  字段序号没解析出来（`field v: ordinal unresolved`）、
  模板只分析了 pattern body（`only the pattern body is analysed`）、
  range-based for 降成计数循环（`lowered as if (init; cond; step)`）。

  这类是**值模型**的问题，不是语法覆盖的问题——把它们算进语法缺口，会让门禁在
  「值还没建好」的时候也失败，从而失去意义。Clang 侧有 33 个特性带取值限制，
  它们的语法覆盖是完整的。

**R247 起，这两类由翻译器自己声明，不再由矩阵读散文来猜。**
注释文本带一个固定前缀：`degraded: ` 表示「有一部分没翻译下来」，
`limited: ` 表示「翻译了，但值是近似」。矩阵只认这两个前缀。
原因是散文判据会被源码里的名字骗到：一个叫 `unhandled_exception` 的方法，
它自己的入口注释 `function unhandled_exception entry (...)` 会被
「包含 unhandled 就当降级」的规则判成降级，于是门禁在一个**完整翻译了**的构造上变红。
前缀由 `TacBuilderContext.emitDegradation` / `emitLimit` 统一加上，
两个后端共用同一套发射点。

---

## 4. 本轮修掉的缺口（逐项，含根因）

### 4.1 建模系统头：C++98 的标准库类型被 `>= 201103L` 守卫挡住了

**现象**：`CPP98.TYPENAME` 解析失败，`no member named 'vector' in namespace 'std'`。

**根因**：上一轮给建模头补 C++ 标准库时，把 `<string>` / `<vector>` / `<map>` / `<set>` /
`<exception>` / `<iostream>` / `<sstream>` / `<fstream>` 整段放进了
`#if __cplusplus >= 201103L` 守卫里。而这些类型 **C++98 就有**。

**修法**（`fathom-parser/.../modeled_system_headers.h`）：

* C++98 时代就有的类型移出守卫，**只给 C++11 才有的成员加内层守卫**；
* `noexcept` 是 C++11 关键字，用一个兼容宏映射掉：

  ```c
  #if __cplusplus < 201103L
  #define FATHOM_MODELLED_NOEXCEPT
  #else
  #define FATHOM_MODELLED_NOEXCEPT noexcept
  #endif
  ```
  宏在文件末尾 `#undef`，不泄漏进用户的翻译单元；
* `std::forward_list` 归位到 C++11；`long long` 的 `operator<<` / `operator>>` 重载加守卫；
* 建模头的 C++ 节整体重写（82,946 B → 85,558 B），预处理指令配平已校验（depth 0）。

**实测**（11 个标准，每个都**真正使用** `std::vector` / `std::string` / `std::map` / `std::set` /
`std::cout` / `std::stringstream`，不只是 include）：

```
C++98 std::vector (modelled)  -> OK
C++98 std::string (modelled)  -> OK
C++98 std::map    (modelled)  -> OK
C++98 std::set    (modelled)  -> OK
C++98 std::cout   (modelled)  -> OK
C++98 std::stringstream       -> OK
C++11 std::vector (modelled)  -> OK      （无退化）
```

### 4.2 `ModeledHeaders.NAMES` 缺 C++ 标准头名（上一轮的根因之一）

`fathom-clang/.../parse/ModeledHeaders.java` 的头名清单原来只有 C 头。
⇒ 任何 `#include <vector>` 的 C++ 文件**整个 TU 解析失败**（`fatal error: 'vector' file not found`）。
已补齐全部 C++ 标准头名 + C 包装头名（`cassert` … `cwctype`）。

### 4.3 `std::coroutine_traits` 缺 `promise_type`，`std::coroutine_handle` 缺 `from_address`

**现象**：`this function cannot be a coroutine: 'std::coroutine_traits<...>' has no member named 'promise_type'`；
修完又报 `std::coroutine_handle must have a member named 'from_address'`。

**修法**（建模头）：

```c
template <class R, class... Args>
struct coroutine_traits {
    typedef R return_type;
    typedef exception_ptr exception_type;
    typedef typename R::promise_type promise_type;   /* 协程要用 */
};

template <class Promise = void> class coroutine_handle {
    ...
    static coroutine_handle from_address(void* p);   /* Clang 强制要求 */
};
template <> class coroutine_handle<void> { ... };    /* 不能有 promise()：会形成 void& */

struct suspend_always {
    template <class Promise> void await_suspend(coroutine_handle<Promise>) const noexcept;
    ...
};
```

`await_suspend` 必须是**模板**：协程自己的 `coroutine_handle<Promise>` 转不成
建模的 `coroutine_handle<void>`（`no viable conversion`）——这是实测出来的，不是猜的。

### 4.4 协程的函数体整个丢失（sidecar）

**现象**：协程函数在 TAC 里**完全不存在**。

**根因**：libclang 把协程体包在 `UNEXPOSED_STMT` 里，
而 `clang_worker.py` 的 `_translate_function` 只认**直接**的 `COMPOUND_STMT` 子节点
⇒ 函数体为 `None` ⇒ 函数被丢掉。

**修法**：`_translate_function` 里补一条——`UNEXPOSED_STMT` 子节点里若有
`COMPOUND_STMT`，就用它当函数体。

### 4.5 编译器合成的无符号一元运算符（`unknown unary operator`）

**现象**：3 个特性报 `unknown unary operator`（且运算符是空串）：
`C99.COMPLEX`（虚数常量转 `_Complex`）、`CPP11.RANGE_FOR` / `CPP11.INIT_LIST`
（range-based for 展开出的隐式 `*__begin`）。

**根因**：这两种一元运算**是编译器合成的，源码里没有对应的 token**，
`operator_token()` 取不到运算符串 ⇒ translator 报「未知一元运算符」。

**修法**：sidecar 在取不到 token 时按形状还原：

* 操作数是**指针/数组** ⇒ 是解引用 ⇒ 保留为 `*`（这仍然是真正的内存读，
  必须落成 `Load`，否则空指针/越界/未初始化读三类检查全都看不见）；
* 其它 ⇒ 只是一次**类型转换** ⇒ 记 `synth=true`，translator 降成「保留操作数的值」，
  并留一条说明性注释。

### 4.6 编译器插入的默认实参（`unhandled expression`）

**现象**：`CPP98.DEFAULT_ARG` 报 `unhandled expression: ckind=100 UNEXPOSED_EXPR text=`。

**根因**：调用 `f(1)` 时编译器把默认实参 `2` 插进 AST，它是一个**没有子节点**的
`UNEXPOSED_EXPR`。sidecar 之前把它当「未知表达式」⇒ translator 报「unhandled」。

**修法**：sidecar 单独识别成 `Implicit` 节点（编译器插入的值），
translator 降成「取值不明的常量」，并留说明性注释——**构造本身是被理解了的**，
丢的只是值。

### 4.7 `requires` 表达式没被翻译

**现象**：`CPP20.REQUIRES_EXPR` 报 `unhandled expression: ckind=154 REQUIRES_EXPR`。

**修法**：sidecar 识别 `REQUIRES_EXPR` ⇒ `Requires` 节点。
requires 表达式陈述的是一个**约束**：编译单元能编过就说明约束已被编译器检查过，
而 TAC 没有约束的概念 ⇒ 降成常量 `true`。requirement 的体**不执行**，因此也不翻译。

### 4.8 语料里三处「探针本身写错了」

这一类是**探针的错，不是前端的错**，但如果不修就会把前端的覆盖率算错：

| 探针 | 问题 | 修法 |
|---|---|---|
| `CPP20.CONST_LAMBDA_CAPTURE` | 写成 `[n]() const { ... }`——lambda-introducer 里**没有**放 `const` 的位置，这是**非法 C++**（clang 报 `expected body of lambda expression`） | 改成捕获一个 `const` 变量：`const int captured = n; auto f = [captured]() { ... };` |
| `CPP20.SPACESHIP` | `auto operator<=>(...)` 返回 `v <=> o.v`，用到**内建**的三路比较，需要真实的 `<compare>` | 拆成两个探针：`CPP20.SPACESHIP`（用户自己写的 `operator<=>`，返回建模的 `std::strong_ordering`）与 `CPP20.SPACESHIP_BUILTIN`（内建三路比较，作为已知缺口记录） |
| `CPP20.COROUTINE` | `promise_type` 缺 `await_ready` / `await_suspend` / `await_resume`（C++20 要求的成员） | 补上三个成员 |

### 4.9 CDT 侧：解析器的语言模式与建模头的语言模式不一致

这一节是**收尾阶段**发现的，根因是一条因果链。这一节也是本轮「先量后改」最有价值的一次应用：
如果按直觉直接改（把 `_Atomic` 换掉 / 把 `__cplusplus` 定义成 C++17），会引入 50 个新的语法错误。

**现象**：`fathom-parser` 的 `CdtProjectParserR86Test` 两个用例报
`expected: <OK> but was: <SYNTAX_ERROR>`；诊断是 8 个 `Syntax error`，
位置正好是建模头 `<stdatomic.h>` 那一节的 8 个 `typedef _Atomic ...`。

**根因链**：

1. CDT 9 的遗留扫描器是 **GNU C++ 解析器**：它把每一个翻译单元都当 C++ 解析，
   而且自己就报告 `__cplusplus == 201103L`。
   （实测，不是猜的：把一段 `#if __cplusplus >= 202002L / #elif ... / #else ...`
   喂给 CDT，读回它落在哪个声明上，落在 C++11 那一支。）
2. 但 `CdtProjectParser` 把建模头**以文本方式**拼在用户源码前面，
   条件编译由自家的文本预处理器 `MacroTextualExpander` 求值。
3. 文本预处理器的宏环境里**没有 `__cplusplus`**（只有用户显式指定 C++ 标准时才有），
   于是它选了建模头的 **C-only 分支**——那一支用的是 C 关键字
   `_Atomic` / `_Complex`，GNU C++ 解析器直接报语法错误。
4. ⇒ 每个 CDT 解析都 SYNTAX_ERROR ⇒ 翻译单元被整个丢掉。

实测（合并后的文本，1229 行）：

| 宏环境 | `namespace std` | `_Atomic` | CDT 语法错误 |
|---|---|---|---|
| 无 `__cplusplus`（修复前） | 无 | **有** | 8 × `Syntax error` |
| `__cplusplus = 201103L` + 能力开关 | 有 | 无 | **0** |

**修法**（不是「把 `_Atomic` 改掉」，而是让两边说同一种语言）：

* CDT 后端定义 `__cplusplus`（`CDT_DEFAULT_CPLUSPLUS = "201103L"`，与 CDT 自己的一致）。
* 建模头的**标准级别闸门全部改成「宏存在性」语义**
  （`FATHOM_MODELLED_CXX11/14/17/20`），因为文本预处理器
  **既不懂关系运算符，也不懂宏的值**：`#if __cplusplus >= 201103L` 在它那里
  对任何 C++ 版本都是真，`#if __cplusplus < 201103L` 也是真。
  ⇒ 用比较表达的级别闸门在 CDT 路径上**根本无法工作**。
* CDT 后端定义 `FATHOM_MODELLED_CAPS_EXPLICIT`，关掉「从 `__cplusplus` 推导能力开关」，
  并且**只声明它的解析器真正能解析的级别**：CDT 9 的 GNU C++ 解析器是 GCC 4.x 时代的，
  解析不了 `constexpr` / `decltype` / `noexcept` / 可变参数模板。
  实测：合并文本带上 C++11 段 ⇒ **50 个 `Missing ;`**；只留 C++98 子集 ⇒ **0 个错误**。
* 顺带把 `<complex.h>` / `<stdatomic.h>` 两节改成 **C99 / C11 及以后**才成立
  （`_Complex` 是 C99 关键字、`_Atomic` 是 C11 关键字），
  否则一个 C90 翻译单元会看到不认识的标识符，而 `complex` 宏还会吃掉用户自己的同名标识符。

Clang 主线**不受影响**：它用真预处理器处理建模头，`__cplusplus` 与标准级别本来就是准的。

### 4.10 文本预处理器的三个缺陷（两个是既有缺陷，被建模头的改动揭出来）

修完 4.9 之后 CDT 侧还剩 26 个 `Missing ;`。根因不在建模头，在预处理器本身。

#### (a) 空体宏不展开

`#define NAME`（没有 body）在 C 里是合法的宏，展开成空。
但 `MacroExpander.tryParseObjectLike` 直接把它丢掉了（`if (sp <= 0) return null;`），
于是标识符原样留在源码里。建模头的 C++98 异常规格正是用空宏拼的
（`FATHOM_MODELLED_NOEXCEPT`），于是模型里每一处 `size() const MACRO;`
都成了语法错误（26 处）。

修法：空体宏照常登记（body 为空串），展开时替换成空。

#### (b) `defined()` 的可见范围错了 —— 带 include guard 的文件正文会被整段丢掉

R130 的实现把「整个文件里出现过的所有 `#define`」都算作已定义，
再拿这个集合去求值条件编译。注释里写的理由是「这才是标准 C 预处理的语义」，
**但这是错的**：C 预处理器按顺序处理指令，`#if` 只能看见它**之前**的定义。

最直接的证据就是 include guard：

```c
#ifndef GUARD_H
#define GUARD_H
int keep_me = 1;      /* ← 这一段整个被丢掉 */
#endif
```

guard 自己的 `#define GUARD_H` 让 `#ifndef GUARD_H` 变成假 ⇒ 整个文件正文被丢。

这个缺陷此前被 (a) 掩盖了：include guard 的 `#define` 总是空体，
而空体宏当时正好被 `parseObjectLike` 丢掉 ⇒ guard 反而「正常」了。
**两个 bug 互相抵消，改掉一个，另一个就暴露。**
（实测：修复前空体 guard 与非空体 guard（`#define GUARD_H 1`）都会丢正文；
修复后两种都正常。）

修法：`evaluateAndStripConditionals` 在扫描文件时维护「到当前位置为止已定义的宏」集合，
活动分支里的 `#define` 加入、`#undef` 移除；ScannerInfo 的宏是「预定义」的，处处可见。

⇒ 影响面：CDT 遗留后端。**带 include guard 的头文件之前会整个丢正文**，
这是本轮修掉的最大的一个既有缺陷。

#### (c) `#undef` 的操作数被展开

C 标准规定 `#undef` 的操作数不做宏展开。文本预处理器原来只在
`#if/#ifdef/#ifndef/#elif` 行上跳过展开，`#undef` 行不在其中，
于是 `#undef FATHOM_MODELLED_NOEXCEPT` 里的宏名被展开成空，
留下一个没有名字的 `#undef` ⇒ CDT 报 `Macro definition malformed`。

修法：把 `#undef` 也加进「跳过展开」的行类型。

### 4.11 补进来的回归测试

`fathom-parser/src/test/java/io/github/maijunsec/fathom/cdtparser/preprocess/R618ModeledHeadersLanguageModeTest.java`
（6 个用例，门禁是**行为式**的：把合并文本喂给 CDT 自己的解析器，要求 0 个语法错误；
只断言文本内容的话，上面两个缺陷一个都抓不住）：

| 用例 | 卡住什么 |
|---|---|
| `mergedModeledHeadersHaveNoSyntaxErrors` | 建模头 + CDT 解析器 = 0 错误 |
| `cOnlyKeywordsAreNotInTheCxxModel` | C 关键字不进 C++ 视图 |
| `cxxModelIsPresent` | C++ 视图必须在场（CDT 就是 C++） |
| `noModelMacroSurvivesIntoTheSource` | 模型的宏只能以 `#undef` 形式出现，不能被当宏用 |
| `emptyBodyMacroExpandsToNothing` | 空体宏展开成空 |
| `emptyBodyMacroIsStillDefinedForIfExpressions` | 空体宏仍然是「已定义」 |

### 4.12 验证（改完之后重跑的三样东西）

| 验证 | 命令 | 结果 |
|---|---|---|
| 全工程回归 | `mvn -o test` | **10 模块 BUILD SUCCESS**，0 失败 / 0 错误（fathom-rules 36、fathom-parser 47、fathom-tac 295、fathom-clang 53、fathom-reporter 42、fathom-dfa 1216、fathom-style 62、fathom-main 17） |
| 覆盖矩阵 | `java -cp $full io.github.maijunsec.fathom.clang.R618FeatureMatrix` | Clang **181/187** 完整、6 解析失败；CDT 140 完整 + 4 降级 + 43 解析失败（与改动前一致） |
| 覆盖门禁 | `mvn -o -pl fathom-clang -am test -Dtest=R618SyntaxCoverageTest` | `Tests run: 5, Failures: 0` |
| 变异测试 | `python tmp/r618/mutate_gate.py` | 3 个变异全部被咬住（各 `Failures: 1`），`gaps.tsv` 逐字节还原 |
| CDT 侧回归 | `mvn -o -pl fathom-parser test -Dtest=R618ModeledHeadersLanguageModeTest` | `Tests run: 6, Failures: 0` |
| Juliet CDT 指标 | `mvn -o -pl fathom-dfa test -Dtest=JulietTestRunnerCwe457` | **TP=420 / FP=131 / FN=509 / TN=798**，与本轮改动前（R618-4 记录）**逐项相同** ⇒ 预处理器改动没有动 CDT 侧指标 |
| 安装 | `mvn -o install -Dmaven.test.skip=true` | 10 模块全部装入本地仓库；jar 里的 `modeled_system_headers.h` 与源码 **sha256 逐字节相同**（`8b23a416f9e31119`） |

> Juliet runner 打印的 `Precision` 是 `(TP+TN)/总数` 的**准确率**口径，不是标准的
> `TP/(TP+FP)`；`Files total` 也不是 `TP+FP+FN+TN` 的分母。引用时要说清口径。

---

## 5. 环境天花板（改代码解决不了，只能记录）

### 5.1 libclang 18.1.1（pip 版 `libclang`，本机唯一可用的前端）

| 缺口 | 证据 |
|---|---|
| `C23.CONSTEXPR` | `-std=c23` 与 `-std=c2x` 都拒绝 `constexpr int x = 1;`：`unknown type name 'constexpr'` |
| `C23.EMBED` | `#embed` → `invalid preprocessing directive` |
| `C23.STATIC_COMPOUND_LITERAL` | `(static int[]){1,2,3}` → `expected expression`；同一构造的 C99 写法能解析 |
| `CPP20.MODULE` | `import feat_cpp20_mod;` → `module 'feat_cpp20_mod' not found`（模块必须先编译成 .pcm，libclang 不做这件事） |
| `CPP23.IF_CONSTEVAL` | `if consteval { ... }` → `expected ';' after expression`（`c++2b` 拼写同样被拒） |
| `CPP20.SPACESHIP_BUILTIN` | 见下 |

**`CPP20.SPACESHIP_BUILTIN` 单独说明**：C++20 会把 `a < b` 改写成 `(a <=> b) < 0`，
所以比较类别类型必须**能和整数 0 比较**。建模的 `std::strong_ordering` 补上
`operator int()` 之后，**用户自己写的** `operator<=>` 就能用了（`CPP20.SPACESHIP` 通过）；
但**内建**的 `int <=> int` 仍然不行——clang 要的是**真实标准库**那份实现：

```
standard library implementation of 'std::strong_ordering' is not supported; member 'equal' is missing
```

这一条查得很实：类成员、静态成员、hidden friend、namespace 作用域函数、
namespace 作用域模板、libstdc++ 的**逐字同形**写法、`__cpp_lib_three_way_comparison` 宏，
共 6 类拼法全部被同一条消息拒绝 ⇒ **它认的不是类长什么样，而是这是不是标准库那份**。
建模头给不了这个 ⇒ 记为缺口。

### 5.2 CDT 9.3 的 GNU C++ 解析器（遗留后端）

CDT 侧 43 个探针解析失败、4 个部分降级，全部是 CDT 的解析器不认识该构造：
C11 的 `_Alignas` / `_Alignof` / `_Atomic` / `_Generic` / `_Static_assert` / `_Thread_local`、
C23 的 `[[...]]` 属性 / `_BitInt` / `typeof` / `u8''`、
C++20 的 concept / requires / consteval / constinit / module / coroutine / designated initializer /
`using enum` / 模板化 lambda、C++23 的 `if consteval` / 显式对象参数 / `auto(x)` 等。

CDT 侧**无法通过改 TAC 翻译器绕过**——声明在**解析期**就被 CDT 丢掉了
（实测变成 `CPPASTProblemDeclaration` + `CPPASTProblem ERROR=true Syntax error`）。

**CDT 是 Juliet 指标所用的后端，本轮没有动它的解析能力。**
Clang 后端是主线，两者的上限分别记录在 `gaps.tsv` 里（按 `id + backend` 分行）。

---

## 6. 门禁

### 6.1 `gaps.tsv`（签入仓库）

`fathom-clang/src/test/resources/io/github/maijunsec/fathom/clang/features2/gaps.tsv`，53 行：

```
id  backend  tier  reason
```

* `tier` 是这个缺口**当前卡住的 level**：`parse`=0、`none`=1、`empty`=2、`weak`=3。
* `reason` 必须非空。Clang 侧的 6 行是手写的（解析器诊断本身说不清「为什么」），
  CDT 侧的行带上 CDT 自己的诊断 + 所属标准级别。
* 清单由 `fathom-clang/scripts/gen_gaps.py` 从实测矩阵生成，可复现。

### 6.2 三条规则（`R618SyntaxCoverageTest`）

1. **每个 manifest 行都被测到**——漏测的构造比已知不支持的构造更危险，
   因为缺口会从此不可见。
2. **每个构造都达到 manifest 声明的档位**，除非它在 `gaps.tsv` 里并带着理由。
3. **每个缺口必须**仍然**恰好是那个缺口**：构造一旦升级（或缺口被调松），
   这一行不删/不改，门禁就红。

第 3 条用的是**相等**而不是「不高于」：

```
level != levelOf(tier)  ⇒  门禁失败
```

这是变异测试逼出来的——原来的写法只查「缺口是否过期」，
于是**把 tier 调松就能静默豁免**一个构造。现在 tier 必须精确等于实测 level。

### 6.3 变异测试（门禁绿了不等于门禁有效）

`mutate_gate.py` 对签入的 `gaps.tsv` 逐个施加三种变异，每次跑真实门禁，
判据是 surefire 的 `Tests run: N, Failures: M` 且 **M > 0**：

| 变异 | 期望 | 实测 |
|---|---|---|
| 删掉一行缺口 | 规则 2 红 | ✅ Failures: 1 |
| 把一行 tier 调松（parse → weak） | 规则 3 红 | ✅（修正规则 3 之后） |
| 把一行 tier 调紧（weak → empty） | 规则 3 红 | ✅ |

变异结束后 `gaps.tsv` **逐字节还原**（已校验）。

---

## 7. 仍然存在的限制（明写，不藏）

* **模板只分析 pattern body**：libclang 不暴露模板实例化，
  所以 `feat_cpp98_templates` 这类探针的实例化体不在 TAC 里（`only the pattern body is analysed`）。
  这是 R611 起的既有设计。
* **成员经 `this` 的读取不建模**：TAC 不建对象内容模型，
  `s.v` 读出来是未知值（已初始化，不会误报未初始化读）。
* **CDT 侧 43 个解析失败**要等 CDT 的解析器或换后端，不是本轮能解决的。
* **libclang 6 个天花板**要等升级 libclang。
* **R617 遗留未做**：跨函数 bound 传播、CWE-476 重复上报位置、`enum` 被当 record、
  CDT 两处降级（`sizeof(typedef)` 占位、decl-spec 认不出 `long`/`struct`）。
* **CDT 后端的建模头只到 C++98**：这是解析器能力决定的，不是漏写。
  CDT 9 的 GNU C++ 解析器是 GCC 4.x 时代的，解析不了 `constexpr` / `decltype` /
  `noexcept` / 可变参数模板（实测：带上 C++11 段的合并文本 ⇒ 50 个 `Missing ;`）。
  ⇒ 建模头的 C++11+ 段对 CDT 路径**永远不生效**；Clang 路径不受影响。
* **CDT 路径上「版本比较」型条件编译不可靠**：文本预处理器不懂关系运算符也不懂宏的值，
  所以用户代码里的 `#if __cplusplus >= 201703L` 会被当成真。
  这条只影响 CDT 遗留后端；建模头已经改成「宏存在性」，不受影响。

---

## 8. 复现

```powershell
$root='D:\work\workspace\idea\engine\Fathom'
$tmp='C:\Users\maijun\AppData\Local\Temp\fathom-tac-eval'
$jdk='D:\development\jdk-25.0.1\bin'
$cp=(Get-Content "$tmp\r615\cp.txt" -Raw).Trim()
$full="$root\fathom-clang\target\test-classes;$root\fathom-clang\target\classes;$root\fathom-tac\target\classes;$root\fathom-tac\target\test-classes;$root\fathom-parser\target\classes;$cp"

# 1) 重建语料
& "$root\.venv-clang\Scripts\python.exe" "$root\fathom-clang\scripts\gen_feature_corpus.py"

# 2) 编译（改了建模头要带上 fathom-parser）
& 'D:\development\apache-maven-3.9.1\bin\mvn.cmd' -o -f "$root\pom.xml" -pl fathom-parser,fathom-tac,fathom-clang test-compile '-DskipTests'

# 3) 跑覆盖矩阵
& "$jdk\java.exe" -cp $full io.github.maijunsec.fathom.clang.R618FeatureMatrix "$tmp\r618\matrix.tsv"

# 4) 重新生成缺口清单
& "$root\.venv-clang\Scripts\python.exe" "$root\fathom-clang\scripts\gen_gaps.py" "$tmp\r618\matrix.tsv" "$tmp\r618\matrix.tsv.detail.txt"

# 5) 跑门禁
$env:FATHOM_CLANG_PYTHON="$root\.venv-clang\Scripts\python.exe"
& 'D:\development\apache-maven-3.9.1\bin\mvn.cmd' -o -f "$root\pom.xml" -pl fathom-clang -am test '-Dtest=R618SyntaxCoverageTest' '-Dsurefire.failIfNoSpecifiedTests=false'

# 6) 变异测试（3 个变异必须全被咬住，且 gaps.tsv 逐字节还原）
& "$root\.venv-clang\Scripts\python.exe" "$root\tmp\r618\mutate_gate.py"

# 7) CDT 侧的回归（建模头 + 文本预处理器）
& 'D:\development\apache-maven-3.9.1\bin\mvn.cmd' -o -f "$root\pom.xml" -pl fathom-parser test '-Dtest=R618ModeledHeadersLanguageModeTest' '-Dsurefire.failIfNoSpecifiedTests=false'
```

门禁在没有装 libclang 的机器上会被 **skip**（不是 fail）——见 `ClangPython.discover()`。

> **`-pl` 只接一个值**：多模块必须写 `-pl a,b,c`。
> 改完建模头之后**必须**重跑第 3～5 步：门禁规则 3 会在「缺口已过期」时红。
