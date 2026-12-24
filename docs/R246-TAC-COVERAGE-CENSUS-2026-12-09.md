# R246 — TAC 覆盖率普查:哪些源码构造**没进** TAC

> R233–R245 补的是**一个构造一个构造**的语义：继承布局、基类构造、隐式默认构造、
> 析构、聚合初始化、默认实参。
> 每一轮都是「挑一个构造 ⇒ 测出来 ⇒ 修」。
>
> 这一轮换问法：**不挑构造，量总体**。
> 「源码里的东西，有多少真的进了 TAC？」
>
> 引用一律用「文件路径 + 符号名」，不用行号——代码会变，行号是一次性快照。

---

## 0. 结论摘要

| 问题 | 结论 |
|---|---|
| 现有的覆盖矩阵量的是什么 | **一个精选语料**里的构造到没到 TAC（R618） |
| 它量不到什么 | **没人想到要放进语料的构造**——那才是真实代码里的洞 |
| 这一轮加了什么 | 一个**普查器**：对任意翻译单元，报告「看了多少、认出了多少、漏了多少」 |
| 漏的方式有几种 | ①**没认出**（前端不认得这个 kind）②**翻译时炸了** ③**压根没看**（静默丢失） |
| 生产路径受影响吗 | **不受影响**——普查是**按请求开启**的，正常翻译不付这个代价 |

---

## 1. 起点：覆盖矩阵量的是「到没到」，不是「齐不齐」

R618 的覆盖矩阵（`fathom-clang/src/test/java/io/github/maijunsec/fathom/clang/R618FeatureMatrix.java`
+ `fathom-clang/scripts/gen_gaps.py`）是一张**清单**：每个构造一个条目，
问「它到没到 TAC」。清单里的条目是**人挑的**。

真实代码里的洞恰恰是**清单上没有**的那些。

---

## 2. 这一轮做了什么

### 2.1 sidecar：普查

`clang_worker.py` 新增三样东西：

1. **`_CENSUS`**：一次请求内的计数——看了多少、按 kind 多少、没认出多少、炸了多少、
   文件里本来有多少。
2. **`_census_raw(tu, path)`**：把**主文件**的游标树**再走一遍**，按 kind 计数。
   这是分母——**翻译器压根没看过的游标**，同样没进 TAC，而且比「没认出」更安静。
3. **`_census_wrap`**：把 `translate_expr` / `translate_stmt` / `translate_decl`
   包一层，统计它们看过什么、产出的 `Unknown` 节点是「没认出」还是「翻译时炸了」。

普查**按请求开启**（`"census": true`）：它要多走一遍游标树，正常翻译不付这个代价。

### 2.2 脚本：跑一个目录

`fathom-clang/scripts/audit_coverage.py`：

- 一个 sidecar 子进程**批量**喂请求（sidecar 本身就是个循环），不是每文件起一次；
- 按语言选 `-x c` / `-x c++` 与 `-std`；
- 汇总三种漏法，按 kind 排序，每类给几个例子；
- `--limit N` 取**均匀采样**（不是前 N 个——前 N 个通常是一族同构用例）；
- `--out` 另存 TSV。

---

## 3. 怎么读这份普查

三种漏法，**严重程度不同**：

| 漏法 | 含义 | 严重程度 |
|---|---|---|
| `notRecognised` | 前端**不认得**这个 kind | 洞：整个构造没进 TAC |
| `crashed` | 前端**翻译时抛异常** | 洞 + 前端的 bug |
| `neverLookedAt` | 前端**压根没看**这个游标 | **最安静的洞**：连「未处理」的痕迹都没有 |

第三种要小心：有些 kind **本来就不该**被看——`TYPE_REF` 是类型不是值，
`MACRO_DEFINITION` 是预定义宏。所以这一栏要**逐个判**，不能照单全收。

---

## 4. 实测

### 4.1 仓内自己的语料

```
files: 250 audited, 250 parsed, 0 did not parse, 0 fatal
constructs: 7428 examined, 7428 reached the TAC, 0 did not (100.000% covered)
```

### 4.2 一个生僻构造

```c
int y = ({ int t = x + 1; t * 2; });   /* GNU 语句表达式 */
```

```
not recognised (1):
  121 StmtExpr                                    1
never looked at (12):
  100 UNEXPOSED_EXPR                              2
  101 DECL_REF_EXPR                                2
  106 INTEGER_LITERAL                              2
  114 BINARY_OPERATOR                              2
  202 COMPOUND_STMT                                1
  231 DECL_STMT                                    1
  48 LABEL_REF                                     1
  9 VAR_DECL                                       1
```

两栏说的是同一件事：**语句表达式整个没进 TAC**，它里面的 12 个游标一个也没进。
第二栏正是第一栏的**后果**——这说明「没认出」会连累一整棵子树。

### 4.3 签入的 feature 语料：最大的洞是**嵌套类的方法**

187 个文件跑下来，「压根没看」那一栏里最大的一坨不是生僻语法，
而是一个**每天都在写**的东西：

```
never looked at:
  COMPOUND_STMT    8      ← 8 个函数体
  CXX_METHOD       8      ← 8 个方法
  RETURN_STMT      5
  CALL_EXPR        4
  INIT_LIST_EXPR   3
```

这 8 个方法属于 `cpp20_coroutine.cpp` 里嵌套类 `promise_type`
（C++20 协程的 promise 类型）——**一个方法的函数体整个不在 TAC 里**。
根因在 §4.2 之外：在 libclang 的游标树里，嵌套类是**外层类的子节点**，
它自己不会作为顶层声明出现；sidecar 遍历 record 的子节点时只处理
基类说明符、方法和函数模板，**漏掉了嵌套的 class/struct/union 声明**
⇒ 嵌套类的方法一个都没被翻译。

⇒ 这就是普查的价值：R618 的矩阵量的是「**清单上**的构造到没到」，
清单上没有的东西不会有人问。R248 修的就是这个洞。

### 4.4 Juliet 的真实用例：700 个 C 文件、700 个 C++ 文件

```
C:   files: 700 audited, 700 parsed, 0 did not parse, 0 fatal
      constructs: 87545 examined, 87542 reached the TAC, 3 did not (99.997% covered)

C++: files: 700 audited, 700 parsed, 0 did not parse, 0 fatal
      constructs: 96046 examined, 96043 reached the TAC, 3 did not (99.997% covered)
```

**没认出的只有 3 个**，而且 C 和 C++ 两边**是同一族**：写在声明里的
**匿名结构体**（`struct { char a; int b; } v;` 这种）。
R249 修掉了它。

「压根没看」那一栏（C++ 侧 12179 条）绝大多数是**合法跳过**：
`OVERLOADED_DECL_REF`（3903，重载决议的中间节点）、`TYPE_REF`（2136，
类型不是值）、`INTEGER_LITERAL`（1712）、`DECL_REF_EXPR`（1521）。
**这一栏不能照单全收**，得逐条判。

### 4.5 那一栏逐条判完：没有真洞

C++ 抽样里「压根没看」的全部 22 个 kind，逐条判读的结果：

| kind | 数量 | 判读 |
|---|---|---|
| `OVERLOADED_DECL_REF` | 3903 | 合法：重载决议的中间节点，不是值 |
| `TYPE_REF` | 2136 | 合法：类型引用不是值 |
| `INTEGER_LITERAL` / `STRING_LITERAL` / `CHARACTER_LITERAL` | 2562 | 合法：字面量是表达式的一部分 |
| `DECL_REF_EXPR` / `MEMBER_REF_EXPR` | 1552 | 合法：名字引用随表达式翻译 |
| `BINARY_OPERATOR` / `UNARY_OPERATOR` / `CXX_UNARY_EXPR` / `PAREN_EXPR` / `UNEXPOSED_EXPR` | 1743 | 合法：表达式的一部分 |
| `CXX_ACCESS_SPEC_DECL` | 94 | 合法：`public:` / `private:` 标签 |
| `LABEL_REF` / `NAMESPACE_REF` | 73 | 合法：`goto` 的目标、命名空间都不是值 |
| `CXX_BASE_SPECIFIER` | 34 | 合法：基类由 record 分支单独登记 |
| `PARM_DECL` | 27 | 合法：函数指针声明符的参数属于**类型** |
| `CALL_EXPR` | 23 | 合法：**宏展开**产生的调用（`stdin` 在 MSVC 的头里展开成一个调用），源码自己那次调用在 TAC 里 |
| `CSTYLE_CAST_EXPR` | 22 | 合法：转换随表达式翻译 |
| `CXX_CATCH_STMT` / `VAR_DECL` | 10 | 合法：catch 子句由 `_catch_clause` 直接读，不走 `translate_decl` |

⇒ **除了内联类型定义那一族，没有别的洞。**

---

## 5. 门禁

- 普查是**按请求开启**的：正常翻译的路径没变，`clang` 模块的测试全绿。
- 普查本身由 `fathom-clang/scripts/audit_coverage.py` 驱动，产物是 TSV。
