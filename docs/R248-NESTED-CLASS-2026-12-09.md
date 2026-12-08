# R248 — 嵌套类的方法进 TAC：普查查出来的第一个洞

> R246 换了问法：不挑构造，量总体——「源码里的东西，有多少真的进了 TAC」。
> 这一轮是那个问法的**第一个结果**：签入语料里最大的一坨洞，
> 不是生僻语法，是**嵌套类的方法**。
>
> 引用一律用「文件路径 + 符号名」，不用行号——代码会变，行号是一次性快照。

---

## 0. 结论摘要

| 问题 | 结论 |
|---|---|
| 洞有多大 | 一个 C++20 协程的 `promise_type`，**8 个方法整个不在 TAC 里**（含函数体） |
| 根因 | libclang 里**嵌套类是外层类的子节点**，它自己不会作为顶层声明出现 |
| 谁把它漏了 | sidecar 遍历 record 的子节点时只处理基类、方法、函数模板，**漏了嵌套声明** |
| 改法 | record 分支收集嵌套的 class/struct/union 并翻译；Java 侧 `ClangTranslator.record` 递归 `nested` |
| 顺带修的 | 方法的父类改用**完整路径**（`Outer::Inner`）；布局表按限定名再登记一份 |
| 为什么还要登记一份布局 | 嵌套类的类型拼写是 `Outer::Inner`，布局表按叶子名登记 ⇒ 否则成员「position unknown, using offset 0」，**全落偏移 0** |
| IR 版本变了吗 | **变了**。TAC 的形状变了（多了一批函数）⇒ `IR_VERSION` → `r248` |

---

## 1. 起点：普查问的是「齐不齐」，矩阵问的是「到没到」

R618 的覆盖矩阵（`R618FeatureMatrix`）是一张**清单**：每个构造一个条目，
问「它到没到 TAC」。清单里的条目是**人挑的**，所以真实代码里的洞——
**清单上没有的东西**——没人会问。

R246 的普查（`fathom-clang/scripts/audit_coverage.py`）反过来：
它看**每一个**游标，问「这个进没进 TAC」。三种漏法，按沉默程度排：

| 漏法 | 含义 |
|---|---|
| `notRecognised` | 前端不认得这个 kind |
| `crashed` | 前端翻译时炸了 |
| `neverLookedAt` | 前端**压根没看**——最安静，连「未处理」的痕迹都没有 |

---

## 2. 洞：8 个方法不见了

签入的 feature 语料（187 个文件）跑下来，`neverLookedAt` 里最大的一坨：

```
never looked at:
  COMPOUND_STMT    8      ← 8 个函数体
  CXX_METHOD       8      ← 8 个方法
  RETURN_STMT      5
  CALL_EXPR        4
  INIT_LIST_EXPR   3
```

这 8 个方法属于 `cpp20_coroutine.cpp` 里的嵌套类 `promise_type`
——C++20 协程的 promise 类型，`unhandled_exception()`、`return_value()` 等等。
**一个方法的函数体整个不在 TAC 里**：TAC 里既没有这个方法，也没有它里面的
`return`、调用和初始化。

### 2.1 根因：嵌套类不是顶层声明

在 libclang 的游标树里，**嵌套类是外层类的子节点**，它自己不会作为顶层声明
出现。而 sidecar 遍历一个 record 的子节点时，只处理三样东西：

* 基类说明符（`CXX_BASE_SPECIFIER`）
* 方法（`CXX_METHOD`）
* 函数模板（`FUNCTION_TEMPLATE`）

**嵌套的 `CLASS_DECL` / `STRUCT_DECL` / `UNION_DECL` 没人管。**
⇒ 嵌套类不进 AST ⇒ 它的方法不进 AST ⇒ 它的函数体不进 TAC。

这是**静默**的：既没有「未处理」，也没有报错，矩阵上那一行还是绿的。

---

## 3. 改法

### 3.1 sidecar：把嵌套的 record 收进来

`clang_worker.py` 的 record 分支现在多收集一样东西：

* `nested`：record 的嵌套 class/struct/union 声明，逐个 `translate_decl`。

`Record` 节点多一个 `nested=` 字段，Java 侧 `ClangTranslator.record` 递归它。

### 3.2 方法的父类要用**完整路径**

嵌套类里的方法，它的父类不是叶子名，是 `Outer::Inner`：

* `_class_path(cursor)`：从游标往上拼出**所有**外层类的路径；
* `_record_path(decl)`：同一个路径，用在声明上。

`_translate_function` 的 `parent` 改用完整路径 ⇒ 方法的限定名变成
`feat_cpp20_coro::promise_type::return_value`。

### 3.3 布局表要按限定名再登记一份

嵌套类的**类型拼写**是 `Outer::Inner`，而布局表（`ast.records`）是按**叶子名**
登记的 ⇒ 查布局的时候找不到 ⇒ 成员的 `ordinal` 解析不出来
⇒ 注释写「position unknown, using offset 0」⇒ **每个成员都落偏移 0**。

⇒ `_harvest_one` 按限定名 `Outer::Inner` **再登记一份**布局。

---

## 4. 实测

```
function return_value(v_0) {
  entry:
    // function return_value entry (qualified=feat_cpp20_coro::promise_type::return_value, mangled=feat_cpp20_coro::promise_type::return_value(int))
    // field value of feat_cpp20_coro::promise_type: written through this
    // field value: ordinal 0
    gep_0 = gep this_0, 0
    *(gep_0) = v_0
```

* 8 个方法全部进 TAC，限定名带**完整路径**；
* 嵌套类的字段有**自己的序号**（`field value: ordinal 0`），不再落偏移 0；
* 隐式构造函数的名字是 `feat_cpp20_coro::promise_type::promise_type`。

普查的数字也跟着变：签入语料里 `neverLookedAt` 从 361 降到 311，
被检查的构造从 3772 升到 3819。

---

## 5. 顺带把普查接到 Java 侧

普查本来只有 Python 脚本在用。这一轮补上 Java 侧：

* `ClangSidecar.census(ClangRequest)` —— 与 `parse` 并列的入口，
  走同一个 worker、同一份协议，只是多带一个 `census: true`；
* `ClangCensus` —— 普查结果的记录类。

有一处**两份拷贝**要收拾：`ClangCensus` 的「压根没看」原来是用
「文件里有几个」减「看了几个」**推**出来的 ⇒ 那是**猜**：
翻译器看过的同类游标数量未必等于文件里的数量。
worker 本来就**数得准**（它走一遍游标树，逐个问翻译器看没看过），
所以 Java 侧改成**读 worker 的数**，不自己再猜一份。

---

## 6. 还没到位的

普查还查出来、这一轮**没修**的：

* **GNU 语句表达式**（`int y = ({ ... });`）：libclang 有这个 kind，
  前端不认 ⇒ 整棵子树没进 TAC。
* **匿名结构体**（`struct { char a; int b; } v;`）：Juliet 的 700 个 C 用例里
  只有 3 个构造没认出，全是这一类。
* **模板实例化**：libclang 不暴露，只有 pattern body 能分析。

⇒ 都是「构造的一部分没进 TAC」，性质一样：**前端不认 ⇒ 整棵子树丢**。
下一轮按普查的排序逐个修。

---

## 7. 验证

* `fathom-clang` + `fathom-dfa` + `fathom-tac` 模块测试全绿。
* 覆盖矩阵重生成后，gap 清单与上一轮**逐字节一致**。
* 全量 `mvn -o test` BUILD SUCCESS。
* Juliet 的 CWE190 / CWE191 基线逐项一致（TP/FP/FN/TN）。
