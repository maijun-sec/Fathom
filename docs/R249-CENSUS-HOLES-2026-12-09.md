# R249 — 普查查出来的两个洞：内联类型定义、GNU 语句表达式

> R246 换了问法：不挑构造，量总体。
> R248 修了普查查到的第一个洞（嵌套类的方法）。
> 这一轮修的是普查查到的**另外两个**——两个都不是生僻语法，
> 是**普通代码里天天写**的东西。
>
> 引用一律用「文件路径 + 符号名」，不用行号——代码会变，行号是一次性快照。

---

## 0. 结论摘要

| 问题 | 结论 |
|---|---|
| 洞一是什么 | `struct { char a; int b; } v;` 里的**内联类型定义**被当成了变量 `v` 的**初值** |
| 洞一的坏处 | 变量的值变成未知；普查把它报成「前端不认得的构造」 |
| 洞一要改哪 | sidecar 的 `translate_decl` 在扫 `VAR_DECL` 的子节点时，**跳过类型定义** |
| 洞二是什么 | GNU **语句表达式** `({ ... })` 前端压根不认 ⇒ 整个表达式连同它里面的 11 个游标一起消失 |
| 洞二的坏处 | `int y = ({ ... })` 的值变成 **0**——程序从来没有过的值 |
| 洞二要改哪 | 新节点 `StmtExpr`（块里的语句 + 值）；Java 侧先把语句降下去，再取值 |
| 一个坑 | 这个 libclang binding 里该 kind 的属性名是 **`StmtExpr`**（混合大小写），不是 `STMT_EXPR` ⇒ 用 C API 数值 |
| 分支怎么办 | 块里有分支就不能在表达式中间降级（TAC 承载不了）⇒ 报告降级，不硬塞 |
| IR 版本变了吗 | **变了**。TAC 的形状变了 ⇒ `IR_VERSION` → `r249` |

---

## 1. 洞一：内联类型定义被当成了初值

### 1.1 普查查出来的

Juliet 的 700 个 C 用例跑下来，「没认出的构造」只有 3 个，全是同一族：

```
not recognised (3):
  2 STRUCT_DECL                                   3
      CWE188_Reliance_on_Data_Memory_Layout__modify_local_13.c: struct { char charFirst ; int intSecond ; }
```

⇒ 探针一写就复现：

```c
struct { char charFirst; int intSecond; } v;
int anon_fn(void) { return v.intSecond; }
```

```
not recognised (1):
  2 STRUCT_DECL                                   1
      anon.c: struct { char charFirst ; int intSecond ; }
```

### 1.2 根因

libclang 把 `VAR_DECL` 的子节点排成：**类型引用**（TYPE_REF）+ **类型定义**
（STRUCT_DECL）+ 初值。sidecar 的 `translate_decl` 在扫 `VAR_DECL` 的子节点时，
跳过了 `TYPE_REF`（那是类型不是值），却没跳过**类型定义**：

```python
for ch in cursor.get_children():
    if ch.kind == _CK.TYPE_REF:
        continue
    ...
    init = translate_expr(ch, toks)   # ← 结构体声明走到了这里
    break
```

⇒ 内联的类型定义被交给了 `translate_expr` ⇒ 它不认这个 kind ⇒
返回 `Unknown` ⇒ **变量的初值变成了「不知道」**。

### 1.3 改法

跳过 `STRUCT_DECL` / `CLASS_DECL` / `UNION_DECL` 的子节点——
它们是**类型的一部分**，不是值。

**布局本身一直是对的**：匿名类型的成员表就写在类型的拼写里
（`struct (unnamed at ...){char charFirst, int intSecond}`），
所以 `v.intSecond` 一直读的是自己的序号 1。错的只是「变量有没有初值」。

⇒ 修后普查：这一族从「没认出」里消失，构造全部进 TAC。

---

## 2. 洞二：GNU 语句表达式整个不认得

### 2.1 现象

```c
int stmt_fn(int x) { int y = ({ int t = x + 1; t * 2; }); return y; }
```

```
not recognised (1):
  121 StmtExpr                                    1
never looked at (11):
  100 UNEXPOSED_EXPR                              2
  101 DECL_REF_EXPR                                2
  106 INTEGER_LITERAL                             2
  114 BINARY_OPERATOR                              2
  202 COMPOUND_STMT                                1
  231 DECL_STMT                                    1
  9 VAR_DECL                                      1
```

**两栏说的是同一件事**：语句表达式不认 ⇒ 它里面的 11 个游标跟着一起没了。
修之前的 TAC：

```
// degraded: unhandled expression: ckind=121 StmtExpr text=( { int t = x + 1 ; t * 2 ...
y_0 = 0
return y_0
```

`y` 的值是 **0**——程序从来没有过的值。

### 2.2 改法

**sidecar**：新增一个 `StmtExpr` 节点，带三样东西：

| 字段 | 含义 |
|---|---|
| `stmts` | 块里**除最后一条表情达式之外**的语句（它们可能有副作用，也可能是值要读的变量的声明） |
| `value` | 最后一条表情达式的值 |
| `control` | 块里有没有分支 |

**Java 侧**（`ClangTranslator.expressionInner`）：

1. 先把 `stmts` 逐条降下去（在 `ctx.enterScope()` / `exitScope()` 之间，
   因为块是一个作用域）；
2. 再取 `value`；
3. `control` 为真时**不降**：TAC 承载不了表达式中间的分支持——
   剩下的表达式就只会在到达 join 的那条路径上求值了 ⇒ 报告一次降级。

### 2.3 一个坑：这个 binding 的 kind 名字是混合大小写

第一版没生效。原因是 libclang 的 Python binding 里，
语句表达式这个 kind 的属性名是 **`StmtExpr`**，不是 `STMT_EXPR`：

```
kind=CursorKind.StmtExpr value=121 name='StmtExpr'
hasattr StmtExpr: True
hasattr StmtExpression: False
```

而 sidecar 用的是 `getattr(CursorKind, name, None)` 的代理
——名字拼错时它**不报错**，只是返回一个「永远不匹配」的常量 ⇒
分支永远不进 ⇒ 洞还在，而且**没有任何报错**。

⇒ 改用 C API 的数值（`CXCursor_StmtExpr = 121`）比较，
跟 `_KIND_IMPLICIT_CAST` / `_KIND_TYPE_TRAIT` 一个路子。

### 2.4 修后的 TAC

```
binop_0 = x_0 + 1
t_0 = binop_0
binop_1 = t_0 * 2
y_0 = binop_1
return y_0
```

块的声明降下来了、值算出来了、`y` 拿到的是**真的那个值**。

---

## 3. 普查的数字

探针目录（两个文件）：

| | 修之前 | 修之后 |
|---|---|---|
| 构造总数 | 19 | 30 |
| 进到 TAC 的 | 17 | **30（100%）** |
| 没认出的 | 3（StmtExpr 1 + STRUCT_DECL 1… 另加子树） | **0** |
| 压根没看的 | 11 | **0** |

---

## 4. 验证

* 新增 `R249CensusHolesTest`（3 项）：内联类型定义不是初值、
  语句表达式降成了它的值、文件里没有构造被落下。
* `fathom-clang` + `fathom-dfa` 模块测试全绿。
* 覆盖矩阵重生成后，gap 清单与上一轮**逐字节一致**（SHA256 未变）。
* 全量 `mvn -o test` BUILD SUCCESS。
* ** Juliet 的 CWE188 家族（39 个文件）修完之后普查 100%**：
  4945 个构造全部进 TAC（修之前有 3 个没认出）。

---

## 5. 普查在真实语料上的全景

普查对 Juliet 抽样（每个 700 个文件，均匀采样）：

| 语料 | 检查的构造 | 进到 TAC | 没进 | 覆盖率 |
|---|---|---|---|---|
| C | 87545 | 87542 | 3 | 99.997% |
| C++ | 96046 | 96043 | 3 | 99.997% |

两边那 3 个**是同一族**：内联的类型定义（本轮修掉的）。
「压根没看」那一栏（C++ 侧 12179 条）绝大多数是**合法跳过**：
`OVERLOADED_DECL_REF`（3903，重载决议的中间节点）、
`TYPE_REF`（2136，类型不是值）、`INTEGER_LITERAL`（1712）、
`DECL_REF_EXPR`（1521）——**这一栏要逐条判，不能照单全收**。

---

## 6. 还没到位的

* **模板实例化**仍然拿不到：libclang 不暴露，只有 pattern body 能分析。
* **语句表达式里的分支**不降级（报告降级），这是有意为之：
  TAC 表达不了表达式中间的分支持。
* 普查目前只覆盖**单个翻译单元**；跨 TU 的东西（模板实例化、
  链接期才定下来的东西）不在它的量程内。
