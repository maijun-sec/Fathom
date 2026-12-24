# R235 — TAC 生成的准确性与覆盖度：把「静默丢失」变成「看得见的缺口」

> 本轮回答 R233 审计留下的那个问题：**Clang 前端到底还漏了什么**。
> 结论不是靠读代码猜的，而是先把**量具**修好——覆盖门禁此前看不见「函数体被清空」——
> 再用修好的量具量，最后才动代码。
>
> 引用一律用「文件路径 + 符号名」，不用行号——代码会变，行号是一次性快照。

---

## 0. 结论摘要

| 问题 | 结论 |
|---|---|
| 上一轮（Clang 后端）宣称「181/187 完整」是否可信 | **不可信**。门禁把「整个翻译单元里只要有一个函数有代码」当成「这个构造有代码」，于是 C++ 的 try/catch **整段从 TAC 里消失**这件事，门禁完全看不见 |
| C++ try/catch/throw 现在进 TAC 了吗 | **进了**。try 体、每个 catch 处理器、被捕获变量的绑定都在 TAC 里；`throw` 是到落地垫（landing pad）的 unwind 边 |
| union 的成员现在还互相别名吗 | **不别名了**。`TacType.Union` 带成员名，两个成员拿到各自的序号 |
| 布局未知的成员还都落到序号 0 吗 | **不落到 0 了**。未解析的成员按 (属主, 成员名) 分配**合成序号**，两个成员不再共用一个格子 |
| 协程的函数体还在吗 | **在了**。此前用户的语句被包在多子节点的 unexposed 语句里，被整体丢弃 |
| 覆盖门禁现在能看见什么 | **能看见「函数体被清空」**，而且是**按函数**判定，不是按整个翻译单元 |

一句话：**上一轮的问题是量具坏了，不是代码全对**。把量具修好之后，它一次抓出 4 处「体被清空」；其中 3 处是合法的空体（析构函数 `{}`、委托构造），1 处（协程）是真丢的——而它现在已经被修掉了。

---

## 1. 起点：门禁为什么看不见 try/catch 的丢失

### 1.1 量具的两个盲点

`fathom-clang/src/test/java/io/github/maijunsec/fathom/clang/R618FeatureMatrix.java` 里的 `analyse` 原来是这样判「体是否为空」的：

```java
boolean bodyNonEmpty = false;
for (TacFunction fn : program.functions()) {
    for (var block : fn.blocks()) {
        for (TacInstruction ins : block.instructions()) {
            if (ins instanceof TacInstruction.Comment c) {
                markers.add(fn.name() + ": " + c.text());
            } else if (meaningful(ins)) {
                bodyNonEmpty = true;      // ← 整个翻译单元共用一个标志
            }
        }
    }
}
```

两个盲点：

1. **粒度是整个翻译单元**。只要同一个文件里**任何一个**函数有代码，`bodyNonEmpty` 就是真。于是「这个构造的函数体被清空了，但同文件另一个函数有代码」这种情况**测不出来**。
2. **`meaningful` 把隐式 `return` 算作内容**。函数体被清空后，前端仍然会在函数末尾补一个 `Return`，这个 `Return` 让「空体」看起来像「有内容」。

### 1.2 于是 Clang 后端的 try/catch 是这样消失的

`fathom-clang/src/main/resources/io/github/maijunsec/fathom/clang/sidecar/clang_worker.py` 的 `translate_stmt` 里，C++ 的 try 语句原本是这样处理的：

```python
if k == _CK.CXX_TRY_STMT:
    return node("Compound", cursor, children=[])
```

——整条 try 语句被换成一个**空的复合语句**。于是：

- try 体里的代码没了；
- 每个 catch 处理器里的代码也没了；
- **没有产生任何标记**，所以门禁的「降级标记」通道也看不到它。

这不是「少报」，是**「报得比应该报的少，而且结论还是错的」**：try 体里的一次 `strcpy` 不会进入 TAC，污点传播也就不会经过它。

实测（`fathom-clang/src/test/resources/io/github/maijunsec/fathom/clang/features2/cxx/cpp98_try_catch_throw.cpp`）在修复前的 TAC：

```
function feat_cpp98_try_catch_throw(x_0) {
  entry:
    // function feat_cpp98_try_catch_throw entry (...)
  after_return_1:
    return
  exit:
}
```

——**整个函数体是空的**。而覆盖矩阵当时给它的评级是 `OK`。

### 1.3 修好量具之后，它一次抓出四处

把 `bodyNonEmpty` 从「全程序一个标志」改成**按函数判定**，并把隐式 `return` 排除之后，矩阵立刻变成：

| 构造 | 修复前 | 修复后（门禁修好后） | 性质 |
|---|---|---|---|
| `CPP98.VIRTUAL_PURE` | OK | EMPTY | 析构函数 `~feat_cpp98_base() {}` 本身就没内容——合法 |
| `CPP98.CASTS` | OK | EMPTY | 同上，`~feat_cpp98_polymorphic() {}`——合法 |
| `CPP11.OVERRIDE_FINAL` | OK | EMPTY | 同上，`~feat_cpp11_base() {}`——合法 |
| `CPP20.COROUTINE` | OK | EMPTY | 协程体真的丢了——**真缺口** |

前三处是量具的**假阳性**：C++ 的析构函数与委托构造函数**允许**空体（委托构造的工作在初始化列表里）。因此门禁加了一条豁免：**构造函数与析构函数不参与空体判定**。

第四处是真缺口，下面第 4 节讲它怎么修的。

---

## 2. C++ try / catch / throw 进 TAC

### 2.1 侧车不再丢弃 try 语句

`clang_worker.py` 现在把 try 语句拆成「try 体 + 一串 catch 子句」，catch 子句带**异常类型**、**绑定的变量名**和**处理器体**：

```python
if k == _CK.CXX_TRY_STMT:
    body = None
    catches = []
    for ch in cursor.get_children():
        if ch.kind == _CK.CXX_CATCH_STMT:
            catches.append(_catch_clause(ch, toks))
        elif body is None and ch.kind == _CK.COMPOUND_STMT:
            body = _as_stmt(ch, toks)
    return node("Try", cursor, body=body, catches=catches)
```

`throw x` 也不再被换成常量 0：它变成一个 `Throw` 节点，带着自己的操作数。

### 2.2 下降成 IR 已有的异常结构

IR 里本来就有 `TacInstruction.Invoke`、`LandingPad`、`CatchClause`、`Resume`，只是**从来没有被构造过**。本轮把它们接上了：

| 源构造 | TAC |
|---|---|
| try 体 | 正常下降；体末尾 `Goto(after_try)` |
| catch 子句 | `LandingPad(exc, label, clauses)`，每个子句一条 `CatchClause(异常类型, 处理器标签)` |
| 处理器 | 独立块；`catch (int e)` 把异常对象绑到 `e`（`e_0 = exc_0`）；块末尾 `Goto(after_try)` |
| `throw x` | `Invoke(null, "__cxa_throw", [x], normal=…, unwind=落地垫标签)` |
| try 之外的 `throw` | `Resume()`——本函数里没有人能接住它 |

两套后端都这样做（Clang 侧在 `ClangTranslator.tryStatement` / `ClangTranslator.throwExpression`，CDT 侧在 `StatementTranslator.translateTryBlock` / `ExpressionTranslator.translateThrow`），并且共用 `TacBuilderContext` 新增的落地垫栈（`pushUnwind` / `popUnwind` / `currentUnwindLabel`）。

修复后同一个语料的 TAC：

```
function feat_cpp98_try_catch_throw(x_0) {
  entry:
    binop_0 = x_0 > 0
    if binop_0 goto if_then_3 else goto if_merge_4
  if_then_3:
    invoke "__cxa_throw"(x_0) normal=after_throw_5 unwind=catch_dispatch_1
  after_throw_5:
    nop
    goto if_merge_4
  if_merge_4:
    return 1
  after_return_6:
    goto after_try_2
  catch_dispatch_1:
    landingpad exc_0 catch(int -> catch_handler_7)
  catch_handler_7:
    e_0 = exc_0
    return e_0
  after_return_8:
    goto after_try_2
  after_try_2:
    return
  exit:
}
```

try 体、throw 的 unwind 边、落地垫、被捕获变量的绑定、处理器体——**全都在 TAC 里**。

### 2.3 为什么不用 `Invoke` 去表示「可能抛异常的调用」

`Invoke` **不是** `Call` 的子类，而 DFA 里有 150 处按 `instanceof TacInstruction.Call` 匹配调用点。若把 try 体里的普通调用改成 `Invoke`，这些检查器会**集体看不见 try 体里的调用**——污点、越界、UAF 全部失效。

因此本轮只把**显式的 `throw`** 降成 `Invoke`（它无条件 unwind），普通调用仍然是 `Call`。代价是「被调函数内部抛出」没有建模；这是下一轮的事，IR 里的 `Invoke` 已经就位，缺的是检查器侧对 `Invoke` 的认领。

---

## 3. 成员的身份：union 与「未解析就落到 0」

### 3.1 union 的成员曾经全部别名

`TacType.Union` 只有 `alternatives`（成员**类型**），**没有成员名**；而 `TypeMapper.fieldIndexOf` 与 `ClangTypeMapper.fieldOrdinalOf` 只认 `TacType.Struct`。于是 union 的每个成员都解析不出序号，落到 fallback 的 **0**：

```
// 修复前：u.i 与 u.f 是同一个格子
field c: ordinal unresolved, using 0
field i: ordinal unresolved, using 0
```

后果是实打实的：**通过 `u.i` 写入，会被看成通过 `u.f` 写入**——未初始化读检查会漏报，污点会串格。

修复：`TacType.Union` 增加 `memberNames`（与 `TacType.Struct` 的 `fieldNames` 对称），两侧的序号解析都认 union。修复后同一个语料：

```
// 修复后
field c: ordinal 1
field i: ordinal 0
```

### 3.2 「未解析就落到 0」这一类缺陷

不只是 union。任何**布局未知**的属主（匿名的 struct/union 成员、C++ 基类成员没被采集到、侧车没见过的记录）都会让成员的序号解析失败，于是**这个属主的每一个成员**都落到序号 0，互相别名。

本轮把 fallback 从「常量 0」换成**按 (属主, 成员名) 分配的合成序号**（`fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/ir/FieldOrdinals.java`）：合成序号从 `1_000_000` 起，不会与真实序号相撞；同一个成员的读与写拿到同一个序号（所以「写 `a` 之后读 `a` 仍然是已初始化」这条判据继续成立），而两个不同的未解析成员**不再共用一个格子**。

这条改动同时落在两侧：`TypeMapper.resolvedFieldOrdinal`（CDT）与 `ClangTypeMapper.fieldOrdinalOf`（Clang）。

---

## 4. 协程的函数体

新门禁抓出的第四处。`cpp20_coroutine.cpp` 里 `feat_cpp20_coro_fn` 的 TAC 只有一个 `nop` 加一个隐式 `return`——`co_return n + 1;` 没了。

用 libclang 直接看游标树（`clang.cindex`）可以看到真实形状：

```
FUNCTION_DECL feat_cpp20_coro_fn
  COMPOUND_STMT
    UNEXPOSED_STMT            ← 用户的语句在这里
      BINARY_OPERATOR (n + 1)
      CALL_EXPR 'return_value'
```

用户的语句包在一个**有多个子节点**的 `UNEXPOSED_STMT` 里。侧车原来的处理是：只有一个子节点就展开它，多于一个就换成**空语句**——于是整个协程体被丢掉。

修复（`clang_worker.py` 的 `translate_stmt`）：多子节点的 unexposed 包装现在被翻译成**一个复合语句**，把里面的子节点都保留下来。

修复后：

```
function feat_cpp20_coro_fn(n_0) {
  entry:
    binop_0 = n_0 + 1
    nop
    binop_1 = n_0 + 1
    call_0 = "return_value"(binop_1)
    nop
    return
  exit:
}
```

`co_return n + 1;` 的**值被求值**，`return_value` 被调用——这不是协程的完整语义（协程的挂起/恢复没有建模），但用户的代码**不再凭空消失**。

---

## 5. 覆盖门禁本身

`R618FeatureMatrix` 的改动：

| 位置 | 改动 |
|---|---|
| `Backend` | `boolean bodyNonEmpty` 换成 `List<String> emptyBodies`——**按符号**列出哪些函数体是空的；`bodyNonEmpty()` 保留为派生方法 |
| `analyse` | 对清单里的每个符号，单独判定它那个函数的体是否为空 |
| `hasSourceBody`（新增） | 判「函数体有没有自己的代码」。**隐式 `return` 不算**——它落在 `exit` 块之前的那一块里，而 `exit` 块**只在隐式 `return` 被写下时才存在**，所以两者能区分开 |
| `isConstructorOrDestructor`（新增） | 构造函数与析构函数不参与空体判定：它们**允许**空体（`~X() {}`、委托构造） |
| 同名即类 | 一个符号**既是一个类又是一个函数**时，它是那个类的成员（构造函数），同样不参与空体判定 |

`fathom-clang/src/test/resources/io/github/maijunsec/fathom/clang/features2/gaps.tsv` 随之重生成（由 `fathom-clang/scripts/gen_gaps.py`）：**删掉两行**——

- `CPP98.EXCEPTION_SPEC cdt weak`（CDT 的 `throw` 不再变成常量 0）
- `CPP98.TRY_CATCH_THROW cdt weak`（同上）

两行都是**变好了**所以要删的：门禁的规则 3 规定「一个构造一旦到达它记录的层级之上的层级，这一行就必须删掉」，否则清单会退化成一张万能豁免表。

---

## 6. 覆盖矩阵的前后对比

| | 修复前 | 修复后 |
|---|---|---|
| Clang：完整 | 181 | 181 |
| Clang：解析失败 | 6 | 6 |
| Clang：**体被清空** | 0（测不出来） | **0**（真丢的协程已修） |
| CDT：完整 | 142 | 142 |
| CDT：解析失败 | 45 | 44 |
| CDT：降级 | 2 | 2 |
| CDT：**体被清空** | 0（测不出来） | **0** |

CDT 少了一个解析失败：`CPP98.TRY_CATCH_THROW` 之前是「降级」（`throw` 变成常量 0），现在是完整的。

---

## 7. 还没有做的

按对「TAC 准确、完整覆盖 C/C++」的影响排序：

1. **`this` 没有建模**。方法体里读一个字段（`return v;`）拿不到值——Clang 侧现在给的是一个「未建模」的值，成员身份也丢了。这会让「构造函数里没初始化字段」这类检查在方法体里失效。
2. **匿名字段与基类字段**。侧车采集记录布局时只取自己的 `FIELD_DECL`，C++ 的基类成员没并进来，匿名的 struct/union 成员没有名字。它们现在靠合成序号区分（不再互相别名），但**没有真正的成员身份**。
3. **成员访问换形状**。IR 里已有 `MemberLoad` / `MemberStore`（带字段名），但下降侧仍在用 `ExtractValue` / `InsertValue` + 序号。这条改动的爆炸半径是 5 个检查器（`UninitializedReadChecker`、`NullPtrDereferenceChecker`、`Cwe476NullPointerDereferenceChecker`、`UseAfterFreeChecker`、`TaintChecker`），而且**内存模型要跟着改**：现在的聚合体是 SSA 值，`MemberLoad`/`MemberStore` 是内存语义，两者目前不兼容。
4. **异常边只覆盖显式 `throw`**。被调函数内部抛出没有 unwind 边；这需要 DFA 侧认领 `Invoke`（150 处 `instanceof TacInstruction.Call`）。
5. **原子与可变参**。`AtomicLoad`/`AtomicStore`/`AtomicRMW`/`Fence`、`VAStart`/`VAArg`/`VAEnd`/`VariadicCall` 的 IR 节点都在，DFA 侧也认（`Mem2Reg`、`GlobalCallGraphBuilder`、`CallSite`），缺的只是下降侧构造。

---

## 8. 怎么验证

```bash
# 覆盖矩阵（两个后端各 187 条语料）
java -cp <cp> io.github.maijunsec.fathom.clang.R618FeatureMatrix tmp/matrix.tsv

# 门禁（缺口清单必须与实测一致）
mvn -o -pl fathom-clang -am -Dtest=R618SyntaxCoverageTest test

# 本轮新增的三个测试
mvn -o -pl fathom-tac,fathom-clang -am \
    -Dtest=R235ExceptionLoweringTest,R235FieldOrdinalsTest,R235ClangCoverageTest test

# 全量回归
mvn -o test
```

新增测试：

| 测试 | 钉住什么 |
|---|---|
| `fathom-tac/.../translate/R235ExceptionLoweringTest` | CDT 侧：try 的落地垫、throw 的 unwind 边、被捕获变量的绑定 |
| `fathom-tac/.../ir/R235FieldOrdinalsTest` | union 的成员名；未解析成员的合成序号；同一成员的读写拿到同一个序号；两个属主的同名成员不共用序号 |
| `fathom-clang/.../R235ClangCoverageTest` | Clang 侧：try 进 TAC；函数体不是空的；union 的成员不互相别名 |
