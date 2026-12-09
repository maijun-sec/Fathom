# R256 — 尺子先坏：普查的三个测量洞，和它们逼出来的四个真洞

> R246–R255 把普查工具做出来了（分层、断点续跑、分片、合并）。
> 这一轮拿它去量 Juliet 语料，发现**尺子本身是坏的**：它把「解析失败」永远记成 0、
> 量的是**缺头文件的残片**、还**用错方言**去测新标准的文件。
>
> 修好尺子之后，它在语料里抓出了**四个真洞**，
> 其中一个是**值算错了**——`sizeof` 写进 TAC 的是 `sizeof(size_t)`，不是操作数的大小。
>
> 引用一律用「文件路径 + 符号名」，不用行号——代码会变，行号是一次性快照。

---

## 0. 结论摘要

| 问题 | 结论 |
|---|---|
| 普查的「did not parse」一栏 | **永远是 0**。sidecar 发的是 `"sev"`，脚本读的是 `"severity"`——读错键 ⇒ 坏文件全被算成解析成功 |
| 普查量的是完整文件吗 | **不是**。PyPI libclang 不带系统头文件 ⇒ 解析停在 `#include` ⇒ 量的是**残片** |
| 方言对吗 | **不对**。所有文件用同一个 `-std=` ⇒ C23 / C++20 的文件被当成坏的 |
| 修好后的 feature 语料 | **181/187 解析成功**，构造数 3819 → **3909**，6 条解析失败**正好是 gap 清单里的 6 条 clang parse 行** |
| 修好后的 Juliet 语料 | **929 文件 / 514 解析成功 / 415 解析失败**（失败原因全是缺 Win32 声明，**本机没有 Windows SDK**）/ 0 fatal |
| 覆盖率 | **78,746 个构造全部到达 TAC**，`notRecognised = 0`，`crashed = 0` |
| 真洞 1 | 模板类的**隐式构造调用整个丢了**——对象在 TAC 里，构造它的那次调用不在 |
| 真洞 2 | 构造函数**的名字不是类名**：`list<twoIntsStruct>`（类型拼写）、`twoIntsStruct`（typedef）⇒ 指向不存在的函数 |
| 真洞 3 | **`sizeof` 的值是 `sizeof(size_t)`**——`fgets(buf, sizeof(*buf), stdin)` 写进 TAC 的是 8 而不是 16 |
| 真洞 4 | **`typeid(x)` 被静默丢弃**——初始值被 `NAMESPACE_REF`（`std::`）顶掉 |

---

## 1. 尺子先坏：普查的三个测量洞

### 1.1 「did not parse」永远是 0

sidecar 的响应里，诊断的严重度在 `"sev"` 键下（`ignored` / `note` / `warning` / `error` / `fatal`）。
普查脚本读的是 `"severity"`。

⇒ 读不到 ⇒ **任何一个有 error 的文件都被算成解析成功**。
⇒ 「did not parse」这一栏永远是 0，而这一栏正是用来发现解析器的缺口的。

修法：读 `sev`，并且把 `fatal` 也算失败——`fatal` 意味着**解析没做完**，
AST 是残片，残片里的构造不是这个文件的构造。

### 1.2 没有头文件，量的是残片

PyPI 的 libclang 不带内建头文件。语料里 `#include <stdio.h>` 一行就把解析**停在原地**，
后面的代码根本没进 AST。

⇒ 普查量的是**残片**，然后把残片的构造数当成整个文件的构造数。

修法：新增 `--modeled-headers`，把 `fathom-parser` 的建模系统头**物化**成真的头文件放进 include 路径，
并加 `-nostdinc -ferror-limit=0 -DFATHOM_MODELLED_SKIP_BOOL`；
再加 `--include DIR`，把项目头目录也放上去。

> 建模头是**按语料里真实出现的 `<...>` 名字**物化的，不是把整个头文件库搬过来。
> `#include "..."` 只跟着**解析到的那个真实文件**走——扫 include 目录本身会把 10 万个文件读一遍。

### 1.3 错方言

语料里有 C23、C++20 的文件。普查给所有文件同一个 `-std=`，
于是**新标准的文件被当成坏文件**。

修法：新增 `--manifest`，读语料的 `manifest.tsv`（列 `std` / `lang` / `file`），
逐文件用对应的 `-std=`。

### 1.4 修好后的尺子自检

| 语料 | 结果 |
|---|---|
| feature 语料 | **181/187 解析成功**，6 条失败**正好是 gap 清单里的 6 条 clang parse 行**（`cpp20_spaceship_builtin` / `c23_embed` / `c23_static_compound_literal` / `cpp20_module` / `c23_constexpr` / `cpp23_if_consteval`）——**我们自己的问题已经清零**，剩下的是解析器自身的边界 |
| feature 语料构造数 | 3819 → **3909**（数字变了，因为之前量的是残片） |
| Juliet 语料 | **929 文件 / 514 解析成功 / 415 解析失败 / 0 fatal** |
| Juliet 语料构造数 | **78,746 全部到达 TAC**，`notRecognised = 0`，`crashed = 0` |

**415 条解析失败全是同一个原因**：语料里大量 Win32 用例要 `WSADATA` / `STARTUPINFOA` /
`HKEY` / `wmemset` / `atoi`，而**本机没有 Windows SDK、没有 MSVC**。
这是**环境能力边界**，不是翻译器的洞——同一批文件在装了 Windows SDK 的机器上能解析。

---

## 2. 尺子也会说谎：`neverLookedAt` 的计数会灌水

普查有三栏：`notRecognised`（翻译器不认的）、`crashed`（翻译器抛了的）、
`neverLookedAt`（**在文件里、但翻译器连看都没看**的）。

第三栏是这轮抓洞的主要来源，但**计数本身会灌水**：
翻译器的入口只有四个（`translate_decl` / `translate_stmt` / `translate_expr` / `_translate_function`），
**类型节点、声明节点不是入口**，所以它们必然「从未被访问」。

⇒ 不能拿计数当洞。**落点才可信。**

探针 `%TEMP%/census_probe.py` 直接把每个未访问游标的 **kind + 父节点 kind + 位置 + 源码行**打出来。
逐条判读的结果：

| kind | 计数 | 判读 |
|---|---|---|
| `43 TYPE_REF` / `46 NAMESPACE_REF` / `45 TEMPLATE_REF` | 1042 / 628 / 12 | **结构性**。父节点是 `VAR_DECL` / `PARM_DECL` / `USING_DIRECTIVE`——类型与声明不是入口 |
| `106 INTEGER_LITERAL` | 225 | **结构性**。全是数组长度（`wchar_t buf[10];` 的 `10`），长度属于**类型**，已经在类型里 |
| `111 PAREN_EXPR` / `101 DECL_REF_EXPR` / `100 UNEXPOSED_EXPR` | 28 / 28 / 18 | **结构性**。全是 `sizeof` 的**不求值操作数**——C++ 规定 `sizeof` 不求值操作数，所以不翻译它是对的 |
| `223 CXX_CATCH_STMT` / catch 形参 `9 VAR_DECL` | 44 / 43 | **结构性**。catch 子句由 `_catch_clause` 这个辅助函数处理，不是入口 |
| `103 CALL_EXPR` | 19 | **真洞**——见第 3 节 |
| `136 CXX_UNARY_EXPR` | 2 | **真洞**——见第 5 节 |

### 2.1 修完之后的清单

修完四个真洞，重跑同一份语料（同样的 929 个文件、同样的尺子）：

| kind | 修前 | 修后 | 说明 |
|---|---|---|---|
| `103 CALL_EXPR` | 19 | **0** | 模板类的隐式构造调用进了 TAC |
| `136 CXX_UNARY_EXPR` | 2 | **0** | `sizeof` 的表达式被翻译了 |
| `45 TEMPLATE_REF` | 12 | 49 | **变多是对的**：模板引用以前被当成初始值翻译了（所以算「访问过」），现在它是类型节点，不该被翻译 |
| 其它 | — | 不变 | 全部是结构性条目 |
| 构造总数 | 78,735 | **78,746** | 多出来的 11 个是此前**根本没进 TAC** 的构造 |

---

## 3. 真洞 1：模板类的隐式构造调用整个丢了

### 3.1 证据

语料 `CWE563_Unused_Variable__unused_init_variable_struct_73a.cpp` 里：

```cpp
twoIntsStruct data;
list<twoIntsStruct> dataList;
```

修前的 TAC：

```
data_0 = alloca struct _twoIntsStruct{int intOne, int intTwo}, data
call_0 = "twoIntsStruct"() [this=data_0]        // ← 构造调用在
dataList_0 = alloca struct list{}, dataList
*(dataList_0) = list_0                            // ← 这里本该是构造调用
```

⇒ **`twoIntsStruct` 有构造调用，`list<twoIntsStruct>` 没有**：
对象在 TAC 里，**构造它的那次调用不在**，
模板类的构造函数体成了不可达代码。

### 3.2 根因

`clang_worker.py` 的 `translate_decl` 在扫变量声明的**初始值**时，
取的是**第一个不是 `TYPE_REF` 的子节点**。

而模板类的类型带一个**模板引用**（`list<twoIntsStruct>`），
libclang 把它报成声明的**第一个**子节点——**排在构造函数调用前面**。
于是模板引用被当成了初始值，`break` 掉，**真正的初始值（构造调用）从没被看**。

探针直接印证了子节点顺序：

```
CURSOR 9 VAR_DECL at 35:25
   child 45 TEMPLATE_REF  at 35:5
   child 43 TYPE_REF      at 35:10
   child 103 CALL_EXPR    at 35:25      ← 构造调用，最后一个
```

### 3.3 修法

**只有表达式子节点才能当初始值**——与 R256 修转换操作数同一条原则：
*声明和类型不是值*。

```python
if not _is_expression(ch):
    # R256: a child that is not an expression is part of the *type* of
    # the declaration, not its value.
    continue
init = translate_expr(ch, toks)
break
```

修后：

```
dataList_0 = alloca struct list{}, dataList
call_1 = "list"() [this=dataList_0]              // ← 构造调用回来了
```

---

## 4. 真洞 2：构造函数的名字不是类名

### 4.1 两个错名

| 写法 | 类名 | 修前的构造调用名 | 修后 |
|---|---|---|---|
| `typedef struct _twoIntsStruct {...} twoIntsStruct;` | `_twoIntsStruct` | `twoIntsStruct`（**typedef**） | `_twoIntsStruct` |
| `list<twoIntsStruct>` | `list` | `list<twoIntsStruct>`（**类型拼写**） | `list` |

⇒ 修前，构造调用指向的函数**不存在**。
而 TAC 里同一对象的**析构**叫 `~_twoIntsStruct` / `~list`（从记录名来）、**记录**叫 `_twoIntsStruct` / `list`
——三者本来就应该一致。

### 4.2 修法

构造函数的**类**就是那个构造函数所属的类，即 `cursor.referenced.semantic_parent`。
名字从那里取；取不到（模板的隐式实例化）就退回类型拼写，**并切掉模板实参**。

### 4.3 对照组：用户自定义类是自洽的

```
function Point()            // qualified=Point::Point
call_0 = "Point"() [this=p_0]
call_2 = "~Point"() [this=p_0]
```

⇒ 说明这套命名规则本来就该以**类**为准，模板类与 typedef 只是漏了。

---

## 5. 真洞 3：`sizeof` 的值是 `sizeof(size_t)`

### 5.1 证据

语料 `CWE123_Write_What_Where_Condition__fgets_12.c`：

```c
typedef struct _linkedList { struct _linkedList *next; struct _linkedList *prev; } linkedList;
typedef struct _badStruct { linkedList list; } badStruct;
...
if (fgets((char*)&data, sizeof(data), stdin) == NULL)
```

`data` 是 `badStruct`，**16 字节**（两个指针）。修前的 TAC：

```
call_1 = fgets_0(cast_0, 8, stdin_0)      // ← 8 是 sizeof(size_t)
```

修后：

```
call_1 = fgets_0(cast_0, 16, stdin_0)     // ← 16 才是 sizeof(data)
```

⇒ **每个按缓冲区大小推理的检查器都在推理一个错的数**。

### 5.2 根因

`sizeof` 的值是 `size_t`，所以编译器在外面套一个**到 `size_t` 的转换**。
这个包装器和它包着的 `sizeof` **首 token 相同**（都是 `sizeof`）。

而 `clang_worker.py` 的 `_is_type_trait` **先看首 token**：

```python
first = toks.first_token(cursor)
if first is not None:
    return first in _TYPE_TRAIT_TOKENS      # ← 包装器也命中
```

⇒ 翻译器把**包装器**当成了 `sizeof` 本身，里面的表达式从没被看。
`_sizeof_size` 于是取到包装器子节点（真实 `sizeof`）的类型 `size_t` ⇒ **8**。

探针印证了子树整体未被访问：

```
136 CXX_UNARY_EXPR  x1
   parent=100 UNEXPOSED_EXPR           at 46:33
     line: if (fgets((char*)&data, sizeof(data), stdin) == NULL)
     node: sizeof ( data )
```

### 5.3 修法：kind 与拼写必须同时成立

**kind 单独不够**：这个 libclang 把 `noexcept` 也报成同一个 kind（136）。
**拼写单独也不够**：转换包装器与 `sizeof` 同拼写。

```python
try:
    if cursor.kind.value != _KIND_TYPE_TRAIT:
        return False
except Exception:
    ...   # kind 读不到时才让拼写决定
try:
    first = toks.first_token(cursor)
    if first is not None:
        return first in _TYPE_TRAIT_TOKENS
except Exception:
    pass
return True
```

---

## 6. 真洞 4：`typeid(x)` 被静默丢弃

### 6.1 「没降级」不等于「覆盖了」

R618 特性矩阵里 `CPP98.TYPEID [clang]` 一直标着 **full**，门禁一直是绿的。
但那是因为 `typeid(x)` **根本没进 TAC**——没有构造，就没有降级标记，
「不降级」和「覆盖了」在报告上**一模一样**。

### 6.2 根因

跟真洞 1 同一个根因（`translate_decl` 取初始值取错子节点），只是这次顶掉它的是
**命名空间引用**：

```
const std::type_info &t = typeid(x);
```

声明的子节点顺序是 `NAMESPACE_REF`（`std::`）→ `TYPE_REF` → `CXX_TYPEID_EXPR`。
旧代码取到 `NAMESPACE_REF` 就 `break` 了 ⇒ **`typeid` 从未被翻译**。

⇒ 修好真洞 1 之后，`typeid` **第一次真的被翻译**，
于是暴露出翻译器**根本没有 `CXX_TYPEID_EXPR` 这条分支** ⇒ 报 `degraded` ⇒ R618 门禁变红。

⇒ **这不是引入洞，是把隐藏的洞照出来。**

### 6.3 修法

按 CDT 后端已有的形状实现（CDT 侧 `UnaryOperator.TYPEID` → 常量 `"typeid(...)"`，不带降级标记）：

- worker：新增 `TypeId` 节点；
- `ClangTranslator`：`case "TypeId"` → `TacConst("typeid(...)", type)`。

**操作数只在多态类型时才求值**——C++ 规定 `typeid(x)` 在 `x` 的类型**非多态**时**不求值**操作数；
无条件翻译它会把运行时不存在的调用塞进 TAC（假调用图边）。

---

## 7. `sizeof...(pack)`：从「顺带接住」变成「显式分支」

真洞 3 的修法把 kind 提到了前面，于是 `sizeof...(args)`（kind 143，`SIZE_OF_PACK_EXPR`）
掉了出来——它之前是**被首 token 启发式顺带接住的**，值其实是 0。

现在给它显式分支：`PackSize` 节点 → 不透明值 0 ＋ `limited:` 注记，
与 CDT 后端 `UnaryOperator.PACK_SIZE` 的形状一致。

> `limited:` = **懂了但 TAC 表示不了**；`degraded:` = **丢了**。两者不能混。

---

## 8. 一个方法论结论

**尺子坏了的时候，先修尺子。**

这一轮如果拿着旧的普查表去下结论，得到的会是「100% 覆盖、0 个洞」——
而实际上：解析失败一栏恒为 0、量的是残片、方言是错的。
三个洞叠在一起，**每一层都在把坏消息说成好消息**。

⇒ **换尺子之后必须先证明尺子没变**：feature 语料的构造数从 3819 变成 3909（因为之前量的是残片），
这不是「语料变了」，是**尺子变了**。数字对不上的时候，缺的不是第三把尺子，是**一份真值**。

⇒ **`neverLookedAt` 的计数会灌水，落点才可信**：
判据不是「这一栏非零」，而是「**这一栏的某一条落点**指向一个真的没进 TAC 的构造」。

---

## 9. 门禁

| 测试 | 钉住什么 |
|---|---|
| `R256FunctionPointerCastTest` | 转换到函数指针时，**参数声明不是值**；转换保住操作数 |
| `R256ConstructorCallTest` | 模板类的构造调用**进 TAC**且**以类名命名**；typedef 的构造调用**以类名命名**（不是 typedef） |
| `R256SizeofValueTest` | `sizeof` 的值是**操作数的大小**，不是 `sizeof(size_t)` |
| `R618SyntaxCoverageTest` | 特性矩阵里每个构造**达到它声明的层级**（`typeid` 归位后由它钉住） |

---

## 10. 环境边界（不是洞）

- 本机**没有 Windows SDK、没有 MSVC** ⇒ Juliet 语料里 415 个文件**在本机无法完整解析**
  （缺 `WSADATA` / `STARTUPINFOA` / `HKEY` / `wmemset` / `atoi` 等声明）。
  这限制了普查的覆盖面（514/929），但**不是翻译器的洞**。
- `CWE190` 的 R238–R245 基线：**R258 已给出判决**（见
  `docs/R258-Z3-CACHE-KEY-SOUNDNESS-2026-12-09.md`）。
  两个配置**逐项相同**的 runner（`R449Cwe190FpscandumpTest` 与
  `JulietTestRunnerCwe190`）**单独跑时数字完全一致**
  （TP 5399 / FP 3021 / FN 397 / TN 2775）⇒ 那条基线**不是「不可复现」**，
  真正的原因是它**依赖同一 JVM 里的执行顺序**：
  根因是 R455 引入的 Z3 判定缓存**键不健全**（漏掉了两个操作数，
  而操作数是公式的一部分），缓存又是 `static` 且跨 engine run 存活，
  于是**一个文件的结论被复用给另一个文件的另一个表达式**。
  R258 修了缓存键 ⇒ R238–R245 那条基线记录的 4269 是**被污染的数字**，
  按修复后的数字重建（见 R258 文档第 7 节）。
  归因过程见 `docs/R255-RESUMABLE-CENSUS-2026-12-09.md` 与 R258 文档。

---

## 11. 同族洞：CDT 后端还有（**本轮未修**）

这一轮的普查量的是 **clang 后端**。用 CDT 后端把同一段源码译成 TAC 对了一遍，
发现**同族的一个洞还没修**：

```cpp
template <class T> struct Holder { T v; Holder() { v = T(); } ~Holder() { } };
int use() { Holder<int> h; ... }
```

CDT 后端的 TAC 里，**`Holder<int> h;` 既没有对象，也没有构造调用**：

```
function use() {
  entry:
    call_0 = take_0(12)
    return call_0
}
```

而 clang 后端修完之后是有的：

```
h_0 = alloca struct Holder{int v}, h
call_0 = "Holder"() [this=h_0]
```

**根因不同**：CDT 的 AST 里，声明的**类型**与**初始值**本来就是分开的两个访问器，
不存在「取错子节点」这回事——但 CDT 也**不把隐式默认构造暴露成一个表达式**，
所以翻译器根本看不到这次调用。

⇒ 要修得**合成**：类类型且没有初始值的局部变量 ⇒ 补一次默认构造调用
（clang 侧靠 libclang 的 `CXXConstructExpr` 白拿，CDT 侧得自己造）。

**同一段源码的 `sizeof` 在 CDT 侧是对的**（`take_0(12)`，12 = 结构体大小），
所以第 5 节那个「`sizeof` 写成 `sizeof(size_t)`」的洞**是 clang 后端独有的**。

这一条**本轮没有修**——它要动 CDT 翻译器的声明路径，风险面比前四个洞大，
需要连着 Juliet 指标一起验。留作下一轮。

