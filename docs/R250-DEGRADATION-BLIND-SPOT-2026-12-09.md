# R250 — 词表时代漏掉的降级：门禁变灵，抓到 3 个洞

> R247 把降级判据从「读散文」换成「翻译器自己声明」，
> 但那一轮**刻意不动任何判定**：19 个降级点正好是旧词表命中的那 19 个。
> 这一轮把剩下的尾巴收拾掉——那些**实质上是降级、而旧词表压根没命中**的注释。
>
> 引用一律用「文件路径 + 符号名」，不用行号——代码会变，行号是一次性快照。

---

## 0. 结论摘要

| 问题 | 结论 |
|---|---|
| R247 留下了什么尾巴 | **12 处**注释：实质是「有一部分没翻译」，而旧词表一个都没命中 |
| 提升之后门禁抓到了什么 | **3 个新洞**（两边后端都有），gap 清单从 51 行变成 **54 行** |
| 第一个洞 | clang 后端：初始化列表**比字段多**时，多出来的元素被**丢掉** |
| 第二个洞 | CDT 后端：初始化列表**当实参传**（`f({1,2})`）传不了 |
| 第三个洞 | CDT 后端：**fold 表达式**没有展开 |
| 顺带做了 | 普查工具**并行化**（`--jobs N`）⇒ 整个 10 万文件的语料才跑得动 |
| 模板实例化呢 | **量过了，不做**：libclang 能拿到，但 Juliet 语料里一个实例化都没有 ⇒ 零覆盖贡献 |

---

## 1. R247 留下的尾巴

R247 换判据时，「19 个降级点 = 旧词表命中的 19 个」是刻意的：
换尺子之后尺子读出的数得一样，才能说明尺子换对了。

但**词表本来就没覆盖全**。逐个发射点重看一遍之后，有 12 处注释说的
是「有一部分没翻译」，而旧词表一个都没命中：

| 后端 | 注释 | 为什么是降级 |
|---|---|---|
| clang | `designated initialiser without a field name` | 指定初始化的字段名没读到 ⇒ 值没落到字段上 |
| clang | `initializer list has more elements than the struct has fields` | 多出来的元素被**丢掉** |
| clang | `initializer list for a non-aggregate type` | 类型不是聚合 ⇒ 整个列表没法用 |
| clang | `designated initialiser outside an initializer list` | 设计符丢了 ⇒ 值写错了地方 |
| clang | `compound assignment to a target with no address` | `a += b` 降成 `a = b` ⇒ **值是错的** |
| clang | `compound assignment: the result was not written back` | 算出来了但**没写回** |
| clang | `inc/dec on a non-variable operand` | 自增自减**丢了** |
| CDT | `non-expression init clause: ...` | 初始化的子句没翻译 |
| CDT | `non-expression argument: ...` | 实参没翻译 |
| CDT | `apply: null target for ...` | 初值**没写进去** |
| CDT | `catch parameter without binding: ...` | 捕获的参数**没绑定** |
| CDT | `fold expression with N child(ren)` | fold **没展开** |

⇒ 全部改成 `emitDegradation`（Clang 侧 7 处、CDT 侧 5 处）。

**没改**的几处是**真的没问题**：`union initialiser: only the first member
is initialised` 是 C 标准规定的行为（聚合体里只有第一个成员被初始化），
它不是丢失，是语言本身如此。

---

## 2. 判据变灵之后：抓到 3 个洞

换完判据重跑覆盖矩阵，gap 清单从 **51 行变成 54 行**——多出来的 3 行
是**新抓到的洞**（以前它们是「绿的」，因为判据看不见）：

```
CPP11.INIT_LIST        clang  weak  ... initializer list has more elements than the struct has fields
CPP11.INIT_LIST        cdt    weak  ... non-expression argument: CPPASTInitializerList
CPP17.FOLD_EXPRESSION  cdt    weak  ... fold expression with 2 child(ren)
```

三个都是真的：

1. **clang 后端：初始化列表比字段多** ⇒ 多出来的元素被丢掉。
   探针 `feat_cpp11_init_list` 就是这么写的 ⇒ 列表的一部分**没进 TAC**。
2. **CDT 后端：初始化列表当实参**（`f({1, 2})`）⇒ CDT 的实参翻译只认表达式，
   列表进不去 ⇒ 这条调用**丢了一个实参**。
3. **CDT 后端：fold 表达式** ⇒ 没有展开 ⇒ 折叠出来的那个值是错的。

⇒ 这三个是这一轮的**产出**：门禁第一次能看见它们。
下一轮逐个修（修好一个，gap 清单少一行）。

---

## 3. 顺带：普查工具并行化

普查脚本原来只起**一个** sidecar 进程。一个进程大约**一秒一个文件**，
整个 Juliet 语料（101235 个文件）就是**一天多**——没法用来回答
「到底有没有漏网的」。

⇒ `audit_coverage.py` 加了 `--jobs N`：文件分成 N 份，每份一个 sidecar。

分片是**轮转**的，不是连续块：磁盘上同一个家族的用例是挨着的，
连续分块会让一个 worker 拿到一族同构的用例、别的 worker 什么都拿不到。

⇒ `--jobs 5` 时整个语料是几小时的活。

---

## 4. 模板实例化：量过了，这一轮不做

R246 的文档里写着「模板实例化不暴露，只有 pattern body 能分析」。
这一轮把它**重新量了一遍**，结论要改：

**libclang 其实暴露了实例化体**——从调用点的 `cursor.referenced` 就能拿到：

```
DECL_REF_EXPR twice -> referenced 'twice'
  FUNCTION_DECL  twice  int (int)      ← 实例化后的签名（不是 T (T)）
    PARM_DECL    x      int            ← 具体类型
    COMPOUND_STMT                       ← 函数体
```

名字也能拼出来：binding 有 `get_num_template_arguments()`，
所以能写成 `twice<int>`、`sumBig<Big>`。

**但没有做**，理由是量出来的：

* Juliet 的 **200 个 C++ 文件里，模板实例化 0 个** ⇒ 这个特性对
  **实测覆盖率零贡献**；
* 真实代码里（用了 STL 的话）实例化体是**大块**代码
  （`std::vector<int>` 展开就是几百个函数）⇒ TAC 体积会爆。

⇒ 记在这里，等有了「TAC 体积上限」这个约束再说。
LLVM 的做法是**只发实例化、不发 pattern**；真要做的时候照它办。

---

## 5. 验证

* `R618SyntaxCoverageTest` 在新的 gap 清单下通过（3 个新洞被记录在案，
  门禁不再把它们算成「绿的」）。
* 覆盖矩阵重生成 ⇒ gap 清单 54 行，SHA256 `7AACD055...`。
* **换尺子后先证明尺子没变**：并行版与单进程版在 feature 语料（187 个文件、
  3819 个构造）上产出的表格**逐字节相同**（SHA256
  `C16F8736...`）⇒ 并行化没有改变量到的数。
* 全量 `mvn -o test` BUILD SUCCESS（10 个模块，642 个测试）。
