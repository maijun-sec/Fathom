# R251 — fold 表达式与初始化列表：R250 抓到的 3 个洞收掉

> R250 把 12 处「实质是降级、词表没命中」的注释提升成了真降级，
> 门禁因此第一次看见 3 个洞。这一轮把它们修掉：
> **gap 清单从 54 行回到 51 行**，SHA256 回到 `04376D55...`——
> 也就是 R250 之前的那一份，**一行别的都没动**。
>
> 引用一律用「文件路径 + 符号名」，不用行号——代码会变，行号是一次性快照。

---

## 0. 结论摘要

| 问题 | 结论 |
|---|---|
| R250 抓到的 3 个洞 | 全部修掉，gap 清单 54 → **51 行** |
| 洞一 | clang 后端：表达式位置的 `{1,2,3}` 被当成**字段初始化** ⇒ 元素一个个被丢 |
| 洞二 | CDT 后端：`f({1,2,3})` 的实参不是表达式 ⇒ **整个实参**被丢 |
| 洞三 | CDT 后端：fold 表达式被**求和**——不管运算符是什么 |
| 顺带修掉的 | clang 后端把 fold 认成二元运算符，拿到的运算符是 fold 的**左括号** ⇒ 整个表达式消失 |
| 新增回归测试 | `R251FoldAndInitListTest`（4 项） |

---

## 1. 洞一：clang 后端把表达式位置的初始化列表当成字段初始化

`std::initializer_list<int>` 在 libclang 眼里是一个**只有一个成员**的类。
于是 `sum({1, 2, 3})` 这个列表：

* 元素个数（3）**多于**目标聚合的字段数（1）；
* 按「字段初始化」读，第二个元素就超出了字段表，
  于是报 `initializer list has more elements than the struct has fields`，
  然后 **break**——第 2、3 个元素连同它们的表达式一起消失。

实测（修之前）：

```
// degraded: initializer list has more elements than the struct has fields
init_list_0 = init_list_0
```

三个元素一个都没进 TAC。

### 改法

**元素个数多于字段数 ⇒ 这份列表就不是字段初始化，它是值本身。**
`std::initializer_list<int>{1,2,3}` 装的就是一个数组。

于是 `ClangTranslator.expressionInner` 的 `case "InitList"` 先比元素个数与
字段数：多于就把元素落进一个**数组**（每个元素一条 `ArrayStore`），
不多于才走原来的字段初始化。

实测（修之后）：

```
init_list_0[0] = 1
init_list_0[1] = 2
init_list_0[2] = 3
```

**联合体没有改**：C 标准规定聚合体里只有第一个成员被初始化，
那是语言本身的行为，不是丢失。

---

## 2. 洞二：CDT 后端把初始化列表实参整个丢了

CDT 里 `IASTInitializerList` 是 `IASTInitializerClause`，**不是** `IASTExpression`。
而 `ExpressionTranslator.translateCall` 的实参循环只认表达式：

```java
if (a instanceof IASTExpression e) args.add(translate(e));
else ctx.emitDegradation("non-expression argument: " + ...);
```

⇒ `f({1, 2, 3})` 的实参**没有进这次调用**。

### 改法

实参循环多认一种：列表 ⇒ 落成一个数组临时量交给被调方。
和洞一是同一个语义：**列表本身就是值**。

---

## 3. 洞三与它的兄弟：fold 表达式

### 3.1 CDT 后端：fold 被求和

`ExpressionTranslator.translateFold` 原来把 fold 的子节点**用加法加起来**：

```java
ctx.emitDegradation("fold expression with " + children.size() + " child(ren)");
... ctx.emit(new TacInstruction.BinaryOp(dst, BinaryOperator.PLUS, acc, v));
```

不管 fold 用的是什么运算符——`(args * ... * 1)` 会被加成和。

### 3.2 clang 后端：fold 被认成二元运算符，运算符是左括号

libclang **没有** fold 的 cursor kind。fold 以 `UNEXPOSED_EXPR` 的形式到达，
而这个形状和 C++20 的三路比较 `a <=> b` **一模一样**（两个表达式子节点）。

sidecar 原来按「两个表达式子节点」处理，把它变成了二元运算符，
运算符是从 token 流里取的第一个标点——**fold 的左括号 `(`**。

于是 `(args + ... + 0)` 变成了一次「`(` 运算」，值没了，表达式整个消失，
而且**一声不吭**：没有降级标记，门禁看不出来。

### 3.3 改法

**sidecar**（`clang_worker.py`）先认 fold：fold 的源码里唯一的独有记号
是省略号 `...`——没有别的表达式有它。
认出之后落成一个自己的节点 `Fold`，运算符从 token 流里取
（紧挨省略号的那个 token；左折叠 `(... op pack)` 取省略号**之后**的那个）。

**两个后端**都把 fold 降成**不透明的值**，并把标记从 `degraded:` 改成
`limited:`：

* fold 的值取决于参数包里有几个元素——那是**实例化**的事，不是被分析的
  这个模式的事；
* 所以操作数照样翻译（它们的数据流进 TAC），fold 本身的值算不出来。

`limited:` 与 `degraded:` 的区别是项目自己的词汇表里的：
前者是「懂了，但 TAC 表示不了」，后者是「丢了」。
`requires` 表达式（→ 常量 true）和 pack expansion（→ 单个值）都是 `limited:`，
fold 跟它们是一类。

实测（修之后）：

```
// limited: fold expression with operator '+' over a parameter pack lowered to an opaque value
```

运算符 `+` 取回来了——修之前它是 `(`。

---

## 4. 门禁

gap 清单重生成 ⇒ **51 行**，SHA256 `04376D55484277BEEBB4EAB1814240CABB3C568B4DA236EFA4C8941BF2FB456B`。

与 R250 之前的清单逐行比对：**只少了 R250 新增的那 3 行**，
其余 51 行一字未动。

```
- CPP11.INIT_LIST        cdt    weak  non-expression argument: CPPASTInitializerList
- CPP17.FOLD_EXPRESSION  cdt    weak  fold expression with 2 child(ren)
- CPP11.INIT_LIST        clang  weak  initializer list has more elements than the struct has fields
```

---

## 5. 验证

* `R251FoldAndInitListTest`（新增，4 项）全过：
  * clang：初始化列表实参的三个元素都在 TAC 里；
  * clang：fold 被认成 fold，运算符是 `+`；
  * CDT：初始化列表实参没有从调用里掉出去；
  * CDT：fold 不再被求和（`*` 的 fold 也不出加法）。
* `R618SyntaxCoverageTest`（5 项）与 `ClangFeatureCoverageTest`（7 项）在新的
  51 行清单下通过。
* `mvn -o -pl fathom-clang,fathom-tac -am test` BUILD SUCCESS。
