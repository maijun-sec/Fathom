# R247 — 让翻译器自己说哪条注释是降级：判据不再读散文

> 这一轮不动 TAC 的形状，改的是**量具本身**。
> R246 的普查在签入语料上挖出「嵌套类的方法整个不在 TAC 里」这个洞，
> 修完洞之后覆盖门禁却在一个**完整翻译了**的构造上变红了——
> 红的不是 TAC，是门禁的判据。
>
> 引用一律用「文件路径 + 符号名」，不用行号——代码会变，行号是一次性快照。

---

## 0. 结论摘要

| 问题 | 结论 |
|---|---|
| 门禁为什么在 `CPP20.COROUTINE` 上变红 | 判据把 `unhandled_exception` 这个**方法名**当成了「未处理」的信号 |
| 判据错在哪 | 标记 = 函数名 + 注释文本，注释文本里**插着源码的名字** ⇒ 散文子串匹配分不清 |
| 还有哪些同族误报 | `destructor ~Unknown runs on the object`、`field unknown: ordinal 0`——只要名字里带关键词就会中招 |
| 还有哪些同族漏报 | 散文规则**根本没覆盖**的真降级：`union initialiser: only the first member is initialised`、`non-expression init clause: ...`、`apply: null target for ...` 等 |
| 顺带查出的旧盲区 | 旧规则认的是 `"unknown "`（**带尾空格**）⇒ CDT 的 `simple decl-spec code N -> UNKNOWN` 以 `UNKNOWN` **结尾**，从来没被它命中过 ⇒ 这批类型未知的声明对门禁一直是隐形的 |
| 改法 | 注释带**严重级别前缀**：`degraded: ` / `limited: `，由 `TacBuilderContext.emitDegradation` / `emitLimit` 统一加 |
| 像不像 LLVM IR | 像：LLVM 的诊断有 error/warning/remark 分级，TAC 的注释现在也分级 |
| 判定变了吗 | **一个都没变**：这一轮只把「怎么判」换掉，判出来的结论逐条一致 |
| gap 清单变了吗 | **逐字节一致**（reason 列去掉了前缀，因为那句话本身已经说了「没翻译下来」） |

---

## 1. 现象：门禁在一个完整翻译了的构造上变红

R246 修掉嵌套类的洞之后，`R618SyntaxCoverageTest` 报：

```
CPP20.COROUTINE [clang] -> DEGRADED
  markers=unhandled_exception: function unhandled_exception entry
          (qualified=feat_cpp20_coro::promise_type::unhandled_exception, ...)
```

被指认的「降级标记」是**方法的入口注释**。`unhandled_exception` 是
C++20 协程 `promise_type` 的一个标准方法名（协程的 promise 要为
`unhandled_exception()` 提供一个默认实现），源码里就是这么写的。

而 `R618FeatureMatrix.isDegradation` 当初是这样判的：

```java
return m.contains("unhandled") || m.contains("unknown ")
        || m.contains("not supported") || ...
```

标记字符串的形状是 `fn.name() + ": " + c.text()`——**函数名在前，注释在后**。
函数名是源码里的名字，可以是任何东西。于是「`unhandled_exception` 这个方法
的入口注释」被「含 unhandled」这条规则判成了降级。

**TAC 是对的，门禁是错的。**

---

## 2. 判据为什么不能靠读散文

两个方向的错，散文判据都会犯：

### 2.1 误报：源码名字里带关键词

注释文本是**模板 + 源码名字**拼出来的：

| 注释 | 谁会骗到判据 |
|---|---|
| `function <name> entry (qualified=..., mangled=...)` | 方法叫 `unhandled_exception` ⇒ 中招（本次实测） |
| `destructor ~<name> runs on the object` | 类叫 `Unknown` ⇒ `~unknown ` 含 `unknown ` ⇒ 中招 |
| `field <name>: ordinal 0` | 字段叫 `unknown` / `placeholder` ⇒ 中招 |
| `base constructor <class> runs on this` | 类叫 `CannotHandle` ⇒ 含 `cannot` ⇒ 中招 |

这类误报很贵：门禁在**没丢东西**的构造上变红，会逼着人去改一个没坏的 TAC。

### 2.2 漏报：散文规则没覆盖到的真降级

反过来，翻译器里有若干处**确实丢了东西**，但现有词表没命中：

* `union initialiser: only the first member is initialised`
* `initializer list has more elements than the struct has fields`
* `designated initialiser without a field name`
* `compound assignment: the result was not written back`
* `inc/dec on a non-variable operand`
* `non-expression init clause: ...`、`non-expression argument: ...`
* `apply: null target for ...`
* `catch parameter without binding: ...`
* `fold expression with N child(ren)`

散文判据只能靠**继续加词**去追，而加词又会踩回 2.1 的坑。
词表越长，两个方向都更容易错。

### 2.3 旧规则还有一个自己看不见的盲区

旧规则认的是 `"unknown "`——**带尾空格**。而 CDT 的
`simple decl-spec code 0 -> UNKNOWN` 以 `UNKNOWN` **结尾**，
后面没有空格 ⇒ 这条注释**从来没被旧规则命中过**。

也就是说：CDT 遇到不认识的简单类型说明符时，它把类型降成 `UNKNOWN`，
这件事对覆盖门禁一直是**隐形**的。改成结构化判据之后它第一次被看见了——
本轮把它归成**取值限制**而不是语法缺口（声明翻译了，只是类型没建出来），
所以降级这一级的判定一个没变，但盲区补上了。

---

## 3. 改法：注释带严重级别

翻译器**自己知道**这一条注释是在报告损失还是在描述自己做了什么。
那就让它自己说，别让下游去猜。

### 3.1 两条通道

`TacBuilderContext`（两个后端共用：Clang 后端直接用它，CDT 后端的
`DeclarationTranslator` / `ExpressionTranslator` / `StatementTranslator` 等也用它）：

```java
public static final String DEGRADED = "degraded: ";
public static final String LIMITED  = "limited: ";

public void emitComment(String text)       { emit(new TacInstruction.Comment(text)); }
public void emitDegradation(String text)   { emitComment(DEGRADED + text); }
public void emitLimit(String text)         { emitComment(LIMITED + text); }
```

**级别放在文本里，而不是给 `TacInstruction.Comment` 加一个字段**，理由有二：

1. **TAC 文本文件是给人看的东西。** 一行 `// degraded: unhandled statement:
   CPPASTProblemStatement` 自己就说清了它是「报告一次丢失」，不需要读者
   知道内部有个字段。
2. **通道是无损的。** 注释文本从 TAC 文本文件读回来时，级别还在。

TAC IR 的形状没变（`TacInstruction.Comment` 仍然只有 `text`），
所以 `IR_VERSION` 不用动。

### 3.2 谁被归到哪一类

本轮**逐个发射点**分类，规则是「翻译器有没有真的丢掉东西」：

| 类别 | 判据 | 本轮归了多少处 |
|---|---|---|
| `degraded` | 有一部分**没翻译**（不认得、没建模、拿占位值顶上了） | 19 处（CDT 12 + Clang 7） |
| `limited` | 翻译了，但**值是近似**（序号没解析出来、类型没建出来、模板只有 pattern、降成计数循环） | 21 处（CDT 13 + Clang 8） |
| 普通注释 | 只描述翻译器做了什么 | 其余全部 |

### 3.3 矩阵与 gap 清单怎么读

`R618FeatureMatrix` 只认前缀，不再认词：

```java
public static boolean isDegradation(String marker) {
    return commentBody(marker).startsWith(TacBuilderContext.DEGRADED);
}

public static boolean isValueLimit(String marker) {
    return commentBody(marker).startsWith(TacBuilderContext.LIMITED);
}

/** 标记里那条注释：函数名之后的部分。 */
public static String commentBody(String marker) {
    int i = marker.indexOf(": ");
    return i < 0 ? marker : marker.substring(i + 2);
}
```

**函数名不参与判定**——它是源码文本，对「这个构造被翻译成什么样了」没有任何信息量。

`gen_gaps.py` 是同一把尺子的 Python 副本，同步改成前缀判定，
并在写 reason 列时**去掉前缀**（那句话本身已经说了「有一部分没翻译下来」），
所以 gap 清单**逐字节不变**。

---

## 4. 边界：这一轮不移动任何判定

换成结构化判据之后，如果顺手把 2.2 里那批「实质上是降级、但词表没覆盖」的
注释也改成 `degraded`，那么：

* 覆盖矩阵里会多出一批 `DEGRADED` 行；
* gap 清单会多出一批 `weak` 行；
* 每一行都要重新给理由。

那是**另一个轮次的事**。这一轮只做一件事：**把判据换掉，而且换得判出来的
结论逐条一致**——`degraded` 的 19 处正好是旧词表命中的那 19 处
（唯一的一处分歧是 2.3 那条 `simple decl-spec code N -> UNKNOWN`：
旧规则因为尾空格没命中它，本轮把它归成**取值限制**，理由见 2.3）。
这样才有可比性：换尺子之后尺子读出的数没变，说明尺子换对了；
下一轮再用新尺子去读出新问题，那才是尺子真的变灵了。

⇒ 2.2 那批注释仍然按普通注释发出，**下一轮逐条提升**，每提升一条就是
一个真实的发现，gap 清单相应多一行并给出理由。

---

## 5. 还没到位的

* **级别是约定，不是类型。** 新写一条降级注释时，仍然可能顺手用了
  `emitComment`。发射点现在集中在两个后端的十几个文件里，靠 review 兜住；
  真要兜死，可以让 `emitComment` 从公共 API 上拿掉，逼每个发射点表态。
* **词表时代漏掉的降级还在。** 见 2.2，下一轮逐条提升。
* **`isValueLimit` 仍然没有调用方。** 本轮把它改成结构化判定，但覆盖矩阵
  目前只用降级这一级；取值限制还只是报告里的一个概念。

---

## 6. 验证

* `fathom-clang` + `fathom-dfa` 模块测试全绿（含 `R618SyntaxCoverageTest`）。
* 覆盖矩阵重新生成后，gap 清单与上一轮**逐字节一致**（SHA256 不变）。
* 两个后端的 TAC 文本里，降级注释现在自带前缀，读 TAC 的人不用再猜。
