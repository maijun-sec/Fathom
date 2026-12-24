# R241 — 基类构造器：派生类的对象，基类那一半得有人来建

> R238 把 C++ 对象放进了内存，R240 把继承的字段布局摆对了。
> 但派生类的构造函数**从来不调用基类的构造函数**——
> 基类那一半**从来没被构造过**。
>
> 本轮补上这一步。
>
> 引用一律用「文件路径 + 符号名」，不用行号——代码会变，行号是一次性快照。

---

## 0. 结论摘要

| 问题 | 结论 |
|---|---|
| 派生类的构造函数会调用基类构造函数吗 | **会了**（本轮补上的） |
| 调用长什么样 | `call_0 = "Base"() [this=this_0]`，接收者是派生构造函数自己的 `this` |
| 顺序对吗 | **对**：基类构造 → 成员初始化 → 函数体（C++ 的顺序） |
| 基类构造函数的实参传得过去吗 | **传得过去**：`Base(v)` 的 `v` 就是实参 |
| 「类类型的成员初始化」会不会被误认成基类构造调用 | **不会**。两者在 AST 里同形，靠「前一个兄弟是不是 MEMBER_REF」区分 |
| IR 版本变了吗 | **变了**。TAC 的形状变了（多了调用）⇒ `IR_VERSION` → `r241` |

---

## 1. 起点：基类那一半是空的

C++ 构造一个派生对象分三步：

1. **基类子对象**先构造（基类构造函数跑在对象的前半截上）
2. **成员**再初始化
3. **函数体**最后跑

R240 之后的 TAC 只有第 2 步和第 3 步。

```c++
class Base { public: int b; Base() { b = 0; } };
class Derived : public Base { public: int d;
  Derived() : Base() { d = 0; } };
```

TAC 实际长这样：

```
function Derived() {
  entry:
    // field d of Derived: written through this
    // field d: ordinal 1
    gep_0 = gep this_0, 1
    *(gep_0) = 0
```

**`Base::Base()` 从来没被调用。** 后果有三个：

- **基类的成员从没被写过**——`b` 在 `Derived` 的对象里是未初始化的；
- **基类构造函数的方法体是不可达代码**——里面若有 sink，扫不到；
- 基类方法读到的成员，是**没人写过的内存**。

---

## 2. 这一轮做了什么

### 2.1 sidecar 报出「这个构造函数调用了谁」

`clang_worker.py` 新增 `_constructor_calls(cursor, toks)`。

**难点**：libclang 把**基类初始化**和**类类型的成员初始化**报成**同一种形状**——
都是构造函数游标的直接子节点 `CALL_EXPR`：

```c++
class D : public Base {
    T t;
    D() : Base(), t(), n(0) { }      // 两个 CALL_EXPR，长得一模一样
};
```

libclang 实际给出的子节点序列：

```
[0] TYPE_REF          'class Base'
[1] CALL_EXPR         'Base'      ← 基类初始化
[2] MEMBER_REF        't'
[3] CALL_EXPR         'T'         ← 成员初始化的**值**
[4] MEMBER_REF        'n'
[5] INTEGER_LITERAL   0
```

⇒ **区分靠前一个兄弟**：成员初始化的 `CALL_EXPR` 前面一定是那个成员的
`MEMBER_REF`；基类初始化的前面是 `TYPE_REF`，不是 `MEMBER_REF`。

`_constructor_calls` 就是按这条规则挑的。

它还把**基类的名字**和**类自己的名字**都算进去：

- 名字是**基类** ⇒ 基类构造调用；
- 名字是**类自己** ⇒ 委托构造调用（`D() : D(1) {}`）。

> **委托构造调用这一条目前用不上**：libclang 18 **根本不暴露**它——
> `D(double y) : D((int)y) {}` 的构造函数游标只有
> `PARM_DECL` 和 `COMPOUND_STMT` 两个子节点，委托调用**不在里面**。
> 代码留了这个分支，是为了将来 libclang 暴露它时不用再改。

### 2.2 Java 侧发调用

`ClangTranslator` 新增 `constructorInitialisers(AstNode fn)`，
在 `memberInitialisers(fn)` **之前**跑——顺序就是 C++ 的顺序。

```java
TacOperand.TacVar dst = ctx.freshVersion("call", new TacType.Void());
ctx.emitComment("base constructor " + cls + " runs on this");
emit(new TacInstruction.Call(dst,
        new TacOperand.TacConst(cls, new TacType.Void()),
        args, thisReceiver));
```

**接收者是构造函数自己的 `this`**：基类子对象在对象的最前面，
所以基类构造函数跑的就是同一个对象。

---

## 3. 端到端的样子（实测）

改之前：

```
function Derived() {
  entry:
    // field d of Derived: written through this
    // field d: ordinal 1
    gep_0 = gep this_0, 1
    *(gep_0) = 0
```

改之后：

```
function Derived() {
  entry:
    // base constructor Base runs on this
    call_0 = "Base"() [this=this_0]
    // field d of Derived: written through this
    // field d: ordinal 1
    gep_0 = gep this_0, 1
    *(gep_0) = 0
```

带实参的：

```
function Derived(v_0) {
  entry:
    // base constructor Base runs on this
    call_0 = "Base"(v_0) [this=this_0]
    // field d of Derived: written through this
    // field d: ordinal 1
    gep_0 = gep this_0, 1
    *(gep_0) = v_0
```

---

## 4. 测试

`fathom-clang/src/test/java/io/github/maijunsec/fathom/clang/R241BaseConstructorTest.java`（4 项）：

| 测试 | 钉住的事 |
|---|---|
| `theBaseConstructorIsCalledOnTheObjectBeingBuilt` | 派生构造函数**调用**了基类构造函数，而且**带着对象** |
| `theBaseConstructorRunsBeforeTheMembersAreWritten` | 调用在成员写**之前**（C++ 的顺序） |
| `theBaseConstructorGetsTheArgumentsTheInitialiserPasses` | `Base(v)` 的 `v` **传过去了** |
| `aMemberInitialiserOfClassTypeIsNotABaseConstructorCall` | 类类型的**成员**初始化**不是**一次基类构造调用 |

最后一条是本轮最容易做错的地方——两者在 AST 里同形。

---

## 5. 回归

| 范围 | 结果 |
|---|---|
| `fathom-clang` | **100 项**，0 失败 |
| `fathom-dfa` | 见 §6 |
| 覆盖矩阵 | clang **181 OK / 6 PARSE-FAIL** —— 与 R240 基线一致 |
| gap 清单 | 重新生成后与签入版**逐字节一致**（SHA256 `04376D55484277BEEBB4EAB1814240CABB3C568B4DA236EFA4C8941BF2FB456B`） |
| 全量 `mvn -o test` | 见 §6 |

**IR 版本变了**：本轮改的是 **TAC 的形状**（构造函数里多了调用）
⇒ `IR_VERSION` 从 `r240` 升到 `r241`。

---

## 6. 还没做到的

| 缺口 | 现状 | 打算 |
|---|---|---|
| **隐式默认构造函数** | 一个类**没写构造函数**时，libclang **不暴露**它 ⇒ TAC 里**根本没有这个函数**，`Derived x;` 里的 `call "Derived"()` 是**悬空的**；基类的默认构造函数也就没被调用 | 见 R242 |
| **委托构造调用** | libclang 18 **不暴露**它 ⇒ `D() : D(1) {}` 里的 `D(1)` 不会发生 | libclang 的限制，得绕 |
| **重载决议** | TAC 用**名字**认被调方 ⇒ `Base()` 和 `Base(int)` 都叫 `Base`，引擎分不清 | TAC 需要带上签名，或者按实参个数选 |
| **析构函数** | `delete p` **不调用**析构函数 ⇒ 析构函数的方法体不可达 | 见 R243 |
| **CDT 后端** | `this`、继承、静态成员、接收者通道都还没有 | 逐项同步 |

---

## 7. 改了什么

| 文件 | 改了什么 |
|---|---|
| `fathom-clang/src/main/resources/io/github/maijunsec/fathom/clang/sidecar/clang_worker.py` | 新增 `_base_name`、`_constructor_calls`；构造函数节点多一个 `ctorInits` |
| `fathom-clang/src/main/java/io/github/maijunsec/fathom/clang/translate/ClangTranslator.java` | 新增 `constructorInitialisers`；在 `memberInitialisers` 之前调用 |
| `fathom-clang/src/test/java/io/github/maijunsec/fathom/clang/R241BaseConstructorTest.java` | 新增（4 项） |
| `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/ir/TacProgram.java` | `IR_VERSION` → `r241` |
