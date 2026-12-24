# R242 — 隐式默认构造函数：libclang 不给，Clang 自己给一个

> R241 补上了「派生类的构造函数调用基类的构造函数」。
> 但那要求**基类的构造函数存在**。
>
> 有一类类，它**根本没有构造函数**——C++ 会给它一个隐式的默认构造函数，
> libclang **不暴露**它。
>
> 于是 TAC 里**没有这个函数**，`Derived x;` 调用了一个**不存在的函数**，
> 基类的构造函数照旧**从来没跑过**。
>
> 引用一律用「文件路径 + 符号名」，不用行号——代码会变，行号是一次性快照。

---

## 0. 结论摘要

| 问题 | 结论 |
|---|---|
| 没有用户构造函数的类，TAC 里有构造函数吗 | **有了**（本轮合成） |
| 之前为什么没有 | libclang **不暴露**隐式默认构造函数——那个类**连构造函数游标都没有** |
| 隐式构造函数做什么 | 跑**每个基类**的默认构造函数，跑**每个类类型成员**的默认构造函数 |
| 成员的构造函数跑在哪 | **跑在成员自己的地址上**（不是临时对象上） |
| C 会不会受影响 | **不会**。C 压根没有构造函数，合成**只对 C++ 生效** |
| IR 版本变了吗 | **变了**。TAC 的形状变了（多了一类函数）⇒ `IR_VERSION` → `r242` |

---

## 1. 起点：调用了一个不存在的函数

```c++
class Base { public: int b; Base() { b = 0; } };
class Derived : public Base { public: int d; };
void f() { Derived x; }
```

libclang 给出的类游标：

```
CLASS Derived
    CXX_BASE_SPECIFIER  'Base'
    FIELD_DECL          'd'
                         ← 没有 CONSTRUCTOR 游标
```

**一个都没有。** C++ 里这个类是**有**默认构造函数的（隐式的），
libclang 只是不给看。

R241 之前的 TAC：

```
function f() {
  entry:
    x_0 = alloca struct Derived{int b, int d}, x
    call_0 = "Derived"() [this=x_0]
```

`call_0` 调的 `"Derived"` 这个函数**在 TAC 里不存在**——
`program.function("Derived")` 是空的。
⇒ 调用**落空**，基类的构造函数**从来没跑过**，
基类的成员 `b` **从来没被写过**。

R241 之后也一样：`Derived` 的构造函数不存在，
所以 R241 那条「派生构造函数调基类构造函数」也**没有落脚点**。

---

## 2. 这一轮做了什么

### 2.1 sidecar 合成隐式默认构造函数

`clang_worker.py` 新增 `_needs_default_constructor(ctors)` 与
`_implicit_default_constructor(cursor, bases, fields)`。

**什么时候需要合成**：

| 类的构造函数 | 合成吗 | 为什么 |
|---|---|---|
| 一个都没有 | **要** | 那就是隐式默认构造函数 |
| 有 `Base() { ... }` | **不要** | 它自己就是默认构造函数 |
| 有 `Base();`（只声明） | **不要** | 它在别处定义 |
| 有 `Base() = delete;` | **不要** | 它**不存在** |
| 有 `Base() = default;` | **要** | 那就是隐式默认构造函数，只是写出来了 |

`= default` 和 `= delete` 在 libclang 里**长得一样**（都有构造函数游标、
都不是定义），所以用**记号**区分：游标的记号里有 `default` 就是前者。

**合成出来的构造函数做什么**：

- `ctorInits` 里放**每个基类** ⇒ R241 那条路直接复用；
- 成员初始化列表里放**每个类类型成员**，值是一个构造调用。

### 2.2 C 不受影响

C **压根没有构造函数**。所以合成**只对 C++ 生效**：
sidecar 按请求里的 `language` 记住当前是哪种语言
（`clang_worker.py` 的 `_LANGUAGE`）。

> **这不是洁癖。** `ClangBackendParityTest.bothBackendsProduceTheSameFunctions`
> 拿 C 源码比对两个后端的**函数集**——第一版合成没有区分语言，
> 于是每个 C 的 `struct` 都多了一个「构造函数」，
> 两个后端的函数集**对不上**，门禁当场变红。

### 2.3 成员的构造函数跑在成员上

一个类类型的成员是**在成员里**构造的：构造函数跑的是**成员自己的地址**。

```java
// R242: a member of class type is constructed *in the member*.
call(value, address);
```

还有一处：构造函数的返回值是**没有意义的**，
所以**不存**——存了会**覆盖**构造函数刚写进成员的东西
（把成员里刚建立起来的污点抹掉）。

---

## 3. 端到端的样子（实测）

改之前：

```
function f() {
  entry:
    x_0 = alloca struct Derived{int b, int d}, x
    call_0 = "Derived"() [this=x_0]      ← 调用的函数不存在
```

改之后：

```
function Derived() {
  entry:
    // base constructor Base runs on this
    call_0 = "Base"() [this=this_0]
    return
}
function f() {
  entry:
    x_0 = alloca struct Derived{int b, int d}, x
    call_0 = "Derived"() [this=x_0]      ← 现在有落脚点了
```

类类型的成员：

```
function S() {
  entry:
    // field t: ordinal 0
    gep_0 = gep this_0, 0
    call_0 = "T"() [this=gep_0]          ← 跑在成员自己的地址上
    return
}
```

---

## 4. 测试

`fathom-clang/src/test/java/io/github/maijunsec/fathom/clang/R242ImplicitConstructorTest.java`（4 项）：

| 测试 | 钉住的事 |
|---|---|
| `aClassWithoutAConstructorHasOneInTheTac` | 没有用户构造函数的类，TAC 里**有**构造函数 |
| `theImplicitConstructorRunsTheBaseConstructor` | 隐式构造函数**调用**了基类构造函数，**带着对象** |
| `theImplicitConstructorRunsTheClassTypedMembersConstructor` | 成员的构造函数**被调用**，**跑在成员上** |
| `aClassWithItsOwnConstructorDoesNotGetASecondOne` | 有自己构造函数的类**不会被合成第二个** |

`R241BaseConstructorTest.aMemberInitialiserOfClassTypeIsNotABaseConstructorCall`
也改了：它原来断言「构造函数里没有任何带接收者的调用」，
而本轮之后**成员的构造函数调用是有接收者的**（成员自己的地址）。
断言改成「**没有**调用跑在 `this` **自己**身上」——
这才是它本来要说的意思。

---

## 5. 回归

| 范围 | 结果 |
|---|---|
| `fathom-clang` | **104 项**，0 失败 |
| `fathom-dfa` | 见 §6 |
| 覆盖矩阵 | clang **181 OK / 6 PARSE-FAIL** —— 与 R240 基线一致 |
| gap 清单 | 重新生成后与签入版**逐字节一致**（SHA256 `04376D55484277BEEBB4EAB1814240CABB3C568B4DA236EFA4C8941BF2FB456B`） |
| 全量 `mvn -o test` | 见 §6 |

**IR 版本变了**：本轮改的是 **TAC 的形状**（多了一类函数）
⇒ `IR_VERSION` 从 `r241` 升到 `r242`。

---

## 6. 还没做到的

| 缺口 | 现状 | 打算 |
|---|---|---|
| **作用域结束时的析构** | 局部对象离开作用域时**不调用**析构函数 ⇒ 析构函数的方法体不可达 | 见 R243 |
| **`delete` 不调用析构函数** | `delete p` 只是释放内存 | 见 R243 |
| **委托构造调用** | libclang 18 **不暴露**它 ⇒ `D() : D(1) {}` 里的 `D(1)` 不会发生 | libclang 的限制 |
| **重载决议** | TAC 用**名字**认被调方 ⇒ `Base()` 和 `Base(int)` 都叫 `Base` | TAC 需要带上签名，或者按实参个数选 |
| **虚函数分派** | 虚方法按名字静态解析 | 需要 vtable |
| **CDT 后端** | `this`、继承、静态成员、接收者通道都还没有 | 逐项同步 |

---

## 7. 改了什么

| 文件 | 改了什么 |
|---|---|
| `fathom-clang/src/main/resources/io/github/maijunsec/fathom/clang/sidecar/clang_worker.py` | 新增 `_needs_default_constructor`、`_implicit_default_constructor`；记录当前语言 `_LANGUAGE`；类节点里补上合成的构造函数 |
| `fathom-clang/src/main/java/io/github/maijunsec/fathom/clang/translate/ClangTranslator.java` | 新增 `memberInitValue`：类类型成员的构造函数跑在成员上，且不存它的返回值 |
| `fathom-clang/src/test/java/io/github/maijunsec/fathom/clang/R242ImplicitConstructorTest.java` | 新增（4 项） |
| `fathom-clang/src/test/java/io/github/maijunsec/fathom/clang/R241BaseConstructorTest.java` | 断言改成「没有调用跑在 `this` 自己身上」 |
| `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/ir/TacProgram.java` | `IR_VERSION` → `r242` |
