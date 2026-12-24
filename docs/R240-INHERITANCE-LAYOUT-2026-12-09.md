# R240 — 继承的字段布局：基类的成员要排在派生类自己的成员前面

> R238 把 C++ 对象放进了内存：一个成员是对象里的一个**偏移**。
> 对派生类来说，那个偏移**是错的**。
>
> sidecar 只报了一个类**自己**的成员，没报它继承的基类。
> 于是继承来的成员在派生类的成员表里**找不到**，落到偏移 0——
> 和派生类自己的第一个成员**同一个位置**。
>
> 写基类的成员和写自己的成员，落到了同一个地方。
>
> 引用一律用「文件路径 + 符号名」，不用行号——代码会变，行号是一次性快照。

---

## 0. 结论摘要

| 问题 | 结论 |
|---|---|
| 继承来的成员在派生类里落在哪 | **落在它自己的偏移上**（基类成员排前面） |
| 之前的偏移为什么错 | sidecar 不报基类 ⇒ 成员表里找不到 ⇒ `fieldAddress` 回落到偏移 0 ⇒ **和自己的第一个成员重叠** |
| sidecar 怎么改 | 布局表（`records`）的每一项多一个 `bases` 字段 |
| Java 侧怎么改 | `ClangTypeMapper` 按「基类优先、自己最后」**扁平化**成员表 |
| 菱形继承怎么办 | 共享的基类**只排一次**（`layoutChain` 的 `seen` 集合） |
| IR 版本变了吗 | **变了**。TAC 的形状变了（成员的偏移变了）⇒ `IR_VERSION` → `r240` |

---

## 1. 起点：R238 之后的重叠

R238 让成员读写走内存：

```
gep_0 = gep obj_0, <ordinal>
*(gep_0) = value
```

`<ordinal>` 是成员在**聚合类型**里的序号，由 `ClangTypeMapper.fieldOrdinalOf` 给出。

C 那边没问题：C 的 `struct` 就是全部成员。

C++ 这边有问题。派生类 `Derived : public Base` 有两个成员：

- `Base::b`——继承来的
- `Derived::d`——自己的

R238 之后的 sidecar 布局表：

```json
{"name": "Derived", "kind": "class", "fields": [{"name": "d", ...}], "size": 8}
```

**`b` 不在里面。** 它是 `Base` 的成员。

⇒ `fieldOrdinalOf(Derived, "b")` 返回 -1
⇒ `ClangTranslator.fieldAddress` 走「位置未知，用偏移 0」那条路
⇒ `gep obj_0, 0`

而 `d` 是 `Derived` 的**第一个**成员 ⇒ 也是 `gep obj_0, 0`。

```c++
class Base { public: int b; };
class Derived : public Base { public: int d; };

void f() {
    Derived x;
    x.b = 1;      // → gep x, 0
    x.d = 2;      // → gep x, 0     ← 同一个地方
    int y = x.b;  // → 读到的是 2
}
```

**两个不同的成员共用一个存储格。**

---

## 2. 这一轮做了什么

### 2.1 sidecar 报基类

`clang_worker.py` 新增 `_record_bases(cursor)`：遍历类声明的子节点，
挑出 `CXX_BASE_SPECIFIER`，取**基类声明自己的拼写**。

> **为什么取「声明的拼写」而不是「类型的拼写」**
> 模板基类 `Base<int>` 的类型拼写是 `Base<int>`，
> 而布局表里的键是 `Base`——取声明的拼写才对得上。
> 这一条在 `clang_worker.py` 的 `_record_bases` 注释里写明了。

布局表的每一项多一个 `bases`：

```json
{"name": "Base",    "kind": "class", "fields": [{"name": "b", ...}], "size": 4, "bases": []}
{"name": "Derived", "kind": "class", "fields": [{"name": "d", ...}], "size": 8, "bases": ["Base"]}
```

### 2.2 Java 侧把成员表扁平化

`ClangTypeMapper` 的 `Layout` 多一个 `bases` 字段，
`harvest` 读 sidecar 的 `bases`。

新增 `layoutChain(Layout, Set<String>)`：**基类优先、自己在最后**，
递归展开每个基类自己的基类。

```java
private List<Layout> layoutChain(Layout l, Set<String> seen) {
    List<Layout> out = new ArrayList<>();
    if (l == null || !seen.add(l.name())) {
        return out;
    }
    for (String base : l.bases()) {
        out.addAll(layoutChain(layouts.get(base), seen));
    }
    out.add(l);
    return out;
}
```

`seen` 挡两件事：
- **环**——一个把自己列成基类的类不会无限递归；
- **菱形**——同一个基类从两条路到达，只排**一次**。

`recordTypeOf`（给 `TacType.Struct` 用的）和 `record(AstType, depth)`
都用扁平化后的成员表。

---

## 3. 端到端的样子（实测）

```c++
class Base { public: int b; };
class Derived : public Base { public: int d; };
int use() { Derived x; x.b = 1; x.d = 2; return x.b + x.d; }
```

```
x_0 = alloca struct Derived{int b, int d}, x
// field b: ordinal 0
gep_0 = gep x_0, 0
*(gep_0) = 1
// field d: ordinal 1
gep_1 = gep x_0, 1
*(gep_1) = 2
```

**继承来的成员在自己的偏移上，自己的成员跟在后面。**

多继承（`D : A, B`）：

```
x_0 = alloca struct D{int a, int b, int d}, x
gep_0 = gep x_0, 0     // a
gep_1 = gep x_0, 1     // b
gep_2 = gep x_0, 2     // d
```

菱形（`E : C, B`，其中 `C : A`）：

```
y_0 = alloca struct E{int a, int c, int b, int e}, y
```

共享的 `A` **只排一次**，`a`=0、`c`=1、`b`=2、`e`=3——
四个成员四个不同的偏移。

---

## 4. 测试

`fathom-clang/src/test/java/io/github/maijunsec/fathom/clang/R240InheritanceLayoutTest.java`（6 项）：

| 测试 | 钉住的事 |
|---|---|
| `anInheritedMemberIsAtTheBaseOffsetAndTheOwnMemberFollows` | 继承的成员和自己的成员**不是同一个偏移** |
| `theTypeOfADerivedObjectListsTheBaseMembersFirst` | 派生对象的类型里，基类成员排在自己的前面 |
| `aMethodOfTheDerivedClassReadsTheBaseMemberAtTheBaseOffset` | 派生类的方法读基类成员，偏移是基类的那个 |
| `aMethodOfTheBaseClassReadsItsMemberAtTheBaseOffset` | 基类的方法读自己的成员，在偏移 0 |
| `aClassWithTwoBasesGivesEachBaseItsOwnMembers` | 两个基类各自拿到自己的成员和偏移 |
| `aDiamondHasTheSharedBaseOnlyOnce` | 菱形里共享的基类**只排一次**，顺序也对 |

---

## 5. 回归

| 范围 | 结果 |
|---|---|
| `fathom-clang` | **94 项**（90 + R240 的 6），0 失败 |
| `fathom-dfa` | **1227 项**，0 失败（5 跳过） |
| Juliet CWE190 | TP 4269 / FP 2294 / FN 1527 / TN 3502 —— 与 R238 基线**逐项一致** |
| Juliet CWE191 | TP 4086 / FP 1490 / FN 240 / TN 2836 —— 与 R238 基线**逐项一致** |
| 覆盖矩阵 | clang **181 OK / 6 PARSE-FAIL** —— 与 R238 基线一致 |
| gap 清单 | 重新生成后与签入版**逐字节一致**（SHA256 `04376D55484277BEEBB4EAB1814240CABB3C568B4DA236EFA4C8941BF2FB456B`） |

**为什么 Juliet 的数字没动**（这是该验的，不是该怕的）：

Juliet 全套走 **CDT 后端**，CDT 没有 C++ 对象模型，也没有继承的布局
⇒ 本轮改的代码根本不在那条路径上。

C 那边也没动：C 的 `struct` 没有基类，`layoutChain` 对它只返回它自己
⇒ 成员表逐项相同。

**IR 版本变了**：本轮改的是 **TAC 的形状**（成员的偏移变了）
⇒ `IR_VERSION` 从 `r238` 升到 `r240`。
（TAC 的缓存键带 `IR_VERSION`，形状变了就该失效缓存。）

---

## 6. 还没做到的

| 缺口 | 现状 | 打算 |
|---|---|---|
| **多继承的真实偏移** | 扁平化把两个基类的成员**接着排**，而真实 ABI 给每个基类子对象**各自的偏移**（还可能有填充） | 要准，得让 sidecar 报**字节偏移**（clang 的 `FieldDecl.getOffset()`）而不是靠成员序号推 |
| **虚基类** | 虚继承的基类**不在偏移 0**，`layoutChain` 现在把它排在最前面 | 虚基类要单独建模 |
| **虚函数表（vptr）** | 有虚函数的对象，真实布局的第一个槽是 vptr，基类子对象在它**后面** | 要 vtable 模型 |
| **基类构造函数没被调用** | 派生类的构造函数**不会调用基类的构造函数**——基类子对象根本没被构造出来 | 见 R241 |
| **CDT 后端** | `this`、继承、静态成员、接收者通道都还没有 | 逐项同步 |

---

## 7. 改了什么

| 文件 | 改了什么 |
|---|---|
| `fathom-clang/src/main/resources/io/github/maijunsec/fathom/clang/sidecar/clang_worker.py` | 新增 `_record_bases`；布局表的每一项多一个 `bases` |
| `fathom-clang/src/main/java/io/github/maijunsec/fathom/clang/translate/ClangTypeMapper.java` | `Layout` 多 `bases` 字段；新增 `layoutChain`；`recordTypeOf` 与 `record` 都用扁平化成员表 |
| `fathom-clang/src/test/java/io/github/maijunsec/fathom/clang/R240InheritanceLayoutTest.java` | 新增（6 项） |
| `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/ir/TacProgram.java` | `IR_VERSION` → `r240` |
