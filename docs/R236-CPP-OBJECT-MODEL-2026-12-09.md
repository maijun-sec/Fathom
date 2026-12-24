# R236 — TAC 的 C++ 对象模型：把「假装有对象」变成「真的有对象」

> 本轮接着 R233 审计的清单往下做。R233 记下了 C++ 对象模型的几个缺口，本轮把它们逐条量出来、
> 逐条修掉，并且**如实说明哪些还没修**。
>
> 引用一律用「文件路径 + 符号名」，不用行号——代码会变，行号是一次性快照。

---

## 0. 结论摘要

| 问题 | 结论 |
|---|---|
| `this` 在 TAC 里是什么 | 此前是**字符串常量 `"this"`**；现在是**该类的一个对象**（值的类型就是类的类型） |
| `this->v` 读到的是什么 | 此前恒为**常量 0**，而且类里**每个成员读到的都是同一个 0**；现在是**对象上的一次真实成员访问**，带成员自己的序号 |
| 写 `this->v = x` 会发生什么 | 此前**这个写被整个丢掉了**（退化成 `assign_0 = rhs`）；现在**写进了对象**，TAC 里有对应的 `insertvalue` |
| 调用继承来的方法 `base_value()` 会发生什么 | 此前是**「读字段 0，然后调用这个常量」**——一次调用常量的假调用；现在是**按名字调用那个方法** |
| `new Derived()` 分配的是什么 | 此前按**基类**的布局分配（隐式转换把操作数的类型覆盖了）；现在按**Derived** 分配 |
| 静态成员函数 `C::get()` 被调用成什么 | 此前是一个**悬空局部变量** `get_0()`；现在是**按名字调用该方法** |
| `extractvalue` / `insertvalue` 的打印 | 多了一个**没有开括号的 `]`**；已去掉 |
| TAC 缓存的键 | 此前只有**源码文本**，改下降级逻辑后旧缓存照样被复用；现在**带上 IR 版本** |
| 接收者（receiver）传不传 | **仍然不传**。实参位置被 sink 家族的约定占着（见 §4.1），这一轮明确**不做** |
| 虚分派建不建模 | **仍然不建模**，但 TAC 里现在**会写明**这次调用是虚调用（见 §4.2） |
| CDT 后端同步了吗 | **没有**。本轮只改 Clang 后端（用户指定的前端），CDT 侧的差距见 §4.3 |

一句话：R235 把「静默丢失」变成「看得见的缺口」，R236 把**看得见的缺口**变成**修好的对象模型**——
但修的是「对象本身」，不是「对象与调用者之间的连接」，后者明确留到下一轮。

---

## 1. 起点：R233 已经记下、但没人动的四个缺口

`docs/R233-TAC-EXPRESSIVENESS-AUDIT.md` 里对 C++ 的记述是：

| | `this` | 虚函数 / 虚分派 | 单继承 |
|---|---|---|---|
| 覆盖度 | **no** | **no** | approximated |

`this` 那一行的原文：

> `ExpressionTranslator.translateLiteral` (`lk_this`) -> `TacConst("this")` — a plain string
> the receiver is not an object; `this->field` cannot be tied to the instance, so field taint
> through `this` is lost and the "same logical field" identity has to be reconstructed by name matching

本轮先把 Clang 后端上的对应症状量出来。

---

## 2. 逐个缺陷：证据、根因、修法

### 2.1 `this` 是字符串常量

**症状**（`fathom-clang/src/test/resources/io/github/maijunsec/fathom/clang/features2/cxx/cpp98_this.cpp`，修复前）：

```
function self() {
  entry:
    // function self entry (qualified=feat_cpp98_this::self, mangled=feat_cpp98_this::self())
    return "this"
```

**根因**：`fathom-clang/src/main/java/io/github/maijunsec/fathom/clang/translate/ClangTranslator.java` 的 `expressionInner` 里，
`case "This"` 直接返回了一个字符串常量：

```java
case "This":
    return new TacOperand.TacConst("this", TacType.UNKNOWN);
```

**修法**：`this` 现在是**该类的一个对象**：值的类型就是类的类型，由 `ClangTranslator.thisObject` 建出来，
在方法体第一次提到 `this` 时创建。修复后：

```
function self() {
  entry:
    // function self entry (qualified=feat_cpp98_this::self, mangled=feat_cpp98_this::self())
    this_0 = 0
    return this_0
```

### 2.2 成员读成常量 0，而且所有成员读到同一个值

**症状**（`cxx/cpp98_class.cpp`，修复前）：

```
function get() {
  entry:
    // field v of feat_cpp98_class: read through this (value not modelled, ordinal 0)
    field_0 = 0
    return field_0
```

**根因**：sidecar 把「方法里写下的成员名」一律报成**字段**（`refKind="field"`），
Java 侧读到这种引用时不知道它是谁的成员，于是给出一个常量 0。
**后果是**：类里**两个不同的成员读出来是同一个值**——`return a + b` 与 `return a - b` 在 TAC 里没有区别。

**修法**：

1. sidecar（`fathom-clang/src/main/resources/io/github/maijunsec/fathom/clang/sidecar/clang_worker.py`）新增 `_member_target`，
   按**这个引用真正指向哪个声明**来分类：字段、方法、静态数据成员、枚举常量，
   并带上 `owner`（声明它的类）与 `isVirtual`。隐式 `this` 的字段引用用 `refKind="thisField"`。
2. Java 侧 `ClangTranslator.readThisField` 把成员读成**对象上的一次 `extractvalue`**，序号是该成员自己的序号。

修复后：

```
function get() {
  entry:
    // function get entry (qualified=feat_cpp98_class::get, mangled=feat_cpp98_class::get())
    this_0 = 0
    // field v of feat_cpp98_class: read through this (ordinal 0)
    field_0 = extractvalue this_0, 0
    return field_0
```

`a` 与 `b` 现在是两个不同的序号，`sum()` 里的两个读不再是一个值。

### 2.3 写 `this->v = x` 被整个丢掉

**根因**：`ClangTranslator.assignment` 看到左值是个引用，就当成普通局部变量：

```java
if ("Ref".equals(lhsNode.kind())) {
    String name = lhsNode.str("name", "?");
    TacOperand.TacVar dst = ctx.freshVersion(name, type);
    emit(new TacInstruction.Assign(dst, rhs));
    return dst;
}
```

于是 `this->v = 5` 变成 `v_0 = 5`——**写到了一个谁也不看的临时变量上**，
成员本身从未被写过。

**修法**：左值是 `refKind="thisField"` 时走 `ClangTranslator.writeThisField`，
写进 `this` 对象（`insertvalue`），对象的新版本沿用 `this` 这个名字。

### 2.4 继承来的方法被当成字段，于是变成一次调用常量的假调用

**症状**（`cxx/cpp98_inheritance.cpp`，修复前）：

```
function derived_value() {
  entry:
    // field base_value of feat_cpp98_derived: read through this (value not modelled, ordinal 1000000)
    field_0 = 0
    call_0 = field_0()
    binop_0 = call_0 + 1
    return binop_0
```

**这是本轮最严重的一条**：`base_value()` 是**基类的方法**，不是派生类的字段。
sidecar 此前把「隐式 `this` 的成员引用」一律报成字段，于是这次调用变成
**「读一个常量，然后调用这个常量」**——一条指向常量的假调用边。

**根因**：`clang_worker.py` 的 `MEMBER_REF_EXPR` 分支里，只要成员引用**没有显式基对象**，
就一律当成字段：

```python
if base is None:
    # An implicit `this` field access (`value` written inside
    # a method) has no base: it is a field of the enclosing
    # class, not a member expression.
    return node("Ref", cursor, name=cursor.spelling,
                refKind="field", type=encode_type(cursor.type))
```

**修法**：看 `cursor.referenced` 到底是什么声明。修复后：

```
function derived_value() {
  entry:
    // function derived_value entry (qualified=feat_cpp98_derived::derived_value, mangled=feat_cpp98_derived::derived_value())
    // method base_value of feat_cpp98_base: called on the object of the enclosing class
    call_0 = "base_value"()
    binop_0 = call_0 + 1
    return binop_0
```

假调用边没有了，方法自己的函数体进入了被分析的范围。

### 2.5 `new Derived()` 按基类分配

**症状**（`cxx/cpp98_virtual_pure.cpp`，修复前）：

```
    call_0 = "feat_cpp98_derived"()
    new_0 = new struct feat_cpp98_base{}(call_0)
```

源码写的是 `new feat_cpp98_derived()`，分配的却是基类。

**根因**：sidecar 在处理**隐式转换**时，把**操作数自己的类型覆盖成转换后的类型**：

```python
if isinstance(sub, dict):
    sub["type"] = encode_type(cursor.type)
return sub
```

`new Derived()` 的类型是 `Derived *`，赋给 `Base *` 时有一次派生到基类的**指针转换**，
转换把 `New` 节点的类型改成了 `Base *`，于是分配按基类布局进行。

**修法**：转换改变的是操作数**被使用时的**类型，不是操作数**自己的**类型。
sidecar 现在把操作数自己的类型留在 `srcType` 里，`ClangTranslator` 的 `case "New"` 用它来定分配的类型。
修复后：

```
    call_0 = "feat_cpp98_derived"()
    new_0 = new struct feat_cpp98_derived{}(call_0)
```

### 2.6 静态成员函数被调用成一个悬空局部变量

**症状**（`cxx/cpp98_static_member.cpp`，修复前）：

```
function feat_cpp98_static_member_use() {
  entry:
    total_0 = 3
    nop
    call_0 = get_0()
    return call_0
```

`get_0` 是一个**谁也没定义过的局部变量**——它被当成函数指针调用了。

**根因**：静态成员函数在 libclang 里是一个 `CXX_METHOD`，但通过 `DeclRefExpr` 引用，
sidecar 把它报成了 `refKind="func"`，Java 侧对这种引用走的是「取当前版本」的路径，
于是造出一个同名局部。

**修法**：sidecar 把这种引用报成 `refKind="staticMethod"`（带上 `owner`），
Java 侧 `ClangTranslator.reference` 把它变成**方法名常量**。修复后：

```
    total_0 = 3
    nop
    // method get of feat_cpp98_static_member: a static member function
    call_0 = "get"()
    return call_0
```

静态数据成员 `total` 的读写本来就是以全局变量的身份做的（`total_0` 与 `@total` 同一个变量），
这一轮只是把这件事**写进 TAC 的注释里**，不再让它看起来像一个普通局部变量。

---

## 3. 顺带修掉的两件事

### 3.1 `extractvalue` / `insertvalue` 多打印一个 `]`

`fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/ir/TacInstruction.java` 的 `ExtractValue.toString`
与 `InsertValue.toString` 都在末尾 `append(']')`，可前面并没有开括号。
打印出来是这样：

```
    field_assign_v_0 = insertvalue c_0, 1, 0]
    field_0 = extractvalue call_1, 0]
```

这个 `]` 会让 TAC 文本**没法直接读**，也让按文本比对两个后端的门禁读到噪声。已去掉。

### 3.2 TAC 缓存的键没有 IR 版本

`fathom-main/src/main/java/io/github/maijunsec/fathom/scan/ScanRunner.java` 的两个 `cacheKey()` 此前是：

```java
// Pre-R608 key: the hash of the source text alone. Keeping
// it unchanged means the existing cache stays valid.
return TacCache.keyOf(result.translationUnit.getRawSignature());
```

也就是说：**改下降级逻辑之后，同一份源码的旧 TAC 照样会被缓存命中并复用**。
一次扫描会把两个 IR 版本混在一起，而且没有任何提示。

现在键里带上 `TacProgram.IR_VERSION`：

```java
return TacCache.keyOf(TacProgram.IR_VERSION + "\ncdt\n"
        + result.translationUnit.getRawSignature());
```

**代价**：IR 版本一变，磁盘上的旧缓存全部作废（一次性重建）。
这是对的取舍——宁可多编译一次，也不要拿旧的 IR 冒充新的。

---

## 4. 这一轮明确**没有**做的事

### 4.1 接收者没有作为实参传下去

成员调用的 TAC 形状是：

```
call_1 = "get"()
```

**没有**把接收者放在实参里。这是**故意保留**的：下游的 sink 家族按**实参位置**认参数
（例如 `open` 的路径在第 0 位、`read` 的缓冲区在第 1 位），而成员调用与同名自由函数的实参布局并不一致
（`fstream::open(path)` 的路径在第 0 位，`istream::read(buf, n)` 的缓冲区在第 0 位）。
把接收者塞进第 0 位会让其中一半的约定错位。

要真正贯通接收者，需要给 `TacInstruction.Call` 加一条**独立的接收者通道**（而不是占用实参位），
并让 `TacFunction` 记录接收者参数——这是下一轮的事。

### 4.2 虚分派没有建模

`p->value()` 里的 `value()` 是虚函数，真实的调用目标取决于对象的**动态类型**。
TAC 现在按**静态类型**写方法名，**覆盖实现不在调用边里**。

本轮做的是让这件事**在 TAC 里可见**：

```
    // virtual call value of feat_cpp98_base: dispatched on the dynamic type, which the TAC does not resolve
    call_1 = "value"()
```

覆盖实现要进入分析范围，需要一张虚表或者一个「动态类型 → 实现」的边集。

### 4.3 CDT 后端没有同步

本轮只改 Clang 后端——那是用户指定的前端（python3 + libclang）。
CDT 后端仍有同样的四个症状：`ExpressionTranslator.translateLiteral` 的 `lk_this` 分支
仍然返回 `TacConst("this")`，隐式 `this` 的成员仍然读成常量。

**这意味着两后端在 C++ 类上会分叉。** 跨后端一致性门禁（`ClangBackendParityTest`）
目前只比对一份 C 语料（`parity.c`），所以这一轮没有触发失败；
但 C++ 上的分叉是真实的，下一轮要么把 CDT 侧补齐，要么在门禁里明确「C++ 类构造不在比对范围内」。

---

## 5. 测试与回归

新增 `fathom-clang/src/test/java/io/github/maijunsec/fathom/clang/R236ObjectModelTest.java`（7 项）：

| 测试 | 钉住什么 |
|---|---|
| `thisIsAnObjectAndNotAString` | `this` 不再是字符串常量；成员读是 `extractvalue` |
| `theMembersOfTheObjectAreNotAllTheSameValue` | 类里两个成员拿到**不同**的序号 |
| `aWriteToAMemberOfThisIsRecorded` | 写成员产生 `insertvalue`（写不再丢） |
| `aCallOfAnInheritedMethodCallsTheMethod` | 继承来的方法**按名字**被调用，不是调用常量 |
| `aNewExpressionAllocatesTheTypeItNames` | `new D()` 按 **D** 分配 |
| `aStaticMemberFunctionIsCalledByName` | 静态成员函数按名字被调用，不是悬空局部 |
| `theAggregateInstructionsPrintWithoutAStrayBracket` | `extractvalue` / `insertvalue` 的打印没有多余的 `]` |

覆盖矩阵（`R618FeatureMatrix`）：clang 181 ok / 0 empty / 0 missing / 6 parsefail，
cdt 142 ok / 0 empty / 45 parsefail / 2 weak。**gap 清单无变化**（51 行）——
本轮改的是语义，不是「某个构造有没有落到 TAC」，所以覆盖分类不变。

---

## 6. 下一轮的清单

1. **接收者通道**：`TacInstruction.Call` 加一条独立于实参的接收者，`TacFunction` 记录接收者参数，
   `DataFlowEngine` 把调用点的接收者绑到被调方的接收者参数上。
2. **虚分派**：把「动态类型 → 覆盖实现」建成边，让覆盖实现进入分析范围。
3. **CDT 后端同步** `this` / 继承方法 / 静态成员这三件事，消除两后端在 C++ 类上的分叉。
4. **继承的字段布局**：基类的字段在派生类对象里的位置（目前基类字段在派生类里落到合成序号）。
