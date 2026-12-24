# R237 — 把接收者（receiver）接上：方法看到的是调用者传进来的那个对象

> R236 把 `this` 变成了一个**真的对象**，但那个对象是方法自己造的，不是调用者手上的那个。
> 本轮把这条线接上：接收者走**自己的通道**，方法的 `this` 就是调用者传进来的对象。
>
> 引用一律用「文件路径 + 符号名」，不用行号——代码会变，行号是一次性快照。

---

## 0. 结论摘要

| 问题 | 结论 |
|---|---|
| 成员调用的接收者现在在哪 | 在 `TacInstruction.Call` 的 **`receiver`** 通道里，**不是**实参之一 |
| 实参位置动了吗 | **没动**。`c.get(7)` 仍然只有一个实参 `7`，sink 家族按位置认参数的约定不变 |
| 方法的 `this` 是什么 | 是方法的**接收者参数**（`TacFunction.receiverParameter`），不是方法自己造的对象 |
| 继承来的方法调用传什么 | 传**外层方法自己的接收者**——`base_value()` 在派生类里调用时，`this` 就是派生类方法手上的那个对象 |
| 接收者参数算不算「声明的参数」 | **不算**。它是独立通道，所以按位置绑定的实参不会错位 |
| 没初始化检查会不会误报 | **不会**。接收者参数被明确当作「由调用者初始化」，与普通参数同等待遇 |
| 跨函数的数据流会不会把接收者传下去 | **会**。`DataFlowEngine` 把调用点的接收者绑到被调方的接收者参数上 |
| 构造函数有没有接收者 | **没有**。构造函数的 `this` 是 `new` 分配出来的那个对象，而分配不是调用点，给它一个没人传的接收者参数是假信息（见 §4.3） |
| CDT 后端同步了吗 | **没有**。本轮仍然只改 Clang 后端（见 §4） |

---

## 1. 起点：R236 留下的那条断线

R236 之后，一个方法的 TAC 长这样（`cxx/cpp98_class.cpp`）：

```
function get() {
  entry:
    // field v of feat_cpp98_class: read through this (ordinal 0; the contents of the object are not modelled)
    field_0 = extractvalue this_0, 0
    return field_0
```

`this_0` 是**方法自己造的一个零对象**。调用方手上那个 `c` 与它**没有任何关系**——
方法读到的 `v` 永远不是调用方写进去的那个值。

调用点那边，接收者被**算出来又扔掉**：

```
    c_1 = field_assign_v_0
    call_1 = "get"()
```

`c_1` 被算出来，但 `call_1` 不知道它是谁。

---

## 2. 为什么接收者不能当实参

最省事的做法是把接收者塞进实参列表的第 0 位。**本轮明确不做这件事**，理由是实参位置被下游约定占着：

- sink 家族按**实参位置**认参数：`open` 的路径在第 0 位、`read` 的缓冲区在第 1 位；
- 而**成员调用与同名自由函数的实参布局并不一致**：
  `fstream::open(path)` 的路径在第 0 位，`istream::read(buf, n)` 的缓冲区也在第 0 位，
  但 C 的 `open(path, flags, mode)` 路径在第 0 位、C 的 `read(fd, buf, count)` 缓冲区在第 1 位。

把接收者放进第 0 位，会让其中一半的约定错位——而且错位得很隐蔽（路径检查器突然读到了流对象）。

⇒ **接收者需要一条自己的通道。**

---

## 3. 这一轮做了什么

### 3.1 IR：一条独立的接收者通道

`fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/ir/TacInstruction.java` 的 `Call` 多了一个组件：

```java
record Call(TacOperand target, TacOperand function, List<TacOperand> arguments,
            TacOperand receiver) implements TacInstruction {
```

`receiver` 为 `null` 就是普通调用。**三参数的构造器保留**，所以其余上百处 `new TacInstruction.Call(...)`
一行都不用改。

打印形态：普通调用照旧；带接收者的调用多一个后缀：

```
    call_1 = "get"() [this=c_1]
```

### 3.2 IR：接收者参数

`fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/ir/TacFunction.java` 多了一个字段：

```java
private TacOperand.TacVar receiverParameter;
```

**它不在 `parameters()` 里**——实参是按位置绑到 `parameters()` 上的，接收者要是占了其中一个位置，
绑定就整体错位了。它是独立的一个字段。

### 3.3 Clang 后端

`fathom-clang/src/main/java/io/github/maijunsec/fathom/clang/translate/ClangTranslator.java`：

- `function` 给方法建一个接收者参数（名字 `this`，类型是该类的类型），挂到函数上；
- 接收者参数在 `ctx.enterFunction(f)` **之后**建：它得是函数入口就有的定义，
  而不是「方法体第一次提到 `this` 时才造出来」；
- `hasReceiver` 判断这个函数有没有接收者：实例方法有，自由函数没有，
  **静态成员函数也没有**（它是在类上调用的，不是对象上调用的）；
- `thisObject` 在有接收者时**直接返回它**，不再造一个新对象；
- `call` 的成员调用分支把接收者算出来放进通道：`receiverOf` 处理 `obj.m()`（对象本身）
  与 `p->m()`（指针指向的对象）；
- 隐式 `this` 的方法调用（继承来的方法）传的接收者是**外层方法自己的接收者**。

### 3.4 接收者参数怎么登记：它是入口就有的参数

接收者是**函数的参数**——调用者传进来的那个对象——所以它得像普通参数一样，
在函数入口就有了定义。`TacBuilderContext.enterFunction` 给普通参数做的正是这件事：
把名字登记进版本表（版本 0），把变量登记进块定义表。

但接收者**不在 `parameters()` 里**（实参按位置绑到 `parameters()` 上，
接收者占了位置就整体错位），所以 `enterFunction` 那趟循环碰不到它。
因此 `TacBuilderContext` 多了一个入口，做的就是 `enterFunction` 对普通参数做的那两件事：

```java
public void declareReceiverParameter(TacOperand.TacVar v) {
    if (v == null) return;
    versions.put(v.name(), 0);
    currentDefs.put(v.name(), v);
}
```

这样接收者拿到版本 0（与普通参数同等待遇），方法里第一次写成员时
`writeThisField` 再 `freshVersion("this", ...)` 拿到版本 1——两不重名。

另一处顺序问题：`thisObject` 原来先查接收者、后查「本方法重建出来的对象」。
写成员之后重建出来的对象才是最新的，所以顺序要反过来——**重建出来的对象优先**。

### 3.5 未初始化检查：接收者由调用者初始化

`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/UninitializedReadChecker.java` 的 `buildIndex`
把接收者参数列为**初始化证据**：

```java
TacOperand.TacVar receiver = fn.receiverParameter();
if (receiver != null) {
    baseCases.add(receiver.name());
}
```

道理和普通参数一样：接收者是**调用者**初始化的。不这样处理的话，
方法里每一次读成员都会被报成「读了未初始化的对象」。

### 3.6 跨函数数据流：接收者传下去

`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/dataflow/DataFlowEngine.java`：
调用点的接收者绑定到被调方的接收者参数上。这条绑定**独立于实参绑定**，
所以实参的位置约定一点没动。

### 3.7 缓存版本跟着升

R236 之后 `TacProgram.IR_VERSION` 是缓存键的一部分。本轮改变了 `Call` 的含义
（它现在可能带一个接收者），所以版本号从 `r236` 升到 `r237`——
否则磁盘上的旧 TAC 会被缓存命中并复用，一次扫描里就会混进两个 IR 版本。

### 3.8 覆盖矩阵没有变化

R237 改的是**表达力**，不是**覆盖面**：能下降的构造还是那些，能下降的构造还是降到同一个档位。
实测矩阵（`R618FeatureMatrix`，187 行）：

| 后端 | 状态分布 |
|---|---|
| clang | OK 181 / PARSE-FAIL 6 |
| cdt | OK 142 / DEGRADED 2 / PARSE-FAIL 43 |

`gaps.tsv` 由矩阵重生成（`fathom-clang/scripts/gen_gaps.py`），**51 行，与签入版逐字节一致**
—— 也就是说本轮没有让任何构造掉出覆盖，也没有把任何缺口变成新的缺口。

---

## 4. 这一轮明确**没有**做的事

### 4.1 写不回去

接收者接上之后，方法里**读**成员看到的是调用者的对象；但方法里**写**成员
（`this->v = 5`）产生的是被调方的一个新值，**不会回到调用方的对象上**。
C++ 里 `this` 是引用语义，这里还是值语义。

要修它需要「按引用传对象」，也就是接收者得是一个**可写的槽位**而不是一个 SSA 值。
这是对象模型里剩下的最大一块。

### 4.2 虚分派仍未建模

虚调用仍然按静态类型写方法名，覆盖实现仍然不在调用边里。R236 已经在 TAC 里**标注**了这一点
（`virtual call ...: dispatched on the dynamic type, which the TAC does not resolve`），
本轮没有改变这一点。

### 4.3 构造函数没有接收者

构造函数的 `this` 是 `new` 表达式分配出来的那个对象。而分配（`TacInstruction.Alloc`）
**不是一个调用点**——它不是 `Call`，没有地方能把接收者传进去。

给构造函数一个接收者参数，等于声明「有个对象会传进来」，而没有任何地方传。
所以构造函数**不建接收者参数**，它的 `this` 仍然是 R236 那个「内容未被建模」的对象。

要把构造函数的 `this` 也接上，得先把 `new X(...)` 变成一次真正的构造调用
（分配 + 调用构造函数，接收者是分配出来的对象），那是下一轮的事。

### 4.4 CDT 后端仍未同步

本轮仍然只改 Clang 后端。CDT 后端的 `this` 还是字符串常量
（`ExpressionTranslator.translateLiteral` 的 `lk_this` 分支），
成员调用也仍然不带接收者。

**两后端在 C++ 类上仍然分叉。** 跨后端一致性门禁（`ClangBackendParityTest`）
目前只比对一份 C 语料（`parity.c`），所以不会失败——但分叉是真的。

---

## 5. 接收者接上之后，TAC 长什么样

```cpp
class C { public: int v; int get(int x) { return v + x; } };
int use() { C c; c.v = 1; return c.get(7); }
```

```
function get(x_0) {
  entry:
    // field v of C: read through this (ordinal 0; the contents of the object are not modelled)
    field_0 = extractvalue this_0, 0
    binop_0 = field_0 + x_0
    return binop_0
```

```
function use() {
  entry:
    call_0 = "C"()
    c_0 = call_0
    field_assign_v_0 = insertvalue c_0, 1, 0
    c_1 = field_assign_v_0
    call_1 = "get"(7) [this=c_1]
    return call_1
```

三点值得看：

- `get` 的 `this_0` **不是方法自己造的**了，它是接收者参数，由调用点绑定；
- `call_1` 的接收者是 `c_1`——**调用者写完 `c.v = 1` 之后的那个对象**，
  所以方法里 `extractvalue this_0, 0` 读到的就是调用者写进去的值；
- `call_1` 的实参仍然只有 `7` 一个，实参位置没动。

---

## 6. 测试

新增 `fathom-clang/src/test/java/io/github/maijunsec/fathom/clang/R237ReceiverTest.java`（5 项）：

| 测试 | 钉住什么 |
|---|---|
| `aMemberCallCarriesTheReceiver` | 成员调用带接收者 |
| `theReceiverIsNotOneOfTheArguments` | **实参个数不变**——sink 家族的约定不位移 |
| `aMethodHasAReceiverParameter` | 方法有接收者参数，且**不占用声明参数的位置** |
| `anInheritedMethodCallPassesTheEnclosingObject` | 继承来的方法调用传的是外层对象 |
| `anOrdinaryCallCarriesNoReceiver` | 普通调用不带接收者 |

新增 `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/analyze/dataflow/R237ReceiverBindingTest.java`（2 项）：

| 测试 | 钉住什么 |
|---|---|
| `theReceiverOfTheCallIsTheThisOfTheCallee` | 调用点接收者的 fact 落到被调方的接收者参数上 |
| `aCallWithoutAReceiverLeavesTheCalleeUntouched` | 没有接收者的调用不往被调方绑任何东西 |

这两个测试用的是一个只有「干净 / 脏」两值的 fact 域，而不是污点域——
它们要说的只有一件事：**调用点的接收者的 fact，就是被调方看到的 `this` 的 fact**。

---

## 7. 下一轮的清单

1. **写回去**：让接收者可写（按引用传对象），方法里写成员能回到调用方。
2. **虚分派**：把「动态类型 → 覆盖实现」建成边，让覆盖实现进入分析范围。
3. **`new` 变成真正的构造调用**：分配出来的对象作为接收者传给构造函数，
   构造函数的 `this` 才算接上（见 §4.3）。
4. **CDT 后端同步** `this` / 继承方法 / 静态成员 / 接收者，消除两后端在 C++ 类上的分叉。
5. **继承的字段布局**：基类的字段在派生类对象里的位置。
