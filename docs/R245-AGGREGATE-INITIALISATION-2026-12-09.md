# R245 — 初始化的值、调用省略的实参：写对

> R240–R244 补的是 C++ 的**对象模型**：字段布局、基类构造、隐式默认构造、析构。
> 这一轮补的是**值**：一个对象被初始化时，它的成员拿到的是不是源码写的那个值；
> 一个调用省略了实参时，被调方拿到的是不是声明里写的默认值。
>
> 引用一律用「文件路径 + 符号名」，不用行号——代码会变，行号是一次性快照。

---

## 0. 结论摘要

| 问题 | 结论 |
|---|---|
| 聚合初始化（`P p = {4, 5}`）把成员写对了吗 | **没有**（本轮补上的）：整个对象只写进了一个值 |
| 具体写成了什么 | **列表的最后一个元素**，写进对象的**第 0 个成员** |
| 指定初始化（`{.y = 7}`）呢 | 也一样——**指定的那个成员没拿到值**，值跑到了别的成员上 |
| 数组的聚合（`P a[2] = {{1,2},{3,4}}`）呢 | 每个元素被写成 **0**——元素**整个丢了** |
| 调用省略的实参（`g(1)`，`b` 有默认值 3）呢 | 传的是 **0**，不是 **3** |
| 根因（一半在前端，一半在后端） | 前端：`InitList` 节点**不带类型** ⇒ 后端分不出「聚合」和「标量列表」 |
| IR 版本变了吗 | **变了**。TAC 的形状变了 ⇒ `IR_VERSION` → `r245` |

---

## 1. 起点：覆盖度是「到了 TAC」，不是「到了并且对」

R233–R244 建起来的覆盖矩阵（`fathom-clang/scripts/gen_feature_corpus.py` + `gen_gaps.py`）
量的是**构造有没有到达 TAC**。它没有量**到达的值对不对**。

本轮就是去量后者。挑了一批最常见的「值的来源」，逐个实测 TAC 的产出，
结果：**聚合初始化的成员值全丢**，**默认实参变成 0**。

### 1.1 实测：聚合初始化

```c++
struct P { int x; int y; };
int f() { P p = {4, 5}; return p.x + p.y; }
```

R245 之前的 TAC（C++）：

```
p_0 = alloca struct P{int x, int y}, p
init_list_0_0 = 4
init_list_1_0 = 5
init_list_0 = init_list_1_0        // ← 只剩最后一个元素
*(p_0) = init_list_0               // ← 整个对象只写了一个值
```

`p.x` 和 `p.y` 读的都是 `gep(p, 0)`，也就是**同一个位置**——
`p.x` 拿到了 5，`p.y` 也是 5，而 `p.y` 本该是 5、`p.x` 本该是 4。
更糟的是：这两个值**写在对象的第 0 字节**，成员 `y`（第 1 个）**从来没被写过**。

C 模式下（值语义）走的是另一条路，`insertvalue` 是对的：

```
init_x_0 = insertvalue p_0, 4, 0
init_y_0 = insertvalue init_x_0, 5, 1
```

**同一个初始化，两种语言两种结果**——差在「后端怎么认出这是一个聚合」。

### 1.2 实测：默认实参

```c++
int withDefault(int a, int b = 3);
int callDefault() { return withDefault(1); }
```

R245 之前的 TAC：

```
// compiler-inserted value lowered to an opaque constant
call_0 = withDefault_0(1, 0)      // ← 0，不是 3
```

被调方拿到 0，于是 `a + b` 算出来是 1 而不是 4。

---

## 2. 这一轮做了什么

### 2.1 前端：`InitList` 带上类型

`clang_worker.py` 的 `INIT_LIST_EXPR` 分支原来只报元素，不报类型：

```python
inits = [translate_expr(ch, toks) for ch in cursor.get_children()]
return node("InitList", cursor, inits=inits)
```

类型是空的 ⇒ 后端 `types.toTac(e.type())` 拿到 `UNKNOWN` ⇒
`ClangTypeMapper.aggregateOf(UNKNOWN)` 是 `null` ⇒
后端以为这是一个**非聚合**的列表，于是走「求值每个元素、只留最后一个」的分支。

补上类型之后，后端认得出这是一个聚合，走「逐个成员写进去」的分支。

### 2.2 后端：把聚合初始化写进对象

`ClangTranslator` 新增 `initialiseObject`：对象住在内存里（R238），
所以初始化就是**往对象里写**——每个成员写一次，写在**自己的位置**。

- 普通元素 ⇒ 按位置找成员，`fieldAddress` 算出地址，`store` 写进去；
- 指定初始化（`{.y = 7}`）⇒ 按**名字**找成员（不是按位置）；
- 成员本身是聚合 ⇒ 递归，同样逐个成员写；
- 成员是类类型且值是构造调用 ⇒ 构造器**跑在成员自己的地址上**（同 R242）。

C++ 的对象路径（`localDeclaration`）改为：初始化是 `InitList` 就走 `initialiseObject`，
不再「整个对象存一个值」。

### 2.3 后端：数组里的聚合元素

C 的值语义路径里，数组元素本身是聚合时，原来直接存 **0**：

```java
if ("InitList".equals(in.kind())) {
    value = new TacOperand.TacConst(0L, TacType.UNKNOWN);   // ← 元素整个丢了
}
```

现在按元素类型把聚合**逐成员构造出来**，再存进数组。

### 2.4 前端：把省略的实参补回来

编译器会为源码省略的实参插入一个值，而 libclang 把这个插入值报成
**没有源范围、没有子节点**的 `UNEXPOSED_EXPR`——**它在调用点的 AST 里没有值**。

但**声明里有**：参数的 `ParmDecl` 带着默认实参表达式。

`clang_worker.py` 新增 `_fill_default_arguments`：
找到被调函数的声明 → 取出尾部那些「编译器插入的」实参位置 →
把对应参数的默认实参表达式**翻译出来**填进去。

两个前提：

1. **默认实参不能依赖别的参数**（`void f(int a, int b = a)`）。
   那种默认值活在**被调方的栈帧**里，搬到调用点没有意义 ⇒ 保持编译器插入的值。
   `_names_parameter` 负责识别这一种。
2. **实参个数要对得上**（`len(params) - written != inserted`）⇒ 形状不符就原样放行。

### 2.5 前端：构造调用按**类名**命名

`struct P p;` 的类型拼写是 `"struct P"`，但构造函数叫 `P`。
原来构造调用写成 `"struct P"()`——**指向一个不存在的函数**。
`_ctor_name` 现在剥掉 `struct ` / `class ` / `union ` 前缀。

---

## 3. R245 之后的 TAC

```c++
struct P { int x; int y; };
int f() { P p = {4, 5}; return p.x + p.y; }
```

```
p_0 = alloca struct P{int x, int y}, p
// field x: ordinal 0
gep_0 = gep p_0, 0
*(gep_0) = 4
// field y: ordinal 1
gep_1 = gep p_0, 1
*(gep_1) = 5
```

```c++
int withDefault(int a, int b = 3);
int callDefault() { return withDefault(1); }
```

```
call_0 = withDefault_0(1, 3)
```

---

## 4. 还没有解决的

### 4.1 直接列表初始化 `T x{1}` 的值，libclang 不给

`Vec a{1}`（**直接**列表初始化）在 libclang 里表现为一个**没有子节点**的
`CALL_EXPR` / `UNEXPOSED_EXPR`——**初值列表的元素根本不在 AST 里**。

- `Vec b = {2}`（复制列表初始化）⇒ 元素可见 ⇒ 本轮已修好；
- `Vec a{1}` ⇒ 元素不可见 ⇒ 仍然丢。

这是 libclang 的限制，不是翻译器的。可以走「重新解析」的路子（把初值列表的源码
文本拿出来另开一个 TU 解析），但那要在前端引入文件 I/O 与递归解析，
本轮没做。**C++ 里这两种写法语义相同，分析结果却不同**——这个缺口记在这里。

### 4.2 引用参数的写穿没做

`void f(int &r) { r = 5; }` 里，`r` 的写没有穿过引用回到调用方的变量。
这是**别名**问题，不是取值问题，留给专门的一轮。

### 4.3 全局变量的初值没写进去

`int g = 5;` 在 TAC 里是 `@g = external global int`——**没有初值**。
`TacProgram.GlobalVariable` 有 `initializer` 字段，但两个后端建全局时都没填。

初值是**常量表达式**时本可以填（没有函数块可写，但可以做成 `TacConst`）；
非常量初值（`int g = f();`）则需要一个「全局初始化块」才能表示。
两个后端目前**一致地**不填，所以这不是两个后端的分歧，是两边都缺。

### 4.4 重载在同一个 TU 里仍然不分

引擎内部按**叶子名**绑定函数（`TaintCrossFunctionAnalyzer.analyze`、
`DataFlowEngine.analyzeInter` 等处的 `fnByName`），所以同名重载会绑到**第一个**。
`TacFunction.mangledName()`（带参数类型）目前**只在跨 TU** 用
（`GlobalCallGraphBuilder.buildMangledIndex`），**同 TU 内不用**。

libclang 已经把重载决议做完了（`cursor.referenced` 就是选中的那个重载），
所以前端有能力给出「调的是哪个重载」——只是引擎还没有用这个信息。

---

## 5. 门禁

- 新增 `R245AggregateInitialisationTest`（6 项）：聚合初始化逐成员写、
  指定初始化写到指定成员、数组里的聚合元素保留成员、省略的实参传默认值、
  默认实参在调用点求值（命名全局时传的是那个全局）、构造调用按类名命名。
- clang 模块 117 项（+6）、dfa 模块 1227 项、tac 模块 318 项：全绿。
- Juliet 基线逐项一致：CWE190 TP 4269 / FP 2294 / FN 1527 / TN 3502；
  CWE191 TP 4086 / FP 1490 / FN 240 / TN 2836。
- 覆盖矩阵与 gap 清单与 R244 基线**逐字节一致**
  （矩阵 SHA256 `3A681AD771DAD94FEECB309EB9DF8932D5E48F74F8E381C0A1AA98D40D91C308`，
  gap 清单 SHA256 `04376D55484277BEEBB4EAB1814240CABB3C568B4DA236EFA4C8941BF2FB456B`）。
