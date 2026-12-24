# R238 — 让对象活在内存里：C++ 的成员是对象里的地址，不是一个值

> R236 把 `this` 变成了**真的对象**，R237 让它成为调用者传进来的那个对象。
> 但两者都把对象当成**值**：成员用 `extractvalue` 读、`insertvalue` 写。
> 值没有地址，于是「把成员缓冲区交给一个函数去写」做不到，
> 「两个名字指向同一个对象」也做不到——它们是两个互不相干的值。
>
> 本轮把 C++ 的对象放进内存：**变量名就是它的地址，成员是对象内的偏移，
> 写就是写进对象的内存**。C 不动——C 的 `struct` 本来就是值。
>
> 引用一律用「文件路径 + 符号名」，不用行号——代码会变，行号是一次性快照。

---

## 0. 结论摘要

| 问题 | 结论 |
|---|---|
| C++ 的局部对象现在是什么 | 一个 `alloca`——**变量名就是它的地址**（`c_0 = alloca struct C{...}, c`） |
| 成员怎么读 | `gep`（对象内的偏移）＋ `load`：`gep_0 = gep this_0, 0` / `load_0 = *(gep_0)` |
| 成员怎么写 | `store`：`*(gep_0) = 1`——写进对象自己的内存 |
| 接收者是什么 | 对象的**地址**（`Pointer(classType)`），不是对象的内容 |
| `this` 是什么 | 方法的接收者参数，即调用方传进来的那个对象的地址 |
| 构造函数会被调用吗 | **会**。`new X()` 是「先分配、再在那个对象上调用构造函数」 |
| `new X(args)` 的 TAC | `new_0 = new struct X{...}()` ＋ `call_0 = "X"() [this=new_0]` |
| 构造函数有接收者吗 | **有**。`this` 就是 `new` 分配出来的那个对象 |
| 成员初始化列表写哪 | 写进对象自己的内存（`*(gep_0) = 0`），不是写进一个同名字段 |
| 对象参数怎么传 | **按地址**。被调方按值参数在入口拷一份，引用参数直接用调用方的地址 |
| union 的成员 | **共享偏移 0**——这正是 union 的定义 |
| 数组类型的成员 | 退化为**地址**（C++ 的数组到指针衰减），这样它才能当缓冲区传给函数 |
| C 变了吗 | **没变**。C 走 `memberAccessAsValue`，`extractvalue`/`insertvalue` 原样保留 |
| 对象进了内存，未初始化检查会误报吗 | **不会**（本轮引入过一个，已修）：构造函数跑过的对象算「已初始化」 |
| IR 版本 | `r237` → **`r238`** |
| 覆盖矩阵 | clang 181 OK / 6 PARSE-FAIL（与 R237 相同），gap 清单逐字节一致 |

---

## 1. 起点：R237 留下的那条断线

R237 之后，`cxx/cpp98_class.cpp` 的 TAC 长这样：

```
function get() {
  entry:
    // field v of feat_cpp98_class: read through this (ordinal 0; the contents of the object are not modelled)
    field_0 = extractvalue this_0, 0
    return field_0

function feat_cpp98_class_use() {
  entry:
    call_0 = "feat_cpp98_class"()
    c_0 = call_0
    field_assign_v_0 = insertvalue c_0, 1, 0
    c_1 = field_assign_v_0
    nop
    call_1 = "get"() [this=c_1]
    return call_1
```

三处断线：

1. **成员是值**。`extractvalue` / `insertvalue` 读写的是一份**拷贝**。
   `use` 里写进 `c_1` 的那个 `v`，`get` 里读的根本不是它——
   `get` 读的是 `this_0`，也就是方法自己那个零对象。
2. **构造函数没人调**。`call_0 = "feat_cpp98_class"()` 是构造函数的**名字**，
   不是一次真正的构造：没有接收者，构造体里的初始化也就没人执行。
3. **成员缓冲区交不出去**。成员是值，`recv(1, buf, 64)` 需要的却是**地址**——
   值没有地址，于是污点源在成员这里直接死掉。

⇒ **对象得有内存。**

---

## 2. 为什么 C 与 C++ 必须分开

这不是「顺手统一一下」，是**两种语言本来就不一样**：

- **C 的 `struct` 是值**：拷贝就是拷贝，没有名字背后的那个东西。
  `struct S a = b;` 之后 `a` 与 `b` 再无关系。
- **C++ 的 class 是对象**：有身份、有地址、有生命周期、有构造函数。
  两个指针指向同一个对象，写一个另一个看得见。

把 C++ 的对象按值建模，得到的 TAC 会**在两个方向上同时错**：
成员缓冲区传不出去（漏报），而「两个名字一个对象」也看不出来（误报）。

⇒ 判据取自 **`SourceLanguage`**：sidecar 里的 `lang` 来自 Java 请求的 `language` 字段
（不是文件扩展名）。`ClangTranslator.objectsInMemory` 只在 **C++** 时为真。

C 路径**一行没动**：`memberAccess` 在 C 模式下仍然走 `memberAccessAsValue`，
`extractvalue`/`insertvalue` 原样保留。`R238ObjectMemoryTest.cKeepsItsValueSemantics`
把这个约定钉住了。

---

## 3. 这一轮做了什么

### 3.1 判据：什么算「对象」

`ClangTranslator.isObjectType`：**record**（`TacType.Struct` / `TacType.Union`）本身是对象；
`Pointer(record)` 与 `Reference(record)` 不是——它们**指向**别的东西。

`ClangTranslator.objectTypeOf` 多问一句：**引用指向的对象算不算**。
算——所以 `T&` 参数直接就是调用方那个对象的地址。

### 3.2 局部对象：变量名就是它的地址

`ClangTranslator.localDeclaration` 在 C++ 模式下遇到对象类型的局部变量时，
不再声明一个 SSA 变量，而是**分配一块栈内存**：

```
c_0 = alloca struct C{int v}, c
```

变量名从此**指的是这块内存的地址**。于是：

- 读 `c` → `ctx.load(c_0, type)`（读出对象的内容）；
- 写 `c` → `ctx.store(c_0, value)`（写进对象的内容）；
- `&c` → 就是 `c_0` 本身（`ClangTranslator.addressOf`）。

「变量名 = 地址」这条等式，是后面所有事情的地基。

### 3.3 成员访问：GEP ＋ Load/Store

`ClangTranslator.fieldAddress` 算出成员在对象里的地址，
`ClangTranslator.memberAddress` 把它接上去。成员序号沿用聚合模型那套
（`ClangTypeMapper.fieldOrdinalOf`），所以同一个字段在两种形状下**身份不变**。

读成员：`gep` ＋ `load`；写成员：`gep` ＋ `store`。

> **为什么不用 `MemberLoad`/`MemberStore`？**
> 因为成员访问在这个模型里就是「地址算偏移、地址读写」，
> `MemberLoad`/`MemberStore` 说的是另一件事（聚合里的字段），
> 两套并存会让同一条路径有两种形状。数组下标也继续用 `gep`——越界检查器靠它。

**序号的两个例外**（都写进注释，出现在 TAC 里）：

- **union 的成员共享偏移 0**。这正是 union 的定义。
  聚合模型做不到这件事——值没有地址可共享，所以它给每个成员一个独立槽位。
- **序号未知或是合成序号时用 0**。合成序号是 `FieldOrdinals.SYNTHETIC_BASE`（一百万），
  拿它当 `gep` 偏移会直接冲出对象；宁可与 0 号成员别名，也不越界。

### 3.4 接收者是地址，`this` 走内存

`ClangTranslator.function` 建的接收者参数，类型从「该类的类型」改成
**`Pointer(classType)`**——它就是 C++ 的 `this`。

`ClangTranslator.thisObject` 于是返回的是**地址**，成员一律经内存：

```
gep_0 = gep this_0, 0
load_0 = *(gep_0)
```

R237 里「重建出来的对象优先于接收者」的顺序也一并去掉了：
重建（`insertvalue`）这个动作本身已经不存在了。

### 3.5 构造函数：有接收者，而且真的会被调用

`ClangTranslator.hasReceiver` 现在把**构造函数**也算进去。
R237 的理由是「`new` 分配的不是一个能传接收者的调用点」——
R238 把 `new` 改成了真调用，这条理由就不再成立。

`ClangTranslator.memberInitialisers` 也从「写一个同名字段」改成
**写进对象自己的内存**：

```
// field count: ordinal 1
gep_0 = gep this_0, 1
*(gep_0) = 0
```

C++ 本来就是这样：成员先初始化，构造函数体再跑。

### 3.6 `new X(args)`：先分配，再构造

`ClangTranslator.expressionInner` 的 `New` 分支现在拆成两步：

```
new_0 = new struct Session{...}()      // 分配
call_0 = "Session"() [this=new_0]      // 在这个对象上构造
```

R237 之前是 `new struct A{int x}(call_0)`——**构造结果被当成了实参**，
构造函数体里的代码没人跑。

### 3.7 对象参数：按地址传

`ClangTranslator.argumentValue`：实参是对象时，传的是**地址**。
被调方（`ClangTranslator.function`）按参数种类处理：

- **按值**（`T`）：入口处拷一份（`alloca` ＋ `store(load(param))`），
  被调方改的是它自己的那份；
- **引用**（`T&`）：直接用调用方的地址，被调方改的就是调用方那个对象。

这正是 C++ 的语义。

### 3.8 数组成员退化为地址

成员是数组时（`char buf[64]`），表达式取**地址**而不是内容——
C++ 的数组到指针衰减。这样 `recv(1, buf, 64)` 才拿得到一个能写的缓冲区。

### 3.9 `Mem2Reg` 的一个真 bug：接收者通道

这一条是本轮**最隐蔽**的一个坑，值得单独记一笔。

`Mem2Reg` 决定一个 `alloca` 能不能被提升时，会遍历每条指令、记下它的每一次使用。
R237 给 `Call` 加了 `receiver` 通道，**`Mem2Reg` 没有跟着学**：
它认得实参，认不得接收者。

后果：`C c;` 的 `alloca c_0` 因为「看起来没人用」被删掉了，
而构造函数调用仍然写着 `[this=c_0]`——**接收者指向一个已经不存在的变量**。

修法在 `Mem2Reg.recordUse`：接收者**就是**那个地址的一次使用，
被调方能通过它写内存，所以这块内存不能被删。

```java
else if (ins instanceof TacInstruction.Call c) {
    addRef(sites, c.function(), escape);
    for (TacOperand a : c.arguments()) addRef(sites, a, escape);
    // R238: the receiver is the address of the object a member
    // call is made on.  It is a use of that address just like an
    // argument is, and the callee can write through it - so an
    // alloca that is only reachable this way must not be dropped
    // while the call still names it.
    addRef(sites, c.receiver(), escape);
}
```

### 3.10 嵌套成员：走地址，不走拷贝

`this->buf.data[i] = src[i]`（`buf` 本身是 `struct`）曾经被降成这样：

```
gep_0 = gep this_0, 0
load_0 = *(gep_0)              // 把整个 buf 拷出来
object_0 = alloca struct Buffer{...}, object
*(object_0) = load_0            // 塞进一个临时槽
gep_1 = gep object_0, 0        // 在临时槽上算偏移
*(gep_1) = src[i]               // 写进临时槽——没人看得见
```

**写落进了副本**。根因在 `ClangTranslator.memberBase`：
成员表达式的 base 是一个 `refKind=thisField` 的引用（sidecar 就是这么记的），
而它当时走的是**取值**路径。

改成走**地址**路径之后：

```
gep_2 = gep this_0, 0     // buf 的地址
gep_3 = gep gep_2, 0      // buf.data 的地址
gep_4 = gep gep_3, i_0
*(gep_4) = load_1         // 写进对象自己的内存
```

### 3.11 对象进了内存，未初始化检查就会误报

这一条是本轮**引入**的误报——不是原来就有的，所以得单独说。

未初始化检查（`UninitializedReadChecker`）读一个 load 的方式是：
「这个地址初始化了吗？」。对象的成员现在是**经内存读**的，
所以读成员就变成了「读 `gep(对象, 偏移)`」——而 `new` 出来的那个对象
**没有任何初始化证据**：构造函数在**另一个函数**里跑，而这个检查器是**按函数**的。

实测（clang 后端，`new A()` 之后读 `p->v`）：

```
fathom:CWE-457 :: load from uninitialized local: gep_0     ← 误报
fathom:CWE-457 :: load from uninitialized local: gep_0
```

修法用的是检查器**已经知道的同一件事的反面**：
成员调用作用在接收者指名的那个对象上，而构造函数调用的接收者
**就是 `new` 分配出来的那个对象**——构造函数就是填充它的那一步。

`UninitializedReadChecker.buildIndex` 于是加了一条：分配出来的对象，
被成员调用作用过，就有了初始化证据。

```java
// R238: a member call works on the object the receiver
// names.  When that object is one `new` allocated, the
// call is the constructor - and the constructor is what
// initialises the object.
if (ins instanceof TacInstruction.Call c
        && c.receiver() instanceof TacOperand.TacVar rv
        && allocated.contains(rv.name())) {
    baseCases.add(rv.name());
}
```

判据收得很紧：**只**对「`new` 分配出来的、又被成员调用作用过」的对象生效。
一个从没被赋值的指针局部变量不受影响（它不是分配出来的）。

一个取舍：`new B`（不带括号，默认初始化）与 `new B()`（值初始化）
在 TAC 里长得一样，所以两者都算「已初始化」。
C++ 的值初始化会把平凡对象清零，所以 `new B()` 这样做是对的；
`new B`（不带括号）严格说是未确定的——但把它报成未初始化读，
换来的是「每一个 `new` 出来的对象的每一个成员读」都被误报，
这笔买卖不划算。

---

## 4. TAC 样例：同一个文件，前与后

`fathom-clang/src/test/resources/io/github/maijunsec/fathom/clang/features2/cxx/cpp98_class.cpp`

**R237：**

```
function get() {
  entry:
    field_0 = extractvalue this_0, 0
    return field_0

function feat_cpp98_class_use() {
  entry:
    call_0 = "feat_cpp98_class"()
    c_0 = call_0
    field_assign_v_0 = insertvalue c_0, 1, 0
    c_1 = field_assign_v_0
    call_1 = "get"() [this=c_1]
```

**R238：**

```
function get() {
  entry:
    // field v: ordinal 0
    gep_0 = gep this_0, 0
    load_0 = *(gep_0)
    return load_0

function feat_cpp98_class_use() {
  entry:
    c_0 = alloca struct feat_cpp98_class{int v}, c
    call_0 = "feat_cpp98_class"() [this=c_0]
    // field v: ordinal 0
    gep_0 = gep c_0, 0
    *(gep_0) = 1
    call_1 = "get"() [this=c_0]
```

要点：

- 对象有了**地址**（`c_0`），接收者传的就是它；
- 构造函数**真的被调用**了，而且是在这个对象上；
- 成员的写**落在对象的内存里**，方法读到的就是它。

嵌套成员的完整形状（`Session::fill`）：

```
    // field buf: ordinal 0
    gep_2 = gep this_0, 0
    // field data: ordinal 0
    gep_3 = gep gep_2, 0
    gep_4 = gep gep_3, i_0
    *(gep_4) = load_1
```

---

## 5. 测试

新测试：`fathom-clang/src/test/java/io/github/maijunsec/fathom/clang/R238ObjectMemoryTest.java`（11 项）

| 测试 | 钉住的事 |
|---|---|
| `aLocalObjectIsAllocated` | 局部对象是 `alloca`，不是 SSA 值 |
| `aMemberIsReadOutOfTheObject` | 成员是 `gep` ＋ `load` |
| `aMemberIsWrittenIntoTheObject` | 成员的写是 `store` |
| `theReceiverIsTheAddressOfTheObject` | 接收者类型是 `Pointer`，调用点传的也是地址 |
| `aNewExpressionCallsTheConstructorOnTheObject` | `new` 的接收者就是分配出来的那个对象 |
| `theConstructorWritesIntoTheObject` | 构造函数体写进对象 |
| `aMemberInitialiserWritesIntoTheObject` | 成员初始化列表写进对象 |
| `anArrayMemberIsAnAddress` | 数组成员取地址 |
| `theMembersOfAUnionShareOneAddress` | union 成员共享偏移 0 |
| `aNestedMemberIsWrittenIntoTheObject` | 嵌套成员经**嵌套 GEP** 写入，且没有「拷进临时槽」 |
| `cKeepsItsValueSemantics` | **C 不变**：成员还是 `extractvalue`，没有 `gep` |

同时更新的既有测试（它们原来钉的是**值模型**的形状）：

- `R236ObjectModelTest`：三项从「成员是 `extractvalue`」改成「成员是 `gep` ＋ `load`」；
- `R235ClangCoverageTest`：`theMembersOfAUnionDoNotAlias` 改名为
  `theMembersOfAUnionShareOneAddress`，断言从「两个不同序号」改成「同一个偏移 0」；
- `fathom-dfa` 三个测试的注释里的 GEP 文本（`TacInstruction.GetElementPtr.toString`
  多打了一个 `]`，本轮顺手修掉）。

新测试：`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R238AllocatedObjectInitTest.java`（3 项）

| 测试 | 钉住的事 |
|---|---|
| `aMemberOfAFreshlyAllocatedObjectIsNotAnUninitialisedRead` | 构造函数跑过的对象，它的成员不是「未初始化读」 |
| `withoutTheConstructorTheObjectIsStillUninitialised` | 没有构造函数调用时，同一个读**仍然**报（门禁不是空的） |
| `aLocalThatIsNeverWrittenIsStillAnUninitialisedRead` | 经典的 CWE-457 形状仍然报 |

**回归**：

| 范围 | 结果 |
|---|---|
| `fathom-clang` | 90 项，0 失败 |
| `fathom-dfa` | 1220 项，0 失败（5 跳过）——Juliet 全套走 CDT 后端，不受本轮影响 |
| 全量 `mvn -o test` | 见 §6 |

---

## 6. 覆盖矩阵与 gap 清单

`io.github.maijunsec.fathom.clang.R618FeatureMatrix`：

| 后端 | R237 | R238 |
|---|---|---|
| clang | 181 OK / 6 PARSE-FAIL | **181 OK / 6 PARSE-FAIL**（无变化） |
| cdt | 142 OK / 2 DEGRADED / 43 PARSE-FAIL | 同左 |

gap 清单（`fathom-clang/src/test/resources/io/github/maijunsec/fathom/clang/features2/gaps.tsv`）
用 `fathom-clang/scripts/gen_gaps.py` 重生成后与签入版**逐字节一致**
（SHA256 `04376D55484277BEEBB4EAB1814240CABB3C568B4DA236EFA4C8941BF2FB456B`）。

这是应该的：本轮改的是**形状**，不是「哪些构造能进 TAC」。
能进 TAC 的构造集合没变，所以覆盖层级没变。

---

## 7. 还没做到的（下一轮）

| 缺口 | 现状 | 打算 |
|---|---|---|
| **跨函数的写回语义** | 被调方写成员，调用方**看不见**——`this_0` 与调用方的 `c_0` 还是两个 SSA 变量，别名没建立 | **R239**（已完成，见 `docs/R239-RECEIVER-WRITE-BACK-2026-12-09.md`）：给 `TransferFunction` 加 `propagateReceiverEffect` 钩子，由 `DataFlowEngine` 在 L2 的第三步落地；`TaintFlowTransfer.transferGepWithFacts` 也要把 GEP 的基址记进 `baseMap`，`walkToBase` 才走得到基址 |
| **全局对象** | 文件作用域的 C++ 对象仍然按值建模，成员写会落到临时副本上 | 需要 TAC 层面「全局存储」的概念；`TacProgram.GlobalVariable` 现在只有值 |
| **虚分派** | `virtual` 方法调用按名字解析到基类版本 | 需要 vtable 或至少「虚方法集合」 |
| **继承的字段布局** | 派生类的字段序号按派生类的表算，基类字段找不到 → 偏移 0 | 需要真正的布局（基类在前） |
| **CDT 后端** | `this`、继承、静态成员、接收者通道都还没有 | 逐项同步 |
| **对象拷贝语义** | `T a = b;` 按地址存，存的是地址不是内容 | 值语义需要显式的拷贝指令 |

---

## 8. 改了什么

| 文件 | 改了什么 |
|---|---|
| `fathom-clang/src/main/java/io/github/maijunsec/fathom/clang/translate/ClangTranslator.java` | 对象模型：对象判定、局部对象 alloca、成员 GEP+Load/Store、接收者=地址、`this` 走内存、`new`=分配+构造、构造函数有接收者、成员初始化列表写进对象、对象参数按地址传、union 共享偏移 0、数组成员退化、嵌套成员走地址 |
| `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/Mem2Reg.java` | 认得 `Call.receiver()`（否则接收者会悬空） |
| `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/ir/TacInstruction.java` | `GetElementPtr.toString()` 少打一个 `]` |
| `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/ir/TacProgram.java` | `IR_VERSION`：`r237` → `r238` |
| `fathom-clang/src/test/java/io/github/maijunsec/fathom/clang/R238ObjectMemoryTest.java` | 新增（11 项） |
| `fathom-clang/src/test/java/io/github/maijunsec/fathom/clang/R235ClangCoverageTest.java` | union 测试改名改断言 |
| `fathom-clang/src/test/java/io/github/maijunsec/fathom/clang/R236ObjectModelTest.java` | 三项改钉内存形状 |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/UninitializedReadChecker.java` | 分配出来的对象被成员调用作用过 ⇒ 有初始化证据（修本轮引入的 CWE-457 误报） |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R238AllocatedObjectInitTest.java` | 新增（3 项） |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R46022OOBCheckerTest.java` 等三个 | 注释里的 GEP 文本 |
