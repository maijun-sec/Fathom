# R239 — 写回：被调方写进对象的东西，调用方要看得见

> R237 把接收者接上了——但只接了一个方向：**调用方 → 被调方**。
> 被调方在对象上写的东西，回到调用方时**什么都不剩**：
> 方法里读进来的不可信数据，方法一返回，调用方手上的对象又是干净的了。
>
> 本轮补上另一个方向。
>
> 顺带修掉两个「引擎没学会新形状」的真缺陷：
> L1 引擎的 `targetOf` 漏了 `GetElementPtr`（**GEP 的结果从来没有事实**），
> 污点引擎的 `calleeNameOf` 不认字符串常量形式的被调名（**clang 后端的调用，引擎一个都看不见**）。
>
> 引用一律用「文件路径 + 符号名」，不用行号——代码会变，行号是一次性快照。

---

## 0. 结论摘要

| 问题 | 结论 |
|---|---|
| 被调方写进对象的污点，调用方看得见吗 | **看得见**（本轮补上的方向） |
| 写回是怎么落地的 | 引擎在 L2 的第三步把被调方接收者的事实，并进调用方接收者的事实；下一轮 L1 以它为种子 |
| GEP 的结果有事实吗 | **有了**。`DataFlowEngine.targetOf` 之前漏了 `GetElementPtr`，GEP 结果永远是「无信息」 |
| GEP 的基址记得住吗 | **记得**。`TaintFlowTransfer.transferGepWithFacts` 把它记进 `baseMap`，`walkToBase` 才走得到基址 |
| clang 后端的调用，污点引擎看得见吗 | **看得见了**。`TaintFlowTransfer.calleeNameOf` 之前只认 SSA 变量，字符串常量形式的被调名全部落空 |
| 接收者是调用的操作数吗 | **是**。`DataFlowEngine.operandsOf` 之前没有它，接收者的变量可能压根不在事实表里 |
| IR 版本变了吗 | **没变**。本轮改的是分析，不是 TAC 的形状——`IR_VERSION` 仍是 `r238` |

---

## 1. 起点：R238 之后的断线

R238 之后，一个方法把不可信数据读进 `this` 的成员，TAC 长这样：

```
function fill() {
  entry:
    gep_0 = gep this, 0                       // 成员的地址
    call_0 = recv(1, gep_0, 64)               // 污点源
```

调用方：

```
function use() {
  entry:
    obj_0 = alloca struct C{char[64] buf}, obj
    call_0 = "fill"() [this=obj_0]
    gep_1 = gep obj_0, 0
    load_0 = *(gep_1)                         // 读成员
```

要让 `load_0` 是脏的，得有**三件事同时成立**：

1. `recv` 的污点要落到 `gep_0` 上——还要**顺着基址**落到 `this` 上（不然它只脏了一个地址变量）；
2. `this` 的污点要**回到**调用方的 `obj_0`；
3. 调用方再从 `obj_0` 读成员——`gep_1` 得**继承** `obj_0` 的事实。

R238 之后，第 1 步的前半段成立（`recv` 的污点落到 `gep_0` ✓），
其余三段全断。而三段断的地方，**每段都有一个「引擎没学会新形状」的真缺陷**。

---

## 2. 三处缺口

### 2.1 GEP 的结果从来没有事实

`DataFlowEngine.targetOf` 列出「哪些指令产生一个变量」——
这是 L1 引擎往事实表里写东西的唯一入口。它列了 `Assign`、`BinaryOp`、`Cast`、`Load`、
`Call`、`Alloca`、`Phi`……

**没有 `GetElementPtr`**。

于是 `gep_1 = gep obj_0, 0` 这条指令**从来不往事实表里写东西**，
`gep_1` 的事实永远是「无信息」。下一条 `load_0 = *(gep_1)` 读的就是「无信息」。

⇒ 成员读、数组元素读，**结果永远是干净的**——不管那个对象脏不脏。

修法就一行：

```java
// R239: a GEP produces the address of a member.  It was
// missing from this list, so the result of a GEP never got a
// fact - and a read through it (a member of an object, an
// element of a buffer) had nothing to inherit.
if (ins instanceof TacInstruction.GetElementPtr g) return g.target();
```

> **为什么 Juliet 没塌？**
> CDT 后端把 `data[i]` 降成**指针算术**（`binop_1 = data_0 + i_0`），
> 不是 GEP；结构体字段走 `MemberLoad`。所以这条缺陷在 C 那边一直藏着，
> 一到「成员是对象里的偏移」的 C++ 模型上就露出来了。

### 2.2 污点引擎认不出 clang 后端的调用

`TaintFlowTransfer.calleeNameOf` 只处理一种形状：

```java
if (call.function() instanceof TacOperand.TacVar tv) { ... }
```

**字符串常量那种形状直接返回 `null`** ⇒
`propagators.get(null)` 是空 ⇒ **所有传播器都没跑**。

而两个后端用的正是两种形状：

| 后端 | 形状 |
|---|---|
| CDT | `call_0 = recv_0(1, buf_0, 64)`——SSA 变量 |
| Clang | `call_0 = "recv"(1, buf_0, 64)`——字符串常量（TU 里的函数） |

⇒ clang 后端里，`recv`、`fgets`、`strcpy`、`memcpy`、`sprintf`……
**一条传播器都没生效**。源不产生污点，拷贝不传播污点。

修法：

```java
// R239: the Clang backend names a call to a function of the
// translation unit with a string constant, not with an SSA
// variable.  Without this the propagators never matched a call
// of that shape, and a call the backend made was a call the
// taint engine did not see.
if (call.function() instanceof TacOperand.TacConst cn
        && cn.value() instanceof String s) {
    return s;
}
```

### 2.3 写回这个方向根本不存在

`TransferFunction` 只有两个跨函数钩子：
`propagateArgument`（调用方 → 被调方）和 `propagateReturn`（返回值 → 调用方）。

**没有第三个**：被调方对**接收者**做了什么。

⇒ 本轮加一个：

```java
/**
 * Hook for the L2 engine: the callee may have <em>written</em>
 * through the receiver, so the object the caller passed may have
 * changed - that is the write-back direction, the opposite of
 * {@link #propagateArgument}.
 */
default V propagateReceiverEffect(V calleeReceiverFact,
                                  V callerReceiverFact) {
    return join(calleeReceiverFact, callerReceiverFact);
}
```

污点域的实现只有一个方向的原则：**写只会加污点，不会减**，
所以被调方的事实在两者不一致时说了算。

---

## 3. 这一轮做了什么

### 3.1 GEP 的基址要记住

`TaintFlowTransfer.transferGepWithFacts` 之前只返回基址的事实，
**不记录基址是谁**——于是 `walkToBase`（顺着 `baseMap` 找缓冲区真正的底）
走不到基址，污点停在成员的地址上，到不了对象。

现在记录：

```java
if (gep.base() instanceof TacOperand.TacVar base) {
    baseMap.record(gep.target(), baseMap.baseOf(base));
}
```

于是 `recv` 的污点：`gep_0`（成员的地址）→ 基址 `this`（对象）✓。

### 3.2 引擎：第三步

`DataFlowEngine.analyzeInter` 的不动点循环原来只有两步：
(a) 实参 → 形参；(b) 重跑 L1。
本轮加第三步：

> (c) **被调方对对象做了什么 → 调用方**。
> 被调方的接收者事实（`callee.receiverParameter()` 的事实）
> 与调用方接收者操作数的事实合并，**记进 `receiverEffects`**，
> 并在下一轮 (b) 里作为种子进入调用方的 L1。

种子不能直接写进事实表——(b) 每次都从头重跑 L1，写进去会被抹掉。
所以它得**作为种子**进去（和形参事实同一个入口）：

```java
Map<TacOperand.TacVar, V> seeds = new LinkedHashMap<>();
... cross facts ...
// R239: the effect a callee had on the object the
// caller passed it seeds the caller's pass too.
for (Map.Entry<TacOperand.TacVar, V> e : effects.entrySet()) {
    joinFact(seeds, e.getKey(), e.getValue(), transfer);
}
Map<TacOperand.TacVar, V> newIntra = analyzeIntra(fn, seeds);
```

`joinFact`（新加的小助手）**取合**而不是覆盖——
一次写回不能把调用方已经知道的更强的事实弄弱。

### 3.3 接收者是调用的操作数

`DataFlowEngine.operandsOf` 列的是「这条指令引用了哪些变量」。
接收者**不在里面**——于是接收者的变量可能压根不在事实表里，
写回的东西**没有地方可落**。

现在接收者算操作数 ✓。

---

## 4. 端到端的样子（实测）

`R239ReceiverWriteBackTest` 搭的场景：

```
function fill() {                       // 方法
  entry:
    gep_0 = gep this, 0                // 成员的地址
    call_0 = recv(1, gep_0, 64)        // 污点源
```

```
function use() {                       // 调用方
  entry:
    obj_0 = alloca struct C{char[64] buf}, obj
    call_0 = "fill"() [this=obj_0]
    gep_1 = gep obj_0, 0
    load_0 = *(gep_1)                  // 读成员
```

修完之后的事实表：

```
=== caller ===
  obj_0 = TAINTED(propagator-source:recv_0<-recv)   ← 写回落到调用方
  load_0 = TAINTED
  gep_1 = TAINTED
=== fill ===
  this = TAINTED
  gep_0 = TAINTED
```

三段全通：污点源 → 成员地址 → 对象 → **调用方的对象** → 调用方读的成员。

---

## 5. 测试

| 测试 | 钉住的事 |
|---|---|
| `R239ReceiverWriteBackTest.whatTheCalleeWroteIntoTheObjectReachesTheCaller` | 方法写进成员的污点，调用方的对象与成员都是脏的 |
| `R239ReceiverWriteBackTest.withoutAReceiverNothingComesBack` | 没有接收者的调用**不会**带回来（门禁不是空的） |
| `R239CalleeNameTest.aCallNamedWithAnSsaVariableReachesThePropagator` | CDT 的写法认得 |
| `R239CalleeNameTest.aCallNamedWithAStringConstantReachesThePropagator` | clang 的写法也认得 |

---

## 6. 回归

| 范围 | 结果 |
|---|---|
| `fathom-dfa` | **1225 项，0 失败**（5 跳过） |
| Juliet CWE190 | TP 4269 / FP 2294 / FN 1527 —— 与 R238 基线**逐项一致** |
| Juliet CWE191 | TP 4086 / FP 1490 / FN 240 —— 与 R238 基线**逐项一致** |
| 全量 `mvn -o test` | 见下 |

**为什么 Juliet 的数字没动**（这是该验的，不是该怕的）：

- **写回**只对**带接收者**的调用生效，而 CDT 后端**不产接收者** ⇒ 对 Juliet 完全没有影响；
- **GEP 有了事实**确实会改变 C 路径（CDT 后端的下标访问也是 GEP），
  但它改的是「GEP 结果继承基址的事实」——在 C 路径上，脏污点本来就走
  `installBufferSource` 显式污点基址那条路，GEP 事实只是**多**了一条继承路径，
  不改变那两个家族的判定；
- **字符串常量的被调名**只影响 clang 后端（它产字符串常量）⇒ 对 CDT 路径无影响。

**IR 版本没变**：本轮改的是**分析**，不是 TAC 的形状 ⇒ `IR_VERSION` 仍是 `r238`。
（TAC 的缓存键带 `IR_VERSION`，形状没变就不该失效缓存。）

---

## 7. 还没做到的

| 缺口 | 现状 | 打算 |
|---|---|---|
| **写回是「整函数」的，不是「从调用点起」的** | 引擎的事实表是**每个变量一个值**，写回作为种子进入调用方的 L1 ⇒ 调用**之前**读同一个对象，也会看到这份污点 | 引擎的模型本来就是流不敏感的（一个变量的事实是它所有定义处的合并），所以这是模型的既有精度，不是新的一类错；要更准，得把事实表变成「每个程序点一份」 |
| **写回只到「对象」这一级** | 成员级别的脏污点回到调用方的**对象**上，而不是回到调用方的**那个成员**上 | 调用方读成员时靠 GEP 继承对象的污点——能覆盖大多数情况；但「同一个对象的两个成员，一个脏一个不脏」分辨不出来 |
| **接收者的别名只认调用点** | 同一个对象经由两条路径（指针、引用）到达时，别名没有建立 | 需要一个真正的 points-to 集合，而不是一条 `baseMap` 边 |
| **虚分派** | `virtual` 方法调用按名字解析 | 需要 vtable 或至少「虚方法集合」 |
| **全局对象** | 文件作用域的 C++ 对象仍按值建模 | 需要 TAC 层面的「全局存储」 |
| **CDT 后端** | `this`、继承、静态成员、接收者通道都还没有 | 逐项同步 |

---

## 8. 改了什么

| 文件 | 改了什么 |
|---|---|
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/dataflow/DataFlowEngine.java` | `targetOf` 认得 `GetElementPtr`；`operandsOf` 认得接收者；L2 的第三步（写回）；`joinFact` 助手 |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/dataflow/TransferFunction.java` | 新钩子 `propagateReceiverEffect` |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/dataflow/TaintFlowTransfer.java` | GEP 的基址记进 `baseMap`；`calleeNameOf` 认字符串常量；`propagateReceiverEffect` 的污点实现 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/analyze/dataflow/R239ReceiverWriteBackTest.java` | 新增（2 项） |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/analyze/dataflow/R239CalleeNameTest.java` | 新增（2 项） |
