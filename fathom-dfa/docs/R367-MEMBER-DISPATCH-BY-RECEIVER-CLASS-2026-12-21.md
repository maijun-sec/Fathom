# R367：一个成员调用要到达**接收者的类所拥有的**那个覆盖体

日期：2026-12-21
上一轮：R366（接收者的分配类表按基名做键）

## 一句话

跨函数常量传播把被调方按**裸名**解析——同一个方法名被所有覆盖体共用，于是
**程序里第一个**同名定义赢，而**所有**调用点都落在它身上；那个定义因此拿到
**所有调用方**的实参，安全调用方的常量把程序从不运行的覆盖体**静音**，程序
真正运行的覆盖体却被当成"调用方交来了没人能界定的值" ⇒ **缺陷报在好侧，坏侧
反而漏报**。

修法：被调方按**接收者的类**解析（新增共享读取器
`io.github.maijunsec.fathom.dfa.cg.MemberDispatch`）。

## 形状

Juliet 的「流 82」家族把数据交给一个**经指针调用的虚方法**：

```c++
void bad() {
    int data = <来自 fgets>;          // 没人能界定
    base *baseObject = new ..._82_bad;
    baseObject->action(data);          // 缺陷在 bad::action 里
}
static void goodG2B() {
    int data = 2;                      // 一个小的、安全的数
    base *baseObject = new ..._82_goodG2B;
    baseObject->action(data);          // 正确
}
```

两个覆盖体的**函数体逐字节相同**（探针实测，见 §实测），所以判决完全是
**调用方**的事。

## 根因

### 1. 调用点写的不是覆盖体

一个成员调用写的是**方法名**（`action`），而同一个方法名被**所有覆盖体**共用
⇒ 按名字查只能查到**程序里第一个**同名定义。探针实测（`tmp/r367/probe_R367Dispatch.txt`）：

```
EDGE caller=..._82a.cpp::bad      callee=..._82_bad.cpp::action
EDGE caller=..._82a.cpp::goodB2G  callee=..._82_bad.cpp::action
EDGE caller=..._82a.cpp::goodG2B  callee=..._82_bad.cpp::action
```

三处调用全部落在 `_82_bad.cpp::action` 上。**说"哪个定义会跑"的是接收者的类**
（`new ..._82_bad`）。

### 2. 被调方按裸名解析的那一层，把所有调用方的值算到了同一个定义上

`CrossFunctionConstantPropagation.computeAcrossTUs` 用一个**按裸名**建的
`fnByName` 找被调方（`putIfAbsent` ⇒ 第一个赢）。三处调用都落到中签的那个定义
⇒ 它的形参拿到三个调用方的值。

而合并是**乐观**的（`joinConstantValues`：常量压过 UNKNOWN）⇒ 安全调用方的
常量 2 胜出 ⇒ 中签的那个定义的形参被定成 `INT(2)`。

探针实测（`tmp/r367/probe_R367R91.txt`，直接调用 `computeAcrossTUs`）：

```
PROP ..._82_bad::action    {data_0=INT(2), binop_0=INT(3), result_0=INT(3), ...}
PROP ..._82_goodB2B::action {data_0=UNKNOWN, binop_0=UNKNOWN, result_0=UNKNOWN, ...}
PROP ..._82_goodB2G::action {data_0=UNKNOWN, ...}
```

⇒ **坏侧**的定义拿到了**好侧**的常量（于是被静音），**好侧**的定义拿到了
**坏侧**的脏值（于是报出来）。

### 3. 判决因此落在错的类上

`IntegerOverflowChecker` 用形参的传播值决定报不报（`isArithOnParameter`）：
形参是**确定的常量** ⇒ 静音；形参是 **UNKNOWN** ⇒ 报。

⇒ 中签的（= 坏侧）定义被静音，好侧的定义报了出来。探针实测（修之前的侧）：

```
FINDING plain=action qualified=..._82_goodG2B::action msg=Integer overflow: ...
```

`bad::action` **一条都没有** ⇒ 坏侧漏报 + 好侧误报。

## 修法

### 共享读取器：`io.github.maijunsec.fathom.dfa.cg.MemberDispatch`

新增一个**只回答一个问题**的读取器——「这个成员调用到达哪些定义」：

- `indexByQualifiedName(functions)`：按**限定名**（`Class::method`）建索引；
- `ownerNames(index)`：每个定义的主人（类名）；
- `definitionsOf(caller, call, index, isClassName)`：读出成员调用
  （形状由 `MemberCalls` 读、变量的定义者由 `ParamReads.producerMap` 读），
  再问 `ReceiverAllocation` 接收者的分配类，按 `<class>::<method>` 查定义。

接收者的类**不知道**时（形参进来的、程序没写的），**不猜**：返回空，调用方
保留自己原来的答案。

### 常量传播：先把被调方解析出来，再传播

`CrossFunctionConstantPropagation.computeAcrossTUs` 新增
`fnByQualifiedName` 与 `classNames` 两个索引，被调方的解析集中到
`CrossFunctionConstantPropagation.calleesOf`：

```java
private static List<TacFunction> calleesOf(...) {
    List<TacFunction> member = MemberDispatch.definitionsOf(
            caller, call, fnByQualifiedName, classNames::contains);
    if (!member.isEmpty()) return member;
    TacFunction byName = fnByName.get(calleeName);
    return byName == null ? List.of() : List.of(byName);
}
```

形参传播与返回值传播两处都改用它。

⇒ 坏侧的脏值只到坏侧的覆盖体，好侧的常量只到好侧的覆盖体。

## 实测

### 自写用例

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R367MatrixCases.java`：
**2 格**（旧的成员调用降级 / R88A-1 降级），每格两半。

两个覆盖体的**方法体只有 sink 不同**（`r367_print_bad` / `r367_print_good`），
所以**发现的消息**能说明它落在哪个覆盖体上——这是本轮能钉住落点的原因。

报告半：坏侧调用方交来一个没人能界定的值 ⇒ 2 条发现，消息带 `r367_print_bad`。
安静半：**同一段代码**，坏侧调用方改交 2 ⇒ 0 条发现。

数字由探针实测（`tmp/r367/cells_old.txt` / `tmp/r367/cells_new.txt`）：

| 用例 | 旧侧（HEAD `bcd9f75`） | 新侧 |
| --- | --- | --- |
| `c190-r367-member-dispatch-report` | **4** 条（两个覆盖体各 2 条） | 2 条（只在 `r367_print_bad`） |
| `c190-r367-member-dispatch-quiet` | **4** 条 | 0 条 |
| `c190-r367-member-dispatch-r88a1-report` | 2 条，但消息是 `r367_print_good` | 2 条，消息是 `r367_print_bad` |
| `c190-r367-member-dispatch-r88a1-quiet` | **2** 条 | 0 条 |

⇒ **旧侧四格全红，新侧四格全绿。**

### 模块套件

| 侧 | found | skipped | successful | failed |
| --- | --- | --- | --- | --- |
| 旧侧（HEAD 引擎 + 新测试树） | 2560 | 3 | 2549 | **5** |
| 新侧 | 2560 | 3 | **2554** | **0** |

旧侧的 5 条红**全部**是本轮的新格（1 条矩阵回归方法 + 4 条 mini-case）。

### 语料（逐桶，真实 runner，两侧同族集同采样）

旧侧 = HEAD `bcd9f75`（引擎），新侧 = 只换了引擎；两侧**同一棵非引擎类**、同一
族集、同一采样 ⇒ 桶集必须相同（脚本核对，不相同直接报错）。

| 家族 | 采样 | 桶 | SAME | CHANGED | ΔTP | ΔFP | ΔFN | ΔTN |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **CWE-761** | all | 576 | 576 | 0 | 0 | 0 | 0 | 0 |
| **CWE-590** | all | 2680 | 2680 | 0 | 0 | 0 | 0 | 0 |
| **CWE-762** | all | 3564 | 3564 | 0 | 0 | 0 | 0 | 0 |
| CWE-78 | stride 13 | 370 | 370 | 0 | 0 | 0 | 0 | 0 |
| CWE-190 | stride 13 | 305 | 298 | 7 | +24 | −20 | −24 | +20 |
| CWE-191 | stride 13 | 228 | 223 | 5 | +16 | −20 | −16 | +20 |
| CWE-134 | stride 13 | 222 | 222 | 0 | 0 | 0 | 0 | 0 |
| CWE-36 | stride 13 | 185 | 185 | 0 | 0 | 0 | 0 | 0 |
| CWE-23 | stride 13 | 185 | 185 | 0 | 0 | 0 | 0 | 0 |
| CWE-114 | stride 13 | 45 | 45 | 0 | 0 | 0 | 0 | 0 |
| CWE-90 | stride 13 | 37 | 37 | 0 | 0 | 0 | 0 | 0 |
| CWE-121 | stride 13 | 381 | 381 | 0 | 0 | 0 | 0 | 0 |
| CWE-122 | stride 13 | 456 | 456 | 0 | 0 | 0 | 0 | 0 |
| CWE-126 | stride 13 | 112 | 112 | 0 | 0 | 0 | 0 | 0 |
| CWE-127 | stride 13 | 158 | 158 | 0 | 0 | 0 | 0 | 0 |
| CWE-124 | stride 13 | 158 | 158 | 0 | 0 | 0 | 0 | 0 |
| CWE-401 | stride 13 | 128 | 128 | 0 | 0 | 0 | 0 | 0 |
| CWE-415 | stride 13 | 74 | 74 | 0 | 0 | 0 | 0 | 0 |
| CWE-404 | stride 13 | 30 | 30 | 0 | 0 | 0 | 0 | 0 |
| CWE-690 | stride 13 | 74 | 74 | 0 | 0 | 0 | 0 | 0 |
| CWE-416 | stride 13 | 36 | 36 | 0 | 0 | 0 | 0 | 0 |
| CWE-789 | stride 13 | 74 | 74 | 0 | 0 | 0 | 0 | 0 |
| CWE-369 | stride 13 | 67 | 65 | 2 | +8 | −8 | −8 | +8 |
| CWE-843 | stride 13 | 7 | 7 | 0 | 0 | 0 | 0 | 0 |
| **合计** | — | **10152** | **10138** | **14** | +48 | −48 | −48 | +48 |
⇒ **+48 TP、−48 FP、−48 FN、+48 TN**；**其余 21 个家族逐桶零位移** ⇒ 零回退。

动的全是**流 81 / 流 82** 那一族（数据交给一个经指针/引用的虚方法）。逐桶看，
两类变化都有：

| 桶 | 变化 | 含义 |
| --- | --- | --- |
| `CWE190_..._char_rand_multiply_82` 等 5 个 | TP 0→4、FP 4→0、FN 4→0、TN 0→4 | 发现从**好侧**移到**坏侧**（坏侧找回 4 个 TP，好侧 4 个 FP 变 TN） |
| `CWE190_..._char_max_multiply_81`、`int_fscanf_square_81` | FP 4→0、TN 0→4 | 纯误报消除（坏侧本来就没有发现） |
| `CWE369_..._82` 的 2 个 | TP 0→4、FP 4→0、FN 4→0、TN 0→4 | 同第一类 |

⇒ **"+48 TP" 不是新检出的缺陷，而是 48 条误报换成了 48 个真阳性** —— 发现的
**总数**没变，变的是它落在哪个类上。

## 遗留

- **CWE-122 的 10 条误报还在**（3 个桶：`c_CWE129_listen_socket_82`、
  `c_CWE806_wchar_t_loop_82`、`c_src_wchar_t_cpy_82`）。它们的根因在**另一层**：
  `DataFlowEngine.analyzeInter` 的跨函数**事实**传播也按裸名解析被调方
  （`fnByName.get(calleeName)`，两处：形参传播与接收者回写），而
  `OutOfBoundsChecker` 读的是**引擎的数据流事实**、不是常量传播 ⇒ 本轮改的
  那一层管不到它。⇒ 下一轮（成员分派在引擎的事实传播里也按接收者类解析）。
- `computeAcrossTUs` 之外的 `CrossFunctionConstantPropagation.compute`（按 TU 的
  那一版）没有改：它的索引是**按 TU** 的，跨 TU 的成员调用在那里本来就查不到
  ⇒ 改它没有效果。
- 调用图（`GlobalCallGraphBuilder.addCallSite`）仍然按叶子名抽签
  （探针实测三处调用都指向 `_82_bad.cpp::action`）。本轮的判决不依赖调用图，
  所以它没动；它影响的是别的消费者。
- 接收者的类**不唯一**时（形参进来的对象、程序没写类的），分派不猜 ⇒ 沿用
  按名字的答案。
