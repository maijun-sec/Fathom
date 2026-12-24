# R617 — 10k 行源文件的 AST JSON 有多大；`*p = v` 的左值降级；取地址内存模型

> 日期：2026-11-17
> 范围：`fathom-tac`（TAC builder）、`fathom-clang`（Clang 后端）、`fathom-dfa`（分析层）
> 上一轮：[R616 — Clang 前端的成本结构，与「Python sidecar / JSON AST / JNI」三选一](R616-CLANG-FRONTEND-PERF-2026-11-17.md)

---

## 0. 这一轮的三件事

| # | 事情 | 结果 |
|---|---|---|
| 0 | **回答「10k 行源文件的 AST JSON 有多大」**（用户提问） | 规模由 **AST 节点数**决定，不是行数；同样 10k 行，**0.85 MB（C++ 模板）～ 9.88 MB（声明密集 C）**，典型 dense C **7.5 MB**；堆是 12.7× ⇒ **~96 MB/TU** |
| B1 | **TAC builder 的 `*p = v` 左值路径**（R616 遗留第 5 项） | 旧形状多一层解引用 → 新形状 `*(p_0) = v_0`；CDT + Clang **两个后端都修**，逐指令对拍 6/6 |
| B3 | **取地址内存模型**（R616 遗留第 5 项） | 新增 `AddressCells`；Juliet `CWE805_struct_*` 的「同一函数内双指针」变体从 **0 条发现**变成能报 |

**指标（PRE = 本地仓库里 R616 的旧 jar 字节；POST = 当前工作树）**：

| CWE | TP | FP | FN | TN |
|---|---:|---:|---:|---:|
| CWE-121 | 2,405 → **2,425** (+20) | 1,040 → 1,040 (**0**) | 4,301 → **4,281** (−20) | 5,666 → 5,666 (0) |
| CWE-122 | 2,399 → **2,419** (+20) | 950 → 950 (**0**) | 4,139 → **4,119** (−20) | 5,588 → 5,588 (0) |
| CWE-457 | 420 → 420 (0) | 131 → 131 (0) | 509 → 509 (0) | 798 → 798 (0) |

**净效果：+40 TP，0 FP，−40 FN，TN 不变。**
（R615/R616 文档写的「回补 62 个 FN」**不成立** —— 实际回补 20+20，
剩下的缺口是**跨函数的 bound 传播**，不是取地址模型。见 §4.2 / §5。）

---

## 1. 问题一：10k 行源文件的 AST JSON 有多大？

### 1.1 结论先行

**AST JSON 的大小由 AST 节点数决定，不由行数决定。** 同样 10k 行，
五个口径（语料平均 + 四类合成场景）相差 **11.6 倍**（0.85 MB ～ 9.88 MB）：

| 口径 | 行数 | 源码字节 | AST JSON 字节 | B/行 | 源码→AST | Gson 堆 |
|---|---:|---:|---:|---:|---:|---:|
| **curl 语料平均**（拟合外推） | 10,000 | — | **1,889,526** | 189 | — | **22.9 MB** |
| **C++ 模板 / 继承 / STL** | 10,035 | 228,328 | **848,712** | 85 | 3.7× | 10.8 MB |
| **巨型字符串表** | 10,001 | 607,780 | **5,121,287** | 512 | 8.4× | 65.0 MB |
| **dense C**（表达式密集） | 10,017 | 236,829 | **7,532,135** | 752 | **31.8×** | **95.7 MB** |
| **声明密集 C** | 10,002 | 458,286 | **9,880,170** | 988 | 21.6× | **125.4 MB** |

三句话版本：

1. **每个声明行约 1 KB，每个表达式行约 0.5–0.8 KB。** 「声明密集」是最坏情况
   （988 B/行），因为每个声明都带一个完整的类型描述。
2. **C++ 模板反而最省**（85 B/行）：模板体不在 AST 里被逐字展开，STL 头文件
   只贡献被引用到的少量声明。
3. **字符串表最特殊**（512 B/行，源码 8.4×）：源码体积大但 AST 节点少 ——
   一条 10 KB 的字符串字面量在 AST 里只是一个字符串常量节点。

⇒ **要回答「10k 行的源文件，AST JSON 有多大」，必须先问「什么样的 10k 行」。**
语料平均是 1.8 MB，最坏情况是 9.9 MB。

### 1.2 curl 语料回归（真实工程，198 TU）

```
源码：155,059 行 / 4,969,790 B
AST： 42,436,961 B  → 8.54×，273.7 B/行
线性拟合： ast_bytes ≈ 181.8 × lines + 71,992
```

按拟合式外推（**语料平均**口径）：

| 行数 | AST JSON | Gson 堆（12.7×） |
|---:|---:|---:|
| 1,000 | 0.24 MB | 3.1 MB |
| 5,000 | 0.94 MB | 11.9 MB |
| **10,000** | **1.80 MB** | **22.9 MB** |
| 20,000 | 3.54 MB | 44.9 MB |
| 50,000 | 8.74 MB | 110.9 MB |

极值：

| 文件 | 行数 | AST JSON | B/行 | 源码→AST |
|---|---:|---:|---:|---:|
| `url.c` | 4,298 | 2,094,665 | 487 | **15.6×** |
| `tool_hugehelp.c` | 11,377 | 843,325 | **74** | 1.33× |
| `openssl.c` / `libssh2.c` / `libssh.c` | 数千 | **208** | ~0 | — |

最后一行值得单独说：**AST JSON 只含主文件的声明**。R616 把 worker 的
record 布局改成按需收割之后，include 进来的系统头**不再**出现在 AST 里
（这正是 R616 那 −82% JSON 体积的来源）。纯转发头文件的 TU 现在只要 **208 B**，
`CurlTests.c`（566 行）只要 **135 B**。

⇒ **「10k 行 = 1.8 MB」是语料平均口径；最坏情况见 §1.3。**

### 1.3 为什么「行数」不是决定因素

AST JSON 的体积 ≈ **节点数 × 每节点的描述长度**。而：

- 一行可能只有 1 个节点（`x++;`）；
- 也可能有 50 个节点（一行 20 个参数的函数声明 + 默认值 + 属性）；
- C++ 模板实例化在**语义**上爆炸，但 libclang 的 AST 只保留**语法**节点。

所以任何「按行数估大小」的公式都只能给出数量级。拟合式
`181.8 × lines + 71,992` 在 curl 上残差很小，是因为 curl 的代码风格均匀；
遇到声明密集的生成代码，同样的行数要多花 **5 倍**空间（比语料平均），
遇到 C++ 模板则只要 **1/11**（0.85 MB vs 9.88 MB）。

### 1.4 内存与耗时（这是真正要关心的）

| 项 | 数值 | 依据 |
|---|---|---|
| Gson 树内存 / JSON 字节 | **12.7×** | cookie.c：1,518 KB JSON → 19.4 MB 堆 |
| 10k 行 dense C 的 AST 堆 | **≈ 96 MB / TU** | 7.53 MB × 12.7 |
| 10k 行 声明密集 C 的 AST 堆 | **≈ 125 MB / TU** | 9.88 MB × 12.7 |
| 8 个 sidecar 并发的峰值 | **≈ 770 MB**（dense C）/ **≈ 1.0 GB**（声明密集） | 96 MB × 8 / 125 MB × 8 |
| 10k 行 dense C：解析 + AST 构建 | **≈ 13–17 s** | 两次实测 12.6 s / 16.1 s（机器负载波动） |

⇒ **AST JSON 本身不是瓶颈，堆才是。** 12.7× 的放大系数意味着 JSON 越小，
堆越小；而 JSON 越小又取决于「不要把 include 进来的头塞进 AST」。
这两条都是 R616 已经做完的事。

### 1.5 这不改变 R616 的结论

R616 的结论是「JSON 线格式只占前端管线 1.0% 的时间，可以保留；不要急着换
JNI」。本轮的数据**支持**它，而且补上了一个之前没有量化的问题：

> 如果哪天要把 AST JSON 换成 JNI 直传，**收益不在时间上，在堆上** ——
> 12.7× 的 JSON 放大系数消失了。但代价是 R616 §2.5 算出来的那 900 行语义翻译
> 要改写成 JNI 调用。

---

## 2. 问题二：`*p = v` 的左值路径（R617-B1 / B2）

### 2.1 旧形状（多了一层解引用）

`ExpressionTranslator.translateAssign` 的左值分支把**右值**翻译复用到了左值上：

```java
if (lhs instanceof IASTUnaryExpression un && (un.getOperator() == op_star || ...)) {
    TacOperand l = translate(lhs);          // ← 右值翻译，产出一次 Load
    TacOperand.TacVar tmp = ctx.freshVersion("deref_assign", type);
    ctx.emit(new TacInstruction.Assign(tmp, l));
    ctx.emit(new TacInstruction.Store(tmp, r));   // ← 于是多解引用了一层
}
```

实测（CDT 后端）：

```tac
deref_0 = *(p_0)
deref_assign_0 = deref_0
*(deref_assign_0) = v_0          ← 应当是 *(p_0) = v_0
```

**Clang 后端更糟**：此前**整条写入被丢弃**，只剩

```tac
assign_0 = v_0                    ← 没有任何 Store
```

### 2.2 新形状

```tac
*(p_0) = v_0
```

store 的目标就是**指针本身**。三个直接后果：

1. **跨函数摘要能点名被写穿的指针。** 旧形状的 summary 里只有
   `deref` / `deref_assign` 这种中间名，caller 根本没有这种变量；要还原成
   `p` 需要一步当时并不存在的 points-to 反查。新形状下 summary 直接写
   `modifies = {p}`。
2. **取地址内存模型有了落点**（见 §3）：`*(p) = v` 的地址操作数就是 `p`，
   于是「p 指向谁」这个问题第一次有了答案。
3. **Clang 后端与 CDT 后端形状一致** ⇒ 逐指令对拍可以覆盖这个构造。

### 2.3 改动清单

| 文件 | 改动 |
|---|---|
| `fathom-tac/.../translate/ExpressionTranslator.java` | `translateAssign` 的 `op_star` / `op_amper` 分支：`ctx.store(translate(un.getOperand()), r)`（`op_amper` 保持旧语义 `translate(lhs)`） |
| `fathom-clang/.../translate/ClangTranslator.java` | `assignment()` 新增 `"Un"` + `op=="*"` 分支 ⇒ `ctx.store(expression(lhsNode.node("operand")), rhs)` |
| `fathom-clang/src/test/resources/.../parity.c` | 新增 `write_through` / `read_through`，让对拍覆盖该构造 |
| `fathom-tac/src/test/.../R617DerefAssignTest.java` | **新增**，5 用例 |
| `fathom-dfa/src/test/.../R460SummaryTest.java` | 断言从 `modifies.contains("deref") \|\| contains("deref_assign")` 改为 **`modifies.contains("x")`** |

### 2.4 门禁

`R617DerefAssignTest`（fathom-tac，5 用例）断言的是**不变量**，不是数量上界：

- store 的目标是**指针本身**（不是 `deref_assign` 中间量）；
- TAC 里**不存在** `deref_assign` 这个名字；
- 读侧仍然是 Load（`*p` 作右值不变）；
- 字段写 / 数组写不受影响；
- 局部指针 `q` 仍然经 `q` 存储。

**变异测试**（证明门禁非空）：把实现退回旧形状 ⇒ 3 个用例红
（`expected: <p> but was: <deref_assign>` / `expected: <q> but was: <deref_assign>` /
`deref_assign_0 = deref_0`），maven exit=1，文件自动恢复且逐字节一致。

**两后端对拍**：`ClangBackendParityTest` **6/6 绿**（含新增的 `*p = v`）。
注意对拍必须 `-pl fathom-tac,fathom-clang` **两个模块同一个 reactor** ——
只带 `fathom-clang` 会拿到本地仓库里的旧 `fathom-tac` jar。

---

## 3. 问题三：取地址内存模型（R617-B3）

### 3.1 缺的是什么

R607 之后，`&x` 在 TAC 里是 `TacConst(AddressOf("x",""))` —— **对象名是显式的**。
但只有**生产侧**被理解了（taint checker 会把 `&data` 解析成 `data`），
**消费侧**没人用：

- `p = &x` 之后的 `p` 只是一个不透明的指针；
- `*p` 读不到 `x`；
- `*p = v` 写不到 `x`。

⇒ 「取地址的局部变量」这个能力**从来没有真正落地**。

### 3.2 代价有多大：Juliet 的 `CWE805_struct_*` 家族

这个家族是 Juliet 的 **Flow Variant 32/41/44/45/51「同一函数内两个指针指向同一值」**：

```c
twoIntsStruct  *data;                 /* 外层局部变量 */
twoIntsStruct **dataPtr1 = &data;
twoIntsStruct **dataPtr2 = &data;
{
    twoIntsStruct *data = *dataPtr1;  /* 读外层 data */
    data = dataBadBuffer;             /* 50 个元素的缓冲区 */
    *dataPtr1 = data;                 /* 写外层 data */
}
{
    twoIntsStruct *data = *dataPtr2;  /* 读外层 data */
    for (i = 0; i < 100; i++) data[i] = source[i];   /* ← 越界 50 元素的缓冲区 */
}
```

对应的 TAC（R617-B1 之后）：

```tac
dataPtr1_0 = &data
dataPtr2_0 = &data
call_0 = ALLOCA_0(binop_0)          // 400 字节 = 50 个元素
cast_0 = (struct twoIntsStruct*) call_0
dataBadBuffer_0 = cast_0
deref_0 = *(dataPtr1_0)
data_1 = deref_0
data_2 = dataBadBuffer_0
*(dataPtr1_0) = data_2               // ← 写 data 的格子
deref_1 = *(dataPtr2_0)
data_3 = deref_1                     // ← 读 data 的格子
...
gep_3 = gep data_3, i_4]
*(gep_3) = load_2                    // ← 越界写
```

**R617-B3 之前**，`data_3` 的 bound 解析结果是 **null（UNKNOWN）**：

```
data          type=struct twoIntsStruct{...}*  size=null  unit=BYTES
deref         type=struct twoIntsStruct{...}*  size=null  unit=UNKNOWN
```

bound 未知 ⇒ 100 元素的写进 50 元素的缓冲区**被当成合法** ⇒ **漏报**。
（对照：单指针的变体 01 里 `data` 的 bound = 400 BYTES，能报。）

### 3.3 `AddressCells`：谁的对象、谁的格子

新类 `io.github.maijunsec.fathom.dfa.analyze.AddressCells`，回答两个问题：

| 方法 | 问题 | 答案 |
|---|---|---|
| `designatedObject(addr)` | 这个地址指向**谁**的存储？ | 沿生产链（Assign / Cast / BinaryOp / GetElementPtr）下到 `AddressOf` 叶 ⇒ 对象名 |
| `cellValues(object)` | 什么东西被写进了这个**格子**？ | 所有 `Store` 中地址指向该对象的那些值 |

模型的两条规则：

```
p = &x;   ⇒  p 指向 x
d = *p;   ⇒  d 读 x 的格子
*p = v;   ⇒  x 的格子变成 v
```

配套改动 `AddressOfResolver`：

- `producerMap` **新增** `Assign` 生产者（`p = &x` 就是这么写的）——
  这是**增量**的：两个旧解析器仍然不跟 Assign，所以行为逐条不变；
- 新增 `designatedVariableFollowingAssigns` / `rootVariableFollowingAssigns`：
  「这个指针**值**指向谁」和「这个地址**指名**谁的存储」是两个不同的问题，
  只有后者需要跟 Assign。

### 3.4 `BufferSizeSummary` 的新一跳

`sizeOfInternal` 的解析链（cast → assign → **cell** → gep → phi → 类型兜底）
中间加了新的一跳 `addressCellSize`：

```
data_3  →(assign)→  deref_1  →(cell: Load 的地址指向对象 "data")
                        → cell("data") = { data_2 }     ← 由 *(dataPtr1_0) = data_2 写入
                        → data_2 →(assign)→ dataBadBuffer_0 →(cast)→ call_0
                        → 400 字节 = 50 个元素
```

**保守取向**：一个格子里有多个候选值时取**最小**的可解析 bound
（与同文件里 `phiSourceSize` 的约定一致）—— 格子可能装着小缓冲区时，
就按小缓冲区算。

### 3.5 跨函数摘要

`SummaryComputer.extractEffects` 之前把 `Store` 的地址只算作**读**
（`Store` 没有 target），于是 `void helper(int *x) { *x = 5; }` 的摘要说
「读了 x」，没说「写穿了 x」。现在：

- store 的**地址变量名**进 `modifies`（写穿的那个指针）；
- 若地址指向某个具名对象，**对象名**也进 `modifies`（调用方真正变掉的状态）。

`R460SummaryTest.summaryCapturesCalleeWrite` 的断言因此从
`modifies.contains("deref") || contains("deref_assign")` 改成
**`modifies.contains("x")`** —— 这条断言在只改 TAC builder、不改摘要时
是**不成立**的（`Store` 没有 target，`modifies` 会是空集）。

### 3.6 为什么「格子」只收 store

直接赋值 `x = v` 在 TAC 里就是 `Assign(target=x, source=v)`，x 的定义
**本来就是**那个 Assign —— 引擎里所有 def-use 链都已经看得见它。
把它再收进格子只有两个坏处：

1. 重复；
2. 更糟：**遮蔽**。C 允许在内层块里声明一个同名的新 `x`，而 TAC 给内外两者
   **同一个基名**（靠 SSA version 区分）。按名字收直接赋值，会把内层 `x`
   当成外层 `x` 的值。

而**通过指针写**没有这个歧义：`&x` 取地址时指向的是**某一个具体声明**，
存进去的值就是那个格子的内容。

---

## 4. 验收

### 4.1 门禁

| 门禁 | 模块 | 结果 |
|---|---|---|
| `R617DerefAssignTest`（新增，5 用例） | fathom-tac | **5/5 绿** |
| `R617AddressCellTest`（新增，5 用例） | fathom-dfa | **5/5 绿** |
| `R460SummaryTest`（改断言） | fathom-dfa | **3/3 绿** |
| `ClangBackendParityTest` | fathom-clang | **6/6 绿** |

`R617AddressCellTest` 断言的是不变量：

1. `p = &x` ⇒ `p` 指向 `x`；不指向任何对象的指针**不许**被编出一个答案；
2. 通过该指针的 store 落进 `x` 的格子，格子里是存进去的值；
3. **通过 `&x` 读出来的值继承「格子里东西」的 bound**（400 字节 / 50 元素）；
4. 端到端：越界写被报、界内写不报（门禁非空）；
5. 跨函数摘要点名被写穿的指针。

### 4.2 Juliet 指标（PRE / POST 对照）

**对照方法**（不是「跑两遍同一份新代码」）：PRE 的 classpath 里把本地仓库
**R616 的旧 `fathom-tac` jar** 放在 `target/classes` **前面**，JVM 实际加载的是
修复前的字节；POST 用当前工作树。已实测确认两次加载的来源不同：

```
=== PRE ===   TAC-FROM file:/D:/cache/mvn_repo/.../fathom-tac-1.0.0-SNAPSHOT.jar
=== POST ===  TAC-FROM file:/D:/.../fathom-tac/target/classes/
```

| CWE | | TP | FP | FN | TN | Precision | Recall |
|---|---|---:|---:|---:|---:|---:|---:|
| **CWE-121**（7,871 文件） | PRE | 2,405 | 1,040 | 4,301 | 5,666 | 60.2 % | 35.9 % |
| | **POST** | **2,425** | **1,040** | **4,281** | **5,666** | **60.3 %** | **36.2 %** |
| | Δ | **+20** | **0** | **−20** | **0** | +0.1 pp | +0.3 pp |
| **CWE-122**（9,630 文件） | PRE | 2,399 | 950 | 4,139 | 5,588 | 61.1 % | 36.7 % |
| | **POST** | **2,419** | **950** | **4,119** | **5,588** | **61.2 %** | **37.0 %** |
| | Δ | **+20** | **0** | **−20** | **0** | +0.1 pp | +0.3 pp |
| **CWE-457**（1,079 文件） | PRE | 420 | 131 | 509 | 798 | 65.6 % | 45.2 % |
| | **POST** | 420 | 131 | 509 | 798 | 65.6 % | 45.2 % |
| | Δ | **0** | **0** | **0** | **0** | 0 | 0 |

**读法**：

- **两个栈/堆溢出语料各 +20 TP，FP 一条不多**（1,040 / 950 都逐条不变）。
  漏报 −20，精确率/召回率同向上升。
- **CWE-457（未初始化变量）逐条不变**：那 1,079 个文件的 39 个类别
  **一个都没变** —— 说明这一轮既没有帮到它，也没有碰到它。
- 变化的类别只有 8 个（CWE-121）/ 8 个（CWE-122），**148 / 161 个类别逐条不变**；
  每一个变化都是「TP 涨、FP 不动、FN 等量下降」：

| CWE-121 类别 | PRE | POST | ΔTP | ΔFP | ΔFN |
|---|---|---|---:|---:|---:|
| `CWE805_char_alloca_` | 95/0/217/312 | 100/0/212/312 | +5 | 0 | −5 |
| `CWE805_wchar_t_alloca_` | 76/0/236/312 | 80/0/232/312 | +4 | 0 | −4 |
| `CWE131_` | 57/0/99/156 | 60/0/96/156 | +3 | 0 | −3 |
| `CWE805_int_alloca_` | 57/0/99/156 | 60/0/96/156 | +3 | 0 | −3 |
| `dest_char_alloca_` | 38/0/66/104 | 40/0/64/104 | +2 | 0 | −2 |
| `CWE193_char_alloca_` | 70/51/190/209 | 71/51/189/209 | +1 | 0 | −1 |
| `CWE805_int64_t_alloca_` | 19/0/137/156 | 20/0/136/156 | +1 | 0 | −1 |
| `CWE805_struct_alloca_` | 19/0/137/156 | 20/0/136/156 | +1 | 0 | −1 |

#### 逐变体核对：到底修好了哪几个

 Juliet 的 `CWE805_struct_alloca_loop_*` 一共 24 个 Flow Variant。逐文件跑
PRE / POST 对照（每个文件各起一个 JVM，PRE 用旧 jar）：

| 变体 | Flow Variant | PRE | POST |
|---|---|---:|---:|
| 01–18 | 基础变体（单指针） | 2 | 2（不变） |
| 31 | 「用数据的副本」 | 2 | 2（不变） |
| **32** | **「同一函数内两个指针指向同一值」** | **0** | **2 ✅** |
| 33 (C++) / 34 | 34 = 「union 的两种访问方式」 | 0 | 0 |
| 41 | 「数据作为实参传给另一个函数」 | 0 | 0 |
| 44 | 「经函数指针传给另一个函数」 | 0 | 0 |
| 45 | 「经静态全局变量传给另一个函数」 | 0 | 0 |
| 51–54 / 63–67 | 「跨源文件传参」 | 0 | 0 |

⇒ **取地址格子模型修好的是「同一函数内」的那一类**。剩下的是
**跨函数 / 跨 TU** 的那一类（41/44/45/51+）—— 它们要的是**调用方的
分配 bound 传到被调方的形参**，那是另一项能力（见 §5）。

⚠ R615 / R616 的文档里写的「这两项能回补 Juliet `CWE805_struct_*` 的 62 个 FN」
**不成立**：实际回补的是 20 个 TP（CWE-121）/ 20 个 TP（CWE-122），
其中 struct 家族各只有 +1。剩下的 62 个 FN 缺的不是取地址模型，而是
**跨函数的 bound 传播**。这个预期差本身就是本轮的一个产出。

### 4.3 变异测试（新门禁非空）

**门禁绿了不等于门禁有效。** 两处新逻辑各自退回旧实现，门禁必须立刻红。

**变异①：关掉 `BufferSizeSummary` 里的取地址格子那一跳**

```python
Long cellLen = null;          // ← 原本是 addressCellSize(v, visited)
if (cellLen != null) return cellLen;
```

```
[ERROR] Tests run: 5, Failures: 2, Errors: 0, Skipped: 0 -- in R617AddressCellTest
[ERROR]   R617AddressCellTest.loadedValueInheritsTheBoundsOfTheCellsContent:278
            a pointer loaded through &data must get a bound from the cell's content
            ==> expected: not <null>
[ERROR]   R617AddressCellTest.outOfBoundsWriteThroughTheCellIsReported:293
            element 50 of a 50-element buffer is out of bounds and must be
            reported as CWE-121 ==> expected: <true> but was: <false>
maven exit: 1  (non-zero == the gate bites)
restored, identical: True
```

**变异②：让 store 不再点名它写穿的指针**

```
[ERROR] Tests run: 3, Failures: 1, Errors: 0, Skipped: 0 -- in R460SummaryTest
[ERROR]   R460SummaryTest.summaryCapturesCalleeWrite:73
            summary.modifies should contain 'x' (the pointer written through);
            got [] ==> expected: <true> but was: <false>
maven exit: 1  (non-zero == the gate bites)
restored, identical: True
```

两次变异都用 Python 脚本自动完成「改 → 跑 → 还原」，还原后**逐字节一致**
（`restored, identical: True`）。

> 踩过的坑：第一版变异脚本把 `-pl fathom-tac fathom-clang fathom-dfa` 写成了
> 三个参数，`mvn` 把后两个当成生命周期阶段 ⇒ **命令本身失败**，exit 也是 1，
> 但门禁其实根本没跑。**「exit=1」不等于「门禁咬住了」** —— 必须同时看
> surefire 的 `Tests run: … Failures: N` 行。


### 4.4 全工程回归

`mvn -o test`（全 10 个模块，单构建、无并发）：

```
[INFO] fathom ............................................. SUCCESS [  0.030 s]
[INFO] fathom-rules ....................................... SUCCESS [  8.372 s]
[INFO] fathom-parser ...................................... SUCCESS [ 10.544 s]
[INFO] fathom-tac ......................................... SUCCESS [  9.142 s]
[INFO] fathom-clang ....................................... SUCCESS [ 25.985 s]
[INFO] fathom-reporter .................................... SUCCESS [  0.078 s]
[INFO] fathom-dfa ......................................... SUCCESS [07:47 min]
[INFO] fathom-style ....................................... SUCCESS [  5.952 s]
[INFO] fathom-main ........................................ SUCCESS [ 25.617 s]
[INFO] fathom-agent ....................................... SUCCESS [  8.729 s]
[INFO] BUILD SUCCESS
[INFO] Total time:  09:22 min
```

| 模块 | R616 | **R617** | Δ |
|---|---:|---:|---:|
| fathom-rules | 36 | 36 | 0 |
| fathom-parser | 41 | 41 | 0 |
| **fathom-tac** | 290 | **295** | **+5**（`R617DerefAssignTest`） |
| fathom-clang | 48 | 48 | 0 |
| **fathom-dfa** | 1211 | **1216** | **+5**（`R617AddressCellTest`） |
| fathom-style | 42 | 42 | 0 |
| fathom-main | 62 | 62 | 0 |
| fathom-agent | 17 | 17 | 0 |

**0 失败 / 0 错误 / 5 跳过**（跳过的是 R616 就有的那 5 个）。

`mvn -o install`：10 个模块全部装入 `D:\cache\mvn_repo`；
已校验安装的 `fathom-dfa` jar 里有 `io/github/maijunsec/fathom/dfa/analyze/AddressCells.class`，
且与 `target/classes` **逐字节相同**（sha256 `a193b00375a518a4…`）。

---

## 5. 遗留（本轮不做）

0. **【下轮 R618，首选】跨函数的 bound 传播** —— 这是 `CWE805_struct_*`
   剩下的 FN 的真正缺口。Juliet 的变体 41/44/45/51+ 都是「调用方把
   `data`（指向 50 元素的缓冲区）传给另一个函数，被调方里
   `data[i] = source[i]` 越界」。被调方只看到形参 `data`，看不到调用方的
   `ALLOCA(50*sizeof(S))` ⇒ bound 无解。
   基础设施是有的：`SummaryComputer` 已经在算「被调方改了谁」，
   `SummaryApplicator` 已经能按名字把摘要效果套回调用方
   （`summary.modifies.contains(v.name())`），而 Juliet 的形参名与调用方的
   变量名**恰好同名**（都叫 `data`）。缺的是把「调用方的**分配大小**」
   传给被调方形参的那一段。
1. **CWE-476 的重复上报次数与位置不确定**（R616 起挂账）：同一处发现有时报 1 次
   有时报 4 次 ⇒ 任何端到端差分都无法归因。下轮应把去重/定位做成确定的，
   并给「两次 SARIF 逐条相同」立门禁。
2. **`enum` 被 `encode_record_type` 当成 record**：TAC 形状没变，但类型保真度是错的
   （应该是 `TacType.Enum` 而不是 `TacType.Struct`）。修它会改 TAC ⇒ 单独一轮。
3. **CDT 两处降级**：`sizeof(typedef)` 占位；`decl-spec` 认不出 `long` / `struct`。
4. **影子变量的名字歧义**：`AddressCells` 按**名字**关联对象与格子，
   内外同名变量会撞。Juliet 的模式里正好有内层 `data` 遮蔽外层 `data`，
   幸好「格子只收 store」这条规则让它们不互相污染。
   要彻底解决需要 `AddressOf` 带上 SSA version（IR 改动）。
5. **格子模型不是流敏感的**：一个函数里多次写同一个格子时，取的是所有候选里
   最小的 bound，不是「最后一次写入」。
6. **union 的两种访问方式**（Juliet 变体 34）需要 union 的内存模型，
   取地址格子模型帮不上。
7. **R615 / R616 文档里的「62 个 FN」预期不成立**（见 §4.2 末尾）——
   实际回补 20 + 20 个 TP。预期本身要改掉，否则下轮会按错误的靶子做。

---

## 6. 复现命令

```powershell
$env:MAVEN_OPTS='-Xmx3g'
$root='D:\work\workspace\idea\engine\Fathom'
$tmp='C:\Users\maijun\AppData\Local\Temp\fathom-tac-eval'

# 门禁（注意：fathom-tac 与 fathom-clang 必须同一个 reactor）
& 'D:\development\apache-maven-3.9.1\bin\mvn.cmd' -o -f "$root\pom.xml" `
    -pl fathom-tac,fathom-clang,fathom-dfa test `
    '-Dtest=R617DerefAssignTest,R617AddressCellTest,R460SummaryTest' `
    '-Dsurefire.failIfNoSpecifiedTests=false'

# 变异测试
& "$root\.venv-clang\Scripts\python.exe" "$tmp\r617\mutation_check.py"   # B1
& "$root\.venv-clang\Scripts\python.exe" "$tmp\r617\mutation_cell.py"    # B3

# Juliet 指标（PRE 必须用本地仓库旧 jar，且必须在 mvn install 之前）
& powershell -NoProfile -ExecutionPolicy Bypass -File "$tmp\r617\juliet_ab.ps1" Cwe121 PRE
& powershell -NoProfile -ExecutionPolicy Bypass -File "$tmp\r617\juliet_ab.ps1" Cwe121 POST

# 单文件探针（CWE805_struct 双指针变体）
$jdk='D:\development\jdk-25.0.1\bin'
$cp=(Get-Content "$tmp\r615\cp.txt" -Raw).Trim()
$full="$root\fathom-dfa\target\test-classes;$root\fathom-dfa\target\classes;$root\fathom-clang\target\classes;$root\fathom-tac\target\classes;$root\fathom-parser\target\classes;$root\fathom-reporter\target\classes;$root\fathom-rules\target\classes;$cp"
& "$jdk\java.exe" -cp "$tmp\r615\cls;$full" io.github.maijunsec.fathom.dfa.checkers.ProbeOne `
    'D:\work\tools\testcase\Juliet_Test_Suite_v1.3_for_C_Cpp-master\C\testcases\CWE121_Stack_Based_Buffer_Overflow\s04\CWE121_Stack_Based_Buffer_Overflow__CWE805_struct_alloca_loop_32.c'

# 10k 行 AST JSON 规模
& "$root\.venv-clang\Scripts\python.exe" "$tmp\r617_synth.py"
& "$root\.venv-clang\Scripts\python.exe" "$tmp\r617_ast_size.py"
```

> ⚠ 同一个模块上**绝不**并发跑两个 Maven 构建。
> ⚠ 「修复前」对照**必须**在 `mvn install` 覆盖本地仓库 jar 之前做。
