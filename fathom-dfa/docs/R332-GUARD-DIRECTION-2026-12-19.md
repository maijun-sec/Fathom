# R332 窄的空指针检查器：认检查的时候不问「这条检查管哪一段」

## 1. 这一轮改了什么

R331 留下的靶子正指着这个缺口：

> `if (p == NULL) { char c = *p; }` 里的解引用在**空的那一侧**，
> 检查不覆盖它 —— 宽侧（`NullPtrDereference`）已经能报，窄侧
> （`NullPointerDereferenceNarrow`）不能。

窄侧只报**读**（`Load` / `GEP` / `MemberLoad` / `ExtractValue`），
所以探针的形状必须写成 `char c = *p;`，不是 `*p = 1;`。

### 1.1 探针实测（8 个形状，`tmp/r332/probe/Shapes332c.java`）

| 形状 | 宽侧 | 窄侧（R332 前） | 窄侧（R332 后） |
|---|---|---|---|
| 1. `if (p == NULL) { c = *p; }` —— 读在**空的那一侧** | 报 | **不报** ✘ | **报** ✔ |
| 2. `if (p != NULL) { c = *p; }` —— 读在另一侧 | 不报 | 不报 ✔ | 不报 ✔ |
| 3. `if (NULL == p) { c = *p; }` —— 常量在左边 | 报 | **不报** ✘ | **报** ✔ |
| 4. `if (p == NULL) { } else { c = *p; }` —— else 侧安全 | 不报 | 不报 ✔ | 不报 ✔ |
| 5. `if (q == NULL) { c = *p; }` —— 检查的是**别的**指针 | 报 | 报 ✔ | 报 ✔ |
| 6. `if (p == NULL) { c = *q; }` —— 读的是**别的**指针 | 报 | 报 ✔ | 报 ✔ |
| 7. 没有任何检查（对照） | 报 | 报 ✔ | 报 ✔ |
| 8. `if (p == NULL) { exit(-1); }` —— 正确的守卫 | 不报 | 不报 ✔ | 不报 ✔ |

⇒ 旧侧在形状 1 / 3 上**漏报**；R332 之后，窄侧与宽侧在这 8 个形状上
**逐个一致**。

### 1.2 第二条路：检查在读的**后面**（`tmp/r332/probe/Shapes332d.java`）

窄侧还有**第二个**读取器，专门看「同一个块里的检查」：

| 形状 | 宽侧 | 窄侧（R332 前） | 窄侧（R332 后） |
|---|---|---|---|
| 1. `char c = *p; if (p == NULL) { exit(-1); }` | 报 | **不报** ✘ | **报** ✔ |
| 2. `char c = *p; if (p != NULL) { exit(-1); }` | 报 | **不报** ✘ | **报** ✔ |
| 3. `char c = *p; if (p == NULL) { }` | 报 | **不报** ✘ | **报** ✔ |
| 4. `if (p == NULL) { exit(-1); } char c = *p;` —— 读在检查**之后** | 不报 | 不报 ✔ | 不报 ✔ |

---

## 2. 缺口：一条检查要说清它覆盖的是哪一段

### 2.1 方向：一个比较的两侧说的是相反的话

窄侧把一条 guard **记在比较的两个目标块上**，而且**把 `==` 和 `!=` 当同一件事**
（旧代码的注释原文：「record a NullGuard on BOTH the trueLabel and the
falseLabel target … the consumer (S2) treats both as null-guards」）。

| 写法 | 真分支 | 假分支 |
|---|---|---|
| `p == NULL` | 指针**是** null | 指针**不是** null |
| `p != NULL` | 指针**不是** null | 指针**是** null |

⇒ 修法：guard 带上**它在哪一侧成立**这个事实
（`NullGuard.ptr, NullGuard.op, NullGuard.nullOnBranch`），
`nullOnBranch = (op == EQ) == isTrueBranch`。
消费处只在「该分支上指针**不是** null」时才算被守住。

### 2.2 顺序：Branch 是块的终结指令

`TacCfgBuilder` 把**最后一条**指令当终结指令（源码注释：「For every block the
builder looks at its terminator (last instruction)」）⇒ **同一个块里的分支在
该块所有指令之后跑**。

⇒ 所以「同一个块里的检查」**覆盖不到同一个块里的读**：

```c
char c = *p;            /* 读 */
if (p == NULL) { ... }  /* 检查 —— 太晚了 */
```

旧的 S1 恰恰是「这个块里有针对这个指针的检查就压制」⇒ 它**恒为错的压制**。

⇒ 修法：**删掉 S1**，只留「前置块的分支」这一个读取器（S2）。
一个形状一个读取器；S2 现在带着方向。

### 2.3 宽侧早就会问方向

宽侧 `NullPtrDereferenceChecker` 的 `nullVarNames` / `safeByBlock`
**本来就是方向敏感的**（`EQ` 的假侧、`NE` 的真侧才记成安全）。
窄侧是**漂移的那一份** —— 这正是「一个形状一个读者」的代价：
共享了判据（`SafeVarAnalysis.isNullConstant`，R329），
却各算各的**事实**（空指针在哪一侧）。

---

## 3. 测量

### 3.1 矩阵（第十九版，4 格 / 8 例）

矩阵：**178 格**（第十九版新增 4 格 / 8 例）。

| 格 | 报告半边 | 安静半边 | 旧侧 |
|---|---|---|---|
| `c476-r332-null-side` | 1 ✔ | 0 ✔ | ✘ |
| `c476-r332-constant-left` | 1 ✔ | 0 ✔ | ✘ |
| `c476-r332-read-before-check` | 1 ✔ | 0 ✔ | ✘ |
| `c476-r332-other-pointer` | 1 ✔ | 0 ✔ | ✔ |

旧侧**恰好三处红**：`c476-r332-null-side-report`、
`c476-r332-constant-left-report`、`c476-r332-read-before-check-report`
—— 三条都是「该报不报」。
`c476-r332-other-pointer` 在旧侧就绿（那是「不能变坏」的一格，
钉住这次改动没有把「检查的是别的指针」这一形状弄坏）。

### 3.2 语料抽样（19 文件 / 8 家族）

只抽**原理上会动的**家族（CWE-476 是本轮的形状、CWE-690 是空返回）
与跨家族的对照（CWE-121 / 122 / 467 / 415 / 457 / 78）。

**old=287 → new=291，added=4 / removed=0** —— 19 个文件里 **4 个动了**
（CWE-476 的 `null_check_after_deref` × 2 与 `deref_after_check` × 2），
其余 **15 个逐条相同**。

新增的 4 条全是 `NULL_POINTER_DEREFERENCE_NARROW`（规则 UUID
`d4e5f6a7-b8c9-0123-defa-456789012345`），**全部落在坏侧函数上**
（§3.3 的逐侧计数里，这 4 个文件正是「坏侧新报出来」的那几个）
⇒ **4 条都是真阳性**。

抽样是**变体感知**的：CWE-476 家族有十几个变体（`binary_if` / `char` /
`int` / `long` / `struct` / `wchar_t` / `class_*` / `deref_after_check` /
`null_check_after_deref`），按文件名字典序取前 N 个**只会**拿到
`binary_if` —— 那是 R329 已经钉过的形状。⇒ 取样按变体铺开。

### 3.3 CWE-476 家族测量（窄检查器单独跑）

窄检查器**单独**跑 CWE-476 家族的 16 个文件（覆盖 6 个变体；
家族共 532 个文件），**逐侧**计数（一个文件一个坏侧一个好侧）：

| | TP | FP | FN | TN |
|---|---|---|---|---|
| 旧侧（HEAD `8c8af54`） | 8 | 9 | 8 | 7 |
| **新侧（工作树）** | **16** | 9 | **0** | 7 |

⇒ **TP +8 / FP ±0 / FN −8** —— 16 个坏侧**全部**被报出来。

新报出来的 8 个坏侧正是本轮的两个形状：

| 变体 | 坏侧的形状 | 旧侧 | 新侧 |
|---|---|---|---|
| `deref_after_check` | `if (p == NULL) { printIntLine(*p); }` —— 读在 **NULL 侧** | 不报 | **报** |
| `null_check_after_deref` | `*p = 5; printIntLine(*p); if (p != NULL) { … }` —— 读在**检查之前** | 不报 | **报** |

**FP 仍是 9，一条没多**：那 9 个是**既有**的账 —— 窄检查器在好侧上
报的 `goodG2B` / `goodB2G`（`data[0]` 的地址是 GEP 的结果，而 guard
挂在**基址** `data` 上；窄检查器不会沿着这一步去找基址）。
本轮没有动它 —— 那是**另一条路径**（guard 要沿着「地方」传下去），
记在下一轮的靶子里。

### 3.4 单元测试

新增 3 条（`NullPointerDereferenceNarrowCheckerTest`）：
读在 NULL 侧（报）、读在检查之前（报）、检查的是别的指针（报）。
旧侧**恰好两处红**（前两条；第三条旧侧本来就绿）。

### 3.5 旧侧构造与模块套件

这一轮**只改了检查器**（IR 没动）⇒ 旧侧是 **HEAD 的 1 个文件**
（`NullPointerDereferenceNarrowChecker`）编进新树的副本。
两棵树的 class 差异 **2 个**（外层类 + 内部 record，`build_old_side.py` 会核对）。

| | 找到 | 跳过 | 成功 | 失败 |
|---|---|---|---|---|
| 新侧（工作树） | 2320 | 3 | 2314 | **0** |
| 旧侧（HEAD `8c8af54`） | 2320 | 3 | 2308 | **6** |

旧侧那 6 处红**全部**落在 R332 的新能力上
（2 条单测 + 1 条矩阵绿测试 + 3 条矩阵报告半边）。

### 3.6 mini-case 库存与门禁

mini-case 库存：

| | cases | as-expected | known-gaps | known-false-positives |
|---|---|---|---|---|
| R331 的基线 | 884 | 847 | 30 | 7 |
| **本轮** | 892 | 855 | 30 | 7 |

+8 = 第十九版的 4 格 × 2 半边，**缺口与误报数不变**。

`python fathom-dfa/scripts/r270_mini_case_gate.py` ⇒ **GATE PASSED**
（基线已刷新：892 / 855 / 30 / 7）。

### 3.7 全仓编译

`mvn.cmd -o -f pom.xml test-compile` ⇒ **BUILD SUCCESS**（全仓 10 个模块）。

---

## 4. 下一轮的靶子

1. **前端 `sizeof(<指针类型>)` 大小算错**：`sizeof(char *)` 被算成 1
   （走类型 id 路径 `tryEvaluateTypeIdSizeof`，没带 sizeof 标记）——
   R330 的事实只挂在 `SIZEOF` 运算上，类型 id 那条路没挂。
2. **分配族再问一层**：`int *q = malloc(sizeof(p))`（`p` 是 `char *`）
   分配的是 4 字节还是 1 字节 —— 本轮试过，判定**逐位相同**，已回退。
3. **CWE-191 / 404 / 338 家族「该出的规则没出」**；
   121/122 缓冲溢出、23/36、457/761/787/788、资源泄漏、并发、MISRA、
   符号执行、性能方向。
4. **窄侧还没跟宽侧对齐**：宽侧能报「跨过程传进来的空指针」，
   窄侧的 S5（public-API 抑制）仍然会把单指针形参的形状压掉。
5. **guard 要沿着「地方」传下去**：窄检查器在好侧上报 data[0] ——
   地址是 GEP 的结果，而 guard 挂在**基址** data 上，窄检查器不会
   沿着这一步去找基址。CWE-476 家族 16 个样本里的 **9 个误报全是这一条**
   （goodG2B / goodB2G）。这是**另一条路径**（不是方向），
   单独一轮做。
