# R302: 指向分析这一列（以 CWE-476 为主）与「null 活在地方里」

## 1. 这一轮要做什么

R301 把「漏洞类 × 分析能力」写成了矩阵，并留下了两个方向：

- 矩阵**外面**：把矩阵从 28 格扩到更宽（下一靶子是 CWE-121/122「分配大小 vs 写入长度」）；
- 矩阵**里面**：把某一列填厚。

用户这一轮明确点了第二件事：**空指针场景很重视指向分析，这部分也纳入进来**。

理由也写在代码里：空指针这个问题问的是**对象**，不是名字。一个 `char *` 变量是不是空，
取决于它指向的那个地方；把「null」记在一串**名字**上，就看不见活在**地方**里的 null。

所以这一轮做两件事：

1. 把**指向分析这一列**补齐成永久用例（11 格，每格「会报 + 安静」各一）；
2. 修掉这一列里**空指针类**的三个缺口和一个误报。

## 2. 基线：指向分析列（HEAD = `ac2afa3`）

探针 `tmp/r302/ProbeR302PointsTo.java`（14 个形状，走 `MiniCases.run`，
与永久套件同一条测量路径）。基线用 `tmp/r301/cp_new`（就是 `ac2afa3` 的引擎）。

| 形状 | 家族 | 形状 | HEAD | R302 |
|---|---|---|---|---|
| `null-pt-copy` | CWE-476 | null 经一份拷贝 | 1 | 1 |
| `null-pt-deref` | CWE-476 | null 从指针的地址里读回来 | **0** | **1** |
| `null-pt-member` | CWE-476 | null 在结构体成员里 | **0** | **1** |
| `null-pt-element` | CWE-476 | null 在数组元素里 | **0** | **1** |
| `null-pt-cross-proc` | CWE-476 | null 经拷贝进同 TU 的 helper | 2 | 2 |
| `null-pt-cross-file` | CWE-476 | helper 在另一个 TU | 2 | 2 |
| `null-pt-domain` | CWE-476 | 两个调用方：一个 null，一个有效 | **3** | **2** |
| `null-pt-good-only` | CWE-476 | 只有有效指针（经拷贝） | 0 | 0 |
| `null-pt-good-only-nocopy` | CWE-476 | 只有有效指针（不拷贝） | 0 | 0 |
| `dfree-pt-copy` | CWE-415 | 同一块缓冲区经拷贝释放两次 | **0** | **0**（缺口，见 §7） |
| `dfree-pt-cross-proc` | CWE-415 | helper 释放拷贝、调用方释放原件 | **0** | **0**（缺口，见 §7） |
| `oob-pt-cross-proc` | CWE-119 | 太小的缓冲区经指针交出去 | 1 | 1 |
| `int-pt-cross-proc` | CWE-190 | 溢出的值经指针传 | 1 | 1 |
| `taint-pt-cross-proc` | CWE-78 | 污点缓冲区经指针进 helper | 1 | 1 |

⇒ **14 个形状里 7 个有发现**。缺口分两类：**空指针的 3 个漏报 + 1 个误报**，
和**重复释放的 2 个漏报**。

## 3. 断点定位：先量出来，再改

### 3.1 三个缺口：null 活在地方里

空指针检查器的 null 集是**按名字**记的（`nullVarNames: Map<TacFunction, Set<String>>`，
键是变量的**裸名** `dst.name()`）。它能看见的形状只有「一个名字的值是 null」：

- `Assign(x = 0)` ⇒ `x` 是 null；
- `Assign(x = y)` / `Cast(x = (T)y)` / `GEP(x = base, k)` ⇒ 从 null 名字传播；
- `Call(x = f())` 且 `f` 返回 0 ⇒ `x` 是 null。

**null 住在别的地方时，它看不见**。三个缺口各自是三种 TAC 形状
（`tmp/r302/pt_deref.c` / `pt_member.c` / `pt_element.c`，用
`tmp/r302/run_tac.py` 打的 TAC）：

```
/* null-pt-deref：null 在「指针的地址」后面 */
p_0 = 0
pp_0 = &p            ← &p 是一个带 AddressOf 载荷的 TacConst
deref_0 = *(pp_0)    ← 从 &p 指的那个槽里读
q_0 = deref_0
*(q_0) = 'x'         ← 该报

/* null-pt-member：null 在结构体成员里 */
s_0 = alloca struct r302_s{char* p}, s
s_1 = insertvalue s_0, 0, 0   ← 成员 ordinal 0 写入 null
field_0 = extractvalue s_1, 0  ← 从成员 ordinal 0 读回来
*(field_0) = 'x'                ← 该报

/* null-pt-element：null 在数组元素里 */
a_0 = alloca char*[2], a
gep_0 = gep a_0, 0
*(gep_0) = 0                    ← 单元 (a, 0) 写入 null
gep_1 = gep a_0, 0
load_0 = *(gep_1)               ← 从单元 (a, 0) 读回来
*(load_0) = 'x'                 ← 该报
```

三种形状的共同点是：**读回 null 的那一侧，和写进 null 的那一侧，必须说出同一个地方。**
这正是难点，也是 AGENTS.md 里那条「同一个形状只留一份 reader」的规矩所指。

### 3.2 一个误报：名字不是对象

`null-pt-domain` 报了 3 条，其中一条落在**好**的调用方上。用改名实验定位
（`tmp/r302/ProbeR302DomainFp.java`）：

| 变体 | 改了什么 | 条数 |
|---|---|---|
| v0 | 原样 | 3（多出的一条在好侧） |
| v1 | 好调用方的局部改名 | **2** |
| v2 | 被调方的形参改名 | 3 |
| v3 | 坏调用方的局部改名 | **2** |
| v4 | 坏调用方不拷贝 | 3 |
| v5 | 坏调用方的函数改名 | 3 |

⇒ 只有**两个调用方的局部同名**时才会多出来。把每函数的 null 集读出来
（`tmp/r302/ProbeR302NullSets.java`，反射读检查器的私有表）：

```
r302_bad  -> [p, q]
r302_touch-> [p]
r302_good -> [q]     ← 好侧为什么有 q？
```

原因在 `ensureNullGlobalsBuilt`：它扫遍**所有函数**，把「被赋成 null 的变量」的**名字**
收进一个全局集合；随后每个函数再把「赋值自这个名字集合里的名字」的局部也当成 null。
`r302_bad` 的局部 `p` 进了那个集合，`r302_good` 的局部 `p` 于是也进了 null 集 ——
**两个函数的局部是同一个名字，但不是同一个对象**。

这正是 R296 已经写下的那条：**名字不是对象，作用域键才带链接性**。修法不是再发明一套键，
而是复用污点侧已经在用的 `GlobalVarScopes`（AGENTS.md：*reuse the taint side's keys*）。

### 3.3 修的过程中抓到的两个自伤

第一版实现把模型的结论**连同种子一起**传播（Cast / Assign / GEP 都传播），
并且把「写进一个 0 字面量」一律当作「这个地方是 null」。拿**每个家族抽 25 个文件**的
跨家族抽样（`tmp/r302/ProbeR302Sample.java`）一比，模型自己制造了 4 个家族的误报：

```
CWE124_Buffer_Underwrite/...__char_alloca_cpy_08.c    0 -> 2
CWE126_Buffer_Overread/...__char_alloca_loop_08.c     0 -> 6   ← 全落在 goodG2B1
CWE127_Buffer_Underread/...__char_alloca_cpy_08.c      0 -> 2
CWE843_Type_Confusion/...__char_41.c                  0 -> 2
```

两个原因，都是**模型把不该传播的东西传播了**：

1. **`'\0'` 不是空指针。** `buf[99] = '\0'` 写的是字符串结尾的那个**字节**，
   读回来是一个字符值，不是一个地址。判据是**类型**：被读出的值的类型必须是
   `TacType.Pointer`。类型未知 ⇒ 沉默（不猜）。
2. **种子里的名字不能由模型再传播一遍。** 种子是调用方自己的 null 集，而那个集
   **按裸名**记 ⇒ `call_0`（`ALLOCA` 的结果）和 `call_4`（一个返回 0 的调用）
   是同一个条目。模型拿 Cast 传播一步，就把 `ALLOCA` 的结果也变成了 null ——
   一个**既有**的名字混淆缺陷，被模型放大成了新的误报。
   ⇒ 模型**只传播自己的结论**（从「持有 null 的地方」读出来的值），种子只读不传。

这两条修完，跨家族抽样**逐字节相同**（见 §5.3）。

## 4. 修法（照 Plumb）

Plumb 把 nullness 放在**与「哪个名字指向哪个对象」并行的另一条通道**上，理由很好：
**null 不是对象**——两个 null 引用不是同一个对象，给 null 一个身份会让程序里所有 null
互相相等，于是「一个 guard 覆盖了某个 null」会读成「覆盖了所有 null」。
那条通道每种地方一个集合（`nullVars` / `nullFields` / `nullArrayCells`），
外加**一条读规则**：

```
从持有 null 的地方读出来的值，是 null
```

Fathom 原来只有变量那一半，而且是按名字记的。**本轮补上另一半。**

### 4.1 新增 `io.github.maijunsec.fathom.dfa.analyze.NullPlaces`

`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/NullPlaces.java`
（移植自 Plumb 的 `org.plumb.dfa.points.PointsToSolver` 的 null 通道）。

一个**地方** = 一个**对象** + 对象里的**一步**：

| 地方 | 记法 | TAC 形状 |
|---|---|---|
| 变量自己的值 | `VARIABLE` | Plumb 的 `nullVars` |
| 聚合体的一个成员 | `FIELD`（ordinal 路径） | Plumb 的 `nullFields` |
| 数组的一个元素 | `CELL`（下标） | Plumb 的 `nullArrayCells` |

对象用**根对象的源名**标识（`p` / `s` / `a`）：IR 里只有这个名字——
`&x` 这个操作数**只带名字，不带类型**（AGENTS.md 早就写过这条），
而变量的版本后缀是**某一个函数**的属性，不是对象的属性。

**读规则**（与 Plumb 一致）：

- 写侧：只有**字面量 null** 才算「这个地方是 null」；
- 读侧：从持有 null 的地方读出来 ⇒ 读出的值是 null；
- 下标读不出来时：**已知下标的读**能看见**未知下标的写**（写可能落在这一格），
  **未知下标的读**看不见**已知下标的写**（Plumb 的规则，照搬）。

模型是**每函数、不流敏感**的：它只回答「哪个地方是 null」「从这样的地方读出来的值是什么」。

### 4.2 接进 `NullPtrDereferenceChecker`

- `initFunction` 里，在既有的 null 集算完之后、循环处理之前，跑一次模型，
  把**模型自己得出的名字**并进 null 集。放在循环处理之前 ⇒ 模型得出的名字
  和别的名字一样受「循环里被赋值过 ⇒ 出了循环可能不再是 null」这条规则管。
- `ensureNullGlobalsBuilt` 改成收**作用域键**（`GlobalVarScopes.keyOfInFunction`），
  消费端也用作用域键比对 ⇒ **一个函数的局部不会再被当成另一个函数的全局**。

### 4.3 不改 IR

不升 `IR_VERSION`、不动前端、不动 runner。

## 5. 测量

### 5.1 mini-case 套件（主证据）

新用例：`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R302PointsToCases.java`
（11 格 × 2 = 22 例），注册进 `MiniCases.all()`。

| 侧 | 结果 |
|---|---|
| 新侧（工作树） | **601 tests / 0 failures**（599 例：538+20 as-expected、34 known-gaps、7 known-false-positives） |
| 旧侧（HEAD 的引擎编进新侧树，删掉 `NullPlaces`） | **601 tests / 恰好 4 failures** |

旧侧红的那 4 条，正是钉住本轮新能力的 4 条：

```
c476-r302-pt-deref-report    expected 1 finding(s) but got 0
c476-r302-pt-member-report   expected 1 finding(s) but got 0
c476-r302-pt-element-report  expected 1 finding(s) but got 0
c476-r302-pt-domain-report   expected 2 finding(s) but got 3
```

其余 595 条两侧一致 —— 旧侧红的不是「随便哪条」，是**只有新引擎才会说对的那几条**。

### 5.2 模块测试

`fathom-dfa` 模块测试（274 个测试类，surefire 默认包含集）：**2009 tests / 0 failures / 3 skipped**。

### 5.3 语料

**先说口径**：按用户的指示不跑整批语料，只跑**原理上会动的**家族 +
一份**跨家族抽样**来回答「有没有动到别的家族」。

**(a) CWE-476 家族（531 个文件，空指针类自己的家族）**
用只跑 `NullPtrDereferenceChecker` 的探针（`tmp/r302/ProbeR302Corpus.java`）
逐文件比对两侧：

| | 旧侧 | 新侧 |
|---|---|---|
| 文件数 | 530 | 530 |
| **少报** | — | **6 个文件各少 1 条**（`_31` 家族：`char` / `int` / `int64_t` / `long` / `struct` / `wchar_t`） |
| **多报** | — | **0** |

少掉的那 6 条都落在**好**侧函数 `goodG2B` 上 —— 就是 §3.2 那条「名字不是对象」：
坏侧的局部 `data` 被当成全局，好侧的 `dataCopy = data` 于是也成了 null。

**(b) 整家族 driver（`JulietTestRunner`，跑整个引擎）**：两侧**逐位相同**
（TP 530 / FP 530 / FN 0 / TN 0，precision 50%，recall 100%）。

> **为什么引擎层少了 6 条误报，runner 层却一步没动？**
> driver 按**桶**归属：一个好名函数上的任意一条 finding 就把整桶算成误报。
> 这一家族的好侧上**别的检查器**也在报（`Cwe476NullPointerDereferenceChecker`、
> 未初始化读、无用值），所以桶的判定早就是误报了 —— 少掉本检查器的一条，
> 桶还是误报。**桶层饱和时，引擎层的改动在 runner 层看不见。**
> 引擎层的真话是「6 个文件各少 1 条误报」。

**(c) 跨家族抽样（每个家族 25 个文件，共 2950 个文件，118 个家族）**：
只跑 `NullPtrDereferenceChecker`，逐文件比对 ⇒ **两侧逐字节相同，0 处差异**。
（这是 §3.3 那两个自伤被抓住的地方。）

**(d) 没跑的**：其余 117 个家族 driver 没跑整批。它们都跑
`DefaultCheckerRegistry.all()`（**每个** driver 都是），所以原则上都能动；
本轮用 (c) 的抽样回答「动了没有」，但**没有**逐家族的整批数字 ——
**本轮的语料数字与前几轮的全量口径不可比**。

## 6. 改了什么

| 文件 | 改了什么 |
|---|---|
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/NullPlaces.java` | **新增**：指向分析模型的 null 通道（Plumb `PointsToSolver` 的移植） |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/NullPtrDereferenceChecker.java` | 接进模型；`nullGlobals` 改成按作用域键记 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R302PointsToCases.java` | **新增**：指向分析列的 11 格永久用例 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/MiniCases.java` | 注册新用例 |

## 7. 没做的事

- **重复释放 × 指向分析的两个缺口没修**（`dfree-pt-copy` / `dfree-pt-cross-proc`）：
  它们属于 `DoubleFreeChecker`，断点是**分配侧没有「同一个对象两个名字」的模型**，
  与本轮的 null 通道是两件事。这两格已作为 **known gap** 写进永久用例 ——
  哪天有人修好，用例会自己变红。
- **整批语料没跑**（见 §5.3(d)）。
- **没改 IR**，没升 `IR_VERSION`，没动 runner。
- **名字混淆这个既有缺陷没根治**：null 集仍然是按**裸名**记的，
  `call_0` 与 `call_4` 仍是同一个条目（§3.3 的第 2 条）。
  本轮只是**不让模型去放大它**。根治要动整个检查器的键空间，是下一轮量级的活。

## 8. 下一轮建议

1. **重复释放 × 指向分析**：分配侧需要一个「同一个对象两个名字」的模型
   （Plumb 的 `PointsToSolver` 的对象通道 + `CopyEquivalence`）。
   本轮已经把两格钉成 known gap，缺口是写下来的，不是猜的。
2. **CWE-121/122「分配大小 vs 写入长度」**：R301 留下的下一靶子，
   `ParameterWriteSizes` 已经有了被调方的摘要，缺的是分配侧的对象身份。
3. **名字混淆的根治**：把空指针检查器的 null 集从**裸名**换成**版本名**。
   这一轮的 §3.3 第 2 条就是它的代价清单；改动面大，但一次做完，
   比每次被新能力放大一次要省。
