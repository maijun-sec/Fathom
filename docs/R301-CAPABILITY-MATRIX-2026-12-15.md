# R301: 能力矩阵（漏洞类 × 分析能力）与跨调用的缓冲区溢出判定

## 1. 这一轮要做什么

用户的指示：

- 继续优化，但**不要跑大测试用例**，只跑 **20 文件以内**的测试用例；
- 覆盖 **taint / 缓冲区溢出 / 整数溢出 / 回绕 / 空指针 / 指针重复释放**，
  乘上 **跨文件 / 跨过程 / 域敏感 / 指向分析 / 流敏感**，**建议多种组合**。

⇒ 这一轮做两件事：

1. 把「漏洞类 × 分析能力」这张矩阵**量出来**，并且**固化成永久用例**——
   每一格一对：一对「会报」的形状，一对「安静」的形状。只写下来的矩阵
   没有人读第二遍，写成用例的矩阵才会在回归时变成一行红字。
2. 矩阵量出来的**第一处真缺口**：**跨调用的缓冲区溢出**。缓冲区溢出是
   用户指示里的第一项，而矩阵显示这一类在「跨过程 / 跨文件 / 域敏感 /
   指向分析」四个维度上**整片静默**。

## 2. 能力矩阵：28 个形状

探针 `tmp/r301/ProbeR301Matrix.java`，走的是 `MiniCase` / `MiniCases.run`
——**与永久套件同一条测量路径**，所以探针读到的数就是套件会读到的数。
每个形状 1–2 个文件（远小于用户给的 20 个上限）。

### 2.1 基线（HEAD = `e78dff7`）

| 漏洞类 | 维度 | 形状 | HEAD | R301 |
|---|---|---|---|---|
| CWE-119 缓冲区溢出 | 本地 | `oob-local-store` | 2 | 2 |
| | 本地 | `oob-local-memcpy` | 1 | 1 |
| | 堆 | `oob-heap-malloc` | 1 | 1 |
| | 跨过程 | `oob-cross-proc` | **0** | **1**（落在 `f`） |
| | 跨文件 | `oob-cross-file` | **0** | **1**（落在 `f`） |
| | 域敏感 | `oob-domain-two-callers` | **0** | **1**（只落在 `small`） |
| | 指向分析 | `oob-points-to` | **0** | **1**（落在 `f`） |
| | 流敏感 | `oob-flow-sensitive` | 2 | 2 |
| CWE-190 整数溢出 | 本地 | `int-overflow-local` | 2 | 2 |
| | 跨过程 | `int-overflow-cross-proc` | 1 | 1 |
| | 跨文件 | `int-overflow-cross-file` | 1 | 1 |
| | 域敏感 | `int-overflow-domain` | 1 | 1 |
| | 流敏感 | `int-overflow-flow-sensitive` | 2 | 2 |
| CWE-191 回绕 | 本地 | `int-underflow-local` | 0 | 0（**按设计**） |
| | 跨过程 | `int-underflow-cross-proc` | 0 | 0（**按设计**） |
| CWE-476 空指针 | 本地 | `null-local` | 1 | 1 |
| | 跨过程 | `null-cross-proc` | 2 | 2 |
| | 跨文件 | `null-cross-file` | 2 | 2 |
| | 域敏感 | `null-domain` | 2 | 2 |
| | 流敏感 | `null-flow-sensitive` | 1 | 1 |
| CWE-415 重复释放 | 本地 | `dfree-local` | 1 | 1 |
| | 跨过程 | `dfree-cross-proc` | 1 | 1 |
| | 跨文件 | `dfree-cross-file` | 1 | 1 |
| | 域敏感 | `dfree-domain` | 1 | 1 |
| CWE-78 污点 | 流敏感 | `taint-flow-sensitive` | 1 | 1 |
| | 跨过程 | `taint-cross-proc` | 1 | 1 |
| | 跨文件 + 域敏感 | `taint-cross-file-domain` | 1 | 1 |
| | 指向分析 | `taint-points-to` | 1 | 1 |

⇒ **28 格里 22 格有发现，6 格静默**。静默的 6 格全部集中在两处：
**跨调用的缓冲区溢出（4 格）** 与 **无符号回绕（2 格）**。

### 2.2 两类静默必须分开

6 格静默不是同一种东西：

- **4 格是缺口**：OOB 在跨调用上完全没有判据。
- **2 格是按设计沉默**：无符号回绕在 C 里**有定义**，引擎**故意**不报
  （R394：Juliet 的 `unsigned_int_min_*` 家族正是用这个形状来要求
  **不要**报；当年不报是为了压掉 98 个 FP/类）。矩阵把这 2 格记成
  「按设计沉默」，用例把这份沉默**钉住**——将来谁去「修」它，套件会
  说一声。

## 3. 断点定位：先量出来，再改

### 3.1 OOB 的界只来自本函数

`OutOfBoundsChecker` 的界来自 `BufferSizeSummary.forFunction(fn)`：逐函数
统计 `Alloca`、声明数组、`malloc` / `ALLOCA` 的尺寸。**形参不在其中**——
被调方拿到的 `char *buf` 没有任何尺寸记录，于是 `checkCallSize` 里
`bound == UNKNOWN_BOUND`，直接 return，静默。

TAC 实测（`tmp/r301/oob_cross_proc.c`）：

```
--- function fill qualified=fill params=[buf_0]
    param[0] buf type=char*
    src_0 = alloca char[32], src
    call_0 = memcpy_0(buf_0, src_0, 20)      ← 拷贝的目标是形参本身
--- function f qualified=f params=[?_0]
    buf_0 = alloca char[10], buf               ← 调用方知道自己的缓冲区是 10
    call_0 = fill_0(buf_0)
      arg[0] buf_0 type=char[10]              ← 实参带着 char[10] 的类型
```

⇒ **缺的那一半就在调用方手里**：调用方知道自己交出去的是多大。

### 3.2 指向分析那一格的形状又不一样

```
--- function fill qualified=fill params=[pp_0]
    param[0] pp type=char**
    deref_0 = *(pp_0)                         ← 目标是形参的一次解引用
    call_0 = memcpy_0(deref_0, src_0, 20)
--- function f
    buf_0 = alloca char[10], buf
    p_0 = buf_0
    call_0 = fill_0(&p)                       ← 实参是 &p（AddressOf 常量）
```

两个差别都要处理：

1. 被调方的目标不是形参本身，而是**形参的一次解引用**（`char **`）；
2. 调用方的实参是**地址**——`TacConst` 带 `AddressOf` 载荷，
   **只有名字，操作数与类型都拿不回来**（§4.4）。

## 4. 修法

### 4.1 分工照 Plumb 抄

Plumb 把两件事分开：`org.plumb.dfa.summary.FunctionSummary` 是**被调方
对自己**的陈述（每个形参上有哪些操作），`org.plumb.dfa.summary.CallSiteBinding`
是**调用方对某一次调用**的陈述（这次调用的实参落到哪个形参）。R301 照抄
这个分工：

- 被调方的陈述 = 「我往我的形参 0 里写多少字节」（`ParameterWriteSizes`）；
- 调用方的陈述 = 「我这次交出去的缓冲区有多大」（调用点现场判定）。

**合并成一个集合就会出事**：被调方的事实被第一个调用方的事实覆盖，
下一个调用方读到的是上一个调用方的答案。

### 4.2 域敏感是**分出来**的，不是外挂的

判定发生在**调用点**，输入是这一次调用的实参 ⇒ 两个调用方天然分开：

```
oob-domain-two-callers：small 交 10 字节、big 交 64 字节
                        ⇒ 只报 small（矩阵里落在 r301_small）
```

发现落在**调用方**而不是被调方，也是对的：太小的那块缓冲区是调用方
自己的，而 Juliet 的好/坏变体正是靠调用方的数据区分的。

### 4.3 改动清单

| 文件 | 改动 |
|---|---|
| `io/github/maijunsec/fathom/dfa/analyze/ParameterTargets.java`（新） | **共享 reader**：「这个写入落到哪个形参」。原样搬自 `ParamWriteTaintCauses`（R277/R278），污点侧改为调用它 |
| `io/github/maijunsec/fathom/dfa/analyze/ParameterWriteSizes.java`（新） | 被调方对自己的陈述：每个形参上被拷贝写入多少字节 |
| `io/github/maijunsec/fathom/dfa/analyze/ParamWriteTaintCauses.java` | 改为调用共享 reader（行为逐字不变） |
| `io/github/maijunsec/fathom/dfa/analyze/ReverseTaintWalker.java` | `resolveCallee` 由包内可见改为 `public`（跨 TU 解析被调方的共享入口） |
| `io/github/maijunsec/fathom/dfa/checkers/BufferSizeSummary.java` | 新增 `bytesByName` / `bytesOfNamed`；`elementByteSize` 收拢到此处 |
| `io/github/maijunsec/fathom/dfa/checkers/OutOfBoundsChecker.java` | 调用点判定 `checkCalleeWriteSize`；`elementByteSize` 改为委托 |

测试侧：`io/github/maijunsec/fathom/dfa/minicases/R301CapabilityMatrixCases.java`（新，29 格
× 2 = 58 个用例）、`MiniCase` 新增可选的 `expectedFunction`、
`MiniCaseSuiteTest` 增加落点断言、`MiniCases` 注册。

### 4.4 两个不能糊弄过去的地方

- **只算「尺寸能被钉死」的拷贝**：`memcpy` / `memmove` / `wmemcpy` /
  `wmemmove` / `strncpy` / `strncat` / `wcsncpy` / `wcsncat`。尺寸定不下来的
  拷贝对「写了多少字节」什么都没说，而「写入量未知」正是把一个可靠判定
  变成猜测的形状。
- **地址只有名字**：实参是 `&p` 时类型拿不回来，字节尺寸必须在**知道类型
  的地方**记下来（`BufferSizeSummary.bytesByName`）。推不出来的尺寸让
  调用方**保持沉默**，不猜。

## 5. 测量

### 5.1 永久套件（新侧）

```
tests=579 failures=0 errors=0 skipped=0
cases=577 as-expected=538 known-gaps=32 known-false-positives=7
```

（577 = 519 + 58；新增 29 格 × 2。）

### 5.2 旧侧对照

旧侧 = HEAD 的引擎（4 个文件）编进新侧树的副本，新侧新增的两个类被删掉
（`ParameterTargets` / `ParameterWriteSizes`）。结果：

```
tests=579 failures=4
  c119-r301-cross-proc-report   expected 1, got 0
  c119-r301-cross-file-report   expected 1, got 0
  c119-r301-domain-report       expected 1, got 0
  c119-r301-points-to-report    expected 1, got 0
```

⇒ **恰好 4 条红**，正是本轮新增的 4 个跨调用能力；其余（含污点侧共用
reader 的重构）逐条相同。**新侧全绿不证明新代码起了作用，旧侧红才证明。**

### 5.3 真实语料抽检：12 个文件，两侧逐行相同

新判定最可能误报的地方是 Juliet 里「sink 收形参指针」的形状
（CWE-121 / CWE-122 的 `badSink(char * data)` 一族）。挑了 12 个这样的
文件（`tmp/r301/ProbeR301Corpus.java`，跑 `OutOfBoundsChecker`）：

```
old side == new side （逐行相同，0 处差异）
```

⇒ 新判定在这批真实文件上**既没有新增误报，也没有新增命中**。它们的
拷贝尺寸与缓冲区大小本来就相等，属于「本来就该沉默」的那一类。

### 5.4 模块测试

见 §6。

### 5.5 性能

本轮没有改动任何热路径上的数据结构（新增的是每个被调方算一次、缓存起来
的摘要），**不测**：一个在本机噪声底线（±6%）之下的数不值得报。

## 6. 模块测试

```
selecting 274 test classes
tests=1987 failures=0 errors=0 skipped=3
```

（1987 = R300 的 1929 + 本轮新增的 58 条 mini-case；跳过 3 条是仓库里
本来就跳过的用例。）

## 7. 没做的

- **不跑大语料**：用户指示明确。本轮只跑了 12 个真实文件的抽检
  （§5.3）与永久套件。因此**本轮不产出任何语料层的 TP / FP 数字**，
  也**不与前几轮的语料口径比较**。
- **CWE-121 / CWE-122 的 10974 条漏报没动**：那些是「分配大小 vs 写入
  长度」的比较（`sizeof(struct)` 与 `sizeof(struct.charFirst)`），
  是另一件量级更大的工程。本轮修的是「调用方交出去的缓冲区太小」这一
  类，两者在 Juliet 上不是同一批文件。
- **数组下标越界（`arr[i]` 越界）没有新能力**：矩阵里 `oob-local-store`
  这类本来就报，缺的是「界从哪来」，与本轮的跨调用缺口不是一件事。
- **无符号回绕不报**：按设计（§2.2）。
- **跨调用的发现在报告里与函数内的发现消息相同**：`Finding` 的消息由
  `path.sinkKind().name() + " reached " + path.sourceKind().name()` 拼成，
  两类发现用的是同一对 kind，所以都是 `ArrayAccess reached ArrayIndex`。
  区别在**落点**（落在调用点上）与 `SuspiciousPath` 的 `sourceName`
  （`callee-write=20 capacity=10 callee=fill`）里，但消息没带。要让报告
  一眼分得开，得给这一类单独的 sink kind —— 那会动到 kind 与规则的
  映射，留给下一轮。

## 8. 下一轮的靶子

矩阵里剩下的静默只有无符号回绕一处，且是按设计的 ⇒ **矩阵本身没有
下一处缺口了**。下一轮应当从矩阵**外面**找：

1. **CWE-121 / CWE-122 的「分配大小 vs 写入长度」**：Juliet 的
   `type_overrun_memcpy` 家族用 `sizeof(struct)` 覆盖了结构体后面的
   指针，需要「字段偏移 + 字段长度」与拷贝长度的比较。
2. **矩阵再加维度**：把「容器元素」「引用绑定」「全局变量」「成员重写」
   这些 R275–R299 已经做过的能力**并进同一张矩阵**，让这张图覆盖
   引擎真正做过的范围，而不只是本轮新做的四维。
