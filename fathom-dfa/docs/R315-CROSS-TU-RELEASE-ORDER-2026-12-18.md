# R315：跨 TU 的释放顺序判定

> 日期：2026-12-18
> 上一轮：`docs/R314-GAPS-CLOSED-2026-12-18.md`

---

## 1. 这一轮修什么

R314 把文件作用域对象的**释放状态**做成了全程序的，于是「同一个全局在两个 TU 各释放一次」
这件事终于看得见了。留下的缺口写在 R314 文档 §5 第 1 条：

> **跨文件全局的释放顺序。** 释放状态是全程序的了，但「哪一次先」不是。

R314 的表是**按分析访问函数的顺序**填的，而那个顺序不是程序的顺序。于是有三个问题：

| # | 症状 | 后果 |
|---|---|---|
| 1 | 发现落在**第一个**释放点上 | 报在错的行上（释放顺序为「被调方先、调用方后」时尤其明显） |
| 2 | 两次释放**给回的对象**没人问 | 两个不同对象各释放一次 ⇒ 误报 |
| 3 | 释放**给回 NULL** 没人问 | `free(g); g = 0; free(g);` ⇒ 误报（C 标准说 `free(NULL)` 是空操作） |

R315 把这三件事一起补上：

- 新增**程序级读取器** `FileScopeReleases`：收集每一个文件作用域对象的全部释放点，
  并回答**两次释放谁先谁后**；
- 每个释放点带两个**对象身份**标记：`fresh`（这次释放给回的是本函数自己分配的对象）、
  `nulled`（这次释放给回的是 NULL）；
- 检查器按「对象身份 → 顺序」判定，发现落在**第二个**释放点上。

---

## 2. 根因与修法

### 2.1 表的填充顺序不是程序的顺序

R314 的 `globalReleases` 是**访问驱动**的：分析走到哪个函数的哪个释放点，就把那个点记进去。
分析访问函数的顺序由工作表决定，和程序运行时的顺序无关。

**修法**：把「哪些函数释放了哪个文件作用域对象」做成**程序级**的一遍扫描
（`FileScopeReleases.build`），先知道全部释放点，再判定。

落点：`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/pointer/FileScopeReleases.java`（新文件）。

### 2.2 顺序从哪来

三个来源，按这个次序问：

1. **同一个函数** ⇒ 指令下标；
2. **调用图**（一方可达另一方）⇒ 路径上**第一条边**的调用点下标与释放点下标相比：
   释放点在调用之前 ⇒ 释放先发生；释放点在调用之后 ⇒ 被调方的释放（在调用内部）先发生；
   两者矛盾 ⇒ 顺序**定不下**；
3. **共同调用方**（一个函数同时调用两者）⇒ 两个调用点下标相比；
   两个调用点所在分支**互斥** ⇒ 两次释放**永远不会都发生**。

三个来源都答不上 ⇒ `Order.UNKNOWN`。

**未知顺序下的落点必须确定**：同一个缺陷不能因为分析访问函数的顺序不同而落在不同的行上。
`isLaterById` 用（函数名，命名空间，指令下标）排序取后一个 —— 这是一个**确定性的取舍**，
不是对运行时顺序的断言。

### 2.3 两次释放给回的是不是同一个对象

这是判定里**先问**的一件事（顺序只决定落点，对象身份决定**有没有缺陷**）。

| 组合 | 结论 | 理由 |
|---|---|---|
| 两个都是 `fresh` | **不是**重复释放 | 两个函数各自分配的对象，是两个对象 |
| 一个 `fresh` 一个继承 | 继承的那个是候选 | 继承的释放给回的是变量进来时持有的值 |
| 两个都是继承 | **是**重复释放 | 两次给回的是同一个对象，与顺序无关 |
| 任一个 `nulled` | **不是**重复释放 | `free(NULL)` 是空操作 |

「继承 vs fresh」还取决于顺序：`fresh` 的那一次先发生 ⇒ 继承的那次给回的就是新分配的那个块
⇒ 是重复释放；反过来 ⇒ 新分配的对象是另一个 ⇒ 不是。

⇒ **规则**：第二次释放**不能**是 `fresh`，也**不能**是 `nulled`。

`fresh` 的定义有个坑：**它相对于「上一次释放」而言**。
`g = malloc(); free(g); free(g);` 里第二次释放**不是** fresh ——
中间已经释放过一次，那个分配已经被还回去了。
所以 `fresh` 的判定是：最后一次赋值是分配，**且**这次赋值与本次释放之间**没有**别的释放。

### 2.4 函数内的那条规则

跨 TU 的 `nulled` 标记在函数内也成立：`free(g); g = 0; free(g);` 的第二次释放给回 NULL。
检查器的函数内路径原来只问「中间有没有重新分配」，不问「中间有没有置空」。
补上 `isNulledAfter`。

### 2.5 顺带收掉的一个重复读取器

释放侧的「这条指令是不是释放 / 释放的是什么」在四个检查器里各读了一遍
（`isFreeCall` 四份、`isAllocCall` 四份）。
两个读取器读同一个形状就会漂移，而漂移表现为「一边静默、一边报出来」。
抽到 `io.github.maijunsec.fathom.dfa.analyze.pointer.MemoryOps`，`DoubleFreeChecker` 改为委托。

**注意**：分配调用名的匹配规则**没有**统一 ——
漏检检查器的那份还会折叠大小写并剥掉前导下划线，
合并会改变每个检查器报什么，那是另一轮的事。

---

## 3. 测量

### 3.1 两侧

旧侧 = HEAD `803efd6`（R314）的引擎快照（`tmp/r315/cp_base`），
新侧 = 工作树快照（`tmp/r315/cp_new`）。

两侧的 class 树逐文件 sha256 比对，**只差本轮改的代码**：

```
only in base: 2   (DoubleFreeChecker$CalleeFree / $GlobalRelease —— HEAD 有的内嵌类)
only in new:  9   (FileScopeReleases×4 / MemoryOps×2 —— 本轮新增；测试类×3)
different:    4   (DoubleFreeChecker×2 / MiniCases / R313MatrixCases)
```

### 3.2 行为闸门（新用例必须在旧侧红）

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R315CrossTuReleaseTest.java`（14 例）。
两个文件只用 HEAD 就有的 API，所以旧引擎能被问同一个问题。

| 侧 | 结果 |
|---|---|
| 旧（HEAD `803efd6`） | 14 例：**8 绿 / 6 红** |
| 新 | 14 例：**14 绿 / 0 红** |

旧侧红的 6 条正是钉住新能力的那 6 条：

| 用例 | 钉住的东西 | 旧侧的实际读数 |
|---|---|---|
| `theInheritedReleaseIsTheSecondOne` | 落点：给回继承对象的那次是第二次释放 | 落在 `r315_alloc_fresh`（应落在 `r315_release_inherited`） |
| `theCallersReleaseIsTheSecondOne` | 落点：调用方在调用之后的释放是第二次 | 落在 `r315_release`（应落在 `r315_caller`） |
| `twoReleasesInExclusiveCallersAreSilent` | 共同调用方的互斥分支 | 1 条（应 0） |
| `twoFreshReleasesAreSilent` | 两个不同对象 | 1 条（应 0） |
| `aGlobalSetToNullBetweenTheReleasesIsSilent` | 释放给回 NULL | 1 条（应 0） |
| `aLocalSetToNullBetweenTheReleasesIsSilent` | 同上，局部变量 | 1 条（应 0） |

旧侧**绿**的 8 条是安静态与不需要新能力的那几条 —— 说明新能力不是「见谁报谁」。

### 3.3 矩阵 A/B（逐格）

探针跑三套矩阵（R313 / R314 / R315）的全部格子。

```
SAME 93 / CHANGED 7
```

变的 7 格**全是本轮的靶子**，其余 93 格逐条相同：

| 格子 | 旧 | 新 |
|---|---|---|
| `c415-r313-cross-file-global-report` | 1（落在 `r313_alloc_global`） | **1（落在 `r313_df_xfile_global`）** |
| `c415-r315-cross-tu-order-reversed-report` | 1（`r315_release`） | **1（`r315_caller`）** |
| `c415-r315-exclusive-callers-report` | 1 | **0** |
| `c415-r315-two-fresh-releases-report` | 1（`r315_alloc_fresh`） | **1（`r315_release_inherited`）** |
| `c415-r315-two-fresh-releases-quiet` | 1 | **0** |
| `c415-r315-nulled-between-quiet` | 1 | **0** |
| `c415-r315-local-nulled-between-quiet` | 1 | **0** |

R313 的 `c415-r313-cross-file-global` 判定跟着更新：
它的 `reportFunction` 从 `r313_alloc_global` 改成 `r313_df_xfile_global` ——
`r313_alloc_global` 分配了自己的块又释放了它，那是**另一个对象**，
它给回的对象是它自己分配的那个，不是全局进来时持有的那个。

R315 新增 8 格（`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R315MatrixCases.java`），
每格仍是「报告态 + 安静态」两半。

### 3.4 模块单元套件

```
fathom-dfa: 2087 found / 3 skipped / 2081 successful / 0 failed
```

（`tmp/r315/run_module_suite_unit.py`：排除 `.*checkers\.juliet\..*` 的语料 runner。
带语料 runner 的整跑在本机 16 GB 上会被系统杀掉 —— 语料另行抽样测。）

那 3 个 skipped 与 R314 的读数同源（2057 − 3 = 2054，2087 − 3 = 2084，
两边都是 3 个 aborted）。测试数从 2057 涨到 2087：
+14（`R315CrossTuReleaseTest`）+ 16（`R315MatrixCases` 的 8 格 × 两态）。

这个数字是在**最终工作树**上跑出来的：行尾归一（CRLF）与最后一次清理未用的 import
之后都重建过快照，后一次重建的 class 文件与前一次有 4 个不同
（`FileScopeReleases*.class`，去掉 import 会让调试信息里的行号整体位移），
套件是在后一个快照上跑的。

### 3.5 语料抽样（20 个文件）

本轮只动重复释放检查器 ⇒ **原理上会动**的家族是 CWE-415（取 6 个）；
跨家族对照：CWE-476（4）、CWE-121 / 122 / 190 / 191（各 2）、CWE-78 / CWE-134（各 1），
合计 **20 个文件、8 个家族**。

结果（两侧逐条按「文件 + 发现」比较）：

```
files scanned: 20
findings: old=351 new=351
by finding (file + message): added=0 removed=0
```

→ **零位移**，而且**没有一个文件的规则分布发生变化**。

抽样确实碰到了本轮改的检查器：CWE-415 的 6 个文件每个各有 **1 条 `DOUBLE_FREE`**，
两侧逐条相同（另 5 个家族的文件也逐条相同）。所以这一侧证明的是**没有回退**。

为什么没有增益要说清楚：Juliet 的重复释放都在**同一个 TU** 里，
而且**没有**「释放之后置空再释放」的写法（1648 个 CWE-415 文件里 0 个）——
本轮修的是**跨 TU 的顺序**与**释放给回的对象**，这两样语料里没有。
所以语料这一侧证明的是**没有回退**，能力由自写用例证明。

## 4. 没做的

- **没有跑全量语料。** 按本轮协议只跑 ≤20 个文件的抽样；
  本轮的语料数字**与前几轮的全量口径不可比**。
- **没有跑带语料 runner 的模块整跑**（在本机 16 GB 上会被系统杀掉）。
- **顺序只问了一层调用图。** 传递可达按「第一条边」判定；
  一个函数多次调用同一个被调方时，两个答案可能矛盾 ⇒ 顺序定不下（按 UNKNOWN 处理）。
- **共同调用方只问直接共同调用方**（`callersOf` 的交集），不做多级。
- **「全局从未被赋值 ⇒ 它是 NULL」这条没做。** IR 里 `void *g;`（无初始化）与
  `void *g = malloc(64);`（动态初始化）的 `initializer` 都是 `null`，
  两者分不开 ⇒ 无法证明它是 NULL ⇒ 只能保守地报。
- **分配调用名的匹配规则没有统一**（见 §2.5）。

---

## 5. 下一轮的靶子

1. **跨 TU 释放顺序的多级共同调用方。** 现在只问直接共同调用方。
2. **被调方释放形参下一层的其它取址形状。** `free(p->field)`、`free(p[i])`。
3. **矩阵的第三版**：R315 的格子里还缺 CWE-134/36/23 的跨文件族，
   以及「域敏感 × 释放状态」这一格。
4. **释放侧读取器的统一。** `isFreeCall` / `isAllocCall` 在四个检查器里各有一份。
