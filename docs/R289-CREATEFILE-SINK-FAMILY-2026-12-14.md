# R289：把 Windows 的文件创建 API 放回 sink 家族

## 1. 这一轮要做什么

R288 把 CWE-36 / CWE-23 的类字段污点断点修好了，但那个家族里还有一整块子族
**从头到尾就没报过**：`w32CreateFile`。

R288 的 §6.1 把根因查清楚了：**不是分析的问题，是 sink 家族里没有那个名字**。
这一轮做那个修法，并把它量出来。

## 2. 根因

Juliet 的 CWE-36 / CWE-23 驱动跑的是 `DefaultCheckerRegistry.taintOnly()` ——
就是**基类** `TaintChecker`。它的 sink 家族是 `taint.sinks`：

```java
// TaintChecker 的默认家族键
private String sourceFamilyKey = "taint.sources";
private String sinkFamilyKey = "taint.sinks";
private String sanitizerFamilyKey = "path-sanitizers";
```

而 `taint.sinks` 里**没有** `CreateFile` / `CreateFileA` / `CreateFileW`。
检查器的函数内 sink 判定是

```java
if (!matchesAnyPrefix(calleeName, sinkFamily)) continue;
```

⇒ `CreateFileA` 根本不被当成 sink，扫描直接跳过；`functionHasReachableSinkSource`
里的 R450 旁路用的也是同一个家族，同样不认它。

**这不是 Juliet 的特例**：`CreateFile*` 是**按名字打开文件**的 API，污点路径流进去
就是路径遍历。引擎自己的 `file-path.sinks` 家族里三个名字**都在**（R288 之前就在），
只是 `taint.sinks` 里没有。而这两份列表是同一批家族的两份拷贝。

**为什么 `fopen` / ifstream 变体不受影响**：

- `fopen` **在** `taint.sinks` 里；
- ifstream 变体的 callee 降成了裸的 `open`，`taint.sinks` 里有
  `ifstream::open` / `ofstream::open` / `basic_ifstream::open` /
  `basic_ofstream::open`，`matchesAnyPrefix` 的 R88A-1 规则（家族项带 `::`
  时也匹配裸方法名）把它们匹配上了。

**为什么 `flow 01` 同样漏**：flow 01 没有类、没有构造/析构，就是一个普通的
`bad()` 里 `CreateFileA(data, ...)` —— 与类字段那条链无关，是**同一个**家族缺口。

## 3. 修法

跟 `fathom-dfa/docs/JULIET-OPT-2026-07-14.md` 记的那次**同一类**，做法也照抄：
`taint.sinks` 加上这一族名字，规则文件同步。

- `fathom-dfa/src/main/resources/sink-families.properties` 的 `taint.sinks`
  加 `CreateFile` / `CreateFileA` / `CreateFileW`；
- `fathom-rules/src/main/resources/default-rules.properties` 的
  `family taint.sinks` 同步。

**为什么只加这三个**：它们就是 `file-path.sinks` 里已有的那三个 Windows
文件创建 API —— 让 `taint.sinks` 与 `file-path.sinks` 在这一族上**一致**，
而不是凭空扩大 sink 面。

## 4. 影响面（实测，不是推测）

把语料里**每个家族的全部源文件**扫了一遍（**先剥掉注释**，按 `CreateFile*` 调用的
第一个实参是不是字面量分类）：

| 家族 | 源文件数 | `CreateFile*` 调用 | 其中实参非字面量 |
|---|---|---|---|
| CWE-23 | 3907 | `CreateFileA` / `CreateFileW` | **555 + 555**（实参是 `data`） |
| CWE-36 | 3907 | `CreateFileA` / `CreateFileW` | **555 + 555**（实参是 `data`） |
| CWE-78 | 7813 | **0** | 0 |
| CWE-134 | 4929 | **0** | 0 |
| CWE-404 | 626 | `CreateFile` 222 | **0** |
| CWE-675 | 330 | `CreateFile` 175 | **0** |
| CWE-773 | 236 | `CreateFile` 224 | **0** |
| CWE-775 | 236 | `CreateFile` 111 | **0** |

⇒ **只有 CWE-23 与 CWE-36 会因为这个改动开始报**；那四个资源生命周期家族的路径
参数**都是字面量**，污点根本到不了那个调用 ⇒ 把名字加进 sink 家族**不会**让它们
开始报（不是「应该不会」，是扫过的：非字面量实参 0 个）。

A/B 里的 18 个家族中，理论上受影响的只有五个：`Cwe78` / `Cwe134` / `Cwe36` /
`Cwe23`（用 `taintOnly()`）与 `Cwe773`（用 `all()`，也含 `TaintChecker`）。
其中 CWE-78 与 CWE-134 一个 `CreateFile*` 调用都没有（见上表）⇒ 它们在理论上
就不可能动。**这一点已由 §5.3 的实测确认**：这两个家族新旧两侧逐位相同。

## 5. 测量

### 5.1 定向探针（bucket 探针）

`ProbeR289Buckets`（`tmp/` 里的探针，与 R288 的同形）逐桶回放 runner 的归属逻辑，
看的是 CWE-36 的 flow 83 与 flow 84（合起来 100 个桶）：

| 家族 / 格子 | 桶数 | 修前报出 | 修后报出 |
|---|---|---|---|
| **CWE-36 flow 83+84** | 100 | 80 | **100** |
| ├ `fopen` | 20 | 20 | 20 |
| ├ `open` | 20 | 20 | 20 |
| ├ `ifstream` | 20 | 20 | 20 |
| ├ `ofstream` | 20 | 20 | 20 |
| └ `w32CreateFile` | 20 | **0** | **20** |

**新增的 20 条 finding 全部落在 `_bad` 命名的析构函数上**
（`~ CWE36_..._w32CreateFile_83_bad` 等），good 命名函数全程沉默 ⇒ **FP +0**。

### 5.2 mini-case

新增 `R289CreateFileSinkCases`（3 条），注册进 `MiniCases`：

| 用例 | 钉住的事 | 期望 |
|---|---|---|
| `c36-r289-createfile-sink-report` | 污点路径到达 `CreateFileA` | 1 |
| `c36-r289-createfile-literal-quiet` | 路径是字面量 | 0 |
| `c36-r289-createfile-unrelated-quiet` | 污点没到那个调用 | 0 |

三条的期望都是**实测**出来的：mini-case 套件跑下来 431 例 / 393 as-expected
（428 / 390 ⇒ +3 / +3），**0 失败**，闸门自检 **PASSED**。

### 5.3 整批语料 A/B

旧侧 = `6c54559`（R288 那一轮的提交，也是本轮快照时的 HEAD）的资源文件，
新侧 = 工作树的资源文件。两侧同一个 runner 类、同一批非引擎类；**被测的差别就是
那两份 properties 的三个名字**。

**测法**：不是 `mvn test -Pjuliet`，而是把 8 个模块的 class 目录快照到
`tmp/r289/cp/`，每个 driver 在自己的 JVM 里跑，旧侧用一个只含 HEAD 两份
properties 的 overlay 目录压在 classpath 最前面。细节与等价性见 §6.1。

**口径等价性先验过**：旧侧的 5 个家族与 R288 那次 surefire 跑出来的数字
**逐位相同**（TP 18276 / FP 185 / FN 2478 / TN 20569，两侧一致）。

#### 逐家族（两侧都跑了的 5 个家族）

| 家族 | 旧侧 TP/FP/FN/TN | 新侧 TP/FP/FN/TN | Δ |
|---|---|---|---|
| CWE-23 | 3280 / 0 / 620 / 3900 | **3680 / 0 / 220 / 3900** | **TP +400，FN −400** |
| CWE-36 | 3280 / 0 / 620 / 3900 | **3680 / 0 / 220 / 3900** | **TP +400，FN −400** |
| CWE-78 | 6710 / 0 / 1090 / 7800 | 6710 / 0 / 1090 / 7800 | 逐位相同 |
| CWE-134 | 4794 / 0 / 126 / 4920 | 4794 / 0 / 126 / 4920 | 逐位相同 |
| CWE-773 | 212 / 185 / 22 / 49 | 212 / 185 / 22 / 49 | 逐位相同 |
| **合计** | **18276 / 185 / 2478 / 20569** | **19076 / 185 / 1678 / 20569** | **TP +800，FP +0，FN −800，TN +0** |

§4 里那条「CWE-78 与 CWE-134 一个 `CreateFile*` 调用都没有，所以理论上不可能动」
—— **实测确认**：这两个家族逐位相同。

#### 新侧的完整表（15 个 slug / 52604 个文件）

| 家族 | 文件 | TP | FP | FN | TN |
|---|---|---|---|---|---|
| CWE-23 | 3900 | **3680** | 0 | **220** | 3900 |
| CWE-36 | 3900 | **3680** | 0 | **220** | 3900 |
| CWE-78 | 7800 | 6710 | 0 | 1090 | 7800 |
| CWE-121 | 7871 | 2670 | 1305 | 5201 | 6566 |
| CWE-122 | 936 | 381 | 152 | 555 | 784 |
| CWE-126 | 2292 | 577 | 395 | 1715 | 1897 |
| CWE-127 | 958 | 129 | 335 | 829 | 623 |
| CWE-134 | 4920 | 4794 | 0 | 126 | 4920 |
| CWE-190 | 6444 | 5814 | 2934 | 630 | 3510 |
| CWE-191 | 4722 | 4368 | 1464 | 354 | 3258 |
| CWE-416 | 520 | 126 | 0 | 394 | 520 |
| CWE-457 | 1079 | 540 | 251 | 539 | 828 |
| CWE-761 | 936 | 312 | 0 | 624 | 936 |
| CWE-762 | 6092 | 1320 | 0 | 4772 | 6092 |
| CWE-773 | 234 | 212 | 185 | 22 | 49 |
| **合计** | **52604** | **35313** | **7021** | **17291** | **45583** |

与 R288 那张表（TP 34513 / FP 7021 / FN 18091 / TN 45583）相比：
**TP +800、FP +0、FN −800、TN +0**，且**只有 CWE-23 与 CWE-36 两行不同**，
其余 13 行逐位相同。⚠️ 这张表的家族集合与旧侧那张**不同**（旧侧只跑了 5 个
家族），所以两边的**总数不能合并**；上表的「合计」是新侧自己 15 个家族的合计。

#### 动了哪些形状（runner 自己的分类明细）

每个家族 70 个分类，**只有 20 个动了，全是 `w32CreateFile*` 那两类**：

| 分类（名字被 runner 截断到 22 字符） | 旧侧 TP/FP/FN/TN | 新侧 TP/FP/FN/TN | 份数 |
|---|---|---|---|
| `*_w32CreateF` | 34 / 0 / 36 / 70 | **70 / 0 / 0 / 70** | 10 |
| `*_w32CreateFile_` | 4 / 0 / 4 / 8 | **8 / 0 / 0 / 8** | 10 |
| 其余 50 个分类（`fopen` / `open` / `ifstream` / `ofstream` …） | — | 逐位相同 | 50 |

⇒ 每个家族 10×36 + 10×4 = **+400 TP、−400 FN**，两个家族合计 **+800 TP**。

**每一个动过的分类都是 FN 归零、FP 保持 0** ⇒ 这 +800 全部是**真阳性**，
没有一条落在 good 命名的函数上。

## 6. 边界与诚实说明

### 6.1 这一轮的测量没有走 `mvn test -Pjuliet`

R283 – R288 的语料 A/B 都是 `mvn -o -pl fathom-dfa -am clean test -Pjuliet`。
R289 **没有走这条路**，原因是实测撞上的：

- 同一工作区里**另一个会话也在跑构建**，而且也在跑 Juliet 家族扫描。
  R289 的第一次 A/B 就是被这个打断的：18 个 driver 全部报
  `NoClassDefFound: AbstractJulietTestRunner$1FamilyFile`。
  （那个类文件其实在磁盘上；`FamilyFile` 是方法内的局部 record，编译出来就是
  `AbstractJulietTestRunner$1FamilyFile`。问题是并发构建把
  `fathom-dfa/target/test-classes` 重写了，跑批的 JVM 中途找不到类文件。）
- `clean` 会删掉整个 `fathom-dfa/target` —— 也就是别的会话正在往里写的目录。

所以这一轮换了个测法：

1. 把 8 个模块的 class 目录**快照**到 `tmp/r289/cp/`（拷贝前后各取一次内容摘要，
   两次一致才认这份快照，不一致就重拷）；
2. 每个 driver 在**自己的 JVM** 里跑（JUnit 控制台启动器），3 个并行；
3. 两侧的差别只有一个：**旧侧在 classpath 最前面放一个 overlay 目录**，
   里面是 `HEAD` 的 `sink-families.properties` 与 `default-rules.properties`。
   overlay 里**没有 class 文件**，所以被测的引擎类仍然来自快照目录。

**这个测法与 surefire 测法等价，是验过的**：旧侧的 5 个家族跑出来与 R288 那次
surefire 跑出来的数字**逐位相同**——

| 家族 | R288 surefire（files / TP / FP / FN / TN） | 本轮隔离旧侧 | 相同 |
|---|---|---|---|
| CWE-23 | 3900 / 3280 / 0 / 620 / 3900 | 3900 / 3280 / 0 / 620 / 3900 | ✓ |
| CWE-36 | 3900 / 3280 / 0 / 620 / 3900 | 3900 / 3280 / 0 / 620 / 3900 | ✓ |
| CWE-78 | 7800 / 6710 / 0 / 1090 / 7800 | 7800 / 6710 / 0 / 1090 / 7800 | ✓ |
| CWE-134 | 4920 / 4794 / 0 / 126 / 4920 | 4920 / 4794 / 0 / 126 / 4920 | ✓ |
| CWE-773 | 234 / 212 / 185 / 22 / 49 | 234 / 212 / 185 / 22 / 49 | ✓ |

指标是 runner 自己打在 stdout 上的，解析用的是
`fathom-dfa/scripts/juliet_metrics.py` 里同一套正则 —— 数字是 runner 的数字，
不是重新实现的。

**代价**：每个 driver 一个冷 JVM（surefire 是一批 driver 共用一个热 JVM），
所以墙钟时间比 surefire 长：旧侧 5 个 driver 约 11 分钟，新侧 18 个约 21 分钟，
但 3 个并行；全程不占 `target/`，别的会话可以照常构建。

### 6.2 两侧的家族集合

- **新侧**跑了全部 18 个 driver（15 个 slug）；
- **旧侧**只跑了**理论上可能动**的 5 个 driver：CWE-78 / CWE-134 / CWE-23 /
  CWE-36（`taintOnly()`）与 CWE-773（`all()`，也含 `TaintChecker`）。

其余 13 个 driver 的 registry 里**没有污点检查器**（`outOfBoundsOnly` /
`integerOverflowOnly` / `uninitReadOnly` / `freeNonHeapOnly` /
`useAfterFreeOnly`），而**污点家族之外没有别的检查器读 `taint.sinks`** ——
它们读的是 `alloc`、`dangerous.functions`、`error-return.functions`、
`weak-crypto.functions`、`lock.*`、`*.free` 这些家族。⇒ 那些家族在本轮
**原理上不可能动**，旧侧不必重跑。

⇒ 逐家族对比只在**两侧都跑了**的那 5 个家族上做（家族集合相同，可以合并）；
新侧那 15 个 slug 的完整表**单独报**，不与旧侧的 5 个家族合成一个总数。

### 6.3 收集口径里的一个既有坑（两侧同样适用，所以可比）

`Cwe122` / `Cwe122S01` / `Cwe122S05` 三个 driver 共用同一个 slug
`CWE122_Heap_Based_Buffer_Overflow`，`Cwe127` / `Cwe127S01` 同理共用
`CWE127_Buffer_Underread`。R283 – R288 的收集脚本按报告文件名排序后
**后者覆盖前者**，所以历史上那张表里的 CWE-122 行其实是 **s05 子语料**（936 文件）、
CWE-127 行其实是 **s01 子语料**（958 文件），而不是两个家族的全量
（全量分别是 9630 与 3312 文件，在收集时被覆盖掉了）。

这一轮**沿用同一套收集规则**，所以表里的数字与 R288 仍然可比；同时本轮把
**每个 driver 各自的** `overall` 块都记了下来（全量行不再丢失）。这个坑是
既有 harness 的问题，不是本轮引入的，改它会动到与 R288 的可比性，所以
本轮不改，只记下来。

### 6.4 这一轮没有解决的事

- **普通成员函数读类字段**仍然不建模（R450 只连构造/析构一对）。这一轮只修
  sink 家族，和它无关。
- `w32CreateFile` 在 CWE-23 / CWE-36 的**每个** flow 上都有变体在漏；本轮修的是
  「家族里没有这个名字」这一条，不是「还有哪几个 flow 漏」。
- 名字进 sink 家族**只是让引擎看得见这个调用**；能不能报出来还取决于
  污点能不能走到那个实参。所以「进了家族」不等于「一定报」。

### 6.5 归属口径

runner 的归属是 **bucket 级**的：一条落在 bad 命名函数上的 finding，会让那个桶
的**每个**文件都算 TP。CWE-36 / CWE-23 的类桶有 3 种拼法
（`83a` / `83_bad` / `83_goodG2B`）⇒ **引擎层 1 条检测 = runner 层 3 个文件行**。
报收益时两个数都要说。

