# R614 — 分析层在真实代码上的可用性（UninitializedReadChecker 重写 + 两个被揭出的既有缺陷）

**日期**：2026-11-17
**主题**：把「端到端扫描在真实代码上跑不出结果」变成「真实代码上可跑、可复现、可验收」

---

## 0. 一句话结论

R613 结束时，`fathom-scan` 在 zlib 上**跑满 330 秒、0 条发现、SARIF 空文件**。
R614 定位到的根因**不是 Z3**（Z3 全程只用了 32 次查询），而是
`UninitializedReadChecker` 的两个方法互相递归、且**每问一次就把整个函数体重扫一遍**。
重写为「每函数建一次索引 + 带权最短路」后：

| 指标 | R613 之前 | R614 之后 |
|---|---:|---:|
| zlib 端到端扫描耗时 | 330 s（被杀） | **29–39 s** |
| zlib 端到端发现数 | **0** | **1771** |
| SARIF 文件大小 | 0 字节 | 631 375 字节 |
| Z3 查询次数 | — | 32（`max-per-thread-z3=1`） |
| checker 异常 | — | **0**（修复前 1 个被吞掉的 CME） |
| 两次运行的 SARIF | **逐条不同** | **SHA-256 完全一致** |
| Juliet CWE-457 判定（TP/FP/FN/TN） | — | **修复前后逐项相同**（420 / 131 / 509 / 798） |
| 真实语料 uninit 差分（zlib + curl） | — | **51 733 个变量点，不一致 0** |

同时修掉了两个**被 R614 揭出来的既有缺陷**：一个把整个 checker 的每函数 pass 吞掉的
`ConcurrentModificationException`，以及一个让**同一条发现每次运行挂到不同 ruleId** 的
规则归属不稳定问题。

---

## 1. 症状与复现

```powershell
& java -Xmx6g -cp $full io.github.maijunsec.fathom.scan.ScanMain --frontend clang `
    --input "$tmp\cdb-zlib\compile_commands.json" --output "$tmp\r614\zlib1.sarif" `
    --no-cache --dfa-progress --dfa-progress-top 15
```

* 解析阶段正常：`clang parsed 15 TUs (15 with AST)`、`call graph: 168 functions, 254 edges, 82 entry points`
* 之后**再无任何输出**，300 s 超时被杀，SARIF **0 字节**

> 上一轮把这个现象记成「exit code 1」，其实是 PowerShell 把 stderr 包成
> `NativeCommandError` 造成的假象。真正的失败是**永远跑不完**。

---

## 2. 根因：不是 Z3，是一个 checker 的递归 + 全函数重扫

### 2.1 证据：线程栈

`jcmd <pid> Thread.print`（跑了两分钟后的活体进程）：

```
"main" ... cpu=147468.75ms elapsed=169.16s
   at io.github.maijunsec.fathom.dfa.checkers.UninitializedReadChecker.hasNoPriorInit(UninitializedReadChecker.java:740)
   at io.github.maijunsec.fathom.dfa.checkers.UninitializedReadChecker.anyIncomingInitialised(UninitializedReadChecker.java:598)
   at io.github.maijunsec.fathom.dfa.checkers.UninitializedReadChecker.hasNoPriorInit(UninitializedReadChecker.java:729)
   at io.github.maijunsec.fathom.dfa.checkers.UninitializedReadChecker.anyIncomingInitialised(UninitializedReadChecker.java:598)
   ...
```

Z3 侧完全清白：修复后的运行里 `[R181] total-z3=32 max-per-thread-z3=1`——
**整个 zlib 扫描只做了 32 次 Z3 查询**，而且每次都在 1 个预算单位内。

### 2.2 机制

修复前 `UninitializedReadChecker` 的两个方法是**互相递归**的：

```
hasNoPriorInit(fn, v, depth)          // 扫描整个函数体
  └─ anyIncomingInitialised(fn, incoming, depth + 1)   // Phi / LoopPhi 的 incoming
       └─ hasNoPriorInit(fn, src, depth + 2)           // 回到自己
```

并且 `hasNoPriorInit` **每问一个问题就把函数体的每一条指令重扫一遍**。
`initState` 是**每条指令**调一次 ⇒ 单个函数的代价是
`O(指令数 × 指令数 × 深度)`。

代码里自己写着这个假设：

> `initFunction` 的注释：*"functions are small enough that a linear scan is cheaper than a cache."*

**这个假设只在合成语料（Juliet）上成立**，真实代码上直接爆掉。

### 2.3 深度记账不均匀（差点发货的坑）

旧实现的深度预算是 **10**，但**不同边的扣费不一样**：

| 边 | 旧实现的递归 | 深度成本 |
|---|---|---:|
| `Cast` / `Assign` 的变量源 | `hasNoPriorInit(src, depth + 1)` | **1** |
| `Phi` / `LoopPhi` 的 incoming | `anyIncomingInitialised(incoming, depth + 1)` → 内部再 `hasNoPriorInit(src, depth + 1)` | **2** |

第一版重写用了**均匀跳数**的 BFS。合成语料太浅，看不出来；
一旦写进差分测试的语料（6 层 merge 链），立刻与旧实现不一致：
旧实现说「未初始化」，BFS 说「已初始化」。

⇒ 最终实现是**带权最短路**（边权 1 / 2，阈值 10），而不是均匀 BFS。

---

## 3. 修复：每函数索引 + 带权最短路

### 3.1 新增 `FnIndex`（每个函数建一次）

| 成员 | 用途 |
|---|---|
| `defByName` | 变量名 → 定义它的指令（替代原来每次 O(N) 的 `findDefinition`） |
| `aggregateConsumers` | 被 `ExtractValue.aggregate` / `MemberLoad.base` 消费的变量名（替代 `isLoadOfStructOrArray` 的全量前扫） |
| `insertedFields` | 根变量 → `InsertValue` 写入过的字段下标（替代 `isStructFieldInitializedInFunction` 的全量扫描） |
| `sources` | 变量名 → 它取值自哪些变量（带边权） |
| `initialized` | 最短路解出的「已初始化」变量集合 |

索引挂在 `DfaFunctionState` 上（新增通用 `scratch(key, type, factory)` 缓存）。
每函数一个 `DfaFunctionState`，所以**天然按函数隔离、无跨线程共享、无泄漏**。

### 3.2 判定等价性（这是本轮的核心约束）

旧递归展开后等价于一句话：

> 「从该变量出发，沿定义链走，**总深度成本 ≤ 10** 时能不能到基例？」

基例 = 显式 `Store` / 分配类调用 / 输出缓冲调用 / 常量初始化 /
（没有 UNINIT 哨兵的）栈槽。

⇒ 带权最短路（桶式 Dijkstra，权重只有 1 和 2，预算 10）与旧实现**逐位等价**。

### 3.3 索引也让另外三处 O(N) 扫描变成 O(1)

`isLoadOfStructOrArray` / `isStructFieldInitializedInFunction` / `findVarRoot`
原本都在**每条指令**上重扫整个函数体；现在全部查索引。

---

## 4. 等价性验收（三层证据）

### 4.1 合成门禁 `R614UninitReadIndexTest`（5 个用例，新增）

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R614UninitReadIndexTest.java`

* `ReferenceOracle`：**逐字抄写**的 R614 之前实现，作为参照物
* 语料：22 个合成函数，覆盖每个基例、每种推导边、深度边界（10/11/12 跳）、
  自引用赋值、merge 环、`LoopPhi` 自环、`Alloca` + UNINIT 哨兵等
* 断言：两个实现对**每个函数的每个变量**判定一致（> 50 个变量点）

### 4.2 变异测试：证明门禁不是空门禁

把 `EDGE_COST_MERGE` 从 2 改成 1（即退回均匀跳数），门禁立刻红：

```
AssertionFailedError: verdict mismatch for 'v6' in mergeChain6:
  pre-R614 says initialised=false, R614 says initialised=true
AssertionFailedError: six merges must count as uninitialised
Tests run: 5, Failures: 2
```

⇒ 门禁确实能抓住「深度记账写错」这一类缺陷。

### 4.3 真实语料差分（探针）

`$tmp\r614\ProbeUninitEquivalence.java`（探针，不进产品）：
对编译数据库里**每个函数的每个变量**，同时跑旧算法与新实现并比对。

| 语料 | 文件 | 函数 | 变量 | init(旧) | init(新) | 不一致 |
|---|---:|---:|---:|---:|---:|---:|
| zlib 1.2.11 | 15 | 149 | 6 097 | 1 148 | 1 148 | **0** |
| curl 7.85 | 198 | 1 374 | 45 636 | 8 189 | 8 189 | **0** |

（curl 的 198 个 TU 跑完差分探针约 30 分钟；`mismatches = 0`。）

（参考实现加了 `(变量名, 深度)` 记忆化——旧函数对这两个参数是纯函数，缓存不改变任何判定，
只是让探针跑得完。）

---

## 5. 被揭出的既有缺陷一：被吞掉的 `ConcurrentModificationException`

### 5.1 怎么发现的

R614 让 `AnalysisEngine.safeCall` 在打印 checker 失败时**带上堆栈**
（之前只打印 `e.toString()`，一个 CME 就是一行谜语）。修好上面那个卡死之后，
zlib 扫描第一次跑到底，立刻暴露出：

```
[R459TaintPathSensitive] checkFunction failed: java.util.ConcurrentModificationException
    at java.base/java.util.ArrayList$Itr.checkForComodification(ArrayList.java:1096)
    at io.github.maijunsec.fathom.dfa.analyze.dataflow.PathConditionTaintTransfer.applyCallPropagator(PathConditionTaintTransfer.java:623)
    at io.github.maijunsec.fathom.dfa.analyze.dataflow.PathConditionTaintTransfer.analyzePathSensitive(PathConditionTaintTransfer.java:349)
    at io.github.maijunsec.fathom.dfa.checkers.R459TaintProductionChecker.checkFunction(R459TaintProductionChecker.java:163)
```

### 5.2 机制

```java
List<PathFact> argFacts = current.get(argTv.name());   // 活列表
for (PathFact argPf : argFacts) {                        // 迭代它
    if (!argPf.value.isTainted()) continue;
    addPathFactList(current, callTgt.name(), argPf);    // 往 current 里写
}
```

当调用的**目标变量名和某个实参变量名相同**（`x_0 = f(x_0)` 这种自引用调用），
`addPathFactList` 追加的正是正在迭代的那个列表 ⇒ 迭代器的 `modCount` 检查炸掉。

同文件里另外三个传播器（R460-41 / 43 / 44）**都做了快照**，唯独这一处没有。
`propagateStrcpyLike`（`strcpy(x, x)`）是同型潜伏缺陷。

### 5.3 后果

异常被 `safeCall` 吞掉 ⇒ **`R459TaintPathSensitive` 的整个每函数 pass 被丢弃**
⇒ 该 checker 在这个函数上的发现**静默丢失**（漏报），而且没有任何信号。

### 5.4 修法

* 两处都改成**迭代前快照**（与同文件其它传播器一致）
* `safeCall` 打印堆栈（截断到 12 帧 + cause）——以后同类问题不会再是一行谜语

---

## 6. 被揭出的既有缺陷二：规则归属跨运行不稳定

### 6.1 现象

同一份代码、同一个输入，**两次运行的 SARIF 里同一条发现挂在不同的 ruleId 下**：

```
zlib4  (--dfa-progress)  : 68 × BUFFER_OVERFLOW
emitAfter (--quiet)      : 68 × CWE_119_BUFFER_ERROR      ← 同一份代码！
emitBefore (CME 未修)    : 68 × TAINTED_SCALAR
```

差分显示：**发现集合完全相同**（multiset 一致），变的是 ruleId。

### 6.2 机制

`ScanRunner.buildIssue` 把 legacy 的 `fathom:CWE-XXX` 解析成一条具名规则：

```java
// R229: score this RuleDef by how specifically it matches the CWE.
//   +10 if id().name() contains the CWE number
//   +0  otherwise
// First RuleDef with the highest score wins; ties broken by registration order.
if (score > cweTokenBestScore) { cweTokenBest = d; ... }
```

**CWE-121 被四条规则同时认领**（`BUFFER_OVERFLOW` / `CWE_119_BUFFER_ERROR` /
`CWE_121_STACK_BUFFER_OVERFLOW` / `TAINTED_SCALAR`），而它们的 name 里都不含 "121"
⇒ 全部 +0 分 ⇒ **平局** ⇒ 「先遇到的那个赢」。

而「先遇到的那个」的顺序来自：

```java
// RuleRegistry
this.byId = Map.copyOf(rules);
public Collection<RuleDef> rules() { return byId.values(); }
```

**`Map.copyOf` 返回的不可变 Map，其迭代顺序由 JDK 每次 JVM 启动时的随机盐决定**
（`ImmutableCollections` 里的 `SALT`）⇒ **每次运行顺序都不同** ⇒ 每次运行赢家都不同。

### 6.3 影响

* **baseline 抑制失效**：`BaselineFilter` 的指纹是 `ruleId + 路径 + 行号`，
  ruleId 一变，同一条发现每次都被当成「新增」
* CI diff 全是噪声
* 按 ruleId 分桶的看板统计会飘

### 6.4 修法（两处）

1. `RuleRegistry` 暴露**按名称（再按 UUID）排序**的规则列表，
   `byName` / `byUuid` 也按这个顺序建；并加注释警告**不要直接迭代 `byId`**
2. `ScanRunner.buildIssue` 的平局**显式**按规则名字典序决出（不再依赖迭代顺序）

### 6.5 顺带修掉的第三处：发现顺序也不稳定

`InMemoryGlobalTACStore.addCallEdges` 用 `HashSet` 存调用边，
`allFunctionIds()` 返回 `ConcurrentHashMap.keySet()`——
而 TU 是**并行解析注册**的 ⇒ 注册顺序随机 ⇒ 桶内顺序随机
⇒ RPO 遍历顺序随机 ⇒ **发现输出顺序随机**。

改成：`HashSet` → `LinkedHashSet`；`allFunctionIds()` → 按 `toString()` 排序的 `TreeSet`。

### 6.6 验收：现在字节级可复现

```
ordA.sarif   631375  5362D33D804A4C198E1F6123
ordB.sarif   631375  5362D33D804A4C198E1F6123      ← SHA-256 完全相同
```

修复前：两次运行的 `results[254]` 就已经不是同一条发现了。

---

## 7. 验收数据

### 7.1 zlib 端到端

| | 修复前 | 修复后 |
|---|---:|---:|
| 耗时 | 330 s（被杀） | 29–39 s |
| 发现数 | 0 | 1771 |
| SARIF | 0 字节 | 631 375 字节 |
| checker 异常 | 1（被吞） | 0 |
| 规则种类 | 0 | 18 |

### 7.2 规则分布（修复后，zlib）

| ruleId | 数量 | ruleId | 数量 |
|---|---:|---|---:|
| CWE_476_NULL_POINTER_DEREFERENCE | 979 | CWE_416_USE_AFTER_FREE | 39 |
| UNINITIALIZED_READ | 306 | CWE_125_OUT_OF_BOUNDS_READ | 32 |
| PATH | 110 | CWE_119_BUFFER_ERROR | 30 |
| BUFFER_OVERFLOW | 68 | R460_TAINT | 23 |
| CWE_190_INTEGER_OVERFLOW | 49 | TAINTED_SCALAR | 19 |
| CWE_191_INTEGER_UNDERFLOW | 44 | CWE_401_MEMORY_LEAK | 14 |
| CWE_787_OUT_OF_BOUNDS_WRITE | 44 | CWE_415_DOUBLE_FREE | 10 |
| LOOP_BOUND | 2 | DIVIDE_BY_ZERO / CWE_134_FORMAT_STRING | 1 / 1 |

### 7.3 排序修复带来的 +3

zlib 发现数从 1768 变成 **1771**，差在 `R460_TAINT`（20 → 23）。
这不是 uninit 重写带来的——uninit 重写是**零判定变化**（§4 已证）。
是**排序修复**带来的：跨函数摘要在 RPO 顺序下构建，顺序钉死后结果也钉死。
换句话说：修复前这个数字**每次运行都不一样**（20 / 23 / … 在多个随机结果之间跳），
修复后它固定为 23。

逐条差分（`sarif_diff.py`，`zlib4.sarif` → `ordA.sarif`）：

```
R460_TAINT    A=20  B=23   delta=+3      ← 只有这一条规则变了
（其余 17 条规则条数逐条相同）
消失 4 条：gzread.c:649 / gzread.c:620 / gzwrite.c:650 / gzwrite.c:659
新增 7 条：gzlib.c:85 / gzlib.c:311 / gzread.c:237
           gzwrite.c:190 / 218 / 224 / 235
```

⇒ 排序修复**没有动任何其它规则的判定**，只把 `R460_TAINT` 这一个
「跨函数摘要」的结果钉死。

> 反过来看 CME 修复：`emitBefore`（CME 未修）vs `emitAfter`（CME 已修）
> 总数**都是 1768**，位置逐条相同；两者的 ruleId 差异（CWE-121 在
> `TAINTED_SCALAR` / `CWE_119_BUFFER_ERROR` 之间跳 68 条）来自**注册表随机
> 迭代顺序**，不是 CME 修复本身——这也正是 §6 要修的东西。

### 7.4 Juliet CWE-457（真报 / 误报基线）：修复前后逐项相同

`JulietTestRunnerCwe457` 的 registry 是 `DefaultCheckerRegistry.uninitReadOnly()`
——**只含 `UninitializedReadChecker`**，正好把本轮改动最大的那个 checker 单独隔离出来测。

对照方式（不是「跑两遍同一份新代码」）：

| | 实际加载的 checker | 来源 |
|---|---|---|
| A（修复前） | 旧递归实现：`hasNoPriorInit(TacFunction,TacVar,int)` + `anyIncomingInitialised(TacFunction,List,int)` | 本地仓库 `fathom-dfa-1.0.0-SNAPSHOT.jar`（2026-11-16 22:00 的 **R613** 构建）里解出的 `UninitializedReadChecker.class` |
| B（修复后） | 新索引实现：`FnIndex` / `buildIndex` / `initialisedNamesForTest` | 当前 `fathom-dfa/target/classes` |

classpath 顶替用 `getProtectionDomain().getCodeSource().getLocation()` 实测确认过，
两次跑的加载位置确实是不同的两个文件。

| 语料 | 文件 | TP | FP | FN | TN | Precision | Recall |
|---|---:|---:|---:|---:|---:|---:|---:|
| Juliet CWE-457（修复前） | 1 079 | 420 | 131 | 509 | 798 | 65.6 % | 45.2 % |
| Juliet CWE-457（修复后） | 1 079 | **420** | **131** | **509** | **798** | **65.6 %** | **45.2 %** |

⇒ **真报 / 误报判定逐项不变**。

> **口径说明（不要读错这一列）**
>
> 1. runner 自己打印的 `Precision` 其实是 `(TP + TN) / 总数`（**准确率**口径，
>    见 `AbstractJulietTestRunner.java:414`），不是标准的 `TP/(TP+FP)`；
>    标准的精确率是 `420 / (420 + 131) = 76.2 %`。
> 2. `docs/opt-log/baseline.md` 里 2026-07-13 那行 CWE-457（292 / 0 / 324 / 616）
>    **不可直接对比**：runner 的 family 归属展开逻辑在 2026-07-17 改过
>    （源码里标着 `R30 (Juliet 2026-07-17)`），计数总数口径已从 1 232 变成 1 858。
>    那个文件是 **CDT 前端时代**的快照，本轮的 Clang 前端也不该跟它对齐。

### 7.5 全工程回归（独占跑）

```
mvn -o test

fathom-rules .......  36     fathom-parser ....  41     fathom-tac ....... 290
fathom-clang ........  43     fathom-dfa ........ 1205    fathom-style ......  42
fathom-main .........  62     fathom-agent ......  17

BUILD SUCCESS（10 个模块，0 失败 / 0 错误 / 5 跳过）
```

新增的 `R614UninitReadIndexTest` 5 个用例在其中全绿。

> **这次必须独占跑。**此前并发跑过一次，报了 76 个 `NoClassDefFoundError`
> + 1 个断言失败 —— 那是**构建竞态**（我并发跑的 Juliet 指标任务重编译了
> `fathom-dfa/target/classes`），不是回归。详见 §9-8。

---

## 8. 改动清单

### 产品代码

| 文件 | 改动 |
|---|---|
| `fathom-dfa/.../checkers/UninitializedReadChecker.java` | 核心重写：每函数 `FnIndex` + 带权最短路；`hasNoPriorInit` / `anyIncomingInitialised` / `findDefinition` 被索引取代；新增 `initialisedNamesForTest` 包内钩子 |
| `fathom-dfa/.../analyze/DfaFunctionState.java` | 新增通用 `scratch(key, type, factory)` 每函数缓存 |
| `fathom-dfa/.../analyze/AnalysisEngine.java` | `safeCall` 失败时打印堆栈（截断 12 帧 + cause） |
| `fathom-dfa/.../analyze/dataflow/PathConditionTaintTransfer.java` | 两处迭代活列表 → 先快照（CME 修复） |
| `fathom-dfa/.../rule/RuleRegistry.java` | 规则顺序确定化（按名称 + UUID）；`rules()` 返回排序列表 |
| `fathom-dfa/.../store/InMemoryGlobalTACStore.java` | 调用边 `HashSet` → `LinkedHashSet`；`allFunctionIds()` → 排序 `TreeSet` |
| `fathom-dfa/.../store/DiskBackedGlobalTACStore.java` | `allFunctionIds()` → 排序 `TreeSet` |
| `fathom-main/.../scan/ScanRunner.java` | CWE 规则解析的平局按规则名决出（不再依赖迭代顺序） |

### 门禁

| 文件 | 内容 |
|---|---|
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R614UninitReadIndexTest.java` | 5 个用例：逐变量等价性、深度边界、merge 边成本、环终止、4000 指令函数的耗时上限 |

### 探针（不进产品）

| 文件 | 用途 |
|---|---|
| `$tmp\r614/ProbeUninitEquivalence.java` | 真实语料差分（逐函数逐变量，旧算法 vs 新实现） |
| `$tmp\r614/JulietCwe457Driver.java` | 不经 JUnit 直接驱动 Juliet CWE-457 runner（为了用 classpath 顶替换 checker 实现） |
| `$tmp\r614/WhichChecker.java` | 打印 `UninitializedReadChecker` 实际从哪儿加载 + 它声明了哪些方法（证明 classpath 顶替真的生效） |
| `$tmp\r614/run_scan.ps1` / `run_scan_cp.ps1` | 端到端扫描 / 可复现性对照跑 |
| `$tmp\r614/sarif_diff.py` | SARIF 逐条 + 按规则直方图差分 |

---

## 9. 经验沉淀

1. **「跑不出结果」先抓线程栈再猜**。本轮一开始的假设是「CPU 全在 Z3」，
   线程栈直接指向 `UninitializedReadChecker`——Z3 全程只做了 32 次查询。
2. **代码里写下的性能假设要按真实语料复核**。*"functions are small enough
   that a linear scan is cheaper than a cache"* 只在合成语料上成立。
3. **等价重写要连「记账规则」一起复刻**。均匀跳数的 BFS 在 6 层 merge 链上
   就和旧实现分道扬镳；边权不均匀（1 vs 2）是这类 bug 的藏身处。
4. **门禁要做变异测试**。把常量改错能让门禁红，才说明门禁有效。
5. **被吞掉的异常要留堆栈**。`e.toString()` 让一个 CME 藏了不知道多久。
6. **JDK 的 `Map.copyOf` / `Set.of` 迭代顺序每次 JVM 启动都不同**——
   任何「先匹配者胜」的逻辑都会因此变成随机。
   同理，`HashSet` 存调用边 + 并行注册 TU ⇒ 输出顺序随机。
   「可复现」是 CI 与 baseline 抑制的前提，值得单独立一条门禁。
7. **差分测试要在真实语料上做**。合成语料太浅，照不出深度记账的错误。
8. **不要对同一个模块并发跑两个 Maven 构建**。本轮第一次全工程回归报了
   76 个 `NoClassDefFoundError` + 1 个断言失败，看着像回归；
   实际是我并发跑的 Juliet 指标任务把 `fathom-dfa/target/test-classes`
   和 `target/classes` 重编译了（maven-compiler-plugin 检测到变化会
   **重建整个输出目录**），正在运行的 surefire fork 正在加载的 class 文件
   当场消失。
   判据：**所有失败集中在同一个 20 秒时间窗内**、且都是
   `NoClassDefFoundError` ⇒ 先怀疑构建竞态，别急着改产品代码；
   独占重跑一遍即可确认。
9. **「修复前 vs 修复后」的对照，不要靠回忆重建旧代码**：
   本地 Maven 仓库里的 `fathom-dfa-1.0.0-SNAPSHOT.jar` 还是上一轮（修复前）
   的构建 ⇒ 从里面解出旧 class，用 classpath 顺序顶替，
   再用 `getProtectionDomain().getCodeSource()` 实测确认加载的确实是它。
   这样拿到的对照是**真·修复前**，不是「跑了两遍同一份新代码」。
   （前提：`mvn install` 会覆盖那个 jar ⇒ 对照实验必须在 install 之前做。）

---

## 10. 遗留

1. **libxml2** 仍缺 autoconf 生成的 `config.h`；**openssl** 编译数据库未生成。
2. **356 条 `fathom:CWE-121`** 真报 / 误报未判定（现在 CWE-121 的归属已确定，
   可以开始判了）。
3. `CWE_476` / `UNINITIALIZED_READ` / `CWE_416` 的跨后端残余差异未处理。
4. CDT 两处降级（`sizeof(typedef)` 占位、`decl-spec` 认不出 `long`/`struct`）未修。
5. pip 版 libclang 不带 clang 内置头 ⇒ curl 每个 TU 仍有 21 条系统诊断。
6. `AnalysisEngine` 每个 checker × 每条指令都要走一遍 `dispatchCheckerHook`
   （zlib 一次运行 1 115 217 次分发）——还没优化，但已不构成瓶颈。
