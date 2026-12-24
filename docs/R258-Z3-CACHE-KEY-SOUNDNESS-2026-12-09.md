# R258 — Z3 查询缓存的 key 不健全 ⇒ CWE-190 基线依赖「同一 JVM 里先跑了什么」

日期：2026-12-09
范围：`fathom-dfa`（`IntegerOverflowChecker` / `Z3Solver`）+ 文档修正

---

## 0. 摘要

这一轮起因是一个**测不出来的问题**：`CWE190` 的两个 runner
（`R449Cwe190FpscandumpTest` 与 `JulietTestRunnerCwe190`）配置**逐项相同**
（同 `cweSlug`、同 `funcNameRegex`、同 `DefaultCheckerRegistry.integerOverflowOnly()`、
同 `includePaths`），但在同一套件里给出**两个不同的数**。

判决性实验结论：**两个 runner 单独跑，数字完全一致**（TP 5399 / FP 3021 / FN 397 / TN 2775）。
⇒ 差异**不是**配置差异，而是**同一 JVM 里之前跑过什么**。

根因是一个**不健全的缓存 key**：`IntegerOverflowChecker.buildZ3CacheKey`
（R455 引入）把 Z3 判定按 `(算子, 符号性, 路径条件)` 归并，
却**漏掉了两个操作数** —— 而操作数正是公式的一部分。
缓存是 `static`、JVM 生命周期的 ⇒ **一个文件的结论被复用给另一个文件的另一个表达式**。

实测复现（同一个 JVM 内）：

| 查询 | 公式 | 真实判定 | 同一 JVM 内拿到的判定 |
|---|---|---|---|
| `data * 2`，`-100 < data < 100` | `∧¬noOverflow(data, 2)` | **UNSAT**（不可能溢出） | false ✓ |
| `data * 100000000`，同一 guard | `∧¬noOverflow(data, 100000000)` | **SAT**（会溢出） | **false ✗** |

第二个查询的 key 与第一个**逐字相同** ⇒ 真实溢出被静默压掉。

⇒ 那条 R238–R245 的 `CWE190` 基线（TP 4269）记录的是**被污染的数字**，
不是「基线失效」，而是「基线不可信」。R256 文档第 10 节的旧结论已按本轮判决改写。

**污染从哪里来，分清了**（第 7 节有实测）：
- **run 内污染**（同一轮里一个文件污染另一个文件）在这个语料上**不改变结果**；
- **跨 run 污染**（同一 JVM 里前面的测试污染后面的扫描）才是那 **1130 个 TP** 的来源。

⇒ 两处泄漏必须一起看：**只修「键」不够**（键松 ⇒ 跨 run 复用就等于污染），
**只修「隔离」也不够**（隔离了 run，run 内仍会互相污染）。

**修后判决**：先跑 `JulietTestRunnerCwe191` 再跑 `JulietTestRunnerCwe190`，
CWE-190 仍是 **TP 5399 / FP 3021 / FN 397 / TN 2775**，与单独跑**逐项相同**；
而**修后**在**全套**里跑（`R449Cwe190FpscandumpTest` 就在全套里）也是
**5399 / 3021 / 397 / 2775** —— 修前全套里它是 4269。
⇒ 全套里的污染**被消除**，基线**重新变得与执行顺序、与套件组成都无关**。

---

## 1. 触发：两个逐项相同的 runner，两个数

| runner | 位置 | `cweSlug` | `registry()` | `funcNameRegex()` | `includePaths()` |
|---|---|---|---|---|---|
| `R449Cwe190FpscandumpTest` | `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/` | `CWE190_Integer_Overflow` | `DefaultCheckerRegistry.integerOverflowOnly()` | `(CWE190_Integer_Overflow__[A-Za-z0-9_]+?)_(bad\|good\w*)\(` | `JulietSupport.julietIncludePaths()` |
| `JulietTestRunnerCwe190` | `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/` | 同上 | 同上 | 同上 | 同上 |

两者都继承 `AbstractJulietTestRunner`，走同一套分桶 → 解析 → 建 store → 建调用图 → 跑引擎 → 计分流程。

- 单独跑 `JulietTestRunnerCwe190` ⇒ TP 5399 / FP 3021 / FN 397 / TN 2775
- 单独跑 `R449Cwe190FpscandumpTest` ⇒ **TP 5399 / FP 3021 / FN 397 / TN 2775**（逐项相同）
- 在全套 Juliet 里跑 ⇒ TP 4269 / FP 2294 / FN 1527 / TN 3502

`git log d58c46a..HEAD -- fathom-dfa/` 显示：**主源码与测试都零改动**
⇒ 数字的变化**不可能**来自代码变化，只能来自**运行时状态**。

---

## 2. 定位：候选的静态跨测试泄漏

引擎里有三个跨 engine run 不清空的静态量：

| # | 位置 | 机制 | 是否咬人 |
|---|---|---|---|
| 1 | `CrossFunctionConstantPropagation` | `r92PrescanDone` + `r92Global`（IdentityHashMap）第一次调用后永久复用 | 否 —— `IntegerOverflowChecker.initEngine` 每次 engine run 都先 `resetForTest()` 再 `ensurePrescanned()`，且 `postPass` 会复位触发标志 |
| 2 | `Z3Solver` | 全局 `z3QueryCount` / `z3QueryBudget` + `ThreadLocal` 的按线程计数与预算 | 部分 —— `AnalysisEngine.run()` 起始处已 `resetZ3QueryCount()`；全局**预算**原先没有复位（`Z3SolverTest` 复位了，但那是「测试自己收尾」，不是「运行自带」）⇒ **本轮一并修好**（新增 `Z3Solver.resetZ3QueryBudget()`，`AnalysisEngine.run()` 起始处调用） |
| 3 | **`IntegerOverflowChecker.z3QueryCache`（R455）** | `static ConcurrentHashMap`，按 `buildZ3CacheKey` 的结果缓存 Z3 判定，**从不在 run 之间清空** | **是 —— 见第 3 节** |

第 3 条不是「泄漏」而是**不健全**：它不是把 A 运行的结论给 B 运行，而是**把 A 表达式的结论给 B 表达式**。

---

## 3. 判决性复现：同一把尺子，两个答案

探针（`%TEMP%/r458probe`）构造两个 binop，**只有常量的取值不同**，
共用同一个 guard：

```
data * 2            ，guard: -100 < data < 100
data * 100000000    ，guard: -100 < data < 100
```

三次运行（各自独立 JVM / 共享 JVM）：

```
--- 单独跑 safe ---          keySafe = MULT|S|data_0@g0 GT -100|data_0@g0 LT 100
                            keyOver = MULT|S|data_0@g0 GT -100|data_0@g0 LT 100
                            keysEqual = true
                            verdictSafe = false      (UNSAT：确实不可能溢出)
                            cacheHits=0 cacheMisses=1

--- 单独跑 over ---          keysEqual = true
                            verdictOver = true       (SAT：确实会溢出)

--- 同一个 JVM 跑两个 ---    keysEqual = true
                            verdictSafe = false
                            verdictOver = false      ← 被 safe 的结论覆盖
                            cacheHits=1 cacheMisses=1
```

⇒ **判决**：两个查询的 key 逐字相同 ⇒ 共用一个缓存条目 ⇒
先跑的那个决定了后跑的那个的判定。

方向是**抑制**（UNSAT 覆盖 SAT）⇒ 表现为**少报**：
真实溢出被吞掉（FN 上升），同时也表现为**少报 FP**。

---

## 4. 机制：公式里有什么，key 里没有什么

`IntegerOverflowChecker.confirmOverflowViaZ3Path` 构造的约束是：

```
[路径条件…] ∧ ¬no-overflow(op, lhs, rhs)
```

其中 `lhs` / `rhs` 经 `TacToZ3.operand` 翻译：

| 操作数形状 | 进入公式的东西 |
|---|---|
| `TacConst` | **它的数值**（`mkBV(value, 32)`） |
| `TacVar` | **它的 SSA 名**（`mkBVConst(name_version, 32)`） |
| 其它形状 | `mkBV(0, 32)` |

R455 的 key 是 `(op, signedness, 排序后的路径条件)`：

```
MULT | S | data_0@g0 GT -100 | data_0@g0 LT 100
```

⇒ **操作数的取值完全不在 key 里**。
两个公式不同（`×2` 与 `×100000000`）的查询被判成同一个，
谁先跑谁说了算。

这不是「缓存记错了」也不是「并发写坏了」，
是**缓存键少了一维，而那一维恰好决定答案**。

---

## 5. 修法：把操作数放回 key

`IntegerOverflowChecker.buildZ3CacheKey` 的键改成：

```
op | signedness | 左操作数键 | 右操作数键 | 排序后的路径条件
```

操作数键**精确镜像** `TacToZ3.operand` 进公式的东西：

- **常量** → 它的数值（`C:2`、`C:100000000`）；
- **变量** → 若**没有任何路径条件约束它**，它是自由位向量：
  判定与「它是哪一个自由变量」无关 ⇒ 所有自由变量塌缩成同一类 `V:free`
  （这是保住命中率的关键）；
- **变量**且**被路径条件约束** → 它的 SSA 身份 `V:data_0@g0`
  （条件是挂在那个具体位向量上的）。

> 为什么「自由变量塌缩」是安全的：公式里只加路径条件，
> 没有被条件约束的变量在 Z3 里是任意的 BV32，
> 因此 `¬noOverflow(free₁, 2)` 与 `¬noOverflow(free₂, 2)` 是同一个公式。

修后实测：

```
keySafe = MULT|S|V:data_0@g0|C:2|data_0@g0 GT -100|data_0@g0 LT 100
keyOver = MULT|S|V:data_0@g0|C:100000000|data_0@g0 GT -100|data_0@g0 LT 100
keysEqual = false
同一 JVM：verdictSafe = false   verdictOver = true   ← 各归各位
```

---

## 6. 门禁

新增 `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R458Z3CacheSoundnessTest.java`：

| 测项 | 钉住什么 |
|---|---|
| `cacheKeyMustDistinguishConstantOperands` | 只差常量取值的两个 binop **不得共用一个 key** |
| `verdictMustNotBeReusedAcrossDifferentOperands` | 端到端：`data * 100000000` 的判定**不得**沿用 `data * 2` 的结论 |

第二条自带**夹具自检**：先断言 `data * 2` 的判定是 false（不可溢出），
再断言 `data * 100000000` 的判定是 true（可溢出）。
若夹具本身错了，第一条断言会先失败 —— **尺子先自检**。

既有门禁 `R455Z3QueryCacheTest` / `R450Z3QueryCacheTest` 仍然全绿
⇒ 修法没有把缓存打废（文件内的重复查询仍然命中）。

模块回归：`mvn -o -pl fathom-clang,fathom-tac,fathom-dfa -am test`
⇒ **1229 项测试，0 失败，5 skipped，BUILD SUCCESS**（17:32 min）。
其中 `R449Cwe190FpscandumpTest` 在全套里跑，输出 **5399 / 3021 / 397 / 2775**。

---

## 7. 对基线的影响

修后重跑 `CWE190`（**单独跑**，干净 JVM）：

| | TP | FP | FN | TN | 精确率 | 召回率 |
|---|---|---|---|---|---|---|
| 修前 · 单独跑 | 5399 | 3021 | 397 | 2775 | 70.5% | 93.2% |
| 修前 · 全套里跑 | 4269 | 2294 | 1527 | 3502 | — | — |
| **修后 · 单独跑** | **5399** | **3021** | **397** | **2775** | 70.5% | 93.2% |
| **修后 · 全套里跑** | **5399** | **3021** | **397** | **2775** | 70.5% | 93.2% |

⇒ **修后，单独跑与全套里跑逐项相同** ⇒ 全套里那 1130 个 TP 的污染**被消除**。
（最后一行来自模块回归：`mvn -pl fathom-clang,fathom-tac,fathom-dfa -am test`
跑全套时 `R449Cwe190FpscandumpTest` 就在里面，它给出的是 **5399**，不是 4269。）

**修后的单独跑数字与修前逐项相同** —— 这不是「修复没起作用」，而是**修前那次单独跑本来就是干净的**：
干净 JVM ⇒ 没有别的 run 往缓存里留条目。
而修前那次**全套**跑的 4269 之所以低，是因为**前面的测试留下的宽松键条目**污染了后面的查询。

⇒ **run 内污染在这个语料上不改变结果**（同一桶里被污染的 binop 恰好不是产生判定的那些），
**跨 run 污染才是那 1130 个 TP 的来源**。这也解释了为什么两处泄漏要一起看：
只修「键」不够（键松 ⇒ 跨 run 复用就等于污染），只修「隔离」也不够（隔离了 run，run 内还会互相污染）。

修后**顺序无关性**验证：先跑 `JulietTestRunnerCwe191` 再跑 `JulietTestRunnerCwe190`
（surefire `runOrder=reversealphabetical`）：

| 家族 | TP | FP | FN | TN | 精确率 | 召回率 |
|---|---|---|---|---|---|---|
| CWE-191（先跑） | 4086 | 1490 | 240 | 2836 | 80.0% | 94.5% |
| **CWE-190（后跑）** | **5399** | **3021** | **397** | **2775** | 70.5% | 93.2% |

⇒ CWE-190 与「单独跑」**逐项相同** ⇒ 污染已消除，基线**重新变得可复现**。

### 修前对照组：CWE-191 **不**污染 CWE-190（这条限制了因果链）

把修复回退，用**修前**的代码跑同一个组合：

| 家族 | TP | FP | FN | TN |
|---|---|---|---|---|
| CWE-191（先跑） | 4086 | 1490 | 240 | 2836 |
| **CWE-190（后跑）** | **5399** | **3021** | **397** | **2775** |

⇒ **逐项相同，也没有被污染**。
⇒ 所以「全套里 4269」的污染源**不是** CWE-191，
也**不能**说「任意一个先跑的家族都会污染 CWE-190」。

⇒ R238–R245 那条基线要**按修后的数字重建**；
R256 文档第 10 节的旧结论（「不可复现 ⇒ 基线失效」）已改写为
「可复现，但依赖同 JVM 的执行顺序 ⇒ 记录的是被污染的数字」。

### 开放问题：全套里那 1130 个 TP 的**具体污染源**是哪个家族

本轮**没有**定位到它。修前代码上跑过的组合（surefire 顺序让 CWE-190 最后跑）：

| 先跑的家族 | CWE-190 之后的 TP / FP / FN / TN | 污染？ |
|---|---|---|
| CWE-191（整数下溢，同族） | 5399 / 3021 / 397 / 2775 | **无** |
| CWE-124 + CWE-126 + CWE-127（缓冲区三族） | 5399 / 3021 / 397 / 2775 | **无** |

⇒ 已排除这四个家族。
⇒ 剩下的候选是「形状足够像」的家族（同样用 `MULT` + 同样的 guard 文本 + 同样的变量名）。
⇒ 下一步应做**二分**：把家族按两半跑，看 CWE-190 在哪一半开始掉。
⇒ 在定位之前，**不要**把「4269」当成任何有效基线。

**但「污染存在」这件事本身已经判决了**：
修前全套 = 4269，修后全套 = **5399**（模块回归里 `R449Cwe190FpscandumpTest`
就在全套里跑，它给出 5399）。
⇒ 全套里**确实有**东西在污染 CWE-190，而**修好键之后污染就没了**。
⇒ 剩下的只是「是哪一个家族（或哪一个测试类）」这个**定位问题**，
不影响「基线该是多少」的结论：**5399 / 3021 / 397 / 2775**。

> **为什么不是任意家族都会撞**：修前的键里，路径条件的文本含
> `lhs_name_version`（带 `@gN` 的全局 SSA 版本）。
> `GlobalSsaNumbering` 是**按 store** 分配编号的，
> 而 Juliet runner **按家族建 store** ⇒ 不同家族之间 `@gN` 会从头重来，
> 所以**有可能**撞上，但**不是必然**撞上：还要路径条件的
> **运算、字面量、变量名**都逐字相同。
> ⇒ 这解释了为什么机制真实存在（探针判决）而具体污染源难找：
> **要撞上，形状得足够像**。

### 耗时：这台机器上的时间不能用来归因

| 跑法 | 代码 | CWE-190 耗时 |
|---|---|---|
| 单独跑（R449 runner） | 修前 | 478 s |
| 单独跑 | 修后 | 726 s |
| 单独跑 | 修后 | 403.8 s |
| 先跑 CWE-191 再跑 CWE-190 | 修后 | 403.8 s |
| 全套里跑（模块回归） | 修后 | 699.4 s |

**同一份修后代码，两次测量相差 80%**（726 s vs 403.8 s）
⇒ **机器负载的影响是主导因素**。
⇒ 所以**不能**拿这几个数字说「修复让基线慢了 52%」—— 那是把噪声当信号。

方向上，键变细 ⇒ 能合并的查询变少 ⇒ Z3 查询数上升，这是结构性的；
但本轮**没有**做受控的查询数测量，所以**不给出具体倍数**。
要量化性能影响，需要一次受控测量（同一台机器、同样负载、修前修后各一次）。

---

## 8. 方法论

1. **「两个数不一样」先怀疑运行时状态，再怀疑代码。**
   `git log` 显示主源码零改动，是把「代码变了」这条排除掉的**最短路径**；
   剩下的解释空间里，静态状态是唯一能同时解释「同配置不同数」和「同 JVM 稳定复现」的东西。

2. **缓存键必须由「公式本身」决定，而不是由「公式的某几个显眼成分」决定。**
   R455 的键写了算子和路径条件，唯独没写操作数 ——
   而操作数是公式里**唯一带值**的部分。
   ⇒ 判据：**凡是被省掉的维度，都要能指出它为什么不影响答案**；
   指不出，就是洞。

3. **「同一 JVM 里先跑了什么」会伪装成「基线不可复现」。**
   真实情况是**可复现**的——只要你固定执行顺序。
   ⇒ 报告基线时，**执行顺序是基线的一部分**，必须写下来。

4. **探针要能自己失败。**
   本轮的探针分三次跑（各自独立 / 各自独立 / 同一个 JVM），
   第三次才有信息量；前两次是**基线校准**，用来确认「公式真的会给出不同答案」。
   如果只跑第三次，看到的「判定被覆盖」还分不清是缓存的锅还是公式本来就这样。

5. **「机制成立」不等于「就是那个现象的原因」—— 但两者可以分别判决。**
   探针证明了「键不健全 ⇒ 判定被复用」这条机制**真实存在**；
   修后全套里 `R449Cwe190FpscandumpTest` 从 4269 变成 **5399**，
   这证明**全套里确实有污染，而且被这次修复消除了**。
   但**「是哪一个家族（或哪一个测试类）在污染」**本轮**没有定位**：
   修前代码上跑 CWE-191 / CWE-124 / CWE-126 / CWE-127 都不污染。
   ⇒ 三件事分开说：**机制存在**（实测）/ **污染被消除**（实测）/
   **污染源是哪个**（**未定位**）。
   ⇒ 别拿前两件替第三件背书，也别因为第三件没定位就说前两件不成立。

6. **对照组要选对顺序。**
   本轮有一次对照实验白跑：`surefire.runOrder=reversealphabetical`
   把 `Cwe190` 排到了**第一个**跑，实验想问的是「别人先跑会不会污染它」。
   ⇒ 排序参数本身是实验设计的一部分，**跑之前先确认顺序**。

---

## 9. 环境边界

- 本轮只覆盖 **CWE-190 的 `confirmOverflowViaZ3Path` 路径**。
- `confirmOverflowViaZ3Path` 固定用 BV32（pre-R109 口径），
  64 位类型在这条路径上仍按 32 位建模 —— 本轮未动。

---

## 10. 下一个洞：CDT 后端的 C++ 对象生命周期（**已量，未修**）

R256 第 11 节记了「CDT 后端缺隐式默认构造调用」这一条。本轮用同一段源码
把两个后端**并排**跑了一遍，把边界量清楚了。

同一段源码：

```cpp
struct agg { int a; int b; };                      // 聚合类型
struct plain { int v; plain() { v = 0; } ~plain() { } };   // 有用户构造函数
template <class T> struct Holder { T v; Holder() { v = T(); } ~Holder() { } };
int use() { struct agg a; struct plain p; Holder<int> h; ... }
```

**clang 后端**（正确的样子）：

```
a_0 = alloca struct agg{int a, int b}, a
call_0 = "agg"() [this=a_0]        ← 聚合类型也有一次（trivial 的）默认构造
p_0 = alloca struct plain{int v}, p
call_1 = "plain"() [this=p_0]
h_0 = alloca struct Holder{int v}, h
call_2 = "Holder"() [this=h_0]
...
call_6 = "~Holder"() [this=h_0]    ← 析构调用也有
call_7 = "~plain"() [this=p_0]
call_8 = "~agg"() [this=a_0]
```

**CDT 后端**（现状）：

```
call_0 = take_0(8)
call_1 = take_0(4)
binop_0 = call_0 + call_1
call_2 = take_0(4)
binop_1 = binop_0 + call_2
return binop_1
```

⇒ 差异清单（实测，不是推断）：

| | clang 后端 | CDT 后端 |
|---|---|---|
| 局部类对象 | `alloca` | 变量声明了，`alloca` 被 mem2reg 消掉 |
| 隐式默认构造调用 | ✓（聚合类型也有） | **✗** |
| 析构调用 | ✓ | **✗** |

⇒ **构造体与析构体本身都在 TAC 里**（`function plain()` / `function ~plain()` / `function Holder()`），
只是**没有调用点** ⇒ 它们在调用图上**不可达**。
后果：R450 那套「ctor 写字段、dtor 读字段」的机制在 CDT 后端**完全不成立**。

**要修需要三样东西**（下一轮的规格）：

1. **判定「这个类有用户构造函数」** —— 需要类型信息：
   CDT 的**使用处**（`struct plain p;`）拿到的是 `IASTElaboratedTypeSpecifier`，
   只有 tag 名，没有方法表；**声明处**才有 `ICPPASTCompositeTypeSpecifier`。
   ⇒ 需要翻译器自己维护一张「类 → 是否有用户构造函数」的表
   （现在只有 `TacProgram.classToParent()` 这张继承边表）。
2. **合成隐式默认构造调用** —— `DeclarationTranslator.translateSimpleDecl` 里，
   类类型局部变量且**没有初始值**时补一次 `Call(v0, "ClassName", [])`。
   R257 已经把「构造调用按类名命名」这件事做完了（`InitializerTranslator.constructorNameOf`），
   可以直接复用。
3. **合成析构调用** —— 需要在作用域退出处补 `Call(v0, "~ClassName", [])`，
   这一半 CDT 侧**完全没有**，比前一半大。

⇒ 影响面：Juliet 语料以过程式 C/C++ 为主，类形态少；
真正的价值在**通用 C++ 代码**上。
本轮**未修**，留作下一轮。

---

## 11. 静态状态审计：同族还剩六处（只读审计，**本轮未修**）

用一个只读子代理把 `fathom-dfa/src/main/java` 里的**类级静态字段**全量清点了一遍，
逐个核对「键是否完备」与「是否按 engine run 复位」。
（审计是在本轮**临时回退**修复的工作树上做的，所以它报告「R455 键未修」——
那是回退造成的，不是仓库状态。）

结论：**六处 UNSAFE**，其中第 1 处是本轮修的，其余留作下一轮。

| # | 位置 | 机制 | 后果 |
|---|---|---|---|
| U1 | `IntegerOverflowChecker.z3QueryCache` | R455 的键漏掉操作数 | **本轮已修** |
| U2 | `IntegerOverflowChecker.r450Z3QueryCache` | **Z3 的 UNKNOWN / 超时被当成 UNSAT 写进缓存** | 一次 30 s 超时（瞬时、依赖机器负载）会把该键**永久**写成「无下溢」⇒ 真实下溢被静默 |
| U3 | `ReverseTaintWalker.SHARED_INTERPRETER` → `SymbolicInterpreter.bvCache` | 静态共享的 interpreter 持有 **Z3 AST 对象**，而 AST 绑定在造它的 Context 上；那个 Context 用完即关 | 跨 run 复用**已关闭 Context 的 AST** ⇒ 求解出错 ⇒ 判定退化为 UNKNOWN ⇒ 路径被保留 ⇒ 本该 UNSAT 压掉的 FP 变成 FP |
| U4 | `SuppressionRegistry.DEFAULT` | 进程级抑制规则表（`CopyOnWriteArrayList`），`register` 是加法、不去重 | 任何注册过规则的代码段会改变**之后所有 run** 的 finding 集合 |
| U5 | `TaintChecker.firstInit` + 它守护的 9 个集合 | 复位闩锁；把它翻回 `true` 的**唯一**生产路径是 `TaintChecker.postPass` **末尾**的块 | 若某 run 在到达那个块之前异常退出（`postPass` 抛 `RuntimeException` 被 `safeCall` 吞掉），闩锁卡在 `false` ⇒ **下一个 run 跳过清空** ⇒ 上一个 run 的 sink 摘要、全局变量 taint、类字段 taint 泄漏进下一个 run |
| U6 | `ReverseTaintWalker.RESOLVER` | 静态 resolver，由 `AnalysisEngine` **构造器**安装，闭包捕获**那一台** engine 的 callGraph | 两台 engine 同时活着时，后构造的覆盖前者 ⇒ 前一台的 reverse walk 按**另一台** engine 的 store 解析被调用者 |

U2 值得单独说一句：源码里**已经写着**这个风险 ——
「Z3 UNKNOWN (timeout) would also produce a null model and be cached as UNSAT,
which would mask a real TP on a re-run」——
并且接受了这个风险换性能。
它影响的是 **CWE-191 下溢路径**（`doUnderflowQuery`）；
CWE-190 那条路径（`confirmOverflowViaZ3Path`）遇到 UNKNOWN 判 `true`（不抑制），
所以**方向是保守的**，不会少报。

⇒ **下一轮的优先级**：U2（已确认的真洞，且有源码自证）→ U3 → U5 → U6 → U4。
⇒ U2/U3/U4/U5/U6 **本轮未修**，在这里记下，是为了让下一轮不必重新考古。

### 本轮排除掉的

- `CrossFunctionConstantPropagation.r92Global` / `r92PrescanDone`：
  身份键（`IdentityHashMap` + `TacFunction`），且两个 checker 的 `initEngine` 在
  `ensurePrescanned` 前都先 `resetForTest()` ⇒ **安全**。
- `OutOfBoundsChecker.calleeByName`：`initEngine` 先 `clear()` 再按本次 callGraph 重建 ⇒ **安全**。
- `Z3Solver` 的 `ThreadLocal`（计数 / 预算 / Context / 超时）：每次 (checker, fn) 派发设置、`finally` 恢复 ⇒ **安全**。
- `TacFunction` 未覆写 `equals`/`hashCode` ⇒ 以它为键的缓存都是**身份键** ⇒ **安全**。
