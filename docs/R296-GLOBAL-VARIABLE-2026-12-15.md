# R296：文件作用域变量（全局）的分配种类跨过程传播

> 目标：让引擎知道**一个文件作用域变量的分配种类**，哪怕写它和释放它
> 分处两个函数、两个翻译单元。
> 这一轮**改 IR**（给变量加全局标记）⇒ `IR_VERSION` 从 `r291` 升到 `r296`；
> **runner 不动**。

---

## 1. 这一轮要做什么

R291–R295 把「分配种类跨过程传播」做到了五层：

| 轮次 | 传播的形状 |
|---|---|
| R291 | 形参：调用方把指针交给被调方 |
| R293 | 返回值：被调方分配、调用方释放 |
| R294 | 函数指针调用 / C++ 引用形参写回 |
| R295 | 容器里过一手：地址 / 数组元素 / 结构体成员 |

这五层有一个共同点：**指针是通过一次调用交出去的**，所以有**调用点**可以看。

文件作用域变量不经过任何调用：

```c
char *g;                       /* 文件作用域 */
void init(void) { g = malloc(10); }   /* 写在这里 */
void rel(void)  { delete[] g; }       /* 释放在这里 */
```

写和释放之间没有调用点，只有**一个对象**——那个变量本身。
引擎今天看不出这件事，原因不在分析层，在 IR：

> **IR 里没有全局标记。** 一个文件作用域变量的读和一个同名局部变量的读，
> 在 TAC 里是**同一个 SSA 名**（`data_0`）。R293 的文档里已经记下这条：
> 「`TacVar.globalVersion` 在 Fathom 的 TAC 里从来没被赋过值」。

所以 R296 分两步：**先在 IR 里说清「这个变量是文件作用域的」**，
**再让分析侧按对象传播它的分配种类**。

---

## 2. 先量：IR 里长什么样（探针实测）

探针 `tmp/r296/probe/ProbeR296Ir.java`（读 TAC 前端，跑在快照 class 树上）。

### 2.1 旧侧（HEAD）的 TAC

```c
/* globals.c */
char *g;                 /* 外部链接 */
static char *sg;         /* 内部链接 */
void init(void) { g = (char *)malloc(10); sg = (char *)malloc(20); }
void rel(void)  { free(g); free(sg); }
void shadow(void) { char *g = (char *)malloc(5); free(g); }
```

实测的 TAC：

```
globals:
  @g  = external global char*
  @sg = internal global char*

--- function init
    call_0 = malloc_0(10)
    cast_0 = (char*) call_0
    g_0 = cast_0
    call_1 = malloc_0(20)
    cast_1 = (char*) call_1
    sg_0 = cast_1

--- function rel
    call_0 = free_0(g_0)
    call_1 = free_0(sg_0)

--- function shadow
    call_0 = malloc_0(5)
    cast_0 = (char*) call_0
    g_0 = cast_0          ← 与 init 里的 g_0 一模一样
    call_1 = free_0(g_0)
```

三条读数：

1. 全局表（`TacProgram.globals()`）**有**这两个变量，还带链接属性 ⇒
   「哪些名字是文件作用域的」这条事实 IR 里本来就有；
2. 函数体里的 `g_0` 与 `shadow` 里的**局部** `g_0` **逐字相同** ⇒
   函数体里**没有**任何东西能区分「文件作用域的 g」和「局部遮蔽的 g」；
3. 另一个单元里的 `extern char *g;` **也**在全局表里 ⇒
   跨 TU 的两端能在同一张表上对上。

⇒ 缺的不是「全局表」，是**函数体里的引用到全局表的连接**。

### 2.2 其它两个形状

```c
char gbuf[100];                   /* 文件作用域数组 */
char *gp;                         /* 从未赋值的文件作用域指针 */
void freeGlobalArray(void) { free(gbuf); }
```

```
globals:
  @gbuf = external global char[100]
  @gp   = external global char*
--- function freeGlobalArray
    call_0 = free_0(gbuf_0)
```

`gbuf_0` 在函数体里也没有任何标记；而 `free(gbuf)` **必然**是 bug
（`gbuf` 是静态存储期）。

---

## 3. 根因与做法

### 3.1 标记放在 IR 里，不放在分析层

R279 在**分析层**重建过这件事：全局表（`TacProgram.globals()`）+ 「这个函数
自己声明了什么」（形参 + `Alloca`）。两条限制写在 R279 §7：

- **标量局部遮蔽文件作用域变量时仍分不出来** —— IR 的 SSA 版本按函数编号，
  标量局部没有 `Alloca`，分析侧看不到它的声明；
- 语料上只有 36 例，但是**过报方向**。

⇒ **「这个函数声明了什么」这件事只有前端知道。** R296 把标记打在 IR 里，
分析侧不再重建。

### 3.2 标记的形状：`TacFunction.globalRefs()`

侧表（与 R134 的 `enumTags`、R150 的 `classToParent` 同一个模式）：

```java
// TacFunction
private final Map<String, String> globalRefs;   // 版本化名 -> 文件作用域变量的源名
public void recordGlobalRef(TacOperand.TacVar var, String globalName);
public Map<String, String> globalRefs();
public String globalRefOf(TacOperand.TacVar var);
```

键是 `TacVar.toString()`（`name_version` 形式）：前端对同一个 SSA 版本会造出
好几个 `TacVar` 记录实例，结构相等才能让它们查到同一条。

### 3.3 前端怎么判「这是文件作用域的」

`TacBuilderContext` 里两张表：

| 表 | 生命周期 | 内容 |
|---|---|---|
| `fileScopeVars` | 一个翻译单元 | 文件作用域**变量**的源名 + 链接属性 |
| `globalCandidates` | 一个函数 | 「这个变量**可能**是文件作用域的」 |

降级过程：

1. 文件作用域的声明（`ctx.currentFunction() == null`）⇒
   `noteFileScopeVar(name, linkage)`；
2. 每次**产生新的 SSA 版本**（`currentVersion` / `freshVersion`）⇒
   名字的叶子在 `fileScopeVars` 里就记成一个候选；
3. 函数体降完（`exitFunction`）⇒ **候选里没有被本函数自己声明的那些**
   才是真的文件作用域引用。

**第 3 步必须等到最后**：函数自己的声明只有降完整个函数体才齐，
而「局部遮蔽全局」正是靠这一步排除的。

实测（新侧）：

```
--- function init          globalRefs={g_0=g, sg_0=sg}
--- function rel           globalRefs={g_0=g, sg_0=sg}
--- function shadow        globalRefs={}              ← 局部遮蔽，正确排除
--- function blockstatic   globalRefs={g_0=g}        ← 块作用域 static 不是文件作用域
--- function other_init    globalRefs={g_0=g}        ← 另一个单元里的 extern
--- function setIt         globalRefs={}              ← C++ 类成员不是文件作用域
--- function writeNsGlobal globalRefs={NS::nsGlobal_0=nsGlobal}
```

### 3.4 分析侧：对象的键

一个名字不是一个对象：

| 变量 | 键 | 含义 |
|---|---|---|
| `char *g;`（外部链接） | `global#g` | 整个程序一个对象 ⇒ 跨 TU 共享 |
| `static char *g;`（内部链接） | `static:<文件>#g` | 每个翻译单元一个对象 |

这套键**不是本轮新造的**：污点侧 R279 的 `GlobalVarScopes` 已经在用
（`StorageScopes.GLOBAL_SCOPE` / `STATIC_SCOPE_PREFIX`）。
本轮直接复用 `GlobalVarScopes.keyOfInFile(name, file)` ⇒
**两个分析说同一种话**，不需要再对一次账。

### 3.5 分析侧：种类是**集合**，不是单值

一个全局可以被两个函数用不同的分配器写过：

```c
void a(void) { g = malloc(10); }     /* MALLOC   */
void b(void) { g = new char[10]; }   /* NEW_ARRAY */
void rel(void) { delete[] g; }
```

释放看到的是**最后写进去的那个**。两个写者之间**没有先后关系**
（不像形参：形参的每个调用点就是一个上下文，全局的写者不是上下文），
所以判据与 R295 **相反**：

> **释放只有在「全局可能持有的每一种种类」都与释放方式矛盾时才报。**
> 有一个写者的种类与释放方式相容 ⇒ 沉默。

这与 R291–R295 的「任一矛盾即报」不同，理由是**归属不同**：
形参的调用点是可归属的上下文（错配是那个调用点的 bug），
全局的写者不是（错配在哪个写者之后发生是不知道的）。

### 3.6 分析侧：释放通常落在**副本**上

Juliet 的 68 族（跨 TU 的全局）长这样：

```c
/* 68a.cpp */
char * CWE590_..._68_badData;
void bad() { ...; CWE590_..._68_badData = data; badSink(); }

/* 68b.cpp */
extern char * CWE590_..._68_badData;
void badSink() {
    char * data = CWE590_..._68_badData;   /* ← 释放的是副本 */
    delete [] data;
}
```

释放点命名的是**局部副本**，不是全局本身 ⇒ 分析侧多了一张表：
`globalOriginByFunction`（函数 → 变量 → 它携带的那个全局的键）。
一个全局的种类因此可以穿过一次拷贝。

### 3.7 块作用域 `static` 的种类是 STATIC

`static char buf[100];`（块作用域）**不是**栈上的东西：它的存储期是
**静态存储期**，活到程序结束。IR 里本来就有这个事实
（`TacInstruction.Alloca.staticLocal`），而 `FreeNonHeapChecker` 一直把它
当成 STACK。本轮改成 STATIC —— 报告的**条数**不变（两个种类的配对表一样），
**措辞**从 "free() called on STACK memory" 变成
"free() called on STATIC memory"，而后者才是对的。

---

## 4. 实现

### 4.1 前端（fathom-tac）

| 文件 | 改动 |
|---|---|
| `ir/TacFunction.java` | 新增侧表 `globalRefs` + `recordGlobalRef` / `globalRefs` / `globalRefOf` |
| `ir/TacProgram.java` | `IR_VERSION`：`r291` → `r296` |
| `translate/TacBuilderContext.java` | `fileScopeVars` / `globalCandidates` 两张表；`noteFileScopeVar`；`leafOf`；`noteGlobalCandidate`；`publishGlobalRefs`（在 `exitFunction` 里发布） |
| `translate/DeclarationTranslator.java` | 文件作用域的变量声明 ⇒ `noteFileScopeVar(name, linkage)`；文件作用域的函数指针同样登记 |

**C++ 命名空间**：命名空间作用域的变量，**声明**记的是叶子名
（`nsGlobal`），**使用**记的是限定名（`NS::nsGlobal`）。
所以查找一律比**叶子**（`TacBuilderContext.leafOf`）。

### 4.2 分析侧（fathom-dfa）

| 文件 | 改动 |
|---|---|
| `checkers/FreeNonHeapChecker.java` | 新增 `globalKinds` / `globalWrites` / `globalOriginByFunction` / `fileByFunction` / `globalsByFile`；`ensureGlobalScopeTables`；`globalOrigins`；`recordGlobalWrite`；`resolveGlobalKinds`；`reportGlobalMismatches`；块作用域 `static` 的种类改成 STATIC |

### 4.3 三处讲究

1. **IR 的形状变了 ⇒ `IR_VERSION` 跟着升**。侧表是**新信息**，
   缓存键必须变，否则旧缓存里没有这条信息。
2. **遮蔽的判定延后到函数体降完**。前端在降级过程中随时可能看到
   一个局部声明，但「这个函数声明了什么」只有降完才齐。
3. **旧侧必须同时换回前端类和引擎类**。本轮改了两个模块，
   旧侧若只换引擎，那是一个**从来没有存在过的混合体**。

---

## 5. 用例

新增 `R296GlobalVariableCases`（16 条），分七组：

| 组 | 用例 | 条数 |
|---|---|---|
| A | 同 TU 跨过程：malloc + delete[]（报）/ malloc + free（静）/ new[] + delete[]（静）/ new[] + delete（报） | 4 |
| B | 跨 TU：外部链接（报）；两个单元各自的 `static`（静） | 2 |
| C | 域敏感：两个写者给出不同分配器（静）；两个写者一致（报） | 2 |
| D | 判别用例：局部遮蔽全局（静） | 1 |
| E | 链：一个全局持有另一个全局的指针（报） | 1 |
| F | 释放落在副本上：报 / 静 | 2 |
| G | 静态存储：块作用域 `static`（报）；文件作用域数组（报）；从未赋值的文件作用域指针（静） | 3 |
| H | 同一个函数里写又释放（报，且**只报一次**） | 1 |

覆盖的能力：**跨过程**、**跨 TU**、**域敏感**、**指向分析**
（副本指向全局）、**遮蔽判别**。

---

## 6. 测量

### 6.1 自写用例：两侧对比

两侧共用**同一份**非引擎类（runner、用例、基线），只有被测代码不同：

| 侧 | 构成 | 结果 |
|---|---|---|
| 新侧 | 工作树（前端 + 引擎） | **487 tests / 0 failures** |
| 旧侧 | **HEAD 的前端 + HEAD 的引擎** | 487 tests / **8 failures** |

旧侧失败的是**恰好那 8 条钉住新能力的用例**：

| 用例 | 旧侧读数 |
|---|---|
| `c762-r296-global-malloc-delete-array-report` | 期望 1，得 0 |
| `c762-r296-global-new-array-delete-report` | 期望 1，得 0 |
| `c762-r296-global-xtu-malloc-delete-array-report` | 期望 1，得 0 |
| `c762-r296-global-two-writers-agree-report` | 期望 1，得 0 |
| `c762-r296-global-chain-report` | 期望 1，得 0 |
| `c762-r296-global-copy-release-report` | 期望 1，得 0 |
| `c590-r296-global-array-free-report` | 期望 1，得 0 |
| `c590-r296-block-static-delete-array-report` | 期望措辞 "STATIC"，得 "STACK" |

**8 条里的 7 条是「该报没报」；第 8 条是「报了，但措辞不同」** ——
旧侧把块作用域 `static` 的存储期说成 STACK，新侧说成 STATIC（§3.7）。
这一条要单独说清楚，不能混进「漏报」里数。

另外 8 条**要求沉默**的用例两侧都沉默 ⇒ 新侧没有把旧的沉默变成误报。

**旧侧的口径校验**：旧侧在本轮开始前的 469 条用例上，
与上一轮（R295）新侧的读数**逐条相同**（0 条漂移）⇒
两侧的差别只来自被测代码，不是来自量具。

**门禁**：基线重写后 `fathom-dfa/scripts/r270_mini_case_gate.py` 通过
（519 tests / 0 failures，485 条用例与基线**逐条相同**）。

套件库存：基线（R295）469 / 430 / 32 / 7 → **R296 485 / 446 / 32 / 7**
（新增 16 条，全部 as-expected；known-gap 与 known-false-positive 不变）。

### 6.2 定向语料 A/B

**不跑全量**（用户要求）。跑的是**原理上会动的家族**：本轮只改了
`FreeNonHeapChecker`，所以只有挂了它的四个 driver 会动
（CWE-590 / CWE-761 / CWE-762 / CWE-773）。
**其余 17 个 driver 没有跑**，与前几轮的全量口径**不可比**。

| driver | 家族 | TP 旧 | TP 新 | FP 旧 | FP 新 | FN 旧 | FN 新 | TN 旧 | TN 新 |
|---|---|---|---|---|---|---|---|---|---|
| Cwe590 | CWE-590 | 2162 | **2300** | 0 | 0 | 2059 | **1921** | 4221 | 4221 |
| Cwe761 | CWE-761 | 312 | 312 | 0 | 0 | 624 | 624 | 936 | 936 |
| Cwe762 | CWE-762 | 4218 | **4440** | 0 | 0 | 1874 | **1652** | 6092 | 6092 |
| Cwe773 | CWE-773 | 212 | 212 | 185 | 185 | 22 | 22 | 49 | 49 |
| **合计** | | 6904 | **7264** | 185 | 185 | 4579 | **4219** | 11298 | 11298 |

```
Δ  TP +360   FP +0   FN −360   TN ±0
```

**两个家族动了，两个家族逐位相同**，家族集合两侧一致（可以合并）。

### 6.3 增量落在哪两族流上

按「家族 × flow 号」拆（flow 号不是文件名后缀 —— 一个 flow 在语料里有
`_68a` / `_68b` / `_68_bad` 等多种拼法）：

| driver | flow | 形状 | 旧侧漏报 | 新侧漏报 | 修好 |
|---|---|---|---|---|---|
| Cwe590 | 68 | **跨 TU 的文件作用域变量** | 92 | 0 | **92** |
| Cwe590 | 45 | 同 TU 的 `static` 文件作用域变量 | 46 | 0 | **46** |
| Cwe762 | 68 | 同上，跨 TU | 148 | 0 | **148** |
| Cwe762 | 45 | 同上，同 TU | 74 | 0 | **74** |

合计 **360**，**新增漏报 0 条**（两侧的漏报名单逐条比对：
新侧进入漏报名单的文件数 = 0）。

这两族流在语料里的原文就是本轮的目标形状（flow 45 / 68 的文件头注释
写着 "data passed as a static global variable from one function to
another"）：

```c
/* flow 45（CWE-762，同一文件） */
static char * badData;
static void badSink() { char * data = badData; delete [] data; }
void bad() { data = strdup(myString); badData = data; badSink(); }
```

⇒ 写侧是 `strdup`（MALLOC），释放侧是 `delete[]` ⇒ 配错 ⇒ 真阳性。

### 6.4 两个家族为什么没动

- **CWE-761**：它有 flow 68（跨 TU 的全局指针），但那一族的释放是
  `free(data)`，而 `data` 是在 `for (...; data++)` 里**自增**过的 ——
  要的是 R84 那个「自增指针」的识别（IR 把它降成了普通赋值），
  **与全局无关**。本轮的全局种类只参与**配对**判定，
  所以这一族逐位相同。
- **CWE-773**：资源泄漏家族，不挂 `FreeNonHeapChecker` 的配对判定 ⇒ 逐位相同。

### 6.5 性能

用 `tmp/r296/time_driver2.py` 量 **CWE-762 driver**（本轮真正动过的那个家族），
两侧**交替**跑三轮，取最小值与中位数。

> 量法上的一个教训：第一轮用的是「旧侧跑完三轮、再跑新侧三轮」，
> 读数是旧 1.28–1.36 min / 新 1.67–2.38 min（+30%）。
> 那是**噪声**：本机一直有约 40% 的背景负载（agent 运行时），
> 而分组测量会让「冷启动那一轮」整个落在同一侧。
> 改成**交替**跑、并取**最小值**（噪声下最小值最接近固有开销）之后，
> 数字才站得住。

| 轮次 | 旧侧（HEAD） | 新侧（工作树） |
|---|---|---|
| 1（冷） | 2.58 min | 2.44 min |
| 2 | 0.95 min | 1.01 min |
| 3 | 0.98 min | 1.03 min |
| **最小值** | **0.95 min** | **1.01 min** |
| **中位数** | **0.98 min** | **1.03 min** |

```
最小值对最小值：+6.7%
中位数对中位数：+5.4%
```

⇒ **本轮在 CWE-762 driver 上约 +5~7%**，对应「多走一遍全局表 + 多一遍
函数体扫描」。第 1 轮（冷）的 2.4–2.6 min 是文件缓存未热，两侧同量，
不构成差异。

⚠️ **这个 +5~7% 的可信度有限** —— 它落在本量法的**噪声底线**附近，
§6.5.1 量了同一对快照的归因，结论是「**拆不开**」。
所以这一条只能读成「**没量出可归因的成本**」，
不能读成「本轮慢了 5~7%」。

（归因：另用一个**不挂 `FreeNonHeapChecker`** 的 driver 量同一对快照，
用来把这 +5~7% 拆成「前端改动」与「检查器改动」两部分 —— 见 §6.5.1。）

### 6.5.1 归因：**做不出来**，因为差值在噪声底线以下

用 `JulietTestRunnerCwe457`（只挂 `UninitializedReadChecker`，
**不挂** `FreeNonHeapChecker`）量**同一对**快照（`tmp/r296/cp_old` / `cp_new`）：

| 侧 | 三轮 | 最小值 | 中位数 |
|---|---|---|---|
| 旧侧 | 0.47 / 0.34 / 0.30 min | 0.30 | 0.34 |
| 新侧 | 0.34 / 0.34 / 0.36 min | 0.34 | 0.34 |

⇒ **中位数对中位数：+0.8%**；最小值对最小值 +12.9%，但那是旧侧**碰巧跑出一轮 0.30** ——
不是效应，是运气。

**这个量法分辨不出来。** 判据来自 R297 那一轮：同一个 driver、
同一个脚本、同一对快照形状下，量到 **+6.4%** ——
而 R297 改的三个类在 CWE-457 那条路上**根本不会被执行**
（它只挂 `UninitializedReadChecker`）⇒ 那 +6.4% 是**噪声底线**。

⇒ **这个量法在 0.35 min 的 driver 上分辨不出 ±6% 以内的差。**
本轮那 +5~7% 落在噪声底线附近 ⇒ 拆成「前端」与「检查器」两份之后，
**两份都小于噪声**，报出来的两个数都是噪声。

**结论**：§6.5 那个 +5~7% 只能当「**没有量出可归因的成本**」来读，
不能当「本轮慢了 5~7%」。要拆开它，得换一个**噪声更小**的量法
（更长的 driver、更少的后台负载、或者按指令数而不是墙钟时间量）。

### 6.6 模块测试

模块自己的测试（surefire 会选的那些测试类，不含 Juliet 语料 driver）：

| 侧 | 测试数 | 失败 | 错误 | 跳过 |
|---|---|---|---|---|
| 新侧 | 1788 | **0** | 0 | 3 |

跑法：从**快照 class 树**上跑，不碰 `target/` —— 同工作区的另一个会话会在
跑批中途把 class 文件抽走，跑到一半 `NoClassDefFoundError` 的读数什么也说明不了。

> 记录一个本轮踩到的坑：第一次跑的时候快照正在被替换，跑到一半读到的是
> **混合 class 树**，读出 2 条失败。那次读数**作废**，不是代码的问题。
> 规则：**跑批期间不得替换快照**。

---

## 7. 边界：这一轮刻意没做的

1. **全局的写者之间没有顺序**。判据是「每一种种类都矛盾才报」，
   所以「一个写者写错、另一个写对」的形状会被放过。这是**少报方向**，
   换来的是不过报。
2. **全局的种类是控制流不敏感的**。一个变量先写 malloc 再写 new，
   集合里两种都有 ⇒ 释放 `delete[]` 时 new[] 相容 ⇒ 沉默。
3. **标量局部遮蔽文件作用域变量**现在**能**分辨了（前端知道），
   但只在**函数声明了那个名字**时成立；一个函数在**另一个块**里用
   同名全局的情形，前端的判据是「这个函数声明了这个名字」，
   因此仍然按局部处理（保守方向）。
4. **块作用域 `static` 不是文件作用域变量**。它只在**一个函数**里可见，
   跨过程传播对它没有意义，所以它不进 `globalRefs`；
   它的种类（STATIC）由 `Alloca.staticLocal` 给出。
5. **C++ 类成员不是文件作用域变量**。实测：`globalRefs={}`。
6. **命名空间作用域的变量**：标记能打上（实测
   `globalRefs={NS::nsGlobal_0=nsGlobal}`），但它的**链接属性**在
   全局表里记的是**叶子名**，而分析侧按叶子名查 ⇒ 与污点侧 R279
   的键一致。代价是**两个命名空间的同名变量会共用一个键**
   （与污点侧同一条限制）。
7. **placement new / declare 变体**（CWE-590 剩下的两族）**没做**：
   前者要「就地构造落在谁自己的缓冲区上」，后者是「指针从未分配过」，
   与本轮的机制无关。

---

## 8. 数字

| 项 | 旧侧（HEAD） | 新侧（工作树） | Δ |
|---|---|---|---|
| mini 套件 | 487 tests / **8 failures** | 487 tests / **0 failures** | 8 条钉住新能力的用例翻绿 |
| 模块测试 | — | 1788 tests / 0 failures | — |
| CWE-590 TP | 2162 | 2300 | **+138** |
| CWE-590 FP | 0 | 0 | 0 |
| CWE-590 FN | 2059 | 1921 | **−138** |
| CWE-762 TP | 4218 | 4440 | **+222** |
| CWE-762 FP | 0 | 0 | 0 |
| CWE-762 FN | 1874 | 1652 | **−222** |
| CWE-761 / CWE-773 | — | — | 逐位相同 |
| **合计 TP** | 6904 | 7264 | **+360** |
| **合计 FP** | 185 | 185 | **+0** |
| **合计 FN** | 4579 | 4219 | **−360** |
| 762 driver 耗时（最小值） | 0.95 min | 1.01 min | **+6.7%** |

新增漏报 **0** 条；要求沉默的用例两侧都沉默。

### 下一轮的缺口（已量，未做）

新侧剩余的漏报按 flow 号归拢（`tmp/r296/remaining_by_flow.py`）：

| 家族 | 形状 | 剩余漏报文件数 |
|---|---|---|
| CWE-762 | `calloc` + `delete[]`（flow 72/73/74/81/82/83/84） | 1628 |
| CWE-762 | `calloc` + `delete`（flow 01） | 24 |
| CWE-590 | `alloca` + `delete[]`（flow 72/73/74/81/82/12） | 871 |
| CWE-590 | 「声明过但从未分配」+ `delete`（flow 01–18、51–68） | 1008 |

⇒ 下一轮的主靶子已经收敛到**同一个检查器上的一类知识**：
**「这个分配器返回的是哪一种内存」**（`calloc` / `alloca` / 「从未分配」）。
本轮把「全局的种类」接上了跨过程视图，
下一轮把**分配器名字 → 种类**这张表补齐，再接一次同样的跨过程视图。
