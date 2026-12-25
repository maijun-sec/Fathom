# R447：**存储期说了算** —— 只有**自动存储期**的局部变量才可能是「未初始化」

## 1. 观察：**指针形状**是「局部」的**代理判据**，而这个代理**两头都错**

### 1.1 症状（自写，最小的形状）

```c
extern int use(int v);
void f(void) { int x; use(x); }
```

引擎**一句话都不说**。同一个文件里换一个形状就有话说：

```c
extern int use(char *s);
void g(void) { char *p; use(p); }   /* 报出来了 */
```

⇒ **是不是指针，决定了报不报**。可 CWE-457 是「读未初始化的变量」，跟指针没关系。

### 1.2 读出来的 TAC（`TacDump`）

```
FUNCTION f
  BLOCK entry
    call_0 = use_0(x_0)
    nop
    return
```

`x_0` **被读了，但在这个函数里从无定义**：没有 `Assign`、没有 `Alloca`、没有 `Store`。

### 1.3 事实**在 IR 里**（`UninitFacts` 探针）

探针把三个事实一次打出来（局部声明、文件作用域引用、初始化证据）：

| 形状 | `localStorage` | `globalRef` | 初始化证据 | 旧侧发现 |
|---|---|---|---|---|
| `int x; use(x);` | `{x=AUTOMATIC}` | null | **无** | **0** |
| `int x = 1; use(x);` | `{x=AUTOMATIC}` | null | 有 | 0 |
| `int g; use(g);`（文件作用域） | `{}` | **g** | 无 | 0 |
| `static int x; use(x);` | `{x=STATIC}` | null | 无 | 0 |
| `void f(int p){ use(p); }` | `{}` | null | 无 | 0 |
| `char *p; use(p);` | `{p=AUTOMATIC}` | null | 无 | **1** |
| `char *g; use(g);`（文件作用域） | `{}` | **g** | 无 | **1** ⚠ |

⇒ 事实齐备，**唯独最后两行的判定是反的**：局部指针报了，**标量局部没报**，**文件作用域指针也报了**。

### 1.4 根因：`Pattern 2` 问的是「实参**像不像指针**」

`UninitializedReadChecker.initState` 的 `Pattern 2`（调用实参那条）：

```java
if (isPointerLike(fv) && !isParameter(fn, fv)) {
    if (hasNoPriorInit(index, fv)) { s.annotate(uninitKind); }
}
```

`isPointerLike` 问的是**类型**，而这条路径真正想问的是**「这个变量是不是本函数自己声明、并且从没给过值的局部变量」**。用类型当代理，两个方向都错：

- **漏**：标量局部（`int` / `long` / `int64_t` / `double`）**不是**指针 ⇒ 永远进不了这条分支。
  这正是 Juliet CWE-457 的 `int` / `long` / `int64_t` / `double` 四个子家族 —— 整个家族沉默。
- **误**：文件作用域指针**是**指针 ⇒ 被报出来。可文件作用域对象是**静态存储期**、
  程序启动前**零初始化**，读它是**有定义的**行为，不是「读未初始化」。
  同理，**块作用域 `static`** 也是静态存储期。

### 1.5 ★ 语料的形状（`CWE457_..._double_01.c`）

```c
void CWE457_Use_of_Uninitialized_Variable__double_01_bad()
{
    double data;
    ;                                  /* empty statement */
    printDoubleLine(data);             /* 用之前没有赋值 */
}
```

好侧两个孪生兄弟（`goodG2B` / `goodB2G`）都是**先赋值再读** ⇒ 引擎必须闭嘴。

⇒ **语料要的那条通道，和引擎要走的那条通道，不是同一条。**

## 2. 机制

### 2.1 判据换成**存储期**（前端 R369 已经记下来了）

前端在 `DeclarationTranslator` 里对**每一个块作用域声明**调用
`ctx.noteLocalStorage(name, isStatic)`，在函数结束时由 `publishLocalStorage`
发布成 `TacFunction.localStorage()`：**源名 → 存储期**（`AUTOMATIC` / `STATIC`）。

这条事实正好回答「这个对象在函数开始前是不是已经有过值了」：

| 存储期 | 函数开始前的值 | 可能是未初始化吗 |
|---|---|---|
| `AUTOMATIC`（普通局部） | **无** | **是** |
| `STATIC`（块作用域 `static`） | 零初始化 | 否 |
| 文件作用域对象 | 零初始化 | 否 |
| 形参 | 调用方给的值 | 否（R174 的 C ABI 规则） |

### 2.2 新判据 `isUninitialisedLocal(fn, index, v)`

```java
private static boolean isUninitialisedLocal(TacFunction fn, FnIndex index,
                                            TacOperand.TacVar v) {
    if (isParameter(fn, v)) return false;                       // R174：形参由调用方给值
    if (!hasAutomaticStorage(fn, index, v)) return false;        // R369：存储期
    if (fn.globalRefOf(v) != null) return false;                // R296：文件作用域对象
    if (index.writtenThrough.contains(v.name())) return false;   // R447：被调方透过引用写回
    return hasNoPriorInit(index, v);                            // R614：本函数给过值吗
}
```

四条事实各管一件事，缺一条都会误判：

- **少了 R174** ⇒ 每一个「把形参传下去」的调用都成发现（zlib 的老教训）。
- **少了 R369** ⇒ 回到「指针形状」那个代理：标量漏、文件作用域误。
- **少了 R296** ⇒ 局部**遮蔽**文件作用域变量时，两边说的是同一个名字、两个对象，
  词表必须对齐（R296 的教训：同一套作用域键）。
- **少了 R447 的写回通道** ⇒ C++ 引用变体（`goodG2BSource(data)` 透过引用写回）
  在好侧也报。

`isPointerLike` 随本轮**删除**（它在本文件里只有这一处用）。

### 2.3 存储期的**第二个来源**：栈槽

手搓的 TAC（没有声明表）没有 `localStorage()`。所以判据还有第二来源：

```java
TacInstruction def = index.defByName.get(v.name());
return def instanceof TacInstruction.Alloca al && !al.staticLocal();
```

`Alloca` 自带存储期标志，**不是 static 的槽就是自动的**。
CWE-457 的经典形状（promotion 留下槽 + UNINIT 哨兵）正是这种 TAC，它必须继续报。

### 2.4 ★ 跨过程通道：**被调方透过引用写回**

C++ 引用变体（语料 flow 43 / 62 / 63）里，调用方把局部交给被调方，
被调方**透过引用形参**写回：

```cpp
void goodG2BSource(double &data) { data = 5.0; }   // 写进调用方的对象
void goodG2B() { double data; goodG2BSource(data); printDoubleLine(data); }
```

⇒ 调用方读到的那个值，**是被调方的业务，不是调用方的** ⇒ 调用方不能判它「未初始化」。

通道分两层（和项目里其它跨过程分析同一套分工）：

| 层 | 谁说的 | 说了什么 |
|---|---|---|
| **摘要** | `analyze/ReferenceWrites.writesThrough(callee, i)`（新文件） | 「我透过第 i 个形参写回」 |
| **绑定** | `UninitializedReadChecker.calleeWritesThrough`（调用图 + 按位置） | 「这次调用把实参 i 绑在形参 i 上」 |

绑定走**调用图**（`callGraph.callSitesFrom` + `CallSite.candidates()`），
不另造名字查找 —— 同名函数会把结论串到别的定义上。

**被调方不在程序里 ⇒ 按传值处理**：C ABI 传值；C++ 引用形参必然要求程序里有那个函数，
程序里没有 ⇒ 它不可能是引用 ⇒ 仍报。

### 2.5 为什么 `globalRefOf` 这一条是**冗余但保留**的

R296 的 `publishGlobalRefs` 里有一条：**函数自己声明的名字，永远不是文件作用域引用**
（局部遮蔽全局）。所以一个「本函数声明的自动局部」在 `globalRefs` 里一定查不到，
这一条按理是冗余的。

保留它的理由是**词表对齐**：一条通道说「这个名字是本函数的局部」，另一条通道说
「这个名字是文件作用域对象」，两条必须对同一个对象给同一个答案。留着它，下一次
有人改 `publishGlobalRefs` 时，这里会先红。

### 2.6 本轮**没有**动的

- **IR 不动**（`localStorage` 是 R369 就有的事实）。
- **规则不动**（还是 `UninitRead` / CWE-457）。
- **判定形态不动**（还是 `Call` 的**第一个实参**）。
- `Pattern 1 / 3 / 4`（load / member load / extract value）**不动**。

## 3. 测量

### 3.1 自写用例（主证据）

`R447MatrixCases.java`：**4 格 × 两态 + 3 守卫 = 11 条**。

| 用例 | 形状 | 旧侧 | 新侧 |
|---|---|---|---|
| `c457-r447-scalar-local-report` | 标量局部，读在写之前 | **0** | 1 |
| `c457-r447-scalar-local-quiet` | 同一形状，先赋值 | 0 | 0 |
| `c457-r447-file-scope-object-report` | 声明挪到文件作用域 | 1 | 1 |
| `c457-r447-file-scope-object-quiet` | 文件作用域对象被读 | **1** | 0 |
| `c457-r447-static-local-report` | 块作用域 `static`，读在写之前 | **0** | 1 |
| `c457-r447-static-local-quiet` | 块作用域 `static` 被读 | 0 | 0 |
| `c457-r447-reference-write-report` | 被调方透过引用写回 | **0** | 2 |
| `c457-r447-reference-write-quiet` | 同一形状，被调方写回 | 0 | 0 |
| `c457-r447-parameter`（守卫） | 形参 | 0 | 0 |
| `c457-r447-call-result`（守卫） | 调用结果 | **1** | 0 |
| `c457-r447-reference-write-pointer`（守卫） | 指针局部 + 引用写回 | **2** | 0 |

⇒ 旧侧**恰好**在靶子上红，新侧全绿。

### 3.2 模块套件（`fathom-dfa`，两侧同套测试类）

| 侧 | tests | successful | failed |
|---|---|---|---|
| 旧（R446 = HEAD） | 3325 | 3311 | **8** |
| 新（R447） | 3325 | 3319 | **0** |

旧侧那 8 条**全部**是本轮的靶子（7 条迷你用例 + 1 条矩阵版的
`theHundredAndThirtySecondEditionCellsAreGreen`），没有一条是别的用例变红。

### 3.3 能力矩阵 A/B

`1066` 格：**SAME 1062 / CHANGED 4** —— 变化的 4 格**全部**是本轮的靶子
（`scalar-local-report`、`static-local-report`、`file-scope-object-quiet`、
`reference-write-report`）。

### 3.4 迷你用例闸门

```
suite: tests=1670 failures=0 errors=0 skipped=0
  cases                    1636   (旧 1625)
  as-expected              1607   (旧 1595)
  known-gaps                 22   (旧 23)
  known-false-positives       7   (不变)
GATE PASSED
```

`c457-report` 由 **KNOWN_GAP** 改成 **as-expected**（它现在能报了）⇒ known-gaps 23→22。

### 3.5 语料普查（14 家族）

**会动的家族**只有挂了「未初始化读」检查器的那些：CWE-457（`uninit` 注册表）
和 13 个 `_ALL`（`all()` 里含它）。其余家族（6 个 `_OOB`、CWE-415、CWE-416、
CWE-590/401、CWE-476）**注册表里没有这个检查器，原理上不会动**，**本轮没跑**。

单位是**文件行**（runner 的归因是桶级，一个发现影响整个桶的文件）：

| 家族 | 桶 | TP 旧 | TP 新 | FP 旧 | FP 新 | ΔTP |
|---|---|---|---|---|---|---|
| CWE247_ALL | 18 | 18 | 18 | 0 | 0 | +0 |
| CWE256_ALL | 96 | 164 | 164 | 112 | 112 | +0 |
| CWE390_ALL | 90 | 90 | 90 | 18 | 18 | +0 |
| CWE400_ALL | 720 | 1230 | 1230 | 834 | 834 | +0 |
| CWE427_ALL | 480 | 780 | 780 | 530 | 530 | +0 |
| **CWE457_UNINIT** | 948 | 540 | **628** | 251 | **253** | **+88** |
| CWE459_ALL | 36 | 36 | 36 | 0 | 0 | +0 |
| CWE506_ALL | 158 | 158 | 158 | 0 | 0 | +0 |
| CWE534_ALL | 36 | 36 | 36 | 0 | 0 | +0 |
| CWE606_ALL | 480 | 820 | 820 | 560 | 560 | +0 |
| **CWE675_ALL** | 192 | 286 | **292** | 174 | 174 | **+6** |
| **CWE773_ALL** | 144 | 226 | 226 | 111 | **119** | +0（**+8 FP**） |
| **CWE775_ALL** | 144 | 234 | 234 | 112 | **120** | +0（**+8 FP**） |
| FLOW17_ALL | 1603 | 1593 | 1593 | 403 | 403 | +0 |
| **合计** | 5145 | 6211 | **6305** | 3105 | **3123** | **+94** |

口径检查：旧侧（= R446 的新侧，同一台引擎）重跑一遍，与复制过来的文件
**逐字节相同**（`IDENTICAL`）⇒ 两边同口径。

**CWE-457 的 +88 落在哪**：按子家族看，只有 `int` / `long` / `int64_t` / `double`
四个标量子家族从「整族沉默」变成 21 个桶报（每族 +20 桶 = +80 行），
其余 39 个子家族**逐字节相同**。

### 3.6 ⚠ 本轮引入的**误报**（如实报，不藏）

| 家族 | FP 旧 | FP 新 | 差 |
|---|---|---|---|
| CWE457_UNINIT | 251 | 253 | **+2** |
| CWE773_ALL | 111 | 119 | **+8** |
| CWE775_ALL | 112 | 120 | **+8** |

**共 +18 行**，全部集中在**同一个形状**：

```c
/* 调用方 */
int data;
data = -1;
data = OPEN("x.txt", ...);        /* 值是有的 */
sink(&data);                       /* 把地址交给被调方 */

/* 被调方 */
void sink(int *dataPtr) {
    int data = *dataPtr;           /* ← 值来自调用方 */
    close(data);                   /* ← 这里被报了「未初始化」 */
}
```

**根因**：`data = *dataPtr` 里的 `data` 是**调用方的对象的一份拷贝**，
它有没有值**只有调用方知道**；被调方在**自己**的词表里看不到调用方的初始化证据，
于是把它当成「本函数从没给过值的局部」。

⇒ 这是**另一个问题**，不是本轮的机制错；它是下一轮的主题（见 §5）。

### 3.7 性能

**方法**：CWE-457 的 `uninit` 注册表、步长 5（约 190 个文件），**每侧一个 JVM**，
两侧交替跑，报告 **最小值** 与中位数（底噪之下，最小值估计内在开销）。

**先测底噪**：AGENTS.md 要求用**证明无害**的改动标定底噪 —— 这里就是**旧侧对旧侧**
（`time_floor.py`）。本机测了**两次**（AGENTS.md：底噪随主机负载变化，要测两次）：

| 底噪测量 | min | median | max | max−min | median−min |
|---|---|---|---|---|---|
| 第 1 次（旧侧对旧侧） | 0.16 | 0.18 | 0.21 | **28.4 %** | 12.7 % |
| 第 2 次（旧侧对旧侧） | 0.16 | 0.20 | 0.20 | **27.6 %** | 25.6 % |

⇒ 本机在这条 driver 上的底噪是 **≈28 %**（max−min）。

**再测两侧**（`time_family.py`，旧侧 = R446 = HEAD，新侧 = R447）：

| 侧 | min | median | max |
|---|---|---|---|
| 旧（R446） | 0.20 | 0.21 | 0.22 |
| 新（R447） | 0.19 | 0.19 | 0.20 |

- min 对 min：**−7.6 %**
- median 对 median：**−9.8 %**

⇒ **测不出差别**：差值（7.6 % / 9.8 %）**远小于**本机底噪（≈28 %）。
方向上是**略快**，但底噪之下这个数字没有意义 ⇒ 不写成一个「提速 X %」的结论。

**为什么没有更快的机制**：R447 把「实参像不像指针」这个**类型判据**换成了
「这个变量是不是本函数自己的、**自动存储期**的局部」——判据变便宜了，
但同时多了一条**跨过程通道**（`ReferenceWrites` + 调用图绑定），
后者要为每个被调方**建一遍调用方索引**。两边抵掉，结果落在底噪里。

## 4. 留账（本轮**没做**的）

- **调用实参只看第一个**：`f(a, b)` 里 `b` 仍然沉默。
- **算术 / 赋值 / 返回处的标量读仍沉默**：`Pattern 1 / 3 / 4` 问的还是「存储」，
  「值」那一半还没分开（下一轮的一半）。
- **`int x = *localPtr;`（读本地指针）**这类「值来自未初始化缓冲」仍可能被报。
- **存储期按基名匹配**：影子声明（同名不同对象）仍是粗的；R296 的
  「局部遮蔽全局」角落没动。
- **被调方读到的值是调用方的对象**：本轮没解决（§3.6 的 +18 行误报）。
- **`malloc` 家族的存储**：分配器返回的存储其实**没有初始化**，但旧规则把
  `alloc` 家族当成了「存储已初始化」的证据 ⇒ `*_array_malloc_no_init` 家族
  仍然沉默（**旧账**，不是本轮造成）。而 `*_array_alloca_no_init` 家族能报，
  是因为语料里的 `ALLOCA` 宏名与家族表里的 `alloca` **大小写不同** ——
  这是一条**巧合**，本轮没碰它，但它决定了「分配器的存储」这件事的现状。

## 5. 下一轮

**R448：被调方读到的值是调用方的**（值与存储是两件事）。

- 把**证据表拆成两套**：**值**（`Pattern 2` 问的）与**存储**（`Pattern 1/3/4` 问的）。
  一个调用的**返回值是值**（被调方造出来的），但**不是存储**（分配器返回的
  存储没有初始化）⇒ 「调用结果」这条证据只能进「值」那一套。
- 新通道：**被调方透过形参读到的值，是调用方的对象** ⇒ 由**调用方**的状态决定，
  绑定按**位置**（实参 i ↔ 形参 i），实参必须是**调用方对象的地址**。
  判据是 **must**（每个已知调用点都给了已初始化的对象，才算已初始化）。

## 6. 文件

| 文件 | 改什么 |
|---|---|
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/quality/UninitializedReadChecker.java` | `isUninitialisedLocal`（存储期 + 文件作用域 + 写回通道）、`hasAutomaticStorage`、`ReferenceWrites` 通道、`isPointerLike` 删除 |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/ReferenceWrites.java` | **新**：被调方「透过第 i 个形参写回」的读取器 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R447MatrixCases.java` | **新**：4 格 × 两态 + 3 守卫 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/MiniCases.java` | 登记本轮的格与守卫 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/RuleMiniCases.java` | `c457-report` 由 KNOWN_GAP 改成 as-expected |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/MatrixRegressionTest.java` | 登记本轮的格（`MATRIX_CELLS` 521→525）与新一版的绿断言 |
| `fathom-dfa/scripts/r270_mini_case_baseline.txt` | 闸门基线（1636 / 1607 / 22 / 7） |
| `fathom-dfa/docs/R447-STORAGE-DURATION-2026-12-31.md` | 本文 |

可回放的补丁：`tmp/r447/apply_r447.py make` / `apply`。
