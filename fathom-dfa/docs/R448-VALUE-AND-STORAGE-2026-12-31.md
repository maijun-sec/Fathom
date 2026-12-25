# R448：**值与存储是两件事** —— 被调方读到的那个值，是**调用方**的对象

## 1. 观察：R447 把「标量局部」报出来以后，暴露了**第二个**问题

### 1.1 症状（语料形状，CWE-773）

```c
/* 调用方 */
void ..._open_63_bad(void) {
    int data;
    data = -1;
    data = OPEN("BadSource_open.txt", O_RDWR|O_CREAT, S_IREAD|S_IWRITE);
    ..._open_63b_badSink(&data);
}

/* 被调方 */
void ..._open_63b_badSink(int *dataPtr) {
    int data = *dataPtr;     /* ← 值来自调用方 */
    data = OPEN("BadSink_open.txt", ...);
    if (data != -1) { CLOSE(data); }   /* ← 这里被报了「未初始化」 */
}
```

被调方报的那条是**误报**：`data` 是**调用方**那份 `data` 的拷贝，
而调用方给了它值（`OPEN` 的返回值）。

### 1.2 ★ 与 CWE-457 的 flow-63 形状**逐字同形**，只有一点不同

```c
/* CWE-457 的被调方（真阳性） */
void ..._int_63b_badSink(int *dataPtr) {
    int data = *dataPtr;
    printIntLine(data);        /* ← 这一条该报 */
}
/* 它的调用方 */
void ..._int_63_bad(void) {
    int data;                  /* ← 从没给过值 */
    ..._int_63b_badSink(&data);
}
```

⇒ 两个被调方的**代码一模一样**，差别**只在调用方**：调用方给没给那个对象值。

⇒ **本地判据区分不了它们** ⇒ 只能**跨过程**。

### 1.3 顺带暴露的第二件事：**值**与**存储**

把「调用的返回值是值」这条规则无条件加进证据表，CWE-457 的
`*_array_alloca_no_init` 家族**整族沉默**（−54 个桶）：

```c
int *data = ALLOCA(10*sizeof(int));   /* 值是有的，存储没有 */
for (i = 0; i < 10; i++) printIntLine(data[i]);   /* 读的是没有初始化的存储 */
```

⇒ **返回值是「值」的定义，不是「存储」的定义**：
分配器返回一个**有定义的指针**和一片**没有初始化的存储**。

## 2. 机制

### 2.1 证据表拆成**两套**：`存储` 与 `值`

| 集合 | 谁在问 | base case |
|---|---|---|
| `initialized`（存储） | `Pattern 1 / 3 / 4`（load / member load / extract value） | 显式写、常量初始化、栈槽、**分配家族**的调用、输出缓冲源……（**R614 原样**） |
| `valueInitialized`（值） | `Pattern 2`（调用实参） | 上面全部 **+ 每个调用的返回值** **+ 调用方给过值的拷贝** |

**存储集合的判定一个字节都没动** ⇒ `*_array_alloca_no_init` 家族照旧报 ✓。

### 2.2 「调用结果是值」这条新 base case

```java
if (ins instanceof TacInstruction.Call c
        && c.target() instanceof TacOperand.TacVar dst) {
    callTargets.add(dst.name());        // 值集合的 base case
    // 存储集合的 base case 还是 R614 的那一条（分配家族 / 输出缓冲源）
    String callee = calleeNameOf(c.function());
    if (matchesAnyPrefix(callee, alloc) || isOutputBufferSource(callee)) {
        baseCases.add(dst.name());
    }
}
```

理由：被调方返回的是一个**值**；它是不是**没初始化**，是**被调方**的事，
在**调用方**这里报「未初始化局部」是判错了地方。

### 2.3 ★ 新通道：**被调方透过形参读到的值，是调用方的对象**

被调方的局部 `copy = *dataPtr` 是**调用方对象的一份拷贝**。
它有没有值，**只有调用方知道** ⇒ 被调方不能自己判。

三层，和项目里其它跨过程分析同一套分工：

| 层 | 谁说的 | 说了什么 |
|---|---|---|
| **定位** | `collectReadThroughParams` | 「我的 `copy` 是透过第 i 个形参读出来的」 |
| **绑定** | `applyCallerState`（调用图 `callSitesTo` + 按位置） | 「这次调用的实参 i 落在形参 i 上」 |
| **状态** | `callerObjectInitialised` | 「调用方给过那个对象值吗」 |

**绑定按位置**（实参 i ↔ 形参 i）；实参必须是**调用方对象的地址**
（`&x`）。实参是**普通指针**时，交出去的是**指向物**，它的身份不是调用方的局部
⇒ 说什么都不算 ⇒ 仍旧按原样报（保守方向）。

**判据是 must**：**每一个**已知调用点都交来了「调用方已初始化」的对象，
才算「已初始化」。有一个调用点交来的是没初始化的对象，就**不算** ——
那个发现本来就该落在**调用方**身上。

调用方「已初始化」的四种判据：

1. 调用方自己的证据表说它被写过；
2. 它是调用方的**形参**（C ABI：调用方收到的是值）；
3. 它是**块作用域 `static`**（静态存储期，零初始化）；
4. 它是**文件作用域对象**（零初始化）。

### 2.4 ★ 第 4 条要**另一张表**：`GlobalVarScopes`

第 4 条不是免费的。前端的 `globalRefs()` 表记的是函数**用过**哪些文件作用域对象，
而**取地址不算「用」**：

```c
int g_data;
void caller(void) { sink(&g_data); }   /* 只取地址 ⇒ globalRefs() 里没有 g_data */
```

⇒ 通道分不出「调用方交来的是**零初始化的文件作用域对象**」和
「调用方交来的是**从没写过的局部**」⇒ 守卫用例 `c457-r448-caller-global` 红了。

判「这个名字是不是调用方那个文件里的文件作用域对象」的**读取器**是
**程序的作用域表**（`GlobalVarScopes`）—— 污点侧用的就是这一套，
**两个分析用同一套作用域键**（R279 的纪律）：

```java
if (scopes != null && scopes.keyOfInFunction(fn.name(), name) != null) {
    return true;      // 文件作用域对象 ⇒ 静态存储期 ⇒ 零初始化
}
```

**顺序很重要**：调用方**自己声明**的名字是调用方的对象，
局部**遮蔽**同名文件作用域变量时是两个对象 ⇒ 先问声明表，再问作用域表；
声明表说「AUTOMATIC」就**到此为止**（调用方的证据表已经说了「没给值」）。

作用域表由 `ProgramTables` **每轮建一次**、所有检查器共用（R318 的做法），
本轮没有引入第二份。

### 2.5 本轮**没有**动的

- **IR 不动**。
- **规则不动**（还是 `UninitRead` / CWE-457）。
- **存储集合的判定不动**（R614 原样）。
- `Pattern 1 / 3 / 4` 的问法不动。

## 3. 测量

### 3.1 自写用例（主证据）

`R448MatrixCases.java`：**2 格 × 两态 + 3 守卫 = 7 条**。

| 用例 | 形状 | 旧侧（R447） | 新侧（R448） |
|---|---|---|---|
| `c457-r448-caller-object-report` | 被调方透过形参读**调用方**的对象，调用方**没给值** | 1 | 1 |
| `c457-r448-caller-object-quiet` | 同一形状，调用方**给了值** | **1** | 0 |
| `c457-r448-value-and-storage-report` | 一个局部：读**存储**（`data[0]`） | 1 | 1 |
| `c457-r448-value-and-storage-quiet` | 同一形状，读**值**（`usePtr(data)`） | **1** | 0 |
| `c457-r448-caller-global`（守卫） | 调用方交来**文件作用域对象** | **1** | 0 |
| `c457-r448-caller-static`（守卫） | 调用方交来**块作用域 `static`** | **1** | 0 |
| `c457-r448-caller-call-result`（守卫） | 调用方交来**调用结果**装的对象 | **1** | 0 |

⇒ 旧侧**恰好 5 条红**，红的全是「**安静的那一半**」和三个守卫；
两个「该报的那一半」两侧都报 ⇒ 本轮**没有**把真阳性变成沉默。

★ 这一轮的新能力就是「**不该报的时候闭嘴**」，所以**判别力在安静的那一半**：
报告的那一半旧侧也会报（它本来就报），它钉的是「别把真阳性改掉」。

### 3.2 模块套件（`fathom-dfa`，两侧同套测试类）

| 侧 | tests | successful | failed |
|---|---|---|---|
| 旧（R447 = HEAD） | 3333 | 3321 | **6** |
| 新（R448） | 3333 | 3327 | **0** |

旧侧那 6 条**全部**是本轮的靶子（5 条迷你用例 + 1 条矩阵版的
`theHundredAndThirtyThirdEditionCellsAreGreen`），没有一条是别的用例变红。

★ 两侧用的是**同一套测试类**（含本轮新登记的用例），只有**引擎**不同：
旧侧跑的是 R447 的引擎 ⇒ 那 6 条红是**新能力**的红，不是环境的红。

★ 顺带改掉了一个**依赖旧语义**的用例：`MisraCpp2023FlowRulesTest` 的片段里
有一段 `char *e = getenv("PATH"); system(e);`，R448 之前它会被报成
read-before-write —— 那是一条**误报**（`e` 的值来自 `getenv`，是写过的）。
R448 之后它不再被报 ⇒ 那个用例的期望失效了 ⇒ 片段里换成一段**真的**
read-before-write 缺陷（`char *e;` 从没写过）。**规则的行为没被改，是用例
的期望过时了** ⇒ 如实记在这里，不藏。

### 3.3 能力矩阵 A/B

`1070` 格：**SAME 1068 / CHANGED 2** —— 变化的 2 格**全部**是本轮的靶子
（`c457-r448-caller-object-quiet`、`c457-r448-value-and-storage-quiet`）。

### 3.4 迷你用例闸门

```
suite: tests=1677 failures=0 errors=0 skipped=0
  cases                    1643   (旧 1636)
  as-expected              1614   (旧 1607)
  known-gaps                 22   (不变)
  known-false-positives       7   (不变)
GATE PASSED
```

### 3.5 语料普查（14 家族）

**会动的家族**只有挂了「未初始化读」检查器的那些：CWE-457（`uninit` 注册表）
和 13 个 `_ALL`（`all()` 里含它）。其余家族（6 个 `_OOB`、CWE-415、CWE-416、
CWE-590/401、CWE-476）**注册表里没有这个检查器，原理上不会动**，**本轮没跑**。

单位是**文件行**（runner 的归因是桶级，一个发现影响整个桶的文件）：

| 家族 | 桶 | TP 旧 | TP 新 | FP 旧 | FP 新 | ΔTP | ΔFP |
|---|---|---|---|---|---|---|---|
| CWE247_ALL | 18 | 18 | 18 | 0 | 0 | +0 | 0 |
| CWE256_ALL | 96 | 164 | 164 | 112 | 112 | +0 | 0 |
| CWE390_ALL | 90 | 90 | 90 | 18 | 18 | +0 | 0 |
| CWE400_ALL | 720 | 1230 | 1230 | 834 | 834 | +0 | 0 |
| CWE427_ALL | 480 | 780 | 780 | 530 | 530 | +0 | 0 |
| **CWE457_UNINIT** | 948 | 628 | 628 | 253 | **241** | +0 | **−12** |
| CWE459_ALL | 36 | 36 | 36 | 0 | 0 | +0 | 0 |
| CWE506_ALL | 158 | 158 | 158 | 0 | 0 | +0 | 0 |
| CWE534_ALL | 36 | 36 | 36 | 0 | 0 | +0 | 0 |
| CWE606_ALL | 480 | 820 | 820 | 560 | 560 | +0 | 0 |
| **CWE675_ALL** | 192 | 292 | **290** | 174 | 174 | **−2** | 0 |
| **CWE773_ALL** | 144 | 226 | 226 | 119 | **103** | +0 | **−16** |
| **CWE775_ALL** | 144 | 234 | 234 | 120 | **116** | +0 | **−4** |
| FLOW17_ALL | 1603 | 1593 | 1593 | 403 | 403 | +0 | 0 |
| **合计** | 5145 | 6305 | **6303** | 3123 | **3091** | **−2** | **−32** |

**口径检查**：旧侧（R447 的引擎，`cp_new`）在 CWE-457 家族上重跑一遍，
与 R447 那一轮留下的文件**逐字节相同**（`IDENTICAL`）⇒ 两边同口径。

**少掉的 32 行误报，全在同一种形状**（flow-63：**指针跨文件传给另一个函数**）：

| 家族 | 少了误报的桶 | 每个桶的行数 |
|---|---|---|
| CWE457 | `char_pointer_63` / `double_63` / `int64_t_63` / `int_63` / `long_63` / `wchar_t_pointer_63` | 6 × 2 = 12 |
| CWE773 | `fopen_63/66/67/68`、`open_63/66/67/68` | 8 × 2 = 16 |
| CWE775 | `fopen_no_close_63`、`open_no_close_63` | 2 × 2 = 4 |

⇒ **一个新误报也没有**（所有家族 FP 只减不增），减掉的全是本轮要治的那一种形状。

### 3.6 ⚠ 一处「TP 减少」：如实报，不藏

CWE-675 的 `open_63` 桶：TP 2 → 0。**查清楚了，这是桶级归属的巧合**：

```c
/* 调用方（CWE675 的 bad 侧） */
int data;
data = -1;
data = OPEN("BadSource_open.txt", O_RDWR|O_CREAT, S_IREAD|S_IWRITE);
CLOSE(data);
CWE675_..._open_63b_badSink(&data);

/* 被调方 */
void CWE675_..._open_63b_badSink(int *dataPtr) {
    int data = *dataPtr;      /* ← 调用方那份的拷贝 */
    CLOSE(data);
}
```

探针（`UninitFindings`，两个文件一起进一个 store）给出的对照：

| 侧 | 发现 |
|---|---|
| 旧（R447） | 2 条，**两条都是** `kind=UNINITIALISED_READ` / `rule=UninitRead`：一条在 `open_63b_badSink`，一条在 `open_63b_goodG2BSink` |
| 新（R448） | **0 条** |

⇒ 那 2 行「TP」**不是**引擎查出了 CWE-675 的缺陷：
**引擎里根本没有 CWE-675 的检查器**（`fathom-dfa` 的源码里搜 `675` 一个都没有），
它们是**「未初始化读」这条规则的误报**，恰好落在**坏名字**的函数上，
于是被桶级归属记成了 TP。

⇒ 本轮把这个误报治掉了（被调方的 `data` 是调用方那份的拷贝，
而调用方给了它值），那 2 行 TP 就跟着没了。
**代价：0 行真缺陷的损失**（一个 CWE-675 缺陷都没被检出过）。
**收益：同形状的误报在 CWE-457 / CWE-773 / CWE-775 一共少了 32 行。**

### 3.7 性能

**方法**：CWE-457 的 `uninit` 注册表、步长 5（约 190 个文件），**每侧一个 JVM**，
两侧交替跑，报告 **最小值** 与中位数。旧侧 = R447（`cp_new`），新侧 = R448（`cp_wt`）。

**先测底噪**（AGENTS.md：用**证明无害**的改动标定 —— 旧侧对旧侧），
**测了两次**（底噪随主机负载变化）：

| 底噪测量 | min | median | max | max−min | median−min |
|---|---|---|---|---|---|
| 第 1 次 | 0.16 | 0.18 | 0.19 | **20.0 %** | 10.3 % |
| 第 2 次 | 0.17 | 0.17 | 0.17 | **4.4 %** | 2.3 % |

**再测两侧**，**测了两遍**：

| 测量 | 旧 min / median | 新 min / median | min→min | median→median |
|---|---|---|---|---|
| 第 1 遍（3 轮） | 0.15 / 0.15 | 0.14 / 0.14 | −2.7 % | −3.4 % |
| 第 2 遍（5 轮） | 0.16 / 0.16 | 0.14 / 0.16 | −11.7 % | −1.3 % |

⇒ **测不出差别**：同一个比较量了**两遍**，两遍自己就**不一致**
（median 对 median：−3.4 % 与 −1.3 %；min 对 min：−2.7 % 与 −11.7 %），
而底噪在同一台机器上、在同一批 driver 上，一次是 20.0 %、一次是 4.4 %。

⇒ 结论只能写成「**在底噪里**」：**R448 没有可测量的性能变化**。
方向上看不出快慢，也不写成「提速 X %」。

**为什么不会更慢**（机制上的账）：R448 给每个**被调方**建一遍**调用方**的索引
（`buildIndex(callerFn, null)`），而调用方的索引本身是 O(函数大小) ⇒
最坏情况是 O(被调方数 × 调用方数 × 函数大小)。在这份语料上，
绝大多数函数**没有**「透过形参读出来的局部」⇒ `readThroughParam` 是空的 ⇒
`applyCallerState` **立刻返回**（`if (idx.readThroughParam.isEmpty()) return;`）
⇒ 那条通道根本没被走。真正走到的只有 flow-63 那一类跨文件的形状。

⇒ 但这条账是**真的**：同一个调用方被多个被调方引用时，索引会被重建多次。
这被记在 §4 的留账里，下一轮要么按**程序**缓存调用方的索引，要么把
「调用方索引」变成**程序级**的一张表。

## 4. 留账（本轮**没做**的）

- **调用方只取地址时，`globalRefs()` 表看不见它**：本轮用**作用域表**兜住了，
  但前端那张表**仍然**不把「取地址」算作「使用」⇒ 两套词表对同一个名字的
  判断还没有完全一致（R296 的教训）。
- **一个被调方有多个「透过形参读出来的」局部时，只记了**第一个**位置**
  （`readThroughParam` 是 `putIfAbsent`）⇒ 两个局部读**不同的形参**时，
  绑定会落在同一个位置上。
- **实参是普通指针时不绑定**：交出去的是**指向物**，它的身份不是调用方的局部
  ⇒ 保守（仍报），但「调用方把一个**指针**交给被调方」这一整类还没做。
- **调用方的索引为每个被调方重建**（`buildIndex(callerFn, null)`），
  同一个调用方被多个被调方引用时会重建多次 ⇒ 性能留账（见 §3.7）。
- **算术 / 赋值 / 返回处的标量读仍沉默**（R447 的留账，本轮没动）。
- **`malloc` 家族的存储**：分配器返回的存储其实没有初始化（旧账）。
- **`free(&标量局部)` 的 IR 缺口**（R446 的留账）。

## 5. 下一轮

**R449 候选**（按价值排）：

1. **「调用方把一个**指针**交给被调方」**：指向物的身份要靠**指向分析**回答，
   不是靠「地址」这一形状。
2. **多个「透过形参读出来的」局部** ⇒ 位置要分开（一个局部一个位置）。
3. **调用方索引的复用**（把调用方的索引按**程序**缓存，而不是按被调方重建）。
4. **缓冲区溢出**（CWE-121 / CWE-122，R301 起就留着的账）。

## 6. 文件

| 文件 | 改什么 |
|---|---|
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/quality/UninitializedReadChecker.java` | 证据表拆成**存储**与**值**两套；`collectReadThroughParams` / `applyCallerState` / `callerObjectInitialised`（含作用域表）；`resolveReachable` 抽出 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R448MatrixCases.java` | **新**：2 格 × 两态 + 3 守卫 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/MiniCases.java` | 登记本轮的格与守卫 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/MatrixRegressionTest.java` | 登记本轮的格（`MATRIX_CELLS` 525→527）与新一版的绿断言 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/misra/MisraCpp2023FlowRulesTest.java` | 片段里换一个**真的** read-before-write 缺陷（见 §3.6） |
| `fathom-dfa/scripts/r270_mini_case_baseline.txt` | 闸门基线（1643 / 1614 / 22 / 7） |
| `fathom-dfa/docs/R448-VALUE-AND-STORAGE-2026-12-31.md` | 本文 |

可回放的补丁：`tmp/r448/apply_r448.py make` / `apply`。
