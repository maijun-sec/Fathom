# R321 — 三个缺陷：数组退化、字符串字面量初值、字面量 null 实参

## 1. 这一轮改了什么

R321 的做法和前几轮不同：**先写一批形状探针去问引擎，让缺陷自己冒出来**，
再逐个修。探针的 12 个形状里，有 9 个引擎判对了，**3 个判错了**。

| 形状 | 程序 | 正确答案 | 修之前 | 修之后 |
|---|---|---|---|---|
| 1 | `char *g = arr;`（全局数组退化） | 0 | **1** | **0** |
| 2 | `char *g = "abc";`（字符串字面量初值） | 0 | **1** | **0** |
| 3 | `char *g = &s.x;`（成员地址） | 0 | 0 | 0 |
| 4 | `char *g = &arr[2];`（元素地址） | 0 | 0 | 0 |
| 5 | `char *g = 0;` | 1 | 1 | 1 |
| 6 | `char *g = &o;` | 0 | 0 | 0 |
| 7 | 调用方把 `&local` 交给会解引用的被调方 | 0 | 0 | 0 |
| 8 | 调用方把 **字面量 0** 交给会解引用的被调方 | 1 | **0** | **1** |
| 9 | 函数返回局部地址，调用方解引用 | 0 | 0 | 0 |
| 10 | 函数返回 null，调用方解引用 | 1 | 1 | 1 |
| 11 | 40 层链放进结构体成员再读回来 | 0 | 0 | 0 |
| 12 | 40 层链直接解引用 | 0 | 0 | 0 |

三个缺陷分两类：**两个误报**（形状 1、2：正确程序被报）和**一个漏报**（形状 8：坏程序没报）。

### 1.1 形状 1 与 2：初值是常量值，但前端把它丢了

R320 刚给全局表加了两样东西：**静态地址**（`&storage`）与**非空常量**。
但它只认**显式取地址**的写法，于是两个更常见的写法仍然被丢掉：

```c
char arr[4];      char *g = arr;      /* 数组退化 */
char *g = "abc";                      /* 字符串字面量 */
```

TAC 证据（`tmp/r321/probe/DumpR321.java`）：

```
@r321_g = external global char*      ← 数组退化：初值没了
@r321_g = external global char*      ← 字符串字面量：初值也没了
```

而**局部**的同一个写法，前端是知道的：

```
p_0 = r321_arr_0     ← 局部数组退化：指针拿到的是数组自己
p_0 = "abc"          ← 局部字符串字面量：TAC 用字面量的文本表示
```

⇒ 局部形状是**对的**，只有**全局表**这一条路把它丢了 ⇒ 又是一个 **IR 缺口**。

**修法**（前端，`fathom-tac`）：

| 位置 | 改动 |
|---|---|
| `translate/ExpressionTranslator.staticAddressValue` | 改成实例方法（它需要名字的**声明类型**），除了取地址，还认**数组退化**：`char *g = arr;` ⇒ `AddressOf("arr", "")` |
| `translate/ExpressionTranslator.isArrayTyped` | 新增：数组的可靠判据是**声明类型**（数组长度在声明里，表达式类型已经把退化做掉了） |
| `translate/ExpressionTranslator.staticStringValue` | 新增：字符串字面量 ⇒ `TacConst("abc", char*)`，**与局部路径同形** |
| `translate/DeclarationTranslator.constantInitializer` | 指针类型的全局，三条路都试一遍 |
| `ir/TacProgram.IR_VERSION` | r320 → **r321**（初值的载荷域又宽了） |

**三个读者都要知道新载荷**（AGENTS.md 的老规矩）：

| 读者 | 新的载荷 | 处理 |
|---|---|---|
| `TacBuilderContext.constantGlobalValue`（折叠路径） | 字符串 | **跳过** —— 折叠器只折数字 |
| `CrossFunctionConstantPropagation.globalConstantsOf`（常量传播） | 字符串 | **跳过** —— 与折叠器同域，两层才能对「哪条臂是死的」达成一致 |
| `analyze/pointer/GlobalNullFacts`（空指针事实） | 字符串 / 数组退化 | **读它** ⇒ 「初值不是 null」 |

### 1.2 形状 8：调用方递过去的**字面量 null** 没进被调方的空指针集合

```c
void take(char *p) { char c = *p; }   /* 被调方解引用 */
void s(void) { take(0); }             /* 调用方递的是字面量 0 */
```

引擎不报。根因在 `checkers/memory/NullPtrDereferenceChecker`
的 `propagateCallSitesToCalleeParams`：

```java
if (args.get(i) instanceof TacOperand.TacVar tv
        && summary.nulls.contains(tv.name())) {   /* 只有「变量」这一条路 */
```

调用方的空指针集合是**名字**的集合，所以它答不了**字面量**实参。
而字面量 0 恰恰是最直接的递法。

**修法**：`CallSiteEntry` 多带一个 `nullArgs`（在这个调用点上为 null 的实参位置），
在**建调用方摘要时**用 `NullSourceDetector.isNullSource` 一次算好 ——
传播循环不再为每个被调方重走 def-use 链。

两条事实**并起来**读（不是二选一）：

```java
if (cs.nullArgs.contains(i)
        || (args.get(i) instanceof TacOperand.TacVar tv
            && summary.nulls.contains(tv.name()))) {
```

> 名字集合知道调用方的局部变量（以及上下文说为 null 的形参），
> 调用点知道字面量。**并起来**才不丢任何一边。

## 2. 能力矩阵第八版

新增 3 格（`minicases/R321MatrixCases.java`），CWE-476 行 26 → **29** 格，
矩阵 **127 格 / 254 例**：

| 格子 | 报告侧 | 安静侧 |
|---|---|---|
| `c476-r321-array-decay` | 初值是 null | 初值是数组的退化 |
| `c476-r321-string-literal` | 初值是 null | 初值是字符串字面量 |
| `c476-r321-null-literal-argument` | 调用方递字面量 0 | 调用方递局部地址 |

回归断言 `MatrixRegressionTest` 加 `theEighthEditionCellsAreGreen`，
并把格子数与 CWE-476 行更新。

## 3. 测量

### 3.1 形状探针

见第 1 节的表：修之前 12 个形状里 3 个错，修之后 12 个全对。

### 3.2 矩阵 A/B（254 例）

```
cases: new 254, old 254
SAME 251 / CHANGED 3
  CHANGED c476-r321-array-decay-quiet             old 1  new 0
  CHANGED c476-r321-string-literal-quiet          old 1  new 0
  CHANGED c476-r321-null-literal-argument-report  old 0  new 1
old side: 0 case(s) not AS_EXPECTED
new side: 0 case(s) not AS_EXPECTED
new side: 0 case(s) whose produced count differs from the pinned one
```

三个改动**只动该动的格子**：两个误报消失、一个漏报补上，其余 251 例逐条相同。

### 3.3 模块套件（两侧，串行）

`tmp/r321/run_module_suite_unit.py <快照> fathom-dfa <tag>`，排除 `checkers.juliet.*`。
两侧**测试集完全相同**（两侧共用同一份非引擎类）。

| 侧 | found | skipped | successful | failed |
|---|---|---|---|---|
| 旧侧（HEAD 的整条链） | 2189 | 3 | 2179 | **4** |
| 新侧（R321） | 2189 | 3 | **2183** | **0** |

旧侧失败的 4 条，**全部**落在本轮修的那 3 格里：

| 用例 | 旧侧 | 新侧 |
|---|---|---|
| `c476-r321-array-decay-quiet` | 1 条发现（期望 0） | 0 |
| `c476-r321-string-literal-quiet` | 1 条发现（期望 0） | 0 |
| `c476-r321-null-literal-argument-report` | 0 条（期望 1） | 1 |

其中 1 条来自回归断言类（`MatrixRegressionTest.theEighthEditionCellsAreGreen`，
它在第一个不匹配的格子处就中止），3 条来自小用例套件（`MiniCaseSuiteTest`）。

**没有别的用例动** —— 2189 条里其余 2185 条两侧逐条相同。

### 3.4 语料抽样（≤20 文件）

`tmp/r321/run_family_sample.py`：会动的家族 **CWE-476**（8 个文件）+
跨家族对照 **CWE-415 / 416 / 78 / 121 / 190 / 369 / 23 / 36**（12 个文件）
= **20 文件 / 9 家族**。

| 侧 | 发现数 |
|---|---|
| 旧侧（HEAD 的整条链） | 373 |
| 新侧（R321） | 373 |

`by finding (file + message): added=0 removed=0` ⇒ **零位移**。

> 零位移是**预期之内**的：Juliet 的 CWE-476 样本里没有「全局指针初值是数组退化
> 或字符串字面量」的形状，也没有「调用方递字面量 null」的形状。
> **能力由自写用例证明，语料只证明没有回退。**

**只跑了原理上会动的家族 + 跨家族抽样，没跑全量语料** ⇒ 与前几轮的全量口径**不可比**。

### 3.5 全仓编译

```
mvn -o -Dmaven.test.skip.exec=true test-compile
→ 10 个模块全部 SUCCESS，exit=0
```

## 4. 这一轮的方法：探针找缺陷，比人想形状快

R319/R320 的形状是「按能力维度想出来的」，所以只能找到**已知维度**上的缺陷。
R321 换了个做法：**按 C 的写法列一遍**（取地址、数组退化、字符串字面量、
字面量实参……），每个写法问一句「引擎判对了吗」。

三个缺陷里有**两个是同一种**（前端把常量初值丢了），
**一个是分析侧的洞**（名字集合答不了字面量）。

> 一条写下来的形状集合 + 一个探针 = 一台缺陷扫描仪。
> 后面每一轮都先跑它。

## 5. 遗留

- **深度守卫**（`NullPlaces.MAX_DEPTH = 32`）：形状 11/12 证明**纯局部的深链不会误报**
  （局部变量的定义在 IR 里看得见 ⇒ 保守兜底不开火），所以它暂时不是误报面。
  但「深链 ⇒ 放进成员 ⇒ 读回来」这条路上它会让非空事实断掉，
  **本轮没有构造出这样的用例**，留作下一批。
- 只跑了**会动的家族**（CWE-476）+ 跨家族抽样，**没跑全量语料** ⇒ 与前几轮的全量口径不可比。

## 6. 复现

```powershell
$repo='D:\work\workspace\idea\engine\Fathom'
$env:JAVA_TOOL_OPTIONS='-Djava.io.tmpdir=D:\fathom_tmp\jtmp'
python "$repo\tmp\r321\make_new.py"
python "$repo\tmp\r321\build_old_side.py" "$repo\tmp\r321\cp_new" "$repo\tmp\r321\cp_base"
python "$repo\tmp\r321\run_probe.py" "$repo\tmp\r321\cp_new"  new R321ShapeProbe
python "$repo\tmp\r321\run_probe.py" "$repo\tmp\r321\cp_base" old R321ShapeProbe
python "$repo\tmp\r321\run_probe.py" "$repo\tmp\r321\cp_new"  new R321MatrixProbe
python "$repo\tmp\r321\run_probe.py" "$repo\tmp\r321\cp_base" old R321MatrixProbe
python "$repo\tmp\r321\diff_matrix.py"
python "$repo\tmp\r321\run_module_suite_unit.py" "$repo\tmp\r321\cp_new"  fathom-dfa new
python "$repo\tmp\r321\run_module_suite_unit.py" "$repo\tmp\r321\cp_base" fathom-dfa old
python "$repo\tmp\r321\run_family_sample.py"  "$repo\tmp\r321\cp_base" "$repo\tmp\r321\cp_new"
```
