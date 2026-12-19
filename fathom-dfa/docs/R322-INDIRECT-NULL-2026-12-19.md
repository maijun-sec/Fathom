# R322 — 间接调用返回的 null：把「指针的名字」换成「指针指着的函数」

## 1. 这一轮改了什么

R321 的做法是**按 C 的写法列形状**，让缺陷自己冒出来。R322 沿用这个做法，
但把探针换成了**三个规则族**（CWE-476 空指针 / CWE-415·416 释放 / CWE-78·134 污点），
每个族 8–10 个形状，跨文件、跨过程、间接调用、流敏感各来一遍。

| 批次 | 形状数 | 判对 | 判错 |
|---|---|---|---|
| CWE-476 空指针 | 10 | 8 | **2** |
| CWE-415/416 释放 | 9 | 9 | 0 |
| CWE-78/134 污点 | 8 | 6 | **2** |

四个缺口里，**一个是本轮修的**（间接调用返回 null 漏报），
**一个是期望写错了**（指针的指针槽位报两条），
**两个留给下一轮**（两跳跨文件污点链断、消毒循环不被识别）。

### 1.1 缺口一：间接调用返回的 null，引擎看不见

```c
typedef char *(*get_fn)(void);
char *h_null(void) { return 0; }
void s(void) {
  get_fn f = h_null;
  char c = *f();          /* ← 解引用一个可能为 null 的返回值 */
  if (c == 0) { c = 1; }
}
```

引擎**不报**。

根因在 `checkers/memory/NullPtrDereferenceChecker.isCalleeReturningNull`：
它从**调用操作数**上读一个名字，然后拿这个名字去 store 里找函数体。

```java
} else if (calleeOp instanceof TacOperand.TacVar tv) {
    calleeName = stripSsaSuffix(tv.name());   /* ← 指针自己的名字 */
}
```

直接调用时，操作数带的就是**被调函数的名字**（`h_null_0` ⇒ `h_null`），所以对得上。
**间接调用时，操作数带的是指针的名字**（`f_0` ⇒ `f`），
store 里没有叫 `f` 的函数 ⇒ 永远找不到那个 `return 0` 的函数体。

⇒ 这是 AGENTS.md 里那条老教训的又一次复发：
**「间接调用在指针被解析之前，对每个跨函数视图都是不可见的」**。
R294 已经把解析器提到 `analyze/CalleeTargets`，
**空指针检查器却没有用它** —— 它自己读操作数上的名字。

#### 关键发现：解析器其实**已经在同一张表里**

修之前先去找现成的东西，找到了：

`NullPtrDereferenceChecker` 自己有一张**程序级**的函数指针表
（`funcPtrAssignments`，R5.E.6 为了调用点的空参检查建的）：

```java
// scanFuncPtrAssignments: 扫 store 里的每个函数
} else if (src instanceof TacOperand.TacVar srcTv) {
    String candidate = stripSsaSuffix(srcTv.name());
    if (isKnownFunctionName(candidate)) {       /* ← 用 store 的函数符号表验证 */
        targetName = candidate;
    }
}
funcPtrAssignments.computeIfAbsent(dst.name(), k -> new HashSet<>()).add(targetName);
```

这张表已经知道 **`f` 这个指针可能指着 `h_null`**（它验证了目标名确实是 store 里的一个函数），
**但 `isCalleeReturningNull` 从来没问过它**。

⇒ 所以本轮**不需要**新写一个解析器，也**不需要**改前端：
**把已经在的那张表接上就行**。

TAC 证据（`tmp/r322/probe/DumpR322.java`）：

```
function r322_s(?_0) {
  f_0 = h_null_0          ← 目标名是「变量」，不是字符串常量
  call_0 = f_0()
  deref_0 = *(call_0)
```

> 前端把 C 写法的 `get_fn f = h_null;` 降成**变量引用** `h_null_0`，
> 而不是 C++ rawSig 路径的**字符串常量** `"h_null"`。
> 两种写法都在语料里出现，**解析器必须都认**。
> 程序级那张表本来就两种都认（`scanFuncPtrAssignments` 两个分支都在）。

**修法**（`fathom-dfa`，只动分析侧，不动 IR）：

| 位置 | 改动 |
|---|---|
| `NullPtrDereferenceChecker.calleeCandidates` | **新增**：候选名字 = 操作数带的 **＋** 函数指针表里这个指针可能指的 |
| `NullPtrDereferenceChecker.isCalleeReturningNull` | 改成遍历**所有候选**，而不是只试一个 |
| `NullPtrDereferenceChecker.initState` 的调用点检查 | 查表键从 `stripSsaSuffix(tv.name())` 改成 `tv.name()` |
| `NullPtrDereferenceChecker.scanFuncPtrAssignments` | 目标名从 `stripSsaSuffix(srcTv.name())` 改成 `srcTv.name()` |

**为什么改那两处名字**：`TacVar.name()` 是**基名**，SSA 版本是**另一个字段**
（`TacVar.toString()` 才是带版本的）。表是按 `dst.name()` 建的，
查表就必須用同一个键 —— 原来两边都多剥了一层 `_N`，
对名字本身以 `_数字` 结尾的变量（`buf_1`）会查不到。

### 1.2 缺口二：指针的指针槽位报两条 —— **是期望写错了，不是引擎错了**

```c
/* a.c */                        /* b.c */
extern char **g_pp;              char **g_pp;
void s(void) {                   void clear(void) {
  char c = **g_pp;                 char *p = 0;
}                                  g_pp = &p;
                                }
```

引擎报 **2** 条，期望写的是 1 条。逐形状切开后（`tmp/r322/probe/SlotBisect.java`），
结论是**两条都对**：

| 形状 | 结果 | 解释 |
|---|---|---|
| `*g_pp`（一次解引用） | 1 | `g_pp` 是**文件作用域指针且没有初值** ⇒ C 语义下它**是零初始化的 null** ⇒ 除非 `clear()` 先跑过，它就是 null ⇒ 「可能为 null」成立 |
| `**g_pp`（两次解引用） | 2 | 第一层读出来的值本身就是 null ⇒ 第二层解引用 null |
| 写入方存的是**真指针** | **仍然 2** | 引擎看不见另一个单元里的赋值 ⇒ 保守地认为「可能为 null」 |

⇒ 这条规则的语义是「**可能**为 null 的指针被解引用」，
所以**两条都是真阳性**，是**用例的期望写错了**。
（AGENTS.md：「一个文件作用域对象没有初值 ⇒ 零初始化」是 C 的语义，不是缺陷。）

**但它暴露了一个真的缺口**：引擎**分不清槽位里装的是 null 还是真指针**。

```c
/* b.c */                          /* b.c */
char *g_null;                      char *g_real = "abc";
char **g_pp = &g_null;             char **g_pp = &g_real;
```
两侧引擎**都报 1 条** ⇒ 槽位的内容**不在模型里**
（`analyze/pointer/NullPlaces` 的「地方」只覆盖局部变量、成员、数组单元，
**没有覆盖文件作用域变量的槽位**）⇒ **下一轮的靶子**。

## 2. 能力矩阵第九版

新增 3 格（`minicases/R322MatrixCases.java`），CWE-476 行 29 → **32** 格，
矩阵 **130 格 / 260 例**：

| 格子 | 报告侧 | 安静侧 | 状态 |
|---|---|---|---|
| `c476-r322-indirect-null` | 指针是局部变量，指向返回 null 的函数 | 指向返回真指针的函数 | 绿 |
| `c476-r322-indirect-global` | 指针是**文件作用域**变量，另一个单元赋值 | 同上，换成真指针 | 绿 |
| `c476-r322-slot-non-null` | 槽位里是 null 指针 | 槽位里是真指针 | **债务**（安静侧仍报） |

回归断言 `MatrixRegressionTest` 加 `theNinthEditionCellsAreGreen`，
格子数 127 → **130**，CWE-476 行 +3，
债务集合从空集改为 `{c476-r322-slot-non-null-quiet}`。

## 3. 测量

### 3.1 矩阵 A/B（260 例）

```
SAME 258 / CHANGED 2 / NEW_ONLY 0 / MISSING 0
  CHANGED c476-r322-indirect-null-report    old 0  new 1
  CHANGED c476-r322-indirect-global-report  old 0  new 1
```

改动**只动该动的格子**：两个新能力从 0 变 1，其余 258 例逐条相同。

### 3.2 模块套件（两侧，串行）

`tmp/r321/run_module_suite_unit.py <快照> fathom-dfa <tag>`，排除 `checkers.juliet.*`。
两侧**测试集完全相同**（两侧共用同一份非引擎类，包括本轮新增的 6 条矩阵用例）。

| 侧 | found | skipped | successful | failed |
|---|---|---|---|---|
| 旧侧（HEAD 的引擎） | 2196 | 3 | 2187 | **3** |
| 新侧（R322） | 2196 | 3 | **2190** | **0** |

旧侧失败的 3 条，**全部**落在本轮修的两格里：

| 用例 | 旧侧 | 新侧 |
|---|---|---|
| `c476-r322-indirect-null-report` | 0 条（期望 1） | 1 |
| `c476-r322-indirect-global-report` | 0 条（期望 1） | 1 |
| `MatrixRegressionTest.theNinthEditionCellsAreGreen` | 在第一个不匹配的格子处中止 | 全绿 |

其中 1 条来自回归断言类（它在第一个不匹配的格子处就中止），2 条来自小用例套件（`MiniCaseSuiteTest`）。

**没有别的用例动** —— 2196 条里其余 2193 条两侧逐条相同。

> 旧侧恰好在这两条 report 用例上红，新侧全绿 ⇒ **新代码确实产生了这两条发现**，
> 不是「用例本来就绿」。

### 3.3 语料抽样（≤20 文件）

`tmp/r322/run_family_sample.py`：会动的家族 **CWE-476**（8 个文件）+
跨家族对照 **CWE-415 / 416 / 78 / 121 / 190 / 369 / 23 / 36**（12 个文件）
= **20 文件 / 9 家族**。

| 侧 | 发现数 |
|---|---|
| 旧侧（HEAD 的引擎） | 373 |
| 新侧（R322） | 373 |

`by finding (file + message): added=0 removed=0` ⇒ **零位移**。

> 零位移是**预期之内**的：抽到的 CWE-476 样本是 `binary_if` 家族，
> 里面没有「通过函数指针调用一个返回 null 的函数」的形状。
> **能力由自写用例证明，语料只证明没有回退。**

**只跑了原理上会动的家族 + 跨家族抽样，没跑全量语料** ⇒ 与前几轮的全量口径**不可比**。

### 3.4 全仓编译

```
mvn -o -Dmaven.test.skip.exec=true test-compile
→ BUILD SUCCESS, exit=0（10 个模块）
```

## 4. 这一轮的方法：**先找现成的解析器，再写新的**

R322 的修复只有**一个**分析侧改动，而且**没有新写解析器**：
空指针检查器**早就有一张程序级的函数指针表**，
只是「被调方是否返回 null」这个判断**没有问它**。

⇒ AGENTS.md 那条老教训要再加一句：
**「一张表建好之后，要看还有谁没问它」** ——
`scanFuncPtrAssignments`（R5.E.6）为**调用点的空参检查**建了表，
**三年后**同一个类里的**另一个**判断（被调方返回 null）还是自己读操作数上的名字。

> 同一个类里两张表讲的是同一件事（这个指针指着谁），
> 一张是**程序级**的，一张是**函数内**的 ——
> 下一步该把它们合成**一张程序级的表**，让污点侧也用它
> （污点侧的 `CalleeTargets.resolveFunctionPointer` 现在只认字符串常量那一种写法）。

## 5. 遗留

- **槽位的内容不在模型里**：文件作用域变量的槽位（`char **g_pp = &x;` 里装的是谁）
  不在 `analyze/pointer/NullPlaces` 的「地方」词汇里 ⇒ 下一轮。
- **两跳跨文件污点链断**（读 → 跨文件 → 跨过程 → sink）：中间那一跳是
  `buf[n] = in[n]` 的**逐元素拷贝循环**，元素污点表不认 ⇒ 下一轮。
- **消毒循环不被识别**：`buf[i] = ' '` 这样的**逐字符消毒**没有让污点消失 ⇒ 下一轮。
- **函数指针表按名字键**：两个单元里同名的函数指针变量会合并
  （与空指针集合同一个名字键的粗度）⇒ 记在这里，等有作用域键的版本时一起修。
- **分配器名字的旧坑**：`isAllocationEntryPoint` 用**前缀**匹配，
  所以一个叫 `malloc_cb` 的**函数指针**会被当成分配器入口 ⇒ 它的返回值被当成「可能为 null」。
  这是**旧行为**（修之前也是拿操作数上的名字去问这个判断），本轮没有改变它，
  但它现在也会作用在**程序级表给出的目标名**上 ⇒ 一并记在这里。
- 只跑了**会动的家族**（CWE-476）+ 跨家族抽样，**没跑全量语料** ⇒ 与前几轮的全量口径不可比。

## 6. 复现

```powershell
$repo='D:\work\workspace\idea\engine\Fathom'
$env:JAVA_TOOL_OPTIONS='-Djava.io.tmpdir=D:\fathom_tmp\jtmp'
python "$repo\tmp\r321\make_new.py"
python "$repo\tmp\r322\build_old_side.py" "$repo\tmp\r321\cp_new" "$repo\tmp\r322\cp_base"
python "$repo\tmp\r322\run_cases.py"  "$repo\tmp\r321\cp_new" Candidates476 CandidatesRelease CandidatesInject
python "$repo\tmp\r322\run_probe.py"  "$repo\tmp\r321\cp_new"  new DumpR322
python "$repo\tmp\r322\run_probe.py"  "$repo\tmp\r321\cp_new"  new SlotBisect
python "$repo\tmp\r322\run_probe.py"  "$repo\tmp\r321\cp_new"  new R322MatrixProbe
python "$repo\tmp\r322\run_probe.py"  "$repo\tmp\r322\cp_base" old R322MatrixProbe
python "$repo\tmp\r322\diff_matrix.py"
python "$repo\tmp\r321\run_module_suite_unit.py" "$repo\tmp\r321\cp_new"  fathom-dfa new
python "$repo\tmp\r321\run_module_suite_unit.py" "$repo\tmp\r322\cp_base" fathom-dfa old
python "$repo\tmp\r321\run_family_sample.py"  "$repo\tmp\r322\cp_base" "$repo\tmp\r321\cp_new"
```
