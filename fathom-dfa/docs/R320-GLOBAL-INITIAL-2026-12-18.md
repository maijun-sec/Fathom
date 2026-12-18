# R320 — 文件作用域指针的初值；地址判定的记忆化

## 1. 这一轮改了什么

### 1.1 问题：CWE-476 线上最后一条已知误报

R319 的能力矩阵在 CWE-476 这一行上只剩一条已知误报：`c476-r318-cross-file`。

它的形状很短：

```c
/* b.c */
char r318_g_storage;
char *r318_g_ptr = &r318_g_storage;

/* a.c */
extern char *r318_g_ptr;
void use(void) { char c = *r318_g_ptr; }
```

`r318_g_ptr` 的初值是**某个对象的地址**，所以它**不是 null** —— 但引擎报了出来。

### 1.2 根因在前端，不在分析侧

R319 之后的排查按 AGENTS.md 的顺序来：先问「这个事实是前端的事实还是分析侧能重建的」。

答案是**前端的事实**：

| 位置 | 事实 |
|---|---|
| `translate/DeclarationTranslator.constantInitializer` | 只认**字面量**（`ExpressionTranslator.constantLiteralValue`）；其余一律返回 null |
| `ir/TacProgram.GlobalVariable.initializer` | 于是全局的初值只有两种：字面量，或者**什么都没有** |
| TAC 打印 | `@r318_g_ptr = external global char*` —— 地址不见了 |

分析侧拿不到这个地址，**不是读法不对，是 IR 里根本没有**：初值不在指令流里，
它是一个**全局表里的字段**。`GlobalVariable.initializer()` 只有字面量或 null。

Plumb 侧也没有可抄的东西：`plumb-dfa` 的 `PointsToSolver` 里没有 global / initializer
相关实现 —— 这是 Fathom 自己的 IR 形状。

另外，`fathom-tac` 的 TAC 文本语法（`text/Tac.g4`）**没有 global 规则** ⇒ 全局表
本来就不参与文本往返，改它不会破坏任何往返测试。

### 1.3 前端修法：静态地址也是常量值

`&storage` 的地址在程序整个运行期指向同一个对象 ⇒ 它**是**常量值。
于是把它放进 `GlobalVariable.initializer` 这个已有的字段（**不新增字段**）：

| 位置 | 改动 |
|---|---|
| `translate/ExpressionTranslator.staticAddressValue` | 新增：把 `&<左值>` 变成 `TacConst(AddressOf(base, memberPath))` |
| `translate/ExpressionTranslator.isStaticLvalue` | 新增：只认「根是裸名字」的左值（字段链可以；数组下标必须是字面量） |
| `translate/DeclarationTranslator.constantInitializer` | 先试字面量，再对 `TacType.Pointer` 试静态地址 |
| `ir/TacProgram.IR_VERSION` | `r296` → **`r320`**（载荷域变了，版本跟着走） |

**记录形状不变、载荷域变宽** —— 这是选 `initializer` 而不是新字段的理由。

### 1.4 必须护住常量折叠路径

`TacBuilderContext.constantGlobalValue` 是给**分支折叠**用的：它把「全局的常量初值」
交给折叠器去替换条件。地址进了 `initializer` 之后，这条路径会看到它，而折叠器
**不认地址**：

```c
if (r320_g) { ... }     /* 折叠成 if (&r320_storage) ⇒ 恒真 ⇒ 分支被剪掉 */
```

⇒ `constantGlobalValue` **跳过 `AddressOf` 载荷**，地址只留在全局表里给
「这个指针是不是 null」的分析用。

> 一个字段换了载荷域，**它的每个读者都得知道**。这是本轮最容易漏的一步。

### 1.5 分析侧修法：程序级的两条事实

新文件 `analyze/pointer/GlobalNullFacts`，挂在 R318 建的 `ProgramTables` 上（每次 run 建一次）：

| 事实 | 含义 | 键 |
|---|---|---|
| `addressInitial` | 这个全局的初值是地址 | 作用域键 |
| `nullAssigned` | 程序里**任何地方**把这个全局赋成了 null | 作用域键 |

判定**两条一起看**：

```java
isKnownNonNull(key) = addressInitial.contains(key) && !nullAssigned.contains(key)
```

**对称是必须的**：一个初值是地址、但别处被赋成 null 的全局，在读它的地方**可能**
就是 null。只看初值 ⇒ 漏报。

键用 `GlobalVarScopes` 的**作用域键**（`global#name` / `static:<file>#name`），
和污点侧同名同物 —— 两个分析对同一个对象起两种名字是静默的 bug。

检查器侧（`checkers/memory/NullPtrDereferenceChecker`）：

- `ensureNullGlobalsBuilt` **不再自己扫程序**，改读 `programTables().globalNullFacts()`
  ⇒ **一次扫描两用**，程序没有被多走一遍；
- 保守兜底新增一条：地址变量是「已知非空」的文件作用域变量 ⇒ 不报。

### 1.6 性能：地址判定的记忆化

`analyze/pointer/NullPlaces.isAddress` 回答「这个值是不是某个对象的地址」，
办法是**顺着生产者链往下走**（`Assign` → `Cast` → `GetElementPtr` → `Alloca`）。
定点迭代的每一轮、每一次写操作都会重新问同一个问题 ⇒ 一条 n 层的链被走了 n 次。

R320 给它加了记忆化（`addressMemo`）。

**但记忆化必须行为等价**，而这里的等价有两个条件：

1. **只在入口深度（depth 0）读写记忆。** 链有深度守卫（`MAX_DEPTH = 32`），
   在深度 d 上链的预算更小 ⇒ 在 d 上读到的记忆回答的是**另一个问题**。
   链长超过守卫时，这会让判定**静默地改变**（旧侧说「不是地址」，新侧说「是」）。
2. **链被守卫截断时不写记忆。** 被截断的链**没有判定**：答案取决于它从哪个深度开始走。

这两条合起来 ⇒ 记忆化**只改工作量，不改判定**。

> 一个带深度预算的递归读取器，它的记忆必须**按入口深度分键**。

## 2. 能力矩阵第七版

### 2.1 两格新形状

`minicases/R320MatrixCases.java`：2 格 × 两态 = 4 例。每格的两半是**同一个形状**
（一个带初值的全局指针），只有初值不同：

| 格子 | 报告侧 | 安静侧 |
|---|---|---|
| `c476-r320-global-init` | 初值是 null | 初值是对象的地址 |
| `c476-r320-global-assigned-null` | 初值是地址，且别处被赋 null | 初值是地址，没有那次赋值 |

第二格是**让第一格保持诚实**的那一半：初值是地址不等于「读它的时候不是 null」。

### 2.2 `c476-r318-cross-file` 转绿

第五版那条记着误报的格子，本轮**不用改源码**就转绿了 ——
它的孪生本来是正确的程序（`char *r318_g_storage; char *r318_g_ptr = &r318_g_storage;`），
误报来自引擎。现在引擎知道初值是地址 ⇒ 安静侧 0 条。

⇒ **CWE-476 这一行上的已知误报清零，矩阵零欠账。**

### 2.3 回归断言改名

`checkers/R319MatrixRegressionTest.java` → **`checkers/MatrixRegressionTest.java`**。

理由：这条断言**每轮都要改**（新增格子就更新它），轮次号写在名字上，
下一轮就错了 —— 名字应该说的是**它做什么**，不是**哪一轮做的**。

断言本身的更新：

| 断言 | 变化 |
|---|---|
| `theNullLineKeepsItsCells` | CWE-476 行 24 → **26** 格 |
| `everyCellHasBothHalves` | 矩阵格数 122 → **124** |
| `theCrossFileCellIsStillOpen` → **`theCrossFileCellIsGreen`** | 由「仍是误报」改成「两半都绿」 |
| `theInitializerCellsAreGreen` | **新增**：第七版两格两半都绿，且实跑引擎 |
| `theDebtIsTheWrittenDownDebt` | 期望集合改为**空**（零欠账） |

## 3. 测量

### 3.1 形状探针（6 个形状，两侧）

`tmp/r320/probe/R320ShapeProbe.java`。旧侧 = HEAD 的**整条链**（前端 + 引擎），
新侧 = 工作树。

| 形状 | 旧侧 | 新侧 | 说明 |
|---|---|---|---|
| 1 全局初值是地址 | 1 | **0** | **误报修掉** |
| 2 全局初值是 null | 1 | 1 | 真阳性，保住 |
| 3 初值是地址、别处赋 null | 1 | 1 | **对称规则生效**：仍报 |
| 4 全局没有初值 | 1 | 1 | 真阳性，保住 |
| 5 局部指针 | 0 | 0 | 两边一致 |
| 6 函数里赋地址 | 1 | 1 | 真阳性，保住 |

### 3.2 矩阵 A/B（全部 10 个矩阵轮次，248 个用例）

`tmp/r320/probe/R320MatrixProbe.java` + `tmp/r320/diff_matrix.py`。

```
cases: new 248, old 248
SAME 245 / CHANGED 3
  CHANGED c476-r318-cross-file-quiet           old 1  new 0  (expected 0, AS_EXPECTED)
  CHANGED c476-r320-global-assigned-null-quiet old 1  new 0  (expected 0, AS_EXPECTED)
  CHANGED c476-r320-global-init-quiet          old 1  new 0  (expected 0, AS_EXPECTED)

old side: 0 case(s) not AS_EXPECTED
new side: 0 case(s) not AS_EXPECTED
new side: 0 case(s) whose produced count differs from the pinned one
```

- 改的**只有安静侧** ⇒ **报告侧（真阳性）一个都没动**。
- 两侧的欠账清单都是**空的** ⇒ 矩阵零欠账。
- 新侧「实际计数 ≠ 钉住计数」的用例数 = **0** ⇒ 矩阵与引擎完全一致。

### 3.3 模块套件（两侧，串行）

`tmp/r320/run_module_suite_unit.py <快照> fathom-dfa <tag>`，排除 `checkers.juliet.*`。
两侧**测试集完全相同**（两侧共用同一份非引擎类）。

| 侧 | found | skipped | successful | failed |
|---|---|---|---|---|
| 旧侧（HEAD 的整条链） | 2182 | 3 | 2171 | **5** |
| 新侧（R320） | 2182 | 3 | **2176** | **0** |

旧侧失败的 5 条，**全部**落在本轮修的那 3 格的安静侧上：

| 用例 | 旧侧 | 新侧 |
|---|---|---|
| `c476-r318-cross-file-quiet` | 1 条发现（期望 0） | 0 |
| `c476-r320-global-init-quiet` | 1 条发现（期望 0） | 0 |
| `c476-r320-global-assigned-null-quiet` | 1 条发现（期望 0） | 0 |

其中 2 条来自回归断言类（`MatrixRegressionTest`），3 条来自小用例套件
（`MiniCaseSuiteTest`）—— 同一格在两处各被数一次。

**没有别的用例动** —— 2182 条里其余 2176 条两侧逐条相同。

### 3.4 语料抽样（≤20 文件）

`tmp/r320/run_family_sample.py`：会动的家族 **CWE-476**（8 个文件）+
跨家族对照 **CWE-415 / 416 / 78 / 121 / 190 / 369 / 23 / 36**（12 个文件）
= **20 文件 / 9 家族**。

| 侧 | 发现数 |
|---|---|
| 旧侧（HEAD 的整条链） | 373 |
| 新侧（R320） | 373 |

`by finding (file + message): added=0 removed=0` ⇒ **零位移**。

**只跑了原理上会动的家族 + 跨家族抽样，没跑全量语料** ⇒ 与前几轮的全量口径**不可比**。

> 零位移是**预期之内**的：Juliet 的 CWE-476 样本里没有「全局指针初值是地址」的形状，
> 所以本轮的能力在语料上没有对应物。**能力由自写用例证明，语料只证明没有回退。**

### 3.5 性能

两个探针，都只计**分析**的时间（程序只解析一次）：

| 探针 | 形状 | 计什么 |
|---|---|---|
| `tmp/r320/probe/R320PlacesProbe.java` | 400 个函数，每个函数一条 30 层的指针链 | **地方模型本身**（`NullPlaces.of` 对每个函数） |
| `tmp/r320/probe/R320PerfProbe.java` | 200 个函数，同样的链 | **引擎一次运行**（只挂空指针检查器） |

两侧交替跑，9 轮，每轮探针自己取 5 次里的最好一次。

#### 3.5.1 先量这个计时方法自己的噪声底

**同一侧对同一侧**（`cp_base` 对 `cp_base`，两侧代码逐字节相同 ⇒ 效应严格为 0）：

| 量 | 组件级 | 端到端 |
|---|---|---|
| min-to-min | **+22.2%** | -2.3% |
| median-to-median | **-5.9%** | -1.5% |

> 组件级的 min-to-min 噪声底是 **22%** —— 一次 35 ms 的测量里，JIT 与 GC 的抖动
> 就是这个量级。**所以组件级的 min-to-min 数字不能引用。**

#### 3.5.2 实测效应

| 量 | 组件级 | 端到端 |
|---|---|---|
| min-to-min | -38.5%（**噪声底 22.2% ⇒ 不可引用**） | -2.4% |
| median-to-median | **-10.5%**（噪声底 -5.9%） | -3.9% |
| 结论条数 | 旧 12000 / 新 12000 ⇒ **相同** | 发现数 0 / 0 ⇒ **相同** |

**诚实结论**：

1. **端到端：测不出。** 效应（-2.4% / -3.9%）落在噪声底（-2.3% / -1.5%）之内
   ⇒ 按 AGENTS.md 的规矩，写「**不可测**」，不写百分比。
2. **组件级：勉强可分辨，但不显著。** 中位数 -10.5% 对噪声底 -5.9%，约 1.8 倍；
   min-to-min 完全被噪声吃掉。
3. **判定没变**：两侧的结论条数与发现数**逐个相同** ⇒ 记忆化**只改工作量**。
   这是这一轮性能改动**唯一**可以确定地说的事。

> 为什么端到端测不出：地方模型只是引擎一次运行里的一部分，
> 而**真实代码里的链通常只有 1–3 层**（一次走链就是 1–3 步），
> 记忆化省下的也就是那 1–3 步 —— 落在噪声底以下。
> 记忆化的收益随**链长 × 定点轮数**增长，本轮测的是 30 层的极端形状。

### 3.6 全仓编译

```
mvn -o -Dmaven.test.skip.exec=true test-compile
→ 10 个模块全部 SUCCESS，exit=0
```

## 4. 本轮的一个坑：记忆化不是「加个 map」

第一版的记忆化**在任意深度都查表**。看上去无害，因为「链是固定的」——
但**链的预算是随深度变的**：

- 链长 40、守卫 32 ⇒ 从链尾问，深度 0 走到 32 就断了 ⇒ 旧侧判「不是地址」；
- 同一个变量从链中问（深度 1），预算少一层，但**记忆里存着链尾那个答案** ⇒ 新侧判「是地址」。

也就是说：**同一条链，只因为问的深度不同，两侧就会给出不同判定**。
矩阵没抓到（矩阵里没有 33 层以上的链），是推演抓到的。

修法：**记忆只在入口深度读写**，被守卫截断的链不写记忆。

> 这一步值得写进 AGENTS.md：**带深度预算的递归读取器，记忆必须按入口深度分键。**

## 5. 遗留

- **深度守卫本身可能是个缺口**：`NullPlaces.MAX_DEPTH = 32`，一条 33 层以上的指针链，
  链末端的变量**不被认成地址**。这**不会**让一个纯局部的链报错
  （局部变量的定义在 IR 里看得见 ⇒ 保守兜底不开火），但它会让
  「链末端的地址 ⇒ 放进结构体成员 ⇒ 再读回来」这条链退化成保守判定。
  **本轮没有验证这条路径会不会误报** —— 下一轮的第一件事就是用探针问它。
- 只跑了**会动的家族**（CWE-476）+ 跨家族抽样，**没跑全量语料** ⇒ 与前几轮的全量口径不可比。
- 性能：**端到端测不出**（效应落在噪声底以内）；组件级勉强可分辨（中位数 -10.5%，
  噪声底 -5.9%）。真实代码的链很短，收益本来就更小。

## 6. 复现

```powershell
$repo='D:\work\workspace\idea\engine\Fathom'
$env:JAVA_TOOL_OPTIONS='-Djava.io.tmpdir=D:\fathom_tmp\jtmp'
python "$repo\tmp\r320\make_new.py"                     # 构建 + 快照 -> tmp/r320/cp_new
python "$repo\tmp\r320\build_old_side.py" "$repo\tmp\r320\cp_new" "$repo\tmp\r320\cp_base"
python "$repo\tmp\r320\run_probe.py" "$repo\tmp\r320\cp_new"  new R320ShapeProbe
python "$repo\tmp\r320\run_probe.py" "$repo\tmp\r320\cp_base"  old R320ShapeProbe
python "$repo\tmp\r320\run_probe.py" "$repo\tmp\r320\cp_new"  new R320MatrixProbe
python "$repo\tmp\r320\run_probe.py" "$repo\tmp\r320\cp_base"  old R320MatrixProbe
python "$repo\tmp\r320\diff_matrix.py"
python "$repo\tmp\r320\run_module_suite_unit.py" "$repo\tmp\r320\cp_new"  fathom-dfa new
python "$repo\tmp\r320\run_module_suite_unit.py" "$repo\tmp\r320\cp_base" fathom-dfa old
python "$repo\tmp\r320\run_family_sample.py"  "$repo\tmp\r320\cp_base" "$repo\tmp\r320\cp_new"
python "$repo\tmp\r320\time_perf.py" "$repo\tmp\r320\cp_base" "$repo\tmp\r320\cp_new" 3 30 40
```
