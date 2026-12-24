# R323 地方模型认识文件作用域变量的槽位

## 1. 这一轮改了什么

R322 结束时，能力矩阵上留着**一条债务**：文件作用域变量的**槽位里装的是什么**，
地方模型（`NullPlaces`）不知道。第九版的 `c476-r322-slot-non-null` 这一格因此
两半都报 —— 正确的程序也被报了一次。

本轮把「槽位里装的是 null 还是真指针」变成**程序级事实**（新类
`analyze/pointer/GlobalSlotFacts`），让 `NullPlaces` 能说出「文件作用域变量的
槽位」这个**地方**；顺带挖出并修掉一个更深的混同：**null 结论按 SSA 基名记**，
于是同一函数里的两个 SSA 值（`deref_0` / `deref_1`）被当成了同一个指针。

| 形状 | 改前 | 改后 |
|---|---|---|
| 文件作用域槽位装的是 null（真阳性） | 1 | 1 |
| 文件作用域槽位装的是真指针（误报） | 1 | **0** |
| 槽位的内容由**另一个单元**决定（真阳性） | 1 | 1 |
| 两层槽位（真阳性） | **2** | **1** |
| 两层槽位（正确程序） | **2** | **0** |

三处改动，全在分析侧，**IR 未动**（`IR_VERSION` 仍是 `r321`）。

---

## 2. 缺口一：槽位的内容不在模型里

### 2.1 形状

```c
/* b.c */
char *g_null;                 /* 没有初值 ⇒ C 零初始化 ⇒ 它就是 null 指针 */
char **g_pp = &g_null;        /* g_pp 的槽位装的是 g_null 的地址 */

/* a.c */
extern char **g_pp;
void s(void) {
  char c = **g_pp;            /* 读 g_pp 的槽位 ⇒ 得到 g_null 的值 ⇒ null */
  if (c == 0) { c = 1; }
}
```

`*g_pp` 读到的是 `g_null` 的**值**，也就是 null 指针；`**g_pp` 于是是解引用
null —— **真阳性**。把 `g_null` 换成 `char *g_real = "abc";`，同样的代码就是
**正确的程序**（`**g_pp` 读到的是字符串的第一个字节）。

这一对孪生形状，第九版分不开：引擎两半都报。

### 2.2 为什么模型看不见

`NullPlaces`（R302 移植自 Plumb 的 `PointsToSolver` 零通道）是**按函数**建的
地方模型，它的四种地方是：

| 种类 | 键 |
|---|---|
| `VARIABLE` | 变量**基名** |
| `FIELD` | 聚合的基名 + 成员序号 |
| `CELL` | 数组的基名 + 下标 |
| `GLOBAL` | ——（R323 新增）文件作用域变量的**作用域键** |

文件作用域变量的槽位既不是局部变量、也不是成员、也不是数组单元 —— 它**不在这
四种里**，所以模型对它一句话也说不出来。于是 `**g_pp` 的第一次读落在「从不知
名的地方读出来的值」上，检查器只能走保守兜底：「IR 没告诉我这个指针哪来的，
它可能为 null」⇒ 正确程序被报。

### 2.3 修法：程序级事实表

新类 `analyze/pointer/GlobalSlotFacts` 回答**两个**问题，按**作用域键**记
（与污点侧 `GlobalVarScopes` 同一套键 —— 两个分析不能把同一个对象叫成两个名字）：

1. **这个变量的值指向哪个槽位？**
   `char **g_pp = &g_null;` ⇒ `g_pp` 的值是 `g_null` 的地址 ⇒ 读 `g_pp` 的槽位
   读的是 `g_null` 的槽位。（别名事实，是**程序**的性质。）
2. **这个槽位里装的是什么？** 三态：`NULL` / `NON_NULL` / `UNKNOWN`。

来源有两条：**初值**（全局表带的那一份）与**赋值**（程序里对该变量的写）。
规则就是 C 的规则：

- 静态存储期、没有初值的对象 ⇒ 零初始化 ⇒ 零初始化的指针**就是** null 指针；
- 初值是地址、字符串字面量、非零数 ⇒ 不是 null；
- 赋值在它执行的那一刻决定值 ⇒ 写了未知的就是未知；只写 null 的就是 null；
  只写非 null 且初值也非 null ⇒ 处处非 null；否则未知。

`NullPlaces` 这边新增 `Kind.GLOBAL`（对象 = 作用域键）、`fileScopePlace`
（把「函数里没有定义的那个变量」认成文件作用域变量）、`designatedBy`
（内容指向另一个槽位），以及 `holdsNull` / `holdsNonNull` 的 `GLOBAL` 分支。

### 2.4 「声明」不是「定义」：零初始化规则是关于定义的

第一次实现时，跨单元那一格还是报。根因不在分析，在读法：

```
GLOBAL r323_g_real file=b.c  value=UNKNOWN      ← b.c 里是 char *r323_g_real = "abc";
GLOBAL r323_g_real file=c.c  value=UNKNOWN      ← c.c 里是 extern char *r323_g_real;
```

**c.c 只声明、不定义**。IR 里「暂定定义」（`char *g;`）和「声明」
（`extern char *g;`）**都记成没有初值**，分析侧分不开；于是按单元读初值时，
后读到的那条声明把定义的初值覆盖成了「零初始化 ⇒ null」。

⇒ 零初始化规则是关于**定义**的，而**定义是程序级事实**：C 保证一个外部链接的
对象只有一个定义，所以**给出初值的那个单元就是定义它的单元**，没有单元给出
初值 ⇒ 定义（无论在哪个单元）没有初值 ⇒ 零初始化 ⇒ null。

⇒ 修法：`readInitializers` 分两遍 —— 先收「有初值」的单元给出的事实，再对
「没有任何单元给出初值」的变量补上 `NULL`。

---

## 3. 缺口二：一个名字不是���个对象 —— SSA 的基名也不是

### 3.1 形状（两层槽位报 2 条）

```c
/* b.c */
char *g_null;
char **g_pp = &g_null;
char ***g_ppp = &g_pp;

/* a.c */
extern char ***g_ppp;
void s(void) {
  char c = ***g_ppp;         /* 唯一一处缺陷：解引用 null */
  if (c == 0) { c = 1; }
}
```

期望 1 条，实际 **2** 条。

### 3.2 根因

TAC 里这三条 load 的目标名**全都叫 `deref`**（编译器的临时名）：

```
deref_0 = *(g_ppp_0);   /* char**  值 = &g_pp     —— 非 null */
deref_1 = *(deref_0);   /* char*   值 = &g_null   —— 非 null */
deref_2 = *(deref_1);   /* char    值 = null       —— 这才是缺陷 */
```

`NullPlaces` 的结论集合 `derived` / `nonNullVars` **按基名记**（`tv.name()`）。
于是 `deref_1` 是 null 这件事被记成「名字 `deref` 是 null」，`deref_0` 是非 null
被记成「名字 `deref` 不是 null」—— **同一��名字既在 null 集合里、又在非 null
集合里**。

检查器的 sink 问的是「**这个名字**是不是 null」，于是三条 load 全都命中 ⇒ 报 2 次。

这正是 AGENTS.md 里那条规矩的现场版：`TacVar.name()` 是**基名**，
`TacVar.toString()` 才是**带版本的名字**；按基名建的表分不清 `deref_0` 和
`deref_1`。

### 3.3 修法：结论按 SSA 版本记，提问也按版本问

模型**内部**的规则（关于「地方」的）继续按名字走 —— 地方的身份本来就是基名，
那是它自己的、有意为之的粗化。但模型**自己的结论**（读出来的值是 null /
不是 null）它知道是哪个 SSA 值，所以另记一份**按版本**的：

- `NullPlaces.derivedValues` / `nonNullValues`（键 = `tv.toString()`）；
- `NullPlaces.derivedNull(op)` / `derivedNonNull(op)`：回答「**这个值**是不是
  null / 不是 null」；
- `propagate`（拷贝传播）也按版本走，链才不会在版本上断。

检查器这边把两件事分开记：

- `ownNullNames`：**检查器自己**扫出来的 null 事实（按名字，本来就是名字级的）；
- `placesByFunction`：该函数的地方模型。

sink 改为问**它正在看的那个值**：

```java
boolean nullCheckPassed = own != null && own.contains(tv.name());
if (!nullCheckPassed && places != null && places.derivedNull(tv)) {
    nullCheckPassed = true;
}
```

保守兜底那一支也多问一句 `places.derivedNonNull(tv)` —— 「这个**值**不是
null」比「这个名字不是 null」强。

⇒ 名字级的投影仍然留给那些**按名字提问**的消费者（调用点传播、成员访问那条
路径），行为不变。

---

## 4. 测量

| 口径 | 旧侧（HEAD `d39d0d0`） | 新侧（工作树） |
|---|---|---|
| 矩阵探针（133 格 / 266 例） | SAME 261 / **CHANGED 5** / NEW_ONLY 0 / MISSING 0 | 同上，5 处全是靶子 |
| `fathom-dfa` 模块套件 | 2203 找到 / 3 跳过 / 2190 成功 / **7 失败** | 2203 找到 / 3 跳过 / **2197 成功 / 0 失败** |
| 语料抽样（≤20 文件 / 9 家族） | 373 | **373，added 0 / removed 0** |
| 全仓编译 | — | **BUILD SUCCESS**（exit 0） |

矩阵的 5 处变化，逐一都是本轮的靶子：

```
CHANGED c476-r322-slot-non-null-quiet     old=1 new=0   ← R322 的债务结清
CHANGED c476-r323-slot-content-quiet      old=1 new=0   ← 误报消失
CHANGED c476-r323-slot-cross-file-quiet   old=1 new=0   ← 误报消失
CHANGED c476-r323-slot-chain-report       old=2 new=1   ← 重复报告收敛
CHANGED c476-r323-slot-chain-quiet        old=2 new=0   ← 误报消失
```

**没有一格是意外移动的**：其余 261 格逐字节相同。

### 4.1 旧侧必须红在新用例上

旧侧（HEAD 的引擎）跑同一批套件时，**7 处失败全部落在本轮的新格上**：

| 失败 | 断言 |
|---|---|
| `MatrixRegressionTest.theNinthEditionCellsAreGreen` | R322 的债务格：安静半边在旧侧仍报 1 |
| `MatrixRegressionTest.theTenthEditionCellsAreGreen` | 第十版：安静半边在旧侧仍报 1 |
| `MiniCaseSuiteTest.theCaseHasThePinnedVerdict` × 5 | 同上 5 格，逐条列出 |

⇒ 旧侧在**别的**用例上逐条相同 —— 新格子在旧引擎上确实不成立，这是「新用例有
鉴别力」的证据。

### 4.2 语料抽样：零位移

20 个文件 / 9 个家族（CWE-476 八个 + CWE-415/416/78/121/190/369/23/36 各一到
两个作对照）：**旧 373 = 新 373，按「文件 × 消息」逐条 added 0 / removed 0**。

本轮改的是 null 规则 ⇒ 会动的是 CWE-476；对照家族（不跑污点/释放检查器）逐条
相同，符合预期。

**口径声明**：本轮**没有跑全量语料**（用户口径：只跑 ≤20 文件抽样），因此这
个数字与前几轮的全量口径**不可比**。

---

## 5. 这一轮没有做的事

- **未跑全量语料**（用户口径：只跑 ≤20 文件抽样）。抽样口径与前几轮全量口径
  **不可比**。
- **两跳跨文件污点链**（逐元素拷贝循环）仍未修：`cand78-copy-loop-one-file`、
  `cand78-xproc-tainted-command` 依旧漏报。留给下一轮。
- **IR 未动**：`GlobalVariable` 仍分不出「声明」与「暂定定义」。本轮用**程序级
  读法**绕过了它（给出初值的单元就是定义它的单元），但 IR 里那一刀还没补 ——
  补了的话零初始化规则就可以按单元读，不用绕。
- `GlobalSlotFacts` 的「未知」合并规则是**集合语义**（写入集合 {NULL} ⇒ 处处
  null），不做流敏感；这是与 `NullPlaces` 一致的取舍。

---

## 6. 落点

| 文件 | 作用 |
|---|---|
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/pointer/GlobalSlotFacts.java` | **新**：程序级的槽位事实（别名 + 三态内容） |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/pointer/NullPlaces.java` | `Kind.GLOBAL`、文件作用域槽位、按 SSA 版本的结论 |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/pointer/ProgramTables.java` | 程序级表持有者多一张 `globalSlotFacts()` |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/pointer/GlobalNullFacts.java` | `isNonNullConstant` 改成包内可见（一个形状一个读者） |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/memory/NullPtrDereferenceChecker.java` | sink 改问「这个值」，自己的事实与模型的结论分开记 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R323MatrixCases.java` | **新**：矩阵第十版（3 格） |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R322MatrixCases.java` | 债务格的安静半边转绿 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/MatrixRegressionTest.java` | 格子数 130→133、债务集合清空、第十版断言 |
