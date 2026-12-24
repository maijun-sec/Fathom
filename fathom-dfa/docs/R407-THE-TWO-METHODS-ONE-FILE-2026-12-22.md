# R407：**一个文件里的两个同名方法是两个函数**

> 轮次：R407　日期：2026-12-22　上一轮：[R406](./R406-THE-METHOD-THE-RECEIVER-INHERITS-2026-12-22.md)
> 主题：store 的 id 只由「文件 + 叶子名」构成 ⇒ 同一 TU 里两个类的同名方法
> **撞成一条 id** ⇒ 后注册者把前一个顶掉 ⇒ 那个定义里的缺陷**从未被报告**。

## 1. 侦察：一个文件里的两个同名方法，其中一个的缺陷消失了

自写用例（**一个文件**，两个类，**同名**的 `action`）：

```cpp
// r407_one.cpp
extern void r407_print(int v);

class R407A {              // **会检查**指针
public:
  void action(int *p) {
    if (p != 0) {
      r407_print(*p);
    }
  }
};

class R407B {              // **同名**，**不检查**
public:
  void action(int *p) {
    r407_print(*p);
  }
};

void r407_badPath(void) {
  R407B *b = new R407B();
  int *d = 0;
  b->action(d);              // R407B::action 不检查 ⇒ **这是缺陷**
}
```

R406 的引擎（也就是 HEAD）：**一条发现都没有**（探针 `FINDINGS: 0`）。

## 2. 诊断：id 只有「文件 + 叶子名」

store 的 id 由两个部分组成：`namespace` 记**文件**，`symbol` 记**叶子名**
（R89 定的形状：符号必须是叶子名，因为调用点按叶子名匹配、调用图按名字建索引、
检查器按名字建摘要表）。

⇒ **同一个文件里的两个同名定义，id 完全一样**。

`InMemoryGlobalTACStore.register`（HEAD）：

```java
GlobalFunctionId proposed = newId(sourceFile, fn);      // file:<file> + <leaf name>
GlobalFunctionId canonical = contentHashToId.computeIfAbsent(hash, k -> proposed);
byFunctionId.putIfAbsent(canonical, entry);
```

⇒ `putIfAbsent` 让**先注册**的那条活下来 ⇒ store 里只剩**一个** `action`
（探针里是**会检查**的那个 `R407A::action`）⇒ 「被调方会解引用第 0 个形参」这个
**按定义**的事实里，**没有** `R407B::action` 那一条 ⇒ 调用点落回按名字的摘要 ⇒
那张摘要说的是**会检查**的那个类 ⇒ 缺陷不见了。

探针（`DumpFnIds`，一个 TU）：

```
旧侧（HEAD 引擎）：
  ID <file>::action        name=action  qualified=action  enclosingClass=R407A
  ID <file>::r407_badPath  name=r407_badPath  qualified=r407_badPath  enclosingClass=null
  ⇒ 只有一条 action；R407B::action 根本不在 store 里

新侧（本轮引擎）：
  ID <file>#R407A::action        name=action  qualified=action  enclosingClass=R407A
  ID <file>#R407B::action        name=action  qualified=action  enclosingClass=R407B
  ID <file>::r407_badPath        name=r407_badPath  qualified=r407_badPath  enclosingClass=null
  ⇒ 两条 action，两个定义都在；自由函数 r407_badPath 的 id **逐字节不变**
```

（注意：类内定义的 `qualifiedName()` 只有**叶子名** ⇒ 类在 `enclosingClass()` 里 ⇒
`classQualifiedName()` 才是 `R407A::action` —— 这正是 §3.3 要用它的原因。）

### 2.1 这不是 R404 的那条账

R404 修的是「**内容哈希相同**的两个定义被合并」（同一个内联函数在多个 TU 里
各出现一次）⇒ 判据改成**哈希带身份**。
R407 是**另一条**：两个定义的**哈希不同**（类不同 ⇒ 身份不同），
但**id 相同** ⇒ 合并发生在 **id 那一层**，不在哈希那一层。

## 3. 修法：类进命名空间，符号留叶子名

### 3.1 为什么类只能进命名空间

符号必须是叶子名：调用点的 callee 操作数只带叶子名
（`TacInstruction.Call` 的 callee 是字符串常量 `"action"`），
`GlobalCallGraphBuilder.resolveToRealFunction` 按 `real.symbol().equals(symbol)`
匹配 ⇒ 符号一旦变成 `Class::action`，成员调用**全部失联**。
⇒ 类只能进 `namespace`。

### 3.2 限定词只在「文件里有同名定义」时出现

`namespace` 的形状：`file:<文件>` ⇒ `file:<文件>#<限定词>`。

限定词**只在需要的地方**出现：文件里**只有一个**同名定义时，id **逐字节不变**
⇒ 既有测试里写死的形状、语料里的形状都不动 ⇒ 回归面最小。

**代价（写明）**：id 不再是「定义」的纯函数，而是「定义 + 同文件里同名者」的函数
⇒ 同文件的两个定义改一个，另一个的 id 也会变。
这个取舍换来的是：绝大多数定义的 id 与本轮之前**完全一样**。

### 3.3 限定词读 `classQualifiedName()`（类内/类外两种形状）

C++ 方法的类有两种放法（R405 的账）：

| 形状 | 类在哪 | `classQualifiedName()` |
|---|---|---|
| 类内定义（`class A { void f(); };` 里写 body） | `enclosingClass()` | `A::f` |
| 类外定义（`void A::f() {}`） | `qualifiedName()` | `A::f` |

⇒ 只用 `enclosingClass()` 会**漏掉类外**那一路，而 **Juliet 语料正是类外**。
⇒ 读 `TacFunction.classQualifiedName()`（R405 立的**一个**读取器），
取它最后一个 `::` 之前的部分作为限定词。

### 3.4 一个读取器：`FunctionIds`

新文件 `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/store/FunctionIds.java`：

```java
public static Set<String> ambiguousLeafNames(TacProgram program);   // 文件里有几个同名定义
public static String qualifierOf(TacFunction fn);                    // 限定词
public static GlobalFunctionId of(String sourceFile, TacFunction fn,
                                  Set<String> ambiguousLeafNames);   // **id 的规则**
```

内存版与磁盘版**都问它** ⇒ 两边的 id 形状必然一致
⇒ 不会出现「内存里分得开、磁盘上分不开」。

### 3.5 磁盘版：重算 id 的一侧必须拿得到文件

`DiskBackedGlobalTACStore.function(id)`（HEAD）**只按叶子名**在 TU 里找那个函数
⇒ 一个文件里的两个同名定义，它只能给出**其中一个** ⇒ 与内存版同样的毛病。

本轮改成**重算 id** 再比对（同一个规则 ⇒ 两边必然一致）⇒ 于是多了一个要求：
「重算所需的事实」必须**拿得到** —— 那就是**文件**。
而 `entry.sourceFile()` 在**从磁盘读回来**之后记的是**它自己那个 `.tacb` 文件名**
（`cacheGet` 用 `file.getFileName()` 造 entry）
⇒ 重算出来的 id 与查的 id 对不上 ⇒ 连**自由函数**都查不到。

⇒ 文件改从**索引行**取：行里存的就是**注册时用的 id**
⇒ `new GlobalFunctionId(row.namespace(), row.symbol()).fileName()`。

⇒ 同一个理由，`catalog()` 原先用 entry 的文件重算 id ⇒ 目录里的 id 指向一个
**不存在的文件** ⇒ 目录的 id 与索引的 id 对不上 ⇒ 改为**从索引行**建目录。

### 3.6 命名空间的形状变了，每个解析它的读取器都要跟着改

`StorageScopes.fileOf` 原样截断 `file:` 之后的全部 ⇒ 限定词会被当成
**文件名的一部分** ⇒ 文件作用域的键错位 ⇒ 改为问 id 自己
（`GlobalFunctionId.fileName()`）⇒ **命名空间的形状只有一个读取器**。

`GlobalFunctionId` 里文件部分做**百分号转义**（`%` 与 `#`）⇒
限定词与文件之间那个 `#` 永远是**第一个** ⇒ 文件名带 `#` 也不会把两者混起来。

## 4. 矩阵：第九十三版，三格

新增 `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R407MatrixCases.java`：

| 格 | 形状 | 角色 |
|---|---|---|
| `c476-r407-same-file` | 两个类，**类内定义**的同名方法，一个文件 | 本轮的能力 |
| `c476-r407-out-of-line` | 两个类，**类外定义**的同名方法，一个文件 | 本轮的能力（另一种形状） |
| `c476-r407-single-class` | 一个类 | **护栏**（本来就对，不能动） |

每格的安静半边是报告半边的**同形状孪生**：同样的两个类、同样的方法名，
**接收者拿着另一个**。

`MatrixRegressionTest`：格数 391 → **394**，新增断言
`theNinetyThirdEditionCellsAreGreen`（三格各 expect 1）。

另加单测 `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/store/R407StoreIdentityTest.java`
（**只用 HEAD 已有的 API** ⇒ 旧侧能编译、能跑、**必然红**）：
注册两个同名方法 ⇒ store 里**两条** id，且**两条都取得到**
（用**限定名集合**断言 ⇒ 与 id 的具体拼法无关）；
外加一条**护栏**：只有一个同名定义时，id 仍然是 `file:<文件>`。

## 5. 测量

### 5.1 矩阵 A/B

```
cells: 804   SAME 802   CHANGED 2
  CHANGED c476-r407-out-of-line-report    old=0 new=1
  CHANGED c476-r407-same-file-report       old=0 new=1
--- the round's own cells ---
  c476-r407-out-of-line-quiet    old=0 new=0
  c476-r407-out-of-line-report   old=0 new=1
  c476-r407-same-file-quiet      old=0 new=0
  c476-r407-same-file-report     old=0 new=1
  c476-r407-single-class-quiet   old=0 new=0
  c476-r407-single-class-report  old=1 new=1
```

**只有本轮的两个报告半边移动**，其余 802 格逐格相同。
移动的方向是 **0 → 1**：**多出来的是一条真阳性**（缺陷原来被整个吞掉）。
三个安静半边**不动**（0 → 0）⇒ 没有新增误报；
护栏格**逐格不变**（1 → 1）⇒ 没把本来就对的东西弄坏。

### 5.2 探针对照（发现级）

```
旧侧（HEAD 引擎）：FINDINGS: 0
新侧（本轮引擎）：FINDINGS: 1
  r407_badPath  kind=SUSPICIOUS_PATH  rule=NullPtrDereference  msg=PointerUse reached MaybeNull
```

⇒ 缺陷原来被**整个吞掉**（不是「报得不准」，是**一条都没有**），
现在落在**该落**的地方（调用方 `r407_badPath`）。

### 5.3 家族普查（15 家族 × 两侧）

```
family         buckets    TP0 old    TP0 new   FP>0 old   FP>0 new     +TP     +FP
CWE247_ALL         18          0          0          0          0       0       0
CWE256_ALL         96          0          0         44         44       0       0
CWE390_ALL         90          0          0         18         18       0       0
CWE400_ALL        720          0          0        327        327       0       0
CWE427_ALL        480          0          0        230        230       0       0
CWE459_ALL         36          0          0          0          0       0       0
CWE476_NULL       348          0          0          0          0       0       0
CWE506_ALL        158          0          0          0          0       0       0
CWE534_ALL         36          0          0          0          0       0       0
CWE606_ALL        480          0          0        220        220       0       0
CWE675_ALL        192         27         27         72         72       0       0
CWE690_NULL       960          0          0          0          0       0       0
CWE773_ALL        144          6          6         49         49       0       0
CWE775_ALL        144          0          0         50         50       0       0
FLOW17_ALL       1603         10         10        403        403       0       0
--------------------------------------------------------------------------------------------
TOTAL            5505         43         43       1413       1413       0       0
lost a TP: 0   lost an FP: 0
```

**5505 个桶**：+TP=0、+FP=0、丢 TP=0、丢 FP=0。
而且 **15 个家族的输出文件两侧**逐字节**相同** ⇒ 不只是桶的计数相同，
是**每一个桶的 TP/FP/FN/TN 判定**都相同。

**为什么语料不动**：Juliet 的**每个文件**里**没有两个同名定义**（类家族一类一文件，其余是一族一个函数）⇒ 限定词**一次也没出现** ⇒ id **逐字节不变** ⇒ 分析逐条相同。
⇒ 本轮的效果由**自写用例**承担（§5.1/§5.2/§5.4），语料只作「没有回退」的额外证据。

### 5.4 模块套件（两侧，`fathom-dfa`）

```
旧侧（HEAD 引擎）：2854 found   3 skipped   2842 ok   6 红
新侧（本轮引擎）  ：2854 found   3 skipped   2848 ok   0 红
```

旧侧的 6 条红**全在本轮新能力上**：

| 红 | 钉的是 |
|---|---|
| `MatrixRegressionTest.theNinetyThirdEditionCellsAreGreen` | 矩阵格 `c476-r407-same-file-report`（旧引擎给 0） |
| `MiniCaseSuiteTest` × 2 | 两个矩阵报告半边（旧引擎给 0） |
| `R407StoreIdentityTest` × 3 | store 里该有**两条** id（旧引擎只有一条） |

⇒ **旧侧在这 6 条上失败 = 新能力确实由本轮引擎产生**。
**套件其余 2848 条一条没动** ⇒ 改 id 的规则没有波及别的检查器。

本轮**没有**改 `fathom-tac`（IR 没动）⇒ `fathom-tac` 的套件不跑。

### 5.5 闸门基线

```
suite: tests=1354 failures=0 errors=0 skipped=0
  cases                    1320
  as-expected              1287
  known-gaps               26
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

上一轮（R406）是 `tests=1348 / cases 1314 / as-expected 1281 / gap 26 / FP 7`
⇒ 本轮 **+6 个用例**（矩阵三格的六个半格），**全部 as-expected**；
已知的欠账（26）与已知的误报（7）**一个没变**。

### 5.6 口径等价（PREV = R406 / CURR = R407）

```
families compared: 15   identical: 15
THE OLD SIDE REPRODUCES THE PREVIOUS ROUND BYTE FOR BYTE
```

⇒ 本轮的**旧侧**就是上一轮的**新侧** ⇒ 两轮的普查数字**同一个口径**，
可以逐个对读。

### 5.7 收尾时的一次重测

收尾时给磁盘版 store 的 `catalog()` 加了一条**兜底**（索引里查不到这个 TU 时，
仍然把它的定义登记进去，文件名的答案退而求其次）⇒ **新侧的 class 变了**
⇒ 按「测的是最终代码」的纪律，把新侧**重建并重测**了一遍：

| 测量 | 重建前 | 重建后 |
|---|---|---|
| 矩阵 A/B | 804 半格 SAME 802 / CHANGED 2 | **逐位相同** |
| `fathom-dfa` 套件（新侧） | 2854 found / 3 skipped / 2848 ok / **0 红** | **逐位相同** |
| 普查（15 家族） | 两侧逐字节相同 | **重跑新侧，仍然逐字节相同** |

（兜底那条分支在普查路径上**走不到**：Juliet 的 runner 用的是
`InMemoryGlobalTACStore`（`AbstractJulietTestRunner` 第 770 / 1025 行），
磁盘版那个类**不会被加载**。）

## 6. 留账

* **磁盘版 store 的 `callGraph()` 仍用 artifact 自己的名字当文件**
  （`DiskBackedGlobalTACStore.callGraph`）⇒ 那张图的 id 指向不存在的文件。
  本轮没有动它：它不被分析路径使用（R404–R406 的账）。
* **函数 id 的符号仍是叶子名**（R404 的账）⇒ 两个类的同名方法在**调用图**里
  仍然撞名（按叶子名抽签）—— 只有 store 侧分得开。
* **`ChaCallTargetResolver.indexMembers` 仍是「一个定义属于哪个类」的第二个读取器**
  （R405 的账）。
