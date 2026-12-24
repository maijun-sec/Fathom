# R404：**被 store 丢掉的函数**

> 轮次：R404　日期：2026-12-22　上一轮：[R403](./R403-THE-NAME-IS-NOT-A-CHANNEL-2026-12-22.md)
> 主题：全局 store 按**函数体**去重 ⇒ 两个「体相同」的函数合并成一个，
> 而**后注册的那个会把前一个的 id 顶掉** ⇒ 前一个函数对整台引擎隐形。

## 1. 侦察：一个「本该报」的缺陷没报

自写用例（两个 TU + 一个调用方）：

```cpp
// r404_base.cpp
class R404Base {
public:
    void action(int *p) { if (p != 0) { r404_print(*p); } }   // 好的：它检查了
};

// r404_other.cpp
class R404Other {
public:
    void action(int *p) { r404_print(*p); }                    // 坏的：它没检查
};

// r404_control.cpp
class R404Other2 {
public:
    void action(int *p) { r404_print(*p); }                    // 与上面**体完全相同**
};

void r404_own(void) {
    R404Other2 *b = new R404Other2();
    int *data = 0;
    b->action(data);        // 把空指针交给一个会解引用它的方法 —— 真缺陷
}
```

旧引擎：**0 条发现**。

诊断（`NullFindings` 探针 + 一个打印摘要表的诊断侧）：

```
R404DIAG CALL fn=r404_own callee=action unsafe=null summary={other=[0]}
```

⇒ `calleeNullUnsafeParams` 里**根本没有 "action" 这一条** ⇒
调用点拿不到「被调方会解引用第 0 个形参」这个事实 ⇒ **这次调用根本没被判**。

## 2. 诊断：store 把函数丢了

打印 store 里的函数身份（`DumpFnIds` 探针）：

```
ID file:...r404_base.cpp::action     enclosingClass=R404Base
ID file:...r404_caller.cpp::other    enclosingClass=R404Derived
ID file:...r404_caller.cpp::r404_inherited
ID file:...r404_control.cpp::r404_own
```

**`R404Other::action` 和 `R404Other2::action` 都不在 store 里** ——
两个**体完全相同**的方法，**一起消失了**。

隔离验一下（只注册两个坏的文件）：

```
$ 只注册 r404_other.cpp
ID file:...r404_other.cpp::action   enclosingClass=R404Other     ← 在
$ 注册 r404_other.cpp + r404_control.cpp
ID file:...r404_control.cpp::r404_own                          ← action 没了
```

⇒ **后注册的同一个体，把前一个挤掉了**——不是合并，是**丢弃**。

### 2.1 机制

`InMemoryGlobalTACStore.register`：

```java
String hash = contentHash(fn);                       // ← 只哈希「函数体」
GlobalFunctionId proposed = newId(sourceFile, fn);   // ("file:<路径>", fn.name())
GlobalFunctionId canonical = contentHashToId.computeIfAbsent(hash, k -> proposed);
byFunctionId.put(canonical, entry);                 // ← 后注册者覆盖 entry
```

而查找（`store.function`）是：

```java
TUCatalogEntry e = byFunctionId.get(id);
for (TacFunction fn : e.program().functions()) {
    if (newId(e.sourceFile(), fn).equals(id)) return Optional.of(fn);
}
return Optional.empty();
```

⇒ id 里带的是**第一个文件**的命名空间，而 entry 已经被换成了**第二个文件**的
⇒ 重算出来的 id 对不上 ⇒ **查不到** ⇒ 函数**对整台引擎隐形**，
它身上的缺陷也跟着隐形。

而且**两个都是**：
* 第一个函数的 id 指向了别人的 entry ⇒ 查不到；
* 第二个函数**根本没有自己的 id**（`put` 只写了 `canonical`）。

⇒ 两个都没了。

### 2.2 内容哈希为什么不该只看函数体

`contentHash` 哈希的是**指令列表**。两个不同的方法
（`R404Other::action` 和 `R404Other2::action`）**体完全相同** ⇒ 哈希相同 ⇒ 合并。

而这个去重本来是为了**同一个内联函数在多个 TU 里各出现一次**时只分析一次
（头文件里的 `inline`）。⇒ **「同一个函数」的判据应该带上身份，不只是体。**

## 3. 修法

### 3.1 内容哈希带上身份

```java
// R404: the hash says "the same body", and the same body may
// belong to TWO DIFFERENT functions ...
md.update(identityOf(fn).getBytes(UTF_8));
```

`identityOf(fn)` ＝ `qualifiedName() + "|" + enclosingClass()`。

**两个形状都要**：类内定义的方法，限定名只有叶子名（类在 `enclosing-class` 字段里）；
类外定义的方法，类在限定名里。⇒ 两个形状都算进去，
「两个类里的同名方法」就**永远不会再共享一个哈希**。

### 3.2 合并之后，保留**与自己 id 匹配**的那份 entry

```java
byFunctionId.putIfAbsent(canonical, entry);
```

第一个注册赢：它的 id 带自己的文件，entry 也是它的 ⇒ 查得到 ⇒ **函数可见**。

### 3.3 两个 store 都要改

磁盘版（`DiskBackedGlobalTACStore`）有**同一个坑**：索引按内容哈希建键，
后一行**顶掉**前一行 ⇒ 前一个 id 消失 ⇒ 同一个函数对引擎隐形。
⇒ 同样改成 `putIfAbsent`。

另外：磁盘版的 `allTUs()` 原来**从索引反推 TU** ⇒
一个 TU 如果它的**每个**函数都和别的 TU 共享，它就从 `allTUs()` 里消失了，
连它的类继承表和文件作用域事实一起丢。
⇒ 改成**列 TU 文件**（文件名带注册序号，顺序确定）。

## 4. 矩阵：第九十版，两格

新增 `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R404MatrixCases.java`：

| 格 | 形状 | 角色 |
|---|---|---|
| `c476-r404-twin-body` | 两个**体相同**的类的方法 + 一个调用方 | 本轮的能力 |
| `c476-r404-single-class` | 只有一个类 | **护栏**（本来就对，不能动） |

安静半边都是报告半边的**同形状孪生**：同一个程序，**调用外面加一个守卫**。

`MatrixRegressionTest`：格数 385 → **387**，新增断言
`theNinetiethEditionCellsAreGreen`（两格各 expect 1）。

## 5. 测量

### 5.1 矩阵 A/B

```
cells: 790   SAME 789   CHANGED 1
  CHANGED c476-r404-twin-body-report    old=0 new=1
--- the round's own cells ---
  c476-r404-single-class-quiet    old=0 new=0
  c476-r404-single-class-report   old=1 new=1
  c476-r404-twin-body-quiet        old=0 new=0
  c476-r404-twin-body-report       old=0 new=1
```

**只有本轮的一个半格移动**，其余 789 格逐格相同。
报告半边由 **0** 变 **1** ⇒ 丢掉的函数回来了，它身上的缺陷被报出来。
护栏格**逐格不变** ⇒ 修法没有动「本来就对」的那条路。

### 5.2 探针对照（store 的函数身份 / 发现）

```
旧侧：4 个函数（R404Other::action 与 R404Other2::action 都不在）  FINDINGS: 0
新侧：6 个函数（两个 action 都在）                                   FINDINGS: 2
```

⇒ 修法把**两个**函数都救回来了。

**新侧那两条里，有一条是误报**：`r404_inherited`（继承来的方法，
被继承的那个实现**检查了**指针）也报了。
那是**另一个机制**——**继承来的方法分派不到**，
调用点只能落回**按名字**的摘要，而那张表里留的是**坏**那条。
⇒ R404 让被丢掉的函数变可见，**顺带把这个旧缺陷暴露出来**。
按「修好一个缺陷会露出一个旧缺陷 ⇒ 数出来，不要藏」的纪律，**记在账上，不藏**。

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

**5505 个桶零位移**：+TP=0、+FP=0、丢 TP=0、丢 FP=0。

**为什么语料不动**：Juliet 一个桶里的文件方法体各不相同（差一个守卫）
⇒ 从来没被合并过 ⇒ **语料没踩到这个坑**。
⇒ 本轮的效果由**自写用例**承担（§5.1/§5.2），语料只作「没有回退」的额外证据。

**口径等价性**：`tmp/r404/check_caliber.py` ⇒ R404 旧侧与 R403 新侧
**15 个家族文件逐字节相同** ⇒ 两边量的确实是同一件事。

### 5.4 模块套件（两侧）

```
旧侧（HEAD 引擎）：2832 found   3 skipped   3 aborted   2824 ok   2 红
新侧（本轮引擎）  ：2832 found   3 skipped   3 aborted   2826 ok   0 红
```

旧侧的两条红**全在本轮新格**（`c476-r404-twin-body-report` 期望 1、旧引擎给 0，
外加矩阵断言）⇒ **旧侧在这两条上失败 = 新能力确实由本轮引擎产生**。
**套件其余 2800 多条一条没动** ⇒ store 的改动没有波及别的检查器。

### 5.5 闸门链

```
suite: tests=1340 failures=0 errors=0 skipped=0
  cases                    1306
  as-expected              1273
  known-gaps               26
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

基线文件 `fathom-dfa/scripts/r270_mini_case_baseline.txt` 已按本轮数字更新。

## 6. 留账

* **继承来的方法分派不到**（§5.2）：`MemberDispatch.definitionsOf` 按
  「接收者的类 :: 方法名」查定义，而类内定义的方法**限定名只有叶子名**
  ⇒ 查不到 ⇒ 落回按名字的摘要 ⇒ 挑了任意一个同名定义。
  这条现在**看得见了**（R404 之前它藏在「函数被丢掉」后面）。
* **函数 id 的符号仍是叶子名**：`newId` 用 `fn.name()` ⇒
  同一个 TU 里两个同名方法（重载、两个类的同名方法）仍然撞成一条。
  Juliet 语料因此把类**分文件**放。⇒ 改 id 需要动很多「按裸名匹配」的消费者。
* **模型内部的按名推理**（R403 的账）与**非空方向按名**（R403 的账）都还在。
