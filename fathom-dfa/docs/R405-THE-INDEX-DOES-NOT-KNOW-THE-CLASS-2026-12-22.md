# R405：**索引不认识类**

> 轮次：R405　日期：2026-12-22　上一轮：[R404](./R404-THE-FUNCTION-THE-STORE-DROPPED-2026-12-22.md)
> 主题：类限定索引的键用错了词汇 ⇒ 「`Class::method` 是谁」这个问题**永远问不出答案**，
> 调用点只能落回**按名字**的摘要 ⇒ 另一个类的缺陷被算到这一个类的头上。

## 1. 侦察：一个「不该报」的缺陷报了

自写用例（两个类，一个调用方）：

```cpp
// r405_a.cpp —— 它的 action **检查了**指针
class R405A {
public:
  void action(int *p) {
    if (p != 0) {
      r405_print(*p);
    }
  }
};

// r405_b.cpp —— 另一个类，**同名**的 action，**没有**检查
class R405B {
public:
  void action(int *p) {
    r405_print(*p);
  }
};

// r405_caller_good.cpp —— 接收者的动态类型是 R405A
void r405_goodPath(void) {
  R405A *x = new R405A();
  int *d = 0;
  x->action(d);        // R405A 会检查 ⇒ **不是缺陷**
}
```

旧引擎：**报了一条** `PointerUse reached MaybeNull`（落在 `r405_goodPath` 上）。

⇒ 一个**检查了**指针的类被判有缺陷。**假阳性。**

## 2. 诊断：索引的键用错了词汇

「被调方的摘要按**名字**建键」这件事本身是知道的（两个同名方法共用一张表，
表里留的是**后注册**的那条 ⇒ 这里是**没有检查**的 `R405B::action`）。
R398 起还有一条**按定义**建的表（`nullUnsafeByDefinition`），
它能分清两个定义 —— 但**调用点要先能选到那个定义**。

选定义靠「接收者的类」：调用点问「`R405A::action` 是谁？」，
索引里得有这个键。诊断探针（`DumpClassIndex`）打印两侧的索引：

```
旧侧：
FN name=action qn=action cls=R405A classKey=R405A::action
FN name=action qn=action cls=R405B classKey=R405B::action
OLD KEYS  [action, r405_badPath]
OLD OWNERS []
CALL fn=r405_badPath member=action oldClasses=[R405B] oldHit=false newHit=true

新侧：
OLD KEYS  [R405A::action, R405B::action, r405_badPath]
OLD OWNERS [R405A, R405B]
CALL fn=r405_badPath member=action oldClasses=[R405B] oldHit=true newHit=true
```

⇒ **旧侧的索引里只有叶子名 `action`** ⇒ 查 `R405A::action` **查不到**（`oldHit=false`）
⇒ 调用点拿不到「被调方会解引用第 0 个形参」这个**按定义**的事实
⇒ 落回按名字的摘要 ⇒ 那张表里是 `R405B::action`（没检查的那条）
⇒ **`R405A` 的调用被判成了缺陷。**

⇒ 顺带一句：**`OLD OWNERS []`** —— 这个程序**一个类都不认识**。
类名是从索引里读出来的（`MemberDispatch.ownerNames`），
索引里没有 `::`，类名就一个也没有。

### 2.1 机制

`MemberDispatch.indexByQualifiedName` 的键是 `fn.qualifiedName()`，
而 `definitionsOf` 查的是 `cls + "::" + name`。⇒ **两套词汇对不上。**

C++ 的方法定义有**两种形状**，类各带在**不同的地方**：

| 形状 | `qualifiedName()` | `enclosingClass()` | 旧索引的键 |
|---|---|---|---|
| **类内定义** `class A { void m(); }` | `m`（只有叶子名） | `A` | `m` ✗ |
| **类外定义** `void A::m() {}` | `A::m` | `null` | `A::m` ✓ |

⇒ 类内定义这一路，**类限定查找永远不命中**。

### 2.2 为什么语料没踩到

Juliet 的类家族用的是**类外定义**：

```cpp
void CWE680_..._81_bad::action(int data) const { ... }
```

⇒ 旧索引的键**恰好**就是 `Class::action` ⇒ 这一路本来就是通的。
⇒ **语料的类方法一直是查得到的**；坏的是**类内定义**那一路，
而语料里只有 10 个文件有类内定义，且全是**构造函数**。

⇒ 本轮的语料数字预计**几乎不动**，效果由**自写用例**承担；
语料只作「没有回退」的额外证据。

## 3. 修法

### 3.1 一个读取器：类限定身份

两个形状必须用**同一个拼法**，否则查找只会碰到其中一种。
这个拼法放进 IR，因为它是一个**关于定义的事实**：

```java
// R405: the name that says WHICH CLASS a definition belongs to.
public String classQualifiedName() {
    String cls = enclosingClass();
    if (cls != null && !cls.isEmpty()) {
        return cls + "::" + name();
    }
    String qn = qualifiedName();
    return (qn == null || qn.isEmpty()) ? name() : qn;
}
```

**类内定义**走 `enclosingClass`（`A::m`），**类外定义**走 `qualifiedName`（本来就是 `A::m`）。

### 3.2 两个地方都用它

* `MemberDispatch.indexByQualifiedName`：键从 `qualifiedName()` 改成 `classQualifiedName()`。
* `TacProgram.addFunction`：它**早就在**建 `Class::method` 这个键（R609），
  现在改成调同一个读取器 ⇒ **一个形状一个读取器**，
  程序自己的函数表和分派索引从此说同一种话。

`TacProgram` 的键**行为不变**（没有类时仍然用叶子名），
所以 `program.function("name")` 的语义没有动。

## 4. 矩阵：第九十一版，两格

新增 `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R405MatrixCases.java`：

| 格 | 形状 | 角色 |
|---|---|---|
| `c476-r405-class-owned` | 两个类、同名方法，一个检查一个不检查 | 本轮的能力 |
| `c476-r405-single-class` | 只有一个类 | **护栏**（本来就对，不能动） |

安静半边都是报告半边的**同形状孪生**：同样的两个类、同样的方法名，
**接收者持有另一个类**。

`MatrixRegressionTest`：格数 387 → **389**，新增断言
`theNinetyFirstEditionCellsAreGreen`（两格各 expect 1）。

## 5. 测量

### 5.1 矩阵 A/B

```
cells: 794   SAME 793   CHANGED 1
  CHANGED c476-r405-class-owned-quiet    old=1 new=0
--- the round's own cells ---
  c476-r405-class-owned-quiet    old=1 new=0
  c476-r405-class-owned-report   old=1 new=1
  c476-r405-single-class-quiet   old=0 new=0
  c476-r405-single-class-report  old=1 new=1
```

**只有本轮的一个半格移动**，其余 793 格逐格相同。

这一格移动的方向是 **1 → 0**：**少掉的是一条误报**。
报告半边（接收者持有**没有**检查的那个类）**没有动**（1 → 1）
⇒ 缺陷还在 ⇒ **不是把缺陷藏起来了**。
护栏格**逐格不变** ⇒ 修法没有动「本来就对」的那条路。

### 5.2 探针对照（索引的键 / 类名 / 查找命中）

```
旧侧：OLD KEYS [action, r405_badPath]      OLD OWNERS []              oldHit=false
新侧：OLD KEYS [R405A::action, R405B::action, r405_badPath]
                                         OLD OWNERS [R405A, R405B]   oldHit=true
```

⇒ 两个类**都**进了索引，程序**认识了类**，查找**命中**。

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

**为什么语料不动**：Juliet 的类家族把方法定义在**类外**（`void CWE..._81_bad::action(int data) const`）⇒ 旧索引的键**恰好**就是 `Class::action`⇒ 这一路本来就是通的；坏的是**类内定义**那一路，而语料里只有 10 个文件有类内定义，且全是**构造函数**。
⇒ 本轮的效果由**自写用例**承担（§5.1/§5.2/§5.4.1），语料只作「没有回退」的额外证据。

### 5.4 模块套件（两侧，`fathom-dfa`）

```
旧侧（HEAD 引擎）：2838 found   3 skipped   2829 ok   3 红
新侧（本轮引擎）  ：2838 found   3 skipped   2832 ok   0 红
```

旧侧的三条红**全是本轮新能力**（矩阵格 `c476-r405-class-owned-quiet` 的两条
＋ 单测 `theIndexKnowsTheClassOfAMethodDefinedInsideItsClassBody` 一条）
⇒ **旧侧在这三条上失败 = 新能力确实由本轮引擎产生**。
**套件其余 2838 条一条没动** ⇒ 索引换键没有波及别的检查器。

### 5.4.1 单测（`R262MemberDispatchTest`）

新增一条**只用 HEAD 已有 API** 的用例（`indexByQualifiedName` / `ownerNames`），
直接钉住「索引的键」这件事本身：

```
旧侧：8 found   7 ok   1 红
  ⇒ R405: the index keys a method defined inside its class body by the class
    that owns it; the keys are [action] ==> expected: <true> but was: <false>
新侧：8 found   8 ok   0 红
```

⇒ 旧侧的索引键**就是** `[action]` —— 叶子名，不是 `InClass::action`。
（同一条用例里还钉了另一种形状：类外定义的键**没有**变。）

### 5.4.2 模块套件（`fathom-tac`，IR 改了）

```
旧侧：362 found   0 skipped   362 ok   0 红
新侧：362 found   0 skipped   362 ok   0 红
```

两侧输出**逐字节相同**（7624 bytes）⇒ IR 的改动没有动任何既有行为。

### 5.5 闸门链

```
suite: tests=1344 failures=0 errors=0 skipped=0
  cases                    1310
  as-expected              1277
  known-gaps               26
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

## 6. 留账

* **继承来的方法还是分派不到**（R404 的账，本轮**没修**）：
  `definitionsOf` 只查接收者**自己**那个类的 `Class::method`，
  接收者**继承**来的方法住在**父类**里 ⇒ 查不到 ⇒ 落回按名字的摘要。
  修法是沿 `ClassHierarchyIndex.parentOf` **上溯**。
  R404 把这条旧缺陷**暴露**了出来（它本来藏在「函数被丢掉」后面），
  本轮把它留在账上。
* **函数 id 的符号仍是叶子名**（R404 的账）：同一个 TU 里两个同名方法仍然撞成一条。
* **`TacProgram` 的键在「没有类」时仍是叶子名**：一个命名空间里的函数
  `ns::func` 在程序表里的键是 `func`。分派索引用的是 `ns::func`。
  两者的差别是有意的（程序表按**叶子名**找，分派按**限定名**找），但它是一个
  仍可能咬人的地方。
* **「一个定义属于哪个类」有第二个读取器**：`ChaCallTargetResolver.indexMembers`
  先读 `fn.enclosingClass()`，读不到时从**限定名**的前缀恢复，并用**类继承表**
  区分「前缀是类」和「前缀是命名空间」。它两个形状都认 ⇒ **调用图那一侧一直是对的**，
  错的是分析侧那个索引。
  ⇒ 两边读的不是同一个问题（那一个要类名，这一个要类限定身份），
  所以本轮**没有**动它；但「同一件事有两个读者、其中一个错了」这件事本身
  是这一轮真正的成因。
* **模型内部的按名推理**（R403 的账）与**非空方向按名**（R403 的账）都还在。
