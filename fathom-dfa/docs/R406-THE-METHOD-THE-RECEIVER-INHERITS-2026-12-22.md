# R406：**继承来的方法不是调用跑的那个**

> 轮次：R406　日期：2026-12-22　上一轮：[R405](./R405-THE-INDEX-DOES-NOT-KNOW-THE-CLASS-2026-12-22.md)
> 主题：成员调用到达的是「接收者的类**拥有**的定义」；
> 而接收者**继承**来的方法住在**父类**里 ⇒ 查接收者自己那个类**查不到**
> ⇒ 调用点落回**按名字**的摘要 ⇒ 另一个类的缺陷被算到这一个类的头上。

## 1. 侦察：一个「不该报」的缺陷报了

自写用例（一个基类、一个同名类、一个派生类）：

```cpp
// r406_base.cpp —— 基类，它的 action **检查了**指针
class R406Base {
public:
  void action(int *p) {
    if (p != 0) {
      r406_print(*p);
    }
  }
};

// r406_other.cpp —— 另一个类，**同名**的 action，**没有**检查
class R406Other {
public:
  void action(int *p) {
    r406_print(*p);
  }
};

// r406_derived.cpp —— 接收者的动态类型是 R406Derived，
// 它**继承** action —— 所以调用到达 R406Base::action（会检查的那个）
class R406Derived : public R406Base { ... };

void r406_inherited(void) {
  R406Base *b = new R406Derived();
  int *data = 0;
  b->action(data);        // R406Base 会检查 ⇒ **不是缺陷**
}
```

R405 的引擎：**报了一条** `PointerUse reached MaybeNull`（落在 `r406_inherited` 上）。
⇒ 假阳性。

## 2. 诊断：查找只问接收者自己那个类

诊断探针（`DumpClassIndex`）：

```
TU r406_derived.cpp classToParent={R406Derived=R406Base}
OLD KEYS [R406Base::action, R406Derived::other, r406_inherited, R406Other::action]
CALL fn=r406_inherited member=action oldClasses=[R406Derived] oldHit=false newHit=false
```

⇒ **继承边是有的**（`R406Derived=R406Base`），索引里也**有** `R406Base::action`
（R405 修好之后索引键就是类限定的），
但查找问的是 `R406Derived::action` ⇒ **没有** ⇒ `oldHit=false`。

`MemberDispatch.definitionsOf` 只问接收者**自己**那个类：

```java
for (String cls : ReceiverAllocation.allocatedClasses(caller, receiver, isClassName)) {
    TacFunction def = byQualifiedName.get(cls + "::" + name);
    if (def != null && !out.contains(def)) out.add(def);
}
```

⇒ 一个**不定义**该方法的类**没有**这一项 ⇒ 调用点拿不到
「被调方会解引用第 0 个形参」这个**按定义**的事实 ⇒ 落回按名字的摘要
⇒ 那张表里是 `R406Other::action`（**没有**检查的那条）⇒ **报了出来**。

### 2.1 这条账是 R404 记下的

R404 把 store 丢掉的函数修好之后，**顺带暴露**了这条旧缺陷：
当时新侧多出来的那条 `r404_inherited` 就是它。
R404 按「修好一个缺陷会露出一个旧缺陷 ⇒ 数出来，不要藏」的纪律**记在账上**，
本轮把它修掉。

## 3. 修法：查找沿类继承上溯

C++ 的虚调用跑到**最派生**的那份定义：
接收者的类**自己**定义了就用它；没定义就是**继承**，
继承来的那份就是调用跑的那份。
⇒ 查找**向上走**，停在**第一个**定义了该方法的类上。

```java
private static TacFunction definitionOf(String cls, String name,
                                        Map<String, TacFunction> byQualifiedName,
                                        ClassHierarchyIndex hierarchy) {
    TacFunction def = byQualifiedName.get(cls + "::" + name);
    if (def != null) return def;
    if (hierarchy == null) return null;
    String parent = hierarchy.parentOf(cls);
    int guard = 0;
    while (parent != null && !parent.isEmpty() && guard++ < 64) {
        def = byQualifiedName.get(parent + "::" + name);
        if (def != null) return def;
        parent = hierarchy.parentOf(parent);
    }
    return null;
}
```

**向上走**（不是向下）⇒ 最派生的那份赢 ⇒ 与虚分派一致。

### 3.1 三个调用点都要给继承表

`MemberDispatch.definitionsOf` 加了一个**可空**的 `ClassHierarchyIndex` 参数：
**没有**继承表时，继承来的方法**照旧找不到** ⇒ 调用点保留它原来的答案
（**不猜**）。

| 调用点 | 继承表从哪来 |
|---|---|
| `NullPtrDereferenceChecker` | `ClassHierarchyIndex.of(store)` |
| `DoubleFreeChecker` | `ClassHierarchyIndex.of(store)` |
| `CrossFunctionConstantPropagation` | `ClassHierarchyIndex.ofPrograms(programs)` |

`ClassHierarchyIndex` 多了一个 `ofPrograms`（给**拿着程序列表**的那个调用者），
而 `of(store)` 现在**复用**它 ⇒ `classToParent` 只有**一个**读取器。

### 3.2 磁盘版 store 也给得出继承表

`DiskBackedGlobalTACStore.allTUs()` 列出 TU 文件（**R404** 改的），
`cacheGet` 在需要时把 TU **反序列化**回来（`InMemoryGlobalTACStore.deserialize`），
而 `TacProgram.classToParent` 是一个普通的可序列化字段
（**不是** `transient`）⇒ 磁盘版 store **也给得出**继承表。
⇒ 两个 store 在这一条上**一样**。（写这份文档时一度以为磁盘版没有解析好的树，
读代码才发现 `cacheGet` 会现读 —— **改正**。）

## 4. 矩阵：第九十二版，两格

新增 `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R406MatrixCases.java`：

| 格 | 形状 | 角色 |
|---|---|---|
| `c476-r406-inherited` | 接收者的类**继承**该方法 | 本轮的能力 |
| `c476-r406-override` | 接收者的类**自己定义**该方法 | **护栏**（本来就对，不能动） |

护栏格钉的是**向上走的边界**：接收者的类自己定义了方法时，
查找必须**停在它那里**，不能继续走到基类那份（基类是**会检查**的，
停错地方就会**漏报**）。

`MatrixRegressionTest`：格数 389 → **391**，新增断言
`theNinetySecondEditionCellsAreGreen`（两格各 expect 1）。

## 5. 测量

### 5.1 矩阵 A/B

```
cells: 798   SAME 797   CHANGED 1
  CHANGED c476-r406-inherited-quiet    old=1 new=0
--- the round's own cells ---
  c476-r406-inherited-quiet    old=1 new=0
  c476-r406-inherited-report   old=1 new=1
  c476-r406-override-quiet     old=0 new=0
  c476-r406-override-report    old=1 new=1
```

**只有本轮的一个半格移动**，其余 797 格逐格相同。
这一格移动的方向是 **1 → 0**：**少掉的是一条误报**。
报告半边**没有动**（1 → 1）⇒ 缺陷还在 ⇒ **不是把缺陷藏起来了**。
护栏格**逐格不变** ⇒ 向上走没有停错地方。

### 5.2 探针对照

```
R405 的引擎：FINDINGS: 1   r406_inherited  PointerUse reached MaybeNull
```

⇒ 继承表一给上，这条误报就没有了。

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

**为什么语料不动**：Juliet 的类家族里，接收者的类**自己定义**了那个方法（流 81/82 的 `Flawed`/`Safe` **覆盖**了基类的纯虚方法；流 83/84 是构造/析构形状，**没有**成员调用）⇒ 查找问的就是它**自己**那个类 ⇒ **用不上**向上走。
⇒ 本轮的效果由**自写用例**承担（§5.1/§5.2），语料只作「没有回退」的额外证据。

### 5.4 模块套件（两侧，`fathom-dfa`）

```
旧侧（HEAD 引擎）：2843 found   3 skipped   2835 ok   2 红
新侧（本轮引擎）  ：2843 found   3 skipped   2837 ok   0 红
```

旧侧的两条红**都在本轮新格**上（`c476-r406-inherited-quiet` 钉住 0、旧引擎给 1）
⇒ **旧侧在这条上失败 = 新能力确实由本轮引擎产生**。
**套件其余 2843 条一条没动** ⇒ 查找向上走没有波及别的检查器。

本轮**没有**改 `fathom-tac`（IR 没动）⇒ `fathom-tac` 的套件不跑。

## 6. 留账

* **「一个定义属于哪个类」有第二个读取器**（R405 的账）：
  `ChaCallTargetResolver.indexMembers` 自己读 `enclosingClass()`，
  读不到时从限定名恢复。两边读的不是同一个问题，但它们确实在读同一件事。
* **函数 id 的符号仍是叶子名**（R404 的账）。
* **模型内部的按名推理**（R403 的账）与**非空方向按名**（R403 的账）都还在。
