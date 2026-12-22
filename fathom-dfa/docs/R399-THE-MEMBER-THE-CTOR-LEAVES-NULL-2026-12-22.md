# R399：构造函数可能留 NULL 的那个成员，析构函数解引用了它

**日期**：2026-12-22
**上一轮**：R398（`67f7bb2`）——「成员调用到达哪一个覆盖体」
**靶子**：CWE-690 **流 83/84** 的 **40 个静默桶**（类家族：构造 → 成员 → 析构）

---

## 一、这一轮解决什么

R397 把「可能返回 NULL 的调用」叫醒了，R398 把由此暴露的误报清掉。剩下的
**40 个桶**是 CWE-690 家族里**唯一**还在沉默的一组：**流 83 与流 84**。

它们的形状是 C++ 类：

```cpp
CWE690_..._83_bad::CWE690_..._83_bad(char *dataCopy) {
    data = dataCopy;
    /* POTENTIAL FLAW: Allocate memory without checking if the memory allocation function failed */
    data = (char *)calloc(20, sizeof(char));     // ← 构造：未检查的返回值
}

CWE690_..._83_bad::~CWE690_..._83_bad() {
    /* FLAW: Initialize memory buffer without checking to see if the memory allocation function failed */
    strcpy(data, "Initialize");                  // ← 析构：解引用，无守卫
    printLine(data);
    free(data);
}
```

好侧（`goodB2G`）的**构造函数一字不差**，只有析构函数不同：

```cpp
CWE690_..._83_goodB2G::~CWE690_..._83_goodB2G() {
    if (data != NULL) {                         // ← 守卫
        strcpy(data, "Initialize");
        printLine(data);
        free(data);
    }
}
```

⇒ **缺陷不在任何一侧**：构造不解引用成员，析构不知道成员的值从哪来
（值是**同一个类的另一个方法**写进去的）。

---

## 二、侦察（R339 纪律：先证明口径对，再谈缺口）

### 2.1 现象确认

`NullFindings`（runner 口径的探针）对流 83 的三个文件产出 **0 条发现**（旧侧新侧都沉默）。

### 2.2 IR 形状（`DumpEngineTac`，runner 口径）

**流 83（栈上构造）**：

```
FUNCTION CWE690_..._83_bad  params=[dataCopy_0]
  data_0 = dataCopy_0
  call_0 = calloc_0(20, 1)
  cast_0 = (char*) call_0
  data_1 = cast_0                 ← 成员的最后一次写入
FUNCTION ~CWE690_..._83_bad  params=[]
  call_0 = strcpy_0(data_0, "Initialize")   ← 解引用
  call_1 = printLine_0(data_0)
  call_2 = free_0(data_0)
FUNCTION bad  params=[]
  cast_0 = (int*) 0
  data_1 = cast_0
  badObject_0 = "CWE690_..._83_bad"(data_1)  ← 构造调用（callee 是字符串常量）
```

**流 84（堆上构造）**：

```
FUNCTION bad  params=[]
  cast_0 = (int*) 0
  data_1 = cast_0
  alloc_0 = new CWE690_..._84_bad(data_1)    ← 构造是 Alloc，不是 Call
  badObject_0 = alloc_0
  delete badObject_0
  "~CWE690_..._84_bad"()
```

⇒ **两种降法**：栈上是 `Call`（callee 是类名的字符串常量），堆上是 `Alloc`
（类名在 `typeName` 里，构造实参在 `ctorArgs` 里）。只认一种，另一族就沉默。

### 2.3 成员身份（`ClassMembersTac`）

```
FUNCTION CWE690_..._83_bad
  enclosingClass = CWE690_..._83_bad
  classFieldKeys = {data_0=CWE690_..._83_bad.data, data_1=CWE690_..._83_bad.data}
FUNCTION ~CWE690_..._83_bad
  enclosingClass = CWE690_..._83_bad
  classFieldKeys = {data_0=CWE690_..._83_bad.data}
```

⇒ 构造与析构**共用同一个 class-field key**（`Class.data`）—— 这就是把两端
连起来的东西。构造里的**两次**写入都带这个键（R361 的 `r450TagCtorFieldWrites`），
所以「成员的最后一次写入」是可见的。

### 2.4 守卫的形状（好侧析构）

```
  cast_0 = (int*) 0
  binop_0 = data_0 != cast_0
  if binop_0 goto if_then_1 else goto if_merge_2
BLOCK if_then_1
  call_0 = strcpy_0(data_0, "Initialize")
```

⇒ 守卫是**析构函数自己那个块**的 safe 集（`SafeVarAnalysis.computeSafeByBlock`），
而且它比较的必须是**同一个成员**。

---

## 三、实现

### 3.1 三个共享读取器（`analyze` 包）

| 读取器 | 回答的问题 |
| --- | --- |
| `analyze/ClassConstructions` | **对象在哪里被构造**（`Call` 与 `Alloc` 两种降法；成员调用**不是**构造） |
| `analyze/ClassMemberDerefs` | **这个函数解引用了哪些类成员**（读/写穿透、经过元素的步、被目录说会解引用的实参） |
| `analyze/ClassFieldWrites` | **构造函数往成员里写了什么**（新增 `sources(fn)`：按**值**给，不是按变量名） |

`ClassFieldWrites` 的两种投影**走同一次遍历**：`of(fn)` 给**基名**（泄漏侧要的是
「构造函数的哪个变量」），`sources(fn)` 给**操作数**（空值侧要的是「写进去的值」
是不是空值来源）。常量来源只在后者里出现 —— 泄漏侧问「哪个变量持有这个值」，
常量不持有任何变量。

### 3.2 检查器（`NullPtrDereferenceChecker.postPass`）

```java
for (每个程序里的函数 fn)
    for (ClassConstructions.of(fn, classNames))          // 构造点
        ctor = ctorByClass.get(className); dtor = dtorByClass.get(className);
        for (ctor 写的每个成员 key)
            最后一次写入的值是空值来源吗？                  // NullSourceDetector
        for (dtor 解引用的每个成员 key)
            这个解引用被守卫了吗？                          // 析构自己那个块的 safe 集
            ⇒ 报告，落在**构造点**
```

**类索引**（`ctorByClass` / `dtorByClass`）判据是 `fn.enclosingClass()`：
构造 = `name()` 等于 `enclosingClass()`；析构 = `name()` 等于 `"~" + enclosingClass()`。

**为什么用 `postPass`**：这条规则的两个端点分属**两个方法**，不是「调用方 vs 被调方」，
现成的调用点框架套不上；而且 `postPass` 跑在所有函数都分析完之后，程序级的类索引
那时才完整（与 R381 的双释放规则同一形状）。

**报告落在构造点**：那是对象被建立的地方，也是读者看到「这个对象带着一个可能为
NULL 的成员被建出来」的地方。

---

## 四、测量

### 4.1 矩阵（自写用例，两侧 A/B）

三个新格（第八十五版）：

| 格 | 形状 | 报告半边 | 安静半边 |
| --- | --- | --- | --- |
| `c476-r399-member-ctor-dtor` | 栈上构造，析构直接解引用成员 | 1 | 0 |
| `c476-r399-member-ctor-dtor-heap` | 堆上构造（`new C(arg)`） | 1 | 0 |
| `c476-r399-member-element` | 析构**经过元素**读成员（`data[0] = 5`） | 1 | 0 |

安静半边是**同形状孪生**：同一个构造函数，析构函数多一个 `if (data != 0)`。

```
cells: 768   SAME 765   CHANGED 3
  CHANGED c476-r399-member-ctor-dtor-heap-report        old=0 new=1
  CHANGED c476-r399-member-ctor-dtor-report             old=0 new=1
  CHANGED c476-r399-member-element-report               old=0 new=1
```

⇒ 动的**只有**本轮三个报告半边（0→1），三个安静半边保持 0，其余 **765 个半格逐个相同**。

### 4.2 模块套件（两侧）

| 侧 | tests found | skipped | successful | failed |
| --- | --- | --- | --- | --- |
| 旧（HEAD） | 2805 | 3 | 2795 | **4** |
| 新 | 2805 | 3 | 2799 | **0** |

旧侧的 **4 个红全是本轮的新能力**（1 个矩阵断言 + 3 个报告半边）——
这正是「新用例必须在旧侧红」的证据。

### 4.3 家族普查（15 家族 × 两侧，5505 个桶）

```
family         buckets    TP0 old    TP0 new   FP>0 old   FP>0 new     +TP     +FP
CWE247_ALL         18          0          0          0          0       0       0
CWE256_ALL         96          0          0         44         44       0       0
CWE390_ALL         90          0          0         18         18       0       0
CWE400_ALL        720          0          0        327        327       0       0
CWE427_ALL        480          0          0        230        230       0       0
CWE459_ALL         36          0          0          0          0       0       0
CWE476_NULL       348          0          0         11         11       0       0
CWE506_ALL        158          0          0          0          0       0       0
CWE534_ALL         36          0          0          0          0       0       0
CWE606_ALL        480          0          0        220        220       0       0
CWE675_ALL        192         27         27         72         72       0       0
CWE690_NULL       960         40          0          0          0      40       0
CWE773_ALL        144          6          6         49         49       0       0
CWE775_ALL        144          0          0         50         50       0       0
FLOW17_ALL       1603         10         10        403        403       0       0
--------------------------------------------------------------------------------------------
TOTAL            5505         83         43        1424       1424      40       0
lost a TP: 0   lost an FP: 0
```

**CWE-690（靶子，NULL 注册表，960 桶）**：40 个桶动了，全部是 **TP 0→3 / FN 3→0**：

```
CWE690_NULL: 960 buckets, 40 moved
  ..._char_calloc_83      TP 0->3  FN 3->0
  ..._char_calloc_84      TP 0->3  FN 3->0
  ..._char_malloc_83/84   TP 0->3  FN 3->0
  ..._char_realloc_83/84  TP 0->3  FN 3->0
  ..._fopen_83/84         TP 0->3  FN 3->0
  ..._int64_t_calloc_83/84 / malloc / realloc   TP 0->3  FN 3->0
  ..._int_calloc_83/84 / malloc / realloc        TP 0->3  FN 3->0
  ..._long_calloc_83/84 / malloc / realloc       TP 0->3  FN 3->0
  ..._struct_calloc_83/84 / malloc / realloc     TP 0->3  FN 3->0
  ..._w32_wfopen_83/84     TP 0->3  FN 3->0
  ..._wchar_t_calloc_83/84 / malloc / realloc    TP 0->3  FN 3->0
```

⇒ **40 个桶从「全漏报」变成「全真阳性」，一个误报都没多**（FP 全部保持 0）。
按 runner 的桶级归属，一条落在坏侧函数的发现 ⇒ 桶里**每个文件**都算真阳性，
所以 **40 个桶 × 3 个文件 = 120 行 TP**。

**其余 14 个家族逐位相同**（CWE-476 的 348 个桶、CWE-675、CWE-773、FLOW-17 全都 0 位移）——
新规则没有在任何别的家族上误报。

### 4.4 发现级（11 组真实语料文件）

见 §五。

---

## 五、发现级证据

桶的 TP/FP 是**布尔值**，所以「一条发现落在哪个函数上」必须单独数。探针
`NullFindings`（runner 口径）把 11 组真实语料文件各放进**一个 store**
（与 runner 一致），两侧逐条对比：

```
690-fopen-01-same-function    old=1 new=1   CHANGED=0
690-fopen-41-cross-function   old=1 new=1   CHANGED=0
690-fopen-44-funcptr          old=2 new=2   CHANGED=0
690-fopen-66-element          old=1 new=1   CHANGED=0
690-malloc-41-control         old=1 new=1   CHANGED=0
476-char-01-control           old=1 new=1   CHANGED=0
690-calloc-81-class-family    old=1 new=1   CHANGED=0
690-fopen-81-class-family     old=1 new=1   CHANGED=0
690-calloc-83-class-family    old=0 new=1   CHANGED=1  ← NullPtrDereference @ bad
690-calloc-84-class-family    old=0 new=1   CHANGED=1  ← NullPtrDereference @ bad
690-fopen-83-class-family     old=0 new=1   CHANGED=1  ← NullPtrDereference @ bad
TOTAL findings old=9 new=12
```

⇒ **8 组对照零位移**，新增的 **3 条**全部落在坏侧的 `bad` 函数上（构造点）。

新侧那条发现的全文：

```
bad  kind=NULL_DEREFERENCE  rule=NullPtrDereference
    at=badObject_0 = "CWE690_NULL_Deref_From_Return__char_calloc_83_bad"(data_1)
    msg=null pointer dereference: the constructor of class
        CWE690_NULL_Deref_From_Return__char_calloc_83_bad stores the result of
        calloc into the member 'data' without checking it, and the destructor
        of the class dereferences that member
```

### 4.5 闸门链（mini-case 基线）

```
suite: tests=1318 failures=0 errors=0 skipped=0
  cases                    1284   （原 1278，+6 = 本轮 3 格 × 2 半边）
  as-expected              1251   （原 1245，+6）
  known-gaps                26   （不变）
  known-false-positives      7   （不变）
GATE PASSED: the suite is green and nothing moved
```

---

## 六、这一轮没有做什么

- **没有改 IR**：类成员的身份（class-field key）前端早就给了，两端早就共用同一个键；
  缺的是**分析侧把两端接起来**。
- **没有改归属层**（runner）：桶的判据、文件的分组都没有动。
- **没有动 `DoubleFreeChecker` 的类归属**：R399 用的是 `enclosingClass()`，
  与双释放侧 R344 的「限定名兜底」**不是**同一套判据，两边分开 ⇒ 零位移风险。
- **没有跑全量语料**：按协议只跑会动的家族 + 自写用例。

---

## 七、教训（已写进 AGENTS.md）

1. **成员身份 ≠ 成员名**：构造与析构是两个方法，把它们连起来的是
   **class-field key**（`Class.field`），不是变量名、也不是「同一个类」。
2. **同一个 C++ 语句有两种降法**：栈上构造是 `Call`，堆上构造是 `Alloc`；
   只认一种，另一族整族沉默。
3. **守卫要问「析构自己那个块的 safe 集」，而且守卫的对象必须是**同一个成员**。
4. **成员里放的是最后一次写入的值**：构造里写了两次（先存调用方给的，再存自己的
   分配），成员离开构造时是**后**一个。

---

## 八、复现

```powershell
python -u tmp\r399\build_sides.py
python -u tmp\r399\matrix_ab.py tmp\r399\cp_old,tmp\r399\cp_new
python -u tmp\r399\run_module_suite.py tmp\r399\cp_old fathom-dfa r399-old
python -u tmp\r399\run_module_suite.py tmp\r399\cp_new fathom-dfa r399-new
python -u tmp\r399\run_ab.py tmp\r399\cp_old,tmp\r399\cp_new
python -u tmp\r399\tally.py
python -u tmp\r399\diff_buckets.py CWE690_NULL
python -u tmp\r399\finding_diff.py tmp\r399\cp_old tmp\r399\cp_new NullFindings
python -u tmp\r399\gate_chain.py
```
