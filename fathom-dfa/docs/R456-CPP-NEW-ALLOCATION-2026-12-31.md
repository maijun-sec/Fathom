# R456：**C++ `new` 的数组也是一个分配器** —— 但只有「元素是未初始化存储」的那些

> 轮次：R456　日期：2026-12-31　上一轮：[R455](R455-STACK-ALLOCATOR-2026-12-31.md)
> 目标：CWE-457 的 `new_int_array_partial_init` / `new_double_array_partial_init`
> 两个子家族（**44 个桶**，其中 **36 个 C 变体**整族沉默）。
> ⇒ 实测结果：**34 个漏报补上**（每个家族 17 个），**一个 TP 也没有弄丢**，
> **一个误报也没有带进来**；剩下的 `_12` 是「写落在合流上」（§6.6）。
> 本轮改 **`fathom-tac`（IR）一个文件** + **前端一个文件** + **检查器一个文件**，
> 不改任何规则定义、不改家族表。
> ★ 本轮是**改 IR 的轮次**：旧侧不是 HEAD 本身，而是**新前端 + HEAD 的分析**
> （见 §6.0）。

---

## 1. 观察：**C++ `new` 出来的数组**，整族沉默

### 1.1 症状（语料形状，`CWE457_Use_of_Uninitialized_Variable__new_int_array_partial_init_01.cpp`）

```cpp
void bad() {
    int * data;
    data = new int[10];              // ← 默认初始化：元素的值不确定
    /* POTENTIAL FLAW: Partially initialize data */
    for(i=0; i<(10/2); i++) {
        data[i] = i;                 // ← 只写了一半的元素
    }
    /* POTENTIAL FLAW: Use data without initializing it */
    for(i=0; i<10; i++) {
        printIntLine(data[i]);      // ← 读全部
    }
    delete [] data;
}
```

好侧（`goodG2B`）把写循环的界从 `10/2` 改成 `10` —— **只差一个数**。

### 1.2 语料的 TAC（实测，`tmp/r456/probe_r456.py TacDump`）

```
alloc_0 = new int[10]()             ← C++ 的 new 落成 Alloc 指令
data_0 = alloc_0
gep_0 = gep data_0, i_0
*(gep_0) = i_0                      ← 写元素 0..4
gep_1 = gep data_0, i_2
load_0 = *(gep_1)                   ← 读元素 0..9
call_0 = printIntLine_0(load_0)
```

★ `new int[10]()` 里的 `()` **是 `ctorArgs` 的渲染**，不是源码的括号 ——
源码是 `new int[10]`（默认初始化）。

### 1.3 ★ 为什么整族沉默：`new` 不是「存储对象」

R453 的区间判据挂在**对象机制**上，而对象机制只认两种「有自己存储的对象」
（`isStorageObject`）：

1. **栈数组槽位** —— 定义是一条 `Alloca`；
2. **堆块** —— 定义是一条 `Call`，且被调用者在 `heap.uninit-alloc` 家族里。

★ **`new` 两者都不是**：它的定义是一条 **`Alloc`** 指令 ⇒
`isStorageObject` 返回 **false** ⇒ **这个块根本进不了对象机制** ⇒
读它的元素时走的还是老的**布尔**判据（「这个对象被写过吗」）⇒
写了一半就被当成「写过了」。

⇒ 栈上的块要判区间，第一步是**让栈分配器成为一个「有自己存储的对象」**（R455）；
C++ 的 `new` 要判区间，第一步是**让 `new` 的数组块成为「有自己存储的对象」**。

### 1.4 ★ 而且**地址**上也有误归因（与 R455 同款）

老引擎在**没有写**的变体（`*_array_new_no_init`）上确实会报一条，
但它报的是 **`load from uninitialized local: gep_0`** —— 说「**地址**没初始化」。
★ 这是**误归因**：`gep_0 = data_0 + i`，而 `data_0` 是 `new` 的返回值，
**地址是有定义的**；有问题的是**指针背后的内容**。

（实测：`tmp/r456/cases/newnoinit.cpp` ⇒ 1 条，措辞是 `load from uninitialized local: gep_0`。）

### 1.5 ★★ 而且**误归因**在「有写」的变体里被**另一个毛病掩盖**了

这是本轮诊断里最值得记下来的一条。

`newpartial`（写一半、读全部）实测是 **0 条**，而不是「1 条误归因 + 0 条正确」。
原因不是分析判对了，而是：**写 `*(gep_0) = i_0` 让 base name `"gep"` 进了
`baseCases`**（R614 的证据表按**基名**记），而读用的也是 `gep_1` ⇒
**同一个基名** ⇒ `hasNoPriorInit` 答「有定义」⇒ Pattern 1 闭嘴。

⇒ 所以「`new` 的块整族沉默」这件事，实际上是**两个缺口叠在一起**：

| 缺口 | 后果 |
| --- | --- |
| `new` 的块不是存储对象 | 写了一半 ⇒ 布尔判据说「写过了」⇒ **不报**（漏报） |
| 写和读共享基名 `"gep"` | Pattern 1 的误归因被**掩盖**⇒ 看起来「干净」 |

★ 这条也解释了为什么 `new` 的 `no_init` 家族（一个元素都没写）**有 TP**：
那里没有写 ⇒ `"gep"` 不在证据表 ⇒ Pattern 1 开火 ⇒ 报在坏函数上 ⇒
统计上算 TP —— ★ **但那是误归因的发现碰巧落在坏函数上**。

### 1.6 规模

CWE-457 家族里，`new` 相关的两个「部分初始化」子家族
（逐桶数字见 §3.7，原始数据 `tmp/r456/bucket_detail456.py`）：

| 子家族 | 桶数 | 本轮之前 | 本轮之后 |
| --- | ---: | --- | --- |
| `new_int_array_partial_init` | 22 | **18 个漏报**（C 变体 `_01`–`_18`） | **17 个漏报补上**（C 变体 `_01`–`_11`、`_13`–`_18`），只剩 `_12` |
| `new_double_array_partial_init` | 22 | **18 个漏报**（C 变体 `_01`–`_18`） | **17 个漏报补上**（C 变体 `_01`–`_11`、`_13`–`_18`），只剩 `_12` |

★ 本轮的靶子是 **36 个漏报的 C 变体**，补上 **34 个**（每个家族 17 个）。

★ **C++ 变体（`_43` / `_62` / `_63` / `_64`）本来就不是漏报**：
它们的写是**经由引用形参**在被调方做的 ⇒ 「写覆盖了什么」是 UNKNOWN ⇒
保守 ⇒ **不报** —— 但它们的**判定没有变**（`_43` 仍是 TP 1 / FP 1，
`_62` / `_63` / `_64` 仍是 TP 2 / FP 2），所以本轮**一个 TP 也没有弄丢**。

★ 剩下的那个漏报是 **`_12`** —— 它的写在一个 `if` 的**两个分支**里
（flow variant 12：`if(globalReturnsTrueOrFalse())`）⇒ 写落在**合流**上 ⇒
元素区间算不出来 ⇒ UNKNOWN ⇒ 保守 ⇒ **不报**。
★ **`_12` 在 CWE-457 的每一个子家族里都是漏报**（实测：
`char_pointer`、`int`、`struct`、四个 `*_array_malloc_*` …）
⇒ 它不是某个家族的怪癖，是**「合流上的写」这一整类**的缺口（§6.6）。

---

## 2. 机制

### 2.1 两件事实（与 R455 同款，但答案不一样）

| 事实 | 问题 | `new int[10]` 的答案 |
| --- | --- | --- |
| **地址有定义** | 「这个指针的值是已定义的吗」 | **是**（`new` 交回一个指针） |
| **背后的存储未初始化** | 「这个块被写进过吗」 | **看情况**（§2.2） |

### 2.2 ★★ 不同的 `new` 不是同一件事 —— 而**前端手里有那个事实**

C++ 有两种拼法：

| 写法 | 元素的状态 | 是否有未初始化读 |
| --- | --- | --- |
| `new int[10]` | **默认初始化** —— 标量元素的值不确定 | **有** |
| `new int[10]()` | **值初始化** —— 标量元素是零 | **没有** |

★ **CDT 的 DOM 分得清**（实测，`tmp/r456/probe/NewInitProbe.java`）：

```
NEW int  initializer=null              raw='new int[10]'
NEW int  initializer=expression-list(0) raw='new int[10]()'
```

★ 前端**本来就在用** `ne.getNewInitializer()` 收集构造器实参
（`ExpressionTranslator`）—— 它把「没有初始化器」和「空初始化器」**一起丢了**
⇒ 两种拼法到分析层长得一模一样 ⇒ 分析层**分不出**「一块零」和「一块垃圾」。

⇒ 按 AGENTS.md 的纪律（「前端丢掉的事实是 IR 缺口，不是继续沉默的借口」）：
**修法在 IR**。

### 2.3 IR 的改动：`Alloc` 多带一个**三值**事实

```java
record Alloc(TacOperand target, String typeName, List<TacOperand> ctorArgs,
             TacOperand placement, Boolean valueInitialised) implements TacInstruction {
    /** 向后兼容：旧的构造器留着，HEAD 的分析照样编译。 */
    public Alloc(TacOperand target, String typeName, List<TacOperand> ctorArgs) {
        this(target, typeName, ctorArgs, null, null);
    }
    ...
}
```

★ **三值**，不是布尔：

| 值 | 含义 |
| --- | --- |
| `TRUE` | 元素被给了值（`()`, 或带初始化器）⇒ 元素有定义 |
| `FALSE` | 明确是默认初始化 ⇒ 标量元素的值不确定 |
| `null` | **不知道** —— 前端读不出来（clang 侧的 sidecar 不带这个事实） |

★ 「不知道」必须是**它自己的值**：把「不知道」当成「没有初始化」会**制造误报**
（值初始化的数组会被报出来）。clang 侧用**旧的构造器** ⇒ 天然是 `null` ⇒ 保守。

### 2.4 分析侧的判据：**三问，答「是」才算**

```java
private static boolean isUninitialisedNewStorage(TacInstruction.Alloc alloc,
                                                 TacOperand.TacVar v) {
    Boolean initialised = alloc.valueInitialised();
    if (initialised == null || initialised) return false;   // 不知道 / 有值
    if (!isArrayAllocation(alloc)) return false;           // 必须是数组
    return isScalarElementType(elementTypeOf(v));           // 元素必须是标量
}
```

| 问 | 问的是什么 | 为什么 |
| --- | --- | --- |
| ① 前端读到了吗？ | `valueInitialised() != null` | 「不知道」⇒ 保守沉默 |
| ② 是数组吗？ | `typeName` 含 `[` | 单个 `new T` 是一个对象，不是元素块 |
| ③ 元素是标量吗？ | `Pointer(Array(elem, N))` 的 elem | 类的默认构造函数决定成员的值，**读不出来** ⇒ 保守沉默 |

★ `TacType.UNKNOWN` 是 `Primitive(INT, 0)` ⇒ **大小为 0** ⇒ 靠
`sizeBytes() > 0` 把它排除掉（前端映不出来的类型**不是标量**，是**不知道**）。

### 2.5 ★ 而且：**地址**那一问要**单独**闭嘴

R455 的教训是「两件事实必须一起来」。本轮多了一处：

> **「地址有定义」和「块是未初始化存储」是两个独立的问题。**

* 地址那一问：**只要根是一个 `new` 分配，地址就有定义** ⇒ Pattern 1
  （load from an uninitialised address）闭嘴。
* 存储那一问：**只有三问都答「是」的 `new` 才是未初始化存储** ⇒ 对象机制接管。

★ 为什么不能把地址那一问也绑到三问上？因为**类元素**的 `new`
（`new Widget[10]`）**不由对象机制接管** —— 它的读走**字段级**的判据
（R454 的 `field access on uninitialized local`）。如果地址那一问跟着三问，
类元素的 `no_init` 形状就会**丢掉**它现在有的那条发现（§1.5 的实测）。

### 2.6 ★★ 而且：`Alloc` 的 target **得是个定义**

诊断到一半发现的一条：**`insTarget`（检查器内部）不认 `Alloc`** ⇒
`defByVersion` 里没有 `alloc_0` ⇒ 定义链在分配处**就断了** ⇒
后面两个问题（存储？地址？）**都看不见这个分配**。

⇒ R456 给 `insTarget` 加了 `Alloc` 一行：分配**定义**了它的 target
（程序在分配之后拿到的那个指针）。

★ 这是本轮第一版**完全没生效**的原因：改完之后两侧的探针输出**逐字相同**。

---

## 3. 用例与切口

### 3.1 用例（`R456MatrixCases.java`，10 条 = 2 格 × 2 + 6 守卫）

| 格 | 形状 | 报 | 静 |
| --- | --- | ---: | ---: |
| `c457-r456-new-partial-init` | `new int[10]`，写一半读全部 | 1 | 0 |
| `c457-r456-new-no-init` | `new int[10]`，一个都没写 | 1 | 0 |

★ 两个 report 半都**断言消息**是 `call passes uninitialized local` ——
★ **只数条数不够**：老引擎在 `no-init` 形状上也是 1 条，但那条说的是
「**地址**没初始化」。数条数钉不住「归因换对了」这件事。

守卫（6 条）：

| 守卫 | 形状 | 期望 |
| --- | --- | ---: |
| `new-value-init` | `new int[10]()` —— 值初始化 | 0 |
| `new-class-element` | `new Widget[10]`，写一半读全部 | **1** |
| `new-unknown-write-index` | 写的元素认不出 | 0 |
| `new-unknown-read-index` | 读的元素认不出 | 0 |
| `new-full-write` | 写满了 | 0 |
| `new-constant-index` | 下标是常量 | 0 |

★ `new-class-element` 期望的是 **1 条**而不是 0：类元素**不由对象机制接管**，
但它的**字段级**读（R454）确实是一条发现（写 0..4、读 0..9 ⇒ 没覆盖）。
★ 这一条钉的是**条数**：如果类元素被误当成标量块，形状会报 **2 条**
（字段那条 + 存储那条）。

### 3.2 探针（旧侧必须红）

`tmp/r456/probe_cases456.py`：

```
旧侧（新前端 + HEAD 分析）：恰好 3 红
  FAIL cell c457-r456-new-partial-init-report: expected 1, got 0 []
  FAIL cell c457-r456-new-no-init-report: expected 1, got 1 [.. load from uninitialized local: gep_0]
  FAIL guard c457-r456-new-value-init: expected 0, got 1 [.. load from uninitialized local: gep_0]
新侧：全绿
```

★ 三条红分别钉三件事：**新能力**（partial-init）、**归因换对**（no-init 的消息）、
**误报消掉**（值初始化的数组）。

### 3.3 ★ 守卫不是空守卫：把三条规则拆掉再看

`tmp/r456/build_cuts456.py` 造三份**切口**（各自独立编译，classpath 最前）：

| 切口 | 拆掉的东西 | 本轮用例的反应 |
| --- | --- | --- |
| `ir` | 前端**不记录**「元素被给了值」这个事实 | partial-init-report 红（**0 条**）、no-init-report 红（**0 条**） |
| `storage` | `new` 的块**不是存储对象** | partial-init-report 红（**0 条**）、no-init-report 红（**0 条**） |
| `address` | 地址**不是「有定义」** | no-init-report 红（**2 条 = 重复**）、value-init 红（**1 条**） |

★ 三条切口都**只**让本轮的用例红，R453 / R454 / R455 的格与守卫**全绿**
⇒ 证明是关于本轮的规则，而不是关于一个坏掉的引擎。

★ `address` 那一刀特别值得看：它把 `no-init` 形状变成 **2 条**
（Pattern 1 的「地址」那条 + 对象机制的「内容」那条）⇒ **重复**
⇒ 这正是 R455 在 `alloca` 上遇到过的同款现象。

### 3.4 模块套件 A/B（`fathom-dfa`，同一套测试类）

| 侧 | 找到 | 跳过 | 成功 | 失败 |
| --- | ---: | ---: | ---: | ---: |
| 旧（新前端 + HEAD 分析） | 3410 | 3 | 3400 | **4** |
| 新（工作树） | 3410 | 3 | 3404 | **0** |

★ 旧侧的失败**全是本轮的靶子**：
`c457-r456-new-partial-init-report`、`c457-r456-new-no-init-report`、
`c457-r456-new-value-init`（套件）+ 同两条的矩阵断言
（`theHundredAndFortySecondEditionCellsAreGreen`）。

### 3.4b ★ 全仓回归（隔离 worktree，`mvn -pl fathom-main -am test`）

| 模块 | 结果 |
| --- | --- |
| `fathom-rules` / `fathom-parser` / `fathom-tac` / `fathom-clang` / `fathom-reporter` | SUCCESS |
| **`fathom-dfa`** | SUCCESS（22:04 min） |
| `fathom-style` | SUCCESS（01:42 min） |
| **`fathom-main`** | **105 found / 105 successful / 0 failed** |

★ 第一次跑时 `fathom-main` 的端到端测试 **2 红** —— 那是**环境**，不是本轮：
同一个构建换个工作目录就全绿（根因与修法见 §6.7）。

### 3.5 能力矩阵 A/B

```
cells: 1104   SAME 1103   CHANGED 1
  CHANGED c457-r456-new-partial-init-report   old=0 new=1
```

### 3.6 闸门

```
suite: tests=1744 failures=0 errors=0 skipped=0
  cases                    1710
  as-expected              1681
  known-gaps               22
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

★ `known-gaps` 与 `known-false-positives` **不变** ⇒ 本轮既没有关掉一个欠账，
也没有新造一个。

### 3.7 普查（14 个家族，两侧同一套 runner 与同一套非引擎类）

| 家族 | 旧 TP | 新 TP | 旧 FP | 新 FP | ΔTP | ΔFP |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `CWE457_UNINIT` | 963 | 997 | 229 | 229 | +34 | +0 |
| `CWE247_ALL` | 18 | 18 | 0 | 0 | +0 | +0 |
| `CWE256_ALL` | 164 | 164 | 112 | 112 | +0 | +0 |
| `CWE390_ALL` | 90 | 90 | 18 | 18 | +0 | +0 |
| `CWE400_ALL` | 1230 | 1230 | 834 | 834 | +0 | +0 |
| `CWE427_ALL` | 780 | 780 | 530 | 530 | +0 | +0 |
| `CWE459_ALL` | 36 | 36 | 0 | 0 | +0 | +0 |
| `CWE506_ALL` | 158 | 158 | 0 | 0 | +0 | +0 |
| `CWE534_ALL` | 36 | 36 | 0 | 0 | +0 | +0 |
| `CWE606_ALL` | 820 | 820 | 560 | 560 | +0 | +0 |
| `CWE675_ALL` | 290 | 290 | 174 | 174 | +0 | +0 |
| `CWE773_ALL` | 226 | 226 | 103 | 103 | +0 | +0 |
| `CWE775_ALL` | 234 | 234 | 116 | 116 | +0 | +0 |
| `FLOW17_ALL` | 1593 | 1593 | 403 | 403 | +0 | +0 |
| **合计** | **6638** | **6672** | **3079** | **3079** | **+34** | **+0** |

★ 口径检查：旧侧与 **R455 的新侧**（那才是 HEAD 的引擎）**逐字节相同**（14/14 IDENTICAL，见普查脚本的输出）⇒ 两边比的是同一个口径。
★ 动的家族只有 `CWE457_UNINIT`（其余 13 个家族逐位相同）。

CWE-457 家族里逐桶移动的情况（**34** 个桶的判定变了）：

| 子家族 | 动的桶 | TP gained | TP 归零 | 旧 TP → 新 TP | 旧 FP → 新 FP |
| --- | ---: | ---: | ---: | --- | --- |
| `new_double_array_partial_init` | 17 | 17 | 0 | 0 → 17 | 0 → 0 |
| `new_int_array_partial_init` | 17 | 17 | 0 | 0 → 17 | 0 → 0 |

★ **TP gained 34 个桶**（每个 TP 0 → 1、FP 0 → 0）⇒ **没有新增任何误报**。
★ **一个 TP 也没有丢**（TP lost 0 个桶），**一个 FP 也没有丢**（FP lost 0 个桶）⇒ 本轮**只增不减**。
★ **FP gained 0 个桶** ⇒ 本轮**没有把任何新误报带进来**。

★ **C++ 的 `_43` / `_62` / `_63` / `_64` 变体的判定没有动**（`_43` 仍是 TP 1 / FP 1，`_62`/`_63`/`_64` 仍是 TP 2 / FP 2）。
它们的写是**经由引用形参**在被调方做的（`badSource(int * &data)`）⇒ 调用方看不到被调方写了哪些元素 ⇒ 「写覆盖了什么」是 UNKNOWN ⇒ 保守 ⇒ **不报**（§6.1）。
★ 而 `no_init` 家族（老引擎在这里报的是**误归因**的「地址没初始化」）的判定**也没动** ⇒ 因为本轮把那条发现**搬到了正确的落点**（内容没初始化），桶级判定 TP 1 → TP 1。

### 3.8 ★ 引擎层差异（单独量）

引擎层差异（537 个 CWE-457 文件：两个 partial_init 桶全量 + 其余每 5 取 1）

files compared: 537
files whose finding set moved: 46

findings GAINED: 40   —— 全部落在坏命名函数（bad），规则全是 UninitRead
findings LOST:   18   —— 全部是旧侧的消息 "load from uninitialized local: gep_0"

换句话说：净增 22 条引擎层发现，新增的一条不少落在坏侧。
旧侧那 18 条不是消失，而是换了落点/换了消息：
  - 12 条落在 bad 上      -> 新侧同一函数改成 "call passes uninitialized local to printIntLine"（消息正确了）
  -  6 条落在 goodG2B 上  -> 新侧不再报（goodG2BSource 把每个元素都写了，这是被清掉的误报）

moved buckets:
  new_double_array_partial_init   19 files
  new_int_array_partial_init      19 files
  new_double_array_no_init         4 files
  new_int_array_no_init            4 files

（Juliet 桶级归属：一条坏侧发现 = 该桶 4 个文件的 TP 行；goodG2B 上的一条 = 整个桶的误报。）

### 3.9 性能

性能：交错测法（旧/新在同一相位交替，8 轮，家族 CWE457_UNINIT）

  old side: min 0.277 min  median 0.304 min  max 0.484 min
  new side: min 0.274 min  median 0.325 min  max 0.403 min

  min-to-min:      -0.8%
  median-to-median: +6.9%

★ **本相位的底噪（旧侧对自己）**：

  min-to-min spread:            75.0%
  median-to-min spread:          9.9%
  mean |consecutive old runs|:   20.7%   （新侧 14.8%）

★ 结论：**测不出差别**。

  - `min-to-min` 的 −0.8% 落在底噪里（底噪的 min-to-min spread 是 **75%**）；
  - `median-to-median` 的 +6.9% 也落在底噪里（底噪的 median-to-min spread
    是 **9.9%**）。

★ 原因是**这个 driver 太小**（每轮 0.3 分钟）⇒ 机器负载的抖动
（这一相位里旧侧自己就抖出了 0.277 → 0.484）比两侧的差别大一个量级。

★ 本轮的分析侧改动只在**一个检查器**里多问了三个事实
（`isUninitialisedNewStorage`），没有新增遍历、没有改数据结构
⇒ 预期代价在底噪之下。

★ 按 AGENTS.md 的纪律（**效应小于底噪就说「测不出差别」，不要印那个数**），
本轮不引用 +6.9% 作为「变慢」的证据。

---

## 4. 留账

### 6.1 C++ 变体（`_43` / `_62` / `_63` / `_64`）：**写经由引用形参** ⇒ UNKNOWN

这 4 个变体 × 2 个家族 = **8 个桶**，它们的写是**在被调方**做的
（`badSource(int * &data)`）⇒ 调用方看不到被调方写了哪些元素 ⇒
「写覆盖了什么」是 UNKNOWN ⇒ 保守 ⇒ **不报**。

★ **它们的判定没有变**（`_43` 仍是 TP 1 / FP 1，`_62`/`_63`/`_64` 仍是
TP 2 / FP 2）⇒ 本轮**一个 TP 也没有弄丢**（§3.7）。
★ 这不是缺陷，是**保守优先**的代价。
要消掉它，需要被调方给出「我写了哪些元素」的**摘要**并回到调用方 ——
那是 R301 那一族的机制（摘要 vs 绑定），不在本轮范围内。

### 6.2 `new` 的**单个对象**（不是数组）仍然靠「地址」那条路报

`new A` + `p->v` 在 TAC 里是 `GEP` + `Load` ⇒ **没有** `ExtractValue`
⇒ 没有字段级的判据 ⇒ 它的发现仍然是 Pattern 1 说的
「`load from uninitialized local: gep_0`」—— ★ 措辞仍是「地址」，
而实际上该说的是「内容」。

★ 本轮**刻意没有**改这一条：R238 的闸门测试钉住了「没有构造函数跑过的
`new` 出来的对象**仍然是未初始化的**」这条真阳性，而**数组**的地址那一问
是由对象机制接管的 ⇒ 两者不能一刀切。
⇒ 这是一条**留账**：给「单个对象」的成员读一个说「内容」的措辞，
需要先有「成员读的字段级判据」在 `GEP + Load` 这个形状上也成立。

### 6.3 ★★ 一个**既有**的毛病，本轮撞见了但没修：**基名混用**

R614 的证据表按**基名**记，而一个函数里所有的 GEP 结果都叫 `"gep"`。
⇒ 写 `*(gep_0) = i` 让 `"gep"` 进了证据表 ⇒ **读**用的 `gep_1` 也因此
「有定义」⇒ Pattern 1 被掩盖。

⇒ 本轮的两处诊断都撞在它身上（§1.5、§2.6）。它让「`new` 的整族沉默」
看起来比实际更干净，也让 `no_init` 家族的「TP」其实是误归因的发现碰巧落在
坏函数上。
⇒ ★ 这是**下一轮**的靶子：证据表要么按**版本化名**记，要么按「同一地址」
记，不能按基名。

### 6.4 没有跑的家族

本轮只测**原理上会动的家族**：CWE-457（未初始化读检查器挂的那个）。
6 个 `_OOB`、CWE-415、CWE-416、CWE-590/401、CWE-476 的注册表里**没有**
`UninitializedReadChecker` ⇒ 它们**原理上不会动**，**没跑**。
★ 本轮的改动**只动了 IR 上的一个事实 + 未初始化读检查器**，
家族表一个家族都没加 ⇒ 那些家族一个都不会动；
但「没跑」不等于「证过没回退」—— 它们只是**没被测**。

### 6.5 顺序判定只做了一层调用图

沿用 R315/R316 的顺序判定（本轮**没动**顺序这一问，只动了「写覆盖了什么」
和「地址有没有定义」）。

### 6.6 ★★ `_12`：**写落在合流上** ⇒ 元素区间算不出来

CWE-457 里有 41 个子家族，每一个的 **`_12`** 变体都是漏报
（实测：`tmp/r456/bucket_detail456.py` 的最后一张表）。
`_12` 是 Juliet 的 **flow variant 12**：

```cpp
if (globalReturnsTrueOrFalse()) {
    for (i = 0; i < 10/2; i++) { data[i] = i; }   // 只写了一半
} else {
    for (i = 0; i < 10; i++) { data[i] = i; }       // 写满了
}
```

★ 写落在**两个分支**上 ⇒ 写进对象的那一步是一个**合流**（`Phi`）
⇒ 「这次写覆盖了哪些元素」在合流上**算不出来**
（R453 的区间判据只在一条路径上算得出来）⇒ UNKNOWN ⇒ 保守 ⇒ **不报**。

★ 这不是某个家族的怪癖，是**一整类**缺口：**凡是把写放在合流上的形状，
元素区间机制就沉默**。它同时解释了 `char_pointer_12`、`int_12`、
`struct_12`、`*_array_malloc_*_12` 等等。

⇒ 要消掉它，需要**合流上的写区间**（每个前驱各自的区间，
合流之后取并集）—— 那是元素机制自己的下一件事，不在本轮范围内。

### 6.7 ★ 全仓回归里的一个**环境**陷阱：`fathom-main` 的端到端测试

隔离 worktree 里跑全仓回归时，`fathom-main` 的
`ScanMainEndToEndTest` **2 红**（"expected at least one issue"、
"expected >= 3 NDJSON lines, got: 1"）。

★ **它与本轮无关**：同一个构建，把**工作目录**换到仓库根目录就**全绿**。
根因：扫描器默认走 **clang 前端**，而 clang 的 Python 解释器是
`ClangPython.discover()` 找的 —— 它先看**当前工作目录**下的 `.venv-clang`，
再看 `PATH` 上的 `python`。隔离 worktree 里没有那个 venv ⇒
libclang 加载不上 ⇒ **0 个 AST** ⇒ **0 条发现** ⇒ 两个断言都空。

⇒ 修法（不改生产代码）：设 `FATHOM_CLANG_PYTHON` 指向
仓库根的 `.venv-clang\Scripts\python.exe`，重跑 `fathom-main`：
**105 found / 105 successful / 0 failed**。

★ **教训**：「改动前的回归红了」不一定是改动造成的 ——
**换一个工作目录再跑一遍**是分辨「代码」与「环境」的最便宜的一步。

---

## 5. 复盘

### 5.1 四条 General lesson

1. **一个分配器要成为「有自己存储的对象」，需要的不是「是不是分配」，
   而是「它的元素是不是未初始化存储」——而这要三问。**
   `new int[10]`（元素是垃圾）⇒ 要找；`new int[10]()`（元素是零）⇒ 不找；
   `new Widget[10]`（元素是对象，成员由构造函数决定）⇒ 不知道 ⇒ 不找。
   ★ 而且第三问（元素是标量吗）**必须**排除 `TacType.UNKNOWN`：
   它是一个 `sizeBytes() == 0` 的 `Primitive`，把它当成标量就会**制造误报**。

2. **「不知道」必须是它自己的值。** IR 上的事实是**三值**的
   （`Boolean valueInitialised`）：clang 侧的 sidecar 不带这个事实 ⇒
   `null` ⇒ 保守沉默。★ 把「不知道」当成「没有初始化」会**制造误报**
   （值初始化的数组会被报出来）—— 这正是本轮那个三值字段存在的理由。

3. **地址那一问和内容那一问是**两个**问题，闭嘴的条件各不相同。**
   本轮第一版把「地址有定义」一刀切地绑到「`new` 的根」上 ⇒
   **`new A`（单个对象）+ 成员读**的发现被吃掉 ⇒ **R238 的闸门测试变红**
   ⇒ 模块套件 1 失败。
   ⇒ 正确的条件是「**有人接管这个块的内容**」：
   数组 ⇒ 对象机制（标量元素）或字段检查（类元素）或「元素是零」（值初始化）；
   单个对象 ⇒ **没有人接管** ⇒ 地址那条路必须留着。

4. **★ 前端丢掉的事实是 IR 缺口；但把它放进 IR 之后，还要问「分析侧看得见吗」。**
   本轮的第一版**完全没生效**：两侧的探针输出**逐字相同**。
   根因是 `insTarget`（检查器内部）**不认 `Alloc`** ⇒ `defByVersion` 里没有
   `alloc_0` ⇒ 定义链在分配处**就断了** ⇒ 后面两个问题（存储？地址？）
   **都看不见这个分配**。
   ⇒ 「IR 里有这个事实」和「分析侧能读到它」是**两件事**；
   第一版的失败（两侧输出逐字相同）是抓住它的唯一信号 ——
   **诊断到「改了没生效」时，第一件事是怀疑自己没改到，而不是怀疑判据错了。**

5. **★ 「回归红了」先问「是代码还是环境」—— 换个工作目录再跑一遍。**
   隔离 worktree 里的全仓回归红了 2 个端到端测试，而**同一个构建**在
   仓库根目录下**全绿** ⇒ 是**环境**：clang 前端要一个带 libclang 的
   Python，而它是**从当前工作目录**找 `.venv-clang` 的。
   ⇒ 隔离测量（worktree / 快照）**换掉了工作目录**，于是也换掉了
   「工具链在哪儿」这个隐含前提。
   ⇒ 这条纪律与 AGENTS.md 里「另一个会话会抽走 class 文件」是同一族：
   **换一个隔离环境跑，就要把隔离环境带来的隐含前提一并查出来。**

### 5.2 本轮的一句话

**C++ 的 `new` 有两种拼法，而前端手里本来就有那个区别** ——
把它放进 IR（三值），分析侧再问「元素是未初始化存储吗」。

### 5.3 下一轮

**R457：证据表按基名记的那个毛病**（§6.3）。
本轮已经把它诊断成一个**具体的漏报**（不是抽象的隐患）：

```c
int x;
use(x);        // 读了一个没有定义的值
x = 7;          // ★ 后面的赋值把前面的读掩盖了
```

R614 的证据表按**基名**记 ⇒ `x_1 = 7` 让 `"x"` 进了表 ⇒
读用的 `x_0` 也因此「有定义」⇒ **一条发现都没有**。
（实测：现状 0 条。同一形状的**拷贝**版本 `int y = x;` 也是 0 条。）

⇒ 修法是把**值的**证据表按 **SSA 版本**记（而**槽的身份**那一问
—— alloca、UNINIT 哨兵、对象根 —— 仍然按基名记）。
★ 它的影响面比本轮大：它同时掩盖了误归因、也掩盖了漏报，
而且它让**基名**和**版本化名**两套命名空间在证据表里混着。

---

## 6. 附：口径说明（§6.0）

### 6.0 ★ 本轮是**改 IR 的轮次**，旧侧的口径和前几轮不同

前几轮的旧侧 = **HEAD 本身**。本轮改了 IR（`TacInstruction.Alloc` 多了一个
字段），所以旧侧必须是 **新前端 + HEAD 的分析**：

| 侧 | 前端（`fathom-tac`） | 分析（`fathom-dfa`） |
| --- | --- | --- |
| 旧 | **新**（带 `valueInitialised` 事实） | **HEAD**（R455 的检查器） |
| 新 | **新** | **新**（R456 的检查器） |

★ 为什么不能拿 **HEAD 的前端 + 新分析** 当新侧：那样测的是
「旧前端 + 新分析」这个**杂交体**——没有一个用户跑过它。
★ 为什么旧侧要用**新前端**：旧的分析是按**新的 IR** 编译的
（`Alloc` 的旧构造器留在 IR 里，所以 HEAD 的分析照样编译），
而两侧的前端相同 ⇒ 两侧的 TAC 相同 ⇒ 测出来的差别**只**是分析侧的。

★ 口径检查因此有一个特别的要求：**旧侧必须与 R455 的新侧逐字节相同**
（R455 的新侧**就是** HEAD 的引擎）——普查脚本就是这么查的（14/14 IDENTICAL）。

★ 两个快照只差 `UninitializedReadChecker`（`tmp/r456/build_sides456.py`
会逐文件核对）；资源文件按**内容**比（构建会把行尾换成平台的，
本轮没改资源，内容相同）。
