# R298：类成员的发现，归属回它的桶

> 目标：让引擎**已经报出来**的缺陷，在 runner 的归属里**算数**。
> 这一轮**只动 runner**（`AbstractJulietTestRunner` 的归属），
> **引擎一行不改**，**不升 `IR_VERSION`**。

---

## 1. 缺口定位（实测，不是推理）

R297 之后剩下的缺口里，最大的一块是 **CWE-762 的 flow 81–84**
与 **CWE-590 的 flow 81/82** —— 都是「把数据交给一个 C++ 类」的形状。

读语料：`CWE590_..._delete_array_char_declare_81a.cpp` 把一个**栈上数组**
的地址交给类的虚方法，`CWE590_..._81_bad.cpp` 里的成员函数把它释放掉：

```cpp
// _81a.cpp
void bad() {
    char dataBuffer[100];
    data = dataBuffer;                       /* 栈上的东西 */
    const ..._81_base& baseObject = ..._81_bad();
    baseObject.action(data);                 /* 交给类 */
}
// _81_bad.cpp
void CWE590_..._81_bad::action(char * data) const {
    delete [] data;                          /* 释放掉 */
}
```

**引擎已经报出来了。** 探针（`tmp/r297/FreeNonHeapBucketRunProbe.java`，
把一个桶的两个文件都注册进一个 store）：

```
findings: 1
  [action] free() called on STACK memory: data
```

⇒ **不是分析缺口，是归属缺口。**
发现落在成员函数 `action` 上，而 runner 归属看的是**函数名** ——
桶的名字是 `CWE590_..._81_bad` 这一套，
`action` 不在其中 ⇒ **一条都没算上**。

### 1.1 为什么「按名字」在这里必然失败

类的成员在坏的那一侧和好的那一侧**同名**：

| 文件 | 限定名 | 普通名 |
|---|---|---|
| `_81_bad.cpp` | `CWE590_..._81_bad::action` | `action` |
| `_81_goodG2B.cpp` | `CWE590_..._81_goodG2B::action` | `action` |

⇒ **普通名分不出两边**，只有**限定名**分得出。

### 1.2 一条容易走错的岔路

「把 `action` 加进桶的名字里」看起来也能解决 ——
但**好那侧的成员也叫 `action`**，加进去之后
好侧的发现也会被算成坏侧的 ⇒ 误报。

⇒ 只能按**限定名**分。

---

## 2. 做法

在 runner 的归属里，除了按普通名匹配，再按**限定名**匹配一次：

> 一条发现的函数，其**限定名**若以桶的某个名字 + `::` 开头，
> 那它就是那个名字那一侧的。

限定名里的**类名**正是桶的名字所由（`CWE590_..._81_bad`），
所以这个匹配不需要额外的词表。

### 2.1 分隔符要紧

`CWE590_..._81_bad` **不能**认领 `CWE590_..._81_badness` 的成员 ——
所以要求名字后面紧跟 `::`，而且 `::` 后面**还得有成员名**。

### 2.2 这是纯 runner 改动

归属的代码在 runner 里，不在引擎里 ⇒ 这一轮**引擎零改动**。
按 AGENTS.md 的规矩：**runner 改动单独一轮、单独测量**，
而且要说出**哪些家族会动、哪些没跑**。

---

## 3. 实现

### 3.1 改动

| 文件 | 内容 |
|---|---|
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/AbstractJulietTestRunner.java` | `countFile` 增加一次按限定名的匹配；新增 `qualifiedMatches` |

```java
// R298: a finding that landed on a MEMBER FUNCTION of the
// bucket's class carries the class in its qualified name
// ("CWE590_..._81_bad::action"), while the plain name of a
// member is the same on both sides of the test case
// ("action"), so the plain name matches nothing at all …
String qfn = f.function() == null
        ? "" : f.function().qualifiedName();
if (qualifiedMatches(badNames, qfn)) badHit = true;
if (qualifiedMatches(goodNames, qfn)) goodHit = true;
```

```java
static boolean qualifiedMatches(java.util.Set<String> names,
        String qualified) {
    if (qualified == null || qualified.isEmpty()) return false;
    for (String n : names) {
        if (n == null || n.isEmpty()) continue;
        if (!qualified.startsWith(n + "::")) continue;
        // The member's own name has to follow the separator.
        if (qualified.length() > n.length() + 2) return true;
    }
    return false;
}
```

### 3.2 新增

| 文件 | 内容 |
|---|---|
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/R298MemberAttributionTest.java` | 7 条归属用例（§4） |

---

## 4. 用例

`R298MemberAttributionTest`（7 条）：

| 用例 | 钉住什么 |
|---|---|
| `memberOfTheBadClassBelongsToTheBadSide` | 坏类的成员算坏侧 |
| `memberOfTheGoodClassBelongsToTheGoodSideOnly` | 好类的成员**只**算好侧 |
| `memberOfAnotherBucketBelongsToNeither` | 别的桶的成员**两边都不算** |
| `theSeparatorMatters` | 分隔符：`..._badness::action` 不算；`..._bad::`（没有成员名）不算；空名不算 |
| `findingOnTheBadMemberIsAttributed` | 坏成员的发现 ⇒ TP |
| `findingOnTheGoodMemberIsAFalsePositive` | 好成员的发现 ⇒ **FP**（不是丢掉） |
| `findingWithAPlainNameIsStillAttributed` | 普通名的发现**照旧**归属 |

写这七条的时候有两条**先写错了、实测才发现**：

1. 「`..._bad::`（没有成员名）不算」—— 第一版写出来是**算**的
   （`startsWith(name + "::")` 就够了）⇒ 收紧成「`::` 后面还得有成员名」。
2. 「普通名的发现照旧归属」—— 第一版拿 `badSink` 当例子，
   实测**不成立**：桶名字是 `CWE590_..._81_bad` 时，
   展开出来的普通名只有 `bad`（尾名），没有 `badSink`
   ⇒ 例子改成 `bad`。

⇒ **期望值以实测为准**，这条规矩又用上了一次。

---

## 5. 测量

### 5.1 这一轮是 runner 轮：哪些家族会动，哪些没跑

改动只有一处：`AbstractJulietTestRunner.countFile` 的**归属**。
**引擎一行没改**（两侧引擎 class 逐字节相同，见 §5.2）。

⇒ 只有「findings 落在 **C++ 类成员**上」的家族会动。
按 AGENTS.md 的规矩：**runner 改动单独一轮、单独测量**。

跑了 9 个 driver（33082 个文件）：

| 类别 | driver | 为什么 |
|---|---|---|
| 会动 | `JulietTestRunnerCwe590`、`JulietTestRunnerCwe762` | 这两个家族里有「把数据交给 C++ 类」的形状（flow 81 起） |
| 不会动（对照） | `JulietTestRunnerCwe78`、`Cwe134`、`Cwe36`、`Cwe23`、`Cwe457`、`Cwe761`、`Cwe773` | 用来确认「不该动的确实没动」 |

**没跑**：其余 12 个 CWE 家族。理由：改动只在归属层，
只有当某家族的发现落在类成员上时归属才可能变；
本轮把会动的那一类全跑了（flow 81 的 201 + 296 个文件），
并额外跑了 7 个不会动的家族做对照 ⇒ **其余家族未跑**，
其数字与本轮无关，与前几轮的全量口径**不可比**。

### 5.2 旧侧等价性

旧侧 = **HEAD 的 runner** + 新侧的其余类（同一批 class 树）。

校验：旧侧对 R297 新侧的 5 个共有 driver **逐字节相同**（SHA-256 全 True）
⇒ harness 等价；下面两侧的差，只可能来自这一行改动。

### 5.3 语料 A/B

| driver | 家族 | TP | FP | FN | TN |
|---|---|---|---|---|---|
| Cwe590 | CWE-590 | 2576 → **2714** (+138) | 0 → **138** (+138) | 1645 → **1507** (−138) | 4221 → **4083** (−138) |
| Cwe762 | CWE-762 | 4884 → **5180** (+296) | 0 → **296** (+296) | 1208 → **912** (−296) | 6092 → **5796** (−296) |
| Cwe78 | CWE-78 | 6980 → 6980 | 0 → 0 | 820 → 820 | 7800 → 7800 |
| Cwe134 | CWE-134 | 4794 → 4794 | 0 → 0 | 126 → 126 | 4920 → 4920 |
| Cwe36 | CWE-36 | 3680 → 3680 | 0 → 0 | 220 → 220 | 3900 → 3900 |
| Cwe23 | CWE-23 | 3680 → 3680 | 0 → 0 | 220 → 220 | 3900 → 3900 |
| Cwe457 | CWE-457 | 540 → 540 | 251 → 251 | 539 → 539 | 828 → 828 |
| Cwe761 | CWE-761 | 312 → 312 | 0 → 0 | 624 → 624 | 936 → 936 |
| Cwe773 | CWE-773 | 212 → 212 | 185 → 185 | 22 → 22 | 49 → 49 |
| **合计** | | 27658 → **28092 (+434)** | 436 → **870 (+434)** | 5424 → **4990 (−434)** | 32646 → **32212 (−434)** |

**只有 CWE-590 与 CWE-762 动，其余七家逐位相同。**
flow 层面也只有 **flow 81** 变（`juliet_flow_gaps.py`）：
CWE-590 flow 81 的「漏报」134 → 42，「只带好入口」的计分假象 134 → 88。

### 5.4 引擎层真相：桶探针

runner 的数字是**桶级**的，所以「+434 TP」听起来很大。
桶探针（`FreeNonHeapBucketProbe`，本轮也改了它）把引擎层摊开：
一个桶 = 一个 store + 一次引擎运行，每条发现按**限定名**分类。

| 家族 / flow | 桶数 | 命中的桶 | 每桶的发现 | **旧规则**可归属（坏/好） | **新规则**可归属（坏/好） |
|---|---|---|---|---|---|
| CWE-590 flow 81 | 67 | 46（21 个仍沉默） | 1 坏侧 + 1 好侧 | **0 / 0** | **46 / 46** |
| CWE-762 flow 81 | 74 | 74 | 1 坏侧 + 1 好侧 | **0 / 0** | **74 / 74** |

⇒ **引擎层真相：120 个桶，各 1 条坏侧发现**（120 次检出）；
runner 层是 434 行 TP，因为 CWE-590 一个桶 3 个文件、CWE-762 一个桶 4 个文件
（46×3 + 74×4 = 434）。

同一个探针跑**旧侧快照**（HEAD runner + 新侧其余类），数字**逐位相同**
⇒ 引擎确实没动，变的只有归属。

### 5.5 那 +434 FP 是什么

**不是新引入的，是引擎既有的过近似** —— 以前落在「谁都没算上」里，看不见。

`_81a.cpp` 这一个文件里有两半：

```cpp
void bad() {
    static wchar_t dataBuffer[100];          /* 静态存储期 */
    data = dataBuffer;
    const ..._81_base& baseObject = ..._81_bad();      /* 动态类型 = 坏类 */
    baseObject.action(data);                 /* 虚调用 */
}
static void goodG2B() {
    wchar_t * dataBuffer = (wchar_t *)malloc(100 * sizeof(wchar_t));  /* 堆 */
    data = dataBuffer;
    const ..._81_base& baseObject = ..._81_goodG2B();   /* 动态类型 = 好类 */
    baseObject.action(data);
}
```

`baseObject` 的**静态类型**是基类 `..._81_base&`，
引擎按 **CHA** 把这一次虚调用接到**所有**覆盖该方法的成员上
⇒ 坏路径的**静态缓冲区**也喂给了好类的 `action`
⇒ 好类的 `action` 同样报出「free() called on STATIC memory」。

⇒ 那 **120 条好侧发现（46 + 74）** 是引擎的既有过近似：
现在它们被归属到了好侧，于是变成 FP。

**不藏**（R292 先例：修归属会暴露既有误报，要计数、不要藏）：
照实报 **+434 TP / +434 FP**。

**下一轮（R299）的靶子**：按**接收者的动态类型**解析虚调用。
那时好类的 `action` 只看到堆指针 ⇒ 这 120 条 FP 应归零，TP 应保持。

### 5.6 性能

- **引擎侧零成本**：两侧的引擎 class 逐字节相同（§5.2）⇒ 引擎根本没变。
- **runner 侧**：每条发现多一次 `startsWith`（限定名匹配）。

实测（CWE-590 driver，4221 个文件，旧侧/新侧交替各跑两次）：

| | 旧侧 | 新侧 |
|---|---|---|
| 第 1 次 | 3.1 min | 1.2 min |
| 第 2 次 | 1.1 min | 1.0 min |

第 1 次旧侧的 3.1 min 是**冷启动**（页面缓存未热，且机器上同时有模块测试与探针在跑）。
稳态两侧 1.0–1.2 min，差在 **R297 实测的噪声底线 ±6%** 之内
⇒ **没有可测的 runner 开销**。

（这一轮的结论不依赖这次计时：引擎 class 逐字节相同，
改动只在 runner 的归属里，每个发现多一次前缀比较。）

### 5.7 模块测试

本轮顺手修了一处**测量工具**的错：`tmp/r294/run_module_tests.py`
原来把整个 `checkers.juliet` 包排掉了 ⇒ 归属用例类
（`R298MemberAttributionTest` 与 R292/R283/R270 的那几条）
**从来没进过模块测试**。收窄成只排 `JulietTestRunner*` 语料 driver 后，
选中的测试类 246 → **274**，模块测试 **1916 tests / 0 failures / 0 errors / 3 skipped**。

---

## 6. 边界：这一轮刻意没做的

1. **成员名不带类名的情况**没管：
   限定名里没有桶的名字（前缀不带 `CWE` 前缀的家族），
   归属仍然靠普通名。
2. **成员名里带模板参数**（`action<char>`）没管 ——
   `qualifiedMatches` 只看前缀，后面的形状不影响。
3. **同一个桶里多个成员**（坏类有两个成员方法）没特殊处理 ——
   它们都归到同一个类名下，桶级归属本来就是这个粒度。

---

## 7. 数字

### 7.1 引擎层（桶探针）

| 口径 | CWE-590 flow 81 | CWE-762 flow 81 | 合计 |
|---|---|---|---|
| 桶数 | 67 | 74 | 141 |
| 命中的桶 | 46 | 74 | **120** |
| 仍沉默的桶 | 21 | 0 | 21 |
| 每桶的发现 | 1 坏侧 + 1 好侧 | 1 坏侧 + 1 好侧 | — |
| **旧规则**（普通名）可归属 | **0 / 0** | **0 / 0** | **0 / 0** |
| **新规则**（限定名）可归属 | **46 / 46** | **74 / 74** | **120 / 120** |

旧侧快照跑同一个探针 ⇒ 数字**逐位相同** ⇒ 引擎没动。

### 7.2 runner 层（语料 A/B，9 个 driver / 33082 个文件）

| | TP | FP | FN | TN |
|---|---|---|---|---|
| 旧侧 | 27658 | 436 | 5424 | 32646 |
| 新侧 | **28092** | **870** | **4990** | **32212** |
| 差 | **+434** | **+434** | **−434** | **−434** |

434 = 46 桶 × 3 文件（CWE-590）+ 74 桶 × 4 文件（CWE-762）。

### 7.3 用例与测试

| | 数量 | 结果 |
|---|---|---|
| `R298MemberAttributionTest`（本轮新增） | 7 | 全绿 |
| 模块测试（274 个测试类，修正选择集之后） | 1916 | 0 失败 / 0 错误 / 3 跳过 |

### 7.4 性能

CWE-590 driver（4221 文件）稳态：旧侧 1.1 min / 新侧 1.0 min ⇒ **无可测开销**；
引擎 class 两侧逐字节相同。详见 §5.6。

---

## 8. 下一轮（R299）的靶子

**按接收者的动态类型解析虚调用。**

这一轮把归属修好了，于是**引擎的既有过近似第一次变成了可数的数字**：
120 个桶里，好类的 `action` 拿到了坏路径的静态缓冲区。
根源在 **CHA**：接收者的静态类型是基类 `..._81_base&`，
引擎把虚调用接到所有覆盖该方法的成员上。

R299 要做的是：调用点的接收者**动态类型**是可知的
（`const ..._81_base& baseObject = ..._81_bad();` ⇒ 动态类型就是坏类），
按它解析 ⇒ 好类的 `action` 只看到堆指针。

预期：**FP −434、TP 不变**（那 120 条好侧发现消失，120 条坏侧发现留下）。
这是**引擎轮**，按 AGENTS.md 的规矩单独一轮、单独测量，
并且要有旧侧对照（新用例在旧引擎上必须失败）。

另外两条已经量出来的线索：

- CWE-590 flow 81 还有 **21 个桶全沉默**（67 个桶里只命中 46 个）⇒
  分析缺口，形状与已命中的 46 个不同，值得单独看。
- CWE-590 的剩余缺口里，`declare` / `static` / `alloca` 三类
  共 964 个「不是堆上的」仍未报出（flow 12/81/82 等变体）。

