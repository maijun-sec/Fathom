# R390：`new` 交回的是对象，不是空洞 —— 分配结果非空 ⇒ 修 CWE-401 流 17 的 C++ `new*` 家族的空指针误报

> 本轮的结论：引擎已经知道「**栈上**的分配结果是对象的地址」，
> 却不知道「**堆上**的分配结果也是对象的地址」。
> ⇒ 凡是走 C++ `new` 的指针都被当成「可能为 null」
> ⇒ 窄版 CWE-476 检查器把 `data = new char; *data;` 报成空指针解引用。
> ⇒ 补上这半个事实，并让窄版检查器**问共享的读取器**，而不是各答各的。

## 一、缺口：C++ `new` 家族里的空指针误报

语料 CWE-401 流 17（for 循环流变体）的 C++ 家族：

```cpp
static void goodB2G()
{
    char * data;
    data = NULL;
    for(i = 0; i < 1; i++) {
        data = new char;        /* 分配 */
        *data = 'A';            /* 写 */
        printHexCharLine(*data);
    }
    for(k = 0; k < 1; k++) {
        delete data;            /* 释放 */
    }
}
```

★ `data` 在写之前刚从 `new` 拿过来 ⇒ **它不可能是 null** ⇒ 不该报空指针解引用。

实测（`all` 注册表，Juliet `CWE401_Memory_Leak__new_char_17.cpp`）：

```
bad     kind=NULL_DEREFERENCE rule=NullPointerDereferenceNarrow
        msg=Null pointer dereference (NULL pointer dereference: A:load:data_2)
goodB2G kind=NULL_DEREFERENCE rule=NullPointerDereferenceNarrow
        msg=Null pointer dereference (NULL pointer dereference: A:load:data_2)
```

★ **坏侧与好侧各一条** ⇒ 在**桶**的归属下，好侧那条让整桶变成误报。

## 二、机制：引擎只认得一半的分配

TAC（实测 dump，`for_body_2` 块）：

```
new_0 = new char()
data_2 = new_0
*(data_2) = 'A'
deref_0 = *(data_2)
```

★ `new char` 降低成 `TacInstruction.Alloc`（R370 就在 IR 里），
   `data = new_0` 降低成一条普通的 `Assign`。

窄版 CWE-476 检查器的判据链（`NullPointerDereferenceNarrowChecker.isDerefOfNullable`）：

| 步骤 | 判据 | 对 `data_2` 的答案 |
| --- | --- | --- |
| S0 | 不是 `TacVar`？ | 是变量 ⇒ 继续 |
| R333 | 读穿过的**基指针**是不是**对象**（数组/结构体）？ | `char*` ⇒ 不是 |
| S3 | 同一块里有没有**立即的非空初始化**？ | **否** ⇒ 继续 |
| S2 | 前驱的 null 守卫？ | 无 |
| S5 | 公开 API 入口启发式？ | 否 |

⇒ 「**可能为 null**」⇒ 报。

★ **S3 就是缺口**：`hasImmediateNonNullInit` 只认两种源：

```java
if (src instanceof TacOperand.TacConst tc) { ... }   // null 字面量 / 其它常量
// AddressOf → &x 一定非空
if (src instanceof TacOperand.TacVar) {
    // Source is another var; not an immediate init.
    return false;                                   // <-- `data_2 = new_0` 走这里
}
```

⇒ `data_2 = new_0` 的源是**另一个变量** ⇒ 直接 `return false`。

## 三、事实：「分配的结果是对象的地址」

C++ 的 `new` 表达式要么把对象建出来，要么抛异常 ⇒ **它交回的指针不是 null**。
这和栈上的分配是**同一条事实**：

| 形态 | TAC | 结果 |
| --- | --- | --- |
| 栈上分配 | `TacInstruction.Alloca` | 对象的地址 ⇒ 非空 |
| 堆上分配（C++ `new`） | `TacInstruction.Alloc` | 对象的地址 ⇒ 非空 |

★ 而空值通道的非空方向（`NullPlaces.computeIsAddress`）**只认 `Alloca`**：

```java
if (producer instanceof TacInstruction.Alloca) return true;
// 没有 Alloc 的分支 ⇒ `new` 的结果不被当成地址
```

⇒ **差一个形态，就差一整族**。

## 四、读法：一个形状一个读取器

新读取器：`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/pointer/AddressValues.java`

> 它回答一个问题：**这个值是不是对象的地址？**

★ 这个判定原本是 `NullPlaces` 的私有方法（宽版 CWE-476 检查器在问它），
   而窄版检查器有**自己的第二个读取器**（S3 的「立即非空初始化」）。
   两个读取器对同一形状给出不同答案 ⇒ 窄版不知道 `new`。

⇒ **把形状抽出来，两边都问它**：

| 消费者 | 之前 | 之后 |
| --- | --- | --- |
| `NullPlaces`（宽版检查器的事实来源） | 私有方法 | `AddressValues.isAddress` |
| `NullPointerDereferenceNarrowChecker`（窄版检查器） | 私有 S3 | `AddressValues.isAddress` |

形状的判据只有一份：

| 形态 | 判据 |
| --- | --- |
| `&x` | `TacAddresses.addressOf(op).designatesNamedObject()` |
| `new T` | 生产者是 `TacInstruction.Alloc` 且**没有 placement** |
| 栈上的对象 | 生产者是 `TacInstruction.Alloca` |
| `p = q` / `p = (char *)q` | 跟到源 |
| `p = arr + 1` | 跟到基指针 |

★ R320 的记忆化语义**原样搬过来**（同一个类、同样的深度守卫、同样的
   「按入口深度分键 / 链被截断时不入记忆」的规矩）⇒ 只加新形态，不改旧判定。

## 五、哪些分配不给非空事实

| 形态 | 给不给非空事实 | 为什么 |
| --- | --- | --- |
| `new T` | **给** | 要么建成对象，要么抛异常 |
| `new (std::nothrow) T` | **不给** | 它**可以**返回 null |
| `new (buf) T`（placement） | **不给** | 结果是调用方的 buffer，IR 分不清它与 nothrow ⇒ 宁可沉默 |

★ IR 用 `TacInstruction.Alloc.placement` 记录 placement 参数（R370 加的字段）：
  **有 placement 就不给非空事实**。
  ★ CDT 前端读得出 placement ⇒ 那边是**精确**的；
  clang 前端读不出（它把 placement 当成构造参数）⇒ 那边的 `nothrow` 会被当成普通 `new`
  ⇒ **已知的不精确**，只会**少报**，不会多报。

★ `malloc` **不给**非空事实：`malloc` 可以返回 null ⇒ 分配 ≠ 非空。

## 六、答案按值，不按名字

`AddressValues` 跟的是**生产者链**，而链是按**版本**走的：

```c
char *p = new char;   /* p_1：非空 */
p = NULL;              /* p_2：空   */
*p = 'A';              /* p_2 的解引用：真的缺陷 */
```

⇒ `isAddress(p_2)` 跟的是 `p_2` 的生产者（`Assign p_2 = NULL`）
⇒ 源是 null ⇒ **不是地址** ⇒ 照样报出来。

★ 名字键的集合说不清这件事（「同一个名字的第一个值非空、第二个值是空」），
  所以窄版检查器用的是**版本精确**的链。

## 七、测量

### 七·一、两侧构建

| | 旧侧 | 新侧 |
| --- | --- | --- |
| 引擎 | HEAD | 本轮（`AddressValues` ＋ `NullPlaces` ＋ `NullPointerDereferenceNarrowChecker`） |
| 前端 | HEAD | HEAD（**本轮 IR 没变**） |
| harness | R387 | R387（相同） |
| 测试树 | 本轮 | 本轮（相同） |

★ **本轮 IR 没变**（C++ `new` 早就降低成 `TacInstruction.Alloc`）⇒ 两侧前端相同。

class 摘要：引擎 `NullPlaces` old=`be7a667c6a07` new=`bf6c387802fb`（不同）；
`NullPointerDereferenceNarrowChecker` old=`86df226663dd` new=`ab7860de6198`（不同）；
`AddressValues` 是新文件（旧的没有）；
测试树 `R390MatrixCases` / `MiniCases` / `MatrixRegressionTest` / `JulietSupport`
四类两侧**逐字节相同**。

### 七·二、能力矩阵（4 格 × 两态 = 8 例）

| 格 | 报告半边 | 安静半边 |
| --- | --- | --- |
| `c476-r390-new-result` | `char *data = NULL; char c = *data;` ⇒ 1 | `char *data = new char; char c = *data;` ⇒ 0 |
| `c476-r390-new-copy` | `char *p = data; char c = *p;` ⇒ 1 | 同上，源是 `new` ⇒ 0 |
| `c476-r390-new-element` | `char c = data[0];` ⇒ 2 | 同上，源是 `new` ⇒ 0 |
| `c476-r390-new-member` | `char c = s->c;` ⇒ 1 | 同上，源是 `new` ⇒ 0 |

★ 元素读那一格报**两条**：它降低成「一步 + 一读」，而那一步自己就是一次解引用。

**全矩阵 A/B（714 半格）**：**SAME 710 / CHANGED 4**
⇒ 位移的四个半格**全是本轮新增的安静半边**（旧侧 1/2/1/1 ⇒ 新侧 0）
⇒ **既有格子一个没动**。

### 七·三、模块套件（两侧同一棵测试树）

| | 找到 | 跳过 | 成功 | **失败** |
| --- | --- | --- | --- | --- |
| 旧侧 | 2742 | 3 | 2731 | **5** |
| 新侧 | 2742 | 3 | 2736 | **0** |

★ 旧侧的 5 条红：4 个新安静半格 ＋ 1 个矩阵回归方法（`theSeventySixthEditionCellsAreGreen`）
   —— 正好是本轮钉住新能力的那几处。

### 七·四、语料

跑批用 `tmp/r386/run_verdict.py`（真实 runner 的 `runFamily` 归属），
两侧各自跑，**同一棵语料**。

| 扫描（注册表） | 家族 | 桶数 | 动了 | ΔTP | ΔFP | ΔFN |
| --- | --- | --- | --- | --- | --- | --- |
| CWE-476（null） | 1 | 348 | **14** | 0 | **−14** | 0 |
| CWE-401（leak） | 1 | 1658 | 0 | 0 | 0 | 0 |
| CWE-773（all） | 1 | 144 | 0 | 0 | 0 | 0 |
| 流 17（all） | 110 | 1603 | 0 | 0 | 0 | 0 |

★ **CWE-476（null 注册表）动的 14 个桶**是 `class_02` … `class_15`
   （C++ 的类家族）：每个桶 **FP 1→0，TN 0→1**，**TP 保持 1**
   ⇒ 宽版检查器（`NullPtrDereference`）在好侧报的那条
     `PointerUse reached MaybeNull` 没了，而坏侧的真阳性一条没丢。
   ⇒ 该家族 `FP>0` 的桶 **39 → 25**。

★ **CWE-401（leak 注册表）零位移** —— 泄漏检查器不读空值通道 ⇒ 这是**对照组**。

★ **流 17（all 注册表）零位移** —— 桶的数字没动，但**发现动了**（见下）。

### 七·五、发现级：桶的数字看不见的那部分

★ **桶的 TP/FP 是布尔值**（`AbstractJulietTestRunner.countFile`：

```java
int tp = badHit ? 1 : 0;
int fp = goodHit ? 1 : 0;
```

）⇒ **一条误报被修掉，只要桶里还有另一条误报，桶的数字就不动。**

CWE-401 流 17 的 C++ `new*` 家族正是这样：桶里的误报不止窄版检查器一条，
`fathom:CWE-563`（未使用的值）在好侧也有 ⇒ 桶的 FP 仍是 1。

⇒ 于是数**发现**。取该家族的 14 个 C++ 文件（CWE-401 流 17 的全部 C++ `new*` 桶），
`all` 注册表，两侧各跑一遍：

| | 发现总数 |
| --- | --- |
| 旧侧 | 253 |
| 新侧 | 194 |

| 规则 | 函数 | 旧 | 新 |
| --- | --- | --- | --- |
| `NullPointerDereferenceNarrow` | `bad` | 22 | **0** |
| `NullPointerDereferenceNarrow` | `goodB2G` | 22 | **0** |
| `NullPointerDereferenceNarrow` | `goodG2B` | 15 | **0** |

★ **59 条发现消失，0 条新增**；其余 16 个（规则 × 函数）组合**逐条相同**
   （宽版检查器 54 条、泄漏 29 条、未使用的值 96 条、越界 6 条……）。

★ 其中 **37 条落在好侧函数上**（22 + 15）⇒ 它们是货真价实的误报，
   而桶的数字看不见它们；**22 条落在坏侧函数上** ——
   坏侧同样是从 `new` 拿到的指针 ⇒ 同样不是空指针解引用
   ⇒ 但桶的 TP 是布尔值，泄漏检查器那条发现仍然给出 TP=1 ⇒ **没有真阳性被丢**。

### 七·六、CWE-476 的类家族（`all` 注册表，发现级）

CWE-476 的 14 个 `class_*` 桶在 `all` 注册表下**桶的数字一位没动**
（348 桶，SAME 348）⇒ 因为窄版检查器**还有**残余（见第八节），
而残余仍然是落在好侧函数上的发现 ⇒ 布尔 FP 仍是 1。

同样数发现（20 个 `class_*` 文件，`all` 注册表）：

| | 发现总数 |
| --- | --- |
| 旧侧 | 849 |
| 新侧 | 756 |

| 规则 | 函数 | 旧 | 新 |
| --- | --- | --- | --- |
| `NullPtrDereference`（宽版） | `goodG2B` | 2 | **0** |
| `NullPtrDereference`（宽版） | `goodG2B1` | 13 | **0** |
| `NullPtrDereference`（宽版） | `goodG2B2` | 13 | **0** |
| `NullPointerDereferenceNarrow`（窄版） | `bad` | 25 | 23 |
| `NullPointerDereferenceNarrow`（窄版） | `goodB2G` | 2 | 1 |
| `NullPointerDereferenceNarrow`（窄版） | `goodG2B` | 40 | 5 |
| `NullPointerDereferenceNarrow`（窄版） | `goodG2B1` | 27 | 13 |
| `NullPointerDereferenceNarrow`（窄版） | `goodG2B2` | 26 | 13 |

★ **93 条发现消失，0 条新增**；其余 53 个（规则 × 函数）组合**逐条相同**。
   宽版那条正是 CWE-476 家族自己的注册表所数的（⇒ 桶的 FP 1→0）。

### 七·七、闸门

`fathom-dfa/scripts/r270_mini_case_gate.py`（先更新基线，再核验）：

```
suite: tests=1264 failures=0 errors=0 skipped=0
  cases                    1230
  as-expected              1197
  known-gaps               26
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

★ 基线 1222 → **1230**（+8 ＝ 本轮 4 格 × 两态），as-expected 1189 → **1197**；
   known-gaps 26 与 known-false-positives 7 **不变** ⇒ 本轮没有新增任何欠账。

## 八、遗留

### 八·一、窄版检查器还有残余：**合并（phi）出来的指针**

CWE-476 的类家族里，好侧把 `new` 拿到的指针**经过一个分支合并**再解引用：

```cpp
TwoIntsClass * data;
if(1) { TwoIntsClass * tmpData = new TwoIntsClass; data = tmpData; }
printIntLine(data->intOne);       // 窄版检查器仍报
```

TAC（实测 dump）：

```
data_1 = tmpData_0
data_2 = phi(data_0@entry, data_1@if_then_1)
gep_2 = gep data_2, 0
load_0 = *(gep_2)
```

★ `data_2` 的生产者是 **Phi**，不是 `Assign` ⇒ 值层的链**跟不过去**
   ⇒ 共享读取器答「不是地址」⇒ 窄版检查器照样报。

★ **这是另一个机制**，不是本轮那个：合并的值只有在**每一条**入边都非空时
   才非空，而这里有一条入边（`data_0@entry`）是**未初始化的**指针 ⇒
   「可能为 null」是**保守但正确**的答案。
   ⇒ 真正让这条路径不是缺陷的事实是「`if(1)` 的另一条臂是死的」
   —— 那是**分支常量**的事实，与「分配结果非空」无关。
   ⇒ 记在账上：窄版检查器在这些家族上还有 13×2 + 5 + 1 条残余误报。

### 八·二、其它

- clang 前端读不出 placement ⇒ `new (std::nothrow) T` 在那边会被当成普通 `new`
  ⇒ 那边会**少报**一条可能的空指针解引用（只少报，不会多报）。
- `NullPlaces` 的**名字键**非空集合（`nonNullVars`）仍有名字层的不精确：
  一个名字的第一个值非空、第二个值是空时，宽版检查器会按名字静音。
  这是 R319 就有的性质，本轮没有动它。

## 九、文件

| 文件 | 改动 |
| --- | --- |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/pointer/AddressValues.java` | **新**：共享读取器 |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/pointer/NullPlaces.java` | 委托共享读取器；生产者表加 `Alloc` |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/memory/NullPointerDereferenceNarrowChecker.java` | 改问共享读取器 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R390MatrixCases.java` | **新**：4 格 × 两态 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/MiniCases.java` | 接线（两处） |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/MatrixRegressionTest.java` | 接线；`MATRIX_CELLS` 345→349；null 行清单 +4 |
| `fathom-dfa/scripts/r270_mini_case_baseline.txt` | 基线更新 |
| `AGENTS.md` | +40 行，7 条教训 |

