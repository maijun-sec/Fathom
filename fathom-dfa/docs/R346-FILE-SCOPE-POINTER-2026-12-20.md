# R346：指针经**文件作用域变量**旅行 ⇒ 推进后释放 ⇒ CWE-761

## 主题

CWE-761 是「释放的指针不在缓冲区起点」。R345 修的是**参数**那条路；本轮是
**文件作用域变量**那条路。

Juliet 的 CWE-761 家族里，flow **45**（变量与 sink 在**同一个**文件）与 flow
**68**（变量与 sink **跨**文件）正是这个形状：

- 写入方把一块**堆内存**放进文件作用域变量；
- sink 把指针**从变量里读出来**、**推进**它、再**释放**它 ⇒ 释放的是那块内存的
  一个**偏移**。

## 形状（TAC 里已经有的东西）

本轮**没有改 IR**——所需的事实 TAC 全都带着（实测，`TacDump345`，flow 45）：

坏侧的 sink：

```
FN badSink | qualified=badSink
   Assign | data_0 = CWE761_..._45_badData_0      <- 文件作用域变量的值
   Load | deref_0 = *(data_0)
   BinaryOp | binop_0 = deref_0 != ' '
   ...
   BinaryOp | incdec_0 = data_0 + 1
   Assign | data_1 = incdec_0
   Call | call_1 = free_0(data_1)
```

写入方：

```
FN CWE761_..._45_bad
   Call | call_0 = malloc_0(100)
   Assign | data_1 = cast_0
   ...
   Assign | CWE761_..._45_badData_0 = data_1      <- 变量里放的是堆块
   Call | call_4 = badSink_0()
```

好侧的 sink 用**下标**走缓冲区（`for (i = 0; i < strlen(data); i++)`），指针一
动不动 ⇒ 释放的是**起点**。

## 根因：事实一个都不缺，缺的是**问题**

IR 里要的三样事实**全都有**：

| 需要的实 | 在哪儿 |
| --- | --- |
| 变量里放的是**堆块**（种类 MALLOC） | 写者的分配种类，`FreeNonHeapChecker.resolveGlobalKinds()` 解到定点 |
| 指针是**从变量里读出来的** | `FreeNonHeapChecker.globalOrigins` 的拷贝链（变量 → 局部 → 局部） |
| 指针**被推进了** | 该函数自己的「已推进」集合 `advancedVarsByFunction` |

缺的是**提问**：释放一个**从文件作用域变量来的值**时，检查器只问了**种类**，
没问**位置**。种类是对的（MALLOC 配 `free` 本来就合法）⇒ 沉默。

R345 在**参数**那条路上补了偏移问题；**文件作用域**这条路没补 ⇒ 同一个缺陷，
一种走法报了、另一种走法不报。

## 修法

`FreeNonHeapChecker.reportGlobalMismatches`：种类**不矛盾**时，接着问偏移问题
（`offsetReleaseMessage`），落点在**被调方**的释放指令上——与该家族已能报的形状
（flow 01 / 41 / 51）落点一致。

## 测量

### 矩阵两侧 A/B（464 个半格 = 232 格 × 两态）

旧侧 = HEAD（R345）的引擎（`FreeNonHeapChecker`）编译进新树，测试树两侧相同。

| | OLD | NEW |
| --- | --- | --- |
| `c761-r346-global-pointer-advanced-report` | 0 | **1**（落在 `sink`，产出者 `FreeNonHeap`） |
| `c761-r346-global-pointer-advanced-cross-file-report` | 0 | **1**（落在 `sink`） |
| `c761-r346-global-pointer-walked-with-an-index-report` | 0 | **1**（落在 `sink`） |
| 三个安静半边 | 0 | 0 |
| 其余 458 个半格 | — | 逐格相同 |

**SAME 461 / CHANGED 3**，变的三个正是本轮的靶子。

### 语料两侧 A/B（30 个文件 / 23 个桶 / 2 个家族）

能动的家族：CWE-761（driver 的注册表是 `freeNonHeapOnly`）。抽样按
**shape × flow 铺开**：本轮的两条流（45 同文件、68 跨文件），加上上一轮的
flow 63 做回归对照；再加上**同一注册表的另一个家族** CWE-762（抽样 10 个桶），
因为检查器是同一个。

| 桶 | OLD | NEW |
| --- | --- | --- |
| `char_fixed_string_45`、`char_console_45`、`char_environment_45`、`char_file_45`、`char_connect_socket_45`、`wchar_t_fixed_string_45` | 沉默 | **`FreeNonHeap/BAD ×1`** |
| `char_fixed_string_68`、`char_console_68`、`char_environment_68`、`char_file_68`、`wchar_t_connect_socket_68` | 沉默 | **`FreeNonHeap/BAD ×1`** |
| `char_fixed_string_63`、`wchar_t_console_63`（上一轮的流，回归对照） | `FreeNonHeap/BAD ×1` | 逐桶相同 |
| CWE-762 的 10 个桶 | `FreeNonHeap/BAD ×1` | 逐桶相同 |

**SAME 12 / CHANGED 11**。

- **没有一条新增落在好侧。** 十一个新增**全部**是坏侧。
- **没有丢真阳性。** 上一轮的 flow 63 仍是一条坏侧真阳性 ⇒ R345 的规则没被削弱。
- **同一个注册表的另一个家族没动**：CWE-762 的 10 个桶逐桶相同。

### 整个 CWE-761 家族的普查

抽样之外，还把**整个 CWE-761 家族**（591 个 shape × flow 桶，987 个文件）普查了
一遍，两侧逐桶比：

| | OLD | NEW |
| --- | --- | --- |
| 有发现的桶 | 504 | **528** |
| 沉默的桶 | 87 | **63** |

**SAME 567 / CHANGED 24**，**新增 24 条全部落在坏侧**（bad 24 / good 0 / other
0），**0 条删除**。变的 24 个桶正是本轮的两条流：**45** 与 **68**（每条流 12 个
桶）。

仍沉默的：**00**（全在一个文件里）与 **81**–**84**（虚方法经引用）——后者的形
状与本轮修的不是同一条。

### 模块套件与闸门

| | 结果 |
| --- | --- |
| `fathom-dfa` 套件（新侧） | 2458 找到 / 3 跳过 / **2452 成功 / 0 失败**（R345 是 2451 找到 / 2445 成功） |
| `fathom-dfa` 套件（旧侧） | 2458 找到 / 3 跳过 / 2448 成功 / **4 失败**——1 个矩阵回归方法 + 3 个新报告格，**其余逐条相同** |
| `fathom-main` 套件（两侧） | 105 找到 / 0 跳过 / **105 成功 / 0 失败** |
| mini-case 闸门 | 1018 例 0 失败；cases 984（as-expected **947** / known-gaps **30** / known-false-positives **7**） |
| 闸门基线 | 978 → **984**（+6 全是 as-expected；gap 与 FP 一个没动）⇒ 复跑 **GATE PASSED** |

### 没有跑的

- **没有跑全量语料**（只跑了 CWE-761 一个家族的普查，和 30 个文件的抽样）。其余
  家族没跑，**CWE-762 只抽了 10 个桶**（那个家族有 3641 个桶）。

## 遗留

- **CWE-761 的 81–84（虚方法经引用）仍然沉默**：它们的形状与本轮修的不是同一条。
- **「已推进」这个事实仍然是按**基名**记的**（`advancedVarsByFunction`）：两个
  不同的指针若基名相同，会并成一条。方向是**安全**的：并成一条只会让规则**少报**。
- **偏移本身没有建模**：本轮判的是「这个指针被推进过」，不是「它离起点多少个
  字节」。
- **净偏移没有建模**：`p = p + 1; p = p - 1;` 之后释放，指针**又回到起点**，但
  「推进过」这个事实还在 ⇒ 仍会报。要消掉它得记**净**偏移，不是记**发生过**。
