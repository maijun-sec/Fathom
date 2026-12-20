# R345：被调方推进了从形参里读出来的指针 ⇒ 释放的是缓冲区的一个偏移 ⇒ CWE-761

## 主题

CWE-761 是「释放的指针不在缓冲区起点」。本轮补的是**跨函数**的形状：调用方把
一块堆内存的**地址**交出去，被调方把指针**从形参里读出来**、**推进**它、再
**释放**它 ⇒ 释放的是调用方那块内存的一个**偏移**。

Juliet 的 CWE-761 家族正是这个形状（flow 63）：

- 坏侧 `badSink` 用**指针自己**走缓冲区（`for (; *data; data++)`），释放时指针
  已经不在起点；
- 好侧 `goodB2GSink` 用**下标**走缓冲区（`for (i = 0; i < strlen(data); i++)`），
  指针一动不动 ⇒ 释放的是**起点**。

该家族在旧引擎上有一批**整族沉默**的流：63/64（指针 / void 指针跨文件）、66
（数组跨文件）、67（结构体跨文件）、68（全局跨文件）、72/73/74（vector / list /
map 跨文件）。

## 形状（TAC 里已经有的东西）

本轮**没有改 IR**——所需的事实 TAC 全都带着（实测，`TacDump345`）：

坏侧（`CWE761_..._char_fixed_string_63b.c`）：

```
FN CWE761_..._63b_badSink | qualified=CWE761_..._63b_badSink
   PARAM dataPtr_0 type=char**
   Load | deref_0 = *(dataPtr_0)
   Assign | data_0 = deref_0
   ...
   BinaryOp | incdec_0 = data_0 + 1
   Assign | data_1 = incdec_0
   Call | call_1 = free_0(data_1)
```

好侧（同一个文件里）：

```
FN CWE761_..._63b_goodB2GSink | qualified=CWE761_..._63b_goodB2GSink
   PARAM dataPtr_0 type=char**
   Load | deref_0 = *(dataPtr_0)
   Assign | data_0 = deref_0
   ...
   BinaryOp | incdec_0 = i_1 + 1          <- 走的是下标，不是指针
   Assign | i_2 = incdec_0
   Call | call_5 = free_0(data_0)         <- 释放的是起点
```

★ 好侧**也**有一个 `incdec_0`——那是**循环计数器**。所以「这段代码里有没有
BinaryOp」**不是**判据；判据是**这个 BinaryOp 的基名是不是那个指针**。

## 根因（三处，缺一不可）

### 1. 共享读取器的指令清单漏了 `BinaryOp`（`ParamReads.targetOf`）

算术会留下一个**临时量**（`incdec_0`）。读取器问「这条指令定义了哪个变量」时，
答案里**没有它** ⇒ 临时量没有来源 ⇒ 取走它的 `data_1` 也没有来源 ⇒ **读
（`data_0`）与释放（`data_1`）永不相遇**，整个形状对不上。

这不是「规则的错」，是**共享读取器的缺口**：`BinaryOp` 也定义变量。补它**不是**
加特例——`Place`、`originOf`、`sinkArgOriginOf` 对 BinaryOp 的产出与「产出为
null」时的结果**相同**，而污点侧用的是**自己的** producer map ⇒ 不受影响。

### 2. 读取器不认识指针算术（`ParamReads.readOf`）

`p + 1` 的**来源**仍是 `p`——指针算术**保留来源**；**偏移是另一条独立事实**
（路径不变，位置变了）。读取器补了这一支：算术的结果类型是指针、算子是
PLUS/MINUS、来源是左操作数 ⇒ 来源沿算术传下去。

### 3. 释放被调方从形参里读出来的值时，只问种类不问偏移
（`FreeNonHeapChecker.reportContainerMismatches`）

「**种类**对不对」与「**位置**对不对」是**两个问题**：第一个没触发，**不是**第二个
不问的理由。种类不矛盾时，继续问偏移。

## 顺带修掉的一个误报：推进 0 步不是推进

`p = p + 0` **不是**推进——指针还在起点，释放它是**合法**的。旧判据只看「这个
变量被指针算术改过」，不看**步长** ⇒ 报「释放了推进过的指针」。

判据改成：

- **已知 0** ⇒ 不是推进（指针还在起点）；
- **已知非 0** ⇒ 是推进；
- **未知步长** ⇒ **是**推进（指针可能动过，规则要站在安全的一侧）。

两个常量由**两个读取器**读同一个形状：`isNonZeroConstant`（R339）与
`isZeroConstant`（R345）。元素形式（`&data[0]`）同样按这个规则判——那是**起点**。

## 修法

1. `ParamReads.targetOf`：补 `BinaryOp`（它也定义变量）。**不补 `UnaryOp`**——它
   产出的是值不是指针，没有读者问它。
2. `ParamReads.readOf`：补**指针算术**这一支（PLUS/MINUS + 结果类型是指针 +
   来源是左操作数）。
3. `FreeNonHeapChecker.reportContainerMismatches`：种类不矛盾时，接着问偏移问题
   （`offsetReleaseMessage`，落点在**被调方**的释放指令上，与该家族已能报的形状
   一致）。
4. `FreeNonHeapChecker`：推进的判据加上**步长**（`isZeroConstant`）。

## 测量

### 矩阵两侧 A/B（458 个半格 = 229 格 × 两态）

旧侧 = HEAD（R344）的引擎（`ParamReads` + `FreeNonHeapChecker`）编译进新树，
测试树两侧相同。

| | OLD | NEW |
| --- | --- | --- |
| `c761-r345-advanced-pointer-read-from-parameter-report` | 0 | **1**（落在 `sink`，产出者 `FreeNonHeap`） |
| `c761-r345-advanced-pointer-cross-file-report` | 0 | **1**（落在 `sink`） |
| `c761-r345-advanced-pointer-in-a-loop-report` | 0 | **1**（落在 `sink`） |
| `c761-r345-advance-by-zero-report` | 0 | **1**（落在 `sink`） |
| 四个安静半边 | 0 | 0 |
| 其余 450 个半格 | — | 逐格相同 |

**SAME 454 / CHANGED 4**，变的四个正是本轮的靶子。

四个安静半边各是一道门：**不推进**、**推进 0 步**、**用下标走缓冲区**、以及
**跨文件那格的同形状孪生**。

**旧侧跑矩阵回归：恰好 1 红** —— 三十一版那组新格在旧引擎上产出 0 条、钉住
1 条。新侧全绿。

### 语料两侧 A/B（18 个文件 / 10 个桶 / 1 个家族）

能动的家族：CWE-761（driver 的注册表是 `freeNonHeapOnly`）。抽样按
**shape × flow 铺开**：跨文件的指针 / void 指针 / 数组 / 结构体 / 全局 / 三种容器，
外加一个**同文件**的变体（`char_fixed_string_01`）做回归对照。

| 桶 | OLD | NEW |
| --- | --- | --- |
| `char_connect_socket_63` | 沉默 | **`FreeNonHeap/BAD ×1`** |
| `char_console_64` | 沉默 | **`FreeNonHeap/BAD ×1`** |
| `char_environment_66` | 沉默 | **`FreeNonHeap/BAD ×1`** |
| `char_file_67` | 沉默 | **`FreeNonHeap/BAD ×1`** |
| `wchar_t_connect_socket_72` | 沉默 | **`FreeNonHeap/BAD ×1`** |
| `wchar_t_console_73` | 沉默 | **`FreeNonHeap/BAD ×1`** |
| `wchar_t_environment_74` | 沉默 | **`FreeNonHeap/BAD ×1`** |
| `char_fixed_string_01`（同文件） | `FreeNonHeap/BAD ×1` | 逐桶相同 |
| `char_fixed_string_45`（静态全局，同文件） | 沉默 | 仍沉默（遗留） |
| `wchar_t_fixed_string_68`（全局跨文件） | 沉默 | 仍沉默（遗留） |

**SAME 3 / CHANGED 7**。

- **没有一条新增落在好侧。** 七个新增**全部**是坏侧。
- **没有丢真阳性。** `char_fixed_string_01`（本来就会报的同文件形状）逐桶相同。

### 整个 CWE-761 家族的普查

抽样之外，还把**整个 CWE-761 家族**（591 个 shape × flow 桶，987 个文件）普查了
一遍，两侧逐桶比：

| | OLD | NEW |
| --- | --- | --- |
| 有发现的桶 | 420 | **504** |
| 沉默的桶 | 171 | **87** |

**SAME 507 / CHANGED 84**，**新增 84 条全部落在坏侧**（bad 84 / good 0 / other
0），**0 条删除**。变的 84 个桶正是本轮的七条流：63、64、66、67、72、73、74
（每条流 12 个桶）。

仍沉默的：**00**（全在一个文件里）、**45**（静态全局）、**68**（全局变量跨
文件）、**81**–**84**（虚方法经引用）——它们的形状与本轮修的不是同一条。

### 整个 CWE-415 家族的普查（共享读取器的另一个消费者）

`ParamReads` 是**共享**读取器，重复释放侧也读它（`DoubleFreeChecker` 用
`declaredNames` / `targetOf`）。所以把**整个 CWE-415 家族**（985 个桶，1730 个
文件）也普查了一遍，两侧逐桶比：

**SAME 985 / CHANGED 0** —— 共享读取器的改动**没有**动重复释放规则。

### 模块套件与闸门

| | 结果 |
| --- | --- |
| `fathom-dfa` 套件（新侧） | 2451 找到 / 3 跳过 / **2445 成功 / 0 失败**（R344 是 2442 找到 / 2436 成功） |
| `fathom-dfa` 套件（旧侧） | 2451 找到 / 3 跳过 / 2440 成功 / **5 失败**——1 个矩阵回归方法 + 4 个新报告格，**其余逐条相同** |
| `fathom-main` 套件（两侧） | 105 找到 / 0 跳过 / **105 成功 / 0 失败** |
| mini-case 闸门 | 1012 例 0 失败；cases 978（as-expected **941** / known-gaps **30** / known-false-positives **7**） |
| 闸门基线 | 970 → **978**（+8 全是 as-expected；gap 与 FP 一个没动）⇒ 复跑 **GATE PASSED** |

### 没有跑的

- **没有跑全量语料**（只跑了 CWE-761 与 CWE-415 两个家族的普查，和 18 个文件的
  抽样）。其余家族没跑。

## 遗留

- **CWE-761 还有几条流沉默**：`45`（静态全局，同文件）、`68`（全局变量跨文件）、
  `81`–`84`（虚方法经引用）。它们的形状与本轮修的不是同一条 ⇒ 单独看。
- **「推进过」这个事实仍然是按**基名**记的**（`advancedVarsByFunction`）：两个
  不同的指针若基名相同，会并成一条。方向是**安全**的：并成一条只会让规则**少报**。
- **偏移本身没有建模**：本轮判的是「这个指针被推进过」，不是「它离起点多少个
  字节」。要判后者就得把步长一路带下来。
- **净偏移没有建模**：`p = p + 1; p = p - 1;` 之后释放，指针**又回到起点**，但
  「推进过」这个事实还在 ⇒ 仍会报。要消掉它得记**净**偏移，不是记**发生过**。
