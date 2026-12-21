# R361：自由侧——**析构函数用 `delete`/`delete[]` 释放类成员时，成员的分配种类要能到达释放点**

## 缺口

R360 补的是「CWE-761 的析构释放」：构造函数存下**调用方给的指针**，析构函数释放它。
R361 的靶子换了一个家族、换了一种分配：**构造函数自己分配、析构函数释放**。

```cpp
namespace CWE762_..._83 {
class CWE762_..._83_bad {
  char *data;
public:
  CWE762_..._83_bad();
  ~CWE762_..._83_bad();
};
CWE762_..._83_bad::CWE762_..._83_bad() {
  data = (char *)malloc(100 * sizeof(char));   // 构造函数自己分配
}
CWE762_..._83_bad::~CWE762_..._83_bad() {
  delete [] data;                                // 缺陷：delete[] 释放 malloc 的缓冲区
}
}
```

探针实测（自由侧注册表 `DefaultCheckerRegistry.freeNonHeapOnly()`，逐桶判定）：
CWE-762 的**流 83 / 84**（各 74 桶）**整族沉默**——0 条发现。

## 先普查，再挑靶子

按 AGENTS.md 的纪律，「一个家族整族沉默」有可能是**归属层坏了**，不是引擎坏了。
所以本轮先做**自由侧逐桶普查**（每桶一次分析，按 runner 的 `countFile` 口径判定
BAD / GOOD / OTHER），再决定改哪里：

| 家族 | 桶 | 全坏侧命中 | 全沉默 | 好侧误报 |
| --- | --- | --- | --- | --- |
| CWE-761 | 576 | 576 | 0 | 0 |
| CWE-762 | 3564 | 3330 | **160** | **74** |
| CWE-590 | 2680 | 1794 | **886** | 0 |

⇒ CWE-761 在自由侧**已经饱和**（全桶坏侧命中，0 沉默、0 误报），没有缺口。
CWE-762 的 160 个沉默桶集中在**流 01（12）/ 83（74）/ 84（74）**，与 R360 的
「构造/析构」形状同源 ⇒ 选流 83/84 做靶子。
CWE-590 的 886 个沉默桶是另一类缺口（指针的种类应当是**被指向对象**的种类），
与本轮的「成员种类到释放点」不同源，留作后续（见「遗留」）。

> 口径：普查用 `Files.walk` **递归**遍历家族目录（`s01`/`s04` 等子目录里的文件
> 也算桶）；归属层与 runner 的 `countFile` 一致——**裸名或限定名任一命中**即算
> BAD/GOOD（原先只看限定名，把 C++ 命名空间里的短名 `bad`/`badSink` 误判成 OTHER，
> 造成 CWE-761 的 6 条「OTHER」误报；修正后归为坏侧命中）。

## 根因：**释放指令不在类字段的扫描清单里**

R450 的 class-field 机制（`DeclarationTranslator.r450TagMatchingFieldVarInOperands` /
`r450TagFieldVarInOperands`）给「带着成员穿过指令的操作数」打上类字段键
（`Box.data`）。但这两条扫描**只认操作数携带型指令**（Assign / Load / Call / Store …），
**释放指令 `TacInstruction.Free` 不在其列** ⇒ 析构函数里 `delete[] data` 的那个
`data` 拿不到类字段键。

⇒ 析构函数**持有**这个字段，却**不知道**它 ⇒ 字段的分配种类到不了释放点 ⇒ 释放点
在被判定之前就被跳过 ⇒ 整族沉默。

第二个缺口在构造函数：**只有第一次写**带键。

```
/* 构造 */
data_0 = d_0          // classFieldKey: Box.data      ← 有键
call_0 = calloc_0(100, 1)
cast_0 = (char*) call_0
data_1 = cast_0       // R361 前：无键（匿名）        ← 决定字段装什么的正是这次写
```

构造函数把调用方的指针存下来、然后用**自己的分配**覆盖掉字段——决定「字段现在装的是
什么」的那次写**恰好是匿名的** ⇒ 分析只看得到第一次写。

用类字段键探针（`ClassKeysProbe361`，直接打印每个函数的 `classFieldKeys()`）逐形状对比：

| 形状 | 构造函数的键 | 析构/释放函数的键 |
| --- | --- | --- |
| CWE-761（`free(data)`，Call 形式） | `Box.data` | `Box.data` ✔ |
| **CWE-762（`delete[] data`，Free 形式）** | `Box.data` | **无** ✘ |
| `this->data = d`（insertvalue 形式） | **无** ✘ | — |

⇒ 一眼看出两处缺口：**释放指令不在扫描清单** + **构造函数只给第一次写带键**。

## 改法（3 个文件）

### 1. `fathom-tac/.../translate/DeclarationTranslator.java`（前端）

* 两个打标器各加一个 `Free` 分支（`fr.operand()`）⇒ **释放的指针也是「带着成员穿过
  指令的操作数」**。
* 新增 `r450TagCtorFieldWrites(fn, fieldName, classFieldKey)`：给构造函数里
  **每一个**同名字段版本（`data_0`、`data_1` …）打上同一个类字段键——它们是同一个
  对象的同一个成员。

### 2. `fathom-tac/.../ir/TacProgram.java`（前端）

`IR_VERSION` `r322` → **`r361`**：类字段键表的内容变了 ⇒ 缓存键必须跟着变
（与 R288 / R296 的先例一致）。

### 3. `fathom-dfa/.../checkers/memory/FreeNonHeapChecker.java`（分析侧）

* `classFieldWritesByFunction` 的值从 `String` 改成 `List<String>`：**每次写都记**
  （R360 只记第一次）。
* `resolveKinds()` 对每次写各解析一个种类 ⇒ 字段的种类是**集合**；集合不只一种 ⇒
  **不判定**（宁可沉默，不可误报——与文件作用域变量的纪律一致）。

> 集合语义与 R360 的「两个构造函数不一致 ⇒ 不判定」是同一条纪律的延伸：现在同
> 一个构造函数的**两次写**也会形成集合。

## 测量

### 形状探针（6 个形状）

```
r361_ctor_alloc_member        OLD=0  NEW=1   (~Box: delete/delete[] called on non-heap (malloc/calloc) pointer: data)
r361_ctor_new_array_member    OLD=0  NEW=1   (~Box: delete (no []) called on new[] allocation: data)
r361_a_report                 OLD=1  NEW=1
r361_a_quiet                  OLD=0  NEW=0
r361_b_report                 OLD=1  NEW=1
r361_b_quiet                  OLD=0  NEW=0
r360_f3_class_member          OLD=1  NEW=1   (R360 形状未回退)
```

⇒ **SAME 4 / CHANGED 2**，变的正是两个新形状，其余（含 R360 的形状）逐位相同。

### 矩阵（`MATRIX_CELLS` 260 → **262**）

新增 2 格（安静半边 = 报告半边的**同形状孪生**：成员按它自己的分配方式被释放）：

| 格 | 形状 | 安静孪生 |
| --- | --- | --- |
| `c762-r361-ctor-alloc-member` | 成员是 `calloc` 的缓冲区，析构里 `delete[]` | 析构里 `free()` |
| `c762-r361-ctor-new-array-member` | 成员是 `new[]` 数组，析构里 `delete` | 析构里 `delete[]` |

矩阵 A/B（两侧共用同一棵测试树，旧侧 = HEAD 的引擎）：

```
cells: 540
SAME 538 / CHANGED 2
  c762-r361-ctor-alloc-member-report        OLD=0   NEW=1 | ~Box/FreeNonHeap
  c762-r361-ctor-new-array-member-report    OLD=0   NEW=1 | ~Box/FreeNonHeap
```

变的正是两个**报告半边**；两个安静半边两侧都是 0 ⇒ **没有新误报**，其余 538 个半格
逐位相同 ⇒ **没有回退**。矩阵格同时把发现**落在析构函数 `~Box` 上**钉住。

### 语料 A/B（挂自由侧检查器的家族）

按桶比较（每桶一次分析，逐桶打印 BAD/GOOD/OTHER，两侧逐桶对齐）：

| 家族 | 流 | 桶 | SAME | CHANGED | 新增坏侧 | 新增好侧 | 新增其它 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| CWE-762 | **83, 84**（靶子） | 148 | 0 | **148** | **148** | 0 | 0 |
| CWE-762 | 01, 82 | 160 | **160** | 0 | 0 | 0 | 0 |
| CWE-761 | 01, 17, 41, 54, 81, 82, 83, 84 | 96 | **96** | 0 | 0 | 0 | 0 |
| CWE-590 | 81, 82 | 134 | **134** | 0 | 0 | 0 | 0 |

靶子流：旧侧 148 个桶**全部沉默**，新侧 148 个桶**各报出 1 条坏侧发现**，好侧 0 条新增
⇒ 纯增益。其余 390 个桶**逐位相同** ⇒ **零位移**。

> 口径修正：首轮「CWE-762 的 01,82」只报了 74 桶（流号 `01` 被 PowerShell 的
> 逗号列表拆成数组吞掉）⇒ 用带引号的流列表 `"01,82"` 重跑得 160 桶全 SAME。**桶数
> 必须与普查的逐流桶数对齐**，不一致就是传参或过滤出错，结论作废重跑。

### 污点侧抽样（前端改了 ⇒ 污点侧也要验位移）

R361 动了前端的 R450 打标机制 ⇒ 挂污点检查器的 6 个家族各抽 20 个文件：

| 家族 | 文件 | SAME | CHANGED | 新增坏侧 | 新增好侧 |
| --- | --- | --- | --- | --- | --- |
| CWE-78 | 20 | **20** | 0 | 0 | 0 |
| CWE-134 | 20 | **20** | 0 | 0 | 0 |
| CWE-36 | 20 | **20** | 0 | 0 | 0 |
| CWE-23 | 20 | **20** | 0 | 0 | 0 |
| CWE-114 | 20 | **20** | 0 | 0 | 0 |
| CWE-90 | 20 | **20** | 0 | 0 | 0 |

⇒ 六个家族**零位移**。

### 模块套件与闸门

两侧共用同一棵测试树；旧侧 = HEAD 的**前端 + 引擎**（R360）编进新侧测试树，新侧 = 工作树：

| 套件 | 旧侧（HEAD=R360） | 新侧 |
| --- | --- | --- |
| fathom-dfa | 2545 found / 3 skipped / 2536 successful / **3 failed** | 2545 found / 3 skipped / 2539 successful / **0 failed** |
| fathom-main | 105 found / 0 skipped / 105 successful / **0 failed** | 105 found / 0 skipped / 105 successful / **0 failed** |

旧侧那 3 条红**正是本轮新加的东西**：矩阵回归方法
（`theFortyEighthEditionCellsAreGreen`）+ 两个新报告格
（`c762-r361-ctor-alloc-member-report`、`c762-r361-ctor-new-array-member-report`）
⇒ **旧侧在新用例上红**。两个安静半边在旧侧也是绿的 ⇒ 新加的两格**有鉴别力**。

闸门：1090 例 0 失败；cases 1052 → **1056**、as-expected 1019 → **1023**、
known-gaps 26 不变、known-false-positives 7 不变 ⇒ **GATE PASSED**
（`--update-baseline` 后复核，套件绿且无位移）。

## 遗留

1. **CWE-590 的 886 个沉默桶**：指针的种类应当是**被指向对象**的种类
   （`p = &x` ⇒ `x` 是局部 ⇒ `STACK`）。两种来源仍缺：
   * **块作用域 static 的标量**在 TAC 里**没有任何标记** ⇒ 前端 IR 缺口；
   * **placement new** 降成了普通 `new` ⇒ 另一个前端 IR 缺口。
2. **CWE-762 流 82 的 74 个好侧误报**（false positive）尚未定位。
3. **CWE-762 流 01 的 12 个桶**：`this->name = (char*)malloc(...)` 的 insertvalue 写法，
   构造侧拿不到类字段键 ⇒ 同形状仍沉默。
4. **析构函数释放别的同名局部变量时会被按名字误打键**——名字匹配纪律的固有风险。
