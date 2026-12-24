# R362：自由侧——**构造函数用 `this->field = ...` 写成员时，成员的分配种类要能到达释放点**

## 缺口

R361 补的是「构造函数用**普通写法**（`data = d;`）写成员」。R362 换一种写法：
**显式成员写**（`this->data = ...;`）。

```cpp
namespace CWE762_..._calloc_delete_01 {
class BadClass {
    char *name;
public:
    BadClass(char *name) {
        this->name = (char *)calloc(strlen(name) + 1, sizeof(char));  // 显式写法
    }
    ~BadClass() {
        delete name;                                                  // 缺陷：delete 释放 calloc 的缓冲区
    }
};
}
```

探针实测（自由侧注册表 `DefaultCheckerRegistry.freeNonHeapOnly()`，逐桶判定）：
CWE-762 **流 01 的 12 个桶全部沉默**（74 个桶里，其余 62 个都有坏侧命中）。

## 根因：**字段名不在任何变量名里**

用 TAC 探针（`tmp/r362/probe/TacDump362.java`，打印每个函数的指令、类型与类字段键）读真实形状：

```
FUNC BadClass | class=BadClass | ctorField=null
  call_1 = calloc_0(binop_0, 1)
  cast_0 = (char*) call_1
  load_0 = *("this")
  // field name: ordinal 0
  field_assign_name_0 = insertvalue load_0, cast_0, 0
      insertvalue aggregateType=struct BadClass{char* name} valueType=char* indices=[0]
  *("this") = field_assign_name_0
FUNC ~BadClass | class=BadClass | ctorField=null
  delete name_0
```

两个事实合起来解释了一切：

1. **显式写法不是一次赋值。** `this->name = x` 被前端降成 **insertvalue**：聚合体是
   接收者，值是要写进去的东西，**索引说明是哪个字段**。字段的**名字不在任何变量名里**
   —— 它在**聚合体类型的字段名表**里（`struct BadClass{char* name}`）。
2. **构造函数因此没有类字段键。** R450 认构造函数，靠的是「一次 Assign，源是构造函数的
   第一个形参」。这个形状没有那种 Assign ⇒ `ctorFirstAssignField` 一直是 **null** ⇒
   析构函数「持有字段却不知道它是字段」⇒ 字段的分配种类到不了释放点 ⇒ 整族沉默。

对照 R361 的形状（`delete[] data` 是 `Free` 指令、`data = d` 是普通 Assign），
两处差别都在**指令的形状**上，不在源码的写法上。

## 改法（3 个文件）

### 1. `fathom-tac/.../translate/DeclarationTranslator.java`（前端）

新增 `r362ExplicitCtorField(fn, className)`：**当普通 Assign 那条路没命中时**，在构造函数里
找**显式写法**的字段写。三个事实必须同时成立，缺一不可：

| 事实 | 怎么判 | 为什么必须是它 |
| --- | --- | --- |
| 聚合体是**接收者** | 聚合体的定义是 `Load`，且地址是 `"this"` | 否则 `other.field = x` 会被当成自己的字段 |
| 聚合体的**类型属于这个类** | `Struct` 的类型名等于类名 | 否则别的类的字段会被算进来 |
| **索引**在范围内 | `indices[0] < fieldNames.size()` | 索引说明是哪个字段 |

命中后：`fn.setCtorFirstAssignField(fieldName)`、把类名与字段名记进
`ctx.recordCtorFirstAssignField`（析构函数靠它拿到规范字段名），并给 insertvalue 的
**目标**打上类字段键 `ClassName.fieldName`。

> 顺序：**普通 Assign 优先，显式写法兜底**。R360/R361 的形状（`data = d;` +
> `data = calloc(...)`）走的是原来的路，不受影响。

### 2. `fathom-tac/.../ir/TacProgram.java`（前端）

`IR_VERSION` `r361` → **`r362`**：类字段键表的内容变了 ⇒ 缓存键必须跟着变。

### 3. `fathom-dfa/.../checkers/memory/FreeNonHeapChecker.java` + 新增
`fathom-dfa/.../analyze/ClassFieldWrites.java`（分析侧）

「构造函数把什么写进了字段」这个问题有两个形状（Assign / InsertValue），**一个形状一个
读取器**：新建共享读取器 `io.github.maijunsec.fathom.dfa.analyze.ClassFieldWrites.of(fn)`，两个形状都在
里面读；自由侧改用它，不再自己扫一遍 Assign。

## 测量

### 形状探针（6 个形状，新旧侧对照）

| 用例 | 形状 | 旧侧 | 新侧 |
| --- | --- | --- | --- |
| `r361_ctor_alloc_member` | R361 的形状（普通写法 + `delete[]`） | 1 | 1 |
| `r361_ctor_new_array_member` | R361 的安静孪生 | 0 | 0 |
| `r362_explicit_calloc_delete_array` | **显式写法 + calloc + `delete[]`** | **0** | **1** |
| `r362_explicit_calloc_free` | 同上，但按分配方式释放 | 0 | 0 |
| `r362_explicit_new_array_delete` | **显式写法 + `new[]` + `delete`** | **0** | **1** |
| `r362_explicit_new_array_delete_array` | 同上，但按分配方式释放 | 0 | 0 |

⇒ **SAME 4 / CHANGED 2**，变的正是两个新形状；发现落在析构函数上
（`~Box/Box::~Box`，消息 `delete/delete[] called on non-heap (malloc/calloc) pointer: data`
与 `delete (no []) called on new[] allocation: data`）。

### 矩阵（`MATRIX_CELLS` 262 → **264**）

新增 2 格（安静半边 = 报告半边的**同形状孪生**：同一行显式写法，只改释放方式）：

| 格 | 形状 | 安静孪生 |
| --- | --- | --- |
| `c762-r362-explicit-member` | 成员是 `calloc` 的缓冲区，析构里 `delete[]` | 析构里 `free()` |
| `c762-r362-explicit-member-new-array` | 成员是 `new[]` 数组，析构里 `delete` | 析构里 `delete[]` |

矩阵 A/B（两侧共用同一棵测试树，旧侧 = HEAD 的前端 + 引擎）：

```
cells: 544
SAME 542 / CHANGED 2
  c762-r362-explicit-member-report            OLD=0   NEW=1 | ~Box/FreeNonHeap
  c762-r362-explicit-member-new-array-report  OLD=0   NEW=1 | ~Box/FreeNonHeap
```

变的正是两个**报告半边**；两个安静半边两侧都是 0 ⇒ **没有新误报**，其余 542 个半格
逐位相同 ⇒ **没有回退**。

### 语料 A/B（自由侧，逐桶）

| 家族 | 流 | 桶 | SAME | CHANGED | 新增坏侧 | 新增好侧 | 新增其它 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| CWE-762 | **01**（靶子） | 74 | 62 | **12** | 0 | 0 | **12** |
| CWE-762 | 83, 84 | 160 | **160** | 0 | 0 | 0 | 0 |
| CWE-761 | 01, 17, 41, 54, 81, 82, 83, 84 | 96 | **96** | 0 | 0 | 0 | 0 |
| CWE-590 | 81, 82 | 134 | **134** | 0 | 0 | 0 | 0 |

靶子流：旧侧 12 个桶**全部沉默**，新侧各报出 1 条发现。其余 390 个桶**逐位相同**
⇒ **零位移**。

### 污点侧抽样（前端改了 ⇒ 必测）

前端动的是 R450 的类字段机制，而**污点侧读的是同一份 TAC** ⇒ 挂污点检查器的 6 个家族
各抽 20 个文件：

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

两侧共用同一棵测试树；旧侧 = HEAD 的**前端 + 引擎**（R361）编进新侧测试树，新侧 = 工作树：

| 套件 | 旧侧（HEAD=R361） | 新侧 |
| --- | --- | --- |
| fathom-dfa | 2550 found / 3 skipped / 2541 successful / **3 failed** | 2550 found / 3 skipped / 2544 successful / **0 failed** |
| fathom-main | 105 found / 0 skipped / 105 successful / **0 failed** | 105 found / 0 skipped / 105 successful / **0 failed** |

旧侧那 3 条红**正是本轮新加的东西**：矩阵回归方法
（`theFortyNinthEditionCellsAreGreen`）+ 两个新报告格
（`c762-r362-explicit-member-report`、`c762-r362-explicit-member-new-array-report`）
⇒ **旧侧在新用例上红**。两个安静半边在旧侧也是绿的 ⇒ 新加的两格**有鉴别力**。

闸门：1094 例 0 失败；cases 1056 → **1060**、as-expected 1023 → **1027**、
known-gaps 26 不变、known-false-positives 7 不变 ⇒ **GATE PASSED**
（`--update-baseline` 后复核，套件绿且无位移）。

## 遗留（本轮量出来的下一个缺口）

**这 12 条发现落在 `~BadClass` 上，而归属层不认它们。**

CWE-590 的类名带家族前缀（`CWE590_..._81_bad`），R298 的 qualified-name 归属因此能命中；
CWE-762 的类名是 **`BadClass`**（不带任何家族前缀），析构函数的 qualified name 是
`namespace::~BadClass` ⇒ 既不匹配坏侧的名字展开，也不匹配好侧的 ⇒ 12 个桶在 runner
口径下**仍是漏报**。

⇒ 引擎层已经报出了缺陷（12 条真实发现，好侧 0 条新增），但**归属层**要单独一轮：
按桶把「本桶文件里定义过的类的析构函数名」并进名字集合，并且**坏侧与好侧分开**
（`~BadClass` 归坏侧、`~GoodClass` 归好侧）。这属于 runner 改动，按纪律单独测。
