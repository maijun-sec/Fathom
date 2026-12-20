# R340：位置不是值（C++ `delete` 的重复释放被一条「按值索引的状态表」吃掉了）

日期：2026-12-19
上一轮：R339（`76aef09`）

## 主题

CWE-415「重复释放」。C 形状（`free(p); free(p);`）一直能报；C++ 形状
（`delete p; delete p;`）**一条都不报**。本轮把 C++ 形状变成能报，并且顺手修掉
三个「`new` 这个 C++ 表达式，分析侧完全不认识」的问题。

本轮的根因不在规则、不在检查器，而在**框架的一行数据结构**：DFA 的每指令状态表
用**指令的值**做键，而 TAC 的指令是 record —— 于是同一个函数里的两次
`delete p` 是**同一个值**，也就**共用一个状态**。检查器问「我现在站在哪条指令
上？」，得到的永远是第一条。

## 起点：C 能报、C++ 不能报

对照实验（`doubleFreeOnly` 注册表，同一份语料）：

| 形状 | TAC | 结果 |
| --- | --- | --- |
| C：`free(data)` ×2 | `Call :: call free_0:void(data_2) [target=call_3]` / `… [target=call_4]` | **报出** |
| C++：`delete data` ×2 | `Free :: delete data_2` ×2 | **沉默** |

C++ 侧的 TAC（`new_delete_int64_t_01.cpp` 的 `bad()`）：

```
entry:
  Cast   :: cast_0:int* = cast(0:int)
  Assign :: data_1:longlong* = cast_0:int*
  Alloc  :: alloc_0 = new int64_t()
  Assign :: data_2:longlong* = alloc_0:longlong*
  Free   :: delete data_2          ← 第一次释放
  Free   :: delete data_2          ← 第二次释放
```

两条 `Free` 的 record 完全一样：`Free(operand=data_2, arrayForm=false)`。

## 根因：状态表按值索引，位置被合并了

`DfaFunctionState` 用 `Map<TacInstruction, DfaState>` 缓存每指令状态。指令是
record ⇒ `equals` 是**按值**的 ⇒ 两条相等的 `Free` 是**同一个键** ⇒
`stateFor(ins)` 给两条释放返回**同一个** `DfaState` ⇒ 引擎第二次访问第二条
释放时，`s.instruction()` 仍然是**第一条**。

临时插桩把每一步都打出来，根因一目了然：

```
[DBG] checkFree fn=bad ins=delete data_2 tv=data_2 place=Place[root=data_2, path=param]
[DBG]   site=delete data_2 self=true  earlier=false samePlace=false sameObject=true realloc=false nulled=false excl=false
[DBG]   site=delete data_2 self=false earlier=false samePlace=false sameObject=true realloc=false nulled=false excl=false
[DBG] checkFree fn=bad ins=delete data_2 ...      ← 第二次访问，ins 仍然是第一条
[DBG]   site=delete data_2 self=true  earlier=false ...
[DBG]   site=delete data_2 self=false earlier=false ...
```

`self=true` 出现在两次 ⇒ 引擎两次都站在第一条释放上。`isEarlier` 于是永远为假
（第一条不是第二条的「之前」），`checkFree` 永远看不到「第二次释放」。

**C 形状为什么没事？** 因为两条 `free(data)` 的 record 不相等：它们的**临时名
不同**（`call_3` 对 `call_4`）。也就是说 C 形状能报**靠的是一个偶然** ——
builder 恰好给每个调用点一个新的 target 临时名。这和 R339 在自由侧发现的
「同名临时量互相覆盖」是同一族事故：**两个位置靠值相等被合并，而值相等这件事
不该由 builder 的命名习惯决定。**

## 三处修改

### A. 每指令状态按**身份**索引（`DfaFunctionState`）

状态属于函数里的一个**位置**，不属于一个值。`stateFor` 只有一个调用方 ——
引擎按位置遍历函数体的那个循环 —— 所以把表换成身份键（`IdentityHashMap`）
是正确的，而且不改变任何调用约定。

> 顺带修掉的是一整类隐患，不只是 `Free`：任何两条打印相同的指令
> （两个 `Nop`、两个 `Return`、两个同形 `Branch`）原本都共用一个状态。

### B. `new` 进堆模型（`PointsToEngine`）

TAC builder 把 `p = new T` 降成一条 `Alloc` 指令加一条赋值。指向分析引擎
**不认识 `Alloc`** ⇒ `new` 出来的对象从来不在堆模型里 ⇒ 释放侧问
「这个指针是哪个堆块？」得到「不知道」。补上转移规则后，`new` 与 `malloc`
一样有自己的分配点。

### C + D. 一个形状一个读取器（`MemoryOps`）

`MemoryOps` 有两个问题叠在一起：

1. `isAllocationSource`（「这个值是分配来的吗？」）只认**调用**形式
   （`malloc`），不认 `Alloc`。于是「两次释放之间有没有重新分配？」对
   `new` 的回答是「没有」—— 而 `new` 夹在两次 `delete` 中间**就是**新一代。
   不修这一条，A 会把「两次释放同一个块」误报成「重复释放」。
2. `MemoryOps.targetOf`（「这条指令定义了哪个变量？」）只认三种指令，
   而 `ParamReads.targetOf` 认九种 —— **同一形状，两个答案**。`Alloc` 在
   前者不在后者，于是 `definingInstruction` 根本找不到 `new` 出来的那个
   变量，1 的修复也落不了地。

修法是让 `MemoryOps.targetOf` **委托**给 `ParamReads.targetOf`：一个形状一个
读取器。`MemoryOps` 本来就已经 import 了 `ParamReads`。

## 测量

### 矩阵两侧 A/B（428 个半格）

旧侧 = HEAD 的引擎编译进新树（`DfaFunctionState` / `MemoryOps` /
`PointsToEngine` 三个 class），测试树两侧相同。逐格读，一个格子一条。

| | OLD | NEW |
| --- | --- | --- |
| `c415-r340-delete-same-pointer-report` | 0 | **1** |
| `c415-r340-delete-copy-of-new-report` | 0 | **1** |
| `c415-r340-delete-same-pointer-quiet` | **1**（误报） | 0 |
| 其余 425 个半格 | — | 逐格相同 |

**SAME 425 / CHANGED 3**，变的三个正是本轮的靶子。

值得单独说的是第三行：旧侧在「两次释放之间重新 `new`」这个形状上**报了
误报** —— 因为旧侧的 `isAllocationSource` 不认 `new`，「两次释放之间有没有
重新分配？」被答成「没有」。修复 C/D 之后这个误报消失。

### 语料两侧 A/B（19 个文件 / 17 个桶 / 6 个家族）

能动的家族（按各家族 driver 自己的注册表）：CWE-415（`doubleFreeOnly`）、
CWE-401 与 CWE-404（`memoryLeakOnly`）、CWE-590 / CWE-762 / CWE-761
（`freeNonHeapOnly`）。抽样按 **shape × flow 铺开**，不是取文件名字典序的前 N。

| 桶 | OLD | NEW |
| --- | --- | --- |
| CWE-415 `new_delete_int64_t_01` | 沉默 | **DoubleFree/BAD ×1** |
| CWE-415 `new_delete_char_01` | 沉默 | **DoubleFree/BAD ×1** |
| CWE-415 `new_delete_class_01` | 沉默 | **DoubleFree/BAD ×1** |
| CWE-415 `new_delete_array_char_01` | FreeNonHeap/BAD ×1 | DoubleFree/BAD ×1 + FreeNonHeap/BAD ×1 |
| 其余 13 个桶 | — | 逐条相同 |

**SAME 12 / CHANGED 4。** 四条新增全部落在**坏侧函数**上（`/BAD`），
**好侧 0 条新增**；原有的 `FreeNonHeap` 真阳性一条没丢。C 形状
（`malloc_free_char_01`）、泄漏家族（`new_array_int64_t_01` / `new_char_01` /
`char_malloc_01`）、`open_fclose_01`、`calloc_delete_00`、`new_free_char_01`、
`char_file_17`、`char_connect_socket_01` 全部逐条相同。

`no_copy_const_00` 仍然沉默 —— 那是类成员形状，属 R343 的靶子。

### 模块套件与闸门

| 套件 | 结果 |
| --- | --- |
| `fathom-dfa`（快照，逐测试类扫描，排除 Juliet corpus runner） | **2416 找到 / 3 跳过 / 2410 成功 / 0 失败** |
| `fathom-main` | **105 找到 / 0 跳过 / 105 成功 / 0 失败** |
| mini-case 闸门（`r270_mini_case_gate.py`） | suite 982 例、0 失败；基线 **944 → 948**（+4 全 as-expected，known-gaps 30、known-false-positives 7 不变）⇒ **GATE PASSED** |

R339 的 `fathom-dfa` 是 2405 成功，本轮多出的 5 条正是新增的 4 个矩阵用例加
1 个断言方法。

### 没有跑的

- **没有跑全量语料。** 抽样 19 个文件，覆盖会动的 6 个家族。
- **没有跑 `fathom-main` 的完整语料 driver。**

## 遗留

- **`no_copy_const`（类成员形状）本轮没解决。** 缺的是「成员写带字段名」和
  「隐式拷贝构造」两件事，属 IR 层，留在 R343。
- **CWE-415 的 class 变体（flow 81–84）同样没解决**，同上。
- **顺序判定仍是一层调用图。** R315 的多级共同祖先在 `FileScopeReleases`
  里，本轮没动。
- **`Free` 的 record 仍然没有位置信息。** 本轮是在**消费侧**（状态表）解决
  的；IR 侧若给释放点带上位置（例如源行），「同一函数内两次释放」这件事
  就可以在 TAC 层直接看见，不用依赖身份键。
