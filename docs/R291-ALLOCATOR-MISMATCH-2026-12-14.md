# R291 — CWE-762：分配器与释放例程必须配对

> 目标：把 Juliet CWE-762（Mismatched Memory Management Routines）从
> **TP 1320 / FN 4772** 拉到接近饱和，且**不产生任何误报**。

---

## 1. 缺口定位（实测，不是推理）

R290 语料跑完后，CWE-762 是唯一一个**分类全漏**的家族：

| 指标 | R290 基线 |
|---|---|
| Files total | 6092 |
| TP (bad found) | 1320 |
| FP (good flagged) | 0 |
| FN (bad missed) | 4772 |

按形状（`<释放形式>_<类型>_<分配器>`）拆开，4772 条漏报分成三块：

| 形状族 | 文件数 | FN | 根因 |
|---|---|---|---|
| `new_delete_array_*` / `new_array_delete_*`（28 个形状） | 1960 | **1960** | `delete` / `delete[]` 的括号在 IR 里被丢掉 |
| `delete_*_{malloc,calloc,realloc}` / `strdup_delete_*`（28 个形状） | 2016 | ~1150 | 分配在 `bad()`、释放在 `badSink()`，跨函数 |
| `new_free_*` / `new_array_free_*`（14 个形状） | 980 | ~672 | 同上（`new` 的指针被 `free()`） |
| 类字段形状（`calloc_delete_01_bad.cpp` 等） | 24 | 24 | 构造/析构配对（**本轮未做**） |

两处根因都在 IR 边界上，不在分析逻辑里：

### 根因 A：`delete` 与 `delete[]` 被压成同一条指令

`ExpressionTranslator.translateDelete` 只发一条 `TacInstruction.Free(target)`，
`de.isArray()` 从来没有读过。而 C++ 里 `delete` 和 `delete[]` 只能配对释放
各自形态的内存：

```
new char;        delete   p;   // 正确
new char;        delete[] p;   // 不匹配（本轮之前看不见）
new char[100];   delete[] p;   // 正确
new char[100];   delete   p;   // 不匹配（本轮之前看不见）
```

`FreeNonHeapChecker` 的 R84 注释把这件事写得很明白：
「`Free` on a `NEW` / `NEW_ARRAY` pointer is ambiguous … R84 does **not** flag
this case — the source-level distinction is lost at the IR boundary」。
R84 的选择在当时是对的（宁可漏报也不误报），但缺口从此被固定下来。

另外还有一处：**数组分配的形式也没有被记录**。`TacInstruction.Alloc` 的
`typeName` 对 `new char[100]` 拼的是 `"char[100]"`，而检查器判断数组形态用的是
`typeName.endsWith("[]")` —— 这个条件**永远不成立**，所以每一个
`new T[N]` 都被标成了标量 `NEW`。

### 根因 B：跨函数的分配种类不传播

被调方拿到一个指针时，它无法知道这个指针是谁分配的（形参默认 `UNKNOWN`），
所以 `delete` 一个 `malloc` 来的指针这种错配，只有在**分配与释放在同一个函数
里**才能看见。

而 Juliet CWE-762 的主流形状恰恰是跨函数的：

```cpp
static void badSink(char * data) { delete data; }      /* 释放 */
void bad() {
    char * data = (char *)malloc(100 * sizeof(char));   /* 分配 */
    badSink(data);
}
```

`FreeNonHeapChecker` 里其实**已经有**一套跨函数机制（R384 的
`pendingCalleeParamKinds`），但它当年是为 CWE-590（释放非堆内存）建的，
在两处显式跳过了堆分配：

```java
if (ak == AllocKind.MALLOC) continue;      /* 采集时跳过 */
...
if (hintKind == AllocKind.UNKNOWN || hintKind == AllocKind.MALLOC) continue;  /* 消费时跳过 */
```

---

## 2. 改动

### 2.1 TAC 侧：把两个形式留住

**`fathom-tac/.../ir/TacInstruction.java`**

`Free` 多了一个 `arrayForm` 分量：

```java
record Free(TacOperand operand, Boolean arrayForm) implements TacInstruction {
    public Free(TacOperand operand) { this(operand, null); }   /* 兼容：形式未知 */
    public boolean isArrayForm()  { return Boolean.TRUE.equals(arrayForm); }
    public boolean isFormKnown()  { return arrayForm != null; }
}
```

`arrayForm` 是**三态**：`TRUE` = `delete[]`，`FALSE` = `delete`，`null` = 读不到。
这一点是刻意的：**读不到时必须按「与任何分配形态都兼容」处理**，否则一个猜错的
形态会把一段正确的程序报成缺陷（`new T[]` 被当成标量 `new`，再被 `delete`
释放，就会凭空多出一条误报）。

**`fathom-tac/.../translate/ExpressionTranslator.java`**

CDT 9.3 的 `ICPPASTDeleteExpression` **没有** `isArray()`（javap 确认：接口里
只有 `getOperand` / `isGlobal` / `isVectored`），所以形态是从源码文本里读的：

```java
private static Boolean deleteIsArrayForm(ICPPASTDeleteExpression de) {
    String raw = de.getRawSignature();          /* "delete [] p" / "delete p" */
    if (raw == null || raw.isEmpty()) return null;
    String operandRaw = de.getOperand().getRawSignature();
    String head = raw;                          /* 去掉操作数，只留关键字部分 */
    ...
    return head.contains("[]") ? Boolean.TRUE : Boolean.FALSE;
}
```

探针实测（`tmp/r291/probe/ProbeDeleteAst.java`）：

```
DELETE raw=[delete p]        DELETE raw=[delete [] p]        DELETE raw=[delete[] *pp]
```

同一个文件里 `translateNew` 补了动态长度的数组形态：`new char[n]` 之前拼成
`"char"`（看起来像标量），现在拼成 `"char[]"` —— 长度算不出来，但**是数组**
这件事要知道。

**`fathom-tac/.../ir/TacProgram.java`**：`IR_VERSION` `r288` → **`r291`**
（指令的形状变了，版本要跟上）。

### 2.2 引擎侧：配对矩阵 + 跨函数传播

**`fathom-dfa/.../checkers/FreeNonHeapChecker.java`**

1. 分配形态：`isArrayAllocType(typeName)` 用**括号**判断（`char[50]` /
   `char[]`），不再用永远不成立的 `endsWith("[]")`。

2. 释放形态：`DeallocForm` 枚举 —— `DELETE` / `DELETE_ARRAY` / `FREE` /
   `OPERATOR_DELETE` / `OPERATOR_DELETE_ARRAY` / `UNKNOWN`。

3. 配对矩阵（`mismatchMessage`）：

   | 分配 \ 释放 | `delete` | `delete[]` | `free()` | 形式未知 |
   |---|---|---|---|---|
   | `malloc`/`calloc`/`realloc` | 不匹配 | 不匹配 | 正确 | 不匹配 |
   | `new T`（标量） | 正确 | **不匹配** | 不匹配 | 正确 |
   | `new T[]`（数组） | **不匹配** | 正确 | 不匹配 | 正确 |
   | 栈 / 静态 | 不匹配 | 不匹配 | 不匹配 | 不匹配 |

   `malloc` 那一行与释放形式无关：`delete` 和 `delete[]` 都不会调用 C 的
   `free()`，所以两个形式都是错配。

4. 跨函数传播：把 R384 那套「按名字收集 hint」换成**按调用点收集 + 不动点
   求解**。

   * `initFunction` 记录每个调用点的**实参变量名**（不记它的分配种类 ——
     实参可能本身是形参，而形参的种类要等调用图走完才知道）。
   * `postPass` 做不动点：调用方实参的种类 → 被调方对应形参的种类 → 被调方
     再往外传。指针穿过几个函数才释放，就解几次。
   * 报告点落在**被调方的释放处**：错配在那里发生，而且被调方正是调用方把
     指针交给的那个函数。

   这次求解同时覆盖了旧的 R384 行为（栈 / 静态的跨函数释放），所以旧机制被
   整体替换而不是并存 —— 两者并存会对同一次释放报两遍。

---

## 3. 测量

### 3.1 定向探针

`tmp/r291/probe/ProbeR291.java`（单文件）与 `ProbeR291Bucket.java`（多文件桶）
跑 Juliet 原文件，直接看 IR 与 finding：

| 文件 | 旧 | 新 |
|---|---|---|
| `new_delete_array_char_01.cpp` | 0 | **1**（`delete[] called on non-array new allocation` @ `bad`） |
| `new_array_delete_char_01.cpp` | 0 | **1**（`delete (no []) called on new[] allocation` @ `bad`） |
| `delete_char_malloc_41.cpp` | 0 | **1**（`delete/delete[] called on non-heap (malloc/calloc) pointer` @ `badSink`） |
| `delete_array_char_calloc_41.cpp` | 0 | **1**（同上 @ `badSink`） |
| `new_free_char_41.cpp` | 0 | **1**（`free() called on C++ new/new[] allocation` @ `badSink`） |
| `delete_char_malloc_51a+51b`（跨 TU） | 0 | **1** @ `badSink` |
| `delete_char_malloc_53a..53d`（穿三跳） | 0 | **1** @ `badSink_d` |

每一个 good 变体（`new[]`+`delete[]`、`new`+`delete`、`malloc`+`free`）都是
**沉默**的 —— 探针里每条 finding 都落在 bad 侧。

### 3.2 mini-case 套件

新增 `R291AllocatorMismatchCases`（9 条：4 条函数内形态、4 条跨函数形态、
1 条跨文件形态），注册进 `MiniCases`。

* 两侧对比（隔离 classpath，旧侧 = HEAD 的四个文件，新侧 = 工作树）：
  **434 / 396 / 31 / 7，两侧逐条相同，0 失败** —— 放宽判据没有把钉住的沉默
  变成 finding。
* 加入 9 条新用例后：**443 例 / 405 as-expected / 31 known-gaps /
  7 known-false-positives / 0 失败**。9 条新用例一次就全部
  `AS_EXPECTED`（期望值先按规则推出来，再由套件实测确认）。

### 3.3 语料 A/B

隔离 classpath（两侧共用同一份快照，只有被测引擎类不同），每个 driver 一个
JVM，3 并行。旧侧 = HEAD 的 `TacInstruction` / `TacProgram` /
`ExpressionTranslator` / `FreeNonHeapChecker`。

（见第 4 节的表。）

---

## 4. 结果

### 4.1 语料 A/B 总表

隔离 classpath，两侧共用同一份快照（只有被测引擎类不同），**18 个家族**，
两侧家族集合**完全一致**，可以合并总数。

| slug | driver | TP 旧 → 新 | FP 旧 → 新 | FN 旧 → 新 | TN 旧 → 新 |
|---|---|---|---|---|---|
| **CWE762_Mismatched_Memory_Management_Routines** | Cwe762 | **1320 → 2072** | 0 → 0 | **4772 → 4020** | 6092 → 6092 |
| **CWE590_Free_Memory_Not_on_Heap** | Cwe590 | **1104 → 1320** | 0 → 0 | **3117 → 2901** | 4221 → 4221 |
| CWE761_Free_Pointer_Not_at_Start_of_Buffer | Cwe761 | 312 → 312 | 0 → 0 | 624 → 624 | 936 → 936 |
| CWE401_Memory_Leak | Cwe401 | 2334 → 2334 | 766 → 766 | 370 → 370 | 1938 → 1938 |
| CWE404_Improper_Resource_Shutdown | Cwe404 | 498 → 498 | 140 → 140 | 126 → 126 | 484 → 484 |
| CWE121_Stack_Based_Buffer_Overflow | Cwe121 | 2670 → 2670 | 1305 → 1305 | 5201 → 5201 | 6566 → 6566 |
| CWE122_Heap_Based_Buffer_Overflow | Cwe122S05 | 381 → 381 | 152 → 152 | 555 → 555 | 784 → 784 |
| CWE126_Buffer_Overread | Cwe126 | 577 → 577 | 395 → 395 | 1715 → 1715 | 1897 → 1897 |
| CWE127_Buffer_Underread | Cwe127S01 | 129 → 129 | 335 → 335 | 829 → 829 | 623 → 623 |
| CWE78_OS_Command_Injection | Cwe78 | 6980 → 6980 | 0 → 0 | 820 → 820 | 7800 → 7800 |
| CWE134_Uncontrolled_Format_String | Cwe134 | 4794 → 4794 | 0 → 0 | 126 → 126 | 4920 → 4920 |
| CWE23_Relative_Path_Traversal | Cwe23 | 3680 → 3680 | 0 → 0 | 220 → 220 | 3900 → 3900 |
| CWE36_Absolute_Path_Traversal | Cwe36 | 3680 → 3680 | 0 → 0 | 220 → 220 | 3900 → 3900 |
| CWE190_Integer_Overflow | Cwe190 | 5814 → 5814 | 2934 → 2934 | 630 → 630 | 3510 → 3510 |
| CWE191_Integer_Underflow | Cwe191 | 4368 → 4368 | 1464 → 1464 | 354 → 354 | 3258 → 3258 |
| CWE416_Use_After_Free | Cwe416 | 126 → 126 | 0 → 0 | 394 → 394 | 520 → 520 |
| CWE457_Use_of_Uninitialized_Variable | Cwe457 | 540 → 540 | 251 → 251 | 539 → 539 | 828 → 828 |
| CWE773_Missing_Reference_to_Active_File_Descriptor_or_Handle | Cwe773 | 212 → 212 | 185 → 185 | 22 → 22 | 49 → 49 |
| **合计** | | **39519 → 40487 (+968)** | **7927 → 7927 (+0)** | **20634 → 19666 (−968)** | **52226 → 52226 (+0)** |

**18 个家族里 16 个逐位相同**，只有走 `freeNonHeapOnly()` registry 的两个
（CWE-762 / CWE-590）动了 —— 与预期的作用面一致。
（`Cwe122S05` / `Cwe127S01` 是 R288 的收集规则：同 slug 多 driver 时按文件名排序、
后者覆盖前者，所以这两行取的是子语料；两侧用同一套规则，可比。）

### 4.2 动了哪些格子

CWE-762 的 752 条净增益全部落在这些 flow 上（flow 号是**格子**，不是文件名后缀）：

| flow | 旧 FN | 新 FN | 形状 |
|---|---|---|---|
| 02–18（17 个 flow） | 238 | **0** | `new` + `delete[]` / `new[]` + `delete`（同一函数内） |
| 21 | 74 | **0** | 跨函数一次 |
| 22a / 22b | 148 | **0** | 跨文件两次 |
| 31–34（4 个 flow） | 56 | **0** | 同一函数内的另一种组合 |
| 41 | 74 | **0** | 跨函数一次（`malloc` 的指针被 `delete`） |
| 51a / 51b | 148 | **0** | 跨 TU |
| 01 | 38 | 24 | 类字段形状（构造 / 析构），剩 24 条是引擎缺口 |

合计 **752** 条 FN 变成 TP，**新增误报 0**。

CWE-590 的 216 条增益全部落在 flow 52a–54e（多跳链）—— 说明跨函数不动点
求解确实覆盖了链式传播。

### 4.3 模块测试

`mvn -o -pl fathom-dfa -am test`：**1839 tests / 0 failures / 0 errors /
6 skipped，BUILD SUCCESS**（这一跑是在索引优化落地**之后**的代码上）。

### 4.4 索引优化后的等价性

`FreeNonHeapChecker` 在建完侧快照之后又做了一次索引优化（把「按名字找被调方」
换成一次建表，消掉 O(调用点 × 函数数) 的平方复杂度）。快照 `cp_new` 里是
优化前的代码，所以另建了一份 `cp_new2`（= `cp_new` + 优化后的 checker），
**只重跑受影响的三个家族**（其余家族不走 `FreeNonHeapChecker`，读数不受影响）：

| driver | cp_new（优化前） | cp_new2（优化后） | |
|---|---|---|---|
| Cwe762 | TP 2072 / FP 0 / FN 4020 | TP 2072 / FP 0 / FN 4020 | 逐位相同 |
| Cwe590 | TP 1320 / FP 0 / FN 2901 | TP 1320 / FP 0 / FN 2901 | 逐位相同 |
| Cwe761 | TP 312 / FP 0 / FN 624 | TP 312 / FP 0 / FN 624 | 逐位相同 |

优化只换了「怎么找到被调方」，读数不变。

---

## 5. 剩下的缺口：分清「引擎没报」和「报了但记不上账」

新侧 CWE-762 还剩 **4020 条 FN**，分布如下（按 flow 号，flow 号是**格子**，
不是文件名后缀）：

| flow | FN | 性质 | 证据 |
|---|---|---|---|
| 81 / 82 / 83 / 84（C 风格拼法） | 888 | 引擎缺口 —— 虚方法 / 构造析构 | 探针：bucket `new_delete_array_char_81` 产出 2 条 finding，都落在 `action` |
| 61a–74b（22 个 flow） | 1628 | 引擎缺口 —— 容器（vector / list / map）、指针到数据、结构体等形状，各需要自己的传播机制 | 探针：这些 bucket **一条 finding 都没有** |
| 52a–54e（12 个 flow） | 888 | **runner 归属缺口** —— 引擎**报了**，finding 落在 `badSink_c` 一类的分片助手上，而 runner 的名字扩展认不出这个形状 | 归属探针：bucket `new_delete_array_char_52` 产出 1 条 finding，落在 `badSink_c`；good 侧全部沉默 |
| 42 / 43 / 44 / 45 | 296 | 引擎缺口 —— 分配种类**通过返回值 / 引用 / 函数指针 / 全局变量**传递，本轮只做了「调用方 → 被调方」 | 探针：这几个 bucket **一条 finding 都没有** |
| 81a–84a | 296 | 引擎缺口 + 归属缺口 —— finding 落在虚方法 `action` 上，这个名字既不是 `bad*` 也不是 `good*` | 同上 |
| 01 的类字段形状 | 24 | 引擎缺口 —— 构造 / 析构里配对释放 | — |
| **合计** | **4020** | | |

### 5.1 flow 52/53/54 这 888 条不是引擎的问题

Juliet 的 flow 52 是「三个源文件接力传参」：

```
_52a.cpp:  void bad()          { char * data = new char;  badSink_b(data); }
_52b.cpp:  void badSink_b(...) { badSink_c(data); }
_52c.cpp:  void badSink_c(...) { delete [] data; }      // 错配在这里
```

引擎**正确地**报了一条 finding（`delete[] called on non-array new allocation`，
落在 `badSink_c`），而且 good 侧（`goodG2B` = `new[]` + `delete[]`、
`goodB2G` = `new` + `delete`）**完全沉默** —— 判定是对的。

问题在 runner 的归属：bucket 的 canonical bad 是 `bad`，而
`AbstractJulietTestRunner.expandFamilyNames` 只把 `bad` 展开成
`bad` / `badSink` / `badVaSink` / … 这一组**不带分片后缀**的名字。
Juliet 的分片助手续名是 `badSink_b` / `badSink_c` / `badSink_d`
（`_a`.. `_e`），落在展开集合之外，于是 finding 记不上账，整格变成 FN。

R453 试过把「文件里实际声明的短名」灌进 `FamilyFile.shortNames`
（`AbstractJulietTestRunner` 里那行被注释掉的 `shortNames.addAll(shortFns)`），
但它让 CWE-78 / 190 / 191 回归，所以被关掉了。**这一轮不动 runner**
（AGENTS.md：runner 改动必须单独一轮、单独测量），把它留给下一轮。

### 5.2 这一轮没有做的

* **返回值的分配种类没有传播**（flow 42 / 61：`data = badSource(); delete data;`
  —— 分配在被调方、释放在调用方）。本轮的方向是「调用方 → 被调方」。
* **函数指针、全局变量、容器（vector / list / map）、虚方法**这些形状需要
  各自的传播机制，都还没做。
* **类字段形状没有做**（`calloc_delete_01_bad.cpp` 那种「构造函数里
  `calloc`、析构函数里 `delete`」）。CWE-762 里这类形状只有 24 条，
  代价却是一次 R450 式的类字段机制改造，不划算。
* **Clang 前端没有跟上**：clang 侧的 `delete[]` 形式仍然读不出来
  （libclang 不暴露 `isArrayForm`），所以 clang 路径的数组形态判断保持
  「不知道」，即不报 —— 少报，不误报。

---

## 6. 经验

1. **「不可区分」不等于「不报」** —— R84 把 `delete`/`delete[]` 压成一条指令
   之后选了保守，缺口就此固定。真正该做的是**把区分补回 IR**，而不是在
   分析层猜。
2. **三态比二态安全** —— 形态读不到时必须按「与任何形态兼容」处理。二态
   （猜一个）会把猜错变成误报，而误报在 Juliet 的 bucket 归属下会一次污染
   整个分类。
3. **跨函数机制要覆盖完整条链** —— 只做一跳（调用方 → 被调方）能覆盖 flow 41，
   但 flow 53 / 54 的指针要穿过三四个函数；不动点求解一次就都覆盖了。
4. **误报要先在探针上验** —— 每个形状都手工确认「bad 侧报、good 侧沉默」，
   再上语料。
