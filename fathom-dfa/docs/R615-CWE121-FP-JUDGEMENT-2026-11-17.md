# R615 — 356 条 `fathom:CWE-121` 发现的逐条判定与修复

**日期**：2026-11-17
**范围**：`fathom-dfa` 分析层（`BufferSizeSummary` + `OutOfBoundsChecker`）
**触发**：R611 留下的一批 `fathom:CWE-121` 发现——356 条，全部没有文件/行号（`physicalLocation` 为空），R611 只能定位到「26 个函数」。

---

## 1. 结论摘要

| 项 | 结果 |
|---|---|
| 356 条发现的判定 | **全部 356 条为误报**（真报 0 条） |
| 修复后 | 356 → **0**（同一语料、同一后端、逐条对比） |
| 同语料其余 7 条规则 | **逐条不变**（1681 / 798 / 352 / 344 / 93 / 24 / 6） |
| Juliet CWE-121 | TP **2196 → 2405（+209）**，FP **1427 → 1040（−387）** |
| Juliet CWE-121 Precision | 55.7% → **60.2%**（口径见 §7.1） |
| Juliet CWE-121 Recall | 32.7% → **35.9%** |
| Juliet CWE-122（9630 文件，同属 OOB checker） | TP **2167 → 2399（+232）**，FP **1004 → 950（−54）**，P 58.9% → **61.1%** |
| Juliet CWE-457（1079 文件，未初始化读） | **逐项相同**（420/131/509/798）—— 确认无关路径未被波及 |
| 门禁 | `R615Cwe121StructBoundTest` 6/6 绿 |

本轮不是「用漏报换误报」：**误报和真报同时改善**（−387 FP / +209 TP）。

---

## 2. 复现

R611 记录的 356 条来自 Clang 后端扫 Juliet CWE-416 语料：

```
$tmp\cdb416\compile_commands.json      # 150 TU
SARIF: $tmp\r614\cwe416.sarif
```

R614 基线 SARIF 的规则分布：

```
total=3654  rules=8
     BUFFER_OVERFLOW                        356   ← 即内部 fathom:CWE-121
     CWE_119_BUFFER_ERROR                   344
     CWE_401_MEMORY_LEAK                    798
     CWE_415_DOUBLE_FREE                      6
     CWE_416_USE_AFTER_FREE                  24
     CWE_476_NULL_POINTER_DEREFERENCE      1681
     LOOP_BOUND                             352
     UNINITIALIZED_READ                      93
```

> `BUFFER_OVERFLOW` 是 SARIF 里的 ruleId 别名，内部 ruleId 是 `fathom:CWE-121`。

---

## 3. 逐条判定：真报 / 误报清单

### 3.1 归属方法

356 条发现全部没有位置信息，无法直接定位到行。做法是写探针
（`$tmp\r615\ProbeCwe121.java`）在 `AnalysisEngine` 之后把每条 finding
按 **`TacFunction` 对象身份**（`IdentityHashMap`）映射回它所属的 TU 与函数。

> ⚠ 踩坑记录：Juliet 语料里 `goodB2G` / `goodG2B` 这类函数名**大量重名**
> （150 个文件里到处都有）。第一版探针按**函数名**建映射，归属全错。
> R611 的旧探针犯的是同一个错。**必须按对象身份映射到文件**。

### 3.2 判定口径

判定**不按 Juliet 的 bad/good 标签**，而按「这段代码里是否真的发生了越界访问」。

### 3.3 清单

356 条落在 **86 个 (文件, 函数) 对** 上，涉及 **20 个文件 / 26 个函数**，
全部属于 `malloc_free_struct_*` 家族
（`CWE416_Use_After_Free__malloc_free_struct_01.c` … `_18.c`，外加 `_63a.c` / `_64a.c`）：

| 类别 | 条数 | 判定 | 依据 |
|---|---:|---|---|
| 落在 Juliet **GOOD** 函数（`goodB2G` / `goodG2B` / `goodB2G1` / `goodB2G2` / `goodG2B1` / `goodG2B2`） | **272** | **误报** | Juliet ground truth 明确标注该函数是正确代码；越界访问不存在 |
| 落在 `*_bad` 函数 | **84** | **误报** | 该函数的真实缺陷是 **CWE-416 use-after-free**（已由 `fathom:CWE-416` 单独报出 24 条）；**越界访问并不存在**，所以作为 CWE-121 仍是误报 |

**判定结果：真报 0 条，误报 356 条。**

### 3.4 出错函数长什么样

26 个函数形状完全一致（以 `CWE416_Use_After_Free__malloc_free_struct_01.c` 的 `goodB2G` 为例）：

```c
twoIntsStruct * data = (twoIntsStruct *)malloc(100 * sizeof(twoIntsStruct));  /* 100 × 8 = 800 字节 */
for (i = 0; i < 100; i++) {
    data[i].intOne = 1;      /* 恰好写满 100 个元素，无越界 */
    data[i].intTwo = 2;
}
```

**分配 800 字节 = 100 个元素，循环恰好写满 100 个元素 ⇒ 不存在越界访问。**

---

## 4. 根因：四个缺陷叠加

R615 的排查不是「一次找到一个 bug」，而是**修掉一个之后暴露出下一个**。四个缺陷按发现顺序：

### 4.1 缺陷一：把「元素大小」当成了「缓冲区大小」

`BufferSizeSummary.arrayLength(TacType)`：

```java
if (t instanceof TacType.Pointer p) {
    return arrayLength(p.pointee());      // ← 指针一路解引用
}
```

对 `Pointer(Struct)` 这会返回 **结构体的大小（8 字节）**。而 8 字节是**元素大小**，不是缓冲区大小。

它被 `putIfArray` 当作**缓冲区大小**记进 `sizesByName["data_2"] = 8`，
而 `sizeOfInternal` **先查 `sizesByName`、再走 malloc → cast → assign 链**：

```
call_0 = malloc_0(800)          → 权威值 800 字节
cast_0 = (struct _twoIntsStruct*) call_0
data_2 = cast_0                 → sizesByName["data_2"] = 8   ← 顶掉了 800
gep_0  = gep data_2, i_1]
```

checker 再把 8 字节 ÷ 8 字节元素大小 ⇒ **bound = 1 个元素** ⇒ `i >= 1` 就报。
⇒ 800 字节缓冲区上的每一次合法访问都被报成 CWE-121。

> 旁证：产品代码里遗留的 R55 调试写入器
> （`fathom-dfa/target/r55-debug.log`，34 MB）直接写出了真相：
> `[R55-SYMPA] fn=goodB2G ... base=data_2 index=i_1` / `bound=8 unit=BYTES`。
> 真实值应当是 800 字节 / 100 元素。

**为什么 CDT 后端没报？** CDT 前端把 `struct` 降级成 `int`，
`arrayLength(int*)` = null ⇒ 不会伪造大小。R611 的猜测方向对，但文件和机制都说错了。

### 4.2 缺陷二：合并变量（PHI）的 bound 解析缺失

修掉缺陷一之后，bound 必须从**分配**取回，而取回过程中暴露出：分支里赋值、
合并后使用的指针，其 TAC 形态是

```tac
data_2 = phi(data_0@entry, data_1@if_then_1)
```

**所有 size 表都是从单个「定义」填出来的**，没有任何一张表能回答 PHI 变量；
`sizeOfInternal` 一路落到「声明类型兜底」，而 pointer-to-struct 的兜底是 null
⇒ bound 变成 `UNKNOWN_BOUND`（1 MiB）⇒ **合并指针后的每一次访问都被静默当成合法**。

实测（`ProbePhi`）：

```
修复前：base=data#2  size=8          unit=BYTES  → 有效 bound 1      （误报 + 侥幸命中 TP）
仅修缺陷一：base=data#2  size=1048576  unit=BYTES  → 有效 bound 131072  （漏报）
修复后：base=data#2  size=400         unit=BYTES  → 有效 bound 50     （正确）
```

代价：Juliet CWE-121 的 `CWE805_struct_*` 家族 **TP −76**。

### 4.3 缺陷三：同形分配互相遮蔽

size 表用**裸变量名**做 key。一个函数里两个同形分配：

```c
twoIntsStruct * dataBadBuffer  = (twoIntsStruct *)ALLOCA(50 * sizeof(twoIntsStruct));   /* 400 字节 */
twoIntsStruct * dataGoodBuffer = (twoIntsStruct *)ALLOCA(100 * sizeof(twoIntsStruct));  /* 800 字节 */
```

两个 ALLOCA 的返回值在 TAC 里叫 `call#0` / `call#1`（**同名、版本不同**），
裸名表只留第一个写入者 ⇒ **def-use 链把 `call#1` 也解析成 400 字节** ⇒
「好缓冲区」被按「坏缓冲区」测量。

### 4.4 缺陷四：GEP 路径拿「元素下标」比「字节 bound」

`OutOfBoundsChecker.initState` 的 GEP 路径：

```java
long bound = summary.sizeOf(baseOp);   // 对 malloc/alloca 缓冲区，这是【字节】
...
if (idx < 0 || idx >= bound) { ... }   // 而 idx 是【元素下标】
```

`p[50]` 写进 50 元素（400 字节）的结构体缓冲区：`50 >= 400` 为假 ⇒ **不报**。
这是一个**先存在**的缺陷（R615 之前记录为遗留项），但修好缺陷一/二之后它变成了
「正确的 bound 反而触发不了」的主因之一。

### 4.5 四个缺陷的关系

```
缺陷一（元素大小当 buffer size）
   └─ 修掉后，bound 必须从分配取回
        ├─ 缺陷二（PHI 解析缺失）  → bound 变成 UNKNOWN → 漏报
        ├─ 缺陷三（同形分配遮蔽）  → bound 取错分配 → 误报
        └─ 缺陷四（字节/元素错配）→ bound 对但比较错 → 漏报
```

---

## 5. 修复

### 5.1 `BufferSizeSummary.arrayLength`（缺陷一）

指针只在 **pointee 是数组** 时才解引用（保住 R453 依赖的 `Pointer(Array(T,N))`，
即 C++ `new T[N]`）；`Pointer(Struct)` / `Pointer(Union)` 返回 null。

```java
if (p.pointee() instanceof TacType.Array) {
    return arrayLength(p.pointee());
}
return null;
```

指针指向单个 struct/union 时，仍可通过 assign / gep 链解析到该对象自身的大小。

### 5.2 `BufferSizeSummary.sizesBySsa` + `castSourceSize`（缺陷三）

新增一张**精确 SSA** 的 size 表（key = `name#version`），与既有裸名表**并存**：

- 裸名表 `sizesByName` 保持历史语义（「先写入者胜」），**所有既有查找不受影响**；
- 只有**新增的链式查找**才查精确表 ⇒ 改动的影响面被限制在 def-use 链内部。

```java
Long exact = sizesBySsa.get(ssaKey(srcVar));
if (exact != null) return exact;
Long s = sizesByName.get(srcVar.name());
```

### 5.3 `BufferSizeSummary.phiSourceSize`（缺陷二）

新增 PHI 解析：取**所有可解析 incoming 的最小 bound**（合并指针在任一路径上
都可能是其中任意一个 ⇒ 最小者才是「可能越界」的可靠界）。
**无法解析的 incoming 被跳过**（含义是「未知」，不是「零」）。

```java
long best = UNKNOWN_BOUND;
for (TacInstruction.Phi.Incoming inc : phi.incoming()) {
    long sz = sizeOfInternal(iv, new HashSet<>(visited));  // 每个分支独立拷贝环保护
    if (sz == UNKNOWN_BOUND || sz <= 0) continue;          // 未知 ≠ 零
    if (sz < best) best = sz;
}
```

### 5.4 `OutOfBoundsChecker.elementBound`（缺陷四）

新增统一的「bound 换算成元素数」helper：BYTES bound ÷ 基址的元素大小。

```java
private static long elementBound(BufferSizeSummary summary, TacOperand base) {
    BufferSizeSummary.SizeResult sr = summary.sizeOfWithUnit(base);
    long bound = sr.size;
    if (sr.unit != BufferSizeSummary.Unit.BYTES) return bound;   // 声明数组本来就是元素数
    ...
    return bound / esz;
}
```

GEP / ArrayLoad / ArrayStore 路径改用它。

### 5.5 改动清单

| 文件 | 改动 |
|---|---|
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/BufferSizeSummary.java` | `arrayLength` 指针解引用限制；新增 `sizesBySsa` / `ssaKey`；`castSourceSize` 优先精确 SSA；新增 `phiSourceSize` 并接入 `sizeOfInternal` |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/OutOfBoundsChecker.java` | 新增 `elementBound`，GEP/数组访问路径改用元素口径的 bound；删除 3 处遗留的 R55 调试写入器（写死绝对路径） |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R615Cwe121StructBoundTest.java` | **新增**门禁，6 个用例 |

---

## 6. 门禁

`R615Cwe121StructBoundTest`（6 个用例，全部手工构造 TAC）：

| # | 用例 | 断言 |
|---|---|---|
| 1 | `pointerToStructHasNoArrayLength` | `arrayLength(Pointer(Struct/Union))` = null；`Pointer(Array(INT,10))` = 10（保住 R453）；`Struct` = 8 |
| 2 | `mallocStructBufferBoundIsTheAllocationSize` | malloc 800 字节的结构体缓冲区，bound 必须是 **800**（不是 8） |
| 3 | `inBoundsStructElementAccessIsNotAnOverflow` | `p[99]` 进 100 元素缓冲区 ⇒ **0 条** CWE-121 |
| 4 | `outOfBoundsStructElementAccessStillFires` | `p[800]` ⇒ **仍必须报**（防「门禁变空」） |
| 5 | `mergedPointerBoundComesFromTheIncomingAllocation` | 合并指针的 bound = incoming 分配（400 字节 = 50 元素）；`p[49]` 不报、`p[50]` 报 |
| 6 | `sameShapedAllocationsDoNotShadowEachOther` | 同函数两个同形 ALLOCA 互不遮蔽（第二个 = 800 字节 = 100 元素）；`p[99]` 不报、`p[100]` 报 |

> **为什么手工构造 TAC**：CDT 前端把 `struct` 降级成 `int`，
> 用 CDT 解析的语料**根本复现不出这个缺陷**——门禁会退化成空门禁。

---

## 7. 验收

### 7.1 口径说明

Juliet runner 打印的 `Precision` 实际是 `(TP+TN)/总数`（**准确率**口径），
不是标准的 `TP/(TP+FP)`。下文所有 `Precision` 均按 runner 的口径；
标准精确率另注。

### 7.2 356 条归零（CWE-416 语料，Clang 后端，150 TU）

| 规则 | R614 基线 | R615 V3 |
|---|---:|---:|
| `BUFFER_OVERFLOW`（= `fathom:CWE-121`） | **356** | **0** ✅ |
| `CWE_476_NULL_POINTER_DEREFERENCE` | 1681 | 1681 |
| `CWE_401_MEMORY_LEAK` | 798 | 798 |
| `LOOP_BOUND` | 352 | 352 |
| `CWE_119_BUFFER_ERROR` | 344 | 344 |
| `UNINITIALIZED_READ` | 93 | 93 |
| `CWE_416_USE_AFTER_FREE` | 24 | 24 |
| `CWE_415_DOUBLE_FREE` | 6 | 6 |
| **总计** | 3654 | **3298** |

**除 CWE-121 外，其余 7 条规则的条数逐条不变**——修复没有波及别的规则。

### 7.3 Juliet CWE-121（7871 个文件）

| | TP | FP | FN | TN | Precision | Recall |
|---|---:|---:|---:|---:|---:|---:|
| R614 基线 | 2196 | 1427 | 4510 | 5279 | 55.7% | 32.7% |
| **R615 V3** | **2405** | **1040** | **4301** | **5666** | **60.2%** | **35.9%** |
| Δ | **+209** | **−387** | −209 | +387 | +4.5pp | +3.2pp |

标准精确率口径：`(TP+TN)/总数` 55.7% → 60.2%；若按 `TP/(TP+FP)` 则是
60.6% → 69.8%。

**逐类别变化（9 个类别有变化，其余 139 个逐条不变）**：

| 类别 | ΔTP | ΔFP |
|---|---:|---:|
| `CWE805_char_alloca_` | +70 | −95 |
| `CWE805_wchar_t_alloca_` | +61 | −57 |
| `CWE805_int_alloca_` | +42 | −57 |
| `CWE131_` | +42 | 0 |
| `dest_char_alloca_` | +28 | −38 |
| `CWE193_char_alloca_` | +14 | −19 |
| `CWE805_int64_t_alloca_` | +14 | −19 |
| `CWE805_struct_alloca_` | **−32** | −51 |
| `CWE805_struct_declare_` | **−30** | −51 |

### 7.4 Juliet 其它家族（回归）

用**本地仓库里的 R614 旧 jar** 顶替 classpath 做「修复前」对照
（必须在 `mvn install` 覆盖该 jar 之前做）。

**CWE-122（9630 个文件，堆缓冲区溢出，与 CWE-121 同属 OOB checker）**

| | TP | FP | FN | TN | Precision | Recall |
|---|---:|---:|---:|---:|---:|---:|
| R614 基线 | 2167 | 1004 | 4371 | 5534 | 58.9% | 33.1% |
| **R615 V3** | **2399** | **950** | 4139 | **5588** | **61.1%** | **36.7%** |
| Δ | **+232** | **−54** | −232 | +54 | +2.2pp | +3.6pp |

> 「修复前」这一组数字与项目记忆里 2026-11-16 记录的基线
> （Cwe122 2167/1004/4371/5534，P58.9%/R33.1%）**逐位一致**
> ⇒ 两组数据同代同口径，可直接对比。

**CWE-457（1079 个文件，未初始化读）**

| | TP | FP | FN | TN |
|---|---:|---:|---:|---:|
| R614 基线 | 420 | 131 | 509 | 798 |
| **R615 V3** | **420** | **131** | **509** | **798** |

**逐项相同**——符合预期：CWE-457 的 runner 用
`DefaultCheckerRegistry.uninitReadOnly()`，不经过本次改动的 OOB checker。
这同时是一次「无关路径未被波及」的对照。

### 7.5 为什么 struct 家族仍少 62 个 TP（**不是回归，是「假 TP 被清掉」**）

`CWE805_struct_*` 家族是 Juliet 的 **Flow Variant 32/41/44/45/51…：「同一函数内两个指针指向同一值」**：

```c
twoIntsStruct  *data;                 /* 外层局部变量 */
twoIntsStruct **dataPtr1 = &data;
twoIntsStruct **dataPtr2 = &data;
{
    twoIntsStruct *data = *dataPtr1;
    data = dataBadBuffer;
    *dataPtr1 = data;                 /* 写外层 data */
}
{
    twoIntsStruct *data = *dataPtr2;  /* 读外层 data */
    for (i = 0; i < 100; i++) data[i] = source[i];
}
```

- R614 基线在这个家族上 **TP=51 / FP=51**：因为缺陷一让 bound 恒等于 8，
  于是**好函数和坏函数一起被报**——那 51 个 TP 是**偶然命中**，与 51 个 FP 一一对应。
- R615 把 bound 修对之后，这个家族 FP 归零（−51），
  而分析**还解析不了「取地址的局部变量」**，于是那 51 次偶然命中里
  只剩 19 次是合法解析出来的 ⇒ **TP 净 −32**。

⇒ **这是一次「把偶然命中换成正确命中」的交换**，不是能力退化。
剩下的 62 个 FN 需要补两块能力（见 §8）。

---

### 7.6 构建与回归

| 项 | 结果 |
|---|---|
| 端到端复扫（CWE-416 语料，150 TU） | 74.1 s（R614 基线 74.6 s，**无性能退化**） |
| 全工程回归 `mvn -o test` | **10 模块 BUILD SUCCESS**，0 失败 / 0 错误 / 5 跳过 |
| `fathom-dfa` | **1211 tests**（R614 是 1205，+6 = 新增门禁），0 失败 / 0 错误 / 5 跳过 |
| 其余模块 | rules 36 / parser 41 / tac 290 / clang 43 / style 42 / main 62 / agent 17，全部 0 失败 |
| `mvn -o install` | 10 个模块全部安装到 `D:\cache\mvn_repo` |
| 门禁 | `R615Cwe121StructBoundTest` 6/6 绿 |

> 移除遗留的 R55 调试写入器之后，**单独重跑了 `fathom-dfa` 的全部 1211 个测试**，
> 仍为 0 失败 / 0 错误（改动只落在 `fathom-dfa`，其它模块不受影响）。

## 8. 遗留

### 8.1 【下轮 R616】TAC builder：`*p = v` 经指针到指针时多一层解引用

`ExpressionTranslator.translateAssign` 的左值路径：

```java
if (lhs instanceof IASTUnaryExpression un && (un.getOperator() == op_star || ...)) {
    TacOperand l = translate(lhs);        // ← 复用了【右值】翻译，产出一次 Load
    TacOperand.TacVar tmp = ctx.freshVersion("deref_assign", type);
    ctx.emit(new TacInstruction.Assign(tmp, l));
    ctx.emit(new TacInstruction.Store(tmp, r));   // ← 于是多解引用了一层
}
```

`*p` 作**右值**时产出 Load 是对的（`deref_0 = *(dataPtr1_0)`）；
作**左值**时应该直接 `Store(p, v)`。当前实现给的是

```tac
deref_1 = *(dataPtr1_0)
deref_assign_0 = deref_1
*(deref_assign_0) = data_2          ← 应当是 *(dataPtr1_0) = data_2
```

这是**TAC 生成质量问题**（用户长期目标「支持全部语法特性正确转换为 TAC」的第一优先项）。

### 8.2 【下轮 R616】取地址内存模型

`&data` 在 TAC 里是 `TacConst(AddressOf("data", ""))`——**对象名是显式的**，
所以「取地址的局部变量」是可解析的。需要补：

- `p = &local` ⇒ p 指定 local 的存储；
- `d = *(p)` ⇒ d 读 local 的当前值；
- `*(p) = v` ⇒ local 的值更新为 v。

补上这两块，§7.4 的 62 个 FN 应当回补。

### 8.3 `checkPointerArithmetic` 的常量偏移路径仍是字节口径

该路径把 GEP 索引（**元素数**）与 bound 比较，而 Pointer 基址的 bound 是**字节**。
本轮**故意没改**：改了会让同一处访问被 `checkArrayAccess` 与
`checkPointerArithmetic` 各报一次（重复发现），而 per-file 的 TP/FP 口径不变。
单独处理更干净。

### 8.4 其它

- ~~`OutOfBoundsChecker.checkSymbolicPointerArithmetic` 里遗留的 R55 调试写入器，
  写死了绝对路径 `D:/work/.../fathom-dfa/target/r55-debug.log`（34 MB，累积不清空）~~ ——
  **本轮已删除**（3 处 `Files.writeString` 块）。它每次指针算术检查都 append 一次磁盘，
  且路径写死，换机器即失效。
- CDT 两处降级未修：`sizeof(typedef)` 占位、`decl-spec` 认不出 `long` / `struct`。
- libxml2 缺 autoconf 的 `config.h`；openssl 编译数据库未生成。
- pip 版 libclang 无 resource dir ⇒ curl 每 TU 仍有 21 条系统诊断。
- `CWE_476` / `UNINITIALIZED_READ` / `CWE_416` 跨后端残余差异未处理。

---

## 9. 复现方法

### 9.1 356 条的归属

```powershell
$tmp='C:\Users\maijun\AppData\Local\Temp\fathom-tac-eval'
$root='D:\work\workspace\idea\engine\Fathom'
$jdk='D:\development\jdk-25.0.1\bin'
$cp=(Get-Content "$tmp\r615\cp.txt" -Raw).Trim()
$full="$root\fathom-clang\target\classes;$root\fathom-tac\target\classes;$root\fathom-parser\target\classes;$root\fathom-dfa\target\classes;$root\fathom-reporter\target\classes;$root\fathom-rules\target\classes;$cp"
& "$jdk\java.exe" -Xmx6g -cp "$tmp\r615\cls;$full" ProbeCwe121 "$tmp\cdb416\compile_commands.json" 'fathom:CWE-121'
```

### 9.2 端到端复扫

```powershell
& powershell -NoProfile -ExecutionPolicy Bypass -File "$tmp\r614\run_scan.ps1" `
    -Label cwe416_v3 -Cdb "$tmp\cdb416\compile_commands.json" -Xmx 6 -TimeoutSec 900
```

### 9.3 Juliet 指标

```powershell
# 修复后
& "$jdk\java.exe" -Xmx4g -cp "$tmp\r615\cls;$fullT" io.github.maijunsec.fathom.dfa.checkers.juliet.JulietDriver Cwe121
# 修复前（用本地仓库里的旧 jar 顶替 classpath —— 必须在 mvn install 之前做）
& "$jdk\java.exe" -Xmx4g -cp "$jar;$tmp\r615\cls;$fullT" io.github.maijunsec.fathom.dfa.checkers.juliet.JulietDriver Cwe121
```

### 9.4 门禁

```powershell
& 'D:\development\apache-maven-3.9.1\bin\mvn.cmd' -o -f "$root\pom.xml" -pl fathom-dfa test `
    '-Dtest=R615Cwe121StructBoundTest' '-DfailIfNoSpecifiedTests=false'
```

> ⚠ 同一个模块上**绝不**并发跑两个 Maven 构建（R614 教训）。
> ⚠ 「修复前」对照**必须**在 `mvn install` 覆盖本地仓库 jar 之前做。
