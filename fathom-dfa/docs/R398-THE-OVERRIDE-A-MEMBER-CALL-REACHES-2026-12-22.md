# R398：成员调用到达哪一个覆盖体

**日期**：2026-12-22
**上一轮**：R397（`031aaa1`）——「可能返回 NULL 的调用」与「用掉实参的调用」
**靶子**：R397 留下的 40 个 CWE-690 误报桶（类家族，流 81/82）

---

## 一、这一轮解决什么

R397 把 CWE-690 的**流 44/45/51~54/65~74** 从沉默里叫醒了（+84 个真阳性桶），
代价是**类家族（流 81/82）多了 40 个误报桶**。R398 把这 40 个误报桶清掉，
**一个真阳性都没丢**。

### 1.1 先把口径对齐（R339 纪律）

R397 结束时「16 个误报桶」这个说法本身就带着一个坑：那是**净增**（FP>0 的桶
24→40），实际引入的是 **40 个**桶。R398 改用「桶的位移」口径：
`tmp/r398/diff_buckets.py` 逐桶对比两侧的 `TP/FP/FN/TN`。

### 1.2 探针与 runner 的口径不一致（本轮第一个坑）

R397 的侦察用自写探针 `NullFindings` 读真实语料，得到的 TAC 长这样：

```
call_1 = CWE690_..._81_bad_0()            // 构造调用
baseObject_0 = call_1
field_0 = extractvalue baseObject_0, 1000000   // 虚表字段
call_2 = field_0(data_2)                   // 经字段调用
```

⇒ 看起来「调用只带着方法名（虚表字段把方法名吃掉了）」。

**但 runner 不是这么降的。** `AbstractJulietTestRunner.runFamily` 在解析每个文件前
调用 `TacBuilder.setPreserveMemberCallNameForTU(null)`（R88A-1），于是成员调用
被降成：

```
call_1 = CWE690_..._81_bad_0()            // 构造调用
baseObject_0 = call_1
call_2 = "action"(data_2) [this=baseObject_0]   // 方法名就是 callee
```

自写探针**没有**设这个开关 ⇒ 探针与普查看的不是同一个 IR ⇒
**探针的发现不能用来解释普查的桶数字**。

修法：探针 `tmp/r398/probe/NullFindings.java` 在每个文件解析前设上那个开关，
与 runner 一致。对齐之后，探针与普查**逐条吻合**（旧侧 2 条发现 ⇒ 桶
TP=3 / FP=3）。

> **教训（已写进 AGENTS.md）**：自写探针与真实 runner 的**解析设置**必须一致；
> `TacBuilder.setPreserveMemberCallNameForTU(null)` 是 runner 在 family 路径上
> 打开的开关，探针不开 ⇒ 成员调用的 IR 不同 ⇒ 探针的发现 ≠ 普查的发现。

---

## 二、真机制

### 2.1 现象（调试打印实测）

对齐口径后，`char_calloc_81` 的三个文件在旧侧产出 **2 条发现**：

```
bad       kind=SUSPICIOUS_PATH  rule=NullPtrDereference
goodB2G   kind=SUSPICIOUS_PATH  rule=NullPtrDereference
```

桶级归属（runner 的 `countFile` 按**发现所落的函数名**匹配桶的 bad/good 名）：
一条落在 `bad` ⇒ 桶里每个文件都算**真阳性**；一条落在 `goodB2G` ⇒ 每个文件
都算**误报** ⇒ **TP=3 / FP=3**。

### 2.2 机制（调试打印逐行实测）

```
DBG SUMMARY action unsafe=[0] enclosing=null      <- 被调方摘要表
DBG SUMMARY MAP {action=[0]}
DBG NULLS of bad -> [call, cast, data, baseObject]
DBG CALL in bad callee=action targets=null arg0=data_2
DBG   arg0 dereferenced=true nullByName=true nullByValue=true safe=[]
DBG PATH in bad at call_2 = "action"(data_2) [this=baseObject_0]
```

三件事凑在一起：

1. **成员调用只带方法名。** `call_2 = "action"(data_2)` 的 callee 是字符串常量
   `"action"`，不是类的限定名 ⇒ 调用点按**名字**查被调方摘要。
2. **两个覆盖体同名。** 坏类是 `..._81_bad::action`，好类是 `..._81_goodB2G::action`，
   叶子名都是 `action`。
3. **摘要表按叶子名建键。** `calleeNullUnsafeParams` 是 `Map<String, Set<Integer>>`，
   键是 `fn.name()` ⇒ 同一个键只能留**一个**定义的那条摘要。
   好侧的 `action` 先检查指针（`if (data != NULL)`）⇒ 它的摘要是**空集** ⇒
   空集**不会进表**（`if (!unsafe.isEmpty())`）⇒ 表里留下的是**坏侧**那条
   `{0}` ⇒ 好侧的调用点也命中它 ⇒ **好侧报了出来**。

⇒ 根因不是「摘要算错了」，而是**摘要的粒度比程序的对象粗**：
**名字不是对象，定义才是。**

### 2.3 为什么 R397 之前不报

R397 之前，`fopen` 不在「可能返回 NULL」家族里 ⇒ `data` 不在空值集里 ⇒
调用点那个「实参可能是空」的判据不成立 ⇒ 整条路径是安静的。
R397 把 `fopen` 加进家族 ⇒ 判据成立了 ⇒ **这条一直存在的摘要粒度缺陷才暴露出来**。

⇒ **两个机制耦合**：R397 让判据成立，R398 修粒度。

---

## 三、修法

### 3.1 摘要按**定义**建键（不再按叶子名）

`NullPtrDereferenceChecker` 新增两张表：

| 表 | 键 | 值 | 用途 |
|---|---|---|---|
| `nullUnsafeSeedByDefinition` | `TacFunction`（定义） | 参数下标集合 | 每个定义**自己**的种子 |
| `nullUnsafeByDefinition` | `TacFunction`（定义） | 参数下标集合 | 种子 + 链条（该定义把形参交给谁） |

**按名字的表原封不动保留**（普通直接调用仍按名字查），新表只服务
「成员调用 ⇒ 哪一个覆盖体」这条路径。

### 3.2 链条也按定义走（`nullUnsafeParamsOf`）

按名字的链条（`propagateNullUnsafeParams`）有一个同样的缺陷：
`unsafeByName.computeIfAbsent(fn.name(), ...)` ⇒ 同名的两个定义**共用**一条集合
⇒ 好侧的定义把坏侧的解引用**继承**过来了。

⇒ 新表走自己的链条：定义 D 的不安全参数 = D 的种子 ∪ {D 交给「会用到它」的
被调方的参数位}。被调方是**成员调用**时，按接收者的类选出覆盖体、读**那个
定义**的集合；是普通调用时，读按名字的表（与今天同义）。

### 3.3 成员调用按**接收者的类**选覆盖体

复用现成的设施（与 `DoubleFreeChecker` 的 R374 同一套）：

```
MemberCalls.of(call, producers)      -> 接收者 + 方法名（两种 lowering 都认）
MemberDispatch.definitionsOf(...)    -> 接收者的类选出的定义
ReceiverAllocation.allocatedClasses  -> 接收者被分配成的类
```

**只在「恰好选出一个定义」时收窄**：

* 选出一个 ⇒ 这个定义就是会跑的那个 ⇒ 读**它自己**的摘要；
* 选出零个或多个 ⇒ 类的归属不确定 ⇒ **不收窄**，保留按名字的答案
  （少报优于误报；AGENTS.md 的老规矩）。

类的名字从**限定名索引**来（`MemberDispatch.indexByQualifiedName`），
类的集合从 `MemberDispatch.ownerNames` 来。

### 3.4 改动清单

| 文件 | 符号 | 改动 |
|---|---|---|
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/memory/NullPtrDereferenceChecker.java` | `nullUnsafeSeedByDefinition` / `nullUnsafeByDefinition` | 新表：按定义的摘要 |
| 同上 | `qualifiedIndex` / `programClassNames` | 限定名索引与类名集合 |
| 同上 | `nullUnsafeParamsOf(...)` | 按定义的链条（记忆化、带环保护） |
| 同上 | `memberOverrides(fn)` / `overrideUnsafeParams(fn, call)` | 成员调用 ⇒ 覆盖体 |
| 同上 | `ForwardingCall` | 多带一个「覆盖体」字段 |
| 同上 | `initState` 的 Call 分支 | 有覆盖体就读覆盖体的摘要 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R398MatrixCases.java` | 新增 | 矩阵第八十四版：3 格 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/MiniCases.java` | `all()` / `matrixCases()` | 接线 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/MatrixRegressionTest.java` | `NULL_LINE` / `MATRIX_CELLS` / 新断言 | 接线 |

---

## 四、矩阵：第八十四版（3 格 × 两态）

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R398MatrixCases.java`

| 格 | 报告半边 | 安静半边 |
|---|---|---|
| `c476-r398-override-dispatch` | 调用方到达**坏覆盖体** | 同一个形状，调用方到达**好覆盖体**（它检查指针） |
| `c476-r398-override-dispatch-same-file` | 调用方与它到达的覆盖体**同一个文件** | 同一个形状 |
| `c476-r398-override-unknown-receiver` | 接收者是**形参** ⇒ 类未知 ⇒ 调用可能到达**每一个**覆盖体 ⇒ 仍报 | 同一个形状，两个覆盖体都检查指针 |

**两个覆盖体必须住在各自的 TU 里**：IR 按**叶子名**给函数建键，同一个 TU 里
两个 `action` 是**一个**函数（分派分不开）。这一点写进了矩阵文件的注释。

### 4.1 矩阵 A/B（两侧，762 半格）

| 项 | 数值 |
|---|---|
| 半格总数 | 756 → **762**（+3 格 × 2 半） |
| SAME | **760** |
| CHANGED | **2** |

改的正是本轮该改的两格：

| 半格 | 旧侧 | 新侧 |
|---|---|---|
| `c476-r398-override-dispatch-quiet` | 1 | **0** |
| `c476-r398-override-dispatch-same-file-quiet` | 1 | **0** |

三个报告半边**一个没动**（旧 1 / 新 1）⇒ 真阳性保住；
`c476-r398-override-unknown-receiver` 两半也**一个没动**（1 / 0）⇒
「类的归属不确定时不收窄」这条边界保住了。

> **旧侧在新能力上是红的**：旧侧套件里
> `c476-r398-override-dispatch-quiet` 与
> `c476-r398-override-dispatch-same-file-quiet` 各产 1 条发现（钉的是 0），
> 加上矩阵断言方法本身 ⇒ **旧侧 3 条红**。

---

## 五、语料

### 5.1 家族普查（15 家族 × 两侧 = 5505 桶）

跑的是真实 runner 的 `runFamily`（`R365FamilyVerdict`），口径与上一轮同。

| 家族 | 桶数 | TP=0 旧→新 | FP>0 旧→新 | 位移 |
|---|---|---|---|---|
| `CWE476_NULL` | 348 | 0 → 0 | 25 → **11** | **14 个桶**：FP 4→0 / TN 0→4 |
| `CWE690_NULL` | 960 | 40 → 40 | 40 → **0** | **40 个桶**：FP 3→0 / TN 0→3 |
| 其余 12 家族 + `FLOW17_ALL` | 4197 | 83 → 83 | 1413 → 1413 | **0 位移** |
| **合计** | **5505** | **83 → 83** | **1478 → 1424** | **lost a TP = 0，lost an FP = 54，+TP = 0，+FP = 0** |

**每个动的桶都是「误报消失、真阴性回来」，一个真阳性都没丢，也没有新增误报。**

CWE-690 那 40 个桶是 **20 个变体 × 流 81/82**（`char_calloc`、`char_malloc`、
`char_realloc`、`fopen`、`w32_wfopen`、`wchar_t_calloc`、`wchar_t_malloc`、
`wchar_t_realloc`、`int64_t_*`、`int_*`、`long_*`、`struct_*`）——
**R397 引入的是 40 个，不是 16 个**（16 是 FP>0 桶的**净增**：24→40）。

CWE-476 那 14 个桶是 7 个变体 × 流 81/82（`char`、`class`、`int64_t`、`int`、
`long`、`struct`、`wchar_t`）—— **同一形状的同一个根因**。

### 5.2 发现级（8 组真实语料文件，每组一个 store）

桶的 TP/FP 是**每文件计数**，桶级数字掩盖了「发现换了个函数」的可能，
所以再看发现级：

| 组 | 旧 | 新 |
|---|---|---|
| `690-fopen-01-same-function` | 1 | 1 |
| `690-fopen-41-cross-function` | 1 | 1 |
| `690-fopen-44-funcptr` | 2 | 2 |
| `690-fopen-66-element` | 1 | 1 |
| `690-malloc-41-control` | 1 | 1 |
| `476-char-01-control` | 1 | 1 |
| `690-calloc-81-class-family` | 2 | **1** |
| `690-fopen-81-class-family` | 2 | **1** |
| **合计** | **11** | **9** |

变的两处都是同一条：

```
CHANGED NullPtrDereference   goodB2G   old=1 new=0
```

⇒ 消失的正是**好侧那条**（落在 `goodB2G` 上的误报）；
坏侧那条（落在 `bad` 上的真阳性）**一条没少**。

---

## 六、留账

1. **CWE-690 流 83/84 的 40 个静默桶**（类家族，载体与 81/82 不同）——
   本轮没动（`TP=0` 仍是 40）。它们是同一个「成员形状」，但载体不是
   「引用绑到临时对象」，下一轮可以按同一套分派设施再看。
2. **函数指针那一条**（`690-fopen-44-funcptr` 的好侧误报）——
   **另一个根因**：函数指针表按**变量的基名**建键，两个函数各自的局部
   `funcPtr` 共用一条表项。与本轮的摘要粒度无关。
3. **同一个 TU 里两个同名方法会合并**——
   IR 按**叶子名**给函数建键（`file:` + 文件 + 叶子名），
   所以同一个文件里的两个 `action` 是**一个**函数。
   ⇒ 限定名索引里只剩一个 ⇒ 「选出唯一覆盖体」永远不成立。
   这是**前端的粒度**，不是分析侧的；矩阵格因此把两个覆盖体分到两个文件里。
4. **继承来的方法分派不到**——
   `MemberDispatch.definitionsOf` 只查 `cls::method`，不往上层类走。
   ⇒ 派生类继承了基类的方法时，分派选不出覆盖体 ⇒ **不收窄**
   ⇒ 保守（少报优于误报），但可能漏报。
5. **旧 lowering 下多出来的那一条**——
   成员调用经**虚表字段**时（`call_2 = field_0(data_2)`），
   TAC 里有 `field_0 = extractvalue baseObject_0, ...`，
   而 `baseObject_0` 继承自构造调用的结果——TAC 给**每个**调用结果同一个
   基名 `call`，于是按基名传播的空值集把构造出来的对象也染上了
   ⇒ 多一条 ExtractValue 报告。这是**「基名不是值」**那条老问题
   （R319 系的共享基名），与本轮的分派是两件事。
6. **CWE-476 剩 11 个 FP 桶**、**CWE-690 剩 40 个静默桶**。
