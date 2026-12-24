# R297：标准库容器里的指针，跨过程走到释放点

> 目标：让引擎知道**一个指针装进了 `std::vector` / `std::list`**，
> 哪怕装它和释放它分处两个函数、两个翻译单元。
> 这一轮**只动引擎**（`fathom-dfa`），**runner 不动**；
> IR 形状不变，**不升 `IR_VERSION`**。

---

## 1. 缺口定位（实测，不是推理）

R295 教会了分配种类的跨过程视图跟着指针走完「装在容器里」这一段 ——
但那说的是**程序自己定义的容器**（数组、结构体）。
标准库容器是另一回事：

- TAC 给不出它的类型（`<vector>` 没被解析，类型是 `UNKNOWN`）；
- 它的元素是用**指针算术步**读的（`v[2]` → `gep` + `load`）；
- 指针进容器靠的是一次**成员方法调用**（`v.push_back(p)`），不是一次存储。

⇒ 调用方那一侧**是空的**：指针的种类调用方知道，别人不知道。

### 1.1 剩下的缺口有多大

新侧（R296）剩余漏报按 flow 号归拢（`tmp/r296/remaining_by_flow.py`）：

| 家族 | 形状 | 剩余漏报文件数 |
|---|---|---|
| CWE-762 | `calloc` + `delete[]`（flow 72 / 73 / 74 / 81–84） | 1628 |
| CWE-590 | `alloca` + `delete[]`（flow 72 / 73 / 74 / 81 / 82 / 12） | 871 |
| CWE-590 | 「声明过但从未分配」+ `delete`（flow 01–18、51–68） | 1008 |

前两行是**同一个形状**：容器。读 flow 72 的原文：

```c
/* CWE762_Mismatched_Memory_Management_Routines__delete_array_char_calloc_72a.cpp */
void badSink(vector<char *> dataVector);
void bad() {
    data = (char *)calloc(100, sizeof(char));       /* MALLOC   */
    dataVector.insert(dataVector.end(), 1, data);   /* 装进容器 */
    badSink(dataVector);                            /* 容器过一手 */
}
/* …_72b.cpp */
void badSink(vector<char *> dataVector) {
    char * data = dataVector[2];                    /* 取出来   */
    delete [] data;                                  /* 配错     */
}
```

⇒ 这一轮的主靶子定了：**容器里的指针**。

### 1.2 IR 里长什么样（探针实测）

探针 `tmp/r297/probe/run_probe.py`（跑在快照 class 树上）。
**关键**：语料 runner 的构建路径与探针一致
（`JulietSupport.withHeader` + `setPreserveMemberCallNameForTU(null)` +
`new TacBuilder().build(...)`），所以探针看到的**就是**语料里的形状。

写侧：

```
call_0 = calloc_0(100, 1)
cast_1 = (char*) call_0
data_2 = cast_1
field_0 = extractvalue dataVector_0, 1000000     /* insert */
field_1 = extractvalue dataVector_0, 1000001     /* end    */
call_3 = field_1()
call_4 = field_0(call_3, 1, data_2)              /* 指针进来了 */
call_9 = badSink_0(dataVector_0)                 /* 容器过一手 */
```

读侧：

```
--- function badSink params=[dataVector_0] paramTypes=[int]
    gep_0 = gep dataVector_0, 2
    load_0 = *(gep_0)
    data_0 = load_0
    delete[] data_0
```

三条读数：

1. **成员调用的名字前端知道**（`insert` / `end` / `back`），
   而且**接收者对象也在**（`dataVector_0`）—— 两种下降都有名字可读；
2. 容器的类型是 `UNKNOWN`（打印成 `int`），所以 `gep` 的基址**既不是数组也不是指针**；
3. 读元素用的是**指针算术步**（`gep` + `load`）。

### 1.3 词表已经有了（别再造一套）

污点侧 R281 早就写好了这套词汇表：`io.github.maijunsec.fathom.dfa.analyze.ContainerElements`

| 成员 | 作用 |
|---|---|
| `isAppender(name)` | `push_back` / `emplace_back` / `insert` —— **把值放进容器** |
| `isReader(name)` | `back` / `front` / `at` / `operator[]` —— **从容器读出一个元素** |
| `appendedValue(args)` | 追加的那个值（最后一个实参） |
| `appendCount(name, args)` | 一次追加放进去几个元素 |
| `readerKey(name, args)` | 读出的是**哪个**元素：`back` → `last`，`front` → `0`，`at(i)` → `i` |

**复用它**，而不是另写一套 —— 两个分析说同一种话。

成员调用的读法也在别处写了一份（`TaintChecker.memberCallOf`），
本轮把它抽成共享的 `io.github.maijunsec.fathom.dfa.analyze.MemberCalls`，两边都用它。

---

## 2. 做法

### 2.1 调用方侧：容器收下了指针

在检查器扫函数体的那一遍里，多认一种事实：

> 一次**容器追加**（`ContainerElements.isAppender`）把一个指针放进了容器
> ⇒ 这个容器在**第几个元素**上放着一个**什么种类**的指针。

元素的位置靠**数追加次数**得到（追加总是加在末尾）。
数错了的代价是**漏报**而不是误报 —— 两边必须指出同一个元素，对不上就沉默。

### 2.2 路径约定：GEP 只在基址是指针时才是指针算术

R295 的判据是「基址是不是数组」，本轮改成**「基址是不是指针」**：

| 基址 | `gep(base, i)` 的含义 | 读出来的东西 |
|---|---|---|
| 数组 | 第 i 个元素的**位置** | 元素本身 |
| **指针** | base + i，一个**地址** | 它指向的东西（往下**再解引用一次**） |
| 其它（容器、引用、聚合） | 第 i 个元素的**位置** | 元素本身 |

理由：容器不是指针，`v[2]` 读的是**元素**，不是「元素地址里的东西」。
这一条只改**读侧**的路径，不改种类表。

### 2.3 跨函数：两边要指出同一个地方

调用方记的是「容器里第 i 个元素放着什么种类」，
被调方记的是「我从形参的第几个元素读出来的」。
两边对不上就没有结论。

匹配用 `ParamPath.reaches`（已有的规则）而不是字符串相等：
一个**位置未知的元素**（`i:?`）覆盖任意下标，
而「调用方填了第 2 个、被调方读第 3 个」仍然对不上 ——
这条由 `c762-r297-container-other-element-quiet` 钉住。

### 2.4 「最后那个元素」

`list` 没有下标，元素是用 `back()` 取的 —— **最后那个**。
被调方看不见容器有多长，所以「最后」得由**两边都认识的名字**来指：
调用方把**最后一次追加**的种类也记在 `i:last` 上，被调方读 `back()`
时路径就是 `i:last`。

判别用例 `c762-r297-container-list-back-last-element-quiet` 钉住这条：
脏指针是**第一个**，而 `back()` 读最后一个 ⇒ 不报。

### 2.5 还有第二种「指针进容器」的方式：`m[k] = p`

探针把语料的 flow 72 / 73 / 74 各读了一遍，发现它们**不是同一种形状**：

| flow | 容器 | 指针怎么进去 | TAC 形状 |
|---|---|---|---|
| 72 | `std::vector` | `v.insert(v.end(), 1, p)` | **成员调用** |
| 73 | `std::list` | `v.push_back(p)` | **成员调用** |
| 74 | `std::map` | `m[0] = p` | **`gep` + 存储** |

flow 74 的写侧（探针实测）：

```
gep_0 = gep dataMap_0, 0
*(gep_0) = data_2
```

前端解析不了 `std::map` 的 `operator[]`，于是**下标被降成了指针算术步** ——
和 `vector` 的 `v[2]` 一样。于是 flow 74 走的是 **R295 那条路**
（元素地址 + 存储），根本不走成员调用。

而它之所以一直沉默，**跟容器的名字无关**：

- 调用方那侧记的是「容器里第 0 个元素放着 MALLOC」，
  路径是 `i:0`（`elementPath` 不加 `*` 步）；
- 被调方那侧读 `m[0]`，R295 的判据「基址是不是数组」对 `map` 说不成
  （类型是 `UNKNOWN`）⇒ **多加了一个 `*` 步** ⇒ 路径是 `*:i:0`。

⇒ 两边**差一步**，对不上 ⇒ 沉默。
把判据翻过来（§2.2）之后，两边都是 `i:0` ⇒ 通了。

**这条是本轮最值钱的一条**：它不是「多认了一种容器」，
而是**发现两边用错了同一套约定**。
一个 `std::map` 和一个 `std::vector` 在 TAC 里长得几乎一样，
而「指针算术步」与「元素位置」的区分**只有一个判据**。


---

## 3. 实现

### 3.1 新增

| 文件 | 内容 |
|---|---|
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/MemberCalls.java` | 成员调用的读法（两种下降都认），从 `TaintChecker` 抽出来共享 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R297ContainerElementCases.java` | 21 条用例（§4） |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/FreeNonHeapBucketProbe.java` | 桶级归因探针：`JulietBucketVerdictProbe` 只跑污点家族，这个跑内存释放家族（§5.4） |

### 3.2 改动

| 文件 | 内容 |
|---|---|
| `checkers/FreeNonHeapChecker.java` | 调用方侧记容器追加；读侧认容器元素（`gep` 与成员调用两种）；路径判据改成「基址是不是指针」；跨函数匹配改成 `reaches`；`definedName` 补上 `Call` |
| `analyze/TaintChecker.java` | `memberCallOf` 改为转调 `MemberCalls`（**纯重构，行为不变**） |
| `scripts/r270_mini_case_baseline.txt` | 基线：506 条用例 / 467 as-expected / 32 known-gaps / 7 known-false-positives |


### 3.3 一个真 bug：`definedName` 漏了 `Call`

第一版把「从成员调用读出元素」写进了 `readOf`，
**却一直没有生效** —— 调试打印显示那条分支**一次都没进**。

原因：`readOf` 只对 `definedName(ins)` 认得的指令被调用，
而 `definedName` 的指令清单里**没有 `Call`** ⇒
不动点计算**直接跳过所有调用** ⇒ 调用产生的值从来不参与路径计算。

```java
// R297: the result of a call is a value too.  The list of
// instructions the path computation looks at is this one, so a
// call that was missing here was never looked at at all …
else if (ins instanceof TacInstruction.Call c) target = c.target();
```

**教训**：不动点计算看到的指令集合，由「这个值叫什么名字」那个函数决定；
往里加一种值之前，先看那个函数认不认它。

### 3.4 两种下降

TAC 对成员调用有**两种下降**：

| 下降 | 形状 | 谁在用 |
|---|---|---|
| R88A-1（现代） | `call_4 = "insert"(call_3, 1, data_2) [this=dataVector_0]` | 语料 driver 打开 |
| R86（旧） | `field_0 = extractvalue v_0, 1000000` + `call_4 = field_0(...)` | 生产默认 |

`MemberCalls.of` 两种都读。用例里两种都钉住
（`...-modern-...` 两条是现代下降，其余是旧下降）。

---

## 4. 用例

新增 `R297ContainerElementCases`（21 条）：

| 组 | 用例 | 条数 |
|---|---|---|
| A | 同 TU 跨过程：malloc + delete[]（报）/ malloc + free（静）/ new[] + delete[]（静）/ new[] + delete（报） | 4 |
| B | 跨 TU | 1 |
| C | 域敏感：两个调用方一致（报）/ 都对（静）/ 不一致（报） | 3 |
| D | 元素要对上：填 0 读 1（静） | 1 |
| E | 同一个容器里两个不同分配器的元素：读第 0 个（静）/ 读第 1 个（报） | 2 |
| F | 引用形参传容器（报） | 1 |
| G | 成员调用读元素（`list` + `back()`）：malloc（报）/ new[]（静）/ 最后那个元素是干净的（静）/ 最后那个元素是脏的（报） | 4 |
| H | **现代下降**（= 语料形状）：vector（报）/ list（报） | 2 |
| I | **下标写进容器**（`map` 形状，`m[0] = p`）：malloc（报）/ new[]（静）/ 填 0 读 1（静） | 3 |

覆盖的能力：**跨过程**、**跨 TU**、**域敏感**、**指向分析**、
**元素位置的纪律**、**两种 TAC 下降**、**两种「指针进容器」的方式**。

I 组是后补的（§5.4 讲为什么），补完**旧侧多红一条**：
它钉住的是**判据本身**（§2.2 那个翻转），不是某个容器的名字。


---

## 5. 测量

### 5.1 自写用例：两侧对照

新侧（工作树）与旧侧（HEAD 的引擎 + 新侧其余类）跑**同一套**用例：

| 侧 | 测试数 | 失败 | 用例 |
|---|---|---|---|
| 新侧 | 508 | **0** | 506 条（467 as-expected / 32 known-gaps / 7 known-false-positives） |
| 旧侧 | 508 | **12** | 同样的 506 条 |

旧侧失败的 **12 条**恰好是 12 条「**该报**」的用例：

```
c762-r297-container-malloc-delete-array-report
c762-r297-container-new-array-delete-report
c762-r297-container-xtu-report
c762-r297-container-domain-two-callers-agree-report
c762-r297-container-domain-two-callers-disagree-report
c762-r297-container-second-element-report
c762-r297-container-reference-parameter-report
c762-r297-container-list-back-report
c762-r297-container-list-back-last-element-report
c762-r297-container-modern-malloc-delete-array-report
c762-r297-container-modern-list-back-report
c762-r297-map-malloc-delete-array-report
```

5 条「**该沉默**」的用例两侧都沉默 ——
包括「填了第 0 个、读了第 1 个」那两条（元素位置纪律）。

**口径校验**：既有用例（上一轮新侧的 485 条）在旧侧 **0 漂移**，
⇒ 两侧的差异只来自本轮改的代码，不是量具变了。

门禁：`GATE PASSED: the suite is green and nothing moved`（506 条）。

### 5.2 定向语料 A/B

只跑**原理上会动**的家族：`FreeNonHeapChecker` 挂的 CWE-762 / CWE-590，
外加三个**不挂**它的家族当对照（CWE-761 / CWE-773 / CWE-457）。

| slug | driver | TP 旧 → 新 | FP 旧 → 新 | FN 旧 → 新 | TN 旧 → 新 |
|---|---|---|---|---|---|
| CWE457_Use_of_Uninitialized_Variable | `JulietTestRunnerCwe457` | 540 → 540 | 251 → 251 | 539 → 539 | 828 → 828 |
| **CWE590_Free_Memory_Not_on_Heap** | `JulietTestRunnerCwe590` | 2300 → **2576** | 0 → 0 | 1921 → **1645** | 4221 → 4221 |
| CWE761_Free_Pointer_Not_at_Start_of_Buffer | `JulietTestRunnerCwe761` | 312 → 312 | 0 → 0 | 624 → 624 | 936 → 936 |
| **CWE762_Mismatched_Memory_Management_Routines** | `JulietTestRunnerCwe762` | 4440 → **4884** | 0 → 0 | 1652 → **1208** | 6092 → 6092 |
| CWE773_Missing_Reference_to_Active_File_Descriptor_or_Handle | `JulietTestRunnerCwe773` | 212 → 212 | 185 → 185 | 22 → 22 | 49 → 49 |
| **合计**（家族集合两侧相同） | | 7804 → **8524**（**+720**） | 436 → 436（**+0**） | 4758 → **4038**（**−720**） | 12126 → 12126（**±0**） |

只有两个家族动了，另外三个**逐位相同** ——
其中 CWE-457 不挂 `FreeNonHeapChecker`，它逐位相同说明
`TaintChecker` 的重构（`memberCallOf` → `MemberCalls`）**零影响**。

### 5.3 漏报去了哪些格子

按 **flow 号**（不是文件名后缀）归拢。
用 `fathom-dfa/scripts/juliet_flow_gaps.py`（本轮把它修好了 —— 见下）：

| 家族 | flow | 旧侧漏报 | 新侧漏报 | 修好 |
|---|---|---|---|---|
| CWE-762 | 72 | 148 | **0** | +148 |
| CWE-762 | 73 | 148 | **0** | +148 |
| CWE-762 | 74 | 148 | **0** | +148 |
| CWE-590 | 72 | 134 | 42 | +92 |
| CWE-590 | 73 | 134 | 42 | +92 |
| CWE-590 | 74 | 134 | 42 | +92 |

**没有一个文件从「报出」变成「漏掉」**（两个家族的 `fixed` 列只增不减，
且 `good-only artefacts` 两边都是 134 / 604，**逐位相同**）。

CWE-590 的 flow 72/73/74 里还剩 **42 × 3** 个漏报 ——
它们的形状是「这个指针**根本不是堆上的**」（§6 第 5 条）。

> **顺带修好了一个量具**：`fathom-dfa/scripts/juliet_flow_gaps.py`
> 之前**读不了现在的 driver 日志** ——
> 它按老格式找 `Running <driver>` 行，而现在每个 driver 一个日志文件，
> driver 的名字只出现在**文件名**里；它的 flow 正则也读不了
> `_01_good1` 这种带数字的变体拼法。
> 修好之后它给出的数与本轮自己写的脚本**逐位相同**
> （762 +444 / 590 +276），
> 而且它读的漏报总数与 driver 自己报的 **完全一致**
> （CWE-590 的 1645 = 1511 真漏报 + 134「只带好入口」的计分假象）。

### 5.4 引擎层的真相（bucket 归属）

runner 的归属是**桶级**的：一个桶里的文件共用一个 `FindingReporter`，
一条落在坏名字函数上的发现把**整个桶**变成真阳性。
所以要分两个数说。

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/FreeNonHeapBucketProbe.java`
（重放归因，把每条发现按它落在哪个函数上分类）：

| 家族（flow 72/73/74） | 旧侧 | 新侧 |
|---|---|---|
| CWE-762 | 222 个桶**全沉默** | **222 个桶，每个 1 条发现**（落在坏名字函数上），0 条落在好名字函数上 |
| CWE-590 | 201 个桶全沉默 | **138 个桶，每个 1 条发现**；63 个仍沉默 |

⇒ **引擎层：360 次检出**（222 + 138）。
⇒ **runner 层：720 行真阳性**（每个桶两种拼法 `_72a` / `_72b`，360 × 2 = 720）。

### 5.5 性能

用 `tmp/r296/time_driver2.py`（两侧**交替**跑三轮，取最小值与中位数）。

| driver | 旧侧（HEAD） | 新侧（工作树） | min 对 min |
|---|---|---|---|
| CWE-762（**本轮动过的家族**，挂 `FreeNonHeapChecker`） | min 0.80 / 中位 0.95 min | min 0.81 / 中位 0.82 min | **+0.7%** |
| CWE-457（**不挂** `FreeNonHeapChecker`，只跑 `UninitializedReadChecker`） | min 0.34 / 中位 0.35 min | min 0.36 / 中位 0.38 min | +6.4% |

⇒ **本轮动过的那个家族上 +0.7%**，读不出来。

**第二行是量具本身的读数，不是本轮的成本。**
CWE-457 只挂 `UninitializedReadChecker`，
本轮改的 `FreeNonHeapChecker` / `TaintChecker` / `MemberCalls`
在那条路上**根本不会被执行** ⇒ 那 +6.4% 是**噪声底线**。

⇒ **这个量法在 0.35 min 的 driver 上分辨不出 ±6% 以内的差**；
要量的东西比噪声小的时候，只能说「测不出来」，不能报一个数。

（R296 那一轮在同一台机器上量到 +5~7%，同样是这个量级 ——
见 `docs/R296-GLOBAL-VARIABLE-2026-12-15.md` §6.5.1 那个归因为什么做不出来。）

### 5.6 模块测试

模块自己的测试（surefire 会选的那些测试类，不含 Juliet 语料 driver）：

| 侧 | 测试数 | 失败 | 错误 | 跳过 |
|---|---|---|---|---|
| 新侧 | 1809 | **0** | 0 | 3 |

（上一轮是 1788 —— 差的正好是本轮新增的 21 条用例。）

跑法：从**快照 class 树**上跑，不碰 `target/` ——
同工作区的另一个会话会在跑批中途把 class 文件抽走，
跑到一半 `NoClassDefFoundError` 的读数什么也说明不了。

> 有两个测试类**不在快照里**，被跳过了
> （`R373JulietCwe126LoopDumpTest` / `R448Cwe190Fscanf44ResolvePtrTest`）：
> 它们的 `.class` 在这个工作树的 `target/test-classes` 里本来就没有，
> 所以 surefire 同样跑不到它们 —— 两侧一样，不是本轮造成的。

---

## 6. 边界：这一轮刻意没做的

1. **一次追加放多个元素**（`insert(pos, count, value)`）只记了**第一个**位置。
2. **容器不是局部变量**（作为形参传进来再追加）时，追加的下标算不准 ——
   代价是**漏报**（两边对不上就沉默），不是误报。
3. **flow 81–84**（虚方法、构造析构）是另一种形状，本轮没做。
4. **「声明过但从未分配」+ `delete`**（CWE-590 的 1008 个文件）没做：
   那需要「从未分配」与「不知道」是**两个不同的值**，
   而今天的种类表只有一个 `UNKNOWN`。
5. **非堆的种类**没做：栈上地址、`static`、placement new。
   CWE-590 的 flow 72/73/74 里还有 **63 个 bucket** 沉默，
   它们的形状是「这个指针**根本不是堆上的**」
   （`delete_char_declare_72a` 里 `data = &dataBuffer`，`dataBuffer` 是栈变量）。
   那是**种类表**要再添三个值（栈 / 静态 / placement new），
   不是容器传播的事 —— 本轮没碰。

### 6.1 `map` **不是**边界（更正）

第一版文档在这里写了「`map` 的形状本轮没做」。
**那是错的**：flow 74 是 `map`，本轮**通了**（+296 文件）。
错因是只读了 flow 72 的形状就外推，
没把三个 flow 的 TAC 各读一遍 —— 而它们的形状**根本不同**（§2.5）。


---

## 7. 数字

### 7.1 语料（只跑原理上会动的家族 + 三个对照家族）

| 口径 | 旧侧（HEAD） | 新侧（工作树） | 差 |
|---|---|---|---|
| 文件 | 12562 | 12562 | 0 |
| **真阳性** | 7804 | **8524** | **+720** |
| **误报** | 436 | 436 | **+0** |
| **漏报** | 4758 | **4038** | **−720** |
| **真阴性** | 12126 | 12126 | ±0 |

动的是 CWE-590 与 CWE-762 两个家族；
CWE-457 / CWE-761 / CWE-773 三个对照家族**逐位相同**。

### 7.2 引擎层 vs runner 层

| 口径 | 数 |
|---|---|
| 引擎层：**桶** × 每个桶 1 条发现 | CWE-762 **222** + CWE-590 **138** = **360** 次检出 |
| runner 层：**文件** | 360 × 2 种拼法 = **720** 行真阳性 |

### 7.3 自写用例

| 侧 | 用例数 | 失败 |
|---|---|---|
| 新侧 | 506（467 as-expected / 32 known-gaps / 7 known-false-positives） | **0** |
| 旧侧 | 同样 506 条 | **12**（恰好是 12 条「该报」的） |

### 7.3b 模块测试

| 侧 | 测试数 | 失败 | 错误 | 跳过 |
|---|---|---|---|---|
| 新侧 | 1809（上一轮 1788 + 本轮 21 条） | **0** | 0 | 3 |

### 7.4 性能

| driver | min 对 min |
|---|---|
| CWE-762（本轮动过的家族） | **+0.7%** |
| CWE-457（本轮改动在那条路上是惰性的 ⇒ 这就是噪声底线） | +6.4% |

⇒ 本轮动过的家族上**读不出成本**；±6% 以内的差这个量法分辨不出来。

### 7.5 剩下的缺口（新侧）

**CWE-762**（1208 条漏报记录 = 604 真漏报 + 604「只带好入口」的计分假象）

| flow | 真漏报 |
|---|---|
| 81 / 82 / 83 / 84（虚方法、构造析构） | 148 × 4 = **592** |
| 01 | 12 |

**CWE-590**（1645 条漏报记录 = 1511 真漏报 + 134 计分假象）—— 按**形状**归拢

| 形状 | 文件数 |
|---|---|
| **不是堆上的**（`declare` 452 + `static` 452 + `alloca` 60） | **964** |
| `new` 类别（flow 51–54 / 63–68） | 413 |
| flow 81 / 82（虚方法） | 134 × 2 = 268 |

⇒ **下一轮最值得做的是「不是堆上的」那 964 个**。

它们要的是**种类表**里多一个值 ——
「这个指针根本不是堆上的」与「不知道它是什么」今天是**同一个** `UNKNOWN`，
而这两件事的处置**相反**：前者要报，后者不能报。
那不是容器传播的事（容器那部分本轮已经通了），
是**种类表**要能说「不是堆」。


