# R281：容器里的哪一格

## 1. 这一轮要做什么

R280 把「形参里的哪一处」这件事做完了，跨函数链因此能对上「数组的第 2 格」这类形状。R280 §1 留下的表里还有一行没动：

| Juliet 变体 | 形状 | CWE-78 漏报数 |
| --- | --- | --- |
| 72 | `vector` 跨文件 | 100 |
| 73 | `list` 跨文件 | 100 |
| 74 | `map` 跨文件 | 100 |

这三行是 **C++ 容器**。语料里 72/73/74 变体共 **7110** 个文件，**每一个**都用着容器（扫全语料量出来的，不是估的）；其中落在污点家族的有 **1560** 个（CWE78 600 / CWE134 360 / CWE36 300 / CWE23 300）。

这一轮做 **72 / 73 / 74**。

**量出来的结果**（详见 §6）：语料上修好 **880** 条漏报（**全部**落在 72/73 那四格），**新出现的漏报 0 条**，**误报一条没多**；全模块 282 个测试类里只有用例套件那一个动了；`fathom-clang` 的 134 项测试全绿。

这一轮最有价值的东西不是容器，是**成员调用在 TAC 里有两种下降级**——容器只是第一个被它挡住的东西。§2 讲这件事。

## 2. 先量：断在哪一环

### 2.1 语料上先看到的：72 / 73 是「全漏」

把 18 个 Juliet 驱动的漏报按 flow variant 归组，再跟语料里每个格子到底有多少个文件对照，72/73 这两组的形状非常刺眼：

| 变体 | CWE78 里的格子 | 漏报 | 占比 | CWE134 里的格子 | 漏报 | 占比 |
| --- | --- | --- | --- | --- | --- | --- |
| 72a / 72b | 100 | 100 | **100%** | 60 | 60 | **100%** |
| 73a / 73b | 100 | 100 | **100%** | 60 | 60 | **100%** |
| 74a / 74b | 100 | 40 | 40% | 60 | 0 | 0% |
| 63a / 63b | 100 | 40 | 40% | 60 | 0 | 0% |
| 64a / 64b | 100 | 40 | 40% | 60 | 0 | 0% |
| 66a / 66b | 100 | 40 | 40% | 60 | 0 | 0% |

⇒ 63/64/66 是 R280 修过的（漏报只剩 40%，那 40% 是 Windows-only 的 sink 族，在 Linux 上不存在）。74 是 `map`，降级成 `*(gep dataMap, k) = value`——正是 R280 的元素表认识的形状，**R280 之后已经通了**。

⇒ 真正没通的是 **72（`vector`）与 73（`list`）**，而且是**一个不漏**。

### 2.2 但合成用例是绿的

第一版实现配了 23 条 mini-case，全绿。形状（语料 72a 的 TAC）：

```text
// 调用方
field_1 = extractvalue dataVector_0, 1000004     // 成员 insert
field_2 = extractvalue dataVector_0, 1000005     // 成员 end
call_12 = field_2()
call_13 = field_1(call_12, 1, data_1)           // insert(end(), 1, data)
call_18 = badSink_0(dataVector_0)

// 被调方
gep_0 = gep dataVector_0, 2
load_0 = *(gep_0)
data_0 = load_0
call_0 = execlp_0("sh", "sh", "-c", data_0, cast_0)
```

⇒ 断点有两个：**调用方侧**「追加」降成了「读一个成员再调它」，IR 里没有「第几格装了什么」；**被调方侧**（73 的 `back()`）说不出自己读的是哪一格。

### 2.3 真正的断点：成员调用在 TAC 里有两种形状

把**真实语料文件**（不是合成复现）拿给引擎跑，72a/72b 报 1 条；可语料驱动说它全漏。⇒ 断点不在分析里，在**驱动与分析之间的那一步**。

把真实文件按驱动的解析方式再打一次 TAC，形状变了：

```text
call_12 = "end"() [this=dataVector_0]
call_13 = "insert"(call_12, 1, data_1) [this=dataVector_0]
call_18 = badSink_0(dataVector_0)
```

⇒ **成员名直接当 callee，接收者在 `[this=...]` 里，根本没有成员读这一步。**

而 §2.2 那个形状（先 `extractvalue` 出成员，再调它）是**另一种下降级**。两种都由同一个开关控制：

| 形状 | 成员名在哪 | 开关 |
| --- | --- | --- |
| 成员读形状 | 成员读这一步（`ExtractValue.memberName`） | 默认（关） |
| 成员名形状 | callee 常量（`"insert"`），对象在 `Call.receiver` | R88A-1（开） |

语料驱动在 family bucket 那条路径上**逐文件把开关打开**：

```java
// AbstractJulietTestRunner.runFamily
org.fathom.tac.translate.TacBuilder.setPreserveMemberCallNameForTU(null);
```

（`setPreserveMemberCallNameForTU` 的参数其实是个 `IASTTranslationUnit`，方法忽略它、直接把线程局部置 TRUE ⇒ 传 `null` 就是「开」。开关是**一次 build 生效**的，`build()` 结尾会 `remove()` 它，所以驱动必须逐文件设置。）

⇒ **第一版实现只认成员读那一种**，于是：合成用例（默认形状）全绿，语料（成员名形状）一条不报。

### 2.4 一个测量陷阱

`fathom-dfa/target/classes` 里留着的是 R280 **之前**的产物（缺 `ParamPath.class`），第一次跑探针时「74 也是 0」是旧引擎的读数。重建之后 74 就是 1。⇒ **先确认 `target/classes` 是当轮产物，再看任何读数**。

## 3. 根因

### 3.1 成员调用在 TAC 里有两种形状

TAC 里成员访问降成 `extractvalue <聚合>, <序号>`。序号是成员在所有者成员表里的位置；当所有者的布局未知（`std::vector` 就是未知类型），这个位置解不出来，前端给它发一个**合成序号**（R235 的 `FieldOrdinals`）。

合成序号只保证「同一对（所有者, 成员）在本编译单元里是同一个序号」，它**不说明这个成员是谁**。而 R88A-1 那条下降级干脆连成员读都省了：方法名直接当 callee。

⇒ **成员的名字在下降级那一刻是知道的**（前端把它写进了旁边的注释 `// limited: field insert: ...`），但它落到 IR 的方式有两种，读的时候也得认两种。

### 3.2 容器元素在堆上，元素表认的是 GEP

R280 的元素表键是 `(root, 索引路径)`，索引路径来自 `elementPathOf` —— 它只认 Cast / GEP / Load 三种形状。数组元素在栈上，所以 `arr[2]` 是 `gep arr, 2`，元素表认得。

容器的元素在堆上，`v.push_back(x)` 与 `v[2]` 之间没有任何地址运算 ⇒ 元素表里**没有任何一条记录**能表达「容器的第 2 格装了被污染的值」。

⇒ 这不是「元素表坏了」，是**容器元素根本不在元素表能看到的形状里**。

### 3.3 被调方说不出 `back()` 读的是哪一格

被调方看见的是 `back()`，不是 `v[2]`。第几格取决于调用方先做了几次 `push_back` —— 被调方看不见那些。

Plumb 对这件事有现成的形状：`TacAccessPath` 的选择子分三种，**键的「已知程度」是键的一部分**：

| Plumb 选择子 | 含义 |
| --- | --- |
| `MapKey(key)` | 键已知，指一个条目 |
| `LazyMapKey(hint)` | 键还不知道，但只指一个条目 |
| `MapKeySet()` | 每一个键 |

且 `coversLocation` 的规则是：**任意一侧是通配的，就覆盖对方**；两个具体的键只有相同时才互相覆盖。

## 4. 实现

### 4.1 前端：成员读带上名字（TAC）

`TacInstruction.ExtractValue` 多一个分量 `memberName`（可为 null）：

```java
record ExtractValue(TacOperand.TacVar target, TacOperand aggregate,
                    List<Integer> indices, String memberName)
```

`toString()` **不变**（TAC 文本不动 ⇒ 既有断言不动）；三参数的构造器保留（旧的调用点不用改）。

`ExpressionTranslator` 的两个成员读点把名字传进去。

⇒ **IR 的形状变了** ⇒ `TacProgram.IR_VERSION` 从 `r269` 升到 `r281`（缓存键带版本号，旧缓存一次性作废）。

### 4.2 分析层：容器词汇表

新增 `org.fathom.dfa.analyze.ContainerElements`，只放**词表**（跟 Plumb 的 `AccessPathBuilder` / `TacAccessPath` 同形：键是下标的文本形式，键的已知程度是键的一部分）：

| 成员 | 归类 | 元素 |
| --- | --- | --- |
| `push_back` / `emplace_back` | 追加 | 末尾 ⇒ 下一个下标 |
| `insert` | 追加 | 位置是 `end()` ⇒ 末尾；位置是 `begin()` ⇒ 第 0 格；其它 ⇒ 未解析 |
| `back` | 读 | **最后一格**（键 `last`） |
| `front` | 读 | 第 0 格 |
| `at(k)` / `operator[](k)` | 读 | 第 `k` 格 |

**词表故意很短**：`push_front`（会把所有元素往后挪）、`emplace`（位置取决于容器种类）、`append`（那是 `std::string` 的方法，不是容器的）都不在其中。把它们当成追加，会写出一个它并没有填的格子，之后被调方读哪一格都会报。

**词表是量出来的，不是猜出来的**：把语料里全部 7110 个 72/73/74 变体文件扫一遍，容器上被调用的成员只有三种组合：

| 变体 | 调用方 | 被调方 |
| --- | --- | --- |
| 72 | `end` + `insert` | `[]` |
| 73 | `push_back` | `back` |
| 74 | 无（`map[k] = data`） | `[]` |

⇒ 词表覆盖了语料用到的全部成员，没有漏项；反过来，语料里也没有词表之外需要支持的形状。

### 4.3 分析层：容器元素进元素表

`TaintChecker` 里新增三块：

1. **`containerSlotsOf`**（进不动点之前跑一次）：把函数里每一次追加按顺序排好，给它一个**下标**——容器当时已装了多少格。第 0 次追加装第 0 格，第 1 次装第 1 格，依此类推。
   - 容器的长度**已知**的条件：它不是形参、没被赋过值、不是文件作用域变量。三者任一不满足 ⇒ 该格的下标**未解析**（`?`）。
   - 追加位置不是 `end()` / `begin()` ⇒ 该容器的「最后一格」不再可知 ⇒ 不记 `last`。

2. **`applyContainerAppend`**（不动点里）：追加的值被污染 ⇒ 元素表里 `(容器, 下标)` 记一条；若是该容器最后一次追加 ⇒ 再记一条 `(容器, last)`。

3. **`applyContainerRead`**（不动点里）：读成员的调用，若它读到的那一格在元素表里是脏的 ⇒ **调用结果被污染**。这是数组那条老规则（`*(gep)` 的载入会带上元素的污点）在容器上的对应物。

不动点会重复走函数，所以下标必须在**进不动点之前**算好 —— 追加的顺序不能跟着迭代次数变。

### 4.4 路径：未解析的键覆盖一切

`ParamPath.reaches` 加一条：某一侧的下标是**未解析**（`i:?`）时，它覆盖对方任何下标。这与 Plumb 的 `MapKeySet` 覆盖规则同形。

### 4.5 被调方：`back()` 说得出「最后一格」

`traceSinkArgToParam` 多认一种形状：结果来自**成员调用**时，这个值是「成员所属对象的一格」。于是：

```c
void badSink(list<char *> dataList) { char *data = dataList.back(); ... }
```

的被调方暴露摘要里多一条 `param[i:last]`；调用方（填了容器、最后一次追加是脏的）说 `param[i:last]` ⇒ 两边对上。

### 4.6 两种下降级都要认（这一轮的真正修复）

`TaintChecker.memberCallOf` 现在同时认两种形状：

```java
// 成员名形状：R88A-1 把方法名留成了 callee，对象在 receiver 里
if (call.receiver() != null
        && call.function() instanceof TacOperand.TacConst callee
        && callee.value() instanceof String name) {
    return new MemberCall(call.receiver(), name);
}
// 成员读形状：名字在成员读这一步，要再往前追一跳
...
```

⇒ 语料（成员名形状）与默认形状（成员读形状）都能走通。

### 4.7 用例框架：让用例能指定下降级形状

一个只会问一种形状的套件，分不清「分析认得两种」与「分析只认套件恰好用到的那一种」。所以 `MiniCase` 多一个分量 `memberCallName`，`MiniCases.run` 在**每个**翻译单元 build 之前按它设置开关（开关是一次 build 生效的，跨文件用例必须逐文件设，跟驱动一样）。

## 5. 用例

新增 **30** 条 mini-case（`R281ContainerMiniCases`），用例从 349 → **379** 条，测试项从 351 → **381** 项，**0 失败**。

量具是这个文件的重点 —— 「不报」的那些才是难做的：

| 用例 | 形状 | 实测 |
| --- | --- | --- |
| `c78-r281-vector-back-report` | 脏值追加进去，被调方读最后一格 | 1 |
| `c78-r281-vector-back-clean-quiet` | 同上但没人污染 | 0 |
| `c78-r281-vector-back-last-tainted-report` | 脏值是**最后**一次追加的 | 1 |
| `c78-r281-vector-back-last-clean-quiet` | 脏值是**第一次**追加的，最后一格干净 | **0** |
| `c78-r281-vector-index0-report` | 脏值在第 0 格，被调方读第 0 格 | 1 |
| `c78-r281-vector-other-index-quiet` | 脏值在第 1 格，被调方读第 0 格 | **0** |
| `c78-r281-vector-index1-report` | 脏值在第 1 格，被调方读第 1 格 | 1 |
| `c78-r281-list-back-report` / `-clean-quiet` | `list` | 1 / 0 |
| `c78-r281-other-member-quiet` | 一个**不是**容器的成员函数（`h.store(buf)`） | 0 |
| `c78-r281-same-file-report` | 同一个函数里填了又读 | 1 |
| `c78-r281-insert-end-report` | `insert(end(), 1, buf)`，被调方读第 0 格 | 1 |
| `c78-r281-insert-begin-report` | `insert(begin(), buf)`，被调方读第 0 格 | 1 |
| `c78-r281-insert-begin-other-index-quiet` | 同上但被调方读第 1 格 | **0** |
| `c78-r281-container-param-report` | 容器是形参（该格下标未解析） | 1 |
| `c78-r281-juliet72-vector-report` / `-xtu-report` / `-good-quiet` | 72 的形状 | 1 / 1 / 0 |
| `c78-r281-juliet73-list-report` / `-good-quiet` | 73 的形状 | 1 / 0 |
| `c78-r281-juliet74-map-report` / `-good-quiet` | 74 的形状 | 1 / 0 |
| `c78-r281-append-in-callee-gap` | 容器是**被调方**填的 | 0（`KNOWN_GAP`） |
| `c78-r281-membername-vector-report` / `-list-report` / `-map-report` | **成员名形状**的 72 / 73 / 74 | 1 / 1 / 1 |
| `c78-r281-membername-vector-clean-quiet` | 成员名形状，没人污染 | 0 |
| `c78-r281-membername-vector-other-index-quiet` | 成员名形状，脏值在别的格子 | **0** |
| `c78-r281-membername-list-first-append-quiet` | 成员名形状，脏值是第一次追加 | **0** |
| `c78-r281-membername-vector-samefile-report` | 成员名形状，同一个文件里填了又读 | 1 |

闸门（`r270_mini_case_gate.py`）：基线重写到 **379** 例（345 as-expected / 27 known-gaps / 7 known-false-positives），`--self-check` **PASSED**。

## 6. A/B 测量

### 6.1 全模块 A/B

旧侧 = 上一轮的提交（`ebe7a3c`）的引擎，新侧 = 工作树；两侧同一份 runner、同一条命令行，只有被测的引擎不同。

| | 测试类 | 测试项 | 失败 | 错误 |
| --- | --- | --- | --- | --- |
| 旧侧 | 282 | 1727 | 0 | 0 |
| 新侧 | 282 | 1757 | 0 | 0 |

动了的类：**1** 个。

- `MiniCaseSuiteTest`：旧 [351, 0, 0, 0] → 新 [381, 0, 0, 0]

⇒ 用例套件多出来的 30 项来自本轮新增的 30 条用例（一条用例可以写几项断言），其余 281 个类一个都没动。

### 6.2 语料 A/B

语料口径按**驱动类**解析（旧侧 `18` 个驱动，`66464` 个文件）。

| 驱动 | 旧 TP/FP/FN/TN | 新 TP/FP/FN/TN |
| --- | --- | --- |
| Cwe134 | 4024 / 0 / 896 / 4920 | 4264 / 0 / 656 / 4920 |
| Cwe23 | 2780 / 0 / 1120 / 3900 | 2980 / 0 / 920 / 3900 |
| Cwe36 | 2780 / 0 / 1120 / 3900 | 2980 / 0 / 920 / 3900 |
| Cwe78 | 6430 / 0 / 1370 / 7800 | 6670 / 0 / 1130 / 7800 |

| | TP | FP | FN | TN |
| --- | --- | --- | --- | --- |
| 旧侧 | 34919 | 8250 | 31545 | 58214 |
| 新侧 | 35799 | 8250 | 30665 | 58214 |
| 差 | +880 | +0 | -880 | +0 |

驱动数：18；动了的驱动：4。

**涨的正好是容器变体那一格**。把两侧的漏报文件名按 flow variant 分组（`72a`/`72b`/`73a`/`73b` 是 `vector` 与 `list` 跨文件那一族，`74` 是 `map`）：

| 家族 | 72a | 72b | 73a | 73b | 合计 |
| --- | --- | --- | --- | --- | --- |
| CWE134 | 60 | 60 | 60 | 60 | **+240** |
| CWE78 | 60 | 60 | 60 | 60 | **+240** |
| CWE23 | 50 | 50 | 50 | 50 | **+200** |
| CWE36 | 50 | 50 | 50 | 50 | **+200** |

**修好的漏报 880 条，全部落在 72/73 这四格上；新出现的漏报 0 条。** `74`（`map`）不在表里 —— 它在 R280 就已经通了。

**误报一条没多**（8250 → 8250），**好的一半没有被带进来**（TN 58214 → 58214）。

### 6.3 `fathom-clang`

`ClangTranslator` 的改动不在 `-pl fathom-dfa -am` 的 reactor 里，所以单独跑：`mvn -o -pl fathom-clang -am test` ⇒ **134 项测试，0 失败**，BUILD SUCCESS。

## 7. 边界

- **容器是形参时，那一格的下标未解析** ⇒ 键是 `?` ⇒ 它覆盖任何一格 ⇒ 被调方读哪一格都会报。这是 may 语义的代价（Plumb 的 `MapKeySet` 同形）。
- **`push_front` / `emplace` / `append` 不在词表里** ⇒ 这些流仍然漏（`KNOWN_GAP`），但不会误报。
- **容器由被调方填**（调用方把容器交给 `g(v)`，`g` 里追加）⇒ 污点不从被调方流回调用方 ⇒ 漏（`KNOWN_GAP`，用例 `c78-r281-append-in-callee-gap`）。
- **容器的长度只在「本地、没被赋过值、不是文件作用域变量」时已知**。一个非空的容器（`std::vector<int> v(10);`）会被当成空的 ⇒ 下标可能算错。
- **`insert(pos, count, value)` 的 count 被当成至少 1**。count 为 0 时（空插入）本不该占一格，但实现取 `max(1, count)` ⇒ 之后的槽位下标会整体错位。语料里 8322 个 `insert()` 调用**全部**是 `insert(pos, 1, value)`（count 恒为 1），所以这条边界在本轮的任何测量上都不会发生；它是下一轮要修的一处实现偏差，本轮不改，是为了保证「提交的代码」与「测出来的数字」严格对应。
- **本轮只做元素级**。容器对象本身（整体被污染）不在本轮范围内。
- **`IR_VERSION` 升到 `r281`** ⇒ 磁盘上的旧 TAC 缓存一次性作废。

## 8. 数字

| 量 | 旧 | 新 | 差 |
| --- | --- | --- | --- |
| 用例条数 | 349 | 379 | +30 |
| 闸门基线 | 349 例（316 / 26 / 7） | 379 例（345 / 27 / 7） | +30 |
| 全模块测试项 | 1727 | 1757 | +30 |
| 全模块失败 / 错误 | 0 / 0 | 0 / 0 | +0 / +0 |
| 语料 TP | 34919 | 35799 | +880 |
| 语料 FP | 8250 | 8250 | +0 |
| 语料 FN | 31545 | 30665 | -880 |
| 语料 TN | 58214 | 58214 | +0 |

（闸门基线一列的三个数依次是 as-expected / known-gaps / known-false-positives。）

- 用例口径：379 条用例、381 项测试，0 失败；`r270_mini_case_gate.py --self-check` **PASSED**。
- 全模块口径：282 个测试类，两侧的类集合相同，只有用例套件那一个动了。
- 语料口径：18 个驱动、66464 个文件。
- 「修复前」的口径：同一批用例跑在上一轮提交的引擎上 —— **381 项测试、14 个失败**。失败的 14 条全是本轮该报的容器用例：11 条是默认形状（缺的是容器槽位这套机制本身），3 条是成员名形状（缺的是两种下降级都要认）。
- 语料上涨的真阳性全部落在污点家族：Cwe134 +240、Cwe23 +200、Cwe36 +200、Cwe78 +240。
