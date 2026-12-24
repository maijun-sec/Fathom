# R277：污点住在哪个存储里

## 1. 这一轮要做什么

R276 把「挂在路径上的污点」做到了「变量 + 多级路径」。R276 §8 留了四条洞，这一轮全收：

| R276 留下的洞 | 挡路的是什么 | 修在哪一层 |
| --- | --- | --- |
| 两级 helper 的函数指针（`outer → inner → fp`） | 曝光链只在 sink 调用处生成，两个**非 sink** helper 之间的转发没有 pass-through | 分析层 |
| 被调者写进调用者的存储 | 被调者把形参写脏了，调用方的实参看不到——单文件与跨文件是同一件事 | 分析层（摘要 + 写回 + 闸门） |
| 结构体从被调者返回 | 返回值摘要带的是**值级**污点，不带字段级 | 分析层（摘要） |
| 路径的根是变量的 SSA 名 | Plumb 的 `AccessPathBuilder` 把根做成**分配标识**，存取路径的 store 整个程序共享 | 分析层（路径） |

四条都落在分析层，所以本轮不动前端。

## 2. 先量：这些形状今天一条都不报

两个探针：`ProbeR277`（21 条，曝光链 / 形参写 / 返回值）与 `ProbeR277D`（9 条，路径的根，外加 TAC dump）。

修复前的读数：

| 形状 | 修复前 | 修复后 |
| --- | --- | --- |
| funcptr 经两级 helper | 0 | **1** |
| funcptr 经三级 helper | 0 | **1** |
| funcptr 经 helper 再经普通 helper | 0 | **1** |
| funcptr 经两级 helper，干净的那次调用 | 0 | 0 |
| funcptr 经两级 helper，两个调用点只有一个脏 | 0 | **1** |
| 被调者写调用者的数组元素 | 0 | **1** |
| 被调者写调用者的结构体成员 | 0 | **1** |
| 被调者把源读进调用方的行 | 0 | **1** |
| 被调者把源读进调用方的缓冲区 | 1 | 1（走通的路变了，见 §4.3） |
| 跨文件：写元素的被调者在另一个文件 | 0 | **1** |
| 跨文件：读源的被调者在另一个文件 | 0 | **1** |
| 结构体从被调者返回 | 0 | **1** |
| 跨文件：结构体从另一个文件的被调者返回 | 0 | **1** |
| 被调者在形参的指针上算路径（`slot[1] = v`） | 0 | **1** |
| 下标由调用方传入（`set(&arr[0], 1, buf)`） | 0 | **1** |

精度量具全部**保持 0**：

| 形状 | 修复前 | 修复后 |
| --- | --- | --- |
| 同一个数组的另一个元素 | 0 | 0 |
| 同一个结构体的另一个成员 | 0 | 0 |
| 同一个二维数组的另外一行 | 0 | 0 |
| 相对路径写到的元素之外的另一个元素 | 0 | 0 |
| 另一个文件里同名的局部 | 0 | 0 |
| 干净的那次 helper 调用 | 0 | 0 |

## 3. 四条洞的根因

### 3.1 曝光链没有 pass-through

曝光链只在**sink 调用处**生成。两个 helper 之间的转发（`outer` 把函数指针传给 `inner`）不是一次 sink 调用，所以链断在那里。

修法不是引入「延迟曝光」这种新概念，而是**把调用点往上追一层**：

```
f 里:      outer(fp, buf)          → fp 是形参，看不见它指向谁
outer 里:  inner(fp, buf)          → fp 仍是形参
inner 里:  fp(buf)                 → 这里才是 sink
```

`resolveFunctionPointerThroughChain` 从调用点出发：函数指针在调用点是形参时，查 `callSitesByCallee` 找出谁把实参传给了这个形参，用 `parameterIndexOf` 定位它在上一层的实参位置，直到某层能给出具体函数名。

### 3.2 被调者写进调用者的存储——三处都要动

这一条不是一处开关，是三个环节各缺一块。

**第一处：摘要。** 需要一个「被调者经形参写了什么」的摘要。形状照 Plumb 的 `SideEffect.writesParamIndices` 与 `FieldOp`：Plumb 记的是被调者会改哪些形参，Fathom 还要多记**污点的来源**——因为来源决定这次写在这个调用点算不算数。

`ParamWriteTaintCauses` 认三种 TAC 形状：

| C 的形状 | TAC | 摘要 |
| --- | --- | --- |
| `fill(char **slot, char *v) { *slot = v; }` | `*(slot_0) = v_0` | 写了形参 0 的**整个被指对象** |
| `fill(struct box *b, char *v) { b->text = v; }` | `*(b_0) = insertvalue(load_0, v_0, 0)` | 写了形参 0 被指对象的**第 0 个字段** |
| `load(char *row) { read(0, row, 64); }` | `call_0 = read_0(0, row_0, 64)` | 源把形参 0 的被指对象填了 |

**第二处：写回。** 摘要只说「写了形参 0」，还要说「落到调用方的哪个位置」。`taintArgumentLocation` 按实参的形状分三种位置：读数组元素的变量（位置是那个**元素**）、`&arr[0]`（位置是那个**元素**）、`&b` 且被调者写了某个字段（位置是那个**字段**）。

**第三处：闸门。** 这一处是最容易漏的，而且它拦住的不是「报不出来」，是「整段扫描都没跑」。

`checkFunction` 在扫函数内 sink 之前有一道闸门 `functionHasReachableSinkSource`：它问「这个函数里有没有源能到达 sink」，答「没有」就整段 return。这道闸门是 R90-3.5 用来压掉「隧道 helper」的，判据之一是 R395 段——**扫函数里所有调用，找出实参里有当前 sink 实参、且被调者含源的调用**。

问题在于 R395 段按 **SSA 变量同一性**匹配。看这一行：

```c
void load(char *row) { read(0, row, 64); }
void f(void) { char slot[4][64]; load(slot[1]); system(slot[1]); }
```

TAC 是：

```
gep_0 = gep slot_0, 1
load_1 = *(gep_0)
call_0 = load_0(load_1)      ← 被调者收到的是 load_1
load_2 = *(gep_0)
call_1 = system_0(load_2)     ← sink 收到的是 load_2
```

`load_1` 与 `load_2` 是**两个不同的 SSA 变量**，但指向同一个元素 `slot[1]`。R395 段按变量名比，于是说「这个 sink 实参没被任何含源的调用见过」，闸门返回 false，函数内扫描整段被跳过——发射点根本没走到。

修法是按**存储同一性**匹配：`sameStorage` 先比 SSA 名与版本，再比元素路径。元素路径相同就是同一块存储。

> 顺带纠正 R276 §8 的一条归因：`c78-r276-xtu-2d-row-source-report` 当时被记成「跨文件的缺口」，实际不是——元素表与字段表是 `initFunction` 的**局部变量**，跨文件本身是通的；缺的是「被调者经形参写进调用者的存储」，单文件同形状 `c78-r275-array-element-from-callee-report` 同样是缺口。文件边界只是附带。

### 3.3 返回值摘要不带字段级

`ReturnTaintCauses` 的摘要原来只记「返回值整体有没有污点」。结构体从被调者返回时需要的是**字段级**：被调者写了 `b.text`，那返回的聚合体就不是「整体脏」，而是「第 0 个字段脏」——整体脏会把同一个结构体的其它字段也拖进结论。

`Shape` 因此增了第三个分量 `fieldCauses`（`Map<Integer, FieldShape>`），`walk` 增了 `InsertValue` 分支：聚合体本身不整体污染，只记被写字段。调用点把字段表写到 call 的 target，Assign 规则负责让字段表随拷贝传播（`b = mk(buf)` ⇒ `b_1 = call_1`，字段表跟到 `b_1`）。

### 3.4 路径的根：被调者算出来的相对路径

Plumb 的 `AccessPathBuilder` 把路径的根做成**分配标识**（`type@site:context`），知道不了的时候退到 `var:<文件>#<名>` 这个粗根，存取路径的 store 整个程序共享。

Fathom 的元素表与字段表是 per-function 的局部变量，根是根变量的 SSA 名。跨文件靠调用点回填已经通了（§3.2 的第二处），但被调者**自己算出来的路径**回填不进去：

```c
static void set(char **slot, char *v) { slot[1] = v; }
void f(void) { char buf[64]; char *arr[4]; read(0, buf, 64);
               set(&arr[0], buf); system(arr[1]); }
```

被调者的 TAC 是：

```
gep_0 = gep slot_0, 1
*(gep_0) = v_0
```

这个 `1` 是**相对被调者形参的被指对象**的偏移，不是调用方 `arr` 的下标。调用方的实参 `&arr[0]` 说的是「被指对象从 `arr[0]` 开始」，两者要接上，得由**调用方**把相对路径 re-root 到自己的存储上。

于是摘要多了一个 `path` 分量，调用点多了一个 `taintRelativeLocation`：

| 环节 | 做什么 |
| --- | --- |
| `ParamWriteTaintCauses.writtenThroughGep` | 认出「store 的地址是形参的 GEP」，把 GEP 的下标记成相对路径 |
| `ParamWriteTaintCauses.indexText` | 下标是字面量就记字面量；下标是被调者的形参就记 `$<形参序号>` |
| `TaintChecker.taintRelativeLocation` | 用调用方实参的地址算出偏移，加到调用方自己的下标上 |

`&arr[0]` 说的下标是 0，相对路径是 1 ⇒ 落点是 `arr[1]`。相对路径的下标是调用方传进来的形参（`set(&arr[0], 1, buf)`）时，调用点把调用方的实参值代进去。

调用方**放不下**这个路径时不报：下标既不是字面量也不是调用方传的实参、相对路径超过一级，都是放不下就宁可不报（放不下 ⇒ 污点到不了 sink ⇒ 漏报方向，不是过报方向）。

## 4. 实现

### 4.1 分析层（fathom-dfa）

| 文件 | 改动 | 作用 |
| --- | --- | --- |
| `ParamWriteTaintCauses`（新增） | `Link(written, field, cause, path)`；认 store / insertvalue / 源调用三种形状 | 被调者经形参写了什么、污点从哪来、路径在哪 |
| `ReturnTaintCauses` | `Shape` 增 `fieldCauses`；`walk` 收 `TacOperand` 并增 `InsertValue` 分支 | 返回值摘要带字段级 |
| `TaintChecker` | `elementProducerByFunction`（按函数保存元素生产表） | 闸门要算元素路径，生产表不能是局部变量 |
| `TaintChecker` | `sameStorage` / `elementPathInFunction` | 按存储同一性而非 SSA 变量名匹配 |
| `TaintChecker` | `applyParameterWrite` + `taintArgumentLocation` + `taintRelativeLocation` | 写回到调用方的位置 |
| `TaintChecker` | `resolveFunctionPointerThroughChain` | 曝光链的 pass-through |
| `TaintChecker` | `addIndirectExposures` 改用上一条 | 间接调用经 helper |
| `TaintChecker` | `taintFromReturnValue` 增字段级写回；Assign 规则让字段表随拷贝走 | 返回的聚合体 |

### 4.2 三处讲究

1. **新规则不并进旧的 else-if 链**。R275 踩过一次：另起一个分支放在前面，它会匹配所有 Assign，把旧规则整个挡死。本轮的 `applyParameterWrite` 是**链外的独立 if**。
2. **`instanceof` 的模式不能是无条件的**。模块按 release 17 编译，`GetElementPtr.target()` 的声明类型已经是 `TacVar`，再写一次 `instanceof TacVar` 就是无条件模式，编译直接失败——直接取 `g.target()`。
3. **元素表 / 字段表 / 生产表保持 per-function 局部变量**。跨文件的通路靠调用点回填（R277-B）与返回值摘要（R277-C），不需要把表提升成程序级——提升成程序级就要处理「两个不同对象经同一个变量名到达会共用槽位」这个过报方向，那是 R277-D 的下一段。

### 4.3 「被调者把源读进调用方的缓冲区」这一条

这一条修复前后都是 1，但它**走的路变了**：修复前它靠 R395b（「被调者含源 ⇒ 污点调用方的实参」），修复后它也走新写的写回规则。两条路给出同一个读数，所以它在用例里是**回归量具**而不是新能力。

## 5. 用例

新增 25 条（`R277StorageMiniCases`），翻案 7 条：

| 用例 | 之前 | 现在 |
| --- | --- | --- |
| `c78-r275-struct-member-from-callee-report` | KNOWN_GAP | **AS_EXPECTED** |
| `c78-r275-array-element-from-callee-report` | KNOWN_GAP | **AS_EXPECTED** |
| `c78-r275-struct-from-callee-report` | KNOWN_GAP | **AS_EXPECTED** |
| `c78-r276-funcptr-two-helpers-report` | KNOWN_GAP | **AS_EXPECTED** |
| `c78-r276-xtu-2d-row-source-report` | KNOWN_GAP | **AS_EXPECTED** |
| `c78-r276-xtu-struct-from-callee-report` | KNOWN_GAP | **AS_EXPECTED** |
| `c78-layer-struct-returned-report` | KNOWN_GAP | **AS_EXPECTED** |

新增的 25 条里，17 条是关掉的洞（应当报 1 条），8 条是精度量具（必须保持 0）。

## 6. A/B

两侧共用同一份 runner、同一份非引擎类、同一条命令行，只有被测引擎不同：old = 本轮开始前的那个提交（`96a4672`，本轮改的跟踪文件全部 checkout 回去、本轮新增的文件移出树），new = 工作树。跑的是**全模块**，没有测试类选择器。

两侧各自 `clean test`，报告目录在每侧开跑前清空——否则上一侧的报告会被算进这一侧的类集合里。

old 侧还额外校验过：checkout 之后 `TaintChecker` 的源码里没有 `applyParameterWrite`，两个新增文件也不在树里。类路径上排在最前面的那份引擎，必须真的是被测的那一份。

| | 测试项 | 失败 | 错误 | 跳过 | 测试类 |
| --- | --- | --- | --- | --- | --- |
| old（`96a4672`） | 1655 | 0 | 0 | 6 | 282 |
| new（工作树） | **1680** | **0** | 0 | 6 | 282 |

多的 25 项就是新增的 25 条用例。

**逐类比较：282 个类里只有 1 个动了。**

| 类 | old | new | 为什么动 |
| --- | --- | --- | --- |
| `io.github.maijunsec.fathom.dfa.minicases.MiniCaseSuiteTest` | 279 项 / 0 失败 | 304 项 / 0 失败 | 本轮新增的 25 条用例 |

其余 281 个类读数**逐项完全一致**：既没有新的真阳性，也没有新的误报——包括那 33 个读 Juliet 语料的类。

> 两侧的类集合完全相同（脚本逐类比对，类集合不同就拒绝合并）。R276 那一轮数到 283 个类，是因为报告目录里留着上一次显式选类的 `Cwe78InlineDebug` 报告；本轮每侧开跑前清空报告目录，所以是 282 个真跑过的类。
>
> 两侧的模块汇总行前缀是 `[WARNING]`（有跳过项时 maven 用 WARNING 而不是 INFO）。A/B 脚本里取汇总的正则只认 `[INFO]`/`[ERROR]`，于是打印出来的是上游 `fathom-tac` 模块的 342 而不是 `fathom-dfa` 的；表里用的是从两侧日志里直接取的 `fathom-dfa` 汇总行，逐类比较不受影响。

## 7. 边界：这一轮刻意没做的

1. **路径的根仍然是变量的 SSA 名，不是分配标识**。本轮做的是把**被调者算出来的相对路径**re-root 到调用方的存储上（§3.4），根本身没换。Plumb 的 `AccessPathBuilder` 还要更进一步：根是分配标识（`type@site:context`），退到 `var:<文件>#<名>` 粗根，存取路径的 store 整个程序共享。Fathom 的元素表与字段表现在还是 per-function 的局部变量，所以「两个不同对象经同一个变量名到达会共用槽位」这个过报方向**还在**，只是当前还没有形状能把它测出来。元素表与字段表的键要从「根 SSA 名」换成「分配标识」是下一步。
2. **相对路径只支持一级**。`slot[1][2]` 这种多级的相对路径放不下（`taintRelativeLocation` 直接返回 false），宁可不报。
3. **相对路径的下标必须是字面量**。调用方传的实参不是字面量时，路径放不下，不报。
4. **被调者写进调用者的存储，只认三种形状**：整个被指对象、一个字段、源填缓冲区。被调者把**整个结构体**经形参写回来（`*slot = agg`）没有单独处理——它落进「整个被指对象」这一档，聚合体不会被整体污染，但字段级信息不会跟着走。
5. **曝光链的 pass-through 只解函数指针**。普通值的转发链（R5 的 cross-function 机制）本来就能走多层，函数指针这一档才是新的。
6. **元素路径深度上限 8**：GEP 基是 Load 结果时沿 Load 的地址续接路径，超过 8 层就断。
7. **下标是变量时**路径的末端是变量的 SSA 名，不是它的值。同一变量的两次下标会撞在一起；两个不同变量但值相同时不会撞。前者偏保守，后者偏精确。

## 8. 数字

| 项 | R276 | R277 |
| --- | --- | --- |
| 门禁用例数 | 277 | **302** |
| as-expected | 234 | **266** |
| known-gap | 36 | **29** |
| known-false-positive | 7 | 7 |
| 套件项数 | 311 | **336** |

known-gap 从 36 到 29：翻掉 7 个，没有写下新的。**少下来的这些全是关掉的洞**。

门禁基线是清单式的（每条 case 一行），新增 25 条 + 翻案 7 条必须 `--update-baseline` **显式**重写，否则门禁会把「新增」当成「有一批用例悄悄不跑了」而报红。基线本身的两半（四个汇总数字 vs 清单）互相对账，对不上就是基线坏了，是错误而不是默认值。
