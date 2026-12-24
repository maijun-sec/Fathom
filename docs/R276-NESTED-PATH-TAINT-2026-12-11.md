# R276：把路径再往里推一层

## 1. 这一轮要做什么

R275 把「挂在路径上的污点」做到了「变量 + 一级路径」：结构体成员、数组元素、指针后面还有指针。

R275 §8 列了四条没做的，这一轮收前三条：

| R275 留下的洞 | 挡路的是什么 |
| --- | --- |
| 嵌套字段与结构体数组 | **前端丢了写**：那次 `insertvalue` 的结果在 TAC 里是死值 |
| 两层数组 | **前端丢了一维**：`char slot[4][64]` 被映成 `char[4]` |
| 函数指针经 helper | **被调者看不见形参指向谁**：要能从调用点回读 |
| 跨过程的路径污点 | 被调者写进调用者的存储，调用方看不到 |

前两条是 TAC 的事，分析层补不了；第三条是分析层的事，前端补不了。这三条的**修法分属两层**，本轮把它们合到一起。第四条只关掉了一半（跨文件的间接调用经 helper 做了，见 §6）。

## 2. 先量：这些形状今天一条都不报

三个探针：`ProbeR276`（21 条）、`ProbeR276Wave`（36 条，含跨文件）、`ProbeR276Domain`（7 条，k=2 与 alias 敏感）。

修复前的读数（`tmp/r276_probe_base_u8.txt`）：

| 形状 | 修复前 |
| --- | --- |
| 嵌套结构体字段 | 0 |
| 结构体数组 | 0 |
| 两层数组 | 0 |
| 函数指针经 helper | 0 |
| 二维 char 数组：源填一行、sink 读它 | 0 |
| 二维指针数组：源填一行、sink 读它 | 0 |

同时量了四个「不该报」的形状，它们的读数是 0，而且必须**继续**是 0：

| 形状 | 修复前 | 修复后 |
| --- | --- | --- |
| 同一个结构体的另一个成员是干净的 | 0 | 0 |
| 同一个数组的另一个元素是干净的 | 0 | 0 |
| 另一个变量下标指向的元素 | 0 | 0 |
| 脏元素之后的干净元素 | 0 | 0 |

这四个是**精度**的量具：规则一旦把整个结构体或整个数组染脏，它们就会从 0 变 1。

## 3. TAC 的形状：三个问题分属两层

### 3.1 前端丢了嵌套字段的写

修前（`R275TacDump` 对 `o.in.text = buf;`）：

```
o_0 = alloca struct outer{struct inner{char* text} in}, o
field_0 = extractvalue o_0, 0                        ← 取出内层聚合
field_assign_text_0 = insertvalue field_0, buf_0, 0 ← 写叶字段
                                                        ← 这个结果没人用，死值
field_1 = extractvalue o_0, 0                        ← 读的还是旧版本
```

写被降级成一次 `insertvalue`，但结果**没有写回根**。后面读的是旧版本，所以 `o.in.text` 拿到的是没写进去的值。

结构体数组同理（`boxes[0].text = buf;`）：

```
gep_0 = gep boxes_0, 0
load_0 = *(gep_0)
field_assign_text_0 = insertvalue load_0, buf_0, 0    ← 死值
gep_1 = gep boxes_0, 0
load_1 = *(gep_1)                                     ← 读的是旧元素
```

修后（`ExpressionTranslator.writeThroughFieldChain`：从根向外逐层 extractvalue、叶向根逐层 insertvalue，再按根的种类写回）：

```
field_0 = extractvalue o_0, 0
field_assign_text_0 = insertvalue field_0, buf_0, 0
o_1 = insertvalue o_0, field_assign_text_0, 0         ← 写回根
field_1 = extractvalue o_1, 0                         ← 读的是新版本
```

```
gep_0 = gep boxes_0, 0
load_0 = *(gep_0)
field_assign_text_0 = insertvalue load_0, buf_0, 0
*(gep_0) = field_assign_text_0                        ← 写回元素
```

根的种类决定写回方式：

| 根是什么 | 怎么写回 |
| --- | --- |
| 一个变量（`o.in.text = v`） | `ctx.freshVersion(rootId, rootType)` 重版本化，后面的读自然落到新版本 |
| 数组下标（`boxes[0].text = v`） | `ctx.store(gep 地址, newAgg)` |
| 指针后面（`bp->text = v`） | `ctx.store(指针, newAgg)`，到解引用深度为止，上层不变 |

**为什么必须在 TAC 侧修**：那次 `insertvalue` 的结果在 TAC 里是死值。分析层拿到的是「一条没有结果的写」，它根本没有一条指令能看见「写没了」这件事。补在分析层只能靠猜。

### 3.2 前端丢了一维

CDT 的 C++ parser 把 `char slot[4][64]` 放在**同一个** `CPPASTArrayDeclarator` 的多个 array modifier 里，顺序是源码序（`[0]=4, [1]=64`）。

修前前端只取了一个维度：

```
slot_0 = alloca char[64], slot       ← 修前
slot_0 = alloca char[4][64], slot     ← 修后
```

`TacType.Array` 是嵌套的：`Array(Array(char,64),4)`。所以要按 modifier **逆序**逐层包——先 `[1]=64` 得 `Array(char,64)`，再 `[0]=4` 得 `Array(Array(char,64),4)`。

打印按 **C 序**（`TacType.Array.toString`）：`char[4][64]`，不是 `char[64][4]`——后者读起来像另一个类型。

### 3.3 函数指针形参：名字和类型都错位

CDT 的形状：`void (*fp)(char *)` 写成形参时，声明链是「function declarator（名字空）→ nested declarator（名字 `fp`、指针 `*` 在这里）」。

修前两处对不上：

- 形参列表里写的是 `?_0`（function declarator 名字空），函数体里用的是 `fp_0`；
- 形参类型是 `void`（没认出这是函数指针）。

修后：沿嵌套声明链找第一个非空名字（`DeclaratorTranslator.declaratorName`），指针算子在上层时产出 `Pointer(Function(...))`。

还有一处：`void (*local)(char*) = fp;` 修前被降成 `local_0 = "fp"`——一个字符串常量，拷贝关系整个丢了。修后：初始化值是**可见的函数定义**时赋**变量**（`ctx.currentVersion`），否则才是 `TacConst`。

## 4. 实现：前端四处，分析层五处

### 4.1 前端（fathom-tac）

| 改动 | 位置 | 作用 |
| --- | --- | --- |
| 多维数组按 modifier 逆序逐层包 | `DeclaratorTranslator.wrapType` | `char[4][64]` 不再丢一维 |
| 指针算子在上层时产出 `Pointer(Function(...))` | `DeclaratorTranslator.wrapType` | 函数指针形参不再是 `void` |
| 沿声明链找名字 | `DeclaratorTranslator.declaratorName` | 形参名对得上函数体 |
| 形参名改用 `declaratorName` | `DeclarationTranslator` | 同上 |
| 函数指针局部拷贝赋变量 | `DeclarationTranslator` | `local = fp` 的关系可见 |
| 写穿字段链 | `ExpressionTranslator.writeThroughFieldChain` | 嵌套字段与结构体数组的写不再丢 |
| 多维数组按 C 序打印 | `TacType.Array.toString` | `char[4][64]` 读起来对 |

### 4.2 分析层（fathom-dfa，`TaintChecker`）

| 改动 | 作用 |
| --- | --- |
| 元素表键从「(基变量, 首下标)」推广为「(根 SSA 名, 完整下标路径)」 | 二维数组的 `slot[1][0]` 与 `slot[1][1]` 才能区分 |
| 新增 `elementProducerByName`（含 GEP / Load / Cast） | 两维路径接得上 |
| 元素表值升级为 `ElementTaint`（`whole` 布尔 + 字段表） | 结构体数组元素经内存往返后仍保留字段级信息 |
| 新增字段级污点表 `taintedFieldByAggregate` | `ExtractValue` 字段精确判定 |
| `addIndirectExposures` + 一组调用点索引 | 间接调用经 helper |

三处讲究：

1. **新分支必须合并进旧分支，不能另起一个分支放在前面**。另起一个分支，它的条件会匹配所有 Assign / 所有 ExtractValue，把旧规则整个挡死。R275 踩过一次：8 条既有用例当场变红。
2. **`instanceof` 的模式不能是无条件的**。模块按 release 17 编译，`TacInstruction.GetElementPtr.target()` 的声明类型已经是 `TacVar`，再写一次 `instanceof TacVar` 就是无条件模式，编译直接失败——直接取 `g.target()`。
3. **元素生产表单独建，不动既有的 `producerByName`**。后者服务于 `baseVarsOf` 和 `AddressOfResolver`，动它会牵连别的规则；新的表带 Load，两维路径才接得上。

### 4.3 间接调用经 helper 的机制链

被调者拿到的是形参，它看不见这个指针指向谁。所以解在**调用者**这一侧：

```
f 里:   call(fp, buf)                 → 记录一条 deferred candidate（argIdx=1）
postPass: 把 call 的 exposure 写成 SinkExposure(1, "system")
exposuresFor 命中 → emitExposedCalls → "Tainted value flows into system via call"
```

配套的三个索引：`callSitesByCallee`（initEngine 建）、`indirectCallsByFunction` + `recordIndirectCalls`（initFunction 开头记录形参级间接调用形状）、`parameterIndexOf`（含局部变量从形参赋值的回溯）、`resolveFunctionPointerArg`。

## 5. 实测

修复后同一组探针：

| 形状 | 修复前 | 修复后 |
| --- | --- | --- |
| 嵌套结构体字段 | 0 | **1** |
| 嵌套字段，后面是另一层结构体 | 0 | **1** |
| 三层字段 | 0 | **1** |
| 指针后面的嵌套字段 | 0 | **1** |
| 循环里写嵌套字段 | 0 | **1** |
| 结构体数组 | 0 | **1** |
| 循环里写结构体数组 | 0 | **1** |
| 变量下标写结构体数组 | 0 | **1** |
| 两层数组 | 0 | **1** |
| 二维 char 数组 | 0 | **1** |
| 二维指针数组 | 0 | **1** |
| 函数指针经 helper | 0 | **1** |
| 函数指针经 helper，两个调用点只有一个脏 | 0 | **1** |
| 函数指针经 helper，指针先拷到局部 | 0 | **1** |
| 跨文件：helper 在另一个文件 | 0 | **1** |
| 跨文件：结构体类型在另一个文件 | 0 | **1** |

精度量具全部**保持 0**：

| 形状 | 修复前 | 修复后 |
| --- | --- | --- |
| 同一个外层结构体的另一个成员 | 0 | 0 |
| 同一个内层结构体的另一个成员 | 0 | 0 |
| 同一个数组的另一个元素 | 0 | 0 |
| 同一个元素的另一个字段 | 0 | 0 |
| 二维数组的另外一行 | 0 | 0 |
| 二维数组同一行的另一个元素 | 0 | 0 |
| 两层数组的另一个元素 | 0 | 0 |
| 函数指针经 helper，干净的那次调用 | 0 | 0 |
| 函数指针经 helper，两个调用点都干净 | 0 | 0 |
| k=2 下 helper 收到干净的值 | 0 | 0 |

用例里还多一条同类的量具：三层指针的另一个槽位（`c78-r276-three-level-pointer-other-slot-quiet`）。这一条在 R275 就已经是干净的（指针后面还有指针本来就能做），本轮把它钉住。

域敏感的读数（`ProbeR276Domain`）：

| 配置 | 形状 | 修复后 |
| --- | --- | --- |
| k=2 | helper 收到脏的值 | 1 |
| k=2 | helper 收到干净的值 | 0 |
| k=2 | 两个调用点只有一个脏 | 1 |
| k=2 | 嵌套字段仍然带污点 | 1 |
| k=2, alias 敏感 | 嵌套字段带污点 | 1 |
| k=2, alias 敏感 | 二维行带污点 | 1 |
| k=2 | 结构体数组带污点 | 1 |

## 6. 用例

新增 41 条（`R276PathMiniCases`），翻案 6 条：

| 用例 | 之前 | 现在 |
| --- | --- | --- |
| `c78-complex-array-element-report` | KNOWN_GAP | **AS_EXPECTED** |
| `c78-r275-nested-struct-member-report` | KNOWN_GAP | **AS_EXPECTED** |
| `c78-r275-array-of-structs-report` | KNOWN_GAP | **AS_EXPECTED** |
| `c78-r275-two-array-levels-report` | KNOWN_GAP | **AS_EXPECTED** |
| `c78-r275-funcptr-through-helper-report` | KNOWN_GAP | **AS_EXPECTED** |
| `c78-layer-funcptr-arg-report` | KNOWN_GAP | **AS_EXPECTED** |

新增的 41 条里，27 条是关掉的洞（应当报 1 条），11 条是精度量具（必须保持 0），3 条是剩下的洞（应当报 1 条但现在报 0）：

| 剩下的洞 | 为什么 |
| --- | --- |
| `c78-r276-funcptr-two-helpers-report` | 两级 helper：`outer → inner → fp`。exposure 链只在 sink 调用处生成，两个**非 sink** helper 之间的转发没有 pass-through exposure |
| `c78-r276-xtu-2d-row-source-report` | 源在另一个文件。真正缺的不是跨文件，而是**被调者经形参写进调用者的存储**：被调者的 `row` 脏了，调用方的实参 `slot[1]` 看不到。单文件的同形状 `c78-r275-array-element-from-callee-report` 同样是缺口——文件边界只是附带的 |
| `c78-r276-xtu-struct-from-callee-report` | 结构体从被调者返回。返回值摘要带的是**值级**污点，不带字段级 |

## 7. A/B

两侧共用同一份 runner、同一份非引擎类、同一条命令行，只有被测引擎不同：old = 本轮开始前的那个提交（`baaa554`，本轮改的跟踪文件全部 checkout 回去、本轮新增的文件移出树），new = 工作树。跑的是**全模块**，没有测试类选择器。

| | 测试项 | 失败 | 错误 | 跳过 |
| --- | --- | --- | --- | --- |
| old（`baaa554`） | 1614 | 0 | 0 | 6 |
| new（工作树） | **1655** | **0** | 0 | 6 |

多的 41 项就是新增的 41 条用例。

**逐类比较：283 个类里只有 1 个动了。**

| 类 | old | new | 为什么动 |
| --- | --- | --- | --- |
| `io.github.maijunsec.fathom.dfa.minicases.MiniCaseSuiteTest` | 238 项 / 0 失败 | 279 项 / 0 失败 | 本轮新增的 41 条用例 |

其余 282 个类读数**逐项完全一致**：既没有新的真阳性，也没有新的误报——包括那 33 个读 Juliet 语料的类。

> 报告目录里 `Cwe78InlineDebug` 不匹配 surefire 的默认包含模式（文件名不以 `Test` 结尾），两侧都没跑它，那一份是上一次显式选类的残留。比较脚本按目录求和会把它算进去（1615 / 1656），表里用的是 **maven 自己的汇总**（1614 / 1655）。差值恒定，不影响逐类比较。

## 8. 边界：这一轮刻意没做的

1. **被调者写进调用者的存储**没做：被调者把形参写脏了，调用方的实参看不到。这是 R275 §8 第 1 条的同一件事，单文件（`c78-r275-array-element-from-callee-report`）和跨文件（`c78-r276-xtu-2d-row-source-report`）两个形状都在里面。跨文件的**间接调用经 helper**做了（`c78-r276-xtu-funcptr-helper-report`），因为它走的是调用点索引，不依赖形参的写回。
2. **路径的根是变量的 SSA 名，不是对象**。这正是 Plumb 的 `AccessPathBuilder` 要解决的事：Plumb 把根做成**分配标识**（`type@site:context`），知道不了的时候退到 `var:<文件>#<名>` 这个粗根，而且存取路径的 store 是**整个程序共享**的——「一个位置一个槽位，这个 run 里的每个函数都用它」。Fathom 这一轮的根是变量的 SSA 名，元素表和字段表也都是 checker 实例级（不是 per-function）的，所以跨文件是通的，但两个不同对象只要经同一个变量名到达就会共用一个槽——那是 Plumb 说的**过报**方向。下一步按 Plumb 的做法把根换成分配标识，是这条缺口的正路。
3. **两级 helper 的函数指针**没做：`outer → inner → fp`。要做得给 exposure 链加一段 pass-through。
4. **结构体从被调者返回**没做：R274 的返回值摘要能覆盖「值从被调者回来」，但覆盖不了「被调者写进调用者的存储」，也不带字段级。
5. **元素路径深度上限 8**：GEP 基是 Load 结果时沿 Load 的地址续接路径，超过 8 层就断。
6. **下标是变量时**路径的末端是变量的 SSA 名，不是它的值。同一变量的两次下标会撞在一起；两个不同变量但值相同时不会撞。前者偏保守，后者偏精确。

## 9. 数字

| 项 | R275 | R276 |
| --- | --- | --- |
| 门禁用例数 | 236 | **277** |
| as-expected | 190 | **234** |
| known-gap | 39 | **36** |
| known-false-positive | 7 | 7 |
| 套件项数 | 270 | **311** |

known-gap 从 39 到 36：翻掉 6 个，又写下 3 个。**少下来的这些是关掉的洞**。

门禁基线是清单式的（每条 case 一行），新增 41 条 + 翻案 6 条必须 `--update-baseline` **显式**重写，否则门禁会把「新增」当成「有一批用例悄悄不跑了」而报红。基线本身的两半（四个汇总数字 vs 清单）互相对账，对不上就是基线坏了，是错误而不是默认值。
