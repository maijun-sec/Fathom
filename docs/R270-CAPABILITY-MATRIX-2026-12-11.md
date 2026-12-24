# R270：四基准覆盖能力普查，与三个零检出家族的三种修法

日期：2026-12-11
上一轮：[R269-TAC-PHI-SCOPE-2026-12-10.md](R269-TAC-PHI-SCOPE-2026-12-10.md)

## 1. 这一轮为什么先做普查

前几轮都是「看到误报就修」，修的是**已经被语料暴露出来**的问题。这样做的盲区
是：语料里**一个检出都没有**的家族，既不会出现在误报榜上，也不会出现在漏检榜
上——它安静地待在报告里，看起来像「这个家族我们本来就不查」。

R270 先把四个基准的规模与 Fathom 的能力摆到一张表上，再回头看「哪些家族一个
检出都没有」，然后按缺口的**性质**分类，逐类修。

口径先说清楚：本表的**可比单位是「能力类」**，不是厂商规则 ID。厂商的规则 ID
只留在本地不入库；能进表的只有数量和类别名。

## 2. 四个基准的规模与来源

| 基准 | 规模 | 权威来源 | Fathom 侧的对应物 |
| --- | --- | --- | --- |
| Juliet C/C++ v1.3 | 118 个 CWE 家族，**100 883** 个被测文件 | `C/testcases/` 下的家族目录 | 118 个家族 runner，121 个 runner 类 |
| MISRA | C:2012 / C++:2023 | `ast-standards.properties`、`misra-cpp-2023-standards.properties` | 348 条 AST 规则 + 4 条流规则 = 352 条；179 个段号 id |
| 某商业静态分析工具 A（checker 集形态） | 全部 1 218 个 checker；C/C++ 相关 **157** 个（284 行，含 Objective-C/C++ 重复行） | 其随附文档里的 checker 覆盖表（HTML） | 44 个 DFA 检查器 + 10 个支撑类 |
| 某商业静态分析工具 B（规则包形态） | C/C++ 相关 **1 304** 条规则，47 个类别 | 其规则包 XML（3 个 C/C++ 相关文件） | 同上（712 条规则定义 + 26 个函数名族） |

几点必须写下来的读数细节：

- 工具 A 的覆盖表里 **157 个 C/C++ checker 跨 284 行**，因为一个 checker 可以
  同时列在多个语言下；C/C++ 与 Objective-C/C++ 各占一半，去重要按语言过滤，
  不能按行数算。
- 工具 A 的 C/C++ 行里 **80 个不同的 CWE 标记**，29 行没有 CWE 标记（这一列
  不是必填）。所以「按 CWE 对齐」只能覆盖它的一半。
- 工具 B 的规则包里，**1 580 条规则没有 `<VulnCategory>` 也没有描述**——它们
  是分析器自己的建模规则（污点源、污点汇、缓冲区语义、弃用标记），不是可报
  的缺陷。能进表的只有那 1 304 条。
- 工具 B 有 69 个重复的 RuleID，是同一条规则的两个 schema 版本，按较新版本去重。

## 3. Fathom 自身的盘点

| 维度 | 数量 |
| --- | --- |
| DFA 检查器类 | 44（另有 10 个支撑类，54 个 java 文件） |
| `DefaultCheckerRegistry.all()` 注册 | 48 |
| 规则文件 | 5 个，共 **712** 条规则定义 |
| 函数名族（taint.sources / format-string.sinks / …） | 26 |
| Fathom 能命名的 CWE 全集 | **112** |
| 其中 DFA 检查器直接命名的 | 43 |
| 其中只有 DFA 检查器命名的（规则文件里没有） | 14 |
| 其中只能通过规则文件到达的 | 69 |
| 两边都有 | 29 |
| MISRA 规则 | 352（348 AST + 4 流） |
| MISRA C++:2023 段号 id | 179（其中 119 个在 AST 规则上可达） |

**普查新发现的一个真缺口：MISRA 规则集是 standalone 的。**
`MisraCpp2023FlowRuleSet`（`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/misra/`）
没有被 `DefaultCheckerRegistry.all()` 注册，只被它自己的单元测试
`MisraCpp2023FlowRuleSetTest` 实例化；也就是说**生产扫描路径跑不到这 4 条
MISRA 流规则**。348 条 AST 规则走的是风格扫描器那条路
（`AstRuleSet` / `StyleCheckRunner.withDefaultCheckers()` / `AstScanMain`），
MISRA 标准的挂接由 `MisraBaseline` 负责。

这条留到下一轮单独做：它改的是注册表，会影响所有扫描路径的产出集合，不能和
三个检查器的修复混在一轮里量。

## 4. Juliet 上「一个检出都没有」的三个家族

118 个家族里有 3 个家族零检出，合计 **74 个语料文件**完全没有任何 finding。
按缺口的性质分，三者完全不同——这一点决定了它们要分开修。

| 家族 | 文件数 | 缺口性质 | 引擎报过吗 |
| --- | --- | --- | --- |
| `CWE467_Use_of_sizeof_on_Pointer_Type` | 54 | **IR 洞**：TAC 翻译期把 `sizeof(ptr)` 折成常量 8，操作数类型信息丢失 | 引擎无从知道 |
| `CWE674_Uncontrolled_Recursion` | 2 | **量具洞**：引擎能报，runner 归因不到 | 引擎一直在报 |
| `CWE676_Use_of_Potentially_Dangerous_Function` | 18 | **引擎洞**：检测器找的形状不存在 | 引擎根本没报 |

### 4.1 CWE-674：量具洞（引擎早就在报）

引擎报的是递归本身，落在 helper 里：

```c
static void helperBad()             /* 没有基例 */
{ helperBad(); }

static void helperGood(unsigned level)  /* if (level == 0) return; */
{ if (level == 0) { return; } helperGood(level - 1); }
```

TAC 里带着的是**原始局部名** `helperBad`。基类的短名正则只认
`bad\w*|good\w*`，`helperBad` 不在其中，于是 finding 落到 FN / TN，
家族测出零真阳——**而引擎从头到尾都在报**。

本轮之前查过引擎是否真的报了：是。修法是让 CWE-674 的 runner 覆写
`shortNamePattern()`，两组捕获（group(1) = 坏类、group(2) = 好类），
与 CWE-562 的做法同形。

### 4.2 CWE-676：引擎洞（找的形状根本不存在）

C++ 的流提取 `cin >> buffer` 是重载的 `operator>>`，TAC 把它降级成**右移
BinaryOp**：

```
binop_0 = cin_0 >> charBuffer_0
```

原来的检测找的是 `operator>>` 的 **Call**，永远匹配不上。而这个家族整个语料
就是无界提取，所以它测出零真阳。

有界的那一侧先调用流的 `width` setter，TAC 降级成成员调用：

```
call_0  = "width"(10) [this=cin_0]
binop_0 = cin_0 >> charBuffer_0
```

于是「有没有宽度设置」就是有界与无界的分界。**而且必须顺序敏感**：宽度设置
只约束它**之后**的提取。Juliet 的 CWE-676「12」变体把无界提取放在前面、有界
提取放在后面同一个函数里，所以「函数里出现过 setter 就算有界」会把 flaw 抹掉。

finding 带 `ruleId = "fathom:CWE-676"`——R259 起就要求这个前缀，否则报告层取
不到 CWE token，finding 落不到已登记规则上。

### 4.3 CWE-467：IR 洞（留到下一轮）

`sizeof(ptr)` 在**翻译期**被折成常量 8，操作数的类型信息在 TAC 里没了，
后面的检查器无从知道那个 `sizeof` 作用在指针上（而不是结构体），
`SizeofMismatchChecker` 因此没有可判定的输入。

修法必须在 TAC 层保留 `sizeof` 的操作数类型（对指针类型不折叠，或者发一条
`UnaryOp(SIZEOF)` 指令）。风险较高——它会影响所有 `sizeof` 相关路径——所以
留到下一轮单独做、单独 A/B。

## 5. 顺带修掉的一个真缺陷：参数名里的下划线

`UnboundedRecursionChecker` 用「分支条件 vs 参数表」来认基例
（`if (level == 0) return;`）。两边对名字的处理不一致：

- 参数表存的是 TAC 给出的名字（`max_level`）；
- 使用侧按**第一个**下划线截断（`max`）去查。

于是参数名里带下划线时，基例认不出来，有界递归被报成无界递归。

要说清楚的是：**这不是 SSA 后缀的问题**。TAC 参数把 SSA 版本分开记
（`TacVar.name()` 是 `max_level`，`version()` 是 0），渲染出来才是 `max_level_0`。
问题出在源码名字本身的下划线。

两边现在都按基名比较（去掉结尾的 `_<数字>`）。

## 6. 门禁

| 测试类 | 项数 | 钉住什么 |
| --- | --- | --- |
| `R270MergePhiIndexTest` | 3 | 合并 Phi 只取活边的值；死臂的值不能被求解器选中；活臂真的越界时仍要报 |
| `R270UnboundedRecursionParamTest` | 3 | 参数名带下划线时基例仍要认出来；无基例的递归仍要报 |
| `R270StreamExtractionTest` | 3 | 无界流提取要报；宽度设置后的不报；宽度设置只约束其后的提取 |
| `R270Cwe674RunnerAttributionTest` | 5 | runner 要认 `helperBad` / `helperGood`；基类默认正则确实认不出；调用点不能被当成声明 |

第一个测试还要钉住它依赖的**形状**：合并真的发出一条带两条入边、承载两个
SSA 版本的 Phi。否则「不报」可能只是因为 TAC 不再发合并，测试就为错误的
理由通过了。

对着修复前的构建跑，14 项里 4 项变红（全是引擎侧的三项修复）；runner 侧的
归属测试两侧共用新 runner，所以两侧都绿——它钉的是 runner，不是引擎。

## 7. 小用例套件：每条规则两个片段

### 7.1 为什么不做全语料 A/B

原计划是把三项修复放进 Juliet 全语料跑一轮 A/B。**这个计划被停掉了**：跑批占
一台机器几小时，而这一轮真正要回答的问题不是「总数动了多少」，而是「哪条规则、
哪个维度出了什么问题」。总数能告诉你有事发生，告诉不了你事出在哪。

所以改成**每条规则抽两个片段**：一个必须报，一个必须安静。76 个片段跑一遍 4 秒。

### 7.2 套件的形状

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/`：

| 文件 | 作用 |
| --- | --- |
| `MiniCase.java` | 一个用例的记录：id / rule / checker / 片段 / 期望条数 / 消息片段 / **判定态** |
| `RuleMiniCases.java` | 38 组规则片段（每组报一个 + 安静一个） |
| `MiniCases.java` | 跑一个用例：解析 → 建 store → 只挂一个 checker → 跑引擎 → 收 finding |
| `MiniCaseSuiteTest.java` | 参数化 runner + 套件完整性检查 + 摘要 |
| `SensitivityDimensionTest.java` | 七个精度维度的专项用例（§8） |

判定态有三档，这一点是整套东西的关键：

| 判定态 | 含义 | 断言的是 |
| --- | --- | --- |
| `AS_EXPECTED` | 引擎的判定就是规则要的 | 期望条数 |
| `KNOWN_GAP` | 引擎在该报的片段上沉默 | 当前的沉默（期望 0 条） |
| `KNOWN_FALSE_POSITIVE` | 引擎在该安静的片段上报了 | 当前误报（期望 > 0 条） |

**缺口不是被藏起来的，是被写下来的。** 一个写下来的缺口是可以被关掉的；一个只
能被感觉到的缺口，每一轮都会被重新发现一次。套件当前的分布：

```
MiniCaseSuite: 76 cases, 58 as-expected, 11 known-gaps, 7 known-false-positives
```

### 7.3 11 个已知缺口（引擎该报但不报）

| 用例 | 规则 | 片段形状 | 为什么没报 |
| --- | --- | --- | --- |
| `c191-report` | CWE-191 | `unsigned a = getU(); a - 1;` | 无符号下界没有建模 |
| `c416narrow-report` | CWE-416 | `malloc` → `free` → `use` | 窄版检查器与宽版接线不同 |
| `c476narrow-report` | CWE-476 | `int *p = 0; *p = 1;` | 字面量 0 没有变成空指针事实 |
| `c561dead-report` | CWE-561 | `return;` 之后的语句 | 死代码检查器没有触发形状 |
| `c590-report` | CWE-590 | `free(&x)` | 栈地址与堆地址没区分开 |
| `c190z3-report` | CWE-190 | 求解器版溢出检查 | 无界下标没有被求解器接住 |
| `c476-report` | CWE-476 | `p = (int*)getPtr(); *p = 1;` | 来源未知的指针不被当作可能为空 |
| `c457-report` | CWE-457 | `int x; use(x);` | 未写入的局部量没有被跟踪 |
| `mixedenum-report` | MISRA-CAST | 两个不同 enum 互相比较 | 枚举 tag 没有跨类型比较 |
| `badeq-report` | MISRA-EXPR | `int == char*` | 右操作数的指针类型没进比较 |
| `c467-report` | CWE-467 | `sizeof(p)` vs `sizeof(obj)` | **反过来**：`sizeof(obj)` 触发、`sizeof(p)` 不触发 |

`c467` 这一条要单独说：**两段片段的判定与规则意图正好相反**。`sizeof` 在 TAC 里
被折成常量，操作数类型信息没了，所以检查器拿到的是一个裸常量，只能从别的痕迹去
猜。`sizeof(obj)` 被判成「指针类型」纯属误判，`sizeof(p)` 判不出来也是同一个原因
——两边都缺的是类型来源，而 §4.3 说的正是这个洞。

### 7.4 7 个已知误报（引擎不该报但报了）

| 用例 | 规则 | 安静片段 | 误报原因 |
| --- | --- | --- | --- |
| `c119-quiet` | CWE-119 | `char buf[100]; strcpy(buf, s);` | 目标缓冲区大小没有参与判定 |
| `c121loop-quiet` | CWE-121 | `for (i = 0; i < 5; i++) arr[i] = 1;` | 循环上界没有和数组大小比 |
| `c562-quiet` | CWE-562 | `return &g;`（g 是全局量） | 全局量被当成栈量 |
| `c696-quiet` | CWE-696 | 处理函数完全没碰 errno | 处理函数是按名字与注册判的 |
| `c467-quiet` | CWE-467 | `sizeof(obj)` | 同 §7.3，是同一个洞的反面 |
| `c252-quiet` | CWE-252 | `char *p = malloc(10); (void)p;` | 赋值没有被读成「用了返回值」 |
| `c563-quiet` | CWE-563 | `int x = getInt(); (void)x;` | `(void)` 强制转换没有被读成一次使用 |

这 7 条**都断言当前的误报条数**，不是断言 0。哪天误报被清掉，套件会红，那正是
要更新基线的时刻——「安静片段必须安静」这句话由基线文件守着，不由注释守着。

### 7.5 门禁

`fathom-dfa/scripts/r270_mini_case_gate.py`：

```
python fathom-dfa/scripts/r270_mini_case_gate.py
```

它做三件事：

1. 编译工作树（`-pl fathom-dfa -am -DskipTests test-compile`），跑三个测试类，
   从 surefire 自己的 `Tests run:` 行取判定（**不取退出码**：命令行写错也返回
   非零，会被误读成「门禁抓到了东西」）；
2. 读套件打印的摘要与**逐用例清单**，与 `r270_mini_case_baseline.txt` 比对；
3. **任何一处动了就红**，并且分清方向：
   - 某个用例的判定变了：变到 `AS_EXPECTED` = 进步，变走 = 回归；
   - 某个用例**没了** = 回归（即使四个摘要数字一个都没动）；
   - 某个用例**新增**了、或者**期望数**变了 = 必须被有意记下来，否则下一个人
     分不清「修好了」和「用例悄悄改了问题」。

> **R272 更正**：基线原来是**四个计数**，那样的基线分不清「套件变大了」和
> 「某个用例变差了」——套件一大，计数就动，计数一动门禁就红，而红的原因其实
> 是「变好了」。现在基线是**逐用例清单**（`case=<id> <判定> <期望数>`），
> 四个计数只当摘要留着，并且要和清单对得上，对不上就是坏基线、直接报错。
> 见 [R272-CAPABILITY-CASES-2026-12-11.md](R272-CAPABILITY-CASES-2026-12-11.md) §4。

基线文件就是清单，只有一份，落在仓里：

```
cases=76
as-expected=58
known-gaps=11
known-false-positives=7
case=c119-quiet KNOWN_FALSE_POSITIVE 1
case=c78-report AS_EXPECTED 1
...
```

`--update-baseline` 改写它。`--self-check` 证明这道门禁**能红**：把一个用例的期望
条数改掉 → 套件必须变红 → 源码还原 → 套件必须重新变绿 → 还原后与备份逐字节相同；
另外还要证明**比较逻辑本身**能红（把基线里的用例拿走 / 改判定 / 改期望 / 加一条，
比较都必须报出来）。

### 7.6 一条被作废的测量

按 PID 精确停掉的全语料双侧批跑（`r270o` / `r270n`）留下的日志**两侧各只到
b07**，测量不完整，**不能用于任何 A/B 结论**，这批日志没有进仓。作废的原因是
测量本身没跑完，不是结果不好——半截数据和不齐的家族集合不构成结论。


## 8. 七个精度维度的实测结果

这一节不是设计文档，是**实测**：每个维度先探针打一遍真实行为，再把观察写成用例
（`SensitivityDimensionTest`，15 项）。有几个维度是通的，有几个是空的——空的那几个
同样写下来。

### 8.1 调用图深度（k-CFA）：通的

| 观察 | 值 |
| --- | --- |
| `AnalysisConfig.Builder.k(10)` | 上下文图建成，13 个实例 |
| 最大上下文深度 | 10（整条 10 帧链带得动） |
| `k(2)` | 上下文深度被截到 2 |
| `k(0)`（默认） | 不建上下文图，`contextAnalyzer()` 为 null |

调用图本身**不是瓶颈**：一条 10 帧的链完整地挂在上下文里。

### 8.2 污点跨调用边界：断的（真缺口）

| 形状 | 结果 |
| --- | --- |
| `read` → `system` 同一函数内 | **报 1 条** |
| `read` → f0 → f1 → … → f10 → `system`（10 帧） | **报 0 条** |

源和汇都认得出来，但污点**跨不过调用边界**。这是 §8.1 与 §8.2 之间的裂缝：调用图
带着整条链，污点转移却不走它。R271 的第一项就是它。

### 8.3 多层对象敏感：接线通了，分析是空的

| 观察 | 值 |
| --- | --- |
| `FieldSensitivityConfig.Builder.fieldDepthLimit(n)` | 0/1/2/3 都生效，`isFieldSensitive()` 随之变 |
| `AccessPath` 的路径代数 | `h.x` 与 `h.y` 是两条不同路径，深度 = 字段数 |
| `FieldSensitivePointsTo.pointsTo(AccessPath)` | **任何 fieldDepthLimit 下都返回空集** |

原因是 TAC 把 `&h.x` 降级成 `AddressOf(baseName, memberPath)` 操作数，而指向分析
**不读这个操作数**——所以它看不到程序自己的分配。配置的维度是通的，分析的维度是
空的。

### 8.4 域敏感：通的

`DataFlowEngine<V>` 按域各持一份格：常量域记 `x -> LONG(8)`，污点域同时记
`x` 被污染，两边互不干扰。`AnalysisConfig` 的两个开关
（`contextSensitiveTaint` / `contextSensitiveAlias`）是**按域分开的**，不是一根总
开关。

### 8.5 路径敏感：统一引擎的那一层没有实现

| 观察 | 值 |
| --- | --- |
| `DataFlowEngine.analyzePathSensitive` | **抛 `UnsupportedOperationException`**（"L3 path-sensitive not yet implemented (R460-4)"） |
| `GuardCollector.collectAllGuards` | 真正在用的路径条件来源 |
| 守卫的形状 | 必须是**与常量的比较**（`a > 0`）；裸布尔分支 `if (a)` 不产生守卫 |

所以路径敏感不是「不准」，是**统一引擎里的那一层根本不存在**；实际生效的是
`GuardCollector`，而它只认比较式守卫。布尔分支对路径维度没有任何贡献。

### 8.6 多层指向分析：空的

`p = &a; q = &p; r = *q;` 三跳链，`PointsToEngine.pointsToSet` 对链上每个变量
返回**空集**。和 §8.3 同一个根因：指向分析不读 `AddressOf` 操作数。

### 8.7 跨过程指向分析：空的

`R460PointsToCrossFunctionAnalyzer.analyze` 对每个变量返回 `PTS(UNKNOWN)`
（`isUniverse = true`），被调函数返回的地址**到不了调用方**。

### 8.8 域敏感的指向分析：开关在，效果看不到

`contextSensitiveAlias(true)` 会进配置、也会建上下文图，但对指向域**无可观测
效果**——因为指向域本身什么都没有（§8.6）。这一条要读准：不是「域敏感指向分析
没做」，是**它依赖的指向分析是空的**。

### 8.9 维度小结

| 维度 | 状态 | 根因 |
| --- | --- | --- |
| 调用图深度 | 通 | — |
| 域敏感 | 通 | — |
| 路径敏感 | 部分 | 统一引擎那层未实现；实际用 `GuardCollector`，只认比较式守卫 |
| 多层对象敏感 | 空 | 指向分析不读 `AddressOf` |
| 多层指向 | 空 | 同上 |
| 跨过程指向 | 空 | 返回值不跨过程 |
| 域敏感指向 | 开关在、效果空 | 依赖的指向分析是空的 |
| 污点跨调用边界 | 断 | 污点转移不走调用图 |

七个维度里真正「有洞」的是**三个根因**，不是七个独立问题：

1. **指向分析不读 `AddressOf` 操作数**——连带吃掉多层指向、多层对象敏感；
2. **污点转移不跨过程**——连带吃掉长调用链上的污点；
3. **统一数据流引擎没有路径敏感层**——路径条件靠旁路的 `GuardCollector`。

## 9. 尚未修的缺口

### 9.1 缺口集中在哪：按漏检绝对量排序

「零检出家族」是个很窄的视图。一个家族 50 个文件里报了 1 个，在「有没有检出」
这个问题上看起来和有检出的家族一样，但它其实漏了 49 个。所以本轮又按**漏检
绝对量**给 118 个家族排了一次序（数据取自 R269 的新侧测量，即当前 HEAD）：

| 家族 | 文件数 | TP | FN | 召回率 | 累计漏检占比 |
| --- | ---: | ---: | ---: | ---: | ---: |
| CWE122_Heap_Based_Buffer_Overflow | 9 630 | 2 563 | 7 067 | 26.6% | 16.4% |
| CWE121_Stack_Based_Buffer_Overflow | 7 871 | 2 538 | 5 333 | 32.2% | 28.8% |
| CWE762_Mismatched_Memory_Management_Routines | 6 092 | 1 320 | 4 772 | 21.7% | 39.9% |
| CWE590_Free_Memory_Not_on_Heap | 4 221 | 1 048 | 3 173 | 24.8% | 47.2% |
| CWE127_Buffer_Underread | 3 312 | 415 | 2 897 | 12.5% | 54.0% |
| CWE124_Buffer_Underwrite | 3 312 | 455 | 2 857 | 13.7% | 60.6% |
| CWE78_OS_Command_Injection | 7 800 | 5 718 | 2 082 | 73.3% | 65.4% |
| CWE126_Buffer_Overread | 2 292 | 541 | 1 751 | 23.6% | 69.5% |

**前 6 个家族就占了全部漏检的 60.6%，而且全是内存安全类。** 这比「三个零检出
家族」更能指出该往哪儿使劲：溢出/越界这一族的判定精度，而不是再去找新的
CWE。

### 9.2 按「预期收益 / 改动风险」排的下一轮清单

**先做能力缺口（§8 的三个根因），再做单点修复。** 能力缺口一处能顶掉几个规则。

1. **指向分析读 `AddressOf` 操作数**——§8.3 / §8.6 / §8.8 三个维度的共同根因。
   TAC 把 `&var` 降级成 `TacOperand.AddressOf(baseName, memberPath)`，指向分析
   不读它，所以链是空的。改这一处，多层指向、多层对象敏感、域敏感指向一起活。
2. **污点跨调用边界**——§8.2。同一函数内能报，10 帧链上不报；调用图已经带着整条
   链了，缺的是污点转移走调用图。
3. **R460 L3 路径敏感实现**——§8.5。现在路径条件靠旁路的 `GuardCollector`，
   而且它只认比较式守卫（裸布尔分支不产生守卫）。
4. `OutOfBoundsChecker.resolveIndexConst` 的 Phi 分支——与本轮的 OOB 修复同源，
   是那 78 个误报的另一半成因。注意它要改两处：`resolveIndexConst` 本身没有
   Phi 分支，而且 `findSingleDef` 只认 Assign / UnaryOp / BinaryOp / GEP /
   Cast，**不认 Phi**，所以光加分支还不够。
5. **把 MISRA 规则集接进生产注册表**——普查新发现的真缺口（§3）。
6. CWE-467 的 TAC 层 `sizeof` 来源保留（§4.3、§7.3）。
7. 缓冲区大小参与 CWE-119 的判定（§7.4 的 `c119-quiet`）——目标缓冲区大小
   现在完全不进判定，100 字节的缓冲区与 10 字节的被同等对待。
8. 循环上界与数组大小比较（§7.4 的 `c121loop-quiet`）。
9. 全局量与栈量的区分（§7.4 的 `c562-quiet`）——`&g`（全局）被当成栈地址报出。
10. `(void)` 强制转换读成一次使用（§7.4 的 `c252-quiet` / `c563-quiet`）。
11. 函数级常量返回摘要（32 个误报）。
12. `StringBoundTracker` 的宽字符元素类型建模。
13. 库调用写入量 vs 分配尺寸（约 1 500～2 500 个漏检）。
14. 引用形参写穿（Plumb 的 `SideEffect`）。
15. 常量传播从 `TaintChecker` 的副作用里拆成引擎级能力。

### 9.3 这份清单怎么被守着

§7.3 的 11 个已知缺口与 §7.4 的 7 个已知误报**每一条都在套件里有一个用例**。
上面任何一项做完，对应用例的判定态要从 `KNOWN_GAP` / `KNOWN_FALSE_POSITIVE`
改成 `AS_EXPECTED`，**基线文件的数字随之变化**——门禁会红，逼着这一次改动被
有意地记下来，而不是悄悄混进一次提交里。

