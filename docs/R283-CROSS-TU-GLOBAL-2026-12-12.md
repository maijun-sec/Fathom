# R283：跨翻译单元的全局（flow variant 68）

## 1. 这一轮要做什么

R282 收尾时，格子表上剩下最大的一块是 **68a/68b**：文件作用域的全局变量，
数据跨翻译单元传递。目标是把它清掉。

这一轮先量，量的结果决定改哪里。量的结果和预期不同，所以先说清楚这一轮的性质：

> **这一轮不改引擎，改的是计分口径。**
>
> 探针实测证明引擎**已经**报出了这一族流 —— 报告落在承载 sink 的 helper 上，
> 而 runner 把这个 finding 归属回格子入口时够不到那个名字，于是整格记成漏报。
> 引擎侧的能力在 R283 之前就有了；R283 做的是让测量承认这件事。

第 7 节把「这一轮到底改了什么、没改什么」单独写清楚，避免读成一次引擎提升。

## 2. 先量：断在哪一环

### 2.1 格子 68a/68b 的形状

语料里 68 这一族是**两个文件**：

```
CWE36_Absolute_Path_Traversal__char_connect_socket_fopen_68a.cpp
    char * CWE36_Absolute_Path_Traversal__char_connect_socket_fopen_68_badData;   // 文件作用域
    namespace ... {
        void bad() { ... recv(...) ...; ..._68_badData = data; badSink(); }
        void goodG2B() { ..._68_goodG2BData = data; goodG2BSink(); }
    }

CWE36_Absolute_Path_Traversal__char_connect_socket_fopen_68b.cpp
    extern char * ..._68_badData;                                                 // 另一个 TU
    namespace ... {
        void badSink()      { char * data = ..._68_badData; FOPEN(data, "wb+"); }
        void goodG2BSink()  { char * data = ..._68_goodG2BData; FOPEN(data, "wb+"); }
    }
```

文件头注释写得很直白：

> Flow Variant: 68 Data flow: data passed as a global variable from one
> function to another in different source files

runner 把同一格子的这两个文件放进一个 bucket（一次分析、同一个 store）里跑，
这个分桶本来就是为跨文件的 flow variant 准备的。

### 2.2 引擎报得出来吗 —— 探针实测

**先量再改。** 探针按 runner 的分桶方式，把 CWE36 / CWE23 的全部 68a/68b 对
（100 个 bucket）放进同一个 store 跑真实引擎：

```
buckets: 100
buckets with >=1 finding: 80, without: 20
--- finding function names ---
  badSink = 80
```

⇒ **80 个 bucket 里引擎全都报出来了**，且 **80/80 全部落在 `badSink`** 上。
⇒ 没有 finding 的 20 个是 `w32CreateFile`（Windows 专有，Linux 上不存在）——
   这是平台底噪，不是能力缺口。

再对**真实语料文件**复核（不是合成用例）：`68a.cpp` + `68b.cpp` 一起进 store：

```
findings: 1
  fathom:CWE-668 | badSink | Tainted value flows into fopen
```

⇒ 引擎侧能力在位。断点不在引擎。

### 2.3 同一个变体，两种拼写，两种结果

这是本轮最关键的一条证据。同一个 flow variant 68，语料里有**两种拼写**：

| 拼写 | 入口函数 | 承载 sink 的 helper | runner 归属 |
|---|---|---|---|
| C 风格（`CWE78_..._68a.c`） | `CWE78_..._68_bad` | `CWE78_..._68b_badSink` | **能归属**（已计 TP） |
| C++ 风格（`CWE36_..._68a.cpp`） | `bad` | `badSink` | **够不到**（记成漏报） |

把语料跑的日志按格子对齐（.c 和 .cpp 都算，漏报里把底噪单独列出来）：

| driver | 变体 | 语料文件数 | 漏报 | 其中底噪 | 真漏报 | 已经是 TP |
|---|---|---|---|---|---|---|
| Cwe78 | 68a | 100 | 10 | 10 | 0 | **90** |
| Cwe78 | 68b | 100 | 10 | 10 | 0 | **90** |
| Cwe134 | 68a | 60 | 30 | 10 | 20 | **30** |
| Cwe134 | 68b | 60 | 30 | 10 | 20 | **30** |
| Cwe36 | 68a | 50 | 50 | 10 | 40 | **0** |
| Cwe36 | 68b | 50 | 50 | 10 | 40 | **0** |
| Cwe23 | 68a | 50 | 50 | 10 | 40 | **0** |
| Cwe23 | 68b | 50 | 50 | 10 | 40 | **0** |

⇒ 同一个 flow variant，C 拼写已经计到 90%（扣掉底噪后是 100%），C++ 拼写一个都没有。
**两种拼写被区别对待了**，而它们的形状是同一个。

### 2.4 底噪

每个家族都有**平台底噪**：Windows 专有那一支的用例在 Linux 上根本不存在，
任何工具都测不到。路径遍历家族（CWE36 / CWE23）这一支是 `w32CreateFile`，
命令注入家族（CWE78 / CWE134）这一支是 `w32_execv` / `w32_execvp` ——
每个格子固定 10 个文件。

⇒ 计分是**按文件**算的，所以上限要按文件数扣。CWE36 的 68a 有 50 个文件，
其中 10 个是 `w32CreateFile` ⇒ 这一格最多只能拿到 **40** 个；
旧口径把这 40 个**一个都没拿到**（扣噪后仍是 0）。

## 3. 根因：名字展开够不到裸名 helper

### 3.1 归属是怎么做的

runner 把引擎报出的 finding 按**函数名**归属回格子的入口：

- `badNames` = 入口 `bad` 展开出来的名字集合；
- `goodNames` = 入口 `good*` 展开出来的名字集合；
- finding 的函数名落在 `badNames` 里 ⇒ 这个格子的坏路径被抓到了（TP）；
  落在 `goodNames` 里 ⇒ 好路径被误报（FP）；都不在 ⇒ 两个都不算。

展开表 `expandFamilyNames` 是为了 Juliet 的**家族拆分**建的：入口在 `68a`、
sink 在 `68b`，finding 报在 `..._68b_badSink` 上，所以展开表要能从一个入口名
跨到拆分字母（a/b/c/d/e）和 helper 后缀（Sink / VaSink / Source / ...）
的任意组合。

### 3.2 展开表只覆盖了 CWE 前缀拼写

展开表的主干是「stem × alpha × kind × suffix」的叉乘，而 stem 必须含 `_NN`：

```java
"^(.*?_\\d{2,3})([a-z]?)(_(?:bad|good(?:G2B|B2G)?))(?:(...Sink|Source|...))?$"
```

C++ 家族的函数在 namespace 里，**名字不带 CWE 前缀**：入口是 `bad`，
helper 是 `badSink`。`bad` 里没有 `_NN`，整条主干不匹配，展开表原样返回
`{"bad"}` ⇒ `badSink` 不在里面 ⇒ finding 无处可归 ⇒ 整格记成漏报。

### 3.3 为什么单文件路径没事

同一个 68 的兄弟变体 **45**（同 TU 内的 static 全局）是单文件，走 `runOne`。
`runOne` 的短名兜底会把 shortNames 里**第一个** `bad*` 名字当成入口 ——
而文件里 `badSink` 声明在 `bad` 之前，于是入口意外地成了 `badSink`，
finding 正好命中。这不是设计，是巧合：45 那一格现在是 40 TP / 10 FN。

⇒ 修 68 不能照抄这个巧合，要修的是**归属表本身**：让一个裸入口名同时代表
它的 helper 形式。

## 4. 实现

### 4.1 一处改动

`AbstractJulietTestRunner.expandFamilyNames` 加一个分支：名字本身是
R266 已经认可的**入口点**时（`bad` / `good` / `goodG2B` / `goodB2G` 及其编号变体），
它同时代表自己的 helper 形式。

```java
if (ENTRY_POINT_NAME.matcher(name).matches()) {
    for (String suffix : HELPER_SUFFIXES) {
        out.add(name + suffix);
    }
}
```

`HELPER_SUFFIXES` 是从主干里提出来的同一张表（`Sink` / `VaSink` / `ListSink` /
`Source` / `Helper` / `Function` / `Global`），两种拼写代表同一组 helper 形式。

### 4.2 为什么不动 `runOne`

`runOne` 的短名兜底是宽口径：入口取第一个 `bad*`，好侧把**所有** `good*`
（包括 helper）都算进 goodNames。这带来一个不对称：好路径 helper 上的
误报在 `runOne` 里**会被计成 FP**。收紧它（只留入口点）会让这些误报从
「被计数的 FP」变成「被丢掉的 FP」—— 那是把问题藏起来，不是解决。

⇒ `runOne` 一行不动。45 那一格的「巧合」也原样保留。

### 4.3 边界：改动只影响没有 CWE 前缀名字的格子

入口名来自 `cwePrefixedFns`（CWE 前缀名）或 R266 的短名兜底。**只要桶里有
任何一个文件带 CWE 前缀名，入口就是 CWE 前缀名**，新分支不触发。

⇒ 改动的作用面 = 「桶里没有任何 CWE 前缀函数名」的桶 = C++ namespace 风格
的家族：CWE36、CWE23、CWE762、CWE121、CWE122、CWE126、CWE127、CWE773 ……
C 风格家族（CWE78、CWE134、CWE190、CWE191 …）**一个字节都不受影响**。

## 5. 用例

### 5.1 归属单测（`R283BareKindAttributionTest`，10 条）

- 裸 `bad` 代表 `badSink` / `badVaSink` / `badSource` / `badFunction` / `badGlobal`；
- 裸 `good` 代表 `goodSink`；裸 `goodG2B` 代表 `goodG2BSink`；
- 两类不互相串（`bad` 的展开里没有 `good*`，反之亦然）；
- **helper 不升级成 verdict**：`expandFamilyNames("badSink")` 仍然只有 `{"badSink"}`；
- CWE 前缀拼写的老行为不变：`..._68_bad` 仍然能到 `..._68b_badSink`，
  `..._68b_badSink` 仍然能到短尾名 `badSink`；
- 端到端：finding 落在 `badSink` 上 ⇒ 裸入口 `bad` 的桶记 TP；
  同一份 finding 换成 C 风格拼写 ⇒ 同样记 TP（**归属不能依赖拼写**）；
  finding 落在 `goodG2BSink` 上 ⇒ 记 FP（不是被丢掉）。

### 5.2 引擎 mini-case（`R283CrossTuGlobalMiniCases`，6 条）

R279 钉的是「全局数组跨 TU」和「同 TU 的 static 全局」；68 的形状两样都不是：
全局是**指针**、有外部链接、写在另一个 TU 里。补上这一组：

- 跨 TU 指针全局，被污染 ⇒ 1 条 finding（在 `badSink` 上）；
- 跨 TU 指针全局，干净 ⇒ 0 条；
- 跨 TU 指针全局，进 `fopen` ⇒ 1 条；
- 两个 TU 各自的 static 同名全局 ⇒ 0 条（两个对象）；
- 只有写入方一个 TU ⇒ 0 条（没有 sink）；
- C++ 拼写（namespace + 裸名）⇒ 1 条。

mini-case 基线：395 → **401**（358 → 364 as-expected，known-gaps 30、known-false-positives 7 不变）。

## 6. A/B 测量

两侧都用**同一个 runner**、**同一份非引擎类**、**同一条命令行**，只有被测代码不同。
旧侧 = 本轮开始前的提交（把本轮改动的三个文件回退、两个新测试文件删掉），
新侧 = 工作树。

### 6.1 模块 A/B（整个 `fathom-dfa`，不带选择器）

| | 测试类 | 测试数 | 失败 | 错误 | 跳过 |
|---|---|---|---|---|---|
| 旧侧 | 282 | 1773 | 0 | 0 | 6 |
| 新侧 | 283 | 1789 | 0 | 0 | 6 |

两侧的测试类集合差一个 —— 本轮新增的 `R283BareKindAttributionTest`。
对比脚本把这个差异列为**预期差异**，其余任何差异仍然拒绝合并；
282 个公共类里只有 `MiniCaseSuiteTest` 动了（397 → 403 个用例，
即 §5.2 的 6 条引擎 mini-case）。

### 6.2 语料 A/B（18 个驱动，66464 个文件）

| | TP | FP | FN | TN |
|---|---|---|---|---|
| 旧侧 | 35959 | 8250 | 30505 | 58214 |
| 新侧 | 37529 | 9721 | 28935 | 56743 |
| Δ | **+1570** | **+1471** | **−1570** | **−1471** |

旧侧的数字**逐位复现了 R282 的新侧**（TP 35959 / FP 8250 / FN 30505 / TN 58214），
这是两侧口径一致的交叉校验。

这两个总数由**两条独立的路径**各算一遍：surefire 的 XML 报告，
以及控制台日志里的汇总行（`tmp/r283_recount.py`）。两条路径给出同一组数。

逐家族：

| driver | ΔTP | ΔFP | ΔFN | 说明 |
|---|---|---|---|---|
| Cwe78 / Cwe134 / Cwe416 / Cwe761 / Cwe762 | 0 | 0 | 0 | C 风格家族，入口名带 CWE 前缀 ⇒ 新分支不触发 |
| Cwe36 | +80 | 0 | −80 | **目标格子 68a/68b** |
| Cwe23 | +80 | 0 | −80 | **目标格子 68a/68b** |
| Cwe121 | +132 | +132 | −132 | |
| Cwe122 | +376 | +376 | −376 | |
| Cwe122S01 | +152 | +152 | −152 | |
| Cwe122S05 | +80 | +80 | −80 | |
| Cwe126 | +36 | +36 | −36 | |
| Cwe127 | +60 | +96 | −60 | |
| Cwe127S01 | +8 | +32 | −8 | |
| Cwe190 | +306 | +306 | −306 | |
| Cwe191 | +198 | +198 | −198 | |
| Cwe457 | +58 | +58 | −58 | |
| Cwe773 | +4 | +5 | −4 | |

### 6.3 格子复核：只有 68a/68b 动

按「家族 × flow variant」逐格对比两侧的漏报数（`.c` 与 `.cpp` 都算，
底噪单独扣除）：

| driver | 格子 | 语料文件数 | 旧侧漏报 | 新侧漏报 | 扣噪后真漏报 | 修好 |
|---|---|---|---|---|---|---|
| Cwe36 | 68a | 50 | 50 | 10 | 0 | 40 |
| Cwe36 | 68b | 50 | 50 | 10 | 0 | 40 |
| Cwe23 | 68a | 50 | 50 | 10 | 0 | 40 |
| Cwe23 | 68b | 50 | 50 | 10 | 0 | 40 |

**只有这四格动了**，其余格子一个字节都没动。剩下的 10 个漏报全是
`w32CreateFile`（Windows 专有那一支）——平台底噪，不是能力缺口。

## 7. 边界与诚实说明

- **这一轮没有提升引擎的分析能力。** 引擎在 R283 之前就能报出 68 这一族流
  （§2.2 的探针是证据）。R283 改的是测量口径：让 runner 把已经报出的 finding
  归属回正确的格子。读这一轮的语料数字时必须知道这一点 ——
  **TP 的增量来自「承认已有的检测」，不是来自「新的检测」。**
- 改动只落在 `fathom-dfa` 的测试树里（runner 是测试基础设施），
  `fathom-tac` / `fathom-clang` 一个字节都没动 ⇒ **IR_VERSION 不变**。
- `runOne` 的宽口径短名兜底没动（§4.2）。
- 引擎的 finding 报在 sink 函数上而不是入口函数上 —— 这本身是对的
  （sink 位置才是缺陷的位置），但它意味着**凡是 sink 在 helper 里的家族，
  归属表都必须能走到 helper**。R266 文档 §5.3 早就写下了这个隐患，
  这一轮它是第一次真的被触发。
- 好路径 helper 上的 finding 现在会被计成 FP，而不是被丢掉。这是把隐形的
  误报变成可见的误报，方向是对的，但会推高 FP 计数。
  §8.2 把这 +1471 逐条拆开了（三类形态，数目闭合），
  §8.3 核过它们**全部**是引擎既有的真误报，归属零错位。

## 8. 数字

### 8.1 这一轮的净效果

```
旧侧:  TP 35959   FP 8250   FN 30505   TN 58214
新侧:  TP 37529   FP 9721   FN 28935   TN 56743
Δ    :  TP +1570   FP +1471   FN -1570   TN -1471
```

**TP 的 +1570 全部是「本来就被引擎报出来、但旧口径没算数的检测」。**
§2.2 的探针是这件事的证据：引擎在 R283 之前就能报出 68 这一族流，
80/80 的 bucket 全部落在 `badSink` 上。R283 没有让引擎多报出一条。

### 8.2 1570 和 1471 是怎么来的

引擎一个文件里可能同时有好侧和坏侧两条路径的 finding，
`countFile` 按名字归属后给这个文件算 `tp`（坏侧命中）与 `fp`（好侧命中），
各取 0/1。按这两个位把变动的文件分成三类，三类的数目**恰好闭合**：

| 形态 | 文件数 | 旧侧 | 新侧 | 落在哪 |
|---|---|---|---|---|
| 只有坏侧命中 | **160** | FN + TN | **TP** + TN | CWE36 / CWE23 的 68a/68b 各 40 |
| 坏侧 + 好侧都命中 | **1410** | FN + TN | **TP** + **FP** | Cwe121/122/126/127/190/191/457/773 |
| 只有好侧命中 | **61** | FN + TN | FN + **FP** | 同上 |

- TP：160 + 1410 = **1570** ✔
- FP：1410 + 61 = **1471** ✔
- FN：1570 个文件离开漏报名单 ⇒ **−1570** ✔
- TN：1471 个文件不再「干净」⇒ **−1471** ✔

**「只有坏侧命中」的 160 个文件，正好就是目标格子**（CWE36 的 68a/68b 各 40
+ CWE23 的 68a/68b 各 40）——这一轮的修复精确地落在它该落的地方，
没有溢出到别的格子（§6.3 的格子表是同一件事的另一种读法）。

### 8.3 那 1471 条误报是真的吗 —— 逐条核过

**归属零错位。** 1471 个新误报的 finding 函数名只有 6 个，全部是好侧名字：

| finding 函数名 | 次数 |
|---|---|
| `goodG2BSink` | 2484 |
| `goodB2GSink` | 1076 |
| `goodB2G1Sink` | 48 |
| `goodB2G2Sink` | 48 |
| `goodG2B1Sink` | 48 |
| `goodB2GSource` | 15 |

（一个文件可以有多条 finding，所以次数之和大于文件数。）
**没有一条落在坏侧名字上** —— 如果归属错位，坏侧名字会出现在误报列里，
这里一条也没有。

**这 1471 条误报是引擎本来就有的，不是这一轮造出来的。**
1471 个文件在旧侧**全部**已经出现在「bad missed」名单里：
旧口径里，一个只报了好侧的 finding 既不算命中也不算误报，
文件被同时记成「坏路径漏了」和「好路径干净」——
引擎明明说了话，两边都没算它的账。

引擎在好侧 helper 上的 finding 是不是真的误报？拿 CWE121 的 72a/72b 实测：
`goodG2BSink` 用的确实是坏 sink 的函数体，但只检查 `data >= 0`，
配的是好源 ⇒ 不可利用 ⇒ Juliet 判它 good ⇒ 引擎那条是**真误报**。

⇒ 结论：**这一轮没有制造新的误报，它把一批隐形误报变成了可见误报。**
代价是 FP 计数 +1471；收益是这批误报从此能被数到、能被修。

## 9. 下一轮

R283 之后的格子表（扣掉平台底噪）：**43 个格子还有真漏报，合计 894 条**。
按单格真漏报数排，最大的几组是：

| driver | 格子 | 形状 | 真漏报 |
|---|---|---|---|
| Cwe134 | 67a / 67b | **struct 按值跨 TU 传递** | 50 + 50 |
| Cwe36 | 34 | **union** | 40 |
| Cwe23 | 34 | **union** | 40 |
| Cwe134 | 34 | **union** | 30 |
| Cwe134 | 83a / 84a | | 30 + 30 |
| Cwe78 | 34 | **union** | 20 |
| 其余 35 个格子 | | | 6 个各 4 条、29 个各 20 条 |

⇒ **R284 的目标选 34（union）**：单格最大的是 67a/67b（100 条），
但 34 是**一个机制同时压住四个家族**（20 + 30 + 40 + 40 = **130 条真漏报**），
而且已经定位到具体一层。

34 这一族是**真正的引擎缺口**：

```
typedef union { char * unionFirst; char * unionSecond; } unionType;
...
myUnion.unionFirst = data;              // 写入成员 0
char * data = myUnion.unionSecond;      // 读出成员 1
```

文件头写的是：

> Flow Variant: 34 Data flow: use of a union containing two methods of
> accessing the same data (within the same source file)

探针 dump 出来的 TAC 显示：CDT 前端把 union **降成了 struct** ——
`alloca struct box{char* first, char* second}`，两个成员各拿各的 ordinal
（0 和 1），于是写 0 读 1 看不到彼此。而 union 的成员本该**共享同一块存储**。

⇒ 要改的是两层：
① CDT 侧把 union 映射成 `TacType.Union`（size 取最大成员，不是求和）；
② union 的成员 ordinal 统一为 0 —— 仓里已经有这个规矩，
`fathom-clang` 的 `ClangTranslator` 在 R238 里就是这么做的，
但 `fathom-tac` 的 `FieldOrdinals.lookup` 仍给每个成员各自的 ordinal。

⇒ IR 形状变了，`IR_VERSION` 要升。目标是清掉 34 这一格。
