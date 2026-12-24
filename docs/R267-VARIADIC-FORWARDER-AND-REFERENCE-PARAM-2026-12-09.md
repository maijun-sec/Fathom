# R267：可变参转发器按格式串位判暴露 + 写穿引用形参

> 日期：2026-12-09
> 上一轮：[R266 让 Juliet 的「虚方法」流变体家族进入指标](R266-JULIET-ENTRY-POINT-FALLBACK-2026-12-09.md)
> 本轮定位到的问题（全部实测，不是推断）：
> - CWE-134 的 "62/72/73/74" 家族（可变参 `va_list` 的 a/b 拆分）**召回 0%**；
> - CWE-134 的 "82" 家族（虚方法经指针）里 `goodB2G` 那半**有 1 个误报**。
>
> 本轮**在实现过程中又抓出两个根因**，都是全语料 A/B 逼出来的，独享语料上看不见：
> - `formatArgPosition` 的格式位表本身有错（`vfwprintf` / `swprintf` / `vswprintf` / `wprintf_s`）⇒ **真正的 sink 从来没被登记**（见 1.4）；
> - 链的终点判据不能只看当前 checker 的那一个 family ⇒ **别的 family 的 sink 被当成不是 sink**（见 1.5）。
>
> 最终：全语料 118 个家族里只有 CWE-134 一个变了，真阳性 **+189**、误报 **−732**、漏报 **−189**，其余 117 个家族逐项为零。

---

## 1. 上一轮留下的阻塞点（实测，不是推断）

### 1.1 先说一件关于「量具」的事：上一轮记下的「修复无效」是量具坏了

R266 收尾时记的是：把 CRT 拼写补进 `isFormatFamilySink` 之后，独享语料上的误报**仍然是 4**，于是判「这个改动没有解决问题」。

**这个结论是错的，错在量具。**

R266 的对比脚本把引擎类的目录放在 classpath 的**最前面**：

```powershell
$front = "$env:TEMP\r262main2;$env:TEMP\r262main"   # 旧脚本 r266full.ps1
```

而补丁后的 `TaintChecker` 编译在仓库的 `fathom-dfa/target/classes` 里 —— 那个目录排在 `$front` **后面**。于是那次运行**加载的根本不是补丁后的类**，而是 `r262main2` 里的旧版。

也就是说：改动的效果从来没被量到过。

这一轮的取法改成把**被测的类目录放在最前面**，并且在脚本里加了「该目录必须存在对应 class 文件」的守卫：

```powershell
foreach ($need in @(
    "$env:TEMP\r267main\org\fathom\dfa\analyze\TaintChecker.class",
    "$env:TEMP\r267main\org\fathom\dfa\analyze\ReverseTaintWalker.class",
    ...)) {
  if (-not (Test-Path $need)) { throw "patched class missing: $need" }
}
$front = "$env:TEMP\r267main;$env:TEMP\r267test;$env:TEMP\r262main2;$env:TEMP\r262main"
```

**还有第二处同类的坑**：仓库的 `fathom-dfa/target/classes` 会被 IDE / 构建从**工作区源码**重建，所以它随时可能装着「打了补丁的类」。第一版基线脚本没有把 `ReverseTaintWalker` 放进基线目录，于是基线侧从仓库里捡到了**补丁过的 walker** —— 基线被污染。修法：基线目录里同时放 HEAD 版的 `TaintChecker` 与 `ReverseTaintWalker`，两边都用同一份 runner class。

> 这一条也解释了为什么第一次跑 CWE-134 全量时补丁版「20 分钟还没出结果」：被量到的是**优化前**的 walker（见 6.3）。

### 1.2 误报的根因：暴露摘要只记一层，终点不一定是 sink

R5 的暴露摘要记录的是「函数的第 i 个形参流向它的哪个被调用者」：

```java
selfExposures.add(new SinkExposure(pIdx, calleeName));
```

这个 `calleeName` 是**下一层**的名字，**不一定**是 sink。Juliet 的 "82" 家族就是三层的：

```
bad()  ->  action(data)  ->  badVaSink(data, data)  ->  _vsnwprintf(dest, 99, data, args)
```

而 `goodB2G` 那半是：

```
goodB2G()  ->  action(data)  ->  goodB2GVaSink(data, data)  ->  _vsnwprintf(dest, 99, L"%s", args)
```

`goodB2GVaSink` 的格式串是**字面量**，这条流到 `va_start` 就停了，从没到过 sink。

引擎当时把 `goodB2GVaSink` 当成 sink 报了。实测消息（这一轮给 runner 加了「误报明细打印 finding 消息」之后）：

```
CWE134_..._wchar_t_listen_socket_w32_vsnprintf_82_goodB2G.cpp ->goodB2G
    [Tainted value flows into goodB2GVaSink via action]
```

消息里 `via action` 的**右侧**（`goodB2GVaSink`）就是摘要里存的那一层 —— 它不是 sink。

**为什么「格式位」那条改动单独不够**：`_vsnwprintf` 的 callee 名在 `calleeOperandName` 里已经**去掉了前导下划线**，所以硬编码名单里的 `_vsnwprintf` 那一项从来没匹配上。名单缺这一条 ⇒ `isFormatFamilySink` 判假 ⇒ `goodB2GVaSink` 走「非格式族」的兜底分支 ⇒ **给每个形参都登记一条暴露** ⇒ 链的终点看起来是 `vsnwprintf`（sink）⇒ 误报。

所以这一轮要两件事一起做：**名单补上**去下划线的拼写，**并且**把链解析到真正的终点 sink。

### 1.3 漏报的根因：反向 walker 不认「写穿引用形参」

CWE-134 的 "62" 家族是 Juliet 的 flow variant 62：*data flows using a C++ reference from one function to another in different source files*。

```c
// 62b.cpp
void badSource(char * &data) {
    recvResult = recv(acceptSocket, (char *)(data + dataLen), ...);   // 源
}
// 62a.cpp
void bad() {
    char * data = dataBuffer;
    badSource(data);              // 被调用者把污点写穿引用写回来
    badVaSink(data, data);        // vfprintf(stdout, data, args) —— 汇
}
```

引擎里 `badSource` 的 TAC（真解析器出来的）：

```
function badSource(data_0) {
    binop_4 = data_0 + dataLen_0
    cast_3 = (char*) binop_4
    call_7 = recv_0(acceptSocket_1, cast_3, binop_7, 0)
```

`bad()` 的 TAC：

```
function bad() {
    dataBuffer_0 = alloca char[100], dataBuffer
    data_1 = dataBuffer_0
    call_0 = badSource_0(data_1)
    call_1 = badVaSink_0(data_1, data_1)
```

**插桩实测**（给引擎加临时打印，见 6.3）：

```
[R395b] caller=bad callee=badSource calleeFn=badSource hasSource=true
[R395b] caller=bad callee=badVaSink calleeFn=badVaSink hasSource=false
[EXPO] fn=bad params=[] exposures=[]
[EXPO] fn=badVaSink params=[data_0] exposures=[SinkExposure(param=0, sink=va_start), SinkExposure(param=0, sink=vfprintf), ...]
[DEFER-DROP] fn=bad callee=badSource argIdx=0 (walker found no source)
[DEFER-DROP] fn=bad callee=badVaSink argIdx=0 (walker found no source)
[DEFER-DROP] fn=bad callee=badVaSink argIdx=1 (walker found no source)
```

读出来三件事：

1. **正向污点是知道的** —— R395b 的「引用传播」机制（调用者的实参在被调用者体内被源写过 ⇒ 调用后调用者的局部变量被污染）确实触发了：`hasSource=true`，`data_1` 在 `bad()` 里进了污点集。
2. **反向 walker 不知道** —— `hasReachableTaintSourceInCaller`（R90-3 的 Z3 反向验证）是延迟候选的闸门，它只会看「实参是不是某个调用的返回值」和「本函数体内有没有源」。`data_1` 既不是调用结果，`bad()` 体内也没有源 ⇒ walker 报「找不到源」⇒ **三个延迟候选全被丢弃** ⇒ 一条 finding 都没有 ⇒ 漏报。
3. **暴露摘要也帮不上** —— 摘要以**形参**为中心，而 `bad()` 一个形参都没有（`params=[]`），所以 `exposureByName["bad"]` 是空的。

⇒ 真正的堵点是第 2 条：**闸门本身看不见写穿引用**。

### 1.4 全语料 A/B 抓到的第三个根因：格式位表本身是错的

独享语料和 s03 子目录都验过了，看着是干净的。但**全语料 A/B 抓出了别的东西**：

| | TP | FP | FN | TN | 精度 | 召回 |
|---|---|---|---|---|---|---|
| HEAD 基线 | 3091 | 732 | 1829 | 4188 | 74.0% | 62.8% |
| R267（只有链解析） | 2937 | **0** | 1983 | 4920 | 79.8% | 59.7% |

误报 732 → 0，很漂亮；但**真阳性掉了 154 个**。

逐个文件比对两侧的「False negatives」段，丢掉的那 274 个（另有 120 个原来漏的现在找到了，净 -154）集中在 **139 个家族**上，形状全都是 `wchar_t_*` 的 `va_list` 家族：`vfprintf_01` / `vfprintf_22` / `snprintf_52` / `81` / `82`……

把这些家族的 sink 函数打开看，露馅了。以 "22" 家族为例（`s04/CWE134_..._wchar_t_connect_socket_vfprintf_22b.c`）：

```c
void CWE134_..._22_badVaSink(wchar_t * data, ...)
{
    va_list args;
    va_start(args, data);
    vfwprintf(stdout, data, args);     // ← 真正的 sink
    va_end(args);
}
```

`vfwprintf` 取的是 `(FILE *stream, const wchar_t *format, va_list)`，**格式串在第 1 位**。而 `TaintChecker.formatArgPosition` 把 `vfwprintf` 归在 printf 家族里，记的是**第 0 位**。

第 0 位是什么？是 `stdout`。它永远不会回溯到形参 ⇒ **这个 sink 的暴露从来没被登记过**。

那基线为什么能报出来？因为同一个函数体里还有一句 `va_start(args, data)` —— 它的第二个实参就是形参 `data`，于是 `va_start` 被登记成了一条**伪暴露**。基线的 postPass 路**没有 sink 过滤**，于是把 `va_start` 当 sink 报了 —— 消息长这样：

```
Tainted value flows into va_start via CWE134_..._22_badVaSink
```

**结论**：基线在这批家族上的真阳性，一直是**靠一条伪 sink 暴露撑着的**。

⇒ 于是链条是这样咬合的：

1. 真实 sink 的格式位记错 ⇒ 真实 sink 从来没被登记；
2. 基线靠 `va_start` 这条伪暴露把 finding 报了出来（**报出来的 sink 名是错的，但 finding 本身是真的**）；
3. R267 的链解析正确地拒绝把 `va_start` 当 sink ⇒ 伪暴露被拒；
4. 真实 sink 因为第 1 条仍然没被登记 ⇒ **finding 一起没了**。

⇒ 修的是第 1 条。改完格式位表之后：

| | TP | FP | FN | TN | 精度 | 召回 |
|---|---|---|---|---|---|---|
| HEAD 基线 | 3091 | 732 | 1829 | 4188 | 74.0% | 62.8% |
| R267（只有链解析） | 2937 | **0** | 1983 | 4920 | 79.8% | 59.7% |
| **R267 + 格式位修正** | **3280** | **0** | **1640** | **4920** | **83.3%** | **66.7%** |

三个指标同时变好：真阳性 **+189**、误报 **-732**、漏报 **-189**。

**这一节是本轮最值钱的一条**：`swprintf` / `vswprintf` / `wprintf_s` 的格式位偏在第 1 位（应为第 2 位），`vfwprintf` 偏在第 0 位（应为第 1 位），**R266 的文档里把这四个里的三个记成了「对的」** —— 记错了。偏掉的位置不是「少报一点」，而是**让那个 sink 彻底隐形**，于是 finding 转而挂靠在一条伪暴露上。伪暴露在链解析出现之前恰好能顶住事，链解析一出现，它就成了被拒绝的对象，真阳性跟着一起掉。

> 教训：**「这条链走不到 sink」有两种可能** —— 一是流真的没到 sink（该不报），二是**真正的 sink 压根没被登记**（该报却没报）。链解析只认第一种。区分它们要靠「这个 sink 到底在不在 sink family 里、它的格式位对不对」，不能靠链断没断。

### 1.5 全语料 A/B 抓到的第四个根因：链的终点判据不能只看一个 family

格式位修好之后，全语料 A/B 又抓出一处回归：

| | TP | FP | FN | TN |
|---|---|---|---|---|
| HEAD 基线 | 54260 | 25954 | 35472 | 63778 |
| R267（v1） | 53969 | 25222 | 35763 | 64510 |

CWE-134 达成目标了（TP +189 / FP −732），但 **CWE-23 与 CWE-36 各丢 240 个真阳性**（两个家族的语料内容相同，数字也一样）。

丢的是 **`w32CreateFile`** 家族。它们的 sink 是 `CreateFile`，而：

| family | 含 `CreateFile`？ |
|---|---|
| `taint.sinks`（单体 checker 用的那个） | **否** |
| `file-path.sinks` | 是 |
| `resource.alloc` | 是 |
| `handle.alloc` | 是 |

⇒ R267 的链解析把「终点是不是 sink」判成了「这个名字在**当前 checker 那个 family** 里吗」。`CreateFile` 不在 `taint.sinks` 里 ⇒ 链走不到终点 ⇒ **真阳性被丢掉**。

**这是设计上的错，不是数据上的错。** 暴露摘要本来就是**与 family 无关**的 —— R147 明确把暴露登记里的 per-checker family 过滤删掉了，理由是：「一个配成 format-string 的 checker，仍然必须为 `fopen` / `malloc` / `CreateProcess` 这些**别的 family 的 sink** 登记暴露」。既然登记与 family 无关，**解析也必须与 family 无关**。

⇒ 改法：终点判据改成「**所有已注册 family 的并集，减去源 family，再减去所有本身是源的名字**」。

- 「减去源」是必须的：`recv` 同时在 `taint.sources` 和 `taint.scalar-sinks` 里，不减掉它，链就会停在 `recv` 上，报出「污点流进了 recv」这种话。
- **该拒的仍然拒**：`va_start` **不属于任何 family** ⇒ 链照样断 ⇒ CWE-134 那 732 个误报仍然是 0。

这一条也说明：**同一个「家族集合」在引擎里有好几个用途**（登记、判定、闸门），把它们绑在一起用，就会出现「在这个用途里对、在那个用途里错」的事。

---

## 2. 改了什么

### 2.1 格式族名单：补上去下划线后的拼写

`TaintChecker.isFormatFamilySink` / `TaintChecker.formatArgPosition` 的硬编码名单里，`snprintf` 家族那一段补上了**去下划线后**的拼写：

```java
|| lc.equals("vsnprintf") || lc.equals("vsnwprintf")
|| lc.equals("wvsnprintf")
|| lc.equals("snwprintf_l") || lc.equals("vswprintf_l")
|| lc.equals("vsnwprintf_l")
```

理由写在代码注释里：`calleeOperandName` 会把 callee 名的前导下划线去掉，所以 `_vsnwprintf` 到这里已经是 `vsnwprintf` 了；名单里原来只有带下划线的那一拼，等于从来没生效。

`wvsnprintf` 是新加的（`taint.sinks` 里有它，格式串在第 2 位）。

### 2.1b 格式位表：按签名重排（见 1.4）

`TaintChecker.formatArgPosition` 原来按「printf / FILE\* / sprintf / snprintf」四组排，但**组的顺序和前缀会互相吃掉**：`wprintf_s` 命中 `startsWith("wprintf")`、`vfwprintf` 命中 `startsWith("vwprintf")` —— 两个都先落进「第 0 位」那组。

改法：按「格式串前面有几个参数」分组，**长前缀的组先判**：

| 组 | 签名形状 | 格式位 | 本轮改动的成员 |
|---|---|---|---|
| 带 buffer 和 size | `(buf, size, fmt, ...)` | 2 | `swprintf` `vswprintf` `wprintf_s`（原来记成 1 / 1 / 0） |
| 带 FILE\* | `(FILE *fp, fmt, ...)` | 1 | `vfwprintf`（原来记成 0） |
| 纯格式串 | `(fmt, ...)` | 0 | `wprintf_l`（新加） |
| 带 buffer | `(buf, fmt, ...)` | 1 | 不变 |

各组的成员：

```java
// (buf, size, format, ...)
if (lc.equals("snprintf") || lc.equals("snwprintf")
        || lc.equals("vsnprintf") || lc.equals("vsnwprintf")
        || lc.equals("wvsnprintf")
        || lc.equals("swprintf") || lc.equals("vswprintf")
        || lc.equals("wprintf_s")
        || lc.equals("_snprintf") || lc.equals("_snwprintf")
        || lc.equals("_vsnprintf") || lc.equals("_vsnwprintf")
        || lc.equals("_snwprintf_l") || lc.equals("_vswprintf_l")
        || lc.equals("_vsnwprintf_l")
        || lc.equals("snwprintf_l") || lc.equals("vswprintf_l")
        || lc.equals("vsnwprintf_l")) {
    return 2;
}
// (FILE *stream, format, ...)
if (lc.startsWith("fprintf") || lc.startsWith("vfprintf")
        || lc.startsWith("fwprintf") || lc.startsWith("vfwprintf")) {
    return 1;
}
```

**为什么这四个名字特别要紧**：`wchar_t_*` 的 Juliet 家族（`vfprintf_01` / `_22` / `snprintf_52` / `81` / `82` …）的 sink 全是 `vfwprintf` / `swprintf`，占 CWE-134 全语料 139 个家族。`char_*` 那一半用的是 `vfprintf`（格式位第 1 位，本来就对），所以它们在独享语料上完全看不出来。

### 2.2 暴露链：解析到真正的终点 sink

新增 `TaintChecker.resolveTerminalSink`：沿着摘要一层层往下走，直到找到一个属于 sink family 的名字；链断了（下一层没有摘要 / 参数下标对不上 / 成环）就返回 `null` —— **没到 sink 就不报**。

```java
private String resolveTerminalSink(String name, int paramIdx, int depth) {
    final int MAX_CHAIN_DEPTH = 8;
    if (name == null || depth > MAX_CHAIN_DEPTH) return null;
    if (matchesAnyPrefix(name, sinkFamily())) return name;
    java.util.List<SinkExposure> exps = exposureByName.get(name);
    if (exps == null || exps.isEmpty()) return null;
    for (SinkExposure e : exps) {
        if (e.paramIdx != paramIdx) continue;
        String r = resolveTerminalSink(e.sinkName, e.paramIdx, depth + 1);
        if (r != null) return r;
    }
    return null;
}
```

参数下标一路带着走：直通形状里，值从函数的哪个形参进去、就从哪个实参位出来，所以**在调用方标识形参的那个下标，在被调用方标识的是同一个形参**。

`emitExposedCalls` 里改成先解析再报：

```java
String terminal = resolveTerminalSink(exp.sinkName, exp.paramIdx, 0);
if (terminal == null) continue;
sinkName = terminal;
```

**只加在 postPass 那条路上**：in-pass 那条路本来就有 sink family 过滤（`matchesAnyPrefix(exp.sinkName, sinkFamilyForR5)`），新逻辑对它等价 ⇒ in-pass 行为不变；postPass 那条路**原来完全没有过滤**，这才是误报的出处。

顺带把 `emitExposedCalls` 里那份手写的格式族名单换成了 `isFormatFamilySink(sinkName)` —— 同一个概念，两份名单本来就该是一份。

**终点判据与 family 无关**（见 1.5）：`resolveTerminalSink` 收的那个「sink 名单」不是当前 checker 的 family，而是**所有已注册 family 的并集减去源**：

```java
static Set<String> sinkNamesFor(String sourceFamily) {
    SinkFamilyRegistry reg = SinkFamilyRegistry.defaults();
    Set<String> sources = reg.family(sourceFamily);
    Set<String> out = new java.util.LinkedHashSet<>();
    for (Map.Entry<String, Set<String>> e : reg.snapshot().entrySet()) {
        if (e.getKey().equals(sourceFamily)) continue;
        for (String n : e.getValue()) {
            if (!sources.contains(n)) out.add(n);
        }
    }
    return out;
}
```

两层减法各有用处：按 family 减掉源 family，去掉「源函数被当成 sink」；再按名字减掉所有源，去掉「既是源又是别的 family 的 sink」的那些（`recv` 就是这种）。

### 2.3 反向 walker：认「写穿引用形参」

`ReverseTaintWalker.walkAtCallSite` 加了第三条路径 `walkThroughWriteThrough`：

> 调用点的实参，是不是被同一个函数里**更早**的一次调用用污点写穿了？

「写穿」的判据在 `ReverseTaintWalker.calleeWritesTaintedThrough`：被调用者体内有一个**污点源**调用，其缓冲区实参能追回到那个形参 —— 追的时候要穿过 TAC 的指针算术（`cast_N` 套在 `binop_N` 外面）：

```java
static boolean calleeWritesTaintedThrough(TacFunction calleeFn, int paramIdx,
                                          Set<String> sourcePatterns) {
    ...
    for (TacInstruction.Call c : sourceCalls) {
        for (TacOperand arg : c.arguments()) {
            for (String root : rootVarsOf(arg, calleeFn, 0)) {
                if (root.equals(paramName) || root.startsWith(paramName + "_")) {
                    return true;
                }
            }
        }
    }
```

`rootVarsOf` 沿 `Assign` / `Cast` / `BinaryOp` / `GetElementPtr` 的定义链回溯。

**顺序敏感**：写穿的那次调用必须排在被检查的调用点**之前**，否则调用点的值还没被写。判据是函数内指令的序号。

这条路径和已有的两条路径是并列的：

| 路径 | 回答的问题 | 何时用 |
|---|---|---|
| `collectReversePaths` | 调用者本体内有没有源能到达这个实参 | 一直在用 |
| `walkThroughCallResult` | 实参是不是某个「返回污点数据」的调用的结果 | R208 起 |
| `walkThroughWriteThrough`（新） | 实参是不是被某次调用**写穿**了 | R267 起 |

### 2.4 runner：误报明细打印 finding 消息

`AbstractJulietTestRunner` 的「False positives」段以前只打印命中的函数名：

```
CWE134_..._82_goodB2G.cpp ->goodB2G
```

现在把 finding 的消息一起打出来：

```
CWE134_..._82_goodB2G.cpp ->goodB2G   [Tainted value flows into goodB2GVaSink via action]
```

**这是诊断改进，不影响计分**：TP/FP/FN/TN 的口径一个字节没动。

---

## 3. 实测：两个独享语料

两个语料都用**真 runner**（`JulietTestRunnerCwe134` 的子类，只换语料根），不是自造探针。

### 3.1 "82" 家族（虚方法经指针）—— 误报

语料：`CWE134_Uncontrolled_Format_String__wchar_t_listen_socket_w32_vsnprintf_82*`（4 个 .cpp + 1 个 .h）。

| | TP | FP | FN | TN | 精度 | 召回 |
|---|---|---|---|---|---|---|
| HEAD | 4 | **4** | 0 | 0 | 50.0% | 100.0% |
| R267 | 4 | **0** | 0 | 4 | **100.0%** | 100.0% |

### 3.2 "62" 家族（va_list + 跨文件 C++ 引用）—— 漏报

语料：`CWE134_Uncontrolled_Format_String__char_listen_socket_vfprintf_62*`（2 个 .cpp）。

| | TP | FP | FN | TN | 精度 | 召回 |
|---|---|---|---|---|---|---|
| HEAD | 0 | 0 | **2** | 2 | 50.0% | **0.0%** |
| R267 | **2** | 0 | 0 | 2 | **100.0%** | **100.0%** |

两个语料都从「一半对一半错」变成全对。

### 3.3 CWE-134 的 s03 子目录（902 个文件，31 个家族）

为了看**量级**而不是单点，把 CWE-134 的 s03 子目录整个拿来跑（真 runner）：

| | 计分文件 | TP | FP | FN | TN | 精度 | 召回 |
|---|---|---|---|---|---|---|---|
| HEAD | 902 | 573 | **122** | 329 | 780 | 75.0% | 63.5% |
| R267 | 902 | **612** | **0** | **290** | **902** | **83.9%** | **67.8%** |

**误报 122 → 0**，真阳性 **+39**，**一个真阳性都没丢**。

那 122 个误报是哪个形状？逐条看基线日志的「False positives」段，落在

```
CWE134_Uncontrolled_Format_String__char_file_vprintf_01.c ->goodB2G
CWE134_Uncontrolled_Format_String__char_file_vprintf_02.c ->goodB2G1,goodB2G2
...
```

也就是 **`vprintf_01` 这一族 va_sink 家族的 goodB2G**。它的形状是：

```c
static void goodB2GVaSink(char * data, ...) {
    va_list args;
    va_start(args, data);
    vprintf("%s", args);        // 格式串是字面量 —— 安全
    va_end(args);
}
```

**为什么会被报**：摘要记的是「形参流向哪个被调用者」，而 `goodB2GVaSink` 体内除了 `vprintf` 还有一句 `va_start(args, data)` —— 它的第二个实参就是形参 `data`，于是**`va_start` 也被登记成了一条暴露**。链的终点停在 `va_start`（不是 sink），而 postPass 那条路**当时完全没有 sink 过滤**，于是把中间名当 sink 报了。

⇒ R267 的链解析正好把这条链断掉：`va_start` 不在 sink family 里、它自己也没有摘要 ⇒ 链走不下去 ⇒ **不报**。

坏的那一半不受影响：`badVaSink` 的链是 `badVaSink → vprintf`（`va_start` 那条走不通，但 `vprintf` 那条通），终点是真正的 sink ⇒ 真阳性保留。

---

## 4. 全语料 A/B

### 4.1 量法

35 个 CWE、121 个 runner 类、104,049 个源文件。旧/新各跑一轮，**每个 runner 类用的是同一份 class**（只有引擎的两个类不同）。

切批不是按类数切的，是**按语料大小**切的：后台任务有 3000 秒硬上限，一个批次的单核工作量必须落在这个上限之内，于是按每个 CWE 目录的 `.c` / `.cpp` 文件数贪心装箱（预算 9000 文件 / 批），得到 11 批：

| 批 | 类数 | 约文件数 |
|---|---|---|
| b01 | 3 | 9358 |
| b02 | 1 | 9652 |
| b03 | 6 | 11029 |
| b04 | 6 | 12547 |
| b05 | 5 | 9912 |
| b06 | 21 | 10872 |
| b07 | 16 | 9185 |
| b08 | 37 | 9481 |
| b09 | 16 | 11109 |
| b10 | 6 | 9967 |
| b11 | 4 | 937 |

**两侧的 classpath**：

```powershell
# 旧（HEAD 的两个引擎类）
$front = "$env:TEMP\r267headg;$repo\fathom-dfa\target\test-classes"
# 新（工作区的构建产物）
$front = "$repo\fathom-dfa\target\test-classes"
# 两侧共用的其余部分
$rest  = "$repo\fathom-dfa\target\classes;$repo\fathom-tac\target\classes;$deps"
```

**两侧只有被测的两个类不同**（`TaintChecker` + `ReverseTaintWalker`），其余类（runner、checker、`ReceiverAllocation`、求解器……）两侧完全共用。旧侧的那两个类是从 HEAD 源码单独编译出来的（`javac -g --release 17`，与仓库构建同参数）；新侧直接用仓库的 Maven 构建产物 `fathom-dfa/target/classes`。两个脚本里都有「该目录必须有这两个 class 文件」的守卫 —— 见 1.1 与 6.4：仓库的 `target/classes` 会被从工作区重建，不能拿它当被测类。

**两侧的日志要配得上**：后台任务有 3000 秒硬上限，被杀就是被杀（不是「跑完了」）。本轮就有两个批次被上限截断，日志里的家族块比另一边少 —— 合并脚本遇到「只有一边有的家族」会**跳过并继续**，于是**少算的家族在总数里静默消失**。

所以合并之前先过一道**完整性闸门**：两侧的家族集合必须完全相同，否则不许合并。这道闸门抓到的第一件事就是 b04 的新侧被截断（5 块 vs 6 块）。

```python
only_old = sorted(set(old_names) - set(new_names))
only_new = sorted(set(new_names) - set(old_names))
if only_old or only_new:
    print("INCOMPLETE")
```

另外，本轮**改引擎就要重跑全部批次**：格式位表的改动是全局的，`swprintf` / `vfwprintf` 在别的 CWE 里也出现。⇒ 引擎一改，之前跑出来的「新侧」全部作废，两侧都重跑（基线侧不受影响，可以复用）。

### 4.1b 两把尺子的教训：量具本身要先量

这一轮的数字作废过一次。原因不在被测代码，在尺子。

**第一条：`-g` 会改变字节码。** 把工作区源码单独编译出来的引擎，和仓库构建产物逐方法比对，报「3 个方法不同」：

| 方法 | 差异 |
|---|---|
| `TaintChecker.tracesToParam` | 局部常量多占了一个槽位 |
| `TaintChecker.resolveTerminalSink` | 同上 |
| `ReverseTaintWalker.rootVarsOf` | 同上 |

看着像语义差异，其实是**调试信息**：方法里有一句 `final int MAX_DEPTH = 6;`。仓库的编译器带 `-g`（要生成 `LocalVariableTable`，得给这个常量留一个槽位），独立编译没带 `-g`（常量直接内联，槽位省掉）。加上 `-g` 重编一次，两边**逐方法 0 差异**。

⇒ **比对之前先对齐编译参数**；更稳的做法是直接比「同一份源码 + 同一套参数」的产物。

**第二条：classpath 上排在前面的是过期类。** 上一轮留了两个「编译产物目录」在 classpath 里（`r262main` / `r262main2`），它们排在仓库构建产物**前面**。里面的 `ReceiverAllocation` 是 R262 时代的 —— 没有 R263 加的 `allocatedClasses` / `propagate`。于是那一轮的两侧量到的都不是仓库现在的分配追踪逻辑。

⇒ 那一轮的**绝对数字作废**；差值仍然成立（两侧共用同一批过期类，差的是被测的两个类）。这一轮改成：**两侧共用仓库构建产物，只有被测的两个类不同** —— 旧侧用 HEAD 源码单独编译出来的同两个类，新侧用仓库构建产物。

还有一条是上一轮就写进文档的（1.1）：classpath 上排在被测类**前面**的旧副本，会让补丁根本没被加载，而报告里看不出任何异常。所以每次跑之前都要确认「被测类在最前 + 该目录确实有这两个 class 文件」。

### 4.2 结果

**118 个家族、179,464 个计分文件**（35 个 CWE 目录、121 个 runner 类里实际有家族的那 118 个）。旧/新各跑一轮，同一份 runner class，只换引擎的两个 class。

| | TP | FP | FN | TN | 精度 | 召回 |
|---|---|---|---|---|---|---|
| HEAD 基线 | 54260 | 25954 | 35472 | 63778 | 65.8% | 60.5% |
| R267 | **54449** | **25222** | **35283** | **64510** | **66.3%** | **60.7%** |

**真阳性 +189，误报 −732，漏报 −189。** 118 个家族里**只有 1 个family 有差值**，其余 117 个**逐项为零**（TP/FP/FN/TN 四项都不变）：

| 家族 | 旧 TP/FP/FN/TN | 新 TP/FP/FN/TN | 差值 |
|---|---|---|---|
| CWE134_Uncontrolled_Format_String | 3091 / 732 / 1829 / 4188 | 3280 / 0 / 1640 / 4920 | TP +189，FP −732，FN −189，TN +732 |

⇒ **零回归**：链解析 + 格式位修正没有让任何一个别的家族变差。

**这两行数字是重跑出来的**：上一轮的两把尺子出问题（4.1b）之后，绝对数字被撤回，本轮把 11 个批次在两侧**从头重跑**了一遍 —— 旧侧只用 HEAD 源码单独编译出来的两个引擎类（`javac -g --release 17`，与仓库构建同参数），新侧只用仓库构建产物，其余类（runner、checker、`ReceiverAllocation`、求解器）两侧完全共用。重跑得到的总数与撤回前**一致**，且家族集合两侧相同（完整性闸门 COMPLETE，118 家族）。⇒ 数字不再依赖任何过期副本。

**这三个数是怎么来的**（这也是本轮最费劲的部分）：

| 版本 | CWE-134 TP/FP/FN/TN | 说明 |
|---|---|---|
| HEAD | 3091 / 732 / 1829 / 4188 | 基线 |
| R267 v1 | 2937 / 0 / 1983 / 4920 | 只加链解析：误报清零，但**真阳性掉了 154** |
| R267 v2 | **3280 / 0 / 1640 / 4920** | 再修格式位表 + 终点判据 |

v1 → v2 的两步修法见 1.4（格式位表）与 1.5（终点判据与 family 无关）。

> 顺带记一笔：**v1 那一轮如果不跑全语料 A/B，是交不出去的**。独享语料和 s03 子目录都是干净的（见 3.1–3.3），CWE-134 全量那一跑也只是「误报清零、真阳性 −154」这一个数 —— 看起来像可以接受，其实是回归。真正定位到「139 个家族的 sink 是 `vfwprintf`、格式位记成了第 0 位」这一步，靠的是**逐文件比对两侧的 False negatives 列表**。

---

## 5. 门禁

新增 `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/analyze/R267FormatPositionAndExposureChainTest.java`（**16 项，全绿**），把各处改动各自的判据钉住：

| 组 | 钉住的东西 |
|---|---|
| 格式位（名单） | 去下划线后的 CRT 拼写是格式族；格式串在第几位；其它家族的位次没动；callee 名确实是去下划线后到的 |
| 格式位（签名） | `vfwprintf` 第 1 位；`swprintf` / `vswprintf` / `wprintf_s` 第 2 位（1.4 那四个） |
| 暴露链 | 能到 sink 的链解析到那个 sink；断掉的链解析为空；只到非 sink 的链解析为空；链跟着参数下标走；成环的链能终止 |
| 暴露链（family 无关） | 别的 family 的 sink（`CreateFile`）也是 sink；源（`recv`）不是 sink；checker 的 sink 名单覆盖每个 family，且不含源、不含 `va_start` |
| 写穿引用 | 被调用者用源写穿引用形参 ⇒ 认得；只拷常量 ⇒ 不认；walker 看得见；写穿发生在调用点**之后** ⇒ 不算数 |

既有污点相关单测（`R152FormatAwareFallbackTest`、`R365PositionAwareFormatSinkTest`、`Cwe134FormatStringCheckerTest`、`R90StrictModeTest`、`R90ReverseTaintTest`、`R208ReturnFromCallTest`、`R91TaintCheckerIntegrationTest`、`R188aReverseValidateTest`、`R124TaintedScalarCheckerTest`、`R126AliasTaintPropagationTest`、`R89TaintDomainTest`、`TaintRuleCheckerTest`、`TaintCheckerContextSensitiveTest`）**93 项全绿**，与门禁合计 **109 项**。

这一组是**只对仓库构建产物跑的**：classpath 上除了 `target/test-classes` 与 `target/classes` 没有任何别的目录，被测类没被任何副本遮蔽。（上一轮的门禁跑在独立编译目录优先的 classpath 上 —— 门禁数是真的，但它证明的是那个目录，不是构建产物。）

---

## 6. 已知限制

### 6.1 链解析的第二层用的是按名字索引的摘要

`exposureByName` 以函数名为键。Juliet 里同名成员（三个 `action`）会互相覆盖 —— R262 已经为「调用点真正跑到的定义」准备了 `exposureByFunction`（按函数对象身份存），但**链解析的第二层仍然用名字索引**。也就是说：如果一条链的中间节点是个同名成员函数，解析可能走到另一个 override 的摘要上。

这一轮没改，因为改它要动 `exposureByName` 的键策略，牵动面比这一轮大。

### 6.2 写穿判定用的是「变量名」而不是 SSA 版本

`walkThroughWriteThrough` 比的是 `TacVar.name()`，不比较版本号。同一个变量的不同 SSA 版本会被当成同一个 —— 对「这个变量有没有被写过」这个问题来说，方向是**保守**（更容易认成写穿）。

### 6.3 第一版 walker 太慢，已优化

第一版 `walkThroughWriteThrough` 对函数里的**每个**调用都做一次 callee 解析，而 callee 解析要过调用图。在 CWE-134 全语料上，这一版跑了 20 分钟还没出结果。

改法两处：

1. **先筛后查**：只有当那次调用传的实参**就是**被问的那个变量时，才去做 callee 解析。绝大多数调用在这一步就被筛掉了。
2. **位置计数一次算完**：原来每算一个调用的位置都要重扫一遍函数（O(n²)），改成边走边数。

优化后的耗时见第 4 节。

### 6.4 「谁把仓库的 class 目录重建了」

排查中发现仓库的 `fathom-dfa/target/classes` 在 20:10 被整体重建（288 个 class 的时间戳全是 20:10），重建出来的内容是**打了补丁的**源码。触发者不明（可能是 IDE 的自动编译）。

这件事本身无害 —— A/B 的两侧都从独立目录取被测的两个引擎类，仓库目录只提供其余的类。但它说明：**「仓库的 target/classes 是 HEAD 的」这个假设不成立**，任何 A/B 都不能依赖它提供被测类。

### 6.5 `swprintf` / `wprintf_s` 的格式位曾经是错的（本轮已修，见 1.4）

`swprintf(buffer, count, format, ...)` / `vswprintf(...)` / `wprintf_s(buffer, size, format, ...)` 的格式串在**第 2 位**，原表里记的是第 1 位（`wprintf_s` 记的是第 0 位）；`vfwprintf(FILE *stream, format, va_list)` 的格式串在**第 1 位**，原表里记的是第 0 位。

R266 的文档把这四个里的三个记成了「对的」（说 `vswprintf` / `vfwprintf` 没问题）—— **记错了**，见 1.4。R267 修了，并补了门禁钉住这四个位次。

### 6.6 伪暴露（`va_start` 之类）仍然会被登记

`va_start(args, data)` 的第二个实参是形参 `data`，而 `va_start` 既不在 sink family 里、也不在 propagator 名单里 —— 于是它被当成一条**暴露**登记了。

这本身是错的（`va_start` 不是 sink），但这一轮没有单独去排除它：**链解析已经能把它挡下来**（链停在 `va_start` ⇒ 不是 sink ⇒ 不报），而且排除它要动暴露登记那段逻辑，牵动面比这一轮大。

不过留着一个已知的隐患：**如果某个函数的真实 sink 因为别的原因没被登记**，finding 仍然只能靠伪暴露顶住 —— 一旦链解析开始拒绝伪暴露，这个 finding 就会跟着消失。1.4 那一轮就是这么丢的。⇒ 下一轮值得做的是「把非 sink 的 callee 从暴露登记里排掉」，让「链走不通」只剩一种含义。

---

## 7. 本轮没有做的

- **没做** 把非 sink 的 callee（`va_start` / `va_end` / `va_copy` 之类）从暴露登记里排掉（见 6.6）。
- **没做** 暴露摘要的第二层改用 `exposureByFunction`（见 6.1）。
- **没做** 写穿判定的 SSA 版本精确化（见 6.2）。
- **没做** R266 文档第 4 节里 a1 / a2 两块（各 19 个家族）的 A/B —— 那两块在本轮跑批时因机器负载跑不完（后台任务有 3000 秒上限，被杀不是测试失败），本轮的全语料 11 批覆盖了同样的家族。
- **没做** 变量名到 sink 的**直接**映射（`bad` 那一半的 finding 报在入口函数 `bad` 上而不是 `badVaSink` 上，是 R266 记过的归因约定）。
