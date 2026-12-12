# R285：struct 按值跨 TU 传递（flow variant 67）

## 1. 这一轮要做什么

R284 收尾时，格子表上按「一个机制压住几个家族」排，最大的是 **67a / 67b ——
CWE134 的 struct 按值跨 TU 传递**：这一族在 CWE134 里的 120 个文件
（`_67a.c` + `_67b.c`，各 60 个）**一个都没报出来**。

这一轮是**引擎改动**，不是口径改动：R283 让测量承认已有的检测，R284 让引擎在
union 上多报，**这一轮让引擎在 struct 按值传参上多报**。

目标：让 `ParamPath` 说得出「值落在形参的哪个成员上」，清掉 67a / 67b 这一格。

## 2. 先量：断在哪一环

### 2.1 格子 67 的形状

语料里 67 这一族是**一个 struct 按值传进另一个文件里的 sink helper**：

```
typedef struct {
    char * structFirst;
} CWE134_..._67_structType;
...
myStruct.structFirst = data;                      // 写入成员 0
CWE134_..._67b_badSink(myStruct);                 // struct 按值传进另一个 TU
```

被调方在另一个文件里：

```
void CWE134_..._67b_badSink(CWE134_..._67_structType myStruct) {
    fprintf(stdout, myStruct.structFirst, ...);   // 被调方读成员
}
```

文件头写的是：

> Flow Variant: 67 Data flow: data passed in a struct from one function to
> another in different source files

关键点：**形参按值拿到的是 struct 的一份副本**，污点要穿过这份副本落到成员上。

### 2.2 探针实测：改动之前

对**真实语料文件**（`CWE134_..._67a.c` + `CWE134_..._67b.c`）跑 CDT 前端 +
污点分析：

调用方 `_67_bad`：

```
myStruct_0 = alloca struct _CWE134_..._67_structType{char* structFirst}, myStruct
...
// field structFirst: ordinal 0
myStruct_1 = insertvalue myStruct_0, data_1, 0
call_12 = CWE134_..._67b_badSink_0(myStruct_1)
```

被调方 `_67b_badSink`：

```
// field structFirst: ordinal 0
field_0 = extractvalue myStruct_0, 0
data_0 = field_0
call_0 = fprintf_0(stdout_0, data_0)
```

分析结果：

```
--- taint findings ---
  (none)
```

⇒ **一条都不报。** 引擎在 67 这一格完全失声。

### 2.3 根因：跨函数摘要不认「形参里的成员」

Fathom 的跨函数摘要在 R280 之后带上了**形参内部的位置**（`ParamPath`），但那套
机制只有三种步：形参自身、解引用、下标。**没有成员步** —— 而
`myStruct.structFirst` 需要的正是成员步。

具体到代码，三处都不认这个形状：

1. **`tracesToParam`**（被调方记「哪个形参到达了 sink」）只走 Assign / Cast。
   sink 的实参是 `data_0`，`data_0` ← `field_0` ← `extractvalue`，
   `extractvalue` 不在它认的形状里 ⇒ 返回 −1。

2. **`traceSinkArgToParam`**（被调方记「形参内部的哪个位置到达了 sink」）认
   Assign / Cast / Load / 成员调用，**不认 `ExtractValue`** ⇒ 返回 null。

3. **格式族 sink 的兜底暴露**要求 `tracesToParam(fmt 实参) >= 0`，
   所以第 1 条不成立 ⇒ 兜底也不注册。

⇒ 被调方 `_67b_badSink` 的暴露表是**空的**。调用侧拿不到任何暴露，
跨函数链自然接不上 ⇒ 零 finding。

### 2.4 调用侧还有一处：成员污点表是函数内局部变量

即便被调方能说「成员 0 到达了 sink」，调用侧也得说「我传过去的这个 struct，
成员 0 是脏的」。

Fathom 早就有成员级的污点表（`taintedFieldByAggregate`，按
`(聚合变量, ordinal)` 建键，R276 引入），但它是 `initFunction` 里的**局部变量**，
函数结束就没了 ⇒ 调用侧拿不到「哪些成员被污点」。

已有的 `elementTaintByFunction`（R280 留下的）是同一个问题的答案：按函数把
元素污点表**按引用**存一份，让跨函数匹配能问「这个实参的哪个元素是脏的」。
这一轮照着它做一份成员版的。

### 2.5 一个必须先量准的坑：整体 vs 成员

`TaintChecker` 里有一条 R275 的规则：往聚合里写一个脏值 ⇒ **整个聚合变脏**
（`tainted.add(iv.target())`）。于是调用方手里的 `myStruct_1` 既在「整体脏」的
集合里，成员表里又写着「成员 0 脏、成员 1 干净」。

如果跨函数匹配拿「整体脏」去比被调方的「成员 0」，那被调方读**干净成员 1**
时也会被算成命中 ⇒ 误报。

⇒ 所以这一轮除了加成员步，还要把「整体」和「成员」这两件事分开：路径要能**只说
成员**，不能只有「整体」这一种说法。

（第一版设计在这里选的是「成员级污点已知时，路径只说成员、不说整体」。这个选择
被语料 A/B 推翻了 —— 见 §5.4。）

## 3. 实现

### 3.1 `ParamPath` 加成员步

成员步用 **ordinal** 命名，不用成员名：

```java
    /**
     * R285: the prefix of a step that reads one member of an aggregate.
     *
     * <p>The step names the member by its ordinal in the aggregate's
     * layout, not by its name: two names can be the same location - the
     * members of a union share one slot - and the ordinal is the one
     * identity both sides of a call agree on.</p>
     */
    private static final String MEMBER_PREFIX = "m:";
```

理由是 R284 立下的那条：union 的成员共享一个存储槽，两个成员名指**同一个位置**。
成员名不唯一，**ordinal 才是两侧共同的「存储槽」身份**。两侧的形参类型是同一个
struct ⇒ ordinal 一致。

对应的工厂方法：

```java
    /**
     * R285: the path of one member of the aggregate the parameter holds.
     *
     * @param ordinal the member's ordinal in the aggregate's layout
     */
    public static ParamPath member(int ordinal) {
        return new ParamPath(List.of(memberStep(ordinal)));
    }
```

```java
    /** The step that names the member at {@code ordinal}. */
    public static String memberStep(int ordinal) {
        return MEMBER_PREFIX + ordinal;
    }
```

### 3.2 聚合与它的成员，是两个地方

```java
    public boolean reaches(ParamPath other) {
        if (other == null) return false;
        if (steps.equals(other.steps)) return true;
        if (isWhole() && other.isDeref()) return true;
        if (coversAnyMember(other)) return true;
        return coversUnresolvedIndex(other);
    }
```

- **整体 ⇏ 成员**：聚合整体脏**不会**自动扩散到它的每一个成员。
- **成员 ⇏ 整体**：一个成员脏说明不了别的成员。
- **成员 ⇏ 成员**：成员 0 和成员 1 是两个位置。
- **「任意成员」 ⇒ 每一个成员**：只有**成员级污点未知**时，聚合整体脏才意味着
  每个成员都脏。这条由一个单独的步承担（`m:*`），见 §3.7。

> 第一版设计里写的是 `isWhole() && other.isMember()`（「整体 ⇒ 成员」），
> **被语料 A/B 推翻了** —— 见 §5.4。

### 3.3 成员步不能被 R281 的「位置未知的下标」规则吃掉

R281 有一条规则：**位置未知的下标**（`i:?`）代表容器里的每一个元素，所以它覆盖
任何一个已知下标。那条规则是按「步相等或其中之一是未知下标」写的，**不看步的
种类**。

加了成员步之后，这就会出事：`m:0` 和 `i:?` 不是同一个位置，但旧规则会把它们
当成互相覆盖。

⇒ 修法：未知位置的规则**只在下标步之间成立**。

```java
            if (isUnresolvedIndexStep(mine) || isUnresolvedIndexStep(theirs)) {
                // R285: an unknown position stands for every element of
                // its container.  It says nothing about a member: an
                // element of an array and a member of an aggregate are
                // different places, and the rule for the array does not
                // carry over to the aggregate.
                if (isMemberStep(mine) || isMemberStep(theirs)) return false;
                continue;
            }
```

**这条是模块 A/B 抓出来的**，不是事先想到的：单测
`R285ParamPathMemberTest.memberIsNeitherDerefNorElement` 在第一遍跑挂了一条
（`expected: <false> but was: <true>`）。改法是**只排除成员步**，R280/R281 的旧
关系一个都不动。

### 3.4 被调方：`traceSinkArgToParam` 认 `ExtractValue`

```java
        if (producer instanceof TacInstruction.ExtractValue ev) {
            // R285: a member read out of a formal parameter names the
            // member the value sits in.  The aggregate the member is
            // read from is the parameter itself when the struct was
            // passed by value, and then the value sits one member step
            // below the parameter.  The member is named by its ordinal:
            // two names can be the same location - the members of a
            // union share one slot - and the ordinal is the one
            // identity both sides of a call agree on.
            if (ev.indices().isEmpty()) return null;
            ParamOrigin base = paramOfExpression(
                    ev.aggregate(), params, fn, producers, depth + 1);
            if (base == null) return null;
            java.util.List<String> steps =
                    new java.util.ArrayList<>(base.path.steps());
            steps.add(ParamPath.memberStep(ev.indices().get(0)));
            return new ParamOrigin(base.paramIdx, ParamPath.of(steps));
        }
```

被调方于是记下一条**带路径的暴露**：`SinkExposure(0, "fprintf", m:0)`。

### 3.5 调用侧：成员污点表按函数存一份

照着 R280 的 `elementTaintByFunction` 做一份成员版的：

```java
    private final Map<TacFunction, Map<String, FieldTaint>>
            fieldTaintByFunction = new LinkedHashMap<>();
```

在 `initFunction` 的末尾按引用存：

```java
        fieldTaintByFunction.put(fn, taintedFieldByAggregate);
```

### 3.6 调用侧：成员路径与整体路径并存

`taintedPathsOfArgument` 多收一张成员表，实参是聚合时按成员产出路径：

```java
        if (arg instanceof TacOperand.TacVar av) {
            FieldTaint fields = fieldTable == null
                    ? null : fieldTable.get(av.toString());
            if (fields != null && !fields.allTainted
                    && !fields.tainted.isEmpty()) {
                // R285: the member-level taint is known, so name the
                // members that carry it.  The aggregate as a whole is
                // named as well: the callee may expose the parameter as
                // a whole, and a member path does not stand in for that
                // one - but one dirty member says nothing about the
                // others either, so no member of its own is added.
                for (int ord : fields.tainted) {
                    out.add(ParamPath.member(ord));
                }
                if (tainted != null
                        && tainted.contains(av.toString())) {
                    out.add(ParamPath.whole());
                }
            } else if (fields != null && fields.allTainted) {
                // The aggregate carries the taint as a whole, so every
                // member of it carries it too.
                out.add(ParamPath.whole());
                out.add(ParamPath.anyMember());
            } else if (tainted != null
                    && tainted.contains(av.toString())) {
                // The aggregate is dirty and the analysis does not know
                // its members apart: every member of it is dirty.
                out.add(ParamPath.whole());
                out.add(ParamPath.anyMember());
            }
            addElementPathsOf(out, av, fn, elementTable, producers);
            return out;
        }
```

三条分支对应三种情况：

| 成员表 | 含义 | 产出的路径 |
|---|---|---|
| `allTainted = false`，且有脏成员 | 知道是哪些成员脏 | 脏成员（`m:0`）**＋ 整体**（`whole`） |
| `allTainted = true` | 聚合整体脏，成员级不区分 | 整体（`whole`）**＋ 任意成员**（`m:*`） |
| 没有成员表 | 成员级污点未知 | 整体（`whole`）**＋ 任意成员**（`m:*`） |

第一条是这一轮最要紧的一处取舍：**成员级污点已知时，整体路径仍然产出。**

- 只说成员 → 被调方那条「整个形参都到达 sink」的兜底暴露匹配不上（§5.4 的
  回归就是这么来的）；
- 只说整体 → 被调方「读干净成员」那条成员暴露也会被匹配上（`whole` 覆盖成员）
  ⇒ 误报。

⇒ 所以整体路径要留着，**而 `whole ⇒ 成员` 那条规则要去掉**：整体脏不等于每个
成员都脏（那正是 R276 字段级精度要保住的东西）。

### 3.7 「任意成员」这一步

「成员级污点未知 ⇒ 每个成员都脏」这条规则仍然要有，但**不能**挂在 `whole` 上，
要挂在单独一步上：

```java
    /**
     * R285: the path of every member of the aggregate the parameter
     * holds - the aggregate's taint is not member-precise.
     */
    public static ParamPath anyMember() {
        return new ParamPath(List.of(MEMBER_PREFIX + ANY_MEMBER));
    }
```

```java
    private boolean coversAnyMember(ParamPath other) {
        if (steps.size() != other.steps.size()) return false;
        for (int i = 0; i < steps.size(); i++) {
            String mine = steps.get(i);
            String theirs = other.steps.get(i);
            if (mine.equals(theirs)) continue;
            if (isAnyMemberStep(mine) && isMemberStep(theirs)) continue;
            return false;
        }
        return true;
    }
```

⇒ `m:*` 覆盖任何 `m:<ord>`；`m:0` **不**覆盖 `m:*`（具体的成员不代表「所有成员」）。

这一步跟 R281 的「位置未知的下标」是同一个思路：位置未知的那一条代表容器里的
每一个。

### 3.8 分析层与 IR 都没动

- IR 的形状没变 ⇒ `IR_VERSION` 保持 **r284** 不升。
- 字段污点表本来就按 `(聚合变量, ordinal)` 建键 ⇒ 不用动。

## 4. 用例

### 4.1 `ParamPath` 单测（`R285ParamPathMemberTest`，8 条）

- 成员步按 ordinal 命名（`m:0` / `m:7`），且不是下标步、不是解引用步；
- 「任意成员」步是 `m:*`；
- 同一个成员到达同一个成员；
- **一个成员不到达另一个成员**；
- **整体不到达某一个成员**；
- **「任意成员」到达每一个成员**，而具体的成员不到达「任意成员」；
- 成员不到达整体；
- 成员既不是解引用也不是数组元素；
- **成员与「位置未知的下标」互不覆盖**（§3.3 那条，就是它抓出了实现缺陷）；
- 整体仍然到达「形参指向的那个值」（R280 的老规矩没被破坏）。

### 4.2 引擎 mini-case（`R285StructValueMiniCases`，10 条）

期望值全部是**探针实测**出来的判决：

| 用例 | 形状 | 期望 |
|---|---|---|
| `c134-r285-struct-value-report` | struct 按值，一个成员 | 1 |
| `c134-r285-struct-value-xtu-report` | 同上，跨文件 | 1 |
| `c134-r285-struct-value-second-member-report` | 脏的是成员 1，被调方读成员 1 | 1 |
| `c134-r285-struct-value-other-member-quiet` | **对照**：脏成员 0，被调方读成员 1 | 0 |
| `c134-r285-struct-value-clean-source-quiet` | 源是干净的 | 0 |
| `c134-r285-struct-value-good-sink-quiet` | 污点在，但 sink 把它当**实参** | 0 |
| `c78-r285-struct-value-system-report` | 换 `system` 家族 | 1 |
| `c36-r285-struct-value-fopen-report` | 换 `fopen` 家族 | 1 |
| `c134-r285-union-value-report` | **union** 按值（成员共享槽） | 1 |
| `c134-r285-struct-pointer-known-gap` | **struct 按指针**（还没修） | 0（KNOWN_GAP） |

mini-case 基线：409 → **419**（381 as-expected，known-gaps 30 → **31**，
known-false-positives 7 不变）。

## 5. A/B 测量

两侧都用**同一个 runner**、**同一份非引擎类**、**同一条命令行**，只有被测代码不同。
旧侧 = 本轮开始前的提交（把本轮改动的四个文件回退、两个新测试文件删掉），
新侧 = 工作树。

### 5.1 模块 A/B（TAC / clang 前端 / 分析模块，三个模块全量）

| | 测试类 | 测试数 | 失败 | 错误 | 跳过 |
|---|---|---|---|---|---|
| 旧侧 | 357 | 2280 | 0 | 0 | 6 |
| 新侧 | 358 | 2298 | 0 | 0 | 6 |

旧侧的数字**逐位复现了 R284 的新侧**（357 类 / 2280 测试）—— 跨轮一致性。

两侧的测试类集合差一个 —— 本轮新增的 `R285ParamPathMemberTest`（8 条）。
对比脚本把这个差异列为**预期差异**，其余任何差异仍然拒绝合并；
357 个公共类里只有 `MiniCaseSuiteTest` 动了（411 → 421，即 §4.2 的 10 条新用例）。

### 5.2 语料 A/B（18 个驱动）

两侧同一条命令、同一个 runner、同一份非引擎类，只有被测代码不同。旧侧每侧
约 33 分钟，新侧约 26 分钟。

| | TP | FP | FN | TN |
|---|---|---|---|---|
| 旧侧 | 37659 | 9721 | 28805 | 56743 |
| 新侧 | 37819 | 9721 | 28645 | 56743 |
| Δ | **+160** | **+0** | **−160** | **+0** |

逐驱动（**只有四个驱动动了**，其余十四个逐文件相同）：

| driver | 旧侧 TP/FP/FN/TN | 新侧 TP/FP/FN/TN | Δ |
|---|---|---|---|
| JulietTestRunnerCwe134 | 4354 / 0 / 566 / 4920 | 4474 / 0 / 446 / 4920 | +120 / 0 / −120 / 0 |
| JulietTestRunnerCwe36 | 3140 / 0 / 760 / 3900 | 3160 / 0 / 740 / 3900 | +20 / 0 / −20 / 0 |
| JulietTestRunnerCwe23 | 3140 / 0 / 760 / 3900 | 3160 / 0 / 740 / 3900 | +20 / 0 / −20 / 0 |
| JulietTestRunnerCwe78 | 6710 / 0 / 1090 / 7800 | 6710 / 0 / 1090 / 7800 | 0 / 0 / 0 / 0 |
| JulietTestRunnerCwe121 | 2670 / 1305 / 5201 / 6566 | 2670 / 1305 / 5201 / 6566 | 0 / 0 / 0 / 0 |
| JulietTestRunnerCwe122 | 2939 / 1606 / 6691 / 8024 | 2939 / 1606 / 6691 / 8024 | 0 / 0 / 0 / 0 |
| JulietTestRunnerCwe122S01 | 452 / 395 / 466 / 523 | 452 / 395 / 466 / 523 | 0 / 0 / 0 / 0 |
| JulietTestRunnerCwe122S05 | 381 / 152 / 555 / 784 | 381 / 152 / 555 / 784 | 0 / 0 / 0 / 0 |
| JulietTestRunnerCwe126 | 577 / 395 / 1715 / 1897 | 577 / 395 / 1715 / 1897 | 0 / 0 / 0 / 0 |
| JulietTestRunnerCwe127 | 475 / 699 / 2837 / 2613 | 475 / 699 / 2837 / 2613 | 0 / 0 / 0 / 0 |
| JulietTestRunnerCwe127S01 | 129 / 335 / 829 / 623 | 129 / 335 / 829 / 623 | 0 / 0 / 0 / 0 |
| JulietTestRunnerCwe190 | 5814 / 2934 / 630 / 3510 | 5814 / 2934 / 630 / 3510 | 0 / 0 / 0 / 0 |
| JulietTestRunnerCwe191 | 4368 / 1464 / 354 / 3258 | 4368 / 1464 / 354 / 3258 | 0 / 0 / 0 / 0 |
| JulietTestRunnerCwe416 | 126 / 0 / 394 / 520 | 126 / 0 / 394 / 520 | 0 / 0 / 0 / 0 |
| JulietTestRunnerCwe457 | 540 / 251 / 539 / 828 | 540 / 251 / 539 / 828 | 0 / 0 / 0 / 0 |
| JulietTestRunnerCwe761 | 312 / 0 / 624 / 936 | 312 / 0 / 624 / 936 | 0 / 0 / 0 / 0 |
| JulietTestRunnerCwe762 | 1320 / 0 / 4772 / 6092 | 1320 / 0 / 4772 / 6092 | 0 / 0 / 0 / 0 |
| JulietTestRunnerCwe773 | 212 / 185 / 22 / 49 | 212 / 185 / 22 / 49 | 0 / 0 / 0 / 0 |

旧侧的数字**逐位复现了 R284 的新侧**（TP 37659 / FP 9721 / FN 28805 / TN 56743）
—— 跨轮一致性成立。

数字有两条**互相独立**的路径：跑批日志的汇总，与 surefire XML 里的
`TP=… FP=… FN=… TN=…`。15 个 slug 逐位一致（跑批 JSON 只覆盖 15 个 slug，
18 个驱动有重叠，所以**总数一律取日志汇总**）。

### 5.3 格子复核：先把口径修对

上一轮那张格子表有两个口径问题，这一轮量的时候才发现。因为**下面的数字都按
新口径**，先把它们记在这里。

1. **格子按 flow 号分组，不按文件名的后缀。** C++ 语料里**一个 flow 有好几种
   拼法**：flow 83 在 CWE134 里是 `_83a.cpp`（bad 与 good 同文件）、`_83_bad.cpp`
   （只有坏的那一半）、`_83_goodB2G.cpp` / `_83_goodG2B.cpp`（两个修好的版本），
   各 60 个文件。按后缀分格只看得见第一种 ⇒ **漏算了 `_NN_bad.cpp` 这一批**
   （CWE134 的 83/84 各 40 条，CWE36/23 的 83/84 各 20 条）。

2. **只含 good 入口的文件不算漏报。** runner 对这种文件按「家族的 bad 名」计分，
   引擎正确地不报 ⇒ 落进 "bad missed" 名单。旧侧这一共 280 条（CWE134 的 83/84
   各 80，CWE36/23 的 83/84 各 30），是**计分假象**，不是引擎的洞。

3. **`w32` 不等于平台底噪。** 旧口径按「文件名含 w32」逐格扣除。实测旧侧：
   CWE134 的 820 个 `w32_vsnprintf` 文件里 **678 个是报出来的**（那一族的 sink 是
   标准 `vsnprintf`，不是 Windows 专有 API）；CWE36/23 的 780 个 `w32CreateFile`
   文件里 360 个报出来；CWE78 的 4680 个 `w32*` 文件里 3590 个报出来。
   ⇒ 名字里带 `w32` 只是**变体命名**，不能当底噪扣掉。

⇒ 这一轮起，缺口表按 **flow 号**分组，**good-only 文件单列**，**w32 单列但不扣**。

这一轮动了的格子：

| driver | flow | 文件数 | 旧侧漏报 | 新侧漏报 | 修好 |
|---|---|---|---|---|---|
| Cwe134 | 67 | 120 | 120 | **0** | 120 |
| Cwe36 | 67 | 100 | 20 | **0** | 20 |
| Cwe23 | 67 | 100 | 20 | **0** | 20 |

**flow 67 在这三个驱动上整格清零**；其余 107 个有缺口的 flow 逐文件未动。

缺口总数：2896 → **2736**（−160）；有缺口的 flow：113 → **110**。

### 5.4 一处回归，和它的修法

**这一轮第一版的语料 A/B 抓出了一处回归**，值得完整写下来。

第一版的设计是「成员级污点已知时，路径只说成员、不说整体」（§2.5）。它把
Cwe134/36/23 的 67a/67b 修好了，但**把 Cwe78 的 67a/67b 从 0 漏报打成 40 漏报** ——
净账是 +80，掩盖了 80 条的损失。

逐格对比把范围缩小到：

| driver | 格子 | 文件数 | 旧侧漏报 | 新侧漏报 |
|---|---|---|---|---|
| Cwe78 | 67a | 100 | 0 | **40** |
| Cwe78 | 67b | 100 | 0 | **40** |

按 flow 号看就是一行：

| driver | flow | 文件数 | 旧侧漏报 | 第一版漏报 |
|---|---|---|---|---|
| Cwe78 | 67 | 200 | 0 | **80** |

逐文件探针（100 对 `_67a` + `_67b`）给出确切名单：**退化的正好是 40 个
`w32_execv` / `w32_execvp` / `w32_spawnv` / `w32_spawnvp` 的 67a 变体**
（10 个类别 × 4 个 sink），其余 60 个（`system` / `execl` / `execlp` / `popen`）照常检出。
80 条的确切分布是 `w32_execv` 20 + `w32_execvp` 20 + `w32_spawnv` 20 +
`w32_spawnvp` 20（`_67a` 一半、`_67b` 一半）。

读那一族的被调方，真相就出来了：

```c
void CWE78_..._w32_execv_67b_badSink(structType myStruct)
{
    char * data = myStruct.structFirst;        /* 读了成员，但没用 */
    {
        char *args[] = {COMMAND_INT_PATH, COMMAND_ARG1, COMMAND_ARG3, NULL};
        EXECV(COMMAND_INT_PATH, args);          /* sink 的实参是常量 */
    }
}
```

TAC 里是：

```
field_0 = extractvalue myStruct_0, 0
call_0 = _execv_0("/bin/sh", args_0)
```

⇒ sink 的实参**根本不是那个成员**。这一族（67）里数据其实没进 sink —— 这是 Juliet
模板在 `execv` 这一支上的先天缺陷（它照抄了 `data` 这个局部变量却没用）。

引擎这一族原本报出来，靠的是**兜底暴露**：被调方有 sink 调用，但没有任何实参能
追到形参 ⇒ 非格式族 sink 给**每个形参**注册一条「整个形参到达 sink」的暴露
（`SinkExposure(pIdx, calleeName)`，路径是整体）。调用侧的**整体路径**与它匹配 ⇒
报出来。

⇒ 第一版把整体路径一并去掉，这条匹配就断了 ⇒ 80 条丢失。

**修法**：整体路径要留着（兜底暴露要用它），但「整体 ⇒ 成员」这条规则要去掉
（否则「读干净成员」会被算成命中）。「成员级未知 ⇒ 每个成员都脏」这条由单独一步
`m:*` 承担（§3.7）。

三处形状在修完之后同时成立：

| 形状 | 被调方的暴露 | 调用侧的路径 | 结果 |
|---|---|---|---|
| Cwe134 67a（fprintf 读成员 0） | `m:0` | `m:0` ＋ `whole` | 报 ✓ |
| Cwe78 w32 67a（sink 实参是常量） | 兜底 `whole` | `m:0` ＋ `whole` | 报 ✓（恢复） |
| 被调方读**干净**成员 1 | `m:1` | `m:0` ＋ `whole` | **不报** ✓ |

第三行是 mini-case `c134-r285-struct-value-other-member-quiet` 钉住的那条 ——
`whole` 不再覆盖成员，所以「读干净成员」不会被整体路径拖下水。

## 6. 边界与诚实说明

- **这一轮改的是分析层**，IR 的形状没变 ⇒ `IR_VERSION` 保持 **r284** 不升。
  成员 ordinal 由 R284 立下的规矩给出（union 的成员共享槽 0），这一轮只是把它
  用到跨函数路径上。

- 成员步用 **ordinal** 命名 ⇒ **两侧的形参类型必须一致**。C 的 struct 定义在两个
  TU 里各写一遍，两边布局一致时 ordinal 才一致 —— 语料里就是这样。跨 TU 布局
  不一致的 struct（在 C 里本来就是未定义行为）不在这一轮的处理范围内。

- **成员级污点已知时，路径同时说「脏成员」和「整体」**。整体路径是**兜底暴露**要用的
  （§5.4），去掉它会丢一整批检测；脏成员路径是给「被调方读了某个成员」用的。
  两者并存，但**「整体」不覆盖「成员」** —— 否则「读干净成员」会被算成命中。
  「成员级未知 ⇒ 每个成员都脏」这条由单独一步 `m:*` 承担。

- **struct 按指针**（`sink(&b)`）这一形状**还没修**：被调方读的是「形参指向的对象
  里的成员」，比成员步深一层（解引用 + 成员步）。这一轮没有覆盖，已经写成
  `KNOWN_GAP` 用例钉住，免得它悄悄消失。

- **嵌套成员**（`a.b.c`）没覆盖：成员步只追一层。`traceSinkArgToParam` 的成员
  分支用 `paramOfExpression` 找基座，而 `paramOfExpression` 不认 `ExtractValue`
  ⇒ 基座本身是另一个成员读出来的时候，找不到形参。

- R281 的「位置未知的下标」规则现在**只在下标步之间成立**（§3.3）。这一条是模块
  A/B 抓出来的，不是事先想到的。

- 这一轮**没有**碰 IR、类型映射与前端。

## 7. 数字

| | TP | FP | FN | TN |
|---|---|---|---|---|
| 旧侧（= 上一轮的新侧） | 37659 | 9721 | 28805 | 56743 |
| 新侧 | 37819 | 9721 | 28645 | 56743 |
| Δ | **+160** | **+0** | **−160** | **+0** |

模块 A/B（TAC / clang 前端 / 分析模块，三个模块全量）：

| | 测试类 | 测试数 | 失败 | 错误 | 跳过 |
|---|---|---|---|---|---|
| 旧侧 | 357 | 2280 | 0 | 0 | 6 |
| 新侧 | 358 | 2298 | 0 | 0 | 6 |

mini-case 基线：409 → **419**（381 as-expected，known-gaps 31，known-false-positives 7）。

## 8. 下一轮

语料里 **67 这一族（struct 按值跨文件）不是 CWE134 独有的**。全语料扫描的结果：
**49 个家族都有 `_67a` + `_67b` 这一对**，文件最多的几个是

| 家族 | `_67a` + `_67b` 的文件数 |
|---|---|
| CWE122（堆溢出） | 122 + 122 |
| CWE121（栈溢出） | 114 + 114 |
| CWE78（命令注入） | 100 + 100 |
| CWE190（整数溢出） | 90 + 90 |
| CWE762（内存管理不匹配） | 74 + 74 |
| CWE191（整数下溢） | 69 + 69 |
| CWE134（格式串） | 60 + 60 |
| CWE23 / CWE36（路径穿越） | 各 50 + 50 |

这一轮测的 18 个驱动里只有 **Cwe134 / Cwe36 / Cwe23 / Cwe78** 覆盖到 67 这一族，
所以 TP 增量落在它们身上；但**修的是通用机制**，别的家族接上同一个驱动就能吃到。

剩下的缺口（新侧，按 flow 号分组，不含 good-only 假象）：

| flow | 漏报 | 其中 w32 名 | 形状 |
|---|---|---|---|
| Cwe134 83 / 84 | 80 + 80 | 20 + 20 | **C++ 类构造/析构**（栈上 / 堆上） |
| Cwe134 68 | 60 | 20 | R283 那一族剩下的尾巴 |
| Cwe36 / Cwe23 的 22 / 61 / 62 / 64 / 83 / 84 | 60 / 60 / 60 / 40 / 60 / 60 | — | 路径穿越那一族 |
| Cwe78 的 22 / 61 / 62 / 63 / 64 / 66 / 72 / 73 / 74 | 各 80 | 各 80（全部） | `_execv` / `_spawnv` 那一支 |

缺口总数 2736，其中 1932 条落在 `w32` 名的文件上（Cwe78 那 1090 条全部在这一类）。
⇒ **不落在 `w32` 名上的缺口是 804 条**：Cwe134 204、Cwe36 300、Cwe23 300。

下一轮的目标：**Cwe134 的 83 / 84**（C++ 类构造/析构）—— 非 `w32` 缺口里最大的一块，
60 + 60 = 120 条。
