# R300：被调方把形参塞进本地数组，sink 读到的是数组元素（CWE-78 的 63/64/66/72/73/74）

## 1. 这一轮要做什么

用户的指示：重点是**缓冲区溢出、整数回绕、数组下标越界、污点分析**，并且要落在
**跨 TU、跨过程、域敏感、流敏感、指向分析**的组合场景上；测量的形状是「用独立写的
用例体现这些能力」，语料只跑原理上会动的家族。

按这条指示先做缺口定位。R294 期的语料缺口表里，CWE-78 剩 820 条漏报，其中
**480 条（59%）集中在 6 个 flow × 80 个文件**：`63` / `64` / `66` / `72` / `73` /
`74`。这 6 个 flow 恰好是「**脏值最后待在数组元素里，而 sink 的实参是那个数组**」
的一组形状，也就是上面那条指示里点名的「数组下标越界 + 污点 + 跨 TU + 跨过程 +
指向分析」的交叉点。

⇒ 这一轮修那 480 条。

CWE-121 / CWE-122（缓冲区溢出，10974 条漏报）是用户指示里的第一项，但缺口表的
分布显示它**不是单一形状**：几乎每个 shape 各 70 条全漏，探针确认
`OutOfBoundsChecker` 在这些文件上 0 发现——它要的是「分配大小 + 数组长度 +
`strlen` + `memcpy` 长度」的比较，是另一件量级更大的工程。这一轮不做它，
留作后续（见 §8）。

## 2. 缺口定位：先量出来，再改

### 2.1 先看语料本身

目标文件的 TAC（`CWE78_..._w32_execv_63b.c`）：

```
--- function ..._63b_badSink params=[dataPtr_0] paramTypes=[char**]
  deref_0 = *(dataPtr_0)
  data_0 = deref_0
  args_0 = alloca char*[0], args
  args_0[0] = "/bin/sh"
  args_0[1] = "-c"
  args_0[2] = data_0
  cast_0 = (int*) 0
  args_0[3] = cast_0
  call_0 = _execv_0("/bin/sh", args_0)
```

调用方（`..._63a.c`）：

```
  binop_2 = data_1 + dataLen_0
  cast_1 = (char*) binop_2
  call_6 = recv_0(connectSocket_1, cast_1, binop_5, 0)     /* 源 */
  ...
  call_12 = ..._63b_badSink_0(&data)                        /* 跨 TU 交出指针的地址 */
```

⇒ 断链的形状是三段：**源把 `data` 弄脏 → 调用方交出 `&data` → 被调方解引用形参、
把结果放进 argv 数组 → sink 收到数组**。

### 2.2 用自写用例把断点钉到一处

手写了 16 个形状（`tmp/r300/ProbeR300Shapes.java`）过 taint 检查器，逐个变一个
变量，结果把断点钉死了：

| 形状 | 结果 |
|---|---|
| 源 → argv → sink（同一单元） | 1 |
| 源 → `&data` → 另一单元的 helper → argv → sink，**argv 用初始化列表** | **0** |
| 同上，但 argv 用**逐条赋值** | 1 |
| 同上，但源写进 `data` 而不是 `data + len` | **0** |

⇒ 断点既不在「跨 TU」，也不在「指针到指针形参」，而在 **argv 数组的写法**。

把两种写法的 TAC 摆在一起，断点就出来了：

```
/* 初始化列表 */                        /* 逐条赋值 */
args_0[2] = data_0                      gep_2 = gep args_0, 2
                                       *(gep_2) = data_0
```

**初始化列表**降成 `TacInstruction.ArrayStore`，**逐条赋值**降成
`GetElementPtr` + `Store`。而 Juliet 的这 6 个 flow 全用初始化列表。

⇒ 断点：**`ArrayStore` 形态的元素写，在「元素污点表」这条路上被 R290 的
`fromParameter` 挡住（这是对的，见 §4），但在「exposure 摘要」这条路上根本没有
分支。**

### 2.3 exposure 摘要为什么是断点

R280 给跨函数链加的那条注释写着「for the Juliet "63" / "64" / "66" flow
variants」，但实现只认**sink 实参本身**源自形参的形状：

```java
ParamOrigin origin = traceSinkArgToParam(sc.arguments().get(i), params, fn, elementProducerByName, 0);
```

被调方的 sink 实参是**它自己新建的 argv 数组**（`args_0` 由 `Alloca` 产生），
不是形参 ⇒ `traceSinkArgToParam` 走不到形参 ⇒ 没有带路径的 exposure ⇒ 只剩
R151 的兜底（全参数各记一条 `whole`）。

于是两侧对不上：

| | 调用方知道的污点位置 | 被调方 exposure 说的位置 |
|---|---|---|
| flow 63 | `*param`（交出的是**地址**） | `param`（整个形参） |
| flow 66 / 72 / 73 / 74 | `param` 的**第 2 个元素** | `param`（整个形参） |

`ParamPath.reaches` 判 `deref` 不到 `whole`、判 `i:2` 也到不了 `whole` ⇒
**跨函数链在调用点断掉**。

## 3. 修法

`TaintChecker` 新增 `traceElementStoresToParam`：对 sink 实参命名的那个对象，
把写进它的每一次元素写拿出来，追**被写进去的那个值**来自哪个形参、在形参的哪个
位置。

```java
// TaintChecker.traceElementStoresToParam
if (ins instanceof TacInstruction.ArrayStore as) {      // 初始化列表形态
    value = as.value();  storeRoot = objectRoot(as.base(), producers);
} else if (ins instanceof TacInstruction.Store st) {     // 逐条赋值形态
    value = st.value();  storeRoot = elementPathOf(st.address(), producers).root();
}
...
ParamOrigin origin = traceSinkArgToParam(value, params, fn, producers, 0);
```

接线在 `TaintChecker.initFunction` 的 exposure 汇总处：sink 实参追不到形参时，
再问一次「这个对象里有没有元素装着来自形参的值」，有就记一条**带路径**的
exposure。

得到的路径（实测）：

| flow | 被调方形状 | exposure 路径 |
|---|---|---|
| 63 | `char *data = *dataPtr;` | `deref` |
| 64 | `char **dataPtr = (char**)dataVoidPtr; char *data = *dataPtr;` | `deref` |
| 66 | `char *data = dataArray[2];` | `i:2` |
| 72 / 73 / 74 | `dataVector[2]` / `dataList.back()` / `dataMap[2]` | `i:2` |

⇒ 与调用方那一侧**同名同位**：63/64 是 `deref`，66/72/73/74 是 `i:2`。
`ParamPath.reaches` 判相等即真 ⇒ 跨函数链接上。

这一轮**不改 IR**（没有动 `fathom-tac`）、**不升 `TacProgram.IR_VERSION`**、
**不动 runner** ⇒ 只是一个分析侧的改动。

## 4. 为什么不是别的做法

### 4.1 为什么不去掉 R290 的 `fromParameter` 闸门

R290 给元素污点表加的那道闸门是**对的**：元素里装的值来自形参，就不是这个函数
自己建立的污点——形参是被 R91 一律自动染脏的「调用方可能递了脏东西」，而 Juliet
的 `goodG2BSink` 与 `badSink` **函数体一模一样**，只差调用方递了什么。把这类值
记进元素污点表，函数内扫描就会把两个变体一起报出来（R290 第一次语料跑就是 900 条
误报对 570 条真报）。

去掉这道闸门 ⇒ 好侧变体也报。**实测**：去掉闸门后 `goodG2BSink` 与 `badSink`
在函数内扫描里同时命中，函数级闸门（`functionHasReachableSinkSource`）也会因为
「有元素路径」而放行 ⇒ 误报回来。

⇒ **本轮不去碰元素污点表**。要的信息是「**这个值坐在哪里**」，不是「这个值脏不
脏」——脏不脏由**调用方**回答，调用方才知道自己递的是脏指针还是干净指针。

### 4.2 为什么不去放宽函数级闸门

函数级闸门（`functionHasReachableSinkSource`）判的是「源能不能到达这个 sink 的
实参」。放宽它就是 R290 已经踩过的坑：闸门一放行，函数内扫描就会把过近似报出来。
本轮不动闸门。

### 4.3 为什么不动 `ParamPath.reaches`

两侧对不上的是**位置**，不是规则。`deref` 到不了 `whole` 是有意的（「脏的指针带着
它指向的缓冲区的污点」，方向只有一个）。把规则放宽成「互相都算到达」会让
flow 63 的好侧也报。⇒ 改的是**摘要里写的位置**，不是**匹配规则**。

## 5. 测量

### 5.1 自写用例（主证据）

新增 `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R300ArgvElementExposureCases.java`，
7 条，已在 `MiniCases` 注册：

| 用例 | 形状 | 期望 |
|---|---|---|
| `c78-r300-argv-element-address-xtu-report` | 跨 TU + 跨过程 + 指向分析：交出**指针的地址**，被调方解引用后塞进 argv | 1 |
| `c78-r300-argv-element-address-xtu-quiet` | 同上，调用方**没有源** | 0 |
| `c78-r300-argv-element-array-xtu-report` | 跨 TU：调用方填**数组的一个元素**，被调方读那个元素 | 1 |
| `c78-r300-argv-element-other-index-quiet` | 调用方填的是**别的**元素（3），被调方读 2 | 0 |
| `c78-r300-argv-element-literal-quiet` | 被调方 argv 里放的是**字面量** | 0 |
| `c78-r300-argv-element-two-callers-report` | **域敏感**：同一 helper 的两个调用方，一脏一净 | 1 |
| `c78-r300-argv-element-same-unit-report` | 跨过程但**同单元** | 1 |

**旧侧对照**（旧侧 = HEAD 的 `TaintChecker` 编进新侧的副本，其余类完全相同）：

| 侧 | 结果 |
|---|---|
| 新侧 | 521 tests / **0 failures**；519 例（474 as-expected / 32 known-gaps / 7 known-false-positives） |
| 旧侧 | **恰好 4 条红**：`address-xtu-report` / `array-xtu-report` / `two-callers-report` / `same-unit-report`（期望 1、得到 0） |

3 条「安静」用例在**两侧都绿** ⇒ 新能力没有把好侧一起带出来。

mini-case 基线 `fathom-dfa/scripts/r270_mini_case_baseline.txt`：512 → **519** 例，
467 → **474** as-expected。

### 5.2 语料 A/B（只跑原理上会动的家族）

本轮只动 `TaintChecker`，所以**只有挂了污点检查器的家族会动**：
`CWE-78` / `CWE-134` / `CWE-23` / `CWE-36` / `CWE-114` / `CWE-90`。
其余家族（`CWE-121` / `122` / `126` / `127` / `190` / `191` / `401` / `404` /
`416` / `457` / `590` / `761` / `762` / `773` …）挂的是别的检查器，**有意不跑**。

<!-- MEASUREMENT -->

两侧的类树来自**同一份快照**，只有被测的那个类不同（`cp_new` = 工作树，
`cp_old` = 同一棵树的副本 + HEAD 的 `TaintChecker` 编进去）。
旧侧在 CWE-78 上**逐位复现 R294 的读数**（TP 6980 / FP 0 / FN 820 / TN 7800）⇒
量具口径与前几轮相同。

| 家族（driver） | 文件 | TP 旧 → 新 | FP 旧 → 新 | FN 旧 → 新 | TN 旧 → 新 |
|---|---|---|---|---|---|
| CWE78_OS_Command_Injection | 7800 | 6980 → **7460 (+480)** | 0 → 0 | 820 → **340 (−480)** | 7800 → 7800 |
| CWE134_Uncontrolled_Format_String | 4920 | 4794 → 4794 | 0 → 0 | 126 → 126 | 4920 → 4920 |
| CWE23_Relative_Path_Traversal | 3900 | 3680 → 3680 | 0 → 0 | 220 → 220 | 3900 → 3900 |
| CWE36_Absolute_Path_Traversal | 3900 | 3680 → 3680 | 0 → 0 | 220 → 220 | 3900 → 3900 |
| CWE114_Process_Control | 936 | 780 → 780 | 0 → 0 | 156 → 156 | 936 → 936 |
| CWE90_LDAP_Injection | 780 | 615 → 615 | 0 → 0 | 165 → 165 | 780 → 780 |
| **合计（同一家族集合）** | **22236** | 20529 → **21009 (+480)** | 0 → 0 (+0) | 1707 → **1227 (−480)** | 22236 → 22236 (+0) |

**只有 CWE-78 动，其余 5 个家族逐位相同。**

**漏报清单逐条对拍**（旧 820 条 → 新 340 条）：

- 修好的 480 条：**flow 63 / 64 / 66 / 72 / 73 / 74 各 80 条**（窄字符与宽字符两种
  拼法都算在内）；
- 剩下的 340 条：**`wchar_t_` 拼法的其余 flow**（01–68，每个分类 68 条），与本轮
  无关。

### 5.3 引擎层的读数（桶级归属）

`JulietBucketVerdictProbe`（`taintOnly()` 注册表）在这 6 个 flow 上重放 runner 的
归属：

| 侧 | 桶数 | 判定 |
|---|---|---|
| 旧侧 | 600 | BAD_ONLY **360**、**SILENT 240**、异常 0 |
| 新侧 | 600 | BAD_ONLY **600**、SILENT **0**、异常 0 |

⇒ **240 个原本静默的桶现在都报了，且每一条都落在坏侧名字上**（没有 GOOD、没有
OTHER ⇒ **没有新的误报**）。runner 层每个桶 2 个文件 ⇒ 240 × 2 = **480**，与上面
的逐位对拍吻合。

### 5.4 模块测试

`fathom-dfa` 的测试类清单（274 个类，surefire 的默认包含规则，剔除语料 driver）：

```
tests=1929 failures=0 errors=0 skipped=3
```

（R299 是 1922 ⇒ +7 就是本轮新增的 7 条自写用例。）

### 5.5 性能

交替计时（`tmp/r300/time_driver.py`），driver = `JulietTestRunnerCwe90`（780 文件，
约 0.8–1.1 分钟），每个顺序各跑 2 轮（第 1 轮预热 JIT，第 2 轮是读数）：

| 顺序 | 旧侧两轮 | 新侧两轮 |
|---|---|---|
| 旧→新 | 0.81 / **1.04** min | 1.13 / **0.91** min |
| 新→旧 | 0.78 / **0.81** min | 0.83 / **0.77** min |

- 旧侧读数：1.04（旧→新）与 0.81（新→旧）⇒ 同一侧内部散布 **0.23 min（28%）**；
- 新侧读数：0.91（旧→新）与 0.77（新→旧）⇒ 散布 **0.14 min（18%）**；
- 两侧读数区间**互相重叠**（旧 0.81–1.04，新 0.77–0.91）。

⇒ **测不出差别**：同一侧内部的散布比两侧之间的差别还大，而且两个顺序给出的差值
符号相反（−12.5% 与 −4.9%）。按纪律写成「**测不出差别**」，不写成数字。

代价的形状是可界说的：新逻辑在 `initFunction` 的 exposure 汇总处，**每个 sink
实参多扫一遍函数指令**；同一处原本就已经扫两遍（`tracesToParam` 与
`traceSinkArgToParam`），而且只在「有形参且有 sink 调用」的函数上跑 ⇒ 新增的工作
与既有工作同一个量级，不是新的阶。


## 6. 引擎层与 runner 层的口径

- **桶级归属**：runner 的归属是**桶级**的，一个家族桶共用一个 `FindingReporter`，
  一条落在坏侧名字上的发现 ⇒ 整个桶算真报。本轮 CWE-78 命中的桶各有 **2 个文件**
  （`a` / `b` 两种拼法），所以**一条引擎级检测 = 2 个文件的真报行**：240 个桶 × 2 =
  480，与 §5.2 的逐位对拍吻合。（Juliet 的 **C++ 类**桶才有四种拼法、才是 4 倍；
  本轮命中的是 C 家族，不是类家族。）
- 本轮**没有动 runner**，所以归属口径与上一轮逐位相同。

## 7. 边界：这一轮没有覆盖什么

- **同一个 TU 里两个同名方法仍是一个函数**（IR 按叶名建键）——自写用例必须遵守。
- **只覆盖「元素里的值来自形参」这一种来源**。元素里的值来自**全局变量**、来自
  **另一个数组**、来自**返回值**时，exposure 摘要仍然只给 `whole` ⇒ 跨函数链照样
  断。
- **调用方一侧的元素路径仍然靠元素污点表**。调用方若是用 `ArrayStore` 形态写
  元素（初始化列表），且写进去的值来自**形参**，那一条同样被 R290 的闸门挡住 ⇒
  调用方那侧没有元素路径 ⇒ 链还是断。本轮修的是**被调方**那一侧。
- **CWE-78 还剩 340 条漏报**，是 `wchar_t_` 拼法的其余 flow（01–68，每个分类
  68 条），与本轮的 6 个 flow 无关。
- **CWE-121 / CWE-122 的缓冲区溢出**（10974 条）没动，见 §1 与 §8。

## 8. 下一轮

按用户指示的第一项（缓冲区溢出）推进：CWE-121 / CWE-122 的缺口不是单一形状，
需要「分配大小 + 数组长度 + 拷贝长度」的比较。开工前先做两件事：

1. 用自写用例把「分配大小已知、写入长度已知」这个**最简单**的形状钉出来，确认
   `OutOfBoundsChecker` 在**同一单元**上能不能报——探针说不能，所以第一件事是
   定位断点；
2. 参考 Plumb 的 `org.plumb.dfa.checkers.boundary.OverflowConstraintChecker` /
   `ArrayBoundsConstraintChecker`，看它的约束是怎么建的。

## 9. 复现

```powershell
# 编译
mvn -o -pl fathom-dfa -am -DskipTests test-compile

# 快照 + 旧侧（HEAD 的引擎编进新侧的副本）
python tmp/r295/snapshot.py tmp/r300/cp_new
python tmp/r300/build_old_side.py

# 自写用例套件（两侧）
python tmp/r300/run_mini.py tmp/r300/cp_new
python tmp/r300/run_mini.py tmp/r300/cp_old

# 定向语料 A/B（只跑挂了污点检查器的 6 个家族）
python tmp/r300/corpus_ab.py r300 tmp/r300/cp_old tmp/r300/cp_new
```
