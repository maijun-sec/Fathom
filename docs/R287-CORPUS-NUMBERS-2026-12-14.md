# R287：把 R286 的净收益量出来，并把「头文件可见」这条路评完

## 1. 这一轮要做什么

R286 修了两层（前端的最 vexing parse + 分析层的 R450 调用点旁路），**但没有数字**：
那一轮按用户的要求只做了 flow-83 这一格的定向测量，整批语料的 TP/FP/FN 变化是空的。

这一轮是**测量轮**，不是引擎轮：

1. 跑完两侧的整批语料，给出 R286 的净收益；
2. 把「让 runner 读 Juliet 的 `..._83.h`」这条路**评完** —— R286 收尾时把它列为
   「比逐个形状打补丁更根本的一条路」，这一轮要给出结论，而不是继续猜。

引擎代码这一轮**不动**。

## 2. 整批语料 A/B

### 2.1 两侧的构成

- **旧侧** = `f94f3b6`（R285 那一轮的提交）版本的四个文件：
  - `fathom-tac/.../DeclarationTranslator.java`
  - `fathom-dfa/.../TaintChecker.java`
  - `fathom-dfa/.../MiniCases.java`
  - `fathom-dfa/scripts/r270_mini_case_baseline.txt`
  两个 R286 新增的测试文件在旧侧**不存在**。
- **新侧** = 工作树（= `f3c93c7`，R286）。
- 两侧**同一个** runner 类、**同一条**命令行、**同一批**非引擎类，只有被测的引擎不同。
- 跑批用 `mvn -o -pl fathom-dfa -am clean test -Pjuliet -Dtest=<18 个家族>` ——
  `clean` 保证没有过期 class；`-am` 保证 `fathom-tac` 取的是工作树而不是本地仓库
  里的旧 jar（少了 `-am` 会出现一堆「构造器不匹配」的假编译错误）。
- 跑批前**清空** surefire 报告目录 ⇒ 两侧的家族集合就是实际跑出来的集合，
  两边集合不同就拒绝合并。

### 2.2 数字

| | 旧侧 `f94f3b6` | 新侧 `f3c93c7` | Δ |
|---|---|---|---|
| TP（报出） | 33953 | **34273** | **+320** |
| FP（误报） | 7021 | **7021** | **+0** |
| FN（漏报） | 18651 | **18331** | **−320** |
| TN（沉默正确） | 45583 | **45583** | **+0** |
| 家族数 | 15 | 15 | — |
| 语料文件数 | 52604 | 52604 | — |
| parse fail | 0 | 0 | — |
| 耗时 | 45.7 min | 28.8 min | — |

两侧**家族集合完全相同**，逐个家族比对后**只有 CWE-134 变了**，
其余 14 个家族的数字**逐位相同**。

详细的逐家族 / 逐 flow 分解见 §6。

## 3. 「让 runner 读 `..._83.h`」这条路

### 3.1 为什么它是更根本的一条路

R286 的前端恢复是**事后补救**：C++ 的语法把 `printf(data);` 读成了声明，
恢复逻辑再把这条调用猜回来。猜回来的代价是

- 实参只能是**裸标识符**（`printf(a + b);` 恢复不了）；
- 实参的**类型是猜的**；
- 「这条语句本来是不是调用」这件事，判据是「名字在类型位置上解析不出来」——
  一个**间接**的证据。

而「头文件可见」是**让解析器看到真相**：类声明在头文件里，解析器看得见类，
`printf(data);` 本来就是调用，字段本来就有类型。

### 3.2 机制：`savedFilesProvider` 在独立 JVM 里用不了

`MacroAugmentedParser` 里，带 include path 时会切到 CDT 的
`IncludeFileContentProvider.getSavedFilesProvider()`：

```java
        String[] paths = (includePaths == null || includePaths.isEmpty())
                ? new String[0]
                : includePaths.toArray(new String[0]);
        IScannerInfo scannerInfo = new ScannerInfo(macros, paths);
        IncludeFileContentProvider includeProvider = paths.length == 0
                ? IncludeFileContentProvider.getEmptyFilesProvider()
                : IncludeFileContentProvider.getSavedFilesProvider();
```

实测（真实语料文件 + 它自己所在目录作 include path）：

```
---- with the include path: IllegalStateException : Workspace is already closed or not ready yet.
```

`savedFilesProvider` 要 `ResourcesPlugin.getWorkspace()`，独立 JVM 里没有
Eclipse workspace ⇒ **这条路在当前 runner 的运行方式下走不通**。

⇒ 可行的机制是**把同目录的引号 include 内联进源码** —— runner 对
`std_testcase.h` 本来就是这么干的（`JulietSupport.withHeader` 把桩头拼在源码
前面）。Juliet 的每个测试用例的头文件就在它自己的 `.cpp` 旁边，内联即可。

而且 runner 的注释里**已经写着这件事**：

```java
        // Prepend the Juliet header stub. CDT runs outside the
        // OSGi workspace so getSavedFilesProvider() is not
        // available; injecting the header text directly into
        // the source string is the only portable way to give
        // the parser a coherent view of `twoIntsStruct`,
        // `printLine`, `globalFive`, etc. without bringing
        // the full 25 MB main.cpp into the parse.
```

⇒ 「把头文件的内容变成源码的一部分」这条路在这个仓里**已经是既定做法**，
R288 只是把它从「桩头」扩到「用例自己的头文件」。

### 3.3 实测：内联同目录头文件，同时修好三件事

在**真实语料文件**
（`CWE134_Uncontrolled_Format_String__char_connect_socket_printf_83_bad.cpp`）
上，把同目录的 `CWE134_..._83.h` 内联进源码，再解析：

| | 无 include path（runner 现在这样） | 同目录头文件内联 |
|---|---|---|
| 构造函数字段的类型 | `int`（猜的）✘ | **`char*`** ✔ |
| 构造函数字段的类字段键 | 有 ✔ | 有 ✔ |
| 析构函数的类字段键 | **无** ✘ | **有** ✔ |
| 析构函数的 sink 调用 | **无**（被读成声明）✘ | **`call_0 = printf_0(data_0)`** ✔ |

⇒ 一件事做了，三处受益：

1. **字段有了真实类型** —— `char*` 而不是猜的 `int`；
2. **析构函数侧也有了类字段键** —— R450 的 ctor→dtor 链接两头都齐了；
3. **sink 调用是原生的** —— 不需要 R286 的恢复去猜。

### 3.4 一个必须先排除的风险：R450 的构造侧启发式会不会失效

R450 的类字段链接建立在一条**结构启发式**上：构造函数的**第一条纯 Assign**，
其源是第一个形参。如果类可见时构造函数的 `data = dataCopy;` 被降成
「`this` 上的 insertvalue」，这条启发式就断了，整个 flow-83 家族会**倒退**。

实测（`ns_outline_printf.cpp`，同一个形状，类可见 vs 类不可见）：

```
---- class VISIBLE
  FN C  class=C keys={data_0=C.data}
      data_0 = d_0
          target=data_0  type=char*  source=d_0
  FN ~C class=C keys={data_0=C.data}
      call_0 = printf_0(data_0)

---- class HIDDEN
  FN C  class=C keys={data_0=C.data}
      data_0 = d_0
          target=data_0  type=int  source=d_0
  FN ~C class=C keys={}
      // anonymous declarator: (data)
```

⇒ **类可见时构造函数的 TAC 仍是纯 Assign**（`data_0 = d_0`，类型 `char*`），
不是 `this` 上的 insertvalue ⇒ **R450 的构造侧启发式不受影响**。

而且 R450 的析构侧本来就写着要同时接受两种形态（源码里的注释逐字说明了
「头文件没加载 ⇒ 裸 `data_0`；头文件加载了 ⇒ 合成 `field_data_0`」）——
**这条路的另一半，R450 早就写好了**，只是没人把头文件喂进去。

### 3.5 结论

**这条路可行，而且比 R286 的前端恢复更根本。** 代价与风险：

- 改动点在 **runner**（测试侧），不是引擎 ⇒ 它改的是「引擎看到什么」，
  整批语料的读数会整体挪动，**两侧必须共用同一个新 runner**，
  测的才是引擎而不是 runner；
- 引擎侧**一行都不用改**；
- R286 的前端恢复**仍然要留着** —— 类声明不在同目录（读不到）的那些形状，
  恢复逻辑仍然是唯一的补救；
- 内联要小心**递归 include**（头文件自己 include 别的头文件）与
  **同名字段的多类**（R450 的 ctor-first-assign 是按类名建键的，不冲突）。

⇒ 下一轮（R288）做它：runner 里内联同目录的引号 include，
然后跑一次整批语料 A/B，看它把多少格子清掉、有没有带来误报。

## 4. 这一轮动了什么

- **引擎代码没动。**
- 新增的产物：

| 产物 | 位置 | 入库 |
|---|---|---|
| bucket 归属探针 | `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/JulietBucketVerdictProbe.java` | **是** |
| 本文件 | `docs/R287-CORPUS-NUMBERS-2026-12-14.md` | **是** |
| 语料 A/B 驱动 | `tmp/r287_corpus_ab.py` | 否（`tmp/` 被 `.gitignore` 忽略） |
| 单桶探针 | `tmp/r287/ProbeR287Bucket.java` | 否（同上） |
| 头文件形状探针 | `tmp/r287/ProbeR287HeaderShape.java`、`tmp/r287/ProbeR287Header.java` | 否（同上） |

探针入的是 `JulietBucketVerdictProbe`，因为「引擎在这个 bucket 里到底报在哪个函数上」
是**每一轮都会再问**的问题，而 A/B 驱动每轮的基线提交不同、只值当轮的脚手架。

## 5. 边界与诚实说明

- **这一轮的主体是测量**，引擎的净收益数字来自 R286 的改动，
  这一轮只是把它量出来。
- 「头文件可见」那条路**这一轮只评了机制与形状**，**没有实现、没有跑语料**；
  它的收益与误报都还是未知的数字。
- **+320 这个数是 runner 层的数**，引擎层是 **80 个 bucket 各 1 条 finding**
  （§6.4）。两者差 4 倍，因为 runner 的归属是按 bucket 的、
  一个 bucket 的 4 个文件拼法（`83a` / `83_bad` / `83_goodB2G` / `83_goodG2B`）
  共用一个 reporter。写「修好了 320 个用例」会夸大引擎的能力。
- 引擎层面**没有新增误报**：120 个 flow-83/84 bucket 里，
  good 命名函数上的 finding **0 条**，FP 名单零变化。
- **R286 的两侧模块逐类 A/B 仍然欠着**（用户要求暂不跑大批量），
  本轮只有整批语料这一层的 A/B。
- 整批语料跑批覆盖 **15 个家族**（18 个驱动类互相覆盖），
  CWE-134 之外还有家族没在这批里跑 —— 它们的数字来自更早的轮次。

## 6. 数字

### 6.1 逐家族

两侧家族集合相同（15 个），只有 CWE-134 的数字动了：

| 家族 | 文件 | 旧 TP | 新 TP | ΔTP | 旧 FP | 新 FP | 旧 FN | 新 FN | ΔFN |
|---|---|---|---|---|---|---|---|---|---|
| CWE121_Stack_Based_Buffer_Overflow | 7871 | 2670 | 2670 | 0 | 1305 | 1305 | 5201 | 5201 | 0 |
| CWE122_Heap_Based_Buffer_Overflow | 936 | 381 | 381 | 0 | 152 | 152 | 555 | 555 | 0 |
| CWE126_Buffer_Overread | 2292 | 577 | 577 | 0 | 395 | 395 | 1715 | 1715 | 0 |
| CWE127_Buffer_Underread | 958 | 129 | 129 | 0 | 335 | 335 | 829 | 829 | 0 |
| **CWE134_Uncontrolled_Format_String** | **4920** | **4474** | **4794** | **+320** | **0** | **0** | **446** | **126** | **−320** |
| CWE190_Integer_Overflow | 6444 | 5814 | 5814 | 0 | 2934 | 2934 | 630 | 630 | 0 |
| CWE191_Integer_Underflow | 4722 | 4368 | 4368 | 0 | 1464 | 1464 | 354 | 354 | 0 |
| CWE23_Relative_Path_Traversal | 3900 | 3160 | 3160 | 0 | 0 | 0 | 740 | 740 | 0 |
| CWE36_Absolute_Path_Traversal | 3900 | 3160 | 3160 | 0 | 0 | 0 | 740 | 740 | 0 |
| CWE416_Use_After_Free | 520 | 126 | 126 | 0 | 0 | 0 | 394 | 394 | 0 |
| CWE457_Use_of_Uninitialized_Variable | 1079 | 540 | 540 | 0 | 251 | 251 | 539 | 539 | 0 |
| CWE761_Free_Pointer_Not_at_Start_of_Buffer | 936 | 312 | 312 | 0 | 0 | 0 | 624 | 624 | 0 |
| CWE762_Mismatched_Memory_Management_Routines | 6092 | 1320 | 1320 | 0 | 0 | 0 | 4772 | 4772 | 0 |
| CWE773_Missing_Reference_to_Active_File_Descriptor_or_Handle | 234 | 212 | 212 | 0 | 185 | 185 | 22 | 22 | 0 |
| CWE78_OS_Command_Injection | 7800 | 6710 | 6710 | 0 | 0 | 0 | 1090 | 1090 | 0 |

### 6.2 增量落在哪两格

用仓库里的 `fathom-dfa/scripts/juliet_flow_gaps.py` 对两份日志做 flow 级对比
（按 **flow 号**分组，不按文件名后缀）：

```
driver  flow  files   old miss new miss   w32
                                                  fixed
Cwe134  83    240     80        0         20      80
Cwe134  84    240     80        0         20      80

gap: old 2736 -> new 2576 (-160)
good-only artefacts: old 280 -> new 120
flows with a gap: old 110 -> new 108
```

⇒ **CWE-134 的 flow 83 与 flow 84 两格清零**，其余 flow 一格没动。
（`gap` / `good-only` 三个汇总是四个污点家族
Cwe78 / Cwe134 / Cwe36 / Cwe23 的合计。）

### 6.3 名单级差异

把两份日志的「False negatives (bad missed)」名单按文件逐条对比：

```
CWE134 FN 旧 446 → 新 126
消失 320 条，新增 0 条
消失的 320 条按 flow / 拼法分布：
  ('83','_bad')      40    ('83','_goodB2G')  40
  ('83','_goodG2B')  40    ('83','a')        40
  ('84','_bad')      40    ('84','_goodB2G')  40
  ('84','_goodG2B')  40    ('84','a')        40
FP 名单：消失 0 条，新增 0 条
```

⇒ **新增漏报 0 条，新增误报 0 条**，这是一次干净的召回提升。

### 6.4 这 320 条在引擎层面是什么

runner 的归属是**按 bucket 做的**，不是按文件做的：
一个 family bucket 里所有文件共用一个 `FindingReporter`，
`countFile` 只用「finding 的函数名」去撞 bucket 的 bad / good 名集合。
所以**一个 bucket 里有任何一条落在 bad 命名函数上的 finding，
这个 bucket 的每个文件都算 TP**。

于是：

| 层面 | 数量 | 含义 |
|---|---|---|
| **引擎层** | **80 个 bucket 新报出** | 每个 bucket 恰好 1 条 finding |
| **runner 层** | **+320 个文件计 TP** | 80 个 bucket × 每个 4 个文件拼法 |

用探针把 CWE-134 的 **120 个 flow-83/84 bucket** 全跑了一遍，
按 finding 的函数名分类：

```
buckets: 120
verdicts: {BAD_ONLY=120}
buckets with a bad finding   : 120
buckets with a good finding  : 0
buckets with other findings  : 0
silent buckets               : 0
anomalies: 0
```

单桶的 finding 长这样（`printf` 变体，flow 83）：

```
FIND '~ CWE134_Uncontrolled_Format_String__char_connect_socket_printf_83_bad'
     | Tainted format string flows into printf
```

⇒ 引擎报在 **bad 类的析构函数**上；
两个固定变体（`goodB2G` = 换了安全 sink，`goodG2B` = 换了安全源）**全程沉默**，
所以 **good 命名函数上的 finding 是 0 条** —— 这也是 FP 名单零变化的原因。

### 6.5 为什么是 80 个 bucket 而不是 120 个

flow 83/84 一共 120 个 bucket，其中 **40 个旧侧就已经报出了**：
它们的 bad sink 是**多参数**形式（`fprintf(stream, data)`、`snprintf(...)`），
**本来就不会被「最 vexing parse」吃掉**，所以从来没进过缺口。

修好的 80 个 bucket 按 sink 分解：

| sink | flow 83 | flow 84 |
|---|---|---|
| `printf` | 10 | 10 |
| `vfprintf` | 10 | 10 |
| `vprintf` | 10 | 10 |
| `w32_vsnprintf` | 10 | 10 |
| `fprintf` | 0（旧侧已报） | 0（旧侧已报） |
| `snprintf` | 0（旧侧已报） | 0（旧侧已报） |

⇒ **被吃掉的正是「单参数 bad sink」** —— 与 R286 的根因（`printf(data);`
这种单实参调用被读成声明）完全对上。

### 6.6 基线锚点的可靠性

旧侧的读数与 R285 当时的「新侧」逐位相同：

```
files 52604 / parse_fail 0 / parsed 52604 / unscored 0
TP 33953 / FP 7021 / FN 18651 / TN 45583
家族集合相同
```

⇒ 旧侧不是「重新测一遍」，而是**复现了 R285 已经量过的那个点**，
基线锚点可靠，两侧可比。

## 7. 下一轮

- **R288：实现「同目录引号 include 内联」**，跑整批语料 A/B。
  - 落点在 **runner（测试侧）**：给 `JulietSupport` 加一个方法，
    把测试用例**同目录**的引号 include 内容内联进源码；
    调用点是 `AbstractJulietTestRunner` 的两处
    （`runOne` 里的 `file`，family-bucket 路径里的 `bucketFiles.get(srcIdx)`）。
  - **不要改 `withHeader` 的语义** —— 它在约 100 处被引用，
    要新增独立方法。
  - **要打的靶子（新侧实测的剩余缺口）**：

    | 家族 | flow | 漏报 | good-only |
    |---|---|---|---|
    | CWE-36 | 83 | 60 | 30 |
    | CWE-36 | 84 | 60 | 30 |
    | CWE-23 | 83 | 60 | 30 |
    | CWE-23 | 84 | 60 | 30 |

    这四格是 **CWE-134 的 flow 83/84 的同一种形状**（类构造/析构里过 taint），
    在 R286 里是靠「事后恢复被读成声明的调用」修好的。
    「头文件可见」是同一条路的更根本版本 ⇒ 这四格是它的验收靶子。
  - 验收判据（**先写下来，跑完再对**）：
    1. **新增漏报 = 0**；
    2. **good 命名函数上的 finding = 0** —— 用本轮的
       `JulietBucketVerdictProbe` 逐 bucket 验；
    3. CWE-134 的 flow 83/84 **不能倒退**（现在是 0 漏报）；
    4. 递归 include（头文件自己 include 别的头文件）不炸、不重复展开。
- **CWE-78 还有 36 个 flow 有缺口（1010 条）**，是剩下最大的一块，
  但形状更杂（21/22/42/43/61–66/68/72–74 每格 40–80 条），
  下一轮先不碰，等头文件这条路验完再看。
- **R286 的两侧模块逐类 A/B** 仍然欠着（用户要求暂不跑大批量）。
