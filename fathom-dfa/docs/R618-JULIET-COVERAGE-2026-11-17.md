# R618 — Juliet 覆盖能力报告

> 生成于 2026-11-17。数据源：D:\work\tools\testcase\Juliet_Test_Suite_v1.3_for_C_Cpp-master\C\testcases
> 普查脚本：athom-dfa/docs/../ 侧的临时脚本（juliet_census.py），runner 侧取自
> athom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/。

## 1. 结论先说

| 项目 | 数量 |
|---|---:|
| Juliet CWE 目录 | **118** |
| 测试文件（.c / .cpp，已排除 harness 文件） | **100,883** |
| 有专用 runner 的 CWE 编号 | **41**（44 个 runner 类） |
| 有专用 runner 覆盖的文件 | **86,626**（占 85.9%） |
| **无 runner 的 CWE 编号** | **77**（14,257 个文件） |
| 其中**源文件已符合 Juliet 的 bad/good 入口约定**、只差一个 runner 类的 | **76**（14,099 个文件） |
| 唯一不符合该约定的 | 1（CWE-506，158 个文件） |

**核心判断：Juliet 的覆盖缺口几乎全部不是「语料不支持」，而是「还没有写对应的 runner 类」。**
76 / 77 个无 runner 的 CWE，其测试源码已经使用 Juliet 标准的
ad() / good()（或 <文件主名>_bad() / _good()）入口约定，
与现有 41 个 runner 所依赖的 AbstractJulietTestRunner 完全兼容；
补齐这 76 个 runner 类后，**被度量覆盖的文件比例从 85.9% 升到 99.8%**。

## 2. 口径说明（先看公式，再看数字）

AbstractJulietTestRunner 打印的指标口径是：

`
Precision = (TP + TN) / (TP + FP + FN + TN)      # 这是准确率，不是精确率
Recall    = TP / (TP + FN)
`

标准精确率是 TP / (TP + FP)，与 runner 打印的 Precision **不是同一个量**。
引用本报告或任何 runner 输出中的 Precision 时，必须写清口径；
否则同一组数字会得出相反的结论。

另注：Files total 统计的是**被 runner 走过的文件数**，
与 TP+FP+FN+TN 的分母不是同一个量（跨 TU 的 family bucket 会让一个文件
贡献多个判定）。

## 3. 已有 runner 的 41 个 CWE

下表的「runner」列是 athom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/
下的类名；JulietTestRunnerCweNNN 是一个 CWE 一个类，Cwe122S01 / Cwe127S01
等是同一 CWE 的第二个（按 flow variant 拆分）runner。


| CWE | Juliet directory | files | runner |
|---|---|---:|---|
| 122 | CWE122_Heap_Based_Buffer_Overflow | 9630 | JulietTestRunnerCwe122 |
| 121 | CWE121_Stack_Based_Buffer_Overflow | 7871 | JulietTestRunnerCwe121 |
| 78 | CWE78_OS_Command_Injection | 7800 | JulietTestRunnerCwe78 |
| 190 | CWE190_Integer_Overflow | 6444 | JulietTestRunnerCwe190 |
| 762 | CWE762_Mismatched_Memory_Management_Routines | 6092 | JulietTestRunnerCwe762 |
| 134 | CWE134_Uncontrolled_Format_String | 4920 | JulietTestRunnerCwe134 |
| 191 | CWE191_Integer_Underflow | 4722 | JulietTestRunnerCwe191 |
| 590 | CWE590_Free_Memory_Not_on_Heap | 4221 | JulietTestRunnerCwe590 |
| 23 | CWE23_Relative_Path_Traversal | 3900 | JulietTestRunnerCwe23 |
| 36 | CWE36_Absolute_Path_Traversal | 3900 | JulietTestRunnerCwe36 |
| 124 | CWE124_Buffer_Underwrite | 3312 | JulietTestRunnerCwe124 |
| 127 | CWE127_Buffer_Underread | 3312 | JulietTestRunnerCwe127 |
| 401 | CWE401_Memory_Leak | 2704 | JulietTestRunnerCwe401 |
| 126 | CWE126_Buffer_Overread | 2292 | JulietTestRunnerCwe126 |
| 415 | CWE415_Double_Free | 1644 | JulietTestRunnerCwe415 |
| 789 | CWE789_Uncontrolled_Mem_Alloc | 1640 | JulietTestRunnerCwe789 |
| 369 | CWE369_Divide_by_Zero | 1476 | JulietTestRunnerCwe369 |
| 400 | CWE400_Resource_Exhaustion | 1230 | JulietTestRunnerCwe400 |
| 457 | CWE457_Use_of_Uninitialized_Variable | 1079 | JulietTestRunnerCwe457 |
| 114 | CWE114_Process_Control | 936 | JulietTestRunnerCwe114 |
| 680 | CWE680_Integer_Overflow_to_Buffer_Overflow | 936 | JulietTestRunnerCwe680 |
| 761 | CWE761_Free_Pointer_Not_at_Start_of_Buffer | 936 | JulietTestRunnerCwe761 |
| 606 | CWE606_Unchecked_Loop_Condition | 820 | JulietTestRunnerCwe606 |
| 90 | CWE90_LDAP_Injection | 780 | JulietTestRunnerCwe90 |
| 563 | CWE563_Unused_Variable | 754 | JulietTestRunnerCwe563 |
| 253 | CWE253_Incorrect_Check_of_Function_Return_Value | 684 | JulietTestRunnerCwe253 |
| 252 | CWE252_Unchecked_Return_Value | 630 | JulietTestRunnerCwe252 |
| 404 | CWE404_Improper_Resource_Shutdown | 624 | JulietTestRunnerCwe404 |
| 416 | CWE416_Use_After_Free | 520 | JulietTestRunnerCwe416 |
| 665 | CWE665_Improper_Initialization | 314 | JulietTestRunnerCwe665 |
| 259 | CWE259_Hard_Coded_Password | 156 | JulietTestRunnerCwe259 |
| 321 | CWE321_Hard_Coded_Cryptographic_Key | 156 | JulietTestRunnerCwe321 |
| 327 | CWE327_Use_Broken_Crypto | 54 | JulietTestRunnerCwe327 |
| 328 | CWE328_Reversible_One_Way_Hash | 54 | JulietTestRunnerCwe328 |
| 242 | CWE242_Use_of_Inherently_Dangerous_Function | 18 | JulietTestRunnerCwe242 |
| 338 | CWE338_Weak_PRNG | 18 | JulietTestRunnerCwe338 |
| 667 | CWE667_Improper_Locking | 18 | JulietTestRunnerCwe667 |
| 676 | CWE676_Use_of_Potentially_Dangerous_Function | 18 | JulietTestRunnerCwe676 |
| 835 | CWE835_Infinite_Loop | 6 | JulietTestRunnerCwe835 |
| 562 | CWE562_Return_of_Stack_Variable_Address | 3 | JulietTestRunnerCwe562 |
| 561 | CWE561_Dead_Code | 2 | JulietTestRunnerCwe561 |
## 5. 已有度量（口径见第 2 节）

以下是历史轮次实测并可复核的三个 CWE（CDT 前端；Clang 前端的 Juliet 指标尚未单独跑过）：

| CWE | TP | FP | FN | TN | 标准精确率 TP/(TP+FP) | 召回率 TP/(TP+FN) | runner 打印的 "Precision"（准确率口径） |
|---|---:|---:|---:|---:|---:|---:|---:|
| CWE-121 | 2425 | 1040 | 4281 | 5666 | 70.0% | 36.2% | 60.3% |
| CWE-122 | 2419 | 950 | 4119 | 5588 | 71.8% | 37.0% | 61.2% |
| CWE-457 | 420 | 131 | 509 | 798 | 76.2% | 45.2% | 65.6% |

> CWE-121 / CWE-122 的数字来自 R617 的 PRE/POST 对照（`+40 TP / 0 FP / −40 FN`）。
> **不要**引用旧文档里的「回补 62 个 FN」——R617 已实测更正为 20 + 20。

## 6. 缺口的形状：不是「语料不支持」，而是「没写 runner」

`AbstractJulietTestRunner` 需要每个 CWE 提供四个 hook：

| hook | 作用 | 缺了会怎样 |
|---|---|---|
| `cweSlug()` | Juliet 目录名，如 `CWE476_NULL_Pointer_Dereference` | 目录找不到 → 整个测试被 `assumeTrue(false)` 跳过 |
| `funcNameRegex()` | 匹配该 CWE 的 bad/good 函数名 | 归属不上 → 全部记为 FN |
| `registry()` | 用哪个 checker registry | 用错 checker → 规则不触发 |
| `includePaths()`（可选） | 指向 `testcasesupport/` | 头文件解析不到 → 大量 parse fail |

也就是说，**补一个 runner 类 = 写一个几十行的子类**，不需要改引擎。

两个命名约定都被现有 runner 支持：

- 朴素式：`void bad()` / `void good()` / `void goodG2B()`；
- 按文件主名式：`void CWE194_Unexpected_Sign_Extension__connect_socket_malloc_01_bad()`
  与 `..._good()`（CWE-194/195/197/690/476 等大批 CWE 用这一式）。

CWE-506（`Embedded_Malicious_Code`，158 个文件）没有 `good` 入口，
它测的是「代码里有没有恶意载荷」而不是「同一个程序里 bad/good 的对照」，
需要另一套归属方式，是 77 个里唯一的例外。

## 7. 补齐路径（按性价比排序）

| 优先级 | 动作 | 覆盖增量 | 成本 |
|---|---|---:|---|
| 1 | 给 **CWE-194 / 195 / 197 / 690** 四个大 CWE 写 runner（各有 1400–1900 个文件） | +6,708 文件（+6.6%） | 4 个类 |
| 2 | 给 **CWE-427 / 758 / 617 / 319 / 675 / 426** 写 runner | +2,801 文件（+2.8%） | 6 个类 |
| 3 | 剩余 66 个 CWE 各一个 runner | +4,590 文件（+4.5%） | 66 个类 |
| 4 | CWE-506：设计「恶意载荷」归属方式 | +158 文件 | 需要新口径 |

前三步做完，度量覆盖的文件数从 86,626 升到 100,725，**占语料的 99.8%**。

## 8. 与 R618 语法覆盖轮的关系

R618 的语法覆盖轮（C/C++ 全语法矩阵，见 `R618-CPP-SYNTAX-COVERAGE-2026-11-17.md`）
与本报告是同一件事的两面：

- 语法矩阵回答「**TAC 能不能把 C/C++ 的语法完整地降下来**」；
- 本报告回答「**降下来的 TAC 在 Juliet 语料上被度量了多少**」。

两者交叉出的结论是：**当前最大的风险不是「某个语法不会降」，而是「大部分 Juliet 用例根本没被跑过」**。
76 个 CWE 的语料已经躺在磁盘上，却没有任何指标。

## 9. 复现方式

```powershell
# 语料 / runner 普查（本报告第 1、3、4 节）
python <tmp>\r618\juliet_census.py      # 产出 juliet_census.json + 控制台汇总

# 单个 CWE 的指标（走 CDT 前端）
& 'D:\development\apache-maven-3.9.1\bin\mvn.cmd' -o -f fathom-dfa\pom.xml test `
    '-Dtest=JulietTestRunnerCwe121' '-Dsurefire.failIfNoSpecifiedTests=false'
```

**注意**：不要对同一个模块并发跑两个 Maven 构建；surefire 的 fork 会在
`target/classes` 被重编译时当场抛 `NoClassDefFoundError`（见 R614 的教训）。
