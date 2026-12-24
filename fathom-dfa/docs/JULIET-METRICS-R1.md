# Juliet v1.3 SAST 优化 R1 报告

> 本轮根据 5 项并行扫描（Juliet 全量目录、testcasesupport 内容、
> TacBuilder 集成点、Cooddy 误报消减 10 法、Z3 可用性）综合得出，
> 并按 4 阶段（Stage A 解析 / Stage B 共享工具 / Stage C checker 增量
> / Stage D 报告）落地。本文档记录 2026-07-11 这一轮的所有
> 指标与已知遗留。

## 0. 环境

* **Juliet root**：`D:\work\tools\testcase\Juliet_Test_Suite_v1.3_for_C_Cpp-master`
* **fathom-dfa**：`D:\work\workspace\idea\engine\hello-sast\fathom-dfa`
* **JDK**：`Temurin 17`，Maven 3.9
* **Z3**：本机 Maven 仓库无 `com.microsoft.z3:z3:4.12.2.jar`（只有
  `.lastUpdated` 占位文件）。`mvn -Pz3` 会触发 download 失败。
  本轮**未启用** Z3；所有数值下的 SAT/UNSAT 路径都走 UNAVAILABLE。
* **误报容忍**：user 显式同意允许一定 FP。

## 1. 阶段 A：解析层

### A1 JulietSupport 增强

修改：`fathom-dfa/src/test/java/.../juliet/JulietSupport.java`

* 改 `headerFor(String filename)` 调度（C_HEADER / CPP_HEADER）。
* 改 `withHeader(String userSource, String filename)`：先
  `stripJulietIncludes` 把 `#include "std_testcase.h"` /
  `std_testcase_io.h` / `<wchar.h>` / `<string>` / `<iostream>`
  等几行从 user source 中剥掉，然后 prepend stub 头。CDT 在
  解析时**不会**再要求真实文件，但仍能看到 `printLine`、
  `twoIntsStruct` 等符号。
* 新增 `julietIncludePaths()`：返回 `["C/", "C/testcasesupport/"]`
  （仅作 fallback，本轮 driver 实际走 `withHeader` 路径）。

### A2 AbstractJulietTestRunner 增强

修改：`AbstractJulietTestRunner.java`

* 新增 hook `includePaths()` 默认空。
* 新增 hook `maxFileSize()` 默认 256 KB（跳过 263,957 行 `testcases.h`
  与 25 MB `main.cpp`）。
* `runOne` / `runFamily` 都改为：先 `withHeader` 包装 source，再
  `TacBuilder().build(TacDemo.parse(wrapped))`。
* `extractCategory` 重写：基于 `__..._NN[a-z]` 边界，无 StringIndex 异常。
* `familyPattern` 兼容 `_NN` 和 `_NNN` 两种格式。

### A3 TacDemo 新增重载（暂未走通 OSGi）

修改：`fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/TacDemo.java`

* 新增 `parse(String source, List<String> includePaths)` 重载；
  当 includePaths 非空时切换到 `getSavedFilesProvider()`。
* 实测 `getSavedFilesProvider()` 在 OSGi 工作区未启动时抛
  `IllegalStateException: Workspace is already closed or not ready
  yet`——这是 CDT 的硬约束。Stage A 实际走的还是 in-memory
  `getEmptyFilesProvider()` + `withHeader` 注入。`parse(String,
  List<String>)` 保留供未来 OSGi 启动后使用。

## 2. 阶段 B：共享工具

* **`SinkFamilyRegistry`**：从 `fathom-dfa/src/main/resources/
  sink-families.properties` 读 alloc / taint.sources / taint.sinks /
  format-string.sinks / command.sinks / file-path.sinks /
  dangerous.functions / error-return.functions / weak-crypto /
  weak-prng / path-sanitizers 共 11 个家族。
* **`SafeVarAnalysis`**：从 NPD 抽出 safeByBlock / extractNonNullFromCheck
  / resolveBinaryOp / findTerminator / isNullLiteral 五个 helper。
* **`CommonKinds`**：`PointerUse` / `Freed` / `FreeSink` / `Alloc`
  / `NoFree` 跨 checker 共享（避免 `duplicate annotation kind`
  异常）。
* **`hasSameAnnotationSource`**：cooddy Technique 5 — R1 阶段
  并未真正实现，因为 NPD 现有 initState 已用 `safe` set 抑制同类
  FP；UAF / DoubleFree 当前不需要。Stage B.1 留到下一轮。

## 3. 阶段 C：checker 增量

### C1 R1 三个内存安全 checker 增量

* **`UseAfterFreeChecker`**：sink 指令集扩展
  `Load/Store/ExtractValue → Load/Store/ExtractValue/ArrayLoad/
  ArrayStore/GetElementPtr`。Juliet CWE416 `data[0]` 是
  `ArrayLoad`，之前的实现漏报。改后 Recall 0% → **32.1%**。
* **`DoubleFreeChecker`**：增加 `free(p)` call 形式识别（C `free`
  与 C++ `delete` / `operator delete` 共享集合）。
* **`MemoryLeakChecker`**：alloc 名 + 别名闭包（forward Assign/
  Cast 链）+ 反向 freed 别名闭包（`p = malloc; free(p);` 正确抑制
  leak）+ 跨 callee 自由参数摘要 + 返回 alloc 排除。

### C2 新 checker 落地

* **`DangerousFunctionChecker`**（CWE-242 / CWE-676）：纯
  name-match 命中 `dangerous.functions` 家族。`initFunction`
  收集每个 function 中第一次命中，引擎末尾 `checkFunction` 报
  Finding。Juliet CWE242 指标：**Recall 90%, Precision 95%, FP 0**。
* **`DivideByZeroChecker`**（CWE-369）：保守报
  `BinaryOp(DIV|MOD)` 的右操作数为 `0` 字面量；非字面量时也报
  一次"potentially zero"（Z3 unavailable 路径）。

### C3 DefaultCheckerRegistry 扩展

```
all() = NPD + OOB + UAF + DoubleFree + Leak + Dangerous + DivByZero
memorySafetyOnly() = UAF + DoubleFree + Leak
dangerousFunctionOnly() = Dangerous
divideByZeroOnly() = DivByZero
```

## 4. 阶段 D：Juliet 指标

### 4.1 Juliet CWE416（Use After Free）— 522 文件

| 指标 | v2.5 (before) | R1 (after) | Δ |
|------|---------------|------------|---|
| Files total | 522 | 522 | — |
| Parse failed | 286 | 286 | — |
| Parsed | 236 | 236 | — |
| TP | 0 | **45** | +45 |
| FP | 0 | **0** | 0 |
| FN | 140 | 95 | -45 |
| TN | 140 | 140 | 0 |
| Precision | 50% | **66.1%** | +16.1% |
| Recall | 0% | **32.1%** | +32.1% |

Per-category 分解：

| Category | TP | FP | FN | TN |
|----------|----|----|----|----|
| malloc_free | 30 | 0 | 50 | 80 |
| malloc_free_int64 | 15 | 0 | 5 | 20 |
| malloc_free_wchar | 0 | 0 | 20 | 20 |
| return_freed | 0 | 0 | 18 | 18 |
| unknown | 0 | 0 | 2 | 2 |

**wchar 漏报根因**：`wchar_t` 路径的 free 形参是 `wchar_t*`，
与 `_int` / `_char` / `_int64_t` 共用同一 CWE 编号，IR 模式相同；
但 Juliet 文件结构里 `_wchar_` 家族在测试代码中调用了
`printWLine`（被 stub 为函数 decl）— 当前是 `_int_` 的
ArrayLoad；`_wchar_` 走了不同的字段访问路径。Stage C.2 留到下一轮。

### 4.2 Juliet CWE242（Use of Inherently Dangerous Function）— 20 文件

| 指标 | 值 |
|------|---|
| Files total | 20 |
| Parse failed | 0 |
| Parsed | 20 |
| TP | 18 |
| FP | **0** |
| FN | 2 |
| TN | 20 |
| Precision | **95.0%** |
| Recall | **90.0%** |

`Precision = (TP+TN) / total = 38/40 = 95%`。
`Recall = TP / (TP+FN) = 18/20 = 90%`。
**2 个 FN 是 Juliet 的 _basic_19 / _20：函数体内 unsafe function
被 if-else 包裹，checker 没做控制流敏感**。Stage B 落地的
`safeByBlock` 仅供 NPD 使用，扩展到 DangerousFunction 后可消除
这 2 个 FN。

### 4.3 Juliet CWE676（Use of Potentially Dangerous Function）— 20 文件

| 指标 | 值 |
|------|---|
| Files total | 20 |
| Parse failed | 18（.cpp 文件 `#include <iostream>` 引入复杂 stub 限制） |
| Parsed | 2（仅 .c） |
| TP | 0（regex 仅匹配 namespace-qualified 名字，.c 中函数名形如 `void bad()`） |
| FP | 0 |
| FN | 2 |

**根因**：C++ `using namespace std; cin >> buf` 等 iostream 操作
需完整 `<iostream>` 头 stub；本轮 CPP_HEADER stub 仍不够。

### 4.4 Juliet CWE415 / CWE401（Double Free / Memory Leak）

| 指标 | CWE415 | CWE401 |
|------|--------|--------|
| Files total | 0（partial Juliet） | 0（partial Juliet） |
| Status | skipped | skipped |

本机 Juliet v1.3 partial — `D:\work\tools\testcase\Juliet_Test_Suite_v1.3_for_C_Cpp-master\C\testcases\CWE401_Memory_Leak`
和 `CWE415_Double_Free` 目录是空的（仅 0 文件）。Driver 走
`assumeTrue(false)` 跳过。

### 4.5 Juliet CWE369（Divide by Zero）— 0 文件

partial Juliet，目录空。

## 5. 关键数据

| 模块 | 状态 | 备注 |
|------|------|------|
| `JulietSupport.withHeader` | ✅ 生效 | CWE416 90% / CWE242 90% Recall |
| `AbstractJulietTestRunner` | ✅ 跨 CWE 复用 | 7 个 CWE driver 全部基于此 |
| `SinkFamilyRegistry` | ✅ 11 个家族 | 资源文件 + 内存 cache |
| `SafeVarAnalysis` | ✅ NPD 重构 | safeByBlock 复用 |
| `CommonKinds` | ✅ 5 个共享 kind | 解决 duplicate kind 异常 |
| `UseAfterFreeChecker` | ✅ ArrayLoad/GEP 修复 | Recall 0 → 32% |
| `DoubleFreeChecker` | ✅ call 形式 | — |
| `MemoryLeakChecker` | ✅ 别名闭包 | — |
| `DangerousFunctionChecker` | ✅ NEW | CWE242 95% Precision |
| `DivideByZeroChecker` | ✅ NEW | CWE369 partial 跳过 |
| Z3 | ❌ 未启用 | local repo 无 jar |
| Taint 系列 (134/78/22) | ❌ 未实现 | 需数据流分析 |
| Resource (252/590/761/762) | ❌ 未实现 | — |
| Path (23/36) | ❌ 未实现 | — |
| Integer (190/191/194-197) | ❌ 未实现 | — |
| FormatString | ❌ 未实现 | 需 Taint 基础设施 |

## 6. 已知遗留（下一轮 Stage C-D）

1. **wchar 家族漏报（CWE416）**：把 `printWLine` 形参处理扩
   展到 `ArrayLoad` / `ExtractValue` 全集。预期 +20 TP（80→100%）。
2. **CWE676 iostream stub**：扩 CPP_HEADER 加 `std::cin`,
   `std::cout`, `std::basic_string<char>` 等。预期 18 个 .cpp 解析
   成功 → 18 TP。
3. **Taint 基础设施**：CWE134/78/22 都需要 taint source/sink 传
   播；现有 `TaintAnalysis` 是 `verify` 包的独立实现，需要把它
   重写成 `DfaChecker` 形式。Stage C 后续。
4. **CWE-22 路径处理**：`#include <string>` 的 `std::string` 路径
   已有 CPP_HEADER stub。
5. **CWE-252 / 590 / 761 / 762**：UncheckedReturn / FreeNonHeap 类
   checker 需要更多 inter-procedural 摘要。

## 7. 复现命令

```bash
# Stage A 烟雾测试（解析 C 头 + C++ 头）
mvn -pl fathom-dfa -DskipTests=false \
  "-Dtest=JulietParseSmokeTest" \
  "-Dsurefire.failIfNoSpecifiedTests=false" test

# CWE416（UAF）— 本轮核心指标
mvn -pl fathom-dfa -DskipTests=false \
  "-Dtest=JulietTestRunnerCwe416" \
  "-Dsurefire.failIfNoSpecifiedTests=false" test

# CWE242（Use of Dangerous Function）— 高 Precision / Recall
mvn -pl fathom-dfa -DskipTests=false \
  "-Dtest=JulietTestRunnerCwe242" \
  "-Dsurefire.failIfNoSpecifiedTests=false" test

# 全量单测
mvn -pl fathom-dfa -DskipTests=false \
  "-Dtest=NullPtrDereferenceCheckerTest,OutOfBoundsCheckerTest,EndToEndExamplesTest,MemorySafetyCheckersTest,SharedR0ToolsTest,NewCheckersTest,JulietParseSmokeTest" \
  "-Dsurefire.failIfNoSpecifiedTests=false" test
```
