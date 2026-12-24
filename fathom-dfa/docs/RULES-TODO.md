# fathom-dfa Check Rules — Per-CWE Implementation TODO

> 本文档是 [ANALYSIS-DESIGN.md §16](ANALYSIS-DESIGN.md) 落地的
> 原子级 TODO 清单：每条对应一个 PR / 一次提交。基线 = 现有
> `NullPtrDereferenceChecker` + `OutOfBoundsChecker` 在 Juliet
> CWE476 上的指标 (TP=180, FP=0, FN=90, Recall=66.7%)。
>
> 编号约定：
> * **R{phase}.R{rule}** = 第几阶段/第几条规则。
> * **T{n}** = 任务号（建议一个 TODO 对应一个文件或一个 PR）。
> * ✅ = 已完成，🟡 = 部分完成，⏳ = 待开始，❌ = 暂缓。
> * 状态描述遵循 "WHERE/HOW/WHY/EXPECTED" 模板（参见
>   `OPTIMIZATION-SUMMARY.md` 中的实施记录）。

## 阶段索引

| 阶段 | 内容 | 依赖 | 预计 R0 末 | 预计 PR 数 |
|------|------|------|------------|------------|
| R0 | 工程基线 & 通用工具 | — | — | 1 |
| R1 | Memory Safety（use-after-free / double-free / leak） | R0 | 1 周 | 4 |
| R2 | Buffer Overflow 家族（121/122/124/126/127） | R0 | 1 周 | 2 |
| R3 | Integer 安全（190/191/194-197/681） | R0 | 1 周 | 3 |
| R4 | Taint 系列（134/78/22/23/36/41/...） | R0, R0.5 | 2 周 | 4 |
| R5 | 错误处理 / 资源（252/400/590/761/762/562） | R0, R1 | 1 周 | 4 |
| R6 | 未初始化 / TOCTOU（457/367） | R0, R1 | 1 周 | 2 |
| R7 | 简单模式（242/676/327/338/259） | R0 | 0.5 周 | 3 |
| R8 | 报告器（Text/Json/Sarif） | — | 0.5 周 | 3 |

---

## 阶段 R0 — 工程基线 & 通用工具

> 目的：在不动现有 NPD/OOB 检测的前提下，把"做新规则"所需的
> 工具、基类、共享白名单、测试模式都准备好。新规则 PR 都从
> 阶段 R0 末开始。

- [ ] **R0.R1.1 — 共享 SinkFamilyRegistry**
  - WHERE: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/SinkFamilyRegistry.java` (new)
  - HOW: 单例类持有 `Map<String, Set<String>>` 把
    "category → 函数名集合"集中管理；构造时从配置
    `sink-families.properties`（classpath 资源）加载。
  - WHY: 当前 `TaintAnalysis.DEFAULT_SOURCES/SINKS` 与
    `NullPtrDereferenceChecker.isAllocationEntryPoint` 都
    散在代码里，重复且难维护；新规则会需要更多白名单。
  - EXPECTED: 单元测试覆盖 3 个家族（alloc / system / i/o），
    现有 `TaintAnalysis` 改为读 `SinkFamilyRegistry.of("taint-default")`。

- [ ] **R0.R2.1 — `initFunction` 工具：safeByBlock 抽公共基类**
  - WHERE: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/SafeVarAnalysis.java` (new)
  - HOW: 把 `NullPtrDereferenceChecker.computeSafeByBlock` /
    `extractNonNullFromCheck` / `safeForBlock` 抽到一个
    helper 类，暴露 `Map<String,Set<String>> safeByBlock(fn)`。
  - WHY: 后续的 use-after-free / uninit 都需要 "已知 non-null
    on this path"，避免每个 Checker 重写一遍。
  - EXPECTED: `NullPtrDereferenceChecker` 改用 helper；
    `EndToEndExamplesTest` 与 Juliet CWE476 指标不变。

- [ ] **R0.R3.1 — TacBuilder 解析能力：补 `juliet.c` 公共头**
  - WHERE: `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/JulietSupport.java` (new)
  - HOW: 写一个 `static String julietHeader()` 拼接 Juliet
    头（`std_testcase.h` / `std_testcase_io.h` 等）的最小
    桩（空函数体 + 类型定义），让 `TacBuilder` 不用真去
    找 `D:\work\tools\testcase\...\testcasesupport` 也能跑
    起来。
  - WHY: 现有 `JulietTestRunner` 强制要求 Juliet 目录；
    CI 上要可重跑就必须脱离本地路径。
  - EXPECTED: `JulietSupport.julietHeader()` + `JulietTestRunner`
    增加 `JULIET_ROOT` 找不到时退化的开关。

- [ ] **R0.R4.1 — Juliet 通用 runner 基类**
  - WHERE: `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/AbstractJulietTestRunner.java` (new)
  - HOW: 把 `JulietTestRunner` 里的"列文件 → runOne/runFamily →
    countFile → 打印汇总"逻辑抽出来，参数化：
    - `Path julietRoot(String cwe)` (子类静态)
    - `Pattern funcNameRegex(String cwe)` (子类静态)
    - `CheckerRegistry registry()` (子类静态)
  - WHY: 每加一个 CWE 的 runner 都要重写 200+ 行太重；
    用模板把一致部分抽到一处，新规则只要 override 几个
    常量即可。
  - EXPECTED: 现有 CWE476 runner 改用基类，行数减半；
    新加 CWE134 runner 用 30 行就能起。

- [ ] **R0.R5.1 — Document update pass 1**
  - WHERE: `fathom-dfa/docs/ANALYSIS-DESIGN.md` §16
  - HOW: 已完成（见本轮 ANALYSIS-DESIGN 第 16 章）。
  - EXPECTED: 文档齐全。

- [ ] **R0.R6.1 — Document update pass 2**
  - WHERE: `fathom-dfa/docs/RULES-TODO.md` (this file)
  - HOW: 已完成。
  - EXPECTED: 文档齐全。

---

## 阶段 R1 — Memory Safety（use-after-free / double-free / leak）

> 目标：把 Juliet CWE-401/415/416 三个家族跑出 ≥ 60% TP，
> 0 FP（已知存在 FN 的变体允许）。

- [ ] **R1.R1.1 — UseAfterFreeChecker 骨架**
  - WHERE: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/UseAfterFreeChecker.java` (new)
  - HOW: 继承 `DfaChecker`；声明 `Freed` (source) + `PointerUse` (sink) 两个
    `AnnotationKind`。
  - WHY: 用 Cooddy 同样的 kind 名，便于跨规则复用。
  - EXPECTED: 单元测试 `useAfterFreeCheckerIsRegistered` 通过。

- [ ] **R1.R1.2 — UseAfterFreeChecker.initFunction 收集 free set**
  - WHERE: 同上
  - HOW: 扫所有 `Free` 指令记录 `Map<TacVar, List<TacInstruction>>`。
  - EXPECTED: 单元测试 `initFunctionCollectsFrees` 通过。

- [ ] **R1.R1.3 — UseAfterFreeChecker.initState 检 sink**
  - WHERE: 同上
  - HOW: `Load/Store/Call/Invoke/ExtractValue` 的 address var
    若在 freed set 且 def-use 链没有重新 `Alloc` → 报
    `USE_AFTER_FREE` (severity HIGH)。
  - EXPECTED: 单元测试 `detectsUseAfterLocalFree` +
    `silentOnRealloc`。

- [ ] **R1.R1.4 — UseAfterFreeChecker 跨函数 `FunctionBehavior` 摘要**
  - WHERE: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/FunctionBehavior.java` (new) + checker 修改
  - HOW: 新建 `FunctionBehavior` 记录：参数索引 → "may free" /
    "may return alloc" / "may exit"。每个 checker 在
    `checkFunction` 末尾把摘要写进 `DfaFunctionState`。
  - WHY: Juliet CWE-22 家族 80% 都有 `func → free → caller
    uses return` 模式；不解摘要就只能查到 50%。
  - EXPECTED: 新增 `callerUsesFreedReturn` 单元测试通过；
    `CWE416_Use_After_Free` Juliet 跑出 ≥ 30% TP。

- [ ] **R1.R2.1 — DoubleFreeChecker**
  - WHERE: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/DoubleFreeChecker.java` (new)
  - HOW: 与 UAF 共享 `Freed` source kind；`initFunction` 维护
    `Map<TacVar, TacInstruction>` 第一次 free，第二次 free → 报
    `DOUBLE_FREE` (severity HIGH)。
  - EXPECTED: 单元测试 `detectsDoubleFree` +
    `silentOnRealloc`；`CWE415_Double_Free` Juliet ≥ 70% TP。

- [ ] **R1.R3.1 — MemoryLeakChecker (升级自 verify.MemoryLeakAnalysis)**
  - WHERE: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/MemoryLeakChecker.java` (new)
  - HOW: 继承 `DfaChecker`；`initFunction` 收集 alloc，
    `checkFunction` 报告残余；`onReportProblem` 过滤
    "已返回 alloc" 和 "无返回路径"。
  - WHY: 当前 `verify.MemoryLeakAnalysis` 没有 inter-procedural
    摘要，对 Juliet CWE-401 跑不出 TP。
  - EXPECTED: 单元测试 `detectsLocalLeak` + `silentOnReturn`；
    `CWE401_Memory_Leak` Juliet ≥ 60% TP。
  - COMPATIBILITY: `verify.MemoryLeakAnalysis` 标记为
    `@Deprecated` 并转发到新 checker。

- [ ] **R1.R4.1 — Juliet runner for CWE-401/415/416**
  - WHERE: `src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/`
  - HOW: 3 个新文件分别继承 `AbstractJulietTestRunner`，
    设置 `julietRoot` + `funcNameRegex` + `registry`。
  - EXPECTED: 三份测试各跑通基线指标；CI 收集结果。

---

## 阶段 R2 — Buffer Overflow 家族

> 目标：把 Juliet CWE-121/122/124/126/127 五个家族走同一个
> `OutOfBoundsChecker` 跑出 ≥ 80% TP，0 FP。

- [ ] **R2.R1.1 — OutOfBoundsChecker：overread/underread direction**
  - WHERE: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/OutOfBoundsChecker.java`
  - HOW: 在 `initState` 中识别
    `ArrayLoad/ArrayStore/GetElementPtr` 越界时按 IR
    上下文判断方向：`ArrayLoad` 默认 `OVERREAD`，
    `ArrayStore` / `GetElementPtr` 写入默认 `OVERWRITE`；
    negative index 标 `UNDERREAD`/`UNDERWRITE`。
    `userData` 包装 `direction << 32 | access_type`。
  - EXPECTED: 现有 OOB 单元测试不变，新增 `cwe126Overread`
    + `cwe127Underread` 单元测试通过。

- [ ] **R2.R1.2 — BufferSizeSummary 扩展：字符串字面量长度**
  - WHERE: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/BufferSizeSummary.java`
  - HOW: 扫 `Assign(rhs=TacConst(String))` 把 `name → string.length()`
    记入；`sizeOf(base)` 命中字符串时返回该长度。
  - WHY: Juliet CWE-121 大量用 `char src[50]; strcpy(src, "...");`
    这种用字符串字面量长度当 buffer size 的模式。
  - EXPECTED: 现有 OOB 测试不变；`cwe121StringLiteral` 单元
    测试通过。

- [ ] **R2.R1.3 — OutOfBoundsChecker 跨函数数组形参**
  - WHERE: 同 R2.R1.1
  - HOW: 在 `initFunction` 阶段识别"参数类型为 `T[N]`"
    的形参 → 注入 `BufferSizeSummary`；用
    `FunctionBehavior` 把 `paramIndex → size` 摘要到 caller。
  - EXPECTED: Juliet CWE-121 中 51-68 跨文件变体
    TP 增加 ≥ 5 个。

- [ ] **R2.R2.1 — Juliet runner for CWE-121/122/124/126/127**
  - WHERE: `src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/`
  - HOW: 5 个新文件。
  - EXPECTED: 5 个 runner 基线报告。

---

## 阶段 R3 — Integer 安全

> 目标：把 Juliet CWE-190/191/194-197/681 跑出 ≥ 70% TP。

- [ ] **R3.R1.1 — IntegerOverflowChecker 骨架**
  - WHERE: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/IntegerOverflowChecker.java` (new)
  - HOW: 继承 `DfaChecker`；声明 `Arith` (source) +
    `OverflowSink` (sink)；`initState` 对 `BinaryOp` 标
    `Arith`，`checkState` 把"用于 alloc-size / array-index"
    的 var 标 `OverflowSink`，并生成 `SuspiciousPath`。
  - EXPECTED: 单元测试 `integerOverflowCheckerIsRegistered`。

- [ ] **R3.R1.2 — Z3 翻译：BV32 signed/unsigned 选择**
  - WHERE: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/solver/TacToZ3.java`
  - HOW: 扩展 `TacToZ3.operand` 当 type 是 signed/unsigned
    时选 `mkBV` / `mkBVSub` 对应模式。
  - EXPECTED: 单元测试 `z3SignType` 通过；Z3 available 时
    Juliet CWE-190 TP ≥ 60%。

- [ ] **R3.R2.1 — IntegerUnderflowChecker**
  - WHERE: 同上模式，独立 checker
  - HOW: 复用 `Arith`，sink `UnderflowSink`；`BinaryOp(SUB)`
    在 unsigned 上下文（`size_t`）下生成路径。
  - EXPECTED: 单元测试 + Juliet CWE-191 ≥ 50% TP。

- [ ] **R3.R3.1 — SignChangeChecker（CWE-194/195/196/197）**
  - WHERE: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/SignChangeChecker.java` (new)
  - HOW: `initState` 识别 `Cast(src=signed, dst=unsigned)`；
    标 `SignChange`，checkState 报 `SIGN_CONVERSION_ERROR`。
  - EXPECTED: 单元测试 + Juliet CWE-194/195/196/197 TP ≥ 60%。

- [ ] **R3.R4.1 — Juliet runner for CWE-190/191/194-197/681**
  - WHERE: `src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/`
  - HOW: 7 个新文件。
  - EXPECTED: 7 个 runner 基线报告。

---

## 阶段 R4 — Taint 系列

> 目标：把 Juliet CWE-134/78/22/23/36/41/44/45 跑出 ≥ 80% TP。

- [ ] **R4.R0.5.1 — TaintedChecker 升级：source/sink 集共享**
  - WHERE: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/TaintedChecker.java`
  - HOW: 把现有 `untrustedSourceKind` / `untrustedSinkKind`
    改造为可注入的白名单；`initFunction` 阶段读
    `SinkFamilyRegistry.of("taint-default")`。
  - EXPECTED: 现有 `verify.TaintAnalysisTest` 不变。

- [ ] **R4.R1.1 — FormatStringChecker**
  - WHERE: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/FormatStringChecker.java` (new)
  - HOW: 继承 `TaintedChecker`；`initState` 识别
    `Call(printf/fprintf/syslog/...)` 的 format-string
    参数；taint → 报 `FORMAT_STRING`。
  - EXPECTED: 单元测试 + Juliet CWE-134 TP ≥ 90%。

- [ ] **R4.R2.1 — CommandInjectionChecker**
  - WHERE: 同上模式
  - HOW: sink 白名单换成 `system/execve/popen/execl/...`。
  - EXPECTED: 单元测试 + Juliet CWE-78 TP ≥ 85%。

- [ ] **R4.R3.1 — PathTraversalChecker**
  - WHERE: 同上模式
  - HOW: sink 白名单 `open/fopen/CreateFile/...`；
    `onReportProblem` 过滤 `SanitizedPath` 标注后的路径。
  - EXPECTED: 单元测试 + Juliet CWE-22/23/36 TP ≥ 80%。

- [ ] **R4.R3.2 — PathSanitizer 识别**
  - WHERE: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/PathSanitizer.java` (new)
  - HOW: 维护 `realpath/canonicalize_file_name/...` 白名单；
    `Call` 命中 → 给返回 var 标 `SanitizedPath` 标注。
  - EXPECTED: 单元测试 `detectsRealpathSanitization`。

- [ ] **R4.R4.1 — TaintChecker (升级 verify.TaintAnalysis)**
  - WHERE: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/TaintChecker.java` (new)
  - HOW: 把 `verify.TaintAnalysis` 改造成 DfaChecker；
    `initFunction` 标 taint source；`initState` 走 def-use
    传播；`onReportProblem` 走 solver。
  - EXPECTED: 现有 `TaintAnalysisTest` 通过 + Juliet
    CWE-20/77/79/83/89 系列 TP ≥ 70%。

- [ ] **R4.R5.1 — Juliet runner for CWE-134/78/22/23/36/41/44/45**
  - WHERE: `src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/`
  - HOW: 8 个新文件。
  - EXPECTED: 8 个 runner 基线报告。

---

## 阶段 R5 — 错误处理 / 资源

> 目标：CWE-252/253/390/391/394/400/590/761/762/562。

- [ ] **R5.R1.1 — UncheckedReturnChecker**
  - WHERE: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/UncheckedReturnChecker.java` (new)
  - HOW: 维护"返回 error"函数白名单；`initState` 在
    `Call` 上检查 target 在后续 5 条指令内被用于
    `Branch/Compare/Return`；否则报 `UNCHECKED_RETURN`。
  - EXPECTED: 单元测试 + Juliet CWE-252 TP ≥ 70%。

- [ ] **R5.R2.1 — ResourceExhaustionChecker (CWE-400)**
  - WHERE: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/ResourceExhaustionChecker.java` (new)
  - HOW: 静态循环分析：识别 `for/while` 体内不变量
    来自 `argv/argc/file` → 标 `UnboundedLoop`；命中
    → 报 `RESOURCE_EXHAUSTION`。
  - EXPECTED: 单元测试 + Juliet CWE-400 TP ≥ 60%。

- [ ] **R5.R3.1 — FreeNonHeapChecker (CWE-590/761/762)**
  - WHERE: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/FreeNonHeapChecker.java` (new)
  - HOW: 维护 `Map<TacVar, AllocKind>` 记录每个 var
    来源（`MALLOC/STACK/STATIC/NEW`）；`Free(p)` 时检查。
  - EXPECTED: 单元测试 + Juliet CWE-590/761/762 TP ≥ 50%。

- [ ] **R5.R4.1 — ReturnStackAddressChecker (CWE-562)**
  - WHERE: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/ReturnStackAddressChecker.java` (new)
  - HOW: 简单：检查 `Return` 的 value 是否是 `&localVar` 模式
    （`TacConst("&xxx")` 且 xxx 在本函数 locals 内）。
  - EXPECTED: 单元测试 + Juliet CWE-562 TP ≈ 100%。

- [ ] **R5.R5.1 — Juliet runner for CWE-252/400/590/761/762/562**
  - WHERE: `src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/`
  - HOW: 6 个新文件。
  - EXPECTED: 6 个 runner 基线报告。

---

## 阶段 R6 — 未初始化 / TOCTOU

> 目标：CWE-457/367。

- [ ] **R6.R1.1 — UninitializedReadChecker**
  - WHERE: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/UninitializedReadChecker.java` (new)
  - HOW: 维护 `uninitVars`；`Load/Call/ExtractValue` 上检查。
  - EXPECTED: 单元测试 + Juliet CWE-457 TP ≥ 60%。

- [ ] **R6.R2.1 — ToctouChecker**
  - WHERE: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/ToctouChecker.java` (new)
  - HOW: 跨函数 `access/stat` + `open/fopen` 同一路径
    模式识别。
  - EXPECTED: 单元测试 + Juliet CWE-367 TP ≥ 50% (FP 接受)。

- [ ] **R6.R3.1 — Juliet runner for CWE-457/367**
  - WHERE: `src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/`
  - HOW: 2 个新文件。
  - EXPECTED: 2 个 runner 基线报告。

---

## 阶段 R7 — 简单模式（纯 name match）

> 目标：CWE-242/676/327/338/259/798 等纯 name-match 检查器。

- [ ] **R7.R1.1 — DangerousFunctionChecker (CWE-242/676)**
  - WHERE: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/DangerousFunctionChecker.java` (new)
  - HOW: 白名单 `gets/strcpy/strcat/sprintf/vsprintf/strlen`；
    `Call` 命中 → 报 `DANGEROUS_FUNCTION`。
  - EXPECTED: 单元测试 + Juliet CWE-242/676 TP ≈ 100%。

- [ ] **R7.R2.1 — WeakCryptoChecker (CWE-327/328)**
  - WHERE: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/WeakCryptoChecker.java` (new)
  - HOW: 白名单 `md5/sha1/rc4/des/3des`；命中 → 报
    `WEAK_CRYPTO`。
  - EXPECTED: 单元测试 + Juliet CWE-327/328 TP ≈ 100%。

- [ ] **R7.R3.1 — WeakPrngChecker (CWE-338)**
  - WHERE: 同上
  - HOW: 白名单 `rand/srand/random`；命中 → 报 `WEAK_PRNG`。
  - EXPECTED: 单元测试 + Juliet CWE-338 TP ≈ 100%。

- [ ] **R7.R4.1 — HardcodedCredentialChecker (CWE-259/321/798)**
  - WHERE: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/HardcodedCredentialChecker.java` (new)
  - HOW: 字符串字面量赋值且 LHS 名字命中
    `password/secret/token/key/api_key` → 报。
  - EXPECTED: 单元测试 + Juliet CWE-259 TP ≥ 80%。

- [ ] **R7.R5.1 — Juliet runner for CWE-242/676/327/338/259/321/798**
  - WHERE: `src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/`
  - HOW: 7 个新文件。
  - EXPECTED: 7 个 runner 基线报告。

---

## 阶段 R8 — 报告器

- [ ] **R8.R1.1 — TextReporter**
  - WHERE: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/report/TextReporter.java` (new)
  - HOW: 简单 stdout 输出；格式 `kind severity:file:line message`。
  - EXPECTED: 单元测试 `textReporterMatchesStdout`。

- [ ] **R8.R2.1 — JsonReporter**
  - WHERE: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/report/JsonReporter.java` (new)
  - HOW: 用现有 gson 依赖。
  - EXPECTED: 单元测试 `jsonReporterValidatesAgainstFixture`。

- [ ] **R8.R3.1 — SarifReporter**
  - WHERE: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/report/SarifReporter.java` (new)
  - HOW: 写 SARIF 2.1.0 schema 一致 JSON。
  - EXPECTED: 单元测试 `sarifReporterValidatesAgainstSchema`。

---

## 实施原则

1. **每个 R{i}.R{j}.{k} 都要有配套单元测试**（同 PR 内）。
2. **每个阶段结束都要跑全量 Juliet 回归**，确保 ΔFP = 0、
   ΔTP 增长符合预期。
3. **优先复用 NPD 的工具**：safeByBlock、nullGlobals、
   caller-side-param 传播、isAllocationEntryPoint、
   stripSsaSuffix 等。
4. **Cooddy 对齐优先**：新规则的 Annotation 名遵循 Cooddy
   命名（`Freed/PointerUse/UntrustedSource/UntrustedSink/...`）。
5. **不可逆改造写在最后**：跨函数摘要 / `SafeVarAnalysis`
   等通用工具先稳定，再让所有规则共享。

## 命令

```bash
# 单 CWE Juliet 回归
mvn -pl fathom-dfa -am -DskipTests=false \
  "-Dtest=JulietTestRunner#runAllJulietCwe476" \
  "-Dsurefire.failIfNoSpecifiedTests=false" test

# 全 Juliet 回归（所有 CWE runner）
mvn -pl fathom-dfa -am -DskipTests=false \
  "-Dtest=JulietTestRunner*" \
  "-Dsurefire.failIfNoSpecifiedTests=false" test

# 单元 + 端到端
mvn -pl fathom-dfa -am -DskipTests=false \
  "-Dtest=NullPtrDereferenceCheckerTest,OutOfBoundsCheckerTest,EndToEndExamplesTest" \
  "-Dsurefire.failIfNoSpecifiedTests=false" test

# Z3 启用（如需）
mvn -pl fathom-dfa -am -Pz3 -DskipTests=false \
  "-Dtest=JulietTestRunner*" \
  "-Dsurefire.failIfNoSpecifiedTests=false" test
```

## 与 Cooddy 文档的对应

| 本文档 | Cooddy 文档 |
|--------|-------------|
| R0.R0.5 | `cooddy/docs/How_to_develop_a_custom_checker.md` |
| R0.R2.1 | `cooddy/include/dfa/DfaChecker.h` |
| R0.R3.1 | `cooddy/analyzer/engine/AnalyzerImpl.cpp` |
| R1.* | `cooddy/checkers/cwe/src/UseAfterFreeChecker.cpp` |
| R2.* | `cooddy/checkers/cwe/src/OutOfBoundsChecker.cpp` |
| R4.* | `cooddy/checkers/cwe/src/UncontrolledFormatStringChecker.cpp` 等 |
| R5.* | `cooddy/checkers/cwe/src/UncheckedReturnChecker.cpp` |
| R6.* | `cooddy/checkers/cwe/src/TimeOfCheckTimeOfUseChecker.cpp` |
| R7.* | `cooddy/checkers/cwe/src/UseOfDangerousFunctionChecker.cpp` |
| 16.6 表 | `cooddy/docs/Annotations.md` |
