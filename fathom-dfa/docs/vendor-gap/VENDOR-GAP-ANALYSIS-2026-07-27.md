# Coverity vs Fathom C/C++ SAST 能力差距分析

**分析日期**: 2026-07-27
**更新日期**: 2026-12-17 (R312 完成后状态刷新)
**跟踪到**: R312, 已提交
**分析对象**: Coverity 2023.6.0 C/C++ checkers + 工具链能力
**对比对象**: Fathom C/C++ SAST (R1-R312 累计)
**数据来源**:
- Checker ref: the vendor's published C/C++ checker reference
- Coverage table: the vendor's published C/C++ checker coverage table
- Cmd ref: the vendor's published command reference

**分析目的**: 准确找出 Fathom 当前能力 vs Coverity 工业级 SAST 的 gap, 构建待实现项

> **命名约定**: 本文档是唯一保留对标工具名称的位置 -- 对标分析本身就是文档的主题。
> 其余代码、注释、配置与其它文档一律不出现该名称, 统一写作「参考商业工具」
> (the reference commercial analyzer)。原因: 规则的来源应当是本项目自己的测量, 而不是
> 别人的目录; 而且工具名会一路进入下游的每一条报告和每一个配置文件。

### 状态摘要 (2026-12-17, R312)

| 项 | 值 | 口径 / 来源 |
|----|----|------|
| 跟踪到 | **R312** | 已提交 |
| 在飞 | — | 本次刷新时没有在飞的轮次; 下一轮目标见 §6 |
| DFA checker 类 | **53** | 继承闭包下继承 `DfaChecker` / `TaintedChecker` / `TaintChecker` / `TaintRuleChecker` 的具体 checker: `checkers/**` 49 + `misra/**` 2 + 2 个适配器 (`analyze/**` / `rule/**`, 不计入)。R311 新增 `LockOrderChecker` |
| 默认注册 checker | **49** | `DefaultCheckerRegistry.all()` 的 `.addClass(...)` 计数 (MISRA 规则**不进**这个集合); R311 加了锁顺序检查器 |
| 默认扫描注册表里的规则 | **41** 开启 / 注册表共 **41** 条 | `RuleRegistry.withBuiltinDefaults()` 是 30 个 `def(...)` + 11 个 `specificDef(...)` = 41; R311 加了 `LOCK_ORDER` 与 `UNBOUNDED_RECURSION`; 配置层再并入 4 条 MISRA 条目 (`enabled=false`) |
| MISRA data-flow 规则 | **4** | Directive 0.3.2 / Rule 4.1.3 / Rule 6.8.1 / Rule 11.6.2; R307 起**接进扫描入口** —— `--standard misra-cpp-2023` 或 `--rule MISRACPP_4_1_3` 能打开, 默认关闭 |
| AST 规则 | **350** | `fathom-style/src/main/resources/ast-rule-catalog.txt` 的条目数 (文件 353 行 = 350 条规则 + 3 行头注释); R310 起**也接进扫描入口** (`--ast-rules`, 默认关闭) |
| AST 规则分类 | class 49 / expression 44 / library 40 / statement 39 / declaration 37 / security 37 / quality 32 / preprocessor 27 / function 23 / lexical 22 | 同上, 按第 3 列分类统计, 合计 350 |
| AST→MISRA C++:2023 映射 | **174** | `fathom-rules/.../misra-cpp-2023/misra-cpp-2023-rule-mapping.properties` 的条目数 |
| MISRA C++:2023 已知段 | **179** | `fathom-rules/.../misra-cpp-2023-standards.properties` 的去重段号; R311 已清点覆盖情况 (§6-6) |
| 规则总数 | **356** | 350 (AST) + 4 (MISRA data-flow) + 2 (R311 的 LOCK_ORDER / UNBOUNDED_RECURSION) |
| 可测语料家族目录 | **118** | Juliet v1.3 `C/testcases` 下的目录数 |
| 引擎真正读的 classpath 资源 | 7 组 | `sink-families.properties` / `suppressions.properties` / `ast-standards.properties` / `misra-cpp-2023-standards.properties` / `misra-cpp-2023/*.properties` / `ast-rule-catalog.txt` / `ast-rule-soundness.properties` |

**哪部分是实测, 哪部分不是**:

- **实测 / 可核对**: 上表全部数字, 以及 §5 每一行的"状态" —— 都是从代码与资源文件里数出来的, 每条都标了来源文件。§1/§5 的"有实现"指的是**代码里存在这个东西** (checker 类 / sink family / IR 支持)。
- **不是实测**: 本文**不再给出任何检测率、TP/FP 数字**。原因写在 §7: 2026-12 起项目不再整批跑 Juliet, 旧的整批数字与现在的口径不可比。§5 里每一项都标明它**缺的是哪一次测量**。
- **一处要更正的旧账**: 老版本这份文档写"规则 352 条" (348 AST + 4 flow)。那是 R297 之前的口径 —— R297 把两条重复的 style 规则合成了一条, AST 侧现在是 350 条, 加 4 条 MISRA data-flow = **354**。

---

## 1. Coverity C/C++ Checker 完整列表 (按官方 checker ref 准确描述)

Coverity 2023.6.0 官方 C/C++ checker 28 个, 按类型分组 (Fathom 实现状态已标)。

> **这张表的读法**: "Fathom 现状"列写的是**代码里有没有这个东西** —— checker 类、sink family、
> 以及 IR/前端是不是支持它需要的形状。它**不是**检测率。检测率的事在 §7, 本文现在不给数。
> 子标题里的 "(N 个)"是本表的行数; 其中 1.5 / 1.6 两节在旧版本里的计数与表体不符, 本次按表体改正。

### 1.1 Memory 类 (5 个)

| Checker | CWE | 描述 (官方) | Fathom 现状 |
|---------|-----|------|-------------|
| **RESOURCE_LEAK** | 775/404/770 | "fails to guarantee release of system resources as soon as possible. An application that fails to release acquired resources can suffer performance degradation, crashes, denial of service, or the inability to successfully obtain a given resource." Quality (C/C++) + Security (Java) | ⚠ **PARTIAL** — R73 partial + R91-4 退役 hardcode; R118-3 把 ostream/pthread_mutex 族加进 sink family。仍缺 C++ 对象路径, 见 §5 |
| **USE_AFTER_FREE** | 416 | 释放后 use | ✅ **DONE** — R83 (FP 108→0); R163 加了 narrow 变体 (`UseAfterFreeNarrowChecker`) |
| **DOUBLE_FREE** | 415 | 重复 free | ✅ **DONE** — R5; R167b narrow 变体; R303 改成按**对象身份**比而不是按变量名 |
| **NULL_RETURNS** | 476 | "function may return null but the return value is dereferenced without a check" (the call site perspective) | ✅ **DONE** — `NullPtrDereferenceChecker`; R164 narrow 变体; R302 补了"地方"语义的 null 通道 |
| **FORWARD_NULL** | 476 | "finds errors that can result in program termination. finds many instances where a pointer or reference is checked against null on a path that has already dereferenced the pointer" | ⚠ **PARTIAL** — R88A reverse path 修; 家族级数字未在当前口径下复测 |

### 1.2 Integer / Arithmetic 类 (3 个)

| Checker | CWE | 描述 (官方) | Fathom 现状 |
|---------|-----|------|-------------|
| **INTEGER_OVERFLOW** | 190 | signed overflow (PLUS/MINUS/MUL) | ✅ **DONE** — R108-R111 (R111 LLONG_MAX+1); R125 修了 Z3 的 signed/unsigned 谓词; R460-24 生产版 + R166 narrow 版 |
| **OVERFLOW_BEFORE_WIDEN** | 190 | "narrow type arithmetic that overflows before being widened to a larger type" | ⚠ **PARTIAL** — R98 (R107 已填 type 精度) |
| **SIZEOF_MISMATCH** | 467/805 | "finds combinations of pointers and sizeof expressions that appear to be mismatched. e.g. memcpy(&obj, ptr, sizeof(ptr)) where sizeof(*ptr) was intended" | ⚠ **PARTIAL** — `SizeofMismatchChecker` (R118-1), CWE-467; **R311 实测召回 0%** (TP 0 / FN 54) —— 缺口在 IR: `sizeof(x)` 在翻译期被折成常量, 「被取 sizeof 的是指针」不在 IR 里 |

### 1.3 API Misuse / Bad Practice 类 (5 个)

| Checker | CWE | 描述 (官方) | Fathom 现状 |
|---------|-----|------|-------------|
| **MIXED_ENUMS** | 704 | "reports cases in which a symbol is treated as two different enum types in different places. In some cases, the symbol is explicitly declared to be an enum type. In others, the checker infers that a symbol that is declared only to have an integer type is effectively an enum" | ✅ **DONE** — `MixedEnumsChecker` (R134), CWE-704; 消费 `DeclarationTranslator` 打的 per-TacVar enum 标签 |
| **BAD_EQ** | 697 | "is a statistical checker that determines whether two objects of a given type should be compared with structural equality, such as using the Equals method, or referential equality, such as using the non-overloaded == operator" (C#/Java/Kotlin; C++ 通过模板) | ✅ **DONE** — `BadEqChecker` (R135), CWE-697; 与 MIXED_ENUMS 同源标签 |
| **NO_EFFECT** | 561/482 | "finds many instances of statements or expressions that do not accomplish anything, or statements that perform an action that is not the intended action. Usually, this checker is a quality checker" | ✅ **DONE** — R117 (`NoEffectChecker`) |
| **USELESS_CALL** | 561 | "identifies calls to functions that are considered useless because their return value is ignored and the function call has no other discernible effect, such as performing I/O. Such a defect usually indicates either that the programmer expected the call to modify existing data structures or to interact with the environment" | ✅ **DONE** — R117 (`UselessCallChecker`) |
| **UNUSED_VALUE** | 563/482 | "finds many instances of values that are assigned to variables but never used. For example, it can find places where a typographical or cut-and-paste error means that the wrong variable is being accessed. The analysis should never report a value as unused if it actually is used." | ✅ **DONE** — R117 (`UnusedValueChecker`) |

### 1.4 Concurrency / Lifetime 类 (3 个)

| Checker | CWE | 描述 (官方) | Fathom 现状 |
|---------|-----|------|-------------|
| **LOCK** | 764/667/820 | 锁顺序 / 反序 / 锁内异常未释放 | ⚠ **PARTIAL** — 两半都有了: `LockLeakChecker` (R136), CWE-667/832 = **锁泄漏 / 锁不平衡**; `LockOrderChecker` (R311), CWE-833 = **锁顺序 (AB-BA)**。仍未覆盖: 锁内异常未释放、跨函数的锁传递、三把锁以上的环 |
| **MISSING_RESTORE** | 671 | "signal handler that does not properly save and restore errno or other interruptible state" | ✅ **DONE** — `SignalHandlerErrnoChecker` (R137), CWE-696/758; **检测率未测** |
| **UNCAUGHT_EXCEPT** | 248/703 | C++ 异常未捕获 | ❌ **NOT DONE** — TAC builder C++ 侧弱, 异常路径没建模 |

### 1.5 Quality 类 (6 个)

| Checker | CWE | 描述 (官方) | Fathom 现状 |
|---------|-----|------|-------------|
| **DEADCODE** | 561 | "finds code that can never be reached due to branches whose condition will always evaluate exactly the same each time" | ✅ **DONE** — R117 (`DeadCodeChecker`) |
| **INFINITE_LOOP** | 835 | "finds many cases of loops or recursion that never terminate, usually resulting in a program hang. It finds infinite loops by identifying..." | ✅ **DONE** — R117-3a (`InfiniteLoopChecker`, pattern A+B); R118-7 Z3 精化已做 (FP 5→0) |
| **UNREACHABLE** | 561 | "reports many instances in which the control flow cannot reach certain areas of the code base. Unlike the DEADCODE checker, which finds code that can never be reached because of branches whose condition will always evaluate the same way" | ✅ **DONE** — R117 (`UnreachableChecker`) |
| **CHECKED_RETURN** | 252/754 | 未检查函数返回值 (尤其 fopen/malloc) | ✅ **DONE** — `UncheckedReturnChecker` (R84); R127 修 wide-string literal prefix, 让 `wchar_t_` 家族在 CWE-252 上 P/R 100% (该数字是旧整批口径下的, 当前未复测) |
| **UNINIT** | 457 | "finds many instances of variables that are used without being initialized. Stack variables do not have set values unless initialized. Using uninitialized variables can result in unpredictable behavior, crashes, and security holes." | ✅ **DONE** — R88D-3 field-sensitive; R174 FP 削减 |
| **UNINIT_CTOR** | 457 | ctor 写未初始化成员 (C++) | ❌ **NOT DONE** — TAC builder C++ 侧弱 |

### 1.6 Security Taint 类 (6 个)

| Checker | CWE | 描述 (官方) | Fathom 现状 |
|---------|-----|------|-------------|
| **OS_CMD_INJECTION** | 78 | system/popen/exec* 参数 tainted | ✅ **DONE** — R5 taint + R88A-1 ifstream sink; sink family 走 `taint.sinks` |
| **SQLI** | 89 | SQL injection | ✅ **DONE** — `TaintChecker` + `sql.sinks` |
| **PATH_MANIPULATION** | 22/23 | "detects many cases in which a filename or path is constructed unsafely. An attacker who has control over part of the filename or path might be able to maliciously alter the overall path and access, modify, or test the existence of critical and sensitive files." | ✅ **DONE** — `TaintChecker` + `file-path.sinks`; R289 补了 `CreateFile` 系 sink 之后 Windows 子族不再整族沉默 |
| **REGEX_INJECTION** | 624/625 | "finds vulnerabilities that occur when uncontrolled dynamic data is used as part of a regular expression. This might allow a malicious user to access all or part of the matched content or to alter the behavior of the program." (Java/Kotlin) | ⛔ **NOT APPLICABLE** — 官方实现覆盖 Java/Kotlin, 本引擎是 C/C++ |
| **REGEX_CONFUSION** | (无 CWE) | "finds cases where a developer who is unaware that a method or parameter takes a regular expression (regex) passes a string that contains special regex characters" (Java/Kotlin) | ⛔ **NOT APPLICABLE** — 同上 |
| **TAINTED_SCALAR** | 99/128/131 | "finds many instances where scalars (for example, integers) are not properly bounds-checked (sanitized) before being used as array or pointer indexes, loop boundaries, or function arguments. Scalars that are not sanitized are considered tainted." Quality + Security | ✅ **DONE** — `TaintedScalarChecker` (R124), CWE-129/805/121/122; array index + scalar-arg call 两类 sink; loop-bound 检测仍未做 |

### 1.7 Fathom 侧没有对标项的补充检查器 (3 个)

R270 那一轮清点出"零覆盖"的三类, 今天都有实现了。它们在对标的 28 个 checker 里没有对应项, 但它们是 Fathom 自己的覆盖面:

| Checker | CWE | 说明 | 状态 |
|---------|-----|------|------|
| `SizeofMismatchChecker` | 467 | `sizeof(pointer)` 与 `sizeof(*ptr)` 混用 | ✅ 有实现 (R118-1); **检测率未测** |
| `UnboundedRecursionChecker` | 674 | 无界递归 | ✅ 有实现 (R156); **检测率未测** |
| `DangerousFunctionChecker` | 676 | 危险函数使用 (与 CWE-242 同一组函数) | ✅ 有实现; **检测率未测** |

> **这三个的"检测率未测"是认真的**: 一个 checker 存在, 只说明有人写了它。
> 它在真实语料上到底报得准不准, 本文没有测量, 也不拿别的家族的数字顶替。

---

## 2. Coverity 工程能力 vs Fathom 工具链 gap

数据来源: `D:\wsl\tools\cov-analysis-linux64-2023.6.0\doc\en\cov_command_ref.html` + `cov_analysis_administration_guide.html`

Fathom 一列写的是当前代码里真实存在的 CLI 开关与类。

| 能力维度 | Coverity 命令/机制 | Fathom 对应 | Gap |
|---------|-------------|------------|-----|
| **build interceptor** | `cov-build` 拦截 compiler 捕获 compile_commands.json (gcc/clang/msvc) | 无。CLI 有 `--input` / `--include` 能一次给多个源文件, 但那是**源码级**输入, 不是编译期捕获 | 重大 — 真实项目必须用 build system 捕获所有 TU |
| **多种 capture mode** | Project/Source/Config/SCM 4 种 | 仍只有 source 级 (单次 `--input` + `--include`) | 重大 |
| **parser 配置 80+ flag** | `cov-emit` 80+ 编译选项 (encoding/MS extension/intrinsic) | 只用 Eclipse CDT 默认 (MS 扩展部分支持); CLI 暴露 `--target` / `--std` / `--define` / `--include` / `--frontend` / `--no-builtin-headers` 少数几项 | 中等 — MS inline asm / `__declspec` / intrinsic 缺 |
| **三档 aggressiveness** | low/medium/high (50-70% FP 升) | 单一 (R89-4 strict mode opt-in) | 小 — opt-in mode 已存在 |
| **build-system 无关 capture** | `cov-build` 兼容 make/cmake/ninja/MSBuild | 无 | 重大 |
| **library 标记** | `cov-make-library` 标记预编译代码 skip | ✗ 无 | 中等 |
| **output 后端** | HTML/JSON/SARIF/CSV/text/IDE 插件 | NDJSON + aggregate JSON + **SARIF** (R122, `SarifEmitter` + `OutputBackend`, `--format`) | 中等 — SARIF 已补齐; HTML/CSV/IDE 后端仍缺 |
| **Connect server / stream** | stream/component/owner/triage (Web) | 无 (CLI-only) | 重大 — 企业部署需要 |
| **Compliance 报告** | MISRA-C/MISRA-C++/AUTOSAR/CERT/OWASP/CWE/Hyundai/PCI-DSS 集成 | CWE 跨家报告 + **MISRA C++:2023**: 350 条 AST 规则、174 条 AST→段号映射、179 个已知段、4 条 data-flow 规则 (data-flow 侧 R306/R307 已接进扫描入口; AST 侧仍只在 `fathom-style`) | 中等 — MISRA 这块补了一大截; AUTOSAR / CERT / OWASP / PCI-DSS 仍无 |
| **CVE 库匹配 (Sigma)** | 已知不安全库 / CVE 自动关联 | ✗ 无 | 重大 — 公司级需要 (已降级为外围, 见 §5) |
| **diff 增量分析** | `--diff` 只分析 diff 文件 | ✅ R123: `--changed-since` / `--baseline` (`DiffHelper` + `BaselineFilter`) | 持平 |
| **自定义 checker SDK** | C++ 写 checker, 调 `COVERITY_ERROR` | Java 写 checker (R5+) | 中等 — C++ SDK 更高效, 但 Java 够用 |
| **IDE 集成** | cov-run-desktop (Eclipse/VS/IntelliJ) | ✗ 无 | 中等 — 企业部署场景 |
| **CI/CD 集成** | cov Jenkins plugin / GitHub Actions | 手写 shell 脚本 | 中等 |
| **triage / owner 路由** | 自动按 file 路径 + SCM 分配 owner | ✗ 无 | 中等 |
| **多语言** | C/C++/Java/JS/Go/Python/Ruby/C# 等 15+ | 只有 C/C++ (hello-java-sast 单独) | 中等 — 但已分项目隔离 |
| **multi-CPU 并行** | build/analyze 内置 ForkJoinPool | ✅ R113 三档并行 (`--parallel` / `--dfa-parallel` / `--solver-parallel` / `--bb-parallel`) | 持平 |
| **encoding 处理** | 80+ 编码 (SHIFT-JIS/EUC-JP/...) | UTF-8 + 基础 CDT encoding | 重大 — 中文 / 日文编码项目漏 |

---

## 3. Fathom 强项 (Coverity 也没完全做好)

对标工具是闭源的, 所以这一列**只能写结构性的差异, 不能写数字**。Fathom 自己的数字也不再在本表给 —— 见 §7。

| 维度 | 现状 | 对标工具对比 |
|-----|------|---------------|
| 跨函数常量传播 (R91) | ✅ 4-round long-term project 完成 (R91-1..4); R126 之后由 `allVersionsOf` 补齐了 SSA 版本追踪 | 同样有这类能力, 但闭源, 不可逐条核对 |
| Z3-based reverse taint walker (R90) | ✅ 通用、checker-agnostic; R125 修过 Z3 的 signed/unsigned 谓词, R394 之后无符号回绕**按设计沉默** | 内部实现不可见; Fathom 这块是公开可审的 |
| 65-family hardcode 退役 (R91-4) | ✅ general-purpose pipeline | 闭源, 不能确认 |
| 工程化 CLI (R113) | ✅ `fathom-scan` + UUID RuleId + YAML + NDJSON + SARIF + parallel pipeline + `--cache` / `--reverse-validate` / `--context-k` / `--cha-dispatch` / `--member-dispatch` | 学习曲线与部署成本不同; Fathom 是开源友好的 |
| 端到端测试 (R115) | ✅ real Juliet + test 文件 lock metric | 内部 QA, 不能直接对比 |
| Entry-point union (R114) | ✅ 解决了 CLI "0 findings" 跑不出来的问题 | 默认就支持, 但 Fathom 这块做到位 |
| **R117 code-quality 6 checker** | ✅ 全 done (DEADCODE / UNREACHABLE / INFINITE_LOOP / UNUSED_VALUE / USELESS_CALL / NO_EFFECT) | 这些 checker 的 reference impl, Fathom 是 native 重新实现 |
| **域敏感 (R301)** | ✅ 摘要 (被调方对自己) 与绑定 (调用方对某次调用) 分开 ⇒ 两个调用方同一个 helper 得到不同结论, 发现落在调用方 | 成熟商业工具都有, 但结论归属策略不同 |
| **指向分析 + 空指针"地方"语义 (R302)** | ✅ `NullPlaces`: 地方 = 变量槽 / 聚合成员 / 数组单元; "从持有 null 的地方读出来值是 null" | 成熟商业工具都有; Fathom 的规则是公开的 |
| **重复释放按对象身份 (R303)** | ✅ 对象身份 = (作用域, 指令序号); "不知道"不算答案 | — |
| **规则命名的单一真相源 (R304)** | ✅ 规则 id 不带 CWE / 轮次前缀; CWE 映射来自 `RuleDef.primaryCwe` | — |
| **包按能力域重整 (R305)** | ✅ `checkers` 拆 7 个能力域子包, 框架不再依赖 `checkers` | — |
| **MISRA data-flow 规则配置化 (R306)** | ✅ 4 条规则由两份配置驱动, 段号经 `RuleIdMapper`; 探测器与规则 id 解耦 (R306 收尾) | 商业工具把 MISRA 做成现成 profile, Fathom 是可改的配置 |
| **MISRA data-flow 规则可达 (R307)** | ✅ 每条规则一个类 + public 无参构造 ⇒ 扫描入口实例化得出来; `--standard misra-cpp-2023` / `--rule` 能选中; 默认扫描逐字节不变 | 同上 —— 但 Fathom 的 profile 是**可改的配置**, 不是现成档 |
| **发现的归属 (R308)** | ✅ 每条发现都带规则的 UUID (语料抽样: 没有规则 id 的发现 270 → 0); 归属由**产出它的检查器**决定 (类 → 规则, 一一对应) | 参考商业工具把 ruleId 当契约用 (基线 / 抑制 / 分流); Fathom 现在也是 |
| **归属精确到探测器 (R309)** | ✅ 规则由**产出发现的探测器**决定 (声明接管 > 探测器所属类 > 规则名 > 弱点兜底); 用户可在 YAML 里用 `checker_id` 接管内建探测器 (语料抽样: 缺陷集逐条相同, 97 条换了归属) | 参考商业工具按 ruleId 做基线 / 抑制; Fathom 的 ruleId 现在**唯一对应一条规则**, 不再靠 CWE 猜 |

---

## 4. 已完成里程碑 (R117 → R309)

### 4.1 R117 code-quality 6 checker (2026-07-27)

| Item | 对标对应 | 状态 | 验证 |
|------|-------------|------|------|
| **R117-DEADCODE** | DEADCODE | ✅ DONE | BFS+glue label whitelist, 13/13 CodeQuality tests pass |
| **R117-UNREACHABLE** | UNREACHABLE | ✅ DONE | predecessor-empty blocks + after-terminator |
| **R117-INFINITE_LOOP** | INFINITE_LOOP (pattern) | ✅ DONE (R117-3a) | pattern A (Branch const truthy) + pattern B (Goto header for(;;)) |
| **R117-INFINITE_LOOP Z3 精化** | INFINITE_LOOP (Z3) | ✅ DONE (R118-7) | FP 5→0; R34/R108 的 Z3 基础上做 bounded-loop proof |
| **R117-UNUSED_VALUE** | UNUSED_VALUE | ✅ DONE | per-fn "is used?" map + VOID_LIKE skip |
| **R117-USELESS_CALL** | USELESS_CALL | ✅ DONE | free(NULL)/free(0) + duplicate calls |
| **R117-NO_EFFECT** | NO_EFFECT | ✅ DONE | self-assign (name) + UnaryOp/BinaryOp identity + cast same type |

**R117 doc**: `fathom-dfa/docs/R117-CODE-QUALITY-CHECKERS-2026-07-27.md`

### 4.2 R118-R129 (本文件旧版本已记录的部分)

| Item | 状态 | 备注 |
|------|------|------|
| R118-1 SIZEOF_MISMATCH | ✅ DONE | `SizeofMismatchChecker`, CWE-467 |
| R118-2 BAD_ALLOC_STRLEN | ✅ DONE | `BadAllocStrlenChecker`, CWE-131/467 |
| R118-7 INFINITE_LOOP Z3 | ✅ DONE | FP 5→0 |
| R119-1 FREE 检测扩展到 resource 家族 | ✅ DONE | `resource.alloc` / `resource.free` 走 sink family |
| R122 SARIF 输出 | ✅ DONE | `OutputBackend` SPI + `SarifEmitter`, `--format` |
| R123 diff 增量 + baseline | ✅ DONE | `--changed-since` / `--baseline` |
| R124 TAINTED_SCALAR | ✅ DONE | `TaintedScalarChecker` + `taint.scalar-sinks` |
| R125 Z3 unsigned overflow 谓词 | ✅ DONE | 按 dest 的 signedness 选谓词 |
| R126 alias-based taint propagation | ✅ DONE | `addressOfVariableFromOperand` + `allVersionsOf` |
| R127 wide-string literal prefix | ✅ DONE | 25 行 tokenizer 改动 |
| R128 移除 Juliet 专用 hardcode | ✅ DONE | `JULIET_VOID_HELPERS` 退场, 改成按返回类型判定 |
| R129 declarator pointer/array wrap | ✅ DONE | `void *foo()` 落成 `TacType.Pointer(Void)` |
| R134 MIXED_ENUMS | ✅ DONE | `MixedEnumsChecker`, CWE-704 |
| R135 BAD_EQ | ✅ DONE | `BadEqChecker`, CWE-697 |
| R136 LOCK-IMBALANCE | ✅ DONE (范围有限) | `LockLeakChecker`, CWE-667/832; **不是锁顺序** |
| R137 MISSING_RESTORE | ✅ DONE | `SignalHandlerErrnoChecker`, CWE-696/758 |

### 4.3 R130-R312 能力里程碑 (按主题, 不是逐 round)

| 主题 | 代表轮次 | 落点 |
|------|---------|------|
| AST / style 规则体系 | R270-R276, R297, R310 | 350 条 AST 规则, 174 条 MISRA 段号映射, 179 个已知段; R297 把两条重复 style 规则合成一条; **R310 把 350 条 AST 规则接进扫描入口** (`--ast-rules`, 默认关, 默认扫描逐字节不变) |
| C++ 对象模型 | R236-R248, R257 | 类 / 继承 / 析构 / 聚合初始化进入 TAC; 成员派发 (R262, R299) |
| 跨过程 taint 与容器 | R271-R276, R281, R295, R297 | 容器元素 / 路径 taint; R281 发现成员调用在 TAC 里有**两种**下降级 |
| 引用与结构体按值 | R282, R285 | 引用绑定在 TAC 里落成拷贝 ⇒ 靠**作用域**分三种形状; 结构体按值跨 TU 靠成员步路径 |
| 全局 / 作用域语义 | R279, R283, R296 | `global#name` 与 `static:<file>#name` 两套作用域键; 文件作用域由前端标记, 不是分析侧重建 |
| 分配器 / 释放一致性 | R291, R293, R303 | 释放按**对象身份**比, 不按变量名 |
| 能力矩阵与用例集 | R270, R272-R274, R301 | 漏洞类 × 分析能力的组合矩阵; 探针形状固化成 mini-case 集 |
| 指向分析与空指针 | R302 | `NullPlaces`: 地方语义的 null 通道 |
| 规则与探测器解耦 | R304, R306, R307 | 规则 id 不带 CWE 前缀; CWE 映射单一真相源; MISRA data-flow 配置化并接进扫描入口; `Checker.detectorId()` 接缝 |
| 工程重整 | R305, R306 | `checkers` 按能力域拆 7 个子包; 框架不再依赖 `checkers` |
| 发现的归属 | R308, R309, **R312** | 规则 id 是契约 (基线 / 抑制 / 分流都按它); 归属由**产出发现的探测器**决定, 弱点名只作兜底; **R312 把引擎自己那张「checker id → 弱点 token」的表删了** —— 那是规则注册表的第二份拷贝, 现在发现一律带**探测器 id** |
| 并发 / 锁 | **R311** | 锁家族的另一半: `LockOrderChecker` (CWE-833, AB-BA), 移植自 Plumb 的 `DeadlockChecker`; R136 的是锁泄漏 / 不平衡 |
| 能力的家族级测量 | **R311** | P0 四项测完: CWE-674 / CWE-676 / CWE-242 **P/R 100%**; CWE-467 **0%** (缺口在 IR); 锁顺序**自写用例 7/7** (语料里没有 AB-BA 形状) |

> 逐 round 的文档在 `fathom-dfa/docs/R1xx-*.md` (R100-R156) 与 `docs/R1xx-*.md` (R161-R312)。

---

## 5. 待实现项现状 (按 P0→P1→P2→P3 排序)

> **这张表的读法**: 状态列写的是**代码里有没有这个东西**。"有 checker"和"能力被测量过"是两回事 ——
> 凡标着"检测率未测"的, 都意味着还没有一次能站得住的测量说它报得准不准。§6 写清每一项
> 的"done"是一次什么样的测量。

| Item | 对标对应 | 状态 | 代码依据 | 缺什么 |
|------|-------------|------|----------|--------|
| **SIZEOF_MISMATCH** | SIZEOF_MISMATCH | ⚠ **PARTIAL** | `SizeofMismatchChecker` (R118-1), CWE-467 | **已测 (R311): TP 0 / FP 0 / FN 54 / TN 54 —— 召回 0%**。缺口在 **IR**, 不在检查器: `sizeof(x)` 在翻译期被折成常量, 「被取 sizeof 的是指针」这件事根本不在 IR 里 (`malloc(sizeof(p))` 与 `malloc(8)` 是同一个常量)。修法是加一条 `TacInstruction.SizeofPointer` |
| **MIXED_ENUMS** | MIXED_ENUMS | ✅ **DONE** | `MixedEnumsChecker` (R134), CWE-704 | 检测率未测 |
| **BAD_EQ** | BAD_EQ | ✅ **DONE** | `BadEqChecker` (R135), CWE-697 | 检测率未测 |
| **BAD_ALLOC_STRLEN** | BAD_ALLOC_STRLEN | ✅ **DONE** | `BadAllocStrlenChecker` (R118-2), CWE-131/467 | 检测率未测 |
| **TAINTED_SCALAR** | TAINTED_SCALAR | ✅ **DONE** | `TaintedScalarChecker` (R124), CWE-129/805/121/122 | loop-bound 检测未做; 检测率未测 |
| **MISSING_RESTORE** | MISSING_RESTORE | ✅ **DONE** | `SignalHandlerErrnoChecker` (R137), CWE-696/758 | 检测率未测 |
| **SARIF-OUTPUT** | SARIF | ✅ **DONE** | R122: `SarifEmitter` + `OutputBackend`, `--format` | — |
| **DIFF-INCREMENTAL** | `--diff` | ✅ **DONE** | R123: `DiffHelper` + `BaselineFilter`, `--changed-since` / `--baseline` | — |
| **LOCK** | LOCK | ⚠ **PARTIAL** | `LockLeakChecker` (R136), CWE-667/832 = 锁泄漏 / 锁不平衡; `LockOrderChecker` (R311), CWE-833 = 锁顺序 (AB-BA) | 锁顺序那一半**已补上并测过** (自写用例 7/7; 语料里没有 AB-BA 形状 ⇒ 家族侧只能给「不误报」)。仍未覆盖: 锁内异常未释放、跨函数的锁传递、三把锁以上的环 |
| **RESOURCE_LEAK_OSTREAM** | RESOURCE_LEAK | ⚠ **PARTIAL** | 无专用 checker; `MemoryLeakChecker` 经 `resource.alloc` / `resource.free` family 覆盖 pthread_mutex 与 stdio 家族 | **C++ 对象路径没覆盖**: `std::ofstream` 的构造侧在 TAC 里落成占位名, 引擎看不到 alloc。真正的修复要 C++ class registry / 类型求解器 (R119-2 已回退) |
| **MISRA-SUBSET** | MISRA-C / MISRA-C++ | ⚠ **PARTIAL** | data-flow 侧 4 条规则, 配置驱动 (R306) 且**已接进扫描入口** (R307: `--standard misra-cpp-2023` 或 `--rule`, 默认关闭); AST 侧 350 条**也已接进扫描入口** (R310: `--ast-rules`, 默认关闭), 174 条 AST→段号映射, 179 个已知段 | **179 个段的覆盖已清点 (R311)**: AST+data-flow 都有 **3** (4.1.3 / 6.8.1 / 11.6.2), 只有 AST **117**, 只有 data-flow **1** (0.3.2), **两者都没有 58**。剩下的是「报得准不准」: 各条规则在家族级的检测率未测 |
| **ENCODING-EXT** | encoding 80+ options | ❌ **NOT DONE** | CLI 无编码选项 (`--target` / `--std` / `--define` 只管语言侧) | GBK / SHIFT-JIS / EUC-JP 等 |
| **REGEX_INJECTION** | REGEX_INJECTION | ⛔ **NOT APPLICABLE** | — | 官方实现覆盖 Java/Kotlin, 本引擎是 C/C++ |
| **REGEX_CONFUSION** | REGEX_CONFUSION | ⛔ **NOT APPLICABLE** | — | 同上 |
| **SIGMA (CVE 库匹配)** | Sigma | ⛔ **OUT OF SCOPE** | — | 用户 2026-07-28 降级为外围, 不再是 R 主线 |
| **BUILD-CAPTURE** | `cov-build` | ⛔ **OUT OF SCOPE** | — | 同上 |
| **CONNECT-SERVER** | Connect | ⛔ **OUT OF SCOPE** | — | 同上 |

### 5.1 附带发现: 一份死配置

`fathom-rules/src/main/resources/default-rules.properties` (269 行, 10 个 `taint` / `flow` / `style` 块, 70 个 key/value) **没有任何 Java 读它** —— 它的头注释指名的 `RuleSetLoader` 这个类在仓库里不存在。它是死资源。

两个后果:

1. 它的 10 个块里的 sink 列表是引擎**实际不读**的第二份拷贝。改 sink 列表必须同时改
   `fathom-dfa/src/main/resources/sink-families.properties` (引擎真正读的那份) 和这份死配置,
   否则两边会各说各话。
2. 引擎真正读的 classpath 资源只有 7 组: `sink-families.properties` / `suppressions.properties` /
   `ast-standards.properties` / `misra-cpp-2023-standards.properties` / `misra-cpp-2023/*.properties` /
   `ast-rule-catalog.txt` / `ast-rule-soundness.properties`。排查"为什么这条规则没跑"时, 先看这 7 组。

---

## 6. 实施计划 (R307 之后)

旧的 §6 是 R118-R123 的排期表, 那些项要么做完了, 要么被降级了。下面按**今天真正剩下的东西**重排。

每一项的 "done" 都写成一个**测量**, 不是一个类 —— 一个类存在只说明有人写了它。

### P0 —— 把已实现但未测的能力测出来

**R311 把这四项都做掉了** (详见 `docs/R311-LOCK-ORDER-AND-P0-MEASUREMENT-2026-12-17.md`)。
"done 的定义" 那一列保留, 右边加一列**实测结果**。

| # | 项 | done 的定义 | 实测 (R311) |
|---|----|------------|------------|
| 1 | **`SizeofMismatchChecker` (CWE-467)** | 在跑得动的 Juliet 家族上做一次带**旧侧对照**的测量: 新侧该报的报出来, 旧侧在该用上失败; 给出 P/R 两个数 | **TP 0 / FP 0 / FN 54 / TN 54 —— 召回 0%**。缺口在 **IR**: `sizeof` 在翻译期被折成常量, 「被取 sizeof 的是指针」不在 IR 里 ⇒ 修法是加一条 `TacInstruction.SizeofPointer`, **不是**改检查器 |
| 2 | **`UnboundedRecursionChecker` (CWE-674)** | 同上。这个 checker 的"硬上限识别"需要一条专门的用例, 不能只靠家族 | **TP 2 / FP 0 / FN 0 / TN 2 —— P/R 100%**。能力早就够格, 缺的是**规则** ⇒ 已补 `UNBOUNDED_RECURSION` (没有规则的检查器, 扫描入口根本不会实例化它) |
| 3 | **`DangerousFunctionChecker` (CWE-676)** | 同上。它跟 CWE-242 共用一组函数, 两个 CWE 的计数要分开报, 不要合并 | **CWE-676: TP 18 / FP 0 / FN 0 / TN 18; CWE-242: TP 18 / FP 0 / FN 0 / TN 18** —— **分开报**。这一组发现原先**根本不报规则 id** (引擎按 kind 兜底成 `fathom:PATH`), 现在名字匹配组说 `fathom:CWE-242`、流抽取组说 `fathom:CWE-676` |
| 4 | **LOCK 的另一半: 锁顺序** | 一组自写用例: 两个函数以**相反顺序**拿两把锁 ⇒ 必须报出; 单函数内顺序一致的对照组必须沉默; 再在跑得动的家族上给一次测量。**"锁泄漏"不算这一项** —— 那是 R136 已经做完的另一件事 | **自写用例 7/7**; 家族侧只能给「不误报」—— 语料里**没有 AB-BA 的形状** (锁家族 CWE-667 说的是锁**不平衡**), 那不是缺口, 是这个家族答不了这个问题 |

⇒ P0 四项**已清空**。下一轮该动的是 P1。

### P1 —— 把"接上了但没验证"的东西验证一遍

| # | 项 | done 的定义 |
|---|----|------------|
| 5 | **R307 的 MISRA data-flow 规则** | 🔶 **部分 done (R307)**: "接得上"已验完 —— `--standard misra-cpp-2023` 端到端退出码 0, 报告里出现 `MISRACPP_0_3_2` / `MISRACPP_4_1_3` / `MISRACPP_11_6_2`, 被顶替的内建规则不再出现; **旧侧对照失败** (`unknown flag: --standard`), 默认扫描两侧逐字节相同。**剩下的是**: 4 条规则各自"报什么、不报什么"还没有家族级的说法 (实测见 §6.5) |
| 6 | **MISRA 覆盖面的清点** | 179 个已知段里, 哪些段有对应 AST 规则、哪些有 data-flow 规则、哪些两者都没有 —— 一张表。没有这张表就说不清"还差多少" | ✅ **done (R311)**: AST+data-flow 都有 **3** (4.1.3 / 6.8.1 / 11.6.2), 只有 AST **117**, 只有 data-flow **1** (0.3.2), **两者都没有 58** |
| 7 | **域敏感 (R301) / 指向分析 (R302) / 重复释放 (R303) 的家族级数字** | 这三条能力有自写用例 (能力矩阵的格), 但没有家族级的测量。done 是各自在跑得动的家族上一次带旧侧对照的测量 |
| 8 | **RESOURCE_LEAK_OSTREAM 的 C++ 对象路径** | 一个 `std::ofstream` 不 close 的用例必须报出 (今天它**不**报 —— 构造侧在 TAC 里是占位名), 一个 close 了的对照组必须沉默。依赖 C++ class registry / 类型求解器 |

### 6.5 R307 的实测 (MISRA data-flow 规则可达)

测量形状: 旧侧 = HEAD (`4bc8177`) 的引擎与 runner 编进**新侧那棵树**的副本; 新侧 = 工作树。
逐文件的 runner 级扫描 (整目录扫描不是稳定量具 —— TAC 并行降级让同一侧跑两遍得到不同的发现集合)。

| 测量 | 旧侧 | 新侧 |
|---|---|---|
| `MisraFlowRuleWiringTest` (3 条) | **0/3** (`TaintRuleChecker has no no-argument constructor` / `duplicate checker id: MisraCpp_0_3_2`) | **3/3** |
| `MisraStandardCliTest` (7 条) | **1/7** (`unknown flag: --standard` / `unknown rule: MISRACPP_4_1_3`) | **7/7** |
| 默认扫描 (20 个 Juliet 家族, 每家族 1 个文件) | 520 行 | **逐字节相同**, sha256 `48119B82EEFF6C82131BF2102E9D48B19A22827E741E524AF9654109B2DF744C` |
| 默认扫描 (新侧跑两遍) | — | 逐字节相同 ⇒ 量具稳定 |
| `--standard misra-cpp-2023` | 退出码 1 (旗标不存在) | 退出码 0, 报 `MISRACPP_0_3_2` / `MISRACPP_4_1_3` / `MISRACPP_11_6_2` |

**没做的**: 4 条规则各自"报什么、不报什么"没有逐家族的刻画 —— 这是 P1-5 剩下的那半。
**没跑的**: 整批 Juliet (当前协议不跑); MISRA AST 侧的 350 条 (它们还没接进扫描入口, 跑不了)。

### P2 —— 剩下的工程能力

| # | 项 | done 的定义 |
|---|----|------------|
| 9 | **ENCODING-EXT** | 一份带编码的源码 (GBK 或 SHIFT-JIS) 能被正确解析, 并且有一个断言它不再被误判成乱码标识符的用例 |
| 10 | **输出后端补齐** | CSV / HTML。SARIF 已有, 这两项是消费端最常要的 |

### P3 —— 保持 OUT OF SCOPE

SIGMA / BUILD-CAPTURE / CONNECT-SERVER 三项按 2026-07-28 的用户反馈降级为外围工程, 代码保留但
不进 R 主线。除非用户重新提起, 否则不改状态。

### 明确**不做**的事

- 不改 runner 来让数字好看。runner 一改, 解析就变了, 连不跑 taint checker 的家族也会动 —— 这种
  改动要单独一轮、单独出数 (R288 的教训)。
- 不把"class 存在"写成"能力已覆盖"。§5 里每一处"检测率未测"都保留到它被测掉为止。
- 不把旧整批口径的 P/R 数字搬进当前文档。跨口径的数字不能相加。

---

## 7. 每 round 验证标准 (2026-12 起协议)

旧的 §7 要求每个 round 保持整套 Juliet 家族基线零失败 (当时写作 35 个家族全过)。那条标准
已经不执行了 —— 项目现在**不整批跑 Juliet**。下面是当前协议, 逐条都有它要防的那个错误。

每个 R round 必须:

1. **主证据 = 自写用例**。覆盖跨过程 (含跨文件)、域敏感、指向分析、流敏感、跨文件这几类形状。
   语料只做补充, 不做主证据。
2. **必须有旧侧对照**。新用例拿到 HEAD 引擎上跑, 旧侧必须在那几条"应该报"的用例上**失败** ——
   新侧全绿**不证明**新代码起了作用, 可能只是钉住了旧行为。
3. **语料只跑原理上会动的家族**。改动挂在哪个 checker, 就只跑挂了它的 driver; 其余明确写
   **"未跑"**, 并声明本轮数字与早期整批口径**不可比**。两侧的家族集合不同就不能合并成一个总数。
4. **归属是桶级的, 不是文件级的**。一个家族桶共用一个 `FindingReporter`, `countFile` 按 finding
   落在哪个**函数名**上, 去匹配桶的 bad / good 名。于是:
   - 一条落在 **bad 名**函数上的 finding ⇒ **整个桶**的文件都算 true positive;
   - 一条落在 **good 名**函数上的 finding ⇒ **整个桶**都算 false positive。
   一个 C++ 类桶一个 flow 有四种拼法 (`83a` / `83_bad` / `83_goodB2G` / `83_goodG2B`), 所以
   **一条引擎检测 = 4 行 runner 级 TP**。报数时两个数都要说: "N 个桶, 每桶 1 条 finding" 是
   引擎级的真相, "N × 4 个文件" 是 runner 级的数字。
5. **只含 good 入口的文件不是漏报**。runner 按家族的 bad 名给它计分, 引擎**正确沉默**也会进
   "bad missed" 列表 —— 那是计分假象, 不是引擎的漏。
6. **`w32` 不是平台底噪**。基线上 CWE-134 的 820 个 `w32` 文件里有 678 个是报出来的 (那一族的
   sink 是标准的 `vsnprintf`)。`w32` 单列成自己的列, **不扣**。
7. **改了 runner 就要单独测 runner**。runner 改动单独一轮、单独出数, 不许跟引擎改动捆在一起
   打包发布。
8. **换测量 harness 要先验口径**。旧侧必须先复现上一轮的数字, 逐位相同, 才能让新侧出数
   (R289 的教训)。并发构建会抽走 class 文件 —— 快照 class 目录 + 每 driver 一个 JVM + 旧侧
   overlay 压基线资源, 别 `mvn clean`。
9. **每个新 checker 至少 5 个单测**。
10. **不引入对语料专用的 hardcode** (R89+ 原则)。
11. **不引入对 TAC builder 的硬依赖** (R86 / R88A / R107 的教训 —— TAC 准确性是基础)。
12. **改的是归属 ⇒ 判据是缺陷集, 不是逐字节相同** (R308)。报告里的 `ruleId` / `ruleName` 会变;
    不变的是缺陷 (条数 / 消息 / 位置)。R308 的语料 A/B 就是这么做的: 480 条缺陷两侧**逐条相同**
    (sha256 相同), 而"没有规则 id 的发现"从 270 降到 0。

13. **弱点名不是规则名** (R309)。同一弱点上可以有两条规则 (详细 / narrow), 所以 `fathom:CWE-XXX` 不能用来挑规则 —— 归属由**产出发现的探测器**决定。用户声明的规则可以用 `checker_id` 接管探测器。测量口径不变: 缺陷集逐条相同, 归属单独报 (R309 的语料抽样: 40 个文件 / 1173 条缺陷两侧逐条相同, 97 条换了归属 —— **全量语料没跑**, 与前几轮的全量口径不可比)。

14. **发现也不带弱点名** (R312)。引擎自己那张「checker id → 弱点 token」的表是规则注册表的**第二份拷贝**, 删了: 一条发现说的是**哪个探测器看到了它**, 弱点在**规则**上。判据: 报告里的 `ruleId` 是**规则的 UUID**, 所以报告**逐字节不变**; 被数的那一组发现用 **producer** 过滤 (而不是名字), 于是两侧**条数逐条相同**、期望值一个都不用改 (R312 的探针: 九个场景, 两侧条数 4/4/4/4/1、3、6、4、1 全同, 变的只有名字)。

### 7.1 计时与噪声底

交替取最小值的计时法在这台机器上, 对一个 0.35 分钟的 driver 有大约 **±6%** 的底噪 —— 这是量出来的,
不是估的 (R297 在一个只跑 `UninitializedReadChecker` 的 driver 上量到 +6.4%, 那一轮改的类根本没
在那条路径上执行)。所以: 效果小于底噪时说"**测不出差别**", 不要把噪声印成一个百分比。

---

## 8. 总结

| 维度 | 现状 (R312) | 诚实的缺口 |
|-----|----------------|-----------|
| Security checker (CWE 190/191/369/476/416/415/78/89/22) | 强。污点走 source/sink family; R301 域敏感、R302 指向分析 + 地方语义、R303 重复释放按对象身份都已接上 | 这些能力的**家族级检测率**在当前协议下没有建立过 (R311 只测了 P0 那三项) |
| Code quality (DEADCODE/UNREACHABLE/INFINITE_LOOP/UNUSED/NO_EFFECT/USELESS) | ✅ R117 全 done; R118-7 Z3 精化也做了 | — |
| API misuse (SIZEOF_MISMATCH/MIXED_ENUMS/BAD_EQ) | MIXED_ENUMS / BAD_EQ DONE; SIZEOF_MISMATCH **部分** (R311 实测召回 0%) | SIZEOF_MISMATCH 的缺口在 IR (`sizeof` 在翻译期被折成常量) ⇒ 要加 `TacInstruction.SizeofPointer`; MIXED_ENUMS / BAD_EQ 的检测率仍未测 |
| Memory (BAD_ALLOC_STRLEN / RESOURCE_LEAK_OSTREAM) | BAD_ALLOC_STRLEN DONE; RESOURCE_LEAK 只覆盖 pthread_mutex 与 stdio 家族 | **C++ 对象路径** (ofstream 等) 未覆盖, 卡在 C++ class registry / 类型求解器 |
| Concurrency (LOCK/MISSING_RESTORE) | MISSING_RESTORE DONE; LOCK 两半都有 (R136 锁泄漏/不平衡 + R311 锁顺序 AB-BA, CWE-833) | 锁顺序之外的形状: 锁内异常未释放、跨函数的锁传递、三把锁以上的环 |
| Compliance (MISRA C++:2023) | 350 条 AST 规则 (R310 已接进扫描入口) + 174 条 AST→段号映射 + 179 个已知段 + 4 条 data-flow 规则 (R306/R307 已接进扫描入口) | 缺的**不是"能不能报", 是"报得准不准"没有测量**; 179 段的覆盖**已清点 (R311)**: 两者都有 3 / 只有 AST 117 / 只有 data-flow 1 / **都没有 58** |
| 工程能力 (SARIF/Diff/并行/输出后端) | SARIF (R122)、diff 增量 (R123)、三档并行 (R113) 都有 | HTML/CSV 后端缺; build 级捕获与 Connect server 缺, 且已被降级为外围 |

**R312 后的对标覆盖**: 28 个对标 checker 里 —— **20 个有完整实现**, **4 个部分实现**
(RESOURCE_LEAK / FORWARD_NULL / OVERFLOW_BEFORE_WIDEN / LOCK), **2 个未实现**
(UNCAUGHT_EXCEPT / UNINIT_CTOR), **2 个不适用** (REGEX_INJECTION / REGEX_CONFUSION, 官方实现
只覆盖 Java/Kotlin)。

**"有实现"不等于"测过", 但 R311 之后不再是一片空白**: §6 的 P0 四项都测了 ——
CWE-674 / CWE-676 / CWE-242 **P/R 100%**, CWE-467 **0%** (缺口在 IR),
锁顺序 **自写用例 7/7** (语料里没有 AB-BA 形状)。
本文**只给这三个家族**的 P/R 数字; 其余的检测率仍然没复测过, 别把它们当结论引用。

**R310-R312 把三件"接上了但没人看见"的事接上了**: 350 条 AST 规则进了扫描入口
(R310)、P0 四项测了 (R311)、引擎自己那张「checker id → 弱点 token」的表删了 (R312
—— 那是规则注册表的第二份拷贝, 发现现在一律带**探测器 id**)。

**下一轮该做什么**:

1. **§6 的 P1-5 剩下的那半**: MISRA data-flow 规则**接得上**已经验完 (§6.5), 但"每条规则报什么"
   还没有逐家族的说法 —— 接着测它。
2. **§6 的 P1-7**: 域敏感 (R301) / 指向分析 (R302) / 重复释放 (R303) 各自在跑得动的家族上
   做一次带旧侧对照的测量。
3. **CWE-467 的实现**: 它现在是一个**明确的 IR 缺口**, 不是"还没测" ⇒ 该加
   `TacInstruction.SizeofPointer` 了。
4. **不要在测之前扩面**。扩面会稀释测量, 而当前最缺的就是测量。
