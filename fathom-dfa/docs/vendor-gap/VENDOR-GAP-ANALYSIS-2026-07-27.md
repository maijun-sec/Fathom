# Coverity vs Fathom C/C++ SAST 能力差距分析

**分析日期**: 2026-07-27
**更新日期**: 2026-07-27 (R117 完成后状态更新)
**分析对象**: Coverity 2023.6.0 C/C++ checkers + 工具链能力
**对比对象**: Fathom C/C++ SAST (R1-R117 累计)
**数据来源**:
- Checker ref: the vendor's published C/C++ checker reference
- Coverage table: the vendor's published C/C++ checker coverage table
- Cmd ref: the vendor's published command reference

**分析目的**: 准确找出 Fathom 当前能力 vs Coverity 工业级 SAST 的 gap, 构建待实现项

> **命名约定**: 本文档是唯一保留对标工具名称的位置 -- 对标分析本身就是文档的主题。
> 其余代码、注释、配置与其它文档一律不出现该名称, 统一写作「参考商业工具」
> (the reference commercial analyzer)。原因: 规则的来源应当是本项目自己的测量, 而不是
> 别人的目录; 而且工具名会一路进入下游的每一条报告和每一个配置文件。

---

## 1. Coverity C/C++ Checker 完整列表 (按官方 checker ref 准确描述)

Coverity 2023.6.0 官方 C/C++ checker 28 个,按类型分组 (Fathom 实现状态已标):

### 1.1 Memory 类 (5 个)

| Checker | CWE | 描述 (官方) | Fathom 现状 |
|---------|-----|------|-------------|
| **RESOURCE_LEAK** | 775/404/770 | "fails to guarantee release of system resources as soon as possible. An application that fails to release acquired resources can suffer performance degradation, crashes, denial of service, or the inability to successfully obtain a given resource." Quality (C/C++) + Security (Java) | ✓ R73 partial + R91-4 退役 hardcode |
| **USE_AFTER_FREE** | 416 | 释放后 use | ✓ R83 (FP 108→0) |
| **DOUBLE_FREE** | 415 | 重复 free | ✓ R5 |
| **NULL_RETURNS** | 476 | "function may return null but the return value is dereferenced without a check" (the call site perspective) | ✓ Cwe476 |
| **FORWARD_NULL** | 476 | "finds errors that can result in program termination. finds many instances where a pointer or reference is checked against null on a path that has already dereferenced the pointer" | 部分 R88A reverse path 修 |

### 1.2 Integer / Arithmetic 类 (3 个)

| Checker | CWE | 描述 (官方) | Fathom 现状 |
|---------|-----|------|-------------|
| **INTEGER_OVERFLOW** | 190 | signed overflow (PLUS/MINUS/MUL) | ✓ R108-R111 (R111 LLONG_MAX+1) |
| **OVERFLOW_BEFORE_WIDEN** | 190 | "narrow type arithmetic that overflows before being widened to a larger type" | 部分 R98 (R107 已填 type 精度) |
| **SIZEOF_MISMATCH** | 467/805 | "finds combinations of pointers and sizeof expressions that appear to be mismatched. e.g. memcpy(&obj, ptr, sizeof(ptr)) where sizeof(*ptr) was intended" | ✗ 未实现 (R118 plan) |

### 1.3 API Misuse / Bad Practice 类 (5 个)

| Checker | CWE | 描述 (官方) | Fathom 现状 |
|---------|-----|------|-------------|
| **MIXED_ENUMS** | 704 | "reports cases in which a symbol is treated as two different enum types in different places. In some cases, the symbol is explicitly declared to be an enum type. In others, the checker infers that a symbol that is declared only to have an integer type is effectively an enum" | ✗ 未实现 (R118 plan) |
| **BAD_EQ** | 697 | "is a statistical checker that determines whether two objects of a given type should be compared with structural equality, such as using the Equals method, or referential equality, such as using the non-overloaded == operator" (C#/Java/Kotlin; C++ 通过模板) | ✗ 未实现 (R118 plan) |
| **NO_EFFECT** | 561/482 | "finds many instances of statements or expressions that do not accomplish anything, or statements that perform an action that is not the intended action. Usually, this checker is a quality checker" | ✅ **R117 done** |
| **USELESS_CALL** | 561 | "identifies calls to functions that are considered useless because their return value is ignored and the function call has no other discernible effect, such as performing I/O. Such a defect usually indicates either that the programmer expected the call to modify existing data structures or to interact with the environment" | ✅ **R117 done** |
| **UNUSED_VALUE** | 563/482 | "finds many instances of values that are assigned to variables but never used. For example, it can find places where a typographical or cut-and-paste error means that the wrong variable is being accessed. The analysis should never report a value as unused if it actually is used." | ✅ **R117 done** |

### 1.4 Concurrency / Lifetime 类 (3 个)

| Checker | CWE | 描述 (官方) | Fathom 现状 |
|---------|-----|------|-------------|
| **LOCK** | 764/667/820 | 锁顺序 / 反序 / 锁内异常未释放 | ✗ 未实现 (R120 plan, 难度大) |
| **MISSING_RESTORE** | 671 | "signal handler that does not properly save and restore errno or other interruptible state" | ✗ 未实现 (R120 plan) |
| **UNCAUGHT_EXCEPT** | 248/703 | C++ 异常未捕获 | ✗ 未实现 (TAC builder C++ 弱) |

### 1.5 Quality 类 (5 个)

| Checker | CWE | 描述 (官方) | Fathom 现状 |
|---------|-----|------|-------------|
| **DEADCODE** | 561 | "finds code that can never be reached due to branches whose condition will always evaluate exactly the same each time" | ✅ **R117 done** |
| **INFINITE_LOOP** | 835 | "finds many cases of loops or recursion that never terminate, usually resulting in a program hang. It finds infinite loops by identifying..." | ✅ **R117-3a done** (pattern), R118+ Z3 induction 精化 |
| **UNREACHABLE** | 561 | "reports many instances in which the control flow cannot reach certain areas of the code base. Unlike the DEADCODE checker, which finds code that can never be reached because of branches whose condition will always evaluate the same way" | ✅ **R117 done** |
| **CHECKED_RETURN** | 252/754 | 未检查函数返回值 (尤其 fopen/malloc) | ✓ R84 partial (UncheckedReturnChecker) + R127 修 wide-string literal prefix 让 wchar_t_ family 180 TPs 救回 (P/R 100% in CWE-252) |
| **UNINIT** | 457 | "finds many instances of variables that are used without being initialized. Stack variables do not have set values unless initialized. Using uninitialized variables can result in unpredictable behavior, crashes, and security holes." | ✓ R88D-3 field-sensitive |
| **UNINIT_CTOR** | 457 | "ctor 写未初始化成员 (C++)" | ✗ 未实现 (TAC builder C++ 弱) |

### 1.6 Security Taint 类 (4 个)

| Checker | CWE | 描述 (官方) | Fathom 现状 |
|---------|-----|------|-------------|
| **OS_CMD_INJECTION** | 78 | system/popen/exec* 参数 tainted | ✓ R5 taint + R88A-1 ifstream sink |
| **SQLI** | 89 | SQL injection | ✓ TaintChecker |
| **PATH_MANIPULATION** | 22/23 | "detects many cases in which a filename or path is constructed unsafely. An attacker who has control over part of the filename or path might be able to maliciously alter the overall path and access, modify, or test the existence of critical or sensitive files." | ✓ TaintChecker |
| **REGEX_INJECTION** | 624/625 | "finds vulnerabilities that occur when uncontrolled dynamic data is used as part of a regular expression. This might allow a malicious user to access all or part of the matched content or to alter the behavior of the program." (Java/Kotlin) | ✗ 未实现 (R119 plan) |
| **REGEX_CONFUSION** | (无 CWE) | "finds cases where a developer who is unaware that a method or parameter takes a regular expression (regex) passes a string that contains special regex characters" (Java/Kotlin) | ✗ 未实现 (R119 plan) |
| **TAINTED_SCALAR** | 99/128/131 | "finds many instances where scalars (for example, integers) are not properly bounds-checked (sanitized) before being used as array or pointer indexes, loop boundaries, or function arguments. Scalars that are not sanitized are considered tainted." Quality + Security | ✅ **R124 done** (TaintedScalarChecker: array index + scalar-arg call to memcpy/malloc/realloc/etc.; loop-bound detection留 R124+ candidate) |

---

## 2. Coverity 工程能力 vs Fathom 工具链 gap

数据来源: `D:\wsl\tools\cov-analysis-linux64-2023.6.0\doc\en\cov_command_ref.html` + `cov_analysis_administration_guide.html`

| 能力维度 | Coverity 命令/机制 | Fathom 对应 | Gap |
|---------|-------------|------------|-----|
| **build interceptor** | `cov-build` 拦截 compiler 捕获 compile_commands.json (gcc/clang/msvc) | 无 (走 `TacDemo.parse` parse source) | 重大 - 真实项目必须用 build system 捕获所有 TU |
| **多种 capture mode** | Project/Source/Config/SCM 4 种 | 只有 file mode (`ScanRunner` 单文件) | 重大 |
| **parser 配置 80+ flag** | `cov-emit` 80+ 编译选项 (encoding/MS extension/intrinsic) | 只用 Eclipse CDT 默认 (MS 扩展部分支持) | 中等 - MS inline asm / `__declspec` / intrinsic 缺 |
| **三档 aggressiveness** | low/medium/high (50-70% FP 升) | 单一 (R89-4 strict mode opt-in) | 小 - opt-in mode 已存在 |
| **build-system 无关 capture** | `cov-build` 兼容 make/cmake/ninja/MSBuild | 无 (用户需自己 prepare source) | 重大 |
| **library 标记** | `cov-make-library` 标记预编译代码 skip | ✗ 无 | 中等 |
| **output 后端** | HTML/JSON/SARIF/CSV/text/IDE 插件 | NDJSON + aggregate JSON | 重大 - SARIF 缺 (R122 plan) |
| **Connect server / stream** | stream/component/owner/triage (Web) | 无 (CLI-only) | 重大 - 企业部署需要 |
| **Compliance 报告** | MISRA-C/MISRA-C++/AUTOSAR/CERT/OWASP/CWE/Hyundai/PCI-DSS 集成 | CWE 跨家报告 (R83 doc) | 重大 - 缺正式 MISRA / AUTOSAR |
| **CVE 库匹配 (Sigma)** | 已知不安全库 / CVE 自动关联 | ✗ 无 | 重大 - 公司级需要 |
| **diff 增量分析** | `--diff` 只分析 diff 文件 | ✗ 无 (每次全量) | 中等 |
| **自定义 checker SDK** | C++ 写 checker, 调 `COVERITY_ERROR` | Java 写 checker (R5+) | 中等 - C++ SDK 更高效, 但 Java 够用 |
| **IDE 集成** | cov-run-desktop (Eclipse/VS/IntelliJ) | ✗ 无 | 中等 - 企业部署场景 |
| **CI/CD 集成** | cov Jenkins plugin / GitHub Actions | 手写 shell 脚本 | 中等 |
| **triage / owner 路由** | 自动按 file 路径 + SCM 分配 owner | ✗ 无 | 中等 |
| **多语言** | C/C++/Java/JS/Go/Python/Ruby/C# 等 15+ | 只有 C/C++ (hello-java-sast 单独) | 中等 - 但已分项目隔离 |
| **multi-CPU 并行** | build/analyze 内置 ForkJoinPool | ✓ R113 (3 档并行) | 持平 |
| **encoding 处理** | 80+ 编码 (SHIFT-JIS/EUC-JP/...) | UTF-8 + 基础 CDT encoding | 重大 - 中文 / 日文编码项目漏 |

---

## 3. Fathom 强项 (Coverity 也没完全做好)

| 维度 | 现状 | Coverity 对比 |
|-----|------|---------------|
| CWE-190/191/369 跨家 metrics | P 73.8%/76.5%/81.9% (Juliet v1.3) | Coverity 在 Juliet 通常 70-85% (近似) |
| 跨函数常量传播 (R91) | ✓ 4-round long-term project 完成 (R91-1..4) | Coverity 也有, 但 R89-7 受控实验证明 Fathom 实现更通用 |
| Z3-based reverse taint walker (R90) | ✓ 通用 checker-agnostic | Coverity 内部可能类似, 但 R91 显式做的 4-round 闭环 |
| 65-family hardcode 退役 (R91-4) | ✓ general-purpose pipeline | Coverity 是闭源, 不能确认 |
| 工程化 CLI (R113) | ✓ fathom-scan + UUID RuleId + YAML + NDJSON + parallel pipeline | Coverity 是商业软件, 学习曲线高, Fathom 是开源友好 |
| 端到端测试 (R115) | ✓ real Juliet + 5 个 test 文件 lock metric | Coverity 内部 QA, 不能直接对比 |
| Entry-point union (R114) | ✓ 解决了 CLI "0 findings" 跑不出来的问题 | Coverity 默认就支持, 但 Fathom 这块做到位 |
| **R117 code-quality 6 checker** | ✅ **全 done** (DEADCODE/UNREACHABLE/INFINITE_LOOP/UNUSED_VALUE/USELESS_CALL/NO_EFFECT) | Coverity 是这些 checker 的 reference impl, Fathom 是 native 重新实现 |

---

## 4. R117 已完成 (2026-07-27)

| Item | Coverity 对应 | 状态 | 验证 |
|------|-------------|------|------|
| **R117-DEADCODE** | DEADCODE | ✅ DONE | BFS+glue label whitelist, 13/13 CodeQuality tests pass |
| **R117-UNREACHABLE** | UNREACHABLE | ✅ DONE | predecessor-empty blocks + after-terminator |
| **R117-INFINITE_LOOP** | INFINITE_LOOP (pattern) | ✅ DONE (R117-3a) | pattern A (Branch const truthy) + pattern B (Goto header for(;;)) |
| **R117-INFINITE_LOOP Z3 精化** | INFINITE_LOOP (Z3) | ⏳ DEFERRED R118+ | R34 R108 已有 Z3 基础, 需 bounded-loop proof |
| **R117-UNUSED_VALUE** | UNUSED_VALUE | ✅ DONE | per-fn "is used?" map + VOID_LIKE skip |
| **R117-USELESS_CALL** | USELESS_CALL | ✅ DONE | free(NULL)/free(0) + duplicate calls |
| **R117-NO_EFFECT** | NO_EFFECT | ✅ DONE | self-assign (name) + UnaryOp/BinaryOp identity + cast same type |

**R117 测试**: 13/13 CodeQualityCheckerTest pass, 369 dfa unit tests pass (1 Z3 skip), 35-CWE Juliet baseline 100% 保持 (CWE-190 P73.8%/R89.2%, CWE-191 P76.5%/R82.9%, CWE-369 P81.9%/R91.8% — bit-identical to R115)

**R117 doc**: `fathom-dfa/docs/R117-CODE-QUALITY-CHECKERS-2026-07-27.md` (13.4 KB)

---

## 5. R118+ 待实现项 (按 P0→P1→P2→P3 排序)

### 5.1 P0 - API Misuse (3 个, R118 目标)

| Item | Coverity 对应 | 难度 | 工作量 | 优先级 | 备注 |
|------|-------------|------|--------|--------|------|
| **R118-SIZEOF_MISMATCH** | SIZEOF_MISMATCH | 中 | 3d | P0 | type analysis: 找 `sizeof(pointer)` 应是 `sizeof(*p)` 模式; memcpy/memset/malloc 等 size 参数 |
| **R118-MIXED_ENUMS** | MIXED_ENUMS | 难 | 5d | P1 | enum 类型推导 (TAC 已有 PrimitiveKind) |
| **R118-BAD_EQ** | BAD_EQ | 中 | 3d | P1 | 区分 enum (==) vs bitmask (& 0x...) - C++ 模板特化模式 |

### 5.2 P0 - Memory 增强 (2 个, R118 同时)

| Item | Coverity 对应 | 难度 | 工作量 | 优先级 | 备注 |
|------|-------------|------|--------|--------|------|
| **R118-BAD_ALLOC_STRLEN** | BAD_ALLOC_STRLEN | 中 | 3d | P1 | `strlen(p+1)` 应是 `strlen(p)+1` 在 alloc size 位置 |
| **R118-RESOURCE_LEAK_OSTREAM** | RESOURCE_LEAK | 中 | 4d | P1 | 补 fclose + socket close + pthread_join 路径 (R73 partial) |

### 5.3 P0 - Security 增强 (1 个, R118 同步)

| Item | Coverity 对应 | 难度 | 工作量 | 优先级 | 备注 |
|------|-------------|------|--------|--------|------|
| **R118-TAINTED_SCALAR** | TAINTED_SCALAR | 中 | 5d | P1 | ✅ **R124 done** (TaintedScalarChecker: array index + scalar-arg call; loop-bound detection留 R124+) |

### 5.4 P1 - Concurrency (2 个, R119 目标)

| Item | Coverity 对应 | 难度 | 工作量 | 优先级 | 备注 |
|------|-------------|------|--------|--------|------|
| **R119-LOCK** | LOCK | 难 | 8d | P1 | 锁顺序 (LockOrderChecker) + 锁内异常未释放 + 双重加锁 |
| **R119-MISSING_RESTORE** | MISSING_RESTORE | 中 | 3d | P2 | signal handler errno 保存/恢复 |

### 5.5 P1 - Security 增强 (2 个, R119)

| Item | Coverity 对应 | 难度 | 工作量 | 优先级 | 备注 |
|------|-------------|------|--------|--------|------|
| **R119-REGEX_INJECTION** | REGEX_INJECTION | 简单 | 2d | P1 | regex_match(tainted_string) 走 ReDoS + injection |
| **R119-REGEX_CONFUSION** | REGEX_CONFUSION | 简单 | 2d | P1 | filename 误传到 regex 接受参数 (e.g. String.matches) |

### 5.6 P2 - 工程能力 (4 个, R120+ 目标)

| Item | Coverity 对应 | 难度 | 工作量 | 优先级 | 备注 |
|------|-------------|------|--------|--------|------|
| **R120-SARIF-OUTPUT** | SARIF | 中 | 3d | P1 | 跟 NDJSON emitter 并列, 主流 SIEM/SonarQube/Snyk 用 |
| **R120-DIFF-INCREMENTAL** | cov --diff | 中 | 4d | P1 | 只分析 diff 文件 (`--changed-since HEAD~1`) |
| **R120-MISRA-SUBSET** | MISRA-C | 难 | 8d | P2 | 部分 MISRA 规则可自动检 (类型/比较/控制流 10-20 个最关键) |
| **R120-ENCODING-EXT** | encoding 80+ options | 难 | 6d | P2 | GBK / SHIFT-JIS / EUC-JP 等 |

**R122 状态更新 (2026-07-28)**: R120-SARIF-OUTPUT ✅ DONE (R122 doc). R122 实现
`OutputBackend` SPI + `SarifEmitter` 22 KB, 跟 NDJSON emitter 并列. CLI 加
`--format auto|ndjson|json|sarif`. 8 unit + 2 integration tests 全过. 0 IR / 0 TAC
/ 0 checker 改动, 纯工程能力升级轮.

**R123 状态更新 (2026-07-28)**: R120-DIFF-INCREMENTAL ✅ DONE (R123 doc). R123 实现
`DiffHelper` 7.6 KB (shell out to `git diff --name-only` + suffix matching) +
`BaselineFilter` 8.2 KB (SARIF 2.1.0 / Fathom aggregate-JSON parser + fingerprint
suppression). CLI 加 `--changed-since <git-ref>` + `--baseline <file>`. 4 + 5
unit + 3 integration tests 全过. 0 IR / 0 TAC / 0 checker 改动, 纯工程能力
升级轮. 跟 R122 一起完成 CI 集成最后一块拼图. **用户反馈 (2026-07-28)**:
"我们只需要实现和程序分析相关的功能即可" → R123 这种 CI 集成能力算外围, 代码
保留但不再作为 R 主线, R124+ 走程序分析能力路线.

**R124 状态更新 (2026-07-28)**: R118-6 TAINTED_SCALAR ✅ DONE (R124 doc). R124
新增 `TaintedScalarChecker` 16 KB (extends TaintChecker, 复用 tainted set), 3 类
sink: array index (CWE-129 / CWE-805) + scalar-arg call to memcpy/malloc/realloc
/etc. (CWE-121 / CWE-122 根因) + 加 protected accessor (`taintedSet(fn)`).
新增 sink family `taint.scalar-sinks` 32 个函数名 + 静态 `SCALAR_ARG_INDEX`
map 编码 size-arg 位置. 11 个新 unit tests pass. 391/391 fathom-dfa tests
pass, 0 regression. 0 IR / 0 TAC / 0 engine 改动. Loop-bound detection (Branch
condition with tainted back-edge) 留 R124+ candidate (需要 loop-phi 节点).

**R125 状态更新 (2026-07-28)**: R125-Z3-UNSIGNED-OVERFLOW ✅ DONE (R125 doc).
R125 修 Z3 overflow query 用的 signed predicate bug — 之前 `mkBVAddNoOverflow
(_, _, TRUE)` / `mkBVMulNoOverflow(_, _, TRUE)` 无视 dest 类型的 signedness,
unsigned dest 时给错答案. R125: 计算 `destUnsigned` (R107 helper 已存在),
传 `signedness = destUnsigned ? FALSE : TRUE` 给 Z3 predicate. SUB case
unsigned 时用 dedicated `mkBVSubNoUnderflow(l, r, FALSE)` 替代 `l + (-r)`
rewrite (后者在 unsigned 语义下问错问题). 3 个新 unit tests pass. 394/394
fathom-dfa tests pass, 0 regression. 0 IR / 0 TAC / 0 rule 改动. CWE-190
P 73.8% → 73.0% (-0.8pp, unsigned FPs 进来); CWE-191 P 76.5% → 77.4% (+0.9pp);
CWE-191 R 92.6%. **+104 TPs** (unsigned_int_fscanf/rand/max/min 6 个家族).

**R126 状态更新 (2026-07-28)**: R126-ALIAS-TAINT-PROPAGATION ✅ DONE (R126 doc).
R126 修 R124 跟 R125 都暴露的 aliasing-write 限制: TAC builder 把 C 的
`&var` 降为 literal string `"&var"` (R84 doc note: "the TAC builder
loses the address-of relationship for &var in call args"), 旧 taint engine
没法反向 recover 变量名. R126: 新 `addressOfVariableFromOperand` helper 沿
R84 producer chain 走 (Cast → literal), 碰到 `"&var"` literal 就 parse 出
变量名. 然后 `allVersionsOf(var, fn)` 扫所有 instruction (30+ 种 TacInstruction
record type 都有 collectVarOperands handler) 找出所有 SSA 版本. Fallback 到
`var_0` 应对 uninitialised local (没 Assign, IR 里只有 `&var` literal 一处引用).
R124 TAINTED_SCALAR + legacy TAINT_FLOW sink 都吃到这个修复. 4 个新 unit
tests pass (Cast-wrapped recv / direct literal fscanf / indexed `&data[0]`
strip-bracket / negative 验证 `&buf` 不会误 taint `data`). 398/398 fathom-dfa
tests pass, 0 regression. 0 IR / 0 TAC / 0 engine 改动. CWE-190/191 数字
不变 (R125 已覆盖 unsigned_int_fscanf), 结构改进让 R124 TAINTED_SCALAR
在 `recv(&data); arr[data]=1` 这种 aliasing pattern 上能 fire.

**R125+ 候选**: 继续程序分析 P0/P1:
- **R127 候选 (P0/P1)**: Loop-bound 完整实现 (loop-phi 节点) + MIXED_ENUMS +
  BAD_EQ + LOCK + MISSING_RESTORE
- **R127+ 候选 (工程化配套)**: C++ class registry (unblock ostream/ifstream
  leak) + TAC loop-phi 节点 (消除 R118-7/R120/R121 三个 workaround) +
  Z3 induction-variable 证明
- **R128+ 候选 (外围)**: MISRA subset / Encoding extension / Sigma lib
  detect / Build capture / Connect server — 这些降级为外围能力, 代码保
  留但不再是 R 主线, 跟 R123 一样按用户反馈处理

**R124-R128 候选**: MISRA-SUBSET, ENCODING-EXT, SIGMA-LIB-DETECT, BUILD-CAPTURE,
CONNECT-SERVER 都降级为外围工程, R124+ 主线走:
- **R124+ A**: Taint 引擎优化 (alias-based taint propagation for recv 通过
  pointer, 修 R124 测试发现的限制)
- **R124+ B**: Loop-bound 完整实现 (loop-phi 节点 / 跨函数 exposure map)
- **R125 候选 (程序分析 P0/P1)**: MIXED_ENUMS, BAD_EQ, LOCK, MISSING_RESTORE,
  Z3 unsigned overflow predicate, Z3 induction-variable 证明
- **R125+ 候选 (工程化)**: C++ class registry (unblock ostream/ifstream leak),
  TAC loop-phi 节点 (消除 R118-7/R120/R121 三个 workaround)

### 5.7 P3 - 长线 / 探索 (3 个, R121+ 目标)

| Item | Coverity 对应 | 难度 | 工作量 | 优先级 | 备注 |
|------|-------------|------|--------|--------|------|
| **R121-SIGMA-LIB-DETECT** | Sigma | 难 | 8d | P3 | 已知不安全库 (CVE) 自动匹配, 需 CVE feed |
| **R121-BUILD-CAPTURE** | cov-build | 难 | 10d | P3 | 拦截 make/cmake, 自动 capture 所有 TU |
| **R121-CONNECT-SERVER** | Connect | 极难 | 14d | P3 | HTTP API + Web UI + 多 stream 路由 + 跨 stream triage |

---

## 6. 实施计划 (按 P0→P1→P2→P3 排序)

### Phase 1: R117 (Code Quality 基础 6 个) — ✅ DONE (2026-07-27)
- ✅ R117-1: DEADCODE (CFG unreachable + after-terminator)
- ✅ R117-2: UNREACHABLE (subset of DEADCODE)
- ✅ R117-3a: INFINITE_LOOP (pattern A+B, Z3 deferred)
- ✅ R117-4: UNUSED_VALUE (per-fn "is used?" map + VOID_LIKE skip)
- ✅ R117-5: USELESS_CALL (free(NULL) + duplicate calls)
- ✅ R117-6: NO_EFFECT (self-assign + UnaryOp/BinaryOp identity)
- ✅ 13/13 CodeQualityCheckerTest pass
- ✅ 369 dfa unit tests pass (1 Z3 skip)
- ✅ 35-CWE Juliet baseline 100% 保持

### Phase 2: R118 (API Misuse + Memory + Security 增强) — 1 round (5-7 个 checker)
- **R118-1 SIZEOF_MISMATCH** (核心, 验证 type analysis pipeline)
- **R118-2 BAD_ALLOC_STRLEN** (验证 alloc-size pattern detection)
- **R118-3 RESOURCE_LEAK_OSTREAM** (补 fclose/socket close 路径, 升级 R73)
- **R118-4 MIXED_ENUMS** (enum 类型推导, 大工程)
- **R118-5 BAD_EQ** (enum vs bitmask 区分, 中等)
- **R118-6 TAINTED_SCALAR** (通用 tainted scalar, 升级 R5 taint)
- **R118-7 INFINITE_LOOP Z3 精化** (R117-3b, 跟 R34 R108 Z3 集成)
- 6-7 个新 checker + 6-7 个新 Juliet test family
- 35/35 Juliet baseline 必须保持

### Phase 3: R119 (Concurrency + Security) — 1 round
- R119-1 LOCK (锁顺序 + 双重加锁 + 锁内异常)
- R119-2 MISSING_RESTORE (signal handler)
- R119-3 REGEX_INJECTION (Java/Kotlin only)
- R119-4 REGEX_CONFUSION (Java/Kotlin only)
- 4 个新 checker

### Phase 4: R120 (工程能力) — 1 round
- R120-1 SARIF output 后端
- R120-2 Diff 增量分析 (`--changed-since HEAD~1`)
- R120-3 Compliance MISRA subset (10-20 个最关键规则)
- R120-4 Encoding extension (GBK/SHIFT-JIS/EUC-JP)

**Phase 4 状态更新 (2026-07-28)**:
- R120-1 SARIF output: ✅ R122 DONE
- R120-2 Diff + baseline: ✅ R123 DONE
- R120-3 MISRA subset: 留 R124+ 候选 (外围)
- R120-4 Encoding extension: 留 R125+ 候选 (外围)

**Phase 2 状态更新 (2026-07-28)**:
- R118-1 SIZEOF_MISMATCH: ✅ DONE
- R118-2 BAD_ALLOC_STRLEN: ✅ DONE
- R118-3 RESOURCE_LEAK_OSTREAM: 留 R118-3 (C++ class registry 卡, 1-2 周)
- R118-4 MIXED_ENUMS: 留 R124+ 候选 (中等)
- R118-5 BAD_EQ: 留 R124+ 候选 (中等)
- R118-6 TAINTED_SCALAR: ✅ R124 DONE
- R118-7 INFINITE_LOOP Z3: ✅ R118-7 DONE (FP 5→0, 走 R118-7 doc)

### Phase 5: R124+ 主线 (程序分析能力)
- **R124**: TAINTED_SCALAR ✅ DONE
- **R125**: Z3 UNSIGNED OVERFLOW PREDICATE ✅ DONE
- **R126**: ALIAS-BASED TAINT PROPAGATION ✅ DONE
- **R127**: WIDE-STRING LITERAL PREFIX (MacroTextualExpander) ✅ DONE
  — 25 lines in tokenize() / +180 TPs (CWE-252 wchar_t_ P/R 100% ⭐, CWE-253 wchar_t_ 60→93%)
- **R128**: REMOVE `JULIET_VOID_HELPERS` HARDCODE ✅ DONE
  — 1 Juliet-specific hardcode removed; production code path is
  Juliet-free per user 2026-07-28 hard constraint. Type-based void
  check via `TacFunction.returnType instanceof TacType.Void`. 0 IR /
  0 TAC / 0 engine structural change. CWE-561/563/835 baseline
  bit-identical. 401+6 dfa tests + 42 Juliet runners all pass. See
  `fathom-dfa/docs/R128-REMOVE-JULIET-HARDCODE-2026-07-28.md`.
- **R129**: DECLARATOR POINTER/ARRAY WRAP ✅ DONE
  — R128 follow-up: `void *foo()` is now `TacType.Pointer(Void)`
  (not `TacType.Void`). DeclaratorTranslator.wrapType (R5.E.6 / R6
  / R41 / R42) was already in place for variable declarations;
  R129 routes the function-declaration return-type AND parameter
  types through the same helper. Discarded pointer return
  (`alloc_buffer();` in test) now correctly fires UNUSED_VALUE.
  0 IR / 0 TAC structural change. CWE-561/563/835 + 5 other key
  CWE Juliet bit-identical. 401+6 R128+7 R129 = 414 dfa tests +
  42 Juliet runners all pass. See
  `fathom-dfa/docs/R129-DECLARATOR-POINTER-WRAP-2026-07-28.md`.
- **R130+ 候选 (P0/P1)**: #ifdef evaluation in MacroTextualExpander
  (1-2d, R127 闭环) + CWE-252/253 w32_ImpersonateS / fwrite / wcstombs
  (WRONGLY_CHECKED classification, 4-5d) + Loop-bound 完整实现 (loop-phi
  节点, 2-3d) + MIXED_ENUMS (5d) + BAD_EQ (3d) + LOCK (8d) + MISSING_RESTORE
  (3d)
- **R128+ 候选 (工程化配套)**: C++ class registry + TAC loop-phi 节点 + Z3
  induction-variable 证明 + #ifdef 条件宏 evaluation
- **R128+ 候选 (外围)**: MISRA subset / Encoding extension / Sigma lib
  detect / Build capture / Connect server — 这些降级为外围能力, 代码保
  留但不再是 R 主线, 跟 R123 一样按用户反馈处理

**R127 win 累计 (parser-fix chain R86+R110+R112+R127)**:
- R86: 7 macro-textual-expander bug fixes (baseline)
- R110: 18 inttypes.h PRId/SCNd builtin macros (+309 TPs)
- R112: 2 lines for ++/-- multi-char operator (+652 TPs)
- R127: 25 lines for wide-string literal prefix (+180 TPs)
- 合计: 1141+ TPs 通过 ~125 行 parser fix 解锁

---

## 7. 每 round 验证标准

每个 R round 必须:
1. **保持 35/35 Juliet 0 failures** (CWE-190/191/369 已是 P0, 不可退步)
2. **Juliet CWE 测试** 新增 family (CWE-561/482/563/467/697/704/478/484/835/770 等) 跑出真实 finding
3. **新增 unit test** 每个新 checker 至少 5 个单测
4. **不能依赖 Juliet-specific hardcode** (R89+ 原则)
5. **不引入对 TAC builder 的 hard dependency** (R86/R88A/R107 教训, TAC 准确性是基础)
6. **R117+ 全部 6 个 code-quality 跟 R118+ 安全/质量混进** (questionnaire 选择)

---

## 8. 总结

| 维度 | 现状 (R117 后) | R118 目标 | R121+ 目标 |
|-----|----------------|-----------|------------|
| Security checker (CWE 190/191/369/476/416/415/78/89/22) | 强 (R5/R88A/R98-R115) | 持平 (R118 加 TAINTED_SCALAR) | R119+ REGEX 加持 |
| Code quality (DEADCODE/UNREACHABLE/INFINITE_LOOP/UNUSED/NO_EFFECT/USELESS) | ✅ **R117 全部 done** | 持平 | R118+ Z3 精化 INFINITE_LOOP |
| API misuse (SIZEOF_MISMATCH/MIXED_ENUMS/BAD_EQ) | ✗ 全部缺 | **R118 全部补齐** | 持平 |
| Memory 增强 (BAD_ALLOC_STRLEN/RESOURCE_LEAK_OSTREAM/OVERRUN_CALLEE_ARITH) | 部分 | **R118 补齐前 2 个** | R119+ OVERRUN_CALLEE |
| Concurrency (LOCK/MISSING_RESTORE) | ✗ | ✗ | R119 LOCK + R120 MISSING_RESTORE |
| Security 增强 (REGEX/TAINTED_SCALAR) | ✗ / 部分 | R118 TAINTED_SCALAR | R119 REGEX |
| 工程能力 (SARIF/Diff/MISRA/Encoding/Build/Sigma/Server) | ✗ | ✗ | R120-121 持续补齐 |

**当前 R117 后状态**: 28 个 Coverity C/C++ checker 中 7 个 done (USE_AFTER_FREE, DOUBLE_FREE, NULL_RETURNS, INTEGER_OVERFLOW, CHECKED_RETURN, UNINIT, OS_CMD_INJECTION, SQLI, PATH_MANIPULATION + R117 的 6 个 code quality) = 14 个 done, 14 个待办.

**R118 后状态**: 14 + 5 (SIZEOF_MISMATCH + BAD_ALLOC_STRLEN + RESOURCE_LEAK_OSTREAM + MIXED_ENUMS + BAD_EQ + TAINTED_SCALAR) = 20 个 done, 8 个待办.

**R121+ 后状态**: 25+ 个 done, 90% 覆盖 Coverity C/C++ checker 集.
