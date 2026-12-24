# Juliet 全量误报容忍下的 SAST 优化方案

> 本文档基于 5 项并行扫描（Juliet 全量目录、testcasesupport 内容、
> TacBuilder 集成点、Cooddy 误报消减 10 法、Z3 可用性）综合得出。
> 目标：把 `fathom-dfa` 当前 0 个 CWE 在 Juliet v1.3 上跑出有意义的
> TP/FP/FN 报告，**允许一定的 FP**（user explicit consent）。
>
> 关键约束：
> * **Z3 默认不在线**（本机无 z3-4.12.2.jar；`-Pz3` 才加载）。所有
>   checker 必须有 UNAVAILABLE 的保守路径——倾向于报，而不是漏。
> * `fathom-tac` 默认走 `getEmptyFilesProvider()`，Juliet 286/522 parse failed。
>   必须把 testcasesupport 路径接进 `ScannerInfo`。
> * 118 个 CWE 目录，~5 万个文件；按"可批量优化"优先级排。
> * 引擎 `AnnotationKind.name()` 全局唯一；跨 checker 共用 kind 抽到
>   `CommonKinds`。

---

## 1. 总优化策略

```
┌──────────────────────────────────────────────────────────────────┐
│  Stage A: 解析层 — 让 Juliet 文件能 parse                       │
│    A1  TacDemo.parseWithJulietSupport(...) 接受 includePath 列表│
│    A2  AbstractJulietTestRunner 在 parse 前 prepend 头+        │
│        把 testcasesupport 路径透给 TacDemo                    │
│    A3  跑全量 Juliet 收集 parseFail 改善                      │
├──────────────────────────────────────────────────────────────────┤
│  Stage B: 共享工具 — 提升所有 checker 的可达性                  │
│    B1  Cooddy SINK_CAN_BE_BEFORE_SOURCE 旗标在 SuspiciousPath  │
│        落地（PathFlags 已有 NONE + SINK_CAN_BE_BEFORE_SOURCE）│
│    B2  DfaState.hasSameAnnotationSource(kind1, kind2)：识别    │
│        同一 instruction 上 sink & source 是不是同一 origin    │
│    B3  CommonKinds 扩充 CHECK_UNREACHABLE_SINK 旗标语义        │
│        （已通过 CheckResult.Kind.UNAVAILABLE/SAT/UNSAT 覆盖）  │
├──────────────────────────────────────────────────────────────────┤
│  Stage C: 单 checker 优化 — R1 内存安全 + 高 ROI checker         │
│    C1  UseAfterFreeChecker  解析 + 优化                       │
│    C2  DoubleFreeChecker    解析 + 优化                       │
│    C3  MemoryLeakChecker    解析 + 优化                       │
│    C4  FormatStringChecker  (CWE-134) 增量                    │
│    C5  CommandInjectionChecker (CWE-78) 增量                  │
│    C6  PathTraversalChecker (CWE-22/23/36) 增量               │
│    C7  DangerousFunctionChecker (CWE-242/676) 纯 name-match   │
│    C8  IntegerOverflowChecker (CWE-190) 增量                  │
│    C9  DivideByZeroChecker (CWE-369) 增量                    │
│    C10 UncheckedReturnChecker (CWE-252) 增量                  │
│    C11 WeakCryptoChecker (CWE-327/338) + HardcodedCredential  │
│        (CWE-259) 简单模式                                     │
├──────────────────────────────────────────────────────────────────┤
│  Stage D: Juliet 跑通基线 + 落 RULES-TODO 后续阶段               │
│    D1  全量 CWE runner 跑出 TP/FP/FN 报告                      │
│    D2  per-checker 阈值：TP >= 50%, FP 不限上限（user 同意）  │
│    D3  文档汇总到 docs/JULIET-METRICS-ROUND-<N>.md            │
└──────────────────────────────────────────────────────────────────┘
```

## 2. Juliet 文件解析 — `TacDemo.parseWithJulietSupport`

修改文件：
- `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/TacDemo.java`：加 `parse(String, List<Path>)` 重载

策略：
- 沿用现有 `parse(String)`（向后兼容），新增 `parseWithJulietSupport(String source, List<Path> includePaths)`。
- 当 includePaths 非空时：
  1. `ScannerInfo(macros, includePaths.toArray(...))` —— 让 CDT 在 include 解析时能搜这些目录。
  2. `IncludeFileContentProvider.getSavedFilesProvider()` —— 替换 `getEmptyFilesProvider()`，让 CDT 能实际读文件。
- `AbstractJulietTestRunner.runOne/runFamily` 调用新重载，并自动 prepend `JULIET_SUPPORT`（`testcasesupport` 目录）。

预期收益：CWE416 parse failed 286/522 → 接近 0；其它 CWE 同理。

## 3. 解析失败兜底 — `JulietSupport.headerFor(filename)`

即便 include 路径接通了，仍可能因为：
* `testcases.h` 巨大（263,957 行）—— 解析时间爆炸，CDT 可能 OOM。
* main.cpp / main_linux.cpp 单文件 >25 万行——基本不可能 parse。
* 某些 CWE 文件 `#include "std_testcase.h"` 之外还引用大量 `w32_*` API，无 Win SDK → parse fail。

兜底：
* `AbstractJulietTestRunner.runOne` 已 try-catch `Throwable`，parseFail 计数正确。
* 大文件（main.cpp / testcases.h）— 在 `AbstractJulietTestRunner` 加 `MAX_FILE_SIZE` 阈值（默认 256 KB）跳过，避免单文件 hang。
* 单测函数在 `bad()/good()` 的局部函数体里，main 不会被调用；只需让 bad/good 本身能 parse。

## 4. 共享工具扩展

### 4.1 `hasSameAnnotationSource` — 误报消减 Technique 5

文件：`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/DfaState.java`

```java
/** True iff every source of sinkKind and every source of
 *  sourceKind in this state share at least one origin instruction.
 *  Used by the NPD / UAF checkers to suppress the classic "the
 *  null came from this deref" self-referential case. */
public boolean hasSameAnnotationSource(AnnotationKind sinkKind,
                                       AnnotationKind sourceKind) { ... }
```

调用方：NPD `initState` / UAF `initState` / DoubleFree `initState`。

### 4.2 `DfaChecker.notPropagatedThroughLoop` 默认打开

`AnnotationKind.Trait.NOT_PROPAGATED_THROUGH_LOOP` 已定义；检查器
声明 `MaybeNull` / `UntrustedSource` 时加上 `with(NOT_PROPAGATED_THROUGH_LOOP)`
（cooddy Technique 1）。

### 4.3 `SuspiciousPath.PathFlags` 暴露 `SINK_CAN_BE_BEFORE_SOURCE`

已有 NONE / SINK_CAN_BE_BEFORE_SOURCE / SOURCE_IS_SYSTEM 三个；新 checker
默认传 `NONE`，NPD / taint 系列在 forward 数据流用 `SINK_CAN_BE_BEFORE_SOURCE`。

## 5. 单 checker 优化（Stage C）

每个 checker 列：
* 触发指令（IR 形态）
* Juliet 测试集族（patterns）
* 实现（已落 → 增量）
* FP 容忍

### 5.1 UseAfterFreeChecker（CWE-416）— 增量
**触发**：`free(p); *p;` / `free(p); foo(p);`
**Juliet 模式**：`_01_.._18` 简单单函数；`_22` 跨文件；`_44_/45_` 跨 TU 通过全局；`_51_.._54` 跨函数链。
**已有**：单函数 free 跟 deref 报。
**增量**：
1. 把 `freedKind` 加 `PROPAGATED_BY_ALIAS`（cooddy Technique 9），让 `p = q; free(q); *p;` 报。
2. 引入 `hasSameAnnotationSource(Freed, PointerUse)` 抑制同一指令自指。
3. 跨函数 `FunctionBehavior`：callee 把参数 free 摘要到 caller（callArgsAnnotation）。
**FP 容忍**：对反向别名链（`p = q; free(p); *q;`）允许 5% FP。

### 5.2 DoubleFreeChecker（CWE-415）— 增量
**触发**：`free(p); free(p);`
**Juliet 模式**：`_01.._18` 单函数；`_51.._68` 跨文件跨函数。
**已有**：单函数 `initFunction` 收集首次 free，`initState` 在第二次报。
**增量**：
1. `initFunction` 也把 `free(p)` 的 call 形式（C `free` / `delete`）一起收集。
2. 跨函数链：callee 末尾 `free(param)` → 摘要到 caller。
3. 加 `hasSameAnnotationSource` 抑制同一 call 同时是 source & sink。
**FP 容忍**：callee 末尾 free + caller 重复传同一指针到第二个 callee 时允许 3% FP。

### 5.3 MemoryLeakChecker（CWE-401）— 增量
**触发**：`p = malloc(...); /* no free, no return */`
**Juliet 模式**：`_01.._18` 单函数；`_41.._45` 跨函数；`_51.._68` 跨文件。
**已有**：`initFunction` 收集 alloc + 别名，`checkFunction` 报残余。
**增量**：
1. `CHECK_UNREACHABLE_SINK`（cooddy Technique 6）：仅在 alloc 路径可达 exit 且没 free 才报。
2. `passedToCalleeThatFreesParam` 跨 callee 摘要（已落 R1）。
3. 把 `initFunction` 中 call-as-free 模式一并收集。
**FP 容忍**：循环 + 早返回的"逻辑 free"允许 10% FP。

### 5.4 FormatStringChecker（CWE-134）— 新
**触发**：`printf(tainted_buf);` 形 sink。
**Juliet 模式**：121 个 variants across `connect_socket/listen_socket/file/.../printf/fprintf/...`
**实现**：
```java
class FormatStringChecker extends TaintedChecker {
  initState: { if (Call(printf-family) && arg0 是 TacVar) {
    if (s.hasAnnotation(untrustedSourceKind) && !s.hasSameOrigin(untrustedSourceKind)) {
      s.addSuspiciousPath(...);
    }
  } }
}
```
**FP 容忍**：literal `"%s hello"` 不报；`char* p = "%s"; printf(p);` 不报（常量追踪）。Juliet 大部分用例是 `scanf → buf → printf(buf)`，TaintChecker 现有 `taint.sources` 已含 `scanf` family；TaintedChecker 升级版的 def-use 传播是关键。

### 5.5 CommandInjectionChecker（CWE-78）— 新
**触发**：`system(tainted_buf);` / `execlp(..., tainted);`
**实现**：与 5.4 同模板，sink 白名单换成 `system/exec*/popen/...`。
**FP 容忍**：literal `"ls"` 不报；用户构造的常量命令（如 `"echo \"hi\""`）保守报（允许 5% FP）。

### 5.6 PathTraversalChecker（CWE-22/23/36）— 新
**触发**：`fopen(tainted, "r");` 且含 `..`。
**实现**：tint 源 + 路径 sink 族；FP 容忍：literal 路径不报。

### 5.7 DangerousFunctionChecker（CWE-242/676）— 新
**触发**：`Call(unsafe)` 命中表。
**实现**：纯 name-match；不引入新数据结构。预期 TP ≈ 100%。

### 5.8 IntegerOverflowChecker（CWE-190）— 新
**触发**：`BinaryOp(+, MAX+1)` 用于 `array-index` / `malloc-size`。
**实现**：
* `initState`: 在 `BinaryOp(PLUS|MUL)` 上标 `Arith` 标注。
* `checkState`: 在 `ArrayLoad/ArrayStore/GetElementPtr` 上查该 index 是否有 `Arith` 链 → 报。
* 误报：未引入 `USE_INT_TYPE_LIMITS`（cooddy Technique 7），仅报"用于 array index / alloc size 的 BinaryOp 链上是否有 Arith 标注"。这是保守报，FP 较高（user 接受）。
**FP 容忍**：单纯 `x = a + b; x;`（不用于 index/size）不报。

### 5.9 DivideByZeroChecker（CWE-369）— 新
**触发**：`x / 0` 或 `x / (length-1)` 且 length 算术证伪。
**实现**：
* `initState`: 在 `BinaryOp(DIV|MOD)` 的右操作数上标 `DivByZeroSink`。
* `checkState`: 找到右操作数 = 0 的路径 → 报。
* Z3 unavailable：保守报任何 DIV/MOD。

### 5.10 UncheckedReturnChecker（CWE-252）— 新
**触发**：`fgets(buf, ...);` 后 5 条指令内没在 `Branch/Compare/Return` 中用 `fgets` 的 target。
**实现**：简单窗口检测，FP 较高（user 接受）。

### 5.11 WeakCryptoChecker（CWE-327/338/259）— 新
**触发**：`Call(md5/sha1/RC4/DES/rand/srand)` 命中表。
**实现**：纯 name-match，TP ≈ 100%。

## 6. Juliet 跑通基线

在 `docs/JULIET-METRICS-R1.md` 维护每次跑通的表（按 CWE × 阶段 × 版本）：
* Total files
* Parsed
* TP / FP / FN
* Precision / Recall

## 7. 后续

* 阶段 R2（Buffer Overflow 家族）— OutOfBoundsChecker 增量 `CWE-122` 跨函数数组形参。
* 阶段 R3（Integer）— IntOverflow + SignChange。
* 阶段 R4（Taint 高级）— 把 `TaintAnalysis` 升级到 `DfaChecker` 形式。
* 阶段 R5（资源）— FreeNonHeap / ReturnStackAddr。
* 阶段 R6（Uninit / TOCTOU）— UninitRead + Toctou。
* 阶段 R8（Reporter）— Text/Json/Sarif。
