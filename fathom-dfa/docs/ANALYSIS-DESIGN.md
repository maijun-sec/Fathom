# Program Analysis Engine Design Document

> Adapt the architectural patterns of Cooddy (Huawei's open-source C/C++
> static-analysis tool — see
> [cooddy/README.md](https://github.com/program-analysis-team/cooddy))
> to the `fathom-dfa` codebase: a TAC IR + `GlobalTACStore` +
> `GlobalCallGraph` + sparse data-flow framework. The result is a
> Cooddy-style analyzer that **runs on TAC, not on AST**, and that
> plugs in cleanly to the existing store and inter-procedural graph
> we've already built.
>
> 本文档随项目演进持续更新。第 16 章以后为本轮（基于
> `D:\work\tools\testcase\Juliet_Test_Suite_v1.3_for_C_Cpp-master`
> 全量分类分析）新增的内容：完整 Juliet CWE 分类、每类的检测设计、
> 误报消减方案、与 Cooddy 的对照点。

## 1. Goals & non-goals

| Goal | How the design serves it |
|------|--------------------------|
| **Cooddy-style checker architecture** | A `Checker` base class with a well-defined lifecycle (`InitFunction` → `CheckFunction` → per-`DfaState` hooks → `OnProblem`); each CWE-class issue is a subclass. |
| **Annotation-driven data flow** | Typed `Annotation`s (with `Trait` flags like `PROPAGATED_BY_DECL`, `UNTRUSTED_SINK`) attached to instructions and queried by checkers; mirrors Cooddy's `Annotation::Kind` + traits system. |
| **Sparse forward DFA on TAC** | Reuse the existing `analysis.SparseDataFlowAnalysis` (def-use chains, O(E)) as the workhorse that the new DFA engine wraps. |
| **Z3-backed path verification** | A `solver.PathCondition` builder that compiles suspicious paths (source + sink + condition) into Z3 expressions and returns SAT / UNSAT + counter-example. |
| **Cross-TU, callee-aware** | Plug the existing `inter.GlobalCallGraph` into the engine so checkers can resolve callees, propagate summaries, and decide when to inline. |
| **Reuse the existing findings pipeline** | The new `analyze.*Finding` is structurally compatible with the existing `verify.Finding`; old analyses become thin adapters, new checkers emit the same shape. |
| **Pluggable checkers via factory** | A `CheckerRegistry` discovers checker classes by SPI or annotation; `cooddy.CheckersFactory` analog. |
| **Juliet 全量覆盖** | 见第 16 章：每类 CWE 在 `fathom-dfa` 中至少有一个 `DfaChecker` 实现 + `juliet` 子包下的回归测试入口。 |

Non-goals (deliberately deferred):

* C++ virtual-dispatch resolution (out of scope until the indirect-call
  refiner in [`CALLGRAPH-DESIGN.md` § 9](CALLGRAPH-DESIGN.md) ships).
* Real points-to analysis — name-based indirect-call resolution only.
* Multi-language support — C/C++ only, on top of the existing
  `fathom-tac` IR.
* Persistent analysis cache / incremental re-analysis (Cooddy's
  `StoreMetaInfo` flow is a v2).
* Distributed / cloud execution.

## 2. Architectural lineage

The design borrows four things from Cooddy and re-bases them on TAC:

| Cooddy concept                       | This project                                        |
|--------------------------------------|-----------------------------------------------------|
| `HCXX::Node` (AST)                   | `TacInstruction` (TAC IR)                            |
| `Annotation` + `Annotation::Kind`    | `analyze.Annotation` + `analyze.AnnotationKind`      |
| `DfaState` (per-node state)          | `analyze.DfaState` (per-instruction state)           |
| `DfaFunctionState` (per-function)    | `analyze.DfaFunctionState` (per-function)            |
| `DataFlowAnalyzer` (CFG walker)      | `analyze.AnalysisEngine` (SSA def-use chain walker)  |
| `PathChecker` + Z3                   | `solver.SymbolicInterpreter` + Z3                    |
| `SuspiciousPath`                     | `analyze.SuspiciousPath`                             |
| `TaintedChecker`                     | `analyze.TaintedChecker`                             |
| `AnalyzerImpl` (per-TU orchestrator) | `analyze.AnalysisEngine` (per-store orchestrator)    |
| `Workspace` + `CrossTUContext`       | `store.GlobalTACStore` + `inter.GlobalCallGraph`     |
| `ProblemsHolder`                     | `verify.FindingReporter` (already exists)            |
| `Reporter` (out/csv/json/sarif)      | `report.TextReporter` / `JsonReporter` / `SarifReporter` |
| `CheckersFactory` + `DECLARE_CHECKER` 宏 | `analyze.CheckerRegistry` + `DefaultCheckerRegistry` |

The **two key changes** from Cooddy:

1. **Forward DFA on SSA, not backward DFA on AST.** Cooddy walks the
   CFG *backwards* (effects → causes) because that's the natural way
   to chase sinks from the bottom of a function. We already have
   SSA-form TAC with def-use chains, so we walk *forwards* (causes
   → effects) and use the def-use chain for path queries.
2. **Cross-TU is a first-class `GlobalCallGraph` query, not a
   side-channel.** Cooddy's `CrossTUContext` is an opaque resolver
   hidden behind `FunctionBehavior`. Our `inter.GlobalCallGraph` is
   the public surface; the engine asks it questions, not the other
   way around.

## 3. Architecture overview

```
                        ┌──────────────────────────────┐
                        │  CLI / Test / IDE frontend   │
                        │  (calls AnalysisEngine.run)  │
                        └──────────────┬───────────────┘
                                       │
                                       ▼
        ┌──────────────────────────────────────────────────────────┐
        │  AnalysisEngine                                         │
        │  ─ per-store orchestrator                                │
        │  ─ loads every TU, builds CallGraph                      │
        │  ─ picks entry points (main / unresolved funcs)          │
        │  ─ drives checkers per-function in RPO                   │
        │  ─ routes suspicious paths to the solver                 │
        └──┬────────────────────┬───────────────────┬─────────────┘
           │                    │                   │
           ▼                    ▼                   ▼
   ┌───────────────┐   ┌──────────────────┐  ┌────────────────────┐
   │ GlobalTACStore│   │ GlobalCallGraph  │  │ CheckerRegistry    │
   │ (already done)│   │ (already done)   │  │  NullPtrDeref…     │
   │               │   │                  │  │  OutOfBounds…      │
   │               │   │                  │  │  UseAfterFree…     │
   │               │   │                  │  │  UninitRead…       │
   │               │   │                  │  │  IntegerOverflow…  │
   │               │   │                  │  │  MemoryLeak…       │
   │               │   │                  │  │  Taint…            │
   │               │   │                  │  │  FormatString…     │
   │               │   │                  │  │  CommandInjection…  │
   │               │   │                  │  │  PathTraversal…     │
   │               │   │                  │  │  DangerousFunction…│
   └───────────────┘   └──────────────────┘  └────────┬───────────┘
                                                       │
                                                       ▼
                                  ┌────────────────────────────────┐
                                  │ DfaChecker (base)              │
                                  │  TaintedChecker (taint base)   │
                                  │  ─ per-instruction lifecycle   │
                                  │  ─ emits Annotations           │
                                  │  ─ emits SuspiciousPath        │
                                  └────────────────┬───────────────┘
                                                   │
                                                   ▼
                                  ┌────────────────────────────────┐
                                  │ solver.SymbolicInterpreter     │
                                  │  ─ Z3-backed path condition    │
                                  │  ─ returns SAT/UNSAT + model   │
                                  └────────────────┬───────────────┘
                                                   │
                                                   ▼
                                  ┌────────────────────────────────┐
                                  │ verify.FindingReporter         │
                                  │  (existing; one Finding per     │
                                  │   confirmed suspicious path)   │
                                  └────────────────┬───────────────┘
                                                   │
                                                   ▼
                                  ┌────────────────────────────────┐
                                  │ report.{Text,Json,Sarif}       │
                                  │ Reporter                       │
                                  └────────────────────────────────┘
```

## 4. Core abstractions

### 4.1 `Annotation` — typed data-flow tag

```java
public record Annotation(
        AnnotationKind kind,
        TacInstruction originInstruction,
        long userData) { ... }

public interface AnnotationKind {
    String name();
    EnumSet<Trait> traits();
    enum Trait {
        PROPAGATED_BY_DECL,
        PROPAGATED_THROUGH_CALL,
        UNTRUSTED_SOURCE,
        UNTRUSTED_SINK,
        NOT_PROPAGATED_THROUGH_LOOP,
        JOINED_BY_AND,
        IS_PATH_SINK
    }
}
```

Mapping to Cooddy:

| Cooddy                       | This project                                              |
|------------------------------|-----------------------------------------------------------|
| `Annotation::Kind` (uint8_t) | `AnnotationKind` (interface; per-checker singletons)      |
| `Annotation::Trait` (bitmask)| `EnumSet<Trait>` (more Java-idiomatic)                    |
| `Annotation::ArgInfo`        | folded into `userData` (long) for v1                       |
| `Annotation::VirtualOffset`  | `VirtualOffset` record in `analyze` package               |

The `userData` long is enough to pack `(array_size << 32) | access_type`
or similar small payloads, matching Cooddy's packed `TUserData` use
in `DfaState::Annotate`.

### 4.2 `DfaState` — per-instruction state

```java
public final class DfaState {
    private final TacFunction function;
    private final TacInstruction instruction;     // the IR node this state is for
    private final DfaFunctionState functionState;  // back-pointer

    // per-kind annotation source set
    private final Map<AnnotationKind, Set<AnnotationSource>> annotations = ...;

    public void annotate(AnnotationKind kind, long userData);
    public boolean hasAnnotation(AnnotationKind kind);
    public Set<AnnotationSource> getAnnotationSources(AnnotationKind kind);
    public void addSuspiciousPath(SuspiciousPath path);
}
```

Mapping to Cooddy:

| Cooddy                   | This project                          |
|--------------------------|---------------------------------------|
| `DfaState` (per-AST-node)| `DfaState` (per-TAC-instruction)      |
| `myAnnotationSources[i]` | `annotations.get(kind)`               |
| `Annotate(kind, …)`      | `annotate(kind, userData)`            |
| `AddSuspiciousPath(…)`   | `addSuspiciousPath(SuspiciousPath)`   |

### 4.3 `DfaFunctionState` — per-function state

```java
public final class DfaFunctionState {
    private final TacFunction function;
    private final Map<TacInstruction, DfaState> states = new LinkedHashMap<>();
    private final List<SuspiciousPath> suspiciousPaths = new ArrayList<>();
    private final GlobalCallGraph callGraph;
    private final GlobalTACStore store;

    public DfaState stateFor(TacInstruction ins);
    public List<SuspiciousPath> suspiciousPaths();
    public Optional<TacFunction> resolveCallee(GlobalFunctionId id);
    public boolean isReachableFrom(GlobalFunctionId seed);
}
```

A `DfaFunctionState` is the workhorse for one function's worth of
analysis. It holds:

* **one `DfaState` per instruction** (built lazily as the analysis
  walks the function),
* **all suspicious paths emitted during the walk** (collected for
  the solver to verify at the end),
* a **back-pointer to the call graph and store** (so checkers can
  ask "is `callee` defined?", "is `callee` reachable from `main`?").

### 4.4 `SuspiciousPath` — path query

```java
public record SuspiciousPath(
        Checker checker,
        AnnotationKind sinkKind,
        AnnotationKind sourceKind,
        String sourceName,
        TacOperand.TacVar sinkVar,
        List<PathCondition> pathConditions,
        Condition sinkCondition,
        PathFlags flags) { ... }
```

Mirrors Cooddy's `SuspiciousPath` 1:1. The engine collects all of
these during a function walk, then hands the batch to the solver.

### 4.5 `Checker` — base for every issue type

```java
public interface Checker {
    String id();                  // "NullPtrDereference"
    String description();
    Severity defaultSeverity();
    Set<AnnotationKind> declaredKinds();   // the kinds this checker creates
    Set<AnnotationKind> readKinds();       // the kinds this checker queries

    // Lifecycle — see §5
    default void initEngine(CheckerContext ctx) {}
    default void initFunction(DfaFunctionState fs) {}
    default void checkFunction(DfaFunctionState fs, FindingReporter reporter) {}
    default void initState(DfaState s) {}
    default void checkState(DfaState s, FindingReporter reporter) {}
    default void exitState(DfaState s) {}
    default void checkDeclaration(DfaState s, FindingReporter reporter) {}
    default void checkTerminator(TacInstruction term, DfaFunctionState fs, FindingReporter reporter) {}
    default boolean onSourceExecuted(SuspiciousPath.SourceExecInfo info) { return true; }
    default boolean onSinkExecuted(SuspiciousPath.SinkExecInfo info) { return true; }
    default boolean onReportProblem(Finding f) { return true; }
}
```

Mapping to Cooddy:

| Cooddy hook                | This project lifecycle hook              |
|----------------------------|------------------------------------------|
| `InitFunction`             | `initFunction(DfaFunctionState)`         |
| `CheckFunction`            | `checkFunction(DfaFunctionState, …)`     |
| `InitState`                | `initState(DfaState)`                    |
| `CheckState`               | `checkState(DfaState, …)`                |
| `ExitState`                | `exitState(DfaState)`                    |
| `CheckDeclaration`         | `checkDeclaration(DfaState, …)`          |
| `CheckTerminator`          | `checkTerminator(TacInstruction, …)`    |
| `OnSourceExecuted`         | `onSourceExecuted(SourceExecInfo)`       |
| `OnSinkExecuted`           | `onSinkExecuted(SinkExecInfo)`           |
| `OnReportProblem`          | `onReportProblem(Finding)`               |

Two minor differences:

* `TacInstruction` instead of `Node` (we're on TAC).
* `FindingReporter` is a parameter, not a global — the engine owns
  one and threads it through.

### 4.6 `TaintedChecker` — convenience base

```java
public abstract class TaintedChecker implements Checker {
    protected final AnnotationKind untrustedSource = ...;  // pre-declared

    @Override public Set<AnnotationKind> declaredKinds() {
        return Set.of(untrustedSource, /* … checker-specific kinds … */);
    }
}
```

Mirrors Cooddy's `TaintedChecker` (which pre-registers the
`UntrustedSource` kind). All CWE checkers that look for "untrusted
input reaches a sensitive sink" inherit from this.

## 5. Engine lifecycle

The `AnalysisEngine.run(store, registry, reporter)` call:

```
1. Pre-flight
   a. Build the call graph: cg = new GlobalCallGraphBuilder(store).build()
   b. Find entry points: cg.findMain() (if absent, every uncalled function)
   c. Build the worklist in RPO from main: order = cg.reversePostorder()

2. Per-function analysis
   For each GlobalFunctionId f in order (RPO, callers first):
     a. Load function body: fn = store.function(f).orElseThrow()
     b. Create DfaFunctionState: fs = new DfaFunctionState(fn, cg, store)
     c. For each Checker c in registry (alphabetical for determinism):
          c.initFunction(fs)
     d. Build def-use chain: chains = DefUseChains.build(fn)
     e. Walk the function in SSA def-use order (NOT RPO on CFG):
          For each instruction ins in chains.allInstructions():
            state = fs.stateFor(ins)
            For each Checker c in registry:
              c.initState(state)
              c.checkState(state, reporter)
              c.exitState(state)
     f. For each Checker c in registry:
          c.checkFunction(fs, reporter)
     g. Hand the function's suspicious paths to the solver

3. Solver phase
   For each function's batch of suspicious paths:
     For each path in batch:
       result = solver.checkPath(path, fs)
       if result.sat():
         finding = path.toFinding(result.model())
         For each Checker c in registry (in registration order):
           if c.onReportProblem(finding) returns false: skip
         reporter.report(finding)

4. Report
   for reporter in reporters: reporter.emit(reporter.findings())
```

Two important choices:

* **Walk in def-use order, not CFG order.** The TAC IR is SSA;
  def-use chains are the natural traversal for forward dataflow
  (sparse DFA). CFG order would re-derive what the def-use chain
  already gives us.
* **RPO across functions, not within a function.** Inside a function
  the def-use chain is the order; across functions we use the
  call graph's RPO so that callees are visited before callers (the
  standard forward-dataflow order — opposite of Cooddy's
  backward, but matches our forward SSA).

## 6. Solver

The `solver.SymbolicInterpreter` is a thin wrapper over Z3 that
turns a `SuspiciousPath` into a Z3 check:

```
checkPath(path, fs):
  1. Build Z3 context (cached, one per engine)
  2. Translate sink expression to Z3 (recursive over TacInstruction):
       Alloca   → z3.Const(name + "_size", size)
       BinaryOp → z3.Apply(op, left, right)
       Load     → memory_model(addr)
       ...
  3. Translate source expression to Z3
  4. Translate sink condition (EQ, NEQ, LT, …) to Z3
  5. solver.add(sinkConstraint)
  6. solver.add(sinkCondition)
  7. solver.add(sourceReachesSink)  // def-use walk encodes "source flows to sink"
  8. result = solver.check()
  9. if SAT: return CheckResult.sat(model); else return CheckResult.unsat()
```

For v1, only integer-typed expressions and simple conditions are
supported. Floats, structs, and pointers-as-Z3-values are stubbed
out (return `null` from the translator → caller treats as
"couldn't verify, skip the path").

Mapping to Cooddy:

| Cooddy                       | This project                        |
|------------------------------|-------------------------------------|
| `PathChecker` (extends `ExecutionContext`) | `solver.SymbolicInterpreter` |
| `z3::solver` (member)        | `solver` parameter passed per call  |
| `CheckConstraint` (member)   | `SymbolicInterpreter.checkPath`     |
| `ExprId` / `SymbolId`        | `TacOperand.TacVar` (SSA var)       |
| `CheckPathParams`            | `SuspiciousPath` + `PathFlags`      |
| `z3::model` (counterexample) | `CheckResult.model` (Map<String,Object>) |

## 7. Checker catalogue (v1)

Cooddy 的 `checkers/cwe/src/Checkers.cpp` 中通过
`DECLARE_CHECKER(CWE_xxx)` 暴露了 19 个 CWE 检查器；本项目按相同思路，
把每类 CWE 落到一个继承 `DfaChecker` / `TaintedChecker` 的实现，并
登记到 `DefaultCheckerRegistry`。表 7.1 是当前 + 本轮目标全量：

**表 7.1  检查器清单**

| Checker                       | 基类 | Source / sink kinds                            | CWE     | Juliet 目录 | 实现状态 |
|-------------------------------|------|------------------------------------------------|---------|-------------|---------|
| `NullPtrDereferenceChecker`   | `DfaChecker` | `MaybeNull` (source) + `PointerUse` (sink)   | 476 | `CWE476_NULL_Pointer_Dereference` | ✅ 已有 (TP=180, FP=0, FN=90) |
| `OutOfBoundsChecker`          | `DfaChecker` | `ArrayAccess` (sink) + `ArrayIndex` (source) | 119 | `CWE121/122/124/126/127` | 🟡 部分：仅 `GetElementPtr` 维度 |
| `UseAfterFreeChecker`         | `DfaChecker` | `Freed` (source) + `PointerUse` (sink)       | 416 | `CWE416_Use_After_Free` | ⏳ 待实现 |
| `UninitializedReadChecker`    | `DfaChecker` | `Uninit` (source) + `Read` (sink)             | 457 | `CWE457_Use_of_Uninitialized_Variable` | ⏳ 待实现 |
| `IntegerOverflowChecker`      | `DfaChecker` | `Arith` (source) + `Overflow` (sink)          | 190 | `CWE190/191/194-197/681` | ⏳ 待实现 |
| `IntegerUnderflowChecker`     | `DfaChecker` | 同上 190-191 语义 | 191 | `CWE191_Integer_Underflow` | ⏳ 待实现 |
| `MemoryLeakChecker`           | `DfaChecker` | `Alloc` (source) + `NoFree` (sink)            | 401 | `CWE401_Memory_Leak` | 🟡 `verify.MemoryLeakAnalysis` 已存在但非 `DfaChecker` 形式 |
| `DoubleFreeChecker`           | `DfaChecker` | `Freed` (source) + `FreeSink` (sink)          | 415 | `CWE415_Double_Free` | ⏳ 待实现 |
| `FormatStringChecker`         | `TaintedChecker` | `UntrustedSource` → `FormatStringSink`     | 134 | `CWE134_Uncontrolled_Format_String` | ⏳ 待实现 |
| `CommandInjectionChecker`     | `TaintedChecker` | `UntrustedSource` → `CommandSink`           | 78  | `CWE78_OS_Command_Injection` | ⏳ 待实现 |
| `PathTraversalChecker`        | `TaintedChecker` | `UntrustedSource` → `FilePathSink`          | 22/23/36/41/42/44/45/49/50/52/53/73 | `CWE22/23/36/41/44/45/...` | ⏳ 待实现 |
| `TaintChecker`                | `TaintedChecker` | `UntrustedSource` → `SensitiveSink`         | 20/77/79/83/89 | (横切) | 🟡 `verify.TaintAnalysis` 已存在；将升级为 `DfaChecker` 形式 |
| `DangerousFunctionChecker`    | `DfaChecker` | 直接识别 `gets/strcpy/strcat/sprintf/strlen/...` 调用点 | 242/676 | `CWE242/CWE676` | ⏳ 待实现 |
| `UncheckedReturnChecker`      | `DfaChecker` | 模式识别被丢弃的返回值 | 252/253/390/391/394 | `CWE252_Unchecked_Return_Value` | ⏳ 待实现 |
| `ToctouChecker`               | `DfaChecker` | 跨 `access/stat` → `open/fopen` 同一路径 | 367 | `CWE367_TOC_TOU` | ⏳ 待实现（高难度） |
| `FreeNonHeapChecker`          | `DfaChecker` | `Free` 接收非堆指针 | 590/761/762 | `CWE590/CWE761/CWE762` | ⏳ 待实现 |
| `DivisionByZeroChecker`       | `DfaChecker` | 分母为常量 0 / 通过解算证实的符号值 0 | 369/682 | (Juliet 单测) | ⏳ 待实现 |

每个 Checker 的输出仍走 `Finding.Kind` + `Finding.Severity`，
保持 `FindingReporter` 的单一出口。

## 8. Cross-TU: how checkers use `GlobalCallGraph`

Two patterns:

### 8.1 Direct call resolution

```java
@Override
public void initState(DfaState s) {
    TacInstruction ins = s.instruction();
    if (ins instanceof TacInstruction.Call call) {
        GlobalFunctionId calleeId = /* resolve from call's function operand */;
        if (calleeId.namespace().equals("file:")) {
            // We know the callee's body; do the checker can decide
            // whether to summarise it, inline it, or skip.
            Optional<TacFunction> callee = fs.resolveCallee(calleeId);
            if (callee.isPresent()) {
                s.annotate(myCallToResolvedKind, /* userData = */ 0);
            }
        }
    }
}
```

### 8.2 Inter-procedural summary (taint)

```java
@Override
public boolean onSourceExecuted(SourceExecInfo info) {
    // We're in a callee; the call site passed an untrusted value
    // to us. Mark the parameter as tainted.
    if (info.exprId instanceof TacVar v && v.isParameter()) {
        info.solver.add(v == z3.Const("input", TaintedInt));
    }
    return true;
}
```

For v1 we do **synchronous callee inlining** for small functions
(≤ 50 instructions) and **summarisation by call-site** for larger
ones. A function is summarised by:

* collecting the parameter-kind transitions (param X becomes kind Y),
* collecting the return-value kind (return value is kind Z),
* ignoring the body.

The summary is cached in a `Map<GlobalFunctionId, FunctionSummary>`
on the engine.

## 9. Reporter pipeline

`verify.FindingReporter` is already a `CopyOnWriteArrayList`-backed
collector. The new `report.*` reporters consume its output:

```
FindingReporter  ──►  TextReporter   (default, human-readable)
                  ──►  JsonReporter   (machine-readable, one finding per object)
                  ──►  SarifReporter  (SARIF 2.1.0, IDE / GitHub Code Scanning)
```

Each reporter is a `Consumer<Finding>`. The engine creates a
`FindingReporter`, runs analysis, then `forEach(finding -> reporter.accept(finding))`.

For SARIF, the existing `Finding.sourceLocation()` and
`Finding.message()` map cleanly to SARIF's `result.location` and
`result.message.text`.

## 10. Failure modes & tolerances

| Failure                                          | Handling                                                |
|--------------------------------------------------|---------------------------------------------------------|
| Function body not retrievable from store         | Skip the function, log a warning, continue.            |
| Solver returns UNKNOWN / times out              | Skip the path, do not emit a finding.                  |
| Checker throws an exception                      | Log it with the checker's id, continue to the next instruction. |
| Indirect call that can't be resolved            | Emit an `("indirect", varname)` node; checker decides whether to walk it. |
| `TacBuilder` failed to lower a C++ construct    | The function's CFG may be incomplete; skip the function. |

The engine's `AnalysisStatistics` tracks counts of every
failure mode so a CI run can fail when "too many" things were
skipped.

## 11. Trade-off scorecard (vs Cooddy)

| Property                       | Cooddy                       | This project                          |
|--------------------------------|------------------------------|---------------------------------------|
| IR surface                     | HCXX AST (full Clang-based)  | TAC IR (leaner, fewer constructs)      |
| Walk order                     | Backward on CFG              | Forward on def-use chains              |
| Solver                         | Z3 (always-on)               | Z3 (optional, lazy)                    |
| Cross-TU                       | CrossTUContext (opaque)      | GlobalCallGraph (public, queryable)    |
| Annotation kinds               | uint8_t (256 max)            | Object identity (unbounded)            |
| Checkers run on                | Full AST                     | TAC IR (sparser → faster)              |
| Persistent cache               | Yes (StoreMetaInfo)          | No (v1); cross-TU state is in the graph |
| Concurrent TU analysis         | Yes (ThreadPool)             | Yes (planned for v1.1)                 |
| Lines of code per checker       | ~300 (C++)                   | ~200 (Java, expected)                  |

## 12. Implementation roadmap

The design is split into **six phases** below; each phase is
self-contained, has its own tests, and ends with a green test
suite before the next phase begins.

### Phase 0 — design doc (this file)

### Phase 1 — engine skeleton + checker SPI

* `analyze.Annotation` + `analyze.AnnotationKind` + `analyze.AnnotationKind.Trait`
* `analyze.Checker` (interface) + `analyze.DfaChecker` (abstract base) + `analyze.TaintedChecker`
* `analyze.CheckerContext` (carries store + call graph + reporter to all checkers)
* `analyze.AnalysisEngine` (skeleton: takes store + registry, runs lifecycle, no checkers yet)
* `analyze.CheckerRegistry` (discovers checkers by class name or annotation)
* Tests: a no-op `HelloChecker` that registers, gets called, reports nothing.

### Phase 2 — DfaState + DfaFunctionState

* `analyze.DfaState` (per-instruction state with annotation map)
* `analyze.DfaFunctionState` (per-function state, suspicious-paths list)
* `analyze.SuspiciousPath` + `analyze.PathFlags`
* `analyze.AnalysisEngine.runFunction` — walk the def-use chain, fire hooks
* Tests: a counter checker that annotates every `Call` instruction; assert the counts.

### Phase 3 — solver (Z3 path verification)

* `solver.Z3Solver` (move/expand the existing `verify.Z3Solver`)
* `solver.SymbolicInterpreter` (turns a `SuspiciousPath` into a Z3 check)
* `solver.CheckResult` (SAT/UNSAT + optional counter-example model)
* Engine: hand each function's batch of suspicious paths to the solver before reporting
* Tests: an "always-false" path produces UNSAT; an "always-true" path produces SAT with a model.

### Phase 4 — first two CWE checkers

* `checkers.NullPtrDereferenceChecker` (CWE-476)
* `checkers.OutOfBoundsChecker` (CWE-119)
* Wire them into a default registry; update `DFADemo` to use the new engine.
* Tests: the existing `NullPtrDereference` and `BufferOverflow` cases
  from `verify/*Test` continue to pass under the new engine.

### Phase 5 — remaining CWE checkers

* `checkers.UseAfterFreeChecker` (CWE-416)
* `checkers.UninitializedReadChecker` (CWE-457)
* `checkers.IntegerOverflowChecker` (CWE-190)
* `checkers.MemoryLeakChecker` (CWE-401)
* Tests: each checker has a small focused test (`checkerTestXxx`).

### Phase 6 — inter-procedural + reporters

* Function-summary cache
* Indirect-call-aware taint propagation via the call graph
* `report.TextReporter` + `report.JsonReporter` + `report.SarifReporter`
* `report.ReporterFactory`
* Tests: a two-function `taint_demo` produces a finding that crosses
  the call boundary; the JSON / SARIF output parses against a fixture.

### Phase 7 — deprecate `verify.*Analysis` in favor of `checkers.*Checker`

* Move `verify.TaintAnalysis` semantics to `checkers.TaintChecker`
* Move `verify.MemoryLeakAnalysis` to `checkers.MemoryLeakChecker`
* (The existing tests stay green by adapting the wrappers.)
* No new tests — the new checkers' tests cover this.

### Phase 8 — concurrency + statistics

* Parallel function analysis (one thread per function, results merged)
* `analyze.AnalysisStatistics` with timing + counts
* Tests: same scenarios, but the engine reports speedup.

## 13. Files this will add

```
fathom-dfa/
  docs/
    ANALYSIS-DESIGN.md                       (this file)
    RULES-TODO.md                            (per-rule implementation backlog)
  src/main/java/io/github/maijunsec/fathom/dfa/
    analyze/                                 (NEW)
      Annotation.java
      AnnotationKind.java
      Checker.java
      CheckerContext.java
      CheckerRegistry.java
      DfaChecker.java
      DfaState.java
      DfaFunctionState.java
      SuspiciousPath.java
      PathFlags.java
      TaintedChecker.java
      AnalysisEngine.java
      AnalysisStatistics.java
      Condition.java
      VirtualOffset.java
    checkers/                                (NEW + EXTENDED)
      NullPtrDereferenceChecker.java
      OutOfBoundsChecker.java
      UseAfterFreeChecker.java
      UninitializedReadChecker.java
      IntegerOverflowChecker.java
      IntegerUnderflowChecker.java
      MemoryLeakChecker.java
      DoubleFreeChecker.java
      FormatStringChecker.java
      CommandInjectionChecker.java
      PathTraversalChecker.java
      DangerousFunctionChecker.java
      UncheckedReturnChecker.java
      ToctouChecker.java
      FreeNonHeapChecker.java
      DivisionByZeroChecker.java
      TaintChecker.java
      DefaultCheckerRegistry.java
    solver/                                  (NEW)
      Z3Solver.java            (move from verify)
      SymbolicInterpreter.java
      CheckResult.java
      TacToZ3.java
    report/                                  (NEW)
      Reporter.java
      TextReporter.java
      JsonReporter.java
      SarifReporter.java
      ReporterFactory.java
    verify/                                  (existing — wrappers only)
      Finding.java
      FindingReporter.java
      Z3Solver.java            (deprecated, re-export from solver/)
  src/test/java/io/github/maijunsec/fathom/dfa/
    analyze/                                 (NEW tests)
      AnnotationTest.java
      DfaStateTest.java
      AnalysisEngineTest.java
      CheckerRegistryTest.java
    checkers/                                (NEW tests)
      NullPtrDereferenceCheckerTest.java
      OutOfBoundsCheckerTest.java
      UseAfterFreeCheckerTest.java
      UninitializedReadCheckerTest.java
      IntegerOverflowCheckerTest.java
      MemoryLeakCheckerTest.java
      FormatStringCheckerTest.java
      CommandInjectionCheckerTest.java
      PathTraversalCheckerTest.java
      DangerousFunctionCheckerTest.java
      UncheckedReturnCheckerTest.java
      ToctouCheckerTest.java
      FreeNonHeapCheckerTest.java
      DivisionByZeroCheckerTest.java
      TaintCheckerTest.java
    checkers/juliet/                         (NEW per-CWE regression drivers)
      JulietTestRunner.java                  (CWE476 — 已存在)
      JulietTestRunnerCwe121.java
      JulietTestRunnerCwe122.java
      JulietTestRunnerCwe134.java
      JulietTestRunnerCwe190.java
      JulietTestRunnerCwe191.java
      JulietTestRunnerCwe369.java
      JulietTestRunnerCwe401.java
      JulietTestRunnerCwe415.java
      JulietTestRunnerCwe416.java
      JulietTestRunnerCwe457.java
      JulietTestRunnerCwe590.java
      JulietTestRunnerCwe761.java
      JulietTestRunnerCwe762.java
      JulietTestRunnerCwe78.java
      JulietTestRunnerCwe23.java
      JulietTestRunnerCwe367.java
      JulietTestRunnerCwe242.java
      JulietTestRunnerCwe676.java
      JulietTestRunnerCwe252.java
    solver/                                   (NEW tests)
      SymbolicInterpreterTest.java
    report/                                   (NEW tests)
      JsonReporterTest.java
      SarifReporterTest.java
```

## 14. Open questions

1. **Backward dataflow.** Cooddy's backward walk is excellent for
   "find every path that reaches this sink". Our forward walk is
   excellent for "find every use of this source". For most CWE
   checkers the forward form is sufficient; for taint and resource
   leaks the backward form is more natural. Should `DfaState`
   support both directions in v1? *Recommendation: forward only in
   v1; add `DfaBackwardsState` in v2 if needed.*

2. **Path conditions in TAC.** A `TacInstruction.Branch` carries
   the condition expression; building Z3 path conditions requires
   translating that expression. Should we store the path condition
   as a `z3::expr` in the `DfaState`? *Recommendation: no, only
   build the condition when a suspicious path is being verified;
   the solver translates the source/sink on demand.*

3. **C++ virtual calls.** The current TAC builder does not lower
   `this->vfn()`; the call surface is "function-pointer through a
   var". Indirect-call resolution is the main inter-procedural
   gap. *Recommendation: leave as a TODO; C++ is a v2 feature.*

4. **Annotation traits and the sparse framework.** The existing
   `analysis.SparseDataFlowAnalysis` uses its own lattice-based
   approach (`Lattice<V>`, `transfer(...)`). The new
   `analyze.Annotation` system is kind-tagged, not lattice-based.
   They serve different purposes (lattice = per-variable fact;
   kind = "this expression is in state X"). The engine uses both
   side-by-side: a checker that needs a sparse lattice value
   composes with `SparseDataFlowAnalysis`; a checker that just
   needs "is this expression null?" uses annotations.

## 15. One-line design philosophy

> *Borrow the checker / annotation / lifecycle pattern from Cooddy,
> drop it onto our forward SSA TAC IR, plug it into the existing
> store + call graph, and let Z3 do the heavy lifting on suspicious
> paths — six CWE checkers in ≈ 200 lines each, running on top of
> the analysis primitives we already have.*

---

# 16. Juliet C/C++ 测试集分类与每类检测设计

> 本章是本轮针对 `D:\work\tools\testcase\Juliet_Test_Suite_v1.3_for_C_Cpp-master\C\testcases`
> 全量目录扫描后得到的分类结果、与 Cooddy 检查器的对照点，以及
> 落到 `fathom-dfa` 的检测设计 + 误报消减方案。每节都包含
> "Juliet 用例结构 → Cooddy 等价物 → fathom-dfa 检测设计 → 误报
> 消减 → 红/绿测试基线" 五段。

## 16.1 测试集结构与命名规则

Juliet v1.3 的 C 测试集统一采用如下命名：

```
CWE{N}_{Name}__<DataType|Sink>_<Source>_<Sink>_<variant>.c
```

其中：

* `CWE{N}_{Name}` 是顶层目录名（按 CWE 编号归类）。
* `<DataType|Sink>` 是数据类型（如 `char`/`int`/`int64_t`/`long`/`struct`/`wchar_t`）或汇点模式（`binary_if`/`deref_after_check`/`null_check_after_deref`）。
* `<Source>` 是污染源族：`connect_socket` / `listen_socket` / `file` / `stdin` / `environment` / `random` / `fscanf` / `rand` 等。
* `<Sink>` 是危险汇点：`printf` / `system` / `memcpy` / `open` / `free` / `delete` 等。
* `<variant>` 是两位以上数字，可能带 `a/b/c/d/e` 后缀表示跨文件流变体。

每个 `.c` 文件都有 `bad()` + `good1()/good2()/...` 入口；测试
框架已统一用 `#ifndef OMITBAD/OMITGOOD` 隔离，便于单独编译跑
TP/FP/FN/TN。

Cooddy 的 `checkers/cwe/src/Checkers.cpp` 中以 `DECLARE_CHECKER(CWE_NNN)`
宏逐个声明对应 CWE 的检查器，再由 `CheckersFactory` 装配到
`AnalyzerImpl` 上。本项目的对应位置是
`checkers.io.github.maijunsec.fathom.dfa.DefaultCheckerRegistry`。

## 16.2 顶层分类

表 16.1 是对 Juliet 顶层 60+ 个 `CWE*` 目录的归并（每类一个
`fathom-dfa` 的 DfaChecker），并标明 Cooddy 等价物、当前实现
状态、误报控制手段。详细规则在第 17 章 TODO list 中展开。

**表 16.1  Juliet C/C++ 顶层 CWE 分类**

| 类别 | Cooddy 等价物 | 顶层 CWE 目录 | 检测难度 | 误报风险 |
|------|---------------|---------------|----------|----------|
| Buffer Overflow | `CWE121/122/124/126/127` | `CWE121/122/124/126/127_Stack_Heap_Buffer_Overflow/...` | 中 | 中 |
| Format String | `CWE134` | `CWE134_Uncontrolled_Format_String` | 中 | 低 |
| Command Injection | `CWE78` | `CWE78_OS_Command_Injection` | 中 | 低 |
| Path Traversal | `CWE22/23/36/41/44/45/73` | `CWE22/23/36/41/44/45/73_*` | 中 | 中 |
| Integer Overflow/Underflow | `CWE190/191/194-197/681` | `CWE190/191/194/195/196/197/681_*` | 中 | 中 |
| Numeric Truncation | `CWE197` | `CWE197_...` | 中 | 中 |
| Sign Conversion | `CWE194-196` | `CWE194/195/196_*` | 高 | 中 |
| Use After Free | `CWE416` | `CWE416_Use_After_Free` | 高 | 中 |
| Double Free | `CWE415` | `CWE415_Double_Free` | 中 | 低 |
| Free Non-Heap | `CWE590/761/762` | `CWE590/761/762_*` | 中 | 低 |
| Memory Leak | `CWE401` | `CWE401_Memory_Leak` | 中 | 中 |
| NULL Pointer | `CWE476` | `CWE476_NULL_Pointer_Dereference` | 中 | 中 |
| Uninitialized | `CWE457` | `CWE457_Use_of_Uninitialized_Variable` | 中 | 中 |
| Resource Exhaustion | `CWE400/674/770/773/775` | `CWE400/674/770/773/775_*` | 中 | 中 |
| TOCTOU | `CWE367` | `CWE367_TOC_TOU` | 高 | 高 |
| Unchecked Return | `CWE252/253/390/391/394` | `CWE252/253/390/391/394_*` | 中 | 中 |
| Dangerous Function | `CWE242/676` | `CWE242/676_*` | 低 | 低 |
| Dead Code | `CWE561` | `CWE561_Dead_Code` | 低 | 低 |
| Hard-coded Password/Key | `CWE259/321/798` | `CWE259/321/798_*` | 中 | 中 |
| Weak Crypto / PRNG | `CWE327/328/338/331/335/336/337/339` | `CWE327/328/331/335/336/337/338/339_*` | 中 | 中 |
| Stack Address Return | `CWE562` | `CWE562_Return_of_Stack_Variable_Address` | 低 | 低 |

## 16.3 通用误报消减策略

所有检查器必须落地的"通用误报消减七条"（Cooddy 文档 *How to
develop a custom checker* 给出的同源结论）：

1. **safeByBlock / safeByPath**：检查器 `initFunction` 阶段对
   块入口构造"已知非 X"集合（X = null / freed / uninit / tainted
   等），由 `Branch` 条件反向推导，对汇点先做一次集合测试。
2. **pathConditions 收集**：`SuspiciousPath` 必须携带从 sink
   块反向收集的 `PathCondition` 列表，由 `SymbolicInterpreter` 调
   Z3 验证可达性；Z3 不可用时回退 UNKNOWN，引擎保持"宁可报，不可漏"
   的保守行为。
3. **annotation source 追踪**：`Annotation` 记录 origin instruction；
   checkState 中可通过 `hasSameAnnotationSource(sinkKind, sourceKind)`
   排除"同一指令既是 source 又是 sink"的伪命中。
4. **OnReportProblem 过滤**：每个 Checker 的 `onReportProblem`
   是最后一道闸门——可在此读取 `ConditionData` / `flag` /
   `loopDepth` 等元数据决定是否丢弃。
5. **allocation 族识别白名单**：所有需要"may null/fail"的检查器
   通过 `isAllocationEntryPoint` / `isIofsEntryPoint` 维护一个
   名字白名单（`malloc` / `calloc` / `realloc` / `_aligned_malloc` /
   `strdup` / `strndup` / `wcsdup` / `alloca` / `operator new`），避免
   对每个 Call 重新分析。
6. **sink 函数族识别白名单**：所有 taint 系检查器维护 sink
   白名单（`system` / `execve` / `popen` / `printf` / `strcpy` / ...），
   通过 `startsWith` / `equals` 容忍 TAC builder 的 SSA 后缀。
7. **loop-modified 处理**：循环体内对同一变量的非 null 源赋值
   必须把该变量从 null 集中移除（CWE476 binary_if 系列已实践）。

## 16.4 关键 Juliet 家族的具体检测设计

### 16.4.1 CWE-476 NULL Pointer Dereference

- **Cooddy 对齐**：`NullPtrDereferenceChecker` 用
  `InitNull` (source) + `Deref` (sink) 标注；`safeByBlock` 在
  `if (p != NULL)` 块中删 `p`；`CheckPathContext` 处理跨函数约束。
- **fathom-dfa 现状**：`NullPtrDereferenceChecker` 已落 v1.2.5
  （详见 `JULIET-CWE476-NULL-POINTER.md` + `CWE476-OPTIMIZATION-DESIGN.md`），
  Recall 66.7%，FP=0。
- **本轮增量**：把 `JULIET-CWE476-NULL-POINTER.md` 中的 9 个 FN
  改进方向（详见 R0.R4）整合到文档化的 TODO 中；同时给所有新
  Checker 提供 `nulls / safe / nullGlobals / caller-side-param` 这
  四把"现成工具"，避免重复实现。

### 16.4.2 CWE-119 / 121 / 122 / 124 / 126 / 127 Buffer Overflow

- **Cooddy 对齐**：`OutOfBoundsChecker` + `BufferSizeChecker`：
  跟踪 `Alloca` 长度 + `GEP` 索引 + 形参 `BuffSize` 标注 + 符号化
  求边界。
- **fathom-dfa 现状**：`OutOfBoundsChecker` 已落 v1.1
  （`BufferSizeSummary` + Z3 路径）。对 CWE-119 直接受益。
- **本轮增量**：
  - **CWE-121/122/124/126/127** 统一走 `OutOfBoundsChecker`，
    关键差异在源/汇类型（`char`/`int64_t`/`struct` 等）→ 通过
    `BufferSizeSummary.sizeOf` 多态按 `TacType` 字段获取长度；
    `initState` 在 `ArrayLoad/ArrayStore/GetElementPtr` 上标注
    `ArrayAccess` (sink) + `ArrayIndex` (source)；`findSingleDef`
    已支持 `Call/Invoke/Cast/Assign/UnaryOp/GEP`。
  - **CWE-126/127 overread/underread**：与 119 共用同一 sink
    kind，加 `direction` 字段到 `AnnotationKind.userData`
    (`OVERREAD=1` / `UNDERREAD=2`)。
- **误报消减**：
  - 已知 buffer size → 索引 `TacConst` 走 fast path（无 Z3）。
  - 符号索引 → Z3 验证 `∃ idx. idx >= size`；UNSAT 静默。
  - "const char* p = "abc"; p[10];" → `BufferSizeSummary`
    把字符串字面量长度也纳入（在 `forFunction` 阶段扫 `Assign`
    rhs 为 `TacConst(String)` 的右值）。
  - `safeByBlock` 不适用：buffer overflow 没有简单的 null
    检查守卫；改用 `solver.checkPath` + Z3。

### 16.4.3 CWE-416 Use-After-Free

- **Cooddy 对齐**：`UseAfterFreeChecker` + `FreeSink` / `PointerUse`
  标注：在 `Free` 上标 `FreeSink`，在 `Load/Store/Call` 通过
  已释放指针时标 `PointerUse`；跨函数通过 `FunctionSummary` 把
  `Free` 摘要到 caller。
- **fathom-dfa 现状**：缺。
- **检测设计**：
  - `initFunction` 阶段：扫所有 `Free` 指令收集
    `Map<TacVar.name, Set<ins>>`（一个 var 可能多次 free）。
  - `initState` 阶段：对 `Load/Store/Call/Invoke/ExtractValue`
    检查 address var 是否曾被 free；若是且 def-use 链上没有
    重新 `Alloc`/`Assign` 自非空 → 报 NPD（kind=`USE_AFTER_FREE`）。
  - inter-procedural：`FunctionBehavior` 摘要记录"本函数
    释放了参数 X"；调用点把该摘要 + 实际参数反向传播。
- **误报消减**：
  - 重新 `Alloc` 后使用同一变量名 → 视为"新分配"（类似 NPD 的
    loop-modified 处理）。
  - 引用计数场景（`shared_ptr`）暂不识别（无 RTTI），FP 可接受。
  - `ExitState` 阶段对 `Call/Invoke` 节点不传播 `Freed` 标注，
    避免 callee 内的"被释放"被 caller 误用。

### 16.4.4 CWE-415 Double Free

- **Cooddy 对齐**：`DoubleFreeChecker` 用 `FreeSink` 标两次 free
  同一指针。
- **检测设计**：
  - `initFunction` 维护 `Map<TacVar.name, TacInstruction>`：
    第一次见到 `Free(p)` → 记下；第二次见到 → 报
    `DOUBLE_FREE`。
  - inter-procedural：调用 `free(p)` 后又调用 `free(p)` 通过
    `FunctionBehavior` 摘要回到 caller。
- **误报消减**：
  - 重新 `Alloc` 后再 free：算作合法，仅当 `Alloc` 与 `Free`
    在不同 def 链时算"new"对象。
  - 循环 free：识别"循环同一 free"为一次性 free
    （`collectAssigned` 思路）。

### 16.4.5 CWE-401 Memory Leak

- **Cooddy 对齐**：`MemoryLeakChecker` + `AllocSource` 标注 +
  `FunctionBehavior` "no-free" 摘要。
- **fathom-dfa 现状**：`verify.MemoryLeakAnalysis` 已存在（非
  DfaChecker 形式）；本期升级。
- **检测设计**：
  - `initFunction` 扫所有 `Alloc`/`Alloca` 收集 alloc set；
  - 扫所有 `Free` 把 var 从 set 删除；
  - `checkFunction` 阶段：残余 set → 报 leak (kind=`MEMORY_LEAK`)；
  - 跨函数：若 callee 摘要 = "may free param X"，则
    `Call(callee, [X])` 也算 free；要求 callee 体内有 free。
- **误报消减**：
  - 函数返回 alloc → 不报（`collectReturnedAddrs` 模式）。
  - 函数永远不返回（`noReturn` 标注）→ 不报。
  - 路径敏感的"分支 free"在 v1 中保守报，后续上 Z3。

### 16.4.6 CWE-457 Use of Uninitialized Variable

- **Cooddy 对齐**：`UninitializedReadChecker` + `Uninit` 标
  `Alloca` 后的 `Load`，用 `FunctionBehavior` 标"无 Uninit 入口参数"。
- **检测设计**：
  - `initFunction` 阶段：识别 `Alloca` 未被任何 `Store`/`Assign`
    覆盖的 var → 收集 `uninitVars`。
  - `initState` 阶段：对 `Load/Call(...=f())/ExtractValue` 检
    查 var 是否在 `uninitVars`；若是 → 报
    `UNINITIALISED_READ`。
- **误报消减**：
  - 标量类型：保守视为 uninit（`int x;`）；但 `int x = 0;` 显然
    不是。
  - `Uninit` 标 `PROPAGATED_BY_DECL` 走 SSA，跨函数通过摘要
    "callee 不读未初始化参数"。

### 16.4.7 CWE-190 / 191 / 194-197 / 681 Integer Overflow / Underflow

- **Cooddy 对齐**：`IntegerOverflowChecker` + `Arith` 标所有
  BinaryOp；`Overflow` 标 alloc-size / array-index context。
- **检测设计**：
  - `initState`：对 `BinaryOp(PLUS|MINUS|MUL)` 且 `userData`
    表示"用于 array-index 或 malloc size"时，生成
    `SuspiciousPath(integerKind, geOverflow, ...)`；由
    `SymbolicInterpreter` 调 Z3 验证是否存在
    `INT_MAX+1` 之类溢出。
  - **类型驱动**：
    - CWE-190 (`signed overflow`)：对 signed 类型用
      `CheckPathParams::USE_SIGNED` 标记；Z3 翻译时
      选 `mkBVAdd` 但加符号语义检查。
    - CWE-191 (`unsigned underflow`)：对 unsigned 选
      `BvNoUnderflow`。
    - CWE-194/195/196/197 (`sign change`)：在 `Cast(..., signed → unsigned)`
      上标 `SignChange`，checkState 报 `TRUNCATION/SIGN_ERROR`。
- **误报消减**：
  - `Condition` 携带 `r ∈ [0, size)` 等已知范围 → 跳过。
  - `pathConditions` 显式约束 `x < INT_MAX/2` → 跳过。
  - FP 风险最大的 `binary_if` 系列已通过 NPD 验证流程跑过。

### 16.4.8 CWE-134 Format String

- **Cooddy 对齐**：`FormatStringChecker` (TaintedChecker 子类)
  标 `UntrustedSource` → `printf(buf)` 形 sink。
- **检测设计**：
  - 继承 `TaintedChecker`；`initFunction` 把参数 + taint 源
    (`scanf/recv/...`) 标 `UntrustedSource`。
  - `initState`：在 `Call(printf/fprintf/syslog/snprintf/...)`
    上检查 format-string 参数；若是 `TacVar` 且已被标
    `UntrustedSource` → 报 `FORMAT_STRING`。
  - safe：`if (fmt && *fmt)` 这类 null-check 守卫由
    `safeByBlock` 继承处理。
- **误报消减**：
  - format-string 是 `TacConst(String)` → 视为常量，永不报。
  - format-string 是 `TacVar` 但路径上只有 const 赋值 → 标
    `PROPAGATED_BY_DECL` 后通过 `initState` 跳。

### 16.4.9 CWE-78 OS Command Injection

- **检测设计**：基本同 16.4.8，sink 白名单换成
  `system/execve/execl/execlp/execv/execvp/popen/spawnl/...`。
- **误报消减**：format-string 检查器复用的工具链都适用；额外
  加常量字符串 sink（如 `printf("hello")`）不报。

### 16.4.10 CWE-22/23/36/41/44/45/49/50/73 Path Traversal

- **Cooddy 对齐**：`PathTraversalChecker` + `PathSink` 标
  `open/fopen/CreateFile/...`。
- **检测设计**：
  - 继承 `TaintedChecker`；sources 与 134/78 共享。
  - `initState`：在 `open/fopen/CreateFile/...` 调用点检
    路径参数；若是 `TacVar` 且被 taint → 报 PATH_TRAVERSAL。
  - 字符串字面量 + 串接的相对路径常量 → 不报（`assign-string-literal`
    是常量组合）。
- **误报消减**：
  - 路径里有 `realpath/canonicalize_file_name/...` → 标
    `SanitizedPath`，后续 sink 跳过。
  - `safeByBlock` 中 `if (pathname[0] == '/')` 这类前缀检查
    仍可能漏报，由 Z3 二次确认。

### 16.4.11 CWE-242 / CWE-676 Dangerous / Potentially Dangerous Functions

- **Cooddy 对齐**：`DangerousFunctionChecker` 模式匹配：
  纯名称识别，不做数据流。
- **检测设计**：
  - 维护危险函数表：`gets / strcpy / strcat / sprintf / vsprintf
    / scanf("%s") / strlen` 等。
  - `initState`：在 `Call` 命中表 → 报 `DANGEROUS_FUNCTION`。
- **误报消减**：
  - 长度受控的 `strncpy/snprintf` 不报（白名单）。
  - `onReportProblem` 暴露 `userData = callArity`，允许用户
    规则只报部分场景。
  - 几乎零 FP（纯 name match）。

### 16.4.12 CWE-252 / 253 / 390 / 391 / 394 Unchecked Return Value

- **Cooddy 对齐**：`UncheckedReturnChecker` 标 `ReturnValue`
  标注；`checkState` 在 `Branch(==0)` 缺失情况下报。
- **检测设计**：
  - `initFunction` 收集所有"返回 error code"的函数（白名单
    `fopen/fread/malloc/mmap/lockf/...`）。
  - 在 `Call(...)` 上，target 若没在后续 5 条指令内被用于
    `Branch/Compare/Return` → 报 `UNCHECKED_RETURN`。
- **误报消减**：
  - 显式 `if (fp) ... else perror();` 不报。
  - 复杂控制流（`goto cleanup;`）当前保守报，标注 FP risk。

### 16.4.13 CWE-367 TOCTOU

- **Cooddy 对齐**：`RaceConditionChecker` (复杂) 标
  `TOCTOUAccessKind`。
- **检测设计**：
  - `initFunction` 收集 `access/stat/lstat` 出现位置 + 后续
    5-20 步内同一路径字符串的 `open/fopen/CreateFile`。
  - 跨函数：`Call(access)` → 摘要 `accessCalled=true`；
    后续 `Call(open, same-arg)` → 报。
- **误报消减**：
  - 函数参数不同（即便 base name 相同） → 不报。
  - `flock` 互斥包裹 → 标 `LockedRegion`，sink 跳过。
  - 整体 FP 较高（无法做真正并发分析），保留 HIGH severity
    并通过 `onReportProblem` 允许 CI 静默。

### 16.4.14 CWE-590 / 761 / 762 Free Non-Heap / Wrong Offset / Mismatched Alloc

- **Cooddy 对齐**：`AllocChecker` 家族。
- **检测设计**：
  - `initFunction` 维护 `Map<TacVar, AllocKind>` 记录每个
    pointer 的来源（`MALLOC=1` / `STACK=2` / `STATIC=3`）。
  - `Free(p)` 时检查 p 的 `AllocKind`：
    - `STACK/STATIC` → 报 `FREE_NON_HEAP`
    - `STACK` 但 offset 错误 → 报 `FREE_WRONG_OFFSET`
    - `MALLOC` 但用 `delete` → 报 `MISMATCHED_MEMORY`
- **误报消减**：
  - `initState` 维护 `allocKind`，跨函数通过摘要。

### 16.4.15 CWE-674 / 770 / 773 / 775 Uncontrolled / Recursive Resource Exhaustion

- **检测设计**：
  - 静态循环计数：识别 `for/while` 内不变量 `i` 增长是否
    受 `argv/argc/file content` 控制 → 标 `UnboundedLoop`。
  - 资源未释放 + `goto cleanup` 模式 → 报 `RESOURCE_LEAK`。
- **误报消减**：
  - 已知有限范围（`for (i=0; i<10; i++)`）跳过。

### 16.4.16 CWE-259 / 321 / 798 硬编码凭据

- **检测设计**：
  - 简单字符串匹配：赋值 rhs 是 TacConst(String) 且长度 ≥ 8，
    名字命中 `password/secret/token/key/api_key` → 报。
- **误报消减**：
  - 占位符 `"TODO"` / `"example"` / `"test"` 跳过（维护一个
    ignore-list）。

### 16.4.17 CWE-327 / 328 / 331 / 335 / 336 / 337 / 338 / 339 弱加密 / PRNG

- **检测设计**：
  - 危险函数白名单：`md5/sha1/rc4/des/3des/rand/srand` 等
    → 报 `WEAK_CRYPTO` / `WEAK_PRNG`。
- **误报消减**：
  - 弱函数名 + 自定义包装（同名 + 入参是 enum）→ 难判，v1 报
    出来由用户裁。

### 16.4.18 CWE-562 Return of Stack Variable Address

- **检测设计**：
  - `Return` value 是 `&localVar` → 报。
- **误报消减**：
  - 静态区不报。

## 16.5 Juliet 回归基线

`JulietTestRunner` 是一份"通用模板 + CWE 编号 = 入口名"的
JUnit 驱动（详见第 13 章 Files）。基线指标：

| CWE  | 现有 | 目标 (本轮末) | 备注 |
|------|------|----------------|------|
| 476  | TP=180 FP=0 FN=90 Precision=83.3% Recall=66.7% | 维持 0 FP，Recall 提到 ≥ 70% | 依赖 fathom-tac 修 Mem2Reg |
| 121/122/124/126/127 | (driver 不存在) | driver + TP ≥ 80% 起步 | |
| 134  | (driver 不存在) | driver + TP ≥ 90% | |
| 78   | (driver 不存在) | driver + TP ≥ 85% | |
| 22/23/36 | (driver 不存在) | driver + TP ≥ 80% | |
| 190/191 | (driver 不存在) | driver + TP ≥ 70% | |
| 401/415/416 | (driver 不存在) | driver + TP ≥ 60% | 受限于 C++ 类成员与跨函数摘要 |
| 457  | (driver 不存在) | driver + TP ≥ 60% | |
| 242/676 | (driver 不存在) | driver + TP ≈ 100% (纯 name match) | |
| 252  | (driver 不存在) | driver + TP ≥ 70% | |
| 367  | (driver 不存在) | driver + TP ≥ 50% (高 FP 接受) | |
| 590/761/762 | (driver 不存在) | driver + TP ≥ 50% | |
| 327/338 | (driver 不存在) | driver + TP ≈ 100% (纯 name match) | |
| 259  | (driver 不存在) | driver + TP ≥ 80% | |
| 562  | (driver 不存在) | driver + TP ≈ 100% | |

## 16.6 与 Cooddy 的偏差记录

| 方面 | Cooddy | fathom-dfa | 备注 |
|------|--------|------------|------|
| IR | AST | TAC | 减少节点数，但失去 C++ template / lambda 信息 |
| Walk | Backward on CFG | Forward on def-use | forward DFA 与 SSA 自然契合 |
| Solver | Z3 always-on | Z3 optional, lazy | 用户可无 Z3 跑（保守路径） |
| Annotation kind 上限 | 256 (uint8_t) | 无限 (object) | 与 Cooddy 文档说"extend by GetKind" 一致 |
| Trait | bitmask | `EnumSet<Trait>` | 同样 7 个 trait |
| Indirect call | FunctionBehavior 摘要 | `GlobalCallGraphBuilder` 名匹配 | 同样粗粒度，未来 v2 接 vtable |
| C++ virtual | 支持 | 未支持 | v2 |

## 16.7 设计中的可裁剪点

为了与现有测试 (FP=0) 不冲突，所有新 Checker 需满足：

- `defaultSeverity` 不能是 `CRITICAL`（保留给未来真正 critical 项）。
- 任何会引入 FP 的变更先在 Juliet 跑，确认 `ΔFP = 0`。
- 跨函数新增路径必须先在 CWE476 现有基线上跑 Juliet 回归。

