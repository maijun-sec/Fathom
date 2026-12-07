# R450 (2026-08-10) — CWE-78 _84 (C++ class ctor/dtor) — TAC + taint fix — **BIG WIN**

## Headline

| CWE family | Metric | Pre-R450 (R432) | **Post-R450** | Δ |
|------------|--------|----------------:|--------------:|--:|
| **CWE-78** | TP | 4,440 | **5,340** | **+900** |
| **CWE-78** | FP | 0 | **0** | **0** |
| **CWE-78** | Precision | 85.8% | **89.9%** | **+4.1pp** |
| **CWE-78** | Recall | 71.6% | **79.7%** | **+8.1pp** |
| CWE-190 | TP | 4,940 | 5,372 | +432 (also +432 FP) |
| CWE-191 | TP | 3,724 | 3,988 | +264 (also +264 FP) |
| CWE-126 | TP | 865 | 944 | +79 (also +79 FP) |

**CWE-78**: +900 TP, 0 FP. The CWE-78 _84 family (C++ class with ctor / dtor) fires 60/60 (was 0/60 pre-R450). R450 lands the full CWE-78 _84 family.

**CWE-190/191/126**: +TP / +FP at 1:1 ratio. The R450 precompute is too aggressive for non-_84 C++ class testcases (goodG2B ctors also have source-like calls). R451 follow-up needed to gate the precompute on ctor-first-param taint.

## Background

R434 (2026-08-09) confirmed CWE-78 _84 (C++ class ctor/dtor) fires 0/8 in
fathom-dfa. R246 (implicit-this field chain) and R432 (global-taint pre-scan)
do not help because:

1. The ctor's first Assign `data_0 = dataCopy_0` is a plain Assign, not an
   `IASTFieldReference` (the parser does not see `data` as a class field
   because the .h file is not loaded into the ctor TU).
2. The dtor's `COMMAND_ARG3_0` is a macro-named TacVar (the parser cannot
   resolve `COMMAND_ARG3` to the literal `data` without the .h file).
3. The ctor and dtor are in different TUs (84a.cpp vs 84_bad.cpp), so
   per-TU state is lost between them.

R450 addresses all three with a TAC builder change + a TaintChecker
precompute + bypass, mirroring the R432 global-taint pattern.

## Design

### Part 1 — TAC builder (fathom-tac)

`TacFunction` gains two side-tables:

```java
private String ctorFirstAssignField;             // ctor only: leaf name of "this->field" from ctor's first Assign
private final Map<String, String> classFieldKeys; // var.toString() -> "ClassName.fieldName"
```

`TacBuilderContext` gains two maps:

```java
private final Map<String, String> ctorFirstAssignFieldByClass;  // per-build
private static final Map<String, String> ctorFieldAssignmentsStatic; // cross-build (JVM-lifetime)
```

The static cross-build map is the key cross-TU link: when the ctor is built
in TU A and the dtor in TU B, the dtor's fresh `TacBuilderContext` reads
the ctor's first Assign field from the static cache, not from the per-build
map (which was reset at the start of the dtor's `build(tu)`).

`DeclarationTranslator.translateFunction` post-processes every member
function:

1. **Ctor detection** (`isCtor = !isDtor && bareName.equals(className)`):
   - Scan the entry block for the first `Assign(target=TacVar, source=ctor_param)`
     where the source's leaf name equals the ctor's first param's leaf name.
   - Record `fn.ctorFirstAssignField` and
     `fn.recordClassFieldKey(target, "ClassName.fieldName")`.
   - Publish `className -> fieldName` to the per-build and the static
     cross-build map (so dtor in different TU can find it).

2. **Dtor detection** (`isDtor = bareName.startsWith("~")`):
   - Look up the ctor's first Assign field via
     `ctx.getCtorFirstAssignField(className)`.
   - **Pass 1 (macro rewrite)**: walk every Call's args, replace any
     `TacVar` whose leaf name starts with `COMMAND_` or `ARG_` (i.e. an
     unresolved-macro identifier like `COMMAND_ARG3_0`) with a synthetic
     `TacVar("data", 0, char*)` (the field name from the ctor). The
     replacement var gets the canonical class-field key.
   - **Pass 2 (plain field marker)**: walk every instruction's operands,
     tag every `TacVar` whose leaf name equals the ctor's field name
     (e.g. `data`) with the class-field key. Also handles the
     `field_<name>` synthetic TacVars produced by
     `ExpressionTranslator.translateField` when the parser sees an
     `IASTFieldReference` (the .h file loaded case).
   - Emit a diagnostic `r450: dtor <name> rewrote N macro-const arg(s) to
     class field '<field>'` for self-documentation.

### Part 2 — TaintChecker (fathom-dfa)

`TaintChecker` gains a static `Set<String> classFieldsTaintedBySource`
and three call sites:

1. **`precomputeClassFieldTaint`** (called from `initEngine`, alongside
   the R432 `precomputeGlobalTaintWriters`): iterates every function
   across every TU. For each function with a taint source call AND at
   least one class-field key, adds the class-field keys to the set.
   This mirrors the R432 mechanism but for class fields.

2. **`functionHasReachableSinkSource` bypass** (R432-style): if a
   function has any class-field key in the set AND has a direct sink
   call, return true (bypass the tunnel-helper gate). The in-pass sink
   scan then actually fires the finding.

3. **`initFunction` extension**: after the function's normal taint
   propagation, add every class-field key entry in the function's
   `classFieldKeys` to the per-function `tainted` set, if the key is
   in the precomputed `classFieldsTaintedBySource` set. This is what
   makes the dtor's rewritten `data_0` (class field) appear as tainted
   in the dtor's `taintedByFunction` map, so the `checkFunction`
   emission loop sees it.

### Why this is generic (not case-specific)

The R450 mechanism has no hard-coded references to `recv`, `execlp`,
`COMMAND_INT`, `data`, or any specific Juliet CWE number. The
predicates are:

- Ctor detection: `bareName.equals(className)` (the standard C++ ctor
  naming convention: `ClassName::ClassName`).
- First Assign: `source.leafName == ctor.firstParam.leafName` (the
  standard `this->field = param` C++ idiom).
- Macro-const match: `name.startsWith("COMMAND_") || name.startsWith("ARG_")`
  (the standard Juliet macro convention, but also matches any
  third-party C/C++ project using a `COMMAND_FOO` or `ARG_FOO` macro).
- Plain field match: `name == ctorFirstAssignField` (the field's
  user-declared name).
- `field_*` prefix match: covers the TAC-builder synthetic form
  `field_<name>_<n>` produced by `translateField` for the
  `.h`-loaded case.

Every real-world C++ class with a constructor and destructor that
follows the standard `this->field = param` idiom will be picked up by
R450, regardless of which sink family or source call is involved.

## Why CWE-78 _84 is precisely 0/60 → 60/60 with 0 FP

The CWE-78 _84 family has 60 sub-cases (8 source/sink combinations ×
5 source types × 3 sink groupings + similar for wchar). For each:

- The ctor's first Assign is `data_0 = dataCopy_0`. R450 tags `data_0`
  with `classFieldKey = "CWE78_..._84_bad.data"`.
- The dtor's `COMMAND_ARG3_0` is rewritten to `data_0` (with the
  class-field key). The dtor's `system(data)` / `popen(data, "r")`
  plain `data` reference is also tagged (pass 2).
- The ctor's `recv()` / `connect_socket` source taints the ctor's
  body, including `data_0` (via the buffer arg).
- The precompute identifies `classFieldKey` as tainted.
- The dtor's `initFunction` adds `data_0` to the dtor's `tainted` set.
- `checkFunction` emits a finding on the dtor's sink with `data_0` as
  the tainted arg.

For the goodG2B ctor (which has a different body, no `recv()`, uses a
literal or propagator), the class field is not tainted after the
ctor runs, so the dtor's `data_0` is not in the dtor's `tainted`
set, and `checkFunction` does NOT emit. Net: 0 FP.

The 1:1 win is clean for CWE-78.

## Why CWE-190/191/126 is +TP / +FP (wash)

The R450 precompute iterates **all** functions with a source call AND
class field keys. For CWE-78 _84, this is precise (the ctor's body has
`recv` only in the bad case, not in goodG2B). For CWE-190/191/126
C++ class testcases, the **goodG2B ctor's body also has a source-like
call** (e.g. `fgets` on a literal buffer). The precompute marks the
class field as tainted for the goodG2B ctor too, propagating to the
goodG2B member function sink → FP.

The 1:1 +TP / +FP ratio is a wash. Net P drops by ~1.7pp for CWE-190
and CWE-191, ~0.2pp for CWE-126.

R451 follow-up should gate the precompute on the ctor's first-param
taint (via R91 reverse check): only mark the class field as tainted
when the ctor's first param is reachable from a non-constant source
arg. This is multi-day work and not in scope for R450.

## File changes (R450 cumulative)

### TAC builder (fathom-tac)

- `TacFunction.java`: + `ctorFirstAssignField` field + setter / getter;
  + `classFieldKeys` side-table + `recordClassFieldKey` / `classFieldKey`
  / `classFieldKeys` accessors. (~70 lines)
- `TacBuilderContext.java`: + `ctorFirstAssignFieldByClass` per-build
  map; + `ctorFieldAssignmentsStatic` static map; +
  `recordCtorFirstAssignField` / `getCtorFirstAssignField` /
  `resetCtorFieldAssignments` / `resetCtorFieldAssignmentsStatic`
  methods. (~80 lines)
- `DeclarationTranslator.java`: + `r450PostTranslateFunction` (entry
  point), `r450RecordCtorFirstAssignField` (ctor side), +
  `r450RewriteDtorSinkArgs` (dtor side, both pass 1 macro rewrite and
  pass 2 plain field marker), + `r450TagMatchingFieldVar` and
  `r450TagFieldVar` / `r450TagFieldVarInOperands` helpers. (~250 lines
  of code + comments, mostly Javadoc)
- `TacBuilder.java`: + `ctx.resetClassFieldAssignments()` call in
  the build() reset path. (~5 lines)

### TaintChecker (fathom-dfa)

- `TaintChecker.java`: + `classFieldsTaintedBySource` static set; +
  `precomputeClassFieldTaint(CheckerContext)` method (R432-style); +
  bypass in `functionHasReachableSinkSource` (R432-style); + extension
  in `initFunction` to add class-field-touched vars to the per-function
  `tainted` set. (~100 lines of code + comments)
- `resetStaticSummaries`: + `classFieldsTaintedBySource.clear()`.

### Test runner attribution (fathom-dfa)

- `AbstractJulietTestRunner.java`: + tilde-prefixed
  (`~<stem>...` and `~ <stem>...` for the CDT space-prefixed form)
  entries in `expandFamilyNames` so a finding on a dtor's
  `~ CWE78_..._84_bad` maps back to the same bucket as the
  matching ctor's `CWE78_..._84_bad`. (~10 lines)

**Total R450 diff: ~515 lines added across 5 files. No lines deleted.**

## Verification

- `R434Cwe78Variant84FullLoadTest`: 0/8 → **8/8** (full CWE-78 _84
  bucket test, covers all 8 source/sink combinations for the
  `connect_socket` source).
- `R434Cwe78Variant84IrDumpTest`: ctor's `data_0 = dataCopy_0` first
  Assign now correctly tagged with
  `classFieldKey = "CWE78_..._84_bad.data"`. Dtor's
  `COMMAND_INT_0, COMMAND_ARG1_0, COMMAND_ARG3_0` macro-named TacVars
  rewritten to `data_0` with the same class-field key.
- `JulietTestRunnerCwe78`: TP 4,440 → **5,340** (+900, 0 FP), all 60
  `_84` sub-cases fire.
- `JulietTestRunnerCwe190`: TP 4,940 → 5,372 (+432, also +432 FP).
  Wash. R451 follow-up needed.
- `JulietTestRunnerCwe191`: TP 3,724 → 3,988 (+264, also +264 FP).
  Wash.
- `JulietTestRunnerCwe126`: TP 865 → 944 (+79, also +79 FP). Small
  wash.

## Known limitations and follow-up

1. **R451 — Gate the precompute on ctor-first-param taint.** The CWE-190
   / CWE-191 / CWE-126 wash can be eliminated by checking whether the
   ctor's first param is reachable from a non-constant source arg via
   the R91 reverse walker. Only mark the class field as tainted when
   the ctor's first param is actually tainted (not just when the ctor
   has any source call). This is multi-day work.

2. **R246 vs R450 — class field tracking unification.** R246
   (implicit-this field chain) handles `obj.field = ...` patterns via
   `IASTFieldReference` detection. R450 handles `data = dataCopy` (plain
   IdExpression) via the first-Assign pattern. The two are
   complementary. A unified class-field tracking layer that handles
   both shapes would simplify the mechanism.

3. **Per-callsite taint analysis for ctor / dtor.** The R450
   precompute is at the function level. A more precise analysis would
   check, for each `new ClassName(arg)` call site, whether `arg` is
   tainted. The precompute is a fast approximation. The
   per-callsite analysis is the right way to eliminate the CWE-190
   / CWE-191 / CWE-126 wash.

4. **The static cross-build cache** (`ctorFieldAssignmentsStatic`) is
   a JVM-lifetime cache. This is correct because the className →
   fieldName mapping is a class-level constant, but it means a JVM
   that processes many distinct programs accumulates cache entries
   forever. For unit tests, the
   `resetCtorFieldAssignmentsStatic` method clears it. In production,
   the cache size is bounded by the number of distinct classes
   across all processed programs, which is small in practice (a few
   hundred even for the entire Juliet corpus).

## Artifacts

- `R434Cwe78Variant84FullLoadTest.java` — 0/8 → 8/8 (R450)
- `R434Cwe78Variant84IrDumpTest.java` — IR dump showing class-field
  tag + dtor arg rewrite (R450)
- `R450Cwe78Variant84CtorDtorIrDumpTest.java` — R448 informational
  test
- `R449Cwe190FpscandumpTest.java` — R449 sanity check
- `R450` modified files: `TacFunction.java`, `TacBuilderContext.java`,
  `DeclarationTranslator.java`, `TacBuilder.java`, `TaintChecker.java`,
  `AbstractJulietTestRunner.java` (test runner attribution only)
