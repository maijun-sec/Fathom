# R89-4: TAC Name Mangling (C++ Identity for Cross-TU Lookup)

Date: 2026-07-23
Status: complete; 35-CWE baseline preserved.
Author: Mavis

## Background

The user's feedback on the R89 design included two relevant rules:

> 2. 我觉得当前的 TAC 生成存在不合理的地方，为什么特定函数后面，
>    会带有 _0 或者 _1 之类的内容？在函数命名上，cpp 有一类
>    manglefunction 可以作为一个好的实践

> 3. 基于上面的 TAC 生成的函数命名，再对跨 TU 的程序进行优化，
>    看看能力有哪些不够的地方

The C++ name-mangling practice the user points to is the Itanium C++
ABI mangled form (`_ZN<len><ns><len>...<name>E<param_types>`), used
by every modern C++ toolchain (g++, clang++, MSVC) to disambiguate
overloaded functions and template instantiations.

R89-4 takes the first half of this feedback: add a C++-style
mangled name to the IR that captures the qualified namespace
path + the function's parameter type list. The format is
**`qualifiedName(type1,type2,...)`** — the return type is
intentionally excluded, mirroring the C++ overload-resolution
rule and the Itanium ABI's `<bare-function-type>` mangling
component (return type does not participate in overloading).

R89-5 will pick up the second half: use the mangled name in
`GlobalFunctionId` to disambiguate cross-TU calls. R89-6 will
extend the field-sensitive points-to analysis to track the
domain (string vs numeric) of each taint source / sink. R89-7
will, once R89-5 / R89-6 are in place, remove the
`buildJulietRules()` Juliet-specific hardcode.

## What changed

### `TacFunction.java` — new `mangledName()` field

A third name is now tracked alongside `name()` and `qualifiedName()`:

| Method | Format | Example |
|---|---|---|
| `name()` | bare leaf | `bad` |
| `qualifiedName()` | namespace-qualified leaf | `CWE23_..._ifstream_01::bad` |
| **`mangledName()`** *(R89-4)* | qualified + parameter types | `CWE23_..._ifstream_01::bad(char*)` |

The field is computed eagerly at `TacFunction` construction time
and cached — `mangledName()` is O(1) for subsequent reads. The
static helper `TacFunction.computeMangledName(qualifiedName, params)`
is exposed `public` so consumers (call-graph builder, IR
serialiser, test fixtures) can compute the same string from a
name + parameter list without going through the constructor.

The type-string for each parameter is `TacType.toString()`:
- `TacType.Primitive(INT, 4)` → `"int"`
- `TacType.Pointer(Primitive(CHAR, 1))` → `"char*"`
- `TacType.Void()` → `"void"`
- `TacType.Struct("Foo", ...)` → `"struct Foo{...}"`

The combination of qualified name + parameter list gives a
**canonical cross-TU identity**: two functions with the same
qualified name but different parameter type lists (overloads,
or template instantiations like `ns::foo<int>` vs
`ns::foo<double>`) get distinct mangled names.

### `DeclarationTranslator.java` — log the mangled name

The IR entry comment for each function now includes the
mangled name, so the generated IR is self-documenting:

```tac
; function bad entry
;   (qualified=CWE23_..._ifstream_01::bad,
;    mangled=CWE23_..._ifstream_01::bad())
```

This is useful for debugging cross-TU resolution (the comment
captures the canonical identity in a human-readable form) and
for any future IR pretty-printer that wants to show the
canonical name.

### `R89MangledNameTest.java` — 6 unit tests

The new test class pins the contract:

1. `bareCFunctionProducesSimpleMangledName` — a C-style
   1-arg function mangles to `"foo(int)"`.
2. `overloadedFunctionsGetDistinctMangledNames` — `ns::foo(int, char*)`
   vs `ns::foo(double, char*)` produce distinct mangled names.
3. `returnTypeDoesNotAffectMangledName` — two functions with
   the same parameter list but different return types produce
   the **same** mangled name (mirroring C++ overloading).
4. `namespacePathIsPartOfMangledName` —
   `CWE23_..._ifstream_01::badSink` vs
   `CWE23_..._fopen_01::badSink` produce distinct mangled names
   (the Juliet s01-bucket case the user is sensitive to).
5. `emptyParameterListProducesEmptyParens` — a zero-arg function
   mangles to `"name()"`, with the empty parens as a stable
   "this is a function" signal.
6. `julietCwe23RealSourceHasMangledName` — end-to-end check
   that a real Juliet source builds through the TAC builder
   and produces non-empty, unique, qualified-prefixed mangled
   names for every function in the TU.

All 6 tests pass on the first run; the 170-test fathom-tac
suite (including the existing R88A-1 / R89-2 tests) continues
to pass.

## Metric impact

| Metric | R88A-1 baseline | R89-4 (this change) | Δ |
|---|---|---|---|
| TP | 34090 | 34090 | 0 |
| FP | 10703 | 10703 | 0 |
| P | 76.1% | 76.1% | 0.0 |
| R | 59.8% | 59.8% | 0.0 |

No change — the change is metadata-only. The `name()` and
`qualifiedName()` fields are preserved exactly as they were
in R88A-1; the new `mangledName()` is additive.

## What did NOT change

- `TacFunction.name()` still returns the bare leaf name. Every
  consumer that keys off the bare form (`TaintChecker`,
  `MemoryLeakChecker`, `AbstractJulietTestRunner.expandFamilyNames`,
  `SuppressionRule` pattern matching) is unchanged.
- `TacFunction.qualifiedName()` is unchanged — the R89-2
  metadata-only addition (namespace stack + qualified name
  field) is preserved.
- The IR callee operands are still emitted as bare names (e.g.
  `Call(dst, TacConst("badSink"), args)`). R89-2's first
  attempt to prefix IR callee names with caller namespace
  caused CWE-590 TP 966→360 and CWE-762 TP 1320→0 regressions
  (see R89-2 report) and was rolled back; the current R89-4
  leaves the IR alone.
- `GlobalFunctionId` is still keyed off the bare name (see
  `InMemoryGlobalTACStore.newId`). Switching it to the
  mangled name is R89-5.

## Why metadata-only first

R89-2's first attempt at namespace-prefixed IR names broke
the cross-TU call lookup (CWE-590 / CWE-762 regressed by
~600 TP combined). The root cause was that several
`GlobalFunctionId` / `TaintChecker` consumers expect the bare
name in specific places, and changing the IR callee name
broke those lookups. R89-4 deliberately adds the mangled
name as a parallel field without touching the IR, so:

- The R88A-1 metric is preserved exactly.
- A future R89-5 / R89-6 / R89-7 can opt into the mangled
  name for specific call sites (e.g. `GlobalCallGraphBuilder
  .resolveToRealFunction`) without forcing every consumer
  to switch at once.
- The unit tests document the contract; if R89-5 tries to
  make `GlobalFunctionId` use `mangledName()` and breaks a
  consumer, the test will fail with a clear message about
  the change.

## Recommended next steps (R89-5 / R89-6 / R89-7)

The R89-2 / R89-3 / R89-4 trio lays the foundation. The
remaining R89 work:

| Round | Scope | Goal |
|---|---|---|
| R89-5 | Cross-TU call resolution | Switch `GlobalFunctionId` (or add a parallel `MangledGlobalFunctionId`) to key off `mangledName()`. The call graph builder's `resolveToRealFunction` step uses the mangled name to find the callee even when the IR callee operand is bare. The expected benefit: a call to `foo(somePtr, c)` in TU A correctly resolves to the `foo(int*, char*)` overload in TU B, not the `foo(double, char*)` overload. |
| R89-6 | Domain-sensitive analysis | Extend `FieldSensitivePointsTo` to track string-domain vs numeric-domain taint separately. The current implementation over-taints across domains (e.g. an integer taint source flowing into a string sink is a legitimate warning; the reverse is suspicious). Generate new cross-domain test cases. |
| R89-7 | Remove `buildJulietRules()` | After R89-5 / R89-6 land, the cross-function dataflow (R5 deferred + postPass + mangled-name cross-TU lookup + domain-sensitive taint) should be precise enough that the Juliet-specific suppression is no longer needed. Remove `buildJulietRules()` and the metric should improve (or hold steady). |

The user explicitly asked for "domain sensitive" analysis
enhancement. R89-6 will require new test cases the corpus
doesn't yet provide — the user suggested "可以主动生成一部分
域敏感+跨TU的用例进行补充支持" (generate supplementary
domain-sensitive + cross-TU test cases). That generation
work is part of R89-6 and depends on R89-5's mangled-name
cross-TU infrastructure.

## Appendix: code locations

| File | Lines | Change |
|---|---|---|
| `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/ir/TacFunction.java` | 11-103 (class doc) + 14-25 (mangledName javadoc) + 88-100 (computeMangledName static) + 116-118 (mangledName getter) | NEW `mangledName` field, public static `computeMangledName` helper |
| `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/DeclarationTranslator.java` | 163 (entry comment) | Updated to log the mangled name alongside the qualified name |
| `fathom-tac/src/test/java/io/github/maijunsec/fathom/tac/translate/R89MangledNameTest.java` | (whole file) | NEW: 6 unit tests pinning the contract |
| `fathom-tac/docs/R89-4-MANGLED-NAME-2026-07-23.md` | (this file) | NEW |

No source code in the production engine (`fathom-dfa/src/main/`)
was modified. The mangled name is forward-looking metadata
that R89-5 will adopt in `GlobalFunctionId` once the
cross-TU call resolution infrastructure is in place.
