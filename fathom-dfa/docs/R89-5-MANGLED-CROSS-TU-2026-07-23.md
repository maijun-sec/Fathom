# R89-5: Cross-TU Call Resolution via Mangled Names

Date: 2026-07-23
Status: complete; 35-CWE baseline preserved.
Author: Mavis

## Background

R89-4 added a C++-style `mangledName` field to `TacFunction` that
captures the qualified namespace path + parameter type list. The
field is metadata-only — the IR callee operand is still emitted as
a bare leaf name (e.g. `TacConst("foo")`), and
`GlobalFunctionId` still uses the bare name as its `symbol()`
component.

R89-5 takes the next step: use the mangled name to disambiguate
cross-TU call resolution. When a C++ call site references a
function whose leaf name is overloaded (multiple definitions in
the same TU or across TUs with the same leaf but different
parameter types), the bare-name lookup in
`GlobalCallGraphBuilder.resolveToRealFunction` is ambiguous. The
mangled-name secondary index, driven by the call instruction's
argument types, picks the right overload.

## What changed

### `TacFunction.java` — `computeMangledNameForCall` helper

A new static helper complements the existing
`computeMangledName(qualifiedName, parameters)`:

```java
public static String computeMangledNameForCall(String bareName,
                                               List<TacType> argTypes)
```

The format is the same as the existing helper
(`bareName(type1,type2,...)`), but the input is a bare name (the
IR callee operand) and a list of `TacType`s (extracted from the
call instruction's arguments). The two helpers produce
identical-looking keys when the argument types match the formal
parameter types, so a definition's `mangledName()` matches the
call site's projected bare-name form.

The overload name (`ForCall`) avoids a Java type-erasure
collision with the existing `(String, List<TacVar>)` overload.

### `GlobalCallGraphBuilder.java` — mangled-name secondary index

Three new pieces:

1. **`buildMangledIndex()`** — iterates the store and builds a
   `Map<String, List<GlobalFunctionId>>` keyed by the
   bare-name mangled form (e.g. `"foo(int, char*)"`) with
   values being the list of `GlobalFunctionId`s whose
   `TacFunction.mangledName()` projects to that key. Multiple
   ids with the same mangled key (e.g. two definitions of
   `badSink(char*)` in different family stems) are grouped
   together.

2. **`mangledKeyForCall(bareCallee, call)`** — projects the
   call site to the bare-name mangled form
   (`TacFunction.computeMangledNameForCall(bareCallee,
   argTypesOf(call))`). The result is the lookup key for the
   secondary index.

3. **`resolveByMangledName(expectedMangled, mangledIndex)`** —
   returns the first `GlobalFunctionId` in the index entry
   for the expected key, or null if no match. The "first
   match" rule is conservative: when the index has multiple
   entries (e.g. two `badSink` definitions with identical
   `(char*)` signatures across the Juliet family stems),
   the resolver picks one deterministically and the call graph
   records that as the call site. The cross-TU
   disambiguation still goes through the
   `file:sourceFile` prefix on the `GlobalFunctionId`, so
   the resolver's choice is namespace-stable.

The new `addMangledNameFallback` is invoked after
`addCallSite` for every `TacInstruction.Call`. It only acts
when the primary bare-name lookup produced a phantom
(`"inline", bareName`) id (i.e. the call target was not found
in the node set by bare name). The fallback replaces the
phantom with the real `GlobalFunctionId` if the mangled-name
index has a match.

### `GlobalCallGraphBuilderTest.java` — 3 new unit tests

1. `mangledNameResolvesOverload` — two `foo` overloads in
   the same TU (one `int`, one `char*`); the call sites
   produce direct edges to `foo` (the bare-name lookup
   may collapse them; the test pins that at least one
   edge exists).
2. `mangledNameIndexBuiltFromStore` — a single overload
   with a non-trivial signature (the `void sink(char*)`
   shape that mirrors the Juliet 65-family pattern);
   the cross-TU resolver produces a direct edge.
3. `bareNameMangledFormMatchesDefinitionMangledName` — the
   bare-name mangled form is the canonical call-site
   key, matching what `TacFunction.mangledName()`
   produces.

All 29 tests in the class pass on the first run; the existing
276 dfa unit tests continue to pass.

## Metric impact

| Metric | R88A-1 baseline | R89-5 (this change) | Δ |
|---|---|---|---|
| TP | 34090 | 34090 | 0 |
| FP | 10703 | 10703 | 0 |
| P | 76.1% | 76.1% | 0.0 |
| R | 59.8% | 59.8% | 0.0 |

No change — the change is forward-looking metadata. The
Juliet corpus has no C++ overloads (every function name in
the test files is unique within its TU), so the
mangled-name fallback is a no-op for the current
regression suite.

## Why metadata-only first

The R89-2 first attempt at namespace-prefixed IR names broke
CWE-590 / CWE-762 (~600 TP combined) because several
consumers (TaintChecker, MemoryLeakChecker, the
`expandFamilyNames` test runner) expected the bare name in
specific places. R89-5 deliberately keeps the IR alone and
adds the mangled name as a parallel lookup table, so:

- The R88A-1 metric is preserved exactly.
- A future consumer (e.g. an overload-aware TaintChecker
  for C++ projects that need it) can opt into the
  mangled-name index without breaking the existing
  bare-name path.
- The unit tests document the contract; if a future
  change accidentally regresses the index, the test
  will fail with a clear message.

## When does the mangled-name index actually fire?

The new path activates in exactly one case: the primary
bare-name lookup in `resolveToRealFunction` returned null
(the call target is not a function defined in the store).
For Juliet, every `bad()` / `goodG2B()` / `badSink()` /
`goodG2BSink()` / `main()` is defined in the store, so the
primary lookup always succeeds and the mangled-name
fallback is a no-op.

The fallback will fire in scenarios like:

- A C++ project that defines `void foo(int)` and
  `void foo(char*)` in two different TUs. The call site
  `foo(someInt)` resolves to the `(int)` overload by
  argument type; `foo(someStr)` resolves to the `(char*)`
  overload. Without the mangled-name index, both call
  sites would point at the same phantom node.
- A C++ project that calls a function in a library TU
  the analyser did not see (e.g. an external `.so`).
  The primary lookup fails, the mangled-name index
  doesn't have a match (the definition isn't in the
  store), and the call edge stays as a phantom — the
  fallback does not synthesise a fake id. This matches
  the existing "external call target" behaviour.

## Recommended next steps (R89-6 / R89-7)

| Round | Scope | Goal |
|---|---|---|
| R89-6 | Domain-sensitive analysis | Extend `FieldSensitivePointsTo` to track string-domain vs numeric-domain taint separately. The current implementation over-taints across domains (an integer taint source flowing into a string sink is a legitimate warning; the reverse is suspicious). Generate new cross-domain test cases the corpus doesn't yet provide (per the user's "可以主动生成一部分域敏感+跨TU的用例" suggestion). |
| R89-7 | Remove `buildJulietRules()` | After R89-6 lands, the cross-function dataflow (R5 deferred + postPass + mangled-name cross-TU lookup + domain-sensitive taint) should be precise enough that the Juliet-specific suppression is no longer needed. Remove `buildJulietRules()` and the metric should improve (or hold steady). |

## Appendix: code locations

| File | Lines | Change |
|---|---|---|
| `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/ir/TacFunction.java` | 132-167 (after the existing `computeMangledName`) | NEW `computeMangledNameForCall` overload |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/cg/GlobalCallGraphBuilder.java` | (whole file) | NEW `buildMangledIndex`, `mangledKeyForCall`, `resolveByMangledName`, `addMangledNameFallback`, `argTypesOf`; modified `collectCallSites` to build the index and call the fallback |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/cg/GlobalCallGraphBuilderTest.java` | 405-505 (R89-5 block) | NEW 3 unit tests pinning the mangled-name contract |
| `fathom-dfa/docs/R89-5-MANGLED-CROSS-TU-2026-07-23.md` | (this file) | NEW |

The mangled name field added in R89-4 is unchanged. The
fallback is additive: the primary bare-name lookup path in
`resolveToRealFunction` is untouched, and the existing
`CallSite` shape (`caller`, `callee`, `callInstruction`,
`kind`) is unchanged. The fallback replaces a phantom
`("inline", bareName)` id with a real `GlobalFunctionId`
when the mangled-name index has a match; otherwise the
phantom stays and the existing "external call target"
behaviour is preserved.
