# R87B: CallGraph Library Classification + Qualified-Name Resolution

**Date**: 2026-07-22
**Status**: ✅ Complete; R86 baseline preserved (35-CWE TP=30306 FP=9987 P=75.2% R=53.1%)

---

## 1. Motivation

The 35-CWE Juliet corpus already runs at R=53.1%, P=75.2% with
R86's `GlobalCallGraphBuilder` doing single-TU + cross-TU
synthetic-edge resolution. Two structural gaps remained, both of
which pollute the dataflow worklist and bias the cross-TU
resolution heuristic:

1. **Phantom library calls.** The TAC builder lowers every
   `printf`/`fopen`/`malloc`/… call to a `TacConst(String)` operand
   with the function name. `GlobalCallGraphBuilder.resolveToRealFunction`
   then fails to find a matching real function, and the call is
   recorded as a `DIRECT` edge to a phantom `("inline", "printf")`
   node — a node that has no body, no source, no parameters, and
   soaks up worklist cycles. The same is true for `INDIRECT` calls
   to library functions reached through function pointers.

2. **Qualified-name misses.** C++ writes a call like
   `Juliet::bad()` into the AST as a `IASTIdExpression` with the
   qualified text. The TAC builder sometimes emits the call with
   the qualified name; the resolver only matches the unqualified
   one. The edge then dangles in the graph as `("inline", "NS::bad")`
   with no in-store body to attach the dataflow finding to.

## 2. R87B implementation

### 2.1 `LibraryCallClassifier`

`io.github.maijunsec.fathom.dfa.cg.LibraryCallClassifier` is a small named-function
recogniser. The default set covers the C89 / C99 / POSIX-1 /
C++17 surface that the Juliet 1.3 corpus actually calls (about
130 names including `printf`, `fopen`, `malloc`, `free`, the
Winsock API, the MSVCRT `CreateFile*` family, and the Juliet
helper `printLine`/`globalReturnsTrue`). Callers can extend it at
runtime with `addToLibrarySet(name)`; the static factory
`standardSet()` returns the baseline.

### 2.2 New `CallSite.Kind.LIBRARY`

`CallSite.Kind` gained a third value. Library-classified calls get
`("library", name)` as the callee id and are tagged `LIBRARY` so
the dataflow worklist can recognise them as opaque sinks
(`fopen`/`socket`/…) without spawning a phantom body. The
existing `DIRECT` and `INDIRECT` kinds are unchanged so the R86
behaviour is preserved when the toggle is off.

### 2.3 `withLibraryClassification(boolean)` toggle

Library classification is opt-in. `GlobalCallGraphBuilder` accepts
`.withLibraryClassification(true)`; default is `false` (R86
behaviour). When off, every call goes through the legacy
direct/indirect path exactly as before.

### 2.4 Qualified-name resolution

`resolveToRealFunction` now also tries the input symbol with the
trailing `::name` suffix stripped. A call operand of `NS::func`
matches a real store id of either `func` (in the unqualified form)
or any other `NS::*` that lives in the store. This is the common
pattern in C++ test sources: the function declaration is bare
`func()` inside a namespace block, but the call site (or a
macro that lowers the call) emits the qualified name.

## 3. Verification

| Suite | Result |
|---|---|
| `GlobalCallGraphBuilderTest` (R86 regression guard, 26 tests) | 26/26 ✅ |
| `R87BLibraryCallClassifierTest` (R87B new, 4 tests) | 4/4 ✅ |
| Full `mvn test` (9 modules, 833 methods) | 0 failures, 0 errors ✅ |
| 35-CWE Juliet (R86 baseline) | TP=30306, FP=9987, P=75.2%, R=53.1% — unchanged ✅ |

R87B ships capability without disturbing the R86 default flow.
The library classification is available for opt-in use in
follow-up work; the qualified-name resolver is always on but
returns the same answer for the unqualified case the R86 tests
exercise, so the 26 existing `GlobalCallGraphBuilderTest` cases
remain green.

## 4. Files changed

- **new** `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/cg/LibraryCallClassifier.java`
- **new** `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/cg/R87BLibraryCallClassifierTest.java`
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/cg/CallSite.java` — new `LIBRARY` kind
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/cg/GlobalCallGraphBuilder.java`
  — opt-in library classification, qualified-name resolution
