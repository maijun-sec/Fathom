# R119-2: C++ Ctor Name Preservation — Attempted, Reverted

**Date:** 2026-07-27
**Status:** REVERTED (documented)
**Branch of:** R118-3 ofstream/ifstream leak detection
limitation.
**Scope:** ~15 lines in `InitializerTranslator.java` plus
two test cases (reverted).

---

## 1. Background

R118-3 added `pthread_mutex_lock` / `EnterCriticalSection`
to `resource.alloc` and `pthread_mutex_unlock` /
`LeaveCriticalSection` to `resource.free`. R118-3 also
documented two known limitations, of which one was:

> C++ ostream / ifstream leak detection: requires either
> the TAC builder to preserve C++ class names in
> constructor calls, or `MemoryLeakChecker` to add a
> `ctor#X` → family mapping.

The TAC builder currently lowers C++ constructor calls
to a `TacConst` whose value is `"ctor#" + varName` (e.g.
`"ctor#out"` for `std::ofstream out("file.txt")`). The
default `MemoryLeakChecker` does not recognise the
`ctor#<varName>` pattern, so an un-closed ofstream is
not reported as a leak. R118-3 documented this as a
limitation requiring a TAC-builder change.

R119-2 attempted to fix this by changing
`InitializerTranslator.applyConstructor` to use
`target.type().name()` (the C++ class name from the
`TacType.Struct.name` field) instead of `varName` as the
callee name. The attempt was reverted after a unit
test showed the type info is insufficient.

---

## 2. The Attempted Change

The R119-2 attempted change was to `InitializerTranslator.applyConstructor`:

```java
// R119-2 (attempted):
TacType calleeType = target.type();
String typeName = null;
if (calleeType instanceof TacType.Struct s) {
    typeName = s.name();           // e.g. "std::ofstream"
} else if (calleeType != null) {
    typeName = calleeType.toString();
}
String calleeName = (typeName != null && !typeName.isEmpty()
        && !"unknown".equalsIgnoreCase(typeName))
        ? "ctor#" + typeName
        : "ctor#" + varName;       // fallback
```

The expected behavior was that
`std::ofstream out("file.txt")` would lower as a Call to
`"ctor#std::ofstream"` (the C++ class name in
`TacType.Struct.name`), and a `MemoryLeakChecker` could
then add `ctor#std::ofstream` / `ctor#std::ifstream` /
`ctor#std::fstream` / `ctor#std::stringstream` to
`resource.alloc` (file family) so the missing
`out.close()` is reported as a leak.

A new test `R118OstreamMutexLeakTest.reportsCtorNameContainsTypeName`
was added to verify the ctor call's callee name
contains `ofstream`.

---

## 3. Why It Was Reverted

The new test failed with:

```
expected ctor#<typename> call with ofstream in name, but none found
```

Debug output showed the actual TAC:

```
Function: test
  Call: out_0 = "ctor#int"("file.txt") calleeName=ctor#int targetType=int
```

The TAC builder does not have FQN / classpath resolution
for C++ types. The `std::ofstream` type, which lives in
the `std::` namespace and is declared in `<fstream>`,
falls back to the default type (`int`) when the TAC
builder cannot resolve the type. The ctor call's
callee is therefore `"ctor#int"`, not
`"ctor#std::ofstream"`.

The R119-2 attempt was a no-op: the new type-name
extraction code path is reached, but `target.type()`
returns `int` (the fallback), so the callee is
`"ctor#int"`, no better than the old `"ctor#out"`.

The real fix requires a TAC type solver (FQN / classpath
resolution for C++ classes), which is a much larger
R119+ effort. R119-2 reverted the change in
`InitializerTranslator` and kept the old
`"ctor#" + varName` behaviour.

---

## 4. What R119-2 Learned

1. **The TAC builder has no FQN resolution for C++ types.**
   The TAC type system has a `TacType.Struct` record
   with a `name` field, but the type solver that would
   populate the `name` field with `"std::ofstream"`
   does not exist. The TAC builder consults the
   classpath for primitive types (int / long / double
   / etc.) and for C-typedef'd types, but it does not
   consult the classpath for C++ class types. R86
   (macro expander) handled `#define` macros, R107
   handled C width modifiers, R110 handled inttypes.h
   builtin macros — but the C++ class name resolution
   is a much larger architectural addition (it would
   require a full CDT name resolver, which Fathom
   currently bypasses).

2. **The C++ ostream / ifstream leak detection
   limitation is real and well-documented.** R118-3
   documented it; R119-2 attempted and failed. The
   limitation is not "fix the ctor callee name" — it is
   "implement a C++ class name resolver in the TAC
   builder" — a much larger effort than the R118-3
   issue tracking suggested. R119-2 is therefore
   deferred until R120+ (a real C++ class resolver
   round).

3. **The `ctor#<varName>` placeholder is intentionally
   arbitrary.** The `varName` is the local variable
   name in the C++ source (e.g. `out` for `std::ofstream
   out(...)`). It is not a stable identifier (the same
   C++ class can be assigned to a variable of any
   name), so the `MemoryLeakChecker` cannot have a
   meaningful `ctor#<varName>` → family mapping. The
   R118-3 documentation was correct: the fix needs the
   C++ class name in the callee operand.

4. **Even with the type resolver, the fix is local.**
   Once the TAC builder resolves `std::ofstream` to
   `TacType.Struct("std::ofstream", ...)`, the R119-2
   attempted change (use `Struct.name()` as the callee
   suffix) becomes a one-line, sound fix. The
   `MemoryLeakChecker` side of the change (add
   `ctor#std::ofstream` etc. to `resource.alloc`) is
   also a one-line addition. The R119-2 attempt is
   therefore preserved as a partial implementation:
   when the TAC type resolver is added, the
   `InitializerTranslator` change can be re-applied
   verbatim.

---

## 5. What Was Reverted

- `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/InitializerTranslator.java`:
  the `applyConstructor` body is restored to the
  pre-R119-2 form (`"ctor#" + varName`), with a
  comment documenting the R119-2 attempt and the
  underlying type-solver limitation.
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R118OstreamMutexLeakTest.java`:
  the `reportsCtorNameContainsTypeName` test is
  removed; the `reportsOfstreamNotClosed` test is
  restored to its R118-3 smoke-only form (no
  assertion).

All 380 dfa unit tests pass with 1 Z3 skip. The
35-CWE Juliet baseline is bit-identical for
CWE-190/191/369/401/404.

---

## 6. Next Steps (R120+)

A real fix to the C++ ostream / ifstream leak detection
requires:

1. **A TAC type solver** (large effort). Fathom
   currently parses the source but does not run a full
   CDT name resolver. The minimum viable change is a
   C++ class registry (a list of `{name, FQN,
   header}` entries for the C++ standard library
   types: `ofstream`, `ifstream`, `fstream`,
   `stringstream`, `ostringstream`, `wostringstream`,
   ...) populated at parse time from the `#include`
   directives. The registry would then be consulted
   when lowering a C++ ctor call, and the type's
   `name` field would be populated with the FQN.

2. **R119-2 partial implementation** (small effort, no
   re-implementation needed). The
   `InitializerTranslator.applyConstructor` change to
   use `target.type().name()` as the callee suffix is
   the right fix; it can be re-applied verbatim once
   step 1 is in place.

3. **`MemoryLeakChecker` registry update** (small
   effort). Once the callee name is
   `ctor#std::ofstream`, the
   `sink-families.properties` `file.alloc` set can be
   extended with `ctor#std::ofstream` /
   `ctor#std::ifstream` / `ctor#std::fstream` /
   `ctor#std::stringstream` etc. (or a pattern like
   `ctor#std::*stream`).

Estimated total effort: 1-2 weeks for step 1 (the type
solver), 1 day for step 2 (R119-2 re-application), 1
hour for step 3 (registry update). The C++ class
registry is the only large piece; steps 2 and 3 are
trivial.

The C++ ostream leak detection is therefore a real
R120+ deliverable, not a R119 task. R119-1 (the
pthread_mutex free detection) and R118-7 (the
INFINITE_LOOP FP fix) are the realised R119 wins.
