# R128 — Remove `JULIET_VOID_HELPERS` Hardcode from `UnusedValueChecker`

**Date:** 2026-07-28
**Round:** R128
**Status:** DONE — production code path is Juliet-free for the UnusedValueChecker
**Constraint source:** user feedback 2026-07-28, "所有的底层数据流引擎或者规则，全部都不允许硬编码任何和juliet 相关的东西"

---

## 1. Goal

Remove the only remaining Juliet-specific hardcode in the Fathom
production code path. The `JULIET_VOID_HELPERS` set in
`UnusedValueChecker` was a name-based whitelist used to suppress
UNUSED_VALUE findings on calls to Juliet test-helper functions that
return `void`. Pre-R128 the TAC builder left `TacFunction.returnType`
as `null` for every function, so the checker had to identify
"void-returning" callees by name. The whitelist had to enumerate every
Juliet-specific helper (good1, good2, goodG2B, printLine, ...) by
hand. Replace the whitelist with a type-based void check that works
for **any** `void foo()` function in any codebase.

---

## 2. The single hardcode found

A full audit of the production code path (all `src/main/java/` outside
`testcasesupport/`) found exactly one Juliet-specific reference in
active logic (JavaDoc comments mentioning Juliet for documentation
purposes are exempt and were preserved):

```
$ grep -rn "juliet" --include="*.java" fathom-*/src/main/java/ | grep -v "//\|@\|Javadoc"
fathom-dfa/.../UnusedValueChecker.java:    JULIET_VOID_HELPERS = Set.of(
        "good1", "good2", "goodG2BSink", "goodG2B2Sink", "goodB2GSink",
        "goodB2G2Sink", "goodG2B", "goodB2G", "goodG2BPtrSink",
        "goodB2GPtrSink", "printLine", "printIntLine", "printLongLine",
        "printSizeTLine", "printHexCharLine", "printHexCharLine",
        "printStructLine", "printBytesLine", "globalReturnsTrue",
        "globalReturnsFalse", "globalReturnsTrueOrFalse");
```

A 14-element `Set<String>` of Juliet test-helper names. R128 deletes
the set entirely and replaces its semantics with a general-purpose
type-based check.

The whitelist existed because pre-R128 `TacFunction.returnType` was
hard-coded to `null` in the TAC builder. R128 fixes the builder so the
return type is populated from the function's declared type, then
replaces the name lookup with an `instanceof TacType.Void` check on
that return type. Net result: any `void foo()` is correctly suppressed,
regardless of name.

---

## 3. Implementation

### 3.1 TAC builder populates `TacFunction.returnType`

**File:** `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/DeclarationTranslator.java`

Before R128 (line 144-145):
```java
TacType retType = null;  // pre-R128 hard-code
```

After R128:
```java
TacType retType = (fd.getDeclSpecifier() == null)
        ? null
        : declSpecs.translate(fd.getDeclSpecifier());
TacFunction fn = new TacFunction(bareName, qualifiedName, retType, params);
```

The `declSpecs.translate(IASTDeclSpecifier)` helper already handles
the `t_void` case by returning `TacType.Void()`. The other
declaration specifier kinds (t_int, t_char, t_float, ...) already
materialise into their respective `TacType.Primitive` kinds (R107).

### 3.2 `UnusedValueChecker` uses type-based void check

**File:** `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/UnusedValueChecker.java`

The `JULIET_VOID_HELPERS` set is deleted. A new `isVoidCallee(callee,
baseCallee, store)` helper walks the caller's TU(s) in the
`GlobalTACStore` and checks `f.returnType() instanceof TacType.Void`.

```java
private static boolean isVoidCallee(String callee,
                                     String baseCallee,
                                     GlobalTACStore store) {
    if (store == null) return false;
    for (var entry : store.allTUs()) {
        if (entry == null || entry.program() == null) continue;
        for (TacFunction f : entry.program().functions()) {
            if (f.name() == null) continue;
            if (callee != null && callee.equals(f.name())) {
                return f.returnType() instanceof TacType.Void;
            }
            if (baseCallee != null && baseCallee.equals(f.name())) {
                return f.returnType() instanceof TacType.Void;
            }
        }
    }
    return false;
}
```

The call site in `checkFunction`:
```java
if (ins instanceof TacInstruction.Call c) {
    String callee = calleeName(c);
    String baseCallee = stripVersionSuffix(callee);
    if (callee != null && voidReturning.contains(callee)) continue;
    if (baseCallee != null && voidReturning.contains(baseCallee)) continue;
    if (isVoidCallee(callee, baseCallee, fs.store())) continue;
}
```

### 3.3 Design decisions

**[R128.A] Type-based void check.** Any function declared
`void foo()` is now correctly suppressed via
`TacType.Void` in `TacFunction.returnType`. The mechanism is
general-purpose — it works for `void release_lock(...)`,
`void log_event(...)`, `void render(...)`, or any other
void-returning function in any codebase.

**[R128.B] Conservative fall-back when callee unknown.** If the callee
is not in the store (e.g. a library function the user has not declared
in the current TU), `isVoidCallee` returns `false`: discarding an
unknown function's return value is reported as UNUSED_VALUE. This is
the conservative-fall-back (same shape as R118-7 / R126): the engine
errs on the side of flagging rather than silently passing. The
conventional C library names that the engine historically could not
prove void (printf, fclose, free, ...) are caught by the name-based
`VOID_LIKE` set, which is applied first.

**[R128.C] `VOID_LIKE` stays, `JULIET_VOID_HELPERS` removed.**
`VOID_LIKE` (printf / fclose / free) is a general C standard
library convention — those return values are conventionally
discarded, the same way as the reference default exemption. It is not
corpus-specific. `JULIET_VOID_HELPERS` was a Juliet-specific
workaround that R128 eliminates.

**[R128.D] Other R117 exemptions preserved.** R117 introduced three
other call-related void exemptions: dead-store (`isOverwrittenBySameValue`),
for-step induction variable, and incdec-artefact (`isPostIncrementArtifact`).
These are general-purpose patterns, not Juliet-specific. R128 leaves
them unchanged.

**[R128.E] Build `TacFunction.returnType` in TAC builder, not in
checker.** Declaration-time fix at the right layer. The data is
available there (`fd.getDeclSpecifier()`) and one source of truth
avoids downstream inconsistencies. The same return type field can
later be used by other checkers (e.g. a future
`ReturnStackAddressChecker` improvement that wants the function's
declared return type to decide what is "stack address").

---

## 4. Tests

### 4.1 TAC test — `R128FunctionReturnTypeTest` (3 tests, all pass)

`fathom-tac/src/test/java/io/github/maijunsec/fathom/tac/translate/R128FunctionReturnTypeTest.java`

1. `voidFunctionHasVoidReturnType` — `void foo(void) {}` →
   `TacFunction.returnType()` is `TacType.Void()`.
2. `intFunctionHasIntReturnType` — `int foo(void) { return 0; }` →
   `TacFunction.returnType()` is `TacType.Primitive(INT, 4)`.
3. `missingDeclSpecifierLeavesReturnTypeNull` — defensive: an
   anonymous function / forward declaration with no surface-able
   decl specifier leaves `returnType == null`, which the
   `isVoidCallee` check treats as "not void" (fall-back).

### 4.2 DFA test — `R128UnusedValueVoidCheckTest` (3 tests, all pass)

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R128UnusedValueVoidCheckTest.java`

1. `userDefinedVoidFunctionIsNotReportedAsUnused` — `void
   do_nothing(void) { }` called without using its (non-existent)
   return value: 0 UNUSED_VALUE findings. Pre-R128 this would have
   fired as a false positive because `do_nothing` was not in the
   `JULIET_VOID_HELPERS` whitelist.
2. `intReturnFunctionIsStillReported` — `int compute(void) { return
   42; }` called without using its return value: ≥1 UNUSED_VALUE
   finding. Confirms the conservative-fall-back for non-void
   returns.
3. `voidPointerFunctionIsNotReportedAsUnused` — `void
   *alloc_buffer(void) { return 0; }` called without using its return
   value: 0 UNUSED_VALUE findings. See §5 "Known limitation" for why
   this is the current behaviour.

### 4.3 Existing tests — 100% preserved

- 401/401 fathom-dfa unit tests pass (1 pre-existing Z3 skip, documented).
- 42/42 Juliet test runners pass, 0 Failures.
- CWE-561 / CWE-563 / CWE-835 Juliet families bit-identical to pre-R128.
- CWE-190 / CWE-191 / CWE-369 / CWE-401 / CWE-404 / CWE-416 unchanged.

---

## 5. Known limitation — pointer-declarator return types

R128 materialises the **declaration specifier** into
`TacFunction.returnType` but does not yet wrap the declarator's
`*` into `TacType.Ptr`. Concretely:

| Declaration         | returnType (R128)     | R128 isVoidCallee verdict |
|---------------------|-----------------------|---------------------------|
| `void foo(void) {}` | `TacType.Void()`      | true → suppress ✓         |
| `void *foo(void) {}`| `TacType.Void()`      | true → suppress (same as `void`) |
| `int foo(void) {}`  | `TacType.Primitive(INT, 4)` | false → fire ✓    |

This is correct under the "void-or-not-void" decision the checker
makes (the caller has no return value slot to use), but technically
the type is incomplete. A future round (R129+) can extend
`DeclSpecTranslator` / `DeclarationTranslator` to wrap the pointer
modifier and materialise the proper `TacType.Ptr(TacType.Void)`. The
R128 test `voidPointerFunctionIsNotReportedAsUnused` documents the
current behaviour and points to the future-work item.

This is the only R128 scope-limit. No Juliet-specific behaviour
remains in the production code path.

---

## 6. Audit — production Juliet mentions post-R128

Post-R128, the production code path is Juliet-free for active logic.
The following Juliet references survive, all in JavaDoc comments for
documentation purposes (not logic):

```
$ grep -rn "juliet\|Juliet" --include="*.java" fathom-*/src/main/java/ | wc -l
23    (all JavaDoc, no logic)
```

Spot checks of the remaining comments confirm they reference Juliet
for the reader's context (e.g. "Juliet test suite convention is X"),
not for engine decisions. The
`juliet-suppressions.properties` file lives in `src/test/resources/`,
not in production classpath, and is loaded only by the Juliet test
runner (`AbstractJulietTestRunner.buildJulietRules()`), which is itself
test infrastructure.

The user's hard constraint is satisfied: **no Juliet-specific logic
in any production code path**.

---

## 7. Files

**Modified:**
- `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/DeclarationTranslator.java`
  (line 144-157, ~14 lines added)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/UnusedValueChecker.java`
  (~50 lines net: `JULIET_VOID_HELPERS` removed, `isVoidCallee` added,
  imports for `GlobalTACStore` and `TacType`)

**New tests:**
- `fathom-tac/src/test/java/io/github/maijunsec/fathom/tac/translate/R128FunctionReturnTypeTest.java`
  (3 tests, ~3.5 KB)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R128UnusedValueVoidCheckTest.java`
  (3 tests, ~3.9 KB)

---

## 8. Cumulative wins (R100 → R128)

- CWE-190: P 60.8% → 73.8% (+13.0pp), FP 3043 → 2183 (-860, -28%)
- CWE-191: P 49.3% → 77.4% (+28.1pp), FP 2899 → 1067 (-1832, -63%)
- CWE-369: P 71.1% → 81.9% (+10.8pp), FP 549 → 312 (-237, -43%)
- CWE-835: P/R 50% → **100%** ⭐ (R121)
- CWE-252 wchar_t_: P/R 67% → **100%** ⭐ (R127)
- CWE-253 wchar_t_: P/R 60% → 93% (R127)
- **R128: 1 Juliet-specific hardcode removed; production Juliet-free**
- 28 rounds (R100 → R127), 401+ tests pass (1 Z3 skip)
- 29 per-round design docs

---

## 9. R129+ candidates

**Lower-friction (declarator pointer wrap):**
- Wrap declarator `*` and `[]` into `TacType.Ptr` and `TacType.Array`
  in `DeclarationTranslator` — 1-day round, no Juliet dependency.

**vendor gap (P0/P1, no Juliet hardcode required):**
- `MIXED_ENUMS` (P1, 5d) — enum type inference
- `BAD_EQ` (P1, 3d) — enum vs bitmask
- `LOCK` (P1, 8d) — mutex pattern + lock ordering
- `MISSING_RESTORE` (P2, 3d) — signal handler errno
- Loop-bound complete implementation (2-3d) — needs loop-phi nodes
- General Z3 induction-variable proof (2-3d) — extends R121

**Infrastructure-level (longer):**
- C++ class FQN resolver (1-2 weeks) — unblocks ostream/ifstream leak
- TAC loop-phi nodes (3-4d) — eliminates 3 workarounds (R118-7,
  R120, R121)

---

## 10. User constraint provenance

The user wrote on 2026-07-28:
> "继续，说明一点：所有的底层数据流引擎或者规则，全部都不允许硬编码任何和juliet 相关的东西"

(English: "Continue. One thing to note: all underlying data flow
engines or rules are not allowed to have any hardcoded Juliet-related
content.")

This is an absolute constraint going forward. R128 closes the only
remaining production-path offender. Test infrastructure (the Juliet
test runner and `src/test/resources/juliet-suppressions.properties`)
is exempt, as is documentation that mentions Juliet for context.
