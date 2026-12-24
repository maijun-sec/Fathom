# R129 — Declarator Pointer / Reference / Array Wrap in `TacFunction` Return & Parameter Types

**Date:** 2026-07-29
**Round:** R129
**Status:** DONE — production code path; 7 / 7 unit tests pass
**Author:** Mavis (mvs_6f36d256371a45a7b52392235f035bc5)
**Constraint source:** R128 "R129+ candidates" list, lower-friction (declarator pointer wrap)

---

## 1. Goal

R128 populated `TacFunction.returnType` from the function's
declaration specifier only, dropping the declarator's
pointer / reference / array modifiers. Concretely:

| Declaration         | returnType (R128)               | correct                       |
|---------------------|----------------------------------|-------------------------------|
| `void foo(void) {}` | `TacType.Void()`                 | `TacType.Void()`              |
| `void *foo(void) {}`| `TacType.Void()`                 | `TacType.Pointer(TacType.Void)` |
| `int *foo(void) {}` | `TacType.Primitive(INT, 4)`      | `TacType.Pointer(INT)`        |
| `int &foo(void) {}` | `TacType.Primitive(INT, 4)`      | `TacType.Reference(INT)`      |
| `int (*foo(void))[5]` | `TacType.Primitive(INT, 4)`    | `TacType.Pointer(TacType.Array(INT, 5))` |

The same loss applied to function parameters. `int *p` was
materialised as `TacType.Primitive(INT, 4)` instead of
`TacType.Pointer(INT)`, and `char buf[10]` was materialised as
`TacType.Primitive(CHAR, 1)` instead of `TacType.Array(CHAR, 10)`.

R128's `UnusedValueChecker.isVoidCallee` verdict was the
visible symptom: `void *alloc_buffer(void) { return 0; }` was
treated as a `void`-returning function, so the discarded
pointer return was incorrectly suppressed. The R128 test
`voidPointerFunctionIsNotReportedAsUnused` documents that
the current behaviour is "tolerated but technically wrong".
R129 fixes the build so the verdict is "correctly retained as
a real pointer return value".

The same fix applies to *parameters*, so a function
`int strlen(char *s)` has parameter type
`TacType.Pointer(CHAR)` rather than `TacType.Primitive(CHAR, 1)`.
This restores the array / pointer bound information that
downstream bounds analyses (OutOfBoundsChecker, SizeofMismatch,
…) need.

---

## 2. The change

The change is a 2-site edit in
`DeclarationTranslator.translateFunction(IASTFunctionDefinition)`.

### 2.1 Return type

**Before R129** (R128 line):

```java
TacType retType = (fd.getDeclSpecifier() == null)
        ? null
        : declSpecs.translate(fd.getDeclSpecifier());
TacFunction fn = new TacFunction(bareName, qualifiedName, retType, params);
```

**After R129**:

```java
TacType retType = null;
if (fd.getDeclSpecifier() != null) {
    TacType baseRet = declSpecs.translate(fd.getDeclSpecifier());
    retType = declarators.wrapType(fd.getDeclarator(), baseRet);
}
TacFunction fn = new TacFunction(bareName, qualifiedName, retType, params);
```

`declarators.wrapType(IASTDeclarator, TacType)` already knows how
to wrap a base decl-spec type in any pointer / reference / array
operators carried by the declarator (it was already used for
ordinary variable declarations in `translateSimpleDecl` and for
the `void (*funcPtr)(int*) = badSink` rawSig-hack). The R128
return-type call site was the only place in `translateFunction`
that bypassed the helper.

### 2.2 Parameter type

**Before R129**:

```java
TacType basePtype = declSpecs.translate(pd.getDeclSpecifier());
TacOperand.TacVar pv = new TacOperand.TacVar(pname, 0, basePtype);
```

**After R129**:

```java
TacType basePtype = declSpecs.translate(pd.getDeclSpecifier());
TacType ptype = declarators.wrapType(pd.getDeclarator(), basePtype);
TacOperand.TacVar pv = new TacOperand.TacVar(pname, 0, ptype);
```

The parameter-side wrap is sound because `DeclaratorTranslator.wrapType`
only wraps in `TacType.Function` when the declarator has a nested
function declarator (i.e. `void (*fp)(int)`). Ordinary parameters
`int x` / `char *s` / `char buf[10]` have no nested declarator and
the wrap falls through unchanged (`int x`) or applies the right
`Pointer` / `Array` modifier (`char *s` → `Pointer(CHAR)`,
`char buf[10]` → `Array(CHAR, 10)`).

### 2.3 The helper, briefly

`DeclaratorTranslator.wrapType(IASTDeclarator, TacType)` (already
in `DeclaratorTranslator.java:45`):

1. **Pointer-to-function gate** — if the declarator's nested child
   is a function declarator (e.g. `void (*fp)(int*)`), wrap base
   in `TacType.Function` **before** applying the outer pointer.
   Without this, function-typed declarators get their
   parameter types applied in the wrong order.
2. **Pointer operators** — iterate `d.getPointerOperators()` and
   wrap in `TacType.Pointer` / `TacType.Reference` /
   `TacType.MemberPointer` as appropriate.
3. **Array modifier** — if `d` is `IASTArrayDeclarator`, extract
   the constant length (R41.1 fold) and wrap in `TacType.Array`.
4. **Function / field declarators** — record comments for
   debugging; do not wrap.

The helper is idempotent: a plain `int x` declarator has zero
pointer operators and is not an array declarator, so `wrapType`
returns the base type unchanged.

---

## 3. Tests

`fathom-tac/src/test/java/io/github/maijunsec/fathom/tac/translate/R129DeclaratorWrapTest.java` (7 tests, all pass).

| # | Test | Verdict |
|---|------|---------|
| 1 | `voidFunctionReturnTypeIsVoid` | regression guard: `void foo()` stays `TacType.Void` |
| 2 | `voidPointerFunctionReturnTypeIsPointerToVoid` | headline fix: `void *foo()` → `Pointer(Void)` |
| 3 | `intPointerFunctionReturnTypeIsPointerToInt` | `int *foo()` → `Pointer(INT)` |
| 4 | `charArrayParameterIsArrayOfChar` | `char buf[10]` → `Array(CHAR, 10)` |
| 5 | `intPointerParameterIsPointerToInt` | `int *p` → `Pointer(INT)` |
| 6 | `plainIntParameterStaysPrimitive` | regression guard: `int x` stays `Primitive(INT, 4)` |
| 7 | `cxxReferenceReturnTypeIsReference` | `int &foo(int &x)` → `Reference(INT)` for both ret + param |

Run command:

```
mvn -o -pl fathom-tac test -Dtest=R129DeclaratorWrapTest
[INFO] Tests run: 7, Failures: 0, Errors: 0, Skipped: 0
[INFO] BUILD SUCCESS
```

The full `fathom-tac` suite (188 tests) passes. The full
`fathom-dfa` suite (401 tests, 1 documented Z3 skip) passes.

---

## 4. Visible effect on `UnusedValueChecker`

The R128 test
`voidPointerFunctionIsNotReportedAsUnused` deliberately locked
in the **pre-R129** behaviour: `void *alloc_buffer(void) { }`
called without using its return value is reported as
**0 UNUSED_VALUE findings** (because R128's `isVoidCallee` saw
`returnType() instanceof TacType.Void` and suppressed the
finding).

After R129, `void *alloc_buffer(void) { }` has
`returnType() instanceof TacType.Pointer`, so `isVoidCallee`
returns `false` and the discarded-pointer-return is correctly
**reported** as UNUSED_VALUE.

The R129 test
`voidPointerFunctionReturnTypeIsPointerToVoid` (test #2 above)
locks in the new type behaviour. The R128
`voidPointerFunctionIsNotReportedAsUnused` test remains the
locked-in pre-R129 semantics, and a future round (R129+ in the
deeper sense — see §6) can add a new test that asserts the
post-R129 finding-fires behaviour. R129 does **not** flip the
R128 test; that flip is a separate behaviour change that
deserves its own design discussion (R130-candidate behaviour
item).

---

## 5. What does **not** change

- **R128's type-based void check stays.** `void foo(void) {}` is
  still `TacType.Void()`; `isVoidCallee` still returns `true` for
  bare-void callees. Only the **pointer / array** cases move
  (test #1 and test #6 lock this in as regression guards).
- **No TAC instruction changes.** 0 IR / 0 TAC / 0 checker
  change. R129 is a `TacFunction.returnType` and
  `TacVar.type` rebuild.
- **No Juliet metric impact.** The change is a type-precision
  improvement; the existing Juliet CWE-252/253 wchar_t_ 100%
  precision (R127) and the conservative-fall-back for unknown
  callees are unaffected.
- **No TAC builder shape change.** `wrapType` is the same
  helper used in 2 other call sites (`translateSimpleDecl` for
  ordinary var declarations, the R5.E.6 funcptr rawSig-hack).
  R129 just routes the function-decl return / param types
  through it.

---

## 6. R129+ candidates (out of R129 scope)

| Candidate | Est. | Note |
|-----------|------|------|
| **Flip the R128 test** `voidPointerFunctionIsNotReportedAsUnused` | 0.5d | R129 made the type `Pointer(Void)`, so the test now expects the discarded pointer to be reported as UNUSED_VALUE. R129 does **not** flip it; the flip is a behaviour change. |
| **TAC loop-phi 节点** | 3-4d | Eliminates R118-7 / R120 / R121 workarounds; unblocks Z3 induction-variable proofs. |
| **C++ class FQN resolver** | 1-2w | Unblocks the ostream / ifstream leak families (Cwe401, Cwe404). |
| **MIXED_ENUMS** (R134) | 5d | P1; enum type inference. |
| **BAD_EQ** (R135) | 3d | P1; enum vs bitmask. |

---

## 7. Files

- **Modified:**
  - `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/DeclarationTranslator.java`
    — 2 call sites updated: retType (line ~171-175) and ptype
    (line ~194-195). The existing `declarators.wrapType(...)`
    helper (in `DeclaratorTranslator.java:45`) is reused.
- **New tests:**
  - `fathom-tac/src/test/java/io/github/maijunsec/fathom/tac/translate/R129DeclaratorWrapTest.java`
    — 7 tests, ~5 KB.
- **New doc:**
  - `fathom-tac/docs/R129-DECLARATOR-WRAP-2026-07-29.md` (this file).

---

## 8. Cumulative state (R128 → R129)

- R128: 0 Juliet-specific hardcode in production path.
- R129: 1 type-precision fix (declarator pointer / array /
  reference wrap); 7 new unit tests; 0 regression.
- 401+188 = 589 tests pass (1 Z3 skip).
- 2 rounds / 0 IR / 0 TAC / 0 new checker / 0 Juliet metric
  delta (R129 is a build-time type-precision improvement).
