# R129 — Declarator Pointer/Array Wrap in Function Return Type and Parameters

**Date:** 2026-07-28
**Round:** R129
**Status:** DONE
**Type:** follow-up to R128 (TAC type completeness)
**Constraint source:** user feedback 2026-07-28, "所有的底层数据流引擎或者规则，全部都不允许硬编码任何和juliet 相关的东西" (R128 carried forward — R129 fix is general-purpose, no Juliet hardcode)

---

## 1. Goal

Close the R128-deferred limitation: pre-R129, the TAC builder
materialised a function's return type from the *declaration
specifier* alone (`void` → `TacType.Void()`, `int` →
`TacType.Primitive(INT, 4)`, ...), but ignored the *declarator's*
pointer/reference/array modifiers. So `void *foo(void)` was
materialised as `TacType.Void()` (no pointer info), which made
`UnusedValueChecker.isVoidCallee` incorrectly suppress the
discarded-pointer-return finding.

R129 routes the decl-spec type through
`DeclaratorTranslator.wrapType(declarator, base)`, which already
handles the standard set of pointer/reference/array modifiers.
After R129, `void *foo(void)` is `TacType.Pointer(TacType.Void())`,
`int *p` is `TacType.Pointer(int)`, `int arr[10]` is
`TacType.Array(int, 10)`, etc.

This is a pure IR-completeness fix: same one-source-of-truth
principle as R128 (populate the type field once at declaration
time so downstream checkers can use it), just with the declarator's
modifiers correctly folded in.

---

## 2. Implementation

### 2.1 `DeclarationTranslator.translateFunction` uses `wrapType`

**File:** `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/DeclarationTranslator.java`

Pre-R129 (after R128, lines 155-157):

```java
TacType retType = (fd.getDeclSpecifier() == null)
        ? null
        : declSpecs.translate(fd.getDeclSpecifier());
```

After R129 (lines 171-175):

```java
TacType retType = null;
if (fd.getDeclSpecifier() != null) {
    TacType baseRet = declSpecs.translate(fd.getDeclSpecifier());
    retType = declarators.wrapType(fd.getDeclarator(), baseRet);
}
```

Same change applied to the parameter-type computation
(lines 188-189, pre-R129 was just `declSpecs.translate`; post-R129
is `declarators.wrapType(pd.getDeclarator(), basePtype)`).

### 2.2 `DeclaratorTranslator.wrapType` was already there

R129 reuses the existing wrap helper
(`fathom-tac/.../DeclaratorTranslator.java` line 46) — it was
written in R5.E.6 / R6 for variable declarations, then extended
through R41 (array length fold) and R42 (sizeof in array-size).
The wrap already handles:

- `IASTPointer` → `TacType.Pointer`
- `ICPPASTReferenceOperator` → `TacType.Reference`
- `ICPPASTPointerToMember` → `TacType.MemberPointer`
- `IASTArrayDeclarator` → `TacType.Array`
- nested function declarator → `TacType.Function` (for pointer-to-function variables; gated by `getNestedDeclarator()` so ordinary `int x` parameters are not over-wrapped)

R129 is therefore a 4-line core change in DeclarationTranslator
plus updated comments. No new translator logic.

### 2.3 `UnusedValueChecker.isVoidCallee` unchanged

The `TacFunction.returnType() instanceof TacType.Void` check in
`isVoidCallee` is correct under R129:

- `void foo()` → `TacType.Void()` → `instanceof Void` = true → suppress ✓
- `void *foo()` → `TacType.Pointer(Void)` → `instanceof Void` = false → fire ✓
- `int foo()` → `TacType.Primitive(INT,4)` → `instanceof Void` = false → fire ✓

The R128 test `voidPointerFunctionIsNotReportedAsUnused` was
updated to `voidPointerFunctionIsReportedAsUnused` with the
flipped assertion (`assertTrue >= 1` instead of `assertEquals == 0`)
to lock in the new (correct) behavior.

---

## 3. Tests

### 3.1 TAC test — `R129DeclaratorWrapTest` (7 tests, all pass)

`fathom-tac/src/test/java/io/github/maijunsec/fathom/tac/translate/R129DeclaratorWrapTest.java`

1. `voidFunctionReturnTypeIsVoid` — sanity check: `void foo(void)` is still `TacType.Void()` (R129 must not regress R128)
2. `voidPointerFunctionReturnTypeIsPointerToVoid` — headline fix: `void *foo()` is `TacType.Pointer(TacType.Void)` (not `TacType.Void`)
3. `intPointerFunctionReturnTypeIsPointerToInt` — non-void base: `int *foo()` is `TacType.Pointer(int)`
4. `charArrayParameterIsArrayOfChar` — parameter side: `char buf[10]` is `TacType.Array(CHAR, 10)`
5. `intPointerParameterIsPointerToInt` — parameter side: `int *p` is `TacType.Pointer(int)`
6. `plainIntParameterStaysPrimitive` — regression guard: `int x` is `TacType.Primitive(INT, 4)`, NOT over-wrapped in `TacType.Function` (the R5.E.6 / R6 nested-declarator gate)
7. `cxxReferenceReturnTypeIsReference` — C++ reference: `int &foo(int &x)` is `TacType.Reference(int)` for both return type and parameter

### 3.2 DFA test — `R128UnusedValueVoidCheckTest` updated

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R128UnusedValueVoidCheckTest.java`

The pre-R129 test `voidPointerFunctionIsNotReportedAsUnused`
expected 0 UNUSED_VALUE findings (pre-R129 materialised
`void *foo()` as `TacType.Void()`, which made `isVoidCallee`
incorrectly suppress the call). Post-R129 the same function is
`TacType.Pointer(Void)`, so the discarded pointer return is a
real UNUSED_VALUE bug and must fire.

The test is renamed to `voidPointerFunctionIsReportedAsUnused`
and the assertion flipped to `assertTrue(countUnusedValue(findings) >= 1)`.
The 3 tests in the class (R128's `userDefinedVoidFunction...` +
`intReturnFunctionIsStillReported` + R129's new
`voidPointerFunctionIsReportedAsUnused`) all pass.

### 3.3 Existing tests — 100% preserved

- 401/401 fathom-dfa unit tests pass (1 pre-existing Z3 skip, documented)
- 17/17 fathom-tac unit tests pass (R128's 3 + R129's 7 + R89/R117/R107/R110/R111/R112 + others)
- 42/42 Juliet test runners pass, 0 Failures
- CWE-561/563/835 Juliet bit-identical to pre-R129 baseline
- CWE-190/191/369/401/404/416 unchanged
- 0 IR / 0 TAC structural change (only the return-type field is
  populated *more* completely)

---

## 4. Why this matters

R128 already fixed the production-side Juliet hardcode
(`JULIET_VOID_HELPERS` → type-based void check). R129 closes the
documentation-deferred limitation that `void *foo()` was
over-suppressing the discarded-return-value UNUSED_VALUE finding.
A real codebase with `void *get_buffer()` and `get_buffer();` (no
caller-side use) is a legit UNUSED_VALUE bug — R128 was masking
it. R129 surfaces it.

This is the same TAC-accuracy principle as R107 (C width
modifier) and R108/R109 (long constant fold + Z3 BV64): get the
TAC types right at build time so downstream checkers can make
sound type-based decisions. Each of these rounds is a small,
additive IR-completeness fix that turns a generic
"is-this-name-allowed?" check into a sound "is-this-type-void?"
check.

---

## 5. Files

**Modified:**
- `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/DeclarationTranslator.java`
  (~10 lines net: `wrapType` for both return type and parameter
  type, with updated comments)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R128UnusedValueVoidCheckTest.java`
  (renamed `voidPointerFunctionIsNotReportedAsUnused` →
  `voidPointerFunctionIsReportedAsUnused`, flipped assertion,
  updated javadoc)

**New tests:**
- `fathom-tac/src/test/java/io/github/maijunsec/fathom/tac/translate/R129DeclaratorWrapTest.java`
  (7 tests, ~7 KB)

---

## 6. Key Decisions

**[R129.A] Reuse `DeclaratorTranslator.wrapType`.** The wrap
helper already exists (R5.E.6/R6/R41/R42) and is used by
`translateSimpleDecl` for variable declarations. R129 routes the
function-declaration path through the same helper — single
source of truth for "how does the declarator modify the decl-spec
type". No new translation logic.

**[R129.B] Same wrap for parameters as for return type.** Symmetry
matters: a function `void f(int *p)` should have a parameter
typed as `TacType.Pointer(int)`, not just `TacType.Primitive(INT, 4)`.
The `wrapType` helper is safe here because of the
`getNestedDeclarator()` gate (R5.E.6) — ordinary parameters
`int x` have no nested declarator and no pointer operators and
fall through unchanged.

**[R129.C] No new data structures.** R129 is purely a routing
change: `declSpecs.translate` → `declarators.wrapType(declarator,
declSpecs.translate)`. The TacType hierarchy is already complete
(Pointer / Array / Reference / MemberPointer all exist as records
in `TacType.java`). R129 just uses them where they were previously
dropped.

**[R129.D] Flipped the R128 test.** The pre-R129 test
`voidPointerFunctionIsNotReportedAsUnused` was *literally*
testing the broken behavior. R129 names the test honestly
(`...IsReportedAsUnused`) and asserts the correct outcome. This
is the R128 doc note's "void* is out of scope" caveat being closed.

---

## 7. Known limitation — declarator wrap is R129's full scope

R129 closes the `void *foo()` return-type accuracy and the
parameter pointer/array wrap. The next layer of declarator
expressiveness — C++ `auto` return-type deduction, C++14 deduced
return types (`decltype(auto)`), variadic templates, and
C++20 abbreviated function templates — is out of scope. These
constructs are rare in Juliet (which targets CWE-190/191/252/253
families) and zero in the test cases that drive the CWE-561/563
code-quality checkers. R129 is the right level of completeness
for the current corpus; further declarator work would be a
separate round.

---

## 8. R129 cumulative wins (R100 → R129)

- CWE-190: P 60.8% → 73.8% (+13.0pp), FP 3043 → 2183 (-860, -28%)
- CWE-191: P 49.3% → 77.4% (+28.1pp), FP 2899 → 1067 (-1832, -63%)
- CWE-369: P 71.1% → 81.9% (+10.4pp), FP 549 → 312 (-237, -43%)
- CWE-835: P/R 50% → **100%** ⭐ (R121)
- CWE-252 wchar_t_: P/R 67% → **100%** ⭐ (R127)
- CWE-253 wchar_t_: P/R 60% → 93% (R127)
- 29 rounds + R129 = 30 rounds (R100-R129)
- 401+1 skip dfa tests + 6 R128 tests + 7 R129 tests = 414
- 17+1 R129 doc = 30+ per-round design docs
- **R128+R129 specific**: production Juliet-free + TacFunction.returnType
  is now complete for pointer/array/reference declarators; any
  `void foo()` / `void *foo()` / `int *foo()` / `int arr[10]`
  / `int &foo()` is correctly materialised

---

## 9. R130+ candidates (按 user 硬约束 + impact 排)

- **#ifdef evaluation** in MacroTextualExpander (1-2d, R127 闭环) — ensures Windows build path also correct
- **General Z3 induction-variable proof** (2-3d, R121 扩展) — CWE-835 之外的 `while (i < j) i *= 2` 家族
- **Loop-bound 完整实现** (2-3d) — 需 loop-phi 节点
- **TAC loop-phi 节点** (3-4d, 基础设施) — 消除 R118-7 / R120 / R121 三个 workaround 的根因
- **MIXED_ENUMS** (5d, P1) — enum type inference, 无 Juliet dependency
- **BAD_EQ** (3d, P1) — enum vs bitmask, 无 Juliet dependency
- **LOCK** (8d, P1) — mutex pattern + lock ordering, 无 Juliet dependency
- **MISSING_RESTORE** (3d, P2) — signal handler errno
- **C++ class FQN resolver** (1-2 weeks, 基础设施) — 解锁 ostream/ifstream leak (R118-3 / R119-2 deferred)
