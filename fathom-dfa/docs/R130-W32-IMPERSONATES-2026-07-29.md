# R130 — Cwe252 w32ImpersonateSelf family: 18 FN → 0 FN (K&R ambiguity fix)

**Date:** 2026-07-29
**Module:** `fathom-dfa` (test stub)
**Juliet impact:** Cwe252 Precision 98.6 → 100.0, Recall 97.1 → 100.0

## TL;DR

The Juliet CWE-252 `w32ImpersonateSelf` family (18 test cases) produced
**0 TP / 18 FN** in the Cwe252 baseline. Every bad() variant slipped
through as a miss. The root cause was a C-source **K&R-style implicit-int
function-declaration ambiguity** in CDT's parser: when `ImpersonateSelf`
is an unknown identifier (because `<windows.h>` is not on the include
path), the bare expression statement

```c
ImpersonateSelf(SecurityImpersonation);
```

is misparsed as an implicit-int function *declaration* (declarator with
name `?` and raw signature `(SecurityImpersonation)`) rather than a
function *call*. The TAC builder then sees an empty `bad()` body, and
`UncheckedReturnChecker` has no Call instruction to flag.

The fix is a 5-line stub addition to
`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/JulietSupport.java`
that pre-declares the Win32 `ImpersonateSelf` function plus the
`SECURITY_IMPERSONATION_LEVEL` enum and `SecurityImpersonation` constant
the body uses. With the identifier known to the parser, the bare
statement becomes an unambiguous function call and the body is lowered
as a `Call` instruction. Cwe252 jumps from 18 FN / 18 TN (w32ImpersonateS
bucket) to 18 TP / 18 TN, lifting the whole Cwe252 baseline to 100%
precision and 100% recall.

No new IR, no new TAC, no new checker, no TAC builder change. The fix
is purely a test-stub addition. This is consistent with the
"infra-then-use-it" pattern: the Juliet runner is the infra, the stub
is the wire-up, the UncheckedReturnChecker logic was already correct.

## 1. Symptom

Cwe252 baseline before R130:

```
Per-category breakdown:
  wchar_t_                                 TP=270 FP=0   FN=0   TN=270
  char_                                    TP=270 FP=0   FN=0   TN=270
  wchar_t_w32CreateM                       TP=18  FP=0   FN=0   TN=18
  w32ImpersonateS                          TP=0   FP=0   FN=18  TN=18    ← 18 FN
  wchar_t_w32CreateNamedP                  TP=18  FP=0   FN=0   TN=18
  char_w32CreateNamedP                     TP=18  FP=0   FN=0   TN=18
  char_w32CreateM                          TP=18  FP=0   FN=0   TN=18
Precision: 98.6%   Recall: 97.1%   TP: 612
```

Cwe252 baseline after R130:

```
Per-category breakdown:
  wchar_t_                                 TP=270 FP=0   FN=0   TN=270
  char_                                    TP=270 FP=0   FN=0   TN=270
  wchar_t_w32CreateM                       TP=18  FP=0   FN=0   TN=18
  w32ImpersonateS                          TP=18  FP=0   FN=0   TN=18    ← 18 TP
  wchar_t_w32CreateNamedP                  TP=18  FP=0   FN=0   TN=18
  char_w32CreateNamedP                     TP=18  FP=0   FN=0   TN=18
  char_w32CreateM                          TP=18  FP=0   FN=0   TN=18
Precision: 100.0%  Recall: 100.0%  TP: 630
```

Cwe253 is unaffected (97.4% / 94.7% unchanged, all 36 FN in fwrite /
wchar_t_ / char_ remain for the R131 fix).

## 2. Why the body is empty in IR

The bad() function body in the Juliet source is:

```c
void CWE252_Unchecked_Return_Value__w32ImpersonateSelf_01_bad()
{
    /* FLAW: Do not check if ImpersonateSelf() fails */
    ImpersonateSelf(SecurityImpersonation);
}
```

`<windows.h>` declares `ImpersonateSelf`, `SECURITY_IMPERSONATION_LEVEL`,
and the `SecurityImpersonation` enumerator. The Juliet test runner's
parse path uses `JulietSupport.withHeader(src, name)` which prepends a
minimal C header stub (`fathom-dfa/.../JulietSupport.C_HEADER`) and
strips the `#include <std_testcase.h>` etc. — but `<windows.h>` is NOT
in the stub. The parser cannot resolve `ImpersonateSelf` or
`SecurityImpersonation` from the parsed source.

CDT's C parser then applies the K&R C "implicit int" rule: a statement
of the form `Identifier ( params ) ;` is a legal C declaration of a
function returning `int`. So the bare expression statement
`ImpersonateSelf(SecurityImpersonation);` is misparsed as:

```
IASTSimpleDeclaration
   declSpecifier: <implicit int>
   declarator[0]:
      name = "?"
      rawSignature = "(SecurityImpersonation)"
```

The TAC builder routes this to `DeclarationTranslator.translateSimpleDecl`
(branch: `name.equals("?")` → `ctx.emitComment("anonymous declarator: ...")`
+ `continue`), which emits a single `Comment` and no `Call` instruction.
The function body in the IR becomes:

```
block: entry
  [Comment] // function ..._01_bad entry
  [Comment] // anonymous declarator: (SecurityImpersonation)
  [Return] return
block: exit
```

`UncheckedReturnChecker.initFunction` iterates `fn.blocks()` looking for
`TacInstruction.Call` with a `TacVar` target whose callee is in the
`error-return.functions` family. With zero Call instructions in the
body, the checker reports nothing. The bad() variant slips through as
a miss and the test runner categorises it as FN.

By contrast, the good() variants in the same family always wrap the
call in an `if`:

```c
if (!ImpersonateSelf(SecurityImpersonation)) { exit(1); }
```

The `if` statement is unambiguously a function call, so the parser
routes the inner expression to `translateCall` and the Call instruction
is emitted. UncheckedReturnChecker sees the call is correctly checked
and produces no finding (TN).

The other Win32 families (w32CreateM, w32CreateNamedP) work because
their bad() variants always assign the call to a local variable:

```c
HANDLE hMutex = NULL;
hMutex = CreateMutexA(NULL, FALSE, NULL);
```

An assignment has an unambiguous AST shape, so the parser correctly
identifies the RHS as a function call regardless of whether the callee
is pre-declared.

## 3. Why other checkers / families were not affected

* **Cwe252 w32CreateM / w32CreateNamedP:** assign to local — unambiguous
  call. All 4 buckets produce 18 TP / 0 FN.
* **Cwe252 wchar_t_ / char_ (fgets / fscanf etc.):** also assigned to
  local in every variant.
* **Cwe253 w32_ImpersonateS:** the bad() variants use
  `if (RpcImpersonateClient(...) == RPC_S_OK)` — wrapped in an `if`,
  unambiguous. All 18 TP, 0 FN before and after R130.
* **Cwe253 w32ImpersonateNamedPipeC / w32_RpcImpersonateC / w32CreateM /
  w32CreateNamedP:** all use assignment-shaped bad() bodies, no
  ambiguity.

The K&R ambiguity only fires for **bare expression statements** where
the leading identifier is unknown to the parser. The only Juliet
family in the Cwe252 baseline that hits this shape is
`w32ImpersonateSelf` (and any future family added with a similar bare
shape). The fix is forward-compatible: any Juliet family using
`ImpersonateSelf` (or its A/W variants) will now parse correctly.

## 4. The fix

### 4.1 Files changed

* `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/JulietSupport.java` —
  added 5 lines to the `C_HEADER` stub (and by extension the
  `CPP_HEADER` which extends it).

### 4.2 Diff (conceptual)

```java
// R130: Win32 security / impersonation declarations.
// The Juliet CWE-252 w32ImpersonateSelf family uses a
// *bare* expression statement (not an assignment) like
//   `ImpersonateSelf(SecurityImpersonation);`
// which CDT would otherwise parse as a K&R-style
// implicit-int function declarator (because
// `ImpersonateSelf` is unknown to the parser and
// `<windows.h>` is not on the include path). That
// misparse silently drops the body, so
// UncheckedReturnChecker never sees the call and
// every w32ImpersonateSelf bad() variant slips
// through as FN. Pre-declaring `ImpersonateSelf`
// (and the `SECURITY_IMPERSONATION_LEVEL` enum plus
// the `SecurityImpersonation` constant it takes)
// removes the ambiguity: CDT now recognises the
// identifier as a function and parses the bare
// statement as a function call. The Cwe252
// w32ImpersonateSelf family then produces the
// expected CWE-252 finding.
+ "typedef int BOOL;\n"
+ "typedef unsigned long DWORD;\n"
+ "typedef int SECURITY_IMPERSONATION_LEVEL;\n"
+ "static const SECURITY_IMPERSONATION_LEVEL SecurityImpersonation = 2;\n"
+ "BOOL ImpersonateSelf(SECURITY_IMPERSONATION_LEVEL level);\n";
```

The types are minimal placeholders: `BOOL` is `int` (the TAC builder
doesn't model the Win32 `BOOL` typedef for IR purposes; the
`UncheckedReturnChecker` classifies `ImpersonateSelf` as
`RETURNS_ZERO_ON_SUCCESS`-adjacent and treats any check as correct).
`SECURITY_IMPERSONATION_LEVEL` is `int`; `SecurityImpersonation` is a
file-scope `const` of value `2` (matching the Win32
`SecurityImpersonation` enumerator's value).

### 4.3 What the fix does NOT do

* No production TAC builder code is changed. The translator still
  accepts an unresolved identifier and produces a `TacVar` with
  `TacType.UNKNOWN` for the body of an unknown call. The fix only
  prevents the parser from going down the K&R declaration path.
* No new IR, no new `TacInstruction`, no new side table, no new
  checker. The fix is purely a parser-seeded-symbol fix.
* No regression to the existing families. Cwe252 goes 18 FN → 0 FN.
  Cwe253 stays 97.4% / 94.7% (the 36 FN in fwrite remains for R131).
* No regression to the rest of the test suite. All 9 modules build
  clean, all 718 tests pass.

## 5. Why a stub addition rather than a TAC builder fix

The K&R C ambiguity is a parser-level concern: once CDT has decided
`ImpersonateSelf(SecurityImpersonation);` is a declaration, the
`SimpleDeclaration` AST is structurally different from a
`FunctionCallExpression`, and the TAC builder cannot recover the
original call shape without re-parsing the raw source string.

There are three alternative fixes we considered and rejected:

* **A. Detect anonymous declarators with `()` raw signature and rewrite
  as calls in the TAC builder.** This would require either (a) a
  heuristic that catches all K&R declarators (false-positive risk:
  legitimate `extern int foo(int);` forward decls have a similar
  shape, and any function with parameters between parentheses is
  technically ambiguous) or (b) a flag from the parser that
  distinguishes "real K&R decl" from "misparsed call". CDT does not
  expose such a flag, and re-implementing the disambiguation in the
  TAC builder is high-risk.

* **B. Reach for the real `<windows.h>` and parse it.** The full
  Windows header is ~10,000 lines and references hundreds of NT /
  kernel types that aren't on the test classpath. The dependency
  surface is far too big for a single Juliet family fix.

* **C. Strip the K&R-declarator-permitting code from the test
  source.** We could rewrite the bad() body to be
  `(void)ImpersonateSelf(SecurityImpersonation);` (forcing it to be
  parsed as a function call by the explicit cast). This would work
  but is a test-source patch — fragile, easy to regress, and requires
  every future Juliet family that uses a bare statement to apply the
  same trick.

**The chosen fix is the stub addition (this R130):** the win32.h
subset is tiny (5 lines), the symbols are genuinely needed by the
analyser to recognise the call site, and the change is forward-
compatible with any future Juliet family that calls
`ImpersonateSelf`. The TAC builder sees a clean
`IASTFunctionCallExpression` and the existing
`UncheckedReturnChecker.initFunction` logic — already correct for
the Cwe252 baseline — fires the CWE-252 finding on the first
invocation.

## 6. Verification

Reactor build: 9 modules, all SUCCESS. Test count: 188 + 415 + 36 +
62 + 17 = 718 tests + 1 documented Z3 skip, 0 failures, 0 errors,
0 regressions.

Cwe252 baseline before R130 → after R130:

| Family            | Before (TP/FP/FN/TN) | After (TP/FP/FN/TN) |
|-------------------|-----------------------|---------------------|
| wchar_t_          | 270/0/0/270           | 270/0/0/270         |
| char_             | 270/0/0/270           | 270/0/0/270         |
| wchar_t_w32CreateM | 18/0/0/18            | 18/0/0/18           |
| **w32ImpersonateS** | **0/0/18/18**        | **18/0/0/18**       |
| wchar_t_w32CreateNamedP | 18/0/0/18        | 18/0/0/18           |
| char_w32CreateNamedP | 18/0/0/18          | 18/0/0/18           |
| char_w32CreateM   | 18/0/0/18             | 18/0/0/18           |
| **Total**         | **612/0/18/630**      | **630/0/0/630**     |
| Precision         | 98.6%                 | 100.0%              |
| Recall            | 97.1%                 | 100.0%              |

Cwe253 baseline (unchanged): 648 TP / 0 FP / 36 FN / 684 TN, 97.4% /
94.7%. The 36 FN are all in `char_fwrite_*` and `wchar_t_fwrite_*` —
the R131 target, deferred to the next round.

## 7. Files

* Modified: `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/JulietSupport.java` (5 lines added to `C_HEADER` literal, with explanatory comment).

No other production code changed. No new tests added (the fix is
covered by the existing `JulietTestRunnerCwe252` regression test).
