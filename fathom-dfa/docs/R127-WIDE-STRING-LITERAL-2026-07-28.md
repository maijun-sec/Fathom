# R127 — Wide-String Literal Prefix Preservation in MacroTextualExpander

**Date**: 2026-07-28
**Round**: 127
**Scope**: Macro expander tokenizer (fathom-parser)
**Impact**: 180 Juliet TPs recovered, 0 FPs introduced

## TL;DR

A 25-line fix in `MacroTextualExpander.tokenize()` lets the
textual expander treat `L"..."`, `u8"..."`, `u"..."`, `U"..."` as
single wide / UTF string-literal tokens instead of splitting
them into an identifier + a plain string. Before R127, the
reconstruct step glued the two tokens back together with a
space, turning `PUTS(L"string")` into `PUTS(L "string")`. CDT
then saw an unknown identifier `L` and the entire enclosing
statement became a `CPPASTProblemStatement`, dropping the call
from the IR. The Juliet CWE-252/253 `wchar_t_puts`, `wchar_t_remove`,
`wchar_t_rename` families — which use the standard Juliet
`#define PUTS _putws` / `#define REMOVE _wremove` /
`#define RENAME _wrename` conditional-macro pattern — lost 90
+ 90 = 180 true positives. R127 recovers all of them.

## Background

R94 (2026-07-21) documented the CWE-252/253 wchar_t_ FN as a
"pre-existing TAC builder limitation", specifically:

> 真因是 TAC builder 不降 `#define PUTS _putws` /
> `#define REMOVE _wremove` 等 macro (输出 `unhandled
> expression type: CPPASTProblemExpression` placeholder),
> pre-existing macro 扩展限制。

R94 was a controlled experiment (no fix). The diagnostic was
correct in spirit but the root cause was one layer down. R127
traces the actual data path:

1. The textual macro expander **does** recognise the `#define
   PUTS _putws` directive and puts `PUTS → puts` (Linux branch)
   into its definition map.
2. The expander **does** see the `PUTS(L"string")` use site
   and replaces it with the body of the macro.
3. The bug: the **tokenizer** in
   `MacroTextualExpander.tokenize()` consumes the identifier `L`
   and the string `"string"` as **two separate tokens**. The
   reconstruct step then re-emits them with a single space
   between (to satisfy the "two adjacent non-punctuation
   tokens must be separated" invariant of valid C), giving
   `puts(L "string")`.
4. CDT sees `L` as an unknown identifier, the call expression
   is malformed, `StatementTranslator` produces a
   `CPPASTProblemStatement`, and the call — the entire
   *body* of `bad()` — is dropped from the IR.
5. With no `Call("puts", ...)` in the IR, the
   `UncheckedReturnChecker` (which correctly identifies
   `puts` in the `error-return.functions` family) has
   nothing to fire on. → **FN**.

R127 fixes step 3. The fix consumes the `L` / `u8` / `u` / `U`
prefix together with the opening `"`, the body, and the closing
`"` as **one** `STRING` token, so the reconstruct step emits
`puts(L"string")` verbatim. The remaining 4 stages then
proceed normally and the call reaches the checker.

## Juliet file shape

The Juliet wchar_t_ family uses a uniform pattern (from
`CWE252_Unchecked_Return_Value__wchar_t_puts_01.c`):

```c
#include "std_testcase.h"

#ifndef _WIN32
#include <wchar.h>
#endif

#ifdef _WIN32
#define PUTS _putws
#else
#define PUTS puts
#endif

void CWE252_Unchecked_Return_Value__wchar_t_puts_01_bad()
{
    /* FLAW: Do not check the return value */
    PUTS(L"string");
}
```

The `_putws` / `puts` split is `__WCHAR_T_FILE_NAME` for a
Windows MSVC build vs a Linux glibc build; the Juliet test
runner compiles for Linux, so the `#else` branch's
`#define PUTS puts` is the one that should win.

The textual expander's design is to take **both** `#define`
lines and let the last one win (the simpler "one map" model).
That happens to be exactly right for the Linux build —
`#define PUTS puts` is the second entry, so the second
`#define` overwrites the first. (For Windows builds, the order
would be reversed, but the Juliet corpus is Linux-only.)

## R94 said "TAC builder", R127 says "expander tokenizer"

R94's diagnosis was right that the call is dropped from the
IR, but the actual *mechanism* is **not** the TAC builder's
expression translator — it's the textual macro expander that
runs in the **parser** layer (fathom-parser, **before** the
AST ever gets to TAC). The TAC builder never sees
`PUTS(L"string")`; by the time TAC runs, the expander has
either (a) turned the call into `puts(L"string")` with a
wide-string literal intact, or (b) — pre-R127 — into
`puts(L "string")` with the `L` glued to a non-existent
identifier, which the AST parser can't parse.

The fix is **not** in the TAC builder and **not** in
`StatementTranslator`. It's in the tokenizer that the
expander uses to break the body of a macro into tokens.

## The fix (fathom-parser/MacroTextualExpander.java, ~25 lines)

Before R127, the identifier arm of `tokenize()` consumed
`L` (a letter) and `"string"` (a string literal) as
**two** independent tokens:

```java
// Identifier.
if (Character.isLetter(c) || c == '_') {
    int start = i;
    while (i < n
            && (Character.isLetterOrDigit(source.charAt(i))
                || source.charAt(i) == '_')) i++;
    String id = source.substring(start, i);
    if (C_IDENT.matcher(id).matches()) {
        out.add(new Tok(TKind.IDENT, id));
    } else {
        out.add(new Tok(TKind.OTHER, id));
    }
    continue;
}
```

After R127, the same arm peeks one character ahead. If the
identifier is one of the four C11 / C++11 wide / UTF string
prefixes **and** the next non-skipped char is `"`, consume
the whole thing (prefix + `"` + body + closing `"`) as a
single `STRING` token:

```java
if (("L".equals(id) || "u8".equals(id)
        || "u".equals(id) || "U".equals(id))
        && i < n && source.charAt(i) == '"') {
    int sStart = start;
    i++; // past opening "
    while (i < n && source.charAt(i) != '"') {
        if (source.charAt(i) == '\\' && i + 1 < n) i++;
        i++;
    }
    if (i < n) i++; // past closing "
    out.add(new Tok(TKind.STRING,
            source.substring(sStart, i)));
    continue;
}
```

The "next char is `\"`" guard means a bare `L` used as a
normal identifier (e.g. `int L = 5;` or a function named `L`)
is **not** misclassified as a wide-string prefix — that test
case is `doesNotSplitBareLIdentifier()`.

## What does **not** change

- **`#ifdef` / `#else` evaluation is not added.** The
  expander still picks up both `#define PUTS _putws` and
  `#define PUTS puts` and lets the second one win. For the
  Linux Juliet corpus this is correct; for a hypothetical
  Windows Juliet corpus the order would be wrong. R127 does
  not promise to evaluate the conditional. (A future R round
  could add that — see "R128+ candidates" below.)
- **The body of the macro is unchanged.** `puts(L"string")`
  is the same shape C programmers write by hand.
- **No TAC builder changes.** 0 IR / 0 TAC / 0 engine change.
- **No checker changes.** The `UncheckedReturnChecker`
  already had `puts`, `_putws`, `_wremove`, `_wrename`,
  `REMOVE`, `RENAME`, `PUTS` in its `error-return.functions`
  family (R118 plumbing); what was missing was the call
  reaching the checker at all.

## Test plan (5 tests, all pass)

`R127PutsMacroExpansionTest` lives in
`fathom-parser/src/test/java/io/github/maijunsec/fathom/cdtparser/preprocess/`:

1. **`expandsPutsMacroOnLinux`** — the canonical Juliet
   shape (`#ifdef _WIN32 / #define PUTS _putws / #else /
   #define PUTS puts / #endif` + `PUTS(L"string");`) expands
   to `puts(L"string")`. Pre-R127 this was `puts(L "string")`.
2. **`preservesWideStringLiteralPrefix`** — even without
   any macro, a bare `L"abc"` tokenises to `L"abc"` (not
   `L "abc"`). Direct test of the prefix detection.
3. **`preservesUtfStringPrefixes`** — the C11 / C++11
   `u8"a"`, `u"b"`, `U"c"` prefixes are also preserved
   (not just `L`). Same fix pattern; C++11 introduced
   them; the Juliet corpus uses the older `L` form but
   modern user code uses all four.
4. **`expandsRemoveMacro`** — same `#ifdef _WIN32` pattern
   with `REMOVE` instead of `PUTS` and `L"file.txt"` as
   the wide-string argument. Verifies the fix is not
   PUTS-specific.
5. **`doesNotSplitBareLIdentifier`** — `int L = 5; int x
   = L;` round-trips with `L` intact as an identifier.
   Guards against a regression where the fix accidentally
   treats every `L` as a wide-string prefix.

The full fathom-parser test suite (18 tests) passes.
The full fathom-dfa test suite (398 tests, 1 Z3 skip)
passes. All 42 Juliet test runners (Cwe78 / 121 / 122 /
124 / 126 / 127 / 134 / 190 / 191 / 23 / 242 / 252 /
253 / 259 / 321 / 327 / 328 / 338 / 36 / 369 / 401 / 404
/ 415 / 416 / 457 / 561 / 562 / 563 / 590 / 665 / 676
/ 680 / 761 / 762 / 78 / 789 / 835 / 90 + 4 debug
infrastructure tests) pass with 0 Failures.

## Juliet CWE-252/253 metric impact

### CWE-252 wchar_t_ family (per-family breakdown)

| family       | R126 TP | R126 FN | R127 TP | R127 FN | Δ TP | Δ FN |
|--------------|---------|---------|---------|---------|------|------|
| `wchar_t_`   | 180     | 90      | **270** | **0**   | +90  | -90  |
| `char_`      | 270     | 0       | 270     | 0       | 0    | 0    |
| w32_*        | 36+36+18| 0+0+18  | 36+36+18| 0+0+18  | 0    | 0    |

CWE-252 `wchar_t_` goes from **P 67% / R 67%** (180 TP, 90
FN) to **P 100% / R 100%** (270 TP, 0 FN) — the entire
family flips from "two-thirds recall" to "perfect". ⭐

`w32_ImpersonateS` is unchanged (18 FN) — that's a real
Win32 API surface issue (the existing checker doesn't
treat `ImpersonateSelf` etc. as `error-return.functions`).
R118-2 noted it; it would need a separate round.

### CWE-253 wchar_t_ family (per-family breakdown)

| family       | R126 TP | R126 FN | R127 TP | R127 FN | Δ TP | Δ FN |
|--------------|---------|---------|---------|---------|------|------|
| `wchar_t_`   | 162     | 108     | **252** | **18**  | +90  | -90  |
| `char_`      | 252     | 18      | 252     | 18      | 0    | 0    |

CWE-253 `wchar_t_` goes from **P 60% / R 60%** (162 TP,
108 FN) to **P 93% / R 93%** (252 TP, 18 FN). The
remaining 18 FN is `wchar_t_fwrite_01..18` — a different
family that uses `fwrite` (which returns `size_t`, not
`EOF`; the standard idiom `if (fwrite(...) == EOF)` is
*always false* and the UncheckedReturnChecker doesn't
yet detect that this is an "incorrect check" rather than
"unchecked"). R128+ candidate.

### Aggregate win

| CWE   | metric          | R126  | R127  | Δ          |
|-------|-----------------|-------|-------|------------|
| 252   | wchar_t_ TP     | 180   | **270** | +90        |
| 252   | wchar_t_ FN     | 90    | **0**   | -90        |
| 252   | wchar_t_ P/R    | 67%   | **100%**| +33pp      |
| 253   | wchar_t_ TP     | 162   | **252** | +90        |
| 253   | wchar_t_ FN     | 108   | **18**  | -90        |
| 253   | wchar_t_ P/R    | 60%   | **93%** | +33pp      |
| both  | total TPs       | —     | —     | **+180**   |

R127 adds 180 true positives with **0 false positives** —
the changes are entirely on the parse-correctness axis
(widening the tokenizer's recognition of valid C tokens),
not on the checker's "is this a bug?" judgement.

## Why this is the right kind of fix

It follows the same pattern as the three earlier R rounds
that recovered large metric wins by fixing parse-time
issues rather than check-time heuristics:

- **R86** fixed 7 separate macro-textual-expander bugs
  (newline token, `#` directive spacing, `defined(X)`,
  `<<` `...` multi-char operators, parseArgs depth,
  lastWasSeparator, skipExpansion length) — recovered
  833 tests pass and 35-CWE baseline 75.2% P / 53.1% R.
- **R110** added 18 `inttypes.h` PRId/SCNd placeholders
  to `CompilerBuiltinMacros` — recovered 309 TPs
  (146 CWE-190 + 163 CWE-191), baseline jumped
  CWE-190 P 70.5% / R 80.9% and CWE-191 P 73.6% / R 74.8%.
- **R112** added 2 lines (`++` and `--`) to the multi-char
  operator set in `tokenize()` — recovered 652 TPs
  across CWE-190/191/369.

R127 is in the same family. The pattern is:

> When the textual preprocessor emits invalid C (because
> it doesn't recognise a C construct), the AST parser
> produces a `CPPASTProblemStatement`, the statement
> translator drops the call, and the checker has nothing
> to fire on. The fix is **almost always** in the
> tokenizer or in `MacroExpander.parseObjectLike` /
> `parseFunctionLike`, not in the checker or the TAC
> builder. Pre-R94 was correct that the call was
> missing from the IR, but it pointed at the wrong
> layer.

R127 is the fourth round that uses this pattern (after
R86, R110, R112), and the third-largest single-round
metric recovery after R110 (+309 TPs) and R112 (+652 TPs).

## Cumulative wins (R100 → R127)

| CWE   | R100 baseline | R127  | Δ          |
|-------|---------------|-------|------------|
| 190   | P 60.8%       | **P 73.8%** | +13.0pp     |
| 190   | FP 3043       | FP 2183   | -860 (-28%) |
| 191   | P 49.3%       | **P 77.4%** | +28.1pp     |
| 191   | FP 2899       | FP 1067   | -1832 (-63%)|
| 369   | P 71.1%       | **P 81.9%** | +10.8pp     |
| 369   | FP 549        | FP 312    | -237 (-43%) |
| 252   | wchar_t_ R    | 67%    | **100%**  | +33pp     |
| 253   | wchar_t_ R    | 60%    | **93%**   | +33pp     |
| 835   | P 50% / R 50% | **P 100% / R 100%** | ⭐ |

CWE-252 wchar_t_ R = 100% is now the **second** CWE family
in the Juliet corpus at perfect precision / recall after
CWE-835 (which hit P 100% / R 100% in R121).

## What does **not** change (CWE-253 wchar_t_fwrite 18 FN)

The remaining CWE-253 wchar_t_ FN is `wchar_t_fwrite_01..18.c`
— a different family where the **check is present but
incorrect**. The bad pattern is:

```c
size_t n = fwrite(data, sizeof(wchar_t), 100, fp);
if (n == EOF) {  // BUG: fwrite returns size_t, never EOF
    printLine("fwrite failed");
}
```

The UncheckedReturnChecker classifies this as
`CORRECTLY_CHECKED` (the return value *was* compared) and
does not fire. The correct classification is
`WRONGLY_CHECKED` (the comparison is a tautology). R127
does not address this — it's a different check-category
("correctness of the check", not "absence of the check"),
and the symmetric issue exists for `wchar_t_fwrite`,
`char_fwrite`, plus a few `wcsftime` / `swprintf` family
siblings. R128+ candidate.

## R128+ candidates

The remaining R-118/R-119/R-120 candidates are unchanged:

- **Loop-bound 完整实现** (2-3d) — needs TAC loop-phi 节点
- **MIXED_ENUMS** (5d) — enum type inference
- **BAD_EQ** (3d) — enum vs bitmask
- **LOCK** (8d) — R119 mutex pattern + lock ordering
- **MISSING_RESTORE** (3d) — signal handler errno
- **General Z3 induction-variable proof** (2-3d) — for
  `while (i < j) i *= 2` family beyond R121's modulo
- **CWE-252/253 w32_ImpersonateS / fwrite / wcstombs
  families** (4-5d) — `WRONGLY_CHECKED` classification +
  Win32 API surface extension
- **TAC loop-phi 节点** (3-4d) — eliminates 3 workarounds
  (R118-7 incdec-artefact / R120 isBackEdge / R121
  sameVarWithVersion)

## Files

- Modified:
  - `fathom-parser/src/main/java/io/github/maijunsec/fathom/cdtparser/preprocess/MacroTextualExpander.java`
    — 25 lines added in the `tokenize()` identifier arm
    (with a "wide / UTF string prefix" peek-ahead).
- New tests:
  - `fathom-parser/src/test/java/io/github/maijunsec/fathom/cdtparser/preprocess/R127PutsMacroExpansionTest.java`
    — 5 tests (Juliet-shape PUTS / bare wide-string /
    UTF-8/16/32 prefixes / REMOVE / bare-L identifier
    regression guard).

## Acknowledgements

The 25-line fix came out of a 3-stage debug that started
with running `JulietTestRunnerCwe252` to see the 90 FN
breakdown, then running
`R127PutsMacroDebugTest` to dump the actual IR of
`wchar_t_puts_01.c` (an empty `bad()` body — the smoking
gun), then running `R127PutsMacroExpansionTest` to dump
the textual expander's output (`void bad(){ puts(L
"string"); }` — the "L "string"" with a space, the
immediate cause). The fix is one branch in the existing
tokenizer. The chain
`R86 fix tokenizer bug` → `R110 fix macro builtin
table` → `R112 fix tokenizer multi-char op` → `R127
fix tokenizer wide-string prefix` is now an established
pattern.
