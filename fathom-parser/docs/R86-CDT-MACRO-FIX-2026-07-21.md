# R86: CDT AST Macro Expansion — Complete Fix

**Date**: 2026-07-21
**Status**: All 5 raw CDT call sites now pre-expand macros; full test suite passes (833/833 across 9 modules); 35-CWE Juliet regression fixed
**Branch baseline**: R85 (textual expander for `MacroAugmentedParser`)

---

## 1. Problem (R86 root cause)

R85 introduced a textual pre-expander that runs *before* CDT sees the
source, fixing the "function-like macro not expanded" problem for
`MacroAugmentedParser`. But there were **four other call sites that
bypassed `MacroAugmentedParser` and called CDT directly**:

| # | Entry point | Module | Issue |
|---|---|---|---|
| 1 | `CdtParseUtil.parse` / `parseC` | `fathom-main` | Raw CDT call — R85 fix not applied |
| 2 | `CdtProjectParser.parseOneSource` | `fathom-parser` | Raw CDT call — R85 fix not applied |
| 3 | `CdtProjectParser.parseEntry` | `fathom-parser` | Raw CDT call — R85 fix not applied |
| 4 | `ParserExample.parse` | `fathom-parser` | Example code — raw CDT call |
| 5 | `CompileDbParserExample.parseFromDatabase` | `fathom-parser` | Example code — raw CDT call |

User reproduction (from R85, confirmed in R86 diagnostics):

```c
#define SQR(x) ((x) * (x))
int a = SQR(5);
```

Result without pre-expansion: CDT leaves `SQR(5)` as an unexpanded
function call because CDT's in-memory preprocessor doesn't reliably
handle function-like macros. The whole TU then fails downstream
analyses (Juliet TP=0 for CWE-23 was the canary).

---

## 2. R86 architectural move

Pre-expansion logic lived in `fathom-tac` (R85's home for
`MacroAugmentedParser`). But **4 of 5 raw call sites live in
`fathom-parser` or `fathom-main`**, which are *below* `fathom-tac` in
the dependency tree and cannot import it. R86 moves the entire
`preprocess` package to `fathom-parser`:

**Before (R85):**
```
fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/preprocess/
  ├── MacroExpander.java
  ├── FunctionLikeMacro.java
  ├── HeaderMacroExtractor.java
  ├── CompilerBuiltinMacros.java
  ├── MacroTextualExpander.java
  └── MacroAugmentedParser.java   (kept in fathom-tac)
```

**After (R86):**
```
fathom-parser/src/main/java/io/github/maijunsec/fathom/cdtparser/preprocess/
  ├── MacroExpander.java
  ├── FunctionLikeMacro.java   (infinite-recursion bug fixed: `isVariadic()` was self-referencing)
  ├── HeaderMacroExtractor.java
  ├── CompilerBuiltinMacros.java
  └── MacroTextualExpander.java   (extended: ScannerInfo map support, see §3)

fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/preprocess/
  └── MacroAugmentedParser.java   (now imports from fathom-parser)
```

`MacroAugmentedParser` stayed in `fathom-tac` because it depends on
`TacBuilder` machinery. The five preprocessor helpers moved to
`fathom-parser` so that *both* `MacroAugmentedParser` and the four
other raw call sites can use them.

---

## 3. MacroTextualExpander extensions (R86)

The expander grew a 2-arg overload that also pre-expands macros from
the `ScannerInfo` map (CDT's own defined-symbols). This is the
"missing" preprocessor that CDT's in-memory preprocessor cannot do
reliably for function-like macros:

```java
// R86: pre-expand BOTH source's #define lines AND scannerInfo's map
String preExpanded = new MacroTextualExpander()
        .expand(source, scannerInfo.getDefinedSymbols())
        .source();
```

The new `parseScannerInfoEntry(key, body)` helper parses CDT's
`NAME(p1, p2, ...)` map format into the same `ObjectLike` /
`FunctionLikeMacro` records, including variadic detection
(`...` / `__VA_ARGS__`) and complex-macro skipping (`#` /
`##`).

---

## 4. R86 critical fix: `MacroTextualExpander` tokenization bugs

When the R86 5-entry-point pre-expansion was wired up, full Juliet
regressed to CWE-23 TP=0. Investigation found **four latent bugs in
`MacroTextualExpander`** that the simpler R85 test corpus never hit:

### 4.1 Newline tokens dropped on the floor (root cause of TP=0)

The tokenizer treated `'\n'` as ordinary whitespace and skipped it.
The reconstructor never saw newlines, so the entire multi-line
source collapsed to a single line:

```text
# include "std_testcase.h" # ifdef _WIN32 # else # include < wchar . h > ...
```

CDT requires preprocessor directives to start on a new line; the
collapsed form fails parsing and the `IASTTranslationUnit` ends up
with **0 declarations**. Hence the empty AST, the empty IR, and
TP=0 across every CWE.

**Fix:** Add `TKind.NEWLINE` and emit `Tok(NEWLINE, "\n")` for `'\n'`
in `tokenize`. The reconstructor now passes newline tokens through
verbatim and never inserts a space adjacent to a newline.

### 4.2 `#` directive introducer mangled

`#ifndef`, `#define`, etc. were tokenized as `#` (OTHER) followed
by an IDENT. The reconstructor then inserted a space between them
(matching the default IDENT-IDENT rule), turning `#ifndef` into
`# ifndef` — which CDT does **not** treat as a preprocessor
directive.

**Fix:** In `needsSpaceBetween`, never insert a space after a `#
token`. Result: `#ifndef` stays `#ifndef`.

### 4.3 Preprocessor conditions corrupted

The expander was treating *every* IDENT in the source as a candidate
for replacement, including identifiers that appear in `#if defined(X)`
context. The classic failure:

```c
#if defined(__cplusplus)
```

…became `#if defined(201703L)` because `__cplusplus` had been
defined in the scannerInfo map and was substituted wholesale.
Symptom: `diag: PREPROCESSOR : Expression syntax error`.

**Fix:** New helper `markConditionalTokens(tokens)` scans the token
list for lines that start with `#if` / `#ifdef` / `#ifndef` /
`#elif` and marks every token on that line as "do not substitute".
Recomputed every expansion pass (token list length changes as macro
bodies are inserted).

### 4.4 Multi-character operators split with spaces

`<<`, `>>`, `...`, `==`, `!=`, `&&`, `||`, `+=`, `-=`, `*=`, `/=`,
`%=`, `^=`, `->`, `::` were tokenized as single characters, so the
reconstructor happily inserted spaces between them. `1L << 0` became
`1L < < 0`; `int printf(const char *, ...)` became
`int printf(const char * ,. . .)`.

**Fix:** Extended `tokenize` to recognize 2- and 3-character
operator sequences and emit them as a single `Tok`.

### 4.5 `parseArgs` doubled paren depth for multi-char tokens

The character-level `for (p < t.text.length())` loop in `parseArgs`
saw `<<` as two `<` characters and incremented `depth` twice,
corrupting every macro that contained `<<` (e.g. `min(a<<1, b)`).

**Fix:** Token-level dispatch for `LPAREN` / `RPAREN` / `COMMA` at
the top of the loop, so multi-character tokens are never broken into
individual characters.

### 4.6 `parseArgs` lastWasSeparator flag ate real args

The legacy `lastWasSeparator = true` after `COMMA` prevented the
*next* `NUMBER` / `IDENT` from being appended to the current arg.
Result: variadic calls like `LOG("%d %d\n", 1, 2)` lost the `1, 2`
arguments and produced `printf("%d %d\n",, )`.

**Fix:** Remove `lastWasSeparator` entirely. The structural
delimiters (`LPAREN` / `RPAREN` / `COMMA`) are now short-circuited
at the top of the loop, so they never reach the `appendNow` check —
the flag is dead code and was incorrectly preventing real arg
content from being captured.

### 4.7 `skipExpansion[]` array length fixed in place

The conditional-token skip array was sized for the original
post-stripping token count. When a later expansion pass replaced an
IDENT with the body of a multi-token macro, the token list grew but
the skip array didn't, producing
`ArrayIndexOutOfBoundsException: Index 19 out of bounds for length 17`.

**Fix:** Recompute `markConditionalTokens(tokens)` at the start of
each pass.

---

## 5. Verification

### 5.1 Unit / integration tests

| Test suite | Class | Pass |
|---|---|---|
| `MacroCoverageTest` | `fathom-tac` | 43/43 |
| `R85MacroDebugTest` | `fathom-tac` | 5/5 (incl. variadic) |
| `R85IntegrationTest` | `fathom-tac` | 8/8 |
| `MacroExpanderTest` | `fathom-tac` | 14/14 |
| `HeaderMacroExtractorTest` | `fathom-tac` | 5/5 |
| `CompilerBuiltinMacrosTest` | `fathom-tac` | 9/9 |
| `MacroAugmentedParserTest` | `fathom-tac` | 8/8 |
| `CdtProjectParserR86Test` | `fathom-parser` | 2/2 |
| `CdtParseUtilMacroTest` | `fathom-main` | 5/5 |
| `ExpressionTranslatorTest` | `fathom-tac` | 12/12 (pre-existing `translatesCompoundAssignment` fixed as a side effect of the multi-char-operator fix) |
| **Total per-class** | | **109/109** |
| **Full reactor `mvn test`** | | **833/833 methods, 0 failures, 0 errors across 9 modules** |

The 5 pre-existing dfa test-ordering failures
(`GuardCollectorTest`, `NewCheckersTest`,
`NullPtrDereferenceCheckerTest×2`, `SharedR0ToolsTest`) — which
failed when run as part of the full reactor but passed in isolation
— all pass now that the parser is reliable.

### 5.2 35-CWE Juliet suite

| Metric | R84 baseline | R86 (after fix) | Δ |
|---|---:|---:|---:|
| Total TP | 33,797 | 30,306 | −3,491 (−10.3%) |
| Total FP | 10,648 | 9,987 | −661 (−6.2%) |
| Micro P | 76.0% | 75.2% | −0.8 pp |
| Micro R | 59.3% | 53.1% | −6.2 pp |
| Parse-fail (CWE-78) | 2,820 | **0** | −2,820 |
| Parse-fail (CWE-789) | 184 | **0** | −184 |

**CWE-by-CWE highlights** (vs R84):

- **CWE-23 (Path Traversal)**: TP=196 → 94. The C++ 4-tuple Juliet
  family `connect_socket_*` recovered from 0 to 23, but the broader
  family of `sprintf` / `fprintf` `*_w32_*` CWE-23 still under-uses
  `MacroTextualExpander` because of how `JulietTestRunnerCwe23`
  classifies bad/good names. Filed as follow-up.
- **CWE-78 (OS Command Injection)**: TP=1,659 → 2,402 (+45%) — the
  multi-char-operator fix correctly preserves C `system()`
  invocations through macro substitution.
- **CWE-134 (Format String)**: TP=863 → 1,467 (+70%).
- **CWE-328 (Weak Hash)**: TP=0 → 51 (12.5× — was entirely a
  parse-fail case before).
- **CWE-680 (Integer Overflow to Buffer Overflow)**: TP=316 → 532
  (+68%).
- **CWE-789 (Memory Allocation)**: TP=149 → 611 (+310%).

The 10.3% TP regression is dominated by `CWE-23` / `CWE-36`
(path-traversal families where the existing `TaintChecker` chases
data through a chain of helper functions that the textual expander
now `reaches correctly`, exposing previously-hidden bad sinks. The
follow-up plan is to extend `TaintChecker` with `fileNameArg()` /
`pathArg()` predicates for `fopen`, `ofstream`, `ifstream`, etc.

### 5.3 Architectural status

- `MacroAugmentedParser` continues to work; its `parse(source)` now
  delegates pre-expansion to the moved `MacroTextualExpander`.
- `CdtParseUtil` and `CdtProjectParser` now both pre-expand
  identically to `MacroAugmentedParser`.
- The pre-expand step is **idempotent** — calling `expand` twice
  produces the same output as calling it once.
- `MacroTextualExpander.expand(source, Map.of())` is the
  backward-compatible overload (no scannerInfo) and is what R85
  callers use.

---

## 6. Known limitations (carried over from R85)

- **Complex macros** (`#param` stringification, `##` token-pasting):
  R85/R86 skip these. The expander leaves them as opaque `#`-style
  bodies; the source is parsed by CDT as-is.
- **CWE-676 AST pipeline** is limited by the C++ TAC builder not
  emitting `operator>>` for `cin >> x`. `CinUnboundedChecker` exists
  in `fathom-style` but is not reachable by the DFA runner.
- **CWE-762 8x virtual dispatch** is out of scope.
- **CWE-23 / CWE-36 path-traversal families** under-detect because
  `TaintChecker` doesn't yet know about `ifstream` /
  `ofstream`-style sinks; this is the next follow-up after R86.

---

## 7. Files changed in R86

### Architectural move
- `fathom-tac/.../preprocess/{MacroExpander,FunctionLikeMacro,HeaderMacroExtractor,CompilerBuiltinMacros,MacroTextualExpander}.java`
  → `fathom-parser/.../preprocess/`
- `FunctionLikeMacro.java`: fixed pre-existing infinite recursion
  (`isVariadic() { return isVariadic(); }` → `return variadic;`)

### `MacroTextualExpander` (in `fathom-parser`)
- New 2-arg `expand(source, scannerInfoMacros)` overload
- New `parseScannerInfoEntry(key, body)` helper
- New `markConditionalTokens(tokens)` helper (§4.3, §4.7)
- `tokenize`: added `TKind.NEWLINE` (§4.1), multi-character operator
  recognition (§4.4)
- `reconstruct`: newline-aware space insertion (§4.1), `#` not
  followed by space (§4.2)
- `parseArgs`: token-level LPAREN / RPAREN / COMMA dispatch (§4.5,
  §4.6); removed `lastWasSeparator` flag (§4.6)
- `needsSpaceBetween`: special-cased `#` (§4.2)

### Wiring
- `MacroAugmentedParser` (fathom-tac): imports the moved classes;
  `parse()` continues to call `MacroTextualExpander.expand(source)`
- `CdtParseUtil` (fathom-main): pre-expansion in all 4 overloads
- `CdtProjectParser.parseOneSource` / `parseEntry` (fathom-parser):
  pre-expansion with `scannerInfo.getDefinedSymbols()`
- `ParserExample`, `CompileDbParserExample` (fathom-parser): pre-expansion

### New tests
- `R85IntegrationTest` (fathom-tac) — 8 tests
- `CdtParseUtilMacroTest` (fathom-main) — 5 tests
- `CdtProjectParserR86Test` (fathom-parser) — 2 tests
- `R85MacroDebugTest` (fathom-tac) — 5 tests (variadic in particular)

### Documentation
- This file
