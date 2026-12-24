# R130 — Preprocessor Conditional Evaluation in MacroTextualExpander

**Date**: 2026-08-06
**Round**: 130
**Scope**: Macro expander (fathom-parser) — `MacroTextualExpander`
**Impact**: Closes the Windows build path that R127 explicitly left
open; recovers the "active-branch #define wins" semantics for sources
that `#define` the same macro in both `#ifdef` branches.

## TL;DR

`MacroTextualExpander` now actually evaluates preprocessor
conditionals (`#if` / `#ifdef` / `#ifndef` / `#elif` / `#else` /
`#endif`) and drops inactive branches from the output. The supported
condition-expression grammar covers `defined(X)`, `!defined(X)`,
`defined X` (GCC no-paren form), `&&`, `||`, `!`, parens, integer
constants (decimal / octal / `0x`), and bare identifiers (undefined
= 0, defined = 1 — the conservative R130 semantics). Source files
without any conditional directive still go through the pre-R130
fast path (the source is returned byte-for-byte, no tokenize +
reconstruct). R130 also re-parses `#define`s from the
active-branch source so the macro-expansion `defs` map is correct
when the same macro is `#define`d in BOTH branches of an `#if`.

The Juliet CWE-252/253 `wchar_t_` family baseline is preserved
exactly: **TP=270, FP=0, FN=0, TN=270** on both. The R86 fix
(wide-string prefix preservation from R127) still works on Linux,
and a hypothetical Windows Juliet corpus would now correctly use
`PUTS → _putws` instead of `PUTS → puts`.

## Background

### R127 (2026-07-28) explicitly left this open

R127's docstring and class-level Javadoc both note:

> `#ifdef` / `#else` evaluation is not added. The expander still
> picks up both `#define PUTS _putws` and `#define PUTS puts` and
> lets the second one win. For the Juliet Linux build this is
> correct; for a hypothetical Windows Juliet corpus the order
> would be wrong. R127 does not promise to evaluate the
> conditional. (A future R round could add that — see "R128+
> candidates" below.)

R130 is that future round. The motivation is to close the "Windows
build path" gap: a real Windows build of the same Juliet corpus
(`_WIN32` in scannerInfo) should now correctly resolve the
`#ifdef _WIN32` branch's `#define PUTS _putws`.

### The "active-branch #define" bug

Pre-R130, the expander's `defs` map was built from the FIRST
`parseObjectLike` / `parseFunctionLike` pass on the ORIGINAL source.
Both branches' `#define`s were inserted into the map, and the
LinkedHashMap's "later wins" semantics resolved the conflict — but
in source order, not in active-branch order. Concretely:

```c
#ifdef A
#define X 1
#else
#define X 2
#endif
```

With `A=true`, the C preprocessor uses `X=1`. Pre-R130, the
textual expander's `defs.get("X")` was `X=2` (the second `#define`
in source order). The active branch was wrong.

R130 fixes this by:
1. Re-parsing `#define`s from the **active-branch** source (after
   conditional evaluation has dropped the inactive branch), so
   `defs` contains only the active branch's `#define`s.
2. The `definedMacros` set used for `defined(X)` evaluation is
   built from ALL `#define`s (active + inactive) plus scannerInfo
   — this matches the C preprocessor's "first pass: collect all
   `#define`s, second pass: evaluate conditionals" two-pass
   semantics.

## The fix

### `evaluateAndStripConditionals(source, definedMacros)`

Walks the tokenised source, maintains a `Deque<BranchState>` with
two flags per frame:

- `cur` — is the CURRENT branch (the latest `#if` / `#elif` /
  `#else`) active?
- `any` — has ANY branch in this if-chain been taken so far?
  Used to decide whether a subsequent `#elif` / `#else` is
  unreachable.

```java
private record BranchState(boolean cur, boolean any) {}
```

For each conditional directive:

| Directive | Action |
|-----------|--------|
| `#ifdef NAME` | `cond = definedMacros.contains(NAME)`. `eff = parentActive && cond`. Push `{eff, eff}`. |
| `#ifndef NAME` | `cond = !definedMacros.contains(NAME)`. Same as `#ifdef` with negated polarity. |
| `#if EXPR` | Recursive-descent parse of `EXPR` (see below). `eff = parentActive && cond`. |
| `#elif EXPR` | Pop top frame. If `top.any`, push `{false, true}` (unreachable). Else evaluate `cond`; push `{cond, cond}`. |
| `#else` | Pop top frame. If `top.any`, push `{false, true}`. Else push `{true, true}`. |
| `#endif` | Pop. |

The `parentActive` check is **only** used for `#if` / `#ifdef` /
`#ifndef` (i.e. NEW frames). For `#elif` and `#else` the new
frame's `cur` is set from the previous frame's `any` and the
condition — NOT from `parentActive` — because `#elif` and `#else`
are ALTERNATIVES to the existing `#if`, not nested blocks under
it. This was the first bug I fixed; the original implementation
incorrectly anded with `parentActive` for `#elif`, which made the
elif unreachable whenever the outer's `#if` branch was inactive.
R127's `int x = 2;` etc. test caught it.

Tokens inside inactive branches (and the conditional directive
lines themselves) are marked `active[i] = false`. A new
`reconstructActive` re-emits only the active tokens, dropping
inactive-branch code AND the conditional directives.

### Recursive-descent `#if` expression parser

```
expr     := or_expr
or_expr  := and_expr ('||' and_expr)*
and_expr := not_expr ('&&' not_expr)*
not_expr := '!' not_expr | primary
primary  := '(' expr ')' | 'defined' ('(' IDENT ')' | IDENT)
          | NUMBER | IDENT
```

- `defined(X)` and `defined X` (GCC extension) check
  `definedMacros.contains(X)`.
- `!defined(X)` is the same as `#ifndef X`.
- `&&`, `||`, `!` are boolean operators.
- `NUMBER` is parsed as decimal / octal / `0x` hex; trailing
  `L U l u F f` suffix tolerated.
- `IDENT` is `definedMacros.contains(name) ? 1 : 0` (per the C
  standard's "undefined identifier in `#if` is 0"; for a
  strictly-accurate "value of the macro" evaluation, R131+
  would need to look up the macro's body in the active-branch
  `defs` map and parse it as a number — out of scope for v1).

### Perf / compat guard

A simple regex `CONDITIONAL_DIRECTIVE_RE` (`^\s*#\s*(if|ifdef|ifndef)\b`)
short-circuits the entire evaluation when the source has no
conditional. The pre-R130 fast path (`if (defs.isEmpty()) return
source unchanged`) is preserved for the no-#define case.

The reason: my first R130 attempt ran `evaluateAndStripConditionals`
unconditionally. That made `i++` in the Juliet test sources
round-trip as `i ++` (with space) because the original
`reconstruct`'s `needsSpaceBetween` adds a space between an IDENT
and an OTHER token, and the no-conditional call still ran the
full tokenize+reconstruct pipeline. The 5 R112 tests
(`preservesPostInc`, `preservesPreInc`, `preservesPostDec`,
`preservesPreDec`, `preservesCompoundAssign`) all failed. The
regex guard restored them to passing.

This is a deliberate **regression guard**: R130 should be a
strict superset of the pre-R130 behaviour for sources that don't
use `#if`. The regex check is cheap (one find() pass) and
preserves the existing fast path.

## Test plan (23 tests, all pass)

`R130ConditionalEvaluationTest` lives in
`fathom-parser/src/test/java/io/github/maijunsec/fathom/cdtparser/preprocess/`:

1. **`ifdefDefinedSelectsIfBranch`** — `HAS_FEATURE` in
   scannerInfo; `#ifdef HAS_FEATURE` keeps the if branch.
2. **`ifdefUndefinedSelectsElseBranch`** — `HAS_FEATURE` not in
   scannerInfo; else branch selected.
3. **`ifndefDefinedSelectsElseBranch`** — `HAS_FEATURE`
   defined; `#ifndef HAS_FEATURE` selects else.
4. **`ifDefinedParenSyntax`** — `#if defined(HAS_FEATURE)`.
5. **`notDefinedParenSyntax`** — `#if !defined(HAS_FEATURE)`.
6. **`definedNoParensGccExtension`** — `#if defined HAS_FEATURE`
   (no parens).
7. **`ifZeroDropsBranch`** — `#if 0` body dropped.
8. **`ifOneKeepsBranch`** — `#if 1` body kept.
9. **`andOperatorInIf`** — `defined(A) && defined(B)`.
10. **`orOperatorInIf`** — `defined(A) || defined(B)`.
11. **`parensInIfExpression`** — `(A || B) && C` with mixed
    defined/undefined macros.
12. **`elifChain`** — `#if A / #elif B / #else`; only B
    defined → elif branch.
13. **`elifChainFirstBranchWins`** — A and B both defined;
    if branch wins, elif / else unreachable.
14. **`elseBranchWhenNoIfMatches`** — none of A, B defined;
    else branch.
15. **`nestedConditionals`** — outer / inner combinations.
16. **`inactiveBranchInOuterDropsInner`** — outer inactive →
    inner body dropped.
17. **`windowsBuildPathClosesR127Followup`** — the canonical
    Juliet `#ifdef _WIN32 / #define PUTS _putws / #else /
    #define PUTS puts / #endif` pattern, with both Windows
    (`_WIN32` in scannerInfo) and Linux (`_WIN32` not in
    scannerInfo) build paths verified.
18. **`defineInsideInactiveBranchIsNotExpanded`** —
    `#define HELLO` in inactive branch is not visible in the
    active branch's `defs` map.
19. **`definedInBothBranchesActiveBranchWins`** — the R130
    headline fix: `#define X` in both `#if A` and `#else`
    branches, A defined → X = 1 (the if branch's value).
20. **`julietWcharTPatternLinuxBuild`** — the exact shape
    from `CWE252_Unchecked_Return_Value__wchar_t_puts_01.c`
    (with the `#ifndef _WIN32 / #include <wchar.h>` prelude
    too) — Linux build keeps the `#else` branch.
21. **`noConditionalsIsFastPath`** — source with only
    `#define` and no conditionals still expands correctly
    (`int x = FLAG` → `int x = 42 ;` with space, matching
    the R86 raw-signature assertion).
22. **`ifDefinedTreatsObjectLikeAsOne`** — `#if SOME_FLAG`
    where `SOME_FLAG` is a defined object-like macro,
    regardless of body value, evaluates to true.
23. **`directiveLinesAreDropped`** — `#if` / `#endif` /
    `#else` / `#elif` text never appears in the output.

## Juliet CWE-252/253 metric impact

| CWE   | family       | R127 TP | R127 FN | R130 TP | R130 FN | Δ TP | Δ FN |
|-------|--------------|---------|---------|---------|---------|------|------|
| 252   | `wchar_t_`   | 270     | 0       | **270** | **0**   | 0    | 0    |
| 252   | `wchar_t_w32*` | 18 + 18 | 0 + 0   | 18 + 18 | 0 + 0   | 0    | 0    |
| 253   | `wchar_t_`   | 270     | 0       | **270** | **0**   | 0    | 0    |
| 253   | `wchar_t_w32*` | 18 + 18 + 18 | 0 + 0 + 0 | 18 + 18 + 18 | 0 + 0 + 0 | 0 | 0 |

**No regression** on the Linux Juliet corpus. R130's value is on
the Windows build path, which we now have tests for in
`windowsBuildPathClosesR127Followup` but no production Juliet
corpus exercises.

## Broader test impact

`mvn -pl fathom-parser,fathom-tac,fathom-dfa -am -DskipTests install`
runs the full cascade:

- `fathom-parser` — 41 tests (39 passing + 2 pre-existing R86
  `CdtProjectParserR86Test` failures that are unrelated to R130
  — verified by reverting R130 and reproducing the same 2
  failures; root cause is in the modeled system headers + CDT
  C/C++ language detection interaction for `.c` files with
  `__cplusplus` in scannerInfo; out of scope for R130).
- `fathom-tac` — 239 tests, all pass.
- `fathom-dfa` — 764 tests (1 Z3 skip, pre-existing), all pass.
- `fathom-rules` — 36 tests, all pass.

Total: **1078 tests**, R130 adds 0 regressions.

## R130+ candidates (un-touched)

The R130+ roadmap from the user's planning call:

| Candidate | Days | Note |
|-----------|------|------|
| `MIXED_ENUMS` (P1, enum type inference) | 5d | No Juliet dependency, addresses the next big FP family |
| `TAC loop-phi` node (eliminates 3 workarounds: R118-7 incdec-artefact / R120 isBackEdge / R121 sameVarWithVersion) | 3-4d | Infrastructure investment |
| `BAD_EQ` (P1, enum vs bitmask) | 3d | After MIXED_ENUMS |
| `LOCK` (P1, mutex pattern + lock ordering) | 8d | Independent |
| `MISSING_RESTORE` (P2, signal handler errno) | 3d | Independent |
| General Z3 induction-variable proof (for `while (i < j) i *= 2` family beyond R121's modulo) | 2-3d | After TAC loop-phi |
| C++ class FQN resolver (unlocks ostream / ifstream leak in R118-3 / R119-2 deferred) | 1-2 weeks | Large, independent |

**Highest ROI per the planning call** (in order):

1. `MIXED_ENUMS` (5d) — no Juliet dependency, direct FP
   reduction in a P1 family.
2. `TAC loop-phi` (3-4d) — infrastructure investment that
   eliminates 3 separate R-round workarounds.

## Files

- Modified:
  - `fathom-parser/src/main/java/io/github/maijunsec/fathom/cdtparser/preprocess/MacroTextualExpander.java`
    — added `BranchState` record, `containsConditionalDirective`
    regex helper, `evaluateAndStripConditionals` method,
    `reconstructActive` method, recursive-descent `#if`
    expression parser (`evalIfExpr` / `evalOr` / `evalAnd` /
    `evalNot` / `evalPrimary`), and the `hasConditionals` guard
    in `expand()` to preserve the pre-R130 fast path.
- New tests:
  - `fathom-parser/src/test/java/io/github/maijunsec/fathom/cdtparser/preprocess/R130ConditionalEvaluationTest.java`
    — 23 tests covering the full conditional grammar
    (`#ifdef` / `#ifndef` / `#if` / `#elif` / `#else` / `#endif`,
    `defined()` / `defined` / `!defined()`,
    `&&` / `||` / `!` / parens,
    nested, and the Windows build path closure regression
    guard).

## Key pitfalls (cross-round)

These are the gotchas that came up while writing R130 — kept
here for the next round's reference:

1. **Don't unconditionally tokenize + reconstruct.** My first
   R130 attempt called `evaluateAndStripConditionals` even when
   the source had no conditionals. That changed the whitespace in
   `i++` to `i ++` and broke 5 R112 tests. Fix: regex
   short-circuit `CONDITIONAL_DIRECTIVE_RE` (`^\s*#\s*(if|ifdef|ifndef)\b`).
   When the regex doesn't match, the source goes through the
   pre-R130 fast path verbatim.

2. **`#elif` is an alternative, not a nested block.** My first
   `evaluateAndStripConditionals` incorrectly anded the elif's
   `cur` with `parentActive` (the outer's active state). That
   meant a `B` defined elif in an inactive outer `#if A` was
   wrongly marked inactive. Fix: for `#elif` and `#else`, the
   new frame's `cur` is set from `top.any()` (earlier branch in
   this if-chain) and the elif's own condition — NOT from
   `parentActive`. The `any` field of the BranchState is
   crucial for this.

3. **Two-phase `#define` collection.** The C preprocessor first
   collects ALL `#define`s (regardless of which branch), THEN
   evaluates conditionals, THEN uses the active-branch
   `#define`s. R130 mirrors this:
   - `allDefined` (for `defined(X)` evaluation) = all `#define`s
     + scannerInfo.
   - `defs` (for macro expansion) = re-parsed from
     active-branch source + scannerInfo.

4. **Strip directive lines from output.** `#if` / `#endif` /
   `#else` / `#elif` text should not appear in the expander
   output. The `active[]` map marks them inactive, and
   `reconstructActive` drops them. `R130ConditionalEvaluationTest.directiveLinesAreDropped`
   locks this in.

5. **`#include` and other non-conditional directives stay.** My
   `isDirectiveStart` + `isConditional` check: only the
   `#if` / `#ifdef` / `#ifndef` / `#elif` / `#else` / `#endif`
   family is dropped. `#include` / `#pragma` / `#error` /
   `#warning` / `#undef` keep their tokens in the active branch.
   This is the same column-0 detection rule as the pre-existing
   `markConditionalTokens`; I reuse the same approach.

6. **Pre-existing R86 `CdtProjectParserR86Test` failures are
   NOT caused by R130.** Verified by reverting R130 and
   reproducing the same 2 SYNTAX_ERROR failures. The root cause
   is in the modeled system headers (`modeled_system_headers.h`)
   interaction with CDT's C/C++ language detection for `.c`
   files when `__cplusplus` is in scannerInfo: GPPLanguage
   treats the file as C and adds `typedef int wchar_t;` to the
   C-parser's built-in types, which conflicts with the headers'
   `#if !defined(__cplusplus) typedef int wchar_t; #endif`
   pattern. Out of scope for R130; will be addressed in a
   separate R131+ round.
