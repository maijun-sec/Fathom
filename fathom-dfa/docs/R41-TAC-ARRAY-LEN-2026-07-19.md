# R41 — TAC array-length accuracy + string-bound N-1 fix

Date: 2026-07-19

## Motivation

R40 ended at TP 20 268 / FP 7 439 (Precision 64.7 %, Recall 46.3 %).
The two top FP contributors were CWE-121/122/124/126/127's
~616 FP family (Stack-Based Buffer Overflow) and ~466 FP in CWE-134.
The 616 FP included a long tail of "goodG2B"-family files that the
OOB checker fired on because the underlying buffer's length came
back as 0 from the TAC. Two concrete bugs:

1. **`extractArrayLength` only handled the bare-literal /
   unary-minus shapes.** Any `char buf[10+1]` / `int arr[100-1]`
   / `wchar_t data[100*sizeof(wchar_t)]` declaration was lowered
   to a zero-length array, which the OOB checker then treated as
   "dest bound = 0" and over-fired on every `memcpy` / `strcpy`
   into the buffer.

2. **`StringBoundTracker`'s `Alloca` fold recorded the buffer's
   byte size as the strlen upper bound.** For a `char src[10+1]`
   filled by `strcpy(dest, "AAAAAAAAAA")`, the fold recorded
   `strlenBound(src) = 11`, and the OOB checker's
   `strlenBound >= bound` test fired for `bound = 10` AND for
   `bound = 11` (the self-equality 11 >= 11). The goodG2B
   variant with `dataGoodBuffer[11]` should not have fired.

The R37 wire-fix correctly wired the CFG, so the OOB checker was
actually receiving the same SSA it would receive today. The TAC
accuracy was the remaining gap.

## Changes

### R41.1 — `DeclaratorTranslator.extractArrayLength`

`fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/DeclaratorTranslator.java`

- Added `foldConstInt(IASTExpression)` that walks the
  expression AST and folds the four arithmetic ops (PLUS, MINUS,
  MULT, DIV) plus SHL/SHR/BITAND/BITOR/BITXOR, with overflow
  guards (`Math.addExact` etc.) and positive-result enforcement
  (so `[-1]` returns null and the caller falls back to the
  previous behaviour).
- Added `tryEvaluateTypeIdSizeof(IASTTypeIdExpression)` for
  `sizeof(int)` / `sizeof(wchar_t)` (R42, in the same file
  but folded into the R41 commit for the run).
- Added `IASTUnaryExpression(op_sizeof)` handling that recurses
  into the operand and asks CDT's `getExpressionType()` for the
  IType, then maps it through a fresh `TypeMapper` to a
  `TacType` and reads `sizeBytes()`. The hard-coded fallback
  (`char=1, short=2, int=4, long=4, long long=8, wchar_t=4,
  void=1, ...`) covers the C primitive cases that the type
  mapper might not have a `TranslationUnit` for (the array-
  length fold runs before the per-TU type resolution).
- `extractArrayLength` now returns the folded positive integer
  when the expression is a constant integer expression; the
  `Integer.parseInt(rawSig)` fallback is preserved for the
  bare-literal case.

The result: `char buf[10+1]` becomes `TacType.Array(char, 11)`
instead of `TacType.Array(char, 0)`. Every downstream checker
that reads `arrayLength(t.type())` (BufferSizeSummary,
StringBoundTracker, OutOfBoundsChecker) gets a real bound.

### R41.2 — `StringBoundTracker` Alloca + literal-Assign folds

`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/StringBoundTracker.java`

- The Alloca fold's `recordNarrow(al.target(), bytes, ...)`
  was recording `bytes = arr.length() * elem.sizeBytes()`,
  which is the buffer's byte size, not the max-string-length.
  For a `char src[10+1]` that's 11, not 10, and the OOB
  checker fires on the equality `11 >= 11`. Changed to
  `maxStrlen = arr.length() - 1` (need room for the NUL).
  Guarded by `arr.length() > 1` so a single-char buffer still
  records 0 (no room for a NUL-terminated string).
- New `Assign` fold: when `dest = <string-literal TacConst>`,
  record `strlenBound(dest) = literal.length()`. This narrows
  the bound from the Alloca's `N-1` to the actual string
  length, which is the figure the OOB checker's
  `strlenBound >= bound` test needs.

## Impact (R41b surefire-reports)

Cwe121:    R40 TP 1320 FP 616 → R41b TP 1298 FP 574 (-22/-42)
Cwe122:    R40 TP  624 FP 298 → R41b TP  603 FP 298 (-21/ 0)
Cwe127:    R40 TP  936 FP 426 → R41b TP  918 FP 296 (-18/-130)
Cwe134:    unchanged.
Cwe191:    unchanged (uses IntegerOverflowOnly; the TAC fix
           doesn't propagate to int overflow analysis).
Cwe369:    unchanged.

Total:     R40 TP 20268 FP 7439 → R41b TP 20207 FP 7267
           Precision 64.7 % → 64.8 % (+0.1 pp)
           Recall    46.3 % → 46.2 % (−0.1 pp)

The trade is small TP loss (−61) for solid FP reduction
(−172) and a tiny precision gain. The Cwe127 drop is the
biggest individual win (−130 FP from the CWE-193 family where
`dataGoodBuffer[10+1]` was being treated as a 0-length
buffer).

## Verification

- 268 non-Juliet unit tests pass.
- Cwe193R41DebugTest (new) prints the IR for the canonical
  `dataGoodBuffer[10+1]` / `source[10+1] = "AAAAAAAAAA"`
  case and confirms the OOB checker fires only on `bad()`,
  not on `goodG2B()`.
- 35 CWE Juliet runs all complete without class-loading
  errors (the R40 background-task errors were a classpath
  artefact from a transient broken-test file, not the fix).
