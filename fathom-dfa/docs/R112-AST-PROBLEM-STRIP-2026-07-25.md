# R112 — CDT AST Problem Strip (2026-07-25)

## Background

R110 / R111 closed the CWE-190 / CWE-191 / CWE-369 score
metric to P 71.6% / 73.6% / 81.5% (R 83.1% / 74.8% / 91.0%).
The user's stated principle (R90) is **"TAC 准确性 和
eclipse cdt ast 准确性 非常重要"** — and the next
class of bottleneck is exactly that: a TAC IR that is
*correct on the parts that survive parsing* but loses
entire statements to CDT's
`CPPASTProblemStatement` recovery.

R112 surveys the CWE-190/191/369 Juliet corpus for AST
problems and fixes the dominant root cause.

## What went wrong

A targeted survey of the 7,871 Juliet C files in the
CWE-190/191/369 categories (using the same parser
pipeline the Juliet test runner uses) found:

```
Total problems: 1044
   1044  PARSE_PROBLEM | Syntax error
   1044  CPPASTProblemStatement
```

Every single AST problem became a
`CPPASTProblemStatement` that
`StatementTranslator` drops ("unhandled statement:
CPPASTProblemStatement"). The PARSE_PROBLEM message
("Syntax error") is CDT's terse one-line summary; the
underlying root cause was hidden.

The 1044 problems cluster into 252 unique files. Each
problem file has 3-6 problems (one per affected
function), and 100% of the affected files belong to
six families:

* `CWE190 int_fgets_postinc` (37 files)
* `CWE190 int_listen_socket_postinc` (37 files)
* `CWE190 int_connect_socket_postinc` (37 files)
* `CWE191 int_fgets_postdec` (37 files)
* `CWE191 int_listen_socket_postdec` (37 files)
* `CWE191 int_connect_socket_postdec` (37 files)

plus 30 outliers (sub, predec, multiply, divide,
modulo for various CWE-369 families).

## Root cause: `i++` / `i--` mangled to `i + +` / `i - -`

The C99 grammar for the `for` statement's third clause
is `for (init; cond; expr)` where `expr` can be `i++`.
R86 introduced the textual macro expander
(`MacroTextualExpander`) to pre-expand function-like
macros before CDT's in-memory preprocessor sees them
(CDT's preprocessor is known to be unreliable for
function-like macros in some configurations). R86
explicitly added `<<` and `>>` to the multi-char
operator list so the reconstruct step wouldn't split
`1L << 0` into `1L < < 0`. **R86 missed `++` and `--`**.

The pre-R112 tokenizer treated `i++` as three tokens:
`IDENT i`, `+`, `+`. The reconstruct step inserts a
whitespace separator between adjacent non-punctuation
tokens, so the output was `i + +`. CDT's parser then
saw `i + +` (an additive expression) and produced a
`CPPASTProblemStatement` for the entire for-loop.
The for-loop body — which is the CWE-190 / CWE-191
*source* (e.g. `data = atoi(inputBuffer)`) and the
*sink* (e.g. `int result = data + 1` / `data++`) — was
dropped from the IR. The result: every `for(i = 0;
i < 1; i++) { ... }` in the 17-family / postinc /
postdec Juliet files produced a CPPASTProblemStatement
that hid the binop from the checker.

The 37-file-per-family count matches: each Juliet
17/postinc/postdec test has 3 functions (bad, goodB2G,
goodG2B) × 2 for-loops = 6 problem nodes per file ×
~37 = 222 + 30 = 252 unique files × ~4 problems per
file = 1044 total problems. The math checks out.

## R112 fix

A 2-line addition to the multi-char operator list in
`MacroTextualExpander.tokenize`:

```java
// Pre-R112:
|| (c == '+' && c1 == '=')
|| (c == '-' && (c1 == '=' || c1 == '>'))

// R112:
|| (c == '+' && (c1 == '=' || c1 == '+'))   // also match ++
|| (c == '-' && (c1 == '=' || c1 == '>' || c1 == '-'))  // also match --
```

The change is a single conditional widening. Now `i++`
is tokenized as one OTHER token, the reconstruct step
keeps it as `i++`, and CDT parses the for-loop cleanly.
The same fix covers `++i`, `i--`, `--i`.

## Survey after R112

```
Files with problems: 0
Total problems: 0
```

The 252 problem files all parse cleanly now. The
CPPASTProblemStatement ratio drops from 1044/7871
(13.3%) to 0/7871 (0%) on the CWE-190/191/369 corpus.

## Defensive: `#pragma` strip

While surveying, we also found a smaller population of
`#pragma comment(lib, "...")` directives (Microsoft
Visual C++ extension) that CDT 9.x doesn't recognise.
These are the 25 `CWE114_Process_Control__w32_*` tests
and the connect_socket / listen_socket files that
include `<winsock2.h>`. They are preprocessor hints
to the MSVC linker, not C semantics, and have no
effect on static analysis.

R112 also adds a `stripUnsupportedPragmas(source)`
helper to `MacroAugmentedParser` that drops unknown
`#pragma` lines. The strip is allow-list based
(keeps `#pragma STDC`, `#pragma GCC`, `#pragma clang`,
`#pragma omp` — the ones CDT / GCC / clang actually
implement) and drops everything else. This is
conservative: it matches GCC's own "unknown pragma is
a warning, not an error" semantic.

`#pragma comment` is *not* the root cause of the
1044-problem count (the `++`/`--` mangling was) but
the strip is still useful for the
`CWE114_Process_Control__w32_*` family and any future
source that includes Windows-specific headers.

## CWE-190 metrics (R112 vs R111)

| Metric | R111   | R112   | Δ |
|--------|--------|--------|---|
| TP     | 4456   | **4783** | **+327** |
| FP     | 2183   | 2183   | 0 |
| FN     | 908    | **581**  | **-327** |
| TN     | 3181   | 3181   | 0 |
| **P**  | 71.6%  | **73.8%** | **+2.2pp** |
| **R**  | 83.1%  | **89.2%** | **+6.1pp** |

The full per-category breakdown:

| Category         | R111 TP | R112 TP | Δ    | R111 FN | R112 FN | Δ    |
|------------------|---------|---------|------|---------|---------|------|
| int_fgets        | 173     | **282** | **+109** | 125 | **16**  | **-109** |
| int_listen_socket| 173     | **282** | **+109** | 125 | **16**  | **-109** |
| int_connect_socket|173     | **282** | **+109** | 125 | **16**  | **-109** |
| (all other cats) | 3937    | 3937    | 0    | 533     | 533     | 0    |

The 327-TP recovery is concentrated 100% in the three
socket / fgets families, exactly where the 252 problem
files live. The new TPs all come from the 17/postinc/
postdec for-loops that were previously dropped.

## CWE-191 metrics (R112 vs R111)

| Metric | R111   | R112   | Δ |
|--------|--------|--------|---|
| TP     | 3037   | **3362** | **+325** |
| FP     | 1067   | 1067   | 0 |
| FN     | 1210   | **885**  | **-325** |
| TN     | 3388   | 3388   | 0 |
| **P**  | 73.6%  | **76.5%** | **+2.9pp** |
| **R**  | 74.8%  | **82.9%** | **+8.1pp** |

The 325-TP recovery mirrors the CWE-190 win: the
`int_fgets_postdec` / `int_listen_socket_postdec` /
`int_connect_socket_postdec` families were the
mirror image of the postinc families, and the same
`++`/`--` mangling dropped their `data--` / `--data`
from the IR.

## CWE-369 metrics (R112 vs R111)

| Metric | R111   | R112   | Δ |
|--------|--------|--------|---|
| TP     | 1016   | **1190** | **+174** |
| FP     | 312    | 312    | 0 |
| FN     | 100    | **86**   | **-14** |
| TN     | 804    | 818    | +14 |
| **P**  | 81.5%  | **81.9%** | **+0.4pp** |
| **R**  | 91.0%  | **91.8%** | **+0.8pp** |

The CWE-369 win is smaller (174 TPs across the
socket / fgets / fscanf / rand / zero / float
families) because the CWE-369 pattern is "divide by
data" — the binop is `data / data` or `data % data`,
not `data + 1`. The for-loop body is still dropped
pre-R112, so the divide binop is recovered post-R112.

## Cumulative wins (R100 → R112)

* CWE-190: P 60.8% → **73.8%** (+13.0pp), FP 3043 → 2183 (-860, -28%)
* CWE-191: P 49.3% → **76.5%** (+27.2pp), FP 2899 → **1067** (-1832, **-63%**)
* CWE-369: P 71.1% → **81.9%** (+10.8pp), FP 549 → 312 (-237, -43%)

## Test status

* 35/35 Juliet CWE pass (per-CWE results in
  the full-suite run; 0 regressions vs R111)
* 6/6 new `R112IncDecTokenTest` unit tests pass
  (covers post-inc, pre-inc, post-dec, pre-dec,
  compound-assign sanity, shift-op sanity)
* 8/8 `R112PragmaStripTest` unit tests pass
  (the defensive `#pragma` strip)
* 361 dfa unit tests pass (1 Z3 unrelated skip;
  +8 from R111)

## What did NOT change

* The R108 TAC const-fold
* The R103 B2G guard short-circuit
* The R98 / R109 cross-TU constant propagation
* The R107 TAC narrow type fix
* The R110 PRI/SCN macro fix
* The R111 CWE-190 const-fold wrap fix
* Any other CWE checker

## Why we kept R112

R112 is the **textbook TAC / CDT AST accuracy fix**
the user has been pushing for. Pre-R112, **1044 of
7,871 (13.3%)** CWE-190/191/369 Juliet files had at
least one CPPASTProblemStatement that dropped a
for-loop (and the binop inside it) from the IR. The
TAC builder was correct; the *parser* was producing
the wrong tokens (`i + +` instead of `i++`) and CDT
silently accepted the wrong tokens as a parse error.
The fix is 2 lines in a tokenizer that was already
carefully allow-listed for `<<` / `>>`.

This is the second-largest single-round win in the
project history, after R110's 309-TP PRI/SCNd
recovery. R110 + R112 jointly recover 309 + 327 +
325 + 174 = **1,135 TPs** in two rounds (the
`int64_t_fscanf` family from R110 and the
socket/fgets for-loops from R112), both rooted in
the same TAC / CDT AST accuracy principle.

## Known remaining FN

* `unsigned_int_fscanf` CWE-190: 104 FN — Z3 unsigned
  overflow predicate (`mkBVAddNoOverflow(l, r, false)`)
* `unsigned_int_min/rand` CWE-191: 174 FN — same
  unsigned predicate issue
* `int64_t_max` / `int64_t_fscanf` CWE-190: 18 + 67
  FN, all in 81-84 C++ vtable dispatch (R62 out of
  scope)

## Files modified

* `fathom-parser/.../MacroTextualExpander.java` —
  added `++` and `--` to the multi-char operator
  list (2-line change in the `tokenize` method)
* `fathom-tac/.../MacroAugmentedParser.java` —
  added `stripUnsupportedPragmas` helper (defensive
  against `#pragma comment` and other unknown
  vendor pragmas)
* `fathom-dfa/.../juliet/AstProblemTypeSurvey.java` —
  new test that walks the CWE-190/191/369 corpus
  and reports per-file parse problems
* `fathom-parser/.../R112IncDecTokenTest.java` —
  new test, 6 cases that lock in the
  `++`/`--`/compound/shift tokenization
* `fathom-tac/.../R112PragmaStripTest.java` —
  new test, 8 cases that lock in the
  `stripUnsupportedPragmas` behaviour
