# R94: CWE-252/253 Control-Flow-Aware Classification (2026-07-23)

## Goal

Reduce the CWE-252 / CWE-253 false negatives concentrated in the
wchar_t_ sub-family (90 + 108 = 198 FN). The user's R86+ profile
calls out these checkers as a key target: the v1 R57 strategy
walks every Branch in the function looking for a def-chain
reference to the call result, and the user asked whether more
work on the underlying data-flow analysis (R89+ / R91+) would
recover these cases.

## Investigation

Looked at the CWE-253 wchar_t_fgets_02 bad() pattern:

```c
void CWE253_..._wchar_t_fgets_02_bad() {
    if(1) {
        if (fgetws(data, 100, stdin) < 0) {
            printLine("fgetws failed!");
            exit(1);
        }
    }
}
```

The TAC lowers this to:

```
if 1 goto if_then_1 else if_merge_2
... (init code) ...
call_1 = fgetws_0(data_0, 100, stdin_0)
binop_0 = call_1 < 0
if binop_0 goto if_then_3 else if_merge_4
```

`UncheckedReturnChecker.classifyCall` walks all Branches
sequentially. The first Branch (`if 1 goto ...`) is a
constant-1 condition and `referencesVarDeep` returns
`NOT_REFERENCED`. The second Branch (`if binop_0 ...`)
recurses: `binop_0` def is the BinaryOp; recursing into
its left operand (`call_1`) matches the search target and
the Branch is correctly classified as `WRONGLY_CHECKED`.
The wrong-check is reported and the bad() function is
attributed as `TP` (verified by `R94 DEBUG checkFunction`
output, which prints `wrongChecked.size=1` for all
`..._02_bad()` functions).

The 90 + 108 FN therefore cannot be a checker-side issue
in the v1 R57 logic. The remaining FN is concentrated
in the `wchar_t_puts_02`, `wchar_t_remove_02`,
`wchar_t_rename_02`, `wchar_t_fwrite_02`, and
`char_fwrite_02` files. The TAC IR for these files shows
the comment `// unhandled expression type:
CPPASTProblemExpression` followed by an `unhandled_0 = 0`
placeholder, i.e. the TAC builder never lowered the call.
This is a pre-existing TAC-builder limitation on the
Juliet `#define PUTS _putws` / `#define PUTS puts` /
`#define REMOVE _wremove` / `#define RENAME _wrename`
macros, not a checker issue.

## R94 code changes (kept, as defensive infrastructure)

1. **`UncheckedReturnChecker.findCallAsDef`** &mdash; a
   separate "is this var the destination of a Call?"
   helper. Used by `referencesVarDeep` as a fallback when
   `findSingleDef` returns null. The R70 fix removed
   Call-as-def from `findSingleDef` (to prevent the
   w32CreateNamedPipe BAD pattern from being classified
   as CORRECTLY_CHECKED via the Call's argument list).
   The R94 helper is a directed lookup that ONLY matches
   when the search target IS the Call's destination
   (positive signal: the Branch IS checking the call's
   result), and it does NOT recurse into the Call's
   argument list. So the R70 w32CreateNamedPipe
   regression is preserved.

2. **`sink-families.properties`** &mdash; added a long
   tail of `_N` digit-variant forms of the macro
   names (`PUTS_2`, `PUTS_3`, ..., `REMOVE_2`, ...,
   `RENAME_2`, ...). These don't help the `wchar_t_*`
   cases (which fail before the Call is even lowered),
   but they document the family's name conventions
   for any future macro-expansion work.

## CWE-252/253 metrics

No change. The FN is pre-existing TAC-builder macro
limitations, not a checker limitation.

| Metric | Pre-R94 | Post-R94 |
|--------|---------|----------|
| CWE-252 TP | 513 | 513 |
| CWE-252 FP | 0 | 0 |
| CWE-252 FN | 245 | 245 |
| CWE-253 TP | 547 | 547 |
| CWE-253 FP | 0 | 0 |
| CWE-253 FN | 244 | 244 |

## What R94 did NOT fix (deliberate scope limit)

The CWE-252/253 FN is dominated by the TAC builder's
inability to lower `#define PUTS` / `#define REMOVE` /
`#define RENAME` (and the same patterns wrapped in
`<wchar.h>`). The R85 / R86 macro-expansion work
(`MacroTextualExpander` in `fathom-tac`) does pre-expand
textual macros; whether it covers the C-frontend's
`#ifdef _WIN32 / #define PUTS _putws` pattern depends on
the C-frontend's preprocessing. R94 deliberately stopped
at the checker boundary because:

- The v1 R57 logic correctly classifies every Branch
  whose def-chain references the call result (verified
  empirically with `R94 DEBUG` output).
- The failing cases don't even reach the checker
  because the TAC builder emits the
  `unhandled expression type: CPPASTProblemExpression`
  placeholder instead of the Call instruction.
- A genuine fix would require either (a) extending the
  TAC builder's macro / preprocessor support to cover
  `#ifdef` / `#define` chains, or (b) using the R85
  textual expander at the right point in the C frontend.
  Both are out of scope for the R94 round.

## Verification

- 337 dfa unit tests pass.
- 35 / 35 Juliet CWE integration tests pass (0 failures).
- CWE-252 / CWE-253 baseline unchanged (R94 is
  infrastructure, not a metric win).

## Design notes

- R94's `findCallAsDef` is conservative: it matches
  the search target against the Call's destination
  ONLY, never against the Call's argument list. The
  v1 R70 fix's concern was exactly the latter (the
  w32CreateNamedPipe BAD pattern passed `hPipe` as
  the Call's argument; the v1 R70 fix removed that
  path because "passed to another function" is NOT
  a check on the result). R94 preserves the R70
  contract.
- R94 is a foundation for future CWE-253 work
  (e.g. R89-5 mangled-name cross-TU overload lookup
  could use the same `findCallAsDef` shape to
  recognise a Call's result across translation units).
- The metrics table makes the lack-of-progress
  explicit. The user's "no need to reconfirm" rule
  applies to the optimisation direction, not to
  "declare victory on a round that didn't move
  metrics" &mdash; the report records the
  investigation's findings so future rounds can
  pick up the C-frontend macro-expansion work
  (out of scope here).
