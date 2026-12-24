# R176 follow-up — Shared ParamUtil (2026-08-03)

## Goal

R176 (2026-08-02) added per-checker param-skip logic to
`IntegerOverflowChecker` (3 helpers: `isParameter`,
`isArithOnParameter`, `isAllDigits`). On audit we found
the same helpers were duplicated across 3 more checkers:

| Checker                        | Helper                  | SSA strip? |
|--------------------------------|-------------------------|------------|
| `IntegerOverflowChecker`       | `isParameter(fn, v)`    | Yes        |
| `IntegerOverflowChecker`       | `isArithOnParameter`    | (inlined)  |
| `IntegerOverflowChecker`       | `isAllDigits`           | (utility)  |
| `UninitializedReadChecker`     | `isParameter(fn, v)`    | **No** (full-name) |
| `Cwe476NullPointerDereferenceChecker` | `isParameter(fn, v)` | Yes   |
| `Cwe476NullPointerDereferenceChecker` | `isAllDigits`        | (utility) |
| `ReturnStackAddressChecker`    | `isParameter(fn, name)` | (string)   |

4 checkers × 2-3 helpers each = 4× duplication of the
param-name matching loop, plus a subtle semantic split
(`Uninit` wanted full-name match, the other 3 wanted
SSA-stripped match).

## Implementation

`fathom-dfa/src/main/java/io/github/maijunsec/fathom\dfa\checkers\util/ParamUtil.java`
(new, ~120 lines): a single static utility class with 4
public methods:

1. **`isParameter(fn, v)`** — strips trailing `_N` SSA
   version, then matches against `fn.parameters()`. Used
   by IntegerOverflow and Cwe476.
2. **`isParameterByName(fn, name)`** — matches bare name
   without stripping. Used by ReturnStackAddress.
3. **`isParameterByFullName(fn, v)`** — matches FULL name
   including version (no strip). Used by Uninit (which
   needs `foo_0` ≠ `foo_1`).
4. **`isBinaryOpOnParameter(fn, bo)`** — checks if either
   `bo.left()` or `bo.right()` is a param (uses
   `isParameter(fn, v)`). The R91-2 propagation exclusion
   stays in IntegerOverflowChecker because the R91-2 state
   lives there (not in the util).
5. **`isAllDigits(s)`** — utility for SSA version
   detection. Used by `isParameter`.

`IntegerOverflowChecker`: 3 local helpers replaced with
delegation calls. ~50 lines of duplication removed.
`UninitializedReadChecker`: local `isParameter` replaced
with `ParamUtil.isParameterByFullName`.
`Cwe476NullPointerDereferenceChecker`: local `isParameter`
+ `isAllDigits` replaced with `ParamUtil.isParameter`.
`ReturnStackAddressChecker`: local `isParameter` replaced
with `ParamUtil.isParameterByName`.

## Tests

`fathom-dfa/src/test/java/io/github/maijunsec/fathom\dfa\checkers/util/ParamUtilTest.java`
(new, ~150 lines, 8 tests):

1. `isParameterStripsSsaVersion` — bare-name match after
   version strip
2. `isParameterReturnsFalseForLocals` — locals don't match
3. `isParameterReturnsFalseForNullInputs` — null safety
4. `isParameterByNameDoesNotStripSsa` — bare-name-only mode
5. `isParameterByFullNameRequiresExactMatch` — full-name
   mode (`foo_0` ≠ `foo_1`)
6. `isBinaryOpOnParameterDetectsEitherSide` — left + right
7. `isBinaryOpOnParameterReturnsFalseForBothLocals` —
   both-locals negative case
8. `isAllDigitsHandlesEdgeCases` — empty / null / negative
   / decimal

All existing checker tests (IntegerOverflow,
Cwe476NullPointerDereference) pass unchanged. 28/28 in
the targeted test run; 663/0/0/1 in the full suite.

## Key design decisions

* **Three separate `isParameter*` variants** (not one
  with a flag) because the semantic difference matters:
  * Uninit needs full-name match to distinguish param
    references from locals shadowing the same name.
  * IntegerOverflow + Cwe476 strip the version because
    the IR stores params with bare name and references
    with version.
  * ReturnStackAddress already has a bare name in hand.
  Using one method with a `boolean stripSsa` flag would
  have hidden the semantic difference and made future
  maintenance harder.

* **`isAllDigits` kept in the util** (not inlined into
  `isParameter`) because two callers need it (Cwe476 and
  IntegerOverflow), and the helper itself is a pure
  utility that could be useful for other SSA-version
  detection in the future.

* **`isBinaryOpOnParameter` does NOT include the R91-2
  exclusion** (unlike the original `IntegerOverflowChecker.
  isArithOnParameter`). The util just checks "is the
  BinaryOp on a param"; the R91-2 propagation check stays
  in IntegerOverflow because the R91-2 state is on that
  checker. This keeps the util small and dependency-free.

* **No behaviour change** — all 28 existing tests pass
  unchanged. The refactor is a pure code-quality
  improvement.

## Cumulative scorecard (post-R176 follow-up, 59 round, 6 rolled back)

* 25 metric wins + 2 validations + 4 reports + 2 R-docs
  (R172e+1 + R176 follow-up)
* 6 rolled back + 10 infra + 3 diagnostic + 4 FP cleanup
* 8 perf rounds
* 2 foundation/infra
* 663 tests / 0 fail / 0 err / 1 pre-existing skip
* 4 checkers refactored, ~50 lines of duplication removed

## Next steps

1. **R179 libxml2 validation** — partial run; **discovered
   pre-existing StackOverflowError in TacType.toString**
   (self-referential structs). Documented in
   `docs/R179-LIBXML2-VALIDATION-AND-SOE-BUG.md`. R180
   should add a depth cap.
2. **R180 TacType.toString depth cap** (~0.5d) — fix the
   SOE bug discovered by R179.
3. **R181 Per-(checker, fn) Z3 budget** (~0.5d) — refine
   R172e+1 global budget.
4. **R182 Memory pressure test** (~0.5d) — curl 19K + 8 Z3
   contexts + path cache (~3GB).
5. **R183 dfa=16 / solver=16 scaling** (~0.5d).
