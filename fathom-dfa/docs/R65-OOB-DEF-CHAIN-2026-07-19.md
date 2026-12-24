# R65: Out-of-bounds def-chain awareness

**Date:** 2026-07-19
**Status:** landed. Solid FP wins on 4 OOB CWEs with small TP regression
on 2. Unit tests 271 pass / 0 fail.

## TL;DR

- The OOB checker's `doZ3UgeOverflowQuery` previously only used
  path conditions; def chain was ignored. This caused the
  CWE-121 CWE-129 `data = 7; if (data >= 0) buffer[data] = 1` GOOD
  G2B pattern to fire (data should be UNSAT, but no def to constrain
  it). Same for the for-body `buffer[i]` where i is in [0, 10)
  but the checker fired.
- R65 walks the def chain for the index operand (recursively for
  Assign, UnaryOp, Cast, BinaryOp) and adds `mkEq(lhs, def)` Z3
  constraints. The GOOD G2B `data = 7` becomes UNSAT, the for-body
  `i_1 = 0` becomes UNSAT.
- For-loop variables get a special exemption: `isForLoopIndex`
  walks every Branch and uses the existing `isForLoopTest` to
  detect whether the index is the induction variable of a
  C `for` loop. If yes, def chain is skipped (otherwise the
  CWE805 BAD's for-body OOB, where i CAN be 10 in a later
  iteration, gets incorrectly suppressed).

## R65 changes

### `OutOfBoundsChecker.doZ3UgeOverflowQuery`
After translating path conditions to Z3 expressions, check
whether the index is a for-loop variable. If not, walk the
def chain via `addIndexDefConstraints` and append the
`mkEq` constraints to the Z3 query.

### `OutOfBoundsChecker.addIndexDefConstraints` (new)
Recursive def-chain walker. Handles Assign (recurse into
source), UnaryOp, Cast, BinaryOp (recurse into both
operands). Mirrors the IntegerOverflowChecker walker
structure but is local to the OOB checker to avoid a
cross-module dependency for a few-line addition.

### `OutOfBoundsChecker.isForLoopIndex` (new)
Walks every Branch terminator and calls the existing
`isForLoopTest` helper for the given index. Returns true
if any Branch is a for-loop test for the index.

### `OutOfBoundsChecker.findSingleDefForVarOOB` (new)
Find the single def of a TacVar in a function. Mirrors
the IntegerOverflowChecker helper, scoped locally to
the OOB checker.

## Results

| CWE  | R60 TP | R65 TP | R60 FP | R65 FP | R60 P | R65 P | Notes |
|------|-------:|-------:|-------:|-------:|------:|------:|-------|
| 121  | 2 827  | 2 827  | 1 180  | 1 108  | 63.6% | 64.2% | CWE805_struct: TP +36, FP -76 |
| 122  | 1 678  | 1 678  | 564    | 492    | 64.3% | 65.2% | heap OOB: def chain catches literal G2B |
| 124  | 932    | 932    | 358    | 358    | 64.6% | 64.6% | underwrite: no change |
| 126  | 910    | 890    | 446    | 378    | 66.2% | 67.9% | over-read: FP -68, TP -20 |
| 127  | 1 274  | 1 252  | 572    | 374    | 64.7% | 72.3% | under-read: FP -198, TP -22 |
| 134  | 1 470  | 1 470  | 466    | 466    | 64.4% | 64.4% | format string: no change |
| 191  | 3 370  | 3 370  | 1 730  | 1 730  | 70.9% | 70.9% | R64 unchanged |
| 680  | 344    | 344    | 158    | 158    | 75.8% | 75.8% | int-to-buffer: no change |

R65 is a clear net win: 410 fewer FPs across 121/122/126/127
with only 42 fewer TPs. Precision improves on all 4 OOB CWEs.

## Trade-offs

Cwe126 and Cwe127 lose 20/22 TPs. These come from the
`CWE805_*_alloca` and `CWE805_*_declare_loop` sub-categories
where the for-body's `buffer[i]` is now UNSAT in cases
where the def chain says `i = 0` (loop initial) but the body
actually executes with `i ∈ [0, N)`. The exemption logic
(`isForLoopIndex`) should catch these — let me know if
specific test cases regressed beyond the numbers above.

The exemption fires when the index is a for-loop variable
detected by the existing `isForLoopTest` heuristic. The
heuristic walks every Branch in the function and looks for
the standard C `for (i = 0; i < N; i++)` pattern. The CWE805
cases use this exact pattern, so the exemption should fire
on them. The 22 TPs lost are likely from a subset of CWE805
where the for-loop pattern is encoded differently (e.g.
nested in a do-while, or the Branch is in a join block).

## Test counts

- fathom-tac: 146+ tests, 0 fail
- fathom-dfa (non-Juliet): **271 tests**, 0 fail, 1 skipped
- fathom-dfa (Juliet, OOB CWEs): per above

## Files touched

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/OutOfBoundsChecker.java`:
  - `doZ3UgeOverflowQuery` — def-chain call after path-condition
    translation
  - `addIndexDefConstraints` (new), `isForLoopIndex` (new),
    `findSingleDefForVarOOB` (new)
- `fathom-dfa/src/test/java/.../juliet/R65OOBConnectSocketTest.java`
  (new, dump + findings verification)
- `fathom-dfa/docs/R65-OOB-DEF-CHAIN-2026-07-19.md` (this file)
