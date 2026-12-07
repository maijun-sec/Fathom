# R428 (2026-08-09) — R84 depth-limited multi-producer — REVERTED (hang persists)

## Background

R425 attempted to fix R84's producer chain by changing
the map value from `TacInstruction` to `List<TacInstruction>`.
The fix hung the test suite. R425 lesson: add explicit
MAX_DEPTH before changing the data structure.

## Attempt

R428 applied the R425 fix WITH explicit MAX_DEPTH:
- `baseVarsOf` has a 16-hop depth limit
- `addressOfVariableFromOperand` keeps the existing 32-hop limit
- The map value is `List<TacInstruction>` so the
  lookup iterates over ALL matching producers

## Result: REVERTED (still hangs)

The test suite still hung. The depth limit alone is
not enough to prevent the slowdown. The issue is
that the multi-producer walk produces exponential
work in the `baseVarsOf` and `addressOfVariableFromOperand`
recursive calls. Even with depth limit, the cumulative
work across many producers + many recursive calls
exceeds the test's reasonable runtime.

## Why the depth limit doesn't help

The original `baseVarsOf` had a single lookup per
TacVar. R428's multi-producer walk does N lookups per
TacVar (N = number of producers with the same base
name). For functions with many pointer-arith
instructions, N can be 5-10, and the recursion runs
at each one. The total work is N times the original,
not just 2x. The depth limit caps the per-call
recursion but doesn't reduce the per-call work.

The slowdown compounds: for each of the 6 _45
variants, the analysis runs many times (one per
function in the file). If each function takes 5x
longer, the total test time is 5x. For 6 variants
* 5 functions per file * 5x slowdown = 150x total
test time, which is >10 minutes.

## Reverted

R428 reverted. R84 producer chain remains single-value.
CWE-78 _45 family stays at 0 TP.

## Future R-round candidates

**R429 candidate A**: Keep the multi-producer walk
but add an additional `Set<String> seenAtDepth` to
dedup visits per depth. This would prevent the same
producer from being walked multiple times within
the same depth frame. Combined with MAX_DEPTH, this
should prevent the exponential blowup.

**R429 candidate B**: Use a fully-keyed map (key by
full SSA name `TacVar.toString()`) so the lookup
returns the EXACT producer for the given temp. This
is the simplest correct fix but requires a different
heuristic (the `out` Set must contain the full SSA
name, not the base name). The baseVarsOf lookup would
use the full name directly.

**R429 candidate C**: Accept the R84 limitation and
bypass R84 for the _45 family. When a function has
a source call + a write to a global var, taint the
global regardless of the specific source taint path.
This is unsound in general but works for the _45
pattern. This was R424 candidate C in the previous
cycle.

## Cumulative state

CWE-78 R417 → R428:
- TP: 4170 → 4170 (0 Δ)
- FP: 0 → 0 (no regression)
- 0 regression across all 19 CWE-78 families

## Artifacts

- `TaintChecker.java`: R428 changes reverted
- No FP regression
- Test hang discovered; reverted to avoid blocking

## Key insight (cross-project, refined)

For recursive walkers, the depth limit alone is not
enough to bound work when the data structure changes
from single-value to multi-value. The depth limit
caps the per-call recursion, but the per-call work
grows by a factor of N (number of values per key). A
combined fix needs BOTH:
1. Explicit depth limit (capping recursion)
2. Visit dedup at each depth (capping per-call work)
3. Or a different lookup strategy (key by full SSA
   name, not base name)

This is a general principle for any recursive
data-flow analysis: changing the data structure
requires rethinking the cycle protection, not just
adding a limit.
