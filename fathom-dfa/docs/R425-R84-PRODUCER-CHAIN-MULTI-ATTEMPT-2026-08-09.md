# R425 (2026-08-09) — R84 producer chain multi-producer attempt — REVERTED

## Background

R422 added a static global var taint propagation
mechanism that was blocked by R84's producer chain
issue: `producerByName` is keyed by base name
(`TacVar.name()`) but the lookup uses the full SSA
name. Multiple binops with the same base name
(e.g. `binop_2`, `binop_5`) all share the same key,
so the chain stops at the first match.

## Attempt

R425 attempted to change `producerByName`'s value
type from `TacInstruction` to `List<TacInstruction>`,
so each key can hold multiple producers. The
`baseVarsOf` helper would iterate over all matching
producers and merge their operands, recovering the
correct base var for each call site.

The implementation:
1. Changed `producerByName` value to `List<TacInstruction>`
2. Used `computeIfAbsent` to append to the list
3. Updated `baseVarsOf` to iterate the list
4. Stripped SSA version from `v` before lookup
5. Updated `addressOfVariableFromOperand` similarly

## Result: REVERTED (test hang)

The test `R418Cwe78Variant45DiagnosticTest` hung
indefinitely. The build was stuck in test execution
for 10+ minutes without producing output.

The likely cause: with the List value, the recursive
walk in `baseVarsOf` and `addressOfVariableFromOperand`
can produce exponentially more recursive calls. Each
producer can add new entries, which can trigger more
recursion. The original single-producer design had
implicit cycle protection (the `out` Set dedupes
within a single call), but the multi-producer walk
introduces new paths that the dedup doesn't cover.

## Reverted

R425 reverted. The R84 producer chain remains
single-value. The CWE-78 _45 family stays at 0 TP.

## Future R-round candidates

**R426 candidate A**: Add a max-depth limit (e.g.
16 hops) to the recursive walk in `baseVarsOf` and
`addressOfVariableFromOperand`. The original code
relied on the `out` Set dedup to prevent infinite
loops, but this doesn't cover the multi-producer
case. A depth limit would prevent infinite recursion
at the cost of missing deep producer chains.

**R426 candidate B**: Build a separate `Map<String,
Map<String, TacInstruction>>` (keyed by name, then
by SSA version) so the lookup can find the exact
producer for a given SSA version. This requires the
caller to know the SSA version (which the existing
`baseVarsOf` does not).

**R426 candidate C**: Bypass R84 entirely for the
_45 family. When a function has a source call + a
write to a global var, taint the global regardless of
the specific source taint path. This is unsound in
general but works for the _45 pattern.

## Cumulative state

CWE-78 R417 → R425:
- TP: 4170 → 4170 (0 Δ)
- FP: 0 → 0 (no regression)
- 0 regression across all 19 CWE-78 families

R422 mechanism remains in place but blocked.

## Artifacts

- `TaintChecker.java`: R425 changes reverted
- No FP regression
- Test hang discovered; reverted to avoid blocking
  the build

## Key insight (cross-project)

When changing a recursive walker from single-value
to multi-value maps, the recursion complexity can
explode. The original design's implicit cycle
protection (Set dedup) is insufficient for the
multi-value case. Add explicit depth limits or other
cycle protection before changing the data structure.
