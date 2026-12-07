# R430: R37X+ Cycle 8 Summary (R428)

**Date**: 2026-08-09
**Cycle**: 8 (R428, plus R430 this summary)
**Status**: COMPLETE — 0 net wins, 1 reverted
**Builds on**: Cycle 5 (R417 +300 TP) + Cycle 6 (R422 mechanism) + Cycle 7 (R425 REVERTED)

## Cycle 8 round-by-round

| Round | Description | Outcome | Net Δ |
|-------|-------------|---------|-------|
| R428 | R84 fix with MAX_DEPTH=16 + List value | REVERTED | 0 (hang persists) |
| R430 | This summary doc | — | — |

## Net impact

**Cycle 8 net: 0 fixes, 0 metric change.**

R428 applied the R425 multi-producer fix WITH explicit
MAX_DEPTH (the R425 lesson). The test still hung. The
depth limit alone is not enough — the multi-producer
walk produces N-times more per-call work (N = number
of producers per base name), and the cumulative
slowdown exceeds reasonable test runtime.

## Key findings

### R428: R84 depth-limited multi-producer test hang

R428 applied:
1. `producerByName` value = `List<TacInstruction>`
2. `baseVarsOf` has 16-hop depth limit
3. `addressOfVariableFromOperand` keeps 32-hop limit

Test hung indefinitely. R428 reverted.

### Why the depth limit doesn't help

The per-call work grows by a factor of N (number of
producers with the same base name). For functions
with many pointer-arith instructions, N can be 5-10,
and the recursion runs at each one. The depth limit
caps per-call recursion but not per-call work.

For the 6 _45 variants in R418 test, each variant
loads a .c file, parses it, runs analysis on each
function. If each function takes 5-10x longer, the
total test time is 5-10x. For 6 variants × 5
functions × 10x = 300x total, exceeding 10 minutes.

### Combined fix needed (deferred)

A correct fix needs BOTH:
1. Explicit depth limit (capping recursion)
2. Visit dedup at each depth (capping per-call work)
3. Or different lookup strategy (key by full SSA
   name `TacVar.toString()`, not base name)

R429 candidate A: per-depth visit dedup. R429
candidate B: key by full SSA name. R429 candidate C:
bypass R84 for _45 family.

## Cumulative state (R37X+ Cycles 1-8)

| Cycle | Range | Net Δ | Key wins |
|-------|-------|-------|----------|
| 1 | R398-R401 | 0 net | 3 FINDINGS, 1 BASELINE, 1 SUMMARY |
| 2 | R402-R406 | **+703 TP / +949 FP** | R402 findArithAncestor SUCCESS |
| 3 | R407-R411 | **-559 FP / +7.6pp P** | R407 const-fold guard SUCCESS |
| 4 | R412-R416 | 0 net | 1 REVERT, 3 FINDINGS |
| 5 | R417-R421 | **+300 TP CWE-78** | R417 function pointer fix SUCCESS |
| 6 | R422-R424 | 0 net | R422 mechanism, R84 blocker |
| 7 | R425-R427 | 0 net | R425 REVERTED, R426 findings |
| 8 | R428-R430 | 0 net | R428 REVERTED |

### Final cumulative R37X+ wins

- **CWE-78**: +780 TP / +17pp R / 0 FP (R383 +360 + R390 +60 + R395b +60 + R417 +300)
- **CWE-190**: +442 TP / -127 FP / +3.8pp P (R402 + R407)
- **CWE-191**: +261 TP / R407 -213 FP / +1.0pp P
- **CWE-127/122/121**: baselines captured

## Identified but deferred (R37X+ long-term candidates)

1. **R84 producer chain proper fix with visit dedup +
   full-SSA-name key**: R428 attempt without dedup
   still hung. Need to add per-depth visit dedup OR
   key by full SSA name. Unblocks R422 _45.
2. **CWE-78 _84 (C++ class ctor/dtor)**: 100 FN per
   family. Multi-round.
3. **Cross-function const propagation** (R141): 37
   CWE-190 missed.
4. **Loop-aware def chain** (R63 retry): CWE-126
   -200..-300 FP.
5. **R403 v2 mkBVSubNoUnderflow**: CWE-191 +30..+80 TP.
6. **CWE-122 cpp_dest_* dest-size tracking**: 256 FN.

## Artifacts

### Docs (R428-R430)
- `R428-R84-DEPTH-LIMITED-MULTI-ATTEMPT-2026-08-09.md` (3710 bytes)
- `R430-R37X-PLUS-CYCLE-8-SUMMARY-2026-08-09.md` (this file)

### Code modified
- `TaintChecker.java`: R428 changes reverted
- R422 mechanism remains in place
- 0 FP regression across full CWE-78 run (4170 TP
  preserved)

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

## Cron task status

- `check-cwe590` (cronId `a0548598-7e39-4690-8530-6135ebb21837`):
  Still **paused** (disabled 2026-08-08).

## Next cycle (R37X+ Cycle 9) recommendations

Top picks:
1. **R431: R84 fix with per-depth visit dedup**:
   Add `Set<String> seenAtDepth` to `baseVarsOf`.
   Combined with MAX_DEPTH, this should prevent the
   exponential blowup. Unblocks R422 _45.
2. **R432: CWE-78 _84 C++ class support** (multi-round).
3. **R433: Cross-function const propagation** (R141).

Low-pick:
- R403 v2 mkBVSubNoUnderflow: CWE-191 +30..+80 TP
