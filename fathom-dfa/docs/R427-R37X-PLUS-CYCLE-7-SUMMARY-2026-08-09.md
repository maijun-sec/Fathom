# R427: R37X+ Cycle 7 Summary (R425-R426)

**Date**: 2026-08-09
**Cycle**: 7 (R425-R426, plus R427 this summary)
**Status**: COMPLETE — 0 net wins, 1 reverted, 1 findings
**Builds on**: Cycle 5 (R417 +300 TP) + Cycle 6 (R422 mechanism in place)

## Cycle 7 round-by-round

| Round | Description | Outcome | Net Δ |
|-------|-------------|---------|-------|
| R425 | R84 producer chain multi-producer (List value) | REVERTED | 0 (test hang) |
| R426 | CWE-78 _84 (C++ class ctor/dtor) | FINDINGS | 0 (multi-round) |
| R427 | This summary doc | — | — |

## Net impact

**Cycle 7 net: 0 fixes, 0 metric change.**

Both rounds were investigation rounds. R425 attempted
to fix the R84 producer chain that blocks R422, but
the fix caused an infinite loop in the test suite.
R426 confirmed that CWE-78 _84 requires C++ class
ctor/dtor support (out of scope for single round).

## Key findings

### R425: R84 producer chain multi-producer test hang

R425 attempted to change `producerByName` value from
`TacInstruction` to `List<TacInstruction>` to walk
ALL matching producers. The implementation compiled
but the test suite hung indefinitely (10+ minutes
without producing output).

The likely cause: with the List value, the recursive
walk in `baseVarsOf` and `addressOfVariableFromOperand`
can produce exponentially more recursive calls. Each
producer can add new entries, which can trigger more
recursion. The original single-producer design had
implicit cycle protection (the `out` Set dedupes
within a single call), but the multi-producer walk
introduces new paths that the dedup doesn't cover.

R425 reverted. The R84 producer chain remains
single-value. The CWE-78 _45 family stays at 0 TP.

### R426: CWE-78 _84 (C++ class ctor/dtor)

The _84 family uses a C++ class with a constructor
and destructor. The data flow goes through ctor/dtor
boundaries that the engine doesn't track.

R246 implicit-this field chain fix doesn't cover
this — the ctor and dtor are separate functions and
require proper C++ class support.

Multi-round fix needed:
1. Detect ctor/dtor functions (by name or signature)
2. Field tracking across ctor → caller → dtor
3. Update to TaintAnalysis.traceIntoCallee

## Cumulative state (R37X+ Cycles 1-7)

| Cycle | Range | Net Δ | Key wins |
|-------|-------|-------|----------|
| 1 | R398-R401 | 0 net | 3 FINDINGS, 1 BASELINE, 1 SUMMARY |
| 2 | R402-R406 | **+703 TP / +949 FP** | R402 findArithAncestor SUCCESS |
| 3 | R407-R411 | **-559 FP / +7.6pp P** | R407 const-fold guard SUCCESS |
| 4 | R412-R416 | 0 net | 1 REVERT, 3 FINDINGS |
| 5 | R417-R421 | **+300 TP CWE-78** | R417 function pointer fix SUCCESS |
| 6 | R422-R424 | 0 net | R422 mechanism in place, R84 blocker |
| 7 | R425-R426 | 0 net | 1 REVERT, 1 FINDINGS |

### Final cumulative R37X+ wins

- **CWE-78**: +780 TP / +17pp R / 0 FP (R383 +360 + R390 +60 + R395b +60 + R417 +300)
- **CWE-190**: +442 TP / -127 FP / +3.8pp P (R402 + R407)
- **CWE-191**: +261 TP / R407 -213 FP / +1.0pp P
- **CWE-127/122/121**: baselines captured

## Identified but deferred (R37X+ long-term candidates)

1. **R84 producer chain proper fix with depth limit**:
   R425 attempted without depth limit (hung). Need
   to add explicit MAX_DEPTH (e.g. 16) to
   `baseVarsOf` and `addressOfVariableFromOperand`.
   Unblocks R422 (CWE-78 _45).
2. **CWE-78 _84 (C++ class ctor/dtor)**: 100 FN per
   family. Multi-round (needs C++ class support).
3. **Cross-function const propagation** (R141): 37
   CWE-190 missed.
4. **Loop-aware def chain** (R63 retry): CWE-126
   -200..-300 FP.
5. **R403 v2 mkBVSubNoUnderflow**: CWE-191 +30..+80 TP.
6. **CWE-122 cpp_dest_* dest-size tracking**: 256 FN.

## Artifacts

### Docs (R425-R427)
- `R425-R84-PRODUCER-CHAIN-MULTI-ATTEMPT-2026-08-09.md` (3280 bytes)
- `R426-CWE78-VARIANT-84-FINDINGS-2026-08-09.md` (2198 bytes)
- `R427-R37X-PLUS-CYCLE-7-SUMMARY-2026-08-09.md` (this file)

### Tests added
- `R426Cwe78Variant84DiagnosticTest.java` — s01 _84
  iteration, 2.6s, 0/8 fire

### Code modified
- `TaintChecker.java`: R425 changes reverted (test
  hang discovered)
- R422 mechanism remains in place
- 0 FP regression across full CWE-78 run (4170 TP
  preserved)

## Key insight (cross-project)

When changing a recursive walker from single-value
to multi-value maps, the recursion complexity can
explode. The original design's implicit cycle
protection (Set dedup) is insufficient for the
multi-value case. Add explicit depth limits or
other cycle protection before changing the data
structure. This is a general principle for any
recursive data-flow analysis.

## Cron task status

- `check-cwe590` (cronId `a0548598-7e39-4690-8530-6135ebb21837`):
  Still **paused** (disabled 2026-08-08).

## Next cycle (R37X+ Cycle 8) recommendations

Top picks:
1. **R428: R84 fix with explicit depth limit**: Add
   `MAX_DEPTH = 16` to `baseVarsOf` and
   `addressOfVariableFromOperand`. Re-apply the R425
   List change. Unblocks R422 _45.
2. **R429: CWE-78 _84 C++ class support** (multi-round):
   Detect ctor/dtor, track fields across boundary.
3. **R430: Cross-function const propagation** (R141):
   37 CWE-190 missed.

Low-pick:
- R403 v2 mkBVSubNoUnderflow: CWE-191 +30..+80 TP
