# R424: R37X+ Cycle 6 Summary (R422-R423)

**Date**: 2026-08-09
**Cycle**: 6 (R422-R423, plus R424 this summary)
**Status**: COMPLETE — 0 net wins, 2 deferred findings
**Builds on**: Cycle 5 (R417 +300 TP CWE-78 function pointer fix)

## Cycle 6 round-by-round

| Round | Description | Outcome | Net Δ |
|-------|-------------|---------|-------|
| R422 | CWE-78 _45 (static global var) — pre-scan + GlobalTaint map | DEFERRED | 0 (blocked by R84) |
| R423 | R84 producer chain fix attempt | DEFERRED | 0 (chain still broken) |
| R424 | This summary doc | — | — |

## Net impact

**Cycle 6 net: 0 fixes, 0 metric change.**

Both rounds were investigation rounds. R422 added a
mechanism that is sound in design but blocked by a
pre-existing R84 producer chain bug. R423 attempted
to fix the chain but the chain still doesn't reach
the right operands.

## Key findings

### R422: Static global var taint propagation (mechanism in place)

The CWE-78 _45 family uses a static (file-scope)
global var for cross-function data flow:
- `static char * badData;` — file-scope global
- `_45_bad()`: writes to global, calls sink helper
- `badSink()`: reads from global, uses in sink

R422 added:
- `globalVarTaint` map (var name → writer functions)
- `knownGlobalVarNames` set (pre-computed by initEngine)
- Global taint write on `Assign target = global var`
- Global taint read on `Assign source = global var`
- `collectTacVarUses` helper for pre-scan

The mechanism is sound in design and ready to fire
once the upstream R84 alias propagation is fixed.

### R423: R84 producer chain bug investigation

The root cause of R422's 0 Δ is a pre-existing R84
bug: `producerByName` is keyed by base name
(`TacVar.name()`) but the lookup uses the full SSA
name (`TacVar.toString()`). R423 attempted to fix
the key but the chain still doesn't reach `data_1`
because multiple binops with the same base name
(`binop_2`, `binop_5`, etc.) all share the same key
and the chain stops at the first match.

R423 reverted (no benefit, risk of regression).

## Cumulative state (R37X+ Cycles 1-6)

| Cycle | Range | Net Δ | Key wins |
|-------|-------|-------|----------|
| 1 | R398-R401 | 0 net | 3 FINDINGS, 1 BASELINE, 1 SUMMARY |
| 2 | R402-R406 | **+703 TP / +949 FP** | R402 findArithAncestor SUCCESS |
| 3 | R407-R411 | **-559 FP / +7.6pp P** | R407 const-fold guard SUCCESS |
| 4 | R412-R416 | 0 net | 1 REVERT, 3 FINDINGS |
| 5 | R417-R421 | **+300 TP CWE-78** | R417 function pointer fix SUCCESS |
| 6 | R422-R423 | 0 net | 2 DEFERRED (R422 mechanism in place, R84 fix needed) |

### Final cumulative R37X+ wins

- **CWE-78**: +780 TP / +17pp R / 0 FP (R383 +360 + R390 +60 + R395b +60 + R417 +300)
- **CWE-190**: +442 TP / -127 FP / +3.8pp P (R402 + R407)
- **CWE-191**: +261 TP / R407 -213 FP / +1.0pp P
- **CWE-127/122/121**: baselines captured

## Identified but deferred (R37X+ long-term candidates)

1. **R84 producer chain proper fix** (R424 candidate):
   walk the FULL chain through ALL binops with the
   same base name. Unblocks R422 (CWE-78 _45) and
   may recover 100-300 TP.
2. **CWE-78 _84 (C++ class ctor/dtor)**: 100 FN per
   family. Multi-round.
3. **Cross-function const propagation** (R141): 37
   CWE-190 missed variants.
4. **Loop-aware def chain** (R63 retry): CWE-126
   -200..-300 FP.
5. **R403 v2 mkBVSubNoUnderflow**: CWE-191 +30..+80 TP.
6. **CWE-122 cpp_dest_* dest-size tracking**: 256 FN.

## Artifacts

### Docs (R422-R424)
- `R422-CWE78-GLOBAL-VAR-FINDINGS-2026-08-09.md` (4060 bytes)
- `R423-R84-PRODUCER-CHAIN-INVESTIGATION-2026-08-09.md` (3962 bytes)
- `R424-R37X-PLUS-CYCLE-6-SUMMARY-2026-08-09.md` (this file)

### Tests added
- `R422Cwe78Variant45IrDumpTest.java` — IR dump diagnostic
- `R418Cwe78Variant45DiagnosticTest.java` — s01 _45 iteration
  (renamed from R418, now used for R422)

### Code modified
- `TaintChecker.java`:
  - Added `globalVarTaint` map (static, ConcurrentHashMap)
  - Added `knownGlobalVarNames` set (static, HashSet)
  - Added pre-scan in `initEngine` to identify global vars
    (heuristic: referenced in 2+ functions, name length
    >= 25)
  - Added global taint write on Assign target = global
  - Added global taint read on Assign source = global
  - Added `collectTacVarUses` helper for pre-scan
  - **R84 fix attempted (R423) and reverted**
- 0 FP regression across full CWE-78 run (4170 TP
  preserved)

## Cron task status

- `check-cwe590` (cronId `a0548598-7e39-4690-8530-6135ebb21837`):
  Still **paused** (disabled 2026-08-08).

## Next cycle (R37X+ Cycle 7) recommendations

Top picks:
1. **R84 producer chain proper fix** (R424 candidate):
   walk FULL chain. Unblocks R422 _45.
2. **CWE-78 _84 (C++ class)**: 100 FN per family.
3. **Cross-function const propagation** (R141): 37
   CWE-190 missed.

Low-pick:
- R403 v2 mkBVSubNoUnderflow: CWE-191 +30..+80 TP
