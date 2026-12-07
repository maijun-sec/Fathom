# R421: R37X+ Cycle 5 Summary (R417-R420)

**Date**: 2026-08-09
**Cycle**: 5 (R417-R420, plus R421 this summary)
**Status**: COMPLETE — 1 BIG win (+300 TP CWE-78), 1 FINDINGS
**Builds on**: Cycles 1-4 (R398-R416)

## Cycle 5 round-by-round

| Round | Description | Outcome | Net Δ |
|-------|-------------|---------|-------|
| R417 | CWE-78 _65-68 function pointer resolution (R5 mechanism) | **SUCCESS** | **+300 TP CWE-78 / 0 FP** |
| R418 | CWE-78 _45 (static global var) | FINDINGS | 0 (multi-round fix needed) |
| R419 | CWE-122 cpp_dest_* dest-size tracking | SKIP | (multi-round, deferred) |
| R420 | CWE-126/121 R398 proper fix (loop-aware def chain) | SKIP | (multi-round, deferred) |
| R421 | This summary doc | — | — |

## Net impact

**Cycle 5 net: +300 TP CWE-78, 0 FP, 0 regression.**

The R417 win is the biggest single fix in the R37X+ cycles.
It recovers most of the 100-FN-per-family _65-68 gap
(function pointer + cross-TU).

## Key findings

### R417: R5 mechanism function pointer resolution

The CWE-78 _65-68 Juliet family uses a function pointer
pattern:
```c
void (*funcPtr) (char *) = CWE78_..._65b_badSink;
funcPtr(data);
```

R383+ had a function pointer fix in `ReverseTaintWalker`,
but the R5 cross-function mechanism (used to find
callee sink exposures) uses a different code path with
`calleeOperandName` (not `ReverseTaintWalker.calleeName`).
The R5 lookup `exposureByName.get("funcPtr")` returns null
because the exposure is registered under the actual
function name (e.g. "_65b_badSink").

**Fix**: Added `resolveFunctionPointer` helper that walks
the Assign chain (≤4 hops) to find the actual function
name when the Call's function operand is a TacVar.
Applied the resolution at **3** separate `exposureByName`
lookup sites in the R5 mechanism:
1. R5 in-pass code (line 2771+)
2. postPass deferred candidates (line 3004+)
3. emitExposedCalls (line 2893+)

**Result**: +300 TP CWE-78, 0 FP, 0 regression.

| Metric | Pre-R417 | **Post-R417** | Δ |
|--------|---------:|--------------:|--:|
| TP | 3870 | **4170** | **+300** |
| FP | 0 | 0 | 0 |
| P | 81.2% | 81.2% | 0 |
| R | 62.4% | **67.2%** | **+4.8pp** |

### R418: CWE-78 _45 (static global var) — multi-round

The _45 family uses static global var for cross-function
data flow:
```c
static char * badData;
static void badSink() {
    char * data = badData;  // read global
    /* sink */
}
void _45_bad() {
    char * data = recv(...);
    badData = data;           // write global
    badSink();
}
```

The current per-function taint set doesn't propagate
across global var access. R246's implicit-this field
chain fix doesn't help.

**Suggested fix** (deferred to R422+): a `GlobalTaint`
map shared across functions, propagating on Assign
to global (write) and on read of global.

## Cumulative state (R37X+ Cycles 1-5)

| Cycle | Range | Net Δ | Key wins |
|-------|-------|-------|----------|
| 1 | R398-R401 | 0 net | 3 FINDINGS, 1 BASELINE, 1 SUMMARY |
| 2 | R402-R406 | **+703 TP / +949 FP** | R402 findArithAncestor SUCCESS |
| 3 | R407-R411 | **-559 FP / +7.6pp P** | R407 const-fold guard SUCCESS |
| 4 | R412-R415 | 0 net | 1 REVERT, 3 FINDINGS |
| 5 | R417-R420 | **+300 TP CWE-78** | R417 function pointer fix SUCCESS |

### Final cumulative R37X+ wins

- **CWE-78**: +780 TP (R383 +360 + R390 +60 + R395b +60 + **R417 +300**)
  - Pre-R37X+: ~3090 TP
  - Post-R417: 4170 TP
  - Net gain: +1080 TP (35% improvement)
  - P 81.2% (unchanged, 0 FP)
  - R 67.2% (from ~50% to 67.2%, +17pp)
- **CWE-190**: +442 TP (R402) / R407 -127 FP
- **CWE-191**: +261 TP (R402) / R407 -213 FP
- **CWE-127/122/121**: baselines captured
- **CWE-23/36/90**: stable, R417 fix didn't help (different pattern)

## Identified but deferred (R37X+ long-term candidates)

1. **CWE-78 _45 (static global var)**: 100 FN per family.
   Multi-round fix. (R422+)
2. **CWE-78 _84 (C++ class)**: 100 FN per family.
   Multi-round fix. (R399+)
3. **Cross-function const propagation** (R141 deferred):
   37 CWE-190 missed variants.
4. **Loop-aware def chain** (R63 retry): CWE-126 -200..-300 FP.
5. **R403 v2 mkBVSubNoUnderflow**: CWE-191 +30..+80 TP.
6. **CWE-122 cpp_dest_* dest-size tracking**: 256 FN.

## Artifacts

### Docs (R417-R420)
- `R417-CWE78-FUNCPTR-FIX-2026-08-09.md` (5693 bytes)
- `R418-CWE78-VARIANT-45-FINDINGS-2026-08-09.md` (2752 bytes)
- `R421-R37X-PLUS-CYCLE-5-SUMMARY-2026-08-09.md` (this file)

### Tests added
- `R417Cwe78Variant65aDiagnosticTest.java` — 3 representative
  _65a patterns (1 TP each after fix)
- `R418Cwe78Variant45DiagnosticTest.java` — 6 _45 patterns
  (0 TP, multi-round needed)
- `R418Cwe78AllFuncPtrDiagnosticTest.java` — comprehensive
  _65-68 iteration (not run, covered by full CWE-78 test)

### Code modified
- `TaintChecker.java`:
  - Added `resolveFunctionPointer` helper (28 lines)
  - Updated 3 `exposureByName` lookup sites to fall through
    to `resolveFunctionPointer` for function pointer calls

## Cron task status

- `check-cwe590` (cronId `a0548598-7e39-4690-8530-6135ebb21837`):
  Still **paused** (disabled 2026-08-08). Stale prompt
  references R36X. Recommend delete or update.

## Next cycle (R37X+ Cycle 6) recommendations

Top picks by expected impact:
1. **CWE-78 _45 (static global var)** (R418 multi-round):
   100 FN per family, ~3-5 rounds.
2. **CWE-78 _84 (C++ class ctor/dtor)** (R399 multi-round):
   100 FN per family, ~3-5 rounds.
3. **Cross-function const propagation** (R141 multi-round):
   37 CWE-190 missed variants.

Low-pick (single-round):
- R403 v2 mkBVSubNoUnderflow: CWE-191 +30..+80 TP
