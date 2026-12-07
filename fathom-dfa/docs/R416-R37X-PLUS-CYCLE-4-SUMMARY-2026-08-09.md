# R416: R37X+ Cycle 4 Summary (R412-R415)

**Date**: 2026-08-09
**Cycle**: 4 (R412-R415, plus R416 this summary)
**Status**: COMPLETE — net 0 wins, 3 findings-only, 1 reverted
**Builds on**: Cycles 1-3 (R398-R411)

## Cycle 4 round-by-round

| Round | Description | Outcome | Net Δ |
|-------|-------------|---------|-------|
| R412 | R408 v2 BufferSizeSummary ssaKey retry (R398 v2 redo) | REVERTED | **-106 TP / -56 FP / -7.8pp R** (reverted) |
| R413 | R407 v2 CWE-190 unsigned_int_max_ -18 TP investigation | FINDINGS | 0 (12 missed cases identified, pre-existing) |
| R414 | Try Candidate A: function-aware noGuardBetweenDefAndUse | FINDINGS | 0 (R407 not the cause; disable produced SAME 12 missed) |
| R415 | Cross-family fire rate investigation (max / fscanf / rand) | FINDINGS | 0 (fscanf has 21 missed, rand 4 missed — pre-existing) |
| R416 | This summary doc | — | — |

## Net impact

**Cycle 4 net: 0 fixes, 0 net change to CWE metrics.**

The cycle was dominated by investigation rounds. The R412 attempt
to fix CWE-126 -200..-300 FP (BufferSizeSummary ssaKey) was
reverted because it caused -106 TP regression identical to R398 v2.

The R413-R415 investigations pinpointed the cross-function const
propagation gap as the root cause of multiple long-standing
missed variants (37 across unsigned_int_max_/fscanf_/rand_ families).

## Key findings

### R412: ssaKey approach re-reverted

R398 v2 used `name + "_" + version` for BufferSizeSummary keys.
R412 applied this consistently with a `ssaKey(name, version)`
helper at all 4 put + 5 get sites. Result: identical -106 TP
regression. REVERTED.

The regression is in the ssaKey change itself, not partial
application. Hypothesis: second-pass `addVarSizeFromIns`
`putIfAbsent` with ssaKey inserts stale size for 2nd-iteration
`data_1` while 1st-iteration `data_0` is a different key. The
proper fix needs loop-aware def chain + multi-hop walker
teaching (R63 retry, deferred).

### R413-R415: cross-function const propagation gap (R141 deferred)

All 37 missed CWE-190 unsigned_int_*_add_* variants share a
common root cause: the analysis doesn't propagate const values
across function call boundaries. The `ConstantFacts` class is
purely intra-function (`SparseConstantPropagation(fn).propagate()`)
and doesn't seed callees with caller consts.

This is the R141 proper rebind fix, deferred from R139 era. With
cross-function const propagation, all 37 missed variants would
likely fire (assuming the const fact is correctly seeded in the
callee via a `seedConstFactsForCallee` helper analogous to
`seedTaintForCallee` in TaintAnalysis).

This fix is multi-round (requires Call site + callee entry
modifications + const-fact merge logic). Out of scope for
single-cycle optimization.

## Cumulative state (R37X+ Cycles 1-4)

| Cycle | Range | Net Δ | Key wins |
|-------|-------|-------|----------|
| 1 | R398-R401 | 0 net | 3 FINDINGS, 1 BASELINE (CWE-122 s01), 1 SUMMARY |
| 2 | R402-R406 | **+703 TP / +949 FP** | R402 findArithAncestor SUCCESS, 3 baselines |
| 3 | R407-R411 | **-559 FP / +7.6pp P** | R407 const-fold guard SUCCESS |
| 4 | R412-R415 | 0 net | 1 REVERT (R412), 3 FINDINGS (R413-R415) |

### Final cumulative R37X+ wins (vs R37X pre-cycle baseline)

- CWE-78: +480 TP / +3.9pp P / +7.7pp R (R383 + R390 + R395b)
- CWE-190: +442 TP (R402), -127 FP (R402 -76 + R407 -346) vs R66 era 5040 → 3247 TP (-35%) and FP -127 (-10%)
  - Pre-R402 (R394 era): 2253 TP / 2253 FP / P 56.1% / R 42.0%
  - R407 era: 3247 TP / 1907 FP / P 63.0% / R 60.5%
  - Δ vs R394 era: +994 TP / -346 FP / +6.9pp P / +18.5pp R
- CWE-191: +261 TP (R402) / R407 net -213 FP / +1.0pp P (cumulative)
- CWE-127: R404 baseline TP=448 P=55.4% R=57.6%
- CWE-122: R400 s01 + R405 s05 baselines captured

### Identified but deferred (R37X+ long-term candidates)

1. **Cross-function const propagation** (R141 deferred): would
   recover 37 CWE-190 unsigned_int_*_add_* missed variants.
2. **Loop-aware def chain** (R63 retry, R398/R412 attempts all
   failed): CWE-126 -200..-300 FP, +50 TP potential.
3. **Member tracking for CWE-78 _84** (R399 deferred): CWE-78
   +200..+300 TP potential.
4. **Dest-size tracking for CWE-122 cpp_dest_*** (R405 finding):
   256 FN potential.
5. **CWE-78 _65-68 family** (function pointer + multi-hop
   cross-TU): 100 FN each.
6. **CWE-78 _45 family** (loop-based source): 100 FN.
7. **R403 v2 mkBVSubNoUnderflow for same-width** (deferred):
   CWE-191 +30..+80 TP.

## Artifacts

### Docs (R412-R416)
- `docs/R412-CWE126-SSAKEY-REVERTED-2026-08-09.md` (4478 bytes)
- `docs/R413-CWE190-UNSIGNED-MISSED-FINDINGS-2026-08-09.md` (4820 bytes)
- `docs/R414-CWE190-NOGUARD-FIX-INVESTIGATION-2026-08-09.md` (4321 bytes)
- `docs/R415-CWE190-CROSS-FAMILY-INVESTIGATION-2026-08-09.md` (3974 bytes)
- `docs/R416-R37X-PLUS-CYCLE-4-SUMMARY-2026-08-09.md` (this file)

### Tests added/modified
- `R413Cwe190UnsignedIntMaxInvestigationTest.java` — 49+ variants
  iteration, 24.0s
- `R414Cwe190Variant12DiagnosticTest.java` — variant 12
  single-file diagnostic
- `R414Cwe190Variant12IrDumpTest.java` — IR dump showing SSA
  conflation
- `R415Cwe190AllUnsignedInvestigationTest.java` — 3 source
  families × 26 variants, 8.2s

### Code modified (R412 only, reverted)
- `IntegerOverflowChecker.java` — R412 attempted ssaKey
  application, then REVERTED
- `BufferSizeSummary.java` — R412 added ssaKey helper + 4 put +
  5 get sites, then REVERTED

## Cron task status

- `check-cwe590` (cronId `a0548598-7e39-4690-8530-6135ebb21837`):
  Still **paused** (disabled 2026-08-08). The stale prompt
  references R36X R371 which is no longer relevant. Recommend
  delete or update for R37X+ context.

## Next cycle (R37X+ Cycle 5) recommendations

Top picks by expected impact:
1. **CWE-78 _65-68** (function pointer + multi-hop cross-TU):
   100 FN each, 400 TP potential. Multi-round.
2. **CWE-78 _45** (loop-based source): 100 FN potential.
   Single-round if loop iteration is the only barrier.
3. **CWE-122 cpp_dest_*** (dest-size tracking): 256 FN
   potential. Multi-round.
4. **CWE-126/121 data-pointer bound FP** (R398 proper fix):
   -200..-300 FP / +50 TP. Multi-round (loop-aware def chain).

Low-pick (deferred):
- R403 v2 mkBVSubNoUnderflow: CWE-191 +30..+80 TP, but
  requires careful per-source-type predicate
- Cross-function const propagation: 37 CWE-190 variants
  potential, but multi-round fix
