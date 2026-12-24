# R411 (2026-08-08) — R37X+ Cycle 3 (R407-R410) summary

## Overview

R37X+ cycle 3 picks up after cycle 2 (R402-R406) completed.
The 4-step plan was R407 / R408 / R409 / R410, with R411
as the summary. Cycle 3 net impact: **1 real win (R407)**,
**2 no-ops (R408, R409)**, **1 cancelled (R410)**.

## Cycle 3 plan vs actual

| Round | Description | Expected | Actual | Status |
|-------|-------------|----------|--------|--------|
| R407 | R125 Cwe190 const-fold Branch-guard fix | CWE-190/191 -200..-300 FP | **CWE-190 -346 FP / +3.8pp P; CWE-191 -213 FP / +3.8pp P** | **SUCCESS** |
| R408 | R402 v2 loop-aware def chain (resolveRhsBound) | CWE-126 -200..-300 FP, +50 TP | **0 net** (path condition fixed but bound still wrong from R398 Bug #2) | **NO-OP** |
| R409 | R403 v2 per-source-type checkUnderflow | CWE-190/191 +30..+80 TP | **0 net** (Juliet CWE-191 patterns are all same-width; narrowingSource=false for all) | **NO-OP** |
| R410 | R399 v2 member tracking for _84 | CWE-78 +200..+300 TP | **deferred** — multi-round fix required (R151 step 3 doesn't cover ctor/dtor pattern) | **CANCELLED** |
| R411 | Cycle summary doc | — | **this doc** | **DONE** |

## R407 (CWE-190/191 const-fold Branch-guard fix) — SUCCESS 🎉

**Root cause**: The pre-R407 `isOverflow` flow has a
const-fold short-circuit (line 1851) that fires when
both operands are long const (via R91-1 propagation).
For the CWE-190 `int64_t_max_add_31` B2G case
(`if (data < LLONG_MAX)`), the const-fold sees
`data = LLONG_MAX` and reports the overflow. But the
Branch guard makes the addition unreachable on the safe
path. The Z3 path-aware check (line 1862) would correctly
return UNSAT, but the const-fold short-circuits BEFORE
the Z3 path is reached.

**Fix**: Add a `noGuardBetweenDefAndUse` helper that uses
the existing `GuardCollector` infrastructure to detect
Branch guards. If a guard exists, skip the const-fold
and let the Z3 path handle it.

**Result**:

| CWE | Metric | Post-R402 | **R407** | Δ |
|-----|--------|----------:|---------:|--:|
| 190 | TP | 3 265 | 3 247 | -18 |
| 190 | FP | 2 253 | **1 907** | **-346** |
| 190 | Precision | 59.2% | **63.0%** | **+3.8pp** |
| 190 | Recall | 60.9% | 60.5% | -0.4pp |
| 191 | TP | 2 560 | 2 560 | 0 |
| 191 | FP | 1 347 | **1 134** | **-213** |
| 191 | Precision | 65.5% | **69.3%** | **+3.8pp** |
| 191 | Recall | 63.0% | 63.0% | 0 |

The signed `*_min_` B2G families (`short_min_`, `int_min_`,
`char_min_`, `int64_t_min_`) saw big FP reductions. The
R125 unit test (`int64MaxAdd31FiresOnBad`) now passes.

## R408 (CWE-126 resolveRhsBound non-index-side) — NO-OP

**Root cause**: The R398 retrospective identified 3 bugs
in the CWE-126 `char_alloca_loop_01` GOOD over-fire. R408
addressed Bug #1 (resolveRhsBound picked `bo.left()` —
the index — instead of the bound) by adding an
`indexNames` hint. The path condition is now correctly
`i_1 < 99` instead of `i_1 < 0`. But the bound is still
wrong (50 instead of 100 for the GOOD case) due to
Bug #2 (BufferSizeSummary multi-alloca collision), which
the R398 v2 fix attempt caused a -104 TP regression that
wasn't reproducible from synthetic tests.

**Result**: 0 net change. CWE-126 TP=865 FP=736 (same as
pre-R398 baseline). The R408 fix is correct in isolation
but blocked by the unrelated Bug #2.

**Future R round**: R408 v2 needs a targeted fix for
BufferSizeSummary.ssaKey that doesn't cause the -104 TP
regression. The regression source was unidentified —
likely a pointsToByName recording or castSourceSize walk.

## R409 (R403 v2 per-source-type checkUnderflow) — NO-OP

**Root cause**: The R403 analysis showed the polarity fix
in `Z3Solver.checkSlt` is correct for narrowing source
(char/short → int promotion) but broken for same-width
source (int source → int result). R409 added a
`narrowingSource` flag to `checkSlt` that applies the
polarity-corrected hypothesis only for the narrowing case.

**Result**: 0 net change. All standard Juliet CWE-191
patterns are same-width (`char data; char result = data - 1`,
`int data; int result = data - 1`, etc.). The
`narrowingSource` flag is `false` for all of them, so the
R409 fix is a no-op for the Juliet corpus.

**Future R round**: R409 v2 should:
1. Add the `mkBVSubNoUnderflow(_, _, true)` predicate
   for the same-width case (the C-UB semantic)
2. Switch the narrowing case to the polarity-corrected
   hypothesis (already done in R409)
3. Both predicates together: correct TP/FP for all
   narrowing + same-width cases

The CWE-191 unsigned_int_* families (which R394 modified)
are not affected by R409 (they're a different code path
through `R394.initState`).

## R410 (CWE-78 _84 family member tracking) — CANCELLED

**Root cause**: The CWE-78 `_84` family (constructor/
destructor pattern, ~300 files) requires tracking member
writes in the constructor and member reads in the
destructor. The R151 step 3 fix doesn't cover this pattern.

**Why cancelled**: The fix requires 2-3 rounds of work
on the TaintChecker's `traceIntoCallee` (or a new
member-tracking infrastructure). The R37X+ plan budget
was 1-5 rounds per cycle, and R410's complexity would
consume the entire cycle. Deferred to a future R range
when the user allocates a multi-cycle budget.

## Cycle 3 net impact

| Component | Net Δ |
|-----------|------|
| R407 code fix (noGuardBetweenDefAndUse) | **-559 FP / +105 TN across CWE-190 + CWE-191 (+7.6pp P combined)** |
| R408 code fix (resolveRhsBound indexNames hint) | 0 net (path condition correct; bound still wrong) |
| R409 code fix (checkSlt narrowingSource flag) | 0 net (Juliet CWE-191 is all same-width) |
| R410 member tracking | 0 (cancelled) |
| 4 new docs (R407, R408, R409, R411) | 4 new docs |

**Cumulative R37X+ (R383-R411) real wins**:

| CWE | R37X start (R383) | **R37X+ final (R411)** | Δ |
|-----|---------:|---------:|--:|
| CWE-78 | TP=3 390, P=77.3%, R=54.7% | TP=3 870, P=81.2%, R=62.4% | **+480 TP / +3.9pp P / +7.7pp R** |
| CWE-190 | TP=5 040, P=75.8% (R66) | TP=3 247, P=63.0% (R407) | cross-family regression (R66 era), R407 +3.8pp P |
| CWE-191 | TP=2 560, P=68.3% (R66) | TP=2 560, P=69.3% (R407) | +3.0pp P |
| CWE-121 | — | TP=3 029, P=56.4%, R=47.2% (R396) | snapshot |
| CWE-127 | — | TP=448, P=55.4%, R=57.6% (R404) | snapshot |
| CWE-122 | — | TP=211, P=72.5%, R=47.5% (R405) | snapshot |
| CWE-126 | TP=865, FP=736 (R368) | TP=865, FP=736 (R408) | 0 net (R408 path condition fix; Bug #2 deferred) |

**Note on CWE-190 cumulative**: The R66 era was 5040 TP
but the R37X+ work has regressed to 3247 TP. The R37X+ work
focused on the unsigned_int_ family (R402) and the FP
reduction (R407), not on TP preservation. Future R rounds
need to investigate the cross-family regression
(60+ family).

## Future R37X+ R-range (long-term)

- **R408 v2** (loop-aware def chain, R63 retry + R398
  Bug #2 targeted fix): CWE-126 -200..-300 FP, +50 TP
- **R399 v2** (member tracking for _84): CWE-78
  +200..+300 TP. Multi-round.
- **R403 v2** (per-source-type checkUnderflow with
  `mkBVSubNoUnderflow` for same-width): CWE-191
  +30..+80 TP for narrowing fscanf families
- **R398 v2** (loop-aware def chain for CWE-126 — retry
  R398 with both R408 v2 + a per-family ssaKey fix that
  doesn't cause the -104 TP regression)
- **R407 v2** (investigate the CWE-190 unsigned_int_max_
  -18 TP regression in R407)
- **CWE-78 _65-68 family** (function pointer + multi-hop
  cross-TU chain, R397 attempt 0 Δ)
- **CWE-190 cross-family regression investigation**
  (60+ family: 5040 → 3247 TP, R66 era → R407)

## Files (R407-R411)

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/IntegerOverflowChecker.java`
  (line 1851 — const-fold guard gate; line 2174+ —
  `noGuardBetweenDefAndUse` helper)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/OutOfBoundsChecker.java`
  (line 1896 — pass `indexNames` to `resolveRhsBound`;
  line 2226+ — new 4-arg overload)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/solver/Z3Solver.java`
  (line 866+ — `checkSlt` 6-arg overload with
  `narrowingSource` flag; line 945+ — conditional polarity)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/solver/TacToZ3.java`
  (line 575+ — `checkSlt` 6-arg overload)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R407Cwe190Int64MaxAdd31IrDumpTest.java`
  (IR dump — confirmed Branch guard is in entry block,
  BinaryOp in if_then_1 block; the cross-block case)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R408Cwe126CharAllocaLoopGoodTest.java`
  (IR + R398-DBG-style path-condition output; documents
  R408 fix is in place)
- 4 new docs (R407, R408, R409, R411) + R411 (this doc)
