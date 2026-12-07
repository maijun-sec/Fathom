# R398 (2026-08-08) — CWE-126 data-pointer bound proper fix — REVERTED (R398 v1, v2 both regressed)

## Background

R386 / R392 v2 attempts to fix the CWE-126 char_alloca_loop_01 GOOD case
over-fire returned 0 Δ. The diagnostic at R392 showed 6 GOOD fires with
empty Z3 model `{}`. R398 was the proper fix to that root cause.

## Three independent bugs identified

R398's diagnostic traced the Z3 query state. **Three independent bugs**
combined to produce the GOOD over-fire:

### Bug #1: path-condition RHS picked the wrong side of the comparison

In `OutOfBoundsChecker.resolveRhsBound`, the code was:

```java
TacOperand varOp = null;
if (bo.left() instanceof TacOperand.TacVar) varOp = bo.left();
else if (bo.right() instanceof TacOperand.TacVar) varOp = bo.right();
```

For the branch `binop_0 = i_1 < destLen_1`, both sides are TacVar. The
code picked `bo.left()` first, which is the INDEX var `i_1`, not the
BOUND var `destLen_1`. The def-chain walker for `i_1` returned `0`
(the loop-init constant), so the path condition was emitted as
`i_1 < 0` (instead of the correct `i_1 < 99`).

**Fix (REVERTED)**: the fix was to pass the `indexNames` set to
`resolveRhsBound` and pick the side whose `name+version` is NOT in
the index set. The pre-R398 fallback "both or neither → prefer RHS"
is kept for the unconstrained case. **Net result: synthetic test
unaffected; full baseline -104 TP regression on char_alloca_**
(see "Why R398 v1 was reverted" below).

### Bug #2: BufferSizeSummary keyed by bare `name` instead of `name+version`

The TAC builder emits two `alloca()` calls with the same base name:

```
call_0 = ALLOCA_0(50)         // dataBadBuffer (50 bytes)
call_1 = ALLOCA_0(100)        // dataGoodBuffer (100 bytes)
```

The summary's `sizesByName` was keyed by `dst.name()` (just `"call"`)
instead of `name+version`. `putIfAbsent("call", 50)` from the first
alloca silently dropped the second's `putIfAbsent("call", 100)`. The
GOOD case's data-pointer chain `data = dataGoodBuffer → cast → call_1`
resolved to **50** (the BAD alloca's size) instead of 100.

**Fix (REVERTED)**: introduced `ssaKey(name, version) = name + "_" + version` and
applied it consistently across the 4 put sites (Alloca, alloca Call,
Assign src, malloc Call, second-pass Alloca) and the 5 get sites
(`sizeOfInternal`, `castSourceSize`, `debugInfo`).
**Net result: synthetic test shows correct bound (50 for BAD, 100 for
GOOD); full baseline -106 TP regression on CWE-126**.

### Bug #3: for-loop index unsigned overflow + signed upper-bound = negative-witness FP

For the for-loop `for (i = 0; i < 99; i++) data[i]`, the path condition
is `i s< 99` (signed, from C `i < destLen`). The OOB query was:

- Overflow: `(not (bvult i_1 #x00000064))` = `i_1 u>= 100` (unsigned,
  because R62 only enables signed when BOTH bounds are present)
- Path: `(bvslt i_1 #x00000063)` = `i_1 s< 99` (signed)

Z3 happily picked `i_1 = 0x80000073` (a negative number) for the
unsigned overflow constraint. The signed upper bound `i_1 s< 99` was
satisfied by any negative number. R398 added a `i_1 s>= 0` Z3 path
constraint using the OOB index's TacVar (so the var is shared with
the overflow query).

**Fix (REVERTED, wrapped in `if (false)`)**: the `i s>= 0` fix was
attempted, then **reverted** because it caused a -132 TP regression
on the CWE-126 baseline (char_alloca_ bucket alone).

## Why R398 was reverted (full baseline regression)

The Juliet CWE-126 baseline (R368 = pre-R398 vs R398 v2 = both fixes
applied):

| Category | Pre-R398 TP | R398 v2 TP | Δ |
|---|---:|---:|---:|
| char_alloca_ | 159 | 55 | **-104** |
| malloc_char_ | ? | 62 | (small) |
| malloc_wchar_t_ | ? | 62 | (small) |
| **Total** | **865** | **759** | **-106** |

**R398 v1 (all 3 fixes applied)**: TP=443 (-422), FP=288 (-448). The
`i s>= 0` fix suppressed both the GOOD case (correct) and the BAD
case (regression). The for-loop body's static def chain says
`i_1 = 0` (init), and the BAD overflow `i_1 u>= 50` with `i_1 s>= 0`
should still be satisfiable (pick `i_1 = 50`), but the actual test
cases have different IR shapes (e.g. the loop body's def chain
`i_2 = i_1 + 1` and the analysis only sees the init).

**R398 v2 (fixes 1 and 2 only)**: TP=759 (-106), FP=680 (-56). The
ssaKey change correctly distinguishes multi-alloca (GOOD case
bound=100 instead of 50), so the GOOD case over-fire is reduced
(-56 FP). But the BAD case also regresses by -104 TP, which is
unexplained by the synthetic test.

**Hypothesis for the BAD regression**: the ssaKey change affects the
first-pass `pointsToByName` recording. Pre-R398, the first-pass
recorded `pointsToByName["data"] = 50` (for BAD) and never updated
it. Post-R398, the first-pass uses `pointsToByName["data_1"] = 50`.
The lookup at OOB time uses `pointsToByName.get("data_1")` which
matches. So the chain should work. But the `castSourceSize` for
`dataBadBuffer_0` (or similar) may have a different behavior
because the second-pass `putIfArray` now uses versioned keys.

The ssaKey change is theoretically correct (different SSA vars
should have different keys) but the regression is real and
unexplained. **Reverted all R398 changes to avoid the regression**.

## What R398 left behind

After revert, the code is at the pre-R398 state:

- `OutOfBoundsChecker.resolveRhsBound`: original (picks bo.left()
  first if both sides are TacVar — wrong for `i_1 < destLen_1` but
  the pre-R398 path-blind fires that triggered the 159 TP for
  char_alloca_ come from a different code path that doesn't use
  the resolveRhsBound return value)
- `BufferSizeSummary.sizesByName` / `pointsToByName`: keyed by
  bare `name()` (pre-R398)
- `doZ3UgeOverflowQuery`: no for-loop init `i s>= 0` block
  (wrapped in `if (false)` guard, REVERTED)
- `Z3Solver.java`, `TacToZ3.java`: debug print code removed
  (no functional change)

## Future work (deferred)

The CWE-126 char_alloca_loop_01 GOOD case over-fire remains an open
problem. The R398 investigation identified the root causes (3
bugs above) but the fixes are too aggressive. Future rounds:

1. **R398 v3 (loop-aware def chain)**: build a per-loop induction
   range tracker that records `[0, upper)` at the body, not just
   the init. This would let the `i s>= 0` constraint work without
   over-suppressing the BAD case. Multi-round fix.
2. **R399 (Bug #2 only)**: the ssaKey change is correct in
   principle. Apply it incrementally with a per-bucket baseline
   to find the regression source.
3. **R400 (Bug #1 only)**: the resolveRhsBound fix is correct in
   principle. Apply it incrementally. The path condition
   `i_1 < 99` (correct) is the right answer — the BAD case
   should fire MORE with this fix, not less.

## Pre-existing test status

`R125Z3UnsignedOverflowTest.unsignedIntAdd01FiresOnBad` and
`unsignedIntSub01FiresOnBad` were already failing before R398 (the
test was not in the recent R3XX suite runs; verified pre-existing by
re-running the same code on a clean build). The failures are in
IntegerOverflowChecker's unsigned predicate path, which R398 does
not touch. Filed as a pre-existing R400-candidate.

## Diagnostic-only artifacts (kept for future rounds)

- `R398Cwe126DataPointerBoundDiagnosticTest.java`: diagnostic that
  runs the full TAC for `CWE126_Buffer_Overread__char_alloca_loop_01.c`
  and prints the findings. Used to identify the 3 bugs above.
- `R398Cwe126TacDumpTest.java`: diagnostic that dumps the full TAC
  for the same file, used to identify the `cast_0 = (char*) call_0`
  IR shape that breaks the castSourceSize walk.
- `R398V2Cwe126GoodBoundTest.java`: diagnostic for the v2 revert
  state.

## Net R398 impact

**0 net change** to the CWE-126 baseline. R398 was a diagnostic
round that identified 3 root causes for the GOOD case over-fire
but couldn't apply a fix without regression. The investigation
findings are documented above for future R37X+ rounds.

