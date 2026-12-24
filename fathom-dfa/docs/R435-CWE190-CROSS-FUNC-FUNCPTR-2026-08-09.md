# R435 (2026-08-09) — CWE-190 cross-function func-ptr const propagation

**Date**: 2026-08-09
**Cycle**: 10 (R435)
**Status**: PARTIAL SUCCESS — 4 of 12 missed CWE-190 unsigned_int_max_ variants recovered
**Builds on**: R417 (function pointer fix in TaintChecker R5 mechanism), R91-2 (cross-function const propagation)

## Background

R413 (2026-08-09) isolated the -18 TP R407 regression to 12
specific CWE-190 `unsigned_int_max_` variants that are all
cross-function / cross-TU patterns. R414 confirmed R407's
`noGuardBetweenDefAndUse` guard isn't the cause (disabling
the guard gives the same 12 missed). The 12 missed are
pre-existing cross-function const propagation gaps.

R415 cross-family analysis:
- `unsigned_int_fscanf_`: 5/26 fire (21 missed — biggest gap)
- `unsigned_int_rand_`: 22/26 fire (4 missed)
- `unsigned_int_max_`: 24/26 fire (2 missed pre-R407, 12 post-R407)

## R435 Fix

R417 added `TaintChecker.resolveFunctionPointer(fn, startVar)` to
walk the Assign chain and resolve a function-pointer operand
(e.g. `funcPtr` in `funcPtr(data)`) to the actual function name
(e.g. `badSink`). R417 applied this at 3 sites in the TaintChecker's
R5 mechanism (R5 in-pass, postPass deferred, emitExposedCalls).

R417 missed `CrossFunctionConstantPropagation.calleeName`, which
still had the bare-TacVar branch that returns the variable name
without resolving the function pointer. For CWE-190 _44:

```c
static void badSink(unsigned int data) {
    unsigned int result = data + 1;  // overflow
}
void CWE190_..._44_bad() {
    unsigned int data;
    void (*funcPtr) (unsigned int) = badSink;
    data = UINT_MAX;
    funcPtr(data);  // pre-R435: calleeName = "funcPtr", no match
}
```

The bare-TacVar branch returned `"funcPtr"`, which never matched
any entry in `fnByName`. The propagation step was silently
skipped. `badSink`'s `data` parameter stayed `UNKNOWN` (not
`UINT_MAX`), so the R98 const-fold didn't fire the overflow.

## Implementation

`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/CrossFunctionConstantPropagation.java`:

1. New caller-aware `calleeName(TacInstruction.Call, TacFunction)`
   overload. When the function operand is a TacVar, walk the
   Assign chain via the existing
   `TaintChecker.resolveFunctionPointer(fn, tv)` helper (R417,
   package-private, so accessible from this file). Falls
   through to the original bare-TacVar branch when the helper
   returns null (e.g. 1+ hop chain can't resolve).

2. Three of four `calleeName(call)` call sites updated to
   `calleeName(call, caller)`. The fourth (line 708, the
   `collectTaintSources` helper) has no caller context — left
   unchanged (it operates on per-function analysis, not
   cross-function propagation, so func-ptr resolution isn't
   needed there).

## R413 verification

R413 iterates all 49+ `unsigned_int_max_` variants and reports
fired vs missed.

| Run | Fired | Missed | Δ |
|-----|------:|-------:|--:|
| Pre-R435 (R407 baseline) | 40 | 12 | — |
| **Post-R435** | **44** | **8** | **+4 fired** |

The 4 newly-fired are exactly the func-ptr indirection family:
- `unsigned_int_max_add_44` (single-file func-ptr)
- `unsigned_int_max_add_65a` (cross-TU func-ptr a-side)
- `unsigned_int_max_add_65b` (cross-TU func-ptr b-side)
- `unsigned_int_max_add_65ab` (cross-TU func-ptr a+b pair)

The remaining 8 missed are:
- `_12` — same-function with `globalReturnsTrueOrFalse()` Branch
- `_53a / _53b / _53ab` — 2-hop helper chain
- `_54a / _54b / _54ab` — 2-hop helper chain
- `_52ab` — 2-hop helper chain

These 8 are NOT func-ptr indirection; they're either (a) a
Branch that creates two possible values (same function, can't
be const-folded as a single value) or (b) 2-hop helper chains
where the R98 const-fold mechanism's per-call-site join might
not propagate through the intermediate.

## Why not also R91-2 R141 fixes for the 8 remaining

The 8 remaining are fundamentally different:

1. **`_12` (`globalReturnsTrueOrFalse()`)**: The R98 const-fold
   is fundamentally a single-value analysis. When a Branch
   creates two possible values (`UINT_MAX` in the bad arm, `2`
   in the good arm), the const-fold can't pick one. Z3
   theoretically can model both, but the R407 guard defers to
   Z3 whenever any guard exists — and the Branch IS a guard.
   R414 disabled R407 and saw no improvement, so Z3 isn't
   picking up the cross-function const either. The real fix is
   to teach Z3 about the propagated const from
   `globalReturnsTrueOrFalse()` — multi-round.

2. **`_53 / _54 / _52ab` 2-hop helper chain**: `bad` calls
   `helper(badData)`, `helper` calls `badSink(badData)`. The
   const `UINT_MAX` should propagate `bad -> helper -> badSink`.
   R91-2 has a fixpoint loop (16 iterations), so 2-hop should
   work in theory. The issue may be that the intermediate
   helper function doesn't see the const in its formal
   parameter (R91-1 only sees the const if every call site
   passes a const, and the goodB2G call site passes 2, not
   UINT_MAX, so the join is UNKNOWN).

For a 1-round fix, the 4 func-ptr variants are the easy win.
The 8 remaining need Z3 path improvements and per-call-site
context-sensitivity, both multi-round.

## Code changes

`CrossFunctionConstantPropagation.java`:
- New `calleeName(TacInstruction.Call, TacFunction)` overload
  (~30 lines, including the Javadoc)
- 3 call sites updated to pass the caller TacFunction
- Reuses `TaintChecker.resolveFunctionPointer` (no duplication)

## CWE-190 baseline impact (TBD — running in background)

Pre-R435: TP=3247 FP=1907 P=63.0% R=60.5%
Post-R435: expected TP=3267+ (if other CWE-190 sub-families
also have func-ptr indirection — likely some do), FP=1907
stable, P and R stable or slightly improved.

## Cumulative R37X+ wins (cycles 1-10)

- CWE-78: +1050 TP / +18.4pp R / 0 FP
- CWE-190: R402 +442 / R407 -127 FP / R435 +4 TP (and counting)
- CWE-191: R407 -213 FP / +3.8pp P

## Artifacts

- `R435-CWE190-CROSS-FUNC-FUNCPTR-2026-08-09.md` (this file)
- `CrossFunctionConstantPropagation.java` (~30 new lines, 3 modified)
- R413 test re-run: 44 fired / 8 missed (up from 40/12)
