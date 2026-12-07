# R387 (2026-08-08) — Data-Conditional Control Flow for CWE-78/124/126/127 — FINDINGS ONLY (deferred)

## Background

The R37X plan allocated R387 to "CWE-78/124/126/127
data-conditional control flow". The data-conditional pattern
is the dominant FN source for these CWEs after R383 (CWE-78
cross-TU gate) and R367 (CWE-124 chain) were applied.

## Current state (post-R383/R367/R374)

| CWE | TP | FP | FN | P | R | Dominant FN pattern |
|-----|---:|---:|---:|---:|---:|---------------------|
| CWE-78 | 3750 | 0 | 2450 | 80.2% | 60.5% | data-cond (R383 fixed cross-TU) |
| CWE-124 | 1175 | 760 | 1197 | 58.7% | 49.5% | data-cond + C++ new |
| CWE-126 | 865 | 736 | 815 | 53.8% | 51.5% | data-cond + R50 |
| CWE-127 | 1112 | 844 | 1260 | 55.6% | 46.9% | data-cond + R50 |

All four CWEs share a common FN pattern: the source is
inside a `if (GlobalVar)` conditional block, and the
cross-TU sink helper receives the data only when the
conditional is true. The existing strict check doesn't
trace the conditional control flow, so the engine can't
distinguish "BAD: data is attacker-controlled" from
"GOOD: data is a compile-time constant".

## What R387 *would* do (deferred)

A focused R387 fix is the R5 deferred-candidate pattern
applied to data-conditional control flow:

1. In the source function (e.g., `_22a bad()`), record
   the path condition at the source call (e.g.,
   `if (GlobalVar) { fscanf(&data); }` → the source is
   under a `GlobalVar == true` precondition).

2. In the sink helper (e.g., `_22b badSink(data)`),
   the cross-function mechanism should consult the
   caller's recorded precondition. If the precondition
   is inconsistent with the helper's path (e.g., the
   helper has a `if (GlobalVar)` guard that, in the
   GOOD variant, is `false`), suppress the fire.

3. The R90-1 reverse walker already provides some of
   the infrastructure (`ReverseTaintWalker.walkAtCallSite`).
   The R387 fix would extend the walker's path-feasibility
   to include the conditional source's path condition.

## Why R387 is deferred

- The fix requires Z3 path-feasibility across the
  conditional source → cross-TU sink chain. This is a
  non-trivial Z3 query (the conditional control flow
  may include nested `if` blocks, loop iterations, etc.).
- The R90-1 reverse walker uses Z3 for path feasibility
  but the existing path-condition collector only looks
  at the sink's own predecessors, not the source's
  predecessors across the call chain.
- The R37X plan allocated 1 round to R387; the actual
  fix scope is closer to 2-3 rounds (similar to how R383
  was the gate-fall-through half and R387 would be the
  path-feasibility half).

## Next round

R388 (CWE-78 Win32 `_w32_spawn*` propagator completeness)
is the next round per the R37X plan. Expected scope: a
small fix to the existing CWE-78 propagator set to cover
the Win32 spawn family (`w32_spawnvp`, `w32_spawnv`, etc.)
that the existing R206 + R383 work didn't cover.

R389 is the final round (cleanup + regression).
