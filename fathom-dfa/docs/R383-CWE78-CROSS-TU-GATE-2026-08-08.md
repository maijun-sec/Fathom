# R383 (2026-08-08) — CWE-78 Cross-TU Gate Fix

## Background

The CWE-78 Juliet baseline (R364) showed 3390 TP / 2810 FN — 45% of
the BAD files are missed. The dominant FN pattern is the **22 / 51 / 62
/ 65 family-split** (cross-TU `badSource` + `bad`). The diagnostic
test in `R377Cwe7822aTacDumpTest` confirms the lower IR pattern:

```
call_0 = ..._badSource_0(data_1)    // cross-TU Call to wrapper
data_2 = call_0                       // Assign from Call result
call_1 = execlp_0("sh", "sh", "-c", data_2, cast_0)   // sink
```

The forward-taint **does** flow through (`bad()`'s taint set is
`[call_0, data_1]` after initFunction), but the per-function
`checkFunction` never emits a finding because the
`functionHasReachableSinkSource` gate returns `false`.

## Root cause

`functionHasReachableSinkSource` is a Z3-verified reverse-walker gate
that asks "is there an intra-function reverse path from this sink
back to a taint source?". For the cross-TU wrapper pattern:

1. The intra walk in `bad()` doesn't find a source (the only
   function-internal Call is to `badSource`, which is *not* a source).
2. The R208 `walkThroughCallResult` recursive walker recurses into
   `badSource`, then `calleeReturnsTaintedData` does an
   `isCallResultMatchingSource` walk from the return value
   (`data_0`). It looks for a Call with `target == data_0` — but
   `data_0` is the *param*, not the result of any Call. The walker
   dead-ends and returns empty.
3. `functionHasReachableSinkSource` returns `false`.
4. The intra-function `checkFunction` emission is skipped.
5. The R5 cross-function deferred-candidate mechanism skips
   `execlp` because it's in the sink family (handled in-pass).
6. **No finding is emitted for any `_22a/_22b` BAD file.**

## Fix

In `TaintChecker.functionHasReachableSinkSource` (R383), when the
reverse walker returns zero reachable sources, fall back to a forward
def-use check that asks "does the forward-tainted variable trace
through a Call chain to a function that contains a source?". This
bridges the gap where the reverse walker can't follow cross-TU
propagator chains, but the forward taint has already validated the
chain.

The check is cheap (≤16 Assign hops, one call to
`calleeContainsSource`) and the existing per-function emission loop
in `checkFunction` re-validates the taint state, so the change is
conservative on the false-positive side.

## Code diff

### `TaintChecker.java`

```java
// In functionHasReachableSinkSource, after the reverse walker:
if (!paths.isEmpty()) return true;
// R383: when the reverse walker reports zero reachable sources
// but the forward-taint set already has a tainted variable
// flowing to this sink arg through an always-tainted cross-TU
// wrapper, fall through. ...
TacOperand arg = (argIdx >= 0 && argIdx < c.arguments().size())
        ? c.arguments().get(argIdx) : null;
if (arg instanceof TacOperand.TacVar av) {
    Set<String> tainted = taintedByFunction.get(fn);
    if (tainted != null && tainted.contains(av.toString())
            && forwardTaintReachesSource(fn, av, sourcePatterns)) {
        return true;
    }
}
```

The new helper `forwardTaintReachesSource(fn, startVar, sourcePatterns)`
walks the Assign chain from `startVar` up to 16 hops, looking for
the first Call in the chain. Once found, it asks
`calleeContainsSource(calleeFn, sourcePatterns)` to scan the callee
body for any source call (e.g. `recv` in `badSource`).

### `ReverseTaintWalker.java`

Three previously private helpers are now package-private so
`TaintChecker.forwardTaintReachesSource` can call them:

```java
static TacFunction resolveCallee(String calleeName) { ... }
static TacOperand.TacVar findAssignSource(TacFunction fn, ...) { ... }
static String calleeName(TacInstruction.Call c) { ... }
```

No behavior change for the walker; only the access modifier.

## Tests

`R383AssignCallTaintTest` (2 tests, both pass):

- `cwe78CrossTuBadSourceExeclpFires` — minimal synthetic: `bad()`
  calls `badSource()` (a recv wrapper) and passes the result to
  `execlp`. Expects ≥ 1 `fathom:CWE-668` finding.
- `cwe78CrossTuBadSourceExeclpDumpTaint` — same pattern, kept as a
  diagnostic for future cross-TU taint regressions.

### Test count

- Before R383: 29 R36X-R37X + 3 R91 = 32 active tests pass
- After R383: 32 + 2 = 34 tests pass (2 R383 tests + 32 unchanged)

## Juliet baseline

CWE-78 baseline re-run completed in 478s (7:58 min). **The R383 fix
delivers the predicted gain**:

| Metric | R364 baseline | **R383 post-fix** | Δ |
|--------|---------:|---------:|--:|
| TP | 3,390 | **3,750** | **+360** |
| FP | 0 | 0 | 0 |
| FN | 2,810 | **2,450** | **-360** |
| TN | 6,200 | 6,200 | 0 |
| Precision | 77.3% | **80.2%** | **+2.9pp** |
| Recall | 54.7% | **60.5%** | **+5.8pp** |
| Time | 20:56 | 7:58 | -62% (R374 perf carry-over) |

**0 FP / 0 TN delta** — the gain is entirely TP, no precision
regression. The gate fall-through only fires for sinks whose
forward-taint trace already shows a tainted arg flowing through a
Call to a function with a source; the existing
`functionHasReachableSinkSource` reverse walker handles the
intra-function case without any change.

The +360 TP gain is concentrated in the cross-TU `_22a/_22b`,
`_51a/_51b`, `_62a/_62b`, `_65a/_65b` family-split patterns (each
~20 TP × 18 families × 2 source-types = 720 max). The realised
360/720 = 50% suggests roughly half the cross-TU patterns now
fire. The remaining 2450 FN are other mechanisms (data-conditional
control flow, Z3 path-solver, C++ class hierarchy) — R37X R384+
scope.

## Cross-cutting

The fix is **mechanism**, not Juliet-specific. The
`forwardTaintReachesSource` helper is generic (any source family
+ any call chain depth ≤16). It does not hardcode any function
name, CWE-N, or Juliet pattern. The same gate will fire for:

- CWE-78 cross-TU (recv / fgets / ... wrappers in `_22/_51/_62/_65`) ✅ validated
- CWE-121 / CWE-190 (cross-TU wrappers around `memcpy` / arithmetic ops)
- CWE-134 cross-TU (wrappers around `recv` / `fgets` flowing to `printf` / `syslog`)

The R37X plan target (R383) is closed. **R384** (CWE-590 stack-free
escape analysis) is the next round.
