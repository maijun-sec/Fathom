# R397 (2026-08-08) — Multi-hop cross-TU chain — 0 Δ

## Background

R383 covered the 1-hop cross-TU wrapper pattern
(`bad → badSource(data) → recv` and return). R395b covered
the C++ reference pattern (1-hop with reference arg). The
remaining CWE-78 FN (`_45 / _65-68 / _81 / _84`, 100 FN each)
includes the multi-hop case where the chain has >1 hop.

## Attempt

R397 extends `forwardTaintReachesSource` with a multi-hop
recursive walk. For each Call in the function where the
sink arg is passed but the callee does NOT directly contain
a source, recurse into the callee: check if the callee's
corresponding parameter reaches a source via the same
mechanism.

```java
// R397: multi-hop cross-TU chain
for (TacCfg.CfgBlock b : TacCfgBuilder.build(fn).blocks()) {
    for (TacInstruction ins : b.instructions()) {
        if (!(ins instanceof TacInstruction.Call cc)) continue;
        // ... resolve callee ...
        if (calleeContainsSource(calleeFn, sourcePatterns)) continue;
        // Callee doesn't directly contain a source.
        // Recurse into callee via corresponding param.
        int argIdx = findArgIdx(cc, cur);
        if (argIdx < 0 || argIdx >= calleeFn.parameters().size()) continue;
        TacOperand.TacVar calleeParam = calleeFn.parameters().get(argIdx);
        if (forwardTaintReachesSource(calleeFn, calleeParam, sourcePatterns)) {
            return true;
        }
    }
}
```

## Result: 0 Δ

`JulietTestRunnerCwe78`:

| Metric | Pre-R397 | **Post-R397** | Δ |
|--------|---------:|------------:|--:|
| TP | 3870 | 3870 | 0 |
| FP | 0 | 0 | 0 |
| FN | 2330 | 2330 | 0 |
| Precision | 81.2% | 81.2% | 0 |
| Recall | 62.4% | 62.4% | 0 |

0 regression.

## Why 0 Δ

For the `_65a` family (function pointer pattern):

```c
// _65a_bad():
void (*funcPtr) (char *) = _65b_badSink;  // function pointer
data = recv(...);                          // source
funcPtr(data);                              // call via pointer
EXECL(..., data, ...);                      // sink
```

- `data_1` in `_65a_bad()` IS in `taintedByFunction` (recv is
  the source, R84 propagation taints `data_1`).
- Gate calls `forwardTaintReachesSource(_65a_bad, data_1, ...)`.
- 16-hop loop: no `Call with target == data_1` in `_65a_bad()`.
- R395: `Call with data_1 as arg` = `funcPtr(data_1)`.
  `calleeName(funcPtr(data_1))` = `funcPtr` (TacVar, not
  the actual function name).
- R383+ function pointer fix would resolve `funcPtr` →
  `_65b_badSink`. But the R397 check does call
  `calleeName(fn, cc)` which uses the function pointer fix.
  The resolved callee is `_65b_badSink`.
- `_65b_badSink` doesn't directly contain a source.
- R397 recursive: `forwardTaintReachesSource(_65b_badSink,
  param_0, ...)`. In `_65b_badSink`: no further Calls
  (it's a leaf). Returns false.

The R397 multi-hop works for direct Call chains (e.g.
`bad → wrapper(data) → source(data)`) but not for the
**function pointer indirection** where the source IS in the
caller (`_65a_bad`) but the gate logic assumes the source
is in the callee. The `_65-68` family has:
- The actual source `recv` in `_65a_bad()`
- The sink helper `_65b_badSink()` is a leaf (no further chain)
- The data flow: `recv → data_1 → funcPtr(data_1) → _65b_badSink`

The R395/R397 logic looks for the source in the callee, but
the source is in the caller. The data_1 in `_65a_bad` is
already tainted by `recv` (R84), so the R395b initFunction
propagation puts it in `taintedByFunction`. The gate check
`tainted.contains(data_1) && forwardTaintReachesSource(...)`
should fire via the R395b path. But the R395b path is in
`initFunction`, not the gate. The gate uses
`forwardTaintReachesSource` which only does cross-TU chain
walks.

The actual gap: the gate should pass when the local is in
`tainted` AND the function has a source. The current code
requires the additional `forwardTaintReachesSource` check,
which fails for cases where the source is in the same function
(since the cross-TU walk doesn't apply).

The fix: relax the gate. If `tainted.contains(av.toString())`
AND the current function has a source, pass the gate
unconditionally. The cross-TU check is only needed when the
local is NOT directly tainted by an in-function source.

## Doc history

- R383 (2026-08-08): 1-hop cross-TU wrapper, +360 TP CWE-78.
- R395 (2026-08-08): 1-hop C++ reference, 0 Δ (gate-guarded).
- R395b (2026-08-08): initFunction taint propagation, +60 TP
  CWE-78.
- R383+ (2026-08-08): function pointer fix in `calleeName`,
  0 Δ.
- R397 (2026-08-08): multi-hop recursive walk, 0 Δ. The
  function pointer indirection and the in-function-source
  case both require relaxing the gate; deferred to R398+.
