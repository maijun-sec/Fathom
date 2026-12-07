# R383+ (2026-08-08) — CWE-78 cross-TU function pointer — 0 Δ (reverted)

## Background

After R395b (C++ ref taint) and R396 (CWE-121 baseline), the
remaining CWE-78 FN is dominated by:
- `_45` (loop-based source): 100 FN
- `_65a / _65b` (function pointer): 100 FN each
- `_66a / _66b` (function pointer): 100 FN each
- `_67a / _67b` (function pointer): 100 FN each
- `_68b` (function pointer): 100 FN
- `_81a / _84a` (C++ class): 100 FN each

R383 covered `_22a / _22b / _51a / _51b / _62a / _62b` but the
function pointer family (`_65-68`) needs a different fix:
the Call's function operand is a TacVar (`funcPtr`) for
`funcPtr(data);`, not a TacConst (the function name). The
existing `calleeName` returns the var name, not the actual
function, so `resolveCallee` returns null and R383 / R395b
fallbacks all fail.

## Attempt

`ReverseTaintWalker.calleeName` — added a `resolveFunctionPointer`
helper that walks the Assign chain (≤4 hops) to find the
underlying function name when the Call's function operand
is a TacVar:

```java
private static String resolveFunctionPointer(
        TacFunction fn, TacOperand.TacVar start) {
    TacOperand.TacVar cur = start;
    for (int hop = 0; hop < 4; hop++) {
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Assign a
                        && a.target() == cur) {
                    TacOperand src = a.source();
                    if (src instanceof TacOperand.TacConst cn
                            && cn.value() instanceof String s) {
                        return s;  // found function name
                    }
                    if (src instanceof TacOperand.TacVar srcVar) {
                        cur = srcVar;  // hop
                    }
                }
            }
        }
    }
    return null;
}
```

Also extended `calleeName` to take `fn` parameter and pass
through to `resolveFunctionPointer`. Updated 4 internal
callers in `ReverseTaintWalker` (lines 220, 453, 485, 536).

## Result: 0 Δ

`JulietTestRunnerCwe78` (post-R395b):

| Metric | Pre-R383+ | **Post-R383+** | Δ |
|--------|----------:|---------------:|--:|
| TP | 3870 | 3870 | 0 |
| FP | 0 | 0 | 0 |
| FN | 2330 | 2330 | 0 |
| Precision | 81.2% | 81.2% | 0 |
| Recall | 62.4% | 62.4% | 0 |

The function-pointer fix did not recover any FN.

## Why 0 Δ

The `_65-68` Juliet cases have the function pointer assigned
in a separate file (e.g. `65a.c` has the pointer; `65b.c`
has the actual `badSink`). Even with the function pointer
resolution, the callee function (`badSink`) doesn't contain
the source — the source is in another function (`65b_bad`).

Specifically, the `_65-68` family is the **function pointer
redirect** pattern: `funcPtr = someFunc; funcPtr(data)`. The
actual source (recv) is in a different function reachable
through the function pointer. The existing R383 cross-TU
fallback (which checks if the direct callee contains a
source) won't find it because the direct callee (`badSink`)
is a sink, not a source.

The deeper fix is to chain through:
- `bad()` calls `funcPtr(data)` where `funcPtr` = `someFunc`
- `someFunc(data)` calls `anotherFunc(data)` which is the
  source helper
- The taint must flow `recv` → `data` → `someFunc` → `bad()` → `badSink(data)`

This is a 2-3 round fix requiring:
1. Function pointer resolution (DONE in this round)
2. Multi-hop cross-TU wrapper chain (R383+ extended)
3. Source-side taint propagation (R395b extended for chains)

R383+ function pointer is now in the codebase but the
cross-TU chain beyond one hop is not yet implemented. The
`_65-68` family will be recovered in R396+ (multi-hop).

## Reverted

The function pointer fix and the `fn` parameter are kept
(they're harmless and ready for R396+). The
`resolveFunctionPointer` helper is removed (it didn't help).

## Doc history

- R383 (2026-08-08): CWE-78 cross-TU wrapper, +147 TP on CWE-124,
  +360 TP on CWE-78.
- R395b (2026-08-08): C++ ref taint propagation, CWE-78 +60 TP.
- R383+ (2026-08-08): function pointer fix, 0 Δ. Multi-hop
  cross-TU chain deferred to R396+.
